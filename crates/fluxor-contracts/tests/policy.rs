//! Operating states (`fluxor_contracts::policy`): the `PLCY` codec, the
//! built-in foreground/background policy, the rules a graph's policy is
//! held to, and the `SurfaceTraits` visibility it follows.
//!
//! Run with:
//!   cargo test -p fluxor-contracts --all-features --test policy

use fluxor_contracts::boot_config::{self, BootConfigSpec};
use fluxor_contracts::policy::*;
use fluxor_contracts::power::Islands;

fn module(runs_in: u8, group: u8, reason: Reason, flags: u8) -> ModulePolicy {
    ModulePolicy {
        runs_in,
        group,
        reason,
        flags,
    }
}

/// The built-in policy over: a canvas (0, surface), a renderer (1), an
/// audio group's synth (2) and sink (3), and a sync job (4).
fn page() -> PolicySpec {
    let (states, transitions) = builtin();
    let fg = builtin_runs_in(Reason::None);
    let both = builtin_runs_in(Reason::Audio);
    PolicySpec {
        initial: FOREGROUND,
        surface_count: 1,
        background_floor_ms: DEFAULT_BACKGROUND_FLOOR_MS,
        low_charge_permille: 0,
        states: states.to_vec(),
        transitions: transitions.to_vec(),
        modules: vec![
            module(fg, NO_GROUP, Reason::None, module_flags::SURFACE),
            module(fg, NO_GROUP, Reason::None, 0),
            module(both, 0, Reason::Audio, 0),
            module(both, 0, Reason::Audio, module_flags::AUDIO_SINK),
            module(both, 1, Reason::Sync, 0),
        ],
    }
}

#[test]
fn a_policy_round_trips() {
    let spec = page();
    let bytes = encode(&spec).expect("encodes");
    let p = decode(&bytes).expect("decodes");
    assert_eq!(p.state_count(), 2);
    assert_eq!(p.initial, FOREGROUND);
    assert_eq!(p.surface_count, 1);
    assert_eq!(p.background_floor_ms, DEFAULT_BACKGROUND_FLOOR_MS);
    assert_eq!(p.state(1).map(|s| s.background()), Some(true));
    assert_eq!(p.state(2), None);
    assert_eq!(p.next(FOREGROUND, Trigger::Hidden), Some(BACKGROUND));
    assert_eq!(p.next(BACKGROUND, Trigger::Seen), Some(FOREGROUND));
    assert_eq!(p.next(FOREGROUND, Trigger::Seen), None);
    for (i, m) in spec.modules.iter().enumerate() {
        assert_eq!(p.module(i), *m);
    }
}

#[test]
fn the_builtin_background_runs_only_what_is_allowed() {
    let bytes = encode(&page()).expect("encodes");
    let p = decode(&bytes).expect("decodes");
    // Foreground runs everything.
    assert!((0..5).all(|m| p.runs(FOREGROUND, m, 0)));
    // Background: the canvas and renderer never; the audio group only while
    // its sink is audible; the sync job always.
    assert!(!p.runs(BACKGROUND, 0, 0xFFFF));
    assert!(!p.runs(BACKGROUND, 1, 0xFFFF));
    assert!(!p.runs(BACKGROUND, 2, 0));
    assert!(!p.runs(BACKGROUND, 3, 0));
    assert!(p.runs(BACKGROUND, 2, 1));
    assert!(p.runs(BACKGROUND, 3, 1));
    assert!(p.runs(BACKGROUND, 4, 0));
    // A module the policy does not list (staged later) runs in foreground
    // only.
    assert!(p.runs(FOREGROUND, 9, 0));
    assert!(!p.runs(BACKGROUND, 9, 0xFFFF));
}

#[test]
fn decode_refuses_what_no_policy_says() {
    let good = encode(&page()).expect("encodes");
    let mut bad = good.clone();
    bad[0] = 0;
    assert!(decode(&bad).is_err(), "no state");
    let mut bad = good.clone();
    bad[1] = 2;
    assert!(decode(&bad).is_err(), "initial past the states");
    // The first transition's `to`.
    let t0 = HEAD_LEN + 2 * STATE_LEN;
    let mut bad = good.clone();
    bad[t0 + 2] = 7;
    assert!(decode(&bad).is_err(), "transition to a missing state");
    let mut bad = good.clone();
    bad[t0 + 1] = 9;
    assert!(decode(&bad).is_err(), "unknown trigger");
    let mut bad = good.clone();
    bad[HEAD_LEN + 12] = 0x80;
    assert!(decode(&bad).is_err(), "unknown trait");
    // The first module.
    let m0 = t0 + 2 * TRANSITION_LEN + MODULES_HEAD_LEN;
    let mut bad = good.clone();
    bad[m0] = 0b100;
    assert!(decode(&bad).is_err(), "runs in a missing state");
    let mut bad = good.clone();
    bad[m0 + 2] = Reason::Sync as u8;
    assert!(decode(&bad).is_err(), "a reason with no group");
    let mut bad = good.clone();
    bad[m0 + 3] = 0x40;
    assert!(decode(&bad).is_err(), "unknown flag");
    let mut bad = good.clone();
    bad.pop();
    assert!(decode(&bad).is_err(), "short module table");
}

#[test]
fn the_rules_refuse_a_background_surface_and_a_starved_group() {
    let edges = [(1u16, 0u16), (2, 3)];
    let timed = [false; 5];
    assert_eq!(check(&page(), &edges, &timed), Ok(()));

    // A surface that runs while hidden.
    let mut spec = page();
    spec.modules[0].runs_in = builtin_runs_in(Reason::Sync);
    assert_eq!(
        check(&spec, &edges, &timed),
        Err(Refusal::SurfaceInBackground {
            module: 0,
            state: BACKGROUND
        })
    );

    // A sync job drawing on the canvas.
    assert_eq!(
        check(&page(), &[(4, 0)], &timed),
        Err(Refusal::WiredToSurface {
            module: 4,
            surface: 0,
            state: BACKGROUND
        })
    );

    // A sync job reading from the foreground-only renderer.
    assert_eq!(
        check(&page(), &[(1, 4)], &timed),
        Err(Refusal::DependsOnWithheld {
            from: 1,
            to: 4,
            state: BACKGROUND
        })
    );
    // The other way round is fine: the renderer's input waits latched.
    assert_eq!(check(&page(), &[(4, 1)], &timed), Ok(()));

    // An audio group with no sink.
    let mut spec = page();
    spec.modules[3].flags = 0;
    assert_eq!(
        check(&spec, &[], &timed),
        Err(Refusal::AudioWithoutSink { group: 0 })
    );
}

#[test]
fn a_background_wake_needs_a_window_to_start_it() {
    // A sensor: `sleeping` runs nothing, `sampling` (background, 2 s bound)
    // runs the sampler; a deadline starts a sample, done ends it.
    let sleeping = OperatingState {
        name_hash: 1,
        arms: Islands::ALL,
        traits: 0,
        bound_ms: 0,
    };
    let sampling = OperatingState {
        name_hash: 2,
        arms: Islands(0b1),
        traits: traits::BACKGROUND,
        bound_ms: 2_000,
    };
    let mut spec = PolicySpec {
        initial: 0,
        surface_count: 0,
        background_floor_ms: 0,
        low_charge_permille: 0,
        states: vec![sleeping, sampling],
        transitions: vec![
            Transition {
                from: 0,
                on: Trigger::Deadline,
                to: 1,
            },
            Transition {
                from: 1,
                on: Trigger::Done,
                to: 0,
            },
        ],
        modules: vec![module(0b10, 0, Reason::None, 0)],
    };
    assert_eq!(check(&spec, &[], &[true]), Ok(()));
    assert_eq!(
        check(&spec, &[], &[false]),
        Err(Refusal::DeadlineNeverFires { state: 0 })
    );
    assert!(withholds(&spec, 0));
    spec.modules[0].runs_in = 0b11;
    assert!(
        !withholds(&spec, 0),
        "runs in both states, no partial reason"
    );
    let p = encode(&spec).expect("encodes");
    let p = decode(&p).expect("decodes");
    assert_eq!(p.state(1).map(|s| s.bound_ms), Some(2_000));
    assert_eq!(p.state(1).map(|s| s.arms), Some(Islands(0b1)));
}

#[test]
fn presence_is_withheld_by_partial_background_reasons() {
    let spec = page();
    assert!(withholds(&spec, 0), "foreground only");
    assert!(withholds(&spec, 2), "audio: while audible");
    assert!(withholds(&spec, 4), "sync: floored windows");
    let mut call = spec.clone();
    call.modules[4].reason = Reason::Call;
    assert!(!withholds(&call, 4), "a call runs in every state");
    assert_eq!(
        Presence::from_name("continuous"),
        Some(Presence::Continuous)
    );
    assert_eq!(Presence::from_name("sometimes"), None);
}

#[test]
fn names_read_back() {
    for &n in Reason::NAMES {
        assert_eq!(Reason::from_name(n).map(Reason::name), Some(n));
    }
    for &n in Trigger::NAMES {
        assert_eq!(Trigger::from_name(n).map(Trigger::name), Some(n));
    }
    assert_eq!(Visibility::from_u8(1), Some(Visibility::Visible));
    assert_eq!(Visibility::from_u8(3), None);
    assert!(Visibility::Visible.seen());
    assert!(!Visibility::Hidden.seen());
}

#[test]
fn the_boot_config_carries_the_policy() {
    let policy = encode(&page()).expect("encodes");
    let blob = boot_config::encode(&BootConfigSpec {
        tick_us: 1000,
        policy: Some(&policy),
        ..BootConfigSpec::default()
    })
    .expect("encodes");
    let bc = boot_config::decode(&blob).expect("decodes");
    let p = bc.policy().expect("a policy");
    assert_eq!(p.module_count(), 5);
    let none = boot_config::encode(&BootConfigSpec {
        tick_us: 1000,
        ..BootConfigSpec::default()
    })
    .expect("encodes");
    assert!(boot_config::decode(&none)
        .expect("decodes")
        .policy()
        .is_none());
    // A section the policy codec refuses is refused by the boot config too.
    let mut broken = policy.clone();
    broken[1] = 5;
    assert!(boot_config::encode(&BootConfigSpec {
        policy: Some(&broken),
        ..BootConfigSpec::default()
    })
    .is_err());
}

/// A laptop's states: `active`, `saver` (low charge) and `asleep` (chip
/// idle), over a display (0), a gauge (1) and a sync job (2).
fn laptop(low_charge_permille: u16, gauge: bool) -> PolicySpec {
    let state = |name: &[u8], traits: u8| OperatingState {
        name_hash: fluxor_contracts::graph::name_hash(name),
        arms: Islands::ALL,
        traits,
        bound_ms: 0,
    };
    PolicySpec {
        initial: 0,
        surface_count: 1,
        background_floor_ms: 0,
        low_charge_permille,
        states: vec![
            state(b"active", traits::SURFACES_SHOWN),
            state(b"saver", traits::SURFACES_SHOWN),
            state(b"asleep", traits::BACKGROUND | traits::ASLEEP),
        ],
        transitions: vec![
            Transition {
                from: 0,
                on: Trigger::LowCharge,
                to: 1,
            },
            Transition {
                from: 1,
                on: Trigger::Charged,
                to: 0,
            },
            Transition {
                from: 0,
                on: Trigger::Hidden,
                to: 2,
            },
            Transition {
                from: 2,
                on: Trigger::Seen,
                to: 0,
            },
        ],
        modules: vec![
            module(0b011, NO_GROUP, Reason::None, module_flags::SURFACE),
            module(
                0b111,
                0,
                Reason::Call,
                if gauge { module_flags::GAUGE } else { 0 },
            ),
            module(0b111, 1, Reason::Sync, 0),
        ],
    }
}

#[test]
fn a_low_charge_threshold_and_an_asleep_state_round_trip() {
    let spec = laptop(150, true);
    check(&spec, &[], &[false, false, true]).expect("a gauge and a threshold");
    let bytes = encode(&spec).expect("encodes");
    let p = decode(&bytes).expect("decodes");
    assert_eq!(p.low_charge_permille, 150);
    assert_eq!(p.next(0, Trigger::LowCharge), Some(1));
    assert_eq!(p.next(1, Trigger::Charged), Some(0));
    let asleep = p.state(2).expect("state 2");
    assert!(asleep.traits & traits::ASLEEP != 0 && asleep.background());
    assert_eq!(p.module(1).flags, module_flags::GAUGE);
    assert_eq!(Trigger::from_name("low_charge"), Some(Trigger::LowCharge));
    assert_eq!(Trigger::Charged.name(), "charged");
    assert!(Trigger::NAMES.contains(&"low_charge"));
}

#[test]
fn charge_transitions_need_a_gauge_and_a_threshold() {
    assert_eq!(
        check(&laptop(150, false), &[], &[false, false, true]),
        Err(Refusal::ChargeWithoutGauge { state: 0 })
    );
    assert_eq!(
        check(&laptop(0, true), &[], &[false, false, true]),
        Err(Refusal::ChargeWithoutGauge { state: 0 })
    );
}

#[test]
fn an_asleep_state_is_a_background_state_and_the_threshold_is_bounded() {
    let mut spec = laptop(150, true);
    spec.states[2].traits = traits::ASLEEP;
    assert!(
        encode(&spec).is_err(),
        "asleep without background is refused"
    );
    let mut bytes = encode(&laptop(150, true)).expect("encodes");
    bytes[8..10].copy_from_slice(&1001u16.to_le_bytes());
    assert!(decode(&bytes).is_err(), "a threshold past full is refused");
    let mut bytes = encode(&laptop(150, true)).expect("encodes");
    bytes[10] = 1;
    assert!(
        decode(&bytes).is_err(),
        "the reserved header bytes are zero"
    );
}

#[test]
fn board_inputs_name_how_they_assert() {
    for (name, a) in [
        ("low", InputActive::Low),
        ("high", InputActive::High),
        ("falling", InputActive::Falling),
        ("rising", InputActive::Rising),
        ("both", InputActive::Both),
    ] {
        assert_eq!(InputActive::from_name(name), Some(a));
    }
    assert_eq!(InputActive::from_name("edge"), None);
    let lid = BoardInput {
        name_hash: fluxor_contracts::graph::name_hash(b"lid"),
        block: "gpio",
        line: 7,
        active: InputActive::Falling,
    };
    assert_eq!(lid.block, "gpio");
}

#[test]
fn an_input_leaves_only_an_asleep_state() {
    let mut spec = laptop(150, true);
    spec.transitions.push(Transition {
        from: 2,
        on: Trigger::Input,
        to: 0,
    });
    let bytes = encode(&spec).expect("an input out of asleep encodes");
    let p = decode(&bytes).expect("decodes");
    assert_eq!(p.next(2, Trigger::Input), Some(0));
    assert_eq!(p.next(0, Trigger::Input), None);
    assert_eq!(Trigger::from_name("input"), Some(Trigger::Input));
    assert_eq!(Trigger::from_u8(8), Some(Trigger::Input));
    assert_eq!(Trigger::from_u8(9), None);
    let mut awake = laptop(150, true);
    awake.transitions.push(Transition {
        from: 1,
        on: Trigger::Input,
        to: 0,
    });
    assert!(
        encode(&awake).is_err(),
        "an input out of a state that arms none is refused"
    );
}

#[test]
fn power_battery_is_a_capability() {
    assert!(fluxor_contracts::vocabulary::CAPABILITY_NAMES.contains(&"power.battery"));
}
