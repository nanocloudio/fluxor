//! The power ladder rules (`fluxor_contracts::power`): selection and
//! validation over synthetic ladders of each shape, a two-core MCU with a
//! reboot state, an 8-bit MCU whose deep sleep wakes only in watchdog steps,
//! a browser page, and a process host.
//!
//! Run with:
//!   cargo test -p fluxor-contracts --test power

use fluxor_contracts::power::*;

const fn isl(bits: &[usize]) -> Islands {
    let mut m = 0u64;
    let mut i = 0;
    while i < bits.len() {
        m |= 1 << bits[i];
        i += 1;
    }
    Islands(m)
}

#[allow(clippy::too_many_arguments, reason = "a test table row")]
const fn state(
    scope: Scope,
    stops: Islands,
    wakes_from: Islands,
    resume: Resume,
    retains: Islands,
    clock: Option<u8>,
    entry_us: u32,
    exit_us: u32,
    abortable_entry: bool,
    break_even_us: u32,
) -> SleepState {
    SleepState {
        scope,
        stops,
        gates: Islands::NONE,
        wakes_from,
        resume,
        retains,
        clock,
        entry_us,
        exit_us,
        abortable_entry,
        break_even_us,
        current_ua: None,
        wake_slots: None,
        provenance: Provenance::Estimate,
    }
}

const fn clock(island: u8, resolution_us: u32, drift_ppm: u32, step: u32, max: u32) -> Clock {
    Clock {
        island,
        resolution_us,
        drift_ppm,
        calibrated_ppm: None,
        alarm_step_us: step,
        alarm_max_us: max,
        provenance: Provenance::Estimate,
    }
}

// ── A two-core MCU: a core state, two chip states, a reboot state ──────────

// Islands.
const SIO: usize = 0;
const TIMER: usize = 1;
const PERI: usize = 2;
const USB: usize = 3;
const OSC: usize = 4;
const GPIO: usize = 5;
const AON: usize = 6;
const SRAM0: usize = 7;
const CORE_DOMAIN: usize = 8;

const MCU_CLOCKS: [Clock; 2] = [
    clock(TIMER as u8, 1, 100, 1, u32::MAX),
    clock(AON as u8, 1000, 50_000, 1000, u32::MAX),
];
const DORMANT_STOPS: Islands = isl(&[SIO, TIMER, PERI, USB, OSC]);
const MCU_STATES: [SleepState; 4] = [
    state(
        Scope::Core,
        Islands::NONE,
        isl(&[SIO, TIMER, PERI, USB, GPIO, AON]),
        Resume::InPlace,
        Islands::NONE,
        Some(0),
        0,
        1,
        true,
        0,
    ),
    state(
        Scope::Chip,
        isl(&[PERI, USB]),
        isl(&[SIO, TIMER, GPIO, AON]),
        Resume::InPlace,
        Islands::NONE,
        Some(0),
        5,
        10,
        true,
        50,
    ),
    state(
        Scope::Chip,
        DORMANT_STOPS,
        isl(&[GPIO, AON]),
        Resume::InPlace,
        Islands::NONE,
        Some(1),
        20,
        1500,
        false,
        5000,
    ),
    state(
        Scope::Chip,
        DORMANT_STOPS.union(isl(&[CORE_DOMAIN])),
        isl(&[GPIO, AON]),
        Resume::Reboot,
        isl(&[SRAM0]),
        Some(1),
        50,
        5000,
        false,
        50_000,
    ),
];
const MCU: Ladder<'static> = Ladder {
    islands: 9,
    loses_state: Islands::NONE,
    clocks: &MCU_CLOCKS,
    states: &MCU_STATES,
    wake_kinds: wake_kind::INTERRUPT,
    wait_set_max: None,
};

/// A domain's statement: every bank retained, the given wakes, no holds.
const fn stmt(deadline: Option<Window>, wakes: Islands, latency_us: u32) -> QuietStatement {
    QuietStatement {
        deadline,
        owned: [None; MAX_OWNED],
        wakes,
        latency_us,
        holds: Islands::NONE,
        wake_slots: 0,
        retain: Islands::ALL,
    }
}

const fn by(now: u64, us: u64) -> Option<Window> {
    Some(Window {
        earliest: now + us,
        latest: now + us,
    })
}

const NOW: u64 = 1_000_000;

#[test]
fn synthetic_ladders_validate() {
    for l in [MCU, TINY, PAGE, PROCESS_HOST] {
        assert_eq!(validate(&l), Ok(()));
    }
}

#[test]
fn a_long_deadline_takes_the_deepest_state_it_may() {
    let q = stmt(by(NOW, 10_000_000), isl(&[GPIO]), UNBOUNDED_US);
    let sel = select(&MCU, &q, Scope::Chip, NOW, NOW);
    // The reboot state retains only SRAM0, and every bank is asked for.
    assert_eq!(sel.state, 2);
    let wake = sel.wake_at.unwrap();
    let latest = NOW + 10_000_000;
    let margin = margin_us(&MCU_CLOCKS[1], 10_000_000);
    assert!(wake <= latest - 1500 - margin);
    assert_eq!((wake - NOW) % 1000, 0, "rounded down to the alarm step");
    assert!(!sel.chained);
}

#[test]
fn a_reboot_state_needs_its_retained_banks_to_cover_the_ask() {
    let mut q = stmt(by(NOW, 10_000_000), isl(&[GPIO]), UNBOUNDED_US);
    q.retain = isl(&[SRAM0]);
    assert_eq!(select(&MCU, &q, Scope::Chip, NOW, NOW).state, 3);
    q.retain = isl(&[SRAM0, CORE_DOMAIN]);
    assert_eq!(select(&MCU, &q, Scope::Chip, NOW, NOW).state, 2);
}

#[test]
fn chip_states_wait_for_the_chip() {
    let q = stmt(by(NOW, 10_000_000), isl(&[GPIO]), UNBOUNDED_US);
    let sel = select(&MCU, &q, Scope::Core, NOW, NOW);
    assert_eq!(sel.state, 0);
    assert!(sel.wake_at.unwrap() <= NOW + 10_000_000 - 1);
}

#[test]
fn a_held_island_keeps_the_states_that_stop_it_out() {
    let mut q = stmt(by(NOW, 10_000_000), isl(&[GPIO]), UNBOUNDED_US);
    q.holds = isl(&[USB]);
    assert_eq!(select(&MCU, &q, Scope::Chip, NOW, NOW).state, 0);
    q.holds = isl(&[OSC]);
    assert_eq!(select(&MCU, &q, Scope::Chip, NOW, NOW).state, 1);
}

#[test]
fn an_armed_wake_keeps_the_states_it_cannot_end_out() {
    let q = stmt(by(NOW, 10_000_000), isl(&[PERI]), UNBOUNDED_US);
    assert_eq!(select(&MCU, &q, Scope::Chip, NOW, NOW).state, 0);
    let q = stmt(by(NOW, 10_000_000), isl(&[TIMER, GPIO]), UNBOUNDED_US);
    assert_eq!(select(&MCU, &q, Scope::Chip, NOW, NOW).state, 1);
}

#[test]
fn the_latency_bound_counts_exit_and_an_unabortable_entry() {
    // Dormant leaves in 1500 + 20 us; 1519 is too tight, 1520 fits.
    let q = stmt(by(NOW, 10_000_000), isl(&[GPIO]), 1519);
    assert_eq!(select(&MCU, &q, Scope::Chip, NOW, NOW).state, 1);
    let q = stmt(by(NOW, 10_000_000), isl(&[GPIO]), 1520);
    assert_eq!(select(&MCU, &q, Scope::Chip, NOW, NOW).state, 2);
}

#[test]
fn a_state_is_not_entered_for_less_than_its_break_even() {
    let q = stmt(by(NOW, 30), isl(&[GPIO]), UNBOUNDED_US);
    assert_eq!(select(&MCU, &q, Scope::Chip, NOW, NOW).state, 0);
    let q = stmt(by(NOW, 200), isl(&[GPIO]), UNBOUNDED_US);
    let sel = select(&MCU, &q, Scope::Chip, NOW, NOW);
    assert_eq!(sel.state, 1);
    // 200 - exit 10 - margin (1 + ceil(200 * 100 / 1e6) = 2).
    assert_eq!(sel.wake_at, Some(NOW + 188));
}

#[test]
fn a_passed_deadline_wakes_at_once() {
    let q = stmt(
        Some(Window {
            earliest: NOW - 10,
            latest: NOW - 5,
        }),
        Islands::NONE,
        UNBOUNDED_US,
    );
    let sel = select(&MCU, &q, Scope::Chip, NOW, NOW);
    assert_eq!(sel.state, 0);
    assert_eq!(sel.wake_at, Some(NOW));
    assert_eq!(sel.slack_us, 0);
}

#[test]
fn the_window_width_is_the_slack() {
    let q = stmt(
        Some(Window {
            earliest: NOW + 1000,
            latest: NOW + 2000,
        }),
        isl(&[GPIO]),
        UNBOUNDED_US,
    );
    let sel = select(&MCU, &q, Scope::Chip, NOW, NOW);
    assert_eq!(sel.state, 1);
    let wake = sel.wake_at.unwrap();
    assert_eq!(u64::from(sel.slack_us), wake - (NOW + 1000 - 10));
}

#[test]
fn with_no_deadline_the_core_steps_down_as_the_quiet_lasts() {
    let since = NOW;
    let q = stmt(None, isl(&[GPIO]), UNBOUNDED_US);
    // Just quiet: the core state, woken to step down at sleep's break-even.
    let sel = select(&MCU, &q, Scope::Chip, since, since);
    assert_eq!((sel.state, sel.wake_at), (0, Some(since + 50)));
    // Past it: sleep, until dormant's break-even more.
    let sel = select(&MCU, &q, Scope::Chip, since + 50, since);
    assert_eq!((sel.state, sel.wake_at), (1, Some(since + 5050)));
    // Past both: dormant, and nothing deeper is allowed (every bank is
    // asked for), so no step-down wake.
    let sel = select(&MCU, &q, Scope::Chip, since + 5050, since);
    assert_eq!((sel.state, sel.wake_at), (2, None));
    // With the reboot state allowed, dormant steps down on its own clock,
    // rounded up to its alarm step.
    let mut q = q;
    q.retain = isl(&[SRAM0]);
    let sel = select(&MCU, &q, Scope::Chip, since + 5050, since);
    assert_eq!(sel.state, 2);
    let wake = sel.wake_at.unwrap();
    assert!(wake >= since + 55_050);
    assert_eq!((wake - (since + 5050)) % 1000, 0);
    let sel = select(&MCU, &q, Scope::Chip, since + 55_050, since);
    assert_eq!((sel.state, sel.wake_at), (3, None));
}

#[test]
fn an_idle_core_arms_no_wake_where_nothing_deeper_is_reachable() {
    let q = stmt(None, isl(&[GPIO]), UNBOUNDED_US);
    let sel = select(&MCU, &q, Scope::Core, NOW, NOW);
    assert_eq!((sel.state, sel.wake_at), (0, None));
}

// ── An 8-bit MCU: deep sleep wakes in watchdog steps ───────────────────────

const IO_CLK: usize = 0;
const ASYNC_TIMER: usize = 1;
const WDT: usize = 2;
const PINS: usize = 3;
const TWI: usize = 4;
const MAIN_OSC: usize = 5;

const TINY_CLOCKS: [Clock; 3] = [
    clock(IO_CLK as u8, 4, 100, 4, 262_144),
    clock(ASYNC_TIMER as u8, 31, 100, 31_250, 8_000_000),
    clock(WDT as u8, 16_000, 100_000, 16_000, 8_000_000),
];
const TINY_STATES: [SleepState; 3] = [
    state(
        Scope::Chip,
        Islands::NONE,
        isl(&[IO_CLK, ASYNC_TIMER, WDT, PINS, TWI]),
        Resume::InPlace,
        Islands::NONE,
        Some(0),
        0,
        6,
        true,
        0,
    ),
    state(
        Scope::Chip,
        isl(&[IO_CLK, MAIN_OSC]),
        isl(&[ASYNC_TIMER, WDT, PINS, TWI]),
        Resume::InPlace,
        Islands::NONE,
        Some(1),
        0,
        1000,
        true,
        2000,
    ),
    state(
        Scope::Chip,
        isl(&[IO_CLK, MAIN_OSC, ASYNC_TIMER]),
        isl(&[WDT, PINS, TWI]),
        Resume::InPlace,
        Islands::NONE,
        Some(2),
        0,
        1000,
        false,
        5000,
    ),
];
const TINY: Ladder<'static> = Ladder {
    islands: 6,
    loses_state: Islands::NONE,
    clocks: &TINY_CLOCKS,
    states: &TINY_STATES,
    wake_kinds: wake_kind::INTERRUPT,
    wait_set_max: None,
};

#[test]
fn a_sleep_past_the_longest_alarm_is_a_chain_of_wakes() {
    let latest = NOW + 600_000_000;
    let q = stmt(by(NOW, 600_000_000), isl(&[PINS]), UNBOUNDED_US);
    let mut now = NOW;
    let mut links = 0;
    loop {
        let sel = select(&TINY, &q, Scope::Chip, now, NOW);
        let wake = sel.wake_at.unwrap();
        assert!(
            wake <= latest - 1000,
            "every link is owed before the deadline"
        );
        assert!(wake > now, "every link moves time on");
        if !sel.chained {
            assert_eq!(sel.state, 2);
            break;
        }
        assert_eq!(sel.state, 2);
        assert_eq!(wake - now, 8_000_000, "a whole longest alarm per link");
        links += 1;
        now = wake;
    }
    // Ten minutes in eight-second links, less the drift margin.
    assert!((60..=75).contains(&links), "{links} chained wakes");
}

#[test]
fn a_held_async_timer_still_admits_the_shallower_timed_sleep() {
    let mut q = stmt(by(NOW, 600_000_000), isl(&[PINS]), UNBOUNDED_US);
    q.holds = isl(&[ASYNC_TIMER]);
    let sel = select(&TINY, &q, Scope::Chip, NOW, NOW);
    assert_eq!(sel.state, 1);
    assert!(sel.chained);
    assert_eq!(sel.wake_at, Some(NOW + 8_000_000), "256 steps of 31.25 ms");
}

#[test]
fn a_step_down_shorter_than_an_alarm_step_waits_one_step() {
    let q = stmt(None, isl(&[PINS]), UNBOUNDED_US);
    let sel = select(&TINY, &q, Scope::Chip, NOW + 2000, NOW);
    assert_eq!(sel.state, 1);
    assert_eq!(sel.wake_at, Some(NOW + 2000 + 31_250));
    assert!(!sel.chained);
}

// ── A browser page ─────────────────────────────────────────────────────────

const HOST_EVENTS: usize = 0;
const PAGE_TIMER: usize = 1;

const PAGE_CLOCKS: [Clock; 1] = [clock(PAGE_TIMER as u8, 100, 500, 4000, u32::MAX)];
const PAGE_STATES: [SleepState; 2] = [
    state(
        Scope::Core,
        Islands::NONE,
        isl(&[HOST_EVENTS, PAGE_TIMER]),
        Resume::InPlace,
        Islands::NONE,
        Some(0),
        0,
        1000,
        true,
        0,
    ),
    state(
        Scope::Core,
        isl(&[PAGE_TIMER]),
        isl(&[HOST_EVENTS]),
        Resume::InPlace,
        Islands::NONE,
        None,
        0,
        0,
        true,
        0,
    ),
];
const PAGE: Ladder<'static> = Ladder {
    islands: 2,
    loses_state: Islands::NONE,
    clocks: &PAGE_CLOCKS,
    states: &PAGE_STATES,
    wake_kinds: wake_kind::HANDLE,
    wait_set_max: None,
};

#[test]
fn an_idle_page_arms_no_timer() {
    let q = stmt(None, isl(&[HOST_EVENTS]), 1000);
    let sel = select(&PAGE, &q, Scope::Core, NOW, NOW);
    assert_eq!((sel.state, sel.wake_at), (1, None));
}

#[test]
fn a_page_deadline_takes_the_timer() {
    let q = stmt(by(NOW, 100_000), isl(&[HOST_EVENTS]), 1000);
    let sel = select(&PAGE, &q, Scope::Core, NOW, NOW);
    assert_eq!(sel.state, 0);
    let wake = sel.wake_at.unwrap();
    assert!(wake <= NOW + 100_000 - 1000);
    assert!(wake > NOW);
}

#[test]
fn a_page_deadline_under_the_clamp_is_still_owed() {
    let q = stmt(by(NOW, 2000), isl(&[HOST_EVENTS]), 1000);
    let sel = select(&PAGE, &q, Scope::Core, NOW, NOW);
    assert_eq!(sel.state, 0);
    // 2000 - exit 1000 - margin (100 + 1).
    assert_eq!(sel.wake_at, Some(NOW + 899));
}

// ── A process host: one state ──────────────────────────────────────────────

const HOST_CLOCKS: [Clock; 1] = [clock(3, 1, 500, 1, u32::MAX)];
const HOST_STATES: [SleepState; 1] = [state(
    Scope::Core,
    Islands::NONE,
    isl(&[0, 1, 2, 3]),
    Resume::InPlace,
    Islands::NONE,
    Some(0),
    0,
    50,
    true,
    0,
)];
const PROCESS_HOST: Ladder<'static> = Ladder {
    islands: 4,
    loses_state: Islands::NONE,
    clocks: &HOST_CLOCKS,
    states: &HOST_STATES,
    wake_kinds: wake_kind::HANDLE,
    wait_set_max: Some(62),
};

#[test]
fn a_process_host_waits_in_its_one_state() {
    let q = stmt(None, isl(&[0, 1]), 1000);
    let sel = select(&PROCESS_HOST, &q, Scope::Core, NOW, NOW);
    assert_eq!((sel.state, sel.wake_at), (0, None));
    let q = stmt(
        Some(Window {
            earliest: NOW + 1000,
            latest: NOW + 5000,
        }),
        isl(&[0, 1]),
        1000,
    );
    let sel = select(&PROCESS_HOST, &q, Scope::Core, NOW, NOW);
    // 5000 - exit 50 - margin (1 + ceil(5000 * 500 / 1e6) = 4).
    assert_eq!(sel.wake_at, Some(NOW + 4946));
    assert_eq!(sel.slack_us, 4946 - 950);
    assert!(!sel.chained);
}

#[test]
fn a_process_host_chains_past_its_longest_alarm() {
    let q = stmt(by(NOW, 2 * 3600 * 1_000_000), Islands::NONE, UNBOUNDED_US);
    let sel = select(&PROCESS_HOST, &q, Scope::Core, NOW, NOW);
    assert!(sel.chained);
    assert_eq!(sel.wake_at, Some(NOW + u64::from(u32::MAX)));
}

// ── Statements ─────────────────────────────────────────────────────────────

#[test]
fn statements_merge_to_the_least_deadline_and_the_union_of_demands() {
    let w = |e, l| {
        Some(Window {
            earliest: e,
            latest: l,
        })
    };
    let a = QuietStatement {
        deadline: w(10, 20),
        owned: [None; MAX_OWNED],
        wakes: isl(&[0]),
        latency_us: 500,
        holds: isl(&[1]),
        wake_slots: 1,
        retain: isl(&[2]),
    };
    let b = QuietStatement {
        deadline: w(15, 30),
        owned: [None; MAX_OWNED],
        wakes: isl(&[3]),
        latency_us: 700,
        holds: Islands::NONE,
        wake_slots: 2,
        retain: isl(&[4]),
    };
    let m = a.merge(b);
    assert_eq!(m.deadline, w(15, 20));
    assert_eq!(m.wakes, isl(&[0, 3]));
    assert_eq!(m.latency_us, 500);
    assert_eq!(m.holds, isl(&[1]));
    assert_eq!(m.retain, isl(&[2, 4]));
    assert_eq!(m.wake_slots, 3);
    let c = QuietStatement {
        deadline: w(25, 30),
        ..b
    };
    assert_eq!(a.merge(c).deadline, w(10, 20));
    assert_eq!(a.merge(QuietStatement::IDLE), a);
    assert_eq!(QuietStatement::IDLE.merge(a), a);
}

// ── Validation: one refusal per rule ───────────────────────────────────────

fn refused(clocks: &[Clock], states: &[SleepState]) -> LadderError {
    let l = Ladder {
        clocks,
        states,
        ..MCU
    };
    validate(&l).unwrap_err()
}

fn with_state(i: usize, f: impl FnOnce(&mut SleepState)) -> [SleepState; 4] {
    let mut s = MCU_STATES;
    f(&mut s[i]);
    s
}

#[test]
fn ladder_wide_counts_are_held() {
    let e = |l: Ladder<'_>| validate(&l).unwrap_err().why;
    assert_eq!(e(Ladder { islands: 0, ..MCU }), Why::IslandCount);
    assert_eq!(e(Ladder { islands: 65, ..MCU }), Why::IslandCount);
    assert_eq!(e(Ladder { states: &[], ..MCU }), Why::StateCount);
    let many = [MCU_STATES[0]; MAX_SLEEP_STATES + 1];
    assert_eq!(
        e(Ladder {
            states: &many,
            ..MCU
        }),
        Why::StateCount
    );
    let clocks = [MCU_CLOCKS[0]; MAX_CLOCKS + 1];
    assert_eq!(
        e(Ladder {
            clocks: &clocks,
            ..MCU
        }),
        Why::ClockCount
    );
    assert_eq!(
        e(Ladder {
            wake_kinds: 0,
            ..MCU
        }),
        Why::WakeKinds
    );
    assert_eq!(
        e(Ladder {
            wake_kinds: 0x80,
            ..MCU
        }),
        Why::WakeKinds
    );
    assert_eq!(
        e(Ladder {
            wait_set_max: Some(0),
            ..MCU
        }),
        Why::WaitSetMax
    );
}

#[test]
fn clocks_are_held() {
    let mut c = MCU_CLOCKS;
    c[1].island = 9;
    let e = refused(&c, &MCU_STATES);
    assert_eq!(
        (e.at, e.field, e.why),
        (At::Clock(1), Field::Island, Why::UnknownIsland)
    );
    let mut c = MCU_CLOCKS;
    c[0].resolution_us = 0;
    assert_eq!(refused(&c, &MCU_STATES).why, Why::Zero);
    let mut c = MCU_CLOCKS;
    c[0].alarm_step_us = 0;
    assert_eq!(refused(&c, &MCU_STATES).field, Field::AlarmStep);
    let mut c = MCU_CLOCKS;
    c[1].alarm_max_us = 999;
    assert_eq!(refused(&c, &MCU_STATES).why, Why::AlarmMaxUnderStep);
    let mut c = MCU_CLOCKS;
    c[1].drift_ppm = 1_000_001;
    assert_eq!(refused(&c, &MCU_STATES).why, Why::Drift);
}

#[test]
fn states_are_held() {
    let e = |s: [SleepState; 4]| {
        let e = refused(&MCU_CLOCKS, &s);
        (e.at, e.field, e.why)
    };
    assert_eq!(
        e(with_state(1, |s| s.stops = isl(&[PERI, USB, 9]))),
        (At::State(1), Field::Stops, Why::UnknownIsland)
    );
    assert_eq!(
        e(with_state(1, |s| s.wakes_from = isl(&[SIO, TIMER, GPIO, AON, PERI]))),
        (At::State(1), Field::WakesFrom, Why::StopsAWake)
    );
    assert_eq!(
        e(with_state(3, |s| s.retains = isl(&[SRAM0, OSC]))),
        (At::State(3), Field::Retains, Why::RetainsAStopped)
    );
    assert_eq!(
        e(with_state(2, |s| s.retains = isl(&[SRAM0]))),
        (At::State(2), Field::Retains, Why::RetainsWithoutReboot)
    );
    assert_eq!(
        e(with_state(1, |s| s.clock = Some(2))),
        (At::State(1), Field::Clock, Why::UnknownClock)
    );
    assert_eq!(
        e(with_state(2, |s| s.clock = Some(0))),
        (At::State(2), Field::Clock, Why::ClockStopped)
    );
    assert_eq!(
        e(with_state(1, |s| s.wakes_from = isl(&[SIO, GPIO, AON]))),
        (At::State(1), Field::Clock, Why::ClockCannotWake)
    );
    assert_eq!(
        e(with_state(3, |s| {
            s.clock = None;
            s.wakes_from = Islands::NONE;
        })),
        (At::State(3), Field::WakesFrom, Why::NeverEnds)
    );
    assert_eq!(
        e(with_state(0, |s| s.resume = Resume::Reentry)),
        (At::State(0), Field::Resume, Why::FirstNotInPlace)
    );
    assert_eq!(
        e(with_state(0, |s| s.break_even_us = 1)),
        (At::State(0), Field::BreakEven, Why::FirstBreakEven)
    );
}

#[test]
fn deeper_states_stop_more_wake_from_less_and_pay_back_later() {
    let e = |s: [SleepState; 4]| {
        let e = refused(&MCU_CLOCKS, &s);
        (e.at, e.field, e.why)
    };
    assert_eq!(
        e(with_state(2, |s| s.stops = isl(&[SIO, TIMER, PERI, OSC]))),
        (At::State(2), Field::Stops, Why::OutOfOrder)
    );
    assert_eq!(
        e(with_state(3, |s| s.wakes_from = isl(&[GPIO, AON, SRAM0]))),
        (At::State(3), Field::WakesFrom, Why::OutOfOrder)
    );
    assert_eq!(
        e(with_state(2, |s| s.break_even_us = 40)),
        (At::State(2), Field::BreakEven, Why::OutOfOrder)
    );
}

// ── Gates: islands a state stops unless held ───────────────────────────────

/// The MCU ladder with `sleep` gating the USB clock instead of stopping it.
fn gated_mcu() -> [SleepState; 4] {
    let mut s = MCU_STATES;
    s[1].stops = isl(&[PERI]);
    s[1].gates = isl(&[USB]);
    s[1].wakes_from = isl(&[SIO, TIMER, USB, GPIO, AON]);
    s
}

#[test]
fn a_held_gate_leaves_the_state_open_and_running() {
    let states = gated_mcu();
    let l = Ladder {
        states: &states,
        ..MCU
    };
    assert_eq!(validate(&l), Ok(()));
    // The USB clock held: `stops` would refuse sleep, a gate does not; it
    // stays running, and its wake can end the stay.
    let q = QuietStatement {
        holds: isl(&[USB]),
        ..stmt(by(NOW, 1_000), isl(&[USB]), UNBOUNDED_US)
    };
    let sel = select(&l, &q, Scope::Chip, NOW, NOW);
    assert_eq!(sel.state, 1);
    assert_eq!(sel.gated, Islands::NONE);
    // Nothing holds it: gated for the stay.
    let q = stmt(by(NOW, 1_000), Islands::NONE, UNBOUNDED_US);
    let sel = select(&l, &q, Scope::Chip, NOW, NOW);
    assert_eq!(sel.state, 1);
    assert_eq!(sel.gated, isl(&[USB]));
}

#[test]
fn an_unheld_gate_ends_nothing() {
    let states = gated_mcu();
    let l = Ladder {
        states: &states,
        ..MCU
    };
    // A wake armed on the USB island with the island unheld: the gate would
    // stop it, so sleep is no candidate and the core stays in state 0.
    let q = stmt(by(NOW, 1_000), isl(&[USB]), UNBOUNDED_US);
    assert_eq!(select(&l, &q, Scope::Chip, NOW, NOW).state, 0);
}

// ── Owned deadlines: work that stops with its island ───────────────────────

const fn owned(needs: Islands, at: u64) -> QuietStatement {
    QuietStatement::owned_by(
        needs,
        Window {
            earliest: at,
            latest: at,
        },
    )
}

#[test]
fn an_owned_deadline_lapses_in_a_state_that_stops_its_island() {
    // A watchdog fed from PERI every 4 s: owed in state 0, lapsed in sleep
    // and dormant, which stop PERI. Long idle reaches dormant.
    let q = stmt(None, Islands::NONE, UNBOUNDED_US).merge(owned(isl(&[PERI]), NOW + 4_000_000));
    let later = NOW + 10_000;
    let sel = select(&MCU, &q, Scope::Chip, later, NOW);
    assert_eq!(sel.state, 2, "dormant once its break-even has passed");
    // At the start of the quiet: state 0 owes the watchdog, but the next
    // state down is reached sooner, so the wake is the step-down.
    let sel = select(&MCU, &q, Scope::Chip, NOW, NOW);
    assert_eq!(sel.state, 0);
    assert_eq!(sel.wake_at, Some(NOW + 50));
}

#[test]
fn an_owned_deadline_binds_where_its_island_runs() {
    // Owed by AON, which every state but the reboot state runs: dormant
    // takes it as a deadline.
    let q = stmt(None, Islands::NONE, UNBOUNDED_US).merge(owned(isl(&[AON]), NOW + 60_000_000));
    let sel = select(&MCU, &q, Scope::Chip, NOW, NOW);
    assert_eq!(sel.state, 2);
    assert!(sel.wake_at.is_some_and(|w| w < NOW + 60_000_000));
}

#[test]
fn owned_deadlines_merge_by_their_islands_and_spill_whole() {
    let w = |t| Window {
        earliest: t,
        latest: t,
    };
    let m = owned(isl(&[PERI]), 30).merge(owned(isl(&[PERI]), 20));
    assert_eq!(m.owned[0].map(|o| o.window), Some(w(20)));
    assert!(m.owned[1].is_none());
    // More island sets than slots: the one left over is owed everywhere.
    let mut q = QuietStatement::IDLE;
    for (i, t) in [10u64, 20, 30, 40, 5].into_iter().enumerate() {
        q = q.merge(owned(isl(&[i]), t));
    }
    assert_eq!(q.deadline, Some(w(5)));
    assert!(q.owned.iter().all(Option::is_some));
    assert_eq!(q.window_in(Islands::NONE), Some(w(5)));
    assert_eq!(q.window_in(Islands::ALL), Some(w(5)));
}

#[test]
fn gates_loses_state_and_calibration_are_held() {
    let e = |s: [SleepState; 4]| {
        let e = refused(&MCU_CLOCKS, &s);
        (e.at, e.field, e.why)
    };
    assert_eq!(
        e(with_state(1, |s| s.gates = isl(&[PERI]))),
        (At::State(1), Field::Gates, Why::GatesAStopped)
    );
    assert_eq!(
        e(with_state(1, |s| s.gates = isl(&[TIMER]))),
        (At::State(1), Field::Gates, Why::GatesItsClock)
    );
    // Gating the USB clock in sleep, then dormant stopping less of what
    // sleep stops or gates, is out of order.
    let mut s = gated_mcu();
    s[2].stops = isl(&[SIO, TIMER, PERI, OSC]);
    assert_eq!(e(s), (At::State(2), Field::Gates, Why::OutOfOrder));
    let mut c = MCU_CLOCKS;
    c[1].calibrated_ppm = Some(50_000);
    assert_eq!(refused(&c, &MCU_STATES).why, Why::CalibratedNoBetter);
    c[1].calibrated_ppm = Some(100);
    let l = Ladder { clocks: &c, ..MCU };
    assert_eq!(validate(&l), Ok(()));
    let l = Ladder {
        loses_state: isl(&[9]),
        ..MCU
    };
    assert_eq!(validate(&l).unwrap_err().field, Field::LosesState);
}

#[test]
fn a_class_the_map_does_not_name_has_no_block() {
    let classes = ["gpio", "console.usb"];
    let blocks = [
        Block {
            needs: Islands::NONE,
            wakes: isl(&[GPIO]),
            period_us: 0,
            follows: Islands::NONE,
            min_hz: 0,
        },
        Block {
            needs: isl(&[USB, OSC]),
            wakes: isl(&[USB]),
            period_us: 8000,
            follows: Islands::NONE,
            min_hz: 0,
        },
    ];
    assert_eq!(
        block_of(&classes, &blocks, "gpio").map(|b| b.wakes),
        Some(isl(&[GPIO]))
    );
    assert_eq!(
        block_of(&classes, &blocks, "console.usb").map(|b| b.needs),
        Some(isl(&[USB, OSC]))
    );
    assert_eq!(block_of(&classes, &blocks, "uart"), None);
    assert!(SERVICES.contains(&"console.usb"));
}

// ── Wake slots ──────────────────────────────────────────────────────────────

#[test]
fn a_state_with_too_few_wake_slots_is_no_candidate() {
    let mut states = MCU_STATES;
    states[2].wake_slots = Some(1);
    let l = Ladder {
        states: &states,
        ..MCU
    };
    let mut q = stmt(by(NOW, 10_000_000), isl(&[GPIO]), UNBOUNDED_US);
    q.wake_slots = 1;
    assert_eq!(select(&l, &q, Scope::Chip, NOW, NOW).state, 2);
    q.wake_slots = 2;
    assert_eq!(select(&l, &q, Scope::Chip, NOW, NOW).state, 1);
}

// ── Memory facts ────────────────────────────────────────────────────────────

const SRAM_LO: Memory = Memory {
    island: SRAM0 as u8,
    base: 0x2000_0000,
    len: 0x4_0000,
};

#[test]
fn memory_facts_are_disjoint_known_and_retained() {
    assert_eq!(validate_memory(&MCU, &[SRAM_LO]), Ok(()));
    let overlap = Memory {
        base: 0x2003_0000,
        ..SRAM_LO
    };
    assert_eq!(
        validate_memory(&MCU, &[SRAM_LO, overlap]),
        Err(MemoryError::Overlap(0, 1))
    );
    let unknown = Memory {
        island: 40,
        base: 0x3000_0000,
        ..SRAM_LO
    };
    assert_eq!(
        validate_memory(&MCU, &[unknown]),
        Err(MemoryError::UnknownIsland(0))
    );
    // CORE_DOMAIN is an island, but no reboot state retains it.
    let kept_by_none = Memory {
        island: CORE_DOMAIN as u8,
        base: 0x3000_0000,
        ..SRAM_LO
    };
    assert_eq!(
        validate_memory(&MCU, &[SRAM_LO, kept_by_none]),
        Err(MemoryError::NotRetained(1))
    );
    let empty = Memory { len: 0, ..SRAM_LO };
    assert_eq!(validate_memory(&MCU, &[empty]), Err(MemoryError::Empty(0)));
}

#[test]
fn a_range_occupies_the_islands_it_touches() {
    let hi = Memory {
        island: CORE_DOMAIN as u8,
        base: 0x2004_0000,
        len: 0x4_2000,
    };
    let m = [SRAM_LO, hi];
    assert_eq!(islands_of(&m, 0x2001_0000, 0x1000), isl(&[SRAM0]));
    assert_eq!(
        islands_of(&m, 0x2003_F000, 0x2000),
        isl(&[SRAM0, CORE_DOMAIN])
    );
    assert_eq!(islands_of(&m, 0x2001_0000, 0), Islands::NONE);
}
