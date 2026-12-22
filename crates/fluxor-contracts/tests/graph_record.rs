//! A composed graph's module record: the wake sources it lists beside its
//! params.

use fluxor_contracts::graph::{
    decode, encode, env_bind, name_hash, DecodeError, EncodeError, GraphSpec, ModuleRecord,
    WakeSource, WakeSources, MAX_GROUPS, MAX_WAKE_SOURCES, MODULE_FLAG_COLD, MODULE_HEAD_LEN,
};

const GPIO: WakeSource = WakeSource {
    class_hash: name_hash(b"gpio"),
    latency_us: 0,
};
const UART: WakeSource = WakeSource {
    class_hash: name_hash(b"rp_raw.uart"),
    latency_us: 2000,
};

fn one(record: ModuleRecord<'_>) -> Result<Vec<u8>, EncodeError> {
    encode(&GraphSpec {
        creator_authority: false,
        owner_uid: [0; 16],
        state_cap: 0,
        buffer_cap: 0,
        order: &[0],
        modules: &[record],
        edges: &[],
    })
}

#[test]
fn a_record_carries_its_wake_sources_before_its_params() {
    let wakes = WakeSources::from_slice(&[GPIO, UART]).unwrap();
    let params = [0xAB_u8, 0xCD, 0xEF];
    let bytes = one(ModuleRecord {
        name_hash: name_hash(b"uart_rx"),
        wakes,
        params: &params,
        ..ModuleRecord::default()
    })
    .unwrap();
    let g = decode(&bytes).unwrap();
    let m = g.modules().next().unwrap();
    assert_eq!(m.wakes.as_slice(), &[GPIO, UART]);
    assert_eq!(m.wakes.of(UART.class_hash), Some(UART));
    assert_eq!(m.wakes.of(name_hash(b"rp_raw.spi")), None);
    assert_eq!(m.params, &params);
}

#[test]
fn a_record_with_no_wake_sources_lists_none() {
    let bytes = one(ModuleRecord {
        params: &[1, 2, 3, 4],
        ..ModuleRecord::default()
    })
    .unwrap();
    let m = decode(&bytes).unwrap().modules().next().unwrap();
    assert!(m.wakes.as_slice().is_empty());
    assert_eq!(m.params, &[1, 2, 3, 4]);
}

#[test]
fn a_list_a_record_cannot_carry_is_refused() {
    let five: Vec<WakeSource> = (0..=MAX_WAKE_SOURCES as u32)
        .map(|k| WakeSource {
            class_hash: k + 1,
            latency_us: 0,
        })
        .collect();
    assert!(WakeSources::from_slice(&five).is_err());
    assert!(WakeSources::from_slice(&[GPIO, GPIO]).is_err());
    let no_class = WakeSources::from_slice(&[WakeSource {
        class_hash: 0,
        latency_us: 0,
    }])
    .unwrap();
    assert!(one(ModuleRecord {
        wakes: no_class,
        ..ModuleRecord::default()
    })
    .is_err());
}

#[test]
fn a_graph_whose_record_lists_a_class_twice_or_past_its_end_is_refused() {
    let wakes = WakeSources::from_slice(&[GPIO, UART]).unwrap();
    let good = one(ModuleRecord {
        wakes,
        ..ModuleRecord::default()
    })
    .unwrap();
    let at = good
        .windows(4)
        .position(|w| w == GPIO.class_hash.to_le_bytes())
        .unwrap()
        - MODULE_HEAD_LEN;

    let mut twice = good.clone();
    let gpio = GPIO.class_hash.to_le_bytes();
    twice[at + MODULE_HEAD_LEN + 8..at + MODULE_HEAD_LEN + 12].copy_from_slice(&gpio);
    assert!(matches!(decode(&twice), Err(DecodeError::Module { .. })));

    let mut past = good.clone();
    past[at + 7] = 3;
    assert!(matches!(decode(&past), Err(DecodeError::Module { .. })));

    let mut too_many = good;
    too_many[at + 7] = MAX_WAKE_SOURCES as u8 + 1;
    assert!(matches!(decode(&too_many), Err(DecodeError::Module { .. })));
}

#[test]
fn binding_the_environment_keeps_the_wake_sources() {
    let wakes = WakeSources::from_slice(&[UART]).unwrap();
    let params = [9_u8, 8, 7, 6];
    let src = one(ModuleRecord {
        wakes,
        params: &params,
        ..ModuleRecord::default()
    })
    .unwrap();
    let mut out = vec![0; src.len() + 64];
    let n = env_bind::bind(&src, &mut out, |_| None).unwrap();
    let m = decode(&out[..n]).unwrap().modules().next().unwrap();
    assert_eq!(m.wakes.as_slice(), &[UART]);
    assert_eq!(m.params, &params);
}

// ── Residency groups ────────────────────────────────────────────────────────

fn graph_of(records: &[ModuleRecord<'_>]) -> Result<Vec<u8>, EncodeError> {
    let order: Vec<u16> = (0..records.len() as u16).collect();
    encode(&GraphSpec {
        creator_authority: false,
        owner_uid: [0; 16],
        state_cap: 0,
        buffer_cap: 0,
        order: &order,
        modules: records,
        edges: &[],
    })
}

#[test]
fn a_record_carries_its_group_retention_and_resume_after() {
    let sensing = ModuleRecord {
        name_hash: name_hash(b"adc"),
        group: 1,
        cold: true,
        resume_after: 0b1,
        min_clock_hz: 48_000_000,
        params: &[7],
        ..ModuleRecord::default()
    };
    let base = ModuleRecord {
        name_hash: name_hash(b"debug"),
        ..ModuleRecord::default()
    };
    let bytes = graph_of(&[base, sensing]).unwrap();
    let g = decode(&bytes).unwrap();
    let m: Vec<_> = g.modules().collect();
    assert_eq!((m[0].group, m[0].cold, m[0].resume_after), (0, false, 0));
    assert_eq!((m[1].group, m[1].cold, m[1].resume_after), (1, true, 0b1));
    assert_eq!(m[1].params, &[7]);
    assert_eq!((m[0].min_clock_hz, m[1].min_clock_hz), (0, 48_000_000));
    // Head bytes 28..36: group, resume_after, two zero bytes, min_clock_hz.
    let at = bytes
        .windows(4)
        .position(|w| w == name_hash(b"adc").to_le_bytes())
        .unwrap()
        - 8;
    let mut head = vec![1, 1, 0, 0];
    head.extend_from_slice(&48_000_000u32.to_le_bytes());
    assert_eq!(&bytes[at + 28..at + MODULE_HEAD_LEN], head.as_slice());
    assert_ne!(bytes[at + 4] & MODULE_FLAG_COLD, 0);
}

#[test]
fn groups_the_records_cannot_carry_are_refused() {
    let m = |group: u8, cold: bool, resume_after: u8| ModuleRecord {
        group,
        cold,
        resume_after,
        ..ModuleRecord::default()
    };
    // A group past MAX_GROUPS, or one that resumes after itself.
    assert!(graph_of(&[m(MAX_GROUPS as u8, false, 0)]).is_err());
    assert!(graph_of(&[m(1, false, 0b10)]).is_err());
    // Two modules of one group that disagree.
    assert!(graph_of(&[m(1, false, 0), m(1, true, 0)]).is_err());
    assert!(graph_of(&[m(1, false, 0), m(1, false, 0b1), m(0, false, 0)]).is_err());
    // A cycle, and a wait on a group no module is in.
    assert!(graph_of(&[m(1, false, 0b100), m(2, false, 0b10)]).is_err());
    assert!(graph_of(&[m(1, false, 0b1000)]).is_err());
    // A chain is a DAG.
    assert!(graph_of(&[m(0, false, 0), m(1, true, 0b1), m(2, true, 0b11)]).is_ok());

    // The decoder holds the same rules over the bytes.
    let good = graph_of(&[m(1, false, 0), m(2, false, 0b10)]).unwrap();
    let first = good
        .windows(4)
        .position(|w| w == (MODULE_HEAD_LEN as u32).to_le_bytes())
        .unwrap();
    let mut cycle = good.clone();
    cycle[first + 29] = 0b100;
    assert!(matches!(decode(&cycle), Err(DecodeError::Module { .. })));
    let mut pad = good;
    pad[first + 30] = 1;
    assert!(matches!(decode(&pad), Err(DecodeError::Reserved { .. })));
}

#[test]
fn a_fixed_clock_need_round_trips() {
    let pio = ModuleRecord {
        name_hash: name_hash(b"pio"),
        min_clock_hz: fluxor_contracts::graph::CLOCK_FIXED,
        ..ModuleRecord::default()
    };
    let bytes = graph_of(&[pio]).unwrap();
    let m = decode(&bytes).unwrap().modules().next().unwrap();
    assert_eq!(m.min_clock_hz, u32::MAX);
}
