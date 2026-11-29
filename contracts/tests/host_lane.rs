//! The host lane's messages and ring header: their bytes, locked. Every host
//! implements these; a change here is a change every host's binding sees.

use fluxor_contracts::channel_table::Entry;
use fluxor_contracts::host_lane::{
    dir, gate, handles, lane, parse_slot_gen, ring, slot_gen, wants, Accept, Gate, Hello,
    LaneEntry, LaneMsg, OwnerFact, ACCEPT, GATE, HELLO, LANE, OWNER, OWNER_GONE, OWNER_RELEASED,
    PACKET_MAX, RELEASED,
};

#[test]
fn the_kinds_are_locked() {
    use fluxor_contracts::host_lane as k;
    assert_eq!(
        [
            k::HELLO,
            k::ACCEPT,
            k::REFUSE,
            k::RING,
            k::STOP,
            k::RELEASED,
            k::UNABLE,
            k::OWNER,
            k::OWNER_GONE,
            k::LANE,
            k::LANE_RING,
            k::GATE,
            k::OWNER_RELEASED,
            k::END,
            k::SETTLE,
            k::EXIT,
        ],
        [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]
    );
    assert_eq!((wants::LANES, wants::OWNERS, wants::ENDS), (1, 2, 4));
    assert_eq!((lane::ADD, lane::DEL, lane::DRAIN), (1, 2, 3));
    assert_eq!((dir::DOWN, dir::UP, dir::BOTH), (1, 2, 3));
    assert_eq!((gate::PORT, gate::LANE, gate::OPEN), (0, 1, 1));
    assert_eq!(
        (
            handles::MAX,
            handles::OWNER_MAX,
            handles::LANE_ADD,
            PACKET_MAX
        ),
        (64, 1, 2, 4096)
    );
}

#[test]
fn hello_bytes_are_locked() {
    let mut e = Entry::EMPTY;
    e.content_type[..3].copy_from_slice(b"Raw");
    e.ct_len = 3;
    e.framing = 2;
    e.len_off = 1;
    e.len_width = 2;
    e.len_add = 0x0102_0304;
    e.max_record = 0x0A0B_0C0D;
    let h = Hello {
        digest: [0x11; 32],
        incarnation: [0x22; 16],
        wants: wants::OWNERS,
        contracts: vec![0x0506],
        table: vec![LaneEntry {
            entry: e,
            dirs: dir::BOTH,
        }],
    };
    let mut want = vec![HELLO];
    want.extend_from_slice(b"FXLN");
    want.extend_from_slice(&[0x11; 32]);
    want.extend_from_slice(&[0x22; 16]);
    want.extend_from_slice(&[2, 1, 0x06, 0x05, 1]);
    want.extend_from_slice(&[3, b'R', b'a', b'w', 2, 1, 2]);
    want.extend_from_slice(&[0x04, 0x03, 0x02, 0x01, 0x0D, 0x0C, 0x0B, 0x0A, 3]);
    assert_eq!(h.encode(), want);
    assert_eq!(Hello::parse(&want), Some(h));
    assert_eq!(Hello::parse(&want[..want.len() - 1]), None);
    let mut trailing = want.clone();
    trailing.push(0);
    assert_eq!(Hello::parse(&trailing), None);
}

#[test]
fn accept_bytes_are_locked() {
    let a = Accept {
        rings: vec![(0, dir::DOWN), (0, dir::UP), (2, dir::UP)],
        lanes: 0x0102,
    };
    let want = vec![ACCEPT, 3, 0, 1, 0, 2, 2, 2, 0x02, 0x01];
    assert_eq!(a.encode(), Some(want.clone()));
    assert_eq!(Accept::parse(&want), Some(a));
    assert_eq!(Accept::parse(&want[..want.len() - 1]), None);
    let too_many = Accept {
        rings: vec![(0, dir::DOWN); handles::MAX + 1],
        lanes: 0,
    };
    assert_eq!(too_many.encode(), None);
}

#[test]
fn owner_bytes_are_locked() {
    let f = OwnerFact {
        slot: 0x0102,
        generation: 0x0304_0506,
        owner_uid: [0x77; 16],
        process: 0x0A0B_0C0D,
    };
    let mut want = vec![OWNER, 0x02, 0x01, 0x06, 0x05, 0x04, 0x03];
    want.extend_from_slice(&[0x77; 16]);
    want.extend_from_slice(&[0x0D, 0x0C, 0x0B, 0x0A]);
    assert_eq!(f.encode().to_vec(), want);
    assert_eq!(OwnerFact::parse(&want), Some(f));
    let mut none = want.clone();
    none[23..27].fill(0);
    assert_eq!(OwnerFact::parse(&none), None, "a fact names a process");
}

#[test]
fn lane_bytes_are_locked() {
    let m = LaneMsg {
        op: lane::ADD,
        key: 9,
        owner_slot: 0x0102,
        owner_generation: 0x0304_0506,
        max_record: 0x0A0B_0C0D,
    };
    let want = vec![
        LANE, 1, 9, 0x02, 0x01, 0x06, 0x05, 0x04, 0x03, 0x0D, 0x0C, 0x0B, 0x0A,
    ];
    assert_eq!(m.encode().to_vec(), want);
    assert_eq!(LaneMsg::parse(&want), Some(m));
}

#[test]
fn gate_bytes_are_locked() {
    let g = Gate {
        on: gate::LANE,
        index: 4,
        owner_slot: 0x0102,
        owner_generation: 0x0304_0506,
        flags: gate::OPEN,
        grants: vec![0xAA, 0xBB],
    };
    let want = vec![
        GATE, 1, 4, 0x02, 0x01, 0x06, 0x05, 0x04, 0x03, 1, 0xAA, 0xBB,
    ];
    assert_eq!(g.encode(), Some(want.clone()));
    assert_eq!(Gate::parse(&want), Some(g));
    let mut unknown_flag = want.clone();
    unknown_flag[9] = 2;
    assert_eq!(Gate::parse(&unknown_flag), None);
}

#[test]
fn slot_generation_bytes_are_locked() {
    for kind in [RELEASED, OWNER_GONE, OWNER_RELEASED] {
        let want = [kind, 0x02, 0x01, 0x06, 0x05, 0x04, 0x03];
        assert_eq!(slot_gen(kind, 0x0102, 0x0304_0506), want);
        assert_eq!(parse_slot_gen(kind, &want), Some((0x0102, 0x0304_0506)));
        assert_eq!(parse_slot_gen(kind, &want[..6]), None);
    }
}

#[test]
fn the_ring_header_is_locked() {
    assert_eq!(ring::MAGIC, *b"FXLN");
    assert_eq!(
        (
            ring::OFF_CAP,
            ring::OFF_MAX,
            ring::OFF_PROD,
            ring::OFF_CONS,
            ring::OFF_WAIT,
            ring::HEADER
        ),
        (4, 8, 16, 24, 32, 64)
    );
    assert_eq!(ring::PAD, u32::MAX);
    assert_eq!(ring::footprint(0), 4);
    assert_eq!(ring::footprint(5), 12);
    assert_eq!(ring::capacity_for(10), 256);
    assert_eq!(ring::capacity_for(1000), 2008);
}
