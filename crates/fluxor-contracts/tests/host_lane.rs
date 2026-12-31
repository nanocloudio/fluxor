//! The host lane's messages and ring header: their bytes, locked. Every host
//! implements these; a change here is a change every host's binding sees.

use fluxor_contracts::channel_table::Entry;
use fluxor_contracts::host_lane::call::{CallHead, Caller, Span, CALL_HDR};
use fluxor_contracts::host_lane::link::{
    self, refused, Filled, Free, OwnerFact, Peer, Picture, Refused,
};
use fluxor_contracts::host_lane::note::{self, Note};
use fluxor_contracts::host_lane::{
    dir, gate, handles, lane, owner_event, parse_slot_gen, ring, slot_gen, wants, Accept, Gate,
    Hello, ItemMsg, LaneEntry, LaneMsg, OwnerEvent, Resume, Resumed, ACCEPT, GATE, HELLO, KEEP,
    LANE, LETGO, OWNER_EVENT, OWNER_RELEASED, PACKET_MAX, RELEASED, RESUME,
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
            k::OWNER_EVENT,
            k::LANE,
            k::LANE_RING,
            k::GATE,
            k::OWNER_RELEASED,
            k::END,
            k::SETTLE,
            k::EXIT,
            k::READY,
            k::METRICS,
            k::KEEP,
            k::LETGO,
            k::RESUME,
            k::RESUMED,
        ],
        [1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22]
    );
    assert_eq!((wants::LANES, wants::ENDS), (1, 4));
    assert_eq!((owner_event::READY, owner_event::FAILED), (1, 2));
    assert_eq!(
        (link::OWNER, link::OWNER_GONE, link::OWNER_HANDLES_MAX),
        (1, 2, 1)
    );
    assert_eq!((link::PEER, link::PEER_HANDLES, link::PEERS_MAX), (3, 1, 8));
    assert_eq!(
        (link::PICTURE, link::FILLED, link::FREE, link::REFUSED),
        (4, 5, 6, 7)
    );
    assert_eq!((link::PICTURE_HANDLES, link::PICTURES_MAX), (1, 3));
    assert_eq!(
        [
            refused::OTHER_DEVICE,
            refused::CANNOT_SHARE,
            refused::SHAPE,
            refused::PIXELS
        ],
        [1, 2, 3, 4]
    );
    assert_eq!((lane::ADD, lane::DEL, lane::DRAIN), (1, 2, 3));
    assert_eq!((dir::DOWN, dir::UP, dir::BOTH), (1, 2, 3));
    assert_eq!((gate::PORT, gate::LANE, gate::OPEN), (0, 1, 1));
    assert_eq!((handles::MAX, handles::LANE_ADD, PACKET_MAX), (64, 2, 4096));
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
        wants: wants::ENDS,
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
    want.extend_from_slice(&[4, 1, 0x06, 0x05, 1]);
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
fn owner_event_bytes_are_locked() {
    let e = OwnerEvent {
        slot: 0x0102,
        generation: 0x0304_0506,
        event: owner_event::FAILED,
        rc: -12,
    };
    let want = vec![
        OWNER_EVENT,
        0x02,
        0x01,
        0x06,
        0x05,
        0x04,
        0x03,
        2,
        0xF4,
        0xFF,
        0xFF,
        0xFF,
    ];
    assert_eq!(e.encode().to_vec(), want);
    assert_eq!(OwnerEvent::parse(&want), Some(e));
    let mut ready_with_code = want.clone();
    ready_with_code[7] = owner_event::READY;
    assert_eq!(OwnerEvent::parse(&ready_with_code), None);
    let mut failed_without = want.clone();
    failed_without[8..].fill(0);
    assert_eq!(OwnerEvent::parse(&failed_without), None);
    assert_eq!(OwnerEvent::parse(&want[..11]), None);
}

#[test]
fn call_head_bytes_are_locked() {
    let head = CallHead {
        call: 7,
        contract: 0x0017,
        opcode: 0x1700,
        handle: -1,
        caller: Caller {
            slot: 3,
            generation: 4,
            owner_uid: [0; 16],
            authority_uid: [0; 16],
        },
        admitted: Some((0x0102, 0x0304_0506)),
    };
    let mut rec = Vec::new();
    head.encode(&[9, 9], 0, &[], &mut rec);
    assert_eq!(CALL_HDR, 64);
    assert_eq!(&rec[56..64], &[0x02, 0x01, 1, 0, 0x06, 0x05, 0x04, 0x03]);
    let c = CallHead::parse(&rec, Span::None).unwrap();
    assert_eq!(c.head, head);
    let none = CallHead {
        admitted: None,
        ..head
    };
    none.encode(&[9, 9], 0, &[], &mut rec);
    assert_eq!(&rec[56..64], &[0; 8]);
    assert_eq!(
        CallHead::parse(&rec, Span::None).unwrap().head.admitted,
        None
    );
    rec[58] = 2;
    assert_eq!(
        CallHead::parse(&rec, Span::None),
        None,
        "an unknown admitted word"
    );
}

#[test]
fn link_owner_bytes_are_locked() {
    let f = OwnerFact {
        slot: 0x0102,
        generation: 0x0304_0506,
        owner_uid: [0x77; 16],
        process: 0x0A0B_0C0D,
    };
    let mut want = vec![link::OWNER, 0x02, 0x01, 0x06, 0x05, 0x04, 0x03];
    want.extend_from_slice(&[0x77; 16]);
    want.extend_from_slice(&[0x0D, 0x0C, 0x0B, 0x0A]);
    assert_eq!(f.encode().to_vec(), want);
    assert_eq!(OwnerFact::parse(&want), Some(f));
    let mut none = want.clone();
    none[23..27].fill(0);
    assert_eq!(OwnerFact::parse(&none), None, "a fact names a process");
    assert_eq!(
        link::owner_gone(0x0102, 0x0304_0506),
        [link::OWNER_GONE, 0x02, 0x01, 0x06, 0x05, 0x04, 0x03]
    );
    assert_eq!(
        link::parse_owner_gone(&link::owner_gone(1, 2)),
        Some((1, 2))
    );
}

/// The spawner's `PEER` on a provider's link channel: which peer, the link
/// end its one handle.
#[test]
fn link_peer_bytes_are_locked() {
    assert_eq!(Peer { at: 5 }.encode(), [0x03, 0x05]);
    assert_eq!(Peer::parse(&[0x03, 0x07]), Some(Peer { at: 7 }));
    assert_eq!(Peer::parse(&[0x03, 0x08]), None, "a place past the list");
    for p in [&[0x03][..], &[0x03, 0, 0], &[link::OWNER, 0], &[]] {
        assert_eq!(Peer::parse(p), None, "{p:?}");
    }
}

/// The messages of a link that carries pictures: each names one of the
/// link's slots, and one cut short, longer, of another kind, of a slot the
/// link lacks or with a reserved byte set is none.
#[test]
fn link_picture_bytes_are_locked() {
    fn refuses<T: PartialEq + std::fmt::Debug>(want: &[u8], parse: fn(&[u8]) -> Option<T>) {
        assert!(parse(want).is_some());
        assert_eq!(parse(&want[..want.len() - 1]), None, "cut short");
        assert_eq!(parse(&[want, &[0]].concat()), None, "longer");
        let mut kind = want.to_vec();
        kind[0] ^= 0x10;
        assert_eq!(parse(&kind), None, "another kind");
        let mut slot = want.to_vec();
        slot[1] = 3;
        assert_eq!(parse(&slot), None, "a fourth slot");
    }
    let picture = Picture {
        slot: 2,
        width: 0x0102_0304,
        height: 0x0506_0708,
        format: 0x090A_0B0C,
        bytes: 0x1112_1314_1516_1718,
        device: [0x77; 16],
        driver: [0x88; 16],
    };
    let mut want = vec![0x04, 2, 0, 0, 4, 3, 2, 1, 8, 7, 6, 5, 0x0C, 0x0B, 0x0A, 9];
    want.extend_from_slice(&[0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11]);
    want.extend_from_slice(&[0x77; 16]);
    want.extend_from_slice(&[0x88; 16]);
    assert_eq!(want.len(), 56);
    assert_eq!(picture.encode().to_vec(), want);
    assert_eq!(Picture::parse(&want), Some(picture));
    refuses(&want, Picture::parse);

    let filled = Filled {
        slot: 1,
        lease: 0x0102_0304_0506_0708,
    };
    let lease = [0x05, 1, 0, 0, 8, 7, 6, 5, 4, 3, 2, 1];
    assert_eq!(filled.encode(), lease);
    assert_eq!(Filled::parse(&lease), Some(filled));
    refuses(&lease, Filled::parse);

    assert_eq!(Free { slot: 2 }.encode(), [0x06, 2]);
    assert_eq!(Free::parse(&[0x06, 2]), Some(Free { slot: 2 }));
    refuses(&[0x06, 2], Free::parse);

    let shape = Refused {
        slot: 0,
        why: refused::SHAPE,
    };
    assert_eq!(shape.encode(), [0x07, 0, 3]);
    assert_eq!(Refused::parse(&[0x07, 0, 3]), Some(shape));
    refuses(&[0x07, 0, 3], Refused::parse);
    for why in [0, 5] {
        assert_eq!(Refused::parse(&[0x07, 0, why]), None, "no such reason");
    }
    for at in [2, 3] {
        let mut set = want.clone();
        set[at] = 1;
        assert_eq!(Picture::parse(&set), None, "a reserved byte");
        let mut set = lease;
        set[at] = 1;
        assert_eq!(Filled::parse(&set), None, "a reserved byte");
    }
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
    for kind in [RELEASED, OWNER_RELEASED] {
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
            ring::OFF_ROOM,
            ring::OFF_READ,
            ring::OFF_BEHIND,
            ring::OFF_ASKED,
            ring::HEADER
        ),
        (4, 8, 16, 24, 32, 36, 40, 48, 56, 64)
    );
    assert_eq!(ring::PAD, u32::MAX);
    assert_eq!(ring::footprint(0), 4);
    assert_eq!(ring::footprint(5), 12);
    assert_eq!(ring::capacity_for(10), 256);
    assert_eq!(ring::capacity_for(1000), 2008);
}

#[test]
fn the_capacity_rule_is_locked() {
    assert_eq!(ring::CAPACITY_MAX, 16 << 20);
    // The least wins below it, a want is rounded up to 4, and the most is
    // CAPACITY_MAX unless two records need more.
    assert_eq!(ring::capacity_with(10, 0), 256);
    assert_eq!(ring::capacity_with(10, 1001), 1004);
    assert_eq!(ring::capacity_with(1000, 1500), 2008);
    assert_eq!(ring::capacity_with(10, usize::MAX), 16 << 20);
    assert_eq!(
        ring::capacity_with(10 << 20, usize::MAX),
        2 * ((10 << 20) + 4)
    );
    assert!(ring::capacity_ok(10, 256));
    assert!(ring::capacity_ok(10, 16 << 20));
    assert!(!ring::capacity_ok(10, 252), "below two records");
    assert!(!ring::capacity_ok(10, 258), "not a multiple of 4");
    assert!(!ring::capacity_ok(10, (16 << 20) + 4), "beyond the most");
    assert!(ring::capacity_ok(10 << 20, 2 * ((10 << 20) + 4)));
}

#[test]
fn the_spawner_kinds_and_words_are_locked() {
    use fluxor_contracts::host_lane::spawner as s;
    assert_eq!(
        [
            s::IMAGE,
            s::SPAWN,
            s::SPAWNED,
            s::REFUSED,
            s::EXITED,
            s::SIGNAL
        ],
        [64, 65, 66, 67, 68, 69]
    );
    assert_eq!((s::signal::TERM, s::signal::KILL), (1, 2));
    assert_eq!(
        [
            s::refused::UNKNOWN,
            s::refused::TOLD,
            s::refused::ABSENT,
            s::refused::PIN,
            s::refused::IDENTITY,
            s::refused::START,
            s::refused::HANDLES,
            s::refused::PROTOCOL
        ],
        [1, 2, 3, 4, 5, 6, 7, 8]
    );
    assert_eq!((s::handles::IMAGE_MAX, s::handles::SPAWN), (1, 1));
    assert_eq!(s::RUNTIME_TOLD, &["clock_origin_us", "mailbox_bytes"]);
    assert!(s::told_admissible(""));
    assert!(s::told_admissible("clock_origin_us=5 mailbox_bytes=0:64"));
    assert!(!s::told_admissible("clock_origin_us=5 state_dir=/"));
    assert!(!s::told_admissible("module_type=x"));
    assert!(!s::told_admissible("not-a-word"));
}

#[test]
fn spawn_bytes_are_locked() {
    use fluxor_contracts::host_lane::spawner::{Spawn, SPAWN};
    let m = Spawn {
        request: 0x0102_0304,
        instance: 0x0506,
        record: [0xAB; 32],
        told: b"clock_origin_us=7".to_vec(),
    };
    let p = m.encode().unwrap();
    let mut want = vec![SPAWN, 4, 3, 2, 1, 6, 5];
    want.extend_from_slice(&[0xAB; 32]);
    want.extend_from_slice(&[17, 0]);
    want.extend_from_slice(b"clock_origin_us=7");
    assert_eq!(p, want);
    assert_eq!(Spawn::parse(&p), Some(m.clone()));
    assert_eq!(Spawn::parse(&p[..p.len() - 1]), None, "short told");
    let mut long = p.clone();
    long.push(b'x');
    assert_eq!(Spawn::parse(&long), None, "trailing bytes");
    let too_long = Spawn {
        told: vec![b'a'; PACKET_MAX],
        ..m
    };
    assert_eq!(too_long.encode(), None);
}

#[test]
fn spawner_answer_bytes_are_locked() {
    use fluxor_contracts::host_lane::spawner::{
        Exited, Refused, Signal, Spawned, EXITED, REFUSED, SIGNAL, SPAWNED,
    };
    let sp = Spawned {
        request: 1,
        child: 0x0A0B_0C0D,
        process: 0x1122_3344,
    };
    assert_eq!(
        sp.encode(),
        [SPAWNED, 1, 0, 0, 0, 0x0D, 0x0C, 0x0B, 0x0A, 0x44, 0x33, 0x22, 0x11]
    );
    assert_eq!(Spawned::parse(&sp.encode()), Some(sp));

    let r = Refused {
        request: 2,
        reason: 4,
        why: b"pin".to_vec(),
    };
    assert_eq!(r.encode(), vec![REFUSED, 2, 0, 0, 0, 4, b'p', b'i', b'n']);
    assert_eq!(Refused::parse(&r.encode()), Some(r));
    let long = Refused {
        request: 2,
        reason: 4,
        why: vec![b'x'; 2 * PACKET_MAX],
    };
    assert_eq!(long.encode().len(), PACKET_MAX, "a long reason is cut");

    let e = Exited {
        child: 3,
        status: -9,
    };
    assert_eq!(e.encode(), [EXITED, 3, 0, 0, 0, 0xF7, 0xFF, 0xFF, 0xFF]);
    assert_eq!(Exited::parse(&e.encode()), Some(e));

    let s = Signal {
        child: 5,
        signal: 2,
    };
    assert_eq!(s.encode(), [SIGNAL, 5, 0, 0, 0, 2]);
    assert_eq!(Signal::parse(&s.encode()), Some(s));
    assert_eq!(
        Signal::parse(&[SIGNAL, 5, 0, 0, 0, 3]),
        None,
        "only TERM and KILL"
    );
    assert_eq!(Signal::parse(&[SIGNAL, 5, 0, 0, 0, 0]), None);
}

#[test]
fn note_bytes_are_locked() {
    let n = Note {
        item: 0x0102_0304_0506_0708,
        taken: 0x1112_1314_1516_1718,
        owed: &[0xA1, 0xA2, 0xA3],
        kept: &[0xB1, 0xB2],
    };
    let mut b = [0u8; note::MAX];
    let len = n.encode(&mut b).expect("it fits");
    assert_eq!(
        b[..len],
        [
            8, 7, 6, 5, 4, 3, 2, 1, 0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11, 3, 0xA1, 0xA2,
            0xA3, 0xB1, 0xB2
        ]
    );
    assert_eq!(Note::parse(&b[..len]), Some(n));
    assert!(!n.is_drop());
    assert_eq!((note::HEAD, note::OWED_MAX, note::KEPT_MAX), (17, 32, 32));
    assert_eq!((note::MAX, note::ROOM), (81, 16384));
    assert_eq!(ring::NOTE, 0x8000_0000);
}

#[test]
fn a_note_holds_its_parts_at_their_bounds_and_no_longer() {
    let full = [7u8; note::OWED_MAX];
    let over = [7u8; note::OWED_MAX + 1];
    let of = |owed, kept| Note {
        item: 1,
        taken: 0,
        owed,
        kept,
    };
    let mut b = [0u8; note::MAX];
    assert_eq!(of(&full, &full).encode(&mut b), Some(note::MAX));
    assert_eq!(Note::parse(&b), Some(of(&full, &full)));
    assert_eq!(of(&over, &[]).encode(&mut b), None);
    assert_eq!(of(&[], &over).encode(&mut b), None);

    // Nothing owed and nothing kept says the item is no more.
    let len = of(&[], &[]).encode(&mut b).expect("it fits");
    assert_eq!(len, note::HEAD);
    assert!(Note::parse(&b[..len]).expect("a note").is_drop());

    // Short of its head, owing past its end, and either part too long.
    assert_eq!(Note::parse(&b[..note::HEAD - 1]), None);
    let mut p = [0u8; note::HEAD + 4];
    p[note::HEAD - 1] = 5;
    assert_eq!(Note::parse(&p), None);
    let mut p = [0u8; note::HEAD + note::OWED_MAX + 1];
    p[note::HEAD - 1] = note::OWED_MAX as u8 + 1;
    assert_eq!(Note::parse(&p), None);
    assert_eq!(Note::parse(&[0u8; note::HEAD + note::KEPT_MAX + 1]), None);
}

#[test]
fn keep_and_letgo_bytes_are_locked() {
    let m = ItemMsg {
        key: 0x21,
        item: 0x0102_0304_0506_0708,
    };
    for kind in [KEEP, LETGO] {
        let want = [kind, 0x21, 8, 7, 6, 5, 4, 3, 2, 1];
        assert_eq!(m.encode(kind), want);
        assert_eq!(ItemMsg::parse(kind, &want), Some(m));
        assert_eq!(ItemMsg::parse(kind, &want[..9]), None);
        let mut long = want.to_vec();
        long.push(0);
        assert_eq!(ItemMsg::parse(kind, &long), None);
    }
    assert_eq!(ItemMsg::parse(KEEP, &m.encode(LETGO)), None);
}

#[test]
fn resume_bytes_are_locked() {
    let r = Resume {
        key: 4,
        items: vec![
            Resumed {
                item: 0x0102,
                held: true,
                kept: vec![0xC1, 0xC2, 0xC3],
            },
            Resumed {
                item: 0x0304,
                held: false,
                kept: vec![0xD1],
            },
        ],
    };
    let want = vec![
        RESUME, 4, 2, 0x02, 0x01, 0, 0, 0, 0, 0, 0, 1, 3, 0xC1, 0xC2, 0xC3, 0x04, 0x03, 0, 0, 0, 0,
        0, 0, 0, 1, 0xD1,
    ];
    assert_eq!(r.encode(), Some(want.clone()));
    assert_eq!(Resume::parse(&want), Some(r));
    assert_eq!(Resume::parse(&want[..want.len() - 1]), None);
    let mut long = want.clone();
    long.push(0);
    assert_eq!(Resume::parse(&long), None);
    // A mark that is neither.
    let mut odd = want.clone();
    odd[11] = 2;
    assert_eq!(Resume::parse(&odd), None);
}

#[test]
fn a_resume_carries_items_up_to_its_bounds() {
    let of = |n: usize, held: bool, kept: usize| Resume {
        key: 0,
        items: vec![
            Resumed {
                item: 1,
                held,
                kept: vec![1; kept],
            };
            n
        ],
    };
    let most = of(Resume::ITEMS_MAX, false, note::KEPT_MAX);
    let p = most.encode().expect("the most there may be");
    assert!(p.len() <= PACKET_MAX);
    assert_eq!(Resume::parse(&p), Some(most));
    assert!(of(handles::MAX, true, 1).encode().is_some());

    for r in [
        of(0, false, 1),
        of(Resume::ITEMS_MAX + 1, false, 1),
        of(handles::MAX + 1, true, 1),
        of(1, false, 0),
        of(1, false, note::KEPT_MAX + 1),
    ] {
        assert_eq!(r.encode(), None);
    }
    assert_eq!(Resume::parse(&[RESUME, 0, 0]), None);
}
