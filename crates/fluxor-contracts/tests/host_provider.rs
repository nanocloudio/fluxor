//! The host-provider implementation record: its bytes, locked, and its
//! refusals.

use fluxor_contracts::host_provider::privilege;
use fluxor_contracts::host_provider::{
    decode, encode, find_in_params, overload, RecordError, Spec, MAGIC, NO_PORT, PARAMS_TAG,
};

fn spec<'a>(channels: &'a [(&'a str, u8, u8)]) -> Spec<'a> {
    Spec {
        runtime: "p",
        pin: Some([0xAB; 32]),
        overload: overload::DROP_OLDEST,
        lanes: 3,
        privileges: privilege::RAW_FRAMES | privilege::LOW_PORTS,
        serves: &[0x0102],
        channels,
        args: "a=1",
    }
}

#[test]
fn the_record_bytes_are_locked() {
    let bytes = encode(&spec(&[("X:bytes:8", 1, NO_PORT)])).unwrap();
    let mut want = Vec::new();
    want.extend_from_slice(b"FXHP");
    want.extend_from_slice(&[0x01, overload::DROP_OLDEST, 3, 1]);
    want.extend_from_slice(&[0xAB; 32]);
    want.extend_from_slice(&[1, 1, 3, 0]);
    want.extend_from_slice(&(privilege::RAW_FRAMES | privilege::LOW_PORTS).to_le_bytes());
    want.extend_from_slice(b"p");
    want.extend_from_slice(&[0x02, 0x01]);
    want.extend_from_slice(&[1, 0xFF, 9]);
    want.extend_from_slice(b"X:bytes:8");
    want.extend_from_slice(b"a=1");
    assert_eq!(bytes, want);
    assert_eq!(
        u32::from_le_bytes([want[0], want[1], want[2], want[3]]),
        MAGIC
    );
}

#[test]
fn a_record_round_trips() {
    let channels = [("A:bytes:16", 0, 0), ("B:mailbox:4", NO_PORT, 2)];
    let bytes = encode(&spec(&channels)).unwrap();
    let r = decode(&bytes).unwrap();
    assert_eq!(r.runtime, "p");
    assert_eq!(r.pin, Some([0xAB; 32]));
    assert_eq!(
        (r.overload, r.lanes, r.privileges, r.args),
        (
            overload::DROP_OLDEST,
            3,
            privilege::RAW_FRAMES | privilege::LOW_PORTS,
            "a=1"
        )
    );
    assert_eq!(r.serves().collect::<Vec<_>>(), [0x0102]);
    let got: Vec<_> = r.channels().map(|c| (c.entry, c.input, c.output)).collect();
    assert_eq!(got, channels);
    let unpinned = encode(&Spec {
        pin: None,
        ..spec(&channels)
    })
    .unwrap();
    assert_eq!(decode(&unpinned).unwrap().pin, None);
}

#[test]
fn a_record_is_refused_whole() {
    let good = encode(&spec(&[("X:bytes:8", 1, 1)])).unwrap();
    let mut bad = good.clone();
    bad[0] ^= 1;
    assert_eq!(decode(&bad), Err(RecordError::Magic));
    let mut bad = good.clone();
    bad[4] = 0x80;
    assert_eq!(decode(&bad), Err(RecordError::Field));
    let mut bad = good.clone();
    bad[5] = 9;
    assert_eq!(decode(&bad), Err(RecordError::Field));
    let mut bad = good.clone();
    bad[45] = 0x80;
    assert_eq!(
        decode(&bad),
        Err(RecordError::Field),
        "an unknown privilege"
    );
    assert_eq!(
        encode(&Spec {
            privileges: 0x8000,
            ..spec(&[("X:bytes:8", 1, 1)])
        })
        .err(),
        Some(RecordError::Field)
    );
    let mut bad = good.clone();
    bad.push(0);
    assert_eq!(decode(&bad), Err(RecordError::Trailing));
    assert_eq!(decode(&good[..good.len() - 1]), Err(RecordError::Truncated));
    assert_eq!(
        encode(&spec(&[("X:bytes:8", NO_PORT, NO_PORT)])).err(),
        Some(RecordError::Channels)
    );
    let many = [("X:bytes:8", 0u8, 0u8); 32];
    assert!(encode(&spec(&many)).is_ok(), "every port an edge can name");
    let many = [("X:bytes:8", 0u8, 0u8); 33];
    assert_eq!(encode(&spec(&many)).err(), Some(RecordError::Channels));
}

#[test]
fn the_record_is_found_after_the_basic_section() {
    let record = encode(&spec(&[("X:bytes:8", 0, 0)])).unwrap();
    // A level tag, the terminator, a certificate entry, then the record.
    let mut p = vec![0xFE, 0x01, 5, 0, 0xF5, 1, 2, 0xFF, 0x00];
    p.extend_from_slice(&[10, 0, 0, 2, 0xAA, 0xBB]);
    p.extend_from_slice(&[PARAMS_TAG, 0]);
    p.extend_from_slice(&(record.len() as u16).to_be_bytes());
    p.extend_from_slice(&record);
    assert_eq!(find_in_params(&p), Some(&record[..]));
    assert_eq!(find_in_params(&p[..9]), None);
}

#[test]
fn the_privilege_names_are_the_contracts() {
    assert_eq!(
        privilege::from_name("network_admin"),
        Some(privilege::NETWORK_ADMIN)
    );
    assert_eq!(
        privilege::from_name("raw_frames"),
        Some(privilege::RAW_FRAMES)
    );
    assert_eq!(
        privilege::from_name("low_ports"),
        Some(privilege::LOW_PORTS)
    );
    assert_eq!(privilege::from_name("input"), Some(privilege::INPUT));
    assert_eq!(privilege::from_name("display"), Some(privilege::DISPLAY));
    assert_eq!(privilege::from_name("audio"), Some(privilege::AUDIO));
    assert_eq!(privilege::from_name("mount"), Some(privilege::MOUNT));
    assert_eq!(
        privilege::from_name("file_authority"),
        Some(privilege::FILE_AUTHORITY)
    );
    assert_eq!(privilege::from_name("isolate"), Some(privilege::ISOLATE));
    assert_eq!(privilege::from_name("identity"), Some(privilege::IDENTITY));
    assert_eq!(
        (
            privilege::NETWORK_ADMIN,
            privilege::RAW_FRAMES,
            privilege::LOW_PORTS,
            privilege::INPUT,
            privilege::DISPLAY,
            privilege::AUDIO,
            privilege::MOUNT,
            privilege::FILE_AUTHORITY,
            privilege::ISOLATE,
            privilege::IDENTITY,
            privilege::KNOWN
        ),
        (1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 0x3FF),
        "the bits are locked"
    );
    assert_eq!(privilege::from_name("NETWORK_ADMIN"), None);
    assert_eq!(privilege::from_name("sys_admin"), None);
}
