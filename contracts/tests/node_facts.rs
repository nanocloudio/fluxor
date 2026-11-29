//! The node fact files' bytes, locked: the node agent reads what the
//! runtime and its network provider write.

use fluxor_contracts::node_facts::{bound_endpoints, owner_facts, Writer, WRITER_HEAD_LEN};

#[test]
fn the_writer_head_is_locked() {
    let w = Writer {
        writer: 0x0102_0304,
        writer_start: 0x0506_0708_090A_0B0C,
    };
    let mut b = [0u8; WRITER_HEAD_LEN];
    w.write_head(owner_facts::MAGIC, &mut b);
    let mut want = b"FXOW".to_vec();
    want.extend_from_slice(&[0x04, 0x03, 0x02, 0x01]);
    want.extend_from_slice(&[0x0C, 0x0B, 0x0A, 0x09, 0x08, 0x07, 0x06, 0x05]);
    assert_eq!(b.to_vec(), want);
    assert_eq!(Writer::read_head(owner_facts::MAGIC, &b), Some(w));
    assert_eq!(Writer::read_head(bound_endpoints::MAGIC, &b), None);
    assert_eq!(owner_facts::HEAD_LEN, 16);
    assert_eq!(owner_facts::FILE_NAME, "owner_records");
}

#[test]
fn the_bound_endpoints_file_is_locked() {
    let w = Writer {
        writer: 7,
        writer_start: 9,
    };
    let r = bound_endpoints::Record {
        owner_slot: 0x0102,
        owner_generation: 0x0304_0506,
        protocol: 17,
        port: 0x0708,
    };
    let mut b = vec![0u8; bound_endpoints::HEAD_LEN + bound_endpoints::RECORD_LEN];
    bound_endpoints::write_head(&mut b, w, 1);
    r.write(&mut b[bound_endpoints::HEAD_LEN..]);
    let mut want = b"FXBE".to_vec();
    want.extend_from_slice(&[7, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0]);
    want.extend_from_slice(&[1, 0, 12, 0, 0, 0, 0, 0]);
    want.extend_from_slice(&[0x02, 0x01, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 17, 0, 0, 0]);
    assert_eq!(b, want);
    assert_eq!(bound_endpoints::read_head(&b), Some((w, 1, 12)));
    assert_eq!(bound_endpoints::Record::read(&b[24..]), Some(r));
    assert_eq!(bound_endpoints::read_head(&b[..b.len() - 1]), None);
    assert_eq!(bound_endpoints::FILE_NAME, "bound_endpoints");
}
