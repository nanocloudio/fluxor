//! The contracts' checksum: CRC-32 (IEEE 802.3), its check value, and the
//! incremental form agreeing with the one-shot one however the data splits.

use fluxor_contracts::checksum::{crc32, Crc32};

#[test]
fn the_check_value_is_the_standard_one() {
    assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    assert_eq!(crc32(b""), 0);
}

#[test]
fn pieces_agree_with_the_whole() {
    let data: Vec<u8> = (0..300u32).map(|i| (i * 7 + 3) as u8).collect();
    for split in [0, 1, 7, 150, 299, 300] {
        let mut c = Crc32::new();
        c.update(&data[..split]);
        c.update(&data[split..]);
        assert_eq!(c.finish(), crc32(&data), "split at {split}");
    }
}
