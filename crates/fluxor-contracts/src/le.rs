//! Little-endian integers at byte offsets of a record, for every format in
//! this crate.
//!
//! `read_*` reads a field of a blob the decoder has bounded already: bytes
//! past the end read as zero, so no read can panic (a module links these).
//! `*_at` answers `None` when the field runs past the end.

/// The `N` bytes at `at`, zeros past the end.
fn field<const N: usize>(b: &[u8], at: usize) -> [u8; N] {
    let mut out = [0u8; N];
    for (o, v) in out.iter_mut().zip(b.iter().skip(at)) {
        *o = *v;
    }
    out
}

pub(crate) fn read_u16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(field(b, at))
}

pub(crate) fn read_u32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(field(b, at))
}

pub(crate) fn read_u64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(field(b, at))
}

pub(crate) fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}
