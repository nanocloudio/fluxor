//! Little-endian integers at byte offsets of a record.
//!
//! `*_at` answers `None` when the field runs past the end of `b`. `read_*`
//! is for a field the caller has already bounded and panics past the end,
//! as an index does. `put_*` writes a field and panics past the end, before
//! writing any of it.

pub const fn read_u16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

pub const fn read_u32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

pub const fn read_u64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes([
        b[at],
        b[at + 1],
        b[at + 2],
        b[at + 3],
        b[at + 4],
        b[at + 5],
        b[at + 6],
        b[at + 7],
    ])
}

pub const fn read_i16(b: &[u8], at: usize) -> i16 {
    read_u16(b, at) as i16
}

pub const fn read_i32(b: &[u8], at: usize) -> i32 {
    read_u32(b, at) as i32
}

pub const fn read_i64(b: &[u8], at: usize) -> i64 {
    read_u64(b, at) as i64
}

/// Whether `b` holds `n` bytes from `at`.
const fn fits(b: &[u8], at: usize, n: usize) -> bool {
    match at.checked_add(n) {
        Some(end) => end <= b.len(),
        None => false,
    }
}

pub const fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    if fits(b, at, 2) {
        Some(read_u16(b, at))
    } else {
        None
    }
}

pub const fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    if fits(b, at, 4) {
        Some(read_u32(b, at))
    } else {
        None
    }
}

pub const fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    if fits(b, at, 8) {
        Some(read_u64(b, at))
    } else {
        None
    }
}

pub const fn i16_at(b: &[u8], at: usize) -> Option<i16> {
    if fits(b, at, 2) {
        Some(read_i16(b, at))
    } else {
        None
    }
}

pub const fn i32_at(b: &[u8], at: usize) -> Option<i32> {
    if fits(b, at, 4) {
        Some(read_i32(b, at))
    } else {
        None
    }
}

pub const fn i64_at(b: &[u8], at: usize) -> Option<i64> {
    if fits(b, at, 8) {
        Some(read_i64(b, at))
    } else {
        None
    }
}

pub const fn put_u16(b: &mut [u8], at: usize, v: u16) {
    let v = v.to_le_bytes();
    b[at + 1] = v[1];
    b[at] = v[0];
}

pub const fn put_u32(b: &mut [u8], at: usize, v: u32) {
    let v = v.to_le_bytes();
    let mut i = 4;
    while i > 0 {
        i -= 1;
        b[at + i] = v[i];
    }
}

pub const fn put_u64(b: &mut [u8], at: usize, v: u64) {
    let v = v.to_le_bytes();
    let mut i = 8;
    while i > 0 {
        i -= 1;
        b[at + i] = v[i];
    }
}
