//! The Internet checksum (RFC 1071): a ones-complement sum of big-endian
//! 16-bit words, accumulated eight bytes at a time. Every checksum this
//! module computes or verifies — IPv4 header, TCP, UDP, ICMP, the IPv6
//! transport pseudo-header — sums through [`sum`], so a frame's bytes are
//! read once per pass at the machine's word width rather than a byte at a
//! time.

/// Add `len` bytes at `data` to the partial sum `acc` as big-endian 16-bit
/// words, and return the sum folded to 16 bits. An odd final byte is the
/// high half of its word (RFC 1071 §2). Eight bytes go in per step: a
/// big-endian 64-bit word is four 16-bit words at powers of 2^16, and
/// 2^16 ≡ 1 modulo 2^16 − 1, so the end-around sum of the words folds to
/// the same value as the sum of their halves.
///
/// # Safety
/// `data` must point to at least `len` valid bytes.
#[inline(never)]
pub unsafe fn sum(acc: u32, data: *const u8, len: usize) -> u32 {
    let mut wide: u64 = u64::from(acc);
    let mut i = 0;
    while i + 8 <= len {
        // SAFETY: `i + 8 <= len`, so the eight bytes are within the caller's
        // bound; the read is unaligned.
        let w = u64::from_be(core::ptr::read_unaligned(data.add(i) as *const u64));
        let (t, carry) = wide.overflowing_add(w);
        wide = t + u64::from(carry);
        i += 8;
    }
    // Fold once so the tail words cannot carry past 64 bits.
    wide = (wide >> 32) + (wide & 0xFFFF_FFFF);
    if i + 4 <= len {
        // SAFETY: four bytes within the bound.
        wide += u64::from(u32::from_be(core::ptr::read_unaligned(
            data.add(i) as *const u32
        )));
        i += 4;
    }
    if i + 2 <= len {
        wide += ((*data.add(i) as u64) << 8) | (*data.add(i + 1) as u64);
        i += 2;
    }
    if i < len {
        wide += (*data.add(i) as u64) << 8;
    }
    fold64(wide)
}

/// A 64-bit end-around sum folded to 16 bits.
fn fold64(w: u64) -> u32 {
    let s = (w >> 32) + (w & 0xFFFF_FFFF);
    let s = (s >> 32) + (s & 0xFFFF_FFFF);
    let s = (s >> 32) + (s & 0xFFFF_FFFF);
    fold(s as u32)
}

/// Fold a 32-bit accumulator to 16 bits with end-around carry.
#[inline]
pub fn fold(mut s: u32) -> u32 {
    while (s >> 16) != 0 {
        s = (s & 0xFFFF) + (s >> 16);
    }
    s
}

/// The checksum field for an accumulator: the folded sum's complement.
#[inline]
pub fn finish(s: u32) -> u16 {
    !(fold(s) as u16)
}

/// A checksum field recomputed for a change in what it covers (RFC 1624
/// eqn. 3): `field` was computed with `removed` among its words; `added`
/// takes their place.
pub fn adjust(field: u16, removed: u32, added: u32) -> u16 {
    let s = u32::from(!field) + (!fold(removed) & 0xFFFF) + fold(added);
    !(fold(s) as u16)
}
