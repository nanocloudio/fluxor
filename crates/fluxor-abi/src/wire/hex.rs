//! Lowercase hexadecimal: bytes to digits into a caller's buffer or a
//! formatter, and digits of either case back to bytes.

/// The lowercase digit of nibble `n` (`0..16`).
pub const fn digit(n: u8) -> u8 {
    if n < 10 {
        b'0' + n
    } else {
        b'a' + n - 10
    }
}

/// The value of hex digit `c`, either case.
pub const fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Write `bytes` as `2 * bytes.len()` lowercase digits at the front of
/// `out`; the count written, or `None` when `out` is too short.
pub fn encode(bytes: &[u8], out: &mut [u8]) -> Option<usize> {
    let n = bytes.len() * 2;
    let out = out.get_mut(..n)?;
    for (pair, &b) in out.chunks_exact_mut(2).zip(bytes) {
        pair[0] = digit(b >> 4);
        pair[1] = digit(b & 0xF);
    }
    Some(n)
}

/// Decode exactly `2 * dst.len()` digits of `src` into `dst`.
pub fn decode_into(src: &[u8], dst: &mut [u8]) -> Option<()> {
    if src.len() != dst.len() * 2 {
        return None;
    }
    for (d, pair) in dst.iter_mut().zip(src.chunks_exact(2)) {
        *d = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(())
}

/// Decode exactly `2 * N` digits.
pub fn decode_fixed<const N: usize>(src: &[u8]) -> Option<[u8; N]> {
    let mut out = [0u8; N];
    decode_into(src, &mut out)?;
    Some(out)
}

/// `bytes` formatted as lowercase digits (`{}`).
#[derive(Clone, Copy)]
pub struct Hex<'a>(pub &'a [u8]);

impl core::fmt::Display for Hex<'_> {
    // Inline: built only where it is used, so a module that formats no
    // hex links none of `core::fmt`.
    #[inline]
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        use core::fmt::Write as _;
        for &b in self.0 {
            f.write_char(char::from(digit(b >> 4)))?;
            f.write_char(char::from(digit(b & 0xF)))?;
        }
        Ok(())
    }
}
