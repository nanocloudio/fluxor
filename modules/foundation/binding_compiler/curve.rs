//! A response curve as a table: `(i / 32) ^ exponent` for `i` from 0 to 32,
//! in whole numbers, so every build host makes the same map.

use fluxor_abi::contracts::input::binding::CURVE_POINTS;

/// Fraction bits of the logarithms and roots below.
const Q: u32 = 30;
const ONE: u64 = 1 << Q;

/// Exponents are in millionths; the gentlest and the steepest a map can ask
/// for.
pub const MILLION: u64 = 1_000_000;
pub const EXPONENT_MIN: u64 = MILLION / 4;
pub const EXPONENT_MAX: u64 = MILLION * 4;

/// The largest whole number whose square is not past `v`.
fn isqrt(v: u64) -> u64 {
    let mut root = 0u64;
    let mut bit = 1u64 << 31;
    while bit != 0 {
        let r = root | bit;
        if r * r <= v {
            root = r;
        }
        bit >>= 1;
    }
    root
}

/// log2 of `i`, 1..=32, with `Q` fraction bits.
fn log2(i: u32) -> u64 {
    let whole = u64::from(31 - i.leading_zeros());
    // The rest of `i`, from 1 up to 2; squaring it doubles its logarithm.
    let mut m = (u64::from(i) << Q) >> whole;
    let mut log = whole << Q;
    let mut bit = ONE >> 1;
    while bit != 0 {
        m = (m * m) >> Q;
        if m >= 2 * ONE {
            m >>= 1;
            log |= bit;
        }
        bit >>= 1;
    }
    log
}

/// 2 to the `f`, for `f` below 1 with `Q` fraction bits.
fn exp2(f: u64) -> u64 {
    // The root is 2 to the 1/2, then the 1/4, and so on: one per bit.
    let mut root = isqrt(2 << (2 * Q));
    let mut bit = ONE >> 1;
    let mut out = ONE;
    while bit != 0 {
        if f & bit != 0 {
            out = (out * root) >> Q;
        }
        root = isqrt(root << Q);
        bit >>= 1;
    }
    out
}

/// The table of `exponent`, in millionths, from `EXPONENT_MIN` to
/// `EXPONENT_MAX`.
pub fn table(exponent: u64) -> [i16; CURVE_POINTS] {
    let mut points = [0i16; CURVE_POINTS];
    for (i, point) in points.iter_mut().enumerate().skip(1) {
        // How far below full the point is, in powers of two.
        let down = ((5 << Q) - log2(i as u32)) * exponent / MILLION;
        let whole = (down >> Q) as u32;
        let part = down & (ONE - 1);
        let (share, shift) = if part == 0 {
            (ONE, Q + whole)
        } else {
            (exp2(ONE - part), Q + whole + 1)
        };
        let scaled = share * i16::MAX as u64;
        *point = ((scaled + (1 << (shift - 1))) >> shift) as i16;
    }
    points
}
