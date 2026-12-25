//! What a binding's nodes make of the values under them, in whole numbers,
//! so every target makes the same controls.

use fluxor_abi::contracts::input::binding::*;
use fluxor_abi::contracts::input::control::VALUE_MAX;
use fluxor_sdk::input::merge::reach2;

/// Each axis of a direction pad pushed diagonally: a full push at 45
/// degrees.
const DIAGONAL: i16 = 23_170;

/// The slope of the edge between a direction's eighth of the circle and the
/// next, in thousandths, and past it, how far a direction that is held
/// already goes on. With four sectors the edge is the diagonal.
const EIGHTH: i32 = 414;
const EIGHTH_HELD: i32 = 330;
const QUARTER_HELD: i32 = 800;

pub fn button(down: bool) -> i16 {
    if down {
        VALUE_MAX
    } else {
        0
    }
}

pub fn square(v: u16) -> u32 {
    u32::from(v) * u32::from(v)
}

/// Four buttons as a stick.
pub fn dpad(up: bool, down: bool, left: bool, right: bool) -> (i16, i16) {
    let axis = |neg: bool, pos: bool| i16::from(pos) - i16::from(neg);
    let (x, y) = (axis(left, right), axis(up, down));
    let full = if x != 0 && y != 0 {
        DIAGONAL
    } else {
        VALUE_MAX
    };
    (x * full, y * full)
}

/// Two buttons as an axis.
pub fn axis(neg: bool, pos: bool) -> i16 {
    (i16::from(pos) - i16::from(neg)) * VALUE_MAX
}

/// Whether a stick at (`x`, `y`) is pushed in the direction of `arg`
/// (`DIR_* | SPLIT_FOUR`): past `at`, or, for one `held` already, still past
/// `release`.
pub fn split((x, y): (i16, i16), arg: u8, at: u16, release: u16, held: bool) -> bool {
    let reach = reach2(x, y);
    let far = if held {
        reach > square(release)
    } else {
        reach >= square(at)
    };
    let (x, y) = (i32::from(x), i32::from(y));
    let (along, across) = match arg & DIR_MASK {
        DIR_UP => (-y, x),
        DIR_DOWN => (y, x),
        DIR_LEFT => (-x, y),
        _ => (x, y),
    };
    let across = if across < 0 { -across } else { across };
    let inside = if arg & SPLIT_FOUR == 0 {
        along * 1000 > across * if held { EIGHTH_HELD } else { EIGHTH }
    } else if held {
        along * 1000 >= across * QUARTER_HELD
    } else if arg & DIR_MASK <= DIR_DOWN {
        // A stick exactly on the diagonal is up or down.
        along >= across
    } else {
        along > across
    };
    far && along > 0 && inside
}

/// Whether an axis at `x` presses: at `at`, and until it is back at
/// `release`.
pub fn threshold(x: i16, at: u16, release: u16, held: bool) -> bool {
    if held {
        i32::from(x) > i32::from(release)
    } else {
        i32::from(x) >= i32::from(at)
    }
}

/// A stick or an axis inside `radius` is at rest; past it, it is as it is.
pub fn deadzone((x, y): (i16, i16), radius: u16) -> (i16, i16) {
    if reach2(x, y) > square(radius) {
        (x, y)
    } else {
        (0, 0)
    }
}

/// The whole root of `v`.
fn isqrt(v: u32) -> u32 {
    let mut root = 0u32;
    let mut bit = 1u32 << 15;
    while bit != 0 {
        let r = root | bit;
        if r * r <= v {
            root = r;
        }
        bit >>= 1;
    }
    root
}

/// Bend a push along a curve given as `point(i)`, the output at `i / 32` of
/// full. The direction of a stick is kept: its distance is what bends.
pub fn curve((x, y): (i16, i16), point: impl Fn(usize) -> i16) -> (i16, i16) {
    let full = VALUE_MAX as u32;
    let reach = isqrt(reach2(x, y));
    if reach == 0 || reach >= full {
        return (x, y);
    }
    let (i, part) = ((reach >> 10) as usize, (reach & 1023) as i32);
    let (low, high) = (i32::from(point(i)), i32::from(point(i + 1)));
    let bent = low + (((high - low) * part) >> 10);
    let scale = |v: i16| cut(i32::from(v) * bent / (reach as i32).max(1));
    (scale(x), scale(y))
}

/// `v` held to what an `i16` says.
pub fn cut(v: i32) -> i16 {
    if v > i32::from(i16::MAX) {
        i16::MAX
    } else if v < i32::from(i16::MIN) {
        i16::MIN
    } else {
        v as i16
    }
}

/// `v` times a 16.16 factor.
pub fn scale(v: i16, factor: i32) -> i16 {
    let v = (i64::from(v) * i64::from(factor)) >> 16;
    if v > i64::from(i16::MAX) {
        i16::MAX
    } else if v < i64::from(i16::MIN) {
        i16::MIN
    } else {
        v as i16
    }
}
