//! Coverage: how much of a pixel a shape covers.
//!
//! `corner` and `join` are the reference functions of the `VideoDraw`
//! contract: their code is the specification of a rounded corner's
//! antialiasing and of how two border sides share a pixel, and the
//! conformance vectors pin them. Everything is integer arithmetic of
//! explicit width.
//!
//! Lengths are in fx (1/64 pixel). Pixel `p` spans `[64p, 64p + 64)` and its
//! centre is at `64p + 32`.

use super::round::{quantise, Euclid};
use fluxor_abi::contracts::video_draw::{ArcBand as ArcBandRecord, Radii, Rect};

/// One pixel, in fx.
pub const PIXEL: i64 = 64;
/// Full coverage of a `corner` or `join` answer.
pub const WHOLE: u32 = 64;

/// The square root of `v`, rounded down.
pub fn isqrt(v: u64) -> u32 {
    if v <= u64::from(u32::MAX) {
        return isqrt32(v as u32);
    }
    let mut rem = v;
    let mut root = 0u64;
    let mut bit = 1u64 << 62;
    while bit != 0 {
        if rem >= root + bit {
            rem -= root + bit;
            root = (root >> 1) + bit;
        } else {
            root >>= 1;
        }
        bit >>= 2;
    }
    root as u32
}

fn isqrt32(v: u32) -> u32 {
    let mut rem = v;
    let mut root = 0u32;
    // The highest power of four at or below `v`.
    let mut bit = (1u32 << 30) >> ((v | 1).leading_zeros() & !1);
    while bit != 0 {
        if rem >= root + bit {
            rem -= root + bit;
            root = (root >> 1) + bit;
        } else {
            root >>= 1;
        }
        bit >>= 2;
    }
    root
}

/// Lengths below this many fx (512 pixels) square and sum inside 32 bits.
const SMALL: u32 = 1 << 15;
/// Edges within this many fx of the origin (2^20 pixels), with pixels
/// `0..NEAR_PIXELS`, keep every sum `Shape::at` makes inside `i32`.
const NEAR: i32 = 1 << 26;
pub(super) const NEAR_PIXELS: u32 = 1 << 20;

/// `corner` for a circular corner of radius `r` with `r`, `dx` and `dy` all
/// below `SMALL`: the same answer from 32-bit arithmetic. `dx² + dy²` is
/// below 2^31 and `(r + 32)²` below 2^32. Past the two early answers the
/// distance lies in `r − 31..=r + 31`, so its root is found from `r − 32`
/// (or 0 for a radius under half a pixel) in six steps.
fn corner_small(r: u32, dx: u32, dy: u32) -> u32 {
    let q = dx * dx + dy * dy;
    let outside = r + 32;
    if q >= outside * outside {
        return 0;
    }
    let mut root = 0;
    if r >= 32 {
        let whole = r - 31;
        if q < whole * whole {
            return WHOLE;
        }
        root = r - 32;
    }
    let mut bit = 32;
    while bit != 0 {
        let next = root + bit;
        if next * next <= q {
            root = next;
        }
        bit >>= 1;
    }
    (outside - root).min(WHOLE)
}

/// `atan(k / 64)` for `k = 0..=64` in 1/65,536 turn: the table `atan2`
/// interpolates. `ATAN[64]` is an eighth of a turn.
const ATAN: [u16; 65] = [
    0, 163, 326, 489, 651, 813, 975, 1136, 1297, 1457, 1617, 1775, 1933, 2090, 2246, 2401, 2555,
    2708, 2860, 3010, 3159, 3307, 3453, 3599, 3742, 3884, 4025, 4164, 4302, 4438, 4572, 4705, 4836,
    4966, 5094, 5220, 5344, 5467, 5589, 5708, 5826, 5943, 6058, 6171, 6282, 6392, 6500, 6607, 6712,
    6815, 6917, 7018, 7117, 7214, 7310, 7405, 7498, 7589, 7679, 7768, 7856, 7942, 8026, 8110, 8192,
];

/// The lengths a sweep gradient's angle reduces its point below: every
/// product of two then stays under 2^28.
pub const REDUCED: i64 = 1 << 14;

/// Shift every value of `v` right (arithmetic) by the one shift that
/// brings each below `REDUCED` in magnitude; the shift taken.
pub fn reduce<const N: usize>(v: &mut [i64; N]) -> u32 {
    let mut s = 0u32;
    while v.iter().any(|x| x.unsigned_abs() >= REDUCED as u64) {
        for x in v.iter_mut() {
            *x >>= 1;
        }
        s += 1;
    }
    s
}

/// The angle of `(x, y)` from +x toward +y in 1/65,536 turn, `0..65536`:
/// the reference function of a sweep gradient. `(0, 0)` answers 0.
///
/// Both arguments are first reduced together below `REDUCED` (one
/// arithmetic shift of both, so the ratio is kept to 2^−14). Then the
/// point is taken into the first octant (`0 <= y <= x`), `z = (y << 16) /
/// x` (`0..=65536`) indexes `ATAN` at `z >> 10` with the ten low bits as
/// the weight of the next entry, `(T[i] (1024 − f) + T[i + 1] f + 512) >>
/// 10`, and the octant's reflection and offset are undone.
pub fn atan2(y: i64, x: i64) -> u32 {
    let mut v = [x, y];
    reduce(&mut v);
    let [x, y] = v;
    if x == 0 && y == 0 {
        return 0;
    }
    let (ax, ay) = (x.abs(), y.abs());
    // The angle inside the quadrant, 0..=16384, from the nearer axis.
    let (num, den, swapped) = if ay > ax {
        (ax, ay, true)
    } else {
        (ay, ax, false)
    };
    let z = (num << 16).checked_div(den).unwrap_or(0);
    let i = (z >> 10) as usize;
    let f = z & 1023;
    let t0 = i64::from(ATAN[i.min(64)]);
    let t1 = i64::from(ATAN[(i + 1).min(64)]);
    let octant = (t0 * (1024 - f) + t1 * f + 512) >> 10;
    let quadrant = if swapped { 16384 - octant } else { octant };
    let angle = match (x < 0, y < 0) {
        (false, false) => quadrant,
        (true, false) => 32768 - quadrant,
        (true, true) => 32768 + quadrant,
        (false, true) => 65536 - quadrant,
    };
    (angle & 65535) as u32
}

/// How much of pixel `p` the span `[lo, hi)` covers along one axis:
/// `0..=64`.
#[inline]
pub fn axis(lo: i32, hi: i32, p: i32) -> u32 {
    let start = i64::from(p) * PIXEL;
    let a = i64::from(lo).max(start);
    let b = i64::from(hi).min(start + PIXEL);
    if b > a {
        (b - a) as u32
    } else {
        0
    }
}

/// How far inside a rounded corner a pixel is: 0 (outside) to `WHOLE`.
///
/// The corner is a quarter ellipse with radii `rx`, `ry`. `dx`, `dy` are
/// the pixel centre's distance from the ellipse's centre, measured toward
/// the corner; negative values read as 0. A radius of 0 or less is a square
/// corner: `WHOLE`.
///
/// A circular corner (`rx == ry`) answers `r − d + 32` clamped to
/// `0..=64`, where `d` is the centre's distance from the circle's centre,
/// rounded down: a ramp one pixel wide across the arc. An elliptical corner
/// measures the same ramp along the ray from the centre: the centre's
/// position is normalised to a circle of radius 65,536, and the distance to
/// the arc is `(65536 − n) × p / n`, rounded down, with `n` the normalised
/// and `p` the true distance from the centre.
///
/// Values of 2^30 fx or more are halved, with the pixel, until they are
/// below it.
pub fn corner(rx: i32, ry: i32, dx: i32, dy: i32) -> u32 {
    if rx <= 0 || ry <= 0 {
        return WHOLE;
    }
    let (dx, dy) = (dx.max(0), dy.max(0));
    if rx == ry && ((rx | dx | dy) as u32) < SMALL {
        return corner_small(rx as u32, dx as u32, dy as u32);
    }
    let (mut rx, mut ry) = (rx as u64, ry as u64);
    let (mut dx, mut dy) = (dx as u64, dy as u64);
    let mut unit = PIXEL as u64;
    while (rx | ry | dx | dy) >> 30 != 0 {
        rx >>= 1;
        ry >>= 1;
        dx >>= 1;
        dy >>= 1;
        unit >>= 1;
    }
    if rx == 0 || ry == 0 {
        return WHOLE;
    }
    let half = unit / 2;
    let q = dx * dx + dy * dy;
    let inside = if rx == ry {
        let r = rx;
        if q >= (r + half) * (r + half) {
            return 0;
        }
        if r >= half && q < (r - half + 1) * (r - half + 1) {
            return WHOLE;
        }
        (r + half).saturating_sub(u64::from(isqrt(q))).min(unit)
    } else {
        const ONE: u64 = 1 << 16;
        let un = (dx << 16).checked_div(rx).unwrap_or(0).min(1 << 24);
        let vn = (dy << 16).checked_div(ry).unwrap_or(0).min(1 << 24);
        let n = u64::from(isqrt(un * un + vn * vn));
        if n == 0 {
            return WHOLE;
        }
        let p = i64::from(isqrt(q));
        let distance = ((ONE as i64 - n as i64) * p).div_by(n as i64);
        (distance + half as i64).min(unit as i64).max(0) as u64
    };
    (inside * PIXEL as u64).checked_div(unit).unwrap_or(0) as u32
}

/// The share of a pixel that belongs to the horizontal side (top or
/// bottom) where it meets a vertical side (left or right) at a border's
/// corner: 0 to `WHOLE`; the rest is the vertical side's.
///
/// The two sides meet on the line from the border box's outer corner to its
/// inner corner. `horizontal` and `vertical` are the two sides' widths;
/// `ex`, `ey` are the pixel centre's distance from the outer corner, inward
/// along x and y. The share is `32 + (ex × horizontal − ey × vertical) /
/// (horizontal + vertical)`, rounded down and clamped: exact where the line
/// misses the pixel, linear across it. A side of no width owns nothing.
pub fn join(horizontal: i32, vertical: i32, ex: i32, ey: i32) -> u32 {
    if horizontal <= 0 {
        return 0;
    }
    if vertical <= 0 {
        return WHOLE;
    }
    // Widths and distances below `SMALL`: each product is inside 2^30 and
    // their difference inside `i32`.
    if ((horizontal | vertical) as u32) < SMALL && (ex.unsigned_abs() | ey.unsigned_abs()) < SMALL {
        let e = ex * horizontal - ey * vertical;
        return (e.div_by(horizontal + vertical) + 32).clamp(0, WHOLE as i32) as u32;
    }
    let (h, v) = (i64::from(horizontal), i64::from(vertical));
    let e = i64::from(ex) * h - i64::from(ey) * v;
    let sum = h + v;
    (e.div_by(sum) + 32).clamp(0, WHOLE as i64) as u32
}

/// The columns of one pixel row a shape reaches: `lo..hi` may be covered,
/// `full_lo..full_hi` is covered whole.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Reach {
    pub lo: i32,
    pub hi: i32,
    pub full_lo: i32,
    pub full_hi: i32,
}

impl Reach {
    pub const NONE: Reach = Reach {
        lo: 0,
        hi: 0,
        full_lo: 0,
        full_hi: 0,
    };

    /// Every column, whole.
    pub const ALL: Reach = Reach {
        lo: i32::MIN,
        hi: i32::MAX,
        full_lo: i32::MIN,
        full_hi: i32::MAX,
    };

    pub fn is_empty(&self) -> bool {
        self.lo >= self.hi
    }

    /// Whether column `px` is covered whole.
    #[inline(always)]
    pub fn whole(&self, px: i32) -> bool {
        px >= self.full_lo && px < self.full_hi
    }

    /// The columns both reach, whole where both are whole.
    pub fn meet(&self, other: &Reach) -> Reach {
        Reach {
            lo: self.lo.max(other.lo),
            hi: self.hi.min(other.hi),
            full_lo: self.full_lo.max(other.full_lo),
            full_hi: self.full_hi.min(other.full_hi),
        }
    }
}

fn floor_px(v: i64) -> i32 {
    v.div_euclid(PIXEL) as i32
}

fn ceil_px(v: i64) -> i32 {
    (v + PIXEL - 1).div_euclid(PIXEL) as i32
}

fn clamp_fx(v: i64) -> i32 {
    v.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32
}

/// A rectangle with rounded corners, placed in device space.
///
/// The functions below make one; they keep the radii inside the overlap
/// rule and the two private facts true to the edges. The fields are public
/// to be read.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Shape {
    pub x0: i32,
    pub y0: i32,
    pub x1: i32,
    pub y1: i32,
    /// `[rx, ry]` for the top-left, top-right, bottom-right and bottom-left
    /// corners, after the overlap rule; a square corner is `[0, 0]`.
    pub radii: [[i32; 2]; 4],
    rounded: bool,
    /// Every edge is within `NEAR` of the origin.
    near: bool,
}

/// Whether the four edges are all within `NEAR` of the origin.
fn near(x0: i32, y0: i32, x1: i32, y1: i32) -> bool {
    let within = |v: i32| v.unsigned_abs() <= NEAR as u32;
    within(x0) && within(y0) && within(x1) && within(y1)
}

/// The body of `Shape::at` in the integer type `$t`: `i64` for any shape
/// and pixel, `i32` for a near shape and a pixel in `0..NEAR_PIXELS`, where
/// every sum is inside ±2^27 (a corner's radii reach no further than the
/// opposite edge).
macro_rules! coverage_at {
    ($t:ty, $shape:expr, $px:expr, $py:expr) => {{
        let s: &Shape = $shape;
        const ONE: $t = PIXEL as $t;
        let (left, top) = (<$t>::from($px) * ONE, <$t>::from($py) * ONE);
        let (x0, y0) = (<$t>::from(s.x0), <$t>::from(s.y0));
        let (x1, y1) = (<$t>::from(s.x1), <$t>::from(s.y1));
        let ax = x1.min(left + ONE) - x0.max(left);
        let ay = y1.min(top + ONE) - y0.max(top);
        if ax <= 0 || ay <= 0 {
            return 0;
        }
        let area = ax as u32 * ay as u32;
        if !s.rounded {
            return quantise(area);
        }
        let (cx, cy) = (left + ONE / 2, top + ONE / 2);
        let r = |c: usize, axis: usize| <$t>::from(s.radii[c][axis]);
        // The corner whose square holds the centre, with the centre's
        // distance from the ellipse's centre toward that corner.
        let (c, dx, dy) = if r(0, 0) > 0 && cx < x0 + r(0, 0) && cy < y0 + r(0, 1) {
            (0, x0 + r(0, 0) - cx, y0 + r(0, 1) - cy)
        } else if r(1, 0) > 0 && cx > x1 - r(1, 0) && cy < y0 + r(1, 1) {
            (1, cx - (x1 - r(1, 0)), y0 + r(1, 1) - cy)
        } else if r(2, 0) > 0 && cx > x1 - r(2, 0) && cy > y1 - r(2, 1) {
            (2, cx - (x1 - r(2, 0)), cy - (y1 - r(2, 1)))
        } else if r(3, 0) > 0 && cx < x0 + r(3, 0) && cy > y1 - r(3, 1) {
            (3, x0 + r(3, 0) - cx, cy - (y1 - r(3, 1)))
        } else {
            return quantise(area);
        };
        let inside = corner(s.radii[c][0], s.radii[c][1], dx as i32, dy as i32);
        if inside == 0 {
            return 0;
        }
        // The edges opposite the corner.
        let far_x = if c == 0 || c == 3 {
            (x1 - left).clamp(0, ONE)
        } else {
            (left + ONE - x0).clamp(0, ONE)
        } as u32;
        let far_y = if c < 2 {
            (y1 - top).clamp(0, ONE)
        } else {
            (top + ONE - y0).clamp(0, ONE)
        } as u32;
        quantise(inside * far_x * far_y / 64)
    }};
}

/// The body of `Shape::reach` in the integer type `$t`, on the terms of
/// `coverage_at`.
macro_rules! reach_of {
    ($t:ty, $shape:expr, $py:expr) => {{
        let s: &Shape = $shape;
        const ONE: $t = PIXEL as $t;
        let floor = |v: $t| (v >> 6) as i32;
        let ceil = |v: $t| ((v + ONE - 1) >> 6) as i32;
        let top = <$t>::from($py) * ONE;
        let (x0, y0) = (<$t>::from(s.x0), <$t>::from(s.y0));
        let (x1, y1) = (<$t>::from(s.x1), <$t>::from(s.y1));
        let ay = y1.min(top + ONE) - y0.max(top);
        if ay <= 0 || x0 >= x1 {
            return Reach::NONE;
        }
        let (lo, hi) = (floor(x0), ceil(x1));
        if ay != ONE {
            return Reach {
                lo,
                hi,
                full_lo: lo,
                full_hi: lo,
            };
        }
        let mut full_lo = ceil(x0);
        let mut full_hi = floor(x1);
        if s.rounded {
            let cy = top + ONE / 2;
            let r = |c: usize, axis: usize| <$t>::from(s.radii[c][axis]);
            // The last corner asked about and its answer: the two corners
            // a row crosses are most often the same arc.
            let mut held = ([0i32; 2], 0 as $t, 0 as $t);
            let mut inward = |c: usize, dy: $t| {
                if held.0 != s.radii[c] || held.1 != dy {
                    held = (s.radii[c], dy, <$t>::from(s.inward(c, i64::from(dy))));
                }
                held.2
            };
            // A column is clear of a left corner when its centre is at or
            // right of the corner's centre, and of a right corner when at or
            // left of it; inside a circular corner it is whole as far as
            // `inward` toward the corner.
            let above = |c: usize| y0 + r(c, 1) - cy;
            let below = |c: usize| cy - (y1 - r(c, 1));
            if cy < y0 + r(0, 1) {
                full_lo = full_lo.max(ceil(x0 + r(0, 0) - inward(0, above(0)) - 32));
            }
            if cy > y1 - r(3, 1) {
                full_lo = full_lo.max(ceil(x0 + r(3, 0) - inward(3, below(3)) - 32));
            }
            if cy < y0 + r(1, 1) {
                full_hi = full_hi.min(floor(x1 - r(1, 0) + inward(1, above(1)) - 32) + 1);
            }
            if cy > y1 - r(2, 1) {
                full_hi = full_hi.min(floor(x1 - r(2, 0) + inward(2, below(2)) - 32) + 1);
            }
        }
        Reach {
            lo,
            hi,
            full_lo: full_lo.min(hi),
            full_hi: full_hi.max(full_lo.min(hi)),
        }
    }};
}

impl Shape {
    pub const EMPTY: Shape = Shape {
        x0: 0,
        y0: 0,
        x1: 0,
        y1: 0,
        radii: [[0; 2]; 4],
        rounded: false,
        near: true,
    };

    /// The edges `x0, y0, x1, y1` with square corners. An inverted pair of
    /// edges is an empty shape.
    pub fn edges(x0: i64, y0: i64, x1: i64, y1: i64) -> Shape {
        let (x0, y0) = (clamp_fx(x0), clamp_fx(y0));
        let (x1, y1) = (clamp_fx(x1).max(x0), clamp_fx(y1).max(y0));
        Shape {
            x0,
            y0,
            x1,
            y1,
            radii: [[0; 2]; 4],
            rounded: false,
            near: near(x0, y0, x1, y1),
        }
    }

    /// `rect` moved by `(tx, ty)`, with square corners.
    pub fn rect(rect: &Rect, tx: i32, ty: i32) -> Shape {
        let x0 = i64::from(rect.x) + i64::from(tx);
        let y0 = i64::from(rect.y) + i64::from(ty);
        Shape::edges(
            x0,
            y0,
            x0 + i64::from(rect.w.max(0)),
            y0 + i64::from(rect.h.max(0)),
        )
    }

    /// `rect` moved by `(tx, ty)`, with `radii`. Radii that overlap along a
    /// side are scaled down together: by the smallest `side / (r_a + r_b)`
    /// over the four sides, each radius becoming `r × side / (r_a + r_b)`
    /// rounded down. A corner with a radius of 0 on either axis is square.
    pub fn rounded(rect: &Rect, radii: &Radii, tx: i32, ty: i32) -> Shape {
        Shape::rect(rect, tx, ty).with_radii(radii)
    }

    /// `rect` moved by `(tx, ty)` and outset by `by` fx on every side (a
    /// negative `by` insets it), with `radii` grown by `by` and clamped at
    /// 0; a square corner stays square. The overlap rule of `rounded`
    /// applies to the result. A SHADOW_RRECT's spread shape.
    pub fn spread(rect: &Rect, radii: &Radii, tx: i32, ty: i32, by: i32) -> Shape {
        let by = i64::from(by);
        let x0 = i64::from(rect.x) + i64::from(tx);
        let y0 = i64::from(rect.y) + i64::from(ty);
        let x1 = x0 + i64::from(rect.w.max(0));
        let y1 = y0 + i64::from(rect.h.max(0));
        let grow = |r: [i32; 2]| {
            if r[0] <= 0 || r[1] <= 0 {
                [0, 0]
            } else {
                let one = |v: i32| clamp_fx((i64::from(v) + by).max(0));
                [one(r[0]), one(r[1])]
            }
        };
        let r = &radii.0;
        let grown = [grow(r[0]), grow(r[1]), grow(r[2]), grow(r[3])];
        Shape::edges(x0 - by, y0 - by, x1 + by, y1 + by).with_radii(&Radii(grown))
    }

    /// This shape's edges with `radii`, under the overlap rule of
    /// `rounded`.
    pub fn with_radii(mut self, radii: &Radii) -> Shape {
        self.set_radii(&radii.0);
        self
    }

    fn set_radii(&mut self, radii: &[[i32; 2]; 4]) {
        let w = i64::from(self.x1) - i64::from(self.x0);
        let h = i64::from(self.y1) - i64::from(self.y0);
        let r = |c: usize, axis: usize| i64::from(radii[c][axis].max(0));
        // (side, sum of the two radii along it)
        let sides = [
            (w, r(0, 0) + r(1, 0)),
            (w, r(3, 0) + r(2, 0)),
            (h, r(0, 1) + r(3, 1)),
            (h, r(1, 1) + r(2, 1)),
        ];
        let (mut num, mut den) = (1i64, 1i64);
        for (side, sum) in sides {
            // side / sum < num / den, both denominators positive.
            if sum > side && side * den < num * sum {
                num = side;
                den = sum;
            }
        }
        self.rounded = false;
        let fit = num == den;
        for c in 0..4 {
            let (rx, ry) = if fit {
                (r(c, 0), r(c, 1))
            } else {
                (
                    (r(c, 0) * num).checked_div(den).unwrap_or(0),
                    (r(c, 1) * num).checked_div(den).unwrap_or(0),
                )
            };
            self.radii[c] = if rx > 0 && ry > 0 {
                self.rounded = true;
                [rx as i32, ry as i32]
            } else {
                [0, 0]
            };
        }
    }

    /// This shape drawn in by `top, right, bottom, left`, with each radius
    /// reduced by the insets beside it; a corner an inset reaches is
    /// square. Insets that cross leave an empty shape.
    pub fn inset(&self, insets: &[i32; 4]) -> Shape {
        let inset = |i: usize| i64::from(insets[i].max(0));
        let (top, right, bottom, left) = (inset(0), inset(1), inset(2), inset(3));
        let x0 = (i64::from(self.x0) + left).min(i64::from(self.x1));
        let y0 = (i64::from(self.y0) + top).min(i64::from(self.y1));
        let x1 = (i64::from(self.x1) - right).max(x0);
        let y1 = (i64::from(self.y1) - bottom).max(y0);
        let mut s = Shape::edges(x0, y0, x1, y1);
        let beside = [[left, top], [right, top], [right, bottom], [left, bottom]];
        let mut radii = [[0i32; 2]; 4];
        for c in 0..4 {
            let rx = i64::from(self.radii[c][0]) - beside[c][0];
            let ry = i64::from(self.radii[c][1]) - beside[c][1];
            if rx > 0 && ry > 0 {
                radii[c] = [rx as i32, ry as i32];
            }
        }
        s.set_radii(&radii);
        s
    }

    /// The part of this shape inside `other`'s edges, with square corners.
    pub fn clipped(&self, other: &Shape) -> Shape {
        let x0 = self.x0.max(other.x0);
        let y0 = self.y0.max(other.y0);
        let x1 = self.x1.min(other.x1).max(x0);
        let y1 = self.y1.min(other.y1).max(y0);
        Shape {
            x0,
            y0,
            x1,
            y1,
            radii: [[0; 2]; 4],
            rounded: false,
            near: near(x0, y0, x1, y1),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.x0 >= self.x1 || self.y0 >= self.y1
    }

    /// Whether every edge is within 2^26 fx of the origin: the arithmetic
    /// on a pixel in `0..NEAR_PIXELS` then fits `i32`.
    pub(super) fn near(&self) -> bool {
        self.near
    }

    /// The pixel rows the shape reaches: `first..end`.
    pub fn rows(&self) -> (i32, i32) {
        (floor_px(i64::from(self.y0)), ceil_px(i64::from(self.y1)))
    }

    /// The pixel rows `first..end` across which `reach` gives one answer:
    /// rows the shape covers from top to bottom, clear of every corner.
    /// Empty (`first >= end`) when there is none.
    pub fn steady_rows(&self) -> (i32, i32) {
        let (y0, y1) = (i64::from(self.y0), i64::from(self.y1));
        let mut first = ceil_px(y0);
        let mut end = floor_px(y1);
        if self.rounded {
            // A row is clear of the top corners when its centre is at or
            // below both their centres, and of the bottom ones likewise.
            let top = i64::from(self.radii[0][1].max(self.radii[1][1]));
            let bottom = i64::from(self.radii[2][1].max(self.radii[3][1]));
            first = first.max(ceil_px(y0 + top - 32));
            end = end.min(floor_px(y1 - bottom - 32) + 1);
        }
        (first, end)
    }

    /// The pixel columns the shape reaches: `first..end`.
    pub fn columns(&self) -> (i32, i32) {
        (floor_px(i64::from(self.x0)), ceil_px(i64::from(self.x1)))
    }

    /// How far from corner `c`'s centre, toward the corner, a pixel centre
    /// `dy` from it along y is still wholly inside the arc: every `dx` up
    /// to the answer has `dx² + dy² <= (r − 32)²`, where `corner` answers
    /// `WHOLE`. 0 for an elliptical corner, or a row the arc's inside does
    /// not reach.
    fn inward(&self, c: usize, dy: i64) -> i32 {
        let [rx, ry] = self.radii[c];
        let reach = i64::from(rx) - 32;
        if rx != ry || reach <= 0 || dy <= 0 || dy > reach || rx >= 1 << 30 {
            return 0;
        }
        if (rx as u32) < SMALL {
            // Both squares are below 2^30.
            let (reach, dy) = (reach as u32, dy as u32);
            return isqrt32(reach * reach - dy * dy) as i32;
        }
        isqrt((reach * reach - dy * dy) as u64) as i32
    }

    /// The columns of pixel row `py` the shape reaches. Where it says a
    /// column is whole, `at` answers 255.
    pub fn reach(&self, py: i32) -> Reach {
        if self.near && (py as u32) < NEAR_PIXELS {
            reach_of!(i32, self, py)
        } else {
            reach_of!(i64, self, py)
        }
    }

    /// The coverage of pixel `(px, py)`: `0..=255`.
    ///
    /// A pixel whose centre lies inside a corner's square (within `rx` and
    /// `ry` of the corner, strictly) takes `corner`, scaled by how much of
    /// the pixel the two far edges leave: `corner × ax × ay / 64` in 1/4096.
    /// Any other pixel takes the exact area of the rectangle in it.
    pub fn at(&self, px: i32, py: i32) -> u32 {
        if self.near && (px as u32) < NEAR_PIXELS && (py as u32) < NEAR_PIXELS {
            coverage_at!(i32, self, px, py)
        } else {
            coverage_at!(i64, self, px, py)
        }
    }
}

/// A FILL_ARC_BAND placed on the device: the reference of its coverage.
///
/// For a pixel centre at `p` from the centre, the band across the ring is
/// `max(0, o + i − 64)`, `o` the outer ellipse's `corner` at `|p|` and `i`
/// 64 less the inner one's (64 with no hole): two rounded-corner ramps
/// meeting as the two sides of a thin rectangle do. Across the rays the
/// ramp is `clamp(s + 32, 0, 64)`, `s` the centre's distance from the
/// nearer ray, positive inside; a ray's direction is made `2^14` long,
/// rounded, and the distance from it is `|u × p| >> 14` where `u · p > 0`
/// and `|p|` otherwise. The coverage is the product as an area in 1/4096.
#[derive(Clone, Copy)]
pub struct ArcBand {
    centre: [i64; 2],
    inner: [i32; 2],
    outer: [i32; 2],
    /// The rays' directions as sent, for which side a point lies on.
    from: [i64; 2],
    to: [i64; 2],
    /// The same, `2^14` long, for distances.
    from_unit: [i64; 2],
    to_unit: [i64; 2],
    /// `to` turns less than half a turn from `from`.
    convex: bool,
    /// `to` is `from`'s direction: the whole ring.
    whole: bool,
    /// The box every pixel the band reaches lies in, fx: `x0, y0, x1, y1`.
    bounds: [i64; 4],
}

/// The pixel holding `v` fx, within `i32`.
fn pixel(v: i64) -> i32 {
    (v >> 6).max(i64::from(i32::MIN)).min(i64::from(i32::MAX)) as i32
}

/// The unit a ray's direction is made long: 2^14.
const ARC_UNIT: i64 = 1 << 14;

/// `d` made `ARC_UNIT` long, each part rounded: `floor(d × 2^14 / |d| +
/// 1/2)`, `|d|` rounded down.
fn arc_unit(d: [i64; 2]) -> [i64; 2] {
    let len = i64::from(isqrt((d[0] * d[0] + d[1] * d[1]) as u64)).max(1);
    let unit = |v: i64| (2 * v * ARC_UNIT + len).div_by(2 * len);
    [unit(d[0]), unit(d[1])]
}

impl ArcBand {
    /// `band` moved by `(tx, ty)`.
    pub fn new(band: &ArcBandRecord, tx: i32, ty: i32) -> ArcBand {
        let centre = [
            i64::from(band.centre[0]) + i64::from(tx),
            i64::from(band.centre[1]) + i64::from(ty),
        ];
        let from = band.from.map(i64::from);
        let to = band.to.map(i64::from);
        let cross = from[0] * to[1] - from[1] * to[0];
        let dot = from[0] * to[0] + from[1] * to[1];
        let mut a = ArcBand {
            centre,
            inner: band.inner,
            outer: band.outer,
            from,
            to,
            from_unit: arc_unit(from),
            to_unit: arc_unit(to),
            convex: cross > 0,
            whole: cross == 0 && dot > 0,
            bounds: [0; 4],
        };
        a.bounds = a.reach_box();
        a
    }

    /// No pixel is covered: an outer radius of 0.
    pub fn is_empty(&self) -> bool {
        self.outer[0] <= 0 || self.outer[1] <= 0
    }

    /// Whether `p` lies between the rays, on them included.
    fn between(&self, p: [i64; 2]) -> bool {
        if self.whole {
            return true;
        }
        let after_from = self.from[0] * p[1] - self.from[1] * p[0] >= 0;
        let before_to = p[0] * self.to[1] - p[1] * self.to[0] >= 0;
        if self.convex {
            after_from && before_to
        } else {
            after_from || before_to
        }
    }

    /// The box the band and its ramps reach: the sector of the circle as
    /// wide as the outer ellipse (its centre, the rays' ends and the axis
    /// points between them), within the ellipse's box, widened past the
    /// ramps and the rays' rounding.
    fn reach_box(&self) -> [i64; 4] {
        let (rx, ry) = (i64::from(self.outer[0]), i64::from(self.outer[1]));
        let r = rx.max(ry);
        let margin = 96 + (r >> 13);
        let mut b = [0i64, 0, 0, 0];
        let mut take = |q: [i64; 2]| {
            b[0] = b[0].min(q[0]);
            b[1] = b[1].min(q[1]);
            b[2] = b[2].max(q[0]);
            b[3] = b[3].max(q[1]);
        };
        if !self.whole {
            for u in [self.from_unit, self.to_unit] {
                take([(u[0] * r) >> 14, (u[1] * r) >> 14]);
            }
        }
        for q in [[r, 0], [0, r], [-r, 0], [0, -r]] {
            if self.between(q) {
                take(q);
            }
        }
        let [cx, cy] = self.centre;
        [
            cx + (b[0].max(-rx)) - margin,
            cy + (b[1].max(-ry)) - margin,
            cx + (b[2].min(rx)) + margin,
            cy + (b[3].min(ry)) + margin,
        ]
    }

    /// The pixel rows the band can paint: `first..end`.
    pub fn rows(&self) -> (i32, i32) {
        if self.is_empty() {
            return (0, 0);
        }
        (
            pixel(self.bounds[1]),
            pixel(self.bounds[3]).saturating_add(1),
        )
    }

    /// The columns of any row the band can paint; none covered whole.
    pub fn reach(&self) -> Reach {
        if self.is_empty() {
            return Reach::NONE;
        }
        let lo = pixel(self.bounds[0]);
        let hi = pixel(self.bounds[2]).saturating_add(1);
        Reach {
            lo,
            hi,
            full_lo: lo,
            full_hi: lo,
        }
    }

    /// The coverage of pixel `(px, py)`: `0..=255`.
    pub fn at(&self, px: i32, py: i32) -> u32 {
        if self.is_empty() {
            return 0;
        }
        let p = [
            i64::from(px) * PIXEL + PIXEL / 2 - self.centre[0],
            i64::from(py) * PIXEL + PIXEL / 2 - self.centre[1],
        ];
        let narrow = |v: i64| v.unsigned_abs().min(i32::MAX as u64) as i32;
        let (ax, ay) = (narrow(p[0]), narrow(p[1]));
        let outer = corner(self.outer[0], self.outer[1], ax, ay);
        if outer == 0 {
            return 0;
        }
        let inner = if self.inner[0] <= 0 || self.inner[1] <= 0 {
            WHOLE
        } else {
            WHOLE - corner(self.inner[0], self.inner[1], ax, ay)
        };
        let ring = (outer + inner).saturating_sub(WHOLE);
        if ring == 0 {
            return 0;
        }
        let ramp = if self.whole {
            WHOLE
        } else {
            let length = || i64::from(isqrt((p[0] * p[0] + p[1] * p[1]) as u64));
            let from_ray = |u: [i64; 2]| {
                if u[0] * p[0] + u[1] * p[1] > 0 {
                    (u[0] * p[1] - u[1] * p[0]).abs() >> 14
                } else {
                    length()
                }
            };
            let s = from_ray(self.from_unit).min(from_ray(self.to_unit));
            let s = if self.between(p) { s } else { -s };
            (s + 32).max(0).min(i64::from(WHOLE)) as u32
        };
        quantise(ring * ramp)
    }
}

/// `Φ(x)`, the Gaussian's cumulative distribution, for `x = 0, 1/16, …, 4`
/// in 1/65,536, then `T[65] = T[64] = 65536`: the table `shadow`
/// interpolates. `T[64]` is pinned at 65,536 so the blur ends exactly 4σ
/// from an edge.
pub const GAUSS_CDF: [u32; 66] = [
    32768, 34401, 36028, 37642, 39237, 40807, 42347, 43852, 45316, 46735, 48104, 49422, 50684,
    51888, 53033, 54116, 55138, 56099, 56997, 57835, 58612, 59331, 59994, 60602, 61158, 61664,
    62123, 62537, 62911, 63245, 63544, 63810, 64045, 64253, 64435, 64595, 64735, 64856, 64961,
    65051, 65129, 65195, 65252, 65300, 65341, 65375, 65404, 65428, 65448, 65464, 65478, 65489,
    65498, 65506, 65512, 65517, 65521, 65524, 65527, 65529, 65530, 65531, 65533, 65533, 65536,
    65536,
];

/// The strips each corner band of a blurred rounded shape is integrated
/// over (`shadow`); its boundaries divide by `N` and `N²` as shifts.
pub const SHADOW_STRIPS: i64 = 16;
const _: () = assert!(SHADOW_STRIPS == 1 << 4);

/// `Φ(z / σ)` in 1/65,536 for a signed distance `z` and a blur `sigma`
/// (both fx, `sigma > 0`): `u = (|z| << 12) / sigma` (1/256 of a table
/// step, at most 2^14), `Φ = (T[u >> 8] (256 − f) + T[(u >> 8) + 1] f +
/// 128) >> 8` with `f = u & 255`, and `65536 − Φ` for `z < 0`.
pub(super) fn cdf(z: i64, sigma: i64) -> i64 {
    let u = ((z.unsigned_abs() << 12) / sigma.max(1) as u64).min(1 << 14) as usize;
    let (i, f) = (u >> 8, (u & 255) as u32);
    let phi = (GAUSS_CDF[i] * (256 - f) + GAUSS_CDF[(i + 1).min(65)] * f + 128) >> 8;
    if z < 0 {
        65536 - i64::from(phi)
    } else {
        i64::from(phi)
    }
}

/// The blur of the span `[lo, hi)` along one axis at `at`: `Φ(at − lo) −
/// Φ(at − hi)`, `0..=65536`.
fn blur(lo: i64, hi: i64, at: i64, sigma: i64) -> i64 {
    if lo >= hi {
        return 0;
    }
    cdf(at - lo, sigma) - cdf(at - hi, sigma)
}

/// The half-width of an elliptical corner of radii `rx`, `ry` at `dy`
/// (`0 < dy <= ry`) from its centre along y: `isqrt(ry² − dy²) × rx /
/// ry`, the inputs halved together until each is below 2^30 and the answer
/// doubled back.
fn half_width(rx: i64, ry: i64, dy: i64) -> i64 {
    let (mut rx, mut ry, mut dy) = (rx.max(0), ry.max(1), dy.min(ry).max(0));
    let mut shift = 0u32;
    while (rx | ry | dy) >> 30 != 0 {
        rx >>= 1;
        ry >>= 1;
        dy >>= 1;
        shift += 1;
    }
    if ry == 0 {
        return 0;
    }
    let root = i64::from(isqrt((ry * ry - dy * dy) as u64));
    (root * rx).checked_div(ry).unwrap_or(0) << shift
}

/// The span `[left, right)` of a rounded shape's row at `y` (fx), with
/// `y0 <= y < y1`: the corners' ellipses cut its ends.
fn row_span(s: &Shape, y: i64) -> (i64, i64) {
    let (x0, y0, x1, y1) = (
        i64::from(s.x0),
        i64::from(s.y0),
        i64::from(s.x1),
        i64::from(s.y1),
    );
    let r = |c: usize| (i64::from(s.radii[c][0]), i64::from(s.radii[c][1]));
    // How far corner `c` cuts in at `y`: 0 outside its rows.
    let cut = |c: usize| {
        let (rx, ry) = r(c);
        if rx <= 0 || ry <= 0 {
            return 0;
        }
        let dy = if c < 2 { y0 + ry - y } else { y - (y1 - ry) };
        if dy <= 0 {
            0
        } else {
            rx - half_width(rx, ry, dy)
        }
    };
    (x0 + cut(0).max(cut(3)), x1 - cut(1).max(cut(2)))
}

/// What the corners of rounded shape `s` take from the rectangle's blur at
/// `(xc, yc)`, in 1/2^32: `shadow`'s banded integral.
fn corner_deficit(s: &Shape, sigma: i64, xc: i64, yc: i64, ex: i64) -> i64 {
    let (x0, y0, x1, y1) = (
        i64::from(s.x0),
        i64::from(s.y0),
        i64::from(s.x1),
        i64::from(s.y1),
    );
    let reach = 4 * sigma;
    let rx = |c: usize| i64::from(s.radii[c][0]).max(0);
    let ry = |c: usize| i64::from(s.radii[c][1]).max(0);
    if xc >= x0 + rx(0).max(rx(3)) + reach && xc <= x1 - rx(1).max(rx(2)) - reach {
        return 0;
    }
    let top = (y0 + ry(0).max(ry(1))).min(y1);
    let bottom = (y1 - ry(2).max(ry(3))).max(top);
    let mut deficit = 0i64;
    // (band start, band end, whether the band's outer end is its start).
    for (lo, hi, from_lo) in [(y0, top, true), (bottom, y1, false)] {
        let a = lo.max(yc - reach);
        let b = hi.min(yc + reach);
        if a >= b {
            continue;
        }
        let packed = if from_lo { a == lo } else { b == hi };
        let len = b - a;
        let at = |k: i64| -> i64 {
            if !packed {
                a + ((len * k) >> 4)
            } else if from_lo {
                a + ((len * k * k) >> 8)
            } else {
                b - ((len * (SHADOW_STRIPS - k) * (SHADOW_STRIPS - k)) >> 8)
            }
        };
        let mut y = at(0);
        let mut below = cdf(y - yc, sigma);
        for k in 1..=SHADOW_STRIPS {
            let next = at(k);
            let above = cdf(next - yc, sigma);
            let weight = above - below;
            if weight != 0 && next > y {
                let (left, right) = row_span(s, (y + next) >> 1);
                if left != x0 || right != x1 {
                    deficit += weight * (blur(left, right, xc, sigma) - ex);
                }
            }
            y = next;
            below = above;
        }
    }
    deficit
}

/// How much of pixel `(px, py)` the blurred shape `s` covers: `0..=255`.
/// The reference function of SHADOW_RRECT.
///
/// `sigma` 0 is the shape's own coverage (`Shape::at`), which makes an
/// unblurred shadow a FILL_RRECT. Otherwise, at the pixel centre `(xc,
/// yc)`, a centre 4σ or more outside an edge answers 0 without evaluating;
/// else the plain rectangle's blur `v = (E_x(xc) × E_y(yc) + 2^15) >> 16`
/// with `E(at) = Φ(at − lo) − Φ(at − hi)` over the shape's span on that
/// axis (`cdf`, the `GAUSS_CDF` table), exact for a Gaussian.
///
/// A rounded shape takes away what its corners cut, integrated over the
/// rows they cut: the top band `[y0, min(y0 + max(ry_tl, ry_tr), y1))`
/// and the bottom band `[max(y1 − max(ry_br, ry_bl), top's end), y1)`.
/// Each band, met with `[yc − 4σ, yc + 4σ]` as `[a, b)`, is cut into
/// `SHADOW_STRIPS` (N) strips at `y_k = a + ((b − a) k² >> 8)` from the
/// shape's edge when `a` is the band's outer end (the top band's `y0`; the
/// bottom band mirrors it, `y_k = b − …` from `y1`), where the corner's
/// ellipse turns fastest, else at `y_k = a + ((b − a) k >> 4)`. A strip
/// `[y_k, y_k+1)` weighs its Gaussian mass `Φ(y_k+1 − yc) − Φ(y_k − yc)`
/// and is read at its middle `m = (y_k + y_k+1) >> 1`, where the row's
/// span is the rounded shape's (the corner's half-width by the ellipse
/// rule, `half_width`): `Σ weight × (E_x(span(m)) − E_x(full))`, `(… +
/// 2^15) >> 16`, is added to `v`, which is then held to `0..=65536`. A
/// pixel 4σ or more inside both sides' widest corner cut takes nothing
/// (its spans' blurs are the full row's). The coverage is `(v × 255 +
/// 32768) >> 16`.
pub fn shadow(s: &Shape, sigma: i32, px: i32, py: i32) -> u32 {
    if sigma <= 0 {
        return s.at(px, py);
    }
    shadow_at(
        s,
        sigma,
        i64::from(px) * PIXEL + PIXEL / 2,
        i64::from(py) * PIXEL + PIXEL / 2,
    )
}

/// [`shadow`]'s blurred coverage at the point `(xc, yc)`, fx, for a
/// `sigma` above 0: the same evaluation read at any point rather than a
/// pixel centre, which a shadow under a matrix maps each pixel centre to.
/// A `sigma` of 0 or less answers whether the point lies inside the
/// shape's box (255) or not (0).
pub fn shadow_at(s: &Shape, sigma: i32, xc: i64, yc: i64) -> u32 {
    if s.is_empty() {
        return 0;
    }
    let (x0, y0, x1, y1) = (
        i64::from(s.x0),
        i64::from(s.y0),
        i64::from(s.x1),
        i64::from(s.y1),
    );
    if sigma <= 0 {
        return if (x0..x1).contains(&xc) && (y0..y1).contains(&yc) {
            255
        } else {
            0
        };
    }
    let sigma = i64::from(sigma);
    let reach = 4 * sigma;
    if xc <= x0 - reach || xc >= x1 + reach || yc <= y0 - reach || yc >= y1 + reach {
        return 0;
    }
    let ex = blur(x0, x1, xc, sigma);
    let ey = blur(y0, y1, yc, sigma);
    let mut v = (ex * ey + (1 << 15)) >> 16;
    if s.rounded {
        let deficit = corner_deficit(s, sigma, xc, yc, ex);
        #[allow(
            clippy::manual_clamp,
            reason = "a corner deficit can push the level past either end; `clamp` would link its panic into every module"
        )]
        let lit = (v + ((deficit + (1 << 15)) >> 16)).max(0).min(65536);
        v = lit;
    }
    ((v * 255 + 32768) >> 16) as u32
}
