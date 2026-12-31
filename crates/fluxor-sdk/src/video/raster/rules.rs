//! What a pixel becomes: how much of it a shape covers, which side of a
//! border owns it, which colour a scaled picture has there, and how a
//! colour is blended onto what it holds.
//!
//! These are the only definitions of those rules. A processor compiles this
//! file; a GPU runs the same source, which `fluxor_tools::shader_rules`
//! translates to WGSL. Both give the same bytes, so the file is written in
//! the part of Rust the two agree on:
//!
//! - `u32`, `i32` and `bool`, records of them, tuples, fixed arrays;
//! - `if`, loops that count to a constant, early returns, calls to
//!   functions of this file, and macros of one arm;
//! - division by a constant, or by `checked_div`, whose answer for a zero
//!   divisor is written beside it.
//!
//! The translation refuses anything else and names the line, and every sum
//! and product here stays inside 32 bits under the bounds its function
//! states. What needs 64 bits is worked out once for each item, before any
//! of this. An item outside the bounds is drawn by the wide forms in
//! `coverage` and `rows`, which are bodies of this file in `i64`:
//! [`coverage_at`], [`owner_at`] and [`area_samples_at`].
//!
//! A pixel, a colour and a sample are `[red, green, blue, alpha]`, each
//! `0..=255`. An opaque pixel's alpha is 255. Lengths are in fx (1/64
//! pixel); pixel `p` spans `[64p, 64p + 64)` and its centre is at
//! `64p + 32`.

/// Full coverage of a [`corner_small`] or [`join_small`] answer.
pub const WHOLE: u32 = 64;
/// Lengths below this many fx (512 pixels) square and sum inside 32 bits.
pub const SMALL: u32 = 1 << 15;

/// `x / 255`, rounded to nearest, for `x` up to `255 × 255`. Halves cannot
/// occur: 255 is odd.
///
/// Over that range `(x + 127) / 255` is `(x + 128) × 257 >> 16`, which needs
/// no division. A sum of products takes the 257 into its weights
/// ([`weight`]) and is rounded once ([`settle`]): `settle(Σ v × weight(a))`
/// is `div255(Σ v × a)`, a multiply for each term and a shift.
#[inline(always)]
pub fn div255(x: u32) -> u32 {
    settle(weight(x))
}

/// A weight out of 255, as [`settle`] takes it.
#[inline(always)]
fn weight(a: u32) -> u32 {
    a * 257
}

/// `div255` of a sum whose weights are [`weight`]s.
#[inline(always)]
fn settle(sum: u32) -> u32 {
    (sum + 128 * 257) >> 16
}

/// An area in 1/4096 pixel (`0..=4096`) as a coverage `0..=255`.
#[inline(always)]
pub fn quantise(area: u32) -> u32 {
    (area * 255 + 2048) >> 12
}

// ── Blending ─────────────────────────────────────────────────────────────

/// Solid paint onto an opaque pixel: `colour`, straight, through a final
/// alpha `a`, the colour's own alpha and the coverage already combined.
/// `out = div255(c a + px (255 − a))`.
#[inline(always)]
pub fn solid(px: [u32; 4], colour: [u32; 4], a: u32) -> [u32; 4] {
    let (wa, wn) = (weight(a), weight(255 - a));
    [
        settle(colour[0] * wa + px[0] * wn),
        settle(colour[1] * wa + px[1] * wn),
        settle(colour[2] * wa + px[2] * wn),
        255,
    ]
}

/// Solid paint onto a premultiplied pixel, on the terms of [`solid`]:
/// `p = div255(c a) + div255(px (255 − a))`, and the alpha `a +
/// div255(px_a (255 − a))`.
#[inline(always)]
pub fn solid_premultiplied(px: [u32; 4], colour: [u32; 4], a: u32) -> [u32; 4] {
    let (wa, wn) = (weight(a), weight(255 - a));
    [
        settle(colour[0] * wa) + settle(px[0] * wn),
        settle(colour[1] * wa) + settle(px[1] * wn),
        settle(colour[2] * wa) + settle(px[2] * wn),
        a + settle(px[3] * wn),
    ]
}

/// Solid paint of one opaque pixel two colours share, through their final
/// alphas `a1` and `a2` (together at most 255). The two parts do not
/// overlap, so they composite in one step: `out = div255(c1 a1 + c2 a2 +
/// px (255 − a1 − a2))`.
#[inline(always)]
pub fn solid_pair(px: [u32; 4], c1: [u32; 4], a1: u32, c2: [u32; 4], a2: u32) -> [u32; 4] {
    let (w1, w2, wn) = (weight(a1), weight(a2), weight(255 - (a1 + a2)));
    [
        settle(c1[0] * w1 + c2[0] * w2 + px[0] * wn),
        settle(c1[1] * w1 + c2[1] * w2 + px[1] * wn),
        settle(c1[2] * w1 + c2[2] * w2 + px[2] * wn),
        255,
    ]
}

/// [`solid_pair`] onto a premultiplied pixel: `p = div255(c1 a1 + c2 a2) +
/// div255(px (255 − a1 − a2))`, the alpha as [`solid_premultiplied`]'s.
#[inline(always)]
pub fn solid_pair_premultiplied(
    px: [u32; 4],
    c1: [u32; 4],
    a1: u32,
    c2: [u32; 4],
    a2: u32,
) -> [u32; 4] {
    let (w1, w2, wn) = (weight(a1), weight(a2), weight(255 - (a1 + a2)));
    [
        (settle(c1[0] * w1 + c2[0] * w2) + settle(px[0] * wn)).min(255),
        (settle(c1[1] * w1 + c2[1] * w2) + settle(px[1] * wn)).min(255),
        (settle(c1[2] * w1 + c2[2] * w2) + settle(px[2] * wn)).min(255),
        (a1 + a2 + settle(px[3] * wn)).min(255),
    ]
}

/// A premultiplied sample through `k` (`0..=255`), a coverage or an alpha:
/// `div255(p k)`.
#[inline(always)]
pub fn scaled(sample: [u32; 4], k: u32) -> [u32; 4] {
    let w = weight(k);
    [
        settle(sample[0] * w),
        settle(sample[1] * w),
        settle(sample[2] * w),
        settle(sample[3] * w),
    ]
}

/// Sampled paint: a premultiplied sample `p`, its coverage already in it
/// ([`scaled`]), onto a pixel of either kind: `out = p + div255(px (255 −
/// p_a))`, alpha included, which leaves an opaque pixel's at 255.
#[inline(always)]
pub fn sampled(px: [u32; 4], p: [u32; 4]) -> [u32; 4] {
    let wn = weight(255 - p[3]);
    [
        (p[0] + settle(px[0] * wn)).min(255),
        (p[1] + settle(px[1] * wn)).min(255),
        (p[2] + settle(px[2] * wn)).min(255),
        (p[3] + settle(px[3] * wn)).min(255),
    ]
}

/// The one sample two premultiplied samples make that do not overlap, each
/// with its share of the pixel already in it ([`scaled`]).
#[inline(always)]
pub fn pair(p: [u32; 4], q: [u32; 4]) -> [u32; 4] {
    [
        p[0] + q[0],
        p[1] + q[1],
        p[2] + q[2],
        (p[3] + q[3]).min(255),
    ]
}

/// Take `a` (`0..=255`) of a premultiplied pixel away: every channel and the
/// alpha become `div255(px (255 − a))`, so what lies under the picture shows
/// through by `a`.
#[inline(always)]
pub fn cleared(px: [u32; 4], a: u32) -> [u32; 4] {
    scaled(px, 255 - a)
}

/// A premultiplied channel `p` (at most `a`) divided by its alpha `a`,
/// rounded to nearest: `(p × 255 + a / 2) / a`. Premultiplying the answer
/// again, `div255(c × a)`, gives `p` back exactly. 0 for an alpha of 0, and
/// 255 at most.
#[inline(always)]
pub fn unpremultiplied(p: u32, a: u32) -> u32 {
    (p * 255 + a / 2).checked_div(a).unwrap_or(0).min(255)
}

// ── Shapes ───────────────────────────────────────────────────────────────

/// A rectangle with rounded corners, placed in device space.
///
/// `coverage` makes one: it keeps the radii inside the overlap rule and the
/// two private facts true to the edges. The fields are public to be read.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Shape {
    pub x0: i32,
    pub y0: i32,
    pub x1: i32,
    pub y1: i32,
    /// `[rx, ry]` for the top-left, top-right, bottom-right and bottom-left
    /// corners, after the overlap rule; a square corner is `[0, 0]`.
    pub radii: [[i32; 2]; 4],
    /// Some corner is not square.
    pub(super) rounded: bool,
    /// Every edge is within 2^26 fx of the origin.
    pub(super) near: bool,
}

/// How far inside a circular corner of radius `rx` a pixel is, its centre
/// `dx`, `dy` from the circle's centre toward the corner: `r − d + 32`
/// clamped to `0..=64`, `d` the distance rounded down. `coverage::corner`,
/// which states the rule, for `rx`, `dx` and `dy` all below [`SMALL`] and
/// `ry` the same as `rx`.
///
/// `dx² + dy²` is below 2^31 and `(r + 32)²` below 2^32. Past the two early
/// answers the distance lies in `r − 31..=r + 31`, so its root is found from
/// `r − 32` (or 0 for a radius under half a pixel) in six steps.
pub fn corner_small(rx: i32, _ry: i32, dx: i32, dy: i32) -> u32 {
    let r = rx as u32;
    let dx = dx.max(0) as u32;
    let dy = dy.max(0) as u32;
    let q = dx * dx + dy * dy;
    let outside = r + 32;
    if q >= outside * outside {
        return 0;
    }
    let mut root = 0u32;
    if r >= 32 {
        let whole = r - 31;
        if q < whole * whole {
            return WHOLE;
        }
        root = r - 32;
    }
    for step in 0..6u32 {
        let next = root + (32 >> step);
        if next * next <= q {
            root = next;
        }
    }
    (outside - root).min(WHOLE)
}

/// The coverage of pixel `(px, py)` by a [`Shape`], `0..=255`, in the
/// integer type `$t` with corners measured by `$corner`: `i64` for any shape
/// and pixel, `i32` for a near shape and a pixel in `0..2^20`, where every
/// sum is inside ±2^27 (a corner's radii reach no further than the opposite
/// edge). It returns from the function it is written in.
///
/// A pixel whose centre lies inside a corner's square (within `rx` and `ry`
/// of the corner, strictly) takes the corner's answer, scaled by how much of
/// the pixel the two edges opposite leave: `corner × fx × fy / 64` in
/// 1/4096. Any other pixel takes the exact area of the rectangle in it.
macro_rules! coverage_at {
    ($t:ty, $corner:ident, $shape:expr, $px:expr, $py:expr) => {{
        let s = $shape;
        const ONE: $t = 64;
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
        // What the pixel keeps of its far side, against each edge.
        let (from_x0, to_x1) = (left + ONE - x0, x1 - left);
        let (from_y0, to_y1) = (top + ONE - y0, y1 - top);
        let r = |c: usize, axis: usize| <$t>::from(s.radii[c][axis]);
        // The corner whose square holds the centre: its radii, the centre's
        // distance from the ellipse's centre toward that corner, and what
        // the edges opposite leave.
        let (rx, ry, dx, dy, fx, fy) = if r(0, 0) > 0 && cx < x0 + r(0, 0) && cy < y0 + r(0, 1) {
            (
                r(0, 0),
                r(0, 1),
                x0 + r(0, 0) - cx,
                y0 + r(0, 1) - cy,
                to_x1,
                to_y1,
            )
        } else if r(1, 0) > 0 && cx > x1 - r(1, 0) && cy < y0 + r(1, 1) {
            (
                r(1, 0),
                r(1, 1),
                cx - (x1 - r(1, 0)),
                y0 + r(1, 1) - cy,
                from_x0,
                to_y1,
            )
        } else if r(2, 0) > 0 && cx > x1 - r(2, 0) && cy > y1 - r(2, 1) {
            (
                r(2, 0),
                r(2, 1),
                cx - (x1 - r(2, 0)),
                cy - (y1 - r(2, 1)),
                from_x0,
                from_y0,
            )
        } else if r(3, 0) > 0 && cx < x0 + r(3, 0) && cy > y1 - r(3, 1) {
            (
                r(3, 0),
                r(3, 1),
                x0 + r(3, 0) - cx,
                cy - (y1 - r(3, 1)),
                to_x1,
                from_y0,
            )
        } else {
            return quantise(area);
        };
        let inside = $corner(rx as i32, ry as i32, dx as i32, dy as i32);
        if inside == 0 {
            return 0;
        }
        quantise(inside * fx.clamp(0, ONE) as u32 * fy.clamp(0, ONE) as u32 / 64)
    }};
}
pub(super) use coverage_at;

/// `Shape::at` for a near shape with circular corners below [`SMALL`] less a
/// pixel, and a pixel in `0..2^20`.
pub fn coverage(shape: &Shape, px: i32, py: i32) -> u32 {
    coverage_at!(i32, corner_small, shape, px, py)
}

// ── Borders ──────────────────────────────────────────────────────────────

/// A border's sides, as [`Owner`] and [`Shares`] name them.
pub const TOP: u32 = 0;
pub const RIGHT: u32 = 1;
pub const BOTTOM: u32 = 2;
pub const LEFT: u32 = 3;

/// How the two sides of a corner paint the pixels they share: BORDER_SIDES'
/// corner bytes, and BORDER's own rule, which has none.
///
/// Each side's share of the coverage, rounded to nearest, the horizontal
/// side's painted first.
pub const CORNER_SPLIT: u32 = 0;
/// The horizontal side's whole.
pub const CORNER_HORIZONTAL: u32 = 1;
/// The vertical side's whole.
pub const CORNER_VERTICAL: u32 = 2;
/// [`CORNER_SPLIT`] with the vertical side's painted first.
pub const CORNER_VERTICAL_FIRST: u32 = 4;
/// BORDER's: the horizontal side's share rounded down, the vertical side's
/// the rest, the two composited in one step.
pub const CORNER_JOINED: u32 = 8;

/// A border's two boxes, its sides' widths, and how they share its corners.
#[derive(Clone, Copy)]
pub struct Ring {
    pub outer: Shape,
    pub inner: Shape,
    /// Top, right, bottom, left.
    pub widths: [i32; 4],
    /// `CORNER_*` for the top-left, top-right, bottom-right and bottom-left
    /// corners.
    pub corners: [u32; 4],
    /// Bit `c` is set where corner `c`'s two sides are one colour.
    pub same: u32,
}

/// The side or sides that own a border's pixel.
#[derive(Clone, Copy)]
pub struct Owner {
    /// The horizontal side of a corner, or the pixel's one owner.
    pub h: u32,
    /// The vertical side of a corner, or the pixel's one owner again.
    pub v: u32,
    /// The horizontal side's share, out of [`WHOLE`].
    pub share: u32,
}

/// How a border's pixel is painted: side `first` through coverage `c1`, then
/// side `second` through `c2`, or both in one step when `joined`. A coverage
/// of 0 paints nothing.
#[derive(Clone, Copy)]
pub struct Shares {
    pub first: u32,
    pub c1: u32,
    pub second: u32,
    pub c2: u32,
    pub joined: bool,
}

/// `n / d` rounded down, for `d` above 0; 0 for any other `d`.
#[inline(always)]
fn floor_div(n: i32, d: i32) -> i32 {
    let q = n.checked_div(d).unwrap_or(0);
    if n - q * d < 0 {
        q - 1
    } else {
        q
    }
}

/// `coverage::join`, which states the rule, for widths and distances whose
/// products, and the difference of those, are inside `i32`: any whose
/// magnitudes are below [`SMALL`].
#[inline(always)]
pub fn join_small(horizontal: i32, vertical: i32, ex: i32, ey: i32) -> u32 {
    if horizontal <= 0 {
        return 0;
    }
    if vertical <= 0 {
        return WHOLE;
    }
    let e = ex * horizontal - ey * vertical;
    (floor_div(e, horizontal + vertical) + 32).clamp(0, 64) as u32
}

/// The [`Owner`] of pixel `(px, py)` of a [`Ring`], by its centre, in the
/// integer type `$t` with corners split by `$join`: `i64` for any ring and
/// pixel, `i32` where both boxes are near, every edge then being within 2^26
/// fx of the origin and every sum inside ±2^28.
///
/// A centre above the inner box is the top side's, below it the bottom's,
/// left of it the left's, right of it the right's. Where two of those hold,
/// the pixel is in a corner and `$join` splits it; a centre inside the inner
/// box (under a rounded inner corner) is split the same way at the corner of
/// the quadrant it lies in.
macro_rules! owner_at {
    ($t:ty, $join:ident, $ring:expr, $px:expr, $py:expr) => {{
        let ring = $ring;
        const ONE: $t = 64;
        let cx = <$t>::from($px) * ONE + ONE / 2;
        let cy = <$t>::from($py) * ONE + ONE / 2;
        let (ox0, oy0) = (<$t>::from(ring.outer.x0), <$t>::from(ring.outer.y0));
        let (ox1, oy1) = (<$t>::from(ring.outer.x1), <$t>::from(ring.outer.y1));
        let (ix0, iy0) = (<$t>::from(ring.inner.x0), <$t>::from(ring.inner.y0));
        let (ix1, iy1) = (<$t>::from(ring.inner.x1), <$t>::from(ring.inner.y1));
        let top = cy < iy0;
        let bottom = !top && cy >= iy1;
        let left = cx < ix0;
        let right = !left && cx >= ix1;
        let one = |side: u32| Owner {
            h: side,
            v: side,
            share: WHOLE,
        };
        if (top || bottom) && !(left || right) {
            one(if top { TOP } else { BOTTOM })
        } else if (left || right) && !(top || bottom) {
            one(if left { LEFT } else { RIGHT })
        } else {
            let upper = top || (!bottom && 2 * cy < iy0 + iy1);
            let west = left || (!right && 2 * cx < ix0 + ix1);
            let ey = if upper { cy - oy0 } else { oy1 - cy };
            let ex = if west { cx - ox0 } else { ox1 - cx };
            Owner {
                h: if upper { TOP } else { BOTTOM },
                v: if west { LEFT } else { RIGHT },
                share: $join(
                    if upper {
                        ring.widths[0]
                    } else {
                        ring.widths[2]
                    },
                    if west { ring.widths[3] } else { ring.widths[1] },
                    ex,
                    ey,
                ),
            }
        }
    }};
}
pub(super) use owner_at;

/// The [`Owner`] of pixel `(px, py)` in `0..2^20`, for a ring of near boxes
/// whose widths are below [`SMALL`] and by whose distances from the outer
/// box's corners [`join_small`] can multiply them.
pub fn owner(ring: &Ring, px: i32, py: i32) -> Owner {
    owner_at!(i32, join_small, ring, px, py)
}

/// How the owners of a border's pixel paint coverage `c` of it.
#[inline(always)]
pub fn shares(ring: &Ring, owner: Owner, c: u32) -> Shares {
    let one = |side: u32| Shares {
        first: side,
        c1: c,
        second: side,
        c2: 0,
        joined: false,
    };
    if owner.h == owner.v {
        return one(owner.h);
    }
    // The corner the two sides meet at: top-left, top-right, bottom-right,
    // bottom-left.
    let left = owner.v == LEFT;
    let corner: usize = if owner.h == TOP {
        if left {
            0
        } else {
            1
        }
    } else if left {
        3
    } else {
        2
    };
    let rule = ring.corners[corner];
    if rule == CORNER_HORIZONTAL {
        return one(owner.h);
    }
    if rule == CORNER_VERTICAL {
        return one(owner.v);
    }
    if rule == CORNER_JOINED {
        if ((ring.same >> corner) & 1) != 0 || owner.share == WHOLE {
            return one(owner.h);
        }
        if owner.share == 0 {
            return one(owner.v);
        }
        let c1 = c * owner.share / WHOLE;
        return Shares {
            first: owner.h,
            c1,
            second: owner.v,
            c2: c - c1,
            joined: true,
        };
    }
    let ch = (c * owner.share + WHOLE / 2) / WHOLE;
    let cv = (c * (WHOLE - owner.share) + WHOLE / 2) / WHOLE;
    if (rule & CORNER_VERTICAL_FIRST) != 0 {
        Shares {
            first: owner.v,
            c1: cv,
            second: owner.h,
            c2: ch,
            joined: false,
        }
    } else {
        Shares {
            first: owner.h,
            c1: ch,
            second: owner.v,
            c2: cv,
            joined: false,
        }
    }
}

// ── Pictures ─────────────────────────────────────────────────────────────

/// A straight texel premultiplied, the form every sample is mixed and
/// blended in: `div255(c a)`, which leaves an opaque one as it is.
#[inline(always)]
pub fn premultiplied(texel: [u32; 4]) -> [u32; 4] {
    let w = weight(texel[3]);
    [
        settle(texel[0] * w),
        settle(texel[1] * w),
        settle(texel[2] * w),
        texel[3],
    ]
}

/// An RGB565 texel (`0..=65,535`) as an opaque one, each channel rounded to
/// nearest: `(r5 × 255 + 15) / 31` and `(g6 × 255 + 31) / 63`.
#[inline(always)]
pub fn rgb565(texel: u32) -> [u32; 4] {
    [
        ((texel >> 11) * 255 + 15) / 31,
        (((texel >> 5) & 63) * 255 + 31) / 63,
        ((texel & 31) * 255 + 15) / 31,
        255,
    ]
}

/// The two texels a sample reads along one axis, and the weight of the
/// second, out of 256.
#[derive(Clone, Copy)]
pub struct Taps {
    pub first: i32,
    pub second: i32,
    pub weight: u32,
}

/// The [`Taps`] for source position `s` (1/256 texel, within ±2^30) over
/// `extent` texels: bilinear reads `floor(s / 256)` and the next, nearest
/// `floor((s + 128) / 256)`, each held to the extent.
#[inline(always)]
pub fn taps(s: i32, extent: i32, bilinear: bool) -> Taps {
    let last = extent - 1;
    if bilinear {
        let i = s >> 8;
        Taps {
            first: i.min(last).max(0),
            second: (i + 1).min(last).max(0),
            weight: (s & 255) as u32,
        }
    } else {
        let i = ((s + 128) >> 8).min(last).max(0);
        Taps {
            first: i,
            second: i,
            weight: 0,
        }
    }
}

/// The bilinear value of four texels, premultiplied: `t00` at the first tap
/// of both axes, `t10` at the second along x, `t01` at the second along y,
/// `t11` at both, `fx` and `fy` the second taps' weights. Each channel is
/// `(Σ v × wx × wy + 32768) >> 16`; with both weights 0 it is `t00`.
#[inline(always)]
pub fn bilinear(
    t00: [u32; 4],
    t10: [u32; 4],
    t01: [u32; 4],
    t11: [u32; 4],
    fx: u32,
    fy: u32,
) -> [u32; 4] {
    let w00 = (256 - fx) * (256 - fy);
    let w10 = fx * (256 - fy);
    let w01 = (256 - fx) * fy;
    let w11 = fx * fy;
    [
        (t00[0] * w00 + t10[0] * w10 + t01[0] * w01 + t11[0] * w11 + 32768) >> 16,
        (t00[1] * w00 + t10[1] * w10 + t01[1] * w01 + t11[1] * w11 + 32768) >> 16,
        (t00[2] * w00 + t10[2] * w10 + t01[2] * w01 + t11[2] * w11 + 32768) >> 16,
        (t00[3] * w00 + t10[3] * w10 + t01[3] * w01 + t11[3] * w11 + 32768) >> 16,
    ]
}

/// Most samples a pixel of a picture shrunk by averaging takes along one
/// axis.
pub const AREA_SAMPLES_MAX: i32 = 8;

/// How many samples along one axis a pixel of a picture shrunk by averaging
/// is the mean of, where it spans `$num / $den` texels: the span rounded up,
/// within `1..=AREA_SAMPLES_MAX`, in the integer type `$t`. `$num` is 0 or
/// more and `$den` above 0, each of any size the type holds: nothing here
/// adds the two. A `$den` of 0 gives 1.
macro_rules! area_samples_at {
    ($t:ty, $num:expr, $den:expr) => {
        (($num - 1).checked_div($den).unwrap_or(0) + 1)
            .max(1)
            .min(<$t>::from(AREA_SAMPLES_MAX))
    };
}
pub(super) use area_samples_at;

/// How many samples a pixel takes along an axis on which `num` fx of a
/// picture, 64 a texel, are shown on `den` fx of the surface.
#[inline(always)]
pub fn area_samples(num: i32, den: i32) -> i32 {
    area_samples_at!(i32, num, den)
}

/// Where sample `i` of `k` lies along a pixel, fx from its edge, for `i` in
/// `0..k` and `k` in `1..=AREA_SAMPLES_MAX`: the middle of the `i`th of `k`
/// equal parts, `((2i + 1) × 64 + k) / 2k`. One sample is at the centre.
#[inline(always)]
pub fn area_offset(i: i32, k: i32) -> i32 {
    ((2 * i + 1) * 64 + k).checked_div(2 * k).unwrap_or(32)
}

/// The mean, per channel, of `n` samples summed into `sum`, rounded to
/// nearest: `(sum + n / 2) / n`, for `n` up to `AREA_SAMPLES_MAX` squared.
pub fn area_mean(sum: [u32; 4], n: u32) -> [u32; 4] {
    let one = |c: u32| (c + n / 2).checked_div(n).unwrap_or(c);
    [one(sum[0]), one(sum[1]), one(sum[2]), one(sum[3])]
}
