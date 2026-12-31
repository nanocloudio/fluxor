//! Paints: the state's PAINT record evaluated at a device pixel. The
//! reference code for the PAINTS rules of the `VideoDraw` contract: the
//! inverse of the composed chain `M · T_record · P` and the pixel's point in
//! paint space, the gradient parameter `t` of each kind (`linear_t`,
//! `conical_t`, `sweep_t`), the extend modes and the stop interpolation,
//! and a pattern's tiling. Everything is i64, except a conical gradient's
//! discriminant, which is 128 bits, and its roots, divided in 128 bits
//! (`round::mul_add_div`); the lengths a pixel is measured against are
//! reduced before they are squared, so no input the validator admits can
//! overflow.

use core::cell::Cell;

use super::atlas::Digest;
use super::coverage::{atan2, isqrt};
use super::round::{div255, mul_add_div, Euclid};
use super::rules::premultiplied;
use super::source::Texels;
use fluxor_abi::contracts::picture_pack::Palette;
use fluxor_abi::contracts::video_draw::{
    Colour, Geometry, PRect, Paint, Stop, Transform, EXTEND_REFLECT, EXTEND_REPEAT,
    FILTER_BILINEAR, OPS_ALL, OP_GRADIENT_LINEAR, OP_GRADIENT_RADIAL, OP_GRADIENT_SWEEP,
    OP_PATTERN, STOP_CURRENT, STOP_PALETTE,
};

/// The pixel's offset from a gradient's origin is clamped to this many fx
/// per component (2^22 pixels) before any arithmetic.
const OFFSET_MAX: i64 = 1 << 28;

/// The lengths a linear gradient's direction is reduced below: its dot
/// products then stay under 2^45.
const LINEAR_REDUCED: i64 = 1 << 15;

fn clamp_offset(v: i64) -> i64 {
    v.clamp(-OFFSET_MAX, OFFSET_MAX)
}

/// The inverse of a composed chain `C`, 16.16: `ia = (d << 32) / det`, `ic
/// = −(c << 32) / det`, `ib = −(b << 32) / det`, `id = (a << 32) / det`
/// (floor division), kept when every entry fits i32.
#[derive(Clone, Copy, Debug)]
pub struct Inverse {
    ia: i64,
    ib: i64,
    ic: i64,
    id: i64,
    tx: i64,
    ty: i64,
}

impl Inverse {
    /// The inverse of `c`; `None` when `c` is singular: `det = 0`, or an
    /// entry of the inverse leaves i32. A singular chain paints nothing.
    pub fn of(c: &Transform) -> Option<Inverse> {
        let (a, b, cc, d) = (
            i64::from(c.a),
            i64::from(c.b),
            i64::from(c.c),
            i64::from(c.d),
        );
        let det = a * d - b * cc;
        if det == 0 {
            return None;
        }
        let entry = |n: i64| i32::try_from((n << 32).div_by(det)).ok().map(i64::from);
        Some(Inverse {
            ia: entry(d)?,
            ic: entry(-cc)?,
            ib: entry(-b)?,
            id: entry(a)?,
            tx: i64::from(c.tx),
            ty: i64::from(c.ty),
        })
    }

    /// The source point, fx, of device pixel `(px, py)`: its centre
    /// `(64 px + 32, 64 py + 32)` less the translation, through the
    /// inverse, `(ia u + ic v + 2^15) >> 16` and `(ib u + id v + 2^15) >>
    /// 16`, each clamped to ±2^31.
    #[inline]
    pub fn at(&self, px: i32, py: i32) -> (i64, i64) {
        self.at_fx(i64::from(px) * 64 + 32, i64::from(py) * 64 + 32)
    }

    /// The source point, fx, of the device point `(x, y)`, fx, by the rule
    /// of [`Self::at`].
    #[inline]
    pub fn at_fx(&self, x: i64, y: i64) -> (i64, i64) {
        let u = x - self.tx;
        let v = y - self.ty;
        let clamp = |s: i64| s.clamp(-(1 << 31), 1 << 31);
        (
            clamp((self.ia * u + self.ic * v + (1 << 15)) >> 16),
            clamp((self.ib * u + self.id * v + (1 << 15)) >> 16),
        )
    }
}

impl Inverse {
    /// How far the source point moves, 16.16 per device fx, along x and
    /// along y over a step of the device point in both: `|ia| + |ic|` and
    /// `|ib| + |id|`, the extents of a device pixel's image.
    pub fn span(&self) -> (i64, i64) {
        (self.ia.abs() + self.ic.abs(), self.ib.abs() + self.id.abs())
    }

    /// Say which inverse this is, device pixels counted from `origin`.
    pub(super) fn describe(&self, [ox, oy]: [i32; 2], to: &mut Digest) {
        let (x, y) = (i64::from(ox) * 64, i64::from(oy) * 64);
        to.numbers([self.ia, self.ib, self.ic, self.id]);
        to.numbers([self.tx - x, self.ty - y]);
    }
}

/// A gradient's parameter at a pixel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Param {
    /// The pixel takes the last stop's colour outright (a degenerate
    /// geometry).
    Last,
    /// `t`, 16.16.
    At(i64),
}

/// The linear gradient from `p0` to `p1` at paint-space point `(sx, sy)`:
/// `t = ((q · d') << 16) / ((d' · d') << n)`, `q` the offset from `p0`
/// clamped to ±2^28, `d' = d >> n` the direction `d = p1 − p0` halved the
/// fewest `n` times that bring both components below 2^15 (arithmetic
/// shift). `q` keeps its full precision and the `n` halvings return in the
/// divisor, so `t` is `(q · d) / (d · d)` to the precision of `d'` at any
/// length. `p0 = p1` is `Last`.
pub fn linear_t(p0: [i32; 2], p1: [i32; 2], sx: i64, sy: i64) -> Option<Param> {
    Some(Linear::of(p0, p1).t(sx, sy))
}

/// A linear gradient's line, reduced once: `p0`, `d'` and the divisor
/// `(d' · d') << n` (0 for `p0 = p1`). [`linear_t`] is `Linear::of` then
/// `t`; a shader keeps the `Linear` and pays only `t` a pixel.
#[derive(Clone, Copy)]
struct Linear {
    p0: [i64; 2],
    d: [i64; 2],
    den: i64,
}

impl Linear {
    fn of(p0: [i32; 2], p1: [i32; 2]) -> Linear {
        let mut d = [
            i64::from(p1[0]) - i64::from(p0[0]),
            i64::from(p1[1]) - i64::from(p0[1]),
        ];
        let p0 = [i64::from(p0[0]), i64::from(p0[1])];
        if d == [0, 0] {
            return Linear { p0, d, den: 0 };
        }
        let mut n = 0;
        while d.iter().any(|v| v.unsigned_abs() >= LINEAR_REDUCED as u64) {
            d = [d[0] >> 1, d[1] >> 1];
            n += 1;
        }
        Linear {
            p0,
            d,
            den: (d[0] * d[0] + d[1] * d[1]) << n,
        }
    }

    fn t(&self, sx: i64, sy: i64) -> Param {
        if self.den == 0 {
            return Param::Last;
        }
        let q = [clamp_offset(sx - self.p0[0]), clamp_offset(sy - self.p0[1])];
        let num = q[0] * self.d[0] + q[1] * self.d[1];
        Param::At((num << 16).div_by(self.den))
    }
}

/// The two-point conical gradient from circle `(c0, r0)` to `(c1, r1)` at
/// `(sx, sy)`, the canvas rule: `t` is the largest `s` whose circle
/// `(c0 + s dc, r0 + s dr)` passes through the point with a radius `>= 0`;
/// none is transparent (outside the cone of a focal point on or outside the
/// end circle). With `dc = c1 − c0`, `dr = r1 − r0`, `q` the offset from `c0`
/// (clamped to ±2^28), all six reduced together below 2^28 (at most a shift
/// or two: coordinates lie within `PATH_COORD_MAX`): `A = dc · dc − dr²`,
/// `B = q · dc + r0 dr`, `Cc = q · q − r0²`, each below 2^58; `s` solves
/// `A s² − 2 B s + Cc = 0`. The roots are taken without cancellation: `D =
/// B² − A Cc` in 128 bits (`< 0`: none), `Q = B + sign(B) isqrt(D)` (sign(0) = +), the roots
/// `Q / A` and `Cc / Q`, each 16.16 by `Euclid` division and saturated to
/// ±2^62; so a focal point within any distance of the end circle (`A`
/// near 0) keeps its finite root to full precision. `A = 0`: the one root
/// `Cc / 2B` (`None` when `B = 0`); `Q = 0` (`B = D = 0`): the double root
/// 0. The larger root with `r0 + s dr >= 0` wins, else the smaller if it
/// qualifies, else `None`. Identical circles are `Last`.
pub fn conical_t(c0: [i32; 2], r0: i32, c1: [i32; 2], r1: i32, sx: i64, sy: i64) -> Option<Param> {
    let dc = [
        i64::from(c1[0]) - i64::from(c0[0]),
        i64::from(c1[1]) - i64::from(c0[1]),
    ];
    let dr = i64::from(r1) - i64::from(r0);
    if dc == [0, 0] && dr == 0 {
        return Some(Param::Last);
    }
    let mut v = [
        clamp_offset(sx - i64::from(c0[0])),
        clamp_offset(sy - i64::from(c0[1])),
        dc[0],
        dc[1],
        i64::from(r0),
        dr,
    ];
    while v.iter().any(|x| x.unsigned_abs() >= CONICAL_REDUCED as u64) {
        for x in v.iter_mut() {
            *x >>= 1;
        }
    }
    // Each term is below 2^28, so each product is below 2^56 and each sum
    // of three below 2^58.
    let [qx, qy, dcx, dcy, r0, dr] = v;
    let a = dcx * dcx + dcy * dcy - dr * dr;
    let b = qx * dcx + qy * dcy + r0 * dr;
    let c = qx * qx + qy * qy - r0 * r0;
    let valid = |s: i64| radius_holds(s, r0, dr);
    if a == 0 {
        if b == 0 {
            return None;
        }
        let s = fixed_ratio(c, 2 * b);
        return valid(s).then_some(Param::At(s));
    }
    let disc = i128::from(b) * i128::from(b) - i128::from(a) * i128::from(c);
    if disc < 0 {
        return None;
    }
    // `D` is below 2^117, so its root is below 2^59 and `Q` below 2^60.
    let root = isqrt128(disc as u128) as i64;
    let q = if b >= 0 { b + root } else { b - root };
    let (s1, s2) = if q == 0 {
        (0, 0)
    } else {
        (fixed_ratio(q, a), fixed_ratio(c, q))
    };
    let (hi, lo) = (s1.max(s2), s1.min(s2));
    if valid(hi) {
        Some(Param::At(hi))
    } else if valid(lo) {
        Some(Param::At(lo))
    } else {
        None
    }
}

/// The lengths a conical gradient's terms are reduced below: their products
/// stay under 2^57 and the discriminant under 2^118.
const CONICAL_REDUCED: i64 = 1 << 28;

/// The most a conical root's `t` is, either sign: past it the root is as
/// far as the extend modes can tell.
const T_SATURATED: i128 = 1 << 62;

/// Whether the circle at `s` (16.16) has a radius `>= 0`: `(r0 << 16) + s
/// dr >= 0`, exactly. `r0 << 16` is below 2^44, so a product or a sum past
/// i64 has the sign of the product.
fn radius_holds(s: i64, r0: i64, dr: i64) -> bool {
    match s.checked_mul(dr) {
        Some(p) => p.checked_add(r0 << 16).map_or(p > 0, |v| v >= 0),
        None => (s > 0) == (dr > 0),
    }
}

/// `(n << 16) / d`, Euclidean (floor for `d > 0`, and for `d < 0` the
/// negated floor by `|d|`), saturated to ±`T_SATURATED`; 0 for `d = 0`,
/// which no caller passes.
fn fixed_ratio(n: i64, d: i64) -> i64 {
    let q = if d > 0 {
        mul_add_div(n, 1 << 16, 0, d)
    } else {
        -mul_add_div(n, 1 << 16, 0, d.wrapping_neg())
    };
    #[allow(
        clippy::manual_clamp,
        reason = "the conical root saturates to ±T_SATURATED; `clamp` would link its panic into every module"
    )]
    let t = q.max(-T_SATURATED).min(T_SATURATED);
    t as i64
}

/// The square root of `v`, rounded down.
fn isqrt128(v: u128) -> u64 {
    if v <= u128::from(u64::MAX) {
        return u64::from(isqrt(v as u64));
    }
    let mut rem = v;
    let mut root = 0u128;
    let mut bit = 1u128 << 126;
    while bit != 0 {
        if rem >= root + bit {
            rem -= root + bit;
            root = (root >> 1) + bit;
        } else {
            root >>= 1;
        }
        bit >>= 2;
    }
    root as u64
}

/// The sweep gradient about `c` from angle `start` to `end` (1/65,536
/// turn) at `(sx, sy)`: `t = ((θ − start) << 16) / (end − start)`, `θ` by
/// `coverage::atan2` of the offset (clamped to ±2^28). `start = end` is
/// `Last`.
pub fn sweep_t(c: [i32; 2], start: i32, end: i32, sx: i64, sy: i64) -> Option<Param> {
    let (start, end) = (i64::from(start), i64::from(end));
    if start == end {
        return Some(Param::Last);
    }
    let theta = i64::from(atan2(
        clamp_offset(sy - i64::from(c[1])),
        clamp_offset(sx - i64::from(c[0])),
    ));
    Some(Param::At(((theta - start) << 16).div_by(end - start)))
}

/// `t` extended over `[lo, hi]` (`lo < hi`) by `extend`.
fn extended(t: i64, lo: i64, hi: i64, extend: u8) -> i64 {
    let span = hi - lo;
    match extend {
        EXTEND_REPEAT => lo + (t - lo).rem_by(span),
        EXTEND_REFLECT => {
            let m = (t - lo).rem_by(2 * span);
            lo + if m <= span { m } else { 2 * span - m }
        }
        _ => t.max(lo).min(hi),
    }
}

/// A texel index `i` along an axis of `n` texels through a pattern's
/// extend mode: pad clamps, repeat wraps, reflect mirrors
/// (`m = i mod 2n`, `m < n ? m : 2n − 1 − m`).
fn tiled(i: i64, n: i64, extend: u8) -> u32 {
    let v = match extend {
        EXTEND_REPEAT => i.rem_by(n),
        EXTEND_REFLECT => {
            let m = i.rem_by(2 * n);
            if m < n {
                m
            } else {
                2 * n - 1 - m
            }
        }
        _ => i.max(0).min(n - 1),
    };
    v as u32
}

/// One pixel's value from a paint: `[r, g, b, a]`, straight or
/// premultiplied as `premultiplied` says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sample {
    pub v: [u32; 4],
    pub premultiplied: bool,
}

/// The most stops a shader tables; a paint with more reads its stops a
/// pixel (the same values).
const STOP_TABLE: usize = 16;

/// A paint's stops resolved once: each offset and its value in the
/// interpolation space.
#[derive(Clone, Copy)]
struct Stops {
    n: usize,
    offset: [i64; STOP_TABLE],
    value: [[u32; 4]; STOP_TABLE],
}

/// The state's paint evaluated at device pixels: the record, the inverse
/// of its chain into paint space, the current colour its current-colour
/// stops take, the palette its palette stops take (a picture pack's
/// gradient), and a pattern's texels; with what a pixel would otherwise
/// recompute (the stops, a linear gradient's reduced line) resolved once,
/// and the last gradient colour by its `t` (a row of a vertical gradient
/// has one `t`).
///
/// `OPS` is the paint operations it samples (`OP_GRADIENT_*`,
/// `OP_PATTERN`), every one by default: a geometry outside them samples
/// transparent, and its code is left out of a consumer that names fewer.
#[derive(Clone)]
pub struct Shader<'a, const OPS: u64 = OPS_ALL> {
    paint: Paint<'a>,
    inverse: Inverse,
    current: Colour,
    palette: Option<Palette<'a>>,
    texels: Option<Texels<'a>>,
    stops: Option<Stops>,
    linear: Option<Linear>,
    last: Cell<Option<(i64, [u32; 4])>>,
}

impl<'a> Shader<'a> {
    /// `paint` through `chain` (`M · T_record · P`, composed), its
    /// current-colour stops in `current`, a pattern over `texels` (the
    /// pixmap its `res` names), sampling every paint operation. `None`
    /// when the chain is singular: the record paints nothing.
    pub fn new(
        paint: Paint<'a>,
        chain: &Transform,
        current: Colour,
        texels: Option<Texels<'a>>,
    ) -> Option<Self> {
        Self::admitting(paint, chain, current, texels)
    }
}

impl<'a, const OPS: u64> Shader<'a, OPS> {
    /// As `Shader::new`, sampling the paint operations in `OPS` alone.
    pub fn admitting(
        paint: Paint<'a>,
        chain: &Transform,
        current: Colour,
        texels: Option<Texels<'a>>,
    ) -> Option<Self> {
        let linear = match paint.geometry {
            Geometry::Linear { x0, y0, x1, y1 } => Some(Linear::of([x0, y0], [x1, y1])),
            _ => None,
        };
        let mut shader = Shader {
            paint,
            inverse: Inverse::of(chain)?,
            current,
            palette: None,
            texels,
            stops: None,
            linear,
            last: Cell::new(None),
        };
        shader.stops = shader.table();
        Some(shader)
    }

    /// This shader resolving palette stops through `palette` (the pack's
    /// palette the state's PALETTE selects).
    pub fn with_palette(mut self, palette: Option<Palette<'a>>) -> Self {
        self.palette = palette;
        self.stops = self.table();
        self.last.set(None);
        self
    }

    /// The stops resolved, when they fit the table.
    fn table(&self) -> Option<Stops> {
        let n = self.paint.count();
        if n > STOP_TABLE {
            return None;
        }
        let mut t = Stops {
            n,
            offset: [0; STOP_TABLE],
            value: [[0; 4]; STOP_TABLE],
        };
        for i in 0..n {
            t.offset[i] = self.read_offset(i);
            t.value[i] = self.read_value(i);
        }
        Some(t)
    }

    /// The colour a stop resolves to, straight: an RGBA stop its own, a
    /// current-colour stop the current colour's rgb with the stop's alpha,
    /// a palette stop the entry's rgb with `div255(entry.a × stop.a)` (an
    /// entry the palette does not hold, which a parsed pack never names,
    /// is transparent).
    fn stop_colour(&self, stop: &Stop) -> [u32; 4] {
        let a = u32::from(stop.colour[3]);
        match stop.kind {
            STOP_CURRENT => [
                u32::from(self.current[0]),
                u32::from(self.current[1]),
                u32::from(self.current[2]),
                a,
            ],
            STOP_PALETTE => match self.palette.and_then(|p| p.entry(usize::from(stop.index))) {
                Some(e) => [
                    u32::from(e[0]),
                    u32::from(e[1]),
                    u32::from(e[2]),
                    div255(u32::from(e[3]) * a),
                ],
                None => [0; 4],
            },
            _ => stop.colour.map(u32::from),
        }
    }

    /// A stop's value in the interpolation space.
    fn stop_value(&self, i: usize) -> [u32; 4] {
        match &self.stops {
            Some(t) if i < t.n => t.value[i],
            _ => self.read_value(i),
        }
    }

    fn offset(&self, i: usize) -> i64 {
        match &self.stops {
            Some(t) if i < t.n => t.offset[i],
            _ => self.read_offset(i),
        }
    }

    /// Stop `i`'s value, read from the record.
    fn read_value(&self, i: usize) -> [u32; 4] {
        let Some(stop) = self.paint.stop(i) else {
            return [0; 4];
        };
        let c = self.stop_colour(&stop);
        if self.paint.premultiplied {
            premultiplied(c)
        } else {
            c
        }
    }

    /// Stop `i`'s offset, read from the record.
    fn read_offset(&self, i: usize) -> i64 {
        self.paint.stop(i).map_or(0, |s| i64::from(s.offset))
    }

    /// The gradient's colour at parameter `t` (the STOPS rule): under pad,
    /// `t < lo` takes the first stop and `t >= hi` the last; otherwise `t`
    /// is extended over the stops' span, `t' = hi` takes the last stop, and
    /// the segment `off_i <= t' < off_{i+1}` (the last such `i`, so of stops
    /// sharing an offset the later one begins there) interpolates with `f =
    /// ((t' − off_i) << 16) / (off_{i+1} − off_i)`, `(v_i (65536 − f) +
    /// v_{i+1} f + 2^15) >> 16` per channel.
    fn gradient(&self, t: Param) -> [u32; 4] {
        let n = self.paint.count();
        if n == 0 {
            return [0; 4];
        }
        let last = n - 1;
        let t = match t {
            Param::Last => return self.stop_value(last),
            Param::At(t) => t,
        };
        let (lo, hi) = (self.offset(0), self.offset(last));
        if hi == lo {
            return self.stop_value(if t < lo { 0 } else { last });
        }
        if t < lo && self.paint.extend != EXTEND_REPEAT && self.paint.extend != EXTEND_REFLECT {
            return self.stop_value(0);
        }
        let t = extended(t, lo, hi, self.paint.extend);
        if t >= hi {
            return self.stop_value(last);
        }
        let mut i = 0;
        while i + 1 < last && self.offset(i + 1) <= t {
            i += 1;
        }
        let (o0, o1) = (self.offset(i), self.offset(i + 1));
        if t < o0 {
            return self.stop_value(0);
        }
        let f = ((t - o0) << 16).div_by(o1 - o0);
        let (v0, v1) = (self.stop_value(i), self.stop_value(i + 1));
        let mut v = [0u32; 4];
        for (ch, out) in v.iter_mut().enumerate() {
            *out = ((u64::from(v0[ch]) * (65536 - f) as u64
                + u64::from(v1[ch]) * f as u64
                + (1 << 15))
                >> 16) as u32;
        }
        v
    }

    /// A pattern's premultiplied sample at paint-space point `(sx, sy)`:
    /// `S = 4 sx − 128` relative to the tile's origin, then the PIXMAP
    /// rule's nearest or bilinear taps, each texel index through the extend
    /// mode.
    fn pattern(&self, filter: u8, tile: PRect, sx: i64, sy: i64) -> [u32; 4] {
        let Some(texels) = self.texels.as_ref() else {
            return [0; 4];
        };
        let (w, h) = (i64::from(tile.w), i64::from(tile.h));
        if w == 0 || h == 0 {
            return [0; 4];
        }
        let extend = self.paint.extend;
        let (ox, oy) = (u32::from(tile.x), u32::from(tile.y));
        let s = (4 * sx - 128, 4 * sy - 128);
        if filter != FILTER_BILINEAR {
            let x = ox + tiled((s.0 + 128) >> 8, w, extend);
            let y = oy + tiled((s.1 + 128) >> 8, h, extend);
            return texels.texel(x, y);
        }
        let (i0, j0) = (s.0 >> 8, s.1 >> 8);
        let (fx, fy) = ((s.0 & 255) as u32, (s.1 & 255) as u32);
        let xa = ox + tiled(i0, w, extend);
        let xb = ox + tiled(i0 + 1, w, extend);
        let ya = oy + tiled(j0, h, extend);
        let yb = oy + tiled(j0 + 1, h, extend);
        let t = [
            texels.texel(xa, ya),
            texels.texel(xb, ya),
            texels.texel(xa, yb),
            texels.texel(xb, yb),
        ];
        let wt = [
            (256 - fx) * (256 - fy),
            fx * (256 - fy),
            (256 - fx) * fy,
            fx * fy,
        ];
        let mut v = [0u32; 4];
        for (ch, out) in v.iter_mut().enumerate() {
            *out =
                (t[0][ch] * wt[0] + t[1][ch] * wt[1] + t[2][ch] * wt[2] + t[3][ch] * wt[3] + 32768)
                    >> 16;
        }
        v
    }

    /// The paint at device pixel `(px, py)`; `None` where it is
    /// transparent (a conical pixel with no `t`).
    pub fn at(&self, px: i32, py: i32) -> Option<Sample> {
        let (sx, sy) = self.inverse.at(px, py);
        let t = match self.paint.geometry {
            Geometry::Linear { x0, y0, x1, y1 } if OPS & OP_GRADIENT_LINEAR != 0 => {
                match &self.linear {
                    Some(l) => l.t(sx, sy),
                    None => linear_t([x0, y0], [x1, y1], sx, sy)?,
                }
            }
            Geometry::Radial {
                cx0,
                cy0,
                r0,
                cx1,
                cy1,
                r1,
            } if OPS & OP_GRADIENT_RADIAL != 0 => {
                conical_t([cx0, cy0], r0, [cx1, cy1], r1, sx, sy)?
            }
            Geometry::Sweep { cx, cy, start, end } if OPS & OP_GRADIENT_SWEEP != 0 => {
                sweep_t([cx, cy], start, end, sx, sy)?
            }
            Geometry::Pattern { filter, tile, .. } if OPS & OP_PATTERN != 0 => {
                return Some(Sample {
                    v: self.pattern(filter, tile, sx, sy),
                    premultiplied: true,
                });
            }
            _ => return None,
        };
        let v = match t {
            Param::At(t) => match self.last.get() {
                Some((was, v)) if was == t => v,
                _ => {
                    let v = self.gradient(Param::At(t));
                    self.last.set(Some((t, v)));
                    v
                }
            },
            Param::Last => self.gradient(t),
        };
        Some(Sample {
            v,
            premultiplied: self.paint.premultiplied,
        })
    }

    /// Say what every sample is made of, device pixels counted from `origin`:
    /// shaders that say the same give the same pixels counted so.
    pub(super) fn describe(&self, origin: [i32; 2], to: &mut Digest) {
        self.inverse.describe(origin, to);
        let extend = i64::from(self.paint.extend);
        to.numbers([extend, i64::from(self.paint.premultiplied)]);
        to.numbers([i64::from(self.paint.kind())]);
        match self.paint.geometry {
            Geometry::Linear { x0, y0, x1, y1 } => to.numbers([x0, y0, x1, y1].map(i64::from)),
            Geometry::Radial {
                cx0,
                cy0,
                r0,
                cx1,
                cy1,
                r1,
            } => to.numbers([cx0, cy0, r0, cx1, cy1, r1].map(i64::from)),
            Geometry::Sweep { cx, cy, start, end } => {
                to.numbers([cx, cy, start, end].map(i64::from));
            }
            Geometry::Pattern { filter, tile, .. } => {
                to.numbers([tile.x, tile.y, tile.w, tile.h].map(i64::from));
                to.numbers([i64::from(filter)]);
                if let Some(texels) = &self.texels {
                    texels.describe(to);
                }
                return;
            }
        }
        // The stops as resolved: the colours a palette and the current colour
        // give them.
        for i in 0..self.paint.count() {
            to.numbers([self.offset(i)]);
            for v in self.stop_value(i) {
                to.bytes(&[v as u8]);
            }
        }
    }

    /// Whether every pixel of a row, and every pixel of a column, has one
    /// sample: a gradient along an axis of the device.
    pub(super) fn level(&self) -> [bool; 2] {
        let Some(l) = &self.linear else {
            return [false; 2];
        };
        let i = &self.inverse;
        // Along x the source point moves by `(ia, ib)`, along y by `(ic, id)`;
        // a component the line has none of does not count.
        let still = |x: i64, y: i64| (l.d[0] == 0 || x == 0) && (l.d[1] == 0 || y == 0);
        [still(i.ia, i.ib), still(i.ic, i.id)]
    }

    /// Whether every sample is premultiplied (a premultiplied gradient or a
    /// pattern): the sampled compositing rule, else the solid rule.
    pub fn premultiplied(&self) -> bool {
        self.paint.premultiplied || matches!(self.paint.geometry, Geometry::Pattern { .. })
    }
}
