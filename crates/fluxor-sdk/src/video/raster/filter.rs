//! The FILTERS rule's reference: a filter program run over a filter
//! group's pixels. Every image is premultiplied RGBA8, four bytes a pixel,
//! packed rows over one `Area` of device pixels; a pixel outside it counts
//! as transparent.

use super::coverage::{cdf, isqrt};
use super::round::{div255, Euclid};
use fluxor_abi::contracts::video_draw::filter::{
    self as f, blur_cells, blur_scale, pixels, whole, Primitive, Program,
};
use fluxor_abi::contracts::video_draw::{Colour, Rect};

/// Bytes a pixel.
const BPP: usize = 4;

/// The device pixels a program runs over: `w × h` from `(x, y)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Area {
    pub x: i32,
    pub y: i32,
    pub w: usize,
    pub h: usize,
}

impl Area {
    /// Bytes of one image over the area.
    pub const fn bytes(&self) -> usize {
        self.w * self.h * BPP
    }

    /// The byte of pixel `(px, py)`, `None` outside the area.
    fn at(&self, px: i64, py: i64) -> Option<usize> {
        let dx = usize::try_from(px - i64::from(self.x)).ok()?;
        let dy = usize::try_from(py - i64::from(self.y)).ok()?;
        (dx < self.w && dy < self.h).then(|| (dy * self.w + dx) * BPP)
    }
}

/// A premultiplied channel unpremultiplied: `(c × 255 + a / 2) / a`, at
/// most 255, 0 for `a = 0`.
pub fn unpremultiply(c: u8, a: u8) -> u8 {
    let a = u32::from(a);
    (u32::from(c) * 255 + a / 2)
        .checked_div(a)
        .map_or(0, |v| v.min(255) as u8)
}

/// Each pixel of `image` through `table` (`TO_LINEAR` or `TO_SRGB`):
/// unpremultiplied, mapped, premultiplied `div255(t × a)`.
fn through(image: &mut [u8], table: &[u8; 256]) {
    for px in image.chunks_exact_mut(BPP) {
        let a = px[3];
        for c in &mut px[..3] {
            let t = table[usize::from(unpremultiply(*c, a))];
            *c = div255(u32::from(t) * u32::from(a)) as u8;
        }
    }
}

/// `v` within `0..=255`.
#[allow(
    clippy::manual_clamp,
    reason = "`clamp` would link its panic into every module"
)]
fn channel(v: i64) -> i64 {
    v.max(0).min(255)
}

/// Round `n / d` to nearest, halves up; 0 for `d = 0`.
fn div_round(n: i64, d: i64) -> i64 {
    (2 * n + d).div_by(2 * d)
}

/// A pixel of `image`, as four channels.
fn pixel(image: &[u8], i: usize) -> [u32; 4] {
    image.get(i..i + BPP).map_or([0; 4], |p| {
        [
            u32::from(p[0]),
            u32::from(p[1]),
            u32::from(p[2]),
            u32::from(p[3]),
        ]
    })
}

/// Write four channels at byte `i`.
fn put(image: &mut [u8], i: usize, v: [u32; 4]) {
    if let Some(p) = image.get_mut(i..i + BPP) {
        for (o, c) in p.iter_mut().zip(v) {
            *o = c.min(255) as u8;
        }
    }
}

/// `s` OVER `b`, both premultiplied: `s + div255(b × (255 − s_a))`.
fn over(s: [u32; 4], b: [u32; 4]) -> [u32; 4] {
    let k = 255 - s[3].min(255);
    [
        s[0] + div255(b[0] * k),
        s[1] + div255(b[1] * k),
        s[2] + div255(b[2] * k),
        s[3] + div255(b[3] * k),
    ]
}

/// The working images a program runs with: the source graphic, the
/// result slots and two temporaries.
struct Images<'a> {
    area: Area,
    source: &'a [u8],
    slots: &'a mut [u8],
    results: usize,
}

impl Images<'_> {
    /// Slot `i`'s bytes: a result below `results`, then the temporaries.
    fn range(&self, i: usize) -> core::ops::Range<usize> {
        let n = self.area.bytes();
        i * n..i * n + n
    }

    /// Copy `input` into temporary `t` (0 or 1), in linear light under
    /// `linear`.
    fn load(&mut self, input: u8, t: usize, linear: bool) {
        let dst = self.range(self.results + t);
        let n = self.area.bytes();
        match input {
            f::SOURCE_GRAPHIC | f::SOURCE_ALPHA => {
                let (Some(src), Some(out)) = (self.source.get(..n), self.slots.get_mut(dst)) else {
                    return;
                };
                out.copy_from_slice(src);
                if input == f::SOURCE_ALPHA {
                    for px in out.chunks_exact_mut(BPP) {
                        px[..3].fill(0);
                    }
                }
            }
            slot => {
                let src = self.range(usize::from(slot));
                if src.end > dst.start {
                    return;
                }
                let Some((lo, hi)) = self.slots.split_at_mut_checked(dst.start) else {
                    return;
                };
                let (Some(src), Some(out)) = (lo.get(src), hi.get_mut(..n)) else {
                    return;
                };
                out.copy_from_slice(src);
            }
        }
        if linear {
            if let Some(out) = self.slots.get_mut(self.range(self.results + t)) {
                through(out, &f::TO_LINEAR);
            }
        }
    }

    /// The two temporaries.
    fn temps(&mut self) -> (&mut [u8], &mut [u8]) {
        let a = self.range(self.results);
        let n = self.area.bytes();
        self.slots
            .get_mut(a.start..a.start + 2 * n)
            .and_then(|both| both.split_at_mut_checked(n))
            .unwrap_or((&mut [], &mut []))
    }

    /// Temporary 0, cut to `subregion`, back in sRGB under `linear`, into
    /// result slot `result`.
    fn store(&mut self, result: u8, subregion: &Rect, linear: bool) {
        let area = self.area;
        let [x0, y0, x1, y1] = pixels(subregion);
        let a = self.range(self.results);
        let Some(out) = self.slots.get_mut(a.clone()) else {
            return;
        };
        at_pixels(area, out, |x, y, px| {
            if x < x0 || x >= x1 || y < y0 || y >= y1 {
                px.fill(0);
            }
        });
        if linear {
            through(out, &f::TO_SRGB);
        }
        let to = self.range(usize::from(result));
        if to.end > a.start {
            return;
        }
        let Some((lo, hi)) = self.slots.split_at_mut_checked(a.start) else {
            return;
        };
        if let (Some(to), Some(from)) = (lo.get_mut(to), hi.get(..a.len())) {
            to.copy_from_slice(from);
        }
    }
}

/// Bytes `run` needs in `slots` for a program of `results` result slots
/// over `area`: the slots and two temporaries.
pub const fn slots_bytes(results: u8, area: &Area) -> usize {
    (results as usize + 2) * area.bytes()
}

/// Run `program` over `area`: `source` the group's content (an image over
/// the area), `slots` at least `slots_bytes(program.results(), area)`,
/// `current` the current colour at LAYER_BEGIN. Where in `slots` the last
/// primitive's result lies, an image over the area; `None` when `slots` or
/// `source` is short.
pub fn run(
    program: &Program<'_>,
    area: Area,
    source: &[u8],
    slots: &mut [u8],
    current: Colour,
) -> Option<core::ops::Range<usize>> {
    let results = usize::from(program.results());
    let n = area.bytes();
    if source.len() < n || slots.len() < (results + 2) * n || n == 0 {
        return None;
    }
    let mut images = Images {
        area,
        source,
        slots,
        results,
    };
    let mut boxes = [Rect {
        x: 0,
        y: 0,
        w: 0,
        h: 0,
    }; f::RESULTS_MAX as usize];
    let mut last = 0u8;
    for p in program.primitives() {
        primitive(&mut images, &p, &boxes, current);
        images.store(p.result, &p.subregion, p.linear);
        if let Some(b) = boxes.get_mut(usize::from(p.result)) {
            *b = p.subregion;
        }
        last = p.result;
    }
    Some(images.range(usize::from(last)))
}

/// One primitive into temporary 0, before its subregion and colour space
/// are applied.
fn primitive(images: &mut Images<'_>, p: &Primitive<'_>, boxes: &[Rect], current: Colour) {
    let area = images.area;
    match p.op {
        f::BLUR => {
            images.load(p.input, 0, p.linear);
            let (a, b) = images.temps();
            blur(a, b, area, p.i32_at(0), p.i32_at(1));
        }
        f::OFFSET => {
            images.load(p.input, 1, p.linear);
            let (a, b) = images.temps();
            let (dx, dy) = (i64::from(whole(p.i32_at(0))), i64::from(whole(p.i32_at(1))));
            each(area, a, |x, y| {
                area.at(x - dx, y - dy).map_or([0; 4], |i| pixel(b, i))
            });
        }
        f::FLOOD => {
            let c = if p.byte(4) == 1 {
                current
            } else {
                [p.byte(0), p.byte(1), p.byte(2), p.byte(3)]
            };
            let mut v = [u32::from(c[0]), u32::from(c[1]), u32::from(c[2]), 0];
            if p.linear {
                for ch in &mut v[..3] {
                    *ch = u32::from(f::TO_LINEAR[*ch as usize & 255]);
                }
            }
            let a = u32::from(c[3]);
            let v = [div255(v[0] * a), div255(v[1] * a), div255(v[2] * a), a];
            let (out, _) = images.temps();
            each(area, out, |_, _| v);
        }
        f::COLOR_MATRIX => {
            images.load(p.input, 0, p.linear);
            let (a, _) = images.temps();
            let m = |i: usize| i64::from(p.i32_at(i));
            for px in a.chunks_exact_mut(BPP) {
                let al = px[3];
                let c = [
                    i64::from(unpremultiply(px[0], al)),
                    i64::from(unpremultiply(px[1], al)),
                    i64::from(unpremultiply(px[2], al)),
                    i64::from(al),
                ];
                let mut o = [0u32; 4];
                for (r, out) in o.iter_mut().enumerate() {
                    let s = m(5 * r) * c[0]
                        + m(5 * r + 1) * c[1]
                        + m(5 * r + 2) * c[2]
                        + m(5 * r + 3) * c[3]
                        + m(5 * r + 4) * 255
                        + (1 << 15);
                    *out = channel(s >> 16) as u32;
                }
                let na = o[3];
                for (dst, ch) in px.iter_mut().zip([o[0], o[1], o[2]]) {
                    *dst = div255(ch * na) as u8;
                }
                px[3] = na as u8;
            }
        }
        f::COMPOSITE | f::BLEND => {
            images.load(p.input, 0, p.linear);
            images.load(p.input2, 1, p.linear);
            let (a, b) = images.temps();
            let k = [p.i32_at(1), p.i32_at(2), p.i32_at(3), p.i32_at(4)];
            for (s, d) in a.chunks_exact_mut(BPP).zip(b.chunks_exact(BPP)) {
                let i = [s[0], s[1], s[2], s[3]];
                let i2 = [d[0], d[1], d[2], d[3]];
                let o = if p.op == f::BLEND {
                    blend(p.byte(0), i, i2)
                } else {
                    composite(p.byte(0), k, i, i2)
                };
                s.copy_from_slice(&o);
            }
        }
        f::MERGE => {
            if let Some(out) = images.slots.get_mut(images.range(images.results)) {
                out.fill(0);
            }
            for &input in p.merged() {
                images.load(input, 1, p.linear);
                let (a, b) = images.temps();
                for (o, s) in a.chunks_exact_mut(BPP).zip(b.chunks_exact(BPP)) {
                    let v = over(pixel(s, 0), pixel(o, 0));
                    put(o, 0, v);
                }
            }
        }
        f::COMPONENT_TRANSFER => {
            images.load(p.input, 0, p.linear);
            let (a, _) = images.temps();
            let t = |c: usize, v: u8| p.table(c).get(usize::from(v)).copied().unwrap_or(v);
            for px in a.chunks_exact_mut(BPP) {
                let al = px[3];
                let na = u32::from(t(3, al));
                for (c, ch) in px.iter_mut().take(3).enumerate() {
                    let v = t(c, unpremultiply(*ch, al));
                    *ch = div255(u32::from(v) * na) as u8;
                }
                px[3] = na as u8;
            }
        }
        f::MORPHOLOGY => {
            images.load(p.input, 0, p.linear);
            let (a, b) = images.temps();
            let dilate = p.byte(0) == f::DILATE;
            let (rx, ry) = (i64::from(p.u16_at(4)), i64::from(p.u16_at(6)));
            each(area, b, |x, y| extreme(a, area, dilate, (x, y), (1, 0), rx));
            each(area, a, |x, y| extreme(b, area, dilate, (x, y), (0, 1), ry));
        }
        f::TILE => {
            images.load(p.input, 1, p.linear);
            let (a, b) = images.temps();
            let tile = boxes.get(usize::from(p.input)).copied().unwrap_or(Rect {
                x: 0,
                y: 0,
                w: 0,
                h: 0,
            });
            let [tx0, ty0, tx1, ty1] = pixels(&tile);
            let (tw, th) = (tx1 - tx0, ty1 - ty0);
            each(area, a, |x, y| {
                if tw <= 0 || th <= 0 {
                    return [0; 4];
                }
                let sx = tx0 + (x - tx0).rem_by(tw);
                let sy = ty0 + (y - ty0).rem_by(th);
                area.at(sx, sy).map_or([0; 4], |i| pixel(b, i))
            });
        }
        _ => {}
    }
}

/// Visit each pixel of `image`, an image over `area`, with its device
/// coordinates.
fn at_pixels<F: FnMut(i64, i64, &mut [u8])>(area: Area, image: &mut [u8], mut f: F) {
    let (mut col, mut y) = (0usize, i64::from(area.y));
    for px in image.chunks_exact_mut(BPP) {
        f(i64::from(area.x) + col as i64, y, px);
        col += 1;
        if col >= area.w {
            col = 0;
            y += 1;
        }
    }
}

/// Fill `out`, an image over `area`, pixel by pixel from `f(x, y)`.
fn each<F: Fn(i64, i64) -> [u32; 4]>(area: Area, out: &mut [u8], f: F) {
    at_pixels(area, out, |x, y, px| put(px, 0, f(x, y)));
}

/// MORPHOLOGY along one axis: each channel's least (or greatest under
/// `dilate`) over the `2 r + 1` pixels about `(x, y)` along `step`, a pixel
/// outside the area transparent.
fn extreme(
    image: &[u8],
    area: Area,
    dilate: bool,
    (x, y): (i64, i64),
    step: (i64, i64),
    r: i64,
) -> [u32; 4] {
    let mut v = if dilate { [0; 4] } else { [255; 4] };
    for d in -r..=r {
        let p = area
            .at(x + d * step.0, y + d * step.1)
            .map_or([0; 4], |i| pixel(image, i));
        for (o, c) in v.iter_mut().zip(p) {
            *o = if dilate { (*o).max(c) } else { (*o).min(c) };
        }
    }
    v
}

/// COMPOSITE's `operator` of `i` with `i2`, premultiplied: OVER, IN, OUT,
/// ATOP and XOR by the Porter-Duff rules in `div255`; ARITHMETIC with
/// `k` (16.16) as `(k1 i i2 + 255 (k2 i + k3 i2) + 65,025 k4) / (255 ×
/// 65,536)` rounded, clamped to `0..=255` and each colour to the alpha.
pub fn composite(operator: u8, k: [i32; 4], i: [u8; 4], i2: [u8; 4]) -> [u8; 4] {
    let (ia, ba) = (u32::from(i[3]), u32::from(i2[3]));
    let mut o = [0u8; 4];
    for c in 0..4 {
        let (s, b) = (u32::from(i[c]), u32::from(i2[c]));
        let v = match operator {
            f::OVER => s + div255(b * (255 - ia)),
            f::IN => div255(s * ba),
            f::OUT => div255(s * (255 - ba)),
            f::ATOP => div255(s * ba + b * (255 - ia)),
            f::XOR => div255(s * (255 - ba) + b * (255 - ia)),
            _ => {
                let (s, b) = (i64::from(s), i64::from(b));
                let k = k.map(i64::from);
                let n = k[0] * s * b + 255 * (k[1] * s + k[2] * b) + 65_025 * k[3];
                channel(div_round(n, 255 << 16)) as u32
            }
        };
        o[c] = v.min(255) as u8;
    }
    if operator == f::ARITHMETIC {
        for c in 0..3 {
            o[c] = o[c].min(o[3]);
        }
    }
    o
}

/// The luminosity of an unpremultiplied colour: `(77 r + 151 g + 28 b +
/// 128) >> 8`.
fn lum(c: [i32; 3]) -> i32 {
    (77 * c[0] + 151 * c[1] + 28 * c[2] + 128) >> 8
}

/// The W3C ClipColor: a colour brought within `0..=255` toward its
/// luminosity.
fn clip_color(c: [i32; 3]) -> [i32; 3] {
    let l = i64::from(lum(c));
    let n = i64::from(c[0].min(c[1]).min(c[2]));
    let x = i64::from(c[0].max(c[1]).max(c[2]));
    let mut c = c.map(i64::from);
    if n < 0 {
        c = c.map(|v| l + div_round((v - l) * l, l - n));
    }
    if x > 255 {
        c = c.map(|v| l + div_round((v - l) * (255 - l), x - l));
    }
    c.map(|v| channel(v) as i32)
}

/// The W3C SetLum.
fn set_lum(c: [i32; 3], l: i32) -> [i32; 3] {
    let d = l - lum(c);
    clip_color(c.map(|v| v + d))
}

/// The W3C Sat.
fn sat(c: [i32; 3]) -> i32 {
    c[0].max(c[1]).max(c[2]) - c[0].min(c[1]).min(c[2])
}

/// The W3C SetSat: the largest channel `s`, the least 0, the middle
/// scaled between.
fn set_sat(c: [i32; 3], s: i32) -> [i32; 3] {
    let x = c[0].max(c[1]).max(c[2]);
    let n = c[0].min(c[1]).min(c[2]);
    if x <= n {
        return [0; 3];
    }
    let mut out = [0; 3];
    let mut max_done = false;
    let mut min_done = false;
    for (o, v) in out.iter_mut().zip(c) {
        *o = if v == x && !max_done {
            max_done = true;
            s
        } else if v == n && !min_done {
            min_done = true;
            0
        } else {
            div_round(i64::from(v - n) * i64::from(s), i64::from(x - n)) as i32
        };
    }
    out
}

/// A separable mode's `B(cb, cs)` on one unpremultiplied channel.
fn separable(mode: u8, cb: i32, cs: i32) -> i32 {
    let mul = |a: i32, b: i32| div255((a * b) as u32) as i32;
    let screen = |a: i32, b: i32| a + b - mul(a, b);
    let hard = |cb: i32, cs: i32| {
        if 2 * cs <= 255 {
            mul(cb, 2 * cs)
        } else {
            screen(cb, 2 * cs - 255)
        }
    };
    match mode {
        f::BLEND_MULTIPLY => mul(cb, cs),
        f::BLEND_SCREEN => screen(cb, cs),
        f::BLEND_OVERLAY => hard(cs, cb),
        f::BLEND_DARKEN => cb.min(cs),
        f::BLEND_LIGHTEN => cb.max(cs),
        f::BLEND_COLOR_DODGE => {
            if cb == 0 {
                0
            } else if cs == 255 {
                255
            } else {
                div_round(i64::from(cb) * 255, i64::from(255 - cs)).min(255) as i32
            }
        }
        f::BLEND_COLOR_BURN => {
            if cb == 255 {
                255
            } else if cs == 0 {
                0
            } else {
                255 - div_round(i64::from(255 - cb) * 255, i64::from(cs)).min(255) as i32
            }
        }
        f::BLEND_HARD_LIGHT => hard(cb, cs),
        f::BLEND_SOFT_LIGHT => {
            let (b, s) = (i64::from(cb), i64::from(cs));
            if 2 * s <= 255 {
                (b - div_round((255 - 2 * s) * b * (255 - b), 65_025)) as i32
            } else {
                let d = if 4 * b <= 255 {
                    div_round(((16 * b - 12 * 255) * b + 4 * 65_025) * b, 65_025)
                } else {
                    i64::from(isqrt((b * 255) as u64))
                };
                (b + div_round((2 * s - 255) * (d - b), 255)) as i32
            }
        }
        f::BLEND_DIFFERENCE => (cb - cs).abs(),
        f::BLEND_EXCLUSION => cb + cs - 2 * mul(cb, cs),
        _ => cs,
    }
}

/// BLEND's `mode` of `s` (the source, `in`) onto `b` (the backdrop, `in2`),
/// both premultiplied, by the W3C compositing rules: `B` on the
/// unpremultiplied colours (luminosity `(77 r + 151 g + 28 b + 128) >> 8`
/// for the non-separable modes, each division rounded to nearest), then
/// colour `(255 (s (255 − b_a) + b (255 − s_a)) + s_a b_a B + 32,512) /
/// 65,025` and alpha `s_a + b_a − div255(s_a b_a)`, the colour at most the
/// alpha.
pub fn blend(mode: u8, s: [u8; 4], b: [u8; 4]) -> [u8; 4] {
    let (sa, ba) = (s[3], b[3]);
    let cs = [0, 1, 2].map(|c| i32::from(unpremultiply(s[c], sa)));
    let cb = [0, 1, 2].map(|c| i32::from(unpremultiply(b[c], ba)));
    let mixed = match mode {
        f::BLEND_HUE => set_lum(set_sat(cs, sat(cb)), lum(cb)),
        f::BLEND_SATURATION => set_lum(set_sat(cb, sat(cs)), lum(cb)),
        f::BLEND_COLOR => set_lum(cs, lum(cb)),
        f::BLEND_LUMINOSITY => set_lum(cb, lum(cs)),
        _ => [0, 1, 2].map(|c| channel(i64::from(separable(mode, cb[c], cs[c]))) as i32),
    };
    let (sa32, ba32) = (u32::from(sa), u32::from(ba));
    let alpha = (sa32 + ba32 - div255(sa32 * ba32)).min(255);
    let mut o = [0u8; 4];
    for c in 0..3 {
        let n = 255 * (u32::from(s[c]) * (255 - ba32) + u32::from(b[c]) * (255 - sa32))
            + sa32 * ba32 * mixed[c] as u32
            + 32_512;
        o[c] = (n / 65_025).min(alpha) as u8;
    }
    o[3] = alpha as u8;
    o
}

/// BLUR of temporary `a` into itself, `b` the other temporary: x then y
/// (`blur_line`), a sigma of 0 leaving its axis.
fn blur(a: &mut [u8], b: &mut [u8], area: Area, sx: i32, sy: i32) {
    let row = area.w * BPP;
    for y in 0..area.h {
        blur_line(a, b, (y * row, BPP, area.w), area.x, sx);
    }
    for x in 0..area.w {
        blur_line(b, a, (x * BPP, row, area.h), area.y, sy);
    }
}

/// The most taps either side of a blur's centre: `blur_cells` of a sigma
/// of at most `BLUR_HALVE_ABOVE` after halving.
const TAPS: usize = 6;

/// One line of a blur along an axis: `count` pixels of `src` from byte
/// `base`, `step` bytes apart, the first at device `origin`, blurred into
/// the same pixels of `dst` by the BLUR rule (cells of `2^k` pixels from
/// device 0, each cell's mean, the kernel over cells, the cells
/// interpolated back). `src`'s line is used as scratch.
fn blur_line(
    src: &mut [u8],
    dst: &mut [u8],
    (base, step, count): (usize, usize, usize),
    origin: i32,
    sigma: i32,
) {
    let px = |i: usize| base + i * step;
    if sigma <= 0 || count == 0 {
        for i in 0..count {
            let v = pixel(src, px(i));
            put(dst, px(i), v);
        }
        return;
    }
    let k = blur_scale(sigma);
    let s = i64::from(sigma >> k);
    let n = (blur_cells(sigma) as usize).min(TAPS);
    let mut w = [0i64; TAPS + 1];
    let mut sides = 0;
    for (j, wj) in w.iter_mut().enumerate().skip(1).take(n) {
        let j = j as i64;
        *wj = cdf(64 * j + 32, s) - cdf(64 * j - 32, s);
        sides += *wj;
    }
    w[0] = 65_536 - 2 * sides;
    let origin = i64::from(origin);
    let end = origin + count as i64;
    let c0 = origin >> k;
    let cells = (((end - 1) >> k) - c0 + 1) as usize;
    let size = 1i64 << k;
    // The cells' means into `dst`'s line, one a pixel slot from the first.
    for c in 0..cells {
        let lo = ((c0 + c as i64) << k).max(origin);
        let hi = ((c0 + c as i64 + 1) << k).min(end);
        let mut sum = [0u32; 4];
        for x in lo..hi {
            let v = pixel(src, px((x - origin) as usize));
            for (t, ch) in sum.iter_mut().zip(v) {
                *t += ch;
            }
        }
        put(dst, px(c), sum.map(|t| (t + (1 << k >> 1)) >> k));
    }
    // The kernel over the cells, into `src`'s line.
    let cell = |dst: &[u8], c: i64| {
        if (0..cells as i64).contains(&c) {
            pixel(dst, px(c as usize))
        } else {
            [0; 4]
        }
    };
    for c in 0..cells as i64 {
        let mut acc = [0i64; 4];
        for j in -(n as i64)..=n as i64 {
            let wj = w[j.unsigned_abs() as usize];
            for (t, ch) in acc.iter_mut().zip(cell(dst, c + j)) {
                *t += wj * i64::from(ch);
            }
        }
        put(
            src,
            px(c as usize),
            acc.map(|t| ((t + 32_768) >> 16) as u32),
        );
    }
    // Each pixel from the cells either side of its centre.
    let conv = |src: &[u8], c: i64| cell(src, c - c0);
    for i in 0..count {
        let x = origin + i as i64;
        let u = 2 * x + 1 - size;
        let c = u >> (k + 1);
        let fr = (u - (c << (k + 1))) as u32;
        let (va, vb) = (conv(src, c), conv(src, c + 1));
        let two = 2u32 << k;
        let mut v = [0u32; 4];
        for ch in 0..4 {
            v[ch] = (va[ch] * (two - fr) + vb[ch] * fr + (1 << k)) >> (k + 1);
        }
        put(dst, px(i), v);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_whole_blur_keeps_a_flat_image() {
        let area = Area {
            x: 3,
            y: 5,
            w: 40,
            h: 1,
        };
        let mut a = [0u8; 160];
        for px in a.chunks_exact_mut(4) {
            px.copy_from_slice(&[10, 20, 30, 200]);
        }
        let mut b = [0u8; 160];
        blur(&mut a, &mut b, area, 64, 0);
        assert_eq!(&a[80..84], &[10, 20, 30, 200]);
    }
}
