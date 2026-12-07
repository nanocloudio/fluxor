//! Variable fonts: the instance a bake draws at, and the deltas that move a
//! glyph's outline, its advance and the face's metrics there.
//!
//! The `variations` param (`options::variations`) names axis values in user
//! units. Each is clamped to its `fvar` axis range and normalised to -1..1
//! (F2DOT14) against the axis's min, default and max, then mapped through
//! `avar` (version 1 segment maps); every axis it does not name stays at
//! its default (0). Deltas are scaled by each region's scalar at those
//! coordinates: `gvar` (TrueType outlines and phantom points), `HVAR`
//! (advances), `MVAR` (metrics) and the item variation store `CFF2`'s
//! `blend` reads. Normalisation, `avar` and the scalars follow HarfBuzz,
//! which shapes and draws these fonts in the browsers a pack is held to.
//!
//! Every read is bounds-checked: a malformed table reads as no deltas.

use super::options;
use super::ttf::{be16, be32, bei16, Sfnt};

/// The axes an instance sets; a font's axes past these stay at their
/// defaults.
pub const MAX_AXES: usize = 64;

/// The coordinates a bake draws at.
#[derive(Clone, Copy)]
pub struct Instance {
    /// The font's `fvar` axes (at most `MAX_AXES`); 0 for a static font.
    pub axes: usize,
    /// Each axis's user coordinate, 16.16, clamped to its range.
    pub user: [i32; MAX_AXES],
    /// Each axis's normalised coordinate after `avar`, F2DOT14.
    pub coords: [i16; MAX_AXES],
}

impl Instance {
    /// A static font's: no axes.
    pub const NONE: Instance = Instance {
        axes: 0,
        user: [0; MAX_AXES],
        coords: [0; MAX_AXES],
    };

    /// The instance `variations` names in `sfnt`'s `fvar` space: each named
    /// axis at its value clamped to the axis's range (an axis the font does
    /// not have is ignored; the last setting of an axis wins), the others at
    /// their defaults. `variations` has passed `options::variations`; a
    /// font without `fvar` is `NONE`.
    pub fn new(sfnt: &Sfnt, variations: &[u8]) -> Instance {
        let Some(fvar) = sfnt.table(b"fvar") else {
            return Instance::NONE;
        };
        let mut inst = Instance::NONE;
        inst.axes = axes(fvar).min(MAX_AXES);
        for i in 0..inst.axes {
            inst.user[i] = axis(fvar, i).2;
        }
        let _ = options::variations(variations, |tag, value| {
            for i in 0..inst.axes {
                let (t, min, _, max) = axis(fvar, i);
                if t == tag {
                    inst.user[i] = value.max(min.min(max)).min(max);
                }
            }
        });
        for i in 0..inst.axes {
            let (_, min, default, max) = axis(fvar, i);
            inst.coords[i] = normalise(min, default, max, inst.user[i]);
        }
        if let Some(avar) = sfnt.table(b"avar") {
            map_avar(avar, &mut inst.coords[..inst.axes]);
        }
        inst
    }

    /// The normalised coordinates, one an axis.
    pub fn coords(&self) -> &[i16] {
        &self.coords[..self.axes]
    }

    /// Whether every axis is at its default: the outlines, advances and
    /// metrics are the font's own.
    pub fn is_default(&self) -> bool {
        self.coords().iter().all(|&c| c == 0)
    }
}

/// The number of whole axis records in `fvar`.
pub fn axes(fvar: &[u8]) -> usize {
    let at = be16(fvar, 4).unwrap_or(0) as usize;
    let count = be16(fvar, 8).unwrap_or(0) as usize;
    let size = be16(fvar, 10).unwrap_or(0) as usize;
    if size < 20 {
        return 0;
    }
    (0..count)
        .take_while(|i| fvar.len() >= at + (i + 1) * size)
        .count()
}

/// Axis `i` of `fvar`: its tag, min, default and max (16.16).
pub fn axis(fvar: &[u8], i: usize) -> (u32, i32, i32, i32) {
    let at = be16(fvar, 4).unwrap_or(0) as usize + i * be16(fvar, 10).unwrap_or(20) as usize;
    let v = |k: usize| be32(fvar, at + k).unwrap_or(0) as i32;
    (v(0) as u32, v(4), v(8), v(12))
}

/// `n / d` rounded half away from zero, `d > 0`.
fn div_round(n: i64, d: i64) -> i64 {
    if n >= 0 {
        (2 * n + d) / (2 * d)
    } else {
        -((-2 * n + d) / (2 * d))
    }
}

/// `v` held to `lo..=hi`: `Ord::clamp` would link its panic into the module.
#[allow(
    clippy::manual_clamp,
    reason = "the one bound font_bake's variation arithmetic uses, written without clamp's panic"
)]
pub fn within(v: i64, lo: i64, hi: i64) -> i64 {
    v.max(lo).min(hi)
}

/// `v` normalised against the axis's `min`, `default` and `max` (all
/// 16.16), F2DOT14: `(v − default) / (default − min)` below the default,
/// `(v − default) / (max − default)` above it, rounded.
pub fn normalise(min: i32, default: i32, max: i32, v: i32) -> i16 {
    let (v, d) = (i64::from(v), i64::from(default));
    let n = if v < d && d > i64::from(min) {
        div_round((v - d) * 16384, d - i64::from(min))
    } else if v > d && i64::from(max) > d {
        div_round((v - d) * 16384, i64::from(max) - d)
    } else {
        0
    };
    within(n, -16384, 16384) as i16
}

/// Map `coords` through `avar`'s segment maps (version 1), each axis by its
/// own: below the first `from` and at or past a later one, shifted with it;
/// between two, interpolated and rounded.
fn map_avar(avar: &[u8], coords: &mut [i16]) {
    if be16(avar, 0) != Some(1) {
        return;
    }
    let axes = be16(avar, 6).unwrap_or(0) as usize;
    let mut at = 8;
    for c in coords.iter_mut().take(axes) {
        let Some(count) = be16(avar, at) else { return };
        let count = count as usize;
        let pair = |k: usize| {
            (
                i64::from(bei16(avar, at + 2 + k * 4).unwrap_or(0)),
                i64::from(bei16(avar, at + 4 + k * 4).unwrap_or(0)),
            )
        };
        if avar.len() < at + 2 + count * 4 {
            return;
        }
        let v = i64::from(*c);
        let mapped = if count == 0 {
            v
        } else if count == 1 || v <= pair(0).0 {
            v - pair(0).0 + pair(0).1
        } else {
            let mut i = 1;
            while i < count - 1 && v > pair(i).0 {
                i += 1;
            }
            let ((f0, t0), (f1, t1)) = (pair(i - 1), pair(i));
            if v >= f1 {
                v - f1 + t1
            } else if f0 == f1 {
                t0
            } else {
                t0 + div_round((t1 - t0) * (v - f0), f1 - f0)
            }
        };
        *c = within(mapped, -16384, 16384) as i16;
        at += 2 + count * 4;
    }
}

/// One axis's factor of a region's scalar at `coord`: the tent `start ..
/// peak .. end` (all F2DOT14); a peak of 0, or a region that is not one
/// (start past peak, peak past end, or spanning 0), does not limit it.
fn axis_factor(start: i32, peak: i32, end: i32, coord: i32) -> f32 {
    if peak == 0 || coord == peak {
        return 1.0;
    }
    if coord == 0 {
        return 0.0;
    }
    if start > peak || peak > end || (start < 0 && end > 0) {
        return 1.0;
    }
    if coord <= start || end <= coord {
        return 0.0;
    }
    if coord < peak {
        (coord - start) as f32 / (peak - start) as f32
    } else {
        (end - coord) as f32 / (end - peak) as f32
    }
}

/// An item variation store (`HVAR`, `MVAR`, `CFF2`).
#[derive(Clone, Copy)]
pub struct Store<'a> {
    data: &'a [u8],
}

impl<'a> Store<'a> {
    pub fn new(data: &'a [u8]) -> Store<'a> {
        Store { data }
    }

    /// Region `r`'s scalar at `coords`: the product of its axes' factors.
    fn region(&self, r: usize, coords: &[i16]) -> f32 {
        let d = self.data;
        let Some(list) = be32(d, 2).map(|o| o as usize) else {
            return 0.0;
        };
        let axes = be16(d, list).unwrap_or(0) as usize;
        if r >= be16(d, list + 2).unwrap_or(0) as usize {
            return 0.0;
        }
        let mut s = 1.0;
        for a in 0..axes {
            let at = list + 4 + (r * axes + a) * 6;
            let v = |k: usize| i32::from(bei16(d, at + k).unwrap_or(0));
            let coord = i32::from(coords.get(a).copied().unwrap_or(0));
            s *= axis_factor(v(0), v(2), v(4), coord);
            if s == 0.0 {
                break;
            }
        }
        s
    }

    /// Item data `outer`'s bytes, with its region count, word count and
    /// whether its deltas are long.
    fn data(&self, outer: u16) -> Option<(&'a [u8], usize, usize, bool)> {
        let d = self.data;
        if be16(d, 0)? != 1 || outer >= be16(d, 6)? {
            return None;
        }
        let at = be32(d, 8 + usize::from(outer) * 4)? as usize;
        let ivd = d.get(at..)?;
        let words = be16(ivd, 2)?;
        Some((
            ivd,
            be16(ivd, 4)? as usize,
            usize::from(words & 0x7FFF),
            words & 0x8000 != 0,
        ))
    }

    /// The delta of item `(outer, inner)` at `coords`.
    pub fn delta(&self, outer: u16, inner: u16, coords: &[i16]) -> f32 {
        let Some((ivd, regions, words, long)) = self.data(outer) else {
            return 0.0;
        };
        if inner >= be16(ivd, 0).unwrap_or(0) || words > regions {
            return 0.0;
        }
        let (wide, narrow) = if long { (4, 2) } else { (2, 1) };
        let row = words * wide + (regions - words) * narrow;
        let mut at = 6 + regions * 2 + usize::from(inner) * row;
        let mut sum = 0.0;
        for k in 0..regions {
            let size = if k < words { wide } else { narrow };
            let v = match size {
                4 => be32(ivd, at).map(|v| v as i32),
                2 => bei16(ivd, at).map(i32::from),
                _ => ivd.get(at).map(|&b| i32::from(b as i8)),
            };
            at += size;
            let Some(v) = v else { return 0.0 };
            if v != 0 {
                let r = be16(ivd, 6 + k * 2).unwrap_or(u16::MAX) as usize;
                sum += v as f32 * self.region(r, coords);
            }
        }
        sum
    }

    /// The scalars of item data `outer`'s regions at `coords`, into `out`
    /// (CFF2's `blend`): how many.
    pub fn scalars(&self, outer: u16, coords: &[i16], out: &mut [f32]) -> usize {
        let Some((ivd, regions, _, _)) = self.data(outer) else {
            return 0;
        };
        let n = regions.min(out.len());
        for (k, s) in out.iter_mut().enumerate().take(n) {
            let r = be16(ivd, 6 + k * 2).unwrap_or(u16::MAX) as usize;
            *s = self.region(r, coords);
        }
        n
    }
}

/// Entry `i` of a delta-set index map (`HVAR`'s advance mapping): its outer
/// and inner indices; past the map's end, its last entry.
fn map_index(map: &[u8], i: u32) -> Option<(u16, u16)> {
    let format = *map.first()?;
    let entry = *map.get(1)?;
    let (count, at) = if format == 0 {
        (u32::from(be16(map, 2)?), 4)
    } else {
        (be32(map, 2)?, 6)
    };
    if count == 0 {
        return None;
    }
    let size = usize::from((entry >> 4) & 3) + 1;
    let inner_bits = u32::from(entry & 0x0F) + 1;
    let at = at + i.min(count - 1) as usize * size;
    let bytes = map.get(at..at + size)?;
    let v = bytes.iter().fold(0u32, |v, &b| (v << 8) | u32::from(b));
    Some((
        (v >> inner_bits) as u16,
        (v & ((1 << inner_bits) - 1)) as u16,
    ))
}

/// `glyph`'s advance delta from `HVAR`, when the font has one.
pub fn hvar_advance(hvar: &[u8], glyph: u16, coords: &[i16]) -> f32 {
    let store = be32(hvar, 4).unwrap_or(0) as usize;
    let mapping = be32(hvar, 8).unwrap_or(0) as usize;
    let Some(s) = hvar.get(store..).filter(|_| store != 0) else {
        return 0.0;
    };
    let (outer, inner) = if mapping == 0 {
        (0, glyph)
    } else {
        match hvar
            .get(mapping..)
            .and_then(|m| map_index(m, u32::from(glyph)))
        {
            Some(oi) => oi,
            None => return 0.0,
        }
    };
    Store::new(s).delta(outer, inner, coords)
}

/// The `MVAR` delta of the metric `tag` (`hasc`, `xhgt`, …) at `coords`.
pub fn mvar(mvar: &[u8], tag: &[u8; 4], coords: &[i16]) -> f32 {
    let size = be16(mvar, 6).unwrap_or(0) as usize;
    let count = be16(mvar, 8).unwrap_or(0) as usize;
    let store = be16(mvar, 10).unwrap_or(0) as usize;
    if size < 8 || store == 0 {
        return 0.0;
    }
    let want = u32::from_be_bytes(*tag);
    for i in 0..count {
        let at = 12 + i * size;
        if be32(mvar, at) == Some(want) {
            let (Some(outer), Some(inner)) = (be16(mvar, at + 4), be16(mvar, at + 6)) else {
                return 0.0;
            };
            return mvar
                .get(store..)
                .map_or(0.0, |s| Store::new(s).delta(outer, inner, coords));
        }
    }
    0.0
}

/// Where a glyph's `gvar` deltas go, a tuple at a time.
pub trait Deltas {
    /// A tuple begins: its scalar (never 0), and whether it lists its points
    /// (the rest take IUP) or moves every one.
    fn begin(&mut self, scalar: f32, explicit: bool);
    /// Point `point` moves by `(dx, dy)`, before the scalar.
    fn delta(&mut self, point: usize, dx: f32, dy: f32);
    /// The tuple ends.
    fn end(&mut self);
}

/// Packed point numbers: the first byte's count (two bytes past 0x7F; 0 is
/// every point), then runs of byte or word increments.
struct PointNumbers<'a> {
    d: &'a [u8],
    at: usize,
    left: usize,
    run: usize,
    words: bool,
    last: usize,
}

impl<'a> PointNumbers<'a> {
    /// The numbers at `at`: `None` when the run is every point.
    fn read(d: &'a [u8], at: usize) -> Option<(Option<PointNumbers<'a>>, usize)> {
        let b0 = *d.get(at)?;
        let (count, at) = if b0 & 0x80 != 0 {
            (
                usize::from(b0 & 0x7F) << 8 | usize::from(*d.get(at + 1)?),
                at + 2,
            )
        } else {
            (usize::from(b0), at + 1)
        };
        if count == 0 {
            return Some((None, at));
        }
        let mut p = PointNumbers {
            d,
            at,
            left: count,
            run: 0,
            words: false,
            last: 0,
        };
        let start = p.clone_at();
        while p.left > 0 {
            p.next()?;
        }
        Some((Some(start), p.at))
    }

    fn clone_at(&self) -> PointNumbers<'a> {
        PointNumbers {
            d: self.d,
            at: self.at,
            left: self.left,
            run: 0,
            words: false,
            last: 0,
        }
    }

    fn count(&self) -> usize {
        self.left
    }

    fn next(&mut self) -> Option<usize> {
        if self.left == 0 {
            return None;
        }
        if self.run == 0 {
            let c = *self.d.get(self.at)?;
            self.at += 1;
            self.words = c & 0x80 != 0;
            self.run = usize::from(c & 0x7F) + 1;
        }
        let v = if self.words {
            let v = be16(self.d, self.at)?;
            self.at += 2;
            usize::from(v)
        } else {
            let v = *self.d.get(self.at)?;
            self.at += 1;
            usize::from(v)
        };
        self.run -= 1;
        self.left -= 1;
        self.last += v;
        Some(self.last)
    }
}

/// Packed deltas: runs of zeros, bytes, words or longs.
struct PackedDeltas<'a> {
    d: &'a [u8],
    at: usize,
    run: usize,
    kind: u8,
}

impl<'a> PackedDeltas<'a> {
    fn new(d: &'a [u8], at: usize) -> PackedDeltas<'a> {
        PackedDeltas {
            d,
            at,
            run: 0,
            kind: 0,
        }
    }

    fn next(&mut self) -> Option<i32> {
        if self.run == 0 {
            let c = *self.d.get(self.at)?;
            self.at += 1;
            self.kind = c >> 6;
            self.run = usize::from(c & 0x3F) + 1;
        }
        self.run -= 1;
        Some(match self.kind {
            2 => 0,
            1 => {
                let v = bei16(self.d, self.at)?;
                self.at += 2;
                i32::from(v)
            }
            3 => {
                let v = be32(self.d, self.at)? as i32;
                self.at += 4;
                v
            }
            _ => {
                let v = *self.d.get(self.at)? as i8;
                self.at += 1;
                i32::from(v)
            }
        })
    }

    /// Past `n` deltas: where the next array starts.
    fn skip(mut self, n: usize) -> Option<usize> {
        for _ in 0..n {
            self.next()?;
        }
        Some(self.at)
    }
}

/// The `gvar` table.
#[derive(Clone, Copy)]
pub struct Gvar<'a> {
    data: &'a [u8],
    axes: usize,
    shared: usize,
    shared_count: usize,
    glyphs: u16,
    long: bool,
    array: usize,
}

impl<'a> Gvar<'a> {
    pub fn parse(data: &'a [u8]) -> Option<Gvar<'a>> {
        if be16(data, 0)? != 1 {
            return None;
        }
        Some(Gvar {
            data,
            axes: be16(data, 4)? as usize,
            shared_count: be16(data, 6)? as usize,
            shared: be32(data, 8)? as usize,
            glyphs: be16(data, 12)?,
            long: be16(data, 14)? & 1 != 0,
            array: be32(data, 16)? as usize,
        })
    }

    fn glyph_data(&self, glyph: u16) -> Option<&'a [u8]> {
        if glyph >= self.glyphs {
            return None;
        }
        let g = usize::from(glyph);
        let (a, b) = if self.long {
            (
                be32(self.data, 20 + g * 4)? as usize,
                be32(self.data, 24 + g * 4)? as usize,
            )
        } else {
            (
                be16(self.data, 20 + g * 2)? as usize * 2,
                be16(self.data, 22 + g * 2)? as usize * 2,
            )
        };
        if b <= a {
            return None;
        }
        self.data.get(self.array + a..self.array + b)
    }

    /// The scalar of a tuple whose header's coordinates start at `peak`
    /// (in `h`), with `start`/`end` after it when `intermediate`.
    fn scalar(&self, peak: &[u8], inter: Option<&[u8]>, coords: &[i16]) -> f32 {
        let mut s = 1.0;
        for a in 0..self.axes {
            let p = i32::from(bei16(peak, a * 2).unwrap_or(0));
            let v = i32::from(coords.get(a).copied().unwrap_or(0));
            if p == 0 || v == p {
                continue;
            }
            match inter {
                Some(i) => {
                    let start = i32::from(bei16(i, a * 2).unwrap_or(0));
                    let end = i32::from(bei16(i, (self.axes + a) * 2).unwrap_or(0));
                    if start > p || p > end || (start < 0 && end > 0) {
                        continue;
                    }
                    if v < start || v > end {
                        return 0.0;
                    }
                    if v < p {
                        if p != start {
                            s *= (v - start) as f32 / (p - start) as f32;
                        }
                    } else if p != end {
                        s *= (end - v) as f32 / (end - p) as f32;
                    }
                }
                None => {
                    if v == 0 || v < p.min(0) || v > p.max(0) {
                        return 0.0;
                    }
                    s *= v as f32 / p as f32;
                }
            }
        }
        s
    }

    /// Feed `glyph`'s tuples at `coords` to `out`; `points` is the glyph's
    /// point count with its four phantom points (a tuple that moves every
    /// point has that many deltas). Tuples whose scalar is 0 are skipped;
    /// a malformed tuple ends the walk.
    pub fn deltas<D: Deltas>(&self, glyph: u16, coords: &[i16], points: usize, out: &mut D) {
        let Some(d) = self.glyph_data(glyph) else {
            return;
        };
        let (Some(head), Some(data_at)) = (be16(d, 0), be16(d, 2)) else {
            return;
        };
        let count = usize::from(head & 0x0FFF);
        let mut serial = usize::from(data_at);
        let mut shared_points = None;
        if head & 0x8000 != 0 {
            let Some((p, next)) = PointNumbers::read(d, serial) else {
                return;
            };
            shared_points = Some(p);
            serial = next;
        }
        let mut h = 4;
        for _ in 0..count {
            let (Some(size), Some(index)) = (be16(d, h), be16(d, h + 2)) else {
                return;
            };
            let mut at = h + 4;
            let peak = if index & 0x8000 != 0 {
                let p = d.get(at..at + self.axes * 2);
                at += self.axes * 2;
                p
            } else {
                let i = usize::from(index & 0x0FFF);
                if i >= self.shared_count {
                    None
                } else {
                    let o = self.shared + i * self.axes * 2;
                    self.data.get(o..o + self.axes * 2)
                }
            };
            let inter = if index & 0x4000 != 0 {
                let r = d.get(at..at + self.axes * 4);
                at += self.axes * 4;
                if r.is_none() {
                    return;
                }
                r
            } else {
                None
            };
            let Some(peak) = peak else { return };
            h = at;
            let tuple_at = serial;
            serial += usize::from(size);
            let s = self.scalar(peak, inter, coords);
            if s == 0.0 {
                continue;
            }
            let Some(tuple) = d.get(tuple_at..serial) else {
                return;
            };
            let (numbers, delta_at) = if index & 0x2000 != 0 {
                match PointNumbers::read(tuple, 0) {
                    Some(r) => r,
                    None => return,
                }
            } else {
                match &shared_points {
                    Some(p) => (p.as_ref().map(PointNumbers::clone_at), 0),
                    None => (None, 0),
                }
            };
            // Shared numbers are read from `d`, private ones from `tuple`.
            let n = numbers.as_ref().map_or(points, PointNumbers::count);
            let Some(y_at) = PackedDeltas::new(tuple, delta_at).skip(n) else {
                return;
            };
            let mut xs = PackedDeltas::new(tuple, delta_at);
            let mut ys = PackedDeltas::new(tuple, y_at);
            out.begin(s, numbers.is_some());
            let mut numbers = numbers;
            for i in 0..n {
                let p = match numbers.as_mut() {
                    Some(p) => match p.next() {
                        Some(p) => p,
                        None => break,
                    },
                    None => i,
                };
                let (Some(dx), Some(dy)) = (xs.next(), ys.next()) else {
                    break;
                };
                out.delta(p, dx as f32, dy as f32);
            }
            out.end();
        }
    }

    /// The sum of every tuple's scaled delta of point `index` at `coords`
    /// (a phantom point or a component's offset: no IUP).
    pub fn point(&self, glyph: u16, coords: &[i16], points: usize, index: usize) -> (f32, f32) {
        struct One {
            index: usize,
            scalar: f32,
            sum: (f32, f32),
        }
        impl Deltas for One {
            fn begin(&mut self, scalar: f32, _: bool) {
                self.scalar = scalar;
            }
            fn delta(&mut self, point: usize, dx: f32, dy: f32) {
                if point == self.index {
                    self.sum.0 += self.scalar * dx;
                    self.sum.1 += self.scalar * dy;
                }
            }
            fn end(&mut self) {}
        }
        let mut one = One {
            index,
            scalar: 0.0,
            sum: (0.0, 0.0),
        };
        self.deltas(glyph, coords, points, &mut one);
        one.sum
    }
}
