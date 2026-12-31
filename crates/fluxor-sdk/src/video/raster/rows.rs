//! Items as a processor draws them: along the rows of a band.
//!
//! A row knows which of its columns an item and the clip cover whole
//! (`Reach`), so the runs inside are filled without asking about a pixel,
//! and only the edges are measured one by one. Every pixel gets the value
//! `rules` gives it; a shortcut here is one of those answers known early.

use super::atlas::Digest;
use super::band::{
    cleared, load, sampled, sampled_pair, solid, solid_alpha, solid_pair, solid_pair_alpha, store,
    wide, Band, BAND_BPP, GROUP_BPP,
};
use super::coverage::{join, join_far, Reach, Shape, NEAR_PIXELS, PIXEL};
use super::paint::PAINTS;
use super::path::{coverage, Cells};
use super::round::Euclid;
use super::rules::{
    self, area_mean, area_samples_at, div255, owner_at, Owner, Ring, Taps, AREA_SAMPLES_MAX,
    BOTTOM, LEFT, RIGHT, TOP, WHOLE,
};
use super::shade::Sample;
use super::source::{glyph_coverage, Texels};
use super::target::{
    Border, Clip, Cover, GlyphRun, GroupPixels, Picture, Sampler, Source, Span, Target,
};
use super::whole::{self, Whole};
use fluxor_abi::contracts::glyph_pack::{row_bytes, FORMAT_A8, FORMAT_RGBA8};
use fluxor_abi::contracts::video_draw::{
    self, Colour, PRect, FILTER_AREA, FILTER_NEAREST, OP_FILTER_AREA,
};

// FILTER_AREA averages as many samples as the contract says.
const _: () = assert!(AREA_SAMPLES_MAX as u32 == video_draw::AREA_SAMPLES_MAX);

impl<const OPS: u64> Target<OPS> for Band<'_> {
    fn region(&self) -> PRect {
        Band::region(self)
    }

    fn premultiplied(&self) -> bool {
        Band::premultiplied(self)
    }

    fn shape(&mut self, shape: &Shape, _: &Shape, clip: &Clip<'_>, source: &Source<'_, OPS>) {
        let (first, end) = rows(self, shape.rows(), clip);
        let mut reaches = Reaches::of(shape);
        let mut clips = ClipRows::of(clip);
        for py in first..end {
            shape_row(self, py, reaches.at(py), clips.at(py), clip, source, |px| {
                shape.at(px, py)
            });
        }
    }

    fn border(&mut self, border: &Border, clip: &Clip<'_>, sources: &[Source<'_, OPS>; 4]) {
        let ring = &border.ring;
        let (outer, inner) = (&ring.outer, &ring.inner);
        let bpp = self.bpp();
        let hollow = !inner.is_empty();
        let (first, end) = rows(self, outer.rows(), clip);
        let mut outers = Reaches::of(outer);
        let mut inners = Reaches::of(inner);
        let mut clips = ClipRows::of(clip);
        for py in first..end {
            let reach = outers.at(py);
            let within = if hollow { inners.at(py) } else { Reach::NONE };
            let clear = clips.at(py);
            let Some((x0, run)) = self.span(py, reach.lo.max(clear.lo), reach.hi.min(clear.hi))
            else {
                continue;
            };
            let x1 = x0 + run.len().checked_div(bpp).unwrap_or(0) as i32;
            // Where one side owns whole pixels the inner box does not
            // touch, outside nothing the clip cuts: runs of one colour.
            let plain_lo = reach.full_lo.max(clear.full_lo).max(x0);
            let plain_hi = reach.full_hi.min(clear.full_hi).min(x1);
            let mut plain = alone(ring, py);
            for (first, end, _) in plain.iter_mut() {
                *first = (*first).max(plain_lo);
                *end = (*end).min(plain_hi);
                // A column the inner box reaches is not plain.
                if *first < within.hi && *end > within.lo {
                    if *first >= within.lo {
                        *first = within.hi;
                    } else {
                        *end = within.lo;
                    }
                }
            }
            let mut next = x0;
            while next < x1 {
                let px = next;
                // The hole: nothing of the ring is in it.
                if within.whole(px) {
                    next = within.full_hi.max(px + 1);
                    continue;
                }
                let at = (px - x0) as usize * bpp;
                if let Some((_, end, side)) = plain.iter().find(|p| p.0 == px && p.1 > px) {
                    let len = (*end - px) as usize * bpp;
                    if let Some(out) = run.get_mut(at..at + len) {
                        match &sources[(*side & 3) as usize] {
                            // A short run is not worth the word fill's setup.
                            Source::Solid(colour) if len >= 8 * bpp => fill_run(out, *colour, bpp),
                            source => {
                                for (i, one) in pixels_mut(out, bpp).enumerate() {
                                    source.put(one, px + i as i32, py, 255);
                                }
                            }
                        }
                    }
                    next = *end;
                    continue;
                }
                next = px + 1;
                let Some(out) = run.get_mut(at..at + bpp) else {
                    break;
                };
                let o = if reach.whole(px) {
                    255
                } else {
                    outer.at(px, py)
                };
                let inside = if px >= within.lo && px < within.hi {
                    inner.at(px, py)
                } else {
                    0
                };
                let mut c = o.saturating_sub(inside);
                if c != 0 && !clear.whole(px) {
                    c = clip.through(px, py, c);
                }
                if c == 0 {
                    continue;
                }
                let near = border.near && (px as u32) < NEAR_PIXELS && (py as u32) < NEAR_PIXELS;
                let owner = if near {
                    owner_at!(i32, join, ring, px, py)
                } else {
                    owner_at!(i64, join_far, ring, px, py)
                };
                let s = rules::shares(ring, owner, c);
                let first = &sources[(s.first & 3) as usize];
                let second = &sources[(s.second & 3) as usize];
                if s.joined {
                    first.put_pair(second, out, px, py, s.c1, s.c2);
                } else {
                    if s.c1 != 0 {
                        first.put(out, px, py, s.c1);
                    }
                    if s.c2 != 0 {
                        second.put(out, px, py, s.c2);
                    }
                }
            }
        }
    }

    fn picture(&mut self, picture: &Picture<'_>, clip: &Clip<'_>) {
        let ([sw, sh], [dx0, dy0, dw, dh]) = (picture.extent, picture.to);
        let (texels, shown, alpha) = (picture.texels, &picture.shown, picture.alpha);
        if OPS & OP_FILTER_AREA != 0 && picture.filter == FILTER_AREA {
            let kx = area_k(sw * PIXEL, dw);
            let ky = area_k(sh * PIXEL, dh);
            if kx > 1 || ky > 1 {
                picture_area(self, picture, clip, (kx, ky));
                return;
            }
        }
        let bilinear = picture.filter != FILTER_NEAREST;
        let bpp = self.bpp();
        // Opaque texels at a whole-number scale: a row covered whole is
        // filled, not sampled.
        let whole = if bpp == BAND_BPP && texels.opaque() && alpha == 255 {
            Whole::of([sw, sh, dx0, dy0, dw, dh], bilinear)
        } else {
            None
        };
        let columns = self.columns();
        let mut filled = None;
        let (first, end) = rows(self, shown.rows(), clip);
        let mut reaches = Reaches::of(shown);
        let mut clips = ClipRows::of(clip);
        for py in first..end {
            let reach = reaches.at(py);
            let clear = clips.at(py);
            let both = reach.meet(&clear);
            if let Some(whole) = &whole {
                let run = (both.lo.max(columns.0), both.hi.min(columns.1));
                if run.0 < run.1
                    && both.full_lo <= run.0
                    && both.full_hi >= run.1
                    && whole.holds([sw, sh], py, run)
                    && whole::fill(self, texels, picture.from, whole, py, run, &mut filled)
                {
                    continue;
                }
            }
            let Some((x0, run)) = self.span(py, both.lo, both.hi) else {
                continue;
            };
            let ny = (i64::from(py) * PIXEL + 32 - dy0) * sh * 256;
            let y = taps(ny.div_by(dh) - 128, sh, bilinear);
            let nx = (i64::from(x0) * PIXEL + 32 - dx0) * sw * 256;
            let (mut q, mut r) = (nx.div_by(dw), nx.rem_by(dw));
            let step = sw * 256 * PIXEL;
            let (step_q, step_r) = (
                step.checked_div(dw).unwrap_or(0),
                step.checked_rem(dw).unwrap_or(0),
            );
            for (i, out) in pixels_mut(run, bpp).enumerate() {
                let px = x0 + i as i32;
                let s = q - 128;
                q += step_q;
                r += step_r;
                if r >= dw {
                    q += 1;
                    r -= dw;
                }
                let mut c = if reach.whole(px) {
                    255
                } else {
                    shown.at(px, py)
                };
                if c != 0 && !clear.whole(px) {
                    c = clip.through(px, py, c);
                }
                if c == 0 {
                    continue;
                }
                let value = filtered(texels, picture.from, taps(s, sw, bilinear), y);
                sampled(out, scaled(value, alpha), c);
            }
        }
    }

    fn glyphs(&mut self, run: &GlyphRun<'_>, clip: &Clip<'_>, source: &Source<'_, OPS>) {
        let format = run.strike.format();
        let bpp = self.bpp();
        let (b0, b1) = self.columns();
        let (first, end) = rows(self, self.row_span(), clip);
        let plain = clip.rounded.is_empty() && clip.paths.is_empty();
        let solid_colour = match source {
            Source::Solid(c) => Some(*c),
            _ => None,
        };
        let mut clips = ClipRows::of(clip);
        for (_, bitmap, left, top) in run.placed(first, end) {
            let stride = row_bytes(format, bitmap.w);
            let reach = Reach {
                lo: left,
                hi: left.saturating_add(i32::from(bitmap.w)),
                full_lo: left,
                full_hi: left,
            };
            let r0 = first.max(top);
            let r1 = end.min(top.saturating_add(i32::from(bitmap.h)));
            // A glyph needs no clipping when no rounded clip or clip path
            // is set and its first and last rows, and so all of them, lie
            // whole inside the clip rectangle with its columns inside both
            // it and the band.
            let unclipped = plain && r0 < r1 && {
                let (above, below) = (clips.at(r0), clips.at(r1 - 1));
                below.full_lo < below.full_hi
                    && left >= above.full_lo.max(b0)
                    && reach.hi <= above.full_hi.min(b1)
            };
            // The coverage of column `x` of a bitmap row: an rgba8 glyph's
            // is its texel alpha.
            let cover = |row: &[u8], x: usize| -> u32 {
                if format == FORMAT_RGBA8 {
                    row.get(x * 4 + 3).map_or(0, |a| u32::from(*a))
                } else {
                    glyph_coverage(format, row, x)
                }
            };
            for py in r0..r1 {
                let at = (py - top) as usize * stride;
                let Some(row) = bitmap.data.get(at..at + stride) else {
                    break;
                };
                if unclipped {
                    let Some((_, out)) = self.span(py, reach.lo, reach.hi) else {
                        continue;
                    };
                    match solid_colour {
                        Some(colour) if format == FORMAT_A8 => {
                            if bpp == BAND_BPP {
                                samples::<BAND_BPP>(out, row, colour);
                            } else {
                                samples::<GROUP_BPP>(out, row, colour);
                            }
                        }
                        _ => {
                            for (x, px) in pixels_mut(out, bpp).enumerate() {
                                let c = cover(row, x);
                                if c != 0 {
                                    source.put(px, left + x as i32, py, c);
                                }
                            }
                        }
                    }
                    continue;
                }
                shape_row(self, py, reach, clips.at(py), clip, source, |px| {
                    cover(row, (px - left) as usize)
                });
            }
        }
    }

    /// A run of cells that add nothing keeps one coverage, so it is painted
    /// as one span.
    fn cells(
        &mut self,
        cells: &Cells<'_>,
        evenodd: bool,
        _: Span,
        clip: &Clip<'_>,
        source: &Source<'_, OPS>,
    ) {
        let bpp = self.bpp();
        let (lo, hi) = cells.columns();
        let (first, end) = rows(self, cells.rows(), clip);
        let mut clips = ClipRows::of(clip);
        for py in first..end {
            let clear = clips.at(py);
            let row = cells.row(py);
            let Some((x0, run)) = self.span(py, lo, hi) else {
                continue;
            };
            let skip = (x0 - lo) as usize;
            let mut sum = 0i32;
            let mut i = 0usize;
            while i < row.len() {
                sum = sum.wrapping_add(row[i]);
                let mut j = i + 1;
                while j < row.len() && row[j] == 0 {
                    j += 1;
                }
                let c = coverage(sum, evenodd);
                if c != 0 && j > skip {
                    let from = i.max(skip) - skip;
                    cell_span(
                        run,
                        bpp,
                        [x0 + from as i32, py],
                        from..j - skip,
                        c,
                        clear,
                        clip,
                        source,
                    );
                }
                i = j;
            }
        }
    }

    fn covered<C: Cover>(
        &mut self,
        within: Span,
        cover: &C,
        clip: &Clip<'_>,
        source: &Source<'_, OPS>,
    ) {
        let bpp = self.bpp();
        let (first, end) = rows(self, (within.first, within.end), clip);
        let mut clips = ClipRows::of(clip);
        for py in first..end {
            let clear = clips.at(py);
            let (lo, hi) = (within.lo.max(clear.lo), within.hi.min(clear.hi));
            let Some((x0, run)) = self.span(py, lo, hi) else {
                continue;
            };
            for (i, out) in pixels_mut(run, bpp).enumerate() {
                let px = x0 + i as i32;
                let c = cover.at(px, py);
                if c == 0 {
                    continue;
                }
                let c = if clear.whole(px) {
                    c
                } else {
                    clip.through(px, py, c)
                };
                source.put(out, px, py, c);
            }
        }
    }

    fn group(&mut self, group: &GroupPixels<'_>, clip: &Clip<'_>) {
        let part = group.part;
        let (x0, y0) = (i32::from(part.x), i32::from(part.y));
        let (x1, y1) = (x0 + i32::from(part.w), y0 + i32::from(part.h));
        let pixels = group.pixels;
        let skip = usize::try_from(x0 - pixels.columns().0).unwrap_or(0) * GROUP_BPP;
        for py in y0..y1 {
            let Some(row) = pixels.row(py).and_then(|r| r.get(skip..)) else {
                continue;
            };
            for (i, gp) in row.chunks_exact(GROUP_BPP).enumerate() {
                if gp[3] == 0 {
                    continue;
                }
                let px = x0 + i as i32;
                if px >= x1 {
                    break;
                }
                let mut k = div255(group.alpha * clip.through(px, py, 255));
                if let Some(mask) = &group.mask {
                    k = div255(k * mask.at(mask.first, px, py));
                }
                if k == 0 {
                    continue;
                }
                if let Some(out) = self.pixel(px, py) {
                    sampled(out, load(gp), k);
                }
            }
        }
    }
}

/// A picture by FILTER_AREA: each pixel the mean of `kx × ky` bilinear
/// samples at the device points of [`area_offset`].
fn picture_area(band: &mut Band<'_>, picture: &Picture<'_>, clip: &Clip<'_>, (kx, ky): (u32, u32)) {
    let ([sw, sh], [dx0, dy0, dw, dh]) = (picture.extent, picture.to);
    let (texels, shown) = (picture.texels, &picture.shown);
    let bpp = band.bpp();
    let (first, end) = rows(band, shown.rows(), clip);
    let mut reaches = Reaches::of(shown);
    let mut clips = ClipRows::of(clip);
    let mut ys = [Taps {
        first: 0,
        second: 0,
        weight: 0,
    }; AREA_SAMPLES_MAX as usize];
    for py in first..end {
        let reach = reaches.at(py);
        let clear = clips.at(py);
        let both = reach.meet(&clear);
        let Some((x0, run)) = band.span(py, both.lo, both.hi) else {
            continue;
        };
        for (j, y) in ys.iter_mut().enumerate().take(ky as usize) {
            let at = i64::from(py) * PIXEL + area_offset(j as u32, ky) - dy0;
            *y = taps((at * sh * 256).div_by(dh) - 128, sh, true);
        }
        for (i, out) in pixels_mut(run, bpp).enumerate() {
            let px = x0 + i as i32;
            let mut c = if reach.whole(px) {
                255
            } else {
                shown.at(px, py)
            };
            if c != 0 && !clear.whole(px) {
                c = clip.through(px, py, c);
            }
            if c == 0 {
                continue;
            }
            let mut sum = [0u32; 4];
            for xi in 0..kx {
                let at = i64::from(px) * PIXEL + area_offset(xi, kx) - dx0;
                let x = taps((at * sw * 256).div_by(dw) - 128, sw, true);
                for y in &ys[..ky as usize] {
                    for (acc, v) in sum.iter_mut().zip(filtered(texels, picture.from, x, *y)) {
                        *acc += v;
                    }
                }
            }
            sampled(out, scaled(area_mean(sum, kx * ky), picture.alpha), c);
        }
    }
}

// ── Rows, and what covers them whole ─────────────────────────────────────

/// The rows of `item` that the clip rectangle and the band hold.
fn rows(band: &Band<'_>, item: (i32, i32), clip: &Clip<'_>) -> (i32, i32) {
    let (b0, b1) = band.row_span();
    let (first, end) = (item.0.max(b0), item.1.min(b1));
    match clip.rect {
        Some(rect) => {
            let (c0, c1) = rect.rows();
            (first.max(c0), end.min(c1))
        }
        None => (first, end),
    }
}

/// A shape's reach, row after row: computed once for the rows across
/// which it does not change.
struct Reaches<'a> {
    shape: &'a Shape,
    steady: (i32, i32),
    held: Option<Reach>,
}

impl<'a> Reaches<'a> {
    fn of(shape: &'a Shape) -> Self {
        Reaches {
            shape,
            steady: shape.steady_rows(),
            held: None,
        }
    }

    #[inline]
    fn at(&mut self, py: i32) -> Reach {
        if py < self.steady.0 || py >= self.steady.1 {
            return self.shape.reach(py);
        }
        match self.held {
            Some(reach) => reach,
            None => {
                let reach = self.shape.reach(py);
                self.held = Some(reach);
                reach
            }
        }
    }
}

/// What the clip leaves of each row: the clip rectangle's reach met with
/// every rounded clip's; no column is whole under a clip path.
struct ClipRows<'a> {
    clip: &'a Clip<'a>,
    rect: Option<Reaches<'a>>,
}

impl<'a> ClipRows<'a> {
    fn of(clip: &'a Clip<'a>) -> Self {
        ClipRows {
            clip,
            rect: clip.rect.map(Reaches::of),
        }
    }

    #[inline]
    fn at(&mut self, py: i32) -> Reach {
        let mut reach = match self.rect.as_mut() {
            Some(rect) => rect.at(py),
            None => Reach::ALL,
        };
        for clip in self.clip.rounded {
            reach = reach.meet(&clip.reach(py));
        }
        if !self.clip.paths.is_empty() {
            reach.full_lo = reach.lo;
            reach.full_hi = reach.lo;
        }
        reach
    }
}

impl Clip<'_> {
    /// `coverage` of pixel `(px, py)` through the clip.
    #[inline]
    fn through(&self, px: i32, py: i32, coverage: u32) -> u32 {
        let c = match self.rect {
            Some(rect) => div255(coverage * rect.at(px, py)),
            None => coverage,
        };
        self.through_rest(px, py, c)
    }

    /// `coverage` through the rounded clips and the clip paths, in order.
    fn through_rest(&self, px: i32, py: i32, mut coverage: u32) -> u32 {
        for clip in self.rounded {
            if coverage == 0 {
                break;
            }
            coverage = div255(coverage * clip.at(px, py));
        }
        for i in self.paths.first..self.paths.end {
            if coverage == 0 {
                break;
            }
            coverage = div255(coverage * self.paths.at(i, px, py));
        }
        coverage
    }
}

/// Paint one row of a shape: `reach` says which columns it touches and
/// which it covers whole, `clear` which the clip does, and `cover` answers
/// the rest.
fn shape_row<const OPS: u64, F: Fn(i32) -> u32>(
    band: &mut Band<'_>,
    py: i32,
    reach: Reach,
    clear: Reach,
    clip: &Clip<'_>,
    source: &Source<'_, OPS>,
    cover: F,
) {
    if reach.is_empty() || source.is_clear() {
        return;
    }
    let bpp = band.bpp();
    let both = reach.meet(&clear);
    let Some((x0, run)) = band.span(py, both.lo, both.hi) else {
        return;
    };
    let x1 = x0 + run.len().checked_div(bpp).unwrap_or(0) as i32;
    let whole_lo = both.full_lo.max(x0).min(x1);
    let whole_hi = both.full_hi.min(x1).max(whole_lo);
    let Some((head, rest)) = run.split_at_mut_checked((whole_lo - x0) as usize * bpp) else {
        return;
    };
    let Some((middle, tail)) = rest.split_at_mut_checked((whole_hi - whole_lo) as usize * bpp)
    else {
        return;
    };
    let edge = |px: i32, out: &mut [u8]| {
        let c = if reach.whole(px) { 255 } else { cover(px) };
        if c == 0 {
            return;
        }
        let c = if clear.whole(px) {
            c
        } else {
            clip.through(px, py, c)
        };
        source.put(out, px, py, c);
    };
    for (i, px) in pixels_mut(head, bpp).enumerate() {
        edge(x0 + i as i32, px);
    }
    match source {
        Source::Solid(colour) => fill_run(middle, *colour, bpp),
        _ => {
            for (i, px) in pixels_mut(middle, bpp).enumerate() {
                source.put(px, whole_lo + i as i32, py, 255);
            }
        }
    }
    for (i, px) in pixels_mut(tail, bpp).enumerate() {
        edge(whole_hi + i as i32, px);
    }
}

/// Paint `span` of `run` at coverage `c` through the clip, which `clear`
/// says leaves which columns whole; `first` is the device pixel `[x, y]` of
/// the span's first column.
#[allow(
    clippy::too_many_arguments,
    reason = "one span of one row: every coordinate"
)]
#[inline(always)]
fn cell_span<const OPS: u64>(
    run: &mut [u8],
    bpp: usize,
    first: [i32; 2],
    span: core::ops::Range<usize>,
    c: u32,
    clear: Reach,
    clip: &Clip<'_>,
    source: &Source<'_, OPS>,
) {
    let [x, py] = first;
    let start = span.start;
    let px_of = |at: usize| x + (at - start) as i32;
    let mut at = span.start;
    while at < span.end {
        let px = px_of(at);
        if let Source::Solid(colour) = source {
            if c == 255 && clear.whole(px) {
                // Whole pixels as far as the clip leaves them whole.
                let end = (clear.full_hi.saturating_sub(x).max(0) as usize + start).min(span.end);
                let end = end.max(at + 1);
                if let Some(out) = run.get_mut(at * bpp..end * bpp) {
                    fill_run(out, *colour, bpp);
                }
                at = end;
                continue;
            }
        }
        let a = if clear.whole(px) {
            c
        } else {
            clip.through(px, py, c)
        };
        if a != 0 {
            if let Some(out) = run.get_mut(at * bpp..at * bpp + bpp) {
                match source {
                    Source::Solid(colour) => solid(out, *colour, a),
                    _ => source.put(out, px, py, a),
                }
            }
        }
        at += 1;
    }
}

/// The columns of row `py` one side owns alone: `first..end` and the
/// side. A row whose centre is above or below the inner box has one
/// such run, the top or bottom side's, between the inner box's left
/// and right edges; any other row has two, the left side's and the
/// right side's, either side of the inner box.
fn alone(ring: &Ring, py: i32) -> [(i32, i32, u32); 2] {
    const MIN: i64 = i32::MIN as i64;
    const MAX: i64 = i32::MAX as i64;
    let i = &ring.inner;
    let cy = i64::from(py) * PIXEL + 32;
    // The first column whose centre is at or right of each edge.
    let west = ((i64::from(i.x0) + 31) >> 6).clamp(MIN, MAX) as i32;
    let east = ((i64::from(i.x1) + 31) >> 6).clamp(MIN, MAX) as i32;
    if cy < i64::from(i.y0) {
        [(west, east, TOP), (0, 0, TOP)]
    } else if cy >= i64::from(i.y1) {
        [(west, east, BOTTOM), (0, 0, BOTTOM)]
    } else {
        [(i32::MIN, west, LEFT), (east, i32::MAX, RIGHT)]
    }
}

// ── Runs of pixels ───────────────────────────────────────────────────────

/// The whole `bpp`-byte pixels of `run`, front to back; a short tail is
/// left out. `chunks_exact_mut` with a run-time size would carry a panic
/// message whose piece table is an absolute pointer in data, which a
/// position-independent module refuses.
fn pixels_mut(run: &mut [u8], bpp: usize) -> PixelsMut<'_> {
    PixelsMut { rest: run, bpp }
}

struct PixelsMut<'a> {
    rest: &'a mut [u8],
    bpp: usize,
}

impl<'a> Iterator for PixelsMut<'a> {
    type Item = &'a mut [u8];

    #[inline]
    fn next(&mut self) -> Option<&'a mut [u8]> {
        if self.bpp == 0 {
            return None;
        }
        let (px, rest) = core::mem::take(&mut self.rest).split_at_mut_checked(self.bpp)?;
        self.rest = rest;
        Some(px)
    }
}

/// `colour` over the pixels of `run`, `BPP` bytes each, through a byte of
/// coverage for each in `row`.
#[inline(never)]
fn samples<const BPP: usize>(run: &mut [u8], row: &[u8], colour: Colour) {
    let alpha = u32::from(colour[3]);
    // Pixels of a size the type states: `chunks_exact_mut` keeps it in a
    // field, and a build for size then keeps the division's panic.
    let (run, _) = run.as_chunks_mut::<BPP>();
    if alpha == 255 {
        // A sample is the alpha.
        for (px, c) in run.iter_mut().zip(row) {
            solid_alpha(px, colour, u32::from(*c));
        }
    } else {
        for (px, c) in run.iter_mut().zip(row) {
            solid_alpha(px, colour, div255(alpha * u32::from(*c)));
        }
    }
}

/// Fill whole pixels with `colour` at full coverage, `bpp` bytes a pixel.
#[inline]
fn fill_run(run: &mut [u8], colour: Colour, bpp: usize) {
    if bpp != BAND_BPP {
        if colour[3] == 255 {
            for px in run.chunks_exact_mut(GROUP_BPP) {
                px.copy_from_slice(&colour);
            }
            return;
        }
        for px in pixels_mut(run, bpp) {
            solid_alpha(px, colour, u32::from(colour[3]));
        }
    } else if colour[3] == 255 {
        // Twelve bytes, four pixels, are three whole words: the run is
        // written a word at a time between its unaligned ends.
        let rgb = [colour[0], colour[1], colour[2]];
        // SAFETY: any `u32` written is four valid bytes, and `align_to_mut`
        // keeps the words inside the bytes they are made of.
        let (before, words, after) = unsafe { run.align_to_mut::<u32>() };
        // Which of the three bytes comes next.
        let mut k = 0usize;
        let step = |k: usize| if k >= 2 { 0 } else { k + 1 };
        for b in before.iter_mut() {
            *b = rgb[k];
            k = step(k);
        }
        let (c0, c1, c2) = (rgb[k], rgb[step(k)], rgb[step(step(k))]);
        let three = [
            u32::from_ne_bytes([c0, c1, c2, c0]),
            u32::from_ne_bytes([c1, c2, c0, c1]),
            u32::from_ne_bytes([c2, c0, c1, c2]),
        ];
        let mut threes = words.chunks_exact_mut(3);
        for w in threes.by_ref() {
            w[0] = three[0];
            w[1] = three[1];
            w[2] = three[2];
        }
        // A word moves the phase on by one byte of the three.
        for (w, v) in threes.into_remainder().iter_mut().zip(three) {
            *w = v;
            k = step(k);
        }
        for b in after.iter_mut() {
            *b = rgb[k];
            k = step(k);
        }
    } else if colour[3] != 0 {
        let (c, a) = (wide(colour), u32::from(colour[3]));
        for px in run.chunks_exact_mut(BAND_BPP) {
            store(px, rules::solid(load(px), c, a));
        }
    }
}

// ── Colours ──────────────────────────────────────────────────────────────

/// `rules::area_samples` for lengths of any size: FILTER_AREA's samples
/// along an axis whose pixel spans `num / den` texels.
pub(super) fn area_k(num: i64, den: i64) -> u32 {
    area_samples_at!(i64, num, den) as u32
}

/// `rules::area_offset` in the width positions are counted in.
fn area_offset(i: u32, k: u32) -> i64 {
    i64::from(rules::area_offset(i as i32, k as i32))
}

/// A premultiplied sample scaled by `k` (`0..=255`).
#[inline(always)]
fn scaled(v: [u32; 4], k: u32) -> [u32; 4] {
    if k == 255 {
        v
    } else {
        rules::scaled(v, k)
    }
}

/// `rules::taps` for a source position of any size: one past ±2^30 reads
/// the extent's end twice, whatever the weights.
#[inline(always)]
fn taps(s: i64, extent: i64, bilinear: bool) -> Taps {
    const FAR: i64 = 1 << 30;
    rules::taps(s.clamp(-FAR, FAR) as i32, extent as i32, bilinear)
}

/// The PIXMAP rule's filtered, premultiplied value at taps `x` and `y` of the
/// texels from `[x0, y0]` on.
#[inline(always)]
fn filtered(texels: &Texels<'_>, [x0, y0]: [u32; 2], x: Taps, y: Taps) -> [u32; 4] {
    let (xa, ya) = (x0 + x.first as u32, y0 + y.first as u32);
    if x.weight == 0 && y.weight == 0 {
        return texels.texel(xa, ya);
    }
    let (xb, yb) = (x0 + x.second as u32, y0 + y.second as u32);
    rules::bilinear(
        texels.texel(xa, ya),
        texels.texel(xb, ya),
        texels.texel(xa, yb),
        texels.texel(xb, yb),
        x.weight,
        y.weight,
    )
}

impl Picture<'_> {
    /// The picture's premultiplied value at pixel `(px, py)`, its alpha not
    /// applied: what the band's walk gives each pixel in turn.
    pub(super) fn value(&self, px: i32, py: i32) -> [u32; 4] {
        let ([sw, sh], [dx, dy, dw, dh]) = (self.extent, self.to);
        let (kx, ky) = self.samples();
        if kx == 1 && ky == 1 {
            let bilinear = self.filter != FILTER_NEAREST;
            let at = |p: i32, origin: i64, extent: i64, d: i64| {
                let n = (i64::from(p) * PIXEL + 32 - origin) * extent * 256;
                taps(n.div_by(d) - 128, extent, bilinear)
            };
            return filtered(
                self.texels,
                self.from,
                at(px, dx, sw, dw),
                at(py, dy, sh, dh),
            );
        }
        let mut sum = [0u32; 4];
        for j in 0..ky {
            let at = i64::from(py) * PIXEL + area_offset(j, ky) - dy;
            let y = taps((at * sh * 256).div_by(dh) - 128, sh, true);
            for i in 0..kx {
                let at = i64::from(px) * PIXEL + area_offset(i, kx) - dx;
                let x = taps((at * sw * 256).div_by(dw) - 128, sw, true);
                for (acc, v) in sum.iter_mut().zip(filtered(self.texels, self.from, x, y)) {
                    *acc += v;
                }
            }
        }
        area_mean(sum, kx * ky)
    }

    /// Say what its values are made of, pixels counted from `origin`.
    pub(super) fn describe(&self, [ox, oy]: [i32; 2], to: &mut Digest) {
        self.texels.describe(to);
        let [x, y, w, h] = self.to;
        to.numbers([x - i64::from(ox) * PIXEL, y - i64::from(oy) * PIXEL, w, h]);
        to.numbers(self.from.map(i64::from));
        to.numbers(self.extent);
        to.numbers([i64::from(self.filter)]);
    }

    /// The samples a pixel is the mean of, across and down: one by any filter
    /// but FILTER_AREA.
    pub(super) fn samples(&self) -> (u32, u32) {
        if self.filter != FILTER_AREA {
            return (1, 1);
        }
        (
            area_k(self.extent[0] * PIXEL, self.to[2]),
            area_k(self.extent[1] * PIXEL, self.to[3]),
        )
    }
}

impl Sampler<'_> {
    /// The sample at device pixel `(px, py)`.
    fn at<const OPS: u64>(&self, px: i32, py: i32) -> [u32; 4] {
        scaled(self.value::<OPS>(px, py), self.state_alpha)
    }

    /// Say what its samples are made of, but for the state's alpha, device
    /// pixels counted from `origin`.
    pub(super) fn describe(&self, origin: [i32; 2], to: &mut Digest) {
        self.texels.describe(to);
        self.inverse.describe(origin, to);
        to.numbers(self.dst);
        to.numbers(self.from.map(i64::from));
        to.numbers(self.extent);
        to.numbers([i64::from(self.filter), i64::from(self.k)]);
    }

    /// The sample at device pixel `(px, py)`, the state's alpha not applied.
    pub(super) fn value<const OPS: u64>(&self, px: i32, py: i32) -> [u32; 4] {
        let ([dx, dy, dw, dh], [sw, sh]) = (self.dst, self.extent);
        let bilinear = self.filter != FILTER_NEAREST;
        let one = |(sx, sy): (i64, i64)| {
            let s = ((sx - dx) * sw * 256).div_by(dw) - 128;
            let t = ((sy - dy) * sh * 256).div_by(dh) - 128;
            filtered(
                &self.texels,
                self.from,
                taps(s, sw, bilinear),
                taps(t, sh, bilinear),
            )
        };
        if OPS & OP_FILTER_AREA != 0 && self.k > 1 {
            let (x0, y0) = (i64::from(px) * PIXEL, i64::from(py) * PIXEL);
            let mut sum = [0u32; 4];
            for j in 0..self.k {
                for i in 0..self.k {
                    let p = self
                        .inverse
                        .at_fx(x0 + area_offset(i, self.k), y0 + area_offset(j, self.k));
                    for (acc, c) in sum.iter_mut().zip(one(p)) {
                        *acc += c;
                    }
                }
            }
            area_mean(sum, self.k * self.k)
        } else {
            one(self.inverse.at(px, py))
        }
    }
}

impl<const OPS: u64> Source<'_, OPS> {
    /// The source over pixel `px` at `(x, y)` through coverage `cov`
    /// (`0..=255`, the clip products applied). A solid colour is D1's solid
    /// rule; a straight gradient the solid rule with the pixel's colour and
    /// `a2 = div255(a1 × paint_a)`, `a3 = div255(a2 × alpha)`, `a' =
    /// div255(a3 × cov)`; a premultiplied gradient, a pattern or a sample
    /// the sampled rule with the sample scaled by `div255(a1 × alpha)` then
    /// by `cov`.
    #[inline]
    fn put(&self, px: &mut [u8], x: i32, y: i32, cov: u32) {
        match self {
            Source::Solid(c) => solid(px, *c, cov),
            Source::Paint {
                shader,
                alpha,
                state_alpha,
            } if OPS & PAINTS != 0 => {
                let Some(Sample { v, premultiplied }) = shader.at(x, y) else {
                    return;
                };
                if premultiplied {
                    sampled(px, scaled(v, div255(alpha * state_alpha)), cov);
                } else {
                    let a3 = div255(div255(alpha * v[3]) * state_alpha);
                    solid_alpha(
                        px,
                        [v[0] as u8, v[1] as u8, v[2] as u8, 255],
                        div255(a3 * cov),
                    );
                }
            }
            Source::Sampled(s) => sampled(px, s.at::<OPS>(x, y), cov),
            Source::Hole(state_alpha) => cleared(px, div255(state_alpha * cov)),
            Source::Paint { .. } => {}
        }
    }

    /// Two sources of one shader, or two colours, sharing pixel `px`:
    /// `self` through `c1` and `other` through `c2` (together at most 255).
    fn put_pair(&self, other: &Source<'_, OPS>, px: &mut [u8], x: i32, y: i32, c1: u32, c2: u32) {
        match (self, other) {
            (Source::Solid(a), Source::Solid(b)) => solid_pair(px, *a, c1, *b, c2),
            (
                Source::Paint {
                    shader,
                    alpha: a1,
                    state_alpha,
                },
                Source::Paint { alpha: a2, .. },
            ) if OPS & PAINTS != 0 => {
                let Some(Sample { v, premultiplied }) = shader.at(x, y) else {
                    return;
                };
                if premultiplied {
                    sampled_pair(
                        px,
                        scaled(v, div255(a1 * state_alpha)),
                        c1,
                        scaled(v, div255(a2 * state_alpha)),
                        c2,
                    );
                } else {
                    let rgb = [v[0] as u8, v[1] as u8, v[2] as u8, 255];
                    let chain = |a: u32, c: u32| div255(div255(div255(a * v[3]) * state_alpha) * c);
                    solid_pair_alpha(px, rgb, chain(*a1, c1), rgb, chain(*a2, c2));
                }
            }
            _ => {
                self.put(px, x, y, c1);
                other.put(px, x, y, c2);
            }
        }
    }
}
