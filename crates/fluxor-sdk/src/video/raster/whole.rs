//! Surfaces shown at a whole-number scale on whole pixels, where the PIXMAP
//! rule comes to each texel repeated: the painter's rows of them, and the
//! bands of a picture a consumer copies from a surface without drawing.
//!
//! For `dst` on whole pixels and `kx × ky` times its source, the nearest
//! rule's `floor((x_c − dst.x) × src.w / dst.w)` is `floor((px − x) / kx)`,
//! and so for the rows. At a scale of one the bilinear rule's weights are
//! all on that texel too. Nothing here is a rule of its own: every pixel is
//! the one `Painter` would draw.

use super::band::{Band, BAND_BPP};
use super::paint::Painter;
use super::round::{from_rgb565, to_rgb565};
use super::source::{Resources, Surfaces, TexelFormat, Texels};
use fluxor_abi::contracts::video_draw::{parse_for, PRect, Parse, Record};

const PIXEL: i64 = 64;

/// A source on whole pixels at a whole-number scale: texel `(i, j)` of it
/// covers `kx × ky` pixels from `(x + i kx, y + j ky)`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Whole {
    x: i32,
    y: i32,
    kx: u32,
    ky: u32,
}

impl Whole {
    /// The scale of a source of `sw × sh` texels on the device rectangle
    /// `dx0, dy0, dw, dh` (fx), when it is a whole one. A `bilinear` filter
    /// reads single texels only at a scale of one.
    pub(super) fn of([sw, sh, dx0, dy0, dw, dh]: [i64; 6], bilinear: bool) -> Option<Whole> {
        if (dx0 | dy0) & (PIXEL - 1) != 0 {
            return None;
        }
        let scale = |d: i64, s: i64| {
            let texel = s.checked_mul(PIXEL).filter(|t| *t > 0)?;
            if d < texel || d.checked_rem(texel)? != 0 {
                return None;
            }
            u32::try_from(d.checked_div(texel)?).ok()
        };
        let (kx, ky) = (scale(dw, sw)?, scale(dh, sh)?);
        if bilinear && (kx, ky) != (1, 1) {
            return None;
        }
        Some(Whole {
            x: i32::try_from(dx0 >> 6).ok()?,
            y: i32::try_from(dy0 >> 6).ok()?,
            kx,
            ky,
        })
    }

    /// Whether pixel row `py` and the columns `x0..x1` lie inside the
    /// destination of `sw × sh` texels. Past it a layer shows the picture's
    /// edge, which is not the texel that follows.
    pub(super) fn holds(&self, [sw, sh]: [i64; 2], py: i32, (x0, x1): (i32, i32)) -> bool {
        let inside = |v: i32, from: i32, texels: i64, k: u32| {
            let at = i64::from(v) - i64::from(from);
            at >= 0 && at <= texels * i64::from(k)
        };
        inside(x0, self.x, sw, self.kx)
            && inside(x1, self.x, sw, self.kx)
            && inside(py, self.y, sh, self.ky)
            && inside(py.saturating_add(1), self.y, sh, self.ky)
    }

    /// The source row pixel row `py` shows; `py` is inside the destination.
    fn row(&self, py: i32) -> u32 {
        (py.saturating_sub(self.y).max(0) as u32)
            .checked_div(self.ky)
            .unwrap_or(0)
    }

    /// The source row pixel row `py` shows, and how many rows from `py` on
    /// show it; `py` is inside the destination.
    fn line(&self, py: i32) -> (u32, u32) {
        let at = py.saturating_sub(self.y).max(0) as u32;
        let i = at.checked_div(self.ky).unwrap_or(0);
        (
            i,
            self.ky
                .wrapping_sub(at.wrapping_sub(i.wrapping_mul(self.ky))),
        )
    }

    /// The source column pixel column `px` shows, and how many pixels from
    /// `px` on show it; `px` is inside the destination.
    fn column(&self, px: i32) -> (u32, u32) {
        let at = px.saturating_sub(self.x).max(0) as u32;
        let i = at.checked_div(self.kx).unwrap_or(0);
        (
            i,
            self.kx
                .wrapping_sub(at.wrapping_sub(i.wrapping_mul(self.kx))),
        )
    }
}

/// A row an opaque surface filled: the source row and the columns, so that
/// the next pixel row of the same texels is a copy of it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Filled {
    py: i32,
    row: u32,
    x0: i32,
    x1: i32,
}

/// Fill columns `x0..x1` of row `py` of an output band, all covered whole,
/// from opaque `texels` whose source starts at `[sx0, sy0]`. `last` is the
/// row the call before filled, and becomes this one. False, with nothing
/// written, when the texels do not hold the run.
#[inline(never)]
pub(super) fn fill(
    band: &mut Band<'_>,
    texels: &Texels<'_>,
    [sx0, sy0]: [u32; 2],
    whole: &Whole,
    py: i32,
    (x0, x1): (i32, i32),
    last: &mut Option<Filled>,
) -> bool {
    let row = whole.row(py);
    let this = Filled { py, row, x0, x1 };
    let above = Filled {
        py: py.wrapping_sub(1),
        ..this
    };
    if *last == Some(above) && band.repeat(py, x0, x1) {
        *last = Some(this);
        return true;
    }
    let (first, mut left) = whole.column(x0);
    let Some(src) = texels.row(sx0 + first, sy0 + row) else {
        return false;
    };
    let Some((_, run)) = band.span(py, x0, x1) else {
        return false;
    };
    let mut out = run.chunks_exact_mut(BAND_BPP);
    match texels.format() {
        TexelFormat::Rgb565 => {
            for t in src.chunks_exact(2) {
                let rgb = from_rgb565(u16::from_le_bytes([t[0], t[1]]));
                if !repeat(&mut out, rgb, left) {
                    break;
                }
                left = whole.kx;
            }
        }
        TexelFormat::Rgbx8 | TexelFormat::Rgba8 => {
            for t in src.chunks_exact(4) {
                if !repeat(&mut out, [t[0], t[1], t[2]], left) {
                    break;
                }
                left = whole.kx;
            }
        }
    }
    *last = Some(this);
    true
}

/// Write `rgb` over the next `n` pixels; whether there was room for all.
#[inline(always)]
fn repeat(out: &mut core::slice::ChunksExactMut<'_, u8>, rgb: [u8; 3], n: u32) -> bool {
    for _ in 0..n {
        let Some(px) = out.next() else {
            return false;
        };
        px[0] = rgb[0];
        px[1] = rgb[1];
        px[2] = rgb[2];
    }
    true
}

/// One SURFACE a painter would show as whole texels of an RGB565 surface,
/// over every pixel of `x0..x1` by `y0..y1`.
#[derive(Clone, Copy)]
pub(super) struct Shown {
    pub(super) whole: Whole,
    /// The source's first texel.
    pub(super) from: [u32; 2],
    pub(super) x0: i32,
    pub(super) y0: i32,
    pub(super) x1: i32,
    pub(super) y1: i32,
}

/// The most bands a picture's [`Direct`] tells apart.
const BANDS_MAX: u32 = 64;

/// The bands of a picture that are one RGB565 raster input at a
/// whole-number scale over black or one opaque colour: a consumer of RGB565
/// writes them from the input's texels with [`Direct::band_rgb565`], byte
/// for byte what `replay` and `Band::row_rgb565` give without the dither.
#[derive(Clone, Copy)]
pub struct Direct {
    input: u8,
    shown: Shown,
    /// The colour around the surface.
    border: u16,
    /// Bands something else is drawn in too, bit `i` for band `i`.
    drawn: u64,
}

impl Direct {
    /// The plan of `frame`, one unbanded frame's records, on a `width ×
    /// height` picture sent in bands of `band_rows`. `None` when no band of
    /// it can be copied. One walk over the records; it holds while the frame
    /// does, and while the input keeps its extent and format.
    #[inline(never)]
    pub fn plan<R: Resources, S: Surfaces, const OPS: u64>(
        frame: &[u8],
        painter: &mut Painter<'_, OPS>,
        resources: &R,
        surfaces: &S,
        (width, height): (u16, u16),
        band_rows: u16,
    ) -> Option<Direct> {
        let picture = PRect {
            x: 0,
            y: 0,
            w: width,
            h: height,
        };
        if band_rows == 0 || u32::from(height) > u32::from(band_rows) * BANDS_MAX {
            return None;
        }
        let mut found: Option<(u8, Shown)> = None;
        let mut border = 0u16;
        let mut drawn = 0u64;
        let mut at = 0usize;
        while let Some(rest) = frame.get(at..) {
            let Parse::Record { record, consumed } = parse_for::<OPS>(rest, usize::MAX) else {
                break;
            };
            at += consumed;
            match record {
                Record::Frame { damage, .. } => {
                    if damage != picture {
                        return None;
                    }
                    painter.begin(damage);
                    continue;
                }
                Record::Commit { .. } => break,
                // A banded frame's state is each band's own, and a group is
                // composited as one.
                Record::Band { .. } | Record::LayerBegin { .. } => return None,
                _ => {}
            }
            if painter.state(&record) {
                continue;
            }
            if let Some(c) = painter.cover(&record, picture) {
                // Nothing drawn before it shows.
                border = to_rgb565(c[0], c[1], c[2]);
                found = None;
                drawn = 0;
                continue;
            }
            if let Record::Surface {
                input,
                filter,
                src,
                dst,
            } = &record
            {
                let Some(texels) = surfaces.surface(*input) else {
                    // An input with no frame yet draws nothing.
                    continue;
                };
                if found.is_none() {
                    if let Some(shown) = painter.shown_whole(&texels, *filter, src, dst) {
                        found = Some((*input, shown));
                        continue;
                    }
                }
            }
            let (first, end) = painter.rows_of(&record, resources).unwrap_or((0, 0));
            drawn |= bands(first, end, band_rows);
        }
        let (input, shown) = found?;
        Some(Direct {
            input,
            shown,
            border,
            drawn,
        })
    }

    /// The raster input the bands are copied from.
    pub fn input(&self) -> u8 {
        self.input
    }

    /// Whether band `band` is one of them.
    pub fn takes(&self, band: u16) -> bool {
        1u64.checked_shl(u32::from(band))
            .is_some_and(|bit| self.drawn & bit == 0)
    }

    /// Write the rows from `y` on of a picture `width` pixels wide into
    /// `out`, whole rows of little-endian RGB565, from the input's `texels`.
    /// False when the texels are not those the plan was made for; `out` is
    /// then written in part. `rows` is offered the rows that show texels.
    #[inline(never)]
    pub fn band_rgb565(
        &self,
        texels: &Texels<'_>,
        width: u16,
        y: u16,
        out: &mut [u8],
        rows: &impl Rows,
    ) -> bool {
        let s = &self.shown;
        let stride = usize::from(width) * 2;
        if stride == 0 || texels.format() != TexelFormat::Rgb565 {
            return false;
        }
        let (left, right) = (s.x0.max(0) as usize * 2, s.x1.max(0) as usize * 2);
        let (first, whole_first) = s.whole.column(s.x0);
        // What the row above shows: a source row, or the border alone.
        let mut above: Option<Option<u32>> = None;
        let mut at = 0usize;
        let mut py = i32::from(y);
        while at + stride <= out.len() {
            let row = (py >= s.y0 && py < s.y1).then(|| s.whole.row(py));
            if above.flatten().is_none() && row.is_some() {
                // The first row that shows texels, and the rest of them.
                let count = (s.y1 - py).max(0) as usize;
                let count = count.min((out.len() - at).checked_div(stride).unwrap_or(0));
                if self.offer(rows, texels, py, count, stride, out.get_mut(at..)) {
                    at += count * stride;
                    py += count as i32;
                    // The row below shows the border, and copies no row.
                    above = None;
                    continue;
                }
            }
            if above != Some(row) || !super::copy_down(out, at.wrapping_sub(stride), stride, at) {
                let Some(line) = out.get_mut(at..at + stride) else {
                    return false;
                };
                match row {
                    None => fill_rgb565(line, self.border),
                    Some(row) => {
                        let Some(src) = texels.row(s.from[0] + first, s.from[1] + row) else {
                            return false;
                        };
                        if let Some(side) = line.get_mut(..left) {
                            fill_rgb565(side, self.border);
                        }
                        if let Some(side) = line.get_mut(right..) {
                            fill_rgb565(side, self.border);
                        }
                        let Some(run) = line.get_mut(left..right) else {
                            return false;
                        };
                        expand_rgb565(src, run, whole_first, s.whole.kx);
                    }
                }
            }
            above = Some(row);
            at += stride;
            py += 1;
        }
        true
    }

    /// Offer `rows` the `count` rows of `out` from row `py` on, which all
    /// show texels: whether they are written.
    fn offer(
        &self,
        rows: &impl Rows,
        texels: &Texels<'_>,
        py: i32,
        count: usize,
        stride: usize,
        out: Option<&mut [u8]>,
    ) -> bool {
        let s = &self.shown;
        let (left, right) = (s.x0.max(0) as usize, s.x1.max(0) as usize);
        let (first, whole_first) = s.whole.column(s.x0);
        let (row, row_first) = s.whole.line(py);
        let kx = s.whole.kx as usize;
        let Some(across) = right.saturating_sub(left).checked_div(kx) else {
            return false;
        };
        // Texels the panel's edge cuts are the caller's to write.
        if whole_first != s.whole.kx || across * kx != right.saturating_sub(left) {
            return false;
        }
        let picture = Picture {
            stride,
            from_stride: usize::from(texels.width()) * 2,
            left,
            texels: across,
            right: (stride / 2).saturating_sub(right),
            kx,
            ky: s.whole.ky as usize,
            first: row_first as usize,
            count,
            border: self.border,
        };
        let from = texels.from(s.from[0] + first, s.from[1] + row);
        let (Some(from), Some(to)) = (from, out) else {
            return false;
        };
        picture.fits(from, to) && rows.picture(&picture, from, to)
    }
}

/// Rows of a picture that show texels, whole: a border, each texel `kx`
/// pixels wide, a border.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Picture {
    /// Bytes from a row written to the next.
    pub stride: usize,
    /// Bytes from a row of texels to the next.
    pub from_stride: usize,
    /// Border pixels before the texels.
    pub left: usize,
    /// Texels a row shows.
    pub texels: usize,
    /// Border pixels after them.
    pub right: usize,
    /// Pixels a texel gives across.
    pub kx: usize,
    /// Rows a texel gives down.
    pub ky: usize,
    /// Rows the first row of texels gives: `ky` or fewer.
    pub first: usize,
    /// Rows to write.
    pub count: usize,
    /// The border, RGB565.
    pub border: u16,
}

impl Picture {
    /// Whether `from` holds the texels the rows show and `to` the rows.
    fn fits(&self, from: &[u8], to: &[u8]) -> bool {
        let after = self.count.saturating_sub(self.first);
        let Some(more) = after.div_ceil(self.ky.max(1)).checked_mul(self.from_stride) else {
            return false;
        };
        let width = (self.left + self.texels * self.kx + self.right) * 2;
        self.count > 0
            && self.first > 0
            && width == self.stride
            && more + self.texels * 2 <= from.len()
            && self.count * self.stride <= to.len()
    }
}

/// A driver's own way to write the rows of a copied band.
pub trait Rows {
    /// Write `picture`: its rows of `to` from the texels `from` starts at,
    /// both little-endian RGB565 and both long enough. The bytes are those
    /// this crate's loops would write. False, with nothing written, leaves
    /// them to those loops.
    fn picture(&self, picture: &Picture, from: &[u8], to: &mut [u8]) -> bool;
}

/// Leaves every row to this crate's loops.
pub struct Plain;

impl Rows for Plain {
    fn picture(&self, _picture: &Picture, _from: &[u8], _to: &mut [u8]) -> bool {
        false
    }
}

/// The bands rows `first..end` meet, bit `i` for band `i`.
fn bands(first: i32, end: i32, band_rows: u16) -> u64 {
    if first >= end || end <= 0 {
        return 0;
    }
    let of = |row: i32| {
        (row.max(0) as u32)
            .checked_div(u32::from(band_rows))
            .unwrap_or(0)
            .min(BANDS_MAX - 1)
    };
    let (lo, hi) = (of(first), of(end - 1));
    (u64::MAX >> (BANDS_MAX - 1 - hi)) & (u64::MAX << lo)
}

/// Every pixel of `run` as `p`.
fn fill_rgb565(run: &mut [u8], p: u16) {
    if let Some(run) = pixels_mut(run) {
        run.fill(p.to_le());
        return;
    }
    for d in run.chunks_exact_mut(2) {
        d.copy_from_slice(&p.to_le_bytes());
    }
}

/// Texels `src` into `run`, the first `first` times and each after it `k`
/// times, until `run` is full.
fn expand_rgb565(src: &[u8], run: &mut [u8], first: u32, k: u32) {
    if k == 1 {
        let n = src.len().min(run.len());
        if let (Some(src), Some(run)) = (src.get(..n), run.get_mut(..n)) {
            // SAFETY: both slices are `n` bytes, and one is borrowed
            // mutably, so they do not overlap.
            unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), run.as_mut_ptr(), n) };
        }
        return;
    }
    if let (Some(src), Some(run)) = (pixels(src), pixels_mut(run)) {
        // Two to four pixels a texel are the counts a small picture on a
        // panel has: each is a loop of whole stores.
        return match k {
            2 => expand::<2>(src, run, first, k),
            3 => expand::<3>(src, run, first, k),
            4 => expand::<4>(src, run, first, k),
            _ => expand::<0>(src, run, first, k),
        };
    }
    let mut out = run.chunks_exact_mut(2);
    let mut left = first;
    for t in src.chunks_exact(2) {
        for _ in 0..left {
            let Some(d) = out.next() else {
                return;
            };
            d.copy_from_slice(t);
        }
        left = k;
    }
}

/// [`expand_rgb565`] over whole pixels, `N` the pixels a texel gives where
/// the build knows them (0: `k` says).
#[inline(always)]
fn expand<const N: usize>(src: &[u16], run: &mut [u16], first: u32, k: u32) {
    let Some((&t, src)) = src.split_first() else {
        return;
    };
    let (head, body) = run.split_at_mut((first as usize).min(run.len()));
    head.fill(t);
    let k = if N > 0 { N } else { (k as usize).max(1) };
    // Two texels at a time are whole words, however many pixels each gives.
    let pairs = if N > 0 {
        (src.len() / 2).min(body.len() / (2 * N))
    } else {
        0
    };
    let (mut from, mut to) = (src.as_ptr(), body.as_mut_ptr());
    for _ in 0..pairs {
        // SAFETY: `pairs` counts the pairs of texels in `src` whose `2 × N`
        // pixels are all in `body`.
        unsafe {
            pair::<N>(to, from.read(), from.add(1).read());
            from = from.add(2);
            to = to.add(2 * N);
        }
    }
    let (Some(src), Some(body)) = (src.get(pairs * 2..), body.get_mut(pairs * 2 * k..)) else {
        return;
    };
    let mut whole = body.chunks_exact_mut(k);
    let mut at = 0;
    for d in whole.by_ref() {
        let Some(&t) = src.get(at) else {
            return;
        };
        at += 1;
        d.fill(t);
    }
    // The last texel's pixels end with the run.
    if let Some(&t) = src.get(at) {
        whole.into_remainder().fill(t);
    }
}

/// `N` pixels of `a`, then `N` of `b`, two to a store, whether or not `to`
/// is word-aligned.
///
/// # Safety
/// `to` is writable for `2 × N` pixels.
#[inline(always)]
unsafe fn pair<const N: usize>(to: *mut u16, a: u16, b: u16) {
    let of = |i: usize| if i < N { a } else { b };
    for i in 0..N {
        // SAFETY: pixels `2i` and `2i + 1` of the caller's `2 × N`.
        unsafe {
            let two: u32 = core::mem::transmute([of(2 * i), of(2 * i + 1)]);
            to.add(2 * i).cast::<u32>().write_unaligned(two);
        }
    }
}

/// `bytes` as RGB565 pixels in the bytes' own order: `None` when they do
/// not start and end on one.
fn pixels(bytes: &[u8]) -> Option<&[u16]> {
    // SAFETY: every bit pattern is a `u16`.
    match unsafe { bytes.align_to::<u16>() } {
        ([], pixels, []) => Some(pixels),
        _ => None,
    }
}

/// [`pixels`], to write.
fn pixels_mut(bytes: &mut [u8]) -> Option<&mut [u16]> {
    // SAFETY: every bit pattern is a `u16`, and every `u16` two bytes.
    match unsafe { bytes.align_to_mut::<u16>() } {
        ([], pixels, []) => Some(pixels),
        _ => None,
    }
}
