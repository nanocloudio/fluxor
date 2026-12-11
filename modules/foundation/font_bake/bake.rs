//! Baking a font (TrueType or CFF outlines) into a glyph pack (`abi::contracts::glyph_pack`).
//!
//! Pure: a font's bytes and the options in, the pack's bytes out, into a
//! buffer the caller provides. The module around it reads the file, hashes
//! it, and writes the pack to its output.
//!
//! `a1` and `a8` strikes are rasterised from the outlines: by the baker's
//! own exact-area rasteriser (`raster.rs`, the default) or, under
//! `RASTER_CORE`, by the integer coverage `fluxor_sdk::video::raster`
//! gives a `FILL_PATH` of the same outline at an integer origin, so text
//! that switches between a strike and a `picture` glyph does not shift.
//! `rgba8` strikes of a `COLR` font are its picture glyphs drawn by the
//! core (`fluxor_sdk::video::raster`) exactly as `GLYPHS` draws them at
//! the strike's ppem and an integer origin, into a transparent
//! premultiplied target (the group rule), and stored unpremultiplied; of
//! any other font they are its colour bitmaps (`bitmaps.rs`), decoded
//! (`png.rs`) and resampled to each strike's ppem. A `picture` pack holds
//! the font's colour outlines (`colr.rs`) or, for a font without `COLR`,
//! each glyph's outline in the current colour, as a picture pack
//! (`picture.rs`) instead of strikes. A glyph the baker does not draw
//! exactly, or whose path is past the consumer's limits, is left out and
//! listed in `Scratch::refused`.

use fluxor_abi::contracts::glyph_pack::ColourGlyphs;
use fluxor_abi::contracts::picture_pack as pp;
use fluxor_abi::contracts::video_draw::{self as vd, path as vpath, Record, Transform};
use fluxor_sdk::archive::inflate::Inflate;
use fluxor_sdk::video::raster::path::{coverage, flatten, Cells, Fill, Place};
use fluxor_sdk::video::raster::resources::picture_scale;
use fluxor_sdk::video::raster::{
    Band, GlyphPictures, NoSurfaces, Painter, Resources, Saved, Shape, Strike, Texels,
};

use super::bitmaps::{self, Bitmaps};
use super::closure::{self, GlyphSet};
use super::colr::Colr;
use super::gp;
use super::options::{self, in_ranges};
use super::picture::{self, Drawing, Limits, PathSink};
use super::png;
use super::raster::{ceil, floor, Bold, Bounds, Node, Raster};
use super::ttf::{self, be16, be32, bei16, Font, FontError, Point, Sink, IDENTITY};
use super::var;

/// `Options::raster`: the baker's exact-area rasteriser (the default), or
/// the core's integer coverage.
pub const RASTER_AREA: u8 = 0;
pub const RASTER_CORE: u8 = 1;

/// Why a colour bitmap is left out (after `picture`'s refusals).
pub const R_IMAGE: u8 = 5;
pub const R_PNG: u8 = 6;
pub const R_LARGE: u8 = 7;

/// Glyphs left out of a colour pack, each with why (`picture::R_*`,
/// `R_*`): the first `list.len()`, and how many there were.
pub struct Refused<'a> {
    pub list: &'a mut [(u16, u8)],
    pub len: usize,
}

impl Refused<'_> {
    /// Whether glyph `g` is listed.
    pub fn has(&self, g: u16) -> bool {
        self.list[..self.len.min(self.list.len())]
            .iter()
            .any(|&(x, _)| x == g)
    }

    /// List glyph `g` (once).
    pub fn push(&mut self, g: u16, why: u8) {
        if self.has(g) {
            return;
        }
        if let Some(slot) = self.list.get_mut(self.len) {
            *slot = (g, why);
        }
        self.len += 1;
    }
}

/// What to bake.
pub struct Options<'a> {
    /// A `glyph_pack::FORMAT_*` byte.
    pub format: u8,
    /// The strikes, pixels per em, sorted and distinct.
    pub ppems: &'a [u16],
    /// The code points to keep, as inclusive ranges, sorted and disjoint;
    /// empty keeps every one the font maps.
    pub chars: &'a [(u32, u32)],
    /// `RASTER_AREA` or `RASTER_CORE`: how `a1` and `a8` are rasterised.
    pub raster: u8,
    /// The consumer's limits a `picture` glyph is held to.
    pub limits: Limits,
    /// The text colour an `rgba8` bake of a `COLR` font paints the layers
    /// that take it in; `None` refuses those glyphs.
    pub current: Option<[u8; 4]>,
    /// The `palettes` param: the palettes derived at bake time
    /// (`options::derived`).
    pub palettes: &'a [u8],
    /// The palette an `rgba8` bake of a `COLR` font draws with: the font's
    /// palettes, then the derived ones; past them, palette 0.
    pub palette: u16,
    /// The `variations` param: the instance a variable font is drawn at
    /// (`var::Instance::new`); empty is the default instance.
    pub variations: &'a [u8],
    /// The `embolden` param: every outline drawn is grown by
    /// `units_per_em / embolden` font units (`raster::Bold`), `ppem /
    /// embolden` pixels at each strike, and every advance by that, rounded
    /// to a whole font unit; 0 grows none. Colour bitmaps are not grown,
    /// nor the advances of a pack made of them.
    pub embolden: u16,
}

/// Working memory the caller provides.
pub struct Scratch<'a> {
    /// A bit per glyph: `(glyphs + 7) / 8` bytes.
    pub set: &'a mut [u8],
    /// One contour's points.
    pub points: &'a mut [Point],
    /// One glyph's whole outline twice over, while it is grown
    /// (`raster::Bold`); empty when `Options::embolden` is 0.
    pub bold: &'a mut [Node],
    /// Rasterising accumulation; the largest glyph bitmap plus a row.
    pub acc: &'a mut [f32],
    /// The core rasteriser's cells under `RASTER_CORE` (the largest glyph
    /// bitmap) and for an `rgba8` bake of a `COLR` font (any size: the core
    /// flattens a strip of rows at a time).
    pub cells: &'a mut [i32],
    /// One glyph's outline as a `video_draw` path under `RASTER_CORE`.
    pub path: &'a mut [u8],
    /// A word per glyph: `picture`'s path map.
    pub map: &'a mut [u32],
    /// A colour bitmap's PNG data, its rows and its pixels.
    pub image: &'a mut [u8],
    pub inflate: &'a mut Inflate,
    /// Colour glyphs left out.
    pub refused: Refused<'a>,
    /// For an `rgba8` bake of a `COLR` font: the picture pack its glyphs are
    /// drawn from (with its `cglf`), and the core's memory for one glyph —
    /// its band, paint slots, group buffers and clip masks, as many rows at
    /// a time as fit — with its SAVE stack (`STACK_LEVELS`) and one rounded
    /// clip.
    pub pictures: &'a mut [u8],
    pub canvas: &'a mut [u8],
    pub stack: &'a mut [Saved],
    pub shapes: &'a mut [Shape],
}

/// SAVE levels the core keeps for an `rgba8` bake of a `COLR` font: one,
/// and a level for every group a pack can nest.
pub const STACK_LEVELS: usize = 1 + pp::GROUP_DEPTH_MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BakeError {
    Font(FontError),
    /// The output buffer is too small.
    Room,
    /// The scratch buffers are too small for this font.
    Scratch,
    /// A glyph's bitmap at a ppem is larger than the rasteriser's buffer.
    GlyphTooLarge {
        glyph: u16,
        ppem: u16,
    },
    /// The font has no colour glyphs (`COLR`, `CBDT` or `sbix`) to bake as
    /// the format (`rgba8`).
    NoColour(u8),
    /// The picture pack written fails its own contract: a baker fault.
    Picture,
}

impl From<FontError> for BakeError {
    fn from(e: FontError) -> Self {
        BakeError::Font(e)
    }
}

/// Bytes appended to a buffer, failing softly when it is full.
pub struct Out<'a> {
    pub buf: &'a mut [u8],
    pub len: usize,
    pub full: bool,
}

impl<'a> Out<'a> {
    pub fn new(buf: &'a mut [u8]) -> Out<'a> {
        Out {
            buf,
            len: 0,
            full: false,
        }
    }

    pub fn bytes(&mut self, b: &[u8]) {
        match self.buf.get_mut(self.len..self.len + b.len()) {
            Some(d) => {
                d.copy_from_slice(b);
                self.len += b.len();
            }
            None => self.full = true,
        }
    }

    pub fn u8(&mut self, v: u8) {
        self.bytes(&[v]);
    }
    pub fn u16(&mut self, v: u16) {
        self.bytes(&v.to_le_bytes());
    }
    pub fn u32(&mut self, v: u32) {
        self.bytes(&v.to_le_bytes());
    }

    pub fn align4(&mut self) {
        while !self.len.is_multiple_of(4) && !self.full {
            self.u8(0);
        }
    }

    /// Reserve `n` zero bytes; their offset.
    pub fn reserve(&mut self, n: usize) -> usize {
        let at = self.len;
        match self.buf.get_mut(self.len..self.len + n) {
            Some(d) => {
                d.fill(0);
                self.len += n;
            }
            None => self.full = true,
        }
        at
    }

    pub fn put_u16(&mut self, at: usize, v: u16) {
        if let Some(d) = self.buf.get_mut(at..at + 2) {
            d.copy_from_slice(&v.to_le_bytes());
        }
    }

    pub fn put_u32(&mut self, at: usize, v: u32) {
        if let Some(d) = self.buf.get_mut(at..at + 4) {
            d.copy_from_slice(&v.to_le_bytes());
        }
    }
}

/// Ranges as they are found, coalesced, written as `cmap` entries.
struct Ranges {
    count: u32,
    first: u32,
    last: u32,
    glyph: u32,
    open: bool,
}

impl Ranges {
    fn push(&mut self, out: &mut Out, set: &mut GlyphSet, cp: u32, g: u16) {
        if g == 0 || g >= set.glyphs {
            return;
        }
        set.add(g);
        if self.open && cp == self.last + 1 && g as u32 == self.glyph + (cp - self.first) {
            self.last = cp;
            return;
        }
        self.flush(out);
        *self = Ranges {
            count: self.count,
            first: cp,
            last: cp,
            glyph: g as u32,
            open: true,
        };
    }

    fn flush(&mut self, out: &mut Out) {
        if self.open {
            out.u32(self.first);
            out.u32(self.last);
            out.u32(self.glyph);
            self.count += 1;
            self.open = false;
        }
    }
}

/// Mac OS Roman, bytes 0x80..=0xFF as Unicode (below 0x80 it is ASCII).
const MAC_ROMAN_HIGH: [u16; 128] = [
    0x00C4, 0x00C5, 0x00C7, 0x00C9, 0x00D1, 0x00D6, 0x00DC, 0x00E1, 0x00E0, 0x00E2, 0x00E4, 0x00E3,
    0x00E5, 0x00E7, 0x00E9, 0x00E8, 0x00EA, 0x00EB, 0x00ED, 0x00EC, 0x00EE, 0x00EF, 0x00F1, 0x00F3,
    0x00F2, 0x00F4, 0x00F6, 0x00F5, 0x00FA, 0x00F9, 0x00FB, 0x00FC, 0x2020, 0x00B0, 0x00A2, 0x00A3,
    0x00A7, 0x2022, 0x00B6, 0x00DF, 0x00AE, 0x00A9, 0x2122, 0x00B4, 0x00A8, 0x2260, 0x00C6, 0x00D8,
    0x221E, 0x00B1, 0x2264, 0x2265, 0x00A5, 0x00B5, 0x2202, 0x2211, 0x220F, 0x03C0, 0x222B, 0x00AA,
    0x00BA, 0x03A9, 0x00E6, 0x00F8, 0x00BF, 0x00A1, 0x00AC, 0x221A, 0x0192, 0x2248, 0x2206, 0x00AB,
    0x00BB, 0x2026, 0x00A0, 0x00C0, 0x00C3, 0x00D5, 0x0152, 0x0153, 0x2013, 0x2014, 0x201C, 0x201D,
    0x2018, 0x2019, 0x00F7, 0x25CA, 0x00FF, 0x0178, 0x2044, 0x20AC, 0x2039, 0x203A, 0xFB01, 0xFB02,
    0x2021, 0x00B7, 0x201A, 0x201E, 0x2030, 0x00C2, 0x00CA, 0x00C1, 0x00CB, 0x00C8, 0x00CD, 0x00CE,
    0x00CF, 0x00CC, 0x00D3, 0x00D4, 0xF8FF, 0x00D2, 0x00DA, 0x00DB, 0x00D9, 0x0131, 0x02C6, 0x02DC,
    0x00AF, 0x02D8, 0x02D9, 0x02DA, 0x00B8, 0x02DD, 0x02DB, 0x02C7,
];

/// Mac OS Turkish: Mac OS Roman but for these bytes.
const MAC_TURKISH: [(u8, u16); 7] = [
    (0xDA, 0x011E),
    (0xDB, 0x011F),
    (0xDC, 0x0130),
    (0xDD, 0x0131),
    (0xDE, 0x015E),
    (0xDF, 0x015F),
    (0xF5, 0xF8A0),
];

/// A Macintosh `cmap` language field (Mac language code + 1) naming
/// Turkish, which the Roman script encoding carries in the Turkish layout.
const MAC_LANGUAGE_TURKISH: u16 = 18;

/// The Unicode code point of Mac OS Roman (or, `turkish`, Turkish) byte `b`.
fn mac_to_unicode(b: u8, turkish: bool) -> u32 {
    if b < 0x80 {
        return u32::from(b);
    }
    if turkish {
        if let Some(&(_, u)) = MAC_TURKISH.iter().find(|(c, _)| *c == b) {
            return u32::from(u);
        }
    }
    u32::from(MAC_ROMAN_HIGH[usize::from(b - 0x80)])
}

/// The `cmap` subtable a pack is baked from: its offset and format.
#[derive(Clone, Copy)]
struct Subtable {
    off: usize,
    format: u16,
}

/// The font's best character map: a full-repertoire Unicode map (format
/// 12), then a BMP one (format 4), then a many-to-one Unicode map (format
/// 13), then a Macintosh Roman-script one (format 0 or 6, encoding 0).
fn pick_cmap(cmap: &[u8]) -> Option<Subtable> {
    let n = be16(cmap, 2).unwrap_or(0) as usize;
    let mut best: Option<(u32, Subtable)> = None;
    for i in 0..n {
        let r = 4 + i * 8;
        let (Some(p), Some(e), Some(off)) = (be16(cmap, r), be16(cmap, r + 2), be32(cmap, r + 4))
        else {
            continue;
        };
        let off = off as usize;
        let format = be16(cmap, off).unwrap_or(0);
        let rank = match (p, e, format) {
            (3, 10, 12) | (0, 4, 12) | (0, 6, 12) => 5,
            (3, 1, 4) | (0, 3, 4) => 4,
            (0, _, 4) => 3,
            (3, 10, 13) | (0, 6, 13) => 2,
            (1, 0, 0) | (1, 0, 6) => 1,
            _ => 0,
        };
        if rank > 0 && best.is_none_or(|b| rank > b.0) {
            best = Some((rank, Subtable { off, format }));
        }
    }
    best.map(|b| b.1)
}

/// The font's Unicode variation sequence subtable (format 14), if any.
fn uvs_subtable(cmap: &[u8]) -> Option<usize> {
    let n = be16(cmap, 2).unwrap_or(0) as usize;
    (0..n).find_map(|i| {
        let r = 4 + i * 8;
        let off = be32(cmap, r + 4)? as usize;
        (be16(cmap, r)? == 0 && be16(cmap, r + 2)? == 5 && be16(cmap, off)? == 14).then_some(off)
    })
}

/// A variable font's axes and the instance baked (`Font::vary`: each
/// axis's user coordinate and its normalised one), as the pack's `fvar`
/// section. An axis past the instance's (`var::MAX_AXES`) is at its
/// default.
fn write_fvar(fvar: &[u8], instance: &var::Instance, out: &mut Out) {
    let axes = var::axes(fvar);
    out.u16(axes as u16);
    out.u16(be16(fvar, 12).unwrap_or(0));
    let size = be16(fvar, 10).unwrap_or(20) as usize;
    let axes_at = be16(fvar, 4).unwrap_or(0) as usize;
    for i in 0..axes {
        let r = axes_at + i * size;
        out.u32(be32(fvar, r).unwrap_or(0));
        for k in 0..3 {
            out.u32(be32(fvar, r + 4 + k * 4).unwrap_or(0));
        }
        out.u16(be16(fvar, r + 16).unwrap_or(0));
        out.u16(0);
    }
    for i in 0..axes {
        let (user, coord) = if i < instance.axes {
            (instance.user[i], instance.coords[i])
        } else {
            (var::axis(fvar, i).2, 0)
        };
        out.u32(user as u32);
        out.u16(coord as u16);
        out.u16(0);
    }
}

/// The font's `cmap`, restricted to `chars`, as pack ranges (`cmap`) and,
/// for a many-to-one map, shared ranges (`cmsh`, when `shared` is given);
/// the glyphs either maps are added to `set`.
fn write_cmap(
    font: &Font,
    sub: Subtable,
    chars: &[(u32, u32)],
    set: &mut GlyphSet,
    out: &mut Out,
) -> Result<(), BakeError> {
    let cmap = font.table(b"cmap").ok_or(FontError::Missing(ttf::T_CMAP))?;
    let sub_off = sub.off;
    let count_at = out.reserve(4);
    let mut ranges = Ranges {
        count: 0,
        first: 0,
        last: 0,
        glyph: 0,
        open: false,
    };
    match sub.format {
        12 => {
            let groups = be32(cmap, sub_off + 12).unwrap_or(0) as usize;
            for k in 0..groups {
                let g = sub_off + 16 + k * 12;
                let (Some(s), Some(e), Some(g0)) =
                    (be32(cmap, g), be32(cmap, g + 4), be32(cmap, g + 8))
                else {
                    break;
                };
                if e < s || e > 0x10_FFFF {
                    continue;
                }
                for cp in s..=e {
                    let gid = g0 + (cp - s);
                    if gid < 0x1_0000 && in_ranges(chars, cp) {
                        ranges.push(out, set, cp, gid as u16);
                    }
                }
            }
        }
        4 => {
            let segs = be16(cmap, sub_off + 6).unwrap_or(0) as usize / 2;
            let ends = sub_off + 14;
            let starts = ends + segs * 2 + 2;
            let deltas = starts + segs * 2;
            let offsets = deltas + segs * 2;
            for k in 0..segs {
                let (Some(e), Some(s), Some(d), Some(ro)) = (
                    be16(cmap, ends + k * 2),
                    be16(cmap, starts + k * 2),
                    be16(cmap, deltas + k * 2),
                    be16(cmap, offsets + k * 2),
                ) else {
                    break;
                };
                if e < s {
                    continue;
                }
                for c in s..=e {
                    if c == 0xFFFF {
                        break;
                    }
                    let gid = if ro == 0 {
                        c.wrapping_add(d)
                    } else {
                        let at = offsets + k * 2 + ro as usize + (c - s) as usize * 2;
                        match be16(cmap, at) {
                            Some(0) | None => 0,
                            Some(g) => g.wrapping_add(d),
                        }
                    };
                    if in_ranges(chars, c as u32) {
                        ranges.push(out, set, c as u32, gid);
                    }
                }
            }
        }
        // Many-to-one: every code point maps through `cmsh`; `cmap` stays
        // empty.
        13 => {}
        // Macintosh, one byte a character: format 0 a full 256-entry
        // table, format 6 a trimmed run. Mapped to Unicode and sorted, the
        // Turkish layout when the language field says so.
        0 | 6 => {
            let turkish = be16(cmap, sub_off + 4) == Some(MAC_LANGUAGE_TURKISH);
            let (first, count, ids, wide) = if sub.format == 0 {
                (0usize, 256usize, sub_off + 6, false)
            } else {
                (
                    be16(cmap, sub_off + 6).unwrap_or(0) as usize,
                    be16(cmap, sub_off + 8).unwrap_or(0) as usize,
                    sub_off + 10,
                    true,
                )
            };
            let mut pairs = [(0u32, 0u16); 256];
            let mut n = 0;
            for i in 0..count {
                let Ok(code) = u8::try_from(first + i) else {
                    break;
                };
                let gid = if wide {
                    be16(cmap, ids + i * 2)
                } else {
                    cmap.get(ids + i).map(|g| u16::from(*g))
                };
                let Some(gid) = gid else {
                    break;
                };
                let cp = mac_to_unicode(code, turkish);
                if in_ranges(chars, cp) {
                    pairs[n] = (cp, gid);
                    n += 1;
                }
            }
            sort_by_tag(&mut pairs[..n], |p| p.0);
            for &(cp, gid) in &pairs[..n] {
                ranges.push(out, set, cp, gid);
            }
        }
        _ => return Err(FontError::Malformed(ttf::T_CMAP).into()),
    }
    ranges.flush(out);
    out.put_u32(count_at, ranges.count);
    Ok(())
}

/// The many-to-one groups of a format-13 subtable as `cmsh` ranges,
/// restricted to `chars` (each group cut to the code points `chars` keeps);
/// their glyphs added to `set`.
fn write_cmap_shared(
    font: &Font,
    sub: Subtable,
    chars: &[(u32, u32)],
    set: &mut GlyphSet,
    out: &mut Out,
) -> Result<(), BakeError> {
    let cmap = font.table(b"cmap").ok_or(FontError::Missing(ttf::T_CMAP))?;
    let count_at = out.reserve(4);
    let mut count = 0u32;
    let groups = be32(cmap, sub.off + 12).unwrap_or(0) as usize;
    for k in 0..groups {
        let g = sub.off + 16 + k * 12;
        let (Some(s), Some(e), Some(gid)) = (be32(cmap, g), be32(cmap, g + 4), be32(cmap, g + 8))
        else {
            break;
        };
        if e < s || e > 0x10_FFFF || gid == 0 || gid >= u32::from(set.glyphs) {
            continue;
        }
        // The runs of `s..=e` that `chars` keeps.
        let before = count;
        let mut run: Option<u32> = None;
        let mut cp = s;
        loop {
            let kept = in_ranges(chars, cp);
            match (run, kept) {
                (None, true) => run = Some(cp),
                (Some(first), false) => {
                    out.u32(first);
                    out.u32(cp - 1);
                    out.u32(gid);
                    count += 1;
                    run = None;
                }
                _ => {}
            }
            if cp == e {
                break;
            }
            cp += 1;
        }
        if let Some(first) = run {
            out.u32(first);
            out.u32(e);
            out.u32(gid);
            count += 1;
        }
        if count > before {
            set.add(gid as u16);
        }
    }
    out.put_u32(count_at, count);
    Ok(())
}

/// The glyph `cp` maps to in subtable `sub` of `cmap` (0 for none).
fn cmap_glyph(cmap: &[u8], sub: Subtable, cp: u32) -> u16 {
    let o = sub.off;
    let g = match sub.format {
        12 | 13 => {
            let groups = be32(cmap, o + 12).unwrap_or(0) as usize;
            (0..groups).find_map(|k| {
                let g = o + 16 + k * 12;
                let (s, e, g0) = (be32(cmap, g)?, be32(cmap, g + 4)?, be32(cmap, g + 8)?);
                (s..=e)
                    .contains(&cp)
                    .then(|| if sub.format == 12 { g0 + (cp - s) } else { g0 })
            })
        }
        4 => {
            let segs = be16(cmap, o + 6).unwrap_or(0) as usize / 2;
            let (ends, starts) = (o + 14, o + 14 + segs * 2 + 2);
            let (deltas, offsets) = (starts + segs * 2, starts + segs * 4);
            let c = u16::try_from(cp).ok();
            (0..segs).find_map(|k| {
                let c = c?;
                let (e, s) = (be16(cmap, ends + k * 2)?, be16(cmap, starts + k * 2)?);
                if c < s || c > e || c == 0xFFFF {
                    return None;
                }
                let (d, ro) = (be16(cmap, deltas + k * 2)?, be16(cmap, offsets + k * 2)?);
                Some(u32::from(if ro == 0 {
                    c.wrapping_add(d)
                } else {
                    match be16(cmap, offsets + k * 2 + ro as usize + (c - s) as usize * 2) {
                        Some(0) | None => 0,
                        Some(g) => g.wrapping_add(d),
                    }
                }))
            })
        }
        0 | 6 => {
            let turkish = be16(cmap, o + 4) == Some(MAC_LANGUAGE_TURKISH);
            let code = (0..=255u8).find(|b| mac_to_unicode(*b, turkish) == cp);
            code.and_then(|b| {
                if sub.format == 0 {
                    cmap.get(o + 6 + usize::from(b)).map(|g| u32::from(*g))
                } else {
                    let first = be16(cmap, o + 6)?;
                    let i = u16::from(b).checked_sub(first)?;
                    (i < be16(cmap, o + 8)?)
                        .then(|| be16(cmap, o + 10 + usize::from(i) * 2).map(u32::from))?
                }
            })
        }
        _ => None,
    };
    g.and_then(|g| u16::try_from(g).ok()).unwrap_or(0)
}

/// The font's variation sequences (format 14 at `off`) whose base `chars`
/// keeps, as `uvs` records, sorted by selector then base (the subtable's
/// own order, each selector's default and non-default lists merged): a
/// non-default sequence its glyph (added to `set`), a default one the
/// base's own glyph in `sub`. A default sequence whose base has no glyph
/// is left out.
fn write_variations(
    font: &Font,
    off: usize,
    sub: Subtable,
    chars: &[(u32, u32)],
    set: &mut GlyphSet,
    out: &mut Out,
) -> Result<(), BakeError> {
    let cmap = font.table(b"cmap").ok_or(FontError::Missing(ttf::T_CMAP))?;
    let be24 = |at: usize| -> Option<u32> {
        let b = cmap.get(at..at + 3)?;
        Some(u32::from(b[0]) << 16 | u32::from(b[1]) << 8 | u32::from(b[2]))
    };
    let count_at = out.reserve(4);
    let mut count = 0u32;
    let mut put = |out: &mut Out, rec: [u32; 3]| {
        out.u32(rec[0]);
        out.u32(rec[1]);
        out.u32(rec[2]);
        count += 1;
    };
    let selectors = be32(cmap, off + 6).unwrap_or(0) as usize;
    for i in 0..selectors {
        let r = off + 10 + i * 11;
        let (Some(vs), Some(dflt), Some(nondflt)) = (be24(r), be32(cmap, r + 3), be32(cmap, r + 7))
        else {
            break;
        };
        // Default ranges: (start, last) by index; non-default entries.
        let d_at = off + dflt as usize;
        let d_count = if dflt == 0 {
            0
        } else {
            be32(cmap, d_at).unwrap_or(0) as usize
        };
        let n_at = off + nondflt as usize;
        let n_count = if nondflt == 0 {
            0
        } else {
            be32(cmap, n_at).unwrap_or(0) as usize
        };
        let (mut di, mut dcp, mut ni) = (0usize, None::<(u32, u32)>, 0usize);
        loop {
            if dcp.is_none() && di < d_count {
                if let (Some(start), Some(extra)) =
                    (be24(d_at + 4 + di * 4), cmap.get(d_at + 7 + di * 4))
                {
                    dcp = Some((start, start + u32::from(*extra)));
                }
                di += 1;
            }
            let next_n = (ni < n_count)
                .then(|| Some((be24(n_at + 4 + ni * 5)?, be16(cmap, n_at + 7 + ni * 5)?)))
                .flatten();
            match (dcp, next_n) {
                (Some((base, last)), n) if n.is_none_or(|(nb, _)| base < nb) => {
                    let g = cmap_glyph(cmap, sub, base);
                    if g != 0 && g < set.glyphs && in_ranges(chars, base) {
                        put(out, [vs, base, u32::from(g)]);
                    }
                    dcp = (base < last).then_some((base + 1, last));
                }
                (_, Some((base, g))) => {
                    if g != 0 && g < set.glyphs && in_ranges(chars, base) {
                        set.add(g);
                        put(out, [vs, base, u32::from(g)]);
                    }
                    ni += 1;
                }
                // Nothing in hand: the next default range, or the end.
                (_, None) => {
                    if di >= d_count {
                        break;
                    }
                }
            }
        }
    }
    out.put_u32(count_at, count);
    Ok(())
}

/// A UTF-8 copy of a `name` record (UTF-16BE on Windows and Unicode
/// platforms, ASCII taken as is on Macintosh).
fn name_text(font: &Font, id: u16, out: &mut [u8]) -> usize {
    let Some(t) = font.table(b"name") else {
        return 0;
    };
    let count = be16(t, 2).unwrap_or(0) as usize;
    let strings = be16(t, 4).unwrap_or(0) as usize;
    let mut pick: Option<(u32, usize, usize, bool)> = None;
    for i in 0..count {
        let r = 6 + i * 12;
        let (Some(p), Some(e), Some(lang), Some(nid), Some(len), Some(off)) = (
            be16(t, r),
            be16(t, r + 2),
            be16(t, r + 4),
            be16(t, r + 6),
            be16(t, r + 8),
            be16(t, r + 10),
        ) else {
            break;
        };
        if nid != id {
            continue;
        }
        let rank = match (p, e, lang) {
            (3, 1, 0x409) => 4,
            (3, 1, _) | (0, _, _) => 3,
            (1, 0, 0) => 2,
            _ => 0,
        };
        if rank > 0 && pick.is_none_or(|b| rank > b.0) {
            pick = Some((rank, strings + off as usize, len as usize, p != 1));
        }
    }
    let Some((_, at, len, utf16)) = pick else {
        return 0;
    };
    let Some(s) = t.get(at..at + len) else {
        return 0;
    };
    let mut n = 0;
    let mut put = |c: u32, n: &mut usize| {
        let mut b = [0u8; 4];
        let enc = match char::from_u32(c) {
            Some(ch) => ch.encode_utf8(&mut b).len(),
            None => 0,
        };
        if *n + enc <= out.len() {
            out[*n..*n + enc].copy_from_slice(&b[..enc]);
            *n += enc;
        }
    };
    if utf16 {
        let mut i = 0;
        while i + 1 < s.len() {
            let u = u16::from_be_bytes([s[i], s[i + 1]]) as u32;
            i += 2;
            if (0xD800..0xDC00).contains(&u) && i + 1 < s.len() {
                let lo = u16::from_be_bytes([s[i], s[i + 1]]) as u32;
                i += 2;
                put(
                    0x10000 + ((u - 0xD800) << 10) + (lo.wrapping_sub(0xDC00) & 0x3FF),
                    &mut n,
                );
            } else {
                put(u, &mut n);
            }
        }
    } else {
        for &c in s {
            put(if c < 0x80 { c as u32 } else { '?' as u32 }, &mut n);
        }
    }
    n
}

fn write_name(font: &Font, out: &mut Out) {
    let mut family = [0u8; 256];
    let mut sub = [0u8; 256];
    let mut fl = name_text(font, 16, &mut family);
    if fl == 0 {
        fl = name_text(font, 1, &mut family);
    }
    let mut sl = name_text(font, 17, &mut sub);
    if sl == 0 {
        sl = name_text(font, 2, &mut sub);
    }
    let os2 = font.table(b"OS/2");
    // At an instance, the weight is its `wght`, rounded, 1..=1000.
    let fvar = font.table(b"fvar").unwrap_or(&[]);
    let wght = (0..font.instance.axes)
        .find(|&i| var::axis(fvar, i).0 == u32::from_be_bytes(*b"wght"))
        .map(|i| var::within(i64::from((font.instance.user[i] + 0x8000) >> 16), 1, 1000) as u16);
    let weight = wght.unwrap_or_else(|| os2.and_then(|t| be16(t, 4)).unwrap_or(400));
    let selection = os2.and_then(|t| be16(t, 62)).unwrap_or(0);
    let mac_style = font.table(b"head").and_then(|t| be16(t, 44)).unwrap_or(0);
    let style = if selection & 0x0200 != 0 {
        gp::STYLE_OBLIQUE
    } else if selection & 0x0001 != 0 || mac_style & 0x0002 != 0 {
        gp::STYLE_ITALIC
    } else {
        gp::STYLE_NORMAL
    };
    out.u16(weight);
    out.u8(style);
    out.u8(0);
    out.u16(fl as u16);
    out.u16(sl as u16);
    out.bytes(&family[..fl]);
    out.bytes(&sub[..sl]);
}

/// The face's metrics: `hhea`, `OS/2` and `post`, each moved at the
/// instance by its `MVAR` delta, rounded. `hasc`, `hdsc` and `hlgp` move
/// the `hhea` values as they move the typographic ones (as HarfBuzz reads
/// them).
fn metrics(font: &Font) -> gp::Metrics {
    let hhea = font.table(b"hhea").unwrap_or(&[]);
    let os2 = font.table(b"OS/2").unwrap_or(&[]);
    let post = font.table(b"post").unwrap_or(&[]);
    let mvar = font.table(b"MVAR").filter(|_| !font.instance.is_default());
    let coords = font.instance.coords();
    let moved = |v: i16, tag: &[u8; 4]| match mvar {
        Some(m) => {
            let v = f32::from(v) + var::mvar(m, tag, coords);
            let r = if v >= 0.0 { v + 0.5 } else { v - 0.5 };
            // `as` saturates, so a huge delta lands at the i32 bound first.
            var::within(i64::from(r as i32), -32768, 32767) as i16
        }
        None => v,
    };
    let i = |t: &[u8], at: usize| bei16(t, at).unwrap_or(0);
    let version = be16(os2, 0).unwrap_or(0);
    let selection = be16(os2, 62).unwrap_or(0);
    gp::Metrics {
        hhea_ascent: moved(i(hhea, 4), b"hasc"),
        hhea_descent: moved(i(hhea, 6), b"hdsc"),
        hhea_line_gap: moved(i(hhea, 8), b"hlgp"),
        typo_ascent: moved(i(os2, 68), b"hasc"),
        typo_descent: moved(i(os2, 70), b"hdsc"),
        typo_line_gap: moved(i(os2, 72), b"hlgp"),
        win_ascent: moved(i(os2, 74), b"hcla"),
        win_descent: moved(i(os2, 76), b"hcld"),
        flags: if selection & 0x0080 != 0 {
            gp::METRIC_USE_TYPO
        } else {
            0
        },
        underline_position: moved(i(post, 8), b"undo"),
        underline_thickness: moved(i(post, 10), b"unds"),
        strikeout_position: moved(i(os2, 28), b"stro"),
        strikeout_thickness: moved(i(os2, 26), b"strs"),
        x_height: if version >= 2 {
            moved(i(os2, 86), b"xhgt")
        } else {
            0
        },
        cap_height: if version >= 2 {
            moved(i(os2, 88), b"cpht")
        } else {
            0
        },
    }
}

/// What an rgba8 strike is made with.
struct ColourWork<'b, 's, 'r> {
    bitmaps: &'s Bitmaps<'b>,
    image: &'s mut [u8],
    inflate: &'s mut Inflate,
    refused: &'s mut Refused<'r>,
}

/// One rgba8 strike's bitmaps, after its ids and its reserved entries at
/// `entries`: each glyph's colour bitmap from the font's strike nearest
/// above `ppem`, resampled to it. A glyph without one, or whose bitmap is
/// refused (and listed), has a 0 × 0 entry.
fn write_colour_strike(
    ppem: u16,
    set: &GlyphSet,
    c: &mut ColourWork<'_, '_, '_>,
    entries: usize,
    out: &mut Out,
) -> Result<(), BakeError> {
    let bits0 = out.len;
    let strike = c.bitmaps.pick(ppem);
    let mut k = 0;
    for g in 0..set.glyphs {
        if !set.has(g) {
            continue;
        }
        let e = entries + k * gp::STRIKE_ENTRY;
        k += 1;
        out.put_u32(e + 8, (out.len - bits0) as u32);
        let Some(strike) = strike else {
            continue;
        };
        let source = match c.bitmaps.glyph(strike, g) {
            Ok(Some(s)) => s,
            Ok(None) => continue,
            Err(bitmaps::Refuse::Image) => {
                c.refused.push(g, R_IMAGE);
                continue;
            }
        };
        let image = match png::decode(source.png, c.image, c.inflate) {
            Ok(i) => i,
            Err(png::PngError::Room) => {
                c.refused.push(g, R_LARGE);
                continue;
            }
            Err(_) => {
                c.refused.push(g, R_PNG);
                continue;
            }
        };
        let (left, top, w, h) =
            bitmaps::placement(image.w, image.h, source.left, source.top, source.ppem, ppem);
        if w == 0 || h == 0 {
            continue;
        }
        let fits = |v: i32| i16::try_from(v).is_ok();
        if w > 0xFFFF || h > 0xFFFF || !fits(left) || !fits(top) {
            c.refused.push(g, R_LARGE);
            continue;
        }
        let size = w as usize * h as usize * 4;
        let at = out.reserve(size);
        if out.full {
            return Err(BakeError::Room);
        }
        let pixels = &c.image[image.at..image.at + image.w as usize * image.h as usize * 4];
        bitmaps::resample(
            pixels,
            image.w,
            image.h,
            source.left,
            source.top,
            source.ppem,
            ppem,
            &mut out.buf[at..at + size],
        );
        out.put_u16(e, w as u16);
        out.put_u16(e + 2, h as u16);
        out.put_u16(e + 4, left as i16 as u16);
        out.put_u16(e + 6, top as i16 as u16);
    }
    out.align4();
    Ok(())
}

/// The picture glyphs an `rgba8` bake of a `COLR` font draws, as the one
/// resource of the stream the core draws them from.
struct Pictures<'a>(GlyphPictures<'a>);

impl Resources for Pictures<'_> {
    fn strike(&self, _id: u16) -> Option<Strike<'_>> {
        None
    }
    fn pixmap(&self, _id: u16) -> Option<Texels<'_>> {
        None
    }
    fn glyph_pictures(&self, _id: u16) -> Option<GlyphPictures<'_>> {
        Some(self.0)
    }
}

/// What an rgba8 strike of a `COLR` font is made with.
struct ColrWork<'p, 's, 'r> {
    pack: pp::Pack<'p>,
    glyphs: ColourGlyphs<'p>,
    current: Option<[u8; 4]>,
    palette: u16,
    cells: &'s mut [i32],
    canvas: &'s mut [u8],
    stack: &'s mut [Saved],
    shapes: &'s mut [Shape],
    refused: &'s mut Refused<'r>,
}

/// Whether `entry` paints the text colour: a layer of paint 1 or 5, or a
/// gradient with a current-colour stop.
fn paints_current(pack: &pp::Pack, entry: &pp::Entry) -> bool {
    entry.iter().any(|l| match l.paint {
        pp::PAINT_CURRENT | pp::PAINT_CURRENT_ALPHA => true,
        pp::PAINT_LINEAR | pp::PAINT_RADIAL | pp::PAINT_SWEEP => pack
            .gradient(l.paint_ref)
            .is_some_and(|g| g.iter().any(|s| s.kind == vd::STOP_CURRENT)),
        _ => false,
    })
}

/// `p` of a premultiplied pixel of alpha `a`, unpremultiplied: `min(255,
/// (p × 255 + a / 2) / a)`, 0 where `a` is 0 (`video_draw` GROUPS, the
/// bake identity).
fn unpremultiply(p: u8, a: u8) -> u8 {
    let (p, a) = (u32::from(p), u32::from(a));
    (p * 255 + a / 2).checked_div(a).unwrap_or(0).min(255) as u8
}

/// One rgba8 strike of a `COLR` font, after its ids and its reserved
/// entries at `entries`: each glyph's picture drawn by the core as `GLYPHS`
/// draws it at `ppem` with its origin on a whole pixel — the run's colour
/// `current_color`, the palette selected by `PALETTE` — into a transparent
/// premultiplied band over the pixels its view box reaches, a few rows at a
/// time; stored unpremultiplied, trimmed to the pixels it paints. A glyph
/// without a picture, or refused (and listed), has a 0 × 0 entry.
fn write_colr_strike(
    font: &Font,
    ppem: u16,
    set: &GlyphSet,
    c: &mut ColrWork<'_, '_, '_>,
    entries: usize,
    out: &mut Out,
) -> Result<(), BakeError> {
    let bits0 = out.len;
    let scale = picture_scale(ppem, font.units_per_em);
    let summary = c.pack.summary();
    let limits = vd::Limits {
        ops: vd::OPS_ALL & !vd::OP_FILTER,
        pixmap_formats: 0,
        glyph_formats: 0,
        max_width: u16::MAX,
        max_height: u16::MAX,
        max_depth: 1,
        max_resources: 1,
        resource_bytes: 0,
        frame_bytes: 0,
        band_rows: 0,
        damage_full: false,
        surfaces: 0,
        path_commands: vd::PATH_COMMANDS_MAX,
        path_edges: vd::PATH_EDGES_MAX,
        layer_depth: summary.depth,
        mask_depth: 0,
        clip_paths: summary.clips,
        gradient_stops: summary.stops.max(1),
        filter_reach: 0,
        filter_results: 0,
    };
    let paint_bytes = Painter::paint_bytes(&limits);
    // Bytes a pixel of a band takes: its own four, four a group level, one
    // a clip path.
    let per_pixel = 4 + 4 * usize::from(summary.depth) + usize::from(summary.clips);
    let mut k = 0;
    for g in 0..set.glyphs {
        if !set.has(g) {
            continue;
        }
        let e = entries + k * gp::STRIKE_ENTRY;
        k += 1;
        out.put_u32(e + 8, (out.len - bits0) as u32);
        let Some(position) = c.glyphs.position(g) else {
            continue;
        };
        let Some(entry) = c.glyphs.entry(position).and_then(|i| c.pack.entry(i)) else {
            continue;
        };
        if c.current.is_none() && paints_current(&c.pack, &entry) {
            c.refused.push(g, picture::R_CURRENT);
            continue;
        }
        let Some(scale) = scale else {
            c.refused.push(g, R_LARGE);
            continue;
        };
        // The pixels the view box reaches, with the origin at 0.
        let place = Place::of(&Transform {
            a: scale,
            b: 0,
            c: 0,
            d: scale,
            tx: 0,
            ty: 0,
        });
        let v = entry.view_box;
        let [x0, y0] = place.point([v.x, v.y]);
        let [x1, y1] = place.point([v.x.saturating_add(v.w), v.y.saturating_add(v.h)]);
        let (left, top) = (x0 >> 6, y0 >> 6);
        let (w, h) = (((x1 + 63) >> 6) - left, ((y1 + 63) >> 6) - top);
        let fits = |v: i32| i16::try_from(v).is_ok();
        if w <= 0 || h <= 0 || w > 0xFFFF || h > 0xFFFF || !fits(left) || !fits(-top) {
            c.refused.push(g, R_LARGE);
            continue;
        }
        let (w, h) = (w as usize, h as usize);
        // As many rows a band as the canvas holds.
        let rows = c
            .canvas
            .len()
            .saturating_sub(paint_bytes)
            .checked_div(w * per_pixel)
            .unwrap_or(0)
            .min(h);
        if rows == 0 {
            c.refused.push(g, R_LARGE);
            continue;
        }
        let size = w * h * 4;
        let at = out.reserve(size);
        if out.full {
            return Err(BakeError::Room);
        }
        let Some((paints, rest)) = c.canvas.split_at_mut_checked(paint_bytes) else {
            return Err(BakeError::Scratch);
        };
        let Some((band_bytes, rest)) = rest.split_at_mut_checked(w * rows * 4) else {
            return Err(BakeError::Scratch);
        };
        let layer_bytes = Painter::layer_bytes(&limits, w as u16, rows as u16);
        let Some((layers, clips)) = rest.split_at_mut_checked(layer_bytes) else {
            return Err(BakeError::Scratch);
        };
        let Ok(mut painter) = Painter::new(&mut *c.stack, &mut *c.shapes)
            .with_paths(&mut *c.cells)
            .with_paints(paints)
            .with_layers(layers)
            .with_clip_paths(clips)
            .admit(&limits, w as u16, rows as u16)
        else {
            return Err(BakeError::Scratch);
        };
        let pictures = Pictures(GlyphPictures {
            pack: c.pack,
            glyphs: c.glyphs,
            scale,
        });
        let glyph = vd::glyph_entry(position as u16, 0, 0);
        let colour = c.current.unwrap_or([0; 4]);
        let Some(run) = vd::Glyphs::new(0, colour, -left * vd::FX_ONE, -top * vd::FX_ONE, &glyph)
        else {
            return Err(BakeError::Picture);
        };
        let mut y = 0usize;
        while y < h {
            let n = rows.min(h - y);
            let region = vd::PRect {
                x: 0,
                y: y as u16,
                w: w as u16,
                h: n as u16,
            };
            let Some(mut band) = Band::group(band_bytes, region) else {
                return Err(BakeError::Scratch);
            };
            band.clear();
            painter.begin(region);
            painter.apply(
                &mut band,
                &Record::Palette(c.palette),
                &pictures,
                &NoSurfaces,
            );
            painter.apply(&mut band, &Record::Glyphs(run), &pictures, &NoSurfaces);
            for r in 0..n {
                let Some(row) = band.row((y + r) as i32) else {
                    return Err(BakeError::Scratch);
                };
                let dst = at + (y + r) * w * 4;
                for x in 0..w {
                    let p = &row[x * 4..x * 4 + 4];
                    let a = p[3];
                    let px = [
                        unpremultiply(p[0], a),
                        unpremultiply(p[1], a),
                        unpremultiply(p[2], a),
                        a,
                    ];
                    out.buf[dst + x * 4..dst + x * 4 + 4].copy_from_slice(&px);
                }
            }
            y += n;
        }
        // Trimmed to the pixels painted: the rows and columns between the
        // first and last of any alpha, moved to the front in place.
        let alpha = |out: &Out, x: usize, y: usize| out.buf[at + (y * w + x) * 4 + 3];
        let (mut tx0, mut ty0, mut tx1, mut ty1) = (w, h, 0, 0);
        for yy in 0..h {
            for xx in 0..w {
                if alpha(out, xx, yy) != 0 {
                    tx0 = tx0.min(xx);
                    ty0 = ty0.min(yy);
                    tx1 = tx1.max(xx + 1);
                    ty1 = ty1.max(yy + 1);
                }
            }
        }
        if tx1 == 0 {
            out.len = at;
            continue;
        }
        let (tw, th) = (tx1 - tx0, ty1 - ty0);
        for yy in 0..th {
            for i in 0..tw * 4 {
                out.buf[at + yy * tw * 4 + i] = out.buf[at + ((yy + ty0) * w + tx0) * 4 + i];
            }
        }
        out.len = at + tw * th * 4;
        let (left, top) = (left + tx0 as i32, top + ty0 as i32);
        out.put_u16(e, tw as u16);
        out.put_u16(e + 2, th as u16);
        out.put_u16(e + 4, left as i16 as u16);
        out.put_u16(e + 6, (-top) as i16 as u16);
    }
    out.align4();
    Ok(())
}

/// What a strike through the core rasteriser is made with.
struct CoreWork<'s> {
    points: &'s mut [Point],
    bold: Bold<'s>,
    cells: &'s mut [i32],
    path: &'s mut [u8],
}

/// One strike's bitmaps through the core: each glyph's outline as a
/// `video_draw` path in font units (as a `picture` glyph's is), placed by
/// the matrix `(ppem << 16) / units_per_em` at the origin, flattened and
/// accumulated by `fluxor_sdk::video::raster::path`, and read as the
/// coverage `FILL_PATH` gives each pixel. The bitmap's box is the path's
/// box through the placement, to whole pixels.
fn write_core_strike(
    font: &Font,
    o: &Options,
    ppem: u16,
    set: &GlyphSet,
    core: &mut CoreWork<'_>,
    entries: usize,
    out: &mut Out,
) -> Result<(), BakeError> {
    let bits0 = out.len;
    let scale = (u32::from(ppem) << 16)
        .checked_div(u32::from(font.units_per_em))
        .unwrap_or(0) as i32;
    let place = Place::new(
        &Transform {
            a: scale,
            b: 0,
            c: 0,
            d: scale,
            tx: 0,
            ty: 0,
        },
        0,
        0,
    );
    let mut k = 0;
    for g in 0..set.glyphs {
        if !set.has(g) {
            continue;
        }
        let e = entries + k * gp::STRIKE_ENTRY;
        k += 1;
        out.put_u32(e + 8, (out.len - bits0) as u32);
        // The outline as a path: its header, then its commands.
        let mut path = Out::new(core.path);
        let header = path.reserve(vpath::HEADER);
        let mut sink = PathSink::new(Some(&mut path), &IDENTITY);
        core.bold
            .outline(font, g, core.points, &IDENTITY, &mut sink)?;
        sink.close();
        let (commands, bad) = (sink.commands, sink.bad);
        sink.finish(header);
        if commands == 0 {
            continue;
        }
        if bad {
            return Err(BakeError::GlyphTooLarge { glyph: g, ppem });
        }
        if path.full {
            return Err(BakeError::Scratch);
        }
        let n = path.len;
        let Some(path) = vpath::Path::read(&core.path[..n]) else {
            return Err(BakeError::Scratch);
        };
        // The pixel box: the path's box through the placement, columns
        // and rows rounded outward.
        let h = path.header;
        let [x0, y0] = place.point([h.x0, h.y0]);
        let [x1, y1] = place.point([h.x1, h.y1]);
        let (left, right) = (x0 >> 6, (x1 + 63) >> 6);
        let (top, bottom) = (y0 >> 6, (y1 + 63) >> 6);
        let (w, hh) = ((right - left) as usize, (bottom - top) as usize);
        if w == 0 || hh == 0 {
            continue;
        }
        let Some(mut cells) = (w <= 0xFFFF && hh <= 0xFFFF)
            .then(|| Cells::new(core.cells, left, w as i32, top, hh as i32))
            .flatten()
        else {
            return Err(BakeError::GlyphTooLarge { glyph: g, ppem });
        };
        flatten(
            &path,
            &place,
            (top * 64, bottom * 64),
            &mut Fill::new(&mut cells),
        );
        let size = gp::row_bytes(o.format, w as u16) * hh;
        let at = out.reserve(size);
        if out.full {
            return Err(BakeError::Room);
        }
        let dst = &mut out.buf[at..at + size];
        let a1 = o.format == gp::FORMAT_A1;
        let row_bytes = gp::row_bytes(o.format, w as u16);
        for r in 0..hh {
            let mut sum = 0i32;
            for (x, cell) in cells.row(top + r as i32).iter().enumerate() {
                sum = sum.wrapping_add(*cell);
                let c = coverage(sum, false);
                if a1 {
                    if c >= 128 {
                        dst[r * row_bytes + x / 8] |= 0x80 >> (x % 8);
                    }
                } else {
                    dst[r * row_bytes + x] = c as u8;
                }
            }
        }
        out.put_u16(e, w as u16);
        out.put_u16(e + 2, hh as u16);
        out.put_u16(e + 4, left as i16 as u16);
        out.put_u16(e + 6, (-top) as i16 as u16);
    }
    out.align4();
    Ok(())
}

/// One strike: every glyph in `set` at `ppem`.
#[allow(
    clippy::too_many_arguments,
    reason = "a strike's font, glyphs and buffers"
)]
fn write_strike(
    font: &Font,
    o: &Options,
    ppem: u16,
    set: &GlyphSet,
    acc: &mut [f32],
    core: &mut CoreWork<'_>,
    colour: Option<&mut ColourWork<'_, '_, '_>>,
    colr: Option<&mut ColrWork<'_, '_, '_>>,
    out: &mut Out,
) -> Result<(), BakeError> {
    let scale = ppem as f32 / font.units_per_em as f32;
    let count = set.count();
    out.u16(ppem);
    out.u16(0);
    out.u32(count as u32);
    for g in 0..set.glyphs {
        if set.has(g) {
            out.u16(g);
        }
    }
    out.align4();
    let entries = out.reserve(count * gp::STRIKE_ENTRY);
    let bits0 = out.len;
    if let Some(c) = colour {
        return write_colour_strike(ppem, set, c, entries, out);
    }
    if let Some(c) = colr {
        return write_colr_strike(font, ppem, set, c, entries, out);
    }
    if o.raster == RASTER_CORE {
        return write_core_strike(font, o, ppem, set, core, entries, out);
    }
    let (points, bold) = (&mut *core.points, &mut core.bold);
    let mut k = 0;
    for g in 0..set.glyphs {
        if !set.has(g) {
            continue;
        }
        let mut b = Bounds::new();
        bold.outline(font, g, points, &IDENTITY, &mut b)?;
        let e = entries + k * gp::STRIKE_ENTRY;
        k += 1;
        out.put_u32(e + 8, (out.len - bits0) as u32);
        if !b.any {
            continue;
        }
        let left = floor(b.x0 * scale);
        let right = ceil(b.x1 * scale);
        let top = ceil(b.y1 * scale);
        let bottom = floor(b.y0 * scale);
        let w = (right - left) as usize;
        let h = (top - bottom) as usize;
        if w == 0 || h == 0 {
            continue;
        }
        if w > 0xFFFF || h > 0xFFFF || w * h + w + 4 > acc.len() {
            return Err(BakeError::GlyphTooLarge { glyph: g, ppem });
        }
        let mut r = Raster::new(acc, w, h, scale, left, top);
        bold.outline(font, g, points, &IDENTITY, &mut r)?;
        let size = gp::row_bytes(o.format, w as u16) * h;
        let at = out.reserve(size);
        if out.full {
            return Err(BakeError::Room);
        }
        let dst = &mut out.buf[at..at + size];
        if o.format == gp::FORMAT_A1 {
            r.a1(dst);
        } else {
            r.a8(dst);
        }
        out.put_u16(e, w as u16);
        out.put_u16(e + 2, h as u16);
        out.put_u16(e + 4, left as i16 as u16);
        out.put_u16(e + 6, top as i16 as u16);
    }
    out.align4();
    Ok(())
}

/// Insertion sort by tag: core's sorts reference a panic PIC modules cannot
/// link.
fn sort_by_tag<T: Copy>(v: &mut [T], key: impl Fn(&T) -> u32) {
    for i in 1..v.len() {
        let mut j = i;
        while j > 0 && key(&v[j - 1]) > key(&v[j]) {
            v.swap(j - 1, j);
            j -= 1;
        }
    }
}

/// Bake `font` into a pack in `buf`; the pack's length.
pub fn bake(
    data: &[u8],
    o: &Options,
    digest: &[u8; 32],
    scratch: &mut Scratch,
    buf: &mut [u8],
) -> Result<usize, BakeError> {
    let mut font = Font::parse(data)?;
    font.vary(o.variations);
    let words = (font.glyphs as usize).div_ceil(8);
    if scratch.set.len() < words || scratch.map.len() < usize::from(font.glyphs) {
        return Err(BakeError::Scratch);
    }
    if o.format != gp::FORMAT_RGBA8 && !font.has_outlines() {
        return Err(FontError::NoOutlines.into());
    }
    // A `picture` pack draws the font's `COLR` glyphs when it has the
    // table, else every glyph's own outline; an `rgba8` pack draws its
    // `COLR` glyphs when it has the table, else its colour bitmaps. Colours
    // name palette entries when the pack holds more than one palette (the
    // font's and the derived ones).
    let colr = if o.format == gp::FORMAT_PICTURE || o.format == gp::FORMAT_RGBA8 {
        match Colr::parse(&font) {
            Ok(mut c) => {
                let derived = options::derived(o.palettes, |_| {}).unwrap_or(0);
                c.indexed = c.entries() > 0 && u32::from(c.palettes()) + u32::from(derived) > 1;
                Some(c)
            }
            Err(FontError::Missing(ttf::T_COLR)) => None,
            Err(e) => return Err(e.into()),
        }
    } else {
        None
    };
    let bitmaps = if o.format == gp::FORMAT_RGBA8 && colr.is_none() {
        Some(Bitmaps::parse(&font)?.ok_or(BakeError::NoColour(o.format))?)
    } else {
        None
    };
    // Emboldening grows every outline drawn, the same in font units at
    // every strike; a pack of colour bitmaps draws none.
    let strength = if o.embolden > 0 && bitmaps.is_none() {
        f32::from(font.units_per_em) / f32::from(o.embolden)
    } else {
        0.0
    };
    let wider = floor(strength + 0.5) as u16;
    scratch.set[..words].fill(0);
    let mut set = GlyphSet {
        bits: &mut scratch.set[..words],
        glyphs: font.glyphs,
    };
    set.add(0);

    let cmap_table = font.table(b"cmap").ok_or(FontError::Missing(ttf::T_CMAP))?;
    let sub = pick_cmap(cmap_table).ok_or(FontError::Malformed(ttf::T_CMAP))?;
    let shared = sub.format == 13;
    let uvs = uvs_subtable(cmap_table);
    let picture = o.format == gp::FORMAT_PICTURE;
    let mut tags: [(u32, Option<&[u8]>); 14] = [
        (gp::TAG_NAME, None),
        (gp::TAG_METRICS, None),
        (gp::TAG_CMAP, None),
        (gp::TAG_HMTX, None),
        (gp::TAG_SOURCE_DIGEST, None),
        (
            if picture {
                gp::TAG_PICTURES
            } else {
                gp::TAG_STRIKES
            },
            None,
        ),
        (if picture { gp::TAG_COLOUR_GLYPHS } else { 0 }, None),
        (gp::TAG_GDEF, font.table(b"GDEF")),
        (gp::TAG_GSUB, font.table(b"GSUB")),
        (gp::TAG_GPOS, font.table(b"GPOS")),
        (gp::TAG_KERN, font.table(b"kern")),
        (if shared { gp::TAG_CMAP_SHARED } else { 0 }, None),
        (if uvs.is_some() { gp::TAG_VARIATIONS } else { 0 }, None),
        (gp::TAG_FVAR, font.table(b"fvar")),
    ];
    let n = tags
        .iter()
        .filter(|(t, v)| {
            *t != 0
                && (v.is_some()
                    || !matches!(
                        *t,
                        gp::TAG_GDEF | gp::TAG_GSUB | gp::TAG_GPOS | gp::TAG_KERN | gp::TAG_FVAR
                    ))
        })
        .count();
    sort_by_tag(&mut tags, |t| t.0);

    let mut out = Out::new(buf);
    out.bytes(&gp::MAGIC);
    out.u8(o.format);
    out.u8(0);
    out.u16(n as u16);
    out.u16(font.units_per_em);
    out.u16(font.glyphs);
    out.u32(0);
    let dir = out.reserve(n * gp::DIR_ENTRY);
    // cmap first: it fills the glyph set the strikes need, after the closure.
    let mut placed: [(u32, usize, usize); 14] = [(0, 0, 0); 14];
    let mut np = 0;
    let mut place = |out: &mut Out, tag: u32, start: usize, np: &mut usize| {
        placed[*np] = (tag, start, out.len - start);
        *np += 1;
    };

    out.align4();
    let s = out.len;
    write_cmap(&font, sub, o.chars, &mut set, &mut out)?;
    place(&mut out, gp::TAG_CMAP, s, &mut np);
    if shared {
        out.align4();
        let s = out.len;
        write_cmap_shared(&font, sub, o.chars, &mut set, &mut out)?;
        place(&mut out, gp::TAG_CMAP_SHARED, s, &mut np);
    }
    if let Some(off) = uvs {
        out.align4();
        let s = out.len;
        write_variations(&font, off, sub, o.chars, &mut set, &mut out)?;
        place(&mut out, gp::TAG_VARIATIONS, s, &mut np);
    }
    if let Some(gsub) = font.table(b"GSUB") {
        closure::close(gsub, &mut set);
    }
    // pict next: it marks the glyphs `cglf` lists.
    if picture {
        out.align4();
        let s = out.len;
        let drawing = match &colr {
            Some(colr) => Drawing::Colr(colr),
            None => Drawing::Outlines,
        };
        picture::write_pictures(
            &font,
            drawing,
            &set,
            scratch.points,
            scratch.map,
            &mut scratch.refused,
            &mut Bold {
                strength,
                nodes: &mut *scratch.bold,
            },
            o.limits,
            o.palettes,
            &mut out,
        )?;
        place(&mut out, gp::TAG_PICTURES, s, &mut np);
    }
    // An `rgba8` bake of a `COLR` font draws from the picture pack (and its
    // `cglf`) `picture` would hold, every glyph within the contract.
    let colr_pack = match (&colr, o.format == gp::FORMAT_RGBA8) {
        (Some(colr), true) => {
            let mut p = Out::new(&mut *scratch.pictures);
            picture::write_pictures(
                &font,
                Drawing::Colr(colr),
                &set,
                scratch.points,
                scratch.map,
                &mut scratch.refused,
                &mut Bold {
                    strength,
                    nodes: &mut *scratch.bold,
                },
                Limits::MAX,
                o.palettes,
                &mut p,
            )?;
            let pict = p.len;
            p.align4();
            let cglf = p.len;
            picture::write_colour_glyphs(font.glyphs, scratch.map, &mut p);
            if p.full {
                return Err(BakeError::Room);
            }
            Some((pict, cglf, p.len))
        }
        _ => None,
    };
    let refused = &mut scratch.refused;
    let (cells, mut colour, mut colr_work) = match (&bitmaps, colr_pack) {
        (Some(bitmaps), _) => (
            &mut *scratch.cells,
            Some(ColourWork {
                bitmaps,
                image: &mut *scratch.image,
                inflate: &mut *scratch.inflate,
                refused,
            }),
            None,
        ),
        (None, Some((pict, cglf, end))) => {
            let bytes = &scratch.pictures[..end];
            let pack = pp::Pack::parse(&bytes[..pict]).map_err(|_| BakeError::Picture)?;
            let glyphs = ColourGlyphs::parse(&bytes[cglf..]).ok_or(BakeError::Picture)?;
            (
                &mut [][..],
                None,
                Some(ColrWork {
                    pack,
                    glyphs,
                    current: o.current,
                    palette: o.palette,
                    cells: &mut *scratch.cells,
                    canvas: &mut *scratch.canvas,
                    stack: &mut *scratch.stack,
                    shapes: &mut *scratch.shapes,
                    refused,
                }),
            )
        }
        (None, None) => (&mut *scratch.cells, None, None),
    };
    let mut core = CoreWork {
        points: &mut *scratch.points,
        bold: Bold {
            strength,
            nodes: &mut *scratch.bold,
        },
        cells,
        path: &mut *scratch.path,
    };

    for &(tag, table) in tags.iter() {
        out.align4();
        let s = out.len;
        match tag {
            gp::TAG_CMAP | gp::TAG_CMAP_SHARED | gp::TAG_VARIATIONS | gp::TAG_PICTURES | 0 => {
                continue
            }
            gp::TAG_COLOUR_GLYPHS => {
                picture::write_colour_glyphs(font.glyphs, scratch.map, &mut out)
            }
            gp::TAG_NAME => write_name(&font, &mut out),
            gp::TAG_METRICS => out.bytes(&metrics(&font).to_bytes()),
            gp::TAG_HMTX => {
                for g in 0..font.glyphs {
                    out.u16(font.advance(g).saturating_add(wider));
                }
            }
            gp::TAG_SOURCE_DIGEST => out.bytes(digest),
            gp::TAG_FVAR => match table {
                Some(fvar) => write_fvar(fvar, &font.instance, &mut out),
                None => continue,
            },
            gp::TAG_STRIKES => {
                out.u32(o.ppems.len() as u32);
                let table = out.reserve(o.ppems.len() * 8);
                for (i, &ppem) in o.ppems.iter().enumerate() {
                    out.align4();
                    out.put_u16(table + i * 8, ppem);
                    out.put_u32(table + i * 8 + 4, (out.len - s) as u32);
                    write_strike(
                        &font,
                        o,
                        ppem,
                        &set,
                        scratch.acc,
                        &mut core,
                        colour.as_mut(),
                        colr_work.as_mut(),
                        &mut out,
                    )?;
                }
            }
            _ => match table {
                Some(t) => out.bytes(t),
                None => continue,
            },
        }
        place(&mut out, tag, s, &mut np);
    }
    out.align4();
    if out.full {
        return Err(BakeError::Room);
    }
    sort_by_tag(&mut placed[..np], |p| p.0);
    for (i, &(tag, off, len)) in placed[..np].iter().enumerate() {
        let at = dir + i * gp::DIR_ENTRY;
        out.put_u32(at, tag);
        out.put_u32(at + 4, off as u32);
        out.put_u32(at + 8, len as u32);
    }
    Ok(out.len)
}
