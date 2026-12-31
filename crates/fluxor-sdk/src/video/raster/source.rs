//! What a draw list draws with: glyph strikes, pixmaps, paths, picture
//! packs and surfaces, as the painter reads them.

use super::atlas::Digest;
use super::rules::{premultiplied, rgb565};
use fluxor_abi::contracts::glyph_pack::{self as gp, Bitmap, FORMAT_A1};
use fluxor_abi::contracts::picture_pack;
use fluxor_abi::contracts::video_draw::path::Path;
use fluxor_abi::contracts::video_draw::{PIXMAP_RGB565, PIXMAP_RGBA8};
use fluxor_abi::contracts::video_raster;

/// What a picture's bytes are, for a target that keeps its own copy of them:
/// two pictures of one origin are the same picture.
///
/// A stamp is a number a `Store` gives no second resource: an id is used
/// again, and bytes move, but a stamp names what was defined once.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Origin {
    /// Not said. Its bytes are all there is to know it by.
    Unnamed,
    /// The resource of this stamp.
    Resource(u32),
    /// The glyph at this position of the strike of this stamp.
    Glyph(u32, u16),
    /// Raster input `input` as it stood after its `commit`th frame.
    Surface { input: u8, commit: u32 },
}

/// One strike's glyphs, read in place and looked up by position in its
/// entry table, which is what a GLYPHS record names a glyph by.
#[derive(Clone, Copy)]
pub struct Strike<'a> {
    format: u8,
    stamp: Option<core::num::NonZeroU32>,
    strike: gp::Strike<'a>,
}

impl<'a> Strike<'a> {
    /// The strike at the front of `bytes`, as `glyph_pack` lays one out,
    /// its bitmaps in `format`. `None` when the tables do not fit.
    pub fn parse(bytes: &'a [u8], format: u8) -> Option<Strike<'a>> {
        Some(Strike {
            format,
            stamp: None,
            strike: gp::Strike::parse(bytes)?,
        })
    }

    /// This strike as the resource of `stamp`; 0 names none.
    pub fn stamped(mut self, stamp: u32) -> Strike<'a> {
        self.stamp = core::num::NonZeroU32::new(stamp);
        self
    }

    /// The origin of the glyph at position `index`.
    pub fn origin(&self, index: u16) -> Origin {
        match self.stamp {
            Some(stamp) => Origin::Glyph(stamp.get(), index),
            None => Origin::Unnamed,
        }
    }

    /// Glyphs in the strike.
    pub fn len(&self) -> u32 {
        self.strike.len() as u32
    }

    pub fn is_empty(&self) -> bool {
        self.strike.is_empty()
    }

    /// A glyph format byte (`glyph_pack::FORMAT_*`).
    pub fn format(&self) -> u8 {
        self.format
    }

    /// The rows of the glyph at position `index`: its bitmap's first row
    /// above the baseline and its height.
    #[inline]
    pub fn rows(&self, index: u16) -> Option<(i16, u16)> {
        self.strike.rows(usize::from(index))
    }

    /// The bitmap of the glyph at position `index`; `None` past the strike
    /// or when the entry names bytes the strike does not hold.
    pub fn glyph(&self, index: u16) -> Option<Bitmap<'a>> {
        self.strike.entry(usize::from(index), self.format)
    }
}

/// The coverage of column `x` in one bitmap row: `0..=255`.
#[inline(always)]
pub(super) fn glyph_coverage(format: u8, row: &[u8], x: usize) -> u32 {
    if format == FORMAT_A1 {
        match row.get(x >> 3) {
            Some(b) if b & (0x80 >> (x & 7)) != 0 => 255,
            _ => 0,
        }
    } else {
        row.get(x).map_or(0, |v| u32::from(*v))
    }
}

/// How a texel is stored.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TexelFormat {
    /// Bytes red, green, blue, alpha, not premultiplied.
    Rgba8,
    /// The same with the fourth byte unused: opaque, as a display shows a
    /// picture it has nothing behind.
    Rgbx8,
    /// A little-endian `u16`, opaque.
    Rgb565,
}

/// Pixels a PIXMAP or SURFACE record samples: `height` rows of `width`
/// texels, top to bottom, tightly packed.
#[derive(Clone, Copy)]
pub struct Texels<'a> {
    data: &'a [u8],
    width: u16,
    height: u16,
    format: TexelFormat,
    origin: Origin,
}

impl<'a> Texels<'a> {
    /// `None` when `data` is shorter than the extent needs or the extent is
    /// empty.
    pub fn new(data: &'a [u8], width: u16, height: u16, format: TexelFormat) -> Option<Self> {
        let bpp = match format {
            TexelFormat::Rgba8 | TexelFormat::Rgbx8 => 4,
            TexelFormat::Rgb565 => 2,
        };
        let len = usize::from(width)
            .checked_mul(usize::from(height))?
            .checked_mul(bpp)?;
        if len == 0 {
            return None;
        }
        Some(Texels {
            data: data.get(..len)?,
            width,
            height,
            format,
            origin: Origin::Unnamed,
        })
    }

    /// These texels as what `origin` names.
    pub fn from_origin(mut self, origin: Origin) -> Texels<'a> {
        self.origin = origin;
        self
    }

    pub fn origin(&self) -> Origin {
        self.origin
    }

    /// A pixmap resource's pixels, by its `video_draw::PIXMAP_*` byte.
    pub fn pixmap(data: &'a [u8], width: u16, height: u16, format: u8) -> Option<Self> {
        let format = match format {
            PIXMAP_RGBA8 => TexelFormat::Rgba8,
            PIXMAP_RGB565 => TexelFormat::Rgb565,
            _ => return None,
        };
        Texels::new(data, width, height, format)
    }

    /// A raster surface's pixels, by its `video_raster::FORMAT_*` byte.
    pub fn raster(data: &'a [u8], width: u16, height: u16, format: u8) -> Option<Self> {
        let format = match format {
            video_raster::FORMAT_RGBA8 => TexelFormat::Rgba8,
            video_raster::FORMAT_RGB565 => TexelFormat::Rgb565,
            _ => return None,
        };
        Texels::new(data, width, height, format)
    }

    /// Say which texels these are: by their origin, or else by their bytes.
    pub(super) fn describe(&self, to: &mut Digest) {
        match self.origin {
            Origin::Unnamed => {
                let [w, h] = [self.width, self.height].map(i64::from);
                to.numbers([0, self.format as i64, w, h]);
                to.bytes(self.data);
            }
            Origin::Resource(stamp) => to.numbers([1, i64::from(stamp)]),
            Origin::Glyph(stamp, glyph) => {
                to.numbers([2, i64::from(stamp), i64::from(glyph)]);
            }
            Origin::Surface { input, commit } => {
                to.numbers([3, i64::from(input), i64::from(commit)]);
            }
        }
    }

    pub fn width(&self) -> u16 {
        self.width
    }

    pub fn height(&self) -> u16 {
        self.height
    }

    pub fn format(&self) -> TexelFormat {
        self.format
    }

    /// The bytes from texel `(x, y)` of an RGB565 picture to its last.
    pub(super) fn from(&self, x: u32, y: u32) -> Option<&'a [u8]> {
        let width = u32::from(self.width);
        if x >= width || y >= u32::from(self.height) || self.format != TexelFormat::Rgb565 {
            return None;
        }
        self.data.get((y * width + x) as usize * 2..)
    }

    /// The bytes of row `y` from column `x` to its end.
    pub(super) fn row(&self, x: u32, y: u32) -> Option<&'a [u8]> {
        if x >= u32::from(self.width) || y >= u32::from(self.height) {
            return None;
        }
        let bpp = match self.format {
            TexelFormat::Rgba8 | TexelFormat::Rgbx8 => 4,
            TexelFormat::Rgb565 => 2,
        };
        let stride = usize::from(self.width) * bpp;
        let row = y as usize * stride;
        self.data.get(row + x as usize * bpp..row + stride)
    }

    /// Write row `y` premultiplied into `out`, four bytes a texel.
    pub fn premultiplied_row(&self, y: u16, out: &mut [u8]) {
        let Some(row) = self.row(0, u32::from(y)) else {
            out.fill(0);
            return;
        };
        match self.format {
            TexelFormat::Rgb565 => {
                for (out, p) in out.chunks_exact_mut(4).zip(row.chunks_exact(2)) {
                    let c = rgb565(u32::from(u16::from_le_bytes([p[0], p[1]])));
                    out.copy_from_slice(&c.map(|v| v as u8));
                }
            }
            TexelFormat::Rgbx8 => {
                for (out, p) in out.chunks_exact_mut(4).zip(row.chunks_exact(4)) {
                    out.copy_from_slice(&[p[0], p[1], p[2], 255]);
                }
            }
            TexelFormat::Rgba8 => {
                for (out, p) in out.chunks_exact_mut(4).zip(row.chunks_exact(4)) {
                    let c = [p[0], p[1], p[2], p[3]];
                    if c[3] == 255 {
                        out.copy_from_slice(&c);
                    } else {
                        let c = premultiplied(c.map(u32::from));
                        out.copy_from_slice(&c.map(|v| v as u8));
                    }
                }
            }
        }
    }

    /// Whether every texel is opaque by its format.
    pub fn opaque(&self) -> bool {
        self.format != TexelFormat::Rgba8
    }

    /// Texel `(x, y)`, premultiplied: `[r, g, b, a]`. Outside the extent it
    /// is transparent.
    #[inline(always)]
    pub fn texel(&self, x: u32, y: u32) -> [u32; 4] {
        if x >= u32::from(self.width) || y >= u32::from(self.height) {
            return [0; 4];
        }
        let i = y as usize * usize::from(self.width) + x as usize;
        match self.format {
            TexelFormat::Rgb565 => match self.data.get(i * 2..i * 2 + 2) {
                Some(p) => rgb565(u32::from(u16::from_le_bytes([p[0], p[1]]))),
                None => [0; 4],
            },
            TexelFormat::Rgbx8 => match self.data.get(i * 4..i * 4 + 4) {
                Some(p) => [u32::from(p[0]), u32::from(p[1]), u32::from(p[2]), 255],
                None => [0; 4],
            },
            TexelFormat::Rgba8 => match self.data.get(i * 4..i * 4 + 4) {
                Some(p) => {
                    let (r, g, b) = (u32::from(p[0]), u32::from(p[1]), u32::from(p[2]));
                    match u32::from(p[3]) {
                        255 => [r, g, b, 255],
                        a => premultiplied([r, g, b, a]),
                    }
                }
                None => [0; 4],
            },
        }
    }
}

/// The resources of the stream being drawn.
pub trait Resources {
    /// The strike glyph resource `id` draws from, when it is usable.
    fn strike(&self, id: u16) -> Option<Strike<'_>>;
    /// Pixmap resource `id`, when it is usable.
    fn pixmap(&self, id: u16) -> Option<Texels<'_>>;
    /// Path resource `id`, when it is usable. A consumer that draws no
    /// paths has none.
    fn path(&self, _id: u16) -> Option<Path<'_>> {
        None
    }
    /// Picture pack resource `id`, when it is usable. A consumer that
    /// draws no pictures has none.
    fn picture(&self, _id: u16) -> Option<picture_pack::Pack<'_>> {
        None
    }
    /// Glyph pack resource `id` of format `picture`, when it is usable.
    fn glyph_pictures(&self, _id: u16) -> Option<GlyphPictures<'_>> {
        None
    }
}

/// A glyph pack of format `picture`, referenced at a ppem: its picture
/// pack, its colour glyphs, and the matrix entry its glyphs draw with.
#[derive(Clone, Copy)]
pub struct GlyphPictures<'a> {
    pub pack: picture_pack::Pack<'a>,
    pub glyphs: gp::ColourGlyphs<'a>,
    /// `a` and `d` of every glyph's transform, 16.16.
    pub scale: i32,
}

impl<'a> GlyphPictures<'a> {
    /// The picture the glyph at position `index` of the run draws.
    pub fn entry(&self, index: u16) -> Option<picture_pack::Entry<'a>> {
        self.pack.entry(self.glyphs.entry(usize::from(index))?)
    }
}

/// The consumer's raster inputs.
pub trait Surfaces {
    /// The latest committed frame of raster input `input`; `None` before it
    /// has committed one.
    fn surface(&self, input: u8) -> Option<Texels<'_>>;

    /// Whether the display shows the raster inputs itself, each on a layer
    /// under the picture. A SURFACE record then draws no pixels: it clears
    /// its box from a premultiplied band, and `replay::layers` says
    /// where each input goes.
    fn placed(&self) -> bool {
        false
    }
}

/// A consumer with no raster inputs.
pub struct NoSurfaces;

impl Surfaces for NoSurfaces {
    fn surface(&self, _input: u8) -> Option<Texels<'_>> {
        None
    }
}
