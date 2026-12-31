//! Where a painter's items go: the calls a resolved item ends in, one for
//! each kind, and what it carries.
//!
//! `paint` turns a record into items: it places it through the matrix, finds
//! its colour and says what clips it. That is done once, for every machine.
//! What is left, an item's pixels, is a [`Target`]'s: a [`Band`] walks each
//! item's rows on a processor (`rows`). Every target gives a pixel the value
//! `rules` gives it, in the order the items come.
//!
//! An item's colour ([`Source`]) and texels are borrowed from the resources
//! it was resolved with, for the call.

use super::atlas::Digest;
use super::band::Band;
use super::coverage::Shape;
use super::path::Cells;
use super::rules::Ring;
use super::shade::{Inverse, Shader};
use super::source::{Strike, Texels};
use fluxor_abi::contracts::glyph_pack::Bitmap;
use fluxor_abi::contracts::video_draw::{Colour, Glyphs, PRect};

/// Columns, and rows, of the largest path that is asked for by name
/// ([`Target::marks`]).
pub const NAMED: i32 = 64;

/// What a painter draws on.
///
/// An item paints inside the target's region and `clip` alone: a target
/// walks what they leave of it. `OPS` is the painter's (`Painter`): a target
/// carries no code for what they leave out.
///
/// A target that keeps the pictures it makes of an item is told where the
/// whole of the item lies too, what the clip or the region cuts away
/// included: a picture cut from there is the same one wherever the item is
/// seen through.
pub trait Target<const OPS: u64> {
    /// Whether it writes a frame down for another machine to draw, and keeps
    /// the pictures made for it. What a painter draws through its band-sized
    /// buffers, groups and clip paths, is then drawn a part at a time
    /// (`replay`), so that they can be smaller than the region; a plain group
    /// may need none of them (`begin`); and a small path is asked for by its
    /// name (`marks`).
    const PARTS: bool = false;

    /// Rows a path's strips begin and end at multiples of, from the path's
    /// first, where they hold that many.
    const ROWS: i32 = 1;

    /// The pixels it holds, in device space.
    fn region(&self) -> PRect;

    /// Hold the pixels of `part` alone, or all of them again. What is drawn
    /// meanwhile belongs to one thing that begins at `part`'s second, the
    /// pixel of its top left corner.
    fn narrow(&mut self, _part: Option<(PRect, [i32; 2])>) {}

    /// Whether its pixels are premultiplied, with an alpha: a group's, or
    /// those of a picture shown over layers. Otherwise they are opaque.
    fn premultiplied(&self) -> bool;

    /// A rectangle, square or rounded; `all` before any clip cut it.
    fn shape(&mut self, shape: &Shape, all: &Shape, clip: &Clip<'_>, source: &Source<'_, OPS>);

    /// A border: `sources` are its sides' colours, top, right, bottom and
    /// left.
    fn border(&mut self, border: &Border, clip: &Clip<'_>, sources: &[Source<'_, OPS>; 4]);

    /// A pixmap or a surface under a translation or a scale.
    fn picture(&mut self, picture: &Picture<'_>, clip: &Clip<'_>);

    /// A run of glyph bitmaps.
    fn glyphs(&mut self, run: &GlyphRun<'_>, clip: &Clip<'_>, source: &Source<'_, OPS>);

    /// A strip of a path: a pixel's coverage is the sum of its row's cells up
    /// to and including its own, by the rule `evenodd` names
    /// (`path::coverage`). `all` holds the whole path.
    fn cells(
        &mut self,
        cells: &Cells<'_>,
        evenodd: bool,
        all: Span,
        clip: &Clip<'_>,
        source: &Source<'_, OPS>,
    );

    /// `part` of a path no larger than [`NAMED`] either way, `all` the whole
    /// of it. `name` says what the part's marks are made of (`path::name_of`):
    /// two of one name have the same marks, so a target that has them already
    /// asks for nothing. Otherwise `make` writes them, a byte of coverage a
    /// pixel, row after row of the part, over bytes that are 0. Only a target
    /// with `PARTS` is asked.
    fn marks(
        &mut self,
        _name: [u32; 4],
        _part: Span,
        _all: Span,
        _clip: &Clip<'_>,
        _source: &Source<'_, OPS>,
        _make: impl FnMut(&mut [u8]),
    ) {
    }

    /// The pixels of `within` that `cover` covers: an item whose coverage has
    /// no form of its own here.
    fn covered<C: Cover>(
        &mut self,
        within: Span,
        cover: &C,
        clip: &Clip<'_>,
        source: &Source<'_, OPS>,
    );

    /// A finished group.
    fn group(&mut self, group: &GroupPixels<'_>, clip: &Clip<'_>);

    /// Take the items from here to `end` as a group's, whose pixels begin clear
    /// and are laid over what is here through `clip` and `alpha`, `0..=255`, in
    /// one: whether the target does. Until `end` its region is what shows of
    /// `extent`, and it is premultiplied. `false`, and nothing has begun, where
    /// it has no way to, inside a group it took, and for one that does not
    /// show. Only a target with `PARTS` is asked.
    fn begin(&mut self, _extent: PRect, _clip: &Clip<'_>, _alpha: u32) -> bool {
        false
    }

    /// End the group begun last.
    fn end(&mut self) {}
}

/// The coverage of an item that is measured at each pixel.
pub trait Cover {
    /// The coverage of pixel `(px, py)`, `0..=255`.
    fn at(&self, px: i32, py: i32) -> u32;

    /// Say what the coverage is of, its pixels counted from `origin`: two that
    /// say the same cover the same pixels counted so.
    fn describe(&self, origin: [i32; 2], to: &mut Digest);
}

/// The clip an item is drawn through, in the order it applies: the clip
/// rectangle's area coverage, each rounded clip's, then each clip path's
/// mask, every one combined by `div255(c1 × c2)`.
#[derive(Clone, Copy)]
pub struct Clip<'a> {
    /// `None` for a shape already cut to the clip rectangle, whose own area
    /// is the coverage.
    pub rect: Option<&'a Shape>,
    pub rounded: &'a [Shape],
    pub paths: Masks<'a>,
}

/// Masks of a byte a pixel, one after another over one region.
#[derive(Clone, Copy)]
pub struct Masks<'a> {
    pub bytes: &'a [u8],
    pub region: PRect,
    /// The first of them that applies, and one past the last.
    pub first: usize,
    pub end: usize,
    /// Another number whenever one of them was drawn anew.
    pub stamp: u32,
}

impl Masks<'_> {
    /// Whether none applies.
    pub fn is_empty(&self) -> bool {
        self.first >= self.end
    }

    /// Row `py` of mask `i`, from the region's first column to its last.
    pub fn row(&self, i: usize, py: i32) -> &[u8] {
        let r = &self.region;
        let width = usize::from(r.w);
        let y = py - i32::from(r.y);
        if y < 0 || y >= i32::from(r.h) {
            return &[];
        }
        let at = (i * usize::from(r.h) + y as usize) * width;
        self.bytes.get(at..at + width).unwrap_or(&[])
    }

    /// Mask `i` at pixel `(px, py)`: 0 outside the region.
    #[inline]
    pub fn at(&self, i: usize, px: i32, py: i32) -> u32 {
        let r = &self.region;
        let (x, y) = (px - i32::from(r.x), py - i32::from(r.y));
        if x < 0 || y < 0 || x >= i32::from(r.w) || y >= i32::from(r.h) {
            return 0;
        }
        let area = usize::from(r.w) * usize::from(r.h);
        let at = i * area + y as usize * usize::from(r.w) + x as usize;
        self.bytes.get(at).map_or(0, |m| u32::from(*m))
    }
}

/// Rows `first..end` and columns `lo..hi`.
#[derive(Clone, Copy)]
pub struct Span {
    pub first: i32,
    pub end: i32,
    pub lo: i32,
    pub hi: i32,
}

/// A border as placed.
pub struct Border {
    pub ring: Ring,
    /// Both boxes are near the origin (`Shape::near`), so `rules` holds the
    /// ring's owners in 32 bits.
    pub near: bool,
}

/// Texels laid on the device under a translation or a scale: the PIXMAP
/// rule, of `extent` texels from `from`, mapped onto the device rectangle
/// `to`, wherever `shown` covers.
pub struct Picture<'a> {
    pub texels: &'a Texels<'a>,
    /// `FILTER_*`.
    pub filter: u8,
    pub from: [u32; 2],
    pub extent: [i64; 2],
    /// `x, y, w, h`, fx.
    pub to: [i64; 4],
    /// Already cut to the clip rectangle.
    pub shown: Shape,
    /// The state's alpha.
    pub alpha: u32,
}

/// A run of glyph bitmaps, its origin placed on the device, fx.
pub struct GlyphRun<'a> {
    pub strike: Strike<'a>,
    pub run: &'a Glyphs<'a>,
    pub x: i64,
    pub y: i64,
}

impl<'a> GlyphRun<'a> {
    /// The bitmaps that reach rows `first..end`, each with its glyph's
    /// position in the strike and the device pixel of its top left corner.
    /// Glyph `i`'s origin is the run's plus the `dx`
    /// of every entry up to and including its own, with its `dy` added to
    /// the baseline for that glyph alone; the origin is rounded to a whole
    /// pixel (`(v + 32) >> 6`) and the strike entry's `left` and `top` place
    /// the bitmap. A glyph the strike does not hold draws nothing.
    #[inline(always)]
    pub fn placed(
        &self,
        first: i32,
        end: i32,
    ) -> impl Iterator<Item = (u16, Bitmap<'a>, i32, i32)> + '_ {
        let mut x = self.x;
        self.run.iter().filter_map(move |(glyph, dx, dy)| {
            x += i64::from(dx);
            let (rise, height) = self.strike.rows(glyph)?;
            let top = ((self.y + i64::from(dy) + 32) >> 6) - i64::from(rise);
            if top >= i64::from(end) || top + i64::from(height) <= i64::from(first) {
                return None;
            }
            let bitmap = self.strike.glyph(glyph).filter(|b| b.w != 0 && b.h != 0)?;
            let left = ((x + 32) >> 6) + i64::from(bitmap.left);
            Some((glyph, bitmap, clamp_fx(left), clamp_fx(top)))
        })
    }
}

/// A group's pixels and how they composite: each through `alpha`, the clip
/// and `mask`, by the sampled rule.
pub struct GroupPixels<'a> {
    pub pixels: &'a Band<'a>,
    /// The part of them that shows.
    pub part: PRect,
    /// The group's alpha and the state's.
    pub alpha: u32,
    /// The one mask that applies.
    pub mask: Option<Masks<'a>>,
}

/// Where a pixel's colour comes from.
#[allow(
    clippy::large_enum_variant,
    reason = "one value a draw, on the stack; the SDK has no allocator to box the shader's stop table"
)]
pub enum Source<'r, const OPS: u64> {
    /// A colour whose alpha already carries the state's alpha.
    Solid(Colour),
    /// The state's paint; `alpha` the record's alpha byte.
    Paint {
        shader: Shader<'r, OPS>,
        alpha: u32,
        state_alpha: u32,
    },
    /// A pixmap or surface sampled through the inverse of the matrix.
    Sampled(Sampler<'r>),
    /// Nothing, through the state's alpha: what is there is taken away.
    Hole(u32),
}

impl<const OPS: u64> Source<'_, OPS> {
    /// Whether the source paints nothing at all.
    pub fn is_clear(&self) -> bool {
        match self {
            Source::Solid(c) => c[3] == 0,
            Source::Paint {
                alpha, state_alpha, ..
            } => *alpha == 0 || *state_alpha == 0,
            Source::Sampled(s) => s.state_alpha == 0,
            Source::Hole(state_alpha) => *state_alpha == 0,
        }
    }
}

/// A PIXMAP or SURFACE under a general matrix: each pixel's centre taken
/// back to current coordinates and sampled by the PIXMAP rule.
pub struct Sampler<'r> {
    pub texels: Texels<'r>,
    pub inverse: Inverse,
    /// `FILTER_*`.
    pub filter: u8,
    /// `src` cut to the texels: its first texel and its extent.
    pub from: [u32; 2],
    pub extent: [i64; 2],
    /// `dst` in current coordinates, fx.
    pub dst: [i64; 4],
    pub state_alpha: u32,
    /// FILTER_AREA's samples a pixel along each axis; 1 for one sample.
    pub k: u32,
}

/// `v` within `i32`.
pub(super) fn clamp_fx(v: i64) -> i32 {
    v.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32
}

/// The rows of `region`: `first..end`.
pub(super) fn row_range(region: PRect) -> (i32, i32) {
    (
        i32::from(region.y),
        i32::from(region.y) + i32::from(region.h),
    )
}

/// The columns of `region`: `first..end`.
pub(super) fn column_range(region: PRect) -> (i32, i32) {
    (
        i32::from(region.x),
        i32::from(region.x) + i32::from(region.w),
    )
}
