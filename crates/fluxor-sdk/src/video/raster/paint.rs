//! The painter: the paint state of a frame (the matrix, the current colour,
//! the alpha, the paint, the clip rectangle, the rounded clips, the clip
//! paths, the SAVE stack and the open groups) and every drawing operation,
//! composited into a band.
//!
//! Each operation is placed through the matrix, then clipped, then
//! composited. A rectangle's coverage is the exact area of the rectangle
//! inside the clip rectangle; any other shape's coverage is combined with
//! the clip rectangle's own area coverage; then each rounded clip, then
//! each clip path's mask combines in, in the order they were set.
//! Combining two coverages is `div255(c1 × c2)`. A path's coverage is its
//! cells' (`path`), combined with the clip the same way. A picture is its
//! layers' paths, each drawn as its own FILL_PATH or STROKE_PATH would be,
//! inside its destination.
//!
//! Under a non-translation matrix a rectangle is the four-point path of its
//! corners, a pixmap's destination the same path with each covered pixel
//! sampled through the inverse, and a CLIP_RECT a clip path (the MATRIX
//! rule). A group (LAYER_BEGIN … LAYER_END) draws into a premultiplied
//! target of its own, one per open level, and composites at its end with
//! the clip and alpha in effect when it began (the GROUPS rule). A record
//! flagged FLAG_PAINT takes the state's paint, evaluated per pixel by
//! `shade` (the PAINTS rule); the state's alpha multiplies every
//! operation's alpha (the ALPHA rule). A mask group (LAYER_BEGIN of kind
//! 1 or 2) reduces at its end to a byte a pixel that multiplies the next
//! group's composite (the MASKS rule). A dashed stroke cuts its path by
//! `path::dash` before the stroker sees it; a SHADOW_RRECT's coverage is
//! `coverage::shadow`. PALETTE selects the palette a picture pack's
//! palette paints and stops resolve through.
//!
//! The memory the group, mask, clip-path and paint operations draw with is
//! lent by the `with_*` builders and checked once against the consumer's
//! `Limits` by `admit`, which a consumer refuses construction on: an
//! operation the limits admit always has its memory.

use super::atlas::Digest;
use super::band::{Band, GROUP_BPP};
use super::coverage::{isqrt, shadow, shadow_at, ArcBand, Shape, PIXEL};
use super::filter::{self, Area};
use super::path::dash::{Dasher, Pattern};
use super::path::{
    coverage, flatten, flatten_dashed, name_of, union, Cells, EdgeList, Edges, Fill, Pen, Place,
    Stroke,
};
use super::replay::intersect;
use super::rows::area_k;
use super::rules::{self, div255, Ring};
use super::shade::{Inverse, Shader};
use super::source::{GlyphPictures, Strike, TexelFormat};
use super::source::{Resources, Surfaces, Texels};
use super::target::{
    clamp_fx, column_range, row_range, Border, Clip, Cover, GlyphRun, GroupPixels, Masks, Picture,
    Sampler, Source, Span, Target, NAMED,
};
use super::whole::{Shown, Whole};
use fluxor_abi::contracts::glyph_pack::FORMAT_RGBA8;
use fluxor_abi::contracts::picture_pack::{
    self, Entry, MODE_CLIP, MODE_EVENODD, MODE_GROUP_BEGIN, MODE_GROUP_END, MODE_STROKE,
    PAINT_CURRENT, PAINT_CURRENT_ALPHA, PAINT_LINEAR, PAINT_PALETTE, PAINT_RADIAL, PAINT_SOLID,
    PAINT_SWEEP,
};
use fluxor_abi::contracts::video_draw::filter::{Program, PROGRAM_MAX};
use fluxor_abi::contracts::video_draw::path::{self as vpath, Command, Path};
use fluxor_abi::contracts::video_draw::{
    compose, parse_paint, picture_transform, put_paint, Colour, Dashed, Geometry, Glyphs, Limits,
    PRect, Paint, Radii, Record, Rect, Transform, FILTER_AREA, FILTER_NEAREST, LAYER_FILTER,
    LAYER_GROUP, LAYER_MASK_LUMINANCE, OPS_ALL, OP_ALPHA, OP_ARC_BAND, OP_CLIP_PATH, OP_DASH,
    OP_FILTER, OP_FILTER_AREA, OP_GRADIENT_LINEAR, OP_GRADIENT_RADIAL, OP_GRADIENT_SWEEP, OP_LAYER,
    OP_MASK, OP_PALETTE, OP_PATTERN, OP_SHADOW, OP_TRANSFORM, PAINT_FIXED, PAINT_STOP,
    RULE_EVENODD, SHADOW_AA_SIGMA, STROKE_ROW_SEGMENTS,
};
use fluxor_abi::contracts::video_draw::{
    CORNER_HORIZONTAL, CORNER_SPLIT, CORNER_VERTICAL, CORNER_VERTICAL_FIRST, OP_BORDER_SIDES,
};
use fluxor_abi::contracts::video_placement::Layer;

pub use super::shade::{conical_t, linear_t, sweep_t};

// A corner's rule goes to `rules` as the byte BORDER_SIDES sends.
const _: () = {
    assert!(rules::CORNER_SPLIT == CORNER_SPLIT as u32);
    assert!(rules::CORNER_HORIZONTAL == CORNER_HORIZONTAL as u32);
    assert!(rules::CORNER_VERTICAL == CORNER_VERTICAL as u32);
    assert!(rules::CORNER_VERTICAL_FIRST == CORNER_VERTICAL_FIRST as u32);
};

/// The current colour at FRAME and at every BAND.
pub const INITIAL_COLOUR: Colour = [0, 0, 0, 255];

/// The radius, whole pixels, that cuts a layer's corner under a hole's of
/// `r` fx: the largest that leaves whole every pixel the hole uncovers in
/// part. The hole's arc leaves the straight edge by one pixel at `√(2r)`
/// pixels (`d² / 2r = 1`) from where it began, and the first pixels it
/// uncovers lie there; the layer's own arc must begin past them, a pixel
/// more for the arc's own edge. At the diagonal the corner then reaches
/// `(√2 − 1)(√(2r) + 1) − √2` pixels past the hole, two for a radius of 24.
fn under_corner(r: i32) -> i32 {
    let r = r.max(0);
    // √(2r) in fx: √(2 × 64 × r).
    let back = isqrt(128 * r as u64) as i32 + PIXEL as i32;
    (r - back).max(0) >> 6
}

/// A SURFACE that no layer of the display can stand for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unplaced;

/// An open group: what LAYER_END needs beyond the state it restores.
#[derive(Clone, Copy)]
struct Group {
    /// The pixels the group's buffer holds, device whole pixels, before the
    /// band is taken in.
    extent: PRect,
    /// The record's alpha.
    alpha: u8,
    /// `LAYER_*`.
    kind: u8,
    /// A group (kind 0): the mask slot its composite is multiplied by,
    /// when a mask group came just before it. A mask group (kind 1 or 2):
    /// the slot it reduces into.
    mask: Option<u8>,
}

/// What a stack level was pushed by.
#[derive(Clone, Copy)]
enum Level {
    Save,
    Group(Group),
}

/// One saved paint state.
#[derive(Clone, Copy)]
pub struct Saved {
    matrix: Transform,
    current: Colour,
    clip: Shape,
    rounded: usize,
    clip_paths: usize,
    alpha: u8,
    palette: u16,
    /// Bytes of the paint in this level's slot; 0 for none.
    paint_len: u16,
    rounded_base: usize,
    paths_base: usize,
    level: Level,
}

impl Saved {
    /// An empty slot, to build the stack a `Painter` borrows.
    pub const EMPTY: Saved = Saved {
        matrix: Transform::IDENTITY,
        current: INITIAL_COLOUR,
        clip: Shape::EMPTY,
        rounded: 0,
        clip_paths: 0,
        alpha: 255,
        palette: 0,
        paint_len: 0,
        rounded_base: 0,
        paths_base: 0,
        level: Level::Save,
    };
}

/// What a painter lacks for an operation its consumer's `Limits` admit
/// (`Painter::admit`): what the consumer refuses construction with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Short {
    /// The SAVE stack holds fewer than `max_depth` levels, plus
    /// `layer_depth` when groups are admitted (a picture's groups stack on
    /// the stream's levels).
    Stack,
    /// The rounded-clip list holds fewer than `max_depth`.
    Clips,
    /// The `Limits` admit an operation the painter's `OPS` leave out.
    Ops,
    /// Paint slots for fewer than every level (a gradient or pattern op):
    /// `Painter::paint_bytes`.
    Paints,
    /// Group buffers for fewer than `layer_depth` levels of the band (the
    /// `layer` or `mask` op): `Painter::layer_bytes`.
    Layers,
    /// Mask buffers for fewer than `mask_depth` of the band (the `mask`
    /// op): `Painter::mask_bytes`.
    Masks,
    /// Clip-path masks for fewer than `clip_paths` of the band (the
    /// `clip_path` op): `Painter::clip_path_bytes`.
    ClipPaths,
    /// Filter memory short of a program and `filter_results` and two more
    /// images of the widened band (the `filter` op):
    /// `Painter::filter_bytes`.
    Filters,
}

/// The paint state and the operations that draw through it.
///
/// It borrows a SAVE stack and a rounded-clip list, each as deep as the
/// stream's `max_depth`. A SAVE past the stack or a rounded clip past the
/// list, which a validated stream never sends, is counted and otherwise
/// ignored, so its RESTORE still pairs.
///
/// Paths are drawn through a strip of cells, one `i32` a pixel, that
/// `with_paths` lends: as many rows at a time as fit at the columns a path
/// reaches. A painter lent fewer than one row of a fill draws no fill, and
/// one lent fewer than `Painter::STROKE_CELLS` draws no stroke; a consumer
/// lends at least both. The paint state's PAINT records live in the slots
/// `with_paints` lends (one a level), groups draw into the buffers
/// `with_layers` lends (`Band::group_bytes` of the band a level) unless the
/// target takes them in place (`Painter::group_in_place`), masks
/// into those `with_masks` lends and clip paths into those
/// `with_clip_paths` lends (a byte a band pixel each); filter programs run
/// in the images `with_filters` lends. With `filter` admitted, every one of
/// these band-sized buffers is the band widened by `filter_reach` on each
/// side, which a filter group draws over. `admit` checks the
/// whole against the consumer's `Limits` and band once, at construction;
/// a band drawn must then be no larger than the one admitted.
///
/// `OPS` is the operations the painter draws (`OP_*` bits), every one by
/// default. A consumer that admits fewer names them (`Painter::admitting`)
/// and carries no code for the rest: an operation outside `OPS` is not
/// drawn, and `admit` refuses `Limits` that admit one.
pub struct Painter<'s, const OPS: u64 = OPS_ALL> {
    stack: &'s mut [Saved],
    clips: &'s mut [Shape],
    cells: &'s mut [i32],
    paints: &'s mut [u8],
    /// Bytes a paint slot takes: set by `admit`.
    paint_slot: usize,
    layers: &'s mut [u8],
    /// Clip-path masks.
    masks: &'s mut [u8],
    /// Mask groups' masks.
    layer_masks: &'s mut [u8],
    /// Masks live: reduced or being drawn, not yet released by the group
    /// they mask.
    live_masks: usize,
    /// The slot of a mask reduced at the last LAYER_END, for the group
    /// that follows.
    pending_mask: Option<u8>,
    /// Counts the clip paths drawn (`Masks::stamp`).
    drawn_masks: u32,
    /// Pixels each band-sized buffer lent holds, for a target that takes them
    /// a part at a time (`with_parts`).
    part_pixels: usize,
    palette: u16,
    depth: usize,
    unsaved: usize,
    matrix: Transform,
    current: Colour,
    clip: Shape,
    rounded: usize,
    clip_paths: usize,
    alpha: u8,
    paint_len: u16,
    /// The rounded clips and clip paths below these indices were set
    /// outside the innermost open group: they apply to nothing inside it.
    rounded_base: usize,
    paths_base: usize,
    /// Groups open that draw into buffers.
    groups: usize,
    /// One more is open, under all of those, that the target took
    /// (`group_in_place`): what is drawn in it goes to the target.
    in_place: bool,
    /// The output band's region: what the group buffers and clip-path
    /// masks are laid out over; while a filter group is open, the band
    /// widened by its program's reach.
    region: PRect,
    /// The last FILTER's program (its first `filter::PROGRAM_MAX` bytes),
    /// then the filter images: result slots and two temporaries.
    filters: &'s mut [u8],
    program_len: u16,
    /// The open filter group's reach; 0 with none open.
    open_reach: u16,
    /// The band's own region while a filter group draws over it widened.
    narrow: Option<PRect>,
}

/// The outline of `path`'s stroke by `pen` into `edges`, dashed by
/// `pattern` when `OPS` admit dashes, leaving out what lies outside the
/// rows `culled` (fx).
fn outline<const OPS: u64>(
    path: &Path<'_>,
    place: &Place,
    culled: (i32, i32),
    pen: &Pen,
    pattern: Option<Pattern<'_>>,
    edges: Edges<'_, '_>,
) {
    let mut stroke = Stroke::new(edges, pen, culled);
    match pattern {
        // A dashed stroke measures its pattern along the full flattening,
        // so every strip cuts the same dashes; the stroker still leaves out
        // what is outside the strip.
        Some(pattern) if OPS & OP_DASH != 0 => {
            let mut dasher = Dasher::new(&mut stroke, *place, pattern, u32::MAX);
            flatten_dashed(path, place, &mut dasher);
        }
        _ => flatten(path, place, culled, &mut stroke),
    }
}

/// What a path record, or one layer of a picture, asks of the painter.
struct PathPaint<'r, const OPS: u64> {
    path: Path<'r>,
    transform: &'r Transform,
    source: &'r Source<'r, OPS>,
    /// `None` for a fill; a stroke's width, join, cap and miter limit.
    stroke: Option<(i32, u8, u8, u16)>,
    evenodd: bool,
    /// A stroke's dash pattern, not solid.
    dash: Option<Pattern<'r>>,
}

/// A picture being drawn: its pack, its transform, the bounds its groups
/// open with (current coordinates) and the drawing record's colour and
/// flags, which its record-paint layers take.
struct Drawing<'p, 't> {
    pack: &'t picture_pack::Pack<'p>,
    transform: &'t Transform,
    bounds: &'t Rect,
    colour: Colour,
    current: bool,
    paint: bool,
}

/// Something drawn on the target that is current, whichever that is: the
/// painter's own, or an open group's band.
trait Drawn<const OPS: u64> {
    fn draw<T: Target<OPS>>(&self, painter: &mut Painter<'_, OPS>, target: &mut T, paints: &[u8]);
}

/// One drawing record.
struct OneRecord<'a, R, S> {
    record: &'a Record<'a>,
    resources: &'a R,
    surfaces: &'a S,
}

impl<const OPS: u64, R: Resources, S: Surfaces> Drawn<OPS> for OneRecord<'_, R, S> {
    fn draw<T: Target<OPS>>(&self, painter: &mut Painter<'_, OPS>, target: &mut T, paints: &[u8]) {
        painter.draw(target, self.record, self.resources, self.surfaces, paints);
    }
}

/// A BORDER, or a BORDER_SIDES with its corners' rules.
struct Sides<'a> {
    rect: &'a Rect,
    radii: &'a Radii,
    widths: &'a [i32; 4],
    colours: &'a [Colour; 4],
    current: bool,
    paint: bool,
    corners: Option<&'a [u8; 4]>,
}

/// One path layer of a picture.
struct LayerPath<'a, 'p, R> {
    layer: &'a picture_pack::Layer,
    path: Path<'p>,
    dash: Option<Pattern<'p>>,
    drawing: &'a Drawing<'p, 'a>,
    resources: &'a R,
}

impl<const OPS: u64, R: Resources> Drawn<OPS> for LayerPath<'_, '_, R> {
    fn draw<T: Target<OPS>>(&self, painter: &mut Painter<'_, OPS>, target: &mut T, paints: &[u8]) {
        let layer = self.layer;
        let Some(source) = painter.layer_source(layer, self.drawing, self.resources, paints) else {
            return;
        };
        let p = PathPaint {
            path: self.path,
            transform: self.drawing.transform,
            source: &source,
            stroke: (layer.mode == MODE_STROKE).then_some((
                layer.width,
                layer.join,
                layer.cap,
                layer.miter_limit,
            )),
            evenodd: layer.mode == MODE_EVENODD,
            dash: self.dash,
        };
        painter.path(target, &p);
    }
}

/// What a record begins that is drawn through the band-sized buffers.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Opens {
    /// A group, with the mask or the filter before it: to its LAYER_END.
    Group,
    /// A clip path: to the end of the SAVE level it is set in.
    Level,
    /// Itself alone.
    Record,
}

/// The most columns or rows of a part, and the fewest columns a part is cut
/// down to for its rows.
const PART_MOST: i32 = 1024;
const PART_LEAST: i32 = 16;
/// A part's rows are a multiple of these where it holds as many.
const PART_ROWS: i32 = 64;

/// The paint operations: what a PAINT record may set.
pub(super) const PAINTS: u64 =
    OP_GRADIENT_LINEAR | OP_GRADIENT_RADIAL | OP_GRADIENT_SWEEP | OP_PATTERN;

/// Bytes a four-point path of a rectangle encodes to.
const RECT_PATH: usize = vpath::HEADER + 4 * (1 + vpath::POINT) + 1;

impl<'s> Painter<'s> {
    /// A painter of every operation over a SAVE stack and a rounded-clip
    /// list.
    pub fn new(stack: &'s mut [Saved], clips: &'s mut [Shape]) -> Self {
        Self::admitting(stack, clips)
    }

    /// The fewest cells a stroke is drawn through: a column, beside room
    /// for the `STROKE_ROW_SEGMENTS` outline segments its union counts.
    pub const STROKE_CELLS: usize = STROKE_ROW_SEGMENTS as usize * EdgeList::EACH + 1;

    /// Bytes one paint slot takes for paints of up to `stops` stops.
    pub const fn paint_slot(stops: u8) -> usize {
        PAINT_FIXED + PAINT_STOP * stops as usize
    }

    /// SAVE levels a consumer of `limits` keeps: `max_depth`, and
    /// `layer_depth` more when groups are admitted (a picture's groups
    /// push on top of the stream's levels).
    pub const fn stack_levels(limits: &Limits) -> usize {
        let groups = if limits.ops & (OP_LAYER | OP_MASK) != 0 {
            limits.layer_depth as usize
        } else {
            0
        };
        limits.max_depth as usize + groups
    }

    /// Paint-slot bytes a consumer of `limits` lends `with_paints`: one
    /// slot of `gradient_stops` stops for the live paint and one a level;
    /// 0 without a gradient or pattern op.
    pub const fn paint_bytes(limits: &Limits) -> usize {
        if limits.ops & PAINTS == 0 {
            return 0;
        }
        (1 + Self::stack_levels(limits)) * Self::paint_slot(limits.gradient_stops)
    }

    /// The pixels of a band of `width × rows` a band-sized buffer of a
    /// consumer of `limits` holds: the band, widened by `filter_reach` on
    /// every side with `filter` admitted.
    pub const fn band_pixels(limits: &Limits, width: u16, rows: u16) -> usize {
        let grow = if limits.ops & OP_FILTER != 0 {
            2 * limits.filter_reach as usize
        } else {
            0
        };
        (width as usize + grow) * (rows as usize + grow)
    }

    /// Group-buffer bytes a consumer of `limits` drawing bands of `width ×
    /// rows` lends `with_layers`; 0 without `layer` or `mask`.
    pub const fn layer_bytes(limits: &Limits, width: u16, rows: u16) -> usize {
        if limits.ops & (OP_LAYER | OP_MASK) == 0 {
            return 0;
        }
        limits.layer_depth as usize * Self::band_pixels(limits, width, rows) * GROUP_BPP
    }

    /// Mask bytes a consumer of `limits` drawing bands of `width × rows`
    /// lends `with_masks`; 0 without `mask`.
    pub const fn mask_bytes(limits: &Limits, width: u16, rows: u16) -> usize {
        if limits.ops & OP_MASK == 0 {
            return 0;
        }
        limits.mask_depth as usize * Self::band_pixels(limits, width, rows)
    }

    /// Clip-path mask bytes a consumer of `limits` drawing bands of `width
    /// × rows` lends `with_clip_paths`; 0 without `clip_path`.
    pub const fn clip_path_bytes(limits: &Limits, width: u16, rows: u16) -> usize {
        if limits.ops & OP_CLIP_PATH == 0 {
            return 0;
        }
        limits.clip_paths as usize * Self::band_pixels(limits, width, rows)
    }

    /// Filter bytes a consumer of `limits` drawing bands of `width × rows`
    /// lends `with_filters`: a program of `filter::PROGRAM_MAX` bytes, then
    /// `filter_results` and two more images of the widened band, four
    /// bytes a pixel; 0 without `filter`.
    pub const fn filter_bytes(limits: &Limits, width: u16, rows: u16) -> usize {
        if limits.ops & OP_FILTER == 0 {
            return 0;
        }
        PROGRAM_MAX
            + (limits.filter_results as usize + 2)
                * Self::band_pixels(limits, width, rows)
                * GROUP_BPP
    }
}

impl<'s, const OPS: u64> Painter<'s, OPS> {
    /// A painter of the operations in `OPS` over a SAVE stack and a
    /// rounded-clip list.
    pub fn admitting(stack: &'s mut [Saved], clips: &'s mut [Shape]) -> Self {
        Painter {
            stack,
            clips,
            cells: &mut [],
            paints: &mut [],
            paint_slot: 0,
            layers: &mut [],
            masks: &mut [],
            layer_masks: &mut [],
            live_masks: 0,
            pending_mask: None,
            drawn_masks: 0,
            part_pixels: 0,
            palette: 0,
            depth: 0,
            unsaved: 0,
            matrix: Transform::IDENTITY,
            current: INITIAL_COLOUR,
            clip: Shape::EMPTY,
            rounded: 0,
            clip_paths: 0,
            alpha: 255,
            paint_len: 0,
            rounded_base: 0,
            paths_base: 0,
            groups: 0,
            in_place: false,
            region: PRect {
                x: 0,
                y: 0,
                w: 0,
                h: 0,
            },
            filters: &mut [],
            program_len: 0,
            open_reach: 0,
            narrow: None,
        }
    }

    /// This painter drawing paths through `cells`.
    pub fn with_paths(mut self, cells: &'s mut [i32]) -> Self {
        self.cells = cells;
        self
    }

    /// This painter keeping PAINT records in `slots`: one slot for the
    /// live paint and one for each SAVE level, `Painter::paint_bytes`.
    pub fn with_paints(mut self, slots: &'s mut [u8]) -> Self {
        self.paints = slots;
        self
    }

    /// This painter drawing groups into `buffers`: `Band::group_bytes` of
    /// the band a level, `Painter::layer_bytes`.
    pub fn with_layers(mut self, buffers: &'s mut [u8]) -> Self {
        self.layers = buffers;
        self
    }

    /// This painter reducing mask groups into `buffers`: one byte a band
    /// pixel a live mask, `Painter::mask_bytes`.
    pub fn with_masks(mut self, buffers: &'s mut [u8]) -> Self {
        self.layer_masks = buffers;
        self
    }

    /// This painter clipping by paths rasterised into `masks`: one byte a
    /// band pixel a live clip path, `Painter::clip_path_bytes`.
    pub fn with_clip_paths(mut self, masks: &'s mut [u8]) -> Self {
        self.masks = masks;
        self
    }

    /// This painter running filter programs in `filters`: a FILTER's
    /// payload, then the images it runs over (`Painter::filter_bytes`).
    pub fn with_filters(mut self, filters: &'s mut [u8]) -> Self {
        self.filters = filters;
        self
    }

    /// This painter for a consumer of `limits` drawing bands of at most
    /// `width × rows` pixels: every operation the limits admit has the
    /// memory it draws with, or the first thing short is the error, on
    /// which the consumer refuses construction. Checked once, here; the
    /// operations then never meet a missing buffer.
    pub fn admit(mut self, limits: &Limits, width: u16, rows: u16) -> Result<Self, Short> {
        if limits.ops & !OPS != 0 {
            return Err(Short::Ops);
        }
        if self.stack.len() < Painter::stack_levels(limits) {
            return Err(Short::Stack);
        }
        if self.clips.len() < usize::from(limits.max_depth) {
            return Err(Short::Clips);
        }
        if self.paints.len() < Painter::paint_bytes(limits) {
            return Err(Short::Paints);
        }
        if self.layers.len() < Painter::layer_bytes(limits, width, rows) {
            return Err(Short::Layers);
        }
        if self.layer_masks.len() < Painter::mask_bytes(limits, width, rows) {
            return Err(Short::Masks);
        }
        if self.masks.len() < Painter::clip_path_bytes(limits, width, rows) {
            return Err(Short::ClipPaths);
        }
        if self.filters.len() < Painter::filter_bytes(limits, width, rows) {
            return Err(Short::Filters);
        }
        self.paint_slot = if Painter::paint_bytes(limits) == 0 {
            0
        } else {
            Painter::paint_slot(limits.gradient_stops)
        };
        Ok(self)
    }

    /// This painter, admitted for `limits`, on a target that has what needs
    /// band-sized buffers drawn a part at a time (`Target::PARTS`): a part is
    /// as large as the buffers lent hold, whatever band was admitted. It
    /// keeps one state more than `limits` has levels, with its paint slot.
    pub fn with_parts(mut self, limits: &Limits) -> Result<Self, Short> {
        if self.stack.len() <= Painter::stack_levels(limits) {
            return Err(Short::Stack);
        }
        let paints = Painter::paint_bytes(limits);
        if paints != 0 && self.paints.len() < paints + self.paint_slot {
            return Err(Short::Paints);
        }
        let reach = if limits.ops & OP_FILTER != 0 {
            2 * usize::from(limits.filter_reach)
        } else {
            0
        };
        let least = (PART_LEAST as usize + reach) * (1 + reach);
        let mut pixels = usize::MAX;
        let mut lent = |ops: u64, bytes: usize, levels: usize, each: usize, short: Short| {
            if limits.ops & ops != 0 && levels != 0 {
                let held = bytes.checked_div(levels * each).unwrap_or(0);
                if held < least {
                    return Err(short);
                }
                pixels = pixels.min(held);
            }
            Ok(())
        };
        let levels = usize::from(limits.layer_depth);
        let (groups, layers) = (OP_LAYER | OP_MASK, self.layers.len());
        lent(groups, layers, levels, GROUP_BPP, Short::Layers)?;
        let levels = usize::from(limits.mask_depth);
        lent(OP_MASK, self.layer_masks.len(), levels, 1, Short::Masks)?;
        let levels = usize::from(limits.clip_paths);
        lent(OP_CLIP_PATH, self.masks.len(), levels, 1, Short::ClipPaths)?;
        let images = usize::from(limits.filter_results) + 2;
        let bytes = self.filters.len().saturating_sub(PROGRAM_MAX);
        lent(OP_FILTER, bytes, images, GROUP_BPP, Short::Filters)?;
        self.part_pixels = pixels;
        Ok(self)
    }

    /// Reset the state for a frame or a band: an empty stack, the identity
    /// matrix, no rounded clips or clip paths, alpha 255, no paint, no
    /// group, and the clip rectangle `region`.
    pub fn begin(&mut self, region: PRect) {
        self.depth = 0;
        self.unsaved = 0;
        self.matrix = Transform::IDENTITY;
        self.current = INITIAL_COLOUR;
        self.rounded = 0;
        self.clip_paths = 0;
        self.alpha = 255;
        self.palette = 0;
        self.paint_len = 0;
        self.rounded_base = 0;
        self.paths_base = 0;
        self.groups = 0;
        self.in_place = false;
        self.live_masks = 0;
        self.pending_mask = None;
        self.open_reach = 0;
        self.narrow = None;
        let x0 = i64::from(region.x) * PIXEL;
        let y0 = i64::from(region.y) * PIXEL;
        self.clip = Shape::edges(
            x0,
            y0,
            x0 + i64::from(region.w) * PIXEL,
            y0 + i64::from(region.h) * PIXEL,
        );
    }

    /// The current translation, fx: the matrix's.
    pub fn translation(&self) -> (i32, i32) {
        (self.matrix.tx, self.matrix.ty)
    }

    /// The state's matrix.
    pub fn matrix(&self) -> &Transform {
        &self.matrix
    }

    /// Whether the matrix has a non-identity linear part.
    fn under_matrix(&self) -> bool {
        OPS & OP_TRANSFORM != 0 && !self.matrix.is_translation()
    }

    /// The four corners of `rect` in current coordinates: top-left,
    /// top-right, bottom-right, bottom-left, each clamped to fx.
    fn corners(rect: &Rect) -> [[i32; 2]; 4] {
        let x0 = i64::from(rect.x);
        let y0 = i64::from(rect.y);
        let x1 = x0 + i64::from(rect.w.max(0));
        let y1 = y0 + i64::from(rect.h.max(0));
        let at = |x: i64, y: i64| [clamp_fx(x), clamp_fx(y)];
        [at(x0, y0), at(x1, y0), at(x1, y1), at(x0, y1)]
    }

    /// The device box, fx, around `rect`'s corners through the matrix.
    fn device_box(&self, rect: &Rect) -> Shape {
        if !self.under_matrix() {
            return Shape::rect(rect, self.matrix.tx, self.matrix.ty);
        }
        let place = Place::of(&self.matrix);
        let (mut x0, mut y0, mut x1, mut y1) = (i64::MAX, i64::MAX, i64::MIN, i64::MIN);
        for corner in Self::corners(rect) {
            let [x, y] = place.point(corner);
            x0 = x0.min(i64::from(x));
            y0 = y0.min(i64::from(y));
            x1 = x1.max(i64::from(x));
            y1 = y1.max(i64::from(y));
        }
        Shape::edges(x0, y0, x1, y1)
    }

    /// `rect` in device space, inside the clip rectangle: the box around
    /// its corners through the matrix.
    pub fn placed(&self, rect: &Rect) -> Shape {
        self.device_box(rect).clipped(&self.clip)
    }

    /// `rect` as the four-point path of its corners (current coordinates),
    /// encoded into `buf`; `None` when a corner is past the path bounds.
    fn rect_path<'b>(rect: &Rect, buf: &'b mut [u8; RECT_PATH]) -> Option<Path<'b>> {
        let [p0, p1, p2, p3] = Self::corners(rect);
        let commands = [
            Command::Move(p0),
            Command::Line(p1),
            Command::Line(p2),
            Command::Line(p3),
            Command::Close,
        ];
        let n = vpath::encode(&commands, buf)?;
        Path::read(buf.get(..n)?)
    }

    /// The live paint, when one is set.
    fn paint_in<'r>(&self, paints: &'r [u8]) -> Option<Paint<'r>> {
        let len = usize::from(self.paint_len);
        if len == 0 {
            return None;
        }
        parse_paint(paints.get(..len)?, false).ok()
    }

    /// Keep `paint` as the live paint.
    fn set_paint(&mut self, paint: &Paint<'_>) {
        let len = PAINT_FIXED + PAINT_STOP * paint.count();
        match self.paints.get_mut(..len.min(self.paint_slot)) {
            Some(slot) if slot.len() == len => {
                put_paint(slot, paint);
                self.paint_len = len as u16;
            }
            _ => self.paint_len = 0,
        }
    }

    /// Copy the live paint into saved slot `level` (from 0).
    fn save_paint(&mut self, level: usize) {
        let (slot, len) = (self.paint_slot, usize::from(self.paint_len));
        if len == 0 {
            return;
        }
        let at = (level + 1) * slot;
        if at + len <= self.paints.len() {
            for i in 0..len {
                self.paints[at + i] = self.paints[i];
            }
        }
    }

    /// Make saved slot `level`'s paint (`len` bytes) the live one.
    fn restore_paint(&mut self, level: usize, len: u16) {
        let at = (level + 1) * self.paint_slot;
        let n = usize::from(len);
        if n != 0 && at + n <= self.paints.len() {
            for i in 0..n {
                self.paints[i] = self.paints[at + i];
            }
            self.paint_len = len;
        } else {
            self.paint_len = 0;
        }
    }

    /// The state as a stack entry of `level`.
    fn entry_of(&self, level: Level) -> Saved {
        Saved {
            matrix: self.matrix,
            current: self.current,
            clip: self.clip,
            rounded: self.rounded,
            clip_paths: self.clip_paths,
            alpha: self.alpha,
            palette: self.palette,
            paint_len: self.paint_len,
            rounded_base: self.rounded_base,
            paths_base: self.paths_base,
            level,
        }
    }

    /// Push the state as `level`: whether a slot held it.
    fn push(&mut self, level: Level) -> bool {
        let entry = self.entry_of(level);
        let depth = self.depth;
        if let Some(slot) = self.stack.get_mut(depth) {
            *slot = entry;
            self.save_paint(depth);
            self.depth += 1;
            true
        } else {
            self.unsaved += 1;
            false
        }
    }

    /// Pop the state; the entry popped, `None` on an empty stack.
    fn pop(&mut self) -> Option<Saved> {
        if self.unsaved > 0 {
            self.unsaved -= 1;
            return None;
        }
        if self.depth == 0 {
            return None;
        }
        self.depth -= 1;
        let s = self.stack[self.depth];
        self.matrix = s.matrix;
        self.current = s.current;
        self.clip = s.clip;
        self.rounded = s.rounded;
        self.clip_paths = s.clip_paths;
        self.alpha = s.alpha;
        self.palette = s.palette;
        self.rounded_base = s.rounded_base;
        self.paths_base = s.paths_base;
        self.restore_paint(self.depth, s.paint_len);
        Some(s)
    }

    /// Apply `record` when it is a paint-state record: whether it was. A
    /// CLIP_PATH (or a CLIP_RECT under a non-translation matrix) is counted
    /// but rasterised only by `apply`, which has the band; a LAYER_END pops
    /// its group without compositing.
    pub fn state(&mut self, record: &Record<'_>) -> bool {
        match record {
            Record::Save => {
                self.push(Level::Save);
            }
            Record::Restore => {
                if self.unsaved == 0
                    && self.depth > 0
                    && matches!(self.stack[self.depth - 1].level, Level::Group(_))
                {
                    // Across a group boundary: a validated stream never
                    // sends it; the group stays open.
                    return true;
                }
                self.pop();
            }
            Record::ClipRect(rect) => {
                if self.under_matrix() {
                    self.clip_paths += 1;
                } else {
                    self.clip = self.placed(rect);
                }
            }
            Record::ClipRRect { rect, radii } => {
                if let Some(slot) = self.clips.get_mut(self.rounded) {
                    *slot = Shape::rounded(rect, radii, self.matrix.tx, self.matrix.ty);
                    self.rounded += 1;
                }
            }
            Record::Translate { dx, dy } => {
                self.transform(&Transform::at(*dx, *dy));
            }
            Record::Transform(t) => {
                if OPS & OP_TRANSFORM != 0 {
                    self.transform(t);
                }
            }
            Record::CurrentColor(colour) => self.current = *colour,
            Record::Alpha(alpha) => {
                if OPS & OP_ALPHA != 0 {
                    self.alpha = *alpha;
                }
            }
            Record::Palette(index) => {
                if OPS & OP_PALETTE != 0 {
                    self.palette = *index;
                }
            }
            Record::Paint(paint) => {
                if OPS & PAINTS != 0 {
                    self.set_paint(paint);
                }
            }
            Record::ClipPath { .. } => self.clip_paths += 1,
            Record::LayerBegin {
                bounds,
                alpha,
                kind,
            } => {
                if OPS & (OP_LAYER | OP_MASK) != 0 {
                    self.layer_begin(bounds, *alpha, *kind);
                }
            }
            Record::LayerEnd => {
                if OPS & (OP_LAYER | OP_MASK) != 0 {
                    self.layer_end_state();
                }
            }
            Record::Filter(program) => {
                if OPS & OP_FILTER != 0 {
                    let bytes = program.bytes();
                    let to = self.filters.get_mut(..PROGRAM_MAX.min(bytes.len()));
                    self.program_len = match to {
                        Some(to) if to.len() == bytes.len() => {
                            to.copy_from_slice(bytes);
                            bytes.len() as u16
                        }
                        _ => 0,
                    };
                }
            }
            _ => return false,
        }
        true
    }

    /// `M ← M · t`; a composition past the bounds (which a validated stream
    /// never sends) leaves the matrix as it is.
    fn transform(&mut self, t: &Transform) {
        if let Ok(m) = compose(&self.matrix, t) {
            self.matrix = m;
        }
    }

    /// The extent of a group with `bounds`: the device box of its corners
    /// through the matrix rounded out to whole pixels, inside the clip
    /// rectangle rounded out.
    fn extent_of(&self, bounds: &Rect) -> PRect {
        const NONE: PRect = PRect {
            x: 0,
            y: 0,
            w: 0,
            h: 0,
        };
        if bounds.w <= 0 || bounds.h <= 0 || self.clip.is_empty() {
            return NONE;
        }
        let b = self.device_box(bounds);
        if b.is_empty() {
            return NONE;
        }
        let floor = |v: i32| i64::from(v).div_euclid(PIXEL);
        let ceil = |v: i32| (i64::from(v) + PIXEL - 1).div_euclid(PIXEL);
        let x0 = floor(b.x0).max(floor(self.clip.x0)).max(0);
        let y0 = floor(b.y0).max(floor(self.clip.y0)).max(0);
        let x1 = ceil(b.x1).min(ceil(self.clip.x1)).min(i64::from(u16::MAX));
        let y1 = ceil(b.y1).min(ceil(self.clip.y1)).min(i64::from(u16::MAX));
        if x0 >= x1 || y0 >= y1 {
            return NONE;
        }
        PRect {
            x: x0 as u16,
            y: y0 as u16,
            w: (x1 - x0) as u16,
            h: (y1 - y0) as u16,
        }
    }

    /// The region of a filter group with `bounds`: the device box of its
    /// corners through the matrix rounded out to whole pixels, within
    /// device coordinates `0..=65,535`, the clip rectangle not applied.
    fn filter_extent(&self, bounds: &Rect) -> PRect {
        const NONE: PRect = PRect {
            x: 0,
            y: 0,
            w: 0,
            h: 0,
        };
        if bounds.w <= 0 || bounds.h <= 0 {
            return NONE;
        }
        let b = self.device_box(bounds);
        if b.is_empty() {
            return NONE;
        }
        let floor = |v: i32| (i64::from(v) >> 6).max(0).min(i64::from(u16::MAX));
        let ceil = |v: i32| {
            ((i64::from(v) + PIXEL - 1) >> 6)
                .max(0)
                .min(i64::from(u16::MAX))
        };
        let (x0, y0, x1, y1) = (floor(b.x0), floor(b.y0), ceil(b.x1), ceil(b.y1));
        if x0 >= x1 || y0 >= y1 {
            return NONE;
        }
        PRect {
            x: x0 as u16,
            y: y0 as u16,
            w: (x1 - x0) as u16,
            h: (y1 - y0) as u16,
        }
    }

    /// The last FILTER's program.
    fn filter_program(&self) -> Option<Program<'_>> {
        Program::parse(self.filters.get(..usize::from(self.program_len))?).ok()
    }

    /// While a filter group is open, its program's reach: how far past a
    /// band a record inside it can change the band's pixels. 0 otherwise.
    pub(super) fn filter_reach(&self) -> u32 {
        u32::from(self.open_reach)
    }

    /// Open a group: push the state, clip to the extent, reset the alpha.
    /// A group takes the mask a mask group just left; a mask group takes
    /// the next mask slot; a filter group takes neither. Whether the group
    /// has a level of its own.
    fn layer_begin(&mut self, bounds: &Rect, alpha: u8, kind: u8) -> bool {
        let filtering = OPS & OP_FILTER != 0 && kind == LAYER_FILTER;
        let extent = if filtering {
            self.filter_extent(bounds)
        } else {
            self.extent_of(bounds)
        };
        let mask = if kind == LAYER_GROUP {
            self.pending_mask
        } else if filtering {
            None
        } else {
            u8::try_from(self.live_masks).ok()
        };
        let group = Group {
            extent,
            alpha,
            kind,
            mask,
        };
        if !self.push(Level::Group(group)) {
            return false;
        }
        self.pending_mask = None;
        if filtering {
            let reach = self.filter_program().map_or(0, |p| p.reach());
            self.open_reach = u16::try_from(reach).unwrap_or(u16::MAX);
        } else if kind != LAYER_GROUP {
            self.live_masks += 1;
        }
        let x0 = i64::from(extent.x) * PIXEL;
        let y0 = i64::from(extent.y) * PIXEL;
        self.clip = Shape::edges(
            x0,
            y0,
            x0 + i64::from(extent.w) * PIXEL,
            y0 + i64::from(extent.h) * PIXEL,
        );
        self.alpha = 255;
        self.rounded_base = self.rounded;
        self.paths_base = self.clip_paths;
        self.groups += 1;
        true
    }

    /// Close a group without compositing: the popped group, when the top
    /// of the stack is one.
    fn layer_end_state(&mut self) -> Option<Group> {
        if self.unsaved > 0 {
            self.unsaved -= 1;
            return None;
        }
        if self.depth == 0 {
            return None;
        }
        let Level::Group(group) = self.stack[self.depth - 1].level else {
            return None;
        };
        self.pop();
        match self.groups.checked_sub(1) {
            Some(below) => self.groups = below,
            None => self.in_place = false,
        }
        if group.kind == LAYER_GROUP {
            if group.mask.is_some() {
                self.live_masks = self.live_masks.saturating_sub(1);
            }
        } else if group.kind == LAYER_FILTER {
            self.open_reach = 0;
        } else {
            self.pending_mask = group.mask;
        }
        Some(group)
    }

    /// The extent of the innermost open group.
    fn top_extent(&self) -> Option<PRect> {
        self.stack[..self.depth]
            .iter()
            .rev()
            .find_map(|s| match s.level {
                Level::Group(g) => Some(g.extent),
                Level::Save => None,
            })
    }

    /// The rows of the innermost open group's extent; `(0, 0)` with none
    /// open.
    pub(super) fn group_rows(&self) -> (u16, u16) {
        self.top_extent()
            .map_or((0, 0), |e| (e.y, e.y.saturating_add(e.h)))
    }

    /// The group buffer of level `level` (from 0) over the band `region`,
    /// as a band over the part of `extent` in it.
    fn group_band<'b>(
        layers: &'b mut [u8],
        level: usize,
        region: PRect,
        extent: PRect,
    ) -> Option<Band<'b>> {
        let part = intersect(extent, region)?;
        let stride = Band::group_bytes(region);
        let at = level.checked_mul(stride)?;
        Band::group(layers.get_mut(at..at + stride)?, part)
    }

    /// Apply one paint-state or drawing record to `target`. Any other record
    /// is ignored.
    pub fn apply<R: Resources, S: Surfaces, T: Target<OPS>>(
        &mut self,
        target: &mut T,
        record: &Record<'_>,
        resources: &R,
        surfaces: &S,
    ) {
        self.region = match self.narrow {
            Some(_) => self.region,
            None => target.region(),
        };
        match record {
            Record::LayerBegin {
                bounds,
                alpha,
                kind,
            } => {
                if OPS & (OP_LAYER | OP_MASK) != 0 {
                    self.open_group(bounds, *alpha, *kind);
                }
                return;
            }
            Record::LayerEnd => {
                if OPS & (OP_LAYER | OP_MASK) != 0 {
                    self.layer_end(target);
                }
                return;
            }
            Record::ClipPath {
                path,
                rule,
                transform,
            } => {
                if OPS & OP_CLIP_PATH != 0 {
                    let path = resources.path(*path);
                    self.clip_path(path.as_ref(), transform, *rule == RULE_EVENODD);
                }
                return;
            }
            Record::ClipRect(rect) if self.under_matrix() => {
                let mut buf = [0u8; RECT_PATH];
                let path = Self::rect_path(rect, &mut buf);
                self.clip_path(path.as_ref(), &Transform::IDENTITY, false);
                return;
            }
            Record::Picture {
                res,
                entry,
                dst,
                colour,
                current,
            } => {
                let colour = if *current { self.current } else { *colour };
                self.picture(target, *res, *entry, dst, colour, resources);
                return;
            }
            Record::Glyphs(run) => {
                if let Some(pictures) = resources.glyph_pictures(run.res) {
                    self.draw_picture_glyphs(target, run, &pictures, resources);
                    return;
                }
            }
            _ => {}
        }
        if self.state(record) {
            return;
        }
        self.on_target(
            target,
            &OneRecord {
                record,
                resources,
                surfaces,
            },
        );
    }

    /// Draw `what` with the paint slots on what drawing records paint into:
    /// `target`, or the innermost open group's buffer.
    fn on_target<T: Target<OPS>, D: Drawn<OPS>>(&mut self, target: &mut T, what: &D) {
        let layers = core::mem::take(&mut self.layers);
        let paints = core::mem::take(&mut self.paints);
        if self.groups == 0 {
            what.draw(self, target, &*paints);
        } else if let Some(extent) = self.top_extent() {
            if let Some(mut group) =
                Self::group_band(&mut *layers, self.groups - 1, self.region, extent)
            {
                what.draw(self, &mut group, &*paints);
            }
        }
        self.paints = paints;
        self.layers = layers;
    }

    /// Open the group `record` begins in place, when `target` takes it
    /// (`Target::begin`): whether it does. What is drawn in the group then goes
    /// to the target, and the group's LAYER_END ends it there.
    ///
    /// Only a plain group is offered: one with a mask or a filter, one inside
    /// another and one under a clip path need the painter's buffers. `apply`
    /// opens every group in those, so who draws a frame record by record on a
    /// target with `PARTS` asks here first, as `replay` does.
    pub fn group_in_place<T: Target<OPS>>(&mut self, target: &mut T, record: &Record<'_>) -> bool {
        let Record::LayerBegin {
            bounds,
            alpha,
            kind: LAYER_GROUP,
        } = record
        else {
            return false;
        };
        // A level for the state to come back to, or the group has no end.
        let level = self.unsaved == 0 && self.depth < self.stack.len();
        if !T::PARTS
            || OPS & (OP_LAYER | OP_MASK) == 0
            || !level
            || self.in_place
            || self.inside()
            || self.pending_mask.is_some()
        {
            return false;
        }
        let through = div255(u32::from(*alpha) * u32::from(self.alpha));
        if !target.begin(self.extent_of(bounds), &self.clip(false), through) {
            return false;
        }
        self.layer_begin(bounds, *alpha, LAYER_GROUP);
        self.groups = 0;
        self.in_place = true;
        true
    }

    /// LAYER_BEGIN with the band: open the group and clear its buffer to
    /// transparent.
    fn open_group(&mut self, bounds: &Rect, alpha: u8, kind: u8) {
        if !self.layer_begin(bounds, alpha, kind) {
            return;
        }
        if OPS & OP_FILTER != 0 && kind == LAYER_FILTER && self.narrow.is_none() {
            self.narrow = Some(self.region);
            self.region = widened(self.region, u32::from(self.open_reach));
        }
        let layers = core::mem::take(&mut self.layers);
        if let Some(extent) = self.top_extent() {
            if let Some(mut g) =
                Self::group_band(&mut *layers, self.groups - 1, self.region, extent)
            {
                g.clear();
            }
        }
        self.layers = layers;
    }

    /// The colour source of a record: the current colour under `current`,
    /// the state's paint under `paint` (its chain `M · record · P`
    /// composed), else `colour`; the state's alpha folded into a solid
    /// colour's.
    fn source<'r, R: Resources>(
        &self,
        colour: Colour,
        current: bool,
        paint: bool,
        record: &Transform,
        resources: &'r R,
        paints: &'r [u8],
    ) -> Option<Source<'r, OPS>> {
        if paint {
            let p = self.paint_in(paints)?;
            return self.paint_source(p, record, colour[3], self.current, None, resources);
        }
        let c = if current { self.current } else { colour };
        Some(Source::Solid(self.faded(c)))
    }

    /// `paint` as a source for a record of transform `record` and alpha
    /// byte `alpha`: its chain `M · record · P` composed and inverted, its
    /// current-colour stops in `current`, its palette stops through
    /// `palette`. `None` when the chain is singular or leaves the bounds
    /// (paints nothing).
    fn paint_source<'r, R: Resources>(
        &self,
        paint: Paint<'r>,
        record: &Transform,
        alpha: u8,
        current: Colour,
        palette: Option<picture_pack::Palette<'r>>,
        resources: &'r R,
    ) -> Option<Source<'r, OPS>> {
        if OPS & PAINTS == 0 {
            return None;
        }
        let chain = compose(&compose(&self.matrix, record).ok()?, &paint.transform).ok()?;
        let texels = match paint.geometry {
            Geometry::Pattern { res, .. } => Some(resources.pixmap(res)?),
            _ => None,
        };
        let shader = Shader::admitting(paint, &chain, current, texels)?.with_palette(palette);
        Some(Source::Paint {
            shader,
            alpha: u32::from(alpha),
            state_alpha: u32::from(self.alpha),
        })
    }

    /// `colour` with the state's alpha folded into its alpha.
    fn faded(&self, colour: Colour) -> Colour {
        [
            colour[0],
            colour[1],
            colour[2],
            div255(u32::from(colour[3]) * u32::from(self.alpha)) as u8,
        ]
    }

    /// Draw one drawing record into `target` (the band, or the open
    /// group's).
    fn draw<R: Resources, S: Surfaces, T: Target<OPS>>(
        &mut self,
        target: &mut T,
        record: &Record<'_>,
        resources: &R,
        surfaces: &S,
        paints: &[u8],
    ) {
        match record {
            Record::FillRect {
                rect,
                colour,
                current,
                paint,
            } => {
                let Some(source) = self.source(
                    *colour,
                    *current,
                    *paint,
                    &Transform::IDENTITY,
                    resources,
                    paints,
                ) else {
                    return;
                };
                self.fill_rect(target, rect, &source);
            }
            Record::FillRRect {
                rect,
                radii,
                colour,
                current,
                paint,
            } => {
                let Some(source) = self.source(
                    *colour,
                    *current,
                    *paint,
                    &Transform::IDENTITY,
                    resources,
                    paints,
                ) else {
                    return;
                };
                self.fill_rrect(target, rect, radii, &source);
            }
            Record::FillArcBand(b) if OPS & OP_ARC_BAND != 0 => {
                let Some(source) = self.source(
                    b.colour,
                    b.current,
                    b.paint,
                    &Transform::IDENTITY,
                    resources,
                    paints,
                ) else {
                    return;
                };
                self.fill_arc_band(target, b, &source);
            }
            Record::Border {
                rect,
                radii,
                widths,
                colours,
                current,
                paint,
            } => {
                let sides = Sides {
                    rect,
                    radii,
                    widths,
                    colours,
                    current: *current,
                    paint: *paint,
                    corners: None,
                };
                self.sides(target, &sides, resources, paints);
            }
            Record::BorderSides(b) if OPS & OP_BORDER_SIDES != 0 => {
                let sides = Sides {
                    rect: &b.rect,
                    radii: &b.radii,
                    widths: &b.widths,
                    colours: &b.colours,
                    current: b.current,
                    paint: b.paint,
                    corners: Some(&b.corners),
                };
                self.sides(target, &sides, resources, paints);
            }
            Record::Pixmap {
                id,
                filter,
                src,
                dst,
            } => {
                if let Some(texels) = resources.pixmap(*id) {
                    self.sample(target, &texels, *filter, *src, dst);
                }
            }
            Record::Glyphs(glyphs) => self.glyphs(target, glyphs, resources, paints),
            Record::FillPath {
                path,
                rule,
                colour,
                current,
                paint,
                transform,
            } => {
                let (Some(path), Some(source)) = (
                    resources.path(*path),
                    self.source(*colour, *current, *paint, transform, resources, paints),
                ) else {
                    return;
                };
                let p = PathPaint {
                    path,
                    transform,
                    source: &source,
                    stroke: None,
                    evenodd: *rule == RULE_EVENODD,
                    dash: None,
                };
                self.path(target, &p);
            }
            Record::StrokePath {
                path,
                join,
                cap,
                colour,
                current,
                paint,
                transform,
                width,
                miter_limit,
            } => {
                let (Some(path), Some(source)) = (
                    resources.path(*path),
                    self.source(*colour, *current, *paint, transform, resources, paints),
                ) else {
                    return;
                };
                let p = PathPaint {
                    path,
                    transform,
                    source: &source,
                    stroke: Some((*width, *join, *cap, *miter_limit)),
                    evenodd: false,
                    dash: None,
                };
                self.path(target, &p);
            }
            Record::StrokePathDashed(d) => {
                if OPS & OP_DASH != 0 {
                    self.dashed(target, d, resources, paints);
                }
            }
            Record::ShadowRRect {
                rect,
                radii,
                sigma,
                spread,
                colour,
                inset,
            } if OPS & OP_SHADOW != 0 => {
                let source = Source::Solid(self.faded(*colour));
                self.shadow_rrect(target, rect, radii, (*sigma, *spread, *inset), &source);
            }
            Record::Surface {
                input,
                filter,
                src,
                dst,
            } => {
                if surfaces.placed() {
                    self.hole(target, dst);
                } else if let Some(texels) = surfaces.surface(*input) {
                    self.sample(target, &texels, *filter, *src, dst);
                }
            }
            _ => {}
        }
    }

    /// Draw a border record. Out of line: its four colours would otherwise
    /// take their room in the frame every record is drawn from.
    #[inline(never)]
    fn sides<R: Resources, T: Target<OPS>>(
        &self,
        target: &mut T,
        b: &Sides<'_>,
        resources: &R,
        paints: &[u8],
    ) {
        let mut sources: [Option<Source<'_, OPS>>; 4] = [None, None, None, None];
        for (slot, colour) in sources.iter_mut().zip(b.colours) {
            *slot = self.source(
                *colour,
                b.current,
                b.paint,
                &Transform::IDENTITY,
                resources,
                paints,
            );
        }
        let [Some(top), Some(right), Some(bottom), Some(left)] = sources else {
            return;
        };
        let sources = [top, right, bottom, left];
        self.border(target, b.rect, b.radii, b.widths, &sources, b.corners);
    }

    /// What `record` begins, in the current state, that is drawn through the
    /// band-sized buffers; `None` for a record that needs none of them, or one
    /// inside what another began.
    pub(super) fn opens<R: Resources>(&self, record: &Record<'_>, resources: &R) -> Option<Opens> {
        if self.inside() {
            return None;
        }
        let needs = match record {
            Record::LayerBegin { .. } | Record::Filter(_) => return Some(Opens::Group),
            Record::ClipPath { .. } => return Some(Opens::Level),
            Record::ClipRect(_) if self.under_matrix() => return Some(Opens::Level),
            Record::Picture { res, entry, .. } => {
                self.under_matrix()
                    || resources
                        .picture(*res)
                        .and_then(|pack| pack.entry(*entry))
                        .is_some_and(|picture| buffered(&picture))
            }
            Record::Glyphs(run) => resources.glyph_pictures(run.res).is_some_and(|pictures| {
                Self::picture_glyphs(run, &pictures).any(|(_, picture)| buffered(&picture))
            }),
            _ => false,
        };
        needs.then_some(Opens::Record)
    }

    /// Whether what is drawn goes into a group's pixels, not the picture's.
    fn grouped(&self) -> bool {
        self.groups != 0 || (OPS & (OP_LAYER | OP_MASK) != 0 && self.in_place)
    }

    /// Whether a group is open that draws into a buffer, or a clip path set.
    pub(super) fn inside(&self) -> bool {
        self.groups != 0 || self.clip_paths != 0
    }

    /// Whether no group that draws into a buffer is open and none has to
    /// follow.
    pub(super) fn settled(&self) -> bool {
        self.groups == 0 && self.pending_mask.is_none()
    }

    /// The box, before any clip cuts it, of what `record` begins (`Opens`) and
    /// everything drawn in it. `None` when it paints nothing.
    pub(super) fn opened<R: Resources>(&self, record: &Record<'_>, resources: &R) -> Option<Span> {
        let around = |rect: &Rect| {
            let b = self.device_box(rect);
            let ((lo, hi), (first, end)) = (b.columns(), b.rows());
            (!b.is_empty()).then_some(Span { first, end, lo, hi })
        };
        match record {
            Record::LayerBegin { bounds, .. } => around(bounds),
            Record::ClipRect(rect) => around(rect),
            Record::Picture { dst, .. } => around(dst),
            Record::ClipPath {
                path, transform, ..
            } => {
                let path = resources.path(*path)?;
                let (_, bounds, _) = self.path_box(&path, transform, None)?;
                Some(pixels_of(bounds))
            }
            Record::Glyphs(run) => self.picture_glyph_box(run, &resources.glyph_pictures(run.res)?),
            _ => None,
        }
    }

    /// The columns and rows of the parts a thing of `w × h` pixels is drawn in
    /// when each pixel is made of those within `reach` of it.
    pub(super) fn part(&self, (w, h): (i32, i32), reach: u32) -> (i32, i32) {
        let around = 2 * reach as usize;
        #[allow(
            clippy::manual_clamp,
            reason = "a part has a column at least and what a mask holds at most; `clamp` would link its panic into every module"
        )]
        let mut columns = w.max(1).min(PART_MOST);
        loop {
            let rows = self
                .part_pixels
                .checked_div(columns as usize + around)
                .unwrap_or(0)
                .saturating_sub(around)
                .min(PART_MOST as usize)
                .min(h.max(1) as usize) as i32;
            if rows < h.min(PART_LEAST) && columns > PART_LEAST {
                columns = (columns / 2).max(PART_LEAST);
                continue;
            }
            let rows = if rows >= h {
                rows
            } else if rows >= PART_ROWS {
                rows - rows % PART_ROWS
            } else {
                1 << rows.max(1).ilog2()
            };
            return (columns, rows);
        }
    }

    /// Keep the state, to come back to (`back`): the levels it is under.
    pub(super) fn keep(&mut self) -> usize {
        let depth = self.depth;
        self.push(Level::Save);
        depth
    }

    /// The state `keep` kept under `depth` levels, outside any group that draws
    /// into a buffer, whatever was drawn since.
    pub(super) fn back(&mut self, depth: usize) {
        self.depth = depth + 1;
        self.unsaved = 0;
        self.groups = 0;
        self.live_masks = 0;
        self.pending_mask = None;
        self.open_reach = 0;
        self.narrow = None;
        self.pop();
    }

    /// The part of `all` inside the clip rectangle and `region`; `None` when
    /// nothing is.
    pub(super) fn within(&self, all: &Span, region: PRect) -> Option<Span> {
        let ((c0, c1), (r0, r1)) = (self.clip.columns(), self.clip.rows());
        let ((b0, b1), (y0, y1)) = (column_range(region), row_range(region));
        let cut = Span {
            first: all.first.max(r0).max(y0),
            end: all.end.min(r1).min(y1),
            lo: all.lo.max(c0).max(b0),
            hi: all.hi.min(c1).min(b1),
        };
        (cut.first < cut.end && cut.lo < cut.hi).then_some(cut)
    }

    /// Stack levels the painter holds a state for.
    pub(super) fn saved(&self) -> usize {
        self.depth
    }

    /// The colour `record` paints every pixel of `region` with, when it is
    /// one opaque colour in the current state: an opaque FILL_RECT that, inside the
    /// clip rectangle, reaches every edge of the region, with no rounded
    /// clip or clip path set, no group open, full alpha and a translation
    /// matrix. What those pixels held before does not show.
    pub(super) fn cover(&self, record: &Record<'_>, region: PRect) -> Option<Colour> {
        let Record::FillRect {
            rect,
            colour,
            current,
            paint: false,
        } = record
        else {
            return None;
        };
        let colour = if *current { self.current } else { *colour };
        if colour[3] != 255
            || self.rounded != 0
            || self.clip_paths != 0
            || self.grouped()
            || self.alpha != 255
            || self.under_matrix()
        {
            return None;
        }
        let shape = self.placed(rect);
        let x0 = i64::from(region.x) * PIXEL;
        let y0 = i64::from(region.y) * PIXEL;
        let whole = i64::from(shape.x0) <= x0
            && i64::from(shape.y0) <= y0
            && i64::from(shape.x1) >= x0 + i64::from(region.w) * PIXEL
            && i64::from(shape.y1) >= y0 + i64::from(region.h) * PIXEL;
        whole.then_some(colour)
    }

    /// Where a SURFACE of `texels` shows whole texels of an RGB565 surface,
    /// each pixel it paints covered whole and opaque, in the current state;
    /// `None` when any pixel of it is something else, or it paints none.
    pub(super) fn shown_whole(
        &self,
        texels: &Texels<'_>,
        filter: u8,
        src: &PRect,
        dst: &Rect,
    ) -> Option<Shown> {
        let m = &self.matrix;
        if texels.format() != TexelFormat::Rgb565
            || self.alpha != 255
            || self.rounded != 0
            || self.clip_paths != 0
            || self.grouped()
            || m.b != 0
            || m.c != 0
            || m.a <= 0
            || m.d <= 0
            || dst.w <= 0
            || dst.h <= 0
        {
            return None;
        }
        let from = [u32::from(src.x), u32::from(src.y)];
        let sx1 = (from[0] + u32::from(src.w)).min(u32::from(texels.width()));
        let sy1 = (from[1] + u32::from(src.h)).min(u32::from(texels.height()));
        if from[0] >= sx1 || from[1] >= sy1 {
            return None;
        }
        let [dx0, dy0, dw, dh] = self.device_rect(dst)?;
        let place = [
            i64::from(sx1 - from[0]),
            i64::from(sy1 - from[1]),
            dx0,
            dy0,
            dw,
            dh,
        ];
        let whole = Whole::of(place, filter != FILTER_NEAREST)?;
        let shape = Shape::edges(dx0, dy0, dx0 + dw, dy0 + dh).clipped(&self.clip);
        if shape.is_empty() || (shape.x0 | shape.y0 | shape.x1 | shape.y1) & 63 != 0 {
            return None;
        }
        Some(Shown {
            whole,
            from,
            x0: shape.x0 >> 6,
            y0: shape.y0 >> 6,
            x1: shape.x1 >> 6,
            y1: shape.y1 >> 6,
        })
    }

    /// The rows a drawing record can paint in the current state:
    /// `first..end`, empty when `first >= end`. `None` for any other
    /// record. Every operation paints inside these rows whatever the band,
    /// so a band they do not meet needs no visit to the record.
    pub(super) fn rows_of<R: Resources>(
        &self,
        record: &Record<'_>,
        resources: &R,
    ) -> Option<(i32, i32)> {
        let (c0, c1) = self.clip.rows();
        let within = |shape: Shape| {
            if shape.is_empty() {
                return (0, 0);
            }
            let (first, end) = shape.rows();
            (first.max(c0), end.min(c1))
        };
        Some(match record {
            Record::FillRect { rect, .. } => within(self.placed(rect)),
            Record::FillRRect { rect, .. } | Record::Border { rect, .. } => {
                within(self.device_box(rect))
            }
            Record::BorderSides(b) if OPS & OP_BORDER_SIDES != 0 => {
                within(self.device_box(&b.rect))
            }
            Record::FillArcBand(b) if OPS & OP_ARC_BAND != 0 => {
                let (first, end) = ArcBand::new(b, self.matrix.tx, self.matrix.ty).rows();
                (first.max(c0), end.min(c1))
            }
            // An operation this painter does not admit paints nothing.
            Record::BorderSides(_) | Record::FillArcBand(_) => (0, 0),
            Record::Pixmap { dst, .. }
            | Record::Surface { dst, .. }
            | Record::Picture { dst, .. } => within(self.placed(dst)),
            Record::FillPath {
                path, transform, ..
            } => self.path_rows(*path, transform, None, resources, (c0, c1)),
            Record::StrokePath {
                path,
                transform,
                width,
                join,
                miter_limit,
                ..
            } => self.path_rows(
                *path,
                transform,
                Some((*width, *join, *miter_limit)),
                resources,
                (c0, c1),
            ),
            Record::StrokePathDashed(d) => self.path_rows(
                d.path,
                &d.transform,
                Some((d.width, d.join, d.miter_limit)),
                resources,
                (c0, c1),
            ),
            Record::ShadowRRect {
                rect,
                radii,
                sigma,
                spread,
                inset,
                ..
            } => {
                let (first, end) = self.shadow_rows(rect, radii, *sigma, *spread, *inset);
                (first.max(c0), end.min(c1))
            }
            Record::Glyphs(run) => {
                if let Some(pictures) = resources.glyph_pictures(run.res) {
                    let all = self.picture_glyph_box(run, &pictures);
                    return Some(all.map_or((0, 0), |b| (b.first.max(c0), b.end.min(c1))));
                }
                let Some(strike) = resources.strike(run.res) else {
                    return Some((0, 0));
                };
                let oy = i64::from(run.y) + i64::from(self.matrix.ty);
                let (mut first, mut end) = (i64::from(c1), i64::from(c0));
                for (glyph, _, dy) in run.iter() {
                    let Some((rise, height)) = strike.rows(glyph) else {
                        continue;
                    };
                    if height == 0 {
                        continue;
                    }
                    let top = ((oy + i64::from(dy) + 32) >> 6) - i64::from(rise);
                    first = first.min(top);
                    end = end.max(top + i64::from(height));
                }
                (
                    first.max(i64::from(c0)) as i32,
                    end.min(i64::from(c1)) as i32,
                )
            }
            _ => return None,
        })
    }

    /// Whether the clip rectangle and `target` hold any of rows
    /// `first..end`: an item outside them is not worth resolving.
    fn meets<T: Target<OPS>>(&self, target: &T, (first, end): (i32, i32)) -> bool {
        let region = target.region();
        let (r0, r1) = row_range(region);
        let (c0, c1) = self.clip.rows();
        first.max(c0).max(r0) < end.min(c1).min(r1)
    }

    /// The clip items are drawn through: the rounded clips and the clip
    /// paths set inside the open group, and the clip rectangle unless the
    /// item is already `cut` to it.
    fn clip(&self, cut: bool) -> Clip<'_> {
        Clip {
            rect: (!cut).then_some(&self.clip),
            rounded: self
                .clips
                .get(self.rounded_base..self.rounded.min(self.clips.len()))
                .unwrap_or(&[]),
            paths: Masks {
                bytes: self.masks,
                region: self.region,
                first: self.paths_base,
                end: self.clip_paths,
                stamp: self.drawn_masks,
            },
        }
    }

    fn fill_rect<T: Target<OPS>>(&mut self, target: &mut T, rect: &Rect, source: &Source<'_, OPS>) {
        if self.under_matrix() {
            let mut buf = [0u8; RECT_PATH];
            let Some(path) = Self::rect_path(rect, &mut buf) else {
                return;
            };
            let p = PathPaint {
                path,
                transform: &Transform::IDENTITY,
                source,
                stroke: None,
                evenodd: false,
                dash: None,
            };
            self.path(target, &p);
            return;
        }
        let all = self.device_box(rect);
        let shape = all.clipped(&self.clip);
        if !shape.is_empty() && !source.is_clear() {
            target.shape(&shape, &all, &self.clip(true), source);
        }
    }

    fn fill_rrect<T: Target<OPS>>(
        &self,
        target: &mut T,
        rect: &Rect,
        radii: &Radii,
        source: &Source<'_, OPS>,
    ) {
        let shape = Shape::rect(rect, self.matrix.tx, self.matrix.ty);
        if shape.is_empty() || source.is_clear() || !self.meets(target, shape.rows()) {
            return;
        }
        let shape = shape.with_radii(radii);
        target.shape(&shape, &shape, &self.clip(false), source);
    }

    /// A FILL_ARC_BAND: `coverage::ArcBand` at each pixel it can reach.
    fn fill_arc_band<T: Target<OPS>>(
        &self,
        target: &mut T,
        record: &fluxor_abi::contracts::video_draw::ArcBand,
        source: &Source<'_, OPS>,
    ) {
        if source.is_clear() {
            return;
        }
        let arc = ArcBand::new(record, self.matrix.tx, self.matrix.ty);
        let (first, end) = arc.rows();
        let reach = arc.reach();
        let within = Span {
            first,
            end,
            lo: reach.lo,
            hi: reach.hi,
        };
        target.covered(within, &arc, &self.clip(false), source);
    }

    /// A border: the ring between the border box and the box drawn in by
    /// the four widths. A pixel's coverage is the outer shape's less the
    /// inner shape's. Sides of one colour are painted as one; where two
    /// sides of different colours share a pixel, `join` gives the
    /// horizontal side `coverage × share / 64` (rounded down) and the
    /// vertical side the rest.
    ///
    /// With `corners` (BORDER_SIDES), a pixel two sides share is drawn by
    /// the corner's rule instead: one side's whole, or each side's share
    /// rounded to the nearest, drawn one after the other.
    fn border<T: Target<OPS>>(
        &self,
        target: &mut T,
        rect: &Rect,
        radii: &Radii,
        widths: &[i32; 4],
        sources: &[Source<'_, OPS>; 4],
        corners: Option<&[u8; 4]>,
    ) {
        let outer = Shape::rect(rect, self.matrix.tx, self.matrix.ty);
        if outer.is_empty() || !self.meets(target, outer.rows()) {
            return;
        }
        let outer = outer.with_radii(radii);
        let inner = outer.inset(widths);
        // Two sides of one solid colour share a pixel as one.
        let same = |h: u32, v: u32| match (&sources[h as usize], &sources[v as usize]) {
            (Source::Solid(a), Source::Solid(b)) => u32::from(a == b),
            _ => 0,
        };
        let border = Border {
            ring: Ring {
                outer,
                inner,
                widths: *widths,
                corners: match corners {
                    Some(rules) if OPS & OP_BORDER_SIDES != 0 => rules.map(u32::from),
                    _ => [rules::CORNER_JOINED; 4],
                },
                same: same(rules::TOP, rules::LEFT)
                    | same(rules::TOP, rules::RIGHT) << 1
                    | same(rules::BOTTOM, rules::RIGHT) << 2
                    | same(rules::BOTTOM, rules::LEFT) << 3,
            },
            near: outer.near() && inner.near(),
        };
        target.border(&border, &self.clip(false), sources);
    }

    /// The transform of each glyph of a run drawn from a picture glyph
    /// pack, with the picture it draws: glyph `i` at its origin, exactly,
    /// before the matrix.
    fn picture_glyphs<'p>(
        run: &Glyphs<'p>,
        pictures: &GlyphPictures<'p>,
    ) -> impl Iterator<Item = (Transform, Entry<'p>)> + 'p {
        let pictures = *pictures;
        let (mut x, y) = (i64::from(run.x), i64::from(run.y));
        run.iter().filter_map(move |(glyph, dx, dy)| {
            x += i64::from(dx);
            let transform = Transform {
                a: pictures.scale,
                b: 0,
                c: 0,
                d: pictures.scale,
                tx: i32::try_from(x).ok()?,
                ty: i32::try_from(y + i64::from(dy)).ok()?,
            };
            Some((transform, pictures.entry(glyph)?))
        })
    }

    /// The box a run of picture glyphs can paint in: around every layer's, as
    /// its path record's would be. `None` when it paints nothing.
    fn picture_glyph_box(&self, run: &Glyphs<'_>, pictures: &GlyphPictures<'_>) -> Option<Span> {
        let mut all: Option<Span> = None;
        for (transform, picture) in Self::picture_glyphs(run, pictures) {
            for layer in picture.iter() {
                if layer.mode > MODE_STROKE {
                    continue;
                }
                let Some(path) = pictures.pack.path(layer.path) else {
                    continue;
                };
                let stroke = (layer.mode == MODE_STROKE).then_some((
                    layer.width,
                    layer.join,
                    layer.miter_limit,
                ));
                let Some((_, bounds, _)) = self.path_box(&path, &transform, stroke) else {
                    continue;
                };
                let one = pixels_of(bounds);
                all = Some(match all {
                    None => one,
                    Some(all) => Span {
                        first: all.first.min(one.first),
                        end: all.end.max(one.end),
                        lo: all.lo.min(one.lo),
                        hi: all.hi.max(one.hi),
                    },
                });
            }
        }
        all
    }

    /// A run of picture glyphs: each glyph's layers drawn as `layers`
    /// draws a picture's, with the glyph's transform and the view box
    /// through it as a group's bounds; a layer of the record's paint in
    /// the run's colour, or the state's paint under FLAG_PAINT (one
    /// gradient across the run).
    fn draw_picture_glyphs<R: Resources, T: Target<OPS>>(
        &mut self,
        target: &mut T,
        run: &Glyphs<'_>,
        pictures: &GlyphPictures<'_>,
        resources: &R,
    ) {
        for (transform, picture) in Self::picture_glyphs(run, pictures) {
            let bounds = Self::boxed(&transform, &picture.view_box);
            let drawing = Drawing {
                pack: &pictures.pack,
                transform: &transform,
                bounds: &bounds,
                colour: run.colour,
                current: run.current,
                paint: run.paint,
            };
            self.layers(target, &picture, &drawing, resources);
        }
    }

    /// The box, in current coordinates, around `r`'s corners through `t`
    /// (a glyph's scale and origin).
    fn boxed(t: &Transform, r: &Rect) -> Rect {
        let place = Place::of(t);
        let (mut x0, mut y0, mut x1, mut y1) = (i64::MAX, i64::MAX, i64::MIN, i64::MIN);
        for corner in Self::corners(r) {
            let [x, y] = place.point(corner);
            x0 = x0.min(i64::from(x));
            y0 = y0.min(i64::from(y));
            x1 = x1.max(i64::from(x));
            y1 = y1.max(i64::from(y));
        }
        Rect {
            x: clamp_fx(x0),
            y: clamp_fx(y0),
            w: clamp_fx(x1 - x0),
            h: clamp_fx(y1 - y0),
        }
    }

    /// A run of rgba8 glyphs: each bitmap placed as a PIXMAP of nearest
    /// sampling, one texel a pixel, at the entry's `left` and `top` from
    /// the origin rounded to a whole pixel.
    fn rgba8_glyphs<T: Target<OPS>>(
        &mut self,
        target: &mut T,
        run: &Glyphs<'_>,
        strike: &Strike<'_>,
    ) {
        let (tx, ty) = self.translation();
        let mut ox = i64::from(run.x) + i64::from(tx);
        let oy = i64::from(run.y) + i64::from(ty);
        for (glyph, dx, dy) in run.iter() {
            ox += i64::from(dx);
            let Some(bitmap) = strike.glyph(glyph) else {
                continue;
            };
            let Some(texels) = Texels::new(bitmap.data, bitmap.w, bitmap.h, TexelFormat::Rgba8)
            else {
                continue;
            };
            let texels = texels.from_origin(strike.origin(glyph));
            let left = ((ox + 32) >> 6) + i64::from(bitmap.left);
            let top = ((oy + i64::from(dy) + 32) >> 6) - i64::from(bitmap.top);
            let (Ok(x), Ok(y)) = (
                i32::try_from(left * 64 - i64::from(tx)),
                i32::try_from(top * 64 - i64::from(ty)),
            ) else {
                continue;
            };
            let src = PRect {
                x: 0,
                y: 0,
                w: bitmap.w,
                h: bitmap.h,
            };
            let dst = Rect {
                x,
                y,
                w: i32::from(bitmap.w) * 64,
                h: i32::from(bitmap.h) * 64,
            };
            self.sample(target, &texels, FILTER_NEAREST, src, &dst);
        }
    }

    /// A glyph run, its glyphs placed as `GlyphRun::placed` says. Under
    /// FLAG_PAINT an a1 or a8 glyph gives coverage × paint and an rgba8
    /// glyph its texel alpha as coverage.
    fn glyphs<R: Resources, T: Target<OPS>>(
        &mut self,
        target: &mut T,
        run: &Glyphs<'_>,
        resources: &R,
        paints: &[u8],
    ) {
        let Some(strike) = resources.strike(run.res) else {
            return;
        };
        if strike.format() == FORMAT_RGBA8 && !run.paint {
            self.rgba8_glyphs(target, run, &strike);
            return;
        }
        let Some(source) = self.source(
            run.colour,
            run.current,
            run.paint,
            &Transform::IDENTITY,
            resources,
            paints,
        ) else {
            return;
        };
        if source.is_clear() {
            return;
        }
        let (tx, ty) = self.translation();
        let run = GlyphRun {
            strike,
            run,
            x: i64::from(run.x) + i64::from(tx),
            y: i64::from(run.y) + i64::from(ty),
        };
        target.glyphs(&run, &self.clip(false), &source);
    }

    /// The device box a path can paint, fx, inclusive: its box through
    /// its transform composed onto the matrix, widened by a stroke's reach
    /// (`stroke`: width, join, miter limit). `None` when the composition
    /// leaves the bounds (a validated stream never sends one).
    fn path_box(
        &self,
        path: &Path<'_>,
        transform: &Transform,
        stroke: Option<(i32, u8, u16)>,
    ) -> Option<(Place, [i32; 4], [i32; 2])> {
        let place = Place::of(&compose(&self.matrix, transform).ok()?);
        let [x0, y0, x1, y1] = place.bounds(&path.header);
        let reach = match stroke {
            Some((width, join, miter)) => place.reach(width, join, miter),
            None => [0, 0],
        };
        Some((
            place,
            [x0 - reach[0], y0 - reach[1], x1 + reach[0], y1 + reach[1]],
            reach,
        ))
    }

    /// The rows a path record can paint inside the clip rows `clip`.
    fn path_rows<R: Resources>(
        &self,
        id: u16,
        transform: &Transform,
        stroke: Option<(i32, u8, u16)>,
        resources: &R,
        clip: (i32, i32),
    ) -> (i32, i32) {
        match resources
            .path(id)
            .and_then(|path| self.path_box(&path, transform, stroke))
        {
            Some((_, bounds, _)) => {
                let all = pixels_of(bounds);
                (all.first.max(clip.0), all.end.min(clip.1))
            }
            None => (0, 0),
        }
    }

    /// Flatten `path` placed by `place` into `cells` a strip of rows at
    /// a time over columns `lo..hi` and rows `first..end`, handing each
    /// strip to `strip`. `reach` is a stroke's reach in y.
    ///
    /// A fill takes whole rows. A stroke's outline segments reaching the
    /// strip are kept in the cells past it for their union, so a stroke
    /// takes as many columns at a time as leave room for
    /// `STROKE_ROW_SEGMENTS` of them, and as many rows as leave room for
    /// those that reach the strip: cells left of a window sum into its
    /// first, so the windows do not show.
    ///
    /// A strip ends a multiple of `each` rows from row `from` where it can
    /// (`Target::ROWS`).
    #[allow(
        clippy::too_many_arguments,
        reason = "one flattening: the path, its placement, pen and the strip's bounds"
    )]
    fn strips<F: FnMut(&Cells<'_>)>(
        cells: &mut [i32],
        path: &Path<'_>,
        place: &Place,
        pen: Option<(&Pen, Option<Pattern<'_>>)>,
        reach: i32,
        (lo, hi): (i32, i32),
        (first, end): (i32, i32),
        (from, each): (i32, i32),
        mut strip: F,
    ) {
        if first >= end || lo >= hi {
            return;
        }
        // The most of `most` rows from row `y` that end where a strip should.
        let even = |y: i32, most: i32| {
            if each <= 1 || most < each {
                return most;
            }
            let over = (y - from).wrapping_add(most).checked_rem(each);
            most - over.unwrap_or(0).max(0)
        };
        let culled = |y: i32, rows: i32| (y * 64 - reach, (y + rows) * 64 + reach);
        let Some((pen, pattern)) = pen else {
            let width = hi - lo;
            let most = cells
                .len()
                .checked_div(width as usize)
                .unwrap_or(0)
                .min(i32::MAX as usize) as i32;
            let mut y = first;
            while most > 0 && y < end {
                let rows = even(y, most).min(end - y);
                let Some(mut strip_cells) = Cells::new(&mut *cells, lo, width, y, rows) else {
                    break;
                };
                flatten(
                    path,
                    place,
                    culled(y, rows),
                    &mut Fill::new(&mut strip_cells),
                );
                strip(&strip_cells);
                y += rows;
            }
            return;
        };
        let held = Painter::STROKE_CELLS - 1;
        let cols = cells.len().saturating_sub(held).min((hi - lo) as usize) as i32;
        let mut left = lo;
        while cols > 0 && left < hi {
            let width = cols.min(hi - left);
            let mut y = first;
            while y < end {
                // The most rows, down to one, whose segments fit beside
                // them; one row's always do when no more than
                // STROKE_ROW_SEGMENTS reach it. The outline goes into the
                // list once; only a strip whose segments do not fit is
                // taken again, shorter.
                let mut rows = end - y;
                let strip_cells = loop {
                    let (acc, rest) =
                        cells.split_at_mut(cells.len().min(rows as usize * width as usize));
                    let span = (y * 64, (y + rows) * 64);
                    let mut list = EdgeList::new(rest, span);
                    outline::<OPS>(
                        path,
                        place,
                        culled(y, rows),
                        pen,
                        pattern,
                        Edges::List(&mut list),
                    );
                    let given = list.len();
                    if let Some(edges) = list.kept() {
                        let Some(mut strip_cells) = Cells::new(acc, left, width, y, rows) else {
                            break None;
                        };
                        union(&mut strip_cells, edges);
                        break Some(strip_cells);
                    }
                    if rows <= 1 {
                        // More segments reach the row than the union
                        // counts: their coverage adds where they overlap.
                        let Some(mut strip_cells) = Cells::new(acc, left, width, y, rows) else {
                            break None;
                        };
                        outline::<OPS>(
                            path,
                            place,
                            culled(y, rows),
                            pen,
                            pattern,
                            Edges::Cells(&mut strip_cells),
                        );
                        break Some(strip_cells);
                    }
                    let store = given.saturating_mul(EdgeList::EACH);
                    let room = cells
                        .len()
                        .saturating_sub(store)
                        .checked_div(width as usize)
                        .unwrap_or(0);
                    rows = even(y, room.min(rows as usize - 1).max(1) as i32);
                };
                let Some(strip_cells) = strip_cells else {
                    break;
                };
                strip(&strip_cells);
                y += rows;
            }
            left += width;
        }
    }

    /// A path, filled or stroked: flattened into the cells a strip of rows
    /// at a time, each row's running sum of cells its coverage, combined
    /// with the clip as for a rounded rectangle.
    ///
    /// A target that keeps what is made for it (`Target::PARTS`) is asked for a
    /// small one by the name of the part that shows, and it is flattened only
    /// where the target has not that part.
    fn path<T: Target<OPS>>(&mut self, target: &mut T, p: &PathPaint<'_, OPS>) {
        if p.source.is_clear() {
            return;
        }
        let stroke = p.stroke.map(|(w, j, _, m)| (w, j, m));
        let Some((place, bounds, reach)) = self.path_box(&p.path, p.transform, stroke) else {
            return;
        };
        let all = pixels_of(bounds);
        let pen = p
            .stroke
            .map(|(width, join, cap, miter)| Pen::new(place, width, join, cap, miter));
        if pen.as_ref().is_some_and(Pen::is_empty) {
            return;
        }
        let region = target.region();
        let (c0, c1) = self.clip.columns();
        let (r0, r1) = self.clip.rows();
        let (b0, b1) = column_range(region);
        let (y_first, y_end) = row_range(region);
        let rows = (all.first.max(r0).max(y_first), all.end.min(r1).min(y_end));
        let lo = all.lo.max(c0).max(b0);
        let hi = all.hi.min(c1).min(b1);
        let pen = pen.as_ref().map(|pen| (pen, p.dash));
        let cells = core::mem::take(&mut self.cells);
        let clip = self.clip(false);
        if T::PARTS && all.hi - all.lo <= NAMED && all.end - all.first <= NAMED {
            if lo < hi && rows.0 < rows.1 {
                let part = Span {
                    first: rows.0,
                    end: rows.1,
                    lo,
                    hi,
                };
                let size = ((hi - lo) as u16, (rows.1 - rows.0) as u16);
                let name = name_of(&p.path, &place, p.evenodd, pen, [lo, rows.0], size);
                target.marks(name, part, all, &clip, p.source, |marks| {
                    Self::strips(
                        &mut *cells,
                        &p.path,
                        &place,
                        pen,
                        reach[1],
                        (lo, hi),
                        rows,
                        (0, 1),
                        |cells| mark(marks, [lo, rows.0], size.0.into(), cells, p.evenodd),
                    );
                });
            }
        } else {
            Self::strips(
                &mut *cells,
                &p.path,
                &place,
                pen,
                reach[1],
                (lo, hi),
                rows,
                (all.first, T::ROWS),
                |cells| target.cells(cells, p.evenodd, all, &clip, p.source),
            );
        }
        self.cells = cells;
    }

    /// Append a clip path: `path` through `transform` composed onto the
    /// matrix, filled by `evenodd` or non-zero, rasterised into the next
    /// mask slot over the band with FILL_PATH's coverage. No path (one a
    /// validated stream always has) clips everything away.
    fn clip_path(&mut self, path: Option<&Path<'_>>, transform: &Transform, evenodd: bool) {
        let i = self.clip_paths;
        self.clip_paths += 1;
        self.drawn_masks = self.drawn_masks.wrapping_add(1);
        let region = self.region;
        let area = usize::from(region.w) * usize::from(region.h);
        let masks = core::mem::take(&mut self.masks);
        if let Some(mask) = masks.get_mut(i * area..(i + 1) * area) {
            mask.fill(0);
            if let Some((path, (place, bounds, _))) =
                path.and_then(|p| Some((p, self.path_box(p, transform, None)?)))
            {
                let all = pixels_of(bounds);
                let (rx0, ry0) = (i32::from(region.x), i32::from(region.y));
                let (rx1, ry1) = (rx0 + i32::from(region.w), ry0 + i32::from(region.h));
                let lo = all.lo.max(rx0);
                let hi = all.hi.min(rx1);
                let rows = (all.first.max(ry0), all.end.min(ry1));
                let width = usize::from(region.w);
                Self::strips(
                    &mut *self.cells,
                    path,
                    &place,
                    None,
                    0,
                    (lo, hi),
                    rows,
                    (0, 1),
                    |cells| mark(mask, [rx0, ry0], width, cells, evenodd),
                );
            }
        }
        self.masks = masks;
    }

    /// Entry `entry` of picture pack `res` mapped onto `dst`: its layers
    /// drawn by `layers` with the picture's transform, inside `dst` as
    /// CLIP_RECT clips (a clip path under a non-translation matrix), its
    /// groups bounded by `dst`. `colour` is what layers of the record's
    /// paint take.
    fn picture<R: Resources, T: Target<OPS>>(
        &mut self,
        target: &mut T,
        res: u16,
        entry: u32,
        dst: &Rect,
        colour: Colour,
        resources: &R,
    ) {
        if dst.w == 0 || dst.h == 0 {
            return;
        }
        let Some(pack) = resources.picture(res) else {
            return;
        };
        let Some(picture) = pack.entry(entry) else {
            return;
        };
        let Ok(transform) = picture_transform(&picture.view_box, dst) else {
            return;
        };
        let clip = self.clip;
        let paths = self.clip_paths;
        if self.under_matrix() {
            let mut buf = [0u8; RECT_PATH];
            let path = Self::rect_path(dst, &mut buf);
            self.clip_path(path.as_ref(), &Transform::IDENTITY, false);
        } else {
            self.clip = self.placed(dst);
        }
        let drawing = Drawing {
            pack: &pack,
            transform: &transform,
            bounds: dst,
            colour,
            current: false,
            paint: false,
        };
        self.layers(target, &picture, &drawing, resources);
        self.clip = clip;
        self.clip_paths = paths;
    }

    /// The layers of `picture` as the records they stand for, in order: a
    /// fill or stroke the FILL_PATH, STROKE_PATH or (with a dash index)
    /// STROKE_PATH_DASHED of its path with the drawing's transform; a
    /// group begin and end LAYER_BEGIN (the drawing's bounds, the layer's
    /// alpha, kind 0) and LAYER_END; a clip CLIP_PATH of its path with the
    /// transform, popped by the enclosing group's end or the entry's end.
    fn layers<R: Resources, T: Target<OPS>>(
        &mut self,
        target: &mut T,
        picture: &Entry<'_>,
        drawing: &Drawing<'_, '_>,
        resources: &R,
    ) {
        let paths = self.clip_paths;
        let pack = drawing.pack;
        for layer in picture.iter() {
            match layer.mode {
                MODE_GROUP_BEGIN => {
                    if OPS & OP_LAYER != 0 {
                        self.open_group(drawing.bounds, layer.colour[3], LAYER_GROUP);
                    }
                    continue;
                }
                MODE_GROUP_END => {
                    if OPS & OP_LAYER != 0 {
                        self.layer_end(target);
                    }
                    continue;
                }
                MODE_CLIP => {
                    if OPS & OP_CLIP_PATH != 0 {
                        let path = pack.path(layer.path);
                        let evenodd = layer.join == RULE_EVENODD;
                        self.clip_path(path.as_ref(), drawing.transform, evenodd);
                    }
                    continue;
                }
                _ => {}
            }
            let Some(path) = pack.path(layer.path) else {
                continue;
            };
            let dash = match layer.dash {
                0 => None,
                _ if OPS & OP_DASH == 0 => None,
                i => pack
                    .dash(i)
                    .map(|(offset, lengths)| Pattern::new(offset, lengths))
                    .filter(|p| !p.solid()),
            };
            self.on_target(
                target,
                &LayerPath {
                    layer: &layer,
                    path,
                    dash,
                    drawing,
                    resources,
                },
            );
        }
        self.clip_paths = paths;
    }

    /// The source of a picture layer's paint: a solid layer its colour; a
    /// record-paint layer the drawing record's colour (or the current
    /// colour, or the state's paint, by its flags); a current-alpha layer
    /// that with its alpha multiplied by the layer's; a palette layer the
    /// entry of the palette PALETTE selects (palette 0 past the pack's)
    /// with `div255(entry.a × α)`; a gradient layer its `grad` record,
    /// whose space is the layer's path coordinates, its current-colour
    /// stops in the record's colour and its palette stops through the
    /// selected palette.
    fn layer_source<'r, R: Resources>(
        &self,
        layer: &picture_pack::Layer,
        drawing: &Drawing<'r, '_>,
        resources: &'r R,
        paints: &'r [u8],
    ) -> Option<Source<'r, OPS>> {
        let (colour, current, paint) = (drawing.colour, drawing.current, drawing.paint);
        let record = Transform::IDENTITY;
        match layer.paint {
            PAINT_SOLID => Some(Source::Solid(self.faded(layer.colour))),
            PAINT_CURRENT => self.source(colour, current, paint, &record, resources, paints),
            PAINT_CURRENT_ALPHA => {
                let alpha = u32::from(layer.colour[3]);
                if paint {
                    let a = div255(u32::from(colour[3]) * alpha) as u8;
                    return self.source([0, 0, 0, a], false, true, &record, resources, paints);
                }
                let c = if current { self.current } else { colour };
                let a = div255(u32::from(c[3]) * alpha) as u8;
                Some(Source::Solid(self.faded([c[0], c[1], c[2], a])))
            }
            PAINT_PALETTE => {
                let e = drawing
                    .pack
                    .palette(self.palette)?
                    .entry(usize::from(layer.palette_entry()))?;
                let a = div255(u32::from(e[3]) * u32::from(layer.colour[3])) as u8;
                Some(Source::Solid(self.faded([e[0], e[1], e[2], a])))
            }
            PAINT_LINEAR | PAINT_RADIAL | PAINT_SWEEP => {
                let gradient = drawing.pack.gradient(layer.paint_ref)?;
                let stop_colour = if current || paint {
                    self.current
                } else {
                    colour
                };
                self.paint_source(
                    gradient,
                    drawing.transform,
                    255,
                    stop_colour,
                    drawing.pack.palette(self.palette),
                    resources,
                )
            }
            _ => None,
        }
    }

    /// The device rectangle `[x, y, w, h]`, fx, `dst` maps to under a
    /// translation or a scale-only matrix (`b = c = 0`, `a, d > 0`): exact
    /// under a translation, its corners through the matrix under a scale.
    /// `None` when it is empty.
    fn device_rect(&self, dst: &Rect) -> Option<[i64; 4]> {
        let m = &self.matrix;
        let [x, y, w, h] = if m.is_translation() {
            [
                i64::from(dst.x) + i64::from(m.tx),
                i64::from(dst.y) + i64::from(m.ty),
                i64::from(dst.w),
                i64::from(dst.h),
            ]
        } else {
            let place = Place::of(m);
            let corners = Self::corners(dst);
            let (p0, p1) = (place.point(corners[0]), place.point(corners[2]));
            [
                i64::from(p0[0]),
                i64::from(p0[1]),
                i64::from(p1[0]) - i64::from(p0[0]),
                i64::from(p1[1]) - i64::from(p0[1]),
            ]
        };
        if w <= 0 || h <= 0 {
            return None;
        }
        Some([x, y, w, h])
    }

    /// Where the display puts the layer of a SURFACE into `dst`: the device
    /// rectangle, fx. `None` where no layer can stand for it: inside a
    /// group, whose pixels are not on the picture yet, under a rotation, a
    /// skew or a mirroring, or with an empty `dst`.
    fn layer_rect(&self, dst: &Rect) -> Option<[i64; 4]> {
        let m = &self.matrix;
        if self.grouped() || m.b != 0 || m.c != 0 || m.a <= 0 || m.d <= 0 {
            return None;
        }
        self.device_rect(dst)
    }

    /// A SURFACE whose input the display shows on a layer under the
    /// picture: `dst` is cleared from the band through the clip and the
    /// state's alpha, with the coverage its pixels would have been drawn
    /// with. Nothing is cleared where no layer can stand (`layer_rect`).
    fn hole<T: Target<OPS>>(&self, target: &mut T, dst: &Rect) {
        let Some([x, y, w, h]) = self.layer_rect(dst) else {
            return;
        };
        let shape = Shape::edges(x, y, x + w, y + h).clipped(&self.clip);
        if target.premultiplied() && !shape.is_empty() && self.alpha != 0 {
            let source = Source::Hole(u32::from(self.alpha));
            target.shape(&shape, &shape, &self.clip(true), &source);
        }
    }

    /// The layer a SURFACE of `src` into `dst` shows its input on, over a
    /// `width × height` picture: `Ok(None)` when none of it shows, and
    /// `Err` where no layer can stand for it (`layer_rect`).
    ///
    /// `show` is what the clip rectangle and the rounded clips leave of
    /// `dst`, out to whole pixels, so it reaches under every pixel the
    /// hole's edge partly uncovers. A rounded clip whose corner is a corner
    /// of `show` cuts the layer there by a smaller radius ([`under_corner`]),
    /// for the same reason. A clip path cuts the hole alone.
    pub(super) fn layer(
        &self,
        input: u8,
        filter: u8,
        src: &PRect,
        dst: &Rect,
        (width, height): (u16, u16),
    ) -> Result<Option<Layer>, Unplaced> {
        if dst.w <= 0 || dst.h <= 0 || src.w == 0 || src.h == 0 || self.alpha == 0 {
            return Ok(None);
        }
        let Some([x, y, w, h]) = self.layer_rect(dst) else {
            return Err(Unplaced);
        };
        let mut shape = Shape::edges(x, y, x + w, y + h).clipped(&self.clip);
        let rounded = &self.clips[..self.rounded.min(self.clips.len())];
        for clip in rounded {
            shape = shape.clipped(clip);
        }
        if shape.is_empty() {
            return Ok(None);
        }
        let floor = |v: i32| i64::from(v) >> 6;
        let ceil = |v: i32| (i64::from(v) + PIXEL - 1) >> 6;
        let x0 = floor(shape.x0).max(0);
        let y0 = floor(shape.y0).max(0);
        let x1 = ceil(shape.x1).min(i64::from(width));
        let y1 = ceil(shape.y1).min(i64::from(height));
        if x0 >= x1 || y0 >= y1 {
            return Ok(None);
        }
        let mut radii = [0u16; 4];
        for clip in rounded {
            // The clip's own corner is the layer's where both edges meet.
            let left = clip.x0 == shape.x0;
            let top = clip.y0 == shape.y0;
            let right = clip.x1 == shape.x1;
            let bottom = clip.y1 == shape.y1;
            let ours = [left && top, right && top, right && bottom, left && bottom];
            for ((r, clip), ours) in radii.iter_mut().zip(clip.radii).zip(ours) {
                let whole = under_corner(clip[0].min(clip[1]));
                if ours && whole > i32::from(*r) {
                    *r = whole.min(i32::from(u16::MAX)) as u16;
                }
            }
        }
        let fx = |v: i64| clamp_fx(v);
        Ok(Some(Layer {
            input,
            filter,
            show: PRect {
                x: x0 as u16,
                y: y0 as u16,
                w: (x1 - x0) as u16,
                h: (y1 - y0) as u16,
            },
            radii,
            dst: Rect {
                x: fx(x),
                y: fx(y),
                w: fx(w).max(1),
                h: fx(h).max(1),
            },
            src: *src,
        }))
    }

    /// Scale `src` of `texels` into `dst`.
    ///
    /// For destination pixel `px`, centre `x_c = 64 px + 32`, the source
    /// position in 1/256 texel relative to `src.x` is
    /// `S = floor((x_c − dst.x) × src.w × 256 / dst.w) − 128`. Nearest
    /// reads texel `src.x + clamp(floor((S + 128) / 256), 0, src.w − 1)`.
    /// Bilinear reads `i0 = floor(S / 256)` and `i0 + 1`, each clamped to
    /// `0..=src.w − 1`, with weights `256 − f` and `f`, `f = S − 256 i0`;
    /// the same in y; each premultiplied channel and alpha is
    /// `(Σ v × wx × wy + 32768) >> 16`.
    ///
    /// Under a scale-only matrix (`b = c = 0`, `a, d > 0`) `dst` is first
    /// taken to the device rectangle its corners map to and the rule is
    /// applied over that; under any other matrix the pixels are those of
    /// `dst`'s corners as a non-zero path, each sampled through the
    /// inverse. A `src` reaching outside the texels is cut to them; one
    /// wholly outside, or an empty `src` or `dst`, draws nothing.
    fn sample<T: Target<OPS>>(
        &mut self,
        target: &mut T,
        texels: &Texels<'_>,
        filter: u8,
        src: PRect,
        dst: &Rect,
    ) {
        let sx0 = u32::from(src.x);
        let sy0 = u32::from(src.y);
        let sx1 = (sx0 + u32::from(src.w)).min(u32::from(texels.width()));
        let sy1 = (sy0 + u32::from(src.h)).min(u32::from(texels.height()));
        if sx0 >= sx1 || sy0 >= sy1 || dst.w <= 0 || dst.h <= 0 || self.alpha == 0 {
            return;
        }
        let (sw, sh) = (i64::from(sx1 - sx0), i64::from(sy1 - sy0));
        let m = self.matrix;
        let state_alpha = u32::from(self.alpha);
        if OPS & OP_TRANSFORM != 0 && (m.b != 0 || m.c != 0 || m.a <= 0 || m.d <= 0) {
            let Some(inverse) = Inverse::of(&m) else {
                return;
            };
            // FILTER_AREA: one k for both axes, from the larger of the
            // pixel image's spans in texels.
            let k = if OPS & OP_FILTER_AREA != 0 && filter == FILTER_AREA {
                let (ux, uy) = inverse.span();
                let kx = area_k(ux * PIXEL * sw, i64::from(dst.w.max(1)) << 16);
                let ky = area_k(uy * PIXEL * sh, i64::from(dst.h.max(1)) << 16);
                kx.max(ky)
            } else {
                1
            };
            let mut buf = [0u8; RECT_PATH];
            let Some(path) = Self::rect_path(dst, &mut buf) else {
                return;
            };
            let source = Source::Sampled(Sampler {
                texels: *texels,
                inverse,
                filter,
                from: [sx0, sy0],
                extent: [sw, sh],
                dst: [
                    i64::from(dst.x),
                    i64::from(dst.y),
                    i64::from(dst.w),
                    i64::from(dst.h),
                ],
                state_alpha,
                k,
            });
            let p = PathPaint {
                path,
                transform: &Transform::IDENTITY,
                source: &source,
                stroke: None,
                evenodd: false,
                dash: None,
            };
            self.path(target, &p);
            return;
        }
        let Some([x, y, w, h]) = self.device_rect(dst) else {
            return;
        };
        let shown = Shape::edges(x, y, x + w, y + h).clipped(&self.clip);
        if !shown.is_empty() {
            let picture = Picture {
                texels,
                filter,
                from: [sx0, sy0],
                extent: [sw, sh],
                to: [x, y, w, h],
                shown,
                alpha: state_alpha,
            };
            target.picture(&picture, &self.clip(true));
        }
    }

    /// Draw one layer of a picture shown over placed surfaces into `band`,
    /// as the display that holds `texels`, the layer's input, does
    /// (`video_placement`): `layer.src` scaled onto `layer.dst` by the
    /// PIXMAP rule, over every pixel of `layer.show` whole. A pixel `dst`
    /// covers in part takes the picture's edge, and the corners of `show`
    /// are cut by `layer.radii` as a rounded clip cuts them. The paint state
    /// is lost.
    pub fn draw_layer<T: Target<OPS>>(
        &mut self,
        target: &mut T,
        layer: &Layer,
        texels: &Texels<'_>,
    ) {
        let (src, dst, show) = (&layer.src, &layer.dst, &layer.show);
        let sx0 = u32::from(src.x);
        let sy0 = u32::from(src.y);
        let sx1 = (sx0 + u32::from(src.w)).min(u32::from(texels.width()));
        let sy1 = (sy0 + u32::from(src.h)).min(u32::from(texels.height()));
        if sx0 >= sx1 || sy0 >= sy1 || dst.w <= 0 || dst.h <= 0 {
            return;
        }
        self.begin(*show);
        let shown = self.clip;
        if let Some(slot) = self.clips.first_mut() {
            let corner = |r: u16| [i32::from(r) << 6; 2];
            let [tl, tr, br, bl] = layer.radii;
            *slot = shown.with_radii(&Radii([corner(tl), corner(tr), corner(br), corner(bl)]));
            self.rounded = 1;
        }
        if shown.is_empty() {
            return;
        }
        let picture = Picture {
            texels,
            filter: layer.filter,
            from: [sx0, sy0],
            extent: [i64::from(sx1 - sx0), i64::from(sy1 - sy0)],
            to: [
                i64::from(dst.x),
                i64::from(dst.y),
                i64::from(dst.w),
                i64::from(dst.h),
            ],
            shown,
            alpha: 255,
        };
        target.picture(&picture, &self.clip(true));
    }

    /// LAYER_END with the band. A group (kind 0) composites its buffer
    /// onto its parent (the band, or the enclosing group's buffer) with
    /// coverage `k = div255(div255(alpha × alpha_at_begin) ×
    /// clip_at_begin)` per pixel, the sampled rule, then `k = div255(k ×
    /// mask)` when a mask group came before it, whose mask it then
    /// releases. A mask group reduces its buffer into its mask slot: kind
    /// 1 `mask = a`, kind 2 `mask = (54 r + 183 g + 19 b + 128) >> 8` on
    /// the premultiplied channels, 0 outside its extent. Then the state is
    /// restored. A group in place is the target's to composite.
    fn layer_end<T: Target<OPS>>(&mut self, target: &mut T) {
        let level = self.groups.checked_sub(1);
        let Some(group) = self.layer_end_state() else {
            return;
        };
        let Some(level) = level else {
            if T::PARTS {
                target.end();
            }
            return;
        };
        if OPS & OP_FILTER != 0 && group.kind == LAYER_FILTER {
            self.filter_end(target, level, group);
            return;
        }
        let region = self.region;
        let stride = Band::group_bytes(region);
        let part = intersect(group.extent, region);
        let layers = core::mem::take(&mut self.layers);
        if let Some((below, this)) = layers
            .split_at_mut_checked(level * stride)
            .filter(|(_, this)| this.len() >= stride)
        {
            let source = part.and_then(|part| Band::group(&mut this[..stride], part));
            if group.kind != LAYER_GROUP {
                self.reduce(source.as_ref(), group);
            } else if let (Some(source), Some(part)) = (source, part) {
                let parent_extent = self.top_extent();
                let parent = match (level.checked_sub(1), parent_extent) {
                    (Some(l), Some(extent)) => Self::group_band(below, l, region, extent),
                    _ => None,
                };
                let masks = core::mem::take(&mut self.layer_masks);
                let shown = GroupPixels {
                    pixels: &source,
                    part,
                    alpha: self.group_alpha(group),
                    mask: group.mask.map(|slot| Masks {
                        bytes: &*masks,
                        region,
                        first: usize::from(slot),
                        end: usize::from(slot) + 1,
                        stamp: 0,
                    }),
                };
                match parent {
                    Some(mut parent) => self.composite(&shown, &mut parent),
                    None if level == 0 => self.composite(&shown, target),
                    None => {}
                }
                self.layer_masks = masks;
            }
        }
        self.layers = layers;
    }

    /// LAYER_END of the filter group at `level`: its program run over the
    /// group's pixels in the widened band, the band's own region restored,
    /// and the last result composited as a group's buffer is.
    fn filter_end<T: Target<OPS>>(&mut self, target: &mut T, level: usize, group: Group) {
        let wide = self.region;
        let narrow = self.narrow.take().unwrap_or(wide);
        self.region = narrow;
        let (Some(part), Some(shown)) = (
            intersect(group.extent, wide),
            intersect(group.extent, narrow),
        ) else {
            return;
        };
        let area = Area {
            x: i32::from(part.x),
            y: i32::from(part.y),
            w: usize::from(part.w),
            h: usize::from(part.h),
        };
        let stride = Band::group_bytes(wide);
        let layers = core::mem::take(&mut self.layers);
        let filters = core::mem::take(&mut self.filters);
        let (program, images) = match filters.split_at_mut_checked(PROGRAM_MAX) {
            Some(parts) => parts,
            None => (&mut [][..], &mut [][..]),
        };
        if let Some((below, this)) = layers.split_at_mut_checked(level * stride) {
            let source = this.get(..area.bytes()).unwrap_or(&[]);
            let program = program.get(..usize::from(self.program_len));
            let result = program
                .and_then(|p| Program::parse(p).ok())
                .and_then(|p| filter::run(&p, area, source, images, self.current));
            let result = result.and_then(|r| Band::group(images.get_mut(r)?, part));
            if let Some(result) = result {
                let parent = match (level.checked_sub(1), self.top_extent()) {
                    (Some(l), Some(extent)) => Self::group_band(below, l, narrow, extent),
                    _ => None,
                };
                let shown = GroupPixels {
                    pixels: &result,
                    part: shown,
                    alpha: self.group_alpha(group),
                    mask: None,
                };
                match parent {
                    Some(mut parent) => self.composite(&shown, &mut parent),
                    None if level == 0 => self.composite(&shown, target),
                    None => {}
                }
            }
        }
        self.filters = filters;
        self.layers = layers;
    }

    /// Reduce a mask group's buffer (`None` for an empty extent) into its
    /// mask slot over the band.
    fn reduce(&mut self, source: Option<&Band<'_>>, group: Group) {
        let Some(slot) = group.mask else {
            return;
        };
        let region = self.region;
        let area = usize::from(region.w) * usize::from(region.h);
        let at = usize::from(slot) * area;
        let Some(mask) = self.layer_masks.get_mut(at..at + area) else {
            return;
        };
        mask.fill(0);
        let Some(source) = source else {
            return;
        };
        let (x0, x1) = source.columns();
        let (y0, y1) = source.row_span();
        let width = usize::from(region.w);
        for py in y0..y1 {
            let Some(row) = source.row(py) else {
                continue;
            };
            let base = (py - i32::from(region.y)) as usize * width;
            let first = (x0 - i32::from(region.x)) as usize;
            let Some(out) = mask.get_mut(base + first..base + first + (x1 - x0) as usize) else {
                continue;
            };
            for (m, gp) in out.iter_mut().zip(row.chunks_exact(GROUP_BPP)) {
                *m = if group.kind == LAYER_MASK_LUMINANCE {
                    ((54 * u32::from(gp[0]) + 183 * u32::from(gp[1]) + 19 * u32::from(gp[2]) + 128)
                        >> 8) as u8
                } else {
                    gp[3]
                };
            }
        }
    }

    /// A STROKE_PATH_DASHED: the stroke of each "on" run its pattern cuts
    /// from the path (`path::dash`), every run with the record's caps and
    /// joins; a solid pattern is the STROKE_PATH.
    fn dashed<R: Resources, T: Target<OPS>>(
        &mut self,
        target: &mut T,
        d: &Dashed<'_>,
        resources: &R,
        paints: &[u8],
    ) {
        let (Some(path), Some(source)) = (
            resources.path(d.path),
            self.source(
                d.colour,
                d.current,
                d.paint,
                &d.transform,
                resources,
                paints,
            ),
        ) else {
            return;
        };
        let pattern = Pattern::new(d.offset, d.lengths());
        let p = PathPaint {
            path,
            transform: &d.transform,
            source: &source,
            stroke: Some((d.width, d.join, d.cap, d.miter_limit)),
            evenodd: false,
            dash: (!pattern.solid()).then_some(pattern),
        };
        self.path(target, &p);
    }

    /// The shapes of a SHADOW_RRECT: the blurred shape (the rectangle
    /// outset by `spread`, or for an inset shadow inset by it) and, for an
    /// inset shadow, the rectangle it paints in. Under the translation they
    /// are in device space; under a matrix, in current coordinates, which
    /// [`Self::shadow_map`] maps each pixel into.
    fn shadow_shapes(
        &self,
        rect: &Rect,
        radii: &Radii,
        spread: i32,
        inset: bool,
    ) -> (Shape, Shape) {
        let (tx, ty) = if self.under_matrix() {
            (0, 0)
        } else {
            self.translation()
        };
        if inset {
            (
                Shape::spread(rect, radii, tx, ty, spread.saturating_neg()),
                Shape::rounded(rect, radii, tx, ty),
            )
        } else {
            let s = Shape::spread(rect, radii, tx, ty, spread);
            (s, s)
        }
    }

    /// A SHADOW_RRECT under a matrix: the inverse each pixel centre maps
    /// through, and the blur its hard edges take, `SHADOW_AA_SIGMA` in
    /// current coordinates (divided by the matrix's scale, `sqrt |det|`).
    /// `None` when the matrix is singular, which paints nothing.
    fn shadow_map(&self) -> Option<(Inverse, i32)> {
        let inverse = Inverse::of(&self.matrix)?;
        let m = &self.matrix;
        let det = i64::from(m.a) * i64::from(m.d) - i64::from(m.b) * i64::from(m.c);
        let scale = i64::from(isqrt(det.unsigned_abs()));
        let aa = (i64::from(SHADOW_AA_SIGMA) << 16).checked_div(scale)?;
        Some((inverse, i32::try_from(aa).ok()?.max(1)))
    }

    /// The device box, fx, around the box `(x0, y0)..(x1, y1)` of current
    /// coordinates through the matrix.
    fn mapped_box(&self, x0: i64, y0: i64, x1: i64, y1: i64) -> Shape {
        let place = Place::of(&self.matrix);
        let (mut lo_x, mut lo_y, mut hi_x, mut hi_y) = (i64::MAX, i64::MAX, i64::MIN, i64::MIN);
        for corner in [[x0, y0], [x1, y0], [x1, y1], [x0, y1]] {
            let [x, y] = place.point(corner.map(clamp_fx));
            lo_x = lo_x.min(i64::from(x));
            lo_y = lo_y.min(i64::from(y));
            hi_x = hi_x.max(i64::from(x));
            hi_y = hi_y.max(i64::from(y));
        }
        Shape::edges(lo_x, lo_y, hi_x, hi_y)
    }

    /// The device box a SHADOW_RRECT under a matrix can paint: the
    /// rectangle's (inset) or the spread shape's widened by 4 times its
    /// blur (outer), each through the matrix.
    fn shadow_mapped_box(&self, blurred: &Shape, within: &Shape, sigma: i32, inset: bool) -> Shape {
        let Some((_, aa)) = self.shadow_map() else {
            return Shape::edges(0, 0, 0, 0);
        };
        let (s, reach) = if inset {
            (within, 0)
        } else {
            (blurred, 4 * i64::from(sigma.max(aa)))
        };
        if s.is_empty() {
            return Shape::edges(0, 0, 0, 0);
        }
        self.mapped_box(
            i64::from(s.x0) - reach,
            i64::from(s.y0) - reach,
            i64::from(s.x1) + reach,
            i64::from(s.y1) + reach,
        )
    }

    /// The rows a SHADOW_RRECT can paint: an outer shadow the spread
    /// shape's rows widened by `ceil(4 sigma / 64)` pixels; an inset one
    /// the rectangle's. Under a matrix, the rows of [`Self::shadow_mapped_box`].
    fn shadow_rows(
        &self,
        rect: &Rect,
        radii: &Radii,
        sigma: i32,
        spread: i32,
        inset: bool,
    ) -> (i32, i32) {
        let (blurred, within) = self.shadow_shapes(rect, radii, spread, inset);
        if self.under_matrix() {
            let b = self.shadow_mapped_box(&blurred, &within, sigma, inset);
            return if b.is_empty() { (0, 0) } else { b.rows() };
        }
        if inset {
            return if within.is_empty() {
                (0, 0)
            } else {
                within.rows()
            };
        }
        if blurred.is_empty() {
            return (0, 0);
        }
        let widen = (4 * sigma.max(0) + 63) / 64;
        let (first, end) = blurred.rows();
        (first.saturating_sub(widen), end.saturating_add(widen))
    }

    /// A SHADOW_RRECT: per pixel `coverage::shadow` of the spread shape
    /// (an outer shadow), or `div255(cov_rrect × (255 − shadow(inner)))`
    /// with `inner` the rectangle inset by `spread` (an inset shadow),
    /// through the clip, painted by the solid rule. No buffer: it bands.
    fn shadow_rrect<T: Target<OPS>>(
        &self,
        target: &mut T,
        rect: &Rect,
        radii: &Radii,
        (sigma, spread, inset): (i32, i32, bool),
        source: &Source<'_, OPS>,
    ) {
        if source.is_clear() {
            return;
        }
        let (blurred, within) = self.shadow_shapes(rect, radii, spread, inset);
        let (first, end) = self.shadow_rows(rect, radii, sigma, spread, inset);
        let clip = self.clip(false);
        if self.under_matrix() {
            let Some((inverse, aa)) = self.shadow_map() else {
                return;
            };
            let b = self.shadow_mapped_box(&blurred, &within, sigma, inset);
            let (lo, hi) = b.columns();
            let shadow = MappedShadow {
                inverse,
                blurred,
                blur: sigma.max(aa),
                rim: inset.then_some((within, aa)),
            };
            target.covered(Span { first, end, lo, hi }, &shadow, &clip, source);
            return;
        }
        let widen = (4 * sigma.max(0) + 63) / 64;
        let (lo, hi) = if inset {
            within.columns()
        } else {
            let (lo, hi) = blurred.columns();
            (lo.saturating_sub(widen), hi.saturating_add(widen))
        };
        let shadow = Shadow {
            blurred,
            sigma,
            rim: inset.then_some(within),
        };
        target.covered(Span { first, end, lo, hi }, &shadow, &clip, source);
    }

    /// The alpha a group composites through: its own and the state's, as it
    /// was at the LAYER_BEGIN.
    fn group_alpha(&self, group: Group) -> u32 {
        div255(u32::from(group.alpha) * u32::from(self.alpha))
    }

    /// Composite a group's pixels onto `target` through the clip (the state
    /// at its LAYER_BEGIN, restored).
    fn composite<T: Target<OPS>>(&self, group: &GroupPixels<'_>, target: &mut T) {
        if group.alpha != 0 {
            target.group(group, &self.clip(false));
        }
    }
}

impl Cover for ArcBand {
    fn at(&self, px: i32, py: i32) -> u32 {
        ArcBand::at(self, px, py)
    }

    fn describe(&self, origin: [i32; 2], to: &mut Digest) {
        to.numbers([0]);
        ArcBand::describe(self, origin, to);
    }
}

/// A SHADOW_RRECT under a translation: the blurred shape, or inside `rim`,
/// the rectangle of an inset one, what it leaves.
struct Shadow {
    blurred: Shape,
    sigma: i32,
    rim: Option<Shape>,
}

impl Cover for Shadow {
    #[inline]
    fn at(&self, px: i32, py: i32) -> u32 {
        let Some(within) = &self.rim else {
            return shadow(&self.blurred, self.sigma, px, py);
        };
        match within.at(px, py) {
            0 => 0,
            rim => div255(rim * (255 - shadow(&self.blurred, self.sigma, px, py))),
        }
    }

    fn describe(&self, origin: [i32; 2], to: &mut Digest) {
        to.numbers([1, i64::from(self.sigma), i64::from(self.rim.is_some())]);
        self.blurred.describe(origin, to);
        if let Some(rim) = &self.rim {
            rim.describe(origin, to);
        }
    }
}

/// A SHADOW_RRECT under a matrix: each pixel's centre taken back to current
/// coordinates, where the shapes are. An inset one's rectangle has the blur
/// of its hard edges beside it.
struct MappedShadow {
    inverse: Inverse,
    blurred: Shape,
    blur: i32,
    rim: Option<(Shape, i32)>,
}

impl Cover for MappedShadow {
    #[inline]
    fn at(&self, px: i32, py: i32) -> u32 {
        let (u, v) = self.inverse.at(px, py);
        let outer = shadow_at(&self.blurred, self.blur, u, v);
        match &self.rim {
            Some((within, aa)) => div255(shadow_at(within, *aa, u, v) * (255 - outer)),
            None => outer,
        }
    }

    fn describe(&self, origin: [i32; 2], to: &mut Digest) {
        let aa = self.rim.map_or(-1, |(_, aa)| i64::from(aa));
        to.numbers([2, i64::from(self.blur), aa]);
        self.inverse.describe(origin, to);
        self.blurred.describe([0, 0], to);
        if let Some((rim, _)) = &self.rim {
            rim.describe([0, 0], to);
        }
    }
}

/// Write what `cells` cover by the rule `evenodd` names into `mask`, a byte a
/// pixel in rows of `width` from pixel `(x0, y0)` on.
#[inline]
fn mark(mask: &mut [u8], [x0, y0]: [i32; 2], width: usize, cells: &Cells<'_>, evenodd: bool) {
    let (first, end) = cells.rows();
    for py in first..end {
        let row = cells.row(py);
        let at = (py - y0) as usize * width + (cells.columns().0 - x0) as usize;
        let Some(out) = mask.get_mut(at..at + row.len()) else {
            break;
        };
        let mut sum = 0i32;
        for (m, c) in out.iter_mut().zip(row) {
            sum = sum.wrapping_add(*c);
            *m = coverage(sum, evenodd) as u8;
        }
    }
}

/// The pixels the inclusive box `[x0, y0, x1, y1]`, fx, reaches.
fn pixels_of([x0, y0, x1, y1]: [i32; 4]) -> Span {
    Span {
        first: y0 >> 6,
        end: (y1 >> 6) + 1,
        lo: x0 >> 6,
        hi: (x1 >> 6) + 1,
    }
}

/// Whether a picture draws a group or clips by a path: through the painter's
/// band-sized buffers.
fn buffered(picture: &Entry<'_>) -> bool {
    picture
        .iter()
        .any(|layer| matches!(layer.mode, MODE_GROUP_BEGIN | MODE_CLIP))
}

/// `region` widened by `reach` on every side, within device coordinates
/// `0..=65,535`.
fn widened(region: PRect, reach: u32) -> PRect {
    let r = i64::from(reach);
    let x0 = (i64::from(region.x) - r).max(0);
    let y0 = (i64::from(region.y) - r).max(0);
    let x1 = (i64::from(region.x) + i64::from(region.w) + r).min(i64::from(u16::MAX));
    let y1 = (i64::from(region.y) + i64::from(region.h) + r).min(i64::from(u16::MAX));
    PRect {
        x: x0 as u16,
        y: y0 as u16,
        w: (x1 - x0).max(0) as u16,
        h: (y1 - y0).max(0) as u16,
    }
}
