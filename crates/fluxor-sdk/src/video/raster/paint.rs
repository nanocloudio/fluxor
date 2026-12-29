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

use super::band::{
    cleared, sampled, sampled_pair, solid, solid_alpha, solid_pair, solid_pair_alpha, Band,
    BAND_BPP, GROUP_BPP,
};
use super::coverage::{
    isqrt, join, shadow, shadow_at, ArcBand, Reach, Shape, NEAR_PIXELS, PIXEL, WHOLE,
};
use super::filter::{self, Area};
use super::path::dash::{Dasher, Pattern};
use super::path::{
    coverage, flatten, flatten_dashed, union, Cells, EdgeList, Edges, Fill, Pen, Place, Stroke,
};
use super::replay::intersect;
use super::round::{div255, Euclid};
use super::shade::{Inverse, Sample, Shader};
use super::source::{glyph_coverage, Resources, Surfaces, Texels};
use super::source::{GlyphPictures, Strike, TexelFormat};
use super::whole::{self, Shown, Whole};
use fluxor_abi::contracts::glyph_pack::{row_bytes, FORMAT_A8, FORMAT_RGBA8};
use fluxor_abi::contracts::picture_pack::{
    self, Entry, MODE_CLIP, MODE_EVENODD, MODE_GROUP_BEGIN, MODE_GROUP_END, MODE_STROKE,
    PAINT_CURRENT, PAINT_CURRENT_ALPHA, PAINT_LINEAR, PAINT_PALETTE, PAINT_RADIAL, PAINT_SOLID,
    PAINT_SWEEP,
};
use fluxor_abi::contracts::video_draw::filter::{Program, PROGRAM_MAX};
use fluxor_abi::contracts::video_draw::path::{self as vpath, Command, Path};
use fluxor_abi::contracts::video_draw::{
    compose, parse_paint, picture_transform, put_paint, Colour, Dashed, Geometry, Glyphs, Limits,
    PRect, Paint, Radii, Record, Rect, Transform, AREA_SAMPLES_MAX, FILTER_AREA, FILTER_NEAREST,
    LAYER_FILTER, LAYER_GROUP, LAYER_MASK_LUMINANCE, OPS_ALL, OP_ALPHA, OP_ARC_BAND, OP_CLIP_PATH,
    OP_DASH, OP_FILTER, OP_FILTER_AREA, OP_GRADIENT_LINEAR, OP_GRADIENT_RADIAL, OP_GRADIENT_SWEEP,
    OP_LAYER, OP_MASK, OP_PALETTE, OP_PATTERN, OP_SHADOW, OP_TRANSFORM, PAINT_FIXED, PAINT_STOP,
    RULE_EVENODD, SHADOW_AA_SIGMA, STROKE_ROW_SEGMENTS,
};
use fluxor_abi::contracts::video_draw::{
    CORNER_HORIZONTAL, CORNER_VERTICAL, CORNER_VERTICAL_FIRST, OP_BORDER_SIDES,
};
use fluxor_abi::contracts::video_placement::Layer;

pub use super::shade::{conical_t, linear_t, sweep_t};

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
/// `with_layers` lends (`Band::group_bytes` of the band a level), masks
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
    /// Groups open.
    groups: usize,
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

/// Where a pixel's colour comes from.
#[allow(
    clippy::large_enum_variant,
    reason = "one value a draw, on the stack; the SDK has no allocator to box the shader's stop table"
)]
enum Source<'r, const OPS: u64> {
    /// A colour whose alpha already carries the state's alpha.
    Solid(Colour),
    /// The state's paint; `alpha` the record's alpha byte.
    Paint {
        shader: Shader<'r, OPS>,
        alpha: u32,
        state_alpha: u32,
    },
    /// A pixmap or surface sampled through the inverse of the matrix.
    Sampled(Sampler<'r, OPS>),
    /// Nothing, through the state's alpha: what is there is taken away.
    Hole(u32),
}

/// A PIXMAP or SURFACE under a general matrix: each pixel's centre taken
/// back to current coordinates and sampled by the PIXMAP rule.
struct Sampler<'r, const OPS: u64> {
    texels: Texels<'r>,
    inverse: Inverse,
    filter: u8,
    /// `src` cut to the texels: origin and extent.
    sx0: u32,
    sy0: u32,
    sw: i64,
    sh: i64,
    /// `dst` in current coordinates, fx.
    dst: [i64; 4],
    state_alpha: u32,
    /// FILTER_AREA's samples a pixel along each axis; 1 for one sample.
    k: u32,
}

/// FILTER_AREA's samples along an axis whose pixel spans `num / den`
/// texels: the span rounded up, within `1..=AREA_SAMPLES_MAX`.
fn area_k(num: i64, den: i64) -> u32 {
    let k = num
        .checked_add(den - 1)
        .and_then(|n| n.checked_div(den))
        .unwrap_or(1);
    k.max(1).min(i64::from(AREA_SAMPLES_MAX)) as u32
}

/// The device offset, fx, of FILTER_AREA's sample `i` of `k` within a pixel:
/// `((2i + 1) × 64 + k) / 2k`.
fn area_offset(i: u32, k: u32) -> i64 {
    (i64::from(2 * i + 1) * PIXEL + i64::from(k))
        .checked_div(i64::from(2 * k))
        .unwrap_or(PIXEL / 2)
}

/// The mean, per channel, of `n` samples summed into `sum`: `(sum + n / 2)
/// / n`.
fn mean(sum: [u32; 4], n: u32) -> [u32; 4] {
    let one = |c: u32| (c + n / 2).checked_div(n).unwrap_or(c);
    [one(sum[0]), one(sum[1]), one(sum[2]), one(sum[3])]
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

fn clamp_fx(v: i64) -> i32 {
    v.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32
}

/// A premultiplied sample scaled by `k` (`0..=255`).
#[inline(always)]
fn scaled(v: [u32; 4], k: u32) -> [u32; 4] {
    if k == 255 {
        v
    } else {
        [
            div255(v[0] * k),
            div255(v[1] * k),
            div255(v[2] * k),
            div255(v[3] * k),
        ]
    }
}

/// The texel pair and the weight of the second along one axis, for
/// source position `s` (1/256 texel, relative to `origin`) over `extent`
/// texels: bilinear reads `floor(s / 256)` and the next, nearest
/// `floor((s + 128) / 256)`, each clamped to the extent.
#[inline(always)]
fn taps(s: i64, extent: i64, origin: u32, bilinear: bool) -> (u32, u32, u32) {
    if bilinear {
        let i0 = s >> 8;
        let f = (s & 255) as u32;
        (
            origin + i0.min(extent - 1).max(0) as u32,
            origin + (i0 + 1).min(extent - 1).max(0) as u32,
            f,
        )
    } else {
        let i = origin + ((s + 128) >> 8).min(extent - 1).max(0) as u32;
        (i, i, 0)
    }
}

/// The PIXMAP rule's filtered, premultiplied value at taps `x` and `y`.
#[inline(always)]
fn filtered(texels: &Texels<'_>, x: (u32, u32, u32), y: (u32, u32, u32)) -> [u32; 4] {
    let (xa, xb, fx) = x;
    let (ya, yb, fy) = y;
    if fx == 0 && fy == 0 {
        return texels.texel(xa, ya);
    }
    let t = [
        texels.texel(xa, ya),
        texels.texel(xb, ya),
        texels.texel(xa, yb),
        texels.texel(xb, yb),
    ];
    let w = [
        (256 - fx) * (256 - fy),
        fx * (256 - fy),
        (256 - fx) * fy,
        fx * fy,
    ];
    let mut v = [0u32; 4];
    for (ch, out) in v.iter_mut().enumerate() {
        *out =
            (t[0][ch] * w[0] + t[1][ch] * w[1] + t[2][ch] * w[2] + t[3][ch] * w[3] + 32768) >> 16;
    }
    v
}

impl<const OPS: u64> Sampler<'_, OPS> {
    /// The sample at device pixel `(px, py)`.
    fn at(&self, px: i32, py: i32) -> [u32; 4] {
        let [dx, dy, dw, dh] = self.dst;
        let bilinear = self.filter != FILTER_NEAREST;
        let one = |(sx, sy): (i64, i64)| {
            let s = ((sx - dx) * self.sw * 256).div_by(dw) - 128;
            let t = ((sy - dy) * self.sh * 256).div_by(dh) - 128;
            filtered(
                &self.texels,
                taps(s, self.sw, self.sx0, bilinear),
                taps(t, self.sh, self.sy0, bilinear),
            )
        };
        let v = if OPS & OP_FILTER_AREA != 0 && self.k > 1 {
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
            mean(sum, self.k * self.k)
        } else {
            one(self.inverse.at(px, py))
        };
        scaled(v, self.state_alpha)
    }
}

/// The paint operations: what a PAINT record may set.
const PAINTS: u64 = OP_GRADIENT_LINEAR | OP_GRADIENT_RADIAL | OP_GRADIENT_SWEEP | OP_PATTERN;

impl<const OPS: u64> Source<'_, OPS> {
    /// Whether the source paints nothing at all.
    fn is_clear(&self) -> bool {
        match self {
            Source::Solid(c) => c[3] == 0,
            Source::Paint {
                alpha, state_alpha, ..
            } => *alpha == 0 || *state_alpha == 0,
            Source::Sampled(s) => s.state_alpha == 0,
            Source::Hole(state_alpha) => *state_alpha == 0,
        }
    }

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
            Source::Sampled(s) => sampled(px, s.at(x, y), cov),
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
        let a = u32::from(colour[3]);
        let na = 255 - a;
        let (r, g, b) = (
            u32::from(colour[0]) * a,
            u32::from(colour[1]) * a,
            u32::from(colour[2]) * a,
        );
        for px in run.chunks_exact_mut(BAND_BPP) {
            px[0] = div255(r + u32::from(px[0]) * na) as u8;
            px[1] = div255(g + u32::from(px[1]) * na) as u8;
            px[2] = div255(b + u32::from(px[2]) * na) as u8;
        }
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

/// What the clip leaves of each row an operation paints: the rounded
/// clips' reach, met with the clip rectangle's for a shape not already cut
/// to it; no column is whole while a clip path is live.
struct ClipRows<'a, 's, const OPS: u64> {
    painter: &'a Painter<'s, OPS>,
    rect: Option<Reaches<'a>>,
}

/// What the clip leaves of one row, and whether the shape painted through
/// it is already cut to the clip rectangle.
#[derive(Clone, Copy)]
struct ClipRow {
    reach: Reach,
    cut: bool,
}

impl<const OPS: u64> ClipRows<'_, '_, OPS> {
    /// Row `py` as a [`ClipRow`].
    #[inline]
    fn row(&mut self, py: i32) -> ClipRow {
        ClipRow {
            reach: self.at(py),
            cut: self.rect.is_none(),
        }
    }

    #[inline]
    fn at(&mut self, py: i32) -> Reach {
        let rounded = if self.painter.rounded == self.painter.rounded_base {
            Reach::ALL
        } else {
            self.painter.rounded_reach(py)
        };
        let mut reach = match self.rect.as_mut() {
            Some(rect) => rounded.meet(&rect.at(py)),
            None => rounded,
        };
        if self.painter.clip_paths > self.painter.paths_base {
            reach.full_lo = reach.lo;
            reach.full_hi = reach.lo;
        }
        reach
    }
}

/// Which border side or sides own a pixel.
enum Owner {
    One(usize),
    /// A horizontal side, a vertical side, and the horizontal side's share
    /// of the pixel out of `WHOLE`.
    Two(usize, usize, u32),
}

const TOP: usize = 0;
const RIGHT: usize = 1;
const BOTTOM: usize = 2;
const LEFT: usize = 3;

/// The BORDER_SIDES corner (top-left, top-right, bottom-right,
/// bottom-left) where horizontal side `h` meets vertical side `v`.
const fn corner_of(h: usize, v: usize) -> usize {
    match (h, v) {
        (TOP, LEFT) => 0,
        (TOP, _) => 1,
        (_, RIGHT) => 2,
        _ => 3,
    }
}

/// A border's two boxes and what its sides are.
struct Ring {
    outer: Shape,
    inner: Shape,
    widths: [i32; 4],
    /// Both boxes are near the origin (`Shape::near`).
    near: bool,
}

/// The body of `Ring::owner` in the integer type `$t`: `i64` for any ring
/// and pixel, `i32` where `Ring::near` holds, every edge then being within
/// 2^26 fx of the origin and every sum inside ±2^28.
macro_rules! owner_of {
    ($t:ty, $ring:expr, $px:expr, $py:expr) => {{
        let (o, i): (&Shape, &Shape) = (&$ring.outer, &$ring.inner);
        const ONE: $t = PIXEL as $t;
        let cx = <$t>::from($px) * ONE + ONE / 2;
        let cy = <$t>::from($py) * ONE + ONE / 2;
        let top = cy < <$t>::from(i.y0);
        let bottom = !top && cy >= <$t>::from(i.y1);
        let left = cx < <$t>::from(i.x0);
        let right = !left && cx >= <$t>::from(i.x1);
        match (top || bottom, left || right) {
            (true, false) => Owner::One(if top { TOP } else { BOTTOM }),
            (false, true) => Owner::One(if left { LEFT } else { RIGHT }),
            _ => {
                let upper = top || (!bottom && 2 * cy < <$t>::from(i.y0) + <$t>::from(i.y1));
                let west = left || (!right && 2 * cx < <$t>::from(i.x0) + <$t>::from(i.x1));
                let (h, ey) = if upper {
                    (TOP, cy - <$t>::from(o.y0))
                } else {
                    (BOTTOM, <$t>::from(o.y1) - cy)
                };
                let (v, ex) = if west {
                    (LEFT, cx - <$t>::from(o.x0))
                } else {
                    (RIGHT, <$t>::from(o.x1) - cx)
                };
                let share = join(
                    $ring.widths[h],
                    $ring.widths[v],
                    clamp_fx(i64::from(ex)),
                    clamp_fx(i64::from(ey)),
                );
                Owner::Two(h, v, share)
            }
        }
    }};
}

impl Ring {
    /// The side or sides owning pixel `(px, py)`, by its centre.
    ///
    /// A centre above the inner box is the top side's, below it the
    /// bottom's, left of it the left's, right of it the right's. Where two
    /// of those hold, the pixel is in a corner and `join` splits it; a
    /// centre inside the inner box (under a rounded inner corner) is split
    /// the same way at the corner of the quadrant it lies in.
    fn owner(&self, px: i32, py: i32) -> Owner {
        if self.near && (px as u32) < NEAR_PIXELS && (py as u32) < NEAR_PIXELS {
            owner_of!(i32, self, px, py)
        } else {
            owner_of!(i64, self, px, py)
        }
    }

    /// The columns of row `py` one side owns alone: `first..end` and the
    /// side. A row whose centre is above or below the inner box has one
    /// such run, the top or bottom side's, between the inner box's left
    /// and right edges; any other row has two, the left side's and the
    /// right side's, either side of the inner box.
    fn alone(&self, py: i32) -> [(i32, i32, usize); 2] {
        let i = &self.inner;
        let cy = i64::from(py) * PIXEL + 32;
        // The first column whose centre is at or right of each edge.
        let west = ((i64::from(i.x0) + 31) >> 6).clamp(MIN_COLUMN, MAX_COLUMN) as i32;
        let east = ((i64::from(i.x1) + 31) >> 6).clamp(MIN_COLUMN, MAX_COLUMN) as i32;
        if cy < i64::from(i.y0) {
            [(west, east, TOP), (0, 0, TOP)]
        } else if cy >= i64::from(i.y1) {
            [(west, east, BOTTOM), (0, 0, BOTTOM)]
        } else {
            [(i32::MIN, west, LEFT), (east, i32::MAX, RIGHT)]
        }
    }
}

const MIN_COLUMN: i64 = i32::MIN as i64;
const MAX_COLUMN: i64 = i32::MAX as i64;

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
        self.groups -= 1;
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

    /// Apply one paint-state or drawing record to `band`. Any other record
    /// is ignored.
    pub fn apply<R: Resources, S: Surfaces>(
        &mut self,
        band: &mut Band<'_>,
        record: &Record<'_>,
        resources: &R,
        surfaces: &S,
    ) {
        self.region = match self.narrow {
            Some(_) => self.region,
            None => band.region(),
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
                    self.layer_end(band);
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
                self.picture(band, *res, *entry, dst, colour, resources);
                return;
            }
            Record::Glyphs(run) => {
                if let Some(pictures) = resources.glyph_pictures(run.res) {
                    self.draw_picture_glyphs(band, run, &pictures, resources);
                    return;
                }
            }
            _ => {}
        }
        if self.state(record) {
            return;
        }
        self.on_target(band, |me, target, paints| {
            me.draw(target, record, resources, surfaces, paints);
        });
    }

    /// Run `f` on the target drawing records paint into (the band, or the
    /// innermost open group's buffer) with the paint slots.
    fn on_target<F: FnOnce(&mut Self, &mut Band<'_>, &[u8])>(&mut self, band: &mut Band<'_>, f: F) {
        let layers = core::mem::take(&mut self.layers);
        let paints = core::mem::take(&mut self.paints);
        if self.groups == 0 {
            f(self, band, &*paints);
        } else if let Some(extent) = self.top_extent() {
            if let Some(mut target) =
                Self::group_band(&mut *layers, self.groups - 1, self.region, extent)
            {
                f(self, &mut target, &*paints);
            }
        }
        self.paints = paints;
        self.layers = layers;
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
    fn draw<R: Resources, S: Surfaces>(
        &mut self,
        target: &mut Band<'_>,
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
                let mut sources: [Option<Source<'_, OPS>>; 4] = [None, None, None, None];
                for (side, slot) in sources.iter_mut().enumerate() {
                    *slot = self.source(
                        colours[side],
                        *current,
                        *paint,
                        &Transform::IDENTITY,
                        resources,
                        paints,
                    );
                }
                let [Some(top), Some(right), Some(bottom), Some(left)] = sources else {
                    return;
                };
                self.border(
                    target,
                    rect,
                    radii,
                    widths,
                    &[top, right, bottom, left],
                    None,
                );
            }
            Record::BorderSides(b) if OPS & OP_BORDER_SIDES != 0 => {
                let mut sources: [Option<Source<'_, OPS>>; 4] = [None, None, None, None];
                for (side, slot) in sources.iter_mut().enumerate() {
                    *slot = self.source(
                        b.colours[side],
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
                let sides = [top, right, bottom, left];
                self.border(
                    target,
                    &b.rect,
                    &b.radii,
                    &b.widths,
                    &sides,
                    Some(&b.corners),
                );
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
            || self.groups != 0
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
            || self.groups != 0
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
                    return Some(self.picture_glyph_rows(run, &pictures, (c0, c1)));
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

    /// The rows both `first..end` and the band hold.
    fn rows(band: &Band<'_>, first: i32, end: i32) -> (i32, i32) {
        let (b0, b1) = band.row_span();
        (first.max(b0), end.min(b1))
    }

    /// What the rounded clips set inside the open group leave of row `py`.
    fn rounded_reach(&self, py: i32) -> Reach {
        let mut reach = Reach::ALL;
        for clip in &self.clips[self.rounded_base..self.rounded.min(self.clips.len())] {
            reach = reach.meet(&clip.reach(py));
        }
        reach
    }

    /// Byte `(px, py)` of slot `i` of `masks`, laid out a band region a
    /// slot: 0 outside the band.
    #[inline]
    fn slot_at(masks: &[u8], region: PRect, i: usize, px: i32, py: i32) -> u32 {
        let (x, y) = (px - i32::from(region.x), py - i32::from(region.y));
        if x < 0 || y < 0 || x >= i32::from(region.w) || y >= i32::from(region.h) {
            return 0;
        }
        let area = usize::from(region.w) * usize::from(region.h);
        let at = i * area + y as usize * usize::from(region.w) + x as usize;
        masks.get(at).map_or(0, |m| u32::from(*m))
    }

    /// Clip path `i`'s mask at pixel `(px, py)`: 0 outside the band.
    #[inline]
    fn mask_at(&self, i: usize, px: i32, py: i32) -> u32 {
        Self::slot_at(self.masks, self.region, i, px, py)
    }

    /// `coverage` of pixel `(px, py)` through the rounded clips and the
    /// clip paths set inside the open group, in order.
    #[inline]
    fn through_clips(&self, px: i32, py: i32, mut coverage: u32) -> u32 {
        for clip in &self.clips[self.rounded_base..self.rounded.min(self.clips.len())] {
            if coverage == 0 {
                break;
            }
            coverage = div255(coverage * clip.at(px, py));
        }
        for i in self.paths_base..self.clip_paths {
            if coverage == 0 {
                break;
            }
            coverage = div255(coverage * self.mask_at(i, px, py));
        }
        coverage
    }

    /// `coverage` of pixel `(px, py)` through the clip: the clip
    /// rectangle's area coverage when the shape is not already cut to it,
    /// then the rounded clips and clip paths.
    #[inline]
    fn through_clip(&self, px: i32, py: i32, coverage: u32, cut: bool) -> u32 {
        let c = if cut {
            coverage
        } else {
            div255(coverage * self.clip.at(px, py))
        };
        self.through_clips(px, py, c)
    }

    /// What the clip leaves of the rows an operation paints, for a shape
    /// already cut to the clip rectangle (`cut`) or not.
    fn clip_rows(&self, cut: bool) -> ClipRows<'_, 's, OPS> {
        ClipRows {
            painter: self,
            rect: if cut {
                None
            } else {
                Some(Reaches::of(&self.clip))
            },
        }
    }

    /// Paint one row of a shape: `reach` says which columns it touches and
    /// which it covers whole, `cover` answers the rest.
    fn shape_row<F: Fn(i32) -> u32>(
        &self,
        band: &mut Band<'_>,
        py: i32,
        reach: Reach,
        clip_row: ClipRow,
        source: &Source<'_, OPS>,
        cover: F,
    ) {
        let ClipRow { reach: clip, cut } = clip_row;
        if reach.is_empty() || source.is_clear() {
            return;
        }
        let bpp = band.bpp();
        let both = reach.meet(&clip);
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
            let c = if clip.whole(px) {
                c
            } else {
                self.through_clip(px, py, c, cut)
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

    fn fill_rect(&mut self, band: &mut Band<'_>, rect: &Rect, source: &Source<'_, OPS>) {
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
            self.path(band, &p);
            return;
        }
        let shape = self.placed(rect);
        if shape.is_empty() {
            return;
        }
        let (first, end) = shape.rows();
        let (first, end) = Self::rows(band, first, end);
        let mut reaches = Reaches::of(&shape);
        let mut clips = self.clip_rows(true);
        for py in first..end {
            self.shape_row(band, py, reaches.at(py), clips.row(py), source, |px| {
                shape.at(px, py)
            });
        }
    }

    fn fill_rrect(
        &self,
        band: &mut Band<'_>,
        rect: &Rect,
        radii: &Radii,
        source: &Source<'_, OPS>,
    ) {
        let shape = Shape::rect(rect, self.matrix.tx, self.matrix.ty);
        if shape.is_empty() {
            return;
        }
        let (first, end) = shape.rows();
        let (c0, c1) = self.clip.rows();
        let (first, end) = Self::rows(band, first.max(c0), end.min(c1));
        if first >= end {
            return;
        }
        let shape = shape.with_radii(radii);
        let mut reaches = Reaches::of(&shape);
        let mut clips = self.clip_rows(false);
        for py in first..end {
            self.shape_row(band, py, reaches.at(py), clips.row(py), source, |px| {
                shape.at(px, py)
            });
        }
    }

    /// A FILL_ARC_BAND: `coverage::ArcBand` at each pixel it can reach.
    fn fill_arc_band(
        &self,
        band: &mut Band<'_>,
        record: &fluxor_abi::contracts::video_draw::ArcBand,
        source: &Source<'_, OPS>,
    ) {
        let arc = ArcBand::new(record, self.matrix.tx, self.matrix.ty);
        let (first, end) = arc.rows();
        let (c0, c1) = self.clip.rows();
        let (first, end) = Self::rows(band, first.max(c0), end.min(c1));
        let reach = arc.reach();
        let mut clips = self.clip_rows(false);
        for py in first..end {
            self.shape_row(band, py, reach, clips.row(py), source, |px| arc.at(px, py));
        }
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
    fn border(
        &self,
        band: &mut Band<'_>,
        rect: &Rect,
        radii: &Radii,
        widths: &[i32; 4],
        sources: &[Source<'_, OPS>; 4],
        corners: Option<&[u8; 4]>,
    ) {
        let corners = corners.filter(|_| OPS & OP_BORDER_SIDES != 0);
        let outer = Shape::rect(rect, self.matrix.tx, self.matrix.ty);
        if outer.is_empty() {
            return;
        }
        let (first, end) = outer.rows();
        let (c0, c1) = self.clip.rows();
        let (first, end) = Self::rows(band, first.max(c0), end.min(c1));
        if first >= end {
            return;
        }
        let bpp = band.bpp();
        let outer = outer.with_radii(radii);
        let inner = outer.inset(widths);
        let ring = Ring {
            outer,
            inner,
            widths: *widths,
            near: outer.near() && inner.near(),
        };
        let hollow = !ring.inner.is_empty();
        // Two sides of one solid colour share a pixel as one.
        let same = |h: usize, v: usize| match (&sources[h], &sources[v]) {
            (Source::Solid(a), Source::Solid(b)) => a == b,
            _ => false,
        };
        let mut outers = Reaches::of(&outer);
        let mut inners = Reaches::of(&ring.inner);
        let mut clips = self.clip_rows(false);
        for py in first..end {
            let reach = outers.at(py);
            let within = if hollow { inners.at(py) } else { Reach::NONE };
            let clip = clips.at(py);
            let Some((x0, run)) = band.span(py, reach.lo.max(clip.lo), reach.hi.min(clip.hi))
            else {
                continue;
            };
            let x1 = x0 + run.len().checked_div(bpp).unwrap_or(0) as i32;
            // Where one side owns whole pixels the inner box does not
            // touch, outside nothing the clip cuts: runs of one colour.
            let plain_lo = reach.full_lo.max(clip.full_lo).max(x0);
            let plain_hi = reach.full_hi.min(clip.full_hi).min(x1);
            let mut plain = ring.alone(py);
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
                        match &sources[*side] {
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
                    ring.inner.at(px, py)
                } else {
                    0
                };
                let mut c = o.saturating_sub(inside);
                if c != 0 && !clip.whole(px) {
                    c = self.through_clip(px, py, c, false);
                }
                if c == 0 {
                    continue;
                }
                match ring.owner(px, py) {
                    Owner::One(side) => sources[side].put(out, px, py, c),
                    Owner::Two(h, v, share) if corners.is_some() => {
                        let rule = corners.map_or(0, |r| r[corner_of(h, v)]);
                        if rule == CORNER_HORIZONTAL {
                            sources[h].put(out, px, py, c);
                        } else if rule == CORNER_VERTICAL {
                            sources[v].put(out, px, py, c);
                        } else {
                            let ch = (c * share + WHOLE / 2) / WHOLE;
                            let cv = (c * (WHOLE - share) + WHOLE / 2) / WHOLE;
                            let ((a, ca), (b, cb)) = if rule & CORNER_VERTICAL_FIRST != 0 {
                                ((v, cv), (h, ch))
                            } else {
                                ((h, ch), (v, cv))
                            };
                            if ca != 0 {
                                sources[a].put(out, px, py, ca);
                            }
                            if cb != 0 {
                                sources[b].put(out, px, py, cb);
                            }
                        }
                    }
                    Owner::Two(h, v, share) => {
                        if same(h, v) || share == WHOLE {
                            sources[h].put(out, px, py, c);
                        } else if share == 0 {
                            sources[v].put(out, px, py, c);
                        } else {
                            let first = c * share / WHOLE;
                            sources[h].put_pair(&sources[v], out, px, py, first, c - first);
                        }
                    }
                }
            }
        }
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

    /// The rows a run of picture glyphs can paint inside the clip rows
    /// `clip`: every layer's, as its path record's would be.
    fn picture_glyph_rows(
        &self,
        run: &Glyphs<'_>,
        pictures: &GlyphPictures<'_>,
        clip: (i32, i32),
    ) -> (i32, i32) {
        let (mut first, mut end) = (clip.1, clip.0);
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
                let Some((_, [_, y0, _, y1], _)) = self.path_box(&path, &transform, stroke) else {
                    continue;
                };
                first = first.min(y0 >> 6);
                end = end.max((y1 >> 6) + 1);
            }
        }
        (first.max(clip.0), end.min(clip.1))
    }

    /// A run of picture glyphs: each glyph's layers drawn as `layers`
    /// draws a picture's, with the glyph's transform and the view box
    /// through it as a group's bounds; a layer of the record's paint in
    /// the run's colour, or the state's paint under FLAG_PAINT (one
    /// gradient across the run).
    fn draw_picture_glyphs<R: Resources>(
        &mut self,
        band: &mut Band<'_>,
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
            self.layers(band, &picture, &drawing, resources);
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
    fn rgba8_glyphs(&mut self, band: &mut Band<'_>, run: &Glyphs<'_>, strike: &Strike<'_>) {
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
            self.sample(band, &texels, FILTER_NEAREST, src, &dst);
        }
    }

    /// A glyph run. Glyph `i`'s origin is the run's origin plus the `dx` of
    /// every entry up to and including its own, with its `dy` added to the
    /// baseline for that glyph alone; the origin is rounded to a whole
    /// pixel (`(v + 32) >> 6`) and the strike entry's `left` and `top` place
    /// the bitmap. A glyph the strike does not hold draws nothing. Under
    /// FLAG_PAINT an a1 or a8 glyph gives coverage × paint and an rgba8
    /// glyph its texel alpha as coverage.
    fn glyphs<R: Resources>(
        &mut self,
        band: &mut Band<'_>,
        run: &Glyphs<'_>,
        resources: &R,
        paints: &[u8],
    ) {
        let Some(strike) = resources.strike(run.res) else {
            return;
        };
        let format = strike.format();
        if format == FORMAT_RGBA8 && !run.paint {
            self.rgba8_glyphs(band, run, &strike);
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
        let (c0, c1) = self.clip.rows();
        let (first, end) = Self::rows(band, c0, c1);
        if first >= end || source.is_clear() {
            return;
        }
        let bpp = band.bpp();
        let (b0, b1) = band.columns();
        let plain = self.rounded == self.rounded_base && self.clip_paths == self.paths_base;
        let solid_colour = match &source {
            Source::Solid(c) => Some(*c),
            _ => None,
        };
        let (tx, ty) = self.translation();
        let mut ox = i64::from(run.x) + i64::from(tx);
        let oy = i64::from(run.y) + i64::from(ty);
        let mut clips = self.clip_rows(false);
        let mut clip_rect = Reaches::of(&self.clip);
        for (glyph, dx, dy) in run.iter() {
            ox += i64::from(dx);
            let Some((rise, height)) = strike.rows(glyph) else {
                continue;
            };
            let gy = (oy + i64::from(dy) + 32) >> 6;
            let top = gy - i64::from(rise);
            if top >= i64::from(end) || top + i64::from(height) <= i64::from(first) {
                continue;
            }
            let Some(bitmap) = strike.glyph(glyph) else {
                continue;
            };
            if bitmap.w == 0 || bitmap.h == 0 {
                continue;
            }
            let left = ((ox + 32) >> 6) + i64::from(bitmap.left);
            let (left, top) = (clamp_fx(left), clamp_fx(top));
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
                let (above, below) = (clip_rect.at(r0), clip_rect.at(r1 - 1));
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
                    let Some((_, out)) = band.span(py, reach.lo, reach.hi) else {
                        continue;
                    };
                    let pixels = pixels_mut(out, bpp);
                    match solid_colour {
                        Some(colour) if format == FORMAT_A8 => {
                            let alpha = u32::from(colour[3]);
                            if alpha == 255 {
                                // A sample is the alpha.
                                for (px, c) in pixels.zip(row) {
                                    solid_alpha(px, colour, u32::from(*c));
                                }
                            } else {
                                for (px, c) in pixels.zip(row) {
                                    solid_alpha(px, colour, div255(alpha * u32::from(*c)));
                                }
                            }
                        }
                        _ => {
                            for (x, px) in pixels.enumerate() {
                                let c = cover(row, x);
                                if c != 0 {
                                    source.put(px, left + x as i32, py, c);
                                }
                            }
                        }
                    }
                    continue;
                }
                self.shape_row(band, py, reach, clips.row(py), &source, |px| {
                    cover(row, (px - left) as usize)
                });
            }
        }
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
            Some((_, [_, y0, _, y1], _)) => ((y0 >> 6).max(clip.0), ((y1 >> 6) + 1).min(clip.1)),
            None => (0, 0),
        }
    }

    /// Flatten `path` placed by `place` into the cells a strip of rows at
    /// a time over columns `lo..hi` and rows `first..end`, handing each
    /// strip to `row` with the row, the first column of its cells and the
    /// cells. `reach` is a stroke's reach in y.
    ///
    /// A fill takes whole rows. A stroke's outline segments reaching the
    /// strip are kept in the cells past it for their union, so a stroke
    /// takes as many columns at a time as leave room for
    /// `STROKE_ROW_SEGMENTS` of them, and as many rows as leave room for
    /// those that reach the strip: cells left of a window sum into its
    /// first, so the windows do not show.
    #[allow(
        clippy::too_many_arguments,
        reason = "one flattening: the path, its placement, pen and the strip's bounds"
    )]
    fn strips<F: FnMut(&Self, i32, i32, &[i32])>(
        &mut self,
        path: &Path<'_>,
        place: &Place,
        pen: Option<(&Pen, Option<Pattern<'_>>)>,
        reach: i32,
        (lo, hi): (i32, i32),
        (first, end): (i32, i32),
        mut row: F,
    ) {
        if first >= end || lo >= hi {
            return;
        }
        let cells = core::mem::take(&mut self.cells);
        let culled = |y: i32, rows: i32| (y * 64 - reach, (y + rows) * 64 + reach);
        let Some((pen, pattern)) = pen else {
            let width = hi - lo;
            let strip = cells
                .len()
                .checked_div(width as usize)
                .unwrap_or(0)
                .min(i32::MAX as usize) as i32;
            let mut y = first;
            while strip > 0 && y < end {
                let rows = strip.min(end - y);
                let Some(mut strip_cells) = Cells::new(&mut *cells, lo, width, y, rows) else {
                    break;
                };
                flatten(
                    path,
                    place,
                    culled(y, rows),
                    &mut Fill::new(&mut strip_cells),
                );
                for py in y..y + rows {
                    row(self, py, lo, strip_cells.row(py));
                }
                y += rows;
            }
            self.cells = cells;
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
                    rows = room.min(rows as usize - 1).max(1) as i32;
                };
                let Some(strip_cells) = strip_cells else {
                    break;
                };
                for py in y..y + rows {
                    row(self, py, left, strip_cells.row(py));
                }
                y += rows;
            }
            left += width;
        }
        self.cells = cells;
    }

    /// A path, filled or stroked: flattened into the cells a strip of rows
    /// at a time, each row's running sum of cells its coverage, combined
    /// with the clip as for a rounded rectangle.
    fn path(&mut self, band: &mut Band<'_>, p: &PathPaint<'_, OPS>) {
        if p.source.is_clear() {
            return;
        }
        let stroke = p.stroke.map(|(w, j, _, m)| (w, j, m));
        let Some((place, [x0, y0, x1, y1], reach)) = self.path_box(&p.path, p.transform, stroke)
        else {
            return;
        };
        let pen = p
            .stroke
            .map(|(width, join, cap, miter)| Pen::new(place, width, join, cap, miter));
        if pen.as_ref().is_some_and(Pen::is_empty) {
            return;
        }
        let (c0, c1) = self.clip.columns();
        let (r0, r1) = self.clip.rows();
        let (b0, b1) = band.columns();
        let rows = Self::rows(band, (y0 >> 6).max(r0), ((y1 >> 6) + 1).min(r1));
        let lo = (x0 >> 6).max(c0).max(b0);
        let hi = ((x1 >> 6) + 1).min(c1).min(b1);
        self.strips(
            &p.path,
            &place,
            pen.as_ref().map(|pen| (pen, p.dash)),
            reach[1],
            (lo, hi),
            rows,
            |me, py, left, cells| {
                let clip = me.clip_rows(false).at(py);
                me.path_row(band, py, left, cells, clip, p);
            },
        );
    }

    /// Append a clip path: `path` through `transform` composed onto the
    /// matrix, filled by `evenodd` or non-zero, rasterised into the next
    /// mask slot over the band with FILL_PATH's coverage. No path (one a
    /// validated stream always has) clips everything away.
    fn clip_path(&mut self, path: Option<&Path<'_>>, transform: &Transform, evenodd: bool) {
        let i = self.clip_paths;
        self.clip_paths += 1;
        let region = self.region;
        let area = usize::from(region.w) * usize::from(region.h);
        let masks = core::mem::take(&mut self.masks);
        if let Some(mask) = masks.get_mut(i * area..(i + 1) * area) {
            mask.fill(0);
            if let Some((path, (place, [x0, y0, x1, y1], _))) =
                path.and_then(|p| Some((p, self.path_box(p, transform, None)?)))
            {
                let (rx0, ry0) = (i32::from(region.x), i32::from(region.y));
                let (rx1, ry1) = (rx0 + i32::from(region.w), ry0 + i32::from(region.h));
                let lo = (x0 >> 6).max(rx0);
                let hi = ((x1 >> 6) + 1).min(rx1);
                let rows = ((y0 >> 6).max(ry0), ((y1 >> 6) + 1).min(ry1));
                let width = usize::from(region.w);
                self.strips(
                    path,
                    &place,
                    None,
                    0,
                    (lo, hi),
                    rows,
                    |_, py, left, cells| {
                        let at = (py - ry0) as usize * width + (left - rx0) as usize;
                        let Some(out) = mask.get_mut(at..at + cells.len()) else {
                            return;
                        };
                        let mut sum = 0i32;
                        for (m, c) in out.iter_mut().zip(cells) {
                            sum = sum.wrapping_add(*c);
                            *m = coverage(sum, evenodd) as u8;
                        }
                    },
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
    fn picture<R: Resources>(
        &mut self,
        band: &mut Band<'_>,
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
        self.layers(band, &picture, &drawing, resources);
        self.clip = clip;
        self.clip_paths = paths;
    }

    /// The layers of `picture` as the records they stand for, in order: a
    /// fill or stroke the FILL_PATH, STROKE_PATH or (with a dash index)
    /// STROKE_PATH_DASHED of its path with the drawing's transform; a
    /// group begin and end LAYER_BEGIN (the drawing's bounds, the layer's
    /// alpha, kind 0) and LAYER_END; a clip CLIP_PATH of its path with the
    /// transform, popped by the enclosing group's end or the entry's end.
    fn layers<R: Resources>(
        &mut self,
        band: &mut Band<'_>,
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
                        self.layer_end(band);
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
            self.on_target(band, |me, target, paints| {
                let Some(source) = me.layer_source(&layer, drawing, resources, paints) else {
                    return;
                };
                let p = PathPaint {
                    path,
                    transform: drawing.transform,
                    source: &source,
                    stroke: (layer.mode == MODE_STROKE).then_some((
                        layer.width,
                        layer.join,
                        layer.cap,
                        layer.miter_limit,
                    )),
                    evenodd: layer.mode == MODE_EVENODD,
                    dash,
                };
                me.path(target, &p);
            });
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

    /// Composite row `py` of a path from its cells, which start at column
    /// `lo`. A run of cells that add nothing keeps one coverage, so it is
    /// painted as one span.
    fn path_row(
        &self,
        band: &mut Band<'_>,
        py: i32,
        lo: i32,
        cells: &[i32],
        clip: Reach,
        p: &PathPaint<'_, OPS>,
    ) {
        let hi = lo + cells.len() as i32;
        let bpp = band.bpp();
        let Some((x0, run)) = band.span(py, lo, hi) else {
            return;
        };
        let skip = (x0 - lo) as usize;
        let mut sum = 0i32;
        let mut i = 0usize;
        while i < cells.len() {
            sum = sum.wrapping_add(cells[i]);
            let mut j = i + 1;
            while j < cells.len() && cells[j] == 0 {
                j += 1;
            }
            let c = coverage(sum, p.evenodd);
            if c != 0 && j > skip {
                let from = i.max(skip) - skip;
                self.path_span(
                    run,
                    bpp,
                    [x0 + from as i32, py],
                    from..j - skip,
                    c,
                    clip,
                    p.source,
                );
            }
            i = j;
        }
    }

    /// Paint `span` of `run` at coverage `c` through the clip; `first` is
    /// the device pixel `[x, y]` of the span's first column.
    #[allow(
        clippy::too_many_arguments,
        reason = "one span of one row: every coordinate"
    )]
    fn path_span(
        &self,
        run: &mut [u8],
        bpp: usize,
        first: [i32; 2],
        span: core::ops::Range<usize>,
        c: u32,
        clip: Reach,
        source: &Source<'_, OPS>,
    ) {
        let [x, py] = first;
        let start = span.start;
        let px_of = |at: usize| x + (at - start) as i32;
        let mut at = span.start;
        while at < span.end {
            let px = px_of(at);
            if let Source::Solid(colour) = source {
                if c == 255 && clip.whole(px) {
                    // Whole pixels as far as the clip leaves them whole.
                    let end =
                        (clip.full_hi.saturating_sub(x).max(0) as usize + start).min(span.end);
                    let end = end.max(at + 1);
                    if let Some(out) = run.get_mut(at * bpp..end * bpp) {
                        fill_run(out, *colour, bpp);
                    }
                    at = end;
                    continue;
                }
            }
            let a = if clip.whole(px) {
                c
            } else {
                self.through_clip(px, py, c, false)
            };
            if a != 0 {
                if let Some(out) = run.get_mut(at * bpp..at * bpp + bpp) {
                    source.put(out, px, py, a);
                }
            }
            at += 1;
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
        if self.groups != 0 || m.b != 0 || m.c != 0 || m.a <= 0 || m.d <= 0 {
            return None;
        }
        self.device_rect(dst)
    }

    /// A SURFACE whose input the display shows on a layer under the
    /// picture: `dst` is cleared from the band through the clip and the
    /// state's alpha, with the coverage its pixels would have been drawn
    /// with. Nothing is cleared where no layer can stand (`layer_rect`).
    fn hole(&self, band: &mut Band<'_>, dst: &Rect) {
        let Some([x, y, w, h]) = self.layer_rect(dst) else {
            return;
        };
        let shape = Shape::edges(x, y, x + w, y + h).clipped(&self.clip);
        if !band.premultiplied() || shape.is_empty() {
            return;
        }
        let (first, end) = shape.rows();
        let (first, end) = Self::rows(band, first, end);
        let source = Source::Hole(u32::from(self.alpha));
        let mut reaches = Reaches::of(&shape);
        let mut clips = self.clip_rows(true);
        for py in first..end {
            self.shape_row(band, py, reaches.at(py), clips.row(py), &source, |px| {
                shape.at(px, py)
            });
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
    fn sample(
        &mut self,
        band: &mut Band<'_>,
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
                sx0,
                sy0,
                sw,
                sh,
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
            self.path(band, &p);
            return;
        }
        let Some([dx0, dy0, dw, dh]) = self.device_rect(dst) else {
            return;
        };
        let shape = Shape::edges(dx0, dy0, dx0 + dw, dy0 + dh).clipped(&self.clip);
        self.scale(
            band,
            texels,
            filter,
            [sx0, sy0],
            [sw, sh, dx0, dy0, dw, dh],
            &shape,
            state_alpha,
        );
    }

    /// Draw one layer of a picture shown over placed surfaces into `band`,
    /// as the display that holds `texels`, the layer's input, does
    /// (`video_placement`): `layer.src` scaled onto `layer.dst` by the
    /// PIXMAP rule, over every pixel of `layer.show` whole. A pixel `dst`
    /// covers in part takes the picture's edge, and the corners of `show`
    /// are cut by `layer.radii` as a rounded clip cuts them. The paint state
    /// is lost.
    pub fn draw_layer(&mut self, band: &mut Band<'_>, layer: &Layer, texels: &Texels<'_>) {
        let (src, dst, show) = (&layer.src, &layer.dst, &layer.show);
        let sx0 = u32::from(src.x);
        let sy0 = u32::from(src.y);
        let sx1 = (sx0 + u32::from(src.w)).min(u32::from(texels.width()));
        let sy1 = (sy0 + u32::from(src.h)).min(u32::from(texels.height()));
        if sx0 >= sx1 || sy0 >= sy1 || dst.w <= 0 || dst.h <= 0 {
            return;
        }
        self.begin(*show);
        let shape = self.clip;
        if let Some(slot) = self.clips.first_mut() {
            let corner = |r: u16| [i32::from(r) << 6; 2];
            let [tl, tr, br, bl] = layer.radii;
            *slot = shape.with_radii(&Radii([corner(tl), corner(tr), corner(br), corner(bl)]));
            self.rounded = 1;
        }
        let place = [
            i64::from(sx1 - sx0),
            i64::from(sy1 - sy0),
            i64::from(dst.x),
            i64::from(dst.y),
            i64::from(dst.w),
            i64::from(dst.h),
        ];
        self.scale(band, texels, layer.filter, [sx0, sy0], place, &shape, 255);
    }

    /// The PIXMAP rule under a translation or a scale: `src` at `[sx0,
    /// sy0]` of extent `sw × sh` mapped onto the device rectangle `dx0, dy0,
    /// dw, dh` (fx), through the coverage of `shape`, already inside the
    /// clip rectangle, and the clip.
    #[allow(
        clippy::too_many_arguments,
        reason = "one mapping: the texels, where they go and what of them shows"
    )]
    fn scale(
        &self,
        band: &mut Band<'_>,
        texels: &Texels<'_>,
        filter: u8,
        [sx0, sy0]: [u32; 2],
        [sw, sh, dx0, dy0, dw, dh]: [i64; 6],
        shape: &Shape,
        state_alpha: u32,
    ) {
        if shape.is_empty() {
            return;
        }
        let (first, end) = shape.rows();
        let (first, end) = Self::rows(band, first, end);
        let bilinear = filter != FILTER_NEAREST;
        if OPS & OP_FILTER_AREA != 0 && filter == FILTER_AREA {
            let kx = area_k(sw * PIXEL, dw);
            let ky = area_k(sh * PIXEL, dh);
            if kx > 1 || ky > 1 {
                self.sample_area(
                    band,
                    texels,
                    (first, end),
                    shape,
                    [sx0, sy0],
                    [sw, sh, dx0, dy0, dw, dh],
                    (kx, ky),
                    state_alpha,
                );
                return;
            }
        }
        let bpp = band.bpp();
        // Opaque texels at a whole-number scale: a row covered whole is
        // filled, not sampled.
        let whole = if bpp == BAND_BPP && texels.opaque() && state_alpha == 255 {
            Whole::of([sw, sh, dx0, dy0, dw, dh], bilinear)
        } else {
            None
        };
        let columns = band.columns();
        let mut filled = None;
        let mut reaches = Reaches::of(shape);
        let mut clips = self.clip_rows(true);
        for py in first..end {
            let reach = reaches.at(py);
            let clip = clips.at(py);
            let both = reach.meet(&clip);
            if let Some(whole) = &whole {
                let run = (both.lo.max(columns.0), both.hi.min(columns.1));
                if run.0 < run.1
                    && both.full_lo <= run.0
                    && both.full_hi >= run.1
                    && whole::fill(band, texels, [sx0, sy0], whole, py, run, &mut filled)
                {
                    continue;
                }
            }
            let Some((x0, run)) = band.span(py, both.lo, both.hi) else {
                continue;
            };
            let ny = (i64::from(py) * PIXEL + 32 - dy0) * sh * 256;
            let y = taps(ny.div_by(dh) - 128, sh, sy0, bilinear);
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
                    shape.at(px, py)
                };
                if c != 0 && !clip.whole(px) {
                    c = self.through_clips(px, py, c);
                }
                if c == 0 {
                    continue;
                }
                let value = filtered(texels, taps(s, sw, sx0, bilinear), y);
                sampled(out, scaled(value, state_alpha), c);
            }
        }
    }

    /// PIXMAP or SURFACE by FILTER_AREA under a translation or a scale:
    /// each pixel of `shape` the mean of `kx × ky` bilinear samples at the
    /// device points of [`area_offset`], `src` at `[sx0, sy0]` of extent
    /// `sw × sh` mapped onto the device rectangle `dx0, dy0, dw, dh` (fx).
    #[allow(
        clippy::too_many_arguments,
        reason = "the scale path's geometry, computed once in `sample`, passed whole rather than rebuilt per call"
    )]
    fn sample_area(
        &self,
        band: &mut Band<'_>,
        texels: &Texels<'_>,
        (first, end): (i32, i32),
        shape: &Shape,
        [sx0, sy0]: [u32; 2],
        [sw, sh, dx0, dy0, dw, dh]: [i64; 6],
        (kx, ky): (u32, u32),
        state_alpha: u32,
    ) {
        let bpp = band.bpp();
        let mut reaches = Reaches::of(shape);
        let mut clips = self.clip_rows(true);
        let mut ys = [(0u32, 0u32, 0u32); AREA_SAMPLES_MAX as usize];
        for py in first..end {
            let reach = reaches.at(py);
            let clip = clips.at(py);
            let both = reach.meet(&clip);
            let Some((x0, run)) = band.span(py, both.lo, both.hi) else {
                continue;
            };
            for (j, y) in ys.iter_mut().enumerate().take(ky as usize) {
                let at = i64::from(py) * PIXEL + area_offset(j as u32, ky) - dy0;
                *y = taps((at * sh * 256).div_by(dh) - 128, sh, sy0, true);
            }
            for (i, out) in pixels_mut(run, bpp).enumerate() {
                let px = x0 + i as i32;
                let mut c = if reach.whole(px) {
                    255
                } else {
                    shape.at(px, py)
                };
                if c != 0 && !clip.whole(px) {
                    c = self.through_clips(px, py, c);
                }
                if c == 0 {
                    continue;
                }
                let mut sum = [0u32; 4];
                for xi in 0..kx {
                    let at = i64::from(px) * PIXEL + area_offset(xi, kx) - dx0;
                    let x = taps((at * sw * 256).div_by(dw) - 128, sw, sx0, true);
                    for y in &ys[..ky as usize] {
                        for (acc, v) in sum.iter_mut().zip(filtered(texels, x, *y)) {
                            *acc += v;
                        }
                    }
                }
                sampled(out, scaled(mean(sum, kx * ky), state_alpha), c);
            }
        }
    }

    /// LAYER_END with the band. A group (kind 0) composites its buffer
    /// onto its parent (the band, or the enclosing group's buffer) with
    /// coverage `k = div255(div255(alpha × alpha_at_begin) ×
    /// clip_at_begin)` per pixel, the sampled rule, then `k = div255(k ×
    /// mask)` when a mask group came before it, whose mask it then
    /// releases. A mask group reduces its buffer into its mask slot: kind
    /// 1 `mask = a`, kind 2 `mask = (54 r + 183 g + 19 b + 128) >> 8` on
    /// the premultiplied channels, 0 outside its extent. Then the state is
    /// restored.
    fn layer_end(&mut self, band: &mut Band<'_>) {
        let level = self.groups.checked_sub(1);
        let Some(group) = self.layer_end_state() else {
            return;
        };
        let Some(level) = level else {
            return;
        };
        if OPS & OP_FILTER != 0 && group.kind == LAYER_FILTER {
            self.filter_end(band, level, group);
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
                let mask_of = |slot: u8| {
                    let masks = &*masks;
                    move |px: i32, py: i32| Self::slot_at(masks, region, usize::from(slot), px, py)
                };
                let mask = group.mask.map(mask_of);
                let mask = mask.as_ref().map(|m| m as &dyn Fn(i32, i32) -> u32);
                match parent {
                    Some(mut parent) => {
                        self.composite(&source, &mut parent, part, group.alpha, mask);
                    }
                    None if level == 0 => self.composite(&source, band, part, group.alpha, mask),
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
    fn filter_end(&mut self, band: &mut Band<'_>, level: usize, group: Group) {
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
                match parent {
                    Some(mut parent) => {
                        self.composite(&result, &mut parent, shown, group.alpha, None)
                    }
                    None if level == 0 => self.composite(&result, band, shown, group.alpha, None),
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
    fn dashed<R: Resources>(
        &mut self,
        target: &mut Band<'_>,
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
    fn shadow_rrect(
        &self,
        band: &mut Band<'_>,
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
        let (c0, c1) = self.clip.rows();
        let (first, end) = Self::rows(band, first.max(c0), end.min(c1));
        if self.under_matrix() {
            let Some((inverse, aa)) = self.shadow_map() else {
                return;
            };
            let b = self.shadow_mapped_box(&blurred, &within, sigma, inset);
            let (lo, hi) = b.columns();
            let blur = sigma.max(aa);
            self.shadow_rows_mapped(band, (first, end), (lo, hi), source, |px, py| {
                let (u, v) = inverse.at(px, py);
                let outer = shadow_at(&blurred, blur, u, v);
                if inset {
                    let rim = shadow_at(&within, aa, u, v);
                    div255(rim * (255 - outer))
                } else {
                    outer
                }
            });
            return;
        }
        let widen = (4 * sigma.max(0) + 63) / 64;
        let (lo, hi) = if inset {
            within.columns()
        } else {
            let (lo, hi) = blurred.columns();
            (lo.saturating_sub(widen), hi.saturating_add(widen))
        };
        let bpp = band.bpp();
        let mut clips = self.clip_rows(false);
        for py in first..end {
            let clip = clips.at(py);
            let Some((x0, run)) = band.span(py, lo.max(clip.lo), hi.min(clip.hi)) else {
                continue;
            };
            for (i, out) in pixels_mut(run, bpp).enumerate() {
                let px = x0 + i as i32;
                let c = if inset {
                    let rim = within.at(px, py);
                    if rim == 0 {
                        continue;
                    }
                    div255(rim * (255 - shadow(&blurred, sigma, px, py)))
                } else {
                    shadow(&blurred, sigma, px, py)
                };
                if c == 0 {
                    continue;
                }
                let c = if clip.whole(px) {
                    c
                } else {
                    self.through_clip(px, py, c, false)
                };
                source.put(out, px, py, c);
            }
        }
    }

    /// Paint rows `first..end`, columns `lo..hi`, of a SHADOW_RRECT under a
    /// matrix with `cover`'s coverage per pixel, through the clip, by the
    /// solid rule.
    fn shadow_rows_mapped(
        &self,
        band: &mut Band<'_>,
        (first, end): (i32, i32),
        (lo, hi): (i32, i32),
        source: &Source<'_, OPS>,
        cover: impl Fn(i32, i32) -> u32,
    ) {
        let bpp = band.bpp();
        let mut clips = self.clip_rows(false);
        for py in first..end {
            let clip = clips.at(py);
            let Some((x0, run)) = band.span(py, lo.max(clip.lo), hi.min(clip.hi)) else {
                continue;
            };
            for (i, out) in pixels_mut(run, bpp).enumerate() {
                let px = x0 + i as i32;
                let c = cover(px, py);
                if c == 0 {
                    continue;
                }
                let c = if clip.whole(px) {
                    c
                } else {
                    self.through_clip(px, py, c, false)
                };
                source.put(out, px, py, c);
            }
        }
    }

    /// Composite `source` (a group's buffer) over `part` onto `target` with
    /// the group's `alpha`, the state's alpha and clip (the state at its
    /// LAYER_BEGIN, restored), and `mask` where one applies.
    fn composite(
        &self,
        source: &Band<'_>,
        target: &mut Band<'_>,
        part: PRect,
        alpha: u8,
        mask: Option<&dyn Fn(i32, i32) -> u32>,
    ) {
        let k0 = div255(u32::from(alpha) * u32::from(self.alpha));
        if k0 == 0 {
            return;
        }
        let (x0, y0) = (i32::from(part.x), i32::from(part.y));
        let (x1, y1) = (x0 + i32::from(part.w), y0 + i32::from(part.h));
        let skip = usize::try_from(x0 - source.columns().0).unwrap_or(0) * GROUP_BPP;
        for py in y0..y1 {
            let Some(row) = source.row(py).and_then(|r| r.get(skip..)) else {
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
                let mut k = div255(k0 * self.through_clip(px, py, 255, false));
                if let Some(mask) = mask {
                    k = div255(k * mask(px, py));
                }
                if k == 0 {
                    continue;
                }
                let Some(out) = target.pixel(px, py) else {
                    continue;
                };
                let v = [
                    u32::from(gp[0]),
                    u32::from(gp[1]),
                    u32::from(gp[2]),
                    u32::from(gp[3]),
                ];
                sampled(out, v, k);
            }
        }
    }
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
