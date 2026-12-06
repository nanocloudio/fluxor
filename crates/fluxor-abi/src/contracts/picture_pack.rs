// Contract: picture_pack — pictures made of painted paths, read in place.
//
// Layer: contracts (public, stable).
//
// A picture is a view box and an ordered list of layers, each a path and a
// paint, filled by a rule or stroked: an icon, or a colour glyph. A pack
// holds many pictures over one table of shared paths, so a glyph's layers
// and an icon's outline are stored once. Any `VideoDraw` producer draws a
// picture by naming the pack (`RES_REF` kind `PICTURE_PACK`) and an entry
// (`PICTURE`): the paint travels with the outlines, so no producer keeps a
// lowering of its own.
//
// LAYOUT. Little-endian. A 16-byte header, then a section directory sorted by
// tag, then the sections, each 4-byte aligned:
//
//   header   ["PPK1"][0 u8][flags u8][sections u16][entries u32][0 u32]
//   dir      [tag u32][offset u32][len u32] × sections   (offsets from 0)
//
// Sections (tags are four ASCII bytes, read big-endian into the u32):
//
//   path  a path pack body, byte for byte as `video_draw` PATHS lays one
//         out: [count u32][offset u32 × count] then the paths, each
//         `PATH_FX` and held to the same validity rules.
//   dash  optional: [count u32][offset u32 × count] then `count` dash
//         records, offsets from the section's start, the first at
//         4 + 4 × count, each [offset fx][count u16][0 u16]
//         [length fx × count] under the rules of `video_draw` DASHES.
//   ents  [entries u32][offset u32 × entries] then each entry, offsets from
//         the section's start, the first at 4 + 4 × entries, each entry
//         running to the next: [view box rect 16][layers u16][0 u16] then
//         `layers` × LAYER bytes:
//           [path u32][mode u8][paint u8][join u8][cap u8][colour 4]
//           [width fx][miter_limit u16][dash u16][paint_ref u32]
//   grad  optional: [count u32][offset u32 × count] then `count` gradient
//         records, offsets from the section's start, the first at
//         4 + 4 × count, each byte for byte the PAINT payload of
//         `video_draw` PAINTS (kind, extend, flags, stops, transform,
//         geometry, stops) of kind linear, radial or sweep (no pattern: a
//         pack holds no pixmaps); a stop of kind STOP_PALETTE is allowed.
//   name  build time only: [count u32] then [entry u32][len u16][name
//         utf-8] each, sorted by name bytes, no two alike; zero bytes pad
//         the section to 4.
//   pals  optional: [palettes u16][entries u16][flags u16 × palettes]
//         [colour 4 × entries × palettes], zero bytes padding to 4; at
//         least one palette of at least one entry; `flags` bit 0 usable
//         with a light background, bit 1 with a dark one (CPAL v1), other
//         bits zero.
//   srcd  optional: the SHA-256 of the source the pack was made from.
//
// Readers skip sections whose tags they do not know.
//
// LAYERS. `path` is a 0-based index into the `path` section. `mode` is
// MODE_NONZERO or MODE_EVENODD (a fill by that rule), MODE_STROKE, or one
// of the group and clip modes below. `join`, `cap`, `width` and
// `miter_limit` mean what STROKE_PATH's do and are zero for a fill. `dash`
// is 0, or on a stroke layer a 1-based index into the `dash` section: the
// layer is drawn as STROKE_PATH_DASHED with those lengths. `paint`:
//
//   0 PAINT_SOLID          `colour`; paint_ref 0
//   1 PAINT_CURRENT        the colour the drawing record names, or the
//                          current colour under its flag; `colour` zero
//   2 PAINT_LINEAR         `colour` zero; paint_ref the offset, from the
//   3 PAINT_RADIAL         `grad` section's start, of one of its records,
//   4 PAINT_SWEEP          whose kind is the paint's (2 → 0, 3 → 1, 4 → 2)
//   5 PAINT_CURRENT_ALPHA  [0, 0, 0, α]: the current colour with alpha α;
//                          paint_ref 0 (colour arithmetic, needs no op)
//   6 PAINT_PALETTE        [entry lo][entry hi][0][α]: entry of the
//                          selected palette (PALETTE in the stream), alpha
//                          div255(entry.a × α); paint_ref 0
//
// A pack with paint 6 or a palette stop has `pals`, and every entry index
// is below its `entries`.
//
// GROUPS AND CLIPS. Modes 3–5 nest a picture's layers as the stream's
// LAYER_BEGIN/LAYER_END and CLIP_PATH do:
//
//   3 MODE_GROUP_BEGIN  `colour.a` the group alpha; `path` 0, `paint` 0,
//                       the rest zero; the group's bounds are the entry's
//                       view box
//   4 MODE_GROUP_END    every field zero
//   5 MODE_CLIP         `path`, the rule in `join` (RULE_*), the rest zero;
//                       popped at the enclosing MODE_GROUP_END or at the
//                       entry's end
//
// A group begun without its end in the entry, an end without a begin, a
// group nested past 255 or more than 255 clips live at once are refused.
// PICTURE draws modes 3 and 4 as LAYER_BEGIN (view box, alpha, kind 0) and
// LAYER_END, and mode 5 as CLIP_PATH with the picture's transform; a
// picture glyph the same, with the view box through the glyph's transform
// as the bounds.
//
// FLAGS. Each bit says a feature is used, and needs the consumer's op at
// RES_REF: bit 0 FLAG_STROKES (a stroke layer; `stroke_path`), bit 1
// FLAG_GRADIENTS (paint 2 or 3; `gradient_linear` for 2 and
// `gradient_radial` for 3 — `Summary::gradients` says which kinds), bit 2
// FLAG_SWEEPS (paint 4; `gradient_sweep`), bit 3 FLAG_GROUPS (mode 3;
// `layer`, and `Summary::depth` within `layer_depth`), bit 4 FLAG_CLIPS
// (mode 5; `clip_path`, and `Summary::clips` within `clip_paths`), bit 5
// FLAG_DASHES (a dash index; `dash`), bit 6 FLAG_PALETTES (paint 6 or a
// palette stop; `palette`). The flags agree with the layers; bit 7 is
// zero. A consumer refuses at RES_REF a pack whose flags need an operation
// it lacks, before anything draws.
//
// VIEW BOX. `x`, `y`, `w`, `h` in the paths' coordinates (fx); `w` and `h`
// are above zero, and every corner lies within ±PATH_COORD_MAX. A drawing
// record maps it onto its destination (`video_draw` PICTURES).
//
// LIMITS. At most 65,535 layers in an entry and ENTRIES_MAX entries in a
// pack. Each path is bound by the consumer's `path_commands` and
// `path_edges`, as a FILL_PATH path is: `Summary` states the largest.
//
// NAMES. `name` maps what a build resolves (an SVG `<symbol id>`, a file
// stem) to entry indices. A drawing consumer never reads it, and a packer
// may drop it for flash: at run time an entry is named by its index.
//
// A pack breaking any rule here is refused whole (`Pack::parse`), never
// drawn in part.

use super::glyph_pack::tag;
use super::video_draw::path::{self, Path};
use super::video_draw::{
    self as vd, Colour, Paint, Rect, CAP_SQUARE, JOIN_BEVEL, MITER_MAX, MITER_MIN, PATH_COORD_MAX,
    RULE_EVENODD, STROKE_WIDTH_MAX,
};
use crate::wire::le;

/// The first four bytes of every pack.
pub const MAGIC: [u8; 4] = *b"PPK1";

pub const HEADER: usize = 16;
pub const DIR_ENTRY: usize = 12;
/// Bytes of an entry before its layers.
pub const ENTRY_HEADER: usize = 20;
/// Bytes of one layer.
pub const LAYER: usize = 24;
/// The most entries a pack holds.
pub const ENTRIES_MAX: u32 = 1 << 20;

/// Header offsets.
pub const OFF_VERSION: usize = 4;
pub const OFF_FLAGS: usize = 5;
pub const OFF_SECTIONS: usize = 6;
pub const OFF_ENTRIES: usize = 8;
pub const OFF_RESERVED: usize = 12;

/// Offsets in an entry.
pub const ENTRY_VIEW_BOX: usize = 0;
pub const ENTRY_LAYERS: usize = 16;
pub const ENTRY_RESERVED: usize = 18;

/// Offsets in a layer.
pub const LAYER_PATH: usize = 0;
pub const LAYER_MODE: usize = 4;
pub const LAYER_PAINT: usize = 5;
pub const LAYER_JOIN: usize = 6;
pub const LAYER_CAP: usize = 7;
pub const LAYER_COLOUR: usize = 8;
pub const LAYER_WIDTH: usize = 12;
pub const LAYER_MITER: usize = 16;
pub const LAYER_DASH: usize = 18;
pub const LAYER_PAINT_REF: usize = 20;

/// Offsets in the `pals` section.
pub const PALS_PALETTES: usize = 0;
pub const PALS_ENTRIES: usize = 2;
pub const PALS_FLAGS: usize = 4;
/// Palette flags (CPAL v1).
pub const PALETTE_LIGHT: u16 = 1 << 0;
pub const PALETTE_DARK: u16 = 1 << 1;
/// The deepest group nesting, and the most clips live at once, a pack may
/// hold: what a consumer's facts can count.
pub const GROUP_DEPTH_MAX: usize = u8::MAX as usize;

/// Bytes of a `name` record before its name.
pub const NAME_RECORD: usize = 6;

pub const TAG_DASHES: u32 = tag(b"dash");
pub const TAG_ENTRIES: u32 = tag(b"ents");
pub const TAG_GRADIENTS: u32 = tag(b"grad");
pub const TAG_NAMES: u32 = tag(b"name");
pub const TAG_PALETTES: u32 = tag(b"pals");
pub const TAG_PATHS: u32 = tag(b"path");
pub const TAG_SOURCE_DIGEST: u32 = tag(b"srcd");

/// Flags.
pub const FLAG_STROKES: u8 = 1 << 0;
pub const FLAG_GRADIENTS: u8 = 1 << 1;
pub const FLAG_SWEEPS: u8 = 1 << 2;
pub const FLAG_GROUPS: u8 = 1 << 3;
pub const FLAG_CLIPS: u8 = 1 << 4;
pub const FLAG_DASHES: u8 = 1 << 5;
pub const FLAG_PALETTES: u8 = 1 << 6;
/// Every allocated flag.
pub const FLAGS_ALL: u8 = FLAG_STROKES
    | FLAG_GRADIENTS
    | FLAG_SWEEPS
    | FLAG_GROUPS
    | FLAG_CLIPS
    | FLAG_DASHES
    | FLAG_PALETTES;

/// Layer modes.
pub const MODE_NONZERO: u8 = 0;
pub const MODE_EVENODD: u8 = 1;
pub const MODE_STROKE: u8 = 2;
pub const MODE_GROUP_BEGIN: u8 = 3;
pub const MODE_GROUP_END: u8 = 4;
pub const MODE_CLIP: u8 = 5;

/// Layer paints.
pub const PAINT_SOLID: u8 = 0;
pub const PAINT_CURRENT: u8 = 1;
pub const PAINT_LINEAR: u8 = 2;
pub const PAINT_RADIAL: u8 = 3;
pub const PAINT_SWEEP: u8 = 4;
pub const PAINT_CURRENT_ALPHA: u8 = 5;
pub const PAINT_PALETTE: u8 = 6;

/// The `video_draw` PAINT kind a gradient paint's `grad` record has.
pub const fn gradient_kind(paint: u8) -> Option<u8> {
    match paint {
        PAINT_LINEAR => Some(vd::PAINT_LINEAR),
        PAINT_RADIAL => Some(vd::PAINT_RADIAL),
        PAINT_SWEEP => Some(vd::PAINT_SWEEP),
        _ => None,
    }
}

/// Why a pack is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The first four bytes are not MAGIC.
    Magic,
    /// A header shorter than HEADER, a non-zero reserved byte, or entries
    /// past ENTRIES_MAX.
    Header,
    /// A directory past the pack; tags not strictly increasing; a section
    /// unaligned, over the header or directory, or past the pack.
    Directory,
    /// No `path` or no `ents` section.
    Missing,
    /// A `path` section whose table does not tile it, or holding a path
    /// `video_draw` PATHS refuses.
    Path,
    /// An `ents` section whose count is not the header's or whose table
    /// does not tile it; an entry whose length is not its layers'; a view
    /// box empty or past PATH_COORD_MAX; a non-zero reserved field.
    Entry,
    /// A layer's path past the `path` section.
    PathIndex,
    /// A mode above MODE_CLIP.
    Mode,
    /// A paint above PAINT_PALETTE.
    Paint,
    /// A layer field outside its values: stroke fields on a fill; a join,
    /// cap, width or miter limit STROKE_PATH refuses; a colour under
    /// PAINT_CURRENT, rgb under PAINT_CURRENT_ALPHA; a `paint_ref` on a
    /// paint that takes none; a group or clip layer's field that is not
    /// zero, a clip rule above RULE_EVENODD; a dash index on a fill.
    Layer,
    /// A `grad` section whose table does not tile it or holding a record
    /// `video_draw::parse_paint` refuses or of pattern kind; a gradient
    /// layer whose `paint_ref` is not a record's offset or names a record
    /// of another kind.
    Gradient,
    /// A `dash` section whose table does not tile it or holding a record
    /// `video_draw::parse_dashes` refuses; a dash index past the section.
    Dash,
    /// A `pals` section malformed (no palette, no entry, a flag bit above
    /// PALETTE_DARK, bytes that are not its table plus up to three zero
    /// bytes); a palette paint or stop with no `pals`, or an entry index at
    /// or past `entries`.
    Palette,
    /// A MODE_GROUP_BEGIN without its MODE_GROUP_END in the entry, an end
    /// without a begin, or nesting past GROUP_DEPTH_MAX.
    Group,
    /// More than GROUP_DEPTH_MAX clips live at once.
    Clip,
    /// A `name` section whose records do not fit, are not strictly sorted,
    /// name an entry past the pack, or are followed by anything but up to
    /// three zero bytes.
    Names,
    /// Flags that do not agree with the layers, or a reserved bit set.
    Flags,
    /// A `srcd` section that is not 32 bytes.
    SourceDigest,
}

/// What a consumer checks a pack against before it draws from it: the
/// pack's entries and flags, the most commands and flattened segments
/// (`edges`) of any one of its paths, the deepest group nesting of any
/// entry, the most clip layers live at once in any entry, the most stops
/// of any gradient, and the `video_draw` PAINT kinds its gradients use (a
/// bit per kind).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Summary {
    pub entries: u32,
    pub flags: u8,
    pub commands: u32,
    pub edges: u32,
    pub depth: u8,
    pub clips: u8,
    pub stops: u8,
    pub gradients: u8,
}

/// One layer: a path and its paint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layer {
    /// Index into the `path` section.
    pub path: u32,
    /// `MODE_*`.
    pub mode: u8,
    /// `PAINT_*`.
    pub paint: u8,
    /// `video_draw::JOIN_*`; a clip layer's `RULE_*`; 0 for a fill.
    pub join: u8,
    /// `video_draw::CAP_*`; 0 for a fill.
    pub cap: u8,
    /// Zero under PAINT_CURRENT; the alpha alone under PAINT_CURRENT_ALPHA
    /// and a group begin; the entry and alpha under PAINT_PALETTE.
    pub colour: Colour,
    /// fx in the path's coordinates; 0 for a fill.
    pub width: i32,
    /// 8.8 fixed point; 0 for a fill.
    pub miter_limit: u16,
    /// 0, or a 1-based index into the `dash` section on a stroke.
    pub dash: u16,
    /// A gradient record's offset in the `grad` section; 0 otherwise.
    pub paint_ref: u32,
}

/// Every field zero.
const ZERO_LAYER: Layer = Layer {
    path: 0,
    mode: 0,
    paint: 0,
    join: 0,
    cap: 0,
    colour: [0; 4],
    width: 0,
    miter_limit: 0,
    dash: 0,
    paint_ref: 0,
};

impl Layer {
    /// Path `path` filled by `mode` (MODE_NONZERO or MODE_EVENODD) in
    /// `colour`.
    pub const fn fill(path: u32, mode: u8, colour: Colour) -> Layer {
        Layer {
            path,
            mode,
            colour,
            ..ZERO_LAYER
        }
    }

    /// Path `path` stroked in `colour`.
    pub const fn stroke(
        path: u32,
        colour: Colour,
        width: i32,
        join: u8,
        cap: u8,
        miter_limit: u16,
    ) -> Layer {
        Layer {
            path,
            mode: MODE_STROKE,
            join,
            cap,
            colour,
            width,
            miter_limit,
            ..ZERO_LAYER
        }
    }

    /// This layer painted in the colour the drawing record names.
    pub const fn current(mut self) -> Layer {
        self.paint = PAINT_CURRENT;
        self.colour = [0; 4];
        self
    }

    /// This layer painted in the current colour with alpha `alpha`.
    pub const fn current_alpha(mut self, alpha: u8) -> Layer {
        self.paint = PAINT_CURRENT_ALPHA;
        self.colour = [0, 0, 0, alpha];
        self
    }

    /// This layer painted with the gradient record at `paint_ref` of the
    /// `grad` section, of `video_draw` kind `kind` (PAINT_LINEAR, PAINT_RADIAL
    /// or PAINT_SWEEP; `gradient_offset` gives a record's offset).
    pub const fn gradient(mut self, kind: u8, paint_ref: u32) -> Layer {
        self.paint = match kind {
            vd::PAINT_LINEAR => PAINT_LINEAR,
            vd::PAINT_RADIAL => PAINT_RADIAL,
            _ => PAINT_SWEEP,
        };
        self.colour = [0; 4];
        self.paint_ref = paint_ref;
        self
    }

    /// This layer painted in palette entry `entry` with alpha `alpha`.
    pub const fn palette(mut self, entry: u16, alpha: u8) -> Layer {
        let e = entry.to_le_bytes();
        self.paint = PAINT_PALETTE;
        self.colour = [e[0], e[1], 0, alpha];
        self
    }

    /// This stroke cut by dash record `index` (from 1) of the `dash`
    /// section.
    pub const fn dashed(mut self, index: u16) -> Layer {
        self.dash = index;
        self
    }

    /// A group of alpha `alpha` begins; its bounds are the entry's view
    /// box.
    pub const fn group_begin(alpha: u8) -> Layer {
        Layer {
            mode: MODE_GROUP_BEGIN,
            colour: [0, 0, 0, alpha],
            ..ZERO_LAYER
        }
    }

    /// The innermost group ends.
    pub const fn group_end() -> Layer {
        Layer {
            mode: MODE_GROUP_END,
            ..ZERO_LAYER
        }
    }

    /// Path `path` clips the layers after it, by `rule` (RULE_*), until the
    /// enclosing group or the entry ends.
    pub const fn clip(path: u32, rule: u8) -> Layer {
        Layer {
            path,
            mode: MODE_CLIP,
            join: rule,
            ..ZERO_LAYER
        }
    }

    /// The palette entry a PAINT_PALETTE layer names.
    pub const fn palette_entry(&self) -> u16 {
        u16::from_le_bytes([self.colour[0], self.colour[1]])
    }

    fn read(b: &[u8]) -> Option<Layer> {
        let colour = b.get(LAYER_COLOUR..LAYER_COLOUR + 4)?;
        Some(Layer {
            path: le::u32_at(b, LAYER_PATH)?,
            mode: *b.get(LAYER_MODE)?,
            paint: *b.get(LAYER_PAINT)?,
            join: *b.get(LAYER_JOIN)?,
            cap: *b.get(LAYER_CAP)?,
            colour: [colour[0], colour[1], colour[2], colour[3]],
            width: le::i32_at(b, LAYER_WIDTH)?,
            miter_limit: le::u16_at(b, LAYER_MITER)?,
            dash: le::u16_at(b, LAYER_DASH)?,
            paint_ref: le::u32_at(b, LAYER_PAINT_REF)?,
        })
    }

    /// Every rule of a layer, against a `path` section of `paths` paths
    /// and the pack's tables.
    fn check(b: &[u8], paths: u32, t: &Tables<'_>) -> Result<Layer, Refusal> {
        let l = Layer::read(b).ok_or(Refusal::Layer)?;
        if l.mode > MODE_CLIP {
            return Err(Refusal::Mode);
        }
        if l.paint > PAINT_PALETTE {
            return Err(Refusal::Paint);
        }
        let rgb = l.colour[0] | l.colour[1] | l.colour[2];
        match l.mode {
            MODE_GROUP_BEGIN => {
                let zero = Layer {
                    colour: [0, 0, 0, l.colour[3]],
                    mode: MODE_GROUP_BEGIN,
                    ..ZERO_LAYER
                };
                if l != zero {
                    return Err(Refusal::Layer);
                }
                return Ok(l);
            }
            MODE_GROUP_END => {
                if l != Layer::group_end() {
                    return Err(Refusal::Layer);
                }
                return Ok(l);
            }
            MODE_CLIP => {
                if l.path >= paths {
                    return Err(Refusal::PathIndex);
                }
                if l.join > RULE_EVENODD || l != Layer::clip(l.path, l.join) {
                    return Err(Refusal::Layer);
                }
                return Ok(l);
            }
            _ => {}
        }
        if l.path >= paths {
            return Err(Refusal::PathIndex);
        }
        let fields = if l.mode == MODE_STROKE {
            l.join > JOIN_BEVEL
                || l.cap > CAP_SQUARE
                || !(0..=STROKE_WIDTH_MAX).contains(&l.width)
                || !(MITER_MIN..=MITER_MAX).contains(&l.miter_limit)
        } else {
            l.join != 0 || l.cap != 0 || l.width != 0 || l.miter_limit != 0 || l.dash != 0
        };
        if fields {
            return Err(Refusal::Layer);
        }
        if l.dash != 0 && u32::from(l.dash) > t.dashes {
            return Err(Refusal::Dash);
        }
        let takes_ref = gradient_kind(l.paint).is_some();
        if !takes_ref && l.paint_ref != 0 {
            return Err(Refusal::Layer);
        }
        match l.paint {
            PAINT_SOLID => {}
            PAINT_CURRENT => {
                if l.colour != [0; 4] {
                    return Err(Refusal::Layer);
                }
            }
            PAINT_CURRENT_ALPHA => {
                if rgb != 0 {
                    return Err(Refusal::Layer);
                }
            }
            PAINT_PALETTE => {
                if l.colour[2] != 0 {
                    return Err(Refusal::Layer);
                }
                if t.palette_entries.is_none_or(|n| l.palette_entry() >= n) {
                    return Err(Refusal::Palette);
                }
            }
            _ => {
                if l.colour != [0; 4] {
                    return Err(Refusal::Layer);
                }
                let kind = gradient_kind(l.paint).unwrap_or(0);
                if gradient_record(t.grad, l.paint_ref)
                    .is_none_or(|r| r[vd::off::PAINT_KIND] != kind)
                {
                    return Err(Refusal::Gradient);
                }
            }
        }
        Ok(l)
    }

    fn put(&self, out: &mut [u8]) {
        le::put_u32(out, LAYER_PATH, self.path);
        out[LAYER_MODE] = self.mode;
        out[LAYER_PAINT] = self.paint;
        out[LAYER_JOIN] = self.join;
        out[LAYER_CAP] = self.cap;
        out[LAYER_COLOUR..LAYER_COLOUR + 4].copy_from_slice(&self.colour);
        le::put_u32(out, LAYER_WIDTH, self.width as u32);
        le::put_u16(out, LAYER_MITER, self.miter_limit);
        le::put_u16(out, LAYER_DASH, self.dash);
        le::put_u32(out, LAYER_PAINT_REF, self.paint_ref);
    }
}

/// The tables a layer is checked against.
struct Tables<'a> {
    /// The `grad` section, if any.
    grad: Option<&'a [u8]>,
    /// Records in the `dash` section.
    dashes: u32,
    /// Entries a palette has, when there is a `pals` section.
    palette_entries: Option<u16>,
}

/// Record `i` of a `[count u32][offset u32 × count]` table section: its
/// bytes, from its offset to the next or the section's end. `None` when
/// the table does not hold it or the offsets do not increase through it.
fn table_record(section: &[u8], i: usize) -> Option<&[u8]> {
    let count = le::u32_at(section, 0)? as usize;
    if i >= count {
        return None;
    }
    let table = count.checked_mul(4)?.checked_add(4)?;
    if table > section.len() {
        return None;
    }
    let offset = |k: usize| le::read_u32(section, 4 + 4 * k) as usize;
    let start = offset(i);
    let end = if i + 1 < count {
        offset(i + 1)
    } else {
        section.len()
    };
    let floor = if i == 0 { table } else { offset(i - 1) };
    if (i == 0 && start != table) || start <= floor && i != 0 || start > end || end > section.len()
    {
        return None;
    }
    section.get(start..end)
}

/// The gradient record at `paint_ref` of the `grad` section, when that is
/// one of its table's offsets.
fn gradient_record(grad: Option<&[u8]>, paint_ref: u32) -> Option<&[u8]> {
    let s = grad?;
    let count = le::u32_at(s, 0)? as usize;
    (0..count)
        .find(|&i| le::u32_at(s, 4 + 4 * i) == Some(paint_ref))
        .and_then(|i| table_record(s, i))
}

fn rect_at(b: &[u8], at: usize) -> Option<Rect> {
    Some(Rect {
        x: le::i32_at(b, at)?,
        y: le::i32_at(b, at + 4)?,
        w: le::i32_at(b, at + 8)?,
        h: le::i32_at(b, at + 12)?,
    })
}

/// Whether `a` sorts strictly before `b`, byte by byte.
fn before(a: &[u8], b: &[u8]) -> bool {
    let mut i = 0;
    while i < a.len() && i < b.len() {
        if a[i] != b[i] {
            return a[i] < b[i];
        }
        i += 1;
    }
    a.len() < b.len()
}

/// Whether `a` and `b` hold the same bytes.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && !before(a, b) && !before(b, a)
}

/// One picture: its view box and its layers, read in place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry<'a> {
    pub view_box: Rect,
    layers: &'a [u8],
}

impl<'a> Entry<'a> {
    /// Layers in the picture.
    pub fn layers(&self) -> usize {
        self.layers.len() / LAYER
    }

    /// Layer `i`, in drawing order.
    pub fn layer(&self, i: usize) -> Option<Layer> {
        Layer::read(self.layers.get(i * LAYER..(i + 1) * LAYER)?)
    }

    /// The layers, in drawing order.
    pub fn iter(&self) -> impl Iterator<Item = Layer> + 'a {
        self.layers.chunks_exact(LAYER).filter_map(Layer::read)
    }
}

/// A pack read in place.
#[derive(Clone, Copy, Debug)]
pub struct Pack<'a> {
    bytes: &'a [u8],
    pub flags: u8,
    entries: u32,
    sections: u16,
    paths: &'a [u8],
    ents: &'a [u8],
    summary: Summary,
}

/// What `check_entries` found across every entry.
#[derive(Clone, Copy, Default)]
struct Found {
    flags: u8,
    depth: u8,
    clips: u8,
}

impl<'a> Pack<'a> {
    /// The header, the directory and the two sections a drawing needs,
    /// located; nothing inside them checked.
    fn frame(bytes: &'a [u8]) -> Result<Pack<'a>, Refusal> {
        if bytes.get(..4) != Some(&MAGIC[..]) {
            return Err(Refusal::Magic);
        }
        if bytes.len() < HEADER || bytes[OFF_VERSION] != 0 || le::read_u32(bytes, OFF_RESERVED) != 0
        {
            return Err(Refusal::Header);
        }
        let entries = le::read_u32(bytes, OFF_ENTRIES);
        if entries > ENTRIES_MAX {
            return Err(Refusal::Header);
        }
        let sections = le::read_u16(bytes, OFF_SECTIONS);
        let dir_end = HEADER + usize::from(sections) * DIR_ENTRY;
        if dir_end > bytes.len() {
            return Err(Refusal::Directory);
        }
        let mut last = None;
        for i in 0..usize::from(sections) {
            let at = HEADER + i * DIR_ENTRY;
            let t = le::read_u32(bytes, at);
            let off = le::read_u32(bytes, at + 4) as usize;
            let len = le::read_u32(bytes, at + 8) as usize;
            if last.is_some_and(|l| t <= l)
                || !off.is_multiple_of(4)
                || off < dir_end
                || off.checked_add(len).is_none_or(|end| end > bytes.len())
            {
                return Err(Refusal::Directory);
            }
            last = Some(t);
        }
        let mut p = Pack {
            bytes,
            flags: bytes[OFF_FLAGS],
            entries,
            sections,
            paths: &[],
            ents: &[],
            summary: Summary {
                entries,
                flags: bytes[OFF_FLAGS],
                ..Summary::default()
            },
        };
        p.paths = p.section(TAG_PATHS).ok_or(Refusal::Missing)?;
        p.ents = p.section(TAG_ENTRIES).ok_or(Refusal::Missing)?;
        Ok(p)
    }

    /// Check every rule of the contract: the header, the directory, every
    /// path, gradient, dash record and palette, every entry and layer, the
    /// flags against the layers, the names and the source digest. What a
    /// consumer runs once, when it would make the pack usable.
    pub fn parse(bytes: &'a [u8]) -> Result<Pack<'a>, Refusal> {
        let mut p = Pack::frame(bytes)?;
        let paths = p.check_paths()?;
        let (palette_stops, kinds) = match p.section(TAG_GRADIENTS) {
            Some(g) => p.check_gradients(g)?,
            None => (false, 0),
        };
        p.summary.gradients = kinds;
        let dashes = match p.section(TAG_DASHES) {
            Some(d) => Pack::check_dashes(d)?,
            None => 0,
        };
        let palette_entries = match p.section(TAG_PALETTES) {
            Some(s) => Some(Pack::check_palettes(s)?),
            None => None,
        };
        if palette_stops && palette_entries.is_none() {
            return Err(Refusal::Palette);
        }
        let tables = Tables {
            grad: p.section(TAG_GRADIENTS),
            dashes,
            palette_entries,
        };
        let found = p.check_entries(paths, &tables)?;
        let mut flags = found.flags;
        if palette_stops {
            flags |= FLAG_PALETTES;
        }
        if p.flags != flags {
            return Err(Refusal::Flags);
        }
        p.summary.depth = found.depth;
        p.summary.clips = found.clips;
        if let Some(names) = p.section(TAG_NAMES) {
            p.check_names(names)?;
        }
        if p.section(TAG_SOURCE_DIGEST).is_some_and(|d| d.len() != 32) {
            return Err(Refusal::SourceDigest);
        }
        Ok(p)
    }

    /// The header and directory only, for drawing from a pack `parse` has
    /// passed. `None` when they are malformed. `summary` answers zero
    /// commands, edges, depth, clips and stops for a pack read this way.
    pub fn read(bytes: &'a [u8]) -> Option<Pack<'a>> {
        Pack::frame(bytes).ok()
    }

    /// The `path` section's table and every path in it: the number of
    /// paths. Records the most commands and edges of any one.
    fn check_paths(&mut self) -> Result<u32, Refusal> {
        let s = self.paths;
        let count = le::u32_at(s, 0).ok_or(Refusal::Path)?;
        let table = (count as usize)
            .checked_mul(4)
            .and_then(|t| t.checked_add(4))
            .ok_or(Refusal::Path)?;
        if table > s.len() || (count == 0 && s.len() != table) {
            return Err(Refusal::Path);
        }
        for i in 0..count {
            let bytes = path::pack_entry(s, i + 1).ok_or(Refusal::Path)?;
            let h = Path::check(bytes).map_err(|_| Refusal::Path)?.header;
            self.summary.commands = self.summary.commands.max(h.commands);
            self.summary.edges = self.summary.edges.max(h.edges);
        }
        Ok(count)
    }

    /// The count a `[count u32][offset u32 × count]` table section states,
    /// when the table fits; a section of no records is the table alone.
    fn table_count(s: &[u8], bad: Refusal) -> Result<usize, Refusal> {
        let count = le::u32_at(s, 0).ok_or(bad)? as usize;
        let table = count
            .checked_mul(4)
            .and_then(|t| t.checked_add(4))
            .ok_or(bad)?;
        if table > s.len() || (count == 0 && s.len() != table) {
            return Err(bad);
        }
        Ok(count)
    }

    /// The `grad` section: every record a `video_draw` PAINT of a gradient
    /// kind. Records the most stops of any one and the kinds used; answers
    /// whether any stop is a palette stop, and the kinds as a bit per
    /// `video_draw` PAINT kind.
    fn check_gradients(&mut self, s: &[u8]) -> Result<(bool, u8), Refusal> {
        const BAD: Refusal = Refusal::Gradient;
        let count = Pack::table_count(s, BAD)?;
        let mut palette_stops = false;
        let mut kinds = 0u8;
        for i in 0..count {
            let bytes = table_record(s, i).ok_or(BAD)?;
            let paint = vd::parse_paint(bytes, true).map_err(|_| BAD)?;
            if paint.kind() == vd::PAINT_PATTERN {
                return Err(BAD);
            }
            kinds |= 1 << paint.kind();
            self.summary.stops = self.summary.stops.max(paint.count() as u8);
            palette_stops |= paint.iter().any(|st| st.kind == vd::STOP_PALETTE);
        }
        Ok((palette_stops, kinds))
    }

    /// The `dash` section: every record under `video_draw` DASHES. Answers
    /// the record count.
    fn check_dashes(s: &[u8]) -> Result<u32, Refusal> {
        const BAD: Refusal = Refusal::Dash;
        let count = Pack::table_count(s, BAD)?;
        for i in 0..count {
            let bytes = table_record(s, i).ok_or(BAD)?;
            vd::parse_dashes(bytes).map_err(|_| BAD)?;
        }
        Ok(count as u32)
    }

    /// The `pals` section: its counts, flags and colours tile it to
    /// within three zero bytes. Answers the entries a palette has.
    fn check_palettes(s: &[u8]) -> Result<u16, Refusal> {
        const BAD: Refusal = Refusal::Palette;
        let palettes = le::u16_at(s, PALS_PALETTES).ok_or(BAD)?;
        let entries = le::u16_at(s, PALS_ENTRIES).ok_or(BAD)?;
        if palettes == 0 || entries == 0 {
            return Err(BAD);
        }
        let (p, e) = (usize::from(palettes), usize::from(entries));
        let total = PALS_FLAGS + 2 * p + 4 * e * p;
        if total > s.len() || s.len() - total >= 4 || s[total..].iter().any(|b| *b != 0) {
            return Err(BAD);
        }
        for i in 0..p {
            if le::read_u16(s, PALS_FLAGS + 2 * i) & !(PALETTE_LIGHT | PALETTE_DARK) != 0 {
                return Err(BAD);
            }
        }
        Ok(entries)
    }

    /// The `ents` section's table, every entry and every layer against a
    /// `path` section of `paths` paths and the tables: the flags the layers
    /// need, the deepest nesting and the most clips live.
    fn check_entries(&self, paths: u32, t: &Tables<'_>) -> Result<Found, Refusal> {
        const BAD: Refusal = Refusal::Entry;
        let s = self.ents;
        if le::u32_at(s, 0) != Some(self.entries) {
            return Err(BAD);
        }
        let n = self.entries as usize;
        let table = 4 + 4 * n;
        if table > s.len() || (n == 0 && s.len() != table) {
            return Err(BAD);
        }
        let mut found = Found::default();
        // The clips live outside each open group, by level.
        let mut outer = [0u16; GROUP_DEPTH_MAX + 1];
        for i in 0..n {
            let start = le::read_u32(s, 4 + 4 * i) as usize;
            let end = if i + 1 < n {
                le::read_u32(s, 8 + 4 * i) as usize
            } else {
                s.len()
            };
            if (i == 0 && start != table) || start > end || end > s.len() {
                return Err(BAD);
            }
            let e = &s[start..end];
            if e.len() < ENTRY_HEADER || le::read_u16(e, ENTRY_RESERVED) != 0 {
                return Err(BAD);
            }
            let layers = usize::from(le::read_u16(e, ENTRY_LAYERS));
            if e.len() != ENTRY_HEADER + layers * LAYER {
                return Err(BAD);
            }
            let vb = rect_at(e, ENTRY_VIEW_BOX).ok_or(BAD)?;
            let within = |v: i64| v.unsigned_abs() <= PATH_COORD_MAX as u64;
            let (x, y) = (i64::from(vb.x), i64::from(vb.y));
            if vb.w <= 0
                || vb.h <= 0
                || !within(x)
                || !within(y)
                || !within(x + i64::from(vb.w))
                || !within(y + i64::from(vb.h))
            {
                return Err(BAD);
            }
            let mut level = 0usize;
            let mut live = 0u16;
            for l in e[ENTRY_HEADER..].chunks_exact(LAYER) {
                let l = Layer::check(l, paths, t)?;
                match l.mode {
                    MODE_STROKE => found.flags |= FLAG_STROKES,
                    MODE_GROUP_BEGIN => {
                        if level >= GROUP_DEPTH_MAX {
                            return Err(Refusal::Group);
                        }
                        outer[level] = live;
                        level += 1;
                        found.depth = found.depth.max(level as u8);
                        found.flags |= FLAG_GROUPS;
                    }
                    MODE_GROUP_END => {
                        if level == 0 {
                            return Err(Refusal::Group);
                        }
                        level -= 1;
                        live = outer[level];
                    }
                    MODE_CLIP => {
                        if usize::from(live) >= GROUP_DEPTH_MAX {
                            return Err(Refusal::Clip);
                        }
                        live += 1;
                        found.clips = found.clips.max(live as u8);
                        found.flags |= FLAG_CLIPS;
                    }
                    _ => {}
                }
                match l.paint {
                    PAINT_LINEAR | PAINT_RADIAL => found.flags |= FLAG_GRADIENTS,
                    PAINT_SWEEP => found.flags |= FLAG_SWEEPS,
                    PAINT_PALETTE => found.flags |= FLAG_PALETTES,
                    _ => {}
                }
                if l.dash != 0 {
                    found.flags |= FLAG_DASHES;
                }
            }
            if level != 0 {
                return Err(Refusal::Group);
            }
        }
        Ok(found)
    }

    fn check_names(&self, s: &[u8]) -> Result<(), Refusal> {
        const BAD: Refusal = Refusal::Names;
        let count = le::u32_at(s, 0).ok_or(BAD)?;
        let mut at = 4usize;
        let mut prev: Option<&[u8]> = None;
        for _ in 0..count {
            let (entry, name, next) = name_at(s, at).ok_or(BAD)?;
            if entry >= self.entries || prev.is_some_and(|p| !before(p, name)) {
                return Err(BAD);
            }
            prev = Some(name);
            at = next;
        }
        let rest = &s[at..];
        if rest.len() >= 4 || rest.iter().any(|b| *b != 0) {
            return Err(BAD);
        }
        Ok(())
    }

    /// The whole pack.
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// A section's bytes, by tag.
    pub fn section(&self, t: u32) -> Option<&'a [u8]> {
        let (mut lo, mut hi) = (0usize, usize::from(self.sections));
        while lo < hi {
            let mid = lo.midpoint(hi);
            let at = HEADER + mid * DIR_ENTRY;
            let mt = le::u32_at(self.bytes, at)?;
            if mt == t {
                let off = le::u32_at(self.bytes, at + 4)? as usize;
                let len = le::u32_at(self.bytes, at + 8)? as usize;
                return self.bytes.get(off..off.checked_add(len)?);
            }
            if mt < t {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        None
    }

    /// Entries in the pack.
    pub fn entries(&self) -> u32 {
        self.entries
    }

    /// The pack's entries, flags, largest path, deepest nesting, most live
    /// clips and most stops, as `parse` found them.
    pub fn summary(&self) -> Summary {
        self.summary
    }

    /// The `path` section: a `video_draw` path pack body, so a producer can
    /// also hold it as a `PATH_PACK` and draw its paths one by one.
    pub fn path_section(&self) -> &'a [u8] {
        self.paths
    }

    /// Paths in the `path` section.
    pub fn paths(&self) -> u32 {
        le::u32_at(self.paths, 0).unwrap_or(0)
    }

    /// Path `index`, from 0, unchecked as a path.
    pub fn path(&self, index: u32) -> Option<Path<'a>> {
        Path::read(path::pack_entry(self.paths, index.checked_add(1)?)?)
    }

    /// The gradient record a layer's `paint_ref` names, read as the PAINT it
    /// is. `None` when no record starts there or it does not parse (never
    /// on a pack `parse` has passed).
    pub fn gradient(&self, paint_ref: u32) -> Option<Paint<'a>> {
        let record = gradient_record(self.section(TAG_GRADIENTS), paint_ref)?;
        vd::parse_paint(record, true).ok()
    }

    /// Dash record `index` (from 1): its offset and its lengths' bytes
    /// (`video_draw::DASH_LENGTH` each). `None` when the section does not
    /// hold it or it does not parse.
    pub fn dash(&self, index: u16) -> Option<(i32, &'a [u8])> {
        let i = usize::from(index).checked_sub(1)?;
        let record = table_record(self.section(TAG_DASHES)?, i)?;
        vd::parse_dashes(record).ok()
    }

    /// Palettes in the `pals` section; 0 without one.
    pub fn palettes(&self) -> u16 {
        self.section(TAG_PALETTES)
            .and_then(|s| le::u16_at(s, PALS_PALETTES))
            .unwrap_or(0)
    }

    /// Entries each palette has; 0 without a `pals` section.
    pub fn palette_entries(&self) -> u16 {
        self.section(TAG_PALETTES)
            .and_then(|s| le::u16_at(s, PALS_ENTRIES))
            .unwrap_or(0)
    }

    /// Palette `index`, or palette 0 for an index at or past the palettes
    /// (as PALETTE resolves); `None` without a `pals` section.
    pub fn palette(&self, index: u16) -> Option<Palette<'a>> {
        let s = self.section(TAG_PALETTES)?;
        let palettes = le::u16_at(s, PALS_PALETTES)?;
        let entries = le::u16_at(s, PALS_ENTRIES)?;
        let i = if index < palettes { index } else { 0 };
        let (i, p, e) = (usize::from(i), usize::from(palettes), usize::from(entries));
        let colours = PALS_FLAGS + 2 * p + 4 * e * i;
        Some(Palette {
            flags: le::u16_at(s, PALS_FLAGS + 2 * i)?,
            colours: s.get(colours..colours + 4 * e)?,
        })
    }

    /// Entry `index`, from 0.
    pub fn entry(&self, index: u32) -> Option<Entry<'a>> {
        if index >= self.entries {
            return None;
        }
        let i = index as usize;
        let s = self.ents;
        let start = le::u32_at(s, 4 + 4 * i)? as usize;
        let end = if index + 1 < self.entries {
            le::u32_at(s, 8 + 4 * i)? as usize
        } else {
            s.len()
        };
        let e = s.get(start..end)?;
        let layers = usize::from(le::u16_at(e, ENTRY_LAYERS)?);
        Some(Entry {
            view_box: rect_at(e, ENTRY_VIEW_BOX)?,
            layers: e.get(ENTRY_HEADER..ENTRY_HEADER + layers * LAYER)?,
        })
    }

    /// The `name` records: `(name, entry)`, sorted by name. Empty for a
    /// pack without names.
    pub fn names(&self) -> Names<'a> {
        let s = self.section(TAG_NAMES).unwrap_or(&[]);
        Names {
            bytes: s,
            left: le::u32_at(s, 0).unwrap_or(0),
            at: 4,
        }
    }

    /// The entry a build resolves `name` to.
    pub fn lookup(&self, name: &[u8]) -> Option<u32> {
        for (n, entry) in self.names() {
            if same(n, name) {
                return Some(entry);
            }
            if before(name, n) {
                break;
            }
        }
        None
    }

    /// The SHA-256 of the source the pack was made from.
    pub fn source_digest(&self) -> Option<&'a [u8]> {
        self.section(TAG_SOURCE_DIGEST).filter(|d| d.len() == 32)
    }
}

/// One palette of the `pals` section, read in place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Palette<'a> {
    /// `PALETTE_LIGHT`, `PALETTE_DARK`.
    pub flags: u16,
    /// Four bytes an entry.
    colours: &'a [u8],
}

impl Palette<'_> {
    /// Entries in the palette.
    pub fn entries(&self) -> usize {
        self.colours.len() / 4
    }

    /// Entry `i`'s colour.
    pub fn entry(&self, i: usize) -> Option<Colour> {
        let c = self.colours.get(4 * i..4 * i + 4)?;
        Some([c[0], c[1], c[2], c[3]])
    }
}

/// The name record at `at`: its entry, its name and where the next begins.
fn name_at(s: &[u8], at: usize) -> Option<(u32, &[u8], usize)> {
    let entry = le::u32_at(s, at)?;
    let len = usize::from(le::u16_at(s, at + 4)?);
    let end = at + NAME_RECORD + len;
    Some((entry, s.get(at + NAME_RECORD..end)?, end))
}

/// The `name` records of a pack.
#[derive(Clone)]
pub struct Names<'a> {
    bytes: &'a [u8],
    left: u32,
    at: usize,
}

impl<'a> Iterator for Names<'a> {
    type Item = (&'a [u8], u32);

    fn next(&mut self) -> Option<(&'a [u8], u32)> {
        if self.left == 0 {
            return None;
        }
        let (entry, name, next) = name_at(self.bytes, self.at)?;
        self.left -= 1;
        self.at = next;
        Some((name, entry))
    }
}

/// One picture to write: its view box and its layers.
#[derive(Clone, Copy, Debug)]
pub struct Picture<'a> {
    pub view_box: Rect,
    pub layers: &'a [Layer],
}

const fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// A palette to write: its flags and its entries (one colour each, the
/// same count in every palette of a pack).
#[derive(Clone, Copy, Debug)]
pub struct PaletteParts<'a> {
    pub flags: u16,
    pub colours: &'a [Colour],
}

/// Everything a pack is written from. `paths` are `video_draw` paths,
/// index `i` the `i`th; `pictures` entry `i` the `i`th; `names` sorted by
/// name, none for a pack without a `name` section; `gradients` the `grad`
/// records (each a PAINT payload, as `video_draw::put_paint` writes it;
/// `gradient_offset` gives record `i`'s `paint_ref`); `dashes` the `dash`
/// records, each `(offset, lengths)` with the lengths as `video_draw`
/// DASH_LENGTH-byte fx, index `i + 1` the `i`th; `palettes`
/// the `pals` palettes.
#[derive(Clone, Copy, Debug, Default)]
pub struct Parts<'a> {
    pub paths: &'a [&'a [u8]],
    pub pictures: &'a [Picture<'a>],
    pub names: &'a [(&'a str, u32)],
    pub gradients: &'a [&'a [u8]],
    pub dashes: &'a [(i32, &'a [u8])],
    pub palettes: &'a [PaletteParts<'a>],
    pub source_digest: Option<&'a [u8; 32]>,
}

/// The `paint_ref` of gradient record `i` in a `grad` section written from
/// `gradients`.
pub fn gradient_offset(gradients: &[&[u8]], i: usize) -> u32 {
    (4 + 4 * gradients.len() + gradients[..i].iter().map(|g| g.len()).sum::<usize>()) as u32
}

/// A `dash` record's fixed part: offset, count, reserved.
const DASH_RECORD: usize = 8;

/// Section slots in a written pack, in tag order.
const SLOT_DASH: usize = 0;
const SLOT_ENTS: usize = 1;
const SLOT_GRAD: usize = 2;
const SLOT_NAME: usize = 3;
const SLOT_PALS: usize = 4;
const SLOT_PATH: usize = 5;
const SLOT_SRCD: usize = 6;
const SLOTS: usize = 7;
const SLOT_TAGS: [u32; SLOTS] = [
    TAG_DASHES,
    TAG_ENTRIES,
    TAG_GRADIENTS,
    TAG_NAMES,
    TAG_PALETTES,
    TAG_PATHS,
    TAG_SOURCE_DIGEST,
];

/// The section lengths a pack of these parts has, unpadded, by slot; 0
/// for a section the pack does not hold.
fn lengths(parts: &Parts<'_>) -> [usize; SLOTS] {
    let mut l = [0usize; SLOTS];
    if !parts.dashes.is_empty() {
        l[SLOT_DASH] = 4 + parts
            .dashes
            .iter()
            .map(|(_, d)| 4 + DASH_RECORD + d.len())
            .sum::<usize>();
    }
    l[SLOT_ENTS] = 4 + parts
        .pictures
        .iter()
        .map(|p| 4 + ENTRY_HEADER + p.layers.len() * LAYER)
        .sum::<usize>();
    if !parts.gradients.is_empty() {
        l[SLOT_GRAD] = 4 + parts.gradients.iter().map(|g| 4 + g.len()).sum::<usize>();
    }
    if !parts.names.is_empty() {
        // Names and palettes carry their padding inside the section.
        l[SLOT_NAME] = align4(
            4 + parts
                .names
                .iter()
                .map(|(n, _)| NAME_RECORD + n.len())
                .sum::<usize>(),
        );
    }
    if !parts.palettes.is_empty() {
        let entries = parts.palettes[0].colours.len();
        l[SLOT_PALS] = align4(PALS_FLAGS + parts.palettes.len() * (2 + 4 * entries));
    }
    l[SLOT_PATH] = 4 + parts.paths.iter().map(|p| 4 + p.len()).sum::<usize>();
    if parts.source_digest.is_some() {
        l[SLOT_SRCD] = 32;
    }
    l
}

/// Bytes a pack of these parts encodes to.
pub fn encoded_len_of(parts: &Parts<'_>) -> usize {
    let l = lengths(parts);
    let sections = l.iter().filter(|n| **n > 0).count();
    HEADER + sections * DIR_ENTRY + l.iter().map(|n| align4(*n)).sum::<usize>()
}

/// Bytes a pack of paths, pictures, names and a source digest encodes to.
pub fn encoded_len(
    paths: &[&[u8]],
    pictures: &[Picture<'_>],
    names: &[(&str, u32)],
    source_digest: Option<&[u8; 32]>,
) -> usize {
    encoded_len_of(&Parts {
        paths,
        pictures,
        names,
        source_digest,
        ..Parts::default()
    })
}

/// Write a pack of paths, pictures, names and a source digest into the
/// front of `out`; `write_with` for a pack with the other sections.
pub fn write(
    out: &mut [u8],
    paths: &[&[u8]],
    pictures: &[Picture<'_>],
    names: &[(&str, u32)],
    source_digest: Option<&[u8; 32]>,
) -> Option<usize> {
    write_with(
        out,
        &Parts {
            paths,
            pictures,
            names,
            source_digest,
            ..Parts::default()
        },
    )
}

/// Write a pack into the front of `out`. The flags are computed from the
/// layers and gradients. `None` when `out` is too small or the result is a
/// pack `Pack::parse` refuses.
pub fn write_with(out: &mut [u8], parts: &Parts<'_>) -> Option<usize> {
    let total = encoded_len_of(parts);
    let out = out.get_mut(..total)?;
    out.fill(0);
    let lens = lengths(parts);
    let mut dir: [(u32, usize, usize); SLOTS] = [(0, 0, 0); SLOTS];
    let mut sections = 0usize;
    let count = lens.iter().filter(|n| **n > 0).count();
    let mut at = HEADER + count * DIR_ENTRY;
    for (slot, len) in lens.iter().copied().enumerate() {
        if len > 0 {
            dir[sections] = (SLOT_TAGS[slot], at, len);
            sections += 1;
            at = align4(at + len);
        }
    }
    let mut flags = 0u8;
    for p in parts.pictures {
        for l in p.layers {
            flags |= match l.mode {
                MODE_STROKE => FLAG_STROKES,
                MODE_GROUP_BEGIN => FLAG_GROUPS,
                MODE_CLIP => FLAG_CLIPS,
                _ => 0,
            };
            flags |= match l.paint {
                PAINT_LINEAR | PAINT_RADIAL => FLAG_GRADIENTS,
                PAINT_SWEEP => FLAG_SWEEPS,
                PAINT_PALETTE => FLAG_PALETTES,
                _ => 0,
            };
            if l.dash != 0 {
                flags |= FLAG_DASHES;
            }
        }
    }
    for g in parts.gradients {
        if vd::parse_paint(g, true).is_ok_and(|p| p.iter().any(|st| st.kind == vd::STOP_PALETTE)) {
            flags |= FLAG_PALETTES;
        }
    }
    out[..4].copy_from_slice(&MAGIC);
    out[OFF_FLAGS] = flags;
    le::put_u16(out, OFF_SECTIONS, sections as u16);
    le::put_u32(out, OFF_ENTRIES, u32::try_from(parts.pictures.len()).ok()?);
    for (i, (t, off, len)) in dir.iter().take(sections).enumerate() {
        let d = HEADER + i * DIR_ENTRY;
        le::put_u32(out, d, *t);
        le::put_u32(out, d + 4, *off as u32);
        le::put_u32(out, d + 8, *len as u32);
    }
    for (t, off, len) in dir.iter().take(sections).copied() {
        let s = &mut out[off..off + len];
        match t {
            TAG_DASHES => {
                le::put_u32(s, 0, parts.dashes.len() as u32);
                let mut at = 4 + 4 * parts.dashes.len();
                for (i, (offset, lengths)) in parts.dashes.iter().enumerate() {
                    le::put_u32(s, 4 + 4 * i, at as u32);
                    let n = DASH_RECORD + lengths.len();
                    vd::put_dashes(&mut s[at..at + n], *offset, lengths);
                    at += n;
                }
            }
            TAG_ENTRIES => {
                le::put_u32(s, 0, parts.pictures.len() as u32);
                let mut at = 4 + 4 * parts.pictures.len();
                for (i, p) in parts.pictures.iter().enumerate() {
                    le::put_u32(s, 4 + 4 * i, at as u32);
                    let v = p.view_box;
                    for (k, x) in [v.x, v.y, v.w, v.h].into_iter().enumerate() {
                        le::put_u32(s, at + ENTRY_VIEW_BOX + 4 * k, x as u32);
                    }
                    le::put_u16(s, at + ENTRY_LAYERS, u16::try_from(p.layers.len()).ok()?);
                    at += ENTRY_HEADER;
                    for l in p.layers {
                        l.put(&mut s[at..at + LAYER]);
                        at += LAYER;
                    }
                }
            }
            TAG_GRADIENTS => {
                le::put_u32(s, 0, parts.gradients.len() as u32);
                let mut at = 4 + 4 * parts.gradients.len();
                for (i, g) in parts.gradients.iter().enumerate() {
                    le::put_u32(s, 4 + 4 * i, at as u32);
                    s[at..at + g.len()].copy_from_slice(g);
                    at += g.len();
                }
            }
            TAG_NAMES => {
                le::put_u32(s, 0, parts.names.len() as u32);
                let mut at = 4;
                for (name, entry) in parts.names {
                    le::put_u32(s, at, *entry);
                    le::put_u16(s, at + 4, u16::try_from(name.len()).ok()?);
                    at += NAME_RECORD;
                    s[at..at + name.len()].copy_from_slice(name.as_bytes());
                    at += name.len();
                }
            }
            TAG_PALETTES => {
                let entries = parts.palettes[0].colours.len();
                le::put_u16(s, PALS_PALETTES, u16::try_from(parts.palettes.len()).ok()?);
                le::put_u16(s, PALS_ENTRIES, u16::try_from(entries).ok()?);
                let mut at = PALS_FLAGS + 2 * parts.palettes.len();
                for (i, pal) in parts.palettes.iter().enumerate() {
                    if pal.colours.len() != entries {
                        return None;
                    }
                    le::put_u16(s, PALS_FLAGS + 2 * i, pal.flags);
                    for c in pal.colours {
                        s[at..at + 4].copy_from_slice(c);
                        at += 4;
                    }
                }
            }
            TAG_PATHS => {
                le::put_u32(s, 0, parts.paths.len() as u32);
                let mut at = 4 + 4 * parts.paths.len();
                for (i, p) in parts.paths.iter().enumerate() {
                    le::put_u32(s, 4 + 4 * i, at as u32);
                    s[at..at + p.len()].copy_from_slice(p);
                    at += p.len();
                }
            }
            _ => s.copy_from_slice(parts.source_digest?),
        }
    }
    if Pack::parse(out).is_err() {
        out.fill(0);
        return None;
    }
    Some(total)
}

const _: () = assert!(OFF_RESERVED + 4 == HEADER);
const _: () = assert!(ENTRY_RESERVED + 2 == ENTRY_HEADER);
const _: () = assert!(LAYER_PAINT_REF + 4 == LAYER);
const _: () = assert!(LAYER_MITER + 2 == LAYER_DASH);
const _: () = assert!(LAYER_WIDTH + 4 == LAYER_MITER);
const _: () = assert!(LAYER_COLOUR + 4 == LAYER_WIDTH);
const _: () = assert!(TAG_DASHES < TAG_ENTRIES && TAG_ENTRIES < TAG_GRADIENTS);
const _: () = assert!(TAG_GRADIENTS < TAG_NAMES && TAG_NAMES < TAG_PALETTES);
const _: () = assert!(TAG_PALETTES < TAG_PATHS && TAG_PATHS < TAG_SOURCE_DIGEST);
