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
//   ents  [entries u32][offset u32 × entries] then each entry, offsets from
//         the section's start, the first at 4 + 4 × entries, each entry
//         running to the next: [view box rect 16][layers u16][0 u16] then
//         `layers` × LAYER bytes:
//           [path u32][mode u8][paint u8][join u8][cap u8][colour 4]
//           [width fx][miter_limit u16][0 u16][paint_ref u32]
//   name  build time only: [count u32] then [entry u32][len u16][name
//         utf-8] each, sorted by name bytes, no two alike; zero bytes pad
//         the section to 4.
//   srcd  optional: the SHA-256 of the source the pack was made from.
//
// Readers skip sections whose tags they do not know.
//
// LAYERS. `path` is a 0-based index into the `path` section. `mode` is
// MODE_NONZERO or MODE_EVENODD (a fill by that rule) or MODE_STROKE.
// `join`, `cap`, `width` and `miter_limit` mean what STROKE_PATH's do and
// are zero for a fill. `paint` is PAINT_SOLID (`colour`) or PAINT_CURRENT
// (the colour the drawing record names, or the current colour under its
// flag; `colour` zero). Paints 2 and 3 are held for linear and radial
// gradients, with `paint_ref` an offset into a section that holds them;
// `paint_ref` is 0 until then, and a reader refuses a paint it does not
// know.
//
// FLAGS. Bit 0 (FLAG_STROKES): some layer strokes. Bit 1 (FLAG_GRADIENTS):
// some layer has a paint above 1. The flags agree with the layers; the other
// bits are zero. A consumer refuses at RES_REF a pack whose flags need an
// operation it lacks, before anything draws.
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
    Colour, Rect, CAP_SQUARE, JOIN_BEVEL, MITER_MAX, MITER_MIN, PATH_COORD_MAX, STROKE_WIDTH_MAX,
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
pub const LAYER_RESERVED: usize = 18;
pub const LAYER_PAINT_REF: usize = 20;

/// Bytes of a `name` record before its name.
pub const NAME_RECORD: usize = 6;

pub const TAG_ENTRIES: u32 = tag(b"ents");
pub const TAG_NAMES: u32 = tag(b"name");
pub const TAG_PATHS: u32 = tag(b"path");
pub const TAG_SOURCE_DIGEST: u32 = tag(b"srcd");

/// Flags.
pub const FLAG_STROKES: u8 = 1 << 0;
pub const FLAG_GRADIENTS: u8 = 1 << 1;

/// Layer modes.
pub const MODE_NONZERO: u8 = 0;
pub const MODE_EVENODD: u8 = 1;
pub const MODE_STROKE: u8 = 2;

/// Layer paints.
pub const PAINT_SOLID: u8 = 0;
pub const PAINT_CURRENT: u8 = 1;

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
    /// A mode other than MODE_NONZERO, MODE_EVENODD or MODE_STROKE.
    Mode,
    /// A paint other than PAINT_SOLID or PAINT_CURRENT.
    Paint,
    /// A layer field outside its values: stroke fields on a fill; a join,
    /// cap, width or miter limit STROKE_PATH refuses; a colour under
    /// PAINT_CURRENT; a non-zero reserved field or `paint_ref`.
    Layer,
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
/// pack's entries and flags, and the most commands and flattened segments
/// (`edges`) of any one of its paths.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Summary {
    pub entries: u32,
    pub flags: u8,
    pub commands: u32,
    pub edges: u32,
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
    /// `video_draw::JOIN_*`; 0 for a fill.
    pub join: u8,
    /// `video_draw::CAP_*`; 0 for a fill.
    pub cap: u8,
    /// Zero under PAINT_CURRENT.
    pub colour: Colour,
    /// fx in the path's coordinates; 0 for a fill.
    pub width: i32,
    /// 8.8 fixed point; 0 for a fill.
    pub miter_limit: u16,
}

impl Layer {
    /// Path `path` filled by `mode` (MODE_NONZERO or MODE_EVENODD) in
    /// `colour`.
    pub const fn fill(path: u32, mode: u8, colour: Colour) -> Layer {
        Layer {
            path,
            mode,
            paint: PAINT_SOLID,
            join: 0,
            cap: 0,
            colour,
            width: 0,
            miter_limit: 0,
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
            paint: PAINT_SOLID,
            join,
            cap,
            colour,
            width,
            miter_limit,
        }
    }

    /// This layer painted in the colour the drawing record names.
    pub const fn current(mut self) -> Layer {
        self.paint = PAINT_CURRENT;
        self.colour = [0; 4];
        self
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
        })
    }

    /// Every rule of a layer, against a `path` section of `paths` paths.
    fn check(b: &[u8], paths: u32) -> Result<Layer, Refusal> {
        let l = Layer::read(b).ok_or(Refusal::Layer)?;
        if l.path >= paths {
            return Err(Refusal::PathIndex);
        }
        if l.mode > MODE_STROKE {
            return Err(Refusal::Mode);
        }
        if l.paint > PAINT_CURRENT {
            return Err(Refusal::Paint);
        }
        let reserved = le::read_u16(b, LAYER_RESERVED) != 0;
        let paint_ref = le::read_u32(b, LAYER_PAINT_REF) != 0;
        let colour = l.paint == PAINT_CURRENT && l.colour != [0; 4];
        let fields = if l.mode == MODE_STROKE {
            l.join > JOIN_BEVEL
                || l.cap > CAP_SQUARE
                || !(0..=STROKE_WIDTH_MAX).contains(&l.width)
                || !(MITER_MIN..=MITER_MAX).contains(&l.miter_limit)
        } else {
            l.join != 0 || l.cap != 0 || l.width != 0 || l.miter_limit != 0
        };
        if reserved || paint_ref || colour || fields {
            return Err(Refusal::Layer);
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
    }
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
    commands: u32,
    edges: u32,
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
            commands: 0,
            edges: 0,
        };
        p.paths = p.section(TAG_PATHS).ok_or(Refusal::Missing)?;
        p.ents = p.section(TAG_ENTRIES).ok_or(Refusal::Missing)?;
        Ok(p)
    }

    /// Check every rule of the contract: the header, the directory, every
    /// path, entry and layer, the flags against the layers, the names and
    /// the source digest. What a consumer runs once, when it would make the
    /// pack usable.
    pub fn parse(bytes: &'a [u8]) -> Result<Pack<'a>, Refusal> {
        let mut p = Pack::frame(bytes)?;
        let paths = p.check_paths()?;
        let strokes = p.check_entries(paths)?;
        if p.flags != if strokes { FLAG_STROKES } else { 0 } {
            return Err(Refusal::Flags);
        }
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
    /// commands and edges for a pack read this way.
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
            self.commands = self.commands.max(h.commands);
            self.edges = self.edges.max(h.edges);
        }
        Ok(count)
    }

    /// The `ents` section's table, every entry and every layer against a
    /// `path` section of `paths` paths: whether some layer strokes.
    fn check_entries(&self, paths: u32) -> Result<bool, Refusal> {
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
        let mut strokes = false;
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
            for l in e[ENTRY_HEADER..].chunks_exact(LAYER) {
                strokes |= Layer::check(l, paths)?.mode == MODE_STROKE;
            }
        }
        Ok(strokes)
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

    /// The pack's entries, flags and the largest path, as `parse` found
    /// them.
    pub fn summary(&self) -> Summary {
        Summary {
            entries: self.entries,
            flags: self.flags,
            commands: self.commands,
            edges: self.edges,
        }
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

/// The section lengths a pack of these parts has, unpadded: `ents`,
/// `name` (0 when there are no names), `path`.
fn lengths(paths: &[&[u8]], pictures: &[Picture<'_>], names: &[(&str, u32)]) -> [usize; 3] {
    let ents = 4 + pictures
        .iter()
        .map(|p| 4 + ENTRY_HEADER + p.layers.len() * LAYER)
        .sum::<usize>();
    let name = if names.is_empty() {
        0
    } else {
        align4(
            4 + names
                .iter()
                .map(|(n, _)| NAME_RECORD + n.len())
                .sum::<usize>(),
        )
    };
    let path = 4 + paths.iter().map(|p| 4 + p.len()).sum::<usize>();
    [ents, name, path]
}

/// Bytes a pack of these parts encodes to.
pub fn encoded_len(
    paths: &[&[u8]],
    pictures: &[Picture<'_>],
    names: &[(&str, u32)],
    source_digest: Option<&[u8; 32]>,
) -> usize {
    let [ents, name, path] = lengths(paths, pictures, names);
    let sections = 2 + usize::from(name > 0) + usize::from(source_digest.is_some());
    let srcd = if source_digest.is_some() { 32 } else { 0 };
    HEADER + sections * DIR_ENTRY + align4(ents) + name + align4(path) + srcd
}

/// Write a pack into the front of `out`: `paths` (each a `video_draw` path,
/// index `i` the `i`th), `pictures` (entry `i` the `i`th), `names` (sorted
/// by name; none for a pack without a `name` section) and the source
/// digest. The flags are computed from the layers. `None` when `out` is
/// too small or the result is a pack `Pack::parse` refuses.
pub fn write(
    out: &mut [u8],
    paths: &[&[u8]],
    pictures: &[Picture<'_>],
    names: &[(&str, u32)],
    source_digest: Option<&[u8; 32]>,
) -> Option<usize> {
    let total = encoded_len(paths, pictures, names, source_digest);
    let out = out.get_mut(..total)?;
    out.fill(0);
    let [ents_len, name_len, path_len] = lengths(paths, pictures, names);
    let mut dir: [(u32, usize, usize); 4] = [(0, 0, 0); 4];
    let mut sections = 0usize;
    let parts = [
        (TAG_ENTRIES, ents_len, true),
        (TAG_NAMES, name_len, name_len > 0),
        (TAG_PATHS, path_len, true),
        (TAG_SOURCE_DIGEST, 32, source_digest.is_some()),
    ];
    let count = parts.iter().filter(|p| p.2).count();
    let mut at = HEADER + count * DIR_ENTRY;
    for (t, len, present) in parts {
        if present {
            dir[sections] = (t, at, len);
            sections += 1;
            at = align4(at + len);
        }
    }
    let strokes = pictures
        .iter()
        .any(|p| p.layers.iter().any(|l| l.mode == MODE_STROKE));
    out[..4].copy_from_slice(&MAGIC);
    out[OFF_FLAGS] = if strokes { FLAG_STROKES } else { 0 };
    le::put_u16(out, OFF_SECTIONS, sections as u16);
    le::put_u32(out, OFF_ENTRIES, u32::try_from(pictures.len()).ok()?);
    for (i, (t, off, len)) in dir.iter().take(sections).enumerate() {
        let d = HEADER + i * DIR_ENTRY;
        le::put_u32(out, d, *t);
        le::put_u32(out, d + 4, *off as u32);
        le::put_u32(out, d + 8, *len as u32);
    }
    for (t, off, len) in dir.iter().take(sections).copied() {
        let s = &mut out[off..off + len];
        match t {
            TAG_ENTRIES => {
                le::put_u32(s, 0, pictures.len() as u32);
                let mut at = 4 + 4 * pictures.len();
                for (i, p) in pictures.iter().enumerate() {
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
            TAG_NAMES => {
                le::put_u32(s, 0, names.len() as u32);
                let mut at = 4;
                for (name, entry) in names {
                    le::put_u32(s, at, *entry);
                    le::put_u16(s, at + 4, u16::try_from(name.len()).ok()?);
                    at += NAME_RECORD;
                    s[at..at + name.len()].copy_from_slice(name.as_bytes());
                    at += name.len();
                }
            }
            TAG_PATHS => {
                le::put_u32(s, 0, paths.len() as u32);
                let mut at = 4 + 4 * paths.len();
                for (i, p) in paths.iter().enumerate() {
                    le::put_u32(s, 4 + 4 * i, at as u32);
                    s[at..at + p.len()].copy_from_slice(p);
                    at += p.len();
                }
            }
            _ => s.copy_from_slice(source_digest?),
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
const _: () = assert!(LAYER_MITER + 2 == LAYER_RESERVED);
const _: () = assert!(LAYER_WIDTH + 4 == LAYER_MITER);
const _: () = assert!(LAYER_COLOUR + 4 == LAYER_WIDTH);
const _: () = assert!(TAG_ENTRIES < TAG_NAMES && TAG_NAMES < TAG_PATHS);
const _: () = assert!(TAG_PATHS < TAG_SOURCE_DIGEST);
