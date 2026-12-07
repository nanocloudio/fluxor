// Contract: glyph_pack — a font face baked for drawing text, read in place.
//
// Layer: contracts (public, stable).
//
// A glyph pack is what `font_bake` (bound as `@font_baker`) makes from a font
// file at build or package time. A project supplies the font; Fluxor ships
// none. A producer of text (a layout engine, a game's HUD, a menu) measures
// with the pack's metrics, character map and advances, shapes with its
// OpenType layout tables, and draws glyphs from its strikes.
//
// VARIANTS. A pack's strikes are in one format, named by its `format` byte,
// a position in `fluxor_contracts::vocabulary::GLYPH_FORMATS`, the way an
// encoded stream names its codec. The format travels with the data: a
// consumer reads it in band and refuses a variant it cannot draw. A new
// variant is a new position there and a new strike encoding here; nothing
// else in the pack changes.
//
//   a1      — a bit a pixel, most significant bit first, rows padded to
//             bytes
//   a8      — a coverage byte a pixel, 0 transparent to 255 opaque
//   picture — each glyph a picture: the pack holds a picture pack, and a
//             glyph draws its entry at any ppem (the COLR model)
//   rgba8   — each glyph a colour bitmap at the strike's ppem, four bytes a
//             pixel, red, green, blue, alpha, not premultiplied (the CBDT
//             and sbix model)
//
// A pack of format `picture` has no `strk`; it has `pict` and `cglf`. Every
// other format has `strk` and neither of those.
//
// LAYOUT. Little-endian. A 16-byte header, then a section directory sorted by
// tag, then the sections, each 4-byte aligned:
//
//   header   ["GPK1"][format u8][flags u8][sections u16]
//            [units_per_em u16][glyphs u16][reserved u32]
//   dir      [tag u32][offset u32][len u32] × sections   (offsets from 0)
//
// Sections (tags are four ASCII bytes, read big-endian into the u32):
//
//   name  [weight u16][style u8][0][family_len u16][subfamily_len u16]
//         [family utf-8][subfamily utf-8]
//         The font's own names (typographic family when it has one), its
//         `OS/2` weight class, and its style (STYLE_*).
//   mtrc  16 × i16, font units: hhea ascent, descent, line gap; OS/2 typo
//         ascent, descent, line gap; OS/2 win ascent, win descent (both
//         positive); flags (METRIC_*); underline position, thickness;
//         strikeout position, thickness; x-height; cap height; reserved.
//   cmap  [ranges u32] then [first u32][last u32][glyph_of_first u32] each,
//         sorted, disjoint: code points first..=last map to consecutive
//         glyphs. A code point in no range has no glyph (glyph 0), unless
//         `cmsh` maps it.
//   cmsh  [ranges u32] then [first u32][last u32][glyph u32] each, sorted,
//         disjoint from each other and from `cmap`'s: every code point
//         first..=last maps to the one glyph (a font's many-to-one
//         mapping, as a last-resort font has). Present when the font maps
//         that way.
//   uvs   [records u32] then [selector u32][base u32][glyph u32] each,
//         sorted by selector then base: the Unicode variation sequences
//         the font maps (its `cmap` format 14), restricted to the kept
//         bases. `glyph` is what the sequence draws: the base's own glyph
//         for a default sequence. A sequence absent here draws the base's
//         glyph, the selector ignored. Present when the font has
//         variation sequences.
//   hmtx  the advance of every glyph, u16 font units.
//   srcd  the SHA-256 of the font file the pack was baked from.
//   GDEF, GSUB, GPOS, kern
//         the font's OpenType tables, verbatim, when it has them. Glyph ids
//         throughout the pack are the font's own, so they need no rewriting.
//   strk  [strikes u32] then [ppem u16][0 u16][offset u32] each, sorted by
//         ppem, offsets from the section's start. A strike is
//         [ppem u16][0 u16][glyphs u32][ids u16 × glyphs, padded to 4]
//         [entry × glyphs][bitmap bytes]; an entry is
//         [w u16][h u16][left i16][top i16][offset u32], `offset` from the
//         start of the strike's bitmap bytes. `ids` are sorted. `left` is the
//         bitmap's first column right of the pen, `top` its first row above
//         the baseline, in pixels; y grows down within the bitmap. An rgba8
//         strike is exact: its bitmaps are at its ppem, and no consumer
//         scales them.
//   pict  a whole `picture_pack` (PPK1). A path coordinate of one font unit
//         is 64 (one pixel's fx), y down, the origin at the pen on the
//         baseline; each entry's view box is its glyph's bounds.
//   cglf  [glyphs u32][ids u16 × glyphs, padded to 4][entry u32 × glyphs]:
//         the glyphs that have a colour drawing, by the font's glyph id,
//         sorted, and the `pict` entry each draws. A glyph absent from `ids`
//         has no colour drawing and draws nothing. As in a strike, a glyph
//         is named in a draw list by its position in `ids`.
//   fvar  [axes u16][instances u16], then [tag u32][min i32][default i32]
//         [max i32][flags u16][0 u16] an axis (FVAR_AXIS bytes; the
//         font's own `fvar` values, 16.16, and flags), then the instance
//         the pack was baked at: [user i32][normalised i16][0 u16] an axis
//         (FVAR_COORD bytes; the user coordinate, 16.16, and its
//         normalised coordinate after `avar`, F2DOT14). `instances` is the
//         font's count of named instances. Present exactly when the font
//         is variable: a static font's pack has none, and a pack with one
//         draws that instance only.
//
// Readers skip sections whose tags they do not know.

/// The first four bytes of every pack.
use crate::wire::le;

pub const MAGIC: [u8; 4] = *b"GPK1";

/// Format bytes: positions in `vocabulary::GLYPH_FORMATS`.
pub const FORMAT_A1: u8 = 0;
pub const FORMAT_A8: u8 = 1;
pub const FORMAT_PICTURE: u8 = 2;
pub const FORMAT_RGBA8: u8 = 3;
/// Number of allocated format bytes.
pub const FORMAT_COUNT: u8 = 4;

pub const HEADER: usize = 16;
pub const DIR_ENTRY: usize = 12;
pub const STRIKE_ENTRY: usize = 12;
pub const METRICS_LEN: usize = 32;

/// `name` styles.
pub const STYLE_NORMAL: u8 = 0;
pub const STYLE_ITALIC: u8 = 1;
pub const STYLE_OBLIQUE: u8 = 2;

/// `mtrc` flags: the font sets `OS/2` `USE_TYPO_METRICS`.
pub const METRIC_USE_TYPO: i16 = 1;

/// The range of a `[count u32]` then `[first u32][last u32][glyph u32]`
/// table holding `cp`: its first code point and glyph.
fn range_of(table: &[u8], cp: u32) -> Option<(u32, u32)> {
    let n = le::u32_at(table, 0).unwrap_or(0) as usize;
    let (mut lo, mut hi) = (0usize, n);
    while lo < hi {
        let mid = lo.midpoint(hi);
        let at = 4 + mid * 12;
        let first = le::u32_at(table, at)?;
        let last = le::u32_at(table, at + 4)?;
        if cp < first {
            hi = mid;
        } else if cp > last {
            lo = mid + 1;
        } else {
            return Some((first, le::u32_at(table, at + 8)?));
        }
    }
    None
}

/// A section tag from its four ASCII bytes.
pub const fn tag(b: &[u8; 4]) -> u32 {
    (b[0] as u32) << 24 | (b[1] as u32) << 16 | (b[2] as u32) << 8 | b[3] as u32
}

pub const TAG_NAME: u32 = tag(b"name");
pub const TAG_METRICS: u32 = tag(b"mtrc");
pub const TAG_CMAP: u32 = tag(b"cmap");
pub const TAG_HMTX: u32 = tag(b"hmtx");
pub const TAG_SOURCE_DIGEST: u32 = tag(b"srcd");
pub const TAG_GDEF: u32 = tag(b"GDEF");
pub const TAG_GSUB: u32 = tag(b"GSUB");
pub const TAG_GPOS: u32 = tag(b"GPOS");
pub const TAG_KERN: u32 = tag(b"kern");
pub const TAG_STRIKES: u32 = tag(b"strk");
pub const TAG_PICTURES: u32 = tag(b"pict");
pub const TAG_COLOUR_GLYPHS: u32 = tag(b"cglf");
pub const TAG_CMAP_SHARED: u32 = tag(b"cmsh");
pub const TAG_VARIATIONS: u32 = tag(b"uvs ");
pub const TAG_FVAR: u32 = tag(b"fvar");

/// An `fvar` axis record's length, and an instance coordinate's.
pub const FVAR_AXIS: usize = 20;
pub const FVAR_COORD: usize = 8;

/// A variable font's axis, as the pack's `fvar` records it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Axis {
    /// The axis tag, four ASCII bytes big-endian (`wght` is
    /// `tag(b"wght")`).
    pub tag: u32,
    /// Minimum, default and maximum user values, 16.16.
    pub min: i32,
    pub default: i32,
    pub max: i32,
    /// The font's axis flags (bit 0: hidden from users).
    pub flags: u16,
}

/// The `fvar` section: the font's axes and the instance baked.
#[derive(Clone, Copy)]
pub struct Variation<'a> {
    bytes: &'a [u8],
    axes: u16,
    /// The font's count of named instances.
    pub instances: u16,
}

impl<'a> Variation<'a> {
    /// The section, whole: its axes and one coordinate each.
    pub fn parse(bytes: &'a [u8]) -> Option<Variation<'a>> {
        let axes = le::u16_at(bytes, 0)?;
        let instances = le::u16_at(bytes, 2)?;
        let need = 4 + usize::from(axes) * (FVAR_AXIS + FVAR_COORD);
        (bytes.len() >= need).then_some(Variation {
            bytes,
            axes,
            instances,
        })
    }

    /// The number of axes.
    pub fn axes(&self) -> usize {
        usize::from(self.axes)
    }

    /// Axis `i`.
    pub fn axis(&self, i: usize) -> Option<Axis> {
        if i >= self.axes() {
            return None;
        }
        let at = 4 + i * FVAR_AXIS;
        Some(Axis {
            tag: le::u32_at(self.bytes, at)?,
            min: le::u32_at(self.bytes, at + 4)? as i32,
            default: le::u32_at(self.bytes, at + 8)? as i32,
            max: le::u32_at(self.bytes, at + 12)? as i32,
            flags: le::u16_at(self.bytes, at + 16)?,
        })
    }

    /// The baked instance on axis `i`: its user coordinate (16.16) and its
    /// normalised coordinate (F2DOT14).
    pub fn coordinate(&self, i: usize) -> Option<(i32, i16)> {
        if i >= self.axes() {
            return None;
        }
        let at = 4 + self.axes() * FVAR_AXIS + i * FVAR_COORD;
        Some((
            le::u32_at(self.bytes, at)? as i32,
            le::u16_at(self.bytes, at + 4)? as i16,
        ))
    }
}

/// The face's vertical metrics and decoration positions, font units.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Metrics {
    pub hhea_ascent: i16,
    pub hhea_descent: i16,
    pub hhea_line_gap: i16,
    pub typo_ascent: i16,
    pub typo_descent: i16,
    pub typo_line_gap: i16,
    pub win_ascent: i16,
    pub win_descent: i16,
    pub flags: i16,
    pub underline_position: i16,
    pub underline_thickness: i16,
    pub strikeout_position: i16,
    pub strikeout_thickness: i16,
    pub x_height: i16,
    pub cap_height: i16,
}

impl Metrics {
    /// The 32 bytes of a `mtrc` section.
    pub fn to_bytes(self) -> [u8; METRICS_LEN] {
        let v = [
            self.hhea_ascent,
            self.hhea_descent,
            self.hhea_line_gap,
            self.typo_ascent,
            self.typo_descent,
            self.typo_line_gap,
            self.win_ascent,
            self.win_descent,
            self.flags,
            self.underline_position,
            self.underline_thickness,
            self.strikeout_position,
            self.strikeout_thickness,
            self.x_height,
            self.cap_height,
            0,
        ];
        let mut out = [0u8; METRICS_LEN];
        let mut i = 0;
        while i < 16 {
            let b = v[i].to_le_bytes();
            out[i * 2] = b[0];
            out[i * 2 + 1] = b[1];
            i += 1;
        }
        out
    }

    pub fn from_bytes(b: &[u8]) -> Option<Metrics> {
        if b.len() < METRICS_LEN {
            return None;
        }
        let f = |i: usize| i16::from_le_bytes([b[i * 2], b[i * 2 + 1]]);
        Some(Metrics {
            hhea_ascent: f(0),
            hhea_descent: f(1),
            hhea_line_gap: f(2),
            typo_ascent: f(3),
            typo_descent: f(4),
            typo_line_gap: f(5),
            win_ascent: f(6),
            win_descent: f(7),
            flags: f(8),
            underline_position: f(9),
            underline_thickness: f(10),
            strikeout_position: f(11),
            strikeout_thickness: f(12),
            x_height: f(13),
            cap_height: f(14),
        })
    }
}

/// A pack, checked and read in place.
#[derive(Clone, Copy)]
pub struct Pack<'a> {
    bytes: &'a [u8],
    pub format: u8,
    pub flags: u8,
    pub units_per_em: u16,
    pub glyphs: u16,
    sections: u16,
    cmap: &'a [u8],
    cmsh: &'a [u8],
    uvs: &'a [u8],
    hmtx: &'a [u8],
}

impl<'a> Pack<'a> {
    /// Check the header, the directory and the sections every reader needs
    /// (`cmap`, `hmtx`, `mtrc`), the format byte, and for a `picture` pack
    /// that `pict` is present and `cglf` is whole and sorted with entries
    /// below the picture pack's count. `None` when any is malformed or the
    /// format is unallocated. The picture pack itself is checked by its own
    /// reader (`picture_pack::Pack::parse`), once, by whoever draws it.
    pub fn parse(bytes: &'a [u8]) -> Option<Pack<'a>> {
        if bytes.get(..4)? != MAGIC {
            return None;
        }
        let format = *bytes.get(4)?;
        if format >= FORMAT_COUNT {
            return None;
        }
        let sections = le::u16_at(bytes, 6)?;
        let units_per_em = le::u16_at(bytes, 8)?;
        let glyphs = le::u16_at(bytes, 10)?;
        if units_per_em == 0 || glyphs == 0 {
            return None;
        }
        let mut p = Pack {
            bytes,
            format,
            flags: bytes[5],
            units_per_em,
            glyphs,
            sections,
            cmap: &[],
            cmsh: &[],
            uvs: &[],
            hmtx: &[],
        };
        let mut last = None;
        for i in 0..sections as usize {
            let at = HEADER + i * DIR_ENTRY;
            let t = le::u32_at(bytes, at)?;
            let off = le::u32_at(bytes, at + 4)? as usize;
            let len = le::u32_at(bytes, at + 8)? as usize;
            if last.is_some_and(|l| t <= l)
                || !off.is_multiple_of(4)
                || bytes.get(off..off.checked_add(len)?).is_none()
            {
                return None;
            }
            last = Some(t);
        }
        p.cmap = p.section(TAG_CMAP)?;
        let ranges = le::u32_at(p.cmap, 0)? as usize;
        if p.cmap.len() < 4 + ranges.checked_mul(12)? {
            return None;
        }
        // The optional tables of triples: whole when present.
        let triples = |t: u32| -> Option<&'a [u8]> {
            match Pack::section(&p, t) {
                None => Some(&[][..]),
                Some(b) => {
                    let n = le::u32_at(b, 0)? as usize;
                    (b.len() >= 4 + n.checked_mul(12)?).then_some(b)
                }
            }
        };
        let (cmsh, uvs) = (triples(TAG_CMAP_SHARED)?, triples(TAG_VARIATIONS)?);
        if let Some(f) = Pack::section(&p, TAG_FVAR) {
            Variation::parse(f)?;
        }
        p.cmsh = cmsh;
        p.uvs = uvs;
        p.hmtx = p.section(TAG_HMTX)?;
        if p.hmtx.len() < glyphs as usize * 2 {
            return None;
        }
        p.section(TAG_METRICS).and_then(Metrics::from_bytes)?;
        if format == FORMAT_PICTURE {
            let pictures = p.section(TAG_PICTURES)?;
            let entries = le::u32_at(pictures, 8)?;
            let c = ColourGlyphs::parse(p.section(TAG_COLOUR_GLYPHS)?)?;
            for i in 0..c.len() {
                if c.entry(i)? >= entries {
                    return None;
                }
            }
        } else if p.section(TAG_PICTURES).is_some() || p.section(TAG_COLOUR_GLYPHS).is_some() {
            return None;
        }
        Some(p)
    }

    /// A `picture` pack's picture pack (`pict`), unchecked.
    pub fn pictures(&self) -> Option<&'a [u8]> {
        if self.format != FORMAT_PICTURE {
            return None;
        }
        self.section(TAG_PICTURES)
    }

    /// A `picture` pack's colour glyph table (`cglf`).
    pub fn colour_glyphs(&self) -> Option<ColourGlyphs<'a>> {
        if self.format != FORMAT_PICTURE {
            return None;
        }
        ColourGlyphs::parse(self.section(TAG_COLOUR_GLYPHS)?)
    }

    /// The whole pack.
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// A section's bytes, by tag.
    pub fn section(&self, t: u32) -> Option<&'a [u8]> {
        let (mut lo, mut hi) = (0usize, self.sections as usize);
        while lo < hi {
            let mid = lo.midpoint(hi);
            let at = HEADER + mid * DIR_ENTRY;
            let mt = le::u32_at(self.bytes, at)?;
            if mt == t {
                let off = le::u32_at(self.bytes, at + 4)? as usize;
                let len = le::u32_at(self.bytes, at + 8)? as usize;
                return self.bytes.get(off..off + len);
            }
            if mt < t {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        None
    }

    /// The glyph for a code point; 0 (`.notdef`) when the face has none.
    pub fn glyph(&self, cp: u32) -> u16 {
        let g = match range_of(self.cmap, cp) {
            Some((first, glyph)) => glyph.saturating_add(cp - first),
            None => match range_of(self.cmsh, cp) {
                Some((_, glyph)) => glyph,
                None => return 0,
            },
        };
        if g < self.glyphs as u32 {
            g as u16
        } else {
            0
        }
    }

    /// The font's axes and the instance baked, when the font is variable.
    pub fn variation(&self) -> Option<Variation<'a>> {
        Variation::parse(self.section(TAG_FVAR)?)
    }

    /// The glyph variation sequence `base` + `selector` draws: the font's
    /// mapping of the sequence (`uvs`), else the base's own glyph, the
    /// selector ignored, as Unicode has an unsupported sequence shown.
    /// Whether the font maps the sequence is [`Pack::maps_sequence`].
    pub fn variant(&self, base: u32, selector: u32) -> u16 {
        match self.sequence(base, selector) {
            Some(g) if g < u32::from(self.glyphs) => g as u16,
            Some(_) => 0,
            None => self.glyph(base),
        }
    }

    /// Whether the font maps variation sequence `base` + `selector`.
    pub fn maps_sequence(&self, base: u32, selector: u32) -> bool {
        self.sequence(base, selector).is_some()
    }

    fn sequence(&self, base: u32, selector: u32) -> Option<u32> {
        let u = self.uvs;
        let n = le::u32_at(u, 0).unwrap_or(0) as usize;
        let (mut lo, mut hi) = (0usize, n);
        let want = (selector, base);
        while lo < hi {
            let mid = lo.midpoint(hi);
            let at = 4 + mid * 12;
            let key = (le::u32_at(u, at)?, le::u32_at(u, at + 4)?);
            match key.cmp(&want) {
                core::cmp::Ordering::Less => lo = mid + 1,
                core::cmp::Ordering::Greater => hi = mid,
                core::cmp::Ordering::Equal => return le::u32_at(u, at + 8),
            }
        }
        None
    }

    /// Whether the face maps `cp` to a glyph.
    pub fn has(&self, cp: u32) -> bool {
        self.glyph(cp) != 0
    }

    /// The `cmap` ranges: `(first, last, glyph of first)`.
    pub fn ranges(&self) -> impl Iterator<Item = (u32, u32, u32)> + 'a {
        let c = self.cmap;
        let n = le::u32_at(c, 0).unwrap_or(0) as usize;
        (0..n).map(move |i| {
            let at = 4 + i * 12;
            (
                le::u32_at(c, at).unwrap_or(0),
                le::u32_at(c, at + 4).unwrap_or(0),
                le::u32_at(c, at + 8).unwrap_or(0),
            )
        })
    }

    /// A glyph's advance, font units.
    pub fn advance(&self, glyph: u16) -> u16 {
        le::u16_at(self.hmtx, glyph as usize * 2).unwrap_or(0)
    }

    pub fn metrics(&self) -> Metrics {
        self.section(TAG_METRICS)
            .and_then(Metrics::from_bytes)
            .unwrap_or_default()
    }

    /// The family name, the subfamily name, the weight and the style.
    pub fn name(&self) -> (&'a [u8], &'a [u8], u16, u8) {
        let Some(s) = self.section(TAG_NAME) else {
            return (&[], &[], 400, STYLE_NORMAL);
        };
        let weight = le::u16_at(s, 0).unwrap_or(400);
        let style = s.get(2).copied().unwrap_or(0);
        let fl = le::u16_at(s, 4).unwrap_or(0) as usize;
        let sl = le::u16_at(s, 6).unwrap_or(0) as usize;
        let family = s.get(8..8 + fl).unwrap_or(&[]);
        let sub = s.get(8 + fl..8 + fl + sl).unwrap_or(&[]);
        (family, sub, weight, style)
    }

    /// The SHA-256 of the font file the pack was baked from.
    pub fn source_digest(&self) -> Option<&'a [u8]> {
        self.section(TAG_SOURCE_DIGEST).filter(|d| d.len() == 32)
    }

    /// The number of strikes.
    pub fn strikes(&self) -> usize {
        self.section(TAG_STRIKES)
            .and_then(|s| le::u32_at(s, 0))
            .unwrap_or(0) as usize
    }

    /// The ppem of strike `i`.
    pub fn strike_ppem(&self, i: usize) -> Option<u16> {
        let s = self.section(TAG_STRIKES)?;
        if i >= self.strikes() {
            return None;
        }
        le::u16_at(s, 4 + i * 8)
    }

    /// The strike for `ppem`, when the pack has one.
    pub fn strike(&self, ppem: u16) -> Option<Strike<'a>> {
        Strike::parse(self.strike_bytes(ppem)?)
    }

    /// The bytes of the strike for `ppem`, when the pack has one: from the
    /// strike's first byte to the next strike's, or to the end of the
    /// strikes section for the last. They are a sub-slice of the pack, so
    /// a reader that keeps the pack in place can name the strike by its
    /// offset in it.
    pub fn strike_bytes(&self, ppem: u16) -> Option<&'a [u8]> {
        let s = self.section(TAG_STRIKES)?;
        let n = self.strikes();
        let mut start = None;
        for i in 0..n {
            if le::u16_at(s, 4 + i * 8)? == ppem {
                start = Some(le::u32_at(s, 4 + i * 8 + 4)? as usize);
                break;
            }
        }
        let start = start?;
        let mut end = s.len();
        for i in 0..n {
            let off = le::u32_at(s, 4 + i * 8 + 4)? as usize;
            if off > start && off < end {
                end = off;
            }
        }
        s.get(start..end)
    }
}

/// A `picture` pack's colour glyphs (`cglf`), read in place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ColourGlyphs<'a> {
    count: usize,
    ids: &'a [u8],
    entries: &'a [u8],
}

impl<'a> ColourGlyphs<'a> {
    /// The table at the front of `s`: `None` when it does not fit or its
    /// ids are not strictly increasing.
    pub fn parse(s: &'a [u8]) -> Option<ColourGlyphs<'a>> {
        let count = le::u32_at(s, 0)? as usize;
        let ids_end = count.checked_mul(2)?.checked_add(4)?;
        let ids = s.get(4..ids_end)?;
        let e0 = ids_end.checked_add(3)? & !3;
        let entries = s.get(e0..e0.checked_add(count.checked_mul(4)?)?)?;
        let mut last = None;
        for i in 0..count {
            let g = le::read_u16(ids, i * 2);
            if last.is_some_and(|l| g <= l) {
                return None;
            }
            last = Some(g);
        }
        Some(ColourGlyphs {
            count,
            ids,
            entries,
        })
    }

    /// Glyphs with a colour drawing.
    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// The font's glyph id at position `index`.
    pub fn glyph(&self, index: usize) -> Option<u16> {
        if index >= self.count {
            return None;
        }
        le::u16_at(self.ids, index * 2)
    }

    /// The picture entry the glyph at position `index` draws.
    pub fn entry(&self, index: usize) -> Option<u32> {
        if index >= self.count {
            return None;
        }
        le::u32_at(self.entries, index * 4)
    }

    /// The position of the font's glyph `glyph`, when it has a colour
    /// drawing.
    pub fn position(&self, glyph: u16) -> Option<usize> {
        let (mut lo, mut hi) = (0usize, self.count);
        while lo < hi {
            let mid = lo.midpoint(hi);
            let g = le::u16_at(self.ids, mid * 2)?;
            if g == glyph {
                return Some(mid);
            }
            if g < glyph {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        None
    }
}

/// One glyph's bitmap in a strike.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bitmap<'a> {
    pub w: u16,
    pub h: u16,
    pub left: i16,
    pub top: i16,
    /// `h` rows: `w` bytes each for a8, `(w + 7) / 8` for a1, `4 w` for
    /// rgba8.
    pub data: &'a [u8],
}

/// The glyph bitmaps at one ppem.
#[derive(Clone, Copy)]
pub struct Strike<'a> {
    pub ppem: u16,
    count: usize,
    ids: &'a [u8],
    entries: &'a [u8],
    bits: &'a [u8],
}

impl<'a> Strike<'a> {
    /// The strike at the front of `s`; `None` when its tables do not fit.
    pub fn parse(s: &'a [u8]) -> Option<Strike<'a>> {
        let ppem = le::u16_at(s, 0)?;
        let count = le::u32_at(s, 4)? as usize;
        let ids_end = count.checked_mul(2)?.checked_add(8)?;
        let ids = s.get(8..ids_end)?;
        let e0 = ids_end.checked_add(3)? & !3;
        let e1 = e0.checked_add(count.checked_mul(STRIKE_ENTRY)?)?;
        let entries = s.get(e0..e1)?;
        let bits = s.get(e1..)?;
        Some(Strike {
            ppem,
            count,
            ids,
            entries,
            bits,
        })
    }

    /// The number of glyphs the strike draws.
    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Whether the strike's bytes are exactly its header, tables and the
    /// bitmaps its entries name in `format`: every bitmap lies inside the
    /// bitmap bytes and the last one ends them. A strike handed over as a
    /// byte string of a stated length (a draw-list resource) is usable only
    /// when this holds.
    pub fn covers(&self, format: u8) -> bool {
        let mut end = 0usize;
        for i in 0..self.count {
            let e = i * STRIKE_ENTRY;
            let (Some(w), Some(h), Some(off)) = (
                le::u16_at(self.entries, e),
                le::u16_at(self.entries, e + 2),
                le::u32_at(self.entries, e + 8),
            ) else {
                return false;
            };
            let Some(stop) = (off as usize).checked_add(row_bytes(format, w) * h as usize) else {
                return false;
            };
            if stop > self.bits.len() {
                return false;
            }
            end = end.max(stop);
        }
        end == self.bits.len()
    }

    /// The rows the glyph at position `index` of the entry table covers:
    /// its bitmap's first row above the baseline and its height. `None`
    /// past the strike.
    #[inline]
    pub fn rows(&self, index: usize) -> Option<(i16, u16)> {
        if index >= self.count {
            return None;
        }
        let e = index * STRIKE_ENTRY;
        Some((
            le::u16_at(self.entries, e + 6)? as i16,
            le::u16_at(self.entries, e + 2)?,
        ))
    }

    /// The bitmap of the glyph at position `index` of the entry table, its
    /// rows in `format`: how a reader that names glyphs by position (a draw
    /// list) looks one up, with no search. `None` past the strike, or when
    /// the entry names bytes the strike does not hold. A glyph that draws
    /// nothing (a space) has a 0×0 bitmap.
    pub fn entry(&self, index: usize, format: u8) -> Option<Bitmap<'a>> {
        if index >= self.count {
            return None;
        }
        let e = index * STRIKE_ENTRY;
        let w = le::u16_at(self.entries, e)?;
        let h = le::u16_at(self.entries, e + 2)?;
        let left = le::u16_at(self.entries, e + 4)? as i16;
        let top = le::u16_at(self.entries, e + 6)? as i16;
        let off = le::u32_at(self.entries, e + 8)? as usize;
        let len = row_bytes(format, w).checked_mul(h as usize)?;
        let data = self.bits.get(off..off.checked_add(len)?)?;
        Some(Bitmap {
            w,
            h,
            left,
            top,
            data,
        })
    }

    /// The position in the entry table of the font's glyph `glyph`, when
    /// the strike has it.
    pub fn position(&self, glyph: u16) -> Option<usize> {
        let (mut lo, mut hi) = (0usize, self.count);
        while lo < hi {
            let mid = lo.midpoint(hi);
            let g = le::u16_at(self.ids, mid * 2)?;
            if g == glyph {
                return Some(mid);
            }
            if g < glyph {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        None
    }

    /// The bitmap for the font's glyph `glyph`, when the strike has it. A
    /// glyph that draws nothing (a space) has a 0×0 bitmap.
    pub fn bitmap(&self, glyph: u16, format: u8) -> Option<Bitmap<'a>> {
        self.entry(self.position(glyph)?, format)
    }
}

/// Bytes in one bitmap row of `w` pixels.
pub const fn row_bytes(format: u8, w: u16) -> usize {
    match format {
        FORMAT_A1 => (w as usize).div_ceil(8),
        FORMAT_RGBA8 => 4 * w as usize,
        _ => w as usize,
    }
}
