//! Reading a WOFF 2.0 font (W3C WOFF File Format 2.0): its tables, one
//! Brotli stream, rebuilt into the sfnt they came from.
//!
//! Three steps, each into a buffer the caller sizes from the one before:
//! [`stream_len`] and [`decompress`] the tables' data, then [`sfnt_bound`]
//! and [`rebuild`] the sfnt. The `glyf`/`loca` transform (version 0) is
//! undone: each glyph is rebuilt from its streams as a TrueType glyph and
//! `loca` regenerated in the format the transform names. So is the `hmtx`
//! transform (version 1), its left side bearings taken from the glyphs'
//! `xMin`. Other tables, and `glyf`/`loca` under the null transform
//! (version 3), are copied. The sfnt is the flavor, a table directory in
//! the WOFF 2.0 order with each table's checksum, and each table four-byte
//! aligned, which is all `ttf::Font` reads. Metadata and private blocks are
//! not read.
//!
//! Every malformed font is refused, never guessed at: a header that is not
//! the file's, a collection, a transform that does not exist, a Brotli
//! stream that does not decode to the tables' lengths, a glyph whose streams
//! run out or disagree, a rebuilt table that is not its declared length.

use fluxor_sdk::archive::brotli::{self, Brotli};

use crate::ttf::{be16, be32};

pub const SIGNATURE: u32 = 0x774F_4632; // "wOF2"
const TTCF: u32 = 0x7474_6366;

const HEADER: usize = 48;
const SFNT_HEADER: usize = 12;
const SFNT_ENTRY: usize = 16;

const GLYF: u32 = 0x676C_7966;
const LOCA: u32 = 0x6C6F_6361;
const HMTX: u32 = 0x686D_7478;
const HHEA: u32 = 0x6868_6561;
const MAXP: u32 = 0x6D61_7870;
/// The contour count `glyf` gives a composite glyph.
const COMPOSITE_CONTOURS: i16 = -1;

/// The known tags a table directory entry names by index (0 to 62).
static KNOWN_TAGS: [u8; 252] = *b"cmapheadhheahmtxmaxpnameOS/2postcvt fpgmglyflocaprepCFF VORGEBDTEBLCgasphdmxkernLTSHPCLTVDMXvheavmtxBASEGDEFGPOSGSUBEBSCJSTFMATHCBDTCBLCCOLRCPALSVG sbixacntavarbdatblocbslncvarfdscfeatfmtxfvargvarhstyjustlcarmortmorxopbdproptrakZapfSilfGlatGlocFeatSill";

/// Why a WOFF 2.0 font cannot be unwrapped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Woff2Error {
    /// The header or table directory is malformed.
    Header,
    /// A font collection (`ttcf`).
    Collection,
    /// Table `n` (in directory order) names a transform that does not
    /// exist, a length that does not fit, or a tag twice.
    Table(u16),
    /// The Brotli stream does not decode to the tables' data.
    Stream(brotli::Error),
    /// The transformed `glyf` does not rebuild.
    Glyf,
    /// The transformed `hmtx` does not rebuild.
    Hmtx,
    /// The output does not fit the buffer given for it.
    Room,
}

/// Whether `data` is a WOFF 2.0 font.
pub fn is_woff2(data: &[u8]) -> bool {
    be32(data, 0) == Some(SIGNATURE)
}

/// A UIntBase128 (WOFF 2.0 §4.1): at most five bytes, no leading zero,
/// no overflow.
fn base128(d: &[u8], at: &mut usize) -> Option<u32> {
    let mut v = 0u32;
    for i in 0..5 {
        let b = *d.get(*at)?;
        *at += 1;
        if i == 0 && b == 0x80 {
            return None;
        }
        if v & 0xFE00_0000 != 0 {
            return None;
        }
        v = (v << 7) | u32::from(b & 0x7F);
        if b & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

/// A 255UInt16 (WOFF 2.0 §4.1).
fn u255(d: &[u8], at: &mut usize) -> Option<u16> {
    let code = *d.get(*at)?;
    *at += 1;
    let next = |at: &mut usize| -> Option<u16> {
        let b = *d.get(*at)?;
        *at += 1;
        Some(u16::from(b))
    };
    match code {
        253 => {
            let v = be16(d, *at)?;
            *at += 2;
            Some(v)
        }
        254 => Some(next(at)? + 506),
        255 => Some(next(at)? + 253),
        c => Some(u16::from(c)),
    }
}

/// One table directory entry.
#[derive(Clone, Copy)]
struct Entry {
    tag: u32,
    /// The transform version, 0 to 3.
    version: u8,
    /// The table's length in the sfnt.
    orig: u32,
    /// Its data's length in the stream.
    len: u32,
    /// Its data's offset in the stream.
    at: usize,
}

impl Entry {
    fn transformed(&self) -> bool {
        match self.tag {
            GLYF | LOCA => self.version == 0,
            _ => self.version != 0,
        }
    }
}

/// The header fields the rest reads, after checking them.
struct Header {
    flavor: u32,
    tables: u16,
    /// Where the compressed stream starts, and its length.
    stream_at: usize,
    stream_len: usize,
}

fn header(w: &[u8]) -> Result<Header, Woff2Error> {
    let bad = Woff2Error::Header;
    if !is_woff2(w) || w.len() < HEADER {
        return Err(bad);
    }
    let flavor = be32(w, 4).ok_or(bad)?;
    if flavor == TTCF {
        return Err(Woff2Error::Collection);
    }
    if be32(w, 8) != Some(w.len() as u32) || be16(w, 14) != Some(0) {
        return Err(bad);
    }
    let tables = be16(w, 12).ok_or(bad)?;
    if tables == 0 {
        return Err(bad);
    }
    let compressed = be32(w, 20).ok_or(bad)? as usize;
    // The directory's end is where the stream starts.
    let mut at = HEADER;
    for i in 0..tables {
        entry(w, &mut at, 0).ok_or(Woff2Error::Table(i))?;
    }
    if at.checked_add(compressed).is_none_or(|end| end > w.len()) {
        return Err(bad);
    }
    Ok(Header {
        flavor,
        tables,
        stream_at: at,
        stream_len: compressed,
    })
}

/// Read the directory entry at `*at`, its data at `stream` in the stream.
fn entry(w: &[u8], at: &mut usize, stream: usize) -> Option<Entry> {
    let flags = *w.get(*at)?;
    *at += 1;
    let index = usize::from(flags & 0x3F);
    let tag = if index == 63 {
        let t = be32(w, *at)?;
        *at += 4;
        t
    } else {
        be32(&KNOWN_TAGS, index * 4)?
    };
    let version = flags >> 6;
    let orig = base128(w, at)?;
    let mut e = Entry {
        tag,
        version,
        orig,
        len: orig,
        at: stream,
    };
    match (tag, version) {
        (GLYF | LOCA, 0 | 3) | (HMTX, 0 | 1) | (_, 0) => {}
        _ => return None,
    }
    if e.transformed() {
        e.len = base128(w, at)?;
        if tag == LOCA && e.len != 0 {
            return None;
        }
    }
    Some(e)
}

/// Walk the directory: `f` meets each entry, with its index.
fn entries<F: FnMut(u16, Entry) -> Result<(), Woff2Error>>(
    w: &[u8],
    h: &Header,
    mut f: F,
) -> Result<(), Woff2Error> {
    let mut at = HEADER;
    let mut stream = 0usize;
    for i in 0..h.tables {
        let e = entry(w, &mut at, stream).ok_or(Woff2Error::Table(i))?;
        stream = stream
            .checked_add(e.len as usize)
            .ok_or(Woff2Error::Table(i))?;
        f(i, e)?;
    }
    Ok(())
}

/// The bytes the decompressed stream takes: every table's data.
pub fn stream_len(w: &[u8]) -> Result<usize, Woff2Error> {
    let h = header(w)?;
    let mut total = 0usize;
    entries(w, &h, |_, e| {
        total = e.at + e.len as usize;
        Ok(())
    })?;
    Ok(total)
}

/// Decompress the tables' data into `stream`, which must be exactly
/// [`stream_len`] bytes.
pub fn decompress(w: &[u8], stream: &mut [u8], brotli: &mut Brotli) -> Result<(), Woff2Error> {
    let h = header(w)?;
    let src = &w[h.stream_at..h.stream_at + h.stream_len];
    let n = brotli.decompress(src, stream).map_err(Woff2Error::Stream)?;
    if n != stream.len() {
        return Err(Woff2Error::Stream(brotli::Error::Length));
    }
    Ok(())
}

/// The transformed `glyf` header (WOFF 2.0 §5.1): its streams' places.
struct Glyf<'a> {
    glyphs: usize,
    long_loca: bool,
    contours: &'a [u8],
    points: &'a [u8],
    flags: &'a [u8],
    glyph: &'a [u8],
    composite: &'a [u8],
    bbox_bits: &'a [u8],
    bbox: &'a [u8],
    instructions: &'a [u8],
    overlap: Option<&'a [u8]>,
}

impl<'a> Glyf<'a> {
    fn parse(t: &'a [u8]) -> Option<Glyf<'a>> {
        let options = be16(t, 2)?;
        let glyphs = usize::from(be16(t, 4)?);
        let format = be16(t, 6)?;
        if be16(t, 0)? != 0 || format > 1 || options & !1 != 0 {
            return None;
        }
        let mut at = 36usize;
        let mut take = |n: usize| -> Option<&'a [u8]> {
            let s = t.get(at..at.checked_add(n)?)?;
            at += n;
            Some(s)
        };
        let size = |i: usize| be32(t, 8 + i * 4).map(|v| v as usize);
        let contours = take(size(0)?)?;
        let points = take(size(1)?)?;
        let flags = take(size(2)?)?;
        let glyph = take(size(3)?)?;
        let composite = take(size(4)?)?;
        let bbox_all = take(size(5)?)?;
        let instructions = take(size(6)?)?;
        let overlap = if options & 1 != 0 {
            Some(take(glyphs.div_ceil(8))?)
        } else {
            None
        };
        if contours.len() != glyphs * 2 {
            return None;
        }
        let bits = (glyphs.div_ceil(32)) * 4;
        let bbox_bits = bbox_all.get(..bits)?;
        Some(Glyf {
            glyphs,
            long_loca: format == 1,
            contours,
            points,
            flags,
            glyph,
            composite,
            bbox_bits,
            bbox: &bbox_all[bits..],
            instructions,
            overlap,
        })
    }

    /// The most bytes the rebuilt `glyf` can take: each glyph's header,
    /// fields and padding, two bytes an end point, five a point (flag and
    /// coordinates), and the composite and instruction bytes as they are.
    fn bound(&self) -> usize {
        self.glyphs * 17
            + 2 * self.points.len()
            + 5 * self.flags.len()
            + self.composite.len()
            + self.instructions.len()
    }
}

/// The bytes the sfnt can take, at most, given the decompressed `stream`.
pub fn sfnt_bound(w: &[u8], stream: &[u8]) -> Result<usize, Woff2Error> {
    let h = header(w)?;
    let mut len = SFNT_HEADER + usize::from(h.tables) * SFNT_ENTRY;
    entries(w, &h, |_, e| {
        let n = if e.tag == GLYF && e.transformed() {
            let t = stream
                .get(e.at..e.at + e.len as usize)
                .ok_or(Woff2Error::Glyf)?;
            Glyf::parse(t).ok_or(Woff2Error::Glyf)?.bound()
        } else {
            e.orig as usize
        };
        len = len.checked_add((n + 3) & !3).ok_or(Woff2Error::Header)?;
        Ok(())
    })?;
    Ok(len)
}

/// A cursor over one stream of the transformed `glyf`.
struct Cursor<'a> {
    d: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn byte(&mut self) -> Option<u8> {
        let b = *self.d.get(self.at)?;
        self.at += 1;
        Some(b)
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.d.get(self.at..self.at.checked_add(n)?)?;
        self.at += n;
        Some(s)
    }
    fn u16(&mut self) -> Option<u16> {
        let v = be16(self.d, self.at)?;
        self.at += 2;
        Some(v)
    }
    fn u255(&mut self) -> Option<u16> {
        u255(self.d, &mut self.at)
    }
}

/// Bytes appended to the output, failing when it is full.
struct Out<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl Out<'_> {
    fn bytes(&mut self, b: &[u8]) -> Option<()> {
        let d = self.buf.get_mut(self.len..self.len.checked_add(b.len())?)?;
        d.copy_from_slice(b);
        self.len += b.len();
        Some(())
    }
    fn u16(&mut self, v: u16) -> Option<()> {
        self.bytes(&v.to_be_bytes())
    }
    fn pad4(&mut self) -> Option<()> {
        while !self.len.is_multiple_of(4) {
            self.bytes(&[0])?;
        }
        Some(())
    }
}

/// One coordinate delta from a triplet (WOFF 2.0 §5.2): its flag (the
/// on-curve bit stripped) and data bytes.
fn triplet(flag: u8, c: &mut Cursor) -> Option<(i32, i32)> {
    let sign = |f: u8, v: i32| if f & 1 != 0 { v } else { -v };
    let f = flag & 0x7F;
    let n = match f {
        0..=83 => 1,
        84..=119 => 2,
        120..=123 => 3,
        _ => 4,
    };
    let d = c.take(n)?;
    let b = |i: usize| i32::from(d[i]);
    let fi = i32::from(f);
    Some(match f {
        0..=9 => (0, sign(f, ((fi & 14) << 7) + b(0))),
        10..=19 => (sign(f, (((fi - 10) & 14) << 7) + b(0)), 0),
        20..=83 => {
            let b0 = fi - 20;
            (
                sign(f, 1 + (b0 & 0x30) + (b(0) >> 4)),
                sign(f >> 1, 1 + ((b0 & 0x0C) << 2) + (b(0) & 0x0F)),
            )
        }
        84..=119 => {
            let b0 = fi - 84;
            (
                sign(f, 1 + ((b0 / 12) << 8) + b(0)),
                sign(f >> 1, 1 + (((b0 % 12) >> 2) << 8) + b(1)),
            )
        }
        120..=123 => (
            sign(f, (b(0) << 4) + (b(1) >> 4)),
            sign(f >> 1, ((b(1) & 0x0F) << 8) + b(2)),
        ),
        _ => (
            sign(f, (b(0) << 8) + b(1)),
            sign(f >> 1, (b(2) << 8) + b(3)),
        ),
    })
}

/// Rebuild `glyf` and `loca` from the transformed `glyf` `t` into `glyf`
/// and `loca`; their lengths.
fn rebuild_glyf(t: &[u8], glyf: &mut [u8], loca: &mut [u8]) -> Option<(usize, usize)> {
    let g = Glyf::parse(t)?;
    let mut points = Cursor { d: g.points, at: 0 };
    let mut flags = Cursor { d: g.flags, at: 0 };
    let mut glyph = Cursor { d: g.glyph, at: 0 };
    let mut composite = Cursor {
        d: g.composite,
        at: 0,
    };
    let mut bbox = Cursor { d: g.bbox, at: 0 };
    let mut instructions = Cursor {
        d: g.instructions,
        at: 0,
    };
    let mut out = Out { buf: glyf, len: 0 };
    let entry = if g.long_loca { 4 } else { 2 };
    let loca_len = (g.glyphs + 1) * entry;
    let loca = loca.get_mut(..loca_len)?;
    let put_loca = |loca: &mut [u8], i: usize, off: usize| -> Option<()> {
        if g.long_loca {
            loca[i * 4..i * 4 + 4].copy_from_slice(&u32::try_from(off).ok()?.to_be_bytes());
        } else {
            let half = u16::try_from(off / 2).ok()?;
            loca[i * 2..i * 2 + 2].copy_from_slice(&half.to_be_bytes());
        }
        Some(())
    };
    for i in 0..g.glyphs {
        put_loca(loca, i, out.len)?;
        let contours = be16(g.contours, i * 2)? as i16;
        let has_bbox = g.bbox_bits[i / 8] & (0x80 >> (i % 8)) != 0;
        let explicit = if has_bbox { Some(bbox.take(8)?) } else { None };
        if contours == 0 {
            if has_bbox {
                return None;
            }
            continue;
        }
        if contours < 0 {
            if contours != COMPOSITE_CONTOURS {
                return None;
            }
            let bb = explicit?;
            out.u16(0xFFFF)?;
            out.bytes(bb)?;
            // Components to the last, noting whether instructions follow.
            let start = composite.at;
            let mut instructed = false;
            loop {
                let flags = composite.u16()?;
                composite.u16()?;
                let mut n = if flags & 0x0001 != 0 { 4 } else { 2 };
                if flags & 0x0008 != 0 {
                    n += 2;
                } else if flags & 0x0040 != 0 {
                    n += 4;
                } else if flags & 0x0080 != 0 {
                    n += 8;
                }
                composite.take(n)?;
                instructed |= flags & 0x0100 != 0;
                if flags & 0x0020 == 0 {
                    break;
                }
            }
            out.bytes(&g.composite[start..composite.at])?;
            if instructed {
                let n = glyph.u255()?;
                out.u16(n)?;
                out.bytes(instructions.take(usize::from(n))?)?;
            }
        } else {
            simple(
                contours as u16,
                explicit,
                g.overlap.is_some_and(|o| o[i / 8] & (0x80 >> (i % 8)) != 0),
                &mut points,
                &mut flags,
                &mut glyph,
                &mut instructions,
                &mut out,
            )?;
        }
        out.pad4()?;
    }
    put_loca(loca, g.glyphs, out.len)?;
    Some((out.len, loca_len))
}

/// Rebuild one simple glyph as a TrueType glyph: points from triplets,
/// flags and coordinates in their short forms where they fit.
#[allow(
    clippy::too_many_arguments,
    reason = "a glyph is rebuilt from the several transformed streams it is cut from"
)]
fn simple(
    contours: u16,
    explicit: Option<&[u8]>,
    overlap: bool,
    points: &mut Cursor,
    flags: &mut Cursor,
    glyph: &mut Cursor,
    instructions: &mut Cursor,
    out: &mut Out,
) -> Option<()> {
    let header = out.len;
    out.u16(contours)?;
    out.bytes(&[0; 8])?;
    let mut total = 0usize;
    for _ in 0..contours {
        let n = usize::from(points.u255()?);
        total = total.checked_add(n)?;
        if total == 0 || total > 0x1_0000 {
            return None;
        }
        out.u16((total - 1) as u16)?;
    }
    // The coordinates come after the instructions, so walk the triplets
    // once for the bounding box and the flags' sizes, then again to write.
    let (flags_at, glyph_at) = (flags.at, glyph.at);
    let (mut x, mut y) = (0i32, 0i32);
    let (mut x0, mut y0, mut x1, mut y1) = (i32::MAX, i32::MAX, i32::MIN, i32::MIN);
    for _ in 0..total {
        let f = flags.byte()?;
        let (dx, dy) = triplet(f, glyph)?;
        x += dx;
        y += dy;
        x0 = x0.min(x);
        y0 = y0.min(y);
        x1 = x1.max(x);
        y1 = y1.max(y);
    }
    let n = glyph.u255()?;
    out.u16(n)?;
    out.bytes(instructions.take(usize::from(n))?)?;
    let after = glyph.at;
    // Flags, then x, then y, each a pass over the triplets.
    for pass in 0..3 {
        flags.at = flags_at;
        glyph.at = glyph_at;
        for k in 0..total {
            let f = flags.byte()?;
            let (dx, dy) = triplet(f, glyph)?;
            let mut tf = if f & 0x80 == 0 { 0x01u8 } else { 0 };
            if k == 0 && overlap {
                tf |= 0x40;
            }
            match dx {
                0 => tf |= 0x10,
                1..=255 => tf |= 0x12,
                -255..=-1 => tf |= 0x02,
                _ => {}
            }
            match dy {
                0 => tf |= 0x20,
                1..=255 => tf |= 0x24,
                -255..=-1 => tf |= 0x04,
                _ => {}
            }
            let d = if pass == 1 { dx } else { dy };
            match pass {
                0 => out.bytes(&[tf])?,
                _ if d == 0 => {}
                _ if (-255..=255).contains(&d) => out.bytes(&[d.unsigned_abs() as u8])?,
                _ => out.u16(i16::try_from(d).ok()? as u16)?,
            }
        }
    }
    glyph.at = after;
    let bb = match explicit {
        Some(b) => [be16(b, 0)?, be16(b, 2)?, be16(b, 4)?, be16(b, 6)?],
        None => [
            i16::try_from(x0).ok()? as u16,
            i16::try_from(y0).ok()? as u16,
            i16::try_from(x1).ok()? as u16,
            i16::try_from(y1).ok()? as u16,
        ],
    };
    for (i, v) in bb.iter().enumerate() {
        out.buf[header + 2 + i * 2..header + 4 + i * 2].copy_from_slice(&v.to_be_bytes());
    }
    Some(())
}

/// Rebuild `hmtx` from its transform (WOFF 2.0 §5.4) into `out`: advances
/// as given, left side bearings as given or each glyph's `xMin`.
fn rebuild_hmtx(
    t: &[u8],
    glyphs: usize,
    metrics: usize,
    glyf: &[u8],
    loca: &[u8],
    long_loca: bool,
    out: &mut [u8],
) -> Option<()> {
    let flags = *t.first()?;
    if flags & !3 != 0 || flags == 0 || metrics == 0 || metrics > glyphs {
        return None;
    }
    let mut c = Cursor { d: t, at: 1 };
    let advances = c.take(metrics * 2)?;
    let lsbs = if flags & 1 == 0 {
        Some(c.take(metrics * 2)?)
    } else {
        None
    };
    let mono = if flags & 2 == 0 {
        Some(c.take((glyphs - metrics) * 2)?)
    } else {
        None
    };
    if c.at != t.len() || out.len() != metrics * 2 + glyphs * 2 {
        return None;
    }
    let x_min = |g: usize| -> Option<[u8; 2]> {
        let (a, b) = if long_loca {
            (be32(loca, g * 4)? as usize, be32(loca, g * 4 + 4)? as usize)
        } else {
            (
                usize::from(be16(loca, g * 2)?) * 2,
                usize::from(be16(loca, g * 2 + 2)?) * 2,
            )
        };
        if b <= a {
            return Some([0, 0]);
        }
        Some(be16(glyf, a + 2)?.to_be_bytes())
    };
    let mut at = 0;
    for g in 0..glyphs {
        if g < metrics {
            out[at..at + 2].copy_from_slice(&advances[g * 2..g * 2 + 2]);
            at += 2;
        }
        let lsb = match (g < metrics, lsbs, mono) {
            (true, Some(l), _) => [l[g * 2], l[g * 2 + 1]],
            (false, _, Some(m)) => {
                let k = (g - metrics) * 2;
                [m[k], m[k + 1]]
            }
            _ => x_min(g)?,
        };
        out[at..at + 2].copy_from_slice(&lsb);
        at += 2;
    }
    Some(())
}

/// The entry of tag `tag`, with its index, if the directory has it; a tag
/// the directory names twice is malformed.
fn find(w: &[u8], h: &Header, tag: u32) -> Result<Option<(u16, Entry)>, Woff2Error> {
    let mut found = None;
    entries(w, h, |i, e| {
        if e.tag == tag {
            if found.is_some() {
                return Err(Woff2Error::Table(i));
            }
            found = Some((i, e));
        }
        Ok(())
    })?;
    Ok(found)
}

fn checksum(t: &[u8]) -> u32 {
    let mut sum = 0u32;
    for chunk in t.chunks(4) {
        let mut w = [0u8; 4];
        w[..chunk.len()].copy_from_slice(chunk);
        sum = sum.wrapping_add(u32::from_be_bytes(w));
    }
    sum
}

/// Write table record `i`: `tag`, its checksum, where it is and its length.
fn record(out: &mut [u8], i: u16, tag: u32, at: usize, len: usize) {
    let rec = SFNT_HEADER + usize::from(i) * SFNT_ENTRY;
    let sum = checksum(&out[at..at + len]);
    out[rec..rec + 4].copy_from_slice(&tag.to_be_bytes());
    out[rec + 4..rec + 8].copy_from_slice(&sum.to_be_bytes());
    out[rec + 8..rec + 12].copy_from_slice(&(at as u32).to_be_bytes());
    out[rec + 12..rec + 16].copy_from_slice(&(len as u32).to_be_bytes());
}

/// Zero `out[from..]` up to the next four-byte boundary; that boundary.
fn pad(out: &mut [u8], from: usize) -> Result<usize, Woff2Error> {
    let to = (from + 3) & !3;
    out.get_mut(from..to).ok_or(Woff2Error::Room)?.fill(0);
    Ok(to)
}

/// A table's data in the stream.
fn data<'a>(stream: &'a [u8], e: &Entry, i: u16) -> Result<&'a [u8], Woff2Error> {
    stream
        .get(e.at..e.at + e.len as usize)
        .ok_or(Woff2Error::Table(i))
}

/// Write the sfnt from `w` and its decompressed `stream` to `out`, which
/// holds at least [`sfnt_bound`] bytes; the sfnt's length.
///
/// The tables' data need not follow the directory's order: a transformed
/// `glyf`, its `loca` and a transformed `hmtx` (which reads them) come
/// first, then every other table in directory order.
pub fn rebuild(w: &[u8], stream: &[u8], out: &mut [u8]) -> Result<usize, Woff2Error> {
    let h = header(w)?;
    entries(w, &h, |_, e| find(w, &h, e.tag).map(|_| ()))?;
    let glyf = find(w, &h, GLYF)?;
    let loca = find(w, &h, LOCA)?;
    let hmtx = find(w, &h, HMTX)?.filter(|(_, e)| e.transformed());
    let transformed = glyf.is_some_and(|(_, e)| e.transformed());
    if transformed != loca.is_some_and(|(_, e)| e.transformed()) {
        return Err(Woff2Error::Glyf);
    }
    let n = h.tables;
    let dir_len = SFNT_HEADER + usize::from(n) * SFNT_ENTRY;
    if out.len() < dir_len {
        return Err(Woff2Error::Room);
    }
    let mut pow = 1u16;
    let mut log = 0u16;
    while pow * 2 <= n {
        pow *= 2;
        log += 1;
    }
    out[0..4].copy_from_slice(&h.flavor.to_be_bytes());
    out[4..6].copy_from_slice(&n.to_be_bytes());
    out[6..8].copy_from_slice(&(pow * 16).to_be_bytes());
    out[8..10].copy_from_slice(&log.to_be_bytes());
    out[10..12].copy_from_slice(&(n * 16 - pow * 16).to_be_bytes());
    let mut at = dir_len;

    // glyf and loca: glyf rebuilt at `at`, loca past glyf's bound, then
    // moved down to follow glyf.
    let mut placed = None;
    if let (true, Some((gi, ge)), Some((li, le))) = (transformed, glyf, loca) {
        let t = data(stream, &ge, gi)?;
        let g = Glyf::parse(t).ok_or(Woff2Error::Glyf)?;
        let bound = g.bound();
        let loca_len = (g.glyphs + 1) * if g.long_loca { 4 } else { 2 };
        if out.len() < at + bound + loca_len {
            return Err(Woff2Error::Room);
        }
        let (head, tail) = out[at..]
            .split_at_mut_checked(bound)
            .ok_or(Woff2Error::Room)?;
        let (gl, ll) = rebuild_glyf(t, head, tail).ok_or(Woff2Error::Glyf)?;
        if ll != le.orig as usize {
            return Err(Woff2Error::Glyf);
        }
        let lat = pad(out, at + gl)?;
        // Down, so a forward copy never reads a byte it wrote.
        for k in 0..ll {
            out[lat + k] = out[at + bound + k];
        }
        record(out, gi, GLYF, at, gl);
        record(out, li, LOCA, lat, ll);
        placed = Some((at, gl, lat, ll, g.long_loca, g.glyphs));
        at = pad(out, lat + ll)?;
    }

    if let Some((hi, he)) = hmtx {
        let (gat, gl, lat, ll, long_loca, glyphs) = placed.ok_or(Woff2Error::Hmtx)?;
        let maxp = find(w, &h, MAXP)?.ok_or(Woff2Error::Hmtx)?;
        let hhea = find(w, &h, HHEA)?.ok_or(Woff2Error::Hmtx)?;
        let maxp_glyphs = be16(data(stream, &maxp.1, maxp.0)?, 4).ok_or(Woff2Error::Hmtx)?;
        let metrics = be16(data(stream, &hhea.1, hhea.0)?, 34).ok_or(Woff2Error::Hmtx)?;
        if usize::from(maxp_glyphs) != glyphs {
            return Err(Woff2Error::Hmtx);
        }
        let len = he.orig as usize;
        if out.len() < at + len {
            return Err(Woff2Error::Room);
        }
        let (lo, hi_part) = out.split_at_mut_checked(at).ok_or(Woff2Error::Room)?;
        rebuild_hmtx(
            data(stream, &he, hi)?,
            glyphs,
            usize::from(metrics),
            &lo[gat..gat + gl],
            &lo[lat..lat + ll],
            long_loca,
            &mut hi_part[..len],
        )
        .ok_or(Woff2Error::Hmtx)?;
        record(out, hi, HMTX, at, len);
        at = pad(out, at + len)?;
    }

    entries(w, &h, |i, e| {
        if (transformed && (e.tag == GLYF || e.tag == LOCA)) || (e.tag == HMTX && e.transformed()) {
            return Ok(());
        }
        if e.len != e.orig {
            return Err(Woff2Error::Table(i));
        }
        let src = data(stream, &e, i)?;
        out.get_mut(at..at + src.len())
            .ok_or(Woff2Error::Room)?
            .copy_from_slice(src);
        record(out, i, e.tag, at, src.len());
        at = pad(out, at + src.len())?;
        Ok(())
    })?;
    Ok(at)
}
