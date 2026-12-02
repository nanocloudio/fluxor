//! Reading CFF outlines, the `CFF ` table of an OpenType (`OTTO`) font: the
//! INDEXes and DICTs that find a glyph's Type 2 charstring and its
//! subroutines, and the charstring interpreter that turns it into lines and
//! cubic curves.
//!
//! A CID-keyed font (its Top DICT has `ROS`) finds each glyph's Private
//! DICT, and so its local subroutines, through `FDSelect` (format 0 or 3)
//! and `FDArray`. Hints are skipped: stems are counted only to size the
//! `hintmask` and `cntrmask` bytes. Advances come from `hmtx`, so a
//! charstring's leading width is read and dropped. `endchar` with four
//! arguments (`seac`) draws a base and an accent, found by their Standard
//! Encoding codes through the charset.
//!
//! An operator the interpreter does not run (the arithmetic and storage
//! operators, and the reserved ones) fails the glyph with its code, never a
//! guessed outline. So does a malformed charstring: an argument stack past
//! 48, subroutines nested past 10, a subroutine or component that is not
//! there.

use super::ttf::{be16, be32, bei16, FontError, Sink, T_CFF};

const MAX_STACK: usize = 48;
const MAX_SUBR_DEPTH: usize = 10;

/// Why a charstring does not draw.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fail {
    Malformed,
    /// An operator the interpreter does not run: its byte, or `0x0C00 | b`
    /// for the escaped `12 b`.
    Operator(u16),
}

/// A CFF INDEX: `count` objects, addressed by 1-based offsets.
#[derive(Clone, Copy)]
struct Index<'a> {
    data: &'a [u8],
    count: usize,
    off_size: usize,
    /// Where the offset array starts.
    offsets: usize,
    /// The first byte after the INDEX.
    end: usize,
}

impl<'a> Index<'a> {
    fn empty() -> Index<'a> {
        Index {
            data: &[],
            count: 0,
            off_size: 1,
            offsets: 0,
            end: 0,
        }
    }

    fn parse(data: &'a [u8], at: usize) -> Option<Index<'a>> {
        let count = be16(data, at)? as usize;
        if count == 0 {
            return Some(Index {
                data,
                count: 0,
                off_size: 1,
                offsets: at + 2,
                end: at + 2,
            });
        }
        let off_size = *data.get(at + 2)? as usize;
        if !(1..=4).contains(&off_size) {
            return None;
        }
        let mut index = Index {
            data,
            count,
            off_size,
            offsets: at + 3,
            end: 0,
        };
        index.end = index.base().checked_add(index.offset(count)?)?;
        if index.end > data.len() {
            return None;
        }
        Some(index)
    }

    /// Offsets count from the byte before the object data.
    fn base(&self) -> usize {
        self.offsets + (self.count + 1) * self.off_size - 1
    }

    fn offset(&self, i: usize) -> Option<usize> {
        let at = self.offsets + i * self.off_size;
        let b = self.data.get(at..at + self.off_size)?;
        let mut v = 0usize;
        for &x in b {
            v = (v << 8) | x as usize;
        }
        Some(v)
    }

    fn get(&self, i: usize) -> Option<&'a [u8]> {
        if i >= self.count {
            return None;
        }
        let (a, b) = (self.offset(i)?, self.offset(i + 1)?);
        if a == 0 || b < a {
            return None;
        }
        self.data.get(self.base() + a..self.base() + b)
    }
}

/// Walk a DICT: `f` meets each operator (`0x0C00 | b` for the escaped
/// `12 b`) with its operands. Real operands read as zero: none of the
/// entries read here are reals. `None` for a malformed DICT.
fn dict<F: FnMut(u16, &[i32])>(d: &[u8], mut f: F) -> Option<()> {
    let mut ops = [0i32; MAX_STACK];
    let mut n = 0;
    let mut i = 0;
    while let Some(&b) = d.get(i) {
        i += 1;
        let v = match b {
            0..=21 => {
                let op = if b == 12 {
                    let e = *d.get(i)?;
                    i += 1;
                    0x0C00 | e as u16
                } else {
                    b as u16
                };
                f(op, &ops[..n]);
                n = 0;
                continue;
            }
            28 => {
                i += 2;
                bei16(d, i - 2)? as i32
            }
            29 => {
                i += 4;
                be32(d, i - 4)? as i32
            }
            30 => {
                loop {
                    let x = *d.get(i)?;
                    i += 1;
                    if x & 0x0F == 0x0F || x >> 4 == 0x0F {
                        break;
                    }
                }
                0
            }
            32..=246 => b as i32 - 139,
            247..=250 => {
                i += 1;
                (b as i32 - 247) * 256 + *d.get(i - 1)? as i32 + 108
            }
            251..=254 => {
                i += 1;
                -(b as i32 - 251) * 256 - *d.get(i - 1)? as i32 - 108
            }
            _ => return None,
        };
        if n == MAX_STACK {
            return None;
        }
        ops[n] = v;
        n += 1;
    }
    Some(())
}

fn offset(v: i32) -> Option<usize> {
    usize::try_from(v).ok()
}

/// The local subroutines of the Private DICT at `off`, `size` bytes long.
fn private_subrs(data: &[u8], size: i32, off: i32) -> Option<Index<'_>> {
    let (size, off) = (offset(size)?, offset(off)?);
    let p = data.get(off..off.checked_add(size)?)?;
    let mut subrs = None;
    dict(p, |op, a| {
        if op == 19 {
            subrs = a.last().copied();
        }
    })?;
    match subrs {
        Some(s) => Index::parse(data, off.checked_add(offset(s)?)?),
        None => Some(Index::empty()),
    }
}

/// The `Private` entry (size, offset) of a Top or Font DICT.
fn private_of(d: &[u8]) -> Option<Option<(i32, i32)>> {
    let mut private = None;
    dict(d, |op, a| {
        if op == 18 && a.len() >= 2 {
            private = Some((a[a.len() - 2], a[a.len() - 1]));
        }
    })?;
    Some(private)
}

/// The subroutine number bias for an INDEX of `count` subroutines.
fn bias(count: usize) -> i32 {
    if count < 1240 {
        107
    } else if count < 33900 {
        1131
    } else {
        32768
    }
}

/// The Standard Encoding's SIDs for codes 161 to 251 (codes 32 to 126 map to
/// SIDs 1 to 95; the rest are unencoded).
static STANDARD_HIGH: [u8; 91] = [
    96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 0, 111, 112, 113, 114,
    0, 115, 116, 117, 118, 119, 120, 121, 122, 0, 123, 0, 124, 125, 126, 127, 128, 129, 130, 131,
    0, 132, 133, 0, 134, 135, 136, 137, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 138, 0,
    139, 0, 0, 0, 0, 140, 141, 142, 143, 0, 0, 0, 0, 0, 144, 0, 0, 0, 145, 0, 0, 146, 147, 148,
    149,
];

fn standard_sid(code: i32) -> u16 {
    match code {
        32..=126 => code as u16 - 31,
        161..=251 => STANDARD_HIGH[(code - 161) as usize] as u16,
        _ => 0,
    }
}

/// A font's CFF outlines.
pub struct Cff<'a> {
    data: &'a [u8],
    charstrings: Index<'a>,
    gsubrs: Index<'a>,
    /// A name-keyed font's local subroutines.
    lsubrs: Index<'a>,
    /// The charset's offset, or a predefined charset (0, 1, 2).
    charset: usize,
    /// A CID-keyed font's Font DICTs, and its `FDSelect` offset.
    fd_array: Option<Index<'a>>,
    fd_select: usize,
}

impl<'a> Cff<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Cff<'a>, FontError> {
        Cff::read(data).ok_or(FontError::Malformed(T_CFF))
    }

    fn read(data: &'a [u8]) -> Option<Cff<'a>> {
        if *data.first()? != 1 {
            return None;
        }
        let names = Index::parse(data, *data.get(2)? as usize)?;
        let tops = Index::parse(data, names.end)?;
        let strings = Index::parse(data, tops.end)?;
        let gsubrs = Index::parse(data, strings.end)?;
        let top = tops.get(0)?;
        let (mut charstrings, mut charset, mut kind) = (None, 0, 2);
        let (mut ros, mut fd_array, mut fd_select) = (false, None, None);
        dict(top, |op, a| {
            let last = a.last().copied();
            match op {
                15 => charset = last.unwrap_or(0),
                17 => charstrings = last,
                0x0C06 => kind = last.unwrap_or(0),
                0x0C1E => ros = true,
                0x0C24 => fd_array = last,
                0x0C25 => fd_select = last,
                _ => {}
            }
        })?;
        if kind != 2 {
            return None;
        }
        let charstrings = Index::parse(data, offset(charstrings?)?)?;
        if charstrings.count == 0 {
            return None;
        }
        let mut cff = Cff {
            data,
            charstrings,
            gsubrs,
            lsubrs: Index::empty(),
            charset: offset(charset)?,
            fd_array: None,
            fd_select: 0,
        };
        if ros {
            let fds = Index::parse(data, offset(fd_array?)?)?;
            cff.fd_select = offset(fd_select?)?;
            if fds.count == 0 || !matches!(data.get(cff.fd_select), Some(&(0 | 3))) {
                return None;
            }
            cff.fd_array = Some(fds);
        } else if let Some((size, off)) = private_of(top)? {
            cff.lsubrs = private_subrs(data, size, off)?;
        }
        Some(cff)
    }

    /// The Font DICT `FDSelect` assigns `glyph`.
    fn fd_of(&self, glyph: u16) -> Option<usize> {
        let (d, at) = (self.data, self.fd_select);
        match *d.get(at)? {
            0 => d.get(at + 1 + glyph as usize).map(|&fd| fd as usize),
            3 => {
                let ranges = be16(d, at + 1)? as usize;
                for k in 0..ranges {
                    let r = at + 3 + k * 3;
                    let (first, next) = (be16(d, r)?, be16(d, r + 3)?);
                    if glyph >= first && glyph < next {
                        return d.get(r + 2).map(|&fd| fd as usize);
                    }
                }
                None
            }
            _ => None,
        }
    }

    /// The local subroutines `glyph`'s charstring calls.
    fn local_subrs(&self, glyph: u16) -> Option<Index<'a>> {
        let Some(fds) = self.fd_array else {
            return Some(self.lsubrs);
        };
        let fd = fds.get(self.fd_of(glyph)?)?;
        match private_of(fd)? {
            Some((size, off)) => private_subrs(self.data, size, off),
            None => Some(Index::empty()),
        }
    }

    /// The glyph a `seac` component's Standard Encoding code names, through
    /// the charset. A CID-keyed font has no glyph names: its codes are
    /// glyph ids.
    fn glyph_of_code(&self, code: i32) -> Option<u16> {
        if self.fd_array.is_some() {
            return u16::try_from(code).ok();
        }
        let sid = standard_sid(code);
        if sid == 0 {
            return None;
        }
        let glyphs = self.charstrings.count;
        let d = self.data;
        let at = self.charset;
        match at {
            // ISOAdobe: glyph ids are SIDs, up to `zcaron`.
            0 => (sid <= 228 && (sid as usize) < glyphs).then_some(sid),
            // Expert and ExpertSubset hold no Standard Encoding glyph a
            // `seac` names.
            1 | 2 => None,
            _ => {
                let format = *d.get(at)?;
                let mut gid = 1usize;
                let mut p = at + 1;
                while gid < glyphs {
                    let (first, left, step) = match format {
                        0 => (be16(d, p)?, 0, 2),
                        1 => (be16(d, p)?, *d.get(p + 2)? as u16, 3),
                        2 => (be16(d, p)?, be16(d, p + 2)?, 4),
                        _ => return None,
                    };
                    if sid >= first && sid - first <= left {
                        let g = gid + (sid - first) as usize;
                        return (g < glyphs).then_some(g as u16);
                    }
                    gid += left as usize + 1;
                    p += step;
                }
                None
            }
        }
    }

    /// Emit `glyph`'s outline, in font units, to `sink`. A glyph past the
    /// charstrings has none.
    pub fn outline<S: Sink>(&self, glyph: u16, sink: &mut S) -> Result<(), Fail> {
        if glyph as usize >= self.charstrings.count {
            return Ok(());
        }
        let Some(seac) = self.draw(glyph, sink, 0.0, 0.0)? else {
            return Ok(());
        };
        let [adx, ady, bchar, achar] = seac;
        let base = self.glyph_of_code(bchar as i32).ok_or(Fail::Malformed)?;
        let accent = self.glyph_of_code(achar as i32).ok_or(Fail::Malformed)?;
        // A component is a plain glyph: a `seac` inside one is malformed.
        if self.draw(base, sink, 0.0, 0.0)?.is_some()
            || self.draw(accent, sink, adx, ady)?.is_some()
        {
            return Err(Fail::Malformed);
        }
        Ok(())
    }

    /// Run `glyph`'s charstring, offset by (`ox`, `oy`); the `seac`
    /// arguments (adx, ady, bchar, achar) when it ends in one.
    fn draw<S: Sink>(
        &self,
        glyph: u16,
        sink: &mut S,
        ox: f32,
        oy: f32,
    ) -> Result<Option<[f32; 4]>, Fail> {
        let cs = self
            .charstrings
            .get(glyph as usize)
            .ok_or(Fail::Malformed)?;
        let lsubrs = self.local_subrs(glyph).ok_or(Fail::Malformed)?;
        let mut m = Machine {
            sink,
            ox,
            oy,
            x: 0.0,
            y: 0.0,
            stack: [0.0; MAX_STACK],
            n: 0,
            stems: 0,
            width_done: false,
            open: false,
        };
        m.run(cs, lsubrs, self.gsubrs)
    }
}

/// The Type 2 charstring machine: the argument stack, the current point,
/// and the open contour.
struct Machine<'s, S: Sink> {
    sink: &'s mut S,
    ox: f32,
    oy: f32,
    x: f32,
    y: f32,
    stack: [f32; MAX_STACK],
    n: usize,
    stems: usize,
    width_done: bool,
    open: bool,
}

fn abs(v: f32) -> f32 {
    if v < 0.0 {
        -v
    } else {
        v
    }
}

impl<S: Sink> Machine<'_, S> {
    fn push(&mut self, v: f32) -> Result<(), Fail> {
        let slot = self.stack.get_mut(self.n).ok_or(Fail::Malformed)?;
        *slot = v;
        self.n += 1;
        Ok(())
    }

    /// The arguments' first index after the width, which only the first
    /// stack-clearing operator carries, and only when `extra` (it has one
    /// argument more than it takes).
    fn width(&mut self, extra: bool) -> usize {
        if self.width_done {
            return 0;
        }
        self.width_done = true;
        usize::from(extra)
    }

    fn close(&mut self) {
        if self.open {
            self.sink.close();
            self.open = false;
        }
    }

    fn move_by(&mut self, dx: f32, dy: f32) {
        self.close();
        self.x += dx;
        self.y += dy;
        self.sink.move_to(self.x + self.ox, self.y + self.oy);
        self.open = true;
    }

    /// A drawing operator before any moveto starts at the current point.
    fn start(&mut self) {
        if !self.open {
            self.sink.move_to(self.x + self.ox, self.y + self.oy);
            self.open = true;
        }
    }

    fn line_by(&mut self, dx: f32, dy: f32) {
        self.start();
        self.x += dx;
        self.y += dy;
        self.sink.line_to(self.x + self.ox, self.y + self.oy);
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "a Type 2 curve operator takes its three deltas, each an x and a y"
    )]
    fn curve_by(&mut self, dxa: f32, dya: f32, dxb: f32, dyb: f32, dxc: f32, dyc: f32) {
        self.start();
        let (x1, y1) = (self.x + dxa, self.y + dya);
        let (x2, y2) = (x1 + dxb, y1 + dyb);
        self.x = x2 + dxc;
        self.y = y2 + dyc;
        let (ox, oy) = (self.ox, self.oy);
        self.sink
            .cubic_to(x1 + ox, y1 + oy, x2 + ox, y2 + oy, self.x + ox, self.y + oy);
    }

    /// Run a charstring to its `endchar` (or its end).
    fn run<'a>(
        &mut self,
        cs: &'a [u8],
        lsubrs: Index<'a>,
        gsubrs: Index<'a>,
    ) -> Result<Option<[f32; 4]>, Fail> {
        const M: Fail = Fail::Malformed;
        let empty: &[u8] = &[];
        let mut frames = [(empty, 0usize); MAX_SUBR_DEPTH];
        let mut depth = 0;
        let (mut code, mut at) = (cs, 0usize);
        loop {
            let Some(&b) = code.get(at) else {
                // Off the end: back from a subroutine, or the glyph ends.
                if depth == 0 {
                    self.close();
                    return Ok(None);
                }
                depth -= 1;
                (code, at) = frames[depth];
                continue;
            };
            at += 1;
            match b {
                32..=246 => self.push(b as f32 - 139.0)?,
                247..=250 => {
                    let w = *code.get(at).ok_or(M)? as i32;
                    at += 1;
                    self.push(((b as i32 - 247) * 256 + w + 108) as f32)?;
                }
                251..=254 => {
                    let w = *code.get(at).ok_or(M)? as i32;
                    at += 1;
                    self.push((-(b as i32 - 251) * 256 - w - 108) as f32)?;
                }
                28 => {
                    let v = bei16(code, at).ok_or(M)?;
                    at += 2;
                    self.push(v as f32)?;
                }
                255 => {
                    let v = be32(code, at).ok_or(M)? as i32;
                    at += 4;
                    self.push(v as f32 / 65536.0)?;
                }
                10 | 29 => {
                    let (subrs, bias) = if b == 10 {
                        (lsubrs, bias(lsubrs.count))
                    } else {
                        (gsubrs, bias(gsubrs.count))
                    };
                    self.n = self.n.checked_sub(1).ok_or(M)?;
                    let i = self.stack[self.n] as i32 + bias;
                    let sub = usize::try_from(i)
                        .ok()
                        .and_then(|i| subrs.get(i))
                        .ok_or(M)?;
                    let frame = frames.get_mut(depth).ok_or(M)?;
                    *frame = (code, at);
                    depth += 1;
                    (code, at) = (sub, 0);
                }
                11 => {
                    depth = depth.checked_sub(1).ok_or(M)?;
                    (code, at) = frames[depth];
                }
                14 => {
                    let w = self.width(self.n == 1 || self.n == 5);
                    self.close();
                    if self.n - w == 4 {
                        let s = &self.stack;
                        return Ok(Some([s[w], s[w + 1], s[w + 2], s[w + 3]]));
                    }
                    return Ok(None);
                }
                // hstem, vstem, hstemhm, vstemhm
                1 | 3 | 18 | 23 => {
                    let w = self.width(self.n % 2 == 1);
                    self.stems += (self.n - w) / 2;
                    self.n = 0;
                }
                // hintmask, cntrmask: arguments are an implied vstem.
                19 | 20 => {
                    let w = self.width(self.n % 2 == 1);
                    self.stems += (self.n - w) / 2;
                    self.n = 0;
                    at += self.stems.div_ceil(8);
                    if at > code.len() {
                        return Err(M);
                    }
                }
                21 => {
                    let w = self.width(self.n > 2);
                    if self.n < w + 2 {
                        return Err(M);
                    }
                    self.move_by(self.stack[w], self.stack[w + 1]);
                    self.n = 0;
                }
                22 | 4 => {
                    let w = self.width(self.n > 1);
                    if self.n < w + 1 {
                        return Err(M);
                    }
                    let d = self.stack[w];
                    if b == 22 {
                        self.move_by(d, 0.0);
                    } else {
                        self.move_by(0.0, d);
                    }
                    self.n = 0;
                }
                _ => {
                    self.path(b, code, &mut at)?;
                    self.n = 0;
                }
            }
        }
    }

    /// A drawing operator, `12 b` ones included, or an operator not run.
    fn path(&mut self, b: u8, code: &[u8], at: &mut usize) -> Result<(), Fail> {
        let s = self.stack;
        let n = self.n;
        let mut i = 0;
        match b {
            // rlineto
            5 => {
                while i + 2 <= n {
                    self.line_by(s[i], s[i + 1]);
                    i += 2;
                }
            }
            // hlineto, vlineto: alternating
            6 | 7 => {
                let mut horizontal = b == 6;
                while i < n {
                    if horizontal {
                        self.line_by(s[i], 0.0);
                    } else {
                        self.line_by(0.0, s[i]);
                    }
                    horizontal = !horizontal;
                    i += 1;
                }
            }
            // rrcurveto
            8 => {
                while i + 6 <= n {
                    self.curve_by(s[i], s[i + 1], s[i + 2], s[i + 3], s[i + 4], s[i + 5]);
                    i += 6;
                }
            }
            // rcurveline
            24 => {
                while i + 8 <= n {
                    self.curve_by(s[i], s[i + 1], s[i + 2], s[i + 3], s[i + 4], s[i + 5]);
                    i += 6;
                }
                if i + 2 <= n {
                    self.line_by(s[i], s[i + 1]);
                }
            }
            // rlinecurve
            25 => {
                while i + 8 <= n {
                    self.line_by(s[i], s[i + 1]);
                    i += 2;
                }
                if i + 6 <= n {
                    self.curve_by(s[i], s[i + 1], s[i + 2], s[i + 3], s[i + 4], s[i + 5]);
                }
            }
            // vvcurveto: dx1? {dya dxb dyb dyc}+
            26 => {
                let mut dx1 = 0.0;
                if n % 2 == 1 {
                    dx1 = s[0];
                    i = 1;
                }
                while i + 4 <= n {
                    self.curve_by(dx1, s[i], s[i + 1], s[i + 2], 0.0, s[i + 3]);
                    dx1 = 0.0;
                    i += 4;
                }
            }
            // hhcurveto: dy1? {dxa dxb dyb dxc}+
            27 => {
                let mut dy1 = 0.0;
                if n % 2 == 1 {
                    dy1 = s[0];
                    i = 1;
                }
                while i + 4 <= n {
                    self.curve_by(s[i], dy1, s[i + 1], s[i + 2], s[i + 3], 0.0);
                    dy1 = 0.0;
                    i += 4;
                }
            }
            // vhcurveto, hvcurveto: alternating, the last curve taking a
            // fifth argument for its final other-axis delta.
            30 | 31 => {
                let mut horizontal = b == 31;
                while i + 4 <= n {
                    let last = if n - i == 5 { s[i + 4] } else { 0.0 };
                    if horizontal {
                        self.curve_by(s[i], 0.0, s[i + 1], s[i + 2], last, s[i + 3]);
                    } else {
                        self.curve_by(0.0, s[i], s[i + 1], s[i + 2], s[i + 3], last);
                    }
                    horizontal = !horizontal;
                    i += 4;
                }
            }
            12 => {
                let e = *code.get(*at).ok_or(Fail::Malformed)?;
                *at += 1;
                self.escape(e, &s[..n])?;
            }
            _ => return Err(Fail::Operator(b as u16)),
        }
        Ok(())
    }

    /// `12 e`: the flexes are drawn as their two curves, `dotsection` does
    /// nothing; the rest are not run.
    fn escape(&mut self, e: u8, s: &[f32]) -> Result<(), Fail> {
        let need = match e {
            0 => return Ok(()),
            34 => 7,
            35 => 13,
            36 => 9,
            37 => 11,
            _ => return Err(Fail::Operator(0x0C00 | e as u16)),
        };
        if s.len() < need {
            return Err(Fail::Malformed);
        }
        match e {
            // hflex: dx1 dx2 dy2 dx3 dx4 dx5 dx6
            34 => {
                self.curve_by(s[0], 0.0, s[1], s[2], s[3], 0.0);
                self.curve_by(s[4], 0.0, s[5], -s[2], s[6], 0.0);
            }
            // flex: six pairs and a depth
            35 => {
                self.curve_by(s[0], s[1], s[2], s[3], s[4], s[5]);
                self.curve_by(s[6], s[7], s[8], s[9], s[10], s[11]);
            }
            // hflex1: dx1 dy1 dx2 dy2 dx3 dx4 dx5 dy5 dx6
            36 => {
                self.curve_by(s[0], s[1], s[2], s[3], s[4], 0.0);
                self.curve_by(s[5], 0.0, s[6], s[7], s[8], -(s[1] + s[3] + s[7]));
            }
            // flex1: five pairs and d6, along the longer axis of their sum
            _ => {
                let dx = s[0] + s[2] + s[4] + s[6] + s[8];
                let dy = s[1] + s[3] + s[5] + s[7] + s[9];
                self.curve_by(s[0], s[1], s[2], s[3], s[4], s[5]);
                if abs(dx) > abs(dy) {
                    self.curve_by(s[6], s[7], s[8], s[9], s[10], -dy);
                } else {
                    self.curve_by(s[6], s[7], s[8], s[9], -dx, s[10]);
                }
            }
        }
        Ok(())
    }
}
