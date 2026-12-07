//! The baker's params, as text: `sizes` (comma-separated whole pixel sizes),
//! `scales` (comma-separated device pixel ratios in eighths: `1`, `1.25`,
//! `1.5`, `2`, …; each strike is a size times a scale, rounded to the nearest
//! whole pixel per em), `format` (a `GLYPH_FORMATS` name), `chars` (CSS
//! `unicode-range` syntax: `U+0020-007E, U+00A0-00FF, U+2026`) and the text
//! of a `chars_from` file (UTF-8; every character in it). The code points
//! `chars` and `chars_from` name are gathered in a [`CharSet`], a bit per
//! code point, and read back as sorted ranges; neither given, every code
//! point the font maps is kept.
//!
//! The colour params: `current_color` (an RGBA colour in hex, the text
//! colour an `rgba8` bake gives the layers that paint it) and `palettes`
//! (palettes derived at bake time, CSS `@font-palette-values`):
//!
//! ```text
//! palettes = item (";" item)*
//! item     = base [":" override ("," override)*]
//! base     = <palette index> | "light" | "dark"
//! override = <entry index> "=" colour
//! colour   = ["#"] rrggbb | ["#"] rrggbbaa
//! ```
//!
//! Each item appends one palette after the font's: a copy of `base`
//! (`base-palette`) with each override's entry replaced (`override-colors`).
//! `light` and `dark` are the font's first palette flagged for that
//! background, else palette 0; an index past the font's palettes is
//! palette 0, and an override past its entries is ignored, as CSS ignores
//! them. Whitespace around any token is ignored; empty items are skipped.
//!
//! `variations` names the instance a variable font is baked at, CSS
//! `font-variation-settings` without the quotes:
//!
//! ```text
//! variations = setting ("," setting)*
//! setting    = tag [" "] ["="] [" "] number   (an "=" or a space between)
//! tag        = four ASCII characters, 0x20..=0x7E
//! number     = ["-" | "+"] digits ["." digits]
//! ```
//!
//! Values are user units (`wght=700,wdth=87.5`), at most 32767 either
//! side of 0, kept as 16.16 (rounded).

use super::gp;

pub const MAX_PPEMS: usize = 64;

/// Why the params are refused (messages are the module's `OPTION_ERRORS`).
pub const E_FORMAT: u8 = 0;
pub const E_SIZES: u8 = 1;
pub const E_SCALES: u8 = 2;
pub const E_STRIKES: u8 = 3;
pub const E_CHARS: u8 = 4;
pub const E_CURRENT_COLOR: u8 = 5;
pub const E_PALETTES: u8 = 6;
pub const E_VARIATIONS: u8 = 7;

/// Bytes a [`CharSet`] takes: a bit per code point through U+10FFFF.
pub const CHAR_SET_BYTES: usize = 0x11_0000 / 8;

/// The one range a set given with no code points reads back as: past
/// U+10FFFF, so no code point is in it and the pack keeps none (where no
/// ranges at all keep every one).
pub const NONE: (u32, u32) = (0x11_0000, 0x11_0000);

/// The code points to keep: a bit each, and whether any list named one.
pub struct CharSet<'a> {
    bits: &'a mut [u8],
    /// `chars` or `chars_from` was given, so the set stands even when it is
    /// empty; otherwise every code point the font maps is kept.
    given: bool,
}

impl<'a> CharSet<'a> {
    /// An empty set over `bits`, which must hold [`CHAR_SET_BYTES`].
    pub fn new(bits: &'a mut [u8]) -> Option<CharSet<'a>> {
        let bits = bits.get_mut(..CHAR_SET_BYTES)?;
        bits.fill(0);
        Some(CharSet { bits, given: false })
    }

    pub fn add(&mut self, cp: u32) {
        if cp <= 0x10_FFFF {
            self.bits[(cp / 8) as usize] |= 1 << (cp % 8);
        }
    }

    /// Add `a..=b`.
    pub fn add_range(&mut self, a: u32, b: u32) {
        for cp in a..=b.min(0x10_FFFF) {
            self.add(cp);
        }
    }

    pub fn has(&self, cp: u32) -> bool {
        cp <= 0x10_FFFF && self.bits[(cp / 8) as usize] & (1 << (cp % 8)) != 0
    }

    /// Write the set's ranges (runs of consecutive code points), sorted
    /// and disjoint, into `out`; how many there are, which an empty `out`
    /// counts. A set given with no code points is [`NONE`].
    pub fn write_ranges(&self, out: &mut [(u32, u32)]) -> usize {
        let mut n = 0;
        let mut start = None;
        for cp in 0..=0x11_0000u32 {
            match (start, self.has(cp)) {
                (None, true) => start = Some(cp),
                (Some(a), false) => {
                    if let Some(slot) = out.get_mut(n) {
                        *slot = (a, cp - 1);
                    }
                    n += 1;
                    start = None;
                }
                _ => {}
            }
        }
        if n == 0 && self.given {
            if let Some(slot) = out.first_mut() {
                *slot = NONE;
            }
            n = 1;
        }
        n
    }
}

/// Whether `cp` is in `ranges`, which are sorted and disjoint; empty
/// ranges hold every code point.
pub fn in_ranges(ranges: &[(u32, u32)], cp: u32) -> bool {
    if ranges.is_empty() {
        return true;
    }
    let (mut lo, mut hi) = (0usize, ranges.len());
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let (a, b) = ranges[mid];
        if cp < a {
            hi = mid;
        } else if cp > b {
            lo = mid + 1;
        } else {
            return true;
        }
    }
    false
}

/// Add the characters of a `chars_from` file to `set`: UTF-8 text, every
/// character in it, the C0 controls (U+0000–U+001F) skipped. Invalid
/// UTF-8 is refused with the byte offset of the first byte that is not.
pub fn chars_from(text: &[u8], set: &mut CharSet) -> Result<(), usize> {
    set.given = true;
    let mut at = 0;
    while at < text.len() {
        let b0 = text[at];
        let (len, mut cp, min) = match b0 {
            0x00..=0x7F => (1, u32::from(b0), 0),
            0xC2..=0xDF => (2, u32::from(b0 & 0x1F), 0x80),
            0xE0..=0xEF => (3, u32::from(b0 & 0x0F), 0x800),
            0xF0..=0xF4 => (4, u32::from(b0 & 0x07), 0x1_0000),
            _ => return Err(at),
        };
        for i in 1..len {
            match text.get(at + i) {
                Some(&b) if b & 0xC0 == 0x80 => cp = cp << 6 | u32::from(b & 0x3F),
                _ => return Err(at),
            }
        }
        if cp < min || cp > 0x10_FFFF || (0xD800..=0xDFFF).contains(&cp) {
            return Err(at);
        }
        if cp >= 0x20 {
            set.add(cp);
        }
        at += len;
    }
    Ok(())
}

fn trim(mut s: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = s {
        s = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = s {
        s = rest;
    }
    s
}

fn number(s: &[u8]) -> Option<u32> {
    let s = trim(s);
    if s.is_empty() || s.len() > 6 {
        return None;
    }
    let mut v = 0u32;
    for &c in s {
        if !c.is_ascii_digit() {
            return None;
        }
        v = v * 10 + (c - b'0') as u32;
    }
    Some(v)
}

/// A scale in eighths: a whole number, or one with a fraction that is a
/// whole number of eighths (`1.5` is 12, `1.125` is 9); `None` for any other
/// text, `1.3` among it.
fn eighths(s: &[u8]) -> Option<u32> {
    let s = trim(s);
    let (whole, frac) = match s.iter().position(|&c| c == b'.') {
        Some(dot) if dot + 1 < s.len() => (&s[..dot], &s[dot + 1..]),
        Some(_) => return None,
        None => (s, &b""[..]),
    };
    if (whole.is_empty() && frac.is_empty()) || frac.len() > 3 {
        return None;
    }
    let whole = if whole.is_empty() { 0 } else { number(whole)? };
    // The fraction in thousandths; an eighth is 125 of them.
    let mut thousandths = 0u32;
    for i in 0..3 {
        let d = match frac.get(i) {
            Some(&c) if c.is_ascii_digit() => (c - b'0') as u32,
            Some(_) => return None,
            None => 0,
        };
        thousandths = thousandths * 10 + d;
    }
    thousandths
        .is_multiple_of(125)
        .then(|| whole * 8 + thousandths / 125)
}

fn hex(s: &[u8]) -> Option<u32> {
    if s.is_empty() || s.len() > 6 {
        return None;
    }
    let mut v = 0u32;
    for &c in s {
        let d = fluxor_abi::wire::hex::nibble(c)?;
        v = v << 4 | d as u32;
    }
    Some(v)
}

fn list(s: &[u8]) -> impl Iterator<Item = &[u8]> {
    s.split(|&c| c == b',').map(trim).filter(|p| !p.is_empty())
}

/// One `unicode-range` item: `U+X`, `U+X-Y`, or `U+X??` (wildcards).
fn range(s: &[u8]) -> Option<(u32, u32)> {
    let s = trim(s);
    let body = match s {
        [b'U' | b'u', b'+', rest @ ..] => rest,
        _ => return None,
    };
    if let Some(dash) = body.iter().position(|&c| c == b'-') {
        let (a, b) = (hex(&body[..dash])?, hex(&body[dash + 1..])?);
        return (a <= b && b <= 0x10_FFFF).then_some((a, b));
    }
    let q = body.iter().filter(|&&c| c == b'?').count();
    if q > 0 {
        let digits = &body[..body.len() - q];
        if body[body.len() - q..].iter().any(|&c| c != b'?') {
            return None;
        }
        let base = if digits.is_empty() { 0 } else { hex(digits)? } << (4 * q);
        let top = base | ((1u32 << (4 * q)) - 1);
        return (top <= 0x10_FFFF).then_some((base, top));
    }
    let a = hex(body)?;
    (a <= 0x10_FFFF).then_some((a, a))
}

/// Why the params are refused: one of the `E_*` codes, and the item it
/// refuses (empty when the refusal is of the whole list).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal<'a> {
    pub code: u8,
    pub item: &'a [u8],
}

/// Add the code points a `chars` list names to `set`; or the item that is
/// not a `unicode-range`.
pub fn chars<'a>(chars: &'a [u8], set: &mut CharSet) -> Result<(), Refusal<'a>> {
    for item in list(chars) {
        let (a, b) = range(item).ok_or(Refusal {
            code: E_CHARS,
            item,
        })?;
        set.add_range(a, b);
        set.given = true;
    }
    Ok(())
}

/// The format byte and the number of ppems; or why `sizes`, `scales` or
/// `format` is refused.
pub fn parse<'a>(
    sizes: &'a [u8],
    scales: &'a [u8],
    format: &'a [u8],
    ppems: &mut [u16; MAX_PPEMS],
) -> Result<(u8, usize), Refusal<'a>> {
    let refuse = |code: u8, item: &'a [u8]| Refusal { code, item };
    let format = match trim(format) {
        b"" | b"a8" => gp::FORMAT_A8,
        b"a1" => gp::FORMAT_A1,
        b"picture" => gp::FORMAT_PICTURE,
        b"rgba8" => gp::FORMAT_RGBA8,
        other => return Err(refuse(E_FORMAT, other)),
    };
    let sizes = if trim(sizes).is_empty() {
        b"16" as &[u8]
    } else {
        sizes
    };
    let scales = if trim(scales).is_empty() {
        b"1" as &[u8]
    } else {
        scales
    };
    let mut n = 0;
    for size_text in list(sizes) {
        let size = number(size_text)
            .filter(|&v| v > 0 && v <= 1024)
            .ok_or(refuse(E_SIZES, size_text))?;
        for scale_text in list(scales) {
            let scale = eighths(scale_text)
                .filter(|&v| v > 0 && v <= 64)
                .ok_or(refuse(E_SCALES, scale_text))?;
            // The nearest whole pixel; a half rounds up.
            let ppem = ((size * scale + 4) / 8) as u16;
            if !ppems[..n].contains(&ppem) {
                if n == MAX_PPEMS {
                    return Err(refuse(E_STRIKES, b""));
                }
                ppems[n] = ppem;
                n += 1;
            }
        }
    }
    // Insertion sort: core's sorts reference a panic PIC modules cannot link.
    for i in 1..n {
        let mut j = i;
        while j > 0 && ppems[j - 1] > ppems[j] {
            ppems.swap(j - 1, j);
            j -= 1;
        }
    }
    Ok((format, n))
}

/// An RGBA colour in hex: `rrggbbaa`, or `rrggbb` (opaque), a `#` before
/// either allowed.
pub fn colour(text: &[u8]) -> Option<[u8; 4]> {
    let t = trim(text);
    let t = match t {
        [b'#', rest @ ..] => rest,
        _ => t,
    };
    if t.len() != 6 && t.len() != 8 {
        return None;
    }
    let mut c = [0u8, 0, 0, 255];
    for (i, pair) in t.chunks_exact(2).enumerate() {
        let hi = fluxor_abi::wire::hex::nibble(pair[0])?;
        let lo = fluxor_abi::wire::hex::nibble(pair[1])?;
        c[i] = hi << 4 | lo;
    }
    Some(c)
}

/// The palette a derived palette copies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Base {
    /// A palette of the font, by index.
    Index(u16),
    /// The font's first palette for a light background.
    Light,
    /// The font's first palette for a dark background.
    Dark,
}

/// One step of reading the `palettes` param: a palette begins from its
/// base, or an entry of the palette begun last takes a colour.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Derived {
    Palette(Base),
    Colour(u16, [u8; 4]),
}

/// Read the `palettes` param, calling `f` for each palette and each
/// override in order: the number of palettes it derives, or the item that
/// is not one.
pub fn derived<'a>(text: &'a [u8], mut f: impl FnMut(Derived)) -> Result<u16, Refusal<'a>> {
    let mut n = 0u16;
    for item in text.split(|&c| c == b';').map(trim) {
        if item.is_empty() {
            continue;
        }
        let refuse = Refusal {
            code: E_PALETTES,
            item,
        };
        let (base, overrides) = match item.iter().position(|&c| c == b':') {
            Some(at) => (trim(&item[..at]), &item[at + 1..]),
            None => (item, &b""[..]),
        };
        let base = match base {
            b"light" => Base::Light,
            b"dark" => Base::Dark,
            other => Base::Index(
                number(other)
                    .and_then(|v| u16::try_from(v).ok())
                    .ok_or(refuse)?,
            ),
        };
        n = n.checked_add(1).ok_or(refuse)?;
        f(Derived::Palette(base));
        for o in list(overrides) {
            let eq = o.iter().position(|&c| c == b'=').ok_or(refuse)?;
            let entry = number(&o[..eq])
                .and_then(|v| u16::try_from(v).ok())
                .ok_or(refuse)?;
            let c = colour(&o[eq + 1..]).ok_or(refuse)?;
            f(Derived::Colour(entry, c));
        }
    }
    Ok(n)
}

/// A `variations` value: a decimal number of user units, 16.16, rounded;
/// `None` past ±32767 or not a number.
fn fixed(s: &[u8]) -> Option<i32> {
    let (neg, s) = match s {
        [b'-', rest @ ..] => (true, rest),
        [b'+', rest @ ..] => (false, rest),
        _ => (false, s),
    };
    let (whole, frac) = match s.iter().position(|&c| c == b'.') {
        Some(at) => (&s[..at], &s[at + 1..]),
        None => (s, &b""[..]),
    };
    if (whole.is_empty() && frac.is_empty())
        || whole.len() > 5
        || !whole.iter().chain(frac).all(u8::is_ascii_digit)
    {
        return None;
    }
    let mut v = 0i64;
    for &c in whole {
        v = v * 10 + i64::from(c - b'0');
    }
    // Nine places are finer than 1/65536; the rest cannot change the
    // rounded value.
    let (mut f, mut scale) = (0i64, 1i64);
    for &c in frac.iter().take(9) {
        f = f * 10 + i64::from(c - b'0');
        scale *= 10;
    }
    let v = (v << 16) + (f * 65536 * 2 + scale).checked_div(2 * scale)?;
    if v > 32767 << 16 {
        return None;
    }
    Some(if neg { -v } else { v } as i32)
}

/// Read the `variations` param, calling `f` with each setting's tag and its
/// value (16.16) in order: the number of settings, or the item that is
/// not one.
pub fn variations<'a>(text: &'a [u8], mut f: impl FnMut(u32, i32)) -> Result<u16, Refusal<'a>> {
    let mut n = 0u16;
    for item in list(text) {
        let refuse = Refusal {
            code: E_VARIATIONS,
            item,
        };
        let [a, b, c, d, sep, rest @ ..] = item else {
            return Err(refuse);
        };
        let tag = [*a, *b, *c, *d];
        if !tag.iter().all(|t| (0x20..=0x7E).contains(t)) || !matches!(sep, b'=' | b' ' | b'\t') {
            return Err(refuse);
        }
        let rest = match (sep, trim(rest)) {
            (b'=', r) => r,
            (_, [b'=', r @ ..]) => trim(r),
            (_, r) => r,
        };
        let value = fixed(rest).ok_or(refuse)?;
        n = n.checked_add(1).ok_or(refuse)?;
        f(u32::from_be_bytes(tag), value);
    }
    Ok(n)
}
