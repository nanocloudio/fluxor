//! Colour bitmaps: a font's `CBDT`/`CBLC` strikes (image formats 17, 18 and
//! 19, PNG) or its `sbix` strikes (`png ` graphics, and `dupe` references
//! to them), found per glyph, and resampled to the ppem a pack's strike
//! needs with a box filter in linear light.

use super::ttf::{be16, be32, bei16, Font, FontError, T_CBLC};

/// Why a glyph's bitmap is left out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refuse {
    /// A bitmap in a format other than PNG, or a table entry that is
    /// malformed.
    Image,
}

/// One glyph's bitmap, before decoding: its PNG and where it sits at its
/// strike's ppem, in pixels: `left` right of the pen, `top` above the
/// baseline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Source<'a> {
    pub png: &'a [u8],
    pub left: i32,
    pub top: i32,
    pub ppem: u16,
}

enum Tables<'a> {
    Cbdt { cblc: &'a [u8], cbdt: &'a [u8] },
    Sbix { sbix: &'a [u8], glyphs: u16 },
}

/// A font's colour bitmaps.
pub struct Bitmaps<'a> {
    tables: Tables<'a>,
}

impl<'a> Bitmaps<'a> {
    /// The font's `CBDT` and `CBLC`, or else its `sbix`; `Ok(None)` for a
    /// font with neither.
    pub fn parse(font: &Font<'a>) -> Result<Option<Bitmaps<'a>>, FontError> {
        if let Some(cbdt) = font.table(b"CBDT") {
            let cblc = font.table(b"CBLC").ok_or(FontError::Missing(T_CBLC))?;
            if be32(cblc, 4).is_none() {
                return Err(FontError::Malformed(T_CBLC));
            }
            return Ok(Some(Bitmaps {
                tables: Tables::Cbdt { cblc, cbdt },
            }));
        }
        Ok(font.table(b"sbix").map(|sbix| Bitmaps {
            tables: Tables::Sbix {
                sbix,
                glyphs: font.glyphs,
            },
        }))
    }

    /// Strikes in the font.
    fn strikes(&self) -> usize {
        match self.tables {
            Tables::Cbdt { cblc, .. } => be32(cblc, 4).unwrap_or(0) as usize,
            Tables::Sbix { sbix, .. } => be32(sbix, 4).unwrap_or(0) as usize,
        }
    }

    /// Strike `i`'s ppem.
    fn ppem(&self, i: usize) -> Option<u16> {
        match self.tables {
            Tables::Cbdt { cblc, .. } => cblc.get(8 + i * 48 + 45).map(|&p| u16::from(p)),
            Tables::Sbix { sbix, .. } => {
                let strike = be32(sbix, 8 + i * 4)? as usize;
                be16(sbix, strike)
            }
        }
    }

    /// The strike a pack's strike at `ppem` is resampled from: the
    /// smallest at or above it, else the largest.
    pub fn pick(&self, ppem: u16) -> Option<usize> {
        let mut above: Option<(u16, usize)> = None;
        let mut largest: Option<(u16, usize)> = None;
        for i in 0..self.strikes() {
            let Some(p) = self.ppem(i).filter(|&p| p > 0) else {
                continue;
            };
            if p >= ppem && above.is_none_or(|a| p < a.0) {
                above = Some((p, i));
            }
            if largest.is_none_or(|l| p > l.0) {
                largest = Some((p, i));
            }
        }
        above.or(largest).map(|(_, i)| i)
    }

    /// Glyph `glyph`'s bitmap in strike `strike`; `Ok(None)` when the
    /// strike has none for it.
    pub fn glyph(&self, strike: usize, glyph: u16) -> Result<Option<Source<'a>>, Refuse> {
        let ppem = self.ppem(strike).ok_or(Refuse::Image)?;
        match self.tables {
            Tables::Cbdt { cblc, cbdt } => cbdt_glyph(cblc, cbdt, strike, glyph, ppem),
            Tables::Sbix { sbix, glyphs } => sbix_glyph(sbix, glyphs, strike, glyph, ppem, 0),
        }
    }
}

/// Where a glyph's image is: its data's offset and length in `CBDT`, its
/// image format, and for index formats 2 and 5 the shared big metrics'
/// offset in `CBLC`.
type Located = (usize, usize, u16, Option<usize>);

/// The location of `glyph` in an index subtable at `at` covering
/// `first..=last`; `Some(None)` when the subtable holds no image for it.
fn cblc_locate(
    cblc: &[u8],
    at: usize,
    first: u16,
    last: u16,
    glyph: u16,
) -> Option<Option<Located>> {
    let index_format = be16(cblc, at)?;
    let image_format = be16(cblc, at + 2)?;
    let data = be32(cblc, at + 4)? as usize;
    let k = usize::from(glyph - first);
    let n = usize::from(last - first) + 1;
    let found = |off: usize, end: usize, metrics: Option<usize>| {
        (end > off).then_some((data + off, end - off, image_format, metrics))
    };
    Some(match index_format {
        1 => found(
            be32(cblc, at + 8 + k * 4)? as usize,
            be32(cblc, at + 12 + k * 4)? as usize,
            None,
        ),
        3 => found(
            usize::from(be16(cblc, at + 8 + k * 2)?),
            usize::from(be16(cblc, at + 10 + k * 2)?),
            None,
        ),
        2 => {
            let size = be32(cblc, at + 8)? as usize;
            if k >= n {
                return None;
            }
            found(k * size, (k + 1) * size, Some(at + 12))
        }
        4 => {
            let count = be32(cblc, at + 8)? as usize;
            let mut hit = None;
            for i in 0..count {
                let r = at + 12 + i * 4;
                if be16(cblc, r)? == glyph {
                    hit = Some((
                        usize::from(be16(cblc, r + 2)?),
                        usize::from(be16(cblc, r + 6)?),
                    ));
                    break;
                }
            }
            hit.and_then(|(a, b)| found(a, b, None))
        }
        5 => {
            let size = be32(cblc, at + 8)? as usize;
            let count = be32(cblc, at + 20)? as usize;
            let mut hit = None;
            for i in 0..count {
                if be16(cblc, at + 24 + i * 2)? == glyph {
                    hit = Some(i);
                    break;
                }
            }
            hit.and_then(|i| found(i * size, (i + 1) * size, Some(at + 12)))
        }
        _ => return None,
    })
}

fn cbdt_glyph<'a>(
    cblc: &'a [u8],
    cbdt: &'a [u8],
    strike: usize,
    glyph: u16,
    ppem: u16,
) -> Result<Option<Source<'a>>, Refuse> {
    const BAD: Refuse = Refuse::Image;
    let size = 8 + strike * 48;
    let array = be32(cblc, size).ok_or(BAD)? as usize;
    let tables = be32(cblc, size + 8).ok_or(BAD)? as usize;
    for i in 0..tables {
        let r = array + i * 8;
        let first = be16(cblc, r).ok_or(BAD)?;
        let last = be16(cblc, r + 2).ok_or(BAD)?;
        if glyph < first || glyph > last {
            continue;
        }
        let at = array + be32(cblc, r + 4).ok_or(BAD)? as usize;
        let Some((off, len, image_format, metrics)) =
            cblc_locate(cblc, at, first, last, glyph).ok_or(BAD)?
        else {
            return Ok(None);
        };
        let d = cbdt.get(off..off + len).ok_or(BAD)?;
        let signed = |b: &[u8], at: usize| b.get(at).map(|&v| i32::from(v as i8)).ok_or(BAD);
        let (left, top, png_at) = match image_format {
            17 => (signed(d, 2)?, signed(d, 3)?, 9),
            18 => (signed(d, 2)?, signed(d, 3)?, 12),
            19 => {
                let m = metrics.ok_or(BAD)?;
                (signed(cblc, m + 2)?, signed(cblc, m + 3)?, 4)
            }
            _ => return Err(BAD),
        };
        let png_len = be32(d, png_at - 4).ok_or(BAD)? as usize;
        let png = d.get(png_at..png_at + png_len).ok_or(BAD)?;
        return Ok(Some(Source {
            png,
            left,
            top,
            ppem,
        }));
    }
    Ok(None)
}

fn sbix_glyph(
    sbix: &[u8],
    glyphs: u16,
    strike: usize,
    glyph: u16,
    ppem: u16,
    depth: u32,
) -> Result<Option<Source<'_>>, Refuse> {
    const BAD: Refuse = Refuse::Image;
    if glyph >= glyphs || depth > 4 {
        return Err(BAD);
    }
    let s = be32(sbix, 8 + strike * 4).ok_or(BAD)? as usize;
    let g = usize::from(glyph);
    let off = be32(sbix, s + 4 + g * 4).ok_or(BAD)? as usize;
    let end = be32(sbix, s + 8 + g * 4).ok_or(BAD)? as usize;
    if end <= off {
        return Ok(None);
    }
    let d = sbix.get(s + off..s + end).ok_or(BAD)?;
    let x = i32::from(bei16(d, 0).ok_or(BAD)?);
    let y = i32::from(bei16(d, 2).ok_or(BAD)?);
    let payload = d.get(8..).ok_or(BAD)?;
    match d.get(4..8).ok_or(BAD)? {
        b"png " => {
            // The bottom edge sits at `y`: the top is the image's height
            // above it.
            let h = be32(payload, 20).ok_or(BAD)? as i32;
            Ok(Some(Source {
                png: payload,
                left: x,
                top: y + h,
                ppem,
            }))
        }
        b"dupe" => sbix_glyph(
            sbix,
            glyphs,
            strike,
            be16(payload, 0).ok_or(BAD)?,
            ppem,
            depth + 1,
        ),
        _ => Err(BAD),
    }
}

/// sRGB-encoded byte to linear light, as f32 bit patterns.
const LINEAR: [u32; 256] = [
    0x00000000, 0x399F22B4, 0x3A1F22B4, 0x3A6EB40E, 0x3A9F22B4, 0x3AC6EB61, 0x3AEEB40E, 0x3B0B3E5D,
    0x3B1F22B4, 0x3B33070A, 0x3B46EB61, 0x3B5B518E, 0x3B70F18F, 0x3B83E1C6, 0x3B8FE616, 0x3B9C87FD,
    0x3BA9C9B6, 0x3BB7AD6F, 0x3BC6354A, 0x3BD56360, 0x3BE539C1, 0x3BF5BA71, 0x3C0373B6, 0x3C0C6153,
    0x3C15A705, 0x3C1F45BE, 0x3C293E6B, 0x3C3391F7, 0x3C3E4149, 0x3C494D44, 0x3C54B6C9, 0x3C607EB4,
    0x3C6CA5DF, 0x3C792D22, 0x3C830AA9, 0x3C89AF9F, 0x3C9085DC, 0x3C978DC6, 0x3C9EC7C2, 0x3CA63433,
    0x3CADD37D, 0x3CB5A602, 0x3CBDAC21, 0x3CC5E63A, 0x3CCE54AC, 0x3CD6F7D5, 0x3CDFD010, 0x3CE8DDBA,
    0x3CF2212D, 0x3CFB9AC3, 0x3D02A56A, 0x3D0798DD, 0x3D0CA7E6, 0x3D11D2AF, 0x3D171964, 0x3D1C7C30,
    0x3D21FB3C, 0x3D2796B2, 0x3D2D4EBB, 0x3D332381, 0x3D39152B, 0x3D3F23E4, 0x3D454FD2, 0x3D4B991D,
    0x3D51FFEC, 0x3D588468, 0x3D5F26B6, 0x3D65E6FD, 0x3D6CC563, 0x3D73C20E, 0x3D7ADD24, 0x3D810B65,
    0x3D84B793, 0x3D88732E, 0x3D8C3E48, 0x3D9018F4, 0x3D940344, 0x3D97FD49, 0x3D9C0715, 0x3DA020BA,
    0x3DA44A4A, 0x3DA883D6, 0x3DACCD6F, 0x3DB12727, 0x3DB5910F, 0x3DBA0B38, 0x3DBE95B3, 0x3DC33090,
    0x3DC7DBE0, 0x3DCC97B4, 0x3DD1641D, 0x3DD6412B, 0x3DDB2EEE, 0x3DE02D76, 0x3DE53CD4, 0x3DEA5D18,
    0x3DEF8E51, 0x3DF4D090, 0x3DFA23E5, 0x3DFF885E, 0x3E027F06, 0x3E05427F, 0x3E080EA2, 0x3E0AE377,
    0x3E0DC104, 0x3E10A753, 0x3E13966A, 0x3E168E51, 0x3E198F0F, 0x3E1C98AC, 0x3E1FAB30, 0x3E22C6A1,
    0x3E25EB07, 0x3E29186A, 0x3E2C4ED0, 0x3E2F8E42, 0x3E32D6C5, 0x3E362862, 0x3E39831F, 0x3E3CE703,
    0x3E405417, 0x3E43CA60, 0x3E4749E6, 0x3E4AD2AF, 0x3E4E64C3, 0x3E520029, 0x3E55A4E7, 0x3E595305,
    0x3E5D0A89, 0x3E60CB7A, 0x3E6495DF, 0x3E6869BE, 0x3E6C471F, 0x3E702E07, 0x3E741E7E, 0x3E78188B,
    0x3E7C1C33, 0x3E8014BF, 0x3E822039, 0x3E84308B, 0x3E8645B8, 0x3E885FC3, 0x3E8A7EB0, 0x3E8CA281,
    0x3E8ECB3B, 0x3E90F8DF, 0x3E932B72, 0x3E9562F6, 0x3E979F6F, 0x3E99E0E0, 0x3E9C274C, 0x3E9E72B6,
    0x3EA0C321, 0x3EA31890, 0x3EA57307, 0x3EA7D288, 0x3EAA3716, 0x3EACA0B6, 0x3EAF0F68, 0x3EB18332,
    0x3EB3FC15, 0x3EB67A14, 0x3EB8FD34, 0x3EBB8576, 0x3EBE12DE, 0x3EC0A56E, 0x3EC33D2A, 0x3EC5DA14,
    0x3EC87C30, 0x3ECB2380, 0x3ECDD008, 0x3ED081CA, 0x3ED338C9, 0x3ED5F508, 0x3ED8B68A, 0x3EDB7D52,
    0x3EDE4963, 0x3EE11ABF, 0x3EE3F169, 0x3EE6CD65, 0x3EE9AEB5, 0x3EEC955B, 0x3EEF815C, 0x3EF272B8,
    0x3EF56974, 0x3EF86593, 0x3EFB6716, 0x3EFE6E00, 0x3F00BD2B, 0x3F02460C, 0x3F03D1A5, 0x3F055FF7,
    0x3F06F104, 0x3F0884CD, 0x3F0A1B54, 0x3F0BB499, 0x3F0D509F, 0x3F0EEF65, 0x3F1090EF, 0x3F12353D,
    0x3F13DC50, 0x3F15862A, 0x3F1732CC, 0x3F18E237, 0x3F1A946E, 0x3F1C4970, 0x3F1E0140, 0x3F1FBBDE,
    0x3F21794D, 0x3F23398C, 0x3F24FC9F, 0x3F26C285, 0x3F288B41, 0x3F2A56D2, 0x3F2C253C, 0x3F2DF67F,
    0x3F2FCA9C, 0x3F31A194, 0x3F337B6A, 0x3F35581D, 0x3F3737B0, 0x3F391A24, 0x3F3AFF7A, 0x3F3CE7B2,
    0x3F3ED2CF, 0x3F40C0D2, 0x3F42B1BC, 0x3F44A58E, 0x3F469C49, 0x3F4895EF, 0x3F4A9280, 0x3F4C91FF,
    0x3F4E946C, 0x3F5099C9, 0x3F52A216, 0x3F54AD56, 0x3F56BB88, 0x3F58CCAF, 0x3F5AE0CC, 0x3F5CF7DF,
    0x3F5F11EA, 0x3F612EEF, 0x3F634EEE, 0x3F6571E9, 0x3F6797E0, 0x3F69C0D5, 0x3F6BECCA, 0x3F6E1BBF,
    0x3F704DB5, 0x3F7282AE, 0x3F74BAAB, 0x3F76F5AE, 0x3F7933B6, 0x3F7B74C6, 0x3F7DB8DE, 0x3F800000,
];

fn linear(v: u8) -> f32 {
    f32::from_bits(LINEAR[usize::from(v)])
}

/// The sRGB byte whose linear value is nearest `v`.
fn encode(v: f32) -> u8 {
    let (mut lo, mut hi) = (0usize, 255usize);
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        if linear(mid as u8) <= v {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    if lo < 255 && linear(lo as u8 + 1) - v < v - linear(lo as u8) {
        lo += 1;
    }
    lo as u8
}

/// `a / b` rounded toward negative infinity; 0 for `b` 0.
fn floor_div(a: i64, b: i64) -> i64 {
    let (Some(q), Some(r)) = (a.checked_div(b), a.checked_rem(b)) else {
        return 0;
    };
    if (r != 0) && ((a < 0) != (b < 0)) {
        q - 1
    } else {
        q
    }
}

/// Where a `w × h` bitmap at `left`, `top` at ppem `from` lands at ppem
/// `to`: the whole pixels its scaled area touches, as `(left, top, w, h)`.
pub fn placement(w: u32, h: u32, left: i32, top: i32, from: u16, to: u16) -> (i32, i32, u32, u32) {
    let (f, t) = (i64::from(from), i64::from(to));
    let x0 = floor_div(i64::from(left) * t, f);
    let x1 = -floor_div(-(i64::from(left) + i64::from(w)) * t, f);
    // Rows run down from `top`.
    let y0 = floor_div(-i64::from(top) * t, f);
    let y1 = -floor_div(-(-i64::from(top) + i64::from(h)) * t, f);
    (x0 as i32, -y0 as i32, (x1 - x0) as u32, (y1 - y0) as u32)
}

/// The overlap of `[c, c + 1)` and `[a, b)`.
fn overlap(c: usize, a: f32, b: f32) -> f32 {
    let lo = a.max(c as f32);
    let hi = b.min(c as f32 + 1.0);
    if hi > lo {
        hi - lo
    } else {
        0.0
    }
}

/// Resample `src` (`w × h` RGBA8 at `left`, `top`, ppem `from`) to ppem
/// `to` into `out`, laid out by `placement`: each pixel the average of
/// the source area it covers, colours in linear light weighted by their
/// alpha, and the alpha their coverage of the pixel. At the same ppem the
/// pixels are copied.
#[allow(
    clippy::too_many_arguments,
    reason = "a bitmap and both its placements"
)]
pub fn resample(
    src: &[u8],
    w: u32,
    h: u32,
    left: i32,
    top: i32,
    from: u16,
    to: u16,
    out: &mut [u8],
) {
    let (ox, oy, ow, oh) = placement(w, h, left, top, from, to);
    let (wu, hu) = (w as usize, h as usize);
    if from == to {
        let n = wu * hu * 4;
        if let (Some(d), Some(s)) = (out.get_mut(..n), src.get(..n)) {
            d.copy_from_slice(s);
        }
        return;
    }
    let ratio = f32::from(from) / f32::from(to);
    let area = ratio * ratio;
    // Source coordinates of target position `p` (pixels), on each axis.
    let sx = |p: i64| (p as f32 * f32::from(from)) / f32::from(to) - left as f32;
    let sy = |p: i64| (p as f32 * f32::from(from)) / f32::from(to) + top as f32;
    for j in 0..oh as usize {
        let (ya, yb) = (
            sy(-i64::from(oy) + j as i64),
            sy(-i64::from(oy) + j as i64 + 1),
        );
        let r0 = (ya.max(0.0) as usize).min(hu);
        let r1 = (super::raster::ceil(yb).max(0.0) as usize).min(hu);
        for i in 0..ow as usize {
            let (xa, xb) = (
                sx(i64::from(ox) + i as i64),
                sx(i64::from(ox) + i as i64 + 1),
            );
            let c0 = (xa.max(0.0) as usize).min(wu);
            let c1 = (super::raster::ceil(xb).max(0.0) as usize).min(wu);
            let mut acc = [0f32; 4];
            for r in r0..r1 {
                let wy = overlap(r, ya, yb);
                for c in c0..c1 {
                    let wt = wy * overlap(c, xa, xb);
                    let p = &src[(r * wu + c) * 4..(r * wu + c) * 4 + 4];
                    let a = wt * f32::from(p[3]) / 255.0;
                    acc[0] += a * linear(p[0]);
                    acc[1] += a * linear(p[1]);
                    acc[2] += a * linear(p[2]);
                    acc[3] += a;
                }
            }
            let o = (j * ow as usize + i) * 4;
            let Some(px) = out.get_mut(o..o + 4) else {
                return;
            };
            let alpha = (acc[3] / area).min(1.0);
            if acc[3] > 0.0 {
                for k in 0..3 {
                    px[k] = encode(acc[k] / acc[3]);
                }
            } else {
                px[..3].fill(0);
            }
            px[3] = super::raster::floor(alpha * 255.0 + 0.5) as u8;
        }
    }
}
