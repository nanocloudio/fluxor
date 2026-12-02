//! A minimal PNG reader for colour glyph bitmaps (`CBDT`, `sbix`): one
//! non-interlaced image of 8-bit samples, grey, RGB, palette, grey with
//! alpha or RGBA, with `tRNS` transparency, decoded to RGBA8 (not
//! premultiplied). Every chunk's CRC and the zlib stream's Adler-32 are
//! checked. The samples are taken as sRGB: `gAMA`, `cHRM`, `sRGB` and
//! `iCCP` are read past, as every ancillary chunk is.
//!
//! It is the baker's own, not an SDK codec: images belong to Spectra, and
//! this reads only what colour fonts carry.

use fluxor_abi::wire::crc32;
use fluxor_sdk::archive::inflate::Inflate;

use super::woff::unzlib;

/// Why an image is not decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PngError {
    /// Not a PNG, or a chunk, CRC, header or palette that is malformed, or
    /// image data that does not inflate to the image.
    Malformed,
    /// Interlaced, a bit depth other than 8, or an unknown critical chunk.
    Unsupported,
    /// Larger than the work buffer.
    Room,
}

const SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

/// The most pixels on a side.
pub const SIDE_MAX: u32 = 4096;

fn be32(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at + 4)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

/// A decoded image: `w × h` RGBA8 pixels at `work[at..at + 4 w h]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Image {
    pub w: u32,
    pub h: u32,
    pub at: usize,
}

fn paeth(a: u8, b: u8, c: u8) -> u8 {
    let p = i16::from(a) + i16::from(b) - i16::from(c);
    let (pa, pb, pc) = (
        (p - i16::from(a)).abs(),
        (p - i16::from(b)).abs(),
        (p - i16::from(c)).abs(),
    );
    if pa <= pb && pa <= pc {
        a
    } else if pb <= pc {
        b
    } else {
        c
    }
}

/// Decode `png` through `work` (its compressed data, its filtered rows
/// and the RGBA8 pixels, one after another).
pub fn decode(png: &[u8], work: &mut [u8], inflate: &mut Inflate) -> Result<Image, PngError> {
    const BAD: PngError = PngError::Malformed;
    if png.get(..8) != Some(&SIGNATURE[..]) {
        return Err(BAD);
    }
    let mut at = 8;
    let (mut w, mut h, mut ct) = (0u32, 0u32, 0u8);
    let mut palette: &[u8] = &[];
    let mut trns: &[u8] = &[];
    let mut idat = 0usize;
    let mut first = true;
    loop {
        let len = be32(png, at).ok_or(BAD)? as usize;
        let kind = png.get(at + 4..at + 8).ok_or(BAD)?;
        let end = (at + 8).checked_add(len).ok_or(BAD)?;
        let data = png.get(at + 8..end).ok_or(BAD)?;
        let crc = be32(png, end).ok_or(BAD)?;
        if crc32(&png[at + 4..end]) != crc {
            return Err(BAD);
        }
        at = end + 4;
        if first != (kind == b"IHDR") {
            return Err(BAD);
        }
        first = false;
        match kind {
            b"IHDR" => {
                if len != 13 {
                    return Err(BAD);
                }
                w = be32(data, 0).ok_or(BAD)?;
                h = be32(data, 4).ok_or(BAD)?;
                ct = data[9];
                if w == 0 || h == 0 || data[10] != 0 || data[11] != 0 || data[12] > 1 {
                    return Err(BAD);
                }
                if !matches!(ct, 0 | 2 | 3 | 4 | 6) {
                    return Err(BAD);
                }
                if data[8] != 8 || data[12] != 0 {
                    return Err(PngError::Unsupported);
                }
                if w > SIDE_MAX || h > SIDE_MAX {
                    return Err(PngError::Room);
                }
            }
            b"PLTE" => {
                if !len.is_multiple_of(3) || len == 0 || len > 768 {
                    return Err(BAD);
                }
                palette = data;
            }
            b"tRNS" => trns = data,
            b"IDAT" => {
                let dst = work.get_mut(idat..idat + len).ok_or(PngError::Room)?;
                dst.copy_from_slice(data);
                idat += len;
            }
            b"IEND" => break,
            _ if kind[0].is_ascii_uppercase() => return Err(PngError::Unsupported),
            _ => {}
        }
    }
    if ct == 3 && palette.is_empty() {
        return Err(BAD);
    }
    let channels: usize = match ct {
        0 | 3 => 1,
        2 => 3,
        4 => 2,
        _ => 4,
    };
    let (wu, hu) = (w as usize, h as usize);
    let stride = wu * channels;
    let raw_len = hu * (1 + stride);
    let rgba_at = idat + raw_len;
    if work.len() < rgba_at + wu * hu * 4 {
        return Err(PngError::Room);
    }
    let (compressed, rest) = work.split_at_mut_checked(idat).ok_or(PngError::Room)?;
    let (raw, rgba) = rest.split_at_mut_checked(raw_len).ok_or(PngError::Room)?;
    unzlib(compressed, raw, inflate).ok_or(BAD)?;
    // Unfilter in place: each row against the one above it, already
    // unfiltered.
    for y in 0..hu {
        let row = y * (1 + stride);
        let filter = raw[row];
        for i in 0..stride {
            let x = row + 1 + i;
            let a = if i >= channels { raw[x - channels] } else { 0 };
            let b = if y > 0 { raw[x - 1 - stride] } else { 0 };
            let c = if y > 0 && i >= channels {
                raw[x - 1 - stride - channels]
            } else {
                0
            };
            let p = match filter {
                0 => 0,
                1 => a,
                2 => b,
                3 => ((u16::from(a) + u16::from(b)) / 2) as u8,
                4 => paeth(a, b, c),
                _ => return Err(BAD),
            };
            raw[x] = raw[x].wrapping_add(p);
        }
    }
    let key = |i: usize| -> Option<u8> { trns.get(i * 2 + 1).copied() };
    for y in 0..hu {
        let src = &raw[y * (1 + stride) + 1..(y + 1) * (1 + stride)];
        for x in 0..wu {
            let s = &src[x * channels..x * channels + channels];
            let px = match ct {
                0 => {
                    let opaque = trns.len() < 2 || key(0) != Some(s[0]);
                    [s[0], s[0], s[0], if opaque { 255 } else { 0 }]
                }
                2 => {
                    let transparent = trns.len() >= 6
                        && key(0) == Some(s[0])
                        && key(1) == Some(s[1])
                        && key(2) == Some(s[2]);
                    [s[0], s[1], s[2], if transparent { 0 } else { 255 }]
                }
                3 => {
                    let i = usize::from(s[0]);
                    let p = palette.get(i * 3..i * 3 + 3).ok_or(BAD)?;
                    [p[0], p[1], p[2], trns.get(i).copied().unwrap_or(255)]
                }
                4 => [s[0], s[0], s[0], s[1]],
                _ => [s[0], s[1], s[2], s[3]],
            };
            let o = (y * wu + x) * 4;
            rgba[o..o + 4].copy_from_slice(&px);
        }
    }
    Ok(Image { w, h, at: rgba_at })
}
