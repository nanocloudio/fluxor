//! Reading a WOFF 1.0 font (W3C WOFF File Format 1.0): its tables, each
//! stored or zlib-compressed, unwrapped into the sfnt they came from.
//!
//! The sfnt written is the flavor, a table directory in the WOFF's order and
//! each table four-byte aligned, which is all `ttf::Font` reads. Checksums
//! are copied, not recomputed: nothing downstream reads them. Metadata and
//! private blocks are not read.
//!
//! Every malformed font is refused, never guessed at: a table that reaches
//! past the file, a compressed table longer than its original, a zlib
//! stream that is not one, inflates to another length or fails its Adler-32.

use fluxor_sdk::archive::inflate::Inflate;

use super::ttf::{be16, be32};

pub const SIGNATURE: u32 = 0x774F_4646; // "wOFF"

const HEADER: usize = 44;
const ENTRY: usize = 20;
const SFNT_HEADER: usize = 12;
const SFNT_ENTRY: usize = 16;

/// Why a WOFF cannot be unwrapped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WoffError {
    /// The header or table directory is malformed.
    Header,
    /// Table `n` (in directory order) is malformed: out of the file, longer
    /// compressed than original, or a zlib stream that does not decode to
    /// its length.
    Table(u16),
    /// The sfnt does not fit the buffer given for it.
    Room,
}

/// Whether `data` is a WOFF 1.0 font.
pub fn is_woff(data: &[u8]) -> bool {
    be32(data, 0) == Some(SIGNATURE)
}

/// The bytes the sfnt inside `woff` takes, computed from its directory (not
/// trusted from `totalSfntSize`).
pub fn sfnt_len(woff: &[u8]) -> Result<usize, WoffError> {
    let n = usize::from(be16(woff, 12).ok_or(WoffError::Header)?);
    let mut len = SFNT_HEADER + n * SFNT_ENTRY;
    for i in 0..n {
        let at = HEADER + i * ENTRY;
        let orig = be32(woff, at + 12).ok_or(WoffError::Header)? as usize;
        len = len
            .checked_add(orig.checked_add(3).ok_or(WoffError::Header)? & !3)
            .ok_or(WoffError::Header)?;
    }
    Ok(len)
}

/// Write the sfnt inside `woff` to `out`, returning its length. `inflate`
/// is the decoder's state, which the caller holds (about 37 KiB).
pub fn unwrap(woff: &[u8], out: &mut [u8], inflate: &mut Inflate) -> Result<usize, WoffError> {
    if !is_woff(woff) || woff.len() < HEADER {
        return Err(WoffError::Header);
    }
    let flavor = be32(woff, 4).ok_or(WoffError::Header)?;
    if be32(woff, 8) != Some(woff.len() as u32) || be16(woff, 14) != Some(0) {
        return Err(WoffError::Header);
    }
    let n = be16(woff, 12).ok_or(WoffError::Header)?;
    if n == 0 || woff.len() < HEADER + usize::from(n) * ENTRY {
        return Err(WoffError::Header);
    }
    let total = sfnt_len(woff)?;
    if total > out.len() {
        return Err(WoffError::Room);
    }
    // The sfnt header: flavor, count and the binary-search fields.
    let mut pow = 1u16;
    let mut log = 0u16;
    while pow * 2 <= n {
        pow *= 2;
        log += 1;
    }
    out[0..4].copy_from_slice(&flavor.to_be_bytes());
    out[4..6].copy_from_slice(&n.to_be_bytes());
    out[6..8].copy_from_slice(&(pow * 16).to_be_bytes());
    out[8..10].copy_from_slice(&log.to_be_bytes());
    out[10..12].copy_from_slice(&(n * 16 - pow * 16).to_be_bytes());
    let mut data_at = SFNT_HEADER + usize::from(n) * SFNT_ENTRY;
    for i in 0..n {
        let at = HEADER + usize::from(i) * ENTRY;
        let bad = WoffError::Table(i);
        let tag = be32(woff, at).ok_or(bad)?;
        let offset = be32(woff, at + 4).ok_or(bad)? as usize;
        let comp = be32(woff, at + 8).ok_or(bad)? as usize;
        let orig = be32(woff, at + 12).ok_or(bad)? as usize;
        let checksum = be32(woff, at + 16).ok_or(bad)?;
        let src = woff
            .get(offset..offset.checked_add(comp).ok_or(bad)?)
            .ok_or(bad)?;
        let dst = &mut out[data_at..data_at + orig];
        if comp == orig {
            dst.copy_from_slice(src);
        } else if comp < orig {
            unzlib(src, dst, inflate).ok_or(bad)?;
        } else {
            return Err(bad);
        }
        // Zero the padding: the buffer may hold anything.
        let padded = (orig + 3) & !3;
        out[data_at + orig..data_at + padded].fill(0);
        let rec = SFNT_HEADER + usize::from(i) * SFNT_ENTRY;
        out[rec..rec + 4].copy_from_slice(&tag.to_be_bytes());
        out[rec + 4..rec + 8].copy_from_slice(&checksum.to_be_bytes());
        out[rec + 8..rec + 12].copy_from_slice(&(data_at as u32).to_be_bytes());
        out[rec + 12..rec + 16].copy_from_slice(&(orig as u32).to_be_bytes());
        data_at += padded;
    }
    Ok(total)
}

/// Inflate one zlib stream (RFC 1950) into exactly `out`: the header,
/// DEFLATE data that ends where `out` does, and an Adler-32 of `out`.
pub fn unzlib(src: &[u8], out: &mut [u8], inflate: &mut Inflate) -> Option<()> {
    let (cmf, flg) = (*src.first()?, *src.get(1)?);
    // Method 8 (DEFLATE), a window of at most 32 KiB, no preset dictionary.
    if cmf & 0x0F != 8 || cmf >> 4 > 7 || flg & 0x20 != 0 {
        return None;
    }
    if (u16::from(cmf) << 8 | u16::from(flg)) % 31 != 0 {
        return None;
    }
    inflate.reset();
    let mut input = &src[2..];
    let mut made = 0;
    // Once `out` is full the decoder still has to read the end of the final
    // block, which it does only with room to write: it gets one byte more,
    // and a byte written there is a stream longer than its table.
    let mut over = [0u8; 1];
    loop {
        let room = if made < out.len() {
            &mut out[made..]
        } else {
            &mut over[..]
        };
        let p = inflate.inflate(input, room).ok()?;
        input = &input[p.consumed..];
        if made == out.len() && p.produced > 0 {
            return None;
        }
        made += p.produced;
        if p.done {
            break;
        }
        if p.consumed == 0 && p.produced == 0 {
            // Out of input before the final block ended.
            return None;
        }
    }
    if made != out.len() {
        return None;
    }
    // Bytes the bit buffer read past the stream's end come back first.
    let mut trailer = [0u8; 4];
    let mut got = 0;
    while got < 4 {
        match inflate.spare() {
            Some(b) => {
                trailer[got] = b;
                got += 1;
            }
            None => break,
        }
    }
    let rest = 4 - got;
    trailer[got..].copy_from_slice(input.get(..rest)?);
    if input.len() != rest || u32::from_be_bytes(trailer) != adler32(out) {
        return None;
    }
    Some(())
}

/// Adler-32 (RFC 1950 §8).
pub fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in data.chunks(5552) {
        for &x in chunk {
            a += u32::from(x);
            b += a;
        }
        a %= MOD;
        b %= MOD;
    }
    b << 16 | a
}
