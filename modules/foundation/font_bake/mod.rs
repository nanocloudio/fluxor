//! font_bake — a font file in, a glyph pack out (`abi::contracts::glyph_pack`).
//!
//! A build-time module: a graph's asset names it through the `@font_baker`
//! bound name, whose stack (`packaging/stack/font_bake.yaml`) meets the
//! build-step interface. It reads the font named by `input` through the FS
//! contract: TrueType, OpenType with CFF outlines (`cff.rs`), or either
//! wrapped in WOFF 1.0 or WOFF 2.0, which it unwraps (`woff.rs`, `woff2.rs`,
//! through the SDK's DEFLATE and Brotli decoders). It bakes the font
//! (`bake.rs`) into a pack with one strike per `size × scale`, in the
//! `format` variant, keeping the code points `chars` names; writes the pack
//! to `output`, or its errors to `diagnostics`; then the exit code to
//! `exit`, and finishes. The pack's source digest is the file's, wrapped or
//! not.
//!
//! The colour formats take the font's own colour drawings: `picture` its
//! `COLR` outlines with `CPAL` palette 0 (`colr.rs`, `picture.rs`), and
//! `rgba8` its `CBDT` or `sbix` PNG bitmaps (`bitmaps.rs`, `png.rs`). A
//! colour glyph the baker does not draw exactly (a gradient, say) is left
//! out of the pack and named on `diagnostics` as a warning; the pack is
//! still made.
//!
//! Fluxor ships no fonts: the project that builds the asset supplies the
//! file.

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;
use core::ptr;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;
use fluxor_sdk::archive::brotli::{self, Brotli};
use fluxor_sdk::archive::inflate::Inflate;
pub use fluxor_sdk::crypto::sha256::*;

use abi::contracts::glyph_pack as gp;
use abi::contracts::storage::fs;

#[path = "bake.rs"]
mod bake;
#[path = "bitmaps.rs"]
mod bitmaps;
#[path = "cff.rs"]
mod cff;
#[path = "closure.rs"]
mod closure;
#[path = "colr.rs"]
mod colr;
#[path = "options.rs"]
mod options;
#[path = "picture.rs"]
mod picture;
#[path = "png.rs"]
mod png;
#[path = "raster.rs"]
mod raster;
#[path = "ttf.rs"]
mod ttf;
#[path = "woff.rs"]
mod woff;
#[path = "woff2.rs"]
mod woff2;

/// The heap's cap: the font, the working buffers and the pack.
const ARENA_BYTES: u32 = 512 * 1024 * 1024;
const MAX_PATH: usize = 240;
const MAX_TEXT: usize = 256;
const READ_CHUNK: usize = 64 * 1024;
/// A channel write is whole or nothing, so it must fit the channel.
const WRITE_CHUNK: usize = 4096;
/// Points of one contour.
const POINTS: usize = 16 * 1024;
/// Accumulation cells: the largest glyph bitmap, about 2000 × 2000 pixels.
const ACC: usize = 4 * 1024 * 1024;
/// The pack buffer's first size, grown by doubling while it is too small.
const OUT_FIRST: usize = 4 * 1024 * 1024;
/// A colour bitmap's PNG data, rows and pixels.
const IMAGE: usize = 8 * 1024 * 1024;
/// Colour glyphs left out that are named one by one; the rest are counted.
const REFUSED: usize = 64;

const PH_READ: u8 = 0;
const PH_BAKE: u8 = 1;
const PH_WRITE: u8 = 2;
const PH_WARN: u8 = 3;
const PH_EXIT: u8 = 4;
const PH_DONE: u8 = 5;

#[repr(C)]
pub struct State {
    syscalls: *const SyscallTable,
    output: i32,
    diagnostics: i32,
    exit: i32,
    input: [u8; MAX_PATH],
    input_len: usize,
    sizes: [u8; MAX_TEXT],
    sizes_len: usize,
    scales: [u8; MAX_TEXT],
    scales_len: usize,
    format: [u8; 16],
    format_len: usize,
    chars: [u8; MAX_TEXT],
    chars_len: usize,
    phase: u8,
    code: i32,
    file: i32,
    font: *mut u8,
    font_cap: usize,
    font_len: usize,
    out: *mut u8,
    out_len: usize,
    sent: usize,
    exit_sent: usize,
    diag: [u8; 4096],
    diag_len: usize,
}

fluxor_rt::module_facts! { state: State, arena: ARENA_BYTES }

fn copy_param(dst: &mut [u8], len: &mut usize, d: *const u8, n: usize) {
    if n == 0 || n > dst.len() {
        return;
    }
    for (i, b) in dst.iter_mut().enumerate().take(n) {
        *b = unsafe { *d.add(i) };
    }
    *len = n;
}

mod params_def {
    use super::*;

    fluxor_rt::define_params! {
        State;

        1, input, str, 0
            => |s, d, len| { copy_param(&mut s.input, &mut s.input_len, d, len); };
        2, sizes, str, 0
            => |s, d, len| { copy_param(&mut s.sizes, &mut s.sizes_len, d, len); };
        3, scales, str, 0
            => |s, d, len| { copy_param(&mut s.scales, &mut s.scales_len, d, len); };
        4, format, str, 0
            => |s, d, len| { copy_param(&mut s.format, &mut s.format_len, d, len); };
        5, chars, str, 0
            => |s, d, len| { copy_param(&mut s.chars, &mut s.chars_len, d, len); };
    }
}

fluxor_rt::name_table!(
    OPTION_ERRORS = [
        b"`format` is a glyph pack format: `a8`, `a1`, `picture` or `rgba8`",
        b"`sizes` lists whole pixel sizes, 1 to 1024, separated by commas",
        b"`scales` lists device pixel ratios in eighths, 0.125 to 8 (1, 1.25, 1.5, 2), separated by commas",
        b"more than 64 strikes",
        b"`chars` is a unicode-range list: `U+0020-007E, U+2026`",
        b"more than 64 `chars` ranges",
    ]
);

fluxor_rt::name_table!(
    TABLES = [
        b"head", b"maxp", b"hhea", b"hmtx", b"loca", b"glyf", b"cmap", b"CFF ", b"COLR", b"CPAL",
        b"CBLC",
    ]
);

fluxor_rt::name_table!(
    BROTLI_ERRORS = [
        b"it ends early",
        b"a reserved window size",
        b"a reserved bit is set",
        b"padding is not zero",
        b"a length is malformed or runs past its meta-block",
        b"a prefix code is malformed",
        b"a context map runs past its end",
        b"a distance is not positive",
        b"a dictionary reference names no word",
        b"it decodes to more than the tables",
        b"bytes follow its end",
    ]
);

// Why a colour glyph is left out, by `picture::R_*` and `bake::R_*`.
fluxor_rt::name_table!(
    REFUSALS = [
        b"uses a COLR gradient, which `picture` does not draw",
        b"uses a COLR composite mode other than source-over",
        b"paints the text colour with an alpha of its own",
        b"has a COLR paint the baker does not read",
        b"has an outline past a picture path's limits",
        b"has a bitmap that is not PNG",
        b"has a PNG the baker does not decode (interlaced, 16-bit or malformed)",
        b"has a bitmap larger than the baker takes",
    ]
);

/// `BROTLI_ERRORS`' index for `e`.
fn brotli_error(e: brotli::Error) -> usize {
    match e {
        brotli::Error::Truncated => 0,
        brotli::Error::Window => 1,
        brotli::Error::Reserved => 2,
        brotli::Error::Padding => 3,
        brotli::Error::Length => 4,
        brotli::Error::Code => 5,
        brotli::Error::ContextMap => 6,
        brotli::Error::Distance => 7,
        brotli::Error::Dictionary => 8,
        brotli::Error::Room => 9,
        brotli::Error::Trailing => 10,
    }
}

// The escaped Type 2 charstring operators `12 0` to `12 37`, by their
// second byte; empty for a reserved one.
fluxor_rt::name_table!(
    ESCAPED_OPERATORS = [
        b"dotsection",
        b"",
        b"",
        b"and",
        b"or",
        b"not",
        b"",
        b"",
        b"",
        b"abs",
        b"add",
        b"sub",
        b"div",
        b"",
        b"neg",
        b"eq",
        b"",
        b"",
        b"drop",
        b"",
        b"put",
        b"get",
        b"ifelse",
        b"random",
        b"mul",
        b"",
        b"sqrt",
        b"dup",
        b"exch",
        b"index",
        b"roll",
        b"",
        b"",
        b"",
        b"hflex",
        b"flex",
        b"hflex1",
        b"flex1",
    ]
);

fn put(s: &mut State, b: &[u8]) {
    for &c in b {
        if s.diag_len < s.diag.len() {
            s.diag[s.diag_len] = c;
            s.diag_len += 1;
        }
    }
}

/// Start a diagnostic line, `<input>: error: `; end it with `end`.
fn begin(s: &mut State) {
    let input = s.input;
    put(s, &input[..s.input_len]);
    put(s, b": error: ");
    s.code = 1;
}

/// Name the colour glyphs the pack leaves out, one warning line each, and
/// count those past the list.
fn warn_refused(s: &mut State, refused: &bake::Refused) {
    let mut d = [0u8; 10];
    let input = s.input;
    for &(g, why) in &refused.list[..refused.len.min(refused.list.len())] {
        put(s, &input[..s.input_len]);
        put(s, b": warning: glyph ");
        put(s, decimal(u32::from(g), &mut d));
        put(s, b" ");
        put(s, REFUSALS.get(usize::from(why)));
        put(s, b"; it is left out\n");
    }
    if refused.len > refused.list.len() {
        put(s, &input[..s.input_len]);
        put(s, b": warning: ");
        put(
            s,
            decimal((refused.len - refused.list.len()) as u32, &mut d),
        );
        put(s, b" more colour glyphs are left out\n");
    }
}

fn end(s: &mut State) {
    put(s, b"\n");
}

fn error(s: &mut State, msg: &[u8]) {
    begin(s);
    put(s, msg);
    end(s);
}

fn decimal(mut v: u32, buf: &mut [u8; 10]) -> &[u8] {
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 || i == 0 {
            break;
        }
    }
    &buf[i..]
}

/// Read the font, growing its buffer as it comes.
fn step_read(s: &mut State) {
    let sys = unsafe { &*s.syscalls };
    if s.file < 0 {
        if s.input_len == 0 {
            error(s, b"no input font");
            s.phase = PH_WRITE;
            return;
        }
        let mut p = [0u8; MAX_PATH + 1];
        p[..s.input_len].copy_from_slice(&s.input[..s.input_len]);
        let file = unsafe {
            (sys.provider_call)(
                -1,
                fs::OPEN,
                p.as_mut_ptr(),
                s.input_len,
                core::ptr::null_mut(),
                0,
            )
        };
        if file < 0 {
            error(s, b"cannot open the font");
            s.phase = PH_WRITE;
            return;
        }
        s.file = file;
        let mut st = [0u8; fs::stat::LEN];
        let r = unsafe {
            (sys.provider_call)(
                file,
                fs::STAT,
                st.as_mut_ptr(),
                st.len(),
                core::ptr::null_mut(),
                0,
            )
        };
        let size = match fs::Stat::decode(&st) {
            Some(st) if r == 0 => st.size as usize,
            _ => 0,
        };
        s.font_cap = size.max(READ_CHUNK) + READ_CHUNK;
        s.font = unsafe { (sys.heap_alloc)(s.font_cap as u32) };
        if s.font.is_null() {
            error(s, b"the font does not fit the baker's heap");
            s.phase = PH_WRITE;
        }
        return;
    }
    if s.font_len + READ_CHUNK > s.font_cap {
        let cap = s.font_cap * 2;
        let p = unsafe { (sys.heap_realloc)(s.font, cap as u32) };
        if p.is_null() {
            error(s, b"the font does not fit the baker's heap");
            s.phase = PH_WRITE;
            return;
        }
        s.font = p;
        s.font_cap = cap;
    }
    let r = unsafe {
        (sys.provider_call)(
            s.file,
            fs::READ,
            core::ptr::null_mut(),
            0,
            s.font.add(s.font_len),
            READ_CHUNK,
        )
    };
    if r > 0 {
        s.font_len += r as usize;
        return;
    }
    if r < 0 && r != abi::answer::RETRY {
        error(s, b"cannot read the font");
        s.phase = PH_WRITE;
    }
    if r == 0 {
        unsafe {
            (sys.provider_call)(
                s.file,
                fs::CLOSE,
                ptr::null_mut(),
                0,
                core::ptr::null_mut(),
                0,
            )
        };
        s.file = -1;
        s.phase = PH_BAKE;
    }
}

fn step_bake(s: &mut State) {
    let sys = unsafe { &*s.syscalls };
    let mut ppems = [0u16; options::MAX_PPEMS];
    let mut chars = [(0u32, 0u32); options::MAX_RANGES];
    let parsed = options::parse(
        &s.sizes[..s.sizes_len],
        &s.scales[..s.scales_len],
        &s.format[..s.format_len],
        &s.chars[..s.chars_len],
        &mut ppems,
        &mut chars,
    );
    let (format, np, nc) = match parsed {
        Ok(v) => v,
        Err(why) => {
            // The refused item, copied out of the params it borrows from.
            let mut item = [0u8; 32];
            let n = why.item.len().min(item.len());
            item[..n].copy_from_slice(&why.item[..n]);
            let code = why.code;
            begin(s);
            put(s, OPTION_ERRORS.get(code as usize));
            if n > 0 {
                put(s, b": `");
                put(s, &item[..n]);
                put(s, b"`");
            }
            end(s);
            s.phase = PH_WRITE;
            return;
        }
    };
    let file = unsafe { core::slice::from_raw_parts(s.font, s.font_len) };
    // The pack records the digest of the file the asset named, wrapped or not.
    let digest = sha256(file);
    let unwrapped = if woff2::is_woff2(file) {
        unwrap_woff2(s, sys, file)
    } else {
        unwrap_woff(s, sys, file)
    };
    let Some(font) = unwrapped else {
        s.phase = PH_WRITE;
        return;
    };
    let set_len = 8 * 1024;
    let set = unsafe { (sys.heap_alloc)(set_len as u32) };
    let points = unsafe { (sys.heap_alloc)((POINTS * core::mem::size_of::<ttf::Point>()) as u32) };
    let acc = unsafe { (sys.heap_alloc)((ACC * 4) as u32) };
    let map = unsafe { (sys.heap_alloc)(0x1_0000 * 4) };
    let image = unsafe { (sys.heap_alloc)(IMAGE as u32) };
    let inflate =
        unsafe { (sys.heap_alloc)(core::mem::size_of::<Inflate>() as u32) } as *mut Inflate;
    let mut refused_list = [(0u16, 0u8); REFUSED];
    if set.is_null()
        || points.is_null()
        || acc.is_null()
        || map.is_null()
        || image.is_null()
        || inflate.is_null()
    {
        error(s, b"the baker's working buffers do not fit its heap");
        s.phase = PH_WRITE;
        return;
    }
    // SAFETY: each is a fresh heap block of the size given, 16-byte
    // aligned; `inflate` is the size of an `Inflate`, made in place.
    let mut scratch = unsafe {
        Inflate::init(inflate);
        bake::Scratch {
            set: core::slice::from_raw_parts_mut(set, set_len),
            points: core::slice::from_raw_parts_mut(points as *mut ttf::Point, POINTS),
            acc: core::slice::from_raw_parts_mut(acc as *mut f32, ACC),
            map: core::slice::from_raw_parts_mut(map as *mut u32, 0x1_0000),
            image: core::slice::from_raw_parts_mut(image, IMAGE),
            inflate: &mut *inflate,
            refused: bake::Refused {
                list: &mut refused_list,
                len: 0,
            },
        }
    };
    let o = bake::Options {
        format,
        ppems: &ppems[..np],
        chars: &chars[..nc],
    };
    let mut cap = OUT_FIRST;
    loop {
        let out = unsafe { (sys.heap_alloc)(cap as u32) };
        if out.is_null() {
            error(s, b"the pack does not fit the baker's heap");
            break;
        }
        let buf = unsafe { core::slice::from_raw_parts_mut(out, cap) };
        match bake::bake(font, &o, &digest, &mut scratch, buf) {
            Ok(n) => {
                s.out = out;
                s.out_len = n;
                break;
            }
            Err(bake::BakeError::Room) => {
                unsafe { (sys.heap_free)(out) };
                cap *= 2;
                scratch.refused.len = 0;
            }
            Err(e) => {
                unsafe { (sys.heap_free)(out) };
                let mut d = [0u8; 10];
                begin(s);
                match e {
                    bake::BakeError::Font(ttf::FontError::Cff2) => put(
                        s,
                        b"CFF2 outlines (variable OpenType) are not baked: give a TrueType or CFF font",
                    ),
                    bake::BakeError::Font(ttf::FontError::Operator { glyph, op }) => {
                        put(s, b"glyph ");
                        put(s, decimal(glyph as u32, &mut d));
                        let name = if op >> 8 == 12 {
                            ESCAPED_OPERATORS.get((op & 0xFF) as usize)
                        } else {
                            &[]
                        };
                        if name.is_empty() {
                            put(s, b" uses the reserved charstring operator ");
                            if op >> 8 == 12 {
                                put(s, b"12 ");
                            }
                            put(s, decimal((op & 0xFF) as u32, &mut d));
                        } else {
                            put(s, b" uses the charstring operator `");
                            put(s, name);
                            put(s, b"`");
                        }
                        put(s, b", which the baker does not run");
                    }
                    bake::BakeError::Font(ttf::FontError::Collection) => {
                        put(s, b"a font collection (`ttcf`): give one font")
                    }
                    bake::BakeError::Font(ttf::FontError::NotTrueType) => {
                        put(s, b"not a TrueType, OpenType or WOFF font")
                    }
                    bake::BakeError::Font(ttf::FontError::Malformed(t)) => {
                        put(s, b"malformed `");
                        put(s, TABLES.get(t as usize));
                        put(s, b"` table");
                    }
                    bake::BakeError::Font(ttf::FontError::Missing(t)) => {
                        put(s, b"the font has no `");
                        put(s, TABLES.get(t as usize));
                        put(s, b"` table");
                    }
                    bake::BakeError::GlyphTooLarge { glyph, ppem } => {
                        put(s, b"glyph ");
                        put(s, decimal(glyph as u32, &mut d));
                        put(s, b" is too large to rasterise at ");
                        put(s, decimal(ppem as u32, &mut d));
                        put(s, b" ppem");
                    }
                    bake::BakeError::Scratch | bake::BakeError::Room => {
                        put(s, b"the font has more glyphs than the baker holds")
                    }
                    bake::BakeError::NoColour(gp::FORMAT_PICTURE) => put(
                        s,
                        b"the font has no `COLR` table: it has no colour outlines to bake as `picture`",
                    ),
                    bake::BakeError::NoColour(_) => put(
                        s,
                        b"the font has no `CBDT` or `sbix` table: it has no colour bitmaps to bake as `rgba8`",
                    ),
                    bake::BakeError::Picture => {
                        put(s, b"the picture pack baked fails its own contract")
                    }
                }
                end(s);
                break;
            }
        }
    }
    if s.code == 0 {
        let refused = scratch.refused;
        warn_refused(s, &refused);
    }
    unsafe {
        (sys.heap_free)(inflate as *mut u8);
        (sys.heap_free)(image);
        (sys.heap_free)(map);
        (sys.heap_free)(acc);
        (sys.heap_free)(points);
        (sys.heap_free)(set);
    }
    s.sent = 0;
    s.phase = PH_WRITE;
}

/// The sfnt to bake: `file` itself, or the sfnt a WOFF 1.0 file wraps, unwrapped into the heap. `None` after reporting a WOFF that does
/// not unwrap.
fn unwrap_woff<'a>(s: &mut State, sys: &SyscallTable, file: &'a [u8]) -> Option<&'a [u8]> {
    if !woff::is_woff(file) {
        return Some(file);
    }
    let len = match woff::sfnt_len(file) {
        Ok(len) if len <= u32::MAX as usize => len,
        _ => {
            error(s, b"malformed WOFF header");
            return None;
        }
    };
    let out = unsafe { (sys.heap_alloc)(len as u32) };
    let state = unsafe { (sys.heap_alloc)(core::mem::size_of::<Inflate>() as u32) } as *mut Inflate;
    if out.is_null() || state.is_null() {
        error(s, b"the unwrapped WOFF does not fit the baker's heap");
        return None;
    }
    // SAFETY: `state` is a fresh heap block the size of an `Inflate`, and
    // the module heap hands out 16-byte-aligned blocks; `out` is `len` bytes.
    let (inflate, buf) = unsafe {
        Inflate::init(state);
        (&mut *state, core::slice::from_raw_parts_mut(out, len))
    };
    let r = woff::unwrap(file, buf, inflate);
    unsafe { (sys.heap_free)(state as *mut u8) };
    match r {
        Ok(n) => Some(&buf[..n]),
        Err(e) => {
            let mut d = [0u8; 10];
            begin(s);
            match e {
                woff::WoffError::Table(i) => {
                    put(s, b"WOFF table ");
                    put(s, decimal(u32::from(i), &mut d));
                    put(s, b" does not decode");
                }
                _ => put(s, b"malformed WOFF header"),
            }
            end(s);
            None
        }
    }
}

/// The sfnt a WOFF 2.0 file wraps, rebuilt into the heap: its tables'
/// Brotli stream decompressed, then its transforms undone. `None` after
/// reporting a WOFF 2.0 font that does not unwrap.
fn unwrap_woff2<'a>(s: &mut State, sys: &SyscallTable, file: &'a [u8]) -> Option<&'a [u8]> {
    let fail = |s: &mut State, e: woff2::Woff2Error| {
        let mut d = [0u8; 10];
        begin(s);
        match e {
            woff2::Woff2Error::Collection => put(s, b"a WOFF 2.0 font collection: give one font"),
            woff2::Woff2Error::Table(i) => {
                put(s, b"WOFF 2.0 table ");
                put(s, decimal(u32::from(i), &mut d));
                put(s, b" is malformed");
            }
            woff2::Woff2Error::Stream(b) => {
                put(s, b"the WOFF 2.0 Brotli stream does not decode: ");
                put(s, BROTLI_ERRORS.get(brotli_error(b)));
            }
            woff2::Woff2Error::Glyf => put(s, b"the WOFF 2.0 `glyf` transform does not rebuild"),
            woff2::Woff2Error::Hmtx => put(s, b"the WOFF 2.0 `hmtx` transform does not rebuild"),
            woff2::Woff2Error::Header | woff2::Woff2Error::Room => {
                put(s, b"malformed WOFF 2.0 header")
            }
        }
        end(s);
    };
    let room = |s: &mut State| {
        error(s, b"the unwrapped WOFF 2.0 does not fit the baker's heap");
    };
    let stream_len = match woff2::stream_len(file) {
        Ok(n) if n <= u32::MAX as usize => n,
        Ok(_) => {
            room(s);
            return None;
        }
        Err(e) => {
            fail(s, e);
            return None;
        }
    };
    let stream = unsafe { (sys.heap_alloc)(stream_len.max(1) as u32) };
    let state = unsafe { (sys.heap_alloc)(core::mem::size_of::<Brotli>() as u32) } as *mut Brotli;
    if stream.is_null() || state.is_null() {
        room(s);
        return None;
    }
    // SAFETY: `state` is a fresh heap block the size of a `Brotli`, and the
    // module heap hands out 16-byte-aligned blocks; `stream` is
    // `stream_len` bytes.
    let (brotli, stream) = unsafe {
        Brotli::init(state);
        (
            &mut *state,
            core::slice::from_raw_parts_mut(stream, stream_len),
        )
    };
    let r = woff2::decompress(file, stream, brotli);
    unsafe { (sys.heap_free)(state as *mut u8) };
    if let Err(e) = r {
        fail(s, e);
        return None;
    }
    let len = match woff2::sfnt_bound(file, stream) {
        Ok(n) if n <= u32::MAX as usize => n,
        Ok(_) => {
            room(s);
            return None;
        }
        Err(e) => {
            fail(s, e);
            return None;
        }
    };
    let out = unsafe { (sys.heap_alloc)(len as u32) };
    if out.is_null() {
        room(s);
        return None;
    }
    // SAFETY: `out` is a fresh heap block of `len` bytes.
    let buf = unsafe { core::slice::from_raw_parts_mut(out, len) };
    let r = woff2::rebuild(file, stream, buf);
    unsafe { (sys.heap_free)(stream.as_mut_ptr()) };
    match r {
        Ok(n) => Some(&buf[..n]),
        Err(e) => {
            fail(s, e);
            None
        }
    }
}

/// Write `buf` from `*sent` to `chan`; whether all of it has gone.
fn send(sys: &SyscallTable, chan: i32, buf: &[u8], sent: &mut usize) -> bool {
    while *sent < buf.len() {
        let w = unsafe {
            (sys.channel_write)(
                chan,
                buf.as_ptr().add(*sent),
                (buf.len() - *sent).min(WRITE_CHUNK),
            )
        };
        if w <= 0 {
            return false;
        }
        *sent += w as usize;
    }
    true
}

// --- Module ABI ----------------------------------------------------------

#[cfg_attr(not(feature = "host-test"), no_mangle)]
#[cfg_attr(not(feature = "host-test"), link_section = ".text.module_init")]
pub extern "C" fn module_init(_syscalls: *const c_void) {}

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes and `syscalls` the kernel's syscall table.
#[cfg_attr(not(feature = "host-test"), no_mangle)]
#[cfg_attr(not(feature = "host-test"), link_section = ".text.module_new")]
pub unsafe extern "C" fn module_new(
    _in_chan: i32,
    out_chan: i32,
    _ctrl_chan: i32,
    params: *const u8,
    params_len: usize,
    state: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    if syscalls.is_null() || state.is_null() || state_size < core::mem::size_of::<State>() {
        return abi::answer::INVALID;
    }
    ptr::write_bytes(state, 0, core::mem::size_of::<State>());
    let s = &mut *(state as *mut State);
    s.syscalls = syscalls as *const SyscallTable;
    s.output = out_chan;
    s.diagnostics = dev_channel_port(&*s.syscalls, 1, 1);
    s.exit = dev_channel_port(&*s.syscalls, 1, 2);
    s.file = -1;
    if !params.is_null() && params_len >= 4 && *params == 0xFE && *params.add(1) == 0x01 {
        params_def::parse_tlv(s, params, params_len);
    } else {
        params_def::set_defaults(s);
    }
    s.phase = PH_READ;
    0
}

/// # Safety
/// `state` is the block `module_new` initialised.
#[cfg_attr(not(feature = "host-test"), no_mangle)]
#[cfg_attr(not(feature = "host-test"), link_section = ".text.module_step")]
pub unsafe extern "C" fn module_step(state: *mut c_void) -> StepReturn {
    if state.is_null() {
        return StepReturn::error(abi::answer::FAILED);
    }
    let s = &mut *(state as *mut State);
    let sys = &*s.syscalls;
    match s.phase {
        PH_READ => {
            step_read(s);
            StepReturn::Continue
        }
        PH_BAKE => {
            step_bake(s);
            StepReturn::Continue
        }
        PH_WRITE => {
            let done = if s.code == 0 {
                let pack = core::slice::from_raw_parts(s.out, s.out_len);
                s.output < 0 || send(sys, s.output, pack, &mut s.sent)
            } else if s.diagnostics >= 0 {
                let d = s.diag;
                send(sys, s.diagnostics, &d[..s.diag_len], &mut s.sent)
            } else {
                dev_log(sys, 1, s.diag.as_ptr(), s.diag_len);
                true
            };
            if done {
                s.sent = 0;
                s.phase = if s.code == 0 && s.diag_len > 0 {
                    PH_WARN
                } else {
                    PH_EXIT
                };
            }
            StepReturn::Continue
        }
        PH_WARN => {
            let done = if s.diagnostics >= 0 {
                let d = s.diag;
                send(sys, s.diagnostics, &d[..s.diag_len], &mut s.sent)
            } else {
                dev_log(sys, 1, s.diag.as_ptr(), s.diag_len);
                true
            };
            if done {
                s.phase = PH_EXIT;
            }
            StepReturn::Continue
        }
        PH_EXIT => {
            let code = s.code.to_le_bytes();
            if s.exit < 0 || send(sys, s.exit, &code, &mut s.exit_sent) {
                s.phase = PH_DONE;
                return StepReturn::Done;
            }
            StepReturn::Continue
        }
        _ => StepReturn::Done,
    }
}

fluxor_rt::wasm_entry!();
