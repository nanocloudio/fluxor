//! font_bake — a font file in, a glyph pack out (`abi::contracts::glyph_pack`).
//!
//! A build-time module: a graph's asset names it through the `@font_baker`
//! bound name, whose stack (`packaging/stack/font_bake.yaml`) meets the
//! build-step interface. It reads the font named by `input` through the FS
//! contract: TrueType, OpenType with CFF or CFF2 outlines (`cff.rs`), or
//! either wrapped in WOFF 1.0 or WOFF 2.0, which it unwraps (`woff.rs`,
//! `woff2.rs`, through the SDK's DEFLATE and Brotli decoders). It bakes the font
//! (`bake.rs`) into a pack with one strike per `size × scale`, in the
//! `format` variant, keeping the code points `chars` names and every
//! character of the `chars_from` text file (`options.rs`); writes the pack
//! to `output`, or its errors to `diagnostics`; then the exit code to
//! `exit`, and finishes. The pack's source digest is the font file's,
//! wrapped or not.
//!
//! `a1` and `a8` strikes are rasterised by the baker's own exact-area
//! rasteriser (`raster.rs`), or under `raster = core` by the core's
//! integer coverage (`fluxor_sdk::video::raster`), which a `FILL_PATH` of
//! the outline gives. `picture` holds outlines drawn at any size: the
//! font's `COLR` layers — solid, gradient and palette paints, source-over
//! composites as groups, glyph clips — with every `CPAL` palette and those
//! `palettes` derives (`colr.rs`, `picture.rs`), or, for a font without
//! `COLR`, each glyph's own outline in the current colour; a glyph past the
//! consumer's `path_commands`, `path_edges`, `gradient_stops`,
//! `layer_depth` or `clip_paths` is left out. `rgba8` holds a `COLR`
//! font's picture glyphs drawn by the core at each strike (in
//! `current_color`, palette `palette`), else the font's `CBDT` or `sbix`
//! PNG bitmaps (`bitmaps.rs`, `png.rs`), the one format a bitmap-only font
//! bakes. A glyph the baker does not draw exactly (a composite mode other
//! than source-over, say) is left out of the pack and named on
//! `diagnostics` as a warning; the pack is still made.
//!
//! `embolden` grows every outline the baker draws by `units_per_em /
//! embolden` font units (`ppem / embolden` pixels at each strike), right and
//! up, and every advance with it (`raster::Bold`); colour bitmaps are left
//! as they are.
//!
//! A string param longer than the baker holds is refused, naming it.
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
use abi::contracts::video_draw::{PATH_COMMANDS_MAX, PATH_EDGES_MAX};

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
#[path = "var.rs"]
mod var;
#[path = "woff.rs"]
mod woff;
#[path = "woff2.rs"]
mod woff2;

/// The heap's cap: the font, the working buffers and the pack.
const ARENA_BYTES: u32 = 512 * 1024 * 1024;
const MAX_PATH: usize = 240;
/// A `str` param is one TLV entry: at most 255 bytes.
const MAX_TEXT: usize = 255;
/// `chars` is chunked across entries: a unicode-range list of some
/// hundred ranges.
const CHARS_MAX: usize = 4096;
const READ_CHUNK: usize = 64 * 1024;
/// A channel write is whole or nothing, so it must fit the channel.
const WRITE_CHUNK: usize = 4096;
/// Points of one contour.
const POINTS: usize = 16 * 1024;
/// Nodes of one glyph's outline while it is grown, twice its points
/// (`raster::Bold`), allocated only when `embolden` is given.
const BOLD: usize = 2 * 64 * 1024;
/// Accumulation cells: the largest glyph bitmap, about 2000 × 2000 pixels.
const ACC: usize = 4 * 1024 * 1024;
/// The pack buffer's first size, grown by doubling while it is too small.
const OUT_FIRST: usize = 4 * 1024 * 1024;
/// A colour bitmap's PNG data, rows and pixels.
const IMAGE: usize = 8 * 1024 * 1024;
/// One glyph's outline as a `video_draw` path, for `raster = core`: the
/// most commands a path takes, each with three points.
const PATH_BYTES: usize = 2 * 1024 * 1024;
/// The core's memory for one glyph of an `rgba8` bake of a `COLR` font:
/// its band, group buffers and clip masks, as many rows as fit.
const CANVAS: usize = 32 * 1024 * 1024;
/// `palettes` is chunked across entries.
const PALETTES_MAX: usize = 4096;
/// The longest `variations` text (a string param's ceiling).
const VARIATIONS_MAX: usize = 255;
/// Colour glyphs left out that are named one by one; the rest are counted.
const REFUSED: usize = 64;

const PH_READ: u8 = 0;
const PH_READ_TEXT: u8 = 1;
const PH_BAKE: u8 = 2;
const PH_WRITE: u8 = 3;
const PH_WARN: u8 = 4;
const PH_EXIT: u8 = 5;
const PH_DONE: u8 = 6;

/// A file read into the heap, growing as it comes.
#[repr(C)]
#[derive(Clone, Copy)]
struct FileRead {
    buf: *mut u8,
    cap: usize,
    len: usize,
}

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
    chars: [u8; CHARS_MAX],
    chars_len: usize,
    chars_from: [u8; MAX_PATH],
    chars_from_len: usize,
    raster: u8,
    path_commands: u32,
    path_edges: u32,
    current_color: [u8; 16],
    current_color_len: usize,
    palettes: [u8; PALETTES_MAX],
    palettes_len: usize,
    palette: u16,
    gradient_stops: u8,
    layer_depth: u8,
    clip_paths: u8,
    variations: [u8; VARIATIONS_MAX],
    variations_len: usize,
    embolden: u16,
    /// The tag of the first string param whose value was longer than its
    /// buffer; 0 for none.
    overlong: u8,
    phase: u8,
    code: i32,
    file: i32,
    font: FileRead,
    text: FileRead,
    out: *mut u8,
    out_len: usize,
    sent: usize,
    exit_sent: usize,
    diag: [u8; 4096],
    diag_len: usize,
}

fluxor_rt::module_facts! { state: State, arena: ARENA_BYTES }

/// Copy a string param into its buffer (`chars`, chunked, appends each
/// entry); one longer than the buffer is refused, recorded in `overlong`
/// by `tag` (the first such wins).
fn copy_param(s: &mut State, tag: u8, d: *const u8, n: usize) {
    let (dst, len): (&mut [u8], &mut usize) = match tag {
        1 => (&mut s.input, &mut s.input_len),
        2 => (&mut s.sizes, &mut s.sizes_len),
        3 => (&mut s.scales, &mut s.scales_len),
        4 => (&mut s.format, &mut s.format_len),
        5 => (&mut s.chars, &mut s.chars_len),
        6 => (&mut s.chars_from, &mut s.chars_from_len),
        10 => (&mut s.current_color, &mut s.current_color_len),
        11 => (&mut s.palettes, &mut s.palettes_len),
        16 => (&mut s.variations, &mut s.variations_len),
        _ => return,
    };
    let at = if tag == 5 || tag == 11 { *len } else { 0 };
    if at + n > dst.len() {
        if s.overlong == 0 {
            s.overlong = tag;
        }
        return;
    }
    for (i, b) in dst.iter_mut().enumerate().skip(at).take(n) {
        *b = unsafe { *d.add(i - at) };
    }
    *len = at + n;
}

mod params_def {
    use super::*;

    fluxor_rt::define_params! {
        State;

        1, input, str, 0, max MAX_PATH
            => |s, d, len| { copy_param(s, 1, d, len); };
        2, sizes, str, 0, max MAX_TEXT
            => |s, d, len| { copy_param(s, 2, d, len); };
        3, scales, str, 0, max MAX_TEXT
            => |s, d, len| { copy_param(s, 3, d, len); };
        4, format, str, 0, max 16
            => |s, d, len| { copy_param(s, 4, d, len); };
        5, chars, str_chunked, 0, max CHARS_MAX
            => |s, d, len| { copy_param(s, 5, d, len); };
        6, chars_from, str, 0, max MAX_PATH
            => |s, d, len| { copy_param(s, 6, d, len); };
        7, raster, u8, bake::RASTER_AREA, enum { area = 0, core = 1 }
            => |s, d, len| { s.raster = p_u8(d, len, 0, bake::RASTER_AREA); };
        8, path_commands, u32, PATH_COMMANDS_MAX, range 1..=PATH_COMMANDS_MAX
            => |s, d, len| { s.path_commands = p_u32(d, len, 0, PATH_COMMANDS_MAX); };
        9, path_edges, u32, PATH_EDGES_MAX, range 1..=PATH_EDGES_MAX
            => |s, d, len| { s.path_edges = p_u32(d, len, 0, PATH_EDGES_MAX); };
        10, current_color, str, 0, max 16
            => |s, d, len| { copy_param(s, 10, d, len); };
        11, palettes, str_chunked, 0, max PALETTES_MAX
            => |s, d, len| { copy_param(s, 11, d, len); };
        12, palette, u16, 0
            => |s, d, len| { s.palette = p_u16(d, len, 0, 0); };
        13, gradient_stops, u8, 255, range 1..=255
            => |s, d, len| { s.gradient_stops = p_u8(d, len, 0, 255); };
        14, layer_depth, u8, 255
            => |s, d, len| { s.layer_depth = p_u8(d, len, 0, 255); };
        15, clip_paths, u8, 255
            => |s, d, len| { s.clip_paths = p_u8(d, len, 0, 255); };
        16, variations, str, 0, max VARIATIONS_MAX
            => |s, d, len| { copy_param(s, 16, d, len); };
        17, embolden, u16, 0
            => |s, d, len| { s.embolden = p_u16(d, len, 0, 0); };
    }
}

// The string params by tag; `param_max` is the most bytes each takes.
fluxor_rt::name_table!(
    PARAM_NAMES = [
        b"input",
        b"sizes",
        b"scales",
        b"format",
        b"chars",
        b"chars_from",
        b"raster",
        b"path_commands",
        b"path_edges",
        b"current_color",
        b"palettes",
        b"palette",
        b"gradient_stops",
        b"layer_depth",
        b"clip_paths",
        b"variations",
        b"embolden",
    ]
);

fn param_max(tag: u8) -> usize {
    match tag {
        1 | 6 => MAX_PATH,
        4 | 10 => 16,
        5 => CHARS_MAX,
        11 => PALETTES_MAX,
        16 => VARIATIONS_MAX,
        _ => MAX_TEXT,
    }
}

fluxor_rt::name_table!(
    OPTION_ERRORS = [
        b"`format` is a glyph pack format: `a8`, `a1`, `picture` or `rgba8`",
        b"`sizes` lists whole pixel sizes, 1 to 1024, separated by commas",
        b"`scales` lists device pixel ratios in eighths, 0.125 to 8 (1, 1.25, 1.5, 2), separated by commas",
        b"more than 64 strikes",
        b"`chars` is a unicode-range list: `U+0020-007E, U+2026`",
        b"`current_color` is an RGBA colour in hex: `rrggbbaa` or `rrggbb`",
        b"`palettes` is a `;`-separated list of derived palettes, each `<base>` or `<base>:<entry>=<rrggbb[aa]>,...`, `<base>` a palette index, `light` or `dark`",
        b"`variations` is a comma-separated list of axis settings, each a four-character tag and a number of user units: `wght=700,wdth=87.5`",
    ]
);

fluxor_rt::name_table!(
    TABLES = [
        b"head", b"maxp", b"hhea", b"hmtx", b"loca", b"glyf", b"cmap", b"CFF ", b"COLR", b"CPAL",
        b"CBLC", b"CFF2",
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
        b"has a COLR gradient the contract cannot state (degenerate, out of range, or no stops)",
        b"uses a COLR composite mode other than source-over",
        b"paints the text colour, which an `rgba8` bake takes from `current_color`, and none is given",
        b"has a COLR paint the baker does not read",
        b"has an outline past the consumer's path limits (`path_commands`, `path_edges`)",
        b"has a bitmap that is not PNG",
        b"has a PNG the baker does not decode (interlaced, 16-bit or malformed)",
        b"has a bitmap larger than the baker takes",
        b"needs more than the consumer's `gradient_stops`, `layer_depth` or `clip_paths`",
        b"has a variable COLR paint, which the baker reads only at the default instance",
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

/// A 16.16 value as a decimal, to two places when it has a fraction.
fn fixed(v: i32, buf: &mut [u8; 16]) -> &[u8] {
    let mut d = [0u8; 10];
    let mut n = 0;
    if v < 0 {
        buf[0] = b'-';
        n = 1;
    }
    let m = v.unsigned_abs();
    let hundredths = ((u64::from(m & 0xFFFF) * 100 + 0x8000) >> 16) as u32;
    let (whole, frac) = if hundredths == 100 {
        ((m >> 16) + 1, 0)
    } else {
        (m >> 16, hundredths)
    };
    for &c in decimal(whole, &mut d) {
        buf[n] = c;
        n += 1;
    }
    if frac != 0 {
        buf[n] = b'.';
        buf[n + 1] = b'0' + (frac / 10) as u8;
        n += 2;
        if frac % 10 != 0 {
            buf[n] = b'0' + (frac % 10) as u8;
            n += 1;
        }
    }
    &buf[..n]
}

/// Name a variable font's axes and the instance its pack holds, one note
/// line: `<input>: note: variable font baked at wght 400 (100..900), ...`.
fn note_variation(s: &mut State, pack: &[u8]) {
    let Some(v) = gp::Pack::parse(pack).and_then(|p| p.variation()) else {
        return;
    };
    let mut f = [0u8; 16];
    let input = s.input;
    put(s, &input[..s.input_len]);
    let default = (0..v.axes()).all(|i| v.coordinate(i).is_some_and(|(_, c)| c == 0));
    put(
        s,
        if default {
            &b": note: variable font baked at its default instance:"[..]
        } else {
            &b": note: variable font baked at the instance:"[..]
        },
    );
    for i in 0..v.axes() {
        let (Some(a), Some((user, _))) = (v.axis(i), v.coordinate(i)) else {
            break;
        };
        put(s, if i == 0 { b" " } else { b", " });
        put(s, &a.tag.to_be_bytes());
        put(s, b" ");
        put(s, fixed(user, &mut f));
        put(s, b" (");
        put(s, fixed(a.min, &mut f));
        put(s, b"..");
        put(s, fixed(a.max, &mut f));
        put(s, b")");
    }
    put(s, b"\n");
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

/// Refuse a string param longer than its buffer, naming it.
fn refuse_overlong(s: &mut State) -> bool {
    let tag = s.overlong;
    if tag == 0 {
        return false;
    }
    let mut d = [0u8; 10];
    begin(s);
    put(s, b"`");
    put(s, PARAM_NAMES.get(usize::from(tag) - 1));
    put(s, b"` is longer than the baker takes: at most ");
    put(s, decimal(param_max(tag) as u32, &mut d));
    put(s, b" bytes");
    end(s);
    true
}

/// One step of reading the file at `path` into `r`'s heap buffer, which
/// grows as the file comes; `Ok(true)` once it is all read, `Err(())`
/// after reporting a failure, `what` naming the file.
fn step_read(s: &mut State, path: &[u8], r: &mut FileRead, what: &[u8]) -> Result<bool, ()> {
    let sys = unsafe { &*s.syscalls };
    let room = |s: &mut State| {
        begin(s);
        put(s, b"the ");
        put(s, what);
        put(s, b" does not fit the baker's heap");
        end(s);
    };
    if s.file < 0 {
        let mut p = [0u8; MAX_PATH + 1];
        p[..path.len()].copy_from_slice(path);
        let file = unsafe {
            (sys.provider_call)(
                -1,
                fs::OPEN,
                p.as_mut_ptr(),
                path.len(),
                core::ptr::null_mut(),
                0,
            )
        };
        if file < 0 {
            begin(s);
            put(s, b"cannot open the ");
            put(s, what);
            end(s);
            return Err(());
        }
        s.file = file;
        let mut st = [0u8; fs::stat::LEN];
        let rc = unsafe {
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
            Some(st) if rc == 0 => st.size as usize,
            _ => 0,
        };
        r.cap = size.max(READ_CHUNK) + READ_CHUNK;
        r.buf = unsafe { (sys.heap_alloc)(r.cap as u32) };
        if r.buf.is_null() {
            room(s);
            return Err(());
        }
        unsafe { dev_wake_self(sys) };
        return Ok(false);
    }
    if r.len + READ_CHUNK > r.cap {
        let cap = r.cap * 2;
        let p = unsafe { (sys.heap_realloc)(r.buf, cap as u32) };
        if p.is_null() {
            room(s);
            return Err(());
        }
        r.buf = p;
        r.cap = cap;
    }
    let n = unsafe {
        (sys.provider_call)(
            s.file,
            fs::READ,
            core::ptr::null_mut(),
            0,
            r.buf.add(r.len),
            READ_CHUNK,
        )
    };
    if n > 0 {
        r.len += n as usize;
        unsafe { dev_wake_self(sys) };
        return Ok(false);
    }
    if n < 0 && n != abi::answer::RETRY {
        begin(s);
        put(s, b"cannot read the ");
        put(s, what);
        end(s);
        return Err(());
    }
    if n == 0 {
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
        return Ok(true);
    }
    Ok(false)
}

/// Read the font; then the `chars_from` text, when one is named.
fn step_read_font(s: &mut State) {
    if s.file < 0 && s.font.len == 0 {
        if refuse_overlong(s) {
            s.phase = PH_WRITE;
            return;
        }
        if s.input_len == 0 {
            error(s, b"no input font");
            s.phase = PH_WRITE;
            return;
        }
    }
    let path = s.input;
    let mut r = s.font;
    let done = step_read(s, &path[..s.input_len], &mut r, b"font");
    s.font = r;
    match done {
        Ok(true) => {
            s.phase = if s.chars_from_len > 0 {
                PH_READ_TEXT
            } else {
                PH_BAKE
            }
        }
        Ok(false) => {}
        Err(()) => s.phase = PH_WRITE,
    }
}

fn step_read_text(s: &mut State) {
    let path = s.chars_from;
    let mut r = s.text;
    let done = step_read(s, &path[..s.chars_from_len], &mut r, b"`chars_from` file");
    s.text = r;
    match done {
        Ok(true) => s.phase = PH_BAKE,
        Ok(false) => {}
        Err(()) => s.phase = PH_WRITE,
    }
}

/// Report a refused option: its message, and the item refused, which is
/// copied out of the param it borrows from first.
fn refuse_option(s: &mut State, why: options::Refusal) {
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
}

/// The code points to keep, from `chars` and the `chars_from` text, as
/// sorted ranges on the heap: the slice, empty for every code point the
/// font maps; or `None` after reporting why they are refused.
fn char_ranges(s: &mut State, sys: &SyscallTable) -> Option<&'static [(u32, u32)]> {
    let block = unsafe { (sys.heap_alloc)(options::CHAR_SET_BYTES as u32) };
    if block.is_null() {
        error(s, b"the baker's working buffers do not fit its heap");
        return None;
    }
    // SAFETY: a fresh heap block of `CHAR_SET_BYTES`, freed below.
    let bits = unsafe { core::slice::from_raw_parts_mut(block, options::CHAR_SET_BYTES) };
    let Some(mut set) = options::CharSet::new(bits) else {
        error(s, b"the baker's working buffers do not fit its heap");
        return None;
    };
    let chars = s.chars;
    if let Err(why) = options::chars(&chars[..s.chars_len], &mut set) {
        refuse_option(s, why);
        return None;
    }
    if s.chars_from_len > 0 {
        // SAFETY: the text read into the heap by `step_read_text`.
        let text = unsafe { core::slice::from_raw_parts(s.text.buf, s.text.len) };
        if let Err(offset) = options::chars_from(text, &mut set) {
            let mut d = [0u8; 10];
            begin(s);
            put(s, b"`chars_from` is not UTF-8 at byte ");
            put(s, decimal(offset as u32, &mut d));
            end(s);
            return None;
        }
    }
    let n = set.write_ranges(&mut []);
    if n == 0 {
        return Some(&[]);
    }
    let ranges = unsafe { (sys.heap_alloc)((n * core::mem::size_of::<(u32, u32)>()) as u32) }
        as *mut (u32, u32);
    if ranges.is_null() {
        error(s, b"the baker's working buffers do not fit its heap");
        return None;
    }
    // SAFETY: a fresh 16-byte-aligned heap block of `n` pairs, held for
    // the bake.
    let ranges = unsafe { core::slice::from_raw_parts_mut(ranges, n) };
    set.write_ranges(ranges);
    unsafe { (sys.heap_free)(block) };
    Some(ranges)
}

fn step_bake(s: &mut State) {
    let sys = unsafe { &*s.syscalls };
    let mut ppems = [0u16; options::MAX_PPEMS];
    let (sizes, scales, format) = (s.sizes, s.scales, s.format);
    let parsed = options::parse(
        &sizes[..s.sizes_len],
        &scales[..s.scales_len],
        &format[..s.format_len],
        &mut ppems,
    );
    let (format, np) = match parsed {
        Ok(v) => v,
        Err(why) => {
            refuse_option(s, why);
            s.phase = PH_WRITE;
            return;
        }
    };
    let current = if s.current_color_len > 0 {
        let text = s.current_color;
        match options::colour(&text[..s.current_color_len]) {
            Some(c) => Some(c),
            None => {
                refuse_option(
                    s,
                    options::Refusal {
                        code: options::E_CURRENT_COLOR,
                        item: &text[..s.current_color_len],
                    },
                );
                s.phase = PH_WRITE;
                return;
            }
        }
    } else {
        None
    };
    // The `palettes` and `variations` texts, copied to the heap for the
    // bake (the state is borrowed for its reports meanwhile).
    let palettes_len = s.palettes_len;
    let variations_len = s.variations_len;
    let palettes_copy = unsafe { (sys.heap_alloc)((palettes_len + variations_len).max(1) as u32) };
    if palettes_copy.is_null() {
        error(s, b"the baker's working buffers do not fit its heap");
        s.phase = PH_WRITE;
        return;
    }
    // SAFETY: a fresh heap block of at least `palettes_len +
    // variations_len` bytes, freed after the bake.
    let (palettes, variations) = unsafe {
        ptr::copy_nonoverlapping(s.palettes.as_ptr(), palettes_copy, palettes_len);
        ptr::copy_nonoverlapping(
            s.variations.as_ptr(),
            palettes_copy.add(palettes_len),
            variations_len,
        );
        (
            core::slice::from_raw_parts(palettes_copy as *const u8, palettes_len),
            core::slice::from_raw_parts(
                palettes_copy.add(palettes_len) as *const u8,
                variations_len,
            ),
        )
    };
    if let Err(why) = options::derived(palettes, |_| {}) {
        refuse_option(s, why);
        s.phase = PH_WRITE;
        return;
    }
    if let Err(why) = options::variations(variations, |_, _| {}) {
        refuse_option(s, why);
        s.phase = PH_WRITE;
        return;
    }
    let Some(chars) = char_ranges(s, sys) else {
        s.phase = PH_WRITE;
        return;
    };
    let file = unsafe { core::slice::from_raw_parts(s.font.buf, s.font.len) };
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
    let bold_len = if s.embolden > 0 { BOLD } else { 0 };
    let bold = unsafe {
        (sys.heap_alloc)((bold_len * core::mem::size_of::<raster::Node>()).max(1) as u32)
    };
    let acc = unsafe { (sys.heap_alloc)((ACC * 4) as u32) };
    // The core's cells, only under `raster = core` (with a path buffer)
    // and for `rgba8` (with the core's canvas, stack and clip, which a
    // `COLR` font draws its strikes with).
    let core = s.raster == bake::RASTER_CORE;
    let colour = format == gp::FORMAT_RGBA8;
    let cells = if core || colour {
        unsafe { (sys.heap_alloc)((ACC * 4) as u32) }
    } else {
        acc
    };
    let saved = core::mem::size_of::<fluxor_sdk::video::raster::Saved>();
    let (canvas, stack, shapes) = if colour {
        unsafe {
            (
                (sys.heap_alloc)(CANVAS as u32),
                (sys.heap_alloc)((bake::STACK_LEVELS * saved) as u32),
                (sys.heap_alloc)(core::mem::size_of::<fluxor_sdk::video::raster::Shape>() as u32),
            )
        }
    } else {
        (acc, acc, acc)
    };
    let path = if core {
        unsafe { (sys.heap_alloc)(PATH_BYTES as u32) }
    } else {
        acc
    };
    let map = unsafe { (sys.heap_alloc)(0x1_0000 * 4) };
    let image = unsafe { (sys.heap_alloc)(IMAGE as u32) };
    let inflate =
        unsafe { (sys.heap_alloc)(core::mem::size_of::<Inflate>() as u32) } as *mut Inflate;
    let mut refused_list = [(0u16, 0u8); REFUSED];
    if set.is_null()
        || points.is_null()
        || bold.is_null()
        || acc.is_null()
        || cells.is_null()
        || canvas.is_null()
        || stack.is_null()
        || shapes.is_null()
        || path.is_null()
        || map.is_null()
        || image.is_null()
        || inflate.is_null()
    {
        error(s, b"the baker's working buffers do not fit its heap");
        s.phase = PH_WRITE;
        return;
    }
    // SAFETY: each is a fresh heap block of the size given, 16-byte
    // aligned; `inflate` is the size of an `Inflate`, made in place, and
    // every SAVE level of `stack` and the one clip of `shapes` are written
    // before the slices are made. Without `raster = core` or `rgba8` the
    // cells are an empty slice, without `raster = core` the path, without
    // `rgba8` the canvas, stack and clip (never read).
    let mut scratch = unsafe {
        Inflate::init(inflate);
        let stack = stack as *mut fluxor_sdk::video::raster::Saved;
        let shapes = shapes as *mut fluxor_sdk::video::raster::Shape;
        let levels = if colour { bake::STACK_LEVELS } else { 0 };
        for i in 0..levels {
            ptr::write(stack.add(i), fluxor_sdk::video::raster::Saved::EMPTY);
        }
        if colour {
            ptr::write(shapes, fluxor_sdk::video::raster::Shape::EMPTY);
        }
        bake::Scratch {
            set: core::slice::from_raw_parts_mut(set, set_len),
            points: core::slice::from_raw_parts_mut(points as *mut ttf::Point, POINTS),
            bold: core::slice::from_raw_parts_mut(bold as *mut raster::Node, bold_len),
            acc: core::slice::from_raw_parts_mut(acc as *mut f32, ACC),
            cells: core::slice::from_raw_parts_mut(
                cells as *mut i32,
                if core || colour { ACC } else { 0 },
            ),
            path: core::slice::from_raw_parts_mut(path, if core { PATH_BYTES } else { 0 }),
            map: core::slice::from_raw_parts_mut(map as *mut u32, 0x1_0000),
            image: core::slice::from_raw_parts_mut(image, IMAGE),
            inflate: &mut *inflate,
            refused: bake::Refused {
                list: &mut refused_list,
                len: 0,
            },
            pictures: &mut [],
            canvas: core::slice::from_raw_parts_mut(canvas, if colour { CANVAS } else { 0 }),
            stack: core::slice::from_raw_parts_mut(stack, levels),
            shapes: core::slice::from_raw_parts_mut(shapes, usize::from(colour)),
        }
    };
    let o = bake::Options {
        format,
        ppems: &ppems[..np],
        chars,
        raster: s.raster,
        limits: picture::Limits {
            commands: s.path_commands,
            edges: s.path_edges,
            stops: s.gradient_stops,
            depth: s.layer_depth,
            clips: s.clip_paths,
        },
        current,
        palettes,
        palette: s.palette,
        variations,
        embolden: s.embolden,
    };
    let mut cap = OUT_FIRST;
    loop {
        let out = unsafe { (sys.heap_alloc)(cap as u32) };
        // An `rgba8` bake of a `COLR` font draws from a picture pack of
        // its own, given room as the pack is.
        let pictures = if colour {
            unsafe { (sys.heap_alloc)(cap as u32) }
        } else {
            out
        };
        if out.is_null() || pictures.is_null() {
            if !out.is_null() {
                unsafe { (sys.heap_free)(out) };
            }
            error(s, b"the pack does not fit the baker's heap");
            break;
        }
        let buf = unsafe { core::slice::from_raw_parts_mut(out, cap) };
        // SAFETY: a fresh heap block of `cap` bytes, freed below.
        scratch.pictures =
            unsafe { core::slice::from_raw_parts_mut(pictures, if colour { cap } else { 0 }) };
        let baked = bake::bake(font, &o, &digest, &mut scratch, buf);
        scratch.pictures = &mut [];
        if colour {
            unsafe { (sys.heap_free)(pictures) };
        }
        match baked {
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
                    bake::BakeError::Font(ttf::FontError::Points { glyph }) => {
                        put(s, b"glyph ");
                        put(s, decimal(glyph as u32, &mut d));
                        put(s, b" has more points than the baker holds");
                    }
                    bake::BakeError::Font(ttf::FontError::NoOutlines) => put(
                        s,
                        b"font has no outlines (no `glyf`, `CFF ` or `CFF2` table): a bitmap-only font bakes as `rgba8`",
                    ),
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
                    bake::BakeError::NoColour(_) => put(
                        s,
                        b"the font has no `COLR`, `CBDT` or `sbix` table: it has no colour glyphs to bake as `rgba8`",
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
        let pack = unsafe { core::slice::from_raw_parts(s.out, s.out_len) };
        note_variation(s, pack);
    }
    unsafe {
        (sys.heap_free)(inflate as *mut u8);
        (sys.heap_free)(image);
        (sys.heap_free)(map);
        if core {
            (sys.heap_free)(path);
        }
        if core || colour {
            (sys.heap_free)(cells);
        }
        if colour {
            (sys.heap_free)(shapes);
            (sys.heap_free)(stack);
            (sys.heap_free)(canvas);
        }
        (sys.heap_free)(palettes_copy);
        (sys.heap_free)(acc);
        (sys.heap_free)(bold);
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
    let phase = s.phase;
    let r = step_phase(s, sys);
    // A phase that moved on goes on next step; one that did not waits on
    // the file system's `RETRY` or a refused write to an output.
    if s.phase != phase && s.phase != PH_DONE {
        dev_wake_self(sys);
    }
    r
}

unsafe fn step_phase(s: &mut State, sys: &SyscallTable) -> StepReturn {
    match s.phase {
        PH_READ => {
            step_read_font(s);
            StepReturn::Continue
        }
        PH_READ_TEXT => {
            step_read_text(s);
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
