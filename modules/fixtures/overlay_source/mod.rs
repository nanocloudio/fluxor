//! overlay_source — a drawn menu over a moving picture, for a rasteriser's
//! SURFACE path under test.
//!
//! `draw` carries a `VideoDraw` frame: a SURFACE record placing the
//! consumer's raster input 0 across the surface, or `inset` pixels inside
//! its edges with a backdrop behind it, then a translucent rounded panel
//! and three menu rows. The frame is static, or drawn again every
//! `menu_ms` with the next row chosen. `surface` carries the picture that
//! input shows: a checkerboard with a bar that moves a step each frame, a
//! frame every `picture_ms` milliseconds, or one after another without a
//! pause when that is 0.
//!
//! Either may be left unwired: the picture alone, or the menu alone.
//!
//! With `report` set the module measures itself: once that many pictures
//! have been sent it logs the 50th and 95th percentile and the longest of
//! the intervals between them, in microseconds, and starts over.

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;

use abi::contracts::video_draw::{self as vd, Record};
use abi::contracts::video_raster as raster;
use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

/// The surface the draw stream describes, by default, and the size its
/// menu is laid out at.
const WIDTH: u16 = 256;
const HEIGHT: u16 = 192;
/// The time a step spends sending before it leaves the rest to the next, µs.
const SEND_US: u64 = 500;
/// Rows in a band of the picture.
const BAND_ROWS: u16 = 8;
/// The widest picture.
const PICTURE_WIDTH_MAX: u16 = 1024;
const ROW_BYTES_MAX: usize = PICTURE_WIDTH_MAX as usize * 2;
/// Milliseconds between the picture's frames, by default.
const PICTURE_MS: u32 = 32;
/// The most intervals one report covers.
const REPORT_MAX: usize = 1024;
/// The figures a report gives: each the smallest interval that at least so
/// many in a hundred do not exceed.
const PERCENTS: [usize; 3] = [50, 95, 100];
/// One draw frame and its stream record, with room to spare.
const STREAM_BYTES: usize = 384;
/// Menu rows.
const ITEMS: u32 = 3;

/// The picture's colours, RGB565.
const DARK: u16 = 0x2104;
const LIGHT: u16 = 0x4A69;
const BAR: u16 = 0xFD20;

#[repr(C)]
pub struct State {
    syscalls: *const SyscallTable,
    draw: i32,
    surface: i32,
    width: u16,
    height: u16,
    /// The picture's size; as given, 0 is the surface's own.
    picture_width: u16,
    picture_height: u16,
    inset: u16,
    /// Pictures a report covers, 0 for none.
    report: u16,
    picture_ms: u32,
    menu_ms: u32,
    stream: [u8; STREAM_BYTES],
    len: usize,
    sent: usize,
    /// The draw frame's revision, and when it was drawn, ms on the clock.
    revision: u32,
    menu_at: u32,
    /// When the picture's last frame began, ms on the clock, and frames
    /// begun.
    frame_ms: u32,
    frames: u32,
    /// The frame being sent.
    painting: bool,
    band: u16,
    row: u16,
    header_sent: bool,
    line: [u8; ROW_BYTES_MAX],
    /// When the last picture was sent whole, us on the clock, and the
    /// intervals since the last report.
    done_us: u64,
    intervals: [u32; REPORT_MAX],
    taken: usize,
    /// The report being made: the figures found, which is next, and the
    /// range it lies in.
    figures: [u32; PERCENTS.len()],
    figure: usize,
    low: u32,
    high: u32,
}

mod params_def {
    use super::*;
    fluxor_rt::define_params! {
        State;
        1, width, u16, WIDTH => |s, d, len| { s.width = p_u16(d, len, 0, WIDTH); };
        2, height, u16, HEIGHT => |s, d, len| { s.height = p_u16(d, len, 0, HEIGHT); };
        3, picture_width, u16, 0 => |s, d, len| { s.picture_width = p_u16(d, len, 0, 0); };
        4, picture_height, u16, 0 => |s, d, len| { s.picture_height = p_u16(d, len, 0, 0); };
        5, inset, u16, 0 => |s, d, len| { s.inset = p_u16(d, len, 0, 0); };
        6, picture_ms, u32, PICTURE_MS => |s, d, len| { s.picture_ms = p_u32(d, len, 0, PICTURE_MS); };
        7, menu_ms, u32, 0 => |s, d, len| { s.menu_ms = p_u32(d, len, 0, 0); };
        8, report, u16, 0 => |s, d, len| { s.report = p_u16(d, len, 0, 0); };
    }
}

fluxor_rt::module_facts! { state: State }

/// What the draw stream shows.
struct Menu {
    width: u16,
    height: u16,
    picture_width: u16,
    picture_height: u16,
    inset: u16,
    revision: u32,
    /// The stream ends with this frame.
    last: bool,
}

/// Write `menu`'s frame into `out`, the stream's own record ahead of the
/// first: its length, or `None` when a record does not fit.
fn compose(out: &mut [u8], menu: &Menu) -> Option<usize> {
    let mut at = 0usize;
    let mut put = |record: &Record<'_>| -> Option<()> {
        at += vd::write(out.get_mut(at..)?, record)?;
        Some(())
    };
    let whole = |w: u16, h: u16| vd::PRect { x: 0, y: 0, w, h };
    let (width, height) = (i32::from(menu.width), i32::from(menu.height));
    let fx = |v: i32| v * vd::FX_ONE;
    // The menu's lengths, scaled from the size it is laid out at.
    let across = |v: i32| fx(v * width) / i32::from(WIDTH);
    let down = |v: i32| fx(v * height) / i32::from(HEIGHT);
    if menu.revision == 1 {
        put(&Record::Stream(vd::Stream {
            width: menu.width,
            height: menu.height,
            band_rows: 0,
            max_depth: 0,
            max_resources: 0,
            resource_bytes: 0,
            generation: 1,
        }))?;
    }
    put(&Record::Frame {
        generation: 1,
        revision: menu.revision,
        damage: whole(menu.width, menu.height),
    })?;
    let inset = i32::from(menu.inset);
    if inset > 0 {
        put(&Record::FillRect {
            rect: vd::Rect {
                x: 0,
                y: 0,
                w: fx(width),
                h: fx(height),
            },
            colour: [24, 28, 36, 255],
            current: false,
            paint: false,
        })?;
    }
    // The whole picture, across the surface inside the inset.
    put(&Record::Surface {
        input: 0,
        filter: vd::FILTER_NEAREST,
        src: whole(menu.picture_width, menu.picture_height),
        dst: vd::Rect {
            x: fx(inset),
            y: fx(inset),
            w: fx(width - inset * 2),
            h: fx(height - inset * 2),
        },
    })?;
    // The menu: a translucent panel, and three rows with one chosen.
    put(&Record::FillRRect {
        rect: vd::Rect {
            x: across(48),
            y: down(40),
            w: across(160),
            h: down(112),
        },
        radii: vd::Radii([[across(10); 2]; 4]),
        colour: [16, 24, 40, 200],
        current: false,
        paint: false,
    })?;
    for item in 0..ITEMS {
        put(&Record::FillRect {
            rect: vd::Rect {
                x: across(60),
                y: down(54 + item as i32 * 30),
                w: across(136),
                h: down(22),
            },
            colour: if item == menu.revision % ITEMS {
                [230, 120, 30, 255]
            } else {
                [200, 208, 220, 96]
            },
            current: false,
            paint: false,
        })?;
    }
    put(&Record::Commit {
        revision: menu.revision,
    })?;
    if menu.last {
        put(&Record::End)?;
    }
    Some(at)
}

/// Compose the state's own draw frame. `false` when it does not fit.
fn compose_state(s: &mut State) -> bool {
    let menu = Menu {
        width: s.width,
        height: s.height,
        picture_width: s.picture_width,
        picture_height: s.picture_height,
        inset: s.inset,
        revision: s.revision,
        last: s.menu_ms == 0,
    };
    let Some(len) = compose(&mut s.stream, &menu) else {
        return false;
    };
    s.len = len;
    s.sent = 0;
    true
}

/// Row `y` of picture `frame`: a checkerboard of 16-pixel squares with a
/// 16-pixel bar that stands one square further right each frame.
fn paint_row(frame: u32, y: u16, row: &mut [u8]) {
    let squares = (row.len() as u32 / 32).max(1);
    let bar = (frame % squares) as u16;
    for (square, texels) in (0u16..).zip(row.chunks_mut(32)) {
        let colour = if square == bar {
            BAR
        } else if (square + y / 16).is_multiple_of(2) {
            DARK
        } else {
            LIGHT
        };
        let bytes = colour.to_le_bytes();
        for texel in texels.chunks_exact_mut(2) {
            texel.copy_from_slice(&bytes);
        }
    }
}

/// Count the picture just sent. No interval is taken while a report is
/// being made of those before it.
unsafe fn count_picture(s: &mut State, sys: &SyscallTable) {
    if s.report == 0 {
        return;
    }
    let now = dev_micros(sys);
    let before = core::mem::replace(&mut s.done_us, now);
    if before == 0 || s.taken >= usize::from(s.report) {
        return;
    }
    if let Some(slot) = s.intervals.get_mut(s.taken) {
        *slot = now.saturating_sub(before).min(u64::from(u32::MAX)) as u32;
        s.taken += 1;
    }
}

/// Once there are as many intervals as `report` asks, find one figure of
/// them a call, and log them with the last: whether a figure is still to be
/// found. A step holds one, so its length is that of one pass over them.
unsafe fn make_report(s: &mut State, sys: &SyscallTable) -> bool {
    if s.report == 0 || s.taken < usize::from(s.report) {
        return false;
    }
    let taken = s.intervals.get(..s.taken).unwrap_or(&[]);
    if let Some(percent) = PERCENTS.get(s.figure) {
        // Half of the range is ruled out a step.
        let mid = s.low + (s.high - s.low) / 2;
        let within = taken.iter().filter(|&&v| v <= mid).count();
        if within * 100 >= taken.len() * percent {
            s.high = mid;
        } else {
            s.low = mid + 1;
        }
        if s.low >= s.high {
            if let Some(slot) = s.figures.get_mut(s.figure) {
                *slot = s.low;
            }
            s.figure += 1;
            (s.low, s.high) = (0, u32::MAX);
        }
        return true;
    }
    let names: [&[u8]; 3] = [b" p50_us=", b" p95_us=", b" max_us="];
    let count: &[u8] = b"[overlay_source] pictures=";
    let figures = names.iter().copied().zip(s.figures.iter().copied());
    let mut line = [0u8; 128];
    let mut at = 0usize;
    for (name, value) in core::iter::once((count, taken.len() as u32)).chain(figures) {
        let Some(room) = line.get_mut(at..at + name.len() + 10) else {
            return false;
        };
        room[..name.len()].copy_from_slice(name);
        at += name.len();
        at += fmt_u32_raw(line.as_mut_ptr().add(at), value);
    }
    dev_log(sys, 3, line.as_ptr(), at);
    s.taken = 0;
    s.figure = 0;
    false
}

/// Send the next band of the picture's frame, or the rest of one: a region
/// header, then the band's rows. Each write is whole or not made, and the
/// band resumes where the channel stopped taking it, or where the call's
/// time ([`SEND_US`]) ran out. One band a call at most, so a step's length
/// grows with neither the picture nor the cost of a write. Whether it
/// stopped with the channel still taking bytes.
unsafe fn send_band(s: &mut State, sys: &SyscallTable) -> bool {
    let row_bytes = usize::from(s.picture_width) * 2;
    let began = dev_micros(sys);
    if s.painting {
        let y0 = s.band * BAND_ROWS;
        let rows = BAND_ROWS.min(s.picture_height - y0);
        if !s.header_sent {
            let last = y0 + rows >= s.picture_height;
            let header = raster::Header {
                surface_w: s.picture_width,
                surface_h: s.picture_height,
                format: raster::FORMAT_RGB565,
                flags: if last { raster::FLAG_LAST } else { 0 },
                x: 0,
                y: y0,
                w: s.picture_width,
                h: rows,
            };
            let Ok(bytes) = header.encode() else {
                s.painting = false;
                return false;
            };
            if dev_channel_writable(sys, s.surface) < bytes.len() as i32
                || (sys.channel_write)(s.surface, bytes.as_ptr(), bytes.len()) != bytes.len() as i32
            {
                return false;
            }
            // A band is half a square high, so its rows are all one.
            let frame = s.frames;
            if let Some(line) = s.line.get_mut(..row_bytes) {
                paint_row(frame, y0, line);
            }
            s.header_sent = true;
        }
        while s.row < rows {
            if dev_micros(sys).wrapping_sub(began) >= SEND_US {
                return true;
            }
            if (sys.channel_write)(s.surface, s.line.as_ptr(), row_bytes) != row_bytes as i32 {
                // Asking for the room there is waits for a quarter of the
                // ring, where a refused write waits for one row of it.
                return dev_channel_writable(sys, s.surface) >= row_bytes as i32;
            }
            s.row += 1;
        }
        s.band += 1;
        s.row = 0;
        s.header_sent = false;
        if s.band * BAND_ROWS >= s.picture_height {
            s.painting = false;
            s.frames = s.frames.wrapping_add(1);
            count_picture(s, sys);
        }
        return true;
    }
    false
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes and `syscalls` the kernel's syscall table.
#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
#[link_section = ".text.module_new"]
pub unsafe extern "C" fn module_new(
    _in_chan: i32,
    _out_chan: i32,
    _ctrl_chan: i32,
    params: *const u8,
    params_len: usize,
    state: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    if syscalls.is_null() || state.is_null() {
        return abi::answer::INVALID;
    }
    if state_size < core::mem::size_of::<State>() {
        return abi::answer::NO_MEMORY;
    }
    core::ptr::write_bytes(state, 0, core::mem::size_of::<State>());
    let s = &mut *(state as *mut State);
    s.syscalls = syscalls as *const SyscallTable;
    let sys = &*s.syscalls;
    s.draw = dev_channel_port(sys, 1, 0);
    s.surface = dev_channel_port(sys, 1, 1);
    params_def::set_defaults(s);
    params_def::parse_tlv(s, params, params_len);
    if s.picture_width == 0 {
        s.picture_width = s.width;
    }
    if s.picture_height == 0 {
        s.picture_height = s.height;
    }
    let shown = s.width.min(s.height) / 2 > s.inset;
    let sent = (1..=PICTURE_WIDTH_MAX).contains(&s.picture_width) && s.picture_height > 0;
    if !shown || !sent || usize::from(s.report) > REPORT_MAX {
        let m = b"[overlay_source] refusing to construct: `inset` leaves no picture, \
the picture is wider than 1024, or `report` is above 1024";
        dev_log(sys, 1, m.as_ptr(), m.len());
        return abi::answer::INVALID;
    }
    s.revision = 1;
    s.high = u32::MAX;
    if s.draw >= 0 && !compose_state(s) {
        return abi::answer::INVALID;
    }
    // The first picture is sent at once.
    s.painting = true;
    0
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the instance block this module's
/// `module_new` initialised, live and exclusively this module's for the call.
#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
#[link_section = ".text.module_step"]
pub unsafe extern "C" fn module_step(state: *mut c_void) -> StepReturn {
    let s = &mut *(state as *mut State);
    let sys = &*s.syscalls;
    let now = dev_millis(sys) as u32;
    let menu = s.draw >= 0 && s.menu_ms > 0;
    if make_report(s, sys) {
        dev_wake_self(sys);
    }
    if menu && s.sent == s.len && now.wrapping_sub(s.menu_at) >= s.menu_ms {
        s.menu_at = now;
        s.revision = s.revision.wrapping_add(1).max(2);
        compose_state(s);
    }
    while s.sent < s.len {
        let room = dev_channel_writable(sys, s.draw);
        if room <= 0 {
            break;
        }
        let n = (s.len - s.sent).min(room as usize);
        if (sys.channel_write)(s.draw, s.stream.as_ptr().add(s.sent), n) != n as i32 {
            break;
        }
        s.sent += n;
    }
    // The next thing due; a frame still being sent waits on its channel's
    // room.
    let mut due = u32::MAX;
    if menu && s.sent == s.len {
        due = s.menu_ms - now.wrapping_sub(s.menu_at).min(s.menu_ms);
    }
    if s.surface >= 0 {
        if !s.painting && now.wrapping_sub(s.frame_ms) >= s.picture_ms {
            // The next is due a period after this one was, not after it was
            // begun, unless a whole period has been missed.
            let late = now.wrapping_sub(s.frame_ms) - s.picture_ms;
            s.frame_ms = if late < s.picture_ms { now - late } else { now };
            s.painting = true;
            s.band = 0;
            s.row = 0;
            s.header_sent = false;
        }
        let more = send_band(s, sys);
        // The rest of the frame, or the next frame when they follow without
        // a pause.
        if (s.painting && more) || (!s.painting && s.picture_ms == 0) {
            return StepReturn::Burst;
        }
        if !s.painting {
            due = due.min(s.picture_ms - now.wrapping_sub(s.frame_ms).min(s.picture_ms));
        }
    }
    if due != u32::MAX {
        dev_wake_in(sys, due.max(1).saturating_mul(1000));
    }
    StepReturn::Continue
}

fluxor_rt::wasm_entry!();
