//! wasm_browser_display_capture: frames of a surface the user chose to
//! share. Pulls the newest frame from the host's `getDisplayMedia` capture
//! loop and writes it on `pixels` as a `VideoRaster` record: one region
//! header (`abi::contracts::video_raster`) covering the whole surface, then
//! its RGB565 pixels.
//!
//! The host hands over pixels and their extent; the header is written here.
//! The shared surface's extent is the person's choice and may change between
//! frames, which the header of each frame states. A frame is written to the
//! channel in pieces across steps (position kept in state), and a new frame
//! is pulled only once the previous one is fully written, so a consumer sees
//! whole frames back to back with natural back-pressure.
//!
//! **Stopping is final here.** When the host reports `ENDED` this leaf
//! latches and never pulls again. Re-asking would re-open the browser's
//! share dialog — a graph that quietly re-acquired someone's screen after
//! they stopped sharing it would be doing the one thing this whole surface
//! exists to keep under the person's control. A new capture is a new module
//! instance, which means a new decision.
//!
//! Host binding (`wasm_browser_display_capture` in `host_shims.js`):
//! `host_display_frame(buf, len, extent)` fills `buf` (at most `len` bytes)
//! with one frame of the shared surface as RGB565 little-endian pixels, rows
//! top to bottom, writes its width and height to `extent` (two `u32`s), and
//! answers the pixel bytes written, 0 when no frame is available yet, or a
//! negative to end the capture — `ENDED` when the person ended it. The host
//! starts `getDisplayMedia` lazily on the first call and scales the shared
//! surface down to the room it is given.

#![no_std]

use core::ffi::c_void;
use core::fmt::Write as _;

use abi::contracts::video_raster::{self, Header};
use abi::SyscallTable;
use fluxor_abi as abi;
use fluxor_rt::*;

extern "C" {
    fn host_display_frame(buf: *mut u8, len: usize, extent: *mut u32) -> i32;
}

/// The host's "the person stopped sharing" answer.
///
/// Mirrored as `DISPLAY_ENDED` in `host_shims.js`; the two sides of one
/// value, so a change here is a change there. Everything else the host can
/// answer is a length or 0 — see [`module_step`] for why anything outside
/// that set ends the capture rather than being waited on.
const ENDED: i32 = -2;

/// The format this source produces.
const FORMAT: u8 = video_raster::FORMAT_RGB565;
const PIXEL: usize = match video_raster::bytes_per_pixel(FORMAT) {
    Some(n) => n,
    None => panic!("the capture format is a raster format"),
};

/// The most one channel write carries. A write lands whole or not at all,
/// so a frame goes out in pieces a ring of the default size takes.
const WRITE_CHUNK_BYTES: usize = 1024;

/// Log level of a warning (`LOG_WRITE`).
const WARN: u8 = 2;

/// Bytes one frame at `width` x `height` occupies: the region header plus
/// its pixels.
const fn frame_bytes(width: u16, height: u16) -> usize {
    video_raster::HEADER + (width as usize) * (height as usize) * PIXEL
}

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    out_chan: i32,
    /// The largest frame taken: the `width` and `height` params.
    max_w: u16,
    max_h: u16,
    buf_ptr: *mut u8,
    buf_cap: u32,
    /// Total bytes in the frame currently being written (0 = none in flight).
    len: u32,
    /// How much of it has reached the channel.
    pos: u32,
    /// Set once the capture ended. Never cleared: see the module docs.
    ended: bool,
}

mod params_def {
    use super::p_u16;
    use super::State;

    fluxor_rt::define_params! {
        State;

        1, width, u16, 0
            => |s, d, len| { s.max_w = p_u16(d, len, 0, 0); };

        2, height, u16, 0
            => |s, d, len| { s.max_h = p_u16(d, len, 0, 0); };
    }
}

fluxor_rt::module_facts! { state: State }

/// A log line, formatted in place and cut at its buffer.
struct Line {
    buf: [u8; 128],
    len: usize,
}

impl core::fmt::Write for Line {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let n = s.len().min(self.buf.len() - self.len);
        self.buf[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}

fn warn(sys: &SyscallTable, args: core::fmt::Arguments<'_>) {
    let mut line = Line {
        buf: [0; 128],
        len: 0,
    };
    let _ = line.write_fmt(args);
    // SAFETY: `len` readable bytes of `buf`.
    unsafe { dev_log(sys, WARN, line.buf.as_ptr(), line.len) };
}

/// `bytes` of fresh memory of the module's own, grown for it; null when the
/// memory cannot grow.
fn grow(bytes: usize) -> *mut u8 {
    #[cfg(target_arch = "wasm32")]
    {
        const PAGE: usize = 65536;
        let prev = core::arch::wasm32::memory_grow(0, bytes.div_ceil(PAGE).max(1));
        if prev == usize::MAX {
            core::ptr::null_mut()
        } else {
            (prev * PAGE) as *mut u8
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = bytes;
        core::ptr::null_mut()
    }
}

/// The header of a whole-surface frame of `pixel_bytes` bytes at the extent
/// the host reported, or `None` when the two do not describe one frame the
/// contract admits.
fn frame_header(extent: [u32; 2], pixel_bytes: usize) -> Option<Header> {
    let w = u16::try_from(extent[0]).ok()?;
    let h = u16::try_from(extent[1]).ok()?;
    let header = Header::whole(w, h, FORMAT);
    header.validate().ok()?;
    (header.pixel_len() == pixel_bytes as u64).then_some(header)
}

#[no_mangle]
#[link_section = ".text.module_init"]
pub extern "C" fn module_init(_syscalls: *const c_void) {}

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes, `syscalls` the kernel's syscall table, and `params`
/// the config TLV blob of `params_len` bytes (may be null when it is empty).
#[no_mangle]
#[link_section = ".text.module_new"]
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
    if state.is_null() || syscalls.is_null() || state_size < core::mem::size_of::<State>() {
        return -1;
    }
    // SAFETY: the caller's contract: `state` is `state_size` writable bytes
    // and `params` is `params_len` readable bytes when it is not null.
    unsafe {
        core::ptr::write(
            state as *mut State,
            State {
                syscalls: syscalls as *const SyscallTable,
                out_chan,
                max_w: 0,
                max_h: 0,
                buf_ptr: core::ptr::null_mut(),
                buf_cap: 0,
                len: 0,
                pos: 0,
                ended: false,
            },
        );
        let s = &mut *(state as *mut State);
        let is_tlv =
            !params.is_null() && params_len >= 4 && *params == 0xFE && *params.add(1) == 0x01;
        if is_tlv {
            params_def::parse_tlv(s, params, params_len);
        } else {
            params_def::set_defaults(s);
        }
        let sys = &*s.syscalls;
        if s.max_w == 0 || s.max_h == 0 {
            warn(
                sys,
                format_args!("[display-capture] `width` and `height` are required"),
            );
            return abi::registry::errno::EINVAL;
        }
        let cap = frame_bytes(s.max_w, s.max_h);
        s.buf_ptr = grow(cap);
        if s.buf_ptr.is_null() {
            warn(
                sys,
                format_args!("[display-capture] no memory for a {cap}-byte frame buffer"),
            );
            return abi::registry::errno::ENOMEM;
        }
        s.buf_cap = cap as u32;
    }
    0
}

#[no_mangle]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    // SAFETY: the state `module_new` built, the step's alone for its duration.
    let st = unsafe { &mut *(state as *mut State) };
    if st.out_chan < 0 || st.buf_ptr.is_null() {
        return StepReturn::Continue;
    }
    // SAFETY: the syscall table the kernel handed `module_new`.
    let sys = unsafe { &*st.syscalls };
    loop {
        if st.pos >= st.len {
            // The frame in hand is drained. Finish before honouring the stop,
            // so the last frame the person did share arrives whole rather
            // than being cut mid-raster.
            if st.ended {
                break;
            }
            st.len = 0;
            st.pos = 0;
            let room = st.buf_cap as usize - video_raster::HEADER;
            let mut extent = [0u32; 2];
            // SAFETY: a host import writing at most `room` bytes past the
            // header and two `u32`s at `extent`.
            let n = unsafe {
                host_display_frame(
                    st.buf_ptr.add(video_raster::HEADER),
                    room,
                    extent.as_mut_ptr(),
                )
            };
            if n == 0 {
                break; // no frame ready
            }
            if n < 0 {
                // `ENDED` is the person stopping. Any other negative is a
                // host that cannot serve this capture at all — a different
                // reason with the same honest answer, that the stream is
                // over. Waiting on the second instead would be
                // indistinguishable from a share dialog nobody has answered
                // yet: a leaf producing nothing, forever, for a reason no one
                // can see.
                debug_assert!(n == ENDED, "host_display_frame returned an undeclared rc");
                st.ended = true;
                break;
            }
            let pixel_bytes = n as usize;
            let header = if pixel_bytes <= room {
                frame_header(extent, pixel_bytes)
            } else {
                None
            };
            // SAFETY: the first HEADER bytes of the frame buffer.
            let head = unsafe { core::slice::from_raw_parts_mut(st.buf_ptr, video_raster::HEADER) };
            let Some(_) = header.and_then(|h| h.write(head)) else {
                // Pixels that do not make the frame their extent names
                // describe nothing a consumer could present.
                warn(
                    sys,
                    format_args!(
                        "[display-capture] dropped a {pixel_bytes}-byte frame reported as {}x{}",
                        extent[0], extent[1]
                    ),
                );
                break;
            };
            st.len = (video_raster::HEADER + pixel_bytes) as u32;
        }
        let remaining = (st.len - st.pos) as usize;
        // SAFETY: `buf[pos..len]` lies inside the frame buffer.
        let w = unsafe {
            (sys.channel_write)(
                st.out_chan,
                st.buf_ptr.add(st.pos as usize),
                remaining.min(WRITE_CHUNK_BYTES),
            )
        };
        if w <= 0 {
            break; // channel full — try again next step (back-pressure)
        }
        st.pos += w as u32;
    }
    StepReturn::Continue
}

fluxor_rt::wasm_entry!();
