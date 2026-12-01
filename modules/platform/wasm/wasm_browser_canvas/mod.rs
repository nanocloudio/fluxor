//! wasm_browser_canvas: a `VideoRaster` sink that presents region rasters on
//! an HTML `<canvas>`.
//!
//! Every record on `pixels` is a region header (`abi::contracts::video_raster`)
//! and that region's pixels. The header is read and checked here; the host is
//! handed plain pixels and a rectangle. A frame's regions are staged by the
//! host and shown together at the frame's last region, so a frame of several
//! regions appears whole. A damage frame changes only its regions; the rest
//! of the canvas keeps its picture.
//!
//! A record the contract refuses is counted and skipped, the frame it
//! belonged to is abandoned, the canvas keeps what it last showed, and the
//! stream is scanned forward for the next header of the surface in use.
//!
//! The region buffer holds a whole surface of `width` x `height` in the
//! widest format, in memory the module grows for it at construction.
//!
//! Host binding (`wasm_browser_canvas` in `host_shims.js`):
//! `host_canvas_present(ptr, len, width, height, format, x, y, surface_w,
//! surface_h, flags)` stages one region of a frame (its pixels at
//! `ptr[..len]`, `width` x `height` of them in `format`, placed at `x`, `y`
//! on a `surface_w` x `surface_h` surface) and shows the frame when `flags`
//! carries `PRESENT_LAST`.

#![no_std]

use core::ffi::c_void;
use core::fmt::Write as _;

use abi::contracts::video_raster::{self, Frames, Header};
use abi::SyscallTable;
use fluxor_abi as abi;
use fluxor_rt::*;

extern "C" {
    fn host_canvas_present(
        ptr: *const u8,
        len: usize,
        width: u32,
        height: u32,
        format: u32,
        x: u32,
        y: u32,
        surface_w: u32,
        surface_h: u32,
        flags: u32,
    );
}

/// `host_canvas_present` flag: the region opens a frame; regions the host
/// staged for a frame that never completed are dropped.
const PRESENT_FIRST: u32 = 1;
/// `host_canvas_present` flag: the region completes its frame; the host
/// shows every staged region.
const PRESENT_LAST: u32 = 2;

/// Bytes per pixel of the widest raster format, which sizes the region
/// buffer: a stream chooses its format per surface.
const WIDEST_PIXEL: usize = 4;
const _: () = assert!(matches!(
    video_raster::bytes_per_pixel(video_raster::FORMAT_RGBA8),
    Some(WIDEST_PIXEL)
));
const _: () = assert!(video_raster::FORMAT_COUNT == 2);

/// Bytes of a header that name its surface: the magic, the surface's extent
/// and the format. A resynchronising scan looks for these.
const SURFACE_KEY: usize = video_raster::OFF_FLAGS;

/// Log level of a warning (`LOG_WRITE`).
const WARN: u8 = 2;

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    in_chan: i32,
    /// The largest surface this canvas accepts: its `width` and `height`.
    max_w: u16,
    max_h: u16,
    /// The frame rules for surfaces up to that extent.
    frames: Frames,
    /// Header bytes read so far, and how many.
    carry: [u8; video_raster::HEADER],
    carry_len: u8,
    /// Whether `region` is admitted and its pixels are being read.
    in_region: bool,
    region: Header,
    /// `PRESENT_*` for the region being read.
    region_flags: u32,
    /// Pixel bytes of the region read so far.
    got: u32,
    /// The surface of the last admitted region, as the leading bytes of its
    /// headers; `surface_known` once one was admitted.
    surface_key: [u8; SURFACE_KEY],
    surface_known: bool,
    /// Frames shown.
    frames_shown: u32,
    /// Records refused.
    refused: u32,
    buf_cap: u32,
    buf_ptr: *mut u8,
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

/// How many bytes to drop from the front of a refused header so that what
/// remains could still open a header worth decoding: the smallest shift, at
/// least one, after which the kept bytes agree with `want` as far as either
/// reaches. The whole carry when no such shift exists.
fn resync_shift(carry: &[u8], want: &[u8]) -> usize {
    (1..carry.len())
        .find(|&k| {
            let rest = &carry[k..];
            let n = rest.len().min(want.len());
            rest[..n] == want[..n]
        })
        .unwrap_or(carry.len())
}

impl State {
    /// Count a refused record, abandon the frame it belonged to, and keep
    /// only the carry bytes that could open the next header.
    fn refuse(&mut self, sys: &SyscallTable, fault: video_raster::Fault) {
        if self.refused == 0 || self.refused.is_power_of_two() {
            warn(
                sys,
                format_args!(
                    "[canvas] raster record refused ({fault:?}); {} refused so far",
                    self.refused + 1
                ),
            );
        }
        self.refused = self.refused.wrapping_add(1);
        // The frame in progress is abandoned: the next admitted region
        // starts one.
        self.frames.abandon();
        let shift = if self.surface_known {
            resync_shift(&self.carry, &self.surface_key)
        } else {
            resync_shift(&self.carry, &video_raster::MAGIC)
        };
        self.carry.copy_within(shift.., 0);
        self.carry_len = (self.carry.len() - shift) as u8;
    }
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
    in_chan: i32,
    _out_chan: i32,
    _ctrl_chan: i32,
    params: *const u8,
    params_len: usize,
    state: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    if state.is_null() || syscalls.is_null() {
        return abi::answer::INVALID;
    }
    if state_size < core::mem::size_of::<State>() {
        return abi::answer::NO_MEMORY;
    }
    // SAFETY: the caller's contract: `state` is `state_size` writable bytes
    // and `params` is `params_len` readable bytes when it is not null.
    unsafe {
        core::ptr::write(
            state as *mut State,
            State {
                syscalls: syscalls as *const SyscallTable,
                in_chan,
                max_w: 0,
                max_h: 0,
                frames: Frames::new(0, 0),
                carry: [0u8; video_raster::HEADER],
                carry_len: 0,
                in_region: false,
                region: Header::whole(1, 1, video_raster::FORMAT_RGB565),
                region_flags: 0,
                got: 0,
                surface_key: [0u8; SURFACE_KEY],
                surface_known: false,
                frames_shown: 0,
                refused: 0,
                buf_cap: 0,
                buf_ptr: core::ptr::null_mut(),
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
                format_args!("[canvas] `width` and `height` are required"),
            );
            return abi::registry::answer::INVALID;
        }
        s.frames = Frames::new(s.max_w, s.max_h);
        let cap = (s.max_w as usize) * (s.max_h as usize) * WIDEST_PIXEL;
        s.buf_ptr = grow(cap);
        if s.buf_ptr.is_null() {
            warn(
                sys,
                format_args!("[canvas] no memory for a {cap}-byte region buffer"),
            );
            return abi::registry::answer::NO_MEMORY;
        }
        s.buf_cap = cap as u32;
    }
    0
}

/// Reads region records from `pixels`: a header, checked against the frame
/// rules, then that region's pixels, handed to the host once whole.
#[no_mangle]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    // SAFETY: the state `module_new` built, the step's alone for its duration.
    let st = unsafe { &mut *(state as *mut State) };
    if st.in_chan < 0 || st.buf_ptr.is_null() {
        return StepReturn::Continue;
    }
    // SAFETY: the syscall table the kernel handed `module_new`.
    let sys = unsafe { &*st.syscalls };
    loop {
        if !st.in_region {
            let have = st.carry_len as usize;
            if have < video_raster::HEADER {
                // SAFETY: `carry[have..]` is writable for the length passed.
                let n = unsafe {
                    (sys.channel_read)(
                        st.in_chan,
                        st.carry.as_mut_ptr().add(have),
                        video_raster::HEADER - have,
                    )
                };
                if n <= 0 {
                    break;
                }
                st.carry_len += n as u8;
                continue;
            }
            let admitted = Header::decode(&st.carry)
                .and_then(|header| st.frames.admit(&header).map(|a| (header, a)));
            let (header, admitted) = match admitted {
                Ok(pair) => pair,
                Err(fault) => {
                    st.refuse(sys, fault);
                    continue;
                }
            };
            // A surface within the configured extent in any format fits the
            // buffer, and a region is no larger than its surface.
            debug_assert!(header.pixel_len() <= u64::from(st.buf_cap));
            st.surface_key.copy_from_slice(&st.carry[..SURFACE_KEY]);
            st.surface_known = true;
            st.region = header;
            st.region_flags = if admitted.frame_start {
                PRESENT_FIRST
            } else {
                0
            } | if admitted.last { PRESENT_LAST } else { 0 };
            st.got = 0;
            st.carry_len = 0;
            st.in_region = true;
        }

        let need = st.region.pixel_len() as usize;
        let got = st.got as usize;
        if got < need {
            // SAFETY: `buf[got..need]` lies inside the region buffer.
            let n = unsafe { (sys.channel_read)(st.in_chan, st.buf_ptr.add(got), need - got) };
            if n <= 0 {
                break;
            }
            st.got = (got + n as usize) as u32;
            continue;
        }
        let r = st.region;
        // SAFETY: a host import reading the `need` region bytes it is given.
        unsafe {
            host_canvas_present(
                st.buf_ptr,
                need,
                u32::from(r.w),
                u32::from(r.h),
                u32::from(r.format),
                u32::from(r.x),
                u32::from(r.y),
                u32::from(r.surface_w),
                u32::from(r.surface_h),
                st.region_flags,
            )
        };
        if r.is_last() {
            st.frames_shown = st.frames_shown.wrapping_add(1);
        }
        st.in_region = false;
    }
    StepReturn::Continue
}

fluxor_rt::wasm_entry!();
