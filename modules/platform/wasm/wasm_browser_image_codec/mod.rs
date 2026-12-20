//! wasm_browser_image_codec: encoded image → `VideoRaster`, decoded by the
//! browser (`createImageBitmap` + `OffscreenCanvas`) — the page's decoder as
//! a hardware-offload analogue of a PIC image codec.
//!
//! `encoded` in (OctetStream), `pixels` out (VideoRaster), params
//! `width`/`height`/`max_bytes`. Each decoded image goes out as one region
//! record (`abi::contracts::video_raster`): a header covering the whole
//! `width` x `height` surface, written here, then the RGB565 pixels the
//! page decoded.
//!
//! ```text
//!   Collecting ──HUP on encoded──▶ Decoding ──size ready──▶ Outputting
//!   (read encoded)                 (host_image_decode_open, (header, then
//!                                   _size)                   host_image_decode_recv
//!                                                            → pixels)
//!                                                              │ drained
//!                                                              ▼
//!                                                            Done (HUP on pixels,
//!                                                            host_image_decode_close)
//! ```
//!
//! The encoded bytes collect in one heap block of `max_bytes`; a full block
//! is decoded as it stands rather than truncated silently.
//!
//! Host binding (`wasm_browser_image_codec` in `host_shims.js`):
//! `host_image_decode_open(enc, enc_len, width, height)` copies the encoded
//! image and starts a decode, answering a handle or a negative error;
//! `host_image_decode_size(handle)` answers the decoded byte count, `RETRY`
//! while decoding, `IO_FAILED` failed, `BAD_HANDLE` no such job;
//! `host_image_decode_recv(handle, buf, len)` copies decoded bytes,
//! answering the count, 0 when drained, negative on error;
//! `host_image_decode_close(handle)` releases the job.
//!
//! Beside the ports, the codec is an `exchange` provider on `request_in` /
//! `response_out` (`serve.rs`): a request's body is an encoded image, and its
//! answer one `VideoRaster` record at the image's natural size. A graph wires
//! either half or both; `width` and `height` are the ports' alone.

#![no_std]

mod serve;

use core::ffi::c_void;

use abi::contracts::video_raster::{self, Header};
use abi::SyscallTable;
use fluxor_abi as abi;
use fluxor_rt::*;

extern "C" {
    fn host_image_decode_open(enc_ptr: *const u8, enc_len: usize, width: u32, height: u32) -> i32;
    fn host_image_decode_size(handle: i32) -> i32;
    fn host_image_decode_recv(handle: i32, buf: *mut u8, len: usize) -> i32;
    fn host_image_decode_close(handle: i32) -> i32;
}

/// Bytes a channel write offers at once: a ring write is all-or-nothing,
/// and small writes fit even mid-drain.
const WRITE_CHUNK_BYTES: usize = 512;

/// Bytes one `host_image_decode_recv` takes: the page holds the whole
/// decoded frame and hands it over in pieces of any size.
const RX_CHUNK_BYTES: usize = 4096;

/// The heap the module takes beyond `max_bytes`, its `[capacities]
/// heap_per_param` base.
const ARENA_BASE: usize = 256;

/// `max_bytes` when the graph sets none.
const MAX_BYTES_DEFAULT: u32 = 16 * 1024 * 1024;

/// `max_pixels` when the graph sets none: a 4096 × 4096 picture.
const MAX_PIXELS_DEFAULT: u32 = 16 * 1024 * 1024;

const PHASE_COLLECTING: u8 = 0;
const PHASE_DECODING: u8 = 1;
const PHASE_OUTPUTTING: u8 = 2;
const PHASE_DONE: u8 = 3;
const PHASE_ERROR: u8 = 4;

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    in_chan: i32,
    out_chan: i32,
    width: u16,
    height: u16,
    max_bytes: u32,
    phase: u8,
    handle: i32,
    encoded_len: u32,
    /// The encoded-ingest block (`max_bytes`), from the heap.
    encoded: *mut u8,
    /// Read scratch for `host_image_decode_recv`; `[pending_pos..pending_len)`
    /// is what the channel has not taken yet.
    rx: [u8; RX_CHUNK_BYTES],
    pending_pos: u32,
    pending_len: u32,
    /// The largest picture `request_in` answers, in pixels.
    max_pixels: u32,
    serve: serve::Serve,
}

mod params_def {
    use super::{p_u16, p_u32, State, MAX_BYTES_DEFAULT, MAX_PIXELS_DEFAULT};

    fluxor_rt::define_params! {
        State;

        1, width, u16, 0
            => |s, d, len| { s.width = p_u16(d, len, 0, 0); };

        2, height, u16, 0
            => |s, d, len| { s.height = p_u16(d, len, 0, 0); };

        3, max_bytes, u32, MAX_BYTES_DEFAULT, range 1024..=67108864
            => |s, d, len| { s.max_bytes = p_u32(d, len, 0, MAX_BYTES_DEFAULT); };

        4, max_pixels, u32, MAX_PIXELS_DEFAULT, range 1..=268435456
            => |s, d, len| { s.max_pixels = p_u32(d, len, 0, MAX_PIXELS_DEFAULT); };
    }
}

fluxor_rt::module_facts! { state: State, arena: ARENA_BASE }

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes, `syscalls` the kernel's syscall table, and `params`
/// the config TLV blob of `params_len` bytes (may be null when it is empty).
#[no_mangle]
#[link_section = ".text.module_new"]
pub unsafe extern "C" fn module_new(
    in_chan: i32,
    out_chan: i32,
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
        let s = &mut *(state as *mut State);
        s.syscalls = syscalls as *const SyscallTable;
        s.in_chan = in_chan;
        s.out_chan = out_chan;
        s.phase = PHASE_COLLECTING;
        s.handle = -1;
        s.encoded_len = 0;
        s.pending_pos = 0;
        s.pending_len = 0;
        let is_tlv =
            !params.is_null() && params_len >= 4 && *params == 0xFE && *params.add(1) == 0x01;
        if is_tlv {
            params_def::parse_tlv(s, params, params_len);
        } else {
            params_def::set_defaults(s);
        }
        let sys = &*s.syscalls;
        s.serve.init(
            dev_channel_port(sys, 0, 1),
            dev_channel_port(sys, 1, 1),
            s.max_bytes,
            s.max_pixels,
        );
        if in_chan < 0 && out_chan < 0 {
            // The exchange half alone: no surface and no ingest block.
            s.phase = PHASE_DONE;
            return 0;
        }
        // The surface the ports' decode is scaled to: an instance wiring
        // them must name it.
        if s.width == 0 || s.height == 0 {
            return abi::answer::INVALID;
        }
        s.encoded = (sys.heap_alloc)(s.max_bytes);
        if s.encoded.is_null() {
            return abi::answer::NO_MEMORY;
        }
    }
    0
}

/// End the frame: release the page's job and close `pixels`, as one that
/// failed for [`PHASE_ERROR`].
unsafe fn finish(s: &mut State, sys: &SyscallTable, phase: u8) {
    if s.handle >= 0 {
        host_image_decode_close(s.handle);
        s.handle = -1;
    }
    s.phase = phase;
    if phase == PHASE_ERROR {
        dev_channel_set_err(sys, s.out_chan);
    } else {
        dev_channel_set_hup(sys, s.out_chan);
    }
}

unsafe fn collect(s: &mut State, sys: &SyscallTable) {
    if s.in_chan < 0 {
        return;
    }
    loop {
        let cap = s.max_bytes as usize;
        let used = s.encoded_len as usize;
        if used >= cap {
            start_decode(s, sys);
            return;
        }
        let n = (sys.channel_read)(s.in_chan, s.encoded.add(used), cap - used);
        if n > 0 {
            s.encoded_len = (used + n as usize) as u32;
            continue;
        }
        match stream_status(sys, s.in_chan) {
            StreamStatus::Open => {}
            StreamStatus::Ended => start_decode(s, sys),
            // The image is cut short, whatever arrived of it.
            StreamStatus::Failed => finish(s, sys, PHASE_ERROR),
            // The producer ended without sending anything.
            StreamStatus::NeverStarted => finish(s, sys, PHASE_DONE),
        }
        return;
    }
}

unsafe fn start_decode(s: &mut State, sys: &SyscallTable) {
    let h = host_image_decode_open(
        s.encoded,
        s.encoded_len as usize,
        s.width as u32,
        s.height as u32,
    );
    if h < 0 {
        finish(s, sys, PHASE_ERROR);
        return;
    }
    s.handle = h;
    s.phase = PHASE_DECODING;
}

unsafe fn decoding(s: &mut State, sys: &SyscallTable) {
    let size = host_image_decode_size(s.handle);
    if size == abi::answer::RETRY {
        return;
    }
    if size < 0 {
        finish(s, sys, PHASE_ERROR);
        return;
    }
    // The frame goes out as one region covering the whole surface: its
    // header is queued ahead of the pixels.
    let header = Header::whole(s.width, s.height, video_raster::FORMAT_RGB565);
    let queued = if header.pixel_len() == size as u64 {
        header.write(&mut s.rx)
    } else {
        None
    };
    match queued {
        Some(n) => {
            s.pending_pos = 0;
            s.pending_len = n as u32;
            s.phase = PHASE_OUTPUTTING;
        }
        None => {
            let msg = b"[image-codec] decoded bytes are not a frame of the surface";
            dev_log(sys, 2, msg.as_ptr(), msg.len());
            finish(s, sys, PHASE_ERROR);
        }
    }
}

unsafe fn outputting(s: &mut State, sys: &SyscallTable) {
    if s.out_chan < 0 {
        return;
    }
    loop {
        while s.pending_pos < s.pending_len {
            let start = s.pending_pos as usize;
            let want = ((s.pending_len - s.pending_pos) as usize).min(WRITE_CHUNK_BYTES);
            let written = (sys.channel_write)(s.out_chan, s.rx.as_ptr().add(start), want);
            if written <= 0 {
                return;
            }
            s.pending_pos += written as u32;
        }
        s.pending_pos = 0;
        s.pending_len = 0;
        let n = host_image_decode_recv(s.handle, s.rx.as_mut_ptr(), s.rx.len());
        if n == 0 {
            finish(s, sys, PHASE_DONE);
            return;
        }
        if n < 0 {
            finish(s, sys, PHASE_ERROR);
            return;
        }
        s.pending_len = n as u32;
    }
}

#[no_mangle]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    // SAFETY: the state `module_new` built, the step's alone for its duration.
    let s = unsafe { &mut *(state as *mut State) };
    // SAFETY: the syscall table the kernel handed `module_new`.
    let sys = unsafe { &*s.syscalls };
    // SAFETY: the host imports are the module's binding; every pointer is
    // into this module's own state or heap block, valid for its length.
    unsafe {
        // A phase that ends hands on to the next in the same step: each
        // waits only on what it is waiting for (input, the page's decode,
        // room on `pixels`), so none is left with nothing to wake it.
        if s.phase == PHASE_COLLECTING {
            collect(s, sys);
        }
        if s.phase == PHASE_DECODING {
            decoding(s, sys);
        }
        if s.phase == PHASE_OUTPUTTING {
            outputting(s, sys);
        }
        s.serve.step(sys);
    }
    StepReturn::Continue
}

fluxor_rt::wasm_entry!();
