//! wasm_browser_camera: a camera-frame source. Pulls the latest grayscale
//! frame from the host's `getUserMedia` capture loop and writes it on
//! `frames` as `[w:u16 LE][h:u16 LE][luma w*h]` — the frame format the
//! `qr_scan` module reassembles. The host owns the `<video>`, the offscreen
//! canvas and the luma conversion; this leaf is the graph-side pump.
//!
//! One length-prefixed luma frame per capture. A frame larger than the
//! channel buffer is written across steps (position kept in state); a new
//! frame is pulled only once the previous is fully written, so the consumer
//! sees whole frames back to back with natural back-pressure.
//!
//! Host binding (`wasm_browser_camera` in `host_shims.js`):
//! `host_camera_frame(buf, len)` writes `[w:u16 LE][h:u16 LE][luma w*h]` for
//! the most recent camera frame into `buf` and answers its total length, 0
//! when no frame is ready (camera still starting, permission pending), or a
//! negative on error. The host starts `getUserMedia` lazily on the first
//! call.

#![no_std]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;
use fluxor_rt::*;

extern "C" {
    fn host_camera_frame(buf: *mut u8, len: usize) -> i32;
}

/// Largest frame the leaf buffers — `qr_scan`'s (200×200 luma + the 4-byte
/// header). The host captures at or below this.
const MAX_FRAME: usize = 4 + 200 * 200;

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    out_chan: i32,
    /// Total bytes in the current frame (0 = none in flight).
    len: u32,
    /// Bytes of the current frame already written to the channel.
    pos: u32,
    buf: [u8; MAX_FRAME],
}

fluxor_rt::module_facts! { state: State }

#[no_mangle]
#[link_section = ".text.module_init"]
pub extern "C" fn module_init(_syscalls: *const c_void) {}

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes and `syscalls` the kernel's syscall table.
#[no_mangle]
#[link_section = ".text.module_new"]
pub unsafe extern "C" fn module_new(
    _in_chan: i32,
    out_chan: i32,
    _ctrl_chan: i32,
    _params: *const u8,
    _params_len: usize,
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
    // SAFETY: the caller's contract: `state` is `state_size` writable bytes;
    // the frame buffer needs no initial value.
    unsafe {
        let s = &mut *(state as *mut State);
        s.syscalls = syscalls as *const SyscallTable;
        s.out_chan = out_chan;
        s.len = 0;
        s.pos = 0;
    }
    0
}

#[no_mangle]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    // SAFETY: the state `module_new` built, the step's alone for its duration.
    let st = unsafe { &mut *(state as *mut State) };
    if st.out_chan < 0 {
        return StepReturn::Continue;
    }
    // SAFETY: the syscall table the kernel handed `module_new`.
    let sys = unsafe { &*st.syscalls };
    loop {
        // Pull a fresh frame only when the previous is fully written.
        if st.pos >= st.len {
            // SAFETY: a host import writing at most MAX_FRAME bytes.
            let n = unsafe { host_camera_frame(st.buf.as_mut_ptr(), MAX_FRAME) };
            if n <= 0 {
                break; // no frame ready
            }
            st.len = (n as usize).min(MAX_FRAME) as u32;
            st.pos = 0;
        }
        let remaining = (st.len - st.pos) as usize;
        // SAFETY: `buf[pos..len]` is readable.
        let w = unsafe {
            (sys.channel_write)(st.out_chan, st.buf.as_ptr().add(st.pos as usize), remaining)
        };
        if w <= 0 {
            break; // channel full — try again next step (back-pressure)
        }
        st.pos += w as u32;
    }
    StepReturn::Continue
}

fluxor_rt::wasm_entry!();
