//! wasm_browser_scan_out: hands a decoded byte result (the `qr_scan` token)
//! from the graph to the page. The counterpart of the camera source — a
//! small sink so a wasm app can give the scanned token to the page, which
//! decides what to do with it.
//!
//! Each read from `result` (raw bytes, at most 256 a read) is handed over
//! verbatim; `qr_scan` emits the token once, so one call is the norm.
//!
//! Host binding (`wasm_browser_scan_out` in `host_shims.js`):
//! `host_scan_result(ptr, len)` copies the bytes and keeps them for the page
//! (`window.__fluxor_scan_result`).

#![no_std]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;
use fluxor_rt::*;

extern "C" {
    fn host_scan_result(ptr: *const u8, len: usize);
}

const RESULT_MAX: usize = 256;

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    in_chan: i32,
    buf: [u8; RESULT_MAX],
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
    in_chan: i32,
    _out_chan: i32,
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
    // SAFETY: the caller's contract: `state` is `state_size` writable bytes.
    unsafe {
        let s = &mut *(state as *mut State);
        s.syscalls = syscalls as *const SyscallTable;
        s.in_chan = in_chan;
    }
    0
}

#[no_mangle]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    // SAFETY: the state `module_new` built, the step's alone for its duration.
    let st = unsafe { &mut *(state as *mut State) };
    if st.in_chan < 0 {
        return StepReturn::Continue;
    }
    // SAFETY: the syscall table the kernel handed `module_new`.
    let sys = unsafe { &*st.syscalls };
    loop {
        // SAFETY: `buf` is RESULT_MAX writable bytes.
        let n = unsafe { (sys.channel_read)(st.in_chan, st.buf.as_mut_ptr(), RESULT_MAX) };
        if n <= 0 {
            break;
        }
        // SAFETY: a host import reading the `n` bytes it is given.
        unsafe { host_scan_result(st.buf.as_ptr(), n as usize) };
    }
    StepReturn::Continue
}

fluxor_rt::wasm_entry!();
