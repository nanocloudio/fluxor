//! wasm_browser_terminal: a DOM scrollback widget that drains the kernel log
//! ring and renders it into a `<pre>` in the page — the role the UART has on
//! embedded targets, so log lines show at run time without DevTools.
//!
//! Drains through the diag contract's `LOG_RING_DRAIN`, as
//! `modules/foundation/log_net` does on embedded targets. The ring keeps an
//! independent tail per consumer, so a graph can wire both this terminal and
//! `log_net` (or the console `host_log` path) without either stealing bytes
//! from the other.
//!
//! Host binding (`wasm_browser_terminal` in `host_shims.js`):
//! `host_terminal_emit(ptr, len)` appends the bytes verbatim to the page's
//! terminal scrollback; the host handles auto-scroll and wrapping, and
//! embedded newlines split rows.

#![no_std]

use core::ffi::c_void;

use abi::registry::diag::LOG_RING_DRAIN;
use abi::SyscallTable;
use fluxor_abi as abi;
use fluxor_rt::*;

extern "C" {
    fn host_terminal_emit(ptr: *const u8, len: usize);
}

/// Bytes one drain takes. Sized to keep one step short on the slowest
/// paths; the host absorbs bursts faster than the kernel makes them, so the
/// bound is about scheduler fairness, not flow control.
const DRAIN_CHUNK: usize = 1024;

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    buf: [u8; DRAIN_CHUNK],
}

fluxor_rt::module_facts! { state: State }

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes and `syscalls` the kernel's syscall table.
#[no_mangle]
#[link_section = ".text.module_new"]
pub unsafe extern "C" fn module_new(
    _in_chan: i32,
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
    unsafe { (*(state as *mut State)).syscalls = syscalls as *const SyscallTable };
    0
}

#[no_mangle]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    // SAFETY: the state `module_new` built, the step's alone for its duration.
    let st = unsafe { &mut *(state as *mut State) };
    // SAFETY: the syscall table the kernel handed `module_new`.
    let sys = unsafe { &*st.syscalls };
    // Drain in one loop so multi-line bursts land in one step; the ring
    // answers 0 when it is empty.
    loop {
        // SAFETY: `buf` is DRAIN_CHUNK writable bytes.
        let n = unsafe {
            (sys.provider_call)(
                -1,
                LOG_RING_DRAIN,
                core::ptr::null_mut(),
                0,
                st.buf.as_mut_ptr(),
                st.buf.len(),
            )
        };
        if n <= 0 {
            break;
        }
        // Low 16 bits: the whole lines drained; the next 15: lines lost
        // since the last drain, said as one line where the gap is.
        let len = (n as u32 & 0xFFFF) as usize;
        if (n as u32) >> 16 != 0 {
            let mark = b"[log] lines lost here\r\n";
            // SAFETY: a host import reading the bytes it is given.
            unsafe { host_terminal_emit(mark.as_ptr(), mark.len()) };
        }
        if len > 0 {
            // SAFETY: a host import reading the `len` bytes it is given.
            unsafe { host_terminal_emit(st.buf.as_ptr(), len) };
        }
    }
    StepReturn::Continue
}

fluxor_rt::wasm_entry!();
