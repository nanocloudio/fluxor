//! wasm_browser_navigate: navigation requests, followed by the page.
//!
//! Each step reads the FMP messages on `requests`. A `navigate` message,
//! payload `[target: u8][url: UTF-8]`, whose target is 0 (this tab) or 1 (a
//! new tab) and whose URL is UTF-8 within `request::MAX_URL` bytes, goes to the
//! page; anything else of that type is dropped and logged, and messages of
//! other types are ignored. The page resolves the URL against the document,
//! follows only http(s), and opens a new tab only under user activation
//! (`host_shims.js`).
//!
//! Host binding (`wasm_browser_navigate` in `host_shims.js`):
//! `host_navigate(target, ptr, len)` hands the page one checked request.

#![no_std]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;
use fluxor_rt::*;

extern "C" {
    fn host_navigate(target: u32, ptr: *const u8, len: usize);
}

mod request;

use request::{check, NAVIGATE, PAYLOAD_CAP};

/// Log level of a dropped request.
const WARN: u8 = 2;

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    in_chan: i32,
    payload: [u8; PAYLOAD_CAP],
}

fluxor_rt::module_facts! { state: State }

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
    let s = state as *mut State;
    // SAFETY: the caller's contract: `state` is `state_size` writable bytes,
    // enough for a `State`; each field is written before any is read.
    unsafe {
        core::ptr::addr_of_mut!((*s).syscalls).write(syscalls as *const SyscallTable);
        core::ptr::addr_of_mut!((*s).in_chan).write(in_chan);
        core::ptr::addr_of_mut!((*s).payload).write_bytes(0, 1);
    }
    0
}

#[no_mangle]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    // SAFETY: the state `module_new` built, the step's alone for its duration.
    let s = unsafe { &mut *(state as *mut State) };
    if s.in_chan < 0 {
        return StepReturn::Continue;
    }
    // SAFETY: the syscall table the kernel handed `module_new`.
    let sys = unsafe { &*s.syscalls };
    loop {
        // SAFETY: `payload` is `PAYLOAD_CAP` writable bytes; a longer payload
        // is consumed and discarded, its length still reported.
        let (ty, len) = unsafe { msg_read(sys, s.in_chan, s.payload.as_mut_ptr(), PAYLOAD_CAP) };
        if ty == 0 {
            return StepReturn::Continue;
        }
        if ty != NAVIGATE {
            continue;
        }
        match check(&s.payload, len as usize) {
            Ok((target, url)) => {
                // SAFETY: `url` lies inside `payload`, readable for its length.
                unsafe { host_navigate(target as u32, url.as_ptr(), url.len()) };
            }
            Err(why) => {
                let line = why.line();
                // SAFETY: a static message.
                unsafe { dev_log(sys, WARN, line.as_ptr(), line.len()) };
            }
        }
    }
}

fluxor_rt::wasm_entry!();
