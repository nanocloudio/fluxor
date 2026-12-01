//! wasm_browser_button: the page's button, as the `input::button` raw
//! transition contract.
//!
//! The page queues one byte per edge when the user taps the interactive
//! surface (0x01 pressed, 0x00 released); each step moves every queued edge
//! to `raw`, the wire shape `flash_rp.raw` and `button.raw` emit on
//! hardware, so downstream `gesture` is the same module with the same
//! parameters on every platform.
//!
//! Host binding (`wasm_browser_button` in `host_shims.js`):
//! `host_button_pop(buf, len)` writes one edge byte and answers 1, or
//! answers 0 when the queue is empty.

#![no_std]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;
use fluxor_rt::*;

extern "C" {
    fn host_button_pop(buf: *mut u8, len: usize) -> i32;
}

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    out_chan: i32,
    /// An edge popped from the page that the channel refused: written first
    /// on the next step, so a full channel delays an edge and never loses it.
    held: u8,
    holding: bool,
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
    // SAFETY: the caller's contract: `state` is `state_size` writable bytes.
    unsafe {
        core::ptr::write(
            state as *mut State,
            State {
                syscalls: syscalls as *const SyscallTable,
                out_chan,
                held: 0,
                holding: false,
            },
        )
    };
    0
}

#[no_mangle]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    // SAFETY: the state `module_new` built, the step's alone for its duration.
    let s = unsafe { &mut *(state as *mut State) };
    if s.out_chan < 0 {
        return StepReturn::Continue;
    }
    // SAFETY: the syscall table the kernel handed `module_new`.
    let sys = unsafe { &*s.syscalls };
    loop {
        if !s.holding {
            // SAFETY: a host import writing at most the one byte it is given.
            if unsafe { host_button_pop(&mut s.held, 1) } != 1 {
                return StepReturn::Continue;
            }
            s.holding = true;
        }
        // SAFETY: one readable byte.
        if unsafe { (sys.channel_write)(s.out_chan, &s.held, 1) } != 1 {
            return StepReturn::Continue;
        }
        s.holding = false;
    }
}

fluxor_rt::wasm_entry!();
