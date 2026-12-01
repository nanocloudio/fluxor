//! wasm_browser_surface_traits: the browser's environment plane, as
//! `input::surface_traits::MSG_TRAITS` records (content type
//! `SurfaceTraits`).
//!
//! The page listens to DOM `resize`, `visualViewport`,
//! `matchMedia('(pointer: coarse)')`, gamepad connect/disconnect and
//! AudioContext state, coalesces them to at most one snapshot per animation
//! frame and queues it; each step moves every queued snapshot to `events`.
//!
//! Host binding (`wasm_browser_surface_traits` in `host_shims.js`):
//! `host_surface_traits_pop(buf, len)` writes one 24-byte record and
//! answers its length, or answers 0 when the queue is empty.

#![no_std]

use core::ffi::c_void;

use abi::contracts::input::surface_traits;
use abi::SyscallTable;
use fluxor_abi as abi;
use fluxor_rt::*;

extern "C" {
    fn host_surface_traits_pop(buf: *mut u8, len: usize) -> i32;
}

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    out_chan: i32,
    /// The record in hand; `relay_host_records` holds one the channel
    /// refused.
    held: [u8; surface_traits::EVENT_SIZE],
}

fluxor_rt::module_facts! { state: State }

/// A record the contract allows on the edge.
fn admit(record: &[u8; surface_traits::EVENT_SIZE]) -> bool {
    surface_traits::decode(record).is_some()
}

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
                held: [0u8; surface_traits::EVENT_SIZE],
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
    // SAFETY: the syscall table the kernel handed `module_new`; `host_surface_traits_pop` is
    // the module's host binding, writing at most the length it is given.
    unsafe {
        relay_host_records(
            &*s.syscalls,
            s.out_chan,
            &mut s.held,
            host_surface_traits_pop,
            admit,
        )
    };
    StepReturn::Continue
}

fluxor_rt::wasm_entry!();
