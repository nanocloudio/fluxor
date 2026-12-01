//! wasm_browser_action: the page's semantic actions, as FMP commands.
//!
//! The presentation-shell overlay (`browser_overlay_runtime.js`) queues an
//! opaque, application-chosen `action` id — `next`, `toggle`, or any
//! app-specific verb — when the user activates a control. Each step moves
//! every queued action to `commands`, its id hash unchanged as the FMP
//! command type: the consumer (a `bank` selector, a player, any app module)
//! decides what the hash means. Fluxor carries no vocabulary of its own
//! here; see `abi::contracts::input::action` for the wire.
//!
//! Host binding (`wasm_browser_action` in `host_shims.js`):
//! `host_action_pop(buf, len)` writes one 8-byte record —
//! `[action_hash: u32 LE][value: f32 LE]` — and answers 8, or answers 0
//! when the queue is empty. `action_hash` is the FNV-1a32 of the action id
//! string, computed identically in JS, so the two sides agree without
//! shipping the strings on the wire.

#![no_std]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;
use fluxor_rt::*;

extern "C" {
    fn host_action_pop(buf: *mut u8, len: usize) -> i32;
}

/// One host action record: hash + value, little-endian.
const RECORD_LEN: usize = 8;
/// FMP message header: `[type: u32 LE][payload_len: u16 LE]`.
const FMP_HDR_LEN: usize = 6;

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    out_chan: i32,
    /// A frame popped from the page but refused by the full channel: the
    /// record is gone from the page's queue, so it is held here and written
    /// whole first on the next step. `pending_len == 0`: nothing is held.
    pending: [u8; FMP_HDR_LEN],
    pending_len: u8,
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
                pending: [0u8; FMP_HDR_LEN],
                pending_len: 0,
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
        if s.pending_len == 0 {
            let mut record = [0u8; RECORD_LEN];
            // SAFETY: a host import writing at most the length it is given.
            if unsafe { host_action_pop(record.as_mut_ptr(), RECORD_LEN) } != RECORD_LEN as i32 {
                return StepReturn::Continue;
            }
            // The id hash as the command type, with no payload: the selector
            // verbs (next/prev/toggle) are empty-payload, so the value is not
            // forwarded (a 4-byte payload would desync their framing).
            s.pending = [record[0], record[1], record[2], record[3], 0, 0];
            s.pending_len = FMP_HDR_LEN as u8;
        }
        // A channel write lands whole or not at all; only a whole write
        // clears the held frame.
        // SAFETY: `pending_len` readable bytes.
        let written =
            unsafe { (sys.channel_write)(s.out_chan, s.pending.as_ptr(), s.pending_len as usize) };
        if written != s.pending_len as i32 {
            return StepReturn::Continue;
        }
        s.pending_len = 0;
    }
}

fluxor_rt::wasm_entry!();
