//! wasm_browser_gamepad: the W3C Gamepad API, as `input::gamepad` records.
//!
//! The page polls `navigator.getGamepads()` each animation frame and queues
//! a record when a slot changes; each step moves every queued record to
//! `events`.
//!
//! `feedback`, when wired, takes `CMD_RUMBLE` records, each handed to the
//! page, which plays it on the pad's motors. When it closes the module stops
//! every pad's: no command is left to end a level held until the next.
//!
//! Host binding (`wasm_browser_gamepad` in `host_shims.js`):
//! `host_gamepad_pop(buf, len)` writes one record and answers its length,
//! or answers 0 when the queue is empty; `host_gamepad_rumble(gamepad_id,
//! effect_kind, duration_ms, strong, weak)` hands the page one command.

#![no_std]

use core::ffi::c_void;

use abi::contracts::input::gamepad;
use abi::SyscallTable;
use fluxor_abi as abi;
use fluxor_rt::*;

extern "C" {
    fn host_gamepad_pop(buf: *mut u8, len: usize) -> i32;
    fn host_gamepad_rumble(
        gamepad_id: u32,
        effect_kind: u32,
        duration_ms: u32,
        strong: u32,
        weak: u32,
    );
}

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    feedback_chan: i32,
    out_chan: i32,
    /// A command has gone to the page since every motor was last stopped.
    commanded: bool,
    /// The record in hand; `relay_host_records` holds one the channel
    /// refused.
    held: [u8; gamepad::EVENT_SIZE],
}

fluxor_rt::module_facts! { state: State }

/// A record the contract allows on `events`.
fn admit(record: &[u8; gamepad::EVENT_SIZE]) -> bool {
    matches!(
        gamepad::decode(record),
        Some(
            gamepad::Event::State { .. }
                | gamepad::Event::Connection { .. }
                | gamepad::Event::StateExt { .. }
        )
    )
}

/// Hand the page every `CMD_RUMBLE` on `feedback`, and stop every pad's
/// motors once the input has closed. Records of other types are ignored.
fn relay_feedback(s: &mut State) {
    if s.feedback_chan < 0 {
        return;
    }
    // SAFETY: the syscall table the kernel handed `module_new`.
    let sys = unsafe { &*s.syscalls };
    loop {
        let mut record = [0u8; gamepad::EVENT_SIZE];
        // SAFETY: `record` is `EVENT_SIZE` writable bytes.
        let n = unsafe {
            (sys.channel_read)(s.feedback_chan, record.as_mut_ptr(), gamepad::EVENT_SIZE)
        };
        if n != gamepad::EVENT_SIZE as i32 {
            break;
        }
        if let Some(gamepad::Event::Rumble {
            gamepad_id,
            effect_kind,
            duration_ms,
            strong,
            weak,
        }) = gamepad::decode(&record)
        {
            s.commanded = true;
            // SAFETY: a host import that takes its arguments by value.
            unsafe {
                host_gamepad_rumble(
                    gamepad_id as u32,
                    effect_kind as u32,
                    duration_ms as u32,
                    strong as u32,
                    weak as u32,
                )
            };
        }
    }
    if !s.commanded {
        return;
    }
    // SAFETY: the module's own input channel.
    let ready = unsafe { (sys.channel_poll)(s.feedback_chan, POLL_HUP) };
    if ready <= 0 || ready as u32 & POLL_HUP == 0 {
        return;
    }
    s.commanded = false;
    for slot in 0..gamepad::MAX_GAMEPADS as u32 {
        // SAFETY: as above.
        unsafe { host_gamepad_rumble(slot, gamepad::EFFECT_STOP as u32, 0, 0, 0) };
    }
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes and `syscalls` the kernel's syscall table.
#[no_mangle]
#[link_section = ".text.module_new"]
pub unsafe extern "C" fn module_new(
    in_chan: i32,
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
                feedback_chan: in_chan,
                out_chan,
                commanded: false,
                held: [0u8; gamepad::EVENT_SIZE],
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
        return StepReturn::Done;
    }
    relay_feedback(s);
    // SAFETY: the syscall table the kernel handed `module_new`; `host_gamepad_pop` is
    // the module's host binding, writing at most the length it is given.
    unsafe {
        relay_host_records(
            &*s.syscalls,
            s.out_chan,
            &mut s.held,
            host_gamepad_pop,
            admit,
        )
    };
    StepReturn::Continue
}

fluxor_rt::wasm_entry!();
