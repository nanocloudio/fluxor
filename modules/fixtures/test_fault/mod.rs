//! Fault-injection test module
//!
//! A diagnostic PIC module that deliberately triggers faults for testing
//! the step guard timer and fault recovery infrastructure.
//!
//! **Params:**
//!   mode (u8, tag 1): fault type to trigger
//!     0 = infinite loop (triggers step guard timeout)
//!     1 = return error code after N steps
//!     2 = busy-wait for configurable microseconds
//!     3 = normal operation (no fault, for baseline testing)
//!     4 = never return from `module_new` (a graph build that hangs before
//!         the domain loop; the boot watchdog must end it in BOOTSEL)
//!     5 = refuse in `module_new` (a construction that fails after the
//!         kernel allocated for it)
//!     6 = panic after N steps (an index out of bounds: the runtime's panic
//!         handler traps with the location, a `PANIC` fault under the
//!         module's policy)
//!   delay_steps (u16, tag 2): steps before triggering fault, one a
//!     millisecond (default 10)
//!   busy_us (u16, tag 3): microseconds to busy-wait in mode 2 (default 5000)
//!
//! **Pipeline:** standalone (no input/output channels needed)

#![no_std]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

// ============================================================================
// Module State
// ============================================================================

/// The time between steps.
const STEP_US: u32 = 1000;

#[repr(C)]
struct TestFaultState {
    syscalls: *const SyscallTable,
    /// Fault mode (0=infinite_loop, 1=error, 2=busy_wait, 3=normal,
    /// 4=hang_in_new, 5=refuse_in_new, 6=panic)
    mode: u8,
    /// Steps remaining before triggering fault
    delay_steps: u16,
    /// Microseconds to busy-wait in mode 2
    busy_us: u16,
    /// Step counter
    step_count: u32,
    /// Whether fault has been triggered
    faulted: u8,
}

// ============================================================================
// Parameter Definitions
// ============================================================================

mod params_def {
    use super::p_u16;
    use super::p_u8;
    use super::TestFaultState;

    fluxor_rt::define_params! {
        TestFaultState;

        1, mode, u8, 0, enum { infinite_loop=0, error=1, busy_wait=2, normal=3, hang_in_new=4, refuse_in_new=5, panic=6 }
            => |s, d, len| { s.mode = p_u8(d, len, 0, 0); };

        2, delay_steps, u16, 10
            => |s, d, len| { s.delay_steps = p_u16(d, len, 0, 10); };

        3, busy_us, u16, 5000
            => |s, d, len| { s.busy_us = p_u16(d, len, 0, 5000); };
    }
}

// ============================================================================
// Exported functions
// ============================================================================

fluxor_rt::module_facts! { state: TestFaultState }

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes, `syscalls` the kernel's syscall table, and `params`
/// the config TLV blob of `params_len` bytes (may be null when it is empty).
#[no_mangle]
#[link_section = ".text.module_new"]
pub unsafe extern "C" fn module_new(
    _in_chan: i32,
    _out_chan: i32,
    _ctrl_chan: i32,
    params: *const u8,
    params_len: usize,
    state: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    unsafe {
        if syscalls.is_null() {
            return abi::answer::INVALID;
        }
        if state.is_null() || state_size < core::mem::size_of::<TestFaultState>() {
            return abi::answer::INVALID;
        }

        let s = &mut *(state as *mut TestFaultState);
        s.syscalls = syscalls as *const SyscallTable;
        s.step_count = 0;
        s.faulted = 0;

        // Parse params
        let is_tlv =
            !params.is_null() && params_len >= 4 && *params == 0xFE && *params.add(1) == 0x01;

        if is_tlv {
            params_def::parse_tlv(s, params, params_len);
        } else {
            params_def::set_defaults(s);
        }

        dev_log(
            &*s.syscalls,
            3, // INFO
            c"[test_fault] init".as_ptr().cast(),
            17,
        );

        if s.mode == 4 {
            loop {
                s.step_count = s.step_count.wrapping_add(1);
                core::hint::spin_loop();
            }
        }
        if s.mode == 5 {
            return abi::answer::INVALID;
        }

        0 // Ready
    }
}

#[no_mangle]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    unsafe {
        let s = &mut *(state as *mut TestFaultState);
        s.step_count += 1;
        // Every step that returns is a millisecond from the next: the delay
        // counts them, and the busy-wait and baseline modes repeat on it.
        dev_wake_in(&*s.syscalls, STEP_US);

        // Pre-fault normal operation
        if s.step_count < s.delay_steps as u32 {
            return StepReturn::Continue;
        }

        match s.mode {
            0 => {
                // Mode 0: Infinite loop — step guard timer should catch this
                loop {
                    core::hint::spin_loop();
                }
            }
            1 => {
                // Mode 1: Return error code
                if s.faulted == 0 {
                    s.faulted = 1;
                    return StepReturn::error(abi::answer::FAILED); // Error
                }
                // After restart, will error again when step_count >= delay_steps
                StepReturn::Continue
            }
            2 => {
                // Mode 2: Busy-wait (advisory timeout test)
                let iterations = (s.busy_us as u32).saturating_mul(38);
                let mut i = 0u32;
                while i < iterations {
                    core::hint::spin_loop();
                    i += 1;
                }
                StepReturn::Continue // but may have exceeded deadline)
            }
            6 => {
                // Mode 6: a panic at this line, once (a module its policy
                // restarts panics again when the count comes round).
                // The index is past the table whatever the count, and is
                // read at run time, so the bounds check is the one that runs.
                let table = [0u8; 4];
                let past = table.len() + s.step_count as usize;
                s.step_count = 0;
                s.faulted = 1;
                StepReturn::error(i32::from(table[past]))
            }
            _ => {
                // Mode 3+: Normal operation
                StepReturn::Continue
            }
        }
    }
}

// Wasm entry-point wrappers — no-op on non-wasm targets. See
// `crates/fluxor-rt/src/wasm_entry.rs` for the wasm32 module_init_wasm /
// module_step_wasm definitions.
fluxor_rt::wasm_entry!();
