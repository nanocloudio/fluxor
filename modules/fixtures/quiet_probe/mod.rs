//! quiet_probe — a module that asks for one step a period, and nothing else.
//!
//! It is stepped by its cadence (`cadence_param = "period_ms"`) and only
//! counts the step, so a node running it runs exactly the passes the window
//! asks for and sleeps between them. With `steps` set it is done after that
//! many, and its node has nothing left to run.

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

#[repr(C)]
pub struct State {
    syscalls: *const SyscallTable,
    /// The cadence's period, milliseconds.
    period_ms: u32,
    /// Steps before it is done; 0 for never.
    steps_max: u32,
    /// Steps taken.
    steps: u32,
}

mod params_def {
    use super::p_u32;
    use super::State;

    fluxor_rt::define_params! {
        State;
        1, period_ms, u32, 1000
            => |s, d, len| { s.period_ms = p_u32(d, len, 0, 1000); };

        2, steps, u32, 0
            => |s, d, len| { s.steps_max = p_u32(d, len, 0, 0); };
    }
}

fn put(line: &mut [u8], n: &mut usize, b: &[u8]) {
    let mut i = 0;
    while i < b.len() && *n < line.len() {
        line[*n] = b[i];
        *n += 1;
        i += 1;
    }
}

fn put_dec(line: &mut [u8], n: &mut usize, v: u32) {
    let mut x = v;
    let mut d = [0u8; 10];
    let mut k = 0;
    loop {
        d[k] = b'0' + (x % 10) as u8;
        k += 1;
        x /= 10;
        if x == 0 || k == d.len() {
            break;
        }
    }
    while k > 0 {
        k -= 1;
        put(line, n, &[d[k]]);
    }
}

fluxor_rt::module_facts! { state: State }

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes, `syscalls` the kernel's syscall table, and `params`
/// the config TLV blob of `params_len` bytes (may be null when it is empty).
#[cfg_attr(not(feature = "host-test"), no_mangle)]
#[cfg_attr(not(feature = "host-test"), link_section = ".text.module_new")]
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
    if syscalls.is_null() || state.is_null() || state_size < core::mem::size_of::<State>() {
        return abi::answer::INVALID;
    }
    core::ptr::write_bytes(state, 0, core::mem::size_of::<State>());
    let s = &mut *(state as *mut State);
    s.syscalls = syscalls as *const SyscallTable;
    params_def::set_defaults(s);
    if !params.is_null() && params_len > 0 {
        params_def::parse_tlv(s, params, params_len);
    }
    0
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the instance block this module's
/// `module_new` initialised, live and exclusively this module's for the call.
#[cfg_attr(not(feature = "host-test"), no_mangle)]
#[cfg_attr(not(feature = "host-test"), link_section = ".text.module_step")]
pub unsafe extern "C" fn module_step(state: *mut c_void) -> StepReturn {
    let s = &mut *(state as *mut State);
    s.steps = s.steps.wrapping_add(1);
    if s.steps == 1 {
        let mut line = [0u8; 48];
        let mut n = 0;
        put(&mut line, &mut n, b"[quiet_probe] ready period_ms=");
        put_dec(&mut line, &mut n, s.period_ms);
        dev_log(&*s.syscalls, 3, line.as_ptr(), n);
    }
    if s.steps_max != 0 && s.steps >= s.steps_max {
        StepReturn::Done
    } else {
        StepReturn::Continue
    }
}

fluxor_rt::wasm_entry!();
