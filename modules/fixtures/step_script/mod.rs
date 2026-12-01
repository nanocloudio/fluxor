//! step_script — a module whose step answers are its params.
//!
//! The `script` param is one letter per step, read in order; the last letter
//! answers every step after it (`C` Continue, `D` Done, `B` Burst, `R` Ready,
//! `E` an error). An empty script answers Continue. What the scheduler does
//! with each answer is the observable.

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;
use fluxor_abi::kernel_abi::answer;

use fluxor_rt::*;

/// Longest script.
const SCRIPT_MAX: usize = 64;

#[repr(C)]
pub struct State {
    /// The script's letters.
    script: [u8; SCRIPT_MAX],
    /// Letters the script holds.
    len: u8,
    /// The next letter to answer.
    at: u8,
}

mod params_def {
    use super::{State, SCRIPT_MAX};

    fluxor_rt::define_params! {
        State;
        1, script, str, 0, max SCRIPT_MAX
            => |s, d, len| { set_script(s, core::slice::from_raw_parts(d, len)); };
    }

    fn set_script(s: &mut State, letters: &[u8]) {
        let n = letters.len().min(SCRIPT_MAX);
        s.script[..n].copy_from_slice(&letters[..n]);
        s.len = n as u8;
    }
}

fluxor_rt::module_facts! { state: State }

#[cfg_attr(not(feature = "host-test"), no_mangle)]
#[cfg_attr(not(feature = "host-test"), link_section = ".text.module_init")]
pub extern "C" fn module_init(_syscalls: *const c_void) {}

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes and `params` the config TLV blob of `params_len`
/// bytes (may be null when it is empty).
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
        return answer::INVALID;
    }
    core::ptr::write_bytes(state, 0, core::mem::size_of::<State>());
    let s = &mut *(state as *mut State);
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
    if s.len == 0 {
        return StepReturn::Continue;
    }
    let letter = s.script[usize::from(s.at)];
    if s.at + 1 < s.len {
        s.at += 1;
    }
    match letter {
        b'D' => StepReturn::Done,
        b'B' => StepReturn::Burst,
        b'R' => StepReturn::Ready,
        b'E' => StepReturn::error(answer::IO_FAILED), // the answer an `E` answers
        _ => StepReturn::Continue,
    }
}

fluxor_rt::wasm_entry!();
