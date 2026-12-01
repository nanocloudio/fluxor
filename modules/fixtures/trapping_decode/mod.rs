//! trapping_decode: an `image_decode` provider whose dispatch traps, for a
//! test of a host faulting a provider inside a consumer's call.

#![no_std]

use core::ffi::c_void;
use fluxor_abi::kernel_abi::answer;

use fluxor_rt::*;

#[repr(C)]
struct State {
    steps: u32,
}

fluxor_rt::module_facts! { state: State }

#[no_mangle]
#[link_section = ".text.module_init"]
pub extern "C" fn module_init(_syscalls: *const c_void) {}

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes.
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
    _syscalls: *const c_void,
) -> i32 {
    if state.is_null() || state_size < core::mem::size_of::<State>() {
        return answer::INVALID;
    }
    // SAFETY: the caller's contract: `state` is `state_size` writable bytes.
    unsafe { core::ptr::write(state as *mut State, State { steps: 0 }) };
    0
}

#[no_mangle]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    // SAFETY: the state `module_new` built, the step's alone for its duration.
    let s = unsafe { &mut *(state as *mut State) };
    s.steps = s.steps.wrapping_add(1);
    StepReturn::Continue
}

/// The provider dispatch: it traps.
///
/// # Safety
/// The module-provider ABI; nothing is read.
#[link_section = ".text.module_provider_dispatch"]
#[export_name = "module_provider_dispatch"]
pub unsafe extern "C" fn trapping_dispatch(
    _state: *mut u8,
    _handle: i32,
    _opcode: u32,
    _arg: *mut u8,
    _arg_len: usize,
    _data: *mut u8,
    _data_len: usize,
) -> i32 {
    #[cfg(target_arch = "wasm32")]
    core::arch::wasm32::unreachable();
    #[cfg(not(target_arch = "wasm32"))]
    0
}

fluxor_rt::wasm_entry!(dispatch: trapping_dispatch);
