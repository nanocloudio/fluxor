//! record_taker: one read per step; each read's first byte and length go out
//! as a two-byte record, so a read that held two records, or part of one,
//! shows in what a test reads off the output.

#![no_std]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;
use fluxor_rt::StepReturn;

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    in_chan: i32,
    out_chan: i32,
    /// A report waiting for room on the output; its length byte is non-zero.
    pending: [u8; 2],
}

fluxor_rt::module_facts! { state: State }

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
    if state.is_null() || syscalls.is_null() || state_size < core::mem::size_of::<State>() {
        return abi::answer::INVALID;
    }
    unsafe {
        let s = &mut *(state as *mut State);
        s.syscalls = syscalls as *const SyscallTable;
        s.in_chan = in_chan;
        s.out_chan = out_chan;
        s.pending = [0; 2];
    }
    0
}

#[no_mangle]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    unsafe {
        let s = &mut *(state as *mut State);
        let sys = &*s.syscalls;
        // Report each record taken until the input is empty or the report
        // is refused: either is a wake (a write in, room out), so the step
        // waits on it.
        loop {
            if s.pending[1] == 0 {
                let mut rec = [0u8; 200];
                let n = (sys.channel_read)(s.in_chan, rec.as_mut_ptr(), rec.len());
                if n <= 0 {
                    return StepReturn::Continue;
                }
                s.pending = [rec[0], n as u8];
            }
            if (sys.channel_write)(s.out_chan, s.pending.as_ptr(), 2) != 2 {
                return StepReturn::Continue;
            }
            s.pending = [0; 2];
        }
    }
}

fluxor_rt::wasm_entry!();
