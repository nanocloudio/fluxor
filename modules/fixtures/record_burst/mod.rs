//! record_burst: writes a run of records, as many per step as its channel
//! takes, each with a length of its own and its index as every byte.

#![no_std]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;
use fluxor_rt::StepReturn;

/// The records it writes, and each one's length.
const LENGTHS: [usize; 6] = [40, 57, 23, 64, 31, 48];

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    out_chan: i32,
    next: u32,
}

fluxor_rt::module_facts! { state: State }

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
    if state.is_null() || syscalls.is_null() || state_size < core::mem::size_of::<State>() {
        return abi::answer::INVALID;
    }
    unsafe {
        let s = &mut *(state as *mut State);
        s.syscalls = syscalls as *const SyscallTable;
        s.out_chan = out_chan;
        s.next = 0;
    }
    0
}

#[no_mangle]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    unsafe {
        let s = &mut *(state as *mut State);
        let sys = &*s.syscalls;
        let mut rec = [0u8; 64];
        while (s.next as usize) < LENGTHS.len() {
            let len = LENGTHS[s.next as usize];
            let mut i = 0;
            while i < len {
                rec[i] = s.next as u8;
                i += 1;
            }
            if (sys.channel_write)(s.out_chan, rec.as_ptr(), len) != len as i32 {
                break;
            }
            s.next += 1;
        }
        // A short write waits on the channel draining. Once the run is
        // written it stays, the reader of `records_in`: finishing would make
        // that edge a sink and drop what the taker reports.
        StepReturn::Continue
    }
}

fluxor_rt::wasm_entry!();
