//! Churn workload body. `mode` 0 (source): write a LE u32 counter on
//! `data_out` once a millisecond. `mode` 1 (relay): copy `data_in` to
//! `data_out`.
//! Silent — the workload is created and reaped hundreds of times per run, and
//! the driver reports what reaches its lane.

#![no_std]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

/// The source's write period.
const SOURCE_PERIOD_US: u32 = 1000;
/// Reads a relay takes in one step before it leaves the rest to the next.
const RELAY_ROUNDS: u32 = 16;

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    in_chan: i32,
    out_chan: i32,
    mode: u8,
    _pad: [u8; 3],
    count: u32,
}

mod params_def {
    use super::p_u8;
    use super::State;

    fluxor_rt::define_params! {
        State;

        1, mode, u8, 0, enum { source=0, relay=1 }
            => |s, d, len| { s.mode = p_u8(d, len, 0, 0); };
    }
}

fluxor_rt::module_facts! { state: State }

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes, `syscalls` the kernel's syscall table, and `params`
/// the config TLV blob of `params_len` bytes (may be null when it is empty).
#[no_mangle]
#[link_section = ".text.module_new"]
pub unsafe extern "C" fn module_new(
    in_chan: i32,
    out_chan: i32,
    _ctrl_chan: i32,
    params: *const u8,
    params_len: usize,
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
    unsafe {
        let s = &mut *(state as *mut State);
        s.syscalls = syscalls as *const SyscallTable;
        s.in_chan = in_chan;
        s.out_chan = out_chan;
        s.mode = 0;
        s.count = 0;
        let is_tlv =
            !params.is_null() && params_len >= 4 && *params == 0xFE && *params.add(1) == 0x01;
        if is_tlv {
            params_def::parse_tlv(s, params, params_len);
        } else {
            params_def::set_defaults(s);
        }
    }
    0
}

#[no_mangle]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    unsafe {
        if state.is_null() {
            return StepReturn::error(abi::answer::FAILED);
        }
        let s = &mut *(state as *mut State);
        if s.syscalls.is_null() {
            return StepReturn::error(abi::answer::FAILED);
        }
        let sys = &*s.syscalls;
        if s.mode == 0 {
            // A source runs on its period whether or not anything reads it:
            // a workload of one source with no output is a valid body.
            s.count = s.count.wrapping_add(1);
            if s.out_chan >= 0 {
                let b = s.count.to_le_bytes();
                let _ = (sys.channel_write)(s.out_chan, b.as_ptr(), b.len());
            }
            dev_wake_in(sys, SOURCE_PERIOD_US);
        } else if s.in_chan >= 0 {
            // A relay steps when its input is written; with no output what
            // it reads is dropped.
            let mut buf = [0u8; 64];
            let mut rounds = 0;
            loop {
                let n = (sys.channel_read)(s.in_chan, buf.as_mut_ptr(), buf.len());
                if n <= 0 {
                    break;
                }
                if s.out_chan >= 0 {
                    let _ = (sys.channel_write)(s.out_chan, buf.as_ptr(), n as usize);
                }
                rounds += 1;
                if rounds == RELAY_ROUNDS {
                    // Unread bytes wake nothing: the rest is the next step's.
                    dev_wake_self(sys);
                    break;
                }
            }
        } else {
            // A relay with no input has nothing that can ever wake it.
            return StepReturn::Done;
        }
        StepReturn::Continue
    }
}

fluxor_rt::wasm_entry!();
