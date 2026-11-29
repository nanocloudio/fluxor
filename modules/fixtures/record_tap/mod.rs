//! record_tap: logs each read from `data` as `[tap <label>] <hex>`, at most
//! `record` bytes a read, so a test sees the records a producer wrote.

#![no_std]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;
use fluxor_rt::*;

/// The most bytes one read takes and one line shows.
const MAX_RECORD: usize = 64;

const HEX: &[u8; 16] = b"0123456789abcdef";

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    in_chan: i32,
    label: u8,
    record: u8,
}

mod params_def {
    use super::p_u8;
    use super::State;

    fluxor_rt::define_params! {
        State;

        1, label, u8, 0
            => |s, d, len| { s.label = p_u8(d, len, 0, 0); };

        2, record, u8, 64, range 1..=64
            => |s, d, len| { s.record = p_u8(d, len, 0, 64); };
    }
}

fluxor_rt::module_facts! { state: State }

#[no_mangle]
#[link_section = ".text.module_init"]
pub extern "C" fn module_init(_syscalls: *const c_void) {}

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes, `syscalls` the kernel's syscall table, and `params`
/// the config TLV blob of `params_len` bytes (may be null when it is empty).
#[no_mangle]
#[link_section = ".text.module_new"]
pub unsafe extern "C" fn module_new(
    in_chan: i32,
    _out_chan: i32,
    _ctrl_chan: i32,
    params: *const u8,
    params_len: usize,
    state: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    if state.is_null() || syscalls.is_null() || state_size < core::mem::size_of::<State>() {
        return -1;
    }
    // SAFETY: the caller's contract: `state` is `state_size` writable bytes
    // and `params` is `params_len` readable bytes when it is not null.
    unsafe {
        let s = &mut *(state as *mut State);
        s.syscalls = syscalls as *const SyscallTable;
        s.in_chan = in_chan;
        let is_tlv =
            !params.is_null() && params_len >= 4 && *params == 0xFE && *params.add(1) == 0x01;
        if is_tlv {
            params_def::parse_tlv(s, params, params_len);
        } else {
            params_def::set_defaults(s);
        }
        if s.record == 0 || s.record as usize > MAX_RECORD {
            s.record = MAX_RECORD as u8;
        }
    }
    0
}

#[no_mangle]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    // SAFETY: the state `module_new` built, the step's alone for its duration.
    let s = unsafe { &mut *(state as *mut State) };
    // SAFETY: the syscall table the kernel handed `module_new`.
    let sys = unsafe { &*s.syscalls };
    let mut buf = [0u8; MAX_RECORD];
    // "[tap 255] " + two hex digits a byte.
    let mut line = [0u8; 10 + 2 * MAX_RECORD];
    loop {
        // SAFETY: `buf` is `record` writable bytes.
        let n = unsafe { (sys.channel_read)(s.in_chan, buf.as_mut_ptr(), s.record as usize) };
        if n <= 0 {
            return StepReturn::Continue;
        }
        let mut at = 0;
        for &b in b"[tap " {
            line[at] = b;
            at += 1;
        }
        let label = s.label;
        if label >= 100 {
            line[at] = b'0' + label / 100;
            at += 1;
        }
        if label >= 10 {
            line[at] = b'0' + (label / 10) % 10;
            at += 1;
        }
        line[at] = b'0' + label % 10;
        line[at + 1] = b']';
        line[at + 2] = b' ';
        at += 3;
        for &b in &buf[..n as usize] {
            line[at] = HEX[(b >> 4) as usize];
            line[at + 1] = HEX[(b & 0xF) as usize];
            at += 2;
        }
        // SAFETY: `at` readable bytes of `line`.
        unsafe { dev_log(sys, 3, line.as_ptr(), at) };
    }
}

fluxor_rt::wasm_entry!();
