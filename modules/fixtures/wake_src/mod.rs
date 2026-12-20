//! Wake-latency probe SOURCE (wake-on-write silicon AC).
//!
//! Every `emit_every` milliseconds (default 997), writes a 12-byte probe on
//! `out`: `[magic u32 LE][dev_millis u64 LE]`. The paired `wake_snk`
//! consumer computes delivery latency from the embedded timestamp: the
//! write wakes it, and the probe is consumed on its domain's next pass.

#![no_std]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

const MAGIC: u32 = 0x574b_5031; // "WKP1"

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    out_chan: i32,
    /// Whether the first window is armed.
    armed: u32,
    /// Milliseconds between probe emits. Default 997. `1` = storm mode
    /// (pi5_wake_storm): emit on every pass of its domain.
    emit_every: u32,
    /// Busy-spin per step in µs (storm mode): inflates the domain's
    /// consumed budget so the woken-path budget bound is actually
    /// exercised.
    burn_us: u32,
}

mod params_def {
    use super::p_u32;
    use super::State;

    fluxor_rt::define_params! {
        State;

        1, emit_every, u32, 997
            => |s, d, len| { let v = p_u32(d, len, 0, 997); s.emit_every = if v == 0 { 997 } else { v }; };

        2, burn_us, u32, 0
            => |s, d, len| { s.burn_us = p_u32(d, len, 0, 0); };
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
    _in_chan: i32,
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
        s.out_chan = out_chan;
        s.armed = 0;
        s.emit_every = 997;
        s.burn_us = 0;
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
        if s.syscalls.is_null() || s.out_chan < 0 {
            return StepReturn::Continue;
        }
        let sys = &*s.syscalls;
        let storm = s.emit_every == 1;
        if storm {
            dev_wake_self(sys);
        } else {
            dev_wake_in(sys, s.emit_every.saturating_mul(1000));
        }
        if !storm && s.armed == 0 {
            // The first emit is a period after the first step.
            s.armed = 1;
            return StepReturn::Continue;
        }
        // Storm mode: burn budget before the emit so the domain's
        // consumed time genuinely exceeds its limit and the woken-path
        // bound has something to defer.
        if s.burn_us > 0 {
            let start = dev_micros(sys);
            while dev_micros(sys).saturating_sub(start) < s.burn_us as u64 {
                core::hint::spin_loop();
            }
        }
        let now = dev_millis(sys);
        let mut probe = [0u8; 12];
        probe[..4].copy_from_slice(&MAGIC.to_le_bytes());
        probe[4..12].copy_from_slice(&now.to_le_bytes());
        let rc = (sys.channel_write)(s.out_chan, probe.as_ptr(), probe.len());
        if rc == probe.len() as i32 {
            dev_log(sys, 3, b"[wksrc] emit".as_ptr(), 12);
        }
        StepReturn::Continue
    }
}

fluxor_rt::wasm_entry!();
