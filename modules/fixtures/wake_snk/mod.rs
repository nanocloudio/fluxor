//! Wake-latency probe SINK (wake-on-write silicon AC).
//!
//! Stepped only when a probe arrives: a write to `in` wakes it, and each
//! step reads one probe (writes wake it once per probe, so one read per
//! step keeps pace). On a valid probe (`[magic u32][dev_millis u64]` from
//! wake_src) it logs `[wksnk] dt_ms=<n> fast=<0|1> empty=<n>` where
//! `fast = dt < 50 ms`: the probe is consumed on the next pass of its
//! domain, so every delivery is `fast=1`.

#![no_std]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

const MAGIC: u32 = 0x574b_5031; // "WKP1"
const FAST_MS: u64 = 50;

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    in_chan: i32,
    /// Steps taken: the first needs no wake.
    steps: u32,
    /// Steps after the first that found no whole probe: a step without a
    /// wake, which the wake contract never makes.
    empty: u32,
}

fluxor_rt::module_facts! { state: State }

#[no_mangle]
#[link_section = ".text.module_new"]
pub extern "C" fn module_new(
    in_chan: i32,
    _out_chan: i32,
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
    unsafe {
        let s = &mut *(state as *mut State);
        s.syscalls = syscalls as *const SyscallTable;
        s.in_chan = in_chan;
        s.steps = 0;
        s.empty = 0;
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
        if s.syscalls.is_null() || s.in_chan < 0 {
            return StepReturn::Continue;
        }
        let sys = &*s.syscalls;
        let mut buf = [0u8; 12];
        let n = (sys.channel_read)(s.in_chan, buf.as_mut_ptr(), buf.len());
        s.steps = s.steps.saturating_add(1);
        if n < 12 {
            if s.steps > 1 {
                s.empty = s.empty.saturating_add(1);
            }
            return StepReturn::Continue;
        }
        let magic = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        if magic != MAGIC {
            return StepReturn::Continue;
        }
        let sent = u64::from_le_bytes([
            buf[4], buf[5], buf[6], buf[7], buf[8], buf[9], buf[10], buf[11],
        ]);
        let now = dev_millis(sys);
        // A zeroed clock (e.g. the timer contract call failing UNKNOWN_OP
        // because `[[resources]]` didn't declare it) would fake dt=0
        // and make every delivery look instant — fail loudly instead.
        if now == 0 || sent == 0 {
            dev_log(sys, 1, b"[wksnk] clock_dead".as_ptr(), 18);
            return StepReturn::Continue;
        }
        let dt = now.saturating_sub(sent);

        // "[wksnk] dt_ms=<n> fast=<0|1> empty=<n>" — hand-rolled digits
        // (no fmt in no_std PIC).
        let mut msg = [0u8; 72];
        let prefix = b"[wksnk] dt_ms=";
        msg[..prefix.len()].copy_from_slice(prefix);
        let mut len = prefix.len();
        len = put_u64(&mut msg, len, dt);
        let tail: &[u8] = if dt < FAST_MS { b" fast=1" } else { b" fast=0" };
        msg[len..len + tail.len()].copy_from_slice(tail);
        len += tail.len();
        let label = b" empty=";
        msg[len..len + label.len()].copy_from_slice(label);
        len += label.len();
        len = put_u64(&mut msg, len, u64::from(s.empty));
        dev_log(sys, 3, msg.as_ptr(), len);
        StepReturn::Continue
    }
}

/// Write `v` in decimal into `msg` at `at`; the length after it. 20 digit
/// slots cover the full u64 range; `msg` has room for them.
fn put_u64(msg: &mut [u8; 72], mut at: usize, v: u64) -> usize {
    let mut digits = [0u8; 20];
    let mut d = 0usize;
    let mut v = v;
    loop {
        digits[d] = b'0' + (v % 10) as u8;
        d += 1;
        v /= 10;
        if v == 0 || d >= digits.len() {
            break;
        }
    }
    while d > 0 && at < msg.len() {
        d -= 1;
        msg[at] = digits[d];
        at += 1;
    }
    at
}

fluxor_rt::wasm_entry!();
