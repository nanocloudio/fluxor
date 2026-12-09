//! gpu_conformance — the GPU conformance script against a wired provider.
//!
//! The script (`script.rs`, shared with the native suite) decides every
//! request and judges every outcome; this file moves bytes. Each step it
//! reads what `outcomes` holds and hands each whole record to the script,
//! then sends the script's next request on `commands`, as much as the
//! channel takes. Once the script ends it logs one verdict line and rests.

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;
use fluxor_rt::*;
use fluxor_sdk::gpu::{decode_outcome, MAX_RECORD};

#[path = "script.rs"]
mod script;

use script::{Next, Script, Verdict, REQUEST_BYTES};

/// Outcome bytes buffered from `outcomes`: one whole record of any size.
const INBOUND: usize = MAX_RECORD;
/// The verdict line.
const LINE: usize = 240;

#[repr(C)]
pub struct State {
    syscalls: *const SyscallTable,
    outcomes: i32,
    commands: i32,
    script: Script,
    inbound: [u8; INBOUND],
    held: usize,
    request: [u8; REQUEST_BYTES],
    len: usize,
    sent: usize,
    reported: bool,
}

fluxor_rt::module_facts! { state: State }

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes and `syscalls` the kernel's syscall table.
#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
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
    if syscalls.is_null() || state.is_null() {
        return abi::answer::INVALID;
    }
    if state_size < core::mem::size_of::<State>() {
        return abi::answer::NO_MEMORY;
    }
    core::ptr::write_bytes(state, 0, core::mem::size_of::<State>());
    let s = &mut *(state as *mut State);
    s.syscalls = syscalls as *const SyscallTable;
    s.script = Script::new();
    s.outcomes = in_chan;
    s.commands = out_chan;
    if s.outcomes < 0 || s.commands < 0 {
        let m = b"[gpu_conformance] refusing to construct: `outcomes` and `commands` must be wired";
        dev_log(&*s.syscalls, 1, m.as_ptr(), m.len());
        return abi::answer::INVALID;
    }
    0
}

/// Read what `outcomes` holds and give each whole record to the script.
/// `false` when a record does not decode.
unsafe fn take_outcomes(s: &mut State, sys: &SyscallTable) -> bool {
    loop {
        let room = INBOUND - s.held;
        if room > 0 {
            let n = (sys.channel_read)(s.outcomes, s.inbound.as_mut_ptr().add(s.held), room);
            if n > 0 {
                s.held += n as usize;
            }
        }
        let mut used = 0;
        loop {
            let Some(rest) = s.inbound.get(used..s.held) else {
                return false;
            };
            match decode_outcome(rest) {
                Ok(Some((outcome, n))) => {
                    s.script.apply(&outcome);
                    used += n;
                }
                Ok(None) => break,
                Err(_) => return false,
            }
        }
        if used == 0 {
            return true;
        }
        s.inbound.copy_within(used..s.held, 0);
        s.held -= used;
    }
}

/// Send what is left of the request. `true` once all of it is sent.
unsafe fn send(s: &mut State, sys: &SyscallTable) -> bool {
    while s.sent < s.len {
        let room = dev_channel_writable(sys, s.commands);
        if room <= 0 {
            return false;
        }
        let n = (s.len - s.sent).min(room as usize);
        let wrote = (sys.channel_write)(s.commands, s.request.as_ptr().add(s.sent), n);
        if wrote <= 0 {
            return false;
        }
        s.sent += wrote as usize;
    }
    true
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the instance block this module's
/// `module_new` initialised, live and exclusively this module's for the call.
#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
#[link_section = ".text.module_step"]
pub unsafe extern "C" fn module_step(state: *mut c_void) -> StepReturn {
    let s = &mut *(state as *mut State);
    let sys = &*s.syscalls;
    if s.reported {
        return StepReturn::Done;
    }
    let malformed = !take_outcomes(s, sys);
    if !malformed {
        loop {
            if !send(s, sys) {
                return StepReturn::Continue;
            }
            match s.script.next(&mut s.request) {
                Next::Send(n) => {
                    s.len = n;
                    s.sent = 0;
                }
                Next::Wait => return StepReturn::Continue,
                Next::Done => break,
            }
        }
    }
    let mut line = [0u8; LINE];
    let n = verdict_line(&mut line, &s.script.verdict(), malformed);
    dev_log(sys, 3, line.as_ptr(), n);
    s.reported = true;
    StepReturn::Done
}

/// The verdict as one line; `malformed` when an outcome did not decode.
fn verdict_line(out: &mut [u8], v: &Verdict, malformed: bool) -> usize {
    let mut w = Writer { out, at: 0 };
    w.text(b"[gpu_conformance] ");
    if malformed {
        w.text(b"FAIL malformed outcome ");
    } else if let Some((step, reason)) = v.fault {
        w.text(b"FAIL step=");
        w.dec(u64::from(step));
        w.text(b" reason=");
        w.dec(u64::from(reason));
        w.text(b" ");
    } else if v.passed() {
        w.text(b"PASS ");
    } else {
        w.text(b"FAIL ");
    }
    w.text(b"mismatches=");
    w.dec(u64::from(v.mismatches));
    w.text(b" features=");
    w.hex(&v.features.to_be_bytes());
    w.text(b" indexed=");
    w.dec(u64::from(v.indexed));
    w.text(b" first_instance=");
    w.dec(u64::from(v.first_instance));
    match v.mixed_mismatches {
        Some(0) => w.text(b" mixed=pass"),
        Some(m) => {
            w.text(b" mixed=fail:");
            w.dec(u64::from(m));
        }
        None => w.text(b" mixed=skipped"),
    }
    w.text(b" uploaded=");
    w.dec(v.uploaded);
    w.text(b" read_back=");
    w.dec(v.read_back);
    w.text(b" digest=");
    w.hex(&v.digest);
    w.at
}

/// Writes into a fixed line, dropping what does not fit.
struct Writer<'a> {
    out: &'a mut [u8],
    at: usize,
}

impl Writer<'_> {
    fn byte(&mut self, b: u8) {
        if let Some(slot) = self.out.get_mut(self.at) {
            *slot = b;
            self.at += 1;
        }
    }

    fn text(&mut self, t: &[u8]) {
        for &b in t {
            self.byte(b);
        }
    }

    fn dec(&mut self, mut v: u64) {
        let mut digits = [0u8; 20];
        let mut n = 0;
        loop {
            if let Some(d) = digits.get_mut(n) {
                *d = b'0' + (v % 10) as u8;
            }
            n += 1;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        while n > 0 {
            n -= 1;
            let d = digits.get(n).copied().unwrap_or(b'0');
            self.byte(d);
        }
    }

    fn hex(&mut self, bytes: &[u8]) {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        for &b in bytes {
            self.byte(DIGITS[usize::from(b >> 4)]);
            self.byte(DIGITS[usize::from(b & 15)]);
        }
    }
}

fluxor_rt::wasm_entry!();
