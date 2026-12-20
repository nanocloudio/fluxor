//! entropy_capture — the operator's raw-noise capture.
//!
//! Reads the platform's slow raw noise source through `diag::ENTROPY_RAW`
//! (the samples are never credited to the kernel's random pool) and prints
//! them on the console, 256 samples a line packed MSB first, for a host to
//! reassemble and run the SP 800-90B estimators on:
//!
//! ```text
//! [entropy] capture regime=burst samples=1000000
//! [entropy] seq=0 us=10-11 9f03…
//! [entropy] done n=1000000 crc=1a2b3c4d
//! ```
//!
//! `us=<min>-<max>` is the least and greatest interval before a sample of
//! the line, as the op measured it. `crc` is the CRC-32 (IEEE) of every data
//! line's packed bytes in order, the last line's final byte zero-padded.
//!
//! Lossless or refused: a line is offered with `LOG_WRITE`, which publishes
//! it whole or refuses it for room (`RETRY`, offered again), and no sample
//! is read until the line before has been published. A reader that goes
//! away mid-capture (`NOT_CONNECTED`) ends it at a gap. A read that returns fewer samples than asked
//! ends the capture with `[entropy] gap at seq=<n>`.
//!
//! # Parameters
//!
//! | Tag | Name    | Type | Default   | Description |
//! |-----|---------|------|-----------|-------------|
//! | 1   | samples | u32  | 1000000   | Samples to capture. |
//! | 2   | regime  | u8   | burst     | `burst`: 64 back to back a step at the source's minimum interval; `pass`: one a step. |

#![no_std]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

/// The raw-noise read, and the log write that refuses a record for room.
const ENTROPY_RAW: u32 = abi::registry::diag::ENTROPY_RAW;
const LOG_WRITE: u32 = abi::registry::kernel::LOG_WRITE;
/// The lines' log level: info.
const LOG_INFO: i32 = 3;

/// Samples one read may take: the op's bound (its registry `data_max`).
const READ_MAX: usize = 64;
/// Samples a console line carries.
const LINE_SAMPLES: usize = 256;
/// Their packed bytes.
const LINE_BYTES: usize = LINE_SAMPLES / 8;
/// The longest line: the prefix, two numbers and the hex.
const LINE_MAX: usize = 48 + 2 * LINE_BYTES;

const REGIME_BURST: u8 = 0;

/// Reading the source and printing lines.
const CAPTURING: u8 = 0;
/// The closing line (done, gap, refused) is pending; nothing more is read.
const CLOSING: u8 = 1;
/// The closing line is out.
const FINISHED: u8 = 2;

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    /// Samples to capture, and taken so far.
    total: u32,
    taken: u32,
    /// The next data line's number.
    seq: u32,
    /// CRC-32 register over the data lines' packed bytes (not yet inverted).
    crc: u32,
    /// The current line's least and greatest interval.
    min_us: u32,
    max_us: u32,
    regime: u8,
    phase: u8,
    announced: u8,
    /// Whether a line has been published to a reader.
    heard: u8,
    /// Samples in the current line.
    line_bits: u16,
    /// Bytes of a line waiting to be published; 0 when none.
    pending_len: u16,
    bits: [u8; LINE_BYTES],
    pending: [u8; LINE_MAX],
}

mod params_def {
    use super::p_u32;
    use super::p_u8;
    use super::State;

    fluxor_rt::define_params! {
        State;

        1, samples, u32, 1000000
            => |s, d, len| { s.total = p_u32(d, len, 0, 1_000_000); };

        2, regime, u8, 0, enum { burst=0, pass=1 }
            => |s, d, len| { s.regime = p_u8(d, len, 0, 0); };
    }
}

/// A line under construction in the pending buffer.
struct Line<'a> {
    buf: &'a mut [u8; LINE_MAX],
    n: usize,
}

impl Line<'_> {
    fn put(&mut self, b: &[u8]) {
        for &c in b {
            if self.n < LINE_MAX {
                self.buf[self.n] = c;
                self.n += 1;
            }
        }
    }

    /// `v` in decimal, without a division (the M0+ has no divider).
    fn dec(&mut self, v: u32) {
        let mut rest = v;
        let mut started = false;
        let mut p = 1_000_000_000u32;
        while p > 0 {
            let mut d = 0u8;
            while rest >= p {
                rest -= p;
                d += 1;
            }
            if d != 0 || started || p == 1 {
                self.put(&[b'0' + d]);
                started = true;
            }
            p = match p {
                1 => 0,
                _ => tenth(p),
            };
        }
    }

    fn hex_byte(&mut self, b: u8) {
        self.put(&[nibble(b >> 4), nibble(b & 0xF)]);
    }

    fn hex_u32(&mut self, v: u32) {
        for b in v.to_be_bytes() {
            self.hex_byte(b);
        }
    }
}

/// The power of ten below `p` (a power of ten above one).
fn tenth(p: u32) -> u32 {
    let mut q = 1u32;
    while q * 10 < p {
        q *= 10;
    }
    q
}

/// How soon a header nobody read is offered again, in microseconds.
const READER_RETRY_US: u32 = 100_000;

fn nibble(n: u8) -> u8 {
    if n < 10 {
        b'0' + n
    } else {
        b'a' + n - 10
    }
}

/// CRC-32 (IEEE, reflected) of `bytes` into the register `crc`.
fn crc32_update(mut crc: u32, bytes: &[u8]) -> u32 {
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    crc
}

impl State {
    fn line(&mut self) -> Line<'_> {
        Line {
            buf: &mut self.pending,
            n: 0,
        }
    }

    /// Make `n` bytes of the pending buffer the line to publish.
    fn stage(&mut self, n: usize) {
        self.pending_len = n as u16;
    }

    /// Offer the pending line: whether it is spent (or there was none).
    ///
    /// `RETRY` is the ring refusing it for room: the same line goes again
    /// next step, so nothing is lost. `NOT_CONNECTED` is the ring keeping it with
    /// nothing reading: before anything has been read the header simply goes
    /// again; after, the reader is gone, so the capture ends at a gap.
    unsafe fn offer(&mut self) -> bool {
        if self.pending_len == 0 {
            return true;
        }
        let sys = &*self.syscalls;
        let rc = (sys.provider_call)(
            LOG_INFO,
            LOG_WRITE,
            core::ptr::null_mut(),
            0,
            self.pending.as_mut_ptr(),
            self.pending_len as usize,
        );
        if rc == abi::answer::RETRY {
            return false;
        }
        if rc == abi::answer::NOT_CONNECTED {
            if self.heard == 0 {
                // Nothing reads the ring yet and nothing signals a reader
                // arriving: offer the header again after a while.
                dev_wake_in(sys, READER_RETRY_US);
                return false;
            }
            self.pending_len = 0;
            if self.phase == CAPTURING {
                self.close(b"gap", None);
                // The closing line goes in the next step.
                dev_wake_self(sys);
                return false;
            }
            return true;
        }
        if rc == 0 {
            self.heard = 1;
        } else {
            // Refused for good: nothing to print on.
            self.phase = FINISHED;
        }
        self.pending_len = 0;
        true
    }

    /// End the capture with a closing line naming why.
    fn close(&mut self, what: &[u8], rc: Option<i32>) {
        let seq = self.seq;
        let mut l = self.line();
        l.put(b"[entropy] ");
        l.put(what);
        if let Some(rc) = rc {
            l.put(b" rc=-");
            l.dec(rc.unsigned_abs());
        }
        l.put(b" at seq=");
        l.dec(seq);
        let n = l.n;
        self.stage(n);
        self.phase = CLOSING;
    }

    /// Stage the current line's samples as a data line.
    fn emit_line(&mut self) {
        let bytes = (self.line_bits as usize).div_ceil(8);
        self.crc = crc32_update(self.crc, &self.bits[..bytes]);
        let (seq, min, max) = (self.seq, self.min_us, self.max_us);
        let bits = self.bits;
        let mut l = self.line();
        l.put(b"[entropy] seq=");
        l.dec(seq);
        l.put(b" us=");
        l.dec(min);
        l.put(b"-");
        l.dec(max);
        l.put(b" ");
        for &b in &bits[..bytes] {
            l.hex_byte(b);
        }
        let n = l.n;
        self.stage(n);
        self.seq = seq.wrapping_add(1);
        self.line_bits = 0;
        self.bits = [0; LINE_BYTES];
    }

    /// One read into the current line. `false` when it ended the capture.
    unsafe fn read(&mut self) -> bool {
        let room = LINE_SAMPLES - self.line_bits as usize;
        let left = (self.total - self.taken) as usize;
        let per = if self.regime == REGIME_BURST {
            READ_MAX
        } else {
            1
        };
        let want = per.min(room).min(left);
        let mut arg = [0u8; 8];
        arg[..4].copy_from_slice(&(want as u32).to_le_bytes());
        let mut samples = [0u8; READ_MAX];
        let sys = &*self.syscalls;
        let rc = (sys.provider_call)(
            -1,
            ENTROPY_RAW,
            arg.as_mut_ptr(),
            arg.len(),
            samples.as_mut_ptr(),
            want,
        );
        if rc == abi::answer::UNKNOWN_OP {
            self.close(b"unsupported: no raw noise source", None);
            return false;
        }
        if rc < 0 {
            self.close(b"refused", Some(rc));
            return false;
        }
        if rc as usize != want {
            self.close(b"gap", None);
            return false;
        }
        let min = u32::from_le_bytes([arg[0], arg[1], arg[2], arg[3]]);
        let max = u32::from_le_bytes([arg[4], arg[5], arg[6], arg[7]]);
        if self.line_bits == 0 {
            self.min_us = min;
            self.max_us = max;
        } else {
            self.min_us = self.min_us.min(min);
            self.max_us = self.max_us.max(max);
        }
        for &bit in &samples[..want] {
            let at = self.line_bits as usize;
            if bit & 1 != 0 {
                self.bits[at >> 3] |= 0x80 >> (at & 7);
            }
            self.line_bits += 1;
        }
        self.taken += want as u32;
        true
    }

    unsafe fn step(&mut self) -> StepReturn {
        if !self.offer() {
            // Refused for room: the log ring wakes this module when it has
            // some.
            return StepReturn::Continue;
        }
        match self.phase {
            CAPTURING => {}
            // The closing line is out: nothing more to do.
            _ => {
                self.phase = FINISHED;
                return StepReturn::Done;
            }
        }
        // Each step below does one piece; the next follows next pass.
        dev_wake_self(&*self.syscalls);
        if self.announced == 0 {
            self.announced = 1;
            let (regime, total) = (self.regime, self.total);
            let mut l = self.line();
            l.put(b"[entropy] capture regime=");
            let name: &[u8] = if regime == REGIME_BURST {
                b"burst"
            } else {
                b"pass"
            };
            l.put(name);
            l.put(b" samples=");
            l.dec(total);
            let n = l.n;
            self.stage(n);
            self.offer();
            return StepReturn::Continue;
        }
        if self.taken < self.total && !self.read() {
            self.offer();
            return StepReturn::Continue;
        }
        let line_full = self.line_bits as usize == LINE_SAMPLES;
        let all_taken = self.taken == self.total;
        if line_full || (all_taken && self.line_bits > 0) {
            self.emit_line();
            self.offer();
        } else if all_taken {
            let (taken, crc) = (self.taken, !self.crc);
            let mut l = self.line();
            l.put(b"[entropy] done n=");
            l.dec(taken);
            l.put(b" crc=");
            l.hex_u32(crc);
            let n = l.n;
            self.stage(n);
            self.phase = CLOSING;
            if self.offer() {
                self.phase = FINISHED;
                return StepReturn::Done;
            }
            return StepReturn::Continue;
        }
        // One read a step in either regime: a read lasts under a
        // millisecond, and the pass after it pumps the console.
        StepReturn::Continue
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
    let s = &mut *(state as *mut State);
    s.syscalls = syscalls as *const SyscallTable;
    s.taken = 0;
    s.seq = 0;
    s.crc = 0xFFFF_FFFF;
    s.min_us = 0;
    s.max_us = 0;
    s.phase = CAPTURING;
    s.announced = 0;
    s.heard = 0;
    s.line_bits = 0;
    s.pending_len = 0;
    s.bits = [0; LINE_BYTES];
    let is_tlv = !params.is_null() && params_len >= 4 && *params == 0xFE && *params.add(1) == 0x01;
    if is_tlv {
        params_def::parse_tlv(s, params, params_len);
    } else {
        params_def::set_defaults(s);
    }
    0
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the instance block this module's
/// `module_new` initialised, live and exclusively this module's for the call.
#[no_mangle]
#[link_section = ".text.module_step"]
pub unsafe extern "C" fn module_step(state: *mut c_void) -> StepReturn {
    if state.is_null() {
        return StepReturn::error(abi::answer::INVALID);
    }
    (*(state as *mut State)).step()
}

fluxor_rt::wasm_entry!();
