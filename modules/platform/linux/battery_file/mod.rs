//! battery_file: a fuel gauge read from a host file (`power.battery`).
//!
//! Every `period_ms` the file is opened, read whole and closed through the
//! node's `fs` provider. Its `key=value` lines give the charge per mille
//! (`charge_permille`, required), the rate out of the battery in mW
//! (`rate_mw`, negative while charging), external power (`external=1`) and
//! the gauge's time to empty (`time_to_empty_s`). A report that differs from
//! the last one sent goes to the node's policy (`POWER_BATTERY`).

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;

use abi::contracts::battery::{Report, FULL_PERMILLE};
use abi::SyscallTable;
use fluxor_abi as abi;
use fluxor_rt::*;

const FS_OPEN: u32 = abi::registry::fs::OPEN;
const FS_READ: u32 = abi::registry::fs::READ;
const FS_CLOSE: u32 = abi::registry::fs::CLOSE;

/// The longest path a param carries.
const PATH_MAX: usize = 255;
/// The most of the file read: a gauge file is a few short lines.
const FILE_MAX: usize = 256;
/// The poll period when `period_ms` is not given.
const PERIOD_DEFAULT: u32 = 30_000;

/// What the last read found, so a lasting condition logs once.
const LAST_OK: u8 = 1;
const LAST_ABSENT: u8 = 2;
const LAST_MALFORMED: u8 = 3;
const LAST_DENIED: u8 = 4;

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    period_ms: u32,
    /// When the next read is due.
    due: u64,
    path_len: u16,
    /// A report was sent; `sent` holds it.
    has_sent: u8,
    last: u8,
    sent: [u8; abi::contracts::battery::REPORT_SIZE],
    path: [u8; PATH_MAX],
    file: [u8; FILE_MAX],
}

impl State {
    fn sys(&self) -> &SyscallTable {
        // SAFETY: the table the kernel handed `module_new`, live for the
        // module's life.
        unsafe { &*self.syscalls }
    }
}

mod params_def {
    use super::p_u32;
    use super::State;

    fluxor_rt::define_params! {
        State;

        1, path, str, 0, max super::PATH_MAX
            => |s, d, len| { super::set_path(s, d, len); };
        2, period_ms, u32, super::PERIOD_DEFAULT, range 1000..=600000
            => |s, d, len| { s.period_ms = p_u32(d, len, 0, super::PERIOD_DEFAULT); };
    }
}

fn set_path(s: &mut State, d: *const u8, len: usize) {
    if d.is_null() || len == 0 || len > PATH_MAX {
        return;
    }
    // SAFETY: `d` names `len` bytes of the params blob.
    let v = unsafe { core::slice::from_raw_parts(d, len) };
    s.path[..len].copy_from_slice(v);
    s.path_len = len as u16;
}

fn log(sys: &SyscallTable, level: u8, a: &[u8], b: &[u8]) {
    let mut buf = [0u8; 320];
    let mut n = 0;
    for &x in a.iter().chain(b) {
        if n < buf.len() {
            buf[n] = x;
            n += 1;
        }
    }
    // SAFETY: `n` readable bytes of `buf`.
    unsafe { dev_log(sys, level, buf.as_ptr(), n) };
}

/// A decimal integer, signed or not; none for anything else.
fn number(v: &[u8]) -> Option<i64> {
    let (neg, digits) = match v.first() {
        Some(b'-') => (true, &v[1..]),
        _ => (false, v),
    };
    if digits.is_empty() || digits.len() > 12 {
        return None;
    }
    let mut n: i64 = 0;
    for &c in digits {
        if !c.is_ascii_digit() {
            return None;
        }
        n = n * 10 + i64::from(c - b'0');
    }
    Some(if neg { -n } else { n })
}

/// The report the file's text says; none without a charge, with a value
/// out of its range, or with a key the format does not have.
pub fn parse(text: &[u8]) -> Option<Report> {
    let mut charge = None;
    let mut r = Report::default();
    for line in text.split(|&c| c == b'\n') {
        let line = match line.iter().position(|&c| c == b'#') {
            Some(i) => &line[..i],
            None => line,
        };
        let line = line.trim_ascii();
        if line.is_empty() {
            continue;
        }
        let eq = line.iter().position(|&c| c == b'=')?;
        let key = line[..eq].trim_ascii();
        let v = number(line[eq + 1..].trim_ascii())?;
        match key {
            b"charge_permille" if (0..=i64::from(FULL_PERMILLE)).contains(&v) => {
                charge = Some(v as u16);
            }
            b"rate_mw" if i64::from(i32::MIN) <= v && v <= i64::from(i32::MAX) => {
                r.rate_mw = v as i32;
            }
            b"external" if v == 0 || v == 1 => r.on_external_power = v == 1,
            b"time_to_empty_s" if (0..=i64::from(u32::MAX)).contains(&v) => {
                r.time_to_empty_s = Some(v as u32);
            }
            _ => return None,
        }
    }
    r.charge_permille = charge?;
    Some(r)
}

fluxor_rt::module_facts! { state: State }

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes, `syscalls` the kernel's syscall table, and `params`
/// the config TLV blob of `params_len` bytes (may be null when it is empty).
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
        return abi::answer::INVALID;
    }
    // SAFETY: the caller's contract: `state` is `state_size` writable bytes,
    // zeroed by the loader.
    let s = unsafe { &mut *(state as *mut State) };
    s.syscalls = syscalls as *const SyscallTable;
    s.period_ms = PERIOD_DEFAULT;
    if !params.is_null() && params_len > 0 {
        // SAFETY: `params_len` bytes at `params`.
        unsafe { params_def::parse_tlv(s, params, params_len) };
    }
    if s.path_len == 0 {
        log(s.sys(), 1, b"[battery_file] needs a path", b"");
        return abi::answer::INVALID;
    }
    0
}

/// The file's first `FILE_MAX` bytes, or the answer that refused them.
fn read_file(s: &mut State) -> Result<usize, i32> {
    let sys = s.sys() as *const SyscallTable;
    // SAFETY: as `State::sys`.
    let sys = unsafe { &*sys };
    let len = usize::from(s.path_len);
    // SAFETY: `len` bytes of `path`; the provider reads them for the call.
    let file = unsafe {
        (sys.provider_call)(
            -1,
            FS_OPEN,
            s.path.as_mut_ptr(),
            len,
            core::ptr::null_mut(),
            0,
        )
    };
    if file < 0 {
        return Err(file);
    }
    let mut n = 0usize;
    let rc = loop {
        if n == FILE_MAX {
            break Ok(n);
        }
        // SAFETY: `FILE_MAX - n` writable bytes of `file`.
        let r = unsafe {
            (sys.provider_call)(
                file,
                FS_READ,
                core::ptr::null_mut(),
                0,
                s.file.as_mut_ptr().add(n),
                FILE_MAX - n,
            )
        };
        if r < 0 {
            break Err(r);
        }
        if r == 0 {
            break Ok(n);
        }
        n += r as usize;
    };
    // SAFETY: a handle this module opened; no spans.
    unsafe {
        (sys.provider_call)(
            file,
            FS_CLOSE,
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
            0,
        )
    };
    rc
}

#[cfg_attr(not(feature = "host-test"), no_mangle)]
#[cfg_attr(not(feature = "host-test"), link_section = ".text.module_step")]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    // SAFETY: the state `module_new` built, the step's alone for its duration.
    let s = unsafe { &mut *(state as *mut State) };
    let sys = s.sys() as *const SyscallTable;
    // SAFETY: as `State::sys`.
    let sys = unsafe { &*sys };
    // SAFETY: the kernel's table.
    let now = unsafe { dev_millis(sys) };
    if now < s.due {
        // SAFETY: the kernel's table.
        unsafe { dev_wake_in(sys, ((s.due - now).min(600_000) * 1000) as u32) };
        return StepReturn::Continue;
    }
    let path_len = usize::from(s.path_len);
    let last = match read_file(s) {
        Err(rc) if rc == answer::RETRY => return StepReturn::Continue,
        Err(_) => {
            if s.last != LAST_ABSENT {
                log(sys, 2, b"[battery_file] cannot read ", &s.path[..path_len]);
            }
            LAST_ABSENT
        }
        Ok(n) => match parse(&s.file[..n]) {
            None => {
                if s.last != LAST_MALFORMED {
                    log(sys, 2, b"[battery_file] malformed: ", &s.path[..path_len]);
                }
                LAST_MALFORMED
            }
            Some(report) => {
                let bytes = abi::contracts::battery::encode(&report);
                if s.has_sent != 0 && bytes == s.sent {
                    LAST_OK
                } else {
                    // SAFETY: the kernel's table.
                    match unsafe { dev_power_battery(sys, &report) } {
                        rc if rc >= 0 => {
                            s.sent = bytes;
                            s.has_sent = 1;
                            LAST_OK
                        }
                        _ => {
                            if s.last != LAST_DENIED {
                                log(sys, 2, b"[battery_file] the node refused the report", b"");
                            }
                            LAST_DENIED
                        }
                    }
                }
            }
        },
    };
    s.last = last;
    s.due = now + u64::from(s.period_ms);
    // SAFETY: the kernel's table.
    unsafe { dev_wake_in(sys, s.period_ms.saturating_mul(1000)) };
    StepReturn::Continue
}

fluxor_rt::wasm_entry!();
