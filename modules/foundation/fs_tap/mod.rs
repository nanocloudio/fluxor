//! fs_tap — diagnostic FS_CONTRACT consumer.
//!
//! Opens a file via `provider_call(-1, FS_OPEN, path, len)` and logs
//! the contents as `[fs_tap] <text>` lines. Non-printable bytes are
//! replaced with `.` so a binary file doesn't produce garbled UDP
//! frames. Lines are flushed on newline, buffer-full, or periodic
//! tick (so short payloads without `\n` still surface).
//!
//! Sits at the end of a `nvme → fat32 → fs_tap` chain to confirm
//! that a known string on disk reaches the log viewer verbatim.

#![no_std]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

/// Maximum line length before forcing a flush.
const LINE_MAX: usize = 128;

/// Status line period, milliseconds.
const STATUS_MS: u32 = 5_000;
/// How soon an open refused for a reason that may pass is asked again.
const OPEN_RETRY_US: u32 = 100_000;
/// Maximum path length accepted by the `path` param.
const MAX_PATH_LEN: usize = 96;

const FS_OPEN: u32 = abi::registry::fs::OPEN;
const FS_READ: u32 = abi::registry::fs::READ;
const FS_CLOSE: u32 = abi::registry::fs::CLOSE;

#[repr(C)]
struct FsTapState {
    syscalls: *const SyscallTable,
    /// FS_CONTRACT handle for the open file (-1 between opens / after close).
    fs_file: i32,
    /// Bytes accumulated in `line_buf` since the last flush.
    fill: u16,
    /// 1 = `path` configured, 0 = nothing to do.
    have_path: u8,
    /// 1 = file exhausted (FS_CLOSE issued, no further reads).
    done: u8,

    /// Tick counter for the periodic flush + heartbeat path.
    /// When the status line last went out (low 32 bits of the ms clock).
    status_at_ms: u32,

    /// Length of `path` in bytes.
    path_len: u8,
    _pad0: [u8; 3],
    /// The last `FS_OPEN` failure reported (0 = none), so a failure that
    /// repeats is logged once rather than every step.
    open_rc: i32,
    /// Absolute path passed to FS_OPEN at first step.
    path: [u8; MAX_PATH_LEN],

    /// Line accumulator.
    line_buf: [u8; LINE_MAX],
}

mod params_def {
    use super::FsTapState;

    fluxor_rt::define_params! {
        FsTapState;

        1, path, str, 0
            => |s, d, len| {
                if len == 0 || len > super::MAX_PATH_LEN { return; }
                let dst = s.path.as_mut_ptr();
                let mut i = 0usize;
                while i < len {
                    *dst.add(i) = *d.add(i);
                    i += 1;
                }
                s.path_len = len as u8;
                s.have_path = 1;
            };
    }
}

/// Log `prefix` followed by `-rc` in decimal.
unsafe fn report_answer(sys: &SyscallTable, prefix: &[u8], rc: i32) {
    let mut out = [0u8; 48];
    let n = prefix.len().min(out.len() - 11);
    core::ptr::copy_nonoverlapping(prefix.as_ptr(), out.as_mut_ptr(), n);
    let m = fmt_u32_raw(out.as_mut_ptr().add(n), rc.unsigned_abs());
    dev_log(sys, 3, out.as_ptr(), n + m);
}

unsafe fn flush_line(s: &mut FsTapState) {
    if s.fill == 0 {
        return;
    }
    let mut out = [0u8; LINE_MAX + 16];
    let prefix = b"[fs_tap] ";
    let mut pos = 0usize;
    core::ptr::copy_nonoverlapping(prefix.as_ptr(), out.as_mut_ptr(), prefix.len());
    pos += prefix.len();
    let mut i = 0usize;
    while i < s.fill as usize {
        let b = *s.line_buf.as_ptr().add(i);
        *out.as_mut_ptr().add(pos) = if (0x20..=0x7e).contains(&b) { b } else { b'.' };
        pos += 1;
        i += 1;
    }
    dev_log(&*s.syscalls, 3, out.as_ptr(), pos);
    s.fill = 0;
}

fluxor_rt::module_facts! { state: FsTapState }

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes, `syscalls` the kernel's syscall table, and `params`
/// the config TLV blob of `params_len` bytes (may be null when it is empty).
#[unsafe(no_mangle)]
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
    unsafe {
        if syscalls.is_null() || state.is_null() {
            return abi::answer::INVALID;
        }
        if state_size < core::mem::size_of::<FsTapState>() {
            return abi::answer::NO_MEMORY;
        }
        let s = &mut *(state as *mut FsTapState);
        core::ptr::write_bytes(
            s as *mut FsTapState as *mut u8,
            0,
            core::mem::size_of::<FsTapState>(),
        );
        s.syscalls = syscalls as *const SyscallTable;
        s.fs_file = -1;

        let is_tlv =
            !params.is_null() && params_len >= 4 && *params == 0xFE && *params.add(1) == 0x01;
        if is_tlv {
            params_def::parse_tlv(s, params, params_len);
        } else {
            params_def::set_defaults(s);
        }
        dev_log(&*s.syscalls, 3, c"[fs_tap] init".as_ptr().cast(), 13);
        0
    }
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the instance block this module's
/// `module_new` initialised, live and exclusively this module's for the call.
#[unsafe(no_mangle)]
#[link_section = ".text.module_step"]
pub unsafe extern "C" fn module_step(state: *mut c_void) -> StepReturn {
    let s = &mut *(state as *mut FsTapState);
    let sys = &*s.syscalls;

    // Periodic line flush + status — short payloads without a
    // trailing newline would otherwise sit in the line buffer until
    // it filled. The status line doubles as a liveness ping when no
    // data is flowing.
    let now_ms = dev_millis(sys) as u32;
    let since = now_ms.wrapping_sub(s.status_at_ms);
    if since >= STATUS_MS {
        s.status_at_ms = now_ms;
        flush_line(s);
        let msg: &[u8] = if s.done != 0 {
            b"[fs_tap] drained"
        } else if s.have_path == 0 {
            b"[fs_tap] no path configured"
        } else if s.fs_file < 0 && s.open_rc != 0 {
            b"[fs_tap] open refused; retrying"
        } else if s.fs_file < 0 {
            b"[fs_tap] waiting on FS provider"
        } else {
            b"[fs_tap] reading"
        };
        dev_log(sys, 3, msg.as_ptr(), msg.len());
    }

    if s.have_path == 0 || s.done != 0 {
        // Nothing more can arrive: the tap is finished.
        flush_line(s);
        return StepReturn::Done;
    }
    // The next status line is due then; earlier wakes re-arm it.
    let status_us = (STATUS_MS - since.min(STATUS_MS)).max(1) * 1000;
    dev_wake_in(sys, status_us);

    // First step (or until the open is decided): try to open the
    // configured path.
    //   - `RETRY` is the contract's "not yet" (mount not up, directory
    //     sectors being fetched): asked again next step, silently.
    //   - `NOT_FOUND` / `NOT_DIRECTORY` / `INVALID` are decided answers about the
    //     path: reported once, and the tap stops — there is nothing to
    //     read and asking again cannot change that without a writer.
    //   - anything else (no provider registered yet, `IO_FAILED`, …) is
    //     reported once per distinct answer and asked again next step.
    if s.fs_file < 0 {
        let mut path = [0u8; MAX_PATH_LEN];
        let n = s.path_len as usize;
        path[..n].copy_from_slice(&s.path[..n]);
        let file = (sys.provider_call)(-1, FS_OPEN, path.as_mut_ptr(), n, core::ptr::null_mut(), 0);
        if file == answer::RETRY {
            return StepReturn::Continue;
        }
        if file < 0 {
            if file != s.open_rc {
                s.open_rc = file;
                report_answer(sys, b"[fs_tap] open failed answer=", file);
            }
            // Decided answers about the path itself.
            if file == abi::answer::NOT_FOUND
                || file == abi::answer::NOT_DIRECTORY
                || file == answer::INVALID
            {
                s.done = 1;
                return StepReturn::Done;
            }
            dev_wake_in(sys, OPEN_RETRY_US.min(status_us));
            return StepReturn::Continue;
        }
        s.open_rc = 0;
        s.fs_file = file;
    }

    // Read one chunk per tick into the line accumulator. The buffer
    // is flushed on every newline + once at EOF.
    let space = LINE_MAX - s.fill as usize;
    if space == 0 {
        flush_line(s);
        dev_wake_self(sys);
        return StepReturn::Continue;
    }
    let dst = s.line_buf.as_mut_ptr().add(s.fill as usize);
    let n = (sys.provider_call)(s.fs_file, FS_READ, core::ptr::null_mut(), 0, dst, space);
    // RETRY: provider has no bytes but the stream isn't finished
    // (async FS provider). Hold the file and retry next tick.
    if n == abi::answer::RETRY {
        return StepReturn::Continue;
    }
    if n <= 0 {
        // EOF (n == 0) or hard error (n < 0). Flush + close.
        flush_line(s);
        (sys.provider_call)(
            s.fs_file,
            FS_CLOSE,
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
            0,
        );
        s.fs_file = -1;
        s.done = 1;
        if n == 0 {
            dev_log(sys, 3, c"[fs_tap] eof".as_ptr().cast(), 12);
        } else {
            report_answer(sys, b"[fs_tap] read failed answer=", n);
        }
        return StepReturn::Done;
    }

    s.fill = (s.fill as usize + n as usize) as u16;

    // Scan for newlines and flush each line. The tail (no trailing
    // newline) survives until the next tick or the eof flush above.
    loop {
        let end = s.fill as usize;
        let mut i = 0usize;
        let mut found = usize::MAX;
        while i < end {
            if *s.line_buf.as_ptr().add(i) == b'\n' {
                found = i;
                break;
            }
            i += 1;
        }
        if found == usize::MAX {
            break;
        }
        s.fill = found as u16;
        flush_line(s);
        let tail = end - (found + 1);
        if tail > 0 {
            core::ptr::copy(
                s.line_buf.as_ptr().add(found + 1),
                s.line_buf.as_mut_ptr(),
                tail,
            );
        }
        s.fill = tail as u16;
    }

    if s.fill as usize >= LINE_MAX {
        flush_line(s);
    }
    StepReturn::Burst // keep reading while data flows.
}

// Wasm entry-point wrappers — no-op on non-wasm targets.
fluxor_rt::wasm_entry!();
