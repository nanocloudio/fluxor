//! fs_clean — list a volume's root, and remove the files a scenario names.
//!
//! A board's disk outlives every graph that ran on it. A scenario that needs
//! a known volume — a store that starts empty, a log with one history — has
//! two ways to get one: a host mounts the disk, or something in the graph
//! clears it. This is the second, and it says what it found first:
//!
//! ```text
//! [fs_clean] files=<n> <name> <name> ...      (one or more lines)
//! [fs_clean] census krn=<n> kmn=<n> klg=<n> wal=<n> snp=<n> other=<n>
//! [fs_clean] removed=<k> failed=<f> last_rc=-<answer>
//! ```
//!
//! The census counts every file by name ending, past the names the listing
//! has room for: a root too large to name is still described.
//!
//! Params: `suffixes` — comma-separated, case-insensitive name endings to
//! remove (`.WAL,.RUN`); empty lists only. Nothing outside the root is
//! touched, and nothing is removed before it has been listed.
//!
//! An ordinary `fs` consumer: `OPENDIR`, `READDIR`, `CLOSE`, `UNLINK`, one
//! call per step.

#![no_std]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

const FS_CLOSE: u32 = abi::contracts::storage::fs::CLOSE;
const FS_OPENDIR: u32 = abi::contracts::storage::fs::OPENDIR;
const FS_READDIR: u32 = abi::contracts::storage::fs::READDIR;
const FS_UNLINK: u32 = abi::contracts::storage::fs::UNLINK;
const RETRY: i32 = abi::kernel_abi::answer::RETRY;
const NOT_FOUND: i32 = abi::kernel_abi::answer::NOT_FOUND;

/// Names kept from the listing, and the longest one.
const MAX_NAMES: usize = 64;
const MAX_NAME: usize = 32;
/// Bytes of the `suffixes` parameter kept.
const MAX_SUFFIXES: usize = 128;

const PH_OPEN: u8 = 0;
const PH_READ: u8 = 1;
const PH_REMOVE: u8 = 2;
const PH_DONE: u8 = 3;

/// Attempts per refused name, and the milliseconds between them.
const RETRIES: u32 = 20;
const RETRY_MS: u32 = 250;

/// Milliseconds between heartbeats.
const BEAT_MS: u32 = 5000;

const CENSUS_KINDS: usize = 5;

#[repr(C)]
struct CleanState {
    syscalls: *const SyscallTable,
    dir: i32,
    phase: u8,
    count: u8,
    /// Next name `PH_REMOVE` considers.
    cursor: u8,
    suffixes_len: u8,
    removed: u32,
    failed: u32,
    last_rc: i32,
    /// When the last heartbeat went out, ms on the clock.
    beat_ms: u32,
    /// The listing ran out of room for names (more files than recorded).
    truncated: u32,
    /// Every file listed, by name ending: `.krn .kmn .klg .wal .snp`, then
    /// any other. Counted over the whole listing, past the names recorded,
    /// so a root too large to name is still described.
    census: [u32; CENSUS_KINDS + 1],
    /// Attempts at the current name; while `backoff` is set, the next waits
    /// until `retry_ms` on the clock.
    tries: u32,
    backoff: u32,
    retry_ms: u32,
    suffixes: [u8; MAX_SUFFIXES],
    name_len: [u8; MAX_NAMES],
    names: [[u8; MAX_NAME]; MAX_NAMES],
    buf: [u8; 512],
}

mod params_def {
    use super::CleanState;

    fluxor_rt::define_params! {
        CleanState;

        // Comma-separated name endings to remove, matched without case.
        1, suffixes, str, 0
            => |s, d, len| {
                let n = if len > super::MAX_SUFFIXES { super::MAX_SUFFIXES } else { len };
                let mut i = 0usize;
                while i < n { s.suffixes[i] = *d.add(i); i += 1; }
                s.suffixes_len = n as u8;
            };
    }
}

fn lower(b: u8) -> u8 {
    if b.is_ascii_uppercase() {
        b + 32
    } else {
        b
    }
}

/// Whether `name` ends with one of the comma-separated `suffixes`.
fn matches(name: &[u8], suffixes: &[u8]) -> bool {
    for suffix in suffixes.split(|&b| b == b',') {
        if suffix.is_empty() || suffix.len() > name.len() {
            continue;
        }
        let tail = &name[name.len() - suffix.len()..];
        if tail.iter().zip(suffix).all(|(a, b)| lower(*a) == lower(*b)) {
            return true;
        }
    }
    false
}

unsafe fn log(s: &CleanState, line: &[u8]) {
    dev_log(&*s.syscalls, 3, line.as_ptr(), line.len());
}

/// The listing, in lines that fit the log transport.
unsafe fn emit_listing(s: &CleanState) {
    let mut out = [0u8; 160];
    let head = b"[fs_clean] files=";
    out[..head.len()].copy_from_slice(head);
    let mut pos = head.len();
    pos += fmt_u32_raw(out.as_mut_ptr().add(pos), u32::from(s.count) + s.truncated);
    for i in 0..s.count as usize {
        let n = s.name_len[i] as usize;
        if pos + 1 + n > out.len() {
            log(s, &out[..pos]);
            let cont = b"[fs_clean] +";
            out[..cont.len()].copy_from_slice(cont);
            pos = cont.len();
        }
        out[pos] = b' ';
        out[pos + 1..pos + 1 + n].copy_from_slice(&s.names[i][..n]);
        pos += 1 + n;
    }
    log(s, &out[..pos]);
}

/// Which census bucket a name falls in.
fn census_kind(name: &[u8]) -> usize {
    if name.len() < 4 || name[name.len() - 4] != b'.' {
        return CENSUS_KINDS;
    }
    let e = [
        lower(name[name.len() - 3]),
        lower(name[name.len() - 2]),
        lower(name[name.len() - 1]),
    ];
    match &e {
        b"krn" => 0,
        b"kmn" => 1,
        b"klg" => 2,
        b"wal" => 3,
        b"snp" => 4,
        _ => CENSUS_KINDS,
    }
}

unsafe fn emit_census(s: &CleanState) {
    let mut out = [0u8; 128];
    let mut pos = 0usize;
    let parts: [&[u8]; 6] = [
        b"[fs_clean] census krn=",
        b" kmn=",
        b" klg=",
        b" wal=",
        b" snp=",
        b" other=",
    ];
    for (i, p) in parts.iter().enumerate() {
        core::ptr::copy_nonoverlapping(p.as_ptr(), out.as_mut_ptr().add(pos), p.len());
        pos += p.len();
        pos += fmt_u32_raw(out.as_mut_ptr().add(pos), s.census[i]);
    }
    log(s, &out[..pos]);
}

unsafe fn emit_result(s: &CleanState) {
    let mut out = [0u8; 96];
    let head = b"[fs_clean] removed=";
    out[..head.len()].copy_from_slice(head);
    let mut pos = head.len();
    pos += fmt_u32_raw(out.as_mut_ptr().add(pos), s.removed);
    let mid = b" failed=";
    out[pos..pos + mid.len()].copy_from_slice(mid);
    pos += mid.len();
    pos += fmt_u32_raw(out.as_mut_ptr().add(pos), s.failed);
    let tail = b" last_rc=-";
    out[pos..pos + tail.len()].copy_from_slice(tail);
    pos += tail.len();
    pos += fmt_u32_raw(out.as_mut_ptr().add(pos), s.last_rc.unsigned_abs());
    log(s, &out[..pos]);
}

/// Record the entries of one `READDIR` batch (`[count u16]` then
/// `[name_len u8][type u8][name]` each). Directories are not recorded.
unsafe fn take_batch(s: &mut CleanState, n: usize) {
    let b = &s.buf[..n.min(s.buf.len())];
    if b.len() < 2 {
        return;
    }
    let count = u16::from_le_bytes([b[0], b[1]]) as usize;
    let mut at = 2usize;
    for _ in 0..count {
        let Some(&len) = b.get(at) else { return };
        let Some(&kind) = b.get(at + 1) else { return };
        let len = len as usize;
        let Some(name) = b.get(at + 2..at + 2 + len) else {
            return;
        };
        at += 2 + len;
        if kind != 0 {
            continue;
        }
        let k = census_kind(name);
        s.census[k] = s.census[k].wrapping_add(1);
        if (s.count as usize) < MAX_NAMES && len <= MAX_NAME {
            let i = s.count as usize;
            s.names[i][..len].copy_from_slice(name);
            s.name_len[i] = len as u8;
            s.count += 1;
        } else {
            s.truncated += 1;
        }
    }
}

fluxor_rt::module_facts! { state: CleanState }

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
        if state_size < core::mem::size_of::<CleanState>() {
            return abi::answer::NO_MEMORY;
        }
        let s = &mut *(state as *mut CleanState);
        core::ptr::write_bytes(
            core::ptr::from_mut(s).cast::<u8>(),
            0,
            core::mem::size_of::<CleanState>(),
        );
        s.syscalls = syscalls as *const SyscallTable;
        s.dir = -1;
        let is_tlv =
            !params.is_null() && params_len >= 4 && *params == 0xFE && *params.add(1) == 0x01;
        if is_tlv {
            params_def::parse_tlv(s, params, params_len);
        } else {
            params_def::set_defaults(s);
        }
        0
    }
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the instance block this module's
/// `module_new` initialised, live and exclusively this module's for the call.
#[unsafe(no_mangle)]
#[link_section = ".text.module_step"]
pub unsafe extern "C" fn module_step(state: *mut c_void) -> StepReturn {
    let s = &mut *(state as *mut CleanState);
    let sys = &*s.syscalls;
    let now = dev_millis(sys) as u32;
    if s.beat_ms == 0 {
        s.beat_ms = now;
    }
    let mut wait_ms = u32::MAX;
    if s.phase >= PH_REMOVE {
        let gone = now.wrapping_sub(s.beat_ms);
        if gone >= BEAT_MS {
            s.beat_ms = now;
            emit_listing(s);
            emit_census(s);
            emit_result(s);
            wait_ms = BEAT_MS;
        } else {
            wait_ms = BEAT_MS - gone;
        }
    }
    let (phase, cursor, removed, census) = (s.phase, s.cursor, s.removed, s.census);
    let out = clean_step(s, sys, now);
    if s.backoff != 0 {
        let gone = now.wrapping_sub(s.retry_ms.wrapping_sub(RETRY_MS));
        wait_ms = wait_ms.min(RETRY_MS - gone.min(RETRY_MS));
    } else if s.phase != phase || s.cursor != cursor || s.removed != removed || s.census != census {
        // Moved on (a phase, a name, a listing batch): the next request is
        // the next pass's. A request the provider answered RETRY wakes this
        // module through the provider.
        dev_wake_self(sys);
    }
    if s.phase >= PH_REMOVE && phase < PH_REMOVE {
        s.beat_ms = now;
        wait_ms = wait_ms.min(BEAT_MS);
    }
    if wait_ms != u32::MAX {
        dev_wake_in(sys, wait_ms.max(1) * 1000);
    }
    out
}

/// One step of the clean: a request of the current phase.
unsafe fn clean_step(s: &mut CleanState, sys: &SyscallTable, now: u32) -> StepReturn {
    match s.phase {
        PH_OPEN => {
            let mut root = *b"/";
            let rc = (sys.provider_call)(
                -1,
                FS_OPENDIR,
                root.as_mut_ptr(),
                root.len(),
                core::ptr::null_mut(),
                0,
            );
            if rc == RETRY {
                return StepReturn::Continue; // the volume is not mounted yet
            }
            if rc < 0 {
                s.last_rc = rc;
                s.phase = PH_DONE;
                emit_result(s);
                return StepReturn::Continue;
            }
            s.dir = rc;
            s.phase = PH_READ;
        }
        PH_READ => {
            let rc = (sys.provider_call)(
                s.dir,
                FS_READDIR,
                core::ptr::null_mut(),
                0,
                s.buf.as_mut_ptr(),
                s.buf.len(),
            );
            if rc == RETRY {
                return StepReturn::Continue;
            }
            if rc > 0 {
                take_batch(s, rc as usize);
                return StepReturn::Continue;
            }
            (sys.provider_call)(
                s.dir,
                FS_CLOSE,
                core::ptr::null_mut(),
                0,
                core::ptr::null_mut(),
                0,
            );
            s.dir = -1;
            if rc < 0 {
                s.last_rc = rc;
            }
            emit_listing(s);
            emit_census(s);
            s.phase = PH_REMOVE;
        }
        PH_REMOVE => {
            let suffixes = &s.suffixes[..s.suffixes_len as usize];
            while (s.cursor as usize) < s.count as usize {
                let i = s.cursor as usize;
                s.cursor += 1;
                let n = s.name_len[i] as usize;
                if !matches(&s.names[i][..n], suffixes) {
                    continue;
                }
                let mut path = [0u8; MAX_NAME];
                path[..n].copy_from_slice(&s.names[i][..n]);
                if s.backoff != 0 {
                    if now.wrapping_sub(s.retry_ms) > u32::MAX / 2 {
                        // Not yet the retry's time.
                        s.cursor -= 1;
                        return StepReturn::Continue;
                    }
                    s.backoff = 0;
                }
                let rc = (sys.provider_call)(
                    -1,
                    FS_UNLINK,
                    path.as_mut_ptr(),
                    n,
                    core::ptr::null_mut(),
                    0,
                );
                // Not yet, or taken and not yet decided: the same name, with
                // the same bytes, on the next step.
                if rc == RETRY || rc == abi::kernel_abi::answer::IN_PROGRESS {
                    s.cursor -= 1; // the same name, next step
                    return StepReturn::Continue;
                }
                if rc == NOT_FOUND || rc >= 0 {
                    // Removed, or already gone.
                    s.removed += u32::from(rc >= 0);
                    s.tries = 0;
                    return StepReturn::Continue; // one removal per step
                }
                // Refused: say so, and ask again a little later — a
                // provider still reclaiming the last file's clusters may
                // refuse the next. Give up on a name after RETRIES.
                s.last_rc = rc;
                s.tries += 1;
                if s.tries < RETRIES {
                    s.cursor -= 1;
                    s.backoff = 1;
                    s.retry_ms = now.wrapping_add(RETRY_MS);
                } else {
                    s.failed += 1;
                    s.tries = 0;
                }
                return StepReturn::Continue;
            }
            s.phase = PH_DONE;
            emit_result(s);
        }
        _ => {}
    }
    StepReturn::Continue
}

// Wasm entry-point wrappers — no-op on non-wasm targets.
fluxor_rt::wasm_entry!();
