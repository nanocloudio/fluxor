//! host_file_watch: one host file, sent whole as an FMP message each time
//! its content settles on a new value.
//!
//! Every `period_ms` the file is opened, read whole and closed through the
//! node's `fs` provider (`fs::OPEN`, `fs::READ`, `fs::CLOSE`); on a Linux
//! node that is the host's own filesystem. A read whose content differs
//! from the last one sent, and equals the read one period before, is sent:
//! a file caught mid-save is not sent until it holds for a poll. The first
//! read is the baseline and is not sent; when it finds no file, the file's
//! first settled content is sent.
//!
//! The message is the type `message` names (FNV-1a of the name) with the
//! file as its payload, written in one channel write so it lands whole; a
//! write the channel cannot take yet is held, and the file is not read
//! again until it is taken. An absent file is waited for (an editor saving
//! by rename leaves none for a moment); a file past `PAYLOAD_MAX` is not
//! sent and is logged once until it changes. With `payload = path` the
//! message carries the watched path instead, a change event for a graph
//! that reads the file itself, and the file's size has no bound.

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;
use fluxor_rt::*;

const FS_OPEN: u32 = abi::registry::fs::OPEN;
const FS_READ: u32 = abi::registry::fs::READ;
const FS_CLOSE: u32 = abi::registry::fs::CLOSE;

/// The longest path a param carries.
const PATH_MAX: usize = 255;
/// The longest message name.
const NAME_MAX: usize = 64;
/// An FMP payload's most.
const PAYLOAD_MAX: usize = u16::MAX as usize;
/// The header and the largest payload: one message, written whole.
const MSG_MAX: usize = MSG_HDR_SIZE + PAYLOAD_MAX;
/// The poll period when `period_ms` is not given.
const PERIOD_DEFAULT: u32 = 250;

/// `payload = path`: the message carries the watched path, a change
/// event, in place of the file (`payload = file`, 0).
const PAYLOAD_PATH: u8 = 1;

/// The digest standing for no content: no file, or none readable.
const NOTHING: u64 = 0;

/// What the last read found (0: nothing read yet).
const READ_FILE: u8 = 1;
const READ_ABSENT: u8 = 2;
const READ_TOO_BIG: u8 = 3;
const READ_FAILED: u8 = 4;

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    out_chan: i32,
    msg_type: u32,
    period_ms: u32,
    /// When the next read is due.
    due: u64,
    /// The digest of the content last sent (the baseline at first).
    sent: u64,
    /// The digest of the previous read's content.
    previous: u64,
    path_len: u16,
    name_len: u16,
    /// `msg[..pending]` is a message the channel has not taken yet.
    pending: u32,
    /// Whether a baseline was read.
    based: u8,
    /// What the previous read found, so a lasting condition logs once.
    last_read: u8,
    /// `payload`: 0 for the file, or `PAYLOAD_PATH`.
    payload: u8,
    _pad: u8,
    path: [u8; PATH_MAX],
    name: [u8; NAME_MAX],
    msg: [u8; MSG_MAX],
}

impl State {
    fn sys(&self) -> &SyscallTable {
        // SAFETY: the table the kernel handed `module_new`, live for the
        // module's life.
        unsafe { &*self.syscalls }
    }
}

mod params_def {
    use super::State;
    use super::{p_u32, p_u8};

    fluxor_rt::define_params! {
        State;

        1, path, str, 0, max super::PATH_MAX
            => |s, d, len| { super::set_bytes(&mut s.path, &mut s.path_len, d, len); };
        2, message, str, 0, max super::NAME_MAX
            => |s, d, len| { super::set_bytes(&mut s.name, &mut s.name_len, d, len); };
        3, period_ms, u32, super::PERIOD_DEFAULT, range 10..=60000
            => |s, d, len| { s.period_ms = p_u32(d, len, 0, super::PERIOD_DEFAULT); };
        4, payload, u8, 0, enum { file=0, path=1 }
            => |s, d, len| { s.payload = p_u8(d, len, 0, 0); };
    }
}

fn set_bytes(dst: &mut [u8], dst_len: &mut u16, d: *const u8, len: usize) {
    if d.is_null() || len == 0 || len > dst.len() {
        return;
    }
    // SAFETY: `d` names `len` bytes of the params blob.
    let v = unsafe { core::slice::from_raw_parts(d, len) };
    dst[..len].copy_from_slice(v);
    *dst_len = len as u16;
}

/// FNV-1a 64's starting value.
const DIGEST_START: u64 = 0xcbf2_9ce4_8422_2325;

/// FNV-1a 64 of `bytes` after `h`: the content's identity between polls,
/// taken a read at a time.
fn digest(mut h: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// A log line of three pieces of text (never a table of literals: a
/// module holds no absolute pointers).
fn log(sys: &SyscallTable, level: u8, a: &[u8], b: &[u8], c: &[u8]) {
    let mut buf = [0u8; 320];
    let mut n = 0;
    for &x in a.iter().chain(b).chain(c) {
        if n < buf.len() {
            buf[n] = x;
            n += 1;
        }
    }
    // SAFETY: `n` readable bytes of `buf`.
    unsafe { dev_log(sys, level, buf.as_ptr(), n) };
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
    out_chan: i32,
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
    s.out_chan = out_chan;
    s.period_ms = PERIOD_DEFAULT;
    if !params.is_null() && params_len > 0 {
        // SAFETY: `params_len` bytes at `params`.
        unsafe { params_def::parse_tlv(s, params, params_len) };
    }
    if s.path_len == 0 || s.name_len == 0 {
        log(
            s.sys(),
            1,
            b"[file_watch] needs a path and a message",
            b"",
            b"",
        );
        return abi::answer::INVALID;
    }
    s.msg_type = fnv1a(&s.name[..usize::from(s.name_len)]);
    // `path` is a host path or an asset; a process host gives an asset as
    // `asset://<name>`, read through `fs` like any other. A program is
    // refused: this source watches host files only.
    let len = usize::from(s.path_len);
    // SAFETY: the kernel's table, as this module was given it.
    match unsafe { fluxor_rt::asset::open(s.sys(), &s.path[..len]) } {
        Ok(fluxor_rt::asset::Asset::Fs(_)) => 0,
        Ok(_) => {
            log(
                s.sys(),
                1,
                b"[file_watch] not a host file: ",
                &s.path[..len],
                b"",
            );
            abi::answer::INVALID
        }
        Err(rc) => rc,
    }
}

/// What one read of the file found.
enum Read {
    /// The file's digest and, when it is the payload, its `n` bytes at
    /// `msg[MSG_HDR_SIZE..]`.
    File(u64, usize),
    /// No file to open.
    Absent,
    /// More than `PAYLOAD_MAX` bytes, to be sent whole.
    TooBig,
    /// The provider asked to be called again.
    Again,
    /// The open or a read failed.
    Failed,
}

fn close(sys: &SyscallTable, file: i32) {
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
}

/// Read the file whole and take its digest; when the file is the payload,
/// into `msg[MSG_HDR_SIZE..]`, and otherwise a buffer's worth at a time
/// over the same bytes, so its size has no bound.
fn read_file(s: &mut State) -> Read {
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
    if file == answer::RETRY {
        return Read::Again;
    }
    if file == answer::NOT_FOUND {
        return Read::Absent;
    }
    if file < 0 {
        return Read::Failed;
    }
    let whole = s.payload != PAYLOAD_PATH;
    let mut h = DIGEST_START;
    let mut n = 0usize;
    let found = loop {
        if whole && n == PAYLOAD_MAX {
            // The payload is full: one more byte means the file is larger.
            let mut probe = [0u8; 1];
            // SAFETY: one writable byte.
            let r = unsafe {
                (sys.provider_call)(
                    file,
                    FS_READ,
                    core::ptr::null_mut(),
                    0,
                    probe.as_mut_ptr(),
                    1,
                )
            };
            break match r {
                0 => Read::File(h, n),
                r if r == answer::RETRY => Read::Again,
                r if r > 0 => Read::TooBig,
                _ => Read::Failed,
            };
        }
        let at = if whole { n } else { 0 };
        // SAFETY: `PAYLOAD_MAX - at` writable bytes of `msg` past the header
        // and the `at` bytes already kept.
        let r = unsafe {
            (sys.provider_call)(
                file,
                FS_READ,
                core::ptr::null_mut(),
                0,
                s.msg.as_mut_ptr().add(MSG_HDR_SIZE + at),
                PAYLOAD_MAX - at,
            )
        };
        if r == answer::RETRY {
            break Read::Again;
        }
        if r < 0 {
            break Read::Failed;
        }
        if r == 0 {
            break Read::File(h, if whole { n } else { 0 });
        }
        let got = r as usize;
        h = digest(h, &s.msg[MSG_HDR_SIZE + at..MSG_HDR_SIZE + at + got]);
        n += got;
    };
    close(sys, file);
    found
}

#[cfg_attr(not(feature = "host-test"), no_mangle)]
#[cfg_attr(not(feature = "host-test"), link_section = ".text.module_step")]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    // SAFETY: the state `module_new` built, the step's alone for its duration.
    let s = unsafe { &mut *(state as *mut State) };
    if s.out_chan < 0 {
        return StepReturn::Done;
    }
    let sys = s.sys() as *const SyscallTable;
    // SAFETY: as `State::sys`.
    let sys = unsafe { &*sys };

    // A message the channel did not take goes first, whole.
    if s.pending > 0 {
        let total = s.pending as usize;
        // SAFETY: `total` bytes of `msg`.
        let w = unsafe { (sys.channel_write)(s.out_chan, s.msg.as_ptr(), total) };
        if w < total as i32 {
            return StepReturn::Continue;
        }
        s.pending = 0;
    }

    // SAFETY: the kernel's table.
    let now = unsafe { dev_millis(sys) };
    if now < s.due {
        // SAFETY: the kernel's table.
        unsafe { wake_after(sys, s.due - now) };
        return StepReturn::Continue;
    }
    let path_len = usize::from(s.path_len);
    let found = read_file(s);
    let path = &s.path[..path_len];
    let read = match found {
        Read::Again => return StepReturn::Continue,
        Read::File(d, n) => {
            if s.based == 0 {
                s.based = 1;
                s.sent = d;
            } else if d != s.sent && d == s.previous {
                // The event form carries the path in the file's place.
                let n = if s.payload == PAYLOAD_PATH {
                    s.msg[MSG_HDR_SIZE..MSG_HDR_SIZE + path_len]
                        .copy_from_slice(&s.path[..path_len]);
                    path_len
                } else {
                    n
                };
                s.msg[..4].copy_from_slice(&s.msg_type.to_le_bytes());
                s.msg[4..6].copy_from_slice(&(n as u16).to_le_bytes());
                s.sent = d;
                s.pending = (MSG_HDR_SIZE + n) as u32;
                log(sys, 3, b"[file_watch] changed: ", path, b"");
            }
            s.previous = d;
            READ_FILE
        }
        Read::Absent => {
            // No file is a baseline too: a file made later is a change.
            if s.based == 0 {
                s.based = 1;
                s.sent = NOTHING;
            }
            s.previous = NOTHING;
            if s.last_read != READ_ABSENT {
                log(sys, 3, b"[file_watch] waiting for ", path, b"");
            }
            READ_ABSENT
        }
        Read::TooBig => {
            if s.last_read != READ_TOO_BIG {
                log(
                    sys,
                    2,
                    b"[file_watch] past 65535 bytes, not sent: ",
                    path,
                    b"",
                );
            }
            // A file that shrinks back is compared afresh.
            s.previous = NOTHING;
            READ_TOO_BIG
        }
        Read::Failed => {
            if s.last_read != READ_FAILED {
                log(sys, 2, b"[file_watch] cannot read ", path, b"");
            }
            READ_FAILED
        }
    };
    s.last_read = read;
    s.due = now + u64::from(s.period_ms);
    if s.pending > 0 {
        let total = s.pending as usize;
        // SAFETY: `total` bytes of `msg`.
        let w = unsafe { (sys.channel_write)(s.out_chan, s.msg.as_ptr(), total) };
        if w >= total as i32 {
            s.pending = 0;
        }
    }
    // The next poll is a period away; a held message waits on the channel
    // draining first.
    // SAFETY: the kernel's table.
    unsafe { wake_after(sys, u64::from(s.period_ms)) };
    StepReturn::Continue
}

/// Step again `ms` from now.
unsafe fn wake_after(sys: &SyscallTable, ms: u64) {
    let ms = if ms == 0 {
        1
    } else if ms > 60_000 {
        60_000
    } else {
        ms as u32
    };
    dev_wake_in(sys, ms * 1000);
}

fluxor_rt::wasm_entry!();
