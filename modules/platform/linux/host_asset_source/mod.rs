//! host_asset_source: host files as one byte stream on `stream`, in order.
//!
//! `path` is a host path, or a graph asset, which a process host gives as
//! `asset://<name>` ([`fluxor_rt::asset::open`]), which the node's `fs`
//! opens through the image's asset table; or a list asset (`asset =
//! "list"`), those joined by `,` ([`fluxor_rt::asset::each`]), streamed one
//! after another. An empty list streams nothing.
//!
//! Each file is the node's `fs` provider's to open (`fs::OPEN`) and read
//! (`fs::READ`); on a Linux node that is the host's own filesystem. Bytes
//! the channel cannot take are kept and written first on the next step, so
//! a consumer that pushes back loses nothing and sees the files in order.
//! The module is done after the last file's end. A file that cannot be
//! opened or read to its end is an error the step returns, with the file
//! named in the log, so a stream cut short is never taken for a whole one.

#![no_std]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;
use fluxor_rt::*;

const FS_OPEN: u32 = abi::registry::fs::OPEN;
const FS_READ: u32 = abi::registry::fs::READ;
const FS_CLOSE: u32 = abi::registry::fs::CLOSE;

/// The longest `path` a param carries: a whole list, at most 16 values of
/// `asset://` and a 255-byte name each, joined.
const PATH_MAX: usize = 16 * (9 + 255) + 15;
/// Bytes read a step: well below the smallest channel buffer, since a
/// channel write is all-or-nothing up to its free room.
const CHUNK: usize = 1024;

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    out_chan: i32,
    file: i32,
    opened: u8,
    done: u8,
    /// The index of the file streaming, in `path`'s list.
    item: u16,
    path_len: u16,
    /// `path` arrived longer than [`PATH_MAX`].
    too_long: u8,
    pending_len: u16,
    pending_pos: u16,
    path: [u8; PATH_MAX],
    pending: [u8; CHUNK],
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

    fluxor_rt::define_params! {
        State;

        // Chunked: a list's value runs past one parameter entry's 255 bytes
        // and arrives as several, each appended in order.
        1, path, str_chunked, 0
            => |s, d, len| { super::add_path(s, d, len); };
    }
}

fn add_path(s: &mut State, d: *const u8, len: usize) {
    if d.is_null() || len == 0 {
        return;
    }
    let at = usize::from(s.path_len);
    let Some(dst) = s.path.get_mut(at..at + len) else {
        s.too_long = 1;
        return;
    };
    // SAFETY: `d` names `len` bytes of the params blob.
    let v = unsafe { core::slice::from_raw_parts(d, len) };
    let mut i = 0;
    while let (Some(o), Some(&b)) = (dst.get_mut(i), v.get(i)) {
        *o = b;
        i += 1;
    }
    s.path_len = (at + len) as u16;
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

/// Where file `index` of `path`'s list sits in `path`: its offset and
/// length. The pieces are `fluxor_rt::asset::each`'s: split at `,`, empty
/// ones skipped.
fn item(s: &State, index: u16) -> Option<(usize, usize)> {
    let len = usize::from(s.path_len);
    let mut start = 0usize;
    let mut found = 0u16;
    let mut i = 0usize;
    while i <= len {
        if i == len || s.path.get(i).copied() == Some(b',') {
            if i > start {
                if found == index {
                    return Some((start, i - start));
                }
                found += 1;
            }
            start = i + 1;
        }
        i += 1;
    }
    None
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
    if syscalls.is_null() || state.is_null() || state_size < core::mem::size_of::<State>() {
        return abi::answer::INVALID;
    }
    // SAFETY: the caller's contract: `state` is `state_size` writable bytes,
    // zeroed by the loader.
    let s = unsafe { &mut *(state as *mut State) };
    s.syscalls = syscalls as *const SyscallTable;
    s.out_chan = out_chan;
    s.file = -1;
    if !params.is_null() && params_len > 0 {
        // SAFETY: `params_len` bytes at `params`.
        unsafe { params_def::parse_tlv(s, params, params_len) };
    }
    if s.too_long != 0 {
        log(s.sys(), 1, b"[host_asset] path too long", b"", b"");
        return abi::answer::INVALID;
    }
    // Each file is a host path or an asset; a process host gives an asset
    // as `asset://<name>`, read through `fs` like any other. A program is
    // refused: this source streams host files only. An empty list (an
    // empty `path`) streams nothing.
    let len = usize::from(s.path_len);
    for one in fluxor_rt::asset::each(s.path.get(..len).unwrap_or_default()) {
        // SAFETY: the kernel's table, as this module was given it.
        match unsafe { fluxor_rt::asset::open(s.sys(), one) } {
            Ok(fluxor_rt::asset::Asset::Fs(_)) => {}
            Ok(_) => {
                log(s.sys(), 1, b"[host_asset] not a host file: ", one, b"");
                return abi::answer::INVALID;
            }
            Err(rc) => return rc,
        }
    }
    0
}

#[no_mangle]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    // SAFETY: the state `module_new` built, the step's alone for its duration.
    let s = unsafe { &mut *(state as *mut State) };
    if s.out_chan < 0 || s.done != 0 {
        return StepReturn::Done;
    }
    let sys = s.sys() as *const SyscallTable;
    // SAFETY: as `State::sys`.
    let sys = unsafe { &*sys };

    // Bytes the channel did not take last step go first.
    while s.pending_pos < s.pending_len {
        let at = usize::from(s.pending_pos);
        let left = usize::from(s.pending_len) - at;
        // SAFETY: `left` bytes of `pending` from `at`.
        let w = unsafe { (sys.channel_write)(s.out_chan, s.pending.as_ptr().add(at), left) };
        if w <= 0 {
            return StepReturn::Continue;
        }
        s.pending_pos += w as u16;
    }
    s.pending_len = 0;
    s.pending_pos = 0;

    if s.opened == 0 {
        let Some((at, len)) = item(s, s.item) else {
            s.done = 1;
            return StepReturn::Done;
        };
        // SAFETY: `len` bytes of `path` from `at`; the provider reads them
        // for the call.
        let file = unsafe {
            (sys.provider_call)(
                -1,
                FS_OPEN,
                s.path.as_mut_ptr().add(at),
                len,
                core::ptr::null_mut(),
                0,
            )
        };
        if file == answer::RETRY {
            return StepReturn::Continue;
        }
        let path = s.path.get(at..at + len).unwrap_or_default();
        if file < 0 {
            log(sys, 1, b"[host_asset] open '", path, b"' failed");
            return StepReturn::error(file);
        }
        log(sys, 3, b"[host_asset] streaming ", path, b"");
        s.file = file;
        s.opened = 1;
    }

    // SAFETY: `CHUNK` writable bytes of `pending`.
    let n = unsafe {
        (sys.provider_call)(
            s.file,
            FS_READ,
            core::ptr::null_mut(),
            0,
            s.pending.as_mut_ptr(),
            CHUNK,
        )
    };
    if n == answer::RETRY {
        return StepReturn::Continue;
    }
    if n <= 0 {
        // SAFETY: a handle this module opened; no spans.
        unsafe {
            (sys.provider_call)(
                s.file,
                FS_CLOSE,
                core::ptr::null_mut(),
                0,
                core::ptr::null_mut(),
                0,
            )
        };
        s.file = -1;
        if n < 0 {
            let (at, len) = item(s, s.item).unwrap_or_default();
            let path = s.path.get(at..at + len).unwrap_or_default();
            log(sys, 1, b"[host_asset] read '", path, b"' failed");
            return StepReturn::error(n);
        }
        log(sys, 3, b"[host_asset] eof", b"", b"");
        // At a file's end the next one of the list opens.
        if item(s, s.item.wrapping_add(1)).is_some() {
            s.item += 1;
            s.opened = 0;
            return StepReturn::Burst;
        }
        s.done = 1;
        return StepReturn::Done;
    }
    s.pending_len = n as u16;
    s.pending_pos = 0;
    // SAFETY: `n` bytes of `pending`.
    let w = unsafe { (sys.channel_write)(s.out_chan, s.pending.as_ptr(), n as usize) };
    if w > 0 {
        s.pending_pos = w as u16;
    }
    if s.pending_pos >= s.pending_len {
        s.pending_len = 0;
        s.pending_pos = 0;
        return StepReturn::Burst;
    }
    StepReturn::Continue
}

fluxor_rt::wasm_entry!();
