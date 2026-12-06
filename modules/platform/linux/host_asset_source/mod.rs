//! host_asset_source: one host file as a byte stream on `stream`.
//!
//! `path` is a host path, or a graph asset (`asset = true`), which a process
//! host gives as the asset file's path ([`fluxor_rt::asset::open`]).
//!
//! The file is the node's `fs` provider's to open (`fs::OPEN` on `path`)
//! and read (`fs::READ`); on a Linux node that is the host's own
//! filesystem. Bytes the channel cannot take are kept and written first on
//! the next step, so a consumer that pushes back loses nothing and sees the
//! file in order. The module is done at end of file, on a read error, and
//! when the file cannot be opened (reported).

#![no_std]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;
use fluxor_rt::*;

const FS_OPEN: u32 = abi::registry::fs::OPEN;
const FS_READ: u32 = abi::registry::fs::READ;
const FS_CLOSE: u32 = abi::registry::fs::CLOSE;

/// The longest path a param carries.
const PATH_MAX: usize = 255;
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
    _pad: u16,
    path_len: u16,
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

        1, path, str, 0, max super::PATH_MAX
            => |s, d, len| { super::set_path(s, d, len); };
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
    if s.path_len == 0 {
        log(s.sys(), 1, b"[host_asset] no path", b"", b"");
        return abi::answer::INVALID;
    }
    // `path` is a host path or an asset; a process host gives an asset as
    // its file's path, read through `fs` like any other. A program is
    // refused: this source streams host files only.
    let len = usize::from(s.path_len);
    // SAFETY: the kernel's table, as this module was given it.
    match unsafe { fluxor_rt::asset::open(s.sys(), &s.path[..len]) } {
        Ok(fluxor_rt::asset::Asset::Fs(_)) => 0,
        Ok(_) => {
            log(
                s.sys(),
                1,
                b"[host_asset] not a host file: ",
                &s.path[..len],
                b"",
            );
            abi::answer::INVALID
        }
        Err(rc) => rc,
    }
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
            return StepReturn::Continue;
        }
        let path = &s.path[..len];
        if file < 0 {
            log(sys, 2, b"[host_asset] open '", path, b"' failed");
            s.done = 1;
            return StepReturn::Done;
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
        if n == 0 {
            log(sys, 3, b"[host_asset] eof", b"", b"");
        } else {
            log(sys, 2, b"[host_asset] read error", b"", b"");
        }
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
