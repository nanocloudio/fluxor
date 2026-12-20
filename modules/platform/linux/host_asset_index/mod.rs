//! host_asset_index: N host file paths, each streamed on demand.
//!
//! `paths` is newline-separated; a line's index is its asset's. `stream`
//! serves `stream_select`: a consumer's `SELECT(idx)` makes that asset the
//! one the next steps stream, read through the node's `fs` provider
//! (`fs::OPEN`, `fs::READ`), and its end of file is the stream's HUP, which
//! the consumer's `FLUSH` before its next `SELECT` clears. Bytes the channel
//! cannot take are kept and written first on the next step.
//!
//! An asset that cannot be opened or read to its end ends its stream with
//! ERR beside the HUP, and is named in the log. It fails that selection
//! alone: the next one streams as any other.

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;
use fluxor_rt::*;

const FS_OPEN: u32 = abi::registry::fs::OPEN;
const FS_READ: u32 = abi::registry::fs::READ;
const FS_CLOSE: u32 = abi::registry::fs::CLOSE;

/// The longest `paths` a param carries.
const PATHS_MAX: usize = 255;
/// The most paths: one a line of `paths`.
const ENTRIES_MAX: usize = 32;
/// Bytes read a step: well below the smallest channel buffer.
const CHUNK: usize = 1024;
/// No asset selected.
const NONE: u8 = u8::MAX;

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    out_chan: i32,
    file: i32,
    /// The asset a `SELECT` asked for, until a step opens it.
    selected: u8,
    /// The asset being streamed.
    current: u8,
    count: u8,
    _pad: u8,
    paths_len: u16,
    pending_len: u16,
    pending_pos: u16,
    /// Each path's `(start, len)` in `paths`.
    entries: [(u16, u16); ENTRIES_MAX],
    paths: [u8; PATHS_MAX],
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

        1, paths, str, 0, max super::PATHS_MAX
            => |s, d, len| { super::set_paths(s, d, len); };
    }
}

fn set_paths(s: &mut State, d: *const u8, len: usize) {
    if d.is_null() || len == 0 || len > PATHS_MAX {
        return;
    }
    // SAFETY: `d` names `len` bytes of the params blob.
    let v = unsafe { core::slice::from_raw_parts(d, len) };
    s.paths[..len].copy_from_slice(v);
    s.paths_len = len as u16;
    let mut start = 0usize;
    s.count = 0;
    for i in 0..=len {
        if i == len || v[i] == b'\n' {
            // Trim spaces, tabs and a carriage return at either end.
            let (mut a, mut b) = (start, i);
            while a < b && matches!(v[a], b' ' | b'\t' | b'\r') {
                a += 1;
            }
            while b > a && matches!(v[b - 1], b' ' | b'\t' | b'\r') {
                b -= 1;
            }
            if b > a && usize::from(s.count) < ENTRIES_MAX {
                s.entries[usize::from(s.count)] = (a as u16, (b - a) as u16);
                s.count += 1;
            }
            start = i + 1;
        }
    }
}

/// A log line: text, a number, then two pieces of text (never a table of
/// literals: a module holds no absolute pointers).
fn log(sys: &SyscallTable, level: u8, head: &[u8], idx: Option<u8>, t1: &[u8], t2: &[u8]) {
    let mut buf = [0u8; 320];
    let mut n = 0;
    let mut put = |b: u8| {
        if n < buf.len() {
            buf[n] = b;
            n += 1;
        }
    };
    head.iter().for_each(|&b| put(b));
    if let Some(i) = idx {
        if i >= 100 {
            put(b'0' + i / 100);
        }
        if i >= 10 {
            put(b'0' + (i / 10) % 10);
        }
        put(b'0' + i % 10);
    }
    t1.iter().chain(t2).for_each(|&b| put(b));
    // SAFETY: `n` readable bytes of `buf`.
    unsafe { dev_log(sys, level, buf.as_ptr(), n) };
}

/// Close the asset being streamed, if any.
fn close(s: &mut State, sys: &SyscallTable) {
    if s.file >= 0 {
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
    }
    s.current = NONE;
}

/// The asset could not be given whole: its stream ends saying so.
fn fail(s: &mut State, sys: &SyscallTable) {
    close(s, sys);
    // SAFETY: the module's own output channel.
    unsafe { dev_channel_set_err(sys, s.out_chan) };
}

/// The asset is whole: its stream ends.
fn end(s: &mut State, sys: &SyscallTable) {
    close(s, sys);
    // SAFETY: the module's own output channel.
    unsafe { dev_channel_set_hup(sys, s.out_chan) };
}

fluxor_rt::module_facts! { state: State }

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes, `syscalls` the kernel's syscall table, and `params`
/// the config TLV blob of `params_len` bytes (may be null when it is empty).
#[cfg_attr(not(feature = "host-test"), no_mangle)]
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
    s.selected = NONE;
    s.current = NONE;
    if !params.is_null() && params_len > 0 {
        // SAFETY: `params_len` bytes at `params`.
        unsafe { params_def::parse_tlv(s, params, params_len) };
    }
    if s.count == 0 {
        log(s.sys(), 1, b"[host_asset_index] no paths", None, b"", b"");
        return abi::answer::INVALID;
    }
    0
}

#[cfg_attr(not(feature = "host-test"), no_mangle)]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    // SAFETY: the state `module_new` built, the step's alone for its duration.
    let s = unsafe { &mut *(state as *mut State) };
    if s.out_chan < 0 {
        return StepReturn::Done;
    }
    let sys = s.sys() as *const SyscallTable;
    // SAFETY: as `State::sys`.
    let sys = unsafe { &*sys };

    while s.selected == NONE && s.pending_pos < s.pending_len {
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

    if s.selected != NONE {
        close(s, sys);
        let idx = s.selected;
        let (a, n) = s.entries[usize::from(idx)];
        let (a, n) = (usize::from(a), usize::from(n));
        // SAFETY: `n` bytes of `paths` from `a`; the provider reads them for
        // the call.
        let file = unsafe {
            (sys.provider_call)(
                -1,
                FS_OPEN,
                s.paths.as_mut_ptr().add(a),
                n,
                core::ptr::null_mut(),
                0,
            )
        };
        if file == answer::RETRY {
            return StepReturn::Continue;
        }
        s.selected = NONE;
        let path = &s.paths[a..a + n];
        if file < 0 {
            log(
                sys,
                2,
                b"[host_asset_index] open '",
                None,
                path,
                b"' failed",
            );
            fail(s, sys);
            return StepReturn::Continue;
        }
        log(
            sys,
            3,
            b"[host_asset_index] streaming idx=",
            Some(idx),
            b" path=",
            path,
        );
        s.file = file;
        s.current = idx;
    }

    if s.current == NONE {
        return StepReturn::Continue;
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
    if n < 0 {
        let (a, len) = s.entries[usize::from(s.current)];
        let path = &s.paths[usize::from(a)..usize::from(a) + usize::from(len)];
        log(
            sys,
            2,
            b"[host_asset_index] read '",
            None,
            path,
            b"' failed",
        );
        fail(s, sys);
        return StepReturn::Continue;
    }
    if n == 0 {
        end(s, sys);
        return StepReturn::Continue;
    }
    s.pending_len = n as u16;
    // SAFETY: `n` bytes of `pending`.
    let w = unsafe { (sys.channel_write)(s.out_chan, s.pending.as_ptr(), n as usize) };
    s.pending_pos = if w > 0 { w as u16 } else { 0 };
    if s.pending_pos >= s.pending_len {
        s.pending_len = 0;
        s.pending_pos = 0;
        return StepReturn::Burst;
    }
    StepReturn::Continue
}

/// `stream_select` on `stream`: `SELECT(idx)` makes asset `idx` the next
/// one streamed, dropping whatever of the previous one was still to go.
/// `INVALID` for an index past the paths.
///
/// # Safety
/// Kernel provider-dispatch entry point: `state` is the instance block this
/// module's `module_new` initialised; `arg[..arg_len]` is valid for the
/// call.
#[cfg_attr(not(feature = "host-test"), no_mangle)]
#[link_section = ".text.module_provider_dispatch"]
pub unsafe extern "C" fn module_provider_dispatch(
    state: *mut u8,
    _handle: i32,
    op: u32,
    arg: *mut u8,
    arg_len: usize,
    _data: *mut u8,
    _data_len: usize,
) -> i32 {
    use abi::contracts::stream_select;
    if state.is_null() || arg.is_null() {
        return answer::INVALID;
    }
    // SAFETY: the caller's contract.
    let (s, arg) = unsafe {
        (
            &mut *(state as *mut State),
            core::slice::from_raw_parts(arg, arg_len),
        )
    };
    if op != stream_select::SELECT {
        return answer::UNKNOWN_OP;
    }
    match stream_select::select::parse(arg).and_then(|p| usize::try_from(p).ok()) {
        Some(idx) if idx < usize::from(s.count) => {
            // The step closes the previous asset: a call in this dispatch
            // would be made as the consumer.
            s.selected = idx as u8;
            s.pending_len = 0;
            s.pending_pos = 0;
            // The provider's next pass opens it.
            // SAFETY: `module_new` stored the kernel's syscall table.
            unsafe { dev_wake_self(s.sys()) };
            0
        }
        _ => answer::INVALID,
    }
}

fluxor_rt::wasm_entry!();
