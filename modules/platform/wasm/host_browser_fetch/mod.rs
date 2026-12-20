//! host_browser_fetch: an HTTP fetch source. Opens the configured `url`
//! through the page and writes the response body to `bytes` as it arrives,
//! then ends the stream (HUP). A URL of the form `asset://<name>` is served
//! from the bundle's asset bank. A request that cannot be made, or fails
//! (refused, an HTTP error, a body cut short), ends the stream in error
//! (`channel::SET_ERR`) after every byte that did arrive, and the module
//! finishes either way.
//!
//! The channel takes a write whole or not at all, so the body goes out in
//! pieces of at most `WRITE_CHUNK_BYTES`; bytes the channel refused stay in
//! the receive buffer and go first on the next step, before the page is
//! asked for more.
//!
//! Host binding (`host_browser_fetch` in `host_shims.js`):
//! `host_fetch_open(url, url_len)` starts the request and answers a handle;
//! `host_fetch_recv(handle, buf, len)` answers the bytes it copied, `RETRY`
//! while nothing more has arrived, `0` at the end of the body and any other
//! negative on a failure; `host_fetch_close(handle)` releases the handle.
//! The host wakes the module as the response arrives.

#![no_std]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;
use fluxor_rt::*;

extern "C" {
    fn host_fetch_open(url_ptr: *const u8, url_len: usize) -> i32;
    fn host_fetch_recv(handle: i32, buf: *mut u8, len: usize) -> i32;
    fn host_fetch_close(handle: i32) -> i32;
}

const RX_BUF_BYTES: usize = 4096;
const URL_BUF_BYTES: usize = 256;
/// Bytes one `channel_write` offers: small enough to fit a default 2 KiB
/// ring even while its consumer is part-way through draining it.
const WRITE_CHUNK_BYTES: usize = 512;

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    out_chan: i32,
    handle: i32,
    url_len: u32,
    url: [u8; URL_BUF_BYTES],
    rx: [u8; RX_BUF_BYTES],
    /// `rx[pending_pos..pending_len]` was received and not yet written.
    pending_pos: u32,
    pending_len: u32,
    opened: bool,
    eof: bool,
}

mod params_def {
    use super::State;
    use super::URL_BUF_BYTES;

    fluxor_rt::define_params! {
        State;

        1, url, str, 0, max 255
            => |s, d, len| {
                let n = len.min(URL_BUF_BYTES);
                for i in 0..n { s.url[i] = *d.add(i); }
                s.url_len = n as u32;
            };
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
    out_chan: i32,
    _ctrl_chan: i32,
    params: *const u8,
    params_len: usize,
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
    // SAFETY: the caller's contract: `state` is `state_size` writable bytes
    // and `params` is `params_len` readable bytes when it is not null.
    unsafe {
        core::ptr::write_bytes(state, 0, core::mem::size_of::<State>());
        let s = &mut *(state as *mut State);
        s.syscalls = syscalls as *const SyscallTable;
        s.out_chan = out_chan;
        s.handle = -1;
        let is_tlv =
            !params.is_null() && params_len >= 4 && *params == 0xFE && *params.add(1) == 0x01;
        if is_tlv {
            params_def::parse_tlv(s, params, params_len);
        } else {
            params_def::set_defaults(s);
        }
    }
    0
}

/// Write `rx[from..to]` in chunks; the position reached, short of `to` when
/// the channel refused a chunk.
fn write_out(sys: &SyscallTable, s: &State, from: usize, to: usize) -> usize {
    let mut at = from;
    while at < to {
        let want = (to - at).min(WRITE_CHUNK_BYTES);
        // SAFETY: `rx[at..at + want]` is readable.
        let written = unsafe { (sys.channel_write)(s.out_chan, s.rx.as_ptr().add(at), want) };
        if written <= 0 {
            break;
        }
        at += written as usize;
    }
    at
}

#[no_mangle]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    // SAFETY: the state `module_new` built, the step's alone for its duration.
    let s = unsafe { &mut *(state as *mut State) };
    // SAFETY: the syscall table the kernel handed `module_new`.
    let sys = unsafe { &*s.syscalls };
    if s.eof || s.out_chan < 0 {
        return StepReturn::Done;
    }
    // Open on the first step.
    if !s.opened {
        // SAFETY: a host import reading the `url_len` bytes it is given.
        let h = unsafe { host_fetch_open(s.url.as_ptr(), s.url_len as usize) };
        if h < 0 {
            s.eof = true;
            let msg = b"[fetch] open failed";
            // SAFETY: the syscall table and this module's own output; `msg`
            // is a readable slice.
            unsafe {
                dev_log(sys, 1, msg.as_ptr(), msg.len());
                dev_channel_set_err(sys, s.out_chan);
            }
            return StepReturn::Done;
        }
        s.handle = h;
        s.opened = true;
    }
    loop {
        // What the channel refused before goes first.
        if s.pending_pos < s.pending_len {
            let at = write_out(sys, s, s.pending_pos as usize, s.pending_len as usize);
            s.pending_pos = at as u32;
            if s.pending_pos < s.pending_len {
                return StepReturn::Continue;
            }
        }
        s.pending_pos = 0;
        s.pending_len = 0;

        // SAFETY: a host import writing at most the `rx` bytes it is given.
        let n = unsafe { host_fetch_recv(s.handle, s.rx.as_mut_ptr(), s.rx.len()) };
        if n == abi::answer::RETRY {
            return StepReturn::Continue;
        }
        if n <= 0 {
            // The end of the body, or a failure that leaves it short.
            s.eof = true;
            if s.handle >= 0 {
                // SAFETY: a host import.
                unsafe { host_fetch_close(s.handle) };
                s.handle = -1;
            }
            // SAFETY: the syscall table and this module's own output.
            unsafe {
                if n == 0 {
                    dev_channel_set_hup(sys, s.out_chan);
                } else {
                    dev_channel_set_err(sys, s.out_chan);
                }
            }
            return StepReturn::Done;
        }
        let total = n as usize;
        let at = write_out(sys, s, 0, total);
        if at < total {
            s.pending_pos = at as u32;
            s.pending_len = total as u32;
            return StepReturn::Continue;
        }
    }
}

fluxor_rt::wasm_entry!();
