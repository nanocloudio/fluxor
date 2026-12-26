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
//! With `progress` wired, the module waits for the server's answer before
//! the first byte, says how large the body is and then how much of it has
//! been written to `bytes`. A record in the middle that the reader has no
//! room for is dropped; the first and the last are not.
//!
//! Host binding (`host_browser_fetch` in `host_shims.js`):
//! `host_fetch_open(url, url_len)` starts the request and answers a handle;
//! `host_fetch_recv(handle, buf, len)` answers the bytes it copied, `RETRY`
//! while nothing more has arrived, `0` at the end of the body and any other
//! negative on a failure; `host_fetch_total(handle, out)` writes the body's
//! size as eight little-endian bytes and answers 8, `RETRY` before the
//! server has answered and any other negative when no size is known;
//! `host_fetch_close(handle)` releases the handle.
//! The host wakes the module as the response arrives.

#![no_std]

use core::ffi::c_void;

use abi::contracts::transfer::{self, Progress};
use abi::SyscallTable;
use fluxor_abi as abi;
use fluxor_rt::*;

extern "C" {
    fn host_fetch_open(url_ptr: *const u8, url_len: usize) -> i32;
    fn host_fetch_recv(handle: i32, buf: *mut u8, len: usize) -> i32;
    fn host_fetch_total(handle: i32, out: *mut u8) -> i32;
    fn host_fetch_close(handle: i32) -> i32;
}

const RX_BUF_BYTES: usize = 4096;
const URL_BUF_BYTES: usize = 256;
/// Bytes one `channel_write` offers: small enough to fit a default 2 KiB
/// ring even while its consumer is part-way through draining it.
const WRITE_CHUNK_BYTES: usize = 512;
/// Bytes between two progress records for a body of unknown size, and the
/// least between two for any body.
const PROGRESS_UNSIZED: u64 = 64 * 1024;
const PROGRESS_LEAST: u64 = 4 * 1024;

/// Nothing has been said of the body.
const SAY_FIRST: u8 = 0;
/// The body is arriving.
const SAY_MOVING: u8 = 1;
/// The body is over and its last record has not gone out.
const SAY_LAST: u8 = 2;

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
    /// The `progress` output; negative when it is not wired.
    progress: i32,
    /// `SAY_*`.
    say: u8,
    /// `transfer::STATE_*` the body ended in.
    ended: u8,
    /// The body's size is `total`.
    sized: bool,
    /// Bytes written to `bytes`, and how many the last record told of.
    moved: u64,
    told: u64,
    total: u64,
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
        s.progress = dev_channel_port(&*s.syscalls, 1, 1);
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

/// Write one progress record: whether it is out. True with no reader.
fn tell(sys: &SyscallTable, s: &mut State, state: u8) -> bool {
    if s.progress < 0 {
        return true;
    }
    let record = transfer::encode(&Progress {
        state,
        moved: s.moved,
        total: s.sized.then_some(s.total),
    });
    // SAFETY: `record` is readable for the length passed.
    let wrote = unsafe { (sys.channel_write)(s.progress, record.as_ptr(), record.len()) };
    if wrote != record.len() as i32 {
        return false;
    }
    s.told = s.moved;
    true
}

/// Say how large the body is, once the server has answered: whether that is
/// done.
fn tell_first(sys: &SyscallTable, s: &mut State) -> bool {
    if s.progress >= 0 {
        let mut total = [0u8; 8];
        // SAFETY: a host import writing the eight bytes it is given.
        let n = unsafe { host_fetch_total(s.handle, total.as_mut_ptr()) };
        if n == abi::answer::RETRY {
            return false;
        }
        s.sized = n == total.len() as i32;
        if s.sized {
            s.total = u64::from_le_bytes(total);
        }
    }
    tell(sys, s, transfer::STATE_MOVING)
}

/// Say how far the body has come, when it is far enough past the last time.
fn tell_moving(sys: &SyscallTable, s: &mut State) {
    let step = if s.sized {
        (s.total >> 8).max(PROGRESS_LEAST)
    } else {
        PROGRESS_UNSIZED
    };
    if s.moved.wrapping_sub(s.told) >= step {
        tell(sys, s, transfer::STATE_MOVING);
    }
}

/// End `progress` with the body's last record: whether it is out.
fn tell_last(sys: &SyscallTable, s: &mut State) -> bool {
    if s.ended == transfer::STATE_DONE {
        s.sized = true;
        s.total = s.moved;
    }
    if !tell(sys, s, s.ended) {
        return false;
    }
    if s.progress >= 0 {
        // SAFETY: the syscall table and this module's own output.
        unsafe { dev_channel_set_hup(sys, s.progress) };
    }
    true
}

/// End `bytes`, then `progress`.
fn end(sys: &SyscallTable, s: &mut State, whole: bool) -> StepReturn {
    // SAFETY: the syscall table and this module's own output.
    unsafe {
        if whole {
            dev_channel_set_hup(sys, s.out_chan);
        } else {
            dev_channel_set_err(sys, s.out_chan);
        }
    }
    s.ended = if whole {
        transfer::STATE_DONE
    } else {
        transfer::STATE_FAILED
    };
    s.say = SAY_LAST;
    finish(sys, s)
}

fn finish(sys: &SyscallTable, s: &mut State) -> StepReturn {
    if !tell_last(sys, s) {
        return StepReturn::Continue;
    }
    s.eof = true;
    StepReturn::Done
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
    if s.say == SAY_LAST {
        return finish(sys, s);
    }
    // Open on the first step.
    if !s.opened {
        // SAFETY: a host import reading the `url_len` bytes it is given.
        let h = unsafe { host_fetch_open(s.url.as_ptr(), s.url_len as usize) };
        if h < 0 {
            let msg = b"[fetch] open failed";
            // SAFETY: `msg` is a readable slice.
            unsafe { dev_log(sys, 1, msg.as_ptr(), msg.len()) };
            return end(sys, s, false);
        }
        s.handle = h;
        s.opened = true;
    }
    if s.say == SAY_FIRST {
        if !tell_first(sys, s) {
            return StepReturn::Continue;
        }
        s.say = SAY_MOVING;
    }
    loop {
        // What the channel refused before goes first.
        if s.pending_pos < s.pending_len {
            let from = s.pending_pos as usize;
            let at = write_out(sys, s, from, s.pending_len as usize);
            s.pending_pos = at as u32;
            s.moved += (at - from) as u64;
            tell_moving(sys, s);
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
            if s.handle >= 0 {
                // SAFETY: a host import.
                unsafe { host_fetch_close(s.handle) };
                s.handle = -1;
            }
            return end(sys, s, n == 0);
        }
        let total = n as usize;
        let at = write_out(sys, s, 0, total);
        s.moved += at as u64;
        tell_moving(sys, s);
        if at < total {
            s.pending_pos = at as u32;
            s.pending_len = total as u32;
            return StepReturn::Continue;
        }
    }
}

fluxor_rt::wasm_entry!();
