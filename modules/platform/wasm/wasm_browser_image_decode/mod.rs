//! wasm_browser_image_decode: the `image_decode` contract on the browser.
//! The page reads the named byte range of an object through the object
//! store `storage.object` serves (the written layer first, then a ranged
//! `fetch()` of the page origin) and decodes it with `createImageBitmap` +
//! `OffscreenCanvas`, scaled to the requested size and packed as RGB565.
//!
//! The encoded bytes stay in the page; this module holds only the job table
//! mapping each job handle to the page's job.
//!
//! Host binding (`wasm_browser_image_decode` in `host_shims.js`):
//! `host_image_decode_object(key, key_len, offset, length, width, height)`
//! starts a decode of `key[offset..offset + length]` and answers the page's
//! job handle, negative when it cannot start;
//! `host_image_decode_recv(handle, buf, len)` copies decoded pixels,
//! answering `> 0` bytes copied, `0` drained, `RETRY` still decoding,
//! `IO_FAILED` failed, `BAD_HANDLE` no such job; `host_image_decode_close(handle)`
//! releases a job (idempotent).

#![no_std]

use core::ffi::c_void;

use abi::contracts::image_decode as img;
use abi::registry::answer;
use abi::SyscallTable;
use fluxor_abi as abi;
use fluxor_rt::*;

extern "C" {
    fn host_image_decode_object(
        key_ptr: *const u8,
        key_len: usize,
        offset: u64,
        length: u32,
        width: u32,
        height: u32,
    ) -> i32;
    fn host_image_decode_recv(handle: i32, buf: *mut u8, len: usize) -> i32;
    fn host_image_decode_close(handle: i32) -> i32;
}

/// Decode jobs open at once, across every caller.
const JOBS: usize = 8;

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    /// The page's job handle for each open job, `-1` for a free entry.
    jobs: [i32; JOBS],
}

fluxor_rt::module_facts! { state: State }

impl State {
    /// The job entry a handle names, if it is one of this provider's open
    /// jobs.
    fn job_of(&self, handle: i32) -> Option<usize> {
        let slot = usize::try_from(handle).ok()?;
        (slot < JOBS && self.jobs[slot] >= 0).then_some(slot)
    }

    /// `DECODE`: start a job and answer its handle.
    fn decode(&mut self, arg: &[u8]) -> i32 {
        let Some(req) = img::decode::parse(arg) else {
            return answer::INVALID;
        };
        if req.format != img::format::RGB565 {
            return answer::WRONG_MODE;
        }
        let Some(slot) = self.jobs.iter().position(|h| *h < 0) else {
            return answer::NO_MEMORY;
        };
        // SAFETY: the key is a live slice for the call; the page copies it
        // before returning.
        let h = unsafe {
            host_image_decode_object(
                req.key.as_ptr(),
                req.key.len(),
                req.offset,
                req.length,
                u32::from(req.width),
                u32::from(req.height),
            )
        };
        if h < 0 {
            return answer::NO_DEVICE;
        }
        self.jobs[slot] = h;
        slot as i32
    }

    /// `RECV`: drain the job's pixels into `out`.
    fn recv(&mut self, handle: i32, out: &mut [u8]) -> i32 {
        let Some(slot) = self.job_of(handle) else {
            return answer::INVALID;
        };
        if out.is_empty() {
            return answer::INVALID;
        }
        // SAFETY: `out` is the call's data span, writable for its length;
        // the page writes at most `out.len()` bytes into it.
        let n = unsafe { host_image_decode_recv(self.jobs[slot], out.as_mut_ptr(), out.len()) };
        if n >= 0 || n == answer::RETRY {
            n
        } else {
            answer::IO_FAILED
        }
    }

    /// `CLOSE`: release the job.
    fn close(&mut self, handle: i32) -> i32 {
        let Some(slot) = self.job_of(handle) else {
            return answer::INVALID;
        };
        // SAFETY: a plain host call on the page's own job handle.
        unsafe { host_image_decode_close(self.jobs[slot]) };
        self.jobs[slot] = -1;
        answer::OK
    }
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes.
#[no_mangle]
#[link_section = ".text.module_new"]
pub unsafe extern "C" fn module_new(
    _in_chan: i32,
    _out_chan: i32,
    _ctrl_chan: i32,
    _params: *const u8,
    _params_len: usize,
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
    // SAFETY: the caller's contract: `state` is `state_size` writable bytes.
    unsafe {
        core::ptr::write(
            state as *mut State,
            State {
                syscalls: syscalls as *const SyscallTable,
                jobs: [-1; JOBS],
            },
        )
    };
    0
}

#[no_mangle]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    // SAFETY: the state `module_new` built, the step's alone for its duration.
    let s = unsafe { &*(state as *const State) };
    // The page steps this provider when a decode it answered RETRY for has
    // settled: the consumers told to call again are woken to ask.
    // SAFETY: the syscall table the kernel handed `module_new`.
    unsafe { dev_notify_waiters(&*s.syscalls) };
    StepReturn::Continue
}

/// The `image_decode` contract's dispatch: `DECODE`, `RECV`, `CLOSE`.
///
/// # Safety
/// `state` is the state `module_new` built; `arg` and `data` are valid
/// (and, for `data`, writable) for their lengths for the call, and disjoint.
#[link_section = ".text.module_provider_dispatch"]
#[export_name = "module_provider_dispatch"]
pub unsafe extern "C" fn image_decode_dispatch(
    state: *mut u8,
    handle: i32,
    opcode: u32,
    arg: *mut u8,
    arg_len: usize,
    data: *mut u8,
    data_len: usize,
) -> i32 {
    if state.is_null() {
        return answer::INVALID;
    }
    // SAFETY: the caller's contract.
    let s = unsafe { &mut *(state as *mut State) };
    match opcode {
        img::DECODE => {
            let arg: &[u8] = if arg.is_null() || arg_len == 0 {
                &[]
            } else {
                // SAFETY: the caller's contract.
                unsafe { core::slice::from_raw_parts(arg, arg_len) }
            };
            s.decode(arg)
        }
        img::RECV => {
            let out: &mut [u8] = if data.is_null() || data_len == 0 {
                &mut []
            } else {
                // SAFETY: the caller's contract.
                unsafe { core::slice::from_raw_parts_mut(data, data_len) }
            };
            s.recv(handle, out)
        }
        img::CLOSE => s.close(handle),
        _ => answer::UNKNOWN_OP,
    }
}

fluxor_rt::wasm_entry!(dispatch: image_decode_dispatch);
