//! asset_probe: opens the two assets its params name through the node's
//! `fs`, reads each whole and logs its size and digest.
//!
//! A buffer of work a step. An answer of `RETRY` (a browser's `fs` answers
//! one until the bytes are in hand) is asked again on the next step.

#![no_std]

use core::ffi::c_void;

use abi::registry::fs;
use abi::SyscallTable;
use fluxor_abi as abi;
use fluxor_rt::asset::{self, Asset};
use fluxor_rt::*;
pub use fluxor_sdk::crypto::sha256::*;

const ASSETS: usize = 2;
/// Bytes of a param's value kept: `asset://` and a 255-byte name, or a path.
const VALUE_MAX: usize = 9 + 255;
const CHUNK: usize = 1024;

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    /// The open file, or -1.
    file: i32,
    /// The asset being read.
    at: u8,
    size: u32,
    len: [u16; ASSETS],
    value: [[u8; VALUE_MAX]; ASSETS],
    sha: Sha256,
    buf: [u8; CHUNK],
}

mod params_def {
    use super::State;

    fluxor_rt::define_params! {
        State;
        1, first, str, 0 => |s, d, len| { super::keep(s, 0, d, len); };
        2, second, str, 0 => |s, d, len| { super::keep(s, 1, d, len); };
    }
}

/// Keep asset `i`'s value. One too long to keep is left out, as is one the
/// graph does not give.
fn keep(s: &mut State, i: usize, d: *const u8, len: usize) {
    let (Some(value), Some(kept)) = (s.value.get_mut(i), s.len.get_mut(i)) else {
        return;
    };
    if d.is_null() || len > VALUE_MAX {
        return;
    }
    // SAFETY: `d` names `len` bytes of the params blob.
    let given = unsafe { core::slice::from_raw_parts(d, len) };
    for (o, &b) in value.iter_mut().zip(given) {
        *o = b;
    }
    *kept = len as u16;
}

/// Log what became of asset `i`: `size=<n> sha=<hex8>`, or the answer that
/// ended it.
fn report(sys: &SyscallTable, i: u8, read: Result<(u32, [u8; 32]), i32>) {
    let mut line = [0u8; 96];
    let mut n = 0;
    let mut put = |b: &[u8]| {
        for &x in b {
            if let Some(o) = line.get_mut(n) {
                *o = x;
                n += 1;
            }
        }
    };
    put(b"[asset_probe] ");
    put(if i == 0 {
        b"first".as_slice()
    } else {
        b"second"
    });
    let mut digits = [0u8; 10];
    match read {
        Ok((size, sha)) => {
            put(b" size=");
            put(decimal(size, &mut digits));
            put(b" sha=");
            let mut hx = [0u8; 8];
            hex::encode(&sha[..4], &mut hx);
            put(&hx);
        }
        Err(rc) => {
            put(b" error=-");
            put(decimal(rc.unsigned_abs(), &mut digits));
        }
    }
    // SAFETY: `n` readable bytes of `line`.
    unsafe { dev_log(sys, 3, line.as_ptr(), n) };
}

/// `v` in decimal, at the end of `out`.
fn decimal(mut v: u32, out: &mut [u8; 10]) -> &[u8] {
    let mut at = out.len();
    loop {
        at -= 1;
        if let Some(o) = out.get_mut(at) {
            *o = b'0' + (v % 10) as u8;
        }
        v /= 10;
        if v == 0 || at == 0 {
            break;
        }
    }
    out.get(at..).unwrap_or_default()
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
    s.file = -1;
    s.sha = Sha256::new();
    if !params.is_null() && params_len > 0 {
        // SAFETY: `params_len` bytes at `params`.
        unsafe { params_def::parse_tlv(s, params, params_len) };
    }
    0
}

#[no_mangle]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    // SAFETY: the state `module_new` built, the step's alone for its duration.
    let s = unsafe { &mut *(state as *mut State) };
    // SAFETY: the table the kernel handed `module_new`, live for the
    // module's life.
    let sys = unsafe { &*s.syscalls };
    let i = usize::from(s.at);
    let (Some(value), Some(&len)) = (s.value.get_mut(i), s.len.get(i)) else {
        return StepReturn::Done;
    };
    if len == 0 {
        s.at += 1;
        return StepReturn::Burst;
    }

    if s.file < 0 {
        let value = value.get_mut(..usize::from(len)).unwrap_or_default();
        // SAFETY: the kernel's table, as this module was given it.
        let opened = match unsafe { asset::open(sys, value) } {
            // SAFETY: `value`'s bytes, which the provider reads for the call.
            Ok(Asset::Fs(_)) => unsafe {
                (sys.provider_call)(
                    -1,
                    fs::OPEN,
                    value.as_mut_ptr(),
                    value.len(),
                    core::ptr::null_mut(),
                    0,
                )
            },
            // A program is no file.
            Ok(_) => answer::INVALID,
            Err(rc) => rc,
        };
        if opened == answer::RETRY {
            return StepReturn::Continue;
        }
        if opened < 0 {
            report(sys, s.at, Err(opened));
            s.at += 1;
            return StepReturn::Burst;
        }
        s.file = opened;
        s.size = 0;
        s.sha = Sha256::new();
    }

    // SAFETY: `CHUNK` writable bytes of `buf`.
    let n = unsafe {
        (sys.provider_call)(
            s.file,
            fs::READ,
            core::ptr::null_mut(),
            0,
            s.buf.as_mut_ptr(),
            CHUNK,
        )
    };
    if n == answer::RETRY {
        return StepReturn::Continue;
    }
    if n > 0 {
        s.sha.update(s.buf.get(..n as usize).unwrap_or_default());
        s.size += n as u32;
        return StepReturn::Burst;
    }
    // SAFETY: a handle this module opened; no spans.
    unsafe {
        (sys.provider_call)(
            s.file,
            fs::CLOSE,
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
            0,
        )
    };
    s.file = -1;
    let read = if n < 0 {
        Err(n)
    } else {
        Ok((s.size, s.sha.clone().finalize()))
    };
    report(sys, s.at, read);
    s.at += 1;
    StepReturn::Burst
}

fluxor_rt::wasm_entry!();
