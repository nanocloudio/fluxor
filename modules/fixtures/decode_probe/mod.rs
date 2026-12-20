//! decode_probe: asks the `image_decode` provider for one decode and logs
//! each answer, so a test sees a consumer's call reach a provider and what
//! comes back.

#![no_std]

use core::ffi::c_void;

use abi::contracts::image_decode as img;
use abi::SyscallTable;
use fluxor_abi as abi;
use fluxor_rt::*;

/// The longest key the probe asks for.
const KEY_MAX: usize = 64;

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    key: [u8; KEY_MAX],
    key_len: u8,
    width: u16,
    height: u16,
    length: u32,
    /// The job, once asked; -1 before; a negative answer when refused.
    job: i32,
    asked: bool,
    done: bool,
    total: u32,
}

mod params_def {
    use super::{p_u16, p_u32, State, KEY_MAX};

    fluxor_rt::define_params! {
        State;

        1, key, str, 0, max 64
            => |s, d, len| {
                let n = len.min(KEY_MAX);
                for i in 0..n { s.key[i] = *d.add(i); }
                s.key_len = n as u8;
            };

        2, length, u32, 0
            => |s, d, len| { s.length = p_u32(d, len, 0, 0); };

        3, width, u16, 1
            => |s, d, len| { s.width = p_u16(d, len, 0, 1); };

        4, height, u16, 1
            => |s, d, len| { s.height = p_u16(d, len, 0, 1); };
    }
}

fluxor_rt::module_facts! { state: State }

/// A log line of a label and one signed number.
fn log_num(sys: &SyscallTable, label: &[u8], v: i64, tail: Option<u8>) {
    let mut line = [0u8; 80];
    let mut at = 0;
    for &b in label {
        line[at] = b;
        at += 1;
    }
    if v < 0 {
        line[at] = b'-';
        at += 1;
    }
    let mut digits = [0u8; 20];
    let mut n = 0;
    let mut m = v.unsigned_abs();
    loop {
        digits[n] = b'0' + (m % 10) as u8;
        n += 1;
        m /= 10;
        if m == 0 {
            break;
        }
    }
    while n > 0 {
        n -= 1;
        line[at] = digits[n];
        at += 1;
    }
    if let Some(b) = tail {
        for &c in b" first=" {
            line[at] = c;
            at += 1;
        }
        line[at] = hex::digit(b >> 4);
        line[at + 1] = hex::digit(b & 0xF);
        at += 2;
    }
    // SAFETY: `at` readable bytes of `line`.
    unsafe { dev_log(sys, 3, line.as_ptr(), at) };
}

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
    if state.is_null() || syscalls.is_null() || state_size < core::mem::size_of::<State>() {
        return abi::answer::INVALID;
    }
    // SAFETY: the caller's contract: `state` is `state_size` writable bytes
    // and `params` is `params_len` readable bytes when it is not null.
    unsafe {
        core::ptr::write_bytes(state, 0, core::mem::size_of::<State>());
        let s = &mut *(state as *mut State);
        s.syscalls = syscalls as *const SyscallTable;
        s.job = -1;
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

#[no_mangle]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    // SAFETY: the state `module_new` built, the step's alone for its duration.
    let s = unsafe { &mut *(state as *mut State) };
    // SAFETY: the syscall table the kernel handed `module_new`.
    let sys = unsafe { &*s.syscalls };
    if s.done {
        return StepReturn::Done;
    }
    if !s.asked {
        s.asked = true;
        let req = img::decode::Request {
            key: &s.key[..s.key_len as usize],
            offset: 0,
            length: s.length,
            width: s.width,
            height: s.height,
            format: img::format::RGB565,
        };
        let mut arg = [0u8; img::decode::arg_len(KEY_MAX)];
        let rc = match img::decode::encode(&mut arg, &req) {
            // SAFETY: `n` readable bytes of `arg`.
            Some(n) => unsafe {
                (sys.provider_call)(
                    -1,
                    img::DECODE,
                    arg.as_mut_ptr(),
                    n,
                    core::ptr::null_mut(),
                    0,
                )
            },
            None => abi::registry::answer::INVALID,
        };
        log_num(sys, b"[decode_probe] decode=", rc as i64, None);
        s.job = rc;
        if rc < 0 {
            s.done = true;
            return StepReturn::Done;
        }
        // The first read is the next pass's.
        // SAFETY: the syscall table the kernel handed `module_new`.
        unsafe { dev_wake_self(sys) };
        return StepReturn::Continue;
    }
    let mut buf = [0u8; 256];
    // SAFETY: `buf` is writable for its length.
    let n = unsafe {
        (sys.provider_call)(
            s.job,
            img::RECV,
            core::ptr::null_mut(),
            0,
            buf.as_mut_ptr(),
            buf.len(),
        )
    };
    if n == abi::registry::answer::RETRY {
        return StepReturn::Continue;
    }
    log_num(
        sys,
        b"[decode_probe] recv=",
        n as i64,
        (n > 0).then(|| buf[0]),
    );
    if n > 0 {
        s.total += n as u32;
        // SAFETY: the syscall table the kernel handed `module_new`.
        unsafe { dev_wake_self(sys) };
        return StepReturn::Continue;
    }
    s.done = true;
    log_num(sys, b"[decode_probe] done total=", s.total as i64, None);
    // SAFETY: a provider call with no spans.
    unsafe {
        (sys.provider_call)(
            s.job,
            img::CLOSE,
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
            0,
        )
    };
    StepReturn::Done
}

fluxor_rt::wasm_entry!();
