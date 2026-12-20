//! vault_probe — does a node keep its keys? See `manifest.toml`.

#![no_std]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

use abi::contracts::key_vault as kv;

const USAGE: u32 = kv::usage::SIGN | kv::usage::EXPORT_PUBLIC | kv::usage::PERSIST;
const MAX_LABEL: usize = 64;
const REPORT_MS: u64 = 5000;
/// The bytes signed: a P-256 digest, an Ed25519 message.
const SIGNED: [u8; 32] = [0x5a; 32];

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    label: [u8; MAX_LABEL],
    label_len: u8,
    suite: u16,
    signs: u8,
    signed: u8,
    handle: i32,
    opened: u8,
    sign_calls: u32,
    done: u8,
    custody: u8,
    persisted: u8,
    waits: u32,
    rc: i32,
    pub_key: [u8; 8],
    last_report_ms: u64,
}

mod params_def {
    use super::*;
    fluxor_rt::define_params! {
        State;

        1, label, str, 0
            => |s, d, len| {
                if len == 0 || len > super::MAX_LABEL { return; }
                let mut i = 0usize;
                while i < len { *s.label.as_mut_ptr().add(i) = *d.add(i); i += 1; }
                s.label_len = len as u8;
            };

        2, suite, u16, 2
            => |s, d, len| { s.suite = p_u16(d, len, 0, 2); };

        3, signs, u8, 0
            => |s, d, len| { s.signs = p_u8(d, len, 0, 0); };
    }
}

fluxor_rt::module_facts! { state: State }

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
        if syscalls.is_null() || state.is_null() || state_size < core::mem::size_of::<State>() {
            return abi::answer::INVALID;
        }
        let s = &mut *(state as *mut State);
        core::ptr::write_bytes(
            core::ptr::from_mut(s).cast::<u8>(),
            0,
            core::mem::size_of::<State>(),
        );
        s.syscalls = syscalls as *const SyscallTable;
        let is_tlv =
            !params.is_null() && params_len >= 4 && *params == 0xFE && *params.add(1) == 0x01;
        if is_tlv {
            params_def::parse_tlv(s, params, params_len);
        } else {
            params_def::set_defaults(s);
        }
        if s.label_len == 0 {
            let d = b"fluxor/vault_probe";
            let mut i = 0usize;
            while i < d.len() {
                s.label[i] = d[i];
                i += 1;
            }
            s.label_len = d.len() as u8;
        }
        0
    }
}

/// Append `v` as decimal; the new length.
unsafe fn put_dec(out: *mut u8, at: usize, v: u64) -> usize {
    at + fmt_u32_raw(out.add(at), v as u32)
}

unsafe fn put(out: *mut u8, at: usize, b: &[u8]) -> usize {
    let mut i = 0usize;
    while i < b.len() {
        *out.add(at + i) = b[i];
        i += 1;
    }
    at + b.len()
}

unsafe fn report(s: &State) {
    let sys = &*s.syscalls;
    let mut line = [0u8; 128];
    let p = line.as_mut_ptr();
    let mut n;
    if s.rc < 0 {
        n = put(p, 0, b"[vault_probe] FAIL rc=-");
        n = put_dec(p, n, s.rc.unsigned_abs() as u64);
        dev_log(sys, 4, p, n);
        return;
    }
    n = put(p, 0, b"[vault_probe] key waits=");
    n = put_dec(p, n, u64::from(s.waits));
    n = put(p, n, b" pub=");
    let mut i = 0usize;
    while i < 8 {
        let b = s.pub_key[i];
        *p.add(n) = hex::digit(b >> 4);
        *p.add(n + 1) = hex::digit(b & 15);
        n += 2;
        i += 1;
    }
    n = put(p, n, b" custody=");
    n = put_dec(p, n, u64::from(s.custody));
    n = put(p, n, b" persisted=");
    n = put_dec(p, n, u64::from(s.persisted));
    if s.signs != 0 {
        n = put(p, n, b" suite=");
        n = put_dec(p, n, u64::from(s.suite));
        n = put(p, n, b" signed=");
        n = put_dec(p, n, u64::from(s.signed));
        n = put(p, n, b" calls=");
        n = put_dec(p, n, u64::from(s.sign_calls));
    }
    dev_log(sys, 3, p, n);
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the instance block this module's
/// `module_new` initialised, live and exclusively this module's for the call.
#[unsafe(no_mangle)]
#[link_section = ".text.module_step"]
pub unsafe extern "C" fn module_step(state: *mut c_void) -> StepReturn {
    let s = &mut *(state as *mut State);
    let sys = &*s.syscalls;
    if s.done != 0 {
        let now = dev_millis(sys);
        if now.saturating_sub(s.last_report_ms) >= REPORT_MS {
            s.last_report_ms = now;
            report(s);
        }
    } else {
        let before = (s.opened, s.signed);
        if s.opened != 0 {
            sign_step(s);
        } else {
            open_step(s);
        }
        if s.done == 0 && (s.opened, s.signed) != before {
            dev_wake_self(sys);
        }
        // A vault that answered RETRY wakes it when it can serve.
    }
    if s.done != 0 {
        let now = dev_millis(sys);
        let left = REPORT_MS - now.saturating_sub(s.last_report_ms).min(REPORT_MS);
        dev_wake_in(sys, (left.max(1) as u32) * 1000);
    }
    StepReturn::Continue
}

/// Open (or generate) the key, and read what the vault says of it.
unsafe fn open_step(s: &mut State) {
    let sys = &*s.syscalls;
    let ll = s.label_len as usize;
    let mut arg = [0u8; kv::open::MAX_ARG];
    let mut pub_out = [0u8; 128];
    let req = kv::open::Request {
        suite: s.suite,
        usage: USAGE,
        flags: 0,
        label: &s.label[..ll],
    };
    let Some(n) = kv::open::encode(&mut arg, &req) else {
        s.done = 1;
        s.rc = -22;
        report(s);
        return;
    };
    let h = (sys.provider_call)(
        -1,
        kv::OPEN_OR_GENERATE,
        arg.as_mut_ptr(),
        n,
        pub_out.as_mut_ptr(),
        pub_out.len(),
    );
    if h == answer::RETRY {
        s.waits = s.waits.wrapping_add(1);
        return;
    }
    if h < 0 {
        s.done = 1;
        s.last_report_ms = dev_millis(sys);
        s.rc = h;
        report(s);
        return;
    }
    let mut i = 0usize;
    while i < 8 {
        s.pub_key[i] = pub_out[i];
        i += 1;
    }
    let mut d = [0u8; kv::describe::ARG_LEN];
    if (sys.provider_call)(
        h,
        kv::DESCRIBE,
        d.as_mut_ptr(),
        d.len(),
        core::ptr::null_mut(),
        0,
    ) >= 0
    {
        if let Some(described) = kv::describe::parse(&d) {
            s.custody = described.custody;
            s.persisted = described.persisted;
        }
    }
    if s.signs == 0 {
        s.done = 1;
        s.last_report_ms = dev_millis(sys);
        report(s);
    } else {
        s.handle = h;
        s.opened = 1;
    }
}

/// One `SIGN` call on the opened key, asked again while the vault answers
/// RETRY; `signs` signatures, then the report.
unsafe fn sign_step(s: &mut State) {
    let sys = &*s.syscalls;
    let mode = if s.suite == kv::suite::P256 {
        kv::sign_mode::DIGEST
    } else {
        kv::sign_mode::RAW
    };
    let mut arg = kv::sign::encode(mode, SIGNED.len() as u32);
    let mut data = [0u8; 128];
    let mut i = 0usize;
    while i < SIGNED.len() {
        data[i] = SIGNED[i];
        i += 1;
    }
    s.sign_calls = s.sign_calls.wrapping_add(1);
    let rc = (sys.provider_call)(
        s.handle,
        kv::SIGN,
        arg.as_mut_ptr(),
        arg.len(),
        data.as_mut_ptr(),
        data.len(),
    );
    if rc == answer::RETRY {
        return;
    }
    if rc < 0 {
        s.rc = rc;
    } else {
        s.signed = s.signed.wrapping_add(1);
        if s.signed < s.signs {
            return;
        }
    }
    s.done = 1;
    s.last_report_ms = dev_millis(sys);
    report(s);
}

fluxor_rt::wasm_entry!();
