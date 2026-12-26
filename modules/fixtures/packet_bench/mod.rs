//! packet_bench — what a packet costs in the key vault. See `manifest.toml`.

#![no_std]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

use abi::contracts::key_vault as kv;

/// The header a voice packet carries, clear.
const HEAD: usize = 12;
/// What is authenticated behind it.
const TAIL: [u8; 4] = [0, 0, 0, 7];
const REPORT_MS: u64 = 5000;
/// Bytes swept to put other code out of the flash cache: RP2350's 16 KiB.
const SWEEP: usize = 16 * 1024;

const SUITES: [u16; 3] = [
    kv::suite::AES128_CTR_HMAC_SHA1_80,
    kv::suite::AES128_GCM_SALTED,
    kv::suite::AES256_GCM_SALTED,
];

static SWEPT: [u8; SWEEP] = [0xA7; SWEEP];

#[derive(Clone, Copy)]
struct Figures {
    /// The call that stored the key, and the one that made another of its
    /// kind from a secret, each with the cache swept.
    key: u32,
    derive: u32,
    /// The longest call with the cache swept, and the shortest without:
    /// sealing, then opening.
    cold: [u32; 2],
    warm: [u32; 2],
    /// The vault's refusal; 0 for none.
    rc: i32,
}

impl Figures {
    const NONE: Self = Self {
        key: 0,
        derive: 0,
        cold: [0; 2],
        warm: [u32::MAX; 2],
        rc: 0,
    };
}

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    len: u16,
    rounds: u8,
    /// The secret keys are made from, once stored; and the key in use.
    secret: i32,
    handle: i32,
    /// The suite being measured; `SUITES.len()` when all are.
    at: u8,
    /// Calls made on it.
    calls: u16,
    swept: u32,
    failed: u8,
    last_report_ms: u64,
    figures: [Figures; SUITES.len()],
    nonce: [u8; kv::packet::NONCE_LEN],
    tag: [u8; kv::packet::TAG_LEN],
    data: [u8; kv::packet::MAX_LEN],
}

mod params_def {
    use super::*;
    fluxor_rt::define_params! {
        State;

        1, len, u16, 180, range 13..=1500
            => |s, d, len| { s.len = p_u16(d, len, 0, 180).clamp(13, 1500); };

        2, rounds, u8, 32, range 1..=100
            => |s, d, len| { s.rounds = p_u8(d, len, 0, 32).clamp(1, 100); };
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
        s.secret = -1;
        s.handle = -1;
        s.figures = [Figures::NONE; SUITES.len()];
        let is_tlv =
            !params.is_null() && params_len >= 4 && *params == 0xFE && *params.add(1) == 0x01;
        if is_tlv {
            params_def::parse_tlv(s, params, params_len);
        } else {
            params_def::set_defaults(s);
        }
        fill(s);
        0
    }
}

/// The packet's text: each byte its offset's.
fn fill(s: &mut State) {
    for (i, b) in s.data.iter_mut().enumerate() {
        *b = i as u8 ^ 0x5A;
    }
}

fn intact(s: &State) -> bool {
    let n = usize::from(s.len).min(s.data.len());
    s.data[..n]
        .iter()
        .enumerate()
        .all(|(i, b)| *b == i as u8 ^ 0x5A)
}

/// Read a cache's worth of flash.
fn sweep(s: &mut State) {
    let mut i = 0;
    while i < SWEEP {
        // SAFETY: `i` is inside the table.
        s.swept = s.swept.wrapping_add(u32::from(unsafe {
            core::ptr::read_volatile(SWEPT.as_ptr().add(i))
        }));
        i += 8;
    }
}

/// A key of `suite` that both seals and opens.
unsafe fn store(s: &State, suite: u16) -> i32 {
    let sys = &*s.syscalls;
    let len = match suite {
        kv::suite::AES128_CTR_HMAC_SHA1_80 => 50,
        kv::suite::AES128_GCM_SALTED => 28,
        _ => 44,
    };
    let mut arg = kv::store::encode(suite, kv::usage::SEAL | kv::usage::OPEN);
    let mut key = [0u8; 50];
    for (i, b) in key.iter_mut().enumerate() {
        *b = 0x30 ^ i as u8;
    }
    (sys.provider_call)(
        -1,
        kv::STORE,
        arg.as_mut_ptr(),
        arg.len(),
        key.as_mut_ptr(),
        len,
    )
}

/// A secret long enough for a key of any suite.
unsafe fn store_secret(s: &State) -> i32 {
    let mut arg = kv::store::encode(kv::suite::SECRET, kv::usage::DERIVE);
    let mut bytes = [0u8; kv::secret::MAX_LEN];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = 0x71 ^ i as u8;
    }
    ((*s.syscalls).provider_call)(
        -1,
        kv::STORE,
        arg.as_mut_ptr(),
        arg.len(),
        bytes.as_mut_ptr(),
        bytes.len(),
    )
}

/// Make a key of `suite` from the secret and let it go: the vault's answer,
/// and how long the making took.
unsafe fn derive(s: &State, suite: u16) -> (i32, u32) {
    use kv::derive_keystream::{encode, Part, MAX_ARG};
    let sys = &*s.syscalls;
    let (key, salt, mac) = match suite {
        kv::suite::AES128_CTR_HMAC_SHA1_80 => (16, 14, 20),
        kv::suite::AES128_GCM_SALTED => (16, 12, 0),
        _ => (32, 12, 0),
    };
    let part = |nonce: u8, len: u8| Part {
        nonce: [nonce; 12],
        len,
    };
    let parts = [part(0, key), part(1, salt), part(2, mac)];
    let parts = if mac == 0 { &parts[..2] } else { &parts[..] };
    let mut arg = [0u8; MAX_ARG];
    let Some(n) = encode(
        &mut arg,
        (suite, kv::usage::SEAL),
        (0, key),
        (key, salt),
        parts,
    ) else {
        return (abi::answer::INVALID, 0);
    };
    let from = dev_micros(sys);
    let h = (sys.provider_call)(
        s.secret,
        kv::DERIVE_KEYSTREAM,
        arg.as_mut_ptr(),
        n,
        core::ptr::null_mut(),
        0,
    );
    let took = dev_micros(sys).saturating_sub(from) as u32;
    if h >= 0 {
        destroy(s, h);
    }
    (h, took)
}

unsafe fn destroy(s: &State, handle: i32) {
    ((*s.syscalls).provider_call)(
        handle,
        kv::DESTROY,
        core::ptr::null_mut(),
        0,
        core::ptr::null_mut(),
        0,
    );
}

/// One call on the packet, and how long it took.
unsafe fn call(s: &mut State, op: u32) -> (i32, u32) {
    let sys = &*s.syscalls;
    let mut arg = [0u8; kv::packet::MAX_ARG];
    let Some(n) = kv::packet::encode(&mut arg, &s.nonce, &s.tag, HEAD as u16, &TAIL) else {
        return (abi::answer::INVALID, 0);
    };
    let from = dev_micros(sys);
    let rc = (sys.provider_call)(
        s.handle,
        op,
        arg.as_mut_ptr(),
        n,
        s.data.as_mut_ptr(),
        usize::from(s.len),
    );
    let took = dev_micros(sys).saturating_sub(from) as u32;
    if let Some(t) = kv::packet::tag(&arg) {
        s.tag = t;
    }
    (rc, took)
}

unsafe fn put(line: &mut [u8; 128], at: usize, b: &[u8]) -> usize {
    let n = b.len().min(line.len().saturating_sub(at));
    line[at..at + n].copy_from_slice(&b[..n]);
    at + n
}

unsafe fn put_dec(line: &mut [u8; 128], at: usize, v: u32) -> usize {
    if at + 10 > line.len() {
        return at;
    }
    at + fmt_u32_raw(line.as_mut_ptr().add(at), v)
}

unsafe fn fail(s: &mut State, what: &[u8]) {
    let mut line = [0u8; 128];
    let mut n = put(&mut line, 0, b"[packet_bench] FAIL suite=");
    n = put_dec(&mut line, n, u32::from(SUITES[usize::from(s.at)]));
    n = put(&mut line, n, b" ");
    n = put(&mut line, n, what);
    dev_log(&*s.syscalls, 1, line.as_ptr(), n);
    s.failed = 1;
}

unsafe fn report(s: &State) {
    for (suite, f) in SUITES.iter().zip(s.figures.iter()) {
        let mut line = [0u8; 128];
        let mut n = put(&mut line, 0, b"[packet_bench] suite=");
        n = put_dec(&mut line, n, u32::from(*suite));
        n = put(&mut line, n, b" len=");
        n = put_dec(&mut line, n, u32::from(s.len));
        if f.rc < 0 {
            n = put(&mut line, n, b" refused rc=-");
            n = put_dec(&mut line, n, f.rc.unsigned_abs());
        } else {
            n = put(&mut line, n, b" key_us=");
            n = put_dec(&mut line, n, f.key);
            n = put(&mut line, n, b" derive_us=");
            n = put_dec(&mut line, n, f.derive);
            for (name, op) in [(&b" seal_us="[..], 0), (&b" open_us="[..], 1)] {
                n = put(&mut line, n, name);
                n = put_dec(&mut line, n, f.cold[op]);
                n = put(&mut line, n, b"/");
                n = put_dec(&mut line, n, f.warm[op]);
            }
        }
        dev_log(&*s.syscalls, 3, line.as_ptr(), n);
    }
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the instance block this module's
/// `module_new` initialised, live and exclusively this module's for the call.
#[unsafe(no_mangle)]
#[link_section = ".text.module_step"]
pub unsafe extern "C" fn module_step(state: *mut c_void) -> StepReturn {
    let s = &mut *(state as *mut State);
    let sys = &*s.syscalls;
    if s.failed != 0 {
        return StepReturn::Continue;
    }
    if usize::from(s.at) == SUITES.len() {
        let now = dev_millis(sys);
        if s.last_report_ms == 0 || now.saturating_sub(s.last_report_ms) >= REPORT_MS {
            s.last_report_ms = now.max(1);
            report(s);
        }
        dev_wake_in(sys, REPORT_MS as u32 * 1000);
        return StepReturn::Continue;
    }
    measure(s);
    dev_wake_in(&*s.syscalls, 1000);
    StepReturn::Continue
}

/// One call: seals and opens in turn, the first `rounds` of each behind a
/// swept cache.
unsafe fn measure(s: &mut State) {
    let which = usize::from(s.at);
    if s.secret < 0 {
        let h = store_secret(s);
        // A vault that offers no packet suite offers no secret, and says so
        // of each suite below.
        if h >= 0 {
            s.secret = h;
        } else if h == answer::RETRY {
            return;
        }
    }
    if s.handle < 0 && s.secret >= 0 && s.figures[which].derive == 0 {
        sweep(s);
        let (h, took) = derive(s, SUITES[which]);
        if h < 0 {
            return fail(s, b"no key was made from the secret");
        }
        s.figures[which].derive = took.max(1);
        return;
    }
    if s.handle < 0 {
        sweep(s);
        let from = dev_micros(&*s.syscalls);
        let h = store(s, SUITES[which]);
        s.figures[which].key = dev_micros(&*s.syscalls).saturating_sub(from) as u32;
        if h == answer::RETRY {
            return;
        }
        if h < 0 {
            s.figures[which].rc = h;
            s.at += 1;
            return;
        }
        s.handle = h;
        s.calls = 0;
        sweep(s);
        return;
    }
    let op = usize::from(s.calls % 2);
    let cold = s.calls < 2 * u16::from(s.rounds);
    let (rc, took) = call(
        s,
        if op == 0 {
            kv::SEAL_PACKET
        } else {
            kv::OPEN_PACKET
        },
    );
    if rc < 0 {
        if s.calls == 0 {
            s.figures[which].rc = rc;
            next_suite(s);
        } else {
            fail(s, b"a call refused what the first took");
        }
        return;
    }
    if op == 0 {
        if intact(s) {
            return fail(s, b"sealed nothing");
        }
    } else {
        if !intact(s) {
            return fail(s, b"opened to another text");
        }
        for b in s.nonce.iter_mut() {
            *b = b.wrapping_add(1);
        }
    }
    let f = &mut s.figures[which];
    if cold {
        f.cold[op] = f.cold[op].max(took);
    } else {
        f.warm[op] = f.warm[op].min(took);
    }
    s.calls += 1;
    if s.calls == 4 * u16::from(s.rounds) {
        next_suite(s);
    } else if s.calls < 2 * u16::from(s.rounds) {
        sweep(s);
    }
}

unsafe fn next_suite(s: &mut State) {
    destroy(s, s.handle);
    s.handle = -1;
    s.at += 1;
    fill(s);
}

fluxor_rt::wasm_entry!();
