//! Write one store object at boot — the bare-metal counterpart of a process
//! host's `FLUXOR_STORE_DIR` log.
//!
//! On a process host an E2E seeds the store by appending to its log before the runtime
//! starts: single writer, runtime down. Bare metal has no log and no
//! filesystem, so a graph that wants to exercise a store-driven chain has
//! nothing to react to — the store comes up empty and every source sits idle,
//! correctly and uselessly.
//!
//! This writes its `key` = `value` once, on its first step, and then does
//! nothing. It is a FIXTURE: in a real deployment objects arrive from whatever
//! writes them, and seeding from a graph parameter is how a test supplies a
//! precondition that would otherwise have to be created by that writer.
//!
//! `value` is the body as text; `value_hex` is the body as hex, for an object
//! that is not text (a key frame, a binary record). Both are chunked, so a body
//! may be longer than one parameter entry (up to 1 KiB).
//!
//! A store that is not ready yet (`RETRY` — a disk-backed store still
//! mounting its volume) is asked again on later steps, like a write still in
//! progress; any other answer is final.
//!
//! Writes ONCE, not every step: a repeated PUT bumps the revision each time,
//! which would wake every watcher on the prefix forever and make an idle graph
//! look busy.

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

// The opcode comes from the contract this fixture drives, not from a
// literal: a seeder that restates the wire can write against its own copy.
const OBJ_PUT: u32 = abi::contracts::storage::object::PUT;
use abi::contracts::storage::object::{write_answer, WriteAnswer};
/// The contract's one key bound: a key this seeds is one every store holds.
const MAX_KEY: usize = abi::contracts::storage::handle::STORAGE_KEY_MAX;
const MAX_VALUE: usize = 1024;
/// Milliseconds between heartbeats.
const BEAT_MS: u32 = 1000;
/// A `PUT` of a key of `MAX_KEY` bytes and nothing else: the record and the
/// fence trailer.
const PUT_ARG_MAX: usize = abi::contracts::storage::object::put::arg_len(MAX_KEY, 0, 0, 0);

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    key: [u8; MAX_KEY],
    key_len: u32,
    /// A parameter that did not fit its field: reported, never truncated,
    /// because a cut key or value is a different object.
    too_long: u8,
    value: [u8; MAX_VALUE],
    value_len: u32,
    /// The first digit of a `value_hex` byte whose second digit is still to
    /// come (the next chunk), or `NO_NIBBLE`.
    hex_pending: u8,
    written: u32,
    /// Heartbeats said, and the clock in ms at the last one.
    beats: u32,
    beat_ms: u32,
    /// Write no earlier than this, in ms since boot (`after_ms`).
    after_ms: u32,
    rc: i32,
}

mod params_def {
    use super::ptr_copy;
    use super::State;
    use super::MAX_KEY;
    use super::MAX_VALUE;

    fluxor_rt::define_params! {
        State;

        1, key, str, 0
            => |s, d, len| {
                if len > MAX_KEY {
                    s.too_long = 1;
                    s.key_len = 0;
                } else {
                    s.key_len = len as u32;
                    if len > 0 { ptr_copy(s.key.as_mut_ptr(), d, len); }
                }
            };

        // Both are chunked (`str_chunked`): a body past one parameter entry
        // (255 bytes) arrives as several, each appended in order.
        2, value, str_chunked, 0
            => |s, d, len| {
                let at = s.value_len as usize;
                if at + len > MAX_VALUE {
                    s.too_long = 1;
                } else {
                    if len > 0 { ptr_copy(s.value.as_mut_ptr().add(at), d, len); }
                    s.value_len = (at + len) as u32;
                }
            };

        3, value_hex, str_chunked, 0
            => |s, d, len| {
                // Two digits per byte. A chunk may end between the two digits
                // of a byte, so the odd digit waits in `hex_pending` for the
                // next one; a non-hex digit is a params mistake, reported like
                // an oversized value.
                let mut i = 0usize;
                while i < len {
                    let Some(n) = fluxor_abi::wire::hex::nibble(*d.add(i)) else {
                        s.too_long = 1;
                        return;
                    };
                    if s.hex_pending == super::NO_NIBBLE {
                        s.hex_pending = n;
                    } else {
                        let at = s.value_len as usize;
                        if at >= MAX_VALUE {
                            s.too_long = 1;
                            return;
                        }
                        s.value[at] = (s.hex_pending << 4) | n;
                        s.value_len = (at + 1) as u32;
                        s.hex_pending = super::NO_NIBBLE;
                    }
                    i += 1;
                }
            };

        // Hold the write until this many wall-clock milliseconds after boot:
        // a seed that changes what the graph does (a key, say) can wait until
        // the board's telemetry is up, so whatever it sets off is observed.
        4, after_ms, u32, 0
            => |s, d, len| { s.after_ms = super::p_u32(d, len, 0, 0); };
    }
}

const NO_NIBBLE: u8 = 0xFF;

#[inline(always)]
unsafe fn ptr_copy(dst: *mut u8, src: *const u8, n: usize) {
    core::ptr::copy_nonoverlapping(src, dst, n);
}

fluxor_rt::module_facts! { state: State }

/// # Safety
/// Kernel module-ABI entry point.
#[cfg_attr(not(feature = "host-test"), no_mangle)]
#[cfg_attr(not(feature = "host-test"), link_section = ".text.module_new")]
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
        if syscalls.is_null() || state.is_null() {
            return abi::answer::INVALID;
        }
        if state_size < core::mem::size_of::<State>() {
            return abi::answer::NO_MEMORY;
        }
        let s = &mut *(state as *mut State);
        s.syscalls = syscalls as *const SyscallTable;
        s.key_len = 0;
        s.value_len = 0;
        s.hex_pending = NO_NIBBLE;
        s.too_long = 0;
        s.written = 0;
        s.beats = 0;
        s.beat_ms = 0;
        s.after_ms = 0;
        s.rc = 0;
        params_def::set_defaults(s);
        params_def::parse_tlv(s, params, params_len);
        // An odd number of hex digits left half a byte.
        if s.hex_pending != NO_NIBBLE {
            s.too_long = 1;
        }
        0
    }
}

#[cfg_attr(not(feature = "host-test"), no_mangle)]
#[cfg_attr(not(feature = "host-test"), link_section = ".text.module_step")]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    unsafe {
        if state.is_null() {
            return StepReturn::error(abi::answer::FAILED);
        }
        let s = &mut *(state as *mut State);
        if s.syscalls.is_null() {
            return StepReturn::error(abi::answer::FAILED);
        }
        let sys = &*s.syscalls;
        let now = dev_millis(sys);
        // Unconditional heartbeat, ahead of every other check: "did this module
        // step at all" and "did it do its work" are different questions, and
        // answering only the second leaves silence meaning both.
        let beat = s.beats == 0 || (now as u32).wrapping_sub(s.beat_ms) >= BEAT_MS;
        if beat {
            s.beats = s.beats.wrapping_add(1);
            s.beat_ms = now as u32;
            let m = b"[seed] alive";
            dev_log(sys, 3, m.as_ptr(), m.len());
        }
        let mut wait_ms = BEAT_MS - (now as u32).wrapping_sub(s.beat_ms).min(BEAT_MS);
        if s.written == 0 && s.after_ms != 0 && now < u64::from(s.after_ms) {
            wait_ms = wait_ms.min((u64::from(s.after_ms) - now) as u32);
        } else if s.written == 0 {
            seed(s, beat);
        }
        // A write the store has not decided wakes it when it has; the window
        // is the heartbeat, or the hold before the write.
        dev_wake_in(sys, wait_ms.max(1) * 1000);
        StepReturn::Continue
    }
}

/// Write the object once: a decided answer is final, logged with its key.
unsafe fn seed(s: &mut State, beat: bool) {
    if s.too_long != 0 {
        s.written = 1;
        let m = b"[seed] PARAM TOO LONG - key or value refused, nothing written";
        dev_log(&*s.syscalls, 3, m.as_ptr(), m.len());
        return;
    }
    // An EMPTY key is reported, not skipped. Returning quietly here is how
    // a params mistake becomes a graph that boots, looks healthy and seeds
    // nothing — the failure mode is indistinguishable from a store that
    // dropped the write, and it costs a rig cycle to tell them apart.
    if s.key_len == 0 {
        s.written = 1;
        // Level 3, like the success line: a diagnostic that only appears
        // at a level the transport filters is a diagnostic that does not
        // exist. This one exists precisely for the case where something
        // upstream went wrong, so it must not be the quiet one.
        let m = b"[seed] NO KEY - params did not reach the module";
        dev_log(&*s.syscalls, 3, m.as_ptr(), m.len());
        return;
    }
    let sys = &*s.syscalls;
    let key = &s.key[..s.key_len as usize];
    let val = &s.value[..s.value_len as usize];

    // The record names the key alone (no content type, precondition ANY,
    // nothing kept); the body travels in `data`.
    let mut arg = [0u8; PUT_ARG_MAX];
    let req = abi::contracts::storage::object::put::Request {
        key,
        content_type: &[],
        precondition: abi::contracts::storage::object::precondition::ANY,
        etag: &[],
        kept: abi::contracts::storage::object::Kept::none(),
    };
    let Some(p) = abi::contracts::storage::object::put::encode(&mut arg, &req) else {
        s.written = 1;
        return;
    };
    s.rc = match write_answer((sys.provider_call)(
        -1,
        OBJ_PUT,
        arg.as_mut_ptr(),
        p,
        val.as_ptr() as *mut u8,
        val.len(),
    )) {
        // Not decided yet: asked again next step, with the same request.
        WriteAnswer::Pending => return,
        // Not ready yet (a disk-backed store mounting its volume): ask
        // again, saying so on the heartbeat's cadence; the store wakes it
        // when it is ready.
        WriteAnswer::Decided(rc) if rc == abi::kernel_abi::answer::RETRY => {
            if beat {
                let m = b"[seed] store not ready (RETRY), retrying";
                dev_log(sys, 3, m.as_ptr(), m.len());
            }
            return;
        }
        WriteAnswer::Decided(rc) => rc,
    };
    s.written = 1;

    let mut buf = [0u8; 96];
    let pb = buf.as_mut_ptr();
    let pre = b"[seed] rc=";
    core::ptr::copy_nonoverlapping(pre.as_ptr(), pb, pre.len());
    let mut pos = pre.len();
    if s.rc < 0 {
        *pb.add(pos) = b'-';
        pos += 1;
    }
    let v = s.rc.unsigned_abs();
    let mut tmp = [0u8; 10];
    let mut n = 0usize;
    let mut x = v;
    if x == 0 {
        tmp[0] = b'0';
        n = 1;
    }
    while x > 0 {
        tmp[n] = b'0' + (x % 10) as u8;
        x /= 10;
        n += 1;
    }
    for i in 0..n {
        *pb.add(pos + i) = tmp[n - 1 - i];
    }
    pos += n;
    let k = b" key=";
    core::ptr::copy_nonoverlapping(k.as_ptr(), pb.add(pos), k.len());
    pos += k.len();
    let kn = key.len().min(48);
    core::ptr::copy_nonoverlapping(key.as_ptr(), pb.add(pos), kn);
    pos += kn;
    dev_log(sys, 3, pb, pos);
}
