//! stream_intake — one TCP connection's bytes, as a byte stream.
//!
//! Binds `port`, accepts a connection, and writes what arrives on it to the
//! `bytes` output, in order and whole: a frame the consumer has no room for
//! is held, and nothing more is read from the network until it has gone, so
//! the transport's window closes rather than a byte being dropped. One
//! connection at a time; a second is closed on arrival.
//!
//! The fixture an on-board OTA run is fed by: the bench streams a node image
//! to it and `ota_ingest` reads the image from `bytes`. Logs
//! `[intake] bound port=<p>` once listening, `[intake] open` and
//! `[intake] closed bytes=<n>` per connection, and the same `bytes=` as a
//! heartbeat every `LOG_MS` milliseconds while one is open.

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

use abi::contracts::net::net_proto as np;

const NET_MSG_ACCEPTED: u8 = np::MSG_ACCEPTED;
const NET_MSG_DATA: u8 = np::MSG_DATA;
const NET_MSG_CLOSED: u8 = np::MSG_CLOSED;
const NET_MSG_BOUND: u8 = np::MSG_BOUND;
const NET_CMD_BIND: u8 = np::CMD_BIND;
const NET_CMD_CLOSE: u8 = np::CMD_CLOSE;

/// Milliseconds between heartbeats while a connection is open.
const LOG_MS: u32 = 5000;
/// Milliseconds between binds until one is answered.
const BIND_RETRY_MS: u32 = 256;
/// One inbound frame: the largest record `net_in` accepts.
const BUF: usize = NET_IN_ACCEPTS_RECORD;
/// Frames read per step.
const FRAMES_PER_STEP: usize = 8;
/// No connection is open.
const NO_CONN: u32 = u32::MAX;
/// The output port `bytes` (index 1; `net_out` is 0).
const PORT_OUT_BYTES: u8 = 1;

#[repr(C)]
pub struct IntakeState {
    syscalls: *const SyscallTable,
    net_in: i32,
    net_out: i32,
    bytes_out: i32,
    port: u16,
    bound: u8,
    resolved: u8,
    /// The clock, in ms, at the last bind sent and the last heartbeat (or,
    /// with no connection open, the last step).
    bind_ms: u32,
    log_ms: u32,
    /// The open connection's id, or `NO_CONN`.
    conn: u32,
    /// Bytes handed on for the open connection.
    taken: u32,
    /// A data payload not yet written whole: `buf[held_at..held_end]`.
    held_at: u16,
    held_end: u16,
    /// The open connection closed while bytes were still held: it is closed
    /// once they have gone.
    close_pending: u8,
    buf: [u8; BUF],
}

mod params_def {
    use super::*;
    fluxor_rt::define_params! {
        IntakeState;
        1, port, u16, 7100 => |s, d, len| { s.port = p_u16(d, len, 0, 7100); };
    }
}

fn fmt_u32(mut v: u32, out: &mut [u8; 12]) -> &[u8] {
    let mut i = 12;
    if v == 0 {
        i -= 1;
        out[i] = b'0';
    }
    while v > 0 {
        i -= 1;
        out[i] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    &out[i..]
}

unsafe fn say(sys: &SyscallTable, text: &[u8], value: Option<u32>) {
    let mut line = [0u8; 48];
    let mut p = 0usize;
    let mut put = |b: &[u8]| {
        let n = b.len().min(48 - p);
        line[p..p + n].copy_from_slice(&b[..n]);
        p += n;
    };
    put(text);
    if let Some(v) = value {
        let mut tmp = [0u8; 12];
        put(fmt_u32(v, &mut tmp));
    }
    dev_log(sys, 3, line.as_ptr(), p);
}

unsafe fn send_bind(s: &mut IntakeState) {
    let sys = &*s.syscalls;
    let payload = np::bind(&np::Bind {
        port: s.port,
        flags: 0,
        requester_tag: dev_requester_tag(sys),
    });
    let mut scratch = [0u8; NET_FRAME_HDR + np::BIND_LEN];
    net_write_frame(
        sys,
        s.net_out,
        NET_CMD_BIND,
        payload.as_ptr(),
        payload.len(),
        scratch.as_mut_ptr(),
        scratch.len(),
    );
}

unsafe fn send_close(s: &mut IntakeState, id: u16) {
    let sys = &*s.syscalls;
    let payload = np::close(id, false);
    let mut scratch = [0u8; 8];
    net_write_frame(
        sys,
        s.net_out,
        NET_CMD_CLOSE,
        payload.as_ptr(),
        payload.len(),
        scratch.as_mut_ptr(),
        8,
    );
}

/// Write what is held to `bytes`; answers whether nothing is left held.
unsafe fn drain(s: &mut IntakeState) -> bool {
    let sys = &*s.syscalls;
    while s.held_at < s.held_end {
        let at = s.held_at as usize;
        let len = (s.held_end - s.held_at) as usize;
        let n = (sys.channel_write)(s.bytes_out, s.buf.as_ptr().add(at), len);
        if n <= 0 {
            return false;
        }
        s.held_at += n as u16;
        s.taken = s.taken.wrapping_add(n as u32);
    }
    true
}

unsafe fn finish(s: &mut IntakeState) {
    let sys = &*s.syscalls;
    if s.conn != NO_CONN {
        send_close(s, s.conn as u16);
        say(sys, b"[intake] closed bytes=", Some(s.taken));
    }
    s.conn = NO_CONN;
    s.close_pending = 0;
}

unsafe fn service(s: &mut IntakeState) {
    let sys = &*s.syscalls;
    if !drain(s) {
        return;
    }
    if s.close_pending != 0 {
        finish(s);
    }
    let mut n = 0;
    while n < FRAMES_PER_STEP {
        let (msg, plen) = net_read_frame(sys, s.net_in, s.buf.as_mut_ptr(), BUF);
        if msg == 0 {
            break;
        }
        n += 1;
        let payload = &s.buf[3..3 + plen];
        let id = np::conn_id_of(payload).map_or(NO_CONN, u32::from);
        match msg {
            NET_MSG_BOUND => {
                // A bind answered on another tag is another reader's, on the
                // same fanned `ip.net_out`.
                let ours = np::bound_parts(payload)
                    .is_some_and(|b| b.requester_tag == dev_requester_tag(sys));
                if ours && s.bound == 0 {
                    s.bound = 1;
                    say(sys, b"[intake] bound port=", Some(u32::from(s.port)));
                }
            }
            NET_MSG_ACCEPTED => {
                // An accept on another listener's port belongs to another
                // reader of the same fanned `ip.net_out`.
                match np::accepted_parts(payload) {
                    Some(a) if a.local_port == s.port => {}
                    _ => continue,
                }
                if s.conn == NO_CONN {
                    s.conn = id;
                    s.taken = 0;
                    say(sys, b"[intake] open", None);
                } else if id != s.conn {
                    send_close(s, id as u16);
                }
            }
            NET_MSG_DATA if plen > 2 && id == s.conn => {
                s.held_at = (3 + 2) as u16;
                s.held_end = (3 + plen) as u16;
                if !drain(s) {
                    // Held: nothing more is read until it has gone.
                    return;
                }
            }
            NET_MSG_CLOSED
                if s.conn != NO_CONN
                    && np::closed_parts(payload).is_some_and(|(c, _)| u32::from(c) == s.conn) =>
            {
                if s.held_at < s.held_end {
                    s.close_pending = 1;
                    return;
                }
                finish(s);
            }
            _ => {}
        }
    }
}

fluxor_rt::module_facts! {
    state: IntakeState,
    records: [
        in 0 NET_IN_ACCEPTS_RECORD = abi::contracts::net::datagram::TRANSPORT_RECORD_MAX,
        out 0 NET_OUT_MAX_RECORD = np::FRAME_HDR + np::BIND_LEN,
    ],
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes, `syscalls` the kernel's syscall table, and `params`
/// the config TLV blob of `params_len` bytes (may be null when it is empty).
#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
#[link_section = ".text.module_new"]
pub unsafe extern "C" fn module_new(
    in_chan: i32,
    out_chan: i32,
    _ctrl_chan: i32,
    params: *const u8,
    params_len: usize,
    state: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    if syscalls.is_null() || state.is_null() {
        return abi::answer::INVALID;
    }
    if state_size < core::mem::size_of::<IntakeState>() {
        return abi::answer::NO_MEMORY;
    }
    let s = &mut *(state as *mut IntakeState);
    s.syscalls = syscalls as *const SyscallTable;
    s.net_in = in_chan;
    s.net_out = out_chan;
    s.bytes_out = -1;
    s.port = 7100;
    s.bound = 0;
    s.resolved = 0;
    s.bind_ms = 0;
    s.log_ms = 0;
    s.conn = NO_CONN;
    s.taken = 0;
    s.held_at = 0;
    s.held_end = 0;
    s.close_pending = 0;
    if !params.is_null() && params_len > 0 {
        params_def::parse_tlv(s, params, params_len);
    }
    0
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the instance block this module's
/// `module_new` initialised, live and exclusively this module's for the call.
#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
#[link_section = ".text.module_step"]
pub unsafe extern "C" fn module_step(state: *mut c_void) -> StepReturn {
    let s = &mut *(state as *mut IntakeState);
    let sys = &*s.syscalls;
    let now = dev_millis(sys) as u32;
    if s.resolved == 0 {
        let mut arg = [1u8, PORT_OUT_BYTES];
        s.bytes_out = (sys.provider_call)(
            -1,
            abi::kernel_abi::channel::PORT,
            arg.as_mut_ptr(),
            arg.len(),
            core::ptr::null_mut(),
            0,
        );
        s.resolved = 1;
        s.bind_ms = now.wrapping_sub(BIND_RETRY_MS);
    }
    if s.bound == 0 && now.wrapping_sub(s.bind_ms) >= BIND_RETRY_MS {
        s.bind_ms = now;
        send_bind(s);
    }
    if s.bytes_out >= 0 {
        service(s);
    }
    if s.conn == NO_CONN {
        s.log_ms = now;
    } else if now.wrapping_sub(s.log_ms) >= LOG_MS {
        s.log_ms = now;
        say(sys, b"[intake] bytes=", Some(s.taken));
    }
    // Frames and room on `bytes` wake it; the clock owes the next bind
    // while unbound and the next heartbeat while a connection is open.
    let mut wait_ms = u32::MAX;
    if s.bound == 0 {
        wait_ms = BIND_RETRY_MS - now.wrapping_sub(s.bind_ms).min(BIND_RETRY_MS);
    }
    if s.conn != NO_CONN {
        wait_ms = wait_ms.min(LOG_MS - now.wrapping_sub(s.log_ms).min(LOG_MS));
    }
    if wait_ms != u32::MAX {
        dev_wake_in(sys, wait_ms.max(1) * 1000);
    }
    StepReturn::Continue
}

fluxor_rt::wasm_entry!();
