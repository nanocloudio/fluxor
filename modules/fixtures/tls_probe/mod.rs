//! tls_probe — a TLS client's proof of life: connect through `tls`, send
//! `ping`, expect `pong`, close, and repeat until `count` connections
//! have succeeded.
//!
//! The probe sits on the clear side of a client-mode `tls` instance, so
//! its `CMD_CONNECT_TO` completes only once the handshake has: the time
//! between the two is the handshake's cost, reported with the steps the
//! probe took while it waited. The peer is `authority` (`host[:port]`, port 8443 when omitted):
//! a name the network provider resolves, or a literal. Each success is one
//! `[probe] tls ok` line; the run ends with `[probe] done`. A failed
//! attempt is logged and retried after a backoff, so a board whose network
//! is still coming up is not a failure.

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

use abi::contracts::net::net_proto;
use net_proto::{
    write_connect_to, Claim, Dial, ErrorOf, Target, AF_INET, AF_INET6, CMD_CLOSE as NET_CMD_CLOSE,
    CMD_CONNECT_TO as NET_CMD_CONNECT_TO, CMD_SEND as NET_CMD_SEND, CONNECT_TO_MAX,
    MSG_CLOSED as NET_MSG_CLOSED, MSG_CONNECTED as NET_MSG_CONNECTED, MSG_DATA as NET_MSG_DATA,
    MSG_ERROR as NET_MSG_ERROR,
};

/// `authority` as written: `host[:port]`.
const MAX_AUTHORITY_LEN: usize = 128;
/// The peer's port when `authority` names none.
const DEFAULT_PORT: u16 = 8443;

const NO_CONN: u16 = 0xFFFF;
/// Largest inbound frame (`net_in`'s record bound).
const BUF: usize = NET_IN_ACCEPTS_RECORD;
const FRAMES_PER_STEP: usize = 16;
/// Between attempts, and before the first: the network is still coming up.
const RETRY_MS: u32 = 2000;
/// An attempt that has not completed by then is counted as failed.
const ATTEMPT_MS: u32 = 30000;

const PH_IDLE: u8 = 0;
const PH_DIALING: u8 = 1;
const PH_WAIT_PONG: u8 = 2;
const PH_DONE: u8 = 3;

const REASON_ERROR: u8 = 1;
const REASON_CLOSED: u8 = 2;
const REASON_TIMEOUT: u8 = 3;
const REASON_BAD_REPLY: u8 = 4;

#[repr(C)]
pub struct ProbeState {
    syscalls: *const SyscallTable,
    net_in: i32,
    net_out: i32,
    phase: u8,
    /// The last dial made: what the present attempt's answer carries.
    dial: Dial,
    conn: u16,
    /// The peer's port: the authority's, or `DEFAULT_PORT`.
    port: u16,
    count: u16,
    authority: [u8; MAX_AUTHORITY_LEN],
    authority_len: u8,
    /// The dial target parsed from `authority` once at construction:
    /// `AF_INET` / `AF_INET6` with the address in `peer_addr`, or
    /// `AF_NAME` with the name being `authority[..peer_host_len]`.
    peer_af: u8,
    peer_host_len: u8,
    peer_addr: [u8; 16],
    /// When the current phase may act next (idle: dial; dialing / waiting:
    /// give up).
    at_ms: u32,
    started_ms: u32,
    steps: u32,
    ok: u16,
    fail: u16,
    worst_ms: u32,
    buf: [u8; BUF],
}

mod params_def {
    use super::*;
    // Tags 1 and 2 are retired; the next allocation is 5.
    fluxor_rt::define_params! {
        ProbeState;
        3, count, u16, 1 => |s, d, len| { s.count = p_u16(d, len, 0, 1); };
        4, authority, str, 0 => |s, d, len| {
            // An authority that does not fit is dropped rather than
            // clipped: a prefix of a name is a different host, and the
            // admission below refuses an instance without one.
            let n = if len > MAX_AUTHORITY_LEN { 0 } else { len };
            s.authority_len = n as u8;
            let mut i = 0;
            while i < n {
                s.authority[i] = unsafe { *d.add(i) };
                i += 1;
            }
        };
    }
}

/// Parse `authority` into the dial target the probe keeps. `false`
/// when it is absent or is not `host[:port]`.
fn adopt_authority(s: &mut ProbeState) -> bool {
    let n = s.authority_len as usize;
    if n == 0 {
        return false;
    }
    let mut copy = [0u8; MAX_AUTHORITY_LEN];
    copy[..n].copy_from_slice(&s.authority[..n]);
    let Some((target, port)) = Target::parse(&copy[..n]) else {
        return false;
    };
    s.port = port.unwrap_or(DEFAULT_PORT);
    s.peer_af = target.af();
    match target {
        Target::V4(a) => s.peer_addr[..4].copy_from_slice(&a),
        Target::V6(a) => s.peer_addr.copy_from_slice(&a),
        Target::Name(name) => s.peer_host_len = name.len() as u8,
    }
    true
}

/// The target `adopt_authority` kept, borrowed for one dial.
fn dial_target(s: &ProbeState) -> Target<'_> {
    match s.peer_af {
        AF_INET => Target::V4([
            s.peer_addr[0],
            s.peer_addr[1],
            s.peer_addr[2],
            s.peer_addr[3],
        ]),
        AF_INET6 => Target::V6(s.peer_addr),
        _ => Target::Name(&s.authority[..s.peer_host_len as usize]),
    }
}

unsafe fn log(s: &ProbeState, level: u8, m: &[u8]) {
    dev_log(&*s.syscalls, level, m.as_ptr(), m.len());
}

fn put(line: &mut [u8], at: usize, text: &[u8]) -> usize {
    let n = text.len().min(line.len() - at);
    line[at..at + n].copy_from_slice(&text[..n]);
    at + n
}

/// Decimal digits of `v`; the Cortex-M33 PIC build links no 64-bit divide.
fn put_dec(line: &mut [u8], at: usize, v: u32) -> usize {
    let mut w = v;
    let mut digits = [0u8; 10];
    let mut n = 0;
    if w == 0 {
        digits[0] = b'0';
        n = 1;
    }
    while w > 0 {
        digits[n] = b'0' + (w % 10) as u8;
        w /= 10;
        n += 1;
    }
    let mut at = at;
    while n > 0 && at < line.len() {
        n -= 1;
        line[at] = digits[n];
        at += 1;
    }
    at
}

unsafe fn send_connect(s: &mut ProbeState) {
    let sys = &*s.syscalls;
    let mut p = [0u8; CONNECT_TO_MAX];
    let n = write_connect_to(
        &mut p,
        &net_proto::ConnectTo {
            sock_type: SOCK_TYPE_STREAM,
            flags: 0,
            port: s.port,
            target: dial_target(s),
            dial: s.dial,
        },
    );
    let mut scratch = [0u8; 3 + CONNECT_TO_MAX];
    net_write_frame(
        sys,
        s.net_out,
        NET_CMD_CONNECT_TO,
        p.as_ptr(),
        n,
        scratch.as_mut_ptr(),
        scratch.len(),
    );
}

unsafe fn send_ping(s: &mut ProbeState) {
    let sys = &*s.syscalls;
    let mut p = [0u8; 6];
    p[..2].copy_from_slice(&s.conn.to_le_bytes());
    p[2..6].copy_from_slice(b"ping");
    let mut scratch = [0u8; 12];
    net_write_frame(
        sys,
        s.net_out,
        NET_CMD_SEND,
        p.as_ptr(),
        6,
        scratch.as_mut_ptr(),
        12,
    );
}

unsafe fn send_close(s: &mut ProbeState, conn: u16, abort: bool) {
    let sys = &*s.syscalls;
    let p = net_proto::close(conn, abort);
    let mut scratch = [0u8; 8];
    net_write_frame(
        sys,
        s.net_out,
        NET_CMD_CLOSE,
        p.as_ptr(),
        p.len(),
        scratch.as_mut_ptr(),
        8,
    );
}

unsafe fn report_ok(s: &mut ProbeState, now: u32) {
    let ms = now.wrapping_sub(s.started_ms);
    s.ok += 1;
    if ms > s.worst_ms {
        s.worst_ms = ms;
    }
    let mut line = [0u8; 64];
    let mut at = put(&mut line, 0, b"[probe] tls ok n=");
    at = put_dec(&mut line, at, s.ok as u32);
    at = put(&mut line, at, b" steps=");
    at = put_dec(&mut line, at, s.steps);
    at = put(&mut line, at, b" ms=");
    at = put_dec(&mut line, at, ms);
    dev_log(&*s.syscalls, 3, line.as_ptr(), at);
}

unsafe fn report_fail(s: &mut ProbeState, reason: u8) {
    s.fail += 1;
    let mut line = [0u8; 64];
    let mut at = put(&mut line, 0, b"[probe] tls FAIL n=");
    at = put_dec(&mut line, at, (s.ok as u32) + 1);
    at = put(&mut line, at, b" reason=");
    at = match reason {
        REASON_ERROR => put(&mut line, at, b"error"),
        REASON_CLOSED => put(&mut line, at, b"closed"),
        REASON_TIMEOUT => put(&mut line, at, b"timeout"),
        _ => put(&mut line, at, b"bad_reply"),
    };
    dev_log(&*s.syscalls, 2, line.as_ptr(), at);
}

unsafe fn report_done(s: &mut ProbeState) {
    let mut line = [0u8; 64];
    let mut at = put(&mut line, 0, b"[probe] done ok=");
    at = put_dec(&mut line, at, s.ok as u32);
    at = put(&mut line, at, b" fail=");
    at = put_dec(&mut line, at, s.fail as u32);
    at = put(&mut line, at, b" worst_ms=");
    at = put_dec(&mut line, at, s.worst_ms);
    dev_log(&*s.syscalls, 3, line.as_ptr(), at);
}

/// The attempt is over, one way or the other: close what is open and
/// either schedule the next — at once after a success, after the backoff
/// following a failure — or finish.
unsafe fn end_attempt(s: &mut ProbeState, now: u32, ok: bool) {
    if s.conn != NO_CONN {
        send_close(s, s.conn, false);
        s.conn = NO_CONN;
    }
    if s.ok >= s.count {
        s.phase = PH_DONE;
        report_done(s);
    } else {
        s.phase = PH_IDLE;
        s.at_ms = if ok { now } else { now.wrapping_add(RETRY_MS) };
    }
}

unsafe fn service_net(s: &mut ProbeState, now: u32) {
    let sys = &*s.syscalls;
    let mut n = 0;
    while n < FRAMES_PER_STEP && s.phase != PH_DONE {
        let (msg, plen) = net_read_frame(sys, s.net_in, s.buf.as_mut_ptr(), BUF);
        if msg == 0 {
            break;
        }
        let p = s.buf.as_ptr().add(3);
        let payload = core::slice::from_raw_parts(p, plen);
        let id = net_proto::conn_id_of(payload).unwrap_or(NO_CONN);
        // Whether it is this attempt that failed: its dial while one is in
        // flight, its connection once that is open.
        let my_failure = msg == NET_MSG_ERROR
            && match net_proto::error_parts(payload) {
                Some((ErrorOf::Dial(d), _)) => s.phase == PH_DIALING && d == s.dial,
                Some((ErrorOf::Conn(c), _)) => s.phase == PH_WAIT_PONG && c == s.conn,
                _ => false,
            };
        match msg {
            NET_MSG_CONNECTED => {
                let mine = if s.phase == PH_DIALING {
                    s.dial
                } else {
                    Dial::none(s.dial.tag)
                };
                match net_proto::claim_connected(payload, mine) {
                    Claim::Mine(c) => {
                        s.conn = c.conn_id;
                        s.phase = PH_WAIT_PONG;
                        send_ping(s);
                    }
                    // An attempt given up opened it after all, or it began
                    // on another host.
                    Claim::Stale(conn)
                    | Claim::Moved(net_proto::Connected { conn_id: conn, .. }) => {
                        send_close(s, conn, true)
                    }
                    Claim::NotMine => {}
                }
            }
            NET_MSG_DATA if plen > 2 && id == s.conn && s.phase == PH_WAIT_PONG => {
                let data = core::slice::from_raw_parts(p.add(2), plen - 2);
                let ok = data == b"pong";
                if ok {
                    report_ok(s, now);
                } else {
                    report_fail(s, REASON_BAD_REPLY);
                }
                end_attempt(s, now, ok);
            }
            NET_MSG_ERROR if my_failure => {
                let reason = if s.phase == PH_DIALING {
                    REASON_ERROR
                } else {
                    REASON_CLOSED
                };
                s.conn = NO_CONN;
                report_fail(s, reason);
                end_attempt(s, now, false);
            }
            NET_MSG_CLOSED if id == s.conn && s.phase == PH_WAIT_PONG => {
                s.conn = NO_CONN;
                report_fail(s, REASON_CLOSED);
                end_attempt(s, now, false);
            }
            _ => {}
        }
        n += 1;
    }
}

fluxor_rt::module_facts! {
    state: ProbeState,
    records: [
        in 0 NET_IN_ACCEPTS_RECORD = abi::contracts::net::datagram::TRANSPORT_RECORD_MAX,
        out 0 NET_OUT_MAX_RECORD = net_proto::FRAME_HDR + CONNECT_TO_MAX,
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
    if state_size < core::mem::size_of::<ProbeState>() {
        return abi::answer::NO_MEMORY;
    }
    let s = &mut *(state as *mut ProbeState);
    s.syscalls = syscalls as *const SyscallTable;
    let sys = &*s.syscalls;
    s.net_in = in_chan;
    s.net_out = out_chan;
    s.phase = PH_IDLE;
    s.dial = Dial::none(dev_requester_tag(sys));
    s.conn = NO_CONN;
    s.port = DEFAULT_PORT;
    s.count = 1;
    s.authority = [0u8; MAX_AUTHORITY_LEN];
    s.authority_len = 0;
    s.peer_af = 0;
    s.peer_host_len = 0;
    s.peer_addr = [0u8; 16];
    s.at_ms = (dev_millis(sys) as u32).wrapping_add(RETRY_MS);
    s.started_ms = 0;
    s.steps = 0;
    s.ok = 0;
    s.fail = 0;
    s.worst_ms = 0;
    if !params.is_null() && params_len > 0 {
        params_def::parse_tlv(s, params, params_len);
    }
    if !adopt_authority(s) {
        log(
            s,
            1,
            b"[probe] refusing to construct: authority (host[:port]) is required",
        );
        return abi::answer::INVALID;
    }
    if s.count == 0 {
        s.count = 1;
    }
    0
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the instance block this module's
/// `module_new` initialised, live and exclusively this module's for the call.
#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
#[link_section = ".text.module_step"]
pub unsafe extern "C" fn module_step(state: *mut c_void) -> StepReturn {
    let s = &mut *(state as *mut ProbeState);
    if s.phase == PH_DONE {
        return StepReturn::Done;
    }
    let now = dev_millis(&*s.syscalls) as u32;
    if s.phase == PH_DIALING {
        s.steps = s.steps.wrapping_add(1);
    }
    service_net(s, now);
    let due = now.wrapping_sub(s.at_ms) < 0x8000_0000;
    match s.phase {
        PH_IDLE if due => {
            s.started_ms = now;
            s.steps = 0;
            s.at_ms = now.wrapping_add(ATTEMPT_MS);
            s.phase = PH_DIALING;
            s.dial = s.dial.next();
            send_connect(s);
        }
        PH_DIALING | PH_WAIT_PONG if due => {
            report_fail(s, REASON_TIMEOUT);
            end_attempt(s, now, false);
        }
        _ => {}
    }
    if s.phase == PH_DONE {
        return StepReturn::Done;
    }
    // Replies wake it; the clock owes the dial or the give-up at `at_ms`.
    let left = s.at_ms.wrapping_sub(now);
    let left = if left >= 0x8000_0000 { 1 } else { left.max(1) };
    dev_wake_in(&*s.syscalls, left.saturating_mul(1000));
    StepReturn::Continue
}
