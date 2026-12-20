//! transport_continuity — the `TRANSPORT_CONTINUITY` provider over this
//! graph's `ip` and `tls`.
//!
//! An anchor drives one flow at a time through the operations
//! (`contracts/net/transport_continuity.rs`) on `tc_ctl` / `tc_evt`; this
//! module turns them into the per-layer continuity commands `ip` and `tls`
//! already answer (`contracts/net/session_ctrl.rs` §Transport continuity) on
//! their `cont_in` / `cont_out` pairs, builds the canonical record from the
//! two per-layer records a primary exports, and splits a standby's record
//! back into the two the modules import. The logic is `stack.rs` (pure, host
//! tested); this file moves frames.
//!
//! Ports (index: input / output):
//!
//! - 0 `tc_ctl` / `tc_evt` — the anchor's operations and the events.
//! - 1 `ip_cont` / `ip_ctl` — from `ip.cont_out`, to `ip.cont_in`.
//! - 2 `tls_cont` / `tls_ctl` — from `tls.cont_out`, to `tls.cont_in`.
//! - 3 `key_in` / `key_out` — the wrapped continuity object (the TLS half's
//!   secret set, still sealed by `tls`'s vault, and the session identity the
//!   record names by digest), on whatever custody path the graph wires.
//! - 4 `auth_rsp` / `auth_req` — ACTIVATE's token check: `auth_req` carries
//!   the 48-byte per-flow emission token this module rebuilt for its own
//!   anchor, `auth_rsp` the authority's verdict. Unwired, nothing activates.
//!
//! Each input is a byte stream of `[type][len u16 LE][payload]` frames and is
//! reassembled whole; each port takes only its own frames, so an anchor
//! cannot hand in a verdict or a key. Every output frame is written whole.
//! A crash-continuous half's frame is taken only when what it becomes has
//! room (`TcStack::layer_room`); otherwise it stays on `ip_cont` / `tls_cont`
//! and that port is read no further this step — back-pressure the half's
//! own horizons carry to the connection, never the end of the pairing.
//!
//! Params: `anchor_id` (16 hex digits: the 8-byte anchor identity tokens
//! are minted for); `flows` (u16, default 2): the flows this instance moves
//! at once. Their table is taken from the module's heap at instantiation —
//! the composer sizes the heap for the count (`[capacities] heap_per_param`)
//! — and a pairing past it is refused `CAPACITY`. An instance whose heap
//! cannot hold the table, or with `flows = 0`, refuses to start, saying so.

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;

use abi::contracts::net::session_ctrl as sc;
use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;
pub use fluxor_sdk::cores::transport_continuity_record::*;
pub use fluxor_sdk::crypto::sha256::*;
include!("heap_table.rs");
use fluxor_abi::wire::crc32;
pub use fluxor_sdk::cores::session_handoff::*;
pub use fluxor_sdk::cores::transport_continuity::*;
include!("stack.rs");

// ── ports ─────────────────────────────────────────────────────────────────

const PORTS: usize = 5;
const P_CTL: usize = 0;
const P_IP: usize = 1;
const P_TLS: usize = 2;
const P_KEY: usize = 3;
const P_AUTH: usize = 4;

/// The largest frame any input carries: a delta or chunk from the anchor,
/// or a strict `tls` delta carrying a whole protected record still partial
/// and a record's whole plaintext. A larger frame is skipped, and the
/// stream it belonged to is reported broken (`layer_overrun`).
const RX_MAX: usize = 40 * 1024;
const _: () = assert!(RX_MAX >= TC_FRAME_MAX);
/// Output queues, sized for the largest burst each port takes at once: a
/// whole checkpoint as chunks, a whole CT_TLS record as per-layer frames.
const Q_EVT: usize = TS_CKPT_MAX + 32 * 1024;
const Q_IP: usize = 8 * 1024;
const Q_TLS: usize = 64 * 1024;
const Q_KEY: usize = 2 * 1024;
const Q_AUTH: usize = 1024;
const Q_MAX: usize = Q_EVT;
const Q_CAP: [usize; PORTS] = [Q_EVT, Q_IP, Q_TLS, Q_KEY, Q_AUTH];
// A half's frame is taken only with this much room on the event queue
// (`TcStack::layer_room`); an empty queue always has it.
const _: () = assert!(Q_EVT >= TCS_FRAME_EVT);

/// One input's reassembly buffer, and the bytes of an overlong frame
/// still to be discarded.
#[repr(C)]
struct Rx {
    len: usize,
    skip: usize,
    buf: [u8; RX_MAX],
}

/// One output's queue of whole frames.
#[repr(C)]
struct Q {
    start: usize,
    end: usize,
    buf: [u8; Q_MAX],
}

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    ins: [i32; PORTS],
    outs: [i32; PORTS],
    anchor_id: [u8; 8],
    /// The `flows` param: the flow table's length.
    flows: u16,
    queue_full: u32,
    rx: [Rx; PORTS],
    q: [Q; PORTS],
    core: TcStack,
}

/// The outputs as `stack.rs` sees them.
struct Out<'a> {
    outs: &'a [i32; PORTS],
    q: &'a mut [Q; PORTS],
    full: &'a mut u32,
}

fn port_index(port: TcsPort) -> usize {
    match port {
        TcsPort::Evt => P_CTL,
        TcsPort::Ip => P_IP,
        TcsPort::Tls => P_TLS,
        TcsPort::Key => P_KEY,
        TcsPort::Auth => P_AUTH,
    }
}

impl TcsOut for Out<'_> {
    fn room(&self, port: TcsPort) -> usize {
        let k = port_index(port);
        let q = &self.q[k];
        Q_CAP[k] - (q.end - q.start)
    }

    fn send(&mut self, port: TcsPort, frame: &[u8]) -> bool {
        let k = port_index(port);
        if self.outs[k] < 0 {
            return false;
        }
        let q = &mut self.q[k];
        let cap = Q_CAP[k];
        if q.end + frame.len() > cap && q.start > 0 {
            q.buf.copy_within(q.start..q.end, 0);
            q.end -= q.start;
            q.start = 0;
        }
        if q.end + frame.len() > cap {
            *self.full = self.full.wrapping_add(1);
            return false;
        }
        q.buf[q.end..q.end + frame.len()].copy_from_slice(frame);
        q.end += frame.len();
        true
    }
}

/// Write queued frames, each whole, until a channel is full.
unsafe fn flush(s: &mut State) {
    let sys = &*s.syscalls;
    for k in 0..PORTS {
        let ch = s.outs[k];
        let q = &mut s.q[k];
        while ch >= 0 && q.end - q.start >= TCS_HDR {
            let len =
                TCS_HDR + usize::from(u16::from_le_bytes([q.buf[q.start + 1], q.buf[q.start + 2]]));
            if (sys.channel_write)(ch, q.buf.as_ptr().add(q.start), len) != len as i32 {
                break;
            }
            if k == P_CTL {
                let f = &q.buf[q.start..q.start + len];
                if f[0] == tc_evt::STATUS {
                    if let Some(st) = TcStatus::decode(&f[TCS_HDR..]) {
                        if st.status != tc_st::OK {
                            log_refusal(sys, &st, &s.core.counters);
                            // A step names the exchange it ended only once.
                            s.core.counters.last_step = 0;
                        }
                    }
                }
            }
            q.start += len;
        }
        if q.start == q.end {
            q.start = 0;
            q.end = 0;
        }
    }
}

/// [`pump`] read everything input `k` had.
const PUMP_IDLE: u8 = 0;
/// [`pump`] spent its budget with frames still to read.
const PUMP_BUDGET: u8 = 1;
/// [`pump`] left a whole frame waiting for room on the port it becomes.
const PUMP_ROOM: u8 = 2;

/// Read what input `k` has and hand each whole frame on, up to a step's
/// budget: `PUMP_IDLE`, `PUMP_BUDGET` or `PUMP_ROOM`.
unsafe fn pump(s: &mut State, k: usize, now: u64) -> u8 {
    let ch = s.ins[k];
    if ch < 0 {
        return PUMP_IDLE;
    }
    let sys = &*s.syscalls;
    let mut budget = 32;
    while budget > 0 {
        budget -= 1;
        let rx = &mut s.rx[k];
        if rx.skip > 0 {
            let n = (sys.channel_read)(ch, rx.buf.as_mut_ptr(), rx.skip.min(RX_MAX));
            if n <= 0 {
                return PUMP_IDLE;
            }
            rx.skip -= n as usize;
            continue;
        }
        if rx.len < RX_MAX {
            let n = (sys.channel_read)(ch, rx.buf.as_mut_ptr().add(rx.len), RX_MAX - rx.len);
            if n > 0 {
                rx.len += n as usize;
            }
        }
        let rx = &s.rx[k];
        if rx.len < TCS_HDR {
            return PUMP_IDLE;
        }
        let total = TCS_HDR + usize::from(u16::from_le_bytes([rx.buf[1], rx.buf[2]]));
        if total > RX_MAX {
            // A frame larger than any this module reads: skipped whole, so
            // the stream stays in step; what it carried is lost.
            let held = rx.len;
            s.rx[k].skip = total - held;
            s.rx[k].len = 0;
            let port = match k {
                P_IP => TcsPort::Ip,
                P_TLS => TcsPort::Tls,
                _ => TcsPort::Evt,
            };
            let State {
                outs,
                q,
                queue_full,
                core,
                ..
            } = s;
            let mut out = Out {
                outs,
                q,
                full: queue_full,
            };
            core.layer_overrun(port, &mut out);
            continue;
        }
        if rx.len < total {
            return PUMP_IDLE;
        }
        if k == P_IP || k == P_TLS {
            // A crash-continuous half's frame waits on its port while what
            // it would become has no room (`TcStack::layer_room`): the
            // half's horizons hold the connection meanwhile.
            let port = if k == P_IP { TcsPort::Ip } else { TcsPort::Tls };
            let State {
                outs,
                q,
                queue_full,
                core,
                rx,
                ..
            } = s;
            let out = Out {
                outs,
                q,
                full: queue_full,
            };
            if !core.layer_room(port, &rx[k].buf[..total], &out) {
                return PUMP_ROOM;
            }
        }
        let rx = &s.rx[k];
        let mut frame = [0u8; RX_MAX];
        frame[..total].copy_from_slice(&rx.buf[..total]);
        let rest = rx.len - total;
        s.rx[k].buf.copy_within(total..total + rest, 0);
        s.rx[k].len = rest;
        let f = &frame[..total];
        let State {
            outs,
            q,
            queue_full,
            core,
            ..
        } = s;
        let mut out = Out {
            outs,
            q,
            full: queue_full,
        };
        match k {
            P_CTL => core.ctl(f, now, &mut out),
            P_IP => core.layer(TcsPort::Ip, f, now, &mut out),
            P_TLS => core.layer(TcsPort::Tls, f, now, &mut out),
            P_KEY => core.wrapped_in(f),
            _ => core.verdict_in(f, now, &mut out),
        }
    }
    PUMP_BUDGET
}

mod params_def {
    use super::*;
    fluxor_rt::define_params! {
        State;
        1, anchor_id, str, 0 => |s, d, len| {
            if len == 16 {
                let mut id = [0u8; 8];
                let mut ok = true;
                let mut i = 0usize;
                while i < 8 {
                    match (hex::nibble(*d.add(2 * i)), hex::nibble(*d.add(2 * i + 1))) {
                        (Some(a), Some(b)) => id[i] = (a << 4) | b,
                        _ => ok = false,
                    }
                    i += 1;
                }
                if ok {
                    s.anchor_id = id;
                }
            }
        };
        2, flows, u16, 2 => |s, d, len| { s.flows = p_u16(d, len, 0, 2); };
    }
}

/// The heap the module needs besides its flow table: the table's one block
/// header (8 B), its rounding to the allocator's 16-byte granularity and
/// the 4-byte canary under `canary_enabled`, within 64 B.
const ARENA_BASE: u32 = 64;
fluxor_rt::module_facts! { state: State, arena: ARENA_BASE }

// ── entry points ──────────────────────────────────────────────────────────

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
    if state_size < core::mem::size_of::<State>() {
        return abi::answer::NO_MEMORY;
    }
    // In place: the state is far larger than any stack frame here, and
    // all-zero memory is the empty provider (`TcStack::new`).
    core::ptr::write_bytes(state, 0, core::mem::size_of::<State>());
    let s = &mut *(state as *mut State);
    s.syscalls = syscalls as *const SyscallTable;
    let sys = &*s.syscalls;
    s.ins[0] = in_chan;
    s.outs[0] = out_chan;
    let mut k = 1;
    while k < PORTS {
        s.ins[k] = dev_channel_port(sys, 0, k as u8);
        s.outs[k] = dev_channel_port(sys, 1, k as u8);
        k += 1;
    }
    s.flows = 2;
    if !params.is_null() && params_len > 0 {
        params_def::parse_tlv(s, params, params_len);
    }
    s.core.anchor_id = s.anchor_id;
    // The flow table, from the heap the composer sized for `flows`. Zeroed
    // memory is the unpaired flow, as it is the empty provider.
    if s.flows == 0 {
        let msg = b"[tc] refusing to construct: flows = 0 leaves no flow to move";
        dev_log(sys, 1, msg.as_ptr(), msg.len());
        return abi::answer::INVALID;
    }
    match TcsFlows::take(sys.heap_alloc, usize::from(s.flows)) {
        Some(table) => s.core.flows = table,
        None => {
            let msg = b"[tc] refusing to construct: the heap cannot hold `flows` flows \
                        (heap.arena_bytes below what heap_per_param sizes)";
            dev_log(sys, 1, msg.as_ptr(), msg.len());
            return abi::answer::NO_MEMORY;
        }
    }
    0
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the instance block this module's
/// `module_new` initialised, live and exclusively this module's for the call.
#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
#[link_section = ".text.module_step"]
pub unsafe extern "C" fn module_step(state: *mut c_void) -> StepReturn {
    let s = &mut *(state as *mut State);
    let sys = &*s.syscalls;
    let now = dev_millis(sys);
    let full_before = s.queue_full;
    // The modules' replies first, so an operation they finish this step
    // makes room for the anchor's next.
    let mut left = 0u8;
    for k in [P_IP, P_TLS, P_KEY, P_AUTH, P_CTL] {
        left |= pump(s, k, now);
    }
    {
        let State {
            outs,
            q,
            queue_full,
            core,
            ..
        } = s;
        let mut out = Out {
            outs,
            q,
            full: queue_full,
        };
        core.poll(now, &mut out);
    }
    flush(s);
    arm(s, sys, now, left, full_before);
    StepReturn::Continue
}

/// Longest wait armed at once; a later deadline is re-armed on waking.
const WAIT_MAX_MS: u64 = 60_000;

/// Arm the step's wake. Frames left past a budget are read at the next
/// step. A frame or acknowledgement refused room in a queue this step
/// emptied is retried at the next step too; while a queue still holds
/// bytes, its channel's drain wakes the module instead. Otherwise the
/// earliest reply deadline is the only wake the inputs do not give.
unsafe fn arm(s: &State, sys: &SyscallTable, now: u64, left: u8, full_before: u32) {
    let queued = s.q.iter().any(|q| q.end != q.start);
    let refused = left & PUMP_ROOM != 0 || s.queue_full != full_before;
    if left & PUMP_BUDGET != 0 || (refused && !queued) {
        dev_wake_self(sys);
        return;
    }
    if let Some(due) = s.core.next_deadline() {
        let wait_ms = due.saturating_sub(now).min(WAIT_MAX_MS);
        dev_wake_in(sys, (wait_ms as u32).saturating_mul(1000).max(1));
    }
}

/// One line per operation refused, as its STATUS leaves: the operation,
/// tc's status and reason (`tcs_why`: tc's own, or the layer that refused
/// with that layer's status), the step a failed exchange ended in, and the
/// send side the last export refused saw.
fn log_refusal(sys: &SyscallTable, st: &TcStatus, c: &TcsCounters) {
    let mut l = Line {
        b: [0u8; 192],
        n: 0,
    };
    l.put(b"[tc] refused");
    l.hex(b" op=0x", st.op);
    l.hex(b" status=0x", st.status);
    l.hex(b" why=0x", st.reason);
    l.hex(b" step=0x", c.last_step);
    l.num(b" una=", c.last_send[0]);
    l.num(b" nxt=", c.last_send[1]);
    l.num(b" retx_base=", c.last_send[2]);
    l.num(b" retx_len=", c.last_send[3]);
    l.num(b" anchored=", c.last_send[4]);
    // SAFETY: the kernel's table, for the whole step.
    unsafe { dev_log(sys, 2, l.b.as_ptr(), l.n) };
}

/// A log line being written.
struct Line {
    b: [u8; 192],
    n: usize,
}

impl Line {
    fn put(&mut self, s: &[u8]) {
        let k = s.len().min(self.b.len() - self.n);
        self.b[self.n..self.n + k].copy_from_slice(&s[..k]);
        self.n += k;
    }

    fn hex(&mut self, label: &[u8], v: u8) {
        self.put(label);
        let mut d = [0u8; 2];
        hex::encode(&[v], &mut d);
        self.put(&d);
    }

    fn num(&mut self, label: &[u8], v: u32) {
        self.put(label);
        let mut d = [0u8; 10];
        // SAFETY: ten bytes hold any u32 in decimal.
        let k = unsafe { fmt_u32_raw(d.as_mut_ptr(), v) };
        self.put(&d[..k]);
    }
}

fluxor_rt::wasm_entry!();
