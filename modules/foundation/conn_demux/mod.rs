//! Connection-level demultiplexer for horizontally-scaled TLS+HTTP lanes.
//!
//! Sits on a single shared `ip` module's `net_out` and fans each net_proto
//! frame out to one of N downstream TLS+HTTP compute lanes:
//!
//!   ip.net_out        → conn_demux.conn_in
//!   conn_demux.lane_0 → tls_0.cipher_in
//!   conn_demux.lane_1 → tls_1.cipher_in   (… lane_2, lane_3)
//!
//! Routing key is the per-connection `conn_id` — the leading u16 LE of
//! every per-connection net_proto message (MSG_ACCEPTED `[conn_id][port]…`,
//! MSG_DATA `[conn_id][data]`, MSG_CLOSED `[conn_id][kind]`, and the
//! sidebands a connection was granted: MSG_TRACE_CTX, MSG_RETX_ACK, …). All
//! frames of one connection share a conn_id and therefore land on the same
//! lane, giving stable per-connection affinity without any per-flow table.
//! Ids are not relabelled and commands do not pass through here, so what a
//! lane asks for on its bind and what `ip` grants reach each other
//! unchanged.
//!
//! Why this and not the frame-level `demux`: the baseline shows the `ip`
//! stack is ~99.6% idle while `tls` saturates the core, and N independent
//! `ip` instances cannot share one IP/MAC identity (ARP/DHCP race). So we keep
//! ONE `ip` (one identity, one TCP accept loop) and replicate only the
//! compute-heavy `tls`+`http` stages — the parallelism lands on the actual
//! bottleneck. The return path (lane `cipher_out` → `ip.net_in`) is a plain
//! `merge` edge in the graph; this module is unidirectional (ip → lanes).
//!
//! Frame format on every port: `[msg_type:u8][len:u16 LE][payload:len]`
//! (net_proto / NET_FRAME_HDR = 3), matching `crates/fluxor-rt/src/lib.rs`.

#![no_std]

use core::ffi::c_void;

use abi::contracts::net::net_proto;
use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

/// Net-proto header: `[msg_type:u8][len:u16 LE]`.
const HDR: usize = 3;
/// `NET_MSG_BOUND` (IP→TLS): the reply to a listener `CMD_BIND`. It is a
/// CONTROL-plane frame, not per-connection — its `payload[0]` is a listener
/// id (typically 0), NOT a routable `conn_id`. With one shared `ip` and N
/// lanes each binding the same port, `ip` emits one BOUND per lane's bind,
/// and every lane's TLS waits for its own, which carries its requester tag.
/// So BOUND must fan to ALL lanes; routing it by `payload[0]` would deliver
/// it to one lane and wedge the others in their bind path.
const NET_MSG_BOUND: u8 = net_proto::MSG_BOUND;

/// Whether a `MSG_ERROR` refuses a bind or a dial: it names the requester
/// that asked and no connection, so like `NET_MSG_BOUND` it fans to every
/// lane.
fn refuses_a_request(payload: &[u8]) -> bool {
    matches!(
        net_proto::error_parts(payload),
        Some((net_proto::ErrorOf::Bind(_) | net_proto::ErrorOf::Dial(_), _))
    )
}
/// The largest frame routed, header included (`CONN_IN_ACCEPTS_RECORD`
/// and every lane's `max_record`): whatever a transport's `net_out` may
/// carry. A frame is forwarded whole, so a lane carries what came in.
const FRAME_MAX: usize = 1483;
/// Max payload we route in one frame.
const MAX_PAYLOAD: usize = FRAME_MAX - HDR;
/// Largest number of lanes (one TLS+HTTP pipeline per A76 core, minus the
/// core hosting ip/conn_demux). `lane_0` is `out[0]`; `lane_1..` are
/// discovered via `dev_channel_port`.
const MAX_LANES: usize = 4;

#[repr(C)]
pub struct ConnDemuxState {
    syscalls: *const SyscallTable,
    in_chan: i32,
    /// `lane_chan[0..lane_count]` are the live downstream lane channels.
    lane_chan: [i32; MAX_LANES],
    lane_count: u32,
    /// Per-lane routed-frame counters (diagnostics).
    to_lane: [u32; MAX_LANES],
    /// Frames with no conn_id (len == 0) broadcast to every lane.
    broadcast: u32,
    /// Clock (ms) of the last distribution heartbeat.
    beat_ms: u32,
    /// Frames counted (routed, broadcast, dropped) at the last heartbeat.
    beat_total: u32,
    /// Bitmask of lanes that still owe delivery of the frame currently
    /// held in `frame_buf`. Non-zero ⇒ a frame is pending: we retry it
    /// (and read NO new input) until it clears, so downstream backpressure
    /// propagates to `in_chan` instead of silently dropping the frame.
    pending_mask: u32,
    /// Total bytes (HDR + payload) of the held frame.
    pending_total: usize,
    /// Whether the held frame is a control broadcast (counts `broadcast`)
    /// vs a per-connection unicast (counts `to_lane[lane]`).
    pending_is_bcast: bool,
    /// Frames dropped because they were oversized/malformed (never routable).
    /// Backpressured frames are retained, not dropped, so this stays 0 in
    /// normal operation — a non-zero value flags a real framing fault.
    dropped: u32,
    frame_buf: [u8; HDR + MAX_PAYLOAD],
}

/// Map a connection id to a lane index in `0..lane_count`. FNV-style mix so
/// adjacent conn_ids spread across lanes; modulo over the (static) lane
/// count gives a fixed assignment for the life of the graph.
#[inline]
fn lane_for_conn(conn_id: u16, lane_count: u32) -> usize {
    if lane_count <= 1 {
        return 0;
    }
    let mut h = (conn_id as u32).wrapping_add(0x9E37_79B1);
    h = h.wrapping_mul(0x0100_0193); // FNV prime
    h ^= h >> 16;
    (h % lane_count) as usize
}

/// Attempt to write the whole framed packet to `chan`. Kernel ring writes
/// are **all-or-nothing**: `channel_write` returns `total` only if the ring
/// had room for every byte, else a short count / `CHAN_EAGAIN`. A channel can
/// report writable (`POLL_OUT`) yet still reject a full frame that exceeds the
/// remaining room, so the poll is a fast-reject gate, not a capacity check —
/// the `== total` test is what actually proves delivery. Returns `true` only
/// when the entire frame landed.
unsafe fn write_framed(sys: &SyscallTable, chan: i32, buf: *const u8, total: usize) -> bool {
    if chan < 0 {
        return false;
    }
    let poll = (sys.channel_poll)(chan, 0x02);
    if poll <= 0 || (poll as u32 & 0x02) == 0 {
        return false;
    }
    (sys.channel_write)(chan, buf, total) == total as i32
}

/// Deliver the held frame to every lane still set in `pending_mask`, clearing
/// each lane's bit only on a confirmed full write. Lanes that reject the frame
/// (full ring) keep their bit and are retried next step. On full delivery the
/// matching counter is bumped (per-lane for unicast, `broadcast` once for a
/// control frame).
unsafe fn flush_pending(s: &mut ConnDemuxState, sys: &SyscallTable) {
    let buf = s.frame_buf.as_ptr();
    let total = s.pending_total;
    let mut i = 0usize;
    while i < s.lane_count as usize && i < MAX_LANES {
        let bit = 1u32 << i;
        if (s.pending_mask & bit) != 0 && write_framed(sys, s.lane_chan[i], buf, total) {
            s.pending_mask &= !bit;
            if !s.pending_is_bcast {
                s.to_lane[i] = s.to_lane[i].wrapping_add(1);
            }
        }
        i += 1;
    }
    if s.pending_mask == 0 && s.pending_is_bcast {
        s.broadcast = s.broadcast.wrapping_add(1);
        s.pending_is_bcast = false;
    }
}

fluxor_rt::module_facts! {
    state: ConnDemuxState,
    arena: 0,
    records: [
        in 0 CONN_IN_ACCEPTS_RECORD = FRAME_MAX,
        out 0 LANE_0_MAX_RECORD = FRAME_MAX,
        out 1 LANE_1_MAX_RECORD = FRAME_MAX,
        out 2 LANE_2_MAX_RECORD = FRAME_MAX,
        out 3 LANE_3_MAX_RECORD = FRAME_MAX,
    ],
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes, `syscalls` the kernel's syscall table, and `params`
/// the config TLV blob of `params_len` bytes (may be null when it is empty).
#[unsafe(no_mangle)]
#[link_section = ".text.module_new"]
pub unsafe extern "C" fn module_new(
    in_chan: i32,
    out_chan: i32,
    _ctrl_chan: i32,
    _params: *const u8,
    _params_len: usize,
    state: *mut u8,
    _state_size: usize,
    syscalls: *const SyscallTable,
) -> i32 {
    let s = unsafe { &mut *(state as *mut ConnDemuxState) };
    s.syscalls = syscalls;
    s.in_chan = in_chan;
    s.lane_chan = [-1; MAX_LANES];
    s.to_lane = [0; MAX_LANES];
    s.broadcast = 0;
    s.beat_ms = 0;
    s.beat_total = 0;
    s.pending_mask = 0;
    s.pending_total = 0;
    s.pending_is_bcast = false;
    s.dropped = 0;

    // lane_0 is out[0]; lane_1.. are discovered. A lane is live iff its
    // channel resolves to a non-negative handle. Lanes must be contiguous
    // from 0 (the graph wires them densely), so stop at the first gap.
    s.lane_chan[0] = out_chan;
    let mut count = if out_chan >= 0 { 1 } else { 0 };
    unsafe {
        let sys = &*s.syscalls;
        let mut i = 1usize;
        while i < MAX_LANES {
            let ch = dev_channel_port(sys, 1, i as u8);
            if ch < 0 {
                break;
            }
            s.lane_chan[i] = ch;
            count += 1;
            i += 1;
        }
    }
    s.lane_count = count;
    0
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the instance block this module's
/// `module_new` initialised, live and exclusively this module's for the call.
#[unsafe(no_mangle)]
#[link_section = ".text.module_step"]
pub unsafe extern "C" fn module_step(state: *mut c_void) -> StepReturn {
    let s = &mut *(state as *mut ConnDemuxState);
    let sys = &*s.syscalls;
    let ret = route(s, sys);
    heartbeat(s, sys);
    ret
}

/// Heartbeat period: at most one distribution line per this many ms.
const BEAT_MS: u32 = 5_000;

/// Distribution heartbeat — surfaces the per-lane routed-frame counts so
/// load can be confirmed even across lanes (helps diagnose whether a
/// conn_id % lane_count skew is starving a lane). A line is due once per
/// `BEAT_MS` while the counts move; an idle demux logs nothing and sleeps.
unsafe fn heartbeat(s: &mut ConnDemuxState, sys: &SyscallTable) {
    let mut total = s.broadcast.wrapping_add(s.dropped);
    let mut j = 0usize;
    while j < MAX_LANES {
        total = total.wrapping_add(s.to_lane[j]);
        j += 1;
    }
    if total == s.beat_total {
        return;
    }
    let now = dev_millis(sys) as u32;
    let since = now.wrapping_sub(s.beat_ms);
    if since < BEAT_MS {
        dev_wake_in(sys, (BEAT_MS - since).saturating_mul(1000));
        return;
    }
    s.beat_ms = now;
    s.beat_total = total;
    {
        let mut line = [0u8; 96];
        let lp = line.as_mut_ptr();
        let cap = line.len();
        let mut p = 0usize;
        // `lp` is a raw pointer (Copy) so the closure doesn't alias `line`.
        let emit = |bytes: &[u8], p: &mut usize| {
            let mut k = 0;
            while k < bytes.len() && *p < cap {
                *lp.add(*p) = bytes[k];
                *p += 1;
                k += 1;
            }
        };
        emit(b"[cdx] lanes=", &mut p);
        p += fmt_u32_dec(s.lane_count, lp.add(p));
        let mut i = 0usize;
        while i < s.lane_count as usize && i < MAX_LANES {
            emit(b" l", &mut p);
            p += fmt_u32_dec(i as u32, lp.add(p));
            emit(b"=", &mut p);
            p += fmt_u32_dec(s.to_lane[i], lp.add(p));
            i += 1;
        }
        emit(b" bc=", &mut p);
        p += fmt_u32_dec(s.broadcast, lp.add(p));
        emit(b" drop=", &mut p);
        p += fmt_u32_dec(s.dropped, lp.add(p));
        dev_log(sys, 3, lp, p);
    }
}

/// Route one held or newly read frame to its lane(s).
unsafe fn route(s: &mut ConnDemuxState, sys: &SyscallTable) -> StepReturn {
    if s.in_chan < 0 || s.lane_count == 0 {
        return StepReturn::Continue;
    }

    // A frame held from a prior step takes priority: retry it, and read NO
    // new input until it fully clears. While it is blocked we leave the
    // upstream `in_chan` undrained, so `ip`'s `net_out` ring fills and back-
    // pressure propagates to the source instead of dropping frames here.
    if s.pending_mask != 0 {
        flush_pending(s, sys);
        return if s.pending_mask == 0 {
            StepReturn::Burst
        } else {
            StepReturn::Continue
        };
    }

    let poll = (sys.channel_poll)(s.in_chan, 0x01);
    if poll <= 0 || (poll as u32 & 0x01) == 0 {
        return StepReturn::Continue;
    }

    let buf = s.frame_buf.as_mut_ptr();
    // One whole frame, or nothing: a frame still arriving stays on the
    // channel, and one larger than a lane may carry is dropped whole.
    let (msg_type, payload_len, full_len) =
        net_read_frame_sized(sys, s.in_chan, buf, HDR + MAX_PAYLOAD);
    if msg_type == 0 {
        return StepReturn::Continue;
    }
    if payload_len != full_len {
        s.dropped = s.dropped.wrapping_add(1);
        return StepReturn::Continue;
    }
    s.pending_total = HDR + payload_len;

    // Latch the frame's target lane(s) into `pending_mask`, then attempt
    // delivery. Any lane that can't accept the full frame keeps its bit set
    // and is retried (input-blocked) on the next step — no silent drop.
    //
    // Broadcast (fan to every live lane) when the frame is control-plane:
    //   * `payload_len < 2` — no conn_id at all (edge/control frame), or
    //   * `NET_MSG_BOUND`    — a listener bind reply whose leading id is a
    //     listener id, not a routable conn_id; each lane's TLS waits for the
    //     BOUND on its own tag, or
    //   * a `MSG_ERROR` that refuses a bind or a dial (`refuses_a_request`).
    // Everything else is per-connection: route by the leading u16 conn_id.
    let payload = core::slice::from_raw_parts(buf.add(HDR), payload_len);
    let is_broadcast = payload_len < 2
        || msg_type == NET_MSG_BOUND
        || (msg_type == net_proto::MSG_ERROR && refuses_a_request(payload));
    if is_broadcast {
        s.pending_is_bcast = true;
        s.pending_mask = if s.lane_count >= 32 {
            u32::MAX
        } else {
            (1u32 << s.lane_count) - 1
        };
    } else {
        // The leading u16 LE is the conn_id for every per-connection message.
        let conn_id = u16::from_le_bytes([*buf.add(HDR), *buf.add(HDR + 1)]);
        let lane = lane_for_conn(conn_id, s.lane_count);
        s.pending_is_bcast = false;
        s.pending_mask = 1u32 << lane;
    }

    flush_pending(s, sys);
    // Burst (re-pass) only when the frame fully cleared; otherwise return
    // Continue so we wait for the blocked lane to drain rather than spin.
    if s.pending_mask == 0 {
        StepReturn::Burst
    } else {
        StepReturn::Continue
    }
}

// Wasm entry-point wrappers — no-op on non-wasm targets.
fluxor_rt::wasm_entry!();
