//! log_net — netconsole-style log forwarding.
//!
//! Drains the kernel log ring (via LOG_RING_DRAIN (diag) `diag::LOG_RING_DRAIN`) and
//! forwards chunks as UDP datagrams through the IP module using the
//! datagram surface
//! (see `crates/fluxor-abi/src/contracts/net/datagram.rs`). Use this when the
//! UART is unavailable (HAT blocking GPIO14/15, remote bring-up, etc.).
//!
//! # Wiring
//!
//!   ip.net_out  →  log_net.net_in       (inbound frames from ip — discarded)
//!   log_net.net_out →  ip.net_in        (CMD_DG_BIND + CMD_DG_SEND_TO)
//!
//! # Parameters
//!
//! | Tag | Name      | Type | Default      | Description                     |
//! |-----|-----------|------|--------------|---------------------------------|
//! | 1   | dst_ip    | u32  | 0 (disabled) | Destination IP (LE). Setting `0` or an L2 broadcast (`0xFFFFFFFF`) leaves the module dormant — broadcast would flood the subnet at tick rate. The stack injection in `stacks/debug.toml` pins `dst_ip` via `|required` against `~/.config/fluxor/host.toml` so a missing collector fails at build time, not at runtime. |
//! | 2   | dst_port  | u16  | 6666         | UDP destination port            |
//! | 3   | bind_port | u16  | 6667         | Local UDP source port           |
//!
//! # Delivery
//!
//! Each datagram carries whole log lines, so a datagram lost in transit
//! loses whole lines. Lines the kernel ring could not keep for this consumer
//! are reported as one `[log] <n> lines lost` line at the head of the next
//! datagram, where the gap is. The module sends as many datagrams per step
//! as the network takes, up to [`DATAGRAMS_PER_STEP`]; the network holds a
//! datagram it cannot send yet on the channel, so back-pressure, not a
//! stride, paces a backlog.
//!
//! # Host-side capture
//!
//!   nc -ul 6666
//!   socat -u UDP-RECV:6666 -

#![no_std]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;
// Shared UDP datagram-endpoint lifecycle + send (also used by `transport_buffer`).
pub use fluxor_rt::datagram_endpoint::*;

// ============================================================================
// Constants
// ============================================================================

// datagram opcodes / DG_V4_PREFIX / DG_AF_INET come from
// crates/fluxor-rt/src/lib.rs (shared across consumers).

/// Frame buffer: the larger of one record `net_in` accepts (frames read to
/// be discarded) and one `CMD_DG_SEND_TO` this module writes.
const NET_BUF_SIZE: usize = if NET_IN_ACCEPTS_RECORD > NET_OUT_MAX_RECORD {
    NET_IN_ACCEPTS_RECORD
} else {
    NET_OUT_MAX_RECORD
};

/// Per-datagram log payload budget: whole lines, a lost-lines marker at its
/// head when there is one.
const CHUNK_SIZE: usize = 1024;

/// Room reserved at the head of a datagram for the lost-lines marker.
const MARK_MAX: usize = 32;

/// Datagrams sent at most per step while a backlog drains.
const DATAGRAMS_PER_STEP: usize = 4;

/// LOG_RING_DRAIN (diag) opcode. Kept local to avoid bumping the SDK
/// include surface for a single constant.
const LOG_RING_DRAIN: u32 = abi::registry::diag::LOG_RING_DRAIN;

// ============================================================================
// State
// ============================================================================

#[repr(C)]
struct LogNetState {
    syscalls: *const SyscallTable,
    net_in_chan: i32,
    net_out_chan: i32,

    dst_ip: u32,
    dst_port: u16,
    bind_port: u16,

    /// Shared datagram-endpoint lifecycle + send (`datagram_endpoint` core). Owns the
    /// bind handshake, ep_id, and backoff — the same machine `transport_buffer`
    /// uses, so it lives in one place.
    endpoint: DatagramEndpoint,
    /// One-shot flag so a disabled (dst unset/broadcast) endpoint warns once.
    disabled_warned: u8,

    /// Length of drained-but-unsent bytes in `chunk`. Preserves data across
    /// channel-full retries — if emit_datagram fails, we keep the bytes and
    /// try again next tick instead of losing them.
    pending_len: u16,
    /// Wall clock at which an unbound endpoint reports itself again, and
    /// whether the last step was bound. Together they make the module say
    /// why the collector is receiving nothing: an endpoint that never binds
    /// and a ring with nothing in it are otherwise indistinguishable from
    /// the collector's end, which sees silence either way.
    next_status_ms: u32,
    was_ready: bool,

    /// Stats (informational; readable via memory dump if needed).
    datagrams_sent: u32,
    bytes_forwarded: u32,

    /// Frame buffer for CMD_BIND / CMD_SEND assembly and net_in drain.
    net_buf: [u8; NET_BUF_SIZE],
    /// Scratch for log ring drain chunks.
    chunk: [u8; CHUNK_SIZE],
}

impl LogNetState {
    fn init(&mut self, syscalls: *const SyscallTable) {
        self.syscalls = syscalls;
        self.net_in_chan = -1;
        self.net_out_chan = -1;
        // `dst_ip = 0` = not configured. The module stays dormant
        // until a valid unicast dst_ip is supplied via params.
        self.dst_ip = 0;
        self.dst_port = 6666;
        self.bind_port = 6667;
        // Its datagrams wait while they cannot leave yet (the collector's
        // address resolving) rather than vanish: back-pressure holds the
        // module, and the ring keeps the lines.
        self.endpoint =
            DatagramEndpoint::with_flags(abi::contracts::net::datagram::BIND_FLAG_WAIT_SENDABLE);
        self.disabled_warned = 0;
        self.pending_len = 0;
        self.next_status_ms = 0;
        self.was_ready = false;
        self.datagrams_sent = 0;
        self.bytes_forwarded = 0;
    }
}

// ============================================================================
// Parameters
// ============================================================================

mod params_def {
    use super::p_u16;
    use super::p_u32;
    use super::LogNetState;

    fluxor_rt::define_params! {
        LogNetState;

        1, dst_ip, u32, 0
            => |s, d, len| { s.dst_ip = p_u32(d, len, 0, 0); };

        2, dst_port, u16, 6666
            => |s, d, len| { s.dst_port = p_u16(d, len, 0, 6666); };

        3, bind_port, u16, 6667
            => |s, d, len| { s.bind_port = p_u16(d, len, 0, 6667); };

    }
}

// ============================================================================
// Helpers
// ============================================================================

/// Send `payload` to the configured unicast destination via the shared
/// `datagram_endpoint` core (one `CMD_DG_SEND_TO` datagram). Returns true iff the
/// channel accepted it. Caller must have observed `endpoint.is_ready()`.
unsafe fn emit_datagram(s: &mut LogNetState, payload: *const u8, payload_len: usize) -> bool {
    let sys = &*s.syscalls;
    let to = DgPeer::V4 {
        ip: s.dst_ip,
        port: s.dst_port,
    };
    let data = core::slice::from_raw_parts(payload, payload_len);
    let n = s.endpoint.send_to(
        sys,
        s.net_out_chan,
        to,
        data,
        s.net_buf.as_mut_ptr(),
        NET_BUF_SIZE,
    );
    if n > 0 {
        s.datagrams_sent = s.datagrams_sent.wrapping_add(1);
        s.bytes_forwarded = s.bytes_forwarded.wrapping_add(payload_len as u32);
        true
    } else {
        false
    }
}

/// How often an endpoint that is not forwarding repeats why. Wall clock,
/// so the cadence does not change with the scheduler's tick, and far apart
/// enough that the report costs a negligible share of the ring it shares
/// with the logs it exists to explain.
const STATUS_PERIOD_MS: u32 = 5_000;

/// Say whether the forwarder is carrying logs, and keep saying so while it
/// is not.
///
/// Both of this module's failures are silent at the collector: an endpoint
/// that never binds and a ring that yields nothing both present as no
/// datagrams arriving. So the state that separates them is reported on
/// every transition, and repeated while the endpoint is unbound — the state
/// someone is waiting on. A forwarder that is working says so once and then
/// leaves the ring to the logs.
unsafe fn report_status(s: &mut LogNetState, sys: &SyscallTable, ready: bool) {
    let now = dev_millis(sys) as u32;
    let changed = ready != s.was_ready;
    let due = !ready && now.wrapping_sub(s.next_status_ms) < 0x8000_0000;
    if !changed && !due {
        return;
    }
    s.was_ready = ready;
    s.next_status_ms = now.wrapping_add(STATUS_PERIOD_MS);

    let mut buf = [0u8; 64];
    let p = buf.as_mut_ptr();
    let mut i = 0usize;
    let head: &[u8] = if ready {
        b"[log_net] forwarding sent="
    } else if s.endpoint.is_disabled() {
        b"[log_net] disabled sent="
    } else {
        b"[log_net] binding sent="
    };
    while i < head.len() {
        *p.add(i) = head[i];
        i += 1;
    }
    i += fmt_u32_raw(p.add(i), s.datagrams_sent);
    dev_log(sys, 3, p, i);
}

/// Arm the window an unbound forwarder waits on: the next status repeat,
/// or the end of a bind backoff when that comes first.
unsafe fn arm_unbound_window(s: &LogNetState, sys: &SyscallTable) {
    let now_us = dev_micros(sys);
    let status_left_ms = s.next_status_ms.wrapping_sub(dev_millis(sys) as u32);
    let mut wait_us = if status_left_ms < 0x8000_0000 {
        status_left_ms.saturating_mul(1000)
    } else {
        0
    };
    if s.endpoint.phase == BindPhase::Backoff {
        let left = s.endpoint.backoff_until_micros.saturating_sub(now_us) as u32;
        if left < wait_us {
            wait_us = left;
        }
    }
    dev_wake_in(sys, wait_us.max(1));
}

/// Frames drained from `net_in` per step. This port is one reader of a
/// fanned `ip.net_out`, so every frame ip hands its other consumer lands
/// here too and the fan stalls the moment this ring is full: the drain
/// must keep pace with the fan's own per-step budget, not with the
/// handful of datagram events the endpoint itself expects.
const DISCARD_PER_STEP: usize = 128;

/// Drain inbound frames on net_in and discard them. The IP module may
/// publish MSG_DG_RX_FROM for our bound endpoint — we don't act on
/// remote control input — and a fanned port carries the other
/// consumer's traffic as well.
unsafe fn discard_net_in(s: &mut LogNetState) {
    if s.net_in_chan < 0 {
        return;
    }
    let sys_ptr = s.syscalls;
    let chan = s.net_in_chan;
    let buf = s.net_buf.as_mut_ptr();
    let mut n = 0;
    while n < DISCARD_PER_STEP {
        let poll = ((*sys_ptr).channel_poll)(chan, 0x01 /* POLL_IN */);
        if poll <= 0 || (poll & 0x01) == 0 {
            break;
        }
        let (msg, _) = net_read_frame(&*sys_ptr, chan, buf, NET_BUF_SIZE);
        if msg == 0 {
            break;
        }
        n += 1;
    }
}

// ============================================================================
// Module interface
// ============================================================================

fluxor_rt::module_facts! {
    state: LogNetState,
    records: [
        in 0 NET_IN_ACCEPTS_RECORD = abi::contracts::net::datagram::TRANSPORT_RECORD_MAX,
        out 0 NET_OUT_MAX_RECORD = NET_FRAME_HDR + DG_V4_PREFIX + CHUNK_SIZE,
    ],
}

// Same figure as data, so `pack` records it in the manifest and a graph's
// state-arena demand is summable host-side.

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes, `syscalls` the kernel's syscall table, and `params`
/// the config TLV blob of `params_len` bytes (may be null when it is empty).
#[no_mangle]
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
    unsafe {
        if syscalls.is_null() {
            return abi::answer::INVALID;
        }
        if state.is_null() {
            return abi::answer::INVALID;
        }
        if state_size < core::mem::size_of::<LogNetState>() {
            return abi::answer::NO_MEMORY;
        }

        let s = &mut *(state as *mut LogNetState);
        s.init(syscalls as *const SyscallTable);
        s.net_in_chan = in_chan;
        s.net_out_chan = out_chan;

        let is_tlv =
            !params.is_null() && params_len >= 4 && *params == 0xFE && *params.add(1) == 0x01;
        if is_tlv {
            params_def::parse_tlv(s, params, params_len);
        } else {
            params_def::set_defaults(s);
        }

        0
    }
}

#[no_mangle]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    unsafe {
        if state.is_null() {
            return StepReturn::error(abi::answer::FAILED);
        }
        let s = &mut *(state as *mut LogNetState);
        if s.syscalls.is_null() {
            return StepReturn::error(abi::answer::FAILED);
        }

        let sys = &*s.syscalls;
        // Drive the shared datagram-endpoint lifecycle (bind handshake + backoff);
        // forward only once the endpoint is bound.
        let ready = s.endpoint.poll(
            sys,
            s.net_out_chan,
            s.net_in_chan,
            s.bind_port,
            s.dst_ip,
            &mut s.net_buf,
        );
        if s.endpoint.is_disabled() && s.disabled_warned == 0 {
            let msg = if s.dst_ip == 0 {
                b"[log_net] dst_ip unset; UDP log forwarding disabled".as_ref()
            } else {
                b"[log_net] dst_ip = broadcast rejected; UDP log forwarding disabled".as_ref()
            };
            dev_log(sys, 2, msg.as_ptr(), msg.len());
            s.disabled_warned = 1;
        }
        report_status(s, sys, ready);

        if !ready {
            // The endpoint's own poll reads through net_in while it binds;
            // the status repeat and a bind backoff are the clocks it waits on.
            arm_unbound_window(s, sys);
            return StepReturn::Continue;
        }

        // ── Serving: forward the log ring over the bound endpoint ──
        // Always drain inbound data: net_in is one reader of a fanned port,
        // and a reader that stops draining stops the fan for every reader.
        discard_net_in(s);

        // Send while the network takes datagrams: a chunk a full channel
        // refused first, then fresh whole lines from the ring.
        let mut sent = 0usize;
        while sent < DATAGRAMS_PER_STEP {
            if s.pending_len == 0 && !fill_chunk(s) {
                return StepReturn::Continue;
            }
            let len = s.pending_len as usize;
            if !emit_datagram(s, s.chunk.as_ptr(), len) {
                // The channel is full: the network is holding datagrams it
                // cannot send yet. The chunk is kept, lines and marker
                // together, and is offered again once the channel drains.
                return StepReturn::Continue;
            }
            s.pending_len = 0;
            sent += 1;
        }
        StepReturn::Burst
    }
}

/// Write `[log] <n> lines lost\r\n` into `out`: the bytes written. Decimal
/// by repeated subtraction, since RP PIC modules cannot link runtime division.
fn lost_marker(out: &mut [u8; MARK_MAX], lost: u32) -> usize {
    const HEAD: &[u8] = b"[log] ";
    const TAIL: &[u8] = b" lines lost\r\n";
    let mut pos = 0usize;
    for &c in HEAD {
        out[pos] = c;
        pos += 1;
    }
    let mut v = lost;
    let mut started = false;
    for p in [10_000u32, 1_000, 100, 10, 1] {
        let mut d = 0u8;
        while v >= p {
            v -= p;
            d += 1;
        }
        if d > 0 || started || p == 1 {
            out[pos] = b'0' + d;
            pos += 1;
            started = true;
        }
    }
    for &c in TAIL {
        out[pos] = c;
        pos += 1;
    }
    pos
}

/// Drain the next whole lines into `chunk`, headed by a lost-lines marker
/// when the ring lost lines for this consumer since the last drain. Returns
/// whether there is a datagram to send.
unsafe fn fill_chunk(s: &mut LogNetState) -> bool {
    let sys_ptr = s.syscalls;
    let body = s.chunk.as_mut_ptr().add(MARK_MAX);
    let ret = ((*sys_ptr).provider_call)(
        -1,
        LOG_RING_DRAIN,
        core::ptr::null_mut(),
        0,
        body,
        CHUNK_SIZE - MARK_MAX,
    );
    if ret <= 0 {
        return false;
    }
    let len = ((ret as u32) & 0xFFFF) as usize;
    let lost = ((ret as u32) >> 16) & 0x7FFF;
    if len == 0 && lost == 0 {
        return false;
    }
    // The marker, then the lines, contiguous at the chunk's head.
    let mut mark = [0u8; MARK_MAX];
    let pos = if lost > 0 {
        lost_marker(&mut mark, lost)
    } else {
        0
    };
    let chunk = s.chunk.as_mut_ptr();
    // Move the lines down to sit right after the marker.
    core::ptr::copy(body, chunk.add(pos), len);
    core::ptr::copy_nonoverlapping(mark.as_ptr(), chunk, pos);
    s.pending_len = (pos + len) as u16;
    true
}

// Wasm entry-point wrappers — no-op on non-wasm targets. See
// `crates/fluxor-rt/src/wasm_entry.rs` for the wasm32 module_init_wasm /
// module_step_wasm definitions.
fluxor_rt::wasm_entry!();
