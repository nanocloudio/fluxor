//! TCP protocol — minimal connection-oriented transport.
//!
//! Implements a basic TCP state machine for client and server connections.

use super::abi::contracts::net::net_proto::{Dial, REQUESTER_TAG_NONE};
use super::ipv4;

/// TCP header minimum length (no options)
pub const TCP_HEADER_LEN: usize = 20;

/// `TcpConn::local_slot` wildcard: not bound to a specific local address.
/// Listeners and datagram endpoints carry this so they are reachable at
/// every configured local address; accepted/connected conns latch a
/// concrete slot instead.
pub const LOCAL_SLOT_ANY: u16 = 0xFFFF;

/// TCP flags
pub const FIN: u8 = 0x01;
pub const SYN: u8 = 0x02;
pub const RST: u8 = 0x04;
pub const PSH: u8 = 0x08;
pub const ACK: u8 = 0x10;

/// TCP connection states (RFC 793 §3.2).
///
// ════════════════════════════════════════════════════════════════
// TCP State Transitions (RFC 793, simplified)
// ════════════════════════════════════════════════════════════════
//
// State        | Trigger              | Next          | Action
// ─────────────|──────────────────────|───────────────|────────────────
// Closed       | active open          | SynSent       | send SYN
// Closed       | passive open         | Listen        |
// Listen       | recv SYN             | SynReceived   | send SYN+ACK
// SynSent      | recv SYN+ACK        | Established   | send ACK
// SynReceived  | recv ACK             | Established   |
// Established  | close()              | FinWait1      | send FIN
// Established  | recv FIN             | CloseWait     | send ACK
// FinWait1     | recv ACK of FIN      | FinWait2      |
// FinWait1     | recv FIN             | TimeWait      | send ACK
// FinWait2     | recv FIN             | TimeWait      | send ACK
// CloseWait    | close()              | LastAck       | send FIN
// LastAck      | recv ACK of FIN      | Closed        |
// TimeWait     | timeout (2×MSL)      | Closed        |
//
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TcpState {
    Closed = 0,
    SynSent = 1,
    Established = 2,
    FinWait1 = 3,
    FinWait2 = 4,
    CloseWait = 5,
    LastAck = 6,
    TimeWait = 7,
    Listen = 8,
    SynReceived = 9,
    /// Simultaneous close: our FIN is outstanding and the peer's FIN has
    /// already been acknowledged. Reached from `FinWait1` on a FIN that does
    /// not also acknowledge our FIN; leaves for `TimeWait` when it is.
    Closing = 10,
}

impl TcpState {
    /// A synchronised state, i.e. one in which both sides have agreed a
    /// sequence space, so RFC 9293 §3.10.7.4 receive-window acceptability
    /// applies. `SynSent` is excluded: it has no `RCV.NXT` yet and RFC 9293
    /// §3.10.7.3 gives it its own rules.
    #[inline]
    pub fn is_synchronised(self) -> bool {
        matches!(
            self,
            TcpState::Established
                | TcpState::FinWait1
                | TcpState::FinWait2
                | TcpState::CloseWait
                | TcpState::Closing
                | TcpState::LastAck
                | TcpState::TimeWait
                | TcpState::SynReceived
        )
    }
}

/// Reorder buffer: number of slots and bytes per slot.
// Out-of-order segments are held here until the gap ahead of them arrives; a
// segment that does not fit is dropped and retransmitted, so depth trades
// throughput under loss for resident memory rather than correctness. On
// aarch64 a slot holds a whole segment (one MSS), so a bulk flow with one
// loss keeps the four segments behind it; four such slots are 5.7 KiB per
// connection. On the RPs a slot is 512 bytes (256 on RP2040, where four
// 512-byte slots are the difference between `ip` at 28,352 B and 20,600 B —
// measured), which holds the small segments those links carry.
#[cfg(not(fluxor_abi = "thumbv6m"))]
pub const REORDER_SLOTS: usize = 4;
#[cfg(fluxor_abi = "thumbv6m")]
pub const REORDER_SLOTS: usize = 2;
#[cfg(target_arch = "aarch64")]
pub const REORDER_SLOT_BYTES: usize = MSS as usize;
#[cfg(all(not(target_arch = "aarch64"), not(fluxor_abi = "thumbv6m")))]
pub const REORDER_SLOT_BYTES: usize = 512;
#[cfg(fluxor_abi = "thumbv6m")]
pub const REORDER_SLOT_BYTES: usize = 256;

/// A single out-of-order segment held for reassembly.
pub struct ReorderSlot {
    pub seq: u32,
    pub len: u16,
    pub valid: bool,
}

impl ReorderSlot {
    pub const fn empty() -> Self {
        Self {
            seq: 0,
            len: 0,
            valid: false,
        }
    }
}

/// TCP connection block (one per socket).
///
/// Also hosts UDP endpoints (`is_datagram = true`, state = Listen for a
/// bound endpoint). UDP delivery on these slots uses the `datagram`
/// surface (`MSG_DG_RX_FROM` / `MSG_DG_CLOSED`).
pub struct TcpConn {
    pub state: TcpState,
    pub local_port: u16,
    pub remote_port: u16,
    pub remote_ip: u32,

    /// Local-address slot this conn is reached at / sources from. Index into
    /// `IpState::local_addrs`; `0` = primary (`local_ip`). Accepted
    /// conns latch the slot the inbound dst-IP matched; outbound connects use
    /// slot 0; listeners and datagram endpoints carry `LOCAL_SLOT_ANY`
    /// (wildcard — reachable at every local address). The tuple match
    /// (`find_conn_indexed`) gains this axis so the same port at two
    /// addresses is two distinct listeners.
    pub local_slot: u16,

    /// Owner stamped on this endpoint at bind. `0` is the host wildcard. Part
    /// of the datagram bind identity: a second bind of the same `(local_port,
    /// local_slot)` under a different owner is a conflict, not an idempotent
    /// retry.
    pub owner_tag: u16,

    /// When set, this slot is a datagram endpoint. UDP delivery to it
    /// uses `MSG_DG_RX_FROM` framing (opcodes 0x40..0x43). Always false
    /// for TCP conns.
    pub is_datagram: bool,
    /// A datagram endpoint bound with `BIND_FLAG_WAIT_SENDABLE`: its sends
    /// wait on the channel while they cannot leave yet (`dg_send_waits`).
    pub dg_wait: bool,
    /// Counted in the half-open gauge (`SynReceived`); cleared when it
    /// completes or is released, so the gauge never drifts.
    pub half_open_counted: bool,
    /// The consumer has sent `CMD_CLOSE` for this connection. A connection
    /// that ends without it keeps its id reserved for that close (the
    /// net_proto release rule; `release_told_gone`).
    pub consumer_closed: bool,
    /// Challenge-ACK refill epoch last applied to `chal_budget`.
    pub chal_epoch: u8,
    /// The workload network lane this endpoint was opened from (1-based;
    /// 0 = the node's own shared `net_in`/`net_out`). Its events go to that
    /// lane alone, and only that lane may command it.
    pub lane: u8,
    /// A dial translated from a service address: the service address and
    /// port the consumer dialled, which the stream reports as its peer
    /// (`MSG_PEER`). 0 for an untranslated stream.
    pub svc_vip: u32,
    pub svc_vport: u16,
    /// A datagram endpoint's egress port: the ephemeral port its traffic
    /// leaves the node's own address from, held as a slot-0 binding while
    /// the endpoint lives (0 until it first needs one).
    pub egress_port: u16,
    /// The next hop this connection's segments leave by, and the route-table
    /// epoch it was looked up under; looked up again when the epoch moves.
    pub nh_ip: u32,
    pub nh_epoch: u32,
    /// The MSS option the peer's SYN or SYN-ACK carried (raised to
    /// `PEER_MSS_FLOOR`), or a restored connection's send MSS; 0 while the
    /// peer has advertised none, when the RFC 9293 default for the family
    /// applies (`send_mss`).
    pub peer_mss: u16,

    // Send sequence variables
    pub snd_una: u32, // oldest unacknowledged
    pub snd_nxt: u32, // next to send
    pub snd_wnd: u16, // peer's advertised receive window

    // Receive sequence variables
    pub rcv_nxt: u32, // next expected
    pub rcv_wnd: u16, // our receive window advertisement

    /// `SND.WL1` — the sequence number of the segment that last updated
    /// `snd_wnd`. RFC 9293 §3.10.7.4: the window is refreshed only from a
    /// strictly newer segment, so a replayed or reordered advertisement
    /// cannot shrink or reopen the send window.
    pub snd_wl1: u32,
    /// `SND.WL2` — the acknowledgement number of the segment that last
    /// updated `snd_wnd`. Breaks the tie when two segments carry the same
    /// `SEG.SEQ`.
    pub snd_wl2: u32,

    pub iss: u32,
    pub retransmit_timer: u16,
    pub timewait_timer: u16,
    /// 50 ms ticks since the last payload byte moved in either direction on
    /// an Established connection. Compared against the module's
    /// `tcp_idle_s` (0 = never) so a peer that goes silent is closed rather
    /// than holding its slot until it chooses to leave.
    pub idle_timer: u16,
    /// 50 ms ticks spent in CloseWait with the consumer neither sending nor
    /// closing — the peer has closed and the consumer has not yet answered
    /// with CMD_CLOSE. Bounded by `CLOSE_WAIT_TICKS` so a consumer that
    /// never closes cannot pin the slot (net_proto's release rule,
    /// `CLOSED_ID_GRACE_MS`); a `CMD_SEND` restarts it, since a consumer
    /// still writing its half is not one that forgot to close.
    pub closewait_timer: u16,
    /// The sweep window the timers above were last counted in
    /// (`sweep_window_at`): by the timer sweep's last visit, or by the
    /// activation that set them.
    pub swept: u16,
    /// Consecutive retransmissions, zero-window probes or keepalive probes
    /// the peer has not answered. An acknowledgement that moves `SND.UNA`,
    /// opens the window or answers a probe clears it; `tcp_retries` of them
    /// end the connection (RFC 9293 §3.8.3's R2).
    pub retries: u8,
    /// The consumer's orderly close is owed once the staged bytes have gone
    /// (RFC 9293 §3.10.4: CLOSE after every queued SEND), or the FIN could
    /// not be queued yet.
    pub fin_pending: bool,
    /// On the push queue (`push_queue`): staged bytes or a pending FIN wait
    /// on this connection, and the step's drain will try them.
    pub queued: bool,
    /// For a released id held for its consumer (`release_told_gone`): first
    /// the count of the lane's event channel found empty when the notice was
    /// sent (`LaneState::evt_emptied`), then, with the notice read, what the
    /// lane had read of its commands (`LaneState::bytes_read`). The id is
    /// handed out again only once the lane has read past both.
    pub lane_mark: u32,

    // NewReno congestion control
    pub cwnd: u16,         // congestion window (bytes)
    pub ssthresh: u16,     // slow-start threshold
    pub dup_ack_count: u8, // consecutive duplicate ACKs
    pub in_recovery: bool,
    pub recover_seq: u32, // snd_nxt at recovery entry (fast retransmit or RTO)

    /// `SND.UNA` as last reported to the consumer: to a `RETX` connection's
    /// (`MSG_RETX_ACK`), which releases the send bytes it retains up to
    /// there, or to a `CREDIT` connection's as the send limit a block past
    /// it (`MSG_SEND_CREDIT`). The segment that moves `SND.UNA` reports it;
    /// one whose report found the consumer's channel full is reported again
    /// by the timer sweep.
    pub ack_told: u32,

    // Jacobson/Karn RTT estimation (RFC 6298), in milliseconds of the
    // module's clock: `srtt` is RTT * 8 and `rttvar` RTTVAR * 4 (fixed
    // point), `rto` the timeout itself. The retransmit timer counts 50 ms
    // sweep windows and fires once they cover `rto` (`rto_elapsed`).
    pub srtt: u16,
    pub rttvar: u16,
    pub rto: u16,
    pub rtt_seq: u32,
    pub rtt_start: u32,
    pub rtt_active: bool,

    // Receive bookkeeping, carried in the continuity checkpoint.
    // `delivered_bytes` is the total written to the consumer channel for
    // this connection; `consumed_bytes` is `delivered_bytes` as of the last
    // window update (`update_rcv_wnd`). Their difference is how far RCV.NXT
    // has moved into the window advertised then, which is what keeps that
    // window's right edge from moving back (`hold_right_edge`).
    pub delivered_bytes: u32,
    pub consumed_bytes: u32,

    /// Latched when a close notification (`MSG_CLOSED` / `MSG_ERROR`)
    /// can't be queued because both `net_out_chan` and the IP-side
    /// fallback queue are full. The slot is held in its current state
    /// until `step_tcp_timers` retries successfully; without the
    /// latch a queue-full at the moment of close would lose the
    /// consumer event entirely.
    pub pending_close_notify: u8,
    /// The sidebands granted on this connection (`net_proto::flag`): a
    /// listener's grant, carried to every connection it accepts, or the
    /// dial's. `RETX` means the consumer keeps what it sends and this
    /// module keeps nothing; without it the bytes in flight are held in the
    /// connection's send buffer (`sbuf`).
    pub flags: u8,
    /// The send buffer: the pool block holding `[sbuf_seq, sbuf_seq +
    /// sbuf_len)` — the bytes sent and not yet acknowledged, for a
    /// connection whose consumer keeps no copy, and after `SND.NXT` the
    /// bytes staged and not yet sent — `SBUF_NONE` while the connection
    /// holds none; the ring offset of its oldest byte, that byte's sequence
    /// number and how many bytes it holds. A block is taken when a burst
    /// starts and given back when everything in it is acknowledged and sent
    /// (`send_pool.rs`).
    pub sbuf: u16,
    pub sbuf_head: u32,
    pub sbuf_seq: u32,
    pub sbuf_len: u32,
    /// The `CMD_CONNECT_TO` that opened this connection, which its one answer
    /// names (`MSG_CONNECTED`, or `MSG_ERROR` for a dial that failed). No dial
    /// for an accepted connection or a listener.
    pub dial: Dial,
    /// The wall clock at which that dial is given up, still in SYN-SENT
    /// (`net_proto::CONNECT_GIVE_UP_MS` after it was read).
    pub dial_by_ms: u32,
    /// Head-sampling decision latched ONCE at accept: the W3C trace-flags
    /// (`TRACE_FLAGS_SAMPLED` or 0) emitted for this connection's span AND
    /// propagated downstream. Read — never recomputed — at span close.
    pub sampled_flags: u8,
    /// Per-peer challenge-ACK allowance remaining in the current refill
    /// window (`CHALLENGE_ACK_PEER_BUDGET`, refilled by the 50 ms TCP timer).
    /// Bounds how much traffic one connection can make this host emit in
    /// response to spoofed in-window RSTs and SYNs.
    pub chal_budget: u8,
    /// Acknowledgements left this refill window for segments outside the
    /// receive window (`OLD_SEGMENT_ACK_BUDGET`, refilled with
    /// `chal_budget`).
    pub ack_budget: u8,

    /// Observability: monotonic-micros start of this connection's
    /// `tcp.connection` span, latched at accept when the telemetry port is
    /// wired (`0` = no span).
    pub span_start_us: u64,
    /// Root W3C trace context for this connection: minted at accept, used for
    /// the `tcp.connection` span AND propagated downstream as `MSG_TRACE_CTX`
    /// so TLS/HTTP parent their spans under `span_id` in the same `trace_id`.
    pub trace_id: [u8; 16],
    pub span_id: [u8; 8],

    // Bounded reorder buffer. Per-slot payload storage lives in
    // `reorder_buf`; metadata in `reorder_slots`.
    pub reorder_slots: [ReorderSlot; REORDER_SLOTS],
    pub reorder_buf: [u8; REORDER_SLOTS * REORDER_SLOT_BYTES],
}

impl TcpConn {
    pub const fn new() -> Self {
        const EMPTY: ReorderSlot = ReorderSlot::empty();
        Self {
            state: TcpState::Closed,
            local_port: 0,
            remote_port: 0,
            remote_ip: 0,
            local_slot: LOCAL_SLOT_ANY,
            owner_tag: 0,
            is_datagram: false,
            dg_wait: false,
            half_open_counted: false,
            consumer_closed: false,
            chal_epoch: 0,
            lane: 0,
            svc_vip: 0,
            svc_vport: 0,
            egress_port: 0,
            nh_ip: 0,
            nh_epoch: 0,
            peer_mss: 0,
            snd_una: 0,
            snd_nxt: 0,
            snd_wnd: 0,
            snd_wl1: 0,
            snd_wl2: 0,
            rcv_nxt: 0,
            rcv_wnd: INITIAL_RCV_WND,
            iss: 0,
            retransmit_timer: 0,
            timewait_timer: 0,
            idle_timer: 0,
            closewait_timer: 0,
            swept: 0,
            retries: 0,
            fin_pending: false,
            queued: false,
            lane_mark: 0,
            cwnd: INITIAL_CWND,
            ssthresh: 0xFFFF,
            dup_ack_count: 0,
            in_recovery: false,
            recover_seq: 0,
            ack_told: 0,
            srtt: 0,
            rttvar: 0,
            rto: RTO_INITIAL,
            rtt_seq: 0,
            rtt_start: 0,
            rtt_active: false,
            delivered_bytes: 0,
            consumed_bytes: 0,
            pending_close_notify: 0,
            flags: 0,
            sbuf: SBUF_NONE,
            sbuf_head: 0,
            sbuf_seq: 0,
            sbuf_len: 0,
            dial: Dial::none(REQUESTER_TAG_NONE),
            dial_by_ms: 0,
            sampled_flags: 0,
            chal_budget: CHALLENGE_ACK_PEER_BUDGET,
            ack_budget: OLD_SEGMENT_ACK_BUDGET,
            span_start_us: 0,
            trace_id: [0; 16],
            span_id: [0; 8],
            reorder_slots: [EMPTY; REORDER_SLOTS],
            reorder_buf: [0u8; REORDER_SLOTS * REORDER_SLOT_BYTES],
        }
    }

    pub fn is_active(&self) -> bool {
        self.state != TcpState::Closed
    }
}

/// `TcpConn::sbuf` while the connection holds no send buffer.
pub const SBUF_NONE: u16 = u16::MAX;

/// Bytes of `c`'s send buffer not yet sent: those from `SND.NXT` to its
/// end (0 without a buffer).
#[inline]
pub fn staged(c: &TcpConn) -> u32 {
    if c.sbuf == SBUF_NONE {
        return 0;
    }
    let sent = c.snd_nxt.wrapping_sub(c.sbuf_seq);
    c.sbuf_len.saturating_sub(sent)
}

/// `tcp_retries` when the graph declares none: the retransmissions, zero
/// window probes or keepalive probes that go unanswered before the
/// connection is given up — on the doubling RTO schedule from one second,
/// about four minutes (RFC 1122 §4.2.3.5 asks for at least 100 s).
pub const RETRIES_DEFAULT: u8 = 8;

/// `tcp_fin_wait_s` when the graph declares none: how long FIN-WAIT-2 waits
/// for the peer's FIN once ours is acknowledged.
pub const FIN_WAIT_S_DEFAULT: u16 = 60;

/// `tcp_keepalive_s` when the graph declares none: a minute of silence
/// before a probe where the table is large and a dead peer's slot is
/// cheap to find; none on an MCU-class target, whose few slots the idle
/// close and the consumer's own lifetime bound.
#[cfg(target_arch = "aarch64")]
pub const KEEPALIVE_S_DEFAULT: u16 = 60;
#[cfg(not(target_arch = "aarch64"))]
pub const KEEPALIVE_S_DEFAULT: u16 = 0;

/// Path MSS used for cwnd accounting (conservative lower bound below Ethernet MTU).
pub const MSS: u16 = 1460;

/// Initial congestion window. RFC 6928 raised the initial cwnd from
/// 1 segment (the historical RFC 2581 value) to ~10 MSS (≈14 KB) so
/// short flows can fill a typical residential BDP within one RTT
/// instead of slow-start-clipping the first ~100 ms of every
/// connection. RFC 6928's initial window, the common default; matching it
/// brings sub-RTT HTTP responses into the same ballpark.
pub const INITIAL_CWND: u16 = 10 * MSS;

/// Receive window advertised from the handshake until the first delivery;
/// from then on `update_rcv_wnd` sizes it from consumer-ring room, up to
/// `MAX_RCV_WND`. On aarch64 it is a peer's initial congestion window
/// (RFC 6928, ten segments), so its first flight after the handshake is
/// taken whole; 2 KiB on the RPs.
#[cfg(target_arch = "aarch64")]
pub const INITIAL_RCV_WND: u16 = INITIAL_CWND;
#[cfg(not(target_arch = "aarch64"))]
pub const INITIAL_RCV_WND: u16 = 2048;

/// Upper bound on the advertised receive window. Bounds how many bytes
/// the peer may have in flight to us.
///
/// **aarch64** — 44 segments (64,240 bytes), the largest whole number of
/// MSS a 16-bit window holds without scaling. `update_rcv_wnd` sizes the
/// window from consumer-ring room shared between the lane's active
/// receivers, so the sum of windows on a lane never exceeds its 64 KiB
/// consumer ring; the frame ring INTO `ip` (`frames_rx`, 256 KiB on
/// aarch64) holds the windows of four such lanes arriving at once, and so
/// does every ring ahead of it on the frame path (the NIC's `frames_rx`,
/// `conn_guard`'s two ports): a narrower ring there would overrun first,
/// and the build refuses one (`tools/src/ring_demand.rs`).
///
/// **rp2350 / rp2040 / wasm32** — 8 KiB.
#[cfg(target_arch = "aarch64")]
pub const MAX_RCV_WND: u16 = 44 * MSS;
#[cfg(not(target_arch = "aarch64"))]
pub const MAX_RCV_WND: u16 = 8192;

/// The window to advertise: the larger of `share`, what the receive ring can
/// take now, and what is left of the window last advertised, `prev`, after
/// `advanced` bytes have been delivered into it. The second term is what
/// keeps the right edge (RCV.NXT + RCV.WND) from moving back: a window,
/// once offered, is spent down by delivery, not withdrawn. A `prev` of zero
/// (a window a full ring closed) holds nothing.
pub fn hold_right_edge(prev: u16, advanced: u32, share: u16) -> u16 {
    let left = (prev as u32).saturating_sub(advanced);
    (left as u16).max(share)
}

/// Initial retransmission timeout, ms (RFC 6298 §2.1).
pub const RTO_INITIAL: u16 = 1000;

/// RTO clamps, ms: RFC 6298's one-second floor (§2.4) and a sixty-second
/// ceiling (§2.5).
pub const RTO_MIN: u16 = 1000;
pub const RTO_MAX: u16 = 60_000;

/// The retransmit timer's granularity, ms: one sweep window
/// (`TCP_SWEEP_WINDOW_MS`). RFC 6298's G.
pub const RTO_GRANULARITY_MS: u32 = 50;

/// Maximum TCP connections (incl. LISTEN, ESTABLISHED, FIN_WAIT_*,
/// TIME_WAIT). Each `TcpConn` is ~6 KiB on aarch64, ~2.2 KiB on RP2350 and
/// ~0.7 KiB on RP2040 (`reorder_buf` dominates).
///
/// Sized per board like the rest of the system: see `abi::config::ip` for
/// the per-board profile. Tied to `http::MAX_CONCURRENT_CONNS` —
/// the http module's slot count must not exceed this (compile-time
/// invariant in `crates/fluxor-abi/src/config.rs`).
#[cfg(not(feature = "small_table"))]
pub use super::abi::config::ip::MAX_TCP_CONNS;
/// The `small_table` variant's table: four slots — three datagram endpoints
/// and one TCP connection — or the profile's table where that is smaller.
/// Every slot is a whole connection record, some 6 KiB on aarch64, 2.2 KiB
/// on RP2350 and 0.7 KiB on RP2040 with its reorder buffer, whatever it ends up carrying, so a graph whose traffic is a few
/// datagrams pays for four rather than the profile's table.
#[cfg(feature = "small_table")]
pub const MAX_TCP_CONNS: usize = if super::abi::config::ip::MAX_TCP_CONNS < 4 {
    super::abi::config::ip::MAX_TCP_CONNS
} else {
    4
};

/// Data-offset byte of an emitted TCP header that carries no option: five
/// 32-bit words, a 20-byte header. Every segment but a SYN is this shape.
pub const TCP_DATA_OFFSET_BYTE: u8 = 0x50;

/// An emitted SYN or SYN-ACK carries one option, the maximum segment size
/// this stack receives (RFC 9293 §3.7.1): kind 2, length 4, the size in
/// network order. Without it a peer sends the 536-byte default. The header
/// is six words, 24 bytes.
pub const OPT_MSS: u8 = 2;
pub const OPT_MSS_LEN: u8 = 4;
pub const TCP_SYN_HEADER_LEN: usize = TCP_HEADER_LEN + OPT_MSS_LEN as usize;
pub const TCP_SYN_DATA_OFFSET_BYTE: u8 = 0x60;

/// Low bits of a SYN cookie that carry its epoch ordinal. Two bits give a
/// validity window of the current epoch plus the preceding one — longer than
/// any client SYN-retransmit ladder, far shorter than the wrap.
pub const SYN_COOKIE_EPOCH_MASK: u32 = 0x3;

/// A SYN cookie reconstructs the whole connection block from the returning
/// ACK. That holds only while nothing negotiated in the handshake has to be
/// remembered: a peer's option value is not in the ACK, and 32 bits of ISN
/// cannot carry it honestly. The one option this stack emits, its own
/// receive MSS, is a compile-time constant the reconstruction needs no
/// record of.
///
/// These assertions are the transmit half of that precondition — a plain
/// header is exactly `TCP_HEADER_LEN`, a SYN's exactly the MSS option more.
/// Adding an option to an emitted SYN means changing
/// `TCP_SYN_DATA_OFFSET_BYTE`, which fails the build here rather than
/// silently invalidating every cookie. `cookie_mode_admissible` is the
/// receive half.
const _: () = assert!((TCP_DATA_OFFSET_BYTE >> 4) as usize * 4 == TCP_HEADER_LEN);
const _: () = assert!((TCP_SYN_DATA_OFFSET_BYTE >> 4) as usize * 4 == TCP_SYN_HEADER_LEN);

/// Parsed TCP header
pub struct TcpHeader {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq_num: u32,
    pub ack_num: u32,
    pub data_offset: usize,
    pub flags: u8,
    pub window: u16,
    pub payload_offset: usize,
    pub payload_len: usize,
}

/// Parse a TCP header from raw data.
///
/// # Safety
/// `data` must point to at least `len` valid bytes of TCP data (after IP header).
pub unsafe fn parse_tcp(data: *const u8, len: usize) -> Option<TcpHeader> {
    if len < TCP_HEADER_LEN {
        return None;
    }

    let src_port = (*data as u16) << 8 | (*data.add(1) as u16);
    let dst_port = (*data.add(2) as u16) << 8 | (*data.add(3) as u16);
    let seq_num = u32::from_be_bytes([*data.add(4), *data.add(5), *data.add(6), *data.add(7)]);
    let ack_num = u32::from_be_bytes([*data.add(8), *data.add(9), *data.add(10), *data.add(11)]);
    let data_offset_raw = *data.add(12);
    let data_offset = ((data_offset_raw >> 4) as usize) * 4;
    let flags = *data.add(13);
    let window = (*data.add(14) as u16) << 8 | (*data.add(15) as u16);

    if data_offset < TCP_HEADER_LEN || data_offset > len {
        return None;
    }

    let payload_len = len - data_offset;

    Some(TcpHeader {
        src_port,
        dst_port,
        seq_num,
        ack_num,
        data_offset,
        flags,
        window,
        payload_offset: data_offset,
        payload_len,
    })
}

/// Receive half of the cookie precondition: a segment may take part in a
/// cookie exchange only when it carries no option area, because everything a
/// cookie must reconstruct has to be either a compile-time constant or a
/// field of the segment itself. The one option read from a SYN, the peer's
/// MSS (`peer_mss`), is then absent by construction, so a connection a
/// cookie installs holds `peer_mss` 0 — the RFC 9293 default — exactly as
/// one a slot answered would for the same SYN.
#[inline]
pub fn cookie_mode_admissible(hdr: &TcpHeader) -> bool {
    hdr.data_offset == TCP_HEADER_LEN
}

/// Build a plain TCP header at `dst`; a SYN then takes `add_mss_option`.
/// Does NOT compute checksum — caller must call `compute_tcp_checksum` after
/// the full segment (header + payload) is assembled in the frame buffer.
///
/// # Safety
/// `dst` must point to at least 20 writable bytes.
#[inline(never)]
pub unsafe fn build_tcp_header(
    dst: *mut u8,
    src_port: u16,
    dst_port: u16,
    seq_num: u32,
    ack_num: u32,
    flags: u8,
    window: u16,
) -> usize {
    use core::ptr::write_volatile as wv;
    wv(dst, (src_port >> 8) as u8);
    wv(dst.add(1), (src_port & 0xFF) as u8);
    wv(dst.add(2), (dst_port >> 8) as u8);
    wv(dst.add(3), (dst_port & 0xFF) as u8);
    let seq = seq_num.to_be_bytes();
    wv(dst.add(4), seq[0]);
    wv(dst.add(5), seq[1]);
    wv(dst.add(6), seq[2]);
    wv(dst.add(7), seq[3]);
    let ack = ack_num.to_be_bytes();
    wv(dst.add(8), ack[0]);
    wv(dst.add(9), ack[1]);
    wv(dst.add(10), ack[2]);
    wv(dst.add(11), ack[3]);
    wv(dst.add(12), TCP_DATA_OFFSET_BYTE);
    wv(dst.add(13), flags);
    wv(dst.add(14), (window >> 8) as u8);
    wv(dst.add(15), (window & 0xFF) as u8);
    wv(dst.add(16), 0u8);
    wv(dst.add(17), 0u8);
    wv(dst.add(18), 0u8);
    wv(dst.add(19), 0u8);

    TCP_HEADER_LEN
}

/// Follow the plain header a SYN or SYN-ACK was built with at `dst` by the
/// MSS option advertising `mss`, the segment size this stack receives from
/// the peer, and raise the data offset to it. Returns `TCP_SYN_HEADER_LEN`.
///
/// # Safety
/// `dst` must point to at least 24 writable bytes holding a header
/// `build_tcp_header` built.
#[inline(never)]
pub unsafe fn add_mss_option(dst: *mut u8, mss: u16) -> usize {
    use core::ptr::write_volatile as wv;
    wv(dst.add(12), TCP_SYN_DATA_OFFSET_BYTE);
    wv(dst.add(TCP_HEADER_LEN), OPT_MSS);
    wv(dst.add(TCP_HEADER_LEN + 1), OPT_MSS_LEN);
    wv(dst.add(TCP_HEADER_LEN + 2), (mss >> 8) as u8);
    wv(dst.add(TCP_HEADER_LEN + 3), (mss & 0xFF) as u8);
    TCP_SYN_HEADER_LEN
}

/// The MSS a peer receives when its SYN carries no MSS option (RFC 9293
/// §3.7.1): 536 over IPv4 and 1220 over IPv6 — the minimum reassembly size
/// of each (576, 1280) less the network and TCP headers.
pub const DEFAULT_MSS_V4: u16 = 536;
pub const DEFAULT_MSS_V6: u16 = 1220;

/// The least MSS option honoured: a smaller advertisement is raised to it.
/// A peer that names a few bytes would otherwise make every byte it is sent
/// cost a whole segment's headers and a frame of this stack's.
pub const PEER_MSS_FLOOR: u16 = 64;

/// Offset, from `l4`, of the two value bytes of the MSS option in the TCP
/// header at `l4` whose data offset is `doff` (bytes); `None` when the
/// option area holds none or is malformed before one is reached. Options
/// are walked as RFC 9293 §3.1 lays them out: kind 0 ends the list, kind 1
/// is one byte, every other kind carries its own length of at least two.
///
/// # Safety
/// `l4` must point to at least `doff` readable bytes.
pub unsafe fn mss_option_at(l4: *const u8, doff: usize) -> Option<usize> {
    let mut off = TCP_HEADER_LEN;
    while off < doff {
        let kind = *l4.add(off);
        if kind == 0 {
            return None;
        }
        if kind == 1 {
            off += 1;
            continue;
        }
        if off + 1 >= doff {
            return None;
        }
        let len = *l4.add(off + 1) as usize;
        if len < 2 || off + len > doff {
            return None;
        }
        if kind == OPT_MSS && len == OPT_MSS_LEN as usize {
            return Some(off + 2);
        }
        off += len;
    }
    None
}

/// The MSS option of the SYN or SYN-ACK `hdr` parsed from `l4`, raised to
/// `PEER_MSS_FLOOR`; 0 when it carries none (the field `TcpConn::peer_mss`
/// keeps).
///
/// # Safety
/// `l4` must be the segment `hdr` was parsed from.
pub unsafe fn peer_mss(l4: *const u8, hdr: &TcpHeader) -> u16 {
    match mss_option_at(l4, hdr.data_offset) {
        Some(at) => u16::from_be_bytes([*l4.add(at), *l4.add(at + 1)]).max(PEER_MSS_FLOOR),
        None => 0,
    }
}

/// The largest segment sent to a peer: this stack's own MSS for the family
/// (`own`), and no more than the peer advertised (`peer_mss`, 0 for none:
/// the family's RFC 9293 default, `v6` choosing it).
#[inline]
pub fn send_mss(own: u16, peer_mss: u16, v6: bool) -> u16 {
    let peer = if peer_mss != 0 {
        peer_mss
    } else if v6 {
        DEFAULT_MSS_V6
    } else {
        DEFAULT_MSS_V4
    };
    own.min(peer)
}

/// The MSS a SYN-ACK advertises: this stack's own for the family, and no
/// more than the SYN it answers carried (`peer_mss`; 0 for none, which
/// leaves `own`). Whatever lowered the SYN's option on its way here sits
/// on the path the peer's segments take to this stack; reflecting the
/// lowered value bounds them on that path even when the SYN-ACK and every
/// later segment of ours leave by another. An active open's SYN, before the
/// peer has said anything, advertises `own`.
#[inline]
pub fn syn_ack_mss(own: u16, peer_mss: u16) -> u16 {
    if peer_mss != 0 {
        own.min(peer_mss)
    } else {
        own
    }
}

/// Compute the TCP checksum over a complete segment (header + payload) that
/// has already been assembled in the frame buffer, and write it into the
/// header.
///
/// # Safety
/// `tcp_start` must point to at least `tcp_seg_len` valid bytes.
#[inline(never)]
pub unsafe fn compute_tcp_checksum(
    tcp_start: *mut u8,
    tcp_seg_len: usize,
    src_ip: u32,
    dst_ip: u32,
) {
    *tcp_start.add(16) = 0;
    *tcp_start.add(17) = 0;
    let sum = ipv4::pseudo_header_sum(src_ip, dst_ip, ipv4::PROTO_TCP, tcp_seg_len as u16);
    let cksum = super::csum::finish(super::csum::sum(sum, tcp_start, tcp_seg_len));
    *tcp_start.add(16) = (cksum >> 8) as u8;
    *tcp_start.add(17) = (cksum & 0xFF) as u8;
}

// ============================================================================
// Sequence arithmetic helpers
// ============================================================================

/// Returns true if `a` is before `b` modulo 2^32 (standard TCP ordering).
#[inline]
pub fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

/// Returns true if `a` is at or before `b` modulo 2^32.
#[inline]
pub fn seq_leq(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) <= 0
}

// ============================================================================
// Segment admissibility (RFC 9293 §3.10.7.4, RFC 5961)
// ============================================================================

/// Global challenge-ACK allowance per refill window. RFC 5961 §7 requires a
/// rate limit so the defence cannot be turned into a reflector: an attacker
/// who can forge in-window RSTs must not be able to make this host emit one
/// ACK per forged segment. Sized for MCU targets — an order of magnitude
/// below a server-class limit, and still far above what a healthy peer needs
/// (a legitimate connection issues at most a handful per second).
pub const CHALLENGE_ACK_GLOBAL_BUDGET: u8 = 10;

/// Per-connection share of the same allowance. One noisy peer must not be
/// able to consume the whole global budget and silence the defence for every
/// other connection.
pub const CHALLENGE_ACK_PEER_BUDGET: u8 = 2;

/// Refill period for both buckets, in 50 ms TCP timer ticks (≈1 s).
pub const CHALLENGE_ACK_REFILL_TICKS: u8 = 20;

/// Acknowledgements one connection may send per refill window for segments
/// outside its receive window — old duplicates, keepalives, zero-window
/// probes — which RFC 9293 §3.10.7.4 answers with the current `RCV.NXT`.
/// A connection's own allowance, not a share of a global one: the ACK goes
/// to the connection's peer, so one peer's flood of them reaches no one
/// else and must not silence another connection's keepalives. A healthy
/// peer needs a few a second (one keepalive or probe per RTO, a duplicate
/// per lost ACK); a flood past this is answered no further.
pub const OLD_SEGMENT_ACK_BUDGET: u8 = 16;

/// Sequence space a segment occupies: its payload plus one for each of SYN
/// and FIN, which are themselves sequenced (RFC 9293 §3.4).
#[inline]
pub fn seg_len(flags: u8, payload_len: usize) -> u32 {
    let mut n = payload_len as u32;
    if (flags & SYN) != 0 {
        n = n.wrapping_add(1);
    }
    if (flags & FIN) != 0 {
        n = n.wrapping_add(1);
    }
    n
}

/// Is `val` inside the half-open window `[start, start + wnd)`?
#[inline]
fn in_window(start: u32, wnd: u32, val: u32) -> bool {
    val.wrapping_sub(start) < wnd
}

/// RFC 9293 §3.10.7.4 receive-window acceptability, over the segment's full
/// extent rather than its first byte.
///
/// Four cases, on `SEG.LEN` and `RCV.WND`:
///
/// | `SEG.LEN` | `RCV.WND` | acceptable when                                    |
/// |-----------|-----------|----------------------------------------------------|
/// | 0         | 0         | `SEG.SEQ == RCV.NXT`                                |
/// | 0         | > 0       | `RCV.NXT <= SEG.SEQ < RCV.NXT + RCV.WND`            |
/// | > 0       | 0         | never                                               |
/// | > 0       | > 0       | either endpoint of the segment falls in the window  |
///
/// Testing both endpoints is what makes a segment that straddles the window
/// edge admissible while one that lies wholly beyond it is not; testing only
/// `SEG.SEQ` would admit a segment whose first byte is old and whose tail
/// carries injected data past `RCV.NXT`.
pub fn segment_acceptable(rcv_nxt: u32, rcv_wnd: u16, seq: u32, seg_len: u32) -> bool {
    let wnd = rcv_wnd as u32;
    if seg_len == 0 {
        if wnd == 0 {
            return seq == rcv_nxt;
        }
        return in_window(rcv_nxt, wnd, seq);
    }
    if wnd == 0 {
        return false;
    }
    let last = seq.wrapping_add(seg_len).wrapping_sub(1);
    in_window(rcv_nxt, wnd, seq) || in_window(rcv_nxt, wnd, last)
}

/// What to do with an inbound RST, per RFC 5961 §3.2.
pub enum RstAction {
    /// `SEG.SEQ` is exactly `RCV.NXT` — the only sequence a legitimate peer
    /// can produce. Tear the connection down.
    Reset,
    /// In the receive window but not at `RCV.NXT`. Off-path injection can
    /// reach anywhere in the window, so answer with an ACK that tells a
    /// genuine peer the expected sequence and drop the segment.
    Challenge,
    /// Outside the window entirely — not part of this conversation.
    Drop,
}

/// Classify an inbound RST for a synchronised connection.
pub fn classify_rst(rcv_nxt: u32, rcv_wnd: u16, seq: u32) -> RstAction {
    if seq == rcv_nxt {
        return RstAction::Reset;
    }
    // A zero receive window still admits the exact-`RCV.NXT` case above; a
    // closed window has no other in-window sequence to challenge for.
    if rcv_wnd != 0 && in_window(rcv_nxt, rcv_wnd as u32, seq) {
        return RstAction::Challenge;
    }
    RstAction::Drop
}

/// Is `ack` a valid acknowledgement for a synchronised connection —
/// `SND.UNA <= SEG.ACK <= SND.NXT` (RFC 9293 §3.10.7.4)?
///
/// An ACK above `SND.NXT` acknowledges data never sent; one below `SND.UNA`
/// is a duplicate. Both are admissible as *segments* (the duplicate drives
/// fast retransmit), but neither may install a window or advance `SND.UNA`.
#[inline]
pub fn ack_acceptable(snd_una: u32, snd_nxt: u32, ack: u32) -> bool {
    seq_leq(snd_una, ack) && seq_leq(ack, snd_nxt)
}

/// RFC 9293 §3.10.7.4 send-window update rule. The window is taken only from
/// a segment strictly newer than the one that last set it: `SND.WL1 < SEG.SEQ`,
/// or the same `SEG.SEQ` with a not-older `SEG.ACK`. Without the test a
/// replayed old advertisement — including a zero window — silently stalls or
/// over-opens the sender.
pub fn window_update_allowed(conn: &TcpConn, seq: u32, ack: u32) -> bool {
    seq_lt(conn.snd_wl1, seq) || (conn.snd_wl1 == seq && seq_leq(conn.snd_wl2, ack))
}

/// Install `wnd` as the peer's advertised window and record the segment that
/// supplied it. Callers must have established both segment acceptability and
/// [`window_update_allowed`] first.
pub fn apply_window_update(conn: &mut TcpConn, seq: u32, ack: u32, wnd: u16) {
    conn.snd_wnd = wnd;
    conn.snd_wl1 = seq;
    conn.snd_wl2 = ack;
}

// ============================================================================
// Reorder buffer
// ============================================================================

/// Store an out-of-order segment in the reorder buffer. Returns true if the
/// segment was buffered, false if there is no slot (caller drops it).
pub unsafe fn reorder_insert(conn: &mut TcpConn, seq: u32, payload: *const u8, len: usize) -> bool {
    if len == 0 || len > REORDER_SLOT_BYTES {
        return false;
    }
    // Reject duplicates and overlaps — overlap detection defends against
    // reassembly-based injection.
    let mut i = 0;
    while i < REORDER_SLOTS {
        let slot = &conn.reorder_slots[i];
        if slot.valid {
            let end = slot.seq.wrapping_add(slot.len as u32);
            // New seg fully inside existing?
            if !seq_lt(seq, slot.seq) && seq_lt(seq.wrapping_add(len as u32), end.wrapping_add(1)) {
                return true; // already buffered
            }
            // Any overlap at all — reject to avoid overwrite attacks.
            let new_end = seq.wrapping_add(len as u32);
            if seq_lt(seq, end) && seq_lt(slot.seq, new_end) {
                return false;
            }
        }
        i += 1;
    }
    // Find a free slot.
    let mut slot_idx: Option<usize> = None;
    i = 0;
    while i < REORDER_SLOTS {
        if !conn.reorder_slots[i].valid {
            slot_idx = Some(i);
            break;
        }
        i += 1;
    }
    let si = match slot_idx {
        Some(v) => v,
        None => return false, // all slots full — drop (caller ACKs to re-trigger)
    };
    let off = si * REORDER_SLOT_BYTES;
    let dst = conn.reorder_buf.as_mut_ptr().add(off);
    core::ptr::copy_nonoverlapping(payload, dst, len);
    conn.reorder_slots[si].seq = seq;
    conn.reorder_slots[si].len = len as u16;
    conn.reorder_slots[si].valid = true;
    true
}

/// Drop every reorder slot `rcv_nxt` has passed, and trim one it has
/// entered to the bytes still ahead of it. A retransmission that
/// re-segments across a buffered range, or a drain the consumer refused
/// midway, leaves a slot starting behind `rcv_nxt`: untrimmed it would be
/// held for the connection's life and its bytes delivered when the
/// sequence space wraps onto it.
///
/// # Safety
/// `conn.reorder_buf` backs every valid slot.
pub unsafe fn reorder_purge(conn: &mut TcpConn, rcv_nxt: u32) {
    let mut i = 0;
    while i < REORDER_SLOTS {
        let (valid, seq, len) = {
            let slot = &conn.reorder_slots[i];
            (slot.valid, slot.seq, slot.len as usize)
        };
        if valid && seq_lt(seq, rcv_nxt) {
            let end = seq.wrapping_add(len as u32);
            if seq_lt(rcv_nxt, end) {
                let skip = rcv_nxt.wrapping_sub(seq) as usize;
                let buf = conn.reorder_buf.as_mut_ptr().add(i * REORDER_SLOT_BYTES);
                core::ptr::copy(buf.add(skip), buf, len - skip);
                conn.reorder_slots[i].seq = rcv_nxt;
                conn.reorder_slots[i].len = (len - skip) as u16;
            } else {
                conn.reorder_slots[i].valid = false;
            }
        }
        i += 1;
    }
}

/// Borrow the next contiguous reorder slot without consuming it.
/// The caller must call `reorder_consume_at(seq)` after the bytes
/// reach the consumer; if delivery is rejected (channel full) the
/// slot stays valid for the next retry. The returned slice is valid
/// until the next `reorder_insert` / `reorder_consume_at`.
///
/// # Safety
/// `conn.reorder_buf` must outlive the returned slice. The caller
/// must not mutate the reorder ring while the slice is live.
pub unsafe fn reorder_peek_next(conn: &TcpConn, rcv_nxt: u32) -> Option<(&[u8], u32)> {
    let mut i = 0;
    while i < REORDER_SLOTS {
        if conn.reorder_slots[i].valid && conn.reorder_slots[i].seq == rcv_nxt {
            let len = conn.reorder_slots[i].len as usize;
            let off = i * REORDER_SLOT_BYTES;
            let next_seq = rcv_nxt.wrapping_add(len as u32);
            let slice = core::slice::from_raw_parts(conn.reorder_buf.as_ptr().add(off), len);
            return Some((slice, next_seq));
        }
        i += 1;
    }
    None
}

/// Clear the reorder slot at `seq`. Pairs with `reorder_peek_next`
/// after the bytes have been delivered downstream.
pub unsafe fn reorder_consume_at(conn: &mut TcpConn, seq: u32) {
    let mut i = 0;
    while i < REORDER_SLOTS {
        if conn.reorder_slots[i].valid && conn.reorder_slots[i].seq == seq {
            conn.reorder_slots[i].valid = false;
            return;
        }
        i += 1;
    }
}

// ============================================================================
// Congestion control — NewReno
// ============================================================================

/// Minimum useful cwnd per RFC 5681 after a loss event.
#[inline]
pub fn cwnd_min() -> u16 {
    2 * MSS
}

/// Whether recovery began at a retransmission timeout rather than a fast
/// retransmit: the window was collapsed below `ssthresh` (`on_rto`) and
/// grows by slow start, where fast recovery holds it at `ssthresh` or above.
#[inline]
fn rto_recovery(conn: &TcpConn) -> bool {
    conn.in_recovery && conn.cwnd < conn.ssthresh
}

/// Handler for a new ACK that advances snd_una. Grows cwnd in slow start
/// or congestion avoidance per RFC 5681. The acknowledgement that ends
/// fast recovery deflates the window to `ssthresh` (RFC 6582 §3.2 step 3);
/// one that ends recovery after a timeout leaves slow start to go on.
pub fn on_new_ack(conn: &mut TcpConn) {
    conn.dup_ack_count = 0;
    if conn.in_recovery && !seq_lt(conn.snd_una, conn.recover_seq) {
        let after_rto = rto_recovery(conn);
        conn.in_recovery = false;
        if !after_rto {
            conn.cwnd = conn.ssthresh;
            return;
        }
    }
    if conn.cwnd < conn.ssthresh {
        // Slow start — exponential.
        conn.cwnd = conn.cwnd.saturating_add(MSS);
    } else {
        // Congestion avoidance — ~1 MSS per RTT.
        let inc = ((MSS as u32) * (MSS as u32) / (conn.cwnd as u32).max(1)) as u16;
        conn.cwnd = conn.cwnd.saturating_add(inc.max(1));
    }
}

/// Whether a segment is a duplicate acknowledgement (RFC 5681 §2): it
/// carries no data, no SYN or FIN, acknowledges exactly `SND.UNA` while
/// data is outstanding, and advertises the window unchanged (`wnd` against
/// `prev_wnd`, the window before this segment) and open. A window update,
/// a pure ACK with nothing in flight, or the answer to a zero-window probe
/// is not one, and counting it would start a recovery with nothing to
/// resend.
#[inline]
/// The peer's FIN, at the receive position and counted into `rcv_nxt`,
/// closes its half: the state that leaves the connection in, with the
/// timer the new state runs started. In ESTABLISHED the consumer's close
/// is now owed (CLOSE-WAIT); after our own FIN only the acknowledgement of
/// ours is awaited (CLOSING), or nothing but the quiet period (TIME-WAIT).
pub fn peer_fin(conn: &mut TcpConn) {
    match conn.state {
        TcpState::FinWait1 => {
            conn.state = TcpState::Closing;
            conn.retransmit_timer = 0;
        }
        TcpState::FinWait2 => {
            conn.state = TcpState::TimeWait;
            conn.timewait_timer = 0;
        }
        _ => {
            conn.state = TcpState::CloseWait;
            conn.closewait_timer = 0;
        }
    }
}

pub fn is_dup_ack(
    conn: &TcpConn,
    flags: u8,
    ack: u32,
    wnd: u16,
    prev_wnd: u16,
    payload_len: usize,
) -> bool {
    payload_len == 0
        && flags & (SYN | FIN) == 0
        && ack == conn.snd_una
        && conn.snd_una != conn.snd_nxt
        && wnd == prev_wnd
        && prev_wnd != 0
}

/// Handler for a duplicate ACK (`is_dup_ack`). Returns true when
/// fast-retransmit should fire.
pub fn on_dup_ack(conn: &mut TcpConn) -> bool {
    if conn.in_recovery {
        // Fast recovery inflates the window by each segment that left the
        // network (RFC 5681 §3.2 step 4); slow start after a timeout does
        // not, and starts no second fast retransmit (RFC 6582 §4).
        if !rto_recovery(conn) {
            conn.cwnd = conn.cwnd.saturating_add(MSS);
        }
        return false;
    }
    conn.dup_ack_count = conn.dup_ack_count.saturating_add(1);
    if conn.dup_ack_count >= dup_threshold(conn) {
        conn.ssthresh = (conn.cwnd / 2).max(cwnd_min());
        conn.cwnd = conn.ssthresh.saturating_add(3 * MSS);
        conn.in_recovery = true;
        conn.recover_seq = conn.snd_nxt;
        return true;
    }
    false
}

/// Duplicate ACKs that start fast retransmit: three, or — with two or
/// three segments outstanding, which cannot draw three — one fewer than the
/// segments outstanding (early retransmit, RFC 5827 §3.1). The consumer that
/// retains the send bytes bounds what is in flight (`tls` holds one
/// 4 KiB window), so without it a single loss would wait out the RTO. One
/// segment outstanding draws no duplicate a loss could explain.
pub fn dup_threshold(conn: &TcpConn) -> u8 {
    let mss = MSS as u32;
    match conn.snd_nxt.wrapping_sub(conn.snd_una).div_ceil(mss) {
        2 => 1,
        3 => 2,
        _ => 3,
    }
}

/// Handler for an RTO timeout — collapses cwnd to slow start and enters
/// recovery up to everything sent so far, so each partial acknowledgement
/// that follows asks for the next hole to be resent (RFC 6582 §3.2) rather
/// than leaving it to another, backed-off, timeout.
pub fn on_rto(conn: &mut TcpConn) {
    conn.ssthresh = (conn.cwnd / 2).max(cwnd_min());
    conn.cwnd = MSS;
    conn.dup_ack_count = 0;
    conn.in_recovery = true;
    conn.recover_seq = conn.snd_nxt;
}

/// Whether an acknowledgement that moved `SND.UNA` left a hole still to be
/// resent: a partial acknowledgement in recovery (RFC 6582 §3.2 step 3).
#[inline]
pub fn partial_ack(conn: &TcpConn) -> bool {
    conn.in_recovery && seq_lt(conn.snd_una, conn.recover_seq)
}

/// Effective send window — minimum of peer's advertised window and cwnd.
#[inline]
pub fn effective_snd_wnd(conn: &TcpConn) -> u16 {
    core::cmp::min(conn.snd_wnd, conn.cwnd)
}

// ============================================================================
// RTT estimation (RFC 6298)
// ============================================================================

/// Update the estimator with a measured sample, ms (RFC 6298 §2.2–2.3):
/// `srtt` holds SRTT * 8 and `rttvar` RTTVAR * 4, so α = 1/8 and β = 1/4
/// are shifts; RTO = SRTT + max(G, 4·RTTVAR), clamped to
/// [`RTO_MIN`, `RTO_MAX`]. A sample too long for the fixed point saturates
/// (an 8 s round trip is already past anything the clamps distinguish).
pub fn rtt_update(conn: &mut TcpConn, sample_ms: u32) {
    let r = sample_ms.min(u32::from(u16::MAX) >> 3);
    let (srtt8, rttvar4) = if conn.srtt == 0 {
        // First measurement: SRTT = R, RTTVAR = R / 2.
        (r << 3, r << 1)
    } else {
        let srtt8 = u32::from(conn.srtt);
        let rttvar4 = u32::from(conn.rttvar);
        let delta = r.abs_diff(srtt8 >> 3);
        // RTTVAR = 3/4 RTTVAR + 1/4 |SRTT - R|, in units of 1/4 ms.
        let rttvar4 = rttvar4 - (rttvar4 >> 2) + delta;
        // SRTT = 7/8 SRTT + 1/8 R, in units of 1/8 ms.
        let srtt8 = srtt8 - (srtt8 >> 3) + r;
        (srtt8, rttvar4)
    };
    conn.srtt = srtt8.min(u32::from(u16::MAX)) as u16;
    conn.rttvar = rttvar4.min(u32::from(u16::MAX)) as u16;
    conn.rto = rto_from(conn.srtt, conn.rttvar);
}

/// RTO = SRTT + max(G, 4·RTTVAR), clamped, from the fixed-point estimator.
pub fn rto_from(srtt8: u16, rttvar4: u16) -> u16 {
    let rto = (u32::from(srtt8) >> 3) + u32::from(rttvar4).max(RTO_GRANULARITY_MS);
    rto.clamp(u32::from(RTO_MIN), u32::from(RTO_MAX)) as u16
}

/// Whether the sweep windows the retransmit timer has counted cover the
/// connection's RTO.
#[inline]
pub fn rto_elapsed(conn: &TcpConn) -> bool {
    u32::from(conn.retransmit_timer) * RTO_GRANULARITY_MS >= u32::from(conn.rto)
}

/// RTO back-off (RFC 6298 §5.5): double, up to the ceiling.
#[inline]
pub fn rto_backoff(conn: &mut TcpConn) {
    conn.rto = conn.rto.saturating_mul(2).min(RTO_MAX);
}

/// Called when sending a segment at `now_ms` — start an RTT measurement if
/// one is not already active (Karn's algorithm: never time a retransmit).
pub fn rtt_arm(conn: &mut TcpConn, seq: u32, now_ms: u32) {
    if !conn.rtt_active {
        conn.rtt_seq = seq;
        conn.rtt_start = now_ms;
        conn.rtt_active = true;
    }
}

/// Called when `ack` arrives at `now_ms`. If it acknowledges the timed
/// sequence, sample the RTT and update the estimator.
pub fn rtt_ack(conn: &mut TcpConn, ack: u32, now_ms: u32) {
    if conn.rtt_active && !seq_lt(ack, conn.rtt_seq.wrapping_add(1)) {
        let sample = now_ms.wrapping_sub(conn.rtt_start);
        rtt_update(conn, sample);
        conn.rtt_active = false;
    }
}
