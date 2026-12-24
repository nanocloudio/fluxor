//! TCP transport continuity: the checkpoint codec, the mirror stream and
//! the cut-over lifecycle of `contracts/net/session_ctrl.rs`
//! §Transport continuity, for connections this module owns end to end.
//!
//! Two roles, one port pair (`cont_in` / `cont_out`):
//!
//! - **Exporter.** A live connection is *mirrored*: on `CUT_EXPORT` its
//!   canonical record is emitted as a chunked checkpoint, and from then
//!   on every externally visible transition is emitted as an ordered
//!   delta. Under `PROFILE_CRASH_CONTINUOUS` the transition waits for its
//!   `DELTA_ACK` — the acknowledgement shown to the peer never runs ahead
//!   of the receive horizon the standby has confirmed, and a data segment
//!   or FIN is not handed to the wire before its send delta is confirmed.
//! - **Importer.** A *shadow* is prepared, receives the checkpoint into a
//!   staging buffer, validates it whole, applies deltas, and becomes the
//!   live connection only at `ACTIVATE` under a strictly higher epoch
//!   with a confirmed fence generation. It emits nothing before that.
//!
//! The flow identity is a pure function of the tuple, so a coordinator
//! that knows the connection can name it on both sides:
//!
//! ```text
//! flow_id = [local_ip:4 BE][remote_ip:4 BE][local_port:2 BE][remote_port:2 BE][0;4]
//! ```
//!
//! # Canonical record (`CT_TCP`)
//!
//! Little-endian unless stated; timers are REMAINING durations, never
//! timestamps: the retransmit timer in milliseconds, the others in the
//! module's 50 ms timer ticks. Each is 0 when the connection's state does
//! not run it and at least 1 when it does (1: due) — the retransmit timer
//! in ESTABLISHED with data in flight, the idle close in ESTABLISHED, the
//! CLOSE-WAIT bound, the CLOSING / LAST-ACK bound, TIME-WAIT — and the idle
//! period rides with them. The RTT estimator is in milliseconds too
//! (`srtt` = SRTT × 8, `rttvar` = RTTVAR × 4, `rto` itself; RFC 6298).
//!
//! ```text
//! [magic "FXTC"][layout u8: 1 IPv4, 2 IPv6][state u8: 1 ESTABLISHED, 2 CLOSE-WAIT,
//!   3 FIN-WAIT-1, 4 FIN-WAIT-2, 5 CLOSING, 6 LAST-ACK, 7 TIME-WAIT]
//! [local_ip u32 BE][remote_ip u32 BE][local_port u16][remote_port u16]
//! [mss u16][prefix_len u8][pad u8]
//! [iss u32][snd_una u32][snd_nxt u32][snd_wnd u16][snd_wl1 u32][snd_wl2 u32]
//! [rcv_nxt u32][rcv_wnd u16]
//! [cwnd u16][ssthresh u16][dup_ack_count u8][in_recovery u8][recover_seq u32]
//! [srtt u16][rttvar u16][rto u16]
//! [retransmit_remaining_ms u16][timewait_remaining u16][idle_remaining u16][closewait_remaining u16]
//! [closing_remaining u16][idle_period u16]
//! [delivered_bytes u32][consumed_bytes u32]
//! [trace_id 16][span_id 8][sampled_flags u8]
//! [reorder_count u8] then per slot: [seq u32][len u16][bytes]
//! [send_len u32][send bytes: SND.UNA onwards]
//! ```
//!
//! `mss` is the connection's send MSS: the least of this module's own MSS
//! for the family and the one the peer advertised (its RFC 9293 default
//! when it advertised none). A restore refuses 0 or one above its own MSS
//! for the family, and sends no larger segment than it.
//!
//! The send bytes are what this module keeps of a connection whose
//! consumer keeps no copy (one not granted `RETX`): every byte from
//! `SND.UNA` the peer has not acknowledged, at most `REC_SEND_MAX`, so the
//! standby retransmits them byte for byte. A cut with more in flight is
//! refused `NOT_READY` until acknowledgements bring it under. A connection
//! granted `RETX` carries none: its consumer (`tls`) retains the exact bytes
//! it handed down, replays them on `MSG_RETX_REQUEST`, and its own
//! checkpoint carries them; a standby whose consumer retains refuses a
//! record that carries any. Either way the record fixes the sequence
//! allocation the bytes occupy, so a takeover retransmits the same ranges
//! and never allocates a number twice. A send delta carries the segment's
//! bytes in the same case (`DELTA_TCP_SEND` `[seq][len][fin][bytes?]`).
//!
//! The layout digest a pair agrees on at `PAIR_PREPARE` is the SHA-256 of
//! `TCP_CODEC_LAYOUT`; a standby built from a different layout refuses
//! before any byte moves.
//!
//! # Answering a moved flow
//!
//! A segment for a tuple this module holds no connection for is normally
//! answered with RST. Two kinds of flow are not: one held as a prepared,
//! importing or armed shadow (the connection is arriving), and one RETIRE
//! dropped within the last `TOMB_TTL_MS` (the connection left; a late or
//! misrouted segment must not reset it at its new anchor). Those segments
//! are dropped silently, and the peer's retransmission finds the
//! connection wherever it now lives (`suppresses_reset`). A third kind is
//! installed for a flow this host never held: `CMD_TOMBSTONE`
//! (`session_ctrl`'s `CMD_SC_TOMBSTONE` on `cont_in`,
//! `[flow_id:16][epoch:4][ttl_ms:4]`, answered `CONTINUITY{RETIRED}`), for an anchor that may route a moved flow's
//! stray segment here. It is never evicted before its time: with every
//! slot holding a live one it is refused `STATUS_NO_CAPACITY`.
//!
//! # The strict profile and a quiesce
//!
//! Under `PROFILE_CRASH_CONTINUOUS` the relayed
//! `CONTINUITY{CHECKPOINT_COMMITTED}` that turns the mirror live also ends a
//! quiesce and reopens the receive window: from there each transition
//! waits on the standby's acknowledgement, so the window need not stay
//! closed for the standby to stay exact.

use super::*;

/// Port indices on this module.
pub const CONT_IN_PORT: u8 = 4;
pub const CONT_OUT_PORT: u8 = 6;

/// Shadows and mirrors this module holds at once.
pub use abi::config::ip::MAX_TCP_SHADOWS;

/// Record header: magic, layout, state.
const REC_MAGIC: [u8; 4] = *b"FXTC";
const REC_LAYOUT: u8 = 1;
/// An IPv6 connection's record (`v6t.rs`): the IPv4 record's bytes with
/// zero in both IPv4 address fields, then `[local_ip6 16][remote_ip6 16]`.
const REC_LAYOUT_V6: u8 = 2;
const REC_V6_TAIL: usize = 32;
/// Fixed part of the record, before the reorder slots.
const REC_FIXED_LEN: usize = 4
    + 1
    + 1
    + 4
    + 4
    + 2
    + 2
    + 2
    + 1
    + 1
    + 4 * 3
    + 2
    + 4
    + 4
    + 4
    + 2
    + 2
    + 2
    + 1
    + 1
    + 4
    + 2
    + 2
    + 2
    + 2 * 6
    + 4
    + 4
    + 16
    + 8
    + 1
    + 1;
/// The most send bytes a record carries: one default send buffer on an
/// MCU-class target, 16 KiB where buffers are larger (a cut waits for
/// acknowledgements to bring what is in flight under it).
#[cfg(target_arch = "aarch64")]
pub const REC_SEND_MAX: usize = 16 * 1024;
#[cfg(not(target_arch = "aarch64"))]
pub const REC_SEND_MAX: usize = send_pool::BLOCK_DEFAULT as usize;
/// Largest record: the fixed part plus every reorder slot full, then the
/// send bytes.
pub const TCP_RECORD_MAX: usize = REC_FIXED_LEN
    + tcp::REORDER_SLOTS * (4 + 2 + tcp::REORDER_SLOT_BYTES)
    + 4
    + REC_SEND_MAX
    + REC_V6_TAIL;
/// A send delta: `[seq u32][len u16][fin u8]`, then the segment's bytes
/// when this module keeps them.
const SEND_DELTA_HEAD: usize = 7;

// A strict pair's provider holds the out-of-order segments this module's
// reorder slots keep (`session_ctrl`'s strict bounds): the record a slot
// becomes always fits the canonical record.
const _: () = assert!(tcp::REORDER_SLOTS <= tcr::TS_OOO_MAX);
const _: () = assert!(tcp::REORDER_SLOT_BYTES <= tcr::TS_OOO_SEG);

/// What `PAIR_PREPARE` binds: the layout of the record above.
const TCP_CODEC_LAYOUT: &[u8] = b"fluxor.ip.tcp-checkpoint:FXTC:reorder:ipv6:timers:send";

/// TIME-WAIT length in timer ticks, as the sweep enforces it.
const TIMEWAIT_TICKS: u16 = 41;
/// How a mirrored connection ended (`end_reported`): the peer's reset, ours,
/// or its close completed.
pub(super) const END_RESET_IN: u8 = 1;
pub(super) const END_RESET_OUT: u8 = 2;
pub(super) const END_CLOSED: u8 = 3;

/// Shadow phases.
const SH_PREPARED: u8 = 1;
const SH_RECEIVING: u8 = 2;
const SH_COMMITTED: u8 = 3;
const SH_IMPORTED: u8 = 4;
const SH_ARMED: u8 = 5;

/// Send gate kinds on a mirror.
const GATE_NONE: u8 = 0;
const GATE_SEND: u8 = 1;
const GATE_FIN: u8 = 2;
/// Our RST: emitted only once the standby holds the `DELTA_TCP_RESET`.
const GATE_RST: u8 = 3;

/// Outstanding receive deltas a strict mirror tracks; acknowledgements
/// are cumulative, so the ring only needs to cover what one ack window
/// can hold.
const RECV_RING: usize = 8;

/// Distinguishes a slot reserved for a shadow from a free one.
pub const NOTIFY_SHADOW_RESERVED: u8 = 9;

/// Flows RETIRE dropped that are remembered, and for how long a late
/// segment for one is dropped instead of reset.
const TOMB_SLOTS: usize = 8;
const TOMB_TTL_MS: u32 = 5_000;
/// The longest an anchor's tombstone is held.
const TOMB_TTL_MAX_MS: u32 = 120_000;

/// `session_ctrl`'s `CMD_SC_TOMBSTONE` on `cont_in`: install a tombstone for
/// a flow this host never held. `[flow_id:16][epoch:4][ttl_ms:4]`.
pub const CMD_TOMBSTONE: u8 = sc::CMD_SC_TOMBSTONE;
const TOMBSTONE_PAYLOAD_LEN: usize = sc::FLOW_HEADER_LEN + 4;

/// A flow this module retired: its tuple identity and when the memory of it
/// lapses (`dev_millis`, wrapping).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct TcpTomb {
    pub live: u8,
    pub _pad: [u8; 3],
    pub until_ms: u32,
    pub flow_id: [u8; 16],
}

impl TcpTomb {
    pub const fn empty() -> Self {
        Self {
            live: 0,
            _pad: [0; 3],
            until_ms: 0,
            flow_id: [0; 16],
        }
    }
}

use abi::contracts::net::session_ctrl as sc;
use fluxor_sdk::cores::transport_continuity_record as tcr;

/// One connection staged for import.
#[repr(C)]
pub struct TcpShadow {
    pub in_use: u8,
    pub phase: u8,
    pub profile: u8,
    pub expired_timers: u8,
    pub flow_id: [u8; 16],
    pub epoch: u32,
    pub ckpt_gen: u32,
    pub delta_no: u32,
    pub conn_idx: u32,
    pub armed_ms: u32,
    pub record_len: u32,
    pub record_digest: [u8; 32],
    pub last_delta_digest: [u8; 32],
    pub import: HandoffImport,
    pub record: [u8; TCP_RECORD_MAX],
    pub conn: tcp::TcpConn,
    /// The activation this slot last made, so an `ABORT` at the new epoch
    /// can undo it (`cmd_abort`). It outlives the shadow: a slot taken
    /// again keeps it until its own activation replaces it, and a free
    /// slot holding none is taken first (`free_shadow`).
    pub activated: Activation,
}

/// One activation: the flow, the epoch it went live under, the connection
/// slot it took and that connection's initial send sequence — what tells
/// the connection activated from a later one in the same slot.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Activation {
    pub live: u8,
    /// The state (`TcpState` discriminant + 1) the connection was given up
    /// in — its retries spent — before its slot was latched Closed; 0 while
    /// it has not been.
    pub given_up: u8,
    pub _pad: [u8; 2],
    pub epoch: u32,
    pub conn_idx: u32,
    pub iss: u32,
    pub flow_id: [u8; 16],
}

impl Activation {
    pub const fn empty() -> Self {
        Self {
            live: 0,
            given_up: 0,
            _pad: [0; 2],
            epoch: 0,
            conn_idx: u32::MAX,
            iss: 0,
            flow_id: [0; 16],
        }
    }
}

impl TcpShadow {
    /// Zero in place; no temporary the size of the record on the stack.
    /// The slot's last activation is kept (`activated`).
    pub fn clear(&mut self) {
        let activated = self.activated;
        // SAFETY: every field is plain data; the all-zero image is then
        // fixed up where zero is not the empty value.
        unsafe { core::ptr::write_bytes(self as *mut Self, 0, 1) };
        self.conn_idx = u32::MAX;
        self.import = HandoffImport::new();
        self.conn.state = tcp::TcpState::Closed;
        self.conn.local_slot = tcp::LOCAL_SLOT_ANY;
        self.conn.sbuf = tcp::SBUF_NONE;
        self.activated = activated;
    }

    pub const fn empty() -> Self {
        Self {
            in_use: 0,
            phase: 0,
            profile: 0,
            expired_timers: 0,
            flow_id: [0; 16],
            epoch: 0,
            ckpt_gen: 0,
            delta_no: 0,
            conn_idx: u32::MAX,
            armed_ms: 0,
            record_len: 0,
            record_digest: [0; 32],
            last_delta_digest: [0; 32],
            import: HandoffImport::new(),
            record: [0; TCP_RECORD_MAX],
            conn: tcp::TcpConn::new(),
            activated: Activation::empty(),
        }
    }
}

/// One live connection being mirrored out.
#[repr(C)]
pub struct TcpMirror {
    pub in_use: u8,
    pub profile: u8,
    /// The standby holds a committed checkpoint: deltas flow, and under
    /// the strict profile the horizons are enforced.
    pub live: u8,
    pub quiescing: u8,
    pub flow_id: [u8; 16],
    pub epoch: u32,
    pub ckpt_gen: u32,
    pub conn_idx: u32,
    pub delta_no: u32,
    pub prev_digest: [u8; 32],
    /// Highest acknowledgement number the peer may be shown.
    pub recv_horizon: u32,
    /// Receive deltas awaiting acknowledgement: (delta_no, rcv_nxt after).
    pub recv_ring: [[u32; 2]; RECV_RING],
    pub recv_ring_len: u8,
    /// A receive delta that could not be emitted yet.
    pub recv_pending: u8,
    pub gate_kind: u8,
    pub gate_open: u8,
    pub recv_pending_seq: u32,
    pub recv_pending_len: u16,
    pub recv_pending_fin: u8,
    pub _pad: u8,
    pub recv_pending_after: u32,
    pub gate_seq: u32,
    pub gate_len: u16,
    pub _pad2: [u8; 2],
    pub gate_delta: u32,
    pub quiesce_deadline_ms: u32,
    pub export_active: u8,
    /// A peer acknowledgement (`DELTA_TCP_ACKED`) or a state/timer change
    /// (`DELTA_TCP_TIMERS`) the channel refused: owed, and offered again
    /// each step from the connection as it then stands (both are
    /// cumulative), so the provider's record never stays behind what the
    /// peer acknowledged.
    pub acked_owed: u8,
    pub state_owed: u8,
    /// The connection's end (`END_*`), once known, and whether its delta
    /// (`DELTA_TCP_RESET` / `DELTA_TCP_CLOSED`) is on `cont_out`: the
    /// provider hears of a mirrored connection's end before its slot goes.
    pub end_kind: u8,
    pub end_sent: u8,
    pub _pad4: [u8; 3],
    pub export_off: u32,
    pub export_len: u32,
    pub export_digest: [u8; 32],
    pub export_buf: [u8; TCP_RECORD_MAX],
    pub deltas_dropped: u32,
}

impl TcpMirror {
    /// Zero in place; no temporary the size of the record on the stack.
    pub fn clear(&mut self) {
        // SAFETY: every field is plain data and zero is its empty value,
        // except the slot index.
        unsafe { core::ptr::write_bytes(self as *mut Self, 0, 1) };
        self.conn_idx = u32::MAX;
    }

    pub const fn empty() -> Self {
        Self {
            in_use: 0,
            profile: 0,
            live: 0,
            quiescing: 0,
            flow_id: [0; 16],
            epoch: 0,
            ckpt_gen: 0,
            conn_idx: u32::MAX,
            delta_no: 0,
            prev_digest: [0; 32],
            recv_horizon: 0,
            recv_ring: [[0; 2]; RECV_RING],
            recv_ring_len: 0,
            recv_pending: 0,
            gate_kind: GATE_NONE,
            gate_open: 0,
            recv_pending_seq: 0,
            recv_pending_len: 0,
            recv_pending_fin: 0,
            _pad: 0,
            recv_pending_after: 0,
            gate_seq: 0,
            gate_len: 0,
            _pad2: [0; 2],
            gate_delta: 0,
            quiesce_deadline_ms: 0,
            export_active: 0,
            acked_owed: 0,
            state_owed: 0,
            end_kind: 0,
            end_sent: 0,
            _pad4: [0; 3],
            export_off: 0,
            export_len: 0,
            export_digest: [0; 32],
            export_buf: [0; TCP_RECORD_MAX],
            deltas_dropped: 0,
        }
    }
}

/// Continuity state carried by `IpState`.
#[repr(C)]
pub struct Continuity {
    pub in_chan: i32,
    pub out_chan: i32,
    /// One reply that could not be written yet; while it is held no new
    /// command is read, so replies stay in order.
    pub reply_len: u16,
    pub _pad: [u8; 2],
    pub reply: [u8; 3 + sc::CONTINUITY_HEADER_LEN + 64],
    pub shadows: [TcpShadow; MAX_TCP_SHADOWS],
    pub mirrors: [TcpMirror; MAX_TCP_SHADOWS],
    pub tombs: [TcpTomb; TOMB_SLOTS],
    pub stats: ContStats,
}

/// Counters the heartbeat reads.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct ContStats {
    pub checkpoints_out: u32,
    pub checkpoints_in: u32,
    pub deltas_out: u32,
    pub deltas_in: u32,
    pub deltas_dropped: u32,
    pub activations: u32,
    pub refusals: u32,
    pub horizon_waits: u32,
    /// Segments for a shadowed or retired flow dropped instead of reset.
    pub resets_suppressed: u32,
    /// Tombstones installed by `CMD_TOMBSTONE`.
    pub tombstones: u32,
}

impl Continuity {
    pub const fn empty() -> Self {
        const SH: TcpShadow = TcpShadow::empty();
        const MI: TcpMirror = TcpMirror::empty();
        Self {
            in_chan: -1,
            out_chan: -1,
            reply_len: 0,
            _pad: [0; 2],
            reply: [0; 3 + sc::CONTINUITY_HEADER_LEN + 64],
            shadows: [SH; MAX_TCP_SHADOWS],
            mirrors: [MI; MAX_TCP_SHADOWS],
            tombs: [TcpTomb::empty(); TOMB_SLOTS],
            stats: ContStats {
                checkpoints_out: 0,
                checkpoints_in: 0,
                deltas_out: 0,
                deltas_in: 0,
                deltas_dropped: 0,
                activations: 0,
                refusals: 0,
                horizon_waits: 0,
                resets_suppressed: 0,
                tombstones: 0,
            },
        }
    }
}

/// Bring the continuity state up at construct: ports resolved, every
/// shadow and mirror empty. In place, field by field.
pub(super) unsafe fn init(s: &mut IpState) {
    let sys = &*s.syscalls;
    s.cont.in_chan = dev_channel_port(sys, 0, CONT_IN_PORT);
    s.cont.out_chan = dev_channel_port(sys, 1, CONT_OUT_PORT);
    s.cont.reply_len = 0;
    let mut i = 0;
    while i < MAX_TCP_SHADOWS {
        s.cont.shadows[i].clear();
        s.cont.shadows[i].activated = Activation::empty();
        s.cont.mirrors[i].clear();
        i += 1;
    }
    s.cont.tombs = [TcpTomb::empty(); TOMB_SLOTS];
    s.cont.stats = ContStats::default();
}

/// Whether a segment for the tuple — matching no connection here — is to be
/// dropped silently rather than reset: a shadow holds the flow, or RETIRE
/// dropped it less than `TOMB_TTL_MS` ago.
pub(super) unsafe fn suppresses_reset(
    s: &mut IpState,
    local: u32,
    remote: u32,
    local_port: u16,
    remote_port: u16,
) -> bool {
    let mut f = [0u8; 16];
    f[..4].copy_from_slice(&local.to_be_bytes());
    f[4..8].copy_from_slice(&remote.to_be_bytes());
    f[8..10].copy_from_slice(&local_port.to_be_bytes());
    f[10..12].copy_from_slice(&remote_port.to_be_bytes());
    // An IPv6 connection is named by its digest, not its stand-ins.
    if v6t::is_peer(remote) {
        if let (Some(l6), Some(r6)) = (v6t::v6_of_standin(s, local), v6t::v6_of_standin(s, remote))
        {
            f = v6t::flow_id_v6(&l6, &r6, local_port, remote_port);
        }
    }
    let held = find_shadow(s, &f).is_some() || {
        let now = dev_millis(&*s.syscalls) as u32;
        let mut hit = false;
        let mut i = 0;
        while i < TOMB_SLOTS {
            let t = &mut s.cont.tombs[i];
            if t.live != 0 {
                if t.until_ms.wrapping_sub(now) >= 0x8000_0000 {
                    t.live = 0;
                } else if t.flow_id == f {
                    hit = true;
                }
            }
            i += 1;
        }
        hit
    };
    if held {
        s.cont.stats.resets_suppressed = s.cont.stats.resets_suppressed.wrapping_add(1);
    }
    held
}

/// Remember a retired flow; the oldest memory gives way when all are held.
unsafe fn tomb_install(s: &mut IpState, flow: &[u8; 16]) {
    let _ = tomb_put(s, flow, TOMB_TTL_MS, true);
}

/// Hold `flow`'s tombstone for `ttl_ms`. A slot already naming the flow,
/// a free one or an expired one takes it; with every slot live the one
/// closest to expiry gives way if `evict`, and otherwise nothing is
/// installed (`false`).
unsafe fn tomb_put(s: &mut IpState, flow: &[u8; 16], ttl_ms: u32, evict: bool) -> bool {
    let now = dev_millis(&*s.syscalls) as u32;
    let mut at = None;
    let mut soonest = u32::MAX;
    let mut oldest = 0;
    let mut i = 0;
    while i < TOMB_SLOTS {
        let t = &s.cont.tombs[i];
        let left = t.until_ms.wrapping_sub(now);
        if t.live == 0 || t.flow_id == *flow || left >= 0x8000_0000 {
            at = Some(i);
            break;
        }
        if left < soonest {
            soonest = left;
            oldest = i;
        }
        i += 1;
    }
    let at = match at {
        Some(i) => i,
        None if evict => oldest,
        None => return false,
    };
    s.cont.tombs[at] = TcpTomb {
        live: 1,
        _pad: [0; 3],
        until_ms: now.wrapping_add(ttl_ms),
        flow_id: *flow,
    };
    true
}

/// `CMD_TOMBSTONE`: an anchor's tombstone for a flow that may be routed
/// here without being held here.
unsafe fn cmd_tombstone(s: &mut IpState, flow: &[u8; 16], epoch: u32, p: &[u8]) {
    let ttl = le::read_u32(p, sc::FLOW_HEADER_LEN).clamp(1, TOMB_TTL_MAX_MS);
    let st = if tomb_put(s, flow, ttl, false) {
        s.cont.stats.tombstones = s.cont.stats.tombstones.wrapping_add(1);
        sc::STATUS_OK
    } else {
        sc::STATUS_NO_CAPACITY
    };
    reply(s, flow, epoch, sc::CR_RETIRED, st, &[]);
}

/// Called once per admitted segment on `idx`, after its actions ran:
/// turns what changed into deltas.
pub(super) unsafe fn after_segment(
    s: &mut IpState,
    idx: usize,
    state_before: tcp::TcpState,
    rcv_before: u32,
    acked_new: bool,
) {
    if mirror_of_conn(s, idx).is_none() {
        return;
    }
    let (state_after, rcv_after) = {
        let c = &*s.tcp_conns.ptr(idx);
        (c.state, c.rcv_nxt)
    };
    let fin_before = matches!(
        state_before,
        tcp::TcpState::CloseWait
            | tcp::TcpState::Closing
            | tcp::TcpState::TimeWait
            | tcp::TcpState::LastAck
    );
    let fin_after = matches!(
        state_after,
        tcp::TcpState::CloseWait
            | tcp::TcpState::Closing
            | tcp::TcpState::TimeWait
            | tcp::TcpState::LastAck
    );
    let fin = fin_after && !fin_before;
    if rcv_after != rcv_before {
        let total = rcv_after.wrapping_sub(rcv_before);
        let len = total.saturating_sub(fin as u32).min(u32::from(u16::MAX)) as u16;
        on_rx_advance(s, idx, rcv_before, len, fin, rcv_after);
    }
    if acked_new {
        on_acked(s, idx);
    }
    if state_after != state_before {
        on_state(s, idx);
    }
}

/// The layout digest a pair agrees on.
pub fn codec_digest() -> [u8; 32] {
    sha256(TCP_CODEC_LAYOUT)
}

/// The flow identity of connection `idx`.
pub(super) unsafe fn flow_id_of(s: &IpState, idx: usize) -> [u8; 16] {
    flow_id_of_conn(s, &*s.tcp_conns.ptr(idx))
}

/// The flow identity a connection's ends name, indexed or not.
fn flow_id_of_conn(s: &IpState, c: &tcp::TcpConn) -> [u8; 16] {
    if let Some((l6, r6)) = v6_ends(s, c) {
        return v6t::flow_id_v6(&l6, &r6, c.local_port, c.remote_port);
    }
    let local = local_ip_for_slot(s, c.local_slot);
    let mut f = [0u8; 16];
    f[..4].copy_from_slice(&local.to_be_bytes());
    f[4..8].copy_from_slice(&c.remote_ip.to_be_bytes());
    f[8..10].copy_from_slice(&c.local_port.to_be_bytes());
    f[10..12].copy_from_slice(&c.remote_port.to_be_bytes());
    f
}

/// The largest send flight an imported connection may hold.
const FLIGHT_MAX: u32 = (u16::MAX as u32) * 4;

/// What every imported connection state must satisfy, whether it arrives
/// whole in a record, moves by a delta or goes live at activation: the
/// send sequence relation and its flight bound, the receive window bound,
/// the retransmit timeout inside its bounds, and every buffered receive
/// range ahead of the receive position and inside the window.
fn validate(conn: &tcp::TcpConn) -> Result<(), u8> {
    if !tcp::seq_leq(conn.snd_una, conn.snd_nxt)
        || conn.snd_nxt.wrapping_sub(conn.snd_una) > FLIGHT_MAX
        || conn.rcv_wnd > tcp::MAX_RCV_WND
        || conn.rto < tcp::RTO_MIN
        || conn.rto > tcp::RTO_MAX
    {
        return Err(sc::STATUS_CORRUPT);
    }
    let limit = conn.rcv_nxt.wrapping_add(u32::from(tcp::MAX_RCV_WND));
    let mut i = 0;
    while i < tcp::REORDER_SLOTS {
        let slot = &conn.reorder_slots[i];
        if slot.valid
            && (slot.len == 0
                || usize::from(slot.len) > tcp::REORDER_SLOT_BYTES
                || !tcp::seq_lt(conn.rcv_nxt, slot.seq)
                || !tcp::seq_leq(slot.seq.wrapping_add(u32::from(slot.len)), limit))
        {
            return Err(sc::STATUS_CORRUPT);
        }
        i += 1;
    }
    Ok(())
}

fn rd_u32_be(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

/// Which mirror (if any) covers connection `idx`.
pub(super) fn mirror_of_conn(s: &IpState, idx: usize) -> Option<usize> {
    let mut i = 0;
    while i < MAX_TCP_SHADOWS {
        let m = &s.cont.mirrors[i];
        if m.in_use != 0 && m.conn_idx as usize == idx {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn find_mirror(s: &IpState, flow: &[u8; 16]) -> Option<usize> {
    let mut i = 0;
    while i < MAX_TCP_SHADOWS {
        let m = &s.cont.mirrors[i];
        if m.in_use != 0 && m.flow_id == *flow {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn find_shadow(s: &IpState, flow: &[u8; 16]) -> Option<usize> {
    let mut i = 0;
    while i < MAX_TCP_SHADOWS {
        let sh = &s.cont.shadows[i];
        if sh.in_use != 0 && sh.flow_id == *flow {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn free_shadow(s: &IpState) -> Option<usize> {
    let mut spare = None;
    let mut i = 0;
    while i < MAX_TCP_SHADOWS {
        let sh = &s.cont.shadows[i];
        if sh.in_use == 0 {
            if sh.activated.live == 0 {
                return Some(i);
            }
            spare = spare.or(Some(i));
        }
        i += 1;
    }
    spare
}

fn free_mirror(s: &IpState) -> Option<usize> {
    let mut i = 0;
    while i < MAX_TCP_SHADOWS {
        if s.cont.mirrors[i].in_use == 0 {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// An IPv6 connection's two addresses (`v6t.rs`), `None` for IPv4.
fn v6_ends(s: &IpState, c: &tcp::TcpConn) -> Option<([u8; 16], [u8; 16])> {
    if !v6t::is_peer(c.remote_ip) {
        return None;
    }
    Some((
        v6t::local_v6(s, c.local_slot)?,
        v6t::v6_of_standin(s, c.remote_ip)?,
    ))
}

/// Whether connection `idx` is the node's own: on a node lane, from an
/// address no workload owns. Only those are migratable.
///
/// # Safety
/// `idx` is a connection slot.
unsafe fn node_conn(s: &IpState, idx: usize) -> bool {
    let c = &*s.tcp_conns.ptr(idx);
    lane_is_node(s, c.lane) && c.owner_tag == 0
}

/// The node lane a restored connection belongs to: the lane whose listener
/// serves its port at its address, as an accepted connection takes its
/// listener's; with no such listener, the node's one lane. `None` when
/// neither names one — no listener, and no lane or several — since then no
/// consumer here is the connection's.
///
/// # Safety
/// `s` was constructed.
unsafe fn restore_lane(s: &IpState, port: u16, slot: u16) -> Option<u8> {
    if let Some(li) = find_listener_indexed(s, port, slot) {
        let lane = (*s.tcp_conns.ptr(li)).lane;
        return lane_is_node(s, lane).then_some(lane);
    }
    let mut only = None;
    let mut lane = 1u8;
    while lane <= s.lane_cap {
        if lane_is_node(s, lane) {
            if only.is_some() {
                return None;
            }
            only = Some(lane);
        }
        if lane == u8::MAX {
            break;
        }
        lane += 1;
    }
    only
}

/// Whether an IPv4 flow names a local address a workload owns. An IPv6
/// flow is a digest; its address is checked when its record is decoded.
fn flow_on_workload_address(s: &IpState, flow: &[u8; 16]) -> bool {
    flow[0] != 0xF6
        && local_slot_for_dst(s, rd_u32_be(flow, 0))
            .is_some_and(|slot| owner_tag_for_slot(s, slot) != 0)
}

/// The live connection a flow names on this module, if it is one this
/// module could export.
unsafe fn conn_of_flow(s: &IpState, flow: &[u8; 16]) -> Option<usize> {
    if flow[0] == 0xF6 {
        // An IPv6 flow is named by a digest: the connection whose ends
        // give it.
        let mut i = 0;
        while i < s.tcp_conns.len() {
            let c = &*s.tcp_conns.ptr(i);
            if c.is_active() && v6t::is_peer(c.remote_ip) && flow_id_of(s, i) == *flow {
                return Some(i);
            }
            i += 1;
        }
        return None;
    }
    let local = rd_u32_be(flow, 0);
    let remote = rd_u32_be(flow, 4);
    let lport = u16::from_be_bytes([flow[8], flow[9]]);
    let rport = u16::from_be_bytes([flow[10], flow[11]]);
    let slot = local_slot_for_dst(s, local)?;
    find_conn_indexed(s, remote, rport, lport, slot)
}

// ── Replies ───────────────────────────────────────────────────────

/// Queue a `MSG_SC_CONTINUITY` reply. One is held at a time; the caller
/// has checked `reply_len == 0` before taking a command.
unsafe fn reply(s: &mut IpState, flow: &[u8; 16], epoch: u32, record: u8, status: u8, body: &[u8]) {
    let plen = sc::CONTINUITY_HEADER_LEN + body.len();
    let r = &mut s.cont.reply;
    r[0] = sc::MSG_SC_CONTINUITY;
    r[1] = plen as u8;
    r[2] = (plen >> 8) as u8;
    r[3..19].copy_from_slice(flow);
    r[19..23].copy_from_slice(&epoch.to_le_bytes());
    r[23] = record;
    r[24] = status;
    r[25..25 + body.len()].copy_from_slice(body);
    s.cont.reply_len = (3 + plen) as u16;
    if status != sc::STATUS_OK {
        s.cont.stats.refusals = s.cont.stats.refusals.wrapping_add(1);
    }
    flush_reply(s);
}

unsafe fn flush_reply(s: &mut IpState) -> bool {
    if s.cont.reply_len == 0 {
        return true;
    }
    if s.cont.out_chan < 0 {
        s.cont.reply_len = 0;
        return true;
    }
    let sys = &*s.syscalls;
    let len = s.cont.reply_len as usize;
    let n = (sys.channel_write)(s.cont.out_chan, s.cont.reply.as_ptr(), len);
    if n == len as i32 {
        s.cont.reply_len = 0;
        true
    } else {
        false
    }
}

/// Write one command-shaped frame (checkpoint chunk or delta) on
/// `cont_out`. Atomic: all or nothing.
unsafe fn emit_frame(s: &mut IpState, msg_type: u8, payload: &[u8]) -> bool {
    if s.cont.out_chan < 0 {
        return false;
    }
    let sys = &*s.syscalls;
    let total = 3 + payload.len();
    if total > s.net_scratch.len() {
        return false;
    }
    let p = s.net_scratch.as_mut_ptr();
    *p = msg_type;
    *p.add(1) = payload.len() as u8;
    *p.add(2) = (payload.len() >> 8) as u8;
    core::ptr::copy_nonoverlapping(payload.as_ptr(), p.add(3), payload.len());
    (sys.channel_write)(s.cont.out_chan, p, total) == total as i32
}

// ── Record codec ──────────────────────────────────────────────────

fn put(out: &mut [u8], pos: &mut usize, bytes: &[u8]) {
    out[*pos..*pos + bytes.len()].copy_from_slice(bytes);
    *pos += bytes.len();
}

/// Whether `state` is one a checkpoint admits: synchronised, and not a
/// state whose remaining life is a quiet period this side owns.
fn state_exportable(state: tcp::TcpState) -> bool {
    state_code(state) != 0
}

fn state_code(state: tcp::TcpState) -> u8 {
    match state {
        tcp::TcpState::Established => 1,
        tcp::TcpState::CloseWait => 2,
        tcp::TcpState::FinWait1 => 3,
        tcp::TcpState::FinWait2 => 4,
        tcp::TcpState::Closing => 5,
        tcp::TcpState::LastAck => 6,
        tcp::TcpState::TimeWait => 7,
        _ => 0,
    }
}

fn state_of_code(code: u8) -> Option<tcp::TcpState> {
    Some(match code {
        1 => tcp::TcpState::Established,
        2 => tcp::TcpState::CloseWait,
        3 => tcp::TcpState::FinWait1,
        4 => tcp::TcpState::FinWait2,
        5 => tcp::TcpState::Closing,
        6 => tcp::TcpState::LastAck,
        7 => tcp::TcpState::TimeWait,
        _ => return None,
    })
}

/// What remains of each timer connection `c` runs, as its record carries
/// it: the retransmit timer in ms, the others in sweep ticks, each 0 when
/// the state does not run it and at least 1 when it does (1: due). The
/// retransmit timer is whichever of its roles is running — retransmission,
/// the zero-window probe or the keepalive probe; `closing` is the wait of
/// CLOSING and LAST-ACK for the acknowledgement of our FIN (one RTO), or of
/// FIN-WAIT-2 for the peer's FIN (`tcp_fin_wait_s`). The count of unanswered
/// retransmissions does not travel: a connection taken over starts it afresh.
#[derive(Clone, Copy)]
struct TimerRems {
    retx_ms: u16,
    timewait: u16,
    idle: u16,
    closewait: u16,
    closing: u16,
    idle_period: u16,
}

/// Whether the retransmit timer runs for `c` in a synchronised state:
/// bytes in flight, a zero-window probe owed, or a keepalive probe owed.
fn retx_timer_runs(s: &IpState, c: &tcp::TcpConn) -> bool {
    c.snd_nxt != c.snd_una
        || (tcp::staged(c) != 0 && tcp::effective_snd_wnd(c) == 0)
        || (s.tcp_keepalive_ticks != 0 && c.idle_timer >= s.tcp_keepalive_ticks)
}

/// What remains of `c`'s timers now. One running counts the windows since
/// the sweep last came by; one started since is whole.
unsafe fn timer_rems(s: &IpState, c: &tcp::TcpConn) -> TimerRems {
    let gone = super::sweep_window_at(s, dev_millis(&*s.syscalls) as u32).wrapping_sub(c.swept);
    let at = |t: u16| if t == 0 { 0 } else { super::counted(t, gone) };
    let est = c.state == tcp::TcpState::Established;
    let synced = matches!(
        c.state,
        tcp::TcpState::Established | tcp::TcpState::CloseWait | tcp::TcpState::FinWait1
    );
    let rto_ticks = c.rto.div_ceil(tcp::RTO_GRANULARITY_MS as u16);
    TimerRems {
        retx_ms: if synced && retx_timer_runs(s, c) {
            u32::from(c.rto)
                .saturating_sub(u32::from(at(c.retransmit_timer)) * tcp::RTO_GRANULARITY_MS)
                .clamp(1, u32::from(u16::MAX)) as u16
        } else {
            0
        },
        timewait: if c.state == tcp::TcpState::TimeWait {
            TIMEWAIT_TICKS.saturating_sub(at(c.timewait_timer)).max(1)
        } else {
            0
        },
        idle: if est && s.tcp_idle_ticks != 0 {
            s.tcp_idle_ticks.saturating_sub(at(c.idle_timer)).max(1)
        } else {
            0
        },
        closewait: if c.state == tcp::TcpState::CloseWait {
            CLOSE_WAIT_TICKS
                .saturating_sub(at(c.closewait_timer))
                .max(1)
        } else {
            0
        },
        closing: match c.state {
            tcp::TcpState::Closing | tcp::TcpState::LastAck => {
                rto_ticks.saturating_sub(at(c.retransmit_timer)).max(1)
            }
            tcp::TcpState::FinWait2 => s.tcp_fin_wait_ticks.saturating_sub(at(c.idle_timer)).max(1),
            _ => 0,
        },
        idle_period: s.tcp_idle_ticks,
    }
}

/// Encode connection `idx` into `out`; the record length.
pub(super) unsafe fn encode_record(
    s: &IpState,
    idx: usize,
    out: &mut [u8; TCP_RECORD_MAX],
) -> usize {
    let c = &*s.tcp_conns.ptr(idx);
    let local = local_ip_for_slot(s, c.local_slot);
    let slot = if c.local_slot == tcp::LOCAL_SLOT_ANY {
        0
    } else {
        c.local_slot as usize
    };
    let prefix_len = s.local_addrs[slot].prefix_len;
    let v6 = v6_ends(s, c);
    let mut p = 0usize;
    put(out, &mut p, &REC_MAGIC);
    let layout = if v6.is_some() {
        REC_LAYOUT_V6
    } else {
        REC_LAYOUT
    };
    put(out, &mut p, &[layout, state_code(c.state)]);
    // An IPv6 connection's stand-ins are this host's own; its record names
    // the IPv6 addresses (after the reorder slots).
    let (l4, r4) = if v6.is_some() {
        (0, 0)
    } else {
        (local, c.remote_ip)
    };
    put(out, &mut p, &l4.to_be_bytes());
    put(out, &mut p, &r4.to_be_bytes());
    put(out, &mut p, &c.local_port.to_le_bytes());
    put(out, &mut p, &c.remote_port.to_le_bytes());
    put(out, &mut p, &(v6t::conn_mss(s, idx) as u16).to_le_bytes());
    put(out, &mut p, &[prefix_len, 0]);
    put(out, &mut p, &c.iss.to_le_bytes());
    put(out, &mut p, &c.snd_una.to_le_bytes());
    put(out, &mut p, &c.snd_nxt.to_le_bytes());
    put(out, &mut p, &c.snd_wnd.to_le_bytes());
    put(out, &mut p, &c.snd_wl1.to_le_bytes());
    put(out, &mut p, &c.snd_wl2.to_le_bytes());
    put(out, &mut p, &c.rcv_nxt.to_le_bytes());
    put(out, &mut p, &c.rcv_wnd.to_le_bytes());
    put(out, &mut p, &c.cwnd.to_le_bytes());
    put(out, &mut p, &c.ssthresh.to_le_bytes());
    put(out, &mut p, &[c.dup_ack_count, c.in_recovery as u8]);
    put(out, &mut p, &c.recover_seq.to_le_bytes());
    put(out, &mut p, &c.srtt.to_le_bytes());
    put(out, &mut p, &c.rttvar.to_le_bytes());
    put(out, &mut p, &c.rto.to_le_bytes());
    let t = timer_rems(s, c);
    put(out, &mut p, &t.retx_ms.to_le_bytes());
    put(out, &mut p, &t.timewait.to_le_bytes());
    put(out, &mut p, &t.idle.to_le_bytes());
    put(out, &mut p, &t.closewait.to_le_bytes());
    put(out, &mut p, &t.closing.to_le_bytes());
    put(out, &mut p, &t.idle_period.to_le_bytes());
    put(out, &mut p, &c.delivered_bytes.to_le_bytes());
    put(out, &mut p, &c.consumed_bytes.to_le_bytes());
    put(out, &mut p, &c.trace_id);
    put(out, &mut p, &c.span_id);
    put(out, &mut p, &[c.sampled_flags]);
    let count_pos = p;
    put(out, &mut p, &[0u8]);
    let mut n = 0u8;
    let mut i = 0;
    while i < tcp::REORDER_SLOTS {
        let sl = &c.reorder_slots[i];
        if sl.valid && sl.len > 0 {
            let len = sl.len as usize;
            put(out, &mut p, &sl.seq.to_le_bytes());
            put(out, &mut p, &(len as u16).to_le_bytes());
            let base = i * tcp::REORDER_SLOT_BYTES;
            put(out, &mut p, &c.reorder_buf[base..base + len]);
            n += 1;
        }
        i += 1;
    }
    out[count_pos] = n;
    // The send bytes from SND.UNA (`unacked_kept` checked they fit).
    let len_pos = p;
    put(out, &mut p, &[0u8; 4]);
    let kept = sb_read(&s.send_pool, c, c.snd_una, &mut out[p..p + REC_SEND_MAX]);
    out[len_pos..len_pos + 4].copy_from_slice(&(kept as u32).to_le_bytes());
    p += kept;
    if let Some((l6, r6)) = v6 {
        put(out, &mut p, &l6);
        put(out, &mut p, &r6);
    }
    p
}

/// The sent bytes from `SND.UNA` this module keeps for connection `idx` (0
/// for one granted `RETX`, whose consumer keeps them). What is staged
/// behind `SND.NXT` is not in flight and is not among them.
unsafe fn unacked_kept(s: &IpState, idx: usize) -> u32 {
    let c = &*s.tcp_conns.ptr(idx);
    if c.sbuf == tcp::SBUF_NONE || tcp::seq_lt(c.snd_una, c.sbuf_seq) {
        return 0;
    }
    (c.sbuf_len - tcp::staged(c)).saturating_sub(c.snd_una.wrapping_sub(c.sbuf_seq))
}

/// Decode a record into a connection, or the status refusing it.
/// `elapsed_ticks` is the transfer age charged against every timer.
unsafe fn decode_record(
    s: &mut IpState,
    flow: &[u8; 16],
    rec: &[u8],
    conn: &mut tcp::TcpConn,
) -> Result<(), u8> {
    if rec.len() < REC_FIXED_LEN || rec[..4] != REC_MAGIC {
        return Err(sc::STATUS_CORRUPT);
    }
    let v6 = match rec[4] {
        REC_LAYOUT => None,
        REC_LAYOUT_V6 if v6t::V6T && rec.len() >= REC_FIXED_LEN + REC_V6_TAIL => {
            let t = rec.len() - REC_V6_TAIL;
            let mut l6 = [0u8; 16];
            let mut r6 = [0u8; 16];
            l6.copy_from_slice(&rec[t..t + 16]);
            r6.copy_from_slice(&rec[t + 16..]);
            Some((l6, r6))
        }
        _ => return Err(sc::STATUS_CORRUPT),
    };
    let rec = if v6.is_some() {
        &rec[..rec.len() - REC_V6_TAIL]
    } else {
        rec
    };
    let state = state_of_code(rec[5]).ok_or(sc::STATUS_CORRUPT)?;
    let mut p = 6usize;
    let local = rd_u32_be(rec, p);
    p += 4;
    let remote = rd_u32_be(rec, p);
    p += 4;
    let lport = le::read_u16(rec, p);
    p += 2;
    let rport = le::read_u16(rec, p);
    p += 2;
    let mss = le::read_u16(rec, p);
    p += 2;
    p += 2; // prefix_len, pad
    if lport == 0 || rport == 0 {
        return Err(sc::STATUS_CORRUPT);
    }
    let (slot, remote) = match v6 {
        Some((l6, r6)) => {
            if local != 0 || remote != 0 || ipv6::is_multicast(&r6) || ipv6::is_unspecified(&r6) {
                return Err(sc::STATUS_CORRUPT);
            }
            // The IPv6 address must be one this module holds; the peer gets
            // a stand-in here, its neighbour solicited at first send.
            let slot = v6t::slot_of_v6(s, &l6).ok_or(sc::STATUS_NOT_READY)?;
            let pi = v6t::peer_for(s, &r6).ok_or(sc::STATUS_NO_CAPACITY)?;
            (slot, v6t::peer_standin(pi))
        }
        None => {
            if remote == 0 || v6t::is_reserved(remote) || v6t::is_reserved(local) {
                return Err(sc::STATUS_CORRUPT);
            }
            // Route identity: the address must be one this module holds.
            (
                local_slot_for_dst(s, local).ok_or(sc::STATUS_NOT_READY)?,
                remote,
            )
        }
    };
    // The send MSS is the least of the peer's MSS and the exporter's own;
    // one above this module's own for the family, or none, is no record
    // this module wrote.
    if mss == 0 || mss > v6t::own_mss(remote) {
        return Err(sc::STATUS_CORRUPT);
    }
    // Session control is the node graph's: a connection lands only on an
    // address the node holds for itself. A workload's address is not
    // migratable (the record names no owner, and the node graph's
    // transformers would not see a workload's lane).
    if owner_tag_for_slot(s, slot) != 0 {
        return Err(sc::STATUS_UNSUPPORTED);
    }
    // Its events go to the node lane its consumer reads.
    let lane = restore_lane(s, lport, slot).ok_or(sc::STATUS_NOT_READY)?;
    *conn = tcp::TcpConn::new();
    conn.state = state;
    conn.local_port = lport;
    conn.remote_port = rport;
    conn.remote_ip = remote;
    conn.local_slot = slot;
    conn.lane = lane;
    // The peer advertised at least the record's send MSS, so it bounds what
    // is sent here as it did there.
    conn.peer_mss = mss;
    conn.iss = le::read_u32(rec, p);
    p += 4;
    conn.snd_una = le::read_u32(rec, p);
    p += 4;
    conn.snd_nxt = le::read_u32(rec, p);
    p += 4;
    conn.snd_wnd = le::read_u16(rec, p);
    p += 2;
    conn.snd_wl1 = le::read_u32(rec, p);
    p += 4;
    conn.snd_wl2 = le::read_u32(rec, p);
    p += 4;
    conn.rcv_nxt = le::read_u32(rec, p);
    p += 4;
    conn.rcv_wnd = le::read_u16(rec, p);
    p += 2;
    conn.cwnd = le::read_u16(rec, p);
    p += 2;
    conn.ssthresh = le::read_u16(rec, p);
    p += 2;
    conn.dup_ack_count = rec[p];
    conn.in_recovery = rec[p + 1] != 0;
    p += 2;
    conn.recover_seq = le::read_u32(rec, p);
    p += 4;
    conn.srtt = le::read_u16(rec, p);
    p += 2;
    conn.rttvar = le::read_u16(rec, p);
    p += 2;
    conn.rto = le::read_u16(rec, p);
    p += 2;
    let retx_rem = le::read_u16(rec, p);
    p += 2;
    let tw_rem = le::read_u16(rec, p);
    p += 2;
    let idle_rem = le::read_u16(rec, p);
    p += 2;
    let cw_rem = le::read_u16(rec, p);
    p += 2;
    let closing_rem = le::read_u16(rec, p);
    p += 2;
    // The idle period is this host's own configuration; the record's rides
    // for the canonical record.
    p += 2;
    conn.delivered_bytes = le::read_u32(rec, p);
    p += 4;
    conn.consumed_bytes = le::read_u32(rec, p);
    p += 4;
    conn.trace_id.copy_from_slice(&rec[p..p + 16]);
    p += 16;
    conn.span_id.copy_from_slice(&rec[p..p + 8]);
    p += 8;
    conn.sampled_flags = rec[p];
    p += 1;
    let n = rec[p] as usize;
    p += 1;
    if n > tcp::REORDER_SLOTS {
        return Err(sc::STATUS_CORRUPT);
    }
    // The record describes the flow the shadow was prepared for and no
    // other: its tuple is the one the shadow is keyed on.
    if flow_id_of_conn(s, conn) != *flow {
        return Err(sc::STATUS_CORRUPT);
    }
    let mut i = 0;
    while i < n {
        if p + 6 > rec.len() {
            return Err(sc::STATUS_CORRUPT);
        }
        let seq = le::read_u32(rec, p);
        let len = le::read_u16(rec, p + 4) as usize;
        p += 6;
        if len == 0 || len > tcp::REORDER_SLOT_BYTES || p + len > rec.len() {
            return Err(sc::STATUS_CORRUPT);
        }
        conn.reorder_slots[i].seq = seq;
        conn.reorder_slots[i].len = len as u16;
        conn.reorder_slots[i].valid = true;
        let base = i * tcp::REORDER_SLOT_BYTES;
        conn.reorder_buf[base..base + len].copy_from_slice(&rec[p..p + len]);
        p += len;
        i += 1;
    }
    // Impossible relations fail import.
    validate(conn)?;
    if p + 4 > rec.len() {
        return Err(sc::STATUS_CORRUPT);
    }
    let send_len = le::read_u32(rec, p) as usize;
    p += 4;
    // Kept bytes sit between SND.UNA and SND.NXT, whole, and only where
    // this side's consumer does not keep them itself.
    conn.flags = if lane_at(s, lane).is_some_and(|l| l.retx != 0) {
        net_flag::RETX
    } else {
        0
    };
    let flight = conn.snd_nxt.wrapping_sub(conn.snd_una) as usize;
    if send_len > REC_SEND_MAX
        || send_len > flight
        || p + send_len != rec.len()
        || (send_len != 0 && conn.flags & net_flag::RETX != 0)
    {
        return Err(sc::STATUS_CORRUPT);
    }
    if send_len != 0 {
        let sys = &*s.syscalls;
        if send_len as u32 > s.send_pool.grant() || !sb_hold(&mut s.send_pool, sys, conn) {
            return Err(sc::STATUS_NO_CAPACITY);
        }
        conn.sbuf_seq = conn.snd_una;
        sb_append(&mut s.send_pool, conn, &rec[p..p + send_len]);
        p += send_len;
    }
    if p != rec.len() {
        sb_release(&mut s.send_pool, conn);
        return Err(sc::STATUS_CORRUPT);
    }
    // Timers are stored as remaining durations until activation converts
    // them; the conversion needs the transfer age, known only then.
    // Held as whole sweep windows remaining until `convert_timers` (0: the
    // record ran none), the retransmit timer's and the closing bound's in
    // `retransmit_timer` — the one the state runs.
    conn.retransmit_timer = if matches!(
        state,
        tcp::TcpState::Closing | tcp::TcpState::LastAck | tcp::TcpState::FinWait2
    ) {
        closing_rem
    } else {
        retx_rem.div_ceil(tcp::RTO_GRANULARITY_MS as u16)
    };
    conn.timewait_timer = tw_rem;
    conn.idle_timer = idle_rem;
    conn.closewait_timer = cw_rem;
    Ok(())
}

/// Turn the remaining durations held in a decoded shadow into the
/// counters the sweep drives, charging `age_ticks` of transfer time. Each
/// timer the state runs resumes at what remained of it, less the age; an
/// expired one is set to fire on the next sweep, once; one the record ran
/// none of (remainder 0) starts whole, the conservative reading. Returns
/// how many had expired.
fn convert_timers(s: &IpState, conn: &mut tcp::TcpConn, age_ticks: u16) -> u8 {
    let mut expired = 0u8;
    // `(remaining, expired)` of a timer whose whole length is `full`.
    let mut run = |raw: u16, full: u16| -> u16 {
        if raw == 0 {
            return full;
        }
        let rem = raw.saturating_sub(age_ticks);
        if rem == 0 {
            expired += 1;
        }
        rem.min(full)
    };
    let (retx, tw, idle, cw) = (
        conn.retransmit_timer,
        conn.timewait_timer,
        conn.idle_timer,
        conn.closewait_timer,
    );
    conn.retransmit_timer = 0;
    conn.timewait_timer = 0;
    conn.idle_timer = 0;
    conn.closewait_timer = 0;
    let rto_windows = conn.rto.div_ceil(tcp::RTO_GRANULARITY_MS as u16);
    match conn.state {
        tcp::TcpState::Established | tcp::TcpState::CloseWait | tcp::TcpState::FinWait1 => {
            if conn.snd_nxt != conn.snd_una {
                conn.retransmit_timer = rto_windows - run(retx, rto_windows);
            }
            if conn.state == tcp::TcpState::Established && s.tcp_idle_ticks != 0 {
                conn.idle_timer = s.tcp_idle_ticks - run(idle, s.tcp_idle_ticks);
            }
            if conn.state == tcp::TcpState::CloseWait {
                conn.closewait_timer = CLOSE_WAIT_TICKS - run(cw, CLOSE_WAIT_TICKS);
            }
        }
        // A closing state's wait for the acknowledgement of our FIN, one
        // RTO at a time.
        tcp::TcpState::Closing | tcp::TcpState::LastAck => {
            conn.retransmit_timer = rto_windows - run(retx, rto_windows);
        }
        // FIN-WAIT-2's wait for the peer's FIN.
        tcp::TcpState::FinWait2 => {
            conn.idle_timer = s.tcp_fin_wait_ticks - run(retx, s.tcp_fin_wait_ticks);
        }
        tcp::TcpState::TimeWait => {
            conn.timewait_timer = TIMEWAIT_TICKS - run(tw, TIMEWAIT_TICKS);
        }
        _ => {}
    }
    // Conservative congestion restart: the path is not proven the same.
    conn.cwnd = conn.cwnd.min(tcp::INITIAL_CWND).max(tcp::cwnd_min());
    conn.in_recovery = false;
    conn.dup_ack_count = 0;
    conn.rtt_active = false;
    expired
}

// ── Delta emission (exporter) ─────────────────────────────────────

/// Emit one delta for mirror `mi`. `false` when the channel refused it;
/// nothing is consumed then.
unsafe fn emit_delta(s: &mut IpState, mi: usize, kind: u8, body: &[u8]) -> bool {
    emit_delta_parts(s, mi, kind, body, &[])
}

/// `emit_delta` of a body in two parts, `head` then `tail`, built in place.
unsafe fn emit_delta_parts(s: &mut IpState, mi: usize, kind: u8, head: &[u8], tail: &[u8]) -> bool {
    let (flow, epoch, gen, next_no, prev) = {
        let m = &s.cont.mirrors[mi];
        (
            m.flow_id,
            m.epoch,
            m.ckpt_gen,
            m.delta_no.wrapping_add(1),
            m.prev_digest,
        )
    };
    let mut buf = [0u8; sc::DELTA_APPLY_HEADER_LEN + SEND_DELTA_HEAD + tcp::MSS as usize];
    let mut p = 0usize;
    put(&mut buf, &mut p, &flow);
    put(&mut buf, &mut p, &epoch.to_le_bytes());
    put(&mut buf, &mut p, &gen.to_le_bytes());
    put(&mut buf, &mut p, &next_no.to_le_bytes());
    put(&mut buf, &mut p, &prev);
    put(&mut buf, &mut p, &[kind]);
    put(&mut buf, &mut p, head);
    put(&mut buf, &mut p, tail);
    if !emit_frame(s, sc::CMD_SC_DELTA_APPLY, &buf[..p]) {
        return false;
    }
    let digest = sha256(&buf[..p]);
    let m = &mut s.cont.mirrors[mi];
    m.delta_no = next_no;
    m.prev_digest = digest;
    s.cont.stats.deltas_out = s.cont.stats.deltas_out.wrapping_add(1);
    true
}

/// The acknowledgement number connection `idx` may show the peer for a
/// receive position of `rcv_nxt`: the confirmed horizon under a live
/// strict mirror, `rcv_nxt` otherwise.
pub(super) fn ack_exposed(s: &IpState, idx: usize, rcv_nxt: u32) -> u32 {
    if let Some(mi) = mirror_of_conn(s, idx) {
        let m = &s.cont.mirrors[mi];
        if m.live != 0
            && m.profile == sc::PROFILE_CRASH_CONTINUOUS
            && tcp::seq_lt(m.recv_horizon, rcv_nxt)
        {
            return m.recv_horizon;
        }
    }
    rcv_nxt
}

/// The receive window connection `idx` advertises: closed while quiescing.
pub(super) fn rcv_wnd_exposed(s: &IpState, idx: usize, wnd: u16) -> u16 {
    if let Some(mi) = mirror_of_conn(s, idx) {
        if s.cont.mirrors[mi].quiescing != 0 {
            return 0;
        }
    }
    wnd
}

/// In-order bytes were accepted on `idx`: `seq..seq+len` (and a FIN when
/// `fin`), receive position now `after`. Emits the receive delta; under
/// the strict profile the acknowledgement stays at the horizon until the
/// standby confirms.
pub(super) unsafe fn on_rx_advance(
    s: &mut IpState,
    idx: usize,
    seq: u32,
    len: u16,
    fin: bool,
    after: u32,
) {
    let Some(mi) = mirror_of_conn(s, idx) else {
        return;
    };
    if s.cont.mirrors[mi].live == 0 {
        return;
    }
    let m = &mut s.cont.mirrors[mi];
    if m.recv_pending != 0 {
        // One receive delta may wait for the channel; a second in the
        // same window coalesces into it — the range is contiguous.
        m.recv_pending_len = m.recv_pending_len.saturating_add(len);
        m.recv_pending_fin |= fin as u8;
        m.recv_pending_after = after;
        return;
    }
    m.recv_pending = 1;
    m.recv_pending_seq = seq;
    m.recv_pending_len = len;
    m.recv_pending_fin = fin as u8;
    m.recv_pending_after = after;
    flush_recv_delta(s, mi);
}

unsafe fn flush_recv_delta(s: &mut IpState, mi: usize) {
    let (seq, len, fin, after, strict) = {
        let m = &s.cont.mirrors[mi];
        if m.recv_pending == 0 {
            return;
        }
        (
            m.recv_pending_seq,
            m.recv_pending_len,
            m.recv_pending_fin,
            m.recv_pending_after,
            m.profile == sc::PROFILE_CRASH_CONTINUOUS,
        )
    };
    if strict && s.cont.mirrors[mi].recv_ring_len as usize >= RECV_RING {
        // The standby is behind; the horizon holds until it catches up.
        s.cont.stats.horizon_waits = s.cont.stats.horizon_waits.wrapping_add(1);
        return;
    }
    let mut body = [0u8; 11];
    body[..4].copy_from_slice(&seq.to_le_bytes());
    body[4..6].copy_from_slice(&len.to_le_bytes());
    body[6..10].copy_from_slice(&after.to_le_bytes());
    body[10] = fin;
    if !emit_delta(s, mi, sc::DELTA_TCP_RECV, &body) {
        return;
    }
    let m = &mut s.cont.mirrors[mi];
    m.recv_pending = 0;
    if strict {
        let n = m.recv_ring_len as usize;
        m.recv_ring[n] = [m.delta_no, after];
        m.recv_ring_len += 1;
    }
}

/// Whether `idx`'s segments wait on the standby before the wire: a live
/// crash-continuous mirror (`send_gate` turns the first attempt back).
pub(super) fn send_holds(s: &IpState, idx: usize) -> bool {
    match mirror_of_conn(s, idx) {
        Some(mi) => {
            let m = &s.cont.mirrors[mi];
            m.live != 0 && m.profile == sc::PROFILE_CRASH_CONTINUOUS
        }
        None => false,
    }
}

/// The segment a send gate on `idx` holds at `seq`, pending or open: its
/// length. The standby mirrored exactly that segment, so that is what goes
/// on the wire there, however many bytes were staged behind it since.
pub(super) fn gated_len(s: &IpState, idx: usize, seq: u32) -> Option<u16> {
    let mi = mirror_of_conn(s, idx)?;
    let m = &s.cont.mirrors[mi];
    (m.gate_kind == GATE_SEND && m.gate_seq == seq).then_some(m.gate_len)
}

/// May `len` bytes at `seq` be handed to the wire on `idx` now? Under a
/// live strict mirror the send delta goes first and the segment waits
/// for its acknowledgement; the caller retries next step.
pub(super) unsafe fn send_gate(
    s: &mut IpState,
    idx: usize,
    seq: u32,
    len: u16,
    bytes: &[u8],
) -> bool {
    let Some(mi) = mirror_of_conn(s, idx) else {
        return true;
    };
    {
        let m = &s.cont.mirrors[mi];
        if m.live == 0 || m.profile != sc::PROFILE_CRASH_CONTINUOUS {
            return true;
        }
        if m.gate_kind == GATE_SEND && m.gate_seq == seq && m.gate_len == len {
            return m.gate_open != 0;
        }
        if m.gate_kind != GATE_NONE {
            // A different transition is already waiting.
            return false;
        }
    }
    if !emit_delta_parts(
        s,
        mi,
        sc::DELTA_TCP_SEND,
        &send_delta(seq, len, false),
        bytes,
    ) {
        return false;
    }
    let m = &mut s.cont.mirrors[mi];
    m.gate_kind = GATE_SEND;
    m.gate_seq = seq;
    m.gate_len = len;
    m.gate_delta = m.delta_no;
    m.gate_open = 0;
    s.cont.stats.horizon_waits = s.cont.stats.horizon_waits.wrapping_add(1);
    false
}

/// A send delta's head, `[seq][len][fin]`; the segment's bytes follow it
/// when this module keeps them.
fn send_delta(seq: u32, len: u16, fin: bool) -> [u8; SEND_DELTA_HEAD] {
    let mut out = [0u8; SEND_DELTA_HEAD];
    out[..4].copy_from_slice(&seq.to_le_bytes());
    out[4..6].copy_from_slice(&len.to_le_bytes());
    out[6] = fin as u8;
    out
}

/// Bytes at `seq` were handed to the wire on `idx`. Clears a strict gate;
/// under the planned profile this is where the send delta is emitted.
pub(super) unsafe fn on_sent(
    s: &mut IpState,
    idx: usize,
    seq: u32,
    len: u16,
    fin: bool,
    bytes: &[u8],
) {
    let Some(mi) = mirror_of_conn(s, idx) else {
        return;
    };
    let (live, strict, gated) = {
        let m = &s.cont.mirrors[mi];
        (
            m.live != 0,
            m.profile == sc::PROFILE_CRASH_CONTINUOUS,
            m.gate_kind != GATE_NONE && m.gate_seq == seq,
        )
    };
    if !live {
        return;
    }
    if strict {
        if gated {
            let m = &mut s.cont.mirrors[mi];
            m.gate_kind = GATE_NONE;
            m.gate_open = 0;
        }
        return;
    }
    if !emit_delta_parts(s, mi, sc::DELTA_TCP_SEND, &send_delta(seq, len, fin), bytes) {
        let m = &mut s.cont.mirrors[mi];
        m.deltas_dropped = m.deltas_dropped.wrapping_add(1);
        s.cont.stats.deltas_dropped = s.cont.stats.deltas_dropped.wrapping_add(1);
    }
}

/// May a FIN be sent on `idx` now? As `send_gate`, for the FIN byte.
pub(super) unsafe fn fin_gate(s: &mut IpState, idx: usize) -> bool {
    let Some(mi) = mirror_of_conn(s, idx) else {
        return true;
    };
    let seq = (*s.tcp_conns.ptr(idx)).snd_nxt;
    {
        let m = &s.cont.mirrors[mi];
        if m.live == 0 || m.profile != sc::PROFILE_CRASH_CONTINUOUS {
            return true;
        }
        if m.gate_kind == GATE_FIN && m.gate_seq == seq {
            return m.gate_open != 0;
        }
        if m.gate_kind != GATE_NONE {
            return false;
        }
    }
    let mut body = [0u8; 7];
    body[..4].copy_from_slice(&seq.to_le_bytes());
    body[6] = 1;
    if !emit_delta(s, mi, sc::DELTA_TCP_SEND, &body) {
        return false;
    }
    let m = &mut s.cont.mirrors[mi];
    m.gate_kind = GATE_FIN;
    m.gate_seq = seq;
    m.gate_len = 0;
    m.gate_delta = m.delta_no;
    m.gate_open = 0;
    s.cont.stats.horizon_waits = s.cont.stats.horizon_waits.wrapping_add(1);
    false
}

/// The peer acknowledged up to `snd_una` on `idx`: send-side reclaim.
pub(super) unsafe fn on_acked(s: &mut IpState, idx: usize) {
    let Some(mi) = mirror_of_conn(s, idx) else {
        return;
    };
    if s.cont.mirrors[mi].live == 0 {
        return;
    }
    let c = &*s.tcp_conns.ptr(idx);
    let mut body = [0u8; 10];
    body[..4].copy_from_slice(&c.snd_una.to_le_bytes());
    body[4..6].copy_from_slice(&c.snd_wnd.to_le_bytes());
    body[6..8].copy_from_slice(&c.cwnd.to_le_bytes());
    body[8..10].copy_from_slice(&c.ssthresh.to_le_bytes());
    if emit_delta(s, mi, sc::DELTA_TCP_ACKED, &body) {
        s.cont.mirrors[mi].acked_owed = 0;
    } else {
        let m = &mut s.cont.mirrors[mi];
        m.acked_owed = 1;
        m.deltas_dropped = m.deltas_dropped.wrapping_add(1);
        s.cont.stats.deltas_dropped = s.cont.stats.deltas_dropped.wrapping_add(1);
    }
}

/// Connection `idx` changed state or timers without bytes moving.
pub(super) unsafe fn on_state(s: &mut IpState, idx: usize) {
    let Some(mi) = mirror_of_conn(s, idx) else {
        return;
    };
    if s.cont.mirrors[mi].live == 0 {
        return;
    }
    let c = &*s.tcp_conns.ptr(idx);
    let mut body = [0u8; TIMERS_DELTA_LEN];
    body[0] = state_code(c.state);
    body[1..3].copy_from_slice(&c.rto.to_le_bytes());
    body[3..5].copy_from_slice(&c.srtt.to_le_bytes());
    body[5..7].copy_from_slice(&c.rttvar.to_le_bytes());
    body[7..9].copy_from_slice(&c.cwnd.to_le_bytes());
    body[9..11].copy_from_slice(&c.ssthresh.to_le_bytes());
    // What remains of each timer the new state runs, in ms (a tick's
    // remainder counted whole).
    let t = timer_rems(s, c);
    let tick = tcp::RTO_GRANULARITY_MS;
    let rems = [
        u32::from(t.retx_ms),
        u32::from(t.idle_period) * tick,
        u32::from(t.idle) * tick,
        u32::from(t.closewait) * tick,
        u32::from(t.closing) * tick,
        u32::from(t.timewait) * tick,
    ];
    for (k, v) in rems.iter().enumerate() {
        body[11 + 4 * k..15 + 4 * k].copy_from_slice(&v.to_le_bytes());
    }
    if emit_delta(s, mi, sc::DELTA_TCP_TIMERS, &body) {
        s.cont.mirrors[mi].state_owed = 0;
    } else {
        let m = &mut s.cont.mirrors[mi];
        m.state_owed = 1;
        m.deltas_dropped = m.deltas_dropped.wrapping_add(1);
        s.cont.stats.deltas_dropped = s.cont.stats.deltas_dropped.wrapping_add(1);
    }
}

/// `DELTA_TCP_TIMERS`' payload: the state, the RTT estimator and congestion
/// state, and six remainders (`session_ctrl`).
pub const TIMERS_DELTA_LEN: usize = 11 + 6 * 4;

/// Connection `idx` is about to be released because it ended (`how`,
/// `END_*`): answers whether its slot may go. A live mirror's provider hears
/// the end first — `DELTA_TCP_RESET` for a reset, `DELTA_TCP_CLOSED` for a
/// completed close — so a mirrored connection never just vanishes from its
/// pairing (a standby would resume a connection the peer no longer has).
/// When `cont_out` has no room the answer is no, and the caller keeps the
/// slot latched and asks again. The first `how` asked about is the one
/// reported. A connection with no live mirror goes at once.
pub(super) unsafe fn end_reported(s: &mut IpState, idx: usize, how: u8) -> bool {
    let Some(mi) = mirror_of_conn(s, idx) else {
        return true;
    };
    if s.cont.mirrors[mi].live == 0 || s.cont.mirrors[mi].end_sent != 0 {
        return true;
    }
    if s.cont.mirrors[mi].end_kind == 0 {
        s.cont.mirrors[mi].end_kind = how;
    }
    let kind = s.cont.mirrors[mi].end_kind;
    if !emit_end(s, mi, idx, kind) {
        return false;
    }
    s.cont.mirrors[mi].end_sent = 1;
    true
}

/// The end delta of `kind` for mirror `mi` (connection `idx`).
unsafe fn emit_end(s: &mut IpState, mi: usize, idx: usize, kind: u8) -> bool {
    if kind == END_CLOSED {
        return emit_delta(s, mi, sc::DELTA_TCP_CLOSED, &[]);
    }
    let c = &*s.tcp_conns.ptr(idx);
    // The peer's reset is at our receive position (RFC 5961: an exact
    // match resets); ours carries our next sequence number.
    let (dir, seq, ack) = if kind == END_RESET_IN {
        (1u8, c.rcv_nxt, c.snd_nxt)
    } else {
        (2u8, c.snd_nxt, c.rcv_nxt)
    };
    let mut body = [0u8; 9];
    body[0] = dir;
    body[1..5].copy_from_slice(&seq.to_le_bytes());
    body[5..9].copy_from_slice(&ack.to_le_bytes());
    emit_delta(s, mi, sc::DELTA_TCP_RESET, &body)
}

/// May our RST go on the wire for `idx` now? A live mirror's standby must
/// hold the reset first: under the strict profile the `DELTA_TCP_RESET` goes
/// out and the RST waits for the acknowledgement covering it, exactly as a
/// FIN does; under the planned profile the delta goes out and the RST
/// follows at once. Without a live mirror, at once. `false` means ask again
/// on a later step.
pub(super) unsafe fn rst_gate(s: &mut IpState, idx: usize) -> bool {
    let Some(mi) = mirror_of_conn(s, idx) else {
        return true;
    };
    let (live, strict, kind, open, sent) = {
        let m = &s.cont.mirrors[mi];
        (
            m.live != 0,
            m.profile == sc::PROFILE_CRASH_CONTINUOUS,
            m.gate_kind,
            m.gate_open != 0,
            m.end_sent != 0,
        )
    };
    if !live {
        return true;
    }
    if !strict {
        return end_reported(s, idx, END_RESET_OUT);
    }
    if kind == GATE_RST {
        return open;
    }
    if sent {
        // The connection's end is already told; its answer is awaited.
        return false;
    }
    // A send or a FIN still waiting on the standby is overtaken: the reset
    // ends the connection whatever was staged behind it, and the standby
    // reads the reset after the deltas it already holds.
    s.cont.mirrors[mi].end_kind = END_RESET_OUT;
    if !emit_end(s, mi, idx, END_RESET_OUT) {
        return false;
    }
    let m = &mut s.cont.mirrors[mi];
    m.end_sent = 1;
    m.gate_kind = GATE_RST;
    m.gate_seq = 0;
    m.gate_len = 0;
    m.gate_delta = m.delta_no;
    m.gate_open = 0;
    s.cont.stats.horizon_waits = s.cont.stats.horizon_waits.wrapping_add(1);
    false
}

/// Connection slot `idx` is being released. One this module activated from
/// a checkpoint says so, and in which state it ended — a moved connection's
/// end is what an operator (and a rig) looks for after a takeover.
pub(super) unsafe fn note_release(s: &mut IpState, idx: usize) {
    let c = &*s.tcp_conns.ptr(idx);
    let (state, iss) = (c.state, c.iss);
    let mut si = 0;
    while si < MAX_TCP_SHADOWS {
        let a = s.cont.shadows[si].activated;
        if a.live != 0 && a.conn_idx as usize == idx && a.iss == iss {
            // A given-up connection ended in the state its retries ran out
            // in, not in the Closed its slot waited in afterwards. Each arm
            // logs its own literal: a `match` returning the literals would
            // lower to a table of absolute pointers.
            let ended = if a.given_up != 0 {
                a.given_up - 1
            } else {
                state as u8
            };
            match ended {
                x if x == tcp::TcpState::TimeWait as u8 => {
                    log_info(s, b"[ip] tcp from checkpoint released: time-wait over");
                }
                x if x == tcp::TcpState::Closing as u8 || x == tcp::TcpState::LastAck as u8 => {
                    log_info(s, b"[ip] tcp from checkpoint released: closing bound spent");
                }
                x if x == tcp::TcpState::FinWait2 as u8 => {
                    log_info(
                        s,
                        b"[ip] tcp from checkpoint released: fin-wait-2 bound spent",
                    );
                }
                _ => log_info(s, b"[ip] tcp from checkpoint released"),
            }
            return;
        }
        si += 1;
    }
}

/// Connection slot `idx` is given up (`give_up`): the state its retries ran
/// out in is kept for the release note, since the slot waits Closed until
/// its consumer is told.
pub(super) unsafe fn note_given_up(s: &mut IpState, idx: usize) {
    let c = &*s.tcp_conns.ptr(idx);
    let (state, iss) = (c.state, c.iss);
    let mut si = 0;
    while si < MAX_TCP_SHADOWS {
        let a = &mut s.cont.shadows[si].activated;
        if a.live != 0 && a.conn_idx as usize == idx && a.iss == iss {
            a.given_up = state as u8 + 1;
            return;
        }
        si += 1;
    }
}

/// Connection slot `idx` is being released: forget any mirror or shadow
/// reservation on it.
pub(super) fn on_conn_released(s: &mut IpState, idx: usize) {
    let mut i = 0;
    while i < MAX_TCP_SHADOWS {
        if s.cont.mirrors[i].in_use != 0 && s.cont.mirrors[i].conn_idx as usize == idx {
            s.cont.mirrors[i].clear();
        }
        if s.cont.shadows[i].in_use != 0 && s.cont.shadows[i].conn_idx as usize == idx {
            s.cont.shadows[i].conn_idx = u32::MAX;
        }
        i += 1;
    }
}

/// Whether the mirror has nothing in flight for its connection.
unsafe fn mirror_drained(s: &IpState, mi: usize) -> bool {
    let m = &s.cont.mirrors[mi];
    let idx = m.conn_idx as usize;
    let c = &*s.tcp_conns.ptr(idx);
    tcp::staged(c) == 0
        && !c.fin_pending
        && s.pending_tx_len == 0
        && m.gate_kind == GATE_NONE
        && m.recv_pending == 0
}

// ── Command service ───────────────────────────────────────────────

/// Read and answer continuity commands, bounded per step.
pub(super) unsafe fn service(s: &mut IpState) {
    if s.cont.in_chan < 0 {
        return;
    }
    let sys = &*s.syscalls;
    let ready = (sys.channel_poll)(s.cont.in_chan, POLL_IN);
    if ready <= 0 || (ready as u32 & POLL_IN) == 0 {
        return;
    }
    let mut frame = [0u8; NET_FRAME_HDR + sc::DELTA_APPLY_HEADER_LEN + sc::CHECKPOINT_CHUNK_MAX];
    let mut count = 0;
    while count < MAX_TCP_SHADOWS * 4 {
        if !flush_reply(s) {
            return;
        }
        let (msg_type, plen) = net_read_frame(sys, s.cont.in_chan, frame.as_mut_ptr(), frame.len());
        if msg_type == 0 {
            break;
        }
        let buf = &frame[NET_FRAME_HDR..];
        if plen < sc::FLOW_HEADER_LEN {
            count += 1;
            continue;
        }
        let mut flow = [0u8; 16];
        flow.copy_from_slice(&buf[..16]);
        let epoch = le::read_u32(buf, 16);
        let p = &buf[..plen];
        match msg_type {
            sc::CMD_SC_PAIR_PREPARE if plen >= sc::PAIR_PREPARE_PAYLOAD_LEN => {
                cmd_pair_prepare(s, &flow, epoch, p);
            }
            sc::CMD_SC_CHECKPOINT_BEGIN if plen >= sc::CHECKPOINT_BEGIN_PAYLOAD_LEN => {
                cmd_checkpoint_begin(s, &flow, epoch, p);
            }
            sc::CMD_SC_CHECKPOINT_NEXT if plen >= sc::CHECKPOINT_NEXT_HEADER_LEN => {
                cmd_checkpoint_next(s, &flow, epoch, p);
            }
            sc::CMD_SC_CHECKPOINT_COMMIT if plen >= sc::CHECKPOINT_COMMIT_PAYLOAD_LEN => {
                cmd_checkpoint_commit(s, &flow, epoch, p);
            }
            sc::CMD_SC_DELTA_APPLY if plen >= sc::DELTA_APPLY_HEADER_LEN => {
                cmd_delta_apply(s, &flow, epoch, p);
            }
            sc::CMD_SC_DELTA_ACK if plen >= sc::DELTA_ACK_PAYLOAD_LEN => {
                cmd_delta_ack(s, &flow, epoch, p);
            }
            sc::CMD_SC_QUIESCE_BEGIN if plen >= sc::QUIESCE_BEGIN_PAYLOAD_LEN => {
                cmd_quiesce_begin(s, &flow, epoch, p);
            }
            sc::CMD_SC_QUIESCE_STATUS => cmd_quiesce_status(s, &flow, epoch),
            sc::CMD_SC_CUT_EXPORT => cmd_cut_export(s, &flow, epoch),
            sc::CMD_SC_CUT_IMPORT if plen >= sc::CUT_IMPORT_PAYLOAD_LEN => {
                cmd_cut_import(s, &flow, epoch, p);
            }
            sc::CMD_SC_EMISSION_ARM => cmd_emission_arm(s, &flow, epoch),
            sc::CMD_SC_ACTIVATE if plen >= sc::ACTIVATE_PAYLOAD_LEN => {
                cmd_activate(s, &flow, epoch, p);
            }
            sc::CMD_SC_RETIRE => cmd_retire(s, &flow, epoch),
            sc::CMD_SC_ABORT if plen >= sc::ABORT_PAYLOAD_LEN => cmd_abort(s, &flow, epoch, p),
            CMD_TOMBSTONE if plen >= TOMBSTONE_PAYLOAD_LEN => cmd_tombstone(s, &flow, epoch, p),
            sc::MSG_SC_CONTINUITY if plen >= sc::CONTINUITY_HEADER_LEN => {
                // A relayed standby reply: the exporter learns its
                // checkpoint is held.
                if p[20] == sc::CR_CHECKPOINT_COMMITTED && p[21] == sc::STATUS_OK {
                    if let Some(mi) = find_mirror(s, &flow) {
                        if s.cont.mirrors[mi].epoch == epoch {
                            s.cont.mirrors[mi].live = 1;
                            resume_after_commit(s, mi);
                        }
                    }
                }
            }
            _ => {}
        }
        count += 1;
    }
}

/// Under the strict profile a committed checkpoint ends a quiesce: the
/// horizons hold the standby exact from here, so the window reopens (and
/// the peer is told at once rather than by its persist timer).
unsafe fn resume_after_commit(s: &mut IpState, mi: usize) {
    let m = &mut s.cont.mirrors[mi];
    if m.profile != sc::PROFILE_CRASH_CONTINUOUS || m.quiescing == 0 {
        return;
    }
    m.quiescing = 0;
    m.quiesce_deadline_ms = 0;
    let idx = m.conn_idx as usize;
    if idx < s.tcp_conns.len() {
        update_rcv_wnd(s, idx);
        send_tcp_control(s, idx, tcp::ACK, false);
    }
}

/// Per-step continuation: pending reply, an export in progress, pending
/// receive deltas, quiesce deadlines.
/// What the mirrors' per-step service waits for: `true` while an export
/// is under way (it goes a slice a step); each quiesce deadline still to
/// answer (`dev_millis`, low 32 bits) is handed to `until`.
pub(super) fn next_wake(s: &IpState, mut until: impl FnMut(u32)) -> bool {
    if s.cont.out_chan < 0 {
        return false;
    }
    let mut more = false;
    for m in s.cont.mirrors.iter() {
        if m.in_use == 0 {
            continue;
        }
        more |= m.export_active != 0;
        if m.quiescing != 0 && m.quiesce_deadline_ms != 0 {
            until(m.quiesce_deadline_ms);
        }
    }
    more
}

pub(super) unsafe fn step(s: &mut IpState) {
    if s.cont.out_chan < 0 {
        return;
    }
    let _ = flush_reply(s);
    let mut mi = 0;
    while mi < MAX_TCP_SHADOWS {
        if s.cont.mirrors[mi].in_use != 0 {
            if s.cont.mirrors[mi].export_active != 0 {
                continue_export(s, mi);
            }
            if s.cont.mirrors[mi].recv_pending != 0 {
                flush_recv_delta(s, mi);
            }
            let conn = s.cont.mirrors[mi].conn_idx as usize;
            if s.cont.mirrors[mi].live != 0
                && conn < s.tcp_conns.len()
                && (*s.tcp_conns.ptr(conn)).is_active()
            {
                if s.cont.mirrors[mi].acked_owed != 0 {
                    on_acked(s, conn);
                }
                if s.cont.mirrors[mi].state_owed != 0 {
                    on_state(s, conn);
                }
            }
            if s.cont.mirrors[mi].quiescing != 0 {
                let now = dev_millis(&*s.syscalls) as u32;
                let deadline = s.cont.mirrors[mi].quiesce_deadline_ms;
                if deadline != 0
                    && now.wrapping_sub(deadline) < 0x8000_0000
                    && !mirror_drained(s, mi)
                {
                    // Past the deadline and still not drained: the cut
                    // cannot be exact, so the coordinator is told.
                    let (flow, epoch) = (s.cont.mirrors[mi].flow_id, s.cont.mirrors[mi].epoch);
                    if s.cont.reply_len == 0 {
                        reply(
                            s,
                            &flow,
                            epoch,
                            sc::CR_QUIESCED,
                            sc::STATUS_NOT_READY,
                            &[0, 0, 0, 0, 0, 0, 0, 0, 0],
                        );
                        s.cont.mirrors[mi].quiesce_deadline_ms = 0;
                    }
                }
            }
        }
        mi += 1;
    }
}

unsafe fn cmd_pair_prepare(s: &mut IpState, flow: &[u8; 16], epoch: u32, p: &[u8]) {
    let transport = p[20];
    let profile = p[21];
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&p[22..54]);
    if transport != sc::CT_TCP || digest != codec_digest() {
        reply(
            s,
            flow,
            epoch,
            sc::CR_PAIR_PREPARED,
            sc::STATUS_CORRUPT,
            &[transport, profile, 0, 0],
        );
        return;
    }
    if profile != sc::PROFILE_PLANNED && profile != sc::PROFILE_CRASH_CONTINUOUS {
        reply(
            s,
            flow,
            epoch,
            sc::CR_PAIR_PREPARED,
            sc::STATUS_CORRUPT,
            &[transport, profile, 0, 0],
        );
        return;
    }
    // A flow this module owns live prepares to export; any other prepares
    // a shadow to import.
    if let Some(idx) = conn_of_flow(s, flow) {
        if !node_conn(s, idx) {
            reply(
                s,
                flow,
                epoch,
                sc::CR_PAIR_PREPARED,
                sc::STATUS_UNSUPPORTED,
                &[transport, profile, 0, 0],
            );
            return;
        }
        if let Some(mi) = find_mirror(s, flow) {
            let m = &s.cont.mirrors[mi];
            if m.epoch > epoch {
                reply(
                    s,
                    flow,
                    epoch,
                    sc::CR_PAIR_PREPARED,
                    sc::STATUS_STALE_EPOCH,
                    &[transport, profile, 0, 0],
                );
                return;
            }
            // Idempotent re-prepare.
            let slot = (mi as u16).to_le_bytes();
            let conn = (idx as u16).to_le_bytes();
            reply(
                s,
                flow,
                epoch,
                sc::CR_PAIR_PREPARED,
                sc::STATUS_OK,
                &[transport, profile, slot[0], slot[1], conn[0], conn[1]],
            );
            return;
        }
        let Some(mi) = free_mirror(s) else {
            reply(
                s,
                flow,
                epoch,
                sc::CR_PAIR_PREPARED,
                sc::STATUS_NO_CAPACITY,
                &[transport, profile, 0, 0],
            );
            return;
        };
        let state = (*s.tcp_conns.ptr(idx)).state;
        if !state_exportable(state) {
            reply(
                s,
                flow,
                epoch,
                sc::CR_ABORTED,
                sc::STATUS_NOT_READY,
                &[sc::ABORT_UNSUPPORTED_STATE],
            );
            return;
        }
        let rcv_nxt = (*s.tcp_conns.ptr(idx)).rcv_nxt;
        s.cont.mirrors[mi].clear();
        let m = &mut s.cont.mirrors[mi];
        m.in_use = 1;
        m.profile = profile;
        m.flow_id = *flow;
        m.epoch = epoch;
        m.conn_idx = idx as u32;
        m.recv_horizon = rcv_nxt;
        let slot = (mi as u16).to_le_bytes();
        let conn = (idx as u16).to_le_bytes();
        reply(
            s,
            flow,
            epoch,
            sc::CR_PAIR_PREPARED,
            sc::STATUS_OK,
            &[transport, profile, slot[0], slot[1], conn[0], conn[1]],
        );
        return;
    }
    if flow_on_workload_address(s, flow) {
        reply(
            s,
            flow,
            epoch,
            sc::CR_PAIR_PREPARED,
            sc::STATUS_UNSUPPORTED,
            &[transport, profile, 0, 0],
        );
        return;
    }
    if let Some(si) = find_shadow(s, flow) {
        let sh = &s.cont.shadows[si];
        if sh.epoch > epoch {
            reply(
                s,
                flow,
                epoch,
                sc::CR_PAIR_PREPARED,
                sc::STATUS_STALE_EPOCH,
                &[transport, profile, 0, 0],
            );
            return;
        }
        let slot = (si as u16).to_le_bytes();
        reply(
            s,
            flow,
            epoch,
            sc::CR_PAIR_PREPARED,
            sc::STATUS_OK,
            &[transport, profile, slot[0], slot[1]],
        );
        return;
    }
    let Some(si) = free_shadow(s) else {
        reply(
            s,
            flow,
            epoch,
            sc::CR_PAIR_PREPARED,
            sc::STATUS_NO_CAPACITY,
            &[transport, profile, 0, 0],
        );
        return;
    };
    // Reserve the connection slot now, so activation cannot fail for
    // want of one.
    let Some(idx) = alloc_free_slot(s) else {
        reply(
            s,
            flow,
            epoch,
            sc::CR_PAIR_PREPARED,
            sc::STATUS_NO_CAPACITY,
            &[transport, profile, 0, 0],
        );
        return;
    };
    (*s.tcp_conns.ptr_mut(idx)).pending_close_notify = NOTIFY_SHADOW_RESERVED;
    sb_release(&mut s.send_pool, &mut s.cont.shadows[si].conn);
    s.cont.shadows[si].clear();
    let sh = &mut s.cont.shadows[si];
    sh.in_use = 1;
    sh.phase = SH_PREPARED;
    sh.profile = profile;
    sh.flow_id = *flow;
    sh.epoch = epoch;
    sh.conn_idx = idx as u32;
    let slot = (si as u16).to_le_bytes();
    reply(
        s,
        flow,
        epoch,
        sc::CR_PAIR_PREPARED,
        sc::STATUS_OK,
        &[transport, profile, slot[0], slot[1]],
    );
}

/// The shadow for a flow at `epoch`, or the refusal to answer with.
fn shadow_for(s: &IpState, flow: &[u8; 16], epoch: u32) -> Result<usize, u8> {
    let si = find_shadow(s, flow).ok_or(sc::STATUS_UNKNOWN_SESSION)?;
    let sh = &s.cont.shadows[si];
    if epoch < sh.epoch {
        return Err(sc::STATUS_STALE_EPOCH);
    }
    if epoch > sh.epoch {
        return Err(sc::STATUS_STALE_EPOCH);
    }
    Ok(si)
}

fn mirror_for(s: &IpState, flow: &[u8; 16], epoch: u32) -> Result<usize, u8> {
    let mi = find_mirror(s, flow).ok_or(sc::STATUS_UNKNOWN_SESSION)?;
    if epoch != s.cont.mirrors[mi].epoch {
        return Err(sc::STATUS_STALE_EPOCH);
    }
    Ok(mi)
}

unsafe fn discard_shadow(s: &mut IpState, si: usize) {
    sb_release(&mut s.send_pool, &mut s.cont.shadows[si].conn);
    let idx = s.cont.shadows[si].conn_idx;
    if (idx as usize) < s.tcp_conns.len() {
        let c = &mut *s.tcp_conns.ptr_mut(idx as usize);
        if c.pending_close_notify == NOTIFY_SHADOW_RESERVED {
            c.pending_close_notify = NOTIFY_NONE;
        }
    }
    s.cont.shadows[si].clear();
}

unsafe fn cmd_checkpoint_begin(s: &mut IpState, flow: &[u8; 16], epoch: u32, p: &[u8]) {
    let gen = le::read_u32(p, 20);
    let total = le::read_u32(p, 24);
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&p[28..60]);
    let body_gen = gen.to_le_bytes();
    let si = match shadow_for(s, flow, epoch) {
        Ok(si) => si,
        Err(st) => {
            reply(
                s,
                flow,
                epoch,
                sc::CR_CHECKPOINT_ACK,
                st,
                &[
                    body_gen[0],
                    body_gen[1],
                    body_gen[2],
                    body_gen[3],
                    0,
                    0,
                    0,
                    0,
                ],
            );
            return;
        }
    };
    let sh = &mut s.cont.shadows[si];
    if sh.phase >= SH_COMMITTED && gen <= sh.ckpt_gen {
        // Already held: idempotent.
        let off = sh.record_len.to_le_bytes();
        reply(
            s,
            flow,
            epoch,
            sc::CR_CHECKPOINT_ACK,
            sc::STATUS_OK,
            &[
                body_gen[0],
                body_gen[1],
                body_gen[2],
                body_gen[3],
                off[0],
                off[1],
                off[2],
                off[3],
            ],
        );
        return;
    }
    if sh.phase == SH_RECEIVING && gen < sh.ckpt_gen {
        reply(
            s,
            flow,
            epoch,
            sc::CR_CHECKPOINT_ACK,
            sc::STATUS_STALE_EPOCH,
            &[
                body_gen[0],
                body_gen[1],
                body_gen[2],
                body_gen[3],
                0,
                0,
                0,
                0,
            ],
        );
        return;
    }
    if total as usize > TCP_RECORD_MAX || total < REC_FIXED_LEN as u32 {
        reply(
            s,
            flow,
            epoch,
            sc::CR_CHECKPOINT_ACK,
            sc::STATUS_NO_CAPACITY,
            &[
                body_gen[0],
                body_gen[1],
                body_gen[2],
                body_gen[3],
                0,
                0,
                0,
                0,
            ],
        );
        return;
    }
    sh.import.reset();
    let st = sh.import.begin(total, TCP_RECORD_MAX as u32);
    if st != HANDOFF_OK {
        reply(
            s,
            flow,
            epoch,
            sc::CR_CHECKPOINT_ACK,
            st,
            &[
                body_gen[0],
                body_gen[1],
                body_gen[2],
                body_gen[3],
                0,
                0,
                0,
                0,
            ],
        );
        return;
    }
    sh.phase = SH_RECEIVING;
    sh.ckpt_gen = gen;
    sh.record_len = total;
    sh.record_digest = digest;
    sh.delta_no = 0;
    sh.last_delta_digest = [0; 32];
    reply(
        s,
        flow,
        epoch,
        sc::CR_CHECKPOINT_ACK,
        sc::STATUS_OK,
        &[
            body_gen[0],
            body_gen[1],
            body_gen[2],
            body_gen[3],
            0,
            0,
            0,
            0,
        ],
    );
}

unsafe fn cmd_checkpoint_next(s: &mut IpState, flow: &[u8; 16], epoch: u32, p: &[u8]) {
    let gen = le::read_u32(p, 20);
    let off = le::read_u32(p, 24);
    let data = &p[sc::CHECKPOINT_NEXT_HEADER_LEN..];
    let bg = gen.to_le_bytes();
    let si = match shadow_for(s, flow, epoch) {
        Ok(si) => si,
        Err(st) => {
            reply(
                s,
                flow,
                epoch,
                sc::CR_CHECKPOINT_ACK,
                st,
                &[bg[0], bg[1], bg[2], bg[3], 0, 0, 0, 0],
            );
            return;
        }
    };
    let sh = &mut s.cont.shadows[si];
    if sh.phase != SH_RECEIVING || gen != sh.ckpt_gen {
        reply(
            s,
            flow,
            epoch,
            sc::CR_CHECKPOINT_ACK,
            sc::STATUS_NOT_READY,
            &[bg[0], bg[1], bg[2], bg[3], 0, 0, 0, 0],
        );
        return;
    }
    // A retried chunk (offset already covered, same bytes) is accepted.
    if off < sh.import.received() {
        let end = off as usize + data.len();
        if end <= sh.import.received() as usize && sh.record[off as usize..end] == *data {
            let r = sh.import.received().to_le_bytes();
            reply(
                s,
                flow,
                epoch,
                sc::CR_CHECKPOINT_ACK,
                sc::STATUS_OK,
                &[bg[0], bg[1], bg[2], bg[3], r[0], r[1], r[2], r[3]],
            );
            return;
        }
    }
    let st = sh.import.chunk(off, data, &mut sh.record);
    if st != HANDOFF_OK {
        reply(
            s,
            flow,
            epoch,
            sc::CR_CHECKPOINT_ACK,
            sc::STATUS_CORRUPT,
            &[bg[0], bg[1], bg[2], bg[3], 0, 0, 0, 0],
        );
        discard_shadow_to_prepared(s, si);
        return;
    }
    let r = sh.import.received().to_le_bytes();
    reply(
        s,
        flow,
        epoch,
        sc::CR_CHECKPOINT_ACK,
        sc::STATUS_OK,
        &[bg[0], bg[1], bg[2], bg[3], r[0], r[1], r[2], r[3]],
    );
}

/// A failed transfer returns the shadow to PREPARED with its slot kept.
fn discard_shadow_to_prepared(s: &mut IpState, si: usize) {
    let sh = &mut s.cont.shadows[si];
    sh.phase = SH_PREPARED;
    sh.import.reset();
    sh.record_len = 0;
    sh.delta_no = 0;
}

unsafe fn cmd_checkpoint_commit(s: &mut IpState, flow: &[u8; 16], epoch: u32, p: &[u8]) {
    let gen = le::read_u32(p, 20);
    let crc = le::read_u32(p, 24);
    let bg = gen.to_le_bytes();
    let si = match shadow_for(s, flow, epoch) {
        Ok(si) => si,
        Err(st) => {
            reply(
                s,
                flow,
                epoch,
                sc::CR_CHECKPOINT_COMMITTED,
                st,
                &[bg[0], bg[1], bg[2], bg[3]],
            );
            return;
        }
    };
    {
        let sh = &s.cont.shadows[si];
        if sh.phase >= SH_COMMITTED && gen == sh.ckpt_gen {
            let mut body = [0u8; 36];
            body[..4].copy_from_slice(&bg);
            body[4..].copy_from_slice(&sh.record_digest);
            reply(
                s,
                flow,
                epoch,
                sc::CR_CHECKPOINT_COMMITTED,
                sc::STATUS_OK,
                &body,
            );
            return;
        }
        if sh.phase != SH_RECEIVING || gen != sh.ckpt_gen {
            reply(
                s,
                flow,
                epoch,
                sc::CR_CHECKPOINT_COMMITTED,
                sc::STATUS_NOT_READY,
                &[bg[0], bg[1], bg[2], bg[3]],
            );
            return;
        }
    }
    let ok = {
        let sh = &mut s.cont.shadows[si];
        let st = sh.import.end(crc);
        let len = sh.record_len as usize;
        st == HANDOFF_OK && sha256(&sh.record[..len]) == sh.record_digest
    };
    if !ok {
        reply(
            s,
            flow,
            epoch,
            sc::CR_CHECKPOINT_COMMITTED,
            sc::STATUS_CORRUPT,
            &[bg[0], bg[1], bg[2], bg[3]],
        );
        discard_shadow_to_prepared(s, si);
        return;
    }
    let mut conn = tcp::TcpConn::new();
    let decoded = {
        let sh = &s.cont.shadows[si];
        let len = sh.record_len as usize;
        // SAFETY: the record is this shadow's, untouched while it decodes
        // (decoding only reads the tables and may make a peer entry).
        let rec = core::slice::from_raw_parts(sh.record.as_ptr(), len);
        decode_record(s, flow, rec, &mut conn)
    };
    match decoded {
        Ok(()) => {
            // The tuple must not already be live here.
            let live = find_conn_indexed(
                s,
                conn.remote_ip,
                conn.remote_port,
                conn.local_port,
                conn.local_slot,
            );
            if live.is_some() {
                sb_release(&mut s.send_pool, &mut conn);
                reply(
                    s,
                    flow,
                    epoch,
                    sc::CR_CHECKPOINT_COMMITTED,
                    sc::STATUS_NOT_READY,
                    &[bg[0], bg[1], bg[2], bg[3]],
                );
                discard_shadow_to_prepared(s, si);
                return;
            }
            sb_release(&mut s.send_pool, &mut s.cont.shadows[si].conn);
            let sh = &mut s.cont.shadows[si];
            sh.conn = conn;
            sh.phase = SH_COMMITTED;
            let mut body = [0u8; 36];
            body[..4].copy_from_slice(&bg);
            body[4..].copy_from_slice(&sh.record_digest);
            s.cont.stats.checkpoints_in = s.cont.stats.checkpoints_in.wrapping_add(1);
            reply(
                s,
                flow,
                epoch,
                sc::CR_CHECKPOINT_COMMITTED,
                sc::STATUS_OK,
                &body,
            );
        }
        Err(st) => {
            reply(
                s,
                flow,
                epoch,
                sc::CR_CHECKPOINT_COMMITTED,
                st,
                &[bg[0], bg[1], bg[2], bg[3]],
            );
            discard_shadow_to_prepared(s, si);
        }
    }
}

unsafe fn cmd_delta_apply(s: &mut IpState, flow: &[u8; 16], epoch: u32, p: &[u8]) {
    let gen = le::read_u32(p, 20);
    let no = le::read_u32(p, 24);
    let mut prev = [0u8; 32];
    prev.copy_from_slice(&p[28..60]);
    let kind = p[60];
    let body = &p[sc::DELTA_APPLY_HEADER_LEN..];
    let mut ack = [0u8; 8];
    ack[..4].copy_from_slice(&gen.to_le_bytes());
    ack[4..].copy_from_slice(&no.to_le_bytes());
    let si = match shadow_for(s, flow, epoch) {
        Ok(si) => si,
        Err(st) => {
            reply(s, flow, epoch, sc::CR_DELTA_APPLIED, st, &ack);
            return;
        }
    };
    let digest = sha256(p);
    {
        let sh = &s.cont.shadows[si];
        if sh.phase < SH_COMMITTED || gen != sh.ckpt_gen {
            reply(
                s,
                flow,
                epoch,
                sc::CR_DELTA_APPLIED,
                sc::STATUS_NOT_READY,
                &ack,
            );
            return;
        }
        if no == sh.delta_no && no != 0 {
            // A retry of the delta just applied is idempotent only if it
            // is the same delta.
            let st = if digest == sh.last_delta_digest {
                sc::STATUS_OK
            } else {
                sc::STATUS_CORRUPT
            };
            reply(s, flow, epoch, sc::CR_DELTA_APPLIED, st, &ack);
            return;
        }
        if no != sh.delta_no.wrapping_add(1) || prev != sh.last_delta_digest {
            reply(
                s,
                flow,
                epoch,
                sc::CR_DELTA_APPLIED,
                sc::STATUS_CORRUPT,
                &ack,
            );
            return;
        }
    }
    if kind == sc::DELTA_TCP_RESET || kind == sc::DELTA_TCP_CLOSED {
        // The connection ended at the primary: there is nothing left to
        // import. The shadow goes, its slot with it, and the flow's
        // tombstone stays, so a late segment of it is dropped here, never
        // answered.
        if kind == sc::DELTA_TCP_RESET && (body.len() != 9 || !matches!(body[0], 1 | 2)) {
            reply(
                s,
                flow,
                epoch,
                sc::CR_DELTA_APPLIED,
                sc::STATUS_CORRUPT,
                &ack,
            );
            return;
        }
        discard_shadow(s, si);
        tomb_install(s, flow);
        s.cont.stats.deltas_in = s.cont.stats.deltas_in.wrapping_add(1);
        reply(s, flow, epoch, sc::CR_DELTA_APPLIED, sc::STATUS_OK, &ack);
        return;
    }
    let applied = {
        let sys = &*s.syscalls;
        let sh = &mut s.cont.shadows[si];
        apply_delta(&mut s.send_pool, sys, &mut sh.conn, kind, body) && validate(&sh.conn).is_ok()
    };
    if !applied {
        // The shadow no longer describes a connection this side would
        // run: it waits for a fresh checkpoint.
        reply(
            s,
            flow,
            epoch,
            sc::CR_DELTA_APPLIED,
            sc::STATUS_CORRUPT,
            &ack,
        );
        discard_shadow_to_prepared(s, si);
        return;
    }
    let sh = &mut s.cont.shadows[si];
    sh.delta_no = no;
    sh.last_delta_digest = digest;
    s.cont.stats.deltas_in = s.cont.stats.deltas_in.wrapping_add(1);
    reply(s, flow, epoch, sc::CR_DELTA_APPLIED, sc::STATUS_OK, &ack);
}

unsafe fn apply_delta(
    pool: &mut send_pool::SendPool,
    sys: &SyscallTable,
    c: &mut tcp::TcpConn,
    kind: u8,
    body: &[u8],
) -> bool {
    match kind {
        sc::DELTA_TCP_SEND if body.len() >= SEND_DELTA_HEAD => {
            let seq = le::read_u32(body, 0);
            let len = u32::from(le::read_u16(body, 4));
            let fin = body[6] != 0;
            if seq != c.snd_nxt
                || seq
                    .wrapping_add(len)
                    .wrapping_add(fin as u32)
                    .wrapping_sub(c.snd_una)
                    > FLIGHT_MAX
            {
                return false;
            }
            // The segment's bytes, kept where this side keeps them.
            let bytes = &body[SEND_DELTA_HEAD..];
            if !bytes.is_empty()
                && (bytes.len() as u32 != len
                    || c.flags & net_flag::RETX != 0
                    || !sb_hold(pool, sys, c)
                    || sb_append(pool, c, bytes) != bytes.len())
            {
                return false;
            }
            c.snd_nxt = seq.wrapping_add(len).wrapping_add(fin as u32);
            if fin {
                c.state = match c.state {
                    tcp::TcpState::Established => tcp::TcpState::FinWait1,
                    tcp::TcpState::CloseWait => tcp::TcpState::LastAck,
                    st => st,
                };
            }
            true
        }
        sc::DELTA_TCP_RECV if body.len() >= 11 => {
            let seq = le::read_u32(body, 0);
            let after = le::read_u32(body, 6);
            let fin = body[10] != 0;
            if seq != c.rcv_nxt || !tcp::seq_leq(seq, after) {
                return false;
            }
            c.rcv_nxt = after;
            if fin && c.state == tcp::TcpState::Established {
                c.state = tcp::TcpState::CloseWait;
            }
            // Bytes the primary delivered are behind the receive position;
            // any buffered range now covered is dropped.
            let mut i = 0;
            while i < tcp::REORDER_SLOTS {
                if c.reorder_slots[i].valid && !tcp::seq_lt(c.rcv_nxt, c.reorder_slots[i].seq) {
                    c.reorder_slots[i].len = 0;
                    c.reorder_slots[i].valid = false;
                }
                i += 1;
            }
            true
        }
        sc::DELTA_TCP_ACKED if body.len() >= 10 => {
            let una = le::read_u32(body, 0);
            if !tcp::seq_leq(c.snd_una, una) || !tcp::seq_leq(una, c.snd_nxt) {
                return false;
            }
            c.snd_una = una;
            c.snd_wnd = le::read_u16(body, 4);
            c.cwnd = le::read_u16(body, 6);
            c.ssthresh = le::read_u16(body, 8);
            sb_trim(pool, c, una);
            true
        }
        sc::DELTA_TCP_TIMERS if body.len() >= TIMERS_DELTA_LEN => {
            let Some(st) = state_of_code(body[0]) else {
                return false;
            };
            c.state = st;
            c.rto = le::read_u16(body, 1);
            c.srtt = le::read_u16(body, 3);
            c.rttvar = le::read_u16(body, 5);
            c.cwnd = le::read_u16(body, 7);
            c.ssthresh = le::read_u16(body, 9);
            // The remainders, as the record holds them until activation
            // (`decode_record`): the timer the state runs, in ticks.
            let ms = |k: usize| le::read_u32(body, 11 + 4 * k);
            let ticks =
                |v: u32| v.div_ceil(tcp::RTO_GRANULARITY_MS).min(u32::from(u16::MAX)) as u16;
            c.retransmit_timer = if matches!(
                st,
                tcp::TcpState::Closing | tcp::TcpState::LastAck | tcp::TcpState::FinWait2
            ) {
                ticks(ms(4))
            } else {
                ticks(ms(0))
            };
            c.idle_timer = ticks(ms(2));
            c.closewait_timer = ticks(ms(3));
            c.timewait_timer = ticks(ms(5));
            true
        }
        _ => false,
    }
}

unsafe fn cmd_delta_ack(s: &mut IpState, flow: &[u8; 16], epoch: u32, p: &[u8]) {
    let gen = le::read_u32(p, 20);
    let no = le::read_u32(p, 24);
    let Ok(mi) = mirror_for(s, flow, epoch) else {
        return;
    };
    if s.cont.mirrors[mi].ckpt_gen != gen {
        return;
    }
    let mut ack_moved = false;
    let idx;
    {
        let m = &mut s.cont.mirrors[mi];
        idx = m.conn_idx as usize;
        if m.gate_kind != GATE_NONE && m.gate_delta != 0 && no >= m.gate_delta {
            m.gate_open = 1;
        }
        // Cumulative: every receive delta at or below `no` is confirmed.
        let mut kept = 0usize;
        let mut i = 0;
        while i < m.recv_ring_len as usize {
            let [d, after] = m.recv_ring[i];
            if d <= no {
                m.recv_horizon = after;
                ack_moved = true;
            } else {
                m.recv_ring[kept] = [d, after];
                kept += 1;
            }
            i += 1;
        }
        m.recv_ring_len = kept as u8;
    }
    if ack_moved && idx < s.tcp_conns.len() && (*s.tcp_conns.ptr(idx)).is_active() {
        // The horizon moved: show the peer the acknowledgement it earns.
        send_tcp_control(s, idx, tcp::ACK, false);
    }
    if s.cont.mirrors[mi].recv_pending != 0 {
        flush_recv_delta(s, mi);
    }
}

unsafe fn cmd_quiesce_begin(s: &mut IpState, flow: &[u8; 16], epoch: u32, p: &[u8]) {
    let deadline = le::read_u32(p, 20);
    let mi = match mirror_for(s, flow, epoch) {
        Ok(mi) => mi,
        Err(st) => {
            reply(s, flow, epoch, sc::CR_QUIESCED, st, &[0; 9]);
            return;
        }
    };
    let idx = s.cont.mirrors[mi].conn_idx as usize;
    let now = dev_millis(&*s.syscalls) as u32;
    let m = &mut s.cont.mirrors[mi];
    m.quiescing = 1;
    m.quiesce_deadline_ms = now.wrapping_add(deadline).max(1);
    // Close the receive window so the peer stops sending into the cut.
    (*s.tcp_conns.ptr_mut(idx)).rcv_wnd = 0;
    send_tcp_control(s, idx, tcp::ACK, false);
    quiesce_reply(s, mi);
}

unsafe fn quiesce_reply(s: &mut IpState, mi: usize) {
    let (flow, epoch) = (s.cont.mirrors[mi].flow_id, s.cont.mirrors[mi].epoch);
    let drained = mirror_drained(s, mi);
    let idx = s.cont.mirrors[mi].conn_idx as usize;
    let c = &*s.tcp_conns.ptr(idx);
    let pending_out = c.snd_nxt.wrapping_sub(c.snd_una);
    let pending_in = tcp::staged(c);
    let mut body = [0u8; 9];
    body[0] = drained as u8;
    body[1..5].copy_from_slice(&pending_out.to_le_bytes());
    body[5..9].copy_from_slice(&pending_in.to_le_bytes());
    reply(s, &flow, epoch, sc::CR_QUIESCED, sc::STATUS_OK, &body);
}

unsafe fn cmd_quiesce_status(s: &mut IpState, flow: &[u8; 16], epoch: u32) {
    match mirror_for(s, flow, epoch) {
        Ok(mi) => quiesce_reply(s, mi),
        Err(st) => reply(s, flow, epoch, sc::CR_QUIESCED, st, &[0; 9]),
    }
}

unsafe fn cmd_cut_export(s: &mut IpState, flow: &[u8; 16], epoch: u32) {
    let mi = match mirror_for(s, flow, epoch) {
        Ok(mi) => mi,
        Err(st) => {
            reply(s, flow, epoch, sc::CR_CUT, st, &[0; 4]);
            return;
        }
    };
    let idx = s.cont.mirrors[mi].conn_idx as usize;
    if !node_conn(s, idx) {
        reply(s, flow, epoch, sc::CR_CUT, sc::STATUS_UNSUPPORTED, &[0; 4]);
        return;
    }
    let state = (*s.tcp_conns.ptr(idx)).state;
    if !state_exportable(state) {
        reply(
            s,
            flow,
            epoch,
            sc::CR_ABORTED,
            sc::STATUS_NOT_READY,
            &[sc::ABORT_UNSUPPORTED_STATE],
        );
        return;
    }
    if s.cont.mirrors[mi].export_active != 0 {
        // Still emitting the previous cut.
        reply(s, flow, epoch, sc::CR_CUT, sc::STATUS_NOT_READY, &[0; 4]);
        return;
    }
    if unacked_kept(s, idx) as usize > REC_SEND_MAX {
        // More in flight than a record carries: asked again once the peer
        // has acknowledged enough of it.
        reply(s, flow, epoch, sc::CR_CUT, sc::STATUS_NOT_READY, &[0; 4]);
        return;
    }
    // Encoded straight into the mirror's export buffer: a record is too
    // large for the stack.
    let out: *mut [u8; TCP_RECORD_MAX] = &raw mut s.cont.mirrors[mi].export_buf;
    let len = encode_record(s, idx, &mut *out);
    let digest = sha256(&s.cont.mirrors[mi].export_buf[..len]);
    let m = &mut s.cont.mirrors[mi];
    m.ckpt_gen = m.ckpt_gen.wrapping_add(1);
    m.delta_no = 0;
    m.prev_digest = [0; 32];
    m.live = 0;
    m.gate_kind = GATE_NONE;
    m.recv_ring_len = 0;
    m.recv_pending = 0;
    m.export_len = len as u32;
    m.export_off = 0;
    m.export_digest = digest;
    m.export_active = 1;
    m.recv_horizon = (*s.tcp_conns.ptr(idx)).rcv_nxt;
    // BEGIN goes out now; chunks and COMMIT follow as the channel admits.
    let (gen, flow_id) = (s.cont.mirrors[mi].ckpt_gen, s.cont.mirrors[mi].flow_id);
    let mut hdr = [0u8; sc::CHECKPOINT_BEGIN_PAYLOAD_LEN];
    let mut q = 0usize;
    put(&mut hdr, &mut q, &flow_id);
    put(&mut hdr, &mut q, &epoch.to_le_bytes());
    put(&mut hdr, &mut q, &gen.to_le_bytes());
    put(&mut hdr, &mut q, &(len as u32).to_le_bytes());
    put(&mut hdr, &mut q, &digest);
    if emit_frame(s, sc::CMD_SC_CHECKPOINT_BEGIN, &hdr) {
        s.cont.mirrors[mi].export_active = 2;
        continue_export(s, mi);
    }
}

/// Export phases: 1 = BEGIN owed, 2 = chunks in progress, 3 = COMMIT
/// owed, 4 = CUT manifest owed.
unsafe fn continue_export(s: &mut IpState, mi: usize) {
    let (flow, epoch, gen) = {
        let m = &s.cont.mirrors[mi];
        (m.flow_id, m.epoch, m.ckpt_gen)
    };
    if s.cont.mirrors[mi].export_active == 1 {
        let (len, digest) = (
            s.cont.mirrors[mi].export_len,
            s.cont.mirrors[mi].export_digest,
        );
        let mut hdr = [0u8; sc::CHECKPOINT_BEGIN_PAYLOAD_LEN];
        let mut q = 0usize;
        put(&mut hdr, &mut q, &flow);
        put(&mut hdr, &mut q, &epoch.to_le_bytes());
        put(&mut hdr, &mut q, &gen.to_le_bytes());
        put(&mut hdr, &mut q, &len.to_le_bytes());
        put(&mut hdr, &mut q, &digest);
        if !emit_frame(s, sc::CMD_SC_CHECKPOINT_BEGIN, &hdr) {
            return;
        }
        s.cont.mirrors[mi].export_active = 2;
    }
    if s.cont.mirrors[mi].export_active == 2 {
        loop {
            let (off, len) = (
                s.cont.mirrors[mi].export_off as usize,
                s.cont.mirrors[mi].export_len as usize,
            );
            if off >= len {
                s.cont.mirrors[mi].export_active = 3;
                break;
            }
            let n = (len - off).min(sc::CHECKPOINT_CHUNK_MAX);
            let mut frame = [0u8; sc::CHECKPOINT_NEXT_HEADER_LEN + sc::CHECKPOINT_CHUNK_MAX];
            let mut q = 0usize;
            put(&mut frame, &mut q, &flow);
            put(&mut frame, &mut q, &epoch.to_le_bytes());
            put(&mut frame, &mut q, &gen.to_le_bytes());
            put(&mut frame, &mut q, &(off as u32).to_le_bytes());
            let chunk = &s.cont.mirrors[mi].export_buf[off..off + n];
            frame[q..q + n].copy_from_slice(chunk);
            q += n;
            if !emit_frame(s, sc::CMD_SC_CHECKPOINT_NEXT, &frame[..q]) {
                return;
            }
            s.cont.mirrors[mi].export_off = (off + n) as u32;
        }
    }
    if s.cont.mirrors[mi].export_active == 3 {
        let len = s.cont.mirrors[mi].export_len as usize;
        let crc = crc32(&s.cont.mirrors[mi].export_buf[..len]);
        let mut frame = [0u8; sc::CHECKPOINT_COMMIT_PAYLOAD_LEN];
        let mut q = 0usize;
        put(&mut frame, &mut q, &flow);
        put(&mut frame, &mut q, &epoch.to_le_bytes());
        put(&mut frame, &mut q, &gen.to_le_bytes());
        put(&mut frame, &mut q, &crc.to_le_bytes());
        if !emit_frame(s, sc::CMD_SC_CHECKPOINT_COMMIT, &frame) {
            return;
        }
        s.cont.mirrors[mi].export_active = 4;
        s.cont.stats.checkpoints_out = s.cont.stats.checkpoints_out.wrapping_add(1);
    }
    if s.cont.mirrors[mi].export_active == 4 && s.cont.reply_len == 0 {
        let (len, digest) = (
            s.cont.mirrors[mi].export_len,
            s.cont.mirrors[mi].export_digest,
        );
        let mut body = [0u8; 4 + 4 + 32 + 1 + 2];
        body[..4].copy_from_slice(&gen.to_le_bytes());
        body[4..8].copy_from_slice(&len.to_le_bytes());
        body[8..40].copy_from_slice(&digest);
        body[40] = sc::CT_TCP;
        // No sealed object: TCP holds no secret.
        body[41] = 0;
        body[42] = 0;
        reply(s, &flow, epoch, sc::CR_CUT, sc::STATUS_OK, &body);
        s.cont.mirrors[mi].export_active = 0;
    }
}

unsafe fn cmd_cut_import(s: &mut IpState, flow: &[u8; 16], epoch: u32, p: &[u8]) {
    let gen = le::read_u32(p, 20);
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&p[24..56]);
    let si = match shadow_for(s, flow, epoch) {
        Ok(si) => si,
        Err(st) => {
            reply(s, flow, epoch, sc::CR_IMPORTED, st, &[0; 8]);
            return;
        }
    };
    let sh = &mut s.cont.shadows[si];
    let mut body = [0u8; 8];
    body[..4].copy_from_slice(&sh.ckpt_gen.to_le_bytes());
    body[4..].copy_from_slice(&sh.delta_no.to_le_bytes());
    if sh.phase < SH_COMMITTED {
        reply(s, flow, epoch, sc::CR_IMPORTED, sc::STATUS_NOT_READY, &body);
        return;
    }
    if gen != sh.ckpt_gen || digest != sh.record_digest {
        reply(s, flow, epoch, sc::CR_IMPORTED, sc::STATUS_CORRUPT, &body);
        return;
    }
    if sh.phase == SH_COMMITTED {
        sh.phase = SH_IMPORTED;
    }
    reply(s, flow, epoch, sc::CR_IMPORTED, sc::STATUS_OK, &body);
}

unsafe fn cmd_emission_arm(s: &mut IpState, flow: &[u8; 16], epoch: u32) {
    let si = match shadow_for(s, flow, epoch) {
        Ok(si) => si,
        Err(st) => {
            reply(s, flow, epoch, sc::CR_ARMED, st, &[0]);
            return;
        }
    };
    let now = dev_millis(&*s.syscalls) as u32;
    let (phase, conn_idx, local_slot) = {
        let sh = &s.cont.shadows[si];
        (sh.phase, sh.conn_idx as usize, sh.conn.local_slot)
    };
    if phase < SH_IMPORTED {
        reply(s, flow, epoch, sc::CR_ARMED, sc::STATUS_NOT_READY, &[0]);
        return;
    }
    if conn_idx >= s.tcp_conns.len() || !slot_is_reserved(s, conn_idx) {
        reply(s, flow, epoch, sc::CR_ARMED, sc::STATUS_NO_CAPACITY, &[0]);
        return;
    }
    // Route identity must still hold.
    if local_slot_for_dst(s, local_ip_for_slot(s, local_slot)).is_none() {
        reply(s, flow, epoch, sc::CR_ARMED, sc::STATUS_NOT_READY, &[0]);
        return;
    }
    // SAFETY: a bitwise copy of a plain record with no drop glue.
    let mut probe: tcp::TcpConn = core::ptr::read(&s.cont.shadows[si].conn);
    let expired = convert_timers(s, &mut probe, 0);
    let sh = &mut s.cont.shadows[si];
    sh.expired_timers = expired;
    sh.armed_ms = now;
    sh.phase = SH_ARMED;
    reply(s, flow, epoch, sc::CR_ARMED, sc::STATUS_OK, &[expired]);
}

unsafe fn cmd_activate(s: &mut IpState, flow: &[u8; 16], epoch_new: u32, p: &[u8]) {
    // The floor that follows the fence generation is a granted counter's;
    // a TCP sequence is not granted, so it is zero here and not read.
    let fence_gen = le::read_u32(p, 20);
    let Some(si) = find_shadow(s, flow) else {
        reply(
            s,
            flow,
            epoch_new,
            sc::CR_ACTIVATED,
            sc::STATUS_UNKNOWN_SESSION,
            &[0; 6],
        );
        return;
    };
    let (phase, epoch_old, idx) = {
        let sh = &s.cont.shadows[si];
        (sh.phase, sh.epoch, sh.conn_idx as usize)
    };
    if phase != SH_ARMED {
        reply(
            s,
            flow,
            epoch_new,
            sc::CR_ACTIVATED,
            sc::STATUS_NOT_READY,
            &[0; 6],
        );
        return;
    }
    if epoch_new <= epoch_old {
        reply(
            s,
            flow,
            epoch_new,
            sc::CR_ACTIVATED,
            sc::STATUS_STALE_EPOCH,
            &[0; 6],
        );
        return;
    }
    if fence_gen == 0 {
        reply(
            s,
            flow,
            epoch_new,
            sc::CR_ACTIVATED,
            sc::STATUS_NOT_READY,
            &[0; 6],
        );
        return;
    }
    if idx >= s.tcp_conns.len() || !slot_is_reserved(s, idx) {
        reply(
            s,
            flow,
            epoch_new,
            sc::CR_ACTIVATED,
            sc::STATUS_NO_CAPACITY,
            &[0; 6],
        );
        return;
    }
    let now = dev_millis(&*s.syscalls) as u32;
    let age_ticks =
        (now.wrapping_sub(s.cont.shadows[si].armed_ms) / 50).min(u32::from(u16::MAX)) as u16;
    // SAFETY: a bitwise copy of a plain record with no drop glue.
    let mut conn: tcp::TcpConn = core::ptr::read(&s.cont.shadows[si].conn);
    let _ = convert_timers(s, &mut conn, age_ticks);
    conn.swept = super::sweep_window_at(s, now);
    // What goes live is a connection this side would run, on the flow the
    // shadow was prepared for, whose tuple nothing here holds live.
    let live = find_conn_indexed(
        s,
        conn.remote_ip,
        conn.remote_port,
        conn.local_port,
        conn.local_slot,
    );
    if validate(&conn).is_err() || flow_id_of_conn(s, &conn) != *flow || live.is_some() {
        reply(
            s,
            flow,
            epoch_new,
            sc::CR_ACTIVATED,
            sc::STATUS_NOT_READY,
            &[0; 6],
        );
        return;
    }
    conn.pending_close_notify = NOTIFY_NONE;
    *s.tcp_conns.ptr_mut(idx) = conn;
    conn_index_insert(s, idx);
    super::dg_index_refresh(s, idx);
    let remote_ip = (*s.tcp_conns.ptr(idx)).remote_ip;
    neighbour_pin(s, remote_ip);
    // The window the primary advertised at its cut was closed for the
    // quiesce; this side's consumer decides the window from here.
    update_rcv_wnd(s, idx);
    let iss = (*s.tcp_conns.ptr(idx)).iss;
    // The send block moved with the connection.
    s.cont.shadows[si].conn.sbuf = tcp::SBUF_NONE;
    s.cont.shadows[si].clear();
    s.cont.shadows[si].activated = Activation {
        live: 1,
        given_up: 0,
        _pad: [0; 2],
        epoch: epoch_new,
        conn_idx: idx as u32,
        iss,
        flow_id: *flow,
    };
    s.cont.stats.activations = s.cont.stats.activations.wrapping_add(1);
    log_info(s, b"[ip] tcp activated from checkpoint");
    let mut body = [0u8; 6];
    body[..4].copy_from_slice(&epoch_new.to_le_bytes());
    body[4..6].copy_from_slice(&(idx as u16).to_le_bytes());
    reply(s, flow, epoch_new, sc::CR_ACTIVATED, sc::STATUS_OK, &body);
}

fn slot_is_reserved(s: &IpState, idx: usize) -> bool {
    let c = unsafe { &*s.tcp_conns.ptr(idx) };
    c.state == tcp::TcpState::Closed && c.pending_close_notify == NOTIFY_SHADOW_RESERVED
}

unsafe fn cmd_retire(s: &mut IpState, flow: &[u8; 16], epoch: u32) {
    let mi = match mirror_for(s, flow, epoch) {
        Ok(mi) => mi,
        Err(st) => {
            reply(s, flow, epoch, sc::CR_RETIRED, st, &[]);
            return;
        }
    };
    let idx = s.cont.mirrors[mi].conn_idx as usize;
    // The connection leaves silently: no FIN, no RST, no consumer event —
    // the peer is talking to the new anchor now.
    if idx < s.tcp_conns.len() {
        let remote_ip = (*s.tcp_conns.ptr(idx)).remote_ip;
        if remote_ip != 0 {
            neighbour_unpin(s, remote_ip);
        }
        conn_reset(s, idx);
    }
    s.cont.mirrors[mi].clear();
    tomb_install(s, flow);
    reply(s, flow, epoch, sc::CR_RETIRED, sc::STATUS_OK, &[]);
}

unsafe fn cmd_abort(s: &mut IpState, flow: &[u8; 16], epoch: u32, p: &[u8]) {
    let reason = p[20];
    if let Some(si) = find_shadow(s, flow) {
        if s.cont.shadows[si].epoch == epoch {
            discard_shadow(s, si);
            reply(s, flow, epoch, sc::CR_ABORTED, sc::STATUS_OK, &[reason]);
            return;
        }
    }
    if let Some(mi) = find_mirror(s, flow) {
        if s.cont.mirrors[mi].epoch == epoch {
            let idx = s.cont.mirrors[mi].conn_idx as usize;
            let quiescing = s.cont.mirrors[mi].quiescing != 0;
            s.cont.mirrors[mi].clear();
            if quiescing && idx < s.tcp_conns.len() {
                // Reopen what the quiesce closed.
                update_rcv_wnd(s, idx);
            }
            reply(s, flow, epoch, sc::CR_ABORTED, sc::STATUS_OK, &[reason]);
            return;
        }
    }
    if undo_activation(s, flow, epoch) {
        reply(s, flow, epoch, sc::CR_ABORTED, sc::STATUS_OK, &[reason]);
        return;
    }
    reply(
        s,
        flow,
        epoch,
        sc::CR_ABORTED,
        sc::STATUS_UNKNOWN_SESSION,
        &[reason],
    );
}

/// Undo the activation of `flow` at `epoch_new`: the layer above did not
/// take up the session this connection was to carry, so the connection is
/// reset — an RST to the peer, then closed as an address release closes
/// one (`close_released`): its consumer told `MSG_CLOSED`, so a `tls` that
/// activated the session after all ends it, its neighbour unpinned, its
/// slot freed. Only the connection that activation made: one closed since,
/// or a later connection in the same slot, is left alone and the answer is
/// false.
unsafe fn undo_activation(s: &mut IpState, flow: &[u8; 16], epoch_new: u32) -> bool {
    let mut si = 0;
    while si < MAX_TCP_SHADOWS {
        let a = s.cont.shadows[si].activated;
        if a.live != 0 && a.epoch == epoch_new && a.flow_id == *flow {
            s.cont.shadows[si].activated = Activation::empty();
            let idx = a.conn_idx as usize;
            if conn_of_flow(s, flow) != Some(idx) || (*s.tcp_conns.ptr(idx)).iss != a.iss {
                return false;
            }
            let _ = send_tcp_control(s, idx, tcp::RST | tcp::ACK, false);
            close_released(s, idx, NOTIFY_CLOSED);
            return true;
        }
        si += 1;
    }
    false
}

/// Local slot `slot` lost its address (removed, or given to another
/// owner): a shadow whose connection was decoded onto it cannot go live
/// there, so it goes back to waiting for a checkpoint, which is decoded
/// against the table as it is then.
pub(super) fn on_slot_removed(s: &mut IpState, slot: u16) {
    let mut si = 0;
    while si < MAX_TCP_SHADOWS {
        let sh = &s.cont.shadows[si];
        if sh.in_use != 0 && sh.phase >= SH_COMMITTED && sh.conn.local_slot == slot {
            discard_shadow_to_prepared(s, si);
            s.cont.shadows[si].conn = tcp::TcpConn::new();
        }
        si += 1;
    }
}
