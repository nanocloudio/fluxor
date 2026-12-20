//! Packet filter PIC module: the bare-metal enforcer of one `net.policy`
//! table in the frame path, or a static port filter.
//!
//! Sits between the NIC driver and `ip`, on the receive path and, when the
//! egress pair is wired, the transmit path:
//!
//!   nic.frames_rx → pkt_filter.frames_rx → [frames_tx] → ip.frames_rx
//!   ip.frames_tx  → pkt_filter.egress_rx → [egress_tx] → nic.frames_tx
//!
//! Frames are length-prefixed `[len:u16 LE][frame…]` on every port, the
//! convention between `ip` and the NIC drivers. The tables are IPv4 only:
//! in policy mode a VLAN-tagged frame is dropped, since what it carries
//! cannot be judged, and an IPv6 frame is dropped unless the graph admits
//! the family unjudged (`ipv6 = accept`); every other ethertype (ARP) passes.
//! The static rules judge IPv6 as they judge IPv4, by protocol and
//! destination port.
//!
//! # net.policy mode (`table`)
//!
//! The module enforces the named table. Every [`POLL_MS`] it polls the
//! store-wide generation (a zero-length READ) and, when it moved, re-reads
//! the table whole into a spare buffer, swapping it in only then, so a read
//! the store moved under never tears what is in force. It ATTACHes naming
//! the table — the binding that makes it the table's one enforcer — and
//! declares [`POLICY_BUF`] as the most of it this module holds, so the store
//! refuses a larger REPLACE (`TOO_BIG`); it re-issues ATTACH with the
//! generation it applied in full, so the table's READ state reports
//! ENFORCED only while what is in force here is what the store holds.
//!
//! **Fail closed.** From construction until the store first answers — the
//! table, or that there is none under that name — the module is enforced
//! closed: every new flow is dropped (counted `closed_dropped`), so nothing
//! passes unjudged while the store is still to be read. A table larger than
//! [`POLICY_BUF`] (stored before this module bound) is enforced closed the
//! same way until a read of it fits, and nothing is reported applied. The
//! copy held before is never left in force in its place.
//!
//! **Stateful.** Verdicts are flows', by the contract's flow model
//! (`net::policy::flow`, `flows.rs`): a packet that matches a recorded flow
//! (either direction) passes on it; any other is new and is judged by the
//! shared evaluator (`net::policy::evaluate`, the same rules as a process
//! host's rendering) — an ACK without SYN that matches no flow is judged like any
//! first packet, so a default-deny table drops it, and a TCP segment whose
//! flags TCP never sends matches no flow at all. A passed first packet
//! records its flow (a TCP segment only when it may open one); when the
//! table is full a flow nothing has answered gives up its record first
//! (`flows_evicted`, `flows.rs`), and only a table full of answered flows
//! refuses the new one: its packet is dropped and counted
//! (`flows_refused`). Rejected traffic is dropped: this module originates
//! nothing. An ICMP error whose embedded packet belongs to a recorded flow,
//! sent back to that packet's source, passes as related.
//!
//! The model needs both directions: with only the receive path wired, the
//! reply to a flow the node opened is new here, and is judged.
//!
//! **IPv4.** A header must hold together within the frame: version 4, a
//! header length of at least 20 bytes, and a total length that covers the
//! header and lies within the frame (Ethernet padding past it is ignored).
//! Options are skipped, not judged. A frame that fails is dropped (counted
//! `malformed`), as is a TCP, UDP or ICMP packet too short for the header
//! its verdict reads.
//!
//! **Fragments.** A datagram's first fragment carries its ports and is
//! judged as above; a later fragment passes only when the first fragment of
//! the same datagram (`src`, `dst`, protocol, identification, the RFC 791
//! reassembly key) passed within [`FRAG_MS`], and is otherwise dropped
//! (counted `frag_dropped`). A TCP fragment at offset 8 never passes: it
//! could only overwrite the header its first fragment was judged by (RFC
//! 1858). The most recent [`FRAG_SLOTS`] fragmented datagrams are
//! remembered.
//!
//! # Static mode (no `table`)
//!
//! A stateless port filter: each frame is judged on its own against up to
//! [`MAX_RULES`] rules (`rule_count`, `rule_0` … `rule_7`, each six bytes
//! `[action][proto][port_lo:u16 LE][port_hi:u16 LE]`, action 0 drop / 1
//! accept, proto 0 any, port 0 any, `port_hi` 0 the same as `port_lo`),
//! first match wins, else `default_action`.

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

/// The shared hash index the flow table goes through.
mod index {
    pub use fluxor_sdk::hash_index::*;
}

mod flows;
mod params_def;

use abi::contracts::net::policy as np;
use np::flow as fm;

// ============================================================================
// Constants
// ============================================================================

/// Largest frame carried (an Ethernet frame with a VLAN tag, rounded).
const MAX_FRAME: usize = 1600;
pub const MAX_RULES: usize = 8;
/// How often the store-wide generation is polled: a table change takes
/// effect within this.
pub const POLL_MS: u32 = 100;
/// Rule bytes of the table this module holds: declared to the store at
/// ATTACH, so a larger REPLACE is refused.
pub const POLICY_BUF: usize = 4096;
/// Fragmented datagrams remembered at once, and how long a first fragment
/// admits the rest: as long as a typical host holds fragments for reassembly
/// (`ipfrag_time`).
pub const FRAG_SLOTS: usize = 8;
pub const FRAG_MS: u32 = 30_000;
/// The heap the flow table is sized into when the graph names none, committed
/// whole when the module is instantiated: room to declare up to the most
/// `max_flows` allows on aarch64; the default table on MCU-class targets.
#[cfg(target_arch = "aarch64")]
const HEAP_DEFAULT_BYTES: u32 = 4 * 1024 * 1024;
#[cfg(not(target_arch = "aarch64"))]
const HEAP_DEFAULT_BYTES: u32 = 4 * 1024;

const ACTION_DROP: u8 = 0;
const ACTION_ACCEPT: u8 = 1;

const ETH_HLEN: usize = 14;
const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_IPV6: u16 = 0x86DD;
const ETHERTYPE_VLAN: u16 = 0x8100;
const ETHERTYPE_QINQ: u16 = 0x88A8;

// ============================================================================
// State
// ============================================================================

#[repr(C)]
#[derive(Clone, Copy)]
struct FilterRule {
    action: u8,
    proto_match: u8,
    dst_port_lo: u16,
    dst_port_hi: u16,
    _reserved: u16,
}

impl FilterRule {
    const fn empty() -> Self {
        Self {
            action: ACTION_ACCEPT,
            proto_match: 0,
            dst_port_lo: 0,
            dst_port_hi: 0,
            _reserved: 0,
        }
    }
}

/// A fragmented datagram whose first fragment passed.
#[repr(C)]
#[derive(Clone, Copy)]
struct Frag {
    live: u8,
    proto: u8,
    id: u16,
    src: u32,
    dst: u32,
    last_ms: u32,
}

impl Frag {}

#[repr(C)]
pub struct FilterState {
    syscalls: *const SyscallTable,
    /// The receive path (in[0] → out[0]) and the transmit path (in[1] →
    /// out[1], -1 when not wired).
    rx_in: i32,
    rx_out: i32,
    tx_in: i32,
    tx_out: i32,

    // ---- static mode ----
    rule_count: u8,
    default_action: u8,
    /// `max_flows` (param): the flow table's records.
    max_flows: u16,
    /// `ipv6` (param): what a policy-mode IPv6 frame meets (drop, or pass
    /// unjudged).
    ipv6: u8,
    rules: [FilterRule; MAX_RULES],

    // ---- counters ----
    accepted: u32,
    dropped: u32,
    /// New flows refused: the table held no free record and no unreplied
    /// one to give up.
    flows_refused: u32,
    flows_expired: u32,
    /// Unreplied flows given up to make room for a new one.
    flows_evicted: u32,
    /// IPv6 frames dropped in policy mode (`ipv6 = drop`).
    v6_dropped: u32,
    /// Later fragments of a datagram whose first fragment did not pass.
    frag_dropped: u32,
    /// IPv4 frames whose headers do not hold together.
    malformed: u32,
    /// New flows dropped while the table is enforced closed.
    closed_dropped: u32,
    /// Frames dropped because the next stage had no room.
    dropped_full: u32,
    flows_live: u32,

    // ---- net.policy mode ----
    table: [u8; np::MAX_TABLE_NAME],
    table_len: u8,
    attached: u8,
    /// Which buffer is in force; a read lands in the other.
    live: u8,
    /// Enforced closed: no new flow passes. From construction until the
    /// store first answers (a table it holds, or none under that name),
    /// and whenever the store holds more of the table than [`POLICY_BUF`].
    closed: bool,
    len: u16,
    _pad: u16,
    polled_ms: u32,
    /// The table generation held (0: none).
    generation: u64,
    /// The store-wide generation last seen; the table is re-read only when
    /// it moves.
    store_gen: u64,
    /// The generation last reported to ATTACH as applied.
    reported: u64,

    // ---- the flow table (`flows.rs`) ----
    seed: u32,
    flow_index_len: u32,
    flow_free_top: u32,
    flow_sweep: u32,
    /// When the last whole-table reclaim ran (`reclaim_swept` once one has).
    reclaim_ms: u32,
    reclaim_swept: u8,
    flows: *mut flows::Flow,
    flow_free: *mut u16,
    flow_index: *mut u32,
    frags: [Frag; FRAG_SLOTS],

    /// Frame staging (length prefix + frame), in state so `module_step`'s
    /// frame stays small.
    frame_buf: [u8; 2 + MAX_FRAME],
    bufs: [[u8; POLICY_BUF]; 2],
}

/// The table in force.
fn held(s: &FilterState) -> &[u8] {
    match s.bufs.get((s.live & 1) as usize) {
        Some(b) => b.get(..s.len as usize).unwrap_or(&[]),
        None => &[],
    }
}

/// Write `v` little-endian at `arg[at..]`, panic-free.
fn put_le(arg: &mut [u8], at: usize, v: u64, n: usize) {
    let b = v.to_le_bytes();
    let mut i = 0;
    while i < n && i < 8 {
        if let Some(d) = arg.get_mut(at + i) {
            *d = b[i];
        }
        i += 1;
    }
}

// ============================================================================
// net.policy: reading and attaching
// ============================================================================

/// READ `name_len` bytes of `s.table` (0: the store): the rules into `out`
/// (`cap` bytes, the call's `data`), the state record into `state` (answered
/// in `arg`).
unsafe fn np_read(
    s: &FilterState,
    name_len: usize,
    out: *mut u8,
    cap: usize,
    state: &mut [u8; np::state::BYTES],
) -> i32 {
    let mut arg = [0u8; np::name::ARG_MAX];
    let name = s
        .table
        .get(..name_len.min(np::MAX_TABLE_NAME))
        .unwrap_or(&[]);
    if np::name::encode(name, &mut arg).is_none() {
        return abi::answer::INVALID;
    }
    let n = np::name::arg_len(name.len());
    let rc = ((*s.syscalls).provider_call)(-1, np::READ, arg.as_mut_ptr(), n, out, cap);
    // The state is answered with the rules, and with SHORT_BUFFER.
    if rc >= 0 || rc == abi::answer::SHORT_BUFFER {
        let mut k = 0;
        while k < np::state::BYTES {
            if let (Some(d), Some(c)) = (state.get_mut(k), arg.get(k)) {
                *d = *c;
            }
            k += 1;
        }
    }
    rc
}

/// ATTACH naming the table, reporting `applied` and declaring
/// [`POLICY_BUF`] as the most of it held.
unsafe fn np_attach(s: &FilterState, applied: u64) -> i32 {
    let mut arg = [0u8; 1 + np::MAX_TABLE_NAME + np::ATTACH_TAIL + np::ATTACH_CAPACITY_TAIL];
    let nl = (s.table_len as usize).min(np::MAX_TABLE_NAME);
    arg[0] = nl as u8 | np::ATTACH_CAPACITY;
    let mut i = 0;
    while i < nl {
        if let (Some(d), Some(c)) = (arg.get_mut(1 + i), s.table.get(i)) {
            *d = *c;
        }
        i += 1;
    }
    put_le(&mut arg, 1 + nl, applied, 8);
    put_le(&mut arg, 1 + nl + np::ATTACH_TAIL, POLICY_BUF as u64, 4);
    let len = 1 + nl + np::ATTACH_TAIL + np::ATTACH_CAPACITY_TAIL;
    ((*s.syscalls).provider_call)(
        -1,
        np::ATTACH,
        arg.as_mut_ptr(),
        len,
        core::ptr::null_mut(),
        0,
    )
}

/// Poll the store-wide generation; re-read the table when it moved, and
/// report what was applied.
unsafe fn refresh_policy(s: &mut FilterState) {
    let mut state = [0u8; np::state::BYTES];
    if np_read(s, 0, core::ptr::null_mut(), 0, &mut state) == 0 {
        let g = le::read_u64(&state, np::state::GENERATION);
        if g == s.store_gen && s.attached != 0 {
            return;
        }
        s.store_gen = g;
    }
    let spare = ((s.live ^ 1) & 1) as usize;
    let out = match s.bufs.get_mut(spare) {
        Some(b) => b.as_mut_ptr(),
        None => return,
    };
    let n = np_read(s, s.table_len as usize, out, POLICY_BUF, &mut state);
    let gen = le::read_u64(&state, np::state::GENERATION);
    let applied = if n >= 0 {
        if gen != s.generation || s.closed {
            // The whole table landed in the spare buffer: swap it in.
            s.live = spare as u8;
            s.len = n as u16;
            s.generation = gen;
            s.closed = false;
            gen
        } else {
            s.reported
        }
    } else if n == abi::answer::NOT_FOUND {
        // No such table: nothing to enforce, so nothing is filtered.
        s.len = 0;
        s.closed = false;
        s.generation = 0;
        0
    } else if n == abi::answer::SHORT_BUFFER {
        // Too big to hold: enforced closed, never by the copy held before
        // (a policy the store no longer has). Nothing is applied.
        s.len = 0;
        s.closed = true;
        s.generation = gen;
        0
    } else {
        // A busy store (RETRY) or no provider: keep what is held — it is
        // not this generation, so it is not reported applied — and read the
        // table again at the next poll whatever the store-wide generation
        // says.
        s.store_gen = u64::MAX;
        s.reported
    };
    if s.attached == 0 || applied != s.reported {
        // BUSY (another enforcer holds the table) leaves this module
        // unbound: its filtering still runs, but vouches for nothing.
        if np_attach(s, applied) == 0 {
            s.attached = 1;
            s.reported = applied;
        }
    }
}

// ============================================================================
// Judging a frame
// ============================================================================

#[inline(always)]
fn b8(f: &[u8], i: usize) -> u8 {
    f.get(i).copied().unwrap_or(0)
}
#[inline(always)]
fn b16(f: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([b8(f, i), b8(f, i + 1)])
}
#[inline(always)]
fn b32(f: &[u8], i: usize) -> u32 {
    u32::from_be_bytes([b8(f, i), b8(f, i + 1), b8(f, i + 2), b8(f, i + 3)])
}

/// An IPv4 packet's header fields, from the frame.
#[derive(Clone, Copy)]
struct Ip4 {
    proto: u8,
    src: u32,
    dst: u32,
    id: u16,
    more_frags: bool,
    frag_off: u16,
    /// Where the L4 header starts in the frame, and its bytes.
    l4: usize,
    l4_len: usize,
}

/// The IPv4 header at `at`, when it holds together within `f`.
fn ip4_at(f: &[u8], at: usize) -> Option<Ip4> {
    let v = b8(f, at);
    let ihl = ((v & 0x0F) as usize) * 4;
    if v >> 4 != 4 || ihl < 20 || at + ihl > f.len() {
        return None;
    }
    let total = b16(f, at + 2) as usize;
    if total < ihl || at + total > f.len() {
        return None;
    }
    let fw = b16(f, at + 6);
    Some(Ip4 {
        proto: b8(f, at + 9),
        src: b32(f, at + 12),
        dst: b32(f, at + 16),
        id: b16(f, at + 4),
        more_frags: fw & 0x2000 != 0,
        frag_off: fw & 0x1FFF,
        l4: at + ihl,
        l4_len: total - ihl,
    })
}

/// What one IPv4 packet is, for the flow table and the evaluator.
struct Seen {
    /// Its flow key, or None for a packet that opens no flow and matches
    /// none (an ICMP message that is neither a query nor its answer).
    tuple: Option<flows::Tuple>,
    /// What the evaluator judges.
    packet: np::Packet,
    /// TCP flags (0 otherwise).
    tcp_flags: u8,
    /// An ICMP query (it opens a flow; its answer does not).
    icmp_request: bool,
    /// An ICMP error's embedded packet, as the flow it would belong to.
    related: Option<flows::Tuple>,
}

/// Classify the IPv4 packet `ip` of frame `f`; None when its L4 header is
/// cut short.
fn classify(f: &[u8], ip: &Ip4) -> Option<Seen> {
    let mut seen = Seen {
        tuple: None,
        packet: np::Packet {
            src: ip.src,
            dst: ip.dst,
            proto: ip.proto,
            dport: 0,
        },
        tcp_flags: 0,
        icmp_request: false,
        related: None,
    };
    let key = |sport: u16, dport: u16| flows::Tuple {
        proto: ip.proto,
        src: ip.src,
        dst: ip.dst,
        sport,
        dport,
    };
    match ip.proto {
        np::rule::PROTO_TCP => {
            if ip.l4_len < 20 {
                return None;
            }
            let (sp, dp) = (b16(f, ip.l4), b16(f, ip.l4 + 2));
            seen.packet.dport = dp;
            seen.tcp_flags = b8(f, ip.l4 + 13);
            seen.tuple = Some(key(sp, dp));
        }
        np::rule::PROTO_UDP => {
            if ip.l4_len < 8 {
                return None;
            }
            let (sp, dp) = (b16(f, ip.l4), b16(f, ip.l4 + 2));
            seen.packet.dport = dp;
            seen.tuple = Some(key(sp, dp));
        }
        np::rule::PROTO_ICMP => {
            if ip.l4_len < 8 {
                return None;
            }
            let t = b8(f, ip.l4);
            let id = b16(f, ip.l4 + 4);
            if fm::icmp_request(t) {
                seen.tuple = Some(key(id, 0));
                seen.icmp_request = true;
            } else if fm::icmp_reply(t) {
                seen.tuple = Some(key(0, id));
            } else if fm::icmp_error(t) {
                seen.related = embedded(f, ip);
            }
        }
        _ => seen.tuple = Some(key(0, 0)),
    }
    Some(seen)
}

/// The flow an ICMP error's embedded packet would belong to: it travelled
/// from `inner.src` to `inner.dst`, and the error goes back to its source.
fn embedded(f: &[u8], ip: &Ip4) -> Option<flows::Tuple> {
    let inner = ip4_at_loose(f, ip.l4 + 8)?;
    if inner.src != ip.dst {
        return None;
    }
    let l4 = inner.l4;
    // RFC 792: the error carries the header and the first 64 bits of the
    // datagram's data, the ports or the query identifier among them.
    if l4 + 8 > f.len() {
        return None;
    }
    let (sport, dport) = match inner.proto {
        np::rule::PROTO_TCP | np::rule::PROTO_UDP => (b16(f, l4), b16(f, l4 + 2)),
        np::rule::PROTO_ICMP => {
            let t = b8(f, l4);
            let id = b16(f, l4 + 4);
            if fm::icmp_request(t) {
                (id, 0)
            } else if fm::icmp_reply(t) {
                (0, id)
            } else {
                return None;
            }
        }
        _ => (0, 0),
    };
    Some(flows::Tuple {
        proto: inner.proto,
        src: inner.src,
        dst: inner.dst,
        sport,
        dport,
    })
}

/// An embedded IPv4 header: its own length must fit, but its total length
/// is the original packet's, which the error carries only the start of.
fn ip4_at_loose(f: &[u8], at: usize) -> Option<Ip4> {
    let v = b8(f, at);
    let ihl = ((v & 0x0F) as usize) * 4;
    if v >> 4 != 4 || ihl < 20 || at + ihl > f.len() {
        return None;
    }
    Some(Ip4 {
        proto: b8(f, at + 9),
        src: b32(f, at + 12),
        dst: b32(f, at + 16),
        id: b16(f, at + 4),
        more_frags: false,
        frag_off: 0,
        l4: at + ihl,
        l4_len: f.len() - (at + ihl),
    })
}

/// Whether the first fragment of `ip`'s datagram passed (refreshing it).
fn frag_admitted(s: &mut FilterState, ip: &Ip4, now: u32) -> bool {
    let mut i = 0;
    while i < FRAG_SLOTS {
        if let Some(r) = s.frags.get_mut(i) {
            if r.live != 0
                && r.proto == ip.proto
                && r.id == ip.id
                && r.src == ip.src
                && r.dst == ip.dst
                && now.wrapping_sub(r.last_ms) < FRAG_MS
            {
                r.last_ms = now;
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Remember that `ip`'s first fragment passed: in a free or expired slot,
/// else in the one least recently used.
fn frag_note(s: &mut FilterState, ip: &Ip4, now: u32) {
    let mut pick = 0usize;
    let mut oldest = 0u32;
    let mut i = 0;
    while i < FRAG_SLOTS {
        if let Some(r) = s.frags.get(i) {
            let age = now.wrapping_sub(r.last_ms);
            if r.live == 0 || age >= FRAG_MS {
                pick = i;
                break;
            }
            if age >= oldest {
                oldest = age;
                pick = i;
            }
        }
        i += 1;
    }
    if let Some(r) = s.frags.get_mut(pick) {
        *r = Frag {
            live: 1,
            proto: ip.proto,
            id: ip.id,
            src: ip.src,
            dst: ip.dst,
            last_ms: now,
        };
    }
}

/// The policy verdict on the frame in `f`: pass or drop. Moves the flow
/// table.
unsafe fn judge_policy(s: &mut FilterState, f: &[u8], now: u32) -> bool {
    if f.len() < ETH_HLEN {
        s.malformed = s.malformed.wrapping_add(1);
        return false;
    }
    match b16(f, 12) {
        ETHERTYPE_IPV4 => {}
        ETHERTYPE_VLAN | ETHERTYPE_QINQ => return false,
        // The table judges IPv4 alone: an IPv6 frame passes only where the
        // graph admits the family unjudged.
        ETHERTYPE_IPV6 if s.ipv6 == ACTION_DROP => {
            s.v6_dropped = s.v6_dropped.wrapping_add(1);
            return false;
        }
        _ => return true,
    }
    let Some(ip) = ip4_at(f, ETH_HLEN) else {
        s.malformed = s.malformed.wrapping_add(1);
        return false;
    };
    if ip.frag_off != 0 {
        // A later fragment: no ports to judge it by. One at offset 8 of a
        // TCP datagram could only rewrite the header the first fragment
        // was judged by (RFC 1858), so it never passes.
        if !(ip.proto == np::rule::PROTO_TCP && ip.frag_off == 1) && frag_admitted(s, &ip, now) {
            return true;
        }
        s.frag_dropped = s.frag_dropped.wrapping_add(1);
        return false;
    }
    let Some(seen) = classify(f, &ip) else {
        s.malformed = s.malformed.wrapping_add(1);
        return false;
    };
    let pass = judge_packet(s, &seen, now);
    if pass && ip.more_frags {
        frag_note(s, &ip, now);
    }
    pass
}

/// The verdict on one whole packet or first fragment, by its flow or, when
/// it has none, by the table.
unsafe fn judge_packet(s: &mut FilterState, seen: &Seen, now: u32) -> bool {
    // A TCP segment with flags TCP never sends belongs to no flow.
    let tracked = seen.packet.proto != np::rule::PROTO_TCP || fm::tcp_valid(seen.tcp_flags);
    // Part of a recorded flow: passes on it.
    if let (Some(t), true) = (&seen.tuple, tracked) {
        if let Some((i, reply)) = flows::find(s, t, now) {
            if flows::note(s, i, reply, seen.tcp_flags, now) {
                return true;
            }
        }
    }
    if let Some(t) = &seen.related {
        if flows::find(s, t, now).is_some() {
            return true;
        }
    }
    // New: judged.
    if s.closed {
        s.closed_dropped = s.closed_dropped.wrapping_add(1);
        return false;
    }
    if np::evaluate(held(s), &seen.packet) != np::Verdict::Accept {
        return false;
    }
    let Some(t) = &seen.tuple else {
        return true;
    };
    let opens = match t.proto {
        np::rule::PROTO_TCP => fm::tcp_opens(seen.tcp_flags),
        // Only a query opens a flow; an answer with none was judged.
        np::rule::PROTO_ICMP if !seen.icmp_request => None,
        _ => Some(0),
    };
    match opens {
        Some(state) => flows::make(s, t, state, now),
        None => true,
    }
}

/// An IPv6 packet's transport header at `at`: `(next header, destination
/// port)`, the port 0 unless the header is TCP or UDP reached through
/// hop-by-hop, routing or destination options alone. A fragment or any
/// other header is judged by its protocol number with port 0, as an IPv4
/// packet without ports is.
fn ip6_transport(f: &[u8], at: usize) -> (u8, u16) {
    if b8(f, at) >> 4 != 6 || at + 40 > f.len() {
        return (0, 0);
    }
    let mut next = b8(f, at + 6);
    let mut off = at + 40;
    let mut walked = 0;
    while (next == 0 || next == 43 || next == 60) && walked < 4 && off + 8 <= f.len() {
        let ext_len = (usize::from(b8(f, off + 1)) + 1) * 8;
        next = b8(f, off);
        off += ext_len;
        walked += 1;
    }
    if (next == np::rule::PROTO_TCP || next == np::rule::PROTO_UDP) && off + 4 <= f.len() {
        (next, b16(f, off + 2))
    } else {
        (next, 0)
    }
}

/// The static rules' verdict on the frame in `f`.
fn judge_static(s: &FilterState, f: &[u8]) -> bool {
    if s.rule_count == 0 {
        return s.default_action != ACTION_DROP;
    }
    let (proto, dport) = match b16(f, 12) {
        ETHERTYPE_IPV4 => match ip4_at(f, ETH_HLEN) {
            Some(ip)
                if ip.frag_off == 0
                    && (ip.proto == np::rule::PROTO_TCP || ip.proto == np::rule::PROTO_UDP)
                    && ip.l4_len >= 4 =>
            {
                (ip.proto, b16(f, ip.l4 + 2))
            }
            Some(ip) => (ip.proto, 0),
            None => (0, 0),
        },
        ETHERTYPE_IPV6 => ip6_transport(f, ETH_HLEN),
        _ => (0, 0),
    };
    let mut i = 0usize;
    while i < s.rule_count as usize && i < MAX_RULES {
        if let Some(r) = s.rules.get(i) {
            let proto_ok = r.proto_match == 0 || r.proto_match == proto;
            let port_ok = r.dst_port_lo == 0 || (dport >= r.dst_port_lo && dport <= r.dst_port_hi);
            if proto_ok && port_ok {
                return r.action == ACTION_ACCEPT;
            }
        }
        i += 1;
    }
    s.default_action != ACTION_DROP
}

// ============================================================================
// Frame paths
// ============================================================================

/// Move one frame from `input` to `output`, judged. Whether a frame was
/// read.
unsafe fn pass_one(s: &mut FilterState, input: i32, output: i32, now: u32) -> bool {
    let sys = &*s.syscalls;
    if input < 0 || output < 0 {
        return false;
    }
    let poll = (sys.channel_poll)(input, POLL_IN);
    if poll <= 0 || (poll as u32 & POLL_IN) == 0 {
        return false;
    }
    let buf = s.frame_buf.as_mut_ptr();
    let len = match eth_read_frame(sys, input, buf, 2 + MAX_FRAME) {
        FrameRead::Empty => return false,
        FrameRead::Dropped(_) => {
            s.malformed = s.malformed.wrapping_add(1);
            return true;
        }
        FrameRead::Frame(len) => len,
    };
    let frame = core::slice::from_raw_parts(buf.add(2) as *const u8, len);
    let pass = if s.table_len > 0 {
        judge_policy(s, frame, now)
    } else {
        judge_static(s, frame)
    };
    if !pass {
        s.dropped = s.dropped.wrapping_add(1);
        return true;
    }
    let p = (sys.channel_poll)(output, POLL_OUT);
    if p > 0 && (p as u32 & POLL_OUT) != 0 {
        (sys.channel_write)(output, buf as *const u8, 2 + len);
        s.accepted = s.accepted.wrapping_add(1);
    } else {
        // The next stage is full: dropped, as the medium below drops.
        s.dropped_full = s.dropped_full.wrapping_add(1);
    }
    true
}

// ============================================================================
// Module ABI
// ============================================================================

fluxor_rt::module_facts! { state: FilterState, arena: HEAP_DEFAULT_BYTES }

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes (zeroed), `syscalls` the kernel's syscall table,
/// and `params` the config TLV blob of `params_len` bytes (may be null when
/// it is empty).
#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
#[link_section = ".text.module_new"]
pub unsafe extern "C" fn module_new(
    in_chan: i32,
    out_chan: i32,
    _ctrl_chan: i32,
    params: *const u8,
    params_len: usize,
    state: *mut u8,
    _state_size: usize,
    syscalls: *const SyscallTable,
) -> i32 {
    // SAFETY: the loader hands a live, aligned, zeroed block of at least
    // `size_of::<FilterState>()`, exclusive to this module for the call.
    let s = unsafe { &mut *(state as *mut FilterState) };
    s.syscalls = syscalls;
    s.rx_in = in_chan;
    s.rx_out = out_chan;
    let mut i = 0;
    while i < MAX_RULES {
        if let Some(r) = s.rules.get_mut(i) {
            *r = FilterRule::empty();
        }
        i += 1;
    }
    // SAFETY: `params` is the loader-supplied blob of `params_len` bytes,
    // and `parse_tlv` reads only within it (and applies the defaults).
    unsafe { params_def::parse_tlv(s, params, params_len) };
    // SAFETY: `syscalls` is the loader's live table.
    let sys = unsafe { &*syscalls };
    // The transmit path, when the graph wires it.
    // SAFETY: as above.
    s.tx_in = unsafe { dev_channel_port(sys, 0, 1) };
    // SAFETY: as above.
    s.tx_out = unsafe { dev_channel_port(sys, 1, 1) };
    if s.tx_in < 0 || s.tx_out < 0 {
        s.tx_in = -1;
        s.tx_out = -1;
    }
    if s.table_len > 0 {
        // Closed until the store answers: nothing passes unjudged while
        // the table is still to be read.
        s.closed = true;
        let mut seed = [0u8; 4];
        // The flow table's hash seed: one an attacker could predict lets
        // them aim collisions at a bucket, so without the pool's bytes the
        // module refuses to construct.
        // SAFETY: a 4-byte buffer of ours.
        if unsafe { dev_csprng_fill(sys, seed.as_mut_ptr(), 4) } != 0 {
            let msg = b"[pkt_filter] refusing to construct: no entropy for the flow-table seed";
            // SAFETY: a static message.
            unsafe { dev_log(sys, 1, msg.as_ptr(), msg.len()) };
            return abi::answer::FAILED;
        }
        s.seed = u32::from_le_bytes(seed);
        // SAFETY: the heap is this module's, sized by its manifest arena
        // or the graph's `heap.arena_bytes`.
        if !unsafe { flows::size(s) } {
            let msg = b"[pkt_filter] refusing to construct: the heap cannot hold the flow table (max_flows)";
            // SAFETY: a static message.
            unsafe { dev_log(sys, 1, msg.as_ptr(), msg.len()) };
            return abi::answer::FAILED;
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
    let s = &mut *(state as *mut FilterState);
    let sys = &*s.syscalls;
    let now = dev_millis(sys) as u32;
    if s.table_len > 0 {
        if s.polled_ms == 0 || now.wrapping_sub(s.polled_ms) >= POLL_MS {
            s.polled_ms = if now == 0 { 1 } else { now };
            refresh_policy(s);
        }
        flows::step(s, now);
        // The store is polled, not watched: the next poll is due
        // `POLL_MS` after this one. Flow and fragment expiry are judged
        // on lookup and need no window.
        let since = now.wrapping_sub(s.polled_ms);
        let left = POLL_MS.saturating_sub(since);
        dev_wake_in(sys, left.saturating_mul(1000).max(1));
    }
    let rx = pass_one(s, s.rx_in, s.rx_out, now);
    let tx = pass_one(s, s.tx_in, s.tx_out, now);
    if rx || tx {
        StepReturn::Burst // more frames are likely queued.
    } else {
        StepReturn::Continue
    }
}

// Wasm entry-point wrappers — no-op on non-wasm targets. See
// `crates/fluxor-rt/src/wasm_entry.rs` for the wasm32 module_init_wasm /
// module_step_wasm definitions.
fluxor_rt::wasm_entry!();

// ============================================================================
// Host-build API: the counters, read from the instance block, so a host
// build drives the real entry points and checks what the module decided.
// Never compiled into the PIC firmware.
// ============================================================================

/// The module's counters.
#[cfg(feature = "host-test")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    pub accepted: u32,
    pub dropped: u32,
    pub flows_refused: u32,
    pub flows_expired: u32,
    pub flows_evicted: u32,
    pub v6_dropped: u32,
    pub frag_dropped: u32,
    pub malformed: u32,
    pub closed_dropped: u32,
    pub flows_live: u32,
    pub closed: bool,
}

/// # Safety
/// `state` is an instance block `module_new` initialised.
#[cfg(feature = "host-test")]
pub unsafe fn counters(state: *const u8) -> Counters {
    let s = &*(state as *const FilterState);
    Counters {
        accepted: s.accepted,
        dropped: s.dropped,
        flows_refused: s.flows_refused,
        flows_expired: s.flows_expired,
        flows_evicted: s.flows_evicted,
        v6_dropped: s.v6_dropped,
        frag_dropped: s.frag_dropped,
        malformed: s.malformed,
        closed_dropped: s.closed_dropped,
        flows_live: s.flows_live,
        closed: s.closed,
    }
}
