//! IP Stack Service Module
//!
//! Implements TCP/IP networking as a PIC module. Receives raw ethernet frames
//! from a driver module (e.g. cyw43) via channels, processes ARP/IPv4/ICMP/TCP/UDP,
//! and communicates with consumer modules (HTTP, TLS) via a channel-based net protocol.
//!
//! # Architecture
//!
//! ```text
//! Driver Module (cyw43/enc28j60)           IP Module                    Consumer (HTTP/TLS)
//! ─────────────────────────────           ─────────                    ───────────────────
//! ETH frames → [out_chan] ──────► [in_chan] → ARP/IPv4 parse
//!                                            ├── ICMP echo → reply ──► [out_chan] → driver
//!                                            ├── DHCP reply → config
//!                                            ├── TCP data ────────────► [lane events] MSG_DATA
//!                                            └── UDP datagram ────────► [lane events] MSG_DATA
//! [lane commands] CMD_SEND ───► TCP/UDP build ──► [out_chan] → driver
//! ```
//!
//! # Channels
//!
//! - `in_chan` (in[0]): Raw ethernet frames from driver module
//! - `out_chan` (out[0]): Raw ethernet frames to driver module
//! - **Lanes**: every consumer — a module of the node's graph under the
//!   node owner, a workload's under its own — reaches the stack over a lane
//!   of its own, its commands (CMD_BIND, CMD_SEND, …) in and its events
//!   (MSG_DATA, MSG_ACCEPTED, …) out, taken from the kernel with
//!   `LANE_TAKE`. The manifest's `net_in`/`net_out` describe each lane's two
//!   channels; the composer wires every edge to them as a lane, never a
//!   port.
//!
//! # Stack profile
//!
//! The supported profile is deliberately narrow, and the narrowing is a
//! constraint on what may reach the transport layers — not a gap to be filled
//! opportunistically:
//!
//! - **No IPv4 reassembly.** Packets carrying MF or a nonzero fragment offset
//!   are dropped before L4 dispatch. Presenting a fragment to TCP/UDP as a
//!   whole packet lets a peer's second fragment decide what the first one
//!   meant, and a bounded reassembler is not implemented.
//! - **One subnet, one default gateway.** An off-subnet destination with no
//!   configured gateway is unreachable; the stack does not ARP directly for
//!   it, which would let any station on the segment answer for an address it
//!   does not own.
//! - **ARP mappings are created only by ARP.** Ordinary IPv4 traffic may
//!   refresh an existing same-MAC entry; it can neither install a new mapping
//!   nor move an existing one.
//! - **One transmit frame per datagram.** There is no transmit-side
//!   fragmentation, so a UDP payload whose packet would pass the link MTU
//!   (1500 bytes, either family) is refused with `MESSAGE_TOO_LONG` rather than
//!   truncated or sent oversize.
//!
//! # Config Parameters
//!
//! | Tag | Name            | Type | Default | Description                |
//! |-----|-----------------|------|---------|----------------------------|
//! | 1   | use_dhcp        | u8   | 1       | Enable DHCP (1=yes, 0=no) |
//! | 8   | static_ip       | u32  | 0       | Address to use when `use_dhcp=0` |
//! | 9   | static_netmask  | u32  | 0       | Netmask for `static_ip` |
//! | 10  | static_gateway  | u32  | 0       | Default gateway for `static_ip` |
//! | 11  | resolver        | u32  | 0       | DNS server for named dials (0 = the DHCP-supplied one) |
//!
//! `use_dhcp=0` without a `static_ip` leaves the stack with no address and
//! nothing it can send: the two go together.
//!
//! # Connecting by name
//!
//! A consumer dials with `CMD_CONNECT_TO` (`net_proto`), which carries an
//! address family: an IPv4 literal is dialled at once, an IPv6 literal is
//! dialled from an IPv6 address of the dialler's own (`lane_source`,
//! `v6t.rs`; `UNREACHABLE` with none, with the peer table full of live
//! peers, or on a build without IPv6 transports), and a name is resolved by
//! the stub resolver this module owns before the SYN goes out. The resolver
//! sends one A query per name from an ephemeral port it holds for its
//! lifetime, to `resolver` when set and otherwise to the DHCP lease's DNS
//! server; a reply is demuxed by that port ahead of the datagram endpoints.
//! Answers are cached by TTL, per lane — each keeps its own `dns_cache`
//! entries and `dns_pending` queries, so no lane joins or reads another's —
//! and a repeated dial pays no round trip. Names are held whole up to the
//! protocol's 253 bytes. A query unanswered after 3 s is sent once more with
//! a fresh id, then the dial fails `NOT_FOUND`, as does a negative answer or
//! a dial with no resolver known. A dial is answered once, on its own id,
//! within `CONNECT_GIVE_UP_MS` of its command, the lookup included.
//! `CMD_DG_SEND_TO` takes the same `AF_NAME`: a cached name sends at once; a
//! name not in hand starts the lookup and drops that datagram, which a
//! datagram sender retransmits.
//!
//! # Who keeps what is sent
//!
//! This module retransmits every connection. For one whose consumer keeps
//! no copy of what it sends it keeps the bytes in flight itself (a send
//! buffer from one pool, `send_pool.rs`); for one granted `RETX` — every
//! consumer of the channel declares `retains_send` — it keeps nothing and
//! asks the consumer over `stream_retx`.

#![cfg_attr(not(feature = "host-test"), no_std)]
// PIC library code must not panic; surface errors through the ABI.
#![deny(clippy::unwrap_used)]

use core::ffi::c_void;

use abi::kernel_abi::answer;
use abi::SyscallTable;
use fluxor_abi as abi;

/// The DNS message codec, shared with the `dns` server.
use fluxor_abi::contracts::net::dns_wire;

use fluxor_rt::*;
// SHA-256 and the chunked-handoff core, for transport-continuity records.
use fluxor_abi::wire::crc32;
pub use fluxor_sdk::cores::session_handoff::*;
pub use fluxor_sdk::crypto::sha256::*;
use fluxor_sdk::crypto::siphash::siphash24;

mod arp;
/// The connection table's storage: inline first block, elastic growth.
mod conn_arena;
/// TCP transport continuity: checkpoint codec, mirror stream, cut-over.
pub mod continuity;
mod csum;
mod dhcp;
mod eth;
/// The datagram flow table: egress-port liveness, verdicts, pins.
mod flows;
/// Held addresses realized from `net.route` HOLD.
mod held;
mod icmp;
mod index;
mod ipv4;
/// IPv6 at the decision seam: header, checksum, address text, ND answers.
mod ipv6;
/// The `net.policy` store, and the tables this instance enforces.
mod policy;
/// `net.route` and `net.policy` served to the node's other modules.
pub mod provider;
/// The `net.route` tables: segments, peer routes, held addresses.
mod route;
/// The send buffers of connections whose consumer keeps no copy.
mod send_pool;
/// Service translation (`net.policy` DNAT, `scope = local`).
mod service;
mod tcp;
mod udp;
/// IPv6 TCP: the TCP machine reached over IPv6 through stand-in addresses.
mod v6t;
pub use v6t::V6tStats;

// ============================================================================
// Constants
// ============================================================================

/// Maximum ethernet frame size
const MAX_FRAME_SIZE: usize = 1536;
/// IPv6 addresses the decision seam can name (`seam_v6`).
const SEAM_V6_MAX: usize = 4;

/// A receive buffer smaller than the MSS this stack advertises is a stack that
/// told its peer to send segments it cannot hold.
///
/// The two constants are coupled in fact and live in different files, so the
/// relation is asserted rather than remembered: 14 bytes of Ethernet header,
/// 20 of IPv4 and 20 of TCP sit in front of the payload, and `tcp::MSS` is what
/// a SYN promises. Shrinking `MAX_FRAME_SIZE` for a constrained target — the
/// obvious lever, worth ~6 KiB of module state on RP2040 — therefore requires
/// clamping `MSS` in the same change. IPv4 guarantees a 576-byte path MTU, so
/// an MSS of 536 is always legal and always deliverable; a 640-byte frame
/// buffer with MSS 536 is standards-clean rather than a compromise.
///
/// Without this, the failure is a stack that completes a handshake and then
/// drops every full-size segment — which presents as a stall, not an error.
const _: () = assert!(tcp::MSS as usize + 14 + 20 + 20 <= MAX_FRAME_SIZE);
// The net_out scratch holds the longest record either port it serves writes.
const _: () = assert!(NET_OUT_MAX_RECORD <= PACKET_FWD_MAX_RECORD);
const _: () =
    assert!(abi::contracts::net::net_proto::data_capacity(NET_OUT_MAX_RECORD) >= tcp::MSS as usize);

/// Largest transmit frame `send_frame` will accept. It stages
/// `[len:u16 LE][frame…]` inside a single buffer, so two bytes of the
/// ceiling belong to the length prefix.
const MAX_TX_FRAME_PAYLOAD: usize = MAX_FRAME_SIZE - 2;

/// The link MTU: the largest IP packet an Ethernet frame carries. With no
/// transmit-side fragmentation it bounds every packet the stack sends.
const LINK_MTU: usize = 1500;
const _: () = assert!(eth::ETH_HEADER_LEN + LINK_MTU <= MAX_TX_FRAME_PAYLOAD);

/// Largest UDP payload one IPv4 packet carries on the link. A datagram past
/// it is refused before any copy (`MESSAGE_TOO_LONG`), never truncated or sent
/// oversize.
const MAX_UDP_TX_PAYLOAD: usize = LINK_MTU - ipv4::IPV4_HEADER_LEN - udp::UDP_HEADER_LEN;

/// Largest TCP payload that fits one transmit frame. The segmenter caps
/// chunks at `tcp::MSS`, which is below this; the bound is the frame
/// builder's own precondition, independent of the caller's arithmetic.
const MAX_TCP_TX_PAYLOAD: usize =
    MAX_TX_FRAME_PAYLOAD - eth::ETH_HEADER_LEN - ipv4::IPV4_HEADER_LEN - tcp::TCP_HEADER_LEN;

/// Largest ICMP message that fits one transmit frame (echo reply is built
/// in place from the request, so the request bounds the reply).
const MAX_ICMP_TX_LEN: usize = MAX_TX_FRAME_PAYLOAD - eth::ETH_HEADER_LEN - ipv4::IPV4_HEADER_LEN;

/// A free slot's index as the conn tables carry it, or this when none is.
const NO_SLOT: i32 = -1;

/// A lane's event channel when the lane is absent or gone.
const NO_CHANNEL: i32 = -1;

/// The largest command payload `net_in` accepts (`NET_IN_ACCEPTS_RECORD`,
/// the port's `accepts_record`, is this plus the header). A frame larger
/// than the reader's buffer is dropped whole. A send block
/// (`tcp_send_buf`) must take one whole, or a command of that size would
/// never leave its lane's channel (`send_pool::BLOCK_DEFAULT`).
#[cfg(target_arch = "aarch64")]
const NET_IN_PAYLOAD_MAX: usize = 8192;
#[cfg(not(target_arch = "aarch64"))]
const NET_IN_PAYLOAD_MAX: usize = 1600;
const _: () = assert!(send_pool::BLOCK_DEFAULT as usize >= NET_IN_PAYLOAD_MAX - 2);

/// Connections the push queue names at once: those with staged bytes or a
/// pending FIN that a step is to try again (`push_staged`). One past it
/// waits for the timer sweep, which visits every connection once a window.
const PUSH_QUEUE: usize = if tcp::MAX_TCP_CONNS < 256 {
    tcp::MAX_TCP_CONNS
} else {
    256
};

/// Bytes a lane's command channel can hold at most: the node's `net_in`
/// ring, the largest a lane is given. A released id is handed out again
/// only once its lane has read this much since the consumer read of the
/// release, or the channel has run empty — either way every command written
/// before then has been read (`release_told_gone`).
#[cfg(target_arch = "aarch64")]
const LANE_RING_BYTES_MAX: u32 = 16384;
#[cfg(not(target_arch = "aarch64"))]
const LANE_RING_BYTES_MAX: u32 = 2048;

// NET_FRAME_HDR (3 bytes: msg_type + len u16 LE) defined in pic_runtime.rs

// Net protocol: the stream surface (`net_proto`) and its sidebands.
use abi::contracts::net::net_proto::{
    flag as net_flag, Bind, Bound, Dial, ErrorOf, RequesterTag, CLOSED_GONE, CLOSED_PEER_FIN,
    CMD_BIND as NET_CMD_BIND, CMD_CLOSE as NET_CMD_CLOSE, CMD_CONNECT_TO as NET_CMD_CONNECT_TO,
    CMD_SEND as NET_CMD_SEND, MSG_ACCEPTED as NET_MSG_ACCEPTED, MSG_BOUND as NET_MSG_BOUND,
    MSG_CLOSED as NET_MSG_CLOSED, MSG_CONNECTED as NET_MSG_CONNECTED, MSG_DATA as NET_MSG_DATA,
    MSG_ERROR as NET_MSG_ERROR, REQUESTER_TAG_NONE,
};
/// The retransmission hand-off with a consumer that keeps its own copy
/// (`stream_retx`, granted as `flag::RETX`): the peer's acknowledgement
/// (`MSG_RETX_ACK`), the request to send again from a sequence number
/// (`MSG_RETX_REQUEST`) and the consumer's answer (`CMD_RETX_RESEND`).
use abi::contracts::net::stream_retx::{
    CMD_RETX_RESEND as NET_CMD_RETX_RESEND, MSG_RETX_ACK as NET_MSG_RETX_ACK,
    MSG_RETX_REQUEST as NET_MSG_RETX_REQUEST,
};

// Datagram surface opcodes share the same `net_in` / `net_out` pair as
// net_proto; the disjoint opcode ranges keep the contracts unambiguous.
// See `crates/fluxor-abi/src/contracts/net/datagram.rs`.

/// Bytes of a `DG_CMD_SEND_TO` payload after its `ep_id`:
/// `[af:1][addr:4][port:2]`.
const DG_V4_DEST_LEN: usize = 1 + 4 + 2;

// ── Multi-homing address table ──────────────────

/// Address-table size. Slot 0 is the primary; slots 1.. are secondaries
/// added via the `addr_ctl` port. Scanned per-frame on the RX path, so the
/// tunable is deliberately small (see the demux comment in `process_ipv4`).
pub use abi::config::ip::MAX_LOCAL_ADDRS;

/// Packets the decision seam may hold at once (`abi::config::ip`). One
/// frame each; exhaustion refuses the next packet rather than displacing a
/// held one.
pub use abi::config::ip::MAX_PACKET_HOLD;

/// Datagram endpoints occupy the first `MAX_DG_ENDPOINTS` connection slots:
/// the wire's `ep_id` is a u8, so the id space binds the endpoint count,
/// not the connection table.
#[cfg(not(feature = "small_table"))]
pub use abi::config::ip::MAX_DG_ENDPOINTS;
/// The `small_table` variant's: DHCP, a log or telemetry sink, and one more,
/// or the profile's count where that is smaller.
#[cfg(feature = "small_table")]
pub const MAX_DG_ENDPOINTS: usize = if abi::config::ip::MAX_DG_ENDPOINTS < 3 {
    abi::config::ip::MAX_DG_ENDPOINTS
} else {
    3
};

// ── Stub resolver ───────────────────────────────

/// Longest name the resolver holds, per cache and pending entry: the
/// protocol maximum (`net_proto::MAX_NAME_LEN`, RFC 1035 presentation form),
/// so every name a dial can carry is held whole. What bounds the tables is
/// their declared entry counts (`dns_cache`, `dns_pending`), not the name.
const DNS_NAME_CAP: usize = abi::contracts::net::net_proto::MAX_NAME_LEN;
/// How long one query waits for its answer before it is sent again or
/// given up on.
const DNS_QUERY_TIMEOUT_MS: u32 = 3000;
/// Queries sent again after a timeout before the dial fails.
const DNS_QUERY_RETRIES: u8 = 1;
/// Answer TTL policy, in seconds: anything but zero is held for at least
/// `DNS_TTL_MIN_S` and at most `DNS_TTL_MAX_S`. A zero TTL is for the
/// transaction in progress only (RFC 1035 §3.2.1): the lookup's own dials
/// take the answer, and it is held for one more use at most — the
/// retransmit of the named datagram that asked — within one query timeout.
const DNS_TTL_MIN_S: u32 = 1;
const DNS_TTL_MAX_S: u32 = 3600;
/// CSPRNG draws for a query id that collides with no query in flight.
const DNS_ID_DRAWS: usize = 8;
/// Scratch for one outbound query: header, a name in label form, the
/// question tail.
const DNS_QUERY_BUF: usize = dns_wire::DNS_HEADER_LEN + DNS_NAME_CAP + 2 + 4;

/// `DnsPending::flags` bits.
const DNS_PEND_ACTIVE: u8 = 0x01;
/// The entry that sent the query and owns its retries; the others sharing
/// its id are dials that joined a lookup already in flight.
const DNS_PEND_LEADER: u8 = 0x02;
/// A lookup that only warms the cache (a named datagram send): nothing is
/// dialled and nothing is reported when it completes or fails.
const DNS_PEND_CACHE_ONLY: u8 = 0x04;
/// The leader is asked again under its next search name on the resolver's
/// next step (`step_resolver`), never from the receive path that took the
/// negative answer: a name service on this node is delivered locally, and
/// a send from inside `udp_demux` would re-enter it.
const DNS_PEND_REASK: u8 = 0x08;
/// The lookup is over (`DnsPending::ended`) and the dial has yet to be given
/// its outcome, its lane's event queue having no room for the answer. The
/// entry asks and shares nothing more; each step tries it again
/// (`resolver_answer`).
const DNS_PEND_SETTLED: u8 = 0x10;

/// One resolved name.
#[repr(C)]
#[derive(Clone, Copy)]
struct DnsCacheEntry {
    name: [u8; DNS_NAME_CAP],
    /// 0 = empty.
    name_len: u8,
    /// 1: a zero-TTL answer, gone at its first use.
    once: u8,
    _pad: u8,
    /// Host-order IPv4, as `remote_ip` holds it.
    addr: u32,
    /// Wall clock past which the entry is stale.
    expires_ms: u32,
}

impl DnsCacheEntry {
    const EMPTY: DnsCacheEntry = DnsCacheEntry {
        name: [0; DNS_NAME_CAP],
        name_len: 0,
        once: 0,
        _pad: 0,
        addr: 0,
        expires_ms: 0,
    };
}

// ── Declared capacities ─────────────────────────
//
// Every table that grows with the node's workloads is sized at construction
// from a declared input (a param), in this module's heap: workload lanes and
// what each holds, the ARP table, the resolver's cache and pending queries.
// Nothing here is a compiled ceiling the node outgrows; a graph that declares
// more gives the instance the heap for it (`heap.arena_bytes`), and one whose
// heap cannot hold what it declared is refused at construction, naming it.

/// Lanes held when the graph declares none: a pi5-class node's workloads, or
/// none at all on an MCU-class target, where there is no workload backend.
#[cfg(target_arch = "aarch64")]
const LANES_DEFAULT: u8 = 16;
#[cfg(not(target_arch = "aarch64"))]
const LANES_DEFAULT: u8 = 0;
/// Datagram endpoints one lane holds when the graph declares no quota.
const LANE_ENDPOINTS_DEFAULT: u8 = 16;
/// Resolver cache entries and pending queries per lane when the graph
/// declares none: room for a search list's expansion.
#[cfg(target_arch = "aarch64")]
const DNS_CACHE_DEFAULT: u8 = 8;
#[cfg(not(target_arch = "aarch64"))]
const DNS_CACHE_DEFAULT: u8 = 2;
#[cfg(target_arch = "aarch64")]
const DNS_PENDING_DEFAULT: u8 = 4;
#[cfg(not(target_arch = "aarch64"))]
const DNS_PENDING_DEFAULT: u8 = 2;

/// The heap cap this module asks for when the graph names none
/// (`module_facts!`'s `arena:`). On aarch64 the heap is elastic — it commits what
/// the tables touch, so the cap is room to declare more, not memory spent;
/// on an MCU-class target it is committed whole, so it is what the defaults
/// need beside the lanes — the tables every instance holds, and the
/// allocation headers of every table, the lanes' among them — and each lane
/// is charged on top (`LANE_HEAP_BYTES`, the manifest's `heap_per_param`).
#[cfg(target_arch = "aarch64")]
const HEAP_DEFAULT_BYTES: u32 = 16 * 1024 * 1024;
#[cfg(not(target_arch = "aarch64"))]
const HEAP_DEFAULT_BYTES: u32 = 2208 + send_pool::POOL_BLOCKS as u32 * send_pool::BLOCK_OVERHEAD;

/// Heap bytes one lane takes at the declared defaults: its state, its
/// entry in the lane table and the owner contexts, its event queue
/// (`lane_events`) and its resolver partition (`dns_cache`, `dns_pending`).
/// The manifest's `heap_per_param` term for `lanes` charges this per lane, so
/// a graph pays for the lanes it wires. On aarch64 the heap is elastic and
/// the term is 0.
#[cfg(not(target_arch = "aarch64"))]
const LANE_HEAP_BYTES: usize = core::mem::size_of::<LaneState>()
    + core::mem::size_of::<NetLane>()
    + core::mem::size_of::<OwnerRctx>()
    + LANE_EVENTS_DEFAULT as usize * core::mem::size_of::<EvSlot>()
    + DNS_CACHE_DEFAULT as usize * core::mem::size_of::<DnsCacheEntry>()
    + DNS_PENDING_DEFAULT as usize * core::mem::size_of::<DnsPending>();
#[cfg(not(target_arch = "aarch64"))]
const _: () = assert!(LANE_HEAP_BYTES == 1972);

/// Heap bytes one decision-seam hold takes: the held frame and its owed-record
/// reference. The manifest's `heap_per_param` term for `packet_holds` charges
/// this per declared hold.
const HOLD_BYTES: usize = core::mem::size_of::<HeldPacket>() + core::mem::size_of::<OwedRef>();
const _: () = assert!(HOLD_BYTES == 1628);
/// The most holds a `pkt_id` can name.
const PACKET_HOLDS_MAX: usize = 1 << abi::contracts::net::packet::PKT_SLOT_BITS;

/// The lanes this provider holds: each consumer's own command/event channel
/// pair, under the owner of the module writing its commands (the node, or
/// the workload the owner plan or an add gives it), attached by the kernel and taken here with `LANE_TAKE`.
/// The kernel reads the capacity from the `lanes` param the manifest's
/// `[lanes]` names as this module is instantiated, and attaches no more, so
/// a lane it attaches is one this module has room for. A lane id is a
/// `u8`: at most 255.
use abi::kernel_abi::lane as net_lane;
use abi::kernel_abi::{LANE_TAKE, OWNER_GRANTS};

/// One lane. Its index (1-based) is the `lane` stamped on every
/// endpoint it opens and every dial it parks; everything keyed by it is
/// cleared when the lane detaches (`lane_close`), so a lane that later takes
/// the same index inherits nothing.
#[derive(Clone, Copy)]
#[repr(C)]
struct NetLane {
    active: u8,
    key: u8,
    owner_slot: u16,
    owner_gen: u32,
    /// The workload writes commands here (this module reads it).
    cmd: i32,
    /// The workload reads events here (this module writes it).
    evt: i32,
    /// The owner's own IPv4 address slot (`LOCAL_SLOT_ANY` when it has
    /// none), cached under the address-table epoch it was looked up in.
    src_slot: u16,
    /// The owner's name-service context (`OWNER_RESOLVER` on `addr_ctl`),
    /// and whether there is one: 1 held, 0 none (the node's own upstream
    /// serves the owner).
    rctx_len: u16,
    src_epoch: u32,
    rctx_state: u8,
    /// 1 once the kernel said the owner is draining (`OP_DRAIN`): the lane
    /// binds nothing new.
    draining: u8,
    /// 1 when every consumer of its events retains what it sends
    /// (`lane_retains`, asked at attach): its connections are granted
    /// `RETX`.
    retx: u8,
    _rctx_pad: u8,
    rctx: [u8; netid::owner_resolver::CONTEXT_MAX],
}

/// An owner's name-service context as `OWNER_RESOLVER` delivered it, kept
/// for the owner's lanes, which may attach after it arrives. `len` 0: a free
/// entry.
#[derive(Clone, Copy)]
#[repr(C)]
struct OwnerRctx {
    owner_slot: u16,
    len: u16,
    owner_gen: u32,
    ctx: [u8; netid::owner_resolver::CONTEXT_MAX],
}

impl OwnerRctx {
    const EMPTY: OwnerRctx = OwnerRctx {
        owner_slot: 0,
        len: 0,
        owner_gen: 0,
        ctx: [0; netid::owner_resolver::CONTEXT_MAX],
    };
}

impl NetLane {
    const EMPTY: NetLane = NetLane {
        active: 0,
        key: 0,
        owner_slot: 0,
        owner_gen: 0,
        cmd: -1,
        evt: -1,
        src_slot: LOCAL_SLOT_ANY,
        rctx_len: 0,
        src_epoch: 0,
        rctx_state: 0,
        draining: 0,
        retx: 0,
        _rctx_pad: 0,
        rctx: [0; netid::owner_resolver::CONTEXT_MAX],
    };
}

/// One lane's own state: its event queue, its fast-path and flow counts,
/// and how much of its command channel it has read. Each lane has its own,
/// so a consumer whose peer stops reading holds up its own events and
/// nobody else's.
#[repr(C)]
struct LaneState {
    /// Fast-path halves the lane holds.
    pairs: u16,
    /// Datagram flows the lane holds (`flows.rs`).
    flows: u16,
    /// Command bytes read from the lane's channel, lifetime (wrapping):
    /// what a released id's reservation measures the lane's reading
    /// against (`TcpConn::lane_mark`).
    bytes_read: u32,
    /// Times the lane's event channel has been found read dry while watched
    /// (`watch_lane_reads`), wrapping, and whether it is watched now: how a
    /// released id knows its consumer has read the `MSG_CLOSED` that ended it.
    evt_emptied: u32,
    evt_watched: bool,
    /// Bytes of the `CMD_SEND` at the channel's head its connection has
    /// already taken: a command larger than the block's room goes in parts,
    /// and stays on the channel until the last part has.
    head_done: u32,
    /// Its event queue: `ev_cap` slots of `ev_slots` from `ev_base`, `ev_count`
    /// of them queued from `ev_head`.
    ev_base: u32,
    ev_head: u16,
    ev_count: u16,
    ev_cap: u16,
    /// Receivers on the lane whose window was updated in the current
    /// sharing epoch, hashed by connection index (`conn_idx & 255`; a
    /// collision undercounts, which only offers a larger share), and the
    /// previous epoch's count: a connection's receive window is a share of
    /// its lane's events ring, and this is how many it is shared between
    /// (`update_rcv_wnd`).
    rx_prev: u16,
    rx_epoch_ms: u32,
    /// When the datagram send at the channel's head began waiting
    /// (`dg_send_waits`), low bit set; 0 when none is waiting.
    dg_wait_ms: u32,
    rx_seen: [u64; 4],
}

/// One dial (or cache warm) waiting on a query.
#[repr(C)]
#[derive(Clone, Copy)]
struct DnsPending {
    name: [u8; DNS_NAME_CAP],
    name_len: u8,
    flags: u8,
    /// The dial, which its `MSG_CONNECTED` / `MSG_ERROR` names; none for a
    /// cache warm.
    dial: Dial,
    /// Retransmissions the leader has made.
    retries: u8,
    /// Destination port of the dial.
    port: u16,
    /// Query id; every entry waiting on the same name shares it.
    id: u16,
    /// Wall clock at which the leader retransmits or gives up.
    deadline_ms: u32,
    /// The lane the dial came from (see `NetLane`); its partition of the
    /// table is the lane's own.
    lane: u8,
    /// Which name of the owner's search list the query is for
    /// ([`SEARCH_BARE`]: the name as dialled).
    search: u8,
    /// Where the query went — the name-service backend, after any service
    /// translation of the owner's server — and the local slot it left from:
    /// an answer is claimed only from there, to there.
    srv_port: u16,
    srv_ip: u32,
    src_slot: u16,
    /// The sidebands granted to the dial (`IpState::dial_flags`).
    dial_flags: u8,
    /// With `DNS_PEND_SETTLED`, how the lookup ended: 0, the name's address in
    /// `srv_ip`, or the answer the dial fails with.
    ended: i8,
    /// Wall clock at which the dial is given up (`IpState::dial_by_ms`).
    dial_by_ms: u32,
}

/// `DnsPending::search`: the name as dialled, not expanded.
const SEARCH_BARE: u8 = u8::MAX;

/// Hash index over the connection table: twice the table, so chains stay
/// short (`index.rs`).
const CONN_INDEX_SIZE: usize = tcp::MAX_TCP_CONNS * 2;
/// Hash index over the local-address table: four times the table, since
/// it is small and every inbound packet demuxes through it.
const ADDR_INDEX_SIZE: usize = MAX_LOCAL_ADDRS * 4;
/// Listening TCP slots tracked by list: a SYN is matched against these,
/// never against the whole table.
const MAX_LISTENERS: usize = if tcp::MAX_TCP_CONNS < 1024 {
    tcp::MAX_TCP_CONNS
} else {
    1024
};
/// Per-port reference counts, so "is this port bound?" is a load. Only
/// worth 128 KiB where the table is large enough for a scan to matter;
/// the small profiles keep the scan.
const PORT_REF_ENTRIES: usize = if tcp::MAX_TCP_CONNS >= 4096 { 65536 } else { 1 };
/// Sources whose half-open count is tracked individually.
///
/// Sized against the half-open ceiling rather than a round number, at the
/// same 2:1 the connection index keeps, because the entries are consumed
/// by DISTINCT sources and a flood is distinct sources by definition. A
/// table smaller than the ceiling fills, and a full table has no free
/// entry to stop a probe at: `source_enter` then walks the whole thing and
/// reports nothing, so the per-source gauge goes blind during exactly the
/// flood it exists to measure. Eight bytes an entry, against a connection
/// table three orders larger.
const HO_SRC_ENTRIES: usize = if tcp::MAX_TCP_CONNS >= 4096 {
    tcp::MAX_TCP_CONNS
} else {
    16
};
const _: () = assert!(HO_SRC_ENTRIES >= tcp::MAX_TCP_CONNS);
const _: () = assert!(HO_SRC_ENTRIES.is_power_of_two());
/// The TCP timer window: every connection's timers advance once per
/// window, in slices spread across it.
const TCP_SWEEP_WINDOW_MS: u32 = 50;
/// Most connections one step's slice of the timer sweep visits. The
/// proportional slice normally visits a few hundred; this is the ceiling
/// it meets after a stall, when the whole window is owed at once — a
/// full table in one step is a multi-millisecond step on a table whose
/// records are cache misses, and the step guard would end the module for
/// it. The sweep lags a stall by at most `MAX_TCP_CONNS / SWEEP_SLICE_MAX`
/// steps instead.
const SWEEP_SLICE_MAX: usize = 1024;

/// How the timer sweep keeps up with its windows. After a stall nothing may
/// fire at once: what arrived meanwhile is still on the rings, and the
/// consumers were not run either.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum SweepPace {
    /// Each pass comes in its window, and fires what is due. A stall, two
    /// windows gone by before a slice, holds the fire.
    OnTime = 0,
    /// A stall ended less than a window before the pass began: it counts
    /// and fires nothing.
    Held = 1,
    /// No pass has been on time since the hold: each fires, however late,
    /// so a stack that is always late keeps its timers.
    Late = 2,
}

/// Handshakes held back by neighbour resolution, remembered so an ARP
/// reply retries exactly those rather than walking the table. The timer
/// sweep retries an unsent handshake every tick regardless, so a full
/// list costs latency, never correctness.
const ARP_WAIT_MAX: usize = 64;

/// Wildcard local-address slot — re-exported from `tcp` so the two modules
/// agree on the sentinel used by `TcpConn::local_slot` / `find_conn_indexed`.
use tcp::LOCAL_SLOT_ANY;

/// `LocalAddr::flags` bits.
const ADDR_FLAG_PRIMARY: u8 = 0x01;
/// The address emits: frames are sourced from it and ARP for it answered.
/// Clear = fenced. The primary is always armed.
const ADDR_FLAG_ARMED: u8 = 0x02;
/// A held address (`net.route` HOLD, `held.rs`): installed and fenced by
/// this module from the table, its token kept here.
const ADDR_FLAG_HELD: u8 = 0x04;
/// That another station claims the address has been logged (once per
/// install; the defence itself continues, and every claim is counted).
const ADDR_FLAG_CONFLICT_LOGGED: u8 = 0x10;

/// How often an armed address another station claims by ARP is defended
/// with a gratuitous reply (RFC 5227 §2.4's DEFEND_INTERVAL): one per
/// address per ten seconds, however many claims arrive.
const ARP_DEFEND_MS: u32 = 10_000;

/// Echo replies answered per second, IPv4 and IPv6 together: an echo is
/// answered at the request's size, so the allowance bounds what a spoofed
/// source can draw.
const ECHO_REPLIES_PER_S: u8 = 32;

/// One configured local address. 16-byte address with IPv4 in the first four
/// bytes (network order), matching the workload CREATE-header convention so
/// IPv6 later is a parser/ND project, not a layout migration. Fields are
/// reordered from the RFC's prose for tight `repr(C)` packing; the wire
/// `addr_ctl` payload is parsed field-by-field, so struct layout is
/// internal-only.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct LocalAddr {
    /// 16-byte address, IPv4 in bytes 0..4 (network order).
    pub addr: [u8; 16],
    /// Emission token minted at install; presented by `ADDR_ARM` /
    /// `ADDR_FENCE`. Fresh per install and per boot.
    pub token: [u8; 16],
    /// Install generation, monotonic per module instance.
    pub generation: u32,
    /// Owning workload tag (0 = host/system — a legitimate owner, not a
    /// sentinel). Enforced on bind and on source selection: an owner's
    /// bind serves exactly the addresses whose `owner_tag` matches, of both
    /// families, an owned secondary (`owner_tag != 0`) is never served by a
    /// host wildcard listener, and an owner's traffic leaves only from its
    /// own addresses (`bind_serves`, `lane_source`, `endpoint_source`). Set
    /// via the `addr_ctl` `IP_ADDR_ADD` payload by the trusted single writer.
    pub owner_tag: u16,
    pub prefix_len: u8,
    pub flags: u8,
    /// A held address's fence evidence: the frame count at the cutoff and
    /// what the boundary is (`net::identity::cutoff`), or `FENCE_OPEN` while
    /// the driver is still being asked whether the wire is quiet.
    pub fence_cutoff: u64,
    pub fence_kind: u8,
    pub _fence_pad: u8,
    /// The `net.route` segment the address joined (`ADDR_ADD`'s trailer;
    /// 0: none). A segment an address joined is not removed or re-shaped
    /// under it (`BUSY` on the SEGMENTS replace).
    pub segment: u16,
    pub fence_deadline_ms: u32,
    /// The generation of the owner `owner_tag` names (0 for the node): an
    /// address is that owner's and no later owner's of the slot. Released
    /// when that owner's lanes detach, and when the slot is seen held by
    /// another generation (`release_stale_owner`).
    pub owner_gen: u32,
    /// When the address was last defended against another station's ARP
    /// claim (`ARP_DEFEND_MS` between defences; 0: never).
    pub defended_ms: u32,
}

/// `LocalAddr::fence_kind`: a fence whose boundary is not settled yet.
const FENCE_OPEN: u8 = 0xFF;

impl LocalAddr {
    pub const fn empty() -> Self {
        Self {
            addr: [0u8; 16],
            token: [0u8; 16],
            generation: 0,
            owner_tag: 0,
            prefix_len: 0,
            flags: 0,
            fence_cutoff: 0,
            fence_kind: 0,
            _fence_pad: 0,
            segment: 0,
            fence_deadline_ms: 0,
            owner_gen: 0,
            defended_ms: 0,
        }
    }

    /// A slot is in use when its IPv4 word is non-zero (addresses are IPv4).
    #[inline(always)]
    fn is_active(&self) -> bool {
        (self.addr[0] | self.addr[1] | self.addr[2] | self.addr[3]) != 0
    }

    /// Decode the IPv4 address as the host-order `u32` the stack compares
    /// against `ip_hdr.dst_ip` and stamps into headers.
    #[inline(always)]
    fn ipv4(&self) -> u32 {
        u32::from_be_bytes([self.addr[0], self.addr[1], self.addr[2], self.addr[3]])
    }

    #[inline(always)]
    fn set_ipv4(&mut self, ip: u32) {
        let b = ip.to_be_bytes();
        self.addr[0] = b[0];
        self.addr[1] = b[1];
        self.addr[2] = b[2];
        self.addr[3] = b[3];
    }
}

/// `addr_ctl` port opcodes — the shared `net::identity` control contract
/// (`crates/fluxor-abi/src/contracts/net/identity.rs`). This module is one *provider* of
/// that contract; the workload creator (or an address coordinator) is its
/// writer. Both sides reference these same constants, so the opcodes and
/// payload layout have a single source of truth.
///   ADDR_ADD payload: [addr:16][prefix_len:1][owner_tag:2 LE][flags:1]?[segment:2 LE]?
///   ADDR_DEL payload: [addr:16]
use abi::contracts::net::identity as netid;
const IP_ADDR_ADD: u8 = netid::ADDR_ADD;
const IP_ADDR_DEL: u8 = netid::ADDR_DEL;
const IP_OWNER_RESOLVER: u8 = netid::OWNER_RESOLVER;
const IP_ADDR_ARM: u8 = netid::ADDR_ARM;
const IP_ADDR_FENCE: u8 = netid::ADDR_FENCE;
/// Emission events to the address-control writer (out[5]).
const ADDR_EVT_PORT: u8 = 5;
/// The VIP authority's verdicts (in[5]) and the token checks to it (out[7]).
const AUTH_RSP_PORT: u8 = 5;
const AUTH_REQ_PORT: u8 = 7;
/// THIS module's input-port indices (module-local facts, matching
/// `manifest.toml`).
const ADDR_CTL_PORT: u8 = 2;
/// Pre-transport decision-seam ports of the packet contract
/// (`crates/fluxor-abi/src/contracts/net/packet.rs`):
/// dispositions in, decision records out, forwarded frames out.
const PACKET_IN_PORT: u8 = 3;
const PACKET_OUT_PORT: u8 = 3;
const PACKET_FWD_PORT: u8 = 4;

/// `packet_decision` values.
const PKT_DECISION_OFF: u8 = 0;
const PKT_DECISION_PRE_TRANSPORT: u8 = 1;

/// Largest control frame an event queue holds: the longer of the peer
/// report (`MSG_PEER`) and the trace context (`MSG_TRACE_CTX`), with the
/// 3-byte header. Every other queued frame is shorter; MSG_DATA goes through
/// its own per-connection backpressure path.
const NET_OUT_FRAME_MAX: usize = NET_FRAME_HDR
    + if abi::contracts::net::net_proto::PEER_LEN > abi::contracts::net::stream_trace::CTX_LEN {
        abi::contracts::net::net_proto::PEER_LEN
    } else {
        abi::contracts::net::stream_trace::CTX_LEN
    };

const _: () = assert!(
    NET_FRAME_HDR + abi::contracts::net::stream_credit::CREDIT_LEN <= NET_OUT_FRAME_MAX
        && NET_FRAME_HDR + abi::contracts::net::stream_retx::ACK_LEN <= NET_OUT_FRAME_MAX
);

/// One queued control frame.
#[repr(C)]
#[derive(Clone, Copy)]
struct EvSlot {
    len: u8,
    frame: [u8; NET_OUT_FRAME_MAX],
}

/// Each lane's event queue, its reserved floor, when the graph declares none
/// (`lane_events`). A stream is announced only with a slot free for each
/// frame of its announcement (`MSG_ACCEPTED` or `MSG_CONNECTED`, its peer
/// report, and its trace context and first send limit where granted), and
/// a command's answer takes two at most.
const LANE_EVENTS_DEFAULT: u8 = 8;
/// Fast-path halves one lane holds at once when the graph declares none
/// (`lane_pairs`).
const LANE_PAIRS_DEFAULT: u8 = 16;
/// Free slots in a lane's event queue below which its command intake
/// pauses: a command's answer is at most two frames (`MSG_CONNECTED` and
/// its peer report).
const LANE_EVENT_HEADROOM: usize = 2;

/// `TcpConn::pending_close_notify` codes — non-zero values identify
/// which helper `step_tcp_timers` retries once `net_out_chan` has
/// space.
const NOTIFY_NONE: u8 = 0;
const NOTIFY_CLOSED: u8 = 1;
const NOTIFY_ERROR_REFUSED: u8 = 2;
/// Successful outbound connect whose `MSG_CONNECTED` couldn't be delivered yet
/// — retried so a waiter always learns it connected (conn stays Established).
const NOTIFY_CONNECTED: u8 = 3;
/// Connect timeout (`TIMED_OUT`) whose `MSG_ERROR` couldn't be delivered yet —
/// retried, then the slot frees (conn is `Closed`).
const NOTIFY_ERROR_TIMEOUT: u8 = 4;
/// A connect whose local address was removed before it completed
/// (`UNREACHABLE`); retried, then the slot frees (conn is `Closed`).
const NOTIFY_ERROR_UNREACH: u8 = 5;
/// The peer's FIN whose `MSG_CLOSED` (`CLOSED_PEER_FIN`) couldn't be
/// delivered yet — retried; the connection stays open for the consumer to
/// send on. `NOTIFY_CLOSED` is the connection gone (`CLOSED_GONE`).
const NOTIFY_PEER_FIN: u8 = 6;
/// Our RST, owed to a connection that is being reset (an abortive
/// `CMD_CLOSE`, its lane gone) but whose standby must hold the reset first
/// (`continuity::rst_gate`): the slot is latched `Closed` — inert, every
/// segment absorbed — and the sweep sends the RST and frees it once the
/// gate opens. Its consumer, if any, is told `CLOSED_GONE` then.
const NOTIFY_RESET: u8 = 7;
/// As `NOTIFY_RESET`, for a connection whose consumer is gone with its lane:
/// nobody is told.
const NOTIFY_RESET_QUIET: u8 = 8;
/// A released slot whose consumer was told `CLOSED_GONE` before it sent
/// `CMD_CLOSE`, and has read the notice: held — `Closed`, unindexed, refused
/// by the allocator — for that close or `CLOSE_WAIT_TICKS`, whichever comes
/// first (`release_told_gone`). `9` is `continuity::NOTIFY_SHADOW_RESERVED`.
const NOTIFY_ID_RESERVED: u8 = 10;
/// As `NOTIFY_ID_RESERVED`, with the notice not yet known to be read: the
/// grace starts when it is, or after `CLOSED_UNREAD_TICKS`.
const NOTIFY_ID_UNREAD: u8 = 11;
/// TCP timer ticks per second (`step_tcp_timers` advances every 50 ms).
const TCP_TIMER_HZ: u16 = 20;
/// CloseWait bound: the peer has closed and the consumer has not answered
/// with CMD_CLOSE. net_proto's release rule (`CLOSED_ID_GRACE_MS`, 5 s) — the
/// consumer may still close within it and never hits a newcomer; after it
/// this module finishes the close itself so a consumer that never answers
/// cannot leak the slot. Unbounded, this is a slow table leak with a hard
/// end: 254 client-closed connections fill the 256-slot table and every SYN
/// after them is dropped `no_slot`.
const CLOSE_WAIT_TICKS: u16 = (abi::contracts::net::net_proto::CLOSED_ID_GRACE_MS / 50) as u16;
/// The longest a released id waits for its consumer to read the `MSG_CLOSED`
/// that ended it, in 50 ms ticks: 60 s. A consumer that has stopped reading
/// for good must not keep the slot with it.
const CLOSED_UNREAD_TICKS: u16 = 1200;

/// A TCP-conn slot is free for re-allocation only when it's `Closed`
/// AND no close-notification latch is still pending — reusing a
/// latched slot would strand the consumer's `MSG_CLOSED` /
/// `MSG_ERROR`.
#[inline(always)]
fn slot_is_free(conn: &tcp::TcpConn) -> bool {
    conn.state == tcp::TcpState::Closed && conn.pending_close_notify == NOTIFY_NONE
}

// ── Table lookup structures (`index.rs`) ────────────────────────────
//
// Every connection that becomes keyed — accepted, cookie-installed,
// connected, bound, or paired for loopback — passes through
// `conn_index_insert` once its fields are set, and every slot release
// passes through `conn_reset`. Those two are the whole maintenance
// surface; lookups validate what they find, so a stale entry can never
// yield a wrong hit, only a longer probe.

/// A connection's index key.
#[inline]
/// The key a connection is indexed under.
///
/// Every field here is immutable for as long as the slot is indexed:
/// `conn_index_insert` runs after they are set and `conn_reset` computes
/// the hash before it clears them, and the removal path rehashes the
/// entries it shifts. A field changed in between would give a different
/// bucket than the one the entry sits in, and the entry would be moved off
/// its own chain rather than found.
fn conn_key_of(c: &tcp::TcpConn) -> index::ConnKey {
    index::ConnKey {
        remote_ip: c.remote_ip,
        remote_port: c.remote_port,
        local_port: c.local_port,
        local_slot: c.local_slot,
    }
}

/// Whether a connection is looked up by 4-tuple: anything with a remote
/// that is neither a listener nor a datagram endpoint.
#[inline]
fn conn_is_keyed(c: &tcp::TcpConn) -> bool {
    !c.is_datagram && c.remote_ip != 0 && c.state != tcp::TcpState::Listen
}

/// Every connection on one listener holds a reference to that listener's
/// port, so a single port's count reaches the whole connection table plus
/// the listener itself. The counter is wider than that sum can be: a
/// saturating add that clamped would lose a reference, and the matching
/// subtractions would then take a port to zero while something was still
/// bound to it — which reads as free.
const _: () = assert!(tcp::MAX_TCP_CONNS < u32::MAX as usize);

#[inline]
unsafe fn port_ref_inc(s: &mut IpState, port: u16) {
    if PORT_REF_ENTRIES > 1 {
        let e = &mut *s.port_ref.as_mut_ptr().add(port as usize);
        *e = e.saturating_add(1);
    }
}

#[inline]
unsafe fn port_ref_dec(s: &mut IpState, port: u16) {
    if PORT_REF_ENTRIES > 1 {
        let e = &mut *s.port_ref.as_mut_ptr().add(port as usize);
        *e = e.saturating_sub(1);
    }
}

unsafe fn listener_add(s: &mut IpState, idx: usize) {
    let mut i = 0;
    while i < MAX_LISTENERS {
        if s.listeners[i] == 0 {
            s.listeners[i] = idx as u32 + 1;
            return;
        }
        i += 1;
    }
}

unsafe fn listener_remove(s: &mut IpState, idx: usize) {
    let want = idx as u32 + 1;
    let mut i = 0;
    while i < MAX_LISTENERS {
        if s.listeners[i] == want {
            s.listeners[i] = 0;
            return;
        }
        i += 1;
    }
}

/// One more half-open connection from `ip`.
unsafe fn half_open_enter(s: &mut IpState, ip: u32) {
    s.tcp_half_open = s.tcp_half_open.saturating_add(1);
    if s.tcp_half_open > s.tcp_half_open_max {
        s.tcp_half_open_max = s.tcp_half_open;
    }
    match index::source_enter(&mut s.ho_src, ip) {
        Some(n) => {
            if n > s.tcp_half_open_src_max {
                s.tcp_half_open_src_max = n;
            }
        }
        None => s.ho_src_untracked = s.ho_src_untracked.wrapping_add(1),
    }
}

/// One fewer half-open connection from `ip`.
unsafe fn half_open_leave(s: &mut IpState, ip: u32) {
    s.tcp_half_open = s.tcp_half_open.saturating_sub(1);
    index::source_leave(&mut s.ho_src, ip);
}

/// Register a connection whose fields are now set: index it by tuple,
/// list it if it listens, count its port, count it if half-open.
unsafe fn conn_index_insert(s: &mut IpState, idx: usize) {
    let (keyed, hash, listens, local_port, half_open, remote_ip) = {
        let c = &*s.tcp_conns.ptr(idx);
        (
            conn_is_keyed(c),
            conn_key_of(c).hash(s.index_seed),
            c.state == tcp::TcpState::Listen && !c.is_datagram,
            c.local_port,
            c.state == tcp::TcpState::SynReceived && !c.half_open_counted,
            c.remote_ip,
        )
    };
    if keyed {
        let _ = index::insert(&mut s.conn_index, hash, idx);
    }
    if listens {
        listener_add(s, idx);
    }
    if local_port != 0 {
        port_ref_inc(s, local_port);
    }
    if half_open {
        (*s.tcp_conns.ptr_mut(idx)).half_open_counted = true;
        half_open_enter(s, remote_ip);
    }
}

/// A half-open connection completed or was abandoned: stop counting it.
unsafe fn conn_leave_half_open(s: &mut IpState, idx: usize) {
    let c = &mut *s.tcp_conns.ptr_mut(idx);
    if c.half_open_counted {
        c.half_open_counted = false;
        let ip = c.remote_ip;
        half_open_leave(s, ip);
    }
}

/// Release a slot: unindex whatever it was, then reset it. Removal is by
/// what the slot holds, not by its state — a slot latched `Closed` for a
/// pending notification is still indexed until here.
unsafe fn conn_reset(s: &mut IpState, idx: usize) {
    // A fast-path half released on its own (its lane went, the table was
    // reset under it) takes its partner's link with it: the partner is
    // closed and its consumer told, by the sweep that retries close
    // notifications, rather than left pointing at a slot the next
    // connection will take.
    if idx < tcp::MAX_TCP_CONNS && *s.loopback_peer.as_ptr().add(idx) >= 0 {
        let p = *s.loopback_peer.as_ptr().add(idx) as usize;
        loopback_unpair(s, idx);
        if p < s.tcp_conns.len() {
            let pc = &mut *s.tcp_conns.ptr_mut(p);
            if pc.state != tcp::TcpState::Closed {
                pc.state = tcp::TcpState::Closed;
                pc.pending_close_notify = if pc.pending_close_notify == NOTIFY_CONNECTED {
                    NOTIFY_ERROR_UNREACH
                } else {
                    NOTIFY_CLOSED
                };
            }
        }
    }
    // What the connection had staged and not sent goes with it: the next
    // connection in the slot — another workload's, possibly — must not
    // send it.
    push_forget(s, idx);
    {
        let c = &*s.tcp_conns.ptr(idx);
        if c.is_datagram && (c.egress_port != 0 || c.lane != 0) {
            let e = c.egress_port;
            if e != 0 {
                port_ref_dec(s, e);
            }
            if idx < MAX_DG_ENDPOINTS {
                flows::release_endpoint(s, idx as u8);
            }
        }
    }
    let (is_datagram, remote_ip, local_port, hash, half_open) = {
        let c = &*s.tcp_conns.ptr(idx);
        (
            c.is_datagram,
            c.remote_ip,
            c.local_port,
            conn_key_of(c).hash(s.index_seed),
            c.half_open_counted,
        )
    };
    if !is_datagram && remote_ip != 0 {
        // The shift needs each moved entry's own bucket, and the entries
        // are slots — so the table is read through a raw pointer taken
        // before the index is borrowed. The two do not overlap: the index
        // holds slot numbers, never connections.
        let conns = &s.tcp_conns;
        let seed = s.index_seed;
        let _ = index::remove(&mut s.conn_index, hash, idx, |slot| {
            conn_key_of(&*conns.ptr(slot)).hash(seed)
        });
    }
    if !is_datagram && local_port != 0 {
        listener_remove(s, idx);
    }
    if local_port != 0 {
        port_ref_dec(s, local_port);
    }
    if half_open {
        half_open_leave(s, remote_ip);
    }
    continuity::note_release(s, idx);
    continuity::on_conn_released(s, idx);
    sbuf_release(s, idx);
    *s.tcp_conns.ptr_mut(idx) = tcp::TcpConn::new();
    dg_index_refresh(s, idx);
    free_push(s, idx);
}

/// Slots examined by one rebuild slice of the free stack. A step of this
/// module must not grow with the table (see `SWEEP_SLICE_MAX`): when the
/// stack is empty — the table is full, or a slot was released by a path
/// that did not push it — one slice per step rebuilds it, and an
/// allocation that finds nothing in the slice is refused for this step.
const ALLOC_SCAN_SLICE: usize = 256;

/// The first slot TCP takes. The first `MAX_DG_ENDPOINTS` slots are the
/// only ones a datagram endpoint can take (its `ep_id` is a u8), so TCP
/// prefers the slots beyond that window and falls back into it only when
/// the rest is full — otherwise a SYN flood, or simply a busy server, would
/// leave no endpoint bindable. On a profile whose table is no larger than
/// the window there is no "beyond".
const fn tcp_slot_lo() -> usize {
    if MAX_DG_ENDPOINTS < tcp::MAX_TCP_CONNS {
        MAX_DG_ENDPOINTS
    } else {
        0
    }
}

/// Release slot `idx` once its consumer has been told `CLOSED_GONE`.
///
/// net_proto's release rule reserves a closed connection's id for the
/// consumer's `CMD_CLOSE`. A consumer that has already closed is done with
/// the id and the slot frees now. One that has not — the peer reset the
/// connection, or it timed out, under the consumer — will answer the notice
/// with `CMD_CLOSE`, and were the slot handed to the next SYN that close
/// would end the newcomer. So the slot is released (unindexed, its tuple
/// reusable at once) but held from the allocator until the close arrives.
///
/// A consumer that never closes is waited for in two parts. First until it
/// has read the notice (`NOTIFY_ID_UNREAD`): a consumer behind on its events
/// still takes the connection for open, and what it sends is for the old one.
/// Then for `CLOSE_WAIT_TICKS` and, past them, until the lane has read every
/// command written by the time the notice was read (`NOTIFY_ID_RESERVED`,
/// `reservation_may_end`): a `CMD_SEND` for the old connection still on the
/// channel would otherwise reach the next connection in the slot.
unsafe fn release_told_gone(s: &mut IpState, idx: usize) {
    let consumer_closed = (*s.tcp_conns.ptr(idx)).consumer_closed;
    let lane = (*s.tcp_conns.ptr(idx)).lane;
    conn_reset(s, idx);
    if !consumer_closed {
        let mark = watch_lane(s, lane);
        let c = &mut *s.tcp_conns.ptr_mut(idx);
        c.pending_close_notify = NOTIFY_ID_UNREAD;
        c.retransmit_timer = 0;
        c.lane = lane;
        c.lane_mark = mark;
    }
}

/// Have the steps to come look for `lane`'s event channel read dry
/// (`watch_lane_reads`): the count of times it has been, which moves once
/// everything written or queued for the lane by now has been read.
unsafe fn watch_lane(s: &mut IpState, lane: u8) -> u32 {
    let Some(st) = lane_state(s, lane) else {
        return 0;
    };
    if !st.evt_watched {
        st.evt_watched = true;
        s.evt_watches = s.evt_watches.saturating_add(1);
    }
    st.evt_emptied
}

/// Count each watched lane whose consumer has read its event channel dry,
/// and watch it no more. Looked at as a step begins, before it writes
/// anything: on a lane kept busy that is when the consumer has had its turn.
/// A lane that has gone has nobody left to read it.
unsafe fn watch_lane_reads(s: &mut IpState) {
    if s.evt_watches == 0 {
        return;
    }
    let mut lane = 1u8;
    while lane <= s.lane_cap {
        let ch = lane_evt(s, lane);
        if let Some(st) = lane_state(s, lane).filter(|st| st.evt_watched) {
            let read = ch < 0 || {
                let p = ((*s.syscalls).channel_poll)(ch, POLL_IN);
                st.ev_count == 0 && p >= 0 && (p as u32 & POLL_IN) == 0
            };
            if read {
                st.evt_watched = false;
                st.evt_emptied = st.evt_emptied.wrapping_add(1);
                s.evt_watches = s.evt_watches.saturating_sub(1);
            }
        }
        if lane == u8::MAX {
            break;
        }
        lane += 1;
    }
}

/// Whether the consumer of released id `idx` has read the `MSG_CLOSED` that
/// ended it, or has had `CLOSED_UNREAD_TICKS` to.
unsafe fn end_was_read(s: &IpState, idx: usize) -> bool {
    let c = &*s.tcp_conns.ptr(idx);
    c.retransmit_timer >= CLOSED_UNREAD_TICKS
        || lane_state(s, c.lane).is_none_or(|st| st.evt_emptied != c.lane_mark)
}

/// The consumer has read that connection `idx` is gone: its grace to close
/// it starts.
unsafe fn start_id_grace(s: &mut IpState, idx: usize) {
    let lane = (*s.tcp_conns.ptr(idx)).lane;
    let mark = lane_state(s, lane).map_or(0, |st| st.bytes_read);
    let c = &mut *s.tcp_conns.ptr_mut(idx);
    c.pending_close_notify = NOTIFY_ID_RESERVED;
    c.retransmit_timer = 0;
    c.lane_mark = mark;
}

/// Whether a reserved id's grace has run and its lane has read past every
/// command that could name it: the channel is empty, or the lane has read a
/// ring's worth since the grace began. A lane that is gone has nothing
/// unread.
unsafe fn reservation_may_end(s: &IpState, idx: usize) -> bool {
    let c = &*s.tcp_conns.ptr(idx);
    if c.retransmit_timer < CLOSE_WAIT_TICKS {
        return false;
    }
    let Some(st) = lane_state(s, c.lane) else {
        return true;
    };
    if st.bytes_read.wrapping_sub(c.lane_mark) >= LANE_RING_BYTES_MAX {
        return true;
    }
    match lane_at(s, c.lane) {
        Some(l) if l.active != 0 => {
            let sys = &*s.syscalls;
            (sys.channel_poll)(l.cmd, POLL_IN) & POLL_IN as i32 == 0
        }
        _ => true,
    }
}

/// End an id reservation (`release_told_gone`): the slot frees.
unsafe fn end_id_reservation(s: &mut IpState, idx: usize) {
    (*s.tcp_conns.ptr_mut(idx)).pending_close_notify = NOTIFY_NONE;
    free_push(s, idx);
}

/// Return a released TCP slot to the free queue, behind every slot
/// already waiting.
unsafe fn free_push(s: &mut IpState, idx: usize) {
    if idx < tcp_slot_lo() || idx >= s.tcp_conns.len() {
        return;
    }
    let len = s.free_len as usize;
    if len < tcp::MAX_TCP_CONNS {
        let at = (s.free_head as usize + len) % tcp::MAX_TCP_CONNS;
        *s.free_slots.as_mut_ptr().add(at) = idx as u16;
        s.free_len = (len + 1) as u32;
    }
}

/// Take free slots from the queue's head until one is actually free. A
/// stale entry — a slot the queue names that something else has since
/// taken — is skipped.
unsafe fn free_pop(s: &mut IpState) -> Option<usize> {
    while s.free_len > 0 {
        let idx = *s.free_slots.as_ptr().add(s.free_head as usize) as usize;
        s.free_head = ((s.free_head as usize + 1) % tcp::MAX_TCP_CONNS) as u32;
        s.free_len -= 1;
        if idx < s.tcp_conns.len() && slot_is_free(&*s.tcp_conns.ptr(idx)) {
            return Some(idx);
        }
    }
    None
}

/// Back one more chunk of the connection table from the elastic region
/// and put every slot in it on the free stack. `false` at the ceiling or
/// on a denial (counted in `tcp_conns.denials`).
unsafe fn grow_conn_table(s: &mut IpState) -> bool {
    let old_len = s.tcp_conns.len();
    if !s.tcp_conns.grow(&*s.syscalls) {
        return false;
    }
    // Queued low to high so the chunk hands out its lowest slot first.
    let mut i = old_len;
    while i < s.tcp_conns.len() {
        free_push(s, i);
        i += 1;
    }
    true
}

/// A free connection slot for TCP, in constant time: the free stack is
/// popped, and only when it is empty does one bounded slice of the table
/// get scanned — once per step — to rebuild it. A full table refuses
/// every arrival at the cost of that one slice, never a walk of the table
/// per SYN; a walk per SYN at the ceiling is a multi-millisecond step the
/// guard would end the module for. Backs one more chunk when every backed
/// slot is taken.
unsafe fn alloc_free_slot(s: &mut IpState) -> Option<usize> {
    alloc_slot(s, true)
}

/// [`alloc_free_slot`] restricted, when `!grow`, to the backed slots beyond
/// the datagram window. A passive open never grows the table or borrows
/// the window: a half-open connection is a peer's claim, not a completed
/// handshake, and a flood of them must hold neither the elastic region
/// every other pool shares nor the slots datagram binds are made from.
unsafe fn alloc_slot(s: &mut IpState, grow: bool) -> Option<usize> {
    if let Some(i) = free_pop(s) {
        return Some(i);
    }
    if s.alloc_scan_step == s.step_count {
        return None;
    }
    s.alloc_scan_step = s.step_count;
    let lo = tcp_slot_lo();
    // The backed span only: slots past `len()` have no storage yet.
    let span = s.tcp_conns.len() - lo;
    if span > 0 {
        let start = s.alloc_scan_cursor as usize % span;
        let mut n = 0;
        while n < ALLOC_SCAN_SLICE.min(span) {
            let i = lo + (start + n) % span;
            if slot_is_free(&*s.tcp_conns.ptr(i)) {
                free_push(s, i);
            }
            n += 1;
        }
        s.alloc_scan_cursor = ((start + n) % span) as u32;
        s.alloc_scanned = s.alloc_scanned.wrapping_add(n as u32);
        if let Some(i) = free_pop(s) {
            return Some(i);
        }
    }
    // Every backed slot beyond the window is taken. A passive open stops
    // here: it neither backs a chunk nor borrows the datagram window, and
    // is answered from a cookie instead.
    if !grow {
        return None;
    }
    // Back one more chunk (all of it free) before falling into the window.
    // Control-plane only — this runs once the stack and its rebuild slice
    // are both empty.
    if grow_conn_table(s) {
        if let Some(i) = free_pop(s) {
            return Some(i);
        }
    }
    // The datagram window, last.
    let mut i = 0;
    while i < lo {
        if slot_is_free(&*s.tcp_conns.ptr(i)) {
            s.alloc_scanned = s.alloc_scanned.wrapping_add(i as u32 + 1);
            return Some(i);
        }
        i += 1;
    }
    s.alloc_scanned = s.alloc_scanned.wrapping_add(lo as u32);
    None
}

/// The connection an inbound segment belongs to, by index.
///
/// `local_slot` adds the local-address axis: the same 4-tuple reached at two
/// different local addresses is two distinct connections. A connection on a
/// concrete local slot matches only that slot; one carrying
/// `LOCAL_SLOT_ANY` (a wildcard listener's accept) matches any, so both keys
/// are tried. With a single configured address every connection latches
/// slot 0 and every inbound segment resolves to slot 0, so the axis is inert
/// and the match is the port-only one.
unsafe fn find_conn_indexed(
    s: &IpState,
    remote_ip: u32,
    remote_port: u16,
    local_port: u16,
    local_slot: u16,
) -> Option<usize> {
    let conns = &s.tcp_conns;
    let matches = |slot: usize, want_slot: u16| {
        let c = &*conns.ptr(slot);
        c.is_active()
            && c.remote_ip == remote_ip
            && c.remote_port == remote_port
            && c.local_port == local_port
            && c.local_slot == want_slot
    };
    let seed = s.index_seed;
    let key = index::ConnKey {
        remote_ip,
        remote_port,
        local_port,
        local_slot,
    };
    if let Some(i) = index::lookup(&s.conn_index, key.hash(seed), |slot| {
        matches(slot, local_slot)
    }) {
        return Some(i);
    }
    if local_slot == LOCAL_SLOT_ANY {
        return None;
    }
    let any = index::ConnKey {
        local_slot: LOCAL_SLOT_ANY,
        ..key
    };
    index::lookup(&s.conn_index, any.hash(seed), |slot| {
        matches(slot, LOCAL_SLOT_ANY)
    })
}

/// Whether a slot latched for our RST (`NOTIFY_RESET`, `NOTIFY_RESET_QUIET`)
/// still names this connection: it is `Closed`, so the lookup passes it by,
/// yet it stays indexed until the sweep sends the RST and frees it. Every
/// segment the peer sends meanwhile is absorbed — answering one with a
/// closed-port RST would reset the peer before its standby holds the reset.
unsafe fn reset_latched_for(
    s: &IpState,
    remote_ip: u32,
    remote_port: u16,
    local_port: u16,
    local_slot: u16,
) -> bool {
    let conns = &s.tcp_conns;
    let latched = |slot: usize, want_slot: u16| {
        let c = &*conns.ptr(slot);
        c.state == tcp::TcpState::Closed
            && matches!(c.pending_close_notify, NOTIFY_RESET | NOTIFY_RESET_QUIET)
            && c.remote_ip == remote_ip
            && c.remote_port == remote_port
            && c.local_port == local_port
            && c.local_slot == want_slot
    };
    let seed = s.index_seed;
    let key = index::ConnKey {
        remote_ip,
        remote_port,
        local_port,
        local_slot,
    };
    if index::lookup(&s.conn_index, key.hash(seed), |slot| {
        latched(slot, local_slot)
    })
    .is_some()
    {
        return true;
    }
    if local_slot == LOCAL_SLOT_ANY {
        return false;
    }
    let any = index::ConnKey {
        local_slot: LOCAL_SLOT_ANY,
        ..key
    };
    index::lookup(&s.conn_index, any.hash(seed), |slot| {
        latched(slot, LOCAL_SLOT_ANY)
    })
    .is_some()
}

/// The listener for a SYN, by list.
///
/// Datagram endpoints share the connection table and also sit in `Listen`,
/// so the match excludes `is_datagram` slots: a TCP SYN never lands on a
/// UDP-bound endpoint. Which listener serves which address is
/// [`bind_serves`]: the wildcard never serves an owned workload address,
/// which is reachable only through its owner's own listener.
unsafe fn find_listener_indexed(s: &IpState, local_port: u16, local_slot: u16) -> Option<usize> {
    let mut i = 0;
    while i < MAX_LISTENERS {
        let e = s.listeners[i];
        if e != 0 {
            let idx = (e - 1) as usize;
            let c = &*s.tcp_conns.ptr(idx);
            if c.state == tcp::TcpState::Listen
                && !c.is_datagram
                && c.local_port == local_port
                && bind_serves(s, c.local_slot, c.owner_tag, local_slot)
            {
                return Some(idx);
            }
        }
        i += 1;
    }
    None
}

/// Whether the lane being served must stop reading commands: its own event
/// queue has too little room for the answers (`LANE_EVENT_HEADROOM`). The
/// pause propagates backpressure to that lane's producer alone.
unsafe fn lane_intake_paused(s: &IpState) -> bool {
    ev_room(s, s.cur_lane) < LANE_EVENT_HEADROOM
}

// ============================================================================
// Module State
// ============================================================================

/// Ingress refusals, security-relevant admission decisions, and the inbound
/// stream repairs beside them. Every field is a free-running lifetime
/// counter: an operator reads deltas, and a non-advancing counter is itself
/// the signal that a defence never fired.
///
/// These sit apart from `TlmCounters` (bytes / idle / backpressure) because
/// they answer a different question — not "how much moved" but "what was
/// refused, and why".
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct IpDrops {
    /// Segments refused by the TCP pseudo-header checksum.
    pub cksum_tcp: u32,
    /// Datagrams refused by the UDP pseudo-header checksum. A zero checksum
    /// is "not supplied" for IPv4 UDP and is not counted here.
    pub cksum_udp: u32,
    /// ICMP messages refused by the ICMP checksum.
    pub cksum_icmp: u32,
    /// IPv4 fragments refused before L4 dispatch (no reassembler — see the
    /// module doc comment).
    pub frag: u32,
    /// Datagrams whose UDP length disagreed with the IPv4 payload length.
    pub udp_len: u32,
    /// New or changed ARP mappings refused because they arrived on an
    /// ordinary IPv4 packet rather than on ARP.
    pub arp_from_ipv4: u32,
    /// ARP frames that did not correlate with the outstanding resolution
    /// (wrong sender, wrong target address, or not addressed to us).
    pub arp_uncorrelated: u32,
    /// MAC changes refused because the entry is pinned. Distinguishes a
    /// security refusal from an ordinary cache miss.
    pub arp_pin_reject: u32,
    /// Permanent pins that entered revalidation (a fresh ARP was issued for
    /// an entry that ordinary aging would never expire).
    pub arp_pin_revalidate: u32,
    /// DHCP replies refused for a correlation failure: wrong `chaddr`, wrong
    /// server, or an address that does not match the selected offer.
    pub dhcp_uncorrelated: u32,
    /// Datagrams refused because the payload cannot fit one transmit frame.
    pub udp_oversize: u32,
    /// Sends refused because the destination is off-subnet with no gateway.
    pub route_unreachable: u32,
    /// Pending ARP resolutions abandoned because no correlated reply
    /// arrived before the resolution's deadline. The slot is freed for the
    /// next request, so a climbing count means replies are being lost
    /// rather than that resolution is wedged.
    pub arp_timeout: u32,
    /// Datagram sends refused because the next hop was unresolved when the
    /// send was made. A resolution is outstanding by the time this counts,
    /// so the consumer's retry is what completes the send.
    pub udp_noresolve: u32,
    /// `DG_CMD_SEND_TO` commands accepted from consumers. The denominator
    /// for every other datagram disposition on this line.
    pub dg_cmd_rx: u32,
    /// Datagram sends refused for an empty payload.
    pub udp_empty: u32,
    /// UDP frames the driver channel accepted.
    pub udp_sent: u32,
    /// UDP frames `send_frame` could not hand over: the driver channel was
    /// full, or the source address is fenced.
    pub udp_send_fail: u32,
    /// Passive or active opens refused because no ISN secret could be
    /// established (the CSPRNG was unavailable).
    pub entropy_unavailable: u32,
    /// Ephemeral-port allocations that found no free port.
    pub port_exhausted: u32,
    /// Segments refused by the receive-window acceptability test before the
    /// state machine saw them.
    pub tcp_unacceptable: u32,
    /// Segments whose `SEG.ACK` was outside `[SND.UNA, SND.NXT]`. Counted
    /// whether or not the segment was otherwise admissible: an invalid ACK
    /// never installs a window or advances the send sequence.
    pub tcp_ack_invalid: u32,
    /// In-window RSTs and synchronised-state SYNs answered with a challenge
    /// ACK instead of being acted on.
    pub tcp_challenge_sent: u32,
    /// Challenge ACKs the rate limiter suppressed. A rising count is the
    /// signal that a flood is being absorbed rather than reflected.
    pub tcp_challenge_suppressed: u32,
    /// Segments outside the receive window — old duplicates, keepalives,
    /// zero-window probes — acknowledged with the current `RCV.NXT`.
    pub tcp_old_acked: u32,
    /// Such acknowledgements withheld because the connection's allowance
    /// for the refill window was spent (`tcp::OLD_SEGMENT_ACK_BUDGET`).
    pub tcp_old_ack_suppressed: u32,
    /// TCP segments addressed to the limited or the subnet broadcast,
    /// discarded unanswered (RFC 1122 §4.2.3.10).
    pub tcp_broadcast: u32,
    /// Retransmits that straddled RCV.NXT, trimmed to their new bytes.
    pub tcp_overlap_trimmed: u32,
    /// Window-update ACKs sent when a closed receive window reopened.
    pub tcp_window_update: u32,
    /// RSTs dropped for landing outside the receive window.
    pub tcp_rst_out_of_window: u32,
    /// Window advertisements ignored for arriving on a segment no newer than
    /// the one that last set `snd_wnd` (`SND.WL1`/`SND.WL2`).
    pub tcp_stale_window: u32,
    /// Datagram binds refused because the local identity is already held by
    /// another endpoint (`ADDRESS_IN_USE`).
    pub dg_bind_conflict: u32,
    /// Datagram commands refused because the named endpoint slot is not a
    /// live endpoint of the requesting consumer.
    pub dg_ep_unowned: u32,
    /// Datagram commands refused because the owner tag presented does not
    /// match the tag recorded when the endpoint was bound (`DENIED`). This is
    /// the cross-consumer axis: a live slot reached by a consumer that does
    /// not own it.
    pub dg_ep_perm: u32,
    /// Name lookups that ended without an address: a negative answer, a
    /// timeout after the retry, or no resolver to ask. A dial counted here
    /// was answered `NOT_FOUND`; a named datagram send was dropped.
    pub dns_unresolved: u32,
    /// Datagrams delivered between endpoints of this node without touching
    /// the wire (the same-node path).
    pub udp_local: u32,
    /// Packets, streams and datagrams packet policy refused.
    pub policy_denied: u32,
    /// Frame records from the NIC that could not be delivered — an empty or
    /// oversize prefix — and were dropped whole to keep the stream aligned.
    pub frame_record: u32,
    /// IPv4 packets from a source no packet comes from: one of this node's
    /// own addresses, loopback, multicast, reserved space, a broadcast, or
    /// the unspecified address outside a DHCP reply.
    pub martian: u32,
    /// ARP frames claiming one of this node's armed addresses from another
    /// MAC. The address is defended once per `ARP_DEFEND_MS`.
    pub arp_conflict: u32,
    /// Unsolicited ARP naming another MAC for a cached address: the mapping
    /// is probed at the MAC in hand, and kept until the probe goes
    /// unanswered.
    pub arp_claim: u32,
    /// Resolutions not started because every pending slot was taken.
    pub arp_pending_full: u32,
    /// Echo requests to a broadcast address, discarded unanswered.
    pub icmp_broadcast: u32,
    /// Echo requests left unanswered by the reply allowance
    /// (`ECHO_REPLIES_PER_S`).
    pub echo_suppressed: u32,
    /// Resolver answers naming an address no dial can be made to (loopback,
    /// multicast, reserved or the zero network); the lookup failed.
    pub dns_unusable: u32,
}

impl IpDrops {
    pub const fn new() -> Self {
        Self {
            cksum_tcp: 0,
            cksum_udp: 0,
            cksum_icmp: 0,
            frag: 0,
            udp_len: 0,
            arp_from_ipv4: 0,
            arp_uncorrelated: 0,
            arp_pin_reject: 0,
            arp_pin_revalidate: 0,
            dhcp_uncorrelated: 0,
            udp_oversize: 0,
            route_unreachable: 0,
            arp_timeout: 0,
            udp_noresolve: 0,
            dg_cmd_rx: 0,
            udp_empty: 0,
            udp_sent: 0,
            udp_send_fail: 0,
            entropy_unavailable: 0,
            port_exhausted: 0,
            tcp_unacceptable: 0,
            tcp_ack_invalid: 0,
            tcp_challenge_sent: 0,
            tcp_challenge_suppressed: 0,
            tcp_old_acked: 0,
            tcp_old_ack_suppressed: 0,
            tcp_broadcast: 0,
            tcp_overlap_trimmed: 0,
            tcp_window_update: 0,
            tcp_rst_out_of_window: 0,
            tcp_stale_window: 0,
            dg_bind_conflict: 0,
            dg_ep_unowned: 0,
            dg_ep_perm: 0,
            dns_unresolved: 0,
            udp_local: 0,
            policy_denied: 0,
            frame_record: 0,
            martian: 0,
            arp_conflict: 0,
            arp_claim: 0,
            arp_pending_full: 0,
            icmp_broadcast: 0,
            echo_suppressed: 0,
            dns_unusable: 0,
        }
    }
}

/// One packet held at the decision seam: the whole frame, where the IPv4
/// header starts in it, which local-address slot it was demuxed to, and
/// when it is released if no disposition comes.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HeldPacket {
    in_use: u8,
    /// Address family of the held packet: 0 or 4 IPv4, 6 IPv6.
    af: u8,
    /// Local-address slot the packet was demuxed to at intake.
    local_slot: u16,
    /// Generation stamped into the `pkt_id`; a disposition naming another
    /// generation is stale.
    gen: u32,
    len: u16,
    l3_off: u16,
    deadline_ms: u32,
    /// A TUNNEL/DSR disposition whose forward write did not fit yet:
    /// `[disposition][args:6]`, `disposition = 0xFF` when none pending.
    pending_fwd: [u8; 7],
    /// Its decision record is owed: held while the director's ring had no
    /// room, `desc[..desc_len]` sent (as `desc_msg`) once it has.
    desc_owed: u8,
    desc_msg: u8,
    desc_len: u8,
    desc: [u8; abi::contracts::net::packet::DECIDE6_LEN],
    frame: [u8; MAX_FRAME_SIZE],
}

/// A hold whose decision record is owed: its slot and the generation it
/// was taken under (a slot freed and taken again is not the one owed).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OwedRef {
    slot: u16,
    _pad: u16,
    gen: u32,
}

impl HeldPacket {
    /// A free slot: nothing held, no forward pending.
    const EMPTY: Self = Self {
        in_use: 0,
        af: 0,
        local_slot: 0,
        gen: 0,
        len: 0,
        l3_off: 0,
        deadline_ms: 0,
        pending_fwd: [0xFF, 0, 0, 0, 0, 0, 0],
        desc_owed: 0,
        desc_msg: 0,
        desc_len: 0,
        desc: [0; abi::contracts::net::packet::DECIDE6_LEN],
        frame: [0; MAX_FRAME_SIZE],
    };
}

/// Decision-seam counters. Lifetime counters like `IpDrops`; a director
/// reads deltas, and `hold_refused` advancing is the signal that the hold
/// bound is the gate.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct PktSeamStats {
    /// Decision records handed to the director.
    pub decided: u32,
    /// Packets refused at intake because every hold slot was taken, or the
    /// decision port had no room for the record.
    pub hold_refused: u32,
    /// Held packets released at their deadline with no disposition.
    pub hold_expired: u32,
    /// Dispositions naming a released or reused `pkt_id`.
    pub stale_disposition: u32,
    pub local: u32,
    pub dropped: u32,
    pub rejected: u32,
    pub forwarded: u32,
    /// TUNNEL/DSR/CHAIN dispositions with no forward port wired; released.
    pub fwd_unwired: u32,
    pub cloned: u32,
    /// Clone requests refused for want of a slot.
    pub clone_refused: u32,
    /// MIRROR copies handed to the forward port.
    pub mirrored: u32,
    /// MIRROR copies not made (budget spent, forward port unwired or full).
    pub mirror_lost: u32,
    /// IPv6 decision records handed to the director (also in `decided`).
    pub v6_decided: u32,
    /// IPv6 packets disposed LOCAL or MIRROR that no local transport takes
    /// (not TCP or UDP to a local IPv6 address, or a build without IPv6
    /// transports); each is released.
    pub v6_no_local: u32,
    /// IPv6 packets to a seam address refused before the seam: extension
    /// headers, a protocol other than TCP/UDP/ICMPv6, a bad checksum.
    pub v6_refused: u32,
    /// Neighbour solicitations for a seam address answered.
    pub v6_nd_answered: u32,
    /// Forward-and-copy dispositions (`disposition::COPY`) taken.
    pub fwd_copy: u32,
    /// Packets held while the director's ring was full, their decision
    /// records sent once it drained.
    pub desc_deferred: u32,
    /// Of those, released at their deadline before the record could go:
    /// the director never heard of them.
    pub desc_expired: u32,
}

#[repr(C)]
struct IpState {
    // Core module fields
    syscalls: *const SyscallTable,
    in_chan: i32,
    out_chan: i32,
    ctrl_chan: i32,

    // Config
    use_dhcp: u8,
    /// Opt-in DHCP compatibility profile. Admits two shapes a strict DHCP
    /// client refuses: a BOOTP reply with no message-type option treated as
    /// an implicit ACK, and an ACK arriving in DISCOVERING with no preceding
    /// OFFER to bind it to. Both accept an address assignment the client
    /// cannot correlate to a selection it made.
    dhcp_compat: u8,
    /// Head-sampling rate in per-mille (0–1000); the fraction of ingress roots
    /// that are sampled. Default 1000 (100%). The decision is made once per
    /// connection at accept and stored in `TcpConn::sampled_flags`.
    sample_permille: u16,

    // Network identity
    mac_addr: [u8; 6],
    mac_valid: bool,
    _mac_pad: u8,
    /// Primary (slot-0) address, retained as a hot-path decoded cache of
    /// `local_addrs[0]`'s IPv4 so the RX filter, checksums and source
    /// stamping keep their single-`u32` compares (no per-frame byte-swap).
    /// DHCP-managed when `use_dhcp=1`. `local_addrs[0]` mirrors it.
    local_ip: u32,
    netmask: u32,
    gateway: u32,
    dns_server: u32,
    /// `resolver` parameter: the DNS server named dials are resolved at;
    /// 0 defers to `dns_server`.
    resolver: u32,
    /// Address to adopt when DHCP is off. Held separately from `local_ip`
    /// because parameters arrive before the link does, and the identity is
    /// only applied once the MAC is known — a stack that claims an address
    /// before it can answer ARP for it is unreachable at that address.
    static_ip: u32,
    /// Netmask paired with `static_ip`.
    static_netmask: u32,
    /// Default gateway paired with `static_ip`.
    static_gateway: u32,
    /// Multi-homing address table. Slot 0 is the primary (mirrors `local_ip`,
    /// `flags.PRIMARY`, `owner_tag=0`); slots 1.. are secondaries added via
    /// `addr_ctl`. One gateway / netmask / segment serves every address, so
    /// those stay scalar fields above.
    local_addrs: [LocalAddr; MAX_LOCAL_ADDRS],
    ip_configured: bool,
    signaled_ready: bool,
    _ip_pad: [u8; 2],

    // ARP table: `arp_len` entries in the module heap (`max_peers` plus the
    // segment's own neighbours).
    arp_ptr: *mut arp::ArpEntry,
    arp_len: u16,
    _arp_len_pad: [u8; 2],
    /// Resolutions outstanding, one per target with its wall-clock
    /// deadline: `arp_pend_len` entries in the module heap, as many as
    /// the table holds neighbours.
    arp_pend_ptr: *mut arp::ArpPending,
    arp_pend_len: u16,
    _arp_pad: [u8; 6],
    /// Echo replies left in this second's allowance (`ECHO_REPLIES_PER_S`),
    /// and when it was last refilled.
    echo_tokens: u8,
    _echo_pad: [u8; 3],
    echo_refill_ms: u32,

    // DHCP client
    dhcp: dhcp::DhcpClient,

    // TCP connections. Ceiling `tcp::MAX_TCP_CONNS`; backed slots
    // `tcp_conns.len()`, growing on demand (`conn_arena.rs`).
    tcp_conns: conn_arena::ConnArena,

    // Lookup structures over the tables (`index.rs`); maintained at
    // `conn_index_insert` / `conn_reset` and the address-control paths.
    conn_index: [u32; CONN_INDEX_SIZE],
    addr_index: [u32; ADDR_INDEX_SIZE],
    /// Listening (non-datagram) slots, `slot + 1`; 0 = empty.
    listeners: [u32; MAX_LISTENERS],
    port_ref: [u32; PORT_REF_ENTRIES],
    /// Seeds both index hashes, so which tuples share a cluster is this
    /// instance's secret rather than a published function. Drawn once at
    /// construction and never changed: an index is built under the seed it
    /// is later searched with, so a seed that moved would strand every
    /// entry inserted before it. Zero when the entropy source could not
    /// answer — no worse than an unseeded hash, and still consistent.
    index_seed: u32,
    ho_src: [index::SourceCount; HO_SRC_ENTRIES],
    /// Half-open connections whose source the table had no room to track.
    ho_src_untracked: u32,
    /// Free TCP slots, as a queue: a release appends at the tail, an
    /// allocation takes from `free_head`, so a released slot is the LAST to
    /// be handed out again and a late command for its old connection meets
    /// a free slot, not a newcomer. `free_len` entries, in a ring the size of
    /// the table. Holds only slots at or beyond the datagram window.
    free_slots: [u16; tcp::MAX_TCP_CONNS],
    free_head: u32,
    free_len: u32,
    /// Connections with staged bytes or a pending FIN to try again this
    /// step (`push_staged`), a ring of `push_len` from `push_head`.
    push_queue: [u16; PUSH_QUEUE],
    push_head: u16,
    push_len: u16,
    /// Where the next rebuild slice starts when the stack is empty.
    alloc_scan_cursor: u32,
    /// The step in which the last rebuild slice ran: one slice per step.
    alloc_scan_step: u32,
    /// Slots examined by rebuild and window scans, for the tests.
    alloc_scanned: u32,
    /// Timer sweep position within the current window (0 = at the start).
    sweep_cursor: u32,
    /// When the current sweep window began.
    sweep_window_ms: u32,
    /// The number of that window, one on from the last (`sweep_window_at`).
    sweep_window_no: u16,
    sweep_pace: SweepPace,
    _sweep_pad: u8,
    /// When the last stall was found over (`SweepPace::Held`).
    sweep_held_ms: u32,
    /// When ARP maintenance last ran (`dev_millis`, low 32 bits).
    arp_maint_ms: u32,
    /// Challenge-ACK refill epoch: a connection whose epoch lags is
    /// refilled when the sweep reaches it.
    chal_epoch: u8,
    /// A connection the last full sweep pass visited had a timer running
    /// (any state but Closed and Listen, or a close notice owed): the next
    /// pass is armed for.
    tcp_timed: u8,
    /// [`tcp_timed`](Self::tcp_timed) as the pass under way has found it.
    sweep_timed: u8,
    _idx_pad: u8,

    // IP identification counter
    ip_id: u16,
    _id_pad: [u8; 2],

    /// The commands channel of the lane being served (`cur_lane`); -1
    /// between lanes.
    net_in_chan: i32,
    /// Address-control input port (in[2]); -1 when unwired. Single writer =
    /// the platform workload backend. A graph without it wired runs with the
    /// single primary address.
    addr_ctl_chan: i32,
    /// Emission events back to that writer (out[5]); -1 when unwired.
    addr_evt_chan: i32,
    /// Install generation counter for local addresses.
    addr_generation: u32,
    /// Frames refused at the emission gate because their source address is
    /// fenced. A non-zero delta after a fence is the fence doing its job.
    tx_fenced: u32,
    /// A fence whose `MSG_ADDR_FENCED` waits for the driver to report the
    /// wire quiet: the slot, its generation, the address, whether the
    /// staged frame was discarded, and the step-clock deadline after which
    /// the event goes out at the ring hand-off instead. `0xFFFF` = none.
    fence_wait_slot: u16,
    fence_wait_discarded: u8,
    _fw_pad: u8,
    fence_wait_gen: u32,
    fence_wait_deadline_ms: u32,
    /// `net_tx_drain`, bound through the frames output to the driver at
    /// the other end of that edge; -1 until a bind succeeds.
    tx_drain: i32,
    /// `arm_authority`: an arm needs the VIP authority's verdict on its
    /// emission token (identity.rs §The VIP authority's token).
    arm_authority: u8,
    auth_req_chan: i32,
    auth_rsp_chan: i32,
    /// The one arm waiting on the authority: its slot (0xFFFF none), install
    /// generation, address, token digest and deadline.
    auth_wait_slot: u16,
    auth_wait_gen: u32,
    auth_wait_addr: [u8; 16],
    auth_wait_digest: [u8; 32],
    auth_wait_deadline_ms: u32,
    fence_wait_addr: [u8; 16],
    /// Fences answered at the ring hand-off because the driver could not
    /// confirm the wire in time.
    fence_ring_handoff: u32,

    // Pre-transport decision seam (in[3], out[3], out[4]); -1 when unwired.
    pkt_in_chan: i32,
    pkt_out_chan: i32,
    pkt_fwd_chan: i32,
    /// `packet_decision` parameter: off, or pre_transport.
    pkt_decision: u8,
    _pkt_pad: u8,
    /// How long a packet is held awaiting disposition before release.
    pkt_hold_ms: u16,
    /// `packet_mirror_budget`: MIRROR copies per second (0: none).
    pkt_mirror_budget: u16,
    /// Copies the budget still allows, refilled by elapsed time.
    pkt_mirror_tokens: u16,
    /// When the bucket was last refilled.
    pkt_mirror_at_ms: u32,
    /// Generation stamped into the next hold; never 0.
    pkt_gen: u32,
    /// Hold slots in use — the seam's live gauge.
    pkt_held: u16,
    /// `seam_v6`: the IPv6 addresses whose packets go to the director.
    seam_v6: [[u8; 16]; SEAM_V6_MAX],
    seam_v6_count: u8,
    /// `seam_v6` named something that is not an address, or too many.
    seam_v6_bad: u8,
    /// IPv6 TCP (`v6t.rs`): the local IPv6 addresses and the local slot
    /// each stands in as, the peers and their neighbour state, the
    /// translated frame, the router, counters.
    v6_local: [[u8; 16]; v6t::V6T_LOCALS],
    v6_local_slot: [u16; v6t::V6T_LOCALS],
    /// The peer table: `v6_peer_len` entries in the module heap, sized
    /// like the ARP table (`max_peers` plus the segment's neighbours).
    v6_peer_ptr: *mut v6t::V6Peer,
    v6_peer_len: u16,
    _v6_peer_pad: [u8; 6],
    v6t_out: [u8; v6t::V6T_OUT],
    v6_gateway: [u8; 16],
    v6_gateway_set: bool,
    /// `ip6` named something that is not an address, or too many.
    ip6_bad: u8,
    v6t_stats: v6t::V6tStats,
    /// `ip6` as parsed, installed once the tables are sized.
    ip6_param: [[u8; 16]; SEAM_V6_MAX],
    ip6_param_count: u8,
    pkt_stats: PktSeamStats,
    /// The decision seam's held packets: `pkt_holds` slots from the heap
    /// (`packet_holds`), each one whole frame.
    pkt_hold: *mut HeldPacket,
    pkt_holds: u16,
    /// Holds whose record is owed, in arrival order: a ring of
    /// `pkt_holds` `(slot, generation)` from the heap.
    pkt_owed_q: *mut OwedRef,
    pkt_owed_head: u16,
    pkt_owed_len: u16,

    // Transport continuity (in[4] / out[6]); ports -1 when unwired.
    cont: continuity::Continuity,

    // Net protocol scratch buffer: NET_FRAME_HDR(3) + conn_id(1) + TCP payload.
    net_scratch: [u8; PACKET_FWD_MAX_RECORD],

    // Frame buffers
    /// The frame record last read from `frames_rx`, `[len:u16 LE][frame]`;
    /// the frame itself starts two bytes in (`rx_frame`).
    rx_record: [u8; 2 + MAX_FRAME_SIZE],
    /// Length of the frame in `rx_frame` and where its L3 header starts,
    /// recorded per frame so the decision seam can hold a whole frame.
    rx_frame_len: u16,
    rx_l3_off: u16,
    tx_frame: [u8; MAX_FRAME_SIZE],
    /// Length of a TX frame staged in `pending_tx_buf` awaiting channel space
    /// (0 = no pending). The frame is held in its own buffer so subsequent
    /// `send_frame` calls can reuse `tx_frame` without clobbering it.
    pending_tx_len: u16,
    _ptx_pad: [u8; 2],
    pending_tx_buf: [u8; MAX_FRAME_SIZE + 2],

    /// LOCAL-DELIVERY FASTPATH (loopback). A dial whose
    /// destination is this host's own address (or 127.0.0.1) never
    /// reaches TCP: it binds a PAIR of conn slots directly — the
    /// connector's and an accepted-side one for the local listener —
    /// and CMD_SEND on either becomes MSG_DATA tagged with the peer's
    /// conn id. No segments, no ARP (a host cannot ARP-resolve
    /// itself through a switch), no handshake; RFC-standard host
    /// behavior (packets to self are delivered locally), which is
    /// what lets one graph compose a client module against its own
    /// listener (e.g. pg_client ↔ pg_edge_anchor on one board).
    /// `-1` = not a loopback conn; otherwise the peer's slot index.
    /// Both slots sit in the ordinary conn table as `Established`
    /// with empty send queues, which the timer scan ignores.
    loopback_peer: [i32; tcp::MAX_TCP_CONNS],

    /// Connections whose SYN or SYN-ACK is waiting on an ARP reply.
    arp_wait: [u32; ARP_WAIT_MAX],
    arp_wait_len: u8,
    _aw_pad: [u8; 3],
    arp_wait_overflow: u32,

    /// Per-lane state (`LaneState`), `lane_cap` of them in the module heap,
    /// lane `k` at index `k - 1`.
    lane_states: *mut LaneState,

    /// The event queues' slots, in the module heap: each lane's
    /// (`lane_events`); see `LaneState`.
    /// Event-channel writes are atomic-FIFO and reject when full; queueing
    /// lets a momentarily-full consumer apply backpressure without losing
    /// the control event. Drained at the top of each `module_step`.
    ev_slots: *mut EvSlot,
    /// Frames queued across every lane, so an idle step costs one compare.
    ev_total: u32,
    /// Control frames refused because their lane's queue was full.
    ev_refused: u32,
    /// `lane_events` / `lane_pairs` (params).
    lane_events: u8,
    lane_pairs: u8,
    /// Lanes whose event channel is watched (`LaneState::evt_watched`), so a
    /// step with none costs one compare.
    evt_watches: u8,
    _ev_pad: u8,
    /// The lanes (see `NetLane`), the lane whose commands are being served
    /// (1-based; 0 between lanes), and the provider claim: 0 not asked, 1
    /// held, 2 refused (another provider, or no kernel support).
    lanes: *mut NetLane,
    /// Owners' name-service contexts (`OWNER_RESOLVER`), `lanes` entries.
    owner_rctx: *mut OwnerRctx,
    cur_lane: u8,
    lane_provider: u8,
    /// `lanes`: the lanes this provider holds, stated to the kernel.
    lane_cap: u8,
    /// `lane_endpoints`: datagram endpoints one lane may hold at once.
    lane_endpoints: u8,
    /// `max_peers`: peer nodes the ARP table is sized for.
    max_peers: u16,
    /// `max_held`: held addresses the address table keeps room for.
    max_held: u16,
    /// `dns_cache` / `dns_pending`: resolver entries per owner.
    dns_cache_per: u8,
    dns_pending_per: u8,
    /// Lanes that were refused a datagram endpoint past their quota.
    lane_ep_refused: u32,
    /// Lane telemetry: attached, detached, commands refused for naming an
    /// endpoint another lane opened.
    lane_attached: u32,
    lane_detached: u32,
    lane_refused: u32,

    /// Steps taken: one free-slot rebuild slice per step, and the XID
    /// fallback when the CSPRNG is unavailable.
    step_count: u32,

    /// When this step began (`dev_micros`), and the time into it past which
    /// it starts no further frame, command or report line (0: no gate): a
    /// quarter of the deadline the kernel enforces on the step. One item
    /// from cold code is dear on an execute-in-place core (a connect, about
    /// 1.1 ms on rp2350; a received segment, up to 0.6 ms), so the gate
    /// leaves the dearest item, begun just inside it, room to end inside
    /// the deadline.
    step_began_us: u64,
    item_gate_us: u32,
    /// The gate held work back this step; the next step takes it up.
    gated: bool,
    /// Items this step has taken up: the gate never stops the first, so
    /// every step makes progress.
    step_items: u16,
    /// The gate closed before a lane's command was taken (`starved`), so
    /// the next step takes commands before frames (`first`): received
    /// frames that keep a step busy to its gate never shut commands out.
    commands_starved: bool,
    commands_first: bool,

    /// Wallclock millis at which `step_tcp_timers` last advanced.
    /// `retransmit_timer` / `timewait_timer` thresholds are defined
    /// in 50 ms ticks; gating on wallclock keeps them meaningful
    /// regardless of the host scheduler's `tick_us`.
    /// `tcp_idle_s` in 50 ms timer ticks; 0 disables the idle close.
    tcp_idle_ticks: u16,
    /// `tcp_fin_wait_s` in 50 ms timer ticks: how long FIN-WAIT-2 waits for
    /// the peer's FIN.
    tcp_fin_wait_ticks: u16,
    /// `tcp_keepalive_s` in 50 ms timer ticks; 0 sends no keepalive probe.
    tcp_keepalive_ticks: u16,
    /// `tcp_retries`: unanswered retransmissions or probes before a
    /// connection is given up.
    tcp_retries: u8,

    // Diagnostic counters
    rx_frame_count: u32,
    tx_frame_count: u32,

    // Ephemeral port counter
    next_ephemeral_port: u16,
    _eph_pad: [u8; 2],

    /// One-shot guard for the "UDP broadcast rejected" log in
    /// `send_udp_data`. Prevents a tick-rate flood from amplifying
    /// itself through the log path.
    bcast_warned: bool,
    _bcast_pad: [u8; 3],

    /// Hot-path counters emitted as `[ip] tlm dt=… rx=… tx=… idle=… bp=…`
    /// every `IP_TLM_PERIOD_MS`. `rx`/`tx` are ethernet-frame bytes
    /// (length prefix excluded for rx, included for tx since that's what
    /// hits the channel). `idle` counts steps where no frame moved either
    /// way; `bp` counts steps where `send_frame` couldn't flush because
    /// `out_chan` was full.
    tlm: TlmCounters,
    /// One-line scratch for the tlm emit, sized at `TLM_LINE_BUF_SIZE`.
    tlm_scratch: [u8; TLM_LINE_BUF_SIZE],
    /// Which line of the periodic report the next step writes; 0 when none.
    report_line: u8,

    /// Lifetime duplicate SYNs received for a slot already in
    /// `SynReceived`. Non-zero means the peer retransmitted SYN —
    /// our SYN-ACK didn't reach the peer (rig→peer loss, not
    /// peer→rig). Emitted on the `[ip] hb` line.
    tcp_dup_syn_rx: u32,

    /// Ingress refusals — see [`IpDrops`].
    drops: IpDrops,

    /// Challenge ACKs still permitted across every connection in the current
    /// refill window (`tcp::CHALLENGE_ACK_GLOBAL_BUDGET`). Paired with the
    /// per-connection bucket in `TcpConn::chal_budget`: the global cap bounds
    /// what the host can be made to emit in total, the per-peer cap stops one
    /// connection consuming all of it.
    chal_ack_budget: u8,
    /// 50 ms timer ticks elapsed in the current challenge-ACK refill window.
    chal_refill_ticks: u8,
    _chal_pad: [u8; 2],

    /// TCP connections currently in `SynReceived` (half-open). Recounted from
    /// the table on each passive open rather than tracked as a delta, so a
    /// teardown path that forgets to decrement cannot strand the gauge.
    tcp_half_open: u32,
    /// High-water mark of `tcp_half_open` since boot.
    tcp_half_open_max: u32,
    /// High-water mark of half-open connections attributable to one source
    /// address. A flood from a single peer shows here, which
    /// `tcp_half_open_max` alone cannot distinguish from legitimate load.
    tcp_half_open_src_max: u32,
    /// Cookie handshakes reset at their ACK for want of a slot: every slot
    /// the profile allows, or the elastic region grants, is backed and
    /// taken.
    tcp_half_open_refused: u32,
    /// Established connections this module closed for `tcp_idle_s` silence.
    tcp_idle_closed: u32,
    /// CloseWait connections this module finished closing because the
    /// consumer never sent CMD_CLOSE within the grace interval.
    tcp_closewait_expired: u32,
    /// Segments sent again at their own sequence numbers, from this
    /// module's copy or a consumer's `CMD_RETX_RESEND`.
    tcp_resent: u32,
    /// Connections given up after `tcp_retries` unanswered retransmissions
    /// or probes (reset, `TIMED_OUT` to the consumer).
    tcp_retries_exhausted: u32,
    /// Zero-window probes sent (RFC 9293 §3.8.6.1).
    tcp_persist_probes: u32,
    /// Keepalive probes sent (`tcp_keepalive_s`).
    tcp_keepalive_probes: u32,
    /// FIN-WAIT-2 connections ended for want of the peer's FIN
    /// (`tcp_fin_wait_s`).
    tcp_fin_wait_expired: u32,
    /// Commands left on a lane's channel because the connection's send
    /// block could not take them, one per step held.
    tcp_send_held: u32,
    /// Datagram sends left on a lane's channel because they could not leave
    /// yet (the link busy, the next hop resolving), one per step held.
    dg_send_held: u32,
    /// SYN-ACKs answered from cookie mode, spending no connection slot.
    /// `> 0` is the operator's signal that the deployment crossed the
    /// watermark at all — the distinction between "sized correctly" and
    /// "running on cookies" that `tcp_half_open_max` alone cannot make.
    tcp_syn_cookie_sent: u32,
    /// ACKs whose cookie validated and became a connection.
    tcp_syn_cookie_ok: u32,
    /// ACKs that reached cookie validation and failed it. Rising with a flat
    /// `ok` is an off-path injection attempt; rising in step with `sent` is a
    /// clock or secret problem.
    tcp_syn_cookie_bad: u32,
    /// SYNs above the watermark that carried a TCP option area. A cookie
    /// cannot reconstruct a negotiated option from the returning ACK, so
    /// cookie mode refuses to engage and the SYN is dropped.
    tcp_syn_option_refused: u32,
    /// A cookie has been minted since boot, the last in `cookie_epoch_last`.
    /// A bare ACK is tried as a cookie only while one minted in the current
    /// or preceding epoch could be returning: otherwise a blind ACK flood
    /// at a listening port gets a 2^-30 chance per segment of installing a
    /// connection from a source it forged.
    cookie_minted: bool,
    cookie_epoch_last: u32,

    /// Per-boot secret for the RFC 6528-shaped ISN construction and the SYN
    /// cookie. Drawn once from the kernel CSPRNG; a connection's ISS is
    /// SipHash-2-4 of the four-tuple under this key plus a monotonic term,
    /// so an off-path peer cannot derive one connection's sequence space
    /// from another's.
    isn_secret: [u8; 16],
    /// Set once `isn_secret` holds CSPRNG output. Until then no TCP
    /// connection is opened in either direction.
    isn_secret_valid: bool,
    /// One-shot guard for the "entropy unavailable" log so a retry loop
    /// cannot amplify itself through the log path.
    entropy_warned: bool,
    /// Gateway ARP resolution outstanding for a permanent pin. The pin is
    /// installed only when a correlated reply arrives, so a cache entry
    /// present before the lease was taken can never be promoted to permanent.
    gw_pin_pending: bool,
    _gwpin_pad: u8,
    /// Address the outstanding gateway pin is for (0 = none).
    gw_pin_ip: u32,
    /// Step count at which the current gateway pin resolution was armed.
    gw_pin_armed_step: u32,

    // ── Pipeline-advancement instrumentation ──────────────────────────
    // See the matching fields in `tls`: byte counters say how much a
    // module did, not whether it had more available and stopped anyway.
    /// Ethernet frames drained from the NIC channel this window.
    adv_rx_frames: u32,
    /// Steps that ended with the RX channel still readable — `ip` stopped
    /// with frames waiting. Sustained non-zero means the 32-frame drain
    /// budget is the binding constraint.
    pend_rx_steps: u32,
    /// Length prefixes refused on the NIC channel, reported for the first few.
    bad_prefix_seen: u32,
    /// Steps that returned early from `service_net_channels` because
    /// outbound headroom was low (the lane's event-queue pressure) — the
    /// module refusing new commands rather than being idle.
    pend_txq_steps: u32,
    /// MSG_DATA frames emitted to `net_out` (wire -> tls direction).
    out_items: u32,
    /// CMD_SEND commands consumed from `net_in` (tls -> wire).
    tx_cmd_items: u32,
    /// Steps on which a connection's staged bytes or pending FIN waited on
    /// the window or the link (`push_staged` made no progress).
    pend_cmd_steps: u32,

    // ── Stub resolver ─────────────────────────────────────────────────
    /// Ephemeral port every query leaves from and every answer is demuxed
    /// by; 0 until the first lookup allocates it. Held for the module's
    /// lifetime and reserved against `next_port`.
    resolver_port: u16,
    // ── net.route tables (`route.rs`, served by `provider.rs`) ────────
    /// `max_segments` (param).
    max_segments: u8,
    /// Entries realized, as of the last realization (`route::step`).
    rt_nsegs: u8,
    _rt_pad: u8,
    rt_nroutes: u16,
    rt_nheld: u16,
    /// The tables as stored (`net_tables::RouteTables`), with a spare of
    /// each where a replace is checked before it is kept, and each entry's
    /// state.
    rt_segs: *mut abi::contracts::net::route::Segment,
    rt_routes: *mut abi::contracts::net::route::Route,
    rt_held: *mut abi::contracts::net::route::Held,
    rt_spare_segs: *mut abi::contracts::net::route::Segment,
    rt_spare_routes: *mut abi::contracts::net::route::Route,
    rt_spare_held: *mut abi::contracts::net::route::Held,
    rt_seg_state: *mut abi::contracts::net::route::EntryState,
    rt_route_state: *mut abi::contracts::net::route::EntryState,
    rt_held_state: *mut abi::contracts::net::route::EntryState,
    rt_meta: fluxor_sdk::cores::net_tables::RouteMeta,
    /// The table generation last realized.
    rt_gen: u64,
    /// The primary address the held addresses were last realized against.
    rt_realized_ip: u32,
    /// The primary's netmask the peer routes were last checked against.
    rt_realized_mask: u32,
    /// Moves on every adopted table: cached next hops and source choices
    /// are looked up again.
    route_epoch: u32,
    /// Moves on every address install and removal: lanes' cached source
    /// slots are looked up again.
    addr_epoch: u32,

    // ── Datagram flows (`flows.rs`) ───────────────────────────────────
    max_dg_flows: u16,
    dg_flow_floor: u8,
    _flow_pad: u8,
    dg_flow_idle_s: u16,
    _flow_pad2: u16,
    flows: *mut flows::DgFlow,
    flow_free: *mut u16,
    flow_free_top: u32,
    flow_index: *mut u32,
    flow_index_len: u32,
    flow_sweep: u32,
    /// Flows held past each lane's floor, summed: what the shared part holds.
    flows_over_floor: u32,
    flow_refused: u32,
    flow_evicted: u32,
    flow_expired: u32,
    /// Datagrams to an egress port with no live flow, dropped.
    egress_unsolicited: u32,
    /// The datagram endpoints' ports, slot by slot (`dg_index_refresh`):
    /// the bound local port of a listening endpoint and its egress port, 0
    /// where the slot is no listening endpoint. A datagram's demultiplex
    /// reads these two arrays rather than the connection records.
    dg_local_port: [u16; MAX_DG_ENDPOINTS],
    dg_egress_port: [u16; MAX_DG_ENDPOINTS],

    // ── Packet policy (`policy.rs`) and services (`service.rs`) ───────
    /// `policy_tables` as given (comma-separated names), until sized.
    pol_names: [u8; 255],
    pol_names_len: u8,
    pol_n: u8,
    /// `policy_store` (param): tables the store holds.
    pol_store_n: u8,
    _pol_pad: u8,
    /// `policy_bytes` (param): rule bytes per table.
    policy_bytes: u16,
    /// The tables this instance enforces (`policy_tables`).
    pol: *mut policy::PolTable,
    /// The store (`net_tables::PolicyStore`): tables, enforcer bindings
    /// and `pol_store_n * policy_bytes` rule bytes.
    pol_tables: *mut fluxor_sdk::cores::net_tables::PolicyTable,
    pol_bindings: *mut fluxor_sdk::cores::net_tables::PolicyBinding,
    pol_rules: *mut u8,
    pol_meta: fluxor_sdk::cores::net_tables::PolicyMeta,
    /// The store generation last applied.
    pol_store_gen: u64,
    /// Moves when a table holding filter records changes: what a datagram
    /// flow's verdict is stamped with.
    filter_epoch: u32,
    svc: [service::SvcCopy; 2],
    svc_cap: u16,
    svc_be_cap: u16,
    svc_index_len: u32,
    svc_live: u8,
    /// Rebuild phase: 0 idle, 1 clearing the spare index, 2 merging records.
    svc_build: u8,
    _svc_pad: u16,
    svc_build_t: u32,
    svc_build_at: u32,
    /// Moves on every swap: what a datagram flow's backend pin is stamped
    /// with. 0 until the first index is in.
    svc_gen: u32,
    svc_overflow: u32,
    /// The service a dial being made was translated from, stamped on the
    /// connection it makes (`svc_vip`).
    dial_vip: u32,
    /// The sidebands granted to the dial being made (`CMD_CONNECT_TO`'s
    /// flags, as `grant_flags` answers them), stamped on its connection.
    dial_flags: u8,
    /// When the dial being made is given up unanswered
    /// (`net_proto::CONNECT_GIVE_UP_MS` after its command was read, a lookup
    /// of its name included), stamped on its lookup and its connection.
    dial_by_ms: u32,
    /// `tcp_send_buf`: bytes per send buffer, and the pool they come from.
    tcp_send_buf: u32,
    /// `tcp_send_pool`: bytes of the whole pool.
    tcp_send_pool: u32,
    send_pool: send_pool::SendPool,
    dial_vport: u16,
    /// The name being dialled ended in a dot (absolute: no search list).
    dial_absolute: bool,
    _dial_pad: u8,

    /// Entries of `dns_pending` in use, so an idle step costs one compare.
    dns_pending_live: u16,
    /// The resolver's tables in the module heap, one partition per owner
    /// (the node, then each lane): `dns_cache_per` cache entries and
    /// `dns_pending_per` pending queries each. An owner reads, joins and
    /// evicts only within its own partition.
    dns_cache: *mut DnsCacheEntry,
    dns_pending: *mut DnsPending,
}

/// Least time between two `[ip] tlm` lines, on the clock.
const IP_TLM_PERIOD_MS: u32 = 5000;
/// Least time between two ARP maintenance passes.
const ARP_MAINT_MS: u32 = 250;
/// A DHCP discovery waiting on the kernel's CSPRNG to be seeded asks again
/// this soon.
const DHCP_SEED_RETRY_MS: u32 = 10;
/// Longest wait armed at once; a later deadline is re-armed on waking.
const IP_WAIT_MAX_MS: u32 = 60_000;

// ============================================================================
// Parameter Definitions
// ============================================================================

mod params_def {
    use super::*;

    fluxor_rt::define_params! {
        IpState;

        1, use_dhcp, u8, 1, enum { no=0, yes=1 }
            => |s, d, len| { s.use_dhcp = p_u8(d, len, 0, 1); };
        2, expected_dhcp_server, u32, 0
            => |s, d, len| { s.dhcp.expected_server = p_u32(d, len, 0, 0); };
        3, trace_sample_permille, u16, 1000
            => |s, d, len| { s.sample_permille = p_u16(d, len, 0, 1000); };
        4, dhcp_compat, u8, 0, enum { strict=0, bootp_and_direct_ack=1 }
            => |s, d, len| { s.dhcp_compat = p_u8(d, len, 0, 1); };
        // Seconds an Established connection may carry no payload in either
        // direction before this module closes it (FIN, then TIMED_OUT to the
        // consumer). 0 disables the backstop entirely.
        // A transport-level backstop under the consumer's own lifetime
        // policy: the consumer knows what "idle" means for its protocol, but
        // a consumer without one, or a slot no consumer is tracking, must
        // not hold TCP state for good.
        // Bytes of each send buffer: what one connection keeps of what it
        // sent until the peer acknowledges it, for consumers that keep no
        // copy themselves (all but a `retains_send` one, granted `RETX`).
        // In flight is the least of it, the congestion window and the
        // peer's window. 0 keeps nothing: a graph may set it only when every
        // consumer retains what it sends (the composer checks).
        33, tcp_send_buf, u32, send_pool::BLOCK_DEFAULT
            => |s, d, len| { s.tcp_send_buf = p_u32(d, len, 0, send_pool::BLOCK_DEFAULT); };
        // Bytes of the whole send pool: as many `tcp_send_buf` blocks as it
        // holds, up to `POOL_BLOCKS`. The composer derives it from the
        // graph — 0 where no consumer of `net_out` leaves retention here
        // and no workload lane is served — and grows the heap by it on an
        // MCU-class target (`heap_per_param`).
        34, tcp_send_pool, u32, send_pool::POOL_DEFAULT
            => |s, d, len| { s.tcp_send_pool = p_u32(d, len, 0, send_pool::POOL_DEFAULT); };
        5, tcp_idle_s, u16, 0
            => |s, d, len| { s.tcp_idle_ticks = p_u16(d, len, 0, 0).saturating_mul(TCP_TIMER_HZ); };
        // Seconds FIN-WAIT-2 waits for the peer's FIN once ours is
        // acknowledged before the connection is reset and its slot freed. A
        // peer that acknowledges our close and never closes its half would
        // otherwise hold the slot for good. Clamped to >= 1.
        36, tcp_fin_wait_s, u16, tcp::FIN_WAIT_S_DEFAULT
            => |s, d, len| {
                s.tcp_fin_wait_ticks = p_u16(d, len, 0, tcp::FIN_WAIT_S_DEFAULT)
                    .max(1)
                    .saturating_mul(TCP_TIMER_HZ);
            };
        // Retransmissions of a segment or a FIN, zero-window probes or
        // keepalive probes the peer may leave unanswered before the
        // connection is given up: reset, and the consumer told TIMED_OUT.
        // On the doubling RTO schedule the default is about four minutes.
        // Clamped to >= 1.
        37, tcp_retries, u8, tcp::RETRIES_DEFAULT
            => |s, d, len| { s.tcp_retries = p_u8(d, len, 0, tcp::RETRIES_DEFAULT).max(1); };
        // Seconds of silence on an established connection before a
        // keepalive probe asks whether the peer is still there; probes
        // repeat every RTO and count against `tcp_retries`. 0 sends none:
        // a silent peer is then found by the idle close, if configured, or
        // never — on an MCU-class target, where the table is small, the
        // consumer's own lifetime is the bound.
        38, tcp_keepalive_s, u16, tcp::KEEPALIVE_S_DEFAULT
            => |s, d, len| {
                s.tcp_keepalive_ticks =
                    p_u16(d, len, 0, tcp::KEEPALIVE_S_DEFAULT).saturating_mul(TCP_TIMER_HZ);
            };
        // Pre-transport decision seam. `pre_transport` hands every validated
        // inbound IPv4 packet, and TCP/UDP packets to a `seam_v6` address,
        // to a director on `packet_out` and holds it
        // until a disposition arrives on `packet_in`; `off` (the default)
        // means the code path does not exist at runtime.
        6, packet_decision, u8, 0, enum { off=0, pre_transport=1 }
            => |s, d, len| { s.pkt_decision = p_u8(d, len, 0, 0); };
        // Milliseconds a packet is held awaiting disposition before it is
        // released and reported (`MSG_PKT_EXPIRED`). Clamped to >= 1: a
        // packet released before the director can answer is a seam that
        // does nothing.
        // Static addressing, for a link with no DHCP server and for bring-up,
        // where the stack must be able to speak before anything that could
        // assign it an address is known to work.
        8, static_ip, u32, 0
            => |s, d, len| { s.static_ip = p_u32(d, len, 0, 0); };
        9, static_netmask, u32, 0
            => |s, d, len| { s.static_netmask = p_u32(d, len, 0, 0); };
        10, static_gateway, u32, 0
            => |s, d, len| { s.static_gateway = p_u32(d, len, 0, 0); };
        // DNS server the stub resolver asks for named dials, encoded as
        // `static_ip` is. 0 defers to the server the DHCP lease supplied;
        // a static-IP deployment that dials names sets it.
        11, resolver, u32, 0
            => |s, d, len| { s.resolver = p_u32(d, len, 0, 0); };
        7, packet_hold_ms, u16, 50
            => |s, d, len| {
                let v = p_u16(d, len, 0, 50);
                s.pkt_hold_ms = if v == 0 { 1 } else { v };
            };
        // Packets the decision seam holds at once (`packet_decision`), each
        // a whole frame in this module's heap: a burst past them is refused
        // (`hold_refused`) and its peers retransmit. A graph that turns the
        // seam on declares them (the profile's figure is `MAX_PACKET_HOLD`);
        // with the seam off there are none. At most the slots a `pkt_id` can
        // name (`PKT_SLOT_BITS`).
        32, packet_holds, u16, 0
            => |s, d, len| { s.pkt_holds = p_u16(d, len, 0, 0); };
        // Declared capacities: each sizes a table in this module's heap at
        // construction. A graph that declares more than the defaults gives
        // the instance the heap for it (`heap.arena_bytes`).
        //
        // Lanes held (1..=255, a lane id is a u8; 0 serves no one): the
        // node graph's, which the composer adds, and its workloads'. Stated
        // to the kernel as the module is instantiated.
        12, lanes, u8, LANES_DEFAULT
            => |s, d, len| { s.lane_cap = p_u8(d, len, 0, LANES_DEFAULT); };
        // Datagram endpoints one lane may hold at once; a bind past it is
        // refused TOO_MANY_OPEN. The endpoint id is a u8, so all lanes together
        // share 256.
        13, lane_endpoints, u8, LANE_ENDPOINTS_DEFAULT
            => |s, d, len| { s.lane_endpoints = p_u8(d, len, 0, LANE_ENDPOINTS_DEFAULT); };
        // Peer nodes on the segment: the ARP table is this plus the
        // segment's own neighbours.
        14, max_peers, u16, 0
            => |s, d, len| { s.max_peers = p_u16(d, len, 0, 0); };
        // Resolver cache entries, and queries in flight, per owner (the node
        // and each lane): sized for a search list's expansion.
        20, dns_cache, u8, DNS_CACHE_DEFAULT
            => |s, d, len| { s.dns_cache_per = p_u8(d, len, 0, DNS_CACHE_DEFAULT); };
        21, dns_pending, u8, DNS_PENDING_DEFAULT
            => |s, d, len| { s.dns_pending_per = p_u8(d, len, 0, DNS_PENDING_DEFAULT); };
        // Held addresses the node answers for: the address table must keep
        // room for them beside every lane's workload address.
        22, max_held, u16, 0
            => |s, d, len| { s.max_held = p_u16(d, len, 0, 0); };
        // Datagram flows held (egress liveness, verdicts, service pins),
        // each lane's reserved floor of them, and how long an idle flow
        // nobody has answered lives (an answered one lives at least the
        // flow model's DATAGRAM_REPLIED_S). Construction requires
        // max_dg_flows >= lanes x floor.
        15, max_dg_flows, u16, flows::FLOWS_DEFAULT
            => |s, d, len| { s.max_dg_flows = p_u16(d, len, 0, flows::FLOWS_DEFAULT); };
        16, dg_flow_floor, u8, flows::FLOOR_DEFAULT
            => |s, d, len| { s.dg_flow_floor = p_u8(d, len, 0, flows::FLOOR_DEFAULT); };
        23, dg_flow_idle_s, u16, flows::IDLE_DEFAULT_S
            => |s, d, len| { s.dg_flow_idle_s = p_u16(d, len, 0, flows::IDLE_DEFAULT_S).max(1); };
        // Segments the node's net.route table may hold.
        24, max_segments, u8, route::SEGMENTS_DEFAULT
            => |s, d, len| { s.max_segments = p_u8(d, len, 0, route::SEGMENTS_DEFAULT); };
        // The net.policy tables this instance enforces, comma-separated, and
        // the bytes held for each (twice: a read lands whole in a spare).
        25, policy_tables, str, 0
            => |s, d, len| {
                let n = len.min(255);
                let mut i = 0usize;
                while i < n {
                    if let Some(b) = s.pol_names.get_mut(i) {
                        *b = *d.add(i);
                    }
                    i += 1;
                }
                s.pol_names_len = n as u8;
            };
        26, policy_bytes, u16, policy::BYTES_DEFAULT
            => |s, d, len| { s.policy_bytes = p_u16(d, len, 0, policy::BYTES_DEFAULT); };
        // net.policy tables this instance stores for the node (each of
        // `policy_bytes`): one per controller. 0 stores none: every REPLACE
        // is refused NO_SPACE.
        35, policy_store, u8, policy::STORE_DEFAULT
            => |s, d, len| { s.pol_store_n = p_u8(d, len, 0, policy::STORE_DEFAULT); };
        // Decision seam: MIRROR copies per second (a token bucket that
        // deep). 0, the default, makes every mirror a reported loss.
        27, packet_mirror_budget, u16, 0
            => |s, d, len| { s.pkt_mirror_budget = p_u16(d, len, 0, 0); };
        // Decision seam: the IPv6 addresses (comma-separated, RFC 4291
        // text, at most four) whose packets this module describes to the
        // director as `MSG_PKT_DECIDE6`, answering neighbour solicitation
        // and echo for them itself. Empty, the default: IPv6 is ignored.
        // Needs `packet_decision = pre_transport`.
        28, seam_v6, str, 0
            => |s, d, len| { seam_v6_param(s, d, len); };
        // IPv6 addresses (comma-separated, at most four) this stack
        // terminates TCP and UDP for, answering neighbour solicitation and echo for
        // them (`v6t.rs`). Empty, the default: none beyond the seam's.
        29, ip6, str, 0
            => |s, d, len| { ip6_param(s, d, len); };
        // The IPv6 router every IPv6 peer is reached through: one unicast
        // address, else construction is refused. Empty, the default: peers
        // are on-link.
        30, gateway6, str, 0
            => |s, d, len| {
                let t = core::slice::from_raw_parts(d, len);
                let n = t.iter().position(|&b| b == 0).unwrap_or(t.len());
                if n != 0 {
                    match ipv6::parse_text(&t[..n]) {
                        Some(a) if !ipv6::is_multicast(&a)
                            && !ipv6::is_unspecified(&a)
                            && !ipv6::is_loopback(&a)
                            && !ipv6::is_v4_mapped(&a) =>
                        {
                            s.v6_gateway = a;
                            s.v6_gateway_set = true;
                        }
                        _ => s.ip6_bad = 1,
                    }
                }
            };
        // Every arm of a secondary address needs the VIP authority's
        // verdict on the emission token it carries (identity.rs); installs
        // are disarmed whatever they ask. 0, the default: the install token
        // alone arms.
        31, arm_authority, u8, 0, enum { off=0, required=1 }
            => |s, d, len| { s.arm_authority = p_u8(d, len, 0, 1); };
        // Fast-path halves (same-node streams) one lane holds at once.
        17, lane_pairs, u8, LANE_PAIRS_DEFAULT
            => |s, d, len| { s.lane_pairs = p_u8(d, len, 0, LANE_PAIRS_DEFAULT); };
        // Event-queue slots reserved for each lane (at least 4): a lane's
        // queue fills only with its own events.
        18, lane_events, u8, LANE_EVENTS_DEFAULT
            => |s, d, len| { s.lane_events = p_u8(d, len, 0, LANE_EVENTS_DEFAULT).max(4); };
    }
}

// ============================================================================
// Helpers
// ============================================================================

unsafe fn log_info(s: &IpState, msg: &[u8]) {
    let sys = &*s.syscalls;
    dev_log(sys, 3, msg.as_ptr(), msg.len());
}

unsafe fn log_error(s: &IpState, msg: &[u8]) {
    let sys = &*s.syscalls;
    dev_log(sys, 1, msg.as_ptr(), msg.len());
}

// Formatting helpers (fmt_u32_raw, fmt_ip_raw) are in pic_runtime.rs

// ── Heap-held tables ────────────────────────────

/// An established connection holds its neighbour's mapping: an ARP entry
/// is pinned against a MAC change, an IPv6 peer entry against reuse.
unsafe fn neighbour_pin(s: &mut IpState, ip: u32) {
    if v6t::is_peer(ip) {
        v6t::pin(s, ip);
    } else {
        arp::pin(arp_tab(s), ip);
    }
}

/// The connection that held the mapping is gone.
unsafe fn neighbour_unpin(s: &mut IpState, ip: u32) {
    if v6t::is_peer(ip) {
        v6t::unpin(s, ip);
    } else {
        arp::unpin(arp_tab(s), ip);
    }
}

/// IPv6 peer entry `standin` is being reused for another peer: a handshake
/// still naming it would complete against the wrong neighbour, so one
/// waiting on this node's SYN-ACK is released quietly (the peer's retry
/// makes a fresh entry) and a dial of ours is failed `UNREACHABLE`.
/// Established connections hold the entry and are never here.
unsafe fn conns_drop_peer(s: &mut IpState, standin: u32) {
    let mut k = 0;
    while k < s.tcp_conns.len() {
        let c = &mut *s.tcp_conns.ptr_mut(k);
        if c.remote_ip == standin && !slot_is_free(c) {
            match c.state {
                tcp::TcpState::SynSent => {
                    c.state = tcp::TcpState::Closed;
                    c.pending_close_notify = NOTIFY_ERROR_UNREACH;
                }
                // A dial that failed already and still owes its answer.
                tcp::TcpState::Closed => {}
                _ => conn_reset(s, k),
            }
        }
        k += 1;
    }
}

/// The ARP pending set, `arp_pend_len` entries in the module heap.
///
/// # Safety
/// `s.arp_pend_ptr` is null or points at `s.arp_pend_len` entries the
/// module heap holds for the instance's lifetime.
unsafe fn arp_pending<'a>(s: &IpState) -> &'a mut [arp::ArpPending] {
    if s.arp_pend_ptr.is_null() {
        return &mut [];
    }
    core::slice::from_raw_parts_mut(s.arp_pend_ptr, s.arp_pend_len as usize)
}

/// The ARP table, `arp_len` entries in the module heap.
///
/// # Safety
/// `s` was constructed (`module_new` sized the table, or left it empty).
#[inline(always)]
unsafe fn arp_tab<'a>(s: &IpState) -> &'a mut [arp::ArpEntry] {
    if s.arp_ptr.is_null() {
        return &mut [];
    }
    core::slice::from_raw_parts_mut(s.arp_ptr, s.arp_len as usize)
}

/// Lane `lane` (1-based) of the lane table, if the table holds it.
///
/// # Safety
/// As [`arp_tab`].
#[inline(always)]
unsafe fn lane_at<'a>(s: &IpState, lane: u8) -> Option<&'a mut NetLane> {
    if lane == 0 || lane > s.lane_cap || s.lanes.is_null() {
        return None;
    }
    Some(&mut *s.lanes.add(lane as usize - 1))
}

/// Lane `lane`'s own state (1-based): `None` for lane 0, which names no
/// lane (a connection whose lane has gone), or one past the table.
///
/// # Safety
/// As [`arp_tab`]; `module_new` allocates a state per lane.
#[inline(always)]
unsafe fn lane_state<'a>(s: &IpState, lane: u8) -> Option<&'a mut LaneState> {
    if lane == 0 || lane > s.lane_cap || s.lane_states.is_null() {
        return None;
    }
    Some(&mut *s.lane_states.add(lane as usize - 1))
}

/// Whether lane `lane` is the node owner's: a module of the node's graph
/// commands on it. Its traffic is the node's own — it binds and leaves from
/// the node's addresses, and packet policy is the workloads'.
///
/// # Safety
/// As [`arp_tab`].
#[inline(always)]
unsafe fn lane_is_node(s: &IpState, lane: u8) -> bool {
    lane_at(s, lane).is_some_and(|l| l.active != 0 && l.owner_slot == 0)
}

/// Whether lane `lane` is a workload's: packet policy judges what it sends
/// and what reaches its endpoints. Neither the node's lane nor no lane (a
/// connection whose lane has gone) is.
///
/// # Safety
/// As [`arp_tab`].
#[inline(always)]
unsafe fn lane_is_workload(s: &IpState, lane: u8) -> bool {
    lane_at(s, lane).is_some_and(|l| l.active != 0 && l.owner_slot != 0)
}

/// The lane connection `idx` belongs to (0 for a slot past the table).
///
/// # Safety
/// As [`arp_tab`].
#[inline(always)]
unsafe fn conn_lane(s: &IpState, idx: usize) -> u8 {
    if idx < s.tcp_conns.len() {
        (*s.tcp_conns.ptr(idx)).lane
    } else {
        0
    }
}

/// The resolver cache partition of `lane`: its first entry and length;
/// empty for a lane the table does not hold.
#[inline(always)]
fn dns_cache_part(s: &IpState, lane: u8) -> (usize, usize) {
    let per = s.dns_cache_per as usize;
    if lane == 0 || lane > s.lane_cap {
        return (0, 0);
    }
    ((lane as usize - 1) * per, per)
}

/// The pending-query partition of `lane`, as [`dns_cache_part`].
#[inline(always)]
fn dns_pending_part(s: &IpState, lane: u8) -> (usize, usize) {
    let per = s.dns_pending_per as usize;
    if lane == 0 || lane > s.lane_cap {
        return (0, 0);
    }
    ((lane as usize - 1) * per, per)
}

/// Pending-query entries across every partition.
#[inline(always)]
fn dns_pending_total(s: &IpState) -> usize {
    s.lane_cap as usize * s.dns_pending_per as usize
}

/// Cache entry `i` (an index inside some lane's partition).
///
/// # Safety
/// `i < lane_cap * dns_cache_per`.
#[inline(always)]
unsafe fn dns_cache_at<'a>(s: &IpState, i: usize) -> &'a mut DnsCacheEntry {
    &mut *s.dns_cache.add(i)
}

/// Pending entry `i`.
///
/// # Safety
/// `i < dns_pending_total(s)`.
#[inline(always)]
unsafe fn dns_pending_at<'a>(s: &IpState, i: usize) -> &'a mut DnsPending {
    &mut *s.dns_pending.add(i)
}

/// `n` slots of `T` from the module heap, each set to `init`, or null when
/// the heap cannot hold them (or `n` is 0).
unsafe fn heap_table<T: Copy>(s: &IpState, n: usize, init: T) -> *mut T {
    if n == 0 {
        return core::ptr::null_mut();
    }
    let Some(bytes) = n.checked_mul(core::mem::size_of::<T>()) else {
        return core::ptr::null_mut();
    };
    if bytes > u32::MAX as usize {
        return core::ptr::null_mut();
    }
    let p = heap_alloc(&*s.syscalls, bytes as u32) as *mut T;
    if p.is_null() {
        return p;
    }
    let mut i = 0;
    while i < n {
        p.add(i).write(init);
        i += 1;
    }
    p
}

/// Log a construction refusal naming the declared input it could not meet.
unsafe fn refuse_capacity(s: &IpState, what: &[u8]) {
    let mut buf = [0u8; 96];
    let prefix = b"[ip] refusing to construct: the heap cannot hold ";
    let mut n = 0;
    for b in prefix.iter().chain(what.iter()) {
        if let Some(d) = buf.get_mut(n) {
            *d = *b;
            n += 1;
        }
    }
    dev_log(&*s.syscalls, 1, buf.as_ptr(), n);
}

/// Size the declared tables into the module heap. `false` (logged, naming
/// the table) when a declaration is inconsistent or the heap cannot hold it.
unsafe fn size_declared_tables(s: &mut IpState) -> bool {
    // The decision seam's holds: a `pkt_id` names at most PACKET_HOLDS_MAX.
    if usize::from(s.pkt_holds) > PACKET_HOLDS_MAX {
        let msg =
            b"[ip] refusing to construct: packet_holds exceeds the slots a pkt_id names (256)";
        dev_log(&*s.syscalls, 1, msg.as_ptr(), msg.len());
        return false;
    }
    if s.pkt_decision != PKT_DECISION_OFF && s.pkt_holds == 0 {
        let msg = b"[ip] refusing to construct: packet_decision needs packet_holds (the profile's figure is MAX_PACKET_HOLD)";
        dev_log(&*s.syscalls, 1, msg.as_ptr(), msg.len());
        return false;
    }
    if s.pkt_decision == PKT_DECISION_OFF && s.pkt_holds > 0 {
        let msg = b"[ip] refusing to construct: packet_holds declared but packet_decision=off";
        dev_log(&*s.syscalls, 1, msg.as_ptr(), msg.len());
        return false;
    }
    if s.pkt_holds > 0 {
        s.pkt_hold = heap_table(s, usize::from(s.pkt_holds), HeldPacket::EMPTY);
        s.pkt_owed_q = heap_table(
            s,
            usize::from(s.pkt_holds),
            OwedRef {
                slot: 0,
                _pad: 0,
                gen: 0,
            },
        );
        if s.pkt_hold.is_null() || s.pkt_owed_q.is_null() {
            refuse_capacity(s, b"the decision seam's holds (packet_holds)");
            return false;
        }
    }
    // The address table holds the primary, one address per lane, and the
    // held addresses: a declaration it cannot hold is refused here rather
    // than discovered when the next install is refused.
    if 1 + s.lane_cap as usize + s.max_held as usize > MAX_LOCAL_ADDRS {
        let msg = b"[ip] refusing to construct: lanes + max_held exceed the address table";
        dev_log(&*s.syscalls, 1, msg.as_ptr(), msg.len());
        return false;
    }
    let arp_n = s.max_peers as usize + arp::ARP_SEGMENT_ENTRIES;
    s.arp_ptr = heap_table(s, arp_n, arp::ArpEntry::empty());
    if s.arp_ptr.is_null() {
        refuse_capacity(s, b"the ARP table (max_peers)");
        return false;
    }
    s.arp_len = arp_n as u16;
    // A resolution may be outstanding for every neighbour at once.
    s.arp_pend_ptr = heap_table(s, arp_n, arp::ArpPending::empty());
    if s.arp_pend_ptr.is_null() {
        refuse_capacity(s, b"the ARP pending set (max_peers)");
        return false;
    }
    s.arp_pend_len = arp_n as u16;
    // IPv6 peers, on the targets that carry IPv6.
    if v6t::V6T {
        s.v6_peer_ptr = heap_table(s, arp_n, v6t::V6Peer::empty());
        if s.v6_peer_ptr.is_null() {
            refuse_capacity(s, b"the IPv6 peer table (max_peers)");
            return false;
        }
        s.v6_peer_len = arp_n as u16;
        // The router's entry is permanent: made here, so every stand-in's
        // next hop names it from the first frame.
        if s.v6_gateway_set {
            let gw = s.v6_gateway;
            v6t::peer_for(s, &gw);
        }
    }
    // Every consumer is a lane: its state, its event queue and its entry in
    // the lane table, `lanes` of each.
    let owners = s.lane_cap as usize;
    if owners > 0 {
        s.lane_states = heap_lane_states(s, owners);
        s.ev_slots = heap_table(
            s,
            owners * s.lane_events as usize,
            EvSlot {
                len: 0,
                frame: [0; NET_OUT_FRAME_MAX],
            },
        );
        s.lanes = heap_table(s, owners, NetLane::EMPTY);
        s.owner_rctx = heap_table(s, owners, OwnerRctx::EMPTY);
        if s.lane_states.is_null()
            || s.ev_slots.is_null()
            || s.lanes.is_null()
            || s.owner_rctx.is_null()
        {
            refuse_capacity(s, b"the lanes (lanes, lane_events)");
            return false;
        }
    }
    let mut lane = 0usize;
    let mut base = 0u32;
    while lane < owners {
        let st = &mut *s.lane_states.add(lane);
        st.ev_base = base;
        st.ev_cap = u16::from(s.lane_events);
        base += u32::from(s.lane_events);
        lane += 1;
    }
    s.dns_cache = heap_table(s, owners * s.dns_cache_per as usize, DnsCacheEntry::EMPTY);
    if owners > 0 && s.dns_cache_per > 0 && s.dns_cache.is_null() {
        refuse_capacity(s, b"the resolver cache (dns_cache)");
        return false;
    }
    s.dns_pending = heap_table(
        s,
        owners * s.dns_pending_per as usize,
        DnsPending {
            name: [0; DNS_NAME_CAP],
            name_len: 0,
            flags: 0,
            dial: Dial::none(REQUESTER_TAG_NONE),
            retries: 0,
            port: 0,
            id: 0,
            deadline_ms: 0,
            lane: 0,
            search: SEARCH_BARE,
            srv_port: 0,
            srv_ip: 0,
            src_slot: 0,
            dial_flags: 0,
            ended: 0,
            dial_by_ms: 0,
        },
    );
    if owners > 0 && s.dns_pending_per > 0 && s.dns_pending.is_null() {
        refuse_capacity(s, b"the resolver queries (dns_pending)");
        return false;
    }
    match s
        .send_pool
        .init(&*s.syscalls, s.tcp_send_buf, s.tcp_send_pool)
    {
        Ok(()) => true,
        Err(send_pool::PoolRefusal::Heap) => {
            refuse_capacity(s, b"the send buffers (tcp_send_pool)");
            false
        }
        Err(send_pool::PoolRefusal::Blocks) => {
            let m = b"[ip] refusing to construct: tcp_send_pool is not 1..=POOL_BLOCKS blocks of tcp_send_buf";
            dev_log(&*s.syscalls, 1, m.as_ptr(), m.len());
            false
        }
    }
}

/// The lane states, cleared in place.
unsafe fn heap_lane_states(s: &IpState, n: usize) -> *mut LaneState {
    let Some(bytes) = n.checked_mul(core::mem::size_of::<LaneState>()) else {
        return core::ptr::null_mut();
    };
    if bytes == 0 || bytes > u32::MAX as usize {
        return core::ptr::null_mut();
    }
    let p = heap_alloc(&*s.syscalls, bytes as u32) as *mut LaneState;
    if p.is_null() {
        return p;
    }
    let mut i = 0;
    while i < n {
        let e = &mut *p.add(i);
        e.pairs = 0;
        e.flows = 0;
        e.bytes_read = 0;
        e.evt_emptied = 0;
        e.evt_watched = false;
        e.head_done = 0;
        e.ev_base = 0;
        e.ev_head = 0;
        e.ev_count = 0;
        e.ev_cap = 0;
        e.rx_prev = 0;
        e.rx_epoch_ms = 0;
        e.rx_seen = [0; 4];
        e.dg_wait_ms = 0;
        i += 1;
    }
    p
}

// ── Local-address table helpers ─────────────────

/// CIDR prefix length for a contiguous IPv4 netmask (host order). `0` for a
/// zero mask. Used to seed slot 0's `prefix_len` from `s.netmask`.
#[inline]
fn prefix_len_from_netmask(netmask: u32) -> u8 {
    netmask.count_ones() as u8
}

/// Mirror the primary identity (`local_ip` / `netmask`) into slot 0 of the
/// address table. Called wherever `local_ip` changes (DHCP bind,
/// `force_configured`). Keeps the table the single logical source of truth
/// while `local_ip` remains the hot-path decoded cache.
#[inline]
unsafe fn sync_primary_slot(s: &mut IpState) {
    let a = &mut s.local_addrs[0];
    a.set_ipv4(s.local_ip);
    a.prefix_len = prefix_len_from_netmask(s.netmask);
    a.owner_tag = 0;
    a.flags = ADDR_FLAG_PRIMARY | ADDR_FLAG_ARMED;
}

/// Whether the stack can send to `remote` at all: it has a MAC, and an
/// IPv4 address to source from — or `remote` is an IPv6 peer, which is
/// sourced from a local IPv6 address (`v6t.rs`) whether or not IPv4 is
/// configured.
#[inline]
fn can_reach(s: &IpState, remote: u32) -> bool {
    s.mac_valid && (s.local_ip != 0 || v6t::is_peer(remote))
}

/// Outbound IPv4 source address for a conn's bound `slot`. Slot 0 (and the
/// `ANY` wildcard used by unbound/host traffic) sources from `local_ip`; a
/// concrete secondary sources from its table entry, falling back to the
/// primary if the slot has since been removed.
#[inline]
fn local_ip_for_slot(s: &IpState, slot: u16) -> u32 {
    if slot == 0 || slot == LOCAL_SLOT_ANY {
        return s.local_ip;
    }
    let i = slot as usize;
    if i < MAX_LOCAL_ADDRS && s.local_addrs[i].is_active() {
        s.local_addrs[i].ipv4()
    } else {
        s.local_ip
    }
}

/// Resolve an inbound destination IP to a local-address slot. `Some(0)` =
/// primary; `Some(i)` = secondary `i`; `None` = not one of ours. The
/// primary is one compare; secondaries go through the address index, so
/// a frame pays for the cluster it lands in rather than for the table.
#[inline]
fn local_slot_for_dst(s: &IpState, dst: u32) -> Option<u16> {
    if s.local_ip != 0 && dst == s.local_ip {
        return Some(0);
    }
    if dst == 0 {
        return None;
    }
    // SAFETY: the index is a power-of-two length by construction.
    unsafe {
        index::lookup(&s.addr_index, index::mix32(dst ^ s.index_seed), |i| {
            i != 0 && i < MAX_LOCAL_ADDRS && {
                let a = &s.local_addrs[i];
                a.is_active() && a.ipv4() == dst
            }
        })
        .map(|i| i as u16)
    }
}

/// True if `ip` is any configured local address (primary or secondary).
#[inline]
fn is_local_addr(s: &IpState, ip: u32) -> bool {
    local_slot_for_dst(s, ip).is_some()
}

/// Owner tag of a local-address slot. Slot 0 (host), the wildcard sentinel,
/// out-of-range, and inactive slots all report 0 (node owner). Used by
/// the bind-admission and demux gates.
#[inline]
fn owner_tag_for_slot(s: &IpState, slot: u16) -> u16 {
    let i = slot as usize;
    if slot == LOCAL_SLOT_ANY || i >= MAX_LOCAL_ADDRS {
        return 0;
    }
    let a = &s.local_addrs[i];
    if a.is_active() {
        a.owner_tag
    } else {
        0
    }
}

/// True if `slot` names an OWNED secondary (`owner_tag != 0`). Slot 0 and
/// unowned secondaries return false. With no owned secondary configured
/// this is always false, so every demux/admission gate keyed on it
/// collapses to a plain unowned match.
#[inline]
fn slot_is_owned(s: &IpState, slot: u16) -> bool {
    owner_tag_for_slot(s, slot) != 0
}

/// Resolve a nonzero bind owner to the slot that owner's bind is
/// anchored at: the first active local-address slot that owner owns, of
/// either family. The bind serves every address the owner holds
/// (`bind_serves`), so the anchor only names the bind. `None` = the owner has
/// no configured address on this host, so a bind stamped with it is refused
/// (the metal analogue of a process host's lease-owner gate). Owner 0 (host) is
/// never resolved here — it binds the wildcard slot.
#[inline]
fn slot_for_owner(s: &IpState, owner_tag: u16) -> Option<u16> {
    owner_slot_where(s, owner_tag, |_| true)
}

/// The first active IPv4 address slot owner `owner_tag` owns (never an IPv6
/// address's stand-in). `None` for owner 0 or an owner with no IPv4 address.
#[inline]
fn owner_slot_v4(s: &IpState, owner_tag: u16) -> Option<u16> {
    owner_slot_where(s, owner_tag, |a| a.flags & v6t::ADDR_FLAG_V6 == 0)
}

#[inline]
fn owner_slot_where(s: &IpState, owner_tag: u16, want: impl Fn(&LocalAddr) -> bool) -> Option<u16> {
    if owner_tag == 0 {
        return None;
    }
    let mut i = 0;
    while i < MAX_LOCAL_ADDRS {
        let a = &s.local_addrs[i];
        if a.is_active() && a.owner_tag == owner_tag && want(a) {
            return Some(i as u16);
        }
        i += 1;
    }
    None
}

/// Whether local slot `slot` is active and of the IPv6 family (`v6`) or the
/// IPv4 one.
#[inline]
fn slot_is_family(s: &IpState, slot: u16, v6: bool) -> bool {
    let i = slot as usize;
    if slot == LOCAL_SLOT_ANY || i >= MAX_LOCAL_ADDRS {
        return false;
    }
    let a = &s.local_addrs[i];
    a.is_active() && (a.flags & v6t::ADDR_FLAG_V6 != 0) == v6
}

/// Whether a listener or datagram endpoint bound at `(slot, owner)` is
/// offered traffic to local slot `dst`.
///
/// - The wildcard (`LOCAL_SLOT_ANY`) serves the addresses no workload owns:
///   the primary, unowned secondaries and the node's IPv6 addresses — never
///   an owned one.
/// - An owner's bind (a concrete anchor, `owner != 0`) serves every address
///   that owner holds, IPv4 and IPv6 alike: a dual-stack workload listens on
///   both families with one bind, and is offered no other owner's traffic.
/// - A concrete slot bound as owner 0 serves that slot alone.
///
/// With no owned secondary configured every slot is unowned, and the
/// wildcard matches every slot as a port-only match would.
#[inline]
fn bind_serves(s: &IpState, slot: u16, owner: u16, dst: u16) -> bool {
    let dst_owner = owner_tag_for_slot(s, dst);
    if slot == LOCAL_SLOT_ANY {
        dst_owner == 0
    } else if owner != 0 {
        dst_owner == owner
    } else {
        slot == dst
    }
}

/// Whether binds at `(a_slot, a_owner)` and `(b_slot, b_owner)` would both
/// be offered the same traffic under [`bind_serves`].
fn binds_overlap(s: &IpState, a_slot: u16, a_owner: u16, b_slot: u16, b_owner: u16) -> bool {
    let a_exact = a_slot != LOCAL_SLOT_ANY && a_owner == 0;
    let b_exact = b_slot != LOCAL_SLOT_ANY && b_owner == 0;
    if a_exact {
        return bind_serves(s, b_slot, b_owner, a_slot);
    }
    if b_exact {
        return bind_serves(s, a_slot, a_owner, b_slot);
    }
    match (a_slot == LOCAL_SLOT_ANY, b_slot == LOCAL_SLOT_ANY) {
        (true, true) => true,
        (false, false) => a_owner == b_owner,
        _ => false,
    }
}

// ── Emission control ────────────────────────────────────────────────
//
// An installed address is armed (it emits and answers ARP) or fenced (it
// does neither). The gate is `send_frame`, the one hand-off to the driver
// ring, so a fence holds for every path that builds a frame; ARP answering
// and conflict defence check the same flag. The primary is always armed.

/// Whether `ip` is one of ours AND armed.
#[inline]
fn is_armed_addr(s: &IpState, ip: u32) -> bool {
    match local_slot_for_dst(s, ip) {
        Some(slot) => s.local_addrs[slot as usize].flags & ADDR_FLAG_ARMED != 0,
        None => false,
    }
}

/// Whether a frame may be handed to the driver: its source address is not
/// one of ours, or is one of ours and armed. Source is read from the IPv4
/// header or the ARP sender field; anything else (a DHCP discover from
/// 0.0.0.0, a frame of another type) is not subject to emission control.
///
/// # Safety
/// `frame` must point to `len` readable bytes.
unsafe fn emission_allowed(s: &IpState, frame: *const u8, len: usize) -> bool {
    if len < eth::ETH_HEADER_LEN + 2 {
        return true;
    }
    let ethertype = ((*frame.add(12) as u16) << 8) | *frame.add(13) as u16;
    let src = match ethertype {
        eth::ETHERTYPE_IPV4 if len >= eth::ETH_HEADER_LEN + 20 => {
            let p = frame.add(eth::ETH_HEADER_LEN + 12);
            u32::from_be_bytes([*p, *p.add(1), *p.add(2), *p.add(3)])
        }
        eth::ETHERTYPE_ARP if len >= eth::ETH_HEADER_LEN + 28 => {
            let p = frame.add(eth::ETH_HEADER_LEN + 14);
            u32::from_be_bytes([*p, *p.add(1), *p.add(2), *p.add(3)])
        }
        // IPv6 sourced from a local IPv6 address is gated by its slot; a
        // neighbour advertisement for one (its target) is the address
        // speaking too.
        eth::ETHERTYPE_IPV6 if len >= eth::ETH_HEADER_LEN + ipv6::IPV6_HEADER_LEN => {
            let p = frame.add(eth::ETH_HEADER_LEN + 8);
            let mut a = [0u8; 16];
            core::ptr::copy_nonoverlapping(p, a.as_mut_ptr(), 16);
            let l4 = frame.add(eth::ETH_HEADER_LEN + ipv6::IPV6_HEADER_LEN);
            if *frame.add(eth::ETH_HEADER_LEN + 6) == ipv6::NH_ICMPV6
                && len >= eth::ETH_HEADER_LEN + ipv6::IPV6_HEADER_LEN + 24
                && *l4 == ipv6::ICMPV6_NA
            {
                core::ptr::copy_nonoverlapping(l4.add(8), a.as_mut_ptr(), 16);
            }
            return match v6t::slot_of_v6(s, &a) {
                Some(slot) => s.local_addrs[slot as usize].flags & ADDR_FLAG_ARMED != 0,
                None => true,
            };
        }
        _ => return true,
    };
    if src == 0 {
        return true;
    }
    match local_slot_for_dst(s, src) {
        Some(slot) => s.local_addrs[slot as usize].flags & ADDR_FLAG_ARMED != 0,
        None => true,
    }
}

/// Write one emission event to the address-control writer, if it listens.
unsafe fn addr_evt(s: &mut IpState, msg: u8, payload: &[u8]) {
    if s.addr_evt_chan < 0 {
        return;
    }
    let sys = &*s.syscalls;
    let mut scratch = [0u8; ADDR_EVT_MAX_RECORD];
    let _ = ip_net_write_frame(
        sys,
        s.addr_evt_chan,
        msg,
        payload.as_ptr(),
        payload.len(),
        scratch.as_mut_ptr(),
    );
}

unsafe fn addr_evt_refused(s: &mut IpState, addr16: &[u8; 16], op: u8, reason: u8) {
    let mut p = [0u8; 18];
    p[..16].copy_from_slice(addr16);
    p[16] = op;
    p[17] = reason;
    addr_evt(s, netid::MSG_ADDR_REFUSED, &p);
}

/// Mint an emission token: CSPRNG bytes mixed with the boot incarnation,
/// so it is fresh per install and unmatchable across boots. `Err(RETRY)`
/// while either source is still being seeded (the install waits); any other
/// error when a source failed (the install fails closed).
unsafe fn mint_token(s: &IpState) -> Result<[u8; 16], i32> {
    const RETRY: i32 = abi::kernel_abi::answer::RETRY;
    let sys = &*s.syscalls;
    let mut t = [0u8; 16];
    let rc = dev_csprng_fill(sys, t.as_mut_ptr(), 16);
    if rc == RETRY {
        return Err(RETRY);
    }
    if rc < 0 {
        log_info(s, b"[ip] token: no entropy");
        return Err(rc);
    }
    let Some(inc) = dev_boot_incarnation(sys) else {
        let mut probe = [0u8; 16];
        let rc = (sys.provider_call)(
            -1,
            abi::kernel_abi::BOOT_INCARNATION,
            probe.as_mut_ptr(),
            16,
            core::ptr::null_mut(),
            0,
        );
        if rc == RETRY {
            return Err(RETRY);
        }
        let mut line = *b"[ip] token: no boot incarnation rc=-000";
        let e = rc.unsigned_abs();
        line[36] = b'0' + ((e / 100) % 10) as u8;
        line[37] = b'0' + ((e / 10) % 10) as u8;
        line[38] = b'0' + (e % 10) as u8;
        log_info(s, &line);
        return Err(abi::kernel_abi::answer::FAILED);
    };
    let mut i = 0;
    while i < 16 {
        t[i] ^= inc[i];
        i += 1;
    }
    if t == [0u8; 16] {
        return Err(abi::kernel_abi::answer::FAILED);
    }
    Ok(t)
}

/// `ADDR_ARM` / `ADDR_FENCE`: the slot the token names, or the refusal.
unsafe fn addr_ctl_resolve(
    s: &mut IpState,
    addr16: &[u8; 16],
    token: &[u8; 16],
    op: u8,
) -> Option<usize> {
    let Some(slot) = addr_ctl_slot(s, addr16) else {
        addr_evt_refused(s, addr16, op, netid::refusal::NOT_FOUND);
        return None;
    };
    if slot == 0 {
        addr_evt_refused(s, addr16, op, netid::refusal::PRIMARY);
        return None;
    }
    let a = &s.local_addrs[slot as usize];
    // Constant-time compare: a token is a credential.
    let mut diff = 0u8;
    let mut i = 0;
    while i < 16 {
        diff |= a.token[i] ^ token[i];
        i += 1;
    }
    if diff != 0 {
        addr_evt_refused(s, addr16, op, netid::refusal::TOKEN_MISMATCH);
        return None;
    }
    Some(slot as usize)
}

unsafe fn addr_ctl_arm(s: &mut IpState, addr16: &[u8; 16], token: &[u8; 16], auth: &[u8]) {
    let Some(slot) = addr_ctl_resolve(s, addr16, token, IP_ADDR_ARM) else {
        return;
    };
    if s.arm_authority != 0 {
        arm_ask_authority(s, slot, addr16, auth);
        return;
    }
    arm_slot(s, slot, addr16);
}

/// Ask the VIP authority about an arm's emission token; the arm waits for
/// its verdict (`service_auth_rsp`). One at a time; unwired, refused.
unsafe fn arm_ask_authority(s: &mut IpState, slot: usize, addr16: &[u8; 16], auth: &[u8]) {
    if auth.is_empty() || auth.len() > netid::ARM_AUTH_MAX {
        addr_evt_refused(s, addr16, IP_ADDR_ARM, netid::refusal::NO_AUTHORITY);
        return;
    }
    if s.auth_req_chan < 0 || s.auth_rsp_chan < 0 || s.auth_wait_slot != 0xFFFF {
        addr_evt_refused(s, addr16, IP_ADDR_ARM, netid::refusal::AUTHORITY);
        return;
    }
    let sys = &*s.syscalls;
    let Some(inc) = dev_boot_incarnation(sys) else {
        addr_evt_refused(s, addr16, IP_ADDR_ARM, netid::refusal::AUTHORITY);
        return;
    };
    let generation = s.local_addrs[slot].generation;
    let mut f = [0u8; NET_FRAME_HDR + 16 + 4 + 16 + 2 + netid::ARM_AUTH_MAX];
    let plen = 16 + 4 + 16 + 2 + auth.len();
    f[0] = netid::MSG_ARM_AUTH_CHECK;
    f[1..3].copy_from_slice(&(plen as u16).to_le_bytes());
    let b = &mut f[NET_FRAME_HDR..];
    b[..16].copy_from_slice(addr16);
    b[16..20].copy_from_slice(&generation.to_le_bytes());
    b[20..36].copy_from_slice(&inc);
    b[36..38].copy_from_slice(&(auth.len() as u16).to_le_bytes());
    b[38..38 + auth.len()].copy_from_slice(auth);
    let total = NET_FRAME_HDR + plen;
    if (sys.channel_write)(s.auth_req_chan, f.as_ptr(), total) != total as i32 {
        addr_evt_refused(s, addr16, IP_ADDR_ARM, netid::refusal::AUTHORITY);
        return;
    }
    s.auth_wait_slot = slot as u16;
    s.auth_wait_gen = generation;
    s.auth_wait_addr = *addr16;
    s.auth_wait_digest = sha256(auth);
    s.auth_wait_deadline_ms = (dev_millis(sys) as u32)
        .wrapping_add(netid::ARM_AUTH_WAIT_MS)
        .max(1);
}

/// The authority's verdicts, and the deadline of the arm waiting on one.
unsafe fn service_auth_rsp(s: &mut IpState) {
    if s.auth_wait_slot == 0xFFFF {
        if s.auth_rsp_chan >= 0 {
            // A verdict nobody waits for is read and dropped.
            let sys = &*s.syscalls;
            let mut f = [0u8; NET_FRAME_HDR + netid::ARM_AUTH_VERDICT_LEN];
            let _ = net_read_frame(sys, s.auth_rsp_chan, f.as_mut_ptr(), f.len());
        }
        return;
    }
    let sys = &*s.syscalls;
    let mut f = [0u8; NET_FRAME_HDR + netid::ARM_AUTH_VERDICT_LEN];
    let (mt, plen) = net_read_frame(sys, s.auth_rsp_chan, f.as_mut_ptr(), f.len());
    let addr = s.auth_wait_addr;
    if mt == netid::ARM_AUTH_VERDICT && plen == netid::ARM_AUTH_VERDICT_LEN {
        let b = &f[NET_FRAME_HDR..];
        let gen = u32::from_le_bytes([b[16], b[17], b[18], b[19]]);
        if b[..16] == addr[..] && gen == s.auth_wait_gen && b[20..52] == s.auth_wait_digest[..] {
            let slot = s.auth_wait_slot as usize;
            s.auth_wait_slot = 0xFFFF;
            let verdict = b[52];
            // The install may have gone, or been replaced, while it waited.
            let live = s.local_addrs[slot].is_active() && s.local_addrs[slot].generation == gen;
            if verdict == 0 && live {
                arm_slot(s, slot, &addr);
            } else {
                let why = if verdict == 0 {
                    netid::refusal::NOT_FOUND
                } else {
                    0x80 | (verdict & 0x7F)
                };
                addr_evt_refused(s, &addr, IP_ADDR_ARM, why);
            }
            return;
        }
    }
    let now = dev_millis(sys) as u32;
    if now.wrapping_sub(s.auth_wait_deadline_ms) < 0x8000_0000 {
        s.auth_wait_slot = 0xFFFF;
        addr_evt_refused(s, &addr, IP_ADDR_ARM, netid::refusal::AUTHORITY);
    }
}

/// Arm local slot `slot` (its install token checked, and — under
/// `arm_authority` — its emission token accepted).
unsafe fn arm_slot(s: &mut IpState, slot: usize, addr16: &[u8; 16]) {
    let ipv4 = s.local_addrs[slot].ipv4();
    let generation = s.local_addrs[slot].generation;
    s.local_addrs[slot].flags |= ADDR_FLAG_ARMED;
    log_info(s, b"[ip] addr armed");
    if s.local_addrs[slot].flags & v6t::ADDR_FLAG_V6 != 0 {
        // A moving IPv6 VIP's new owner says so (RFC 4861 §7.2.6).
        v6t::announce(s, addr16);
    } else if s.netmask != 0 && s.local_ip != 0 && (ipv4 & s.netmask) == (s.local_ip & s.netmask) {
        send_gratuitous_arp(s, ipv4);
    }
    let mut p = [0u8; 20];
    p[..16].copy_from_slice(addr16);
    p[16..20].copy_from_slice(&generation.to_le_bytes());
    addr_evt(s, netid::MSG_ADDR_ARMED, &p);
}

unsafe fn addr_ctl_fence(s: &mut IpState, addr16: &[u8; 16], token: &[u8; 16]) {
    let Some(slot) = addr_ctl_resolve(s, addr16, token, IP_ADDR_FENCE) else {
        return;
    };
    let ipv4 = s.local_addrs[slot].ipv4();
    let generation = s.local_addrs[slot].generation;
    s.local_addrs[slot].flags &= !ADDR_FLAG_ARMED;
    // A frame from this address staged for the ring is not sent: the
    // cutoff must mean what it says.
    let mut discarded = 0u8;
    if s.pending_tx_len > 0 {
        let f = s.pending_tx_buf.as_ptr().add(2);
        let flen = s.pending_tx_len as usize - 2;
        if !emission_allowed(s, f, flen) {
            s.pending_tx_len = 0;
            s.tx_fenced = s.tx_fenced.wrapping_add(1);
            discarded = 1;
        }
    }
    let _ = ipv4;
    // The gate is closed. Whether the answer can say "wire" depends on
    // the driver: ask it to drain and, while it is still draining, hold
    // the event — bounded, so an unanswered drain still yields a truthful
    // ring hand-off answer.
    match driver_tx_drained(s) {
        DrainAnswer::Drained(index) => {
            emit_fenced(s, addr16, generation, index, netid::cutoff::WIRE, discarded);
        }
        DrainAnswer::Draining if s.fence_wait_slot == 0xFFFF => {
            s.fence_wait_slot = slot as u16;
            s.fence_wait_gen = generation;
            s.fence_wait_discarded = discarded;
            s.fence_wait_addr = *addr16;
            s.fence_wait_deadline_ms = (dev_millis(&*s.syscalls) as u32)
                .wrapping_add(FENCE_WIRE_WAIT_MS)
                .max(1);
        }
        _ => {
            let index = u64::from(s.tx_frame_count);
            s.fence_ring_handoff = s.fence_ring_handoff.wrapping_add(1);
            emit_fenced(
                s,
                addr16,
                generation,
                index,
                netid::cutoff::RING_HANDOFF,
                discarded,
            );
        }
    }
}

/// How long a fence waits for the driver's drain answer before the event
/// goes out at the ring hand-off.
const FENCE_WIRE_WAIT_MS: u32 = 500;

enum DrainAnswer {
    /// The driver reports the wire quiet; the completed transmit count.
    Drained(u64),
    /// Frames are still leaving.
    Draining,
    /// The driver on the frame edge serves no `net_tx_drain`.
    Unsupported,
}

/// Ask the driver at the other end of the frames output whether everything
/// handed over has left the NIC (`net::identity::tx_drain`). The edge
/// contract is bound on first use; a driver that serves none is
/// `Unsupported`, which reports the ring hand-off.
unsafe fn driver_tx_drained(s: &mut IpState) -> DrainAnswer {
    if s.out_chan < 0 {
        return DrainAnswer::Unsupported;
    }
    let sys = &*s.syscalls;
    if s.tx_drain < 0 {
        let h = dev_bind_port(
            sys,
            abi::registry::net_tx_drain::ID,
            abi::kernel_abi::bind::PORT_OUT,
            0,
        );
        if h < 0 {
            return DrainAnswer::Unsupported;
        }
        s.tx_drain = h;
    }
    let mut arg = [0u8; netid::tx_drain::ARG_LEN];
    let rc = dev_call(
        sys,
        s.tx_drain,
        abi::registry::net_tx_drain::DRAINED,
        arg.as_mut_ptr(),
        arg.len(),
    );
    if rc == 0 {
        DrainAnswer::Drained(u64::from(u32::from_le_bytes(arg)))
    } else if rc == abi::kernel_abi::answer::RETRY {
        DrainAnswer::Draining
    } else {
        DrainAnswer::Unsupported
    }
}

unsafe fn emit_fenced(
    s: &mut IpState,
    addr16: &[u8; 16],
    generation: u32,
    index: u64,
    cutoff: u8,
    discarded: u8,
) {
    log_info(s, b"[ip] addr fenced");
    let mut p = [0u8; 30];
    p[..16].copy_from_slice(addr16);
    p[16..20].copy_from_slice(&generation.to_le_bytes());
    p[20..28].copy_from_slice(&index.to_le_bytes());
    p[28] = cutoff;
    p[29] = discarded;
    addr_evt(s, netid::MSG_ADDR_FENCED, &p);
}

/// A fence waiting for the wire: answered when the driver reports it
/// quiet, or at the ring hand-off once the wait is exhausted.
unsafe fn step_fence_wait(s: &mut IpState) {
    if s.fence_wait_slot == 0xFFFF {
        return;
    }
    let now = dev_millis(&*s.syscalls) as u32;
    let expired = now.wrapping_sub(s.fence_wait_deadline_ms) < 0x8000_0000;
    let answer = driver_tx_drained(s);
    let (index, cutoff) = match answer {
        DrainAnswer::Drained(i) => (i, netid::cutoff::WIRE),
        DrainAnswer::Draining if !expired => return,
        _ => {
            s.fence_ring_handoff = s.fence_ring_handoff.wrapping_add(1);
            (u64::from(s.tx_frame_count), netid::cutoff::RING_HANDOFF)
        }
    };
    let addr = s.fence_wait_addr;
    let generation = s.fence_wait_gen;
    let discarded = s.fence_wait_discarded;
    s.fence_wait_slot = 0xFFFF;
    emit_fenced(s, &addr, generation, index, cutoff, discarded);
}

/// Broadcast a gratuitous ARP (L2-broadcast ARP reply) claiming `addr` for our
/// MAC. Sent once when a same-subnet secondary is added and after a DHCP
/// renewal for slot 0.
unsafe fn send_gratuitous_arp(s: &mut IpState, addr: u32) {
    if !s.mac_valid || addr == 0 {
        return;
    }
    let frame_len = arp::build_arp(
        s.tx_frame.as_mut_ptr(),
        arp::ARP_REPLY,
        &s.mac_addr,
        addr,
        &eth::BROADCAST_MAC,
        addr,
    );
    send_frame(s, s.tx_frame.as_ptr(), frame_len);
}

/// Write a net protocol frame to a channel.
/// Frame format: [msg_type: u8] [payload_len: u16 LE] [payload...]
/// Returns 0 on success, -1 on failure.
#[inline(always)]
/// Write a net_proto frame. Module-local variant of pic_runtime::net_write_frame
/// with i32 return (0 or -1) for IP's error handling pattern.
unsafe fn ip_net_write_frame(
    sys: &SyscallTable,
    chan: i32,
    msg_type: u8,
    payload: *const u8,
    payload_len: usize,
    scratch: *mut u8,
) -> i32 {
    // Build frame in scratch: [type][len_lo][len_hi][payload...]
    *scratch = msg_type;
    let pl = (payload_len as u16).to_le_bytes();
    *scratch.add(1) = pl[0];
    *scratch.add(2) = pl[1];
    if payload_len > 0 && !payload.is_null() {
        core::ptr::copy_nonoverlapping(payload, scratch.add(NET_FRAME_HDR), payload_len);
    }
    let total = NET_FRAME_HDR + payload_len;
    let written = (sys.channel_write)(chan, scratch, total);
    if written < total as i32 {
        answer::FAILED
    } else {
        0
    }
}

/// Send a MSG_DATA frame to the net consumer channel. Returns
/// `true` when the bytes were accepted (atomic-FIFO, so partial
/// writes are impossible). Callers MUST gate `rcv_nxt` /
/// `delivered_bytes` advancement and the outbound ACK on the return:
/// ACKing data the consumer never received makes the peer think it
/// landed and stop retransmitting, permanently losing payload.
/// The event channel of lane `lane`, `NO_CHANNEL` for no lane or one that is gone.
#[inline(always)]
unsafe fn lane_evt(s: &IpState, lane: u8) -> i32 {
    match lane_at(s, lane) {
        Some(l) if l.active != 0 => l.evt,
        _ => NO_CHANNEL,
    }
}

/// The lane endpoint `idx`'s events go to: its own, or — for a slot of no
/// lane (free, or released by the command being answered) — the lane whose
/// command this is.
#[inline(always)]
unsafe fn out_lane_conn(s: &IpState, idx: usize) -> u8 {
    match conn_lane(s, idx) {
        0 => s.cur_lane,
        lane => lane,
    }
}

/// The event channel for endpoint `idx`: its lane's.
#[inline(always)]
unsafe fn out_chan_conn(s: &IpState, idx: usize) -> i32 {
    lane_evt(s, out_lane_conn(s, idx))
}

/// The lane a ready-built endpoint frame is for: its endpoint's (a datagram
/// frame names the endpoint by `ep_id`, byte 3; the rest by `conn_id`, bytes
/// 3-4). Errors are not routed here: an error can name no endpoint
/// (`conn_id` 0, which is also a real endpoint), so its sender says where it
/// goes.
unsafe fn out_lane_frame(s: &IpState, frame: &[u8]) -> u8 {
    let (Some(&t), Some(&b3)) = (frame.first(), frame.get(3)) else {
        return s.cur_lane;
    };
    let dg = t == DG_MSG_BOUND || t == DG_MSG_RX_FROM || t == DG_MSG_CLOSED;
    let idx = if dg {
        b3 as usize
    } else if let Some(&b4) = frame.get(4) {
        u16::from_le_bytes([b3, b4]) as usize
    } else {
        return s.cur_lane;
    };
    out_lane_conn(s, idx)
}

/// Send a MSG_DATA frame to endpoint `conn_id`'s event channel. Returns
/// `true` when the bytes were accepted (atomic-FIFO, so partial writes are
/// impossible). Callers MUST gate `rcv_nxt` / `delivered_bytes` advancement
/// and the outbound ACK on the return: ACKing data the consumer never
/// received makes the peer think it landed and stop retransmitting,
/// permanently losing payload.
///
/// Data never overtakes a control frame: while the lane still has events
/// queued (an `MSG_ACCEPTED` and its peer report among them), or the
/// stream's `MSG_CONNECTED` is still owed (`dial_answered`), the write is
/// refused, exactly as a full channel refuses it, and the caller retries.
#[inline(always)]
unsafe fn net_send_data(s: &mut IpState, conn_id: u16, data: *const u8, data_len: usize) -> bool {
    let lane = out_lane_conn(s, conn_id as usize);
    let ch = lane_evt(s, lane);
    if ch < 0 || data_len == 0 {
        return true;
    }
    if !dial_answered(s, conn_id as usize) {
        return false;
    }
    if ev_queued(s, lane) != 0 {
        ev_drain_lane(s, lane);
        if ev_queued(s, lane) != 0 {
            return false;
        }
    }
    let sys = &*s.syscalls;
    let scratch = s.net_scratch.as_mut_ptr();
    let payload_len = 2 + data_len; // conn_id (u16 LE) + data
    let max_copy = abi::contracts::net::net_proto::data_capacity(NET_OUT_MAX_RECORD);
    if data_len > max_copy {
        return false;
    }
    core::ptr::write_volatile(scratch, NET_MSG_DATA);
    let pl = (payload_len as u16).to_le_bytes();
    core::ptr::write_volatile(scratch.add(1), pl[0]);
    core::ptr::write_volatile(scratch.add(2), pl[1]);
    let cb = conn_id.to_le_bytes();
    core::ptr::write_volatile(scratch.add(3), cb[0]);
    core::ptr::write_volatile(scratch.add(4), cb[1]);
    core::ptr::copy_nonoverlapping(data, scratch.add(5), data_len);
    let total = NET_FRAME_HDR + payload_len;
    let n = (sys.channel_write)(ch, scratch, total);
    if n == total as i32 {
        s.out_items = s.out_items.wrapping_add(1);
        true
    } else {
        false
    }
}

// ── Event queues ────────────────────────────────
//
// A control frame (`MSG_BOUND`, `MSG_ACCEPTED` and its peer report,
// `MSG_CLOSED`, `MSG_CONNECTED`, `MSG_ERROR`, …) that a full event channel
// refuses is queued rather than lost. Every lane has a queue of its own in
// the module heap, `lane_events` slots, so a lane's count is its queue's,
// kept on push and drain, and nothing scans one shared queue per send. A
// consumer that stops reading fills its own queue and no one else's: its
// events are refused (an accept, data held unacknowledged) and receive
// never pauses for it.

/// Event slot `i` of the heap array every lane's queue is a run of.
///
/// # Safety
/// `i` is inside some lane's run.
#[inline(always)]
unsafe fn ev_slot<'a>(s: &IpState, i: usize) -> &'a mut EvSlot {
    &mut *s.ev_slots.add(i)
}

/// Free slots in `lane`'s event queue; none for no lane.
#[inline(always)]
unsafe fn ev_room(s: &IpState, lane: u8) -> usize {
    lane_state(s, lane).map_or(0, |l| {
        (l.ev_cap as usize).saturating_sub(l.ev_count as usize)
    })
}

/// Frames `lane`'s event queue holds.
#[inline(always)]
unsafe fn ev_queued(s: &IpState, lane: u8) -> u16 {
    lane_state(s, lane).map_or(0, |l| l.ev_count)
}

/// Queue `frame` for `lane`. `false` when its queue is full, or there is no
/// such lane.
unsafe fn ev_push(s: &mut IpState, lane: u8, frame: &[u8]) -> bool {
    let Some(l) = lane_state(s, lane) else {
        return false;
    };
    if l.ev_count >= l.ev_cap || frame.is_empty() || frame.len() > NET_OUT_FRAME_MAX {
        return false;
    }
    let at = l.ev_base as usize
        + (l.ev_head as usize + l.ev_count as usize)
            .checked_rem(l.ev_cap as usize)
            .unwrap_or(0);
    let slot = ev_slot(s, at);
    let mut i = 0;
    while i < NET_OUT_FRAME_MAX {
        slot.frame[i] = match frame.get(i) {
            Some(b) => *b,
            None => 0,
        };
        i += 1;
    }
    slot.len = frame.len() as u8;
    l.ev_count += 1;
    s.ev_total = s.ev_total.saturating_add(1);
    true
}

/// Write out what `lane`'s queue holds, oldest first, until its channel
/// refuses one; the rest keep their order. A lane that has gone drops what
/// it had queued.
unsafe fn ev_drain_lane(s: &mut IpState, lane: u8) {
    let Some(l) = lane_state(s, lane) else {
        return;
    };
    if l.ev_count == 0 {
        return;
    }
    let ch = lane_evt(s, lane);
    let sys = &*s.syscalls;
    while l.ev_count > 0 {
        let at = l.ev_base as usize + l.ev_head as usize;
        let slot = ev_slot(s, at);
        if ch >= 0 {
            let len = slot.len as usize;
            let n = (sys.channel_write)(ch, slot.frame.as_ptr(), len);
            if n != len as i32 {
                return;
            }
        }
        l.ev_head = (l.ev_head as usize + 1)
            .checked_rem(l.ev_cap as usize)
            .unwrap_or(0) as u16;
        l.ev_count -= 1;
        s.ev_total = s.ev_total.saturating_sub(1);
    }
}

/// Drop everything `lane` has queued (its channel has gone).
unsafe fn ev_discard_lane(s: &mut IpState, lane: u8) {
    let Some(l) = lane_state(s, lane) else {
        return;
    };
    s.ev_total = s.ev_total.saturating_sub(u32::from(l.ev_count));
    l.ev_count = 0;
    l.ev_head = 0;
}

/// Send a short control frame to `lane`, queueing when its channel is full
/// rather than dropping. Frames for one lane leave in the order they were
/// made: a frame goes straight out only when nothing for the lane is still
/// queued. Returns `true` when delivered or queued (or the lane has gone);
/// `false` only when the lane's queue is itself full. Callers MUST gate any
/// state transition the consumer needs to learn about on this return.
unsafe fn net_send_or_queue_lane(s: &mut IpState, lane: u8, frame: &[u8]) -> bool {
    let ch = lane_evt(s, lane);
    if ch < 0 {
        return true;
    }
    if frame.is_empty() || frame.len() > NET_OUT_FRAME_MAX {
        return false;
    }
    ev_drain_lane(s, lane);
    if ev_queued(s, lane) == 0 {
        let sys = &*s.syscalls;
        let n = (sys.channel_write)(ch, frame.as_ptr(), frame.len());
        if n == frame.len() as i32 {
            return true;
        }
    }
    if ev_push(s, lane, frame) {
        return true;
    }
    s.ev_refused = s.ev_refused.wrapping_add(1);
    false
}

/// Send a short control frame to the lane of the endpoint it names.
unsafe fn net_send_or_queue(s: &mut IpState, frame: &[u8]) -> bool {
    let lane = out_lane_frame(s, frame);
    net_send_or_queue_lane(s, lane, frame)
}

/// Flush what every lane has queued. One compare when nothing is.
unsafe fn drain_pending_net_out(s: &mut IpState) {
    if s.ev_total == 0 {
        return;
    }
    let mut lane = 1u8;
    while lane <= s.lane_cap {
        if ev_queued(s, lane) != 0 {
            ev_drain_lane(s, lane);
        }
        if lane == u8::MAX {
            break;
        }
        lane += 1;
    }
}

/// A short control frame `[msg][len][payload]` built in `out`, its length.
fn ctl_frame(out: &mut [u8; NET_OUT_FRAME_MAX], msg: u8, payload: &[u8]) -> usize {
    let n = NET_FRAME_HDR + payload.len();
    if abi::contracts::net::net_proto::put_header(&mut out[..], msg, payload.len()).is_none()
        || n > NET_OUT_FRAME_MAX
    {
        return 0;
    }
    out[NET_FRAME_HDR..n].copy_from_slice(payload);
    n
}

/// The sidebands granted on endpoint `idx` (0 past the table).
#[inline(always)]
unsafe fn conn_flags(s: &IpState, idx: usize) -> u8 {
    if idx < s.tcp_conns.len() {
        (*s.tcp_conns.ptr(idx)).flags
    } else {
        0
    }
}

#[inline(always)]
#[must_use]
unsafe fn net_send_accepted(s: &mut IpState, conn_id: u16, local_port: u16) -> bool {
    // `[conn_id][local_port][flags_granted][generation = 0][alpn_len = 0]`.
    // Consumers that share `net_out` with other anchors (multi-anchor
    // graphs binding distinct ports) filter on `local_port` so they only
    // claim conn_ids whose listener matches their own CMD_BIND; without it
    // every consumer alloc_slot()s the same new conn_id and corrupts each
    // other's subsequent NET_MSG_DATA dispatch.
    use abi::contracts::net::net_proto::{put_accepted, Accepted, Opening, ACCEPTED_FIXED};
    let mut p = [0u8; ACCEPTED_FIXED];
    let n = put_accepted(
        &mut p,
        &Accepted {
            conn_id,
            local_port,
            opening: Opening {
                flags_granted: conn_flags(s, conn_id as usize),
                ..Opening::PLAIN
            },
        },
    )
    .unwrap_or(0);
    let mut frame = [0u8; NET_OUT_FRAME_MAX];
    let len = ctl_frame(&mut frame, NET_MSG_ACCEPTED, &p[..n]);
    let ok = net_send_or_queue(s, &frame[..len]);
    if ok {
        mint_trace(s, conn_id as usize, true);
    }
    ok
}

/// Mint the root trace context of stream `idx` when anyone will use it: the
/// telemetry port (an accepted stream's `tcp.connection` span starts here)
/// or the consumer, granted `TRACE`. One predicate — no clock read, no work
/// — when neither is, so tracing is zero-cost when unused. Head sampling is
/// decided once, here, and latched on the connection.
unsafe fn mint_trace(s: &mut IpState, idx: usize, span: bool) {
    if idx >= s.tcp_conns.len() {
        return;
    }
    let telemetry = dev_telemetry_enabled(&*s.syscalls);
    if !telemetry && s.tcp_conns[idx].flags & net_flag::TRACE == 0 {
        return;
    }
    let sys = &*s.syscalls;
    if telemetry && span {
        let now = dev_micros(sys);
        // `0` means "no span"; clamp a (boot-impossible) 0 to 1 so a real
        // accept is never mistaken for an unspanned slot.
        s.tcp_conns[idx].span_start_us = if now == 0 { 1 } else { now };
    }
    // Ids the pool cannot give: no trace context and no span (an all-zero
    // trace id is "none" to every consumer).
    if dev_csprng_fill(sys, s.tcp_conns[idx].trace_id.as_mut_ptr(), 16) < 0
        || dev_csprng_fill(sys, s.tcp_conns[idx].span_id.as_mut_ptr(), 8) < 0
    {
        s.tcp_conns[idx].trace_id = [0; 16];
        s.tcp_conns[idx].span_id = [0; 8];
        s.tcp_conns[idx].span_start_us = 0;
        s.tcp_conns[idx].sampled_flags = 0;
        return;
    }
    let trace_id = s.tcp_conns[idx].trace_id;
    s.tcp_conns[idx].sampled_flags = ingress_sample_decision(s.sample_permille, &trace_id);
}

/// Hand stream `conn_id`'s trace context up (`stream_trace`
/// `MSG_TRACE_CTX`), queued like a control frame so it precedes the
/// stream's first data. Only for a connection granted `TRACE`.
unsafe fn net_send_trace_ctx(s: &mut IpState, conn_id: u16) -> bool {
    use abi::contracts::net::stream_trace::{ctx, MSG_TRACE_CTX};
    let idx = conn_id as usize;
    if conn_flags(s, idx) & net_flag::TRACE == 0 {
        return true;
    }
    let c = &*s.tcp_conns.ptr(idx);
    let p = ctx(conn_id, &c.trace_id, &c.span_id, c.sampled_flags);
    let mut frame = [0u8; NET_OUT_FRAME_MAX];
    let len = ctl_frame(&mut frame, MSG_TRACE_CTX, &p);
    net_send_or_queue(s, &frame[..len])
}

/// `MSG_CLOSED` `[conn_id][kind]` (`net_proto::CLOSED_PEER_FIN` or
/// `CLOSED_GONE`).
#[inline(always)]
unsafe fn net_send_closed(s: &mut IpState, conn_id: u16, kind: u8) -> bool {
    // Observability: emit the `tcp.connection` span before the close frame so a
    // full out-queue can't skip it. Only fires for a span that was started
    // (server-accepted, telemetry wired); client connects never set it.
    let idx = conn_id as usize;
    if dev_telemetry_enabled(&*s.syscalls)
        && idx < s.tcp_conns.len()
        && s.tcp_conns[idx].span_start_us != 0
    {
        emit_conn_span(s, idx);
        s.tcp_conns[idx].span_start_us = 0;
    }
    let cb = conn_id.to_le_bytes();
    let frame = [
        NET_MSG_CLOSED,
        abi::contracts::net::net_proto::CLOSED_LEN as u8,
        0,
        cb[0],
        cb[1],
        kind,
    ];
    net_send_or_queue(s, &frame)
}

/// Head-sampling decision for a NEW ingress root, made ONCE at accept. Draws a
/// deterministic per-mille value from the (random) minted `trace_id` and
/// compares it to the configured `sample_permille` rate. Returns the W3C
/// trace-flags to stamp: `TRACE_FLAGS_SAMPLED` when sampled, else 0. The result
/// is stored in `TcpConn::sampled_flags` and BOTH emitted locally and
/// propagated downstream, so the decision is never recomputed (decide once
/// at ingress, carry in flags).
#[inline(always)]
fn ingress_sample_decision(permille: u16, trace_id: &[u8; 16]) -> u8 {
    // permille >= 1000 → always sampled (the common default); 0 → never.
    let draw = u16::from_le_bytes([trace_id[0], trace_id[1]]) % 1000;
    if draw < permille {
        abi::contracts::telemetry::TRACE_FLAGS_SAMPLED
    } else {
        0
    }
}

/// Emit the finished `tcp.connection` span using the connection's root trace
/// context (minted at accept, also propagated downstream), so the span and the
/// `MSG_TRACE_CTX` children share one `trace_id` / parent `span_id`. `name_id =
/// 0` is the first `[observability].spans` entry.
#[inline(never)]
unsafe fn emit_conn_span(s: &mut IpState, idx: usize) {
    // Bit test FIRST, before any clock read — the decision was latched at accept
    // (`sampled_flags`), never recomputed. An unsampled root emits nothing (and
    // its children won't either, since the cleared bit was propagated).
    let sampled_flags = s.tcp_conns[idx].sampled_flags;
    if sampled_flags & abi::contracts::telemetry::TRACE_FLAGS_SAMPLED == 0 {
        return;
    }
    let sys = &*s.syscalls;
    let me = dev_self_index(sys);
    if me < 0 {
        return;
    }
    let start = s.tcp_conns[idx].span_start_us;
    let end_raw = dev_micros(sys);
    let end = if end_raw < start { start } else { end_raw };
    let ctx = abi::contracts::telemetry::SpanContext {
        trace_id: s.tcp_conns[idx].trace_id,
        span_id: s.tcp_conns[idx].span_id,
        parent_id: [0u8; 8], // ip is the ingress → root span (no parent)
        flags: sampled_flags,
    };
    let span = abi::contracts::telemetry::Span {
        name_id: 0, // tcp.connection
        kind: abi::contracts::telemetry::SPAN_SERVER,
        status: abi::contracts::telemetry::STATUS_OK,
        start_micros: start,
        end_micros: end,
    };
    dev_telemetry_span(sys, -1, me as u16, &span, &ctx);
}

/// `MSG_BOUND`: listener `conn_id` serves `bind`, whose tag it carries.
#[inline(always)]
unsafe fn net_send_bound(s: &mut IpState, conn_id: u16, bind: &Bind) {
    let p = abi::contracts::net::net_proto::bound(&Bound {
        conn_id,
        local_port: bind.port,
        flags_granted: conn_flags(s, conn_id as usize),
        requester_tag: bind.requester_tag,
    });
    let mut frame = [0u8; NET_OUT_FRAME_MAX];
    let len = ctl_frame(&mut frame, NET_MSG_BOUND, &p);
    net_send_or_queue(s, &frame[..len]);
}

/// Who is at the other end of stream `idx`: `(address, port)` in host
/// order. A dial translated from a service address reports the service
/// address it dialled. A fast-path half has no recorded remote — the pair
/// is identified by `remote_ip == 0` — so its peer is derived from the
/// paired half: the address it is reached at and its port.
unsafe fn conn_peer(s: &IpState, idx: usize) -> (u32, u16) {
    if idx >= s.tcp_conns.len() {
        return (0, 0);
    }
    let c = &*s.tcp_conns.ptr(idx);
    if c.svc_vip != 0 {
        return (c.svc_vip, c.svc_vport);
    }
    let p = *s.loopback_peer.as_ptr().add(idx);
    if p >= 0 && (p as usize) < s.tcp_conns.len() {
        let half = &*s.tcp_conns.ptr(p as usize);
        return (local_ip_for_slot(s, half.local_slot), half.local_port);
    }
    (c.remote_ip, c.remote_port)
}

/// Report stream `conn_id`'s peer (`MSG_PEER`), queued like a control frame
/// so it reaches the consumer before the stream's first data.
#[must_use]
unsafe fn net_send_peer(s: &mut IpState, conn_id: u16) -> bool {
    let (addr, port) = conn_peer(s, conn_id as usize);
    let mut a16 = [0u8; 16];
    let b = addr.to_be_bytes();
    a16[0] = b[0];
    a16[1] = b[1];
    a16[2] = b[2];
    a16[3] = b[3];
    // An IPv6 peer is reported as itself, never as its stand-in.
    let mut family = abi::contracts::net::net_proto::AF_INET;
    if let Some(v6) = v6t::v6_of_standin(s, addr).filter(|_| v6t::is_peer(addr)) {
        a16 = v6;
        family = abi::contracts::net::net_proto::AF_INET6;
    }
    let mut frame = [0u8; NET_OUT_FRAME_MAX];
    match abi::contracts::net::net_proto::write_peer(&mut frame, conn_id, family, &a16, port) {
        Some(n) => net_send_or_queue(s, frame.get(..n).unwrap_or(&[])),
        None => false,
    }
}

/// Announce a stream that just reached its consumer: `MSG_ACCEPTED` (or
/// `MSG_CONNECTED`) and its peer report, together. Both are queued in order,
/// so the peer report precedes the stream's first data however full the
/// channel is; the announcement is made only when the lane's queue has room
/// for both, and is otherwise refused whole (`false`).
unsafe fn net_announce(s: &mut IpState, conn_id: u16, accepted: bool, local_port: u16) -> bool {
    let lane = out_lane_conn(s, conn_id as usize);
    let flags = conn_flags(s, conn_id as usize);
    let need =
        2 + (flags & net_flag::TRACE != 0) as usize + (flags & net_flag::CREDIT != 0) as usize;
    if lane_evt(s, lane) >= 0 && ev_room(s, lane) < need {
        ev_drain_lane(s, lane);
        if ev_room(s, lane) < need {
            return false;
        }
    }
    let first = if accepted {
        net_send_accepted(s, conn_id, local_port)
    } else {
        let ok = net_send_connected_only(s, conn_id);
        if ok {
            mint_trace(s, conn_id as usize, false);
        }
        ok
    };
    first
        && net_send_peer(s, conn_id)
        && net_send_trace_ctx(s, conn_id)
        && net_send_first_credit(s, conn_id)
}

/// `MSG_CONNECTED` and the stream's peer report (see [`net_announce`]).
#[inline(always)]
#[must_use]
unsafe fn net_send_connected(s: &mut IpState, conn_id: u16) -> bool {
    net_announce(s, conn_id, false, 0)
}

#[inline(always)]
#[must_use]
unsafe fn net_send_connected_only(s: &mut IpState, conn_id: u16) -> bool {
    // The dial it names is what routes it on a fanned `net_out`, and tells
    // the requester which of its dials this answers.
    use abi::contracts::net::net_proto::{put_connected, Connected, Opening, CONNECTED_FIXED};
    let dial = if (conn_id as usize) < s.tcp_conns.len() {
        s.tcp_conns[conn_id as usize].dial
    } else {
        Dial::none(REQUESTER_TAG_NONE)
    };
    let mut p = [0u8; CONNECTED_FIXED];
    let n = put_connected(
        &mut p,
        &Connected {
            conn_id,
            dial,
            opening: Opening {
                flags_granted: conn_flags(s, conn_id as usize),
                ..Opening::PLAIN
            },
        },
    )
    .unwrap_or(0);
    let mut frame = [0u8; NET_OUT_FRAME_MAX];
    let len = ctl_frame(&mut frame, NET_MSG_CONNECTED, &p[..n]);
    net_send_or_queue(s, &frame[..len])
}

/// Whether stream `idx`'s requester has been told it connected, sending a
/// `MSG_CONNECTED` still owed (`NOTIFY_CONNECTED`) if its lane has room for
/// it now. Nothing else of the stream goes up before it. `true` for a stream
/// that owes none.
#[inline(always)]
unsafe fn dial_answered(s: &mut IpState, idx: usize) -> bool {
    if idx >= s.tcp_conns.len() || (*s.tcp_conns.ptr(idx)).pending_close_notify != NOTIFY_CONNECTED
    {
        return true;
    }
    if !net_send_connected(s, idx as u16) {
        return false;
    }
    let c = &mut *s.tcp_conns.ptr_mut(idx);
    // The peer's FIN, taken while the answer waited, is told next.
    c.pending_close_notify = if c.state == tcp::TcpState::CloseWait {
        NOTIFY_PEER_FIN
    } else {
        NOTIFY_NONE
    };
    true
}

/// Connection `idx` is gone. Whether its dial was still unanswered: the
/// requester never had the connection, so the answer it is owed is that the
/// dial failed (`kind`, a `NOTIFY_ERROR_*`), and the slot is latched until
/// that has been sent.
unsafe fn unanswered_dial_fails(s: &mut IpState, idx: usize, kind: u8) -> bool {
    let c = &mut *s.tcp_conns.ptr_mut(idx);
    if c.pending_close_notify != NOTIFY_CONNECTED {
        return false;
    }
    let remote_ip = c.remote_ip;
    c.state = tcp::TcpState::Closed;
    c.pending_close_notify = kind;
    if remote_ip != 0 {
        neighbour_unpin(s, remote_ip);
    }
    true
}

/// `MSG_ERROR` on stream `conn_id`, which its consumer holds: the
/// connection's end follows as `MSG_CLOSED`. Returns whether the frame was
/// delivered or queued.
#[inline(always)]
unsafe fn net_send_error(s: &mut IpState, conn_id: u16, answer: i8) -> bool {
    let lane = out_lane_conn(s, conn_id as usize);
    net_send_error_to(s, lane, ErrorOf::Conn(conn_id), answer)
}

/// The dial that slot `idx` was opened for failed with `answer`. Returns
/// whether the frame was delivered or queued: a caller that gets `false`
/// latches the slot (`NOTIFY_ERROR_*`) until it is.
unsafe fn net_send_dial_failed(s: &mut IpState, idx: usize, answer: i8) -> bool {
    let dial = (*s.tcp_conns.ptr(idx)).dial;
    let lane = out_lane_conn(s, idx);
    net_send_error_to(s, lane, ErrorOf::Dial(dial), answer)
}

/// Refuse the dial being made: it opened nothing. Its answer always finds
/// room: a command is read, and a finished lookup given its outcome, only
/// with `LANE_EVENT_HEADROOM` slots free in the lane's queue.
unsafe fn refuse_dial(s: &mut IpState, answer: i8, dial: Dial) {
    let lane = s.cur_lane;
    net_send_error_to(s, lane, ErrorOf::Dial(dial), answer);
}

/// Refuse the `CMD_BIND` being served, on its tag. Its answer always finds
/// room, as a dial's does (`refuse_dial`).
unsafe fn refuse_bind(s: &mut IpState, answer: i8, tag: RequesterTag) {
    let lane = s.cur_lane;
    net_send_error_to(s, lane, ErrorOf::Bind(tag), answer);
}

unsafe fn net_send_error_to(s: &mut IpState, lane: u8, of: ErrorOf, answer: i8) -> bool {
    let p = abi::contracts::net::net_proto::error(of, answer);
    let mut frame = [0u8; NET_OUT_FRAME_MAX];
    let len = ctl_frame(&mut frame, NET_MSG_ERROR, &p);
    net_send_or_queue_lane(s, lane, &frame[..len])
}

/// Ask the consumer of `RETX` stream `conn_id` for its bytes again from
/// `from_seq` (`MSG_RETX_REQUEST`). The acknowledgement it resends from is
/// reported first, queued in order before it, so the consumer's retained
/// bytes are placed in sequence space by the time it is asked for them.
unsafe fn net_send_retx_request(s: &mut IpState, conn_id: u16, from_seq: u32) {
    report_ack(s, conn_id as usize, true);
    let p = abi::contracts::net::stream_retx::request(conn_id, from_seq);
    let mut frame = [0u8; NET_OUT_FRAME_MAX];
    let len = ctl_frame(&mut frame, NET_MSG_RETX_REQUEST, &p);
    net_send_or_queue(s, &frame[..len]);
}

/// Report the peer's cumulative acknowledgement to the consumer of `RETX`
/// stream `conn_id` (`MSG_RETX_ACK` `[conn_id][acked_seq][isn]`).
///
/// An acknowledgement is cumulative, so a later one stands for every one
/// before it: unless `queue`, the report is written only straight onto an
/// idle channel and never takes a place in the lane's event queue, which
/// the frames a consumer cannot do without (accepts, closes) need. A
/// report that does not go out leaves `ack_told` behind `SND.UNA`, and the
/// timer sweep tries it again.
unsafe fn net_send_ack(
    s: &mut IpState,
    conn_id: u16,
    acked_seq: u32,
    isn: u32,
    queue: bool,
) -> bool {
    let p = abi::contracts::net::stream_retx::ack(conn_id, acked_seq, isn);
    let mut frame = [0u8; NET_OUT_FRAME_MAX];
    let len = ctl_frame(&mut frame, NET_MSG_RETX_ACK, &p);
    let frame = &frame[..len];
    if queue {
        return net_send_or_queue(s, frame);
    }
    let lane = out_lane_conn(s, conn_id as usize);
    let ch = lane_evt(s, lane);
    if ch < 0 {
        return true;
    }
    if ev_queued(s, lane) != 0 {
        return false;
    }
    let sys = &*s.syscalls;
    (sys.channel_write)(ch, frame.as_ptr(), frame.len()) == frame.len() as i32
}

/// Whether stream `c` is past its handshake and still has a peer whose
/// acknowledgements mean something to its consumer.
#[inline(always)]
fn acks_reportable(c: &tcp::TcpConn) -> bool {
    !c.is_datagram
        && matches!(
            c.state,
            tcp::TcpState::Established
                | tcp::TcpState::CloseWait
                | tcp::TcpState::FinWait1
                | tcp::TcpState::FinWait2
                | tcp::TcpState::Closing
                | tcp::TcpState::LastAck
        )
}

/// The peer's acknowledgement on stream `idx` moved: release what it covers
/// from this module's copy, and for a connection granted `CREDIT` tell its
/// consumer how far it may now send (`report_credit`); or — for one granted
/// `RETX`, whose consumer holds the only copy of the bytes in flight — tell
/// the consumer (`MSG_RETX_ACK`) if that moved since it was last told.
unsafe fn report_ack(s: &mut IpState, idx: usize, queue: bool) {
    if idx >= s.tcp_conns.len() || s.loopback_peer[idx] >= 0 {
        return;
    }
    let flags = (*s.tcp_conns.ptr(idx)).flags;
    if flags & net_flag::RETX == 0 {
        sbuf_trim(s, idx);
        if flags & net_flag::CREDIT != 0 {
            report_credit(s, idx, queue);
        }
        return;
    }
    let c = &*s.tcp_conns.ptr(idx);
    if !acks_reportable(c) || c.ack_told == c.snd_una {
        return;
    }
    let (una, isn) = (c.snd_una, c.iss.wrapping_add(1));
    if una == isn && !queue {
        // Nothing of the stream acknowledged yet: nothing to release, and
        // a retransmission (which queues its report) anchors the window.
        return;
    }
    if net_send_ack(s, idx as u16, una, isn, queue) {
        (*s.tcp_conns.ptr_mut(idx)).ack_told = una;
    }
}

/// The send limit of `CREDIT` stream `idx`: the stream offset its block's
/// room reaches. This module keeps every byte the stream has sent and the
/// peer has not acknowledged, and stages the rest behind them, all in the
/// one block, so what it takes without holding the lane ends a block past
/// `SND.UNA`.
#[inline(always)]
unsafe fn credit_limit(s: &IpState, idx: usize) -> u32 {
    let c = &*s.tcp_conns.ptr(idx);
    c.snd_una
        .wrapping_sub(c.iss.wrapping_add(1))
        .wrapping_add(s.send_pool.grant())
}

/// Tell the consumer of `CREDIT` stream `idx` how far it may send
/// (`MSG_SEND_CREDIT`), when the acknowledgement has moved far enough since
/// it was last told (`ack_told`) to matter: a quarter of the block, or
/// everything sent and staged. Unless `queue`, the report goes only
/// straight onto an idle channel, like `net_send_ack`'s; one that does not
/// go out leaves `ack_told` behind, and the timer sweep tries it again.
unsafe fn report_credit(s: &mut IpState, idx: usize, queue: bool) {
    let c = &*s.tcp_conns.ptr(idx);
    // A dial whose `MSG_CONNECTED` waits for room (`NOTIFY_CONNECTED`) has
    // not been announced: its first limit goes with the announcement.
    if !acks_reportable(c) || c.pending_close_notify == NOTIFY_CONNECTED {
        return;
    }
    let (una, told) = (c.snd_una, c.ack_told);
    let moved = una.wrapping_sub(told);
    if moved == 0 {
        return;
    }
    let drained = una == c.snd_nxt && tcp::staged(c) == 0;
    if !queue && !drained && moved < s.send_pool.grant() / 4 {
        return;
    }
    if net_send_credit(s, idx as u16, credit_limit(s, idx), queue) {
        (*s.tcp_conns.ptr_mut(idx)).ack_told = una;
    }
}

/// A `MSG_SEND_CREDIT` `[conn_id][limit]` for stream `conn_id`: queued when
/// `queue`, else written only straight onto an idle channel (see
/// `net_send_ack`).
unsafe fn net_send_credit(s: &mut IpState, conn_id: u16, limit: u32, queue: bool) -> bool {
    use abi::contracts::net::stream_credit::{credit, MSG_SEND_CREDIT};
    let p = credit(conn_id, limit);
    let mut frame = [0u8; NET_OUT_FRAME_MAX];
    let len = ctl_frame(&mut frame, MSG_SEND_CREDIT, &p);
    let frame = &frame[..len];
    if queue {
        return net_send_or_queue(s, frame);
    }
    let lane = out_lane_conn(s, conn_id as usize);
    let ch = lane_evt(s, lane);
    if ch < 0 {
        return true;
    }
    if ev_queued(s, lane) != 0 {
        return false;
    }
    let sys = &*s.syscalls;
    (sys.channel_write)(ch, frame.as_ptr(), frame.len()) == frame.len() as i32
}

/// The first send limit of a stream granted `CREDIT`, queued with its
/// announcement: until it arrives its consumer may send nothing. `true`
/// when the stream was not granted it.
unsafe fn net_send_first_credit(s: &mut IpState, conn_id: u16) -> bool {
    let idx = conn_id as usize;
    if conn_flags(s, idx) & net_flag::CREDIT == 0 {
        return true;
    }
    if !net_send_credit(s, conn_id, credit_limit(s, idx), true) {
        return false;
    }
    let c = &mut *s.tcp_conns.ptr_mut(idx);
    c.ack_told = c.snd_una;
    true
}

// ─── datagram emitters ──────────────────────────────────────────
//
// See crates/fluxor-abi/src/contracts/net/datagram.rs for the wire shape. All
// helpers write into `s.net_scratch` and emit on `s.net_out_chan`. IPv4
// addresses are wire-order big-endian; ports are little-endian (matching
// the contract spec).

/// A `MSG_DG_BOUND` (`datagram::bound`): endpoint `ep_id` on `local_port`,
/// echoing the bind's `tag`.
#[inline(always)]
unsafe fn dg_send_bound(s: &mut IpState, ep_id: u8, local_port: u16, tag: u16) {
    use abi::contracts::net::datagram as dg;
    let [e, p0, p1, t0, t1] = dg::bound(ep_id, local_port, tag);
    let len = (dg::BOUND_LEN as u16).to_le_bytes();
    let frame: [u8; dg::FRAME_HDR + dg::BOUND_LEN] =
        [DG_MSG_BOUND, len[0], len[1], e, p0, p1, t0, t1];
    net_send_or_queue(s, &frame);
}

/// MSG_DG_RX_FROM (IPv4) payload:
/// `[ep_id:1][af:1=4][src_addr:4 BE][src_port:2 LE][data...]`.
#[inline(always)]
unsafe fn dg_send_rx_from_v4(
    s: &mut IpState,
    ep_id: u8,
    src_ip: u32,
    src_port: u16,
    data: *const u8,
    data_len: usize,
) {
    let ch = out_chan_conn(s, ep_id as usize);
    if ch < 0 || data_len == 0 {
        return;
    }
    // An IPv6 peer is reported as itself (`af = 6`), never as its stand-in.
    if v6t::is_peer(src_ip) {
        if let Some(a6) = v6t::v6_of_standin(s, src_ip) {
            dg_send_rx_from_v6(s, ch, ep_id, &a6, src_port, data, data_len);
        }
        return;
    }
    let sys = &*s.syscalls;
    let scratch = s.net_scratch.as_mut_ptr();
    let payload_len = 1 + 1 + 4 + 2 + data_len; // ep_id + af + addr + port + data
                                                // A datagram past the port's record bound is one no consumer reads.
    let max_copy = NET_OUT_MAX_RECORD - NET_FRAME_HDR;
    if payload_len > max_copy {
        return;
    }
    use core::ptr::write_volatile as wv;
    wv(scratch, DG_MSG_RX_FROM);
    let pl = (payload_len as u16).to_le_bytes();
    wv(scratch.add(1), pl[0]);
    wv(scratch.add(2), pl[1]);
    wv(scratch.add(3), ep_id);
    wv(scratch.add(4), DG_AF_INET);
    let ip_bytes = src_ip.to_be_bytes();
    wv(scratch.add(5), ip_bytes[0]);
    wv(scratch.add(6), ip_bytes[1]);
    wv(scratch.add(7), ip_bytes[2]);
    wv(scratch.add(8), ip_bytes[3]);
    let port_bytes = src_port.to_le_bytes();
    wv(scratch.add(9), port_bytes[0]);
    wv(scratch.add(10), port_bytes[1]);
    core::ptr::copy_nonoverlapping(data, scratch.add(11), data_len);
    (sys.channel_write)(ch, scratch, NET_FRAME_HDR + payload_len);
}

/// MSG_DG_RX_FROM (IPv6) payload:
/// `[ep_id:1][af:1=6][src_addr:16][src_port:2 LE][data...]`.
unsafe fn dg_send_rx_from_v6(
    s: &mut IpState,
    ch: i32,
    ep_id: u8,
    src: &[u8; 16],
    src_port: u16,
    data: *const u8,
    data_len: usize,
) {
    let sys = &*s.syscalls;
    let scratch = s.net_scratch.as_mut_ptr();
    let payload_len = 1 + 1 + 16 + 2 + data_len;
    if payload_len > NET_OUT_MAX_RECORD - NET_FRAME_HDR {
        return;
    }
    *scratch = DG_MSG_RX_FROM;
    let pl = (payload_len as u16).to_le_bytes();
    *scratch.add(1) = pl[0];
    *scratch.add(2) = pl[1];
    *scratch.add(3) = ep_id;
    *scratch.add(4) = abi::contracts::net::datagram::AF_INET6;
    core::ptr::copy_nonoverlapping(src.as_ptr(), scratch.add(5), 16);
    let pb = src_port.to_le_bytes();
    *scratch.add(21) = pb[0];
    *scratch.add(22) = pb[1];
    core::ptr::copy_nonoverlapping(data, scratch.add(23), data_len);
    (sys.channel_write)(ch, scratch, NET_FRAME_HDR + payload_len);
}

/// MSG_DG_CLOSED payload: `[ep_id:1]`.
#[inline(always)]
unsafe fn dg_send_closed(s: &mut IpState, ep_id: u8) {
    let mut frame = [0u8; 4];
    use core::ptr::write_volatile as wv;
    wv(frame.as_mut_ptr(), DG_MSG_CLOSED);
    wv(frame.as_mut_ptr().add(1), 1u8);
    wv(frame.as_mut_ptr().add(2), 0u8);
    wv(frame.as_mut_ptr().add(3), ep_id);
    net_send_or_queue(s, &frame);
}

/// A `MSG_DG_ERROR` (`datagram::error`) for endpoint `ep_id`, carrying the
/// negative Fluxor answer `answer`, untagged: an established endpoint's
/// error. A datagram error answers the command being served — a refused
/// bind or send — so it goes to the lane that sent it.
#[inline(always)]
unsafe fn dg_send_error(s: &mut IpState, ep_id: u8, answer: i8) {
    dg_send_error_tagged(
        s,
        ep_id,
        answer,
        abi::contracts::net::datagram::REQUESTER_TAG_NONE,
    );
}

/// A refused `CMD_DG_BIND`: no endpoint, on the bind's `tag`.
#[inline(always)]
unsafe fn dg_refuse_bind(s: &mut IpState, answer: i8, tag: u16) {
    dg_send_error_tagged(s, abi::contracts::net::datagram::NO_ENDPOINT, answer, tag);
}

#[inline(always)]
unsafe fn dg_send_error_tagged(s: &mut IpState, ep_id: u8, answer: i8, tag: u16) {
    use abi::contracts::net::datagram as dg;
    let lane = s.cur_lane;
    let [e, a, t0, t1] = dg::error(ep_id, answer, tag);
    let len = (dg::ERROR_LEN as u16).to_le_bytes();
    let frame: [u8; dg::FRAME_HDR + dg::ERROR_LEN] = [DG_MSG_ERROR, len[0], len[1], e, a, t0, t1];
    net_send_or_queue_lane(s, lane, &frame);
}

/// Length of a receive-window sharing epoch (`LaneState::rx_seen`).
const RX_EPOCH_MS: u32 = 50;

/// The most receivers any lane shared its ring between last epoch: what the
/// report states as `sharers`.
unsafe fn rx_sharers_peak(s: &IpState) -> u32 {
    let mut peak = 0u32;
    let mut lane = 1u8;
    while lane <= s.lane_cap {
        if let Some(st) = lane_state(s, lane) {
            peak = peak.max(u32::from(st.rx_prev));
        }
        if lane == u8::MAX {
            break;
        }
        lane += 1;
    }
    peak
}
/// Smallest window worth opening (RFC 9293 §3.8.6.2.2 receiver-side silly
/// window avoidance): below one default-MSS segment, advertise zero and
/// let the sweep reopen it once the ring has drained.
const MIN_OPEN_WND: u32 = 536;

/// Recompute the advertised receive window. Called after delivering data
/// on a connection, and by the sweep for a window backpressure closed.
///
/// Every connection delivers into the same consumer ring, so the window is
/// sized against that ring: the share offered is its free space divided
/// between the receivers active in this epoch or the last, less framing.
///
/// The share decides how far the right edge (RCV.NXT + RCV.WND) moves
/// forward, never that it moves back (RFC 9293 §3.8.6.2.2). Bytes the peer
/// sent inside an earlier, larger window are in flight under a promise;
/// refusing them at the window test would drop data the ring may well
/// hold, and the peer would wait out a retransmit to resend it. Delivery is
/// what guards the ring: a segment the ring cannot take is refused there
/// (RCV.NXT does not move, nothing is acknowledged) and the window closes
/// to zero, the one shrink a full ring forces. A continuity fence closes it
/// too (`rcv_wnd_exposed`).
unsafe fn update_rcv_wnd(s: &mut IpState, conn_idx: usize) {
    let sys = &*s.syscalls;
    // Epoch bookkeeping: which receivers on the connection's lane are
    // active, since they share its events ring.
    let now_ms = dev_millis(sys) as u32;
    let sharers = match lane_state(s, conn_lane(s, conn_idx)) {
        Some(st) => {
            if now_ms.wrapping_sub(st.rx_epoch_ms) >= RX_EPOCH_MS {
                let seen: u32 = st.rx_seen.iter().map(|w| w.count_ones()).sum();
                st.rx_prev = seen as u16;
                st.rx_seen = [0; 4];
                st.rx_epoch_ms = now_ms;
            }
            let bit = conn_idx & 255;
            st.rx_seen[bit >> 6] |= 1u64 << (bit & 63);
            let seen_now: u32 = st.rx_seen.iter().map(|w| w.count_ones()).sum();
            seen_now.max(u32::from(st.rx_prev)).max(1)
        }
        None => 1,
    };
    let out_ch = out_chan_conn(s, conn_idx);

    let rc = dev_channel_writable(sys, out_ch);
    let free = rc.max(0) as u32;
    let wnd = if rc <= 0 {
        // Zero free bytes is either a full ring or a channel with no ring
        // to measure (a mailbox reports 0 yet accepts a write), and a refused
        // op measures nothing. Readiness tells them apart: a full ring is
        // not writable.
        let poll_out = (sys.channel_poll)(out_ch, POLL_OUT);
        if poll_out > 0 && (poll_out as u32 & POLL_OUT) != 0 {
            tcp::MAX_RCV_WND as u32
        } else {
            0
        }
    } else {
        // Each segment is delivered as one MSG_DATA frame; reserve 1/16
        // for its header and connection id.
        let share = free / sharers;
        share - share / 16
    };
    let share = if wnd < MIN_OPEN_WND {
        0
    } else {
        wnd.min(tcp::MAX_RCV_WND as u32) as u16
    };
    let conn = &mut *s.tcp_conns.ptr_mut(conn_idx);
    let wnd = tcp::hold_right_edge(
        conn.rcv_wnd,
        conn.delivered_bytes.wrapping_sub(conn.consumed_bytes),
        share,
    );
    conn.consumed_bytes = conn.delivered_bytes;
    conn.rcv_wnd = continuity::rcv_wnd_exposed(s, conn_idx, wnd);
}

/// Ephemeral port range (IANA dynamic range, upper end kept clear of the
/// well-known static assignments some deployments still park above 65000).
const EPHEMERAL_LO: u16 = 49152;
const EPHEMERAL_HI: u16 = 65000;

/// CSPRNG candidates drawn before falling back to a scan.
const EPHEMERAL_TRIES: usize = 8;

/// Upper bound on the fallback scan. At most `MAX_TCP_CONNS` ports can be in
/// use, so a scan this long either finds a free port or proves the table is
/// the binding constraint rather than the range.
const EPHEMERAL_SCAN_MAX: usize = tcp::MAX_TCP_CONNS * 2;

/// Half-open occupancy at which a passive open stops spending a slot and
/// answers from a cookie: half the slots the table has backed. Measured
/// against what is backed, not the profile's ceiling, so half of the slots
/// that exist stay for completed connections and datagram binds whatever
/// the elastic region has granted; a table that grows for completed
/// handshakes raises it with them.
fn syn_cookie_watermark(s: &IpState) -> u32 {
    (s.tcp_conns.len() / 2) as u32
}

/// The owner the lane being served commands as, as the kernel attests it
/// (`LANE_TAKE`): the node owner (0) for a module of the node's graph, a
/// workload's own otherwise. A command never names its owner.
unsafe fn cmd_owner(s: &IpState) -> u16 {
    lane_at(s, s.cur_lane).map_or(0, |l| l.owner_slot)
}

/// Whether every consumer of a lane's events keeps its own copy of what it
/// sends (`channel::FACTS` on the events channel, `RETAINS_SEND`): its
/// connections are granted `RETX` and this module retains nothing for
/// them. A kernel that cannot say grants no `RETX`.
unsafe fn lane_retains(sys: &SyscallTable, evt: i32) -> bool {
    channel_facts(sys, evt)
        .is_some_and(|(_, flags)| flags & abi::kernel_abi::channel::facts::RETAINS_SEND != 0)
}

/// `channel::FACTS` for channel `ch`: `(producer owner, edge flags)`.
unsafe fn channel_facts(sys: &SyscallTable, ch: i32) -> Option<(u16, u8)> {
    use abi::kernel_abi::channel::{facts, FACTS};
    if ch < 0 {
        return None;
    }
    let mut a = [0u8; facts::LEN];
    let rc = (sys.provider_call)(ch, FACTS, a.as_mut_ptr(), a.len(), core::ptr::null_mut(), 0);
    if rc < 0 {
        return None;
    }
    Some((
        u16::from_le_bytes([a[facts::PRODUCER_OWNER], a[facts::PRODUCER_OWNER + 1]]),
        a[facts::FLAGS],
    ))
}

/// The sidebands this module grants of those `requested` on the lane being
/// served: `TRACE` when asked; `RETX` when every consumer of the lane's
/// events retains what it sends; `CREDIT` when asked on a lane this module
/// retains for (a `RETX` consumer is told every acknowledgement already).
/// `CURSORS` is a record layer's to serve, never this transport's. A
/// loopback pair, which has no acknowledgements to report, drops `CREDIT`
/// as it pairs (`connect_loopback`).
unsafe fn grant_flags(s: &IpState, requested: u8) -> u8 {
    let mut g = requested & (net_flag::TRACE | net_flag::CREDIT);
    if lane_at(s, s.cur_lane).is_some_and(|l| l.retx != 0) {
        g = (g & !net_flag::CREDIT) | net_flag::RETX;
    }
    g
}

/// Outcome of datagram bind admission.
enum DgBind {
    /// No endpoint holds an overlapping identity — allocate a new one.
    Fresh,
    /// The requested identity is already held by this owner; the bind is an
    /// idempotent retry and re-uses the existing endpoint.
    Existing(usize),
    /// The identity is held by someone else, or reachability overlaps an
    /// endpoint bound at a different address slot.
    Conflict,
}

/// Decide whether a datagram bind of `(port, slot, owner_tag)` may proceed.
///
/// Reachability is what makes two binds conflict, not the numeric port. An
/// owner's bind serves every address that owner holds, so two of the same
/// owner's binds are one identity whichever of its slots anchors them;
/// otherwise two binds conflict where [`binds_overlap`] says delivery would
/// offer both the same traffic, as a stream listen's does: the wildcard
/// overlaps the node's addresses, never an owner's. Two concrete slots of
/// different owners never overlap, which is why the same port bound at two
/// workloads' addresses, or at one workload's and the node's wildcard, is
/// two sockets. TCP listeners are a different protocol and never conflict
/// here — `find_listener_indexed` already excludes datagram slots in the
/// other direction.
unsafe fn dg_bind_admission(s: &IpState, port: u16, slot: u16, owner_tag: u16, lane: u8) -> DgBind {
    let mut i = 0;
    while i < MAX_DG_ENDPOINTS {
        let c = &*s.tcp_conns.ptr(i);
        if c.is_active() && c.is_datagram && c.local_port == port {
            let same_owner = owner_tag != 0
                && c.owner_tag == owner_tag
                && c.local_slot != LOCAL_SLOT_ANY
                && slot != LOCAL_SLOT_ANY;
            if c.local_slot == slot || same_owner {
                // A retry by the holder: the same owner, from the same lane.
                // Another lane of the same owner is a second claimant, and
                // handing it this endpoint would leave it unable to command
                // the endpoint it was given.
                if c.owner_tag == owner_tag && c.lane == lane {
                    return DgBind::Existing(i);
                }
                return DgBind::Conflict;
            }
            if binds_overlap(s, c.local_slot, c.owner_tag, slot, owner_tag) {
                return DgBind::Conflict;
            }
        }
        // An endpoint's egress port is a slot-0 binding: a node bind there
        // would be handed the endpoint's replies.
        if c.is_active()
            && c.is_datagram
            && c.egress_port == port
            && (slot == LOCAL_SLOT_ANY || slot == 0)
        {
            return DgBind::Conflict;
        }
        i += 1;
    }
    DgBind::Fresh
}

/// Datagram endpoints lane `lane` holds now.
unsafe fn lane_endpoint_count(s: &IpState, lane: u8) -> usize {
    let mut n = 0;
    let mut i = 0;
    while i < MAX_DG_ENDPOINTS && i < s.tcp_conns.len() {
        let c = &*s.tcp_conns.ptr(i);
        if c.is_active() && c.is_datagram && c.lane == lane {
            n += 1;
        }
        i += 1;
    }
    n
}

/// The endpoint lane `lane` already holds on `port` (a bind retry, which
/// takes no new id), if any.
unsafe fn dg_bind_existing(s: &IpState, port: u16, lane: u8) -> Option<usize> {
    if port == 0 {
        return None;
    }
    let mut i = 0;
    while i < MAX_DG_ENDPOINTS && i < s.tcp_conns.len() {
        let c = &*s.tcp_conns.ptr(i);
        if c.is_active() && c.is_datagram && c.lane == lane && c.local_port == port {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Pick a free connection slot for a datagram endpoint, starting the scan at
/// a CSPRNG-chosen offset.
///
/// The slot index is the `ep_id` the consumer echoes back on every send and
/// close, and the command channel carries no producer identity, so a
/// consecutively-allocated index is guessable from a consumer's own
/// endpoints. Starting the scan at a random offset removes the ordinal
/// relationship. It is unpredictability, not authority — see the datagram
/// section of `README.md`. Falls back to the first free slot when the CSPRNG
/// is unavailable: a bind carries no sequence-space secret, so refusing it
/// for want of entropy would cost availability and buy nothing.
unsafe fn alloc_dg_slot(s: &mut IpState) -> Option<usize> {
    let sys = &*s.syscalls;
    let mut r = [0u8; 1];
    let start = if dev_csprng_fill(sys, r.as_mut_ptr(), 1) < 0 {
        0usize
    } else {
        (r[0] as usize) % MAX_DG_ENDPOINTS
    };
    // Endpoints live in the first `MAX_DG_ENDPOINTS` slots: the wire's
    // `ep_id` is a u8, and the id space binds the endpoint count.
    let mut n = 0;
    while n < MAX_DG_ENDPOINTS {
        let ci = (start + n) % MAX_DG_ENDPOINTS;
        if slot_is_free(&*s.tcp_conns.ptr(ci)) {
            return Some(ci);
        }
        n += 1;
    }
    None
}

/// Is `port` already bound by a TCP connection or datagram endpoint?
unsafe fn port_in_use(s: &IpState, port: u16) -> bool {
    // The resolver's port is not in the connection table; it is held
    // for the module's lifetime.
    if port != 0 && port == s.resolver_port {
        return true;
    }
    if PORT_REF_ENTRIES > 1 {
        return *s.port_ref.as_ptr().add(port as usize) != 0;
    }
    let mut i = 0;
    while i < s.tcp_conns.len() {
        let c = &*s.tcp_conns.ptr(i);
        if c.is_active() && (c.local_port == port || (c.is_datagram && c.egress_port == port)) {
            return true;
        }
        i += 1;
    }
    false
}

/// Allocate an ephemeral port.
///
/// Every allocation draws a fresh CSPRNG candidate rather than incrementing
/// from the last one: an incrementing sequence makes the next allocation
/// predictable from any observed connection, which is half of what an
/// off-path attacker needs to forge into a live conversation. Candidates are
/// probed against the table, and a bounded scan covers the case where the
/// random draws keep landing on live ports.
///
/// `None` means no port could be allocated — either the CSPRNG is
/// unavailable, in which case allocation fails closed rather than falling
/// back to a guessable sequence, or the range is exhausted.
unsafe fn next_port(s: &mut IpState) -> Option<u16> {
    let sys = &*s.syscalls;
    let span = (EPHEMERAL_HI - EPHEMERAL_LO) as u32;
    let mut last = EPHEMERAL_LO;

    let mut tries = 0;
    while tries < EPHEMERAL_TRIES {
        let mut r = [0u8; 2];
        if dev_csprng_fill(sys, r.as_mut_ptr(), 2) < 0 {
            s.drops.entropy_unavailable = s.drops.entropy_unavailable.wrapping_add(1);
            return None;
        }
        let cand = EPHEMERAL_LO + ((u16::from_le_bytes(r) as u32) % span) as u16;
        if !port_in_use(s, cand) {
            s.next_ephemeral_port = cand;
            return Some(cand);
        }
        last = cand;
        tries += 1;
    }

    // Bounded fallback scan from the last candidate.
    let mut scanned = 0;
    let mut cand = last;
    while scanned < EPHEMERAL_SCAN_MAX {
        cand = if cand + 1 >= EPHEMERAL_HI {
            EPHEMERAL_LO
        } else {
            cand + 1
        };
        if !port_in_use(s, cand) {
            s.next_ephemeral_port = cand;
            return Some(cand);
        }
        scanned += 1;
    }
    s.drops.port_exhausted = s.drops.port_exhausted.wrapping_add(1);
    None
}

/// Establish the per-boot ISN secret, once. Returns `false` when the kernel
/// CSPRNG is unavailable; callers must then refuse to open a connection
/// rather than fall back to a derivation an observer can reproduce.
unsafe fn ensure_isn_secret(s: &mut IpState) -> bool {
    if s.isn_secret_valid {
        return true;
    }
    let sys = &*s.syscalls;
    let rc = dev_csprng_fill(sys, s.isn_secret.as_mut_ptr(), 16);
    if rc < 0 {
        s.drops.entropy_unavailable = s.drops.entropy_unavailable.wrapping_add(1);
        // `RETRY` is the pool still being seeded: a wait, not a failure,
        // so it is neither logged nor latched.
        if rc != abi::kernel_abi::answer::RETRY && !s.entropy_warned {
            s.entropy_warned = true;
            log_error(s, b"[ip] no entropy: tcp opens refused");
        }
        return false;
    }
    s.isn_secret_valid = true;
    true
}

/// The keyed per-tuple value the ISS and the SYN cookie are built from:
/// SipHash-2-4 under the per-boot secret over the four-tuple, the epoch and
/// a domain byte — `0` for an ISS, `1` for a cookie — so neither one tells
/// an off-path peer the other. Callers must have established the secret
/// first (`ensure_isn_secret`).
unsafe fn tuple_prf(
    s: &IpState,
    local_ip: u32,
    local_port: u16,
    remote_ip: u32,
    remote_port: u16,
    epoch: u32,
    domain: u8,
) -> u32 {
    let l = local_ip.to_be_bytes();
    let r = remote_ip.to_be_bytes();
    let lp = local_port.to_be_bytes();
    let rp = remote_port.to_be_bytes();
    let e = epoch.to_le_bytes();
    let m = [
        l[0], l[1], l[2], l[3], r[0], r[1], r[2], r[3], lp[0], lp[1], rp[0], rp[1], e[0], e[1],
        e[2], e[3], domain,
    ];
    siphash24(&s.isn_secret, &m) as u32
}

/// Coarse epoch a SYN cookie is minted in: ~65.5 s per tick.
#[inline]
unsafe fn cookie_epoch(s: &IpState) -> u32 {
    (dev_millis(&*s.syscalls) >> 16) as u32
}

/// SYN cookie for one four-tuple in one epoch. The construction is the ISS
/// hash with the epoch mixed in and the epoch's low bits written into the
/// cookie's low bits, so the returning ACK names the epoch its cookie was
/// minted in without a table.
///
/// Nothing about the connection needs to be smuggled through the cookie: no
/// TCP option is negotiated (`tcp::cookie_mode_admissible`), so every field
/// of the connection block is either a compile-time constant or a field of
/// the returning ACK.
///
/// # Safety
/// The ISN secret must be established.
unsafe fn compute_syn_cookie(
    s: &IpState,
    local_ip: u32,
    local_port: u16,
    remote_ip: u32,
    remote_port: u16,
    epoch: u32,
) -> u32 {
    let f = tuple_prf(s, local_ip, local_port, remote_ip, remote_port, epoch, 1);
    (f & !tcp::SYN_COOKIE_EPOCH_MASK) | (epoch & tcp::SYN_COOKIE_EPOCH_MASK)
}

/// Whether a cookie minted here could still be returning: one was minted in
/// the current or the preceding epoch, the two `validate_syn_cookie`
/// accepts. Outside that, a bare ACK at a listening port is a segment for
/// no connection, and validating it would only give a blind flood its
/// chance.
#[inline]
unsafe fn cookie_may_return(s: &IpState) -> bool {
    s.cookie_minted && cookie_epoch(s).wrapping_sub(s.cookie_epoch_last) <= 1
}

/// Validate a cookie carried back in an ACK. Accepts the current epoch and
/// the one before it — the epoch bits in the cookie select which, so at most
/// one hash is evaluated and there is no scan an attacker can lengthen.
///
/// # Safety
/// The ISN secret must be established.
unsafe fn validate_syn_cookie(
    s: &IpState,
    local_ip: u32,
    local_port: u16,
    remote_ip: u32,
    remote_port: u16,
    cookie: u32,
) -> bool {
    let now = cookie_epoch(s);
    let bits = cookie & tcp::SYN_COOKIE_EPOCH_MASK;
    let mut back: u32 = 0;
    while back < 2 {
        let epoch = now.wrapping_sub(back);
        if (epoch & tcp::SYN_COOKIE_EPOCH_MASK) == bits
            && compute_syn_cookie(s, local_ip, local_port, remote_ip, remote_port, epoch) == cookie
        {
            return true;
        }
        back += 1;
    }
    false
}

/// Initial send sequence number, RFC 6528 §3: `ISN = M + F(tuple, secret)`,
/// where `M` is a 4-microsecond timer and `F` mixes the connection's
/// four-tuple with a per-boot secret.
///
/// The point of the construction is that the offset is per-tuple: the timer
/// alone would let any peer predict every other connection's sequence space,
/// and a per-tuple offset alone would repeat across incarnations of the same
/// tuple. Callers must have established the secret first
/// (`ensure_isn_secret`).
unsafe fn compute_iss(
    s: &IpState,
    local_ip: u32,
    local_port: u16,
    remote_ip: u32,
    remote_port: u16,
) -> u32 {
    let sys = &*s.syscalls;
    // 4 µs tick, the rate RFC 6528 specifies for M.
    let m = (dev_micros(sys) >> 2) as u32;

    let f = tuple_prf(s, local_ip, local_port, remote_ip, remote_port, 0, 0);
    m.wrapping_add(f)
}

/// Send a raw ethernet frame via `out_chan`. Frames are length-prefixed
/// (`[len:u16 LE][payload]`) so the byte-stream FIFO to the NIC driver
/// preserves frame boundaries; writes are atomic (all 2+N bytes or
/// nothing). If the channel is full the frame is staged in
/// `pending_tx_buf` and retried on the next step.
///
/// Returns `true` iff the frame is safely queued (committed to the
/// ring or stashed for retry). On `false` the caller MUST NOT advance
/// state that assumes the bytes are on the wire (`snd_nxt`, etc.) —
/// TCP retransmit / pending-cmd stash logic relies on this.
unsafe fn send_frame(s: &mut IpState, frame: *const u8, len: usize) -> bool {
    if s.out_chan < 0 || len == 0 || len > MAX_FRAME_SIZE - 2 {
        return false;
    }
    // The emission gate: a frame sourced from a fenced address does not
    // reach the driver ring, whatever path built it. This is the boundary
    // `MSG_ADDR_FENCED` reports, so it is the one place the check lives.
    if !emission_allowed(s, frame, len) {
        s.tx_fenced = s.tx_fenced.wrapping_add(1);
        return false;
    }
    // A frame to an IPv6 peer's stand-in leaves as IPv6 (`v6t.rs`), or not
    // at all: one with no neighbour yet is lost as on a wire, and TCP
    // resends it.
    let (frame, len) = match v6t::tx_translate(s, frame, len) {
        None => (frame, len),
        Some(0) => return true,
        Some(n) => (s.v6t_out.as_ptr(), n),
    };
    let sys = &*s.syscalls;

    // Flush any frame pending from a previous step before writing a new one.
    if s.pending_tx_len > 0 {
        let p = (sys.channel_poll)(s.out_chan, POLL_OUT);
        if p > 0 && (p as u32 & POLL_OUT) != 0 {
            let plen = s.pending_tx_len as usize;
            let n = (sys.channel_write)(s.out_chan, s.pending_tx_buf.as_ptr(), plen);
            if n != plen as i32 {
                // Ring had room reported by POLL_OUT but not enough
                // for the full frame; atomic-FIFO write rejected.
                // Keep the stash; caller must not advance state.
                s.tlm.bp_steps = s.tlm.bp_steps.wrapping_add(1);
                return false;
            }
            s.tx_frame_count = s.tx_frame_count.wrapping_add(1);
            s.tlm.bytes_out = s.tlm.bytes_out.wrapping_add(plen as u32);
            s.pending_tx_len = 0;
        } else {
            s.tlm.bp_steps = s.tlm.bp_steps.wrapping_add(1);
            return false;
        }
    }

    // Stage "[len_lo][len_hi][frame...]" in pending_tx_buf for atomic write.
    let pbuf = s.pending_tx_buf.as_mut_ptr();
    core::ptr::write_volatile(pbuf, len as u8);
    core::ptr::write_volatile(pbuf.add(1), (len >> 8) as u8);
    core::ptr::copy_nonoverlapping(frame, pbuf.add(2), len);
    let total = 2 + len;

    let poll = (sys.channel_poll)(s.out_chan, POLL_OUT);
    if poll > 0 && (poll as u32 & POLL_OUT) != 0 {
        let n = (sys.channel_write)(s.out_chan, pbuf, total);
        if n == total as i32 {
            s.tx_frame_count = s.tx_frame_count.wrapping_add(1);
            s.tlm.bytes_out = s.tlm.bytes_out.wrapping_add(total as u32);
            return true;
        }
        // POLL_OUT reported space but the atomic write didn't fit —
        // bytes are already in `pbuf`, so stash for the next tick.
        s.pending_tx_len = total as u16;
        s.tlm.bp_steps = s.tlm.bp_steps.wrapping_add(1);
        true
    } else {
        s.pending_tx_len = total as u16;
        s.tlm.bp_steps = s.tlm.bp_steps.wrapping_add(1);
        true
    }
}

// ============================================================================
// Module ABI
// ============================================================================

fluxor_rt::module_facts! {
    state: IpState,
    arena: HEAP_DEFAULT_BYTES,
    records: [
        // The largest record on `net_out`: a datagram of one link MTU from
        // an IPv4 peer, longer than a stream's MSS of data (`[conn_id]` +
        // 1460 B) and a v6 datagram (`[ep_id][af][addr 16][port]` + 1452 B).
        out 1 NET_OUT_MAX_RECORD = abi::contracts::net::datagram::TRANSPORT_RECORD_MAX,
        // A command up to a send block's worth (`NET_IN_PAYLOAD_MAX`).
        in 1 NET_IN_ACCEPTS_RECORD = NET_FRAME_HDR + NET_IN_PAYLOAD_MAX,
        // An address-control command: an owner's name-service context, the
        // longest (an arm with its authority token is shorter).
        in 2 ADDR_CTL_ACCEPTS_RECORD = NET_FRAME_HDR + netid::owner_resolver::PAYLOAD_MAX,
        // A disposition.
        in 3 PACKET_IN_ACCEPTS_RECORD = NET_FRAME_HDR + 24,
        // A decision record, the IPv6 one the longest.
        out 3 PACKET_OUT_MAX_RECORD = NET_FRAME_HDR + abi::contracts::net::packet::DECIDE6_LEN,
        // A held frame forwarded whole, behind its id and disposition.
        out 4 PACKET_FWD_MAX_RECORD = 1600,
        // An emission event.
        out 5 ADDR_EVT_MAX_RECORD = netid::EVENT_RECORD_MAX,
    ],
}

// The same figure as data, so `pack` records this module's resident footprint in
// its manifest and a graph's state-arena demand can be summed host-side. `ip` is
// the module that most needs it: at the embedded profile's 16-entry TCP table it
// measures 59,400 bytes, which is 90% of an RP2040's whole 64 KiB state arena.

// The heap the declared tables are sized into (see "Declared capacities"):
// elastic on aarch64, so the cap costs only what the tables touch.

/// PIC module ABI entry: construct module state in `state` (kernel-allocated
/// from the manifest-declared `state_size`).
///
/// # Safety
/// `state` / `params` / `syscalls` are kernel-owned buffers passed across the
/// module ABI. The kernel guarantees `state` is at least `state_size` bytes,
/// `params` is at least `params_len` bytes, and `state` is zero-initialised.
#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
#[link_section = ".text.module_new"]
pub unsafe extern "C" fn module_new(
    in_chan: i32,
    out_chan: i32,
    ctrl_chan: i32,
    params: *const u8,
    params_len: usize,
    state: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    // SAFETY: `state` / `syscalls` are kernel-owned buffers passed across the
    // module ABI. We null-check both before deref, bounds-check `state_size`
    // against `sizeof::<IpState>()`, and the kernel guarantees the buffer is
    // zero-initialised by `alloc_state()`.
    unsafe {
        if syscalls.is_null() || state.is_null() {
            return answer::INVALID;
        }
        if state_size < core::mem::size_of::<IpState>() {
            return answer::NO_MEMORY;
        }

        // State memory is already zeroed by kernel's alloc_state()
        let s = &mut *(state as *mut IpState);

        s.syscalls = syscalls as *const SyscallTable;
        s.in_chan = in_chan;
        s.out_chan = out_chan;
        s.ctrl_chan = ctrl_chan;

        s.use_dhcp = 1;
        // Per-target head-sampling default,
        // overridable by the `trace_sample_permille` param. The bcm2712 (aarch64)
        // module artefact is the pi5-class rig → 50‰; MCU silicon (rp2350/rp2040,
        // thumbv8m/v6m) → 0‰ so tiny targets pay no tracing cost by default.
        #[cfg(target_arch = "aarch64")]
        {
            s.sample_permille = 50;
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            s.sample_permille = 0;
        }
        s.mac_valid = false;

        // No loopback pairs yet (state arrives zeroed; 0 is a valid
        // slot index, so the "none" sentinel must be set explicitly).
        let mut li = 0;
        while li < tcp::MAX_TCP_CONNS {
            s.loopback_peer[li] = -1;
            li += 1;
        }
        s.arp_wait_len = 0;
        s.arp_wait_overflow = 0;

        // The ARP table and its pending set are sized from `max_peers`
        // with the other declared tables, once the params are read.
        s.arp_pend_ptr = core::ptr::null_mut();
        s.arp_pend_len = 0;
        s.echo_tokens = ECHO_REPLIES_PER_S;
        s.echo_refill_ms = 0;
        let mut i;

        // Initialize DHCP
        s.dhcp = dhcp::DhcpClient::new();

        // Initialize TCP connections: the inline block. Further slots
        // are backed, and initialised, as `alloc_free_slot` grows the table.
        s.tcp_conns.init();
        index::clear(&mut s.conn_index);
        index::clear(&mut s.addr_index);
        // Taken here and nowhere else: both indexes are searched under the
        // seed they were built with, so a seed established later — after an
        // address is already indexed, say — would strand every entry that
        // came before it.
        //
        // Folded from the boot incarnation rather than drawn from the
        // module's own CSPRNG. The incarnation is already unpredictable to
        // anyone off the host and costs no entropy to read, whereas a draw
        // here would consume from the same stream the ISNs and ephemeral
        // ports come out of — moving every later value and making this
        // module's randomness depend on how many seeds it happened to take.
        // Zero when the incarnation is not up yet: no worse than an
        // unseeded hash, and still one value for the module's whole life.
        s.index_seed = match dev_boot_incarnation(&*s.syscalls) {
            Some(inc) => {
                let mut v = 0u32;
                let mut b = 0;
                while b < 16 {
                    v ^= u32::from(inc[b]) << ((b % 4) * 8);
                    b += 1;
                }
                v
            }
            None => 0,
        };
        i = 0;
        while i < MAX_LISTENERS {
            s.listeners[i] = 0;
            i += 1;
        }
        i = 0;
        while i < PORT_REF_ENTRIES {
            s.port_ref[i] = 0;
            i += 1;
        }
        i = 0;
        while i < HO_SRC_ENTRIES {
            s.ho_src[i] = index::SourceCount::empty();
            i += 1;
        }
        s.ho_src_untracked = 0;
        s.free_head = 0;
        s.free_len = 0;
        s.push_head = 0;
        s.push_len = 0;
        s.alloc_scan_cursor = 0;
        s.alloc_scan_step = u32::MAX;
        s.alloc_scanned = 0;
        {
            // Queued low to high so allocation hands out the lowest slot
            // first.
            let mut i = tcp_slot_lo();
            while i < s.tcp_conns.len() {
                free_push(s, i);
                i += 1;
            }
        }
        s.sweep_cursor = 0;
        s.sweep_window_ms = dev_millis(&*s.syscalls) as u32;
        s.sweep_window_no = 0;
        s.sweep_pace = SweepPace::OnTime;
        s.sweep_held_ms = 0;
        s.chal_epoch = 0;

        s.ip_id = 1;
        // Scan cursor only; every allocation draws a fresh CSPRNG candidate.
        s.next_ephemeral_port = 0;
        s.drops = IpDrops::new();
        s.chal_ack_budget = tcp::CHALLENGE_ACK_GLOBAL_BUDGET;
        s.chal_refill_ticks = 0;
        s.isn_secret = [0u8; 16];
        s.cookie_minted = false;
        s.cookie_epoch_last = 0;
        s.isn_secret_valid = false;
        s.entropy_warned = false;
        s.gw_pin_pending = false;
        s.gw_pin_ip = 0;
        s.dial_flags = 0;

        // Every consumer is a lane, taken from the kernel as it attaches.
        let sys = &*s.syscalls;
        s.net_in_chan = -1;
        s.addr_evt_chan = dev_channel_port(sys, 1, ADDR_EVT_PORT); // out[5]: emission events (optional)
        s.auth_rsp_chan = dev_channel_port(sys, 0, AUTH_RSP_PORT); // in[5]: authority verdicts (optional)
        s.auth_req_chan = dev_channel_port(sys, 1, AUTH_REQ_PORT); // out[7]: token checks (optional)
        s.auth_wait_slot = 0xFFFF;
        s.addr_generation = 0;
        s.tx_fenced = 0;
        s.fence_wait_slot = 0xFFFF;
        s.tx_drain = -1;
        s.fence_wait_discarded = 0;
        s.fence_wait_gen = 0;
        s.fence_wait_deadline_ms = 0;
        s.fence_wait_addr = [0; 16];
        s.fence_ring_handoff = 0;
        s.pkt_in_chan = dev_channel_port(sys, 0, PACKET_IN_PORT); // in[3]: dispositions (optional)
        s.pkt_out_chan = dev_channel_port(sys, 1, PACKET_OUT_PORT); // out[3]: decision records
        s.pkt_fwd_chan = dev_channel_port(sys, 1, PACKET_FWD_PORT); // out[4]: forwarded frames
        continuity::init(s); // in[4] / out[6]: transport continuity (optional)
        let sys = &*s.syscalls;

        // Decision seam starts empty; generation 1 so a zero `pkt_id` never
        // names a live hold.
        s.pkt_decision = PKT_DECISION_OFF;
        s.pkt_hold_ms = 50;
        s.pkt_mirror_budget = 0;
        s.pkt_mirror_tokens = 0;
        s.pkt_mirror_at_ms = 0;
        s.pkt_gen = 1;
        s.pkt_held = 0;
        s.pkt_stats = PktSeamStats::default();
        s.seam_v6 = [[0; 16]; SEAM_V6_MAX];
        s.seam_v6_count = 0;
        s.seam_v6_bad = 0;
        s.v6_local = [[0; 16]; v6t::V6T_LOCALS];
        s.v6_local_slot = [0; v6t::V6T_LOCALS];
        s.v6_peer_ptr = core::ptr::null_mut();
        s.v6_peer_len = 0;
        s.v6_gateway = [0; 16];
        s.v6_gateway_set = false;
        s.ip6_bad = 0;
        s.v6t_stats = v6t::V6tStats::default();
        s.ip6_param = [[0; 16]; SEAM_V6_MAX];
        s.ip6_param_count = 0;
        // The holds are sized (and emptied, `HeldPacket::EMPTY`) with the
        // declared tables below.

        // in[2]: addr control (optional): an ordinary wired edge from its one
        // writer — on a node that creates workloads, the workload creator.
        s.addr_ctl_chan = dev_channel_port(sys, 0, ADDR_CTL_PORT);

        // Address table starts empty; slot 0 is the primary and is kept in
        // sync with `local_ip` (host-owned, owner_tag 0, flags.PRIMARY). Its
        // IPv4 is populated when DHCP binds or `force_configured` runs.
        let mut ai = 0;
        while ai < MAX_LOCAL_ADDRS {
            *s.local_addrs.as_mut_ptr().add(ai) = LocalAddr::empty();
            ai += 1;
        }
        s.local_addrs[0].flags = ADDR_FLAG_PRIMARY | ADDR_FLAG_ARMED;

        // Parse TLV params. The declared capacities take their defaults
        // here too, for a graph that passes no params at all.
        s.lane_cap = LANES_DEFAULT;
        s.lane_endpoints = LANE_ENDPOINTS_DEFAULT;
        s.dns_cache_per = DNS_CACHE_DEFAULT;
        s.dns_pending_per = DNS_PENDING_DEFAULT;
        s.lane_pairs = LANE_PAIRS_DEFAULT;
        s.lane_events = LANE_EVENTS_DEFAULT;
        s.max_dg_flows = flows::FLOWS_DEFAULT;
        s.dg_flow_floor = flows::FLOOR_DEFAULT;
        s.dg_flow_idle_s = flows::IDLE_DEFAULT_S;
        s.max_segments = route::SEGMENTS_DEFAULT;
        s.policy_bytes = policy::BYTES_DEFAULT;
        s.pol_store_n = policy::STORE_DEFAULT;
        s.pkt_holds = 0;
        s.tcp_send_buf = send_pool::BLOCK_DEFAULT;
        s.tcp_send_pool = send_pool::POOL_DEFAULT;
        s.tcp_fin_wait_ticks = tcp::FIN_WAIT_S_DEFAULT.saturating_mul(TCP_TIMER_HZ);
        s.tcp_keepalive_ticks = tcp::KEEPALIVE_S_DEFAULT.saturating_mul(TCP_TIMER_HZ);
        s.tcp_retries = tcp::RETRIES_DEFAULT;
        if !params.is_null() && params_len > 0 {
            params_def::parse_tlv(s, params, params_len);
        }
        if !size_declared_tables(s) {
            return answer::NO_MEMORY;
        }
        if !route::size_tables(s) {
            refuse_capacity(s, b"the route tables (max_segments, max_peers, max_held)");
            return answer::NO_MEMORY;
        }
        if !flows::size(s) {
            return answer::NO_MEMORY;
        }
        if !policy::size(s) || !service::size(s) {
            return answer::NO_MEMORY;
        }
        // The IPv6 addresses this stack terminates: `ip6`'s, and the seam's
        // (a director may deliver a packet for one LOCAL). Host-owned and
        // armed, as the primary is.
        if v6t::V6T {
            let mut k = 0;
            while k < s.ip6_param_count as usize {
                let a = s.ip6_param[k];
                if v6t::install_local(s, &a, 128, 0, ADDR_FLAG_ARMED).is_none() {
                    s.ip6_bad = 1;
                }
                k += 1;
            }
            let mut k = 0;
            while k < s.seam_v6_count as usize {
                let a = s.seam_v6[k];
                let _ = v6t::install_local(s, &a, 128, 0, ADDR_FLAG_ARMED);
                k += 1;
            }
        }
        // The lanes this module serves are the kernel's to queue: it read
        // the capacity from `lanes` (the manifest's `[lanes]`) as it
        // instantiated the module. A module serving none takes none.
        s.lane_provider = if s.lane_cap > 0 { 1 } else { 2 };

        // The decision seam is either wholly present or wholly absent. A
        // director wired to a module that will never ask it, or a module
        // configured to ask a director that is not there, would run as an
        // ordinary stack with a silent hole where the decision was meant to
        // be — refused here, before network readiness.
        let seam_wired = s.pkt_in_chan >= 0 && s.pkt_out_chan >= 0;
        if s.pkt_decision != PKT_DECISION_OFF && !seam_wired {
            let msg = b"[ip] refusing to construct: packet_decision=pre_transport needs packet_in and packet_out wired";
            dev_log(sys, 1, msg.as_ptr(), msg.len());
            return answer::INVALID;
        }
        if s.pkt_decision == PKT_DECISION_OFF && (s.pkt_in_chan >= 0 || s.pkt_out_chan >= 0) {
            let msg = b"[ip] refusing to construct: packet ports wired but packet_decision=off";
            dev_log(sys, 1, msg.as_ptr(), msg.len());
            return answer::INVALID;
        }
        if s.seam_v6_bad != 0 {
            let msg = b"[ip] refusing to construct: seam_v6 names something other than up to four IPv6 unicast addresses";
            dev_log(sys, 1, msg.as_ptr(), msg.len());
            return answer::INVALID;
        }
        if s.ip6_bad != 0 || (!v6t::V6T && (s.ip6_param_count != 0 || s.v6_gateway_set)) {
            let msg = b"[ip] refusing to construct: ip6/gateway6 name something other than IPv6 unicast addresses (ip6 at most four, each installed), or this build carries no IPv6 transports";
            dev_log(sys, 1, msg.as_ptr(), msg.len());
            return answer::INVALID;
        }
        if s.seam_v6_count != 0 && s.pkt_decision == PKT_DECISION_OFF {
            let msg = b"[ip] refusing to construct: seam_v6 needs packet_decision=pre_transport";
            dev_log(sys, 1, msg.as_ptr(), msg.len());
            return answer::INVALID;
        }

        log_info(s, b"[ip] module loaded");

        0
    }
}

/// PIC module ABI entry: per-tick cooperative step. Reads channel events,
/// advances TCP/IP state machines, drains pending output.
///
/// # Safety
/// `state` must point to an initialised `IpState` (laid down by
/// `module_new`). The kernel scheduler guarantees no concurrent step
/// invocation, so the unique `&mut *` re-borrow is sound.
#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
#[link_section = ".text.module_step"]
pub unsafe extern "C" fn module_step(state: *mut c_void) -> StepReturn {
    let s = &mut *(state as *mut IpState);
    s.step_count = s.step_count.wrapping_add(1);
    open_item_gate(s);

    // Snapshot rx/tx/bp counters so we can decide at end-of-step
    // whether *anything* moved (= work happened) or this was an
    // idle tick. Cheaper than threading a `did_work` flag through
    // every helper.
    let rx_pre = s.tlm.bytes_in;
    let tx_pre = s.tlm.bytes_out;
    let bp_pre = s.tlm.bp_steps;

    // 0a. Flush any pending TX frame from previous step. Atomic-FIFO
    // writes are all-or-nothing — only clear `pending_tx_len` when
    // the full frame committed; otherwise leave it stashed for the
    // next tick.
    if s.pending_tx_len > 0 && s.out_chan >= 0 {
        let sys = &*s.syscalls;
        let poll = (sys.channel_poll)(s.out_chan, POLL_OUT);
        if poll > 0 && (poll as u32 & POLL_OUT) != 0 {
            let len = s.pending_tx_len as usize;
            let n = (sys.channel_write)(s.out_chan, s.pending_tx_buf.as_ptr(), len);
            if n == len as i32 {
                s.tx_frame_count = s.tx_frame_count.wrapping_add(1);
                s.tlm.bytes_out = s.tlm.bytes_out.wrapping_add(len as u32);
                s.pending_tx_len = 0;
            } else {
                s.tlm.bp_steps = s.tlm.bp_steps.wrapping_add(1);
            }
        }
        // The NIC ring is full: the refused write (or the POLL_OUT that
        // answered not-writable) wakes this module when the driver drains
        // it, and the frame goes first then. The window armed by an
        // earlier step stays.
        if s.pending_tx_len > 0 {
            return StepReturn::Continue;
        }
    }

    // 0b. Flush any control frames left queued by a congested lane before
    // producing new events; FIFO order matters. Then see which consumers
    // have read all they were sent.
    drain_pending_net_out(s);
    watch_lane_reads(s);

    // 0c. Settle the director's dispositions before taking new frames, so
    // the slots they release are available to this step's intake; then
    // release anything held past its deadline.
    flush_owed(s);
    service_packet_in(s);

    // 1. Receive and process incoming frames
    let mac_was_valid = s.mac_valid;
    process_rx_frames(s);
    expire_held(s);
    // Did the 32-frame drain budget bind? A still-readable NIC channel
    // after draining means `ip` stopped with frames waiting, which is the
    // discriminator between "ip is the gate" and "ip is starved".
    let mut rx_more = false;
    if s.in_chan >= 0 {
        let p = ((*s.syscalls).channel_poll)(s.in_chan, POLL_IN);
        if p > 0 && (p as u32 & POLL_IN) != 0 {
            s.pend_rx_steps = s.pend_rx_steps.wrapping_add(1);
            rx_more = true;
        }
    }

    // Diagnostic: log when MAC is first learned
    if !mac_was_valid && s.mac_valid {
        let mut buf = [0u8; 40];
        let prefix = b"[ip] mac learned ";
        let mut i = 0;
        while i < prefix.len() {
            buf[i] = prefix[i];
            i += 1;
        }
        // Format MAC as hex
        let bp = buf.as_mut_ptr();
        let mut p = prefix.len();
        let mut m = 0usize;
        while m < 6 && p + 2 < 40 {
            let byte = *s.mac_addr.as_ptr().add(m);
            *bp.add(p) = hex::digit(byte >> 4);
            *bp.add(p + 1) = hex::digit(byte & 0x0F);
            p += 2;
            if m < 5 && p < 40 {
                *bp.add(p) = b':';
                p += 1;
            }
            m += 1;
        }
        let sl = core::slice::from_raw_parts(bp, p);
        log_info(s, sl);
    }

    // Diagnostic: periodic status, on the `[ip] tlm` line's clock.
    let beat = tlm_due_in_ms(&s.tlm, dev_millis(&*s.syscalls) as u32, IP_TLM_PERIOD_MS) == 0;
    if beat {
        // Module-scope telemetry: emit cumulative counters to the `observe`
        // collector when the telemetry port is wired (no-op otherwise). Metric
        // ids follow `[observability].metrics` order: 0 = bytes_in, 1 = bytes_out.
        if dev_telemetry_enabled(&*s.syscalls) {
            let tsys = &*s.syscalls;
            let me = dev_self_index(tsys);
            if me >= 0 {
                let midx = me as u16;
                let t = dev_micros(tsys);
                let counter = abi::contracts::telemetry::METRIC_COUNTER;
                dev_telemetry_metric(tsys, -1, midx, t, counter, 0, s.tlm.bytes_in as u64);
                dev_telemetry_metric(tsys, -1, midx, t, counter, 1, s.tlm.bytes_out as u64);
            }
        }

        if !s.mac_valid {
            log_info(s, b"[ip] waiting for mac");
        } else {
            // Avoid match-returning-slice (broken in PIC) — call log_info directly
            match s.dhcp.state {
                dhcp::DhcpState::Idle => log_info(s, b"[ip] dhcp state=idle"),
                dhcp::DhcpState::Discovering => log_info(s, b"[ip] dhcp state=discover"),
                dhcp::DhcpState::Requesting => log_info(s, b"[ip] dhcp state=request"),
                dhcp::DhcpState::Bound => log_info(s, b"[ip] dhcp state=bound"),
            }
            // Log frame counters using raw pointer writes (no bounds checks)
            {
                let mut buf = [0u8; 40];
                let bp = buf.as_mut_ptr();
                let prefix = b"[ip] rx=";
                let mut p = 0usize;
                while p < prefix.len() {
                    *bp.add(p) = prefix[p];
                    p += 1;
                }
                p += fmt_u32_raw(bp.add(p), s.rx_frame_count);
                let mid = b" tx=";
                let mut m = 0usize;
                while m < mid.len() {
                    *bp.add(p) = mid[m];
                    p += 1;
                    m += 1;
                }
                p += fmt_u32_raw(bp.add(p), s.tx_frame_count);
                let sl = core::slice::from_raw_parts(bp, p);
                log_info(s, sl);
            }
        }
    }

    // 2. Acquire an address: DHCP, or the statically configured one.
    //
    // The static path waits for the MAC for the reason DHCP does — the
    // stack has to be able to answer ARP for an address at the moment it
    // starts claiming it.
    // DHCP runs bound as well: a lease's renewal and its end are its
    // timers.
    if s.use_dhcp != 0 {
        step_dhcp(s);
    } else if !s.ip_configured && s.static_ip != 0 && s.mac_valid {
        apply_static_address(s);
    }

    // 3. Address control (in[2]) then net protocol channels (consumer ↔ IP).
    // addr_ctl is drained first so a workload's address is live before any
    // consumer command that binds/sends on it. No-op when the port is unwired.
    // channel_poll verified working from PIC on aarch64 after u8→u32 widening
    service_addr_ctl(s);
    service_auth_rsp(s);
    continuity::service(s);
    service_net_channels(s);
    // What the window or the link held back last step, and the closes
    // owed behind it.
    drain_push_queue(s);

    // 4. Periodic ARP maintenance
    let now_ms = dev_millis(&*s.syscalls) as u32;
    if now_ms.wrapping_sub(s.arp_maint_ms) >= ARP_MAINT_MS {
        s.arp_maint_ms = now_ms;
        step_arp_maintenance(s);
    }

    // 5. TCP timers — wallclock-driven so the 50 ms-tick thresholds
    // hold across schedulers with different `tick_us`.
    step_tcp_timers(s);
    step_resolver(s);
    route::step(s);
    flows::step(s);
    policy::step(s);
    service::step(s);
    continuity::step(s);
    step_fence_wait(s);
    held::step(s);

    // Tally idle steps and emit the periodic `[ip] tlm …` line.
    // "Idle" excludes back-pressure steps (so idle + bp + active = dt)
    // and excludes pure-timer steps (DHCP/ARP/TCP timer fired but no
    // data moved), which is what we want for the bottleneck view: the
    // question is whether the data path is starved.
    tlm_idle_if_unchanged(&mut s.tlm, rx_pre, tx_pre, bp_pre);
    {
        let sys = &*s.syscalls;
        let scratch_ptr = s.tlm_scratch.as_mut_ptr();
        let scratch_len = s.tlm_scratch.len();
        dev_tlm_maybe_emit(
            sys,
            b"[ip]",
            &mut s.tlm,
            IP_TLM_PERIOD_MS,
            scratch_ptr,
            scratch_len,
        );
    }

    // `[ip] hb …` and the lines after it: counters that don't fit
    // dev_tlm_maybe_emit's fixed shape, on the same cadence as `[ip] tlm`.
    // One line per step: the report is six lines, and a step that writes
    // all six is the longest step this module takes by a wide margin.
    if beat {
        s.report_line = 1;
    }
    if s.report_line != 0 && !item_gate_closed(s) {
        emit_report_line(s);
    }

    ip_arm(s, rx_more);

    // Signal Ready once IP is configured (DHCP bound or static)
    if s.ip_configured && !s.signaled_ready {
        s.signaled_ready = true;
        return StepReturn::Ready; // StepOutcome::Ready
    }

    StepReturn::Continue
}

/// Arm the step's wake before it answers. At once when it left work of
/// its own: frames the gate or the receive budget held back, a report
/// line, an index rebuild or a mirror export under way, a query to ask
/// again. Otherwise the earliest clock it tests: the next timer-sweep
/// window while a connection's timer runs, the `[ip] tlm` beat while there
/// is traffic to report, DHCP's retransmission and lease, ARP's
/// maintenance, the resolver's deadlines,
/// an arm waiting on the authority, fences waiting on the wire, packets
/// held for the director, and quiesce deadlines. Input, drain and the
/// driver's completion of a "not yet" wake it besides.
unsafe fn ip_arm(s: &mut IpState, rx_more: bool) {
    let sys = &*s.syscalls;
    let mut more = s.gated || rx_more || s.report_line != 0 || s.svc_build != 0;
    let now = dev_millis(sys) as u32;
    let mut wait = u32::MAX;
    let mut until = |at: u32| {
        let d = at.wrapping_sub(now);
        wait = wait.min(if d < 0x8000_0000 { d } else { 0 });
    };
    more |= continuity::next_wake(s, &mut until);
    if s.dns_pending_live != 0 {
        let mut i = 0;
        while i < dns_pending_total(s) {
            let e = dns_pending_at(s, i);
            let leads = e.flags & (DNS_PEND_ACTIVE | DNS_PEND_LEADER)
                == (DNS_PEND_ACTIVE | DNS_PEND_LEADER);
            if leads {
                if e.flags & DNS_PEND_REASK != 0 {
                    more = true;
                }
                until(e.deadline_ms);
            }
            // A settled dial waits for its lane's channel to drain, which
            // wakes this module.
            if e.flags & (DNS_PEND_ACTIVE | DNS_PEND_CACHE_ONLY | DNS_PEND_SETTLED)
                == DNS_PEND_ACTIVE
            {
                until(e.dial_by_ms);
            }
            i += 1;
        }
    }
    if more {
        dev_wake_self(sys);
        return;
    }
    // The sweep: a connection seen with a timer by the last pass, one made
    // since (looked for only while none was), or a pass under way.
    if s.tcp_timed == 0 && s.sweep_cursor == 0 {
        let mut i = 0;
        while i < s.tcp_conns.len() {
            if conn_timed(&*s.tcp_conns.ptr(i)) {
                s.tcp_timed = 1;
                break;
            }
            i += 1;
        }
    }
    if s.tcp_timed != 0 || s.sweep_cursor != 0 {
        until(s.sweep_window_ms.wrapping_add(TCP_SWEEP_WINDOW_MS));
    }
    // The `[ip] tlm` beat and its report lines are due only when there is
    // something to report: bytes moved or a refused write since the last
    // line. An idle stack is not woken to say it is idle.
    if s.tlm.bytes_in != 0 || s.tlm.bytes_out != 0 || s.tlm.bp_steps != 0 {
        until(now.wrapping_add(tlm_due_in_ms(&s.tlm, now, IP_TLM_PERIOD_MS)));
    }
    if s.use_dhcp != 0 && s.mac_valid {
        let at = match s.dhcp.state {
            dhcp::DhcpState::Idle => u64::from(now.wrapping_add(DHCP_SEED_RETRY_MS)),
            dhcp::DhcpState::Discovering | dhcp::DhcpState::Requesting => s.dhcp.retx_at_ms,
            dhcp::DhcpState::Bound if s.dhcp.lease_ms > 0 => {
                let start = s.dhcp.lease_start_ms;
                let renew = start
                    .saturating_add(s.dhcp.lease_ms / 2)
                    .max(s.dhcp.renew_at_ms);
                renew.min(start.saturating_add(s.dhcp.lease_ms))
            }
            dhcp::DhcpState::Bound => u64::MAX,
        };
        if at != u64::MAX {
            until(at as u32);
        }
    }
    if let Some(at) = arp::next_due(arp_tab(s), arp_pending(s), now, ARP_PENDING_TIMEOUT_MS) {
        // Maintenance acts at most once an `ARP_MAINT_MS`.
        let floor = s.arp_maint_ms.wrapping_add(ARP_MAINT_MS);
        let later = if floor.wrapping_sub(at) < 0x8000_0000 {
            floor
        } else {
            at
        };
        until(later);
    }
    if s.gw_pin_pending {
        until(s.arp_maint_ms.wrapping_add(ARP_MAINT_MS));
    }
    if s.auth_wait_slot != 0xFFFF {
        until(s.auth_wait_deadline_ms);
    }
    if s.fence_wait_slot != 0xFFFF {
        until(s.fence_wait_deadline_ms);
    }
    for a in s.local_addrs.iter() {
        if a.flags & ADDR_FLAG_HELD != 0 && a.fence_kind == FENCE_OPEN {
            until(a.fence_deadline_ms);
        }
    }
    if s.pkt_held != 0 {
        let mut i = 0;
        while i < usize::from(s.pkt_holds) {
            let h = &*s.pkt_hold.add(i);
            if h.in_use != 0 {
                until(h.deadline_ms);
            }
            i += 1;
        }
    }
    if wait == 0 {
        dev_wake_self(sys);
    } else if wait != u32::MAX {
        dev_wake_in(sys, wait.min(IP_WAIT_MAX_MS) * 1000);
    }
}

/// Start this step's clock: the gate closes a quarter of the step deadline
/// in ([`item_gate_closed`]).
unsafe fn open_item_gate(s: &mut IpState) {
    let sys = &*s.syscalls;
    s.item_gate_us = dev_step_deadline_us(sys) / 4;
    s.step_began_us = if s.item_gate_us != 0 {
        dev_micros(sys)
    } else {
        0
    };
    s.gated = false;
    s.step_items = 0;
    s.commands_first = s.commands_starved;
    s.commands_starved = false;
}

/// Whether this step is past its gate, so it starts no further item; noted
/// in `gated` so that the step says it left work behind. False for the
/// step's first item. An item that goes ahead is counted.
unsafe fn item_gate_closed(s: &mut IpState) -> bool {
    if s.item_gate_us != 0 && s.step_items != 0 {
        let spent = dev_micros(&*s.syscalls).saturating_sub(s.step_began_us);
        if spent >= u64::from(s.item_gate_us) {
            s.gated = true;
            return true;
        }
    }
    s.step_items = s.step_items.saturating_add(1);
    false
}

/// One line of the periodic `[ip]` report, and which one is `s.report_line`.
///
/// # Safety
/// `s.syscalls` must be valid.
unsafe fn emit_report_line(s: &mut IpState) {
    let sys = &*s.syscalls;
    let buf = s.tlm_scratch.as_mut_ptr();
    let buf_max = s.tlm_scratch.len();
    let mut pos = 0usize;
    let emit = |bytes: &[u8], pos: &mut usize| {
        let mut k = 0;
        while k < bytes.len() && *pos < buf_max {
            *buf.add(*pos) = bytes[k];
            *pos += 1;
            k += 1;
        }
    };
    // A u32 renders to at most ten digits, and the formatter writes
    // unbounded. Reserving those ten drops a field that would not fit
    // rather than writing past the line.
    let num = |v: u32, pos: &mut usize| {
        if *pos + 10 <= buf_max {
            *pos += fmt_u32_dec(v, buf.add(*pos));
        }
    };
    match s.report_line {
        1 => {
            emit(b"[ip] hb dupSYN=", &mut pos);
            num(s.tcp_dup_syn_rx, &mut pos);
            emit(b" adv=", &mut pos);
            num(s.adv_rx_frames, &mut pos);
            emit(b" pendrx=", &mut pos);
            num(s.pend_rx_steps, &mut pos);
            emit(b" pendtxq=", &mut pos);
            num(s.pend_txq_steps, &mut pos);
            emit(b" out=", &mut pos);
            num(s.out_items, &mut pos);
            emit(b" txcmd=", &mut pos);
            num(s.tx_cmd_items, &mut pos);
            emit(b" pendcmd=", &mut pos);
            num(s.pend_cmd_steps, &mut pos);
            // Workload network lanes: provider claim (0 unasked, 1 held, 2
            // refused), lanes live, attached, detached, commands refused.
            emit(b" lp=", &mut pos);
            num(s.lane_provider as u32, &mut pos);
            emit(b" ln=", &mut pos);
            num(lanes_active(s), &mut pos);
            emit(b" la=", &mut pos);
            num(s.lane_attached, &mut pos);
            emit(b" ld=", &mut pos);
            num(s.lane_detached, &mut pos);
            emit(b" lr=", &mut pos);
            num(s.lane_refused, &mut pos);
            dev_log(sys, 3, buf, pos);
        }
        2 => {
            // Address resolution. A send whose next hop is unresolved returns
            // quietly at the send site, so the state that decides it is
            // reported here: whether a resolution is outstanding and for what,
            // how many have expired, and how many sends they cost.
            pos = 0;
            emit(b"[ip] arp pend=", &mut pos);
            num(arp::pending_count(arp_pending(s)), &mut pos);
            emit(b" gwpin=", &mut pos);
            emit(if s.gw_pin_pending { b"1" } else { b"0" }, &mut pos);
            emit(b" tmo=", &mut pos);
            num(s.drops.arp_timeout, &mut pos);
            emit(b" nores=", &mut pos);
            num(s.drops.udp_noresolve, &mut pos);
            emit(b" live=", &mut pos);
            num(arp::live_entries(arp_tab(s)), &mut pos);
            dev_log(sys, 3, buf, pos);
        }
        3 => {
            // The datagram send path, branch by branch, on its own line: these
            // are the dispositions a consumer's `DG_CMD_SEND_TO` can reach, and
            // one line per concern keeps each readable on an 80-column terminal.
            pos = 0;
            emit(b"[ip] dg rx=", &mut pos);
            num(s.drops.dg_cmd_rx, &mut pos);
            emit(b" empty=", &mut pos);
            num(s.drops.udp_empty, &mut pos);
            emit(b" sent=", &mut pos);
            num(s.drops.udp_sent, &mut pos);
            emit(b" sfail=", &mut pos);
            num(s.drops.udp_send_fail, &mut pos);
            emit(b" unown=", &mut pos);
            num(s.drops.dg_ep_unowned, &mut pos);
            emit(b" perm=", &mut pos);
            num(s.drops.dg_ep_perm, &mut pos);
            emit(b" fenced=", &mut pos);
            num(s.tx_fenced, &mut pos);
            dev_log(sys, 3, buf, pos);
        }
        4 => {
            // Ingress refusals and half-open pressure. Separate line: these are
            // lifetime counters, not per-window rates, and are not reset below.
            pos = 0;
            emit(b"[ip] drop cksum=", &mut pos);
            pos += fmt_u32_dec(
                s.drops
                    .cksum_tcp
                    .wrapping_add(s.drops.cksum_udp)
                    .wrapping_add(s.drops.cksum_icmp),
                buf.add(pos),
            );
            emit(b" frag=", &mut pos);
            pos += fmt_u32_dec(s.drops.frag, buf.add(pos));
            emit(b" udplen=", &mut pos);
            pos += fmt_u32_dec(s.drops.udp_len, buf.add(pos));
            emit(b" arp=", &mut pos);
            pos += fmt_u32_dec(
                s.drops.arp_from_ipv4.wrapping_add(s.drops.arp_uncorrelated),
                buf.add(pos),
            );
            emit(b" pinrej=", &mut pos);
            pos += fmt_u32_dec(s.drops.arp_pin_reject, buf.add(pos));
            emit(b" pinreval=", &mut pos);
            pos += fmt_u32_dec(s.drops.arp_pin_revalidate, buf.add(pos));
            emit(b" dhcp=", &mut pos);
            pos += fmt_u32_dec(s.drops.dhcp_uncorrelated, buf.add(pos));
            emit(b" unreach=", &mut pos);
            pos += fmt_u32_dec(s.drops.route_unreachable, buf.add(pos));
            emit(b" fenced=", &mut pos);
            pos += fmt_u32_dec(s.tx_fenced, buf.add(pos));
            emit(b" halfopen=", &mut pos);
            pos += fmt_u32_dec(s.tcp_half_open, buf.add(pos));
            emit(b"/", &mut pos);
            pos += fmt_u32_dec(s.tcp_half_open_max, buf.add(pos));
            emit(b" hosrc=", &mut pos);
            pos += fmt_u32_dec(s.tcp_half_open_src_max, buf.add(pos));
            dev_log(sys, 3, buf, pos);
            // Inbound-stream health, on its own line (the drop line is full):
            // TCP checksum failures, straddling retransmits trimmed, reopened
            // windows announced, and how many receivers share the ring; then
            // the connection table's elastic growth.
            pos = 0;
            emit(b"[ip] rx cktcp=", &mut pos);
            num(s.drops.cksum_tcp, &mut pos);
            emit(b" trim=", &mut pos);
            num(s.drops.tcp_overlap_trimmed, &mut pos);
            emit(b" wupd=", &mut pos);
            num(s.drops.tcp_window_update, &mut pos);
            emit(b" sharers=", &mut pos);
            num(rx_sharers_peak(s), &mut pos);
            // Connection-table growth: elastic chunks granted and refused,
            // and the slots now backed (`conn_arena.rs`).
            emit(b" cgrow=", &mut pos);
            num(s.tcp_conns.grants, &mut pos);
            emit(b" cdeny=", &mut pos);
            num(s.tcp_conns.denials, &mut pos);
            emit(b" cslots=", &mut pos);
            num(s.tcp_conns.len() as u32, &mut pos);
            dev_log(sys, 3, buf, pos);
        }
        5 => {
            // Decision seam, only when it exists.
            if s.pkt_decision != PKT_DECISION_OFF {
                pos = 0;
                emit(b"[ip] pkt held=", &mut pos);
                pos += fmt_u32_dec(s.pkt_held as u32, buf.add(pos));
                emit(b" decided=", &mut pos);
                pos += fmt_u32_dec(s.pkt_stats.decided, buf.add(pos));
                emit(b" refused=", &mut pos);
                pos += fmt_u32_dec(s.pkt_stats.hold_refused, buf.add(pos));
                emit(b" deferred=", &mut pos);
                pos += fmt_u32_dec(s.pkt_stats.desc_deferred, buf.add(pos));
                emit(b" expired=", &mut pos);
                pos += fmt_u32_dec(s.pkt_stats.hold_expired, buf.add(pos));
                emit(b" stale=", &mut pos);
                pos += fmt_u32_dec(s.pkt_stats.stale_disposition, buf.add(pos));
                emit(b" local=", &mut pos);
                pos += fmt_u32_dec(s.pkt_stats.local, buf.add(pos));
                emit(b" drop=", &mut pos);
                pos += fmt_u32_dec(s.pkt_stats.dropped, buf.add(pos));
                emit(b" reject=", &mut pos);
                pos += fmt_u32_dec(s.pkt_stats.rejected, buf.add(pos));
                emit(b" fwd=", &mut pos);
                pos += fmt_u32_dec(s.pkt_stats.forwarded, buf.add(pos));
                dev_log(sys, 3, buf, pos);
            }
        }
        6 => {
            // SYN-cookie pressure. Its own line: these are lifetime counters and
            // the drop line above has no room left for four more u32 fields.
            // `sent > 0` says the deployment crossed the watermark at all.
            pos = 0;
            emit(b"[ip] cookie sent=", &mut pos);
            pos += fmt_u32_dec(s.tcp_syn_cookie_sent, buf.add(pos));
            emit(b" ok=", &mut pos);
            pos += fmt_u32_dec(s.tcp_syn_cookie_ok, buf.add(pos));
            emit(b" bad=", &mut pos);
            pos += fmt_u32_dec(s.tcp_syn_cookie_bad, buf.add(pos));
            emit(b" optref=", &mut pos);
            pos += fmt_u32_dec(s.tcp_syn_option_refused, buf.add(pos));
            emit(b" horef=", &mut pos);
            pos += fmt_u32_dec(s.tcp_half_open_refused, buf.add(pos));
            emit(b" idlec=", &mut pos);
            pos += fmt_u32_dec(s.tcp_idle_closed, buf.add(pos));
            emit(b" cwexp=", &mut pos);
            pos += fmt_u32_dec(s.tcp_closewait_expired, buf.add(pos));
            emit(b" gaveup=", &mut pos);
            pos += fmt_u32_dec(s.tcp_retries_exhausted, buf.add(pos));
            emit(b" probe=", &mut pos);
            pos += fmt_u32_dec(s.tcp_persist_probes, buf.add(pos));
            emit(b" ka=", &mut pos);
            pos += fmt_u32_dec(s.tcp_keepalive_probes, buf.add(pos));
            emit(b" fw2exp=", &mut pos);
            pos += fmt_u32_dec(s.tcp_fin_wait_expired, buf.add(pos));
            emit(b" held=", &mut pos);
            pos += fmt_u32_dec(s.tcp_send_held, buf.add(pos));
            emit(b" dgheld=", &mut pos);
            num(s.dg_send_held, &mut pos);
            dev_log(sys, 3, buf, pos);
            s.adv_rx_frames = 0;
            s.pend_rx_steps = 0;
            s.pend_txq_steps = 0;
            s.out_items = 0;
            s.tx_cmd_items = 0;
            s.pend_cmd_steps = 0;
            s.out_items = 0;
            s.tx_cmd_items = 0;
            s.pend_cmd_steps = 0;
        }
        _ => {}
    }
    s.report_line = if s.report_line >= 6 {
        0
    } else {
        s.report_line + 1
    };
}

// ============================================================================
// Frame Processing
// ============================================================================

impl IpState {
    /// The frame in `rx_record`, behind its two-byte length prefix.
    #[inline(always)]
    fn rx_frame(&self) -> *const u8 {
        unsafe { self.rx_record.as_ptr().add(2) }
    }

    #[inline(always)]
    fn rx_frame_mut(&mut self) -> *mut u8 {
        unsafe { self.rx_record.as_mut_ptr().add(2) }
    }
}

/// Read and process all pending RX frames from in_chan.
///
/// The NIC driver writes frame records (`[len:u16 LE][frame]`); each is
/// taken whole or left, so the stream never loses its record alignment.
unsafe fn process_rx_frames(s: &mut IpState) {
    if s.in_chan < 0 {
        return;
    }
    let sys = &*s.syscalls;

    // Drain up to 32 RX frames per IP step. A fast peer can deliver
    // 8-16 ACKs per millisecond on a gigabit link, and the
    // cwnd-growth feedback loop needs each one promptly to keep
    // the segmentation path supplied with credit.
    let mut count = 0;
    while count < 32 {
        if s.commands_first {
            s.gated = true;
            break;
        }
        // No lane's queue pauses receive: a lane whose queue is full
        // refuses its own events (an accept is refused, data is held
        // unacknowledged) and holds up no one else.
        let poll = (sys.channel_poll)(s.in_chan, POLL_IN);
        if poll <= 0 || (poll as u32 & POLL_IN) == 0 {
            break;
        }
        if item_gate_closed(s) {
            break;
        }

        let r = match eth_read_frame(sys, s.in_chan, s.rx_record.as_mut_ptr(), 2 + MAX_FRAME_SIZE) {
            FrameRead::Empty => break,
            FrameRead::Dropped(len) => {
                s.drops.frame_record = s.drops.frame_record.wrapping_add(1);
                if s.bad_prefix_seen < 3 {
                    s.bad_prefix_seen += 1;
                    let mut buf = [0u8; 48];
                    let bp = buf.as_mut_ptr();
                    let prefix = b"[ip] frame record dropped len=";
                    let mut i = 0;
                    while i < prefix.len() {
                        *bp.add(i) = prefix[i];
                        i += 1;
                    }
                    i += fmt_u32_raw(bp.add(i), len as u32);
                    log_error(s, core::slice::from_raw_parts(bp, i));
                }
                continue;
            }
            FrameRead::Frame(len) => len,
        };
        s.tlm.bytes_in = s.tlm.bytes_in.wrapping_add(r as u32);
        process_frame(s, r);
        count += 1;
        s.adv_rx_frames = s.adv_rx_frames.wrapping_add(1);
    }
}

/// Process a single received ethernet frame.
unsafe fn process_frame(s: &mut IpState, len: usize) {
    s.rx_frame_count = s.rx_frame_count.wrapping_add(1);

    let (ethertype, payload_offset) = eth::parse_eth_header(s.rx_frame(), len);

    // EtherType 0x0000 = MAC announcement from cyw43 driver
    if ethertype == 0 {
        if !s.mac_valid && len >= 14 {
            let dst = eth::dst_mac(s.rx_frame());
            // Check that it's a valid unicast MAC (not all zeros)
            if dst[0] & 0x01 == 0 && (dst[0] | dst[1] | dst[2] | dst[3] | dst[4] | dst[5]) != 0 {
                s.mac_addr = dst;
                s.mac_valid = true;
            }
        }
        return;
    }

    // Drivers must announce their MAC explicitly (ethertype=0 frame); we
    // refuse to infer it from inbound traffic, which would let a forged ARP
    // or misconfigured peer drive us to adopt an arbitrary identity.
    if !s.mac_valid {
        return;
    }

    let payload = s.rx_frame().add(payload_offset);
    let payload_len = len - payload_offset;
    s.rx_frame_len = len as u16;
    s.rx_l3_off = payload_offset as u16;

    match ethertype {
        eth::ETHERTYPE_ARP => process_arp(s, payload, payload_len),
        eth::ETHERTYPE_IPV4 => process_ipv4(s, payload, payload_len),
        eth::ETHERTYPE_IPV6 if s.seam_v6_count != 0 || v6t::any_local(s) => {
            process_ipv6(s, payload, payload_len)
        }
        _ => {}
    }
}

/// Process an ARP packet.
unsafe fn process_arp(s: &mut IpState, data: *const u8, len: usize) {
    let pkt = match arp::parse_arp(data, len) {
        Some(p) => p,
        None => return,
    };
    let arp::ArpPacket {
        opcode,
        sender_ip,
        sender_mac,
        target_ip,
        target_mac,
    } = pkt;

    let now = dev_millis(&*s.syscalls) as u32;

    // Another station claiming one of our armed addresses: defended with a
    // gratuitous reply asserting our MAC, once per address per
    // `ARP_DEFEND_MS` (RFC 5227 §2.4) however fast the claims come. Every
    // claim is counted and the first per install logged: a claim per frame
    // must cost no more than a counter.
    if sender_mac != s.mac_addr && is_armed_addr(s, sender_ip) {
        s.drops.arp_conflict = s.drops.arp_conflict.wrapping_add(1);
        if let Some(slot) = local_slot_for_dst(s, sender_ip) {
            let a = &mut s.local_addrs[slot as usize];
            if a.defended_ms == 0 || now.wrapping_sub(a.defended_ms) >= ARP_DEFEND_MS {
                a.defended_ms = now.max(1);
                let first = a.flags & ADDR_FLAG_CONFLICT_LOGGED == 0;
                a.flags |= ADDR_FLAG_CONFLICT_LOGGED;
                if s.mac_valid {
                    send_gratuitous_arp(s, sender_ip);
                }
                if first {
                    log_error(s, b"[ip] another station claims an address of ours");
                }
            }
        }
        return;
    }

    // A pending resolution is satisfied only by a reply that is genuinely an
    // answer to the question we asked:
    //
    //   * an ARP *Reply* — a request carrying the same sender address is an
    //     unsolicited announcement, not an answer;
    //   * for exactly the address we asked about;
    //   * targeted at one of our local addresses and at our MAC, both in the
    //     ARP payload and in the Ethernet destination.
    //
    // Anything else may still be a legitimate frame on the segment, but it
    // does not get to decide what our outstanding question resolved to.
    let eth_dst = eth::dst_mac(s.rx_frame());
    // A MAC change refused by a pin is metered wherever it is observed:
    // an operator reading a cache miss needs to know whether the mapping is
    // simply absent or whether the segment tried to move a pinned one. A
    // pinned mapping being probed was asked at its own MAC, so a reply from
    // another is not the answer either.
    let pin_rejects = arp::pin_would_reject(arp_tab(s), sender_ip, sender_mac);
    if pin_rejects {
        s.drops.arp_pin_reject = s.drops.arp_pin_reject.wrapping_add(1);
    }
    let correlated_reply = opcode == arp::ARP_REPLY
        && !pin_rejects
        && !arp::probe_rejects(arp_tab(s), sender_ip, sender_mac)
        && arp::pending_find(arp_pending(s), sender_ip).is_some()
        && is_local_addr(s, target_ip)
        && target_mac == s.mac_addr
        && eth_dst == s.mac_addr;

    if correlated_reply {
        arp::insert(arp_tab(s), sender_ip, sender_mac, now);
        arp::pending_clear(arp_pending(s), sender_ip);
        // A gateway pin is installed only against a mapping this exchange
        // just produced, never against whatever happened to be cached.
        if s.gw_pin_pending && s.gw_pin_ip == sender_ip {
            s.gw_pin_pending = false;
            arp::pin_gateway(arp_tab(s), sender_ip);
        }
        // A handshake blocked on this resolution ships now rather than
        // waiting for the next timer tick — the whole stall is the ARP round
        // trip, and the reply has just arrived.
        retry_unsent_handshake(s, sender_ip);
    } else if !arp::refresh_same_mac(arp_tab(s), sender_ip, sender_mac, now) {
        // Uncorrelated ARP may still refresh an unchanged mapping — that is
        // the same authority ordinary IPv4 traffic has, and no more. Naming
        // another MAC for a cached address, it is a claim: the mapping is
        // kept and probed at the MAC in hand (`step_arp_maintenance`).
        if arp::claim(arp_tab(s), sender_ip, sender_mac, now) {
            s.drops.arp_claim = s.drops.arp_claim.wrapping_add(1);
        } else {
            s.drops.arp_uncorrelated = s.drops.arp_uncorrelated.wrapping_add(1);
        }
    }

    // Reply to ARP requests for ANY of our local addresses with the single
    // GEM MAC — ordinary multi-homing on one interface, no per-address MAC.
    // The reply's sender-protocol-address is the requested address, so each
    // secondary answers as itself.
    if opcode == arp::ARP_REQUEST && s.mac_valid && is_armed_addr(s, target_ip) {
        let frame_len = arp::build_arp(
            s.tx_frame.as_mut_ptr(),
            arp::ARP_REPLY,
            &s.mac_addr,
            target_ip,
            &sender_mac,
            sender_ip,
        );
        send_frame(s, s.tx_frame.as_ptr(), frame_len);
    }
}

/// Ship any SYN or SYN-ACK that was held back because the peer's MAC was
/// unresolved and `resolved_ip` is now its next hop. `snd_nxt == iss` is the
/// marker: `send_tcp_control` credits the sequence byte only once the frame
/// is queued, so a connection still sitting at its ISS never reached the wire.
unsafe fn retry_unsent_handshake(s: &mut IpState, resolved_ip: u32) {
    // Walk the waiting list once; an entry that is no longer waiting on
    // a neighbour — sent, or past its handshake — leaves the list, and one
    // waiting on a different neighbour stays.
    let n = s.arp_wait_len as usize;
    let mut kept = 0usize;
    let mut k = 0;
    while k < n {
        let i = s.arp_wait[k] as usize;
        let (state, unsent, remote_ip) = {
            let conn = &*s.tcp_conns.ptr(i);
            (conn.state, conn.snd_nxt == conn.iss, conn.remote_ip)
        };
        let waiting =
            unsent && matches!(state, tcp::TcpState::SynReceived | tcp::TcpState::SynSent);
        if !waiting {
            k += 1;
            continue;
        }
        if next_hop(s, remote_ip) == Some(resolved_ip) {
            let sent = match state {
                tcp::TcpState::SynReceived => send_tcp_control(s, i, tcp::SYN | tcp::ACK, true),
                _ => send_tcp_control(s, i, tcp::SYN, true),
            };
            if sent {
                k += 1;
                continue;
            }
        }
        s.arp_wait[kept] = i as u32;
        kept += 1;
        k += 1;
    }
    s.arp_wait_len = kept as u8;
}

/// Remember that connection `idx`'s handshake is waiting on a neighbour.
unsafe fn arp_wait_push(s: &mut IpState, idx: usize) {
    let n = s.arp_wait_len as usize;
    let mut k = 0;
    while k < n {
        if s.arp_wait[k] as usize == idx {
            return;
        }
        k += 1;
    }
    if n >= ARP_WAIT_MAX {
        s.arp_wait_overflow = s.arp_wait_overflow.wrapping_add(1);
        return;
    }
    s.arp_wait[n] = idx as u32;
    s.arp_wait_len = (n + 1) as u8;
}

/// Process an IPv4 packet.
unsafe fn process_ipv4(s: &mut IpState, data: *const u8, len: usize) {
    let ip_hdr = match ipv4::parse_ipv4(data, len) {
        Some(h) => h,
        None => return,
    };

    // 240.0.0.0/7 is where this module's IPv6 stand-ins live (`v6t.rs`):
    // reserved space, never a real IPv4 source or destination, so a packet
    // naming it is a spoof aimed at an IPv6 connection.
    if v6t::V6T && (v6t::is_reserved(ip_hdr.src_ip) || v6t::is_reserved(ip_hdr.dst_ip)) {
        s.v6t_stats.martian = s.v6t_stats.martian.wrapping_add(1);
        return;
    }

    // No reassembler exists, so a fragment is refused rather than handed to
    // L4 as though it were a whole packet. MF set (0x2000) or a nonzero
    // offset (low 13 bits) both qualify; DF and the reserved bit do not.
    if (ip_hdr.flags_frag & 0x2000) != 0 || (ip_hdr.flags_frag & 0x1FFF) != 0 {
        s.drops.frag = s.drops.frag.wrapping_add(1);
        return;
    }

    let proto_data = data.add(ip_hdr.header_len);
    let proto_len = ip_hdr.total_len as usize - ip_hdr.header_len;
    let dhcp_reply = is_dhcp_reply(&ip_hdr, proto_data, proto_len);

    // No packet comes from one of this node's own addresses (its own
    // traffic to itself never touches the wire), from loopback, multicast,
    // reserved space or a broadcast address, or — but for the DHCP reply a
    // server sends a client that has no address yet — from the unspecified
    // address. A packet claiming one is a spoof: dropped before policy, so
    // a wire sender cannot be judged as the workload whose address it
    // claims.
    let src = ip_hdr.src_ip;
    if src >= 0xE000_0000
        || src & 0xFF00_0000 == 0x7F00_0000
        || (src == 0 && !dhcp_reply)
        || is_broadcast_dst(src, s.local_ip, s.netmask)
        || is_armed_addr(s, src)
    {
        s.drops.martian = s.drops.martian.wrapping_add(1);
        return;
    }

    // Refresh — never create — the sender's ARP mapping from ordinary IPv4
    // traffic. A same-MAC refresh keeps a busy peer's entry alive without
    // letting unauthenticated L3 traffic install or move a mapping; new and
    // changed mappings are learnt only from a correlated ARP reply.
    if src != 0 {
        let src_mac = eth::src_mac(s.rx_frame());
        let now = dev_millis(&*s.syscalls) as u32;
        if (src_mac[0] | src_mac[1] | src_mac[2] | src_mac[3] | src_mac[4] | src_mac[5]) != 0
            && !arp::refresh_same_mac(arp_tab(s), src, src_mac, now)
        {
            s.drops.arp_from_ipv4 = s.drops.arp_from_ipv4.wrapping_add(1);
        }
    }

    // Destination demux: which of our local addresses (if any) is this for?
    // `None` = not a unicast local address; the limited and the primary
    // subnet's directed broadcast are still accepted. Before the stack has
    // an address only the DHCP reply that gives it one is taken.
    let dst_slot = local_slot_for_dst(s, ip_hdr.dst_ip);
    if s.local_ip == 0 && dst_slot.is_none() && !dhcp_reply {
        return;
    }
    if s.local_ip != 0 && dst_slot.is_none() && ip_hdr.dst_ip != 0xFFFFFFFF {
        // Not for us, unless it is the primary subnet's broadcast.
        if s.netmask != 0 {
            let subnet_broadcast = (s.local_ip & s.netmask) | (!s.netmask);
            if ip_hdr.dst_ip != subnet_broadcast {
                return;
            }
        } else {
            return;
        }
    }
    // Broadcast / not-yet-configured traffic answers from the primary slot.
    let local_slot = dst_slot.unwrap_or(0);
    // Reply source address: the exact address a unicast was sent to (so a
    // ping/RST to a secondary answers as that secondary); primary otherwise.
    let reply_src = match dst_slot {
        Some(_) => ip_hdr.dst_ip,
        None => s.local_ip,
    };

    // The decision seam sits exactly here: after the packet is known to be
    // whole, checksummed at L3 and addressed to us, and before any
    // transport state can be created for it. The stack's own control
    // traffic stays local — ICMP, and the DHCP replies that give the stack
    // its address. Neither is a flow anyone directs, and a director that
    // could hold the lease exchange would decide whether the host exists on
    // the network at all.
    if s.pkt_decision == PKT_DECISION_PRE_TRANSPORT
        && !stack_own_traffic(&ip_hdr, proto_data, proto_len)
    {
        seam_intake(s, &ip_hdr, proto_data, proto_len, local_slot);
        return;
    }

    dispatch_l4(s, &ip_hdr, proto_data, proto_len, local_slot, reply_src);
}

/// Traffic the stack answers for itself, never described to a director:
/// ICMP, and DHCP server-to-client datagrams (the lease exchange).
unsafe fn stack_own_traffic(
    ip_hdr: &ipv4::Ipv4Header,
    proto_data: *const u8,
    proto_len: usize,
) -> bool {
    ip_hdr.protocol == ipv4::PROTO_ICMP || is_dhcp_reply(ip_hdr, proto_data, proto_len)
}

/// A DHCP server-to-client datagram: what the stack takes from the wire
/// before it has an address, and the one source of a packet from 0.0.0.0.
unsafe fn is_dhcp_reply(
    ip_hdr: &ipv4::Ipv4Header,
    proto_data: *const u8,
    proto_len: usize,
) -> bool {
    ip_hdr.protocol == ipv4::PROTO_UDP
        && match udp::parse_udp(proto_data, proto_len) {
            Some(h) => h.src_port == dhcp::DHCP_SERVER_PORT && h.dst_port == dhcp::DHCP_CLIENT_PORT,
            None => false,
        }
}

/// Whether an echo may be answered now: `ECHO_REPLIES_PER_S` per second,
/// IPv4 and IPv6 together.
unsafe fn echo_allowed(s: &mut IpState) -> bool {
    let now = dev_millis(&*s.syscalls) as u32;
    if now.wrapping_sub(s.echo_refill_ms) >= 1000 {
        s.echo_refill_ms = now;
        s.echo_tokens = ECHO_REPLIES_PER_S;
    }
    if s.echo_tokens == 0 {
        s.drops.echo_suppressed = s.drops.echo_suppressed.wrapping_add(1);
        return false;
    }
    s.echo_tokens -= 1;
    true
}

/// Whether `ip` is an address a dial or datagram can be made to on the
/// wire: unicast, outside loopback, the zero network, multicast and the
/// reserved space this module's stand-ins come from (`v6t.rs`); with
/// `broadcast`, the limited broadcast too (a datagram's, never a dial's).
/// 127.0.0.1 and the node's own addresses are served in-module before this
/// is asked.
fn wire_destination(ip: u32, broadcast: bool) -> bool {
    if ip == 0xFFFF_FFFF {
        return broadcast;
    }
    ip >> 24 != 0 && ip & 0xFF00_0000 != 0x7F00_0000 && ip < 0xE000_0000
}

/// Hand a validated IPv4 packet to its transport.
unsafe fn dispatch_l4(
    s: &mut IpState,
    ip_hdr: &ipv4::Ipv4Header,
    proto_data: *const u8,
    proto_len: usize,
    local_slot: u16,
    reply_src: u32,
) {
    match ip_hdr.protocol {
        ipv4::PROTO_ICMP => process_icmp(s, ip_hdr, proto_data, proto_len, reply_src),
        ipv4::PROTO_TCP => process_tcp_segment(s, ip_hdr, proto_data, proto_len, local_slot, false),
        ipv4::PROTO_UDP => process_udp_packet(s, ip_hdr, proto_data, proto_len, local_slot),
        _ => {}
    }
}

// ============================================================================
// Pre-transport decision seam
// ============================================================================
//
// `packet_decision = pre_transport`: every whole, locally-addressed IPv4
// packet is described to a director and held until the director settles it.
// The buffer has one owner at a time — this module until the disposition,
// then the transport (LOCAL), nobody (DROP/REJECT), or the forward port's
// consumer (TUNNEL/DSR). A hold is bounded twice: `packet_holds` slots,
// and `packet_hold_ms` per slot.

/// Transport header verified? What the L4 parse says about a packet at
/// intake.
struct L4Facts {
    src_port: u16,
    dst_port: u16,
    csum_ok: bool,
    /// The packet failed L4 validation and must not reach the seam.
    refused: bool,
}

/// Parse and checksum the transport header once, at the seam. A packet
/// that fails here is dropped and counted exactly as it would be on the
/// ordinary path — the director never sees a corrupt segment.
unsafe fn seam_l4_facts(
    s: &mut IpState,
    ip_hdr: &ipv4::Ipv4Header,
    proto_data: *const u8,
    proto_len: usize,
) -> L4Facts {
    let mut f = L4Facts {
        src_port: 0,
        dst_port: 0,
        csum_ok: false,
        refused: false,
    };
    match ip_hdr.protocol {
        ipv4::PROTO_TCP => {
            let Some(h) = tcp::parse_tcp(proto_data, proto_len) else {
                f.refused = true;
                return f;
            };
            if !ipv4::verify_transport_checksum(
                ip_hdr.src_ip,
                ip_hdr.dst_ip,
                ipv4::PROTO_TCP,
                proto_data,
                proto_len,
            ) {
                s.drops.cksum_tcp = s.drops.cksum_tcp.wrapping_add(1);
                f.refused = true;
                return f;
            }
            f.src_port = h.src_port;
            f.dst_port = h.dst_port;
            f.csum_ok = true;
        }
        ipv4::PROTO_UDP => {
            let Some(h) = udp::parse_udp(proto_data, proto_len) else {
                f.refused = true;
                return f;
            };
            if h.length as usize != proto_len {
                s.drops.udp_len = s.drops.udp_len.wrapping_add(1);
                f.refused = true;
                return f;
            }
            if udp::checksum_field(proto_data) != 0 {
                if !ipv4::verify_transport_checksum(
                    ip_hdr.src_ip,
                    ip_hdr.dst_ip,
                    ipv4::PROTO_UDP,
                    proto_data,
                    proto_len,
                ) {
                    s.drops.cksum_udp = s.drops.cksum_udp.wrapping_add(1);
                    f.refused = true;
                    return f;
                }
                f.csum_ok = true;
            }
            f.src_port = h.src_port;
            f.dst_port = h.dst_port;
        }
        _ => {}
    }
    f
}

/// A free hold slot, or `None` when every one is taken.
unsafe fn hold_alloc(s: &mut IpState) -> Option<usize> {
    let mut i = 0;
    while i < usize::from(s.pkt_holds) {
        if (*s.pkt_hold.add(i)).in_use == 0 {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Release a hold slot.
unsafe fn hold_free(s: &mut IpState, slot: usize) {
    let h = &mut *s.pkt_hold.add(slot);
    if h.in_use != 0 {
        h.in_use = 0;
        h.pending_fwd[0] = 0xFF;
        h.desc_owed = 0;
        s.pkt_held = s.pkt_held.saturating_sub(1);
    }
}

/// Hold `slot` with its record owed: queued behind every record already
/// owed, so the director hears of packets in the order they arrived.
unsafe fn owe_description(s: &mut IpState, slot: usize, msg: u8, rec: &[u8]) {
    let h = &mut *s.pkt_hold.add(slot);
    h.desc_owed = 1;
    h.desc_msg = msg;
    h.desc_len = rec.len() as u8;
    h.desc[..rec.len()].copy_from_slice(rec);
    let n = usize::from(s.pkt_holds);
    if usize::from(s.pkt_owed_len) == n {
        // Full of entries, some for holds released since: keep the live
        // ones, in order. Live owed holds are fewer than the holds (this
        // one is not yet queued), so room is made.
        let mut kept = 0usize;
        for k in 0..n {
            let e = *s.pkt_owed_q.add(
                (usize::from(s.pkt_owed_head) + k)
                    .checked_rem(n)
                    .unwrap_or(0),
            );
            let o = &*s.pkt_hold.add(usize::from(e.slot));
            if o.in_use != 0 && o.desc_owed != 0 && o.gen == e.gen && usize::from(e.slot) != slot {
                *s.pkt_owed_q.add(kept) = e;
                kept += 1;
            }
        }
        s.pkt_owed_head = 0;
        s.pkt_owed_len = kept as u16;
    }
    let at = (usize::from(s.pkt_owed_head) + usize::from(s.pkt_owed_len))
        .checked_rem(n)
        .unwrap_or(0);
    *s.pkt_owed_q.add(at) = OwedRef {
        slot: slot as u16,
        _pad: 0,
        gen: h.gen,
    };
    s.pkt_owed_len += 1;
    s.pkt_stats.desc_deferred = s.pkt_stats.desc_deferred.wrapping_add(1);
}

/// Send owed records, oldest first, while the director's ring takes them.
/// A queued hold released meanwhile (its deadline) is skipped.
unsafe fn flush_owed(s: &mut IpState) {
    let n = usize::from(s.pkt_holds);
    let sys = &*s.syscalls;
    while s.pkt_owed_len > 0 {
        let r = *s.pkt_owed_q.add(usize::from(s.pkt_owed_head));
        let h = &mut *s.pkt_hold.add(usize::from(r.slot));
        if h.in_use != 0 && h.desc_owed != 0 && h.gen == r.gen {
            let mut scratch = [0u8; NET_FRAME_HDR + abi::contracts::net::packet::DECIDE6_LEN];
            if ip_net_write_frame(
                sys,
                s.pkt_out_chan,
                h.desc_msg,
                h.desc.as_ptr(),
                usize::from(h.desc_len),
                scratch.as_mut_ptr(),
            ) != 0
            {
                return;
            }
            h.desc_owed = 0;
        }
        s.pkt_owed_head = (usize::from(s.pkt_owed_head) + 1)
            .checked_rem(n)
            .unwrap_or(0) as u16;
        s.pkt_owed_len -= 1;
    }
}

/// Describe a newly held packet: at once when nothing is owed and the
/// director's ring has room, else owed behind the rest.
unsafe fn describe_held(s: &mut IpState, slot: usize, msg: u8, rec: &[u8]) {
    flush_owed(s);
    if s.pkt_owed_len == 0 {
        let sys = &*s.syscalls;
        let mut scratch = [0u8; NET_FRAME_HDR + abi::contracts::net::packet::DECIDE6_LEN];
        if ip_net_write_frame(
            sys,
            s.pkt_out_chan,
            msg,
            rec.as_ptr(),
            rec.len(),
            scratch.as_mut_ptr(),
        ) == 0
        {
            return;
        }
    }
    owe_description(s, slot, msg, rec);
}

/// The profile's default must be nameable in the slot field the contract
/// declares; a declared `packet_holds` is held to it at construction.
const _: () = assert!(MAX_PACKET_HOLD <= PACKET_HOLDS_MAX);

/// `pkt_id` for a slot under its current generation.
fn hold_id(slot: usize, gen: u32) -> u32 {
    abi::contracts::net::packet::pkt_id(slot, gen)
}

/// Move to the generation the next hold is stamped with.
///
/// Wraps to one rather than zero: a `pkt_id` of all zeroes is what an
/// uninitialised field looks like, and it names no hold at any slot.
/// Wrapping at all is what a late disposition would have to outlive to
/// match a slot since reused, which is why the generation gets every bit
/// the slot does not need.
fn hold_bump_gen(s: &mut IpState) {
    s.pkt_gen = if s.pkt_gen + 1 >= abi::contracts::net::packet::PKT_GEN_MODULUS {
        1
    } else {
        s.pkt_gen + 1
    };
}

/// The live slot a `pkt_id` names, or `None` when it names a released or
/// reused one.
unsafe fn hold_lookup(s: &IpState, pkt_id: u32) -> Option<usize> {
    let slot = abi::contracts::net::packet::pkt_slot(pkt_id);
    let gen = abi::contracts::net::packet::pkt_generation(pkt_id);
    if slot >= usize::from(s.pkt_holds) {
        return None;
    }
    let h = &*s.pkt_hold.add(slot);
    // A hold whose record is still owed is one the director has not heard
    // of: an id naming it is not the director's to dispose.
    if h.in_use != 0 && h.gen == gen && h.desc_owed == 0 {
        Some(slot)
    } else {
        None
    }
}

/// Describe the packet in `rx_frame` to the director and hold it.
unsafe fn seam_intake(
    s: &mut IpState,
    ip_hdr: &ipv4::Ipv4Header,
    proto_data: *const u8,
    proto_len: usize,
    local_slot: u16,
) {
    use abi::contracts::net::packet as pkt;

    let facts = seam_l4_facts(s, ip_hdr, proto_data, proto_len);
    if facts.refused {
        return;
    }

    let Some(slot) = hold_alloc(s) else {
        s.pkt_stats.hold_refused = s.pkt_stats.hold_refused.wrapping_add(1);
        return;
    };

    let sys = &*s.syscalls;
    let gen = s.pkt_gen;
    let id = hold_id(slot, gen);
    let frame_len = s.rx_frame_len as usize;
    let l3_off = s.rx_l3_off as usize;
    let l4_off = l3_off + ip_hdr.header_len;
    let ts_us = dev_micros(sys);

    let mut rec = [0u8; pkt::DECIDE_LEN];
    rec[0..4].copy_from_slice(&id.to_le_bytes());
    rec[4] = pkt::AF_INET;
    rec[5] = ip_hdr.protocol;
    rec[6..10].copy_from_slice(&ip_hdr.src_ip.to_be_bytes());
    rec[10..14].copy_from_slice(&ip_hdr.dst_ip.to_be_bytes());
    rec[14..16].copy_from_slice(&facts.src_port.to_le_bytes());
    rec[16..18].copy_from_slice(&facts.dst_port.to_le_bytes());
    rec[18] = 0; // iface: this module drives one
    rec[19] = 0; // rx_queue: one queue on every current NIC
    rec[20] = pkt::RX_FLAG_HAS_TIMESTAMP
        | if facts.csum_ok {
            pkt::RX_FLAG_CSUM_OK
        } else {
            0
        };
    rec[21] = 0; // frag: fragments never reach the seam
    rec[22..30].copy_from_slice(&ts_us.to_le_bytes());
    rec[30..32].copy_from_slice(&(frame_len as u16).to_le_bytes());
    rec[32..34].copy_from_slice(&(l4_off as u16).to_le_bytes());

    let now_ms = dev_millis(sys);
    let hold_ms = s.pkt_hold_ms;
    let h = &mut *s.pkt_hold.add(slot);
    h.in_use = 1;
    h.af = 4;
    h.local_slot = local_slot;
    h.gen = gen;
    h.len = frame_len as u16;
    h.l3_off = l3_off as u16;
    h.deadline_ms = (now_ms as u32).wrapping_add(u32::from(hold_ms));
    h.pending_fwd[0] = 0xFF;
    h.desc_owed = 0;
    core::ptr::copy_nonoverlapping(s.rx_frame(), h.frame.as_mut_ptr(), frame_len);
    hold_bump_gen(s);
    s.pkt_held += 1;
    s.pkt_stats.decided = s.pkt_stats.decided.wrapping_add(1);
    // Held first, described after: a full ring defers the record, never
    // refuses a packet the holds have room for.
    describe_held(s, slot, pkt::MSG_PKT_DECIDE, &rec);
}

/// Deliver a held packet to its transport — the LOCAL disposition.
///
/// The held frame becomes the current frame first: transport paths that
/// answer the sender read its MAC from `rx_frame`, and the L4 pointers
/// handed on are into `rx_frame` so nothing aliases the hold slot.
unsafe fn deliver_held(s: &mut IpState, slot: usize) {
    let (len, l3_off, local_slot) = {
        let h = &*s.pkt_hold.add(slot);
        core::ptr::copy_nonoverlapping(h.frame.as_ptr(), s.rx_frame_mut(), h.len as usize);
        (h.len as usize, h.l3_off as usize, h.local_slot)
    };
    s.rx_frame_len = len as u16;
    s.rx_l3_off = l3_off as u16;
    let l3 = s.rx_frame_mut().add(l3_off);
    if (*s.pkt_hold.add(slot)).af == 6 {
        // An IPv6 packet a director delivered: TCP to a local IPv6 address
        // goes to the TCP machine (`v6t.rs`); anything else has no local
        // transport over IPv6.
        let h = ipv6::parse_ipv6(l3, len - l3_off);
        let to = h.as_ref().and_then(|h| v6t::slot_of_v6(s, &h.dst));
        match (h, to) {
            (Some(h), Some(slot6)) if h.next_header == ipv6::NH_TCP => {
                v6t::rx_tcp(s, &h, l3.add(ipv6::IPV6_HEADER_LEN), h.payload_len, slot6);
            }
            (Some(h), Some(slot6)) if h.next_header == ipv6::NH_UDP => {
                v6t::rx_udp(s, &h, l3.add(ipv6::IPV6_HEADER_LEN), h.payload_len, slot6);
            }
            _ => s.pkt_stats.v6_no_local = s.pkt_stats.v6_no_local.wrapping_add(1),
        }
        return;
    }
    let Some(ip_hdr) = ipv4::parse_ipv4(l3, len - l3_off) else {
        return;
    };
    let proto_data = l3.add(ip_hdr.header_len);
    let proto_len = ip_hdr.total_len as usize - ip_hdr.header_len;
    // Only ICMP consults `reply_src`, and ICMP never reaches the seam.
    dispatch_l4(s, &ip_hdr, proto_data, proto_len, local_slot, ip_hdr.dst_ip);
}

/// Answer a held packet's sender — the REJECT disposition — then release.
unsafe fn reject_held(s: &mut IpState, slot: usize, response: u8) {
    use abi::contracts::net::packet as pkt;
    let (len, l3_off) = {
        let h = &*s.pkt_hold.add(slot);
        // Replies resolve the sender's MAC from the frame they answer.
        core::ptr::copy_nonoverlapping(h.frame.as_ptr(), s.rx_frame_mut(), h.len as usize);
        (h.len as usize, h.l3_off as usize)
    };
    let l3 = s.rx_frame().add(l3_off);
    let l3_len = len - l3_off;
    let Some(ip_hdr) = ipv4::parse_ipv4(l3, l3_len) else {
        return;
    };
    let proto_data = l3.add(ip_hdr.header_len);
    let proto_len = ip_hdr.total_len as usize - ip_hdr.header_len;
    let reply_src = ip_hdr.dst_ip;
    match response {
        pkt::reject::TCP_RST if ip_hdr.protocol == ipv4::PROTO_TCP => {
            let Some(tcp_hdr) = tcp::parse_tcp(proto_data, proto_len) else {
                return;
            };
            // RFC 9293 §3.10.7.1: an RST is never answered with an RST,
            // and without an ACK to mirror the RST acknowledges the whole
            // of the offending segment's sequence space.
            if tcp_hdr.flags & tcp::RST != 0 {
                return;
            }
            let src_mac = eth::src_mac(s.rx_frame());
            send_tcp_rst_to(
                s,
                ip_hdr.src_ip,
                tcp_hdr.src_port,
                tcp_hdr.dst_port,
                TcpRst::answering(&tcp_hdr),
                reply_src,
                &src_mac,
            );
        }
        pkt::reject::ICMP_UNREACHABLE => {
            send_icmp_unreachable(s, &ip_hdr, l3, l3_len, reply_src);
        }
        _ => {}
    }
}

/// ICMP destination unreachable, port unreachable (RFC 792): the original
/// IPv4 header plus eight bytes of its payload, back to the sender.
unsafe fn send_icmp_unreachable(
    s: &mut IpState,
    ip_hdr: &ipv4::Ipv4Header,
    l3: *const u8,
    l3_len: usize,
    reply_src: u32,
) {
    if !s.mac_valid || s.local_ip == 0 {
        return;
    }
    let quoted = (ip_hdr.header_len + 8).min(l3_len);
    let icmp_len = icmp::ICMP_HEADER_LEN + quoted;
    let icmp_start = s
        .tx_frame
        .as_mut_ptr()
        .add(eth::ETH_HEADER_LEN + ipv4::IPV4_HEADER_LEN);
    *icmp_start = 3; // destination unreachable
    *icmp_start.add(1) = 3; // port unreachable
    *icmp_start.add(2) = 0;
    *icmp_start.add(3) = 0;
    *icmp_start.add(4) = 0;
    *icmp_start.add(5) = 0;
    *icmp_start.add(6) = 0;
    *icmp_start.add(7) = 0;
    core::ptr::copy_nonoverlapping(l3, icmp_start.add(icmp::ICMP_HEADER_LEN), quoted);
    let csum = ipv4::checksum(icmp_start, icmp_len);
    *icmp_start.add(2) = (csum >> 8) as u8;
    *icmp_start.add(3) = csum as u8;

    let src_mac = eth::src_mac(s.rx_frame());
    let ip_total = (ipv4::IPV4_HEADER_LEN + icmp_len) as u16;
    let ip_start = s.tx_frame.as_mut_ptr().add(eth::ETH_HEADER_LEN);
    s.ip_id = s.ip_id.wrapping_add(1);
    ipv4::build_ipv4_header(
        ip_start,
        ip_total,
        ipv4::PROTO_ICMP,
        reply_src,
        ip_hdr.src_ip,
        s.ip_id,
    );
    eth::build_eth_header(
        s.tx_frame.as_mut_ptr(),
        &src_mac,
        &s.mac_addr,
        eth::ETHERTYPE_IPV4,
    );
    let total = eth::ETH_HEADER_LEN + ip_total as usize;
    send_frame(s, s.tx_frame.as_ptr(), total);
}

/// Try to write a held packet's forward record. `true` when it went, and
/// the slot is released; `false` leaves the slot held with the disposition
/// pending for the next step.
unsafe fn forward_held(s: &mut IpState, slot: usize) -> bool {
    let rec = (*s.pkt_hold.add(slot)).pending_fwd;
    forward_record(s, slot, &rec)
}

/// Write one forward record of a held frame naming `disp` (`[disposition]
/// [args:6]`). `true` when it went (or never could).
unsafe fn forward_record(s: &mut IpState, slot: usize, disp: &[u8; 7]) -> bool {
    use abi::contracts::net::packet as pkt;
    let sys = &*s.syscalls;
    let h = &*s.pkt_hold.add(slot);
    let len = h.len as usize;
    let payload_len = 4 + 1 + pkt::DISP_ARGS_LEN + len;
    let total = NET_FRAME_HDR + payload_len;
    if total > PACKET_FWD_MAX_RECORD {
        return true; // cannot ever fit: release rather than hold forever
    }
    let scratch = s.net_scratch.as_mut_ptr();
    *scratch = pkt::MSG_PKT_FORWARD;
    let pl = (payload_len as u16).to_le_bytes();
    *scratch.add(1) = pl[0];
    *scratch.add(2) = pl[1];
    let id = hold_id(slot, h.gen).to_le_bytes();
    core::ptr::copy_nonoverlapping(id.as_ptr(), scratch.add(NET_FRAME_HDR), 4);
    core::ptr::copy_nonoverlapping(
        disp.as_ptr(),
        scratch.add(NET_FRAME_HDR + 4),
        1 + pkt::DISP_ARGS_LEN,
    );
    core::ptr::copy_nonoverlapping(
        h.frame.as_ptr(),
        scratch.add(NET_FRAME_HDR + 4 + 1 + pkt::DISP_ARGS_LEN),
        len,
    );
    let n = (sys.channel_write)(s.pkt_fwd_chan, scratch, total);
    if n == total as i32 {
        s.pkt_stats.forwarded = s.pkt_stats.forwarded.wrapping_add(1);
        true
    } else {
        false
    }
}

/// Act on one disposition. `copy` is the mirror argument block of a
/// forward-and-copy (`disposition::COPY`), `None` otherwise.
unsafe fn dispose_held(
    s: &mut IpState,
    pkt_id: u32,
    disp: u8,
    args: &[u8; 6],
    copy: Option<&[u8; 6]>,
) {
    use abi::contracts::net::packet as pkt;
    let Some(slot) = hold_lookup(s, pkt_id) else {
        s.pkt_stats.stale_disposition = s.pkt_stats.stale_disposition.wrapping_add(1);
        return;
    };
    // A slot with a forward pending has been disposed already.
    if (*s.pkt_hold.add(slot)).pending_fwd[0] != 0xFF {
        s.pkt_stats.stale_disposition = s.pkt_stats.stale_disposition.wrapping_add(1);
        return;
    }
    let v6 = (*s.pkt_hold.add(slot)).af == 6;
    if v6 && !v6t::V6T && matches!(disp, pkt::disposition::LOCAL | pkt::disposition::MIRROR) {
        // No IPv6 transport to deliver to on this build.
        s.pkt_stats.v6_no_local = s.pkt_stats.v6_no_local.wrapping_add(1);
        hold_free(s, slot);
        return;
    }
    if copy.is_some() && !pkt::disposition::copy_allowed(disp) {
        s.pkt_stats.dropped = s.pkt_stats.dropped.wrapping_add(1);
        hold_free(s, slot);
        return;
    }
    match disp {
        pkt::disposition::LOCAL => {
            s.pkt_stats.local = s.pkt_stats.local.wrapping_add(1);
            deliver_held(s, slot);
            hold_free(s, slot);
        }
        pkt::disposition::DROP => {
            s.pkt_stats.dropped = s.pkt_stats.dropped.wrapping_add(1);
            hold_free(s, slot);
        }
        pkt::disposition::REJECT => {
            s.pkt_stats.rejected = s.pkt_stats.rejected.wrapping_add(1);
            if v6 {
                reject_held6(s, slot, args[1]);
            } else {
                reject_held(s, slot, args[1]);
            }
            hold_free(s, slot);
        }
        pkt::disposition::MIRROR => {
            s.pkt_stats.local = s.pkt_stats.local.wrapping_add(1);
            mirror_held(s, slot, pkt_id, args);
            deliver_held(s, slot);
            hold_free(s, slot);
        }
        pkt::disposition::TUNNEL | pkt::disposition::DSR | pkt::disposition::CHAIN => {
            if s.pkt_fwd_chan < 0 {
                s.pkt_stats.fwd_unwired = s.pkt_stats.fwd_unwired.wrapping_add(1);
                hold_free(s, slot);
                return;
            }
            {
                let h = &mut *s.pkt_hold.add(slot);
                h.pending_fwd[0] = disp;
                h.pending_fwd[1..7].copy_from_slice(args);
            }
            let went = forward_held(s, slot);
            if let Some(margs) = copy {
                s.pkt_stats.fwd_copy = s.pkt_stats.fwd_copy.wrapping_add(1);
                mirror_held(s, slot, pkt_id, margs);
            }
            if went {
                hold_free(s, slot);
            }
        }
        _ => {
            // An unknown disposition is a protocol error; the packet is
            // released as dropped rather than held to its deadline.
            s.pkt_stats.dropped = s.pkt_stats.dropped.wrapping_add(1);
            hold_free(s, slot);
        }
    }
}

/// Take one copy from the mirror budget: a token bucket `packet_mirror_budget`
/// deep, refilled at that many per second.
unsafe fn mirror_budget_take(s: &mut IpState) -> bool {
    let budget = s.pkt_mirror_budget;
    if budget == 0 {
        return false;
    }
    let now = (dev_millis(&*s.syscalls) as u32).max(1);
    if s.pkt_mirror_at_ms == 0 {
        // The first mirror finds the bucket full.
        s.pkt_mirror_tokens = budget;
        s.pkt_mirror_at_ms = now;
    }
    let elapsed = now.wrapping_sub(s.pkt_mirror_at_ms);
    let earned = (u64::from(elapsed) * u64::from(budget) / 1000) as u32;
    if earned > 0 {
        let t = u32::from(s.pkt_mirror_tokens).saturating_add(earned);
        s.pkt_mirror_tokens = t.min(u32::from(budget)) as u16;
        // Keep the remainder: advance only by the time the tokens cost.
        let spent_ms = (u64::from(earned) * 1000 / u64::from(budget)) as u32;
        s.pkt_mirror_at_ms = s.pkt_mirror_at_ms.wrapping_add(spent_ms);
        if s.pkt_mirror_tokens == budget {
            s.pkt_mirror_at_ms = now;
        }
    }
    if s.pkt_mirror_tokens == 0 {
        return false;
    }
    s.pkt_mirror_tokens -= 1;
    true
}

/// A MIRROR's copy: one forward record of the held frame, now or never —
/// a mirror never holds the original back. A copy not made is counted and
/// reported.
unsafe fn mirror_held(s: &mut IpState, slot: usize, pkt_id: u32, args: &[u8; 6]) {
    use abi::contracts::net::packet as pkt;
    let copied = s.pkt_fwd_chan >= 0 && mirror_budget_take(s) && {
        let mut rec = [0u8; 7];
        rec[0] = pkt::disposition::MIRROR;
        rec[1..7].copy_from_slice(args);
        forward_record(s, slot, &rec)
    };
    if copied {
        // `forward_held` counted it forwarded; it is a mirror.
        s.pkt_stats.forwarded = s.pkt_stats.forwarded.wrapping_sub(1);
        s.pkt_stats.mirrored = s.pkt_stats.mirrored.wrapping_add(1);
        return;
    }
    s.pkt_stats.mirror_lost = s.pkt_stats.mirror_lost.wrapping_add(1);
    let sys = &*s.syscalls;
    let mut rec = [0u8; pkt::MIRROR_LOST_LEN];
    rec[0..4].copy_from_slice(&pkt_id.to_le_bytes());
    rec[4..8].copy_from_slice(&s.pkt_stats.mirror_lost.to_le_bytes());
    let mut scratch = [0u8; NET_FRAME_HDR + pkt::MIRROR_LOST_LEN];
    let _ = ip_net_write_frame(
        sys,
        s.pkt_out_chan,
        pkt::MSG_PKT_MIRROR_LOST,
        rec.as_ptr(),
        rec.len(),
        scratch.as_mut_ptr(),
    );
}

/// Hold a second copy of a held packet under a new id.
unsafe fn clone_held(s: &mut IpState, pkt_id: u32) {
    use abi::contracts::net::packet as pkt;
    let sys = &*s.syscalls;
    let clone_id = match hold_lookup(s, pkt_id) {
        None => {
            s.pkt_stats.stale_disposition = s.pkt_stats.stale_disposition.wrapping_add(1);
            pkt::PKT_ID_NONE
        }
        Some(src) => match hold_alloc(s) {
            None => {
                s.pkt_stats.clone_refused = s.pkt_stats.clone_refused.wrapping_add(1);
                pkt::PKT_ID_NONE
            }
            Some(dst) => {
                let gen = s.pkt_gen;
                let from = s.pkt_hold.add(src);
                let to = s.pkt_hold.add(dst);
                core::ptr::copy_nonoverlapping(from, to, 1);
                (*to).gen = gen;
                (*to).pending_fwd[0] = 0xFF;
                hold_bump_gen(s);
                s.pkt_held += 1;
                s.pkt_stats.cloned = s.pkt_stats.cloned.wrapping_add(1);
                hold_id(dst, gen)
            }
        },
    };
    let mut rec = [0u8; 8];
    rec[0..4].copy_from_slice(&pkt_id.to_le_bytes());
    rec[4..8].copy_from_slice(&clone_id.to_le_bytes());
    let mut scratch = [0u8; NET_FRAME_HDR + 8];
    let _ = ip_net_write_frame(
        sys,
        s.pkt_out_chan,
        pkt::MSG_PKT_CLONED,
        rec.as_ptr(),
        rec.len(),
        scratch.as_mut_ptr(),
    );
}

/// Service the director's port: retry pending forwards, then read
/// dispositions and clone requests.
unsafe fn service_packet_in(s: &mut IpState) {
    use abi::contracts::net::packet as pkt;
    if s.pkt_decision == PKT_DECISION_OFF || s.pkt_in_chan < 0 {
        return;
    }
    if s.pkt_held > 0 && s.pkt_fwd_chan >= 0 {
        let mut i = 0;
        while i < usize::from(s.pkt_holds) {
            let h = &*s.pkt_hold.add(i);
            if h.in_use != 0 && h.pending_fwd[0] != 0xFF && forward_held(s, i) {
                hold_free(s, i);
            }
            i += 1;
        }
    }
    let sys = &*s.syscalls;
    let mut budget = usize::from(s.pkt_holds) * 2;
    while budget > 0 {
        budget -= 1;
        let poll = (sys.channel_poll)(s.pkt_in_chan, POLL_IN);
        if poll <= 0 || (poll as u32 & POLL_IN) == 0 {
            break;
        }
        let mut frame = [0u8; PACKET_IN_ACCEPTS_RECORD];
        let (msg, plen) = net_read_frame(sys, s.pkt_in_chan, frame.as_mut_ptr(), frame.len());
        let buf = &frame[NET_FRAME_HDR..];
        match msg {
            pkt::CMD_PKT_DISPOSE if plen >= 5 => {
                let id = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
                let mut args = [0u8; 6];
                let n = (plen - 5).min(6);
                args[..n].copy_from_slice(&buf[5..5 + n]);
                let d = buf[4];
                if d & pkt::disposition::COPY != 0 {
                    // A forward-and-copy carries both blocks whole, or is
                    // malformed and released as an unknown disposition.
                    let mut margs = [0u8; 6];
                    if plen >= pkt::DISPOSE_COPY_LEN {
                        margs.copy_from_slice(&buf[11..17]);
                        dispose_held(s, id, d & !pkt::disposition::COPY, &args, Some(&margs));
                    } else {
                        dispose_held(s, id, 0xFE, &args, None);
                    }
                } else {
                    dispose_held(s, id, d, &args, None);
                }
            }
            pkt::CMD_PKT_CLONE if plen >= 4 => {
                let id = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
                clone_held(s, id);
            }
            0 => break,
            _ => {}
        }
    }
    if budget == 0 {
        // The step's budget is spent: what the director wrote beyond it is
        // read at the next step.
        let poll = (sys.channel_poll)(s.pkt_in_chan, POLL_IN);
        if poll > 0 && (poll as u32 & POLL_IN) != 0 {
            dev_wake_self(sys);
        }
    }
}

/// Release every hold past its deadline and tell the director.
unsafe fn expire_held(s: &mut IpState) {
    use abi::contracts::net::packet as pkt;
    if s.pkt_held == 0 {
        return;
    }
    let sys = &*s.syscalls;
    let now = dev_millis(sys) as u32;
    let mut i = 0;
    while i < usize::from(s.pkt_holds) {
        let (live, gen, deadline) = {
            let h = &*s.pkt_hold.add(i);
            (h.in_use != 0, h.gen, h.deadline_ms)
        };
        // At or past the deadline, wrapping: the hold is milliseconds, the
        // counter is days.
        if live && now.wrapping_sub(deadline) < 0x8000_0000 && (*s.pkt_hold.add(i)).desc_owed != 0 {
            // Never described: nothing to tell the director.
            s.pkt_stats.desc_expired = s.pkt_stats.desc_expired.wrapping_add(1);
            hold_free(s, i);
        } else if live && now.wrapping_sub(deadline) < 0x8000_0000 {
            s.pkt_stats.hold_expired = s.pkt_stats.hold_expired.wrapping_add(1);
            let id = hold_id(i, gen).to_le_bytes();
            let mut scratch = [0u8; NET_FRAME_HDR + 4];
            let _ = ip_net_write_frame(
                sys,
                s.pkt_out_chan,
                pkt::MSG_PKT_EXPIRED,
                id.as_ptr(),
                4,
                scratch.as_mut_ptr(),
            );
            hold_free(s, i);
        }
        i += 1;
    }
}

// ── IPv6 receive ─────────────────────────────────────────────────────────
//
// `seam_v6` names IPv6 addresses whose packets this module describes to
// the director (`MSG_PKT_DECIDE6`) and holds as it holds IPv4 ones; `ip6`
// names addresses the stack terminates itself (`v6t.rs`), as does a
// `seam_v6` address a director delivers LOCAL. The stack answers for every
// address it holds what makes it reachable and observable — neighbour
// solicitation (RFC 4861 §7.2.4) and echo (RFC 4443 §4.1) — as ICMP and the
// DHCP exchange stay the stack's own for IPv4.

/// Parse a comma-separated list of RFC 4291 unicast addresses (no
/// multicast, unspecified, loopback or IPv4-mapped), at most `SEAM_V6_MAX`, into `out`:
/// the count, or `None` when anything in it is not one.
unsafe fn parse_v6_list(d: *const u8, len: usize, out: &mut [[u8; 16]; SEAM_V6_MAX]) -> Option<u8> {
    let t = core::slice::from_raw_parts(d, len);
    let n = t.iter().position(|&b| b == 0).unwrap_or(t.len());
    let mut count = 0usize;
    for part in t[..n].split(|&b| b == b',') {
        let mut a = 0;
        let mut b = part.len();
        while a < b && part[a] == b' ' {
            a += 1;
        }
        while b > a && part[b - 1] == b' ' {
            b -= 1;
        }
        if b == a {
            continue;
        }
        let addr = ipv6::parse_text(&part[a..b])?;
        if ipv6::is_multicast(&addr)
            || ipv6::is_unspecified(&addr)
            || ipv6::is_loopback(&addr)
            || ipv6::is_v4_mapped(&addr)
            || count >= SEAM_V6_MAX
        {
            return None;
        }
        out[count] = addr;
        count += 1;
    }
    Some(count as u8)
}

/// Parse `seam_v6`; anything but a list of unicast addresses marks the
/// parameter bad, which refuses construction.
unsafe fn seam_v6_param(s: &mut IpState, d: *const u8, len: usize) {
    match parse_v6_list(d, len, &mut s.seam_v6) {
        Some(n) => s.seam_v6_count = n,
        None => {
            s.seam_v6_count = 0;
            s.seam_v6_bad = 1;
        }
    }
}

/// Parse `ip6`, as `seam_v6` is parsed.
unsafe fn ip6_param(s: &mut IpState, d: *const u8, len: usize) {
    match parse_v6_list(d, len, &mut s.ip6_param) {
        Some(n) => s.ip6_param_count = n,
        None => {
            s.ip6_param_count = 0;
            s.ip6_bad = 1;
        }
    }
}

/// Whether `a` is one of the seam's IPv6 addresses.
fn seam_v6_holds(s: &IpState, a: &[u8; 16]) -> bool {
    let mut k = 0;
    while k < s.seam_v6_count as usize {
        if s.seam_v6[k] == *a {
            return true;
        }
        k += 1;
    }
    false
}

/// Whether `a` is the solicited-node multicast of a local IPv6 address.
fn v6_solicited_local(s: &IpState, a: &[u8; 16]) -> bool {
    let mut k = 0;
    while k < v6t::V6T_LOCALS {
        if s.v6_local_slot[k] != 0 && ipv6::solicited_node(&s.v6_local[k]) == *a {
            return true;
        }
        k += 1;
    }
    false
}

/// Whether `a` is the solicited-node multicast of a seam address.
fn seam_v6_solicited(s: &IpState, a: &[u8; 16]) -> bool {
    let mut k = 0;
    while k < s.seam_v6_count as usize {
        if ipv6::solicited_node(&s.seam_v6[k]) == *a {
            return true;
        }
        k += 1;
    }
    false
}

/// An IPv6 packet, with `seam_v6` or a local IPv6 address held.
unsafe fn process_ipv6(s: &mut IpState, data: *const u8, len: usize) {
    let Some(h) = ipv6::parse_ipv6(data, len) else {
        return;
    };
    // RFC 4291 §2.5.3 / §2.7: no packet comes from a multicast or loopback
    // address, none goes to loopback, and an IPv4-mapped address is never a
    // wire address (RFC 4291 §2.5.5.2). Nothing is answered for one — an
    // error or reply to a multicast source is a reflection.
    if ipv6::is_multicast(&h.src)
        || ipv6::is_loopback(&h.src)
        || ipv6::is_loopback(&h.dst)
        || ipv6::is_v4_mapped(&h.src)
        || ipv6::is_v4_mapped(&h.dst)
    {
        s.pkt_stats.v6_refused = s.pkt_stats.v6_refused.wrapping_add(1);
        return;
    }
    // Only neighbour discovery's duplicate address detection is sent from
    // the unspecified address.
    if ipv6::is_unspecified(&h.src) && h.next_header != ipv6::NH_ICMPV6 {
        s.pkt_stats.v6_refused = s.pkt_stats.v6_refused.wrapping_add(1);
        return;
    }
    let seam = s.pkt_decision == PKT_DECISION_PRE_TRANSPORT && seam_v6_holds(s, &h.dst);
    let local = v6t::slot_of_v6(s, &h.dst);
    let for_us = seam_v6_holds(s, &h.dst) || local.is_some();
    // Neighbour discovery to a solicited-node group, or an advertisement to
    // us or all nodes.
    let nd_group =
        seam_v6_solicited(s, &h.dst) || v6_solicited_local(s, &h.dst) || h.dst[0] == 0xFF;
    if !for_us && (!nd_group || h.next_header != ipv6::NH_ICMPV6) {
        return;
    }
    let l4 = data.add(ipv6::IPV6_HEADER_LEN);
    let l4_len = h.payload_len;
    match h.next_header {
        ipv6::NH_ICMPV6 => process_icmpv6(s, &h, l4, l4_len, for_us),
        ipv6::NH_TCP | ipv6::NH_UDP if seam => seam_intake6(s, &h, l4, l4_len),
        ipv6::NH_TCP if local.is_some() => {
            let slot = local.unwrap_or(0);
            // A fenced address takes nothing (it answers nothing either).
            if s.local_addrs[slot as usize].flags & ADDR_FLAG_ARMED != 0 {
                v6t::rx_tcp(s, &h, l4 as *mut u8, l4_len, slot);
            }
        }
        ipv6::NH_UDP if local.is_some() => {
            let slot = local.unwrap_or(0);
            if s.local_addrs[slot as usize].flags & ADDR_FLAG_ARMED != 0 {
                v6t::rx_udp(s, &h, l4 as *mut u8, l4_len, slot);
            }
        }
        _ => {
            // Extension headers (a fragment among them) and every other
            // protocol: the director would have to re-parse what the seam
            // promises it never has to, so none reaches it.
            if for_us {
                s.pkt_stats.v6_refused = s.pkt_stats.v6_refused.wrapping_add(1);
            }
        }
    }
}

/// ICMPv6 for a seam address: a neighbour solicitation answered with an
/// advertisement, an echo request with its reply; the rest ignored.
unsafe fn process_icmpv6(
    s: &mut IpState,
    h: &ipv6::Ipv6Header,
    l4: *const u8,
    l4_len: usize,
    for_us: bool,
) {
    if l4_len < 8 || !ipv6::verify_transport(&h.src, &h.dst, ipv6::NH_ICMPV6, l4, l4_len) {
        return;
    }
    let ty = *l4;
    if ty == ipv6::ICMPV6_NS {
        // RFC 4861 §7.1.1: hop limit 255, code 0, at least 24 bytes, the
        // target unicast and one of ours. A duplicate address detection
        // probe (unspecified source) is not answered.
        if h.hop_limit != 255 || *l4.add(1) != 0 || l4_len < 24 || ipv6::is_unspecified(&h.src) {
            return;
        }
        let mut target = [0u8; 16];
        core::ptr::copy_nonoverlapping(l4.add(8), target.as_mut_ptr(), 16);
        if ipv6::is_multicast(&target) || !nd_options_valid(l4, l4_len, 24) {
            return;
        }
        // A local address answers only while armed; a seam address not
        // installed is the director's and always answered.
        let answer = match v6t::slot_of_v6(s, &target) {
            Some(slot) => s.local_addrs[slot as usize].flags & ADDR_FLAG_ARMED != 0,
            None => seam_v6_holds(s, &target),
        };
        if !answer {
            return;
        }
        send_neighbour_advert(s, &h.src, &target);
        return;
    }
    if ty == ipv6::ICMPV6_NA {
        // RFC 4861 §7.1.2: hop limit 255, code 0, at least 24 bytes, and a
        // solicited advertisement is never sent to a multicast group.
        if h.hop_limit == 255
            && *l4.add(1) == 0
            && l4_len >= 24
            && !(ipv6::is_multicast(&h.dst) && *l4.add(4) & 0x40 != 0)
        {
            v6t::on_advert(s, l4, l4_len);
        }
        return;
    }
    if ty == ipv6::ICMPV6_ECHO_REQUEST && for_us && *l4.add(1) == 0 {
        // An echo to a workload address follows packet policy, as the
        // IPv4 one does.
        if let Some(slot) = v6t::slot_of_v6(s, &h.dst) {
            if slot_is_owned(s, slot)
                && !policy_allows(
                    s,
                    v6t::V6T_PEER_NET,
                    local_ip_for_slot(s, slot),
                    POLICY_PROTO_ICMP,
                    0,
                )
            {
                return;
            }
        }
        send_echo_reply6(s, h, l4, l4_len);
    }
}

/// Whether the neighbour discovery options from `at` to `len` are well
/// formed: none of length zero (RFC 4861 §7.1.1), none past the message.
unsafe fn nd_options_valid(l4: *const u8, len: usize, at: usize) -> bool {
    let mut off = at;
    while off < len {
        if off + 2 > len {
            return false;
        }
        let units = *l4.add(off + 1) as usize;
        if units == 0 || off + units * 8 > len {
            return false;
        }
        off += units * 8;
    }
    true
}

/// Write an IPv6 packet around the `payload_len` bytes already at the L4
/// offset of `tx_frame`, checksum its ICMPv6/TCP header and send it to the
/// MAC of the frame being answered.
unsafe fn send_v6_reply(
    s: &mut IpState,
    next_header: u8,
    hop_limit: u8,
    src: &[u8; 16],
    dst: &[u8; 16],
    payload_len: usize,
    csum_at: usize,
) {
    if !s.mac_valid {
        return;
    }
    let l4 = s
        .tx_frame
        .as_mut_ptr()
        .add(eth::ETH_HEADER_LEN + ipv6::IPV6_HEADER_LEN);
    *l4.add(csum_at) = 0;
    *l4.add(csum_at + 1) = 0;
    let c = ipv6::transport_checksum(src, dst, next_header, l4, payload_len);
    *l4.add(csum_at) = (c >> 8) as u8;
    *l4.add(csum_at + 1) = c as u8;
    ipv6::build_ipv6_header(
        s.tx_frame.as_mut_ptr().add(eth::ETH_HEADER_LEN),
        payload_len as u16,
        next_header,
        hop_limit,
        src,
        dst,
    );
    let dst_mac = eth::src_mac(s.rx_frame());
    let mac = s.mac_addr;
    eth::build_eth_header(s.tx_frame.as_mut_ptr(), &dst_mac, &mac, eth::ETHERTYPE_IPV6);
    let total = eth::ETH_HEADER_LEN + ipv6::IPV6_HEADER_LEN + payload_len;
    send_frame(s, s.tx_frame.as_ptr(), total);
}

/// A solicited neighbour advertisement for `target`, with our link-layer
/// address (RFC 4861 §4.4: S and O set, router clear).
unsafe fn send_neighbour_advert(s: &mut IpState, to: &[u8; 16], target: &[u8; 16]) {
    let l4 = s
        .tx_frame
        .as_mut_ptr()
        .add(eth::ETH_HEADER_LEN + ipv6::IPV6_HEADER_LEN);
    let mut b = [0u8; 32];
    b[0] = ipv6::ICMPV6_NA;
    b[4] = 0x60; // solicited, override
    b[8..24].copy_from_slice(target);
    b[24] = 2; // target link-layer address option
    b[25] = 1; // eight bytes
    b[26..32].copy_from_slice(&s.mac_addr);
    core::ptr::copy_nonoverlapping(b.as_ptr(), l4, b.len());
    s.pkt_stats.v6_nd_answered = s.pkt_stats.v6_nd_answered.wrapping_add(1);
    send_v6_reply(s, ipv6::NH_ICMPV6, 255, target, to, b.len(), 2);
}

/// An echo reply carrying the request's identifier, sequence and data.
unsafe fn send_echo_reply6(s: &mut IpState, h: &ipv6::Ipv6Header, l4: *const u8, l4_len: usize) {
    if eth::ETH_HEADER_LEN + ipv6::IPV6_HEADER_LEN + l4_len > MAX_FRAME_SIZE || !echo_allowed(s) {
        return;
    }
    let out = s
        .tx_frame
        .as_mut_ptr()
        .add(eth::ETH_HEADER_LEN + ipv6::IPV6_HEADER_LEN);
    core::ptr::copy_nonoverlapping(l4, out, l4_len);
    *out = ipv6::ICMPV6_ECHO_REPLY;
    let (src, dst) = (h.dst, h.src);
    send_v6_reply(s, ipv6::NH_ICMPV6, 64, &src, &dst, l4_len, 2);
}

/// Parse and checksum an IPv6 packet's transport header once, at the seam.
unsafe fn seam_l4_facts6(
    s: &mut IpState,
    h: &ipv6::Ipv6Header,
    l4: *const u8,
    l4_len: usize,
) -> L4Facts {
    let mut f = L4Facts {
        src_port: 0,
        dst_port: 0,
        csum_ok: false,
        refused: true,
    };
    match h.next_header {
        ipv6::NH_TCP => {
            let Some(t) = tcp::parse_tcp(l4, l4_len) else {
                return f;
            };
            if !ipv6::verify_transport(&h.src, &h.dst, ipv6::NH_TCP, l4, l4_len) {
                s.drops.cksum_tcp = s.drops.cksum_tcp.wrapping_add(1);
                return f;
            }
            f.src_port = t.src_port;
            f.dst_port = t.dst_port;
        }
        ipv6::NH_UDP => {
            let Some(u) = udp::parse_udp(l4, l4_len) else {
                return f;
            };
            if u.length as usize != l4_len {
                s.drops.udp_len = s.drops.udp_len.wrapping_add(1);
                return f;
            }
            // RFC 8200 §8.1: a zero UDP checksum is not permitted over IPv6.
            if udp::checksum_field(l4) == 0
                || !ipv6::verify_transport(&h.src, &h.dst, ipv6::NH_UDP, l4, l4_len)
            {
                s.drops.cksum_udp = s.drops.cksum_udp.wrapping_add(1);
                return f;
            }
            f.src_port = u.src_port;
            f.dst_port = u.dst_port;
        }
        _ => return f,
    }
    f.csum_ok = true;
    f.refused = false;
    f
}

/// Describe the IPv6 packet in `rx_frame` to the director and hold it.
unsafe fn seam_intake6(s: &mut IpState, h: &ipv6::Ipv6Header, l4: *const u8, l4_len: usize) {
    use abi::contracts::net::packet as pkt;

    let facts = seam_l4_facts6(s, h, l4, l4_len);
    if facts.refused {
        s.pkt_stats.v6_refused = s.pkt_stats.v6_refused.wrapping_add(1);
        return;
    }
    let Some(slot) = hold_alloc(s) else {
        s.pkt_stats.hold_refused = s.pkt_stats.hold_refused.wrapping_add(1);
        return;
    };
    let sys = &*s.syscalls;
    let gen = s.pkt_gen;
    let id = hold_id(slot, gen);
    let l3_off = s.rx_l3_off as usize;
    // The frame ends where the IPv6 payload does: trailing link padding is
    // not the packet's.
    let frame_len = l3_off + ipv6::IPV6_HEADER_LEN + l4_len;
    let l4_off = l3_off + ipv6::IPV6_HEADER_LEN;
    let ts_us = dev_micros(sys);

    let mut rec = [0u8; pkt::DECIDE6_LEN];
    rec[0..4].copy_from_slice(&id.to_le_bytes());
    rec[4] = pkt::AF_INET6;
    rec[5] = h.next_header;
    rec[6..22].copy_from_slice(&h.src);
    rec[22..38].copy_from_slice(&h.dst);
    rec[38..40].copy_from_slice(&facts.src_port.to_le_bytes());
    rec[40..42].copy_from_slice(&facts.dst_port.to_le_bytes());
    rec[42] = 0; // iface
    rec[43] = 0; // rx_queue
    rec[44] = pkt::RX_FLAG_HAS_TIMESTAMP | pkt::RX_FLAG_CSUM_OK;
    rec[45] = 0; // frag: extension headers never reach the seam
    rec[46..54].copy_from_slice(&ts_us.to_le_bytes());
    rec[54..56].copy_from_slice(&(frame_len as u16).to_le_bytes());
    rec[56..58].copy_from_slice(&(l4_off as u16).to_le_bytes());

    let now_ms = dev_millis(sys);
    let hold_ms = s.pkt_hold_ms;
    let hp = &mut *s.pkt_hold.add(slot);
    hp.in_use = 1;
    hp.af = 6;
    hp.local_slot = 0;
    hp.gen = gen;
    hp.len = frame_len as u16;
    hp.l3_off = l3_off as u16;
    hp.deadline_ms = (now_ms as u32).wrapping_add(u32::from(hold_ms));
    hp.pending_fwd[0] = 0xFF;
    hp.desc_owed = 0;
    core::ptr::copy_nonoverlapping(s.rx_frame(), hp.frame.as_mut_ptr(), frame_len);
    hold_bump_gen(s);
    s.pkt_held += 1;
    s.pkt_stats.decided = s.pkt_stats.decided.wrapping_add(1);
    s.pkt_stats.v6_decided = s.pkt_stats.v6_decided.wrapping_add(1);
    describe_held(s, slot, pkt::MSG_PKT_DECIDE6, &rec);
}

/// REJECT for a held IPv6 packet: a TCP RST (RFC 9293 §3.10.7.1, as for
/// IPv4), or ICMPv6 port unreachable quoting as much of the packet as keeps
/// the error within the minimum MTU (RFC 4443 §3.1).
unsafe fn reject_held6(s: &mut IpState, slot: usize, response: u8) {
    use abi::contracts::net::packet as pkt;
    let (len, l3_off) = {
        let hp = &*s.pkt_hold.add(slot);
        core::ptr::copy_nonoverlapping(hp.frame.as_ptr(), s.rx_frame_mut(), hp.len as usize);
        (hp.len as usize, hp.l3_off as usize)
    };
    let l3 = s.rx_frame().add(l3_off);
    let Some(h) = ipv6::parse_ipv6(l3, len - l3_off) else {
        return;
    };
    let l4 = l3.add(ipv6::IPV6_HEADER_LEN);
    match response {
        pkt::reject::TCP_RST if h.next_header == ipv6::NH_TCP => {
            let Some(t) = tcp::parse_tcp(l4, h.payload_len) else {
                return;
            };
            if t.flags & tcp::RST != 0 {
                return;
            }
            let (seq, ack, flags) = if (t.flags & tcp::ACK) != 0 {
                (t.ack_num, 0u32, tcp::RST)
            } else {
                let ack = t.seq_num.wrapping_add(tcp::seg_len(t.flags, t.payload_len));
                (0u32, ack, tcp::RST | tcp::ACK)
            };
            let out = s
                .tx_frame
                .as_mut_ptr()
                .add(eth::ETH_HEADER_LEN + ipv6::IPV6_HEADER_LEN);
            tcp::build_tcp_header(out, t.dst_port, t.src_port, seq, ack, flags, 0);
            let (src, dst) = (h.dst, h.src);
            send_v6_reply(s, ipv6::NH_TCP, 64, &src, &dst, tcp::TCP_HEADER_LEN, 16);
        }
        pkt::reject::ICMP_UNREACHABLE => {
            let whole = ipv6::IPV6_HEADER_LEN + h.payload_len;
            let quoted = whole.min(ipv6::MIN_MTU - ipv6::IPV6_HEADER_LEN - 8);
            let out = s
                .tx_frame
                .as_mut_ptr()
                .add(eth::ETH_HEADER_LEN + ipv6::IPV6_HEADER_LEN);
            *out = ipv6::ICMPV6_UNREACHABLE;
            *out.add(1) = ipv6::ICMPV6_UNREACH_PORT;
            let mut k = 2;
            while k < 8 {
                *out.add(k) = 0;
                k += 1;
            }
            core::ptr::copy_nonoverlapping(l3, out.add(8), quoted);
            let (src, dst) = (h.dst, h.src);
            send_v6_reply(s, ipv6::NH_ICMPV6, 64, &src, &dst, 8 + quoted, 2);
        }
        _ => {}
    }
}

/// Process ICMP packet (echo request → reply).
unsafe fn process_icmp(
    s: &mut IpState,
    ip_hdr: &ipv4::Ipv4Header,
    data: *const u8,
    len: usize,
    reply_src: u32,
) {
    if !s.mac_valid || s.local_ip == 0 {
        return;
    }

    // The reply is a copy of the request, so the request's length bounds the
    // write into `tx_frame`. Refuse before `handle_icmp` copies.
    if len > MAX_ICMP_TX_LEN {
        return;
    }

    // Verify the ICMP checksum before generating any reply. An echo reply is
    // an amplification surface: a corrupt request must not produce a frame.
    if ipv4::checksum(data, len) != 0 {
        s.drops.cksum_icmp = s.drops.cksum_icmp.wrapping_add(1);
        return;
    }

    // An echo to a broadcast address is not answered (RFC 1122 §3.2.2.6):
    // one request would draw a reply from every host on the segment.
    if is_broadcast_dst(ip_hdr.dst_ip, s.local_ip, s.netmask) {
        s.drops.icmp_broadcast = s.drops.icmp_broadcast.wrapping_add(1);
        return;
    }

    // An echo to a workload address follows packet policy, as any packet
    // forwarded to the workload would.
    if local_slot_for_dst(s, ip_hdr.dst_ip).is_some_and(|slot| slot_is_owned(s, slot))
        && !policy_allows(s, ip_hdr.src_ip, ip_hdr.dst_ip, POLICY_PROTO_ICMP, 0)
    {
        return;
    }
    if *data == icmp::ICMP_ECHO_REQUEST && !echo_allowed(s) {
        return;
    }

    // Build reply in tx_frame (after eth + ip headers)
    let icmp_dst = s
        .tx_frame
        .as_mut_ptr()
        .add(eth::ETH_HEADER_LEN + ipv4::IPV4_HEADER_LEN);
    let reply_len = icmp::handle_icmp(data, len, icmp_dst);
    if reply_len == 0 {
        return;
    }

    // Resolve destination MAC (use source of incoming frame)
    let src_mac = eth::src_mac(s.rx_frame());

    // Build IPv4 header
    let ip_total = (ipv4::IPV4_HEADER_LEN + reply_len) as u16;
    let ip_start = s.tx_frame.as_mut_ptr().add(eth::ETH_HEADER_LEN);
    s.ip_id = s.ip_id.wrapping_add(1);
    ipv4::build_ipv4_header(
        ip_start,
        ip_total,
        ipv4::PROTO_ICMP,
        reply_src,
        ip_hdr.src_ip,
        s.ip_id,
    );

    // Build ethernet header
    eth::build_eth_header(
        s.tx_frame.as_mut_ptr(),
        &src_mac,
        &s.mac_addr,
        eth::ETHERTYPE_IPV4,
    );

    let total_len = eth::ETH_HEADER_LEN + ip_total as usize;
    send_frame(s, s.tx_frame.as_ptr(), total_len);
}

/// Process incoming UDP packet.
unsafe fn process_udp_packet(
    s: &mut IpState,
    ip_hdr: &ipv4::Ipv4Header,
    data: *const u8,
    len: usize,
    local_slot: u16,
) {
    let udp_hdr = match udp::parse_udp(data, len) {
        Some(h) => h,
        None => return,
    };

    // The datagram must fill the (non-fragmented) IPv4 payload exactly. A
    // shorter UDP length would leave trailing bytes whose meaning is decided
    // by whichever layer looks next; no padding profile is supported.
    if udp_hdr.length as usize != len {
        s.drops.udp_len = s.drops.udp_len.wrapping_add(1);
        return;
    }

    // Verify the checksum before demultiplex or any state lookup. For IPv4
    // UDP a zero checksum means "not supplied" (RFC 768) and is accepted;
    // every nonzero value is verified, including the 0xffff a transmitter
    // sends in place of a computed zero.
    if udp::checksum_field(data) != 0
        && !ipv4::verify_transport_checksum(
            ip_hdr.src_ip,
            ip_hdr.dst_ip,
            ipv4::PROTO_UDP,
            data,
            len,
        )
    {
        s.drops.cksum_udp = s.drops.cksum_udp.wrapping_add(1);
        return;
    }

    // A DHCP reply is for the client, and only while it has an exchange
    // open: a static stack, or an idle client, expects none, and a reply
    // then is a datagram like any other.
    if udp_hdr.dst_port == dhcp::DHCP_CLIENT_PORT
        && udp_hdr.src_port == dhcp::DHCP_SERVER_PORT
        && s.use_dhcp != 0
        && s.dhcp.state != dhcp::DhcpState::Idle
    {
        let dhcp_data = data.add(udp_hdr.payload_offset);
        process_dhcp_reply(s, dhcp_data, udp_hdr.payload_len);
        return;
    }

    let a = DgAddr {
        src_ip: ip_hdr.src_ip,
        src_port: udp_hdr.src_port,
        dst_slot: local_slot,
        dst_port: udp_hdr.dst_port,
        wire: true,
    };
    udp_demux(s, &a, data.add(udp_hdr.payload_offset), udp_hdr.payload_len);
}

/// A datagram's addressing on this node: its source, and the local slot
/// and port it is for.
#[derive(Clone, Copy)]
struct DgAddr {
    src_ip: u32,
    src_port: u16,
    dst_slot: u16,
    dst_port: u16,
    /// Arrived from the wire (not from an endpoint on this node).
    wire: bool,
}

/// Deliver a datagram that arrived for local slot `a.dst_slot`, port
/// `a.dst_port`: from the wire, or from an endpoint on this node (the
/// same-node path, which never touches the wire).
///
/// The stub resolver's answers arrive on the port it holds and are claimed
/// ahead of the endpoint walk: no consumer can bind that port, so nothing
/// behind it could want them. Everything else goes to the matching datagram
/// endpoint with its source (`MSG_DG_RX_FROM`). Which endpoint serves which
/// address is [`bind_serves`]: an owned workload address is served only by
/// its owner's own endpoint, never by the wildcard.
unsafe fn udp_demux(s: &mut IpState, a: &DgAddr, payload: *const u8, payload_len: usize) {
    let DgAddr {
        src_ip,
        src_port,
        dst_slot,
        dst_port,
        wire: _,
    } = *a;
    if s.resolver_port != 0 && dst_port == s.resolver_port {
        resolver_rx(s, a, payload, payload_len);
        return;
    }
    // A workload endpoint's egress port, on the node's address: delivered
    // only for a live flow the endpoint itself made, and dropped otherwise —
    // the endpoint is not exposed on the node's address.
    if dst_slot == 0 {
        if let Some(ep) = egress_endpoint(s, dst_port) {
            match flows::find(s, ep as u8, src_ip, src_port, true) {
                Some(fi) => {
                    flows::touch(s, fi, true);
                    let f = *flows::get(s, fi);
                    dg_send_rx_from_v4(s, ep as u8, f.dst_ip, f.dst_port, payload, payload_len);
                }
                None => {
                    s.egress_unsolicited = s.egress_unsolicited.wrapping_add(1);
                }
            }
            return;
        }
    }
    let mut i = 0;
    while i < MAX_DG_ENDPOINTS {
        if s.dg_local_port[i] != dst_port {
            i += 1;
            continue;
        }
        let conn = &*s.tcp_conns.ptr(i);
        if bind_serves(s, conn.local_slot, conn.owner_tag, dst_slot) {
            let (mut from_ip, mut from_port) = (src_ip, src_port);
            let lane = conn.lane;
            // A reply on one of the endpoint's own flows: shown from the
            // address the endpoint sent to (a service address, for a
            // translated flow), and passed as connection tracking passes an
            // established flow's.
            if let Some(fi) = flows::find(s, i as u8, src_ip, src_port, true) {
                flows::touch(s, fi, true);
                let f = *flows::get(s, fi);
                from_ip = f.dst_ip;
                from_port = f.dst_port;
            } else if lane_is_workload(s, lane) && a.wire && !dg_inbound_admitted(s, i, a) {
                return;
            }
            dg_send_rx_from_v4(s, i as u8, from_ip, from_port, payload, payload_len);
            return;
        }
        i += 1;
    }
}

/// Whether a datagram that is on no flow of workload endpoint `ep` may reach
/// it (packet policy, judged per packet; `policy.rs`).
///
/// A packet the policy passes, to an endpoint the tables judge at all, opens
/// an inbound flow, so the endpoint's answer passes as the reply it is.
unsafe fn dg_inbound_admitted(s: &mut IpState, ep: usize, a: &DgAddr) -> bool {
    if s.pol_n == 0 {
        return true;
    }
    let dst = local_ip_for_slot(s, a.dst_slot);
    if !policy_allows(s, a.src_ip, dst, POLICY_PROTO_UDP, a.dst_port) {
        return false;
    }
    if policy::active(s) {
        let lane = (*s.tcp_conns.ptr(ep)).lane;
        let _ = flows::make(
            s,
            flows::DgFlow {
                ep: ep as u8,
                lane,
                flags: flows::F_ALLOW,
                dst_ip: a.src_ip,
                dst_port: a.src_port,
                peer_ip: a.src_ip,
                peer_port: a.src_port,
                verdict_gen: s.filter_epoch,
                ..flows::DgFlow::EMPTY
            },
        );
    }
    true
}

/// Process incoming TCP segment.
unsafe fn process_tcp_segment(
    s: &mut IpState,
    ip_hdr: &ipv4::Ipv4Header,
    data: *const u8,
    len: usize,
    local_slot: u16,
    checksum_verified: bool,
) {
    let tcp_hdr = match tcp::parse_tcp(data, len) {
        Some(h) => h,
        None => return,
    };

    // A segment to a broadcast destination is for no connection, and a
    // SYN-ACK to it would be a reflection to whatever source it forged
    // (RFC 1122 §4.2.3.10): discarded unanswered. A multicast destination
    // never reaches here: `process_ipv4` admits only our own addresses and
    // the broadcasts.
    if is_broadcast_dst(ip_hdr.dst_ip, s.local_ip, s.netmask) {
        s.drops.tcp_broadcast = s.drops.tcp_broadcast.wrapping_add(1);
        return;
    }

    // Verify the pseudo-header checksum before demultiplex or state lookup,
    // unless the caller verified it over the pseudo-header the segment
    // arrived under. Every branch below this point can change connection
    // state or emit a frame, so a corrupt segment must not reach any of them.
    if !checksum_verified
        && !ipv4::verify_transport_checksum(
            ip_hdr.src_ip,
            ip_hdr.dst_ip,
            ipv4::PROTO_TCP,
            data,
            len,
        )
    {
        s.drops.cksum_tcp = s.drops.cksum_tcp.wrapping_add(1);
        return;
    }

    // Find matching connection. The local-address slot is the fourth axis:
    // the same 4-tuple reached at two local addresses is two distinct
    // conns.
    let conn_idx = find_conn_indexed(
        s,
        ip_hdr.src_ip,
        tcp_hdr.src_port,
        tcp_hdr.dst_port,
        local_slot,
    );

    let conn_idx = match conn_idx {
        Some(i) => i,
        None => {
            // No established connection — accept SYN on a listening socket.
            // Allocate a fresh slot for the accepted connection (BSD-accept
            // semantics): the listener stays in Listen state so it can
            // serve the next SYN. Only accept once the interface is
            // configured; otherwise we'd consume a slot but couldn't send
            // SYN-ACK.
            if (tcp_hdr.flags & tcp::SYN) != 0
                && (tcp_hdr.flags & tcp::ACK) == 0
                && can_reach(s, ip_hdr.src_ip)
            {
                let dst_owned = slot_is_owned(s, local_slot);
                // A stream to a workload address is judged at its SYN, as
                // the host's forward hook judges one; established segments
                // never reach the evaluator. Dropped silently, as it drops.
                if dst_owned
                    && !policy_allows(
                        s,
                        ip_hdr.src_ip,
                        ip_hdr.dst_ip,
                        POLICY_PROTO_TCP,
                        tcp_hdr.dst_port,
                    )
                {
                    return;
                }
                if let Some(li) = find_listener_indexed(s, tcp_hdr.dst_port, local_slot) {
                    // A connection cannot be opened without an ISN secret:
                    // a predictable ISS is an off-path injection surface, so
                    // the SYN is dropped and the client retransmits.
                    if !ensure_isn_secret(s) {
                        return;
                    }
                    // Half-open pressure decides whether this SYN costs a
                    // slot. The gauge is maintained at every enter and
                    // leave (`conn_index_insert`, `conn_leave_half_open`,
                    // `conn_reset`), so it is current here. A SYN that
                    // finds no backed slot free is answered from a cookie
                    // too: the table grows — or, at its ceiling, borrows
                    // the datagram window, or refuses — for the handshake
                    // it completes, never for the claim.
                    let slot = if s.tcp_half_open < syn_cookie_watermark(s) {
                        alloc_slot(s, false)
                    } else {
                        None
                    };
                    let Some(idx) = slot else {
                        let listener_port = (*s.tcp_conns.ptr(li)).local_port;
                        let local_src = local_ip_for_slot(s, local_slot);
                        if !tcp::cookie_mode_admissible(&tcp_hdr) {
                            // A cookie carries no option state, so a SYN that
                            // negotiates one cannot be answered from it.
                            // Refuse to engage: drop, and the client
                            // retransmits into whatever capacity frees up.
                            s.tcp_syn_option_refused = s.tcp_syn_option_refused.wrapping_add(1);
                            return;
                        }
                        let epoch = cookie_epoch(s);
                        let cookie = compute_syn_cookie(
                            s,
                            local_src,
                            listener_port,
                            ip_hdr.src_ip,
                            tcp_hdr.src_port,
                            epoch,
                        );
                        send_syn_ack_cookie(
                            s,
                            ip_hdr.src_ip,
                            tcp_hdr.src_port,
                            listener_port,
                            local_src,
                            cookie,
                            tcp_hdr.seq_num.wrapping_add(1),
                        );
                        s.tcp_syn_cookie_sent = s.tcp_syn_cookie_sent.wrapping_add(1);
                        s.cookie_minted = true;
                        s.cookie_epoch_last = epoch;
                        return;
                    };
                    let listener_port = (*s.tcp_conns.ptr(li)).local_port;
                    let iss = compute_iss(
                        s,
                        local_ip_for_slot(s, local_slot),
                        listener_port,
                        ip_hdr.src_ip,
                        tcp_hdr.src_port,
                    );
                    let (lane, owner, flags) = {
                        let l = &*s.tcp_conns.ptr(li);
                        (l.lane, l.owner_tag, l.flags)
                    };
                    let conn = &mut *s.tcp_conns.ptr_mut(idx);
                    *conn = tcp::TcpConn::new();
                    conn.local_port = listener_port;
                    // An accepted connection belongs to its listener's lane
                    // and owner, and carries its grant.
                    conn.lane = lane;
                    conn.owner_tag = owner;
                    conn.flags = flags;
                    // Latch the local address this SYN arrived at so replies
                    // source from it and the demux axis distinguishes it.
                    conn.local_slot = local_slot;
                    conn.remote_ip = ip_hdr.src_ip;
                    conn.remote_port = tcp_hdr.src_port;
                    conn.iss = iss;
                    conn.snd_nxt = iss;
                    conn.snd_una = iss;
                    conn.rcv_nxt = tcp_hdr.seq_num.wrapping_add(1);
                    conn.snd_wnd = tcp_hdr.window;
                    // The SYN's MSS bounds what is sent, and the SYN-ACK
                    // advertises no more (`tcp::syn_ack_mss`).
                    conn.peer_mss = tcp::peer_mss(data, &tcp_hdr);
                    conn.rcv_wnd = tcp::INITIAL_RCV_WND;
                    conn.cwnd = tcp::INITIAL_CWND;
                    conn.ssthresh = 0xFFFF;
                    conn.rto = tcp::RTO_INITIAL;
                    conn.retransmit_timer = 0;
                    conn.state = tcp::TcpState::SynReceived;
                    conn_index_insert(s, idx);
                    send_tcp_control(s, idx, tcp::SYN | tcp::ACK, false);
                    return;
                }
            }
            // A bare ACK matching no connection may be the third segment of a
            // handshake answered from cookie mode, for which no state was
            // kept. Anything else — and any cookie that fails — falls through
            // to the RST below unchanged.
            match try_cookie_accept(s, ip_hdr, &tcp_hdr, local_slot) {
                CookieAccept::Installed(idx) => idx,
                CookieAccept::Absorbed => return,
                CookieAccept::NotACookie => {
                    // No listener either — send RST if not RST, sourced from
                    // the exact local address the segment targeted; unless
                    // the flow is arriving here as a shadow or was retired
                    // from here, when it is dropped silently.
                    let rst_src = local_ip_for_slot(s, local_slot);
                    if reset_latched_for(
                        s,
                        ip_hdr.src_ip,
                        tcp_hdr.src_port,
                        tcp_hdr.dst_port,
                        local_slot,
                    ) {
                        return;
                    }
                    if (tcp_hdr.flags & tcp::RST) == 0
                        && continuity::suppresses_reset(
                            s,
                            rst_src,
                            ip_hdr.src_ip,
                            tcp_hdr.dst_port,
                            tcp_hdr.src_port,
                        )
                    {
                        return;
                    }
                    if (tcp_hdr.flags & tcp::RST) == 0 && can_reach(s, ip_hdr.src_ip) {
                        send_tcp_rst(
                            s,
                            ip_hdr.src_ip,
                            tcp_hdr.src_port,
                            tcp_hdr.dst_port,
                            &tcp_hdr,
                            rst_src,
                        );
                    }
                    return;
                }
            }
        }
    };

    let (state_before, rcv_before) = {
        let c = &*s.tcp_conns.ptr(conn_idx);
        (c.state, c.rcv_nxt)
    };
    let mut acked_new = false;

    // One admissibility decision, ahead of every state branch.
    let ack_usable = match admit_tcp_segment(s, conn_idx, &tcp_hdr) {
        Admission::Admit { ack_usable } => ack_usable,
        Admission::Refused => return,
    };

    // Window updates are taken here, once, for every admitted segment that
    // carries a usable ACK — never from inside a state branch, so no branch
    // can install a window from a segment the gate would have refused. The
    // window before it tells a duplicate acknowledgement from an update.
    let snd_wnd_before = (*s.tcp_conns.ptr(conn_idx)).snd_wnd;
    if ack_usable {
        note_window_update(s, conn_idx, &tcp_hdr);
    }

    // Process TCP state machine using deferred actions to avoid borrow conflicts.
    // First update conn state, then perform sends/notifications.
    const ACTION_NONE: u8 = 0;
    const ACTION_SEND_ACK: u8 = 1;
    const ACTION_COMPLETE_CONNECT: u8 = 2;
    const ACTION_COMPLETE_REFUSED: u8 = 3;
    const ACTION_SET_CLOSED: u8 = 4;
    const ACTION_SET_CLOSING: u8 = 5;
    const ACTION_RX_DATA: u8 = 6;
    const ACTION_COMPLETE_ACCEPT: u8 = 7;
    const ACTION_FREE_SLOT: u8 = 8;
    const ACTION_RETRANSMIT_SYNACK: u8 = 9;
    const ACTION_RX_DATA_FIN: u8 = 10;

    let mut action: u8 = ACTION_NONE;
    // How a connection this segment closes ended (`continuity::END_*`).
    let mut ended = continuity::END_CLOSED;
    let mut rx_payload_offset: usize = 0;
    let mut rx_payload_len: usize = 0;
    let mut reorder_pending: bool = false;
    let mut reorder_seq: u32 = 0;
    let mut reorder_offset: usize = 0;
    let mut reorder_len: usize = 0;
    let mut net_send_fast_retransmit: bool = false;
    let mut net_send_fast_retransmit_conn: u16 = 0;
    let mut net_send_fast_retransmit_seq: u32 = 0;

    {
        let conn = &mut (*s.tcp_conns.ptr_mut(conn_idx));

        // An RST the gate admitted (RFC 5961: at the receive position) ends
        // the connection in every synchronised state (RFC 9293 §3.10.7.4);
        // the handshake states keep their own rules below.
        let rst = (tcp_hdr.flags & tcp::RST) != 0;
        if rst
            && matches!(
                conn.state,
                tcp::TcpState::Established
                    | tcp::TcpState::CloseWait
                    | tcp::TcpState::FinWait1
                    | tcp::TcpState::FinWait2
                    | tcp::TcpState::Closing
                    | tcp::TcpState::LastAck
                    | tcp::TcpState::TimeWait
            )
        {
            conn.state = tcp::TcpState::Closed;
            action = ACTION_SET_CLOSED;
            ended = continuity::END_RESET_IN;
        }

        match conn.state {
            tcp::TcpState::SynSent => {
                // RFC 9293 §3.10.7.3. `SEG.ACK` must acknowledge exactly our
                // SYN — `ISS < SEG.ACK <= SND.NXT` collapses to `== SND.NXT`
                // here because nothing else has been sent yet. An RST is
                // acceptable ONLY when it carries such an ACK: without that
                // test any host able to guess the four-tuple can refuse the
                // connection, which is the whole point of the check.
                let acks_our_syn =
                    (tcp_hdr.flags & tcp::ACK) != 0 && tcp_hdr.ack_num == conn.snd_nxt;
                if (tcp_hdr.flags & tcp::RST) != 0 {
                    if acks_our_syn {
                        conn.state = tcp::TcpState::Closed;
                        action = ACTION_COMPLETE_REFUSED;
                    } else {
                        s.drops.tcp_ack_invalid = s.drops.tcp_ack_invalid.wrapping_add(1);
                    }
                } else if (tcp_hdr.flags & (tcp::SYN | tcp::ACK)) == (tcp::SYN | tcp::ACK)
                    && acks_our_syn
                {
                    conn.rcv_nxt = tcp_hdr.seq_num.wrapping_add(1);
                    conn.snd_una = tcp_hdr.ack_num;
                    conn.peer_mss = tcp::peer_mss(data, &tcp_hdr);
                    tcp::apply_window_update(
                        conn,
                        tcp_hdr.seq_num,
                        tcp_hdr.ack_num,
                        tcp_hdr.window,
                    );
                    conn.state = tcp::TcpState::Established;
                    conn.retransmit_timer = 0;
                    action = ACTION_COMPLETE_CONNECT;
                }
            }
            tcp::TcpState::Established
            | tcp::TcpState::CloseWait
            | tcp::TcpState::FinWait1
            | tcp::TcpState::FinWait2 => {
                // Acknowledgements are taken alike wherever bytes of ours
                // may be in flight (RFC 9293 §3.10.7.4): after the peer's
                // FIN our half still sends, and after our own FIN the data
                // before it is still owed an acknowledgement.
                let st = conn.state;
                if ack_usable {
                    let prev_una = conn.snd_una;
                    if seq_between(conn.snd_una, tcp_hdr.ack_num, conn.snd_nxt.wrapping_add(1)) {
                        conn.snd_una = tcp_hdr.ack_num;
                    }
                    if conn.snd_una != prev_una {
                        // New data acknowledged.
                        acked_new = true;
                        conn.retries = 0;
                        tcp::on_new_ack(conn);
                        tcp::rtt_ack(conn, tcp_hdr.ack_num, dev_millis(&*s.syscalls) as u32);
                        if tcp::partial_ack(conn) {
                            // Recovery is not over: the next hole is
                            // resent now rather than at another RTO.
                            net_send_fast_retransmit = true;
                            net_send_fast_retransmit_conn = conn_idx as u16;
                            net_send_fast_retransmit_seq = conn.snd_una;
                        }
                    } else if tcp::is_dup_ack(
                        conn,
                        tcp_hdr.flags,
                        tcp_hdr.ack_num,
                        tcp_hdr.window,
                        snd_wnd_before,
                        tcp_hdr.payload_len,
                    ) {
                        if tcp::on_dup_ack(conn) {
                            // Fast retransmit trigger (`retransmit`).
                            net_send_fast_retransmit = true;
                            net_send_fast_retransmit_conn = conn_idx as u16;
                            net_send_fast_retransmit_seq = conn.snd_una;
                        }
                    } else if conn.snd_una == conn.snd_nxt {
                        // Nothing in flight: a keepalive probe's answer, or
                        // a window update. The peer is there.
                        conn.retries = 0;
                    }
                    if snd_wnd_before == 0 && conn.snd_wnd != 0 {
                        // The window the probes were asking after reopened.
                        conn.retries = 0;
                    }
                }
                if st == tcp::TcpState::FinWait1 && ack_usable && tcp_hdr.ack_num == conn.snd_nxt {
                    // Our FIN has been acknowledged; the peer's half is
                    // still open.
                    conn.state = tcp::TcpState::FinWait2;
                    conn.idle_timer = 0;
                }
                match st {
                    tcp::TcpState::Established
                    | tcp::TcpState::FinWait1
                    | tcp::TcpState::FinWait2 => {
                        // Segment text is taken alike while the peer's half
                        // is open (RFC 9293 §3.10.7.4: FIN-WAIT-1 and
                        // FIN-WAIT-2 process it as ESTABLISHED does). Our
                        // close ended only our sending; what the peer still
                        // sends is the consumer's to read, and the FIN
                        // behind it reaches RCV.NXT once that is delivered.
                        // Bytes of this segment already delivered: a
                        // retransmit that straddles RCV.NXT (sent before a
                        // zero window, say) carries them ahead of the new
                        // data. RFC 9293 §3.10.7.4 trims and processes the
                        // rest; dropping the whole segment instead stalls
                        // the stream until the peer's RTO resends exactly
                        // from RCV.NXT.
                        let already = conn.rcv_nxt.wrapping_sub(tcp_hdr.seq_num);
                        let straddles = tcp_hdr.payload_len > 0
                            && (already as i32) > 0
                            && already < tcp_hdr.payload_len as u32;
                        if tcp_hdr.payload_len > 0 && tcp_hdr.seq_num == conn.rcv_nxt {
                            rx_payload_offset = tcp_hdr.payload_offset;
                            rx_payload_len = tcp_hdr.payload_len;
                            action = ACTION_RX_DATA;
                        } else if straddles {
                            rx_payload_offset = tcp_hdr.payload_offset + already as usize;
                            rx_payload_len = tcp_hdr.payload_len - already as usize;
                            s.drops.tcp_overlap_trimmed =
                                s.drops.tcp_overlap_trimmed.wrapping_add(1);
                            action = ACTION_RX_DATA;
                        } else if tcp_hdr.payload_len > 0
                            && seq_between(
                                conn.rcv_nxt,
                                tcp_hdr.seq_num,
                                conn.rcv_nxt.wrapping_add(conn.rcv_wnd as u32),
                            )
                        {
                            // Out-of-order segment within the receive
                            // window — buffer for reassembly and send a
                            // duplicate ACK.
                            reorder_pending = true;
                            reorder_seq = tcp_hdr.seq_num;
                            reorder_offset = tcp_hdr.payload_offset;
                            reorder_len = tcp_hdr.payload_len;
                            action = ACTION_SEND_ACK; // duplicate ACK
                        }
                        if (tcp_hdr.flags & tcp::FIN) != 0 {
                            if action == ACTION_RX_DATA {
                                // Data + FIN: defer the FIN bookkeeping to
                                // the handler so it only commits if the
                                // payload was delivered. Advancing up-front
                                // would strand the segment if delivery is
                                // backpressure-rejected — CloseWait doesn't
                                // re-process data.
                                action = ACTION_RX_DATA_FIN;
                            } else if tcp_hdr.seq_num.wrapping_add(tcp_hdr.payload_len as u32)
                                == conn.rcv_nxt
                            {
                                // The FIN sits exactly at our receive
                                // position (a pure FIN at rcv_nxt, or a
                                // retransmitted tail whose payload we have
                                // already delivered): honour it.
                                conn.rcv_nxt = conn.rcv_nxt.wrapping_add(1);
                                tcp::peer_fin(conn);
                                // The consumer learns of the peer's FIN
                                // while it has not closed itself; after our
                                // own FIN the acknowledgement is all.
                                action = if conn.state == tcp::TcpState::CloseWait {
                                    ACTION_SET_CLOSING
                                } else {
                                    ACTION_SEND_ACK
                                };
                            }
                            // Any other FIN is ahead of undelivered bytes
                            // (out-of-order under loss, or a burst racing
                            // the consumer): IGNORE it — honouring it here
                            // would close the connection and abandon every
                            // byte the consumer has not yet received. The
                            // peer retransmits the gap and the FIN until
                            // the stream completes.
                        }
                    }
                    tcp::TcpState::CloseWait => {
                        // The peer has finished sending: segment text after
                        // its FIN is ignored (RFC 9293 §3.10.7.4), and its
                        // acknowledgements were taken above.
                    }
                    _ => {}
                }
            }
            tcp::TcpState::Closing => {
                // Both FINs are exchanged; only the acknowledgement of ours
                // is outstanding. Nothing else advances this state.
                if ack_usable && tcp_hdr.ack_num == conn.snd_nxt {
                    acked_new = conn.snd_una != tcp_hdr.ack_num;
                    conn.snd_una = tcp_hdr.ack_num;
                    conn.state = tcp::TcpState::TimeWait;
                    conn.timewait_timer = 0;
                }
            }
            tcp::TcpState::LastAck => {
                // Only the acknowledgement of our own FIN closes this
                // state: a stale ACK of earlier data must not tear the
                // slot down while the FIN is still in flight.
                if ack_usable && tcp_hdr.ack_num == conn.snd_nxt {
                    conn.snd_una = tcp_hdr.ack_num;
                    conn.state = tcp::TcpState::Closed;
                    action = ACTION_SET_CLOSED;
                }
            }
            tcp::TcpState::TimeWait => {
                // A retransmitted FIN at the receive position is re-ACKed and
                // restarts the quiet period, which is what TIME-WAIT exists
                // to provide. The gate has already established that the
                // segment belongs to this conversation.
                if (tcp_hdr.flags & tcp::FIN) != 0
                    && tcp_hdr.seq_num.wrapping_add(tcp_hdr.payload_len as u32)
                        == conn.rcv_nxt.wrapping_sub(1)
                {
                    conn.timewait_timer = 0;
                    action = ACTION_SEND_ACK;
                }
            }
            tcp::TcpState::SynReceived => {
                if (tcp_hdr.flags & tcp::RST) != 0 {
                    // Connection refused — free the slot. The listener
                    // is on a separate slot and stays put.
                    action = ACTION_FREE_SLOT;
                } else if (tcp_hdr.flags & tcp::SYN) != 0 && (tcp_hdr.flags & tcp::ACK) == 0 {
                    // Duplicate SYN — our prior SYN-ACK didn't reach
                    // the peer. Retransmit; count for the `[ip] hb`
                    // `dupSYN=N` line.
                    s.tcp_dup_syn_rx = s.tcp_dup_syn_rx.wrapping_add(1);
                    conn.retransmit_timer = 0;
                    action = ACTION_RETRANSMIT_SYNACK;
                } else if ack_usable {
                    // Handshake complete
                    if tcp_hdr.ack_num == conn.snd_nxt {
                        conn.snd_una = tcp_hdr.ack_num;
                        conn_leave_half_open(s, conn_idx);
                        conn.state = tcp::TcpState::Established;
                        conn.retransmit_timer = 0;
                        action = ACTION_COMPLETE_ACCEPT;
                        // Handle piggybacked data (ACK + request in same segment)
                        if tcp_hdr.payload_len > 0 && tcp_hdr.seq_num == conn.rcv_nxt {
                            rx_payload_offset = tcp_hdr.payload_offset;
                            rx_payload_len = tcp_hdr.payload_len;
                        }
                    }
                }
            }
            _ => {}
        }
    } // conn borrow dropped here

    // Execute deferred actions
    match action {
        ACTION_SEND_ACK => {
            send_tcp_control(s, conn_idx, tcp::ACK, false);
        }
        ACTION_COMPLETE_CONNECT => {
            send_tcp_control(s, conn_idx, tcp::ACK, false);
            // Latch the connected-notification for retry if it couldn't be
            // delivered now, so a waiter always learns the connect succeeded.
            if !net_send_connected(s, conn_idx as u16) {
                (*s.tcp_conns.ptr_mut(conn_idx)).pending_close_notify = NOTIFY_CONNECTED;
            }
            let remote_ip = (*s.tcp_conns.ptr(conn_idx)).remote_ip;
            neighbour_pin(s, remote_ip);
        }
        ACTION_COMPLETE_REFUSED => {
            let delivered = net_send_dial_failed(s, conn_idx, answer::REFUSED as i8);
            let conn = &mut *s.tcp_conns.ptr_mut(conn_idx);
            if delivered {
                conn_reset(s, conn_idx);
            } else {
                // Latch the slot until `step_tcp_timers` retries so
                // the consumer learns of the refusal — dropping the
                // event would strand any consumer waiting on the
                // connect outcome.
                conn.state = tcp::TcpState::Closed;
                conn.pending_close_notify = NOTIFY_ERROR_REFUSED;
            }
        }
        ACTION_SET_CLOSED => {
            let remote_ip = (*s.tcp_conns.ptr(conn_idx)).remote_ip;
            // A mirrored connection's provider hears the end first; until it
            // can, the slot stays latched and the sweep asks again.
            if unanswered_dial_fails(s, conn_idx, NOTIFY_ERROR_REFUSED) {
                // Answered as refused; no connection was announced to close.
            } else if continuity::end_reported(s, conn_idx, ended)
                && net_send_closed(s, conn_idx as u16, CLOSED_GONE)
            {
                if remote_ip != 0 {
                    neighbour_unpin(s, remote_ip);
                }
                release_told_gone(s, conn_idx);
            } else {
                // ARP unpin is deferred until the slot actually frees
                // so a retry storm doesn't churn the table.
                let conn = &mut *s.tcp_conns.ptr_mut(conn_idx);
                conn.state = tcp::TcpState::Closed;
                conn.pending_close_notify = NOTIFY_CLOSED;
            }
        }
        ACTION_SET_CLOSING => {
            send_tcp_control(s, conn_idx, tcp::ACK, false);
            if dial_answered(s, conn_idx) {
                let told = net_send_closed(s, conn_idx as u16, CLOSED_PEER_FIN);
                let conn = &mut *s.tcp_conns.ptr_mut(conn_idx);
                conn.pending_close_notify = if told { NOTIFY_NONE } else { NOTIFY_PEER_FIN };
            }
        }
        ACTION_RX_DATA | ACTION_RX_DATA_FIN => {
            let payload = data.add(rx_payload_offset);
            // Channel writes are atomic-FIFO: rejected outright when
            // the consumer is full. We MUST NOT advance rcv_nxt /
            // ACK on a rejection — the peer would treat the data as
            // delivered and stop retransmitting. Closing the window
            // (rcv_wnd = 0) and emitting a duplicate ACK lets the
            // peer's retransmit re-deliver once the consumer drains.
            let delivered = net_send_data(s, conn_idx as u16, payload, rx_payload_len);
            if !delivered {
                let conn = &mut *s.tcp_conns.ptr_mut(conn_idx);
                conn.rcv_wnd = 0;
                send_tcp_control(s, conn_idx, tcp::ACK, false);
                continuity::after_segment(s, conn_idx, state_before, rcv_before, acked_new);
                report_ack(s, conn_idx, false);
                return;
            }
            {
                let conn = &mut *s.tcp_conns.ptr_mut(conn_idx);
                conn.rcv_nxt = conn.rcv_nxt.wrapping_add(rx_payload_len as u32);
                conn.delivered_bytes = conn.delivered_bytes.wrapping_add(rx_payload_len as u32);
                // FIN-WAIT-2 counts its wait for the peer's FIN here, and
                // the peer's data does not extend it.
                if conn.state != tcp::TcpState::FinWait2 {
                    conn.idle_timer = 0;
                }
            }
            // Drain any reorder slots that are now contiguous, after
            // trimming what this segment overlapped. Peek first so a
            // mid-loop channel-full leaves the payload in the slot for
            // the next retry — only consume after a successful
            // `net_send_data`.
            {
                let conn = &mut *s.tcp_conns.ptr_mut(conn_idx);
                let rcv_nxt = conn.rcv_nxt;
                tcp::reorder_purge(conn, rcv_nxt);
            }
            loop {
                let conn = &*s.tcp_conns.ptr(conn_idx);
                let rcv_nxt = conn.rcv_nxt;
                let peeked = tcp::reorder_peek_next(conn, rcv_nxt);
                match peeked {
                    Some((slice, next_seq)) => {
                        let ptr = slice.as_ptr();
                        let len = slice.len();
                        if !net_send_data(s, conn_idx as u16, ptr, len) {
                            break;
                        }
                        let conn2 = &mut *s.tcp_conns.ptr_mut(conn_idx);
                        tcp::reorder_consume_at(conn2, rcv_nxt);
                        conn2.rcv_nxt = next_seq;
                        conn2.delivered_bytes = conn2.delivered_bytes.wrapping_add(len as u32);
                    }
                    None => break,
                }
            }
            // FIN bookkeeping is deferred to here so it only commits
            // if the payload reached the consumer; the state advance
            // happens before the ACK so the ACK carries the correct
            // ack_num.
            let mut tell_peer_fin = false;
            if action == ACTION_RX_DATA_FIN {
                let conn = &mut *s.tcp_conns.ptr_mut(conn_idx);
                conn.rcv_nxt = conn.rcv_nxt.wrapping_add(1);
                tcp::peer_fin(conn);
                // The consumer learns of the peer's FIN while it has not
                // closed itself; after our own FIN the acknowledgement is all.
                tell_peer_fin = conn.state == tcp::TcpState::CloseWait;
            }
            update_rcv_wnd(s, conn_idx);
            send_tcp_control(s, conn_idx, tcp::ACK, false);
            if tell_peer_fin && !net_send_closed(s, conn_idx as u16, CLOSED_PEER_FIN) {
                let conn = &mut *s.tcp_conns.ptr_mut(conn_idx);
                conn.pending_close_notify = NOTIFY_PEER_FIN;
            }
        }
        ACTION_COMPLETE_ACCEPT => {
            // RX pauses on the node's own queue, so the node's consumer
            // always has room here. A workload lane's queue is its own and
            // may not: the accept is announced only with room for
            // MSG_ACCEPTED and its peer report, and a connection that cannot
            // be announced is refused, as by a full accept backlog, rather
            // than left established with nobody told.
            let local_port = (*s.tcp_conns.ptr(conn_idx)).local_port;
            if !net_announce(s, conn_idx as u16, true, local_port) {
                log_info(s, b"[ip] accept refused: lane backlog full");
                let _ = send_tcp_control(s, conn_idx, tcp::RST | tcp::ACK, false);
                conn_reset(s, conn_idx);
                return;
            }
            let remote_ip = (*s.tcp_conns.ptr(conn_idx)).remote_ip;
            neighbour_pin(s, remote_ip);
            // Piggybacked data (e.g. HTTP GET on the third handshake
            // ACK). Same gate as the regular RX_DATA path: don't ACK
            // payload the consumer didn't receive.
            if rx_payload_len > 0 {
                let payload = data.add(rx_payload_offset);
                if net_send_data(s, conn_idx as u16, payload, rx_payload_len) {
                    let conn = &mut *s.tcp_conns.ptr_mut(conn_idx);
                    conn.rcv_nxt = conn.rcv_nxt.wrapping_add(rx_payload_len as u32);
                    conn.delivered_bytes = conn.delivered_bytes.wrapping_add(rx_payload_len as u32);
                    send_tcp_control(s, conn_idx, tcp::ACK, false);
                } else {
                    let conn = &mut *s.tcp_conns.ptr_mut(conn_idx);
                    conn.rcv_wnd = 0;
                    send_tcp_control(s, conn_idx, tcp::ACK, false);
                }
            }
        }
        ACTION_FREE_SLOT => {
            // Reset this slot back to Closed. Used when an accepted
            // conn never completes the handshake (RST in SynReceived
            // or 15s timeout).
            conn_reset(s, conn_idx);
        }
        ACTION_RETRANSMIT_SYNACK => {
            send_tcp_control(s, conn_idx, tcp::SYN | tcp::ACK, true);
        }
        _ => {}
    }

    // Buffer an out-of-order segment if one was flagged.
    if reorder_pending {
        let payload = data.add(reorder_offset);
        let conn = &mut *s.tcp_conns.ptr_mut(conn_idx);
        tcp::reorder_insert(conn, reorder_seq, payload, reorder_len);
    }

    // A mirrored flow reports what this segment changed.
    if (*s.tcp_conns.ptr(conn_idx)).is_active() {
        continuity::after_segment(s, conn_idx, state_before, rcv_before, acked_new);
    }

    // What the peer acknowledged: released from this module's copy, or told
    // to the consumer that retains the bytes.
    report_ack(s, conn_idx, false);

    // An acknowledgement may have opened the window for what is staged, or
    // for the close owed behind it.
    if ack_usable
        && conn_idx < s.tcp_conns.len()
        && (sbuf_staged(s, conn_idx) != 0 || (*s.tcp_conns.ptr(conn_idx)).fin_pending)
    {
        push_enqueue(s, conn_idx);
    }

    // Fast retransmit — send again from `snd_una`.
    if net_send_fast_retransmit {
        retransmit(
            s,
            net_send_fast_retransmit_conn as usize,
            net_send_fast_retransmit_seq,
        );
    }
}

/// Emit a challenge ACK for `conn_idx` if both the global and the per-peer
/// budget allow it (RFC 5961 §7).
///
/// The challenge ACK is the answer to a segment that is plausibly in the
/// conversation but cannot be acted on. Every such segment is cheap for an
/// off-path attacker to forge, so an unlimited response turns the defence
/// into a reflector: the rate limit, not the check, is what keeps the
/// exchange one-sided. A suppressed challenge is counted rather than logged
/// — under a flood the log itself would be the amplifier.
unsafe fn send_challenge_ack(s: &mut IpState, conn_idx: usize) -> bool {
    let peer_budget = (*s.tcp_conns.ptr(conn_idx)).chal_budget;
    if peer_budget == 0 || s.chal_ack_budget == 0 {
        s.drops.tcp_challenge_suppressed = s.drops.tcp_challenge_suppressed.wrapping_add(1);
        return false;
    }
    s.chal_ack_budget = s.chal_ack_budget.saturating_sub(1);
    (*s.tcp_conns.ptr_mut(conn_idx)).chal_budget = peer_budget.saturating_sub(1);
    s.drops.tcp_challenge_sent = s.drops.tcp_challenge_sent.wrapping_add(1);
    send_tcp_control(s, conn_idx, tcp::ACK, false)
}

/// Acknowledge a segment outside the receive window — an old duplicate, a
/// keepalive, a zero-window probe — so the peer learns `RCV.NXT`
/// (RFC 9293 §3.10.7.4), under the connection's own allowance
/// (`tcp::OLD_SEGMENT_ACK_BUDGET` per refill window). Such a segment is as
/// cheap to forge as one that draws a challenge, but its ACK goes to the
/// connection's peer, not to the forger, so it spends none of the global
/// challenge budget: one connection's flood cannot silence another's
/// keepalives. A withheld acknowledgement is counted rather than logged.
unsafe fn send_old_segment_ack(s: &mut IpState, conn_idx: usize) -> bool {
    let budget = (*s.tcp_conns.ptr(conn_idx)).ack_budget;
    if budget == 0 {
        s.drops.tcp_old_ack_suppressed = s.drops.tcp_old_ack_suppressed.wrapping_add(1);
        return false;
    }
    (*s.tcp_conns.ptr_mut(conn_idx)).ack_budget = budget - 1;
    s.drops.tcp_old_acked = s.drops.tcp_old_acked.wrapping_add(1);
    send_tcp_control(s, conn_idx, tcp::ACK, false)
}

/// Outcome of the segment-admissibility gate.
enum Admission {
    /// The segment may reach the state machine. `ack_usable` is false when
    /// `SEG.ACK` is below `SND.UNA`: RFC 9293 §3.10.7.4 ignores such an ACK
    /// field but still processes the rest of the segment, so the payload is
    /// not lost to a reordered acknowledgement.
    Admit { ack_usable: bool },
    /// Handled entirely by the gate — challenged, counted, or dropped.
    Refused,
}

/// One admissibility decision for every synchronised state.
///
/// The state machine below is written on the assumption that a segment which
/// reaches it belongs to the conversation. This gate is what makes that
/// assumption true: receive-window acceptability over the segment's full
/// sequence extent (RFC 9293 §3.10.7.4), RST classification (RFC 5961 §3.2),
/// spoofed-SYN handling (RFC 5961 §4), and `SEG.ACK` range validation.
///
/// `SynSent` is excluded — it has no receive sequence space yet and RFC 9293
/// §3.10.7.3 gives it separate rules, applied in its own branch. `Listen` and
/// `Closed` slots are never reached here: `find_conn_indexed` matches on a
/// concrete remote tuple.
unsafe fn admit_tcp_segment(s: &mut IpState, conn_idx: usize, hdr: &tcp::TcpHeader) -> Admission {
    let (state, rcv_nxt, rcv_wnd, snd_una, snd_nxt) = {
        let c = &*s.tcp_conns.ptr(conn_idx);
        (c.state, c.rcv_nxt, c.rcv_wnd, c.snd_una, c.snd_nxt)
    };
    if !state.is_synchronised() {
        // `SynSent` only. Its branch validates `SEG.ACK` against `ISS`/`SND.NXT`
        // itself and installs the window from the accepted SYN-ACK, so the
        // shared ACK/window path stays out of it.
        return Admission::Admit { ack_usable: false };
    }

    // A duplicate SYN in SYN-RECEIVED is the peer retransmitting its passive
    // open. It carries the peer's ISS, exactly one below `RCV.NXT`, so it can
    // never satisfy the window test. Admit that one shape — nothing else with
    // the SYN bit gets past this gate in a synchronised state.
    if state == tcp::TcpState::SynReceived
        && (hdr.flags & tcp::SYN) != 0
        && (hdr.flags & (tcp::ACK | tcp::RST)) == 0
    {
        if hdr.seq_num == rcv_nxt.wrapping_sub(1) {
            return Admission::Admit { ack_usable: false };
        }
        s.drops.tcp_unacceptable = s.drops.tcp_unacceptable.wrapping_add(1);
        return Admission::Refused;
    }

    // RFC 5961 §3.2 — RST is decided on its own sequence rules, before the
    // window test, because a legitimate RST is the one segment whose sequence
    // must match exactly rather than merely fall in the window.
    if (hdr.flags & tcp::RST) != 0 {
        return match tcp::classify_rst(rcv_nxt, rcv_wnd, hdr.seq_num) {
            tcp::RstAction::Reset => Admission::Admit { ack_usable: false },
            tcp::RstAction::Challenge => {
                send_challenge_ack(s, conn_idx);
                Admission::Refused
            }
            tcp::RstAction::Drop => {
                s.drops.tcp_rst_out_of_window = s.drops.tcp_rst_out_of_window.wrapping_add(1);
                Admission::Refused
            }
        };
    }

    // TIME-WAIT exists to absorb a retransmitted peer FIN, which sits one
    // below `RCV.NXT` and so can never satisfy the window test. Admit exactly
    // that shape; the branch re-ACKs it and restarts the quiet period.
    if state == tcp::TcpState::TimeWait
        && (hdr.flags & tcp::FIN) != 0
        && hdr.seq_num.wrapping_add(hdr.payload_len as u32) == rcv_nxt.wrapping_sub(1)
    {
        return Admission::Admit { ack_usable: false };
    }

    let span = tcp::seg_len(hdr.flags, hdr.payload_len);
    let mut acceptable = tcp::segment_acceptable(rcv_nxt, rcv_wnd, hdr.seq_num, span);
    if !acceptable && rcv_wnd == 0 && span > 0 {
        // The window may have been closed by consumer backpressure that has
        // since drained. Re-poll before refusing the peer's retransmit: this
        // is the path by which a backpressured stream resumes.
        update_rcv_wnd(s, conn_idx);
        let reopened = (*s.tcp_conns.ptr(conn_idx)).rcv_wnd;
        acceptable = tcp::segment_acceptable(rcv_nxt, reopened, hdr.seq_num, span);
    }
    if !acceptable {
        s.drops.tcp_unacceptable = s.drops.tcp_unacceptable.wrapping_add(1);
        send_old_segment_ack(s, conn_idx);
        return Admission::Refused;
    }

    // RFC 5961 §4 — a SYN inside the window of an established conversation is
    // spoofed or a stale duplicate. Answering with a challenge ACK lets a
    // genuine peer that really did restart discover the true sequence and
    // send a correctly-sequenced RST; acting on the SYN itself would let one
    // forged segment tear the connection down.
    if (hdr.flags & tcp::SYN) != 0 {
        s.drops.tcp_unacceptable = s.drops.tcp_unacceptable.wrapping_add(1);
        send_challenge_ack(s, conn_idx);
        return Admission::Refused;
    }

    // Synchronised states carry ACK on every segment; one without it is not
    // part of the conversation.
    if (hdr.flags & tcp::ACK) == 0 {
        s.drops.tcp_unacceptable = s.drops.tcp_unacceptable.wrapping_add(1);
        return Admission::Refused;
    }

    if tcp::seq_lt(snd_nxt, hdr.ack_num) {
        // Acknowledges data never sent.
        s.drops.tcp_ack_invalid = s.drops.tcp_ack_invalid.wrapping_add(1);
        send_challenge_ack(s, conn_idx);
        return Admission::Refused;
    }
    let ack_usable = tcp::ack_acceptable(snd_una, snd_nxt, hdr.ack_num);
    if !ack_usable {
        s.drops.tcp_ack_invalid = s.drops.tcp_ack_invalid.wrapping_add(1);
    }
    Admission::Admit { ack_usable }
}

/// Take `SEG.WND` as the peer's window if the segment is newer than the one
/// that last set it, else count the refusal (`SND.WL1`/`SND.WL2`,
/// RFC 9293 §3.10.7.4).
unsafe fn note_window_update(s: &mut IpState, conn_idx: usize, hdr: &tcp::TcpHeader) {
    let allowed = {
        let conn = &*s.tcp_conns.ptr(conn_idx);
        tcp::window_update_allowed(conn, hdr.seq_num, hdr.ack_num)
    };
    if allowed {
        let conn = &mut *s.tcp_conns.ptr_mut(conn_idx);
        tcp::apply_window_update(conn, hdr.seq_num, hdr.ack_num, hdr.window);
    } else {
        s.drops.tcp_stale_window = s.drops.tcp_stale_window.wrapping_add(1);
    }
}

/// Check if `val` is between `start` (inclusive) and `end` (exclusive) in sequence space.
fn seq_between(start: u32, val: u32, end: u32) -> bool {
    let len = end.wrapping_sub(start);
    let pos = val.wrapping_sub(start);
    pos < len && pos > 0
}

/// Send a TCP RST in response to an unexpected segment.
unsafe fn send_tcp_rst(
    s: &mut IpState,
    remote_ip: u32,
    remote_port: u16,
    local_port: u16,
    hdr: &tcp::TcpHeader,
    local_src: u32,
) {
    if !can_reach(s, remote_ip) {
        return;
    }

    // Resolve MAC
    let dst_mac = resolve_mac(s, remote_ip, local_src);
    let dst_mac = match dst_mac {
        Some(m) => m,
        None => return,
    };
    send_tcp_rst_to(
        s,
        remote_ip,
        remote_port,
        local_port,
        TcpRst::answering(hdr),
        local_src,
        &dst_mac,
    );
}

/// The sequence, acknowledgement and flags of an RST.
#[derive(Clone, Copy)]
struct TcpRst {
    seq: u32,
    ack: u32,
    flags: u8,
}

impl TcpRst {
    /// The RST that answers segment `hdr` (RFC 9293 §3.10.7.1). Without an
    /// ACK to mirror, the RST must acknowledge the whole of the offending
    /// segment's sequence space — its payload plus one for each of SYN and
    /// FIN. A closed-port RST answering a bare SYN with `SEG.SEQ` alone is
    /// one short, and the peer discards it as out-of-window, so the connect
    /// hangs to its own timeout instead of failing immediately.
    fn answering(hdr: &tcp::TcpHeader) -> Self {
        if (hdr.flags & tcp::ACK) != 0 {
            TcpRst {
                seq: hdr.ack_num,
                ack: 0,
                flags: tcp::RST,
            }
        } else {
            TcpRst {
                seq: 0,
                ack: hdr
                    .seq_num
                    .wrapping_add(tcp::seg_len(hdr.flags, hdr.payload_len)),
                flags: tcp::RST | tcp::ACK,
            }
        }
    }
}

/// Emit an RST to a known MAC. The decision seam answers the frame it
/// holds, whose source MAC is in hand, rather than resolving the sender —
/// a REJECT must not turn into an ARP exchange with the party it refuses.
unsafe fn send_tcp_rst_to(
    s: &mut IpState,
    remote_ip: u32,
    remote_port: u16,
    local_port: u16,
    rst: TcpRst,
    local_src: u32,
    dst_mac: &[u8; 6],
) {
    let TcpRst { seq, ack, flags } = rst;
    let dst_mac = *dst_mac;
    let tcp_start = s
        .tx_frame
        .as_mut_ptr()
        .add(eth::ETH_HEADER_LEN + ipv4::IPV4_HEADER_LEN);
    tcp::build_tcp_header(tcp_start, local_port, remote_port, seq, ack, flags, 0);

    let ip_total = (ipv4::IPV4_HEADER_LEN + tcp::TCP_HEADER_LEN) as u16;
    let ip_start = s.tx_frame.as_mut_ptr().add(eth::ETH_HEADER_LEN);
    s.ip_id = s.ip_id.wrapping_add(1);
    ipv4::build_ipv4_header(
        ip_start,
        ip_total,
        ipv4::PROTO_TCP,
        local_src,
        remote_ip,
        s.ip_id,
    );

    eth::build_eth_header(
        s.tx_frame.as_mut_ptr(),
        &dst_mac,
        &s.mac_addr,
        eth::ETHERTYPE_IPV4,
    );

    tcp::compute_tcp_checksum(tcp_start, tcp::TCP_HEADER_LEN, local_src, remote_ip);

    let total = eth::ETH_HEADER_LEN + ip_total as usize;
    send_frame(s, s.tx_frame.as_ptr(), total);
}

/// Outcome of examining a connection-less segment for a returning SYN
/// cookie.
enum CookieAccept {
    /// The cookie validated and the connection was installed on this slot,
    /// still in `SynReceived` so the ordinary state machine performs the
    /// transition, the accept notification and any piggybacked data.
    Installed(usize),
    /// Not a cookie ACK. The caller takes its unchanged path — an RST for
    /// anything that is not itself an RST.
    NotACookie,
    /// A valid cookie with no slot left to install it on. Cookies bound
    /// pre-handshake memory; they cannot manufacture capacity that does not
    /// exist, so the ACK is dropped and the client retries.
    Absorbed,
}

/// Examine a segment that matched no connection for a returning SYN cookie.
///
/// Validation is attempted only when a listener matches the `(port, local
/// address)` the segment targets and the segment is a bare ACK; every other
/// shape reaches the caller's RST path without any hashing, and a cookie
/// that fails validation takes that same path. What a peer sees for a bad
/// cookie is therefore byte-for-byte what it sees for a port nobody listens
/// on.
///
/// # Safety
/// `s` must be an initialised `IpState`; `tcp_hdr` must describe the
/// segment.
unsafe fn try_cookie_accept(
    s: &mut IpState,
    ip_hdr: &ipv4::Ipv4Header,
    tcp_hdr: &tcp::TcpHeader,
    local_slot: u16,
) -> CookieAccept {
    if (tcp_hdr.flags & tcp::ACK) == 0
        || (tcp_hdr.flags & (tcp::SYN | tcp::RST | tcp::FIN)) != 0
        || !s.isn_secret_valid
        || !cookie_may_return(s)
        || !can_reach(s, ip_hdr.src_ip)
        || !tcp::cookie_mode_admissible(tcp_hdr)
    {
        return CookieAccept::NotACookie;
    }
    let dst_owned = slot_is_owned(s, local_slot);
    let li = match find_listener_indexed(s, tcp_hdr.dst_port, local_slot) {
        Some(i) => i,
        None => return CookieAccept::NotACookie,
    };
    let listener_port = (*s.tcp_conns.ptr(li)).local_port;
    let local_src = local_ip_for_slot(s, local_slot);
    let cookie = tcp_hdr.ack_num.wrapping_sub(1);
    if !validate_syn_cookie(
        s,
        local_src,
        listener_port,
        ip_hdr.src_ip,
        tcp_hdr.src_port,
        cookie,
    ) {
        s.tcp_syn_cookie_bad = s.tcp_syn_cookie_bad.wrapping_add(1);
        return CookieAccept::NotACookie;
    }
    // No state was kept for the SYN this cookie answered, so the stream is
    // judged again now it is installed: a policy that changed in between is
    // the one honoured. Dropped silently, as at the SYN.
    if dst_owned
        && !policy_allows(
            s,
            ip_hdr.src_ip,
            ip_hdr.dst_ip,
            POLICY_PROTO_TCP,
            tcp_hdr.dst_port,
        )
    {
        return CookieAccept::Absorbed;
    }

    let accept_idx: i32 = match alloc_free_slot(s) {
        Some(i) => i as i32,
        None => NO_SLOT,
    };
    if accept_idx < 0 {
        // The table is backed to all the region grants and every slot is
        // taken: the handshake the cookie answered cannot complete. The
        // peer believes it is connected, so it is told now with the RST a
        // segment for no connection draws, not left to find out.
        s.tcp_half_open_refused = s.tcp_half_open_refused.wrapping_add(1);
        return CookieAccept::NotACookie;
    }

    // Every field is a constant or a field of this ACK — see the cookie
    // construction. The block is installed one step short of `Established`
    // so the shared admissibility gate and state machine complete it.
    let idx = accept_idx as usize;
    let (lane, owner, flags) = {
        let l = &*s.tcp_conns.ptr(li);
        (l.lane, l.owner_tag, l.flags)
    };
    let conn = &mut *s.tcp_conns.ptr_mut(idx);
    *conn = tcp::TcpConn::new();
    conn.local_port = listener_port;
    conn.lane = lane;
    conn.owner_tag = owner;
    conn.flags = flags;
    conn.local_slot = local_slot;
    conn.remote_ip = ip_hdr.src_ip;
    conn.remote_port = tcp_hdr.src_port;
    conn.iss = cookie;
    conn.snd_una = cookie;
    conn.snd_nxt = cookie.wrapping_add(1);
    conn.rcv_nxt = tcp_hdr.seq_num;
    conn.snd_wnd = tcp_hdr.window;
    // The SYN carried no option (`tcp::cookie_mode_admissible`): the
    // family's RFC 9293 default MSS applies.
    conn.peer_mss = 0;
    conn.rcv_wnd = tcp::INITIAL_RCV_WND;
    conn.cwnd = tcp::INITIAL_CWND;
    conn.ssthresh = 0xFFFF;
    conn.rto = tcp::RTO_INITIAL;
    conn.retransmit_timer = 0;
    conn.state = tcp::TcpState::SynReceived;
    conn_index_insert(s, idx);
    s.tcp_syn_cookie_ok = s.tcp_syn_cookie_ok.wrapping_add(1);
    CookieAccept::Installed(idx)
}

/// Send a SYN-ACK for a passive open that holds no connection slot: the
/// sequence number is the cookie and every other field is a constant or a
/// field of the SYN being answered. Nothing is allocated and nothing is
/// swept, which is what makes cookie mode admissible on the MCU profiles.
///
/// # Safety
/// `s` must be an initialised, configured `IpState`.
unsafe fn send_syn_ack_cookie(
    s: &mut IpState,
    remote_ip: u32,
    remote_port: u16,
    local_port: u16,
    local_src: u32,
    cookie: u32,
    rcv_nxt: u32,
) {
    if !can_reach(s, remote_ip) {
        return;
    }
    let dst_mac = match resolve_mac(s, remote_ip, local_src) {
        Some(m) => m,
        None => return,
    };

    let tcp_start = s
        .tx_frame
        .as_mut_ptr()
        .add(eth::ETH_HEADER_LEN + ipv4::IPV4_HEADER_LEN);
    // The SYN carried no option, so there is no MSS of its to reflect
    // (`tcp::syn_ack_mss`): the family's own is advertised.
    let mss = v6t::own_mss(remote_ip);
    tcp::build_tcp_header(
        tcp_start,
        local_port,
        remote_port,
        cookie,
        rcv_nxt,
        tcp::SYN | tcp::ACK,
        tcp::INITIAL_RCV_WND,
    );
    let hdr_len = tcp::add_mss_option(tcp_start, mss);

    let ip_total = (ipv4::IPV4_HEADER_LEN + hdr_len) as u16;
    let ip_start = s.tx_frame.as_mut_ptr().add(eth::ETH_HEADER_LEN);
    s.ip_id = s.ip_id.wrapping_add(1);
    ipv4::build_ipv4_header(
        ip_start,
        ip_total,
        ipv4::PROTO_TCP,
        local_src,
        remote_ip,
        s.ip_id,
    );

    eth::build_eth_header(
        s.tx_frame.as_mut_ptr(),
        &dst_mac,
        &s.mac_addr,
        eth::ETHERTYPE_IPV4,
    );

    tcp::compute_tcp_checksum(tcp_start, hdr_len, local_src, remote_ip);

    let total = eth::ETH_HEADER_LEN + ip_total as usize;
    send_frame(s, s.tx_frame.as_ptr(), total);
}

/// Send a TCP control segment (SYN / ACK / FIN / RST).
///
/// SYN and FIN each consume one sequence number — RFC 793 §3.3.
/// Sequence-space accounting is driven off `snd_una` rather than the
/// `retransmit` flag so the bookkeeping survives a failed initial
/// attempt followed by a successful retry:
///
///   * Fresh send: `seq = snd_nxt` and (since the byte is uncredited)
///     `snd_nxt == seq`, so `snd_nxt` advances by one on success.
///   * Retransmit after a successful original: `seq = snd_una`,
///     `snd_nxt > snd_una`, so `snd_nxt` is unchanged.
///   * Retransmit after a failed original (e.g. ARP miss returned
///     before the first attempt could queue): `seq = snd_una` and
///     `snd_nxt == snd_una`, so the byte is credited the first time
///     it actually reaches the wire.
///
/// ACK-only segments don't consume sequence space, so the flag has
/// no effect on them. Returns `true` iff the frame was queued; the
/// caller defers state transitions on backpressured SYN/FIN.
unsafe fn send_tcp_control(s: &mut IpState, conn_idx: usize, flags: u8, retransmit: bool) -> bool {
    if !can_reach(s, (*s.tcp_conns.ptr(conn_idx)).remote_ip) {
        return false;
    }

    let conn = &*s.tcp_conns.ptr(conn_idx);
    let remote_ip = conn.remote_ip;
    let local_port = conn.local_port;
    let remote_port = conn.remote_port;
    // What the peer is shown: under a strict mirror the acknowledgement
    // stops at the confirmed horizon, and a quiescing flow advertises a
    // closed window.
    let rcv_nxt = continuity::ack_exposed(s, conn_idx, conn.rcv_nxt);
    let rcv_wnd = continuity::rcv_wnd_exposed(s, conn_idx, conn.rcv_wnd);
    // Source from the conn's bound local address. Slot 0 / unbound →
    // `local_ip`, so a single-address configuration is unaffected.
    let local_src = local_ip_for_slot(s, conn.local_slot);
    let consumes_seq = (flags & (tcp::SYN | tcp::FIN)) != 0;
    let seq = if retransmit && consumes_seq {
        conn.snd_una
    } else {
        conn.snd_nxt
    };

    let dst_mac = resolve_mac_conn(s, conn_idx);
    let dst_mac = match dst_mac {
        Some(m) => m,
        None => {
            log_info(s, b"[ip] tcp ctrl: arp pending");
            if (flags & tcp::SYN) != 0 {
                arp_wait_push(s, conn_idx);
            }
            return false;
        }
    };

    let tcp_start = s
        .tx_frame
        .as_mut_ptr()
        .add(eth::ETH_HEADER_LEN + ipv4::IPV4_HEADER_LEN);
    tcp::build_tcp_header(
        tcp_start,
        local_port,
        remote_port,
        seq,
        rcv_nxt,
        flags,
        rcv_wnd,
    );
    // A SYN tells the peer the segment size this stack receives; a SYN-ACK
    // no more than the SYN it answers carried (`tcp::syn_ack_mss`).
    let hdr_len = if (flags & tcp::SYN) != 0 {
        let mss = v6t::syn_mss(s, conn_idx, (flags & tcp::ACK) != 0);
        tcp::add_mss_option(tcp_start, mss)
    } else {
        tcp::TCP_HEADER_LEN
    };

    let ip_total = (ipv4::IPV4_HEADER_LEN + hdr_len) as u16;
    let ip_start = s.tx_frame.as_mut_ptr().add(eth::ETH_HEADER_LEN);
    s.ip_id = s.ip_id.wrapping_add(1);
    ipv4::build_ipv4_header(
        ip_start,
        ip_total,
        ipv4::PROTO_TCP,
        local_src,
        remote_ip,
        s.ip_id,
    );

    eth::build_eth_header(
        s.tx_frame.as_mut_ptr(),
        &dst_mac,
        &s.mac_addr,
        eth::ETHERTYPE_IPV4,
    );

    tcp::compute_tcp_checksum(tcp_start, hdr_len, local_src, remote_ip);

    let total = eth::ETH_HEADER_LEN + ip_total as usize;
    if !send_frame(s, s.tx_frame.as_ptr(), total) {
        return false;
    }
    if consumes_seq {
        let conn = &mut *s.tcp_conns.ptr_mut(conn_idx);
        // Advance only if this byte hasn't already been credited.
        // `snd_nxt == seq` is true for a fresh send and for the first
        // successful retry after a failed initial attempt; it's false
        // once an earlier attempt has already advanced `snd_nxt` past
        // the SYN/FIN byte.
        if conn.snd_nxt == seq {
            conn.snd_nxt = conn.snd_nxt.wrapping_add(1);
        }
    }
    true
}

/// Send a TCP data segment. Returns `true` iff the frame was queued;
/// on `false` `snd_nxt` is unchanged and the bytes remain the caller's
/// responsibility (staged in the connection's block, or still in the
/// command).
#[inline(never)]
unsafe fn send_tcp_data(
    s: &mut IpState,
    conn_idx: usize,
    payload: *const u8,
    payload_len: usize,
) -> bool {
    let seq = (*s.tcp_conns.ptr(conn_idx)).snd_nxt;
    if !send_tcp_payload(s, conn_idx, seq, payload, payload_len) {
        return false;
    }
    (*s.tcp_conns.ptr_mut(conn_idx)).snd_nxt = (*s.tcp_conns.ptr_mut(conn_idx))
        .snd_nxt
        .wrapping_add(payload_len as u32);
    true
}

/// One data segment carrying `payload` at sequence `seq`, which moves
/// nothing: `send_tcp_data` allocates new bytes with it, a resend sends
/// allocated ones again.
unsafe fn send_tcp_payload(
    s: &mut IpState,
    conn_idx: usize,
    seq: u32,
    payload: *const u8,
    payload_len: usize,
) -> bool {
    // The frame builder's own precondition: `payload` is copied into the
    // fixed `tx_frame`, and a command or a block is larger than that frame.
    // Refuse before the copy rather than trusting the segmenter's `MSS` cap
    // to stay below the frame ceiling.
    if payload_len > MAX_TCP_TX_PAYLOAD {
        return false;
    }
    if !can_reach(s, (*s.tcp_conns.ptr(conn_idx)).remote_ip) || payload_len == 0 {
        return false;
    }

    // Extract conn fields
    let remote_ip = (*s.tcp_conns.ptr_mut(conn_idx)).remote_ip;
    let local_port = (*s.tcp_conns.ptr_mut(conn_idx)).local_port;
    let remote_port = (*s.tcp_conns.ptr_mut(conn_idx)).remote_port;
    let rcv_nxt = (*s.tcp_conns.ptr_mut(conn_idx)).rcv_nxt;
    let rcv_nxt = continuity::ack_exposed(s, conn_idx, rcv_nxt);
    let rcv_wnd = (*s.tcp_conns.ptr_mut(conn_idx)).rcv_wnd;
    let rcv_wnd = continuity::rcv_wnd_exposed(s, conn_idx, rcv_wnd);
    let local_slot = (*s.tcp_conns.ptr(conn_idx)).local_slot;
    let local_src = local_ip_for_slot(s, local_slot);

    let dst_mac = resolve_mac_conn(s, conn_idx);
    let dst_mac = match dst_mac {
        Some(m) => m,
        None => return false,
    };

    let hdr_offset = eth::ETH_HEADER_LEN + ipv4::IPV4_HEADER_LEN;
    let tcp_start = s.tx_frame.as_mut_ptr().add(hdr_offset);

    tcp::build_tcp_header(
        tcp_start,
        local_port,
        remote_port,
        seq,
        rcv_nxt,
        tcp::ACK | tcp::PSH,
        rcv_wnd,
    );

    // Copy payload after TCP header
    let payload_dst = tcp_start.add(tcp::TCP_HEADER_LEN);
    core::ptr::copy_nonoverlapping(payload, payload_dst, payload_len);

    let ip_total = (ipv4::IPV4_HEADER_LEN + tcp::TCP_HEADER_LEN + payload_len) as u16;
    let ip_start = s.tx_frame.as_mut_ptr().add(eth::ETH_HEADER_LEN);
    s.ip_id = s.ip_id.wrapping_add(1);
    ipv4::build_ipv4_header(
        ip_start,
        ip_total,
        ipv4::PROTO_TCP,
        local_src,
        remote_ip,
        s.ip_id,
    );

    eth::build_eth_header(
        s.tx_frame.as_mut_ptr(),
        &dst_mac,
        &s.mac_addr,
        eth::ETHERTYPE_IPV4,
    );

    tcp::compute_tcp_checksum(
        tcp_start,
        tcp::TCP_HEADER_LEN + payload_len,
        local_src,
        remote_ip,
    );

    let total = eth::ETH_HEADER_LEN + ip_total as usize;
    send_frame(s, s.tx_frame.as_ptr(), total)
}

/// Return true if `dst` is an IPv4 broadcast address we must not emit
/// from `send_udp_data`. Catches both forms:
///   - limited broadcast: 255.255.255.255
///   - directed broadcast for the local subnet: host bits all-ones
///
/// DHCP legitimately sends to 255.255.255.255 but builds its own frame
/// directly via `dhcp::build_discover` / `build_request` — it does not
/// route through `send_udp_data`, so this check doesn't affect it.
#[inline]
fn is_broadcast_dst(dst: u32, local_ip: u32, netmask: u32) -> bool {
    if dst == 0xFFFF_FFFF {
        return true;
    }
    if netmask == 0 {
        return false;
    }
    // Directed broadcast: same subnet, host bits all-ones.
    let host_bits = dst & !netmask;
    let net_bits = dst & netmask;
    host_bits == !netmask && net_bits == (local_ip & netmask)
}

/// Where endpoint `ep`'s datagram to `(dst_ip, dst_port)` leaves from.
///
/// The address it leaves from is the endpoint's own of the destination's
/// family ([`endpoint_source`]; `UNREACHABLE` for a family its owner holds no
/// address of). The node's own endpoints, and every datagram delivered on
/// this node, leave from there. A workload's endpoint keeps a flow per peer
/// it sends to (`flows.rs`) — refused `NO_BUFFERS` when its lane is at its floor
/// and the shared part is spent. From the workload's own IPv4 address it is
/// reached there by its cluster; to an IPv4 destination outside the cluster
/// prefixes it leaves from the node's address and the endpoint's egress
/// port, and the flow is what lets the reply back in. IPv6 is never
/// translated: it always leaves from the workload's own IPv6 address.
unsafe fn dg_route(s: &mut IpState, ep: usize, dst_ip: u32, dst_port: u16) -> Result<UdpTo, i8> {
    let v6 = v6t::is_peer(dst_ip);
    let via = v6t::peer_index(s, dst_ip).map_or(0, |i| v6t::peer_tab(s)[i].via_slot);
    let slot = endpoint_source(s, ep, v6, via)?;
    let (port, lane) = {
        let c = &*s.tcp_conns.ptr(ep);
        (c.local_port, c.lane)
    };
    let mut to = UdpTo {
        src_slot: slot,
        src_port: port,
        dst_ip,
        dst_port,
        waited: (*s.tcp_conns.ptr(ep)).dg_wait,
    };
    let svc = service::lookup(s, POLICY_PROTO_UDP, dst_ip, dst_port);
    let workload = lane_is_workload(s, lane);
    if !workload && svc.is_none() {
        return Ok(to);
    }
    // The flow this datagram is on, by where it is sent: made, judged and
    // pinned when it begins.
    let fi = match flows::find(s, ep as u8, dst_ip, dst_port, false) {
        Some(i) => i,
        None => {
            // A service address resolves to a backend first: the backend is
            // what the far end, and its policy, sees.
            let (peer_ip, peer_port) = match svc {
                Some(v) => match service::pick(s, v, service::salt(s), dst_port) {
                    Some(b) => b,
                    None => return Err(answer::REFUSED as i8), // no backends
                },
                None => (dst_ip, dst_port),
            };
            let local = local_delivery_slot(s, peer_ip).is_some();
            let owned = slot != LOCAL_SLOT_ANY && slot != 0;
            let via_egress = !v6
                && !local
                && owned
                && !route::in_cluster(s, local_ip_for_slot(s, slot), peer_ip);
            if workload {
                let src = local_ip_for_slot(s, slot);
                let judged = match local_delivery_slot(s, peer_ip) {
                    Some(ds) => dg_to_workload(s, ds, peer_port),
                    None => true, // off the node: forwarded, so judged
                };
                if judged && !policy_allows(s, src, peer_ip, POLICY_PROTO_UDP, peer_port) {
                    // Dropped, as the host's filter drops it: the sender is
                    // not told, and the next datagram is judged afresh.
                    return Err(0);
                }
            }
            flows::make(
                s,
                flows::DgFlow {
                    ep: ep as u8,
                    lane,
                    flags: flows::F_EGRESS
                        | flows::F_ALLOW
                        | if via_egress { flows::F_VIA_EGRESS } else { 0 },
                    dst_ip,
                    dst_port,
                    peer_ip,
                    peer_port,
                    pin_gen: s.svc_gen,
                    verdict_gen: s.filter_epoch,
                    ..flows::DgFlow::EMPTY
                },
            )?
        }
    };
    flows::touch(s, fi, false);
    // A pin to a backend that has left its service re-picks.
    if let Some(v) = svc {
        let f = *flows::get(s, fi);
        if f.pin_gen != s.svc_gen {
            if service::has(s, v, f.peer_ip, f.peer_port, dst_port) {
                flows::get(s, fi).pin_gen = s.svc_gen;
            } else {
                match service::pick(s, v, service::salt(s), dst_port) {
                    Some((a, p)) => flows::repin(s, fi, a, p, s.svc_gen),
                    None => return Err(answer::REFUSED as i8),
                }
            }
        }
    }
    let f = *flows::get(s, fi);
    to.dst_ip = f.peer_ip;
    to.dst_port = f.peer_port;
    if f.flags & flows::F_VIA_EGRESS != 0 {
        to.src_slot = 0;
        to.src_port = egress_port_of(s, ep)?;
    }
    Ok(to)
}

/// Endpoint `ep`'s egress port: drawn from the ephemeral allocator the first
/// time it is needed and held, as a slot-0 binding counted in `port_ref`,
/// until the endpoint closes — so it never shadows a port a node module
/// binds, and nothing else is handed it.
unsafe fn egress_port_of(s: &mut IpState, ep: usize) -> Result<u16, i8> {
    let have = (*s.tcp_conns.ptr(ep)).egress_port;
    if have != 0 {
        return Ok(have);
    }
    let Some(p) = next_port(s) else {
        return Err(answer::ADDRESS_UNAVAILABLE as i8);
    };
    port_ref_inc(s, p);
    (*s.tcp_conns.ptr_mut(ep)).egress_port = p;
    dg_index_refresh(s, ep);
    Ok(p)
}

/// The workload endpoint whose egress port `port` is, if any.
unsafe fn egress_endpoint(s: &IpState, port: u16) -> Option<usize> {
    if port == 0 {
        return None;
    }
    let mut i = 0;
    while i < MAX_DG_ENDPOINTS {
        if s.dg_egress_port[i] == port {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Bring slot `idx`'s entries in the datagram endpoint index
/// (`dg_local_port`, `dg_egress_port`) up to date with its record. Called
/// wherever a slot below `MAX_DG_ENDPOINTS` is bound, given an egress port
/// or released.
unsafe fn dg_index_refresh(s: &mut IpState, idx: usize) {
    if idx >= MAX_DG_ENDPOINTS || idx >= s.tcp_conns.len() {
        return;
    }
    let c = &*s.tcp_conns.ptr(idx);
    let listening = c.is_datagram && c.state == tcp::TcpState::Listen;
    s.dg_local_port[idx] = if listening { c.local_port } else { 0 };
    s.dg_egress_port[idx] = if listening { c.egress_port } else { 0 };
}

/// Where a datagram goes, and where it leaves from: the source's local slot
/// (`LOCAL_SLOT_ANY` = the primary) and port, the destination address (host
/// order) and port.
#[derive(Clone, Copy)]
struct UdpTo {
    src_slot: u16,
    src_port: u16,
    dst_ip: u32,
    dst_port: u16,
    /// The sender waited for this datagram to become sendable
    /// (`BIND_FLAG_WAIT_SENDABLE`): a next hop still unresolved is answered,
    /// not dropped silently.
    waited: bool,
}

/// Send a UDP datagram. Used for CMD_SEND on Listen-state (bound) conns where
/// the consumer supplies [dst_ip:4 LE][dst_port:2 LE][payload...], and for
/// Established (connected) conns where remote_ip/port come from the conn slot.
///
/// Broadcast destinations are rejected — a misbehaving producer at
/// tick rate would flood the L2 domain. Consumers that legitimately
/// need broadcast (DHCP, future mDNS/NBNS responders) build their
/// own frame and bypass this path.
///
/// Returns `0` when the datagram was staged (or transiently dropped for an
/// unresolved neighbour, which UDP permits), or a negative answer the caller
/// must report to the consumer. The size bound is enforced BEFORE any copy:
/// the command buffer is larger than `tx_frame` on aarch64, so a late check
/// would already have run past the end of the frame buffer.
/// Whether a `CMD_DG_SEND_TO` (its payload `p`) must wait on the channel:
/// the last frame is still waiting for the link (any sender), or, for an
/// endpoint bound `BIND_FLAG_WAIT_SENDABLE`, the datagram's next hop is being
/// resolved (asked now if it was not). It waits at most one resolution
/// deadline, then goes on and is answered `UNREACHABLE` if its next hop
/// never answered. Only a literal IPv4 destination waits on resolution; a
/// name has its own lookup, and the rest is judged when the datagram is
/// taken.
unsafe fn dg_send_waits(s: &mut IpState, p: &[u8]) -> bool {
    let waits = dg_send_blocked(s, p);
    let now = dev_millis(&*s.syscalls) as u32;
    let Some(st) = lane_state(s, s.cur_lane) else {
        return false;
    };
    if !waits {
        st.dg_wait_ms = 0;
        return false;
    }
    // One datagram waits at most one resolution deadline: a next hop that
    // never answers must not hold the lane's other commands behind it.
    if st.dg_wait_ms == 0 {
        st.dg_wait_ms = now | 1;
        return true;
    }
    if now.wrapping_sub(st.dg_wait_ms) > ARP_PENDING_TIMEOUT_MS {
        st.dg_wait_ms = 0;
        return false;
    }
    true
}

/// Whether the datagram send `p` cannot leave this step (see
/// [`dg_send_waits`]).
unsafe fn dg_send_blocked(s: &mut IpState, p: &[u8]) -> bool {
    if s.pending_tx_len > 0 {
        return true;
    }
    if p.len() < 1 + DG_V4_DEST_LEN || p[1] != DG_AF_INET {
        return false;
    }
    let ep = p[0] as usize;
    if ep >= MAX_DG_ENDPOINTS || !(*s.tcp_conns.ptr(ep)).dg_wait {
        return false;
    }
    let dst_ip = u32::from_be_bytes([p[2], p[3], p[4], p[5]]);
    if !can_reach(s, dst_ip)
        || local_delivery_slot(s, dst_ip).is_some()
        || !wire_destination(dst_ip, true)
        || v6t::is_peer(dst_ip)
    {
        return false;
    }
    let Some(nh) = next_hop(s, dst_ip) else {
        return false;
    };
    if nh == 0xFFFF_FFFF || arp::lookup(arp_tab(s), nh).is_some() {
        return false;
    }
    let now = dev_millis(&*s.syscalls) as u32;
    if !arp::pending_live(arp_pending(s), nh, now) {
        let _ = resolve_next_hop(s, nh, s.local_ip);
    }
    arp::pending_live(arp_pending(s), nh, now)
}

unsafe fn send_udp_data(s: &mut IpState, to: &UdpTo, payload: *const u8, payload_len: usize) -> i8 {
    let UdpTo {
        src_slot,
        src_port,
        dst_ip,
        dst_port,
        waited,
    } = *to;
    let max = if v6t::is_peer(dst_ip) {
        v6t::V6T_UDP_MAX
    } else {
        MAX_UDP_TX_PAYLOAD
    };
    if payload_len > max {
        s.drops.udp_oversize = s.drops.udp_oversize.wrapping_add(1);
        return answer::MESSAGE_TOO_LONG as i8;
    }

    if payload_len == 0 {
        s.drops.udp_empty = s.drops.udp_empty.wrapping_add(1);
        return 0;
    }
    if !can_reach(s, dst_ip) {
        // No address to send from: a sender that waits for sendability is
        // told; any other loses this datagram.
        return if waited { answer::UNREACHABLE as i8 } else { 0 };
    }

    // The source: the endpoint's own address when it is bound to one (a
    // reply from a bound secondary carries that secondary), else the
    // primary.
    let src_ip = if src_slot == LOCAL_SLOT_ANY {
        s.local_ip
    } else {
        local_ip_for_slot(s, src_slot)
    };

    // Same-node delivery: a datagram to an address this node answers for
    // never reaches the wire. It is delivered as the wire would deliver it,
    // with its source, after packet policy.
    // (A workload's datagram was judged when its flow began, `dg_route`.)
    if let Some(dst_slot) = local_delivery_slot(s, dst_ip) {
        s.drops.udp_local = s.drops.udp_local.wrapping_add(1);
        let a = DgAddr {
            src_ip,
            src_port,
            dst_slot,
            dst_port,
            wire: false,
        };
        udp_demux(s, &a, payload, payload_len);
        return 0;
    }

    if is_broadcast_dst(dst_ip, s.local_ip, s.netmask) {
        if !s.bcast_warned {
            s.bcast_warned = true;
            let sys = &*s.syscalls;
            let msg = b"[ip] UDP broadcast rejected (build-your-own-frame if legitimate)";
            dev_log(sys, 2, msg.as_ptr(), msg.len());
        }
        return 0;
    }

    if next_hop(s, dst_ip).is_none() {
        s.drops.route_unreachable = s.drops.route_unreachable.wrapping_add(1);
        return answer::UNREACHABLE as i8;
    }

    let dst_mac = resolve_mac(s, dst_ip, src_ip);
    let dst_mac = match dst_mac {
        Some(m) => m,
        None => {
            // Resolution started. A sender that waited for it was held a
            // whole resolution deadline (`dg_send_waits`) and is told; any
            // other loses this datagram, as datagram delivery allows.
            s.drops.udp_noresolve = s.drops.udp_noresolve.wrapping_add(1);
            return if waited { answer::UNREACHABLE as i8 } else { 0 };
        }
    };

    let hdr_offset = eth::ETH_HEADER_LEN + ipv4::IPV4_HEADER_LEN;
    let udp_start = s.tx_frame.as_mut_ptr().add(hdr_offset);

    // Copy payload after UDP header first so build_udp_header can checksum it
    let payload_dst = udp_start.add(udp::UDP_HEADER_LEN);
    let mut i = 0;
    while i < payload_len {
        *payload_dst.add(i) = *payload.add(i);
        i += 1;
    }

    udp::build_udp_header(
        udp_start,
        src_port,
        dst_port,
        payload_len,
        src_ip,
        dst_ip,
        payload_dst,
    );

    let ip_total = (ipv4::IPV4_HEADER_LEN + udp::UDP_HEADER_LEN + payload_len) as u16;
    let ip_start = s.tx_frame.as_mut_ptr().add(eth::ETH_HEADER_LEN);
    s.ip_id = s.ip_id.wrapping_add(1);
    ipv4::build_ipv4_header(ip_start, ip_total, ipv4::PROTO_UDP, src_ip, dst_ip, s.ip_id);

    eth::build_eth_header(
        s.tx_frame.as_mut_ptr(),
        &dst_mac,
        &s.mac_addr,
        eth::ETHERTYPE_IPV4,
    );

    let total = eth::ETH_HEADER_LEN + ip_total as usize;
    if send_frame(s, s.tx_frame.as_ptr(), total) {
        s.drops.udp_sent = s.drops.udp_sent.wrapping_add(1);
    } else {
        s.drops.udp_send_fail = s.drops.udp_send_fail.wrapping_add(1);
    }
    0
}

/// Arm a permanent gateway pin: discard whatever the cache holds for `gw`
/// and resolve it afresh. The pin is installed by `process_arp` when the
/// correlated reply lands, so an entry seeded before this point — including
/// one an attacker raced in ahead of the lease — is never the one promoted.
unsafe fn arm_gateway_pin(s: &mut IpState, gw: u32) {
    arp::invalidate(arp_tab(s), gw);
    s.gw_pin_pending = true;
    s.gw_pin_ip = gw;
    s.gw_pin_armed_step = s.step_count;
    // Issues the request unless one is already outstanding for the gateway;
    // the periodic maintenance pass retries otherwise.
    let _ = resolve_mac(s, gw, 0);
}

/// How long an address resolution is waited for before its pending slot is
/// released. Wall clock, like every other network timer here, so the wait
/// does not stretch or shrink with the scheduler's tick; maintenance runs
/// periodically, so the deadline is a floor and the slot is reclaimed on the
/// first pass after it. One second is far longer than a link-local round
/// trip and short enough that a request lost to a link flap costs a retry
/// rather than a boot.
const ARP_PENDING_TIMEOUT_MS: u32 = 1000;

/// Start a resolution of `ip`: its pending slot taken (or its deadline
/// renewed) and a request sent — broadcast, or unicast to `to` when a
/// cached mapping is being probed. `false` with no slot free.
unsafe fn arp_ask(s: &mut IpState, ip: u32, to: Option<[u8; 6]>) -> bool {
    let now = dev_millis(&*s.syscalls) as u32;
    if !arp::pending_add(arp_pending(s), ip, now.wrapping_add(ARP_PENDING_TIMEOUT_MS)) {
        s.drops.arp_pending_full = s.drops.arp_pending_full.wrapping_add(1);
        return false;
    }
    let frame_len = arp::build_arp_to(
        s.tx_frame.as_mut_ptr(),
        arp::ARP_REQUEST,
        &s.mac_addr,
        s.local_ip,
        &to.unwrap_or([0; 6]),
        ip,
        &to.unwrap_or(eth::BROADCAST_MAC),
    );
    send_frame(s, s.tx_frame.as_ptr(), frame_len);
    true
}

/// Periodic ARP upkeep: expire unanswered resolutions, age the table, probe
/// claimed and revalidating mappings, and drive an outstanding gateway pin
/// to completion.
unsafe fn step_arp_maintenance(s: &mut IpState) {
    let now = dev_millis(&*s.syscalls) as u32;

    // A resolution nobody answered frees its slot: a request lost in
    // transit must not refuse the next one for the life of the module.
    let expired = arp::pending_expire(arp_pending(s), now);
    if expired > 0 {
        s.drops.arp_timeout = s.drops.arp_timeout.wrapping_add(expired);
    }

    let revalidations = arp::age_entries(arp_tab(s), now);
    if revalidations > 0 {
        s.drops.arp_pin_revalidate = s.drops.arp_pin_revalidate.wrapping_add(revalidations);
    }

    // A mapping another station claimed, or a permanent pin past its
    // revalidation term, is asked at the MAC in hand and kept in use until
    // that MAC has failed to answer `ARP_PROBE_TRIES` times; only then is
    // it dropped and resolved afresh — for the gateway, under a new pin.
    if !s.mac_valid || s.local_ip == 0 {
        return;
    }
    let mut i = 0;
    while i < s.arp_len as usize {
        let e = arp_tab(s)[i];
        if !e.valid || !e.probe || now.wrapping_sub(e.probe_ms) < ARP_PENDING_TIMEOUT_MS {
            i += 1;
            continue;
        }
        if e.probe_tries >= arp::ARP_PROBE_TRIES {
            arp::pending_clear(arp_pending(s), e.ip);
            if e.pin_count == 255 && e.ip == s.gateway {
                arm_gateway_pin(s, e.ip);
            } else {
                arp::invalidate(arp_tab(s), e.ip);
            }
        } else if arp_ask(s, e.ip, Some(e.mac)) {
            let e = &mut arp_tab(s)[i];
            e.probe_tries += 1;
            e.probe_ms = now;
        }
        i += 1;
    }

    // Retry an armed pin whose request could not go out.
    if s.gw_pin_pending
        && s.gw_pin_ip != 0
        && arp::lookup(arp_tab(s), s.gw_pin_ip).is_none()
        && !arp::pending_live(arp_pending(s), s.gw_pin_ip, now)
    {
        let gw = s.gw_pin_ip;
        let _ = resolve_mac(s, gw, 0);
    }
}

/// Next-hop IPv4 for `dst` under the deliberately small route model: one
/// subnet plus one default gateway. `None` means there is no route — an
/// off-subnet destination with no gateway configured. ARPing directly for
/// such a destination would let anything on the local segment answer for an
/// address it does not own, so the send fails with `UNREACHABLE` instead.
///
/// Ahead of the gateway, the node's peer routes (`net.route` ROUTES): a
/// destination inside a peer node's prefix goes to that node directly, the
/// longest matching prefix first.
fn next_hop(s: &IpState, dst: u32) -> Option<u32> {
    if dst == 0xFFFF_FFFF {
        return Some(dst);
    }
    if v6t::is_peer(dst) {
        return Some(v6t::next_hop(s, dst));
    }
    if s.netmask == 0 || (dst & s.netmask) == (s.local_ip & s.netmask) {
        return Some(dst);
    }
    // SAFETY: the route table is this module's heap, sized at construction.
    if let Some(peer) = unsafe { route::route_peer(s, dst) } {
        return Some(peer);
    }
    if s.gateway != 0 {
        Some(s.gateway)
    } else {
        None
    }
}

/// The next hop of connection `idx`'s segments: cached on the connection
/// under the route epoch, so a stream looks it up once per table change.
unsafe fn conn_next_hop(s: &mut IpState, idx: usize) -> Option<u32> {
    if idx >= s.tcp_conns.len() {
        return None;
    }
    let epoch = s.route_epoch;
    let (cached, at, remote) = {
        let c = &*s.tcp_conns.ptr(idx);
        (c.nh_ip, c.nh_epoch, c.remote_ip)
    };
    if cached != 0 && at == epoch {
        return Some(cached);
    }
    let nh = next_hop(s, remote)?;
    let c = &mut *s.tcp_conns.ptr_mut(idx);
    c.nh_ip = nh;
    c.nh_epoch = epoch;
    Some(nh)
}

/// The MAC connection `idx`'s segments go to.
unsafe fn resolve_mac_conn(s: &mut IpState, idx: usize) -> Option<[u8; 6]> {
    match conn_next_hop(s, idx) {
        Some(nh) => {
            let src = local_ip_for_slot(s, (*s.tcp_conns.ptr(idx)).local_slot);
            resolve_next_hop(s, nh, src)
        }
        None => {
            s.drops.route_unreachable = s.drops.route_unreachable.wrapping_add(1);
            None
        }
    }
}

/// Resolve IP to MAC (returns cached entry or triggers ARP request).
/// `src` is the local address the frame leaves from (0 when none): an IPv6
/// neighbour is solicited from it (`v6t::resolve`).
unsafe fn resolve_mac(s: &mut IpState, ip: u32, src: u32) -> Option<[u8; 6]> {
    // Broadcast
    if ip == 0xFFFFFFFF {
        return Some(eth::BROADCAST_MAC);
    }

    // Off-subnet destinations route through a peer route or the default
    // gateway; with neither there is no route at all (see `next_hop`).
    let target_ip = match next_hop(s, ip) {
        Some(nh) => nh,
        None => {
            s.drops.route_unreachable = s.drops.route_unreachable.wrapping_add(1);
            return None;
        }
    };
    resolve_next_hop(s, target_ip, src)
}

/// The MAC of next hop `target_ip`: cached, or an ARP request (an IPv6
/// solicitation from `src`) started.
unsafe fn resolve_next_hop(s: &mut IpState, target_ip: u32, src: u32) -> Option<[u8; 6]> {
    if target_ip == 0xFFFF_FFFF {
        return Some(eth::BROADCAST_MAC);
    }
    // An IPv6 peer: its neighbour, or a solicitation.
    if v6t::is_peer(target_ip) {
        return v6t::resolve(s, target_ip, src);
    }

    // Check ARP table. A mapping in use near the end of its life is asked
    // again while it is still used, so a peer that never sends to this node
    // (a log collector) never lapses between two datagrams.
    if let Some((mac, seen_ms)) = arp::lookup_seen(arp_tab(s), target_ip) {
        let now = dev_millis(&*s.syscalls) as u32;
        if now.wrapping_sub(seen_ms) > arp::ARP_ENTRY_TTL_MS - arp::ARP_REFRESH_AHEAD_MS
            && s.mac_valid
            && s.local_ip != 0
            && !arp::pending_live(arp_pending(s), target_ip, now)
        {
            arp_ask(s, target_ip, Some(mac));
        }
        return Some(mac);
    }

    // Ask, unless a resolution of this target is already outstanding: one
    // request per target per deadline, each target in its own slot, so no
    // unanswerable target holds up another's.
    if s.mac_valid && s.local_ip != 0 {
        let now = dev_millis(&*s.syscalls) as u32;
        if !arp::pending_live(arp_pending(s), target_ip, now) {
            if arp::pending_find(arp_pending(s), target_ip).is_some() {
                // The last request's deadline passed unanswered.
                s.drops.arp_timeout = s.drops.arp_timeout.wrapping_add(1);
            }
            arp_ask(s, target_ip, None);
        }
    }

    None
}

// ============================================================================
// DHCP
// ============================================================================

/// Adopt the statically configured identity.
///
/// Runs once: `ip_configured` is what stops it, the same flag that stops the
/// DHCP machine. The gateway is pinned exactly as it is on a DHCP bind, so
/// off-link traffic resolves through the same path whichever way the address
/// arrived.
///
/// # Safety
/// `s` must be a fully-initialised `IpState` with a valid MAC.
unsafe fn apply_static_address(s: &mut IpState) {
    s.local_ip = s.static_ip;
    s.netmask = s.static_netmask;
    s.gateway = s.static_gateway;
    sync_primary_slot(s);
    s.ip_configured = true;

    if s.gateway != 0 {
        let gw = s.gateway;
        arm_gateway_pin(s, gw);
    }

    // Tell the segment we are here. A statically addressed host that never
    // announces itself is invisible to every peer's ARP cache until it
    // speaks first, and a duplicate address goes unnoticed entirely.
    let ip = s.local_ip;
    send_gratuitous_arp(s, ip);

    let mut buf = [0u8; 96];
    let bp = buf.as_mut_ptr();
    let prefix = b"[ip] static ";
    let mut i = 0;
    while i < prefix.len() {
        *bp.add(i) = prefix[i];
        i += 1;
    }
    i += fmt_ip_raw(bp.add(i), s.local_ip);
    let mid = b" mask=";
    let mut m = 0;
    while m < mid.len() {
        *bp.add(i) = mid[m];
        i += 1;
        m += 1;
    }
    i += fmt_ip_raw(bp.add(i), s.netmask);
    let mid = b" gw=";
    let mut m = 0;
    while m < mid.len() {
        *bp.add(i) = mid[m];
        i += 1;
        m += 1;
    }
    i += fmt_ip_raw(bp.add(i), s.gateway);
    let sl = core::slice::from_raw_parts(bp, i);
    log_info(s, sl);
}

/// Arm the retransmission of the message just sent: due `retx_wait_ms`
/// from now, randomised (RFC 2131 §4.1); the next wait doubles.
unsafe fn dhcp_arm_retx(s: &mut IpState, now: u64) {
    let turn = usize::from(s.dhcp.retries) % s.dhcp.retx_rand.len();
    let r = s.dhcp.retx_rand.get(turn).copied().unwrap_or(0x80);
    let wait = dhcp::jittered(s.dhcp.retx_wait_ms, r);
    s.dhcp.retx_at_ms = now + wait as u64;
    s.dhcp.retx_wait_ms = dhcp::next_wait(s.dhcp.retx_wait_ms);
}

/// Start a new message's retransmission schedule.
fn dhcp_reset_retx(s: &mut IpState) {
    s.dhcp.retries = 0;
    s.dhcp.retx_wait_ms = dhcp::RETX_FIRST_MS;
}

/// Drive the DHCP state machine, by the wall clock (`TIMER::MILLIS`).
unsafe fn step_dhcp(s: &mut IpState) {
    if !s.mac_valid {
        return;
    }
    let now = dev_millis(&*s.syscalls);

    match s.dhcp.state {
        dhcp::DhcpState::Idle => {
            // Start DHCP discovery — generate an unpredictable XID from the
            // kernel CSPRNG to avoid precomputable race attacks.
            if s.dhcp.xid == 0 {
                let sys = &*s.syscalls;
                let mut drawn = [0u8; 8];
                let rc = dev_csprng_fill(sys, drawn.as_mut_ptr(), drawn.len());
                if rc == abi::kernel_abi::answer::RETRY {
                    // The kernel's pool is still being seeded: discover on
                    // a later step, with an XID drawn from it.
                    return;
                }
                if rc < 0 {
                    // Fall back to a step-count derivation if the CSPRNG is
                    // unavailable — better than 0 (which parse_dhcp_reply
                    // rejects) and better than reusing the boot constant.
                    s.dhcp.xid = s.step_count.wrapping_mul(2654435761).wrapping_add(1);
                } else {
                    let [x0, x1, x2, x3, rand @ ..] = drawn;
                    s.dhcp.retx_rand = rand;
                    s.dhcp.xid = u32::from_le_bytes([x0, x1, x2, x3]);
                    if s.dhcp.xid == 0 {
                        s.dhcp.xid = 1;
                    }
                }
                // The draw and the message are a large part of a step each:
                // the message goes out in the next.
                s.gated = true;
                return;
            }
            if item_gate_closed(s) {
                return;
            }
            dhcp_reset_retx(s);
            send_dhcp_discover(s);
            s.dhcp.state = dhcp::DhcpState::Discovering;
            dhcp_arm_retx(s, now);
        }
        dhcp::DhcpState::Discovering => {
            // Retransmitted for as long as no OFFER comes, the wait backing
            // off to RETX_MAX_MS.
            if now >= s.dhcp.retx_at_ms && !item_gate_closed(s) {
                s.dhcp.retries = s.dhcp.retries.saturating_add(1);
                send_dhcp_discover(s);
                dhcp_arm_retx(s, now);
            }
        }
        dhcp::DhcpState::Requesting if s.dhcp.request_owed => {
            if !item_gate_closed(s) {
                s.dhcp.request_owed = false;
                send_dhcp_request(s);
                dhcp_arm_retx(s, now);
            }
        }
        dhcp::DhcpState::Requesting => {
            if now >= s.dhcp.retx_at_ms && !item_gate_closed(s) {
                if s.dhcp.retries < dhcp::REQUEST_RETRIES {
                    s.dhcp.retries += 1;
                    send_dhcp_request(s);
                    dhcp_arm_retx(s, now);
                } else {
                    // No ACK or NAK: start over, under a new transaction.
                    s.dhcp.state = dhcp::DhcpState::Idle;
                    s.dhcp.xid = 0;
                }
            }
        }
        dhcp::DhcpState::Bound => {
            // The lease's timers (RFC 2131 §4.4.5): from T1, half the lease,
            // a REQUEST renews it, sent again half the time left to T2
            // (seven eighths) and then to the lease's end, never sooner than
            // a minute; at the end the address is dropped and a fresh
            // DISCOVER starts.
            let lease = s.dhcp.lease_ms;
            if lease > 0 {
                let elapsed = now.saturating_sub(s.dhcp.lease_start_ms);
                if elapsed >= lease {
                    s.ip_configured = false;
                    s.dhcp.state = dhcp::DhcpState::Idle;
                    s.dhcp.xid = 0;
                    s.dhcp.renew_sent = false;
                } else if elapsed >= lease / 2 && now >= s.dhcp.renew_at_ms && !item_gate_closed(s)
                {
                    // RENEWING asks the lease's server alone, unicast;
                    // from T2, REBINDING asks any server, broadcast. A
                    // renewal that cannot go yet — the server's neighbour
                    // being resolved — is tried again shortly.
                    let t2 = lease / 8 * 7;
                    if !send_dhcp_renew(s, elapsed < t2) {
                        s.dhcp.renew_at_ms = now + u64::from(dhcp::RENEW_RETRY_MS);
                    } else {
                        s.dhcp.renew_sent = true;
                        let until = if elapsed < t2 { t2 } else { lease };
                        let wait = ((until - elapsed) / 2).max(dhcp::RENEW_MIN_MS);
                        s.dhcp.renew_at_ms = now + wait;
                    }
                }
            }
        }
    }
}

unsafe fn send_dhcp_discover(s: &mut IpState) {
    log_info(s, b"[ip] dhcp discover tx");
    let frame_len = dhcp::build_dhcp_message(
        s.tx_frame.as_mut_ptr(),
        dhcp::DHCP_DISCOVER,
        &s.mac_addr,
        s.dhcp.xid,
        0,
        0,
        None,
    );
    send_frame(s, s.tx_frame.as_ptr(), frame_len);
}

unsafe fn send_dhcp_request(s: &mut IpState) {
    let frame_len = dhcp::build_dhcp_message(
        s.tx_frame.as_mut_ptr(),
        dhcp::DHCP_REQUEST,
        &s.mac_addr,
        s.dhcp.xid,
        s.dhcp.offered_ip,
        s.dhcp.server_ip,
        None,
    );
    send_frame(s, s.tx_frame.as_ptr(), frame_len);
}

/// A REQUEST in the BOUND form (RFC 2131 §4.3.2: `ciaddr` set, no requested
/// address or server identifier): unicast to the lease's server while
/// `renewing`, else broadcast. `false` when the server's neighbour is not
/// resolved yet (a resolution is started) or a lease has no server to ask.
unsafe fn send_dhcp_renew(s: &mut IpState, renewing: bool) -> bool {
    let ciaddr = s.local_ip;
    let (dst_ip, dst_mac) = if renewing && s.dhcp.server_ip != 0 {
        let server = s.dhcp.server_ip;
        let Some(mac) = resolve_mac(s, server, ciaddr) else {
            return false;
        };
        (server, mac)
    } else {
        (0xFFFF_FFFF, eth::BROADCAST_MAC)
    };
    let frame_len = dhcp::build_dhcp_message(
        s.tx_frame.as_mut_ptr(),
        dhcp::DHCP_REQUEST,
        &s.mac_addr,
        s.dhcp.xid,
        0,
        0,
        Some((ciaddr, dst_ip, dst_mac)),
    );
    send_frame(s, s.tx_frame.as_ptr(), frame_len);
    true
}

/// Process a DHCP reply (called from UDP handler).
unsafe fn process_dhcp_reply(s: &mut IpState, data: *const u8, len: usize) {
    let bootp_compat = s.dhcp_compat != 0;
    let client_mac = s.mac_addr;
    let parsed = match dhcp::parse_dhcp_reply(data, len, s.dhcp.xid, &client_mac, bootp_compat) {
        Some(p) => p,
        None => {
            s.drops.dhcp_uncorrelated = s.drops.dhcp_uncorrelated.wrapping_add(1);
            return;
        }
    };
    let dhcp::DhcpReply {
        msg_type,
        offered_ip,
        server_ip,
        subnet_mask,
        gateway,
        dns,
        lease_time,
    } = parsed;

    // Reject replies from servers other than the configured one.
    if s.dhcp.expected_server != 0 && server_ip != s.dhcp.expected_server {
        log_info(s, b"[ip] dhcp reject: unexpected server");
        s.drops.dhcp_uncorrelated = s.drops.dhcp_uncorrelated.wrapping_add(1);
        return;
    }

    // The mask actually adopted is validated, not the one on the wire: an
    // absent option 1 means the /24 default below, and validating the raw
    // zero would check a mask the stack never uses (making every gateway
    // look on-subnet and every host part look valid).
    let effective_mask = if subnet_mask != 0 {
        subnet_mask
    } else {
        0xFFFF_FF00
    };

    // The configuration an OFFER or ACK carries is checked where it is
    // adopted; a NAK carries none.
    let config_ok = dhcp::validate_dhcp_config(offered_ip, effective_mask, gateway, lease_time);

    match msg_type {
        dhcp::DHCP_OFFER => {
            log_info(s, b"[ip] dhcp offer rx");
            if s.dhcp.state == dhcp::DhcpState::Discovering {
                if !config_ok {
                    log_info(s, b"[ip] dhcp reject: invalid config");
                    return;
                }
                s.dhcp.offered_ip = offered_ip;
                s.dhcp.server_ip = server_ip;
                s.dhcp.subnet_mask = effective_mask;
                s.dhcp.gateway = gateway;
                s.dhcp.dns_server = dns;
                s.dhcp.lease_time = lease_time;
                s.dhcp.state = dhcp::DhcpState::Requesting;
                dhcp_reset_retx(s);
                // Sent by `step_dhcp`, in this step if it still has the time.
                s.dhcp.request_owed = true;
            }
        }
        dhcp::DHCP_ACK => {
            log_info(s, b"[ip] dhcp ack rx");
            // An ACK completes the exchange the REQUEST started, so it must
            // come from the server we selected and name the address we asked
            // for. Without both bindings any server on the segment can
            // answer a REQUEST addressed to another, and a changed `yiaddr`
            // silently redirects the client's identity.
            // `server_ip == 0` covers a selection made from an OFFER that
            // carried no server identifier; there is then nothing to bind to
            // and the address match is the whole correlation.
            let matches_selection = (s.dhcp.server_ip == 0 || server_ip == s.dhcp.server_ip)
                && offered_ip == s.dhcp.offered_ip;
            let bound_to_offer = s.dhcp.state == dhcp::DhcpState::Requesting && matches_selection;
            // A renewal REQUEST is sent from BOUND and its ACK arrives there;
            // it must match the same server and address as the lease it
            // renews.
            let renewal =
                s.dhcp.state == dhcp::DhcpState::Bound && s.dhcp.renew_sent && matches_selection;
            // A server that ACKs a DISCOVER without offering first (some
            // embedded servers, QEMU SLIRP) skips the selection step
            // entirely; there is then no offer to bind the ACK to.
            let direct_ack = s.dhcp.state == dhcp::DhcpState::Discovering && s.dhcp_compat != 0;
            if !bound_to_offer && !renewal && !direct_ack {
                log_info(s, b"[ip] dhcp reject: ack does not match offer");
                s.drops.dhcp_uncorrelated = s.drops.dhcp_uncorrelated.wrapping_add(1);
                return;
            }
            if !config_ok {
                log_info(s, b"[ip] dhcp reject: invalid config");
                return;
            }
            {
                // Distinguish first acquisition from a lease renewal: only a
                // renewal announces (gratuitous ARP for slot 0). Initial
                // bind stays byte-identical to pre-multi-address behaviour.
                let renewing = s.dhcp.renew_sent;
                s.local_ip = offered_ip;
                s.netmask = effective_mask;
                s.gateway = gateway;
                s.dns_server = dns;
                // Mirror the primary identity into slot 0 of the address table.
                sync_primary_slot(s);
                if renewing {
                    send_gratuitous_arp(s, s.local_ip);
                }
                s.ip_configured = true;
                s.dhcp.state = dhcp::DhcpState::Bound;
                s.dhcp.lease_start_ms = dev_millis(&*s.syscalls);
                // The lease's seconds, in the milliseconds the clock counts.
                s.dhcp.lease_ms = lease_time as u64 * 1000;
                s.dhcp.renew_at_ms = 0;
                s.dhcp.renew_sent = false;
                // Resolve the gateway afresh, then pin the mapping that
                // exchange produces (see `arm_gateway_pin`).
                if s.gateway != 0 {
                    let gw = s.gateway;
                    arm_gateway_pin(s, gw);
                }

                // Log the assigned IP address with startup timing
                {
                    let sys = &*s.syscalls;
                    let ms = dev_millis(sys);
                    let mut buf = [0u8; 96];
                    let bp = buf.as_mut_ptr();
                    let prefix = b"[ip] dhcp bound ";
                    let mut i = 0;
                    while i < prefix.len() {
                        *bp.add(i) = prefix[i];
                        i += 1;
                    }
                    i += fmt_ip_raw(bp.add(i), s.local_ip);
                    let mid = b" T+";
                    let mut m = 0;
                    while m < mid.len() {
                        *bp.add(i) = mid[m];
                        i += 1;
                        m += 1;
                    }
                    i += fmt_u32_raw(bp.add(i), ms as u32);
                    *bp.add(i) = b'm';
                    i += 1;
                    *bp.add(i) = b's';
                    i += 1;
                    // The lease's mask and gateway decide whether a
                    // destination is ARPed for directly or routed, which is
                    // the first question when a unicast never leaves.
                    let tail = b" mask=";
                    let mut t = 0;
                    while t < tail.len() {
                        *bp.add(i) = tail[t];
                        i += 1;
                        t += 1;
                    }
                    i += fmt_ip_raw(bp.add(i), s.netmask);
                    let tail2 = b" gw=";
                    t = 0;
                    while t < tail2.len() {
                        *bp.add(i) = tail2[t];
                        i += 1;
                        t += 1;
                    }
                    i += fmt_ip_raw(bp.add(i), s.gateway);
                    dev_log(sys, 1, bp, i);
                }
            }
        }
        dhcp::DHCP_NAK => {
            // A NAK answers a REQUEST (RFC 2131 §3.1, §4.4.5): only the
            // server whose offer was requested, or whose lease is being
            // renewed, may refuse it, and only while that request stands.
            let from_server = s.dhcp.server_ip == 0 || server_ip == s.dhcp.server_ip;
            let requesting = s.dhcp.state == dhcp::DhcpState::Requesting
                || (s.dhcp.state == dhcp::DhcpState::Bound && s.dhcp.renew_sent);
            if !from_server || !requesting {
                log_info(s, b"[ip] dhcp reject: nak for no request");
                s.drops.dhcp_uncorrelated = s.drops.dhcp_uncorrelated.wrapping_add(1);
                return;
            }
            // The address is dropped before the client starts over, under
            // a transaction id the refused exchange never carried.
            s.ip_configured = false;
            s.dhcp.renew_sent = false;
            s.dhcp.xid = 0;
            s.dhcp.state = dhcp::DhcpState::Idle;
        }
        _ => {}
    }
}

// ============================================================================
// Net Protocol Channel Service
// ============================================================================

/// True iff the connection state allows queueing new outbound data.
/// Established: normal full-duplex. CloseWait: peer FIN'd but our
/// half is still open per RFC 793 — we can keep sending until our
/// own FIN. Anything else (FinWait1+/Closing/LastAck/TimeWait/Closed)
/// has either already sent FIN or has no socket to deliver to.
#[inline(always)]
fn state_allows_send(state: tcp::TcpState) -> bool {
    matches!(state, tcp::TcpState::Established | tcp::TcpState::CloseWait)
}

/// Apply the CLOSE half-handshake for `conn_id`. Returns `true` iff
/// the action completed (FIN queued AND state advanced, or the
/// listening / already-closed branches that don't need a frame).
/// Returns `false` only when the FIN couldn't be queued — the caller
/// (CMD_CLOSE arm or pending_close retry) must keep the close
/// pending and re-fire next tick.
///
/// Mirrors RFC 793 §3.5: from Established → FIN_WAIT_1 (we initiate
/// close); from CloseWait → LAST_ACK (peer FIN'd first). State only
/// advances on successful FIN queue, so a backpressured FIN doesn't
/// strand the conn in FinWait1 with no frame on the wire.
/// The local-address slot a dial to `ip` is delivered to on this node, if
/// it is one: 127.0.0.1 and the primary are slot 0; any other installed
/// address that is armed is its own slot. A disarmed or fenced address is
/// not local — the node is not answering for it.
fn local_delivery_slot(s: &IpState, ip: u32) -> Option<u16> {
    if ip == 0x7F00_0001 {
        return Some(0);
    }
    if s.local_ip == 0 {
        return None;
    }
    let slot = local_slot_for_dst(s, ip)?;
    if slot == 0 || s.local_addrs[slot as usize].flags & ADDR_FLAG_ARMED != 0 {
        Some(slot)
    } else {
        None
    }
}

/// The IPv4 address slot lane `lane`'s owner holds (`LOCAL_SLOT_ANY` for a
/// node lane, or an owner with no IPv4 address), cached on the lane under
/// the address-table epoch and looked up again when an address is installed
/// or removed.
unsafe fn lane_owner_slot(s: &IpState, lane: u8) -> u16 {
    let Some(l) = lane_at(s, lane).filter(|l| l.owner_slot != 0) else {
        return LOCAL_SLOT_ANY;
    };
    if l.src_epoch != s.addr_epoch || l.src_epoch == 0 {
        l.src_slot = owner_slot_v4(s, l.owner_slot).unwrap_or(LOCAL_SLOT_ANY);
        l.src_epoch = s.addr_epoch.max(1);
    }
    l.src_slot
}

/// The address slot traffic of one family (`v6`) from lane `lane` leaves
/// from, before routing.
///
/// A workload that holds addresses of its own uses only those: its IPv4
/// address for IPv4, its IPv6 address for IPv6, and a family it holds no
/// address of is unreachable to it (`UNREACHABLE`) — never sourced from the
/// node's or another owner's address. A node lane, and a workload holding
/// no address (which shares the node's, as its wildcard binds do), leave
/// from the node's: the primary for IPv4 (`LOCAL_SLOT_ANY`), the node's own
/// first armed IPv6 address for IPv6.
unsafe fn lane_source(s: &IpState, lane: u8, v6: bool) -> Result<u16, i8> {
    let v4_slot = lane_owner_slot(s, lane);
    let v6_slot = lane_at(s, lane)
        .filter(|l| l.owner_slot != 0)
        .and_then(|l| v6t::owner_slot(s, l.owner_slot));
    if v4_slot == LOCAL_SLOT_ANY && v6_slot.is_none() {
        return if v6 {
            v6t::node_slot(s, 0).ok_or(answer::UNREACHABLE as i8)
        } else {
            Ok(LOCAL_SLOT_ANY)
        };
    }
    if v6 {
        v6_slot.ok_or(answer::UNREACHABLE as i8)
    } else if v4_slot != LOCAL_SLOT_ANY {
        Ok(v4_slot)
    } else {
        Err(answer::UNREACHABLE as i8)
    }
}

/// Where a stream or datagram from lane `lane` to `dst` leaves from
/// ([`lane_source`] for its family). An IPv4 workload's traffic to a
/// destination inside its segment's cluster prefixes leaves from its own
/// address (so the far end — and its packet policy — sees the workload);
/// to anything else, from the node's primary, as the node's own IPv4
/// always does.
unsafe fn source_for(s: &IpState, lane: u8, dst: u32) -> Result<u16, i8> {
    let v6 = v6t::is_peer(dst);
    let slot = lane_source(s, lane, v6)?;
    if v6 {
        return Ok(slot);
    }
    if slot == LOCAL_SLOT_ANY || slot == 0 {
        return Ok(0);
    }
    if route::in_cluster(s, local_ip_for_slot(s, slot), dst) {
        Ok(slot)
    } else {
        Ok(0)
    }
}

/// The address slot datagram endpoint `ep`'s traffic of one family (`v6`)
/// leaves from, before routing.
///
/// The bound slot itself when it is of that family. An owner's endpoint
/// (a concrete anchor) otherwise leaves from the same owner's address of
/// that family, and from nothing else: none is `UNREACHABLE`. The wildcard,
/// and a concrete slot bound as the node, leave from the node's: the primary
/// for IPv4 (`LOCAL_SLOT_ANY`), for IPv6 the node's own address the peer
/// last reached (`via`), else its first armed one.
unsafe fn endpoint_source(s: &IpState, ep: usize, v6: bool, via: u16) -> Result<u16, i8> {
    let c = &*s.tcp_conns.ptr(ep);
    let (bound, owner, lane) = (c.local_slot, c.owner_tag, c.lane);
    if slot_is_family(s, bound, v6) && owner_tag_for_slot(s, bound) == owner {
        return Ok(bound);
    }
    if bound == LOCAL_SLOT_ANY || owner == 0 {
        return if v6 {
            v6t::node_slot(s, via).ok_or(answer::UNREACHABLE as i8)
        } else {
            Ok(LOCAL_SLOT_ANY)
        };
    }
    let slot = if v6 {
        v6t::owner_slot(s, owner)
    } else if lane_is_workload(s, lane) {
        Some(lane_owner_slot(s, lane)).filter(|&k| k != LOCAL_SLOT_ANY)
    } else {
        owner_slot_v4(s, owner)
    };
    slot.ok_or(answer::UNREACHABLE as i8)
}

// ── Packet policy (the evaluator is `policy.rs`) ──

const POLICY_PROTO_ICMP: u8 = 1;
const POLICY_PROTO_TCP: u8 = 6;
const POLICY_PROTO_UDP: u8 = 17;

/// Whether packet policy lets a same-node stream or datagram from `src`
/// (sent by lane `src_lane`) reach `dst` (lane `dst_lane`) on `dport`.
///
/// Judged as the host's forward hook judges traffic between two of its
/// workloads; anything the node itself sends (a node lane), or that reaches
/// the node's own endpoints, is not forwarded and is exempt.
unsafe fn policy_admits_local(
    s: &mut IpState,
    src: u32,
    dst: u32,
    proto: u8,
    dport: u16,
    src_lane: u8,
    dst_lane: u8,
) -> bool {
    if !lane_is_workload(s, src_lane) || !lane_is_workload(s, dst_lane) {
        return true;
    }
    policy_allows(s, src, dst, proto, dport)
}

/// Whether packet policy passes a flow's first packet.
#[inline(always)]
unsafe fn policy_allows(s: &mut IpState, src: u32, dst: u32, proto: u8, dport: u16) -> bool {
    if s.pol_n == 0 {
        return true;
    }
    let p = abi::contracts::net::policy::Packet {
        src,
        dst,
        proto,
        dport,
    };
    policy::allows(s, &p)
}

/// Whether a same-node datagram to `(dst_slot, port)` would reach a
/// workload's endpoint: one packet policy judges.
unsafe fn dg_to_workload(s: &IpState, dst_slot: u16, port: u16) -> bool {
    let mut i = 0;
    while i < MAX_DG_ENDPOINTS {
        let c = &*s.tcp_conns.ptr(i);
        if c.is_datagram
            && c.state == tcp::TcpState::Listen
            && c.local_port == port
            && bind_serves(s, c.local_slot, c.owner_tag, dst_slot)
        {
            return lane_is_workload(s, c.lane);
        }
        i += 1;
    }
    false
}

/// Serve a CMD_CONNECT_TO addressed to this host (see `loopback_peer`):
/// find the listener the SYN demux would ([`bind_serves`], so an owned
/// workload address is served only by its owner's own listener), bind
/// a conn-slot PAIR as `Established`, and notify both consumers. Failure
/// surfaces exactly like the TCP path's: REFUSED when nothing listens,
/// DENIED when packet policy refuses the stream, NO_MEMORY when the table is full,
/// NO_BUFFERS when the dialling lane holds its declared fast-path pairs,
/// UNREACHABLE when the dialling workload holds no IPv4 address — a
/// consumer cannot tell the fastpath from a real connect.
///
/// The halves keep `remote_ip == 0`: that is what identifies a pair to
/// every path that must treat one specially (indexing, ARP pinning, close,
/// continuity). Each half's peer is derived from the other.
unsafe fn connect_loopback(s: &mut IpState, dst_slot: u16, port: u16, dial: Dial) {
    // A listener must exist BEFORE the pair is allocated.
    let Some(li) = find_listener_indexed(s, port, dst_slot) else {
        refuse_dial(s, answer::REFUSED as i8, dial);
        return;
    };
    let src_slot = match lane_source(s, s.cur_lane, false) {
        Ok(LOCAL_SLOT_ANY) => 0,
        Ok(slot) => slot,
        Err(e) => {
            refuse_dial(s, e, dial);
            return;
        }
    };
    let listener_lane = (*s.tcp_conns.ptr(li)).lane;
    let dialler_lane = s.cur_lane;
    // Packet policy judges the stream once, at connect, as a SYN between
    // the two addresses would be judged on the wire.
    let src_ip = local_ip_for_slot(s, src_slot);
    let dst_ip = local_ip_for_slot(s, dst_slot);
    if !policy_admits_local(
        s,
        src_ip,
        dst_ip,
        POLICY_PROTO_TCP,
        port,
        dialler_lane,
        listener_lane,
    ) {
        refuse_dial(s, answer::DENIED as i8, dial); // as a dropped connect
        return;
    }
    let cap = s.lane_pairs as u16;
    let full = |lane: u8| lane_state(s, lane).is_none_or(|st| st.pairs >= cap);
    if full(dialler_lane) || full(listener_lane) {
        refuse_dial(s, answer::NO_BUFFERS as i8, dial);
        return;
    }

    // Two free slots: the connector's and the accepted side's.
    let ci: i32 = alloc_free_slot(s).map_or(NO_SLOT, |i| i as i32);
    let mut si: i32 = alloc_free_slot(s).map_or(NO_SLOT, |i| i as i32);
    if si == ci {
        si = alloc_free_slot(s).map_or(NO_SLOT, |i| i as i32);
        if si == ci {
            si = NO_SLOT;
        }
    }
    if ci < 0 || si < 0 {
        refuse_dial(s, answer::NO_MEMORY as i8, dial);
        return;
    }
    let (ci, si) = (ci as usize, si as usize);
    let local_port = match next_port(s) {
        Some(p) => p,
        None => {
            refuse_dial(s, answer::ADDRESS_UNAVAILABLE as i8, dial);
            return;
        }
    };
    let (listener_owner, listener_flags) = {
        let l = &*s.tcp_conns.ptr(li);
        (l.owner_tag, l.flags)
    };

    // Established immediately — there is no handshake to perform.
    // `remote_ip` stays 0 so no close path ever touches the ARP table
    // and no incoming segment's 4-tuple can match these slots.
    {
        let c = &mut *s.tcp_conns.ptr_mut(ci);
        c.state = tcp::TcpState::Established;
        c.remote_ip = 0;
        c.remote_port = port;
        c.local_port = local_port;
        c.local_slot = src_slot;
        c.dial = dial;
        // A pair has no wire and so no acknowledgements: no send limit to
        // report, and its consumers send as they do without the grant.
        c.flags = s.dial_flags & !net_flag::CREDIT;
        c.retransmit_timer = 0;
        c.lane = dialler_lane;
    }
    stamp_dial(s, ci);
    {
        // The accepted half takes the listener's lane, owner and port, and
        // the address the dial reached.
        let v = &mut *s.tcp_conns.ptr_mut(si);
        v.state = tcp::TcpState::Established;
        v.remote_ip = 0;
        v.remote_port = local_port;
        v.local_port = port;
        v.local_slot = dst_slot;
        v.owner_tag = listener_owner;
        v.flags = listener_flags & !net_flag::CREDIT;
        v.dial = Dial::none(REQUESTER_TAG_NONE);
        v.retransmit_timer = 0;
        v.lane = listener_lane;
    }
    // Both slots go through the same admission `conn_reset` undoes. A
    // loopback pair is not keyed (`remote_ip == 0`), does not listen and is
    // not half-open, so the only thing this does is take the port
    // references teardown gives back — and taking them anywhere else would
    // put the two halves out of step, which reads as a listener's port
    // falling to zero while the listener is still bound.
    conn_index_insert(s, ci);
    conn_index_insert(s, si);
    *s.loopback_peer.as_mut_ptr().add(ci) = si as i32;
    *s.loopback_peer.as_mut_ptr().add(si) = ci as i32;
    for lane in [dialler_lane, listener_lane] {
        if let Some(st) = lane_state(s, lane) {
            st.pairs += 1;
        }
    }

    // Listener first (it filters MSG_ACCEPTED by `local_port`), then
    // the connector, each with its peer report. A listener whose lane has no
    // room for the accept refuses the dial, as a full accept backlog does; a
    // connector whose lane has none is told when it does.
    if !net_announce(s, si as u16, true, port) {
        loopback_unpair(s, ci);
        conn_reset(s, ci);
        conn_reset(s, si);
        refuse_dial(s, answer::NO_MEMORY as i8, dial);
        return;
    }
    if !net_send_connected(s, ci as u16) {
        (*s.tcp_conns.ptr_mut(ci)).pending_close_notify = NOTIFY_CONNECTED;
    }
    log_info(s, b"[ip] loopback pair");
}

/// Break the pair link of fast-path half `idx` and its partner, and give
/// back both halves' count. Teardown of the slots is the caller's.
unsafe fn loopback_unpair(s: &mut IpState, idx: usize) {
    let p = *s.loopback_peer.as_ptr().add(idx);
    *s.loopback_peer.as_mut_ptr().add(idx) = -1;
    if let Some(st) = lane_state(s, conn_lane(s, idx)) {
        st.pairs = st.pairs.saturating_sub(1);
    }
    if p >= 0 && (p as usize) < s.tcp_conns.len() {
        let pi = p as usize;
        *s.loopback_peer.as_mut_ptr().add(pi) = -1;
        if let Some(pst) = lane_state(s, conn_lane(s, pi)) {
            pst.pairs = pst.pairs.saturating_sub(1);
        }
    }
}

/// Tear down a loopback pair for the consumer of half `conn_id`, which has
/// closed it: both consumers get MSG_CLOSED, and both slots are released —
/// the other half's under the id-reservation rule, its consumer not having
/// closed. Mirrors a FIN'd TCP close as seen from the net-proto surface.
unsafe fn close_loopback(s: &mut IpState, conn_id: usize) {
    let peer = *s.loopback_peer.as_ptr().add(conn_id);
    loopback_unpair(s, conn_id);
    (*s.tcp_conns.ptr_mut(conn_id)).consumer_closed = true;
    close_released(s, conn_id, NOTIFY_CLOSED);
    if peer >= 0 && (peer as usize) < s.tcp_conns.len() {
        close_released(s, peer as usize, NOTIFY_CLOSED);
    }
}

/// `CMD_CLOSE` on `conn_id`; `abort` resets the connection instead
/// (`net_proto::CLOSE_ABORT`). `false` when it must be asked again later
/// (the FIN could not go yet).
unsafe fn process_cmd_close(s: &mut IpState, conn_id: usize, abort: bool) -> bool {
    if conn_id >= s.tcp_conns.len() {
        return true;
    }
    {
        // A dial not yet answered: the consumer has not been given this
        // connection, so the close is for an earlier one in the slot, and
        // the dial is still answered.
        let c = &*s.tcp_conns.ptr(conn_id);
        if c.state == tcp::TcpState::SynSent
            || matches!(
                c.pending_close_notify,
                NOTIFY_CONNECTED
                    | NOTIFY_ERROR_REFUSED
                    | NOTIFY_ERROR_TIMEOUT
                    | NOTIFY_ERROR_UNREACH
            )
        {
            return true;
        }
    }
    if s.loopback_peer[conn_id] >= 0 {
        close_loopback(s, conn_id);
        return true;
    }
    {
        let c = &mut *s.tcp_conns.ptr_mut(conn_id);
        if c.state == tcp::TcpState::Closed
            && matches!(
                c.pending_close_notify,
                NOTIFY_ID_RESERVED | NOTIFY_ID_UNREAD
            )
        {
            // The close the reservation was holding the id for.
            end_id_reservation(s, conn_id);
            return true;
        }
        c.consumer_closed = true;
    }
    let conn_state = (*s.tcp_conns.ptr(conn_id)).state;
    if abort
        && matches!(
            conn_state,
            tcp::TcpState::Established
                | tcp::TcpState::CloseWait
                | tcp::TcpState::FinWait1
                | tcp::TcpState::FinWait2
                | tcp::TcpState::Closing
                | tcp::TcpState::LastAck
                | tcp::TcpState::SynReceived
        )
    {
        // Our RST. Latched until the sweep sends it: at once unmirrored, and
        // for a mirrored connection only once its standby holds the reset.
        let c = &mut *s.tcp_conns.ptr_mut(conn_id);
        c.state = tcp::TcpState::Closed;
        c.pending_close_notify = NOTIFY_RESET;
        if continuity::rst_gate(s, conn_id) {
            let _ = send_tcp_control(s, conn_id, tcp::RST | tcp::ACK, false);
            let remote_ip = (*s.tcp_conns.ptr(conn_id)).remote_ip;
            if remote_ip != 0 {
                neighbour_unpin(s, remote_ip);
            }
            conn_reset(s, conn_id);
            net_send_closed(s, conn_id as u16, CLOSED_GONE);
        }
        return true;
    }
    match conn_state {
        tcp::TcpState::Established => {
            let seq = (*s.tcp_conns.ptr(conn_id)).snd_nxt;
            if !continuity::fin_gate(s, conn_id)
                || !send_tcp_control(s, conn_id, tcp::FIN | tcp::ACK, false)
            {
                return false;
            }
            (*s.tcp_conns.ptr_mut(conn_id)).state = tcp::TcpState::FinWait1;
            continuity::on_sent(s, conn_id, seq, 0, true, &[]);
            continuity::on_state(s, conn_id);
            true
        }
        tcp::TcpState::CloseWait => {
            let seq = (*s.tcp_conns.ptr(conn_id)).snd_nxt;
            if !continuity::fin_gate(s, conn_id)
                || !send_tcp_control(s, conn_id, tcp::FIN | tcp::ACK, false)
            {
                return false;
            }
            let c = &mut *s.tcp_conns.ptr_mut(conn_id);
            c.state = tcp::TcpState::LastAck;
            // The closing bound counts from here.
            c.retransmit_timer = 0;
            continuity::on_sent(s, conn_id, seq, 0, true, &[]);
            continuity::on_state(s, conn_id);
            true
        }
        tcp::TcpState::Listen => {
            // Close a listening socket
            conn_reset(s, conn_id);
            net_send_closed(s, conn_id as u16, CLOSED_GONE);
            true
        }
        tcp::TcpState::TimeWait => {
            // The close is done; TIME-WAIT is the quiet period that follows
            // it, and runs its course (a retransmitted FIN is still
            // answered). The consumer hears of the end when it does.
            true
        }
        _ => {
            // Already closing/closed — released, and the consumer told. A
            // mirrored connection's provider hears of it first.
            if !continuity::end_reported(s, conn_id, continuity::END_CLOSED) {
                return false;
            }
            let remote_ip = (*s.tcp_conns.ptr(conn_id)).remote_ip;
            if remote_ip != 0 {
                neighbour_unpin(s, remote_ip);
            }
            conn_reset(s, conn_id);
            net_send_closed(s, conn_id as u16, CLOSED_GONE);
            true
        }
    }
}

// ── Sending ────────────────────────────────────
//
// A connection's send buffer is one pool block (`send_pool.rs`) holding
// `[sbuf_seq, sbuf_seq + sbuf_len)`: for a connection whose consumer keeps
// no copy (one not granted `RETX`), the bytes sent and not yet acknowledged
// from `SND.UNA`, so a lost segment is sent again from here; and for every
// connection, behind `SND.NXT`, the bytes its consumer handed down that the
// window, the link or a block had not yet let out — the staged bytes. A
// `CMD_SEND` goes out at once as far as the window allows and the rest is
// staged; a command the block cannot take stays on its lane's channel
// until it can, and the lane reads nothing past it: the channel is the
// back-pressure, and it is the only time one connection holds its lane. The
// staged bytes go as acknowledgements open the window and as the link
// drains, from the push queue (`push_staged`); the orderly close the
// consumer asked for goes after the last of them (RFC 9293 §3.10.4).

/// What a push left behind.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Push {
    /// Nothing staged and no close owed.
    Drained,
    /// Bytes or the FIN wait on the peer's window, or a block to be had: an
    /// acknowledgement moves them.
    Window,
    /// Bytes or the FIN wait on the link (the NIC's ring, the neighbour):
    /// the next step tries again.
    Link,
}

/// Whether stream `idx` keeps its own copy of what it sends: a wire
/// connection (not a fast-path half, not a datagram endpoint) not granted
/// `RETX`.
#[inline(always)]
unsafe fn sbuf_retains(s: &IpState, idx: usize) -> bool {
    let c = &*s.tcp_conns.ptr(idx);
    !c.is_datagram && c.flags & net_flag::RETX == 0 && *s.loopback_peer.as_ptr().add(idx) < 0
}

/// The sequence number stream `idx`'s block keeps from: `SND.UNA` when this
/// module retains the bytes in flight, else `SND.NXT` (the consumer keeps
/// them, or there is no wire).
#[inline(always)]
unsafe fn sbuf_keep_from(s: &IpState, idx: usize) -> u32 {
    let c = &*s.tcp_conns.ptr(idx);
    if sbuf_retains(s, idx) {
        c.snd_una
    } else {
        c.snd_nxt
    }
}

/// Room for new bytes in stream `idx`'s send buffer, taking a block when it
/// holds none; 0 when no block can be had.
unsafe fn sbuf_room(s: &mut IpState, idx: usize) -> usize {
    let sys = &*s.syscalls;
    let c = &mut *s.tcp_conns.ptr_mut(idx);
    if !sb_hold(&mut s.send_pool, sys, c) {
        return 0;
    }
    s.send_pool.grant().saturating_sub(c.sbuf_len) as usize
}

/// Release what stream `idx` no longer needs from its block — acknowledged
/// bytes, or sent ones where the consumer keeps them — and give the block
/// back when nothing is left in it.
unsafe fn sbuf_trim(s: &mut IpState, idx: usize) {
    if idx < s.tcp_conns.len() {
        let from = sbuf_keep_from(s, idx);
        sb_trim(&mut s.send_pool, &mut *s.tcp_conns.ptr_mut(idx), from);
    }
}

/// Give stream `idx`'s buffer back whatever it holds (the connection is
/// gone).
unsafe fn sbuf_release(s: &mut IpState, idx: usize) {
    sb_release(&mut s.send_pool, &mut *s.tcp_conns.ptr_mut(idx));
}

/// Bytes stream `idx` has staged and not yet sent.
#[inline(always)]
unsafe fn sbuf_staged(s: &IpState, idx: usize) -> u32 {
    tcp::staged(&*s.tcp_conns.ptr(idx))
}

/// Make `c` hold a send block (taking one when it holds none), anchored at
/// its `SND.NXT`; `false` when none can be had.
pub(crate) unsafe fn sb_hold(
    pool: &mut send_pool::SendPool,
    sys: &SyscallTable,
    c: &mut tcp::TcpConn,
) -> bool {
    if c.sbuf != tcp::SBUF_NONE {
        return true;
    }
    let b = pool.take(sys);
    if b == tcp::SBUF_NONE {
        return false;
    }
    c.sbuf = b;
    c.sbuf_head = 0;
    c.sbuf_seq = c.snd_nxt;
    c.sbuf_len = 0;
    true
}

/// Append `data` (its first byte at `sbuf_seq + sbuf_len`) to `c`'s block,
/// as much of it as there is room for; the bytes kept.
pub(crate) unsafe fn sb_append(
    pool: &mut send_pool::SendPool,
    c: &mut tcp::TcpConn,
    data: &[u8],
) -> usize {
    if c.sbuf == tcp::SBUF_NONE {
        return 0;
    }
    let cap = pool.grant();
    let n = (data.len() as u32).min(cap.saturating_sub(c.sbuf_len));
    let block = pool.bytes(c.sbuf);
    let ((a, an), (_, bn)) = send_pool::runs(c.sbuf_head.wrapping_add(c.sbuf_len), n, cap);
    block[a..a + an].copy_from_slice(&data[..an]);
    block[..bn].copy_from_slice(&data[an..an + bn]);
    c.sbuf_len += n;
    n as usize
}

/// Release the bytes before `from` from `c`'s block; give the block back
/// when it empties.
pub(crate) fn sb_trim(pool: &mut send_pool::SendPool, c: &mut tcp::TcpConn, from: u32) {
    if c.sbuf == tcp::SBUF_NONE {
        return;
    }
    let cap = pool.grant();
    if tcp::seq_lt(c.sbuf_seq, from) {
        let gone = from.wrapping_sub(c.sbuf_seq).min(c.sbuf_len);
        c.sbuf_seq = c.sbuf_seq.wrapping_add(gone);
        c.sbuf_len -= gone;
        c.sbuf_head = if cap == 0 {
            0
        } else {
            (c.sbuf_head + gone) % cap
        };
    }
    if c.sbuf_len == 0 {
        sb_release(pool, c);
    }
}

/// Give `c`'s block back, whatever it holds.
pub(crate) fn sb_release(pool: &mut send_pool::SendPool, c: &mut tcp::TcpConn) {
    if c.sbuf != tcp::SBUF_NONE {
        pool.give(c.sbuf);
        c.sbuf = tcp::SBUF_NONE;
        c.sbuf_len = 0;
        c.sbuf_head = 0;
    }
}

/// Copy `c`'s kept bytes from sequence `seq`, sent ones only (before
/// `SND.NXT`), into `out`; the bytes copied (0 when `seq` is not among
/// them).
pub(crate) unsafe fn sb_read(
    pool: &send_pool::SendPool,
    c: &tcp::TcpConn,
    seq: u32,
    out: &mut [u8],
) -> usize {
    if c.sbuf == tcp::SBUF_NONE || tcp::seq_lt(seq, c.sbuf_seq) {
        return 0;
    }
    let skip = seq.wrapping_sub(c.sbuf_seq);
    let sent = c.snd_nxt.wrapping_sub(c.sbuf_seq).min(c.sbuf_len);
    if skip >= sent {
        return 0;
    }
    let n = (sent - skip).min(out.len() as u32);
    let cap = pool.grant();
    let block = pool.view(c.sbuf);
    let ((a, an), (_, bn)) = send_pool::runs(c.sbuf_head.wrapping_add(skip), n, cap);
    out[..an].copy_from_slice(&block[a..a + an]);
    out[an..an + bn].copy_from_slice(&block[..bn]);
    n as usize
}

/// Send again, from this module's own copy, up to one segment of stream
/// `idx`'s bytes in flight from `from_seq` (`SND.UNA` or later). The bytes
/// go straight from the block; a run that wraps its end goes as the part up
/// to the end, the rest following as the window allows.
unsafe fn resend_own(s: &mut IpState, idx: usize, from_seq: u32) {
    let c = &*s.tcp_conns.ptr(idx);
    if c.sbuf == tcp::SBUF_NONE || tcp::seq_lt(from_seq, c.sbuf_seq) {
        return;
    }
    let skip = from_seq.wrapping_sub(c.sbuf_seq);
    let sent = c.snd_nxt.wrapping_sub(c.sbuf_seq).min(c.sbuf_len);
    if skip >= sent {
        return;
    }
    let cap = s.send_pool.grant();
    let mss = v6t::conn_mss(s, idx) as u32;
    let ((at, n), _) = send_pool::runs(c.sbuf_head.wrapping_add(skip), (sent - skip).min(mss), cap);
    let p = s.send_pool.view(c.sbuf).as_ptr().add(at);
    resend_cmd_payload(s, idx, from_seq, p, n);
}

/// Send stream `idx`'s bytes again from `from_seq` (three duplicate ACKs, an
/// RTO, a partial acknowledgement in recovery): from this module's copy, or,
/// for a connection granted `RETX`, by asking its consumer.
unsafe fn retransmit(s: &mut IpState, idx: usize, from_seq: u32) {
    if (*s.tcp_conns.ptr(idx)).flags & net_flag::RETX != 0 {
        net_send_retx_request(s, idx as u16, from_seq);
    } else {
        resend_own(s, idx, from_seq);
    }
}

/// Send again, at their own sequence numbers, bytes handed down before
/// (from this module's copy, or a consumer's `CMD_RETX_RESEND`; `len` of
/// them from `seq`): the part still
/// unacknowledged and already sent, `[max(seq, SND.UNA), SND.NXT)`, up to
/// one segment. Nothing is allocated and nothing is gated: these numbers
/// were taken, and mirrored, when the bytes first went out. A resend that
/// cannot go out now (no neighbour, the NIC full) is dropped; the
/// retransmission timer asks again.
unsafe fn resend_cmd_payload(
    s: &mut IpState,
    conn_id: usize,
    seq: u32,
    data: *const u8,
    len: usize,
) {
    if s.loopback_peer[conn_id] >= 0 {
        return;
    }
    let c = &*s.tcp_conns.ptr(conn_id);
    let sending = matches!(
        c.state,
        tcp::TcpState::Established
            | tcp::TcpState::CloseWait
            | tcp::TcpState::FinWait1
            | tcp::TcpState::Closing
            | tcp::TcpState::LastAck
    );
    if c.is_datagram || !sending {
        return;
    }
    let (una, nxt) = (c.snd_una, c.snd_nxt);
    // The bytes the peer still lacks begin at SND.UNA, or later.
    let from = if tcp::seq_lt(seq, una) { una } else { seq };
    let skip = from.wrapping_sub(seq) as usize;
    if skip >= len || !tcp::seq_lt(from, nxt) {
        return;
    }
    let n = (len - skip)
        .min(nxt.wrapping_sub(from) as usize)
        .min(v6t::conn_mss(s, conn_id));
    if send_tcp_payload(s, conn_id, from, data.add(skip), n) {
        s.tcp_resent = s.tcp_resent.wrapping_add(1);
    }
}

/// How many of `len` bytes a `CMD_SEND` offers stream `idx` can be taken
/// now: those the window lets out at once, where the consumer keeps them
/// and nothing holds the wire, and those the block has room for behind
/// them. A command is read from the lane only as far as this reaches; the
/// rest waits on the channel. Under a live crash-continuous mirror nothing
/// goes out at once — every segment waits for the standby — so the whole
/// command needs a block, and one is held here before it is taken: bytes a
/// gate turns back are staged, never dropped.
unsafe fn send_take(s: &mut IpState, idx: usize, len: usize) -> usize {
    let now = if sbuf_retains(s, idx) || s.loopback_peer[idx] >= 0 || continuity::send_holds(s, idx)
    {
        0
    } else {
        let c = &*s.tcp_conns.ptr(idx);
        let eff_wnd = tcp::effective_snd_wnd(c) as usize;
        let in_flight = c.snd_nxt.wrapping_sub(c.snd_una) as usize;
        if tcp::staged(c) == 0 {
            eff_wnd.saturating_sub(in_flight)
        } else {
            0
        }
    };
    if now >= len {
        return len;
    }
    len.min(now + sbuf_room(s, idx))
}

/// A `CMD_SEND`'s `data` for stream `conn_id`, as much of it as `send_take`
/// allowed: sent as far as the window allows, the rest staged in the
/// block; the close the consumer owes, if any, after it.
unsafe fn send_cmd(s: &mut IpState, conn_id: usize, data: *const u8, len: usize) {
    let mut off = 0usize;
    // Bytes the window lets out now go straight from the command when
    // nothing is staged ahead of them (the stream's order is kept).
    if sbuf_staged(s, conn_id) == 0 {
        off = send_now(s, conn_id, data, len, false);
    }
    if off < len {
        let c = &mut *s.tcp_conns.ptr_mut(conn_id);
        let kept = sb_append(
            &mut s.send_pool,
            c,
            core::slice::from_raw_parts(data.add(off), len - off),
        );
        debug_assert!(kept == len - off);
    }
    sbuf_trim(s, conn_id);
    if sbuf_staged(s, conn_id) != 0 || (*s.tcp_conns.ptr(conn_id)).fin_pending {
        push_enqueue(s, conn_id);
    }
}

/// Send `data` on stream `conn_id` from where it stands, segment by
/// segment, as far as the window, the congestion window, the link and — for
/// a connection this module retains for — its block allow; the bytes sent.
/// `in_block` says the bytes are the connection's own staged bytes, already
/// in its block (`push_staged`); otherwise they are a command's, and what
/// goes is kept in the block where this module retains.
unsafe fn send_now(
    s: &mut IpState,
    conn_id: usize,
    data: *const u8,
    len: usize,
    in_block: bool,
) -> usize {
    let mut off = 0usize;
    // Fast-path pair: no segmentation, no windows — each chunk becomes one
    // MSG_DATA tagged with the PEER's conn id, sized to the net_out scratch
    // frame. A rejected write leaves the rest to be staged.
    if s.loopback_peer[conn_id] >= 0 {
        let peer = s.loopback_peer[conn_id] as u16;
        let max_chunk = abi::contracts::net::net_proto::data_capacity(NET_OUT_MAX_RECORD);
        while off < len {
            let chunk = (len - off).min(max_chunk);
            if !net_send_data(s, peer, data.add(off), chunk) {
                return off;
            }
            // A fast-path half counts what it delivered in `snd_nxt`, as a
            // wire connection counts what it sent, so the block's staged
            // part is measured the same way.
            let c = &mut *s.tcp_conns.ptr_mut(conn_id);
            c.snd_nxt = c.snd_nxt.wrapping_add(chunk as u32);
            off += chunk;
        }
        return len;
    }
    let retained = sbuf_retains(s, conn_id);
    while off < len {
        let conn = &*s.tcp_conns.ptr(conn_id);
        if !state_allows_send(conn.state) {
            return len;
        }
        let eff_wnd = tcp::effective_snd_wnd(conn) as usize;
        let in_flight = conn.snd_nxt.wrapping_sub(conn.snd_una) as usize;
        let avail_wnd = eff_wnd.saturating_sub(in_flight);
        if avail_wnd == 0 {
            return off;
        }
        let seq = conn.snd_nxt;
        // A connection whose consumer keeps no copy is held to what its
        // send buffer has room for: in flight is the least of the buffer,
        // the congestion window and the peer's window.
        let room = if retained && !in_block {
            sbuf_room(s, conn_id)
        } else {
            usize::MAX
        };
        let mut chunk = (len - off)
            .min(v6t::conn_mss(s, conn_id))
            .min(avail_wnd)
            .min(room);
        if chunk == 0 {
            return off;
        }
        // A segment the standby already holds goes as it was mirrored:
        // bytes staged behind it since do not lengthen it, and a window
        // that no longer takes it whole waits.
        if let Some(gated) = continuity::gated_len(s, conn_id, seq) {
            let gated = usize::from(gated);
            if gated > chunk {
                return off;
            }
            chunk = gated;
        }
        // A strict mirror sees the allocation, and the bytes this module
        // keeps, before the wire does.
        let kept: &[u8] = if retained {
            core::slice::from_raw_parts(data.add(off), chunk)
        } else {
            &[]
        };
        if !continuity::send_gate(s, conn_id, seq, chunk as u16, kept) {
            return off;
        }
        if !send_tcp_data(s, conn_id, data.add(off), chunk) {
            return off;
        }
        if retained && !in_block {
            let c = &mut *s.tcp_conns.ptr_mut(conn_id);
            sb_append(&mut s.send_pool, c, kept);
        }
        continuity::on_sent(s, conn_id, seq, chunk as u16, false, kept);
        let now_ms = dev_millis(&*s.syscalls) as u32;
        let conn2 = &mut *s.tcp_conns.ptr_mut(conn_id);
        tcp::rtt_arm(conn2, seq, now_ms);
        off += chunk;
    }
    len
}

/// Send what stream `idx` has staged, as far as the window and the link
/// allow, then the close its consumer owes once nothing is staged.
unsafe fn push_staged(s: &mut IpState, idx: usize) -> Push {
    if idx >= s.tcp_conns.len() {
        return Push::Drained;
    }
    let loopback = s.loopback_peer[idx] >= 0;
    let mut blocked = Push::Drained;
    while sbuf_staged(s, idx) != 0 {
        let c = &*s.tcp_conns.ptr(idx);
        if !loopback && !state_allows_send(c.state) {
            // The connection can no longer send: what is staged is dropped
            // with the rest of it.
            sbuf_release(s, idx);
            break;
        }
        let cap = s.send_pool.grant();
        let sent = c.snd_nxt.wrapping_sub(c.sbuf_seq);
        let staged = c.sbuf_len - sent;
        // One contiguous run of the block from SND.NXT: a run that wraps
        // the block's end goes as the part up to the end, the rest on the
        // next turn.
        let ((at, n), _) = send_pool::runs(c.sbuf_head.wrapping_add(sent), staged, cap);
        let block = s.send_pool.view(c.sbuf).as_ptr().add(at);
        let went = send_now(s, idx, block, n, true);
        if went == 0 {
            // Nothing moved: the window (an acknowledgement moves it) or
            // the link (the next step does).
            let c = &*s.tcp_conns.ptr(idx);
            let in_flight = c.snd_nxt.wrapping_sub(c.snd_una) as usize;
            let window_full =
                loopback || (tcp::effective_snd_wnd(c) as usize).saturating_sub(in_flight) == 0;
            blocked = if window_full {
                Push::Window
            } else {
                Push::Link
            };
            break;
        }
        // A fast-path half or a `RETX` connection keeps nothing it sent.
        sbuf_trim(s, idx);
    }
    if blocked != Push::Drained {
        return blocked;
    }
    if (*s.tcp_conns.ptr(idx)).fin_pending {
        if process_cmd_close(s, idx, false) {
            if idx < s.tcp_conns.len() {
                (*s.tcp_conns.ptr_mut(idx)).fin_pending = false;
            }
        } else {
            return Push::Link;
        }
    }
    Push::Drained
}

/// Put stream `idx` on the push queue for this step's drain. A full queue
/// leaves it to the timer sweep, which pushes every connection with staged
/// bytes once a window.
unsafe fn push_enqueue(s: &mut IpState, idx: usize) {
    let c = &mut *s.tcp_conns.ptr_mut(idx);
    if c.queued || idx >= s.tcp_conns.len() {
        return;
    }
    let len = s.push_len as usize;
    if len >= PUSH_QUEUE {
        return;
    }
    c.queued = true;
    let at = (s.push_head as usize + len) % PUSH_QUEUE;
    *s.push_queue.as_mut_ptr().add(at) = idx as u16;
    s.push_len = (len + 1) as u16;
}

/// Stream `idx` leaves the push queue (its slot is being released): the
/// entry stays and is skipped when the drain reaches it.
unsafe fn push_forget(s: &mut IpState, idx: usize) {
    if idx < s.tcp_conns.len() {
        (*s.tcp_conns.ptr_mut(idx)).queued = false;
    }
}

/// Try every connection on the push queue once. One that still waits on
/// the link stays queued for the next step; one that waits on the window
/// leaves the queue, and the acknowledgement that opens the window puts it
/// back.
unsafe fn drain_push_queue(s: &mut IpState) {
    let mut n = s.push_len as usize;
    let mut stalled = false;
    while n > 0 {
        n -= 1;
        let idx = *s.push_queue.as_ptr().add(s.push_head as usize) as usize;
        s.push_head = ((s.push_head as usize + 1) % PUSH_QUEUE) as u16;
        s.push_len -= 1;
        if idx >= s.tcp_conns.len() || !(*s.tcp_conns.ptr(idx)).queued {
            continue;
        }
        (*s.tcp_conns.ptr_mut(idx)).queued = false;
        match push_staged(s, idx) {
            Push::Drained => {}
            Push::Window => stalled = true,
            Push::Link => {
                stalled = true;
                push_enqueue(s, idx);
            }
        }
    }
    if stalled {
        s.pend_cmd_steps = s.pend_cmd_steps.wrapping_add(1);
    }
}

/// An `IP_ADDR_ADD` of an address already installed at `slot` refreshes its
/// prefix and segment, keeping its token, generation and emission state.
/// The same owner's re-add (a writer re-issuing after its own restart) is
/// answered `MSG_ADDR_ADDED` with the token and generation it already has.
/// An address moves to another owner only when one of the two is the node
/// (owner tag 0) — a workload's address is never moved to another workload
/// (`refusal::OWNER`) — and a moved address inherits nothing the old owner
/// had latched to it.
unsafe fn addr_ctl_readd(
    s: &mut IpState,
    slot: u16,
    a16: &[u8; 16],
    prefix_len: u8,
    (owner_tag, owner_gen): (u16, u32),
    segment: u16,
) {
    let held = s.local_addrs[slot as usize].owner_tag;
    if held != owner_tag && held != 0 && owner_tag != 0 {
        addr_evt_refused(s, a16, IP_ADDR_ADD, netid::refusal::OWNER);
        return;
    }
    let a = &mut s.local_addrs[slot as usize];
    a.prefix_len = prefix_len;
    a.segment = segment;
    a.owner_tag = owner_tag;
    a.owner_gen = owner_gen;
    let (token, generation) = (a.token, a.generation);
    if held != owner_tag {
        s.addr_epoch = s.addr_epoch.wrapping_add(1).max(1);
        release_slot_bindings(s, slot);
        return;
    }
    let mut p = [0u8; 36];
    p[..16].copy_from_slice(a16);
    p[16..32].copy_from_slice(&token);
    p[32..36].copy_from_slice(&generation.to_le_bytes());
    addr_evt(s, netid::MSG_ADDR_ADDED, &p);
}

/// Add a secondary local address (`IP_ADDR_ADD`). No-op if the IPv4 word is
/// zero; an address already configured is re-added ([`addr_ctl_readd`]; the
/// primary is off-limits); a segment the install names must hold it; a full
/// table refuses. Sends a single same-subnet gratuitous ARP on first
/// insertion. `(owner_tag, owner_gen)` stamps the slot's owner and is
/// enforced on bind and source selection (see `slot_for_owner` /
/// `bind_serves`). An install naming a workload owner whose slot a lane of
/// another generation holds is stale and refused (`refusal::OWNER`); one
/// naming a live generation first releases any address an earlier owner of
/// the slot left (`release_stale_owner`).
unsafe fn addr_ctl_add(
    s: &mut IpState,
    addr16: *const u8,
    prefix_len: u8,
    (owner_tag, owner_gen): (u16, u32),
    (flags, segment): (u8, u16),
    token: Option<[u8; 16]>,
) {
    let mut a16 = [0u8; 16];
    core::ptr::copy_nonoverlapping(addr16, a16.as_mut_ptr(), 16);
    if owner_tag != 0 {
        if lane_owner_gen(s, owner_tag).is_some_and(|g| g != owner_gen) {
            addr_evt_refused(s, &a16, IP_ADDR_ADD, netid::refusal::OWNER);
            return;
        }
        release_stale_owner(s, owner_tag, owner_gen);
    }
    if segment != 0 {
        let family = if flags & netid::install::FAMILY6 != 0 {
            abi::contracts::net::route::FAM_IPV6
        } else {
            abi::contracts::net::route::FAM_IPV4
        };
        if !provider::segment_admits(s, segment, family, &a16) {
            addr_evt_refused(s, &a16, IP_ADDR_ADD, netid::refusal::SEGMENT);
            return;
        }
    }
    if flags & netid::install::FAMILY6 != 0 {
        addr_ctl_add6(
            s,
            &a16,
            prefix_len,
            (owner_tag, owner_gen),
            (flags, segment),
            token,
        );
        return;
    }
    let ipv4 = u32::from_be_bytes([*addr16, *addr16.add(1), *addr16.add(2), *addr16.add(3)]);
    if ipv4 == 0 || (v6t::V6T && v6t::is_reserved(ipv4)) {
        return;
    }
    if let Some(slot) = local_slot_for_dst(s, ipv4) {
        if slot != 0 {
            addr_ctl_readd(s, slot, &a16, prefix_len, (owner_tag, owner_gen), segment);
        }
        return;
    }
    let mut i = 1;
    while i < MAX_LOCAL_ADDRS {
        if !s.local_addrs[i].is_active() {
            // A token first: an install with no token would be one nobody
            // could ever fence, so it is refused rather than made.
            let Some(token) = token else {
                log_info(s, b"[ip] addr_ctl add: no entropy for a token");
                addr_evt_refused(s, &a16, IP_ADDR_ADD, netid::refusal::NO_ENTROPY);
                return;
            };
            s.addr_generation = s.addr_generation.wrapping_add(1);
            s.addr_epoch = s.addr_epoch.wrapping_add(1).max(1);
            let generation = s.addr_generation;
            let armed = flags & netid::install::DISARMED == 0 && s.arm_authority == 0;
            let a = &mut s.local_addrs[i];
            a.addr = a16;
            a.token = token;
            a.generation = generation;
            a.prefix_len = prefix_len;
            a.owner_tag = owner_tag;
            a.owner_gen = owner_gen;
            a.segment = segment;
            a.flags = if armed { ADDR_FLAG_ARMED } else { 0 };
            let _ = index::insert(&mut s.addr_index, index::mix32(ipv4 ^ s.index_seed), i);
            log_info(s, b"[ip] addr_ctl add");
            let mut p = [0u8; 36];
            p[..16].copy_from_slice(&a16);
            p[16..32].copy_from_slice(&token);
            p[32..36].copy_from_slice(&generation.to_le_bytes());
            addr_evt(s, netid::MSG_ADDR_ADDED, &p);
            // GARP only teaches the local segment, so announce same-subnet
            // additions only, and only an armed one — a disarmed
            // install says nothing until it is armed.
            if armed
                && s.netmask != 0
                && s.local_ip != 0
                && (ipv4 & s.netmask) == (s.local_ip & s.netmask)
            {
                send_gratuitous_arp(s, ipv4);
            }
            return;
        }
        i += 1;
    }
    log_info(s, b"[ip] addr_ctl add: table full");
    addr_evt_refused(s, &a16, IP_ADDR_ADD, netid::refusal::TABLE_FULL);
}

/// `IP_ADDR_ADD` of an IPv6 address (`install::FAMILY6`): a local slot
/// standing in for it (`v6t.rs`), its token minted as an IPv4 install's is,
/// announced by an unsolicited advertisement when installed armed.
unsafe fn addr_ctl_add6(
    s: &mut IpState,
    a16: &[u8; 16],
    prefix_len: u8,
    (owner_tag, owner_gen): (u16, u32),
    (flags, segment): (u8, u16),
    token: Option<[u8; 16]>,
) {
    if !v6t::V6T
        || ipv6::is_multicast(a16)
        || ipv6::is_unspecified(a16)
        || ipv6::is_loopback(a16)
        || ipv6::is_v4_mapped(a16)
    {
        addr_evt_refused(s, a16, IP_ADDR_ADD, netid::refusal::NOT_UNICAST);
        return;
    }
    if let Some(slot) = v6t::slot_of_v6(s, a16) {
        addr_ctl_readd(s, slot, a16, prefix_len, (owner_tag, owner_gen), segment);
        return;
    }
    let Some(token) = token else {
        log_info(s, b"[ip] addr_ctl add: no entropy for a token");
        addr_evt_refused(s, a16, IP_ADDR_ADD, netid::refusal::NO_ENTROPY);
        return;
    };
    let armed = flags & netid::install::DISARMED == 0 && s.arm_authority == 0;
    let Some(slot) = v6t::install_local(
        s,
        a16,
        prefix_len,
        owner_tag,
        if armed { ADDR_FLAG_ARMED } else { 0 },
    ) else {
        log_info(s, b"[ip] addr_ctl add: table full");
        addr_evt_refused(s, a16, IP_ADDR_ADD, netid::refusal::TABLE_FULL);
        return;
    };
    s.addr_generation = s.addr_generation.wrapping_add(1);
    let generation = s.addr_generation;
    let a = &mut s.local_addrs[slot as usize];
    a.token = token;
    a.generation = generation;
    a.segment = segment;
    a.owner_gen = owner_gen;
    log_info(s, b"[ip] addr_ctl add (ipv6)");
    let mut p = [0u8; 36];
    p[..16].copy_from_slice(a16);
    p[16..32].copy_from_slice(&token);
    p[32..36].copy_from_slice(&generation.to_le_bytes());
    addr_evt(s, netid::MSG_ADDR_ADDED, &p);
    if armed {
        v6t::announce(s, a16);
    }
}

/// The local slot an `addr_ctl` address names: an IPv6 one held, else the
/// IPv4 address in its first four bytes.
fn addr_ctl_slot(s: &IpState, addr16: &[u8; 16]) -> Option<u16> {
    if let Some(slot) = v6t::slot_of_v6(s, addr16) {
        return Some(slot);
    }
    if addr16[4..].iter().any(|&b| b != 0) {
        return None;
    }
    let ipv4 = u32::from_be_bytes([addr16[0], addr16[1], addr16[2], addr16[3]]);
    if v6t::V6T && v6t::is_reserved(ipv4) {
        return None;
    }
    local_slot_for_dst(s, ipv4)
}

/// Local slot `slot` no longer holds the address (or the owner) what is
/// latched to it was made for: nothing latched to it may send again, since
/// whatever later occupies the slot is another address, possibly another
/// owner's.
///
/// - A connection — established, opening or closing — is closed with
///   nothing on the wire (the address is no longer this node's to send
///   from) and its consumer told: `MSG_CLOSED` (in TIME-WAIT too, which
///   tells its consumer when it ends), or `UNREACHABLE` for a connect still
///   opening; a handshake not yet accepted is released quietly.
/// - A listener or datagram endpoint of an owner that still holds another
///   address is anchored there and keeps serving it (`bind_serves`); one
///   whose owner holds none, or bound to the slot as the node, is closed
///   (`MSG_CLOSED`, `MSG_DG_CLOSED`).
/// - A shadow decoded onto the slot waits for a fresh checkpoint.
///
/// Called with the slot's entry already cleared or re-owned. A control-plane
/// operation, it walks the table once, as `lane_close` does.
unsafe fn release_slot_bindings(s: &mut IpState, slot: u16) {
    let mut i = 0;
    while i < s.tcp_conns.len() {
        let (latched, state, dg, owner) = {
            let c = &*s.tcp_conns.ptr(i);
            (
                c.local_slot == slot && c.is_active(),
                c.state,
                c.is_datagram,
                c.owner_tag,
            )
        };
        if !latched {
            i += 1;
            continue;
        }
        if state == tcp::TcpState::Listen {
            match slot_for_owner(s, owner) {
                Some(anchor) => (*s.tcp_conns.ptr_mut(i)).local_slot = anchor,
                None if dg => {
                    dg_send_closed(s, i as u8);
                    conn_reset(s, i);
                }
                None => close_released(s, i, NOTIFY_CLOSED),
            }
        } else if state == tcp::TcpState::SynReceived {
            // Never announced: no consumer to tell, no neighbour pinned.
            conn_reset(s, i);
        } else if state == tcp::TcpState::SynSent {
            close_released(s, i, NOTIFY_ERROR_UNREACH);
        } else {
            close_released(s, i, NOTIFY_CLOSED);
        }
        i += 1;
    }
    continuity::on_slot_removed(s, slot);
}

/// Close connection `idx` with nothing on the wire and tell its consumer
/// (`kind`: `NOTIFY_CLOSED` or `NOTIFY_ERROR_UNREACH`): the slot frees now
/// when the notice is delivered, else it is latched `Closed` — inert from
/// here — until the timer sweep delivers it.
unsafe fn close_released(s: &mut IpState, idx: usize, kind: u8) {
    if unanswered_dial_fails(s, idx, NOTIFY_ERROR_UNREACH) {
        return;
    }
    let delivered = if kind == NOTIFY_ERROR_UNREACH {
        net_send_dial_failed(s, idx, answer::UNREACHABLE as i8)
    } else {
        net_send_closed(s, idx as u16, CLOSED_GONE)
    };
    if delivered {
        let remote_ip = (*s.tcp_conns.ptr(idx)).remote_ip;
        if remote_ip != 0 && kind == NOTIFY_CLOSED {
            neighbour_unpin(s, remote_ip);
        }
        if kind == NOTIFY_CLOSED {
            release_told_gone(s, idx);
        } else {
            conn_reset(s, idx);
        }
    } else {
        let c = &mut *s.tcp_conns.ptr_mut(idx);
        c.state = tcp::TcpState::Closed;
        c.pending_close_notify = kind;
    }
}

/// Remove a secondary local address (`IP_ADDR_DEL`). The slot ages out
/// immediately, and nothing latched to it sends again
/// (`release_slot_bindings`). The primary (slot 0) is not removable via
/// addr_ctl.
unsafe fn addr_ctl_del(s: &mut IpState, addr16: &[u8; 16]) {
    match addr_ctl_slot(s, addr16) {
        Some(slot) if slot != 0 => {
            remove_local(s, slot);
            log_info(s, b"[ip] addr_ctl del");
        }
        _ => {}
    }
}

/// Remove secondary local slot `slot`: it ages out at once, and nothing
/// latched to it sends again (`release_slot_bindings`).
unsafe fn remove_local(s: &mut IpState, slot: u16) {
    let ipv4 = s.local_addrs[slot as usize].ipv4();
    v6t::forget_local(s, slot);
    let addrs = s.local_addrs.as_ptr();
    let seed = s.index_seed;
    let _ = index::remove(
        &mut s.addr_index,
        index::mix32(ipv4 ^ seed),
        slot as usize,
        |i| index::mix32((*addrs.add(i)).ipv4() ^ seed),
    );
    s.local_addrs[slot as usize] = LocalAddr::empty();
    s.addr_epoch = s.addr_epoch.wrapping_add(1).max(1);
    release_slot_bindings(s, slot);
}

/// Release every address owner `(owner_tag, owner_gen)` holds: the owner is
/// gone (its lanes detached), so what it held leaves the node whether or
/// not its writer says `ADDR_DEL`.
unsafe fn release_owner(s: &mut IpState, owner_tag: u16, owner_gen: u32) {
    release_owned_where(s, owner_tag, |g| g == owner_gen);
}

/// Release every address an owner of slot `owner_tag` other than
/// generation `owner_gen` left: a slot held by a new generation means the
/// earlier owner is gone, so nothing of its may serve the new one.
unsafe fn release_stale_owner(s: &mut IpState, owner_tag: u16, owner_gen: u32) {
    release_owned_where(s, owner_tag, |g| g != owner_gen);
}

unsafe fn release_owned_where(s: &mut IpState, owner_tag: u16, gen: impl Fn(u32) -> bool) {
    if owner_tag == 0 {
        return;
    }
    let mut i = 1;
    while i < MAX_LOCAL_ADDRS {
        let a = &s.local_addrs[i];
        if a.is_active() && a.owner_tag == owner_tag && gen(a.owner_gen) {
            remove_local(s, i as u16);
            log_info(s, b"[ip] address released with its owner");
        }
        i += 1;
    }
}

/// The generation of the owner of slot `owner_tag` that holds a live lane
/// here, if any.
unsafe fn lane_owner_gen(s: &IpState, owner_tag: u16) -> Option<u32> {
    let mut j = 1u8;
    while j <= s.lane_cap {
        if let Some(l) = lane_at(s, j).filter(|l| l.active != 0 && l.owner_slot == owner_tag) {
            return Some(l.owner_gen);
        }
        if j == u8::MAX {
            break;
        }
        j += 1;
    }
    None
}

/// Drain the address-control port (in[2]) and apply what its single writer
/// sends: installs, removals, arming and fencing, and owners' name-service
/// contexts. No-op — and byte-identical — when the port is unwired.
unsafe fn service_addr_ctl(s: &mut IpState) {
    if s.addr_ctl_chan < 0 {
        return;
    }
    let sys = &*s.syscalls;
    // Bounded per step: a full table's worth of ops is ample; anything more
    // waits for the next tick (the port is low-rate control, not data).
    let mut count = 0;
    while count <= MAX_LOCAL_ADDRS {
        // An install needs its token before its command is taken: while the
        // kernel's pool or the boot incarnation is still being seeded, the
        // install stays queued for a later step rather than being refused.
        let mut head = 0u8;
        let mut token = None;
        if (sys.channel_peek)(s.addr_ctl_chan, &mut head, 1) == 1 && head == IP_ADDR_ADD {
            match mint_token(s) {
                Ok(t) => token = Some(t),
                Err(abi::kernel_abi::answer::RETRY) => break,
                Err(_) => {}
            }
        }
        let mut frame = [0u8; ADDR_CTL_ACCEPTS_RECORD];
        let (msg_type, plen) =
            net_read_frame(sys, s.addr_ctl_chan, frame.as_mut_ptr(), frame.len());
        if msg_type == 0 {
            break;
        }
        let buf = &frame[NET_FRAME_HDR..];
        match msg_type {
            // [addr:16][prefix_len:1][owner_tag:2 LE][flags:1]?[segment:2 LE]?
            IP_ADDR_ADD if plen >= netid::ADDR_ADD_PAYLOAD_LEN => {
                let prefix_len = *buf.as_ptr().add(netid::ADD_PREFIX_LEN_OFF);
                let owner_tag = u16::from_le_bytes([
                    *buf.as_ptr().add(netid::ADD_OWNER_TAG_OFF),
                    *buf.as_ptr().add(netid::ADD_OWNER_TAG_OFF + 1),
                ]);
                let flags = if plen > netid::ADD_FLAGS_OFF {
                    *buf.as_ptr().add(netid::ADD_FLAGS_OFF)
                } else {
                    0
                };
                let segment = if plen >= netid::ADD_SEGMENT_OFF + 2 {
                    u16::from_le_bytes([
                        *buf.as_ptr().add(netid::ADD_SEGMENT_OFF),
                        *buf.as_ptr().add(netid::ADD_SEGMENT_OFF + 1),
                    ])
                } else {
                    0
                };
                // A workload owner's install names its generation.
                if owner_tag != 0 && plen < netid::ADDR_ADD_OWNED_LEN {
                    let mut a16 = [0u8; 16];
                    a16.copy_from_slice(&buf[..16]);
                    addr_evt_refused(s, &a16, IP_ADDR_ADD, netid::refusal::OWNER);
                    count += 1;
                    continue;
                }
                let owner_gen = if owner_tag != 0 {
                    let g = netid::ADD_OWNER_GEN_OFF;
                    u32::from_le_bytes([buf[g], buf[g + 1], buf[g + 2], buf[g + 3]])
                } else {
                    0
                };
                addr_ctl_add(
                    s,
                    buf.as_ptr(),
                    prefix_len,
                    (owner_tag, owner_gen),
                    (flags, segment),
                    token,
                );
            }
            IP_OWNER_RESOLVER if plen >= netid::owner_resolver::OWNER => {
                let p = buf.get(..plen).unwrap_or(&[]);
                addr_ctl_owner_resolver(s, p);
            }
            // [addr:16][token:16]
            IP_ADDR_ARM | IP_ADDR_FENCE if plen >= netid::ADDR_TOKEN_PAYLOAD_LEN => {
                let mut a16 = [0u8; 16];
                let mut token = [0u8; 16];
                a16.copy_from_slice(&buf[..16]);
                token.copy_from_slice(&buf[netid::TOKEN_OFF..netid::TOKEN_OFF + 16]);
                if msg_type == IP_ADDR_ARM {
                    // `[auth_len:u16][auth]` after the token, under
                    // `arm_authority`.
                    let at = netid::ADDR_TOKEN_PAYLOAD_LEN;
                    let auth: &[u8] = if plen >= at + 2 {
                        let n = u16::from_le_bytes([buf[at], buf[at + 1]]) as usize;
                        buf.get(at + 2..at + 2 + n).unwrap_or(&[])
                    } else {
                        &[]
                    };
                    addr_ctl_arm(s, &a16, &token, auth);
                } else {
                    addr_ctl_fence(s, &a16, &token);
                }
            }
            // [addr:16]
            IP_ADDR_DEL if plen >= netid::ADDR_DEL_PAYLOAD_LEN => {
                let mut a16 = [0u8; 16];
                a16.copy_from_slice(&buf[..16]);
                addr_ctl_del(s, &a16);
            }
            _ => {}
        }
        count += 1;
    }
}

/// Serve every lane's commands in lane order: the node graph's lanes, which
/// attach first, then each workload's. The lane changes the kernel queued
/// are taken first, before any lane I/O, so a channel it freed and reused
/// within this tick is never touched by the lane that held it.
unsafe fn service_net_channels(s: &mut IpState) {
    lanes_take(s);
    let mut lane = 1u8;
    while lane <= s.lane_cap {
        if let Some(l) = lane_at(s, lane) {
            if l.active != 0 {
                s.net_in_chan = l.cmd;
                s.cur_lane = lane;
                service_net_channel(s);
            }
        }
        if lane == u8::MAX {
            break;
        }
        lane += 1;
    }
    s.net_in_chan = -1;
    s.cur_lane = 0;
}

/// False when the command names an endpoint another lane opened. One naming
/// an endpoint of the lane being served, or a slot of no lane (free, or
/// whose lane has gone), goes on to be answered as any stale handle is.
unsafe fn lane_may_command(s: &IpState, msg_type: u8, p: *const u8, plen: usize) -> bool {
    let idx = match msg_type {
        NET_CMD_SEND | NET_CMD_CLOSE | NET_CMD_RETX_RESEND if plen >= 2 => {
            u16::from_le_bytes([*p, *p.add(1)]) as usize
        }
        DG_CMD_SEND_TO | DG_CMD_CLOSE if plen >= 1 => *p as usize,
        _ => return true,
    };
    if idx >= s.tcp_conns.len() {
        return true;
    }
    let lane = (*s.tcp_conns.ptr(idx)).lane;
    lane == 0 || lane == s.cur_lane
}

/// Where a lane's bind lands, and as whom: `(owner_tag, local slot)`, or the
/// answer that refuses it.
///
/// A lane's bind is stamped with the lane's own owner, never with an owner
/// tag its payload names: a workload cannot bind as another — the same owner
/// `cmd_owner` presents for its later commands. The node owner's lane binds
/// on the wildcard (the node's shared addresses), any port. A workload's
/// listening bind (a nonzero port) must be one its owner is granted
/// (`OWNER_GRANTS`, kind `net.endpoint`): an owner granted nothing listens
/// nowhere. Granted, it is anchored at its owner's own address when the
/// owner holds one, and serves every address it holds of either family
/// (`bind_serves`); the grant is what lets an owner holding none listen on
/// the wildcard, unless its grants confine it to addresses of its own
/// (`OWN_ADDRESS`): then it listens nowhere (`ADDRESS_UNAVAILABLE`) until it
/// holds one, for its endpoints are no lease on the node's addresses.
/// Port 0 (an ephemeral source) is never a claim. An owner the kernel said
/// is draining binds nothing new.
unsafe fn lane_bind_target(s: &IpState, protocol: u8, port: u16) -> Result<(u16, u16), i8> {
    let Some(l) = lane_at(s, s.cur_lane).map(|l| *l) else {
        return Err(answer::DENIED as i8); // no such lane
    };
    if l.draining != 0 {
        return Err(answer::DENIED as i8); // a draining owner binds nothing new
    }
    if l.owner_slot == 0 {
        return Ok((0, LOCAL_SLOT_ANY));
    }
    let own = slot_for_owner(s, l.owner_slot);
    if port != 0 {
        let (granted, own_address) = owner_grants_for(s, l.owner_slot, l.owner_gen, protocol, port);
        if !granted {
            return Err(answer::DENIED as i8);
        }
        if own_address && own.is_none() {
            return Err(answer::ADDRESS_UNAVAILABLE as i8); // no address of its own yet
        }
    }
    Ok((l.owner_slot, own.unwrap_or(LOCAL_SLOT_ANY)))
}

/// Bytes of an owner's grants a bind reads at once.
const GRANTS_BUF: usize = 512;

/// Whether owner `(slot, gen)` is granted `(protocol, port)`, and whether
/// its grants confine it to addresses of its own. Grants past
/// [`GRANTS_BUF`] are not read, and a bind they would grant is refused.
unsafe fn owner_grants_for(
    s: &IpState,
    slot: u16,
    gen: u32,
    protocol: u8,
    port: u16,
) -> (bool, bool) {
    let mut arg = [0u8; 8];
    arg[0..2].copy_from_slice(&slot.to_le_bytes());
    arg[4..8].copy_from_slice(&gen.to_le_bytes());
    let mut grants = [0u8; GRANTS_BUF];
    let rc = ((*s.syscalls).provider_call)(
        -1,
        OWNER_GRANTS,
        arg.as_mut_ptr(),
        arg.len(),
        grants.as_mut_ptr(),
        grants.len(),
    );
    if rc < 0 {
        return (false, false);
    }
    let n = (rc as usize).min(GRANTS_BUF);
    let grants = grants.get(..n).unwrap_or(&[]);
    use abi::contracts::net::net_proto::grant;
    (
        grant::grants_endpoint(grants, protocol, port),
        grant::own_address(grants),
    )
}

/// Lanes attached now.
unsafe fn lanes_active(s: &IpState) -> u32 {
    let mut n = 0u32;
    let mut j = 1u8;
    while j <= s.lane_cap {
        if lane_at(s, j).is_some_and(|l| l.active != 0) {
            n += 1;
        }
        if j == u8::MAX {
            break;
        }
        j += 1;
    }
    n
}

/// A lane has just attached at index `lane`: it starts with nothing of the
/// last owner that held the index.
unsafe fn lane_opened(s: &mut IpState, lane: u8) {
    if let Some(st) = lane_state(s, lane) {
        st.bytes_read = 0;
        st.head_done = 0;
        st.dg_wait_ms = 0;
    }
}

/// Take the lane changes the kernel queued (`LANE_TAKE`): attach, detach
/// and drain as recorded.
unsafe fn lanes_take(s: &mut IpState) {
    let sys = &*s.syscalls;
    if s.lane_provider != 1 {
        return;
    }
    // Every change the kernel can have queued: an attach, a drain and a
    // detach per lane at most.
    let mut n = 0;
    while n < 3 * s.lane_cap as usize {
        let mut r = [0u8; net_lane::RECORD_LEN];
        let rc = (sys.provider_call)(
            -1,
            LANE_TAKE,
            r.as_mut_ptr(),
            net_lane::RECORD_LEN,
            core::ptr::null_mut(),
            0,
        );
        if rc != net_lane::RECORD_LEN as i32 {
            return;
        }
        let rd16 = |o: usize| u16::from_le_bytes([r[o], r[o + 1]]);
        let rd32 = |o: usize| [r[o], r[o + 1], r[o + 2], r[o + 3]];
        let owner_slot = rd16(net_lane::OFF_OWNER_SLOT);
        let owner_gen = u32::from_le_bytes(rd32(net_lane::OFF_OWNER_GEN));
        match r[net_lane::OFF_OP] {
            net_lane::OP_ATTACH => {
                let cmd = i32::from_le_bytes(rd32(net_lane::OFF_COMMANDS));
                let evt = i32::from_le_bytes(rd32(net_lane::OFF_EVENTS));
                let mut j = 1u8;
                while j <= s.lane_cap && lane_at(s, j).is_some_and(|l| l.active != 0) {
                    if j == u8::MAX {
                        break;
                    }
                    j += 1;
                }
                // A slot held by this generation: anything an earlier owner
                // of it left is released before the lane can bind.
                release_stale_owner(s, owner_slot, owner_gen);
                if let Some(l) = lane_at(s, j).filter(|l| l.active == 0) {
                    *l = NetLane {
                        active: 1,
                        key: r[net_lane::OFF_KEY],
                        owner_slot,
                        owner_gen,
                        cmd,
                        evt,
                        retx: u8::from(lane_retains(sys, evt)),
                        ..NetLane::EMPTY
                    };
                    lane_opened(s, j);
                    lane_take_rctx(s, j);
                    s.lane_attached = s.lane_attached.wrapping_add(1);
                    log_info(s, b"[ip] net lane attached");
                } else {
                    // The kernel admits no more lanes than this table holds.
                    log_error(s, b"[ip] net lane attach with no free lane");
                }
            }
            net_lane::OP_DETACH => {
                let mut j = 1u8;
                while j <= s.lane_cap {
                    let held = lane_at(s, j).is_some_and(|l| {
                        l.active != 0 && l.owner_slot == owner_slot && l.owner_gen == owner_gen
                    });
                    if held {
                        lane_close(s, j);
                        if let Some(l) = lane_at(s, j) {
                            *l = NetLane::EMPTY;
                        }
                        s.lane_detached = s.lane_detached.wrapping_add(1);
                        log_info(s, b"[ip] net lane detached");
                    }
                    if j == u8::MAX {
                        break;
                    }
                    j += 1;
                }
                owner_rctx_forget(s, owner_slot, owner_gen);
                // The owner is gone: what addresses it held leave with it.
                release_owner(s, owner_slot, owner_gen);
            }
            net_lane::OP_DRAIN => {
                let mut j = 1u8;
                while j <= s.lane_cap {
                    if let Some(l) = lane_at(s, j).filter(|l| {
                        l.active != 0 && l.owner_slot == owner_slot && l.owner_gen == owner_gen
                    }) {
                        l.draining = 1;
                    }
                    if j == u8::MAX {
                        break;
                    }
                    j += 1;
                }
            }
            _ => {}
        }
        n += 1;
    }
}

/// The owner contexts `OWNER_RESOLVER` delivered, one per lane at most.
unsafe fn owner_rctxs<'a>(s: &IpState) -> &'a mut [OwnerRctx] {
    if s.owner_rctx.is_null() {
        return &mut [];
    }
    core::slice::from_raw_parts_mut(s.owner_rctx, s.lane_cap as usize)
}

/// Lane `lane` just attached: it takes its owner's context, if one came.
unsafe fn lane_take_rctx(s: &mut IpState, lane: u8) {
    let Some(l) = lane_at(s, lane) else { return };
    let (slot, gen) = (l.owner_slot, l.owner_gen);
    if let Some(e) = owner_rctxs(s)
        .iter()
        .find(|e| e.len != 0 && e.owner_slot == slot && e.owner_gen == gen)
    {
        let n = (e.len as usize).min(l.rctx.len());
        l.rctx[..n].copy_from_slice(&e.ctx[..n]);
        l.rctx_len = n as u16;
        l.rctx_state = 1;
    }
}

/// The owner's lanes detached: its context goes with them.
unsafe fn owner_rctx_forget(s: &mut IpState, slot: u16, gen: u32) {
    for e in owner_rctxs(s).iter_mut() {
        if e.len != 0 && e.owner_slot == slot && e.owner_gen == gen {
            *e = OwnerRctx::EMPTY;
        }
    }
}

/// `OWNER_RESOLVER`: `[owner_slot u16][owner_gen u32]` then the context
/// (`[family u8][server 16][n][(len, name) × n]`; family 0 clears it). Kept
/// for the owner's lanes, attached now or later.
unsafe fn addr_ctl_owner_resolver(s: &mut IpState, p: &[u8]) {
    use netid::owner_resolver as orr;
    let (Some(&s0), Some(&s1), Some(g)) = (p.first(), p.get(1), p.get(2..orr::OWNER)) else {
        return;
    };
    let slot = u16::from_le_bytes([s0, s1]);
    let gen = u32::from_le_bytes([g[0], g[1], g[2], g[3]]);
    let ctx = p.get(orr::OWNER..).unwrap_or(&[]);
    let clear = ctx.first().is_none_or(|f| *f == 0) || ctx.len() < orr::HEAD;
    owner_rctx_forget(s, slot, gen);
    if !clear {
        let n = ctx.len().min(orr::CONTEXT_MAX);
        match owner_rctxs(s).iter_mut().find(|e| e.len == 0) {
            Some(e) => {
                e.owner_slot = slot;
                e.owner_gen = gen;
                e.ctx[..n].copy_from_slice(&ctx[..n]);
                e.len = n as u16;
            }
            None => log_error(s, b"[ip] owner resolver: no room for another owner"),
        }
    }
    // The owner's lanes attached already take it (or lose it) now.
    let mut j = 1u8;
    while j <= s.lane_cap {
        if let Some(l) = lane_at(s, j) {
            if l.active != 0 && l.owner_slot == slot && l.owner_gen == gen {
                l.rctx_state = 0;
                l.rctx_len = 0;
                lane_take_rctx(s, j);
            }
        }
        if j == u8::MAX {
            break;
        }
        j += 1;
    }
}

/// Close every endpoint lane `lane` opened: its workload has gone, and so
/// have the channels its events went to. A connection with a peer is reset.
/// Frames still queued for the lane's event channel are dropped, and dials it
/// parked on a lookup are cancelled: the kernel may hand that channel, and
/// the next lane this index, to another workload, which must receive nothing
/// of this one's.
unsafe fn lane_close(s: &mut IpState, lane: u8) {
    ev_discard_lane(s, lane);
    // The lane's resolver partition: its queries in flight are cancelled
    // and its answers forgotten, so the next workload on this lane index
    // inherits none of them.
    let (p0, pn) = dns_pending_part(s, lane);
    let mut d = p0;
    while d < p0 + pn {
        if dns_pending_at(s, d).flags & DNS_PEND_ACTIVE != 0 {
            resolver_clear(s, d);
        }
        d += 1;
    }
    let (c0, cn) = dns_cache_part(s, lane);
    let mut c = c0;
    while c < c0 + cn {
        *dns_cache_at(s, c) = DnsCacheEntry::EMPTY;
        c += 1;
    }
    let mut idx = 0;
    while idx < s.tcp_conns.len() {
        let (mine, live, dg) = {
            let c = &*s.tcp_conns.ptr(idx);
            (
                c.lane == lane,
                c.state != tcp::TcpState::Closed,
                c.is_datagram,
            )
        };
        if mine && live {
            let (remote_ip, state) = {
                let c = &*s.tcp_conns.ptr(idx);
                (c.remote_ip, c.state)
            };
            let synced = !matches!(
                state,
                tcp::TcpState::Listen | tcp::TcpState::SynSent | tcp::TcpState::SynReceived
            );
            if !dg && remote_ip != 0 && synced && !continuity::rst_gate(s, idx) {
                // A mirrored connection's RST waits until its standby holds
                // the reset: the slot is latched, inert, out of the lane,
                // and the sweep sends the RST and frees it (nobody to tell).
                let c = &mut *s.tcp_conns.ptr_mut(idx);
                c.state = tcp::TcpState::Closed;
                c.pending_close_notify = NOTIFY_RESET_QUIET;
                c.lane = 0;
                idx += 1;
                continue;
            }
            if !dg && remote_ip != 0 {
                let _ = send_tcp_control(s, idx, tcp::RST | tcp::ACK, false);
                if !matches!(
                    state,
                    tcp::TcpState::Listen | tcp::TcpState::SynSent | tcp::TcpState::SynReceived
                ) {
                    neighbour_unpin(s, remote_ip);
                }
            }
            conn_reset(s, idx);
        } else if mine {
            (*s.tcp_conns.ptr_mut(idx)).lane = 0;
        }
        idx += 1;
    }
}

/// Read and dispatch net protocol commands from the lane being served
/// (`cur_lane`, its commands on `net_in_chan`).
unsafe fn service_net_channel(s: &mut IpState) {
    if s.net_in_chan < 0 {
        return;
    }
    if lane_state(s, s.cur_lane).is_none() {
        return;
    }
    let sys = &*s.syscalls;

    // Pause command intake when outbound headroom is low: each
    // BIND / CONNECT / CLOSE produces a matching control event, and
    // reading more while we can't queue the responses just risks
    // overflow. The pause propagates backpressure into the
    // consumer's write to `net_in_chan`.
    if lane_intake_paused(s) {
        s.pend_txq_steps = s.pend_txq_steps.wrapping_add(1);
        return;
    }

    // Process up to 32 commands per step. Producers (http, etc.)
    // stage many MSS-sized CMD_SENDs in a single tick; this batch
    // limit caps single-connection throughput at one MSS per command,
    // sitting well below the burst-iteration limit on aarch64 yet
    // high enough to saturate gigabit.
    //
    // `frame` holds the largest record `net_in` accepts
    // (`NET_IN_ACCEPTS_RECORD`); the composer refuses a producer that
    // writes more. A command is looked at before it is taken: a `CMD_SEND`
    // goes to its connection only as far as the window and the block take
    // it (`send_take`), and stays on the channel — the lane reading nothing
    // past it — until the last of it has gone.
    //
    // The channel is polled before the frame buffer is touched, so a lane
    // with nothing queued costs a readiness query, not a cleared buffer.
    let ready = (sys.channel_poll)(s.net_in_chan, POLL_IN);
    if ready <= 0 || (ready as u32 & POLL_IN) == 0 {
        return;
    }
    let mut frame = [0u8; NET_IN_ACCEPTS_RECORD];
    let mut count = 0;
    while count < 32 {
        // Headroom check has to repeat every iteration: each command
        // synthesises a control event, and a once-per-call gate would
        // let a burst run the queue dry mid-loop.
        if lane_intake_paused(s) {
            break;
        }
        let (msg_type, plen) = net_peek_frame(sys, s.net_in_chan, frame.as_mut_ptr(), frame.len());
        if msg_type == 0 {
            break;
        }
        // Peeked, not taken: a command the gate holds back stays queued.
        if item_gate_closed(s) {
            if count == 0 {
                s.commands_starved = true;
            }
            break;
        }
        let buf = &frame[NET_FRAME_HDR..];
        if msg_type == NET_CMD_SEND && plen >= 3 {
            let conn_id = u16::from_le_bytes([*buf.as_ptr(), *buf.as_ptr().add(1)]) as usize;
            if conn_id < s.tcp_conns.len()
                && lane_may_command(s, msg_type, buf.as_ptr(), plen)
                && (state_allows_send((*s.tcp_conns.ptr(conn_id)).state)
                    || s.loopback_peer[conn_id] >= 0)
            {
                let done = lane_state(s, s.cur_lane).map_or(0, |st| st.head_done) as usize;
                let rest = (plen - 2).saturating_sub(done);
                let take = send_take(s, conn_id, rest);
                if take < rest {
                    if take != 0 {
                        // The part the connection can take goes now; the
                        // command stays for the rest.
                        {
                            let c = &mut *s.tcp_conns.ptr_mut(conn_id);
                            c.idle_timer = 0;
                            c.closewait_timer = 0;
                        }
                        send_cmd(s, conn_id, buf.as_ptr().add(2 + done), take);
                        if let Some(st) = lane_state(s, s.cur_lane) {
                            st.head_done += take as u32;
                        }
                    }
                    s.tcp_send_held = s.tcp_send_held.wrapping_add(1);
                    break;
                }
            }
        }
        // A datagram that cannot leave yet stays on the channel, peeked and
        // not taken, so its sender is held rather than its datagram lost:
        // while the last frame waits for the link, or while its next hop is
        // being resolved. One that can never leave is taken and answered.
        if msg_type == DG_CMD_SEND_TO && dg_send_waits(s, &buf[..plen]) {
            s.dg_send_held = s.dg_send_held.wrapping_add(1);
            break;
        }
        net_discard_frame(sys, s.net_in_chan, plen);
        let done = match lane_state(s, s.cur_lane) {
            Some(st) => {
                st.bytes_read = st.bytes_read.wrapping_add((NET_FRAME_HDR + plen) as u32);
                core::mem::replace(&mut st.head_done, 0) as usize
            }
            None => 0,
        };

        // A command naming an endpoint acts only on one its own lane
        // opened.
        if !lane_may_command(s, msg_type, buf.as_ptr(), plen) {
            s.lane_refused = s.lane_refused.wrapping_add(1);
            count += 1;
            continue;
        }

        match msg_type {
            NET_CMD_BIND => {
                // `[port: u16 LE][flags: u8][requester_tag: u16 LE]`,
                // answered on the tag. The bind is made as the owner the
                // kernel attests for the channel being served (`cmd_owner`),
                // never one the record names.
                use abi::contracts::net::net_proto::{bind_parts, malformed_bind_tag};
                if let Some(bind) = bind_parts(&buf[..plen]) {
                    let (port, req_flags, tag) = (bind.port, bind.flags, bind.requester_tag);
                    if req_flags & !net_flag::REQUESTABLE != 0 {
                        refuse_bind(s, answer::INVALID as i8, tag); // an undefined flag
                        count += 1;
                        continue;
                    }
                    let granted = grant_flags(s, req_flags);
                    if s.send_pool.grant() == 0 {
                        // No block to hold what a stream sends.
                        refuse_bind(s, answer::WRONG_MODE as i8, tag);
                        count += 1;
                        continue;
                    }
                    // A lane binds as its own owner (`lane_bind_target`), at
                    // the address slot that names.
                    let (owner_tag, target_slot) = match lane_bind_target(
                        s,
                        abi::contracts::net::net_proto::grant::PROTO_TCP,
                        port,
                    ) {
                        Ok(t) => t,
                        Err(answer) => {
                            log_info(s, b"[ip] net bind: lane bind refused");
                            refuse_bind(s, answer, tag);
                            count += 1;
                            continue;
                        }
                    };
                    // Idempotent bind: if a TCP listener for this
                    // `(port, target_slot)` already exists, re-emit MSG_BOUND
                    // for it. The BSD-accept path keeps the listener in
                    // `Listen` across accepted connections, so a defensive
                    // re-bind from a caller would otherwise grow a duplicate
                    // listener every cycle and exhaust MAX_TCP_CONNS. The slot
                    // axis is part of the key so the same port bound at two
                    // owned addresses stays two distinct listeners.
                    // The listener list is the whole search space, and
                    // datagram endpoints are never on it, so a UDP slot on
                    // the same port cannot satisfy a TCP bind.
                    // A listener another lane holds on an overlapping address
                    // refuses the bind: both would be offered its SYNs, and
                    // one would take connections meant for the other.
                    let mut existing: Option<usize> = None;
                    let mut taken = false;
                    let mut li = 0;
                    while li < MAX_LISTENERS {
                        let e = s.listeners[li];
                        if e != 0 {
                            let idx = (e - 1) as usize;
                            let conn = &*s.tcp_conns.ptr(idx);
                            if conn.state == tcp::TcpState::Listen
                                && !conn.is_datagram
                                && conn.local_port == port
                            {
                                if conn.lane != s.cur_lane {
                                    if binds_overlap(
                                        s,
                                        conn.local_slot,
                                        conn.owner_tag,
                                        target_slot,
                                        owner_tag,
                                    ) {
                                        taken = true;
                                        break;
                                    }
                                } else if conn.local_slot == target_slot {
                                    existing = Some(idx);
                                    break;
                                }
                            }
                        }
                        li += 1;
                    }
                    if taken {
                        log_info(s, b"[ip] net bind: port held by another lane");
                        refuse_bind(s, answer::ADDRESS_IN_USE as i8, tag);
                    } else if let Some(idx) = existing {
                        log_info(s, b"[ip] net bind: existing listener");
                        (*s.tcp_conns.ptr_mut(idx)).flags = granted;
                        net_send_bound(s, idx as u16, &bind);
                    } else {
                        let found = alloc_free_slot(s);
                        if let Some(ci) = found {
                            let conn = &mut *s.tcp_conns.ptr_mut(ci);
                            conn.state = tcp::TcpState::Listen;
                            conn.local_port = port;
                            conn.remote_ip = 0;
                            conn.remote_port = 0;
                            conn.retransmit_timer = 0;
                            // Wildcard (host) or the owner's own slot.
                            // Reset explicitly — this path reuses a slot
                            // without a full `TcpConn::new()`.
                            conn.local_slot = target_slot;
                            conn.owner_tag = owner_tag;
                            conn.lane = s.cur_lane;
                            conn.flags = granted;
                            conn_index_insert(s, ci);
                            log_info(s, b"[ip] net bind");
                            net_send_bound(s, ci as u16, &bind);
                        } else {
                            log_info(s, b"[ip] net bind: no free conn");
                            refuse_bind(s, answer::NO_MEMORY as i8, tag);
                        }
                    }
                } else {
                    // Not a bind: refused on the tag its last bytes spell.
                    let tag = malformed_bind_tag(&buf[..plen]);
                    refuse_bind(s, answer::INVALID as i8, tag);
                }
            }
            NET_CMD_CONNECT_TO => {
                // Stream surface: open a TCP outbound connection to a
                // target: `[sock_type][flags][af][port: u16 LE][addr…][dial]`.
                // Only TCP is accepted here; UDP uses the `datagram`
                // surface (`CMD_DG_BIND` + `CMD_DG_SEND_TO`).
                use abi::contracts::net::net_proto::{
                    malformed_connect_to_dial, read_connect_to, ConnectTo, Target,
                    CONNECT_GIVE_UP_MS,
                };
                s.dial_by_ms = (dev_millis(sys) as u32).wrapping_add(CONNECT_GIVE_UP_MS);
                match read_connect_to(&buf[..plen]) {
                    Some(ConnectTo {
                        sock_type,
                        flags,
                        port,
                        target,
                        dial,
                    }) => {
                        let granted = grant_flags(s, flags);
                        if sock_type != SOCK_TYPE_STREAM || flags & !net_flag::REQUESTABLE != 0 {
                            refuse_dial(s, answer::INVALID as i8, dial);
                        } else if s.send_pool.grant() == 0 {
                            // No block to hold what this stream sends.
                            refuse_dial(s, answer::WRONG_MODE as i8, dial);
                        } else {
                            s.dial_flags = granted;
                            match target {
                                Target::V4(a) => {
                                    connect_v4(s, u32::from_be_bytes(a), port, dial);
                                }
                                // IPv6 (`v6t.rs`): dialled from an IPv6
                                // address of the dialler's own, through the
                                // peer's stand-in.
                                Target::V6(a) => match lane_source(s, s.cur_lane, true) {
                                    Err(e) => {
                                        refuse_dial(s, e, dial);
                                    }
                                    Ok(_) => match v6t::dial(s, &a) {
                                        Some(standin) => connect_v4_to(s, standin, port, dial),
                                        // Not a unicast address, or no peer room.
                                        None => {
                                            refuse_dial(s, answer::UNREACHABLE as i8, dial);
                                        }
                                    },
                                },
                                Target::Name(name) => {
                                    connect_by_name(s, name, port, dial);
                                }
                            }
                        }
                    }
                    None => {
                        // Malformed: a truncated address, an unknown family,
                        // a name past the ceiling, no dial id. INVALID goes
                        // to the dial the record's last bytes spell, as
                        // `read_connect_to` states.
                        let dial = malformed_connect_to_dial(&buf[..plen]);
                        refuse_dial(s, answer::INVALID as i8, dial);
                    }
                }
                s.dial_flags = 0;
            }
            NET_CMD_SEND => {
                // Stream surface: send TCP payload.
                // Payload: `[conn_id: u16 LE][data...]`. A single CMD_SEND
                // can carry many MSS; `send_cmd` segments into MSS-sized
                // writes against the peer window and stages the rest in
                // the connection's block (`send_take` found room for it
                // before the command was taken; `done` of it went earlier).
                if plen >= 3 + done {
                    let conn_id =
                        u16::from_le_bytes([*buf.as_ptr(), *buf.as_ptr().add(1)]) as usize;
                    if conn_id < s.tcp_conns.len()
                        && (state_allows_send((*s.tcp_conns.ptr(conn_id)).state)
                            || s.loopback_peer[conn_id] >= 0)
                    {
                        // A payload the consumer sends is activity for the
                        // idle close, whether or not it ships now, and a
                        // consumer still writing after the peer's FIN is
                        // not one that forgot to close.
                        {
                            let c = &mut *s.tcp_conns.ptr_mut(conn_id);
                            c.idle_timer = 0;
                            c.closewait_timer = 0;
                        }
                        send_cmd(s, conn_id, buf.as_ptr().add(2 + done), plen - 2 - done);
                        s.tx_cmd_items = s.tx_cmd_items.wrapping_add(1);
                    }
                    // Conn not in a sendable state — drop. Upstream owns
                    // re-delivery (CMD_CLOSE raced CMD_SEND, or peer RST'd
                    // before delivery).
                }
            }
            NET_CMD_RETX_RESEND => {
                // The consumer's answer to MSG_RETX_REQUEST, on a connection
                // granted `RETX` only: `[conn_id: u16 LE][seq: u32 LE][data...]`.
                if let Some((conn_id, seq, data)) =
                    abi::contracts::net::stream_retx::resend_parts(&buf[..plen])
                {
                    let conn_id = conn_id as usize;
                    if conn_id < s.tcp_conns.len()
                        && (*s.tcp_conns.ptr(conn_id)).flags & net_flag::RETX != 0
                    {
                        resend_cmd_payload(s, conn_id, seq, data.as_ptr(), data.len());
                    }
                }
            }
            NET_CMD_CLOSE => {
                // Payload: `[conn_id: u16 LE][how: u8]`. An orderly close
                // waits for the connection's staged bytes to go (RFC 9293
                // §3.10.4: CLOSE after every queued SEND) and for the FIN
                // frame to be queued; until then it is owed, and the push
                // queue pays it (`push_staged`). An abort goes now,
                // whatever is staged.
                if let Some((conn_id, abort)) =
                    abi::contracts::net::net_proto::close_parts(&buf[..plen])
                {
                    let conn_id = conn_id as usize;
                    if conn_id < s.tcp_conns.len() {
                        let owed = !abort && sbuf_staged(s, conn_id) != 0;
                        if (owed || !process_cmd_close(s, conn_id, abort))
                            && conn_id < s.tcp_conns.len()
                        {
                            (*s.tcp_conns.ptr_mut(conn_id)).fin_pending = true;
                            push_enqueue(s, conn_id);
                        }
                    }
                }
            }
            DG_CMD_BIND => {
                // datagram bind. Payload: `[port: u16 LE][flags: u8]
                // [requester_tag: u16 LE]`. Port 0 requests ephemeral
                // allocation. Provider responds with MSG_DG_BOUND [ep_id,
                // local_port, tag], or a refusal on NO_ENDPOINT and the
                // tag. The endpoint is
                // bound as the owner the kernel attests for the channel
                // being served (`cmd_owner`), as a stream bind is.
                if let Some((req_port, flags, tag)) =
                    abi::contracts::net::datagram::bind_parts(&buf[..plen])
                {
                    // A lane binds as its own owner (`lane_bind_target`), at
                    // the address slot that names, before a port is drawn: a
                    // bind that is going to be refused must not consume an
                    // ephemeral allocation. An ephemeral request (port 0)
                    // claims no endpoint and is admitted as such.
                    let (owner_tag, target_slot) = match lane_bind_target(
                        s,
                        abi::contracts::net::net_proto::grant::PROTO_UDP,
                        req_port,
                    ) {
                        Ok(t) => t,
                        Err(answer) => {
                            log_info(s, b"[ip] dg bind: lane bind refused");
                            dg_refuse_bind(s, answer, tag);
                            count += 1;
                            continue;
                        }
                    };
                    // A lane holds at most its quota of endpoints: the
                    // endpoint id is a u8 every lane draws from, so one
                    // consumer cannot take the ids the others need.
                    if lane_endpoint_count(s, s.cur_lane) >= s.lane_endpoints as usize
                        && dg_bind_existing(s, req_port, s.cur_lane).is_none()
                    {
                        s.lane_ep_refused = s.lane_ep_refused.wrapping_add(1);
                        dg_refuse_bind(s, answer::TOO_MANY_OPEN as i8, tag);
                        count += 1;
                        continue;
                    }
                    let port = if req_port == 0 {
                        // Collision-aware: `next_port` probes the live table
                        // for every candidate, so an ephemeral bind cannot
                        // land on a port another endpoint already holds.
                        match next_port(s) {
                            Some(p) => p,
                            None => {
                                log_info(s, b"[ip] dg bind: no ephemeral port");
                                dg_refuse_bind(s, answer::ADDRESS_UNAVAILABLE as i8, tag);
                                count += 1;
                                continue;
                            }
                        }
                    } else {
                        req_port
                    };

                    // Bind admission. A datagram endpoint's local identity is
                    // `(protocol, local_port, local_slot)`; the owner stamp
                    // distinguishes a retry by the holder from a second
                    // claimant. Two endpoints on the same port at two distinct
                    // concrete address slots are genuinely distinct sockets and
                    // both stand; anything whose reachability overlaps is a
                    // conflict, because delivery picks one and the other would
                    // silently never receive.
                    match dg_bind_admission(s, port, target_slot, owner_tag, s.cur_lane) {
                        DgBind::Existing(idx) => {
                            log_info(s, b"[ip] dg bind: existing endpoint");
                            dg_send_bound(s, idx as u8, port, tag);
                            count += 1;
                            continue;
                        }
                        DgBind::Conflict => {
                            log_info(s, b"[ip] dg bind: in use");
                            s.drops.dg_bind_conflict = s.drops.dg_bind_conflict.wrapping_add(1);
                            dg_refuse_bind(s, answer::ADDRESS_IN_USE as i8, tag);
                            count += 1;
                            continue;
                        }
                        DgBind::Fresh => {}
                    }

                    match alloc_dg_slot(s) {
                        Some(ci) => {
                            let conn = &mut *s.tcp_conns.ptr_mut(ci);
                            *conn = tcp::TcpConn::new();
                            conn.state = tcp::TcpState::Listen;
                            conn.local_port = port;
                            conn.is_datagram = true;
                            conn.dg_wait =
                                flags & abi::contracts::net::datagram::BIND_FLAG_WAIT_SENDABLE != 0;
                            // Wildcard (host) or the owner's own slot; the
                            // wildcard endpoint is not served on owned
                            // secondaries (see `process_udp_packet`).
                            conn.local_slot = target_slot;
                            conn.owner_tag = owner_tag;
                            conn.lane = s.cur_lane;
                            conn_index_insert(s, ci);
                            dg_index_refresh(s, ci);
                            log_info(s, b"[ip] dg bind");
                            dg_send_bound(s, ci as u8, port, tag);
                        }
                        None => {
                            log_info(s, b"[ip] dg bind: no free conn");
                            dg_refuse_bind(s, answer::NO_MEMORY as i8, tag);
                        }
                    }
                } else {
                    // Not a bind: refused INVALID on the tag it ends with,
                    // as a malformed dial is, so its requester is answered.
                    let tag = abi::contracts::net::datagram::malformed_bind_tag(&buf[..plen]);
                    dg_refuse_bind(s, answer::INVALID as i8, tag);
                }
            }
            DG_CMD_SEND_TO => {
                s.drops.dg_cmd_rx = s.drops.dg_cmd_rx.wrapping_add(1);
                // datagram send. IPv4 payload:
                //   [ep_id:1][af:1=4][dst_addr:4 BE][dst_port:2 LE][data...]
                // Name payload:
                //   [ep_id:1][af:1=1][len:1][name…][dst_port:2 LE][data...]
                let bp = buf.as_ptr();
                let dest_off = 1;
                let commander = cmd_owner(s);
                if plen > dest_off {
                    let ep_id = *bp as usize;
                    let af = *bp.add(dest_off);
                    // The endpoint is admitted before the destination is
                    // read: `ep_id` is an index, the channel's owner is the
                    // authority, and a consumer that does not hold the endpoint gets
                    // neither a datagram out nor a name lookup out of it.
                    let source_port = if ep_id >= MAX_DG_ENDPOINTS {
                        dg_send_error(s, ep_id as u8, answer::WRONG_MODE as i8);
                        None
                    } else {
                        let conn = &*s.tcp_conns.ptr(ep_id);
                        if !(conn.is_datagram && conn.state == tcp::TcpState::Listen) {
                            // The slot exists but holds no live datagram
                            // endpoint: a stale handle whose endpoint was
                            // closed, or a slot that was never bound.
                            s.drops.dg_ep_unowned = s.drops.dg_ep_unowned.wrapping_add(1);
                            dg_send_error(s, ep_id as u8, answer::BAD_HANDLE as i8);
                            None
                        } else if conn.owner_tag != commander {
                            // A live endpoint reached by a consumer that does
                            // not hold it.
                            s.drops.dg_ep_perm = s.drops.dg_ep_perm.wrapping_add(1);
                            dg_send_error(s, ep_id as u8, answer::DENIED as i8);
                            None
                        } else {
                            Some(conn.local_port)
                        }
                    };
                    // Destination: `(host-order address, port, data offset)`, or
                    // `None` when this datagram goes nowhere — an address family
                    // this stack does not serve (answered WRONG_MODE), a
                    // truncated record, or a name not yet in hand (the lookup
                    // starts and the datagram is dropped for the sender to
                    // retransmit).
                    let dest: Option<(u32, u16, usize)> = if source_port.is_none() {
                        None
                    } else if af == DG_AF_INET {
                        if plen >= dest_off + DG_V4_DEST_LEN {
                            let ap = bp.add(dest_off + 1);
                            let dst_ip =
                                u32::from_be_bytes([*ap, *ap.add(1), *ap.add(2), *ap.add(3)]);
                            let dst_port = u16::from_le_bytes([*ap.add(4), *ap.add(5)]);
                            // The node's own addresses and 127.0.0.1 are
                            // delivered in-module; a stand-in or any other
                            // address no datagram can go to is refused.
                            if local_delivery_slot(s, dst_ip).is_some()
                                || wire_destination(dst_ip, true)
                            {
                                Some((dst_ip, dst_port, dest_off + DG_V4_DEST_LEN))
                            } else {
                                dg_send_error(s, ep_id as u8, answer::INVALID as i8);
                                None
                            }
                        } else {
                            None
                        }
                    } else if af == abi::contracts::net::datagram::AF_INET6 {
                        // To an IPv6 peer, through its stand-in (`v6t.rs`).
                        if plen >= dest_off + 1 + 16 + 2 {
                            let mut a6 = [0u8; 16];
                            a6.copy_from_slice(&buf[dest_off + 1..dest_off + 17]);
                            let dst_port =
                                u16::from_le_bytes([buf[dest_off + 17], buf[dest_off + 18]]);
                            // The endpoint must have an IPv6 address to
                            // send from before a peer entry is made for it.
                            match endpoint_source(s, ep_id, true, 0)
                                .ok()
                                .and_then(|_| v6t::dial(s, &a6))
                            {
                                Some(standin) => Some((standin, dst_port, dest_off + 19)),
                                None => {
                                    dg_send_error(s, ep_id as u8, answer::UNREACHABLE as i8);
                                    None
                                }
                            }
                        } else {
                            None
                        }
                    } else if af == DG_AF_NAME {
                        let name_len = if plen > dest_off + 1 {
                            buf[dest_off + 1] as usize
                        } else {
                            0
                        };
                        let name_end = dest_off + 2 + name_len;
                        if name_len == 0 || plen < name_end + 2 {
                            None
                        } else {
                            let name = &buf[dest_off + 2..name_end];
                            let dst_port = u16::from_le_bytes([buf[name_end], buf[name_end + 1]]);
                            resolve_for_datagram(s, name).map(|ip| (ip, dst_port, name_end + 2))
                        }
                    } else {
                        dg_send_error(s, ep_id as u8, answer::WRONG_MODE as i8);
                        None
                    };
                    if let (Some(local_port), Some((dst_ip, dst_port, data_off))) =
                        (source_port, dest)
                    {
                        let udp_data = bp.add(data_off);
                        let udp_len = plen - data_off;
                        let _ = local_port;
                        let rv = match dg_route(s, ep_id, dst_ip, dst_port) {
                            Ok(to) => send_udp_data(s, &to, udp_data, udp_len),
                            Err(e) => e,
                        };
                        if rv != 0 {
                            dg_send_error(s, ep_id as u8, rv);
                        }
                    }
                }
            }
            DG_CMD_CLOSE => {
                // datagram close. Payload: `[ep_id: u8]`, from a channel of
                // the endpoint's owner.
                if plen == abi::contracts::net::datagram::CLOSE_LEN {
                    let ep_id = buf[0] as usize;
                    let commander = cmd_owner(s);
                    let live = ep_id < MAX_DG_ENDPOINTS && {
                        let conn = &*s.tcp_conns.ptr(ep_id);
                        conn.is_datagram && conn.state == tcp::TcpState::Listen
                    };
                    let owned = live && (*s.tcp_conns.ptr(ep_id)).owner_tag == commander;
                    if owned {
                        conn_reset(s, ep_id);
                        dg_send_closed(s, ep_id as u8);
                    } else if live {
                        s.drops.dg_ep_perm = s.drops.dg_ep_perm.wrapping_add(1);
                        dg_send_error(s, ep_id as u8, answer::DENIED as i8);
                    } else {
                        // A close naming a slot that is not a live endpoint
                        // is answered rather than silently absorbed: the
                        // counter is what distinguishes a consumer's own
                        // duplicate close from a probe across the shared
                        // command channel.
                        s.drops.dg_ep_unowned = s.drops.dg_ep_unowned.wrapping_add(1);
                        dg_send_error(s, ep_id as u8, answer::BAD_HANDLE as i8);
                    }
                }
            }
            _ => {}
        }
        count += 1;
    }
}

// ============================================================================
// Outbound connect and the stub resolver
// ============================================================================

/// Open a TCP connection to a literal address (host order, as `remote_ip`
/// holds it). A connect to this host's own address is served in-module by
/// the local-delivery fastpath; anything else takes a slot, an ephemeral
/// port and a SYN. A failure is `dial`'s `MSG_ERROR`.
unsafe fn connect_v4(s: &mut IpState, ip: u32, port: u16, dial: Dial) {
    // A dial to a service address goes to one of its backends, chosen once
    // for the stream's lifetime, before the same-node check: a backend on
    // this node is reached directly. The stream reports the service address
    // as its peer.
    if let Some(v) = service::lookup(s, POLICY_PROTO_TCP, ip, port) {
        let Some((addr, bport)) = service::pick(s, v, service::salt(s), port) else {
            refuse_dial(s, answer::REFUSED as i8, dial); // no backends
            return;
        };
        s.dial_vip = ip;
        s.dial_vport = port;
        connect_v4_to(s, addr, bport, dial);
        s.dial_vip = 0;
        s.dial_vport = 0;
        return;
    }
    connect_v4_to(s, ip, port, dial);
}

/// Stamp the connection a dial made with the service address it was
/// translated from, if any.
unsafe fn stamp_dial(s: &mut IpState, idx: usize) {
    if s.dial_vip != 0 && idx < s.tcp_conns.len() {
        let c = &mut *s.tcp_conns.ptr_mut(idx);
        c.svc_vip = s.dial_vip;
        c.svc_vport = s.dial_vport;
    }
}

/// [`connect_v4`] after translation.
unsafe fn connect_v4_to(s: &mut IpState, ip: u32, port: u16, dial: Dial) {
    // LOCAL-DELIVERY FASTPATH: a connect to this host's own address (or
    // 127.0.0.1) is served entirely in-module — see `loopback_peer`.
    if let Some(dst_slot) = local_delivery_slot(s, ip) {
        connect_loopback(s, dst_slot, port, dial);
        return;
    }
    // Only `v6t::dial` names a stand-in; a literal in that space, or any
    // other address no connection can be made to, is refused.
    if !v6t::is_peer(ip) && !wire_destination(ip, false) {
        refuse_dial(s, answer::INVALID as i8, dial);
        return;
    }

    // A workload's dial inside its cluster prefixes leaves from its own
    // address; anything else (and the node's own dials) from the primary;
    // a dial to an IPv6 peer from an IPv6 address of the dialler's own
    // (`lane_source`).
    let src_slot = match source_for(s, s.cur_lane, ip) {
        Ok(slot) => slot,
        Err(e) => {
            refuse_dial(s, e, dial);
            return;
        }
    };
    let Some(ci) = alloc_free_slot(s) else {
        refuse_dial(s, answer::NO_MEMORY as i8, dial);
        return;
    };
    if !ensure_isn_secret(s) {
        // RETRY — entropy may arrive later; the caller may retry, but the
        // stack will not substitute a predictable sequence in the meantime.
        refuse_dial(s, answer::RETRY as i8, dial);
        return;
    }
    let Some(local_port) = next_port(s) else {
        // ADDRESS_UNAVAILABLE — no ephemeral port available.
        refuse_dial(s, answer::ADDRESS_UNAVAILABLE as i8, dial);
        return;
    };
    // The source slot is set concretely so the peer's replies match on the
    // demux axis. Reset explicitly — this path reuses a slot in place.
    // A workload's stream is judged at its connect, from the workload's own
    // address (what the host's forward hook would see before any source
    // translation). Refused as a locally dropped packet is: DENIED.
    if lane_is_workload(s, s.cur_lane) {
        let src = match lane_owner_slot(s, s.cur_lane) {
            LOCAL_SLOT_ANY => s.local_ip,
            slot => local_ip_for_slot(s, slot),
        };
        if !policy_allows(s, src, ip, POLICY_PROTO_TCP, port) {
            conn_reset(s, ci);
            refuse_dial(s, answer::DENIED as i8, dial);
            return;
        }
    }
    let iss = compute_iss(s, local_ip_for_slot(s, src_slot), local_port, ip, port);

    let conn = &mut *s.tcp_conns.ptr_mut(ci);
    conn.state = tcp::TcpState::SynSent;
    conn.remote_ip = ip;
    conn.remote_port = port;
    conn.local_port = local_port;
    conn.local_slot = src_slot;
    conn.dial = dial;
    conn.dial_by_ms = s.dial_by_ms;
    conn.flags = s.dial_flags;
    // The lane whose command this is: the connection's events go to it.
    conn.lane = s.cur_lane;
    conn.svc_vip = s.dial_vip;
    conn.svc_vport = s.dial_vport;
    conn.iss = iss;
    conn.snd_nxt = iss;
    conn.snd_una = iss;
    conn.rcv_wnd = 512;
    conn.retransmit_timer = 0;
    conn_index_insert(s, ci);

    send_tcp_control(s, ci, tcp::SYN, false);
}

/// True once `deadline_ms` has passed, wrap-safe over the 32-bit
/// millisecond clock.
#[inline(always)]
fn deadline_passed(now_ms: u32, deadline_ms: u32) -> bool {
    (now_ms.wrapping_sub(deadline_ms) as i32) >= 0
}

/// The server the node's own named dials are resolved at: `resolver` when
/// set, otherwise the one the DHCP lease supplied. 0 when neither is known.
#[inline(always)]
fn resolver_server(s: &IpState) -> u32 {
    if s.resolver != 0 {
        s.resolver
    } else {
        s.dns_server
    }
}

/// Lane `lane`'s name service: the server its owner's context named and its
/// search list (`[n][(len, name) × n]`), as `OWNER_RESOLVER` delivered it;
/// the node's own upstream and no search list for a node lane, or an
/// owner that has none.
unsafe fn lane_resolver<'a>(s: &IpState, lane: u8) -> (u32, &'a [u8]) {
    let node = (resolver_server(s), &[][..]);
    let Some(st) = lane_at(s, lane) else {
        return node;
    };
    if st.rctx_state != 1 || (st.rctx_len as usize) < netid::owner_resolver::HEAD {
        return node;
    }
    let server = u32::from_be_bytes([st.rctx[1], st.rctx[2], st.rctx[3], st.rctx[4]]);
    let search = st.rctx.get(17..st.rctx_len as usize).unwrap_or(&[]);
    (server, search)
}

/// Name `i` of a search list (`[n][(len, name) × n]`).
fn search_at(list: &[u8], i: usize) -> Option<&[u8]> {
    let n = *list.first()? as usize;
    if i >= n {
        return None;
    }
    let mut at = 1;
    let mut k = 0;
    loop {
        let len = *list.get(at)? as usize;
        if k == i {
            return list.get(at + 1..at + 1 + len);
        }
        at += 1 + len;
        k += 1;
    }
}

/// The name pending entry `e` asks for: as dialled, or expanded with the
/// owner's search list. Its length in `out`, 0 when it does not fit.
unsafe fn query_name(s: &IpState, e: &DnsPending, out: &mut [u8; DNS_NAME_CAP]) -> usize {
    let name = e.name.get(..e.name_len as usize).unwrap_or(&[]);
    let mut n = 0;
    for b in name {
        if let Some(d) = out.get_mut(n) {
            *d = *b;
        }
        n += 1;
    }
    if e.search != SEARCH_BARE {
        let (_, list) = lane_resolver(s, e.lane);
        let Some(suffix) = search_at(list, e.search as usize) else {
            return 0;
        };
        if n + 1 + suffix.len() > DNS_NAME_CAP {
            return 0;
        }
        if let Some(d) = out.get_mut(n) {
            *d = b'.';
        }
        n += 1;
        for b in suffix {
            if let Some(d) = out.get_mut(n) {
                *d = *b;
            }
            n += 1;
        }
    }
    n.min(DNS_NAME_CAP)
}

/// The search expansion a dial of `name` starts with: the owner's first
/// search name for a relative name (fewer than five dots, the convention a
/// cluster's name service is configured for), the name as dialled for an
/// absolute one or an owner with no search list.
unsafe fn first_search(s: &IpState, lane: u8, name: &[u8], absolute: bool) -> u8 {
    let (_, list) = lane_resolver(s, lane);
    let dots = name.iter().filter(|&&c| c == b'.').count();
    if absolute || dots >= 5 || search_at(list, 0).is_none() {
        SEARCH_BARE
    } else {
        0
    }
}

/// The next expansion after `search` fails, or None when the name as
/// dialled has been tried.
unsafe fn next_search(s: &IpState, lane: u8, search: u8) -> Option<u8> {
    if search == SEARCH_BARE {
        return None;
    }
    let (_, list) = lane_resolver(s, lane);
    let next = search as usize + 1;
    if search_at(list, next).is_some() && next < SEARCH_BARE as usize {
        Some(next as u8)
    } else {
        Some(SEARCH_BARE)
    }
}

/// Bring a dialled name into the form the tables hold: lowercase, one
/// trailing dot dropped, within `DNS_NAME_CAP`, and made of labels that
/// encode. Returns the length in `out`, or 0 when the name is refused.
unsafe fn resolver_normalise(name: &[u8], out: &mut [u8; DNS_NAME_CAP]) -> usize {
    let n = dns_wire::copy_name_lower(out.as_mut_ptr(), DNS_NAME_CAP, name.as_ptr(), name.len());
    if n == 0 {
        return 0;
    }
    let mut labels = [0u8; DNS_NAME_CAP + 2];
    if dns_wire::encode_name(out.as_ptr(), n, labels.as_mut_ptr()) == 0 {
        return 0;
    }
    n
}

/// Byte equality of a table entry's name with `name`.
#[inline(always)]
fn entry_name_is(entry_name: &[u8; DNS_NAME_CAP], entry_len: u8, name: &[u8]) -> bool {
    usize::from(entry_len) == name.len() && entry_name.get(..name.len()) == Some(name)
}

/// Copy `name` into an entry's name field, zero-filled; the length.
#[inline(always)]
fn entry_name_set(entry_name: &mut [u8; DNS_NAME_CAP], name: &[u8]) -> u8 {
    let mut i = 0;
    while i < DNS_NAME_CAP {
        entry_name[i] = match name.get(i) {
            Some(b) => *b,
            None => 0,
        };
        i += 1;
    }
    name.len().min(DNS_NAME_CAP) as u8
}

/// The cached address for `name` in `lane`'s partition, unless the entry
/// has expired. An owner reads only its own answers.
unsafe fn dns_cache_get(s: &IpState, lane: u8, name: &[u8], now_ms: u32) -> Option<u32> {
    let (c0, cn) = dns_cache_part(s, lane);
    let mut i = c0;
    while i < c0 + cn {
        let e = dns_cache_at(s, i);
        if e.name_len != 0
            && entry_name_is(&e.name, e.name_len, name)
            && !deadline_passed(now_ms, e.expires_ms)
        {
            let addr = e.addr;
            if e.once != 0 {
                *e = DnsCacheEntry::EMPTY;
            }
            return Some(addr);
        }
        i += 1;
    }
    None
}

/// Record an answer in `lane`'s partition. The name's own entry is
/// refreshed if it has one; otherwise an empty or expired entry is taken,
/// and failing that the entry nearest its expiry is replaced. The TTL is
/// clamped by the policy constants, and a zero TTL is held for one use
/// within `DNS_QUERY_TIMEOUT_MS`.
unsafe fn dns_cache_put(
    s: &mut IpState,
    lane: u8,
    name: &[u8],
    addr: u32,
    ttl_s: u32,
    now_ms: u32,
) {
    let (c0, cn) = dns_cache_part(s, lane);
    if cn == 0 {
        return;
    }
    let once = ttl_s == 0;
    let expires_ms = if once {
        now_ms.wrapping_add(DNS_QUERY_TIMEOUT_MS)
    } else {
        now_ms.wrapping_add(
            ttl_s
                .clamp(DNS_TTL_MIN_S, DNS_TTL_MAX_S)
                .saturating_mul(1000),
        )
    };

    let mut victim = c0;
    let mut victim_left = u32::MAX;
    let mut i = c0;
    while i < c0 + cn {
        let e = dns_cache_at(s, i);
        if e.name_len == 0 || deadline_passed(now_ms, e.expires_ms) {
            if victim_left != 0 {
                victim = i;
                victim_left = 0;
            }
        } else if entry_name_is(&e.name, e.name_len, name) {
            victim = i;
            break;
        } else {
            let left = e.expires_ms.wrapping_sub(now_ms);
            if left < victim_left {
                victim = i;
                victim_left = left;
            }
        }
        i += 1;
    }
    let e = dns_cache_at(s, victim);
    e.name_len = entry_name_set(&mut e.name, name);
    e.once = u8::from(once);
    e.addr = addr;
    e.expires_ms = expires_ms;
}

/// Dial a name: from the cache when it is in hand, otherwise parked on a
/// lookup until the answer lands. A refusal or failure is `dial`'s
/// `MSG_ERROR`.
unsafe fn connect_by_name(s: &mut IpState, name: &[u8], port: u16, dial: Dial) {
    s.dial_absolute = name.last() == Some(&b'.');
    let mut held = [0u8; DNS_NAME_CAP];
    let len = resolver_normalise(name, &mut held);
    let Some(name) = held.get(..len).filter(|_| len != 0) else {
        refuse_dial(s, answer::INVALID as i8, dial);
        return;
    };
    let now_ms = dev_millis(&*s.syscalls) as u32;
    if let Some(ip) = dns_cache_get(s, s.cur_lane, name, now_ms) {
        connect_v4(s, ip, port, dial);
        return;
    }
    if let Err(answer) = resolver_start(s, name, port, dial, false, now_ms) {
        s.drops.dns_unresolved = s.drops.dns_unresolved.wrapping_add(1);
        refuse_dial(s, answer, dial);
    }
}

/// The address a named datagram goes to, when the name is in hand. A name
/// that is not starts a cache-only lookup and answers `None`: the datagram
/// is dropped, and the sender's retransmit finds the answer in the cache.
unsafe fn resolve_for_datagram(s: &mut IpState, name: &[u8]) -> Option<u32> {
    s.dial_absolute = name.last() == Some(&b'.');
    let mut held = [0u8; DNS_NAME_CAP];
    let len = resolver_normalise(name, &mut held);
    let name = held.get(..len).filter(|_| len != 0)?;
    let now_ms = dev_millis(&*s.syscalls) as u32;
    if let Some(ip) = dns_cache_get(s, s.cur_lane, name, now_ms) {
        return Some(ip);
    }
    if resolver_start(s, name, 0, Dial::none(REQUESTER_TAG_NONE), true, now_ms).is_err() {
        s.drops.dns_unresolved = s.drops.dns_unresolved.wrapping_add(1);
    }
    None
}

/// A query id that collides with no query in flight, of any owner, from the
/// CSPRNG. An off-path answer has to guess it as well as the port.
unsafe fn resolver_draw_id(s: &mut IpState) -> Option<u16> {
    let sys = &*s.syscalls;
    let total = dns_pending_total(s);
    let mut draw = 0;
    while draw < DNS_ID_DRAWS {
        let mut raw = [0u8; 2];
        if dev_csprng_fill(sys, raw.as_mut_ptr(), 2) < 0 {
            s.drops.entropy_unavailable = s.drops.entropy_unavailable.wrapping_add(1);
            return None;
        }
        let id = u16::from_le_bytes(raw);
        let mut taken = false;
        let mut i = 0;
        while i < total {
            let e = dns_pending_at(s, i);
            if e.flags & DNS_PEND_ACTIVE != 0 && e.id == id {
                taken = true;
                break;
            }
            i += 1;
        }
        if !taken {
            return Some(id);
        }
        draw += 1;
    }
    None
}

/// Send the A query for pending entry `slot` to its pinned server, from the
/// slot it was pinned to leave from. A negative answer means the datagram
/// could not be staged at all (no route); a neighbour still resolving drops
/// it silently, and the retry covers that.
unsafe fn resolver_send(s: &mut IpState, slot: usize) -> i8 {
    let e = *dns_pending_at(s, slot);
    let mut qname = [0u8; DNS_NAME_CAP];
    let qlen = query_name(s, &e, &mut qname);
    let Some(q) = qname.get(..qlen).filter(|_| qlen != 0) else {
        return answer::INVALID as i8; // an expansion past the name ceiling
    };
    let mut pkt = [0u8; DNS_QUERY_BUF];
    let n = dns_wire::build_query(e.id, q, dns_wire::QTYPE_A, &mut pkt);
    if n == 0 {
        return answer::INVALID as i8; // the name was checked to encode at admission
    }
    let to = UdpTo {
        src_slot: e.src_slot,
        src_port: s.resolver_port,
        dst_ip: e.srv_ip,
        dst_port: e.srv_port,
        waited: false,
    };
    send_udp_data(s, &to, pkt.as_ptr(), n)
}

/// Park a dial (or a cache warm) on a lookup for `name`, in the partition of
/// the lane being served: it joins that owner's query already in flight for
/// the name, or becomes the leader of a new one and sends it. Owners never
/// join each other's queries. `Err` carries the answer the requester is
/// answered with: `NOT_FOUND` when there is no resolver to ask or no port to ask
/// from, `RETRY` when the owner's partition or the entropy source has
/// nothing to give.
unsafe fn resolver_start(
    s: &mut IpState,
    name: &[u8],
    port: u16,
    dial: Dial,
    cache_only: bool,
    now_ms: u32,
) -> Result<(), i8> {
    let lane = s.cur_lane;
    let (server, _) = lane_resolver(s, lane);
    if server == 0 {
        return Err(answer::NOT_FOUND as i8);
    }
    if s.resolver_port == 0 {
        match next_port(s) {
            Some(p) => s.resolver_port = p,
            None => return Err(answer::NOT_FOUND as i8),
        }
    }

    let (p0, pn) = dns_pending_part(s, lane);
    let none = usize::MAX;
    let mut slot = none;
    let mut leader = none;
    let mut i = p0;
    while i < p0 + pn {
        let e = dns_pending_at(s, i);
        if e.flags & DNS_PEND_ACTIVE == 0 {
            if slot == none {
                slot = i;
            }
        } else if e.flags & DNS_PEND_LEADER != 0 && entry_name_is(&e.name, e.name_len, name) {
            leader = i;
        }
        i += 1;
    }
    if slot == none {
        return Err(answer::RETRY as i8);
    }

    let mut flags = DNS_PEND_ACTIVE;
    if cache_only {
        flags |= DNS_PEND_CACHE_ONLY;
    }
    let absolute = s.dial_absolute;
    let (id, deadline_ms, search, srv_ip, srv_port, src_slot) = if leader != none {
        let l = dns_pending_at(s, leader);
        (
            l.id,
            l.deadline_ms,
            l.search,
            l.srv_ip,
            l.srv_port,
            l.src_slot,
        )
    } else {
        flags |= DNS_PEND_LEADER;
        let Some(id) = resolver_draw_id(s) else {
            return Err(answer::RETRY as i8);
        };
        // The owner's server may be a service address: the query goes to one
        // of its backends, pinned for the life of the lookup, from the
        // owner's own address when that backend is inside its cluster.
        let (srv_ip, srv_port) =
            match service::lookup(s, POLICY_PROTO_UDP, server, dns_wire::DNS_PORT) {
                Some(v) => match service::pick(s, v, service::salt(s), dns_wire::DNS_PORT) {
                    Some(b) => b,
                    None => return Err(answer::NOT_FOUND as i8), // the name service has no backends
                },
                None => (server, dns_wire::DNS_PORT),
            };
        let src_slot = source_for(s, lane, srv_ip)?;
        // A workload's query is egress like any datagram of its: judged.
        if lane_is_workload(s, lane) {
            let src = match lane_owner_slot(s, lane) {
                LOCAL_SLOT_ANY => s.local_ip,
                slot => local_ip_for_slot(s, slot),
            };
            if !policy_allows(s, src, srv_ip, POLICY_PROTO_UDP, srv_port) {
                return Err(answer::DENIED as i8);
            }
        }
        (
            id,
            now_ms.wrapping_add(DNS_QUERY_TIMEOUT_MS),
            first_search(s, lane, name, absolute),
            srv_ip,
            srv_port,
            src_slot,
        )
    };
    {
        let e = dns_pending_at(s, slot);
        e.name_len = entry_name_set(&mut e.name, name);
        e.flags = 0;
        e.dial = dial;
        e.dial_by_ms = s.dial_by_ms;
        e.lane = lane;
        e.retries = 0;
        e.port = port;
        e.id = id;
        e.deadline_ms = deadline_ms;
        e.search = search;
        e.srv_ip = srv_ip;
        e.srv_port = srv_port;
        e.dial_flags = s.dial_flags;
        e.src_slot = src_slot;
    }
    if flags & DNS_PEND_LEADER != 0 {
        let rv = resolver_send(s, slot);
        if rv < 0 {
            return Err(rv);
        }
    }
    dns_pending_at(s, slot).flags = flags;
    s.dns_pending_live = s.dns_pending_live.saturating_add(1);
    Ok(())
}

/// Release pending entry `slot`.
unsafe fn resolver_clear(s: &mut IpState, slot: usize) {
    let e = dns_pending_at(s, slot);
    if e.flags & DNS_PEND_ACTIVE != 0 {
        s.dns_pending_live = s.dns_pending_live.saturating_sub(1);
    }
    e.flags = 0;
}

/// The lookup under query `id` is over, for every entry waiting on it: `end`
/// is the name's address, or the answer its dials fail with.
unsafe fn resolver_end_group(s: &mut IpState, id: u16, end: Result<u32, i8>) {
    let total = dns_pending_total(s);
    let mut i = 0;
    while i < total {
        let (flags, eid) = {
            let e = dns_pending_at(s, i);
            (e.flags, e.id)
        };
        if flags & (DNS_PEND_ACTIVE | DNS_PEND_SETTLED) == DNS_PEND_ACTIVE && eid == id {
            resolver_end(s, i, end);
        }
        i += 1;
    }
}

/// The lookup is over for entry `slot`: a cache warm is done, and a dial is
/// given its outcome as soon as its lane has room for the answer.
unsafe fn resolver_end(s: &mut IpState, slot: usize, end: Result<u32, i8>) {
    if end.is_err() {
        s.drops.dns_unresolved = s.drops.dns_unresolved.wrapping_add(1);
    }
    let e = dns_pending_at(s, slot);
    if e.flags & DNS_PEND_CACHE_ONLY != 0 {
        resolver_clear(s, slot);
        return;
    }
    e.flags = DNS_PEND_ACTIVE | DNS_PEND_SETTLED;
    match end {
        Ok(addr) => {
            e.srv_ip = addr;
            e.ended = 0;
        }
        Err(answer) => e.ended = answer,
    }
    resolver_answer(s, slot);
}

/// Give settled entry `slot`'s dial its outcome: the refusal, or the literal
/// connect, which reports exactly as a literal dial would. Either answers
/// the dial, so it waits for room in the lane's queue (`refuse_dial`); until
/// there is some the entry stays, and the drain of the lane's channel wakes
/// the step that tries again.
unsafe fn resolver_answer(s: &mut IpState, slot: usize) {
    let (dial, dial_by_ms, dial_flags, port, addr, ended, lane) = {
        let e = dns_pending_at(s, slot);
        (
            e.dial,
            e.dial_by_ms,
            e.dial_flags,
            e.port,
            e.srv_ip,
            e.ended,
            e.lane,
        )
    };
    // The dial's lane, not whichever is being served now.
    let was = s.cur_lane;
    s.cur_lane = lane;
    ev_drain_lane(s, lane);
    if !lane_intake_paused(s) {
        resolver_clear(s, slot);
        if ended != 0 {
            refuse_dial(s, ended, dial);
        } else {
            s.dial_flags = dial_flags;
            s.dial_by_ms = dial_by_ms;
            connect_v4(s, addr, port, dial);
            s.dial_flags = 0;
        }
    }
    s.cur_lane = was;
}

/// Give up the dial of entry `slot`, its name still unresolved at the dial's
/// deadline. The lookup goes on for those that joined it later, one of them
/// leading it from here.
unsafe fn resolver_give_up(s: &mut IpState, slot: usize) {
    let (flags, id, retries) = {
        let e = dns_pending_at(s, slot);
        (e.flags, e.id, e.retries)
    };
    if flags & DNS_PEND_LEADER != 0 {
        let total = dns_pending_total(s);
        let mut i = 0;
        while i < total {
            let e = dns_pending_at(s, i);
            if i != slot
                && e.flags & (DNS_PEND_ACTIVE | DNS_PEND_SETTLED) == DNS_PEND_ACTIVE
                && e.id == id
            {
                e.flags |= flags & (DNS_PEND_LEADER | DNS_PEND_REASK);
                e.retries = retries;
                break;
            }
            i += 1;
        }
    }
    resolver_end(s, slot, Err(answer::TIMED_OUT as i8));
}

/// An answer on the resolver's port. It is claimed only by the query in
/// flight with its id, from the server that query was pinned to, at the
/// address it left from — so no owner reads another's answer — and matched
/// by the question it repeats; anything else is ignored. The answer is
/// cached in the asking owner's partition under the name as dialled.
unsafe fn resolver_rx(s: &mut IpState, a: &DgAddr, data: *const u8, len: usize) {
    if len < dns_wire::DNS_HEADER_LEN {
        return;
    }
    let id = u16::from_be_bytes([*data, *data.add(1)]);
    let total = dns_pending_total(s);
    let mut leader = usize::MAX;
    let mut i = 0;
    while i < total {
        let e = dns_pending_at(s, i);
        if e.flags & (DNS_PEND_ACTIVE | DNS_PEND_LEADER) == (DNS_PEND_ACTIVE | DNS_PEND_LEADER)
            && e.id == id
            && e.srv_ip == a.src_ip
            && e.srv_port == a.src_port
            && (e.src_slot == a.dst_slot || (e.src_slot == 0 && a.dst_slot == LOCAL_SLOT_ANY))
        {
            leader = i;
            break;
        }
        i += 1;
    }
    if leader == usize::MAX {
        return;
    }
    let e = *dns_pending_at(s, leader);
    let mut qname = [0u8; DNS_NAME_CAP];
    let qlen = query_name(s, &e, &mut qname);
    let Some(q) = qname.get(..qlen) else {
        return;
    };
    let answer = {
        let pkt = core::slice::from_raw_parts(data, len);
        dns_wire::parse_answer_a(pkt, id, q)
    };
    match answer {
        // An answer naming an address no dial can be made to — a stand-in
        // (`v6t.rs`), loopback, multicast, the zero network — is no
        // answer: only `v6t::dial` mints a stand-in, and a server cannot
        // steer a dial to another peer's.
        dns_wire::AnswerA::Address(a, _) if !wire_destination(u32::from_be_bytes(a), false) => {
            s.drops.dns_unusable = s.drops.dns_unusable.wrapping_add(1);
            resolver_end_group(s, id, Err(answer::NOT_FOUND as i8));
        }
        dns_wire::AnswerA::Address(a, ttl) => {
            let addr = u32::from_be_bytes(a);
            let now_ms = dev_millis(&*s.syscalls) as u32;
            let name = e.name;
            let typed = name.get(..e.name_len as usize).unwrap_or(&[]);
            // A zero TTL is kept only for a named datagram's retransmit:
            // the dials waiting here take the answer directly.
            if ttl != 0 || e.flags & DNS_PEND_CACHE_ONLY != 0 {
                dns_cache_put(s, e.lane, typed, addr, ttl, now_ms);
            }
            resolver_end_group(s, id, Ok(addr));
        }
        dns_wire::AnswerA::Negative => match next_search(s, e.lane, e.search) {
            // The next name of the search list, under a fresh id.
            Some(next) => resolver_reask(s, leader, id, next),
            None => resolver_end_group(s, id, Err(answer::NOT_FOUND as i8)),
        },
        dns_wire::AnswerA::Unrelated => {}
    }
}

/// Move query `id`'s entries to search name `next` and mark its leader to be
/// asked again on the resolver's next step.
unsafe fn resolver_reask(s: &mut IpState, leader: usize, id: u16, next: u8) {
    let total = dns_pending_total(s);
    let mut j = 0;
    while j < total {
        let e = dns_pending_at(s, j);
        if e.flags & DNS_PEND_ACTIVE != 0 && e.id == id {
            e.search = next;
            e.retries = 0;
        }
        j += 1;
    }
    dns_pending_at(s, leader).flags |= DNS_PEND_REASK;
}

/// Ask query `id` again (led by `leader`) under a fresh id, every entry
/// waiting on it moving with it — for the next search name when `search`
/// says so, else the same question.
unsafe fn resolver_retry(s: &mut IpState, leader: usize, id: u16, search: Option<u8>) {
    let Some(new_id) = resolver_draw_id(s) else {
        resolver_end_group(s, id, Err(answer::RETRY as i8));
        return;
    };
    let now_ms = dev_millis(&*s.syscalls) as u32;
    let total = dns_pending_total(s);
    let mut j = 0;
    while j < total {
        let e = dns_pending_at(s, j);
        if e.flags & DNS_PEND_ACTIVE != 0 && e.id == id {
            e.id = new_id;
            e.deadline_ms = now_ms.wrapping_add(DNS_QUERY_TIMEOUT_MS);
            if let Some(n) = search {
                e.search = n;
                e.retries = 0;
            }
        }
        j += 1;
    }
    if resolver_send(s, leader) < 0 {
        resolver_end_group(s, new_id, Err(answer::NOT_FOUND as i8));
    }
}

/// Retransmit or give up on queries whose deadline has passed, and on dials
/// whose own has; answer the dials whose lookup is over. A retry carries a
/// fresh id, which every entry waiting on the name takes up.
unsafe fn step_resolver(s: &mut IpState) {
    if s.dns_pending_live == 0 {
        return;
    }
    let now_ms = dev_millis(&*s.syscalls) as u32;
    let total = dns_pending_total(s);
    let mut i = 0;
    while i < total {
        let (flags, retries, id, deadline_ms, dial_by_ms) = {
            let e = dns_pending_at(s, i);
            (e.flags, e.retries, e.id, e.deadline_ms, e.dial_by_ms)
        };
        let dials = flags & (DNS_PEND_ACTIVE | DNS_PEND_CACHE_ONLY) == DNS_PEND_ACTIVE;
        let leads =
            flags & (DNS_PEND_ACTIVE | DNS_PEND_LEADER) == (DNS_PEND_ACTIVE | DNS_PEND_LEADER);
        if dials && flags & DNS_PEND_SETTLED != 0 {
            resolver_answer(s, i);
        } else if dials && deadline_passed(now_ms, dial_by_ms) {
            resolver_give_up(s, i);
        } else if leads && flags & DNS_PEND_REASK != 0 {
            dns_pending_at(s, i).flags &= !DNS_PEND_REASK;
            resolver_retry(s, i, id, None);
        } else if leads && deadline_passed(now_ms, deadline_ms) {
            if retries < DNS_QUERY_RETRIES {
                dns_pending_at(s, i).retries = retries + 1;
                resolver_retry(s, i, id, None);
            } else {
                resolver_end_group(s, id, Err(answer::NOT_FOUND as i8));
            }
        }
        i += 1;
    }
}

// ============================================================================
// TCP Timers
// ============================================================================

/// Process TCP timers (retransmit, time-wait).
/// SYN / SYN-ACK retransmit schedule, in 50 ms timer ticks: fire at 0.5 s,
/// 1.5 s, 3.5 s, 7.5 s (gaps 0.5/1/2/4 s — exponential backoff).
///
/// Establishment, not service, is the dominant achievable-throughput
/// limiter: the server has CPU headroom at 10k+ rps, so the ceiling is how
/// fast connections come up. A first retransmit at 0.5 s therefore recovers
/// a dropped SYN-ACK a whole backoff step sooner than a flat schedule would,
/// which is what a lossy link or a connection burst is held back by. The
/// handshake is given up after 15 s (`>= 300`).
/// A dial of ours ends sooner when its name took time to resolve
/// (`TcpConn::dial_by_ms`).
///
/// The tick of the next of these events past `timer`.
fn next_syn_event(timer: u16) -> u16 {
    match timer {
        0..=9 => 10,
        10..=29 => 30,
        30..=69 => 70,
        70..=149 => 150,
        _ => 300,
    }
}

/// Count `gone` windows on a handshake's timer: whether that brings it to
/// its next event. It goes no further, so a stall across several of them
/// spends one, and stops a tick short of it while the sweep holds its fire.
fn syn_event(c: &mut tcp::TcpConn, gone: u16, fires: bool) -> bool {
    let event = next_syn_event(c.retransmit_timer);
    c.retransmit_timer = counted(c.retransmit_timer, gone).min(event - u16::from(!fires));
    c.retransmit_timer == event
}

/// Timer `t` of a connection last visited `gone` windows ago. One at zero
/// was started since, and when is not kept: it counts the window it is found
/// in and none before, late by them rather than early.
fn counted(t: u16, gone: u16) -> u16 {
    if t == 0 {
        gone.min(1)
    } else {
        t.saturating_add(gone)
    }
}

/// The number of the sweep window `now` is in, which a visit stamps on the
/// record (`TcpConn::swept`). The numbers wrap, so a stall counts for half
/// their range (27 minutes) at the most.
fn sweep_window_at(s: &IpState, now: u32) -> u16 {
    let on = now.wrapping_sub(s.sweep_window_ms) / TCP_SWEEP_WINDOW_MS;
    s.sweep_window_no.wrapping_add(on.min(0x8000) as u16)
}

/// Visit every connection's TCP timers once per `TCP_SWEEP_WINDOW_MS`
/// window, in slices spread across the window in proportion to elapsed
/// time — so a full table costs one pass per window whatever the tick,
/// and no single step walks more of it than its share of the window.
///
/// The timers keep the clock's time whether or not the stack was run: a
/// visit counts the windows since the one before (`counted`). A stall thus
/// costs the rest of one pass, not a pass for each window it let go by, and
/// what it made due fires once the stack has run for a window (`SweepPace`).
unsafe fn step_tcp_timers(s: &mut IpState) {
    let now = dev_millis(&*s.syscalls) as u32;
    let elapsed = now.wrapping_sub(s.sweep_window_ms);
    // The backed table: `len()` only grows, so a cursor left by a shorter
    // window is still inside it.
    let n = s.tcp_conns.len();
    let target = if elapsed >= TCP_SWEEP_WINDOW_MS {
        n
    } else {
        ((n as u64 * u64::from(elapsed)) / u64::from(TCP_SWEEP_WINDOW_MS)) as usize
    };
    let start = s.sweep_cursor as usize;
    if target <= start {
        return;
    }
    let target = target.min(start + SWEEP_SLICE_MAX);
    let late = elapsed >= 2 * TCP_SWEEP_WINDOW_MS;
    if late && s.sweep_pace == SweepPace::OnTime {
        s.sweep_pace = SweepPace::Held;
        s.sweep_held_ms = now;
    }
    if start == 0 {
        if s.sweep_pace == SweepPace::Held
            && now.wrapping_sub(s.sweep_held_ms) >= TCP_SWEEP_WINDOW_MS
        {
            s.sweep_pace = SweepPace::Late;
        }
        // Once per window: the challenge-ACK refill clock. Refilling to a
        // fixed ceiling rather than accumulating tokens keeps the burst
        // bound and the long-run rate the same number, which is what
        // makes the defence non-amplifying under a sustained flood. The
        // per-connection buckets refill as the sweep reaches them.
        s.chal_refill_ticks = s.chal_refill_ticks.saturating_add(1);
        if s.chal_refill_ticks >= tcp::CHALLENGE_ACK_REFILL_TICKS {
            s.chal_refill_ticks = 0;
            s.chal_ack_budget = tcp::CHALLENGE_ACK_GLOBAL_BUDGET;
            s.chal_epoch = s.chal_epoch.wrapping_add(1);
        }
    }
    let window = sweep_window_at(s, now);
    sweep_range(s, start, target, window);
    if target >= n {
        s.sweep_cursor = 0;
        s.tcp_timed = s.sweep_timed;
        s.sweep_timed = 0;
        if s.sweep_pace == SweepPace::Late && !late {
            s.sweep_pace = SweepPace::OnTime;
        }
        // The next pass is for the window the clock is in.
        s.sweep_window_no = window;
        s.sweep_window_ms = now.wrapping_sub(elapsed % TCP_SWEEP_WINDOW_MS);
    } else {
        s.sweep_cursor = target as u32;
    }
}

/// One slice of the timer sweep, in window `window`: connections
/// `start..end`, each record visited once for its receive window, its
/// notification latch and its timers.
unsafe fn sweep_range(s: &mut IpState, start: usize, end: usize, window: u16) {
    let mut i = start;
    while i < end {
        let c = &mut *s.tcp_conns.ptr_mut(i);
        let mut gone = 0;
        if conn_timed(c) {
            gone = window.wrapping_sub(c.swept);
            c.swept = window;
        }
        sweep_window(s, i);
        sweep_notify(s, i, gone);
        sweep_timers(s, i, gone);
        if conn_timed(&*s.tcp_conns.ptr(i)) {
            s.sweep_timed = 1;
        }
        i += 1;
    }
}

/// Whether the timer sweep has work on a connection: a timer runs in every
/// state but Closed and Listen, and a close notice owed is retried.
fn conn_timed(c: &tcp::TcpConn) -> bool {
    !matches!(c.state, tcp::TcpState::Closed | tcp::TcpState::Listen)
        || c.pending_close_notify != NOTIFY_NONE
}

/// Reopen a receive window that consumer backpressure closed. Without
/// this the admissibility gate — which refuses every data segment while
/// `rcv_wnd == 0` — would have no path back once the consumer drained.
unsafe fn sweep_window(s: &mut IpState, ci: usize) {
    let c = &*s.tcp_conns.ptr(ci);
    if c.rcv_wnd == 0
        && matches!(
            c.state,
            tcp::TcpState::Established | tcp::TcpState::SynReceived
        )
    {
        update_rcv_wnd(s, ci);
        // Announce the reopened window (RFC 9293 §3.8.6.2.2): the
        // peer otherwise learns of it only from its persist probe,
        // which meets the rate-limited challenge path and backs off.
        if (*s.tcp_conns.ptr(ci)).rcv_wnd != 0 {
            s.drops.tcp_window_update = s.drops.tcp_window_update.wrapping_add(1);
            let _ = send_tcp_control(s, ci, tcp::ACK, false);
        }
    }
}

/// Retry a pending close-notification. Terminal slots
/// (`state == Closed`) are freed on successful retry; non-terminal
/// slots (`CloseWait`, `LastAck`) carried peer-FIN news to the
/// consumer but the local side may still send data, so the latch
/// is dropped without disturbing TCP state — the slot frees
/// naturally when the local side closes. `gone`: windows since the last
/// visit.
unsafe fn sweep_notify(s: &mut IpState, i: usize, gone: u16) {
    let conn = &mut *s.tcp_conns.ptr_mut(i);
    let kind = conn.pending_close_notify;
    if kind == NOTIFY_RESET || kind == NOTIFY_RESET_QUIET {
        // Our RST, once the standby holds it (or at once, unmirrored).
        if continuity::rst_gate(s, i) {
            let _ = send_tcp_control(s, i, tcp::RST | tcp::ACK, false);
            let remote_ip = (*s.tcp_conns.ptr(i)).remote_ip;
            if remote_ip != 0 {
                neighbour_unpin(s, remote_ip);
            }
            if kind == NOTIFY_RESET {
                let _ = net_send_closed(s, i as u16, CLOSED_GONE);
            }
            conn_reset(s, i);
        }
        return;
    }
    if kind == NOTIFY_CONNECTED {
        let _ = dial_answered(s, i);
        return;
    }
    if kind == NOTIFY_ID_UNREAD {
        // Held until the consumer has read of the end; its grace starts
        // then. As below, a stall counts for one window.
        conn.retransmit_timer = conn.retransmit_timer.saturating_add(gone.min(1));
        if end_was_read(s, i) {
            start_id_grace(s, i);
        }
        return;
    }
    if kind == NOTIFY_ID_RESERVED {
        // Held for the consumer's CMD_CLOSE (`release_told_gone`);
        // after the grace interval, once the lane has read past
        // every command that could name it, the slot frees without
        // it. Windows of a stall are not counted: the consumer was not
        // run in them either.
        conn.retransmit_timer = conn.retransmit_timer.saturating_add(gone.min(1));
        if reservation_may_end(s, i) {
            end_id_reservation(s, i);
        }
        return;
    }
    if kind != NOTIFY_NONE && kind != continuity::NOTIFY_SHADOW_RESERVED {
        let delivered = match kind {
            NOTIFY_CLOSED => {
                continuity::end_reported(s, i, continuity::END_CLOSED)
                    && net_send_closed(s, i as u16, CLOSED_GONE)
            }
            NOTIFY_PEER_FIN => net_send_closed(s, i as u16, CLOSED_PEER_FIN),
            NOTIFY_ERROR_REFUSED => net_send_dial_failed(s, i, answer::REFUSED as i8),
            NOTIFY_ERROR_TIMEOUT => net_send_dial_failed(s, i, answer::TIMED_OUT as i8),
            NOTIFY_ERROR_UNREACH => net_send_dial_failed(s, i, answer::UNREACHABLE as i8),
            _ => true, // unknown code → drop the latch
        };
        if delivered {
            let conn = &mut *s.tcp_conns.ptr_mut(i);
            if conn.state == tcp::TcpState::Closed {
                // Only a connection that was established pinned its
                // neighbour; a refused, timed-out or unreachable
                // connect never did.
                let remote_ip = conn.remote_ip;
                if remote_ip != 0 && kind == NOTIFY_CLOSED {
                    neighbour_unpin(s, remote_ip);
                }
                if kind == NOTIFY_CLOSED {
                    release_told_gone(s, i);
                } else {
                    conn_reset(s, i);
                }
            } else {
                conn.pending_close_notify = NOTIFY_NONE;
            }
        }
    }
}

/// The connection's state timers: SYN and FIN retransmission, idle and
/// keepalive, TIME_WAIT, persist probes and the retransmission timeout, the
/// last visit `gone` windows ago. While the sweep holds its fire they count,
/// and none of them ends.
unsafe fn sweep_timers(s: &mut IpState, i: usize, gone: u16) {
    let conn = &mut *s.tcp_conns.ptr_mut(i);
    // Challenge-ACK refill lands on a connection when the sweep
    // reaches it, once per refill epoch.
    if conn.chal_epoch != s.chal_epoch {
        conn.chal_epoch = s.chal_epoch;
        conn.chal_budget = tcp::CHALLENGE_ACK_PEER_BUDGET;
        conn.ack_budget = tcp::OLD_SEGMENT_ACK_BUDGET;
    }
    let fires = s.sweep_pace != SweepPace::Held;
    if conn.pending_close_notify == NOTIFY_CONNECTED {
        // Its requester has yet to be told of it: nothing has been sent, and
        // nobody has gone quiet.
        return;
    }
    match conn.state {
        tcp::TcpState::SynSent => {
            let event = syn_event(conn, gone, fires);
            // A SYN that never reached the wire (`snd_nxt` still at
            // `iss`) is not a loss to back off from — it was blocked on
            // neighbour resolution or NIC backpressure. Retry it every
            // tick until it ships; the backoff schedule then governs
            // genuine retransmits.
            let unsent = conn.snd_nxt == conn.iss;
            // The dial's deadline is the clock's, not the schedule's: the
            // time a lookup of its name took counts too.
            let over = fires && deadline_passed(dev_millis(&*s.syscalls) as u32, conn.dial_by_ms);
            // Retransmit SYN on the exponential-backoff schedule
            // (0.5/1.5/3.5/7.5 s) so a dropped SYN recovers fast.
            if !over && (unsent || (event && conn.retransmit_timer < 300)) {
                send_tcp_control(s, i, tcp::SYN, true);
            }
            if over {
                // Given up: the dial's one answer is TIMED_OUT. The slot
                // frees on delivery, else is latched (Closed + retry).
                if net_send_dial_failed(s, i, answer::TIMED_OUT as i8) {
                    conn_reset(s, i);
                } else {
                    let conn = &mut *s.tcp_conns.ptr_mut(i);
                    conn.state = tcp::TcpState::Closed;
                    conn.pending_close_notify = NOTIFY_ERROR_TIMEOUT;
                }
            }
        }
        tcp::TcpState::SynReceived => {
            let event = syn_event(conn, gone, fires);
            // As for SYN-SENT: an unsent SYN-ACK is waiting on neighbour
            // resolution, not on the peer.
            let unsent = conn.snd_nxt == conn.iss;
            // Retransmit SYN-ACK on the exponential-backoff schedule
            // (0.5/1.5/3.5/7.5 s): a dropped SYN-ACK otherwise stalls
            // establishment for a whole flat retry interval, and the
            // early attempts cost little.
            if unsent || (event && conn.retransmit_timer < 300) {
                send_tcp_control(s, i, tcp::SYN | tcp::ACK, true);
            }
            // Timeout after ~15 seconds — free the slot.
            if conn.retransmit_timer >= 300 {
                conn_reset(s, i);
            }
        }
        tcp::TcpState::Closing | tcp::TcpState::LastAck => {
            // Waiting only for the ACK of our own FIN, which is sent
            // again on the RTO schedule; `tcp_retries` unanswered end
            // the wait. LastAck joins Closing here — it is the same
            // wait, reached from CloseWait.
            conn.retransmit_timer = counted(conn.retransmit_timer, gone);
            if fires && tcp::rto_elapsed(conn) {
                if conn.retries >= s.tcp_retries {
                    give_up(s, i, false);
                    return;
                }
                conn.retries += 1;
                conn.retransmit_timer = 0;
                tcp::rto_backoff(conn);
                let _ = send_tcp_control(s, i, tcp::FIN | tcp::ACK, true);
            }
        }
        tcp::TcpState::FinWait2 => {
            // Our FIN is acknowledged and the peer's is awaited. A peer
            // that never sends it would hold the slot for good:
            // `tcp_fin_wait_s` bounds the wait, and the connection is
            // reset at its end.
            conn.idle_timer = counted(conn.idle_timer, gone);
            if fires && conn.idle_timer >= s.tcp_fin_wait_ticks {
                s.tcp_fin_wait_expired = s.tcp_fin_wait_expired.wrapping_add(1);
                give_up(s, i, false);
            }
        }
        tcp::TcpState::TimeWait => {
            conn.timewait_timer = counted(conn.timewait_timer, gone);
            // Exit after ~2 s (40 × 50 ms). Long enough to cover
            // stray retransmits, short enough to avoid slot
            // exhaustion from a single peer at >8 hps. Held until
            // MSG_CLOSED can be delivered so consumers don't strand.
            if fires && conn.timewait_timer > 40 {
                let remote_ip = conn.remote_ip;
                if continuity::end_reported(s, i, continuity::END_CLOSED)
                    && net_send_closed(s, i as u16, CLOSED_GONE)
                {
                    if remote_ip != 0 {
                        neighbour_unpin(s, remote_ip);
                    }
                    release_told_gone(s, i);
                }
            }
        }
        tcp::TcpState::Established | tcp::TcpState::CloseWait | tcp::TcpState::FinWait1 => {
            let st = conn.state;
            // Silence, in ticks since the last payload byte moved (RX
            // commit, CMD_SEND); pure ACKs and window updates do not
            // count as activity. The idle close and the keepalive both
            // read it.
            conn.idle_timer = counted(conn.idle_timer, gone);
            if fires
                && st == tcp::TcpState::Established
                && s.tcp_idle_ticks != 0
                && conn.idle_timer >= s.tcp_idle_ticks
                && tcp::staged(conn) == 0
                && !conn.fin_pending
            {
                // Idle close. Closing goes the same way a CMD_CLOSE from
                // Established does — FIN, FinWait1 — and the consumer
                // learns through a TIMED_OUT on its connection id. A mirrored
                // connection's FIN waits on its standby; until it may
                // go, the close is asked again each sweep.
                let seq = conn.snd_nxt;
                if continuity::fin_gate(s, i) && send_tcp_control(s, i, tcp::FIN | tcp::ACK, false)
                {
                    let conn = &mut *s.tcp_conns.ptr_mut(i);
                    conn.idle_timer = 0;
                    conn.retries = 0;
                    conn.state = tcp::TcpState::FinWait1;
                    s.tcp_idle_closed = s.tcp_idle_closed.wrapping_add(1);
                    continuity::on_sent(s, i, seq, 0, true, &[]);
                    continuity::on_state(s, i);
                    let _ = net_send_error(s, i as u16, answer::TIMED_OUT as i8);
                }
                return;
            }
            if st == tcp::TcpState::CloseWait {
                // The peer closed; the consumer owes CMD_CLOSE and has
                // the contract's grace interval to send it, counted from
                // its last CMD_SEND. Past that, finish the close here
                // exactly as its CMD_CLOSE would have: FIN, then
                // LastAck. Without the bound a CloseWait slot lives until
                // the consumer closes — forever, for a consumer that
                // never does.
                conn.closewait_timer = counted(conn.closewait_timer, gone);
                let seq = conn.snd_nxt;
                if fires
                    && conn.closewait_timer >= CLOSE_WAIT_TICKS
                    && tcp::staged(conn) == 0
                    && !conn.fin_pending
                    && continuity::fin_gate(s, i)
                    && send_tcp_control(s, i, tcp::FIN | tcp::ACK, false)
                {
                    let conn = &mut *s.tcp_conns.ptr_mut(i);
                    conn.state = tcp::TcpState::LastAck;
                    conn.retransmit_timer = 0;
                    conn.retries = 0;
                    s.tcp_closewait_expired = s.tcp_closewait_expired.wrapping_add(1);
                    continuity::on_sent(s, i, seq, 0, true, &[]);
                    continuity::on_state(s, i);
                    return;
                }
            }
            // An acknowledgement the consumer's full channel refused
            // when the segment carrying it arrived.
            if (*s.tcp_conns.ptr(i)).ack_told != (*s.tcp_conns.ptr(i)).snd_una {
                report_ack(s, i, false);
            }
            // Staged bytes, or an owed close, the push queue had no room
            // for: tried once a window from here.
            {
                let conn = &*s.tcp_conns.ptr(i);
                if (tcp::staged(conn) != 0 || conn.fin_pending) && !conn.queued {
                    push_enqueue(s, i);
                }
            }
            let conn = &mut *s.tcp_conns.ptr_mut(i);
            let in_flight = conn.snd_nxt != conn.snd_una;
            let window_closed =
                tcp::staged(conn) != 0 && tcp::effective_snd_wnd(conn) == 0 && !in_flight;
            if in_flight {
                // RTO: unacknowledged data and the timer expires —
                // collapse cwnd, send again from SND.UNA (`retransmit`),
                // and arm backoff. Karn: don't use the retransmit sample
                // for RTT. `tcp_retries` of them unanswered give the
                // connection up.
                conn.retransmit_timer = counted(conn.retransmit_timer, gone);
                if fires && tcp::rto_elapsed(conn) {
                    if conn.retries >= s.tcp_retries {
                        give_up(s, i, st != tcp::TcpState::FinWait1);
                        return;
                    }
                    conn.retries += 1;
                    tcp::on_rto(conn);
                    let seq = conn.snd_una;
                    conn.retransmit_timer = 0;
                    // Exponential backoff — double RTO for next timeout.
                    tcp::rto_backoff(conn);
                    conn.rtt_active = false; // Karn's algorithm
                    if st == tcp::TcpState::FinWait1 && seq.wrapping_add(1) == conn.snd_nxt {
                        // Only our FIN is outstanding: it goes again at
                        // its own sequence number.
                        let _ = send_tcp_control(s, i, tcp::FIN | tcp::ACK, true);
                    } else {
                        retransmit(s, i, seq);
                    }
                }
            } else if window_closed {
                // Persist (RFC 9293 §3.8.6.1): the peer's window is
                // closed on staged bytes, and the acknowledgement that
                // reopens it may have been lost — one byte is sent past
                // the window on the RTO schedule to draw a fresh one.
                // A window that stays closed through `tcp_retries`
                // probes ends the connection: a peer that will not
                // read is holding a block and, past the block, its
                // lane.
                conn.retransmit_timer = counted(conn.retransmit_timer, gone);
                if fires && tcp::rto_elapsed(conn) {
                    if conn.retries >= s.tcp_retries {
                        give_up(s, i, true);
                        return;
                    }
                    conn.retries += 1;
                    conn.retransmit_timer = 0;
                    tcp::rto_backoff(conn);
                    s.tcp_persist_probes = s.tcp_persist_probes.wrapping_add(1);
                    send_window_probe(s, i);
                }
            } else if s.tcp_keepalive_ticks != 0
                && st != tcp::TcpState::FinWait1
                && conn.idle_timer >= s.tcp_keepalive_ticks
            {
                // Keepalive: silence past `tcp_keepalive_s` with nothing
                // in flight. A probe every RTO, without backoff (there is
                // no congestion to back off from); `tcp_retries` of them
                // unanswered end the connection. An acknowledgement
                // clears the count.
                conn.retransmit_timer = counted(conn.retransmit_timer, gone);
                if fires && tcp::rto_elapsed(conn) {
                    if conn.retries >= s.tcp_retries {
                        give_up(s, i, true);
                        return;
                    }
                    conn.retries += 1;
                    conn.retransmit_timer = 0;
                    s.tcp_keepalive_probes = s.tcp_keepalive_probes.wrapping_add(1);
                    let _ = send_tcp_keepalive(s, i);
                }
            } else {
                conn.retransmit_timer = 0;
            }
        }
        _ => {}
    }
}

/// Give connection `i` up: its peer has not answered `tcp_retries`
/// retransmissions or probes, or FIN-WAIT-2 ran out. The connection is
/// reset — the peer, if it is there, learns it at once — and the consumer
/// is told `TIMED_OUT` (`timed_out`, when it has not closed itself) and then
/// `CLOSED_GONE` through the close-notification latch, which frees the slot
/// under the id-reservation rule as any other end does.
unsafe fn give_up(s: &mut IpState, i: usize, timed_out: bool) {
    s.tcp_retries_exhausted = s.tcp_retries_exhausted.wrapping_add(1);
    if continuity::rst_gate(s, i) {
        let _ = send_tcp_control(s, i, tcp::RST | tcp::ACK, false);
    }
    if timed_out && !(*s.tcp_conns.ptr(i)).consumer_closed {
        let _ = net_send_error(s, i as u16, answer::TIMED_OUT as i8);
    }
    sbuf_release(s, i);
    continuity::note_given_up(s, i);
    let c = &mut *s.tcp_conns.ptr_mut(i);
    c.state = tcp::TcpState::Closed;
    c.fin_pending = false;
    c.pending_close_notify = NOTIFY_CLOSED;
}

/// A zero-window probe for connection `i`: one byte of its staged bytes,
/// sent past the peer's window at `SND.NXT` (RFC 9293 §3.8.6.1). The peer
/// either takes it, acknowledging it with its window, or refuses it with an
/// acknowledgement carrying its window; either answer is what was wanted.
/// The byte is allocated as any sent byte is: kept here when this module
/// retains, and resent on the RTO schedule if it is lost.
unsafe fn send_window_probe(s: &mut IpState, i: usize) {
    let c = &*s.tcp_conns.ptr(i);
    if c.sbuf == tcp::SBUF_NONE || tcp::staged(c) == 0 || s.loopback_peer[i] >= 0 {
        return;
    }
    let cap = s.send_pool.grant();
    let sent = c.snd_nxt.wrapping_sub(c.sbuf_seq);
    let ((at, _), _) = send_pool::runs(c.sbuf_head.wrapping_add(sent), 1, cap);
    let seq = c.snd_nxt;
    let retained = sbuf_retains(s, i);
    let byte = [*s.send_pool.view(c.sbuf).as_ptr().add(at)];
    let kept: &[u8] = if retained { &byte } else { &[] };
    if !continuity::send_gate(s, i, seq, 1, kept) || !send_tcp_data(s, i, byte.as_ptr(), 1) {
        return;
    }
    continuity::on_sent(s, i, seq, 1, false, kept);
    // The byte left the staged part of the block: it is now in flight
    // (kept, when this module retains) or gone (the consumer keeps it).
    sbuf_trim(s, i);
}

/// A keepalive probe for connection `i` (RFC 1122 §4.2.3.6): an empty
/// segment one before `SND.NXT`, which the peer answers with an
/// acknowledgement whether or not it has anything to say.
unsafe fn send_tcp_keepalive(s: &mut IpState, i: usize) -> bool {
    let c = &mut *s.tcp_conns.ptr_mut(i);
    if s.loopback_peer[i] >= 0 || c.is_datagram {
        return false;
    }
    // `send_tcp_control` sends at `SND.NXT`; the probe sits one behind it,
    // so the number is stepped back around the send and restored.
    let nxt = c.snd_nxt;
    c.snd_nxt = nxt.wrapping_sub(1);
    let sent = send_tcp_control(s, i, tcp::ACK, false);
    (*s.tcp_conns.ptr_mut(i)).snd_nxt = nxt;
    sent
}

// ============================================================================
// Test helpers (host-test feature only)
// ============================================================================

#[cfg(feature = "host-test")]
pub mod test_helpers {
    //! Helpers for host-side test harnesses. Not compiled into PIC
    //! firmware.
    //!
    //! These give tests a way to bypass the DHCP / ARP bootstrap
    //! sequence so the TCP / UDP behavioural surfaces can be
    //! exercised directly. Using them outside of `cfg(test)` is a
    //! contract violation — the kernel should never need them.

    use super::{arp, arp_pending, arp_tab, csum, dev_millis, tcp, v6t, IpDrops, IpState};

    /// The Internet checksum of `data` as the module computes it.
    pub fn internet_checksum(data: &[u8]) -> u16 {
        // SAFETY: the slice's pointer and length.
        unsafe { csum::finish(csum::sum(0, data.as_ptr(), data.len())) }
    }

    /// `adjust` as the module uses it to move a transport checksum between
    /// pseudo-headers.
    pub fn checksum_adjust(field: u16, removed: u32, added: u32) -> u16 {
        csum::adjust(field, removed, added)
    }

    /// How many entries of the connection index are occupied.
    ///
    /// A removal that closes its hole leaves this equal to the number of
    /// indexed connections; one that only marks its entry leaves it
    /// higher, and the difference is the count that never comes back.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    #[must_use]
    pub unsafe fn conn_index_occupancy(state: *const u8) -> usize {
        let s = &*(state as *const IpState);
        s.conn_index
            .iter()
            .filter(|e| **e != super::index::EMPTY)
            .count()
    }

    /// How many connection slots are currently indexed — keyed, and so
    /// expected to hold exactly one index entry each.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    #[must_use]
    pub unsafe fn keyed_conn_count(state: *const u8) -> usize {
        let s = &*(state as *const IpState);
        (0..s.tcp_conns.len())
            .filter(|i| {
                let c = &*s.tcp_conns.ptr(*i);
                c.is_active() && super::conn_is_keyed(c)
            })
            .count()
    }

    /// The reference count held on `port`. Setup and teardown must move it
    /// by the same amount: a port whose count reaches zero while something
    /// is still bound to it reads as free, and `next_port` will hand it out
    /// as an ephemeral source.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    #[must_use]
    pub unsafe fn port_ref(state: *const u8, port: u16) -> u32 {
        let s = &*(state as *const IpState);
        if super::PORT_REF_ENTRIES > 1 {
            *s.port_ref.as_ptr().add(port as usize)
        } else {
            0
        }
    }

    /// Install a fixed ISN secret so a test can assert an exact sequence
    /// number without depending on a host CSPRNG. Production seeds this
    /// from the kernel CSPRNG and refuses to open connections without it.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn set_isn_secret(state: *mut u8, secret: [u8; 16]) {
        let s = &mut *(state as *mut IpState);
        s.isn_secret = secret;
        s.isn_secret_valid = true;
    }

    /// Set the MAC without forcing a configured identity, so a test can
    /// exercise the real DHCP bring-up.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn set_mac(state: *mut u8, mac: [u8; 6]) {
        let s = &mut *(state as *mut IpState);
        s.mac_addr = mac;
        s.mac_valid = true;
    }

    /// Snapshot of the module state immediately following `tx_frame`. A
    /// transmit that runs past the frame buffer lands here, so a test can
    /// assert the boundary held without reasoning about field layout.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn tx_frame_canary(state: *const u8) -> [u8; 64] {
        let s = &*(state as *const IpState);
        let past = s.tx_frame.as_ptr().add(super::MAX_FRAME_SIZE);
        let mut out = [0u8; 64];
        let mut i = 0;
        while i < 64 {
            out[i] = *past.add(i);
            i += 1;
        }
        out
    }

    /// Promote an ARP entry to a permanent pin, standing in for a completed
    /// gateway resolution.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn pin_gateway(state: *mut u8, ip: u32) -> bool {
        let s = &mut *(state as *mut IpState);
        arp::pin_gateway(arp_tab(s), ip)
    }

    /// Read the ingress refusal counters.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn drops(state: *const u8) -> IpDrops {
        (*(state as *const IpState)).drops
    }

    /// The first slot a TCP connection is allocated from: TCP prefers the
    /// slots beyond the datagram window (`alloc_free_slot`), so on a profile
    /// whose table is larger than the window the first connect lands here.
    pub const TCP_SLOT_BASE: usize = if super::MAX_DG_ENDPOINTS < tcp::MAX_TCP_CONNS {
        super::MAX_DG_ENDPOINTS
    } else {
        0
    };

    /// Probes a destination-address demux costs: `(slot, probes)`.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn addr_lookup_probes(state: *const u8, dst: u32) -> (Option<usize>, usize) {
        let s = &*(state as *const IpState);
        super::index::lookup_counted(
            &s.addr_index,
            super::index::mix32(dst ^ s.index_seed),
            |i| {
                i != 0 && i < super::MAX_LOCAL_ADDRS && {
                    let a = &s.local_addrs[i];
                    a.is_active() && a.ipv4() == dst
                }
            },
        )
    }

    /// Probes a connection lookup costs for `(remote_ip, remote_port,
    /// local_port, local_slot)`: `(slot, probes)`.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn conn_lookup_probes(
        state: *const u8,
        remote_ip: u32,
        remote_port: u16,
        local_port: u16,
        local_slot: u16,
    ) -> (Option<usize>, usize) {
        let s = &*(state as *const IpState);
        let key = super::index::ConnKey {
            remote_ip,
            remote_port,
            local_port,
            local_slot,
        };
        let conns = &s.tcp_conns;
        super::index::lookup_counted(&s.conn_index, key.hash(s.index_seed), |slot| {
            let c = &*conns.ptr(slot);
            c.is_active()
                && c.remote_ip == remote_ip
                && c.remote_port == remote_port
                && c.local_port == local_port
                && c.local_slot == local_slot
        })
    }

    /// Where the timer sweep stands in its window: `(cursor, table)`.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn sweep_position(state: *const u8) -> (usize, usize) {
        let s = &*(state as *const IpState);
        (s.sweep_cursor as usize, s.tcp_conns.len())
    }

    /// Half-open sources the table could not track.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn half_open_untracked(state: *const u8) -> u32 {
        (*(state as *const IpState)).ho_src_untracked
    }

    /// Frames refused at the emission gate.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn tx_fenced(state: *const u8) -> u32 {
        (*(state as *const IpState)).tx_fenced
    }

    /// Whether a local address is armed (`None` when not ours).
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn addr_armed(state: *const u8, ip: u32) -> Option<bool> {
        let s = &*(state as *const IpState);
        super::local_slot_for_dst(s, ip)
            .map(|slot| s.local_addrs[slot as usize].flags & super::ADDR_FLAG_ARMED != 0)
    }

    /// Decision-seam counters.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn pkt_stats(state: *const u8) -> super::PktSeamStats {
        (*(state as *const IpState)).pkt_stats
    }

    /// Packets currently held at the decision seam.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn pkt_held(state: *const u8) -> usize {
        (*(state as *const IpState)).pkt_held as usize
    }

    /// Half-open gauges: `(current, max, per_source_max, refused)`.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn half_open(state: *const u8) -> (u32, u32, u32, u32) {
        let s = &*(state as *const IpState);
        (
            s.tcp_half_open,
            s.tcp_half_open_max,
            s.tcp_half_open_src_max,
            s.tcp_half_open_refused,
        )
    }

    /// SYN-cookie counters: `(sent, ok, bad, option_refused)`.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn syn_cookies(state: *const u8) -> (u32, u32, u32, u32) {
        let s = &*(state as *const IpState);
        (
            s.tcp_syn_cookie_sent,
            s.tcp_syn_cookie_ok,
            s.tcp_syn_cookie_bad,
            s.tcp_syn_option_refused,
        )
    }

    /// Half-open occupancy at which cookie mode engages, for a test that must
    /// cross it without restating the derivation.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn syn_cookie_watermark(state: *const u8) -> u32 {
        super::syn_cookie_watermark(&*(state as *const IpState))
    }

    /// Local port latched on a connection slot.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn conn_local_port(state: *const u8, idx: usize) -> u16 {
        (&(*(state as *const IpState)).tcp_conns)[idx].local_port
    }

    /// Global challenge-ACK bucket: `(remaining, ticks_into_refill_window)`.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn challenge_bucket(state: *const u8) -> (u8, u8) {
        let s = &*(state as *const IpState);
        (s.chal_ack_budget, s.chal_refill_ticks)
    }

    /// Sequence and window variables of one connection slot, so a test can
    /// assert what a segment did to the state machine rather than inferring
    /// it from emitted frames.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub struct ConnView {
        /// `TcpState` discriminant.
        pub state: u8,
        pub local_port: u16,
        pub remote_port: u16,
        pub snd_una: u32,
        pub snd_nxt: u32,
        pub snd_wnd: u16,
        pub snd_wl1: u32,
        pub snd_wl2: u32,
        pub rcv_nxt: u32,
        pub rcv_wnd: u16,
        pub dup_ack_count: u8,
        pub chal_budget: u8,
        /// Reorder slots holding a segment.
        pub reorder_slots: u8,
        pub is_datagram: bool,
        pub local_slot: u16,
        pub owner_tag: u16,
        /// The lane the connection's events go to (0 = the node's).
        pub lane: u8,
        /// The sidebands granted (`net_proto::flag`).
        pub flags: u8,
        /// Bytes this module keeps of what the connection sent.
        pub sbuf_len: u32,
        /// Bytes handed down and not yet sent.
        pub staged: u32,
        /// A close owed behind the staged bytes.
        pub fin_pending: bool,
        /// Unanswered retransmissions or probes.
        pub retries: u8,
        /// The close notification latched on the slot (`NOTIFY_*`).
        pub notify: u8,
    }

    /// The send pool: `(blocks backed, blocks free, takes, misses)`.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn send_pool(state: *const u8) -> (u16, u16, u32, u32) {
        let p = &(*(state as *const IpState)).send_pool;
        let (made, free) = p.counts();
        (made, free, p.takes, p.misses)
    }

    /// Handshakes waiting on a neighbour: (listed, overflowed).
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn arp_wait(state: *const u8) -> (usize, u32) {
        let s = &*(state as *const IpState);
        (s.arp_wait_len as usize, s.arp_wait_overflow)
    }

    /// Continuity counters.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn cont_stats(state: *const u8) -> super::continuity::ContStats {
        (*(state as *const IpState)).cont.stats
    }

    /// The flow identity of connection `idx`, as a coordinator names it.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn flow_id(state: *const u8, idx: usize) -> [u8; 16] {
        super::continuity::flow_id_of(&*(state as *const IpState), idx)
    }

    /// The checkpoint layout digest `PAIR_PREPARE` must carry.
    pub fn codec_digest() -> [u8; 32] {
        super::continuity::codec_digest()
    }

    /// Phase of shadow `i` (0 = empty).
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn shadow_phase(state: *const u8, i: usize) -> u8 {
        let s = &*(state as *const IpState);
        if s.cont.shadows[i].in_use == 0 {
            0
        } else {
            s.cont.shadows[i].phase
        }
    }

    /// Mirror `i`: (in_use, live, profile, delta_no, recv_horizon).
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn mirror_view(state: *const u8, i: usize) -> (bool, bool, u8, u32, u32) {
        let m = &(*(state as *const IpState)).cont.mirrors[i];
        (
            m.in_use != 0,
            m.live != 0,
            m.profile,
            m.delta_no,
            m.recv_horizon,
        )
    }

    /// `TcpState` discriminants a test compares `ConnView::state` against.
    pub const STATE_ESTABLISHED: u8 = tcp::TcpState::Established as u8;
    pub const STATE_FIN_WAIT1: u8 = tcp::TcpState::FinWait1 as u8;
    pub const STATE_FIN_WAIT2: u8 = tcp::TcpState::FinWait2 as u8;
    pub const STATE_CLOSE_WAIT: u8 = tcp::TcpState::CloseWait as u8;
    pub const STATE_LAST_ACK: u8 = tcp::TcpState::LastAck as u8;
    pub const STATE_TIME_WAIT: u8 = tcp::TcpState::TimeWait as u8;
    pub const STATE_CLOSED: u8 = tcp::TcpState::Closed as u8;

    /// The congestion window a takeover restarts at.
    pub fn initial_cwnd() -> u16 {
        tcp::INITIAL_CWND
    }

    /// Force congestion state on `idx`.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn set_congestion(
        state: *mut u8,
        idx: usize,
        cwnd: u16,
        ssthresh: u16,
        in_recovery: bool,
    ) {
        let c = &mut (&mut (*(state as *mut IpState)).tcp_conns)[idx];
        c.cwnd = cwnd;
        c.ssthresh = ssthresh;
        c.in_recovery = in_recovery;
    }

    /// The RTT estimator after `samples` (ms) on a fresh connection, each
    /// one timed and acknowledged (`rtt_arm` / `rtt_ack`): SRTT and RTTVAR
    /// in ms, the RTO, and the RTO after `backoffs` back-offs. The initial
    /// RTO when `samples` is empty.
    pub fn rtt_estimate(samples: &[u32], backoffs: u32) -> (u32, u32, u16, u16) {
        let mut c = tcp::TcpConn::new();
        let mut now = 1_000u32;
        for (i, &r) in samples.iter().enumerate() {
            let seq = 1 + i as u32;
            tcp::rtt_arm(&mut c, seq, now);
            now = now.wrapping_add(r);
            tcp::rtt_ack(&mut c, seq.wrapping_add(1), now);
            now = now.wrapping_add(10);
        }
        let rto = c.rto;
        for _ in 0..backoffs {
            tcp::rto_backoff(&mut c);
        }
        (u32::from(c.srtt) >> 3, u32::from(c.rttvar) >> 2, rto, c.rto)
    }

    /// Force the retransmit timer of `idx`.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn set_retransmit_timer(state: *mut u8, idx: usize, ticks: u16) {
        (&mut (*(state as *mut IpState)).tcp_conns)[idx].retransmit_timer = ticks;
    }

    /// The decoded connection held by shadow `i`.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn shadow_conn_view(state: *const u8, i: usize) -> ConnView {
        let c = &(*(state as *const IpState)).cont.shadows[i].conn;
        ConnView {
            state: c.state as u8,
            local_port: c.local_port,
            remote_port: c.remote_port,
            snd_una: c.snd_una,
            snd_nxt: c.snd_nxt,
            snd_wnd: c.snd_wnd,
            snd_wl1: c.snd_wl1,
            snd_wl2: c.snd_wl2,
            rcv_nxt: c.rcv_nxt,
            rcv_wnd: c.rcv_wnd,
            dup_ack_count: c.dup_ack_count,
            chal_budget: c.chal_budget,
            reorder_slots: c.reorder_slots.iter().filter(|r| r.valid).count() as u8,
            is_datagram: c.is_datagram,
            local_slot: c.local_slot,
            owner_tag: c.owner_tag,
            lane: c.lane,
            flags: c.flags,
            sbuf_len: if c.sbuf == tcp::SBUF_NONE {
                0
            } else {
                c.sbuf_len
            },
            staged: tcp::staged(c),
            fin_pending: c.fin_pending,
            retries: c.retries,
            notify: c.pending_close_notify,
        }
    }

    /// Connection slots reserved for shadows.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn reserved_slots(state: *const u8) -> usize {
        let s = &*(state as *const IpState);
        s.tcp_conns
            .iter()
            .filter(|c| {
                c.state == tcp::TcpState::Closed
                    && c.pending_close_notify == super::continuity::NOTIFY_SHADOW_RESERVED
            })
            .count()
    }

    /// Congestion and timer fields of connection `idx`:
    /// (cwnd, ssthresh, in_recovery, retransmit_timer in 50 ms sweep
    /// windows, rto in ms).
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn conn_timers(state: *const u8, idx: usize) -> (u16, u16, bool, u16, u16) {
        let c = &(&(*(state as *const IpState)).tcp_conns)[idx];
        (c.cwnd, c.ssthresh, c.in_recovery, c.retransmit_timer, c.rto)
    }

    /// Read one connection slot.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn conn_view(state: *const u8, idx: usize) -> ConnView {
        let c = &(&(*(state as *const IpState)).tcp_conns)[idx];
        ConnView {
            state: c.state as u8,
            local_port: c.local_port,
            remote_port: c.remote_port,
            snd_una: c.snd_una,
            snd_nxt: c.snd_nxt,
            snd_wnd: c.snd_wnd,
            snd_wl1: c.snd_wl1,
            snd_wl2: c.snd_wl2,
            rcv_nxt: c.rcv_nxt,
            rcv_wnd: c.rcv_wnd,
            dup_ack_count: c.dup_ack_count,
            chal_budget: c.chal_budget,
            reorder_slots: c.reorder_slots.iter().filter(|r| r.valid).count() as u8,
            is_datagram: c.is_datagram,
            local_slot: c.local_slot,
            owner_tag: c.owner_tag,
            lane: c.lane,
            flags: c.flags,
            sbuf_len: if c.sbuf == tcp::SBUF_NONE {
                0
            } else {
                c.sbuf_len
            },
            staged: tcp::staged(c),
            fin_pending: c.fin_pending,
            retries: c.retries,
            notify: c.pending_close_notify,
        }
    }

    /// Force a connection's advertised receive window, standing in for the
    /// consumer backpressure that closes it in production.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn set_rcv_wnd(state: *mut u8, idx: usize, wnd: u16) {
        (&mut (*(state as *mut IpState)).tcp_conns)[idx].rcv_wnd = wnd;
    }

    /// Initial send sequence number latched on a connection slot.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn conn_iss(state: *const u8, idx: usize) -> u32 {
        (&(*(state as *const IpState)).tcp_conns)[idx].iss
    }

    /// ARP cache view for one address: `(mac, pinned, pin_count, revalidate)`.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn arp_entry(state: *const u8, ip: u32) -> Option<([u8; 6], bool, u8, bool)> {
        let s = &*(state as *const IpState);
        for e in arp_tab(s).iter() {
            if e.valid && e.ip == ip {
                return Some((e.mac, e.pinned, e.pin_count, e.probe));
            }
        }
        None
    }

    /// Seed an ARP cache entry directly, standing in for whatever traffic
    /// would have installed it.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn seed_arp(state: *mut u8, ip: u32, mac: [u8; 6]) {
        let s = &mut *(state as *mut IpState);
        let now = dev_millis(&*s.syscalls) as u32;
        arp::insert(arp_tab(s), ip, mac, now);
    }

    /// Addresses with a resolution outstanding.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn arp_pending_count(state: *const u8) -> u32 {
        let s = &*(state as *const IpState);
        arp::pending_count(arp_pending(s))
    }

    /// IPv6 peer view for `addr`: `(mac, state, pins, probe)`.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn v6_peer(state: *const u8, addr: &[u8; 16]) -> Option<([u8; 6], u8, u16, u8)> {
        let s = &*(state as *const IpState);
        for p in v6t::peer_tab(s).iter() {
            if p.state != v6t::PEER_FREE && p.addr == *addr {
                return Some((p.mac, p.state, p.pins, p.probe));
            }
        }
        None
    }

    /// IPv6 peer entries in use, and the table's size.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn v6_peers(state: *const u8) -> (usize, usize) {
        let s = &*(state as *const IpState);
        let used = v6t::peer_tab(s)
            .iter()
            .filter(|p| p.state != v6t::PEER_FREE)
            .count();
        (used, s.v6_peer_len as usize)
    }

    /// The IPv6 translation counters.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn v6t_stats(state: *const u8) -> v6t::V6tStats {
        (*(state as *const IpState)).v6t_stats
    }

    /// Drive one periodic ARP maintenance pass.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn arp_maintenance(state: *mut u8) {
        super::step_arp_maintenance(&mut *(state as *mut IpState));
    }

    /// DHCP client state as its discriminant, plus the bound identity:
    /// `(state, local_ip, netmask, gateway)`.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn dhcp_view(state: *const u8) -> (u8, u32, u32, u32) {
        let s = &*(state as *const IpState);
        (s.dhcp.state as u8, s.local_ip, s.netmask, s.gateway)
    }

    /// The DHCP client's current transaction id.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn dhcp_xid(state: *const u8) -> u32 {
        (*(state as *const IpState)).dhcp.xid
    }

    /// The resolver address in use.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn dns_server(state: *const u8) -> u32 {
        (*(state as *const IpState)).dns_server
    }

    /// Overwrite the DHCP client's exchange state so a test can drive a
    /// reply against a known transaction.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn set_dhcp_exchange(
        state: *mut u8,
        dhcp_state: u8,
        xid: u32,
        offered_ip: u32,
        server_ip: u32,
    ) {
        let s = &mut *(state as *mut IpState);
        s.dhcp.state = match dhcp_state {
            1 => super::dhcp::DhcpState::Discovering,
            2 => super::dhcp::DhcpState::Requesting,
            3 => super::dhcp::DhcpState::Bound,
            _ => super::dhcp::DhcpState::Idle,
        };
        s.dhcp.xid = xid;
        s.dhcp.offered_ip = offered_ip;
        s.dhcp.server_ip = server_ip;
    }

    /// Mark a renewal REQUEST as outstanding.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn set_dhcp_renew_sent(state: *mut u8, sent: bool) {
        (*(state as *mut IpState)).dhcp.renew_sent = sent;
    }

    /// Force the IP stack into a "configured" state with the given
    /// MAC and IP. Skips DHCP entirely. Tests that exercise DHCP
    /// itself should not call this.
    ///
    /// # Safety
    /// `state` must point to a fully-initialised `IpState` (i.e.
    /// `module_new` has already returned).
    pub unsafe fn force_configured(
        state: *mut u8,
        mac: [u8; 6],
        local_ip: u32,
        netmask: u32,
        gateway: u32,
    ) {
        let s = &mut *(state as *mut IpState);
        s.mac_addr = mac;
        s.mac_valid = true;
        s.local_ip = local_ip;
        s.netmask = netmask;
        s.gateway = gateway;
        s.ip_configured = true;
        s.use_dhcp = 0;
        // Mirror the primary identity into slot 0 of the address table.
        super::sync_primary_slot(s);
    }

    /// Number of active local-address slots (primary + secondaries).
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn local_addr_count(state: *const u8) -> usize {
        let s = &*(state as *const IpState);
        let mut n = 0;
        if s.local_ip != 0 {
            n += 1;
        }
        let mut i = 1;
        while i < super::MAX_LOCAL_ADDRS {
            if s.local_addrs[i].is_active() {
                n += 1;
            }
            i += 1;
        }
        n
    }

    /// Resolve a dst IPv4 to its local-address slot, or `None` if not ours.
    /// Mirrors the RX-path demux used by the module.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn local_slot_for_dst(state: *const u8, dst: u32) -> Option<u16> {
        super::local_slot_for_dst(&*(state as *const IpState), dst)
    }

    /// Read the `local_slot` axis latched on a TCP conn slot.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn conn_local_slot(state: *const u8, idx: usize) -> u16 {
        (&(*(state as *const IpState)).tcp_conns)[idx].local_slot
    }

    /// Inspect the local IP currently held by the IP stack.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn local_ip(state: *const u8) -> u32 {
        (*(state as *const IpState)).local_ip
    }

    /// Borrow the connection table for assertion. Returns the slot
    /// count `(used, total)`.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`. The borrow lives
    /// only for the call; tests run single-threaded so no aliasing.
    /// Free slots the allocator's stack currently names.
    pub unsafe fn free_stack_len(state: *const u8) -> usize {
        (*(state as *const IpState)).free_len as usize
    }

    /// Slots examined by the allocator's rebuild and window scans so far.
    pub unsafe fn alloc_scanned(state: *const u8) -> u32 {
        (*(state as *const IpState)).alloc_scanned
    }

    /// Connections the table holds inline, before any elastic grant.
    pub const CONN_FIRST: usize = super::conn_arena::CONN_FIRST;

    /// Connection-table growth: `(backed slots, chunks granted, grants
    /// refused)`.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn conn_arena_stats(state: *const u8) -> (usize, u32, u32) {
        let a = &(*(state as *const IpState)).tcp_conns;
        (a.len(), a.grants, a.denials)
    }

    /// Back the connection table up to `slots` (capped at the ceiling)
    /// the way the allocator grows it, so a test can exercise a large
    /// table without first filling it. Returns the slots now backed.
    ///
    /// # Safety
    /// `state` must point to an initialised `IpState`.
    pub unsafe fn reserve_conn_slots(state: *mut u8, slots: usize) -> usize {
        let s = &mut *(state as *mut IpState);
        while s.tcp_conns.len() < slots && super::grow_conn_table(s) {}
        s.tcp_conns.len()
    }

    /// Slots in use and slots backed: `(used, backed)`. The second is the
    /// bound a test may index the table up to; the ceiling is
    /// `MAX_TCP_CONNS`.
    pub unsafe fn conn_count(state: *const u8) -> (usize, usize) {
        let s = &*(state as *const IpState);
        let mut used = 0;
        for c in s.tcp_conns.iter() {
            if c.state != tcp::TcpState::Closed {
                used += 1;
            }
        }
        (used, s.tcp_conns.len())
    }

    /// Snapshot of the per-tick telemetry counters. Tests use this to
    /// gate on "the data path is starved" (`idle_steps` ≈ ticks) vs
    /// "back-pressure caused stalls" (`bp_steps` > 0) without parsing
    /// the periodic `[ip] tlm …` log line.
    pub struct TlmSnapshot {
        pub bytes_in: u32,
        pub bytes_out: u32,
        pub idle_steps: u32,
        pub bp_steps: u32,
        pub step_count: u32,
    }

    /// # Safety
    /// `state` must point to an initialised `IpState`. Single-threaded
    /// borrow as for `conn_count`.
    pub unsafe fn tlm_snapshot(state: *const u8) -> TlmSnapshot {
        let s = &*(state as *const IpState);
        TlmSnapshot {
            bytes_in: s.tlm.bytes_in,
            bytes_out: s.tlm.bytes_out,
            idle_steps: s.tlm.idle_steps,
            bp_steps: s.tlm.bp_steps,
            step_count: s.step_count,
        }
    }
}

// Wasm entry-point wrappers — no-op on non-wasm targets. See
// `crates/fluxor-rt/src/wasm_entry.rs` for the wasm32 module_init_wasm /
// module_step_wasm definitions.
fluxor_rt::wasm_entry!();
