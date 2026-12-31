//! The node's host sockets: the stream (`net_proto`) and datagram
//! (`datagram`) surfaces served over the host's TCP and UDP, the half of
//! the provider a graph names as `linux_net`.
//!
//! Commands arrive as whole records on lanes, and events and data leave as
//! whole records, framed `tlv16` as the surfaces frame them. Every consumer
//! is a lane, added and removed with its owner ([`Sockets::attach`]): the
//! owner of the module writing its commands, the node or a workload. Lanes are drained in the order they attached, so the node graph's,
//! which attach first and in wiring order, come before any workload's, and
//! a bulk stream on a later lane cannot serialise ahead of
//! latency-critical traffic on an earlier one. A lane reaches only the
//! connections and endpoints it opened, and their events go to it alone.
//!
//! Every lane carries the owner its commands act for and what that owner
//! may claim ([`Sockets::gate`]); a lane's commands wait until it has one.
//! A new bind of an owner that is not the node's needs its admission open
//! and, to listen, the owner's grant for the endpoint
//! (`net_proto::grant`).
//!
//! The engine runs in steps ([`Sockets::step`]), each planned against what
//! every destination ring can take ([`View`]) and handed on after it
//! ([`Sockets::drain_out`]), so a write that is all-or-nothing on a ring is
//! all-or-nothing here. Sockets are non-blocking and level-triggered in one
//! epoll set, which is also what wakes the serve loop ([`Sockets::wake`]);
//! names are resolved on a thread of their own with the host's resolver
//! ladder (`getaddrinfo`), its answers cached.
//!
//! ## What outlives this provider
//!
//! Each lane's open set (`fluxor_host_lane::open_set`) says what its
//! consumer is owed if this provider ends. A slot is one item, whose
//! statement follows from the slot alone ([`Sockets::item`]), and so is a
//! command that is owed an answer, from the moment it is taken off its ring
//! ([`Sockets::account`]) until it is answered; the slot it makes goes on as
//! the same item. The runtime holds the socket of each listener and datagram
//! endpoint, and the next provider takes them up under their ids
//! ([`Sockets::resume`]): a client that connects meanwhile waits in the
//! listener's queue, and a datagram in the endpoint's buffer. A connection
//! ends with its provider, which alone knows how much of the stream has
//! crossed: its consumer is told so, and its id stays spoken for.

use std::collections::VecDeque;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::sync::Arc;
use std::time::Duration;

use fluxor_host_lane::control::{self, gate};
use fluxor_host_lane::open_set::{Handed, Item};
use fluxor_host_lane::provider::{Poll, Reading};
use fluxor_host_lane::ring::View;

// The stream and datagram surfaces this provider serves
// (`contracts/net/net_proto.rs`, `contracts/net/datagram.rs`); the contract
// modules are the only source of their values and layouts.
use fluxor_abi::answer;
use fluxor_abi::contracts::net::datagram as dgc;
use fluxor_abi::contracts::net::net_proto as np;
use fluxor_abi::contracts::net::stream_credit;
use np::{
    CLOSED_GONE, CLOSED_ID_GRACE_MS, CLOSED_PEER_FIN, CMD_BIND, CMD_CLOSE, CMD_CONNECT_TO,
    CMD_SEND, MSG_ACCEPTED, MSG_BOUND, MSG_CLOSED, MSG_CONNECTED, MSG_DATA, MSG_ERROR,
};

/// An owner, as the runtime names it: slot and generation. The node's own
/// is slot 0, generation 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Owner {
    pub slot: u16,
    pub generation: u32,
}

impl Owner {
    /// The node's own owner.
    pub const NODE: Owner = Owner {
        slot: 0,
        generation: 0,
    };

    /// Whether this is the node's own owner.
    pub fn is_node(&self) -> bool {
        *self == Owner::NODE
    }
}

/// What an instance is built with.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// Connection slots (listeners, accepted and dialled connections).
    pub max_conns: usize,
    /// Per-connection unsent-byte backlog cap.
    pub write_buf_max: usize,
    /// `listen()` backlog.
    pub listen_backlog: i32,
}

impl Default for Config {
    /// The surfaces' defaults.
    fn default() -> Config {
        Config {
            max_conns: MAX_CONNS_DEFAULT,
            write_buf_max: WRITE_BUF_DEFAULT,
            listen_backlog: LISTEN_BACKLOG_DEFAULT,
        }
    }
}

/// How long a deferred `CMD_CLOSE` waits for the connection's queued bytes to
/// reach the wire before closing anyway.
///
/// The wait exists so a close does not discard what the consumer already
/// handed over (RFC 793 §3.5). It is bounded because a peer that has stopped
/// reading would otherwise hold the slot and its descriptor for good: past
/// this the remainder is dropped, loudly, which is a reported loss rather than
/// a silent one.
const CLOSE_DRAIN_MAX_MS: u64 = 10_000;

const DG_CMD_BIND: u8 = dgc::CMD_DG_BIND;
const DG_CMD_SEND_TO: u8 = dgc::CMD_DG_SEND_TO;
const DG_CMD_CLOSE: u8 = dgc::CMD_DG_CLOSE;
const DG_MSG_BOUND: u8 = dgc::MSG_DG_BOUND;
const DG_MSG_RX_FROM: u8 = dgc::MSG_DG_RX_FROM;
const DG_MSG_CLOSED: u8 = dgc::MSG_DG_CLOSED;
const DG_MSG_ERROR: u8 = dgc::MSG_DG_ERROR;
const DG_AF_INET: u8 = dgc::AF_INET;
/// Datagram destination given as a DNS name (`[len][name]`), resolved by
/// this provider exactly as a stream dial is. A name not yet in the cache
/// starts a lookup and the datagram is DROPPED: a datagram sender
/// retransmits, and the next send after the answer lands goes out.
const DG_AF_NAME: u8 = dgc::AF_NAME;

/// The largest record an events lane carries, header included (the
/// `net_out` port's `max_record`): a `MSG_DATA` of 1460 bytes (`STREAM_CHUNK`) is 1465, and
/// a datagram is delivered only while its `MSG_DG_RX_FROM` frame fits this
/// bound — 1472 bytes of IPv4 payload, one Ethernet MTU. A larger host
/// datagram is dropped and counted (`dg_rx_dropped`), never cut.
pub const OUT_MAX_RECORD: usize = dgc::TRANSPORT_RECORD_MAX;
/// The largest command record acted on, header included (the `net_in`
/// port's `accepts_record`): the command scratch.
pub const IN_ACCEPTS_RECORD: usize = 3 + CMD_MAX;
/// Data bytes one `MSG_DATA` frame carries.
const STREAM_CHUNK: usize = 1460;
const _: () = assert!(3 + np::DATA_HEAD + STREAM_CHUNK <= OUT_MAX_RECORD);
/// Ring bytes one `MSG_DATA` frame takes beyond its data: the frame header,
/// the connection id, the ring's length word and its padding to 4.
const STREAM_FRAME_OVERHEAD: usize = 3 + np::DATA_HEAD + 4 + 3;

/// The stream bytes `room` writable bytes of a lane carry as `MSG_DATA`
/// frames of at most `STREAM_CHUNK` each, every frame a record of its own.
const fn stream_data_fits(room: usize) -> usize {
    let per = STREAM_FRAME_OVERHEAD + STREAM_CHUNK;
    (room / per) * STREAM_CHUNK + (room % per).saturating_sub(STREAM_FRAME_OVERHEAD)
}

const CONN_TYPE_TCP: u8 = 1;
const CONN_TYPE_UDP_BOUND: u8 = 2;

/// Connection slots (listeners + clients) when the graph does not set
/// `max_conns`. The table is a heap `Vec` sized once at start from the
/// graph's `max_conns`, capped at
/// `MAX_CONNS_CAP` because net_proto carries the slot index
/// as `u16 LE`. A slot holds no buffer until a send backs up, so a large
/// table of idle connections costs only the fixed per-slot fields.
pub const MAX_CONNS_DEFAULT: usize = 128;
/// Hard ceiling on `max_conns`: the wire id is a `u16`. A configured value
/// outside `MAX_CONNS_MIN..=MAX_CONNS_CAP` is refused at start, never
/// adjusted.
pub const MAX_CONNS_CAP: usize = 65535;
/// Floor on `max_conns`: one listener and one connection.
pub const MAX_CONNS_MIN: usize = 2;
/// Ready-event batch drained from the epoll set per step. Level
/// triggered, so a socket left out of one batch is served next step.
const READY_BATCH: usize = 1024;
/// The epoll token of the resolver's doorbell: no slot has it.
const RESOLVER_TOKEN: u64 = u64::MAX;
/// Records one lane holds before it takes no more off its ring.
const INBOX_RECORDS: usize = 32;
/// Bytes one lane holds before it takes no more off its ring.
const INBOX_BYTES: usize = 192 * 1024;
/// Lanes attached at once: one per lane key (a byte). The runtime adds no
/// more than the graph's `lanes`, the node graph's and its workloads'.
pub const MAX_LANES: usize = 256;
/// Datagram endpoints take slots below this: an endpoint id is a byte, and
/// `0xFF` is `dgc::NO_ENDPOINT`, never an id.
const DG_ENDPOINT_SLOTS: usize = 255;
const _: () = assert!(DG_ENDPOINT_SLOTS <= dgc::NO_ENDPOINT as usize);
/// Control frames held for one destination while it is full. At the
/// cap the sources that would add to it pause: the lane's commands are left
/// on its ring and its listeners' pending connections in the host's
/// accept queue, so a wedged consumer back-pressures its producer.
/// No queued frame is ever evicted. What can still arrive while paused is
/// bounded by the slots the lane already holds (each emits at most a
/// connect result, a peer report and a close), so the queue never passes
/// [`Sockets::pending_ctrl_ceiling`]; a frame refused there is
/// counted and logged.
pub const PENDING_CTRL_CAP: usize = 256;
/// Per-connection write backlog cap when the graph does not set
/// `write_buf_kib`. A backlog keeps room for one more of the largest
/// commands ([`CMD_MAX`]) and holds its lane without it, so 256 KiB lets a
/// consumer be four such commands ahead of a peer that has stopped reading
/// before the other connections of its lane wait. The buffer grows from
/// 64 KiB as a backlog does and is released with the slot, so the cap is a
/// per-connection worst case, not a resident cost.
pub const WRITE_BUF_DEFAULT: usize = 256 * 1024;
/// The largest command frame payload acted on (the command scratch). A
/// larger frame is answered `MESSAGE_TOO_LONG` in the shape its command's requester
/// waits on.
pub const CMD_MAX: usize = 49152;
/// Listen backlog when the graph does not set `listen_backlog`. The
/// kernel's SYN queue must absorb a whole connect burst; at 8 a
/// 32-client burst dropped SYNs 9..=32.
pub const LISTEN_BACKLOG_DEFAULT: i32 = 128;

// Intentionally NOT Copy: `write_buf` owns a heap allocation.
// References / field-access only.
struct Conn {
    fd: i32,
    conn_type: u8,
    state: u8,
    /// For TCP listeners (`conn_type == 1, state == 3`): the port the
    /// listener is bound to. Used by `cmd_bind` to recognise
    /// re-binds on the same port. Zero for non-listener slots.
    port: u16,
    /// `CMD_CLOSE` arrived while `write_buf` still held unsent bytes. The
    /// close waits for them: RFC 793 §3.5 has CLOSE transmit everything
    /// already queued, and `close(2)` over a live backlog drops it — the peer
    /// then reads a clean FIN on a response short by exactly that much, with
    /// no error anywhere to say so. The bare-metal `ip` module defers its FIN
    /// for the same reason.
    close_when_drained: bool,
    /// When the deferred close gives up and closes regardless.
    close_deadline: Option<std::time::Instant>,
    /// Bytes already drained from `write_buf`.
    write_offset: u32,
    /// Total valid bytes in `write_buf` (drained slice is `[offset..len]`).
    write_len: u32,
    /// Sidebands granted (`np::flag`): a listener's go to what it accepts, a
    /// dial's to the connection it makes.
    flags: u8,
    /// Bytes of the stream the host has taken, modulo 2^32: the offset the
    /// send limit is counted from (`stream_credit`).
    taken: u32,
    /// The last send limit reported to a consumer granted `CREDIT`.
    limit_told: u32,
    /// The epoll set watches the socket for room to send: its backlog waits
    /// on it.
    tx_waiting: bool,
    /// The dial `CMD_CONNECT_TO` asked for, echoed in the `MSG_CONNECTED` or
    /// `MSG_ERROR` that answers it.
    dial: np::Dial,
    /// `state == 5` (resolving, no fd yet): the lookup this slot is waiting
    /// on. A result whose id does not match is stale — the slot was revoked
    /// and possibly retaken while the lookup ran — and is dropped.
    resolve_id: u32,
    /// The COMMANDING owner — the owner whose lane issued the bind/connect
    /// that created this slot (attribution is carried by the lane, never
    /// inferred from who serves it). Immutable for the life of the slot.
    owner: Owner,
    /// The lane whose command created this slot (an accepted connection
    /// takes its listener's). Every event about the slot goes to that
    /// lane's events, and a lane may act only on the slots it created.
    /// Immutable for the life of the slot.
    lane: u16,
    /// Unsent bytes. Empty until a send backs up; then grown as the backlog
    /// does (to the instance's `write_buf_max`) and kept until the slot is
    /// released.
    write_buf: Vec<u8>,
    /// `state == 4` (closed, id held): when the id is released if the
    /// consumer has not sent CMD_CLOSE by then. net_proto's release rule —
    /// after MSG_CLOSED the id stays the consumer's for
    /// `CLOSED_ID_GRACE_MS`, so its CMD_CLOSE can never land on a newcomer
    /// that took the same index, and a consumer that never closes cannot
    /// pin the slot either. The grace runs from when the consumer has read
    /// the MSG_CLOSED; `None` until then ([`sweep_held_slots`]).
    release_at: Option<std::time::Instant>,
    /// `state == 4`: where on its lane's events the MSG_CLOSED ends, once it
    /// is planned there; how far the lane's commands must be acted on before
    /// the id goes, once the MSG_CLOSED is read; and when it goes whatever
    /// the consumer has read.
    told_at: Option<u64>,
    behind: u64,
    held_until: Option<std::time::Instant>,
    /// `state == 2`: the peer finished sending (`recv` returned 0). The
    /// socket stays open for the consumer to send on and is no longer read;
    /// `release_at` bounds how long it waits for the consumer's CMD_CLOSE,
    /// from the last bytes the host took for it (`host_took`).
    peer_fin: bool,
    /// `state == 1` (connecting): the addresses this name resolved to that
    /// have not been tried yet, in the host's order. A refused or
    /// unreachable connect moves to the next before it is reported, so a
    /// name whose first address is dead — `localhost` on a dual-stack box
    /// answering `::1` ahead of `127.0.0.1` — still reaches a service
    /// listening on the other one.
    alts: Vec<Resolved>,
    /// `state == 1`: when the attempt now in `fd` was started, so a family
    /// that is black-holed rather than refusing does not hold the dial for
    /// the whole connect timeout (RFC 8305 §5).
    attempt_started: Option<std::time::Instant>,
    /// `state == 1` or `5`: when the whole dial is given up, whatever is
    /// being looked up or in flight and whatever is left in `alts`
    /// (`CONNECT_GIVE_UP`).
    give_up_at: Option<std::time::Instant>,
    /// `state == 1`: attempts started BEFORE the one in `fd` and still in
    /// flight. The first of any of them to connect wins and the rest are
    /// closed; a consumer never learns a race happened.
    racing: Vec<i32>,
    /// Datagram endpoints only: for each peer heard from, the local address
    /// its last datagram arrived at, `(peer addr, peer port, local addr)`
    /// with addresses as `s_addr`. A send to that peer leaves from that
    /// address, so an endpoint bound to every address answers from the one
    /// it was asked at — not from whichever source the route prefers, which
    /// the asker (and connection tracking, for a translated service) would
    /// not take for the answer. At most [`DG_REPLY_FROM_MAX`] peers, the
    /// longest unheard replaced first.
    dg_reply_from: Vec<(u32, u16, u32)>,
    /// Datagram endpoints only: arrivals not delivered to the consumer — its
    /// lane was full or held control frames, or the datagram was larger
    /// than one frame carries.
    dg_rx_dropped: u64,
    /// Its fd is out of the epoll set's reads while its lane cannot take
    /// what it would read ([`Sockets::park`]).
    rx_parked: bool,
    /// The item of its lane's open set this slot is.
    item: u64,
    /// `state == 3`: its consumer's close is taken and waits its turn. What
    /// is said of the slot meanwhile leaves nothing of it to take up.
    closing: bool,
}

/// Peers a datagram endpoint remembers the arrival address of.
const DG_REPLY_FROM_MAX: usize = 64;

/// The longest a closed connection's id waits for a consumer that has not
/// read its MSG_CLOSED. A lane whose consumer reads nothing for this long is
/// stopped, not slow, and its ids are not kept from every other lane.
const CLOSED_UNREAD_MAX: std::time::Duration = std::time::Duration::from_secs(60);

/// How long the runtime may take to close its copy of an endpoint's socket
/// once the endpoint is closed here ([`Sockets::closing_ports`]). A bind of
/// the port after that is refused while the copy is open, as any taken port's
/// is.
const COPY_CLOSES_IN: Duration = Duration::from_secs(1);

/// When the contract's grace interval, from now, is over.
fn id_grace() -> std::time::Instant {
    std::time::Instant::now() + std::time::Duration::from_millis(u64::from(CLOSED_ID_GRACE_MS))
}

impl Conn {
    /// The host took `n` more bytes of this stream. One whose peer has
    /// finished sending is being answered, and its grace starts again.
    fn host_took(&mut self, n: u32) {
        self.taken = self.taken.wrapping_add(n);
        if self.peer_fin {
            self.release_at = Some(id_grace());
        }
    }

    fn empty() -> Self {
        Self {
            fd: -1,
            conn_type: 0,
            state: 0,
            port: 0,
            closing: false,
            close_when_drained: false,
            close_deadline: None,
            write_offset: 0,
            write_len: 0,
            flags: 0,
            taken: 0,
            limit_told: 0,
            tx_waiting: false,
            dial: np::Dial::none(np::REQUESTER_TAG_NONE),
            resolve_id: 0,
            release_at: None,
            told_at: None,
            behind: 0,
            held_until: None,
            peer_fin: false,
            owner: Owner::NODE,
            lane: 0,
            write_buf: Vec::new(),
            alts: Vec::new(),
            attempt_started: None,
            give_up_at: None,
            racing: Vec::new(),
            dg_reply_from: Vec::new(),
            dg_rx_dropped: 0,
            rx_parked: false,
            item: 0,
        }
    }

    /// Whether this slot is a listener.
    fn is_listener(&self) -> bool {
        self.state == 3 && self.conn_type == CONN_TYPE_TCP
    }

    /// Whether this slot is a datagram endpoint.
    fn is_endpoint(&self) -> bool {
        self.state == 3 && self.conn_type == CONN_TYPE_UDP_BOUND
    }
}

/// Largest control frame a lane queue holds: a stream's peer report
/// (`MSG_PEER`, `[type][len: u16][conn_id: u16][family][addr: 16][port: u16]`),
/// queued with the accept it follows. Every control frame fits it, which
/// `send_msg` checks at compile time; data (`MSG_DATA`,
/// `DG_MSG_RX_FROM`) is never queued.
const CTRL_FRAME_MAX: usize = 3 + fluxor_abi::contracts::net::net_proto::PEER_LEN;

/// A control frame and how an item of its lane's open set stands once it is
/// told: the runtime has both or neither. Either may be absent.
#[derive(Clone, Copy)]
struct Ctrl {
    frame: [u8; CTRL_FRAME_MAX],
    /// Bytes of `frame`; 0 for no event.
    len: usize,
    item: Option<Item>,
    /// The held slot whose end it tells ([`Conn::told_at`]).
    ends: Option<u16>,
}

impl Ctrl {
    /// The event of `data`, `[type][payload]`, framed, with `item`. Every
    /// control frame fits a queue slot, checked at compile time, so none can
    /// be too large to build.
    fn of<const N: usize>(data: &[u8; N], item: Option<Item>) -> Ctrl {
        const {
            assert!(
                N >= 1 && N + 2 <= CTRL_FRAME_MAX,
                "a control frame must fit a queue slot"
            );
        }
        let [n0, n1] = ((N - 1) as u16).to_le_bytes();
        let mut frame = [0u8; CTRL_FRAME_MAX];
        frame[..3].copy_from_slice(&[data[0], n0, n1]);
        frame[3..N + 2].copy_from_slice(&data[1..]);
        Ctrl {
            frame,
            len: N + 2,
            item,
            ends: None,
        }
    }

    fn event(&self) -> &[u8] {
        &self.frame[..self.len]
    }
}

/// Control frames waiting for room on one destination, in order.
type PendingCtrl = std::collections::VecDeque<Ctrl>;

/// What one lane's owner may claim, as the runtime last said
/// ([`Sockets::gate`]).
#[derive(Clone, Debug)]
struct LaneGate {
    /// `control::gate` flags.
    flags: u8,
    /// The owner's whole grant set.
    grants: Vec<u8>,
}

/// One lane's commands, taken off its ring and not yet acted on, each with
/// the item it is in the lane's open set when it is one.
#[derive(Default)]
struct Inbox {
    recs: VecDeque<(Vec<u8>, Option<u64>)>,
    bytes: usize,
}

impl Inbox {
    fn has_room(&self) -> bool {
        self.recs.len() < INBOX_RECORDS && self.bytes < INBOX_BYTES
    }

    fn push(&mut self, rec: &[u8], item: Option<u64>) {
        self.bytes += rec.len();
        self.recs.push_back((rec.to_vec(), item));
    }

    fn pop(&mut self) -> Option<(Vec<u8>, Option<u64>)> {
        let r = self.recs.pop_front()?;
        self.bytes -= r.0.len();
        Some(r)
    }
}

/// Records planned for one destination in this step, each with how an item
/// of the lane's open set then stands, and what its ring could take when the
/// step began. An empty record is none.
struct Outq {
    view: View,
    recs: VecDeque<(Vec<u8>, Option<Item>)>,
}

impl Outq {
    fn new() -> Outq {
        Outq {
            view: View::NONE,
            recs: VecDeque::new(),
        }
    }

    /// Plan `rec` and `item` whole and together, or refuse them.
    fn put(&mut self, rec: &[u8], item: Option<Item>) -> bool {
        let rec_len = (!rec.is_empty()).then_some(rec.len());
        if !self
            .view
            .fits_both(item.as_ref().map(Item::note_len), rec_len)
        {
            return false;
        }
        self.recs.push_back((rec.to_vec(), item));
        true
    }

    /// Bytes of `MSG_DATA` frames that fit after what is planned.
    fn room(&self) -> usize {
        self.view.room(OUT_MAX_RECORD)
    }
}

/// A lane: its own commands and its own events, which every event for a
/// slot the lane created goes to and nothing else does.
struct Lane {
    key: u8,
    owner: Owner,
    gate: Option<LaneGate>,
    inbox: Inbox,
    out: Outq,
    /// Control frames its events had no room for. Per lane, so one consumer
    /// that falls behind holds up only its own terminal results.
    pending: PendingCtrl,
    /// One of its connections' backlogs can take no further command
    /// ([`backlog_full`]): the lane's commands wait until it drains.
    held: bool,
    /// How far its consumer has come, as the runtime last said
    /// ([`Sockets::readings`]).
    reading: Reading,
    /// It holds an id whose MSG_CLOSED its consumer has not read.
    awaits_read: bool,
}

/// The engine: the connection table, every lane, the epoll set and the
/// resolver.
pub struct Sockets {
    /// Connection table, `max_conns` slots; the slot index is the
    /// net_proto conn id.
    conns: Vec<Conn>,
    /// The slots a listener or datagram endpoint was bound in, for the
    /// endpoint report ([`Sockets::bound_endpoints`]); a slot freed or
    /// reused since no longer reads as one and is dropped there.
    endpoint_slots: Vec<u16>,
    /// Per-connection write backlog cap (`write_buf_kib` param).
    write_buf_max: usize,
    /// `listen()` backlog for every listener this instance binds.
    listen_backlog: i32,
    /// epoll set holding every live fd, `data.u64` = slot index, and the
    /// resolver's doorbell. Level triggered: readiness is re-reported every
    /// step until consumed, so a socket skipped for back-pressure is not
    /// lost.
    epfd: i32,
    /// The resolver thread's doorbell (an eventfd in the epoll set), if the
    /// host gave one. The thread holds it too: a number either of them may
    /// still use is never another descriptor's.
    resolver_bell: Option<Arc<OwnedFd>>,
    /// Scratch for one `epoll_wait` batch.
    ready: Vec<libc::epoll_event>,
    ready_len: usize,
    /// One command frame's payload, `CMD_MAX` (48 KiB) bytes: `net_in`'s
    /// `accepts_record` less the frame header, so every record a producer
    /// the composer admitted can write fits. A frame whose payload is
    /// larger is answered `MESSAGE_TOO_LONG`, never acted on in part.
    cmd_buf: Box<[u8; CMD_MAX]>,
    msg_buf: Box<[u8; 16384]>,
    recv_buf: Box<[u8; 16384]>,
    /// The part of `recv_buf` a full destination left un-forwarded, and the
    /// slot it came from. A frame write is all-or-nothing, so a short
    /// write leaves bytes read from the socket but not yet delivered;
    /// they are already out of the kernel's buffer, so the only place
    /// they can be re-offered from is here. While a tail is held no
    /// socket is read, because `recv_buf` is the one place to read into
    /// and overwriting it is how those bytes would be lost.
    hold_slot: i32,
    hold_off: usize,
    hold_len: usize,
    /// The lane the held tail is owed to, fixed when the hold is taken: the
    /// slot may be closed while its tail waits, and its bytes still belong
    /// to the lane that was reading it.
    hold_lane: usize,
    /// Next slot to consider when allocating a connection. Used to
    /// allocate round-robin instead of "first free", so a slot freed
    /// in step T isn't immediately reused in step T+1 — that race lets
    /// stale `CMD_SEND` bytes from the previous session land on the
    /// fresh connection's fd, scrambling its response stream.
    next_alloc: usize,
    /// Control frames refused at `pending_ctrl_ceiling`. The pause at
    /// `PENDING_CTRL_CAP` keeps a queue below the ceiling, so this staying
    /// zero is the design holding.
    ctrl_refused: u64,
    /// Datagrams received and not delivered, over every endpoint.
    dg_rx_dropped: u64,
    /// The lanes, by lane index. A detached entry is `None` and its index
    /// may be reused, which is safe because detaching closes every slot the
    /// lane created.
    lanes: Vec<Option<Lane>>,
    /// The attached lanes' indices in the order they attached: the order
    /// their commands are acted on and their events handed on.
    order: Vec<usize>,
    /// The resolver thread's queues, started on the first name this
    /// instance is asked to dial. Everything crossing the thread boundary
    /// is owned: a job carries its own copy of the name.
    resolver: Option<Resolver>,
    /// Ids handed to lookups, so a result can be matched to the slot that
    /// is still waiting for it and no other.
    resolve_seq: u32,
    /// Slots in `resolving`, so a step with none pays nothing for the
    /// guard sweep.
    resolving: usize,
    /// Names a cache-warming lookup (a named datagram destination) is in
    /// flight for. A datagram sender retransmits while it waits, and
    /// without this every retransmit would queue another identical job.
    warming: Vec<String>,
    /// Positive cache, consulted BEFORE a slot is taken: `getaddrinfo` has
    /// no TTL to report, so entries live `DNS_CACHE_TTL`. It is what keeps
    /// the common case out of the resolver thread — and out of tls's single
    /// in-flight connect window, which a lookup would otherwise stretch to
    /// a DNS round-trip.
    dns_cache: Vec<DnsCacheEntry>,
    /// Something moved in this step: a command acted on, a record planned,
    /// backlog bytes written.
    moved: bool,
    /// The last step ended holding something it could not hand on with a
    /// socket left readable in the epoll set, unread: the set would report
    /// it at once, so it is not what wakes the loop then.
    holding: bool,
    /// This step left a socket the epoll set reported ready unread and
    /// still armed: a held tail, or a hangup on a parked socket.
    unread_ready: bool,
    /// Slots parked ([`Conn::rx_parked`]).
    parked: usize,
    /// The next item number: above every one this engine has given out or was
    /// handed.
    next_item: u64,
    /// Sockets opened in this step that the runtime is to hold: `(lane key,
    /// item, slot)`. The slot still has the socket, or its entry is gone
    /// ([`Sockets::free`]).
    keeps: Vec<(u8, u64, u16)>,
    /// Items whose socket the runtime was given to hold and that is closed
    /// here since: `(lane key, item)`.
    letgos: Vec<(u8, u64)>,
    /// The ports of the endpoints closed here in the last [`COPY_CLOSES_IN`],
    /// each with when: the runtime's copy of the socket may still have it.
    closing_ports: Vec<(u16, std::time::Instant)>,
}

/// What a step hands on to a lane's runtime side ([`Sockets::drain_out`]).
#[derive(Debug)]
pub enum Out<'a> {
    /// `socket` is to outlive this provider, held for `item`.
    Keep { item: u64, socket: BorrowedFd<'a> },
    /// An event, how an item of the lane's open set stands once it is told,
    /// or both as one.
    Tell {
        event: Option<&'a [u8]>,
        item: Option<&'a Item>,
    },
    /// The socket kept for `item` is closed here.
    Letgo { item: u64 },
}

/// What the next provider needs to take up slot `id` of this one:
/// `[kind][id: u16][port: u16][flags]`, little-endian.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Kept {
    kind: u8,
    id: u16,
    port: u16,
    flags: u8,
}

impl Kept {
    /// A listener on `port` that grants the sidebands `flags`.
    const LISTENER: u8 = 1;
    /// A datagram endpoint on `port`.
    const ENDPOINT: u8 = 2;
    /// A closed connection's id, spoken for until its consumer closes it.
    const ID: u8 = 3;
    const LEN: usize = 1 + 2 + 2 + 1;

    fn encode(&self) -> [u8; Kept::LEN] {
        let (id, port) = (self.id.to_le_bytes(), self.port.to_le_bytes());
        [self.kind, id[0], id[1], port[0], port[1], self.flags]
    }

    fn parse(p: &[u8]) -> Option<Kept> {
        let &[kind, i0, i1, p0, p1, flags] = p else {
            return None;
        };
        Some(Kept {
            kind,
            id: u16::from_le_bytes([i0, i1]),
            port: u16::from_le_bytes([p0, p1]),
            flags,
        })
    }

    /// Whether `socket` is the one this names: a socket of its kind, on its
    /// port, a listener's listening.
    fn names(&self, socket: &OwnedFd) -> bool {
        let of_kind = match self.kind {
            Kept::LISTENER => {
                control::socket_protocol(socket) == Some(libc::IPPROTO_TCP) && listens(socket)
            }
            Kept::ENDPOINT => control::socket_protocol(socket) == Some(libc::IPPROTO_UDP),
            _ => false,
        };
        // A bind of port 0 is kept so: whichever port it was given is its own.
        of_kind && (self.port == 0 || local_port(socket.as_raw_fd()) == Some(self.port))
    }
}

/// Whether stream socket `socket` is listening.
fn listens(socket: &OwnedFd) -> bool {
    let mut on: libc::c_int = 0;
    let mut len = core::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `on` and `len` are writable for the call.
    let rc = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ACCEPTCONN,
            (&raw mut on).cast(),
            &mut len,
        )
    };
    rc == 0 && on != 0
}

/// The local port of IPv4 socket `fd`; `None` for any other.
fn local_port(fd: RawFd) -> Option<u16> {
    // SAFETY: a plain structure of integers, for which zeroes are a value.
    let mut at: libc::sockaddr_in = unsafe { core::mem::zeroed() };
    let mut len = core::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    // SAFETY: `at` and `len` are writable for the call.
    let rc = unsafe { libc::getsockname(fd, (&raw mut at).cast(), &mut len) };
    (rc == 0 && i32::from(at.sin_family) == libc::AF_INET).then(|| u16::from_be(at.sin_port))
}

/// One address a name resolved to, in network order as the socket wants it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Resolved {
    V4([u8; 4]),
    V6([u8; 16]),
}

struct DnsCacheEntry {
    name: String,
    /// Every candidate the host gave, in its order. Cached whole so a name
    /// answered from cache falls back exactly as a freshly resolved one does.
    addrs: Vec<Resolved>,
    expires: std::time::Instant,
}

/// How many addresses one name may be dialled at. A name that resolves to
/// more than this is not worth a longer ladder: the connect timeout bounds
/// each rung, and a host with four dead addresses is down, not slow. The cut
/// is taken after the families are interleaved ([`dial_candidates`]), so
/// both families are dialled whenever the host answered both.
pub const MAX_DIAL_CANDIDATES: usize = 4;

/// Cache entries per instance; one slot per distinct name the graph dials.
const DNS_CACHE_SLOTS: usize = 32;
/// How long a positive answer is reused. `getaddrinfo` returns no TTL, so
/// the contract's fallback applies.
const DNS_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(60);

struct ResolveJob {
    id: u32,
    /// The stream slot waiting on this lookup; `None` for a datagram
    /// destination, which only warms the cache.
    slot: Option<usize>,
    name: String,
    /// Datagram sockets here are `AF_INET`, so their lookups ask for v4.
    v4_only: bool,
}

struct ResolveDone {
    id: u32,
    slot: Option<usize>,
    name: String,
    result: Result<Vec<Resolved>, i32>,
}

struct Resolver {
    jobs: std::sync::mpsc::Sender<ResolveJob>,
    done: std::sync::mpsc::Receiver<ResolveDone>,
}

impl Resolver {
    /// Start the thread; each answer it sends rings `bell` (an eventfd in
    /// the engine's epoll set, if there is one).
    fn start(bell: Option<Arc<OwnedFd>>) -> Option<Self> {
        let (jobs, job_rx) = std::sync::mpsc::channel::<ResolveJob>();
        let (done_tx, done) = std::sync::mpsc::channel::<ResolveDone>();
        let spawned = std::thread::Builder::new()
            .name("fluxor-resolver".into())
            .spawn(move || {
                while let Ok(job) = job_rx.recv() {
                    let result = resolve_blocking(&job.name, job.v4_only);
                    let reply = ResolveDone {
                        id: job.id,
                        slot: job.slot,
                        name: job.name,
                        result,
                    };
                    if done_tx.send(reply).is_err() {
                        break;
                    }
                    if let Some(bell) = &bell {
                        let one: u64 = 1;
                        // SAFETY: an eventfd this thread holds open, and an
                        // 8-byte value.
                        unsafe { libc::write(bell.as_raw_fd(), (&raw const one).cast(), 8) };
                    }
                }
            });
        match spawned {
            Ok(_) => Some(Self { jobs, done }),
            Err(e) => {
                log::error!("[linux_net] cannot start the resolver thread: {e}");
                None
            }
        }
    }
}

/// `getaddrinfo(3)` with `AI_ADDRCONFIG`: the host's resolver, hosts file
/// and nsswitch order, which is the order the candidates are returned in.
/// Every address is returned; the caller picks the ones it dials with
/// [`dial_candidates`]. Runs on the resolver thread only.
fn resolve_blocking(name: &str, v4_only: bool) -> Result<Vec<Resolved>, i32> {
    let cname = match std::ffi::CString::new(name) {
        Ok(c) => c,
        Err(_) => return Err(libc::EINVAL),
    };
    // SAFETY: `hints` is zeroed then filled; `cname` outlives the call; the
    // result list is walked while owned and released with `freeaddrinfo`.
    unsafe {
        let mut hints: libc::addrinfo = core::mem::zeroed();
        hints.ai_family = if v4_only {
            libc::AF_INET
        } else {
            libc::AF_UNSPEC
        };
        hints.ai_socktype = libc::SOCK_STREAM;
        hints.ai_flags = libc::AI_ADDRCONFIG;
        let mut res: *mut libc::addrinfo = core::ptr::null_mut();
        let rc = libc::getaddrinfo(cname.as_ptr(), core::ptr::null(), &hints, &mut res);
        if rc != 0 {
            let why = std::ffi::CStr::from_ptr(libc::gai_strerror(rc)).to_string_lossy();
            log::warn!("[linux_net] resolve {name}: {why}");
            return Err(libc::ENOENT);
        }
        let mut found: Vec<Resolved> = Vec::new();
        let mut cur = res;
        while !cur.is_null() {
            let ai = &*cur;
            if ai.ai_family == libc::AF_INET && !ai.ai_addr.is_null() {
                let sa = &*(ai.ai_addr as *const libc::sockaddr_in);
                found.push(Resolved::V4(sa.sin_addr.s_addr.to_ne_bytes()));
            } else if ai.ai_family == libc::AF_INET6 && !ai.ai_addr.is_null() && !v4_only {
                let sa = &*(ai.ai_addr as *const libc::sockaddr_in6);
                found.push(Resolved::V6(sa.sin6_addr.s6_addr));
            }
            cur = ai.ai_next;
        }
        libc::freeaddrinfo(res);
        if found.is_empty() {
            Err(libc::ENOENT)
        } else {
            Ok(found)
        }
    }
}

impl Sockets {
    /// A cached, unexpired answer for `name`.
    fn dns_cache_get(&self, name: &[u8]) -> Option<Vec<Resolved>> {
        let now = std::time::Instant::now();
        self.dns_cache
            .iter()
            .find(|e| e.name.as_bytes() == name && e.expires > now)
            .map(|e| e.addrs.clone())
    }

    fn dns_cache_put(&mut self, name: String, addrs: Vec<Resolved>) {
        let now = std::time::Instant::now();
        let expires = now + DNS_CACHE_TTL;
        if let Some(e) = self.dns_cache.iter_mut().find(|e| e.name == name) {
            e.addrs = addrs;
            e.expires = expires;
            return;
        }
        if self.dns_cache.len() >= DNS_CACHE_SLOTS {
            // Evict an expired entry if any, else the soonest to expire.
            let victim = self
                .dns_cache
                .iter()
                .enumerate()
                .min_by_key(|(_, e)| e.expires)
                .map(|(i, _)| i)
                .unwrap_or(0);
            self.dns_cache.swap_remove(victim);
        }
        self.dns_cache.push(DnsCacheEntry {
            name,
            addrs,
            expires,
        });
    }

    /// Hand `name` to the resolver thread. `false` when the thread cannot
    /// be started or has gone away, which the caller reports as `NOT_FOUND`.
    fn resolve_async(&mut self, name: &[u8], slot: Option<usize>, v4_only: bool) -> Option<u32> {
        if slot.is_none() && self.warming.iter().any(|n| n.as_bytes() == name) {
            return None; // already looking this one up
        }
        if self.resolver.is_none() {
            self.resolver = Resolver::start(self.resolver_bell.clone());
        }
        let resolver = self.resolver.as_ref()?;
        self.resolve_seq = self.resolve_seq.wrapping_add(1).max(1);
        let id = self.resolve_seq;
        let job = ResolveJob {
            id,
            slot,
            name: String::from_utf8_lossy(name).into_owned(),
            v4_only,
        };
        if resolver.jobs.send(job).is_err() {
            log::error!("[linux_net] resolver thread is gone");
            self.resolver = None;
            // Nothing is in flight any more: the answers those names were
            // waiting for died with the thread.
            self.warming.clear();
            return None;
        }
        if slot.is_none() {
            self.warming
                .push(String::from_utf8_lossy(name).into_owned());
        }
        Some(id)
    }

    /// Control frames refused because a destination's queue stood at
    /// [`Self::pending_ctrl_ceiling`].
    pub fn ctrl_refused(&self) -> u64 {
        self.ctrl_refused
    }

    /// Datagrams received and not delivered, over every endpoint.
    pub fn dg_rx_dropped(&self) -> u64 {
        self.dg_rx_dropped
    }

    /// Datagrams endpoint `ep` received and did not deliver.
    pub fn dg_endpoint_rx_dropped(&self, ep: usize) -> u64 {
        self.conns.get(ep).map_or(0, |c| c.dg_rx_dropped)
    }

    /// Control frames waiting for `lane`'s events.
    pub fn pending_ctrl_len(&self, lane: usize) -> usize {
        self.lanes
            .get(lane)
            .and_then(|a| a.as_ref())
            .map_or(0, |a| a.pending.len())
    }

    /// Whether `lane`'s control queue is at [`PENDING_CTRL_CAP`]: its
    /// commands and accepts wait until the consumer reads.
    fn lane_paused(&self, lane: usize) -> bool {
        self.pending_ctrl_len(lane) >= PENDING_CTRL_CAP
    }

    /// The most frames one destination's queue can hold. A paused lane
    /// creates no slot, so past [`PENDING_CTRL_CAP`] the queue grows only
    /// by what the slots that exist still owe — at most five each
    /// (`MSG_CONNECTED`, `MSG_PEER`, `MSG_SEND_CREDIT`, `MSG_CLOSED`, and
    /// that its id is free again) — plus the three frames one command or
    /// accept emits before the pause is seen. A later send limit joins no
    /// queue ([`report_limits`]).
    pub fn pending_ctrl_ceiling(&self) -> usize {
        PENDING_CTRL_CAP + 3 + 5 * self.conns.len()
    }

    /// Register `fd` (held by slot `slot`) for `events` in the epoll set.
    /// Closing the fd removes it again, so slots are never explicitly
    /// deregistered.
    unsafe fn watch(&self, fd: i32, slot: usize, events: u32) {
        if self.epfd < 0 {
            return;
        }
        let mut ev = libc::epoll_event {
            events,
            u64: slot as u64,
        };
        if libc::epoll_ctl(self.epfd, libc::EPOLL_CTL_ADD, fd, &mut ev) < 0 {
            let err = fluxor_host_lane::answer::last_host_errno();
            log::warn!("[linux_net] epoll add failed for slot {slot} (host errno {err})");
        }
    }

    /// Change the events watched for `fd`.
    unsafe fn rewatch(&self, fd: i32, slot: usize, events: u32) {
        if self.epfd < 0 {
            return;
        }
        let mut ev = libc::epoll_event {
            events,
            u64: slot as u64,
        };
        libc::epoll_ctl(self.epfd, libc::EPOLL_CTL_MOD, fd, &mut ev);
    }

    /// Watch stream slot `i` for what it now waits on: bytes to read, unless
    /// it is parked or its peer has finished, and room to send while it has
    /// a backlog.
    unsafe fn rewatch_stream(&self, i: usize) {
        let c = &self.conns[i];
        let mut events = 0;
        if !c.rx_parked && !c.peer_fin {
            events |= libc::EPOLLIN;
        }
        if c.tx_waiting {
            events |= libc::EPOLLOUT;
        }
        self.rewatch(c.fd, i, events as u32);
    }

    /// Slot `i` has a backlog (`waiting`) or no longer has: watch its socket
    /// for room to send, or stop.
    unsafe fn wait_for_room(&mut self, i: usize, waiting: bool) {
        if self.conns[i].tx_waiting != waiting {
            self.conns[i].tx_waiting = waiting;
            self.rewatch_stream(i);
        }
    }

    /// The send block of a stream granted `CREDIT`: what its backlog holds
    /// while leaving room for one more command, so a consumer within its
    /// limit never fills it ([`backlog_full`]). 0 when that is less than the
    /// largest command, and then no stream is granted it: a consumer whose
    /// command is longer than the block could never send it.
    fn send_block(&self) -> u32 {
        let block = self.write_buf_max.saturating_sub(CMD_MAX);
        if block < CMD_MAX {
            0
        } else {
            u32::try_from(block).unwrap_or(u32::MAX).min(SEND_BLOCK_MAX)
        }
    }

    /// The sidebands granted of those a request `asked` for.
    fn grant(&self, asked: u8) -> u8 {
        if self.send_block() == 0 {
            0
        } else {
            asked & np::flag::CREDIT
        }
    }

    /// Take slot `i`'s fd out of the epoll set's reads: its lane cannot
    /// take what it would read. Its bytes wait in the socket, TCP windows
    /// its peer down, and the set stays what wakes the serve loop for every
    /// other socket: a readable socket left armed would report at once on
    /// every wait, so the loop could only sleep on a beat, and every other
    /// connection's bytes would wait out that beat behind one full lane.
    /// [`Sockets::resume_parked`] puts it back once its lane has room.
    unsafe fn park(&mut self, i: usize) {
        let c = &mut self.conns[i];
        if c.rx_parked || c.fd < 0 {
            return;
        }
        c.rx_parked = true;
        self.parked += 1;
        self.rewatch_stream(i);
    }

    /// Whether `lane`'s listeners take connections now: its control queue is
    /// below the pause, and the runtime has said what its owner may claim. A
    /// listener taken up from an earlier provider waits for that: until then
    /// other lanes may still be handed ids a new connection would take.
    fn lane_accepts(&self, lane: usize) -> bool {
        self.lane_gate(lane).is_some() && !self.lane_paused(lane)
    }

    /// Put back in the epoll set's reads every parked slot whose lane can
    /// take what it reads again: a listener once its lane takes connections
    /// ([`Sockets::lane_accepts`]), a stream once its lane has room for a
    /// frame.
    unsafe fn resume_parked(&mut self) {
        if self.parked == 0 {
            return;
        }
        // Counted again here: a slot closed while parked is replaced whole.
        let mut still = 0;
        for i in 0..self.conns.len() {
            if !self.conns[i].rx_parked {
                continue;
            }
            let (fd, lane, listener) = {
                let c = &self.conns[i];
                (c.fd, c.lane as usize, c.state == 3)
            };
            let ready = fd < 0
                || if listener {
                    self.lane_accepts(lane)
                } else {
                    self.flush_lane(lane) && stream_data_fits(self.room(lane)) > 0
                };
            if !ready {
                still += 1;
                continue;
            }
            self.conns[i].rx_parked = false;
            if fd >= 0 {
                self.rewatch_stream(i);
            }
        }
        self.parked = still;
    }

    /// Fill `ready` with the slots whose fds report readiness. Zero
    /// timeout: a step never waits.
    unsafe fn poll_ready(&mut self) {
        self.ready_len = 0;
        if self.epfd < 0 {
            return;
        }
        let n = libc::epoll_wait(
            self.epfd,
            self.ready.as_mut_ptr(),
            self.ready.len() as i32,
            0,
        );
        if n > 0 {
            self.ready_len = n as usize;
        }
        // The resolver's doorbell is read here, so it does not stay ready;
        // its answers are taken by `drain_resolved`.
        let rang = |r: &libc::epoll_event| r.u64 == RESOLVER_TOKEN;
        if let Some(bell) = &self.resolver_bell {
            if self.ready[..self.ready_len].iter().any(rang) {
                let mut v = 0u64;
                libc::read(bell.as_raw_fd(), (&raw mut v).cast(), 8);
            }
        }
    }

    /// Slot index carried by ready event `k`, or `None` if it no longer
    /// names a slot.
    fn ready_slot(&self, k: usize) -> Option<usize> {
        let slot = self.ready[k].u64 as usize;
        if slot < self.conns.len() {
            Some(slot)
        } else {
            None
        }
    }

    /// Build an engine. The connection table is a `Vec` of small slot
    /// records; write backlogs are allocated per connection on first use,
    /// so the engine's size does not scale with `max_conns * write_buf_max`.
    /// A `max_conns` outside `MAX_CONNS_MIN..=MAX_CONNS_CAP` is refused with
    /// the reason, never adjusted.
    pub fn new(cfg: &Config) -> Result<Box<Self>, String> {
        let max_conns = cfg.max_conns;
        if !(MAX_CONNS_MIN..=MAX_CONNS_CAP).contains(&max_conns) {
            return Err(format!(
                "max_conns {max_conns} is outside [{MAX_CONNS_MIN}, \
                 {MAX_CONNS_CAP}] (the conn id is a u16 and the table needs a \
                 listener and a connection)"
            ));
        }
        let mut conns = Vec::with_capacity(max_conns);
        for _ in 0..max_conns {
            conns.push(Conn::empty());
        }
        // SAFETY: plain libc calls with no pointer arguments; an eventfd
        // that was made is nobody else's.
        let (epfd, bell) = unsafe {
            let bell = libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK);
            (
                libc::epoll_create1(libc::EPOLL_CLOEXEC),
                (bell >= 0).then(|| Arc::new(OwnedFd::from_raw_fd(bell))),
            )
        };
        if epfd < 0 {
            log::error!("[linux_net] epoll_create1 failed; sockets will never report ready");
        } else if let Some(bell) = &bell {
            let mut ev = libc::epoll_event {
                events: libc::EPOLLIN as u32,
                u64: RESOLVER_TOKEN,
            };
            // SAFETY: two descriptors this engine owns and a live event.
            unsafe { libc::epoll_ctl(epfd, libc::EPOLL_CTL_ADD, bell.as_raw_fd(), &mut ev) };
        }
        let mut ready = Vec::with_capacity(READY_BATCH);
        for _ in 0..READY_BATCH {
            ready.push(libc::epoll_event { events: 0, u64: 0 });
        }
        Ok(Box::new(Self {
            conns,
            endpoint_slots: Vec::new(),
            write_buf_max: cfg.write_buf_max.max(1),
            listen_backlog: cfg.listen_backlog.max(1),
            epfd,
            resolver_bell: bell,
            ready,
            ready_len: 0,
            cmd_buf: Box::new([0u8; CMD_MAX]),
            msg_buf: Box::new([0u8; 16384]),
            recv_buf: Box::new([0u8; 16384]),
            hold_slot: -1,
            hold_off: 0,
            hold_len: 0,
            hold_lane: 0,
            // Skip slot 0 in initial rotation — it's almost always the
            // TCP listener bound by the first CMD_BIND.
            next_alloc: 1,
            lanes: Vec::new(),
            order: Vec::new(),
            resolver: None,
            resolve_seq: 0,
            warming: Vec::new(),
            resolving: 0,
            dns_cache: Vec::new(),
            ctrl_refused: 0,
            dg_rx_dropped: 0,
            moved: false,
            holding: false,
            unread_ready: false,
            parked: 0,
            next_item: 1,
            keeps: Vec::new(),
            letgos: Vec::new(),
            closing_ports: Vec::new(),
        }))
    }

    /// Whether `lane` takes another command record now: it exists and holds
    /// fewer than its inbox's worth. One it does not take stays on its ring,
    /// back-pressuring its producer.
    pub fn takes(&self, lane: usize) -> bool {
        self.inbox(lane).is_some_and(Inbox::has_room)
    }

    /// The lane index of lane `key`.
    pub fn lane_of_key(&self, key: u8) -> Option<usize> {
        self.lanes
            .iter()
            .position(|a| a.as_ref().is_some_and(|a| a.key == key))
    }

    /// What command record `rec`, next on `lane`'s ring, is until it is
    /// answered (`Handler::account`): one that asks for an answer owes a
    /// failure, and one that closes a listener or endpoint of the lane's
    /// leaves nothing of it to take up. Every other command's loss is told by
    /// the slot it is about, or is a datagram's.
    pub fn account(&self, lane: usize, rec: &[u8]) -> Option<Item> {
        let (cmd, payload) = command(rec)?;
        let owes = |answer: Ctrl| Some(Item::new(self.next_item, answer.event(), &[]));
        match cmd {
            CMD_BIND => {
                let bind = np::ErrorOf::Bind(np::malformed_bind_tag(payload));
                owes(Ctrl::of(&error_frame(bind, answer::IO_FAILED), None))
            }
            CMD_CONNECT_TO => {
                let dial = np::ErrorOf::Dial(np::malformed_connect_to_dial(payload));
                owes(Ctrl::of(&error_frame(dial, answer::IO_FAILED), None))
            }
            DG_CMD_BIND => {
                let tag = dgc::malformed_bind_tag(payload);
                let refused = dg_error_frame(dgc::NO_ENDPOINT, answer::IO_FAILED, tag);
                owes(Ctrl::of(&refused, None))
            }
            _ => {
                let stands = self.item(self.closes(lane, rec)?);
                Some(Item::new(stands.number, stands.owed(), &[]))
            }
        }
    }

    /// The slot of the listener or endpoint of `lane`'s that command record
    /// `rec` closes.
    fn closes(&self, lane: usize, rec: &[u8]) -> Option<usize> {
        let (id, endpoint) = match command(rec)? {
            (CMD_CLOSE, payload) => (np::close_parts(payload)?.0, false),
            (DG_CMD_CLOSE, &[ep]) => (u16::from(ep), true),
            _ => return None,
        };
        let idx = usize::from(id);
        let c = self.conns.get(idx)?;
        let its = c.state == 3 && usize::from(c.lane) == lane && (c.is_endpoint() || !endpoint);
        its.then_some(idx)
    }

    /// Command record `rec` (`[type][len:u16][payload]`) arrived on `lane`,
    /// stated to the runtime as `item` when [`Sockets::account`] gave it one.
    pub fn offer(&mut self, lane: usize, rec: &[u8], item: Option<&Item>) {
        if let Some(i) = item {
            self.next_item = self.next_item.max(i.number + 1);
            // The runtime is not to hear of a listener this closes that it
            // stands: in what still waits to be told, or in what is said
            // before the close is acted on.
            if let Some(idx) = self.closes(lane, rec) {
                self.conns[idx].closing = true;
            }
            for c in self.lane_queue(lane).into_iter().flatten() {
                if c.item.is_some_and(|c| c.number == i.number) {
                    c.item = Some(*i);
                }
            }
        }
        if let Some(b) = self.inbox_mut(lane) {
            b.push(rec, item.map(|i| i.number));
        }
    }

    /// Take up `items`, what an earlier provider left open on `lane`, each
    /// under the id it had: a listener or datagram endpoint by its socket,
    /// and an id alone for as long as its consumer may still name it. Called
    /// before any lane has a gate, so no id is given out until every one
    /// that is spoken for is known.
    pub fn resume(&mut self, lane: usize, items: Vec<Handed>) {
        for h in items {
            self.next_item = self.next_item.max(h.number + 1);
            // SAFETY: the engine's own state and descriptors.
            unsafe { take_up(self, lane, h) };
        }
    }

    /// How slot `idx`, which is in use, stands in its lane's open set.
    fn item(&self, idx: usize) -> Item {
        let c = &self.conns[idx];
        let id = idx as u16;
        let kept = |kind, port, flags| {
            Kept {
                kind,
                id,
                port,
                flags,
            }
            .encode()
        };
        let spoken_for = kept(
            if c.conn_type == CONN_TYPE_UDP_BOUND {
                Kept::ENDPOINT
            } else {
                Kept::ID
            },
            0,
            0,
        );
        let gone = Ctrl::of(&closed_frame(id, CLOSED_GONE), None);
        match c.state {
            3 => {
                let (gone, kind) = if c.is_endpoint() {
                    let gone = Ctrl::of(&[DG_MSG_CLOSED, id as u8], None);
                    (gone, Kept::ENDPOINT)
                } else {
                    (gone, Kept::LISTENER)
                };
                let stands = kept(kind, c.port, c.flags);
                let stands = if c.closing { &[][..] } else { &stands };
                Item::new(c.item, gone.event(), stands)
            }
            2 => Item::new(c.item, gone.event(), &spoken_for),
            4 => Item::new(c.item, &[], &spoken_for),
            // A dial, which is still the command that asked for it.
            _ => {
                let failed = error_frame(np::ErrorOf::Dial(c.dial), answer::IO_FAILED);
                Item::new(c.item, Ctrl::of(&failed, None).event(), &[])
            }
        }
    }

    /// A number no item has had.
    fn new_item(&mut self) -> u64 {
        self.next_item += 1;
        self.next_item - 1
    }

    /// The runtime is to hold slot `idx`'s socket, so that it outlives this
    /// provider ([`Sockets::drain_out`]).
    fn keep(&mut self, idx: usize) {
        let c = &self.conns[idx];
        if let Some(key) = self.lane_key(usize::from(c.lane)) {
            self.keeps.push((key, c.item, idx as u16));
        }
    }

    /// The socket of `item` of `lane` is closed here: the runtime lets go of
    /// its own, unless it was never given one.
    fn let_go(&mut self, lane: usize, item: u64) {
        let given = self.keeps.len();
        self.keeps.retain(|&(_, n, _)| n != item);
        if self.keeps.len() == given {
            if let Some(key) = self.lane_key(lane) {
                self.letgos.push((key, item));
            }
        }
    }

    fn lane_key(&self, lane: usize) -> Option<u8> {
        self.lanes.get(lane)?.as_ref().map(|a| a.key)
    }

    /// Free slot `idx`: every socket of its closes, here and at the runtime.
    /// The end of the item it was, for whoever is told.
    fn free(&mut self, idx: usize) -> Item {
        let c = core::mem::replace(&mut self.conns[idx], Conn::empty());
        if c.state == 5 {
            self.resolving = self.resolving.saturating_sub(1);
        }
        if c.is_endpoint() {
            // The runtime's copy has the port until it has closed it: the
            // socket gives way to the next bind from here.
            share_port(c.fd, true);
            let port = local_port(c.fd).unwrap_or(c.port);
            let now = std::time::Instant::now();
            self.closing_ports
                .retain(|&(p, at)| p != port && now.duration_since(at) < COPY_CLOSES_IN);
            self.closing_ports.push((port, now));
        }
        for &fd in c.racing.iter().chain((c.fd >= 0).then_some(&c.fd)) {
            // SAFETY: descriptors this engine opened and owns.
            unsafe {
                if c.is_listener() {
                    // The runtime's copy would listen on until it has closed
                    // it: the port is free for the next bind from here.
                    libc::shutdown(fd, libc::SHUT_RDWR);
                }
                libc::close(fd);
            }
        }
        if c.state == 3 {
            self.let_go(usize::from(c.lane), c.item);
        }
        Item::gone(c.item)
    }

    /// Whether a copy of an endpoint closed here may still have `port`.
    fn port_is_closing(&self, port: u16) -> bool {
        self.closing_ports
            .iter()
            .any(|&(p, at)| p == port && at.elapsed() < COPY_CLOSES_IN)
    }

    /// What `lane`'s owner may claim (`control::gate` flags, its whole
    /// grant set). A lane's commands wait for its
    /// first gate; its owner is the one it was attached for, whatever a gate
    /// names.
    pub fn gate(&mut self, lane: usize, flags: u8, grants: &[u8]) {
        if let Some(Some(a)) = self.lanes.get_mut(lane) {
            a.gate = Some(LaneGate {
                flags,
                grants: grants.to_vec(),
            });
        }
    }

    /// Attach lane `key` for `owner`: its lane index. `EXISTS` for a key
    /// attached, `NO_SPACE` when every lane is taken.
    pub fn attach(&mut self, key: u8, owner: Owner) -> Result<usize, i32> {
        if self.lane_of_key(key).is_some() {
            return Err(fluxor_abi::answer::EXISTS);
        }
        let j = match self.lanes.iter().position(Option::is_none) {
            Some(j) => j,
            None if self.lanes.len() < MAX_LANES => {
                self.lanes.push(None);
                self.lanes.len() - 1
            }
            None => {
                log::warn!(
                    "[linux_net] owner slot {} lane {key} refused: all {MAX_LANES} lanes taken",
                    owner.slot
                );
                return Err(fluxor_abi::answer::NO_SPACE);
            }
        };
        self.lanes[j] = Some(Lane {
            key,
            owner,
            gate: None,
            inbox: Inbox::default(),
            out: Outq::new(),
            pending: PendingCtrl::new(),
            held: false,
            reading: Reading::default(),
            awaits_read: false,
        });
        self.order.push(j);
        log::info!(
            "[linux_net] owner slot {} lane {key} attached as lane {j}",
            owner.slot
        );
        Ok(j)
    }

    /// Detach lane `key`: drop what was queued for it and close every slot
    /// it created, without a word to it (its rings go with it). A no-op for
    /// a key not attached.
    pub fn detach(&mut self, key: u8) {
        let Some(lane) = self.lane_of_key(key) else {
            return;
        };
        let owner = self.lanes[lane].as_ref().map_or(Owner::NODE, |a| a.owner);
        close_lane_conns(self, lane);
        self.lanes[lane] = None;
        self.order.retain(|&j| j != lane);
        log::info!("[linux_net] owner slot {} lane {lane} detached", owner.slot);
    }

    /// Take how far each lane's consumer has come from `of`, by the lane's
    /// key: before each step.
    pub fn readings(&mut self, of: &mut dyn FnMut(u8) -> Reading) {
        for a in self.lanes.iter_mut().flatten() {
            a.reading = of(a.key);
        }
    }

    /// Each lane's key, and whether what is done with its ids waits on its
    /// consumer's reading ([`Sockets::readings`]). Asked after each step and
    /// before its records are handed on.
    pub fn awaiting_reads(&self) -> impl Iterator<Item = (u8, bool)> + '_ {
        self.lanes.iter().flatten().map(|a| (a.key, a.awaits_read))
    }

    /// Slot `i` holds its id until its consumer has read its end.
    fn awaits_read(&mut self, i: usize) {
        let lane = usize::from(self.conns[i].lane);
        if let Some(Some(a)) = self.lanes.get_mut(lane) {
            a.awaits_read = true;
        }
    }

    /// Lane `key`'s owner is draining: it binds nothing new.
    pub fn drain(&mut self, key: u8) {
        if let Some(lane) = self.lane_of_key(key) {
            if let Some(Some(a)) = self.lanes.get_mut(lane) {
                if let Some(g) = a.gate.as_mut() {
                    g.flags &= !gate::OPEN;
                }
            }
        }
    }

    /// Close every connection slot stamped with `owner`: the owner is
    /// freed, and its ports are free once this returns, the runtime having
    /// let go of what it held for the owner before it asked.
    pub fn close_owner_conns(&mut self, owner: Owner) {
        for i in 0..self.conns.len() {
            if self.conns[i].state != 0 && self.conns[i].owner == owner {
                self.free(i);
                log::info!(
                    "[linux_net] closed slot {i} (owner slot {} revoked)",
                    owner.slot
                );
            }
        }
    }

    /// The bound endpoints, into `out`: `(owner, protocol, port)` for every
    /// live listener and datagram endpoint, in the order they were bound;
    /// `protocol` is the IP protocol number (`net_proto::grant::PROTO_*`).
    /// Costs a look at each endpoint, not at every connection slot.
    pub fn bound_endpoints(&mut self, out: &mut Vec<(Owner, u8, u16)>) {
        out.clear();
        let conns = &self.conns;
        self.endpoint_slots.retain(|&i| {
            let Some(conn) = conns.get(usize::from(i)) else {
                return false;
            };
            if conn.state != 3 || conn.fd < 0 || conn.port == 0 {
                return false;
            }
            let proto = match conn.conn_type {
                1 => np::grant::PROTO_TCP,
                CONN_TYPE_UDP_BOUND => np::grant::PROTO_UDP,
                _ => return false,
            };
            out.push((conn.owner, proto, conn.port));
            true
        });
    }

    /// Slot `idx` now holds a bound listener or datagram endpoint.
    fn endpoint_bound(&mut self, idx: usize) {
        let i = idx as u16;
        if !self.endpoint_slots.contains(&i) {
            self.endpoint_slots.push(i);
        }
    }

    /// What wakes the serve loop for the engine: its epoll set (sockets and
    /// the resolver) unless the last step held something back, and its next
    /// deadline.
    pub fn wake(&self) -> (Option<RawFd>, Duration) {
        let timed = self.resolving > 0
            || self
                .conns
                .iter()
                .any(|c| c.state == 1 || c.state == 4 || c.peer_fin || c.close_when_drained);
        let within = if timed {
            Duration::from_millis(5)
        } else {
            Duration::from_secs(1)
        };
        let fd = (!self.holding && self.epfd >= 0).then_some(self.epfd);
        (fd, within)
    }

    /// Hand everything the last step planned to `put` with its lane's key:
    /// the sockets to hold, before the items they are held for are stated;
    /// the records, lane by lane in attach order and each lane's in the
    /// order planned, each planned against what its ring could take, so each
    /// is taken; and the sockets to let go of. What is told from here to the
    /// next step waits for it.
    pub fn drain_out(&mut self, put: &mut dyn FnMut(u8, Out<'_>)) {
        for (key, item, slot) in self.keeps.drain(..) {
            let fd = self.conns[usize::from(slot)].fd;
            // SAFETY: the slot's own socket, open until the slot is freed,
            // which takes this entry with it.
            let socket = unsafe { BorrowedFd::borrow_raw(fd) };
            put(key, Out::Keep { item, socket });
        }
        for &j in &self.order {
            if let Some(a) = self.lanes[j].as_mut() {
                while let Some((rec, item)) = a.out.recs.pop_front() {
                    let event = (!rec.is_empty()).then_some(&rec[..]);
                    let item = item.as_ref();
                    put(a.key, Out::Tell { event, item });
                }
                a.out.view = View::NONE;
            }
        }
        for (key, item) in self.letgos.drain(..) {
            put(key, Out::Letgo { item });
        }
    }

    fn inbox(&self, lane: usize) -> Option<&Inbox> {
        self.lanes.get(lane)?.as_ref().map(|a| &a.inbox)
    }

    fn inbox_mut(&mut self, lane: usize) -> Option<&mut Inbox> {
        self.lanes.get_mut(lane)?.as_mut().map(|a| &mut a.inbox)
    }

    /// Leave `lane`'s commands where they are until [`drain_writes`] finds
    /// room for them.
    fn hold_lane_commands(&mut self, lane: usize) {
        if let Some(a) = self.lanes.get_mut(lane).and_then(|a| a.as_mut()) {
            a.held = true;
        }
    }

    fn lane_gate(&self, lane: usize) -> Option<&LaneGate> {
        self.lanes.get(lane)?.as_ref()?.gate.as_ref()
    }

    /// The planned records of `lane`'s events. `None` for no lane.
    fn lane_out_q(&mut self, lane: usize) -> Option<&mut Outq> {
        self.lanes
            .get_mut(lane)
            .and_then(|a| a.as_mut())
            .map(|a| &mut a.out)
    }

    /// Plan one whole event record for `lane`, or none, with how an item
    /// then stands, if any; `false` when its ring has no room for them whole
    /// now.
    fn emit(&mut self, lane: usize, rec: &[u8], item: Option<Item>) -> bool {
        let put = self.lane_out_q(lane).is_some_and(|q| q.put(rec, item));
        self.moved |= put;
        put
    }

    /// [`Sockets::emit`] of control frame `c`. A held slot whose end it
    /// tells is told where on the lane's events that is.
    fn emit_ctrl(&mut self, lane: usize, c: &Ctrl) -> bool {
        if !self.emit(lane, c.event(), c.item) {
            return false;
        }
        if let Some(i) = c.ends {
            let at = self.lane_out_q(lane).map(|q| q.view.at());
            let c = &mut self.conns[usize::from(i)];
            if c.state == 4 && usize::from(c.lane) == lane {
                c.told_at = at;
            }
        }
        true
    }

    /// [`Sockets::emit`] of `msg_buf[..len]`.
    fn emit_scratch(&mut self, lane: usize, len: usize) -> bool {
        let Sockets {
            msg_buf,
            lanes,
            moved,
            ..
        } = self;
        let q = match lanes.get_mut(lane).and_then(|a| a.as_mut()) {
            Some(a) => &mut a.out,
            None => return false,
        };
        let put = q.put(&msg_buf[..len], None);
        *moved |= put;
        put
    }

    /// Bytes of `MSG_DATA` frames `lane`'s events can take now.
    fn room(&mut self, lane: usize) -> usize {
        self.lane_out_q(lane).map_or(0, |q| q.room())
    }

    /// The control-frame (MSG_CONNECTED / CLOSED / ERROR / BOUND) retry
    /// queue of `lane`'s events: a ring is all-or-nothing, and a tiny
    /// control frame it is momentarily too full for would otherwise be
    /// dropped, stranding a waiter, so it waits here and is flushed before
    /// each step. At `PENDING_CTRL_CAP` the lane's sources pause; nothing
    /// queued is evicted. Each lane queues on its own, so one consumer that
    /// falls behind holds up only its own terminal results. `None` for an
    /// index with no lane.
    fn lane_queue(&mut self, lane: usize) -> Option<&mut PendingCtrl> {
        self.lanes
            .get_mut(lane)
            .and_then(|a| a.as_mut())
            .map(|a| &mut a.pending)
    }

    /// Flush `lane`'s queued control frames; stops at the first one its
    /// destination can't take so ordering is preserved. Returns true if the
    /// queue is now empty.
    fn flush_lane(&mut self, lane: usize) -> bool {
        loop {
            let Some(q) = self.lane_queue(lane) else {
                return true;
            };
            let Some(&c) = q.front() else {
                return true;
            };
            if !self.emit_ctrl(lane, &c) {
                return false;
            }
            if let Some(q) = self.lane_queue(lane) {
                q.pop_front();
            }
        }
    }

    /// Flush every destination's queued control frames, each on its own so
    /// a full one holds up only its own. Returns true if all are empty.
    fn flush_pending_ctrl(&mut self) -> bool {
        let mut all_empty = true;
        for k in 0..self.order.len() {
            all_empty &= self.flush_lane(self.order[k]);
        }
        all_empty
    }
}

impl Drop for Sockets {
    /// The engine's sockets and its epoll set close with it; its resolver's
    /// thread finds nobody waiting and ends, and the doorbell closes with
    /// the last to hold it.
    fn drop(&mut self) {
        // Closed, never shut down: what the runtime holds goes on without
        // this provider.
        for conn in self.conns.iter_mut() {
            // SAFETY: descriptors this engine opened and owns.
            unsafe {
                if conn.fd >= 0 {
                    libc::close(conn.fd);
                }
                for &fd in &conn.racing {
                    libc::close(fd);
                }
            }
            *conn = Conn::empty();
        }
        // SAFETY: as above.
        unsafe {
            if self.epfd >= 0 {
                libc::close(self.epfd);
            }
        }
    }
}

/// The owner a lane's commands run as: the one it was attached for. A lane
/// is served only while attached, so a lane index with none never acts.
fn lane_owner(st: &Sockets, lane: usize) -> Owner {
    st.lanes
        .get(lane)
        .and_then(|a| a.as_ref())
        .map_or(Owner::NODE, |a| a.owner)
}

/// Whether a command on `lane` may act on slot `idx`: a lane reaches only
/// the slots it created, and no other lane reaches those.
fn lane_may_touch(st: &Sockets, lane: usize, idx: usize) -> bool {
    let Some(c) = st.conns.get(idx) else {
        return true; // no such slot: the handler ignores it
    };
    c.state == 0 || c.lane as usize == lane
}

/// Close every slot `lane` created, without a word to the lane: it is being
/// detached, and its events go with it. Drops a recv tail held
/// for it, whose bytes have nowhere left to go.
fn close_lane_conns(st: &mut Sockets, lane: usize) {
    for i in 0..st.conns.len() {
        if st.conns[i].state != 0 && st.conns[i].lane as usize == lane {
            st.free(i);
            log::info!("[linux_net] closed slot {i} (lane {lane} detached)");
        }
    }
    if st.hold_slot >= 0 && st.hold_lane == lane {
        st.hold_slot = -1;
        st.hold_off = 0;
        st.hold_len = 0;
    }
}

/// Datagram socket `fd`, and so every copy of it, shares its port with any
/// other that does (`SO_REUSEADDR`), or with none. Of those on one port the
/// newest gets what arrives.
fn share_port(fd: RawFd, on: bool) {
    let opt = i32::from(on);
    // SAFETY: `opt` lives across the call, which reads its four bytes.
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            &opt as *const i32 as *const libc::c_void,
            4,
        );
    }
}

unsafe fn set_nonblocking(fd: i32) {
    let flags = libc::fcntl(fd, libc::F_GETFL);
    if flags >= 0 {
        libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
    }
}

fn alloc_conn(st: &mut Sockets) -> i32 {
    alloc_conn_below(st, st.conns.len())
}

/// A free slot below `limit`, round-robin as [`alloc_conn`]: a datagram
/// endpoint's id is a byte, so it takes a slot below [`DG_ENDPOINT_SLOTS`].
/// What [`alloc_conn_below`] answers when no slot is free.
const NO_SLOT: i32 = -1;

fn alloc_conn_below(st: &mut Sockets, limit: usize) -> i32 {
    // Round-robin from `next_alloc`. After allocating slot N, advance
    // `next_alloc` to N+1 so the same slot isn't picked again until the
    // table has cycled — by that time any stale CMD_SEND bytes for the
    // previous occupant have been drained and harmlessly dropped (they
    // hit `state == 0` and exit early).
    let n = st.conns.len();
    let limit = limit.min(n);
    if limit == 0 {
        return NO_SLOT;
    }
    let start = st.next_alloc % limit;
    for off in 0..limit {
        let i = (start + off) % limit;
        if st.conns[i].state == 0 {
            st.next_alloc = (i + 1) % n;
            return i as i32;
        }
    }
    NO_SLOT
}

/// Emit one control frame, `[type][payload]`, to `lane`'s events:
/// the lane a slot's events belong to, or the lane whose command a
/// slot-less result answers.
unsafe fn send_msg<const N: usize>(st: &mut Sockets, lane: usize, data: &[u8; N]) {
    tell(st, lane, data, None);
}

/// [`send_msg`], with how an item of the lane's open set stands once it is
/// told.
unsafe fn tell<const N: usize>(
    st: &mut Sockets,
    lane: usize,
    data: &[u8; N],
    item: impl Into<Option<Item>>,
) {
    hand_on(st, lane, Ctrl::of(data, item.into()));
}

/// Tell the consumer of held slot `i` that it has ended, with `data`: its id
/// is kept until that is read ([`sweep_held_slots`]).
unsafe fn tell_end<const N: usize>(st: &mut Sockets, i: usize, data: &[u8; N]) {
    let lane = usize::from(st.conns[i].lane);
    let c = Ctrl {
        ends: Some(i as u16),
        ..Ctrl::of(data, Some(st.item(i)))
    };
    st.conns[i].told_at = None;
    st.awaits_read(i);
    hand_on(st, lane, c);
}

/// State `item` of `lane`'s open set, with nothing to tell its consumer.
unsafe fn state(st: &mut Sockets, lane: usize, item: Item) {
    let c = Ctrl {
        frame: [0; CTRL_FRAME_MAX],
        len: 0,
        item: Some(item),
        ends: None,
    };
    hand_on(st, lane, c);
}

/// Plan `c` for `lane`, or queue it. Ordering is per destination: one that
/// cannot be written now, or that would overtake one already queued, is
/// queued behind it. Nothing queued is evicted; the lane's sources pause at
/// [`PENDING_CTRL_CAP`] instead, and one that finds the queue at
/// [`Sockets::pending_ctrl_ceiling`] is counted and logged.
unsafe fn hand_on(st: &mut Sockets, lane: usize, c: Ctrl) {
    if st.lane_queue(lane).is_none() {
        return;
    }
    if st.flush_lane(lane) && st.emit_ctrl(lane, &c) {
        return;
    }
    let ceiling = st.pending_ctrl_ceiling();
    let queued = match st.lane_queue(lane) {
        Some(q) if q.len() < ceiling => {
            q.push_back(c);
            true
        }
        _ => false,
    };
    if !queued {
        st.ctrl_refused += 1;
        log::error!(
            "[linux_net] lane {lane}: control frame 0x{:02x} refused, its queue is at its \
             ceiling of {ceiling} ({} refused)",
            c.frame[0],
            st.ctrl_refused
        );
    }
}

/// Take up `h`, what an earlier provider left open on `lane`
/// ([`Sockets::resume`]).
unsafe fn take_up(st: &mut Sockets, lane: usize, h: Handed) {
    let kept = Kept::parse(&h.kept);
    let slot = kept.and_then(|k| st.conns.get(usize::from(k.id)));
    let (Some(k), Some(slot)) = (kept, slot) else {
        log::error!(
            "[linux_net] lane {lane}: item {} is none of this provider's; it is let go",
            h.number
        );
        st.let_go(lane, h.number);
        state(st, lane, Item::gone(h.number));
        return;
    };
    let idx = usize::from(k.id);
    // An id freed on one lane was another's at once, though the first may not
    // have been told before its provider ended. No lane reaches another's
    // slot, so the one with a socket has it.
    match slot.state {
        0 => {}
        4 if h.handle.is_some() => release_id(st, idx),
        _ => {
            st.let_go(lane, h.number);
            state(st, lane, Item::gone(h.number));
            return;
        }
    }
    let endpoint = k.kind == Kept::ENDPOINT;
    st.conns[idx] = Conn {
        conn_type: if endpoint {
            CONN_TYPE_UDP_BOUND
        } else {
            CONN_TYPE_TCP
        },
        state: 4,
        // The end was told before this provider's first event.
        told_at: Some(0),
        held_until: Some(std::time::Instant::now() + CLOSED_UNREAD_MAX),
        owner: lane_owner(st, lane),
        lane: lane as u16,
        item: h.number,
        ..Conn::empty()
    };
    st.awaits_read(idx);
    let Some(socket) = h.handle else {
        return;
    };
    if !k.names(&socket) {
        log::error!(
            "[linux_net] lane {lane}: the socket kept for slot {idx} serves nothing; its \
             consumer is told it closed"
        );
        st.let_go(lane, h.number);
        if endpoint {
            tell_end(st, idx, &[DG_MSG_CLOSED, idx as u8]);
        } else {
            tell_end(st, idx, &closed_frame(k.id, CLOSED_GONE));
        }
        return;
    }
    let fd = socket.into_raw_fd();
    set_nonblocking(fd);
    st.watch(fd, idx, libc::EPOLLIN as u32);
    let c = &mut st.conns[idx];
    c.fd = fd;
    c.state = 3;
    c.port = k.port;
    c.flags = k.flags;
    c.told_at = None;
    c.held_until = None;
    st.endpoint_bound(idx);
    log::warn!(
        "[linux_net] lane {lane}: slot {idx} taken up from an earlier provider, on port {}",
        k.port
    );
}

/// The type and payload of command record `rec`, or `None` when it is not
/// one whole frame.
fn command(rec: &[u8]) -> Option<(u8, &[u8])> {
    let (&[ty, n0, n1], payload) = rec.split_first_chunk::<3>()?;
    (payload.len() == usize::from(u16::from_le_bytes([n0, n1]))).then_some((ty, payload))
}

/// `MSG_CLOSED [conn_id: u16 LE][kind]`, framed for `send_msg`.
fn closed_frame(conn_id: u16, kind: u8) -> [u8; 1 + np::CLOSED_LEN] {
    let [c0, c1] = conn_id.to_le_bytes();
    [MSG_CLOSED, c0, c1, kind]
}

/// `DG_MSG_ERROR [ep_id][answer][requester_tag]`, framed for `send_msg`,
/// carrying Fluxor answer `answer` as the contract's negative `i8`, built
/// only by `dgc::error`.
fn dg_error_frame(ep: u8, answer: i32, tag: dgc::RequesterTag) -> [u8; 1 + dgc::ERROR_LEN] {
    let [e, a, t0, t1] = dgc::error(ep, answer as i8, tag);
    [DG_MSG_ERROR, e, a, t0, t1]
}

/// `MSG_ERROR` about `of`, framed for `send_msg`: the one answer of a dial
/// or bind that failed, or an established connection's error. `answer` is
/// the Fluxor answer, carried negative as the contract's `i8` (`np::error`).
fn error_frame(of: np::ErrorOf, answer: i32) -> [u8; 1 + np::ERROR_LEN] {
    let mut m = [0u8; 1 + np::ERROR_LEN];
    m[0] = MSG_ERROR;
    m[1..].copy_from_slice(&np::error(of, answer as i8));
    m
}

/// What an announcement carries: a transport reports no session facts, and
/// the sidebands `flags` granted. `CREDIT` is the one this provider serves
/// ([`Sockets::grant`]), from the backlog it keeps for each connection. The
/// host's TCP keeps its own copy of what is sent, so no stream here is ever
/// offered `stream_retx`; it gives no trace context and serves no cursors.
fn opening(flags: u8) -> np::Opening<'static> {
    np::Opening {
        flags_granted: flags,
        ..np::Opening::PLAIN
    }
}

/// The longest send block a limit is counted over: the contract reads a
/// limit 2^31 or more ahead as none.
const SEND_BLOCK_MAX: u32 = 1 << 30;

/// The send limit of stream `i`: how far its consumer's `CMD_SEND` data may
/// reach.
fn send_limit(st: &Sockets, i: usize) -> u32 {
    st.conns[i].taken.wrapping_add(st.send_block())
}

/// `MSG_SEND_CREDIT [conn_id][limit]` for stream `i`, whose consumer was
/// granted `CREDIT`: the first with its announcement, after its peer.
unsafe fn send_credit(st: &mut Sockets, i: usize) {
    let c = &st.conns[i];
    if c.flags & np::flag::CREDIT == 0 {
        return;
    }
    let lane = c.lane as usize;
    let limit = send_limit(st, i);
    st.conns[i].limit_told = limit;
    let mut m = [0u8; 1 + stream_credit::CREDIT_LEN];
    m[0] = stream_credit::MSG_SEND_CREDIT;
    m[1..].copy_from_slice(&stream_credit::credit(i as u16, limit));
    send_msg(st, lane, &m);
}

/// Tell each consumer granted `CREDIT` how far it may now send, as the host
/// takes what it sent: once a quarter of the block has gone since it was
/// last told, or all of it has. Once a step, and only on a lane with nothing
/// queued: a limit waiting its turn would be out of date, and the next one
/// says all it would have.
unsafe fn report_limits(st: &mut Sockets) {
    let quarter = st.send_block() / 4;
    for i in 0..st.conns.len() {
        let c = &st.conns[i];
        if c.flags & np::flag::CREDIT == 0 || c.state != 2 || c.close_when_drained {
            continue;
        }
        let moved = send_limit(st, i).wrapping_sub(c.limit_told);
        let all = c.write_len == c.write_offset;
        if moved == 0 || (moved < quarter && !all) {
            continue;
        }
        if st.pending_ctrl_len(c.lane as usize) == 0 {
            send_credit(st, i);
        }
    }
}

/// Whether a `CMD_BIND` / `CMD_CONNECT_TO` request's flags are ones the
/// contract defines (a defined bit this provider does not serve is simply
/// not granted).
fn flags_defined(flags: u8) -> bool {
    flags & !np::flag::REQUESTABLE == 0
}

/// Report stream `conn_id`'s peer (`MSG_PEER`), the socket's remote end,
/// queued after the `MSG_ACCEPTED` / `MSG_CONNECTED` it follows and ahead of
/// the stream's data.
unsafe fn send_peer(st: &mut Sockets, lane: usize, conn_id: usize, fd: i32) {
    let mut ss: libc::sockaddr_storage = core::mem::zeroed();
    let mut len = core::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    if libc::getpeername(fd, &mut ss as *mut _ as *mut libc::sockaddr, &mut len) != 0 {
        return;
    }
    let mut addr = [0u8; 16];
    let (family, port) = match ss.ss_family as i32 {
        libc::AF_INET => {
            let a = &*(&ss as *const _ as *const libc::sockaddr_in);
            addr[..4].copy_from_slice(&a.sin_addr.s_addr.to_ne_bytes());
            (np::AF_INET, u16::from_be(a.sin_port))
        }
        libc::AF_INET6 => {
            let a = &*(&ss as *const _ as *const libc::sockaddr_in6);
            addr = a.sin6_addr.s6_addr;
            (np::AF_INET6, u16::from_be(a.sin6_port))
        }
        _ => return,
    };
    let mut frame = [0u8; 3 + np::PEER_LEN];
    if np::write_peer(&mut frame, conn_id as u16, family, &addr, port).is_none() {
        return;
    }
    // `send_msg` takes `[type][payload]` and frames it.
    let mut msg = [0u8; 1 + np::PEER_LEN];
    msg[0] = np::MSG_PEER;
    msg[1..].copy_from_slice(&frame[3..]);
    send_msg(st, lane, &msg);
}

/// `MSG_CONNECTED [conn_id][requester_tag][dial][flags_granted][generation]
/// [alpn_len]`, framed for `send_msg`.
fn connected_frame(conn_id: u16, dial: np::Dial, flags: u8) -> [u8; 1 + np::CONNECTED_FIXED] {
    let mut m = [0u8; 1 + np::CONNECTED_FIXED];
    m[0] = MSG_CONNECTED;
    let c = np::Connected {
        conn_id,
        dial,
        opening: opening(flags),
    };
    let _ = np::put_connected(&mut m[1..], &c);
    m
}

/// `MSG_ACCEPTED [conn_id][local_port][flags_granted][generation]
/// [alpn_len]`, framed for `send_msg`.
fn accepted_frame(conn_id: u16, local_port: u16, flags: u8) -> [u8; 1 + np::ACCEPTED_FIXED] {
    let mut m = [0u8; 1 + np::ACCEPTED_FIXED];
    m[0] = MSG_ACCEPTED;
    let a = np::Accepted {
        conn_id,
        local_port,
        opening: opening(flags),
    };
    let _ = np::put_accepted(&mut m[1..], &a);
    m
}

/// `MSG_BOUND [conn_id][local_port][flags_granted][requester_tag]`, framed
/// for `send_msg`: the answer to `bind`, granted `flags`.
fn bound_frame(conn_id: u16, bind: &np::Bind, flags: u8) -> [u8; 1 + np::BOUND_LEN] {
    let mut m = [0u8; 1 + np::BOUND_LEN];
    m[0] = MSG_BOUND;
    m[1..].copy_from_slice(&np::bound(&np::Bound {
        conn_id,
        local_port: bind.port,
        flags_granted: flags,
        requester_tag: bind.requester_tag,
    }));
    m
}

/// A stream bind failed or was refused: `MSG_ERROR` on the bind's `tag`, so
/// its requester never waits on a `MSG_BOUND` that will not come. The
/// command was `item`.
unsafe fn send_bind_refused(
    st: &mut Sockets,
    lane: usize,
    answer: i32,
    tag: np::RequesterTag,
    item: u64,
) {
    log::warn!("[linux_net] lane {lane}: stream bind for tag {tag} refused (answer {answer})");
    let refused = error_frame(np::ErrorOf::Bind(tag), answer);
    tell(st, lane, &refused, Item::gone(item));
}

/// A refused `DG_CMD_BIND`: the datagram contract's `DG_MSG_ERROR` on
/// [`dgc::NO_ENDPOINT`] and the bind's `tag`, which is how its requester
/// tells its refusal from another's on the lane. The command was `item`.
unsafe fn send_dg_bind_refused(
    st: &mut Sockets,
    lane: usize,
    answer: i32,
    tag: dgc::RequesterTag,
    item: u64,
) {
    let refused = dg_error_frame(dgc::NO_ENDPOINT, answer, tag);
    tell(st, lane, &refused, Item::gone(item));
}

/// A command on no endpoint the lane holds: `DG_MSG_ERROR` on
/// [`dgc::NO_ENDPOINT`], untagged.
unsafe fn send_dg_error(st: &mut Sockets, lane: usize, answer: i32) {
    send_dg_ep_error(st, lane, dgc::NO_ENDPOINT, answer);
}

/// An established endpoint `ep`'s error: `DG_MSG_ERROR`, untagged.
unsafe fn send_dg_ep_error(st: &mut Sockets, lane: usize, ep: u8, answer: i32) {
    let error = dg_error_frame(ep, answer, dgc::REQUESTER_TAG_NONE);
    send_msg(st, lane, &error);
}

/// The bind gate for a NEW bind on `lane`: admission must be open (a
/// draining or paused owner binds nothing new — same-owner re-binds of held
/// ports never reach this, they take the use-class fast path), and a
/// listening bind (a nonzero port) must be one of the owner's
/// `net.endpoint` grants: an owner granted nothing listens nowhere. A lane
/// listens on the node's addresses (this provider gives a lane's owner no
/// address of its own: `identity` realizes host-process owners only), so an
/// owner whose grants confine it to addresses of its own (`OWN_ADDRESS`)
/// listens nowhere here (`ADDRESS_UNAVAILABLE`): its endpoints are no lease on
/// the node's addresses. Port 0 (an ephemeral source) claims nothing. The
/// node owner's lanes are ungated. Returns the refusal answer, or None to
/// proceed.
fn new_bind_refusal(st: &Sockets, lane: usize, protocol: u8, port: u16) -> Option<i32> {
    let commander = lane_owner(st, lane);
    if commander.is_node() {
        return None;
    }
    let Some(g) = st.lane_gate(lane) else {
        return Some(answer::DENIED); // nothing said yet
    };
    if g.flags & gate::OPEN == 0 {
        log::warn!(
            "[linux_net] bind port {port} refused: owner slot {} draining/revoked",
            commander.slot
        );
        return Some(answer::DENIED);
    }
    if port == 0 {
        return None; // an ephemeral source port claims nothing
    }
    if !np::grant::grants_endpoint(&g.grants, protocol, port) {
        log::warn!(
            "[linux_net] bind port {port} refused: no grant to owner slot {}",
            commander.slot
        );
        Some(answer::DENIED)
    } else if np::grant::own_address(&g.grants) {
        log::warn!(
            "[linux_net] bind port {port} refused: owner slot {} listens on addresses of \
             its own only, and holds none here",
            commander.slot
        );
        Some(answer::ADDRESS_UNAVAILABLE)
    } else {
        None
    }
}

unsafe fn cmd_bind(st: &mut Sockets, bind: np::Bind, lane: usize, item: u64) {
    let np::Bind {
        port,
        flags: asked,
        requester_tag: tag,
    } = bind;
    let commander = lane_owner(st, lane);
    let flags = st.grant(asked);
    // Embedded IP modules close their listener after each accepted
    // connection; their TCP/IP servers re-issue CMD_BIND between
    // requests. On Linux the listening fd persists, so a re-bind on the
    // same port would fail with EADDRINUSE. Acknowledge the re-bind with
    // MSG_BOUND immediately when an existing listener is alive *for the
    // same port* — but ONLY for the same commanding owner: the fast path
    // was owner-blind and would silently hand one owner's listener to
    // another. Same-owner re-bind is use-class (allowed even while
    // Draining — the accept-loop case); a cross-owner claim on a live
    // listener is refused. So is a claim from another lane: the
    // listener's accepts go to the lane that bound it, never to another.
    // The connections accepted from here on carry what this bind asked for.
    for li in 0..st.conns.len() {
        let c = &st.conns[li];
        if c.state == 3 && c.conn_type == 1 && c.fd >= 0 && c.port == port {
            if c.owner == commander && lane_may_touch(st, lane, li) {
                st.conns[li].flags = flags;
                let now = st.item(li);
                state(st, lane, now);
                let bound = bound_frame(li as u16, &bind, flags);
                tell(st, lane, &bound, Item::gone(item));
            } else {
                log::warn!(
                    "[linux_net] bind port {port} refused: held by owner slot {} \
                     (requester owner slot {})",
                    c.owner.slot,
                    commander.slot
                );
                send_bind_refused(st, lane, answer::ADDRESS_IN_USE, tag, item);
            }
            return;
        }
    }

    if let Some(answer) = new_bind_refusal(
        st,
        lane,
        fluxor_abi::contracts::net::net_proto::grant::PROTO_TCP,
        port,
    ) {
        send_bind_refused(st, lane, answer, tag, item);
        return;
    }

    let slot = alloc_conn(st);
    if slot < 0 {
        log::error!("[linux_net] no free slots for listener");
        send_bind_refused(st, lane, answer::NO_BUFFERS, tag, item);
        return;
    }

    let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
    if fd < 0 {
        log::error!("[linux_net] socket() failed");
        send_bind_refused(st, lane, answer::TOO_MANY_OPEN, tag, item);
        return;
    }

    let opt: i32 = 1;
    libc::setsockopt(
        fd,
        libc::SOL_SOCKET,
        libc::SO_REUSEADDR,
        &opt as *const i32 as *const libc::c_void,
        4,
    );

    let mut addr: libc::sockaddr_in = core::mem::zeroed();
    addr.sin_family = libc::AF_INET as u16;
    addr.sin_port = port.to_be();
    addr.sin_addr.s_addr = 0;

    if libc::bind(
        fd,
        &addr as *const libc::sockaddr_in as *const libc::sockaddr,
        core::mem::size_of::<libc::sockaddr_in>() as u32,
    ) < 0
    {
        let host = fluxor_host_lane::answer::last_host_errno();
        log::error!("[linux_net] bind() failed on port {port} (host errno {host})");
        libc::close(fd);
        let answer = fluxor_host_lane::answer::answer_of(host);
        send_bind_refused(st, lane, answer, tag, item);
        return;
    }

    // Backlog 128: the kernel's SYN queue must absorb the entire
    // burst of a high-concurrency connect (clients ramp up
    // simultaneously in benchmarks). At backlog=8 a 32-client burst
    // dropped SYNs 9..=32 — clients saw ConnectionReset on connect.
    if libc::listen(fd, st.listen_backlog) < 0 {
        log::error!("[linux_net] listen() failed");
        libc::close(fd);
        send_bind_refused(st, lane, answer::WRONG_MODE, tag, item);
        return;
    }

    set_nonblocking(fd);
    let idx = slot as usize;
    st.conns[idx] = Conn {
        fd,
        conn_type: CONN_TYPE_TCP,
        state: 3,
        port,
        flags,
        owner: commander,
        lane: lane as u16,
        item,
        ..Conn::empty()
    };
    st.watch(fd, idx, libc::EPOLLIN as u32);
    st.endpoint_bound(idx);
    st.keep(idx);
    // The scenario runner uses this stderr line as its readiness signal. Keep it
    // visible at the default warning log level; an info-only signal makes
    // `fluxor run` kill a healthy, already-listening host after five seconds.
    log::warn!("[linux_net] listening on port {port} (slot {idx})");

    // Consumers sharing net_out claim it by the bind's tag, and filter
    // accepts by the bound port.
    let bound = bound_frame(idx as u16, &bind, flags);
    let item = st.item(idx);
    tell(st, lane, &bound, item);
}

// ----------------------------------------------------------------------
// Datagram surface — UDP bind / send_to / recvfrom on the same channel
// ----------------------------------------------------------------------

unsafe fn dg_cmd_bind(st: &mut Sockets, port: u16, tag: dgc::RequesterTag, lane: usize, item: u64) {
    let commander = lane_owner(st, lane);
    if let Some(answer) = new_bind_refusal(
        st,
        lane,
        fluxor_abi::contracts::net::net_proto::grant::PROTO_UDP,
        port,
    ) {
        send_dg_bind_refused(st, lane, answer, tag, item);
        return;
    }
    let slot = alloc_conn_below(st, DG_ENDPOINT_SLOTS);
    if slot < 0 {
        log::error!("[linux_net] no free endpoint slot for UDP bind");
        send_dg_bind_refused(st, lane, answer::NO_BUFFERS, tag, item);
        return;
    }

    let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
    if fd < 0 {
        log::error!("[linux_net] UDP socket() failed");
        send_dg_bind_refused(st, lane, answer::TOO_MANY_OPEN, tag, item);
        return;
    }
    // Each datagram's arrival address, so its answer leaves from it.
    let opt: i32 = 1;
    libc::setsockopt(
        fd,
        libc::IPPROTO_IP,
        libc::IP_PKTINFO,
        &opt as *const i32 as *const libc::c_void,
        4,
    );

    let mut addr: libc::sockaddr_in = core::mem::zeroed();
    addr.sin_family = libc::AF_INET as u16;
    addr.sin_port = port.to_be();
    addr.sin_addr.s_addr = 0;

    // 0, or the host's error.
    let bind = || {
        let bound = libc::bind(
            fd,
            &addr as *const libc::sockaddr_in as *const libc::sockaddr,
            core::mem::size_of::<libc::sockaddr_in>() as u32,
        );
        if bound < 0 {
            fluxor_host_lane::answer::last_host_errno()
        } else {
            0
        }
    };
    let mut host = bind();
    // An endpoint just closed here has the port until the runtime has closed
    // its copy. That gives way ([`Sockets::free`]) to a socket that would too,
    // so this one would, for the bind alone: an endpoint shares its port with
    // nobody, and a port another has is refused.
    if host == libc::EADDRINUSE && st.port_is_closing(port) {
        share_port(fd, true);
        host = bind();
        share_port(fd, false);
    }
    if host != 0 {
        log::error!("[linux_net] UDP bind() failed on port {port} (host errno {host})");
        libc::close(fd);
        let answer = fluxor_host_lane::answer::answer_of(host);
        send_dg_bind_refused(st, lane, answer, tag, item);
        return;
    }
    set_nonblocking(fd);
    let idx = slot as usize;
    // `port` is recorded as it was asked for: an ephemeral source (port 0)
    // claims nothing, so the endpoint report does not list it.
    st.conns[idx] = Conn {
        fd,
        conn_type: CONN_TYPE_UDP_BOUND,
        state: 3,
        port,
        owner: commander,
        lane: lane as u16,
        item,
        ..Conn::empty()
    };
    st.watch(fd, idx, libc::EPOLLIN as u32);
    st.endpoint_bound(idx);
    st.keep(idx);
    // The port the socket has, which for a bind of port 0 the host chose.
    let at = local_port(fd).unwrap_or(port);
    log::info!("[linux_net] UDP bound port {at} (slot {idx})");

    // MSG_DG_BOUND (datagram contract): [ep_id][local_port][requester_tag].
    let [e, p0, p1, t0, t1] = dgc::bound(idx as u8, at, tag);
    let item = st.item(idx);
    tell(st, lane, &[DG_MSG_BOUND, e, p0, p1, t0, t1], item);
}

/// Whether `lane` may send on endpoint `ep`: the slot holds a live bound
/// datagram endpoint, the lane bound it, and the owner the runtime attests
/// for the lane is the one that bound it. Answers `EPERM` on a live endpoint
/// reached from another lane, and nothing at all on a slot that holds no
/// endpoint. Asked BEFORE the destination is read, so an unowned endpoint
/// buys neither a datagram nor a name lookup.
unsafe fn dg_endpoint_admits(st: &mut Sockets, lane: usize, ep: i16) -> bool {
    if ep < 0 || (ep as usize) >= st.conns.len() {
        return false;
    }
    let c = &st.conns[ep as usize];
    if c.state != 3 || c.conn_type != CONN_TYPE_UDP_BOUND || c.fd < 0 {
        return false;
    }
    if c.owner != lane_owner(st, lane) || c.lane as usize != lane {
        send_dg_error(st, lane, answer::DENIED);
        return false;
    }
    true
}

unsafe fn dg_cmd_send_to(st: &mut Sockets, ep: i16, ip: [u8; 4], port: u16, data: &[u8]) {
    if ep < 0 || (ep as usize) >= st.conns.len() {
        return;
    }
    let idx = ep as usize;
    let (state, conn_type, fd) = {
        let c = &st.conns[idx];
        (c.state, c.conn_type, c.fd)
    };
    if state != 3 || conn_type != CONN_TYPE_UDP_BOUND || fd < 0 {
        return;
    }
    let mut addr: libc::sockaddr_in = core::mem::zeroed();
    addr.sin_family = libc::AF_INET as u16;
    addr.sin_port = port.to_be();
    addr.sin_addr.s_addr = u32::from_le_bytes([ip[0], ip[1], ip[2], ip[3]]);
    let from = st.conns[idx]
        .dg_reply_from
        .iter()
        .find(|(a, p, _)| *a == addr.sin_addr.s_addr && *p == port)
        .map(|e| e.2);
    dg_send_from(fd, &addr, from, data);
}

/// Send `data` to `to` on `fd`, from local address `from` (`s_addr`) when
/// given — an answer leaves from the address its question arrived at — and
/// from the route's preferred source otherwise.
unsafe fn dg_send_from(fd: i32, to: &libc::sockaddr_in, from: Option<u32>, data: &[u8]) {
    let mut iov = libc::iovec {
        iov_base: data.as_ptr() as *mut libc::c_void,
        iov_len: data.len(),
    };
    // Room for one `in_pktinfo` control message, aligned as cmsg requires.
    let mut cbuf = [0u64; 8];
    let mut msg: libc::msghdr = core::mem::zeroed();
    msg.msg_name = to as *const libc::sockaddr_in as *mut libc::c_void;
    msg.msg_namelen = core::mem::size_of::<libc::sockaddr_in>() as u32;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    if let Some(src) = from {
        let space = libc::CMSG_SPACE(core::mem::size_of::<libc::in_pktinfo>() as u32) as usize;
        msg.msg_control = cbuf.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = space.min(core::mem::size_of_val(&cbuf)) as _;
        let c = libc::CMSG_FIRSTHDR(&msg);
        if !c.is_null() {
            (*c).cmsg_level = libc::IPPROTO_IP;
            (*c).cmsg_type = libc::IP_PKTINFO;
            (*c).cmsg_len = libc::CMSG_LEN(core::mem::size_of::<libc::in_pktinfo>() as u32) as _;
            let info = libc::in_pktinfo {
                ipi_ifindex: 0,
                ipi_spec_dst: libc::in_addr { s_addr: src },
                ipi_addr: libc::in_addr { s_addr: 0 },
            };
            core::ptr::write_unaligned(libc::CMSG_DATA(c) as *mut libc::in_pktinfo, info);
        }
    }
    libc::sendmsg(fd, &msg, libc::MSG_NOSIGNAL);
}

/// The local address a datagram arrived at, from its `IP_PKTINFO`: the
/// header's destination when it is a unicast one, else the address the host
/// would answer a broadcast or multicast from.
unsafe fn dg_arrival_addr(msg: &libc::msghdr) -> Option<u32> {
    let mut c = libc::CMSG_FIRSTHDR(msg);
    while !c.is_null() {
        if (*c).cmsg_level == libc::IPPROTO_IP && (*c).cmsg_type == libc::IP_PKTINFO {
            let info = core::ptr::read_unaligned(libc::CMSG_DATA(c) as *const libc::in_pktinfo);
            let dst = info.ipi_addr.s_addr;
            let first = dst.to_le_bytes()[0];
            let unicast = dst != 0 && dst != u32::MAX && !(224..=239).contains(&first);
            let a = if unicast {
                dst
            } else {
                info.ipi_spec_dst.s_addr
            };
            return (a != 0).then_some(a);
        }
        c = libc::CMSG_NXTHDR(msg, c);
    }
    None
}

/// Remember that `peer` reached `conn` at local address `local`.
fn dg_note_arrival(conn: &mut Conn, peer: (u32, u16), local: u32) {
    let v = &mut conn.dg_reply_from;
    if let Some(at) = v.iter().position(|(a, p, _)| (*a, *p) == peer) {
        v.remove(at);
    } else if v.len() >= DG_REPLY_FROM_MAX {
        v.remove(0);
    }
    v.push((peer.0, peer.1, local));
}

/// `CMD_DG_CLOSE` of `ep`, which holds no stream.
unsafe fn dg_cmd_close(st: &mut Sockets, lane: usize, ep: u8) {
    let idx = usize::from(ep);
    let Some(c) = st.conns.get(idx) else {
        return;
    };
    // Close is the destructive half of the same authority question as send.
    if c.conn_type == CONN_TYPE_UDP_BOUND
        && (c.owner != lane_owner(st, lane) || c.lane as usize != lane)
    {
        send_dg_error(st, lane, answer::DENIED);
        return;
    }
    if c.state == 4 {
        // The consumer answers the end it was told of.
        release_id(st, idx);
        return;
    }
    let gone = (c.state == 3).then(|| st.free(idx));
    tell(st, lane, &[DG_MSG_CLOSED, ep], gone);
}

unsafe fn dg_poll_recv(st: &mut Sockets) -> bool {
    // `DG_MSG_RX_FROM [ep_id][af = 4][src_addr: 4 BE][src_port: u16 LE][data]`,
    // built whole in `msg_buf`: the datagram is received straight after its
    // header, so the largest one delivered is what one frame there carries.
    const HDR: usize = 3 + 1 + 1 + 4 + 2;
    let mut had_work = false;
    let mut k = 0;
    while k < st.ready_len {
        let Some(i) = st.ready_slot(k) else {
            k += 1;
            continue;
        };
        if st.conns[i].conn_type == CONN_TYPE_UDP_BOUND
            && st.conns[i].state == 3
            && st.conns[i].fd >= 0
        {
            let mut from: libc::sockaddr_in = core::mem::zeroed();
            // A datagram is delivered only while its frame fits `net_out`'s
            // `max_record`; a larger one arrives truncated and is dropped.
            let mut iov = libc::iovec {
                iov_base: st.msg_buf.as_mut_ptr().add(HDR) as *mut libc::c_void,
                iov_len: st.msg_buf.len().min(OUT_MAX_RECORD) - HDR,
            };
            let mut cbuf = [0u64; 8];
            let mut mh: libc::msghdr = core::mem::zeroed();
            mh.msg_name = &mut from as *mut libc::sockaddr_in as *mut libc::c_void;
            mh.msg_namelen = core::mem::size_of::<libc::sockaddr_in>() as u32;
            mh.msg_iov = &mut iov;
            mh.msg_iovlen = 1;
            mh.msg_control = cbuf.as_mut_ptr() as *mut libc::c_void;
            mh.msg_controllen = core::mem::size_of_val(&cbuf) as _;
            let n = libc::recvmsg(st.conns[i].fd, &mut mh, 0);
            if n > 0 {
                let n = n as usize;
                let port = u16::from_be(from.sin_port);
                if let Some(local) = dg_arrival_addr(&mh) {
                    dg_note_arrival(&mut st.conns[i], (from.sin_addr.s_addr, port), local);
                }
                let lane = st.conns[i].lane as usize;
                let total = HDR + n;
                let delivered = if mh.msg_flags & libc::MSG_TRUNC != 0 {
                    // Larger than a frame carries: a cut datagram is never
                    // delivered as if it were whole.
                    false
                } else {
                    let payload_len = (total - 3) as u16;
                    let ip_b = from.sin_addr.s_addr.to_le_bytes();
                    let pb = port.to_le_bytes();
                    st.msg_buf[..HDR].copy_from_slice(&[
                        DG_MSG_RX_FROM,
                        payload_len as u8,
                        (payload_len >> 8) as u8,
                        i as u8,
                        DG_AF_INET,
                        ip_b[0],
                        ip_b[1],
                        ip_b[2],
                        ip_b[3],
                        pb[0],
                        pb[1],
                    ]);
                    // A datagram never overtakes a queued control frame (the
                    // endpoint's own DG_MSG_BOUND among them).
                    st.flush_lane(lane) && st.emit_scratch(lane, total)
                };
                if !delivered {
                    // UDP may drop; it is never dropped uncounted.
                    st.conns[i].dg_rx_dropped += 1;
                    st.dg_rx_dropped += 1;
                    if st.dg_rx_dropped.is_power_of_two() {
                        log::warn!(
                            "[linux_net] datagram endpoint {i}: {} arrival(s) not delivered \
                             ({} over every endpoint; the latest {n} B{})",
                            st.conns[i].dg_rx_dropped,
                            st.dg_rx_dropped,
                            if mh.msg_flags & libc::MSG_TRUNC != 0 {
                                ", larger than a frame"
                            } else {
                                ", its consumer's lane full"
                            }
                        );
                    }
                }
                had_work = true;
            }
        }
        k += 1;
    }
    had_work
}

/// The dial `c`, which is `item` of `lane`'s open set. Literals dial at
/// once; a name is served from the cache or parked in a `resolving` slot
/// (state 5, no fd) until the resolver thread answers, at which point it
/// takes the same path a literal does.
unsafe fn cmd_connect_to(st: &mut Sockets, c: np::ConnectTo<'_>, lane: usize, item: u64) {
    use np::Target;
    let np::ConnectTo {
        sock_type,
        flags: asked,
        port,
        target,
        dial: asked_as,
    } = c;
    let refused = |answer| error_frame(np::ErrorOf::Dial(asked_as), answer);
    // STREAM-only surface (the net_proto stream surface). Datagram traffic uses
    // the datagram surface (CMD_DG_BIND / CMD_DG_SEND_TO), so a non-stream
    // sock_type is rejected with INVALID — matching the bare-metal IP module
    // and the public contract.
    const SOCK_TYPE_STREAM: u8 = 1;
    if sock_type != SOCK_TYPE_STREAM {
        tell(st, lane, &refused(answer::INVALID), Item::gone(item));
        return;
    }
    let addrs = match target {
        Target::V4(a) => Some(vec![Resolved::V4(a)]),
        Target::V6(a) => Some(vec![Resolved::V6(a)]),
        Target::Name(name) => st.dns_cache_get(name),
    };
    let slot = alloc_conn(st);
    if slot < 0 {
        log::error!("[linux_net] no free connection slots");
        tell(st, lane, &refused(answer::NO_MEMORY), Item::gone(item));
        return;
    }
    let idx = slot as usize;
    let owner = lane_owner(st, lane);
    let flags = st.grant(asked);
    // A name's lookup is part of the dial, and of the time it has.
    let give_up_at = std::time::Instant::now() + CONNECT_GIVE_UP;
    match addrs {
        Some(addrs) if !addrs.is_empty() => {
            let mut addrs = dial_candidates(addrs);
            let first = addrs.remove(0);
            let dial = Dial {
                sock_type,
                alts: addrs,
                port,
                asked_as,
                owner,
                lane: lane as u16,
                flags,
                racing: Vec::new(),
                give_up_at,
                item,
            };
            start_dial(st, idx, first, dial);
        }
        _ => {
            let Target::Name(name) = target else {
                unreachable!("a literal always has an address");
            };
            match st.resolve_async(name, Some(idx), false) {
                Some(id) => {
                    st.resolving += 1;
                    st.conns[idx] = Conn {
                        fd: -1,
                        conn_type: sock_type,
                        state: 5,
                        port,
                        dial: asked_as,
                        resolve_id: id,
                        give_up_at: Some(give_up_at),
                        flags,
                        owner,
                        lane: lane as u16,
                        item,
                        ..Conn::empty()
                    };
                }
                None => {
                    tell(st, lane, &refused(answer::NOT_FOUND), Item::gone(item));
                }
            }
        }
    }
}

/// One posted result, or `None` when the queue is empty — or the thread is
/// gone, in which case the queue is dropped with it.
fn take_resolved(st: &mut Sockets) -> Option<ResolveDone> {
    match st.resolver.as_ref()?.done.try_recv() {
        Ok(d) => Some(d),
        Err(std::sync::mpsc::TryRecvError::Empty) => None,
        Err(std::sync::mpsc::TryRecvError::Disconnected) => {
            st.resolver = None;
            st.warming.clear();
            None
        }
    }
}

/// Take the results the resolver thread has posted since the last step.
/// A stream result lands in the slot that is still waiting on it (matched
/// by id, so a revoked-and-retaken slot never receives someone else's
/// address); a datagram result only warms the cache.
unsafe fn drain_resolved(st: &mut Sockets) -> bool {
    let mut had_work = false;
    while let Some(done) = take_resolved(st) {
        had_work = true;
        if done.slot.is_none() {
            st.warming.retain(|n| *n != done.name);
        }
        // The candidates are chosen once, and the cache holds exactly them,
        // so a name answered from cache dials as a fresh one does.
        let result = done.result.map(dial_candidates);
        if let Ok(addrs) = &result {
            st.dns_cache_put(done.name.clone(), addrs.clone());
        }
        let Some(idx) = done.slot else {
            continue;
        };
        if idx >= st.conns.len() || st.conns[idx].state != 5 || st.conns[idx].resolve_id != done.id
        {
            continue; // stale: the slot was revoked while the lookup ran
        }
        let (sock_type, port, asked_as, owner, lane, flags) = {
            let c = &st.conns[idx];
            (c.conn_type, c.port, c.dial, c.owner, c.lane, c.flags)
        };
        let refused = |answer| error_frame(np::ErrorOf::Dial(asked_as), answer);
        let give_up_at = st.conns[idx]
            .give_up_at
            .unwrap_or_else(std::time::Instant::now);
        // The lookup is over; an address found takes the slot again.
        let gone = st.free(idx);
        match result {
            Ok(addrs) if !addrs.is_empty() => {
                let mut addrs = addrs;
                let first = addrs.remove(0);
                let dial = Dial {
                    sock_type,
                    alts: addrs,
                    port,
                    asked_as,
                    owner,
                    lane,
                    flags,
                    racing: Vec::new(),
                    give_up_at,
                    item: gone.number,
                };
                start_dial(st, idx, first, dial);
            }
            Ok(_) => {
                tell(st, lane as usize, &refused(answer::NOT_FOUND), gone);
            }
            Err(errno) => {
                let answer = fluxor_host_lane::answer::answer_of(errno);
                tell(st, lane as usize, &refused(answer), gone);
            }
        }
    }
    // A dial whose time ran out before its name was answered.
    if st.resolving == 0 {
        return had_work;
    }
    let now = std::time::Instant::now();
    for i in 0..st.conns.len() {
        if st.conns[i].state != 5 {
            continue;
        }
        if st.conns[i].give_up_at.is_some_and(|t| now >= t) {
            let dial = np::ErrorOf::Dial(st.conns[i].dial);
            let lane = st.conns[i].lane as usize;
            let gone = st.free(i);
            tell(st, lane, &error_frame(dial, answer::TIMED_OUT), gone);
            had_work = true;
        }
    }
    had_work
}

/// Interleave the resolved addresses by family, first of each in turn
/// (RFC 8305 §4).
///
/// `getaddrinfo` groups by family, so a host that answers with four IPv6
/// addresses and one IPv4 would have the ladder spend all its patience on
/// IPv6 before ever reaching the address that works. Alternating means the
/// second rung is always the other family, which is where the answer is when
/// a family is the thing that is broken.
///
/// The host's ordering WITHIN a family is preserved: that part encodes
/// policy this provider has no better view of.
pub fn interleave_families(addrs: Vec<Resolved>) -> Vec<Resolved> {
    let mut first: Vec<Resolved> = Vec::with_capacity(addrs.len());
    let mut second: Vec<Resolved> = Vec::new();
    // Whichever family the host put first keeps the lead: its preference
    // ordering is the one signal available about which is likelier to work.
    let lead_is_v6 = matches!(addrs.first(), Some(Resolved::V6(_)));
    for a in addrs {
        let is_v6 = matches!(a, Resolved::V6(_));
        if is_v6 == lead_is_v6 {
            first.push(a);
        } else {
            second.push(a);
        }
    }
    let mut out = Vec::with_capacity(first.len() + second.len());
    let mut a = first.into_iter();
    let mut b = second.into_iter();
    loop {
        match (a.next(), b.next()) {
            (None, None) => break,
            (x, y) => {
                if let Some(v) = x {
                    out.push(v);
                }
                if let Some(v) = y {
                    out.push(v);
                }
            }
        }
    }
    out
}

/// The addresses a name is dialled at, in dial order: every address the host
/// answered, families interleaved, then cut to [`MAX_DIAL_CANDIDATES`]. The
/// cut comes after the interleave, so a host that answers several addresses
/// of one family ahead of the other is still dialled over both.
pub fn dial_candidates(addrs: Vec<Resolved>) -> Vec<Resolved> {
    let mut out = interleave_families(addrs);
    out.truncate(MAX_DIAL_CANDIDATES);
    out
}

/// One outbound connect as this provider carries it: what the consumer
/// asked for, who to answer, and the addresses the name resolved to that
/// have not been tried yet. Passed whole down the dial ladder so a rung
/// hands the next one everything it needs and nothing it does not.
struct Dial {
    sock_type: u8,
    /// Addresses left to try after the one being dialled now.
    alts: Vec<Resolved>,
    port: u16,
    /// Which dial of whose it is, echoed on its one answer.
    asked_as: np::Dial,
    owner: Owner,
    /// The lane that asked, which every result of the dial answers.
    lane: u16,
    /// The sidebands granted.
    flags: u8,
    /// Attempts already in flight, carried down the ladder so a rung
    /// started on the attempt delay does not abandon the one before it.
    racing: Vec<i32>,
    /// When the dial is given up: set once, when it is asked for, and
    /// carried down the ladder, so more addresses do not make it longer.
    give_up_at: std::time::Instant,
    /// The item of its lane's open set it is.
    item: u64,
}

/// How long one attempt is given before the next address is tried
/// ALONGSIDE it rather than after it (RFC 8305 §5 calls this the Connection
/// Attempt Delay and recommends 250 ms).
///
/// The sequential ladder alone handles an address that refuses, which is
/// immediate. It does nothing for one that is black-holed — no RST, just
/// silence — where the dial would wait out the whole connect timeout before
/// trying the address that works. That is the case this exists for, and it
/// is the common shape of a broken IPv6 path.
const ATTEMPT_DELAY: std::time::Duration = std::time::Duration::from_millis(250);

/// How long a dial has, over its name's lookup and every address in its
/// ladder, before it is answered `TIMED_OUT`: the contract's bound. The
/// host's own is over two minutes.
const CONNECT_GIVE_UP: std::time::Duration =
    std::time::Duration::from_millis(np::CONNECT_GIVE_UP_MS as u64);

/// Open a socket and start a non-blocking connect to `addr`, answering the
/// fd or `None` when even that could not be done.
///
/// No slot is touched: this is the part the dial ladder and the attempt-delay
/// race both need, and the race needs it WITHOUT the slot bookkeeping because
/// it is adding a second attempt to a slot that already has one.
unsafe fn start_connect(addr: Resolved, port: u16) -> Option<i32> {
    let family = match addr {
        Resolved::V4(_) => libc::AF_INET,
        Resolved::V6(_) => libc::AF_INET6,
    };
    let fd = libc::socket(family, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
    if fd < 0 {
        return None;
    }
    set_nonblocking(fd);
    tune_stream(fd);
    let mut sa4: libc::sockaddr_in = core::mem::zeroed();
    let mut sa6: libc::sockaddr_in6 = core::mem::zeroed();
    let (sa_ptr, sa_len): (*const libc::sockaddr, u32) = match addr {
        Resolved::V4(a) => {
            sa4.sin_family = libc::AF_INET as u16;
            sa4.sin_port = port.to_be();
            sa4.sin_addr.s_addr = u32::from_ne_bytes(a);
            (
                &sa4 as *const libc::sockaddr_in as *const libc::sockaddr,
                core::mem::size_of::<libc::sockaddr_in>() as u32,
            )
        }
        Resolved::V6(a) => {
            sa6.sin6_family = libc::AF_INET6 as u16;
            sa6.sin6_port = port.to_be();
            sa6.sin6_addr.s6_addr = a;
            (
                &sa6 as *const libc::sockaddr_in6 as *const libc::sockaddr,
                core::mem::size_of::<libc::sockaddr_in6>() as u32,
            )
        }
    };
    let ret = libc::connect(fd, sa_ptr, sa_len);
    if ret < 0 && fluxor_host_lane::answer::last_host_errno() != libc::EINPROGRESS {
        libc::close(fd);
        return None;
    }
    Some(fd)
}

/// Open the socket for `addr` and start the non-blocking connect into slot
/// `idx`, which the caller has reserved.
///
/// A failure here is not yet the connect's answer: `dial_failed`
/// takes the next candidate and only reports `MSG_ERROR` once none is left,
/// so the requester sees one terminal result however many rungs were tried.
unsafe fn start_dial(st: &mut Sockets, idx: usize, addr: Resolved, dial: Dial) {
    let family = match addr {
        Resolved::V4(_) => libc::AF_INET,
        Resolved::V6(_) => libc::AF_INET6,
    };
    let fd = libc::socket(family, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
    if fd < 0 {
        log::error!("[linux_net] socket() failed for connect");
        let errno = fluxor_host_lane::answer::last_host_errno();
        dial_failed(st, idx, dial, errno);
        return;
    }

    set_nonblocking(fd);
    tune_stream(fd);

    let mut sa4: libc::sockaddr_in = core::mem::zeroed();
    let mut sa6: libc::sockaddr_in6 = core::mem::zeroed();
    let (sa_ptr, sa_len): (*const libc::sockaddr, u32) = match addr {
        Resolved::V4(a) => {
            sa4.sin_family = libc::AF_INET as u16;
            sa4.sin_port = dial.port.to_be();
            sa4.sin_addr.s_addr = u32::from_ne_bytes(a);
            (
                &sa4 as *const libc::sockaddr_in as *const libc::sockaddr,
                core::mem::size_of::<libc::sockaddr_in>() as u32,
            )
        }
        Resolved::V6(a) => {
            sa6.sin6_family = libc::AF_INET6 as u16;
            sa6.sin6_port = dial.port.to_be();
            sa6.sin6_addr.s6_addr = a;
            (
                &sa6 as *const libc::sockaddr_in6 as *const libc::sockaddr,
                core::mem::size_of::<libc::sockaddr_in6>() as u32,
            )
        }
    };
    let ret = libc::connect(fd, sa_ptr, sa_len);

    if ret < 0 {
        let errno = fluxor_host_lane::answer::last_host_errno();
        if errno != libc::EINPROGRESS {
            libc::close(fd);
            dial_failed(st, idx, dial, errno);
            return;
        }
        st.conns[idx] = Conn {
            fd,
            conn_type: dial.sock_type,
            state: 1,
            port: dial.port,
            dial: dial.asked_as,
            alts: dial.alts,
            attempt_started: Some(std::time::Instant::now()),
            give_up_at: Some(dial.give_up_at),
            racing: dial.racing,
            // Stamp the commanding owner so this outbound data conn is torn
            // down with its owner on drain/revoke; otherwise it stays
            // OWNER_NODE and outlives revocation.
            owner: dial.owner,
            lane: dial.lane,
            flags: dial.flags,
            item: dial.item,
            ..Conn::empty()
        };
        st.watch(fd, idx, (libc::EPOLLOUT | libc::EPOLLIN) as u32);
    } else {
        st.conns[idx] = Conn {
            fd,
            conn_type: dial.sock_type,
            state: 2,
            port: dial.port,
            dial: dial.asked_as,
            owner: dial.owner,
            lane: dial.lane,
            flags: dial.flags,
            item: dial.item,
            ..Conn::empty()
        };
        st.watch(fd, idx, libc::EPOLLIN as u32);
        let msg = connected_frame(idx as u16, dial.asked_as, dial.flags);
        let item = st.item(idx);
        tell(st, dial.lane as usize, &msg, item);
        send_peer(st, dial.lane as usize, idx, fd);
        send_credit(st, idx);
    }
}

/// One rung of the dial ladder failed. Take the next candidate if there is
/// one; otherwise release the slot and give the requester the single
/// terminal `MSG_ERROR` it is owed, carrying the errno of the last address
/// tried. A ladder is invisible to the consumer: it asked for a name, not
/// for an address, and what it gets back is whether the name was reached.
unsafe fn dial_failed(st: &mut Sockets, idx: usize, mut dial: Dial, errno: i32) {
    if !dial.alts.is_empty() {
        let next = dial.alts.remove(0);
        log::debug!(
            "[linux_net] connect failed errno={errno}; {} candidate(s) left",
            dial.alts.len()
        );
        start_dial(st, idx, next, dial);
        return;
    }
    log::error!("[linux_net] connect() failed errno={errno}");
    st.conns[idx] = Conn::empty();
    let msg = error_frame(
        np::ErrorOf::Dial(dial.asked_as),
        fluxor_host_lane::answer::answer_of(errno),
    );
    tell(st, dial.lane as usize, &msg, Item::gone(dial.item));
}

/// Move every dial still waiting on time: the next address is tried
/// alongside an attempt that has had `ATTEMPT_DELAY`, and a dial past its
/// `give_up_at` is closed, every attempt of it, and answered once. Run each
/// step over the slots themselves: a socket whose peer says nothing is never
/// in the ready set. `true` when something changed.
unsafe fn sweep_dials(st: &mut Sockets) -> bool {
    let mut had_work = false;
    let now = std::time::Instant::now();
    for i in 0..st.conns.len() {
        if st.conns[i].state != 1 {
            continue;
        }
        if st.conns[i].give_up_at.is_some_and(|t| now >= t) {
            let c = &st.conns[i];
            let lane = c.lane as usize;
            log::warn!(
                "[linux_net] connect to port {} given up after {}s",
                c.port,
                CONNECT_GIVE_UP.as_secs()
            );
            let msg = error_frame(np::ErrorOf::Dial(c.dial), answer::TIMED_OUT);
            let gone = st.free(i);
            tell(st, lane, &msg, gone);
            had_work = true;
            continue;
        }
        let waited = st.conns[i]
            .attempt_started
            .is_some_and(|t| now.duration_since(t) >= ATTEMPT_DELAY);
        if !waited || st.conns[i].alts.is_empty() {
            continue;
        }
        let next = st.conns[i].alts.remove(0);
        let started = start_connect(next, st.conns[i].port);
        let c = &mut st.conns[i];
        c.attempt_started = Some(now);
        // With no socket to be had, the attempts already out are the dial.
        if let Some(fd) = started {
            c.racing.push(c.fd);
            c.fd = fd;
            st.watch(fd, i, (libc::EPOLLOUT | libc::EPOLLIN) as u32);
            had_work = true;
        }
    }
    had_work
}

/// Send `data` on `conn_id`. The fd is non-blocking, so libc::send may
/// return short or EAGAIN when the kernel buffer is full — anything that
/// doesn't go out immediately gets stashed in the per-connection
/// `write_buf` and drained by `drain_writes` on subsequent
/// steps. The step stops acting on a lane's commands while one of its
/// connections' backlogs is full, so the lane's ring carries the
/// back-pressure to its producer instead of data being dropped.
unsafe fn cmd_send(st: &mut Sockets, conn_id: u16, data: &[u8]) {
    let idx = conn_id as usize;
    if idx >= st.conns.len() || st.conns[idx].state < 2 {
        return;
    }
    let conn = &mut st.conns[idx];
    if conn.fd < 0 {
        return;
    }

    let mut sent_now: usize = 0;
    if conn.write_len == conn.write_offset {
        // No backlog: try a direct send. If it goes out fully, no
        // buffering is needed — common case on fast networks / loopback.
        let n = libc::send(
            conn.fd,
            data.as_ptr() as *const libc::c_void,
            data.len(),
            libc::MSG_NOSIGNAL,
        );
        if n > 0 {
            sent_now = n as usize;
            conn.host_took(n as u32);
        } else if n < 0 {
            // Hard send error → peer is gone (EPIPE, ECONNRESET, …).
            // Don't buffer bytes for a dead socket; drop the conn so
            // `drain_writes` doesn't sit on it forever and
            // gate every lane's commands.
            let err = fluxor_host_lane::answer::last_host_errno();
            if err != libc::EAGAIN && err != libc::EWOULDBLOCK && err != libc::EINTR {
                // Said out loud: a connection dropped on a send error is
                // indistinguishable, from the peer, from a crash or a
                // firewall.
                log::warn!("[linux_net] dropping conn {conn_id} on send error (errno {err})");
                stream_gone(st, idx);
                return;
            }
        }
    }

    let remaining = data.len().saturating_sub(sent_now);
    if remaining == 0 {
        return;
    }

    // Compact any drained prefix so the new tail starts at offset 0.
    let already = (conn.write_len - conn.write_offset) as usize;
    if conn.write_offset > 0 && already > 0 {
        conn.write_buf
            .copy_within(conn.write_offset as usize..conn.write_len as usize, 0);
    }
    conn.write_len = already as u32;
    conn.write_offset = 0;

    let write_buf_max = st.write_buf_max;
    let conn = &mut st.conns[idx];
    if already + remaining > write_buf_max {
        // Backlog overflow: upstream produced data faster than our
        // sized backlog can absorb. Drop the connection cleanly so
        // the peer fails fast rather than waiting on a stalled stream.
        log::warn!(
            "[linux_net] write backlog overflow on conn {conn_id} ({already} pending + {remaining} new > {write_buf_max})"
        );
        stream_gone(st, idx);
        return;
    }

    // Grown as needed (doubling, to `write_buf_max`) rather than sized to the
    // maximum on the first short send: a large maximum is for the peer that
    // falls far behind, not a cost every briefly-backlogged connection pays.
    let need = already + remaining;
    if conn.write_buf.len() < need {
        let mut cap = conn.write_buf.len().max(64 * 1024);
        while cap < need {
            cap = cap.saturating_mul(2);
        }
        conn.write_buf.resize(cap.min(write_buf_max), 0);
    }
    let dst = &mut conn.write_buf[already..already + remaining];
    dst.copy_from_slice(&data[sent_now..]);
    conn.write_len = (already + remaining) as u32;
    st.wait_for_room(idx, true);
}

/// A backlog of `pending` bytes that could not take one more command frame
/// (`CMD_MAX`) without passing `write_buf_max`. While one exists its lane's
/// commands are not read, so a frame that is read always fits and the
/// overflow close in `cmd_send` is reached only when `write_buf_max` itself
/// is smaller than a frame. A consumer within its send limit never fills
/// one ([`Sockets::send_block`]).
fn backlog_full(write_buf_max: usize, pending: usize) -> bool {
    pending > 0 && pending + CMD_MAX > write_buf_max
}

/// Send what each connection's backlog holds, as far as the host takes it,
/// and hold the lanes of those still full ([`Lane::held`]). Returns true if
/// any lane is held: its commands wait on its own ring, which is its
/// producer's back-pressure, and every other lane's go on. Only a full
/// backlog holds its lane, since the lane is shared by every connection it
/// opened: a merely large one is buffered, up to `write_buf_max`.
///
/// Connections whose `libc::send` returns a hard error (EPIPE,
/// ECONNRESET, EBADF, …) — i.e. the peer is gone — are torn down here
/// rather than left pending forever, their lane held behind them.
unsafe fn drain_writes(st: &mut Sockets) -> bool {
    let mut any_held = false;
    for a in st.lanes.iter_mut().flatten() {
        a.held = false;
    }
    for i in 0..st.conns.len() {
        let c = &mut st.conns[i];
        if c.fd < 0 || c.write_len == c.write_offset {
            continue;
        }
        let to_send = (c.write_len - c.write_offset) as usize;
        let p = c.write_buf.as_ptr().add(c.write_offset as usize);
        let n = libc::send(c.fd, p as *const libc::c_void, to_send, libc::MSG_NOSIGNAL);
        if n > 0 {
            c.write_offset = c.write_offset.saturating_add(n as u32);
            c.host_took(n as u32);
            st.moved = true;
        } else if n < 0 {
            // EAGAIN / EWOULDBLOCK = "kernel buffer full, retry". Any
            // other errno is a dead socket — drop it now so the slot
            // can be reused and its lane goes on.
            let err = fluxor_host_lane::answer::last_host_errno();
            if err != libc::EAGAIN && err != libc::EWOULDBLOCK && err != libc::EINTR {
                log::warn!("[linux_net] dropping conn {i} on drain-write error (errno {err})");
                stream_gone(st, i);
                continue;
            }
        }
        let still_pending = (c.write_len - c.write_offset) as usize;
        if c.close_when_drained
            && c.close_deadline
                .is_some_and(|t| std::time::Instant::now() >= t)
        {
            log::warn!(
                "[linux_net] conn {i}: closing with {still_pending} bytes undelivered \u{2014} the \
                 peer stopped reading for {CLOSE_DRAIN_MAX_MS}ms"
            );
            stream_gone(st, i);
            continue;
        }
        if c.write_offset >= c.write_len {
            c.write_offset = 0;
            c.write_len = 0;
            if c.close_when_drained {
                // Everything queued is on the wire: the deferred close runs
                // now, and reports as any other close does.
                close_slot(st, i);
                continue;
            }
            st.wait_for_room(i, false);
        } else if backlog_full(st.write_buf_max, still_pending) {
            let lane = c.lane as usize;
            st.hold_lane_commands(lane);
            any_held = true;
        }
    }
    any_held
}

/// Free slot `i` as its consumer asked: `MSG_CLOSED` (`CLOSED_GONE`), and
/// the id is anyone's.
unsafe fn close_slot(st: &mut Sockets, i: usize) {
    let lane = st.conns[i].lane as usize;
    let gone = st.free(i);
    tell(st, lane, &closed_frame(i as u16, CLOSED_GONE), gone);
}

/// Stream `i` is lost: as [`hold_closed_slot`], unless its consumer has sent
/// its CMD_CLOSE already and nothing more of the id.
unsafe fn stream_gone(st: &mut Sockets, i: usize) {
    if st.conns[i].close_when_drained {
        close_slot(st, i);
    } else {
        hold_closed_slot(st, i);
    }
}

/// The socket is gone (reset, failed, or hung up). Close the fd, report
/// MSG_CLOSED (`CLOSED_GONE`), and HOLD the slot (`state = 4`) rather than
/// freeing it, so the id is not handed to the next accept until the consumer
/// has answered with CMD_CLOSE or is known to be done with it
/// ([`sweep_held_slots`]). Freeing on the spot would let a consumer's
/// CMD_CLOSE close a newcomer that had already taken the index.
unsafe fn hold_closed_slot(st: &mut Sockets, i: usize) {
    let (owner, lane) = (st.conns[i].owner, st.conns[i].lane);
    let item = st.free(i).number;
    st.conns[i] = Conn {
        conn_type: CONN_TYPE_TCP,
        state: 4,
        held_until: Some(std::time::Instant::now() + CLOSED_UNREAD_MAX),
        owner,
        lane,
        item,
        ..Conn::empty()
    };
    tell_end(st, i, &closed_frame(i as u16, CLOSED_GONE));
}

/// The peer finished sending (`recv` returned 0): report MSG_CLOSED
/// (`CLOSED_PEER_FIN`) and keep the socket for the consumer to send on. It
/// is no longer read — only a hangup or an error wakes it. The consumer may
/// go on answering for as long as the peer takes the answer: a connection
/// for which the host has taken nothing for the grace interval is closed.
unsafe fn peer_finished(st: &mut Sockets, i: usize) {
    let c = &mut st.conns[i];
    c.peer_fin = true;
    c.release_at = Some(id_grace());
    let lane = c.lane as usize;
    st.rewatch_stream(i);
    send_msg(st, lane, &closed_frame(i as u16, CLOSED_PEER_FIN));
}

/// Release the held ids whose consumers are done with them, and close the
/// half-closed connections whose consumer has not.
///
/// A consumer that does not answer its MSG_CLOSED is done with the id once
/// it has read that, the grace interval has passed since, and every command
/// it had written by then has been acted on: one written for the old
/// connection before its end was read and still waiting on the lane would
/// otherwise reach whoever had the id next. One that reads nothing at all
/// loses its ids after [`CLOSED_UNREAD_MAX`].
///
/// Run after the lanes' commands: an empty inbox has then been acted on.
unsafe fn sweep_held_slots(st: &mut Sockets) {
    let now = std::time::Instant::now();
    for a in st.lanes.iter_mut().flatten() {
        a.awaits_read = false;
    }
    for i in 0..st.conns.len() {
        let due = st.conns[i].release_at.is_some_and(|t| now >= t);
        if st.conns[i].state == 4 {
            let c = &mut st.conns[i];
            let Some(Some(a)) = st.lanes.get_mut(usize::from(c.lane)) else {
                continue;
            };
            let read = a
                .reading
                .events
                .filter(|&(read, _)| c.told_at.is_some_and(|at| read >= at));
            let acted = a.reading.taken >= c.behind && a.inbox.recs.is_empty();
            if (due && acted) || c.held_until.is_some_and(|t| now >= t) {
                release_id(st, i);
            } else if let (None, Some((_, behind))) = (c.release_at, read) {
                c.release_at = Some(id_grace());
                c.behind = behind;
            } else {
                a.awaits_read |= c.release_at.is_none();
            }
        } else if st.conns[i].state == 2
            && st.conns[i].peer_fin
            && due
            && !st.conns[i].close_when_drained
        {
            hold_closed_slot(st, i);
        }
    }
}

/// Slot `i`'s id is spoken for no longer: nothing is told, and it is
/// anyone's.
unsafe fn release_id(st: &mut Sockets, i: usize) {
    let lane = st.conns[i].lane as usize;
    let gone = st.free(i);
    state(st, lane, gone);
}

unsafe fn cmd_close(st: &mut Sockets, conn_id: u16, abort: bool) {
    let idx = conn_id as usize;
    // A dial has no id for its consumer to name until it is answered: a
    // close naming its slot is one for a connection that is gone.
    if st
        .conns
        .get(idx)
        .is_none_or(|c| matches!(c.state, 0 | 1 | 5))
    {
        return;
    }
    if st.conns[idx].state == 4 {
        // The consumer answered MSG_CLOSED within the grace interval: the id
        // is released now, and MSG_CLOSED is not repeated.
        release_id(st, idx);
        return;
    }
    if abort && st.conns[idx].fd >= 0 {
        // An abortive close: whatever is queued is dropped and the host
        // resets the connection (`SO_LINGER` zero) instead of a FIN.
        let linger = libc::linger {
            l_onoff: 1,
            l_linger: 0,
        };
        libc::setsockopt(
            st.conns[idx].fd,
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            &linger as *const libc::linger as *const libc::c_void,
            core::mem::size_of::<libc::linger>() as u32,
        );
        st.conns[idx].write_offset = st.conns[idx].write_len;
    }
    if st.conns[idx].fd >= 0 && st.conns[idx].write_len > st.conns[idx].write_offset {
        // Queued bytes first. The drain sweep finishes the close once they
        // are on the wire; until then the slot stays live so nothing reuses
        // the id, and the consumer is answered `MSG_CLOSED` only when the
        // close has actually happened.
        st.conns[idx].close_when_drained = true;
        st.conns[idx].close_deadline =
            Some(std::time::Instant::now() + std::time::Duration::from_millis(CLOSE_DRAIN_MAX_MS));
        return;
    }
    close_slot(st, idx);
}

unsafe fn poll_accept(st: &mut Sockets) -> bool {
    let mut had_work = false;

    // Per-listener accept budget: pending connections drained per
    // listener per step. The number binds in both directions. Accept one
    // per step and a 32-client connect burst needs 32 steps (32 ms at a
    // 1 ms step) before the last client is accepted,
    // which outlasts a client's initial HTTP/2 handshake timeout. Accept
    // without a bound and one burst owns the tick. 32 clears a full burst
    // in a single pass while keeping the worst-case per-tick cost bounded
    // (~32 × per-socket setsockopt overhead ≈ a few hundred µs).
    const PER_TICK_ACCEPT_BUDGET: u32 = 32;

    for k in 0..st.ready_len {
        let Some(li) = st.ready_slot(k) else {
            continue;
        };
        if st.conns[li].state != 3 || st.conns[li].conn_type != 1 || st.conns[li].fd < 0 {
            continue;
        }

        let listener_fd = st.conns[li].fd;
        let listener_port = st.conns[li].port;
        // The accepted client inherits the listener's owner so it is torn down
        // with the owner on drain/revoke.
        let listener_owner = st.conns[li].owner;
        // ... and the listener's lane, so its accepts and their data go to
        // the lane that bound it.
        let listener_lane = st.conns[li].lane;
        let listener_flags = st.conns[li].flags;
        let mut accepted_on_this_listener: u32 = 0;
        while accepted_on_this_listener < PER_TICK_ACCEPT_BUDGET {
            // A lane whose control queue is full takes no new connection:
            // it would owe an accept the lane cannot yet be told about. The
            // kernel's accept queue holds it until the consumer reads.
            if !st.lane_accepts(listener_lane as usize) {
                st.park(li);
                had_work = true;
                break;
            }
            let mut addr: libc::sockaddr_in = core::mem::zeroed();
            let mut addr_len: libc::socklen_t = core::mem::size_of::<libc::sockaddr_in>() as u32;

            let client_fd = libc::accept4(
                listener_fd,
                &mut addr as *mut libc::sockaddr_in as *mut libc::sockaddr,
                &mut addr_len,
                libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            );
            if client_fd < 0 {
                break; // EAGAIN / EWOULDBLOCK — queue drained
            }
            accepted_on_this_listener += 1;
            accept_one_client(
                st,
                client_fd,
                listener_port,
                listener_owner,
                listener_lane,
                listener_flags,
            );
            had_work = true;
        }
    }
    had_work
}

/// The options every TCP stream this provider carries is given, accepted or
/// dialled alike.
unsafe fn tune_stream(fd: i32) {
    // Enable application-friendly TCP keepalive so a silently-dead
    // peer (laptop suspended, NAT timeout without RST) is detected
    // within ~30 s instead of the kernel default ~2 h. Without
    // this, a paused or idle stream wouldn't trigger the
    // outbound-write cleanup path (no data → no EPIPE) and the
    // slot would stay live until OS keepalive fired.
    let one: i32 = 1;
    libc::setsockopt(
        fd,
        libc::SOL_SOCKET,
        libc::SO_KEEPALIVE,
        &one as *const i32 as *const libc::c_void,
        4,
    );

    // TCP_NODELAY disables Nagle's algorithm, which would otherwise
    // hold small sends until either the kernel ACKs the previous
    // outbound packet or a 200 ms timer fires. Fluxor already does
    // its own segmentation/coalescing per `CMD_SEND`, so Nagle only
    // adds latency. With NODELAY the throughput ceiling is set by
    // `SO_SNDBUF` instead.
    libc::setsockopt(
        fd,
        libc::IPPROTO_TCP,
        libc::TCP_NODELAY,
        &one as *const i32 as *const libc::c_void,
        4,
    );
    let buf_bytes: i32 = 1 << 20; // 1 MiB
    libc::setsockopt(
        fd,
        libc::SOL_SOCKET,
        libc::SO_SNDBUF,
        &buf_bytes as *const i32 as *const libc::c_void,
        4,
    );
    libc::setsockopt(
        fd,
        libc::SOL_SOCKET,
        libc::SO_RCVBUF,
        &buf_bytes as *const i32 as *const libc::c_void,
        4,
    );
    let idle_secs: i32 = 15;
    libc::setsockopt(
        fd,
        libc::IPPROTO_TCP,
        libc::TCP_KEEPIDLE,
        &idle_secs as *const i32 as *const libc::c_void,
        4,
    );
    let intvl_secs: i32 = 5;
    libc::setsockopt(
        fd,
        libc::IPPROTO_TCP,
        libc::TCP_KEEPINTVL,
        &intvl_secs as *const i32 as *const libc::c_void,
        4,
    );
    let probes: i32 = 3;
    libc::setsockopt(
        fd,
        libc::IPPROTO_TCP,
        libc::TCP_KEEPCNT,
        &probes as *const i32 as *const libc::c_void,
        4,
    );
}

/// Per-accepted-connection setsockopt + slot allocation + MSG_ACCEPTED
/// delivery. Split out of `poll_accept` so the drain loop
/// stays readable.
///
/// `listener_port` is included in the MSG_ACCEPTED payload so
/// consumers that share `net_out` with other anchors (multi-anchor
/// graphs binding distinct ports) can filter on it and only claim
/// their own connections — the broadcast surface would otherwise
/// double-allocate the conn_id across every consumer.
unsafe fn accept_one_client(
    st: &mut Sockets,
    client_fd: i32,
    listener_port: u16,
    owner: Owner,
    lane: u16,
    flags: u8,
) {
    tune_stream(client_fd);

    let slot = alloc_conn(st);
    if slot < 0 {
        // A connection dropped without a word.
        //
        // This is what a client sees as "peer closed connection" mid-TLS
        // handshake with no alert and no server-side error — the socket is
        // accepted and immediately closed, so from the outside it is
        // indistinguishable from a crash, a firewall, or a protocol bug.
        // Debugging it from the client end is close to impossible, which is
        // how one instance of this went unexplained across an entire
        // programme of work.
        //
        // At `warn`, because a full connection table is not routine: it
        // means the deployment is at its ceiling and refusing work.
        log::warn!(
            "[linux_net] connection table full ({} slots) — \
             refusing an accepted connection on port {listener_port}; the peer \
             will see a close with no alert",
            st.conns.len()
        );
        libc::close(client_fd);
        return;
    }
    let idx = slot as usize;
    let item = st.new_item();
    st.conns[idx] = Conn {
        fd: client_fd,
        conn_type: CONN_TYPE_TCP,
        state: 2,
        owner,
        lane,
        flags,
        item,
        ..Conn::empty()
    };
    st.watch(client_fd, idx, libc::EPOLLIN as u32);

    let accepted = accepted_frame(idx as u16, listener_port, flags);
    let item = st.item(idx);
    tell(st, lane as usize, &accepted, item);
    send_peer(st, lane as usize, idx, client_fd);
    send_credit(st, idx);
    log::info!("[linux_net] accepted conn_id={idx}");
}

/// Write `recv_buf[from..total]` to `lane`'s events as MSG_DATA
/// frames, returning where it got to.
///
/// A frame write is all-or-nothing, so this stops at the first one that does
/// not fit rather than splitting it. What it returns is the caller's business:
/// the bytes past it have left the kernel's buffer and exist nowhere else.
unsafe fn forward_chunks(
    st: &mut Sockets,
    lane: usize,
    slot: usize,
    from: usize,
    total: usize,
) -> usize {
    // Data never overtakes a queued control frame (an accept and its peer
    // report): it waits, as for a full destination.
    if !st.flush_lane(lane) {
        return from;
    }
    let mut off = from;
    while off < total {
        let chunk = (total - off).min(STREAM_CHUNK);
        let payload_len = 2 + chunk;
        let frame_len = 3 + payload_len;
        if frame_len > st.msg_buf.len() {
            break;
        }
        st.msg_buf[0] = MSG_DATA;
        st.msg_buf[1] = payload_len as u8;
        st.msg_buf[2] = (payload_len >> 8) as u8;
        let cb = (slot as u16).to_le_bytes();
        st.msg_buf[3] = cb[0];
        st.msg_buf[4] = cb[1];
        core::ptr::copy_nonoverlapping(
            st.recv_buf.as_ptr().add(off),
            st.msg_buf.as_mut_ptr().add(5),
            chunk,
        );
        if !st.emit_scratch(lane, frame_len) {
            break;
        }
        off += chunk;
    }
    off
}

unsafe fn poll_recv(st: &mut Sockets) -> bool {
    let mut had_work = false;

    // A tail held from a previous step goes first, and nothing is read until
    // it has gone: `recv_buf` is the only place a read lands, so reading over
    // a tail is how those bytes would be lost. This is the case the whole
    // hold exists for -- a consumer that fell behind, which is every consumer
    // eventually.
    if st.hold_slot >= 0 {
        let slot = st.hold_slot as usize;
        let off = forward_chunks(st, st.hold_lane, slot, st.hold_off, st.hold_len);
        if off < st.hold_len {
            st.hold_off = off;
            st.unread_ready = true;
            return true; // still blocked — keep getting scheduled
        }
        st.hold_slot = -1;
        st.hold_off = 0;
        st.hold_len = 0;
        had_work = true;
    }

    for k in 0..st.ready_len {
        let Some(i) = st.ready_slot(k) else {
            continue;
        };
        if st.conns[i].state != 2 && st.conns[i].state != 1 {
            continue;
        }
        if st.conns[i].fd < 0 {
            continue;
        }
        if st.conns[i].state == 2 && st.ready[k].events == libc::EPOLLOUT as u32 {
            // Room to send alone: `drain_writes` takes it.
            continue;
        }
        if st.conns[i].peer_fin {
            // Not read once the peer finished: what else wakes it is a
            // hangup or an error, and the connection is gone.
            stream_gone(st, i);
            had_work = true;
            continue;
        }

        if st.conns[i].state != 2 {
            if st.conns[i].state == 1 {
                // Every attempt in flight for this slot: the current one and
                // any started earlier on the attempt delay. The first to
                // connect wins and the others are closed, so what the
                // consumer sees is one connect that either worked or did not.
                let mut fds: Vec<i32> = Vec::with_capacity(1 + st.conns[i].racing.len());
                fds.push(st.conns[i].fd);
                fds.extend_from_slice(&st.conns[i].racing);
                let mut polls: Vec<libc::pollfd> = fds
                    .iter()
                    .map(|&fd| libc::pollfd {
                        fd,
                        events: libc::POLLOUT,
                        revents: 0,
                    })
                    .collect();
                let ready = libc::poll(polls.as_mut_ptr(), polls.len() as libc::nfds_t, 0);
                let mut winner: Option<i32> = None;
                let mut last_err = 0i32;
                let mut dead: Vec<i32> = Vec::new();
                if ready > 0 {
                    for p in &polls {
                        if p.revents & (libc::POLLOUT | libc::POLLERR | libc::POLLHUP) == 0 {
                            continue;
                        }
                        let mut err: i32 = 0;
                        let mut errlen: libc::socklen_t = 4;
                        libc::getsockopt(
                            p.fd,
                            libc::SOL_SOCKET,
                            libc::SO_ERROR,
                            &mut err as *mut i32 as *mut libc::c_void,
                            &mut errlen,
                        );
                        if err == 0 && winner.is_none() {
                            winner = Some(p.fd);
                        } else if err != 0 {
                            last_err = err;
                            dead.push(p.fd);
                        }
                    }
                }
                let asked_as = st.conns[i].dial;
                if let Some(fd) = winner {
                    // Close every attempt that did not win, the current one
                    // included when an earlier rung answered first.
                    for &other in &fds {
                        if other != fd {
                            libc::close(other);
                        }
                    }
                    let c = &mut st.conns[i];
                    c.fd = fd;
                    c.state = 2;
                    c.alts.clear();
                    c.racing.clear();
                    c.attempt_started = None;
                    st.rewatch(fd, i, libc::EPOLLIN as u32);
                    let msg = connected_frame(i as u16, asked_as, st.conns[i].flags);
                    let lane = st.conns[i].lane as usize;
                    let item = st.item(i);
                    tell(st, lane, &msg, item);
                    send_peer(st, lane, i, fd);
                    send_credit(st, i);
                    had_work = true;
                } else if !dead.is_empty() {
                    // Drop the attempts that failed. The slot only falls to
                    // the ladder when nothing is left in flight.
                    for &fd in &dead {
                        libc::close(fd);
                    }
                    let alive: Vec<i32> =
                        fds.iter().copied().filter(|f| !dead.contains(f)).collect();
                    if alive.is_empty() {
                        let dial = {
                            let c = &mut st.conns[i];
                            Dial {
                                give_up_at: c.give_up_at.unwrap_or_else(std::time::Instant::now),
                                sock_type: c.conn_type,
                                alts: core::mem::take(&mut c.alts),
                                port: c.port,
                                asked_as,
                                owner: c.owner,
                                lane: c.lane,
                                flags: c.flags,
                                racing: Vec::new(),
                                item: c.item,
                            }
                        };
                        // Its attempts are all closed.
                        st.conns[i] = Conn::empty();
                        dial_failed(st, i, dial, last_err);
                    } else {
                        let c = &mut st.conns[i];
                        c.fd = alive[0];
                        c.racing = alive[1..].to_vec();
                    }
                    had_work = true;
                }
            }
            continue;
        }

        // BACKPRESSURE: ring writes are all-or-nothing, so read from the
        // socket only as many bytes as the lane's events can take right now
        // — leaving the rest in the socket so TCP windows the peer down.
        // Reading more and dropping the overflow would silently corrupt the
        // stream. Bound the recv to the data the writable space carries as
        // frames (`stream_data_fits`). The space is the connection's own
        // lane's, so a full lane windows down only its own sockets.
        // Queued control frames go first, since they take the same room.
        let lane = st.conns[i].lane as usize;
        let room = if st.flush_lane(lane) {
            st.room(lane)
        } else {
            0
        };
        // Sized so the frames always land whole: a tail left over would be
        // held in `recv_buf`, and while it is held no connection is read.
        let cap = st.recv_buf.len().min(stream_data_fits(room));
        if cap == 0 {
            // Destination full — don't read; let TCP backpressure the peer.
            // But this is work pending, not work finished: the room appears
            // on a ring the runtime drains, which rings this side only when
            // asked (`Poll::Holding`). Reporting idle would end the transfer
            // wherever the consumer first fell behind — the bytes already
            // sent arrive, and the rest never do. The socket leaves the
            // epoll set's reads until then, so the set still wakes the loop
            // for every other connection; one the set reports although
            // parked (a hangup) is left unread and armed.
            if st.conns[i].rx_parked {
                st.unread_ready = true;
            } else {
                st.park(i);
            }
            had_work = true;
            continue;
        }
        let n = libc::recv(
            st.conns[i].fd,
            st.recv_buf.as_mut_ptr() as *mut libc::c_void,
            cap,
            0,
        );
        if n > 0 {
            // CHUNK the read into ≤STREAM_CHUNK frames. The recv was
            // bounded by the room, so every chunk should fit; a short write
            // anyway leaves a tail to re-offer rather than bytes to drop.
            let total = n as usize;
            let off = forward_chunks(st, lane, i, 0, total);
            if off < total {
                st.hold_slot = i as i32;
                st.hold_lane = lane;
                st.hold_off = off;
                st.hold_len = total;
                // Every connection shares `recv_buf`, so no other one may be
                // read while a tail is held in it.
                st.unread_ready = true;
                return true;
            }
            had_work = true;
        } else if n == 0 {
            peer_finished(st, i);
            had_work = true;
        } else {
            // n < 0. EAGAIN / EWOULDBLOCK / EINTR is "no data right
            // now"; everything else (ECONNRESET, EPIPE, EBADF, …) is a
            // dead socket: hold the id and emit MSG_CLOSED
            // (`CLOSED_GONE`). Without this, an RST'd connection
            // (browser tab closed, force-close, route flap) leaks its
            // slot forever and the 24-slot table eventually fills up,
            // after which all new accepts queue and the server appears
            // to "fall over after one connection".
            let err = fluxor_host_lane::answer::last_host_errno();
            if err != libc::EAGAIN && err != libc::EWOULDBLOCK && err != libc::EINTR {
                stream_gone(st, i);
                had_work = true;
            }
        }
    }
    had_work
}

/// Leading payload bytes kept from an oversized command: a connection id or
/// an endpoint id.
const OVERSIZED_HEAD: usize = 2;

/// Answer a command frame larger than `CMD_MAX` with `MESSAGE_TOO_LONG`,
/// in the shape its requester waits on: a dial's `MSG_ERROR` on its dial
/// (`CMD_CONNECT_TO`'s last bytes), a stream bind's `MSG_ERROR` and a
/// datagram bind's `DG_MSG_ERROR`, each on its tag, a
/// datagram send's or close's `DG_MSG_ERROR` on its endpoint, and a stream
/// command's `MSG_ERROR` on its connection. An oversized `CMD_SEND` has lost
/// bytes from the middle of the stream, so the connection is closed after
/// the error (`MSG_CLOSED`): the peer must not read a stream with a hole in
/// it as whole. A connection or endpoint the lane may not act on is not
/// touched and its id is not echoed. An opcode with no requester shape is
/// logged. The command was `item`.
unsafe fn refuse_oversized(
    st: &mut Sockets,
    lane: usize,
    msg_type: u8,
    payload_len: usize,
    head: &[u8; OVERSIZED_HEAD],
    tail: [u8; np::DIAL_LEN],
    item: u64,
) {
    const MESSAGE_TOO_LONG: i32 = answer::MESSAGE_TOO_LONG;
    log::warn!(
        "[linux_net] lane {lane}: command 0x{msg_type:02x} of {payload_len} B is larger than \
         {CMD_MAX} B; refused MESSAGE_TOO_LONG"
    );
    match msg_type {
        CMD_CONNECT_TO => {
            let dial = np::ErrorOf::Dial(np::malformed_connect_to_dial(&tail));
            tell(
                st,
                lane,
                &error_frame(dial, MESSAGE_TOO_LONG),
                Item::gone(item),
            );
        }
        CMD_SEND | CMD_CLOSE => {
            let conn_id = u16::from_le_bytes([head[0], head[1]]);
            let idx = conn_id as usize;
            let live = st.conns.get(idx).is_some_and(|c| c.state != 0);
            if !live || !lane_may_touch(st, lane, idx) {
                return;
            }
            let error = error_frame(np::ErrorOf::Conn(conn_id), MESSAGE_TOO_LONG);
            send_msg(st, lane, &error);
            if msg_type == CMD_SEND && st.conns[idx].state == 2 {
                stream_gone(st, idx);
            }
        }
        CMD_BIND => {
            let tag = np::malformed_bind_tag(&tail);
            send_bind_refused(st, lane, MESSAGE_TOO_LONG, tag, item);
        }
        DG_CMD_BIND => {
            let tag = dgc::malformed_bind_tag(&tail);
            send_dg_bind_refused(st, lane, MESSAGE_TOO_LONG, tag, item);
        }
        DG_CMD_SEND_TO | DG_CMD_CLOSE => {
            let ep = head[0];
            let named = st
                .conns
                .get(ep as usize)
                .is_some_and(|c| c.state != 0 && c.conn_type == CONN_TYPE_UDP_BOUND)
                && lane_may_touch(st, lane, ep as usize);
            send_dg_ep_error(
                st,
                lane,
                if named { ep } else { dgc::NO_ENDPOINT },
                MESSAGE_TOO_LONG,
            );
        }
        _ => {}
    }
}

impl Sockets {
    /// One step: refresh what every destination can take (`view`), act on
    /// what the lanes hold, flush queued control frames and backlogs, and
    /// serve every ready socket. What it plans is handed on by
    /// [`Sockets::drain_out`].
    pub fn step(&mut self, view: &mut dyn FnMut(u8) -> View) -> Poll {
        for a in self.lanes.iter_mut().flatten() {
            a.out.view = view(a.key);
        }
        self.moved = false;
        self.unread_ready = false;
        // SAFETY: the engine's own descriptors and buffers, on the one
        // thread that steps it.
        let had_work = unsafe { step_inner(self) };
        self.holding = had_work && !self.moved && self.unread_ready;
        if self.moved {
            Poll::Busy
        } else if had_work {
            Poll::Holding
        } else {
            Poll::Idle
        }
    }
}

/// The step's body; `true` while there is work left (a held tail, a paused
/// lane, a backlog, a destination with no room).
///
/// # Safety
/// The engine's own state, on the one thread that steps it.
unsafe fn step_inner(st: &mut Sockets) -> bool {
    // SAFETY: the function's contract: the engine's own descriptors and
    // buffers, on the thread that steps it.
    unsafe {
        let mut had_work = false;

        // Retry any control frames a back-pressured consumer dropped earlier, so
        // terminal results (MSG_CONNECTED / CLOSED / ERROR) are never lost.
        if !st.flush_pending_ctrl() {
            had_work = true; // still draining — keep getting scheduled
        }

        if drain_resolved(st) {
            had_work = true;
        }
        // Drain per-connection write backlogs first. A lane with a
        // connection on a full backlog has its commands left on its ring,
        // the back-pressure point for `CMD_SEND`; the others go on.
        if drain_writes(st) {
            had_work = true;
        }

        // Lanes in attach order: the node graph's first, in wiring
        // order, then each workload's.
        for k in 0..st.order.len() {
            let lane = st.order[k];
            // A lane acts once the runtime has said what its owner may
            // claim.
            if st.inbox(lane).is_none() || st.lane_gate(lane).is_none() {
                continue;
            }
            if st.lanes[lane].as_ref().is_some_and(|a| a.held) {
                continue;
            }
            loop {
                // Every command may owe the lane a control frame; at
                // the queue's cap the rest wait on the lane's ring
                // until the consumer reads its events.
                if st.lane_paused(lane) {
                    had_work = true;
                    break;
                }
                let Some((rec, item)) = st.inbox_mut(lane).and_then(Inbox::pop) else {
                    break;
                };
                st.moved = true;
                if rec.len() < 3 {
                    log::warn!(
                        "[linux_net] lane {lane}: a {} B record has no frame header",
                        rec.len()
                    );
                    continue;
                }
                let msg_type = rec[0];
                let payload_len = (rec[1] as u16 | ((rec[2] as u16) << 8)) as usize;
                if payload_len != rec.len() - 3 {
                    log::warn!(
                        "[linux_net] lane {lane}: command 0x{msg_type:02x} states {payload_len} B \
                         in a {} B record",
                        rec.len()
                    );
                    continue;
                }
                if payload_len > st.cmd_buf.len() {
                    // Oversized command (past `accepts_record`): answer
                    // it with the bytes its requester is named by (a conn
                    // id or endpoint at the front, a dial or a bind's tag at
                    // the end).
                    let payload = &rec[3..];
                    let mut head = [0u8; OVERSIZED_HEAD];
                    head.copy_from_slice(&payload[..OVERSIZED_HEAD]);
                    let mut tail = [0u8; np::DIAL_LEN];
                    tail.copy_from_slice(&payload[payload_len - np::DIAL_LEN..]);
                    let item = item.unwrap_or_else(|| st.new_item());
                    refuse_oversized(st, lane, msg_type, payload_len, &head, tail, item);
                    had_work = true;
                    continue;
                }
                st.cmd_buf[..payload_len].copy_from_slice(&rec[3..]);

                match msg_type {
                    CMD_BIND => {
                        let item = item.unwrap_or_else(|| st.new_item());
                        match np::bind_parts(&st.cmd_buf[..payload_len]) {
                            Some(b) if flags_defined(b.flags) => cmd_bind(st, b, lane, item),
                            _ => {
                                log::warn!(
                                    "[linux_net] lane {lane}: malformed CMD_BIND \
                                     ({payload_len} B)"
                                );
                                let tag = np::malformed_bind_tag(&st.cmd_buf[..payload_len]);
                                send_bind_refused(st, lane, answer::INVALID, tag, item);
                            }
                        }
                        had_work = true;
                    }
                    CMD_CONNECT_TO => {
                        let item = item.unwrap_or_else(|| st.new_item());
                        // Decode against a copy so the record's borrowed name does
                        // not hold `cmd_buf` while the state is mutated.
                        let mut rec = [0u8; np::CONNECT_TO_MAX];
                        let n = payload_len.min(rec.len());
                        rec[..n].copy_from_slice(&st.cmd_buf[..n]);
                        match np::read_connect_to(&rec[..n]) {
                            Some(c) if n == payload_len && flags_defined(c.flags) => {
                                cmd_connect_to(st, c, lane, item);
                            }
                            _ => {
                                // Malformed or an undefined flag: INVALID goes to
                                // the dial the record's last bytes spell, as
                                // `read_connect_to` states.
                                let dial =
                                    np::malformed_connect_to_dial(&st.cmd_buf[..payload_len]);
                                log::warn!(
                                    "[linux_net] malformed CMD_CONNECT_TO ({payload_len} B)"
                                );
                                let msg = error_frame(np::ErrorOf::Dial(dial), answer::INVALID);
                                tell(st, lane, &msg, Item::gone(item));
                            }
                        }
                        had_work = true;
                    }
                    CMD_SEND if payload_len > np::DATA_HEAD => {
                        let conn_id = u16::from_le_bytes([st.cmd_buf[0], st.cmd_buf[1]]);
                        if !lane_may_touch(st, lane, conn_id as usize) {
                            log::warn!(
                                "[linux_net] lane {lane} CMD_SEND on conn {conn_id} refused: \
                                 opened by lane {}",
                                st.conns[conn_id as usize].lane
                            );
                            had_work = true;
                            continue;
                        }
                        let data_len = payload_len - 2;
                        let data_slice =
                            core::slice::from_raw_parts(st.cmd_buf.as_ptr().add(2), data_len);
                        cmd_send(st, conn_id, data_slice);
                        had_work = true;
                        // This connection's backlog can take no further
                        // frame: its lane waits until it drains, as the
                        // pass above would have it.
                        if let Some(c) = st.conns.get(conn_id as usize) {
                            let pending = (c.write_len - c.write_offset) as usize;
                            if backlog_full(st.write_buf_max, pending) {
                                st.hold_lane_commands(lane);
                                break;
                            }
                        }
                    }
                    CMD_CLOSE => {
                        let Some((conn_id, abort)) = np::close_parts(&st.cmd_buf[..payload_len])
                        else {
                            log::warn!(
                                "[linux_net] lane {lane}: malformed CMD_CLOSE ({payload_len} B)"
                            );
                            had_work = true;
                            continue;
                        };
                        if !lane_may_touch(st, lane, conn_id as usize) {
                            log::warn!(
                                "[linux_net] lane {lane} CMD_CLOSE on conn {conn_id} refused: \
                                 opened by lane {}",
                                st.conns[conn_id as usize].lane
                            );
                            had_work = true;
                            continue;
                        }
                        cmd_close(st, conn_id, abort);
                        had_work = true;
                    }
                    DG_CMD_BIND => {
                        let item = item.unwrap_or_else(|| st.new_item());
                        match dgc::bind_parts(&st.cmd_buf[..payload_len]) {
                            Some((port, _flags, tag)) => dg_cmd_bind(st, port, tag, lane, item),
                            None => send_dg_bind_refused(
                                st,
                                lane,
                                answer::INVALID,
                                dgc::malformed_bind_tag(&st.cmd_buf[..payload_len]),
                                item,
                            ),
                        }
                        had_work = true;
                    }
                    DG_CMD_SEND_TO if payload_len >= 2 => {
                        // Datagram contract:
                        //   [ep_id:1][af:1=4][addr:4 BE][port:2 LE][data...]
                        //   [ep_id:1][af:1=1][len:1][name…][port:2 LE][data...]
                        let dest_off = 1;
                        let ep = st.cmd_buf[0] as i16;
                        if !dg_endpoint_admits(st, lane, ep) {
                            had_work = true;
                            continue;
                        }
                        let af = if dest_off < payload_len {
                            st.cmd_buf[dest_off]
                        } else {
                            0
                        };
                        let ap = dest_off + 1;
                        let (ip, port_at) = match af {
                            DG_AF_INET if payload_len >= ap + 6 => (
                                [
                                    st.cmd_buf[ap],
                                    st.cmd_buf[ap + 1],
                                    st.cmd_buf[ap + 2],
                                    st.cmd_buf[ap + 3],
                                ],
                                ap + 4,
                            ),
                            DG_AF_NAME if payload_len > ap => {
                                let len = st.cmd_buf[ap] as usize;
                                let name_end = ap + 1 + len;
                                if len == 0 || payload_len < name_end + 2 {
                                    had_work = true;
                                    continue;
                                }
                                let name = &st.cmd_buf[ap + 1..name_end];
                                match st.dns_cache_get(name).and_then(|addrs| {
                                    addrs.into_iter().find_map(|a| match a {
                                        Resolved::V4(v4) => Some(v4),
                                        Resolved::V6(_) => None,
                                    })
                                }) {
                                    Some(a) => (a, name_end),
                                    _ => {
                                        // Not in hand: start the lookup and drop this
                                        // datagram; the sender's retransmit finds the
                                        // answer in the cache.
                                        let name = name.to_vec();
                                        let _ = st.resolve_async(&name, None, true);
                                        had_work = true;
                                        continue;
                                    }
                                }
                            }
                            _ => {
                                send_dg_error(st, lane, answer::WRONG_MODE);
                                had_work = true;
                                continue;
                            }
                        };
                        let port =
                            u16::from_le_bytes([st.cmd_buf[port_at], st.cmd_buf[port_at + 1]]);
                        let data_off = port_at + 2;
                        let data_len = payload_len - data_off;
                        let data = core::slice::from_raw_parts(
                            st.cmd_buf.as_ptr().add(data_off),
                            data_len,
                        );
                        dg_cmd_send_to(st, ep, ip, port, data);
                        had_work = true;
                    }
                    DG_CMD_CLOSE if payload_len == dgc::CLOSE_LEN => {
                        let ep = st.cmd_buf[0];
                        // A datagram close ends no stream, whoever's: only
                        // an endpoint, and another lane's is answered
                        // `DENIED`, as a send on it is.
                        let stream = st
                            .conns
                            .get(usize::from(ep))
                            .is_some_and(|c| c.state != 0 && c.conn_type != CONN_TYPE_UDP_BOUND);
                        if stream {
                            log::warn!(
                                "[linux_net] lane {lane} DG_CMD_CLOSE on slot {ep} refused: it \
                                 holds a stream"
                            );
                        } else {
                            dg_cmd_close(st, lane, ep);
                        }
                        had_work = true;
                    }
                    _ => {
                        log::warn!("[linux_net] unknown cmd 0x{msg_type:02x} pl={payload_len}");
                    }
                }
            }
        }

        sweep_held_slots(st);
        report_limits(st);
        st.resume_parked();
        st.poll_ready();
        if poll_accept(st) {
            had_work = true;
        }
        if poll_recv(st) {
            had_work = true;
        }
        // After the sockets that did answer, so one that connects in the step
        // its dial runs out is connected.
        if sweep_dials(st) {
            had_work = true;
        }
        if dg_poll_recv(st) {
            had_work = true;
        }

        had_work
    }
}
