//! The host lane: how a runtime and a host-provider process move records and
//! calls between them.
//!
//! A host provider stands behind ports or contracts the runtime would
//! otherwise serve itself (`host_provider` is the record that names it). It
//! consumes and produces exactly the records of those ports, framed as their
//! content types frame them, and answers exactly the ops of those contracts;
//! the lane adds no ABI of its own. What it adds is control: the messages
//! below, among them the provider's telemetry readings (`METRICS`), which
//! the runtime emits as the instance's own. This module is the lane's contract: what
//! every host implements, whatever its operating system gives it to do so. A
//! host's *binding* chooses the mechanisms; the terms below are what each
//! binding must provide.
//!
//! # Terms
//!
//! - **Lane.** One provider process and what joins it to the runtime: one
//!   control channel and the rings of its channel table. The lane is open
//!   from the provider's `HELLO` until either side ends it.
//! - **Control channel.** A duplex channel that preserves message
//!   boundaries: each message arrives whole, as sent, in order, up to
//!   [`PACKET_MAX`] bytes, and may carry handles. The provider inherits its
//!   end when it starts; how it finds it is the binding's. The lane is
//!   *closed* when the channel reaches its end or the provider exits,
//!   whichever the binding observes first, from either side.
//! - **Ring.** One single-producer single-consumer region of shared memory
//!   per channel direction, laid out as [`ring`] states. Records are copied
//!   in by one side and out by the other, never shared in place. Each side
//!   treats the region as hostile: the peer's index must be monotonic and
//!   within capacity, a record's length is read once, and its bytes are
//!   copied out before anything parses them.
//! - **Doorbell.** A `RING` (port channel) or `LANE_RING` (dynamic lane)
//!   message, sent by the side that committed a record when the ring's
//!   consumer had marked itself waiting (the ring's `waiting` word). A side
//!   that is not waiting polls; a doorbell is a wake, never the data.
//! - **Open set.** What a dynamic lane's provider has open for the lane's
//!   consumer, item by item, as the notes on the lane's UP ring tell the
//!   runtime ([`note`]). It outlives the provider: when one ends unasked the
//!   runtime tells the consumer what ended with it and hands the rest to the
//!   next.
//! - **Handle passing.** `ACCEPT` and `LANE` carry handles beside their
//!   bytes, in the order and number [`handles`] states, and `RESUME` one for
//!   each item it marks; a message with any other count is a protocol error.
//!   `KEEP` carries one, or none when the runtime's host would not give it
//!   another: its item then has none. A handle names an object of the host
//!   (a ring's region, a service's socket); what it is is the binding's, and
//!   a copy of it is the same object.
//! - **Sealing.** A property of every ring the runtime hands over: before
//!   the peer can map it its size is fixed for good, and the receiving side
//!   verifies that (and the header against the channel it was offered for)
//!   before it maps it, refusing the ring otherwise. A host whose regions
//!   cannot be fixed this way must give the same guarantee another way.
//! - **Spawner.** Every provider is started by the host's [`spawner`],
//!   never by the runtime: the runtime asks for a provider by its record
//!   reference and hands over the provider's end of the lane's control
//!   channel, and the spawner starts it from a record of its own.
//! - **Execution.** The spawner runs exactly the bytes it hashed: the
//!   provider binary whose SHA-256 is the record's pin, with no window in
//!   which the file it hashed may be replaced before it runs.
//! - **Lifetime.** A provider ends with its runtime: when the runtime (and
//!   so its spawner's session) is gone the provider exits, without being
//!   told. The runtime ends a provider by `STOP`, then [`STOP_GRACE_MS`]
//!   for it to exit, then by force (the spawner's `SIGNAL`).
//! - **Privilege.** A provider runs with nothing beyond an ordinary
//!   process of its host except the named
//!   [`privilege`](crate::host_provider::privilege)s its implementation
//!   record grants it (`host_provider`, from the manifest's
//!   `[host_provider] privileges`), under an identity the spawner's policy
//!   names, never the host's most privileged one, and nothing it starts
//!   gains more. A privilege it needs and was not granted makes it say
//!   `UNABLE` in place of `HELLO`.
//! - **Clock.** Times a provider states are microseconds of the runtime's
//!   monotonic clock from the origin the runtime tells it
//!   (`clock_origin_us`, `provider_args::RESERVED`).
//!
//! # Messages
//!
//! Every message is one control-channel message, its first byte the kind.
//! Every integer is little-endian.
//!
//! | kind | body | from | meaning |
//! |---|---|---|---|
//! | `HELLO` | `"FXLN"[digest:32][incarnation:16][wants:u8][n:u8][contract:u16 × n][m:u8][entry × m]` | provider, first | the lane protocol it speaks ([`PROTOCOL_DIGEST`]), this start's incarnation, what it takes beyond calls ([`wants`]), the contracts it serves and its whole channel table |
//! | `UNABLE` | `[reason: UTF-8]` | provider, in place of `HELLO` | it cannot serve as started (a privilege it needs is missing); the runtime closes the lane and states the reason |
//! | `ACCEPT` | `[n:u8][(entry:u8, dir:u8) × n][lanes:u16]` + `n` handles | runtime | the table matched; one ring per `(entry, dir)`, in that order; the most dynamic lanes it will add |
//! | `READY` | — | provider, once, after `ACCEPT` | the records stating how things stand as it starts (a surface's traits, a sink's format) are committed to its rings; the runtime waits for it as long as it waits for `HELLO`, and moves those records onto their ports before the graph's first step |
//! | `REFUSE` | `[reason:u8]` | runtime | the table or digest differs ([`refuse`]); the runtime closes the lane |
//! | `RING` | `[entry:u8][dir:u8]` | either | a doorbell on a port channel's ring |
//! | `STOP` | — | runtime | finish and exit |
//! | `RELEASED` | `[slot:u16][generation:u32]` | runtime | that caller is gone: free what it holds |
//! | `OWNER_EVENT` | `[slot:u16][generation:u32][event:u8][rc:i32]` | provider | the owner a call admitted for it ([`call`]'s `admitted`) is now realised (`READY`) or could not be (`FAILED`, `rc` the reason) ([`owner_event`]); the runtime commits the owner or releases it through the normal path |
//! | `LANE` | `[op:u8][key:u8][owner slot:u16][owner generation:u32][max_record:u32]` + 2 handles on `ADD` | runtime | a dynamic lane added (its DOWN ring, then its UP ring), removed, or draining ([`lane`]) |
//! | `LANE_RING` | `[key:u8][dir:u8]` | either | a doorbell on a dynamic lane's ring |
//! | `KEEP` | `[key:u8][item:u64]` + 1 handle | provider | hold this for that item of the lane's open set; sent before the note that states the item is committed ([`note`]) |
//! | `LETGO` | `[key:u8][item:u64]` | provider | the item's thing is closed: close the handle held for it. Sent for everything kept, however it came to be closed |
//! | `RESUME` | `[key:u8][n:u8][(item:u64, held:u8, kept_len:u8, kept) × n]` + a handle for each item with `held` 1 | runtime, after the lane's `LANE` `ADD` | items an earlier provider left open on the lane, for this one to take up under the same numbers |
//! | `RESUMED` | — | runtime, once, after the last `RESUME`; then provider, once | every item left open has been handed on, on every lane; the provider answers with the same message once it has taken them up. Sent only when something was, and an answer not asked for is a protocol error |
//! | `GATE` | `[on:u8][index:u8][owner slot:u16][owner generation:u32][flags:u8][grants]` | runtime | what the owner whose commands arrive on a port's records (`on` = [`gate::PORT`], `index` its entry) or on a dynamic lane (`on` = [`gate::LANE`], `index` its key) may claim now |
//! | `OWNER_RELEASED` | `[slot:u16][generation:u32]` | runtime, then provider | that owner is freed: let go of everything held for it; the provider answers with the same message once it has |
//! | `END` | `[entry:u8][dir:u8][how:u8]` | either, to or from a provider that takes ends ([`wants::ENDS`]) | no more records on that ring: sent after its last record, so the ring's reader has the end once it has seen `END` and then found the ring empty; `how` ([`end`]) says whether the stream is whole or was cut short (its producer set `SET_ERR`, or failed) |
//! | `SETTLE` | — | provider that takes ends | end each of its inputs as soon as the runtime's side of it is empty, without waiting for its producers |
//! | `EXIT` | `[status:i32]` | provider that takes ends | the run is over with `status`; the runtime accepts it from the run's terminal alone |
//! | `METRICS` | — | runtime, to a provider that reports metrics ([`wants::METRICS`]) | report your readings now; sent only while something collects telemetry, at most one unanswered |
//! | `METRICS` | `[n:u8][(id:u16, kind:u8, value:u64) × n]` | that provider, once per ask | its scalar readings ([`metrics`]): instrument id, `METRIC_*` kind and value, each emitted by the runtime as a metric record of the instance the provider serves; one not asked for is a protocol error |
//!
//! A table entry is `[ct_len:u8][content_type][framing:u8][len_off:u8]
//! [len_width:u8][len_add:u32][max_record:u32][dirs:u8]` (`channel_table`).
//! A served contract's calls cross on a channel of their own, framed as
//! [`call`] states: the caller the kernel names and the op's `data` span,
//! answered resumably.
//!
//! # Versions
//!
//! [`PROTOCOL_DIGEST`] names this protocol: a hash of the sources that state
//! it (this module, the channel-table codec its `HELLO` carries and the
//! provider's argument words), generated by `fluxor abi-regen`. A provider
//! is refused at `HELLO` when it speaks another protocol. What the records
//! and calls it carries mean is the ABI's, and a provider built against
//! another ABI surface is refused where its binary is pinned, never here.
//! A change of meaning with no change of source moves neither: a provider
//! ships with the runtime it was built beside.

pub mod call;
pub mod link;
pub mod note;
mod protocol_digest;
pub mod spawner;

pub use protocol_digest::PROTOCOL_DIGEST;

#[cfg(feature = "alloc")]
use crate::channel_table::{Entry, CT_NAME_MAX};
#[cfg(feature = "alloc")]
use alloc::vec::Vec;

pub const HELLO: u8 = 1;
pub const ACCEPT: u8 = 2;
pub const REFUSE: u8 = 3;
pub const RING: u8 = 4;
pub const STOP: u8 = 5;
pub const RELEASED: u8 = 6;
pub const UNABLE: u8 = 7;
pub const OWNER_EVENT: u8 = 8;
pub const LANE: u8 = 10;
pub const LANE_RING: u8 = 11;
pub const GATE: u8 = 12;
pub const OWNER_RELEASED: u8 = 13;
pub const END: u8 = 14;
pub const SETTLE: u8 = 15;
pub const EXIT: u8 = 16;
pub const READY: u8 = 17;
pub const METRICS: u8 = 18;
pub const KEEP: u8 = 19;
pub const LETGO: u8 = 20;
pub const RESUME: u8 = 21;
pub const RESUMED: u8 = 22;

/// `HELLO`'s magic.
pub const HELLO_MAGIC: [u8; 4] = *b"FXLN";

/// Largest control message. A binding's control channel carries messages
/// of this size whole.
pub const PACKET_MAX: usize = 4096;

/// How long the runtime waits, after `STOP`, for a provider to exit before
/// it ends it by force.
pub const STOP_GRACE_MS: u64 = 500;

/// How many handles each message carries.
pub mod handles {
    /// The most one message carries: an `ACCEPT` of a whole table, a
    /// `RESUME` of as many services.
    pub const MAX: usize = 64;
    /// A `LANE` `ADD`: the DOWN ring, then the UP ring.
    pub const LANE_ADD: usize = 2;
}

/// How a stream ended, as `END`'s `how` byte.
pub mod end {
    /// Every record its producer wrote.
    pub const WHOLE: u8 = 0;
    /// Short of its whole: what arrived is not the stream, and a reader
    /// that keeps it keeps a fault.
    pub const CUT: u8 = 1;
    /// Bytes of an `END` message.
    pub const LEN: usize = 4;
}

/// What a provider takes beyond calls and port records, as `HELLO`'s
/// `wants` bits.
pub mod wants {
    /// Dynamic lanes (`LANE`).
    pub const LANES: u8 = 1 << 0;
    /// Ends of rings and the run's exit (`END`, `SETTLE`, `EXIT`).
    pub const ENDS: u8 = 1 << 2;
    /// Telemetry readings, asked for and answered (`METRICS`).
    pub const METRICS: u8 = 1 << 3;
}

/// A provider's `METRICS` answer: `[METRICS][n:u8]` and `n` readings of
/// [`metrics::READING`] bytes, `(id:u16, kind:u8, value:u64)`.
pub mod metrics {
    use super::METRICS;

    /// Bytes of one reading.
    pub const READING: usize = 11;
    /// Most readings one answer carries.
    pub const MAX: usize = 64;
    /// Bytes of an answer of `MAX` readings.
    pub const ANSWER_MAX: usize = 2 + MAX * READING;

    /// One reading: an instrument's id, its `METRIC_*` kind, its value.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Reading {
        pub id: u16,
        pub kind: u8,
        pub value: u64,
    }

    /// The asking message.
    pub const ASK: [u8; 1] = [METRICS];

    /// Write the answer carrying `readings` to `out`; its length, or
    /// `None` when there are more than [`MAX`] or `out` is short.
    pub fn encode(readings: &[Reading], out: &mut [u8]) -> Option<usize> {
        let n = readings.len();
        let len = 2 + n * READING;
        if n > MAX || out.len() < len {
            return None;
        }
        *out.get_mut(0)? = METRICS;
        *out.get_mut(1)? = n as u8;
        let mut at = 2;
        for r in readings {
            let bytes =
                r.id.to_le_bytes()
                    .into_iter()
                    .chain([r.kind])
                    .chain(r.value.to_le_bytes());
            for (k, b) in bytes.enumerate() {
                *out.get_mut(at + k)? = b;
            }
            at += READING;
        }
        Some(len)
    }

    /// The readings of answer `p`, or `None` when `p` is not one whole
    /// answer.
    pub fn parse(p: &[u8]) -> Option<Readings<'_>> {
        let (&kind, rest) = p.split_first()?;
        let (&n, body) = rest.split_first()?;
        let n = usize::from(n);
        if kind != METRICS || n > MAX || body.len() != n * READING {
            return None;
        }
        Some(Readings { body })
    }

    /// The readings of one answer, in order.
    #[derive(Clone, Debug)]
    pub struct Readings<'a> {
        body: &'a [u8],
    }

    impl Iterator for Readings<'_> {
        type Item = Reading;

        fn next(&mut self) -> Option<Reading> {
            let r = self.body.get(..READING)?;
            self.body = self.body.get(READING..).unwrap_or(&[]);
            let mut value = [0u8; 8];
            for (k, b) in value.iter_mut().enumerate() {
                *b = *r.get(3 + k)?;
            }
            Some(Reading {
                id: u16::from_le_bytes([*r.first()?, *r.get(1)?]),
                kind: *r.get(2)?,
                value: u64::from_le_bytes(value),
            })
        }
    }
}

/// `LANE` ops.
pub mod lane {
    /// A lane attached: two rings follow.
    pub const ADD: u8 = 1;
    /// The lane is gone; its rings are unmapped.
    pub const DEL: u8 = 2;
    /// The lane's owner is draining: admit nothing new on it.
    pub const DRAIN: u8 = 3;
}

/// Which way a ring carries records.
pub mod dir {
    /// Runtime to provider.
    pub const DOWN: u8 = 1;
    /// Provider to runtime.
    pub const UP: u8 = 2;
    /// A port channel: one ring each way.
    pub const BOTH: u8 = DOWN | UP;
}

/// `REFUSE` reasons.
pub mod refuse {
    /// The provider speaks another lane protocol.
    pub const DIGEST: u8 = 1;
    /// The served contracts differ.
    pub const CONTRACTS: u8 = 2;
    /// The channel tables differ.
    pub const TABLE: u8 = 3;
    /// A message the protocol does not allow at that point.
    pub const PROTOCOL: u8 = 4;
    /// The instance adds dynamic lanes and the provider takes none.
    pub const LANES: u8 = 5;
}

/// One direction of one channel: the ring's layout in its shared region.
///
/// ```text
/// [0..4)   "FXLN"
/// [4..8)   capacity: u32   — bytes of data area, a multiple of 4
/// [8..12)  max_record: u32 — the channel's largest record
/// [16..24) producer index: u64, atomic (bytes ever committed)
/// [24..32) consumer index: u64, atomic (bytes ever released)
/// [32..36) waiting: u32, atomic — the consumer is asleep on the doorbell
/// [36..40) room: u32, atomic    — the producer, refused for want of room,
///                                 is asleep until the consumer releases a
///                                 record; the consumer then rings once
/// [40..48) read: u64, atomic    — on a dynamic lane's UP ring, one more
///                                 than the position the lane's own consumer
///                                 has read up to; 0 until that is known
/// [48..56) behind: u64, atomic  — the DOWN ring position by which every
///                                 command that consumer had written by then
///                                 is on that ring
/// [56..60) asked: u32, atomic   — the producer waits on `read`: the
///                                 consumer's side keeps it up to date only
///                                 while this is set
/// [64..)   data area
/// ```
///
/// A record is `[len:u32][bytes]` padded to 4 and never split: when it would
/// straddle the end of the data area, a pad marker (`len = PAD`) fills the
/// rest and the record starts at 0. A record that does not fit whole is
/// refused whole; the overload policy above the ring decides whether to drop
/// it or hold it. On a dynamic lane's UP ring a length with [`NOTE`] set is a
/// note's ([`note`](super::note)), its bytes the length without the mark; on
/// any other ring it is a length no record has. The ring's maker chooses its
/// capacity by [`capacity_with`]
/// and states it in the header; the receiver admits it only when
/// [`capacity_ok`] holds, so a record always fits once the ring drains.
/// Commit is the release store of
/// the producer index alone: a producer that dies mid-write leaves nothing
/// visible. The region is [`HEADER`] plus the capacity bytes, and its size is
/// sealed.
pub mod ring {
    /// The header's leading bytes.
    pub const MAGIC: [u8; 4] = *b"FXLN";
    /// Bytes before the data area.
    pub const HEADER: usize = 64;
    /// The length of a pad marker.
    pub const PAD: u32 = u32::MAX;
    /// Set in the length of a note.
    pub const NOTE: u32 = 1 << 31;

    /// Where each header field sits.
    pub const OFF_CAP: usize = 4;
    pub const OFF_MAX: usize = 8;
    pub const OFF_PROD: usize = 16;
    pub const OFF_CONS: usize = 24;
    pub const OFF_WAIT: usize = 32;
    pub const OFF_ROOM: usize = 36;
    pub const OFF_READ: usize = 40;
    pub const OFF_BEHIND: usize = 48;
    pub const OFF_ASKED: usize = 56;

    /// What a record of `len` bytes takes of the ring: its length word and
    /// its bytes, padded to 4.
    pub const fn footprint(len: usize) -> usize {
        4 + ((len + 3) & !3)
    }

    /// The least data area a channel of `max_record` gets: room for two
    /// records at the maximum, so one always fits once the ring has drained.
    pub const fn capacity_for(max_record: u32) -> usize {
        let two = 2 * footprint(max_record as usize);
        if two < 256 {
            256
        } else {
            two
        }
    }

    /// The most data area a ring takes beyond [`capacity_for`]: what one
    /// direction of a lane holds in flight at most.
    pub const CAPACITY_MAX: usize = 16 << 20;

    /// The data area of a ring for a channel of `max_record` that should
    /// hold `want` bytes (the graph edge's buffer behind it): `want` rounded
    /// up to 4, at least [`capacity_for`] and at most [`CAPACITY_MAX`]
    /// unless that least is more. The side that makes a ring chooses its
    /// capacity, stated in its header, so a bulk stream crosses an edge's
    /// worth per exchange.
    pub const fn capacity_with(max_record: u32, want: usize) -> usize {
        let least = capacity_for(max_record);
        let want = if want > CAPACITY_MAX {
            CAPACITY_MAX
        } else {
            (want + 3) & !3
        };
        if want > least {
            want
        } else {
            least
        }
    }

    /// The data area of a dynamic lane's UP ring for records of up to
    /// `max_record` bytes: what its events need, an event's note beside them,
    /// and the room its notes alone may take ([`note::ROOM`]).
    ///
    /// [`note::ROOM`]: super::note::ROOM
    pub const fn capacity_noted(max_record: u32) -> usize {
        capacity_with(
            max_record,
            capacity_for(max_record) + footprint(super::note::MAX) + super::note::ROOM,
        )
    }

    /// Whether `cap` is a data area a ring for a channel of `max_record`
    /// may have: a multiple of 4, at least [`capacity_for`], and no more
    /// than [`capacity_with`] gives.
    pub const fn capacity_ok(max_record: u32, cap: usize) -> bool {
        cap.is_multiple_of(4)
            && cap >= capacity_for(max_record)
            && cap <= capacity_with(max_record, CAPACITY_MAX)
    }
}

/// `OWNER_EVENT` events.
pub mod owner_event {
    /// The owner's workload is realised: the runtime commits the owner.
    pub const READY: u8 = 1;
    /// It could not be: the runtime releases the owner, and `rc` (a
    /// negative answer) is why.
    pub const FAILED: u8 = 2;
}

/// An `OWNER_EVENT` message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnerEvent {
    pub slot: u16,
    pub generation: u32,
    pub event: u8,
    pub rc: i32,
}

impl OwnerEvent {
    /// Bytes of an `OWNER_EVENT` message.
    pub const LEN: usize = 1 + 2 + 4 + 1 + 4;

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut p = [0u8; Self::LEN];
        p[0] = OWNER_EVENT;
        p[1..3].copy_from_slice(&self.slot.to_le_bytes());
        p[3..7].copy_from_slice(&self.generation.to_le_bytes());
        p[7] = self.event;
        p[8..12].copy_from_slice(&self.rc.to_le_bytes());
        p
    }

    /// The event in `p`: `None` for another length or kind, an unknown
    /// event, a `READY` with a code or a `FAILED` without a negative one.
    pub fn parse(p: &[u8]) -> Option<OwnerEvent> {
        if p.len() != Self::LEN || p[0] != OWNER_EVENT {
            return None;
        }
        let rc = i32::from_le_bytes([p[8], p[9], p[10], p[11]]);
        let ok = match p[7] {
            owner_event::READY => rc == 0,
            owner_event::FAILED => rc < 0,
            _ => false,
        };
        ok.then(|| OwnerEvent {
            slot: u16::from_le_bytes([p[1], p[2]]),
            generation: u32::from_le_bytes([p[3], p[4], p[5], p[6]]),
            event: p[7],
            rc,
        })
    }
}

/// A `LANE` message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LaneMsg {
    pub op: u8,
    pub key: u8,
    pub owner_slot: u16,
    pub owner_generation: u32,
    pub max_record: u32,
}

impl LaneMsg {
    /// Bytes of a `LANE` message.
    pub const LEN: usize = 1 + 1 + 1 + 2 + 4 + 4;

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut p = [0u8; Self::LEN];
        p[0] = LANE;
        p[1] = self.op;
        p[2] = self.key;
        p[3..5].copy_from_slice(&self.owner_slot.to_le_bytes());
        p[5..9].copy_from_slice(&self.owner_generation.to_le_bytes());
        p[9..13].copy_from_slice(&self.max_record.to_le_bytes());
        p
    }

    pub fn parse(p: &[u8]) -> Option<LaneMsg> {
        if p.len() != Self::LEN || p[0] != LANE {
            return None;
        }
        Some(LaneMsg {
            op: p[1],
            key: p[2],
            owner_slot: u16::from_le_bytes([p[3], p[4]]),
            owner_generation: u32::from_le_bytes([p[5], p[6], p[7], p[8]]),
            max_record: u32::from_le_bytes([p[9], p[10], p[11], p[12]]),
        })
    }
}

/// A `KEEP` or `LETGO` message: which item of which lane.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ItemMsg {
    pub key: u8,
    pub item: u64,
}

impl ItemMsg {
    /// Bytes of a `KEEP` or `LETGO` message.
    pub const LEN: usize = 1 + 1 + 8;

    /// The message of `kind`.
    pub fn encode(&self, kind: u8) -> [u8; Self::LEN] {
        let mut p = [0u8; Self::LEN];
        p[0] = kind;
        p[1] = self.key;
        p[2..].copy_from_slice(&self.item.to_le_bytes());
        p
    }

    /// The message in `p`, of `kind`.
    pub fn parse(kind: u8, p: &[u8]) -> Option<ItemMsg> {
        let (&[k, key], item) = p.split_first_chunk::<2>()?;
        (k == kind).then_some(ItemMsg {
            key,
            item: u64::from_le_bytes(item.try_into().ok()?),
        })
    }
}

/// An item a `RESUME` hands on.
#[cfg(feature = "alloc")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resumed {
    pub item: u64,
    /// The item's handle travels with the message.
    pub held: bool,
    /// What the provider that opened it kept, 1 to [`note::KEPT_MAX`] bytes.
    pub kept: Vec<u8>,
}

/// A `RESUME` message: items an earlier provider left open on lane `key`.
#[cfg(feature = "alloc")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resume {
    pub key: u8,
    pub items: Vec<Resumed>,
}

#[cfg(feature = "alloc")]
impl Resume {
    /// The most items one message carries, whatever they keep.
    pub const ITEMS_MAX: usize = 96;
    /// Bytes of one item before what it keeps.
    const ITEM_HEAD: usize = 8 + 1 + 1;

    /// The message, or `None` when it carries nothing, or more items, handles
    /// or kept bytes than it may.
    pub fn encode(&self) -> Option<Vec<u8>> {
        let held = self.items.iter().filter(|i| i.held).count();
        if self.items.is_empty() || self.items.len() > Self::ITEMS_MAX || held > handles::MAX {
            return None;
        }
        let mut p = Vec::with_capacity(PACKET_MAX);
        p.extend_from_slice(&[RESUME, self.key, self.items.len() as u8]);
        for i in &self.items {
            if i.kept.is_empty() || i.kept.len() > note::KEPT_MAX {
                return None;
            }
            p.extend_from_slice(&i.item.to_le_bytes());
            p.extend_from_slice(&[u8::from(i.held), i.kept.len() as u8]);
            p.extend_from_slice(&i.kept);
        }
        Some(p)
    }

    /// The message in `p`; the handles it travels with are its items' that
    /// are [`held`](Resumed::held), in order.
    pub fn parse(p: &[u8]) -> Option<Resume> {
        let mut r = Reader(p);
        if r.u8()? != RESUME {
            return None;
        }
        let key = r.u8()?;
        let n = usize::from(r.u8()?);
        if n == 0 || n > Self::ITEMS_MAX {
            return None;
        }
        let mut items = Vec::with_capacity(n);
        for _ in 0..n {
            let item = r.u64()?;
            let held = match r.u8()? {
                0 => false,
                1 => true,
                _ => return None,
            };
            let len = usize::from(r.u8()?);
            if len == 0 || len > note::KEPT_MAX {
                return None;
            }
            let kept = r.take(len)?.to_vec();
            items.push(Resumed { item, held, kept });
        }
        r.0.is_empty().then_some(Resume { key, items })
    }
}

#[cfg(feature = "alloc")]
const _: () = assert!(
    3 + Resume::ITEMS_MAX * (Resume::ITEM_HEAD + note::KEPT_MAX) <= PACKET_MAX,
    "a whole RESUME fits one message"
);

/// `GATE`: what an owner may claim through the records of one port or one
/// dynamic lane.
pub mod gate {
    /// `on`: a port pair, `index` its table entry.
    pub const PORT: u8 = 0;
    /// `on`: a dynamic lane, `index` its key.
    pub const LANE: u8 = 1;
    /// `flags`: the owner admits new work (it is not draining, paused or
    /// gone).
    pub const OPEN: u8 = 1 << 0;
    /// Every `flags` bit defined; a message with another is refused.
    pub const FLAGS_KNOWN: u8 = OPEN;
}

/// A `GATE` message.
#[cfg(feature = "alloc")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Gate {
    pub on: u8,
    pub index: u8,
    pub owner_slot: u16,
    pub owner_generation: u32,
    pub flags: u8,
    /// The owner's whole grant set (`[kind:u16][len:u16][bytes]` each), as
    /// the kernel's `OWNER_GRANTS` answers it: empty for an owner granted
    /// nothing.
    pub grants: Vec<u8>,
}

#[cfg(feature = "alloc")]
impl Gate {
    /// Bytes before the grants.
    pub const HEAD: usize = 1 + 1 + 1 + 2 + 4 + 1;
    /// The most grant bytes one message carries.
    pub const GRANTS_MAX: usize = PACKET_MAX - Self::HEAD;

    /// The message, or `None` when the grants do not fit one.
    pub fn encode(&self) -> Option<Vec<u8>> {
        if self.grants.len() > Self::GRANTS_MAX {
            return None;
        }
        let mut p = Vec::with_capacity(Self::HEAD + self.grants.len());
        p.push(GATE);
        p.push(self.on);
        p.push(self.index);
        p.extend_from_slice(&self.owner_slot.to_le_bytes());
        p.extend_from_slice(&self.owner_generation.to_le_bytes());
        p.push(self.flags);
        p.extend_from_slice(&self.grants);
        Some(p)
    }

    pub fn parse(p: &[u8]) -> Option<Gate> {
        if p.len() < Self::HEAD
            || p[0] != GATE
            || p[1] > gate::LANE
            || p[9] & !gate::FLAGS_KNOWN != 0
        {
            return None;
        }
        Some(Gate {
            on: p[1],
            index: p[2],
            owner_slot: u16::from_le_bytes([p[3], p[4]]),
            owner_generation: u32::from_le_bytes([p[5], p[6], p[7], p[8]]),
            flags: p[9],
            grants: p[Self::HEAD..].to_vec(),
        })
    }
}

/// `(slot, generation)` of a `RELEASED` or `OWNER_RELEASED` message of
/// `kind`.
pub fn parse_slot_gen(kind: u8, p: &[u8]) -> Option<(u16, u32)> {
    if p.len() != 7 || p[0] != kind {
        return None;
    }
    Some((
        u16::from_le_bytes([p[1], p[2]]),
        u32::from_le_bytes([p[3], p[4], p[5], p[6]]),
    ))
}

/// A `RELEASED` or `OWNER_RELEASED` message of `kind`.
pub fn slot_gen(kind: u8, slot: u16, generation: u32) -> [u8; 7] {
    let mut p = [0u8; 7];
    p[0] = kind;
    p[1..3].copy_from_slice(&slot.to_le_bytes());
    p[3..7].copy_from_slice(&generation.to_le_bytes());
    p
}

/// An `ACCEPT` message: one ring per `(entry, dir)`, in the order its
/// handles travel, and the most dynamic lanes the runtime will add.
#[cfg(feature = "alloc")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Accept {
    pub rings: Vec<(u8, u8)>,
    pub lanes: u16,
}

#[cfg(feature = "alloc")]
impl Accept {
    /// The message, or `None` with more rings than [`handles::MAX`].
    pub fn encode(&self) -> Option<Vec<u8>> {
        if self.rings.len() > handles::MAX {
            return None;
        }
        let mut p = Vec::with_capacity(4 + 2 * self.rings.len());
        p.push(ACCEPT);
        p.push(self.rings.len() as u8);
        for &(entry, d) in &self.rings {
            p.push(entry);
            p.push(d);
        }
        p.extend_from_slice(&self.lanes.to_le_bytes());
        Some(p)
    }

    pub fn parse(p: &[u8]) -> Option<Accept> {
        if p.len() < 4 || p[0] != ACCEPT {
            return None;
        }
        let n = p[1] as usize;
        if n > handles::MAX || p.len() != 2 + 2 * n + 2 {
            return None;
        }
        let rings = (0..n).map(|k| (p[2 + 2 * k], p[3 + 2 * k])).collect();
        Some(Accept {
            rings,
            lanes: u16::from_le_bytes([p[2 + 2 * n], p[3 + 2 * n]]),
        })
    }
}

/// A channel-table entry as a lane states it: the channel and which ways it
/// carries.
#[cfg(feature = "alloc")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LaneEntry {
    pub entry: Entry,
    pub dirs: u8,
}

/// What a provider says in its `HELLO`.
#[cfg(feature = "alloc")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hello {
    pub digest: [u8; 32],
    /// This start of the provider: fresh at every start, so state it
    /// reports (a table generation) is known to have restarted.
    pub incarnation: [u8; 16],
    /// [`wants`] bits.
    pub wants: u8,
    pub contracts: Vec<u16>,
    pub table: Vec<LaneEntry>,
}

#[cfg(feature = "alloc")]
impl Hello {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64 + self.table.len() * 48);
        out.push(HELLO);
        out.extend_from_slice(&HELLO_MAGIC);
        out.extend_from_slice(&self.digest);
        out.extend_from_slice(&self.incarnation);
        out.push(self.wants);
        out.push(self.contracts.len() as u8);
        for c in &self.contracts {
            out.extend_from_slice(&c.to_le_bytes());
        }
        out.push(self.table.len() as u8);
        for le in &self.table {
            let e = &le.entry;
            out.push(e.ct_len);
            out.extend_from_slice(e.content_type());
            out.push(e.framing);
            out.push(e.len_off);
            out.push(e.len_width);
            out.extend_from_slice(&e.len_add.to_le_bytes());
            out.extend_from_slice(&e.max_record.to_le_bytes());
            out.push(le.dirs);
        }
        out
    }

    /// Parse a `HELLO` message, kind byte included.
    pub fn parse(p: &[u8]) -> Option<Hello> {
        let mut r = Reader(p);
        if r.u8()? != HELLO || r.take(4)? != HELLO_MAGIC {
            return None;
        }
        let mut digest = [0u8; 32];
        digest.copy_from_slice(r.take(32)?);
        let mut incarnation = [0u8; 16];
        incarnation.copy_from_slice(r.take(16)?);
        let wants = r.u8()?;
        let n = r.u8()? as usize;
        let mut contracts = Vec::with_capacity(n);
        for _ in 0..n {
            contracts.push(r.u16()?);
        }
        let m = r.u8()? as usize;
        let mut table = Vec::with_capacity(m);
        for _ in 0..m {
            let ct_len = r.u8()? as usize;
            if ct_len == 0 || ct_len > CT_NAME_MAX {
                return None;
            }
            let mut e = Entry::EMPTY;
            e.content_type[..ct_len].copy_from_slice(r.take(ct_len)?);
            e.ct_len = ct_len as u8;
            e.framing = r.u8()?;
            e.len_off = r.u8()?;
            e.len_width = r.u8()?;
            e.len_add = r.u32()?;
            e.max_record = r.u32()?;
            let dirs = r.u8()?;
            table.push(LaneEntry { entry: e, dirs });
        }
        if !r.0.is_empty() {
            return None;
        }
        Some(Hello {
            digest,
            incarnation,
            wants,
            contracts,
            table,
        })
    }
}

#[cfg(feature = "alloc")]
struct Reader<'a>(&'a [u8]);

#[cfg(feature = "alloc")]
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (h, t) = self.0.split_at(n);
        self.0 = t;
        Some(h)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u16(&mut self) -> Option<u16> {
        let b = self.take(2)?;
        Some(u16::from_le_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Option<u32> {
        let b = self.take(4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
}
