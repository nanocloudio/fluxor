//! The provider's end of a lane: connect on the inherited socket, say what
//! this provider is, take the rings, and serve.
//!
//! A provider is a `main` around [`Provider::connect`] and
//! [`Provider::serve`] with a [`Handler`]: the handler answers calls, takes
//! port and lane records and hears about callers, owners and lanes; the
//! lane does the rest. `serve` returns when the runtime says `STOP` or goes
//! away, and the provider then exits — it has nothing to outlive the
//! runtime for.

use std::collections::VecDeque;
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::time::Duration;

use fluxor_contracts::channel_table::{self, Entry};
use fluxor_contracts::host_lane::call::Span;
use fluxor_contracts::host_provider::MAX_CHANNELS;

use crate::control::{
    self, dir, handles, wants, Control, Gate, Hello, ItemMsg, LaneEntry, LaneMsg, OwnerEvent,
    OwnerFact, Recv, Resume,
};
use crate::frame::{self, moves_in, moves_out, CallHead, Caller};
use crate::open_set::{self, Handed, Item};
use crate::privilege;
use crate::ring::{Consumer, Producer, Push, View};
use crate::runtime::table_of;
use crate::served::served;
use crate::spawn::{LANE_ENV, LANE_FD};

/// Why a provider stopped serving.
#[derive(Debug)]
pub enum ServeError {
    /// No lane at descriptor 3.
    NoLane(std::io::Error),
    /// The runtime refused this provider ([`control::refuse`]).
    Refused(u8),
    /// This provider cannot serve as started; the runtime was told why.
    Unable(String),
    /// The runtime broke the protocol, handed over rings this side cannot
    /// trust, or went away before accepting.
    Protocol(&'static str),
    /// The peer at this place of this provider's list sent what this side
    /// cannot take, and why.
    Link(u8, &'static str),
    /// The handler cannot go on, and why ([`Handler::failed`]).
    Failed(String),
}

impl std::fmt::Display for ServeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ServeError::NoLane(e) => write!(f, "no lane at descriptor 3: {e}"),
            ServeError::Refused(r) => write!(f, "the runtime refused this provider (reason {r})"),
            ServeError::Unable(why) => write!(f, "cannot serve: {why}"),
            ServeError::Protocol(why) => write!(f, "lane protocol: {why}"),
            ServeError::Link(at, why) => write!(f, "the link at {at}: {why}"),
            ServeError::Failed(why) => write!(f, "{why}"),
        }
    }
}

/// What a provider is: the contracts it serves, its port channels and what
/// it needs and takes, as compiled into it.
pub struct Identity<'a> {
    pub contracts: &'a [u16],
    /// The port table, `content_type:framing:max_record;…`; empty for none.
    pub ports: &'a str,
    /// The named privileges it cannot serve without
    /// (`host_provider::privilege` bits).
    pub requires: u16,
    /// What it takes beyond calls and port records ([`wants`]).
    pub wants: u8,
}

/// One call, as the provider sees it.
pub struct Call<'a> {
    pub contract: u16,
    pub opcode: u32,
    pub handle: i32,
    pub caller: Caller,
    /// The owner the kernel admitted for the call, `(slot, generation)`,
    /// for an op that admits one: the provider reports it realised or
    /// failed by [`Outbox::owner_event`].
    pub admitted: Option<(u16, u32)>,
    pub arg: &'a [u8],
    /// Which way the op's `data` span moves.
    pub data_dir: Span,
    /// The span's length as the caller holds it.
    pub data_len: usize,
    /// The span's bytes when it moves in; empty otherwise.
    pub data: &'a [u8],
}

/// A handler's answer to a call with a span.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reply {
    pub rc: i32,
    /// Bytes of `out` that are the answer.
    pub out_len: usize,
    /// Bytes of the span's room that are the answer; with `rc` = `SHORT_BUFFER`
    /// it may exceed the room — the length the answer needs.
    pub data_len: usize,
}

/// How far a dynamic lane's own consumer has come, which is not how far its
/// rings have been emptied: the runtime takes events off one and keeps them
/// on the consumer's channel until it reads them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Reading {
    /// The events' ring position it has read up to, and the commands' ring
    /// position by which every command it had written by then is on that
    /// ring. `None` until the runtime has said so.
    pub events: Option<(u64, u64)>,
    /// The commands' ring position this provider has taken.
    pub taken: u64,
}

/// Where a handler sends port and lane records, and messages to its peers.
pub struct Outbox<'a> {
    up: &'a mut [Option<Producer>],
    ports: usize,
    lanes: &'a mut [DynLane],
    ctl: &'a Control,
    link: Option<&'a crate::link::Link>,
}

impl Outbox<'_> {
    /// Commit `rec` to the runtime on port `i`.
    pub fn send(&mut self, i: usize, rec: &[u8]) -> Result<(), Push> {
        if i >= self.ports {
            return Err(Push::TooBig);
        }
        let Some(Some(p)) = self.up.get_mut(i) else {
            return Err(Push::TooBig);
        };
        p.push(rec)?;
        if p.take_waiting() {
            let _ = self.ctl.send(&[control::RING, i as u8, dir::UP], &[]);
        }
        Ok(())
    }

    /// End port `i`'s output: no more records follow those already sent
    /// ([`wants::ENDS`]).
    pub fn end(&mut self, i: usize) -> Result<(), Push> {
        self.end_as(i, control::end::WHOLE)
    }

    /// End port `i`'s output short of its whole: the runtime ends the
    /// channel with `SET_ERR`, so its reader knows what it took is not the
    /// stream ([`wants::ENDS`]).
    pub fn cut(&mut self, i: usize) -> Result<(), Push> {
        self.end_as(i, control::end::CUT)
    }

    fn end_as(&mut self, i: usize, how: u8) -> Result<(), Push> {
        if i >= self.ports || !matches!(self.up.get(i), Some(Some(_))) {
            return Err(Push::TooBig);
        }
        let _ = self.ctl.send(&[control::END, i as u8, dir::UP, how], &[]);
        Ok(())
    }

    /// Ask the runtime to end each of this provider's inputs as soon as its
    /// side of it is empty, without waiting for its producers
    /// ([`wants::ENDS`]).
    pub fn settle(&mut self) {
        let _ = self.ctl.send(&[control::SETTLE], &[]);
    }

    /// Tell the runtime the run is over with `status` ([`wants::ENDS`]).
    pub fn exit(&mut self, status: i32) {
        let mut p = [0u8; 5];
        p[0] = control::EXIT;
        p[1..].copy_from_slice(&status.to_le_bytes());
        let _ = self.ctl.send(&p, &[]);
    }

    /// What port `i`'s ring to the runtime can take now ([`View`]);
    /// [`View::NONE`] for no such port.
    pub fn view(&self, i: usize) -> View {
        match self.up.get(i) {
            Some(Some(p)) if i < self.ports => p.view(),
            _ => View::NONE,
        }
    }

    /// What dynamic lane `key`'s ring to the runtime can take now;
    /// [`View::NONE`] for no such lane.
    pub fn lane_view(&self, key: u8) -> View {
        self.lanes
            .iter()
            .find(|l| l.key == key)
            .map_or(View::NONE, |l| l.up.view())
    }

    /// How far dynamic lane `key`'s consumer has come; nothing known for no
    /// such lane.
    pub fn lane_reading(&self, key: u8) -> Reading {
        self.lanes
            .iter()
            .find(|l| l.key == key)
            .map_or(Reading::default(), |l| Reading {
                events: l.up.reading(),
                taken: l.down.read_to(false),
            })
    }

    /// Have the runtime keep [`Outbox::lane_reading`] up to date for dynamic
    /// lane `key`, or no longer. Asked before the record whose reading is
    /// waited for is committed.
    pub fn lane_ask_read(&mut self, key: u8, asked: bool) {
        if let Some(l) = self.lanes.iter().find(|l| l.key == key) {
            if l.up.ask_read(asked) && asked {
                // A runtime with nothing to carry looks only when it is rung.
                let _ = self.ctl.send(&[control::LANE_RING, key, dir::UP], &[]);
            }
        }
    }

    /// Report the owner a call admitted (`Call::admitted`) realised
    /// (`rc == 0`) or failed (`rc` a negative answer): the runtime commits it
    /// or releases it.
    pub fn owner_event(&mut self, slot: u16, generation: u32, rc: i32) {
        let ev = OwnerEvent {
            slot,
            generation,
            event: if rc == 0 {
                control::owner_event::READY
            } else {
                control::owner_event::FAILED
            },
            rc: rc.min(0),
        };
        let _ = self.ctl.send(&ev.encode(), &[]);
    }

    /// Commit `rec` to the runtime on dynamic lane `key`.
    pub fn lane_send(&mut self, key: u8, rec: &[u8]) -> Result<(), Push> {
        self.lane_commit(key, Some(rec), None)
    }

    /// Commit `event` on dynamic lane `key` and state `item` of its open set
    /// as it stands with the event told, the runtime having both or neither.
    /// Either may be absent.
    pub fn lane_commit(
        &mut self,
        key: u8,
        event: Option<&[u8]>,
        item: Option<&Item>,
    ) -> Result<(), Push> {
        let Some(l) = self.lanes.iter_mut().find(|l| l.key == key) else {
            return Err(Push::TooBig);
        };
        let mut note = [0u8; open_set::MAX];
        let note = item.map(|i| {
            let len = i.note(l.down.read_to(false), &mut note);
            &note[..len]
        });
        l.up.commit(note, event)?;
        l.ring_up(self.ctl);
        Ok(())
    }

    /// Have the runtime hold `socket` for item `item` of dynamic lane `key`,
    /// so that it outlives this provider: called before the item is stated.
    /// It holds the same socket, not another: what is done to one is done to
    /// both, and the socket closes when both do. A runtime that cannot hold
    /// it leaves the item to end with this provider.
    pub fn lane_keep(&mut self, key: u8, item: u64, socket: BorrowedFd<'_>) {
        // A runtime that is gone is seen at the next receive.
        let _ = self.ctl.send(
            &ItemMsg { key, item }.encode(control::KEEP),
            &[socket.as_raw_fd()],
        );
    }

    /// The socket kept for item `item` of dynamic lane `key` is closed here:
    /// the runtime closes its own. Called whenever one is, though its lane
    /// has gone.
    pub fn lane_letgo(&mut self, key: u8, item: u64) {
        let _ = self
            .ctl
            .send(&ItemMsg { key, item }.encode(control::LETGO), &[]);
    }

    /// Send `msg` to the peer at `at` of this provider's list, with `handle`
    /// attached: on the link last told by [`Handler::linked`], and
    /// `NotConnected` from [`Handler::unlinked`] on, that call included. An
    /// error leaves the message unsent. One because the peer has gone comes
    /// ahead of its [`Handler::unlinked`]. A peer that does not read its
    /// end holds the call once the link is full, so what is sent unanswered
    /// is bounded by the two sides' own protocol.
    pub fn peer_send(
        &self,
        at: u8,
        msg: &[u8],
        handle: Option<BorrowedFd<'_>>,
    ) -> std::io::Result<()> {
        match self.link {
            Some(l) => l.send(at, msg, handle),
            None => Err(std::io::ErrorKind::NotConnected.into()),
        }
    }
}

/// What a handler's [`Handler::poll`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Poll {
    /// Nothing waits on the handler: the loop sleeps until a doorbell, a
    /// control packet, the handler's own descriptor ([`Handler::wake`]) or
    /// its beat.
    Idle,
    /// The handler holds something it could not hand on (a record a full
    /// ring refused): the loop wakes again on a short beat.
    Holding,
    /// The handler moved something: the loop goes round again at once.
    Busy,
}

/// What, beside the control socket and its rings, wakes an idle serve
/// loop ([`Handler::wake`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Wake {
    /// A descriptor whose readability is the handler's own work arriving.
    pub fd: Option<RawFd>,
    /// The longest the loop sleeps idle: the handler's next deadline.
    pub within: Duration,
}

impl Wake {
    /// Nothing of the handler's own; the loop's idle beat.
    pub const BEAT: Wake = Wake {
        fd: None,
        within: Duration::from_secs(1),
    };
}

/// Records taken off one port or lane ring in one pass of the serve loop,
/// at most.
const RECORD_BURST: usize = 64;

/// What a provider does with what crosses its lane.
pub trait Handler {
    /// Answer `call`, writing the answer over `out` (as long as the call's
    /// `arg`): the return code, and how many bytes of `out` are the answer.
    fn call(&mut self, call: &Call<'_>, out: &mut [u8]) -> (i32, usize);

    /// Answer `call` whose op has a `data` span: `out` as for
    /// [`Handler::call`], `data` the span's room (its length as the caller
    /// holds it when the span moves out, holding the caller's bytes when it
    /// moves both ways; empty when it only moves in, the bytes then being
    /// `call.data`). A contract with no spans need not implement it.
    fn call_data(&mut self, call: &Call<'_>, out: &mut [u8], _data: &mut [u8]) -> Reply {
        let (rc, out_len) = self.call(call, out);
        Reply {
            rc,
            out_len,
            data_len: 0,
        }
    }

    /// Before anything else, once: commit the records that state how
    /// things stand as the provider starts (a surface's traits, a sink's
    /// format). The lane then says `READY`, and the runtime moves them onto
    /// their ports before the graph's first step, so the graph starts from
    /// them rather than from whichever of its steps they happen to reach.
    fn start(&mut self, _out: &mut Outbox<'_>) {}

    /// A record arrived on port `i`.
    fn record(&mut self, _i: usize, _rec: &[u8], _out: &mut Outbox<'_>) {}

    /// Port `i`'s input has ended ([`wants::ENDS`]): every record it will
    /// carry has reached [`Handler::record`]. `cut` says the stream stopped
    /// short of its whole ([`control::end::CUT`]): what arrived is not all
    /// its producer meant to send.
    fn ended(&mut self, _i: usize, _cut: bool, _out: &mut Outbox<'_>) {}

    /// The caller `(slot, generation)` is gone: free what it holds.
    fn released(&mut self, _slot: u16, _generation: u32) {}

    /// An owner's host process, from the peer on one of this provider's
    /// links ([`Provider::receive_link`]): its facts, and a `NETLINK_ROUTE`
    /// socket inside its network namespace when the peer could open one.
    fn owner(&mut self, _fact: OwnerFact, _netlink: Option<OwnedFd>) {}

    /// That owner's process is gone: the link's peer says so, or the link
    /// it was told on has ended.
    fn owner_gone(&mut self, _slot: u16, _generation: u32) {}

    /// The spawner linked this provider to the peer at `at` of its list:
    /// the peer runs, and knows nothing of what an earlier link carried.
    /// Told before anything the peer sends on the link.
    fn linked(&mut self, _at: u8, _out: &mut Outbox<'_>) {}

    /// The link to the peer at `at` has ended: the peer has gone, or has
    /// started again, and is then told [`Handler::linked`] next. What it
    /// said on the link no longer holds, and what was sent to it may not
    /// have been read. Told once for each [`Handler::linked`].
    fn unlinked(&mut self, _at: u8, _out: &mut Outbox<'_>) {}

    /// A message from the peer at `at`, `handle` the one attached to it,
    /// other than the owner facts ([`Handler::owner`]). The peer's word is
    /// checked like any other. An error ends [`Provider::serve`] with it.
    fn peer_record(
        &mut self,
        _at: u8,
        _msg: &[u8],
        _handle: Option<OwnedFd>,
        _out: &mut Outbox<'_>,
    ) -> Result<(), &'static str> {
        Err("a message on a link that carries none")
    }

    /// A dynamic lane changed ([`wants::LANES`]): `op` is a
    /// [`control::lane`] op. Records on an added lane arrive at
    /// [`Handler::lane_record`] and go back by [`Outbox::lane_send`].
    fn lane(&mut self, _op: u8, _key: u8, _owner_slot: u16, _owner_generation: u32) {}

    /// What an earlier provider left open on dynamic lane `key`, just added:
    /// take each item up under its number, or say what it owes and that it is
    /// gone, as [`Outbox::lane_commit`] says it. Told before the lane's gate
    /// and its records, and for every lane before any lane's; a number given
    /// out from here on is higher than each of these.
    fn resume(&mut self, _key: u8, _items: Vec<Handed>) {}

    /// Record `rec` is next on dynamic lane `key`: the item it is until it is
    /// answered, for one whose consumer is owed an answer. The item is stated
    /// to the runtime before the record is taken, so that the answer is owed
    /// from then on whatever becomes of this provider. `None` for a record
    /// whose loss with this provider something else tells. Asked again when
    /// the record could not be taken.
    fn account(&self, _key: u8, _rec: &[u8]) -> Option<Item> {
        None
    }

    /// A record arrived on dynamic lane `key`, stated as `item` when
    /// [`Handler::account`] gave it one.
    fn lane_record(&mut self, _key: u8, _rec: &[u8], _item: Option<&Item>, _out: &mut Outbox<'_>) {}

    /// Whether the handler takes another record off port `i` now. One it
    /// does not take stays on its ring, which backs up to the runtime: the
    /// handler's way of pushing back on what it cannot yet act on.
    fn takes(&self, _i: usize) -> bool {
        true
    }

    /// As [`Handler::takes`], for dynamic lane `key`.
    fn takes_lane(&self, _key: u8) -> bool {
        true
    }

    /// What an owner may claim through port `i`'s records or a dynamic
    /// lane's ([`Gate`]): told for each before any of its records, and
    /// again whenever it changes.
    fn gate(&mut self, _gate: Gate) {}

    /// Owner `(slot, generation)` is freed: let go of everything held for
    /// it before this returns (the runtime waits for the answer, and has
    /// closed what it held for the owner's lanes itself).
    fn owner_released(&mut self, _slot: u16, _generation: u32) {}

    /// The runtime asks for this provider's telemetry readings
    /// ([`wants::METRICS`]): append them to `out`, at most
    /// [`control::metrics::MAX`], each an instrument the module's manifest
    /// declares under `[observability] metrics`, by its id.
    fn metrics(&mut self, _out: &mut Vec<control::metrics::Reading>) {}

    /// What wakes the loop for the handler, asked before each sleep.
    fn wake(&self) -> Wake {
        Wake::BEAT
    }

    /// Called on every pass of the serve loop: the handler's own work, and
    /// a retry of what it holds (a record a full ring refused).
    fn poll(&mut self, _out: &mut Outbox<'_>) -> Poll {
        Poll::Idle
    }

    /// Why the handler cannot go on, once it cannot: what it serves is lost,
    /// and only a new start has it again. Asked after each [`Handler::poll`]
    /// of a pass; [`Provider::serve`] ends with it.
    fn failed(&mut self) -> Option<String> {
        None
    }
}

/// The serve loop's reusable buffers for one call: `arg` room, span room
/// and the answer record.
#[derive(Default)]
struct Scratch {
    out: Vec<u8>,
    room: Vec<u8>,
    answer: Vec<u8>,
}

/// A dynamic lane, provider side.
struct DynLane {
    key: u8,
    down: Consumer,
    up: Producer,
    /// The next record waits on its ring for room for the note that takes
    /// it: the note's length.
    starved: Option<usize>,
}

impl DynLane {
    /// Wake a runtime asleep on this lane's UP ring.
    fn ring_up(&self, ctl: &Control) {
        if self.up.take_waiting() {
            let _ = ctl.send(&[control::LANE_RING, self.key, dir::UP], &[]);
        }
    }

    /// Take the next record into `rec`, stating what `account` says it is
    /// first: its length, and that item. `None` when there is none, or none
    /// that can be taken yet ([`DynLane::starved`]).
    fn take(
        &mut self,
        rec: &mut [u8],
        ctl: &Control,
        account: impl FnOnce(&[u8]) -> Option<Item>,
    ) -> Result<Option<(usize, Option<Item>)>, ServeError> {
        const HOSTILE: ServeError = ServeError::Protocol("a hostile lane ring");
        self.starved = None;
        let Some(n) = self.down.peek(rec).map_err(|_| HOSTILE)? else {
            return Ok(None);
        };
        let item = account(&rec[..n]);
        if let Some(i) = &item {
            let mut note = [0u8; open_set::MAX];
            let len = i.note(self.down.read_to(true), &mut note);
            match self.up.commit_note(&note[..len]) {
                Ok(()) => self.ring_up(ctl),
                Err(Push::Full) => {
                    self.starved = Some(len);
                    return Ok(None);
                }
                Err(Push::TooBig | Push::Hostile) => return Err(HOSTILE),
            }
        }
        self.down.release();
        if self.down.take_room_waiting() {
            let _ = ctl.send(&[control::LANE_RING, self.key, dir::DOWN], &[]);
        }
        Ok(Some((n, item)))
    }
}

/// A connected provider.
pub struct Provider {
    ctl: Control,
    table: Vec<LaneEntry>,
    ports: usize,
    /// `(contract, call entry)` per served contract.
    contracts: Vec<(u16, usize)>,
    down: Vec<Option<Consumer>>,
    up: Vec<Option<Producer>>,
    /// Answers waiting for room on their ring: `(answer entry, record)`.
    owed: VecDeque<(usize, Vec<u8>)>,
    wants: u8,
    /// The most dynamic lanes the runtime will add.
    lanes_cap: usize,
    lanes: Vec<DynLane>,
    incarnation: [u8; 16],
    /// Per port, the `how` of an `END` the runtime sent whose ring has not
    /// yet been read to its end ([`control::end`]).
    ending: Vec<Option<u8>>,
    /// `READY` has been said.
    ready: bool,
    /// This provider's links to its peers, when the spawner gave it a link
    /// channel.
    link: Option<crate::link::Link>,
    /// The places [`Handler::linked`] was told of and [`Handler::unlinked`]
    /// not yet: bit `at` for each.
    linked: u8,
    /// The owners told on each link, `(at, slot, generation)`, and not yet
    /// said gone: gone with that link, when its peer's end closes or the
    /// spawner hands a fresh one.
    link_owners: Vec<(u8, u16, u32)>,
    /// The runtime said `STOP`: the lane ended by its ordered stop, not by
    /// the runtime vanishing.
    stop_asked: bool,
}

/// The provider's own parameter string: its first argument, without the
/// composer's [`module`] word (`module_type=`).
pub fn args() -> String {
    without_module(&std::env::args().nth(1).unwrap_or_default())
}

/// The module this provider stands behind, as the composer names it (its
/// type name, `module_type=` in the first argument): what a provider that serves
/// several modules serves this time. `None` when started without one.
pub fn module() -> Option<String> {
    module_of(&std::env::args().nth(1).unwrap_or_default())
}

/// `text` without its `module_type=` word.
pub fn without_module(text: &str) -> String {
    let prefix = module_prefix();
    text.split(' ')
        .filter(|w| !w.is_empty() && !w.starts_with(prefix.as_str()))
        .collect::<Vec<_>>()
        .join(" ")
}

/// The value of `text`'s `module_type=` word.
pub fn module_of(text: &str) -> Option<String> {
    let prefix = module_prefix();
    text.split(' ')
        .find_map(|w| w.strip_prefix(prefix.as_str()))
        .map(str::to_string)
}

fn module_prefix() -> String {
    format!("{}=", fluxor_contracts::provider_args::MODULE)
}

/// What the runtime tells every provider of its own, its second argument,
/// as [`fluxor_contracts::provider_args`] words: `clock_origin_us`, the `CLOCK_MONOTONIC`
/// instant the runtime's time counts from ([`crate::clock`]), and the
/// runtime's settings a provider acts on (the network provider's
/// directories and instance name). Empty when started by hand.
pub fn told() -> Result<Vec<(String, String)>, String> {
    fluxor_contracts::provider_args::parse(&std::env::args().nth(2).unwrap_or_default())
}

/// The word the runtime tells a provider whose mailbox ports its graph
/// edges size: `port:bytes,…`, each port's record bound as the edge behind
/// it holds it ([`sized_ports`]).
pub const MAILBOX_BYTES: &str = "mailbox_bytes";

/// `ports` (`content_type:framing:max_record;…`) as the runtime carries it:
/// a mailbox port's record is the whole graph edge behind it, so each port
/// [`MAILBOX_BYTES`] names in `told` takes the bound stated there in place
/// of the one compiled in. `Err` names a port that is not a mailbox of the
/// table, or a word that does not parse.
pub fn sized_ports(ports: &str, told: &[(String, String)]) -> Result<String, String> {
    let Some((_, sizes)) = told.iter().find(|(k, _)| k == MAILBOX_BYTES) else {
        return Ok(ports.to_string());
    };
    let mut items: Vec<String> = ports
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    for pair in sizes.split(',').filter(|p| !p.is_empty()) {
        let parsed = pair
            .split_once(':')
            .and_then(|(i, n)| Some((i.parse::<usize>().ok()?, n.parse::<u32>().ok()?)));
        let Some((i, n)) = parsed else {
            return Err(format!("`{MAILBOX_BYTES}` holds `{pair}`, not port:bytes"));
        };
        let item = items
            .get_mut(i)
            .ok_or_else(|| format!("`{MAILBOX_BYTES}` names port {i}, past the table"))?;
        let mut fields: Vec<&str> = item.split(':').collect();
        if fields.len() != 3 || fields[1] != "mailbox" {
            return Err(format!(
                "`{MAILBOX_BYTES}` names port {i}, `{item}`, which is not a mailbox"
            ));
        }
        let bytes = n.to_string();
        fields[2] = &bytes;
        *item = fields.join(":");
    }
    Ok(items.join(";"))
}

/// The runtime's clock origin from [`told`]: the provider's time is
/// [`crate::clock::monotonic_us`] less it. `Err` when the runtime told none,
/// or told one that is not a number: a provider stating times must state
/// them in the runtime's base or not at all.
pub fn clock_origin_us(told: &[(String, String)]) -> Result<u64, String> {
    let (_, v) = told
        .iter()
        .find(|(k, _)| k == "clock_origin_us")
        .ok_or("the runtime told no `clock_origin_us`")?;
    v.parse()
        .map_err(|_| format!("`clock_origin_us` is not a number: {v:?}"))
}

/// Whether the runtime started this process on a lane: the spawner names
/// the lane's descriptor in [`LANE_ENV`], and that descriptor is open. A
/// descriptor 3 left open by whoever ran the binary by hand is not a lane.
/// Read once; the variable is then removed, so nothing this process starts
/// inherits it. Ask first from `main`, before any thread starts.
pub fn lane_given() -> bool {
    static GIVEN: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *GIVEN.get_or_init(|| {
        name_process();
        let named = std::env::var_os(LANE_ENV)
            .is_some_and(|v| v.to_str() == Some(LANE_FD.to_string().as_str()));
        std::env::remove_var(LANE_ENV);
        // SAFETY: F_GETFD on an integer descriptor touches no memory.
        named && unsafe { libc::fcntl(LANE_FD, libc::F_GETFD) } >= 0
    })
}

/// This provider holds a secret: it becomes non-dumpable (no core file,
/// and no process without privilege over it, its runtime's identity
/// included, may trace it or read its memory or environment). The spawner
/// already starts a secret holder so; this keeps it so whatever started
/// it. Call first in `main`, before the secret is read.
pub fn hold_secret() {
    // SAFETY: integer arguments only.
    unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
}

/// Name this process after its binary (`argv[0]`'s last component, as
/// much as the kernel keeps): the runtime executes a sealed copy of the
/// binary by descriptor, whose name would otherwise be the descriptor's.
fn name_process() {
    let Some(arg0) = std::env::args_os().next() else {
        return;
    };
    let base = std::path::Path::new(&arg0)
        .file_name()
        .map(|n| n.as_encoded_bytes().to_vec())
        .unwrap_or_default();
    let mut name = [0u8; 16];
    let n = base.len().min(15);
    name[..n].copy_from_slice(&base[..n]);
    // SAFETY: PR_SET_NAME reads a NUL-terminated name of at most 16 bytes
    // from a buffer live for the call.
    unsafe {
        libc::prctl(libc::PR_SET_NAME, name.as_ptr());
    }
}

/// Sixteen fresh bytes for this start.
fn fresh_incarnation() -> [u8; 16] {
    let mut b = [0u8; 16];
    if !crate::fill_random(&mut b) {
        // The clock and pid still differ between starts.
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        b[..16].copy_from_slice(&t.to_le_bytes());
        b[12..16].copy_from_slice(&std::process::id().to_le_bytes());
    }
    b
}

/// Tell the runtime, on descriptor 3 and in place of `HELLO`, that this
/// provider cannot serve as started and why (the runtime closes the lane
/// and states the reason). For a reason found before [`Provider::connect`].
pub fn unable(why: &str) -> ServeError {
    if !lane_given() {
        return ServeError::Unable(why.to_string());
    }
    // SAFETY: descriptor 3 is the lane's socket ([`lane_given`]), placed
    // there for this process and owned by nothing else in it.
    if let Ok(ctl) = unsafe { Control::adopt(LANE_FD) } {
        let mut p = vec![control::UNABLE];
        p.extend_from_slice(why.as_bytes());
        p.truncate(control::PACKET_MAX);
        let _ = ctl.send(&p, &[]);
    }
    ServeError::Unable(why.to_string())
}

impl Provider {
    /// Connect on descriptor 3 as `id`, speaking this build's lane protocol,
    /// and wait for the runtime to accept.
    pub fn connect(id: &Identity<'_>) -> Result<Provider, ServeError> {
        Provider::connect_speaking(id, crate::PROTOCOL_DIGEST)
    }

    /// As [`Provider::connect`], stating the lane protocol `digest` in
    /// `HELLO`: what a provider built from other lane sources says.
    pub fn connect_speaking(id: &Identity<'_>, digest: [u8; 32]) -> Result<Provider, ServeError> {
        // The attestation the composer reads stays in every provider binary.
        std::hint::black_box(&crate::ABI_SURFACE_ATTESTATION);
        if !lane_given() {
            return Err(ServeError::NoLane(std::io::Error::from_raw_os_error(
                libc::EBADF,
            )));
        }
        // SAFETY: descriptor 3 is the lane's socket ([`lane_given`]), placed
        // there for this process and owned by nothing else in it.
        let ctl = unsafe { Control::adopt(LANE_FD) }.map_err(ServeError::NoLane)?;
        // Its mailbox ports as the graph edges behind them size them.
        let ports = told()
            .and_then(|t| sized_ports(id.ports, &t))
            .map_err(|why| {
                let mut p = vec![control::UNABLE];
                p.extend_from_slice(format!("its port table as told: {why}").as_bytes());
                p.truncate(control::PACKET_MAX);
                let _ = ctl.send(&p, &[]);
                ServeError::Unable(why)
            })?;
        let id = Identity {
            ports: &ports,
            ..*id
        };
        Provider::connect_on(ctl, &id, digest)
    }

    /// As [`Provider::connect`], over a socket already in hand, stating the
    /// lane protocol `digest` in `HELLO`.
    pub fn connect_on(
        ctl: Control,
        id: &Identity<'_>,
        digest: [u8; 32],
    ) -> Result<Provider, ServeError> {
        if let Err(why) = privilege::require(id.requires) {
            let mut p = vec![control::UNABLE];
            p.extend_from_slice(why.as_bytes());
            p.truncate(control::PACKET_MAX);
            let _ = ctl.send(&p, &[]);
            return Err(ServeError::Unable(why));
        }
        let mut ports = [Entry::EMPTY; MAX_CHANNELS];
        let n = if id.ports.trim().is_empty() {
            0
        } else {
            channel_table::parse_into(id.ports.as_bytes(), u32::MAX, &mut ports)
                .map_err(|_| ServeError::Protocol("the provider's own port table does not parse"))?
        };
        let table = table_of(&ports[..n], id.contracts)
            .map_err(|_| ServeError::Protocol("the provider serves a contract no lane carries"))?;
        let incarnation = fresh_incarnation();
        let hello = Hello {
            digest,
            incarnation,
            wants: id.wants,
            contracts: id.contracts.to_vec(),
            table: table.clone(),
        };
        ctl.send(&hello.encode(), &[])
            .map_err(|_| ServeError::Protocol("the runtime is gone"))?;
        let mut buf = vec![0u8; control::PACKET_MAX];
        let (len, fds) = loop {
            ctl.wait(Duration::from_secs(10));
            match ctl.try_recv(&mut buf) {
                Ok(Recv::Packet(len, fds)) => break (len, fds),
                Ok(Recv::Empty) => {}
                Ok(Recv::Closed) | Err(_) => {
                    return Err(ServeError::Protocol("the runtime is gone"))
                }
            }
        };
        match buf.first() {
            Some(&control::ACCEPT) => {}
            Some(&control::REFUSE) => {
                return Err(ServeError::Refused(buf.get(1).copied().unwrap_or(0)))
            }
            _ => return Err(ServeError::Protocol("expected ACCEPT")),
        }
        let accept = control::Accept::parse(&buf[..len])
            .filter(|a| a.rings.len() == fds.len())
            .ok_or(ServeError::Protocol(
                "ACCEPT names other rings than it carries",
            ))?;
        let lanes_cap = usize::from(accept.lanes);
        if lanes_cap > 0 && id.wants & wants::LANES == 0 {
            return Err(ServeError::Protocol(
                "lanes offered to a provider taking none",
            ));
        }
        let mut down: Vec<Option<Consumer>> = (0..table.len()).map(|_| None).collect();
        let mut up: Vec<Option<Producer>> = (0..table.len()).map(|_| None).collect();
        for (&(entry, d), fd) in accept.rings.iter().zip(fds.iter()) {
            let entry = usize::from(entry);
            let Some(le) = table.get(entry) else {
                return Err(ServeError::Protocol("a ring for no entry"));
            };
            let max = le.entry.max_record;
            match d {
                dir::DOWN if le.dirs & dir::DOWN != 0 && down[entry].is_none() => {
                    down[entry] = Some(
                        Consumer::attach(fd, max)
                            .map_err(|_| ServeError::Protocol("a ring this side cannot trust"))?,
                    );
                }
                dir::UP if le.dirs & dir::UP != 0 && up[entry].is_none() => {
                    up[entry] = Some(
                        Producer::attach(fd, max)
                            .map_err(|_| ServeError::Protocol("a ring this side cannot trust"))?,
                    );
                }
                _ => return Err(ServeError::Protocol("a ring the table does not have")),
            }
        }
        for (i, le) in table.iter().enumerate() {
            if (le.dirs & dir::DOWN != 0) != down[i].is_some()
                || (le.dirs & dir::UP != 0) != up[i].is_some()
            {
                return Err(ServeError::Protocol("a ring is missing"));
            }
        }
        let contracts = id
            .contracts
            .iter()
            .enumerate()
            .map(|(k, &c)| (c, n + 2 * k))
            .collect();
        Ok(Provider {
            ctl,
            table,
            ports: n,
            contracts,
            down,
            up,
            owed: VecDeque::new(),
            wants: id.wants,
            lanes_cap,
            lanes: Vec::new(),
            incarnation,
            ending: vec![None; n],
            ready: false,
            link: None,
            linked: 0,
            link_owners: Vec::new(),
            stop_asked: false,
        })
    }

    /// This start's incarnation, as `HELLO` stated it.
    pub fn incarnation(&self) -> [u8; 16] {
        self.incarnation
    }

    /// The most dynamic lanes the runtime will add.
    pub fn lanes_capacity(&self) -> usize {
        self.lanes_cap
    }

    /// One control packet. `Ok(false)` on `STOP` or end of file.
    fn on_control(
        &mut self,
        pkt: &[u8],
        fds: Vec<OwnedFd>,
        h: &mut impl Handler,
    ) -> Result<bool, ServeError> {
        match pkt.first() {
            Some(&control::STOP) => {
                self.stop_asked = true;
                return Ok(false);
            }
            Some(&control::RELEASED) => {
                let (s, g) = control::parse_slot_gen(control::RELEASED, pkt)
                    .ok_or(ServeError::Protocol("a malformed RELEASED"))?;
                h.released(s, g);
            }
            Some(&control::RING | &control::LANE_RING) => {}
            Some(&control::END) if self.wants & wants::ENDS != 0 => {
                let (Some(&i), Some(&d), Some(&how), control::end::LEN) =
                    (pkt.get(1), pkt.get(2), pkt.get(3), pkt.len())
                else {
                    return Err(ServeError::Protocol("a malformed END"));
                };
                if how != control::end::WHOLE && how != control::end::CUT {
                    return Err(ServeError::Protocol("a malformed END"));
                }
                let i = usize::from(i);
                if d != dir::DOWN || i >= self.ports {
                    return Err(ServeError::Protocol("an END for no input"));
                }
                self.ending[i] = Some(how);
            }
            Some(&control::GATE) => {
                let g = Gate::parse(pkt).ok_or(ServeError::Protocol("a malformed GATE"))?;
                let known = match g.on {
                    control::gate::PORT => usize::from(g.index) < self.ports,
                    _ => self.lanes.iter().any(|l| l.key == g.index),
                };
                if !known {
                    return Err(ServeError::Protocol("a GATE for no port or lane"));
                }
                h.gate(g);
            }
            Some(&control::OWNER_RELEASED) => {
                let (s, g) = control::parse_slot_gen(control::OWNER_RELEASED, pkt)
                    .ok_or(ServeError::Protocol("a malformed OWNER_RELEASED"))?;
                h.owner_released(s, g);
                let _ = self
                    .ctl
                    .send(&control::slot_gen(control::OWNER_RELEASED, s, g), &[]);
            }
            Some(&control::METRICS) if self.wants & wants::METRICS != 0 && pkt.len() == 1 => {
                let mut readings = Vec::new();
                h.metrics(&mut readings);
                readings.truncate(control::metrics::MAX);
                let mut answer = [0u8; control::metrics::ANSWER_MAX];
                let len = control::metrics::encode(&readings, &mut answer)
                    .ok_or(ServeError::Protocol("readings past an answer"))?;
                // A runtime that is gone is seen at the next receive.
                let _ = self.ctl.send(&answer[..len], &[]);
            }
            Some(&control::LANE) if self.wants & wants::LANES != 0 => {
                let m = LaneMsg::parse(pkt).ok_or(ServeError::Protocol("a malformed LANE"))?;
                match m.op {
                    control::lane::ADD => {
                        if fds.len() != handles::LANE_ADD
                            || self.lanes.len() >= self.lanes_cap
                            || self.lanes.iter().any(|l| l.key == m.key)
                        {
                            return Err(ServeError::Protocol("a LANE add this side cannot take"));
                        }
                        let down = Consumer::attach(&fds[0], m.max_record)
                            .map_err(|_| ServeError::Protocol("a ring this side cannot trust"))?;
                        let mut up = Producer::attach(&fds[1], m.max_record)
                            .map_err(|_| ServeError::Protocol("a ring this side cannot trust"))?;
                        up.keep_room_for_notes();
                        self.lanes.push(DynLane {
                            key: m.key,
                            down,
                            up,
                            starved: None,
                        });
                    }
                    control::lane::DEL => {
                        let Some(i) = self.lanes.iter().position(|l| l.key == m.key) else {
                            return Err(ServeError::Protocol("a LANE delete for no lane"));
                        };
                        self.lanes.swap_remove(i);
                    }
                    control::lane::DRAIN => {
                        if !self.lanes.iter().any(|l| l.key == m.key) {
                            return Err(ServeError::Protocol("a LANE drain for no lane"));
                        }
                    }
                    _ => return Err(ServeError::Protocol("an unknown LANE op")),
                }
                h.lane(m.op, m.key, m.owner_slot, m.owner_generation);
            }
            Some(&control::RESUME) if self.wants & wants::LANES != 0 => {
                let r = Resume::parse(pkt).ok_or(ServeError::Protocol("a malformed RESUME"))?;
                if fds.len() != r.items.iter().filter(|i| i.held).count()
                    || !self.lanes.iter().any(|l| l.key == r.key)
                {
                    return Err(ServeError::Protocol("a RESUME this side cannot take"));
                }
                let mut fds = fds.into_iter();
                let items = r.items.into_iter().map(|i| Handed {
                    number: i.item,
                    kept: i.kept,
                    handle: if i.held { fds.next() } else { None },
                });
                h.resume(r.key, items.collect());
            }
            Some(&control::RESUMED) if self.wants & wants::LANES != 0 && pkt.len() == 1 => {
                let _ = self.ctl.send(&[control::RESUMED], &[]);
            }
            _ => return Err(ServeError::Protocol("an unexpected control packet")),
        }
        Ok(true)
    }

    /// Serve until the runtime says `STOP` or goes away. `Ok` either way;
    /// `Err` when the runtime broke the protocol or a ring, a peer its link,
    /// or when the handler cannot go on ([`Handler::failed`]).
    pub fn serve(&mut self, h: &mut impl Handler) -> Result<(), ServeError> {
        let max = self
            .table
            .iter()
            .map(|le| le.entry.max_record as usize)
            .max()
            .unwrap_or(0);
        let mut rec = vec![0u8; max];
        let mut scratch = Scratch::default();
        let mut ctl_buf = vec![0u8; control::PACKET_MAX];
        let mut lane_rec = Vec::new();
        if !self.ready {
            self.ready = true;
            let mut ob = Outbox {
                up: &mut self.up,
                ports: self.ports,
                lanes: &mut self.lanes,
                ctl: &self.ctl,
                link: self.link.as_ref(),
            };
            h.start(&mut ob);
            self.ctl
                .send(&[control::READY], &[])
                .map_err(|_| ServeError::Protocol("the runtime is gone"))?;
        }
        loop {
            let mut progressed = false;
            // Control first: STOP and end of file end the loop.
            loop {
                match self.ctl.try_recv(&mut ctl_buf) {
                    Ok(Recv::Packet(n, fds)) => {
                        progressed = true;
                        let pkt = ctl_buf[..n].to_vec();
                        if !self.on_control(&pkt, fds, h)? {
                            return Ok(());
                        }
                    }
                    Ok(Recv::Empty) => break,
                    Ok(Recv::Closed) => return Ok(()),
                    Err(_) => return Err(ServeError::Protocol("the control socket failed")),
                }
            }
            progressed |= self.take_links(h)?;
            progressed |= self.flush_owed()?;
            // Port records, then calls.
            for i in 0..self.table.len() {
                if i < self.ports {
                    for _ in 0..RECORD_BURST {
                        if !h.takes(i) {
                            break;
                        }
                        let Some(Some(c)) = self.down.get_mut(i) else {
                            break;
                        };
                        let Some(n) = c
                            .pop(&mut rec)
                            .map_err(|_| ServeError::Protocol("a hostile ring"))?
                        else {
                            break;
                        };
                        progressed = true;
                        if c.take_room_waiting() {
                            let _ = self.ctl.send(&[control::RING, i as u8, dir::DOWN], &[]);
                        }
                        let mut ob = Outbox {
                            up: &mut self.up,
                            ports: self.ports,
                            lanes: &mut self.lanes,
                            ctl: &self.ctl,
                            link: self.link.as_ref(),
                        };
                        h.record(i, &rec[..n], &mut ob);
                    }
                    if let Some(how) = self.ending[i] {
                        let Some(Some(c)) = self.down.get_mut(i) else {
                            continue;
                        };
                        // The END followed the ring's last record: an empty
                        // ring now is the input's end.
                        if !c
                            .ready()
                            .map_err(|_| ServeError::Protocol("a hostile ring"))?
                        {
                            self.ending[i] = None;
                            progressed = true;
                            let mut ob = Outbox {
                                up: &mut self.up,
                                ports: self.ports,
                                lanes: &mut self.lanes,
                                ctl: &self.ctl,
                                link: self.link.as_ref(),
                            };
                            h.ended(i, how == control::end::CUT, &mut ob);
                        }
                    }
                    continue;
                }
                let Some(Some(c)) = self.down.get_mut(i) else {
                    continue;
                };
                let Some(n) = c
                    .pop(&mut rec)
                    .map_err(|_| ServeError::Protocol("a hostile ring"))?
                else {
                    continue;
                };
                progressed = true;
                if c.take_room_waiting() {
                    let _ = self.ctl.send(&[control::RING, i as u8, dir::DOWN], &[]);
                }
                let Some(&(contract, at)) = self.contracts.iter().find(|&&(_, at)| at == i) else {
                    return Err(ServeError::Protocol("a call on no contract's ring"));
                };
                self.answer_call(contract, at, &rec[..n], h, &mut scratch)?;
            }
            // Dynamic lanes.
            for k in 0..self.lanes.len() {
                let key = self.lanes[k].key;
                let need = self.lanes[k].down.max_record() as usize;
                if lane_rec.len() < need {
                    lane_rec.resize(need, 0);
                }
                for _ in 0..RECORD_BURST {
                    if !h.takes_lane(key) {
                        break;
                    }
                    let taken =
                        self.lanes[k].take(&mut lane_rec, &self.ctl, |rec| h.account(key, rec))?;
                    let Some((n, item)) = taken else {
                        break;
                    };
                    progressed = true;
                    let mut ob = Outbox {
                        up: &mut self.up,
                        ports: self.ports,
                        lanes: &mut self.lanes,
                        ctl: &self.ctl,
                        link: self.link.as_ref(),
                    };
                    h.lane_record(key, &lane_rec[..n], item.as_ref(), &mut ob);
                }
            }
            let polled = {
                let mut ob = Outbox {
                    up: &mut self.up,
                    ports: self.ports,
                    lanes: &mut self.lanes,
                    ctl: &self.ctl,
                    link: self.link.as_ref(),
                };
                h.poll(&mut ob)
            };
            if let Some(why) = h.failed() {
                return Err(ServeError::Failed(why));
            }
            if progressed || polled == Poll::Busy {
                continue;
            }
            let holding = polled == Poll::Holding;
            // Asleep until a doorbell or a control packet: say so on every
            // ring this side consumes, look once more, then wait.
            // A ring the handler does not take from now is not waited on:
            // its records wait for the handler, which says when to look
            // again through its beat or its own descriptor. Nor is one whose
            // next record waits for room for its note.
            for (i, c) in self.down.iter().enumerate() {
                if let Some(c) = c {
                    if i >= self.ports || h.takes(i) {
                        c.set_waiting();
                    }
                }
            }
            for l in &self.lanes {
                if h.takes_lane(l.key) && l.starved.is_none() {
                    l.down.set_waiting();
                }
            }
            let mut ready = false;
            for (i, c) in self.down.iter_mut().enumerate() {
                if let Some(c) = c {
                    if i < self.ports && !h.takes(i) {
                        continue;
                    }
                    ready |= c
                        .ready()
                        .map_err(|_| ServeError::Protocol("a hostile ring"))?;
                }
            }
            for l in &mut self.lanes {
                if !h.takes_lane(l.key) || l.starved.is_some() {
                    continue;
                }
                ready |= l
                    .down
                    .ready()
                    .map_err(|_| ServeError::Protocol("a hostile lane ring"))?;
            }
            // What a full ring holds back (an owed answer, a record the
            // handler holds, a lane's note) waits for the runtime to free
            // room: say so on every ring this side produces into that the
            // runtime has not drained, then try once more, then wait for its
            // doorbell.
            let starved = self.lanes.iter().any(|l| l.starved.is_some());
            let mut holding = holding || !self.owed.is_empty() || starved;
            let mut room_rung = false;
            if holding && !ready {
                for p in self.up.iter().flatten() {
                    if !p.drained() {
                        p.set_room_waiting();
                        room_rung = true;
                    }
                }
                for l in &self.lanes {
                    if !l.up.drained() {
                        l.up.set_room_waiting();
                        room_rung = true;
                    }
                }
                ready |= self.flush_owed()?;
                ready |= self
                    .lanes
                    .iter()
                    .any(|l| l.starved.is_some_and(|note| l.up.takes_note(note)));
                let polled = {
                    let mut ob = Outbox {
                        up: &mut self.up,
                        ports: self.ports,
                        lanes: &mut self.lanes,
                        ctl: &self.ctl,
                        link: self.link.as_ref(),
                    };
                    h.poll(&mut ob)
                };
                ready |= polled == Poll::Busy;
                holding = polled == Poll::Holding || !self.owed.is_empty() || starved;
            }
            if !ready {
                // Held back with no ring to ring it (the handler holds
                // something for its own reasons): retried on a short beat.
                let wake = h.wake();
                let beat = if holding && !room_rung {
                    wake.within.min(Duration::from_millis(1))
                } else {
                    wake.within
                };
                let mut fds = vec![Some(self.ctl.raw()), wake.fd];
                fds.extend(self.link.iter().flat_map(crate::link::Link::fds).map(Some));
                control::wait_any(&fds, beat);
            }
            for c in self.down.iter().flatten() {
                c.clear_waiting();
            }
            for l in &self.lanes {
                l.down.clear_waiting();
            }
            for p in self.up.iter().flatten() {
                p.clear_room_waiting();
            }
            for l in &self.lanes {
                l.up.clear_room_waiting();
            }
        }
    }

    /// Hand the handler every record still on the port rings from the
    /// runtime, whatever [`Handler::takes`] says: for a provider that must
    /// act on every record committed to it before it exits (a file sink
    /// closing its file), called once [`Provider::serve`] has returned.
    pub fn drain_ports(&mut self, h: &mut impl Handler) -> Result<(), ServeError> {
        let max = self
            .table
            .iter()
            .map(|le| le.entry.max_record as usize)
            .max()
            .unwrap_or(0);
        let mut rec = vec![0u8; max];
        for i in 0..self.ports {
            loop {
                let Some(Some(c)) = self.down.get_mut(i) else {
                    break;
                };
                let Some(n) = c
                    .pop(&mut rec)
                    .map_err(|_| ServeError::Protocol("a hostile ring"))?
                else {
                    break;
                };
                let mut ob = Outbox {
                    up: &mut self.up,
                    ports: self.ports,
                    lanes: &mut self.lanes,
                    ctl: &self.ctl,
                    link: self.link.as_ref(),
                };
                h.record(i, &rec[..n], &mut ob);
            }
        }
        Ok(())
    }

    /// Parse one call off contract `contract`'s ring (entry `at`), have the
    /// handler answer it, and owe the answer.
    fn answer_call(
        &mut self,
        contract: u16,
        at: usize,
        rec: &[u8],
        h: &mut impl Handler,
        b: &mut Scratch,
    ) -> Result<(), ServeError> {
        let Scratch { out, room, answer } = b;
        let sc = served(contract).ok_or(ServeError::Protocol("a call on no served contract"))?;
        // The opcode sits at bytes 8..12 whatever the framing after it.
        let opcode = rec
            .get(8..12)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
            .ok_or(ServeError::Protocol("a malformed call"))?;
        let span = sc.span(opcode);
        let d = span.map_or(Span::None, |(d, _)| d);
        let Some(c) = CallHead::parse(rec, d) else {
            return Err(ServeError::Protocol("a malformed call"));
        };
        let head = c.head;
        let reply = match span {
            Some((d, max)) if head.contract == contract && c.data_len <= max => {
                let call = Call {
                    contract,
                    opcode: head.opcode,
                    handle: head.handle,
                    caller: head.caller,
                    admitted: head.admitted,
                    arg: c.arg,
                    data_dir: d,
                    data_len: c.data_len,
                    data: c.data,
                };
                out.clear();
                out.extend_from_slice(c.arg);
                room.clear();
                if moves_out(d) {
                    room.resize(c.data_len, 0);
                    if moves_in(d) {
                        room.copy_from_slice(c.data);
                    }
                }
                let r = if matches!(d, Span::None) {
                    let (rc, len) = h.call(&call, out);
                    Reply {
                        rc,
                        out_len: len,
                        data_len: 0,
                    }
                } else {
                    h.call_data(&call, out, room)
                };
                let erange = r.rc == fluxor_abi::answer::SHORT_BUFFER;
                Reply {
                    rc: r.rc,
                    out_len: r.out_len.min(c.arg.len()),
                    data_len: if !moves_out(d) {
                        0
                    } else if erange {
                        r.data_len
                    } else {
                        r.data_len.min(c.data_len)
                    },
                }
            }
            Some(_) => Reply {
                rc: fluxor_abi::answer::INVALID,
                out_len: 0,
                data_len: 0,
            },
            None => Reply {
                rc: fluxor_abi::answer::UNKNOWN_OP,
                out_len: 0,
                data_len: 0,
            },
        };
        let sent = reply.data_len.min(room.len());
        frame::encode_answer(
            head.call,
            reply.rc,
            &out[..reply.out_len],
            reply.data_len,
            &room[..sent],
            answer,
        );
        self.owed.push_back((at + 1, answer.clone()));
        self.flush_owed()?;
        Ok(())
    }

    /// Commit owed answers while their rings have room. `true` when any
    /// went.
    fn flush_owed(&mut self) -> Result<bool, ServeError> {
        let mut any = false;
        while let Some((at, rec)) = self.owed.front() {
            let Some(Some(p)) = self.up.get_mut(*at) else {
                return Err(ServeError::Protocol("an answer for no ring"));
            };
            match p.push(rec) {
                Ok(()) => {
                    any = true;
                    if p.take_waiting() {
                        let _ = self.ctl.send(&[control::RING, *at as u8, dir::UP], &[]);
                    }
                    self.owed.pop_front();
                }
                Err(Push::Full) => break,
                Err(_) => return Err(ServeError::Protocol("an answer the ring refuses")),
            }
        }
        Ok(any)
    }

    /// Whether the lane ended by the runtime's ordered stop (`STOP`). A lane
    /// that ends otherwise — its runtime gone at once, killed or crashed —
    /// is the provider's to treat as a crash: what it holds on the host is
    /// left for its next start (or another instance's) to reconcile, as it
    /// would be had the provider been killed with the runtime.
    pub fn stop_asked(&self) -> bool {
        self.stop_asked
    }

    /// Receive on `link`, the links the spawner hands this provider
    /// ([`crate::link::Link::given`]). Each reaches [`Handler::linked`], and
    /// then what its peer sends: `OWNER` and `OWNER_GONE` at
    /// [`Handler::owner`] and [`Handler::owner_gone`], the rest at
    /// [`Handler::peer_record`]. A link that ends, its peer's end closed or
    /// the spawner having handed a fresh one because the peer started
    /// again, takes every owner told on it with it, each reaching
    /// [`Handler::owner_gone`], and then reaches [`Handler::unlinked`].
    pub fn receive_link(&mut self, link: crate::link::Link) {
        self.link = Some(link);
    }

    /// The link at `at` that the handler was told of has ended, and is
    /// held no more.
    fn unlink(&mut self, at: u8, h: &mut impl Handler) {
        let bit = 1u8 << at;
        if self.linked & bit == 0 {
            return;
        }
        self.linked &= !bit;
        self.link_owners.retain(|&(on, s, g)| {
            if on == at {
                h.owner_gone(s, g);
            }
            on != at
        });
        let mut ob = Outbox {
            up: &mut self.up,
            ports: self.ports,
            lanes: &mut self.lanes,
            ctl: &self.ctl,
            link: self.link.as_ref(),
        };
        h.unlinked(at, &mut ob);
    }

    /// Take the links the spawner has handed, then what each link's peer
    /// has sent. `true` when anything arrived.
    fn take_links(&mut self, h: &mut impl Handler) -> Result<bool, ServeError> {
        let Some(l) = self.link.as_mut() else {
            return Ok(false);
        };
        let fresh = l.renew() | (l.held() & !self.linked);
        if l.broken() {
            return Err(ServeError::Protocol(
                "a link from the spawner could not be taken",
            ));
        }
        // Every fresh link stays out of the handler's reach until it has
        // heard the end of the one before: what it sends on that news is
        // for no peer.
        let ends: Vec<(u8, Control)> = crate::link::places(fresh)
            .filter_map(|at| l.take(at).map(|end| (at, end)))
            .collect();
        for &(at, _) in &ends {
            if self.linked & (1u8 << at) != 0 {
                crate::info!("[link] the peer at {at} started again");
            }
            self.unlink(at, h);
        }
        for (at, end) in ends {
            if let Some(l) = self.link.as_mut() {
                l.put(at, end);
            }
            self.linked |= 1u8 << at;
            crate::info!("[link] linked to the peer at {at}");
            let mut ob = Outbox {
                up: &mut self.up,
                ports: self.ports,
                lanes: &mut self.lanes,
                ctl: &self.ctl,
                link: self.link.as_ref(),
            };
            h.linked(at, &mut ob);
        }
        let mut any = fresh != 0;
        for at in crate::link::places(self.linked) {
            any |= self.take_from(at, h)?;
        }
        Ok(any)
    }

    /// Take what the peer at `at` has sent, at most [`RECORD_BURST`]
    /// messages. A malformed owner fact is dropped with a log line; any
    /// other message this side cannot take ends the serve, since the two
    /// sides no longer agree on what was said, and only another start brings
    /// a fresh link. `true` when anything arrived.
    fn take_from(&mut self, at: u8, h: &mut impl Handler) -> Result<bool, ServeError> {
        use fluxor_contracts::host_lane::link;
        let mut buf = [0u8; control::PACKET_MAX];
        for taken in 0..RECORD_BURST {
            let Some(peer) = self.link.as_ref().and_then(|l| l.peer(at)) else {
                return Ok(taken > 0);
            };
            let (n, mut fds) = match peer.try_recv(&mut buf) {
                Ok(Recv::Packet(n, fds)) => (n, fds),
                Ok(Recv::Empty) => return Ok(taken > 0),
                Ok(Recv::Closed) => {
                    crate::warn!(
                        "[link] the peer at {at} is gone, and what it told with it, until the \
                         spawner links it again"
                    );
                    if let Some(l) = self.link.as_mut() {
                        l.drop_peer(at);
                    }
                    self.unlink(at, h);
                    return Ok(true);
                }
                Err(_) => return Err(ServeError::Link(at, "a message could not be taken whole")),
            };
            let pkt = &buf[..n];
            match pkt.first() {
                Some(&link::OWNER) => match OwnerFact::parse(pkt) {
                    Some(fact) if fds.len() <= link::OWNER_HANDLES_MAX => {
                        let key = (at, fact.slot, fact.generation);
                        if !self.link_owners.contains(&key) {
                            self.link_owners.push(key);
                        }
                        h.owner(fact, fds.pop());
                    }
                    _ => crate::warn!("[link] a malformed OWNER dropped"),
                },
                Some(&link::OWNER_GONE) => match link::parse_owner_gone(pkt) {
                    Some((s, g)) => {
                        self.link_owners.retain(|o| *o != (at, s, g));
                        h.owner_gone(s, g);
                    }
                    None => crate::warn!("[link] a malformed OWNER_GONE dropped"),
                },
                _ => {
                    let handle = fds.pop();
                    if !fds.is_empty() {
                        return Err(ServeError::Link(at, "a message with more than one handle"));
                    }
                    let mut ob = Outbox {
                        up: &mut self.up,
                        ports: self.ports,
                        lanes: &mut self.lanes,
                        ctl: &self.ctl,
                        link: self.link.as_ref(),
                    };
                    h.peer_record(at, pkt, handle, &mut ob)
                        .map_err(|why| ServeError::Link(at, why))?;
                }
            }
        }
        Ok(true)
    }

    /// Send records to the runtime outside a handler.
    pub fn outbox(&mut self) -> Outbox<'_> {
        Outbox {
            up: &mut self.up,
            ports: self.ports,
            lanes: &mut self.lanes,
            ctl: &self.ctl,
            link: self.link.as_ref(),
        }
    }
}
