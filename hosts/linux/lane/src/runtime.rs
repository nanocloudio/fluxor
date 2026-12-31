//! The runtime's end of a lane: ask the spawner for the provider, check
//! what it says it is, hand it its rings, and move records and calls
//! across.
//!
//! The runtime never starts a provider itself: it names the provider's
//! record by reference and hands the spawner the provider's end of the
//! lane ([`crate::spawner::Client::spawn`]); the spawner starts it from a
//! record of its own, and ends it on the runtime's word, by the child id it
//! issued.
//!
//! Nothing here blocks for long. Starting a provider waits for its `HELLO`,
//! and then for its `READY`, each up to [`Spec::hello_timeout`]; a call
//! waits for its answer only as long as the caller allows, then answers
//! `RETRY` and is collected by the identical repeat — the key vault's
//! resumable rule.
//!
//! ## Calls
//!
//! Two modules stand behind a call. Its *caller* ([`CallReq::caller`]) is
//! the module the provider sees: the handles it opens are that module's.
//! Its *requester* ([`CallReq::requester`]) is the module waiting for the
//! answer. They are one module, unless the caller is a layer passing on a
//! workload's call (`owner_fs`): then every workload's calls have one
//! caller, and the requester tells them apart.
//!
//! A call is keyed on both, the contract, the opcode, the handle and the
//! SHA-256 of its `arg`, its `data` span's length and, when the span moves
//! in, the span's bytes. So a module collects the answers to its own calls
//! only, whoever else makes the same call.
//!
//! Each requester has at most one call in flight per contract. A different
//! call from a requester whose call is still out is refused and starts
//! nothing, as is one the lane has no room for: [`CALLS_IN_FLIGHT`] calls
//! of its contract are out, or the contract's ring is full. The refusal is
//! the contract's own word for it ([`ServedContract::refusal`]): `RETRY` for
//! `fs`, whose `BUSY` is a failure of the call, and `BUSY` for the others. A
//! `BUSY` the provider answers is passed on as any answer is. A requester
//! refused for want of a slot keeps its place: a slot goes to whoever has asked longest, so
//! callers that ask again as soon as they are answered starve nobody. One
//! that stops asking loses its place after [`CALL_IDLE`].
//!
//! A call nobody repeats for [`CALL_IDLE`] is abandoned, and holds up
//! nobody but its requester meanwhile. A caller that is gone
//! ([`Lane::caller_gone`]) has its calls dropped and the provider told; a
//! requester that is gone ([`Lane::tick`]) has its calls dropped. A handle
//! minted for a call that is never collected is destroyed at the provider,
//! so nothing holds it.
//!
//! `fs::CLOSE` is never refused: the kernel has dropped the handle by the
//! time it is answered, so nobody could ask again. It abandons its
//! requester's call on that handle, is sent as soon as the ring has room,
//! and answers 0 unless the provider's answer comes within the wait.
//!
//! **What `RETRY` does not say.** It answers both a call not started and one
//! sent but not yet answered, and a caller cannot tell which. A sent call
//! takes effect whether or not it is collected. A caller that gives up a
//! sent `fs` `READ` or `WRITE` has moved the file's offset (and written the
//! bytes), and must `SEEK` before it goes on.
//!
//! ## Owners and dynamic lanes
//!
//! A provider that takes them ([`control::wants`]) is handed dynamic lanes,
//! each a ring pair of its own, as the kernel attaches them
//! ([`Lane::lane_add`]); their records cross like port records, never as
//! calls. A provider that realises an owner a call admitted reports it
//! realised or failed (`OWNER_EVENT`, [`Lane::take_owner_events`]).
//!
//! What each dynamic lane has open is kept here as the provider notes it
//! ([`crate::open_set`]), with the sockets it gave to hold. Once a provider
//! has ended ([`Lane::ended`]) the caller takes what it left on each lane
//! ([`Lane::lane_leave`]), and hands what is still open to the next
//! ([`Lane::lane_resume`]).

use std::collections::VecDeque;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::time::{Duration, Instant};

use fluxor_abi::answer;
use fluxor_contracts::channel_table::Entry;

use fluxor_contracts::host_lane::call::Span;

use crate::control::{
    self, dir, metrics, wants, Control, Gate, Hello, ItemMsg, LaneEntry, LaneMsg, OwnerEvent, Recv,
};
use crate::frame::{self, moves_in, moves_out, CallHead, Caller};
use crate::open_set::{self, Note, OpenSet};
use crate::ring::{self, Consumer, Popped, Producer, Push};
use crate::served::{served, ServedContract};
use crate::spawn;
use crate::spawner::{self, refused, RecordRef, SpawnError};

/// Control messages one [`Lane::poll_control`] reads at most.
pub const CONTROL_PER_POLL: usize = 64;

/// Calls of one contract a lane holds out at once, across every module.
/// Counted for each contract, as each has its own ring: many workloads'
/// `fs` calls never refuse the node's `host_mount`.
pub const CALLS_IN_FLIGHT: usize = 16;

/// How long a call nobody repeats is kept.
pub const CALL_IDLE: Duration =
    Duration::from_millis(fluxor_abi::contracts::key_vault::sign::JOB_IDLE_MS);

/// Items a provider's dynamic lanes have open at once. One that states more
/// is not keeping its word, and its lane closes.
pub const ITEMS_MAX: usize = 1 << 17;

/// Notes one [`Lane::lane_recv`] reads at most on its way to an event.
pub const NOTES_PER_RECV: usize = 256;

/// How long a control message waits for a provider that does not read the
/// ones before it: the lane then closes.
const SEND_WAIT: Duration = Duration::from_secs(1);

/// How long a stopping provider is given to exit before it is killed.
const STOP_GRACE: Duration = Duration::from_millis(fluxor_contracts::host_lane::STOP_GRACE_MS);

/// What a lane is started from.
#[derive(Clone)]
pub struct Spec {
    /// The reference of the provider's record, as the spawner holds it:
    /// everything that decides what runs (binary, pin, privileges,
    /// arguments, environment, identity) is the spawner's.
    pub record: RecordRef,
    /// The module instance the provider stands behind, for statement.
    pub instance: u16,
    /// What the runtime tells it of its own ([`crate::provider::told`]):
    /// words of [`spawner::RUNTIME_TOLD`] alone.
    pub told: String,
    /// The port channels, index = port pair.
    pub ports: Vec<Entry>,
    /// Per port, the bytes each of its rings holds at least: what the graph
    /// edges behind it buffer, so a bulk stream crosses in one exchange. A
    /// port past the end of the list gets the least its records allow
    /// (`ring::capacity_for`).
    pub ring_bytes: Vec<usize>,
    /// The contracts the provider must serve.
    pub contracts: Vec<u16>,
    /// How long the spawner has to start the provider, the provider to say
    /// `HELLO`, and again, once accepted, to say `READY`.
    pub hello_timeout: Duration,
    /// The most dynamic lanes this lane carries; 0 for none.
    pub lanes: usize,
}

/// Why a lane did not open.
#[derive(Debug)]
pub enum OpenError {
    /// No spawner client is installed in this process.
    NoSpawner,
    /// No provider binary for the record, as the spawner says.
    Absent(String),
    /// The binary is not the one the node image pins, as the spawner says.
    Unpinned(String),
    /// The spawner refused otherwise ([`refused`]), or its session is over.
    Spawn(SpawnError),
    /// The control channel could not be made.
    Channel(std::io::Error),
    /// A contract no lane can carry.
    Unserved(u16),
    /// The provider exited, said something other than `HELLO`, or said
    /// nothing in time.
    Hello(&'static str),
    /// It said `HELLO`, and what it said does not match ([`control::refuse`]).
    Refused(u8),
    /// It said `UNABLE`: it cannot serve as started, for the reason given.
    Unable(String),
    /// Accepted, it exited, broke the protocol, or did not say `READY` in
    /// time.
    Ready(&'static str),
    /// The rings could not be made or handed over.
    Rings(std::io::Error),
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OpenError::NoSpawner => write!(f, "no spawner serves this process"),
            OpenError::Absent(why) => write!(f, "{why}"),
            OpenError::Unpinned(why) => write!(f, "{why}"),
            OpenError::Spawn(e) => write!(f, "the provider did not start: {e}"),
            OpenError::Channel(e) => write!(f, "the lane's channel: {e}"),
            OpenError::Unserved(c) => write!(f, "contract {c:#06x} is not one a lane carries"),
            OpenError::Hello(why) => write!(f, "no HELLO from the provider: {why}"),
            OpenError::Refused(r) => write!(
                f,
                "the provider's HELLO does not match: {}",
                match *r {
                    control::refuse::DIGEST => "it speaks another lane protocol",
                    control::refuse::CONTRACTS => "it serves other contracts",
                    control::refuse::TABLE => "its channel table differs",
                    control::refuse::LANES => "it takes no dynamic lanes",
                    _ => "protocol",
                }
            ),
            OpenError::Unable(why) => write!(f, "the provider cannot serve: {why}"),
            OpenError::Ready(why) => write!(f, "no READY from the provider: {why}"),
            OpenError::Rings(e) => write!(f, "the rings could not be handed over: {e}"),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Key {
    /// The caller, as the provider sees it.
    slot: u16,
    generation: u32,
    /// Who waits for the answer: `(slot, generation)`.
    requester: (u16, u32),
    contract: u16,
    opcode: u32,
    handle: i32,
    arg: [u8; 32],
}

enum State {
    Sent,
    /// `(rc, out, the span's answered length, the span bytes sent back)`.
    Answered(i32, Vec<u8>, usize, Vec<u8>),
}

struct Pending {
    id: u32,
    key: Key,
    /// The owner the requester ran as, opaque to the lane.
    owner: u64,
    state: State,
    touched: Instant,
    /// A call the lane made itself (a destroy for a handle nobody
    /// collected): its answer is discarded.
    internal: bool,
    /// A call its caller abandoned while it was out: nobody collects its
    /// answer, and a handle it mints is destroyed when it arrives.
    orphan: bool,
}

impl Pending {
    /// A call a caller may still collect.
    fn collectable(&self) -> bool {
        !self.internal && !self.orphan
    }
}

/// A requester refused for want of a slot, and when it last asked.
struct Waiting {
    requester: (u16, u32),
    contract: u16,
    asked: Instant,
}

/// One call, as the runtime hands it over.
#[derive(Clone, Copy, Debug)]
pub struct CallReq {
    /// The module the provider is told is calling.
    pub caller: Caller,
    /// The module the caller passes the call on for, `(slot, generation)`;
    /// `None` when the caller itself waits for the answer.
    pub requester: Option<(u16, u32)>,
    /// The owner the requester runs as, opaque to the lane; what
    /// [`Lane::owner_gone`] names.
    pub owner: u64,
    pub contract: u16,
    pub opcode: u32,
    pub handle: i32,
    /// The owner the kernel admitted for the call, `(slot, generation)`.
    pub admitted: Option<(u16, u32)>,
}

impl CallReq {
    /// The module waiting for the answer.
    fn requester(&self) -> (u16, u32) {
        self.requester
            .unwrap_or((self.caller.slot, self.caller.generation))
    }
}

/// What a call answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Answer {
    pub rc: i32,
    /// Bytes of the `data` span written back; with `rc` = `SHORT_BUFFER`, the
    /// length the answer needs when the span was short (what fitted is
    /// written).
    pub data_len: usize,
}

/// A dynamic lane, runtime side.
struct RtLane {
    key: u8,
    owner: (u16, u32),
    down: Producer,
    up: Consumer,
    /// What the provider has open for the lane's consumer.
    open: OpenSet,
    /// How far the provider has noted the DOWN ring read.
    taken: u64,
    /// The owner is freed: nothing is open for it, whatever is still said.
    forgotten: bool,
    /// Its events cannot go on ([`Lane::lane_blocked`]).
    blocked: bool,
}

/// What a provider that has ended left of a dynamic lane.
#[derive(Debug, Default)]
pub struct Left {
    /// The events it had committed and nobody has read, in order.
    pub events: VecDeque<Vec<u8>>,
    /// The commands it had not taken, in order.
    pub commands: VecDeque<Vec<u8>>,
    /// What it had open, as of the last of those events.
    pub open: OpenSet,
}

/// Where a lane stands with what an earlier provider left open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Handing {
    /// None was handed on, or all of it is taken up.
    Done,
    /// Some has been handed on.
    Begun,
    /// All of it has, and the provider has not yet said that it took it up.
    Asked,
}

/// A provider the spawner started for a lane: its child id and the host's
/// process id, stated.
#[derive(Clone, Copy, Debug)]
struct Started {
    child: u32,
    process: u32,
}

/// An open lane.
pub struct Lane {
    /// The spawner session that started the provider.
    client: &'static spawner::Client,
    child: Option<Started>,
    ctl: Control,
    table: Vec<LaneEntry>,
    ports: usize,
    contracts: Vec<(ServedContract, usize)>,
    down: Vec<Option<Producer>>,
    up: Vec<Option<Consumer>>,
    /// Per port, its records from the provider cannot go on
    /// ([`Lane::port_blocked`]).
    up_blocked: Vec<bool>,
    calls: Vec<Pending>,
    /// Requesters refused for want of a slot, longest waiting first.
    waiting: Vec<Waiting>,
    /// Destroys the ring had no room for, oldest first: `(contract, handle,
    /// caller)`, sent as it has.
    owed: VecDeque<(u16, i32, Caller)>,
    next_call: u32,
    closed: bool,
    scratch: Vec<u8>,
    rx: Vec<u8>,
    incarnation: [u8; 16],
    wants: u8,
    lanes_cap: usize,
    lanes: Vec<RtLane>,
    /// Per port, how the provider ended its output ([`control::end`]),
    /// once it has.
    up_ended: Vec<Option<u8>>,
    /// Per port, whether this side has ended its input.
    down_ended: Vec<bool>,
    /// The provider asked to settle.
    settle: bool,
    /// The run's status, as the provider said it.
    exit: Option<i32>,
    /// Owner events the provider sent, oldest first, not yet taken.
    owner_events: Vec<OwnerEvent>,
    /// A `METRICS` ask is unanswered.
    metrics_asked: bool,
    /// The readings of the last answer, not yet taken.
    metrics: Vec<metrics::Reading>,
    /// A call was answered since [`Lane::take_answered`] last looked.
    answered: bool,
    handing: Handing,
    /// The spawner has been told to end the provider of this closed lane.
    ending: bool,
    /// The provider is gone, and all it said is read.
    ended: bool,
}

/// The table a spec states: its ports both ways, then each contract's call
/// and answer entries.
pub fn table_of(ports: &[Entry], contracts: &[u16]) -> Result<Vec<LaneEntry>, OpenError> {
    let mut table: Vec<LaneEntry> = ports
        .iter()
        .map(|&entry| LaneEntry {
            entry,
            dirs: dir::BOTH,
        })
        .collect();
    for &c in contracts {
        let s = served(c).ok_or(OpenError::Unserved(c))?;
        table.extend_from_slice(&s.entries());
    }
    Ok(table)
}

/// How many leading bytes of `taken` cross the lane as one record on a
/// channel framed as `e`, or `None` when `taken` cannot begin with one.
///
/// What the runtime takes off a graph channel is one unit of that channel:
/// a whole record of a ring framed as `e`, or a mailbox edge's record, which
/// is one producer write whatever `e` says. Such a write may carry several
/// of `e`'s records, or, on a byte stream, more than its largest piece, so
/// it crosses as a run of lane records, each cut here:
///
/// - `bytes`: up to `max_record` bytes, as any split of a stream is;
/// - `mailbox`: all of it, refused over `max_record`;
/// - a length framing: the record its header states, refused when the
///   header is short or states a length under itself, over `max_record`
///   or past the end of `taken`.
pub fn first_record(e: &Entry, taken: &[u8]) -> Option<usize> {
    use fluxor_contracts::channel_table::framing;
    let max = e.max_record as usize;
    if taken.is_empty() {
        return None;
    }
    match e.framing {
        framing::BYTES => Some(taken.len().min(max)),
        framing::MAILBOX => (taken.len() <= max).then_some(taken.len()),
        _ => {
            let h = e.header_len();
            let hdr = taken.get(..h)?;
            let want = usize::try_from(e.record_len(hdr)).ok()?;
            (want >= h && want <= max && want <= taken.len()).then_some(want)
        }
    }
}

/// The SHA-256 of the provider binary at `path`: what a node image pins
/// for it.
pub fn binary_digest(path: &std::path::Path) -> std::io::Result<[u8; 32]> {
    spawn::digest_of(&spawn::open_binary(path)?)
}

impl Lane {
    /// Have the spawner start the provider and open the lane, or say why
    /// not.
    pub fn open(spec: Spec) -> Result<Lane, OpenError> {
        Lane::open_via(spawner::installed().ok_or(OpenError::NoSpawner)?, spec)
    }

    /// [`Lane::open`] through the spawner session of `client` rather than
    /// the process's installed one.
    pub fn open_via(client: &'static spawner::Client, spec: Spec) -> Result<Lane, OpenError> {
        let table = table_of(&spec.ports, &spec.contracts)?;
        let (ctl, theirs) = Control::pair().map_err(OpenError::Channel)?;
        ctl.limit_sends(SEND_WAIT).map_err(OpenError::Channel)?;
        let started = client
            .spawn(
                spec.record,
                spec.instance,
                &spec.told,
                &theirs,
                spec.hello_timeout,
            )
            .map_err(|e| match e {
                SpawnError::Refused(refused::ABSENT, why) => OpenError::Absent(why),
                SpawnError::Refused(refused::PIN, why) => OpenError::Unpinned(why),
                e => OpenError::Spawn(e),
            })?;
        drop(theirs);
        let mut lane = Lane {
            client,
            child: Some(Started {
                child: started.child,
                process: started.process,
            }),
            ctl,
            table,
            ports: spec.ports.len(),
            contracts: Vec::new(),
            down: Vec::new(),
            up: Vec::new(),
            up_blocked: vec![false; spec.ports.len()],
            calls: Vec::new(),
            waiting: Vec::new(),
            owed: VecDeque::new(),
            next_call: 1,
            closed: false,
            scratch: Vec::new(),
            rx: Vec::new(),
            incarnation: [0; 16],
            wants: 0,
            lanes_cap: spec.lanes.min(usize::from(u16::MAX)),
            lanes: Vec::new(),
            up_ended: vec![None; spec.ports.len()],
            down_ended: vec![false; spec.ports.len()],
            settle: false,
            exit: None,
            owner_events: Vec::new(),
            metrics_asked: false,
            metrics: Vec::new(),
            answered: false,
            handing: Handing::Done,
            ending: false,
            ended: false,
        };
        let mut at = spec.ports.len();
        for &c in &spec.contracts {
            if let Some(s) = served(c) {
                lane.contracts.push((s, at));
                at += 2;
            }
        }
        lane.handshake(&spec.contracts, &spec.ring_bytes, spec.hello_timeout)?;
        lane.await_ready(spec.hello_timeout)?;
        Ok(lane)
    }

    /// Wait for the provider's `READY`: its starting records are then on
    /// its rings ([`Lane::recv`] finds them). What it says before is taken
    /// as it would be later.
    fn await_ready(&mut self, timeout: Duration) -> Result<(), OpenError> {
        let deadline = Instant::now() + timeout;
        let mut buf = [0u8; control::PACKET_MAX];
        loop {
            match self.ctl.try_recv_short(&mut buf) {
                Ok(Recv::Packet(n, _)) if buf[..n] == [control::READY] => return Ok(()),
                Ok(Recv::Packet(n, fds)) => {
                    if !self.on_packet(&buf[..n], fds) {
                        self.close();
                        return Err(OpenError::Ready("it broke the protocol"));
                    }
                }
                Ok(Recv::Empty) => {
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(OpenError::Ready("none within the timeout"));
                    }
                    self.ctl.wait(deadline - now);
                }
                Ok(Recv::Closed) | Err(_) => {
                    self.close();
                    return Err(OpenError::Ready("the provider exited"));
                }
            }
        }
    }

    fn handshake(
        &mut self,
        contracts: &[u16],
        ring_bytes: &[usize],
        timeout: Duration,
    ) -> Result<(), OpenError> {
        let mut buf = vec![0u8; control::PACKET_MAX];
        if !self.ctl.wait(timeout) {
            return Err(OpenError::Hello("none within the timeout"));
        }
        let n = match self.ctl.try_recv(&mut buf) {
            Ok(Recv::Packet(n, _)) if buf.first() == Some(&control::UNABLE) => {
                let why = String::from_utf8_lossy(&buf[1..n]).into_owned();
                return Err(OpenError::Unable(why));
            }
            Ok(Recv::Packet(n, _)) => n,
            Ok(Recv::Closed) => return Err(OpenError::Hello("the provider exited")),
            Ok(Recv::Empty) => return Err(OpenError::Hello("none within the timeout")),
            Err(_) => return Err(OpenError::Hello("the control socket failed")),
        };
        let Some(hello) = Hello::parse(&buf[..n]) else {
            let _ = self
                .ctl
                .send(&[control::REFUSE, control::refuse::PROTOCOL], &[]);
            return Err(OpenError::Refused(control::refuse::PROTOCOL));
        };
        let reason = if hello.digest != crate::PROTOCOL_DIGEST {
            Some(control::refuse::DIGEST)
        } else if hello.contracts != contracts {
            Some(control::refuse::CONTRACTS)
        } else if hello.table != self.table {
            Some(control::refuse::TABLE)
        } else if self.lanes_cap > 0 && hello.wants & wants::LANES == 0 {
            Some(control::refuse::LANES)
        } else {
            None
        };
        if let Some(r) = reason {
            let _ = self.ctl.send(&[control::REFUSE, r], &[]);
            return Err(OpenError::Refused(r));
        }
        // One ring per (entry, dir): DOWN rings this side produces into,
        // UP rings it consumes from.
        let mut rings = Vec::new();
        let mut fds = Vec::new();
        for (i, le) in self.table.iter().enumerate() {
            let max = le.entry.max_record;
            let want = ring_bytes
                .get(i)
                .filter(|_| i < self.ports)
                .copied()
                .unwrap_or(0);
            if le.dirs & dir::DOWN != 0 {
                let (p, fd) = Producer::with_capacity(max, want).map_err(ring_io)?;
                self.down.push(Some(p));
                rings.push((i as u8, dir::DOWN));
                fds.push(fd);
            } else {
                self.down.push(None);
            }
            if le.dirs & dir::UP != 0 {
                let (c, fd) = Consumer::with_capacity(max, want).map_err(ring_io)?;
                self.up.push(Some(c));
                rings.push((i as u8, dir::UP));
                fds.push(fd);
            } else {
                self.up.push(None);
            }
        }
        let accept = control::Accept {
            rings,
            lanes: self.lanes_cap as u16,
        }
        .encode()
        .ok_or(OpenError::Refused(control::refuse::TABLE))?;
        self.incarnation = hello.incarnation;
        self.wants = hello.wants;
        let raw: Vec<RawFd> = fds.iter().map(AsRawFd::as_raw_fd).collect();
        self.ctl.send(&accept, &raw).map_err(OpenError::Rings)?;
        let max = self
            .table
            .iter()
            .map(|le| le.entry.max_record as usize)
            .max()
            .unwrap_or(0);
        self.rx = vec![0u8; max];
        Ok(())
    }

    /// The provider's incarnation, as its `HELLO` stated it: fresh at every
    /// start.
    pub fn incarnation(&self) -> [u8; 16] {
        self.incarnation
    }

    /// The owner events the provider has sent since the last take, oldest
    /// first: owners a call admitted, realised or failed.
    pub fn take_owner_events(&mut self) -> Vec<OwnerEvent> {
        self.poll_control();
        std::mem::take(&mut self.owner_events)
    }

    /// Ask the provider for its telemetry readings (`METRICS`), when it
    /// reports them ([`wants::METRICS`]) and has answered every earlier ask:
    /// whether the ask was sent. The answer arrives at
    /// [`Lane::take_metrics`].
    pub fn ask_metrics(&mut self) -> bool {
        if self.closed || self.metrics_asked || self.wants & wants::METRICS == 0 {
            return false;
        }
        if self.ctl.send(&metrics::ASK, &[]).is_err() {
            self.close();
            return false;
        }
        self.metrics_asked = true;
        true
    }

    /// The readings of the provider's last `METRICS` answer, once; empty
    /// until [`Lane::poll_control`] has read one.
    pub fn take_metrics(&mut self) -> Vec<metrics::Reading> {
        std::mem::take(&mut self.metrics)
    }

    /// The host's process id of the provider while it runs, as the spawner
    /// stated it: for statement and inspection, never to end it.
    pub fn pid(&self) -> Option<u32> {
        self.child.map(|c| c.process)
    }

    /// The spawner's id of the provider while it runs.
    pub fn child(&self) -> Option<u32> {
        self.child.map(|c| c.child)
    }

    /// The control socket: readable when the provider has said something
    /// (a doorbell among it), for the caller's readiness wait.
    pub fn control_fd(&self) -> RawFd {
        self.ctl.raw()
    }

    /// Whether a call was answered since this last looked: its caller,
    /// told to call again, can now collect it.
    pub fn take_answered(&mut self) -> bool {
        core::mem::take(&mut self.answered)
    }

    /// Whether a call was answered since [`Lane::take_answered`] last
    /// looked, leaving the mark for it.
    pub fn answered_pending(&self) -> bool {
        self.answered
    }

    /// Say whether the caller takes nothing off port `i`'s ring from the
    /// provider for now: a record of it is in the caller's hands and cannot
    /// go on, or nothing reads the port. While it does not, what that ring
    /// holds, and what comes on it, is no news ([`Lane::arm_doorbells`]).
    pub fn port_blocked(&mut self, i: usize, blocked: bool) {
        if let Some(b) = self.up_blocked.get_mut(i) {
            *b = blocked;
        }
    }

    /// As [`Lane::port_blocked`], for the events of dynamic lane `key`.
    pub fn lane_blocked(&mut self, key: u8, blocked: bool) {
        if let Some(l) = self.lanes.iter_mut().find(|l| l.key == key) {
            l.blocked = blocked;
        }
    }

    /// Mark this side asleep on every ring the provider produces into, so
    /// its next record rings the doorbell, then look at each once more:
    /// whether a record is already waiting (the caller does not sleep). A
    /// ring whose records cannot go on ([`Lane::port_blocked`]) is left
    /// unmarked and not looked at: the caller reads it on once they can.
    pub fn arm_doorbells(&mut self) -> bool {
        if self.closed {
            return false;
        }
        let mut waiting = false;
        for (i, c) in self.up.iter_mut().enumerate() {
            let Some(c) = c else {
                continue;
            };
            if self.up_blocked.get(i).is_some_and(|&b| b) {
                continue;
            }
            c.set_waiting();
            if !matches!(c.ready(), Ok(false)) {
                c.clear_waiting();
                waiting = true;
            }
        }
        for l in self.lanes.iter_mut().filter(|l| !l.blocked) {
            l.up.set_waiting();
            if !matches!(l.up.ready(), Ok(false)) {
                l.up.clear_waiting();
                waiting = true;
            }
        }
        waiting
    }

    /// Whether the lane has closed: the provider exited or broke the
    /// protocol. Reads the control socket.
    pub fn is_closed(&mut self) -> bool {
        self.poll_control();
        self.closed
    }

    /// Whether the lane is known closed, without reading the control
    /// socket: what that socket holds is news for the caller's next read
    /// (an unread end of file keeps it readable, so a watch on it fires).
    pub fn closed(&self) -> bool {
        self.closed
    }

    /// Read what the provider has sent on the control socket without
    /// waiting: doorbells (nothing to do; rings are read every step) and
    /// end of file, which closes the lane. At most [`CONTROL_PER_POLL`]
    /// messages a call, so a provider that keeps sending cannot hold the
    /// caller; the rest wait for the next.
    pub fn poll_control(&mut self) {
        if self.closed {
            return;
        }
        let mut buf = [0u8; control::PACKET_MAX];
        for _ in 0..CONTROL_PER_POLL {
            match self.ctl.try_recv_short(&mut buf) {
                Ok(Recv::Packet(n, fds)) => {
                    if !self.on_packet(&buf[..n], fds) {
                        self.close();
                        return;
                    }
                }
                Ok(Recv::Empty) => return,
                Ok(Recv::Closed) | Err(_) => {
                    self.close();
                    return;
                }
            }
        }
    }

    /// One packet from the provider: doorbells (nothing to do; rings are
    /// read every step), what it gives to hold and lets go of, and, from a
    /// provider that takes them, ends, a settle and the run's exit. `false`
    /// for a packet the protocol does not allow.
    fn on_packet(&mut self, p: &[u8], fds: Vec<OwnedFd>) -> bool {
        let ends = self.wants & wants::ENDS != 0;
        match p.first() {
            Some(&control::KEEP) => match ItemMsg::parse(control::KEEP, p) {
                Some(m) if fds.len() <= 1 => {
                    self.hold(m, fds.into_iter().next());
                    true
                }
                _ => false,
            },
            Some(&control::LETGO) => match ItemMsg::parse(control::LETGO, p) {
                Some(m) => {
                    if let Some(l) = self.lanes.iter_mut().find(|l| l.key == m.key) {
                        l.open.let_go(m.item);
                    }
                    true
                }
                None => false,
            },
            Some(&control::RESUMED) if self.handing == Handing::Asked && p.len() == 1 => {
                self.handing = Handing::Done;
                true
            }
            Some(&control::RESUMED) => false,
            Some(&control::END) if ends => match (p.get(1), p.get(2), p.get(3), p.len()) {
                (Some(&i), Some(&dir::UP), Some(&how), control::end::LEN)
                    if usize::from(i) < self.ports
                        && (how == control::end::WHOLE || how == control::end::CUT) =>
                {
                    self.up_ended[usize::from(i)].get_or_insert(how);
                    true
                }
                _ => false,
            },
            Some(&control::SETTLE) if ends && p.len() == 1 => {
                self.settle = true;
                true
            }
            Some(&control::EXIT) if ends && p.len() == 5 => {
                self.exit
                    .get_or_insert(i32::from_le_bytes([p[1], p[2], p[3], p[4]]));
                true
            }
            Some(&control::OWNER_EVENT) => match OwnerEvent::parse(p) {
                Some(ev) => {
                    self.owner_events.push(ev);
                    true
                }
                None => false,
            },
            Some(&control::METRICS) if self.metrics_asked => match metrics::parse(p) {
                Some(readings) => {
                    self.metrics_asked = false;
                    self.metrics = readings.collect();
                    true
                }
                None => false,
            },
            Some(&control::METRICS) => false,
            Some(&(control::END | control::SETTLE | control::EXIT | control::READY)) => false,
            _ => true,
        }
    }

    /// Hold what a `KEEP` gave for its item, unless this side cannot: the
    /// host gave it no descriptor for it, it holds as many as it may, or it
    /// is no socket. The item then ends with its provider, and nothing else
    /// is lost.
    fn hold(&mut self, m: ItemMsg, handle: Option<OwnedFd>) {
        let Some(l) = self.lanes.iter_mut().find(|l| l.key == m.key) else {
            return;
        };
        if l.forgotten {
            return;
        }
        let why = match handle {
            None => "no descriptor was left for it",
            Some(_) if !open_set::room() => "as many are held as may be",
            Some(h) if control::socket_protocol(&h).is_none() => "it is no socket",
            Some(h) => {
                l.open.hold(m.item, h);
                return;
            }
        };
        crate::warn!(
            "[lane] item {} of lane {} ends with its provider: {why}",
            m.item,
            m.key
        );
    }

    /// Whether the provider of this closed lane has ended: nothing writes
    /// its rings any more, and all it said has been read. One still running
    /// when its lane closed is ended by force, once. This never waits.
    pub fn ended(&mut self) -> bool {
        if !self.closed || self.ended {
            return self.ended;
        }
        // Its exit is looked for before what it said is read: all of that is
        // there to be read once it has exited.
        let exited = match self.child {
            None => true,
            Some(c) => {
                if !self.ending {
                    self.ending = true;
                    self.client.signal(c.child, spawner::signal::KILL);
                }
                self.client.exited(c.child).is_some()
            }
        };
        let mut buf = [0u8; control::PACKET_MAX];
        loop {
            match self.ctl.try_recv_short(&mut buf) {
                // A lane that closed on a packet it could not allow still
                // takes the good ones after it.
                Ok(Recv::Packet(n, fds)) => {
                    self.on_packet(&buf[..n], fds);
                }
                Ok(Recv::Empty) => {
                    self.ended = exited;
                    return self.ended;
                }
                // A process it had started may hold its end open for a
                // while; one end of file is every end closed.
                Ok(Recv::Closed) | Err(_) => {
                    self.ended = true;
                    return true;
                }
            }
        }
    }

    /// Whether the provider takes ends ([`wants::ENDS`]).
    pub fn takes_ends(&self) -> bool {
        self.wants & wants::ENDS != 0
    }

    /// Whether the provider has ended port `i`'s output. Its last records
    /// may still be on the ring: the output is over once this is true and
    /// [`Lane::recv`] then finds none.
    pub fn output_ended(&self, i: usize) -> bool {
        self.up_ended.get(i).is_some_and(Option::is_some)
    }

    /// Whether the provider ended port `i`'s output short of its whole
    /// ([`control::end::CUT`]).
    pub fn output_cut(&self, i: usize) -> bool {
        self.up_ended.get(i).copied().flatten() == Some(control::end::CUT)
    }

    /// Whether port `i`'s ring from the provider holds no record now.
    pub fn output_drained(&mut self, i: usize) -> bool {
        match self.up.get_mut(i) {
            Some(Some(c)) => !c.ready().unwrap_or(false),
            _ => true,
        }
    }

    /// Whether this side has ended port `i`'s input.
    pub fn input_ended(&self, i: usize) -> bool {
        self.down_ended.get(i).copied().unwrap_or(false)
    }

    /// Whether the provider asked to settle.
    pub fn settle_asked(&self) -> bool {
        self.settle
    }

    /// The run's status, once the provider has said it.
    pub fn exit_status(&self) -> Option<i32> {
        self.exit
    }

    /// End port `i`'s input: no more records follow those committed, and
    /// `cut` says the stream stopped short of its whole. Only to a provider
    /// that takes ends; `INVALID` otherwise, and for no such port.
    pub fn end_input(&mut self, i: usize, cut: bool) -> Result<(), i32> {
        if !self.takes_ends() || i >= self.ports {
            return Err(answer::INVALID);
        }
        if self.closed || self.down_ended[i] {
            return Ok(());
        }
        self.down_ended[i] = true;
        self.ctl
            .send(&[control::END, i as u8, dir::DOWN, how(cut)], &[])
            .map_err(|_| answer::IO_FAILED)
    }

    /// Ask the provider to stop without waiting for it: [`Lane::stop`]
    /// then waits. Lets a runtime ask every provider before it waits for
    /// any.
    pub fn ask_stop(&mut self) {
        if !self.closed {
            let _ = self.ctl.send(&[control::STOP], &[]);
        }
    }

    fn close(&mut self) {
        self.closed = true;
        // Every call out now answers IO_FAILED when its caller comes back for it.
        for p in &mut self.calls {
            if matches!(p.state, State::Sent) {
                p.state = State::Answered(answer::IO_FAILED, Vec::new(), 0, Vec::new());
            }
        }
    }

    /// Port channels on this lane.
    pub fn ports(&self) -> usize {
        self.ports
    }

    /// The table entry of port `i`.
    pub fn port_entry(&self, i: usize) -> Option<&Entry> {
        self.table
            .get(i)
            .filter(|_| i < self.ports)
            .map(|le| &le.entry)
    }

    /// The longest record port `i`'s ring takes now, 0 when full: closed, or
    /// with no such port, the lane takes none. The provider only frees room,
    /// so a record up to this long is taken when it is sent next, and the
    /// room left then is at least this less what the record takes of the
    /// ring ([`ring::footprint`]).
    pub fn room(&self, i: usize) -> usize {
        if self.closed || i >= self.ports {
            return 0;
        }
        match self.down.get(i) {
            Some(Some(p)) => p.view().longest(),
            _ => 0,
        }
    }

    /// [`Lane::room`], for a caller that has a record of `len` bytes to send
    /// and leaves it where it waits when there is less: the provider then
    /// rings once it has freed some. A ring whose index is not one a
    /// provider could have written closes the lane, as a send into it does.
    pub fn ask_room(&mut self, i: usize, len: usize) -> usize {
        let room = self.room(i);
        if room >= len || self.closed || i >= self.ports {
            return room;
        }
        let Some(Some(p)) = self.down.get_mut(i) else {
            return 0;
        };
        p.set_room_waiting();
        // A spoilt index reads as a full ring, which would be waited for in
        // vain: to commit nothing is to have the index checked alone.
        if p.commit(None, None) == Err(Push::Hostile) {
            self.close();
            return 0;
        }
        // Room freed before the mark could be seen rang nobody.
        let room = self.room(i);
        if room >= len {
            if let Some(Some(p)) = self.down.get(i) {
                p.clear_room_waiting();
            }
        }
        room
    }

    /// Commit `rec` to the provider on port `i`. `Err(Push::Full)` leaves
    /// the overload decision to the caller.
    pub fn send(&mut self, i: usize, rec: &[u8]) -> Result<(), SendError> {
        if self.closed {
            return Err(SendError::Closed);
        }
        if i >= self.ports {
            return Err(SendError::NoPort);
        }
        self.push_down(i, rec)
    }

    fn push_down(&mut self, i: usize, rec: &[u8]) -> Result<(), SendError> {
        let Some(Some(p)) = self.down.get_mut(i) else {
            return Err(SendError::NoPort);
        };
        match push_or_wait(p, rec) {
            Ok(()) => {}
            Err(Push::Full) => return Err(SendError::Full),
            Err(Push::TooBig) => return Err(SendError::TooBig),
            Err(Push::Hostile) => {
                self.close();
                return Err(SendError::Closed);
            }
        }
        if p.take_waiting()
            && self
                .ctl
                .send(&[control::RING, i as u8, dir::DOWN], &[])
                .is_err()
        {
            self.close();
        }
        Ok(())
    }

    /// Wake the provider, asleep until a ring it produces into has room:
    /// a doorbell on that ring (`kind` `RING` with an entry, `LANE_RING`
    /// with a lane's key).
    fn ring_room(&mut self, kind: u8, at: u8) {
        if !self.closed && self.ctl.send(&[kind, at, dir::UP], &[]).is_err() {
            self.close();
        }
    }

    /// Take the provider's next record on port `i` into `out` (at least the
    /// port's maximum long). Its producer, asleep until room is freed, is
    /// woken.
    pub fn recv(&mut self, i: usize, out: &mut [u8]) -> Result<Option<usize>, SendError> {
        if i >= self.ports {
            return Err(SendError::NoPort);
        }
        let Some(Some(c)) = self.up.get_mut(i) else {
            return Err(SendError::NoPort);
        };
        let popped = c.pop(out);
        let room = matches!(popped, Ok(Some(_))) && c.take_room_waiting();
        if room {
            self.ring_room(control::RING, i as u8);
        }
        match popped {
            Ok(r) => Ok(r),
            Err(crate::ring::Pop::Short) => Err(SendError::TooBig),
            Err(crate::ring::Pop::Hostile) => {
                self.close();
                Err(SendError::Closed)
            }
        }
    }

    /// Make or collect a call with no `data` span. `arg` is the op's record
    /// in, and holds the provider's answer on return when the call is
    /// answered. `wait` bounds how long this waits for an answer before
    /// answering `RETRY`.
    pub fn call(&mut self, req: CallReq, arg: &mut [u8], wait: Duration) -> i32 {
        self.call_data(req, arg, &mut [], wait).rc
    }

    /// Make or collect a call. `arg` as for [`Lane::call`]; `data` is the
    /// op's span, moving the way the op's registry rule says: its bytes
    /// cross when it moves in, and the answer's bytes are written over it
    /// when it moves out. A span the op does not have is `INVALID`; one
    /// moving in that is longer than the lane carries is `TOO_BIG`; one
    /// moving out is offered to the provider up to what the lane carries.
    pub fn call_data(
        &mut self,
        req: CallReq,
        arg: &mut [u8],
        data: &mut [u8],
        wait: Duration,
    ) -> Answer {
        let refuse = |rc| Answer { rc, data_len: 0 };
        let Some(&(sc, _)) = self.contracts.iter().find(|(s, _)| s.id == req.contract) else {
            return refuse(answer::UNKNOWN_OP);
        };
        let Some((d, max)) = sc.span(req.opcode) else {
            return refuse(answer::UNKNOWN_OP);
        };
        if arg.len() > sc.arg_max {
            return refuse(answer::INVALID);
        }
        if matches!(d, Span::None) && !data.is_empty() {
            return refuse(answer::INVALID);
        }
        if moves_in(d) && data.len() > max {
            return refuse(answer::TOO_BIG);
        }
        let span_len = data.len().min(max);
        self.collect();
        self.expire();
        if sc.destroy_always && req.opcode == sc.destroy {
            return refuse(self.destroy_now(&sc, &req, wait));
        }
        let key = Key {
            slot: req.caller.slot,
            generation: req.caller.generation,
            requester: req.requester(),
            contract: req.contract,
            opcode: req.opcode,
            handle: req.handle,
            arg: {
                let mut h = fluxor_sdk::crypto::sha256::Sha256::new();
                h.update(arg);
                h.update(&(span_len as u32).to_le_bytes());
                if moves_in(d) {
                    h.update(data);
                }
                h.finalize()
            },
        };
        let id = if let Some(p) = self
            .calls
            .iter_mut()
            .find(|p| p.collectable() && p.key == key)
        {
            p.touched = Instant::now();
            p.id
        } else {
            if self.closed {
                return refuse(answer::IO_FAILED);
            }
            let out = self.calls.iter().any(|p| {
                p.collectable()
                    && p.key.requester == key.requester
                    && p.key.contract == key.contract
            });
            if out || !self.has_turn(key.requester, key.contract) {
                return refuse(sc.refusal);
            }
            let id = self.next_id();
            let head = CallHead {
                call: id,
                contract: req.contract,
                opcode: req.opcode,
                handle: req.handle,
                caller: req.caller,
                admitted: req.admitted,
            };
            let mut rec = std::mem::take(&mut self.scratch);
            let bytes: &[u8] = if moves_in(d) { data } else { &[] };
            head.encode(arg, span_len, bytes, &mut rec);
            let at = self.call_ring(req.contract);
            let sent = self.push_down(at, &rec);
            self.scratch = rec;
            match sent {
                Ok(()) => {}
                Err(SendError::Full) => return refuse(sc.refusal),
                Err(_) => return refuse(answer::IO_FAILED),
            }
            self.waiting
                .retain(|w| (w.requester, w.contract) != (key.requester, key.contract));
            self.calls.push(Pending {
                id,
                key,
                owner: req.owner,
                state: State::Sent,
                touched: Instant::now(),
                internal: false,
                orphan: false,
            });
            id
        };
        self.wait_for(id, wait);
        let Some(i) = self.calls.iter().position(|p| p.id == id) else {
            return refuse(answer::IO_FAILED);
        };
        if matches!(self.calls[i].state, State::Sent) {
            return refuse(answer::RETRY);
        }
        let p = self.calls.swap_remove(i);
        let State::Answered(rc, out, data_len, back) = p.state else {
            return refuse(answer::IO_FAILED);
        };
        if out.len() > arg.len() || back.len() > span_len || (!moves_out(d) && !back.is_empty()) {
            return refuse(answer::IO_FAILED);
        }
        if rc != answer::SHORT_BUFFER && data_len > span_len {
            return refuse(answer::IO_FAILED);
        }
        arg[..out.len()].copy_from_slice(&out);
        data[..back.len()].copy_from_slice(&back);
        Answer { rc, data_len }
    }

    /// Whether a slot is free for `requester` now: one is, past those kept
    /// for the requesters that have asked longer. One refused takes its
    /// place behind them, or keeps the place it has.
    fn has_turn(&mut self, requester: (u16, u32), contract: u16) -> bool {
        let out = self.calls.iter().filter(|p| p.key.contract == contract);
        let free = CALLS_IN_FLIGHT.saturating_sub(out.count());
        let mut ahead = 0;
        let asked = Instant::now();
        for w in self.waiting.iter_mut().filter(|w| w.contract == contract) {
            if w.requester == requester {
                w.asked = asked;
                return ahead < free;
            }
            ahead += 1;
        }
        if ahead < free {
            return true;
        }
        self.waiting.push(Waiting {
            requester,
            contract,
            asked,
        });
        false
    }

    /// A destroy that always releases: abandon its requester's call on the
    /// handle, send it whatever else is out, and answer what the provider
    /// does within `wait`, or 0.
    fn destroy_now(&mut self, sc: &ServedContract, req: &CallReq, wait: Duration) -> i32 {
        if self.closed {
            return answer::IO_FAILED;
        }
        while let Some(i) = self.calls.iter().position(|p| {
            p.collectable()
                && p.key.requester == req.requester()
                && p.key.contract == req.contract
                && p.key.handle == req.handle
        }) {
            let p = self.calls.swap_remove(i);
            self.abandon(p);
        }
        let Some(id) = self.send_destroy(sc.id, req.handle, req.caller) else {
            return 0;
        };
        // Collectable until the wait is over, then nobody's.
        let internal = |lane: &mut Lane, on: bool| {
            if let Some(p) = lane.calls.iter_mut().find(|p| p.id == id) {
                p.internal = on;
            }
        };
        internal(self, false);
        self.wait_for(id, wait);
        internal(self, true);
        match self.calls.iter().position(|p| p.id == id) {
            Some(i) if !matches!(self.calls[i].state, State::Sent) => {
                match self.calls.swap_remove(i).state {
                    State::Answered(rc, ..) => rc,
                    State::Sent => 0,
                }
            }
            _ => 0,
        }
    }

    /// Send `contract`'s destroy of `handle` as a call of the lane's own,
    /// its answer nobody's. `None` when it is owed: the ring has no room, or
    /// others are owed before it.
    fn send_destroy(&mut self, contract: u16, handle: i32, caller: Caller) -> Option<u32> {
        let sent = if self.owed.is_empty() {
            self.push_destroy(contract, handle, caller)
        } else {
            None
        };
        if sent.is_none() && !self.closed {
            self.owed.push_back((contract, handle, caller));
        }
        sent
    }

    fn push_destroy(&mut self, contract: u16, handle: i32, caller: Caller) -> Option<u32> {
        let &(sc, at) = self.contracts.iter().find(|(s, _)| s.id == contract)?;
        let id = self.next_id();
        let head = CallHead {
            call: id,
            contract,
            opcode: sc.destroy,
            handle,
            caller,
            admitted: None,
        };
        let mut rec = std::mem::take(&mut self.scratch);
        head.encode(&[], 0, &[], &mut rec);
        let sent = self.push_down(at, &rec).is_ok();
        self.scratch = rec;
        if !sent {
            return None;
        }
        self.calls.push(Pending {
            id,
            key: Key {
                slot: caller.slot,
                generation: caller.generation,
                requester: (caller.slot, caller.generation),
                contract,
                opcode: sc.destroy,
                handle,
                arg: [0; 32],
            },
            owner: 0,
            state: State::Sent,
            touched: Instant::now(),
            internal: true,
            orphan: false,
        });
        Some(id)
    }

    /// Send the destroys owed, while the ring has room.
    fn pay_owed(&mut self) {
        while let Some(&(contract, handle, caller)) = self.owed.front() {
            if self.closed {
                self.owed.clear();
            } else if self.push_destroy(contract, handle, caller).is_none() {
                return;
            } else {
                self.owed.pop_front();
            }
        }
    }

    fn next_id(&mut self) -> u32 {
        let id = self.next_call;
        self.next_call = self.next_call.wrapping_add(1).max(1);
        id
    }

    fn call_ring(&self, contract: u16) -> usize {
        self.contracts
            .iter()
            .find(|(s, _)| s.id == contract)
            .map_or(usize::MAX, |&(_, at)| at)
    }

    /// Wait up to `budget` for call `id`'s answer, sleeping on the doorbell.
    fn wait_for(&mut self, id: u32, budget: Duration) {
        let deadline = Instant::now() + budget;
        loop {
            self.collect();
            let done = self
                .calls
                .iter()
                .find(|p| p.id == id)
                .is_none_or(|p| !matches!(p.state, State::Sent));
            let now = Instant::now();
            if done || self.closed || now >= deadline {
                return;
            }
            for &(_, at) in &self.contracts {
                if let Some(Some(c)) = self.up.get(at + 1) {
                    c.set_waiting();
                }
            }
            // Look once more after saying we sleep: an answer committed
            // before the flag was seen rang nobody.
            self.collect();
            let ready = self
                .calls
                .iter()
                .find(|p| p.id == id)
                .is_none_or(|p| !matches!(p.state, State::Sent));
            if !ready {
                self.ctl.wait(deadline - now);
            }
            for &(_, at) in &self.contracts {
                if let Some(Some(c)) = self.up.get(at + 1) {
                    c.clear_waiting();
                }
            }
            self.poll_control();
        }
    }

    /// Drain every answer ring into the pending calls, and send the destroys
    /// owed.
    fn collect(&mut self) {
        self.take_answers();
        self.pay_owed();
    }

    fn take_answers(&mut self) {
        for k in 0..self.contracts.len() {
            let at = self.contracts[k].1 + 1;
            loop {
                let Some(Some(c)) = self.up.get_mut(at) else {
                    break;
                };
                let popped = c.pop(&mut self.rx);
                if matches!(popped, Ok(Some(_))) && c.take_room_waiting() {
                    self.ring_room(control::RING, at as u8);
                }
                let n = match popped {
                    Ok(Some(n)) => n,
                    Ok(None) => break,
                    Err(_) => {
                        self.close();
                        return;
                    }
                };
                let Some(a) = frame::parse_answer(&self.rx[..n]) else {
                    self.close();
                    return;
                };
                let (id, rc) = (a.call, a.rc);
                let answered = State::Answered(rc, a.out.to_vec(), a.data_len, a.data.to_vec());
                if let Some(i) = self.calls.iter().position(|p| p.id == id) {
                    if self.calls[i].internal {
                        self.calls.swap_remove(i);
                    } else if matches!(self.calls[i].state, State::Sent) {
                        self.calls[i].state = answered;
                        self.answered = true;
                        if self.calls[i].orphan {
                            let p = self.calls.swap_remove(i);
                            self.abandon(p);
                        }
                    }
                }
            }
        }
    }

    /// Drop calls nobody repeated for [`CALL_IDLE`], and the places of
    /// requesters that stopped asking. A call of the lane's own, and an
    /// orphan whose handle is still to come, stay until answered.
    fn expire(&mut self) {
        let now = Instant::now();
        self.waiting
            .retain(|w| now.duration_since(w.asked) < CALL_IDLE);
        let mut i = 0;
        while i < self.calls.len() {
            let p = &self.calls[i];
            if p.collectable() && now.duration_since(p.touched) >= CALL_IDLE {
                let p = self.calls.swap_remove(i);
                self.abandon(p);
            } else {
                i += 1;
            }
        }
    }

    /// Forget a call. A handle minted for it, answered and never collected,
    /// is destroyed at the provider; one minted after this is destroyed
    /// when its answer arrives (the call stays, internal, until then).
    fn abandon(&mut self, p: Pending) {
        if p.internal || self.closed {
            return;
        }
        let Some(&(sc, _)) = self.contracts.iter().find(|(s, _)| s.id == p.key.contract) else {
            return;
        };
        if !sc.mints(p.key.opcode) {
            return;
        }
        match p.state {
            State::Answered(rc, ..) if rc >= 0 => {
                let caller = Caller {
                    slot: p.key.slot,
                    generation: p.key.generation,
                    ..Caller::default()
                };
                self.send_destroy(sc.id, rc, caller);
            }
            State::Sent => {
                // Still out: when it is answered, the answer is a handle
                // nobody will collect.
                self.calls.push(Pending {
                    touched: Instant::now(),
                    orphan: true,
                    ..p
                });
            }
            State::Answered(..) => {}
        }
    }

    /// Caller `(slot, generation)` is gone: drop its calls and tell the
    /// provider, which frees what it holds for it.
    pub fn caller_gone(&mut self, slot: u16, generation: u32) {
        self.collect();
        self.drop_calls(|p| (p.key.slot, p.key.generation) == (slot, generation));
        self.requester_gone(slot, generation);
        if self.closed {
            return;
        }
        let msg = control::slot_gen(control::RELEASED, slot, generation);
        if self.ctl.send(&msg, &[]).is_err() {
            self.close();
        }
    }

    /// Requester `(slot, generation)` is gone: drop its calls and its places
    /// in the queue. The provider, which knows its callers alone, is told
    /// nothing.
    fn requester_gone(&mut self, slot: u16, generation: u32) {
        self.drop_calls(|p| p.key.requester == (slot, generation));
        self.waiting.retain(|w| w.requester != (slot, generation));
    }

    /// Abandon every collectable call `which` names.
    fn drop_calls(&mut self, which: impl Fn(&Pending) -> bool) {
        let mut i = 0;
        while i < self.calls.len() {
            if self.calls[i].collectable() && which(&self.calls[i]) {
                let p = self.calls.swap_remove(i);
                self.abandon(p);
            } else {
                i += 1;
            }
        }
    }

    /// Tell the provider what an owner may claim through a port's records
    /// or a dynamic lane's ([`Gate`]). `TOO_BIG` for grants one packet cannot
    /// carry, `IO_FAILED` closed.
    pub fn gate(&mut self, gate: &Gate) -> Result<(), i32> {
        if self.closed {
            return Err(answer::IO_FAILED);
        }
        let p = gate.encode().ok_or(answer::TOO_BIG)?;
        if self.ctl.send(&p, &[]).is_err() {
            self.close();
            return Err(answer::IO_FAILED);
        }
        Ok(())
    }

    /// Tell the provider an owner is freed, and wait up to `wait` for it to
    /// say it has let go of what it held for the owner. `true` when it said
    /// so in time; a closed lane holds nothing and answers `true`. What this
    /// side holds open on the owner's lanes is closed first.
    pub fn owner_released(&mut self, slot: u16, generation: u32, wait: Duration) -> bool {
        for l in &mut self.lanes {
            if l.owner == (slot, generation) {
                l.open = OpenSet::default();
                l.forgotten = true;
            }
        }
        if self.closed {
            return true;
        }
        let msg = control::slot_gen(control::OWNER_RELEASED, slot, generation);
        if self.ctl.send(&msg, &[]).is_err() {
            self.close();
            return true;
        }
        let deadline = Instant::now() + wait;
        let mut buf = [0u8; control::PACKET_MAX];
        loop {
            match self.ctl.try_recv_short(&mut buf) {
                Ok(Recv::Packet(n, fds)) => {
                    if control::parse_slot_gen(control::OWNER_RELEASED, &buf[..n])
                        == Some((slot, generation))
                    {
                        return true;
                    }
                    if !self.on_packet(&buf[..n], fds) {
                        self.close();
                        return true;
                    }
                }
                Ok(Recv::Empty) => {
                    let now = Instant::now();
                    if now >= deadline {
                        return false;
                    }
                    self.ctl.wait(deadline - now);
                }
                Ok(Recv::Closed) | Err(_) => {
                    self.close();
                    return true;
                }
            }
        }
    }

    /// The most dynamic lanes this lane carries.
    pub fn lanes_capacity(&self) -> usize {
        self.lanes_cap
    }

    /// Dynamic lanes attached now.
    pub fn lanes_attached(&self) -> usize {
        self.lanes.len()
    }

    /// Attach dynamic lane `key` for owner `(owner_slot, owner_generation)`:
    /// a ring pair of `max_record` each way, handed to the provider, nothing
    /// open on it. `NO_SPACE` past capacity, `EXISTS` for a key attached,
    /// `IO_FAILED` closed.
    pub fn lane_add(
        &mut self,
        key: u8,
        owner_slot: u16,
        owner_generation: u32,
        max_record: u32,
    ) -> Result<(), i32> {
        if self.closed {
            return Err(answer::IO_FAILED);
        }
        if self.lanes.iter().any(|l| l.key == key) {
            return Err(answer::EXISTS);
        }
        if self.lanes.len() >= self.lanes_cap || max_record == 0 {
            return Err(answer::NO_SPACE);
        }
        let (down, dfd) = Producer::create(max_record).map_err(|_| answer::NO_MEMORY)?;
        let (up, ufd) = Consumer::with_capacity(max_record, ring::capacity_noted(max_record))
            .map_err(|_| answer::NO_MEMORY)?;
        let msg = LaneMsg {
            op: control::lane::ADD,
            key,
            owner_slot,
            owner_generation,
            max_record,
        };
        if self
            .ctl
            .send(&msg.encode(), &[dfd.as_raw_fd(), ufd.as_raw_fd()])
            .is_err()
        {
            self.close();
            return Err(answer::IO_FAILED);
        }
        self.lanes.push(RtLane {
            key,
            owner: (owner_slot, owner_generation),
            down,
            up,
            open: OpenSet::default(),
            taken: 0,
            forgotten: false,
            blocked: false,
        });
        Ok(())
    }

    /// Hand `open`, what an earlier provider left open on dynamic lane
    /// `key`, to this one, which takes it up under the same numbers. The set
    /// is the lane's from here on: [`Lane::lane_leave`] gives it back should
    /// this provider end in its turn. `Err` with the set when the lane is
    /// not attached or the provider is gone.
    pub fn lane_resume(&mut self, key: u8, open: OpenSet) -> Result<(), OpenSet> {
        let Some(l) = self.lanes.iter_mut().find(|l| l.key == key) else {
            return Err(open);
        };
        if self.closed {
            return Err(open);
        }
        l.open = open;
        for (msg, handles) in l.open.resume(key) {
            self.handing = Handing::Begun;
            let raw: Vec<RawFd> = handles.iter().map(|h| h.as_raw_fd()).collect();
            let sent = msg.encode().map(|p| self.ctl.send(&p, &raw));
            if !matches!(sent, Some(Ok(()))) {
                self.close();
                break;
            }
        }
        Ok(())
    }

    /// Every dynamic lane's open set has been handed on: ask the provider,
    /// when there was any, to say once it has taken them up.
    pub fn resumed(&mut self) {
        if self.handing != Handing::Begun || self.closed {
            return;
        }
        self.handing = Handing::Asked;
        if self.ctl.send(&[control::RESUMED], &[]).is_err() {
            self.close();
        }
    }

    /// Whether the provider was handed open sets and has not said that it
    /// took them up.
    pub fn resuming(&self) -> bool {
        self.handing != Handing::Done
    }

    /// Take dynamic lane `key` off a lane whose provider has
    /// [ended](Lane::ended), with everything it left; `None` for no such
    /// lane. A ring the provider spoiled gives up what it held before the
    /// fault.
    pub fn lane_leave(&mut self, key: u8) -> Option<Left> {
        let i = self.lanes.iter().position(|l| l.key == key)?;
        let mut l = self.lanes.swap_remove(i);
        let mut left = Left::default();
        let mut buf = vec![0u8; l.up.max_record() as usize];
        loop {
            match l.next_event(&mut buf, usize::MAX) {
                Ok(Some(n)) => left.events.push_back(buf[..n].to_vec()),
                Ok(None) => break,
                Err(_) => {
                    crate::warn!("[lane] lane {key}: what its provider left ends in a fault");
                    break;
                }
            }
        }
        let (commands, whole) = l.down.unread(l.taken);
        if !whole {
            crate::warn!("[lane] lane {key}: commands its provider left are lost to a fault");
        }
        left.commands = commands.into();
        left.open = l.open;
        Some(left)
    }

    fn lane_op(&mut self, op: u8, key: u8) -> Result<(), i32> {
        let Some(i) = self.lanes.iter().position(|l| l.key == key) else {
            return Err(answer::NOT_FOUND);
        };
        if op == control::lane::DEL {
            self.lanes.swap_remove(i);
        }
        if self.closed {
            return Ok(());
        }
        let msg = LaneMsg {
            op,
            key,
            owner_slot: 0,
            owner_generation: 0,
            max_record: 0,
        };
        if self.ctl.send(&msg.encode(), &[]).is_err() {
            self.close();
        }
        Ok(())
    }

    /// Detach dynamic lane `key`. `NOT_FOUND` for none.
    pub fn lane_del(&mut self, key: u8) -> Result<(), i32> {
        self.lane_op(control::lane::DEL, key)
    }

    /// Say lane `key`'s owner is draining. `NOT_FOUND` for none.
    pub fn lane_drain(&mut self, key: u8) -> Result<(), i32> {
        self.lane_op(control::lane::DRAIN, key)
    }

    /// Commit `rec` to the provider on dynamic lane `key`.
    pub fn lane_send(&mut self, key: u8, rec: &[u8]) -> Result<(), SendError> {
        if self.closed {
            return Err(SendError::Closed);
        }
        let Some(l) = self.lanes.iter_mut().find(|l| l.key == key) else {
            return Err(SendError::NoPort);
        };
        match push_or_wait(&mut l.down, rec) {
            Ok(()) => {}
            Err(Push::Full) => return Err(SendError::Full),
            Err(Push::TooBig) => return Err(SendError::TooBig),
            Err(Push::Hostile) => {
                self.close();
                return Err(SendError::Closed);
            }
        }
        if l.down.take_waiting()
            && self
                .ctl
                .send(&[control::LANE_RING, key, dir::DOWN], &[])
                .is_err()
        {
            self.close();
        }
        Ok(())
    }

    /// Take the provider's next event on dynamic lane `key` into `out` (at
    /// least the lane's maximum long). The notes before it are read into the
    /// lane's open set, [`NOTES_PER_RECV`] at most: `None` with more on the
    /// ring says to look again.
    pub fn lane_recv(&mut self, key: u8, out: &mut [u8]) -> Result<Option<usize>, SendError> {
        let Some(l) = self.lanes.iter_mut().find(|l| l.key == key) else {
            return Err(SendError::NoPort);
        };
        let from = l.up.read_to(false);
        let popped = l.next_event(out, NOTES_PER_RECV);
        if l.up.read_to(false) != from && l.up.take_room_waiting() {
            self.ring_room(control::LANE_RING, key);
        }
        let open: usize = self.lanes.iter().map(|l| l.open.len()).sum();
        match popped {
            Err(ring::Pop::Short) => Err(SendError::TooBig),
            Ok(r) if open <= ITEMS_MAX => Ok(r),
            _ => {
                self.close();
                Err(SendError::Closed)
            }
        }
    }

    /// How far dynamic lane `key`'s events have been taken, as their ring
    /// counts; `None` for no such lane.
    pub fn lane_taken(&self, key: u8) -> Option<u64> {
        let l = self.lanes.iter().find(|l| l.key == key)?;
        Some(l.up.read_to(false))
    }

    /// Whether the provider waits to hear how far the consumer of dynamic
    /// lane `key` has read its events ([`Lane::lane_read`]).
    pub fn lane_read_asked(&self, key: u8) -> bool {
        self.lanes.iter().any(|l| l.key == key && l.up.read_asked())
    }

    /// The consumer of dynamic lane `key` has read its events up to `read`,
    /// and every command it had written by then has been sent.
    pub fn lane_read(&mut self, key: u8, read: u64) {
        if let Some(l) = self.lanes.iter().find(|l| l.key == key) {
            l.up.say_read(read, l.down.committed());
        }
    }

    /// Owner `owner` is gone: drop the calls its modules made.
    pub fn owner_gone(&mut self, owner: u64) {
        self.collect();
        self.drop_calls(|p| p.owner == owner);
    }

    /// Housekeeping between calls: answers in, idle calls out, and calls
    /// whose caller or requester `live` says is gone dropped (and the
    /// provider told of the caller).
    pub fn tick(&mut self, live: impl Fn(u16, u32) -> bool) {
        self.poll_control();
        self.collect();
        self.expire();
        let mut gone: Vec<(u16, u32)> = self
            .calls
            .iter()
            .filter(|p| p.collectable())
            .map(|p| (p.key.slot, p.key.generation))
            .filter(|&(s, g)| !live(s, g))
            .collect();
        gone.sort_unstable();
        gone.dedup();
        for (s, g) in gone {
            self.caller_gone(s, g);
        }
        let mut gone: Vec<(u16, u32)> = self
            .calls
            .iter()
            .filter(|p| p.collectable())
            .map(|p| p.key.requester)
            .chain(self.waiting.iter().map(|w| w.requester))
            .filter(|&(s, g)| !live(s, g))
            .collect();
        gone.sort_unstable();
        gone.dedup();
        for (s, g) in gone {
            self.requester_gone(s, g);
        }
    }

    /// Calls out, the lane's own included.
    pub fn calls_out(&self) -> usize {
        self.calls.len()
    }

    /// Ask the provider to exit, give it [`STOP_GRACE`], then have the
    /// spawner end it.
    pub fn stop(&mut self) {
        if !self.closed {
            let _ = self.ctl.send(&[control::STOP], &[]);
        }
        self.close();
        let Some(started) = self.child.take() else {
            return;
        };
        let client = self.client;
        let deadline = Instant::now() + STOP_GRACE;
        loop {
            // What the provider still says is read and dropped, so nothing
            // it sends as it finishes holds it up.
            let mut buf = [0u8; control::PACKET_MAX];
            while let Ok(Recv::Packet(..)) = self.ctl.try_recv(&mut buf) {}
            let now = Instant::now();
            if client
                .wait_exit(
                    started.child,
                    (deadline.saturating_duration_since(now)).min(Duration::from_millis(10)),
                )
                .is_some()
            {
                client.forget(started.child);
                return;
            }
            if Instant::now() >= deadline {
                break;
            }
        }
        client.signal(started.child, spawner::signal::KILL);
        let _ = client.wait_exit(started.child, KILL_WAIT);
        client.forget(started.child);
    }
}

/// How long a provider the spawner was told to kill is waited for.
const KILL_WAIT: Duration = Duration::from_secs(5);

/// Starting a lane's provider again after it ended without being asked
/// to: the spawner starts the same record afresh — the same image's
/// record, so the same binary, privileges and policy — and the lane is
/// opened anew. Starts back off ([`Restart::FIRST`] doubling to
/// [`Restart::MAX`]), so a provider that cannot start never spins its
/// runtime, and start over once a lane has run [`Restart::HEALTHY`]. The
/// opening (the spawn, `HELLO` and `READY`) runs on a thread of its own,
/// so whoever polls is never held up by a provider that is slow to start.
pub struct Restart {
    spec: Spec,
    backoff: Duration,
    not_before: Option<Instant>,
    opening: Option<std::thread::JoinHandle<Result<Lane, OpenError>>>,
    up_since: Option<Instant>,
    /// Starts made.
    pub count: u32,
}

impl Restart {
    /// The first wait before a start again.
    pub const FIRST: Duration = Duration::from_millis(100);
    /// The longest wait between starts.
    pub const MAX: Duration = Duration::from_secs(10);
    /// How long a lane runs before its backoff starts over.
    pub const HEALTHY: Duration = Duration::from_secs(30);
    /// How often a start under way is looked at: it opens on a thread of
    /// its own, which says nothing when it is done.
    pub const OPENING_CHECK: Duration = Duration::from_millis(10);

    /// Starts again of the lane `spec` opened, which runs from `now`.
    pub fn new(spec: Spec, now: Instant) -> Restart {
        Restart {
            spec,
            backoff: Self::FIRST,
            not_before: None,
            opening: None,
            up_since: Some(now),
            count: 0,
        }
    }

    /// The lane has closed at `now`: start it again once the backoff has
    /// passed. A lane that ran [`Restart::HEALTHY`] waits the first backoff.
    pub fn arm(&mut self, now: Instant) {
        if self
            .up_since
            .is_some_and(|t| now.saturating_duration_since(t) >= Self::HEALTHY)
        {
            self.backoff = Self::FIRST;
        }
        self.up_since = None;
        self.not_before = Some(now + self.backoff);
        self.backoff = (self.backoff * 2).min(Self::MAX);
    }

    /// Whether a start is due or under way.
    pub fn pending(&self) -> bool {
        self.not_before.is_some() || self.opening.is_some()
    }

    /// How long from `now` until [`Restart::poll`] has something to do: the
    /// start's due time, or [`Restart::OPENING_CHECK`] while a start is under
    /// way; `None` when none is pending.
    pub fn next_check(&self, now: Instant) -> Option<Duration> {
        if self.opening.is_some() {
            return Some(Self::OPENING_CHECK);
        }
        self.not_before.map(|t| t.saturating_duration_since(now))
    }

    /// Make the start that is due at `now`, without waiting for it: `None`
    /// while none is due or the one under way has not finished; then the
    /// lane opened (running from `now`), or why not (the next start
    /// armed).
    pub fn poll(&mut self, now: Instant) -> Option<Result<Lane, OpenError>> {
        if let Some(t) = &self.opening {
            if !t.is_finished() {
                return None;
            }
            let t = self.opening.take().unwrap_or_else(|| unreachable!());
            let r = t
                .join()
                .unwrap_or(Err(OpenError::Ready("the opening thread panicked")));
            match &r {
                Ok(_) => self.up_since = Some(now),
                Err(_) => self.arm(now),
            }
            return Some(r);
        }
        if self.not_before.is_some_and(|t| now >= t) {
            self.not_before = None;
            self.count += 1;
            let spec = self.spec.clone();
            match std::thread::Builder::new()
                .name("lane-restart".into())
                .spawn(move || Lane::open(spec))
            {
                Ok(t) => self.opening = Some(t),
                Err(_) => self.arm(now),
            }
        }
        None
    }
}

impl Drop for Lane {
    fn drop(&mut self) {
        self.stop();
    }
}

impl RtLane {
    /// The next event off the UP ring into `out`, the notes before it read
    /// into the open set: `None` too once `notes` of them are.
    fn next_event(&mut self, out: &mut [u8], mut notes: usize) -> Result<Option<usize>, ring::Pop> {
        let mut note = [0u8; open_set::MAX];
        loop {
            match self.up.pop_noted(out, &mut note)? {
                None => return Ok(None),
                Some(Popped::Record(n)) => return Ok(Some(n)),
                Some(Popped::Note(n)) => {
                    let n = Note::parse(&note[..n]).ok_or(ring::Pop::Hostile)?;
                    self.taken = self.taken.max(n.taken);
                    if !self.forgotten {
                        self.open.state(&n);
                    }
                }
            }
            notes -= 1;
            if notes == 0 {
                return Ok(None);
            }
        }
    }
}

/// Commit `rec`, or on a full ring mark this side waiting for room (the
/// provider rings once it frees some) and try once more, so room freed
/// between the two is not missed.
fn push_or_wait(p: &mut Producer, rec: &[u8]) -> Result<(), Push> {
    match p.push(rec) {
        Err(Push::Full) => {
            p.set_room_waiting();
            let again = p.push(rec);
            if again.is_ok() {
                p.clear_room_waiting();
            }
            again
        }
        other => other,
    }
}

/// Why a port record did not cross.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendError {
    /// The ring has no room for it now.
    Full,
    /// Longer than the port's maximum (or a receive buffer shorter).
    TooBig,
    /// No such port.
    NoPort,
    /// The lane is closed.
    Closed,
}

/// `END`'s `how` byte for a stream cut short or whole.
pub fn how(cut: bool) -> u8 {
    if cut {
        control::end::CUT
    } else {
        control::end::WHOLE
    }
}

fn ring_io(e: crate::ring::RingError) -> OpenError {
    OpenError::Rings(match e {
        crate::ring::RingError::Os(n) => std::io::Error::from_raw_os_error(n),
        _ => std::io::Error::from_raw_os_error(libc::EINVAL),
    })
}
