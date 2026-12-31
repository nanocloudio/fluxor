//! How the Linux runtime realises a host-provider module
//! (`HalOps::host_provider`): the provider process behind its ports and
//! contracts, reached over a host lane.
//!
//! The instance has the node's spawner start its provider when it is built
//! — naming the implementation record by its reference, the SHA-256 of the
//! record's bytes, and handing over the provider's end of the lane; the
//! spawner starts it from the record it read from the image itself — and
//! stops it when it is dropped, which is before the graph's state is reset on a
//! rebuild and when its owner is released. Between the two it is a carrier:
//!
//! - **Ports.** Lane channel *i* carries the module ports its record names:
//!   each step takes whole records off the input port and commits them to
//!   the provider's ring — a mailbox edge's record, one producer write, as
//!   the run of the channel's records it holds, a byte stream's in pieces
//!   of its largest — and takes the provider's records off its ring onto
//!   the output port. A record the provider's ring cannot take stays on its
//!   channel or is dropped, by the implementation record's overload; a
//!   record the output cannot take stays on the ring, so the provider sees
//!   the backpressure, and steps nothing until the output's reader has made
//!   room for it. A port that drops nothing takes a record off its
//!   channel only once the ring has room for it: a writer that finds the
//!   channel read empty knows that all it wrote is on the ring, ahead of
//!   anything it then writes to another port. A mailbox edge's record of
//!   several pieces alone leaves its channel with the first of them, and
//!   the rest is staged.
//! - **Start.** The instance is built once the provider has said `READY`,
//!   and the records it committed before then (how things stand as it
//!   starts: a surface's traits, a sink's format) are on its output ports
//!   before the graph's first step.
//! - **Contracts.** For each contract in `serves`, the instance is that
//!   contract's provider: a call reaches the provider with the calling
//!   module's identity filled in from the kernel's tables, and is answered
//!   by the key vault's resumable rule (`fluxor_host_lane::runtime`). A call
//!   `owner_fs` passes on is also filed under the workload's module it
//!   passes it on for, so no module waits on another's. A
//!   contract the platform serves itself as well (`fs`) is served beside
//!   it, reached by the name `host_provider::keyed_by` gives (`volumes`).
//!
//! - **Owners admitted.** A call whose op admits an owner (the registry's
//!   `admits_owner`: `workload::CREATE`) is framed with the owner the kernel
//!   admitted for it (`workload::admission`); the provider reports that
//!   owner realised or failed (`OWNER_EVENT`), and the kernel commits or
//!   releases it. A provider that is gone takes the owners it was admitted
//!   for with it. The runtime never holds an owner's host process or a
//!   handle into its namespaces: those cross between providers, over the
//!   link the spawner made.
//! - **Dynamic lanes.** An instance whose record states lanes is a lane
//!   target under the module's own name: each lane attached there (`kernel::workload::lanes`),
//!   under the owner of the module writing its commands, becomes a dynamic lane of the provider's in attach order, its
//!   commands carried down and its events up whole, `tlv16`-framed, as port
//!   records are; detached and drained with its owner. One attached while
//!   the provider is away waits, its commands on their channel, and the
//!   next provider carries it. One no provider will carry — the provider
//!   cannot be handed it, or is not started again — is closed, its events
//!   ending in error.
//! - **Open sets.** What each dynamic lane has open is kept here as its
//!   provider notes it (`fluxor_host_lane::open_set`). When the provider
//!   ends, the lane gets first every event the provider left for it, then,
//!   once, word of everything that ended with it. What outlives a provider —
//!   a service's socket, an id that is still spoken for — goes to the next
//!   one under the number it had, and so do the commands the ended one had
//!   not taken, ahead of any later one. A provider that keeps ending while
//!   it takes up what it was handed ([`TAKE_UP_TRIES`]) is started without
//!   it, and the lanes are told that is gone too. A lane whose consumer
//!   falls too far behind ([`UNREAD_MAX`]) over one provider after another
//!   is closed.
//! - **Gates.** For each wired input port and each dynamic lane the provider
//!   is told the owner whose commands arrive there and what that owner may
//!   claim — its admission, its authority, its grants under the committed
//!   plan — before any of its records, and again when that changes. A freed
//!   owner is told to the provider, which lets go of what it holds for it
//!   before the release completes.
//!
//! - **Ends.** A provider that takes ends is told when each wired input is
//!   over — every predecessor of the instance has finished, the channel is
//!   empty and nothing is staged, or at once once it is empty when the
//!   provider asked to settle — and says when each of its outputs is over.
//!   Such an instance with no wired inputs, contracts or lanes retires once
//!   every output is over and on its channel. The provider of the run's
//!   terminal ([`provider_terminal`]) may end the run with a status
//!   ([`run_exit`]); the instance then retires and stops it.
//!
//! A provider keeps the named privileges its implementation record grants
//! (`[host_provider] privileges` of its manifest; each a set of
//! capabilities and groups, `fluxor_host_lane::privilege`) and no others,
//! under the identity the spawner's policy names: the spawner's record,
//! never anything this runtime says. A provider that exits closes the
//! lane: calls out answer `IO_FAILED` and records for it are held or dropped by
//! the overload. Nothing a provider does can take the scheduler down with
//! it.
//!
//! - **Restart.** A provider that ends without being asked to — not the
//!   run's terminal, not stopped by this runtime, not one that ended its
//!   work with its inputs — is started again: the same record, by the
//!   spawner, after a backoff (`fluxor_host_lane::runtime::Restart`), its
//!   lane opened anew on a thread of its own so no step waits on it. That
//!   begins once the old provider has ended: one still running when its
//!   lane closed is ended by force. What the ended instance held goes with
//!   it, but for its lanes' open sets: the owners it was admitted for are
//!   released, and every handle it minted names nothing
//!   (`provider::retire_served_routes`; a handle bound to it by name stays
//!   and reaches the new instance). The new instance is told every wired
//!   input's gate and carries every dynamic lane, each under its key, those
//!   attached meanwhile among them; records staged for the old instance, or
//!   still on their channels, go to the new one. Every lane, with what it
//!   has open, is handed over before the gate of any, so the new instance
//!   opens nothing on one lane that would collide with what another still
//!   has. Its link to a peer provider is the spawner's to make again, never
//!   this runtime's.

use std::collections::VecDeque;
use std::time::Duration;

use fluxor_contracts::channel_table::{self, framing, Entry};
use fluxor_host_lane::control::{gate, Gate};
use fluxor_host_lane::open_set::OpenSet;
use fluxor_host_lane::runtime::{
    first_record, CallReq, Lane, Left, OpenError, Restart, SendError, Spec,
};

use crate::kernel::exec::scheduler::{self, ModuleId};
use crate::kernel::ipc::channel;
use crate::kernel::module::provider;
use crate::kernel::sys::answer;
use crate::kernel::workload::owner::OwnerHandle;

use fluxor_contracts::host_provider;

/// Largest record a port channel may declare.
pub const PORT_RECORD_MAX: u32 = 16 << 20;

/// How long a contract call waits for its answer before answering `RETRY`.
pub const CALL_WAIT: Duration = Duration::from_millis(2);

/// How long a provider has to say `HELLO`.
pub const HELLO_TIMEOUT: Duration = Duration::from_secs(10);

/// How long an owner's release waits for the provider to let go of what it
/// held for the owner.
pub const RELEASE_WAIT: Duration = Duration::from_millis(200);

/// A dynamic lane's records: any `tlv16` record whole, as a socket lane
/// carries them.
const LANE_CHANNEL: &str = "NetProto:tlv16:65538";

/// Grant bytes one gate carries for an owner; an owner with more is gated
/// as granted nothing.
const GRANTS_MAX: usize = 512;

/// Records a dynamic lane moves per step, each way: a lane's records are a
/// workload's commands and events, never a bulk stream.
const LANE_BURST: usize = 32;

/// How often a provider that is being ended is looked at.
const ENDING_CHECK: Duration = Duration::from_millis(10);

/// Providers in a row that may end while taking up what an earlier one left
/// open: the next is handed none of it.
const TAKE_UP_TRIES: u32 = 2;

/// Bytes of events that may wait for a lane's consumer, once it still has
/// some of an earlier provider's to read: past them the lane is closed.
const UNREAD_MAX: usize = 1 << 20;

/// How often a provider that reports metrics is asked for them while
/// something collects telemetry.
const METRICS_INTERVAL: Duration = Duration::from_secs(5);

use host_provider::overload;

/// What this runtime tells a provider of its own, as its second argument
/// (`fluxor_host_lane::provider::told`): only words that carry no authority
/// (`host_lane::spawner::RUNTIME_TOLD`). Every provider the runtime's clock
/// origin, so the times it states are the runtime's; one whose mailbox
/// ports graph edges size, each port's record bound
/// (`fluxor_host_lane::provider::MAILBOX_BYTES`). What the operator's policy
/// tells a provider (the network provider's directories, the terminal's
/// arguments) the spawner tells it from the command line it read itself.
fn provider_told(mailbox_bytes: &[(usize, u32)]) -> String {
    let origin = super::hal::clock_origin_us().to_string();
    let mut words: Vec<(&str, String)> = vec![("clock_origin_us", origin)];
    if !mailbox_bytes.is_empty() {
        let sizes: Vec<String> = mailbox_bytes
            .iter()
            .map(|(i, n)| format!("{i}:{n}"))
            .collect();
        words.push((fluxor_host_lane::provider::MAILBOX_BYTES, sizes.join(",")));
    }
    fluxor_contracts::provider_args::encode(words.iter().map(|(k, v)| (*k, v.as_str())))
}

/// Whether `runtime` serves the run's terminal: it shares the runtime's
/// standard input and output and its foreground, and may end the run.
fn provider_terminal(runtime: &str) -> bool {
    runtime == "fluxor-provider-terminal"
}

/// The status a terminal provider ended the run with, once one has.
static RUN_EXIT: std::sync::Mutex<Option<i32>> = std::sync::Mutex::new(None);

/// The status the run's terminal ended it with: a plain run exits with it.
/// `None` while the run goes on.
pub fn run_exit() -> Option<i32> {
    *RUN_EXIT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn set_run_exit(status: i32) {
    RUN_EXIT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get_or_insert(status);
}

/// End a plain run with `status` from the runtime itself (a module its fault
/// policy terminated): the first status to end the run stands, as a
/// terminal's does.
pub fn end_run(status: i32) {
    set_run_exit(status);
}

/// Every live instance, for [`stop_all`].
static LIVE: std::sync::Mutex<Vec<usize>> = std::sync::Mutex::new(Vec::new());

fn live() -> std::sync::MutexGuard<'static, Vec<usize>> {
    LIVE.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

extern "C" fn stop_all_at_exit() {
    stop_all();
}

/// Stop every live instance's provider: first every byte still waiting on
/// an instance's input channels, or staged by it, is moved onto its
/// provider's rings (by the stop's drain deadline, [`super::stop::flush_deadline`]),
/// so a sink holds everything its producers wrote; then each provider is
/// told `STOP` and takes down what it holds on the host before it exits.
/// The runtime's exit runs this (also by `atexit`): a provider killed with
/// its runtime instead leaves its host state for its next start to
/// reconcile.
pub fn stop_all() {
    let all = std::mem::take(&mut *live());
    flush_inputs(&all, super::stop::flush_deadline());
    // Every provider is asked before any is waited for.
    for &p in &all {
        // SAFETY: an address in `LIVE` is a boxed instance not yet dropped
        // (its drop removes it); the process is ending, and nothing steps it
        // after this.
        let st = unsafe { &mut *(p as *mut HostLane) };
        st.lane.ask_stop();
    }
    for p in all {
        // SAFETY: as above.
        let st = unsafe { &mut *(p as *mut HostLane) };
        st.lane.stop();
    }
}

/// Move what waits on every input of the instances at `all` onto their
/// providers' rings as the providers take it, until none waits or
/// `deadline` passes; what is left then is dropped, and said, per port.
fn flush_inputs(all: &[usize], deadline: std::time::Instant) {
    loop {
        let mut left = 0usize;
        for &p in all {
            // SAFETY: as in `stop_all`: a live boxed instance, stepped by
            // nothing now.
            let st = unsafe { &mut *(p as *mut HostLane) };
            for i in 0..st.lane.ports() {
                if st.ins[i] >= 0 && !st.lane.is_closed() {
                    st.pump_in(i);
                    left += st.waiting_in(i);
                }
            }
        }
        if left == 0 {
            return;
        }
        if std::time::Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_micros(200));
    }
    for &p in all {
        // SAFETY: as above.
        let st = unsafe { &mut *(p as *mut HostLane) };
        for i in 0..st.lane.ports() {
            let n = if st.ins[i] >= 0 { st.waiting_in(i) } else { 0 };
            if n > 0 {
                crate::warn!(
                    "[host_lane] module {}: {n} byte(s) on port {i} never reached the provider \
                     before the stop's deadline; dropped",
                    st.slot
                );
            }
        }
    }
}

/// A workload's lane, carried as one of the provider's dynamic lanes.
struct DynLane {
    /// The provider's key for it.
    key: u8,
    owner: OwnerHandle,
    /// The workload's own key for it (`kernel_abi::lane`).
    owner_key: u8,
    commands: i32,
    events: i32,
    /// Commands no provider has taken: what the last to end left, then what
    /// came off the lane's channel. Oldest first.
    staged: VecDeque<Vec<u8>>,
    /// Events the lane's channel has not taken, oldest first.
    held: VecDeque<Vec<u8>>,
    /// What the lane has open while no provider carries it.
    open: OpenSet,
    /// The gate flags last told for it.
    told: Option<u8>,
    /// Bytes of events its channel has taken, and of commands taken off its
    /// channel that no longer wait here.
    delivered: u64,
    sent: u64,
    /// What its consumer has yet to read, when its provider waits on that.
    unread: Option<Unread>,
    /// How far its provider was last told its consumer has read.
    read: Option<u64>,
}

/// A point in a lane's events its provider waits for the consumer to read
/// past ([`DynLane::follow`]).
struct Unread {
    /// Where it is on the provider's ring.
    at: u64,
    /// Bytes of events on the channel, or read from it, by then.
    delivered: u64,
    /// Once it is read: what [`DynLane::sent`] comes to when every command
    /// the consumer had written by then has gone.
    written: Option<u64>,
}

impl DynLane {
    /// Its provider has ended, leaving `left` of it: its consumer is to read
    /// every event the provider left, then of all that ended with it. The
    /// commands left go to the next provider first.
    fn provider_ended(&mut self, left: Left) {
        self.held.extend(left.events);
        self.open = left.open;
        self.held.extend(self.open.end());
        let later = std::mem::replace(&mut self.staged, left.commands);
        self.staged.extend(later);
        (self.unread, self.read) = (None, None);
    }

    /// Tell a provider that asks how far the lane's consumer has read: once
    /// it is past everything delivered when the provider's ring stood at a
    /// point, and the commands it had written by then are on their way ahead
    /// of the word. A read of the channel steps this module again.
    fn follow(&mut self, lane: &mut Lane, module: usize) {
        let taken = lane.lane_taken(self.key);
        if !lane.lane_read_asked(self.key) {
            self.unread = None;
            return;
        }
        if self.unread.is_none() && taken != self.read && self.deliver() {
            self.unread = taken.map(|at| Unread {
                at,
                delivered: self.delivered,
                written: None,
            });
        }
        let Some(u) = &mut self.unread else {
            return;
        };
        if u.written.is_none() {
            let left = channel::channel_readable_bytes(self.events) as u64;
            if self.delivered - left < u.delivered {
                let _ = channel::writable_as(self.events, module as ModuleId);
                return;
            }
            let staged: usize = self.staged.iter().map(Vec::len).sum();
            let waiting = staged + channel::channel_readable_bytes(self.commands);
            u.written = Some(self.sent + waiting as u64);
        }
        // Records its framing cannot have leave the channel uncounted: with
        // nothing left waiting, whatever was written has gone too.
        let none_wait =
            self.staged.is_empty() && channel::channel_readable_bytes(self.commands) == 0;
        if none_wait || u.written.is_some_and(|w| self.sent >= w) {
            lane.lane_read(self.key, u.at);
            self.read = Some(u.at);
            self.unread = None;
        }
    }

    /// Put its events on its channel, as many as it takes now: whether none
    /// is left.
    fn deliver(&mut self) -> bool {
        while let Some(rec) = self.held.front() {
            // SAFETY: a live buffer of the record's length.
            let w = unsafe { channel::channel_write(self.events, rec.as_ptr(), rec.len()) };
            if w != rec.len() as i32 {
                return false;
            }
            self.delivered += rec.len() as u64;
            self.held.pop_front();
        }
        true
    }
}

/// Where an instance's provider stands.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Standing {
    /// Its lane is open.
    Runs,
    /// Its lane has closed, and it is being ended.
    Ending,
    /// It has ended, and that is dealt with.
    Ended,
}

/// One instance.
pub struct HostLane {
    slot: usize,
    lane: Lane,
    /// The control descriptor bound to this module in the domain loop's
    /// wait, -1 for none.
    bound_fd: i32,
    ins: [i32; host_provider::MAX_CHANNELS],
    outs: [i32; host_provider::MAX_CHANNELS],
    overload: u8,
    /// What was taken off `chN` and the provider's ring has not taken: the
    /// rest of a mailbox edge's record, a record the lane closed under, or
    /// the one a port that drops has kept.
    staged: [Option<Vec<u8>>; host_provider::MAX_CHANNELS],
    /// A record taken off the provider's ring that `chN_rx` has not taken.
    held: [Option<Vec<u8>>; host_provider::MAX_CHANNELS],
    /// Per port, the provider's output was cut short and its channel has
    /// been ended with `SET_ERR`.
    cut_said: [bool; host_provider::MAX_CHANNELS],
    dropped: [u64; host_provider::MAX_CHANNELS],
    malformed: [u64; host_provider::MAX_CHANNELS],
    /// Per port, the most bytes one step moves each way: twice what its
    /// rings hold, so a step drains what is there without chasing a
    /// provider that keeps producing.
    step_bytes: [usize; host_provider::MAX_CHANNELS],
    serves: Vec<u16>,
    /// Callers that hold something at the provider: told to it when they go.
    callers: Vec<(u16, u32)>,
    standing: Standing,
    /// Providers in a row that have ended while taking up what was open.
    untaken: u32,
    rx: Vec<u8>,
    /// Per wired input port, its producer's owner and the gate flags last
    /// told for it.
    port_gates: [Option<(OwnerHandle, u8)>; host_provider::MAX_CHANNELS],
    /// The workload lanes this instance carries, when it is a lane target.
    lanes: Vec<DynLane>,
    lane_entry: Entry,
    lane_rx: Vec<u8>,
    /// It serves the run's terminal ([`provider_terminal`]).
    terminal: bool,
    /// Retired: the step answers done.
    retired: bool,
    /// Stopped by this runtime: a lane it closed is not started again.
    stopped: bool,
    /// Starting the provider again once it ends unasked.
    restart: Restart,
    /// The runtime's name of the provider, for its log lines.
    runtime: String,
    /// When the provider is next asked for its telemetry readings.
    metrics_due: std::time::Instant,
}

fn build(slot: usize, name_hash: u32, params: &[u8]) -> Result<Box<HostLane>, i32> {
    let refuse = |why: &str| {
        crate::error!("[inst] module {slot} = host provider refused: {why}");
        answer::INVALID
    };
    let record = host_provider::find_in_params(params)
        .ok_or_else(|| refuse("its params carry no implementation record"))
        .and_then(|r| {
            host_provider::decode(r)
                .map_err(|e| refuse(&format!("its implementation record is malformed: {e:?}")))
        })?;
    let runtime = record.runtime.to_string();
    if !fluxor_host_lane::spawner::runtime_name_ok(&runtime) {
        return Err(refuse(
            "its runtime must name one binary in the provider directory",
        ));
    }
    if record.pin.is_none() {
        return Err(refuse(
            "its record pins no provider binary: the node image pins the provider it runs",
        ));
    }
    // The spawner knows the record by the SHA-256 of its bytes.
    let record_ref = host_provider::find_in_params(params)
        .map(fluxor_host_lane::spawner::record_ref)
        .unwrap_or_default();
    let overload = record.overload;
    let lanes_cap = usize::from(record.lanes);
    let mut table = [Entry::EMPTY; host_provider::MAX_CHANNELS];
    let mut ins = [-1i32; host_provider::MAX_CHANNELS];
    let mut outs = [-1i32; host_provider::MAX_CHANNELS];
    let n_ports = record.channel_count();
    for (i, c) in record.channels().enumerate() {
        let mut one = [Entry::EMPTY; 1];
        channel_table::parse_into(c.entry.as_bytes(), PORT_RECORD_MAX, &mut one)
            .map_err(|e| refuse(&format!("channel {i} refused: {e:?}")))?;
        table[i] = one[0];
        if c.input != host_provider::NO_PORT {
            ins[i] = scheduler::module_port(slot, (0, c.input));
        }
        if c.output != host_provider::NO_PORT {
            outs[i] = scheduler::module_port(slot, (1, c.output));
        }
    }
    let mut serves = Vec::new();
    for c in record.serves() {
        if fluxor_host_lane::served::served(c).is_none() || serves.contains(&c) {
            return Err(refuse(&format!(
                "it serves contract {c:#06x}, which a lane does not carry or names twice"
            )));
        }
        serves.push(c);
    }
    if n_ports == 0 && serves.is_empty() && lanes_cap == 0 {
        return Err(refuse(
            "no channel, no contract and no lane: the provider would carry nothing",
        ));
    }
    let mut lane_entry = [Entry::EMPTY; 1];
    channel_table::parse_into(LANE_CHANNEL.as_bytes(), PORT_RECORD_MAX, &mut lane_entry)
        .map_err(|e| refuse(&format!("the lane channel refused: {e:?}")))?;

    // Each port's rings hold what the graph edges behind it buffer, so a
    // bulk stream crosses a whole edge's worth per exchange.
    let ring_bytes: Vec<usize> = (0..n_ports)
        .map(|i| {
            [ins[i], outs[i]]
                .iter()
                .filter(|&&ch| ch >= 0)
                .map(|&ch| channel::channel_ring_bytes(ch) as usize)
                .max()
                .unwrap_or(0)
        })
        .collect();
    // A mailbox port's record is one write of the graph edge behind it,
    // whole: it carries what that edge holds, whatever the manifest's
    // bound, and the provider is told so (`provider::sized_ports`).
    let mut mailbox_bytes = Vec::new();
    for (i, e) in table.iter_mut().enumerate().take(n_ports) {
        if e.framing == framing::MAILBOX && ring_bytes[i] > 0 {
            e.max_record = ring_bytes[i].min(PORT_RECORD_MAX as usize) as u32;
            mailbox_bytes.push((i, e.max_record));
        }
    }
    let told = provider_told(&mailbox_bytes);
    let mut step_bytes = [0usize; host_provider::MAX_CHANNELS];
    for (i, b) in step_bytes.iter_mut().enumerate().take(n_ports) {
        *b = 2 * fluxor_host_lane::ring::capacity_with(table[i].max_record, ring_bytes[i]);
    }
    let spec = Spec {
        record: record_ref,
        instance: slot as u16,
        told,
        ports: table[..n_ports].to_vec(),
        ring_bytes,
        contracts: serves.clone(),
        hello_timeout: HELLO_TIMEOUT,
        lanes: lanes_cap,
    };
    let restart = Restart::new(spec.clone(), std::time::Instant::now());
    let lane = Lane::open(spec).map_err(|e| {
        crate::error!("[inst] module {slot} = host provider refused: `{runtime}`: {e}");
        match e {
            OpenError::Absent(_) => answer::NOT_FOUND,
            _ => answer::IO_FAILED,
        }
    })?;
    let max = table[..n_ports]
        .iter()
        .map(|e| e.max_record as usize)
        .max()
        .unwrap_or(0);
    let mut st = Box::new(HostLane {
        slot,
        lane,
        bound_fd: super::wait::UNBOUND,
        ins,
        outs,
        overload,
        staged: Default::default(),
        held: Default::default(),
        cut_said: [false; host_provider::MAX_CHANNELS],
        dropped: [0; host_provider::MAX_CHANNELS],
        malformed: [0; host_provider::MAX_CHANNELS],
        step_bytes,
        serves,
        callers: Vec::new(),
        standing: Standing::Runs,
        untaken: 0,
        rx: vec![0u8; max],
        port_gates: [None; host_provider::MAX_CHANNELS],
        lanes: Vec::new(),
        lane_entry: lane_entry[0],
        lane_rx: vec![0u8; lane_entry[0].max_record as usize],
        terminal: provider_terminal(&runtime),
        retired: false,
        stopped: false,
        restart,
        runtime: runtime.clone(),
        metrics_due: std::time::Instant::now() + METRICS_INTERVAL,
    });
    if !st.serves.is_empty() {
        let state = (&raw mut *st).cast::<u8>();
        for &c in &st.serves {
            // A contract the platform serves as well is reached by name,
            // beside the platform's, which stays the default.
            let selector = crate::abi::registry::contract_name(c)
                .and_then(host_provider::keyed_by)
                .map_or(0, |n| {
                    crate::abi::kernel_abi::provider_selector::hash(n.as_bytes())
                });
            let rc = provider::register_module_provider(
                c,
                slot as ModuleId,
                host_lane_dispatch,
                state,
                selector,
                provider::LayerScope::Owner,
            );
            if rc < 0 {
                provider::release_module_providers(slot as ModuleId);
                crate::error!(
                    "[inst] module {slot} = host provider refused: contract {c:#06x} could not be \
                     registered (rc={rc})"
                );
                return Err(rc);
            }
        }
        let rc = provider::register_owner_release_observer(slot as ModuleId);
        if rc < 0 {
            provider::release_module_providers(slot as ModuleId);
            return Err(rc);
        }
    }
    if lanes_cap > 0 {
        let rc = crate::kernel::workload::lanes::declare(slot, name_hash, lanes_cap);
        if rc != 0 {
            provider::release_module_providers(slot as ModuleId);
            crate::error!(
                "[inst] module {slot} = host provider refused: its lanes could not be declared \
                 (rc={rc})"
            );
            return Err(rc);
        }
    }
    // Every wired input's owner, before any of its records.
    for i in 0..n_ports {
        if st.ins[i] >= 0 {
            let owner = scheduler::channel_producer_owner(st.ins[i]);
            st.tell_gate(gate::PORT, i as u8, owner);
        }
    }
    // The provider's starting records (it said `READY` once they were on
    // its rings), on their ports before the graph's first step.
    for i in 0..n_ports {
        if st.outs[i] >= 0 {
            st.pump_out(i);
        }
    }
    {
        static AT_EXIT: std::sync::Once = std::sync::Once::new();
        AT_EXIT.call_once(|| {
            // SAFETY: registers a plain extern "C" fn with no captured state.
            unsafe {
                libc::atexit(stop_all_at_exit);
            }
        });
        live().push((&raw mut *st) as usize);
    }
    crate::info!(
        "[inst] module {slot} = host provider runtime={runtime} ports={n_ports} serves={:?} lanes={lanes_cap} child={} pid={} incarnation={:02x?}",
        st.serves,
        st.lane.child().unwrap_or(0),
        st.lane.pid().unwrap_or(0),
        &st.lane.incarnation()[..4]
    );
    Ok(st)
}

impl Drop for HostLane {
    /// The provider is stopped with the instance, and the contracts it
    /// served go with it.
    fn drop(&mut self) {
        let me = core::ptr::from_mut(self) as usize;
        live().retain(|&p| p != me);
        self.watch(false);
        if !self.serves.is_empty() {
            provider::release_module_providers(self.slot as ModuleId);
        }
        self.lane.stop();
        crate::info!(
            "[host_lane] module {} stopped; dropped {:?} malformed {:?}",
            self.slot,
            &self.dropped[..self.lane.ports()],
            &self.malformed[..self.lane.ports()]
        );
    }
}

/// How this host realises a host-provider module (`HalOps::host_provider`):
/// an instance that starts the provider its implementation record names and
/// carries the module's ports and contracts over the lane to it. Its arena
/// state holds the pointer to the instance.
pub static HOST_PROVIDER: scheduler::NativeVtable = scheduler::NativeVtable {
    new: host_provider_new,
    step: host_lane_step,
    refill: None,
    flush: None,
    isr_entry: None,
    drop: Some(host_provider_drop),
    state_size: host_provider::STATE_BYTES,
};

const _: () = assert!(
    host_provider::STATE_BYTES as usize >= core::mem::size_of::<*mut HostLane>(),
    "the declared state holds the instance pointer"
);

/// # Safety
/// `state` is `STATE_BYTES` zeroed, 8-byte aligned bytes of the arena,
/// the constructor's alone.
unsafe fn host_provider_new(state: *mut u8, init: &scheduler::NativeInit<'_>) -> i32 {
    match build(init.slot, init.name_hash, init.params) {
        Ok(b) => {
            // SAFETY: the state holds one pointer.
            unsafe { core::ptr::write(state.cast::<*mut HostLane>(), Box::into_raw(b)) };
            0
        }
        Err(rc) => rc,
    }
}

/// # Safety
/// `state` holds the pointer `host_provider_new` wrote.
unsafe fn host_provider_drop(state: *mut u8) {
    // SAFETY: the pointer `Box::into_raw` produced.
    drop(unsafe { Box::from_raw(core::ptr::read(state.cast::<*mut HostLane>())) });
}

/// The instance the arena state points at.
///
/// # Safety
/// `state` holds the pointer `host_provider_new` wrote, and the instance is
/// the caller's for the borrow.
unsafe fn instance_state<'a>(state: *mut u8) -> &'a mut HostLane {
    // SAFETY: the caller's contract.
    unsafe { &mut *core::ptr::read(state.cast::<*mut HostLane>()) }
}

/// Bytes of the next unit waiting on channel `ch`, a lane channel framed as
/// `e`, or `None` while none waits whole: on a mailbox edge, its next record,
/// which is one producer write whatever `e` says; otherwise the next record
/// of the ring as `e` frames it. It crosses as the lane records
/// [`first_record`] cuts from it. A ring record the framing cannot have is
/// dropped and counts in `malformed`.
fn next_framed(ch: i32, e: &Entry, malformed: &mut u64) -> Option<usize> {
    if e.framing == framing::MAILBOX || channel::channel_is_mailbox(ch) {
        return usize::try_from(channel::channel_record_len(ch))
            .ok()
            .filter(|&n| n > 0);
    }
    let max = e.max_record as usize;
    if e.framing == framing::BYTES {
        let n = channel::channel_readable_bytes(ch).min(max);
        return (n > 0).then_some(n);
    }
    let h = e.header_len();
    let mut hdr = [0u8; channel_table::HDR_MAX];
    // SAFETY: a stack buffer of at least `h` bytes.
    if unsafe { channel::channel_peek(ch, hdr.as_mut_ptr(), h) } != h as i32 {
        return None;
    }
    let want = e.record_len(&hdr[..h]);
    let buffered = channel::channel_readable_bytes(ch);
    if want < h as u64 || want > max as u64 {
        // A record this edge's framing cannot have. Whole, it goes alone and
        // the stream stays in step; otherwise it cannot be resynchronised,
        // so what is buffered goes.
        let drop = if want >= h as u64 && want <= buffered as u64 {
            want as usize
        } else {
            buffered
        };
        channel::channel_discard(ch, drop);
        *malformed += 1;
        return None;
    }
    let want = want as usize;
    (buffered >= want).then_some(want)
}

/// Take the unit of `n` bytes [`next_framed`] found on channel `ch`.
fn take_unit(ch: i32, n: usize) -> Option<Vec<u8>> {
    let mut rec = vec![0u8; n];
    // SAFETY: a buffer of `n` bytes.
    let r = unsafe { channel::channel_read(ch, rec.as_mut_ptr(), n) };
    if r <= 0 {
        return None;
    }
    rec.truncate(r as usize);
    Some(rec)
}

/// Take the next unit waiting on channel `ch` ([`next_framed`]).
fn take_framed(ch: i32, e: &Entry, malformed: &mut u64) -> Option<Vec<u8>> {
    let n = next_framed(ch, e, malformed)?;
    take_unit(ch, n)
}

impl HostLane {
    /// The next whole record waiting on `chN`, framed as its entry says.
    fn take_record(&mut self, i: usize) -> Option<Vec<u8>> {
        let e = *self.lane.port_entry(i)?;
        take_framed(self.ins[i], &e, &mut self.malformed[i])
    }

    /// Bytes port `i` holds for its provider and has not committed: what is
    /// staged and what waits on its channel.
    fn waiting_in(&self, i: usize) -> usize {
        let ch = self.ins[i];
        let staged = self.staged[i].as_ref().map_or(0, Vec::len);
        let queued = if channel::channel_is_mailbox(ch) {
            usize::try_from(channel::channel_record_len(ch)).unwrap_or(0)
        } else {
            channel::channel_readable_bytes(ch)
        };
        staged + queued
    }

    /// Port `i`, graph to provider: each unit taken crosses as the lane
    /// records [`first_record`] cuts from it, and what the ring has not
    /// taken stays staged. A unit that cannot begin with a record of the
    /// port's framing goes whole and counts in `malformed`. A port that
    /// drops nothing leaves a unit on its channel until the ring has room
    /// for the longest record it can begin with; the provider's doorbell
    /// for that room steps this module again.
    fn pump_in(&mut self, i: usize) -> usize {
        let Some(e) = self.lane.port_entry(i).copied() else {
            return 0;
        };
        let holds = self.overload == overload::BLOCK;
        let mut moved = 0usize;
        // What the ring takes at least, counted down as records go: its
        // indices are looked at again only for a record that needs more.
        let mut room = 0usize;
        while moved < self.step_bytes[i] {
            if self.staged[i].is_none() {
                let ch = self.ins[i];
                let Some(n) = next_framed(ch, &e, &mut self.malformed[i]) else {
                    return moved;
                };
                let need = n.min(e.max_record as usize);
                if holds && room < need {
                    room = self.lane.ask_room(i, need);
                    if room < need {
                        return moved;
                    }
                }
                self.staged[i] = take_unit(ch, n);
            }
            let Some(mut rec) = self.staged[i].take() else {
                return moved;
            };
            let Some(n) = first_record(&e, &rec) else {
                self.malformed[i] += 1;
                moved += rec.len();
                continue;
            };
            match self.lane.send(i, &rec[..n]) {
                Ok(()) => {
                    moved += n;
                    room = room.saturating_sub(fluxor_host_lane::ring::footprint(n));
                    if n < rec.len() {
                        rec.drain(..n);
                        self.staged[i] = Some(rec);
                    }
                    continue;
                }
                Err(SendError::TooBig | SendError::NoPort) => {
                    self.malformed[i] += 1;
                    moved += rec.len();
                    continue;
                }
                Err(SendError::Full | SendError::Closed) => {}
            }
            match self.overload {
                overload::DROP_OLDEST => match self.take_record(i) {
                    Some(newer) => {
                        self.dropped[i] += 1;
                        moved += rec.len();
                        self.staged[i] = Some(newer);
                    }
                    None => {
                        self.staged[i] = Some(rec);
                        return moved;
                    }
                },
                overload::DROP_NEWEST => {
                    self.staged[i] = Some(rec);
                    match self.take_record(i) {
                        Some(newer) => {
                            self.dropped[i] += 1;
                            moved += newer.len();
                        }
                        None => return moved,
                    }
                }
                _ => {
                    self.staged[i] = Some(rec);
                    return moved;
                }
            }
        }
        moved
    }

    /// Port `i`, provider to graph.
    fn pump_out(&mut self, i: usize) -> usize {
        let ch = self.outs[i];
        let mut moved = 0usize;
        while moved < self.step_bytes[i] {
            if let Some(rec) = self.held[i].take() {
                // SAFETY: a live buffer of the record's length.
                let w = unsafe { channel::channel_write(ch, rec.as_ptr(), rec.len()) };
                if w != rec.len() as i32 {
                    if w != channel::CHAN_EAGAIN {
                        // It can never fit: holding it would hold the port
                        // for ever.
                        self.malformed[i] += 1;
                        crate::error!(
                            "[host_lane] module {}: a {}-byte record on port {i} takes more \
                             than its channel holds ({} bytes); dropped",
                            self.slot,
                            rec.len(),
                            channel::channel_ring_bytes(ch)
                        );
                        moved += rec.len();
                        continue;
                    }
                    self.held[i] = Some(rec);
                    return moved;
                }
                moved += rec.len();
                continue;
            }
            match self.lane.recv(i, &mut self.rx) {
                Ok(Some(n)) => self.held[i] = Some(self.rx[..n].to_vec()),
                _ => {
                    self.say_cut(i);
                    return moved;
                }
            }
        }
        moved
    }

    /// End port `i`'s channel with `SET_ERR` once the provider has cut its
    /// output short and every record it sent is on the channel: the reader
    /// learns the stream is not whole after taking all of it.
    fn say_cut(&mut self, i: usize) {
        if self.cut_said[i] || self.held[i].is_some() || !self.lane.output_cut(i) {
            return;
        }
        self.cut_said[i] = true;
        let _ = channel::set_err_as(self.outs[i], self.slot as ModuleId);
    }

    /// Ask the provider for its telemetry readings every
    /// [`METRICS_INTERVAL`] while something collects telemetry, and emit
    /// each reading it answers as one of this instance's metric records:
    /// the instruments are the module's, as its manifest declares them.
    fn report_metrics(&mut self) {
        use crate::kernel::sys::telemetry_ring;
        use fluxor_abi::contracts::telemetry as tlm;
        if telemetry_ring::is_enabled() {
            let now = std::time::Instant::now();
            if now >= self.metrics_due {
                self.metrics_due = now + METRICS_INTERVAL;
                self.lane.ask_metrics();
            }
        }
        let readings = self.lane.take_metrics();
        if readings.is_empty() {
            return;
        }
        let me = self.slot as u16;
        let t = crate::kernel::sys::hal::now_micros();
        let mut rec = [0u8; tlm::METRIC_SCALAR_SIZE];
        for r in readings {
            if let Some(n) = tlm::write_metric_scalar(&mut rec, me, t, r.kind, r.id, r.value) {
                telemetry_ring::emit(me, &rec[..n]);
            }
        }
    }

    /// The owners the provider reports realised or failed: the kernel
    /// commits or releases each.
    fn settle_owners(&mut self) {
        for ev in self.lane.take_owner_events() {
            let owner = OwnerHandle {
                slot: ev.slot,
                generation: ev.generation,
            };
            crate::kernel::workload::admission::settle(self.slot, owner, ev.rc);
        }
    }

    /// Tell the provider what `owner` may claim through port entry `index`
    /// (`on` = [`gate::PORT`]) or dynamic lane `index` ([`gate::LANE`]) now,
    /// and remember what was told. A provider that is away is told nothing:
    /// the next is told every gate as it starts ([`Self::reopened`]).
    fn tell_gate(&mut self, on: u8, index: u8, owner: OwnerHandle) {
        if self.lane.closed() {
            return;
        }
        let told = gate_flags(owner);
        let mut grants = [0u8; GRANTS_MAX];
        let mut len = 0usize;
        if !owner.is_node() {
            let mut arg = [0u8; 8];
            arg[..2].copy_from_slice(&owner.slot.to_le_bytes());
            arg[4..].copy_from_slice(&owner.generation.to_le_bytes());
            // Grants past what one gate carries are none.
            let n = crate::kernel::workload::endpoints::owner_grants(
                owner.slot,
                owner.generation,
                &mut arg,
                &mut grants,
            );
            len = usize::try_from(n).unwrap_or(0);
        }
        let g = Gate {
            on,
            index,
            owner_slot: owner.slot,
            owner_generation: owner.generation,
            flags: told,
            grants: grants[..len].to_vec(),
        };
        if let Err(rc) = self.lane.gate(&g) {
            crate::warn!(
                "[host_lane] module {}: gate for owner slot {} not told (rc={rc})",
                self.slot,
                owner.slot
            );
        }
        if on == gate::PORT {
            if let Some(g) = self.port_gates.get_mut(usize::from(index)) {
                *g = Some((owner, told));
            }
        } else if let Some(l) = self.lanes.iter_mut().find(|l| l.key == index) {
            l.told = Some(told);
        }
    }

    /// Tell the provider every gate whose owner's admission or authority
    /// moved since it was last told.
    fn refresh_gates(&mut self) {
        for i in 0..host_provider::MAX_CHANNELS {
            if let Some((owner, told)) = self.port_gates[i] {
                if !owner.is_node() && gate_flags(owner) != told {
                    self.tell_gate(gate::PORT, i as u8, owner);
                }
            }
        }
        for k in 0..self.lanes.len() {
            let (key, owner, told) = (self.lanes[k].key, self.lanes[k].owner, self.lanes[k].told);
            if told != Some(gate_flags(owner)) {
                self.tell_gate(gate::LANE, key, owner);
            }
        }
    }

    /// Take every lane change the kernel queued for this instance, before
    /// any lane's records move.
    fn take_lanes(&mut self) {
        use crate::abi::kernel_abi::lane;
        if self.lane.lanes_capacity() == 0 {
            return;
        }
        let mut rec = [0u8; lane::RECORD_LEN];
        while crate::kernel::workload::lanes::take(self.slot, &mut rec) == lane::RECORD_LEN as i32 {
            let owner = OwnerHandle {
                slot: u16::from_le_bytes([
                    rec[lane::OFF_OWNER_SLOT],
                    rec[lane::OFF_OWNER_SLOT + 1],
                ]),
                generation: u32::from_le_bytes([
                    rec[lane::OFF_OWNER_GEN],
                    rec[lane::OFF_OWNER_GEN + 1],
                    rec[lane::OFF_OWNER_GEN + 2],
                    rec[lane::OFF_OWNER_GEN + 3],
                ]),
            };
            let word =
                |at: usize| i32::from_le_bytes([rec[at], rec[at + 1], rec[at + 2], rec[at + 3]]);
            match rec[lane::OFF_OP] {
                lane::OP_ATTACH => {
                    self.attach(
                        owner,
                        rec[lane::OFF_KEY],
                        word(lane::OFF_COMMANDS),
                        word(lane::OFF_EVENTS),
                    );
                }
                lane::OP_DETACH => {
                    let mut k = 0;
                    while k < self.lanes.len() {
                        if self.lanes[k].owner == owner {
                            let l = self.lanes.swap_remove(k);
                            let _ = self.lane.lane_del(l.key);
                            crate::info!(
                                "[host_lane] module {}: owner slot {} lane {} detached",
                                self.slot,
                                owner.slot,
                                l.owner_key
                            );
                        } else {
                            k += 1;
                        }
                    }
                }
                lane::OP_DRAIN => {
                    for k in 0..self.lanes.len() {
                        if self.lanes[k].owner == owner {
                            let key = self.lanes[k].key;
                            let _ = self.lane.lane_drain(key);
                            self.tell_gate(gate::LANE, key, owner);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    /// Take `(commands, events)`, lane `owner_key` of `owner`, as a dynamic
    /// lane of the provider's, its gate told before any of its records, or
    /// of the next one's while it is away ([`Self::hand_over`]). A lane no
    /// provider will carry is closed: its events end in error and its
    /// commands are read by no one, so its module sees the refusal rather
    /// than a lane that never answers.
    fn attach(&mut self, owner: OwnerHandle, owner_key: u8, commands: i32, events: i32) {
        if commands < 0 || events < 0 || commands == events {
            crate::warn!(
                "[host_lane] module {}: owner slot {} lane {owner_key} refused: its channels",
                self.slot,
                owner.slot
            );
            refuse_lane(commands, events);
            return;
        }
        let Some(key) = (0..=u8::MAX).find(|k| !self.lanes.iter().any(|l| l.key == *k)) else {
            crate::warn!(
                "[host_lane] module {}: owner slot {} lane {owner_key} refused: no lane key free",
                self.slot,
                owner.slot
            );
            refuse_lane(commands, events);
            return;
        };
        let k = self.lanes.len();
        self.lanes.push(DynLane {
            key,
            owner,
            owner_key,
            commands,
            events,
            staged: VecDeque::new(),
            held: VecDeque::new(),
            open: OpenSet::default(),
            told: None,
            delivered: 0,
            sent: 0,
            unread: None,
            read: None,
        });
        match self.hand_over(k) {
            Ok(true) => {
                self.tell_gate(gate::LANE, key, owner);
                crate::info!(
                    "[host_lane] module {}: owner slot {} lane {owner_key} carried as lane {key}",
                    self.slot,
                    owner.slot
                );
            }
            Ok(false) => crate::info!(
                "[host_lane] module {}: owner slot {} lane {owner_key} waits for `{}` to start \
                 again",
                self.slot,
                owner.slot,
                self.runtime
            ),
            Err(rc) => self.refuse(k, rc),
        }
    }

    /// Hand lane `k` to the provider with what it has open: `Ok(true)`.
    /// `Ok(false)` leaves it waiting, its commands on their channel: the
    /// provider is away, and the next is handed it as it starts. An error
    /// when no provider will carry it: this one cannot be handed it, or no
    /// other is started.
    fn hand_over(&mut self, k: usize) -> Result<bool, i32> {
        let max = self.lane_entry.max_record;
        let l = &mut self.lanes[k];
        l.told = None;
        match self
            .lane
            .lane_add(l.key, l.owner.slot, l.owner.generation, max)
        {
            Ok(()) => {
                let open = std::mem::take(&mut l.open);
                if let Err(open) = self.lane.lane_resume(l.key, open) {
                    l.open = open;
                }
                Ok(true)
            }
            Err(_) if self.lane.closed() && self.starts_again() => Ok(false),
            Err(rc) => Err(rc),
        }
    }

    /// Let go of lane `k`, which no provider will carry (`rc`).
    fn refuse(&mut self, k: usize, rc: i32) {
        self.close_lane(k, &format!("no provider will carry it (rc={rc})"));
    }

    /// Close lane `k` behind the events its channel still takes.
    fn close_lane(&mut self, k: usize, why: &str) {
        let mut l = self.lanes.swap_remove(k);
        l.deliver();
        crate::warn!(
            "[host_lane] module {}: owner slot {} lane {} closed: {why}",
            self.slot,
            l.owner.slot,
            l.owner_key
        );
        refuse_lane(l.commands, l.events);
    }

    /// Dynamic lane `k`'s records, both ways. Its commands wait on their
    /// channel while the provider's ring is full, or there is no provider:
    /// the workload's producer sees the back-pressure. Whether it stopped at
    /// its burst rather than for room or for want of records: nothing else
    /// steps this module for one it has staged or holds itself.
    fn pump_lane(&mut self, k: usize) -> bool {
        let mut dropped = 0u64;
        let mut more = false;
        let l = &mut self.lanes[k];
        for left in (0..LANE_BURST).rev() {
            if l.staged.is_empty() {
                l.staged
                    .extend(take_framed(l.commands, &self.lane_entry, &mut dropped));
            }
            let Some(rec) = l.staged.front_mut() else {
                break;
            };
            let sent = match first_record(&self.lane_entry, rec) {
                Some(n) => self.lane.lane_send(l.key, &rec[..n]).map(|()| n),
                None => Err(SendError::TooBig),
            };
            match sent {
                Ok(n) if n < rec.len() => {
                    l.sent += n as u64;
                    rec.drain(..n);
                }
                Ok(_) => {
                    l.sent += rec.len() as u64;
                    l.staged.pop_front();
                }
                Err(SendError::TooBig | SendError::NoPort) => {
                    dropped += 1;
                    l.sent += rec.len() as u64;
                    l.staged.pop_front();
                }
                Err(SendError::Full | SendError::Closed) => break,
            }
            more |= left == 0;
        }
        for left in (0..LANE_BURST).rev() {
            if !l.deliver() {
                break;
            }
            match self.lane.lane_recv(l.key, &mut self.lane_rx) {
                Ok(Some(n)) => l.held.push_back(self.lane_rx[..n].to_vec()),
                _ => break,
            }
            more |= left == 0;
        }
        l.follow(&mut self.lane, self.slot);
        if dropped > 0 {
            crate::warn!(
                "[host_lane] module {}: lane {} dropped {dropped} record(s) its framing cannot have",
                self.slot,
                l.owner_key
            );
        }
        more
    }

    /// End each wired input that is over: every predecessor of the instance
    /// has finished (or the provider asked to settle), its channel is empty
    /// and nothing taken from it waits to be committed.
    fn end_inputs(&mut self) {
        let due = self.lane.settle_asked()
            || scheduler::module_completion_predecessors_finished(self.slot);
        if !due {
            return;
        }
        for i in 0..self.lane.ports() {
            let ch = self.ins[i];
            if ch < 0 || self.lane.input_ended(i) || self.staged[i].is_some() {
                continue;
            }
            let r = channel::channel_poll(ch, channel::POLL_IN | channel::POLL_ERR);
            if r >= 0 && (r as u32 & channel::POLL_IN) != 0 {
                continue;
            }
            // `POLL_ERR`: the producer ended the stream short of its whole,
            // or failed.
            let cut = r >= 0 && (r as u32 & channel::POLL_ERR) != 0;
            let _ = self.lane.end_input(i, cut);
        }
    }

    /// Whether this instance's work is over by its outputs: it takes no
    /// input, serves nothing and carries no lanes, and the provider has
    /// ended every output, whose records are all on their channels.
    fn outputs_over(&mut self) -> bool {
        if !self.serves.is_empty() || self.lane.lanes_capacity() > 0 {
            return false;
        }
        let n = self.lane.ports();
        if self.ins[..n].iter().any(|&c| c >= 0) {
            return false;
        }
        (0..n).all(|i| {
            self.lane.output_ended(i)
                && (self.outs[i] < 0 || (self.held[i].is_none() && self.lane.output_drained(i)))
        })
    }

    /// Retire: the provider is asked to stop (it is waited for when the
    /// instance is dropped or the runtime ends), and the step answers done.
    fn retire(&mut self) {
        self.retired = true;
        self.stopped = true;
        self.lane.ask_stop();
    }

    /// Whether the provider ended its work with its inputs: it takes ends,
    /// carries no contract and no lane, and every wired input was ended to
    /// it. Such a provider exits by design and is not started again.
    fn inputs_over(&self) -> bool {
        self.lane.takes_ends()
            && self.serves.is_empty()
            && self.lane.lanes_capacity() == 0
            && (0..self.lane.ports()).all(|i| self.ins[i] < 0 || self.lane.input_ended(i))
    }

    /// Whether a provider that ends is started again: not the run's
    /// terminal, not one this runtime stopped, not one that ended its work
    /// with its inputs.
    fn starts_again(&self) -> bool {
        !self.terminal && !self.stopped && !self.inputs_over()
    }

    /// Handle the lane's close, once its provider has ended: the next start
    /// waits for that, as does everything the provider was to say of what it
    /// leaves.
    fn settle_close(&mut self) {
        if !self.lane.closed() || self.standing == Standing::Ended {
            return;
        }
        if self.standing == Standing::Runs {
            self.standing = Standing::Ending;
            crate::warn!("[host_lane] module {}: lane closed", self.slot);
        }
        if !self.lane.ended() {
            return;
        }
        self.standing = Standing::Ended;
        self.settle_owners();
        // The owners it was admitted for go through the normal release.
        crate::kernel::workload::admission::provider_gone(self.slot);
        if self.terminal && self.lane.exit_status().is_none() {
            // The terminal's provider went without ending the run: the run
            // cannot be said to have finished well.
            set_run_exit(1);
        }
        self.leave_lanes();
        // What it left is taken up from here in the next pass.
        crate::kernel::ipc::event::wake_next_pass(self.slot);
        if !self.starts_again() {
            while let Some(k) = self.lanes.len().checked_sub(1) {
                self.refuse(k, answer::IO_FAILED);
            }
            return;
        }
        // Every handle it minted named state of the instance that ended.
        provider::retire_served_routes(self.slot as ModuleId);
        self.restart.arm(std::time::Instant::now());
        crate::warn!(
            "[host_lane] module {}: its provider `{}` ended unasked; it starts again",
            self.slot,
            self.runtime
        );
    }

    /// Every dynamic lane takes back what the ended provider left of it. One
    /// that ended while still taking up what it was handed may have ended of
    /// that: after [`TAKE_UP_TRIES`] in a row nothing is handed on, and each
    /// lane is told that what it had open is gone. A lane whose consumer
    /// falls [`UNREAD_MAX`] behind over one provider after another is closed.
    fn leave_lanes(&mut self) {
        self.untaken = if self.lane.resuming() {
            self.untaken + 1
        } else {
            0
        };
        let give_up = self.untaken >= TAKE_UP_TRIES;
        for k in (0..self.lanes.len()).rev() {
            let l = &mut self.lanes[k];
            let behind = !l.held.is_empty();
            if let Some(left) = self.lane.lane_leave(l.key) {
                l.provider_ended(left);
            }
            if give_up {
                l.held.extend(l.open.give_up());
            }
            let unread: usize = l.held.iter().map(Vec::len).sum();
            if behind && unread > UNREAD_MAX {
                self.close_lane(k, &format!("its consumer left {unread} bytes unread"));
            }
        }
        if give_up {
            self.untaken = 0;
            crate::warn!(
                "[host_lane] module {}: `{}` ended {TAKE_UP_TRIES} times running while taking up \
                 what was open: the next starts without it",
                self.slot,
                self.runtime
            );
        }
    }

    /// Carry on over `lane`, the provider started again: callers start
    /// over, every wired input's gate is told to it and every dynamic lane
    /// handed to it, and records staged or held for the ended instance move
    /// on. No lane's gate is told before every lane's open set is handed
    /// over.
    fn reopened(&mut self, lane: Lane) {
        self.lane = lane;
        self.standing = Standing::Runs;
        self.callers.clear();
        self.port_gates = [None; host_provider::MAX_CHANNELS];
        for i in 0..self.lane.ports() {
            if self.ins[i] >= 0 {
                let owner = scheduler::channel_producer_owner(self.ins[i]);
                self.tell_gate(gate::PORT, i as u8, owner);
            }
        }
        let mut k = 0;
        while k < self.lanes.len() {
            match self.hand_over(k) {
                Ok(true) => k += 1,
                // It ended as it started: this lane and the rest wait for
                // the start after.
                Ok(false) => break,
                Err(rc) => self.refuse(k, rc),
            }
        }
        self.lane.resumed();
        for k in 0..self.lanes.len() {
            let (key, owner) = (self.lanes[k].key, self.lanes[k].owner);
            self.tell_gate(gate::LANE, key, owner);
        }
        // What waited for it, staged or on a channel, goes to it in the next
        // pass: its writers have rung for it already.
        crate::kernel::ipc::event::wake_next_pass(self.slot);
        crate::info!(
            "[host_lane] module {}: `{}` started again (start {}) child={} pid={} incarnation={:02x?}",
            self.slot,
            self.runtime,
            self.restart.count,
            self.lane.child().unwrap_or(0),
            self.lane.pid().unwrap_or(0),
            &self.lane.incarnation()[..4]
        );
    }

    /// Keep the lane's control socket in the domain loop's wait while the
    /// lane is open and `on`, so the provider's doorbell steps this module;
    /// out of it otherwise (a closed socket stays readable for ever).
    fn watch(&mut self, on: bool) {
        let fd = if on && !self.lane.closed() {
            self.lane.control_fd()
        } else {
            super::wait::UNBOUND
        };
        if fd != self.bound_fd {
            if !super::wait::bind(self.slot, fd) {
                crate::warn!(
                    "[host_lane] module {}: the domain loop's wait is full; its provider's \
                     doorbell is not watched",
                    self.slot
                );
            }
            self.bound_fd = fd;
        }
    }

    /// Put every ring the provider produces into to sleep, but those whose
    /// records cannot go on: whether one of the rest already holds a record.
    /// A port or a dynamic lane with a record in hand waits for the reader of
    /// its channel, which refused the record for want of room and wakes this
    /// module once a read has made that room; the step it wakes reads the
    /// ring on, and leaves it to sleep here. A port with no channel is read
    /// by no one.
    fn arm_doorbells(&mut self) -> bool {
        for i in 0..self.lane.ports() {
            let blocked = self.outs[i] < 0 || self.held[i].is_some();
            self.lane.port_blocked(i, blocked);
        }
        for l in &self.lanes {
            self.lane.lane_blocked(l.key, !l.held.is_empty());
        }
        self.lane.arm_doorbells()
    }

    /// End a dispatch that waited on the provider (a call's answer, a
    /// release's acknowledgement). The wait read the control socket, so the
    /// doorbells the provider rang meanwhile are spent, and each ring it
    /// rang for holds a record no doorbell will announce again. So every
    /// ring is put back to sleep, as this module's own step leaves them,
    /// and one that already holds a record steps this module next pass: so
    /// does an answer taken in while `answers` says its caller is to collect
    /// it (that step wakes the callers waiting on it). A release can come
    /// from outside a pass, so the core is rung as well: the pass it runs
    /// releases the wake.
    fn rearm_after_wait(&mut self, answers: bool) {
        let owed = self.arm_doorbells();
        if owed || (answers && self.lane.answered_pending()) {
            crate::kernel::ipc::event::wake_next_pass(self.slot);
            crate::kernel::sys::hal::wake_scheduler();
        }
    }

    /// End a step that waits: answers that came in wake the callers told to
    /// call again, the provider's next record rings the doorbell (or one
    /// already there steps this module again), and a look at a provider being
    /// ended, a restart or a metrics ask that falls due is a window.
    fn settle_wakes(&mut self) {
        use crate::kernel::exec::scheduler;
        if self.lane.take_answered() {
            crate::kernel::ipc::event::notify_waiters(self.slot);
        }
        self.watch(true);
        if self.arm_doorbells() {
            crate::kernel::ipc::event::wake_next_pass(self.slot);
        }
        let now = std::time::Instant::now();
        let mut due = if self.standing == Standing::Ending {
            Some(ENDING_CHECK)
        } else {
            self.restart.next_check(now)
        };
        if crate::kernel::sys::telemetry_ring::is_enabled() {
            let m = self.metrics_due.saturating_duration_since(now);
            due = Some(due.map_or(m, |d| d.min(m)));
        }
        match due {
            Some(d) => {
                // Neither is exact: an eighth of the wait, at least a
                // millisecond, lets the wake share a pass with others.
                let us = u32::try_from(d.as_micros()).unwrap_or(u32::MAX);
                let slack = (us / 8).max(1_000);
                scheduler::set_wake_at(self.slot, us, us.saturating_add(slack));
            }
            None => {
                scheduler::set_wake_at(self.slot, 0, 0);
            }
        }
    }

    /// Tell the provider about callers that are gone.
    fn reap_callers(&mut self) {
        let mut k = 0;
        while k < self.callers.len() {
            let (s, g) = self.callers[k];
            if scheduler::module_slot_generation(s as usize) != g {
                self.callers.swap_remove(k);
                self.lane.caller_gone(s, g);
            } else {
                k += 1;
            }
        }
    }
}

/// Close a lane the provider does not carry: its events end in error (HUP
/// and ERR, which a module polling them reads as the lane refused), and
/// its commands are committed and dropped, so their producer never waits
/// on a reader that does not exist. The channels stay the owner's, closed
/// with its edges.
fn refuse_lane(commands: i32, events: i32) {
    if events >= 0 {
        channel::channel_producer_gone(events, true);
    }
    if commands >= 0 && commands != events {
        channel::channel_set_reader_gone(commands);
    }
}

/// # Safety
/// `state` is this instance's arena state, the step's alone.
unsafe extern "C" fn host_lane_step(state: *mut u8) -> i32 {
    // SAFETY: the kernel hands the step its own instance's state.
    let st = unsafe { instance_state(state) };
    if st.retired {
        st.watch(false);
        return 1;
    }
    if !st.serves.is_empty() {
        st.lane
            .tick(|s, g| scheduler::module_slot_generation(s as usize) == g);
        st.reap_callers();
    } else {
        st.lane.poll_control();
    }
    st.settle_owners();
    st.report_metrics();
    st.take_lanes();
    st.refresh_gates();
    let mut more = false;
    for k in 0..st.lanes.len() {
        more |= st.pump_lane(k);
    }
    let mut moved = 0;
    for i in 0..st.lane.ports() {
        if st.ins[i] >= 0 {
            moved += st.pump_in(i);
        }
        if st.outs[i] >= 0 {
            moved += st.pump_out(i);
        }
    }
    if moved > 0 || more {
        // Records crossed: more may be waiting on either side, so the lane
        // is stepped again in the next pass.
        crate::kernel::ipc::event::wake_next_pass(st.slot);
    }
    if st.lane.takes_ends() {
        st.end_inputs();
        if let Some(status) = st.lane.exit_status() {
            if st.terminal {
                crate::info!(
                    "[host_lane] module {}: the run is over (status {status})",
                    st.slot
                );
                set_run_exit(status);
                st.retire();
                st.watch(false);
                return 1;
            }
            crate::error!(
                "[host_lane] module {}: its provider ended the run, which only the run's \
                 terminal may; the lane is closed",
                st.slot
            );
            st.stopped = true;
            st.lane.stop();
        } else if st.outputs_over() {
            st.retired = true;
            st.watch(false);
            return 1;
        }
    }
    st.settle_close();
    if st.restart.pending() {
        match st.restart.poll(std::time::Instant::now()) {
            Some(Ok(lane)) => st.reopened(lane),
            Some(Err(e)) => crate::warn!(
                "[host_lane] module {}: `{}` did not start again: {e}",
                st.slot,
                st.runtime
            ),
            None => {}
        }
    }
    st.settle_wakes();
    0
}

/// The gate flags of `owner` now: whether it admits new work.
fn gate_flags(owner: OwnerHandle) -> u8 {
    if owner.is_node() || scheduler::owners().authorize_admit(owner) {
        gate::OPEN
    } else {
        0
    }
}

/// The uid of `owner`, or zeros when it resolves to nothing.
fn uid_of(owner: OwnerHandle) -> [u8; 16] {
    scheduler::owners()
        .lookup(owner)
        .map_or([0; 16], |e| e.owner_uid)
}

/// The opaque owner key a lane files calls under.
fn owner_key(owner: OwnerHandle) -> u64 {
    (u64::from(owner.slot) << 32) | u64::from(owner.generation)
}

/// The module waiting for the answer to the call `caller` makes now: the
/// one it is serving when it is the workloads' layer (`owner_fs`), which
/// passes their calls on as its own, and `caller` itself otherwise. Another
/// provider's nested calls are its own work, which it may begin inside one
/// module's call and come back for in its step or in another's.
fn requester_of(caller: usize) -> usize {
    let serving = scheduler::caller_serving_index();
    if serving < scheduler::module_slots() && provider::holds_workload_layer(caller) {
        serving
    } else {
        caller
    }
}

/// A served contract's call, made by the module the kernel names as the
/// caller.
///
/// # Safety
/// `state` is the instance this dispatch was registered with; `arg` is
/// valid for `arg_len` bytes of reads and writes for the call.
unsafe extern "C" fn host_lane_dispatch(
    state: *mut u8,
    handle: i32,
    opcode: u32,
    arg: *mut u8,
    arg_len: usize,
    data: *mut u8,
    data_len: usize,
) -> i32 {
    // SAFETY: the registered state is the boxed instance, alive while its
    // layers are.
    let st = unsafe { &mut *state.cast::<HostLane>() };
    let arg: &mut [u8] = if arg.is_null() || arg_len == 0 {
        &mut []
    } else {
        // SAFETY: the caller's contract.
        unsafe { core::slice::from_raw_parts_mut(arg, arg_len) }
    };
    if opcode == crate::abi::internal::reconfigure::OWNER_RELEASED {
        if let (Some(s), Some(g)) = (arg.get(0..2), arg.get(4..8)) {
            let owner = OwnerHandle {
                slot: u16::from_le_bytes([s[0], s[1]]),
                generation: u32::from_le_bytes([g[0], g[1], g[2], g[3]]),
            };
            st.lane.owner_gone(owner_key(owner));
            // Nothing is open for it any more, provider or none.
            for l in st.lanes.iter_mut().filter(|l| l.owner == owner) {
                l.open = OpenSet::default();
            }
            if !st
                .lane
                .owner_released(owner.slot, owner.generation, RELEASE_WAIT)
            {
                crate::warn!(
                    "[host_lane] module {}: the provider did not let go of owner slot {} within {:?}",
                    st.slot,
                    owner.slot,
                    RELEASE_WAIT
                );
            }
            // The wait for the acknowledgement read the control socket, and
            // with it every doorbell the provider rang meanwhile (a socket's
            // accept, its data): `owner_gone` took the answers in too.
            st.rearm_after_wait(true);
        }
        return 0;
    }
    let contract = ((opcode >> 8) & 0xFF) as u16;
    if !st.serves.contains(&contract) {
        return answer::UNKNOWN_OP;
    }
    let data: &mut [u8] = if data.is_null() || data_len == 0 {
        &mut []
    } else {
        // SAFETY: the caller's contract: `data` is the op's span, valid for
        // `data_len` bytes of reads and writes for the call.
        unsafe { core::slice::from_raw_parts_mut(data, data_len) }
    };
    let caller_idx = scheduler::caller_module_index();
    let slot = caller_idx as u16;
    let generation = scheduler::module_slot_generation(caller_idx);
    let owner = scheduler::module_owner(caller_idx);
    let authority = scheduler::owners().authority_of(owner);
    let requester = requester_of(caller_idx);
    let req = CallReq {
        caller: fluxor_host_lane::frame::Caller {
            slot,
            generation,
            owner_uid: uid_of(owner),
            authority_uid: uid_of(authority),
        },
        requester: Some((
            requester as u16,
            scheduler::module_slot_generation(requester),
        )),
        owner: owner_key(scheduler::module_owner(requester)),
        contract,
        opcode,
        handle,
        admitted: crate::kernel::workload::admission::current().map(|o| (o.slot, o.generation)),
    };
    let rc = st.lane.call_data(req, arg, data, CALL_WAIT).rc;
    st.rearm_after_wait(crate::kernel::ipc::event::is_call_again(rc));
    if rc >= 0 && !st.callers.contains(&(slot, generation)) {
        st.callers.push((slot, generation));
    }
    rc
}
