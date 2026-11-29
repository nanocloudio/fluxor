//! How the Linux runtime realises a host-provider module
//! (`HalOps::host_provider`): the provider process behind its ports and
//! contracts, reached over a host lane.
//!
//! The instance starts its provider (the record's runtime, a binary beside
//! this runtime's own, pinned by its digest) when it is built and stops it
//! when it is dropped, which is before the graph's state is reset on a
//! rebuild and when its owner is released. Between the two it is a carrier:
//!
//! - **Ports.** Lane channel *i* carries the module ports its record names:
//!   each step takes whole records off the input port and commits them to
//!   the provider's ring — a mailbox edge's record, one producer write, as
//!   the run of the channel's records it holds, a byte stream's in pieces
//!   of its largest — and takes the provider's records off its ring onto
//!   the output port. A record the provider's ring cannot take is held or
//!   dropped by the record's overload; a record the output cannot take
//!   stays on the ring, so the provider sees the backpressure.
//! - **Start.** The instance is built once the provider has said `READY`,
//!   and the records it committed before then (how things stand as it
//!   starts: a surface's traits, a sink's format) are on its output ports
//!   before the graph's first step.
//! - **Contracts.** For each contract in `serves`, the instance is that
//!   contract's provider: a call reaches the provider with the calling
//!   module's identity filled in from the kernel's tables, and is answered
//!   by the key vault's resumable rule (`fluxor_host_lane::runtime`).
//!
//! - **Owner facts.** A provider that takes them is told each owner's host
//!   process as the host-process backend starts it — its init's pid and a
//!   `NETLINK_ROUTE` socket this runtime opens inside its network namespace
//!   — and when it is gone ([`owner_facts`]).
//! - **Dynamic lanes.** An instance whose record states lanes is a lane
//!   target under the module's own name: each lane attached there (`kernel::workload::lanes`),
//!   under the owner of the module writing its commands, becomes a dynamic lane of the provider's in attach order, its
//!   commands carried down and its events up whole, `tlv16`-framed, as port
//!   records are; detached and drained with its owner. A lane the provider
//!   cannot carry is closed, its events ending in error.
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
//! capabilities, `fluxor_host_lane::privilege::caps_of`) and no others. A provider that exits closes the lane: calls out answer
//! `EIO` and records for it are held or dropped by the overload. Nothing a provider does can take the scheduler down with
//! it.

use std::ffi::OsString;
use std::time::Duration;

use fluxor_contracts::channel_table::{self, framing, Entry};
use fluxor_host_lane::control::{gate, Gate, OwnerFact};
use fluxor_host_lane::privilege::Privilege;
use fluxor_host_lane::runtime::{first_record, CallReq, Lane, SendError, Spec};

use crate::kernel::exec::scheduler::{self, ModuleId};
use crate::kernel::ipc::channel;
use crate::kernel::module::provider;
use crate::kernel::sys::errno;
use crate::kernel::workload::owner::OwnerHandle;

use fluxor_contracts::host_provider;

/// Largest record a port channel may declare.
pub const PORT_RECORD_MAX: u32 = 16 << 20;

/// How long a contract call waits for its answer before answering `EAGAIN`.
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

use host_provider::overload;

/// The environment a provider is started with: the names it may read from
/// this runtime's, and nothing else. What is passed is the operating
/// system's environment a provider's own library needs and secrets, which
/// reach a provider this way and never as params, which land in the node
/// image. The runtime's own settings are told ([`provider_told`]); the
/// log filter is the one more name every provider is given ([`provider_log`]).
fn provider_env(runtime: &str) -> &'static [&'static str] {
    match runtime {
        "fluxor-provider-hsm" => &["FLUXOR_HSM_USER_PIN", "SOFTHSM2_CONF"],
        // The search path its rule tool is found on.
        "fluxor-provider-net" => &["PATH"],
        // The window system's sockets and the session's authority.
        "fluxor-provider-window" => &[
            "DISPLAY",
            "WAYLAND_DISPLAY",
            "XDG_RUNTIME_DIR",
            "XAUTHORITY",
        ],
        // The sound server a device library may route through, and where
        // its per-user configuration lies.
        "fluxor-provider-playback" => &["XDG_RUNTIME_DIR", "HOME"],
        // Where the Vulkan loader finds its drivers.
        "fluxor-provider-gpu" => &["VK_ICD_FILENAMES", "VK_DRIVER_FILES", "XDG_DATA_DIRS"],
        _ => &[],
    }
}

/// The log filter (`FLUXOR_LOG`) every provider runs with. Its stderr is
/// this runtime's, so it takes this runtime's filter; in an applet run,
/// where this runtime's own records reach stderr only as errors and the
/// rest go to the run's file, which a provider does not write, it logs
/// errors only, unless the person asked to see every record
/// (`--exec-log-stderr`).
fn provider_log() -> Option<OsString> {
    let f = super::flags::get();
    if f.exec.is_some() && !f.exec_log_stderr {
        return Some(OsString::from("error"));
    }
    std::env::var_os("FLUXOR_LOG")
}

/// What this runtime tells a provider of its own, as its second argument
/// (`fluxor_host_lane::provider::told`): every provider the runtime's clock
/// origin, so the times it states are the runtime's; one whose mailbox
/// ports graph edges size, each port's record bound
/// (`fluxor_host_lane::provider::MAILBOX_BYTES`); the network provider
/// the runtime's settings it acts on (`--state-dir`, `--instance`,
/// `--run-dir`, `--tunable-dir`, `--net-policy-dryrun`) and, in node-agent
/// mode, the directory the owner facts land in (beside `--plan`), where it
/// writes its bound-endpoint report (`fluxor_contracts::node_facts::bound_endpoints`).
fn provider_told(runtime: &str, mailbox_bytes: &[(usize, u32)]) -> Result<String, String> {
    let origin = super::hal::clock_origin_us().to_string();
    let mut words: Vec<(&str, String)> = vec![("clock_origin_us", origin)];
    if !mailbox_bytes.is_empty() {
        let sizes: Vec<String> = mailbox_bytes
            .iter()
            .map(|(i, n)| format!("{i}:{n}"))
            .collect();
        words.push((fluxor_host_lane::provider::MAILBOX_BYTES, sizes.join(",")));
    }
    if provider_terminal(runtime) {
        words.push(("argv", super::flags::get().app_args.join("\0")));
    }
    if runtime == "fluxor-provider-net" {
        let f = super::flags::get();
        // A provider's argument is text: a directory whose name is not is
        // refused, never told mangled.
        let path = |flag: &str, p: &Option<std::path::PathBuf>| match p {
            None => Ok(None),
            Some(p) => p.to_str().map(|s| Some(s.to_string())).ok_or_else(|| {
                format!(
                    "{flag} {} is not UTF-8, which a provider is told in",
                    p.display()
                )
            }),
        };
        for (k, v) in [
            ("state_dir", path("--state-dir", &f.state_dir)?),
            ("instance", f.instance.clone()),
            ("run_dir", path("--run-dir", &f.run_dir)?),
            ("tunable_dir", path("--tunable-dir", &f.tunable_dir)?),
            (
                "net_policy_dryrun",
                path("--net-policy-dryrun", &f.net_policy_dryrun)?,
            ),
        ] {
            if let Some(v) = v {
                words.push((k, v));
            }
        }
        if let Some(plan) = &f.plan {
            let dir = match plan.parent() {
                Some(d) if !d.as_os_str().is_empty() => d,
                _ => std::path::Path::new("."),
            };
            let dir = std::path::absolute(dir)
                .map_err(|e| format!("the owner facts directory beside --plan: {e}"))?;
            let dir = path("the owner facts directory", &Some(dir))?.unwrap_or_default();
            words.push(("facts_dir", dir));
        }
    }
    Ok(fluxor_contracts::provider_args::encode(
        words.iter().map(|(k, v)| (*k, v.as_str())),
    ))
}

/// What a provider is granted: exactly the named privileges its
/// implementation record carries (`[host_provider] privileges` of its
/// manifest), each the capabilities the Linux binding maps it to, and no
/// other.
pub fn granted(privileges: u8) -> Privilege {
    Privilege::of(privileges)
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

/// A runtime name names one file beside this runtime, and nothing else.
fn runtime_name_ok(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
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
    staged: Option<Vec<u8>>,
    held: Option<Vec<u8>>,
    /// The gate flags last told for it.
    told: Option<u8>,
}

/// One instance.
pub struct HostLane {
    slot: usize,
    lane: Lane,
    ins: [i32; host_provider::MAX_CHANNELS],
    outs: [i32; host_provider::MAX_CHANNELS],
    overload: u8,
    /// A record taken off `chN` that the provider's ring has not taken.
    staged: [Option<Vec<u8>>; host_provider::MAX_CHANNELS],
    /// A record taken off the provider's ring that `chN_rx` has not taken.
    held: [Option<Vec<u8>>; host_provider::MAX_CHANNELS],
    dropped: [u64; host_provider::MAX_CHANNELS],
    malformed: [u64; host_provider::MAX_CHANNELS],
    /// Per port, the most bytes one step moves each way: twice what its
    /// rings hold, so a step drains what is there without chasing a
    /// provider that keeps producing.
    step_bytes: [usize; host_provider::MAX_CHANNELS],
    serves: Vec<u16>,
    /// Callers that hold something at the provider: told to it when they go.
    callers: Vec<(u16, u32)>,
    /// Owner facts told to the provider, and the [`owner_facts`] generation
    /// they were last compared at.
    told: Vec<(OwnerHandle, u32)>,
    facts_seen: u64,
    closed_said: bool,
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
}

fn build(slot: usize, name_hash: u32, params: &[u8]) -> Result<Box<HostLane>, i32> {
    let refuse = |why: &str| {
        crate::error!("[inst] module {slot} = host provider refused: {why}");
        errno::EINVAL
    };
    let record = host_provider::find_in_params(params)
        .ok_or_else(|| refuse("its params carry no implementation record"))
        .and_then(|r| {
            host_provider::decode(r)
                .map_err(|e| refuse(&format!("its implementation record is malformed: {e:?}")))
        })?;
    let runtime = record.runtime.to_string();
    if !runtime_name_ok(&runtime) {
        return Err(refuse(
            "its runtime must name one binary beside the runtime",
        ));
    }
    let Some(pin) = record.pin else {
        return Err(refuse(
            "its record pins no provider binary: the node image pins the provider it runs",
        ));
    };
    let overload = record.overload;
    let privileges = record.privileges;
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
    let args = record.args.to_string();
    let mut lane_entry = [Entry::EMPTY; 1];
    channel_table::parse_into(LANE_CHANNEL.as_bytes(), PORT_RECORD_MAX, &mut lane_entry)
        .map_err(|e| refuse(&format!("the lane channel refused: {e:?}")))?;

    // Beside this runtime, where `fluxor sync` puts a project's runtimes.
    let binary = match std::env::current_exe() {
        Ok(exe) => exe.with_file_name(&runtime),
        Err(e) => return Err(refuse(&format!("this runtime's own path is unknown: {e}"))),
    };
    if !binary.is_file() {
        crate::error!(
            "[inst] module {slot} = host provider refused: no provider `{runtime}` at {}",
            binary.display()
        );
        return Err(errno::ENOENT);
    }
    let env: Vec<(OsString, OsString)> = provider_env(&runtime)
        .iter()
        .filter_map(|&name| std::env::var_os(name).map(|v| (OsString::from(name), v)))
        .chain(provider_log().map(|v| (OsString::from("FLUXOR_LOG"), v)))
        .collect();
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
    let told = provider_told(&runtime, &mailbox_bytes).map_err(|why| refuse(&why))?;
    let mut step_bytes = [0usize; host_provider::MAX_CHANNELS];
    for (i, b) in step_bytes.iter_mut().enumerate().take(n_ports) {
        *b = 2 * fluxor_host_lane::ring::capacity_with(table[i].max_record, ring_bytes[i]);
    }
    let lane = Lane::open(Spec {
        binary,
        args,
        told,
        env,
        ports: table[..n_ports].to_vec(),
        ring_bytes,
        contracts: serves.clone(),
        digest: crate::abi::abi_surface::ABI_SURFACE_DIGEST,
        pin,
        hello_timeout: HELLO_TIMEOUT,
        privilege: granted(privileges),
        lanes: lanes_cap,
        terminal: provider_terminal(&runtime),
    })
    .map_err(|e| {
        crate::error!("[inst] module {slot} = host provider refused: `{runtime}`: {e}");
        errno::EIO
    })?;
    let max = table[..n_ports]
        .iter()
        .map(|e| e.max_record as usize)
        .max()
        .unwrap_or(0);
    let mut st = Box::new(HostLane {
        slot,
        lane,
        ins,
        outs,
        overload,
        staged: Default::default(),
        held: Default::default(),
        dropped: [0; host_provider::MAX_CHANNELS],
        malformed: [0; host_provider::MAX_CHANNELS],
        step_bytes,
        serves,
        callers: Vec::new(),
        told: Vec::new(),
        facts_seen: u64::MAX,
        closed_said: false,
        rx: vec![0u8; max],
        port_gates: [None; host_provider::MAX_CHANNELS],
        lanes: Vec::new(),
        lane_entry: lane_entry[0],
        lane_rx: vec![0u8; lane_entry[0].max_record as usize],
        terminal: provider_terminal(&runtime),
        retired: false,
    });
    if !st.serves.is_empty() {
        let state = (&raw mut *st).cast::<u8>();
        for &c in &st.serves {
            let rc = provider::register_module_provider(
                c,
                slot as ModuleId,
                host_lane_dispatch,
                state,
                0,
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
        "[inst] module {slot} = host provider runtime={runtime} ports={n_ports} serves={:?} lanes={lanes_cap} pid={} incarnation={:02x?}",
        st.serves,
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

/// The next unit waiting on channel `ch`, a lane channel framed as `e`: on
/// a mailbox edge, its next record whole, which is one producer write
/// whatever `e` says; otherwise the next record of the ring as `e` frames
/// it. It crosses as the lane records [`first_record`] cuts from it. A ring
/// record the framing cannot have counts in `malformed`.
fn take_framed(ch: i32, e: &Entry, malformed: &mut u64) -> Option<Vec<u8>> {
    {
        let max = e.max_record as usize;
        if e.framing == framing::MAILBOX || channel::channel_is_mailbox(ch) {
            let n = channel::channel_record_len(ch);
            if n <= 0 {
                return None;
            }
            let mut rec = vec![0u8; n as usize];
            // SAFETY: a buffer of the record's length.
            let r = unsafe { channel::channel_read(ch, rec.as_mut_ptr(), rec.len()) };
            if r <= 0 {
                return None;
            }
            rec.truncate(r as usize);
            return Some(rec);
        }
        match e.framing {
            framing::BYTES => {
                let n = channel::channel_readable_bytes(ch).min(max);
                if n == 0 {
                    return None;
                }
                let mut rec = vec![0u8; n];
                // SAFETY: a buffer of `n` bytes.
                let r = unsafe { channel::channel_read(ch, rec.as_mut_ptr(), n) };
                if r <= 0 {
                    return None;
                }
                rec.truncate(r as usize);
                Some(rec)
            }
            _ => {
                let h = e.header_len();
                let mut hdr = [0u8; channel_table::HDR_MAX];
                // SAFETY: a stack buffer of at least `h` bytes.
                if unsafe { channel::channel_peek(ch, hdr.as_mut_ptr(), h) } != h as i32 {
                    return None;
                }
                let want = e.record_len(&hdr[..h]);
                if want < h as u64 || want > max as u64 {
                    // A record this edge's framing cannot have. Whole, it
                    // goes alone and the stream stays in step; otherwise it
                    // cannot be resynchronised, so what is buffered goes.
                    let buffered = channel::channel_readable_bytes(ch);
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
                if channel::channel_readable_bytes(ch) < want {
                    return None;
                }
                let mut rec = vec![0u8; want];
                // SAFETY: a buffer of `want` bytes, all of them buffered.
                let r = unsafe { channel::channel_read(ch, rec.as_mut_ptr(), want) };
                if r != want as i32 {
                    return None;
                }
                Some(rec)
            }
        }
    }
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
    /// port's framing goes whole and counts in `malformed`.
    fn pump_in(&mut self, i: usize) -> usize {
        let Some(e) = self.lane.port_entry(i).copied() else {
            return 0;
        };
        let mut moved = 0usize;
        while moved < self.step_bytes[i] {
            if self.staged[i].is_none() {
                match self.take_record(i) {
                    Some(r) => self.staged[i] = Some(r),
                    None => return moved,
                }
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
                    if rec.len() > channel::channel_ring_bytes(ch) as usize {
                        // It can never fit: holding it would hold the port
                        // for ever.
                        self.malformed[i] += 1;
                        crate::error!(
                            "[host_lane] module {}: a {}-byte record on port {i} is longer than \
                             its channel holds ({} bytes); dropped",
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
                _ => return moved,
            }
        }
        moved
    }

    /// Bring the provider's owner facts up to [`owner_facts`]: new owners
    /// told with a netlink socket in their network namespace, gone ones told
    /// gone.
    fn sync_owner_facts(&mut self) {
        if !self.lane.takes_owners() {
            return;
        }
        let Some((generation, facts)) = owner_facts::snapshot_if_newer(self.facts_seen) else {
            return;
        };
        self.facts_seen = generation;
        let mut k = 0;
        while k < self.told.len() {
            let (o, pid) = self.told[k];
            if facts.iter().any(|f| f.0 == o && f.1 == pid) {
                k += 1;
            } else {
                self.told.swap_remove(k);
                self.lane.owner_fact_gone(o.slot, o.generation);
            }
        }
        for &(o, pid, uid) in &facts {
            if self.told.iter().any(|t| t.0 == o) {
                continue;
            }
            let netlink = owner_facts::netlink_in(pid);
            self.lane.owner_fact(
                OwnerFact {
                    slot: o.slot,
                    generation: o.generation,
                    owner_uid: uid,
                    process: pid,
                },
                netlink.as_ref(),
            );
            self.told.push((o, pid));
        }
    }

    /// Tell the provider what `owner` may claim through port entry `index`
    /// (`on` = [`gate::PORT`]) or dynamic lane `index` ([`gate::LANE`]) now,
    /// and remember what was told.
    fn tell_gate(&mut self, on: u8, index: u8, owner: OwnerHandle) {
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

    /// Carry `(commands, events)`, lane `owner_key` of `owner`, as a dynamic
    /// lane of the provider's. A lane the provider cannot carry is closed:
    /// its events end in error and its commands are read by no one, so its
    /// module sees the refusal rather than a lane that never answers.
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
        let rc = self.lane.lane_add(
            key,
            owner.slot,
            owner.generation,
            self.lane_entry.max_record,
        );
        if let Err(rc) = rc {
            crate::warn!(
                "[host_lane] module {}: owner slot {} lane {owner_key} not carried (rc={rc})",
                self.slot,
                owner.slot
            );
            refuse_lane(commands, events);
            return;
        }
        self.lanes.push(DynLane {
            key,
            owner,
            owner_key,
            commands,
            events,
            staged: None,
            held: None,
            told: None,
        });
        self.tell_gate(gate::LANE, key, owner);
        crate::info!(
            "[host_lane] module {}: owner slot {} lane {owner_key} carried as lane {key}",
            self.slot,
            owner.slot
        );
    }

    /// Dynamic lane `k`'s records, both ways. Its commands wait on their
    /// channel while the provider's ring is full: the workload's producer
    /// sees the back-pressure.
    fn pump_lane(&mut self, k: usize) {
        let mut dropped = 0u64;
        for _ in 0..LANE_BURST {
            let l = &mut self.lanes[k];
            if l.staged.is_none() {
                l.staged = take_framed(l.commands, &self.lane_entry, &mut dropped);
            }
            let Some(mut rec) = l.staged.take() else {
                break;
            };
            let Some(n) = first_record(&self.lane_entry, &rec) else {
                dropped += 1;
                continue;
            };
            match self.lane.lane_send(l.key, &rec[..n]) {
                Ok(()) => {
                    if n < rec.len() {
                        rec.drain(..n);
                        self.lanes[k].staged = Some(rec);
                    }
                }
                Err(SendError::TooBig | SendError::NoPort) => dropped += 1,
                Err(SendError::Full | SendError::Closed) => {
                    self.lanes[k].staged = Some(rec);
                    break;
                }
            }
        }
        for _ in 0..LANE_BURST {
            let l = &mut self.lanes[k];
            if let Some(rec) = l.held.take() {
                // SAFETY: a live buffer of the record's length.
                let w = unsafe { channel::channel_write(l.events, rec.as_ptr(), rec.len()) };
                if w != rec.len() as i32 {
                    l.held = Some(rec);
                    break;
                }
                continue;
            }
            let key = l.key;
            match self.lane.lane_recv(key, &mut self.lane_rx) {
                Ok(Some(n)) => self.lanes[k].held = Some(self.lane_rx[..n].to_vec()),
                _ => break,
            }
        }
        if dropped > 0 {
            crate::warn!(
                "[host_lane] module {}: lane {} dropped {dropped} record(s) its framing cannot have",
                self.slot,
                self.lanes[k].owner_key
            );
        }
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
            let r = channel::channel_poll(ch, channel::POLL_IN);
            if r >= 0 && (r as u32 & channel::POLL_IN) != 0 {
                continue;
            }
            let _ = self.lane.end_input(i);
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
        self.lane.ask_stop();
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
        return 1;
    }
    if !st.serves.is_empty() {
        st.lane
            .tick(|s, g| scheduler::module_slot_generation(s as usize) == g);
        st.reap_callers();
    } else {
        st.lane.poll_control();
    }
    st.sync_owner_facts();
    st.take_lanes();
    st.refresh_gates();
    for k in 0..st.lanes.len() {
        st.pump_lane(k);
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
    if moved > 0 {
        // Records crossed: the graph around the lane has work, and the
        // pacer keeps stepping it at its tick rather than relaxing.
        scheduler::report_step_effect(st.slot, scheduler::step_effect::WORK_DONE);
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
                return 1;
            }
            crate::error!(
                "[host_lane] module {}: its provider ended the run, which only the run's \
                 terminal may; the lane is closed",
                st.slot
            );
            st.lane.stop();
        } else if st.outputs_over() {
            st.retired = true;
            return 1;
        }
    }
    if st.lane.is_closed() && !st.closed_said {
        st.closed_said = true;
        crate::warn!("[host_lane] module {}: lane closed", st.slot);
        if st.terminal {
            // The terminal's provider went without ending the run: the run
            // cannot be said to have finished well.
            set_run_exit(1);
        }
    }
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
            owner_facts::ended(owner);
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
        }
        return 0;
    }
    let contract = ((opcode >> 8) & 0xFF) as u16;
    if !st.serves.contains(&contract) {
        return errno::ENOSYS;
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
    let req = CallReq {
        caller: fluxor_host_lane::frame::Caller {
            slot,
            generation,
            owner_uid: uid_of(owner),
            authority_uid: uid_of(authority),
        },
        owner: owner_key(owner),
        contract,
        opcode,
        handle,
    };
    let rc = st.lane.call_data(req, arg, data, CALL_WAIT).rc;
    if rc >= 0 && !st.callers.contains(&(slot, generation)) {
        st.callers.push((slot, generation));
    }
    rc
}

/// Owner facts: which owners run a host process, and its init's pid. The
/// host-process backend states them as it starts and ends a workload; each
/// `host_lane` whose provider takes owner facts tells its provider the
/// difference on its next step.
pub mod owner_facts {
    use std::os::fd::{FromRawFd, OwnedFd};
    use std::sync::Mutex;

    use crate::kernel::exec::scheduler;
    use crate::kernel::workload::owner::OwnerHandle;

    /// One running owner: `(owner, its init's pid, owner_uid)`.
    pub type Fact = (OwnerHandle, u32, [u8; 16]);

    /// Every running owner, and a generation that moves with every change.
    struct Facts {
        generation: u64,
        live: Vec<Fact>,
    }

    static FACTS: Mutex<Facts> = Mutex::new(Facts {
        generation: 0,
        live: Vec::new(),
    });

    fn with<R>(f: impl FnOnce(&mut Facts) -> R) -> R {
        let mut g = FACTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f(&mut g)
    }

    /// `owner`'s host process started; its init is `pid`.
    pub fn started(owner: OwnerHandle, pid: u32) {
        let uid = scheduler::owners()
            .lookup(owner)
            .map_or([0; 16], |e| e.owner_uid);
        with(|f| {
            f.live.retain(|e| e.0 != owner);
            f.live.push((owner, pid, uid));
            f.generation += 1;
        });
    }

    /// `owner`'s host process is gone (or the owner is released).
    pub fn ended(owner: OwnerHandle) {
        with(|f| {
            let before = f.live.len();
            f.live.retain(|e| e.0 != owner);
            if f.live.len() != before {
                f.generation += 1;
            }
        });
    }

    /// The owner whose host process `pid` was has ended (it exited, or was
    /// destroyed): its facts end.
    pub fn process_ended(pid: u32) {
        with(|f| {
            let before = f.live.len();
            f.live.retain(|e| e.1 != pid);
            if f.live.len() != before {
                f.generation += 1;
            }
        });
    }

    /// The facts and their generation, when it differs from `seen`.
    pub fn snapshot_if_newer(seen: u64) -> Option<(u64, Vec<Fact>)> {
        with(|f| (f.generation != seen).then(|| (f.generation, f.live.clone())))
    }

    /// A `NETLINK_ROUTE` socket inside the network namespace of process
    /// `pid`, opened on a thread of its own that enters the namespace and
    /// ends: no runtime thread changes namespace. `None` when the namespace
    /// cannot be entered (the runtime lacks the privilege, or the process
    /// is gone); the provider is then told the owner without one.
    pub fn netlink_in(pid: u32) -> Option<OwnedFd> {
        let path = format!("/proc/{pid}/ns/net");
        let ns = std::fs::File::open(path).ok()?;
        std::thread::scope(|sc| {
            sc.spawn(|| {
                use std::os::fd::AsRawFd;
                // SAFETY: `ns` is an open namespace descriptor; setns
                // changes this short-lived thread's namespace alone.
                if unsafe { libc::setns(ns.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
                    return None;
                }
                // SAFETY: integer arguments only.
                let fd = unsafe {
                    libc::socket(
                        libc::AF_NETLINK,
                        libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                        libc::NETLINK_ROUTE,
                    )
                };
                // SAFETY: a descriptor just returned to us, owned by nothing
                // else.
                (fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(fd) })
            })
            .join()
            .ok()
            .flatten()
        })
    }
}
