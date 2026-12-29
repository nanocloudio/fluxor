//! The shared domain loop of a kernel that runs domains on more than one
//! core: the platform seam, which domains run, instantiation, the quiesce
//! entry points, the live rebuild, pacing and the loop itself.

use crate::atomic::AtomicU64;
use crate::atomic::{AtomicBool, AtomicU32, Ordering};

use super::primary_call::{Caller, PrimaryCalls};
use super::quiesce::{self, STEP, STRUCTURAL};
use super::{core_domains, cross, domain_core, NotParked};
use crate::kernel::exec::irq;
use crate::kernel::exec::scheduler::{self, MAX_DOMAINS};
use crate::kernel::exec::step_guard;
use fluxor_contracts::boot_config::ExecMode;

use crate::kernel::power;
use crate::kernel::sys::hal::{self, mark, LoopPoint, Smp};

/// The machine's other cores; `None` before the HAL is installed.
fn platform() -> Option<&'static Smp> {
    hal::smp()
}

/// Ring every other core (`power::ring_others`): a sleeping, parked or
/// waiting core looks again at what it waits for.
pub fn signal() {
    if platform().is_some() {
        power::ring_others(hal::core_id());
    }
}

// ============================================================================
// Which domains run
// ============================================================================

/// Modules per domain in the graph last instantiated; a domain with any has a
/// core running its loop.
static MODULE_COUNT: [AtomicU32; MAX_DOMAINS] = [const { AtomicU32::new(0) }; MAX_DOMAINS];

/// Set by the primary once the graph is instantiated; the secondaries wait for
/// it before entering their loops.
static RELEASED: AtomicBool = AtomicBool::new(false);

/// Whether domain `domain_id` has modules, so its core's loop passes over it.
pub fn is_active(domain_id: usize) -> bool {
    domain_id < MAX_DOMAINS && MODULE_COUNT[domain_id].load(Ordering::Acquire) != 0
}

/// The highest domain with modules, plus one.
pub fn domains_needed() -> usize {
    (0..MAX_DOMAINS)
        .rev()
        .find(|&d| is_active(d))
        .map_or(1, |d| d + 1)
}

/// Primary-only, once the graph is instantiated: let the secondaries enter
/// their loops.
pub fn release() {
    RELEASED.store(true, Ordering::Release);
    signal();
}

/// True once [`release`] has run.
pub fn released() -> bool {
    RELEASED.load(Ordering::Acquire)
}

/// The first domain with modules that no core of `platform` runs: its
/// modules would never step, so a graph that has one is refused. A domain
/// the target maps to core 0 runs on the boot core's loop.
pub fn coreless_domain(platform: &Smp) -> Option<usize> {
    (1..MAX_DOMAINS).find(|&d| is_active(d) && domain_core(d) != 0 && !(platform.has_core)(d))
}

// ============================================================================
// Instantiation
// ============================================================================

/// Why a graph was not instantiated.
#[derive(Debug)]
pub enum InstantiateError {
    /// The staged owner plan is invalid: running the graph would run it with
    /// ownership isolation off.
    OwnerPlan(crate::kernel::workload::owner_plan::PlanError),
    /// The graph was refused with this answer: a module did not instantiate,
    /// so the graph would run with unwired ports.
    Refused(i32),
}

/// Instantiate the graph `prepare_graph` staged (`scheduler::instantiate_graph`)
/// and record which domains run. Shared by first boot and live rebuild; both
/// call `prepare_graph` and [`cross::bridge_edges`] first. Interrupts are
/// masked throughout. Returns the number of modules.
pub fn instantiate(
    staged: scheduler::splice::StagedAdd,
    platform: &Smp,
) -> Result<usize, InstantiateError> {
    let guard = crate::kernel::sys::guard::KernelGuard::acquire();

    // Ownership must be live before any provider handle is opened (see
    // `bare_metal::apply_owner_plan`).
    if let Err(e) = crate::kernel::exec::bare_metal::apply_owner_plan() {
        scheduler::splice::abandon(staged);
        return Err(InstantiateError::OwnerPlan(e));
    }
    let loaded = scheduler::instantiate_graph(staged, &mut || wait_ms(1, platform), &mut |_| {})
        .map_err(InstantiateError::Refused)?;
    record_module_counts();
    drop(guard);

    // Before the first step: clear the state arena's zeroed frontier its full
    // distance ahead, so the first heap growth on a step finds zeroed memory.
    crate::kernel::mem::arena::prime_frontier();
    Ok(loaded)
}

/// Record which domains the instantiated graph gave modules, and log each
/// one's order. Primary-only, after a graph is instantiated and before
/// [`release`] or the end of the quiesce it was rebuilt under.
pub fn record_module_counts() {
    for (d, count) in MODULE_COUNT.iter().enumerate() {
        let n = scheduler::domain_module_count(d);
        count.store(n as u32, Ordering::Release);
        if n == 0 {
            continue;
        }
        crate::info!(
            "[domain] {d} core={}: {n} modules, order: {}",
            domain_core(d),
            Order {
                domain: d,
                shown: n.min(32)
            }
        );
    }
}

/// The first `shown` modules of a domain's order, as `[a, b, c]`.
struct Order {
    domain: usize,
    shown: usize,
}

impl core::fmt::Display for Order {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("[")?;
        for k in 0..self.shown {
            let module = scheduler::domain_exec_order_at(self.domain, k).unwrap_or(usize::MAX);
            if k != 0 {
                f.write_str(", ")?;
            }
            write!(f, "{}", module as u16)?;
        }
        f.write_str("]")
    }
}

fn wait_ms(ms: u32, platform: &Smp) {
    let until = (platform.counter)() + u64::from((platform.us_to_ticks)(ms * 1000));
    while (platform.counter)() < until {
        core::hint::spin_loop();
    }
}

// ============================================================================
// Quiesce
// ============================================================================
//
// The primary parks every other core at its pass boundary, outside any step,
// while it changes global scheduler state (a graph rebuild, a live add or
// removal), and releases them after ([`quiesce::STRUCTURAL`]). A parked core
// parks every domain it runs. The protocol and its proof are in [`quiesce`].

/// Primary-only. Ask every other core to park at its next pass boundary.
/// Paired with [`release_quiesce`].
pub fn request_quiesce() {
    STRUCTURAL.request();
    signal();
}

/// Pass-boundary hook: a no-op on core 0 and when no quiesce is in flight;
/// otherwise the core parks until the quiesce is released. A step quiesce is
/// honoured here too, so a core whose domain has nothing to step still
/// parks for it.
#[inline(never)]
fn park_if_requested(core_id: usize, platform: &Smp) {
    STRUCTURAL.park_if_requested(core_id, platform.park);
    STEP.park_if_requested(core_id, platform.park);
}

/// The primary's own pass boundary, for a platform whose core 0 runs a loop
/// of its own over its domains: pump the bridges of every domain core 0
/// runs.
pub fn pump_core(core_id: usize) {
    let mine = core_domains(core_id);
    for d in (0..MAX_DOMAINS).filter(|&d| mine & (1 << d) != 0 && is_active(d)) {
        cross::pump(d);
    }
}

/// Primary-only, after [`request_quiesce`]: spin until every other core in
/// its loop has parked.
pub fn wait_parked() {
    wait_parked_watching(|| {});
}

/// [`wait_parked`], calling `waiting` on every turn of the spin: for a
/// platform that must notice, while it waits, a core that will never park
/// (one that has stopped on a fault). A core waiting on a primary-core call
/// of its own parks only once it is answered, so the calls posted are
/// served on every turn.
pub fn wait_parked_watching(mut waiting: impl FnMut()) {
    mark(LoopPoint::Quiesce, 0);
    while !STRUCTURAL.all_parked() {
        serve_primary_calls();
        waiting();
        core::hint::spin_loop();
    }
}

/// Primary-only. Release the parked cores. Pairs with [`request_quiesce`].
pub fn release_quiesce() {
    STRUCTURAL.release();
    signal();
}

/// Park every other core for a structural change: `false`, and nothing newly
/// parked, before [`release`], when no other core runs, and when the cores
/// are already parked by an outer quiesce (a rebuild), whose holder releases
/// them. Pair a `true` with [`release_quiesce`]. While it waits, the
/// platform watches for a core that will never park; the wait is the
/// kernel's time ([`step_guard::kernel_time`]).
pub fn quiesce_peers() -> bool {
    let Some(p) = platform() else {
        return false;
    };
    if !released() || STRUCTURAL.requested() {
        return false;
    }
    let _held = step_guard::kernel_time();
    request_quiesce();
    wait_parked_watching(p.watch);
    true
}

/// Whether core `core_id` has entered its domain loop: from here both
/// quiesces wait for it to park. [`run`] joins the two in turn, so a core
/// that has joined only the first is still on its way in, running code no
/// step quiesce waits for.
pub fn in_loop(core_id: usize) -> bool {
    quiesce::joined(core_id)
}

/// Between two module steps, on any core: park if the primary has asked for
/// a step quiesce ([`quiesce::STEP`]); on the primary, serve the calls other
/// cores posted ([`delegate`]). Two atomic loads when there is neither.
#[inline]
pub fn step_boundary() {
    if PRIMARY_CALLS.any_posted() {
        serve_primary_calls();
    }
    if !STEP.requested() {
        return;
    }
    if let Some(p) = platform() {
        STEP.park_if_requested((p.core_id)(), p.park);
    }
}

/// Primary-only. Park every other core between module steps, waiting until
/// `expired` gives up. `Ok(true)`: the cores are parked and the caller ends
/// with [`release_step_quiesce`]. `Ok(false)`: no other core is in a loop,
/// or every one is already parked by a structural quiesce in flight, and
/// there is nothing to release. `Err(NotParked)`: a core did not park in
/// time; the request is withdrawn.
pub fn step_quiesce(expired: impl FnMut() -> bool) -> Result<bool, NotParked> {
    if (1..quiesce::MAX_CORES)
        .filter(|&c| STRUCTURAL.in_loop(c))
        .all(|c| STRUCTURAL.parked(c))
    {
        return Ok(false);
    }
    STEP.request();
    signal();
    if STEP.wait_parked_until(expired) {
        Ok(true)
    } else {
        release_step_quiesce();
        Err(NotParked)
    }
}

/// Primary-only. Park every other core between module steps for a change
/// that can wait, giving up after `within_us`: `Ok(true)` is paired with
/// [`release_step_quiesce`]; `Ok(false)` means no other core runs, or each is
/// parked already. A core still on its way into its loop runs code no step
/// quiesce waits for, so it counts as not parked. The wait is the kernel's
/// time ([`step_guard::kernel_time`]).
pub fn quiesce_steps(within_us: u32) -> Result<bool, NotParked> {
    let Some(p) = platform() else {
        return Ok(false);
    };
    if (1..quiesce::MAX_CORES).any(|c| STRUCTURAL.in_loop(c) && !in_loop(c)) {
        return Err(NotParked);
    }
    let _held = step_guard::kernel_time();
    let until = (p.counter)().saturating_add(u64::from((p.us_to_ticks)(within_us)));
    step_quiesce(|| (p.counter)() >= until)
}

/// Primary-only. Release the cores [`step_quiesce`] parked.
pub fn release_step_quiesce() {
    STEP.release();
    signal();
}

/// Step quiesces taken since boot, over every core.
pub fn step_parks() -> u32 {
    STEP.parks()
}

// ============================================================================
// Primary-core calls
// ============================================================================
//
// What runs on the primary core alone, called from a module on another
// core: the core posts the call and waits, the primary runs it as the
// caller. The protocol is in [`super::primary_call`].

/// Every core's primary-core call.
static PRIMARY_CALLS: PrimaryCalls = PrimaryCalls::new();

/// Run `run` on the primary core and return its answer. On the primary (or
/// before [`install`]) `run` runs here; on another core it is posted to the
/// primary and this core waits, with its interrupts masked, honouring a
/// step quiesce on every turn and never a structural one. The time waited
/// is the kernel's ([`step_guard::kernel_time`]).
pub fn delegate(run: &mut dyn FnMut() -> i32) -> i32 {
    let Some(p) = platform() else {
        return run();
    };
    let core = (p.core_id)();
    if core == 0 {
        return run();
    }
    let module = scheduler::current_module_index();
    let caller = Caller {
        module,
        generation: scheduler::module_slot_generation(module),
        requester: scheduler::caller_module_index(),
    };
    let _masked = crate::kernel::sys::guard::KernelGuard::acquire();
    let _held = step_guard::kernel_time();
    mark(LoopPoint::Delegate, module as u32);
    let rc = PRIMARY_CALLS.delegate(
        core,
        caller,
        run,
        || power::ring(0, core),
        || {
            STEP.park_if_requested(core, p.park);
            power::wait_for_ring(core, DELEGATE_WAIT_BOUND_US);
        },
    );
    mark(LoopPoint::Delegated, rc as u32);
    rc
}

/// The longest one wait for the primary's answer lasts before the waiting
/// core looks again: a ring ends it sooner.
const DELEGATE_WAIT_BOUND_US: u32 = 1_000;

/// Whether core `core` is waiting on a primary-core call: it is live as
/// long as the primary is.
pub fn waiting_on_primary(core: usize) -> bool {
    PRIMARY_CALLS.waiting(core)
}

/// Where core `core`'s primary-core call is ([`PrimaryCalls::state`]).
pub fn primary_call_state(core: usize) -> u32 {
    PRIMARY_CALLS.state(core)
}

/// On the primary: run every call another core posted, each as its caller.
/// A no-op elsewhere, when none is posted, and inside a call being served.
pub fn serve_primary_calls() {
    if !PRIMARY_CALLS.any_posted() {
        return;
    }
    let Some(p) = platform() else {
        return;
    };
    if (p.core_id)() != 0 {
        return;
    }
    // Served between two steps of a burst, the time is the kernel's, not the
    // bursting module's.
    let _held = step_guard::kernel_time();
    mark(LoopPoint::Serve, 0);
    PRIMARY_CALLS.serve(
        |c| {
            c.module >= scheduler::module_slots()
                || scheduler::module_slot_generation(c.module) == c.generation
        },
        |c, run| {
            let requester = scheduler::caller_module_index();
            scheduler::set_caller_module(c.requester);
            let rc = scheduler::with_module_context(c.module, run);
            scheduler::set_caller_module(requester);
            rc
        },
        |core, away| STRUCTURAL.set_away(core, away),
        || power::ring_others(0),
    );
    mark(LoopPoint::Served, 0);
}

// ============================================================================
// Live rebuild
// ============================================================================

/// What the core that runs domain 0 from the shared loop owes after each of
/// that domain's passes, whatever its execution mode: the scheduler's
/// heartbeat line and a pending live rebuild. A platform whose boot core
/// runs [`run`] calls this from its `after_pass`; one whose boot core runs a
/// loop of its own serves both there.
pub fn primary_upkeep(domain_id: usize, passes: u32, platform: &Smp) {
    scheduler::maybe_emit_alive(u64::from(passes), Some(domain_id));
    poll_rebuild(domain_id, platform);
}

/// Serve a pending live rebuild, on the primary domain. No-op off domain 0.
///
/// On a pending request: quiesce the other domains, reload the config and
/// rebuild the graph in place, bridges included. The old graph is gone once
/// `prepare_graph` starts; a rebuild that cannot finish leaves the graph idle,
/// never partly built. A parked loop resumes in the execution mode it was
/// entered in and re-reads the module tables each pass, but not its mode, so
/// a graph that moves a domain to another mode needs a reboot.
fn poll_rebuild(domain_id: usize, platform: &Smp) {
    if domain_id != 0 {
        return;
    }

    if !scheduler::take_rebuild_request() {
        return;
    }
    request_quiesce();
    wait_parked();
    crate::warn!("[reconfigure] other domains parked; rebuilding");
    // The bridges are reset so `cross::bridge_edges` registers from a clean
    // table, as at boot; `prepare_graph` reopens the channels they join.
    // SAFETY: every other domain is parked; a parked core neither walks the
    // edge table nor touches a ring.
    unsafe { cross::reset_cross_state() };
    match rebuild(platform) {
        Ok((n, bridges)) => {
            let domains = (0..MAX_DOMAINS).filter(|&d| is_active(d)).count();
            crate::warn!(
                "[reconfigure] rebuilt graph: {n} modules, {domains} domain(s), \
                 {bridges} cross-domain bridge(s)"
            );
        }
        Err(why) => {
            scheduler::hold_idle();
            crate::error!("[reconfigure] {why}; graph left idle");
        }
    }
    scheduler::set_reconfigure_phase(scheduler::ReconfigurePhase::Running);
    release_quiesce();
}

/// Start the core of every domain the graph gives modules whose core runs
/// no loop: one held off since boot, or one that stopped when its domain
/// emptied. It joins the quiesce in flight, and runs once it is released.
fn start_cores(platform: &Smp) {
    let Some(start) = platform.start_core else {
        return;
    };
    for d in (1..MAX_DOMAINS).filter(|&d| is_active(d)) {
        let core = domain_core(d);
        if core == 0 || STRUCTURAL.in_loop(core) {
            continue;
        }
        if start(d) {
            crate::info!("[reconfigure] domain {d}: core {core} started");
        } else {
            crate::warn!("[reconfigure] domain {d}: core {core} did not start");
        }
    }
}

/// Leave domain `domain_id`'s loop on core `core_id` and take the core out
/// of the node (`stop`, the platform's): the domain has no modules. From
/// here no quiesce waits for the core, and the chip's quiet no longer counts
/// it.
#[inline(never)]
fn stop_core(domain_id: usize, core_id: usize, stop: fn(usize) -> !) -> ! {
    crate::info!("[domain] {domain_id} core={core_id}: no modules; core stops");
    power::set_online(core_id, false);
    STRUCTURAL.leave_loop(core_id);
    STEP.leave_loop(core_id);
    stop(core_id)
}

/// Prepare, bridge and instantiate the installed config, with every other
/// domain parked: `(modules loaded, bridges)`, or why it could not.
fn rebuild(platform: &Smp) -> Result<(usize, usize), &'static str> {
    // What the platform holds for the old graph's modules (their pins), which
    // the new graph's may claim.
    for i in 0..scheduler::module_slots() {
        hal::release_platform_handles(i as scheduler::ModuleId);
    }
    let staged = scheduler::prepare_graph().map_err(|_| "graph preparation failed")?;
    let bridges = match cross::bridge_edges() {
        Ok(n) => n,
        Err(why) => {
            scheduler::splice::abandon(staged);
            return Err(why);
        }
    };
    let loaded = instantiate(staged, platform).map_err(|why| match why {
        InstantiateError::OwnerPlan(_) => "the staged owner plan is invalid",
        InstantiateError::Refused(_) => "a module failed to instantiate",
    })?;
    start_cores(platform);
    if coreless_domain(platform).is_some() {
        return Err("a domain with modules has no core to run it");
    }
    scheduler::log_arena_usage();
    Ok((loaded, bridges))
}

// ============================================================================
// Pacing
// ============================================================================

/// Per-domain loop metrics, read and written only by the core running that
/// domain's loop.
struct DomainMetrics {
    /// Tick mode: passes whose step work exceeded half the domain's tick.
    slow_passes: u32,
    /// Poll mode: passes in which no module burst.
    poll_idle: u32,
    /// Sleeps the loop entered.
    waits: u32,
    /// Worst pass duration in counter ticks (for deadline margin).
    worst_step_ticks: u32,
}

impl DomainMetrics {
    const fn new() -> Self {
        Self {
            slow_passes: 0,
            poll_idle: 0,
            waits: 0,
            worst_step_ticks: 0,
        }
    }
}

static mut DOMAIN_METRICS: [DomainMetrics; MAX_DOMAINS] =
    [const { DomainMetrics::new() }; MAX_DOMAINS];

/// Counter ticks each domain's core spent in its passes, from waking to the
/// end of the pass, so a reader can tell a core that is saturated from one
/// that is waiting.
static BUSY_TICKS: [AtomicU64; MAX_DOMAINS] = [const { AtomicU64::new(0) }; MAX_DOMAINS];

/// Counter ticks domain `domain_id`'s core has spent in its passes since boot.
pub fn busy_ticks(domain_id: usize) -> u64 {
    BUSY_TICKS
        .get(domain_id)
        .map_or(0, |b| b.load(crate::atomic::Ordering::Relaxed))
}

/// A loop of the platform's own (the primary's, where it runs one) spent
/// `ticks` of the platform's counter in a pass of domain `domain_id`.
pub fn add_busy(domain_id: usize, ticks: u64) {
    if let Some(b) = BUSY_TICKS.get(domain_id) {
        b.fetch_add(ticks, crate::atomic::Ordering::Relaxed);
    }
}

fn count_busy(domain_id: usize, since: u64, platform: &Smp) {
    BUSY_TICKS[domain_id].fetch_add(
        (platform.counter)().wrapping_sub(since),
        crate::atomic::Ordering::Relaxed,
    );
}

/// Most-relaxed deadline (µs) domain 0's passes chose since the last
/// [`take_domain0_max_deadline_us`]: a sampling-robust witness that the pacer
/// reached a relaxed cadence, where a point sample taken on a busy reporting
/// pass reads low.
static DOMAIN0_MAX_DEADLINE_US: AtomicU32 = AtomicU32::new(0);

/// Read and reset [`DOMAIN0_MAX_DEADLINE_US`].
pub fn take_domain0_max_deadline_us() -> u32 {
    DOMAIN0_MAX_DEADLINE_US.swap(0, Ordering::Relaxed)
}

/// What domain `domain_id`'s core asks of the quiet after `pass`, at `now`
/// (`pass::quiet_statement`), with the kernel deadlines its loop owes: a
/// `timer` domain's period, the polled module timer's period while it runs
/// (a `tick` domain's loop fires it), on domain 0 the heartbeat its upkeep
/// repeats, and the platform's after-pass work (`Smp::upkeep_within`).
#[inline(never)]
fn domain_quiet(
    domain_id: usize,
    mode: ExecMode,
    pass: &scheduler::PassResult,
    now: u64,
) -> power::QuietStatement {
    let mut q = scheduler::pass::quiet_statement(pass, now);
    match mode {
        ExecMode::Timer => {
            q = q.merge(power::due_in(now, scheduler::domain_tick_us(domain_id)));
        }
        ExecMode::Tick if crate::kernel::exec::timer::TIMER_ACTIVE.load(Ordering::Acquire) => {
            q = q.merge(power::due_in(now, crate::kernel::exec::timer::period_us()));
        }
        _ => {}
    }
    if domain_id == 0 {
        q = q.merge(power::heartbeat(now, 1));
    }
    if let Some(us) = hal::smp().and_then(|p| (p.upkeep_within)(domain_id)) {
        q = q.merge(power::due_in(now, us));
    }
    q
}

// ============================================================================
// The run loop
// ============================================================================

/// Run domain `domain_id`'s loop on this core, the core the target maps the
/// domain to. Never returns. The primary enters it for domain 0 once the
/// graph is released; each secondary for its own domain after [`released`].
///
/// Every mode runs the same turn: park if asked, the domain's pass, the
/// bridges, the platform's after-pass, then a sleep (`power::sleep`) under
/// the domain's quiet statement. A `poll` domain whose pass left a module
/// bursting runs again at once; a `timer` domain fires its dispatcher
/// before the pass; an `irq` domain's modules run from their interrupts,
/// and its pass drains the faults they latched.
pub fn run(domain_id: usize, platform: &'static Smp) -> ! {
    let mode = scheduler::domain_exec_mode(domain_id);
    let core_id = (platform.core_id)();
    let metrics = |d: usize| {
        // SAFETY: domain `d`'s metrics are touched only by the core running
        // its loop, which is this one.
        unsafe { &mut (*core::ptr::addr_of_mut!(DOMAIN_METRICS))[d] }
    };
    // From here the primary's quiesces wait for this core to park, and the
    // chip is quiet only while this core is too.
    STRUCTURAL.enter_loop(core_id);
    STEP.enter_loop(core_id);
    power::set_online(core_id, true);
    announce(domain_id, core_id, mode);
    let mut last_report_ms = crate::kernel::sys::hal::now_millis();
    loop {
        mark(LoopPoint::Loop, scheduler::pass_count(domain_id));
        park_if_requested(core_id, platform);
        if domain_id != 0 && !is_active(domain_id) {
            if let Some(stop) = platform.stop_core {
                stop_core(domain_id, core_id, stop);
            }
        }
        let woke = (platform.counter)();
        if mode == ExecMode::Timer {
            // The dispatcher's modules: fired when the period has elapsed.
            crate::kernel::exec::timer::poll();
        }
        let pass = scheduler::pass::run(domain_id);
        power::count_pass(core_id);
        cross::pump(domain_id);
        if mode == ExecMode::Tick {
            // With no core of its own, a polled module timer is fired here.
            crate::kernel::exec::timer::poll();
        }
        let elapsed = (platform.counter)().wrapping_sub(woke) as u32;
        let passes = scheduler::pass_count(domain_id);
        (platform.after_pass)(domain_id, core_id, mode, passes);
        let m = metrics(domain_id);
        if elapsed > m.worst_step_ticks {
            m.worst_step_ticks = elapsed;
        }
        if mode == ExecMode::Tick
            && elapsed > (platform.us_to_ticks)(scheduler::domain_tick_us(domain_id)) / 2
        {
            m.slow_passes += 1;
        }
        if mode == ExecMode::Poll && !pass.burst {
            m.poll_idle += 1;
        }
        if domain_id == 0 {
            DOMAIN0_MAX_DEADLINE_US.fetch_max(pass.deadline_us, Ordering::Relaxed);
        }
        count_busy(domain_id, woke, platform);
        power::point::note_pass(pass.burst, scheduler::pass::take_missed_latest(domain_id));
        if domain_id == 0 {
            power::point::upkeep(crate::kernel::sys::hal::now_micros());
        }
        // Every ~10 s of wall clock, however often the domain passes.
        let now_ms = crate::kernel::sys::hal::now_millis();
        if now_ms.wrapping_sub(last_report_ms) >= 10_000 {
            last_report_ms = now_ms;
            report(domain_id, mode, passes, m);
        }
        power::stats::flush_records(core_id);
        if mode == ExecMode::Poll && pass.burst {
            continue;
        }
        m.waits = m.waits.wrapping_add(1);
        idle(domain_id, core_id, mode, &pass);
        mark(LoopPoint::Woke, 0);
    }
}

/// This core's sleep after a pass: its quiet statement, to the next wake.
#[inline(never)]
fn idle(domain_id: usize, core_id: usize, mode: ExecMode, pass: &scheduler::PassResult) {
    let now = crate::kernel::sys::hal::now_micros();
    let quiet = domain_quiet(domain_id, mode, pass, now);
    mark(
        LoopPoint::Wait,
        quiet.deadline.map_or(u32::MAX, |w| {
            w.latest.saturating_sub(now).min(u64::from(u32::MAX - 1)) as u32
        }),
    );
    power::sleep(core_id, &quiet);
}

/// The loop's opening line, by mode.
#[inline(never)]
fn announce(domain_id: usize, core_id: usize, mode: ExecMode) {
    match mode {
        ExecMode::Tick => crate::info!(
            "[domain] {} core={} exec=tick tick_us={}",
            domain_id,
            core_id,
            scheduler::domain_tick_us(domain_id)
        ),
        ExecMode::Poll => crate::info!("[domain] {domain_id} core={core_id} exec=poll"),
        ExecMode::Timer => crate::info!(
            "[domain] {} core={} exec=timer period_us={}",
            domain_id,
            core_id,
            scheduler::domain_tick_us(domain_id)
        ),
        ExecMode::Irq => crate::info!("[domain] {domain_id} core={core_id} exec=irq"),
    }
}

/// The loop's periodic line, by mode. Out of line, as is every part of the
/// loop that runs between passes, so its locals never sit under a module's
/// step on this core's stack.
#[inline(never)]
fn report(domain_id: usize, mode: ExecMode, passes: u32, m: &DomainMetrics) {
    match mode {
        ExecMode::Tick => crate::info!(
            "[tick] d={} passes={} slow={} worst={}cyc waits={}",
            domain_id,
            passes,
            m.slow_passes,
            m.worst_step_ticks,
            m.waits
        ),
        ExecMode::Poll => crate::info!(
            "[poll] d={} passes={} idle={}% waits={}",
            domain_id,
            passes,
            u64::from(m.poll_idle) * 100 / u64::from(passes.max(1)),
            m.waits
        ),
        ExecMode::Timer => crate::info!(
            "[timer] d={} passes={} ticks={} waits={}",
            domain_id,
            passes,
            crate::kernel::exec::timer::ticks(),
            m.waits
        ),
        ExecMode::Irq => crate::info!(
            "[irq] d={domain_id} wakes={} irqs={} waits={}",
            passes,
            irq::dispatch_count(),
            m.waits
        ),
    }
}
