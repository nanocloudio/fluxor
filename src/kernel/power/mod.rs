//! Sleeping and waking.
//!
//! At the end of a pass that left nothing to run, a core states what it asks
//! of the time until its next work (a [`QuietStatement`]), selects the
//! deepest state of the target's ladder that serves it
//! (`fluxor_contracts::power::select`), and hands the platform the state,
//! the wake time, the wake islands and the slack: [`sleep`]. The platform's
//! power table (`hal::Power`) has two entries: `enter`, which waits in the
//! state until a wake source fires, the core is rung, or the wake time
//! comes, and `ring`, which ends one core's `enter` from anywhere.
//!
//! **Check and wait are one step.** Every ring first marks the core's rung
//! word ([`ring`], [`wake`]), then, if the core is inside `enter`, rings it.
//! A core marks itself inside before its last look at the word, and each
//! platform's `enter` looks once more where a ring cannot be lost (a sticky
//! event a wait for an event returns on, a look with interrupts masked
//! before a wait for an interrupt, a readiness wait on a host), so a ring
//! that lands anywhere between the pass and the wait ends the wait at once. A ring that lands during a pass leaves the
//! word set: the sleep after the pass returns without waiting, and the next
//! pass sees the work.
//!
//! What the statement holds and wakes from is the hardware's ([`holds`]):
//! the islands the handles, bound lines and kernel services held now need,
//! and the wake islands and latency of the sources armed now. When the
//! platform returns from a state that stopped islands losing what sits on
//! them, every driver whose hardware lost its state that way is told
//! ([`holds::islands_lost`]): its lost epoch moves and its next step
//! re-initialises.
//!
//! The kernel keeps, per core, each state's entries, total residency and
//! longest residency, and a count per wake reason ([`stats`]); a per-sleep
//! record reaches the telemetry ring only while a consumer asks for it, and
//! is written after the next pass, never from inside `enter`.

pub mod chip;
pub mod holds;
pub mod point;
pub mod policy;
pub mod resume;
pub mod stats;

pub use fluxor_contracts::power::chip::Quiet;
pub use fluxor_contracts::power::{
    Islands, QuietStatement, Scope, Selection, Window, UNBOUNDED_US,
};

use crate::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use crate::kernel::sys::hal;

/// The cores the kernel keeps sleep state for.
pub const MAX_CORES: usize = crate::kernel::sys::counters::MAX_CORES;

/// Why a core woke, as the kernel reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WakeReason {
    /// The wake time came.
    Deadline,
    /// A wake source fired: `module` the module it is bound to, where the
    /// source names one.
    Source { module: Option<u16> },
    /// Another core rang this one.
    Doorbell { core: u8 },
    /// The platform took `gap_us` from the node while it waited (a host
    /// suspending it); deadlines that passed are due at once.
    Imposed { gap_us: u64 },
    /// It returned before the wake time with no reason seen: harmless, and
    /// counted.
    Early,
}

/// Wake reasons, in the order [`WakeReason::index`] counts them.
pub const REASON_COUNT: usize = 5;

impl WakeReason {
    /// The reason's index in the per-reason counts.
    pub const fn index(self) -> usize {
        match self {
            WakeReason::Deadline => 0,
            WakeReason::Source { .. } => 1,
            WakeReason::Doorbell { .. } => 2,
            WakeReason::Imposed { .. } => 3,
            WakeReason::Early => 4,
        }
    }

    /// What the reason names: the module a source is bound to, the ringing
    /// core; `u16::MAX` for nothing.
    pub const fn named(self) -> u16 {
        match self {
            WakeReason::Source { module: Some(m) } => m,
            WakeReason::Doorbell { core } => core as u16,
            _ => u16::MAX,
        }
    }
}

/// What the platform saw end its wait.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Woke {
    /// The wake time came.
    Deadline,
    /// The core's rung word was set: the reason is the ringer's.
    Rung,
    /// A source the platform watches fired: the module it latched, where it
    /// knows one.
    Source { module: Option<u16> },
    /// The platform took this long from the node while it waited.
    Imposed { gap_us: u64 },
    /// Nothing seen.
    Early,
    /// The platform waits after `enter` returns (a host that calls the
    /// kernel back): the reason comes with [`resumed`].
    Deferred,
}

/// What `enter` answers: what ended the wait, and the state it waited in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Woken {
    /// What ended the wait.
    pub woke: Woke,
    /// The state the core actually waited in: the one asked, a shallower
    /// one where the platform could not enter it in time, or none when a
    /// wake pending at entry aborted it.
    pub entered: Option<u8>,
}

impl Woke {
    /// `self`, after a wait in state `state`.
    pub const fn in_state(self, state: u8) -> Woken {
        Woken {
            woke: self,
            entered: Some(state),
        }
    }

    /// `self`, with nothing entered: a wake was pending at entry.
    pub const fn not_entered(self) -> Woken {
        Woken {
            woke: self,
            entered: None,
        }
    }
}

/// What `enter` is asked: the state, the latest kernel time its clock ends
/// the wait (none: only an event does), how much before it the wake may
/// come, the islands whose sources must be able to end it, and the islands
/// the state gates for this stay (its gates nothing holds).
///
/// For a `chip` state, `chip_word` is the chip word as this core claimed it
/// ([`chip`]): the platform looks once more that the claim holds
/// ([`chip_holds`]) where it looks at the rung word, enters only if it
/// does, and drops the claim ([`chip_release`]) once its entry is past the
/// steps every core must be quiet for, or when it refuses the entry. Every
/// other entry has none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub state: u8,
    pub wake_at: Option<u64>,
    pub slack_us: u32,
    pub wakes: Islands,
    pub gated: Islands,
    pub chip_word: Option<u32>,
}

// ── Rung words ───────────────────────────────────────────────────────────

/// A rung word: 0 when the core has not been rung since it last looked;
/// otherwise the first ringer's reason, `KIND << 24 | named`.
const KIND_SOURCE: u32 = 1 << 24;
const KIND_DOORBELL: u32 = 2 << 24;
/// A source wake that names no module.
const SOURCE_UNNAMED: u32 = KIND_SOURCE | 0xFFFF;

/// Per core: rung since it last looked, and the first ringer's reason.
static RUNG: [AtomicU32; MAX_CORES] = [const { AtomicU32::new(0) }; MAX_CORES];
/// Per core: inside its platform's `enter` (or, on a host that waits after
/// `enter` returns, between the sleep and the call back).
static IN_ENTER: [AtomicBool; MAX_CORES] = [const { AtomicBool::new(false) }; MAX_CORES];

fn slot(core: usize) -> usize {
    core.min(MAX_CORES - 1)
}

/// Mark `core` rung for `word`, keeping the first ringer's reason.
#[inline(always)]
fn mark(core: usize, word: u32) {
    let _ = RUNG[slot(core)].compare_exchange(0, word, Ordering::SeqCst, Ordering::SeqCst);
}

/// Mark `core` rung and ring it if it is inside `enter`. Inlined, so the
/// platform's ring is called from [`wake`] itself.
#[inline(always)]
fn mark_and_ring(core: usize, word: u32) {
    mark(core, word);
    if IN_ENTER[slot(core)].load(Ordering::SeqCst) {
        hal::power_ring(core);
    }
}

/// Something a module waits on may have changed: every core passes again
/// before it sleeps. Interrupt-safe: a few atomics, and the platform's ring
/// for a core inside `enter`. Kept out of line: interrupt context reaches it,
/// and the `irq-neon-free` gate names its ring as the IRQ path's indirect
/// branch.
#[inline(never)]
pub fn wake() {
    for core in 0..MAX_CORES {
        mark_and_ring(core, SOURCE_UNNAMED);
    }
}

/// The wake of `module` was latched, or a pass is owed it: the core that
/// steps it passes again before it sleeps, and a sleep this ends names it.
/// No other core has work for it, so none is rung. Interrupt-safe, and out
/// of line, as [`wake`] is.
#[inline(never)]
pub fn wake_for(module: usize) {
    let named = u32::try_from(module).map_or(0xFFFF, |m| m.min(0xFFFF));
    mark_and_ring(core_of(module), KIND_SOURCE | named);
}

/// The core whose loop steps `module`.
pub(crate) fn core_of(module: usize) -> usize {
    crate::kernel::exec::domains::domain_core(usize::from(
        crate::kernel::exec::scheduler::module_domain(module),
    ))
}

/// Ring `core` from core `from`, whether or not it is inside `enter`: a
/// core waiting on its own (parked, or on a call it posted) is woken too.
pub fn ring(core: usize, from: usize) {
    mark(core, KIND_DOORBELL | (from as u32 & 0xFF));
    hal::power_ring(core);
}

/// Ring `core` from core `from` for work it finds in its next pass (a
/// bridge's ring): only a core inside `enter` is rung, any other sees the
/// mark before it sleeps.
pub fn ring_for_work(core: usize, from: usize) {
    mark_and_ring(core, KIND_DOORBELL | (from as u32 & 0xFF));
}

/// Ring every core but `from` for work it finds in its next pass: only a
/// core inside `enter` is rung, any other sees the mark before it sleeps.
pub fn ring_others_for_work(from: usize) {
    for core in (0..MAX_CORES).filter(|&c| c != from) {
        ring_for_work(core, from);
    }
}

/// Ring every core but `from`.
pub fn ring_others(from: usize) {
    for core in (0..MAX_CORES).filter(|&c| c != from) {
        ring(core, from);
    }
}

/// The reason a rung word names.
fn reason_of(word: u32) -> WakeReason {
    let named = (word & 0xFFFF) as u16;
    match word & 0xFF00_0000 {
        KIND_DOORBELL => WakeReason::Doorbell { core: named as u8 },
        _ => WakeReason::Source {
            module: (named != u16::MAX).then_some(named),
        },
    }
}

/// Whether `core` has been rung since it last looked, without looking.
pub fn rung(core: usize) -> bool {
    RUNG[slot(core)].load(Ordering::SeqCst) != 0
}

/// Whether `core` is inside its platform's `enter`: asleep, or waiting on
/// its host after a deferred sleep.
pub fn asleep(core: usize) -> bool {
    IN_ENTER[slot(core)].load(Ordering::SeqCst)
}

// ── Statements ───────────────────────────────────────────────────────────

/// A statement asking only that the core be running again within `us` of
/// `now`: a kernel deadline (a heartbeat, the platform's housekeeping), to
/// merge into a core's statement.
pub fn due_in(now: u64, us: u32) -> QuietStatement {
    let at = now.saturating_add(u64::from(us));
    QuietStatement {
        deadline: Some(Window {
            earliest: at,
            latest: at,
        }),
        ..QuietStatement::IDLE
    }
}

/// The heartbeat every domain of `domains` (a bit per domain) owes, as a
/// kernel deadline owned by the `heartbeat` class's islands, while a sink hears it (something reads the log, or a
/// telemetry consumer is subscribed): a loop merges it for each domain whose
/// heartbeat it repeats (`scheduler::maybe_emit_alive`), and for no other,
/// whose heartbeat would read as overdue. With no sink it is no deadline:
/// a line nobody hears is not worth a wake.
pub fn heartbeat(now: u64, domains: u8) -> QuietStatement {
    let mut q = QuietStatement::IDLE;
    if !heard() {
        return q;
    }
    let needs = holds::block("heartbeat").needs;
    for d in (0..crate::kernel::exec::scheduler::MAX_DOMAINS).filter(|&d| domains & (1 << d) != 0) {
        q = q.merge(owned_in(
            now,
            crate::kernel::exec::scheduler::alive_due_in_us(d),
            needs,
        ));
    }
    q
}

/// Whether a sink hears the heartbeat: a platform sink takes the log, the
/// log ring has a reader, or telemetry a consumer.
fn heard() -> bool {
    crate::kernel::sys::log::has_sink()
        || crate::kernel::sys::log_ring::has_reader()
        || crate::kernel::sys::telemetry_ring::is_enabled()
}

/// Work owed within `us` of `now` only while `needs` run (a watchdog fed
/// from a clock, a bus's service time): a state that stops one of them
/// stops the work with it, and owes it nothing.
pub fn owned_in(now: u64, us: u32, needs: Islands) -> QuietStatement {
    let at = now.saturating_add(u64::from(us));
    QuietStatement::owned_by(
        needs,
        Window {
            earliest: at,
            latest: at,
        },
    )
}

/// The island named `name` in the target's ladder; none for a name it does
/// not have. For platform code, which knows its islands by name.
pub fn island_named(name: &str) -> Islands {
    crate::kernel::config::facts::ISLAND_NAMES
        .iter()
        .position(|n| *n == name)
        .map_or(Islands::NONE, Islands::one)
}

/// What core `core`'s hardware asks of its sleep (`holds::summary`), as a
/// statement to merge: the islands held, the armed wakes, their latency.
pub fn hardware(core: usize) -> QuietStatement {
    let h = holds::summary(core);
    QuietStatement {
        wakes: h.wakes,
        latency_us: h.latency_us,
        holds: h.holds,
        wake_slots: h.wake_slots,
        ..QuietStatement::IDLE
    }
}

/// The islands the installed graph's retained data occupies (the boot
/// config's `retain`); every island until a graph is installed.
static RETAIN: AtomicU64 = AtomicU64::new(Islands::ALL.0);

/// Record the installed graph's retained islands, at graph install.
pub fn set_retain(retain: Islands) {
    RETAIN.store(retain.0, Ordering::Relaxed);
}

/// The islands a quiet must keep powered for the installed graph's
/// retained data, on any core.
pub fn retain() -> Islands {
    Islands(RETAIN.load(Ordering::Relaxed))
}

/// Resumes from a chip state since boot (`POWER_STATE`'s `resume_epoch`).
static RESUME_EPOCH: AtomicU32 = AtomicU32::new(0);

/// The resume epoch: resumes from a chip state since boot.
pub fn resume_epoch() -> u32 {
    RESUME_EPOCH.load(Ordering::Relaxed)
}

/// `POWER_STATE` for `module`: `[lost_epoch u32][resume_epoch u32]`.
pub fn state_record(module: usize) -> [u8; crate::abi::kernel_abi::power::STATE_LEN] {
    crate::abi::kernel_abi::power::State {
        lost_epoch: crate::kernel::exec::scheduler::lost_epoch(module),
        resume_epoch: resume_epoch(),
    }
    .encode()
}

/// The islands a stay in `state` lost what sits on them: those of the
/// ladder's `loses_state` it stopped, or gated while nothing held them.
pub fn lost_in(ladder: &fluxor_contracts::power::Ladder<'_>, state: u8, gated: Islands) -> Islands {
    let Some(s) = ladder.states.get(usize::from(state)) else {
        return Islands::NONE;
    };
    Islands(ladder.loses_state.0 & (s.stops.0 | gated.0))
}

// ── Sleeping ─────────────────────────────────────────────────────────────

/// When each core's quiet began: the staged selection with no deadline
/// steps down the ladder as the quiet lasts. 0 while the core is not quiet.
static QUIET_SINCE: [AtomicU64; MAX_CORES] = [const { AtomicU64::new(0) }; MAX_CORES];

/// The sleep each core is in, for a host that waits after `enter` returns:
/// `(state, entered at, wake at or u64::MAX)`.
static PENDING: [(AtomicU32, AtomicU64, AtomicU64); MAX_CORES] =
    [const { (AtomicU32::new(0), AtomicU64::new(0), AtomicU64::new(0)) }; MAX_CORES];

/// Sleep `core` under statement `q`: select a state, wait in it, record the
/// sleep, and say why it woke. `None` when the core was rung before it could
/// wait (nothing was entered: the next pass runs at once), or when the
/// platform waits after this returns ([`Woke::Deferred`]; [`resumed`] reports
/// the wake).
///
/// Called on `core` itself, after a pass that left nothing to run.
///
/// Where the ladder has a `chip` state, the core marks itself inside, takes
/// a last look at its rung word, and only then publishes its quiet in the
/// chip word ([`chip`]). The core that completes the quiet selects for the
/// chip from every core's statement merged
/// (`fluxor_contracts::power::chip`), and claims the chip for a `chip`
/// state; every other core, and a last core whose claim fails, selects
/// among its own `core` states. Every return leaves the core's quiet.
pub fn sleep(core: usize, q: &QuietStatement) -> Option<WakeReason> {
    let c = slot(core);
    let now = hal::now_micros();
    if QUIET_SINCE[c].load(Ordering::Relaxed) == 0 {
        QUIET_SINCE[c].store(now.max(1), Ordering::Relaxed);
    }
    let base = crate::kernel::config::facts::LADDER;
    let mut clocks;
    let ladder = &match base.clocks.first() {
        Some(c) => {
            clocks = [*c; MAX_CLOCKS];
            as_calibrated(&mut clocks)
        }
        None => base,
    };
    IN_ENTER[c].store(true, Ordering::SeqCst);
    let word = RUNG[c].load(Ordering::SeqCst);
    if word != 0 {
        IN_ENTER[c].store(false, Ordering::SeqCst);
        RUNG[c].store(0, Ordering::SeqCst);
        QUIET_SINCE[c].store(0, Ordering::Relaxed);
        return None;
    }
    let own = Quiet {
        statement: policy::armed(*q),
        since: QUIET_SINCE[c].load(Ordering::Relaxed),
    };
    // From here every return leaves the quiet: the guard's drop.
    let mut quiet = Quieted::enter(c);
    let (sel, wakes, chip_word) = quiet.select(ladder, &own, now);
    let entry = Entry {
        state: sel.state,
        wake_at: sel.wake_at,
        slack_us: sel.slack_us,
        wakes,
        gated: sel.gated,
        chip_word,
    };
    let woken = hal::power_enter(core, &entry, &RUNG[c]);
    drop(quiet);
    if woken.woke == Woke::Deferred {
        PENDING[c].0.store(u32::from(sel.state), Ordering::Relaxed);
        PENDING[c].1.store(now, Ordering::Relaxed);
        PENDING[c]
            .2
            .store(sel.wake_at.unwrap_or(u64::MAX), Ordering::Relaxed);
        return None;
    }
    IN_ENTER[c].store(false, Ordering::SeqCst);
    if let Some(state) = woken.entered {
        resumed_from(ladder, state, sel.gated);
    }
    Some(finish(c, woken.entered, now, sel.wake_at, woken.woke))
}

// ── Several cores ────────────────────────────────────────────────────────

/// This node's chip word ([`chip`]).
static CHIP: chip::Chip<MAX_CORES> = chip::Chip::new();

/// Whether the target's ladder has a `chip` state: without one no core
/// selects for the chip, and the chip word is never touched.
const HAS_CHIP_STATES: bool = has_chip_states(&crate::kernel::config::facts::LADDER);

const fn has_chip_states(ladder: &fluxor_contracts::power::Ladder<'_>) -> bool {
    let mut i = 0;
    while i < ladder.states.len() {
        if matches!(ladder.states[i].scope, Scope::Chip) {
            return true;
        }
        i += 1;
    }
    false
}

/// Ring `holder`, the core holding the chip's claim, from `core`: its entry,
/// if not yet past its last look, backs off.
fn ring_holder(core: usize) -> impl FnMut(usize) {
    move |holder| {
        mark(holder, KIND_DOORBELL | (core as u32 & 0xFF));
        hal::power_ring(holder);
    }
}

/// A core's quiet in the chip word, from its publication to its leave: the
/// drop leaves it, whichever way the sleep returns.
struct Quieted {
    core: usize,
    published: bool,
}

impl Quieted {
    /// Core `core`'s quiet, published with [`Quieted::select`].
    fn enter(core: usize) -> Self {
        Self {
            core,
            published: false,
        }
    }

    /// Publish `own` where the ladder has a `chip` state, and select: the
    /// state, the wake islands it is entered for, and the chip word as
    /// claimed for a `chip` state.
    fn select(
        &mut self,
        ladder: &fluxor_contracts::power::Ladder<'_>,
        own: &Quiet,
        now: u64,
    ) -> (Selection, Islands, Option<u32>) {
        let mine = || {
            (
                fluxor_contracts::power::select(
                    ladder,
                    &own.statement,
                    Scope::Core,
                    now,
                    own.since,
                ),
                own.statement.wakes,
                None,
            )
        };
        if !HAS_CHIP_STATES {
            return mine();
        }
        self.published = true;
        let Some(word) = CHIP.quiet(self.core, *own) else {
            return mine();
        };
        let chip = CHIP.fold(word);
        let sel =
            fluxor_contracts::power::select(ladder, &chip.statement, Scope::Chip, now, chip.since);
        let is_chip = ladder
            .states
            .get(usize::from(sel.state))
            .is_some_and(|s| s.scope == Scope::Chip);
        if !is_chip {
            return mine();
        }
        match CHIP.claim(self.core, word) {
            Some(claimed) => (sel, chip.statement.wakes, Some(claimed)),
            None => mine(),
        }
    }
}

impl Drop for Quieted {
    fn drop(&mut self) {
        if self.published {
            CHIP.leave(self.core, ring_holder(self.core));
        }
    }
}

/// Whether the claim `claimed` (an [`Entry::chip_word`]) still holds: no
/// core has left its quiet since it was taken. For the platform's last look
/// before a `chip` state, with interrupts masked.
pub fn chip_holds(claimed: u32) -> bool {
    CHIP.holds(claimed)
}

/// Drop the claim `core` holds on the chip, if it holds one: for the
/// platform, once its entry into a `chip` state is past the steps every
/// core must be quiet for, or when it refuses the entry.
pub fn chip_release(core: usize) {
    CHIP.release(slot(core));
}

/// Core `core` leaves its quiet now: for the platform, after its wait and
/// before it lifts the interrupt mask it waited under, so no interrupt is
/// taken while the core still counts as quiet. A no-op when it is not
/// quiet; every sleep leaves it again on its way out.
pub fn chip_leave(core: usize) {
    if HAS_CHIP_STATES {
        let c = slot(core);
        CHIP.leave(c, ring_holder(c));
    }
}

/// Core `core` runs a domain loop (`online`) or no longer does: the chip's
/// quiet is complete only with every online core quiet. Core 0 is online
/// from boot.
pub fn set_online(core: usize, online: bool) {
    if HAS_CHIP_STATES {
        let c = slot(core);
        CHIP.set_online(c, online, ring_holder(c));
    }
}

/// The chip word now ([`chip`]), for reports and tests.
pub fn chip_word() -> u32 {
    CHIP.word()
}

/// Whether `core` is quiet in the chip word: inside a sleep, with no
/// interrupt taken since it published its quiet. A core watched for
/// liveness is live while it is.
pub fn chip_quiet(core: usize) -> bool {
    HAS_CHIP_STATES && CHIP.is_quiet(slot(core))
}

/// The most clocks a ladder lists.
const MAX_CLOCKS: usize = 8;

/// The clocks calibrated against a more accurate one (a bit per clock).
static CALIBRATED: AtomicU32 = AtomicU32::new(0);

/// Clock `clock` of the ladder has been calibrated: from now on its margin
/// is its `calibrated_ppm`, where the ladder states one.
pub fn calibrated(clock: u8) {
    if usize::from(clock) < MAX_CLOCKS {
        CALIBRATED.fetch_or(1 << clock, Ordering::Relaxed);
    }
}

/// The target's ladder, each calibrated clock at its calibrated drift; its
/// clocks copied into `clocks` where any is.
fn as_calibrated(
    clocks: &mut [fluxor_contracts::power::Clock; MAX_CLOCKS],
) -> fluxor_contracts::power::Ladder<'_> {
    let ladder = crate::kernel::config::facts::LADDER;
    let done = CALIBRATED.load(Ordering::Relaxed);
    let n = ladder.clocks.len().min(MAX_CLOCKS);
    if done == 0 || n == 0 {
        return ladder;
    }
    for (i, c) in ladder.clocks[..n].iter().enumerate() {
        clocks[i] = *c;
        if done & (1 << i) != 0 {
            if let Some(p) = c.calibrated_ppm {
                clocks[i].drift_ppm = p;
            }
        }
    }
    fluxor_contracts::power::Ladder {
        clocks: &clocks[..n],
        ..ladder
    }
}

/// After a stay in `state` with `gated` gated: a chip state moves the
/// resume epoch, and a state that stopped islands losing what sits on them
/// tells the drivers whose hardware lost it.
fn resumed_from(ladder: &fluxor_contracts::power::Ladder<'_>, state: u8, gated: Islands) {
    let Some(s) = ladder.states.get(usize::from(state)) else {
        return;
    };
    if s.scope == Scope::Chip {
        RESUME_EPOCH.fetch_add(1, Ordering::Relaxed);
    }
    holds::islands_lost(lost_in(ladder, state, gated));
    if s.resume == fluxor_contracts::power::Resume::Reboot {
        rebooted(state);
    }
}

/// Resumes from a state that boots the node again since the kernel's memory
/// last started from nothing: warm boots, and 1 on the cold boot out of one.
static REBOOTS: AtomicU32 = AtomicU32::new(0);

/// Resumes from a state that boots the node again since the kernel's memory
/// last started from nothing.
pub fn reboots() -> u32 {
    REBOOTS.load(Ordering::Relaxed)
}

/// After a warm boot out of `state` (the platform's `enter` returned from a
/// state with `resume = "reboot"`): the cold residency groups start again
/// from nothing, in `resume_after` order, and the line the run's log keys on.
/// On a pool laid over two zones the cold zone's memory is taken as lost
/// while they do (`arena::rebuild_cold`).
fn rebooted(state: u8) {
    let n = REBOOTS.fetch_add(1, Ordering::Relaxed) + 1;
    let cold = crate::kernel::mem::arena::rebuild_cold(
        crate::kernel::exec::scheduler::restart_cold_groups,
    );
    crate::info!(
        "[power] resumed state={} resume_epoch={} reboots={n} cold_restarted={cold}",
        crate::kernel::config::facts::SLEEP_STATE_NAMES
            .get(usize::from(state))
            .copied()
            .unwrap_or("?"),
        resume_epoch(),
    );
}

/// A cold boot out of a state that boots the node again: the platform found
/// the scratch words the entry left ([`resume::Scratch`]), from a state that
/// retains nothing the kernel needs (`resume::SCRATCH_COLD`) or from one
/// whose warm boot was refused (`resume::Scratch::refused`). The node
/// continues the resume epoch's count from them.
pub fn booted_after_reboot(left: &resume::Scratch) {
    let epoch = left.resume_epoch.wrapping_add(1);
    RESUME_EPOCH.store(epoch, Ordering::Relaxed);
    REBOOTS.store(1, Ordering::Relaxed);
    crate::info!(
        "[power] booted state={} resume_epoch={epoch} reboots=1 cold why={}",
        crate::kernel::config::facts::SLEEP_STATE_NAMES
            .get(usize::from(left.state))
            .copied()
            .unwrap_or("?"),
        match left.refused() {
            Some(why) => why.name(),
            None => "retains nothing",
        },
    );
}

/// The platform that waits after [`sleep`] returns calls this when it calls
/// the kernel again: `woke` what it saw end the wait. A no-op when the core
/// was not asleep.
pub fn resumed(core: usize, woke: Woke) -> Option<WakeReason> {
    let c = slot(core);
    chip_leave(c);
    if !IN_ENTER[c].swap(false, Ordering::SeqCst) {
        return None;
    }
    let state = PENDING[c].0.load(Ordering::Relaxed) as u8;
    let since = PENDING[c].1.load(Ordering::Relaxed);
    let wake_at = match PENDING[c].2.load(Ordering::Relaxed) {
        u64::MAX => None,
        at => Some(at),
    };
    Some(finish(c, Some(state), since, wake_at, woke))
}

/// A sleep a host waits out after [`sleep`] returned: its state and wake
/// time (none: only an event ends it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Deferred {
    pub state: u8,
    pub wake_at: Option<u64>,
}

impl Deferred {
    /// How long the host may wait from `now` for this sleep of `q`, µs, on
    /// a timer that counts in steps of `step_us`; `u32::MAX` when only an
    /// event ends it.
    ///
    /// The wait runs to the wake time, and never ends before `q`'s window
    /// opens. The wake time leaves the state's worst exit before the
    /// window's end, so where the window is narrower than that exit it falls
    /// before the opening, and a pass there finds nothing due: a host that
    /// came back for one would only poll. A wait to an opening is a whole
    /// number of steps, so the timer does not cut it short.
    pub fn wait_us(&self, q: &QuietStatement, now: u64, step_us: u32) -> u32 {
        let Some(wake_at) = self.wake_at else {
            return u32::MAX;
        };
        let wait = wake_at.saturating_sub(now);
        let to_opening = q.deadline.map_or(0, |w| w.earliest.saturating_sub(now));
        let wait = if wait < to_opening {
            to_opening.next_multiple_of(u64::from(step_us.max(1)))
        } else {
            wait
        };
        wait.min(u64::from(u32::MAX - 1)) as u32
    }
}

/// How long before a deadline a wait in the shallowest state ends, µs: the
/// state's exit and its clock's margin over that. No sleep ends nearer to a
/// deadline than this, so a deadline nearer than it cannot be slept for.
pub const WAKE_LEAD_US: u64 = wake_lead_us(&crate::kernel::config::facts::LADDER);

const fn wake_lead_us(ladder: &fluxor_contracts::power::Ladder<'_>) -> u64 {
    if ladder.states.is_empty() {
        return 0;
    }
    let s = &ladder.states[0];
    let exit = s.exit_us as u64;
    match s.clock {
        Some(c) if (c as usize) < ladder.clocks.len() => {
            exit + fluxor_contracts::power::margin_us(&ladder.clocks[c as usize], exit)
        }
        _ => exit,
    }
}

/// The sleep `core` is in for its host to wait out; `None` when it is not
/// asleep (it was rung before it could sleep, or has been resumed).
pub fn deferred(core: usize) -> Option<Deferred> {
    let c = slot(core);
    IN_ENTER[c].load(Ordering::SeqCst).then(|| Deferred {
        state: PENDING[c].0.load(Ordering::Relaxed) as u8,
        wake_at: match PENDING[c].2.load(Ordering::Relaxed) {
            u64::MAX => None,
            at => Some(at),
        },
    })
}

/// Name the wake, count it against the state entered (a wait aborted at
/// entry is not counted), and keep the sleep for its record.
fn finish(
    c: usize,
    entered: Option<u8>,
    since: u64,
    wake_at: Option<u64>,
    woke: Woke,
) -> WakeReason {
    let word = RUNG[c].swap(0, Ordering::SeqCst);
    let now = hal::now_micros();
    let reason = match woke {
        Woke::Imposed { gap_us } => WakeReason::Imposed { gap_us },
        _ if word != 0 => reason_of(word),
        Woke::Source { module } => WakeReason::Source { module },
        Woke::Deadline => WakeReason::Deadline,
        Woke::Rung => WakeReason::Source { module: None },
        Woke::Early | Woke::Deferred => match wake_at {
            Some(at) if now >= at => WakeReason::Deadline,
            _ => WakeReason::Early,
        },
    };
    // A wake ends the quiet; an early wake with nothing seen keeps it, so
    // the staged selection steps on down.
    if !matches!(reason, WakeReason::Early) {
        QUIET_SINCE[c].store(0, Ordering::Relaxed);
    }
    let residency = now.saturating_sub(since);
    let deadline_in = wake_at.map_or(u32::MAX, |at| {
        u32::try_from(at.saturating_sub(since)).unwrap_or(u32::MAX - 1)
    });
    if let Some(state) = entered {
        stats::record(c, state, residency, reason, deadline_in);
    }
    reason
}

/// Wait on `core` until it is rung, for at most `bound_us`: for a core
/// waiting on another (a call it posted to the primary), which rings it when
/// it is done. Not a sleep of the domain loop, and not counted as one.
///
/// A ring already marked before the wait (one for the domain loop's next
/// sleep) does not end it: the word is set aside for the wait and put back
/// after, so the loop's next sleep still sees it, and the wait still ends
/// only on a ring that comes during it.
pub fn wait_for_ring(core: usize, bound_us: u32) {
    let c = slot(core);
    let held = RUNG[c].swap(0, Ordering::SeqCst);
    let entry = Entry {
        state: 0,
        wake_at: Some(hal::now_micros().saturating_add(u64::from(bound_us))),
        slack_us: 0,
        wakes: Islands::ALL,
        gated: Islands::NONE,
        chip_word: None,
    };
    let _ = hal::power_enter(core, &entry, &RUNG[c]);
    if held != 0 {
        mark(core, held);
    }
}

/// A pass ran on `core`.
pub fn count_pass(core: usize) {
    stats::count_pass(slot(core));
}
