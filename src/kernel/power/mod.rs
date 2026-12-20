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
//! The kernel keeps, per core, each state's entries, total residency and
//! longest residency, and a count per wake reason ([`stats`]); a per-sleep
//! record reaches the telemetry ring only while a consumer asks for it, and
//! is written after the next pass, never from inside `enter`.

pub mod stats;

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

/// What `enter` is asked: the state, the latest kernel time its clock ends
/// the wait (none: only an event does), how much before it the wake may
/// come, and the islands whose sources must be able to end it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub state: u8,
    pub wake_at: Option<u64>,
    pub slack_us: u32,
    pub wakes: Islands,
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

/// The wake of `module` was latched by a source outside the kernel (a host
/// completion): every core passes again, and a sleep it ends names it.
pub fn wake_for(module: u16) {
    for core in 0..MAX_CORES {
        mark_and_ring(core, KIND_SOURCE | u32::from(module));
    }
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
/// kernel deadline: a loop merges it for each domain whose heartbeat it
/// repeats (`scheduler::maybe_emit_alive`), and for no other, whose
/// heartbeat would read as overdue.
pub fn heartbeat(now: u64, domains: u8) -> QuietStatement {
    let mut q = QuietStatement::IDLE;
    for d in (0..crate::kernel::exec::scheduler::MAX_DOMAINS).filter(|&d| domains & (1 << d) != 0) {
        q = q.merge(due_in(
            now,
            crate::kernel::exec::scheduler::alive_due_in_us(d),
        ));
    }
    q
}

/// The longest a core sleeps with nothing due (`config::LONGEST_SLEEP_US`),
/// as a kernel deadline; none where it is unbounded.
fn longest_sleep(now: u64) -> QuietStatement {
    match crate::kernel::config::LONGEST_SLEEP_US {
        u32::MAX => QuietStatement::IDLE,
        us => due_in(now, us),
    }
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
pub fn sleep(core: usize, q: &QuietStatement) -> Option<WakeReason> {
    let c = slot(core);
    let now = hal::now_micros();
    let q = q.merge(longest_sleep(now));
    if QUIET_SINCE[c].load(Ordering::Relaxed) == 0 {
        QUIET_SINCE[c].store(now.max(1), Ordering::Relaxed);
    }
    let ladder = &crate::kernel::config::facts::LADDER;
    // A chip state needs every core quiet (the quiet mask); until the kernel
    // keeps one, a core selects among the states it can enter alone.
    let sel = fluxor_contracts::power::select(
        ladder,
        &q,
        Scope::Core,
        now,
        QUIET_SINCE[c].load(Ordering::Relaxed),
    );
    let entry = Entry {
        state: sel.state,
        wake_at: sel.wake_at,
        slack_us: sel.slack_us,
        wakes: q.wakes,
    };
    IN_ENTER[c].store(true, Ordering::SeqCst);
    let word = RUNG[c].load(Ordering::SeqCst);
    if word != 0 {
        IN_ENTER[c].store(false, Ordering::SeqCst);
        RUNG[c].store(0, Ordering::SeqCst);
        QUIET_SINCE[c].store(0, Ordering::Relaxed);
        return None;
    }
    let woke = hal::power_enter(core, &entry, &RUNG[c]);
    if woke == Woke::Deferred {
        PENDING[c].0.store(u32::from(sel.state), Ordering::Relaxed);
        PENDING[c].1.store(now, Ordering::Relaxed);
        PENDING[c]
            .2
            .store(sel.wake_at.unwrap_or(u64::MAX), Ordering::Relaxed);
        return None;
    }
    IN_ENTER[c].store(false, Ordering::SeqCst);
    Some(finish(c, sel.state, now, sel.wake_at, woke))
}

/// The platform that waits after [`sleep`] returns calls this when it calls
/// the kernel again: `woke` what it saw end the wait. A no-op when the core
/// was not asleep.
pub fn resumed(core: usize, woke: Woke) -> Option<WakeReason> {
    let c = slot(core);
    if !IN_ENTER[c].swap(false, Ordering::SeqCst) {
        return None;
    }
    let state = PENDING[c].0.load(Ordering::Relaxed) as u8;
    let since = PENDING[c].1.load(Ordering::Relaxed);
    let wake_at = match PENDING[c].2.load(Ordering::Relaxed) {
        u64::MAX => None,
        at => Some(at),
    };
    Some(finish(c, state, since, wake_at, woke))
}

/// A sleep a host waits out after [`sleep`] returned: its state and wake
/// time (none: only an event ends it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Deferred {
    pub state: u8,
    pub wake_at: Option<u64>,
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

/// Name the wake, count it, and keep the sleep for its record.
fn finish(c: usize, state: u8, since: u64, wake_at: Option<u64>, woke: Woke) -> WakeReason {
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
    stats::record(c, state, residency, reason, deadline_in);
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
