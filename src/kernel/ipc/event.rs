//! Kernel event subsystem — signalable/pollable notification objects.
//!
//! Events are the universal wake mechanism for modules. An event is a
//! single-bit flag that can be signaled (from any context, including ISR)
//! and polled (non-blocking, clears on read).
//!
//! An event handle names its slot (`abi::kernel_abi::handle`): the slot's
//! generation moves on every claim, so a handle kept past its destroy names
//! nothing. Every op checks the caller owns the event.
//!
//! A doorbell is an event slot the kernel claims for the minter of a
//! signalling handle (`kernel::BIND_DOORBELL`): the provider rings it, the
//! minter is woken and its handle polls ready once. The doorbell is the
//! slot's handle word; ringing one whose handle closed rings nothing.
//!
//! The scheduler checks `EVENT_WAKE_PENDING` and steps only the affected
//! modules via a wake pass (`pass::run`), providing intra-tick wake response.

use crate::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};

use crate::kernel::exec::scheduler::{ModuleId, NO_MODULE};

use crate::kernel::sys::answer;
use crate::kernel::sys::hal;
use crate::kernel::workload::bitmask::{ModuleMask, MODULE_MASK_WORDS};

/// Events held at once across all modules: the profile's static table, or
/// where the plan sizes it (a process host, bcm2712, RP) the plan's `events` pool
/// (`size`), which has no structural source and is its envelope entry or
/// default.
pub const MAX_EVENTS: usize =
    crate::kernel::config::static_slots(crate::abi::contracts::resource::POOL_EVENTS);

// ============================================================================
// Event slot
// ============================================================================

struct EventSlot {
    /// Whether this slot is allocated.
    allocated: AtomicBool,
    /// The signaled flag — set by signal(), cleared by poll().
    signaled: AtomicBool,
    /// Owning module index (below `scheduler::module_slots()`), or
    /// `NO_MODULE` if unowned.
    owner: AtomicU16,
    /// The generation a handle to this slot carries; moved on every claim.
    generation: AtomicU16,
    /// For a doorbell, the module provider that may ring it (`NO_MODULE`:
    /// the platform, which rings it directly). Unused for an event.
    ringer: AtomicU16,
}

impl EventSlot {
    const fn new() -> Self {
        Self {
            allocated: AtomicBool::new(false),
            signaled: AtomicBool::new(false),
            owner: AtomicU16::new(NO_MODULE),
            generation: AtomicU16::new(0),
            ringer: AtomicU16::new(NO_MODULE),
        }
    }

    fn free(&self) {
        self.signaled.store(false, Ordering::Release);
        self.owner.store(NO_MODULE, Ordering::Release);
        self.ringer.store(NO_MODULE, Ordering::Release);
        self.allocated.store(false, Ordering::Release);
    }
}

impl crate::kernel::ipc::handle::Native for EventSlot {
    fn live(&self) -> bool {
        self.allocated.load(Ordering::Acquire)
    }
    fn generation(&self) -> u16 {
        self.generation.load(Ordering::Acquire)
    }
    fn owner(&self) -> ModuleId {
        self.owner.load(Ordering::Acquire)
    }
}

/// The event contract's id: the contract field of every event handle.
const EVENT: u16 = crate::abi::registry::event::ID;

// ============================================================================
// Static state
// ============================================================================

static EVENT_SLOTS: crate::kernel::mem::table::Table<EventSlot, MAX_EVENTS> =
    crate::boot_table!(MAX_EVENTS, EventSlot::new());

/// Size the event table to `n` slots, all live: events have no structural
/// source, so the plan's ceiling is the table.
///
/// # Safety
/// Boot or graph-preparation context: no reference into the table is live.
pub unsafe fn size(n: usize) -> Result<(), crate::kernel::mem::table::TableError> {
    EVENT_SLOTS.reserve(n)?;
    EVENT_SLOTS.grow(n)
}

/// The event table, as the plan sized it.
fn slots() -> &'static [EventSlot] {
    &EVENT_SLOTS
}

/// One bit per module. Set when any owned event is signaled. Backed by
/// `MODULE_MASK_WORDS` atomics so it scales with `MAX_MODULES` beyond 64.
/// Scheduler reads + clears each word atomically.
static EVENT_WAKE_PENDING: [AtomicU64; MODULE_MASK_WORDS] =
    [const { AtomicU64::new(0) }; MODULE_MASK_WORDS];

/// Modules that asked to be stepped again in their domain's next pass
/// (`WAKE_SELF`, or a burst cut short). Released into
/// `EVENT_WAKE_PENDING` when the pass that set them ends, so a self-wake
/// never re-runs within the pass that asked for it.
static NEXT_PASS_WAKES: [AtomicU64; MODULE_MASK_WORDS] =
    [const { AtomicU64::new(0) }; MODULE_MASK_WORDS];

/// Ask for `module_idx` to be stepped in its domain's next pass.
pub fn wake_next_pass(module_idx: usize) {
    if module_idx < crate::kernel::exec::scheduler::committed_module_slots() {
        NEXT_PASS_WAKES[module_idx / 64].fetch_or(1u64 << (module_idx % 64), Ordering::Release);
    }
}

/// Whether `module_idx` has a wake owed: latched, for its next pass, or
/// by latency.
pub fn wake_owed(module_idx: usize) -> bool {
    if module_idx >= MAX_MODULES {
        return false;
    }
    let (w, bit) = (module_idx / 64, 1u64 << (module_idx % 64));
    EVENT_WAKE_PENDING[w].load(Ordering::Acquire) & bit != 0
        || NEXT_PASS_WAKES[w].load(Ordering::Acquire) & bit != 0
        || latency_due(module_idx) != 0
}

/// Move the next-pass wakes of the modules in `mask` into their wake bits
/// (honouring owner pause). Returns whether any moved.
pub fn release_next_pass(mask: &ModuleMask) -> bool {
    let mut any = false;
    for (w, m) in mask.as_words().iter().enumerate() {
        if *m == 0 {
            continue;
        }
        let taken = NEXT_PASS_WAKES[w].fetch_and(!*m, Ordering::AcqRel) & *m;
        let mut bits = taken;
        while bits != 0 {
            let b = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            any |= latch_module_wake(w * 64 + b);
        }
    }
    any
}

// ── Waiting on a provider ────────────────────────────────────────────
//
// A provider that answers a module's call with "call again" (`RETRY`,
// `BUSY`, `IN_PROGRESS`) records the caller as its waiter. The waiters are
// latched when the provider signals completion (`NOTIFY_WAITERS`), when
// any call into it is answered with anything else, or when it faults or
// ends. A caller waits on at most `WAITS_PER_MODULE` providers at once; a
// wait past that is a next-pass wake instead, so no wait is lost.

/// Providers one module may wait on at once.
pub const WAITS_PER_MODULE: usize = 2;

const MAX_MODULES: usize = crate::kernel::exec::scheduler::MAX_MODULES;

/// Per caller, the providers it waits on (`NO_MODULE` = free).
static WAITING_ON: [[AtomicU16; WAITS_PER_MODULE]; MAX_MODULES] =
    [const { [const { AtomicU16::new(NO_MODULE) }; WAITS_PER_MODULE] }; MAX_MODULES];

/// Providers some module waits on.
static HAS_WAITERS: [AtomicU64; MODULE_MASK_WORDS] =
    [const { AtomicU64::new(0) }; MODULE_MASK_WORDS];

/// Whether `answer` tells the caller to call again later.
#[inline]
pub fn is_call_again(answer: i32) -> bool {
    answer == answer::RETRY || answer == answer::BUSY || answer == answer::IN_PROGRESS
}

/// Record that provider `provider` told `caller` to call again.
pub fn wait_on(caller: usize, provider: usize) {
    let slots = crate::kernel::exec::scheduler::committed_module_slots();
    if caller >= slots || provider >= slots || caller == provider {
        return;
    }
    let p = provider as ModuleId;
    let row = &WAITING_ON[caller];
    let placed = row.iter().any(|w| w.load(Ordering::Acquire) == p)
        || row.iter().any(|w| {
            w.compare_exchange(NO_MODULE, p, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        });
    if placed {
        HAS_WAITERS[provider / 64].fetch_or(1u64 << (provider % 64), Ordering::Release);
    } else {
        wake_next_pass(caller);
    }
}

/// Latch every module waiting on `provider`, and forget their waits on it.
pub fn notify_waiters(provider: usize) {
    if provider >= MAX_MODULES {
        return;
    }
    let bit = 1u64 << (provider % 64);
    let word = &HAS_WAITERS[provider / 64];
    if word.load(Ordering::Relaxed) & bit == 0 || word.fetch_and(!bit, Ordering::AcqRel) & bit == 0
    {
        return;
    }
    let p = provider as ModuleId;
    let slots = crate::kernel::exec::scheduler::committed_module_slots();
    for (caller, row) in WAITING_ON.iter().enumerate().take(slots) {
        let mut waited = false;
        for w in row {
            if w.compare_exchange(p, NO_MODULE, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                waited = true;
            }
        }
        if waited && latch_module_wake(caller) {
            crate::kernel::power::wake_for(caller);
        }
    }
}

/// Forget every wake `module_idx` is owed and every wait it holds, and
/// wake its own waiters: it is gone or starting afresh.
pub fn clear_waits(module_idx: usize) {
    if module_idx >= MAX_MODULES {
        return;
    }
    for w in &WAITING_ON[module_idx] {
        w.store(NO_MODULE, Ordering::Release);
    }
    let (w, bit) = (module_idx / 64, 1u64 << (module_idx % 64));
    NEXT_PASS_WAKES[w].fetch_and(!bit, Ordering::AcqRel);
    EVENT_WAKE_PENDING[w].fetch_and(!bit, Ordering::AcqRel);
    WAKE_UNDERTAKEN[w].fetch_and(!bit, Ordering::AcqRel);
    LATENCY_DUE[module_idx].store(0, Ordering::Release);
    notify_waiters(module_idx);
}

/// Forget every module's owed wakes and waits: the graph is rebuilt, and
/// its slots will hold other modules.
pub fn reset_wakes() {
    for words in [
        &EVENT_WAKE_PENDING,
        &NEXT_PASS_WAKES,
        &HAS_WAITERS,
        &WAKE_UNDERTAKEN,
    ] {
        for w in words.iter() {
            w.store(0, Ordering::Release);
        }
    }
    for row in WAITING_ON.iter() {
        for w in row {
            w.store(NO_MODULE, Ordering::Release);
        }
    }
    for d in LATENCY_DUE.iter() {
        d.store(0, Ordering::Release);
    }
}

/// Whether `module_idx` waits on a provider.
pub fn waits_on_any(module_idx: usize) -> bool {
    module_idx < MAX_MODULES
        && WAITING_ON[module_idx]
            .iter()
            .any(|w| w.load(Ordering::Acquire) != NO_MODULE)
}

// ── A kernel provider wakes its own caller ───────────────────────────
//
// A kernel provider that answers "call again" and knows when the work
// completes (a host process exits, a flush lands) undertakes to wake the
// caller itself on that completion, and says so for the call it is
// answering. The provider call path then owes the caller no retry pass.

/// Callers whose current kernel-provider call carries that undertaking.
static WAKE_UNDERTAKEN: [AtomicU64; MODULE_MASK_WORDS] =
    [const { AtomicU64::new(0) }; MODULE_MASK_WORDS];

/// The kernel provider answering `caller` will wake it on completion: the
/// call path arms no retry pass for this call.
pub fn undertake_wake(caller: usize) {
    if caller < MAX_MODULES {
        WAKE_UNDERTAKEN[caller / 64].fetch_or(1u64 << (caller % 64), Ordering::Release);
    }
}

/// Take the undertaking a kernel provider gave for `caller`'s call, if any.
#[cfg_attr(
    all(feature = "xip", feature = "smp"),
    link_section = ".data.ram_func.take_wake_undertaken"
)]
pub fn take_wake_undertaken(caller: usize) -> bool {
    let Some(word) = WAKE_UNDERTAKEN.get(caller / 64) else {
        return false;
    };
    let bit = 1u64 << (caller % 64);
    word.load(Ordering::Relaxed) & bit != 0 && word.fetch_and(!bit, Ordering::AcqRel) & bit != 0
}

// ── Owner pause wake masking ─────────────────────────────────────────
//
// While an owner is paused its modules' wake sources are MASKED, not
// dropped: a wake that would latch `EVENT_WAKE_PENDING` (event signal,
// wake-on-write, budget re-latch) is diverted into `PAUSED_DEFERRED_WAKES`
// and the scheduler doorbell is NOT rung — so a paused owner neither steps
// nor keeps its domain out of idle sleep, and no cross-domain doorbell
// leaks for it. `owner_resume` drains the deferred bits back into
// `EVENT_WAKE_PENDING` (the re-latch path), so anything that
// arrived-while-paused produces a wake exactly once.
//
// Lost-wakeup discipline is mask-then-check: `owner_pause` sets the
// PAUSED_MODULES bits FIRST, then sweeps already-latched bits into the
// deferred store; a signaller that raced past the mask read latches
// `EVENT_WAKE_PENDING`, where the domain loop's per-pass sweep (or the
// woken-step guard) defers it. `owner_resume` clears the mask FIRST, then
// drains the deferred store — a concurrent signal lands in whichever
// store is live and is delivered either way.
//
// Default-off: `PAUSED_OWNER_COUNT == 0` short-circuits every check.

/// Modules whose wake delivery is masked (their owner is paused).
static PAUSED_MODULES: [AtomicU64; MODULE_MASK_WORDS] =
    [const { AtomicU64::new(0) }; MODULE_MASK_WORDS];
/// Wakes that arrived for masked modules; re-latched on resume.
static PAUSED_DEFERRED_WAKES: [AtomicU64; MODULE_MASK_WORDS] =
    [const { AtomicU64::new(0) }; MODULE_MASK_WORDS];
/// Number of currently paused owners — the default-off guard.
static PAUSED_OWNER_COUNT: crate::atomic::AtomicUsize = crate::atomic::AtomicUsize::new(0);

/// Default-off guard: true iff at least one owner is paused. One relaxed
/// load; every pause-aware check short-circuits on it.
#[inline]
pub fn paused_owners_present() -> bool {
    PAUSED_OWNER_COUNT.load(Ordering::Relaxed) != 0
}

/// True iff `module_idx`'s wake delivery is masked (its owner is paused).
/// Callers MUST short-circuit behind [`paused_owners_present`].
#[inline]
pub fn module_wake_masked(module_idx: usize) -> bool {
    module_idx < crate::kernel::exec::scheduler::committed_module_slots()
        && (PAUSED_MODULES[module_idx / 64].load(Ordering::Acquire) >> (module_idx % 64)) & 1 != 0
}

/// Divert a wake for a masked module into the deferred store.
#[inline]
pub fn defer_masked_wake(module_idx: usize) {
    if module_idx < crate::kernel::exec::scheduler::committed_module_slots() {
        PAUSED_DEFERRED_WAKES[module_idx / 64]
            .fetch_or(1u64 << (module_idx % 64), Ordering::Release);
    }
}

/// Divert an already-taken wake set into the deferred store (the domain loop's
/// per-pass straggler sweep for a paused graph).
pub fn defer_masked_wakes(mask: &ModuleMask) {
    for (atomic, w) in PAUSED_DEFERRED_WAKES.iter().zip(mask.as_words().iter()) {
        if *w != 0 {
            atomic.fetch_or(*w, Ordering::Release);
        }
    }
}

/// `owner_pause` half of wake masking: mark `mask`'s modules wake-masked and
/// bump the paused-owner count. Mask-then-check: callers sweep
/// already-latched bits AFTER this returns.
pub fn pause_mask_modules(mask: &ModuleMask) {
    PAUSED_OWNER_COUNT.fetch_add(1, Ordering::Release);
    for (atomic, w) in PAUSED_MODULES.iter().zip(mask.as_words().iter()) {
        if *w != 0 {
            atomic.fetch_or(*w, Ordering::Release);
        }
    }
}

/// `owner_resume` half: unmask `mask`'s modules and drop the paused-owner
/// count. Returns the deferred wakes accumulated while masked — the caller
/// re-latches them (or discards them on `free_owner` of a paused owner).
pub fn unpause_mask_modules(mask: &ModuleMask) -> ModuleMask {
    let mw = mask.as_words();
    for (atomic, w) in PAUSED_MODULES.iter().zip(mw.iter()) {
        if *w != 0 {
            atomic.fetch_and(!*w, Ordering::Release);
        }
    }
    let mut out = [0u64; MODULE_MASK_WORDS];
    for ((atomic, w), o) in PAUSED_DEFERRED_WAKES
        .iter()
        .zip(mw.iter())
        .zip(out.iter_mut())
    {
        if *w != 0 {
            let prev = atomic.fetch_and(!*w, Ordering::AcqRel);
            *o = prev & *w;
        }
    }
    PAUSED_OWNER_COUNT.fetch_sub(1, Ordering::Release);
    ModuleMask::from_words(out)
}

// ============================================================================
// Ownership validation
// ============================================================================

/// The event `handle` names, when it is live and the calling module's.
fn check_event_access(handle: i32) -> Result<&'static EventSlot, i32> {
    crate::kernel::ipc::handle::resolve_owned(
        slots(),
        EVENT,
        handle,
        crate::kernel::exec::scheduler::current_module_id(),
    )
    .map(|(_, s)| s)
}

/// Whether `handle` names a live event the calling module owns.
pub fn owned_by_caller(handle: i32) -> bool {
    check_event_access(handle).is_ok()
}

/// The live slot `handle` names, whoever owns it, from the committed table
/// alone (never sizes it): the interrupt-safe lookup.
#[inline]
fn committed_slot(handle: i32) -> Option<&'static EventSlot> {
    let (c, generation, idx) = crate::abi::kernel_abi::handle::decode(handle)?;
    let slot = EVENT_SLOTS.committed().get(idx as usize)?;
    (c == EVENT
        && slot.allocated.load(Ordering::Acquire)
        && slot.generation.load(Ordering::Acquire) == generation)
        .then_some(slot)
}

/// Claim a free slot for `owner` (and, for a doorbell, `ringer`): its handle.
fn claim(owner: ModuleId, ringer: ModuleId) -> i32 {
    use crate::abi::contracts::resource::POOL_EVENTS;
    use crate::kernel::sys::resource_ledger as ledger;
    if !ledger::enforced_allows(POOL_EVENTS, in_use_count() as u32 + 1) {
        ledger::deny_said(POOL_EVENTS, "at its enforced limit");
        return answer::NO_SPACE;
    }
    for (i, slot) in slots().iter().enumerate() {
        if slot
            .allocated
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            slot.signaled.store(false, Ordering::Release);
            slot.owner.store(owner, Ordering::Release);
            slot.ringer.store(ringer, Ordering::Release);
            let generation = slot.generation.load(Ordering::Relaxed).wrapping_add(1)
                & crate::abi::kernel_abi::handle::GEN_MASK;
            slot.generation.store(generation, Ordering::Release);
            return crate::abi::kernel_abi::handle::encode(EVENT, generation, i as u32);
        }
    }
    ledger::deny_said(POOL_EVENTS, "every event slot held");
    answer::NO_SPACE
}

// ============================================================================
// Core event operations
// ============================================================================

/// Create a new event owned by the currently executing module: its handle,
/// or a negative answer.
pub fn event_create() -> i32 {
    claim(
        crate::kernel::exec::scheduler::current_module_id(),
        NO_MODULE,
    )
}

/// Allocated slots — resource-ledger sample for `POOL_EVENTS`.
pub fn in_use_count() -> usize {
    slots()
        .iter()
        .filter(|s| s.allocated.load(Ordering::Relaxed))
        .count()
}

/// Signal an event the calling module owns.
///
/// Sets the signaled flag, marks the owning module for wake, and pokes
/// the scheduler signal so it can break out of its timer sleep.
pub fn event_signal(handle: i32) -> i32 {
    match check_event_access(handle) {
        Ok(slot) => {
            raise(slot);
            0
        }
        Err(e) => e,
    }
}

/// Set `slot` signaled and wake its owner.
///
/// Never inlined: interrupt context reaches it (`event_signal_from_isr`, a
/// platform's doorbell ring), and the `irq-neon-free` gate names its HAL
/// call as the IRQ path's indirect branch.
#[inline(never)]
fn raise(slot: &EventSlot) {
    slot.signaled.store(true, Ordering::Release);
    let owner = usize::from(slot.owner.load(Ordering::Relaxed));
    if owner >= crate::kernel::exec::scheduler::committed_module_slots() {
        hal::wake_scheduler();
    } else if latch_module_wake(owner) {
        crate::kernel::power::wake_for(owner);
    }
    // Else the owner is paused: its wake is deferred, and nothing rings.
}

/// Signal the event `handle` names from interrupt context (an IRQ bound with
/// `BIND_IRQ`, the fault monitor): no owner check, and a handle whose event
/// was destroyed signals nothing. Reads only the committed table.
///
/// Never inlined: it is a root of the `irq-neon-free` gate's walk.
#[inline(never)]
pub fn event_signal_from_isr(handle: i32) {
    if let Some(slot) = committed_slot(handle) {
        raise(slot);
    }
}

/// Poll an event (non-blocking). Clears the signaled flag atomically.
/// Returns: 1 if was signaled (now cleared), 0 if not signaled, <0 on error.
/// Only the owning module may poll its events.
pub fn event_poll(handle: i32) -> i32 {
    let slot = match check_event_access(handle) {
        Ok(s) => s,
        Err(e) => return e,
    };
    if slot.signaled.swap(false, Ordering::AcqRel) {
        1
    } else {
        0
    }
}

/// Non-destructive readiness of an event the calling module owns: the
/// event contract's `HANDLE_POLL`.
pub fn event_poll_ready(handle: i32, events: u32) -> i32 {
    match check_event_access(handle) {
        Ok(slot) => {
            if events & crate::abi::kernel_abi::poll::IN != 0
                && slot.signaled.load(Ordering::Acquire)
            {
                crate::abi::kernel_abi::poll::IN as i32
            } else {
                0
            }
        }
        Err(e) => e,
    }
}

/// Destroy an event and free its slot.
/// Only the owning module may destroy its events.
pub fn event_destroy(handle: i32) -> i32 {
    let slot = match check_event_access(handle) {
        Ok(s) => s,
        Err(e) => return e,
    };
    slot.free();
    0
}

// ============================================================================
// Doorbells
// ============================================================================

/// Claim a doorbell for `minter`, rung by `ringer` (a module provider) or by
/// the platform (`NO_MODULE`). Its word, or `NO_SPACE` when the event pool is
/// spent.
pub fn doorbell_claim(minter: ModuleId, ringer: ModuleId) -> i32 {
    claim(minter, ringer)
}

/// Ring `doorbell` from the platform, in any context including an
/// interrupt handler: its minter's handle polls ready and the minter is
/// woken. A doorbell whose handle closed rings nothing. `false` when it
/// named no live doorbell.
#[inline(never)]
pub fn doorbell_ring(doorbell: i32) -> bool {
    match committed_slot(doorbell) {
        Some(slot) => {
            raise(slot);
            true
        }
        None => false,
    }
}

/// `DOORBELL_RING` from module `ringer`: 0, also for a doorbell whose handle
/// closed; `DENIED` when the doorbell was handed to another provider.
pub fn doorbell_ring_by(doorbell: i32, ringer: ModuleId) -> i32 {
    match committed_slot(doorbell) {
        Some(slot) if slot.ringer.load(Ordering::Acquire) == ringer => {
            raise(slot);
            0
        }
        Some(_) => answer::DENIED,
        None => 0,
    }
}

/// Whether `doorbell` rang since the last take, clearing it: a signalling
/// handle's `HANDLE_POLL`.
pub fn doorbell_take(doorbell: i32) -> bool {
    committed_slot(doorbell).is_some_and(|s| s.signaled.swap(false, Ordering::AcqRel))
}

/// Free `doorbell`; one already freed is left alone.
pub fn doorbell_release(doorbell: i32) {
    if let Some(slot) = committed_slot(doorbell) {
        slot.free();
    }
}

// ============================================================================
// Scheduler interface
// ============================================================================

/// Non-clearing peek at the wake-pending bitmask. Used by platforms
/// that pace with a spin loop (a process host's `tick_us <= 200` path) to yield
/// the spin budget early when an event fires, without consuming the
/// bits — the next iteration's wake pass still takes them and runs the
/// woken modules.
#[inline]
pub fn wake_pending_nonzero() -> bool {
    EVENT_WAKE_PENDING
        .iter()
        .any(|w| w.load(Ordering::Acquire) != 0)
}

/// Non-clearing peek at the wake-pending bitmask, restricted to a set of
/// modules (a domain's modules). True iff any module in `mask` has a pending
/// event. The adaptive-tick pacer uses this so one domain's idle decision is
/// not coupled to a sibling domain's wake. Like `wake_pending_nonzero`, it
/// does NOT consume the bits — the next `take_wake_in_mask` still takes
/// them.
#[inline]
pub fn wake_pending_in_mask(mask: &ModuleMask) -> bool {
    let mut words = [0u64; MODULE_MASK_WORDS];
    for (w, atomic) in words.iter_mut().zip(EVENT_WAKE_PENDING.iter()) {
        *w = atomic.load(Ordering::Acquire);
    }
    ModuleMask::from_words(words).intersects(mask)
}

/// Latch a module's wake bit WITHOUT ringing the scheduler doorbell —
/// the bare latch half of `event_signal`. Two callers, with opposite
/// doorbell needs:
/// - wake-on-write (`channel::wake_consumer`) latches here and
///   rings `wake_scheduler()` itself, so a flagged write cuts an idle
///   sleep short;
/// - the woken-step budget bound restores a
///   deferred module's bit — already consumed by the caller's
///   `take_wake_in_mask` — so the wake is not lost, and deliberately does
///   NOT ring the doorbell: the deferral exists because the domain is
///   over budget NOW, and the next pass drains the bit without an
///   immediate re-wake storm.
pub fn relatch_module_wake(module_idx: usize) {
    let _ = latch_module_wake(module_idx);
}

/// Latch `module_idx`'s wake bit, honouring owner-pause masking: a masked
/// module's wake is diverted to the deferred store instead. Returns `true`
/// when the bit latched into `EVENT_WAKE_PENDING` (the caller may ring the
/// doorbell), `false` when it was diverted (the caller MUST NOT ring — the
/// suppressed doorbell is what keeps a paused owner's wakes from leaking
/// across domains).
/// When no owner is paused the masking adds one relaxed-load guard before
/// the same `fetch_or`.
#[inline]
pub fn latch_module_wake(module_idx: usize) -> bool {
    if module_idx >= crate::kernel::exec::scheduler::committed_module_slots() {
        return false;
    }
    if paused_owners_present() && module_wake_masked(module_idx) {
        defer_masked_wake(module_idx);
        return false;
    }
    if crate::kernel::power::policy::active() && crate::kernel::power::policy::withheld(module_idx)
    {
        crate::kernel::power::policy::defer(module_idx);
        return false;
    }
    EVENT_WAKE_PENDING[module_idx / 64].fetch_or(1u64 << (module_idx % 64), Ordering::Release);
    true
}

/// Atomically read-and-clear the wake-pending bits for the modules in `mask`,
/// returning the cleared bits as a `ModuleMask`: the only way wakes are taken.
/// A pass consumes only its own graph's or domain's wakes, so a one-shot event
/// wake is acted on exactly once, never by another domain's core, and does not
/// stay "sticky" (which would pin an idle graph busy). The returned mask lets
/// the pass give `event_wake = true` to the specific modules woken (a woken
/// module steps even when its period is not due). Bits outside `mask` are untouched.
pub fn take_wake_in_mask(mask: &ModuleMask) -> ModuleMask {
    let mw = mask.as_words();
    let mut out = [0u64; MODULE_MASK_WORDS];
    for ((atomic, m), o) in EVENT_WAKE_PENDING.iter().zip(mw.iter()).zip(out.iter_mut()) {
        if *m == 0 {
            continue;
        }
        let prev = atomic.fetch_and(!*m, Ordering::AcqRel);
        *o = prev & *m;
    }
    ModuleMask::from_words(out)
}

/// Latch `module_idx`'s wake bit, as [`latch_module_wake`], and say whether
/// it was newly set: a writer streaming to a consumer that has not stepped
/// yet rings the scheduler once, not once per write.
#[inline]
pub fn latch_module_wake_new(module_idx: usize) -> bool {
    if module_idx >= crate::kernel::exec::scheduler::committed_module_slots() {
        return false;
    }
    if paused_owners_present() && module_wake_masked(module_idx) {
        defer_masked_wake(module_idx);
        return false;
    }
    if crate::kernel::power::policy::active() && crate::kernel::power::policy::withheld(module_idx)
    {
        crate::kernel::power::policy::defer(module_idx);
        return false;
    }
    let word = &EVENT_WAKE_PENDING[module_idx / 64];
    let bit = 1u64 << (module_idx % 64);
    if word.load(Ordering::Relaxed) & bit != 0 {
        return false;
    }
    word.fetch_or(bit, Ordering::AcqRel) & bit == 0
}

/// Per module, when it is owed a pass at the latest (µs, absolute): input
/// below its wake threshold waits no longer than its edge's latency. 0 =
/// none owed.
static LATENCY_DUE: [AtomicU64; MAX_MODULES] = [const { AtomicU64::new(0) }; MAX_MODULES];

/// Owe `module_idx` a pass within `latency_us` from now, keeping a sooner
/// one owed. The latency is the longest it may wait, not how long it must
/// ([`owed_window`]). A module the operating state withholds is owed nothing
/// now: its wake is set aside until it runs.
pub fn owe_pass_within(module_idx: usize, latency_us: u32) {
    owe_pass_by(module_idx, u64::from(latency_us));
}

/// Owe `module_idx` a pass once `wait_us` from now has passed and no
/// sooner, unless a sooner one is owed: a retry, or a deadline it acts on.
/// The pass is owed by when a core that slept until then is back.
pub fn owe_pass_after(module_idx: usize, wait_us: u32) {
    owe_pass_by(
        module_idx,
        u64::from(wait_us) + crate::kernel::power::WAKE_LEAD_US,
    );
}

fn owe_pass_by(module_idx: usize, within_us: u64) {
    let Some(due) = LATENCY_DUE.get(module_idx) else {
        return;
    };
    if crate::kernel::power::policy::active() && crate::kernel::power::policy::withheld(module_idx)
    {
        crate::kernel::power::policy::defer(module_idx);
        return;
    }
    let at = hal::now_micros().wrapping_add(within_us).max(1);
    let mut cur = due.load(Ordering::Relaxed);
    while cur == 0 || cur > at {
        match due.compare_exchange_weak(cur, at, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => {
                crate::kernel::power::wake_for(module_idx);
                return;
            }
            Err(seen) => cur = seen,
        }
    }
}

/// When `module_idx` is owed a pass by latency (µs, absolute), 0 for none.
#[inline]
pub fn latency_due(module_idx: usize) -> u64 {
    LATENCY_DUE
        .get(module_idx)
        .map_or(0, |d| d.load(Ordering::Relaxed))
}

/// The window (µs, absolute, `(opens, due)`) `module_idx` is owed a pass
/// in, `None` when it is owed none. It opens where a sleep for its end is
/// over (`power::WAKE_LEAD_US` before it), so the wake that sleep ends in
/// serves it; a latency too short to sleep within is open at once.
#[inline]
pub fn owed_window(module_idx: usize) -> Option<(u64, u64)> {
    let due = latency_due(module_idx);
    (due != 0).then(|| (due.saturating_sub(crate::kernel::power::WAKE_LEAD_US), due))
}

/// Settle `module_idx`'s latency debt: it is stepping now.
#[inline]
pub fn clear_latency_due(module_idx: usize) {
    if let Some(d) = LATENCY_DUE.get(module_idx) {
        if d.load(Ordering::Relaxed) != 0 {
            d.store(0, Ordering::Release);
        }
    }
}

/// Take `module_idx`'s wake bit if it is latched: a plain load first, so a
/// module with no wake costs no read-modify-write.
#[cfg_attr(
    all(feature = "xip", feature = "smp"),
    link_section = ".data.ram_func.take_module_wake"
)]
pub fn take_module_wake(module_idx: usize) -> bool {
    let Some(word) = EVENT_WAKE_PENDING.get(module_idx / 64) else {
        return false;
    };
    let bit = 1u64 << (module_idx % 64);
    if word.load(Ordering::Relaxed) & bit == 0 {
        return false;
    }
    word.fetch_and(!bit, Ordering::AcqRel) & bit != 0
}

/// Whether `module_idx` owns an event: a signal on it wakes the module.
pub fn owns_any(module_idx: ModuleId) -> bool {
    slots().iter().any(|slot| {
        slot.allocated.load(Ordering::Acquire) && slot.owner.load(Ordering::Acquire) == module_idx
    })
}

/// Release all events owned by a specific module. Called on module finish.
/// Note: Device providers (GPIO etc.) clean up their own bindings via
/// their own release_owned_by — this only frees event slots.
pub fn release_owned_by(module_idx: ModuleId) {
    for slot in slots().iter() {
        if !slot.allocated.load(Ordering::Acquire) {
            continue;
        }
        if slot.owner.load(Ordering::Acquire) != module_idx {
            continue;
        }
        slot.free();
    }
}

/// Clear the owner-pause wake-masking state (mask, deferred wakes, count).
/// Called on graph rebuild (`prepare_graph`) — the owner table is reset
/// there (`reset_workloads`), so stale masks would suppress wakes for
/// reused module slots — and folded into [`reset_all`].
pub fn reset_pause_masking() {
    for w in PAUSED_MODULES.iter() {
        w.store(0, Ordering::Release);
    }
    for w in PAUSED_DEFERRED_WAKES.iter() {
        w.store(0, Ordering::Release);
    }
    PAUSED_OWNER_COUNT.store(0, Ordering::Release);
}

/// Clear all event slots. Called on graph teardown / reload.
/// Device providers must clear their own bindings before calling this.
pub fn reset_all() {
    for slot in slots().iter() {
        if slot.allocated.load(Ordering::Acquire) {
            slot.free();
        }
    }
    reset_wakes();
    reset_pause_masking();
}
