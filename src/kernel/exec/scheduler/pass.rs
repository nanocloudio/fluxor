//! The pass engine: one function steps a domain's modules that are due, and
//! every platform loop calls it ([`run`], directly or through [`tick_all`]
//! over the domains of its core), so a graph behaves the same
//! whether it is the only resident graph or one of many, admitted at boot or
//! live, on any target.
//!
//! A module returning `Continue` is waiting. A pass steps a module only when
//! it is due ([`due_now`]): a wake latched for it (a channel transition, an
//! event, a provider it waits on completing, a module it is gated on becoming
//! Ready), a window of its own due, a next-pass wake it asked for, its first
//! step, fault recovery, or `steps = "every_pass"`. Each module's wake is
//! taken as the walk reaches it, so a write reaches a consumer later in the
//! order within the same sub-pass.
//!
//! A pass, in order:
//! 1. the pass count; the work other contexts posted (faults, delegated
//!    calls); the interrupt-mode fault latch; the drain ceiling;
//! 2. one walk building the active count and the not-ready and recovering
//!    sets; the readiness starvation sweep (domain 0);
//! 3. the budget window;
//! 4. the pre-pass slot, its due modules once;
//! 5. each resident graph of the domain: its pause, then the bounded
//!    multi-pass over the domain's order filtered to the graph, stepping its
//!    due modules;
//! 6. the post-pass flush, the bridge pump, the lend pump, the slack
//!    donation, the next-pass wakes;
//! 7. the deadline: the soonest of the busy graphs' pacers, the domain's
//!    windows, recovery and armed timers; no deadline when nothing is due.
use super::*;
use fault::{self, FaultKind, FaultSite};

/// A pass's outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PassResult {
    /// `Done` once no module of the graph is active.
    pub result: StepResult,
    /// The domain's next sleep, µs; [`NO_DEADLINE_US`] when nothing is due
    /// before a wake.
    pub deadline_us: u32,
    /// The earliest µs from now a pass is useful, when what owes the
    /// deadline is a window (`WAKE_AT`, a cadence): a wake anywhere from
    /// here to `deadline_us` serves it. Equal to `deadline_us` when the
    /// deadline is exact.
    pub earliest_us: u32,
    /// A graph ended the pass with a module still bursting: work is pending
    /// (a poll-mode domain spins rather than waiting for an event).
    pub burst: bool,
    /// The pass stepped at least one module.
    pub stepped: bool,
}

/// Passes `domain` has run: the domain's clock for fault records and monitor
/// lines.
pub fn pass_count(domain: usize) -> u32 {
    if domain >= MAX_DOMAINS {
        return 0;
    }
    // SAFETY: an atomic read of the domain's own record.
    unsafe { (*core::ptr::addr_of!(SCHED)).domains[domain].passes() }
}

/// A pass over every domain of the calling core: [`run`] over each, in
/// index order. The result is `Done` only when every domain's is; the
/// deadline is the soonest.
pub fn tick_all() -> PassResult {
    let mut out = PassResult {
        result: StepResult::Done,
        deadline_us: NO_DEADLINE_US,
        earliest_us: NO_DEADLINE_US,
        burst: false,
        stepped: false,
    };
    let core = crate::kernel::sys::hal::core_id();
    crate::kernel::power::count_pass(core);
    let mine = crate::kernel::exec::domains::core_domains(core);
    for d in (0..domain_count()).filter(|&d| mine & (1 << d) != 0) {
        let r = run(d);
        if r.result != StepResult::Done {
            out.result = r.result;
        }
        (out.earliest_us, out.deadline_us) = merge_window(
            (out.earliest_us, out.deadline_us),
            (r.earliest_us, r.deadline_us),
        );
        out.burst |= r.burst;
        out.stepped |= r.stepped;
    }
    if mine & 1 != 0 {
        let now = crate::kernel::sys::hal::now_micros();
        // SAFETY: scheduler-thread context, after this core's domains ran:
        // the read-only view the policy's `Done` asks through.
        let sched = unsafe { &*core::ptr::addr_of!(SCHED) };
        let quiet = !out.burst && !crate::kernel::ipc::event::wake_pending_nonzero();
        crate::kernel::power::policy::after_pass(quiet, &|m| {
            m < sched.active_module_count
                && !sched.finished[m]
                && (crate::kernel::ipc::event::wake_owed(m)
                    || crate::kernel::ipc::event::waits_on_any(m)
                    || window_due(sched, m, now))
        });
    }
    out
}

/// The window that serves two windows of µs from now, `(earliest,
/// latest)`, by the power contract's rule: owed by the lesser latest, not
/// before the later earliest inside it. `(NO_DEADLINE_US, NO_DEADLINE_US)`
/// changes nothing.
fn merge_window(a: (u32, u32), b: (u32, u32)) -> (u32, u32) {
    use crate::kernel::power::{QuietStatement, Window};
    let q = |(earliest, latest): (u32, u32)| QuietStatement {
        deadline: Some(Window {
            earliest: u64::from(earliest),
            latest: u64::from(latest),
        }),
        ..QuietStatement::IDLE
    };
    match q(a).merge(q(b)).deadline {
        Some(w) => (w.earliest as u32, w.latest as u32),
        None => b,
    }
}

/// What a core asks of the quiet after `pass` (its [`tick_all`], or one
/// domain's [`run`]), at `now`, on the calling core:
///
/// * the deadline: the pass's window, absolute; none when nothing is due;
/// * the holds: the islands the hardware held now needs, on every core
///   (`power::holds`): handles from open to close or around their use, bound
///   lines, the kernel's services;
/// * the wakes: the wake islands of this core's armed sources (a watched
///   pin, a bound line); none with none armed;
/// * the latency: the least an armed source owes its events (its domain's
///   tick); unbounded with none armed, whatever else is active;
/// * the retain: the islands the graph's retained data occupies
///   ([`crate::kernel::power::retain`]).
///
/// Platform deadlines (a heartbeat, the watchdog's feed, a bus's service
/// time) are the loop's to merge.
pub fn quiet_statement(pass: &PassResult, now: u64) -> crate::kernel::power::QuietStatement {
    use crate::kernel::power::{QuietStatement, Window};
    let deadline = (pass.deadline_us != NO_DEADLINE_US).then(|| Window {
        earliest: now.saturating_add(u64::from(pass.earliest_us.min(pass.deadline_us))),
        latest: now.saturating_add(u64::from(pass.deadline_us)),
    });
    let hw = crate::kernel::power::hardware(crate::kernel::sys::hal::core_id());
    QuietStatement {
        deadline,
        retain: crate::kernel::power::retain(),
        ..hw
    }
}

/// Per-pass scratch threaded through the graph walk.
struct PassCtx {
    not_ready: ModuleMask,
    recovering: ModuleMask,
    active_count: usize,
    overrun_logged: bool,
    now: u64,
}

/// Run one pass of `domain`: step its due modules.
pub fn run(domain: usize) -> PassResult {
    if domain >= MAX_DOMAINS {
        return PassResult {
            result: StepResult::Done,
            deadline_us: domain_tick_us(0),
            earliest_us: domain_tick_us(0),
            burst: false,
            stepped: false,
        };
    }
    // SAFETY: scheduler-thread context: this domain's loop is the sole
    // stepper of its modules (its own core on bcm2712).
    let sched = unsafe { &mut *core::ptr::addr_of_mut!(SCHED) };
    // SAFETY: as above; the module table is stepped through this view.
    let modules: &mut [ModuleSlot] = unsafe { &mut (*core::ptr::addr_of_mut!(SCHED)).modules };
    let nominal = domain_tick_us(domain);
    let idle = PassResult {
        result: StepResult::Done,
        deadline_us: nominal,
        earliest_us: nominal,
        burst: false,
        stepped: false,
    };
    if sched.prepare_in_progress {
        return idle;
    }
    let count = sched.active_module_count;
    let steps_before = sched.domains[domain].steps;

    // ── 1. Pass count, posted work, interrupt-mode faults, drain ceiling ──
    sched.domains[domain]
        .pass_count
        .fetch_add(1, Ordering::Relaxed);
    // This core's cache counters, read again before they stick or wrap,
    // once a module on it has read them.
    crate::kernel::sys::counters::housekeep();
    if domain == 0 {
        // The fault work other cores left for the primary, then the lines
        // whose `irq` module ended.
        fault::apply_posted(sched, modules);
        fault::retire_isr_lines();
        // The primary-core calls other cores are waiting on.
        #[cfg(feature = "smp")]
        crate::kernel::exec::domains::serve_primary_calls();
    }
    if sched.domains[domain].exec_mode.is_interrupt() {
        // An interrupt-mode domain's modules run from their interrupt; its
        // pass owes only the faults they latched.
        let mut active = (0..count).filter(|&i| !sched.finished[i]).count();
        fault::drain_isr_faults(sched, modules, domain, &mut active);
        return PassResult {
            result: if active == 0 {
                StepResult::Done
            } else {
                StepResult::Continue
            },
            deadline_us: NO_DEADLINE_US,
            earliest_us: NO_DEADLINE_US,
            ..idle
        };
    }
    // The drain ceiling terminates every module: the primary's.
    if domain == 0 && fault::enforce_drain_timeout(sched, modules, count) {
        return idle;
    }

    // ── 2. One walk: active, not-ready, recovering ───────────────────────
    let now = crate::kernel::sys::hal::now_micros();
    let mut cx = PassCtx {
        not_ready: ModuleMask::new(),
        recovering: ModuleMask::new(),
        active_count: 0,
        overrun_logged: false,
        now,
    };
    for i in 0..count {
        if !sched.ready[i] {
            cx.not_ready.set(i);
        }
        if sched.finished[i] {
            continue;
        }
        cx.active_count += 1;
        if matches!(
            sched.fault_info[i].state,
            FaultState::Faulted | FaultState::Recovering
        ) {
            cx.recovering.set(i);
        }
    }
    if domain == 0 {
        readiness_starvation_sweep(sched, modules, count, &cx.not_ready);
        // A withheld module's due window moves the node by `Deadline`
        // before the walk, so the walk steps it.
        crate::kernel::power::policy::at_pass(&|m| window_due(sched, m, now));
    }

    // ── 3. The budget window ─────────────────────────────────────────────
    {
        let ds = &mut sched.domains[domain];
        if now.wrapping_sub(ds.budget_window_us) >= u64::from(ds.budget_limit_us) {
            ds.budget_window_us = now;
            ds.budget_consumed_us = 0;
            let w = ds.worst_step_us;
            if w > 0 {
                ds.worst_step_us = w - (w >> WORST_STEP_DECAY_SHIFT).max(1);
            }
            for i in 0..count {
                if sched.domain_id[i] as usize == domain {
                    sched.pass_module_us[i] = 0;
                    sched.pass_module_steps[i] = 0;
                }
            }
        }
    }

    // ── 4. Pre-pass, its due modules once ────────────────────────────────
    let ds = &sched.domains[domain];
    ds.pacer_burst.store(false, Ordering::Relaxed);
    step_domain_pre_pass(modules, sched, domain, &mut cx);
    let pre_burst = sched.domains[domain].pacer_burst.load(Ordering::Relaxed);

    // ── 5. Each resident graph of the domain ─────────────────────────────
    let bounds = pacer_bounds(domain);
    let mut merge = DeadlineMerge::new();
    let mut pending_burst = false;

    for gi in 0..resident_graph_count() {
        // A snapshot of this domain's own entry: another domain's loop may
        // be writing its own.
        let Some(e) = resident_graph(gi) else {
            continue;
        };
        if e.domain as usize != domain {
            continue;
        }
        if crate::kernel::ipc::event::paused_owners_present()
            && owner_graph_paused(sched, e.slot, e.generation)
        {
            // Wakes that latched before the pause was visible go to the
            // deferred store, so they do not hold the domain out of idle.
            let stragglers = crate::kernel::ipc::event::take_wake_in_mask(&e.mask);
            crate::kernel::ipc::event::defer_masked_wakes(&stragglers);
            continue;
        }
        let (burst, last_burst) = step_graph(modules, sched, &mut cx, &e, domain);
        let burst = burst || (pre_burst && e.slot == 0);
        pending_burst |= last_burst;
        // A wake still latched after the walk keeps the graph busy.
        let wake_after = crate::kernel::ipc::event::wake_pending_in_mask(&e.mask);
        graph_pacer_set_signals(e.slot, e.generation, domain as u8, burst, wake_after);
        let busy = burst || wake_after;
        log_pacer_line(gi, now, busy, true, e.slot, e.generation, domain);
        merge.graph(graph_pacer_deadline(
            e.slot,
            e.generation,
            domain as u8,
            &bounds,
            now,
        ));
    }

    // ── 6. Post-pass flush, bridge pump, lend pump, slack, next pass ─────
    step_domain_post_tick_flush(modules, sched, domain, &mut cx.active_count);
    let bridge_backlog = sched.bridge_count > 0 && pump_isr_bridges();
    crate::kernel::ipc::lend::pump();
    let limit = u64::from(sched.domains[domain].budget_limit_us);
    crate::kernel::mem::arena::zero_in_slack(
        limit.saturating_sub(sched.domains[domain].budget_consumed_us),
    );
    let mask = sched.domains[domain].module_mask;
    if crate::kernel::ipc::event::release_next_pass(&mask) {
        merge.runnable(bounds.floor_us);
    }

    // ── 7. Deadline: busy graphs, windows, recovery, armed timers ────────
    let now = crate::kernel::sys::hal::now_micros();
    let window = domain_window_deadline(sched, domain, now).map(|(earliest, latest)| {
        // Under adaptive cadence no deadline goes below the floor, windows
        // included, as timers already are.
        if bounds.flags & ADAPTIVE_FLAG_CADENCE != 0 {
            (earliest.max(bounds.floor_us), latest.max(bounds.floor_us))
        } else {
            (earliest, latest)
        }
    });
    if let Some((_, us)) = window {
        merge.runnable(us);
    }
    if bridge_backlog || (!cx.recovering.is_empty() && cx.recovering.intersects(&mask)) {
        merge.runnable(bounds.nominal_us);
    }
    let deadline_us = settle_deadline(domain, merge.finish(), bounds.floor_us);
    // The windows owe the deadline when nothing exact is sooner: a wake
    // from their earliest on serves them.
    let earliest_us = match window {
        Some((earliest, latest)) if latest == deadline_us => earliest.min(deadline_us),
        _ => deadline_us,
    };
    PassResult {
        result: if cx.active_count == 0 {
            StepResult::Done
        } else {
            StepResult::Continue
        },
        deadline_us,
        earliest_us,
        burst: pending_burst,
        stepped: sched.domains[domain].steps != steps_before,
    }
}

/// The window (µs from `now`, `(earliest, latest)`) that serves `domain`'s
/// armed cadences and `WAKE_AT`s, its owed latencies and its `every_pass`
/// modules (one tick), merged by the power contract's rule; `None` when
/// none is armed. A withheld module owes nothing, unless its window moves
/// the node by `Deadline` to a state it runs in; a `sync` module's timed
/// windows open no sooner than its background floor.
fn domain_window_deadline(sched: &SchedulerState, domain: usize, now: u64) -> Option<(u32, u32)> {
    use crate::kernel::power::policy;
    let mut soonest: Option<(u32, u32)> = None;
    let rel = |at: u64| at.saturating_sub(now).min(u64::from(NO_DEADLINE_US - 1)) as u32;
    let mut owe_within = |earliest: u64, latest: u64| {
        let w = (rel(earliest).min(rel(latest)), rel(latest));
        soonest = Some(soonest.map_or(w, |s| merge_window(s, w)));
    };
    let ds = &sched.domains[domain];
    // An every-pass module is owed the domain's pass period: the tick, or
    // under adaptive cadence the ladder's period, so the ladder governs it
    // too.
    let period = u64::from(super::pacer::pacer_ladder_period_us(domain));
    for idx in ds.module_mask.iter_set() {
        if idx >= sched.active_module_count || sched.finished[idx] {
            continue;
        }
        let withheld = policy::active() && policy::withheld(idx);
        if withheld && !policy::deadline_target().is_some_and(|to| policy::runs_in(to, idx)) {
            continue;
        }
        let floor = if policy::floored() {
            policy::floor_until(idx)
        } else {
            0
        };
        if sched.every_pass[idx] && !withheld {
            let at = now.wrapping_add(period);
            owe_within(at, at);
        }
        if sched.cadence_latest_us[idx] != 0 && sched.cadence_next_us[idx] != 0 {
            let slack = u64::from(sched.cadence_latest_us[idx] - sched.cadence_earliest_us[idx]);
            let next = sched.cadence_next_us[idx].max(floor);
            owe_within(next, next.wrapping_add(slack));
        }
        if sched.wake_at_latest_us[idx] != 0 {
            let earliest = sched.wake_at_earliest_us[idx].max(floor);
            let latest = sched.wake_at_latest_us[idx].max(floor);
            owe_within(earliest, latest);
        }
        if withheld {
            continue;
        }
        if let Some((opens, due)) = crate::kernel::ipc::event::owed_window(idx) {
            owe_within(opens, due);
        }
    }
    soonest
}

/// Whether `module_idx` is due in this pass, taking its latched wake if it
/// has one: a wake, a window due, its first step, recovery or
/// `every_pass`. A module the operating state withholds is never due: a
/// wake that latched for it goes to the policy's store.
fn due_now(sched: &SchedulerState, cx: &PassCtx, module_idx: usize) -> bool {
    use crate::kernel::power::policy;
    if policy::active() && policy::withheld(module_idx) {
        if crate::kernel::ipc::event::take_module_wake(module_idx) {
            policy::defer(module_idx);
        }
        return false;
    }
    if crate::kernel::ipc::event::take_module_wake(module_idx) {
        return true;
    }
    if !sched.stepped[module_idx] || sched.every_pass[module_idx] || cx.recovering.test(module_idx)
    {
        return true;
    }
    window_due(sched, module_idx, cx.now)
}

/// Whether one of `module_idx`'s windows is due at `now`, or the pass it is
/// owed (`event::owed_window`: input below its threshold, a retry). A `sync`
/// module's timed windows are not due before its background floor.
fn window_due(sched: &SchedulerState, module_idx: usize, now: u64) -> bool {
    let floor = if crate::kernel::power::policy::floored() {
        crate::kernel::power::policy::floor_until(module_idx)
    } else {
        0
    };
    let next = sched.cadence_next_us[module_idx];
    if sched.cadence_latest_us[module_idx] != 0 && next != 0 && now >= next.max(floor) {
        return true;
    }
    let at = sched.wake_at_earliest_us[module_idx];
    if at != 0 && now >= at.max(floor) {
        return true;
    }
    crate::kernel::ipc::event::owed_window(module_idx).is_some_and(|(opens, _)| now >= opens)
}

/// Whether `module_idx`, having returned `Continue`, has nothing that could
/// step it again: no wake owed, no window armed, no input or blocked output,
/// no owned event or armed timer, no provider wait, no provider role, no
/// telemetry drain slot and no drain hook (`drains`: a drain the kernel
/// asks for wakes it).
/// Cheapest first; the table scans run only for a module none of the rest
/// covers.
fn stranded(sched: &SchedulerState, module_idx: usize, drains: bool) -> bool {
    use crate::kernel::ipc::event;
    if sched.every_pass[module_idx]
        || sched.cadence_latest_us[module_idx] != 0
        || sched.wake_at_earliest_us[module_idx] != 0
        || event::wake_owed(module_idx)
        || event::waits_on_any(module_idx)
    {
        return false;
    }
    let id = module_idx as ModuleId;
    !(crate::kernel::ipc::channel::wakes_module(module_idx)
        || event::owns_any(id)
        || crate::kernel::ipc::timer::owns_armed(id)
        || crate::kernel::module::provider::serves(id)
        || crate::kernel::sys::hal::platform_wakes(id)
        || crate::kernel::sys::telemetry_ring::subscribed(id)
        || drains)
}

/// Whether a module of `domain` stepped for a cadence window after the
/// window's `latest` since the last ask: the operating point steps up for
/// it. Read and cleared by the domain's loop.
pub fn take_missed_latest(domain: usize) -> bool {
    if domain >= MAX_DOMAINS {
        return false;
    }
    // SAFETY: an atomic swap of the domain's own flag.
    unsafe {
        (*core::ptr::addr_of!(SCHED)).domains[domain]
            .missed_latest
            .swap(false, Ordering::Relaxed)
    }
}

/// After `module_idx` stepped at `now`: a due cadence moves to its next
/// window (resynchronising after a stall rather than catching up), an unset
/// one is anchored, and a due `WAKE_AT` is spent. A cadence window stepped
/// past its `latest` is noted against the domain ([`take_missed_latest`]).
fn spend_windows(sched: &mut SchedulerState, module_idx: usize, now: u64) {
    let period = u64::from(sched.cadence_earliest_us[module_idx]);
    if sched.cadence_latest_us[module_idx] != 0 {
        let next = sched.cadence_next_us[module_idx];
        let slack = u64::from(
            sched.cadence_latest_us[module_idx]
                .saturating_sub(sched.cadence_earliest_us[module_idx]),
        );
        // A window the operating state's floor deferred is not a miss.
        if next != 0 && now > next.saturating_add(slack) && !crate::kernel::power::policy::floored()
        {
            let d = usize::from(sched.domain_id[module_idx]);
            if let Some(ds) = sched.domains.get(d) {
                ds.missed_latest.store(true, Ordering::Relaxed);
            }
        }
        if next == 0 || now >= next {
            let mut nd = if next == 0 { now } else { next };
            nd = nd.wrapping_add(period.max(1));
            if nd <= now {
                nd = now.wrapping_add(period.max(1));
            }
            sched.cadence_next_us[module_idx] = nd;
        }
    }
    let at = sched.wake_at_earliest_us[module_idx];
    if at != 0 && now >= at {
        sched.wake_at_earliest_us[module_idx] = 0;
        sched.wake_at_latest_us[module_idx] = 0;
    }
}

/// Step one resident graph's due modules in `domain`: the domain's order
/// rotated by its offset, filtered to the graph, in up to
/// `MAX_PIPELINE_PASSES` sub-passes while modules burst or wake others.
/// Returns `(burst, burst in its last sub-pass)`.
fn step_graph(
    modules: &mut [ModuleSlot],
    sched: &mut SchedulerState,
    cx: &mut PassCtx,
    e: &ResidentGraph,
    domain: usize,
) -> (bool, bool) {
    sched.domains[domain]
        .pacer_burst
        .store(false, Ordering::Relaxed);
    let count = sched.active_module_count;
    let n = sched.domains[domain].module_count as usize;
    let offset = if n > 0 {
        (sched.domains[domain].exec_offset as usize) % n
    } else {
        0
    };
    let mut sub_pass = 0u32;
    let mut last_burst;
    loop {
        sched.domains[domain]
            .burst_seen
            .store(false, Ordering::Relaxed);
        let pass_start_us = sched.domains[domain].budget_consumed_us;
        let mut hard_break = false;
        for i in 0..n {
            let pos = (i + offset) % n;
            let module_idx = sched.domain_exec_order[domain][pos] as usize;
            if module_idx >= count || !e.mask.test(module_idx) || sched.finished[module_idx] {
                continue;
            }
            if !due_now(sched, cx, module_idx) {
                continue;
            }
            if domain_budget_hard_overrun(sched, domain) {
                // Past the runaway bound: what was due waits for the next
                // window, its wake kept.
                crate::kernel::ipc::event::relatch_module_wake(module_idx);
                continue;
            }
            step_one_module(
                modules,
                sched,
                module_idx,
                &cx.not_ready,
                &mut cx.active_count,
            );
            let soft = domain_budget_exhausted(sched, domain);
            let hard = soft && domain_budget_hard_overrun(sched, domain);
            if soft && !cx.overrun_logged {
                record_domain_budget_overrun(sched, domain, module_idx);
                let ds = &mut sched.domains[domain];
                ds.exec_offset = ds.exec_offset.wrapping_add(1);
                cx.overrun_logged = true;
            }
            if hard {
                hard_break = true;
                // A module the break leaves before its first step is due
                // only by not having stepped: latch it a wake, so the next
                // pass is owed and takes it.
                for j in i + 1..n {
                    let rest = sched.domain_exec_order[domain][(j + offset) % n] as usize;
                    if rest < count
                        && e.mask.test(rest)
                        && !sched.finished[rest]
                        && !sched.stepped[rest]
                    {
                        crate::kernel::ipc::event::relatch_module_wake(rest);
                    }
                }
                break;
            }
        }
        last_burst = sched.domains[domain].burst_seen.load(Ordering::Relaxed);
        sub_pass += 1;
        if hard_break || sub_pass >= MAX_PIPELINE_PASSES {
            break;
        }
        if !domain_budget_admits_repass(sched, domain, pass_start_us) {
            break;
        }
        // Device input that arrived during the pass: the node graph owns
        // the pre-pass slot's refill hooks.
        let refilled = e.slot == 0
            && step_domain_pipeline_refill(modules, sched, domain, &mut cx.active_count);
        // A module stepped earlier in the order may have been woken by one
        // later in it (a reply against the order).
        let woken = crate::kernel::ipc::event::wake_pending_in_mask(&e.mask);
        if !last_burst && !refilled && !woken {
            break;
        }
        cx.now = crate::kernel::sys::hal::now_micros();
    }
    (
        sched.domains[domain].pacer_burst.load(Ordering::Relaxed),
        last_burst,
    )
}

/// Has `domain` consumed more than its budget in the current pass?
#[inline]
pub(crate) fn domain_budget_exhausted(sched: &SchedulerState, domain_id: usize) -> bool {
    let Some(ds) = sched.domains.get(domain_id) else {
        return false;
    };
    ds.budget_consumed_us > u64::from(ds.budget_limit_us)
}

/// Multiplier above the per-domain budget at which the pass breaks rather
/// than logging the overrun: runaway-loop protection. A soft overrun lets
/// the pass finish so downstream modules (the NIC drain) still tick.
const BUDGET_HARD_BREAK_MULTIPLIER: u64 = 10;

/// Max sub-passes over a graph within one tick. One sub-pass moves data one
/// hop along the order, so a request's return path (against the order)
/// would otherwise wait a tick per hop; re-running while a module bursts
/// lets a round trip finish in one tick. Idle ticks burst nothing and take
/// one sub-pass; the budget bounds the busy case.
pub(crate) const MAX_PIPELINE_PASSES: u32 = 12;

/// Whether `domain` can afford another sub-pass: one costs about what the
/// last did, and starting it with less left overruns by construction.
/// `pass_start_us` is the consumption when the last sub-pass began.
#[inline]
pub(crate) fn domain_budget_admits_repass(
    sched: &SchedulerState,
    domain_id: usize,
    pass_start_us: u64,
) -> bool {
    let Some(ds) = sched.domains.get(domain_id) else {
        return true;
    };
    let limit = u64::from(ds.budget_limit_us);
    let last_pass = ds.budget_consumed_us.saturating_sub(pass_start_us);
    ds.budget_consumed_us.saturating_add(last_pass) <= limit
}

#[inline]
pub(crate) fn domain_budget_hard_overrun(sched: &SchedulerState, domain_id: usize) -> bool {
    let Some(ds) = sched.domains.get(domain_id) else {
        return false;
    };
    ds.budget_consumed_us
        > u64::from(ds.budget_limit_us).saturating_mul(BUDGET_HARD_BREAK_MULTIPLIER)
}

/// Count a budget overrun and log `MON_BUDGET_OVERRUN`, naming the three
/// modules of the domain that consumed the most of the pass
/// (`index:µs/steps`) and the one whose step closed it.
pub(crate) fn record_domain_budget_overrun(
    sched: &mut SchedulerState,
    domain_id: usize,
    last_module_idx: usize,
) {
    let ds = &mut sched.domains[domain_id];
    ds.budget_overruns = ds.budget_overruns.saturating_add(1);
    let Some(sup) = ds.mon_throttle(MonLine::BudgetOverrun) else {
        return;
    };
    const TOP: usize = 3;
    let mut top = [(u32::MAX, 0u32, 0u16); TOP];
    for i in 0..module_slots() {
        let us = sched.pass_module_us[i];
        if us == 0 || sched.domain_id[i] as usize != domain_id {
            continue;
        }
        let entry = (i as u32, us, sched.pass_module_steps[i]);
        for slot in 0..TOP {
            if top[slot].0 == u32::MAX || us > top[slot].1 {
                top.copy_within(slot..TOP - 1, slot + 1);
                top[slot] = entry;
                break;
            }
        }
    }
    let cell = |t: (u32, u32, u16)| {
        if t.0 == u32::MAX {
            (0u32, 0u32, 0u16)
        } else {
            t
        }
    };
    let (a, b, c) = (cell(top[0]), cell(top[1]), cell(top[2]));
    let ds = &sched.domains[domain_id];
    crate::warn!(
        "MON_BUDGET_OVERRUN domain={} consumed_us={} limit_us={} \
         last_mod={} top={}:{}/{},{}:{}/{},{}:{}/{} overrun_count={} tick={} suppressed={}",
        domain_id,
        ds.budget_consumed_us,
        ds.budget_limit_us,
        last_module_idx,
        a.0,
        a.1,
        a.2,
        b.0,
        b.1,
        b.2,
        c.0,
        c.1,
        c.2,
        ds.budget_overruns,
        ds.passes(),
        sup,
    );
}

/// Budget overruns of `domain_id` since boot.
pub fn domain_budget_overruns(domain_id: usize) -> u32 {
    // SAFETY: scheduler-thread read.
    unsafe { (*core::ptr::addr_of!(SCHED)).domains.get(domain_id) }.map_or(0, |d| d.budget_overruns)
}

/// Run `domain_id`'s pre-pass slot: each due module once, the slot as a
/// whole capped at the domain's pre-pass budget (past it the rest wait for
/// the next pass, and `MON_PRE_PASS_OVERRUN` is logged). Its cost is taken
/// back out of the domain's accumulator so the order starts with the whole
/// budget.
fn step_domain_pre_pass(
    modules: &mut [ModuleSlot],
    sched: &mut SchedulerState,
    domain_id: usize,
    cx: &mut PassCtx,
) {
    let n = sched.domains[domain_id].pre_pass_count as usize;
    if n == 0 {
        return;
    }
    let active_module_count = sched.active_module_count;
    let baseline = sched.domains[domain_id].budget_consumed_us;
    let budget = sched.pre_pass_budget_us(domain_id);
    for pos in 0..n.min(MAX_PRE_PASS_PER_DOMAIN) {
        let module_idx = sched.domains[domain_id].pre_pass_order[pos] as usize;
        if module_idx >= active_module_count || sched.finished[module_idx] {
            continue;
        }
        // The slot is domain-global, not per graph: a paused owner's module
        // is skipped here.
        if crate::kernel::ipc::event::paused_owners_present()
            && crate::kernel::ipc::event::module_wake_masked(module_idx)
        {
            continue;
        }
        if !due_now(sched, cx, module_idx) {
            continue;
        }
        step_one_module(
            modules,
            sched,
            module_idx,
            &cx.not_ready,
            &mut cx.active_count,
        );
        let ds = &mut sched.domains[domain_id];
        let used = ds.budget_consumed_us.saturating_sub(baseline);
        if used > budget {
            ds.pre_pass_overruns = ds.pre_pass_overruns.saturating_add(1);
            crate::warn!(
                "MON_PRE_PASS_OVERRUN domain={} elapsed_us={} budget_us={} last_mod={} \
                 overrun_count={} tick={}",
                domain_id,
                used,
                budget,
                module_idx,
                ds.pre_pass_overruns,
                ds.passes(),
            );
            break;
        }
    }
    sched.domains[domain_id].budget_consumed_us = baseline;
}

/// Which hook of a pre-pass module to run.
#[derive(Clone, Copy)]
enum PrePassHook {
    Refill,
    Flush,
}

/// Run a pre-pass module's `hook` under the step guard; a fault takes the
/// module's policy. Returns whether a refill admitted new work.
fn run_pre_pass_hook(
    modules: &mut [ModuleSlot],
    sched: &mut SchedulerState,
    module_idx: usize,
    hook: PrePassHook,
    active_count: &mut usize,
) -> bool {
    set_current_module(module_idx);
    // SAFETY: debug-only volatile write to a scalar static.
    unsafe {
        core::ptr::write_volatile(&raw mut DBG_STEP_MODULE, module_idx as ModuleId);
    }
    step_guard::arm(sched.fault_info[module_idx].effective_deadline_us());
    let result = match (modules[module_idx].as_module_mut(), hook) {
        (Some(m), PrePassHook::Refill) => step_guard::enter(|| m.pipeline_refill()),
        (Some(m), PrePassHook::Flush) => step_guard::enter(|| m.post_tick_flush().map(|()| false)),
        (None, _) => Some(Ok(false)),
    }
    .unwrap_or(Err(TRAPPED));
    let guard = end_step_guard();
    let mut admitted = false;
    let site = match hook {
        PrePassHook::Refill => FaultSite::Refill,
        PrePassHook::Flush => FaultSite::Flush,
    };
    if let Some(kind) = guard.fault() {
        fault::fault(
            sched,
            modules,
            module_idx,
            kind,
            active_count,
            FaultSite::Step,
        );
    } else {
        match result {
            Ok(work) => admitted = work,
            Err(rc) => fault::fault(
                sched,
                modules,
                module_idx,
                FaultKind::Error(rc),
                active_count,
                site,
            ),
        }
    }
    set_current_module(MAX_MODULES);
    admitted
}

/// Whether pre-pass module `module_idx` may run a hook now.
fn pre_pass_hook_eligible(sched: &SchedulerState, module_idx: usize) -> bool {
    module_idx < sched.active_module_count
        && !sched.finished[module_idx]
        && sched.ready[module_idx]
        && sched.fault_info[module_idx].state == FaultState::Running
}

/// Run the pre-pass modules' device-input refill hooks between sub-passes.
/// A hook that admitted new work earns another sub-pass. Distinct from
/// `module_step`, so a refill cannot repeat link maintenance, TX or timers.
fn step_domain_pipeline_refill(
    modules: &mut [ModuleSlot],
    sched: &mut SchedulerState,
    domain_id: usize,
    active_count: &mut usize,
) -> bool {
    let n = sched.domains[domain_id].pre_pass_count as usize;
    let budget = sched.pre_pass_budget_us(domain_id);
    let t0 = crate::kernel::sys::hal::now_micros();
    let mut admitted = false;
    for pos in 0..n.min(MAX_PRE_PASS_PER_DOMAIN) {
        let module_idx = sched.domains[domain_id].pre_pass_order[pos] as usize;
        if !pre_pass_hook_eligible(sched, module_idx)
            || (crate::kernel::ipc::event::paused_owners_present()
                && crate::kernel::ipc::event::module_wake_masked(module_idx))
        {
            continue;
        }
        admitted |= run_pre_pass_hook(
            modules,
            sched,
            module_idx,
            PrePassHook::Refill,
            active_count,
        );
        if crate::kernel::sys::hal::now_micros().wrapping_sub(t0) > budget {
            break;
        }
    }
    admitted
}

/// Run the pre-pass modules' output-only flush hooks after the graphs: what
/// the pass produced ships this tick without re-running an RX drain.
fn step_domain_post_tick_flush(
    modules: &mut [ModuleSlot],
    sched: &mut SchedulerState,
    domain_id: usize,
    active_count: &mut usize,
) {
    let n = sched.domains[domain_id].pre_pass_count as usize;
    let budget = sched.pre_pass_budget_us(domain_id);
    let t0 = crate::kernel::sys::hal::now_micros();
    for pos in 0..n.min(MAX_PRE_PASS_PER_DOMAIN) {
        let module_idx = sched.domains[domain_id].pre_pass_order[pos] as usize;
        if !pre_pass_hook_eligible(sched, module_idx) {
            continue;
        }
        run_pre_pass_hook(modules, sched, module_idx, PrePassHook::Flush, active_count);
        let used = crate::kernel::sys::hal::now_micros().wrapping_sub(t0);
        if used > budget {
            crate::warn!(
                "MON_POST_TICK_FLUSH_OVERRUN domain={domain_id} elapsed_us={used} budget_us={budget} last_mod={module_idx} tick={}",
                sched.domains[domain_id].passes()
            );
            break;
        }
    }
}

/// How long the readiness gate may hold a module before it is reported:
/// longer than a network's normal bring-up (a Wi-Fi association and a DHCP
/// lease hold everything after `ip`).
const STARVATION_REPORT_MS: u64 = 30_000;
/// How often [`readiness_starvation_sweep`] looks.
const STARVATION_SWEEP_MS: u64 = 1_000;

/// Report, once per hold, a module the readiness gate has held for a whole
/// [`STARVATION_REPORT_MS`] window, naming an upstream module it waits on.
///
/// The gate skips a non-deferred module while any module upstream of it has
/// not reported Ready, silently: a deferred module that never reports Ready
/// holds everything after it for ever. The modules held when a window opens
/// are its suspects; a suspect seen unheld at any sweep leaves them, and one
/// still held when the window closes is reported, so a report means a hold
/// of between one and two windows. Observable as
/// `ModuleStateSnapshot::readiness_starved`.
fn readiness_starvation_sweep(
    sched: &mut SchedulerState,
    modules: &[ModuleSlot],
    count: usize,
    not_ready: &ModuleMask,
) {
    let now = crate::kernel::sys::hal::now_millis();
    if now.wrapping_sub(sched.starvation_sweep_ms) < STARVATION_SWEEP_MS {
        return;
    }
    sched.starvation_sweep_ms = now;
    let window_over = now.wrapping_sub(sched.starvation_window_ms) >= STARVATION_REPORT_MS;
    let mut held_now = ModuleMask::new();
    for m in 0..count {
        let withheld =
            crate::kernel::power::policy::active() && crate::kernel::power::policy::withheld(m);
        let held = !not_ready.is_empty()
            && !withheld
            && !sched.finished[m]
            && !sched.deferred_ready[m]
            && sched.upstream_mask[m].intersects(not_ready);
        if !held {
            sched.starvation_suspect.clear(m);
            sched.starvation_reported.clear(m);
            continue;
        }
        held_now.set(m);
        if !window_over || !sched.starvation_suspect.test(m) || sched.starvation_reported.test(m) {
            continue;
        }
        sched.starvation_reported.set(m);
        let mut waits = sched.upstream_mask[m];
        waits.and_assign(not_ready);
        let held_name = modules.get(m).map_or("?", |s| s.type_name());
        let wait_name = waits
            .iter_set()
            .next()
            .and_then(|u| modules.get(u))
            .map_or("?", |s| s.type_name());
        crate::warn!(
            "[ready] {held_name} not stepped for at least {}s: waiting on {wait_name}, which \
             has not reported Ready",
            STARVATION_REPORT_MS / 1000
        );
    }
    if window_over {
        sched.starvation_suspect = held_now;
        sched.starvation_window_ms = now;
    }
}

/// The code a module entry that did not return answers with: its trap was
/// taken at the step boundary (`step_guard::enter`), and the guard's flags
/// say which fault it was.
const TRAPPED: i32 = crate::kernel::sys::answer::FAILED;

/// What the step guard flagged over a guarded call.
#[derive(Clone, Copy)]
struct Guarded {
    timed_out: bool,
    protection: bool,
    panic: bool,
}

impl Guarded {
    /// The fault the flags describe, for an entry that returned `Continue`
    /// or did not return: the timeout first (a step finalizes at most once),
    /// then the module's own trap, then a protection fault.
    fn fault(self) -> Option<FaultKind> {
        if self.timed_out {
            Some(FaultKind::Timeout)
        } else {
            self.trap()
        }
    }

    /// The trap the flags describe, for an entry whose outcome stands
    /// unless it trapped: the module's own trap, then a protection fault. An
    /// EL0 abort returns through the protection flag; a trap with the flag
    /// also set is one fault, not two.
    fn trap(self) -> Option<FaultKind> {
        if self.panic {
            Some(FaultKind::Panic)
        } else if self.protection {
            Some(FaultKind::Protection)
        } else {
            None
        }
    }
}

/// End a guarded call: the deadline check (before the disarm: the
/// cooperative guard records a timeout only while armed), every guard flag
/// cleared so none lingers into the next step, then the disarm (a hardware
/// alarm stays live until told otherwise).
#[cfg_attr(
    all(feature = "xip", feature = "smp"),
    link_section = ".data.ram_func.end_step_guard"
)]
fn end_step_guard() -> Guarded {
    step_guard::post_step_check();
    let timed_out = step_guard::check_and_clear_timeout();
    let protection = step_guard::check_and_clear_mpu_fault();
    let panic = step_guard::take_panic();
    step_guard::disarm();
    Guarded {
        timed_out,
        protection,
        panic,
    }
}

/// The one per-module step body: the fault machine, the readiness gate,
/// the step under the guard, every outcome, the burst re-steps, and the
/// charge to the domain's budget. The caller has found the module due.
///
/// `active_count` is decremented when the module finalizes.
#[cfg_attr(
    all(feature = "xip", feature = "smp"),
    link_section = ".data.ram_func.step_one_module"
)]
pub(crate) fn step_one_module(
    modules: &mut [ModuleSlot],
    sched: &mut SchedulerState,
    module_idx: usize,
    not_ready: &ModuleMask,
    active_count: &mut usize,
) {
    if sched.finished[module_idx] {
        return;
    }
    // Between steps, with no guard armed and no module mid-step, is where a
    // core parks for a step quiesce.
    #[cfg(feature = "smp")]
    crate::kernel::exec::domains::step_boundary();
    // Interrupt-mode modules run from their timer or IRQ, never from a pass.
    let domain = sched.domain_id[module_idx] as usize;
    if domain < MAX_DOMAINS && sched.domains[domain].exec_mode.is_interrupt() {
        return;
    }
    // Recovery runs ahead of the readiness gate.
    if fault::advance(sched, modules, module_idx, active_count) {
        return;
    }

    // Readiness gate: a non-deferred module waits while any upstream module
    // has not reported Ready. Deferred (infrastructure) modules step freely
    // to reach Ready. After a warm boot every module also waits, deferred
    // or not, for the residency groups its group resumes after. A held
    // module goes back to its wait: the module it waits on latches it when
    // it reports Ready (`mark_ready`).
    let now = crate::kernel::sys::hal::now_micros();
    if !not_ready.is_empty()
        && ((!sched.deferred_ready[module_idx]
            && sched.upstream_mask[module_idx].intersects(not_ready))
            || sched.resume_wait[module_idx].intersects(not_ready))
    {
        sched.inactive_for_ticks[module_idx] =
            sched.inactive_for_ticks[module_idx].saturating_add(1);
        return;
    }

    let Some(m) = modules[module_idx].as_module_mut() else {
        return;
    };
    spend_windows(sched, module_idx, now);
    if crate::kernel::power::policy::floored() {
        crate::kernel::power::policy::ran(module_idx, now);
    }
    crate::kernel::ipc::event::clear_latency_due(module_idx);
    sched.stepped[module_idx] = true;
    if let Some(ds) = sched.domains.get_mut(domain) {
        ds.steps = ds.steps.wrapping_add(1);
    }
    sched.inactive_for_ticks[module_idx] = 0;
    set_current_module(module_idx);
    // SAFETY: DBG_STEP_MODULE is a diagnostic with one writer per core's
    // pass; the fault handler reads it with `read_volatile`.
    unsafe {
        core::ptr::write_volatile(&raw mut DBG_STEP_MODULE, module_idx as ModuleId);
    }

    let deadline = sched.fault_info[module_idx].effective_deadline_us();
    step_guard::begin_step();
    step_guard::arm(deadline);
    // The whole step's wall clock, burst re-steps included, is what the
    // domain's budget is charged, less the time the kernel held the core
    // for inside it (a flash operation, a park for another core's).
    let module_t0 = crate::kernel::sys::hal::now_micros();
    crate::kernel::sys::hal::stack_fence_arm(m.stack_bytes());
    #[cfg(feature = "smp")]
    crate::kernel::sys::hal::mark(crate::kernel::sys::hal::LoopPoint::Step, module_idx as u32);
    let outcome = as_module_step(|| step_guard::enter(|| m.step())).unwrap_or(Err(TRAPPED));
    #[cfg(feature = "smp")]
    crate::kernel::sys::hal::mark(
        crate::kernel::sys::hal::LoopPoint::Stepped,
        module_idx as u32,
    );
    note_stack_fence(module_idx);
    let mut returned_at = crate::kernel::sys::hal::now_micros();
    let call_us = step_guard::charged(returned_at - module_t0, step_guard::excluded_us()) as u32;
    record_step_time(module_idx, call_us);
    let mut calls: u16 = 1;
    let mut step_deadline = deadline;
    rank_call(sched, domain, module_idx, call_us, deadline, 0);

    match outcome {
        Ok(StepOutcome::Continue) => {
            // A step finalizes at most once; the timeout wins.
            let kind = end_step_guard()
                .fault()
                .or_else(|| stranded(sched, module_idx, m.drains()).then_some(FaultKind::Stranded));
            if let Some(kind) = kind {
                fault::fault(
                    sched,
                    modules,
                    module_idx,
                    kind,
                    active_count,
                    FaultSite::Step,
                );
            }
        }
        Ok(StepOutcome::Ready) => {
            if let Some(kind) = end_step_guard().trap() {
                fault::fault(
                    sched,
                    modules,
                    module_idx,
                    kind,
                    active_count,
                    FaultSite::Step,
                );
            } else {
                mark_ready(sched, modules, module_idx);
            }
        }
        Ok(StepOutcome::Done) => {
            // A module that ends in the step it went past its memory in did
            // not end cleanly.
            if let Some(kind) = end_step_guard().trap() {
                fault::fault(
                    sched,
                    modules,
                    module_idx,
                    kind,
                    active_count,
                    FaultSite::Step,
                );
            } else {
                fault::done(sched, modules, module_idx, active_count, false);
            }
        }
        Ok(StepOutcome::Burst) => 'burst: {
            // The first call is held to the step deadline: a timeout it
            // reached is read before the burst arms the guard again, which
            // would clear it.
            if let Some(kind) = end_step_guard().fault() {
                fault::fault(
                    sched,
                    modules,
                    module_idx,
                    kind,
                    active_count,
                    FaultSite::Step,
                );
                break 'burst;
            }
            let burst = step_burst(
                modules,
                sched,
                module_idx,
                deadline,
                module_t0,
                active_count,
            );
            calls = calls.saturating_add(burst.calls);
            if burst.calls != 0 {
                returned_at = burst.returned_at;
                step_deadline = burst.deadline_us;
            }
        }
        Err(rc) => {
            let kind = end_step_guard().trap().unwrap_or(FaultKind::Error(rc));
            fault::fault(
                sched,
                modules,
                module_idx,
                kind,
                active_count,
                FaultSite::Step,
            );
        }
    }

    set_current_module(MAX_MODULES);

    let elapsed = step_guard::charged(
        crate::kernel::sys::hal::now_micros().wrapping_sub(module_t0),
        step_guard::excluded_us(),
    );
    let Some(ds) = sched.domains.get_mut(domain) else {
        return;
    };
    ds.budget_consumed_us = ds.budget_consumed_us.saturating_add(elapsed);
    let e = elapsed.min(u64::from(u32::MAX)) as u32;
    if e > ds.worst_step_us {
        ds.worst_step_us = e;
    }
    // The window ranks the module's own time: up to its last return, not
    // the bookkeeping the scheduler did after it.
    let excluded = step_guard::excluded_us();
    ds.peaks.step.rank(StepPeak {
        us: step_guard::charged(returned_at.wrapping_sub(module_t0), excluded) as u32,
        module: module_idx as ModuleId,
        calls,
        deadline_us: step_deadline,
        allowance_us: step_guard::allowance_us(),
        excluded_us: excluded,
    });
    if elapsed > MOD_STEP_HEAVY_US {
        if let Some(sup) = ds.mon_throttle(MonLine::HeavyStep) {
            crate::warn!(
                "MON_HEAVY_STEP module={} domain={} elapsed_us={} tick={} suppressed={}",
                module_idx,
                domain,
                elapsed,
                ds.passes(),
                sup,
            );
        }
    }
    sched.pass_module_us[module_idx] = sched.pass_module_us[module_idx].saturating_add(e);
    sched.busy_us[module_idx] = sched.busy_us[module_idx].wrapping_add(u64::from(e));
    sched.pass_module_steps[module_idx] = sched.pass_module_steps[module_idx].saturating_add(1);
}

/// Rank one call into `module_idx`, charged `us`, in its domain's report
/// window. `excluded_before` is the kernel time the step had already left
/// out before the call began.
fn rank_call(
    sched: &mut SchedulerState,
    domain: usize,
    module_idx: usize,
    us: u32,
    deadline_us: u32,
    excluded_before: u32,
) {
    let Some(ds) = sched.domains.get_mut(domain) else {
        return;
    };
    ds.peaks.call.rank(StepPeak {
        us,
        module: module_idx as ModuleId,
        calls: 1,
        deadline_us,
        allowance_us: step_guard::allowance_us(),
        excluded_us: step_guard::excluded_us().saturating_sub(excluded_before),
    });
}

/// What a burst's re-steps came to: how many calls into the module it made,
/// when the last returned, and the deadline that held them.
struct Burst {
    calls: u16,
    returned_at: u64,
    deadline_us: u32,
}

/// A step returned `Burst`: re-step the module while it keeps bursting, up
/// to `MAX_BURST_STEPS`, under the burst deadline and within the domain's
/// budget. Each re-step is recorded as a step.
#[inline(never)]
#[cfg_attr(
    all(feature = "xip", feature = "smp"),
    link_section = ".data.ram_func.step_burst"
)]
fn step_burst(
    modules: &mut [ModuleSlot],
    sched: &mut SchedulerState,
    module_idx: usize,
    deadline: u32,
    module_t0: u64,
    active_count: &mut usize,
) -> Burst {
    let domain = sched.domain_id[module_idx] as usize;
    if let Some(ds) = sched.domains.get(domain) {
        ds.burst_seen.store(true, Ordering::Relaxed);
        ds.pacer_burst.store(true, Ordering::Relaxed);
    }
    // The first call's guard was read and disarmed by the caller.
    let burst_deadline = sched.fault_info[module_idx]
        .explicit_burst_deadline_us()
        .unwrap_or_else(|| deadline.saturating_mul(step_guard::BURST_MULTIPLIER));
    step_guard::arm(burst_deadline);
    let mut burst = Burst {
        calls: 0,
        returned_at: 0,
        deadline_us: burst_deadline,
    };

    // Set once the burst ended the module's step (finalized or faulted), so
    // the closing guard check does not take a second fault.
    let mut ended = false;
    // Set once the module stopped bursting of its own accord.
    let mut finished_burst = false;
    for _ in 0..MAX_BURST_STEPS {
        // Between two re-steps no module is mid-step either: a core parks
        // here for a step quiesce, so a bursting module does not hold the
        // primary for the whole burst. The platform's park moves the burst
        // deadline past the time parked.
        #[cfg(feature = "smp")]
        crate::kernel::exec::domains::step_boundary();
        if step_guard::is_timed_out() {
            step_guard::disarm();
            step_guard::check_and_clear_timeout();
            fault::fault(
                sched,
                modules,
                module_idx,
                FaultKind::Timeout,
                active_count,
                FaultSite::Step,
            );
            ended = true;
            break;
        }
        // A bursting module must not eat its siblings' budget: the
        // accumulator plus this step so far, against the limit.
        if let Some(ds) = sched.domains.get_mut(domain) {
            let limit = u64::from(ds.budget_limit_us);
            let elapsed_now = step_guard::charged(
                crate::kernel::sys::hal::now_micros().wrapping_sub(module_t0),
                step_guard::excluded_us(),
            );
            if ds.budget_consumed_us.saturating_add(elapsed_now) > limit {
                if let Some(sup) = ds.mon_throttle(MonLine::BurstAbort) {
                    crate::warn!(
                        "MON_BURST_BUDGET_ABORT module={} domain={} \
                         elapsed_us={} consumed_us={} limit_us={} suppressed={}",
                        module_idx,
                        domain,
                        elapsed_now,
                        ds.budget_consumed_us,
                        limit,
                        sup,
                    );
                }
                break;
            }
        }
        let Some(m) = modules[module_idx].as_module_mut() else {
            break;
        };
        let t0 = crate::kernel::sys::hal::now_micros();
        let excluded_before = step_guard::excluded_us();
        #[cfg(feature = "smp")]
        crate::kernel::sys::hal::mark(crate::kernel::sys::hal::LoopPoint::Step, module_idx as u32);
        let outcome = as_module_step(|| step_guard::enter(|| m.step())).unwrap_or(Err(TRAPPED));
        #[cfg(feature = "smp")]
        crate::kernel::sys::hal::mark(
            crate::kernel::sys::hal::LoopPoint::Stepped,
            module_idx as u32,
        );
        note_stack_fence(module_idx);
        let returned_at = crate::kernel::sys::hal::now_micros();
        let call_us = step_guard::charged(
            returned_at - t0,
            step_guard::excluded_us().saturating_sub(excluded_before),
        ) as u32;
        record_step_time(module_idx, call_us);
        rank_call(
            sched,
            domain,
            module_idx,
            call_us,
            burst_deadline,
            excluded_before,
        );
        burst.calls = burst.calls.saturating_add(1);
        burst.returned_at = returned_at;
        // A re-step the module trapped out of is its fault, whatever the
        // entry answered with.
        if step_guard::take_panic() {
            let kind = FaultKind::Panic;
            step_guard::disarm();
            fault::fault(
                sched,
                modules,
                module_idx,
                kind,
                active_count,
                FaultSite::Burst,
            );
            ended = true;
            break;
        }
        match outcome {
            Ok(StepOutcome::Burst) => continue,
            Ok(StepOutcome::Continue) => {
                finished_burst = true;
                break;
            }
            Ok(StepOutcome::Ready) => {
                finished_burst = true;
                mark_ready(sched, modules, module_idx);
                break;
            }
            Ok(StepOutcome::Done) => {
                if let Some(kind) = end_step_guard().trap() {
                    fault::fault(
                        sched,
                        modules,
                        module_idx,
                        kind,
                        active_count,
                        FaultSite::Burst,
                    );
                } else {
                    fault::done(sched, modules, module_idx, active_count, true);
                }
                ended = true;
                break;
            }
            Err(rc) => {
                fault::fault(
                    sched,
                    modules,
                    module_idx,
                    FaultKind::Error(rc),
                    active_count,
                    FaultSite::Burst,
                );
                ended = true;
                break;
            }
        }
    }
    let guard = end_step_guard();
    if ended {
        return burst;
    }
    if !finished_burst {
        // Cut short by the budget or the step count while still bursting:
        // the module is owed the next pass.
        crate::kernel::ipc::event::wake_next_pass(module_idx);
    }
    if let Some(kind) = guard.fault() {
        fault::fault(
            sched,
            modules,
            module_idx,
            kind,
            active_count,
            FaultSite::Step,
        );
    }
    burst
}

/// A step over this (µs) logs `MON_HEAVY_STEP`; quiet on the fast path.
const MOD_STEP_HEAVY_US: u64 = 50;

/// Burst re-steps per module per step: each one bounded, so a compute-heavy
/// module does several chunks a tick and stays cooperative.
const MAX_BURST_STEPS: usize = 16384;

/// Check the stack fence after a module call. A broken fence means the
/// module and the kernel under it went deeper than the composer admitted:
/// a protection fault on the module that was running, reported once.
fn note_stack_fence(module_idx: usize) {
    if !crate::kernel::sys::hal::stack_fence_intact() {
        crate::error!("[stack] module {module_idx} ran past its admitted stack");
        crate::kernel::sys::hal::stack_fence_arm(0);
        step_guard::record_mpu_fault(module_idx);
    }
}

/// Mark `module_idx` Ready, once, and latch every module the readiness gate
/// held on it.
fn mark_ready(sched: &mut SchedulerState, modules: &[ModuleSlot], module_idx: usize) {
    if sched.ready[module_idx] {
        return;
    }
    sched.ready[module_idx] = true;
    crate::info!("{}: ready", modules[module_idx].type_name());
    for m in 0..sched.active_module_count {
        if !sched.finished[m]
            && (sched.upstream_mask[m].test(module_idx) || sched.resume_wait[m].test(module_idx))
            && crate::kernel::ipc::event::latch_module_wake(m)
        {
            crate::kernel::power::wake_for(m);
        }
    }
}
