//! Scheduler responsibility module (real module boundary; parent statics and
//! helpers reach us via `super`).
use super::*;

// ============================================================================
// Live Reconfigure — Kernel Primitives
// ============================================================================
//
// Raw primitives exposed to the `modules/reconfigure` PIC module via the
// `dev_system` reconfigure opcodes (`reconfigure::SET_PHASE`–`reconfigure::MODULE_DONE`).

/// Return the current reconfigure phase.
pub fn reconfigure_phase() -> ReconfigurePhase {
    // SAFETY: scheduler-thread read.
    unsafe { SCHED.reconfigure_phase }
}

/// Diagnostic accessor: `true` while `prepare_graph` is mid-build or
/// has bailed mid-build. Exposed so tests and platform diagnostics can
/// confirm the transaction-marker contract. When `true`, the
/// scheduler step paths short-circuit to `StepResult::Done` (or no-op
/// for event wakes) — the graph is not safe to step.
pub fn prepare_in_progress() -> bool {
    // SAFETY: scheduler-thread read of the transaction marker.
    unsafe { SCHED.prepare_in_progress }
}

/// Hold the graph idle after a rebuild that prepared it but could not finish
/// (its bridges or its modules): every step path treats it as `Done`, as for a
/// preparation that failed, until the next `prepare_graph` succeeds.
pub fn hold_idle() {
    // SAFETY: scheduler-thread mutation, with every other domain parked.
    unsafe {
        SCHED.prepare_in_progress = true;
    }
}

/// The module that entered `Draining` (the drain's orchestrator), woken
/// whenever a module finishes while the drain lasts; `NO_MODULE` outside a
/// drain or when the kernel entered it.
static DRAIN_ORCHESTRATOR: crate::atomic::AtomicU16 = crate::atomic::AtomicU16::new(NO_MODULE);

/// Set the current reconfigure phase.
///
/// Capturing the entry tick for `Draining` arms the kernel-side
/// drain-timeout ceiling. Transitioning *out* of `Draining` clears
/// the marker so a later `Draining` starts its ceiling afresh. The module
/// entering `Draining` is its orchestrator: each module that finishes
/// during the drain wakes it ([`note_module_finished`]).
pub fn set_reconfigure_phase(phase: ReconfigurePhase) {
    use crate::atomic::Ordering;
    // SAFETY: reconfigure orchestrator runs on the scheduler thread.
    unsafe {
        let was_draining = SCHED.reconfigure_phase == ReconfigurePhase::Draining;
        SCHED.reconfigure_phase = phase;
        match phase {
            ReconfigurePhase::Draining => {
                if !was_draining {
                    SCHED.drain_started_ms = crate::kernel::sys::hal::now_millis();
                }
                let caller = current_module_index();
                let orchestrator = if caller < module_slots() {
                    caller as ModuleId
                } else {
                    NO_MODULE
                };
                DRAIN_ORCHESTRATOR.store(orchestrator, Ordering::Release);
            }
            _ => {
                SCHED.drain_started_ms = u64::MAX;
                DRAIN_ORCHESTRATOR.store(NO_MODULE, Ordering::Release);
            }
        }
    }
}

/// Module `module_idx` has finished: while a drain lasts, its orchestrator
/// is woken to read the round again.
pub(crate) fn note_module_finished(module_idx: usize) {
    use crate::atomic::Ordering;
    let orchestrator = DRAIN_ORCHESTRATOR.load(Ordering::Acquire);
    if orchestrator == NO_MODULE || usize::from(orchestrator) == module_idx {
        return;
    }
    if crate::kernel::ipc::event::latch_module_wake(usize::from(orchestrator)) {
        crate::kernel::power::wake_for(usize::from(orchestrator));
    }
}

/// Return the number of active modules in the current graph.
pub fn active_module_count() -> usize {
    // SAFETY: scheduler-thread read.
    unsafe { SCHED.active_module_count }
}

/// Invoke `module_drain()` on module N. Returns the module's return code,
/// `INVALID` for an index past the slots, or `UNKNOWN_OP` if the module is not
/// drain-capable.
pub fn call_module_drain(module_idx: usize) -> i32 {
    if module_idx >= module_slots() {
        return crate::kernel::sys::answer::INVALID;
    }
    // SAFETY: scheduler-thread read.
    let sched = unsafe {
        let p = &raw const SCHED;
        &*p
    };
    if let ModuleSlot::Dynamic(ref m) = sched.modules[module_idx] {
        // A drain asked from a module's own syscall runs inside that
        // module's step: its context is what comes back afterwards.
        // SAFETY: `m` is the dynamic-module slot's owned handle; `call_drain`
        // is its ABI surface invoked from a safe scheduler context.
        let rc = with_module_context(module_idx, || unsafe { m.call_drain() });
        // A drain is a wake: the module's next step starts on it.
        crate::kernel::ipc::event::wake_next_pass(module_idx);
        rc
    } else {
        crate::kernel::sys::answer::UNKNOWN_OP
    }
}

/// Ask every drain-capable module to drain because the graph is stopping:
/// `module_drain` once each, in reverse execution order so a consumer
/// hears before its producers. A module that answers 0 has work in flight
/// — staged writes to commit, a lease to release — and returns `Done` from
/// a later step once it has finished it; its slot is set in `waiting`.
/// Any other answer (1: nothing to finish, negative: cannot drain) is not
/// waited for. The graph keeps stepping throughout: a draining module
/// finishes its work through the modules around it.
///
/// Returns how many modules were asked.
pub fn begin_stop_drain(waiting: &mut ModuleMask) -> usize {
    // SAFETY: scheduler-thread read.
    let sched = unsafe {
        let p = &raw const SCHED;
        &*p
    };
    let mut asked = ModuleMask::EMPTY;
    let mut ask = |i: usize, waiting: &mut ModuleMask| {
        if asked.test(i) || sched.finished[i] {
            return;
        }
        if let ModuleSlot::Dynamic(ref m) = sched.modules[i] {
            if !m.has_drain() {
                return;
            }
            asked.set(i);
            // SAFETY: `m` is a live dynamic-module slot on the scheduler
            // thread; `call_drain` is its ABI surface.
            let rc = with_module_context(i, || unsafe { m.call_drain() });
            // A drain is a wake, as in `call_module_drain`: a module with
            // work in flight finishes it from its next step.
            crate::kernel::ipc::event::wake_next_pass(i);
            if rc == 0 {
                waiting.set(i);
            }
        }
    };
    // Each domain's order from its tail, then its pre-pass modules, which
    // feed it.
    for d in 0..MAX_DOMAINS {
        for pos in (0..sched.domains[d].module_count as usize).rev() {
            ask(usize::from(sched.domain_exec_order[d][pos]), waiting);
        }
        for pos in (0..sched.domains[d].pre_pass_count as usize).rev() {
            ask(usize::from(sched.domains[d].pre_pass_order[pos]), waiting);
        }
    }
    asked.count_ones() as usize
}

/// Whether every module [`begin_stop_drain`] is waiting for has finished,
/// whether by returning `Done` or by faulting out.
pub fn stop_drain_settled(waiting: &ModuleMask) -> bool {
    // SAFETY: scheduler-thread read.
    let sched = unsafe {
        let p = &raw const SCHED;
        &*p
    };
    waiting
        .iter_set()
        .all(|i| sched.finished[i] || matches!(sched.modules[i], ModuleSlot::Empty))
}

/// Mark a module as finished so the scheduler skips it in future ticks.
pub fn mark_module_finished(module_idx: usize) {
    if module_idx < module_slots() {
        // SAFETY: scheduler-thread mutation; module_idx bounded.
        unsafe {
            let p = &raw mut SCHED;
            (&mut (*p).finished)[module_idx] = true;
        }
    }
}

/// Raise a fault against module `idx` with the given `fault_kind`
/// (see `step_guard::fault_type`). Updates the module's fault
/// bookkeeping, **marks the module Faulted (or leaves it alone if
/// already Faulted/Terminated)**, and pushes a record to the global
/// fault ring so subscribers (monitor CLI, metrics sinks) observe it
/// uniformly with step-guard / MPU faults.
///
/// Used by non-step-context faulting paths — currently `heap_alloc`
/// when the module's `fault_on_alloc_failure` flag is set. The
/// caller's `m.step()` frame is typically still on the stack at
/// invocation, which means we **must not** finalize / release
/// handles inline (that would tear down the module while its step
/// body is still mid-execution). Instead, we just flip the
/// fault-state machine and let the *next* `step_one_module` tick run
/// the declared `FaultPolicy` through its normal recovery path:
///
///   * `FaultPolicy::Restart` + `can_restart()` → backoff arms, restart
///     fires at the next eligible tick.
///   * Otherwise → next `step_one_module` observes `Faulted` +
///     `!can_restart()` and routes through the `Terminated` branch,
///     which calls `finalize_module` from a safe context.
///
/// This matches the contract documented at the heap-side caller
/// (`heap.alloc_failure_policy = "fault"` → "policy runs next tick").
pub fn raise_module_fault(module_idx: usize, fault_kind: u8) {
    if module_idx >= module_slots() {
        return;
    }
    // SAFETY: heap-side caller runs on the scheduler thread (per the
    // contract documented above: "policy runs next tick"); only the fault
    // state machine moves here, finalisation happens later.
    let sched = unsafe { &mut *core::ptr::addr_of_mut!(SCHED) };
    super::fault::raise(sched, module_idx, fault_kind);
}

/// Module capability flag bitmask:
///   bit 0: drain_capable (module exports module_drain)
///   bit 1: deferred_ready
///   bit 2: mailbox_safe
///   bit 3: in_place_writer
pub fn module_info_flags(module_idx: usize) -> u32 {
    if module_idx >= module_slots() {
        return 0;
    }
    // SAFETY: scheduler-thread read.
    let sched = unsafe {
        let p = &raw const SCHED;
        &*p
    };
    let mut flags: u32 = 0;
    if let ModuleSlot::Dynamic(ref m) = sched.modules[module_idx] {
        if m.has_drain() {
            flags |= 0x01;
        }
    }
    if sched.deferred_ready[module_idx] {
        flags |= 0x02;
    }
    if sched.mailbox_safe[module_idx] {
        flags |= 0x04;
    }
    if sched.in_place_writer[module_idx] {
        flags |= 0x08;
    }
    flags
}

/// Upstream-module bitmask for module N.
pub fn module_upstream_words(module_idx: usize, out: &mut [u64]) -> usize {
    if module_idx >= module_slots() {
        return 0;
    }
    let words = crate::kernel::workload::bitmask::MODULE_MASK_WORDS;
    // SAFETY: scheduler-thread read; module_idx bounded.
    let mask = unsafe { &SCHED.upstream_mask[module_idx] };
    for (i, w) in out.iter_mut().take(words).enumerate() {
        *w = mask.word(i);
    }
    words
}

/// Whether every producer that can still feed `module_idx` — over any edge,
/// including a feedback-cycle back-edge — has finished. A sink (`cli_out`) uses
/// this instead of the forward-only `upstream_mask`: with the forward mask a sink
/// placed downstream of the `tcp_client`/net provider cycle sees an EMPTY upstream
/// set (its only feeder arrives via a back-edge) and would declare itself done
/// before the async reply is produced. `true` when no live producer remains
/// (also `true` for a genuine source with no predecessors at all).
pub fn module_completion_predecessors_finished(module_idx: usize) -> bool {
    if module_idx >= module_slots() {
        return true;
    }
    // SAFETY: scheduler-thread read; module_idx bounded.
    let mask = unsafe { &SCHED.completion_mask[module_idx] };
    for producer in mask.iter_set() {
        if !module_is_finished(producer) {
            return false;
        }
    }
    true
}
