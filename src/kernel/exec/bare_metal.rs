//! Common bare-metal graph lifecycle — the steps every bare-metal platform
//! must perform identically, extracted so that "identically" is enforced by
//! there being one copy rather than asserted in a comment.
//!
//! Two steps live here, both of which every bare-metal platform must do the
//! same way:
//!
//! - owner-plan application, before any provider handle is opened;
//! - bounded pending-module completion, under one budget
//!   (`graph_build::GraphWalk` counts polls against it).
//!
//! The rest of the boot sequence is each platform's, calling these shared
//! functions where the steps are the same.

use crate::kernel::workload::owner_plan;

/// Apply the staged owner plan, or re-apply the retained one.
///
/// **Ordering is the whole point.** `prepare_graph` resets every module to
/// the node owner, and `module_new` records provider handles under the
/// module's owner *at open time*. So ownership must be live before the
/// instantiation loop runs, or those handles are permanently node-owned
/// and silently bypass owner isolation. On a rebuild this also re-applies
/// the retained plan, so an ordinary rebuild cannot drop isolation.
///
/// Fails closed: a staged-but-invalid plan must reject the graph rather than
/// run it unowned. A caller that cannot panic should still refuse to
/// activate — running a graph with isolation disabled is the one outcome
/// this function exists to prevent.
///
/// With no plan ever staged, this is `Ok(0)` and costs nothing, which is why
/// a platform with no owner-plan path of its own should still call it: it
/// gains the step for free and cannot later acquire plans without it.
pub fn apply_owner_plan() -> Result<usize, owner_plan::PlanError> {
    owner_plan::apply_staged()
}

/// Poll budget for a module whose instantiation returned `Pending`.
///
/// One budget for every bare-metal platform. A module that never completes
/// must fail visibly rather than wedge boot: an unbounded poll loop hangs
/// the graph with no diagnostic at all, and a budget that differs per
/// platform gives the same situation two outcomes.
///
/// # The error policy
///
/// A module that does not instantiate within the budget refuses the whole
/// graph (`scheduler::instantiate_graph`, the one instantiation path): a
/// graph with a module's ports unwired is not a degraded version of the
/// graph asked for but a different one, failing far from the cause.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingBudget {
    /// Polls before the module is declared timed out.
    pub max_polls: u32,
}

impl PendingBudget {
    /// The shared default: 100 polls.
    ///
    /// The wait *between* polls is the platform's — RP sleeps a
    /// millisecond, BCM spins — so this is a poll count and not a duration.
    pub const DEFAULT: Self = Self { max_polls: 100 };

    /// Whether a poll count has exhausted the budget.
    #[inline]
    pub fn exhausted(&self, polls: u32) -> bool {
        polls >= self.max_polls
    }
}

impl Default for PendingBudget {
    fn default() -> Self {
        Self::DEFAULT
    }
}

use crate::atomic::{AtomicU32, Ordering};

/// What ended a [`check_and_wait`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Waited {
    /// The rung word was set.
    pub rung: bool,
    /// The wake time had come.
    pub deadline: bool,
    /// It waited at least once: false when the word or the wake time was
    /// already there at the first look.
    pub waited: bool,
}

/// Wait until `rung` is set or the clock reaches `wake_at`, whichever comes
/// first; both when they coincide, so neither is swallowed by the other.
///
/// Each turn looks at `rung` and the clock with `mask` in force and waits
/// with it still in force, then lifts it (`unmask` with what `mask`
/// returned). That is what makes the look and the wait one step on each
/// machine:
///
/// - **A wait for an event** masks nothing: a ring (an event sent to the
///   core) or an interrupt that lands after the look leaves the event
///   register set, so the wait returns at once.
/// - **A wait for an interrupt** masks interrupts across the look and
///   waits with them masked; a pending interrupt ends the wait even so, and
///   is taken when the mask lifts.
///
/// `wait` may return for anything at all, and is expected to: the loop looks
/// again rather than trusting the return. `now`, `mask`, `unmask` and `wait`
/// are injected so the orderings this exists for are driven
/// deterministically from a host test.
pub fn check_and_wait(
    rung: &AtomicU32,
    wake_at: Option<u64>,
    mut now: impl FnMut() -> u64,
    mut mask: impl FnMut() -> u32,
    mut unmask: impl FnMut(u32),
    mut wait: impl FnMut(),
) -> Waited {
    let mut waited = false;
    loop {
        let saved = mask();
        let rang = rung.load(Ordering::SeqCst) != 0;
        let due = wake_at.is_some_and(|at| now() >= at);
        if rang || due {
            unmask(saved);
            return Waited {
                rung: rang,
                deadline: due,
                waited,
            };
        }
        wait();
        waited = true;
        unmask(saved);
    }
}
