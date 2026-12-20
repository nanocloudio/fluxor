//! The RP power table: each core waits for an event (`WFE`) with its own
//! alarm armed at the wake time; a ring is `SEV`, which the RP delivers to
//! both cores.
//!
//! The ladder's chip states (sleep, dormant, power-down) need every core
//! quiet, which the kernel does not select yet: `enter` is asked for the
//! core's own state alone.

use crate::atomic::AtomicU32;
use crate::kernel::exec::bare_metal::check_and_wait;
use crate::kernel::power::{Entry, Woke};

/// Arm `core`'s wake alarm at kernel time `at`.
fn arm(core: usize, at: u64) {
    #[cfg(feature = "smp")]
    if core == 1 {
        super::core1::arm_wake(at);
        return;
    }
    let _ = core;
    super::timer::arm_scheduler_alarm(at);
}

/// Disarm `core`'s wake alarm.
fn disarm(core: usize) {
    #[cfg(feature = "smp")]
    if core == 1 {
        super::core1::disarm_wake();
        return;
    }
    let _ = core;
    super::timer::disarm_scheduler_alarm();
}

/// `hal::Power::enter`: wait for an event until `rung` is set or the wake
/// time comes. The event register keeps a ring or an interrupt that lands
/// after the last look, so the `WFE` after it returns at once.
pub(super) fn enter(core: usize, entry: &Entry, rung: &AtomicU32) -> Woke {
    if let Some(at) = entry.wake_at {
        arm(core, at);
    }
    let waited = check_and_wait(
        rung,
        entry.wake_at,
        super::timer::now_us,
        || 0,
        |_| {},
        crate::arch::cortex_m::wfe,
    );
    if entry.wake_at.is_some() {
        disarm(core);
    }
    if waited.rung {
        Woke::Rung
    } else {
        Woke::Deadline
    }
}

/// `hal::Power::ring`: `SEV`, after this core's stores are visible.
pub(super) fn ring(_core: usize) {
    crate::arch::cortex_m::dmb();
    crate::arch::cortex_m::sev();
}
