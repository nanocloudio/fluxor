//! The power table of an AArch64 machine without a host under it: every
//! core waits in WFI with interrupts masked across its last look at its rung
//! word, so a pending interrupt (its wake alarm, a device line, a ring's
//! SGI) ends the wait even while masked, and is taken when the mask lifts.
//! A ring is an event (which ends a core's wait for an event: a park, a
//! posted call) and an SGI to the core (which ends WFI).

use crate::arch::atomic::{AtomicU32, Ordering};
use crate::kernel::power::{Entry, Woke};

use super::{exception, gic, timer};

/// Wait on the calling core (`core`) for a ring, a wake source or
/// `entry.wake_at`. One state: WFI. The wake alarm is the core's generic
/// timer, armed for the wake time; the timer handler's next re-arm uses the
/// same span, so a pass that runs past it is interrupted once more at most.
pub fn enter(core: usize, entry: &Entry, rung: &AtomicU32) -> Woke {
    let slot = core.min(exception::MAX_CORES - 1);
    if let Some(at) = entry.wake_at {
        let now = crate::kernel::sys::hal::now_micros();
        let span = u32::try_from(at.saturating_sub(now)).unwrap_or(u32::MAX);
        let ticks = timer::us_to_ticks(span).max(1);
        exception::NEXT_DEADLINE_TICKS[slot].store(ticks, Ordering::Relaxed);
        let cval = timer::read_timer_count_64().wrapping_add(u64::from(ticks));
        // SAFETY: this core's own timer, from its own loop; the handler
        // re-arms it the same way on its next fire.
        unsafe { timer::timer_set_cval(cval) };
        exception::LAST_DEADLINE_CVAL[slot].store(cval, Ordering::Relaxed);
    }
    let waited = crate::kernel::exec::bare_metal::check_and_wait(
        rung,
        entry.wake_at,
        crate::kernel::sys::hal::now_micros,
        mask_irq,
        restore_irq,
        super::cpu::wait_for_interrupt,
    );
    if waited.rung {
        Woke::Rung
    } else {
        Woke::Deadline
    }
}

/// End core `core`'s wait: an event for a core waiting for one, and the wake
/// SGI for a core in WFI.
pub fn ring(core: usize) {
    super::cpu::signal_cores();
    if core == 0 || super::smp::online(core) {
        // SAFETY: one write to the configured GIC; the core is up, and set up
        // its own GIC interface before its first wait.
        unsafe { gic::send_sgi(core as u32, gic::WAKE_SGI) };
    }
}

/// Mask IRQs on this core; the DAIF it had.
fn mask_irq() -> u32 {
    let daif: u64;
    // SAFETY: reads and sets the interrupt mask; no memory effects.
    unsafe {
        core::arch::asm!("mrs {0}, daif", "msr daifset, #2", out(reg) daif, options(nomem, nostack, preserves_flags));
    }
    daif as u32
}

/// Put back the DAIF [`mask_irq`] read.
fn restore_irq(daif: u32) {
    // SAFETY: writes the interrupt mask; a pending interrupt is taken here.
    unsafe {
        core::arch::asm!("msr daif, {0:x}", in(reg) u64::from(daif), options(nomem, nostack, preserves_flags));
    }
}
