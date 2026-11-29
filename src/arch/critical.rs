//! The Cortex-M critical section: this core's interrupts masked and, where a
//! second core runs domains, the lock between the cores held.
//!
//! A section masks the local core's interrupts and then takes one lock
//! between the cores ([`super::core_lock`]), so a section on one core excludes
//! both that core's handlers and the other core. Restoring the previous mask
//! rather than unconditionally enabling is what makes it safe to nest: an
//! inner section inside an outer one leaves the mask set on the way out, and
//! takes the lock no second time: the outermost section holds it.
//!
//! The lock word is a static, in main SRAM, where the two cores' exclusive
//! accesses are arbitrated. A build with one core (no `smp`) masks only.

use super::atomic::{compiler_fence, Ordering};

// The lock between the cores is itself compare-and-swap, which a core
// without exclusive accesses would reach through this section.
#[cfg(all(feature = "smp", not(target_has_atomic = "32")))]
compile_error!("a Cortex-M core without exclusive accesses runs one core");

/// The lock every critical section on either core holds.
#[cfg(feature = "smp")]
static LOCK: super::core_lock::CoreLock = super::core_lock::CoreLock::new();

/// Run `f` with this core's interrupts masked and the other core kept out.
#[inline]
pub fn with<R>(f: impl FnOnce() -> R) -> R {
    let was_masked = super::cortex_m::interrupts_masked();
    // SAFETY: the mask is restored below to exactly the state found here.
    unsafe { super::cortex_m::disable_interrupts() };
    // The mask instructions touch no memory, so nothing else orders the
    // section's accesses after the mask and before the unmask.
    compiler_fence(Ordering::SeqCst);
    #[cfg(all(feature = "smp", not(feature = "rp")))]
    let took = LOCK.acquire(crate::platform::chip::core_id() as u32);
    #[cfg(all(feature = "smp", feature = "rp"))]
    let took = {
        let core = crate::platform::chip::core_id();
        LOCK.try_acquire(core as u32)
            .unwrap_or_else(|holder| contended(core, holder))
    };
    let r = f();
    #[cfg(feature = "smp")]
    if took {
        LOCK.release();
    }
    compiler_fence(Ordering::SeqCst);
    if !was_masked {
        // SAFETY: interrupts were enabled when this section was entered, so
        // re-enabling them is exactly the caller's prior state.
        unsafe { super::cortex_m::enable_interrupts() };
    }
    r
}

/// Wait for the lock the other core holds, with the wait in this core's
/// trail: a core that never comes back from it names the other core as the
/// one holding the lock, and the point it spun from. In RAM, as a section may
/// be entered with execute-in-place detached.
#[cfg(all(feature = "smp", feature = "rp"))]
#[inline(never)]
#[link_section = ".data.ram_func.fluxor_critical_contended"]
fn contended(core: usize, holder: u32) -> bool {
    crate::platform::rp::trail::lock_spin(core, holder);
    let took = LOCK.acquire(core as u32);
    crate::platform::rp::trail::lock_taken(core);
    took
}

/// Critical sections entered at the outermost level since boot, on either
/// core: the times the lock between the cores was taken.
#[cfg(feature = "smp")]
pub fn outermost_sections() -> u32 {
    LOCK.taken()
}

/// Give up the lock between the cores on behalf of `core`, which has stopped
/// for good (it faulted, or the other core reset it) and may have stopped
/// inside a section. What that section was updating is left as it was; the
/// caller is on its way to a report or a reset and needs the other core's
/// sections to end.
#[cfg(feature = "smp")]
pub fn abandon(core: u32) {
    LOCK.abandon(core);
}
