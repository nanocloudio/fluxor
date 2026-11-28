//! The interrupt half of the barrier after every call into module code.
//!
//! Module code is entered with interrupts enabled: the step loop runs
//! unmasked, because the alarms it arms (the step guard, the scheduler tick)
//! must fire. A module that returns with interrupts masked would leave every
//! one of those alarms stalled, so the barrier unmasks what it finds masked
//! and leaves an unmasked core alone.
//!
//! Always compiled and generic over the mask, so a host test drives the
//! decision the Cortex-M kernels run.

/// An interrupt mask the barrier reads and clears.
pub trait InterruptMask {
    /// Whether interrupts are masked now.
    fn masked(&self) -> bool;
    /// Unmask interrupts.
    fn unmask(&self);
}

/// Unmask interrupts a module call returned with masked. Returns whether it
/// had to.
#[inline(always)]
pub fn unmask_after_module_call(mask: &impl InterruptMask) -> bool {
    if mask.masked() {
        mask.unmask();
        true
    } else {
        false
    }
}
