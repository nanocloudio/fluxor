//! The barrier between a CPU-side write to a DMA buffer and the register
//! write that arms the controller.

/// Full barrier before any MMIO that hands a descriptor or queue index to a
/// device: `dsb sy` on AArch64 covers the system shareability domain that
/// `dmb ish` does not (a PCIe device sits outside the inner shareable);
/// Cortex-M's system bus is strongly ordered, so a compiler fence keeps the
/// writes in program order.
#[inline(always)]
pub fn dma_kick() {
    // SAFETY: DSB is an ordering barrier with no register or memory effect.
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("dsb sy", options(nostack, preserves_flags));
    }
    #[cfg(not(target_arch = "aarch64"))]
    crate::arch::atomic::compiler_fence(crate::arch::atomic::Ordering::SeqCst);
}
