//! Data-cache maintenance by virtual address.

use crate::kernel::module::metal_device::Maint;

/// Run one maintenance instruction over every line of `[addr, addr+size)`.
pub fn maintain(addr: u64, size: u32, m: Maint) {
    // Step by the smallest data-cache line the core reports, so no line of
    // the range is skipped.
    let ctr: u64;
    // SAFETY: reads an ID register.
    unsafe { core::arch::asm!("mrs {}, ctr_el0", out(reg) ctr, options(nomem, nostack)) };
    let step = 4u64 << ((ctr >> 16) & 0xF);
    let mut line = addr & !(step - 1);
    let end = addr + u64::from(size);
    while line < end {
        // SAFETY: the range lies inside one DMA allocation, which is mapped;
        // maintenance by VA neither reads nor writes it.
        unsafe {
            match m {
                Maint::CleanInvalidate => {
                    core::arch::asm!("dc civac, {}", in(reg) line, options(nostack))
                }
                Maint::Clean => core::arch::asm!("dc cvac, {}", in(reg) line, options(nostack)),
                Maint::Invalidate => {
                    core::arch::asm!("dc ivac, {}", in(reg) line, options(nostack))
                }
            }
        }
        line += step;
    }
    // SAFETY: a barrier; completes the maintenance above.
    unsafe { core::arch::asm!("dsb sy", options(nostack)) };
}

/// Write `len` bytes at `p` out of the data cache to memory: a reset
/// discards the cache, and with it a record still held there.
///
/// # Safety
/// `p..p + len` is mapped.
pub unsafe fn clean_to_poc(p: *const u8, len: usize) {
    let ctr: u64;
    // SAFETY: CTR_EL0 is readable at EL1 and has no side effects.
    unsafe { core::arch::asm!("mrs {}, ctr_el0", out(reg) ctr, options(nomem, nostack)) };
    // DminLine: log2 of the smallest data cache line, in words.
    let line = 4usize << ((ctr >> 16) & 0xF);
    let mut at = (p as usize) & !(line - 1);
    let end = p as usize + len;
    while at < end {
        // SAFETY: a clean by address of a mapped line (the caller's
        // contract); it writes nothing the program can observe.
        unsafe { core::arch::asm!("dc cvac, {}", in(reg) at, options(nostack)) };
        at += line;
    }
    // SAFETY: a barrier, ordering the cleans before what follows.
    unsafe { core::arch::asm!("dsb sy", options(nostack)) };
}
