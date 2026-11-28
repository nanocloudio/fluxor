//! The boot-time memory map of a bcm2712 board, described to the
//! architecture's identity-map builder (`crate::arch::aarch64::boot_mmu`),
//! which owns the tables, the descriptors and the switch.
//!
//! Distinct from `crate::arch::aarch64::isolation`, which programmes
//! per-module page tables for EL0 hardware isolation at runtime.

use crate::arch::aarch64::boot_mmu::{self, Kind};

extern "C" {
    /// The image's first byte (`_start` is placed first, at RAM_ORIGIN).
    static _start: u8;
    /// The end of the RAM the image, its BSS and the boot stack occupy.
    static __end_block_addr: u8;
    /// The packed-payload header `_start` relocates from (magic, _, dest,
    /// size as u32s).
    static __package_header_start: u32;
}

/// The packed-payload header's magic, as `_start` checks it.
const PACKAGE_MAGIC: u32 = 0x4B50_5846;

/// Turn the MMU on. Everything since entry ran with the MMU off, so the
/// image's data, BSS (the page tables), the stack — all of
/// `_start..__end_block_addr` — and the payload `_start` relocated were
/// written straight to memory; `boot_mmu::enable` invalidates those
/// ranges before caching starts.
///
/// # Safety
/// As [`boot_mmu::enable`].
pub unsafe fn enable() {
    let image = (
        &raw const _start as usize,
        &raw const __end_block_addr as usize,
    );
    let hdr = &raw const __package_header_start;
    let payload = if core::ptr::read_volatile(hdr) == PACKAGE_MAGIC {
        let dest = core::ptr::read_volatile(hdr.add(2)) as usize;
        let size = core::ptr::read_volatile(hdr.add(3)) as usize;
        (dest, dest + size)
    } else {
        (0, 0)
    };
    boot_mmu::enable(&[image, payload]);
}

/// The Pi 5's map, built from the device tree (`crate::platform::bcm2712::memmap`,
/// read before this runs; the fixed map below when it cannot be read).
///
///   0x0000_0000 .. 0x3FFF_FFFF     the first gigabyte in 2 MB blocks: DRAM
///                                  where `/memory` says so (the firmware
///                                  keeps 0x3FC0_0000..0x4000_0000, which the
///                                  tree leaves out, so those blocks are
///                                  Device), Device elsewhere
///   0x4000_0000 .. 0x3_FFFF_FFFF   DRAM, a gigabyte at a time, where
///                                  `/memory` states any (a 2 GB board's
///                                  second gigabyte; 4, 8 and 16 GB boards'
///                                  more), Device elsewhere
///   0x10_0000_0000 .. 0x10_7FFF_FFFF  SoC peripheral aperture (GIC-400, …)
///   0x18_0000_0000 .. 0x1B_FFFF_FFFF  PCIe1 (external connector) outbound windows
///   0x1C_0000_0000 .. 0x1C_FFFF_FFFF  RP1 BAR, where the firmware leaves PCIe2's
///                                     outbound window (RP1's UART, Ethernet, …)
///
/// The fixed map (no readable tree) is the first gigabyte whole, gigabytes
/// 1..5 DRAM and 5..16 Device. Both BSS-backed DMA arenas lie in the image's
/// RAM in the first gigabyte (below `RAM_CEILING`), the only gigabyte mapped
/// in 2 MB blocks, so their blocks can be mapped Normal Non-cacheable.
///
/// # Safety
/// Called once, early in boot, with the MMU off, after
/// `crate::platform::bcm2712::memmap::build`.
pub unsafe fn init_page_tables() {
    use crate::platform::bcm2712::memmap;
    boot_mmu::split_first_gb(Kind::Dram);
    // A block of the first gigabyte the tree states no memory in is Device:
    // the firmware's reservation at its top is not memory the kernel may
    // cache.
    for idx in 0..512 {
        if !memmap::dram_2mb(idx) {
            boot_mmu::map_2mb(idx, Kind::Device);
        }
    }
    // Each BSS DMA arena's enclosing 2 MB blocks become Normal
    // Non-Cacheable: hardware DMA and CPU see coherent memory by
    // construction, with no DC CVAC / IVAC on the fast path.
    let dma_addr = crate::platform::bcm2712::nic_ring::dma_arena_base();
    if dma_addr != 0 && dma_addr < 0x4000_0000 {
        boot_mmu::map_2mb(dma_addr >> 21, Kind::Dma);
    }
    // The PCIe1 arena's size is a tunable in net.rs and may span more than
    // one block, so flip EVERY block it covers — one left cacheable would
    // silently corrupt DMA.
    let pcie1_dma = crate::platform::bcm2712::nic_ring::pcie1_dma_arena_base();
    let pcie1_size = crate::platform::bcm2712::nic_ring::pcie1_dma_arena_size();
    if pcie1_dma != 0 && pcie1_dma < 0x4000_0000 {
        let first = pcie1_dma >> 21;
        let last = (pcie1_dma + pcie1_size - 1) >> 21;
        let mut idx = first;
        while idx <= last && idx < 512 {
            boot_mmu::map_2mb(idx, Kind::Dma);
            idx += 1;
        }
    }
    boot_mmu::unmap_stack_guards(&super::entry::kernel_stack_guards());

    // DRAM: the tree's gigabytes up to 16 GB, the largest Pi 5's
    // (`memmap::DRAM_TOP`). A smaller board's missing ones stay unmapped:
    // nothing answers there, so a stray access is a precise translation
    // fault at the faulting instruction, not an asynchronous external abort
    // reported later and elsewhere.
    for gb in 1..16 {
        if memmap::dram_gb(gb) {
            boot_mmu::map_gb(gb, Kind::Dram);
        }
    }
    for &(first, end) in DEVICE_APERTURE_GBS.iter() {
        for gb in first..end {
            boot_mmu::map_gb(gb, Kind::Device);
        }
    }
}

// The device apertures, as `[first, end)` gigabytes: where the boot tables
// map registers, and the only addresses the raw MMIO opcodes reach
// ([`device_gigabyte`]). A gigabyte mapped Device only because it holds
// no memory is not one: nothing answers there, and an access is an
// asynchronous external abort.
//
// The board's `[kernel.mmio] device_aperture_gbs`; on the Pi 5:
//
// - the SoC aperture at 0x10_0000_0000 (2 GB): GIC, UARTs, the PCIe root
//   complexes, the IOMMUs;
// - the PCIe1 outbound windows at 0x18_0000_0000..0x1B_FFFF_FFFF (16 GB,
//   the `ranges` of the devicetree's pcie@1000110000);
// - the RP1 BAR at 0x1C_0000_0000 (4 GB), where the firmware leaves
//   PCIe2's outbound window.
use crate::platform::chip::board::DEVICE_APERTURE_GBS;

/// The base of the `n`th gigabyte of the board's device apertures, in
/// address order — never DRAM, never firmware memory, never a hole with
/// nothing behind it. `None` past the last.
pub fn device_gigabyte(n: u8) -> Option<u64> {
    crate::kernel::module::metal_device::aperture_gigabyte(DEVICE_APERTURE_GBS, n)
}
