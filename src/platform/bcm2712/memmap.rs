//! The bcm2712 memory map, from the device tree.
//!
//! The firmware describes the board's memory in the DTB it hands the kernel:
//! the `/memory` ranges, the `/reserved-memory` regions and the header's
//! reservation block, the initramfs it loaded, and the buses' DMA windows
//! (`kernel::boot::dtb::memory_facts`). [`build`] reads them before the MMU
//! is on and derives two things:
//!
//! - **what the boot page tables map as DRAM** — the gigabytes (and, in the
//!   Pi 5's first gigabyte, the 2 MB blocks) the tree states any memory in;
//!   a gigabyte or block with no memory behind it is mapped Device, never
//!   Normal, so a speculative fetch cannot reach it;
//! - **the zone**: the largest stretch of stated DRAM at or above
//!   [`ZONE_FLOOR`] (the board's, 1 GB on the Pi 5 — above the boot
//!   image's RAM, which ends below `RAM_CEILING`, linker-asserted) that no
//!   reservation touches: the kernel's one zone (`kernel::mem::zone`). The
//!   kernel's tables are carved from its top, and the plan places the
//!   channel buffer arena and the code region below them and gives the module
//!   state arena the rest (`kernel::mem::arena`). Nothing in it is zeroed
//!   here: each carve is zeroed as it is carved, and the state arena zeroes
//!   what it hands out from a frontier advanced in the domains' slack.
//!
//! A tree that cannot be read (no blob, a malformed one, more ranges than the
//! reader keeps) leaves the kernel on the board's fixed map — the zone a 2 GB
//! Pi 5 is known to have — and says so. A readable tree whose
//! memory leaves no zone gives the kernel none: every table carve is then
//! refused, and the boot fails naming the pool, never placing a table in
//! memory the tree did not offer.
//!
//! `.bss`, the stack and the payload window stay below `RAM_CEILING`
//! (`linker/memory-bcm2712.x`), which the zone's floor is never below.
//!
//! The Pi 5's fourth gigabyte, 0xC000_0000..0x1_0000_0000, is DRAM like any
//! other on a 4 GB or larger board, and the zone may hold it. The BCM2712
//! has no peripheral window there: its SoC peripherals sit at
//! 0x10_0000_0000 (the soc node's `ranges = <0x0 0x10 0x0 0x80000000>`),
//! its PCIe controllers PCIe1 and PCIe2 at 0x10_0011_0000 and
//! 0x10_0012_0000, and the firmware's `/memory` states the gigabyte as DRAM
//! (`<0x0 0x4000_0000 0x0 0xC000_0000>`, as the firmware's live tree on a
//! 16 GB Pi 5 reads). The "low peripheral" block at 0xFC00_0000..0xFF80_0000,
//! with a PCIe root complex at 0xFD50_0000, is the BCM2711's (Pi 4); on the
//! BCM2712 those addresses are DRAM, or nothing at all on a 2 GB board,
//! whatever the page tables call them, so nothing may treat them as a device.

use crate::kernel::boot::dtb::{self, MemoryFacts, Range};

// Lowest address the zone may start at, one past the highest address the
// boot tables map as DRAM, and the fixed map's zone and DRAM gigabytes
// (`[first, end)`) used when the tree cannot be read: the board's
// `[kernel.memory]`.
use crate::platform::chip::board::{DRAM_TOP, FIXED_DRAM_GBS, FIXED_ZONE, ZONE_FLOOR};
/// Zone alignment: the carve and arena granule.
const ZONE_ALIGN: u64 = 0x1_0000;

/// Where the map came from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Source {
    /// Not built yet.
    None,
    /// The device tree.
    Dtb,
    /// The fixed map: no blob found.
    FixedNoBlob,
    /// The fixed map: the blob was malformed or overflowed the reader.
    FixedUnreadable,
    /// The fixed map: the tree states no memory.
    FixedNoMemory,
}

struct Map {
    source: Source,
    facts: MemoryFacts,
    blob: u64,
    zone: (u64, u64),
}

static mut MAP: Map = Map {
    source: Source::None,
    facts: MemoryFacts::empty(),
    blob: 0,
    zone: (0, 0),
};

fn map() -> &'static Map {
    // SAFETY: written once by `build`, at boot, before any reader.
    unsafe { &*core::ptr::addr_of!(MAP) }
}

/// The largest stretch of `memory` in `[ZONE_FLOOR, DRAM_TOP)` that no
/// `reserved` range touches, aligned (`dtb::largest_free_span`).
fn find_zone(memory: &[Range], reserved: &[Range]) -> Option<(u64, u64)> {
    dtb::largest_free_span(memory, reserved, ZONE_FLOOR, DRAM_TOP, ZONE_ALIGN)
}

/// Read the device tree at `dtb_phys` (the firmware's x0) and build the map. Runs with the MMU off,
/// before the boot page tables are built from it, so it only reads the blob
/// and writes the map. [`install`] hands the zone over once the MMU is on.
///
/// Before the MMU is on, no lock and no atomic read-modify-write — here, in
/// anything this calls, or anywhere else on the boot core's path to
/// `boot_mmu::enable`. With the MMU off every data access is
/// Device-nGnRnE, and there the Cortex-A76's store-exclusive never
/// succeeds: a lock taken here (the carve allocator's, say) spins for ever
/// before the UART is up, and the board boots dark. QEMU lets those atomics
/// succeed, so only a check of the pi5 image itself catches one:
/// `tools/ci/premmu_atomics.sh`.
///
/// # Safety
/// Once, at boot, on the boot core, before anything allocates. `dtb_phys` is
/// what the firmware handed over.
pub unsafe fn build(dtb_phys: u64) {
    // SAFETY: the firmware's pointer is into mapped DRAM (or null).
    let blob = unsafe { dtb::blob_at(dtb_phys as usize as *const u8) };
    let (source, facts, zone) = match blob.map(dtb::memory_facts) {
        None => (Source::FixedNoBlob, MemoryFacts::empty(), None),
        Some(None) => (Source::FixedUnreadable, MemoryFacts::empty(), None),
        Some(Some(f)) if f.truncated => (Source::FixedUnreadable, f, None),
        Some(Some(f)) if f.memory_count == 0 => (Source::FixedNoMemory, f, None),
        Some(Some(f)) => {
            let z = find_zone(f.memory(), f.reserved());
            (Source::Dtb, f, Some(z.unwrap_or((0, 0))))
        }
    };
    let zone = zone.unwrap_or(FIXED_ZONE);
    // SAFETY: the single boot-time writer.
    unsafe {
        let m = &mut *core::ptr::addr_of_mut!(MAP);
        m.source = source;
        m.facts = facts;
        m.blob = if blob.is_some() { dtb_phys } else { 0 };
        m.zone = zone;
    }
}

/// Give the kernel the zone [`build`] found (`kernel::mem::zone`): its
/// tables are carved from the top, and the first plan places the arenas.
/// The DMA arenas, which their physical placement keeps in `.bss`, get their
/// allocators.
///
/// # Safety
/// Once, at boot, on the boot core, after [`build`] and after the MMU is on,
/// before anything allocates.
pub unsafe fn install() {
    let (lo, hi) = map().zone;
    crate::kernel::mem::zone::install(lo as usize, hi as usize);
    crate::platform::bcm2712::nic_ring::install_dma_arenas();
}

/// Whether the map came from the device tree.
pub fn from_dtb() -> bool {
    map().source == Source::Dtb
}

/// Whether gigabyte `gb` of the physical address space holds DRAM the boot
/// tables map Normal.
pub fn dram_gb(gb: usize) -> bool {
    let m = map();
    if m.source != Source::Dtb {
        return (FIXED_DRAM_GBS.0..FIXED_DRAM_GBS.1).contains(&gb);
    }
    let (lo, hi) = ((gb as u64) << 30, ((gb as u64) + 1) << 30);
    hi <= DRAM_TOP && m.facts.memory().iter().any(|r| r.base < hi && r.end() > lo)
}

/// Whether 2 MB block `idx` of the first gigabyte holds DRAM: any of it
/// stated as memory. Without the tree, every block does (the fixed map).
pub fn dram_2mb(idx: usize) -> bool {
    let m = map();
    if m.source != Source::Dtb {
        return true;
    }
    let (lo, hi) = ((idx as u64) << 21, ((idx as u64) + 1) << 21);
    m.facts.memory().iter().any(|r| r.base < hi && r.end() > lo)
}

/// The zone `(lo, hi)` the tables and the arenas share.
pub fn zone() -> (u64, u64) {
    map().zone
}

/// Total DRAM the map states: the tree's `/memory`, or the fixed map's.
pub fn dram_bytes() -> u64 {
    let m = map();
    if m.source == Source::Dtb {
        m.facts.memory_bytes()
    } else {
        ((FIXED_DRAM_GBS.1 - FIXED_DRAM_GBS.0) as u64) << 30
    }
}

/// Log the map: where it came from, the memory, the reservations, the zone,
/// what the carves took and what the arena holds. Re-emitted on the heap
/// heartbeat, since a one-shot boot line can miss the rig's capture.
pub fn report() {
    let m = map();
    let (permanent, transient, leaked, refused) = crate::kernel::mem::zone::stats();
    crate::info!(
        "[mem] src={:?} dram={:#x} ({} MiB) ranges={} reserved={} zone={:#x}-{:#x} carved={} \
         scratch={} reusable={} leaked={} refused={} arena={:#x} dma<={:#x} dtb={:#x}",
        m.source,
        dram_bytes(),
        dram_bytes() >> 20,
        m.facts.memory_count,
        m.facts.reserved_count,
        m.zone.0,
        m.zone.1,
        permanent,
        transient,
        crate::kernel::mem::zone::reusable(),
        leaked,
        refused,
        crate::kernel::mem::arena::STATE.usage().1,
        m.facts.dma_ceiling.unwrap_or(u64::MAX),
        m.blob,
    );
    if m.facts.incomplete != 0 {
        for k in 0..8 {
            let bit = 1u8 << k;
            if m.facts.incomplete & bit == 0 {
                continue;
            }
            let why = match bit {
                dtb::INCOMPLETE_MEMORY_TABLE => "more /memory ranges than the reader keeps",
                dtb::INCOMPLETE_RESERVED_TABLE => "more reserved ranges than the reader keeps",
                dtb::INCOMPLETE_MEMORY_REG => "a /memory reg it cannot read",
                dtb::INCOMPLETE_RESERVED_REG => "a /reserved-memory reg it cannot read",
                dtb::INCOMPLETE_INITRD => "a /chosen initramfs range it cannot read",
                _ => "an unnamed reason",
            };
            crate::warn!("[mem] device tree facts incomplete, fixed map used: {why}");
        }
    }
    for r in m.facts.memory() {
        crate::info!("[mem] memory {:#x}-{:#x}", r.base, r.end());
    }
    for r in m.facts.reserved() {
        crate::info!("[mem] reserved {:#x}-{:#x}", r.base, r.end());
    }
    if m.zone.1 <= m.zone.0 {
        crate::error!(
            "[mem] no zone: the device tree states no DRAM at or above {ZONE_FLOOR:#x} clear of \
             its reservations, so no kernel table and no module state can be placed"
        );
    }
    // The DMA arenas the NIC and NVMe rings live in are kernel `.bss`; a bus
    // window that cannot reach them is a board this map does not fit.
    let top = crate::platform::bcm2712::nic_ring::pcie1_dma_arena_base()
        .saturating_add(crate::platform::bcm2712::nic_ring::pcie1_dma_arena_size())
        .max(
            crate::platform::bcm2712::nic_ring::dma_arena_base()
                .saturating_add(crate::platform::bcm2712::nic_ring::DMA_ARENA_SIZE),
        ) as u64;
    if m.facts.dma_ceiling.is_some_and(|c| top > c) {
        crate::warn!(
            "[mem] DMA arenas end at {top:#x}, past the device tree's DMA window {:#x}",
            m.facts.dma_ceiling.unwrap_or(0)
        );
    }
}
