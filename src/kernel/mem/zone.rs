//! The platform's one zone of memory and its split.
//!
//! Every byte the kernel hands out comes from one zone, `[lo, hi)`:
//!
//! - **aarch64 bare metal**: the stretch of DRAM the platform reads from the
//!   machine at boot — on bcm2712 what the device tree describes above the
//!   firmware's reservations (`platform/bcm2712/memmap.rs`), on uefi the
//!   largest free stretch of the firmware's memory map (`platform/uefi.rs`).
//! - **RP**: one static pool in `.bss` of the silicon's `[kernel]
//!   kernel_pool_kb`, what its static-RAM budget holds beside the kernel's
//!   fixed statics.
//! - **A process host**: one mapping of exactly the plan's arenas from the
//!   host (`hal::map_zone`, at a [`CODE_GRAIN`] boundary, so
//!   the code region starts at its bottom and nothing is lost to aligning
//!   it), made when the first plan places them; pages are backed as they are
//!   written. Its tables come from the host's allocator, not the zone.
//! - **A kernel planned at compile time** (`[kernel] tables = "static"`, no
//!   `cfg(fluxor_planned_tables)`): one static of the profile's arenas, its
//!   pages backed as they are touched (wasm: by `memory.grow`).
//!
//! Kernel tables are carved off the zone's top, one way and downwards
//! ([`carve`]), on the targets that size them from the zone (aarch64, RP).
//! The plan then places the arenas ([`finish_plan`]): the code region and
//! the channel buffer arena at their ceilings at the zone's bottom, and the
//! module state arena the rest up to the tables:
//!
//! ```text
//!  lo                                                              hi
//!  ┌────────────┬────────────┬───────────────────────┬───────────────┐
//!  │ CODE       │ BUFFER     │ STATE (grows ↑)       │ tables ↓      │
//!  └────────────┴────────────┴───────────────────────┴───────────────┘
//! ```
//!
//! The fixed arenas sit low, and the state arena hands out from its bottom,
//! because an isolated module's page table maps only the low gigabytes
//! (`arch::aarch64::isolation`): the code it runs, its state and heap and the
//! channels it shares must lie there on any size of board.
//!
//! A ceiling the zone cannot hold is refused at boot, naming its pool. On RP
//! each graph plans the pool afresh ([`begin_plan`]): every table and arena of
//! the previous plan is forgotten and the split is made again, and a rebuild
//! moves the carve's sized tag ([`sized_tag`]), which forgets every table
//! carved for the previous graph (`Raw::revalidate` in `kernel::mem::table`).
//! Elsewhere the arenas are placed by the first plan and kept: the code
//! region holds the image an update commits across the rebuild it triggers,
//! so a later plan is held to the arenas the boot placed, and a ceiling past
//! one is refused naming the pool. A table carved after the arenas are placed
//! (aarch64: a rebuild to a larger graph, an isolation slot) comes off the
//! carve floor, which the state arena cedes from its top.
//!
//! On aarch64 a table that moves to a larger block hands its old one back
//! ([`retire`]) at the point its reservation proves no core can still read it
//! (see `Table::reserve` in `kernel::mem::table`); the block joins the zone's
//! free extents, coalesced with its neighbours, and a later carve or
//! transient block takes from them before it lowers the floor. The extents'
//! own storage is a carve that doubles whenever it fills, so a block handed
//! back is never dropped for want of a slot. Transient blocks ([`take`] /
//! [`give`]) back the graph builder's scratch and the boot config's parse
//! lists while a graph is prepared, and come from and go back to the same
//! extents. On RP carves last until the next plan, which frees the whole
//! pool.
//!
//! **Two zones.** A target whose reboot states keep only part of its memory
//! splits the pool into a retained zone and a cold zone directly above it
//! (`facts::POOL_ZONES`). Each graph's plan is laid over them by
//! `graph::plan::layout_of` its boot config's `retain` — the rule the build
//! placed the graph by — and the graph's cold residency groups
//! ([`lay`]). Laid [`ZoneLayout::Whole`], or on a target with no zones, the
//! pool is the one zone above. Laid [`ZoneLayout::Split`], everything a
//! reboot state must keep lies in the retained zone and the rest in the cold
//! zone ([`split_zones`]):
//!
//! ```text
//!  retained lo                          retained hi = cold lo        cold hi
//!  ┌────────────┬──────────────────────┬──────────┬───────────────────────┐
//!  │ CODE       │ STATE (grows ↑)      │ tables ↓ │ COLD_STATE (grows ↑)  │
//!  └────────────┴──────────────────────┴──────────┴───────────────────────┘
//! ```
//!
//! - The tables are carved off the retained zone's top: the scheduler's
//!   rows, the channels and the arenas' own bookkeeping are what a warm boot
//!   continues from.
//! - The code region stays in the retained zone: a warm boot re-derives no
//!   code, it checks the image the record names and continues in it.
//! - The state arena holds the memory of the modules of retained groups, and
//!   the channel buffers of every channel with an end outside the cold
//!   groups; the cold state arena (`arena::COLD_STATE`) the memory of the
//!   modules of cold groups and the buffers of channels both of whose ends
//!   are in cold groups. Each zone's buffers come from its state arena, so
//!   each zone holds exactly its share of the graph's data, the share the
//!   build placed; the buffer arena is not placed. A warm boot starts the
//!   cold groups again from nothing, so what the cold zone lost is rebuilt.
//!
//! What lands where is decided by whom it is for, never by what is free: an
//! allocation for a retained module that the retained zone cannot seat is
//! refused, never placed in the cold zone.
//!
//! All of it runs while a graph is prepared or a subgraph is added, never on
//! a module's step. The bookkeeping is serialised by one lock, held only over
//! bounded work.

use crate::abi::contracts::resource as res;
use crate::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use crate::kernel::mem::arena::{note, Note, SpinGuard, SpinLock, BUFFER, CODE, COLD_STATE, STATE};
use crate::kernel::sys::resource_ledger as ledger;
pub use fluxor_contracts::graph::plan::{PoolZone, ZoneLayout};

pub use super::extents::carve_down;

/// Alignment of the channel buffer arena: one cache line, the alignment every
/// channel buffer has (`ring_size::RING_ALIGN`).
pub const BUFFER_ALIGN: usize = fluxor_contracts::ring_size::RING_ALIGN as usize;
/// Granule of the code region: 64 KiB, the largest page an aarch64 host uses,
/// so protecting one region never changes a neighbour's on any host.
pub const CODE_GRAIN: usize = 64 * 1024;

/// Which arena a split could not place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Over {
    /// The channel buffer arena's ceiling is past what the tables left.
    BufferArena,
    /// The code region's ceiling is past what the tables and the buffer
    /// arena left.
    CodeRegion,
    /// The state arena the envelope asks for is past what the tables, the
    /// buffer arena and the code region left.
    StateArena,
}

impl Over {
    /// The pool the refusal names.
    pub const fn pool(self) -> u16 {
        match self {
            Over::BufferArena => res::POOL_BUFFER_ARENA,
            Over::CodeRegion => res::POOL_CODE_REGION,
            Over::StateArena => res::POOL_STATE_ARENA,
        }
    }
}

/// Why a split was refused: the arena, what it asked and the room it had.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub over: Over,
    pub asked: usize,
    pub room: usize,
}

/// Where the arenas landed in a zone whose tables reach down to `floor`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Split {
    pub code_at: usize,
    pub code: usize,
    pub buffer_at: usize,
    pub buffer: usize,
    pub state_at: usize,
    pub state: usize,
    /// The carve floor: the state arena's top.
    pub floor: usize,
}

/// Split what the tables left of `[lo, floor)`: `code` bytes of code region
/// at the zone's bottom, `buffer` bytes of channel buffer arena above it, and
/// the rest up to the floor the module state arena, whose top later carves
/// may take. The two fixed arenas sit low because an isolated module's page
/// table reaches only the low gigabytes of memory (the code it runs and the
/// channels it shares), and the state arena hands its memory out from its
/// bottom. `state_asked` is the deployment's state-arena entry, when its
/// envelope carries one: a remainder short of it is refused, naming the state
/// arena, rather than booting a graph whose modules the arena cannot seat.
/// Without an entry the state arena is whatever is left, which may be none.
/// Pure, so a host test plans graphs against a profile's pool with the very
/// arithmetic the kernel runs.
pub const fn split(
    lo: usize,
    floor: usize,
    code: usize,
    buffer: usize,
    state_asked: Option<usize>,
) -> Result<Split, Refusal> {
    let room = floor.saturating_sub(lo);
    let code_at = if code == 0 {
        lo
    } else {
        lo.next_multiple_of(CODE_GRAIN)
    };
    let code_end = code_at.saturating_add(code.next_multiple_of(CODE_GRAIN));
    if code_end > floor {
        return Err(Refusal {
            over: Over::CodeRegion,
            asked: code,
            room,
        });
    }
    let buffer_at = code_end.next_multiple_of(BUFFER_ALIGN);
    let buffer_end = buffer_at.saturating_add(buffer.next_multiple_of(BUFFER_ALIGN));
    if buffer_end > floor {
        return Err(Refusal {
            over: Over::BufferArena,
            asked: buffer,
            room: floor.saturating_sub(code_end),
        });
    }
    let state = floor - buffer_end;
    if let Some(asked) = state_asked {
        if asked > state {
            return Err(Refusal {
                over: Over::StateArena,
                asked,
                room: state,
            });
        }
    }
    Ok(Split {
        code_at,
        code,
        buffer_at,
        buffer,
        state_at: buffer_end,
        state,
        floor,
    })
}

/// Where a pool laid over two zones placed its arenas.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZoneSplit {
    /// The retained zone up to the tables' floor: the code region at its
    /// bottom and the state arena the rest; no buffer arena.
    pub retained: Split,
    /// The cold state arena: the whole cold zone.
    pub cold_at: usize,
    pub cold: usize,
}

/// The layout a graph that retains `retain` takes over the pool zones
/// `zones`: [`fluxor_contracts::graph::plan::layout_of`], the rule the build
/// placed it by; whole where the target has no zones.
pub const fn layout(
    zones: Option<(PoolZone, PoolZone)>,
    retain: crate::kernel::power::Islands,
) -> ZoneLayout {
    match zones {
        Some((_, cold)) => fluxor_contracts::graph::plan::layout_of(retain, &cold),
        None => ZoneLayout::Whole,
    }
}

/// Split a pool laid over two zones: of the retained zone `[lo, floor)` the
/// tables left, `code` bytes of code region at its bottom and the state
/// arena the rest; the cold zone `[cold_lo, cold_hi)` the cold state arena
/// whole. Channel buffers come from the state arenas of the two zones, so
/// `buffer`, the plan's buffer ceiling, and `state_asked`, the deployment's
/// state-arena entry when it has one, are held against the two state arenas
/// together: a buffer ceiling past them is refused naming the buffer arena,
/// a state entry past what the buffers leave naming the state arena. A code
/// region past the retained zone is refused naming the code region: it is
/// never placed in the cold zone. Pure, so a host test lays a target's zones
/// with the very arithmetic the kernel runs.
pub const fn split_zones(
    lo: usize,
    floor: usize,
    cold_lo: usize,
    cold_hi: usize,
    code: usize,
    buffer: usize,
    state_asked: Option<usize>,
) -> Result<ZoneSplit, Refusal> {
    let retained = match split(lo, floor, code, 0, None) {
        Ok(s) => s,
        Err(r) => return Err(r),
    };
    let cold = cold_hi.saturating_sub(cold_lo);
    let room = retained.state.saturating_add(cold);
    let rings = buffer.next_multiple_of(BUFFER_ALIGN);
    if rings > room {
        return Err(Refusal {
            over: Over::BufferArena,
            asked: buffer,
            room,
        });
    }
    if let Some(asked) = state_asked {
        if asked > room - rings {
            return Err(Refusal {
                over: Over::StateArena,
                asked,
                room: room - rings,
            });
        }
    }
    Ok(ZoneSplit {
        retained,
        cold_at: cold_lo,
        cold,
    })
}

/// Bytes of a zone that holds exactly `code` bytes of code region, `buffer`
/// bytes of channel buffer arena and `state` bytes of module state arena,
/// with no tables: what a process host maps ([`split`] of
/// `[lo, lo + zone_bytes(..))`, `lo` a multiple of [`CODE_GRAIN`], leaves a
/// state arena of exactly `state`). Pure, so a host test pins it against
/// [`split`].
pub const fn zone_bytes(code: usize, buffer: usize, state: usize) -> usize {
    code.next_multiple_of(CODE_GRAIN) + buffer.next_multiple_of(BUFFER_ALIGN) + state
}

static LOCK: SpinLock = SpinLock::new();
/// Serialises placement: a plan's, or a hosted kernel's first use.
static PLACING: SpinLock = SpinLock::new();
static ZONE_LO: AtomicUsize = AtomicUsize::new(0);
static ZONE_HI: AtomicUsize = AtomicUsize::new(0);
/// Lowest carved address: `[FLOOR, ZONE_HI)` is the carves' and the placed
/// arenas above the state arena.
static FLOOR: AtomicUsize = AtomicUsize::new(0);
/// The arenas are placed (by a plan, or on a hosted kernel by first use).
static PLACED: AtomicBool = AtomicBool::new(false);
/// Bytes carved for permanent tables.
static PERMANENT: AtomicUsize = AtomicUsize::new(0);
/// Bytes carved for transient blocks.
static TRANSIENT: AtomicUsize = AtomicUsize::new(0);
/// Carves refused: the zone could not hold them.
static REFUSED: AtomicUsize = AtomicUsize::new(0);
/// The plan the carves belong to, as the state word a table sized under it
/// holds (`kernel::mem::table`): 2 at boot, moved by each [`begin_plan`]
/// (RP). A table carved under an older tag is forgotten before it is used
/// again.
static SIZED_TAG: AtomicU32 = AtomicU32::new(2);

/// The plan lays the pool over its two zones ([`ZoneLayout::Split`]).
static SPLIT: AtomicBool = AtomicBool::new(false);

/// Words of [`COLD`]: one bit per module slot.
const COLD_WORDS: usize = crate::kernel::boot::config::MAX_MODULES.div_ceil(32);

/// The node graph's modules of cold residency groups, by slot, while the
/// plan is split: their memory goes in the cold zone. Written at graph
/// install, read on any core.
static COLD: [AtomicU32; COLD_WORDS] = [const { AtomicU32::new(0) }; COLD_WORDS];

/// RP: the kernel's one static pool, split per graph between its tables and
/// its arenas. Zero-initialised: the link places its section last in
/// `.bss`, which `Reset` zeroes, so the state arena starts known-zero; and,
/// where the silicon splits the pool into zones, at the retained zone's base
/// (`linker/link-rp.x`). Aligned for the MPU's smallest region granule and
/// the channel buffers' cache-line alignment alike.
#[cfg(feature = "pool-zone")]
#[repr(C, align(256))]
struct Pool([u8; crate::kernel::config::KERNEL_POOL_SIZE]);
#[cfg(feature = "pool-zone")]
#[link_section = ".kernel_pool"]
static mut POOL: Pool = Pool([0; crate::kernel::config::KERNEL_POOL_SIZE]);

/// A kernel planned at compile time: the zone, the profile's arenas side by
/// side, on a 64 KiB boundary (a wasm page).
#[cfg(not(fluxor_planned_tables))]
const STATIC_ZONE: usize = crate::kernel::config::STATE_ARENA_SIZE
    + crate::kernel::config::BUFFER_ARENA_SIZE
    + crate::kernel::config::CODE_REGION_SIZE;
#[cfg(not(fluxor_planned_tables))]
#[repr(C, align(65536))]
struct StaticZone([u8; STATIC_ZONE]);
#[cfg(not(fluxor_planned_tables))]
static mut ZONE: StaticZone = StaticZone([0; STATIC_ZONE]);

/// aarch64: storage for the zone's free extents, a carve of its own.
#[cfg(feature = "boot-zone")]
struct Slots {
    ptr: *mut super::extents::Extent,
    cap: usize,
}

#[cfg(feature = "boot-zone")]
impl AsRef<[super::extents::Extent]> for Slots {
    fn as_ref(&self) -> &[super::extents::Extent] {
        if self.cap == 0 {
            return &[];
        }
        // SAFETY: `ptr` is a carve of `cap` extents, touched only under the
        // zone's lock.
        unsafe { core::slice::from_raw_parts(self.ptr, self.cap) }
    }
}

#[cfg(feature = "boot-zone")]
impl AsMut<[super::extents::Extent]> for Slots {
    fn as_mut(&mut self) -> &mut [super::extents::Extent] {
        if self.cap == 0 {
            return &mut [];
        }
        // SAFETY: as in `as_ref`.
        unsafe { core::slice::from_raw_parts_mut(self.ptr, self.cap) }
    }
}

/// The zone's free extents: blocks tables moved out of ([`retire`]) and
/// transient blocks given back ([`give`]), touched only under `LOCK`.
#[cfg(feature = "boot-zone")]
static mut FREE: super::extents::FreeExtents<Slots> = super::extents::FreeExtents::over(Slots {
    ptr: core::ptr::null_mut(),
    cap: 0,
});

/// Granularity of a fresh transient block, so a list that grows by one slot
/// at a time does not carve once per slot.
#[cfg(feature = "boot-zone")]
const TRANSIENT_GRAIN: usize = 4096;

struct Guard;
impl Guard {
    fn acquire() -> SpinGuard<'static> {
        LOCK.lock()
    }
}

/// Give the kernel its zone, `[lo, hi)`. Called once at boot by an aarch64
/// platform, before any table is sized (on RP the zone is [`POOL`], on a process
/// host and wasm the first placement installs it).
pub fn install(lo: usize, hi: usize) {
    let _g = Guard::acquire();
    ZONE_LO.store(lo, Ordering::Relaxed);
    ZONE_HI.store(hi, Ordering::Relaxed);
    FLOOR.store(hi, Ordering::Release);
}

/// `(lo, hi)` of the zone; `(0, 0)` before [`install`].
pub fn zone() -> (usize, usize) {
    (
        ZONE_LO.load(Ordering::Relaxed),
        ZONE_HI.load(Ordering::Relaxed),
    )
}

/// The current plan's sized tag (see [`SIZED_TAG`]).
#[inline(always)]
pub fn sized_tag() -> u32 {
    SIZED_TAG.load(Ordering::Acquire)
}

/// RP: the zone is the static pool. Installed on the first carve, under the
/// lock, so a table sized before the platform's boot code runs still has it.
#[cfg(feature = "pool-zone")]
fn ensure_zone() {
    if ZONE_HI.load(Ordering::Relaxed) == 0 {
        let lo = core::ptr::addr_of_mut!(POOL).cast::<u8>() as usize;
        let hi = lo + crate::kernel::config::KERNEL_POOL_SIZE;
        ZONE_LO.store(lo, Ordering::Relaxed);
        ZONE_HI.store(hi, Ordering::Relaxed);
        FLOOR.store(hi, Ordering::Release);
    }
}

/// The carve floor: everything at or above it is carved or placed above the
/// state arena.
pub fn floor() -> usize {
    FLOOR.load(Ordering::Acquire)
}

/// `(permanent, transient, leaked, refused)` bytes and refusals, for
/// telemetry. `permanent` counts the bytes tables hold now: a retired block
/// leaves it and a carve that reuses one joins it again. `leaked` is what the
/// free extents could not keep.
pub fn stats() -> (usize, usize, usize, usize) {
    #[cfg(feature = "boot-zone")]
    let leaked = {
        let _g = Guard::acquire();
        // SAFETY: the free extents are touched only under the lock.
        unsafe { (*core::ptr::addr_of!(FREE)).dropped() }
    };
    #[cfg(not(feature = "boot-zone"))]
    let leaked = 0;
    (
        PERMANENT.load(Ordering::Relaxed),
        TRANSIENT.load(Ordering::Relaxed),
        leaked,
        REFUSED.load(Ordering::Relaxed),
    )
}

/// Bytes the zone's free extents hold for reuse: blocks tables moved out of
/// and transient blocks given back that no carve has taken again. Always 0
/// off aarch64.
pub fn reusable() -> usize {
    #[cfg(feature = "boot-zone")]
    {
        let _g = Guard::acquire();
        // SAFETY: the free extents are touched only under the lock.
        unsafe { (*core::ptr::addr_of!(FREE)).bytes() }
    }
    #[cfg(not(feature = "boot-zone"))]
    {
        0
    }
}

/// The free extents, under the lock the caller holds, with a slot free for
/// one more extent: a full list moves to a carve twice its size and hands its
/// old block back to itself. A zone too full to carve the larger list leaves
/// it full, and what it cannot hold is counted as dropped.
#[cfg(feature = "boot-zone")]
fn free_with_room() -> &'static mut super::extents::FreeExtents<Slots> {
    use super::extents::Extent;
    // SAFETY: the free extents are touched only under the lock, which the
    // caller holds.
    let free = unsafe { &mut *core::ptr::addr_of_mut!(FREE) };
    if free.len() < free.capacity() {
        return free;
    }
    let old_cap = free.capacity();
    let cap = (old_cap * 2).max(16);
    let bytes = cap * core::mem::size_of::<Extent>();
    if let Some(at) = lower_floor(bytes, core::mem::align_of::<Extent>()) {
        let ptr = at as *mut Extent;
        // SAFETY: `[at, at + bytes)` was just carved for the list alone.
        let to = unsafe {
            core::ptr::write_bytes(ptr, 0, cap);
            core::slice::from_raw_parts_mut(ptr, cap)
        };
        free.copy_into(to);
        let old = core::mem::replace(free.slots_mut(), Slots { ptr, cap });
        PERMANENT.fetch_add(bytes, Ordering::Relaxed);
        if old.cap != 0 {
            let old_bytes = old.cap * core::mem::size_of::<Extent>();
            PERMANENT.fetch_sub(old_bytes, Ordering::Relaxed);
            free.give(old.ptr as usize, old_bytes);
        }
    }
    free
}

/// Take `bytes` at `align` from the zone's free extents, under the lock.
#[cfg(feature = "boot-zone")]
fn take_free(bytes: usize, align: usize) -> Option<usize> {
    free_with_room().take(bytes, align.max(16))
}

/// Hand back a block [`carve`] gave a table that has moved to a larger one,
/// so a later carve can take it. Its bytes leave the permanent count.
///
/// # Safety
/// `[ptr, ptr + bytes)` is a block `carve` returned, whole or a part of it
/// no other block covers, and no core can still read or write it: the table
/// that held it has published its new block, and every reader that could
/// have loaded the old pointer has finished with it (`Table::reserve`'s
/// contract, proven where it is called).
#[cfg(feature = "boot-zone")]
pub unsafe fn retire(ptr: *mut u8, bytes: usize) {
    if ptr.is_null() || bytes == 0 {
        return;
    }
    let _g = Guard::acquire();
    free_with_room().give(ptr as usize, bytes);
    PERMANENT.fetch_sub(bytes, Ordering::Relaxed);
}

/// Move the floor down by `bytes` at `align`, under the lock. `None` when the
/// zone cannot hold it or the state arena has handed out the memory below.
fn lower_floor(bytes: usize, align: usize) -> Option<usize> {
    #[cfg(feature = "pool-zone")]
    ensure_zone();
    let floor = FLOOR.load(Ordering::Relaxed);
    let lo = ZONE_LO.load(Ordering::Relaxed);
    let carved = carve_down(floor, lo, bytes, align);
    let Some(new) = carved.filter(|&n| STATE.cede_above(n)) else {
        REFUSED.fetch_add(1, Ordering::Relaxed);
        return None;
    };
    FLOOR.store(new, Ordering::Release);
    Some(new)
}

/// Carve `bytes` at `align` for a table that lives as long as the kernel.
/// The memory is zeroed. `None` when the zone cannot hold it.
pub fn carve(bytes: usize, align: usize) -> Option<*mut u8> {
    if bytes == 0 {
        return Some(align.max(1) as *mut u8);
    }
    let at = {
        let _g = Guard::acquire();
        // aarch64: a block a table moved out of first, then the floor.
        #[cfg(feature = "boot-zone")]
        let reused = take_free(bytes, align);
        #[cfg(not(feature = "boot-zone"))]
        let reused = None;
        match reused {
            Some(at) => at,
            None => lower_floor(bytes, align)?,
        }
    };
    PERMANENT.fetch_add(bytes, Ordering::Relaxed);
    // SAFETY: `[at, at + bytes)` was just carved for this caller alone, and it
    // lies in the zone the platform mapped as memory.
    unsafe { core::ptr::write_bytes(at as *mut u8, 0, bytes) };
    Some(at as *mut u8)
}

/// A transient block of at least `bytes` at `align`, zeroed: `(ptr, size)`.
#[cfg(feature = "boot-zone")]
pub fn take(bytes: usize, align: usize) -> Option<(*mut u8, usize)> {
    let size = bytes.max(1).div_ceil(TRANSIENT_GRAIN) * TRANSIENT_GRAIN;
    let at = {
        let _g = Guard::acquire();
        match take_free(size, align) {
            Some(at) => at,
            None => lower_floor(size, align)?,
        }
    };
    TRANSIENT.fetch_add(size, Ordering::Relaxed);
    // SAFETY: as in `carve`.
    unsafe { core::ptr::write_bytes(at as *mut u8, 0, size) };
    Some((at as *mut u8, size))
}

/// Return a transient block from [`take`] to the zone's free extents.
///
/// # Safety
/// `(ptr, size)` is exactly what `take` returned, and nothing references it
/// any more.
#[cfg(feature = "boot-zone")]
pub unsafe fn give(ptr: *mut u8, size: usize) {
    if ptr.is_null() || size == 0 {
        return;
    }
    let _g = Guard::acquire();
    free_with_room().give(ptr as usize, size);
    TRANSIENT.fetch_sub(size, Ordering::Relaxed);
}

// ── Planning the split ────────────────────────────────────────────────────

/// A plan of the RP pool in progress ([`begin_plan`]). Interrupts stay masked
/// while it lives: between the sized tag moving and the last table being
/// reserved again, a table an interrupt handler reaches may be one the plan
/// has not reached yet, and sizing it from the handler would contend for the
/// carve lock the interrupted plan holds. Dropping it restores them.
#[cfg(feature = "pool-zone")]
pub struct PlanWindow {
    irq: u32,
}

#[cfg(feature = "pool-zone")]
impl Drop for PlanWindow {
    fn drop(&mut self) {
        crate::kernel::sys::hal::restore_interrupts(self.irq);
    }
}

/// RP: a plan has placed the arenas before, so the pool's memory may be
/// dirty wherever the next plan puts the state arena.
#[cfg(feature = "pool-zone")]
static REPLANNED: AtomicBool = AtomicBool::new(false);

/// Whether the plan lays the pool over its two zones.
#[inline]
pub fn is_split() -> bool {
    SPLIT.load(Ordering::Acquire)
}

/// Whether module slot `idx`'s memory goes in the cold zone: the plan is
/// split and the slot holds a module of one of the node graph's cold
/// residency groups.
#[inline]
pub fn cold(idx: usize) -> bool {
    is_split()
        && COLD
            .get(idx / 32)
            .is_some_and(|w| w.load(Ordering::Relaxed) & (1 << (idx % 32)) != 0)
}

/// Module slot `idx` no longer holds a module of a cold group (the node
/// graph left it out): whatever takes the slot is retained.
pub fn not_cold(idx: usize) {
    if let Some(w) = COLD.get(idx / 32) {
        w.fetch_and(!(1 << (idx % 32)), Ordering::Relaxed);
    }
}

/// Lay the plan of a graph that retains `retain`, whose modules of cold
/// residency groups are the slots `cold`, over the target's pool zones
/// ([`layout`]), before the plan carves its first table: laid split, the
/// tables are carved off the retained zone's top. Graph preparation, inside
/// the plan ([`begin_plan`] on RP). `Err` has logged the refusal: a target
/// that declares pool zones its kernel pool does not lie over.
pub fn lay(
    retain: crate::kernel::power::Islands,
    cold: impl Iterator<Item = usize>,
) -> Result<ZoneLayout, ledger::Refused> {
    for w in &COLD {
        w.store(0, Ordering::Relaxed);
    }
    let zones = crate::kernel::config::facts::POOL_ZONES;
    let laid = layout(zones, retain);
    let Some((retained, cold_zone)) = zones.filter(|_| laid == ZoneLayout::Split) else {
        SPLIT.store(false, Ordering::Release);
        return Ok(ZoneLayout::Whole);
    };
    let retained_hi = (retained.base + retained.len) as usize;
    let over_zones = {
        let _g = Guard::acquire();
        #[cfg(feature = "pool-zone")]
        ensure_zone();
        let (lo, hi) = zone();
        let fits = cfg!(feature = "pool-zone")
            && lo == retained.base as usize
            && hi == (cold_zone.base + cold_zone.len) as usize
            && FLOOR.load(Ordering::Relaxed) == hi;
        if fits {
            FLOOR.store(retained_hi, Ordering::Release);
        }
        fits
    };
    if !over_zones {
        SPLIT.store(false, Ordering::Release);
        ledger::refuse(
            res::POOL_STATE_ARENA,
            "the kernel pool does not lie over the target's pool zones",
        );
        return Err(ledger::Refused);
    }
    for idx in cold {
        if let Some(w) = COLD.get(idx / 32) {
            w.fetch_or(1 << (idx % 32), Ordering::Relaxed);
        }
    }
    SPLIT.store(true, Ordering::Release);
    Ok(ZoneLayout::Split)
}

/// RP: start planning the pool for a graph: every table and arena of the
/// previous plan is forgotten and the whole pool is free again. Graph
/// preparation only — no module runs, and nothing the previous graph held is
/// live (`prepare_graph` resets all of it after the plan).
#[cfg(feature = "pool-zone")]
pub fn begin_plan() -> PlanWindow {
    let irq = crate::kernel::sys::hal::disable_interrupts();
    {
        let _g = Guard::acquire();
        ensure_zone();
        FLOOR.store(ZONE_HI.load(Ordering::Relaxed), Ordering::Release);
        PERMANENT.store(0, Ordering::Relaxed);
        PLACED.store(false, Ordering::Release);
        SIZED_TAG.fetch_add(1, Ordering::AcqRel);
    }
    STATE.uninstall();
    COLD_STATE.uninstall();
    CODE.uninstall();
    BUFFER.uninstall();
    PlanWindow { irq }
}

/// A process host: map the zone the plan's arenas need from the host, once.
#[cfg(feature = "process-host")]
fn ensure_zone_for(bytes: usize) -> bool {
    if ZONE_HI.load(Ordering::Relaxed) != 0 {
        return true;
    }
    let Some(lo) = crate::kernel::sys::hal::map_zone(bytes, CODE_GRAIN) else {
        return false;
    };
    ZONE_LO.store(lo, Ordering::Relaxed);
    ZONE_HI.store(lo + bytes, Ordering::Relaxed);
    FLOOR.store(lo + bytes, Ordering::Release);
    true
}

/// A kernel planned at compile time: the zone is the static.
#[cfg(not(fluxor_planned_tables))]
fn ensure_zone_for(_bytes: usize) -> bool {
    if ZONE_HI.load(Ordering::Relaxed) == 0 {
        let lo = core::ptr::addr_of_mut!(ZONE).cast::<u8>() as usize;
        ZONE_LO.store(lo, Ordering::Relaxed);
        ZONE_HI.store(lo + STATIC_ZONE, Ordering::Relaxed);
        FLOOR.store(lo + STATIC_ZONE, Ordering::Release);
    }
    true
}

/// The plan's ceilings for the three arenas: `(code, buffer, state asked)`.
fn asks() -> (usize, usize, Option<usize>) {
    (
        ledger::ceiling_bytes(res::POOL_CODE_REGION) as usize,
        ledger::ceiling_bytes(res::POOL_BUFFER_ARENA) as usize,
        ledger::enforced(res::POOL_STATE_ARENA).map(|n| n as usize),
    )
}

/// Place the arenas at the plan's ceilings, or on a target whose arenas the
/// boot placed, check the plan against them. `Err` has logged the refusal,
/// naming the arena's pool; the caller fails the graph.
pub fn finish_plan() -> Result<Split, ledger::Refused> {
    let (code, buffer, state_asked) = asks();
    // RP plans its pool afresh every time (`begin_plan`); everywhere else
    // the arenas the boot placed hold every later plan.
    if !cfg!(feature = "pool-zone") && PLACED.load(Ordering::Acquire) {
        let held = |pool: u16, asked: usize, cap: usize| {
            if asked > cap {
                ledger::refuse(pool, "past the arena the boot placed");
                Err(ledger::Refused)
            } else {
                Ok(())
            }
        };
        held(res::POOL_CODE_REGION, code, CODE.usage().1)?;
        held(res::POOL_BUFFER_ARENA, buffer, BUFFER.usage().1)?;
        held(
            res::POOL_STATE_ARENA,
            state_asked.unwrap_or(0),
            STATE.usage().1,
        )?;
        return Ok(placed_split());
    }
    match place(code, buffer, state_asked) {
        Ok(split) if is_split() => {
            let (cold_at, cold) = COLD_STATE.range();
            note(0, Note::Zones, cold_at - split.floor, split.state, cold);
            Ok(split)
        }
        Ok(split) => {
            let (lo, hi) = zone();
            let arenas = split.state + split.code + split.buffer;
            note(0, Note::Split, hi - lo - arenas, arenas, hi - lo);
            Ok(split)
        }
        Err(r) if is_split() => {
            ledger::refuse(
                r.over.pool(),
                "past what the pool's zones hold beside the tables",
            );
            Err(ledger::Refused)
        }
        Err(r) => {
            ledger::refuse(r.over.pool(), "past what the zone holds beside the tables");
            Err(ledger::Refused)
        }
    }
}

/// The split the arenas hold now.
fn placed_split() -> Split {
    let (state_at, state) = STATE.range();
    let (code_at, code) = CODE.range();
    let (buffer_at, buffer) = BUFFER.range();
    Split {
        state_at,
        state,
        code_at,
        code,
        buffer_at,
        buffer,
        floor: floor(),
    }
}

/// Place the arenas: `buffer` and `code` at the zone's bottom, the state
/// arena the rest of the zone up to the carve floor; on a plan laid over two
/// zones, [`split_zones`]: the code region and the state arena in the
/// retained zone, the cold state arena the cold zone.
fn place(code: usize, buffer: usize, state_asked: Option<usize>) -> Result<Split, Refusal> {
    let _placing = PLACING.lock();
    if PLACED.load(Ordering::Acquire) {
        return Ok(placed_split());
    }
    #[cfg(any(feature = "process-host", not(fluxor_planned_tables)))]
    {
        let state = ledger::ceiling_bytes(res::POOL_STATE_ARENA) as usize;
        let total = zone_bytes(code, buffer, state);
        if !ensure_zone_for(total) {
            return Err(Refusal {
                over: Over::StateArena,
                asked: total,
                room: 0,
            });
        }
    }
    let (split, cold) = {
        let _g = Guard::acquire();
        #[cfg(feature = "pool-zone")]
        ensure_zone();
        let lo = ZONE_LO.load(Ordering::Relaxed);
        let floor = FLOOR.load(Ordering::Relaxed);
        match crate::kernel::config::facts::POOL_ZONES.filter(|_| is_split()) {
            Some((_, c)) => {
                let (cold_lo, cold_hi) = (c.base as usize, (c.base + c.len) as usize);
                let zs = split_zones(lo, floor, cold_lo, cold_hi, code, buffer, state_asked)?;
                (zs.retained, Some((zs.cold_at, zs.cold)))
            }
            None => (split(lo, floor, code, buffer, state_asked)?, None),
        }
    };
    // RP: after the first plan, the previous one's tables and arenas may
    // have written anywhere the new state arenas lie.
    #[cfg(feature = "pool-zone")]
    let replanned = REPLANNED.swap(true, Ordering::AcqRel);
    #[cfg(not(feature = "pool-zone"))]
    let replanned = false;
    let dirty_from = |cap: usize| if replanned { 0 } else { cap };
    STATE.install(split.state_at, split.state, dirty_from(split.state));
    if let Some((at, len)) = cold {
        COLD_STATE.install(at, len, dirty_from(len));
    }
    CODE.install(split.code_at, split.code, split.code);
    if cold.is_none() {
        BUFFER.install(split.buffer_at, split.buffer, split.buffer);
    }
    PLACED.store(true, Ordering::Release);
    Ok(split)
}
