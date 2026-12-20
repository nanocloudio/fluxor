//! Kernel capacity: the sizes of the kernel's arenas and tables, per kernel
//! platform.
//!
//! The sizes are platform-specific (rp2040's 264 KiB SRAM and a Pi 5's
//! gigabytes cannot share one figure). This module is where the kernel reads
//! them, with the figures build.rs generates from the target TOMLs
//! ([`facts`]): every arena's default ceiling is
//! the target's `[kernel]` section (`targets/silicon/*.toml`,
//! `targets/host/*.toml`), and the profiles below state only the index
//! domains, granules and reserves the kernel's own structure fixes. Every
//! other kernel site consumes the constants from here.
//!
//! **Kernel capacity is not ABI.** Nothing here is part of the module ABI, and
//! nothing in `fluxor-abi` restates it: that crate is hashed into the
//! ABI-surface digest, so a size stated there would turn raising it into an
//! ABI epoch and a workspace republish although no module reads it. A module
//! that needs one of these figures asks the kernel at runtime (the module slot
//! count is `internal::reconfigure::SLOT_CAPACITY`) or keys its own sizing on
//! the SDK's coarse `abi::config::TARGET_CLASS`. The `kernel_capacity_gate`
//! tools test fails if a kernel capacity constant reappears in the SDK or in
//! module source.
//!
//! One profile per shape of kernel, chosen by the capabilities the build
//! enables, which name how the kernel gets its memory: `process`
//! (`process-host`: a process of a host operating system), `soc`
//! (`boot-zone` with `dtb`: bare metal on a board whose firmware and device
//! tree give the memory map), `server` (`boot-zone` without `dtb`: bare metal
//! booted by firmware that hands over a memory map), `mcu` (`pool-zone`: one
//! static pool split per graph) and `static` (none of these: planned at
//! compile time). The target TOML's `[kernel] profile` names the same profile
//! for the composer, and build.rs refuses a build where the two disagree. The
//! process, soc and server profiles are separate even where their values
//! agree, so a kernel that is a host's process is not bound to what a board's
//! linker regions can hold, nor a board or a cloud instance to what a host
//! process can map.
//!
//! The composer reads these profiles as data (`tools/src/capacity.rs` embeds
//! this file) and runs the kernel's boot plan with them, so a value changed
//! here reaches it with a tools rebuild. Raising one means editing the limit
//! register row in the same change — and no ABI epoch.

/// The facts build.rs generates from the target TOMLs for every target: the
/// domain-to-core map (`[smp]`), the arena ceilings (`[kernel]`), the
/// runtime bit, the power ladder (`[power]`) and the clock (`[clock]`).
/// Each platform's `chip` re-exports them.
pub mod facts {
    include!(concat!(env!("OUT_DIR"), "/smp_generated.rs"));
    include!(concat!(env!("OUT_DIR"), "/capacity_generated.rs"));
    include!(concat!(env!("OUT_DIR"), "/kernel_facts_generated.rs"));
    include!(concat!(env!("OUT_DIR"), "/clock_generated.rs"));
}

#[cfg(feature = "process-host")]
pub use self::profile_process::*;

#[cfg(all(feature = "boot-zone", feature = "dtb"))]
pub use self::profile_soc::*;

#[cfg(all(feature = "boot-zone", not(feature = "dtb")))]
pub use self::profile_server::*;

#[cfg(not(any(feature = "process-host", feature = "boot-zone", feature = "pool-zone")))]
pub use self::profile_static::*;

#[cfg(feature = "pool-zone")]
pub use self::profile_mcu::*;

#[cfg(feature = "process-host")]
pub use self::facts::MAX_SANDBOXES;
pub use self::facts::{CLOCK_DRIFT_PPM, RUNTIME_BIT};

/// The default step deadline and interrupt-mode step budget: the target
/// TOML's `[kernel] step_deadline_us` (or the board's own) and
/// `isr_budget_cycles`, the latter in the target's cycle counter.
pub use self::facts::{DEFAULT_ISR_BUDGET_CYCLES, DEFAULT_STEP_DEADLINE_US};

/// The stack an isolated module runs on, above its guard page.
pub const ISOLATED_STACK_BYTES: usize = 64 * 1024;

// ── A process of a host ────────────────────────────────────────────────────
//
// A kernel that runs as a process of a host operating system, on any machine
// (`[kernel] process` in its target TOML, whose arena sizes it takes). Its
// figures match the soc profile's and are stated separately so they
// follow the host rather than the board. The pools of the host-process
// backend (sandboxes, terminal sessions) are the process platform's.

#[cfg(feature = "process-host")]
mod profile_process {
    /// The arenas the zone's split places at the plan's ceilings, whose
    /// defaults these are: the target TOML's `[kernel]` section (`state_arena_kb`,
    /// `buffer_arena_kb`, `elastic_region_kb`, `code_region_kb`), generated
    /// into [`facts`](super::facts).
    pub const STATE_ARENA_SIZE: usize = facts::STATE_ARENA_SIZE;
    pub const BUFFER_ARENA_SIZE: usize = facts::BUFFER_ARENA_SIZE;
    pub const ELASTIC_REGION_SIZE: usize = facts::ELASTIC_REGION_SIZE;
    pub const CODE_REGION_SIZE: usize = facts::CODE_REGION_SIZE;
    /// The module-index RANGE, not a table size: the scheduler's per-module
    /// tables are sized at boot from the graph (`resource_ledger::plan`), its
    /// module count, fans and resident workloads plus the module-slot
    /// reserve. What this bounds is what a module index may be at all: a
    /// `ModuleMask` holds one bit per index in a fixed number of words. A plan past it is refused at boot naming `module_slots`.
    /// Modules read the live slot count at runtime through
    /// `internal::reconfigure::SLOT_CAPACITY`.
    pub const MAX_MODULES: usize = 4096;
    /// Interrupt-mode rings a graph may hold: one per edge with an end in an
    /// interrupt-mode domain, ~2 KiB each, sized by the plan
    /// (`ipc::isr_ring::size`), so a graph without one holds none.
    pub const MAX_BRIDGES: usize = 16;
    /// Provider layers a capability chain may stack (`module::provider`).
    pub const PROVIDER_CHAIN_DEPTH: usize = 8;
    /// Modules serving edge contracts at once (`module::provider`).
    pub const EDGE_SERVERS: usize = 64;
    /// Loader sanity ceiling for a single module's code segment. 1 MiB fits
    /// media modules (the unified codec's decoder plus its CAVLC/clip tables
    /// runs ~450 KiB) and protocol modules that bundle firmware blobs.
    pub const MAX_MODULE_CODE_SIZE: usize = 1024 * 1024;
    /// Capacity of the in-memory log ring (`kernel::sys::log_ring`). Sized
    /// for moderate trace volume.
    pub const LOG_RING_CAPACITY: usize = 65536;
    /// Boot-log hold bytes carved per module instance at boot (`log_ring::size_hold`).
    pub const LOG_HOLD_PER_MODULE: usize = 1024;
    /// Longest a domain sleeps with nothing due: unbounded; the host's
    /// wait ends on a wake.
    pub const LONGEST_SLEEP_US: u32 = u32::MAX;
    /// The telemetry ring (`kernel::sys::telemetry_ring`): one whole PSTATUS
    /// round for `MAX_MODULES` slots, and never under 32 KiB.
    pub const TELEMETRY_RING_CAPACITY: usize = super::telemetry_ring_for(MAX_MODULES);
    /// Grant granularity: chunks are rounded up to this quantum (the 64 KiB
    /// platform quantum).
    pub const ELASTIC_QUANTUM: usize = 64 * 1024;
    /// Segments one module heap may carve (`kernel::mem::heap`). Above 1 a
    /// heap is elastic: it commits state-arena memory as the module
    /// allocates, up to its cap, rather than carving the cap at
    /// instantiation. Eight is derived, not tuned: the first segment is
    /// `cap >> 7` and each carve at least doubles what is committed, so
    /// eight carves reach any cap.
    pub const HEAP_SEGMENTS: usize = 8;

    /// Lends open at once: a block cache per storage consumer, a buffer per
    /// long transfer.
    pub const LENDS: usize = 64;

    /// Each kernel pool's DEFAULT reserve: what the boot plan adds to the
    /// pool's derived size when the boot config's capacity envelope (ENVL)
    /// carries no entry for it. A pool the graph cannot size (events,
    /// timers, TTY sessions, …) has no derived part, so its default is its
    /// size; the sandbox pool's derived part is the owner table's workload
    /// slots. A pool held within an index range (module slots, channels,
    /// owners, events, timers, sandboxes, TTY sessions) takes only the part
    /// of its default the domain leaves beside the derived size
    /// (`resource_ledger::pool_domain`); an envelope entry is never clamped. Every table is sized at boot from derived + reserve
    /// (`resource_ledger::plan`); none of these is a ceiling, and a
    /// deployment that needs more says so in its `capacity:` block.
    ///
    /// The derived pools' reserves are live-add headroom: module slots and
    /// channels for the workload subgraphs a node admits after boot (a
    /// message broker is ~17 modules and ~50 edges), and owners for the
    /// workloads themselves.
    pub const DEFAULT_RESERVES: &[(u16, usize)] = &[
        (res::POOL_MODULE_SLOTS, 256),
        (res::POOL_CHANNELS, 512),
        (res::POOL_OWNERS, 63),
        (res::POOL_STATE_FREE_LIST, 32),
        (res::POOL_EVENTS, 32),
        (res::POOL_TIMERS, 16),
        (res::POOL_SANDBOXES, 64),
        (res::POOL_HANDLES, 128),
        (res::POOL_LENDS, LENDS),
        (res::POOL_ISOLATED_SLOTS, 0),
        (res::POOL_STATE_ARENA, STATE_ARENA_SIZE),
        (res::POOL_BUFFER_ARENA, BUFFER_ARENA_SIZE),
        (res::POOL_ELASTIC_REGION, ELASTIC_REGION_SIZE),
        (res::POOL_CODE_REGION, CODE_REGION_SIZE),
        (res::POOL_BUFFER_FREE_LIST, 0),
        (res::POOL_ELASTIC_GRANTS, 0),
    ];
    /// No pool is a static table here.
    pub const STATIC_POOLS: &[(u16, usize)] = &[];
    use super::facts;
    use crate::abi::contracts::resource as res;
}

// ── BCM2712 bare metal (Raspberry Pi 5, QEMU virt) ─────────────────────────
//
// No heap on bare metal. The kernel's tables are sized at boot from the graph
// (`resource_ledger::plan`), as on a process host, and carved from the DRAM zone the
// device tree describes above the firmware image (`kernel::mem::zone`,
// `platform/bcm2712/memmap.rs`); the plan places the arenas below them, the
// module state arena the zone's remainder. Kernel `.bss` holds the DMA arenas
// only, and must stay below the firmware's reservation
// (`linker/memory-bcm2712.x` asserts it).

#[cfg(all(feature = "boot-zone", feature = "dtb"))]
mod profile_soc {
    /// The arenas the zone's split places at the plan's ceilings, whose
    /// defaults these are: the target TOML's `[kernel]` section (`state_arena_kb`,
    /// `buffer_arena_kb`, `elastic_region_kb`, `code_region_kb`), generated
    /// into [`facts`](super::facts).
    pub const STATE_ARENA_SIZE: usize = facts::STATE_ARENA_SIZE;
    pub const BUFFER_ARENA_SIZE: usize = facts::BUFFER_ARENA_SIZE;
    pub const ELASTIC_REGION_SIZE: usize = facts::ELASTIC_REGION_SIZE;
    pub const CODE_REGION_SIZE: usize = facts::CODE_REGION_SIZE;
    /// The module-index RANGE (see the process profile), not a table size: the
    /// scheduler's per-module tables are sized at boot from the graph plus the
    /// module-slot reserve. A bare-metal node's control plane and image plane
    /// seat ~250 modules before any workload.
    pub const MAX_MODULES: usize = 1024;
    /// interrupt-mode bridge slots (see the process profile).
    pub const MAX_BRIDGES: usize = 16;
    /// Provider chain depth and edge servers (see the process profile).
    pub const PROVIDER_CHAIN_DEPTH: usize = 8;
    pub const EDGE_SERVERS: usize = 64;
    /// Loader sanity ceiling for a single module's code segment (see the
    /// process profile).
    pub const MAX_MODULE_CODE_SIZE: usize = 1024 * 1024;
    /// Early-boot log ring. A consumer that attaches is sent the whole ring
    /// in one burst, so the ring is no larger than a collector's socket
    /// buffer takes in one burst: 64 KiB.
    pub const LOG_RING_CAPACITY: usize = 65536;
    /// Boot-log hold bytes carved per module instance at boot (`log_ring::size_hold`).
    pub const LOG_HOLD_PER_MODULE: usize = 1024;
    /// Longest a domain sleeps with nothing due: the backstop on a wake
    /// that never reached its core, and the idle cadence of the heartbeat
    /// a late-joining collector hears the boot record on.
    pub const LONGEST_SLEEP_US: u32 = 10_000_000;
    /// The telemetry ring (`kernel::sys::telemetry_ring`): one whole PSTATUS
    /// round for `MAX_MODULES` slots, and never under 32 KiB.
    pub const TELEMETRY_RING_CAPACITY: usize = super::telemetry_ring_for(MAX_MODULES);
    /// Grant granularity: the 64 KiB platform quantum.
    pub const ELASTIC_QUANTUM: usize = 64 * 1024;
    /// Segments one module heap may carve (see the process profile): elastic
    /// heaps. Each carve comes from the state arena and takes memory the
    /// arena's zeroed frontier has already cleared.
    pub const HEAP_SEGMENTS: usize = 8;
    /// How far the state arena's zeroed frontier runs ahead of the memory the
    /// arena has handed out: the growth the domains' slack keeps cleared, so
    /// an allocation on a module's step finds zeroed memory waiting.
    pub const ZERO_AHEAD_BYTES: usize = 64 * 1024 * 1024;
    /// Bytes one slack claim zeroes: the unit of bounded work a domain does
    /// between checks of its remaining slack (~10 us on a Cortex-A76).
    pub const ZERO_CHUNK_BYTES: usize = 64 * 1024;

    /// Lends open at once: a block cache per storage consumer, a buffer per
    /// long transfer.
    pub const LENDS: usize = 64;

    /// Each kernel pool's DEFAULT reserve (see the process profile): what the
    /// boot plan adds to a pool's derived size when the boot config's
    /// capacity envelope (ENVL) carries no entry for it, or its size for a
    /// pool the graph cannot derive. Every table is sized at boot from
    /// derived + reserve and carved; none is a compiled ceiling.
    pub const DEFAULT_RESERVES: &[(u16, usize)] = &[
        (res::POOL_MODULE_SLOTS, 256),
        (res::POOL_CHANNELS, 512),
        (res::POOL_OWNERS, 63),
        (res::POOL_STATE_FREE_LIST, 32),
        (res::POOL_EVENTS, 32),
        (res::POOL_TIMERS, 16),
        (res::POOL_HANDLES, 128),
        (res::POOL_LENDS, LENDS),
        // Isolation slots: each holds a module's EL0 tables (84 KiB, carved
        // from DRAM at boot); a gated workload module takes one for its life.
        (res::POOL_ISOLATED_SLOTS, 32),
        (res::POOL_STATE_ARENA, STATE_ARENA_SIZE),
        (res::POOL_BUFFER_ARENA, BUFFER_ARENA_SIZE),
        (res::POOL_ELASTIC_REGION, ELASTIC_REGION_SIZE),
        (res::POOL_CODE_REGION, CODE_REGION_SIZE),
        (res::POOL_BUFFER_FREE_LIST, 0),
        (res::POOL_ELASTIC_GRANTS, 0),
    ];
    /// No pool is a static table here.
    pub const STATIC_POOLS: &[(u16, usize)] = &[];
    use super::facts;
    use crate::abi::contracts::resource as res;
}

// ── UEFI-booted aarch64 (cloud instances, QEMU with UEFI firmware) ─────────
//
// No heap, as on bcm2712. The kernel's tables are sized at boot from the graph
// and carved from the largest free stretch of the firmware's memory map
// (`kernel::mem::zone`, `platform/uefi.rs`); the plan places the arenas below
// them, the module state arena the zone's remainder. The image, its `.bss`
// and its boot stack lie in the span `targets/host/uefi.toml` reserves
// (`[memory]`).

#[cfg(all(feature = "boot-zone", not(feature = "dtb")))]
mod profile_server {
    /// The arenas the zone's split places at the plan's ceilings, whose
    /// defaults these are: the target TOML's `[kernel]` section (`state_arena_kb`,
    /// `buffer_arena_kb`, `elastic_region_kb`, `code_region_kb`), generated
    /// into [`facts`](super::facts).
    pub const STATE_ARENA_SIZE: usize = facts::STATE_ARENA_SIZE;
    pub const BUFFER_ARENA_SIZE: usize = facts::BUFFER_ARENA_SIZE;
    pub const ELASTIC_REGION_SIZE: usize = facts::ELASTIC_REGION_SIZE;
    pub const CODE_REGION_SIZE: usize = facts::CODE_REGION_SIZE;
    /// The module-index RANGE (see the process profile), not a table size.
    pub const MAX_MODULES: usize = 1024;
    /// interrupt-mode bridge slots (see the process profile).
    pub const MAX_BRIDGES: usize = 16;
    /// Provider chain depth and edge servers (see the process profile).
    pub const PROVIDER_CHAIN_DEPTH: usize = 8;
    pub const EDGE_SERVERS: usize = 64;
    /// Loader sanity ceiling for a single module's code segment (see the
    /// process profile).
    pub const MAX_MODULE_CODE_SIZE: usize = 1024 * 1024;
    /// Early-boot log ring (see the soc profile).
    pub const LOG_RING_CAPACITY: usize = 65536;
    /// Boot-log hold bytes carved per module instance at boot (`log_ring::size_hold`).
    pub const LOG_HOLD_PER_MODULE: usize = 1024;
    /// Longest a domain sleeps with nothing due: the backstop on a wake
    /// that never reached its core, and the idle cadence of the heartbeat
    /// a late-joining collector hears the boot record on.
    pub const LONGEST_SLEEP_US: u32 = 10_000_000;
    /// The telemetry ring (`kernel::sys::telemetry_ring`): one whole PSTATUS
    /// round for `MAX_MODULES` slots, and never under 32 KiB.
    pub const TELEMETRY_RING_CAPACITY: usize = super::telemetry_ring_for(MAX_MODULES);
    /// Grant granularity: the 64 KiB platform quantum.
    pub const ELASTIC_QUANTUM: usize = 64 * 1024;
    /// Segments one module heap may carve (see the process profile).
    pub const HEAP_SEGMENTS: usize = 8;
    /// How far the state arena's zeroed frontier runs ahead (see the soc
    /// profile).
    pub const ZERO_AHEAD_BYTES: usize = 64 * 1024 * 1024;
    /// Bytes one slack claim zeroes (see the soc profile).
    pub const ZERO_CHUNK_BYTES: usize = 64 * 1024;

    /// Lends open at once: a block cache per storage consumer, a buffer per
    /// long transfer.
    pub const LENDS: usize = 64;

    /// Each kernel pool's default reserve (see the process profile).
    pub const DEFAULT_RESERVES: &[(u16, usize)] = &[
        (res::POOL_MODULE_SLOTS, 256),
        (res::POOL_CHANNELS, 512),
        (res::POOL_OWNERS, 63),
        (res::POOL_STATE_FREE_LIST, 32),
        (res::POOL_EVENTS, 32),
        (res::POOL_TIMERS, 16),
        (res::POOL_HANDLES, 128),
        (res::POOL_LENDS, LENDS),
        (res::POOL_ISOLATED_SLOTS, 0),
        (res::POOL_STATE_ARENA, STATE_ARENA_SIZE),
        (res::POOL_BUFFER_ARENA, BUFFER_ARENA_SIZE),
        (res::POOL_ELASTIC_REGION, ELASTIC_REGION_SIZE),
        (res::POOL_CODE_REGION, CODE_REGION_SIZE),
        (res::POOL_BUFFER_FREE_LIST, 0),
        (res::POOL_ELASTIC_GRANTS, 0),
    ];
    /// No pool is a static table here.
    pub const STATIC_POOLS: &[(u16, usize)] = &[];
    use super::facts;
    use crate::abi::contracts::resource as res;
}

// ── wasm32 (browser, wasmtime, edge runtimes) ──────────────────────────────
//
// User-space-class memory but tighter budgets than a process host — browser tabs
// are squeezed; edge runtimes have memory ceilings.

#[cfg(not(any(feature = "process-host", feature = "boot-zone", feature = "pool-zone")))]
mod profile_static {
    /// The arenas the zone's split places at the plan's ceilings, whose
    /// defaults these are: the target TOML's `[kernel]` section (`state_arena_kb`,
    /// `buffer_arena_kb`, `elastic_region_kb`, `code_region_kb`), generated
    /// into [`facts`](super::facts).
    pub const STATE_ARENA_SIZE: usize = facts::STATE_ARENA_SIZE;
    pub const BUFFER_ARENA_SIZE: usize = facts::BUFFER_ARENA_SIZE;
    pub const ELASTIC_REGION_SIZE: usize = facts::ELASTIC_REGION_SIZE;
    pub const CODE_REGION_SIZE: usize = facts::CODE_REGION_SIZE;
    /// Loader sanity ceiling for a single module's code segment (see the
    /// process profile).
    pub const MAX_MODULE_CODE_SIZE: usize = 1024 * 1024;
    /// 48: a multi-emulator browser graph (music + Game Boy + Spectrum
    /// chains) declares ~22 modules and the kernel inserts an internal
    /// tee/merge per fan, which 32 cannot hold.
    pub const MAX_MODULES: usize = 48;
    /// interrupt-mode bridge slots (see the process profile).
    pub const MAX_BRIDGES: usize = 16;
    /// Provider chain depth and edge servers (see the process profile).
    pub const PROVIDER_CHAIN_DEPTH: usize = 8;
    pub const EDGE_SERVERS: usize = 64;
    /// Early-boot log ring.
    pub const LOG_RING_CAPACITY: usize = 16384;
    /// Boot-log hold bytes carved per module instance at boot (`log_ring::size_hold`).
    pub const LOG_HOLD_PER_MODULE: usize = 0;
    /// Longest a domain sleeps with nothing due: unbounded; the host's
    /// wait ends on a wake.
    pub const LONGEST_SLEEP_US: u32 = u32::MAX;
    /// The telemetry ring (`kernel::sys::telemetry_ring`): one whole PSTATUS
    /// round for `MAX_MODULES` slots, and never under 32 KiB.
    pub const TELEMETRY_RING_CAPACITY: usize = super::telemetry_ring_for(MAX_MODULES);
    /// Grant granularity: the wasm page.
    pub const ELASTIC_QUANTUM: usize = 64 * 1024;
    /// One segment per module heap: every heap is committed whole at
    /// instantiation.
    pub const HEAP_SEGMENTS: usize = 1;
    /// Graph edge slots: the config blob's graph section holds this many, and
    /// the channel table one per edge.
    pub const GRAPH_EDGES: usize = 128;

    /// Lends open at once: a block cache per storage consumer, a buffer per
    /// long transfer.
    pub const LENDS: usize = 16;

    /// Every module the loader resolves runs as its own wasm instance through
    /// the wasm platform's module host (`module_host`), which takes
    /// two allocations from the state arena per instance: this state (its
    /// host instance handle and its scratch heap's base) and the scratch heap.
    /// The module keeps its own state and heap in its own linear memory. The
    /// composer charges each module these two (`tools/src/capacity.rs`).
    pub const MODULE_HOST_STATE_BYTES: usize = 64;
    /// The kernel-side scratch heap each hosted module gets. The host shim
    /// routes every PIC syscall that crosses linear-memory boundaries
    /// (`channel_read`/`channel_write`/`provider_call`) through
    /// `kernel_heap_alloc`, which allocates on the module's heap. 256 KiB so a
    /// single read up to 64 KiB (e.g. media_loader's snapshot poll) fits after
    /// the heap's per-block header and alignment slack, with room for a few
    /// in-flight syscalls per step.
    pub const MODULE_HOST_SCRATCH_BYTES: usize = 256 * 1024;

    /// The buffer arena's free extents: one more than the channels whose
    /// buffers can lie between them.
    pub const BUFFER_FREE_EXTENTS: usize = GRAPH_EDGES + 1;
    /// Elastic grants live at once: the ceiling in whole quanta.
    pub const ELASTIC_GRANTS: usize = ELASTIC_REGION_SIZE / ELASTIC_QUANTUM;

    /// The pools this profile holds as static tables, `(pool, size)`: the
    /// ceiling every boot plan must fit. The composer reads this table as the
    /// profile's data (`tools/src/capacity.rs`).
    pub const STATIC_POOLS: &[(u16, usize)] = &[
        (res::POOL_MODULE_SLOTS, MAX_MODULES),
        (res::POOL_CHANNELS, GRAPH_EDGES),
        (res::POOL_OWNERS, 1),
        (res::POOL_EVENTS, 32),
        (res::POOL_TIMERS, 16),
        (res::POOL_HANDLES, 128),
        (res::POOL_STATE_FREE_LIST, 32),
        (res::POOL_LENDS, LENDS),
        (res::POOL_ISOLATED_SLOTS, 0),
        (res::POOL_STATE_ARENA, STATE_ARENA_SIZE),
        (res::POOL_BUFFER_ARENA, BUFFER_ARENA_SIZE),
        (res::POOL_ELASTIC_REGION, ELASTIC_REGION_SIZE),
        (res::POOL_CODE_REGION, CODE_REGION_SIZE),
        (res::POOL_BUFFER_FREE_LIST, BUFFER_FREE_EXTENTS),
        (res::POOL_ELASTIC_GRANTS, ELASTIC_GRANTS),
    ];
    /// Static tables have no reserve.
    pub const DEFAULT_RESERVES: &[(u16, usize)] = &[];
    use super::facts;
    use crate::abi::contracts::resource as res;
}

// ── RP (rp2040, rp2350) ────────────────────────────────────────────────────
//
// 256-512 KiB SRAM. The kernel's tables and its arenas share one static pool
// (`kernel::mem::zone`, `KERNEL_POOL_SIZE`), which each graph's plan splits
// at boot: the tables are sized from what the graph derives plus the reserves
// below and carved off the pool's top, the channel buffer arena takes its
// ceiling below them (the code region's is 0), and the module state arena
// gets the rest. The pool, the default arena figures, the config and ring
// sizes, the module code ceiling and the provider tables are per-silicon
// facts that `build.rs` generates from `targets/silicon/*.toml` into
// [`facts`]; the rest are stated here.
// What stays compile-time is the domains: module ids within `MAX_MODULES`,
// channel ids within the config blob's `GRAPH_EDGES` slots.

#[cfg(feature = "pool-zone")]
mod profile_mcu {
    /// The kernel's static pool, from `[kernel] kernel_pool_kb` in the silicon
    /// TOML: the silicon's static-RAM budget (`ram_static_max_kb`) less the
    /// kernel's fixed statics. Every table the plan sizes, the buffer arena
    /// and the state arena come from it.
    pub const KERNEL_POOL_SIZE: usize = facts::KERNEL_POOL_SIZE;
    /// The arenas the zone's split places at the plan's ceilings, whose
    /// defaults these are: the target TOML's `[kernel]` section (`state_arena_kb`,
    /// `buffer_arena_kb`, `elastic_region_kb`, `code_region_kb`), generated
    /// into [`facts`](super::facts).
    pub const STATE_ARENA_SIZE: usize = facts::STATE_ARENA_SIZE;
    pub const BUFFER_ARENA_SIZE: usize = facts::BUFFER_ARENA_SIZE;
    pub const ELASTIC_REGION_SIZE: usize = facts::ELASTIC_REGION_SIZE;
    pub const CODE_REGION_SIZE: usize = facts::CODE_REGION_SIZE;
    /// The buffer a module's compiled params and its stored runtime
    /// overrides are merged in, from `[kernel] config_buffer_kb`. Only an
    /// instance the flash parameter store holds an override for is copied
    /// there; every other module borrows its params from flash in place, at
    /// any size. A merge that does not fit refuses the instance, loudly.
    pub const MAX_MODULE_CONFIG_SIZE: usize = facts::MAX_MODULE_CONFIG_SIZE;
    /// Early-boot log ring, from `[kernel] log_ring_kb`. Must be a power of
    /// two.
    pub const LOG_RING_CAPACITY: usize = facts::LOG_RING_CAPACITY;
    /// Boot-log hold bytes carved per module instance at boot (`log_ring::size_hold`).
    pub const LOG_HOLD_PER_MODULE: usize = 0;
    /// Longest a domain sleeps with nothing due: half the watchdog's
    /// timeout, so the loop feeds it with time to spare.
    pub const LONGEST_SLEEP_US: u32 = 2_000_000;
    /// The telemetry ring, from `[kernel] telemetry_ring_kb`. Must be a power
    /// of two and hold one PSTATUS round.
    pub const TELEMETRY_RING_CAPACITY: usize = facts::TELEMETRY_RING_CAPACITY;
    /// The module-index RANGE, not a table size: the module tables are sized
    /// from the plan within it. A `ModuleMask` holds one bit per index.
    pub const MAX_MODULES: usize = 32;
    /// Interrupt-mode rings (see the process profile). Eight is the ISR edges
    /// a graph of this size has, ~2 KiB each from the kernel pool when the
    /// graph has them.
    pub const MAX_BRIDGES: usize = 8;
    /// Provider layers a capability chain may stack (`module::provider`),
    /// from `[kernel] provider_chain_depth` in the silicon TOML.
    pub const PROVIDER_CHAIN_DEPTH: usize = facts::PROVIDER_CHAIN_DEPTH;
    /// Modules serving edge contracts at once (`module::provider`), from
    /// `[kernel] edge_servers` in the silicon TOML.
    pub const EDGE_SERVERS: usize = facts::EDGE_SERVERS;
    /// Loader sanity ceiling for a single module's code segment, from
    /// `[kernel] module_code_kb` in the silicon TOML, which the packer reads
    /// too. Code executes in place from flash, so this costs no RAM and is
    /// set by the part's flash.
    pub const MAX_MODULE_CODE_SIZE: usize = facts::MAX_MODULE_CODE_SIZE;
    /// Grant granularity (unused while the elastic ceiling is 0).
    pub const ELASTIC_QUANTUM: usize = 1024;
    /// One segment per module heap: every heap is committed whole at
    /// instantiation, as the silicon TOML's state-arena budget plans it.
    pub const HEAP_SEGMENTS: usize = 1;
    /// Graph edge slots: the config blob's graph section holds this many, so
    /// it is the channel-id range; the channel table is sized from the plan
    /// within it.
    pub const GRAPH_EDGES: usize = 128;

    /// Lends open at once: a block cache per storage consumer, a buffer per
    /// long transfer.
    pub const LENDS: usize = 8;

    /// Each kernel pool's DEFAULT reserve (see the process profile): what the
    /// boot plan adds to a pool's derived size when the boot config's
    /// capacity envelope (ENVL) carries no entry for it, or its size for a
    /// pool the graph cannot derive. The derived pools' reserves are slim —
    /// an MCU graph changes by a rebuild, which plans the pool again — and
    /// cover the channels a module opens for itself and the fan modules the
    /// plan's upper bound misses. The arenas' entries are the defaults the
    /// split starts from (the state arena takes what is left).
    pub const DEFAULT_RESERVES: &[(u16, usize)] = &[
        (res::POOL_MODULE_SLOTS, 4),
        (res::POOL_CHANNELS, 16),
        (res::POOL_OWNERS, 0),
        (res::POOL_STATE_FREE_LIST, 32),
        (res::POOL_EVENTS, 32),
        (res::POOL_TIMERS, 16),
        // Routes past the platform's own tables (the plan's derived part):
        // the handles module providers mint. The rig's pico graphs hold at
        // most 3 (a cyw43 PIO command handle on `pio_rp`, `ip`'s binding).
        (res::POOL_HANDLES, 16),
        (res::POOL_LENDS, LENDS),
        (res::POOL_ISOLATED_SLOTS, 0),
        (res::POOL_STATE_ARENA, STATE_ARENA_SIZE),
        (res::POOL_BUFFER_ARENA, BUFFER_ARENA_SIZE),
        (res::POOL_ELASTIC_REGION, ELASTIC_REGION_SIZE),
        (res::POOL_CODE_REGION, CODE_REGION_SIZE),
        (res::POOL_BUFFER_FREE_LIST, 0),
        (res::POOL_ELASTIC_GRANTS, 0),
    ];
    /// No pool is a static table here.
    pub const STATIC_POOLS: &[(u16, usize)] = &[];
    use super::facts;
    use crate::abi::contracts::resource as res;
}

/// The boot log's static hold (`kernel::sys::log_ring`): the first bytes the
/// kernel logs, kept whole for a consumer that attaches after the ring has
/// wrapped past them. A quarter of the ring on every profile; where
/// `LOG_HOLD_PER_MODULE` is not zero the boot plan extends it by that much per
/// module instance, so the hold covers boot to its end.
pub const LOG_BOOT_HOLD: usize = LOG_RING_CAPACITY / 4;

const _: () = assert!(
    LOG_RING_CAPACITY.is_power_of_two(),
    "the log ring is indexed by mask"
);
const _: () = assert!(
    TELEMETRY_RING_CAPACITY.is_power_of_two(),
    "the telemetry ring is indexed by mask"
);
const _: () = assert!(
    TELEMETRY_RING_CAPACITY >= pstatus_round(MAX_MODULES),
    "the telemetry ring holds one whole PSTATUS round"
);

/// One PSTATUS round for `max_modules` slots: a `STEP` and a `RES` record
/// per module slot and a `POOL` record per ledger row, the kernel pools and
/// the module-served ones (`resource_ledger::emit_all`). The scheduler
/// emits a round in one burst with no drain between, so a ring smaller than
/// this drops the tail of every round.
pub const fn pstatus_round(max_modules: usize) -> usize {
    use crate::abi::contracts::resource as res;
    pstatus_round_with(max_modules, res::KERNEL_POOL_COUNT + res::MODULE_POOL_COUNT)
}

/// One PSTATUS round for `max_modules` slots and `pools` ledger rows, each
/// record at the size the telemetry contract writes it.
pub const fn pstatus_round_with(max_modules: usize, pools: usize) -> usize {
    use crate::abi::contracts::telemetry as tlm;
    max_modules * (tlm::PSTATUS_STEP_SIZE + tlm::PSTATUS_RES_SIZE) + pools * tlm::PSTATUS_POOL_SIZE
}

/// The telemetry ring for a PSTATUS round of `round` bytes: the next power
/// of two over it, and never under 32 KiB.
pub const fn telemetry_ring_holding(round: usize) -> usize {
    let p = round.next_power_of_two();
    if p > 32768 {
        p
    } else {
        32768
    }
}

/// A telemetry ring for `max_modules` slots ([`telemetry_ring_holding`]).
#[cfg(not(feature = "pool-zone"))]
const fn telemetry_ring_for(max_modules: usize) -> usize {
    telemetry_ring_holding(pstatus_round(max_modules))
}
const _: () = assert!(
    HEAP_SEGMENTS >= 1 && HEAP_SEGMENTS <= 32,
    "a heap's first segment is cap >> (HEAP_SEGMENTS - 1)"
);

/// `pool`'s entry in a profile table, or `None`.
const fn lookup(table: &[(u16, usize)], pool: u16) -> Option<usize> {
    let mut i = 0;
    while i < table.len() {
        if table[i].0 == pool {
            return Some(table[i].1);
        }
        i += 1;
    }
    None
}

/// A capacity profile's pool tables as data: its static tables
/// (`STATIC_POOLS`) and its default reserves (`DEFAULT_RESERVES`). The boot
/// plan (`resource_ledger`) reads them through one of these, the compiled
/// profile's being [`PROFILE`], so a host test can run the same plan against
/// another profile's tables — a static one's, which a hosted kernel does not
/// compile.
#[derive(Clone, Copy, Debug)]
pub struct CapacityProfile {
    /// `(pool, size)` of every pool the profile holds as a static table.
    pub static_pools: &'static [(u16, usize)],
    /// `(pool, reserve)`: what the plan adds to a pool's derived size when
    /// the envelope carries no entry for it.
    pub default_reserves: &'static [(u16, usize)],
}

impl CapacityProfile {
    /// The static size of `pool`, `None` where the profile sizes it at boot.
    pub const fn static_pool(&self, pool: u16) -> Option<usize> {
        lookup(self.static_pools, pool)
    }

    /// The default reserve of `pool`, `0` where it has none.
    pub const fn default_reserve(&self, pool: u16) -> usize {
        match lookup(self.default_reserves, pool) {
            Some(n) => n,
            None => 0,
        }
    }
}

/// This kernel's own capacity profile.
pub const PROFILE: CapacityProfile = CapacityProfile {
    static_pools: STATIC_POOLS,
    default_reserves: DEFAULT_RESERVES,
};

/// The static size of `pool` on this profile, `None` where the profile sizes
/// the pool at boot (every pool on a process host, bcm2712, uefi and RP).
pub const fn static_pool(pool: u16) -> Option<usize> {
    PROFILE.static_pool(pool)
}

/// The compiled size of a static table, for its array type: the profile's
/// static size, or `0` on a profile that sizes the pool at boot (the table's
/// backend ignores it there).
pub const fn static_slots(pool: u16) -> usize {
    match static_pool(pool) {
        Some(n) => n,
        None => 0,
    }
}

/// The reserve the boot plan adds to `pool`'s derived size when the boot
/// config carries no envelope entry for it: the profile's default, `0` where
/// the pool is a static table (whose ceiling is the table).
pub const fn default_reserve(pool: u16) -> usize {
    PROFILE.default_reserve(pool)
}
