//! EL0 isolation: each module declared `protection: isolated` runs
//! unprivileged under its own page table and ASID, reaching the kernel only
//! through a trampoline page of `svc` veneers, and a fault in it is that
//! module's fault, never the core's.
//!
//! The kernel runs at EL1 under ASID 0 on the boot identity map
//! (`boot_mmu`); an isolated module's table carries the kernel's low DRAM
//! and MMIO EL1-only — so the vectors, the handlers and the kernel's data
//! stay reachable while TTBR0 holds the module's table — with the module's
//! code, state, heap, device window and stack carved on top at EL0, in
//! 4 KB pages where a region needs it. Which gigabytes those are is the
//! machine's; the platform says ([`configure`]) before the first module is
//! registered. `DEVICE_RANGES`, the windows a module may be granted a
//! device in, is generated from the silicon's `[isolation]` section at
//! build time.
//!
//! The entry points the HAL wires are at the end of this file; the
//! mechanism is the `el0` module.

#![allow(
    dead_code,
    reason = "target-conditional or kept for diagnostic use; the cfg-gated build path doesn't always reach it"
)]

use crate::arch::atomic::{AtomicUsize, Ordering};

/// EL0 stack usable size per isolated module (grows down toward the guard
/// page). The composer admits a module's declared depth against it.
pub const ISOLATED_STACK_BYTES: usize = 64 * 1024;

static KERNEL_BASE_GB: AtomicUsize = AtomicUsize::new(0);
static mut KERNEL_MMIO_GB: &[usize] = &[];
static mut STACK_GUARDS: Option<fn() -> [u64; 4]> = None;

/// The machine's facts: how many gigabytes of low DRAM every module table
/// maps EL1-only as the kernel base, and the 1 GB indices (`phys >> 30`)
/// of the MMIO apertures the kernel touches at EL1 while a module's table
/// is installed. Called once at boot, before any module is registered.
pub fn configure(kernel_base_gb: usize, kernel_mmio_gb: &'static [usize]) {
    // The tables are provisioned for `KERNEL_BASE_GB_MAX`; more is not a
    // bigger base, it is an out-of-bounds table.
    KERNEL_BASE_GB.store(
        kernel_base_gb.min(el0::KERNEL_BASE_GB_MAX),
        Ordering::Relaxed,
    );
    // SAFETY: boot-time, single writer, before any table is built.
    unsafe { KERNEL_MMIO_GB = kernel_mmio_gb };
}

/// How to find the kernel stacks' guard pages, which stay unmapped under
/// every module table too: the platform owns the stacks, so it answers.
pub fn set_kernel_stack_guards(guards: fn() -> [u64; 4]) {
    // SAFETY: boot-time, single writer, before any table is built.
    unsafe { STACK_GUARDS = Some(guards) };
}

fn kernel_mmio_gb() -> &'static [usize] {
    // SAFETY: written once at boot before any reader.
    unsafe { KERNEL_MMIO_GB }
}

fn kernel_stack_guards() -> [u64; 4] {
    // SAFETY: written once at boot before any reader.
    match unsafe { STACK_GUARDS } {
        Some(f) => f(),
        None => [0; 4],
    }
}

use crate::kernel::exec::scheduler::MAX_MODULES;

// ========================================================================
// AArch64 translation table constants (4KB granule)
// ========================================================================

/// Page/block size (4KB granule)
const PAGE_SIZE: usize = 4096;
/// Number of entries per page table level
const TABLE_ENTRIES: usize = 512;
/// L2 block size: 2MB (512 * 4KB)
const L2_BLOCK_SIZE: u64 = 2 * 1024 * 1024;
/// L1 block size: 1GB (512 * 2MB)
const L1_BLOCK_SIZE: u64 = 1024 * 1024 * 1024;

// Descriptor bits
const DESC_VALID: u64 = 1 << 0;
const DESC_TABLE: u64 = 1 << 1; // L1: table descriptor (not block)
const DESC_BLOCK: u64 = 0 << 1; // L1/L2: block descriptor (with VALID)

// Lower attributes (block/page descriptors)
const ATTR_IDX_SHIFT: u64 = 2; // AttrIndx[2:0] at bits [4:2]
const ATTR_NS: u64 = 1 << 5; // Non-secure
const AP_SHIFT: u64 = 6; // AP[2:1] at bits [7:6]
const SH_SHIFT: u64 = 8; // SH[1:0] at bits [9:8]
const AF: u64 = 1 << 10; // Access Flag
const _NG: u64 = 1 << 11; // Not Global (use ASID)

// AP values
/// EL1 RW, EL0 no access
const AP_EL1_RW: u64 = 0b00;
/// EL1 RW, EL0 RW
const AP_EL0_RW: u64 = 0b01;
/// EL1 RO, EL0 no access
const AP_EL1_RO: u64 = 0b10;
/// EL1 RO, EL0 RO
const AP_EL0_RO: u64 = 0b11;

// Shareability
const SH_ISH: u64 = 0b11; // Inner-shareable

// Upper attributes
const PXN: u64 = 1 << 53; // Privileged Execute-Never
const UXN: u64 = 1 << 54; // Unprivileged Execute-Never (EL0 XN)

// MAIR attribute indices (must match MAIR_EL1 setup)
const ATTR_IDX_NORMAL: u64 = 0;
const ATTR_IDX_DEVICE: u64 = 1;
const ATTR_IDX_NORMAL_NC: u64 = 2;

/// The ASID a module's translations are tagged with: its index + 1, so
/// ASID 0 stays the kernel's and no two modules share one. 16-bit ASIDs
/// (`TCR_EL1.AS`) hold every index the module ceiling allows; on a part
/// with 8-bit ASIDs, `build_table` refuses an index whose ASID does not fit.
const fn module_asid(module_idx: usize) -> u64 {
    module_idx as u64 + 1
}
const _: () = assert!(module_asid(MAX_MODULES - 1) <= 0xFFFF);

/// The largest ASID the part implements: `ID_AA64MMFR0_EL1.ASIDBits`
/// [7:4] is `0b0010` for 16 bits, `0b0000` for 8 (where `TCR_EL1.AS` is
/// RES0 and the upper ASID bits are ignored, so two modules whose indices
/// differ only above bit 7 would share TLB entries).
fn max_asid() -> u64 {
    let mmfr0: u64;
    // SAFETY: reading an ID register is side-effect free.
    unsafe {
        core::arch::asm!("mrs {}, id_aa64mmfr0_el1", out(reg) mmfr0, options(nomem, nostack))
    };
    if (mmfr0 >> 4) & 0xF == 0b0010 {
        0xFFFF
    } else {
        0xFF
    }
}

// ========================================================================
// Page table storage
// ========================================================================

/// Kernel L1 page table (covers entire VA space).
#[repr(C, align(4096))]
struct PageTable([u64; TABLE_ENTRIES]);

/// L2 page table (covers 1GB).
#[repr(C, align(4096))]
struct L2PageTable([u64; TABLE_ENTRIES]);

/// Per-module L2 page tables (one per module).
/// Each module gets a custom L2 table that maps only its allowed regions.
static mut MODULE_L2: [L2PageTable; MAX_MODULES] = {
    const EMPTY: L2PageTable = L2PageTable([0; TABLE_ENTRIES]);
    [EMPTY; MAX_MODULES]
};

/// Whether MMU isolation is enabled.
static mut ISOLATION_ENABLED: bool = false;

/// Per-module region info.
#[derive(Clone, Copy)]
struct ModuleRegions {
    code_base: u64,
    code_size: u64,
    state_base: u64,
    state_size: u64,
    heap_base: u64,
    heap_size: u64,
}

impl ModuleRegions {
    const fn empty() -> Self {
        Self {
            code_base: 0,
            code_size: 0,
            state_base: 0,
            state_size: 0,
            heap_base: 0,
            heap_size: 0,
        }
    }
}

static mut MODULE_REGION_INFO: [ModuleRegions; MAX_MODULES] = [ModuleRegions::empty(); MAX_MODULES];

// ========================================================================
// Helper functions
// ========================================================================

/// Align down to 2MB block boundary.
#[inline]
const fn align_down_2mb(addr: u64) -> u64 {
    addr & !(L2_BLOCK_SIZE - 1)
}

/// Align up to 2MB block boundary.
#[inline]
const fn align_up_2mb(addr: u64) -> u64 {
    (addr + L2_BLOCK_SIZE - 1) & !(L2_BLOCK_SIZE - 1)
}

/// L2 index for a given address.
#[inline]
const fn l2_index(addr: u64) -> usize {
    ((addr >> 21) & 0x1FF) as usize // bits [29:21]
}

/// L1 index for a given address.
#[inline]
const fn l1_index(addr: u64) -> usize {
    ((addr >> 30) & 0x1FF) as usize // bits [38:30]
}

/// Make a 2MB block descriptor.
fn make_block_desc(phys: u64, attr_idx: u64, ap: u64, xn_el0: bool, xn_el1: bool) -> u64 {
    let pxn = if xn_el1 { PXN } else { 0 };
    let uxn = if xn_el0 { UXN } else { 0 };
    (phys & !(L2_BLOCK_SIZE - 1))
        | DESC_VALID
        | DESC_BLOCK
        | (attr_idx << ATTR_IDX_SHIFT)
        | (ap << AP_SHIFT)
        | (SH_ISH << SH_SHIFT)
        | AF
        | _NG // Use ASID for TLB matching
        | pxn
        | uxn
}

/// Make an L1 table descriptor pointing to an L2 table.
fn make_table_desc(l2_addr: u64) -> u64 {
    (l2_addr & !0xFFF) | DESC_VALID | DESC_TABLE
}

/// Register module regions (called during module instantiation).
pub fn register_module_regions(
    module_idx: usize,
    code_base: u64,
    code_size: u64,
    state_ptr: *mut u8,
    state_size: usize,
    heap_ptr: *mut u8,
    heap_size: usize,
) {
    if module_idx >= MAX_MODULES {
        return;
    }
    // SAFETY: per-module write during instantiation; module_idx bounded.
    unsafe {
        MODULE_REGION_INFO[module_idx] = ModuleRegions {
            code_base,
            code_size,
            state_base: state_ptr as u64,
            state_size: state_size as u64,
            heap_base: if heap_ptr.is_null() {
                0
            } else {
                heap_ptr as u64
            },
            heap_size: if heap_ptr.is_null() {
                0
            } else {
                heap_size as u64
            },
        };
    }
}

/// Check if MMU isolation is enabled.
#[inline]
pub fn is_enabled() -> bool {
    // SAFETY: ISOLATION_ENABLED is a bool static; aligned read.
    unsafe { ISOLATION_ENABLED }
}

/// Enable or disable MMU isolation.
pub fn set_enabled(enabled: bool) {
    // SAFETY: ISOLATION_ENABLED is a bool static; sole writer is the
    // scheduler-thread `set_enabled` call.
    unsafe {
        ISOLATION_ENABLED = enabled;
    }
}

// ========================================================================
// EL1/EL0 transitions
// ========================================================================

/// The result of a protected call that could not be made (`-EFAULT`): a
/// fault, so the scheduler applies the module's policy. The module never
/// runs at EL1.
const EL0_FAIL_CLOSED: i32 = -14;

// ========================================================================
// L3 page tables
// ========================================================================

/// L3 page table (512 entries, each maps a 4KB page).
#[derive(Clone, Copy)]
#[repr(C, align(4096))]
struct L3PageTable([u64; TABLE_ENTRIES]);

/// Make a 4KB page descriptor.
fn make_page_desc(phys: u64, attr_idx: u64, ap: u64, xn_el0: bool, xn_el1: bool) -> u64 {
    let pxn = if xn_el1 { PXN } else { 0 };
    let uxn = if xn_el0 { UXN } else { 0 };
    (phys & !0xFFF)
        | DESC_VALID
        | (1 << 1) // bit 1 = page (not block) at L3
        | (attr_idx << ATTR_IDX_SHIFT)
        | (ap << AP_SHIFT)
        | (SH_ISH << SH_SHIFT)
        | AF
        | _NG
        | pxn
        | uxn
}

// ========================================================================
// EL0 isolation
// ========================================================================
//
// An EL1 → EL0 → EL1 round trip per call into a module declared
// `protection: isolated`, as a setjmp/longjmp-style coroutine across an
// exception:
//   * `enter`   — save the kernel's callee-saved registers, SP, LR, TTBR0
//                 and DAIF into the per-core control block, mask IRQ/FIQ
//                 at EL1, install the module's TTBR0/ASID, set ELR_EL1 =
//                 the entry point,
//                 SPSR_EL1 = EL0t with IRQs unmasked (D, A, F masked),
//                 SP_EL0 = the module's guarded stack, x0–x7 = the
//                 arguments, LR = the trampoline's return veneer, scrub
//                 every other register, then `eret`.
//   * EL0       — the entry point runs unprivileged under the module's
//                 page table and returns into the return veneer, which
//                 executes `svc #RETURN`.
//   * vector    — the lower-EL synchronous vector (`exception.rs`)
//                 branches to `fluxor_el0_lower_sync_vec` below, which
//                 decodes ESR_EL1.EC: an SVC from its own veneer is a
//                 gateway op or the return carrying the result in x0; any
//                 other SVC, or a data/instruction abort, records
//                 ESR/FAR/ELR and ends the call as a fault.
//   * `resume`  — restore the kernel's TTBR0/DAIF/SP/registers and `ret`
//                 to the saved kernel LR, so `enter` "returns" the
//                 outcome. A fault never `eret`s back to EL0, so an
//                 illegal access is a one-shot module fault, never a
//                 re-faulting core.
//
// Liveness: EL0 runs with IRQs unmasked. A lower-EL IRQ is served under
// the kernel's own table and, if the module has run past its deadline,
// forces it out through `resume` — a runaway EL0 loop costs its deadline,
// not its core.
//
// The kernel is reached only through the trampoline page's veneers: each
// is `svc #op; ret`, and the gateway `SyscallTable` handed to the module
// points at them, so an unmodified module runs here. The kernel serves a
// veneer's trap through `kernel::module::gateway`, which authorises every
// pointer, handle and opcode before anything is dereferenced.
pub mod el0 {
    use super::{
        make_block_desc, make_page_desc, module_asid, L3PageTable, PageTable, AP_EL0_RO, AP_EL0_RW,
        AP_EL1_RW, ATTR_IDX_DEVICE, ATTR_IDX_NORMAL, DESC_TABLE, DESC_VALID, L1_BLOCK_SIZE,
        L2_BLOCK_SIZE, MODULE_REGION_INFO, TABLE_ENTRIES,
    };
    use crate::arch::aarch64::exception::MAX_CORES;
    use crate::arch::aarch64::{cpu, timer};
    use crate::arch::atomic::{AtomicBool, AtomicUsize, Ordering};

    // `DEVICE_RANGES`: the blocks a device window may be granted in,
    // generated at build time from the silicon's `[isolation]` section.
    include!(concat!(env!("OUT_DIR"), "/isolation_generated.rs"));

    /// L3 tables per isolated module. Each maps one 2 MB window at 4 KB
    /// granularity; one per distinct 2 MB-aligned window the module's
    /// regions (code, state, heap, stack, trampoline) and the kernel
    /// stack guards touch.
    const MAX_L3: usize = 16;
    /// The most gigabytes of low DRAM a module table can carry EL1-only as
    /// the kernel base: the L2 tables are provisioned for this many.
    pub(super) const KERNEL_BASE_GB_MAX: usize = 3;

    /// GBs of low DRAM identity-mapped EL1-only into every module table
    /// as the kernel base (so vectors / handler / kernel data are
    /// reachable at EL1 while TTBR0 holds the module table): the
    /// platform's figure (`configure`), enough to cover the kernel
    /// image, BSS, arenas, stacks and the modules blob. Module EL0
    /// regions are carved on top.
    fn kernel_base_gb() -> usize {
        super::KERNEL_BASE_GB.load(Ordering::Relaxed)
    }

    /// 4 KB page size.
    const PAGE: u64 = 4096;
    /// EL0 stack usable size (grows down toward the guard page).
    const EL0_STACK_BYTES: u64 = super::ISOLATED_STACK_BYTES as u64;
    /// Per-isolated-module stack slab: one guard page + the EL0 stack,
    /// 4 KB-aligned. Page 0 is left unmapped as the guard page; the stack
    /// occupies the pages immediately above it. Mapped at 4 KB granularity
    /// (`map_4k` carves it out of the kernel base), so it needs only page
    /// alignment.
    const STACK_SLAB_BYTES: usize = 4096 + super::ISOLATED_STACK_BYTES; // guard page + stack
    /// Pages of a stack slab.
    const STACK_SLAB_PAGES: usize = STACK_SLAB_BYTES / 4096;

    // ---- Per-core EL0 control block ------------------------------------
    //
    // Field byte offsets are pinned here AND used as literal immediates
    // in the assembly below. The `const _: () = assert!` block keeps the
    // two in sync — change a field, the build breaks until the asm and
    // the asserts agree.
    #[repr(C, align(64))]
    struct El0ControlBlock {
        kernel_sp: u64,     // 0
        kernel_lr: u64,     // 8
        kernel_ttbr0: u64,  // 16
        kernel_daif: u64,   // 24
        saved_x19: u64,     // 32
        saved_x20: u64,     // 40
        saved_x21: u64,     // 48
        saved_x22: u64,     // 56
        saved_x23: u64,     // 64
        saved_x24: u64,     // 72
        saved_x25: u64,     // 80
        saved_x26: u64,     // 88
        saved_x27: u64,     // 96
        saved_x28: u64,     // 104
        saved_x29: u64,     // 112
        fault_esr: u64,     // 120
        fault_far: u64,     // 128
        fault_elr: u64,     // 136
        active: u32,        // 144
        fault_pending: u32, // 148  (0=none, 1=abort, 2=bad-svc, 3=deadline)
        outcome: i32,       // 152
        module_idx: u32,    // 156  (the gateway's caller)
        // Callee-saved FP/SIMD (v8-v15), full 128-bit, preserved across the
        // EL0 round-trip for the kernel caller.
        saved_v8: [u64; 2],  // 160
        saved_v9: [u64; 2],  // 176
        saved_v10: [u64; 2], // 192
        saved_v11: [u64; 2], // 208
        saved_v12: [u64; 2], // 224
        saved_v13: [u64; 2], // 240
        saved_v14: [u64; 2], // 256
        saved_v15: [u64; 2], // 272
        module_ttbr0: u64,   // 288  (restored after a gateway op)
        gate_elr: u64,       // 296  (the module's ELR/SPSR across a gateway op,
        gate_spsr: u64,      // 304   which IRQs taken during it overwrite)
        gate_x18: u64,       // 312  (the module's x18/x30 across a gateway op)
        gate_x30: u64,       // 320
        deadline: u64,       // 328  (counter value at which the entry is forced out; 0 = none)
        _pad: [u8; 48],      // 336 → 384
    }

    const CB_SIZE: usize = 384;

    const _: () = {
        assert!(core::mem::size_of::<El0ControlBlock>() == CB_SIZE);
        assert!(core::mem::offset_of!(El0ControlBlock, kernel_sp) == 0);
        assert!(core::mem::offset_of!(El0ControlBlock, kernel_lr) == 8);
        assert!(core::mem::offset_of!(El0ControlBlock, kernel_ttbr0) == 16);
        assert!(core::mem::offset_of!(El0ControlBlock, kernel_daif) == 24);
        assert!(core::mem::offset_of!(El0ControlBlock, saved_x19) == 32);
        assert!(core::mem::offset_of!(El0ControlBlock, saved_x29) == 112);
        assert!(core::mem::offset_of!(El0ControlBlock, fault_esr) == 120);
        assert!(core::mem::offset_of!(El0ControlBlock, fault_far) == 128);
        assert!(core::mem::offset_of!(El0ControlBlock, fault_elr) == 136);
        assert!(core::mem::offset_of!(El0ControlBlock, active) == 144);
        assert!(core::mem::offset_of!(El0ControlBlock, fault_pending) == 148);
        assert!(core::mem::offset_of!(El0ControlBlock, outcome) == 152);
        assert!(core::mem::offset_of!(El0ControlBlock, module_idx) == 156);
        assert!(core::mem::offset_of!(El0ControlBlock, saved_v8) == 160);
        assert!(core::mem::offset_of!(El0ControlBlock, saved_v15) == 272);
        assert!(core::mem::offset_of!(El0ControlBlock, module_ttbr0) == 288);
        assert!(core::mem::offset_of!(El0ControlBlock, gate_elr) == 296);
        assert!(core::mem::offset_of!(El0ControlBlock, gate_spsr) == 304);
        assert!(core::mem::offset_of!(El0ControlBlock, gate_x18) == 312);
        assert!(core::mem::offset_of!(El0ControlBlock, gate_x30) == 320);
        assert!(core::mem::offset_of!(El0ControlBlock, deadline) == 328);
    };

    /// Bytes of each core's fault stack (`fluxor_el1_catch`).
    const EL1_FAULT_STACK_BYTES: usize = 8192;

    /// The stack the fail-stop EL1 fault path dumps on, one per core, so a
    /// fault that is itself a kernel stack overflow can still be reported.
    #[repr(C, align(16))]
    struct FaultStacks([[u8; EL1_FAULT_STACK_BYTES]; MAX_CORES]);
    #[no_mangle]
    static mut EL1_FAULT_STACKS: FaultStacks = FaultStacks([[0; EL1_FAULT_STACK_BYTES]; MAX_CORES]);

    /// Per-core control blocks. `#[no_mangle]` so the assembly can
    /// `adrp`/`add` the array base. Indexed by core id (0..MAX_CORES).
    #[no_mangle]
    static mut EL0_CBS: [El0ControlBlock; MAX_CORES] = {
        const Z: El0ControlBlock = El0ControlBlock {
            kernel_sp: 0,
            kernel_lr: 0,
            kernel_ttbr0: 0,
            kernel_daif: 0,
            saved_x19: 0,
            saved_x20: 0,
            saved_x21: 0,
            saved_x22: 0,
            saved_x23: 0,
            saved_x24: 0,
            saved_x25: 0,
            saved_x26: 0,
            saved_x27: 0,
            saved_x28: 0,
            saved_x29: 0,
            fault_esr: 0,
            fault_far: 0,
            fault_elr: 0,
            active: 0,
            fault_pending: 0,
            outcome: 0,
            module_idx: 0,
            saved_v8: [0; 2],
            saved_v9: [0; 2],
            saved_v10: [0; 2],
            saved_v11: [0; 2],
            saved_v12: [0; 2],
            saved_v13: [0; 2],
            saved_v14: [0; 2],
            saved_v15: [0; 2],
            module_ttbr0: 0,
            gate_elr: 0,
            gate_spsr: 0,
            gate_x18: 0,
            gate_x30: 0,
            deadline: 0,
            _pad: [0; 48],
        };
        [Z; MAX_CORES]
    };

    // ---- Isolation slots ------------------------------------------------
    //
    // A slot holds one isolated module's translation tables. The slots are
    // the `isolated_slots` pool: sized at boot from the plan and carved from
    // DRAM (`kernel::mem::zone`), never a compiled array. The tables may sit
    // anywhere the kernel maps — the walker reads them by address — but a
    // module's EL0 memory must lie in the kernel base its table maps, so its
    // stack is pages of the state arena of its own (`kernel::mem::arena`)
    // for as long as it holds the slot.
    #[repr(C, align(4096))]
    struct IsoL2([u64; TABLE_ENTRIES]);

    /// One slot's tables. The module table is a full EL1 identity map of
    /// low DRAM (so exception vectors / handler code / `EL0_CBS` / kernel
    /// channel code+data are reachable at EL1 while TTBR0 holds it) with the
    /// module's own regions carved to EL0 access at 4 KB.
    #[repr(C, align(4096))]
    struct IsoTables {
        l1: PageTable,
        /// One L2 per kernel-base GB (`KERNEL_BASE_GB`), indexed by the
        /// 1 GB (L1) index.
        l2: [IsoL2; KERNEL_BASE_GB_MAX],
        /// The L2 for the gigabyte the module's device window lies in. A
        /// window is one peripheral block, so it never spans two gigabytes.
        dev_l2: IsoL2,
        l3: [L3PageTable; MAX_L3],
    }

    /// One slot's bookkeeping.
    struct IsoSlot {
        /// The module holding the slot, `usize::MAX` when free. Claimed at
        /// registration, released at teardown.
        owner: AtomicUsize,
        /// The table is complete and published: `enter` may use it.
        built: bool,
        /// The device gigabyte's L1 index, `usize::MAX` for none.
        dev_gb: usize,
        /// L3 tables committed, and the 2 MB window (`l1<<9 | l2`) each maps.
        l3_used: usize,
        l3_key: [u32; MAX_L3],
        /// The EL0 stack slab (guard page + stack) while the slot is held.
        stack: *mut u8,
        /// SP_EL0 top (computed in `build_table`).
        sp_top: u64,
        /// Clean-call counter for the confirmation log.
        ok_count: u32,
    }

    /// The carved slot pool: tables and bookkeeping, `SLOT_COUNT` of each.
    static mut SLOT_TABLES: *mut IsoTables = core::ptr::null_mut();
    static mut SLOT_INFO: *mut IsoSlot = core::ptr::null_mut();
    static SLOT_COUNT: AtomicUsize = AtomicUsize::new(0);

    /// Slots in the pool.
    fn slot_count() -> usize {
        SLOT_COUNT.load(Ordering::Acquire)
    }

    /// Slot `slot`'s tables.
    ///
    /// # Safety
    /// `slot < slot_count()`; the setup path is the only writer, and the
    /// step path reads a published slot's tables only.
    unsafe fn tables(slot: usize) -> &'static mut IsoTables {
        // SAFETY: the caller's contract; the block holds `slot_count()`.
        unsafe { &mut *SLOT_TABLES.add(slot) }
    }

    /// Slot `slot`'s bookkeeping.
    ///
    /// # Safety
    /// As [`tables`].
    unsafe fn info(slot: usize) -> &'static mut IsoSlot {
        // SAFETY: the caller's contract.
        unsafe { &mut *SLOT_INFO.add(slot) }
    }

    /// Size the slot pool to `n` slots: carved from DRAM, zeroed, every slot
    /// free. A pool already large enough is kept. `Err` when the carve
    /// cannot hold it.
    ///
    /// # Safety
    /// Graph preparation: no module is isolated and secondary cores are
    /// parked.
    pub unsafe fn size_slots(n: usize) -> Result<(), crate::kernel::mem::table::TableError> {
        if n <= slot_count() {
            return Ok(());
        }
        let tb = n * core::mem::size_of::<IsoTables>();
        let ib = n * core::mem::size_of::<IsoSlot>();
        use crate::kernel::mem::table::TableError;
        let t = crate::kernel::mem::zone::carve(tb, core::mem::align_of::<IsoTables>())
            .ok_or(TableError::NoMemory)?;
        let Some(i) = crate::kernel::mem::zone::carve(ib, core::mem::align_of::<IsoSlot>()) else {
            // SAFETY: the block just carved, unused.
            unsafe { crate::kernel::mem::zone::retire(t, tb) };
            return Err(TableError::NoMemory);
        };
        let old = slot_count();
        // SAFETY: the caller's contract; the old blocks are unused.
        unsafe {
            if old > 0 {
                crate::kernel::mem::zone::retire(
                    SLOT_TABLES.cast(),
                    old * core::mem::size_of::<IsoTables>(),
                );
                crate::kernel::mem::zone::retire(
                    SLOT_INFO.cast(),
                    old * core::mem::size_of::<IsoSlot>(),
                );
            }
            SLOT_TABLES = t.cast();
            SLOT_INFO = i.cast();
            for k in 0..n {
                core::ptr::write(
                    SLOT_INFO.add(k),
                    IsoSlot {
                        owner: AtomicUsize::new(usize::MAX),
                        built: false,
                        dev_gb: usize::MAX,
                        l3_used: 0,
                        l3_key: [0; MAX_L3],
                        stack: core::ptr::null_mut(),
                        sp_top: 0,
                        ok_count: 0,
                    },
                );
            }
        }
        SLOT_COUNT.store(n, Ordering::Release);
        Ok(())
    }

    /// Slots held now.
    pub fn slots_in_use() -> usize {
        // SAFETY: each index below `slot_count()` is an initialised slot.
        (0..slot_count())
            .filter(|&k| unsafe { info(k) }.owner.load(Ordering::Acquire) != usize::MAX)
            .count()
    }

    /// Slots free now.
    pub fn free_slots() -> usize {
        slot_count() - slots_in_use()
    }

    /// The trampoline page, mapped RO+X at EL0 in every isolated module's
    /// table. Words `2·op, 2·op+1` are op `op`'s veneer, `svc #op; ret`,
    /// for every gateway op; then the return veneer `svc #RETURN; b .`,
    /// which `module_*` entry points return into; then, at
    /// [`GATEWAY_TABLE_OFFSET`], the `SyscallTable` a gated module is
    /// handed, whose entries point at the veneers. Nothing else in the
    /// page — no kernel `.text` or data is reachable from EL0.
    #[repr(C, align(4096))]
    struct TrampPage([u32; 1024]);
    #[no_mangle]
    static mut FLUXOR_EL0_TRAMP: TrampPage = {
        let mut p = [0u32; 1024];
        let mut op = 0;
        while op < GATEWAY_OPS {
            p[2 * op] = 0xD400_0001 | ((op as u32) << 5); // svc #op
            p[2 * op + 1] = 0xD65F_03C0; // ret
            op += 1;
        }
        p[2 * RETURN_OP] = 0xD400_0001 | ((RETURN_OP as u32) << 5); // svc #RETURN
        p[2 * RETURN_OP + 1] = 0x1400_0000; // b . (never reached)
        TrampPage(p)
    };
    static TRAMP_READY: AtomicBool = AtomicBool::new(false);
    /// Gateway operations with a veneer; the op is the SVC immediate.
    const GATEWAY_OPS: usize = crate::kernel::module::gateway::op::COUNT as usize;
    /// The return veneer's op.
    const RETURN_OP: usize = crate::kernel::module::gateway::op::RETURN as usize;
    /// Byte offset of the gateway `SyscallTable` in the trampoline page.
    const GATEWAY_TABLE_OFFSET: usize = 256;
    const _: () = assert!(8 * (RETURN_OP + 1) <= GATEWAY_TABLE_OFFSET);

    /// Maps a scheduler module index → isolated slot, or `usize::MAX` if
    /// not isolated. A slot's `built` gates `enter`.
    static mut MOD_TO_SLOT: [usize; super::MAX_MODULES] = [usize::MAX; super::MAX_MODULES];
    /// Clean calls logged unconditionally from a slot's first.
    const EL0_OK_LOG_FIRST: u32 = 64;
    /// The confirmation period after the first `EL0_OK_LOG_FIRST`. Small
    /// enough that a rarely scheduled isolated module still logs one within
    /// a reasonable window.
    const EL0_OK_LOG_EVERY: u32 = 256;

    #[inline]
    fn cur_core() -> usize {
        let id = crate::kernel::sys::hal::core_id();
        if id < MAX_CORES {
            id
        } else {
            0
        }
    }

    /// Has the current module index got a usable isolated page table?
    pub fn is_isolated(module_idx: usize) -> bool {
        if module_idx >= super::MAX_MODULES {
            return false;
        }
        // SAFETY: scheduler-thread reads; arrays are boot/instantiation
        // populated and only read on the step path.
        unsafe {
            let slot = MOD_TO_SLOT[module_idx];
            slot < slot_count() && info(slot).built
        }
    }

    /// Reset all isolated-module bookkeeping. Called from
    /// `prepare_graph` so a reconfigure starts from a clean slate.
    pub fn reset() {
        // SAFETY: scheduler-thread-only, called while secondary cores are
        // parked during reconfigure. Indexed writes through raw pointers
        // (no `&mut` to the statics) match the file's static-access idiom.
        unsafe {
            let m = core::ptr::addr_of_mut!(MOD_TO_SLOT);
            for i in 0..super::MAX_MODULES {
                (*m)[i] = usize::MAX;
            }
            // Every slot free: the state arena the stacks came from is
            // emptied by the same rebuild (`loader::reset_state_arena`).
            for k in 0..slot_count() {
                let slot = info(k);
                slot.built = false;
                slot.ok_count = 0;
                slot.stack = core::ptr::null_mut();
                slot.owner.store(usize::MAX, Ordering::Relaxed);
            }
            // Clear all per-module region records; instantiation re-sets
            // them for the new graph.
            let ri = core::ptr::addr_of_mut!(MODULE_REGION_INFO);
            for i in 0..super::MAX_MODULES {
                (*ri)[i] = super::ModuleRegions::empty();
            }
            // Invalidate every stage-1 EL1&0 translation, inner-shareable,
            // before the graph rebuilds. A module's ASID is its index + 1,
            // so a graph that reuses an index would otherwise find the
            // previous graph's EL0 entries for that ASID in the TLB — stale,
            // and a cross-graph information leak. Cores are parked during a
            // reconfigure, so one broadcast invalidate suffices.
            core::arch::asm!(
                "dsb ishst",
                "tlbi vmalle1is",
                "dsb ish",
                "isb",
                options(nostack, preserves_flags),
            );
        }
    }

    /// One-time publish of the trampoline page: fill in the gateway
    /// `SyscallTable` (the veneers' absolute addresses are known only at
    /// run time), then clean the D-cache and invalidate the I-cache over
    /// the veneers to the point of unification, so EL0 fetches the
    /// instructions the image carried as data.
    unsafe fn ensure_trampoline() {
        if TRAMP_READY.swap(true, Ordering::AcqRel) {
            return;
        }
        let base = core::ptr::addr_of!(FLUXOR_EL0_TRAMP) as usize;
        let veneer = |op: u32| base + 8 * op as usize;
        use crate::kernel::module::gateway::op;
        // SAFETY: each veneer is `svc #op; ret`, called with the slot's
        // own C signature; the kernel serves the trap with the same
        // arguments the slot declares.
        let table = unsafe {
            crate::abi::SyscallTable {
                version: crate::abi::ABI_VERSION,
                channel_read: core::mem::transmute::<
                    usize,
                    unsafe extern "C" fn(i32, *mut u8, usize) -> i32,
                >(veneer(op::CHANNEL_READ)),
                channel_write: core::mem::transmute::<
                    usize,
                    unsafe extern "C" fn(i32, *const u8, usize) -> i32,
                >(veneer(op::CHANNEL_WRITE)),
                channel_poll: core::mem::transmute::<usize, unsafe extern "C" fn(i32, u32) -> i32>(
                    veneer(op::CHANNEL_POLL),
                ),
                heap_alloc: core::mem::transmute::<usize, unsafe extern "C" fn(u32) -> *mut u8>(
                    veneer(op::HEAP_ALLOC),
                ),
                heap_free: core::mem::transmute::<usize, unsafe extern "C" fn(*mut u8)>(veneer(
                    op::HEAP_FREE,
                )),
                heap_realloc: core::mem::transmute::<
                    usize,
                    unsafe extern "C" fn(*mut u8, u32) -> *mut u8,
                >(veneer(op::HEAP_REALLOC)),
                provider_open: core::mem::transmute::<
                    usize,
                    unsafe extern "C" fn(u32, u32, *const u8, usize) -> i32,
                >(veneer(op::PROVIDER_OPEN)),
                provider_call: core::mem::transmute::<
                    usize,
                    unsafe extern "C" fn(i32, u32, *mut u8, usize, *mut u8, usize) -> i32,
                >(veneer(op::PROVIDER_CALL)),
                provider_query: core::mem::transmute::<
                    usize,
                    unsafe extern "C" fn(i32, u32, *mut u8, usize) -> i32,
                >(veneer(op::PROVIDER_QUERY)),
                provider_close: core::mem::transmute::<usize, unsafe extern "C" fn(i32) -> i32>(
                    veneer(op::PROVIDER_CLOSE),
                ),
                channel_peek: core::mem::transmute::<
                    usize,
                    unsafe extern "C" fn(i32, *mut u8, usize) -> i32,
                >(veneer(op::CHANNEL_PEEK)),
                channel_discard: core::mem::transmute::<
                    usize,
                    unsafe extern "C" fn(i32, usize) -> i32,
                >(veneer(op::CHANNEL_DISCARD)),
                // A word the kernel writes cannot be both mapped read-only
                // to EL0 and kept current; the SDK treats null as "ask".
                telemetry_enabled: core::ptr::null(),
            }
        };
        core::ptr::write(
            (base + GATEWAY_TABLE_OFFSET) as *mut crate::abi::SyscallTable,
            table,
        );
        // Step by the smallest cache line either cache has (CTR_EL0
        // DminLine [19:16], IminLine [3:0], log2 of words).
        let ctr: u64;
        core::arch::asm!("mrs {}, ctr_el0", out(reg) ctr, options(nomem, nostack));
        let dline = 4usize << ((ctr >> 16) & 0xF);
        let iline = 4usize << (ctr & 0xF);
        let stride = dline.min(iline);
        let mut line = base;
        while line < base + GATEWAY_TABLE_OFFSET {
            core::arch::asm!(
                "dc cvau, {p}",
                "dsb ish",
                "ic ivau, {p}",
                p = in(reg) line,
                options(nostack, preserves_flags),
            );
            line += stride;
        }
        core::arch::asm!("dsb ish", "isb", options(nostack, preserves_flags));
    }

    /// The gateway `SyscallTable` in the trampoline page.
    pub fn gateway_table() -> *const crate::abi::SyscallTable {
        // SAFETY: publishes the page once; afterwards only its address.
        unsafe { ensure_trampoline() };
        (core::ptr::addr_of!(FLUXOR_EL0_TRAMP) as usize + GATEWAY_TABLE_OFFSET) as *const _
    }

    /// Claim an isolated slot for `module_idx` and build its page table
    /// from the regions registered in `MODULE_REGION_INFO` (code, state,
    /// heap), plus a guarded EL0 stack and the trampoline page. Called at
    /// registration, before any of the module's code runs; `false` fails
    /// the load closed.
    pub fn build_table(module_idx: usize) -> bool {
        if module_idx >= super::MAX_MODULES {
            return false;
        }
        // SAFETY: registration runs on the setup path; the claimed slot's
        // tables are this call's alone until it is published.
        unsafe {
            ensure_trampoline();
            let r = MODULE_REGION_INFO[module_idx];
            if r.code_size == 0 || r.state_size == 0 {
                crate::warn!(
                    "[el0] module {module_idx}: code/state region missing; cannot isolate"
                );
                return false;
            }
            // Page-isolation invariant: every mapping rounds out to whole
            // 4 KiB pages, so an EL0-RW region that is not itself
            // page-aligned and page-sized would drag a neighbour — kernel
            // data or another module's state — into the module's reach.
            // `loader::alloc_isolated` makes state and heap page-clean;
            // this refuses anything that is not, before claiming a slot.
            let page_clean = |base: u64, size: u64| -> bool {
                size == 0 || (base & (PAGE - 1) == 0 && size & (PAGE - 1) == 0)
            };
            if !page_clean(r.state_base, r.state_size) || !page_clean(r.heap_base, r.heap_size) {
                crate::error!(
                    "[el0] module {module_idx}: REFUSING isolation — an EL0-RW region is not \
                     page-aligned/page-sized (state 0x{:x}+{} heap 0x{:x}+{})",
                    r.state_base,
                    r.state_size,
                    r.heap_base,
                    r.heap_size,
                );
                return false;
            }
            // Code is EL0-RO; a region that is not page-aligned exposes
            // neighbouring module code read-only, never writable.
            if !page_clean(r.code_base, r.code_size) {
                crate::warn!(
                    "[el0] module {module_idx}: code region 0x{:x}+{} not page-aligned — \
                     adjacent module code is EL0-readable (RO)",
                    r.code_base,
                    r.code_size,
                );
            }
            if module_asid(module_idx) > super::max_asid() {
                crate::error!(
                    "[el0] module {module_idx}: ASID {} exceeds the part's ASID width; \
                     cannot isolate",
                    module_asid(module_idx)
                );
                return false;
            }
            let Some(slot) = (0..slot_count()).find(|&k| {
                info(k)
                    .owner
                    .compare_exchange(usize::MAX, module_idx, Ordering::AcqRel, Ordering::Relaxed)
                    .is_ok()
            }) else {
                crate::warn!(
                    "[el0] module {module_idx}: no isolated slot free ({} slots)",
                    slot_count()
                );
                return false;
            };
            // The stack: zeroed pages of the state arena of its own, so none
            // of a previous module's frames survive into it.
            let Some(slab) = crate::kernel::mem::arena::STATE.alloc(
                STACK_SLAB_PAGES * crate::kernel::mem::arena::PAGE,
                crate::kernel::mem::arena::PAGE,
                crate::kernel::mem::arena::Owner::Kernel,
            ) else {
                crate::warn!("[el0] module {module_idx}: no isolated pages for its stack");
                info(slot).owner.store(usize::MAX, Ordering::Release);
                return false;
            };
            info(slot).stack = slab;

            // Fresh tables for this slot.
            core::ptr::write_bytes(
                core::ptr::addr_of_mut!(*tables(slot)).cast::<u8>(),
                0,
                core::mem::size_of::<IsoTables>(),
            );
            info(slot).l3_used = 0;
            info(slot).dev_gb = usize::MAX;

            // Seed the kernel EL1-only identity base so the vectors and
            // the trap path are reachable at EL1 while this table is
            // live; EL0 has no access to any of it (AP_EL1_RW).
            seed_kernel_base(slot);

            // Carve the module's regions to EL0 access at 4 KB. Every
            // region must map completely, or the table is not published.
            let mut mapped = true;
            let tramp = core::ptr::addr_of!(FLUXOR_EL0_TRAMP) as u64;
            let slab = slab as u64;
            let stack_lo = slab + PAGE; // first mapped page (guard = slab..slab+PAGE)
            mapped &= map_region(slot, r.code_base, r.code_size, AP_EL0_RO, false); // RO + X
            mapped &= map_region(slot, r.state_base, r.state_size, AP_EL0_RW, true); // RW + XN
            if r.heap_size > 0 {
                mapped &= map_region(slot, r.heap_base, r.heap_size, AP_EL0_RW, true);
            }
            // Trampoline page: RO + X at EL0.
            mapped &= map_region(slot, tramp, PAGE, AP_EL0_RO, false);
            // The programs the node image carries for this instance, EL0
            // read-only and never executable. The loader admits a
            // section only when each owner's programs share one region
            // that starts on a page and ends before the page the next
            // owner's starts on, so the mapping, rounded up to whole
            // pages, reaches its own programs and their padding only. A
            // region not on a page boundary would expose the page before
            // it, and fails the table closed.
            if let Some((base, len)) =
                crate::kernel::exec::scheduler::module_program_region(module_idx)
            {
                let base = base as usize as u64;
                if base & (PAGE - 1) != 0 {
                    crate::error!(
                        "[el0] module {module_idx}: program region 0x{base:x} is not page-aligned"
                    );
                    mapped = false;
                } else {
                    mapped &= map_region(slot, base, len as u64, AP_EL0_RO, true);
                }
            }
            // The device window the graph granted: its peripheral's
            // registers, Device memory, EL0 RW and never executable.
            if let Some((wb, wz)) = crate::kernel::exec::scheduler::module_device_window(module_idx)
            {
                mapped &= map_device(slot, module_idx, wb, wz as u64);
            }
            // EL0 stack above an unmapped guard page.
            mapped &= map_region(slot, stack_lo, EL0_STACK_BYTES, AP_EL0_RW, true);
            info(slot).sp_top = stack_lo + EL0_STACK_BYTES; // grows down
                                                            // The kernel stacks' guard pages stay unmapped under this
                                                            // table too: the kernel runs on them while serving this
                                                            // module's traps and interrupts.
            for guard in super::kernel_stack_guards() {
                mapped &= unmap_4k(slot, guard);
            }

            if !mapped {
                crate::error!(
                    "[el0] module {module_idx}: page-table build INCOMPLETE (region out of \
                     window or L3 pool exhausted) — refusing to publish (fail closed)"
                );
                release_slot(slot);
                return false;
            }

            // Publish: descriptors visible to the walker (`dsb ishst`),
            // then invalidate the EL1&0 regime on every core, so no entry
            // or walk cached under this module's ASID by an earlier holder
            // of the index survives.
            let asid = module_asid(module_idx);
            core::arch::asm!(
                "dsb ishst",
                "tlbi aside1is, {a}",
                "dsb ish",
                "isb",
                a = in(reg) asid << 48,
                options(nostack, preserves_flags),
            );
            MOD_TO_SLOT[module_idx] = slot;
            info(slot).built = true;
            info(slot).ok_count = 0;
            let level = if crate::kernel::exec::scheduler::module_owner(module_idx).is_node() {
                crate::kernel::sys::log::Level::Info
            } else {
                crate::kernel::sys::log::Level::Debug
            };
            crate::log!(
                level,
                "[el0] module {module_idx} isolated slot={slot} \
                 code=0x{:x}+{} state=0x{:x}+{} sp_top=0x{:x}",
                r.code_base,
                r.code_size,
                r.state_base,
                r.state_size,
                info(slot).sp_top
            );
            crate::kernel::module::gateway::set_stack(
                module_idx,
                crate::kernel::module::gateway::Region {
                    base: stack_lo as usize,
                    len: EL0_STACK_BYTES as usize,
                },
            );
            true
        }
    }

    /// Release `module_idx`'s slot at teardown, so a later module can be
    /// isolated in its place.
    pub fn release(module_idx: usize) {
        if module_idx >= super::MAX_MODULES {
            return;
        }
        // SAFETY: teardown runs with the module no longer stepping.
        unsafe {
            let slot = MOD_TO_SLOT[module_idx];
            if slot >= slot_count() {
                return;
            }
            MOD_TO_SLOT[module_idx] = usize::MAX;
            release_slot(slot);
            // The module's ASID must not resolve to its old pages.
            let asid = module_asid(module_idx);
            core::arch::asm!(
                "dsb ishst",
                "tlbi aside1is, {a}",
                "dsb ish",
                "isb",
                a = in(reg) asid << 48,
                options(nostack, preserves_flags),
            );
        }
    }

    /// Free slot `slot`: its stack back to the isolated page pool (zeroed),
    /// then the slot itself.
    ///
    /// # Safety
    /// `slot < slot_count()`, and no core runs under its table.
    unsafe fn release_slot(slot: usize) {
        // SAFETY: the caller's contract.
        let s = unsafe { info(slot) };
        s.built = false;
        if !s.stack.is_null() {
            // SAFETY: the slab the state arena gave this slot, referenced by
            // nothing once the module is out.
            unsafe {
                crate::kernel::mem::arena::STATE
                    .free(s.stack, STACK_SLAB_PAGES * crate::kernel::mem::arena::PAGE)
            };
            s.stack = core::ptr::null_mut();
        }
        s.owner.store(usize::MAX, Ordering::Release);
    }

    /// Identity-map `[base, base+size)` into slot `slot`'s tables at
    /// 4 KB granularity with the given access perms. `phys == va`
    /// (the kernel runs on an identity map). Returns `false` if ANY page
    /// failed to map — the caller must treat a partial region as a build
    /// failure (do not publish the table).
    #[must_use]
    unsafe fn map_region(slot: usize, base: u64, size: u64, ap: u64, xn_el0: bool) -> bool {
        if size == 0 {
            return true;
        }
        let start = base & !(PAGE - 1);
        let end = (base + size + PAGE - 1) & !(PAGE - 1);
        let mut va = start;
        let mut ok = true;
        while va < end {
            // Map every page even after a failure (so the warning log names
            // all unmappable pages), but remember that the region is partial.
            ok &= map_4k(slot, va, ap, xn_el0);
            va += PAGE;
        }
        ok
    }

    /// Seed the module table with a kernel EL1-only identity map of the
    /// first `KERNEL_BASE_GB` of DRAM: 1 GB blocks, EL1 RW + executable
    /// (PXN=0 so the exception vectors / handler run), EL0 no-access
    /// (AP_EL1_RW) + UXN. Module EL0 regions are carved on top by
    /// `map_4k`, which splits the enclosing block into a table while
    /// preserving these EL1 attrs for the surrounding (kernel) pages.
    unsafe fn seed_kernel_base(slot: usize) {
        for gb in 0..kernel_base_gb() {
            let phys = (gb as u64) * L1_BLOCK_SIZE;
            // make_block_desc(phys, attr, ap, xn_el0, xn_el1):
            //   AP_EL1_RW → EL0 no access; xn_el0=true (UXN); xn_el1=false
            //   (PXN=0, EL1 may execute kernel code/vectors).
            tables(slot).l1.0[gb] = make_block_desc(phys, ATTR_IDX_NORMAL, AP_EL1_RW, true, false);
        }
        seed_kernel_mmio(slot);
    }

    /// Install EL1-only Device blocks for the platform's kernel MMIO
    /// gigabytes (`configure`: the apertures the kernel touches at EL1
    /// while a module's TTBR0 is live — the GIC on the IRQ path, the
    /// console for a fault dump) into a module table's L1, so EL1
    /// trap/IRQ handlers can reach MMIO under the module regime. Mirrors
    /// the boot table's device blocks but EL1-only (`AP_EL1_RW`, no EL0
    /// access), so an isolated module still cannot reach MMIO — only the
    /// kernel servicing its trap can. WITHOUT this, any EL1 fault taken
    /// while the module table is installed (or the IRQ handler / svc1
    /// dispatch) hits an unmapped device and recurses into a silent
    /// translation-fault loop.
    unsafe fn seed_kernel_mmio(slot: usize) {
        for &gb in super::kernel_mmio_gb().iter() {
            let phys = (gb as u64) * L1_BLOCK_SIZE;
            // Device-nGnRE, EL1 RW, EL0 no-access, XN at both ELs.
            tables(slot).l1.0[gb] = make_block_desc(phys, ATTR_IDX_DEVICE, AP_EL1_RW, true, true);
        }
    }

    /// EL1-only 2 MB block descriptor used to back-fill an L2 when a 1 GB
    /// kernel block is split to carve an EL0 hole.
    #[inline]
    unsafe fn kernel_block_2m(phys: u64) -> u64 {
        make_block_desc(phys, ATTR_IDX_NORMAL, AP_EL1_RW, true, false)
    }

    /// EL1-only 4 KB page descriptor used to back-fill an L3 when a 2 MB
    /// block is split to carve an EL0 hole.
    #[inline]
    unsafe fn kernel_page_4k(phys: u64) -> u64 {
        make_page_desc(phys, ATTR_IDX_NORMAL, AP_EL1_RW, true, false)
    }

    /// Walk slot `slot`'s page table for `va` and return the raw descriptors
    /// `(l1, l2, l3)` the MMU would use (l2/l3 = 0 if the walk stops at a
    /// block). Diagnostic only — lets the EL0 abort handler show whether the
    /// faulting address's L2 was split to a table (L3 carve present) or is
    /// still a kernel EL1-only block (the carve never took effect).
    unsafe fn walk_descriptors(slot: usize, va: u64) -> (u64, u64, u64) {
        let l1i = (va / L1_BLOCK_SIZE) as usize;
        if l1i >= TABLE_ENTRIES {
            return (0, 0, 0);
        }
        let l1 = tables(slot).l1.0[l1i];
        if l1 & DESC_TABLE == 0 {
            return (l1, 0, 0); // L1 block — no L2/L3
        }
        let l2i = ((va >> 21) & 0x1FF) as usize;
        let l2 = if l1i < kernel_base_gb() {
            tables(slot).l2[l1i].0[l2i]
        } else {
            tables(slot).dev_l2.0[l2i]
        };
        if l2 & DESC_TABLE == 0 {
            return (l1, l2, 0); // L2 block — no L3: the carve never took effect
        }
        // L2 is a table → follow ITS pointer to the real L3 the MMU uses
        // (not a key-search, which can disagree with the published L2). This
        // reads the actual leaf descriptor for `va`.
        let l3_base = (l2 & 0x0000_FFFF_FFFF_F000) as *const u64;
        let l3i = ((va >> 12) & 0x1FF) as usize;
        let l3 = core::ptr::read_volatile(l3_base.add(l3i));
        (l1, l2, l3)
    }

    /// Map one 4 KB identity page into slot `slot` with EL0 access perms,
    /// carving it out of the kernel EL1 base. Splits the enclosing 1 GB
    /// block → L2 (2 MB EL1 blocks) and the enclosing 2 MB block → L3
    /// (4 KB EL1 pages) on first touch, so every non-carved page in those
    /// windows keeps its kernel EL1 mapping and only this page becomes
    /// EL0-accessible.
    /// Returns `false` if the page could not be mapped (VA outside the
    /// supported window, or the per-slot L3-table pool is exhausted). The
    /// caller MUST propagate this — a silently-unmapped page would leave the
    /// isolated module with an incomplete table that faults at EL0 (or worse,
    /// an EL1-only block where it expected its own RW memory).
    #[must_use]
    unsafe fn map_4k(slot: usize, va: u64, ap: u64, xn_el0: bool) -> bool {
        let Some(entry) = l3_entry(slot, va, false) else {
            return false;
        };
        // XN at EL1 stays true for module memory (the kernel never
        // executes module pages); xn_el0 is per-region (false only for
        // the module's RO+X code/trampoline).
        *entry = make_page_desc(va, ATTR_IDX_NORMAL, ap, xn_el0, true);
        true
    }

    /// Map a module's device window into slot `slot`: Device memory, EL0
    /// RW, never executable at either level. Only whole pages inside one
    /// block the target lists as grantable, whatever the config says.
    #[must_use]
    unsafe fn map_device(slot: usize, module_idx: usize, base: u64, size: u64) -> bool {
        let grantable = DEVICE_RANGES
            .iter()
            .any(|&(rb, rz)| base >= rb && base + size <= rb + rz);
        if !grantable || base & (PAGE - 1) != 0 || size & (PAGE - 1) != 0 || size == 0 {
            crate::error!(
                "[el0] module {module_idx}: device window 0x{base:x}+{size} is not whole \
                 pages inside a grantable block — refusing"
            );
            return false;
        }
        let mut va = base;
        while va < base + size {
            let Some(entry) = l3_entry(slot, va, true) else {
                return false;
            };
            *entry = make_page_desc(va, ATTR_IDX_DEVICE, AP_EL0_RW, true, true);
            va += PAGE;
        }
        crate::info!("[el0] module {module_idx} device window 0x{base:x}+{size}");
        true
    }

    /// Leave the 4 KB page at `va` unmapped in slot `slot`'s table — at
    /// every EL — splitting the enclosing kernel blocks as `map_4k` does.
    /// Used for the kernel stack guard pages, which the seeded 1 GB kernel
    /// blocks would otherwise map while a module's table is live.
    #[must_use]
    unsafe fn unmap_4k(slot: usize, va: u64) -> bool {
        let Some(entry) = l3_entry(slot, va, false) else {
            return false;
        };
        *entry = 0;
        true
    }

    /// The L3 descriptor for `va` in slot `slot`'s table, splitting the
    /// seeded 1 GB kernel block and then the 2 MB block that enclose it
    /// (back-filled with the EL1-only descriptors they replace). `None` if
    /// `va` is outside the kernel window or the L3 pool is exhausted.
    unsafe fn l3_entry(slot: usize, va: u64, device: bool) -> Option<&'static mut u64> {
        let l1i = (va / L1_BLOCK_SIZE) as usize; // 1 GB index
        let l2i = ((va >> 21) & 0x1FF) as usize;
        let l3i = ((va >> 12) & 0x1FF) as usize;
        // Which L2 the gigabyte uses, and what its untouched pages hold:
        // the kernel's EL1-only memory in the kernel base, the kernel's
        // EL1-only Device mapping in an aperture it reaches under this
        // table, nothing in any other device gigabyte.
        let kernel_mmio = super::kernel_mmio_gb().contains(&l1i);
        let l2: *mut IsoL2 = if l1i < kernel_base_gb() {
            core::ptr::addr_of_mut!(tables(slot).l2[l1i])
        } else if device && l1i < TABLE_ENTRIES {
            if info(slot).dev_gb == usize::MAX {
                info(slot).dev_gb = l1i;
            }
            if info(slot).dev_gb != l1i {
                crate::warn!(
                    "[el0] slot {slot}: device va 0x{va:x} in a second gigabyte — skipped"
                );
                return None;
            }
            core::ptr::addr_of_mut!(tables(slot).dev_l2)
        } else {
            crate::warn!(
                "[el0] slot {slot}: va 0x{va:x} above {} GB base — skipped",
                kernel_base_gb()
            );
            return None;
        };
        let fill_2m = |phys: u64| -> u64 {
            if l1i < kernel_base_gb() {
                kernel_block_2m(phys)
            } else if kernel_mmio {
                make_block_desc(phys, ATTR_IDX_DEVICE, AP_EL1_RW, true, true)
            } else {
                0
            }
        };

        // 1. Ensure L1[l1i] is a table → its L2. If it is still the seeded
        //    1 GB block (or empty), split it: fill the L2 with the 2 MB
        //    blocks covering the whole GB, then point L1 at it.
        if tables(slot).l1.0[l1i] & DESC_TABLE == 0 {
            let gb_base = (l1i as u64) * L1_BLOCK_SIZE;
            for (j, e) in (*l2).0.iter_mut().enumerate() {
                *e = fill_2m(gb_base + (j as u64) * L2_BLOCK_SIZE);
            }
            let l2_base = l2 as u64;
            tables(slot).l1.0[l1i] = (l2_base & !0xFFF) | DESC_VALID | DESC_TABLE;
        }

        // 2. Ensure L2[l2i] is a table → an L3. If it is still a 2 MB
        //    kernel block, split it: fill the L3 with EL1 4 KB pages
        //    covering the 2 MB, then point L2 at it. The L3 table is
        //    found/allocated from the per-slot pool keyed by (l1i,l2i).
        let key = ((l1i as u32) << 9) | (l2i as u32);
        let used = info(slot).l3_used;
        let mut l3slot = usize::MAX;
        let mut k = 0;
        while k < used {
            if info(slot).l3_key[k] == key {
                l3slot = k;
                break;
            }
            k += 1;
        }
        if l3slot == usize::MAX {
            if used >= MAX_L3 {
                crate::warn!("[el0] slot {slot}: out of L3 tables mapping va 0x{va:x}");
                return None;
            }
            l3slot = used;
            info(slot).l3_key[l3slot] = key;
            info(slot).l3_used = used + 1;
            // Back-fill the new L3 with the EL1 pages it replaces.
            let win_base = (l1i as u64) * L1_BLOCK_SIZE + (l2i as u64) * L2_BLOCK_SIZE;
            for (j, e) in tables(slot).l3[l3slot].0.iter_mut().enumerate() {
                let phys = win_base + (j as u64) * PAGE;
                *e = if l1i < kernel_base_gb() {
                    kernel_page_4k(phys)
                } else if kernel_mmio {
                    make_page_desc(phys, ATTR_IDX_DEVICE, AP_EL1_RW, true, true)
                } else {
                    0
                };
            }
            let l3_base = core::ptr::addr_of!(tables(slot).l3[l3slot]) as u64;
            (*l2).0[l2i] = (l3_base & !0xFFF) | DESC_VALID | DESC_TABLE;
        }
        Some(&mut tables(slot).l3[l3slot].0[l3i])
    }

    /// Call one entry point of isolated module `module_idx` at EL0 under
    /// its own page table: `args` in x0–x7, `params` copied to the top of
    /// its EL0 stack (their address replacing `args[3]`), the return
    /// veneer as its link register, forced out after `deadline_us`.
    ///
    /// # Safety
    /// `entry` is a validated export of `module_idx` taking these
    /// arguments; the caller runs on the module's owning core.
    pub unsafe fn call(
        module_idx: usize,
        entry: usize,
        args: &[usize; 8],
        params: &[u8],
        deadline_us: u32,
    ) -> i32 {
        let slot = MOD_TO_SLOT[module_idx];
        if slot >= slot_count() || !info(slot).built {
            return super::EL0_FAIL_CLOSED;
        }
        let core = cur_core();
        let cb = core::ptr::addr_of_mut!(EL0_CBS[core]);
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*cb).module_idx), module_idx as u32);
        // Module TTBR0: the slot's L1 base | ASID (module_idx+1) in [63:48].
        let l1 = core::ptr::addr_of!(tables(slot).l1) as u64;
        let asid = module_asid(module_idx);
        let ttbr0 = (l1 & 0x0000_FFFF_FFFF_FFFF) | (asid << 48);

        // Params go to the top of the module's own stack, 16-aligned, so
        // what it reads is its own memory; the stack starts below them.
        let mut regs = [0u64; 8];
        for (r, a) in regs.iter_mut().zip(args.iter()) {
            *r = *a as u64;
        }
        let mut sp = info(slot).sp_top;
        if !params.is_empty() {
            let len = (params.len() as u64 + 15) & !15;
            if len > EL0_STACK_BYTES / 2 {
                return super::EL0_FAIL_CLOSED;
            }
            sp -= len;
            core::ptr::copy_nonoverlapping(params.as_ptr(), sp as *mut u8, params.len());
            regs[3] = sp;
        }
        let ret = core::ptr::addr_of!(FLUXOR_EL0_TRAMP) as u64 + 8 * RETURN_OP as u64;
        let freq = timer::timer_freq();
        let ticks = u64::from(deadline_us) * freq / 1_000_000;
        let deadline = if deadline_us == 0 || freq == 0 {
            0
        } else {
            timer::read_timer_count_64() + ticks
        };
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*cb).deadline), deadline);
        // The deadline has its own timer: the entry is stopped when it is
        // due, however far apart the (adaptive) tick fires.
        crate::arch::aarch64::exception::DEADLINE_FIRED[core].store(false, Ordering::Release);
        if deadline != 0 {
            timer::deadline_arm(ticks);
        }

        // SAFETY: fluxor_el0_enter saves the kernel context into *cb and
        // returns through fluxor_el0_resume with the outcome.
        let outcome: i32;
        core::arch::asm!(
            "bl fluxor_el0_enter",
            in("x0") cb,
            in("x1") ttbr0,
            in("x2") sp,
            in("x3") entry,
            in("x4") regs.as_ptr(),
            in("x5") ret,
            lateout("x0") outcome,
            // callee-saved x19-x29 and v8-v15 are restored from *cb, so
            // this is a normal C call to the caller.
            clobber_abi("C"),
        );
        timer::deadline_disarm();
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*cb).deadline), 0);

        let fp = core::ptr::read_volatile(core::ptr::addr_of!((*cb).fault_pending));
        if fp == 0 {
            let n = info(slot).ok_count;
            info(slot).ok_count = n.wrapping_add(1);
            if n < EL0_OK_LOG_FIRST || n.is_multiple_of(EL0_OK_LOG_EVERY) {
                // A workload's modules come and go by the thousand: their
                // confirmations would flood the log a node reports on.
                if crate::kernel::exec::scheduler::module_owner(module_idx).is_node() {
                    crate::info!(
                        "[el0] module {module_idx} el0 step ok outcome={outcome} step={n} \
                         (lower-EL SVC return confirms EL0 execution)"
                    );
                } else {
                    crate::debug!(
                        "[el0] module {module_idx} el0 step ok outcome={outcome} step={n}"
                    );
                }
            }
            return outcome;
        }
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*cb).fault_pending), 0);
        let esr = core::ptr::read_volatile(core::ptr::addr_of!((*cb).fault_esr));
        let far = core::ptr::read_volatile(core::ptr::addr_of!((*cb).fault_far));
        let elr = core::ptr::read_volatile(core::ptr::addr_of!((*cb).fault_elr));
        match fp {
            2 => crate::error!(
                "[el0] module {module_idx} illegal SVC (ESR=0x{esr:016x}) at \
                 ELR=0x{elr:016x} — protection fault"
            ),
            3 => crate::error!(
                "[el0] module {module_idx} forced out at ELR=0x{elr:016x}: ran past its \
                 {deadline_us} us deadline"
            ),
            _ => {
                let ec = (esr >> 26) & 0x3F;
                let r = MODULE_REGION_INFO[module_idx];
                let sp_top = info(slot).sp_top;
                let stack_lo = sp_top.saturating_sub(EL0_STACK_BYTES);
                let (d1, d2, d3) = walk_descriptors(slot, far);
                crate::error!(
                    "[el0] module {module_idx} EL0 abort EC=0x{ec:02x} ESR=0x{esr:016x} \
                     FAR=0x{far:016x} ELR=0x{elr:016x} — protection fault \
                     [state=0x{state_base:x}+{state_size} heap=0x{heap_base:x}+{heap_size} \
                     stack=0x{stack_lo:x}..0x{sp_top:x} \
                     code=0x{code_base:x}+{code_size}] walk[l1=0x{d1:x} l2=0x{d2:x} l3=0x{d3:x}]",
                    state_base = r.state_base,
                    state_size = r.state_size,
                    heap_base = r.heap_base,
                    heap_size = r.heap_size,
                    code_base = r.code_base,
                    code_size = r.code_size,
                );
            }
        }
        // A deadline overrun is a step timeout, the rest protection
        // faults; either reaches the scheduler through the step guard, so
        // this returns Continue rather than an error the scheduler would
        // process a second time.
        if fp == 3 {
            crate::kernel::exec::step_guard::record_forced_timeout(module_idx);
        } else {
            crate::kernel::exec::step_guard::record_mpu_fault(module_idx);
        }
        0
    }

    /// The gateway trap, called from `fluxor_el0_svc_gate` under the
    /// kernel's table with IRQs open: authorise and serve op `op` for the
    /// module the control block names.
    #[no_mangle]
    unsafe extern "C" fn fluxor_gateway_el0(
        module_idx: u32,
        op: u32,
        a0: u64,
        a1: u64,
        a2: u64,
        a3: u64,
        a4: u64,
        a5: u64,
    ) -> i64 {
        let args = [
            a0 as usize,
            a1 as usize,
            a2 as usize,
            a3 as usize,
            a4 as usize,
            a5 as usize,
        ];
        // SAFETY: the module is suspended at its veneer; the gateway
        // validates everything it was passed before use.
        unsafe { crate::kernel::module::gateway::dispatch(module_idx as usize, op, args) as i64 }
    }

    /// Whether the entry running at EL0 on this core has passed its
    /// deadline, called from the lower-EL IRQ path after the interrupt
    /// has been served. `true` forces the module out.
    #[no_mangle]
    extern "C" fn fluxor_el0_irq_preempt() -> u32 {
        let core = cur_core();
        // SAFETY: this core's control block, read on this core.
        let deadline =
            unsafe { core::ptr::read_volatile(core::ptr::addr_of!(EL0_CBS[core].deadline)) };
        let fired = crate::arch::aarch64::exception::DEADLINE_FIRED[core].load(Ordering::Acquire);
        u32::from(deadline != 0 && (fired || timer::read_timer_count_64() >= deadline))
    }

    // ---- Assembly: EL0 entry, longjmp-resume, lower-EL sync dispatch ---
    //
    // Offsets below are the El0ControlBlock byte offsets pinned by the
    // assert block above.

    /// x10 = this core's index, from the MPIDR field the platform
    /// configured (`cpu::CORE_ID_SHIFT`), out-of-range cores mapped to 0 as
    /// `cur_core` maps them. Clobbers x12.
    macro_rules! core_index {
        () => {
            concat!(
                "mrs   x10, mpidr_el1\n",
                "adrp  x12, {core_id_shift}\n",
                "ldr   w12, [x12, #:lo12:{core_id_shift}]\n",
                "lsr   x10, x10, x12\n",
                "and   x10, x10, #0xff\n",
                "cmp   x10, #{max_cores}\n",
                "csel  x10, x10, xzr, lo\n",
            )
        };
    }

    /// x11 = &EL0_CBS[core], via [`core_index`]. Clobbers x10, x12.
    macro_rules! el0_cb {
        () => {
            concat!(
                core_index!(),
                "adrp  x11, EL0_CBS\n",
                "add   x11, x11, #:lo12:EL0_CBS\n",
                "mov   x12, #{cb_size}\n",
                "madd  x11, x10, x12, x11\n",
            )
        };
    }

    core::arch::global_asm!(
        ".section .text",
        ".global fluxor_el0_enter",
        ".global fluxor_el0_resume",
        ".global fluxor_el0_lower_sync_vec",
        ".global fluxor_el0_lower_irq_vec",
        // ---- fluxor_el0_enter(cb=x0, ttbr0=x1, sp_el0=x2,
        //                       entry=x3, args=x4 (8 × u64), ret=x5) -> i32 ----
        "fluxor_el0_enter:",
        "mov   x9, sp",
        "str   x9,  [x0, #0]", // kernel_sp
        "str   x30, [x0, #8]", // kernel_lr (return into call())
        "mrs   x9, ttbr0_el1",
        "str   x9,  [x0, #16]", // kernel_ttbr0 (live boot table)
        "mrs   x9, daif",
        "str   x9,  [x0, #24]", // kernel_daif
        // Mask IRQ and FIQ until the `eret`: an interrupt taken at EL1
        // between the ELR_EL1/SPSR_EL1 writes below and the `eret` would
        // overwrite them with its own return state, and the `eret` would
        // then enter EL0 at a kernel address. The module's SPSR unmasks
        // IRQs at EL0; `resume` restores the kernel's DAIF.
        "msr   daifset, #3",
        "stp   x19, x20, [x0, #32]",
        "stp   x21, x22, [x0, #48]",
        "stp   x23, x24, [x0, #64]",
        "stp   x25, x26, [x0, #80]",
        "stp   x27, x28, [x0, #96]",
        "str   x29, [x0, #112]",
        "str   q8,  [x0, #160]",
        "str   q9,  [x0, #176]",
        "str   q10, [x0, #192]",
        "str   q11, [x0, #208]",
        "str   q12, [x0, #224]",
        "str   q13, [x0, #240]",
        "str   q14, [x0, #256]",
        "str   q15, [x0, #272]",
        "str   x1,  [x0, #288]", // module_ttbr0
        "mov   w9, #1",
        "str   w9,  [x0, #144]", // active = 1
        "str   wzr, [x0, #148]", // fault_pending = 0
        // Install the module translation regime.
        "msr   ttbr0_el1, x1",
        "isb",
        "msr   sp_el0, x2",
        "msr   elr_el1, x3", // EL0 entry point
        // SPSR_EL1: EL0t with IRQs unmasked (D, A, F masked). An IRQ at EL0
        // is served by `fluxor_el0_lower_irq_vec`, which is what bounds a
        // module that never returns.
        "movz  x9, #0x340",
        "msr   spsr_el1, x9",
        "mov   x30, x5", // LR = the return veneer
        "mov   x9, x4",
        "ldp   x0, x1, [x9, #0]",
        "ldp   x2, x3, [x9, #16]",
        "ldp   x4, x5, [x9, #32]",
        "ldp   x6, x7, [x9, #48]",
        // Scrub every other register so no kernel state is visible at EL0
        // (the kernel's callee-saved values are in the control block).
        "mov x8, xzr",
        "mov x9, xzr",
        "mov x10, xzr",
        "mov x11, xzr",
        "mov x12, xzr",
        "mov x13, xzr",
        "mov x14, xzr",
        "mov x15, xzr",
        "mov x16, xzr",
        "mov x17, xzr",
        "mov x18, xzr",
        "mov x19, xzr",
        "mov x20, xzr",
        "mov x21, xzr",
        "mov x22, xzr",
        "mov x23, xzr",
        "mov x24, xzr",
        "mov x25, xzr",
        "mov x26, xzr",
        "mov x27, xzr",
        "mov x28, xzr",
        "mov x29, xzr",
        "movi v0.2d, #0",
        "movi v1.2d, #0",
        "movi v2.2d, #0",
        "movi v3.2d, #0",
        "movi v4.2d, #0",
        "movi v5.2d, #0",
        "movi v6.2d, #0",
        "movi v7.2d, #0",
        "movi v8.2d, #0",
        "movi v9.2d, #0",
        "movi v10.2d, #0",
        "movi v11.2d, #0",
        "movi v12.2d, #0",
        "movi v13.2d, #0",
        "movi v14.2d, #0",
        "movi v15.2d, #0",
        "movi v16.2d, #0",
        "movi v17.2d, #0",
        "movi v18.2d, #0",
        "movi v19.2d, #0",
        "movi v20.2d, #0",
        "movi v21.2d, #0",
        "movi v22.2d, #0",
        "movi v23.2d, #0",
        "movi v24.2d, #0",
        "movi v25.2d, #0",
        "movi v26.2d, #0",
        "movi v27.2d, #0",
        "movi v28.2d, #0",
        "movi v29.2d, #0",
        "movi v30.2d, #0",
        "movi v31.2d, #0",
        "eret",
        // ---- fluxor_el0_resume(cb=x0, outcome=w1) ----
        // Restore the kernel regime + callee-saved and RET to call().
        "fluxor_el0_resume:",
        "str   wzr, [x0, #144]", // active = 0
        "str   w1,  [x0, #152]", // outcome (diagnostic)
        "ldr   x9,  [x0, #16]",  // kernel_ttbr0
        "msr   ttbr0_el1, x9",
        "isb",
        "ldr   x9,  [x0, #24]", // kernel_daif
        "msr   daif, x9",
        "ldp   x19, x20, [x0, #32]",
        "ldp   x21, x22, [x0, #48]",
        "ldp   x23, x24, [x0, #64]",
        "ldp   x25, x26, [x0, #80]",
        "ldp   x27, x28, [x0, #96]",
        "ldr   x29, [x0, #112]",
        "ldr   q8,  [x0, #160]",
        "ldr   q9,  [x0, #176]",
        "ldr   q10, [x0, #192]",
        "ldr   q11, [x0, #208]",
        "ldr   q12, [x0, #224]",
        "ldr   q13, [x0, #240]",
        "ldr   q14, [x0, #256]",
        "ldr   q15, [x0, #272]",
        "ldr   x30, [x0, #8]", // kernel_lr
        "ldr   x9,  [x0, #0]", // kernel_sp
        "mov   sp, x9",
        "mov   w0, w1", // return outcome
        "ret",
        // ---- fluxor_el0_lower_sync_vec ----
        // A synchronous exception from EL0: a veneer's SVC, or an abort.
        // x9-x16 are scratch here: a veneer is a call, so the module holds
        // nothing in them across it, and an abort ends the call.
        "fluxor_el0_lower_sync_vec:",
        "mov   x9, x0", // the module's x0 (outcome, or a gateway arg)
        el0_cb!(), // x11 = &EL0_CBS[core]
        "ldr   w13, [x11, #144]",   // active
        "cbz   w13, fluxor_el0_inactive",
        "mrs   x14, esr_el1",
        "lsr   x15, x14, #26", // EC
        "cmp   x15, #0x15",    // SVC from AArch64
        "b.eq  fluxor_el0_svc",
        // ---- abort: record ESR/FAR/ELR, resume with EFAULT (-14) ----
        "str   x14, [x11, #120]", // fault_esr
        "mrs   x16, far_el1",
        "str   x16, [x11, #128]", // fault_far
        "mrs   x16, elr_el1",
        "str   x16, [x11, #136]", // fault_elr
        "mov   w16, #1",
        "str   w16, [x11, #148]", // fault_pending = 1 (abort)
        "mov   x0, x11",
        "movn  w1, #13", // outcome = -14 (EFAULT)
        "b     fluxor_el0_resume",
        // An SVC is honoured only from its own veneer: ELR must be the
        // instruction after `svc #imm` in the trampoline page, and imm a
        // gateway op or the return. Anything else is a protection fault.
        "fluxor_el0_svc:",
        "and   x16, x14, #0xffff", // imm16 (ESR ISS)
        "cmp   x16, #{ret_op}",
        "b.hi  fluxor_el0_badsvc",
        "adrp  x15, FLUXOR_EL0_TRAMP",
        "add   x15, x15, #:lo12:FLUXOR_EL0_TRAMP",
        "add   x15, x15, x16, lsl #3",
        "add   x15, x15, #4",
        "mrs   x13, elr_el1",
        "cmp   x13, x15",
        "b.ne  fluxor_el0_badsvc",
        "cmp   x16, #{ret_op}",
        "b.ne  fluxor_el0_svc_gate",
        // The return veneer: the entry point returned; x0 is its result.
        "mov   x0, x11",
        "mov   w1, w9",
        "b     fluxor_el0_resume",
        // A gateway op: serve it under the kernel's own table with IRQs
        // open, then return to the veneer's `ret`. The module's x19-x29
        // and d8-d15 survive the C call; x18 and x30 are saved here, and
        // ELR/SPSR in the control block because an IRQ taken while the
        // kernel works overwrites them.
        "fluxor_el0_svc_gate:",
        "str   x18, [x11, #312]",
        "str   x30, [x11, #320]",
        "str   x13, [x11, #296]", // ELR
        "mrs   x13, spsr_el1",
        "str   x13, [x11, #304]",
        "ldr   x13, [x11, #16]", // kernel_ttbr0
        "msr   ttbr0_el1, x13",
        "isb",
        // fluxor_gateway_el0(module_idx, op, a0..a5)
        "mov   x7, x5",
        "mov   x6, x4",
        "mov   x5, x3",
        "mov   x4, x2",
        "mov   x3, x1",
        "mov   x2, x9",
        "mov   x1, x16",
        "ldr   w0, [x11, #156]",
        "msr   daifclr, #2",
        "bl    fluxor_gateway_el0",
        "msr   daifset, #2",
        // The deadline may have passed while the kernel served the op:
        // an interrupt taken at EL1 could not force the module out, so
        // the check the EL0 IRQ path makes is made here before it can
        // resume.
        "str   x0, [sp, #-16]!",
        "bl    fluxor_el0_irq_preempt",
        "mov   x9, x0",
        "ldr   x0, [sp], #16",
        el0_cb!(), // x11 = &EL0_CBS[core]
        "cbnz  w9, fluxor_el0_gate_forced",
        "ldr   x13, [x11, #296]",
        "msr   elr_el1, x13",
        "ldr   x13, [x11, #304]",
        "msr   spsr_el1, x13",
        "ldr   x13, [x11, #288]", // module_ttbr0
        "msr   ttbr0_el1, x13",
        "isb",
        "ldr   x18, [x11, #312]",
        "ldr   x30, [x11, #320]",
        // Scrub what the kernel left in caller-saved registers; x0 is the
        // result. v8-v15 keep their low halves (the module's, preserved by
        // the C ABI) and lose their upper halves (not preserved).
        "mov x1, xzr",
        "mov x2, xzr",
        "mov x3, xzr",
        "mov x4, xzr",
        "mov x5, xzr",
        "mov x6, xzr",
        "mov x7, xzr",
        "mov x8, xzr",
        "mov x9, xzr",
        "mov x10, xzr",
        "mov x11, xzr",
        "mov x12, xzr",
        "mov x13, xzr",
        "mov x14, xzr",
        "mov x15, xzr",
        "mov x16, xzr",
        "mov x17, xzr",
        "mov v8.d[1], xzr",
        "mov v9.d[1], xzr",
        "mov v10.d[1], xzr",
        "mov v11.d[1], xzr",
        "mov v12.d[1], xzr",
        "mov v13.d[1], xzr",
        "mov v14.d[1], xzr",
        "mov v15.d[1], xzr",
        "movi v0.2d, #0",
        "movi v1.2d, #0",
        "movi v2.2d, #0",
        "movi v3.2d, #0",
        "movi v4.2d, #0",
        "movi v5.2d, #0",
        "movi v6.2d, #0",
        "movi v7.2d, #0",
        "movi v16.2d, #0",
        "movi v17.2d, #0",
        "movi v18.2d, #0",
        "movi v19.2d, #0",
        "movi v20.2d, #0",
        "movi v21.2d, #0",
        "movi v22.2d, #0",
        "movi v23.2d, #0",
        "movi v24.2d, #0",
        "movi v25.2d, #0",
        "movi v26.2d, #0",
        "movi v27.2d, #0",
        "movi v28.2d, #0",
        "movi v29.2d, #0",
        "movi v30.2d, #0",
        "movi v31.2d, #0",
        "eret",
        "fluxor_el0_badsvc:",
        "mov   w16, #2",
        "str   w16, [x11, #148]", // fault_pending = 2 (bad svc)
        "str   x14, [x11, #120]", // fault_esr
        "mrs   x16, elr_el1",
        "str   x16, [x11, #136]", // fault_elr
        "mov   x0, x11",
        "movn  w1, #21", // outcome = -22 (EINVAL)
        "b     fluxor_el0_resume",
        // Past its deadline during a gateway op: record where it was and
        // resume the kernel as if the entry had faulted; the kernel's
        // table is already live.
        "fluxor_el0_gate_forced:",
        "ldr   x16, [x11, #296]", // the module's ELR
        "str   x16, [x11, #136]", // fault_elr
        "mov   w16, #3",
        "str   w16, [x11, #148]", // fault_pending = 3 (deadline)
        "mov   x0, x11",
        "movn  w1, #109", // outcome = -110 (ETIMEDOUT)
        "b     fluxor_el0_resume",
        // A lower-EL synchronous exception with no isolated call active on
        // this core: nothing legitimate runs at EL0 then. Fail stop.
        "fluxor_el0_inactive:",
        "mov   w17, #8",
        "b     fluxor_el1_catch",
        // ---- fluxor_el0_lower_irq_vec ----
        // An IRQ taken at EL0. Save the module's whole register file on
        // the kernel stack, serve the interrupt under the kernel's table,
        // then either resume the module or — past its deadline — force it
        // out through `resume`, discarding its frame.
        "fluxor_el0_lower_irq_vec:",
        "sub   sp, sp, #720",
        "stp   x0, x1,   [sp, #0]",
        "stp   x2, x3,   [sp, #16]",
        "stp   x4, x5,   [sp, #32]",
        "stp   x6, x7,   [sp, #48]",
        "stp   x8, x9,   [sp, #64]",
        "stp   x10, x11, [sp, #80]",
        "stp   x12, x13, [sp, #96]",
        "stp   x14, x15, [sp, #112]",
        "stp   x16, x17, [sp, #128]",
        "stp   x18, x29, [sp, #144]",
        "str   x30,      [sp, #160]",
        "mrs   x0, elr_el1",
        "mrs   x1, spsr_el1",
        "stp   x0, x1,   [sp, #176]",
        "mrs   x0, ttbr0_el1",
        "str   x0,       [sp, #192]",
        "stp q0, q1, [sp, #208]",
        "stp q2, q3, [sp, #240]",
        "stp q4, q5, [sp, #272]",
        "stp q6, q7, [sp, #304]",
        "stp q8, q9, [sp, #336]",
        "stp q10, q11, [sp, #368]",
        "stp q12, q13, [sp, #400]",
        "stp q14, q15, [sp, #432]",
        "stp q16, q17, [sp, #464]",
        "stp q18, q19, [sp, #496]",
        "stp q20, q21, [sp, #528]",
        "stp q22, q23, [sp, #560]",
        "stp q24, q25, [sp, #592]",
        "stp q26, q27, [sp, #624]",
        "stp q28, q29, [sp, #656]",
        "stp q30, q31, [sp, #688]",
        el0_cb!(), // x11 = &EL0_CBS[core]
        "ldr   x0, [x11, #16]", // kernel_ttbr0
        "msr   ttbr0_el1, x0",
        "isb",
        "bl    irq_handler",
        "bl    fluxor_el0_irq_preempt",
        "cbnz  w0, 2f",
        "ldr   x0, [sp, #192]",
        "msr   ttbr0_el1, x0",
        "isb",
        "ldp   x0, x1, [sp, #176]",
        "msr   elr_el1, x0",
        "msr   spsr_el1, x1",
        "ldp q0, q1, [sp, #208]",
        "ldp q2, q3, [sp, #240]",
        "ldp q4, q5, [sp, #272]",
        "ldp q6, q7, [sp, #304]",
        "ldp q8, q9, [sp, #336]",
        "ldp q10, q11, [sp, #368]",
        "ldp q12, q13, [sp, #400]",
        "ldp q14, q15, [sp, #432]",
        "ldp q16, q17, [sp, #464]",
        "ldp q18, q19, [sp, #496]",
        "ldp q20, q21, [sp, #528]",
        "ldp q22, q23, [sp, #560]",
        "ldp q24, q25, [sp, #592]",
        "ldp q26, q27, [sp, #624]",
        "ldp q28, q29, [sp, #656]",
        "ldp q30, q31, [sp, #688]",
        "ldp   x0, x1,   [sp, #0]",
        "ldp   x2, x3,   [sp, #16]",
        "ldp   x4, x5,   [sp, #32]",
        "ldp   x6, x7,   [sp, #48]",
        "ldp   x8, x9,   [sp, #64]",
        "ldp   x10, x11, [sp, #80]",
        "ldp   x12, x13, [sp, #96]",
        "ldp   x14, x15, [sp, #112]",
        "ldp   x16, x17, [sp, #128]",
        "ldp   x18, x29, [sp, #144]",
        "ldr   x30,      [sp, #160]",
        "add   sp, sp, #720",
        "eret",
        // Past its deadline: record where it was, discard the frame, and
        // resume the kernel as if the entry had faulted.
        "2:",
        "ldr   x16, [sp, #176]", // the module's ELR
        "add   sp, sp, #720",
        el0_cb!(), // x11 = &EL0_CBS[core]
        "str   x16, [x11, #136]", // fault_elr
        "mov   w16, #3",
        "str   w16, [x11, #148]", // fault_pending = 3 (deadline)
        "mov   x0, x11",
        "movn  w1, #109", // outcome = -110 (ETIMEDOUT)
        "b     fluxor_el0_resume",
        // ---- fluxor_el1_catch (vector slot in w17) ----
        // The fail-stop path for every exception the kernel does not
        // recover from: a fault in kernel code (taken at EL1, possibly
        // while serving an isolated module's trap and holding a lock whose
        // abandonment would deadlock the kernel), an FIQ or SError from
        // any level, and anything from AArch32. A genuine EL0 module fault
        // arrives at the lower-EL synchronous vector instead and is
        // recovered by ending the module's call. Each vector slot does
        // `mov w17, #slot; b fluxor_el1_catch` (slot = VBAR_EL1 offset /
        // 0x80); `unhandled_exception` latches ESR/FAR/SPSR/ELR and the slot
        // into the per-core `CORE_FAULT_*` cells, for another core to
        // report, prints the dump and spins.
        //
        // The dump runs on this core's fault stack, not the interrupted
        // SP: the fault may BE a kernel stack overflow into its guard page,
        // and pushing a frame onto that stack would fault again, forever.
        // Nothing returns from here, so the switch is unconditional.
        // SP = EL1_FAULT_STACKS + (core + 1) * EL1_FAULT_STACK_BYTES.
        ".global fluxor_el1_catch",
        ".global fluxor_el1_sync_vec",
        "fluxor_el1_sync_vec:", // named entry for the EL1h synchronous slot
        "mov   w17, #4",
        "fluxor_el1_catch:",
        "mov   x15, sp", // the faulting stack, for the report
        "adrp  x16, EL1_FAULT_STACKS",
        "add   x16, x16, :lo12:EL1_FAULT_STACKS",
        core_index!(),
        "add   x10, x10, #1",
        "mov   x12, #{fault_stack_bytes}",
        "madd  x16, x10, x12, x16",
        "mov   sp, x16",
        "b     unhandled_exception",
        ret_op = const RETURN_OP,
        core_id_shift = sym cpu::CORE_ID_SHIFT,
        max_cores = const MAX_CORES,
        cb_size = const CB_SIZE,
        fault_stack_bytes = const EL1_FAULT_STACK_BYTES,
    );
}

// ============================================================================
// The HAL's entry points
// ============================================================================

/// Register an isolated module's code/state/heap and build its EL0 page
/// table, before any of its code runs. `false` fails its load closed.
pub fn register_module(
    module_idx: usize,
    code_base: u64,
    code_size: u64,
    state_ptr: *mut u8,
    state_size: usize,
    heap_ptr: *mut u8,
    heap_size: usize,
) -> bool {
    register_module_regions(
        module_idx, code_base, code_size, state_ptr, state_size, heap_ptr, heap_size,
    );
    el0::build_table(module_idx)
}

/// Release an isolated module's slot at teardown.
pub fn release_module(module_idx: usize) {
    el0::release(module_idx);
}

/// Size the isolation-slot pool to `n` slots (the `isolated_slots` pool's
/// ceiling).
///
/// # Safety
/// Graph preparation: no module is isolated and secondary cores are parked.
pub unsafe fn size_slots(n: usize) -> Result<(), crate::kernel::mem::table::TableError> {
    // SAFETY: the caller's contract.
    unsafe { el0::size_slots(n) }
}

/// Isolation slots held now.
pub fn slots_in_use() -> usize {
    el0::slots_in_use()
}

/// Isolation slots free now.
pub fn free_slots() -> usize {
    el0::free_slots()
}

/// The gateway `SyscallTable` an isolated module is handed.
pub fn gateway_table() -> *const crate::abi::SyscallTable {
    el0::gateway_table()
}

/// Whether `module_idx` has a built EL0-isolation page table.
pub fn is_isolated(module_idx: usize) -> bool {
    el0::is_isolated(module_idx)
}

/// Reset all EL0-isolation bookkeeping (called from `prepare_graph` so a
/// graph reconfigure rebuilds isolated tables from scratch).
pub fn reset_isolation() {
    el0::reset();
}

/// Call one entry point of an isolated module at EL0 (the HAL's
/// `protected_call`). A module with no built table fails closed; it is never
/// run at EL1.
///
/// # Safety
/// `entry` is a validated export of `module_idx` taking `args`; the caller
/// runs on the module's owning core.
pub unsafe fn protected_call(
    module_idx: usize,
    entry: usize,
    args: &[usize; 8],
    params: &[u8],
    deadline_us: u32,
) -> i32 {
    el0::call(module_idx, entry, args, params, deadline_us)
}
