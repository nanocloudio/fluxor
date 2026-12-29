//! The BCM2712 HAL table: the GIC and the generic timer, the memory model,
//! the providers it registers, device access, the VideoCore mailbox
//! transport and the OTP seal key.

use crate::arch::aarch64::gic::{irq_bind, irq_mask, irq_unbind};
use crate::arch::aarch64::{exception, isolation, timer};
use crate::arch::atomic::Ordering;
use crate::kernel::sys::hal::{Boot, Console, Guard, HalOps, Irq, Mem, Protection, Seal, Time};

use super::entry::{register_pcie1_msi_spi, PCIE1_MSI_SPI_REGISTERED, SMP};
use super::{boot_mmu, uart};

fn bcm_disable_interrupts() -> u32 {
    let daif: u32;
    // SAFETY: reads + writes the DAIF system register; preserves_flags +
    // nomem/nostack mean the asm has no side effects on memory.
    unsafe {
        core::arch::asm!(
            "mrs {0:x}, daif",
            "msr daifset, #2",
            out(reg) daif,
            options(nomem, nostack, preserves_flags),
        );
    }
    daif
}

fn bcm_restore_interrupts(saved: u32) {
    // SAFETY: writes DAIF (interrupt-mask system register); no memory effects.
    unsafe {
        core::arch::asm!(
            "msr daif, {0:x}",
            in(reg) saved,
            options(nomem, nostack, preserves_flags),
        );
    }
}

/// Enable/disable the absolute (`cval`) timer re-arm at runtime (default
/// off: the relative `tval` re-arm). See `exception::ABSOLUTE_REARM`.
pub fn set_absolute_rearm(on: bool) {
    exception::ABSOLUTE_REARM.store(on, Ordering::Relaxed);
}

fn bcm_flash_base() -> usize {
    0
}
fn bcm_flash_end() -> usize {
    0
}
fn bcm_apply_code_bit(addr: usize) -> usize {
    addr
}
// BCM address-validation hooks. aarch64 instructions are 4-byte
// aligned and module headers / code bases are also 4-byte aligned on
// bare-metal, so requiring `addr & 0x3 == 0` catches ABI corruption
// and the "manifest claims an offset that lands mid-instruction"
// failure mode before the kernel calls into a bad fn pointer.
fn bcm_validate_fn_addr(addr: usize) -> bool {
    addr != 0 && (addr & 0x3) == 0
}
fn bcm_validate_module_base(addr: usize) -> bool {
    addr != 0 && (addr & 0x3) == 0
}
fn bcm_validate_fn_in_code(addr: usize, code_base: usize, code_size: u32) -> bool {
    // Belt-and-braces check against `[code_base, code_base + code_size)`.
    // `get_export_addr` already rejects manifests claiming offsets past
    // `code_size`, but the platform-side check runs uniformly and
    // mirrors the process hosts' platform check.
    if code_base == 0 || code_size == 0 {
        return false;
    }
    let end = code_base.saturating_add(code_size as usize);
    addr >= code_base && addr < end
}

/// Code-region cache maintenance. EL1 DRAM is mapped RWX by the boot
/// page tables, so no permission flip is needed; what IS needed before
/// executing freshly written module code is coherency between the data
/// cache the writes landed in and the instruction stream: clean D-cache
/// to PoU + invalidate I-cache over the region, then DSB/ISB
/// (ARM DDI 0487, self-modifying-code sequence).
fn bcm_code_region_protect(region: &mut [u8], executable: bool) -> bool {
    if !executable {
        // Region is plain RW DRAM; nothing to undo.
        return true;
    }
    const LINE: usize = 64;
    let base = region.as_mut_ptr() as usize;
    let start = base & !(LINE - 1);
    let end = base.saturating_add(region.len());
    let mut p = start;
    while p < end {
        // SAFETY: dc/ic by VA over a valid mapped DRAM region; cache
        // maintenance has no memory effects beyond coherency.
        unsafe {
            core::arch::asm!("dc cvau, {a}", a = in(reg) p);
        }
        p += LINE;
    }
    // SAFETY: barriers + broadcast I-cache invalidate, per the
    // architectural code-modification sequence.
    unsafe {
        core::arch::asm!("dsb ish", "ic ialluis", "dsb ish", "isb");
    }
    true
}

fn bcm_pic_barrier() {
    // SAFETY: DSB SY + ISB are architectural barriers — no memory effects.
    unsafe { core::arch::asm!("dsb sy", "isb") };
}

// Step guard: a software elapsed-time check, each core against its own window.

/// The generic-timer counter the board runs on (`TIMER_COUNTER`).
#[inline(always)]
fn bcm_read_counter() -> u64 {
    timer::read_timer_count_64()
}

fn bcm_counter_freq() -> u64 {
    timer::timer_freq()
}

fn bcm_read_cycle_count() -> u32 {
    bcm_read_counter() as u32
}

fn bcm_module_timer_init() {}

// The module timer on aarch64: polled by the domain loops, no alarm.
static BCM_MODULE_TIMER_LAST: crate::arch::atomic::AtomicU64 =
    crate::arch::atomic::AtomicU64::new(0);
static BCM_MODULE_TIMER_PERIOD: crate::arch::atomic::AtomicU64 =
    crate::arch::atomic::AtomicU64::new(0);

fn bcm_module_timer_start(period_us: u32) {
    use crate::kernel::exec::timer as module_timer;
    module_timer::set_period_us(period_us);
    let freq = bcm_counter_freq();
    BCM_MODULE_TIMER_PERIOD.store((period_us as u64 * freq) / 1_000_000, Ordering::Relaxed);
    BCM_MODULE_TIMER_LAST.store(bcm_read_counter(), Ordering::Relaxed);
    module_timer::TIMER_ACTIVE.store(true, Ordering::Release);
}

fn bcm_module_timer_stop() {
    crate::kernel::exec::timer::TIMER_ACTIVE.store(false, Ordering::Release);
}

/// Fire the module timer once its period has elapsed. Every `tick` domain
/// loop polls it, on its own core: the one whose compare-exchange moves the
/// last-fired stamp runs the handler, so a period fires once.
fn bcm_module_timer_poll() {
    use crate::kernel::exec::timer as module_timer;
    if !module_timer::TIMER_ACTIVE.load(Ordering::Acquire) {
        return;
    }
    let period = BCM_MODULE_TIMER_PERIOD.load(Ordering::Relaxed);
    if period == 0 {
        return;
    }
    let now = bcm_read_counter();
    let last = BCM_MODULE_TIMER_LAST.load(Ordering::Relaxed);
    let elapsed = now.wrapping_sub(last);
    if elapsed < period {
        return;
    }
    // The stamp moves by whole periods, not to `now`: a poll runs late by up
    // to a pass, and a stamp that took the lateness in would slow the timer.
    let due = last.wrapping_add(elapsed / period * period);
    if BCM_MODULE_TIMER_LAST
        .compare_exchange(last, due, Ordering::AcqRel, Ordering::Relaxed)
        .is_ok()
    {
        // SAFETY: interrupt-contract handler; this core won the period, so
        // no other poll runs it concurrently.
        unsafe { module_timer::handler() };
    }
}

/// NIC rings are class-routed to the kernel bucket; the vtable gives a ring
/// handle its close.
static NIC_RING_VTABLE: crate::kernel::module::provider::ProviderVTable =
    crate::kernel::module::provider::ProviderVTable {
        contract: crate::abi::registry::platform_nic_ring::ID,
        call: bcm_class_routed_call,
        query: None,
        default_close_op: crate::abi::platform::bcm2712::nic_ring::NIC_RING_DESTROY,
        poll: None,
    };

fn bcm_class_routed_call(
    handle: i32,
    op: u32,
    arg: &mut [u8],
    data: crate::kernel::module::user_span::UserSpan<'_>,
) -> i32 {
    crate::kernel::module::provider::dispatch(
        crate::kernel::module::provider::contract::INTERNAL_DISPATCH_BUCKET,
        handle,
        op,
        arg,
        data,
    )
}

/// Handles the bcm2712 platform's own provider tables can hand out at once:
/// its NIC rings, bound PCIe devices and MSI vectors, and the header's pins.
fn bcm_platform_handle_slots() -> usize {
    crate::platform::bcm2712::nic_ring::MAX_NIC_RINGS
        + crate::platform::bcm2712::pcie::MAX_BOUND_HANDLES
        + crate::platform::bcm2712::rp1_gpio::PINS
}

/// The `gpio` contract: RP1's header pins.
fn bcm_gpio_dispatch(
    handle: i32,
    opcode: u32,
    arg: &mut [u8],
    _data: crate::kernel::module::user_span::UserSpan<'_>,
) -> i32 {
    let me = crate::kernel::exec::scheduler::current_module_id();
    super::rp1::HEADER.dispatch(me, handle, opcode, arg)
}

fn bcm_init_providers() {
    // BCM2712 system extension for MMIO and NIC opcodes
    crate::kernel::module::syscalls::register_system_extension(bcm_system_extension_dispatch);
    // Metal fmod-graph `workload` (0x1A) backend: stages a workload as an
    // owned module subgraph via the splice/owner/lease. Gated exactly like
    // a process host's install, by the `workload.create` grant. The core logic is
    // kernel-generic
    // (`kernel::workload::workload_graph`); this is the metal registration
    // that installs it.
    use crate::kernel::module::provider;
    use crate::kernel::module::provider::contract as dev_class;
    provider::register(dev_class::WORKLOAD, bcm_workload_dispatch);
    provider::register(dev_class::HAL_GPIO, bcm_gpio_dispatch);
    provider::register_vtable(&NIC_RING_VTABLE);
    provider::register_platform_handle_slots(bcm_platform_handle_slots);
}

/// Metal `workload` (0x1A) provider dispatch — the thin bcm registration hook.
/// Delegates to the kernel-generic backend
/// (`kernel::workload::workload_graph`), which runs on the primary domain /
/// core 0 (the node graph's domain) so the runtime splice/`free_owner`
/// it drives honor the primary-only quiesce invariant.
fn bcm_workload_dispatch(
    handle: i32,
    opcode: u32,
    arg: &mut [u8],
    data: crate::kernel::module::user_span::UserSpan<'_>,
) -> i32 {
    // SAFETY: provider dispatch runs on the scheduler thread, the one
    // `workload_graph::workload_dispatch` requires.
    unsafe { crate::kernel::workload::workload_graph::workload_dispatch(handle, opcode, arg, data) }
}

/// Platform-specific per-module cleanup for BCM2712: the header's pins the
/// module held are let go.
///
/// The other platform resources (NIC rings, PCIe BARs, DMA arena
/// allocations, MSI vectors) do **not** record their owning module index —
/// the `nic_ring`, `pcie`, and `cross_domain_*` tables allocate by sequence,
/// not by owner. A single faulted module cannot release just its slice of
/// these resources because the kernel doesn't know which slice is its.
/// Their reclaim relies on the kernel-wide reset that `prepare_graph`
/// performs on every reconfigure (`channel::reset_all` +
/// `provider::reset_handle_tracking` + `buffer_pool::reset_all`). A
/// meaningful per-module release would require an owner field in each of
/// those tables, which they do not carry.
fn bcm_release_module_handles(module_idx: crate::kernel::exec::scheduler::ModuleId) {
    super::rp1::HEADER.release_owned_by(module_idx);
}
/// No runtime parameter store on bcm2712: a module gets its compiled params
/// in place, its provisioned params written out from the node's record
/// (`kernel::boot::provision::runtime_params`).
fn bcm_runtime_params(_module_id: u16, compiled: &[u8]) -> crate::kernel::sys::hal::RuntimeParams {
    crate::kernel::boot::provision::runtime_params(compiled)
}

/// A register aperture (`MMIO_OPEN`) is one gigabyte of the board's device
/// apertures (`boot_mmu::device_gigabyte`): registers and nothing else. DRAM
/// — the kernel's tables, module state, firmware memory — and address space
/// with nothing behind it are never one, whatever `metal_device.mmio` grants.
fn mmio_aperture(index: u8) -> Option<(u64, u64)> {
    boot_mmu::device_gigabyte(index).map(|base| (base, 1 << 30))
}

fn bcm_system_extension_dispatch(
    handle: i32,
    opcode: u32,
    arg: &mut [u8],
    _data: crate::kernel::module::user_span::UserSpan<'_>,
) -> i32 {
    use crate::abi::contracts::hal::pcie_device;
    use crate::abi::platform::bcm2712::nic_ring;
    use crate::kernel::sys::answer;
    match opcode {
        nic_ring::NIC_BAR_MAP => crate::platform::bcm2712::pcie::syscall_bar_map(arg),
        nic_ring::NIC_BAR_UNMAP => crate::platform::bcm2712::pcie::syscall_bar_unmap(arg),
        nic_ring::NIC_RING_CREATE => crate::platform::bcm2712::nic_ring::syscall_ring_create(arg),
        nic_ring::NIC_RING_DESTROY => {
            crate::platform::bcm2712::nic_ring::syscall_ring_destroy(handle)
        }
        nic_ring::NIC_RING_INFO => {
            crate::platform::bcm2712::nic_ring::syscall_ring_info(handle, arg)
        }
        // ── PCIE_DEVICE contract ──────────────────────────────────
        pcie_device::BIND => {
            if arg.is_empty() {
                return answer::INVALID;
            }
            // SAFETY: provider dispatch runs on the scheduler thread, the
            // only one touching the bound-device table.
            unsafe { crate::platform::bcm2712::pcie::bind_selector(arg) }
        }
        // SAFETY: as BIND.
        pcie_device::CLOSE => unsafe {
            crate::platform::bcm2712::pcie::syscall_device_close(handle)
        },
        pcie_device::CFG_READ32 => {
            crate::platform::bcm2712::pcie::syscall_device_cfg_read32(handle, arg)
        }
        pcie_device::CFG_WRITE32 => {
            crate::platform::bcm2712::pcie::syscall_device_cfg_write32(handle, arg)
        }
        pcie_device::BAR_MAP => crate::platform::bcm2712::pcie::syscall_device_bar_map(handle, arg),
        pcie_device::MSI_ALLOC => {
            if arg.len() < pcie_device::msi::ARG_LEN || handle < 0 {
                return answer::INVALID;
            }
            // SAFETY: as BIND — the bound-device table, the MSI mux state and
            // PCIE1_MSI_SPI_REGISTERED are touched only on the scheduler
            // thread.
            unsafe { msi_alloc(handle, arg) }
        }
        pcie_device::INFO => crate::platform::bcm2712::pcie::syscall_device_info(handle, arg),
        // The doorbell an MSI vector rings, bound once `MSI_ALLOC` answered.
        crate::abi::kernel_abi::doorbell::BIND_DOORBELL => {
            let (Some(vec), Some((doorbell, _))) = (
                crate::platform::bcm2712::pcie::vector_of(handle),
                crate::abi::kernel_abi::doorbell::parse_bind(arg),
            ) else {
                return answer::BAD_HANDLE;
            };
            // SAFETY: as BIND — the MSI mux state is touched only on the
            // scheduler thread, and the handler reads a whole slot.
            unsafe { crate::platform::bcm2712::pcie::pcie1_msi_bind_doorbell(vec, doorbell as i32) }
        }
        _ => answer::UNKNOWN_OP,
    }
}

/// PCIE_DEVICE `MSI_ALLOC`: arg out `[addr u64][len u32][data u32][vec u8]
/// [0;3]` (`pcie_device::msi`, an address answer); answers the vector's
/// index, which the kernel wraps in a signalling handle and hands the
/// doorbell the vector rings. The bound handle names the root complex whose
/// MSI mux serves it; only PCIe1 is wired.
///
/// # Safety
/// Scheduler thread only (bound-device table, MSI mux state).
unsafe fn msi_alloc(handle: i32, arg: &mut [u8]) -> i32 {
    use crate::kernel::sys::answer;
    use crate::platform::bcm2712::pcie_aliases::PcieRoot;
    match crate::platform::bcm2712::pcie::bound_device_root(handle) {
        None => answer::INVALID,
        Some(PcieRoot::Pcie2) => answer::UNKNOWN_OP,
        Some(PcieRoot::Pcie1) => {
            if !crate::platform::bcm2712::pcie::pcie1_msi_init() {
                return answer::NO_DEVICE;
            }
            if !PCIE1_MSI_SPI_REGISTERED {
                let _ = register_pcie1_msi_spi(
                    crate::platform::bcm2712::pcie::BCM2712_PCIE1_MSI_SPI_IRQ,
                );
                PCIE1_MSI_SPI_REGISTERED = true;
            }
            use crate::abi::contracts::hal::pcie_device::msi;
            match crate::platform::bcm2712::pcie::pcie1_msi_alloc_vector() {
                None => answer::NO_MEMORY,
                Some((vec, addr, data)) => {
                    let out = &mut arg[..msi::ARG_LEN];
                    out.fill(0);
                    out[msi::ADDR..msi::ADDR + 8].copy_from_slice(&addr.to_le_bytes());
                    // The doorbell window: the one 32-bit word the device
                    // writes `data` to.
                    out[msi::LEN..msi::LEN + 4].copy_from_slice(&4u32.to_le_bytes());
                    out[msi::DATA..msi::DATA + 4].copy_from_slice(&data.to_le_bytes());
                    out[msi::VEC] = vec;
                    crate::platform::bcm2712::pcie::VECTOR_BASE + i32::from(vec)
                }
            }
        }
    }
}

/// The `metal_device` table: device apertures, the PCIe1 DMA arenas and the
/// brcmstb scan-before-bind PCI operations.
static METAL_DEVICE: crate::kernel::module::metal_device::MetalDeviceOps =
    crate::kernel::module::metal_device::MetalDeviceOps {
        maintain: crate::arch::aarch64::cache::maintain,
        aperture: mmio_aperture,
        dma_alloc: bcm_dma_alloc,
        pci: Some(&METAL_PCI),
    };

static METAL_PCI: crate::kernel::module::metal_device::PciOps =
    crate::kernel::module::metal_device::PciOps {
        rescan: || crate::platform::bcm2712::pcie::enumerate() as i32,
        cfg_read32: crate::platform::bcm2712::pcie::syscall_cfg_read32,
        cfg_write32: crate::platform::bcm2712::pcie::syscall_cfg_write32,
    };

/// DMA memory from the PCIe1 arenas: the coherent one is mapped Normal
/// Non-cacheable by the boot tables, the streaming one write-back
/// cacheable; a device behind PCIe1 reaches both through the inbound BAR1
/// window (`pcie::enumerate`).
fn bcm_dma_alloc(
    kind: crate::kernel::module::metal_device::DmaKind,
    size: usize,
    align: usize,
) -> Option<u64> {
    use crate::kernel::module::metal_device::DmaKind;
    let phys = match kind {
        DmaKind::Coherent => {
            crate::platform::bcm2712::nic_ring::pcie1_dma_alloc_contig(size, align)
        }
        DmaKind::Streaming => {
            crate::platform::bcm2712::nic_ring::pcie1_dma_alloc_streaming(size, align)
        }
    };
    (phys != 0).then_some(phys as u64)
}

/// Protection impls (HalOps seam). On BCM2712 module protection is the EL0
/// MMU.
fn bcm_protection_register_module(
    module_idx: usize,
    regions: &crate::kernel::sys::hal::ModuleRegions,
) -> bool {
    isolation::register_module(
        module_idx,
        regions.code_base as u64,
        regions.code_size as u64,
        regions.state_ptr,
        regions.state_size,
        regions.heap_ptr,
        regions.heap_size,
    )
}

// ── VideoCore property mailbox: the TRANSPORT half ──────────────────────
//
// The MESSAGE half — which tag, how the value region is sized, which
// response codes mean the firmware actually answered — is
// `vc_mailbox.rs`, pure data, host-tested. What lives here
// is only what genuinely cannot run off a board: four register accesses,
// cache maintenance, and a bounded poll.

/// ARM↔VC mailbox block. Device tree `mailbox@7c013880` under
/// `soc@107c000000` (`ranges = <0x00 0x10 0x00 0x80000000>`), so physical
/// 0x10_7c01_3880 — the same identity-mapped Device aperture (GB 65,
/// 0x10_4000_0000..) that already carries RNG200 (0x10_7d20_8000) and the
/// GIC. Mapped Device-nGnRnE by `boot_mmu`, so a wrong OFFSET here is at
/// best a bounded timeout and may be an SError from the fabric (this SoC
/// reports errors on some unbacked reads — see the UBUS REPLY_ERR_DIS note
/// in `pcie.rs`); it is NOT a quiet guarantee, which is why the base is
/// pinned against the DT rather than probed.
const VC_MBOX_BASE: usize = crate::platform::chip::VC_MBOX_BASE;
/// Mailbox 0 (VC→ARM): read register and status.
const VC_MBOX_READ: usize = VC_MBOX_BASE;
const VC_MBOX0_STATUS: usize = VC_MBOX_BASE + 0x18;
/// Mailbox 1 (ARM→VC): write register and status.
const VC_MBOX_WRITE: usize = VC_MBOX_BASE + 0x20;
const VC_MBOX1_STATUS: usize = VC_MBOX_BASE + 0x38;
const VC_MBOX_FULL: u32 = 1 << 31;
const VC_MBOX_EMPTY: u32 = 1 << 30;
/// The property-tags channel (ARM→VC).
const VC_CH_PROPERTY: u32 = 8;
/// Status reads per wait before giving up. Device-memory reads are on the
/// order of 100 ns, so this is roughly a tenth of a second — far past the
/// ~100 µs a property call takes, and it runs on a lazy provider call
/// (`CUSTODY`/`DESCRIBE`), never on the boot path, so the worst case is one
/// slow syscall that answers `false`.
const VC_MBOX_POLL_BOUND: u32 = 1_000_000;

/// The property buffer, and the invariant that makes the cache maintenance
/// below LEGAL rather than merely fast.
///
/// `dc ivac` discards a line without writeback. If this buffer shared a
/// cache line with a neighbouring kernel static, invalidating "our" line
/// would throw away the neighbour's dirty data — silent corruption of an
/// unrelated static — and a neighbour dirtied between our pre-ring clean
/// and the VC's response would write back OVER the response. So the buffer
/// must own its cache lines exclusively: aligned to 128 (CWG-safe on A76;
/// lines are 64) and padded to a whole number of lines. 32 words = 128
/// bytes = exactly its own lines; also headroom for any future tag (the
/// OTP exchange needs 16).
#[repr(C, align(128))]
struct VcMboxBuf([u32; 32]);
static mut VC_MBOX_BUF: VcMboxBuf = VcMboxBuf([0; 32]);

/// One caller at a time; the loser answers `false` (fail-safe) rather than
/// sharing the buffer. Needed because provider syscalls execute on the
/// calling core and this platform runs module domains on secondaries —
/// two cores CAN be in `CUSTODY` at once. `compare_exchange` with
/// Acquire/Release so the winner's buffer writes are ordered against the
/// flag; every exit path below releases it, because in a kernel with no
/// RAII a leaked flag would be a permanent SOFTWARE custody until reboot.
static VC_MBOX_BUSY: crate::arch::atomic::AtomicBool = crate::arch::atomic::AtomicBool::new(false);

/// Clean+invalidate the buffer's lines to PoC. Same idiom as the
/// `DMA_FLUSH`/`DMA_INVALIDATE` maintenance (the PoC pair) — NOT the
/// OTA-staging sequence, which is the PoU/instruction-coherency idiom.
///
/// # Safety
/// `addr..addr+len` must be valid mapped memory owned by the caller.
unsafe fn vc_cache_civac(addr: usize, len: usize) {
    let mut ptr = addr & !63;
    let end = (addr + len + 63) & !63;
    while ptr < end {
        core::arch::asm!("dc civac, {}", in(reg) ptr, options(nostack));
        ptr += 64;
    }
    core::arch::asm!("dsb sy");
}

/// One property-mailbox exchange over `VC_MBOX_BUF[..words]`.
///
/// `true` means the firmware took our address and answered SOMETHING at it
/// — whether it answered *successfully* is the parser's question, asked on
/// the buffer afterwards. Every failure path answers `false`, which the
/// caller turns into `SealProvenance::None`, which is the custody this part
/// reported before any of this existed.
///
/// # Safety
/// Kernel context; MMIO to the mailbox block; exclusive buffer access is
/// guaranteed by `VC_MBOX_BUSY` (taken by the caller).
unsafe fn vc_property_exchange(words: usize) -> bool {
    // Identity map: VA == PA for kernel DRAM on this platform (boot_mmu maps
    // all of DRAM 1:1), so the buffer's address IS its physical address. The
    // mailbox word is 32-bit — `(phys & !0xF) | channel` — so a buffer that
    // ever ended up above 4 GB is refused rather than truncated into
    // somebody else's memory.
    let addr = core::ptr::addr_of_mut!(VC_MBOX_BUF) as usize;
    if addr > (u32::MAX as usize) - 128 {
        return false;
    }
    let len = words * 4;

    // Push the request to PoC so the VC reads what we wrote, and drop our
    // own lines so the response is read from RAM, not stale cache.
    vc_cache_civac(addr, len);

    // Ring: wait for space, write `[phys | channel]`.
    let mut waited = 0u32;
    while core::ptr::read_volatile(VC_MBOX1_STATUS as *const u32) & VC_MBOX_FULL != 0 {
        waited += 1;
        if waited > VC_MBOX_POLL_BOUND {
            return false;
        }
    }
    core::ptr::write_volatile(
        VC_MBOX_WRITE as *mut u32,
        (addr as u32 & !0xF) | VC_CH_PROPERTY,
    );

    // Await OUR response. Status EMPTY==0 only says "a message is waiting";
    // the read word carries the channel in its low nibble and the address
    // above — anything not ours (another channel, RAZ garbage on a quiet
    // bus) is discarded and the wait continues, inside the same bound.
    waited = 0;
    loop {
        while core::ptr::read_volatile(VC_MBOX0_STATUS as *const u32) & VC_MBOX_EMPTY != 0 {
            waited += 1;
            if waited > VC_MBOX_POLL_BOUND {
                return false;
            }
        }
        let word = core::ptr::read_volatile(VC_MBOX_READ as *const u32);
        if word & 0xF == VC_CH_PROPERTY && word & !0xF == addr as u32 & !0xF {
            break;
        }
        waited += 1;
        if waited > VC_MBOX_POLL_BOUND {
            return false;
        }
    }

    // Drop any line speculatively fetched while the VC owned the memory,
    // so the parse below reads the firmware's bytes and not our stale ones.
    vc_cache_civac(addr, len);
    true
}

/// Read this board's provisioned sealing key: the raw customer-OTP bytes,
/// `[SEAL_KEY_MAGIC][28 key bytes]` per the layout pinned in
/// `vc_mailbox.rs`.
///
/// Build (host-tested core) → exchange (the transport above) → parse
/// (host-tested core) → rows to LE bytes. `true` ONLY when a processed,
/// well-formed firmware reply yielded exactly the eight rows — and even
/// then the caller's rule still checks the magic and per-row degeneracy,
/// so a mis-addressed or partially-provisioned read answers `None`.
///
/// Provisioning is a separate act and is not this function's business:
/// blowing fuses is irreversible and belongs to a deliberate, audited step,
/// not to a boot path. This only ever READS.
fn bcm_read_device_seal_key(out: &mut [u8; 32]) -> bool {
    use super::vc_mailbox as k;

    if VC_MBOX_BUSY
        .compare_exchange(
            false,
            true,
            crate::arch::atomic::Ordering::AcqRel,
            crate::arch::atomic::Ordering::Acquire,
        )
        .is_err()
    {
        // A concurrent caller holds the buffer. `false` here is transient
        // and fail-safe — and `bcm_seal_provenance` memoizes SUCCESS, so
        // after the first good read this path is effectively unreachable.
        return false;
    }
    // SAFETY: the CAS above grants exclusive access to `VC_MBOX_BUF`, the
    // exchange's MMIO targets the DT-pinned mailbox block in the mapped
    // Device aperture, and the flag is released on every path below.
    let ok = unsafe {
        let buf = &mut (*core::ptr::addr_of_mut!(VC_MBOX_BUF)).0;
        let result = (|| {
            let words =
                k::build_get_customer_otp(buf, k::CUSTOMER_OTP_FIRST_ROW, k::CUSTOMER_OTP_ROWS)?;
            if !vc_property_exchange(words) {
                return None;
            }
            let rows = k::parse_get_customer_otp(&buf[..words], k::CUSTOMER_OTP_ROWS)?;
            for (i, row) in rows.iter().enumerate() {
                out[i * 4..i * 4 + 4].copy_from_slice(&row.to_le_bytes());
            }
            Some(())
        })();
        result.is_some()
    };
    VC_MBOX_BUSY.store(false, crate::arch::atomic::Ordering::Release);
    ok
}

/// This board's sealing provenance, memoized on SUCCESS only.
///
/// `SEAL_KEY_DERIVE` asks on every derivation, and each ask is a
/// full cache-maintained mailbox round trip — plus, under concurrency, the
/// busy-flag loser would transiently answer `None`, and a provenance
/// check racing an unrelated `DESCRIBE` would refuse spuriously. A
/// validated `DeviceUnique` read of OTP cannot become truer or falser
/// later, so a confirmed answer is cached forever; a FAILURE is never
/// cached, because "the mailbox was busy" must not become "this board has
/// no device key" for the rest of the boot.
fn bcm_seal_provenance() -> crate::kernel::sys::seal_provenance::SealProvenance {
    use crate::arch::atomic::{AtomicU8, Ordering};
    static CONFIRMED: AtomicU8 = AtomicU8::new(0);
    if CONFIRMED.load(Ordering::Acquire) == 1 {
        return crate::kernel::sys::seal_provenance::SealProvenance::DeviceUnique;
    }
    static REPORTED: crate::arch::atomic::AtomicBool = crate::arch::atomic::AtomicBool::new(false);
    let mut blob = [0u8; 32];
    let ok = bcm_read_device_seal_key(&mut blob);
    let p = crate::kernel::sys::seal_provenance::provenance_from_hardware_key(ok, &blob);
    if matches!(
        p,
        crate::kernel::sys::seal_provenance::SealProvenance::DeviceUnique
    ) {
        // The sealing key: the OTP's key bytes (rows 1..8, after the KSK1
        // magic) expanded under this platform's context, as the provenance
        // rule asks of a key shorter than 32 bytes.
        let mut h = crate::kernel::security::crypto::sha256::Sha256::new();
        h.update(b"fluxor/seal/bcm2712/v1");
        h.update(&blob[4..32]);
        let key = h.finalize();
        // SAFETY: written once, before CONFIRMED publishes it.
        unsafe {
            *core::ptr::addr_of_mut!(SEAL_KEY) = key;
        }
        CONFIRMED.store(1, Ordering::Release);
    }
    blob.fill(0);
    if !REPORTED.swap(true, Ordering::AcqRel) {
        // Said once: whether this board can seal at all is the first thing a
        // reader of its log needs to know about its keys.
        let what = if matches!(
            p,
            crate::kernel::sys::seal_provenance::SealProvenance::DeviceUnique
        ) {
            "device key in OTP: keys sealed and kept on the node's store"
        } else {
            "no device key in OTP: keys are not sealed, and live only until reboot"
        };
        crate::info!("[seal] {what}");
    }
    p
}

/// The sealing key derived from the OTP, once `bcm_seal_provenance_pi5` has
/// confirmed a device key (never written otherwise).
static mut SEAL_KEY: [u8; 32] = [0; 32];

/// The sealing key, when this board has a device key.
fn bcm_seal_key() -> Option<[u8; 32]> {
    {
        if matches!(
            bcm_seal_provenance(),
            crate::kernel::sys::seal_provenance::SealProvenance::DeviceUnique
        ) {
            // SAFETY: published before CONFIRMED, never written again.
            return Some(unsafe { *core::ptr::addr_of!(SEAL_KEY) });
        }
    }
    None
}

pub(super) static BCM2712_HAL_OPS: HalOps = HalOps {
    irq: Irq {
        disable: bcm_disable_interrupts,
        restore: bcm_restore_interrupts,
        bind: irq_bind,
        unbind: irq_unbind,
        mask: irq_mask,
        isr_frame: crate::arch::fp_frame::call_isr_entry,
        ring_line: Some(ring_line),
        in_handler: None,
    },
    // No RTC: the wall clock is the anchored one (`sys::clock`).
    time: Time {
        now_micros: crate::arch::aarch64::guard::now_micros,
        read_cycle_count: bcm_read_cycle_count,
        wall: None,
    },
    power: crate::kernel::sys::hal::Power {
        enter: crate::arch::aarch64::power::enter,
        ring: crate::arch::aarch64::power::ring,
        block_of: None,
        irq_block: None,
        set_point: None,
        inputs: crate::kernel::config::facts::POWER_INPUTS,
        arm_input: None,
    },
    mem: Mem {
        flash_base: bcm_flash_base,
        flash_end: bcm_flash_end,
        apply_code_bit: bcm_apply_code_bit,
        validate_fn_addr: bcm_validate_fn_addr,
        validate_module_base: bcm_validate_module_base,
        validate_fn_in_code: bcm_validate_fn_in_code,
        code_region_protect: bcm_code_region_protect,
        pic_barrier: bcm_pic_barrier,
        csprng_fill: bcm_csprng_fill,
        report_map: Some(super::memmap::report),
        raw_noise: None,
        spin_backoff: yield_hint,
        ram_copy: None,
    },
    // The sealing key derives from the OTP's device key and nothing else: a
    // key stored beside the records it seals protects nothing and would
    // still read as `HostReadable`, a stronger claim than the truth. A board
    // whose OTP holds no device key has no sealing key (`None`).
    seal: Seal {
        provenance: bcm_seal_provenance,
        key: bcm_seal_key,
        signing_root: crate::kernel::security::root::image_root,
    },
    // Binary-safe debug-UART write (PL011): the telemetry `transport_buffer`
    // sink.
    console: Console {
        serial_write: |b| uart::uart_nonblocking_write(b),
    },
    boot: Boot {
        init_providers: bcm_init_providers,
        release_module_handles: bcm_release_module_handles,
        module_wakes: |_| false,
        runtime_params: bcm_runtime_params,
        firmware_image: Some(ram_image_window),
        graph_slot: None,
        record_sector: None,
        check_hardware: None,
        plan_tables: hal_plan_tables,
        admitted_slots: None,
        flash_layout: None,
        ethernet_mac: Some(super::chip::ethernet_mac),
    },
    guard: Some(&GUARD),
    smp: Some(&SMP),
    protection: Some(&PROTECTION),
    metal_device: Some(&METAL_DEVICE),
    host_provider: None,
    step_seam: None,
    host_memory: None,
};

/// The step guard (advisory, on the generic timer) and the module timer,
/// which the domain loops poll.
static GUARD: Guard = Guard {
    step_init: || {},
    step_arm: crate::arch::aarch64::guard::step_arm,
    step_disarm: crate::arch::aarch64::guard::step_disarm,
    step_post_check: crate::arch::aarch64::guard::step_post_check,
    step_pause: crate::arch::aarch64::guard::step_pause,
    step_resume: crate::arch::aarch64::guard::step_resume,
    timer_init: bcm_module_timer_init,
    timer_start: bcm_module_timer_start,
    timer_stop: bcm_module_timer_stop,
    timer_poll: bcm_module_timer_poll,
};

/// EL0 isolation. An isolated module's stack sits above an unmapped guard
/// page and the composer admits every other module against that same
/// figure, so there is no fence to arm.
static PROTECTION: Protection = Protection {
    reset: isolation::reset_isolation,
    register_module: bcm_protection_register_module,
    release_module: isolation::release_module,
    gateway_table: isolation::gateway_table,
    protected_call: isolation::protected_call,
    stack_fence_arm: |_| {},
    stack_fence_intact: || true,
    region_model: None,
    exception_frame_bytes: 0,
    slots: Some(|| (isolation::slots_in_use(), isolation::free_slots())),
    size_slots: Some(isolation::size_slots),
};

extern "C" {
    static __end_data_addr: u8;
    /// First byte `_start` zeroes on a RAM-loaded image: the end of the
    /// window the node image after the kernel lies in.
    static __bss_start: u8;
}

/// The node image after the kernel: from the end of the file-backed sections
/// up to `.bss`, which `_start` zeroes before `main`.
fn ram_image_window() -> (u32, u32) {
    // SAFETY: linker symbols; only their addresses are taken.
    let (end, bss) = unsafe {
        (
            &__end_data_addr as *const u8 as u32,
            &__bss_start as *const u8 as usize,
        )
    };
    let at = end.div_ceil(256) * 256;
    (at, (bss as u32).saturating_sub(at))
}

// iproc-rng200 registers (BCM2712 / Pi 5). DT: soc@107c000000/rng@7d208000
// with ranges <0x0 0x10_0000_0000 0x8000_0000>. The block's map, as the
// upstream `iproc-rng200` driver programs it: control, the two soft resets,
// the interrupt status word, and the output FIFO with its count register.
const RNG200_BASE: usize = crate::platform::chip::RNG200_BASE;
const RNG200_CTRL: *mut u32 = RNG200_BASE as *mut u32;
const RNG200_RNG_SOFT_RESET: *mut u32 = (RNG200_BASE + 0x04) as *mut u32;
const RNG200_RBG_SOFT_RESET: *mut u32 = (RNG200_BASE + 0x08) as *mut u32;
const RNG200_INT_STATUS: *mut u32 = (RNG200_BASE + 0x18) as *mut u32;
const RNG200_FIFO_DATA: *const u32 = (RNG200_BASE + 0x20) as *const u32;
const RNG200_FIFO_COUNT: *const u32 = (RNG200_BASE + 0x24) as *const u32;
/// `RNG_CTRL` generator-enable field.
const RNG200_RBGEN_MASK: u32 = (1 << 13) - 1;
const RNG200_RBGEN_ENABLE: u32 = 0x1;
/// `RNG_INT_STATUS`: the generator locked itself out after a health-test
/// failure and produces nothing until reset.
const RNG200_MASTER_FAIL_LOCKOUT: u32 = 1 << 31;
/// `RNG_FIFO_COUNT`: words waiting in the output FIFO.
const RNG200_FIFO_COUNT_MASK: u32 = 0xFF;

/// Bring the generator to a known-running state: generator off, both
/// soft resets pulsed, interrupt status cleared, generator on.
unsafe fn rng200_restart() {
    let ctrl = core::ptr::read_volatile(RNG200_CTRL) & !RNG200_RBGEN_MASK;
    core::ptr::write_volatile(RNG200_CTRL, ctrl);
    core::ptr::write_volatile(RNG200_RNG_SOFT_RESET, 1);
    core::ptr::write_volatile(RNG200_RNG_SOFT_RESET, 0);
    core::ptr::write_volatile(RNG200_RBG_SOFT_RESET, 1);
    core::ptr::write_volatile(RNG200_RBG_SOFT_RESET, 0);
    let pending = core::ptr::read_volatile(RNG200_INT_STATUS);
    core::ptr::write_volatile(RNG200_INT_STATUS, pending);
    core::ptr::write_volatile(RNG200_CTRL, ctrl | RNG200_RBGEN_ENABLE);
}

/// The kernel's random pool, seeded from the RNG200 at the first draw and
/// stirred with fresh RNG200 words on every draw.
static POOL: crate::kernel::security::rng::Pool = crate::kernel::security::rng::Pool::new();

/// Bytes of RNG200 output the pool is seeded with, and stirred with per draw.
const SEED_BYTES: usize = 64;
const STIR_BYTES: usize = 16;

/// Fill `buf` from the kernel's random pool ([`HalOps::csprng_fill`]): 0, or
/// `IO_FAILED` when the RNG200 cannot seed or stir it — a dead source is refused,
/// never papered over.
///
/// [`HalOps::csprng_fill`]: crate::kernel::sys::hal::HalOps::csprng_fill
fn bcm_csprng_fill(buf: &mut [u8]) -> i32 {
    if !POOL.seeded() {
        let mut seed = [0u8; SEED_BYTES];
        if rng200_read(&mut seed) != 0 {
            return crate::kernel::sys::answer::IO_FAILED;
        }
        POOL.seed(&[&seed], true);
        seed.fill(0);
    }
    let mut fresh = [0u8; STIR_BYTES];
    if rng200_read(&mut fresh) != 0 {
        return crate::kernel::sys::answer::IO_FAILED;
    }
    let rc = POOL.fill(buf, &fresh);
    fresh.fill(0);
    rc
}

/// Raw words from the iproc-rng200 TRNG, the pool's source. A word is taken
/// only from a running generator's FIFO, and a zero word is never entropy:
/// the source presents zeros while unseeded or locked out, so zeros are
/// discarded, a run of them restarts the block, and a run that outlasts the
/// restart is a dead source. Returns 0, or `IO_FAILED` when the source failed.
fn rng200_read(buf: &mut [u8]) -> i32 {
    let len = buf.len();
    // SAFETY: iproc-rng200 MMIO is the documented BCM2712 RNG block;
    // mapped by `boot_mmu::init_page_tables`.
    unsafe {
        // The waits are time-bounded: the FIFO refills in microseconds,
        // so a wait this long is a hardware fault, not a race.
        const WORD_WAIT_US: u64 = 1_000_000;
        const ZERO_RUN_RESTART: u32 = 64;
        const ZERO_RUN_FATAL: u32 = 4096;
        let status = core::ptr::read_volatile(RNG200_INT_STATUS);
        let ctrl = core::ptr::read_volatile(RNG200_CTRL);
        if status & RNG200_MASTER_FAIL_LOCKOUT != 0
            || ctrl & RNG200_RBGEN_MASK != RNG200_RBGEN_ENABLE
        {
            rng200_restart();
        }
        let mut zero_run = 0u32;
        let mut restarted = false;
        let mut i = 0usize;
        while i < len {
            let deadline = crate::arch::aarch64::guard::now_micros() + WORD_WAIT_US;
            while core::ptr::read_volatile(RNG200_FIFO_COUNT) & RNG200_FIFO_COUNT_MASK == 0
                && crate::arch::aarch64::guard::now_micros() < deadline
            {
                core::hint::spin_loop();
            }
            if core::ptr::read_volatile(RNG200_FIFO_COUNT) & RNG200_FIFO_COUNT_MASK == 0 {
                crate::error!("[rng200] FATAL: entropy timeout");
                return crate::kernel::sys::answer::IO_FAILED;
            }
            let word = core::ptr::read_volatile(RNG200_FIFO_DATA);
            if word == 0 {
                zero_run += 1;
                if zero_run == ZERO_RUN_RESTART && !restarted {
                    rng200_restart();
                    restarted = true;
                }
                if zero_run >= ZERO_RUN_FATAL {
                    crate::error!("[rng200] FATAL: only zero words");
                    return crate::kernel::sys::answer::IO_FAILED;
                }
                continue;
            }
            zero_run = 0;
            let bytes = word.to_le_bytes();
            let mut j = 0;
            while j < 4 && i < len {
                buf[i] = bytes[j];
                i += 1;
                j += 1;
            }
        }
    }
    0
}

/// [`crate::kernel::sys::hal::Boot::plan_tables`]: this platform's plan.
///
/// # Safety
/// As `chip::plan_tables`.
unsafe fn hal_plan_tables(
    size: crate::kernel::sys::hal::TableSizing<'_>,
) -> Result<(), crate::kernel::sys::resource_ledger::Refused> {
    // SAFETY: the caller's contract, forwarded.
    unsafe { super::chip::plan_tables(size) }
}

/// A spin's pause: `YIELD`, a hint, side-effect-free at any privilege level.
fn yield_hint() {
    // SAFETY: as above.
    unsafe { core::arch::asm!("yield", options(nomem, nostack)) };
}

/// `RING_CORE`: a software-generated interrupt to one core.
fn ring_line(core: u8, line: u8) -> bool {
    if usize::from(core) >= crate::arch::aarch64::exception::MAX_CORES || line > 15 {
        return false;
    }
    // SAFETY: the interrupt controller is configured and initialised on
    // every core before any module runs; `core` and `line` are in range.
    unsafe { crate::arch::aarch64::gic::send_sgi(u32::from(core), u32::from(line)) };
    true
}
