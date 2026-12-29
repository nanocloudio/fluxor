// The kernel's hooks into the `uefi` runtime: the counter for time, the console
// for serial, and what this runtime lacks reported as such.
//
// A UEFI guest has no hardware key, so nothing seals (`SealProvenance::None`)
// and the vault keeps its keys in RAM. Entropy is the firmware's seed and the
// architecture's RNDR where the core has it; with neither, `csprng_fill` fails
// closed.

use crate::arch::aarch64::{gic, timer};
use crate::kernel::sys::hal::{Boot, Console, Guard, HalOps, Irq, Mem, Seal, Time};

fn disable_interrupts() -> u32 {
    let daif: u32;
    // SAFETY: reads and writes the interrupt mask; no memory effects.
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

fn restore_interrupts(saved: u32) {
    // SAFETY: writes the interrupt mask; no memory effects.
    unsafe {
        core::arch::asm!("msr daif, {0:x}", in(reg) saved, options(nomem, nostack, preserves_flags));
    }
}

fn read_cycle_count() -> u32 {
    timer::read_timer_count_64() as u32
}

/// Make code written through the data cache fetchable before it runs: clean it
/// to the point of unification by the smallest data-cache line `CTR_EL0`
/// reports, then invalidate every core's instruction cache (ARM DDI 0487, the
/// sequence for modified code). A region that is not to be executed needs
/// nothing: the kernel's RAM is mapped writable and executable.
fn code_region_protect(region: &mut [u8], executable: bool) -> bool {
    if !executable {
        return true;
    }
    let ctr: u64;
    // SAFETY: reads an identification register.
    unsafe { core::arch::asm!("mrs {}, ctr_el0", out(reg) ctr, options(nomem, nostack)) };
    let line = 4usize << ((ctr >> 16) & 0xF);
    let base = region.as_mut_ptr() as usize;
    let end = base.saturating_add(region.len());
    let mut p = base & !(line - 1);
    while p < end {
        // SAFETY: cache maintenance by address over the caller's mapped region.
        unsafe { core::arch::asm!("dc cvau, {}", in(reg) p, options(nostack, preserves_flags)) };
        p += line;
    }
    // SAFETY: barriers and an instruction-cache invalidate; no data effects.
    unsafe {
        core::arch::asm!(
            "dsb ish",
            "ic ialluis",
            "dsb ish",
            "isb",
            options(nostack, preserves_flags)
        )
    };
    true
}

/// The kernel's random pool, seeded at boot from the firmware's bytes and the
/// core's RNDR and stirred with RNDR on every draw.
static POOL: crate::kernel::security::rng::Pool = crate::kernel::security::rng::Pool::new();

/// The core's RNDR, if `ID_AA64ISAR0_EL1` says it has one and it delivered.
fn rndr() -> Option<u64> {
    let isar0: u64;
    // SAFETY: reads an identification register.
    unsafe {
        core::arch::asm!("mrs {}, id_aa64isar0_el1", out(reg) isar0, options(nomem, nostack))
    };
    if (isar0 >> 60) & 0xF == 0 {
        return None;
    }
    let (value, ok): (u64, u64);
    // SAFETY: the register exists, by the check above; NZCV says whether it
    // delivered.
    unsafe {
        core::arch::asm!(
            "mrs {v}, s3_3_c2_c4_0",
            "cset {o}, ne",
            v = out(reg) value,
            o = out(reg) ok,
            options(nomem, nostack),
        );
    }
    (ok != 0).then_some(value)
}

/// Mix the firmware's bytes and the core's into the pool. Returns which sources
/// gave anything: `(firmware, rndr)`.
pub fn seed_entropy(firmware: &[u8]) -> (bool, bool) {
    let hardware = rndr();
    let sources = (!firmware.is_empty(), hardware.is_some());
    POOL.seed(
        &[
            firmware,
            &hardware.unwrap_or(0).to_le_bytes(),
            &timer::read_timer_count_64().to_le_bytes(),
        ],
        sources.0 || sources.1,
    );
    sources
}

/// A draw from the pool. Its sources answer at boot or not at all, so a pool
/// they did not seed then never will be: that is the source's failure
/// (`FAILED`), not a wait (`RETRY`).
fn csprng_fill(buf: &mut [u8]) -> i32 {
    if !POOL.seeded() {
        return crate::kernel::sys::answer::FAILED;
    }
    POOL.fill(buf, &rndr().unwrap_or(0).to_le_bytes())
}

fn init_providers() {
    crate::kernel::module::syscalls::register_system_extension(super::metal_device::dispatch);
    crate::kernel::module::provider::register_platform_handle_slots(
        super::metal_device::handle_slots,
    );
}

pub static HAL_OPS: HalOps = HalOps {
    irq: Irq {
        disable: disable_interrupts,
        restore: restore_interrupts,
        bind: gic::irq_bind,
        unbind: gic::irq_unbind,
        mask: gic::irq_mask,
        isr_frame: crate::arch::fp_frame::call_isr_entry,
        ring_line: Some(ring_line),
        in_handler: None,
    },
    // The firmware's clock is not handed over: the wall clock is the
    // anchored one (`sys::clock`).
    time: Time {
        now_micros: crate::arch::aarch64::guard::now_micros,
        read_cycle_count,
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
        flash_base: || 0,
        flash_end: || 0,
        apply_code_bit: |addr| addr,
        validate_fn_addr: |addr| addr != 0 && addr & 0x3 == 0,
        validate_module_base: |addr| addr != 0 && addr & 0x3 == 0,
        validate_fn_in_code: |addr, base, size| {
            base != 0 && size != 0 && addr >= base && addr < base.saturating_add(size as usize)
        },
        code_region_protect,
        pic_barrier: || {
            // SAFETY: barriers after a module call; no memory effects of their own.
            unsafe { core::arch::asm!("dsb sy", "isb") };
        },
        csprng_fill,
        report_map: None,
        raw_noise: None,
        spin_backoff: yield_hint,
        ram_copy: None,
    },
    seal: Seal {
        provenance: || crate::kernel::sys::seal_provenance::SealProvenance::None,
        key: || None,
        signing_root: crate::kernel::security::root::image_root,
    },
    console: Console {
        serial_write: super::entry::serial_write,
    },
    boot: Boot {
        init_providers,
        release_module_handles: |_| {},
        module_wakes: |_| false,
        // No runtime parameter store: compiled params in place, provisioned
        // params written out from the node's record.
        runtime_params: |_, compiled| crate::kernel::boot::provision::runtime_params(compiled),
        firmware_image: Some(ram_image_window),
        graph_slot: None,
        record_sector: None,
        check_hardware: None,
        plan_tables: hal_plan_tables,
        admitted_slots: None,
        flash_layout: None,
        ethernet_mac: None,
    },
    guard: Some(&GUARD),
    smp: Some(&super::entry::SMP),
    protection: None,
    metal_device: Some(&super::metal_device::METAL_DEVICE),
    host_provider: None,
    step_seam: None,
    host_memory: None,
};

/// The step guard, advisory on the generic timer. This runtime runs no
/// `timer` domain, so the module timer is never started.
static GUARD: Guard = Guard {
    step_init: || {},
    step_arm: crate::arch::aarch64::guard::step_arm,
    step_disarm: crate::arch::aarch64::guard::step_disarm,
    step_post_check: crate::arch::aarch64::guard::step_post_check,
    step_pause: crate::arch::aarch64::guard::step_pause,
    step_resume: crate::arch::aarch64::guard::step_resume,
    timer_init: || {},
    timer_start: |_| {},
    timer_stop: || {},
    timer_poll: || {},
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
