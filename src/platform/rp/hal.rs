//! The RP HAL table: the NVIC, the monotonic timer, the execute-in-place
//! flash window, the step guard and module timer, the MPU, the OTP seal key
//! and the fallback UART.

use crate::kernel::exec::bare_metal::WakeLatch;
use crate::kernel::sys::hal::{Boot, Console, Guard, HalOps, Irq, Mem, Seal, Time};

/// HAL `irq_bind` for RP: enable the NVIC line for an `irq` module's IRQ so it
/// dispatches through the vector table's default interrupt handler →
/// `irq_trampoline`. The `event_handle` and `ack` parameters are
/// unused on RP (dispatch is by IRQ number). Returns 0.
///
/// Each core has an NVIC only it can write, so a line is enabled by the core
/// it is bound to: at once when that is the calling core, and otherwise
/// recorded for core 1, which applies its line set before it next runs a
/// pass. A line one core owns is refused to the other.
fn rp_irq_bind(
    irq: u32,
    _event_handle: i32,
    _line: crate::kernel::sys::hal::IrqLine,
    target_core: u8,
) -> i32 {
    // The die's interrupt lines, `0..IRQ_COUNT` (the silicon TOML's
    // `irq_count`, which the vector table is built from). The build-time
    // interrupt-mode validator rejects out-of-range IRQs; this is the runtime
    // backstop — a line past the table has no vector, and `NVIC::unmask` past
    // the ceiling would index the ISER/ICER registers out of bounds.
    if irq as usize >= crate::platform::chip::IRQ_COUNT {
        return crate::kernel::sys::errno::EINVAL;
    }
    // The DMA's two lines are the kernel's: the scan lists' interrupt.
    if crate::platform::rp::dma::IRQ_LINES.contains(&(irq as u16)) {
        return crate::kernel::sys::errno::EBUSY;
    }
    #[cfg(feature = "smp")]
    {
        use crate::platform::rp::core1;
        let here = crate::platform::chip::core_id();
        if target_core == 1 {
            if CORE0_LINES[(irq / 32) as usize].load(crate::arch::atomic::Ordering::Acquire)
                & (1 << (irq % 32))
                != 0
            {
                return crate::kernel::sys::errno::EBUSY;
            }
            return if core1::bind_line(irq) {
                if here == 1 {
                    core1::mask_line(irq, false);
                }
                0
            } else {
                crate::kernel::sys::errno::EINVAL
            };
        }
        if target_core != 0 || here != 0 {
            // Core 0's NVIC is core 0's to write.
            return crate::kernel::sys::errno::ENOTSUP;
        }
        if core1::owns_line(irq) {
            return crate::kernel::sys::errno::EBUSY;
        }
        CORE0_LINES[(irq / 32) as usize]
            .fetch_or(1 << (irq % 32), crate::arch::atomic::Ordering::AcqRel);
    }
    #[cfg(not(feature = "smp"))]
    let _ = target_core;
    // Unmasking is sound: the line only fires once its peripheral asserts,
    // and an unowned fire is masked by `DefaultHandler`. A number outside the
    // NVIC window is refused rather than wrapped onto another line.
    if !crate::arch::cortex_m::nvic_unmask(irq as u16) {
        return crate::kernel::sys::errno::EINVAL;
    }
    0
}

/// The lines bound to core 0, a bit per line, so a bind for core 1 of a line
/// core 0 holds is refused.
#[cfg(feature = "smp")]
static CORE0_LINES: [crate::arch::atomic::AtomicU32; 2] =
    [const { crate::arch::atomic::AtomicU32::new(0) }; 2];

/// HAL `irq_mask` for RP: one NVIC clear- or set-enable write, on the core
/// that owns the line.
fn rp_irq_mask(irq: u32, masked: bool) {
    #[cfg(feature = "smp")]
    if crate::platform::rp::core1::owns_line(irq) {
        crate::platform::rp::core1::mask_line(irq, masked);
        return;
    }
    if let Ok(irq) = u16::try_from(irq) {
        if masked {
            crate::arch::cortex_m::nvic_mask(irq);
        } else {
            crate::arch::cortex_m::nvic_unmask(irq);
        }
    }
}

/// HAL `irq_unbind` for RP: mask the NVIC line `rp_irq_bind` enabled, on the
/// core that owns it.
fn rp_irq_unbind(irq: u32) -> i32 {
    #[cfg(feature = "smp")]
    {
        if crate::platform::rp::core1::owns_line(irq) {
            return if crate::platform::rp::core1::unbind_line(irq) {
                0
            } else {
                crate::kernel::sys::errno::EINVAL
            };
        }
        if irq < 64 {
            CORE0_LINES[(irq / 32) as usize]
                .fetch_and(!(1 << (irq % 32)), crate::arch::atomic::Ordering::AcqRel);
        }
    }
    match u16::try_from(irq) {
        Ok(irq) if crate::arch::cortex_m::nvic_mask(irq) => 0,
        _ => crate::kernel::sys::errno::EINVAL,
    }
}

/// Scheduler wake latch. Producers set it and then `SEV`; core 0's step loop
/// consumes it. Latch first, event second — the
/// reverse order loses a wake whenever the consumer's `WFE` returns between
/// the two.
pub static SCHEDULER_WAKE: WakeLatch = WakeLatch::new();

fn rp_disable_interrupts() -> u32 {
    let primask: u32;
    // SAFETY: MRS PRIMASK + CPSID i are interrupt-control instructions
    // on Cortex-M; no operands beyond the register variable.
    unsafe {
        core::arch::asm!(
            "mrs {}, PRIMASK",
            "cpsid i",
            out(reg) primask,
            options(nomem, nostack, preserves_flags),
        );
    }
    primask
}

fn rp_restore_interrupts(saved: u32) {
    // SAFETY: MSR PRIMASK restores the prior interrupt-disable mask;
    // counterpart to rp_disable_interrupts above.
    unsafe {
        core::arch::asm!(
            "msr PRIMASK, {}",
            in(reg) saved,
            options(nomem, nostack, preserves_flags),
        );
    }
}

fn rp_wake_scheduler() {
    // Latch first, event second. The reverse order loses a wake whenever the
    // consumer's `WFE` returns between the two.
    SCHEDULER_WAKE.signal();
    crate::arch::cortex_m::sev();
}

// Flash bounds come from linker symbols declared in
// `linker/memory-rp2350.x` / `linker/memory-rp2040.x` (`__flash_start__` /
// `__flash_end__`) rather than being hardcoded. The linker's view is
// the authoritative one — RP2350 ships with a 4 MiB flash region and
// RP2040 with 2 MiB, so any constant baked into the kernel would
// either be permissive (admitting tampered addresses past the real
// end) or fragile across silicon variants.
extern "C" {
    static __flash_start__: u8;
    static __flash_end__: u8;
}

#[inline(always)]
fn flash_start() -> usize {
    // SAFETY: linker-defined symbol; we only take its address, never deref.
    unsafe { &__flash_start__ as *const u8 as usize }
}
#[inline(always)]
fn flash_end_addr() -> usize {
    // SAFETY: linker-defined symbol; we only take its address, never deref.
    unsafe { &__flash_end__ as *const u8 as usize }
}

fn rp_flash_base() -> usize {
    flash_start()
}
fn rp_flash_end() -> usize {
    flash_end_addr()
}
fn rp_apply_code_bit(addr: usize) -> usize {
    addr | 1
}

fn rp_validate_fn_addr(addr: usize) -> bool {
    if addr & 1 == 0 {
        return false;
    }
    let instr_addr = addr & !1;
    (flash_start()..flash_end_addr()).contains(&instr_addr)
}

fn rp_validate_module_base(addr: usize) -> bool {
    (flash_start()..flash_end_addr()).contains(&addr)
}

fn rp_validate_fn_in_code(addr: usize, code_base: usize, code_size: u32) -> bool {
    let fn_addr = addr & !1;
    let code_end = code_base.wrapping_add(code_size as usize);
    fn_addr >= code_base && fn_addr < code_end
}

/// RP has no code region: its updates are the flash graph-slot A/B pair
/// (`graph_slot` + `ota_ingest`).
fn rp_code_region_protect(_region: &mut [u8], _executable: bool) -> bool {
    false
}

fn rp_pic_barrier() {
    crate::arch::cortex_m::dsb();
    crate::arch::cortex_m::isb();
    crate::arch::pic_barrier::unmask_after_module_call(&crate::arch::cortex_m::Primask);
}

use crate::platform::rp::step_guard as step_guard_backend;

fn rp_read_cycle_count() -> u32 {
    crate::platform::rp::counters::cycle_count()
}

fn rp_module_timer_init() {
    crate::platform::rp::counters::enable_cycle_counter();
}

fn rp_module_timer_start(period_us: u32) {
    step_guard_backend::rp_isr_backend_start(period_us);
    // Core 1 arms its own alarm, at its own period, when it next applies
    // what core 0 recorded for it.
    #[cfg(feature = "smp")]
    crate::platform::rp::core1::changed();
}

fn rp_module_timer_stop() {
    step_guard_backend::rp_isr_backend_stop();
    #[cfg(feature = "smp")]
    crate::platform::rp::core1::changed();
}

fn rp_init_providers() {
    crate::platform::rp::providers::init();
}

fn rp_release_module_handles(module_idx: crate::kernel::exec::scheduler::ModuleId) {
    crate::platform::rp::providers::release_handles(module_idx);
}

fn rp_runtime_params(module_id: u16, compiled: &[u8]) -> crate::kernel::sys::hal::RuntimeParams {
    // The flash store addresses a module by a one-byte id; a module past it
    // has no stored override.
    match u8::try_from(module_id) {
        Ok(id) => crate::platform::rp::flash::store::runtime_params(id, compiled),
        Err(_) => crate::kernel::sys::hal::RuntimeParams::Compiled,
    }
}

/// The platform's sealing key: the RP2350's OTP seal key, or none.
fn rp_seal_key() -> Option<[u8; 32]> {
    #[cfg(not(feature = "chip-rp2040"))]
    return crate::platform::rp::otp_seal::key();
    #[cfg(feature = "chip-rp2040")]
    None
}

fn rp_seal_provenance() -> crate::kernel::sys::seal_provenance::SealProvenance {
    #[cfg(not(feature = "chip-rp2040"))]
    return crate::platform::rp::otp_seal::provenance();
    #[cfg(feature = "chip-rp2040")]
    crate::kernel::sys::seal_provenance::SealProvenance::None
}

/// Fill a buffer with conditioned entropy.
///
/// Delegates to [`rp_entropy`], which owns the source choice: RP2350's
/// hardware TRNG with its health tests, or RP2040's ring oscillator paced as
/// the datasheet requires. Either way the raw source is hashed before it
/// reaches a caller.
///
/// **Fails closed.** A health-test failure or a source timeout returns an
/// error rather than whatever bytes were collected. The alternative is worse
/// than useless: output from a failed source still looks random to anyone not
/// testing for it, so a silent fallback would hide exactly the condition the
/// health test exists to surface.
///
/// Returns 0 on success, negative errno on failure — the
/// [`Mem::csprng_fill`] contract. A byte count is not a success value
/// here: callers test the result against 0, so returning `len` reads as a
/// failure for every non-empty fill.
///
/// [`Mem::csprng_fill`]: crate::kernel::sys::hal::Mem::csprng_fill
/// [`rp_entropy`]: crate::platform::rp::entropy
fn rp_csprng_fill(out: &mut [u8]) -> i32 {
    match crate::platform::rp::entropy::fill_conditioned(out) {
        Ok(()) => 0,
        Err(e) => {
            // Leave no usable bytes behind: a caller that ignores the return
            // value must not find plausible-looking key material.
            out.fill(0);
            crate::error!("[entropy] refusing to produce key material: {e:?}");
            crate::kernel::sys::errno::ERROR
        }
    }
}

/// Module protection: unprivileged gated modules behind the MPU gateway,
/// and the stack fence under an ungated module.
static PROTECTION: crate::kernel::sys::hal::Protection = crate::kernel::sys::hal::Protection {
    set_enabled: |_| {},
    reset: || {},
    register_module: |module_idx, _, _, _, _, _, _| {
        crate::platform::rp::protection::register(module_idx)
    },
    release_module: crate::platform::rp::protection::release,
    gateway_table: crate::platform::rp::protection::gateway_table,
    protected_call: crate::platform::rp::protection::protected_call,
    stack_fence_arm: crate::platform::rp::boot::stack_fence_arm,
    stack_fence_intact: crate::platform::rp::boot::stack_fence_intact,
};

/// The step guard on core 0's timer, and the module timer.
static GUARD: Guard = Guard {
    step_init: step_guard_backend::rp_step_guard_init,
    step_arm: step_guard_backend::rp_step_guard_arm,
    step_disarm: step_guard_backend::rp_step_guard_disarm,
    // The alarm forces the step out; there is nothing to check after it.
    step_post_check: || {},
    step_defer: step_guard_backend::rp_step_guard_defer,
    timer_init: rp_module_timer_init,
    timer_start: rp_module_timer_start,
    timer_stop: rp_module_timer_stop,
    // The alarm's interrupt fires the module timer.
    timer_poll: || {},
};

pub(super) static RP_HAL_OPS: HalOps = HalOps {
    irq: Irq {
        disable: rp_disable_interrupts,
        restore: rp_restore_interrupts,
        wake_scheduler: rp_wake_scheduler,
        bind: rp_irq_bind,
        unbind: rp_irq_unbind,
        mask: rp_irq_mask,
    },
    // One counter (`platform::rp::timer`), the one `step_guard` arms its
    // alarms from: a deadline and the guard measuring it agree. No RTC: the
    // wall clock is the anchored one (`sys::clock`).
    time: Time {
        now_micros: crate::platform::rp::timer::now_us,
        read_cycle_count: rp_read_cycle_count,
        wall: None,
    },
    mem: Mem {
        flash_base: rp_flash_base,
        flash_end: rp_flash_end,
        apply_code_bit: rp_apply_code_bit,
        validate_fn_addr: rp_validate_fn_addr,
        validate_module_base: rp_validate_module_base,
        validate_fn_in_code: rp_validate_fn_in_code,
        code_region_protect: rp_code_region_protect,
        pic_barrier: rp_pic_barrier,
        csprng_fill: rp_csprng_fill,
    },
    // The RP2350's OTP seal key (`otp_seal`), when the page holds one: read
    // once, then soft-locked for the rest of the boot. An RP2040 has no OTP
    // and no key.
    seal: Seal {
        provenance: rp_seal_provenance,
        key: rp_seal_key,
        signing_root: crate::kernel::security::root::image_root,
    },
    // Bytes for the console, written directly rather than through the log
    // ring: the fallback UART, which exists whether or not a host has the
    // CDC port open.
    console: Console {
        serial_write: |b| {
            for byte in b {
                crate::platform::rp::uart::write_byte(*byte);
            }
            b.len()
        },
    },
    boot: Boot {
        init_providers: rp_init_providers,
        release_module_handles: rp_release_module_handles,
        runtime_params: rp_runtime_params,
    },
    guard: Some(&GUARD),
    #[cfg(feature = "smp")]
    smp: Some(&crate::platform::rp::core1::SMP),
    #[cfg(not(feature = "smp"))]
    smp: None,
    protection: Some(&PROTECTION),
    metal_device: None,
};
