//! The power table of an AArch64 machine without a host under it: the
//! ladder's `core` states as the firmware's power interface realises them.
//!
//! - **wfi** (state 0): the core waits in WFI with interrupts masked across
//!   its last look at its rung word, so a pending interrupt (its wake alarm,
//!   a device line, a ring's SGI) ends the wait even while masked, and is
//!   taken when the mask lifts.
//! - **retention**: the firmware's standby suspend of this core alone
//!   (PSCI `CPU_SUSPEND`, a standby power state): it returns on a pending
//!   interrupt as WFI does, masked or not, with the core's context kept.
//! - **power_down**: the firmware's power-down suspend of this core alone:
//!   the core loses its context and comes back at [`resume`] with memory
//!   intact. Its callee-saved registers, stack and the EL1 state the kernel
//!   set are saved first and cleaned to the point of coherency (the resume
//!   reads them with the MMU off), and restored there; the interrupt
//!   controller's half of the core is put to sleep and woken around it
//!   (`gic::cpu_sleep`). The generic timer stops with the core, so the
//!   ladder gives the state no clock: it is selected only with no deadline
//!   to keep, and only an interrupt ends it.
//!
//! The firmware is asked at boot whether it suspends cores at all
//! ([`probe`]); without, and for a state it refuses when asked, the state is
//! waited in as WFI and said so (`Woken::entered` is state 0).
//!
//! A ring is an event (which ends a core's wait for an event: a park, a
//! posted call) and an SGI to the core (which ends WFI and both suspends).

use crate::arch::atomic::{AtomicU32, Ordering};
use crate::kernel::power::{Entry, Woke, Woken};

use super::psci::SuspendFormat;
use super::{exception, gic, timer};

/// What the platform realises a ladder state as.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Wfi,
    Retention,
    PowerDown,
}

fn kind_of(state: u8) -> Kind {
    match crate::kernel::config::facts::SLEEP_STATE_NAMES.get(usize::from(state)) {
        Some(&"retention") => Kind::Retention,
        Some(&"power_down") => Kind::PowerDown,
        _ => Kind::Wfi,
    }
}

/// The firmware's power-state format: 0 until [`probe`], 1 none, 2 the
/// original, 3 the extended.
static FORMAT: AtomicU32 = AtomicU32::new(0);
/// The suspends the firmware refused when asked: a bit per [`Kind`]
/// (retention 1, power-down 2).
static REFUSED: AtomicU32 = AtomicU32::new(0);

const fn kind_bit(kind: Kind) -> u32 {
    match kind {
        Kind::Wfi => 0,
        Kind::Retention => 1,
        Kind::PowerDown => 2,
    }
}

/// Ask the firmware whether it suspends cores, and in which power-state
/// format. Once, on the boot core, after the PSCI conduit is configured;
/// a ladder state the answer rules out is logged and waited in as WFI.
pub fn probe() {
    let format = super::psci::suspend_format();
    FORMAT.store(
        match format {
            None => 1,
            Some(SuspendFormat::Original) => 2,
            Some(SuspendFormat::Extended) => 3,
        },
        Ordering::Relaxed,
    );
    let names = crate::kernel::config::facts::SLEEP_STATE_NAMES;
    for (i, name) in names.iter().enumerate() {
        if kind_of(i as u8) != Kind::Wfi && format.is_none() {
            crate::warn!("[power] {name}: the firmware suspends no core; waited in as wfi");
        }
    }
    if let Some(f) = format {
        crate::info!("[power] core suspend: {f:?} power-state format");
    }
}

fn format() -> Option<SuspendFormat> {
    match FORMAT.load(Ordering::Relaxed) {
        2 => Some(SuspendFormat::Original),
        3 => Some(SuspendFormat::Extended),
        _ => None,
    }
}

/// Wait on the calling core (`core`) for a ring, a wake source or
/// `entry.wake_at`, in the state the entry names.
pub fn enter(core: usize, entry: &Entry, rung: &AtomicU32) -> Woken {
    let kind = kind_of(entry.state);
    let realised = match (kind, format()) {
        (Kind::Wfi, _) | (_, None) => None,
        (k, Some(f)) if REFUSED.load(Ordering::Relaxed) & kind_bit(k) == 0 => Some((k, f)),
        _ => None,
    };
    arm(core, entry.wake_at);
    match realised {
        None => wfi(entry, rung, if kind == Kind::Wfi { entry.state } else { 0 }),
        Some((k, f)) => suspend(core, entry, rung, k, f),
    }
}

/// Arm the calling core's generic timer for the wake time: the timer
/// handler's next re-arm uses the same span, so a pass that runs past it is
/// interrupted once more at most.
fn arm(core: usize, wake_at: Option<u64>) {
    let Some(at) = wake_at else {
        return;
    };
    let slot = core.min(exception::MAX_CORES - 1);
    let now = crate::kernel::sys::hal::now_micros();
    let span = u32::try_from(at.saturating_sub(now)).unwrap_or(u32::MAX);
    let ticks = timer::us_to_ticks(span).max(1);
    exception::NEXT_DEADLINE_TICKS[slot].store(ticks, Ordering::Relaxed);
    let cval = timer::read_timer_count_64().wrapping_add(u64::from(ticks));
    // SAFETY: this core's own timer, from its own loop; the handler
    // re-arms it the same way on its next fire.
    unsafe { timer::timer_set_cval(cval) };
    exception::LAST_DEADLINE_CVAL[slot].store(cval, Ordering::Relaxed);
}

/// WFI, answered as state `state`.
fn wfi(entry: &Entry, rung: &AtomicU32, state: u8) -> Woken {
    let waited = crate::kernel::exec::bare_metal::check_and_wait(
        rung,
        entry.wake_at,
        crate::kernel::sys::hal::now_micros,
        mask_irq,
        restore_irq,
        super::cpu::wait_for_interrupt,
    );
    let woke = if waited.rung {
        Woke::Rung
    } else {
        Woke::Deadline
    };
    if waited.waited {
        woke.in_state(state)
    } else {
        woke.not_entered()
    }
}

/// A firmware suspend of the calling core: a last look at the rung word and
/// the wake time with interrupts masked, then the suspend, which a pending
/// interrupt ends even while masked. A refusal is remembered, and the stay
/// taken in WFI.
fn suspend(core: usize, entry: &Entry, rung: &AtomicU32, kind: Kind, f: SuspendFormat) -> Woken {
    let saved = mask_irq();
    let now = crate::kernel::sys::hal::now_micros;
    if rung.load(Ordering::SeqCst) != 0 {
        restore_irq(saved);
        return Woke::Rung.not_entered();
    }
    if entry.wake_at.is_some_and(|at| now() >= at) {
        restore_irq(saved);
        return Woke::Deadline.not_entered();
    }
    let rc = match kind {
        // SAFETY: this core's own standby; it keeps its context.
        Kind::Retention => unsafe { super::psci::cpu_suspend_standby(f.core_state(false)) },
        _ => power_down(core, f.core_state(true)),
    };
    restore_irq(saved);
    if rc < 0 {
        REFUSED.fetch_or(kind_bit(kind), Ordering::Relaxed);
        crate::warn!("[power] the firmware refused a core suspend (rc={rc}); waited in as wfi");
        return wfi(entry, rung, 0);
    }
    let woke = if rung.load(Ordering::SeqCst) != 0 {
        Woke::Rung
    } else if entry.wake_at.is_some_and(|at| now() >= at) {
        Woke::Deadline
    } else {
        Woke::Source { module: None }
    };
    woke.in_state(entry.state)
}

// ── Power-down and resume ────────────────────────────────────────────────

/// What a core powered down needs to run on where it left off: the
/// registers the calling convention keeps across a call, its stack, and the
/// EL1 state the kernel set. Offsets are the resume code's.
#[repr(C, align(64))]
struct Context {
    /// x19..x30, then sp.
    regs: [u64; 13],
    /// vbar, tpidr, cpacr, cntkctl, tcr, mair, ttbr0, ttbr1, sctlr.
    el1: [u64; 9],
    /// d8..d15.
    fp: [u64; 8],
}

const CONTEXT_BYTES: usize = core::mem::size_of::<Context>();
const _: () = assert!(CONTEXT_BYTES == 256);

/// Each core's saved context, written only by that core.
static mut CONTEXTS: [Context; exception::MAX_CORES] = [const {
    Context {
        regs: [0; 13],
        el1: [0; 9],
        fp: [0; 8],
    }
}; exception::MAX_CORES];

/// The value `save_and_suspend` returns on the resume path: no PSCI status
/// is positive.
const RESUMED: i64 = 1;

/// Power the calling core down in `power_state`: its interrupt interface
/// asleep, its context saved, the suspend, and on the way back the
/// interface and the timer as they were. The PSCI status: 0 once resumed,
/// negative where refused.
fn power_down(core: usize, power_state: u32) -> i32 {
    let slot = core.min(exception::MAX_CORES - 1);
    let cval = timer::timer_cval();
    // SAFETY: this core's own context slot, interface and timer, with
    // interrupts masked; the resume restores what the suspend loses.
    let rc = unsafe {
        gic::cpu_sleep();
        let ctx = core::ptr::addr_of_mut!(CONTEXTS[slot]) as u64;
        let rc = save_and_suspend(
            ctx,
            u64::from(power_state),
            u64::from(super::psci::conduit_is_hvc()),
        );
        gic::cpu_wake();
        rc
    };
    if rc == RESUMED {
        // SAFETY: this core's own timer: its compare as before the stay.
        unsafe { timer::timer_set_cval(cval) };
        return 0;
    }
    rc as i32
}

/// Save the calling core's context into `ctx`, clean it to the point of
/// coherency and ask the firmware to power the core down in `power_state`,
/// to come back at [`resume`] with `ctx`. Returns the PSCI status where the
/// firmware returns (a refusal), and [`RESUMED`] from [`resume`].
///
/// # Safety
/// `ctx` is this core's context slot; interrupts are masked.
#[unsafe(naked)]
unsafe extern "C" fn save_and_suspend(ctx: u64, power_state: u64, hvc: u64) -> i64 {
    core::arch::naked_asm!(
        "stp x19, x20, [x0, #0]",
        "stp x21, x22, [x0, #16]",
        "stp x23, x24, [x0, #32]",
        "stp x25, x26, [x0, #48]",
        "stp x27, x28, [x0, #64]",
        "stp x29, x30, [x0, #80]",
        "mov x9, sp",
        "str x9, [x0, #96]",
        "mrs x9, vbar_el1",
        "str x9, [x0, #104]",
        "mrs x9, tpidr_el1",
        "str x9, [x0, #112]",
        "mrs x9, cpacr_el1",
        "str x9, [x0, #120]",
        "mrs x9, cntkctl_el1",
        "str x9, [x0, #128]",
        "mrs x9, tcr_el1",
        "str x9, [x0, #136]",
        "mrs x9, mair_el1",
        "str x9, [x0, #144]",
        "mrs x9, ttbr0_el1",
        "str x9, [x0, #152]",
        "mrs x9, ttbr1_el1",
        "str x9, [x0, #160]",
        "mrs x9, sctlr_el1",
        "str x9, [x0, #168]",
        "stp d8, d9, [x0, #176]",
        "stp d10, d11, [x0, #192]",
        "stp d12, d13, [x0, #208]",
        "stp d14, d15, [x0, #224]",
        // The context to the point of coherency: the resume reads it with
        // its MMU and caches off.
        "mov x9, x0",
        "add x10, x0, #{bytes}",
        "1:",
        "dc civac, x9",
        "add x9, x9, #64",
        "cmp x9, x10",
        "b.lo 1b",
        "dsb sy",
        // CPU_SUSPEND(power_state, resume, ctx).
        "mov x3, x0",
        "mov x9, x2",
        "adr x2, {resume}",
        "ldr x0, ={fid}",
        "cbnz x9, 2f",
        "smc #0",
        "ret",
        "2:",
        "hvc #0",
        "ret",
        bytes = const CONTEXT_BYTES,
        resume = sym resume,
        fid = const super::psci::CPU_SUSPEND,
    );
}

/// Where the firmware brings a powered-down core back: MMU off, `x0` its
/// context. Down to EL1 if it came at EL2, the translation and EL1 state as
/// saved, the MMU on, then the registers and stack back, returning
/// [`RESUMED`] from `save_and_suspend`.
#[unsafe(naked)]
unsafe extern "C" fn resume() -> ! {
    core::arch::naked_asm!(
        "mov x19, x0",
        crate::drop_to_el1!("x9", "x10", "2f"),
        "2:",
        "ic iallu",
        "tlbi vmalle1",
        "dsb sy",
        "isb",
        "ldr x1, [x19, #144]",
        "msr mair_el1, x1",
        "ldr x1, [x19, #136]",
        "msr tcr_el1, x1",
        "ldr x1, [x19, #152]",
        "msr ttbr0_el1, x1",
        "ldr x1, [x19, #160]",
        "msr ttbr1_el1, x1",
        "dsb ish",
        "isb",
        "ldr x1, [x19, #168]",
        "msr sctlr_el1, x1",
        "isb",
        "ldr x1, [x19, #120]",
        "msr cpacr_el1, x1",
        "isb",
        "ldr x1, [x19, #104]",
        "msr vbar_el1, x1",
        "ldr x1, [x19, #112]",
        "msr tpidr_el1, x1",
        "ldr x1, [x19, #128]",
        "msr cntkctl_el1, x1",
        "isb",
        "msr SPSel, #1",
        "ldr x1, [x19, #96]",
        "mov sp, x1",
        "mov x0, x19",
        "ldp d8, d9, [x0, #176]",
        "ldp d10, d11, [x0, #192]",
        "ldp d12, d13, [x0, #208]",
        "ldp d14, d15, [x0, #224]",
        "ldp x19, x20, [x0, #0]",
        "ldp x21, x22, [x0, #16]",
        "ldp x23, x24, [x0, #32]",
        "ldp x25, x26, [x0, #48]",
        "ldp x27, x28, [x0, #64]",
        "ldp x29, x30, [x0, #80]",
        "mov x0, #{resumed}",
        "ret",
        resumed = const RESUMED,
    );
}

/// End core `core`'s wait: an event for a core waiting for one, and the wake
/// SGI for a core in WFI or a suspend.
pub fn ring(core: usize) {
    super::cpu::signal_cores();
    if core == 0 || super::smp::online(core) {
        // SAFETY: one write to the configured GIC; the core is up, and set up
        // its own GIC interface before its first wait.
        unsafe { gic::send_sgi(core as u32, gic::WAKE_SGI) };
    }
}

/// Mask IRQs on this core; the DAIF it had.
fn mask_irq() -> u32 {
    let daif: u64;
    // SAFETY: reads and sets the interrupt mask; no memory effects.
    unsafe {
        core::arch::asm!("mrs {0}, daif", "msr daifset, #2", out(reg) daif, options(nomem, nostack, preserves_flags));
    }
    daif as u32
}

/// Put back the DAIF [`mask_irq`] read.
fn restore_irq(daif: u32) {
    // SAFETY: writes the interrupt mask; a pending interrupt is taken here.
    unsafe {
        core::arch::asm!("msr daif, {0:x}", in(reg) u64::from(daif), options(nomem, nostack, preserves_flags));
    }
}
