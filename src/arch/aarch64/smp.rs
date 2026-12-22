//! The other cores of an AArch64 machine: bringing them up, and the shared
//! domain loop's view of them (how a core names itself, parks, counts time
//! and seeds its timer), which every AArch64 bare-metal platform hands to the
//! HAL's `Smp` table. How a core sleeps and is rung is `arch::aarch64::power`.
//!
//! Bring-up is one path for every machine: PSCI `CPU_ON` drops a core at
//! [`trampoline`] with its MMU off and its number in `x0`; the trampoline
//! drops it to EL1 (`drop_to_el1`, as the boot core's `_start` does),
//! installs the boot core's translation (so the core takes part in
//! inner-shareable coherency and sees the kernel's statics as the others
//! do), opens FP/SIMD, puts it on its own stack above an unmapped guard page
//! and calls the platform's entry with its number. The platform supplies
//! only each core's MPIDR, from its device tree, ACPI tables or board data.

use crate::arch::atomic::{AtomicU32, Ordering};

use super::{cpu, exception, timer};

/// The running core's number.
pub fn core_id() -> usize {
    cpu::current_core_id() as usize
}

/// Park for a quiesce: record the generation, then wait for events until the
/// generation moves.
pub fn park(generation_word: &AtomicU32, parked_word: &AtomicU32, generation: u32) {
    parked_word.store(generation, Ordering::Release);
    while generation_word.load(Ordering::Acquire) == generation {
        cpu::wait_for_event();
    }
}

/// The generic timer's counter.
pub fn counter() -> u64 {
    timer::read_timer_count_64()
}

/// Microseconds as generic-timer ticks.
pub fn us_to_ticks(us: u32) -> u32 {
    timer::us_to_ticks(us)
}

/// Set core `core_id`'s timer period, on that core: the timer handler
/// reloads from the core's slot on each fire, and a deadline sooner than the
/// one armed is armed now. A core's first wake before its loop's first
/// sleep arms its own (`arch::aarch64::power`).
pub fn set_tick(core_id: usize, period_us: u32) {
    let slot = core_id.min(exception::NEXT_DEADLINE_TICKS.len() - 1);
    let ticks = timer::us_to_ticks(period_us);
    exception::NEXT_DEADLINE_TICKS[slot].store(ticks, Ordering::Relaxed);
    let next = timer::read_timer_count_64().wrapping_add(u64::from(ticks));
    if next < timer::timer_cval() {
        // SAFETY: this core's own timer, from its own loop; the handler
        // re-arms it the same way on its next fire.
        unsafe { timer::timer_set_cval(next) };
        exception::LAST_DEADLINE_CVAL[slot].store(next, Ordering::Relaxed);
    }
}

// ── Bring-up ─────────────────────────────────────────────────────────────

/// Cores beyond the boot core a kernel brings up.
pub const MAX_SECONDARIES: usize = 3;
/// The unmapped page below every secondary's stack.
pub const GUARD_BYTES: usize = 4096;
/// A secondary's stack: the boot stack's size, because a module in a
/// secondary domain runs the same deep call chains (a TLS handshake nests
/// several P-256 frames under its record and key-schedule frames).
pub const STACK_BYTES: usize = 1024 * 1024;
const SLAB_BYTES: usize = GUARD_BYTES + STACK_BYTES;

#[repr(C, align(4096))]
struct Slab {
    guard: [u8; GUARD_BYTES],
    stack: [u8; STACK_BYTES],
}

const _: () = assert!(core::mem::size_of::<Slab>() == SLAB_BYTES);

#[repr(C, align(4096))]
struct Slabs([Slab; MAX_SECONDARIES]);

static mut STACKS: Slabs = Slabs(
    [const {
        Slab {
            guard: [0; GUARD_BYTES],
            stack: [0; STACK_BYTES],
        }
    }; MAX_SECONDARIES],
);

/// What each secondary runs once it is up, by number (slot 0 unused).
static mut ENTRY: [Option<fn(usize) -> !>; MAX_SECONDARIES + 1] = [None; MAX_SECONDARIES + 1];
/// Set by each secondary as it reaches the kernel.
static ONLINE: [AtomicU32; MAX_SECONDARIES + 1] =
    [const { AtomicU32::new(0) }; MAX_SECONDARIES + 1];

/// Whether secondary `n` (1-based) came up.
pub fn online(n: usize) -> bool {
    (1..=MAX_SECONDARIES).contains(&n) && ONLINE[n].load(Ordering::Acquire) != 0
}

/// The guard page under each secondary's stack, for the boot page tables
/// and every isolated module's table to leave unmapped.
pub fn guards() -> [u64; MAX_SECONDARIES] {
    let base = core::ptr::addr_of!(STACKS) as u64;
    core::array::from_fn(|i| base + (i * SLAB_BYTES) as u64)
}

/// Which secondary's guard page `addr` is in (1-based).
pub fn guard_core(addr: u64) -> Option<usize> {
    guards()
        .iter()
        .position(|&g| addr >= g && addr < g + GUARD_BYTES as u64)
        .map(|i| i + 1)
}

/// Why a secondary did not come up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartError {
    /// `n` is not a secondary this kernel brings up, or is up already.
    NoSlot,
    /// PSCI refused `CPU_ON` with this return code.
    Refused(i32),
    /// The core was started but did not reach the kernel in time.
    Silent,
}

/// Start secondary `n` (1..=[`MAX_SECONDARIES`]), the core `mpidr` names,
/// into `entry(n)` on its own stack, and wait up to `wait_us` for it to
/// reach the kernel.
///
/// # Safety
/// The boot core, after its MMU, interrupt controller and timer are up and
/// `boot_mmu`'s secondary translation is captured; once per `n`.
pub unsafe fn start(
    n: usize,
    mpidr: u64,
    entry: fn(usize) -> !,
    wait_us: u64,
) -> Result<(), StartError> {
    if !(1..=MAX_SECONDARIES).contains(&n) || online(n) {
        return Err(StartError::NoSlot);
    }
    // SAFETY: the boot core alone writes the slot, before the core it names
    // is started; the barrier below publishes it.
    unsafe { ENTRY[n] = Some(entry) };
    // Not `nomem`: the barrier must also keep the compiler from moving the
    // store past it.
    // SAFETY: an architectural barrier.
    unsafe { core::arch::asm!("dsb sy", options(nostack, preserves_flags)) };
    // SAFETY: the trampoline is cold-core entry code; the slot is published.
    let rc = unsafe { super::psci::cpu_on(mpidr, trampoline as usize as u64, n as u64) };
    if rc != 0 {
        return Err(StartError::Refused(rc));
    }
    let ticks = wait_us * super::timer::timer_freq() / 1_000_000;
    let until = super::timer::read_timer_count_64() + ticks;
    while !online(n) && super::timer::read_timer_count_64() < until {
        core::hint::spin_loop();
    }
    if online(n) {
        Ok(())
    } else {
        Err(StartError::Silent)
    }
}

/// Set by each secondary as it turns itself off ([`stop`]); cleared when it
/// is started again ([`restart`]).
static STOPPED: [AtomicU32; MAX_SECONDARIES + 1] =
    [const { AtomicU32::new(0) }; MAX_SECONDARIES + 1];

/// Whether secondary `n` (1-based) turned itself off and has not been
/// started again.
pub fn stopped(n: usize) -> bool {
    (1..=MAX_SECONDARIES).contains(&n) && STOPPED[n].load(Ordering::Acquire) != 0
}

/// Start secondary `n` again after it turned itself off ([`stop`]): the
/// firmware asked until it reports the core off (within `wait_us`), its
/// marks cleared, then [`start`] as at boot.
///
/// # Safety
/// As [`start`], on a core that has called [`stop`].
pub unsafe fn restart(
    n: usize,
    mpidr: u64,
    entry: fn(usize) -> !,
    wait_us: u64,
) -> Result<(), StartError> {
    if !stopped(n) {
        return Err(StartError::NoSlot);
    }
    let ticks = wait_us * super::timer::timer_freq() / 1_000_000;
    let until = super::timer::read_timer_count_64() + ticks;
    loop {
        match super::psci::affinity_info(mpidr) {
            super::psci::Affinity::Off => break,
            super::psci::Affinity::Refused(rc) => return Err(StartError::Refused(rc)),
            _ if super::timer::read_timer_count_64() >= until => return Err(StartError::Silent),
            _ => core::hint::spin_loop(),
        }
    }
    ONLINE[n].store(0, Ordering::Release);
    STOPPED[n].store(0, Ordering::Release);
    // SAFETY: the caller's contract; the core is off and its marks clear.
    unsafe { start(n, mpidr, entry, wait_us) }
}

/// Start secondary `n` after boot, whatever it did since: for the first
/// time where it never came up; where it is on its way out of its loop,
/// once it is off; nothing where `running` says it runs a loop (it left
/// none, or came back to one). Waits at most `wait_us` for each step.
///
/// # Safety
/// As [`start`].
pub unsafe fn start_again(
    n: usize,
    mpidr: u64,
    entry: fn(usize) -> !,
    wait_us: u64,
    running: impl Fn() -> bool,
) -> Result<(), StartError> {
    if !(1..=MAX_SECONDARIES).contains(&n) {
        return Err(StartError::NoSlot);
    }
    if !online(n) {
        // SAFETY: the caller's contract; the core never came up.
        return unsafe { start(n, mpidr, entry, wait_us) };
    }
    let ticks = wait_us * super::timer::timer_freq() / 1_000_000;
    let until = super::timer::read_timer_count_64() + ticks;
    while !stopped(n) && !running() {
        if super::timer::read_timer_count_64() >= until {
            return Err(StartError::Silent);
        }
        core::hint::spin_loop();
    }
    if running() {
        return Ok(());
    }
    // SAFETY: the caller's contract; the core has stopped.
    unsafe { restart(n, mpidr, entry, wait_us) }
}

/// Turn the calling secondary, `n`, off: it has left its domain loop, and
/// runs again only once another core restarts it ([`restart`]). Where the
/// firmware refuses, it waits for events instead.
pub fn stop(n: usize) -> ! {
    // SAFETY: every exception masked first: nothing runs on this core again
    // before the firmware turns it off.
    unsafe { core::arch::asm!("msr daifset, #0xf", options(nomem, nostack)) };
    if (1..=MAX_SECONDARIES).contains(&n) {
        STOPPED[n].store(1, Ordering::Release);
    }
    // SAFETY: the core has left everything it ran.
    let rc = unsafe { super::psci::cpu_off() };
    crate::warn!("[smp] core {n}: the firmware refused to turn it off (rc={rc})");
    loop {
        cpu::wait_for_event();
    }
}

/// Where PSCI drops a secondary: MMU off, `x0` its number, at the level the
/// firmware hands cores over at.
#[unsafe(naked)]
unsafe extern "C" fn trampoline() -> ! {
    core::arch::naked_asm!(
        "mov x19, x0",
        crate::drop_to_el1!("x9", "x10", "2f"),
        "2:",
        // Clear any residual EL1 MMU and cache state before installing the
        // boot core's.
        "mrs x9, sctlr_el1",
        "bic x9, x9, #(1 << 0)",
        "bic x9, x9, #(1 << 2)",
        "bic x9, x9, #(1 << 12)",
        "msr sctlr_el1, x9",
        "isb",
        "ic iallu",
        "tlbi vmalle1",
        "dsb sy",
        "isb",
        "ldr x1, ={mair}",
        "ldr x1, [x1]",
        "msr mair_el1, x1",
        "ldr x1, ={tcr}",
        "ldr x1, [x1]",
        "msr tcr_el1, x1",
        "ldr x1, ={ttbr}",
        "ldr x1, [x1]",
        "msr ttbr0_el1, x1",
        "dsb ish",
        "isb",
        "mrs x1, sctlr_el1",
        "bic x1, x1, #(1 << 1)",  // A: as the boot core (boot_mmu::enable)
        "bic x1, x1, #(1 << 19)", // WXN: as the boot core
        "orr x1, x1, #(1 << 0)",  // M
        "orr x1, x1, #(1 << 2)",  // C
        "orr x1, x1, #(1 << 12)", // I
        "msr sctlr_el1, x1",
        "isb",
        // CPACR_EL1.FPEN = 0b11: FP/SIMD at EL0 and EL1.
        "mov x1, #(3 << 20)",
        "msr cpacr_el1, x1",
        "isb",
        "msr SPSel, #1",
        "isb",
        // SP: the top of this core's slab, above its guard page and stack.
        // A slab (1 MiB + 4 KiB) is not a `mov` immediate; it is loaded.
        "sub x1, x19, #1",
        "ldr x2, ={stacks}",
        "ldr x3, ={slab}",
        "madd x2, x1, x3, x2",
        "add sp, x2, x3",
        "adr x4, exception_vectors",
        "msr vbar_el1, x4",
        "mov x0, x19",
        "bl {entry}",
        "1: wfe",
        "b 1b",
        stacks = sym STACKS,
        slab = const SLAB_BYTES,
        entry = sym secondary_entry,
        mair = sym super::boot_mmu::SECONDARY_MMU_MAIR,
        tcr = sym super::boot_mmu::SECONDARY_MMU_TCR,
        ttbr = sym super::boot_mmu::SECONDARY_MMU_TTBR0,
    );
}

/// A secondary, on its own stack under the boot core's translation: report
/// it reached the kernel and run what the boot core named for it.
extern "C" fn secondary_entry(n: u64) -> ! {
    let n = n as usize;
    if (1..=MAX_SECONDARIES).contains(&n) {
        ONLINE[n].store(1, Ordering::Release);
        // SAFETY: written by the boot core before this core was started and
        // published by its barrier.
        if let Some(entry) = unsafe { ENTRY[n] } {
            entry(n)
        }
    }
    loop {
        cpu::wait_for_event();
    }
}
