// The other cores, started through the architecture's one bring-up path
// (`arch::aarch64::smp`) from the MADT's MPIDRs, each with its own half of the
// interrupt controller and its own timer tick.
//
// Secondary `n` runs execution domain `n`: once the boot core has instantiated
// the graph and released it, a secondary whose domain has modules enters the
// shared domain loop; the others keep taking their tick. The boot core watches
// each one's tick count, and a core whose count stops for two seconds is
// reported with the last PC its tick saw: a lockup detector that needs nothing
// from the stalled core, which may have stopped taking interrupts.

use crate::arch::atomic::Ordering;

use crate::arch::aarch64::smp::{self as arch_smp, MAX_SECONDARIES};
use crate::arch::aarch64::{cpu, exception, gic, timer};
use crate::kernel::exec::domains;

use super::acpi;

const START_WAIT_US: u64 = 1_000_000;
/// A core whose tick count has not moved for this long is reported.
const STALLED_US: u64 = 2_000_000;

/// What each secondary needs to start, indexed by its number (1-based, slot 0
/// unused): the redistributor it owns on a GICv3, its tick period.
static mut REDISTRIBUTOR: [usize; MAX_SECONDARIES + 1] = [0; MAX_SECONDARIES + 1];
static mut PERIOD_TICKS: u32 = 0;
/// The `CORE_TICKS` slot each secondary counts its ticks in: the core number
/// the architecture code derives from its MPIDR (`cpu::current_core_id`).
static mut TICK_SLOT: [usize; MAX_SECONDARIES + 1] = [0; MAX_SECONDARIES + 1];
/// Each secondary's MPIDR, for starting it again after it stopped.
static mut MPIDR: [u64; MAX_SECONDARIES + 1] = [0; MAX_SECONDARIES + 1];

/// Whether secondary `n` (1-based) came up.
pub fn online(n: usize) -> bool {
    arch_smp::online(n)
}

/// Wake the cores the MADT lists, up to [`MAX_SECONDARIES`] of them. A core
/// is woken only if its number (`cpu::current_core_id` as it will read there)
/// is below `exception::MAX_CORES` and no core already holds it, so each has a
/// tick slot of its own. Returns `(listed, running)`.
///
/// # Safety
/// The boot core, once, after the MMU, the GIC and its own timer are up.
pub unsafe fn start(
    machine: &acpi::Machine,
    redistributor_of: impl Fn(u64) -> Option<usize>,
    period_ticks: u32,
) -> (usize, usize) {
    let boot: u64;
    core::arch::asm!("mrs {}, mpidr_el1", out(reg) boot, options(nomem, nostack));
    let affinity = |m: u64| m & 0xFF_00FF_FFFF;
    let number = |m: u64| ((m >> cpu::core_id_shift()) & 0xFF) as usize;
    PERIOD_TICKS = period_ticks;
    // The boot core's slot, clamped as the tick handler clamps it.
    let mut taken = 1u64 << number(boot).min(exception::MAX_CORES - 1);
    let mut next = 1usize;
    let mut running = 1usize;
    for listed in &machine.cpus[..machine.cpu_count] {
        let slot = number(listed.mpidr);
        if affinity(listed.mpidr) == affinity(boot)
            || next > MAX_SECONDARIES
            || slot >= exception::MAX_CORES
            || taken & (1u64 << slot) != 0
        {
            continue;
        }
        if machine.gic_version >= 3 {
            match redistributor_of(listed.mpidr) {
                Some(rd) => REDISTRIBUTOR[next] = rd,
                None => continue,
            }
        }
        taken |= 1u64 << slot;
        TICK_SLOT[next] = slot;
        MPIDR[next] = listed.mpidr;
        match arch_smp::start(next, listed.mpidr, secondary_main, START_WAIT_US) {
            Ok(()) => running += 1,
            Err(arch_smp::StartError::Refused(rc)) => {
                crate::warn!("[smp] cpu_on mpidr={:#x} refused rc={rc}", listed.mpidr);
            }
            Err(_) => {}
        }
        next += 1;
    }
    (machine.cpu_count, running)
}

/// Start secondary `n` for domain `n` after boot (`hal::Smp::start_core`):
/// again, where it stopped when its domain emptied; a core still waiting
/// for its domain runs it once it sees the graph.
pub fn start_core(n: usize) -> bool {
    // SAFETY: written by the boot core before any core was woken.
    let Some(mpidr) = unsafe { MPIDR }.get(n).copied().filter(|_| n != 0) else {
        return false;
    };
    // SAFETY: the boot core, from the rebuild, with every other loop parked.
    let started = unsafe {
        arch_smp::start_again(n, mpidr, secondary_main, START_WAIT_US, || {
            domains::in_loop(n)
        })
    };
    match started {
        Ok(()) => true,
        Err(why) => {
            crate::warn!("[smp] core={n} not started again: {why:?}");
            false
        }
    }
}

/// A secondary once it is up: its own half of the interrupt controller and
/// its tick, then, once the graph is released, the shared domain loop where
/// its domain has modules; where it has none, the core turns itself off
/// until a graph gives it some (`start_core`).
fn secondary_main(n: usize) -> ! {
    // SAFETY: written by the boot core before this core was woken, published
    // by its barrier; this core's own GIC half and timer.
    unsafe {
        let rd = REDISTRIBUTOR[n];
        if rd != 0 {
            gic::init_v3_cpu(rd);
        } else {
            gic::init_secondary();
        }
        let slot = TICK_SLOT[n].min(exception::NEXT_DEADLINE_TICKS.len() - 1);
        exception::NEXT_DEADLINE_TICKS[slot].store(PERIOD_TICKS, Ordering::Relaxed);
        timer::timer_set(PERIOD_TICKS);
        core::arch::asm!("msr daifclr, #2");
    }
    loop {
        // SAFETY: parks until the tick.
        unsafe { core::arch::asm!("wfi") };
        if domains::released() {
            if !domains::is_active(n) {
                arch_smp::stop(n)
            }
            crate::info!("[smp] core={n} running domain={n}");
            domains::run(n, &super::entry::SMP)
        }
    }
}

/// The boot core's watch over the others, called from its loops. Each stall is
/// reported once; a core that moves again can be reported again.
pub struct Watch {
    seen: [u32; MAX_SECONDARIES + 1],
    moved_at_us: [u64; MAX_SECONDARIES + 1],
    reported: [bool; MAX_SECONDARIES + 1],
}

impl Watch {
    pub const fn new() -> Self {
        Watch {
            seen: [0; MAX_SECONDARIES + 1],
            moved_at_us: [0; MAX_SECONDARIES + 1],
            reported: [false; MAX_SECONDARIES + 1],
        }
    }

    pub fn check(&mut self, now_us: u64) {
        // SAFETY: written before any core was woken.
        let tick_slots = unsafe { TICK_SLOT };
        for (n, &tick_slot) in tick_slots.iter().enumerate().skip(1) {
            if !arch_smp::online(n) || arch_smp::stopped(n) {
                continue;
            }
            let slot = tick_slot.min(exception::CORE_TICKS.len() - 1);
            let ticks = exception::CORE_TICKS[slot].load(Ordering::Relaxed);
            if ticks != self.seen[n] || self.moved_at_us[n] == 0 {
                self.seen[n] = ticks;
                self.moved_at_us[n] = now_us;
                self.reported[n] = false;
                continue;
            }
            // A core asleep in its power table takes no tick until its
            // wake time: it is waiting, not stalled.
            if crate::kernel::power::asleep(slot) {
                self.moved_at_us[n] = now_us;
                continue;
            }
            if !self.reported[n] && now_us - self.moved_at_us[n] >= STALLED_US {
                self.reported[n] = true;
                let pc = exception::CORE_LAST_ELR[slot].load(Ordering::Relaxed);
                crate::error!(
                    "[lockup] core={n} ticks={ticks} stalled_ms={} last_tick_pc={pc:#x}",
                    (now_us - self.moved_at_us[n]) / 1000
                );
            }
        }
    }
}
