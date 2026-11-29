//! The step guard on an AArch64 core: a window on the generic timer that the
//! step is measured against when it returns. Advisory: nothing interrupts a
//! step that overruns, the overrun is recorded after it.

use crate::arch::atomic::Ordering;
use crate::kernel::exec::step_guard;

use super::{cpu, exception, timer};

/// Microseconds since boot, from the generic timer.
pub fn now_micros() -> u64 {
    let freq = u128::from(timer::timer_freq().max(1));
    (u128::from(timer::read_timer_count_64()) * 1_000_000 / freq) as u64
}

fn us_to_ticks(us: u32) -> u64 {
    u64::from(us) * timer::timer_freq() / 1_000_000
}

/// Open a window of `deadline_us` from now.
pub fn step_arm(deadline_us: u32) {
    step_guard::clear_timed_out();
    step_guard::set_armed(true);
    step_guard::set_window(timer::read_timer_count_64(), us_to_ticks(deadline_us));
}

/// Close the window.
pub fn step_disarm() {
    step_guard::set_armed(false);
}

/// Measure the step that just returned against the window, and close it. An
/// overrun is marked timed out and logged with where the step was when the
/// tick last interrupted it: what made it long, when that was not the
/// module's own work.
pub fn step_post_check() {
    if !step_guard::is_armed() {
        return;
    }
    let (at, deadline) = step_guard::window();
    let took = timer::read_timer_count_64().wrapping_sub(at);
    if took >= deadline {
        step_guard::set_timed_out();
        let core = (cpu::current_core_id() as usize).min(exception::CORE_LAST_ELR.len() - 1);
        let pc = exception::CORE_LAST_ELR[core].load(Ordering::Relaxed);
        crate::warn!(
            "[guard] overrun took_us={} last_tick_pc={pc:#x}",
            took * 1_000_000 / timer::timer_freq().max(1)
        );
    }
    step_guard::set_armed(false);
}

/// The kernel holds this core. The window is measured only when the step
/// returns, so there is nothing to stop.
pub fn step_pause() {}

/// Move the open window `us` later: the time the kernel held this core.
pub fn step_resume(us: u32) {
    if step_guard::is_armed() {
        let (at, deadline) = step_guard::window();
        step_guard::set_window(at.wrapping_add(us_to_ticks(us)), deadline);
    }
}
