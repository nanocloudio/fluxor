//! The chip's operating point: the clock its load asks for, chosen once per
//! window on the primary core (`fluxor_contracts::power::point::choose`).
//!
//! Each domain loop notes its passes ([`note_pass`]): a burst that carried
//! into the next pass, a window's `latest` missed. At the end of each
//! [`WINDOW_US`] the primary reads each domain's busy time over the window,
//! the clock holders ([`holds::clock_need`]) and the current of the state
//! the chip's quiet last reached, and asks for a point. A different point is
//! switched to with every other core parked at its pass boundary, so no step
//! runs across a switch. A target with fewer than two points never switches.

use crate::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use crate::kernel::exec::scheduler::MAX_DOMAINS;
use crate::kernel::sys::hal;
use fluxor_contracts::power::point::{self, Demand, Duty, DEFAULT_HEADROOM_PERMILLE};

use super::holds;

/// The window a point is held over before a slower one is considered, µs.
pub const WINDOW_US: u64 = 1_000_000;

/// The point the chip runs at: an index into the target's points.
static CURRENT: AtomicU8 = AtomicU8::new(0);
/// When the window began, µs; 0 before the first.
static WINDOW_START: AtomicU64 = AtomicU64::new(0);
/// Each domain's busy ticks when the window began.
static BUSY_AT_START: [AtomicU64; MAX_DOMAINS] = [const { AtomicU64::new(0) }; MAX_DOMAINS];
/// A window's `latest` was missed in this window, on any domain.
static MISSED: AtomicBool = AtomicBool::new(false);
/// A burst carried across passes in this window, on any domain.
static CARRIED: AtomicBool = AtomicBool::new(false);
/// Points switched to since boot.
static SWITCHES: AtomicU64 = AtomicU64::new(0);

/// The point the chip runs at.
pub fn current() -> usize {
    usize::from(CURRENT.load(Ordering::Relaxed))
}

/// Switches since boot.
pub fn switches() -> u64 {
    SWITCHES.load(Ordering::Relaxed)
}

/// A domain's pass ended: whether its burst carries into the next pass and
/// whether it ran past a window's `latest`. Any core, any domain.
pub fn note_pass(carried_burst: bool, missed: bool) {
    if carried_burst {
        CARRIED.store(true, Ordering::Relaxed);
    }
    if missed {
        MISSED.store(true, Ordering::Relaxed);
    }
}

/// The primary's turn after its pass at `now`: at a window's end, choose
/// the point for the next and switch to it if it differs. A step up for a
/// missed window or a carried burst waits for no window's end.
pub fn upkeep(now: u64) {
    let points = crate::kernel::config::facts::POINTS;
    if points.len() < 2 {
        return;
    }
    let start = WINDOW_START.load(Ordering::Relaxed);
    if start == 0 {
        begin_window(now);
        return;
    }
    let urgent = MISSED.load(Ordering::Relaxed) || CARRIED.load(Ordering::Relaxed);
    let elapsed = now.saturating_sub(start);
    if elapsed < WINDOW_US && !(urgent && current() != 0) {
        return;
    }
    let mut duties = [Duty::default(); MAX_DOMAINS];
    let mut n = 0;
    for (d, at_start) in BUSY_AT_START.iter().enumerate() {
        if !crate::kernel::exec::domains::is_active(d) {
            continue;
        }
        let busy = crate::kernel::exec::domains::busy_ticks(d)
            .wrapping_sub(at_start.load(Ordering::Relaxed));
        duties[n] = Duty {
            busy_us: ticks_to_us(busy),
            window_us: elapsed.max(1),
        };
        n += 1;
    }
    let demand = Demand {
        need: holds::clock_need(),
        duties: &duties[..n],
        missed: MISSED.load(Ordering::Relaxed),
        carried_burst: CARRIED.load(Ordering::Relaxed),
        idle_ua: super::stats::reached_current_ua(),
        headroom_permille: DEFAULT_HEADROOM_PERMILLE,
    };
    let next = point::choose(points, current(), &demand);
    if next != current() {
        switch_to(next);
    }
    begin_window(hal::now_micros());
}

/// Start a window at `now`.
fn begin_window(now: u64) {
    WINDOW_START.store(now.max(1), Ordering::Relaxed);
    for (d, at) in BUSY_AT_START.iter().enumerate() {
        at.store(
            crate::kernel::exec::domains::busy_ticks(d),
            Ordering::Relaxed,
        );
    }
    MISSED.store(false, Ordering::Relaxed);
    CARRIED.store(false, Ordering::Relaxed);
}

/// Switch the chip to point `index`, every other core parked across it.
fn switch_to(index: usize) {
    let parked = crate::kernel::exec::domains::quiesce_peers();
    let alone = crate::kernel::exec::domains::alone();
    if !parked && !alone {
        // An outer quiesce holds the cores (a rebuild): the next window
        // asks again.
        return;
    }
    let points = crate::kernel::config::facts::POINTS;
    if hal::set_point(index, &points[index]) {
        CURRENT.store(index as u8, Ordering::Relaxed);
        SWITCHES.fetch_add(1, Ordering::Relaxed);
        crate::info!(
            "[power] point {} ({} MHz)",
            index,
            points[index].clock_hz / 1_000_000
        );
    }
    if parked {
        crate::kernel::exec::domains::release_quiesce();
    }
}

/// Counter ticks as µs, by the platform's tick rate.
fn ticks_to_us(ticks: u64) -> u64 {
    let Some(p) = hal::smp() else {
        return ticks;
    };
    let per_ms = u64::from((p.us_to_ticks)(1000)).max(1);
    ticks.saturating_mul(1000) / per_ms
}
