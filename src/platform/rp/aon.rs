//! The always-on timer (RP2350 POWMAN), and the two pieces of arithmetic
//! that tie it to the microsecond timer: stitching and calibration.
//!
//! The kernel's clock is TIMER1, a microsecond count ticked from the
//! reference clock, which runs from the crystal. In `dormant` the crystal
//! stops, and TIMER1 and the watchdog stop with it. The always-on timer
//! keeps counting milliseconds from the low-power oscillator, so the time a
//! dormant stay took is its count across the stay:
//!
//! - **Stitching** ([`stitch`]): both ends of a stay are taken on an edge of
//!   the always-on count, so the stay is a whole number of its ticks; TIMER1
//!   is written forward by that many ticks' microseconds. A tick's length in
//!   microseconds need not be whole (an uncalibrated oscillator), so the
//!   sub-microsecond remainder is carried from one stay to the next and
//!   never truncated: across many stays the error is one microsecond, not
//!   one per stay.
//! - **Calibration** ([`calibrated_khz_q16`]): over a window of at least
//!   [`CALIBRATE_US`] with no dormant inside, the always-on ticks counted
//!   against TIMER1's microseconds give the oscillator's true rate; written
//!   into POWMAN's oscillator-frequency registers, the always-on timer counts
//!   true milliseconds from then on, and the kernel lowers the clock's drift
//!   to its calibrated bound.
//!
//! The arithmetic is free of register access and checked on a host; only the
//! register half below is built for the part.

/// The shortest calibration window: long enough that one tick of the
/// millisecond count is 100 ppm of it.
pub const CALIBRATE_US: u64 = 10_000_000;

/// The low-power oscillator's nominal rate as POWMAN states it: kHz in
/// 16.16 fixed point (32.768 kHz), its reset value.
pub const LPOSC_KHZ_Q16_NOMINAL: u32 = (32 << 16) | 0xc49c;

/// Where a stitch leaves the microsecond count: the count to write, and the
/// sub-microsecond remainder (1/65536 µs) carried to the next stitch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stitched {
    pub now_us: u64,
    pub carry_q16: u32,
}

/// The microsecond count after a stay of `ticks` always-on ticks that began
/// at `before_us` (both ends on a tick's edge), each tick `tick_us_q16`
/// microseconds in 16.16 fixed point, with `carry_q16` left by the last
/// stitch.
pub const fn stitch(before_us: u64, ticks: u64, tick_us_q16: u64, carry_q16: u32) -> Stitched {
    let total = ticks
        .saturating_mul(tick_us_q16)
        .saturating_add(carry_q16 as u64);
    Stitched {
        now_us: before_us.saturating_add(total >> 16),
        carry_q16: (total & 0xffff) as u32,
    }
}

/// A tick of a millisecond count on an oscillator POWMAN is told runs at
/// `set_khz_q16`, when it runs at `true_khz_q16`: in microseconds, 16.16.
pub const fn tick_us_q16(set_khz_q16: u32, true_khz_q16: u32) -> u64 {
    if true_khz_q16 == 0 {
        return 1000 << 16;
    }
    ((1000u64 << 16) * set_khz_q16 as u64) / true_khz_q16 as u64
}

/// The rate to tell POWMAN its oscillator runs at, 16.16 kHz, when told
/// `set_khz_q16` it counted `ticks` milliseconds over `elapsed_us` true
/// microseconds: so that it counts true milliseconds. None for a window too
/// short to say ([`CALIBRATE_US`]) or a count of nothing.
pub const fn calibrated_khz_q16(set_khz_q16: u32, ticks: u64, elapsed_us: u64) -> Option<u32> {
    if elapsed_us < CALIBRATE_US || ticks == 0 {
        return None;
    }
    // true = set × ticks / (elapsed / 1000), rounded to nearest.
    let num = (set_khz_q16 as u64)
        .saturating_mul(ticks)
        .saturating_mul(1000);
    let q = (num + elapsed_us / 2) / elapsed_us;
    if q == 0 || q > u32::MAX as u64 {
        None
    } else {
        Some(q as u32)
    }
}

/// The error of a millisecond count over a window, in parts per million:
/// `ticks` counted over `elapsed_us`.
pub const fn error_ppm(ticks: u64, elapsed_us: u64) -> u64 {
    if elapsed_us == 0 {
        return 0;
    }
    let counted = ticks.saturating_mul(1000);
    counted.abs_diff(elapsed_us).saturating_mul(1_000_000) / elapsed_us
}

/// Whether an alarm compared against the low word of a count is overdue at
/// `now_lo`: its target has passed (or is now) in the half of the word's
/// range behind it. An alarm fires on equality only, so one whose target the
/// count stepped past without counting through it never fires: it is forced.
pub const fn overdue(now_lo: u32, target: u32) -> bool {
    (target.wrapping_sub(now_lo) as i32) <= 0
}

/// The always-on milliseconds `wake_at_us` is from `now_us`, as an alarm
/// target on a count reading `aon_ms`: rounded down, so it never wakes late.
/// None when it is less than `min_ms` ahead.
pub const fn alarm_ms(aon_ms: u64, now_us: u64, wake_at_us: u64, min_ms: u64) -> Option<u64> {
    let ahead = wake_at_us.saturating_sub(now_us) / 1000;
    if ahead < min_ms {
        None
    } else {
        Some(aon_ms + ahead)
    }
}

/// The POWMAN registers the always-on timer is driven through.
#[cfg(all(feature = "rp", not(feature = "chip-rp2040")))]
pub mod regs {
    use crate::platform::rp::regs::{read32, write32, ATOMIC_CLR, ATOMIC_SET};

    /// POWMAN.
    const BASE: usize = 0x4010_0000;
    /// Every POWMAN write carries this in its top half, or it is dropped.
    const PASSWORD: u32 = 0x5afe << 16;
    const LPOSC_FREQ_KHZ_INT: usize = 0x50;
    const LPOSC_FREQ_KHZ_FRAC: usize = 0x54;
    const READ_TIME_UPPER: usize = 0x70;
    const READ_TIME_LOWER: usize = 0x74;
    const ALARM_TIME_63TO48: usize = 0x78;
    const ALARM_TIME_47TO32: usize = 0x7c;
    const ALARM_TIME_31TO16: usize = 0x80;
    const ALARM_TIME_15TO0: usize = 0x84;
    const TIMER: usize = 0x88;
    const INTE: usize = 0xe4;

    mod timer {
        pub const RUN: u32 = 1 << 1;
        pub const ALARM_ENAB: u32 = 1 << 4;
        pub const ALARM: u32 = 1 << 6;
        pub const USE_LPOSC: u32 = 1 << 8;
        pub const USING_LPOSC: u32 = 1 << 17;
    }
    /// `INTE.TIMER`: the alarm raises POWMAN's timer interrupt, which ends
    /// dormant.
    const INTE_TIMER: u32 = 1 << 1;

    fn write(reg: usize, v: u32) {
        // SAFETY: a POWMAN register, with its password.
        unsafe { write32(BASE + reg, PASSWORD | (v & 0xffff)) };
    }

    fn set(reg: usize, bits: u32) {
        // SAFETY: as `write`, through the atomic set alias.
        unsafe { write32(BASE + reg + ATOMIC_SET, PASSWORD | bits) };
    }

    fn clear(reg: usize, bits: u32) {
        // SAFETY: as `write`, through the atomic clear alias.
        unsafe { write32(BASE + reg + ATOMIC_CLR, PASSWORD | bits) };
    }

    fn read(reg: usize) -> u32 {
        // SAFETY: a POWMAN register read.
        unsafe { read32(BASE + reg) }
    }

    /// Run the always-on timer from the low-power oscillator at its nominal
    /// rate. Idempotent: a timer already running from it is left counting.
    pub fn start() {
        if read(TIMER) & timer::USING_LPOSC != 0 && read(TIMER) & timer::RUN != 0 {
            return;
        }
        clear(TIMER, timer::RUN);
        set_rate_q16(super::LPOSC_KHZ_Q16_NOMINAL);
        set(TIMER, timer::USE_LPOSC);
        set(TIMER, timer::RUN);
        let _ = crate::platform::rp::regs::wait_until(1_000_000, || {
            read(TIMER) & timer::USING_LPOSC != 0
        });
    }

    /// Tell POWMAN its oscillator runs at `khz_q16` (16.16 kHz).
    pub fn set_rate_q16(khz_q16: u32) {
        write(LPOSC_FREQ_KHZ_INT, khz_q16 >> 16);
        write(LPOSC_FREQ_KHZ_FRAC, khz_q16 & 0xffff);
    }

    /// Tell a running timer its oscillator's rate: stopped for the write
    /// and run again, the count kept.
    pub fn retune(khz_q16: u32) {
        clear(TIMER, timer::RUN);
        set_rate_q16(khz_q16);
        set(TIMER, timer::RUN);
    }

    /// The rate POWMAN is told its oscillator runs at, 16.16 kHz.
    pub fn rate_q16() -> u32 {
        ((read(LPOSC_FREQ_KHZ_INT) & 0x3f) << 16) | (read(LPOSC_FREQ_KHZ_FRAC) & 0xffff)
    }

    /// The count, milliseconds.
    pub fn now_ms() -> u64 {
        loop {
            let hi = read(READ_TIME_UPPER);
            let lo = read(READ_TIME_LOWER);
            if read(READ_TIME_UPPER) == hi {
                return (u64::from(hi) << 32) | u64::from(lo);
            }
        }
    }

    /// Wait for the count to step, and return the count it stepped to:
    /// the instant it did is the edge both ends of a stitch are taken on.
    /// Bounded by two ticks of the slowest oscillator it may run on.
    pub fn next_edge() -> u64 {
        let from = now_ms();
        let mut at = from;
        let _ = crate::platform::rp::regs::wait_until(200_000, || {
            at = now_ms();
            at != from
        });
        at
    }

    /// Arm the alarm at count `at_ms`, and read it back: the alarm POWMAN
    /// will raise.
    pub fn arm(at_ms: u64) -> u64 {
        clear(TIMER, timer::ALARM_ENAB);
        clear(TIMER, timer::ALARM);
        write(ALARM_TIME_15TO0, at_ms as u32);
        write(ALARM_TIME_31TO16, (at_ms >> 16) as u32);
        write(ALARM_TIME_47TO32, (at_ms >> 32) as u32);
        write(ALARM_TIME_63TO48, (at_ms >> 48) as u32);
        set(INTE, INTE_TIMER);
        set(TIMER, timer::ALARM_ENAB);
        let part = |r: usize| u64::from(read(r) & 0xffff);
        part(ALARM_TIME_15TO0)
            | part(ALARM_TIME_31TO16) << 16
            | part(ALARM_TIME_47TO32) << 32
            | part(ALARM_TIME_63TO48) << 48
    }

    /// Disarm the alarm; whether it had fired.
    pub fn disarm() -> bool {
        let fired = read(TIMER) & timer::ALARM != 0;
        clear(TIMER, timer::ALARM_ENAB);
        clear(TIMER, timer::ALARM);
        clear(INTE, INTE_TIMER);
        fired
    }
}

/// The always-on timer's calibration against the crystal: one window from
/// boot, held open (`clock.calibrate`, which keeps the crystal and the
/// microsecond timer running, so no dormant falls inside it) for
/// [`CALIBRATE_US`], then the rate written and the hold let go.
#[cfg(all(feature = "rp", not(feature = "chip-rp2040")))]
pub mod calibration {
    use crate::arch::atomic::{AtomicU64, AtomicU8, Ordering};
    use crate::kernel::power::holds;

    const IDLE: u8 = 0;
    const OPEN: u8 = 1;
    const DONE: u8 = 2;

    static STATE: AtomicU8 = AtomicU8::new(IDLE);
    static FROM_MS: AtomicU64 = AtomicU64::new(0);
    static FROM_US: AtomicU64 = AtomicU64::new(0);

    /// Start the always-on timer and open the window, on one of its edges.
    pub fn begin() {
        super::regs::start();
        if STATE.load(Ordering::Relaxed) != IDLE {
            return;
        }
        let ms = super::regs::next_edge();
        FROM_US.store(crate::platform::rp::timer::now_us(), Ordering::Relaxed);
        FROM_MS.store(ms, Ordering::Relaxed);
        holds::hold_service(holds::service::CLOCK_CALIBRATE, true);
        STATE.store(OPEN, Ordering::Release);
    }

    /// The window at `now`: how long until it closes, while it is open;
    /// none once it has (closing it here, on the always-on count's next
    /// edge).
    pub fn poll(now: u64) -> Option<u32> {
        if STATE.load(Ordering::Acquire) != OPEN {
            return None;
        }
        let from_us = FROM_US.load(Ordering::Relaxed);
        let open_for = now.saturating_sub(from_us);
        if open_for < super::CALIBRATE_US {
            return Some((super::CALIBRATE_US - open_for) as u32);
        }
        let ms = super::regs::next_edge();
        let elapsed = crate::platform::rp::timer::now_us().saturating_sub(from_us);
        let ticks = ms.saturating_sub(FROM_MS.load(Ordering::Relaxed));
        let set = super::regs::rate_q16();
        match super::calibrated_khz_q16(set, ticks, elapsed) {
            Some(rate) => {
                super::regs::retune(rate);
                if let Some(i) = crate::kernel::config::facts::CLOCK_NAMES
                    .iter()
                    .position(|n| *n == "aon")
                {
                    crate::kernel::power::calibrated(i as u8);
                }
                crate::info!(
                    "[power] aon calibrated: {} ticks in {} us, error {} ppm, rate {:#x}",
                    ticks,
                    elapsed,
                    super::error_ppm(ticks, elapsed),
                    rate
                );
            }
            None => crate::warn!("[power] aon calibration refused: {ticks} ticks in {elapsed} us"),
        }
        holds::hold_service(holds::service::CLOCK_CALIBRATE, false);
        STATE.store(DONE, Ordering::Release);
        None
    }
}
