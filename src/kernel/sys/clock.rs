//! The kernel's wall clock: what time it is, whether the kernel vouches for
//! it, and which clock a reading belongs to.
//!
//! Two sources. A platform whose host keeps a calendar clock (an operating
//! system running a time protocol) hands it over through the HAL's
//! `Time::wall`, with its own synchronisation answer. Everywhere else the
//! board knows only how long it has been up, and a time client in the graph
//! (the `sntp` module) hands the kernel an anchor through
//! `timer::DISCIPLINE`: "at monotonic instant M it was Unix time U, within
//! E". The wall clock is then `U + (now − M)`, synchronised, with an error
//! bound that is the anchor's own uncertainty plus the drift the target's
//! oscillator admits since it was taken ([`DRIFT_PPM`], the target's
//! `[clock] drift_ppm`). Past [`STALE_AFTER_US`] without a fresh anchor the
//! clock keeps counting but reports itself unsynchronised, so a credential
//! decision that needs a trusted clock fails closed.
//!
//! Every reading handed to a module through `timer::TRUSTED_UNIX` is also
//! recorded against the one before it ([`observe`]). The monotonic delta says
//! how much time really passed; a wall-clock delta that disagrees by more
//! than the reported uncertainty is a step. The source epoch, a per-boot
//! counter, advances when the synchronisation state changes, when the clock
//! moves backwards against the monotonic counter, and when it jumps forwards
//! by more than the uncertainty admits; a backward step also raises
//! `ROLLBACK_SUSPECT` for the rest of that epoch. A consumer stamps a cached
//! decision with the epoch it was made under and discards it when the epoch
//! moves.
//!
//! Readers and writers run on any core. The anchor is published under a
//! sequence lock: a writer claims it by moving the sequence from even to odd,
//! with its core's interrupts masked until it is even again, and a reader
//! retries until it sees the same even sequence on both sides of its read,
//! so it never pairs one anchor's Unix time with another's monotonic
//! instant. The observation ledger uses relaxed atomics and no
//! lock: two cores observing one step at the same instant may each advance
//! the epoch, which only discards a cache, never keeps a stale one.

use crate::arch::atomic::{AtomicU64, AtomicU8, Ordering};
use crate::kernel::sys::{errno, hal};

/// Oscillator drift the wall clock admits, in parts per million of the time
/// elapsed: the anchor's error bound grows by it, and a step is only a step
/// beyond it.
pub const DRIFT_PPM: u64 = crate::platform::chip::CLOCK_DRIFT_PPM;

/// An anchor older than this no longer counts as synchronised (1 hour).
pub const STALE_AFTER_US: u64 = 3_600_000_000;

/// The earliest Unix time an anchor may claim (2024-01-01T00:00:00Z). A
/// reading before it is a broken source, not a clock.
pub const MIN_UNIX_US: u64 = 1_704_067_200_000_000;

/// Slack, in milliseconds, before a disagreement between the wall clock and
/// the monotonic counter counts as a step: the read granularity of both
/// clocks.
pub const STEP_TOLERANCE_MS: u64 = 500;

// ── The anchor ─────────────────────────────────────────────────────────────

static SEQ: AtomicU64 = AtomicU64::new(0);
/// Unix microseconds at the anchor; 0 = never disciplined.
static ANCHOR_UNIX_US: AtomicU64 = AtomicU64::new(0);
static ANCHOR_MONO_US: AtomicU64 = AtomicU64::new(0);
static ANCHOR_ERR_US: AtomicU64 = AtomicU64::new(0);

/// A consistent snapshot of the anchor, or `None` if never disciplined.
fn anchor() -> Option<(u64, u64, u64)> {
    loop {
        let s0 = SEQ.load(Ordering::Acquire);
        if s0 & 1 != 0 {
            core::hint::spin_loop();
            continue;
        }
        let unix = ANCHOR_UNIX_US.load(Ordering::Acquire);
        let mono = ANCHOR_MONO_US.load(Ordering::Acquire);
        let err = ANCHOR_ERR_US.load(Ordering::Acquire);
        if SEQ.load(Ordering::Acquire) == s0 {
            return if unix == 0 {
                None
            } else {
                Some((unix, mono, err))
            };
        }
    }
}

/// Write the anchor: claim the sequence by moving it from an even value to
/// the odd one after it (spinning while another core's writer holds it), run
/// `write`, and publish the next even value. This core's interrupts stay
/// masked throughout, so a reader in an interrupt on this core never finds
/// the sequence odd under a writer it preempted and cannot let finish.
fn write_anchor(write: impl FnOnce()) {
    let _masked = crate::kernel::sys::guard::KernelGuard::acquire();
    let seq = loop {
        let s = SEQ.load(Ordering::Acquire);
        if s & 1 == 0
            && SEQ
                .compare_exchange_weak(s, s + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            break s;
        }
        core::hint::spin_loop();
    };
    write();
    SEQ.store(seq + 2, Ordering::Release);
}

/// Install an anchor: at monotonic `mono_us` it was `unix_us`, within
/// `err_us`, read at monotonic `now_mono_us`. Returns 0, or `EINVAL` for an
/// anchor that cannot be true (before [`MIN_UNIX_US`], or a monotonic instant
/// in the future).
pub fn discipline(unix_us: u64, mono_us: u64, err_us: u64, now_mono_us: u64) -> i32 {
    if unix_us < MIN_UNIX_US || mono_us > now_mono_us {
        return errno::EINVAL;
    }
    write_anchor(|| {
        ANCHOR_MONO_US.store(mono_us, Ordering::Release);
        ANCHOR_ERR_US.store(err_us, Ordering::Release);
        ANCHOR_UNIX_US.store(unix_us, Ordering::Release);
    });
    0
}

/// Wall-clock milliseconds since the Unix epoch by the anchor at monotonic
/// `now_mono_us`, or 0 if the clock was never disciplined.
pub fn anchor_unix_millis(now_mono_us: u64) -> u64 {
    match anchor() {
        Some((unix, mono, _)) => (unix + now_mono_us.saturating_sub(mono)) / 1_000,
        None => 0,
    }
}

/// `(synchronised, max_error_us)` by the anchor at monotonic `now_mono_us`:
/// `None` until the first anchor, when there is nothing to say about a clock
/// the board does not have.
pub fn anchor_status(now_mono_us: u64) -> Option<(bool, u64)> {
    let (_, mono, err) = anchor()?;
    let age = now_mono_us.saturating_sub(mono);
    let max_error = err.saturating_add(age.saturating_mul(DRIFT_PPM) / 1_000_000);
    Some((age < STALE_AFTER_US, max_error))
}

// ── The reading ────────────────────────────────────────────────────────────

/// Wall-clock milliseconds since the Unix epoch, or 0 when there is no
/// calendar clock (no host clock, and no anchor yet).
pub fn now_unix_millis() -> u64 {
    match hal::wall_clock() {
        Some(wall) => wall().0,
        None => anchor_unix_millis(hal::now_micros()),
    }
}

/// What the kernel knows about the wall clock beyond the reading:
/// `(synchronised, max_error_us)`, or `None` when it cannot tell. A nonzero
/// reading from a clock nobody synchronised looks exactly like a good one,
/// so this is what decides whether the kernel vouches for it.
pub fn sync_status() -> Option<(bool, u64)> {
    match hal::wall_clock() {
        Some(wall) => wall().1,
        None => anchor_status(hal::now_micros()),
    }
}

/// `timer::DISCIPLINE`: anchor the wall clock. A platform whose host keeps
/// the calendar clock answers `ENOSYS`: an anchor there would be a second
/// clock nobody reads.
pub fn discipline_now(unix_us: u64, mono_us: u64, err_us: u64) -> i32 {
    if hal::wall_clock().is_some() {
        return errno::ENOSYS;
    }
    let rc = discipline(unix_us, mono_us, err_us, hal::now_micros());
    if rc == 0 {
        crate::info!(
            "[time] anchored unix_ms={} err_us={}",
            unix_us / 1_000,
            err_us
        );
    }
    rc
}

/// The `timer::TRUSTED_UNIX` record: what time it is, and what the kernel can
/// honestly claim about it.
///
/// Three distinguishable answers, and the distinctions are the point: the
/// kernel cannot tell (`RTC`, untrusted); it can tell and the clock is not
/// synchronised (`RTC`, untrusted, no weaker than the first: the same reading
/// with better reporting); it can tell and the clock is synchronised
/// (`NETWORK_SYNC`, `SYNCHRONIZED | TRUSTED`, with the error bound rounded up
/// to milliseconds). `TRUSTED` is set only in the third case: a consumer
/// reads it to decide whether a validity window means anything, and a
/// missing flag denies.
pub fn trusted_unix_record() -> [u8; crate::abi::kernel_abi::trusted_time::LEN] {
    use crate::abi::kernel_abi::trusted_time as tt;
    let unix_ms = now_unix_millis();
    let monotonic_us = hal::now_micros();
    let sync = sync_status();
    let (source_class, flags, uncertainty_ms) = if unix_ms == 0 {
        (tt::source::UNAVAILABLE, 0u8, u32::MAX)
    } else {
        match sync {
            Some((true, max_error_us)) => {
                let ms = u32::try_from(max_error_us.div_ceil(1_000)).unwrap_or(u32::MAX);
                (
                    tt::source::NETWORK_SYNC,
                    tt::flags::SYNCHRONIZED | tt::flags::TRUSTED,
                    // Never narrower than the millisecond the clock is read at.
                    ms.max(1),
                )
            }
            _ => (tt::source::RTC, 0u8, 1u32),
        }
    };

    let obs = observe(unix_ms, monotonic_us, sync.map(|(s, _)| s), uncertainty_ms);
    let flags = if obs.rollback_suspect {
        flags | tt::flags::ROLLBACK_SUSPECT
    } else {
        flags
    };

    let mut rec = [0u8; tt::LEN];
    rec[tt::OFF_UNIX_SECONDS..tt::OFF_UNIX_SECONDS + 8]
        .copy_from_slice(&(unix_ms / 1000).to_le_bytes());
    #[allow(
        clippy::cast_possible_truncation,
        reason = "sub-second remainder, always < 1e9"
    )]
    rec[tt::OFF_UNIX_NANOS..tt::OFF_UNIX_NANOS + 4]
        .copy_from_slice(&(((unix_ms % 1000) * 1_000_000) as u32).to_le_bytes());
    rec[tt::OFF_UNCERTAINTY_MS..tt::OFF_UNCERTAINTY_MS + 4]
        .copy_from_slice(&uncertainty_ms.to_le_bytes());
    rec[tt::OFF_MONOTONIC_US..tt::OFF_MONOTONIC_US + 8]
        .copy_from_slice(&monotonic_us.to_le_bytes());
    rec[tt::OFF_SOURCE_EPOCH..tt::OFF_SOURCE_EPOCH + 8].copy_from_slice(&obs.epoch.to_le_bytes());
    rec[tt::OFF_SOURCE_CLASS] = source_class;
    rec[tt::OFF_FLAGS] = flags;
    rec
}

// ── The observation ledger ─────────────────────────────────────────────────

/// Synchronisation state as last observed.
const SYNC_UNKNOWN: u8 = 0;
const SYNC_NO: u8 = 1;
const SYNC_YES: u8 = 2;

static EPOCH: AtomicU64 = AtomicU64::new(0);
static ROLLBACK_EPOCH: AtomicU64 = AtomicU64::new(u64::MAX);
static LAST_UNIX_MS: AtomicU64 = AtomicU64::new(0);
static LAST_MONO_US: AtomicU64 = AtomicU64::new(0);
static LAST_SYNC: AtomicU8 = AtomicU8::new(SYNC_UNKNOWN);
static PRIMED: AtomicU8 = AtomicU8::new(0);

/// What one observation concluded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observation {
    /// The epoch this reading belongs to.
    pub epoch: u64,
    /// The clock moved backwards during this epoch.
    pub rollback_suspect: bool,
}

/// Record a reading and return the epoch it belongs to.
///
/// `unix_ms` is the wall clock (0 = none), `mono_us` the monotonic counter
/// read at the same instant, `synced` the synchronisation answer (`None` =
/// cannot tell), `uncertainty_ms` the half-width the reading is honest
/// within.
pub fn observe(
    unix_ms: u64,
    mono_us: u64,
    synced: Option<bool>,
    uncertainty_ms: u32,
) -> Observation {
    let sync_now = match synced {
        Some(true) => SYNC_YES,
        Some(false) => SYNC_NO,
        None => SYNC_UNKNOWN,
    };

    if PRIMED.swap(1, Ordering::Relaxed) == 0 {
        LAST_UNIX_MS.store(unix_ms, Ordering::Relaxed);
        LAST_MONO_US.store(mono_us, Ordering::Relaxed);
        LAST_SYNC.store(sync_now, Ordering::Relaxed);
        return Observation {
            epoch: EPOCH.load(Ordering::Relaxed),
            rollback_suspect: false,
        };
    }

    let last_unix = LAST_UNIX_MS.swap(unix_ms, Ordering::Relaxed);
    let last_mono = LAST_MONO_US.swap(mono_us, Ordering::Relaxed);
    let last_sync = LAST_SYNC.swap(sync_now, Ordering::Relaxed);

    // A source that came up or went away is a different clock, whatever the
    // reading says. "Cannot tell" is not a state change from "no".
    let mut advance = (last_sync == SYNC_YES) != (sync_now == SYNC_YES);
    let mut rollback = false;

    // Both readings carry a clock: compare the wall-clock delta against the
    // monotonic delta, with the drift the oscillator admits over it.
    if unix_ms != 0 && last_unix != 0 {
        let elapsed_us = mono_us.saturating_sub(last_mono);
        let elapsed_ms = elapsed_us / 1_000;
        let drift_ms = elapsed_us.saturating_mul(DRIFT_PPM) / 1_000_000_000;
        let tolerance = STEP_TOLERANCE_MS
            .saturating_add(u64::from(uncertainty_ms))
            .saturating_add(drift_ms);
        let expected = last_unix.saturating_add(elapsed_ms);
        if unix_ms.saturating_add(tolerance) < expected {
            advance = true;
            rollback = true;
        } else if unix_ms > expected.saturating_add(tolerance) {
            advance = true;
        }
    }

    let epoch = if advance {
        EPOCH.fetch_add(1, Ordering::Relaxed) + 1
    } else {
        EPOCH.load(Ordering::Relaxed)
    };
    if rollback {
        ROLLBACK_EPOCH.store(epoch, Ordering::Relaxed);
    }
    Observation {
        epoch,
        rollback_suspect: ROLLBACK_EPOCH.load(Ordering::Relaxed) == epoch,
    }
}

/// Forget the anchor and every recorded reading, so the next anchor and the
/// next [`observe`] start afresh at epoch 0: a host process running clock
/// scenarios one after another.
#[cfg(feature = "host-linux")]
pub fn reset() {
    write_anchor(|| ANCHOR_UNIX_US.store(0, Ordering::Release));
    PRIMED.store(0, Ordering::Relaxed);
    EPOCH.store(0, Ordering::Relaxed);
    ROLLBACK_EPOCH.store(u64::MAX, Ordering::Relaxed);
    LAST_UNIX_MS.store(0, Ordering::Relaxed);
    LAST_MONO_US.store(0, Ordering::Relaxed);
    LAST_SYNC.store(SYNC_UNKNOWN, Ordering::Relaxed);
}
