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
use crate::kernel::sys::{answer, hal};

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

/// The furthest a later anchor may move a clock that is still synchronised
/// (1000 s). A true correction spans the error the anchors carry and the
/// drift since; a source that would step the clock further is refused, so
/// one round answered by an on-path forger cannot move a synchronised clock
/// to a time of its choosing. A stale anchor no longer binds: the clock is
/// then unsynchronised and the next anchor is a first one again.
pub const MAX_STEP_US: u64 = 1_000_000_000;

// ── The observation ledger ─────────────────────────────────────────────────

/// Synchronisation state as last observed.
const SYNC_UNKNOWN: u8 = 0;
const SYNC_NO: u8 = 1;
const SYNC_YES: u8 = 2;

/// What one observation concluded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observation {
    /// The epoch this reading belongs to.
    pub epoch: u64,
    /// The clock moved backwards during this epoch.
    pub rollback_suspect: bool,
}

/// A wall clock: its anchor and its observation ledger. The kernel's is
/// [`CLOCK`], which the free functions of this module read and discipline.
pub struct Clock {
    seq: AtomicU64,
    /// Unix microseconds at the anchor; 0 = never disciplined.
    anchor_unix_us: AtomicU64,
    anchor_mono_us: AtomicU64,
    anchor_err_us: AtomicU64,
    epoch: AtomicU64,
    rollback_epoch: AtomicU64,
    last_unix_ms: AtomicU64,
    last_mono_us: AtomicU64,
    last_sync: AtomicU8,
    primed: AtomicU8,
}

/// The kernel's wall clock.
pub static CLOCK: Clock = Clock::new();

impl Default for Clock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock {
    /// A clock never disciplined and never observed: epoch 0.
    pub const fn new() -> Self {
        Self {
            seq: AtomicU64::new(0),
            anchor_unix_us: AtomicU64::new(0),
            anchor_mono_us: AtomicU64::new(0),
            anchor_err_us: AtomicU64::new(0),
            epoch: AtomicU64::new(0),
            rollback_epoch: AtomicU64::new(u64::MAX),
            last_unix_ms: AtomicU64::new(0),
            last_mono_us: AtomicU64::new(0),
            last_sync: AtomicU8::new(SYNC_UNKNOWN),
            primed: AtomicU8::new(0),
        }
    }

    /// A consistent snapshot of the anchor, or `None` if never disciplined.
    fn anchor(&self) -> Option<(u64, u64, u64)> {
        loop {
            let s0 = self.seq.load(Ordering::Acquire);
            if s0 & 1 != 0 {
                core::hint::spin_loop();
                continue;
            }
            let unix = self.anchor_unix_us.load(Ordering::Acquire);
            let mono = self.anchor_mono_us.load(Ordering::Acquire);
            let err = self.anchor_err_us.load(Ordering::Acquire);
            if self.seq.load(Ordering::Acquire) == s0 {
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
    fn write_anchor(&self, write: impl FnOnce()) {
        let _masked = crate::kernel::sys::guard::KernelGuard::acquire();
        let seq = loop {
            let s = self.seq.load(Ordering::Acquire);
            if s & 1 == 0
                && self
                    .seq
                    .compare_exchange_weak(s, s + 1, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            {
                break s;
            }
            core::hint::spin_loop();
        };
        write();
        self.seq.store(seq + 2, Ordering::Release);
    }

    /// Install an anchor: at monotonic `mono_us` it was `unix_us`, within
    /// `err_us`, read at monotonic `now_mono_us`. Returns 0, `INVALID` for an
    /// anchor that cannot be true (before [`MIN_UNIX_US`], or a monotonic instant
    /// in the future), or `REFUSED` for one that would step a synchronised
    /// clock by more than [`MAX_STEP_US`].
    pub fn discipline(&self, unix_us: u64, mono_us: u64, err_us: u64, now_mono_us: u64) -> i32 {
        if unix_us < MIN_UNIX_US || mono_us > now_mono_us {
            return answer::INVALID;
        }
        if let Some((held_unix, held_mono, _)) = self.anchor() {
            if now_mono_us.saturating_sub(held_mono) < STALE_AFTER_US {
                let held_at_sample = if mono_us >= held_mono {
                    held_unix.saturating_add(mono_us - held_mono)
                } else {
                    held_unix.saturating_sub(held_mono - mono_us)
                };
                if held_at_sample.abs_diff(unix_us) > MAX_STEP_US {
                    return answer::REFUSED;
                }
            }
        }
        self.write_anchor(|| {
            self.anchor_mono_us.store(mono_us, Ordering::Release);
            self.anchor_err_us.store(err_us, Ordering::Release);
            self.anchor_unix_us.store(unix_us, Ordering::Release);
        });
        0
    }

    /// Wall-clock milliseconds since the Unix epoch by the anchor at monotonic
    /// `now_mono_us`, or 0 if the clock was never disciplined.
    pub fn anchor_unix_millis(&self, now_mono_us: u64) -> u64 {
        match self.anchor() {
            Some((unix, mono, _)) => (unix + now_mono_us.saturating_sub(mono)) / 1_000,
            None => 0,
        }
    }

    /// `(synchronised, max_error_us)` by the anchor at monotonic `now_mono_us`:
    /// `None` until the first anchor, when there is nothing to say about a clock
    /// the board does not have.
    pub fn anchor_status(&self, now_mono_us: u64) -> Option<(bool, u64)> {
        let (_, mono, err) = self.anchor()?;
        let age = now_mono_us.saturating_sub(mono);
        let max_error = err.saturating_add(age.saturating_mul(DRIFT_PPM) / 1_000_000);
        Some((age < STALE_AFTER_US, max_error))
    }

    // ── The reading ────────────────────────────────────────────────────────────

    /// Wall-clock milliseconds since the Unix epoch, or 0 when there is no
    /// calendar clock (no host clock, and no anchor yet).
    pub fn now_unix_millis(&self) -> u64 {
        match hal::wall_clock() {
            Some(wall) => wall().0,
            None => self.anchor_unix_millis(hal::now_micros()),
        }
    }

    /// What the kernel knows about the wall clock beyond the reading:
    /// `(synchronised, max_error_us)`, or `None` when it cannot tell. A nonzero
    /// reading from a clock nobody synchronised looks exactly like a good one,
    /// so this is what decides whether the kernel vouches for it.
    pub fn sync_status(&self) -> Option<(bool, u64)> {
        match hal::wall_clock() {
            Some(wall) => wall().1,
            None => self.anchor_status(hal::now_micros()),
        }
    }

    /// `timer::DISCIPLINE`: anchor the wall clock. A platform whose host keeps
    /// the calendar clock answers `UNKNOWN_OP`: an anchor there would be a second
    /// clock nobody reads.
    pub fn discipline_now(&self, unix_us: u64, mono_us: u64, err_us: u64) -> i32 {
        if hal::wall_clock().is_some() {
            return answer::UNKNOWN_OP;
        }
        let rc = self.discipline(unix_us, mono_us, err_us, hal::now_micros());
        if rc == 0 {
            crate::info!(
                "[time] anchored unix_ms={} err_us={}",
                unix_us / 1_000,
                err_us
            );
        } else if rc == answer::REFUSED {
            crate::error!(
                "[time] anchor refused: unix_ms={} would step the clock past {} s",
                unix_us / 1_000,
                MAX_STEP_US / 1_000_000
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
    pub fn trusted_unix_record(&self) -> [u8; crate::abi::kernel_abi::trusted_time::LEN] {
        use crate::abi::kernel_abi::trusted_time as tt;
        let unix_ms = self.now_unix_millis();
        let monotonic_us = hal::now_micros();
        let sync = self.sync_status();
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

        let obs = self.observe(unix_ms, monotonic_us, sync.map(|(s, _)| s), uncertainty_ms);
        let flags = if obs.rollback_suspect {
            flags | tt::flags::ROLLBACK_SUSPECT
        } else {
            flags
        };

        let mut rec = [0u8; tt::LEN];
        rec[tt::OFF_UNIX_SECONDS..tt::OFF_UNIX_SECONDS + 8]
            .copy_from_slice(&(unix_ms / 1000).to_le_bytes());
        // The sub-second remainder is below 1e9, so its low four bytes are
        // the whole u32 field.
        rec[tt::OFF_UNIX_NANOS..tt::OFF_UNIX_NANOS + 4]
            .copy_from_slice(&((unix_ms % 1000) * 1_000_000).to_le_bytes()[..4]);
        rec[tt::OFF_UNCERTAINTY_MS..tt::OFF_UNCERTAINTY_MS + 4]
            .copy_from_slice(&uncertainty_ms.to_le_bytes());
        rec[tt::OFF_MONOTONIC_US..tt::OFF_MONOTONIC_US + 8]
            .copy_from_slice(&monotonic_us.to_le_bytes());
        rec[tt::OFF_SOURCE_EPOCH..tt::OFF_SOURCE_EPOCH + 8]
            .copy_from_slice(&obs.epoch.to_le_bytes());
        rec[tt::OFF_SOURCE_CLASS] = source_class;
        rec[tt::OFF_FLAGS] = flags;
        rec
    }

    /// Record a reading and return the epoch it belongs to.
    ///
    /// `unix_ms` is the wall clock (0 = none), `mono_us` the monotonic counter
    /// read at the same instant, `synced` the synchronisation answer (`None` =
    /// cannot tell), `uncertainty_ms` the half-width the reading is honest
    /// within.
    pub fn observe(
        &self,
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

        if self.primed.swap(1, Ordering::Relaxed) == 0 {
            self.last_unix_ms.store(unix_ms, Ordering::Relaxed);
            self.last_mono_us.store(mono_us, Ordering::Relaxed);
            self.last_sync.store(sync_now, Ordering::Relaxed);
            return Observation {
                epoch: self.epoch.load(Ordering::Relaxed),
                rollback_suspect: false,
            };
        }

        let last_unix = self.last_unix_ms.swap(unix_ms, Ordering::Relaxed);
        let last_mono = self.last_mono_us.swap(mono_us, Ordering::Relaxed);
        let last_sync = self.last_sync.swap(sync_now, Ordering::Relaxed);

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
            self.epoch.fetch_add(1, Ordering::Relaxed) + 1
        } else {
            self.epoch.load(Ordering::Relaxed)
        };
        if rollback {
            self.rollback_epoch.store(epoch, Ordering::Relaxed);
        }
        Observation {
            epoch,
            rollback_suspect: self.rollback_epoch.load(Ordering::Relaxed) == epoch,
        }
    }
}

/// [`Clock::now_unix_millis`] of the kernel's clock.
pub fn now_unix_millis() -> u64 {
    CLOCK.now_unix_millis()
}

/// [`Clock::sync_status`] of the kernel's clock.
pub fn sync_status() -> Option<(bool, u64)> {
    CLOCK.sync_status()
}

/// [`Clock::discipline_now`] on the kernel's clock.
pub fn discipline_now(unix_us: u64, mono_us: u64, err_us: u64) -> i32 {
    CLOCK.discipline_now(unix_us, mono_us, err_us)
}

/// [`Clock::trusted_unix_record`] of the kernel's clock.
pub fn trusted_unix_record() -> [u8; crate::abi::kernel_abi::trusted_time::LEN] {
    CLOCK.trusted_unix_record()
}
