//! Per-core sleep statistics, always kept: each state's entries, total and
//! longest residency, and a count per wake reason; and the per-sleep record,
//! kept only while a telemetry consumer asks for it.
//!
//! Each core writes its own row; any core reads every row (a report, the
//! counts record a host reads). A per-sleep record is held for the core
//! until the end of its next pass ([`flush_records`]), so writing it never
//! wakes the core it describes.

use super::{WakeReason, MAX_CORES, REASON_COUNT};
use crate::abi::contracts::telemetry as tlm;
use crate::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};
use fluxor_contracts::power::MAX_SLEEP_STATES;

/// One state's figures on one core.
struct StateStat {
    entries: AtomicU32,
    residency_us: AtomicU64,
    longest_us: AtomicU32,
}

impl StateStat {
    const fn new() -> Self {
        Self {
            entries: AtomicU32::new(0),
            residency_us: AtomicU64::new(0),
            longest_us: AtomicU32::new(0),
        }
    }
}

/// One core's figures.
struct CoreStats {
    states: [StateStat; MAX_SLEEP_STATES],
    reasons: [AtomicU32; REASON_COUNT],
    passes: AtomicU32,
    /// The last sleep, not yet written as a record.
    held: AtomicBool,
    last: [AtomicU32; 3],
}

impl CoreStats {
    const fn new() -> Self {
        Self {
            states: [const { StateStat::new() }; MAX_SLEEP_STATES],
            reasons: [const { AtomicU32::new(0) }; REASON_COUNT],
            passes: AtomicU32::new(0),
            held: AtomicBool::new(false),
            last: [const { AtomicU32::new(0) }; 3],
        }
    }
}

static CORES: [CoreStats; MAX_CORES] = [const { CoreStats::new() }; MAX_CORES];

/// No sleep recorded on the core yet.
const NO_STATE: u8 = u8::MAX;

/// Per core: the state its last sleep was spent in.
static LAST_STATE: [AtomicU8; MAX_CORES] = [const { AtomicU8::new(NO_STATE) }; MAX_CORES];

/// Whether a telemetry consumer's filter admits per-sleep records
/// (`FILTER_POWER`): the one load that gates them. The telemetry ring sets
/// it as consumers subscribe and leave ([`ask_records`]).
static RECORDS_ASKED: AtomicBool = AtomicBool::new(false);

/// Ask for per-sleep records, or stop: `true` while any telemetry
/// consumer's filter admits them.
pub fn ask_records(asked: bool) {
    RECORDS_ASKED.store(asked, Ordering::Release);
}

/// Count a sleep of core `c` in `state`, `residency` µs long, ended by
/// `reason`, armed `deadline_in` µs ahead (`u32::MAX` for none).
pub(super) fn record(c: usize, state: u8, residency: u64, reason: WakeReason, deadline_in: u32) {
    let row = &CORES[c];
    LAST_STATE[c].store(state, Ordering::Relaxed);
    if let Some(s) = row.states.get(usize::from(state)) {
        s.entries.fetch_add(1, Ordering::Relaxed);
        s.residency_us.fetch_add(residency, Ordering::Relaxed);
        let r = u32::try_from(residency).unwrap_or(u32::MAX);
        if r > s.longest_us.load(Ordering::Relaxed) {
            s.longest_us.store(r, Ordering::Relaxed);
        }
    }
    row.reasons[reason.index()].fetch_add(1, Ordering::Relaxed);
    if RECORDS_ASKED.load(Ordering::Acquire) {
        row.last[0].store(
            u32::from(state) | (reason.index() as u32) << 8 | u32::from(reason.named()) << 16,
            Ordering::Relaxed,
        );
        row.last[1].store(
            u32::try_from(residency).unwrap_or(u32::MAX),
            Ordering::Relaxed,
        );
        row.last[2].store(deadline_in, Ordering::Relaxed);
        row.held.store(true, Ordering::Release);
    }
}

/// Count a pass of core `c`.
pub(super) fn count_pass(c: usize) {
    CORES[c].passes.fetch_add(1, Ordering::Relaxed);
}

/// Write core `core`'s held per-sleep record to the telemetry ring: at the
/// end of the pass after the sleep, so the record never wakes the core.
pub fn flush_records(core: usize) {
    let row = &CORES[core.min(MAX_CORES - 1)];
    if !row.held.swap(false, Ordering::Acquire) {
        return;
    }
    let packed = row.last[0].load(Ordering::Relaxed);
    let sleep = tlm::Sleep {
        core: core as u8,
        state: packed as u8,
        reason: (packed >> 8) as u8,
        residency_us: row.last[1].load(Ordering::Relaxed),
        deadline_in_us: row.last[2].load(Ordering::Relaxed),
        source: (packed >> 16) as u16,
    };
    let mut buf = [0u8; tlm::POWER_SLEEP_SIZE];
    if let Some(n) = tlm::write_power_sleep(&mut buf, crate::kernel::sys::hal::now_micros(), &sleep)
    {
        crate::kernel::sys::telemetry_ring::emit(tlm::MODULE_KERNEL, &buf[..n]);
    }
}

/// One state's figures on core `core`: `(entries, residency_us, longest_us)`.
pub fn state(core: usize, state: usize) -> (u32, u64, u32) {
    CORES
        .get(core)
        .and_then(|row| row.states.get(state))
        .map_or((0, 0, 0), |s| {
            (
                s.entries.load(Ordering::Relaxed),
                s.residency_us.load(Ordering::Relaxed),
                s.longest_us.load(Ordering::Relaxed),
            )
        })
}

/// Wakes of core `core` for reason index `reason`.
pub fn wakes(core: usize, reason: usize) -> u32 {
    CORES
        .get(core)
        .and_then(|row| row.reasons.get(reason))
        .map_or(0, |n| n.load(Ordering::Relaxed))
}

/// Passes of core `core`.
pub fn passes(core: usize) -> u32 {
    CORES
        .get(core)
        .map_or(0, |row| row.passes.load(Ordering::Relaxed))
}

/// The chip's current while quiet, µA: the ladder's `current_ua` of the
/// shallowest state the cores' last sleeps were spent in (the chip is no
/// deeper than its least deep core). None before any sleep, or where the
/// ladder states no current for it.
pub fn reached_current_ua() -> Option<u32> {
    let state = LAST_STATE
        .iter()
        .map(|s| s.load(Ordering::Relaxed))
        .filter(|&s| s != NO_STATE)
        .min()?;
    crate::kernel::config::facts::LADDER
        .states
        .get(usize::from(state))?
        .current_ua
}

/// Words of the counts record.
const RECORD_WORDS: usize = 3 + MAX_SLEEP_STATES + REASON_COUNT;

/// The counts record: little-endian `u32`s
/// `[passes, state_count, reason_count, sleeps[state_count],
/// wakes[reason_count]]`, summed over every core, counted since boot and
/// wrapping. A host that reads the kernel's memory reads it in place.
static RECORD: [AtomicU32; RECORD_WORDS] = [const { AtomicU32::new(0) }; RECORD_WORDS];

/// Fill the counts record and return its first word's address.
pub fn counts_record() -> *const u32 {
    let states = crate::kernel::config::facts::LADDER
        .states
        .len()
        .min(MAX_SLEEP_STATES);
    let sum = |f: &dyn Fn(&CoreStats) -> u32| {
        CORES.iter().fold(0u32, |acc, row| acc.wrapping_add(f(row)))
    };
    let put = |at: usize, v: u32| RECORD[at].store(v.to_le(), Ordering::Relaxed);
    put(0, sum(&|row| row.passes.load(Ordering::Relaxed)));
    put(1, states as u32);
    put(2, REASON_COUNT as u32);
    for s in 0..states {
        put(
            3 + s,
            sum(&|row| row.states[s].entries.load(Ordering::Relaxed)),
        );
    }
    for r in 0..REASON_COUNT {
        put(
            3 + states + r,
            sum(&|row| row.reasons[r].load(Ordering::Relaxed)),
        );
    }
    RECORD.as_ptr().cast::<u32>()
}
