//! Kernel resource ledger — accounting and denial attribution for every
//! kernel-owned capacity pool.
//!
//! Pull-based by design: the ledger never keeps its own usage counters.
//! Each pool's `cur`/`cap` is sampled from the subsystem that owns the
//! allocation (the arenas' `usage`, the channel/event/timer slot tables,
//! …), so the ledger cannot drift from the allocators it reports on. The
//! ledger owns only what the allocators don't: cumulative `denials` per
//! pool and the sampled high-water `peak`.
//!
//! Two surfaces:
//! - **Denial**: a capacity-refusal site calls [`deny`], which counts the
//!   refusal and pushes one immediate PSTATUS `POOL` record (when a
//!   telemetry consumer is subscribed). The site returns `answer::NO_SPACE`
//!   to its caller — the accounted capacity denial, distinct from
//!   `NO_MEMORY` allocator failure.
//! - **Cadence**: [`emit_all`] publishes one `POOL` record per kernel pool
//!   in the scheduler's PSTATUS round (`sample_pstatus`), kernel-stamped.
//!
//! A pool a module provider serves (the module range,
//! `resource::module_provided_pool_contract`: the store's subscriptions, under
//! the graph's `storage.namespace` providers) is sampled from its owner like
//! any other pool, and its owner is the provider. Its plan is what the graph
//! declares (DMND) plus the envelope's entry: the figure the composer sized
//! the providers' heap to. [`emit_all`] asks it
//! (`resource::POOL_SAMPLE`, to a provider whose manifest says `samples_pool = true`)
//! and keeps the answer as the pool's in-use figure until the next round, so
//! a [`deny`] or [`stats`] between rounds reports it without calling into
//! module code. The provider counts its refusals through
//! `resource::LEDGER_DENY`, admitted only from it, which lands in [`deny`].
//!
//! It also holds the **boot plan**: each pool's ceiling is what the config
//! derives for it (module and edge counts, resident workloads, declared
//! demand) plus its live-add reserve (the ENVL envelope entry, else the
//! profile's default, `kernel::config::DEFAULT_RESERVES`). The tables size
//! themselves to [`ceiling`]; a static profile's table must already hold it,
//! and a plan it cannot hold is refused at boot naming the pool
//! ([`refuse`]), never clamped.

use crate::abi::contracts::resource as res;
use crate::abi::contracts::telemetry as tlm;
use crate::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use crate::kernel::mem::arena;

/// Ledger rows: the kernel pools, then the module-served pools.
const ROWS: usize = res::KERNEL_POOL_COUNT + res::MODULE_POOL_COUNT;

// Every figure is held in the pool's own unit (bytes for the arenas, slots
// for the tables) as a `u64`: an arena on a large machine is past 4 GiB. The
// `u32` surfaces below (`ceiling`, `plan_parts`, `stats`) are for the tables
// and saturate; the arenas read [`ceiling_bytes`] and [`enforced`].
static DENIALS: [AtomicU32; ROWS] = [const { AtomicU32::new(0) }; ROWS];
static PEAKS: [AtomicU64; ROWS] = [const { AtomicU64::new(0) }; ROWS];
/// Per-deployment reserve (or size) from the boot config's ENVL envelope
/// section, in the pool's own unit; meaningful where `HAS_ENTRY` is set.
static ENTRY: [AtomicU64; ROWS] = [const { AtomicU64::new(0) }; ROWS];
static HAS_ENTRY: [AtomicBool; ROWS] = [const { AtomicBool::new(false) }; ROWS];
/// What the graph's modules declare they will ask of each pool (the boot
/// config's DMND section).
static DECLARED: [AtomicU64; ROWS] = [const { AtomicU64::new(0) }; ROWS];
/// What the parsed config derives for each pool (module count, edges,
/// resident workloads), set by [`plan`].
static DERIVED: [AtomicU64; ROWS] = [const { AtomicU64::new(0) }; ROWS];
/// A plan has been made: before one, ceilings are the defaults alone.
static PLANNED: AtomicBool = AtomicBool::new(false);
/// The in-use figure the module serving a pool last answered (`POOL_SAMPLE`,
/// pulled in [`emit_all`]); meaningful where `HAS_MODULE_SAMPLE` is set,
/// which is cleared when no module answers.
static MODULE_SAMPLE: [AtomicU64; ROWS] = [const { AtomicU64::new(0) }; ROWS];
static HAS_MODULE_SAMPLE: [AtomicBool; ROWS] = [const { AtomicBool::new(false) }; ROWS];

/// A pool's ledger row: kernel pools are `1..=KERNEL_POOL_COUNT`, module
/// pools `POOL_MODULE_BASE..` after them (`resource` contract).
fn idx(pool: u16) -> Option<usize> {
    if pool >= 1 && (pool as usize) <= res::KERNEL_POOL_COUNT {
        Some(pool as usize - 1)
    } else if pool >= res::POOL_MODULE_BASE
        && ((pool - res::POOL_MODULE_BASE) as usize) < res::MODULE_POOL_COUNT
    {
        Some(res::KERNEL_POOL_COUNT + (pool - res::POOL_MODULE_BASE) as usize)
    } else {
        None
    }
}

/// The pool each ledger row holds.
fn pool_at(row: usize) -> u16 {
    if row < res::KERNEL_POOL_COUNT {
        row as u16 + 1
    } else {
        res::POOL_MODULE_BASE + (row - res::KERNEL_POOL_COUNT) as u16
    }
}

/// The pool's name as a capacity envelope (`capacity:`) spells it.
pub fn pool_name(pool: u16) -> &'static str {
    crate::abi::registry::pool::name(pool).unwrap_or("unknown")
}

/// Ask the module serving `pool` for its in-use figure and keep the answer
/// for [`sample_cur`]; a pool no module answers for falls back to its kernel
/// owner. Called from [`emit_all`] alone: it runs the provider's dispatch,
/// which a [`deny`] reached from inside that provider must not re-enter.
fn pull_module_sample(pool: u16) {
    let Some(i) = idx(pool) else { return };
    if res::module_provided_pool_contract(pool).is_none() {
        return;
    }
    match crate::kernel::module::provider::sample_module_pool(pool) {
        Some(n) => {
            MODULE_SAMPLE[i].store(n, Ordering::Relaxed);
            HAS_MODULE_SAMPLE[i].store(true, Ordering::Relaxed);
        }
        None => HAS_MODULE_SAMPLE[i].store(false, Ordering::Relaxed),
    }
}

/// Sample `cur` in the pool's own units from the owning subsystem: the
/// module serving it when one answered the last pull, else the kernel.
fn sample_cur(pool: u16) -> u64 {
    if let Some(i) = idx(pool) {
        if HAS_MODULE_SAMPLE[i].load(Ordering::Relaxed) {
            return MODULE_SAMPLE[i].load(Ordering::Relaxed);
        }
    }
    match pool {
        // On a pool laid over two zones both state arenas, the channel
        // buffers they hold counted as the buffer arena's.
        res::POOL_STATE_ARENA => arena::state_usage().0 as u64,
        res::POOL_BUFFER_ARENA => (arena::BUFFER.usage().0 + arena::state_ring_bytes()) as u64,
        res::POOL_CODE_REGION => arena::CODE.usage().0 as u64,
        // Module params are borrowed from the config blob in place, so the
        // pool reports the params the graph carries against the blob's
        // mapped length; nothing is allocated from it.
        res::POOL_CONFIG_ARENA => crate::kernel::boot::config::config_params_usage().0 as u64,
        res::POOL_CHANNELS => crate::kernel::ipc::channel::in_use_count() as u64,
        res::POOL_EVENTS => crate::kernel::ipc::event::in_use_count() as u64,
        res::POOL_TIMERS => crate::kernel::ipc::timer::timer_in_use_count() as u64,
        res::POOL_OWNERS => {
            crate::kernel::exec::scheduler::ownership::owners().active_workload_count() as u64
        }
        res::POOL_MODULE_SLOTS => crate::kernel::exec::scheduler::active_module_count() as u64,
        res::POOL_ELASTIC_REGION => arena::state_granted().0 as u64,
        res::POOL_ELASTIC_GRANTS => arena::state_granted().1 as u64,
        res::POOL_HANDLES => crate::kernel::module::provider::routed_handles_in_use() as u64,
        res::POOL_LENDS => crate::kernel::ipc::lend::in_use() as u64,
        res::POOL_ISOLATED_SLOTS => {
            crate::kernel::sys::hal::isolation_slots().map_or(0, |(used, _)| used as u64)
        }
        res::POOL_STATE_FREE_LIST => arena::state_free_lists().0 as u64,
        res::POOL_BUFFER_FREE_LIST => arena::BUFFER.free_list_usage().0 as u64,
        _ => 0,
    }
}

/// The pool's capacity where it is not a plan: the config blob's mapped
/// length for the config arena, which is observed and never allocated from,
/// and the state arena the zone's split placed — what the zone holds beside
/// the tables and the other arenas, not the planning figure.
fn observed_cap(pool: u16) -> Option<u64> {
    match pool {
        res::POOL_CONFIG_ARENA => Some(crate::kernel::boot::config::config_params_usage().1 as u64),
        // Before a split has placed it, the arena is its plan's ceiling.
        res::POOL_STATE_ARENA => Some(arena::state_usage().1 as u64).filter(|&n| n > 0),
        _ => None,
    }
}

fn update_peak(i: usize, cur: u64) -> u64 {
    let peak = PEAKS[i].load(Ordering::Relaxed).max(cur);
    PEAKS[i].store(peak, Ordering::Relaxed);
    peak
}

/// Install one envelope entry: the deployment's live-add reserve for `pool`
/// (its size, for a pool the config cannot derive), `n` as the entry encodes
/// it (`resource::decode_entry`: exact bytes for an arena below 2 GiB). Not
/// clamped: a reserve the platform cannot hold is refused when the plan is
/// made. Called from the boot-config parse, for each ENVL entry.
pub fn set_reserve(pool: u16, n: u32) {
    let Some(i) = idx(pool) else {
        crate::warn!("[ledger] envelope names unknown pool {pool}; ignored");
        return;
    };
    ENTRY[i].store(res::decode_entry(pool, n), Ordering::Relaxed);
    HAS_ENTRY[i].store(true, Ordering::Relaxed);
}

/// Install one declared-demand entry (DMND): what the graph's modules declare
/// they will ask of `pool`, added to its derived size (decoded as
/// [`set_reserve`] decodes).
pub fn set_declared(pool: u16, n: u32) {
    let Some(i) = idx(pool) else {
        crate::warn!("[ledger] declared demand names unknown pool {pool}; ignored");
        return;
    };
    DECLARED[i].store(res::decode_entry(pool, n), Ordering::Relaxed);
}

/// Clear every envelope entry and declared demand — a config without them must
/// not inherit the previous deployment's. Called by the boot-config parse
/// before it installs a blob's entries.
pub fn reset_envelope() {
    for i in 0..ROWS {
        ENTRY[i].store(0, Ordering::Relaxed);
        HAS_ENTRY[i].store(false, Ordering::Relaxed);
        DECLARED[i].store(0, Ordering::Relaxed);
    }
}

/// Record what the parsed config derives for `pool` (the plan's structural
/// part; declared demand is added on top).
pub fn set_derived(pool: u16, n: u32) {
    if let Some(i) = idx(pool) {
        DERIVED[i].store(u64::from(n), Ordering::Relaxed);
        PLANNED.store(true, Ordering::Relaxed);
    }
}

/// `(derived, reserve)` of `pool`'s plan: what the config derives and
/// declares, and the reserve on top of it (saturating at `u32::MAX`: a
/// table's figure; an arena's is [`plan_parts_wide`]).
pub fn plan_parts(pool: u16) -> (u32, u32) {
    let (d, r) = plan_parts_wide(pool);
    (sat(d), sat(r))
}

fn sat(n: u64) -> u32 {
    n.min(u64::from(u32::MAX)) as u32
}

/// [`plan_parts`] in the pool's own unit, unsaturated.
pub fn plan_parts_wide(pool: u16) -> (u64, u64) {
    plan_parts_in(&crate::kernel::config::PROFILE, pool)
}

/// [`plan_parts_wide`] against `profile`'s pool tables rather than the
/// compiled profile's: the same plan, over what the config derived and the
/// envelope carries, for a profile this kernel was not built with.
pub fn plan_parts_in(profile: &crate::kernel::config::CapacityProfile, pool: u16) -> (u64, u64) {
    // What every graph's structure fixes, planned or not: the node owner,
    // and the arenas' bookkeeping (`structural`).
    parts(profile, pool, structural(profile, pool))
}

/// `pool`'s plan with a derived part of at least `floor`. Out of line: the
/// structural floors read it for four pools.
#[inline(never)]
fn parts(profile: &crate::kernel::config::CapacityProfile, pool: u16, floor: u64) -> (u64, u64) {
    let Some(i) = idx(pool) else { return (0, 0) };
    let derived = DERIVED[i]
        .load(Ordering::Relaxed)
        .saturating_add(DECLARED[i].load(Ordering::Relaxed))
        .max(floor);
    let reserve = if HAS_ENTRY[i].load(Ordering::Relaxed) {
        // The deployment's own figure, never clamped: one past the pool's
        // domain is refused at boot naming the pool.
        ENTRY[i].load(Ordering::Relaxed)
    } else {
        match profile.static_pool(pool) {
            // A static table without an envelope entry keeps every slot it
            // has: the reserve is whatever the derived part leaves.
            Some(n) => (n as u64).saturating_sub(derived),
            // The profile's default is headroom, not an ask: it takes what
            // the pool's index range leaves beside the derived part, so a
            // graph that fits the domain boots on the defaults.
            None => {
                let default = profile.default_reserve(pool) as u64;
                match pool_domain(pool) {
                    Some(domain) => default.min(domain.saturating_sub(derived)),
                    None => default,
                }
            }
        }
    };
    (derived, reserve)
}

/// What `pool`'s ceiling is at least whatever the graph: the node owner's
/// slot, and the rows the arenas' bookkeeping needs for the ceilings beside
/// it. Elastic grants are whole quanta, so the elastic ceiling bounds how many
/// can be live at once. Disjoint free extents number at most one more than
/// the live allocations between them: in the state arena a module's state,
/// heap arena and heap segments, the live elastic grants and an isolated
/// module's EL0 stack; in the buffer arena one buffer per channel. A static
/// profile's lists are their fixed size, and a free past one is leaked until
/// the arena is reset.
///
/// Not recursive (the kernel's stack bound refuses an unbounded depth): each
/// pool it reads has no structural part of its own, but the grants, whose
/// floor is computed here in place.
fn structural(profile: &crate::kernel::config::CapacityProfile, pool: u16) -> u64 {
    let ceiling = |p: u16, floor: u64| {
        let (d, r) = parts(profile, p, floor);
        d.saturating_add(r)
    };
    let grants_floor = || {
        ceiling(res::POOL_ELASTIC_REGION, 0) / crate::kernel::config::ELASTIC_QUANTUM.max(1) as u64
    };
    let planned = profile.static_pool(pool).is_none();
    match pool {
        res::POOL_OWNERS => 1,
        // The live update image and one being streamed, beside the packs the
        // reserve holds.
        res::POOL_CODE_REGION if planned => {
            crate::kernel::module::code_region::UPDATE_IMAGES as u64
                * crate::kernel::module::code_region::IMAGE_BYTES as u64
        }
        res::POOL_ELASTIC_GRANTS => grants_floor(),
        res::POOL_STATE_FREE_LIST if planned => {
            let per_module = 2 + crate::kernel::config::HEAP_SEGMENTS as u64;
            ceiling(res::POOL_MODULE_SLOTS, 0)
                .saturating_mul(per_module)
                .saturating_add(ceiling(res::POOL_ELASTIC_GRANTS, grants_floor()))
                .saturating_add(ceiling(res::POOL_ISOLATED_SLOTS, 0))
                .saturating_add(1)
        }
        res::POOL_BUFFER_FREE_LIST if planned => ceiling(res::POOL_CHANNELS, 0).saturating_add(1),
        _ => 0,
    }
}

/// The index range `pool`'s table is held within: what an index into it may
/// be at all, whatever the plan. A ceiling past it is refused at boot naming
/// the pool (`size_kernel_tables`). `None` for a pool bound only by the
/// memory the platform gives it.
pub fn pool_domain(pool: u16) -> Option<u64> {
    let n = match pool {
        res::POOL_MODULE_SLOTS => crate::kernel::config::MAX_MODULES,
        res::POOL_CHANNELS => crate::kernel::exec::scheduler::MAX_CHANNELS,
        res::POOL_OWNERS => crate::kernel::workload::owner::MAX_OWNERS,
        // Event, timer and routed handles name their slot in the handle's
        // index field.
        res::POOL_EVENTS | res::POOL_TIMERS | res::POOL_HANDLES => {
            crate::abi::kernel_abi::handle::INDEX_LIMIT
        }
        #[cfg(feature = "process-host")]
        res::POOL_SANDBOXES => crate::kernel::config::MAX_SANDBOXES,
        _ => return None,
    };
    Some(n as u64)
}

/// The pool's ceiling: derived + reserve. What its table is sized to, and
/// what an allocation is admitted against. A table's slot count; saturates
/// at `u32::MAX` (an arena reads [`ceiling_bytes`]).
pub fn ceiling(pool: u16) -> u32 {
    sat(ceiling_bytes(pool))
}

/// The pool's ceiling in its own unit, unsaturated: an arena's bytes.
///
/// Out of line: the boot sizes every kernel table through it with a
/// constant pool, and inlined each copy reads four ledger words, which on a
/// part without 64-bit atomics is four critical sections.
#[inline(never)]
pub fn ceiling_bytes(pool: u16) -> u64 {
    let (derived, reserve) = plan_parts_wide(pool);
    derived.saturating_add(reserve)
}

/// Log a boot plan the platform cannot hold, naming the pool, and count it.
/// The caller fails the boot.
pub fn refuse(pool: u16, why: &str) {
    refuse_in(&crate::kernel::config::PROFILE, pool, why);
}

/// [`refuse`], stating the plan `profile` makes.
fn refuse_in(profile: &crate::kernel::config::CapacityProfile, pool: u16, why: &str) {
    let (derived, reserve) = plan_parts_in(profile, pool);
    crate::error!(
        "[capacity] pool '{}' refused at boot: ceiling {} (derived {derived} + reserve {reserve}) — \
         {why}",
        pool_name(pool),
        derived.saturating_add(reserve),
    );
    // Said above, in full: a boot refusal is no run.
    let _ = deny(pool, "refused at boot");
}

/// A kernel table could not be sized to what the boot config asks; the
/// refusal has already been logged, naming the pool ([`refuse`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refused;

/// Refuse `pool` because its table could not take its plan: [`refuse`] with
/// the reason `e` gives.
pub fn refuse_table(pool: u16, e: crate::kernel::mem::table::TableError) -> Refused {
    use crate::kernel::mem::table::TableError;
    refuse(
        pool,
        match e {
            TableError::Ceiling => "past this profile's table or the format's bound",
            TableError::NoMemory => {
                "the platform refused the memory (the host, or a full carve zone)"
            }
        },
    );
    Refused
}

/// Check that a static profile's table holds `pool`'s plan: what the config
/// derives and declares, plus the envelope entry when there is one (without
/// one the reserve is whatever the table leaves). `Err` has logged the
/// refusal ([`refuse`]). A profile that sizes the pool at boot has nothing to
/// check here.
pub fn check_static(pool: u16) -> Result<(), Refused> {
    check_static_in(&crate::kernel::config::PROFILE, pool)
}

/// [`check_static`] against `profile`'s tables: the check a kernel compiled
/// with that profile makes at boot, over the same plan.
pub fn check_static_in(
    profile: &crate::kernel::config::CapacityProfile,
    pool: u16,
) -> Result<(), Refused> {
    match profile.static_pool(pool) {
        Some(n) => {
            let (derived, reserve) = plan_parts_in(profile, pool);
            if derived.saturating_add(reserve) > n as u64 {
                refuse_in(profile, pool, "past this profile's static table");
                Err(Refused)
            } else {
                Ok(())
            }
        }
        None => Ok(()),
    }
}

/// Would usage `next_use` (in the pool's own units, AFTER the candidate
/// allocation) still be within the pool's ceiling? A table sized to its
/// ceiling enforces it itself; this is the check for allocation sites whose
/// storage is larger (a static table, an arena).
pub fn enforced_allows(pool: u16, next_use: impl Into<u64>) -> bool {
    if idx(pool).is_none() {
        return true;
    }
    next_use.into() <= ceiling_bytes(pool)
}

/// The deployment's envelope capacity for `pool` — `Some` only when the boot
/// config carried an envelope entry for it, so a refusal can say the
/// packaging, not the platform, is what bound.
pub fn enforced(pool: u16) -> Option<u64> {
    let i = idx(pool)?;
    if HAS_ENTRY[i].load(Ordering::Relaxed) {
        Some(ceiling_bytes(pool))
    } else {
        None
    }
}

/// Whether a boot plan has been made (a config parsed and derived).
pub fn planned() -> bool {
    PLANNED.load(Ordering::Relaxed)
}

/// Count a capacity refusal against `pool` for `cause` and push one
/// immediate `POOL` record. `true` when the refusal is the first of a run
/// for that pool and cause: the caller says it, in whatever detail it has
/// ([`deny_said`] says it plainly). A refusal inside a run is counted, and
/// the run's count is said as one `N more` line at most every
/// [`REFUSAL_SUMMARY_MS`] (and on the heartbeat, [`flush_refusals`]), so a
/// pool refusing every step says so a line at a time, not a line a step. The
/// refusing site returns `answer::NO_SPACE` (or its own refusal) to its
/// caller.
pub fn deny(pool: u16, cause: &'static str) -> bool {
    let Some(i) = idx(pool) else { return false };
    DENIALS[i].fetch_add(1, Ordering::Relaxed);
    if crate::kernel::sys::telemetry_ring::is_enabled() {
        emit_one(pool, crate::kernel::sys::hal::now_micros());
    }
    refusal_run(pool, cause)
}

/// [`deny`], saying the first refusal of a run as
/// `[ledger] pool '<pool>' refused: <cause>`.
pub fn deny_said(pool: u16, cause: &'static str) {
    if deny(pool, cause) {
        crate::warn!("[ledger] pool '{}' refused: {cause}", pool_name(pool));
    }
}

/// The longest a run of refusals goes unsaid: its `N more` line comes at
/// most this long after the line before it. A pool and cause that have not
/// refused for as long start a new run, said in full.
pub const REFUSAL_SUMMARY_MS: u32 = 10_000;

/// The pools and causes refusal runs are kept for; one past them is said
/// in full every time.
const REFUSAL_RUNS: usize = 16;

/// One pool and cause's run: its key (`pool << 16 | cause hash`, 0 free), the
/// cause, when its last line was said, and the refusals since.
struct RefusalRun {
    key: AtomicU32,
    cause_ptr: crate::atomic::AtomicUsize,
    cause_len: crate::atomic::AtomicUsize,
    said_ms: AtomicU32,
    unsaid: AtomicU32,
}

static RUNS: [RefusalRun; REFUSAL_RUNS] = [const {
    RefusalRun {
        key: AtomicU32::new(0),
        cause_ptr: crate::atomic::AtomicUsize::new(0),
        cause_len: crate::atomic::AtomicUsize::new(0),
        said_ms: AtomicU32::new(0),
        unsaid: AtomicU32::new(0),
    }
}; REFUSAL_RUNS];

fn refusal_now_ms() -> u32 {
    if crate::kernel::sys::hal::is_initialised() {
        crate::kernel::sys::hal::now_millis() as u32
    } else {
        0
    }
}

/// `pool`'s run for `cause`: claimed on its first refusal.
fn run_of(pool: u16, cause: &'static str) -> Option<&'static RefusalRun> {
    // FNV-1a of the cause, folded to 16 bits and never 0.
    let mut h: u32 = 0x811c_9dc5;
    for &b in cause.as_bytes() {
        h = (h ^ u32::from(b)).wrapping_mul(0x0100_0193);
    }
    let key = (u32::from(pool) << 16) | ((h ^ (h >> 16)) & 0xFFFF).max(1);
    if let Some(r) = RUNS.iter().find(|r| r.key.load(Ordering::Acquire) == key) {
        return Some(r);
    }
    for r in RUNS.iter() {
        if r.key
            .compare_exchange(0, key, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            r.cause_ptr
                .store(cause.as_ptr() as usize, Ordering::Relaxed);
            r.cause_len.store(cause.len(), Ordering::Release);
            r.said_ms.store(refusal_now_ms(), Ordering::Relaxed);
            r.unsaid.store(0, Ordering::Relaxed);
            return None;
        }
        if r.key.load(Ordering::Acquire) == key {
            return Some(r);
        }
    }
    None
}

/// Whether this refusal starts a run, said in full; otherwise it is counted,
/// and the run's `N more` line said when it is due.
fn refusal_run(pool: u16, cause: &'static str) -> bool {
    let Some(r) = run_of(pool, cause) else {
        // A new run, or no room to keep one: said in full.
        return true;
    };
    let now = refusal_now_ms();
    let since = now.wrapping_sub(r.said_ms.load(Ordering::Relaxed));
    if r.unsaid.load(Ordering::Relaxed) == 0 && since >= REFUSAL_SUMMARY_MS {
        r.said_ms.store(now, Ordering::Relaxed);
        return true;
    }
    r.unsaid.fetch_add(1, Ordering::Relaxed);
    if since >= REFUSAL_SUMMARY_MS {
        say_run(r, now);
    }
    false
}

/// Say `r`'s refusals since its last line, if any.
fn say_run(r: &RefusalRun, now: u32) {
    let n = r.unsaid.swap(0, Ordering::Relaxed);
    if n == 0 {
        return;
    }
    let since = now.wrapping_sub(r.said_ms.swap(now, Ordering::Relaxed));
    let pool = (r.key.load(Ordering::Acquire) >> 16) as u16;
    let len = r.cause_len.load(Ordering::Acquire);
    let ptr = r.cause_ptr.load(Ordering::Relaxed) as *const u8;
    let cause = if ptr.is_null() {
        ""
    } else {
        // SAFETY: `ptr`, `len` were stored from a `&'static str` when the
        // run was claimed, `len` released after `ptr`.
        unsafe { core::str::from_utf8_unchecked(core::slice::from_raw_parts(ptr, len)) }
    };
    crate::warn!(
        "[ledger] pool '{}' refused {n} more in {since} ms: {cause}",
        pool_name(pool)
    );
}

/// Say every run's refusals not yet said once its line is due: the
/// heartbeat's, so a run that stops refusing still has its count said.
pub fn flush_refusals() {
    let now = refusal_now_ms();
    for r in RUNS.iter() {
        if r.key.load(Ordering::Acquire) != 0
            && r.unsaid.load(Ordering::Relaxed) != 0
            && now.wrapping_sub(r.said_ms.load(Ordering::Relaxed)) >= REFUSAL_SUMMARY_MS
        {
            say_run(r, now);
        }
    }
}

/// The capacity a pool reports: its plan's ceiling, or what it observes.
fn report_cap(pool: u16) -> u64 {
    observed_cap(pool).unwrap_or_else(|| ceiling_bytes(pool))
}

/// `(cap, cur, peak, denials)` for one pool — observe/test surface, a
/// table's figures (saturating at `u32::MAX`; [`stats_wide`] for an arena).
/// `cap` is the pool's ceiling (derived + reserve).
pub fn stats(pool: u16) -> (u32, u32, u32, u32) {
    let (cap, cur, peak, denials) = stats_wide(pool);
    (sat(cap), sat(cur), sat(peak), denials)
}

/// [`stats`] in the pool's own unit, unsaturated.
pub fn stats_wide(pool: u16) -> (u64, u64, u64, u32) {
    let Some(i) = idx(pool) else {
        return (0, 0, 0, 0);
    };
    let cur = sample_cur(pool);
    let peak = update_peak(i, cur);
    (
        report_cap(pool),
        cur,
        peak,
        DENIALS[i].load(Ordering::Relaxed),
    )
}

fn emit_one(pool: u16, t_micros: u64) {
    let Some(i) = idx(pool) else { return };
    let cur = sample_cur(pool);
    let cap = report_cap(pool);
    let peak = update_peak(i, cur);
    let denials = DENIALS[i].load(Ordering::Relaxed);
    // A pool the profile sizes to nothing, never used and never asked for,
    // is a resource this node does not have (isolation slots on a node with
    // no protection backend): there is nothing to publish.
    if cap == 0 && cur == 0 && peak == 0 && denials == 0 {
        return;
    }
    let mut rec = [0u8; tlm::PSTATUS_POOL_SIZE];
    let status = tlm::PoolStatus {
        pool,
        class: res::kernel_pool_class(pool),
        cap,
        cur,
        peak,
        denials,
    };
    if let Some(n) = tlm::write_pstatus_pool(&mut rec, tlm::MODULE_KERNEL, t_micros, &status) {
        crate::kernel::sys::telemetry_ring::emit(tlm::MODULE_KERNEL, &rec[..n]);
    }
}

/// Publish one `POOL` record per pool the node has — called from the
/// scheduler's PSTATUS round; the caller has already checked ring
/// subscription.
pub fn emit_all(t_micros: u64) {
    for row in 0..ROWS {
        let pool = pool_at(row);
        pull_module_sample(pool);
        emit_one(pool, t_micros);
    }
}

/// A module provider's refusal of `pool` (`resource::LEDGER_DENY`), counted
/// as the ledger's own [`deny`] when `module_idx` is the module serving the
/// pool. `INVALID` for a pool no module provides, `DENIED` for any other
/// caller: only the pool's server may charge refusals to it.
pub fn module_deny(pool: u16, module_idx: usize) -> i32 {
    use crate::kernel::sys::answer;
    if idx(pool).is_none() || res::module_provided_pool_contract(pool).is_none() {
        return answer::INVALID;
    }
    if !crate::kernel::module::provider::is_pool_provider(pool, module_idx) {
        return answer::DENIED;
    }
    deny_said(pool, "refused by the module serving it");
    0
}

// ── Boot plan ──────────────────────────────────────────────────────────────

/// Ports of the composed graph that carry two or more edges in the same
/// direction: the ports a multi-inbound or multi-outbound module keeps
/// unfanned (every other fan is a module of the graph already). An upper
/// bound, mirrored by the composer's capacity check.
fn fan_count(config: &crate::kernel::boot::config::Config) -> usize {
    let n = config.edge_count as usize;
    // Keys: direction (bit 31) | module id (bits 5..16) | port key (bits 0..4:
    // the output port index, or the input port type and index).
    let mut keys = crate::scratch![0u32; 2 * crate::kernel::boot::config::MAX_GRAPH_EDGES, 2 * n];
    if keys.len() < 2 * n {
        // No scratch for the scan (logged where it was refused): every fan
        // takes at least two edges, so half the edges' endpoints bound them.
        return n;
    }
    let mut k = 0;
    // A lane end is no module port: only an edge's module ends are keyed.
    for edge in config.graph_edges.iter().take(n).flatten() {
        let to_key = (u32::from(edge.to_port) << 4) | u32::from(edge.to_port_index);
        if edge.lane.is_none_or(|l| l.to) {
            keys[k] = (u32::from(edge.from_id) << 5) | u32::from(edge.from_port_index);
            k += 1;
        }
        if edge.lane.is_none_or(|l| !l.to) {
            keys[k] = (1 << 31) | (u32::from(edge.to_id) << 5) | to_key;
            k += 1;
        }
    }
    let keys = &mut keys[..k];
    heap_sort(keys);
    let mut fans = 0;
    let mut i = 0;
    while i < keys.len() {
        let mut j = i + 1;
        while j < keys.len() && keys[j] == keys[i] {
            j += 1;
        }
        if j - i >= 2 {
            fans += 1;
        }
        i = j;
    }
    fans
}

/// Sort `keys` ascending in place, in a bounded stack: a heapsort, where the
/// library's sorts recurse to a depth the kernel's stack bound cannot see.
pub fn heap_sort(keys: &mut [u32]) {
    /// Restore the max-heap below `root` within `keys[..end]`.
    fn sift_down(keys: &mut [u32], mut root: usize, end: usize) {
        loop {
            let mut child = 2 * root + 1;
            if child >= end {
                return;
            }
            if child + 1 < end && keys[child + 1] > keys[child] {
                child += 1;
            }
            if keys[root] >= keys[child] {
                return;
            }
            keys.swap(root, child);
            root = child;
        }
    }
    let n = keys.len();
    for root in (0..n / 2).rev() {
        sift_down(keys, root, n);
    }
    for end in (1..n).rev() {
        keys.swap(0, end);
        sift_down(keys, 0, end);
    }
}

/// `(workloads, modules, edges)` the config's resident workloads will admit
/// at boot: each workload is an owner, its modules take module slots and its
/// edges channels.
fn resident_demand(config: &crate::kernel::boot::config::Config) -> (usize, usize, usize) {
    let Some(workloads) = config.workloads() else {
        return (0, 0, 0);
    };
    let (mut modules, mut edges) = (0, 0);
    for w in workloads.iter() {
        // The composed graph's header carries module_count at byte 6 and
        // edge_count at 8, each a u16 LE.
        if let Some(h) = w.blob.get(..10) {
            modules += usize::from(u16::from_le_bytes([h[6], h[7]]));
            edges += usize::from(u16::from_le_bytes([h[8], h[9]]));
        }
    }
    (usize::from(workloads.count()), modules, edges)
}

/// The cross-core edges of the config last planned ([`plan`]).
#[cfg(feature = "smp")]
static CROSSINGS: crate::atomic::AtomicU32 = crate::atomic::AtomicU32::new(0);

/// How many edges of the config last planned cross cores: one bridge ring
/// each.
#[cfg(feature = "smp")]
pub fn crossings() -> usize {
    CROSSINGS.load(crate::atomic::Ordering::Relaxed) as usize
}

/// Edges of the node graph that cross cores: their modules sit in domains
/// the target runs on different cores, or the edge is marked cross-core. A
/// kernel with domains on their own cores bridges each with a consumer-side
/// channel of its own beside the producer's (`domains::cross::bridge_edges`).
/// A tee or merge takes the domain of the module it fans on, so fanning adds
/// no crossing; a lane is never split.
#[cfg(feature = "smp")]
fn cross_domain_edges(config: &crate::kernel::boot::config::Config) -> usize {
    use crate::kernel::boot::config::EdgeClass;
    let domain = |id: crate::kernel::exec::scheduler::ModuleId| {
        config.modules[id as usize].map(|m| m.domain_id)
    };
    config
        .graph_edges
        .iter()
        .take(config.edge_count as usize)
        .flatten()
        .filter(|e| e.lane.is_none())
        .filter(|e| {
            e.edge_class == EdgeClass::CrossCore
                || match (domain(e.from_id), domain(e.to_id)) {
                    (Some(from), Some(to)) => crate::kernel::exec::domains::crosses_cores(
                        usize::from(from),
                        usize::from(to),
                    ),
                    (from, to) => from != to,
                }
        })
        .count()
}

/// Derive every pool's structural size from `config`. A fan doubles as a
/// module and an edge; a resident workload's edges may each fan; on a
/// multi-domain (`smp`) kernel a cross-domain edge takes a second channel, its
/// consumer side.
pub fn plan(config: &crate::kernel::boot::config::Config) {
    let modules = config.modules.iter().flatten().count();
    let edges = config.edge_count as usize;
    let fans = fan_count(config);
    let (workloads, wl_modules, wl_edges) = resident_demand(config);
    let module_slots = modules + fans + wl_modules + wl_edges;
    #[cfg(feature = "smp")]
    let crossings = cross_domain_edges(config);
    #[cfg(feature = "smp")]
    CROSSINGS.store(crossings as u32, crate::atomic::Ordering::Relaxed);
    #[cfg(feature = "smp")]
    let channels = edges + fans + 2 * wl_edges + crossings;
    #[cfg(not(feature = "smp"))]
    let channels = edges + fans + 2 * wl_edges;
    set_derived(res::POOL_MODULE_SLOTS, module_slots as u32);
    set_derived(res::POOL_CHANNELS, channels as u32);
    set_derived(res::POOL_OWNERS, 1 + workloads as u32);
}
