//! Execution domains on their cores: the loop a core runs for its domain, the
//! bridges between domains on different cores, and the quiesce that parks
//! every other core while the primary changes the graph.
//!
//! A target maps each domain to a core ([`core_map`]); the boot core runs
//! domain 0. The platform starts its cores and enters [`run`] on each
//! secondary; everything that decides what a pass does is here, so every
//! platform with more than one core steps a graph the same way. What differs
//! is the HAL's `Smp` table (how a core parks, which domains have a core,
//! the housekeeping a platform does after each pass) and its power table
//! (how a core sleeps and is rung, `kernel::power`).
//!
//! Boot, on the primary: `prepare_graph`, then
//! [`cross::bridge_edges`], then [`instantiate`] (or the platform's own
//! instantiation and [`record_module_counts`]), then [`coreless_domain`] (a
//! graph with a domain no core runs is refused), then [`release`] (the
//! secondaries enter their loops), then the primary's loop: [`run`] for
//! domain 0, or the platform's own loop over core 0's domains.

pub mod core_map;
/// Compiled beside [`quiesce`], whose core count it shares.
#[cfg(any(feature = "smp", feature = "process-host"))]
pub mod primary_call;
/// Compiled where another core runs a domain, and on a process host, whose
/// tests drive the protocol: a kernel that runs every domain on one loop
/// has no other core to park.
#[cfg(any(feature = "smp", feature = "process-host"))]
pub mod quiesce;

/// Compiled as [`quiesce`] is: a process host's tests drive a bridge's two
/// halves.
#[cfg(any(feature = "smp", feature = "process-host"))]
pub mod cross;

#[cfg(feature = "smp")]
pub use self::smp::*;

/// The core this build runs `domain` on.
pub const fn domain_core(domain: usize) -> usize {
    core_map::core_of(&crate::kernel::config::facts::DOMAIN_CORES, domain)
}

/// Whether an edge between domains `from` and `to` crosses cores in this
/// build.
pub const fn crosses_cores(from: usize, to: usize) -> bool {
    core_map::crosses_cores(&crate::kernel::config::facts::DOMAIN_CORES, from, to)
}

/// The domains `core`'s loop passes over in this build, a bit per domain.
pub const fn core_domains(core: usize) -> u8 {
    core_map::domains_of(&crate::kernel::config::facts::DOMAIN_CORES, core)
}

/// The loop, the instantiation and the quiesce entry points of a kernel that
/// runs domains on more than one core.
#[cfg(feature = "smp")]
mod smp;

/// Park every other core for a structural change: on a kernel that runs
/// every domain on core 0 there is none, and nothing is parked.
#[cfg(not(feature = "smp"))]
pub fn quiesce_peers() -> bool {
    false
}

/// Release the cores [`quiesce_peers`] parked: none on a one-core kernel.
#[cfg(not(feature = "smp"))]
pub fn release_quiesce() {}

/// Park every other core between steps: none on a one-core kernel.
#[cfg(not(feature = "smp"))]
pub fn quiesce_steps(_within_us: u32) -> Result<bool, NotParked> {
    Ok(false)
}

/// Release the cores [`quiesce_steps`] parked: none on a one-core kernel.
#[cfg(not(feature = "smp"))]
pub fn release_step_quiesce() {}

/// A core did not reach a park point before the wait for it gave up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotParked;

/// Whether domain `domain_id`'s time is counted: on a one-core kernel the
/// primary's one loop passes every domain, and its time is domain 0's.
#[cfg(not(feature = "smp"))]
pub fn is_active(domain_id: usize) -> bool {
    domain_id == 0
}

/// Counter ticks the primary's loop has spent in its passes since boot,
/// counted against domain 0 ([`add_busy`]).
#[cfg(not(feature = "smp"))]
static BUSY_TICKS: crate::atomic::AtomicU64 = crate::atomic::AtomicU64::new(0);

/// Counter ticks domain `domain_id`'s core has spent in its passes since
/// boot.
#[cfg(not(feature = "smp"))]
pub fn busy_ticks(domain_id: usize) -> u64 {
    if domain_id == 0 {
        BUSY_TICKS.load(crate::atomic::Ordering::Relaxed)
    } else {
        0
    }
}

/// A loop of the platform's own spent `ticks` of its counter in a pass of
/// domain `domain_id`.
#[cfg(not(feature = "smp"))]
pub fn add_busy(domain_id: usize, ticks: u64) {
    if domain_id == 0 {
        BUSY_TICKS.fetch_add(ticks, crate::atomic::Ordering::Relaxed);
    }
}
