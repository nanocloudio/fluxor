//! Chip abstraction layer — Linux hosted target.
//!
//! Kernel capacity (arenas, module slots, heap segments, the log ring) is
//! stated per kernel platform in `kernel::config`, not here.

/// Size the kernel's tables from the boot plan (`size`), then derive the
/// sandbox pool: a host-process workload is a workload with an owner of its
/// own, so the owner table's workload slots are the sandbox pool's derived
/// part, and the kernel admits that many owners for the workload provider's
/// sandboxes (`workload::admission`); the reserve takes what the sandbox
/// index range leaves.
///
/// # Safety
/// Graph preparation: no module runs and nothing holds a reference into
/// any of the tables.
pub unsafe fn plan_tables(
    size: impl FnOnce() -> Result<(), crate::kernel::sys::resource_ledger::Refused>,
) -> Result<(), crate::kernel::sys::resource_ledger::Refused> {
    use crate::abi::contracts::resource as res;
    use crate::kernel::sys::resource_ledger as ledger;
    size()?;
    let owners = ledger::ceiling(res::POOL_OWNERS);
    ledger::set_derived(res::POOL_SANDBOXES, owners.saturating_sub(1));
    // The sandboxes the kernel admits owners for (`workload::admission`)
    // are held to the pool's ceiling; the workload provider seats them, so
    // the runtime sizes no table of its own for them.
    // The arenas take their place in the zone at the plan's ceilings, or a
    // plan past the ones the boot placed is refused naming the pool.
    crate::kernel::mem::zone::finish_plan()?;
    Ok(())
}

// The target's generated facts (`[smp]`, the `[kernel]` arena ceilings, the
// runtime bit, `[power]`, `[clock]`), which the kernel reads through
// `kernel::config::facts`.
pub use crate::kernel::config::facts::*;
