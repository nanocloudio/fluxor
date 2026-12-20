//! Chip abstraction layer — WASM target.
//!
//! No real silicon; the kernel runs as a wasm32 module instantiated
//! by a host (browser, wasmtime, edge runtime). Kernel capacity is
//! stated per kernel profile in `kernel::config` (`profile_static`).
//!
//! See `docs/architecture/wasm_platform.md` for the platform model
//! and the per-host docs (`wasm_browser_host.md`,
//! `wasm_wasmtime_host.md`) for the surrounding shim layout.

/// Size the kernel's tables from the boot plan (`size`): this platform keeps
/// no tables of its own and plans no memory around them.
///
/// # Safety
/// Graph preparation: no module runs and nothing holds a reference into
/// any of the tables.
pub unsafe fn plan_tables(
    size: impl FnOnce() -> Result<(), crate::kernel::sys::resource_ledger::Refused>,
) -> Result<(), crate::kernel::sys::resource_ledger::Refused> {
    size()?;
    // The arenas take their place in the zone at the plan's ceilings, or a
    // plan past the ones the boot placed is refused naming the pool.
    crate::kernel::mem::zone::finish_plan()?;
    Ok(())
}

// The target's generated facts (`[smp]`, the `[kernel]` arena ceilings, the
// runtime bit, `[power]`, `[clock]`), which the kernel reads through
// `kernel::config::facts`.
pub use crate::kernel::config::facts::*;
