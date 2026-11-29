//! Linux hosted: Fluxor as a Linux userspace process. The `fluxor-linux`
//! binary is `entry::main`; the providers, host backends and native modules
//! it registers are this module's children, library modules of the `fluxor`
//! crate. A display, an audio device and a GPU are host providers, processes
//! of their own behind `host_lane` (`hosts/linux/`), never code in this one.
//!
//! Host-only: they use `std`/`libc` and spawn real processes, so the whole tree
//! is gated on `host-linux`.

/// The command line, the boot sequence and the step loop.
mod entry;
pub use entry::main;
/// The HAL table: time, wake, entropy, code protection, provider bring-up.
mod hal;

/// The per-owner log rings teed to files for the node agent.
mod owner_log_tee;
/// Runtime parameter overrides, file-backed.
pub mod param_store;
/// Stop signals and the drain they start.
mod stop;
/// The runtime's terminal modes, put back as it ends.
mod terminal_modes;

/// The runtime's command line: its settings, held for the run.
pub mod flags;

/// The chip facts generated from the host TOML.
pub mod chip;
/// The wall clock the operating system keeps, and whether it is synchronised.
pub mod clock;
/// The privilege and system-call surface of a host-process workload:
/// capability sets, `no_new_privs`, the system-call filter, parent death.
pub mod confine;
pub mod descriptors;
pub mod host_backend;
/// A host provider process behind ports or contracts, through a host lane.
pub mod host_lane;
pub mod host_mount;
/// Where the kernel's owner facts land for the node agent.
pub mod owner_facts;
pub mod owner_log;
pub mod owner_release;
/// External processes for externally hosted graph nodes.
pub mod proc_executor;
/// What the kernel asks of its host as a process: its zone, freed memory
/// returned to zero, the host-process backend's index ranges.
pub mod process;
pub mod providers;
/// A provider's state behind a guard: one live reference at a time.
pub mod state_cell;
/// The runtime's own state directory, held exclusively.
pub mod state_dir;
pub mod workload;
