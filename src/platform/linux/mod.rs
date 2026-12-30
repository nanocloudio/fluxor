//! Linux hosted: Fluxor as a Linux userspace process. The `fluxor-linux`
//! binary is `entry::main`; the providers, host backends and native modules
//! it registers are this module's children, library modules of the `fluxor`
//! crate. A display, an audio device and a GPU are host providers, processes
//! of their own behind `host_lane` (`hosts/linux/`), never code in this one.
//!
//! Host-only: they use `std`/`libc` and spawn real processes, so the whole tree
//! is gated on `host-linux`, here rather than in the platform hub, which names
//! the module and nothing else of it.
#![cfg(feature = "host-linux")]

/// The node image's asset table, which `fs` opens `asset://<name>` by.
pub mod assets;
/// The files a run read, for a build step's depfile (`--depfile`).
mod depfile;
/// The command line, the boot sequence and the step loop.
mod entry;
mod spawner;
pub use entry::main;
/// The `fs` provider's flushes, made on threads of their own.
mod flush;
/// The HAL table: time, wake, entropy, code protection, provider bring-up.
mod hal;

/// The per-owner log rings teed to files for the node agent.
mod owner_log_tee;
/// Runtime parameter overrides, file-backed.
pub mod param_store;
/// The power table: the `wait` state, its window and the time the host
/// takes while the node waits.
pub mod power;
/// The runtime gives up its host privilege once its spawner is up.
mod service;
/// Stop signals and the drain they start.
mod stop;
/// The runtime's terminal modes, put back as it ends.
mod terminal_modes;
/// A module's trap: the signal seam a panicking module's step returns through.
pub mod trap;
/// The domain loop's wait between passes: one `ppoll` over its wake sources.
pub mod wait;

/// The runtime's command line: its settings, held for the run.
pub mod flags;

/// The chip facts generated from the host TOML.
pub mod chip;
/// The wall clock the operating system keeps, and whether it is synchronised.
pub mod clock;
pub use fluxor_host_lane::confine;
pub mod descriptors;
/// A host provider process behind ports or contracts, through a host lane.
pub mod host_lane;
/// The commands the node runs itself, confined.
pub mod node_command;
/// Where the kernel's owner facts land for the node agent.
pub mod owner_facts;
pub mod owner_log;
pub mod owner_release;
/// What the kernel asks of its host as a process: its zone, freed memory
/// returned to zero, the host-process backend's index ranges.
pub mod process;
pub mod providers;
/// A provider's state behind a guard: one live reference at a time.
pub mod state_cell;
/// The runtime's own state directory, held exclusively.
pub mod state_dir;
/// The node's own file system stops at the volumes: those files are the
/// volume provider's.
pub mod volume_paths;
pub mod workload;
