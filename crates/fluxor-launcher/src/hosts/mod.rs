//! The launcher's host bindings: what it asks of the operating system that
//! the standard library does not answer. Each host's binding is a directory
//! here carrying its own condition as an inner `#![cfg(..)]`; `build.rs` sets
//! `cfg(fluxor_host_binding)` when the OS the launcher is built for has one,
//! and [`none`] answers where it has not.
//!
//! The surface: `anonymous_file()`, a fresh file with no name in any
//! directory, which the kernel may execute once its mode allows.

mod linux;
mod none;

#[cfg(fluxor_host_binding)]
pub use linux::*;
#[cfg(not(fluxor_host_binding))]
pub use none::*;
