//! The tools' host bindings: what the CLI asks of the operating system it
//! runs on that the standard library does not answer. Each host's binding
//! is a directory here, carrying its own condition as an inner `#![cfg(..)]`;
//! `tools/build.rs` sets `cfg(fluxor_host_binding)` when the OS the tools are
//! built for has one, and [`none`] answers where it has not.
//!
//! The binding's surface, the same in every host:
//!
//! * `tie_to_parent(cmd, signal)`: the child spawned from `cmd` receives
//!   `signal` when this process dies, or the spawn is refused;
//! * `writer_alive(pid, start)`: whether the writer of a node fact file is
//!   still the process that wrote it, and `process_start(pid)`, the start
//!   stamp such a writer records;
//! * `own_exe()`: a path that execs this process's own image, where the host
//!   has one beyond `std::env::current_exe`;
//! * `PLAYWRIGHT_CHROMIUM`: where a Playwright Chromium revision directory
//!   holds its browser on this host, if Playwright ships one for it;
//! * `WINDOW_TEST`: the script that shows a GPU client's picture in a window
//!   of this host's, and the programs it opens the window with, if there is one;
//! * `root`: where the host keeps its sealing root key: `open()` it,
//!   `make(given)` one, say why it is `absent()`, whether it `is_accounts_own()`
//!   and its `recovery_file()`, `recover(code)` it and `renew_code()`.

mod linux;
mod none;

#[cfg(fluxor_host_binding)]
pub use linux::*;
#[cfg(not(fluxor_host_binding))]
pub use none::*;
