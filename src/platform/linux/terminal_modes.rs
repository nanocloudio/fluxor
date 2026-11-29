//! The runtime's terminal modes, kept for the run.
//!
//! The terminal provider (`fluxor-provider-terminal`) shares the runtime's
//! standard input and may put its terminal in character-at-a-time mode. The
//! runtime outlives it on every path (a provider killed after its stop
//! grace, or by its parent's death, puts nothing back), so the runtime
//! records the modes it started with and puts them back as it ends: on a
//! plain exit, a drained stop, a second interrupt and a refused graph.

use std::sync::OnceLock;

/// Standard input's terminal modes at boot; unset when it is no terminal.
static AT_BOOT: OnceLock<libc::termios> = OnceLock::new();

/// Record standard input's terminal modes, when it is a terminal. Called
/// once at boot, before any provider starts.
pub fn record() {
    // SAFETY: termios calls on descriptor 0 with a local filled by
    // tcgetattr before use.
    unsafe {
        if libc::isatty(libc::STDIN_FILENO) != 1 {
            return;
        }
        let mut t: libc::termios = core::mem::zeroed();
        if libc::tcgetattr(libc::STDIN_FILENO, &mut t) == 0 {
            let _ = AT_BOOT.set(t);
        }
    }
}

fn same(a: &libc::termios, b: &libc::termios) -> bool {
    a.c_iflag == b.c_iflag
        && a.c_oflag == b.c_oflag
        && a.c_cflag == b.c_cflag
        && a.c_lflag == b.c_lflag
        && a.c_cc == b.c_cc
}

/// Put the recorded modes back if they were changed, while this process's
/// group still has the terminal: once the shell has it back, its modes are
/// the shell's. Async-signal-safe: an atomic read and three system calls.
pub fn restore() {
    let Some(t) = AT_BOOT.get() else {
        return;
    };
    // SAFETY: termios and process-group calls on descriptor 0; `now` is a
    // local filled by tcgetattr before it is read.
    unsafe {
        if libc::tcgetpgrp(libc::STDIN_FILENO) != libc::getpgrp() {
            return;
        }
        let mut now: libc::termios = core::mem::zeroed();
        if libc::tcgetattr(libc::STDIN_FILENO, &mut now) == 0 && !same(&now, t) {
            libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, t);
        }
    }
}
