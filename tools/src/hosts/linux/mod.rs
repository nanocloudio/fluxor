//! The Linux binding of the tools: the parent-death signal a spawned runtime
//! is tied with (`prctl(PR_SET_PDEATHSIG)`), the node fact writer's liveness
//! read from `/proc` (`abi::platform::linux::writer`), and `/proc/self/exe`.

#![cfg(target_os = "linux")]

pub mod root;

use std::path::PathBuf;
use std::process::Command;

/// Where a Playwright Chromium revision directory holds its browser.
pub const PLAYWRIGHT_CHROMIUM: Option<&str> = Some("chrome-linux/chrome");

/// The script that shows a GPU client's picture in a window, and what it opens
/// that window under Wayland with: the compositor, the program that stands in
/// for its user, and the one that reads its screen.
pub const WINDOW_TEST: Option<(&str, [&str; 3])> = Some((
    "tests/host/linux_gpu_window_e2e.sh",
    ["labwc", "wlrctl", "grim"],
));

/// Deliver `signal` to the child spawned from `cmd` the moment this process
/// dies (`PR_SET_PDEATHSIG`). Without it, a caller that kills (or
/// `timeout`s) the CLI orphans the runtime, which then runs its scheduler
/// loop forever holding its whole state arena.
pub fn tie_to_parent(cmd: &mut Command, signal: i32) -> std::io::Result<()> {
    use std::os::unix::process::CommandExt as _;
    // SAFETY: the pre_exec closure runs post-fork in the child, where only
    // async-signal-safe calls are permitted — prctl(PR_SET_PDEATHSIG) is one,
    // touches no memory shared with the parent, and only affects the child
    // being exec'd. The disposition survives the subsequent exec (the runtime
    // binary is neither setuid nor file-capability'd, which would clear it).
    unsafe {
        cmd.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, signal) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(())
}

/// Is the writer of a node fact file still running, and is it the process
/// that wrote it (`node_facts` writer head)? Compares the pid's start ticks
/// (`abi::platform::linux::writer`); where `/proc` is not mounted the file is
/// taken as written.
pub fn writer_alive(writer: u32, writer_start: u64) -> bool {
    if !std::path::Path::new(fluxor_abi::platform::linux::writer::STAT_DIR).exists() {
        return true;
    }
    process_start(writer) == Some(writer_start)
}

/// The start stamp of `pid` as a node fact writer records it
/// (`abi::platform::linux::writer`): `None` when the process is gone or a
/// zombie.
pub fn process_start(pid: u32) -> Option<u64> {
    use fluxor_abi::platform::linux::writer as w;
    let stat = std::fs::read_to_string(format!("{}{pid}{}", w::STAT_DIR, w::STAT_FILE)).ok()?;
    w::start_from_stat(&stat)
}

/// `/proc/self/exe`: execs this process's own image even after the file it
/// was started from is replaced.
pub fn own_exe() -> Option<PathBuf> {
    Some(PathBuf::from("/proc/self/exe"))
}
