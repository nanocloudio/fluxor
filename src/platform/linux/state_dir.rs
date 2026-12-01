//! The runtime's state directory, `--state-dir`: this instance's own,
//! held exclusively for the runtime's life by a lock in it
//! (`instance.lock`), so two runtimes never share one. The OS drops the lock
//! with the process.
//!
//! The instance's name on its host and the host registry runtimes share
//! (tags, claims, tunables, dead-tag collection) are the network provider's
//! (`fluxor-provider-net`); the runtime tells it the same directory
//! (`host_lane::provider_told`).

use std::fs::{File, OpenOptions};
use std::os::unix::io::AsRawFd;
use std::path::PathBuf;
use std::sync::Mutex;

/// The held lock, for the process's life.
static LOCK: Mutex<Option<File>> = Mutex::new(None);

/// `--state-dir`, when given.
fn state_dir() -> Option<PathBuf> {
    super::flags::get()
        .state_dir
        .clone()
        .filter(|d| !d.as_os_str().is_empty())
}

/// Runtime start: make `--state-dir` when it is given and lock it. `Err`
/// is fatal: the directory cannot be made, or another runtime holds it.
pub fn lock_state_dir() -> Result<(), String> {
    let Some(dir) = state_dir() else {
        return Ok(());
    };
    std::fs::create_dir_all(&dir).map_err(|e| format!("--state-dir {}: {e}", dir.display()))?;
    let f = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("instance.lock"))
        .map_err(|e| format!("--state-dir {}: {e}", dir.display()))?;
    loop {
        // SAFETY: flock on a descriptor `f` owns for the call.
        let rc = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            break;
        }
        if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(format!(
            "--state-dir {} is in use by another runtime",
            dir.display()
        ));
    }
    *LOCK.lock().unwrap_or_else(|e| e.into_inner()) = Some(f);
    Ok(())
}
