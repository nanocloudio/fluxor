//! An exclusive `flock` on a file, held for a value's lifetime: what
//! serialises the processes that write one place (a store, a module output
//! directory). The kernel drops it when the holder exits, however it exits,
//! so a crashed holder never leaves a lock behind.

use std::io;
use std::os::fd::AsRawFd;
use std::path::Path;

/// Holds the lock on its file until dropped.
pub struct FileLock {
    file: std::fs::File,
}

impl FileLock {
    /// Wait for the lock on `path`, creating the file (not its directory)
    /// if it is not there. `waiting` is called once, before blocking, when
    /// another holder has it.
    pub fn exclusive(path: &Path, waiting: impl FnOnce()) -> io::Result<FileLock> {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(path)?;
        if try_flock(&file, libc::LOCK_EX | libc::LOCK_NB)? {
            return Ok(FileLock { file });
        }
        waiting();
        while !try_flock(&file, libc::LOCK_EX)? {}
        Ok(FileLock { file })
    }
}

/// One `flock` call: `Ok(true)` held, `Ok(false)` held elsewhere (with
/// `LOCK_NB`) or interrupted, so the caller asks again.
fn try_flock(file: &std::fs::File, op: libc::c_int) -> io::Result<bool> {
    // SAFETY: the fd is valid for the call; flock takes no pointers.
    if unsafe { libc::flock(file.as_raw_fd(), op) } == 0 {
        return Ok(true);
    }
    let e = io::Error::last_os_error();
    match e.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => Ok(false),
        _ => Err(e),
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        // SAFETY: the fd is valid for the call; flock takes no pointers.
        unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_second_holder_waits_for_the_first() {
        let dir = std::env::temp_dir().join(format!("fluxor-file-lock-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("x.lock");
        let first = FileLock::exclusive(&path, || panic!("nothing holds it yet")).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let p = path.clone();
        let second = std::thread::spawn(move || {
            let mut waited = false;
            let _held = FileLock::exclusive(&p, || waited = true).unwrap();
            tx.send(waited).unwrap();
        });
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(200))
                .is_err(),
            "the second holder must not get the lock while the first holds it"
        );
        drop(first);
        assert!(rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap());
        second.join().unwrap();
        std::fs::remove_dir_all(&dir).ok();
    }
}
