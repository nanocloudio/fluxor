//! The files a run read (`--depfile`): every file the `fs` provider opens
//! for reading is appended to the depfile as its absolute path and a NUL,
//! as it is opened. A build step's runner keys the asset cache on what the
//! step read, not only on what it was told to read.

use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::sync::{Mutex, OnceLock};

static FILE: OnceLock<Option<Mutex<std::fs::File>>> = OnceLock::new();

/// Record that the file at `path` (NUL-free, as `fs` was given it or as the
/// asset table names it) was opened for reading. A relative path is
/// recorded against the runtime's working directory. Nothing without
/// `--depfile`; a write that fails is dropped, the run going on.
pub fn record(path: &[u8]) {
    let file = FILE.get_or_init(|| {
        let at = super::flags::get().depfile.as_ref()?;
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(at)
            .ok()
            .map(Mutex::new)
    });
    let Some(file) = file else { return };
    let mut line = Vec::with_capacity(path.len() + 1);
    if path.first() != Some(&b'/') {
        if let Ok(cwd) = std::env::current_dir() {
            line.extend_from_slice(cwd.as_os_str().as_bytes());
            line.push(b'/');
        }
    }
    line.extend_from_slice(path);
    line.push(0);
    if let Ok(mut f) = file.lock() {
        let _ = f.write_all(&line);
    }
}
