//! The Linux binding: an anonymous file is a `memfd`.

#![cfg(target_os = "linux")]

use std::fs::File;
use std::os::fd::FromRawFd;

/// A fresh `memfd`, owned by the returned `File`.
#[expect(
    unsafe_code,
    reason = "an anonymous memory file is made by `memfd_create`, which no std call wraps"
)]
pub fn anonymous_file() -> std::io::Result<File> {
    // SAFETY: `memfd_create` receives a static NUL-terminated name and returns
    // either a new owned descriptor or -1. `File` assumes ownership exactly
    // once on the successful path.
    let fd = unsafe { libc::memfd_create(c"fluxor-runtime".as_ptr(), 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` is a fresh descriptor returned by `memfd_create` above.
    Ok(unsafe { File::from_raw_fd(fd) })
}
