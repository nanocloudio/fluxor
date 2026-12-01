//! The binding of a host the launcher has no directory for: a blob without
//! its mode bits is refused rather than staged.

#![cfg(not(fluxor_host_binding))]

use std::fs::File;

/// Refused: this host has no anonymous executable file.
pub fn anonymous_file() -> std::io::Result<File> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "this host has no binding that stages a store blob without its mode bits",
    ))
}
