//! What the launcher decides before it execs: where the store is, which
//! index digests name a blob, and a descriptor of the CLI blob the kernel
//! will execute.

use std::ffi::OsString;
use std::fs::File;
use std::io::{Seek, SeekFrom};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

mod hosts;

/// The store root, by the rule the CLI's `oci_store::store_root` applies:
/// `$FLUXOR_STORE`, else `$XDG_DATA_HOME/fluxor/store`, else
/// `$HOME/.local/share/fluxor/store`. An empty `$FLUXOR_STORE` or
/// `$XDG_DATA_HOME` counts as unset; with none of the three set there is no
/// root.
pub fn store_root_from(
    fluxor_store: Option<OsString>,
    xdg_data_home: Option<OsString>,
    home: Option<OsString>,
) -> Option<PathBuf> {
    if let Some(v) = fluxor_store.filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(v));
    }
    if let Some(xdg) = xdg_data_home.filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(xdg).join("fluxor").join("store"));
    }
    home.map(|h| PathBuf::from(h).join(".local/share/fluxor/store"))
}

/// The 64-hex body of a `sha256:` digest, or `None`: a digest read from the
/// index becomes a path under `blobs/sha256/`, so nothing else may.
pub fn digest_hex(d: &str) -> Option<&str> {
    d.strip_prefix("sha256:")
        .filter(|h| h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

/// Return a descriptor the kernel may execute.
///
/// OCI runtime blobs are executable in a live store, but a portable store can
/// cross an archive or filesystem that does not preserve Unix mode bits.  The
/// blob remains content-addressed; only its missing execution metadata needs
/// reconstructing.  Keep the store read-only and stage those bytes in an
/// anonymous file rather than mutating shared store state.
pub fn executable_file(file: File) -> std::io::Result<File> {
    if file.metadata()?.permissions().mode() & 0o111 != 0 {
        return Ok(file);
    }

    let mut staged = hosts::anonymous_file()?;
    std::io::copy(&mut &file, &mut staged)?;
    staged.set_permissions(std::fs::Permissions::from_mode(0o700))?;
    staged.seek(SeekFrom::Start(0))?;
    Ok(staged)
}
