//! What the launcher decides before it execs: where the store is, which
//! index digests name a blob, and a descriptor of the CLI blob the kernel
//! will execute.

use std::ffi::OsString;
use std::fs::File;
use std::io::{Seek, SeekFrom};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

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

/// Set to `0` to keep the launcher (and the CLI's own check) from handing
/// off to a fluxor checkout's CLI: inside the tree, the store's CLI runs.
pub const ENV_TREE_CLI: &str = "FLUXOR_TREE_CLI";

/// Set by a handoff on the process it execs, to the root of the tree whose
/// CLI that process is. A process that finds the same root does not build
/// it again.
pub const ENV_TREE_CLI_HANDOFF: &str = "FLUXOR_TREE_CLI_HANDOFF";

/// The fluxor checkout `start` lies in: the nearest directory at or above it
/// that is the tree building the CLI ([`is_cli_tree`]). Project discovery
/// walks up from the working directory the same way; this walk keeps going
/// past a project nested inside the checkout, because its CLI is still the
/// checkout's.
pub fn cli_tree_root(start: &Path) -> Option<PathBuf> {
    let mut dir = start.to_path_buf();
    loop {
        if is_cli_tree(&dir) {
            return Some(dir);
        }
        if !dir.pop() {
            return None;
        }
    }
}

/// Whether `dir` is a project root (`fluxor.toml`) whose `tools/Cargo.toml`
/// is the `fluxor-tools` package: the tree the CLI is built from.
pub fn is_cli_tree(dir: &Path) -> bool {
    dir.join("fluxor.toml").is_file()
        && std::fs::read_to_string(dir.join("tools/Cargo.toml"))
            .is_ok_and(|text| package_name(&text).as_deref() == Some("fluxor-tools"))
}

/// `[package] name` of a cargo manifest, read line by line: the launcher
/// carries no TOML parser, and the key it needs is a plain string.
fn package_name(manifest: &str) -> Option<String> {
    let mut in_package = false;
    for line in manifest.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_package = line == "[package]";
            continue;
        }
        if !in_package {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if key.trim() == "name" {
            let value = value.split('#').next().unwrap_or_default().trim();
            return Some(value.trim_matches('"').to_string());
        }
    }
    None
}

/// The CLI a tree builds for `host`, at the path cargo writes it.
pub fn tree_cli_path(root: &Path, host: &str) -> PathBuf {
    root.join("target")
        .join(host)
        .join("release")
        .join("fluxor")
}

/// The host triple, from `rustc -vV`'s `host:` line.
pub fn host_triple_from(rustc_vv: &str) -> Option<String> {
    rustc_vv
        .lines()
        .find_map(|l| l.strip_prefix("host: "))
        .map(|h| h.trim().to_string())
        .filter(|h| !h.is_empty())
}
