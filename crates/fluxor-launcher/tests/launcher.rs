//! The launcher's decisions: the store root, the digests it will follow,
//! and the descriptor it execs.
//!
//! Run with:
//!   cargo test -p fluxor-launcher --test launcher

use std::ffi::OsString;
use std::fs::File;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use fluxor_launcher::{digest_hex, executable_file, store_root_from};
use std::io::Read;
use std::os::unix::fs::MetadataExt;

fn fixture(name: &str, mode: u32) -> std::io::Result<PathBuf> {
    let path = std::env::temp_dir().join(format!("fluxor-launcher-{name}-{}", std::process::id()));
    std::fs::write(&path, b"content-addressed runtime")?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))?;
    Ok(path)
}

/// The CLI's rule exactly: an empty `$FLUXOR_STORE` or `$XDG_DATA_HOME`
/// is unset, and no variable at all is no root.
#[test]
fn store_root_matches_the_cli_rule() {
    let s = |v: &str| Some(OsString::from(v));
    assert_eq!(
        store_root_from(s("/st"), s("/xdg"), s("/h")),
        Some(PathBuf::from("/st"))
    );
    assert_eq!(
        store_root_from(s(""), s("/xdg"), s("/h")),
        Some(PathBuf::from("/xdg/fluxor/store"))
    );
    assert_eq!(
        store_root_from(s(""), s(""), s("/h")),
        Some(PathBuf::from("/h/.local/share/fluxor/store"))
    );
    assert_eq!(store_root_from(None, None, None), None);
}

#[test]
fn index_digests_are_held_to_sha256_hex() {
    let hex = "a".repeat(64);
    assert_eq!(digest_hex(&format!("sha256:{hex}")), Some(hex.as_str()));
    for bad in [
        "sha256:../../bin/sh".to_string(),
        format!("sha256:{}", "A".repeat(64)),
        hex.clone(),
        String::new(),
    ] {
        assert_eq!(digest_hex(&bad), None, "{bad:?}");
    }
}

#[test]
fn executable_store_blob_is_used_in_place() -> Result<(), Box<dyn std::error::Error>> {
    let path = fixture("executable", 0o700)?;
    let source = File::open(&path)?;
    let source_meta = source.metadata()?;
    let staged = executable_file(source)?;
    let staged_meta = staged.metadata()?;

    assert_eq!(staged_meta.dev(), source_meta.dev());
    assert_eq!(staged_meta.ino(), source_meta.ino());
    std::fs::remove_file(path)?;
    Ok(())
}

#[test]
fn read_only_store_blob_is_staged_in_executable_memfd() -> Result<(), Box<dyn std::error::Error>> {
    let path = fixture("read-only", 0o444)?;
    let source = File::open(&path)?;
    let source_meta = source.metadata()?;
    let mut staged = executable_file(source)?;
    let staged_meta = staged.metadata()?;
    let mut bytes = Vec::new();
    staged.read_to_end(&mut bytes)?;

    assert_ne!(staged_meta.ino(), source_meta.ino());
    assert_ne!(staged_meta.permissions().mode() & 0o111, 0);
    assert_eq!(bytes, b"content-addressed runtime");
    assert_eq!(
        std::fs::metadata(&path)?.permissions().mode() & 0o777,
        0o444
    );
    std::fs::remove_file(path)?;
    Ok(())
}
