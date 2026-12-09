//! The node image's asset table (`ASST`): the file each asset name lies in,
//! which the `fs` provider opens for `asset://<name>`. A module's param
//! names an asset in a few bytes wherever the project lies; the path stays
//! in the image's configuration, which the runtime keeps mapped.

use std::sync::OnceLock;

use fluxor_contracts::boot_config::Assets;

/// The URL scheme a param names an asset by.
pub const SCHEME: &[u8] = b"asset://";

static TABLE: OnceLock<Option<Assets<'static>>> = OnceLock::new();

/// Keep the table of the configuration `config` (the admitted image's,
/// mapped for the process's life). Once; a later call changes nothing.
pub fn install(config: &'static [u8]) {
    let table = fluxor_contracts::boot_config::decode(config)
        .ok()
        .and_then(|bc| bc.assets());
    let _ = TABLE.set(table);
}

/// What `path` names: `None` for an ordinary path, else the host path it
/// opens, NUL-terminated: the asset's file for `asset://<name>`, or a file
/// under an asset that is a directory for `asset://<name>/<rest>`. A name
/// the image's table does not hold is `NOT_FOUND`; a `<rest>` with a `..`
/// segment or a NUL, which would leave the asset, is `INVALID`.
pub fn host_path(path: &[u8]) -> Option<Result<Vec<u8>, i32>> {
    use crate::kernel::sys::answer;
    let named = path.strip_prefix(SCHEME)?;
    let (name, rest) = match named.iter().position(|&b| b == b'/') {
        Some(at) => (&named[..at], Some(&named[at + 1..])),
        None => (named, None),
    };
    if let Some(rest) = rest {
        if rest.contains(&0) || rest.split(|&b| b == b'/').any(|seg| seg == b"..") {
            return Some(Err(answer::INVALID));
        }
    }
    let Some(file) = TABLE.get().copied().flatten().and_then(|t| t.file(name)) else {
        return Some(Err(answer::NOT_FOUND));
    };
    let mut out = Vec::with_capacity(file.len() + rest.map_or(0, |r| r.len() + 1) + 1);
    out.extend_from_slice(file);
    if let Some(rest) = rest {
        out.push(b'/');
        out.extend_from_slice(rest);
    }
    out.push(0);
    Some(Ok(out))
}
