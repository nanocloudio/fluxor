//! The host's sealing root key, where the runtime looks for it
//! (`fluxor_host_root`). The CLI acts for the person running it, so a user's
//! root is looked for whoever that is.

use std::ffi::OsStr;
use std::path::PathBuf;

use fluxor_host_root as host;

fn env(name: &str) -> Option<std::ffi::OsString> {
    std::env::var_os(name)
}

fn tool() -> &'static OsStr {
    OsStr::new(host::TOOL)
}

fn dir() -> Result<PathBuf, String> {
    host::user_dir(&env).ok_or_else(|| "neither XDG_DATA_HOME nor HOME is an absolute path".into())
}

/// The root key, and where it came from; `None` when the host has none.
pub fn open() -> Result<Option<([u8; 32], String)>, String> {
    let Some(found) = host::find(&env, false)? else {
        return Ok(None);
    };
    let source = found.source().to_string();
    Ok(Some((*found.open(tool())?.bytes(), source)))
}

/// Make this user's root, from `given` when records are already sealed under
/// it: the recovery code, or `None` when there is a root already.
pub fn make(given: Option<[u8; 32]>) -> Result<Option<String>, String> {
    let code = host::create(&dir()?, given.map(host::Key::new), tool())?;
    Ok(code.map(|c| c.text()))
}

/// What `fluxor vault status` prints of the recovery file: its path, when
/// there is one.
pub fn recovery_file() -> Option<PathBuf> {
    let file = dir().ok()?.join(host::RECOVERY_FILE);
    file.is_file().then_some(file)
}

/// Make the root open on this machine again, from its recovery code.
pub fn recover(code: &str) -> Result<(), String> {
    host::recover(&dir()?, &host::Code::parse(code)?, tool())
}

/// A new recovery code in place of the one before.
pub fn renew_code() -> Result<String, String> {
    host::renew_code(&dir()?, tool()).map(|c| c.text())
}
