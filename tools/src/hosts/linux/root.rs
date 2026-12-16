//! The host's sealing root key, where the runtime looks for it
//! (`fluxor_host_root`). Run as the host's root, the CLI looks where a node
//! started as root does: at what it is given, and at no account's root.

use std::ffi::OsStr;
use std::path::PathBuf;

use fluxor_host_lane::spawner::PrivilegeMode;
use fluxor_host_root as host;

fn env(name: &str) -> Option<std::ffi::OsString> {
    std::env::var_os(name)
}

fn tool() -> &'static OsStr {
    OsStr::new(host::TOOL)
}

fn as_root() -> bool {
    PrivilegeMode::of_this_process() == PrivilegeMode::Rooted
}

/// The directory of this account's root, which the host's root has none of.
fn dir() -> Result<PathBuf, String> {
    dir_for(as_root())
}

fn dir_for(as_root: bool) -> Result<PathBuf, String> {
    if as_root {
        return Err(
            "root keeps no root key of its own, since a node started as root uses the one its \
             unit gives it (`LoadCredentialEncrypted=fluxor-root:<file>`); run this as the \
             account whose key it is, or see docs/hosts/linux/runtime.md for a system service"
                .into(),
        );
    }
    host::user_dir(&env).ok_or_else(|| "neither XDG_DATA_HOME nor HOME is an absolute path".into())
}

/// The root key, and where it came from; `None` when the host has none.
pub fn open() -> Result<Option<([u8; 32], String)>, String> {
    let Some(found) = host::find(&env, as_root())? else {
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

/// Why there is no root, and what gives this host one.
pub fn absent() -> String {
    match dir() {
        Err(why) => why,
        Ok(dir) if dir.join(host::RECOVERY_FILE).exists() => {
            "its file is gone and its recovery file is not: `fluxor vault recover` opens it by its \
             code"
                .into()
        }
        Ok(_) => "`fluxor vault init` makes one".into(),
    }
}

/// The recovery file of this account's root; `Ok(None)` when the root has
/// none, and is lost with this machine's own key.
pub fn recovery_file() -> Result<Option<PathBuf>, String> {
    let file = dir()?.join(host::RECOVERY_FILE);
    Ok(file.is_file().then_some(file))
}

/// Whether the root [`open`] answers is this account's own, which a recovery
/// file belongs beside, rather than one this process was given.
pub fn is_accounts_own() -> bool {
    matches!(
        host::find(&env, as_root()),
        Ok(Some(f)) if matches!(f.source(), host::Source::UserCredential(_))
    )
}

/// Make the root open on this machine again, from its recovery code.
pub fn recover(code: &str) -> Result<(), String> {
    host::recover(&dir()?, &host::Code::parse(code)?, tool())
}

/// A new recovery code in place of the one before.
pub fn renew_code() -> Result<String, String> {
    host::renew_code(&dir()?, tool()).map(|c| c.text())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_hosts_root_is_sent_to_its_unit() {
        let why = dir_for(true).unwrap_err();
        assert!(why.contains("LoadCredentialEncrypted=fluxor-root"), "{why}");
    }
}
