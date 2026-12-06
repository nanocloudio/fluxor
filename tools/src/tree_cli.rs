//! The CLI a fluxor checkout runs: its own, never the store's.
//!
//! The store's CLI carries the ABI-surface pin of the epoch it was published
//! at, and the module link facts of the tree it was built from. Inside the
//! checkout that builds the CLI, the tree may have moved past both, and the
//! published CLI then refuses or misbuilds the tree it stands in. The
//! launcher on PATH (`crates/fluxor-launcher`) therefore builds the tree's
//! CLI and execs it whenever the working directory lies in such a checkout;
//! the CLI repeats the check at startup ([`handoff_root`]), so a store CLI
//! reached some other way hands off too.
//!
//! The rule, shared with the launcher's `cli_tree_root`:
//!
//! - the checkout is the nearest directory at or above the working directory
//!   holding a `fluxor.toml` and a `tools/Cargo.toml` whose package is
//!   `fluxor-tools` ([`is_cli_tree`]);
//! - a CLI whose executable lies under that checkout's `target/` is the
//!   tree's own (a release build, a test build, the binary `fluxor ci` puts
//!   first on its children's PATH) and runs as it is;
//! - `FLUXOR_TREE_CLI=0` turns the hand-off off;
//! - the hand-off execs the tree's CLI with `FLUXOR_TREE_CLI_HANDOFF` set to
//!   the checkout's root, and a CLI that finds that root there does not hand
//!   off again.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use crate::error::{Error, Result};

/// `0` keeps the CLI the process started as, inside a checkout too.
pub const ENV_TREE_CLI: &str = "FLUXOR_TREE_CLI";

/// The checkout root a hand-off exec'd its CLI for.
pub const ENV_TREE_CLI_HANDOFF: &str = "FLUXOR_TREE_CLI_HANDOFF";

/// Whether `dir` is a project root (`fluxor.toml`) whose `tools/Cargo.toml`
/// is the `fluxor-tools` package: the checkout the CLI is built from.
pub fn is_cli_tree(dir: &Path) -> bool {
    if !dir.join("fluxor.toml").is_file() {
        return false;
    }
    std::fs::read_to_string(dir.join("tools/Cargo.toml"))
        .ok()
        .and_then(|raw| raw.parse::<toml::Table>().ok())
        .is_some_and(|doc| {
            doc.get("package")
                .and_then(|p| p.get("name"))
                .and_then(toml::Value::as_str)
                == Some("fluxor-tools")
        })
}

/// The checkout `start` lies in: the nearest directory at or above it that
/// [`is_cli_tree`]. Project discovery walks up the same way; this walk does
/// not stop at a project nested inside the checkout, whose CLI is still the
/// checkout's.
pub fn cli_tree_root(start: &Path) -> Option<PathBuf> {
    let mut dir = start.to_path_buf();
    loop {
        if is_cli_tree(&dir) {
            return Some(dir.canonicalize().unwrap_or(dir));
        }
        if !dir.pop() {
            return None;
        }
    }
}

/// The CLI the checkout at `root` builds for `host`, where cargo writes it.
pub fn tree_cli_path(root: &Path, host: &str) -> PathBuf {
    root.join("target")
        .join(host)
        .join("release")
        .join("fluxor")
}

/// Whether `exe` was built in the checkout at `root`: it lies under the
/// checkout's `target/`, named either way round a symlinked target dir.
pub fn built_in_tree(exe: &Path, root: &Path) -> bool {
    let target = root.join("target");
    exe.starts_with(&target) || target.canonicalize().is_ok_and(|t| exe.starts_with(t))
}

/// The checkout this CLI hands off to, or `None` to run as it is: the
/// decision [`handoff`] acts on, from the working directory, the running
/// executable and the two variables.
pub fn handoff_root(
    cwd: &Path,
    exe: &Path,
    tree_cli: Option<&OsStr>,
    handed_off: Option<&OsStr>,
) -> Option<PathBuf> {
    if tree_cli.is_some_and(|v| v == "0") {
        return None;
    }
    let root = cli_tree_root(cwd)?;
    if built_in_tree(exe, &root) {
        return None;
    }
    if handed_off.is_some_and(|v| Path::new(v) == root) {
        return None;
    }
    Some(root)
}

/// `cargo build --release -p fluxor-tools --target <host>` in the checkout,
/// cargo's output on stderr so it never mixes into a command's stdout.
pub fn build_cli(root: &Path, host: &str) -> Result<()> {
    let status = std::process::Command::new("cargo")
        .current_dir(root)
        .args(["build", "--release", "-p", "fluxor-tools", "--target", host])
        .stdout(std::process::Stdio::from(std::io::stderr()))
        .status()
        .map_err(|e| Error::Config(format!("cargo: spawn failed: {e}")))?;
    if status.success() {
        return Ok(());
    }
    Err(Error::Config(format!(
        "building the CLI of the fluxor tree at {} failed (cargo exited {}); \
         FLUXOR_TREE_CLI=0 runs the CLI you started instead",
        root.display(),
        status.code().unwrap_or(-1)
    )))
}

/// Replace this process with the checkout's CLI for `host`, run with this
/// process's arguments, `extra_env` set, and the hand-off root recorded.
/// Returns only on a failed exec.
pub fn exec_cli(root: &Path, host: &str, extra_env: &[(&str, &OsStr)]) -> Error {
    use std::os::unix::process::CommandExt as _;
    let bin = tree_cli_path(root, host);
    let err = std::process::Command::new(&bin)
        .arg0("fluxor")
        .args(std::env::args_os().skip(1))
        .env(ENV_TREE_CLI_HANDOFF, root)
        .envs(extra_env.iter().copied())
        .exec();
    Error::Config(format!("exec of {} failed: {err}", bin.display()))
}

/// The startup check: when this CLI stands in a checkout it was not built
/// in, build the checkout's CLI and become it. Returns when there is
/// nothing to hand off to; an error when the build or the exec fails, which
/// the caller reports and exits on rather than running the wrong CLI.
pub fn handoff() -> Result<()> {
    let Ok(cwd) = std::env::current_dir() else {
        return Ok(());
    };
    let Ok(exe) = std::env::current_exe() else {
        return Ok(());
    };
    let Some(root) = handoff_root(
        &cwd,
        &exe,
        std::env::var_os(ENV_TREE_CLI).as_deref(),
        std::env::var_os(ENV_TREE_CLI_HANDOFF).as_deref(),
    ) else {
        return Ok(());
    };
    let host = crate::publish::detect_host_target()?;
    build_cli(&root, &host)?;
    Err(exec_cli(&root, &host, &[]))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The checkout these tests build from is the CLI tree, read from its
    /// real manifests.
    #[test]
    fn this_checkout_is_the_cli_tree() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("tools/ has a parent");
        assert!(is_cli_tree(root), "{}", root.display());
        assert!(!is_cli_tree(&root.join("tools")));
    }

    fn tree(dir: &Path, package: &str) {
        std::fs::create_dir_all(dir.join("tools")).unwrap();
        std::fs::write(dir.join("fluxor.toml"), "[project]\nname = \"fluxor\"\n").unwrap();
        std::fs::write(
            dir.join("tools/Cargo.toml"),
            format!("[package]\nname              = \"{package}\"\n\n[[bin]]\nname = \"fluxor\"\n"),
        )
        .unwrap();
    }

    #[test]
    fn the_checkout_is_found_from_anywhere_inside_it() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().canonicalize().unwrap().join("fluxor");
        tree(&root, "fluxor-tools");
        let nested = root.join("examples/app");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(nested.join("fluxor.toml"), "[project]\nname = \"app\"\n").unwrap();
        assert_eq!(cli_tree_root(&root), Some(root.clone()));
        assert_eq!(cli_tree_root(&nested), Some(root.clone()));

        let sibling = scratch.path().join("sibling");
        tree(&sibling, "sibling-tools");
        assert_eq!(cli_tree_root(&sibling), None);
        std::fs::remove_file(root.join("fluxor.toml")).unwrap();
        assert_eq!(cli_tree_root(&nested), None);
    }

    #[test]
    fn only_a_cli_from_elsewhere_hands_off_and_only_once() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().canonicalize().unwrap().join("fluxor");
        tree(&root, "fluxor-tools");
        let cwd = root.join("src");
        std::fs::create_dir_all(&cwd).unwrap();
        let store_blob = scratch.path().join("store/blobs/sha256/ab12");
        let tree_cli = tree_cli_path(&root, "x86_64-unknown-hostos");
        let test_bin = root.join("target/x86_64-unknown-hostos/debug/deps/fluxor-1234");

        // The store's CLI inside the checkout hands off to it.
        assert_eq!(
            handoff_root(&cwd, &store_blob, None, None),
            Some(root.clone())
        );
        // Anything the checkout built runs as it is.
        assert_eq!(handoff_root(&cwd, &tree_cli, None, None), None);
        assert_eq!(handoff_root(&cwd, &test_bin, None, None), None);
        // Switched off, or already handed off for this checkout: no loop.
        assert_eq!(
            handoff_root(&cwd, &store_blob, Some(OsStr::new("0")), None),
            None
        );
        assert_eq!(
            handoff_root(&cwd, &store_blob, None, Some(root.as_os_str())),
            None
        );
        // A hand-off recorded for another checkout does not hold here.
        assert_eq!(
            handoff_root(&cwd, &store_blob, None, Some(OsStr::new("/elsewhere"))),
            Some(root.clone())
        );
        // Outside any checkout nothing changes.
        assert_eq!(handoff_root(scratch.path(), &store_blob, None, None), None);
    }
}
