//! Resolve the CLI in the local OCI store and exec its blob. Deliberately
//! tiny: its whole job is one lookup and one exec.
//!
//! Inside a project the CLI is the one the project's `fluxor.lock` pins
//! for this host, like every other artifact the project runs: a project
//! built against one ABI surface keeps building and running on it after a
//! newer surface is published, until its own `fluxor update` moves it.
//! `update` and `sync`, the verbs that move pins, run the store's
//! `fluxor/run/fluxor-<triple>:latest`,
//! as does any launch outside a project or in one that pins no CLI for
//! this host. An applet launch (a link, or `fluxor exec <NAME>`) runs the
//! CLI its installing project pins, from any directory.
//! `FLUXOR_PINNED_CLI=0` runs `:latest` inside a project too.
//! A pinned CLI missing from the store is an error, never a silent
//! fallback to another surface.
//!
//! Inside a fluxor checkout (the tree that builds the CLI) the store's CLI
//! is the wrong one: it carries the ABI-surface pin of the epoch it was
//! published at, and the tree may have moved on. There the launcher builds
//! the tree's own CLI (`cargo build --release -p fluxor-tools`, incremental)
//! and execs that instead; a failed build exits with cargo's status rather
//! than falling back to the store. `FLUXOR_TREE_CLI=0` runs the store's CLI
//! inside the tree.

#![allow(
    unsafe_code,
    reason = "the launcher's whole job is one `fexecve`: exec of an open descriptor has no safe wrapper"
)]
#![allow(
    clippy::print_stderr,
    reason = "user-facing diagnostics on the unhappy path; there is no logging substrate before the CLI execs"
)]

use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use fluxor_launcher::{
    applet_name, applet_project, applet_registry_path, cli_tree_root, digest_hex, executable_file,
    host_triple_from, pinned_cli, project_root, runs_latest, store_root_from, subcommand,
    tree_cli_path, ENV_PINNED_CLI, ENV_PROJECT_ROOT, ENV_TREE_CLI, ENV_TREE_CLI_HANDOFF,
};

const TRIPLE: &str = env!("FLUXOR_HOST_TRIPLE");

fn store_root() -> PathBuf {
    store_root_from(
        std::env::var_os("FLUXOR_STORE"),
        std::env::var_os("XDG_DATA_HOME"),
        std::env::var_os("HOME"),
    )
    .unwrap_or_else(|| {
        die("cannot resolve store root: none of $FLUXOR_STORE, $XDG_DATA_HOME, $HOME set")
    })
}

fn die(msg: &str) -> ! {
    eprintln!("fluxor: {msg}");
    eprintln!("        no fluxor CLI in store — run `make install` from a fluxor checkout");
    std::process::exit(127);
}

/// Hand off to the CLI of the fluxor checkout the working directory is in,
/// building it first. Returns only when there is no checkout to hand off
/// to, or the hand-off is switched off; never once a build has been tried.
///
/// An applet link (argv[0] not `fluxor`) is not handed off: it names a
/// workload, not the CLI, and the CLI's own check sits after the applet
/// dispatch for the same reason.
fn tree_handoff() {
    let is_cli = std::env::args_os()
        .next()
        .map(PathBuf::from)
        .and_then(|p| p.file_stem().map(|s| s == "fluxor"))
        .unwrap_or(true);
    if !is_cli || std::env::var_os(ENV_TREE_CLI).is_some_and(|v| v == "0") {
        return;
    }
    let Some(root) = std::env::current_dir()
        .ok()
        .and_then(|cwd| cli_tree_root(&cwd))
    else {
        return;
    };
    let root = root.canonicalize().unwrap_or(root);
    let host = host_triple(&root);
    let bin = tree_cli_path(&root, &host);
    // A process this hand-off started already built the tree's CLI; one it
    // runs `fluxor` from again execs it as built.
    let built = std::env::var_os(ENV_TREE_CLI_HANDOFF).is_some_and(|v| Path::new(&v) == root)
        && bin.is_file();
    if !built {
        let status = Command::new("cargo")
            .current_dir(&root)
            .args([
                "build",
                "--release",
                "-p",
                "fluxor-tools",
                "--target",
                &host,
            ])
            .stdout(Stdio::from(std::io::stderr()))
            .status();
        match status {
            Ok(s) if s.success() => {}
            Ok(s) => {
                eprintln!(
                    "fluxor: building the CLI of the fluxor tree at {} failed \
                     (FLUXOR_TREE_CLI=0 runs the store's CLI instead)",
                    root.display()
                );
                std::process::exit(s.code().unwrap_or(1));
            }
            Err(e) => {
                eprintln!(
                    "fluxor: cannot run cargo to build the CLI of the fluxor tree at {} ({e}; \
                     FLUXOR_TREE_CLI=0 runs the store's CLI instead)",
                    root.display()
                );
                std::process::exit(127);
            }
        }
    }
    let mut cmd = Command::new(&bin);
    cmd.arg0("fluxor")
        .args(std::env::args_os().skip(1))
        .env(ENV_TREE_CLI_HANDOFF, &root);
    if let Ok(me) = std::env::current_exe() {
        cmd.env("FLUXOR_LAUNCHER", me);
    }
    let err = cmd.exec();
    eprintln!("fluxor: exec of {} failed ({err})", bin.display());
    std::process::exit(127);
}

/// The host triple, asked of `rustc` in the tree so its toolchain file
/// applies. The tree's CLI cannot be built without it, so a failure ends
/// the launch.
fn host_triple(root: &Path) -> String {
    let out = Command::new("rustc")
        .current_dir(root)
        .arg("-vV")
        .stderr(Stdio::inherit())
        .output();
    match out {
        Ok(o) if o.status.success() => {
            if let Some(h) = host_triple_from(&String::from_utf8_lossy(&o.stdout)) {
                return h;
            }
            eprintln!("fluxor: `rustc -vV` printed no host triple");
        }
        Ok(o) => eprintln!("fluxor: `rustc -vV` exited {}", o.status),
        Err(e) => eprintln!("fluxor: cannot run rustc ({e})"),
    }
    eprintln!(
        "        the CLI of the fluxor tree at {} cannot be built \
         (FLUXOR_TREE_CLI=0 runs the store's CLI instead)",
        root.display()
    );
    std::process::exit(127);
}

/// The manifest digest of the CLI a project pins for this host, with the
/// lock it came from. The project is the working directory's, or for an
/// applet launch ([`applet_name`]: a link, or `fluxor exec <NAME>`) the one
/// the applet was installed from ([`applet_project`]), wherever it is
/// launched: its launch composes for that project, so it runs on the
/// surface that project pins. `None` with
/// no such project, in one whose lock pins no CLI for this host, for
/// `update` and `sync` ([`runs_latest`]), and with `FLUXOR_PINNED_CLI=0`.
fn project_pin() -> Option<(PathBuf, String)> {
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    if std::env::var_os(ENV_PINNED_CLI).is_some_and(|v| v == "0") {
        return None;
    }
    let applet = applet_name(&args);
    // An applet the registry does not hold is one `exec` finds in the
    // working directory's project, so that project's pin is the one.
    let installed = applet.and_then(|name| {
        let registry = applet_registry_path(
            std::env::var_os("FLUXOR_APPLETS"),
            std::env::var_os("XDG_DATA_HOME"),
            std::env::var_os("HOME"),
        );
        applet_project(&std::fs::read_to_string(registry).ok()?, name.to_str()?)
    });
    let root = match installed {
        Some(root) => root,
        None => {
            if runs_latest(subcommand(&args)) {
                return None;
            }
            let cwd = std::env::current_dir().ok()?;
            project_root(&cwd, std::env::var_os(ENV_PROJECT_ROOT))?
        }
    };
    let lock = root.join("fluxor.lock");
    let text = std::fs::read_to_string(&lock).ok()?;
    pinned_cli(&text, TRIPLE).map(|d| (lock, d))
}

/// Open the blob for `hex`: in `blobs/`, or where a sweep quarantined it.
/// The launcher reads the store and never moves anything in it.
fn open_blob(root: &Path, hex: &str) -> std::io::Result<File> {
    File::open(root.join("blobs/sha256").join(hex))
        .or_else(|_| File::open(root.join("quarantine").join(hex)))
}

/// The manifest digest `fluxor/run/fluxor-<triple>:latest` names.
fn latest_cli(root: &Path) -> String {
    let index_path = root.join("index.json");
    let index: serde_json::Value = match std::fs::read(&index_path) {
        Ok(bytes) => match serde_json::from_slice(&bytes) {
            Ok(v) => v,
            Err(e) => die(&format!(
                "store index unreadable ({e}) at {}",
                index_path.display()
            )),
        },
        Err(_) => die(&format!("no store at {}", root.display())),
    };
    let want = format!("fluxor/run/fluxor-{TRIPLE}:latest");
    let Some(desc) = index["manifests"].as_array().and_then(|m| {
        m.iter().find(|d| {
            d["annotations"]["org.opencontainers.image.ref.name"].as_str() == Some(want.as_str())
        })
    }) else {
        die(&format!("tag {want} not found in store"));
    };
    desc["digest"].as_str().unwrap_or_default().to_string()
}

fn main() {
    tree_handoff();
    let root = store_root();
    let pin = project_pin();
    let manifest_digest = match &pin {
        Some((_, digest)) => digest.clone(),
        None => latest_cli(&root),
    };
    // A pinned CLI the store no longer holds is not replaced by another:
    // the project's lanes were built against the surface its pin names.
    let fail = |what: String| -> ! {
        match &pin {
            Some((lock, digest)) => {
                eprintln!(
                    "fluxor: {what}: the CLI {} pins ({digest}) is not runnable from the store at {}",
                    lock.display(),
                    root.display()
                );
                eprintln!(
                    "        `fluxor update` moves the project to the newest published CLI; \
                     FLUXOR_PINNED_CLI=0 runs that CLI without moving the pins"
                );
                std::process::exit(127);
            }
            None => die(&what),
        }
    };
    let Some(manifest_hex) = digest_hex(&manifest_digest) else {
        fail(format!("malformed CLI digest {manifest_digest:?}"));
    };
    let manifest: serde_json::Value = match open_blob(&root, manifest_hex).and_then(|mut f| {
        let mut b = Vec::new();
        std::io::Read::read_to_end(&mut f, &mut b).map(|_| b)
    }) {
        Ok(b) => match serde_json::from_slice(&b) {
            Ok(v) => v,
            Err(e) => fail(format!("CLI manifest blob unreadable ({e})")),
        },
        Err(e) => fail(format!("CLI manifest blob missing ({e})")),
    };
    let Some(bin_digest) = manifest["layers"][0]["digest"].as_str() else {
        fail("CLI manifest has no binary layer".to_string());
    };
    let Some(bin_hex) = digest_hex(bin_digest) else {
        fail(format!(
            "malformed digest {bin_digest:?} in the CLI manifest"
        ));
    };
    let file = match open_blob(&root, bin_hex) {
        Ok(f) => f,
        Err(e) => fail(format!("CLI blob missing ({e})")),
    };
    let file = match executable_file(file) {
        Ok(f) => f,
        Err(e) => fail(format!("CLI blob could not be staged for execution ({e})")),
    };

    // fexecve: exec the open descriptor — collection of a superseded
    // blob can never race the launch, and argv[0] (busybox applet
    // dispatch) passes through untouched.
    let args: Vec<std::ffi::CString> = std::env::args_os()
        .map(|a| std::ffi::CString::new(a.into_encoded_bytes()).unwrap())
        .collect();
    let mut argv: Vec<*const libc::c_char> = args.iter().map(|a| a.as_ptr()).collect();
    argv.push(std::ptr::null());
    // The CLI learns where the launcher is: a busybox link an applet
    // install drops must point here, not at the blob of the moment.
    let mut env: Vec<std::ffi::CString> = std::env::vars_os()
        .filter(|(k, _)| k != "FLUXOR_LAUNCHER")
        .map(|(k, v)| {
            let mut s = k.into_encoded_bytes();
            s.push(b'=');
            s.extend(v.into_encoded_bytes());
            std::ffi::CString::new(s).unwrap()
        })
        .collect();
    if let Ok(me) = std::env::current_exe() {
        let mut s = b"FLUXOR_LAUNCHER=".to_vec();
        s.extend(me.into_os_string().into_encoded_bytes());
        if let Ok(c) = std::ffi::CString::new(s) {
            env.push(c);
        }
    }
    let mut envp: Vec<*const libc::c_char> = env.iter().map(|e| e.as_ptr()).collect();
    envp.push(std::ptr::null());
    // SAFETY: `argv` and `envp` are NUL-terminated arrays of pointers
    // into `args`/`env` CStrings that outlive this call; the fd is open.
    // On success `fexecve` never returns; on failure we fall through.
    unsafe { libc::fexecve(file.as_raw_fd(), argv.as_ptr(), envp.as_ptr()) };
    die(&format!(
        "exec of CLI blob failed ({})",
        std::io::Error::last_os_error()
    ));
}
