//! The launcher's project rule: inside a project the CLI its `fluxor.lock`
//! pins runs, `update`, `sync` and launches outside a project run the store's
//! `:latest`, and a pinned CLI the store lacks is an error.
//!
//! The end-to-end cases run the built launcher over a scratch store whose
//! pinned CLI blob is `/bin/true` and whose `:latest` blob is `/bin/false`:
//! the exit status says which one ran.

use std::ffi::OsString;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use fluxor_launcher::{pinned_cli, project_root, runs_latest, subcommand};

const TRIPLE: &str = env!("FLUXOR_HOST_TRIPLE");

fn digest(n: u8) -> String {
    format!("sha256:{}", format!("{n:02x}").repeat(32))
}

fn lock_entry(name: &str, target: &str, d: &str) -> String {
    format!(
        "[[artifact]]\nkind = \"runtime\"\nname = \"{name}\"\nproject = \"fluxor\"\n\
         target = \"{target}\"\ndigest = \"{d}\"\nreference = \"fluxor/run/{name}-{target}:0.0.1\"\n\n"
    )
}

#[test]
fn the_lock_pin_is_the_runtime_named_fluxor_for_this_host() {
    let lock = format!(
        "# fluxor.lock — generated\n\n{}{}{}[[artifact]]\nkind = \"module\"\nname = \"fluxor\"\n\
         target = \"{TRIPLE}\"\ndigest = \"{}\"\n",
        lock_entry("fluxor-host-runtime", TRIPLE, &digest(1)),
        lock_entry("fluxor", "x86_64-unknown-elsewhere", &digest(2)),
        lock_entry("fluxor", TRIPLE, &digest(3)),
        digest(4),
    );
    assert_eq!(pinned_cli(&lock, TRIPLE), Some(digest(3)));
    assert_eq!(pinned_cli(&lock, "riscv64-unknown-none"), None);
    // A pin whose digest is not sha256 hex never becomes a path.
    let bad = lock_entry("fluxor", TRIPLE, "sha256:../../bin/sh");
    assert_eq!(pinned_cli(&bad, TRIPLE), None);
    // A table after the artifacts ends the last record.
    let trailing = format!(
        "{}[catalog]\ndigest = \"{}\"\n",
        lock_entry("fluxor", TRIPLE, &digest(5)),
        digest(6)
    );
    assert_eq!(pinned_cli(&trailing, TRIPLE), Some(digest(5)));
}

#[test]
fn the_verbs_that_move_pins_run_latest_and_nothing_else_does() {
    let args = |v: &[&str]| v.iter().map(OsString::from).collect::<Vec<_>>();
    assert!(runs_latest(subcommand(&args(&["fluxor", "update"]))));
    assert!(runs_latest(subcommand(&args(&[
        "fluxor",
        "-v",
        "update",
        "--from",
        "snapshot/x"
    ]))));
    assert!(!runs_latest(subcommand(&args(&[
        "fluxor", "build", "update"
    ]))));
    assert!(runs_latest(subcommand(&args(&[
        "fluxor",
        "sync",
        "--dry-run"
    ]))));
    assert!(!runs_latest(subcommand(&args(&["fluxor", "run", "sync"]))));
    assert!(!runs_latest(subcommand(&args(&["fluxor", "--help"]))));
}

fn scratch(tag: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("fluxor-launcher-pin-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn a_project_is_found_from_inside_it_or_named_by_the_variable() {
    let dir = scratch("root");
    let app = dir.join("app");
    std::fs::create_dir_all(app.join("src/deep")).unwrap();
    std::fs::write(app.join("fluxor.toml"), "[project]\nname = \"app\"\n").unwrap();
    assert_eq!(project_root(&app.join("src/deep"), None), Some(app.clone()));
    let other = dir.join("other");
    std::fs::create_dir_all(&other).unwrap();
    assert_eq!(
        project_root(&app, Some(other.clone().into_os_string())),
        Some(other)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Put `bytes` in the store as a blob and return its (fixture) digest.
fn blob(store: &Path, n: u8, bytes: &[u8]) -> String {
    let d = digest(n);
    let path = store.join("blobs/sha256").join(&d[7..]);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, bytes).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    d
}

/// A CLI manifest at blob `n` whose binary layer is the file at `bin`.
fn cli(store: &Path, n: u8, bin: &str) -> String {
    let layer = blob(store, n + 100, &std::fs::read(bin).unwrap());
    blob(
        store,
        n,
        format!("{{\"schemaVersion\":2,\"layers\":[{{\"digest\":\"{layer}\"}}]}}").as_bytes(),
    )
}

fn launch(cwd: &Path, store: &Path, args: &[&str], env: &[(&str, &str)]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_fluxor-launcher"))
        .arg0("fluxor")
        .args(args)
        .current_dir(cwd)
        .env("FLUXOR_STORE", store)
        .env("FLUXOR_TREE_CLI", "0")
        .env_remove("FLUXOR_PROJECT_ROOT")
        .env_remove("FLUXOR_PINNED_CLI")
        .envs(env.iter().copied())
        .output()
        .unwrap()
}

#[test]
fn the_pinned_cli_runs_inside_a_project_and_latest_elsewhere() {
    let dir = scratch("e2e");
    let store = dir.join("store");
    let pinned = cli(&store, 1, "/bin/true");
    let latest = cli(&store, 2, "/bin/false");
    std::fs::write(
        store.join("index.json"),
        format!(
            "{{\"schemaVersion\":2,\"manifests\":[{{\"digest\":\"{latest}\",\"annotations\":\
             {{\"org.opencontainers.image.ref.name\":\"fluxor/run/fluxor-{TRIPLE}:latest\"}}}}]}}"
        ),
    )
    .unwrap();
    let app = dir.join("app");
    std::fs::create_dir_all(app.join("src")).unwrap();
    std::fs::write(app.join("fluxor.toml"), "[project]\nname = \"app\"\n").unwrap();
    std::fs::write(
        app.join("fluxor.lock"),
        lock_entry("fluxor", TRIPLE, &pinned),
    )
    .unwrap();
    let outside = dir.join("outside");
    std::fs::create_dir_all(&outside).unwrap();

    let ran_pinned = |o: std::process::Output| {
        assert!(o.status.code().is_some(), "{o:?}");
        o.status.success()
    };
    assert!(ran_pinned(launch(
        &app.join("src"),
        &store,
        &["build"],
        &[]
    )));
    assert!(!ran_pinned(launch(&app, &store, &["update"], &[])));
    assert!(!ran_pinned(launch(
        &app,
        &store,
        &["build"],
        &[("FLUXOR_PINNED_CLI", "0")]
    )));
    assert!(!ran_pinned(launch(&outside, &store, &["build"], &[])));
    // The variable names the project wherever the launch stands.
    assert!(ran_pinned(launch(
        &outside,
        &store,
        &["build"],
        &[("FLUXOR_PROJECT_ROOT", app.to_str().unwrap())]
    )));

    // A pinned CLI the sweep quarantined still runs, from where it lies.
    let q = store.join("quarantine");
    std::fs::create_dir_all(&q).unwrap();
    std::fs::rename(
        store.join("blobs/sha256").join(&pinned[7..]),
        q.join(&pinned[7..]),
    )
    .unwrap();
    assert!(ran_pinned(launch(&app, &store, &["build"], &[])));

    // One the store no longer holds at all is an error naming the lock,
    // never the latest CLI in its place.
    std::fs::remove_file(q.join(&pinned[7..])).unwrap();
    let o = launch(&app, &store, &["build"], &[]);
    assert_eq!(o.status.code(), Some(127), "{o:?}");
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.contains("fluxor.lock") && err.contains(&pinned),
        "{err}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
