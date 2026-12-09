//! The launcher's project rule: inside a project the CLI its `fluxor.lock`
//! pins runs, `update`, `sync` and launches outside a project run the store's
//! `:latest`, an applet launch runs the CLI its installing project pins
//! from anywhere, and a pinned CLI the store lacks is an error.
//!
//! The end-to-end cases run the built launcher over a scratch store whose
//! pinned CLI blob is `/bin/true` and whose `:latest` blob is `/bin/false`:
//! the exit status says which one ran.

use std::ffi::OsString;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use fluxor_launcher::{
    applet_name, applet_project, applet_registry_path, pinned_cli, project_root, runs_latest,
    subcommand,
};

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
    launch_as("fluxor", cwd, store, args, env)
}

fn launch_as(
    arg0: &str,
    cwd: &Path,
    store: &Path,
    args: &[&str],
    env: &[(&str, &str)],
) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_fluxor-launcher"))
        .arg0(arg0)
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

#[test]
fn the_applet_registry_is_where_the_cli_keeps_it() {
    let os = |s: &str| Some(OsString::from(s));
    assert_eq!(
        applet_registry_path(os("/r/a.toml"), os("/x"), os("/h")),
        PathBuf::from("/r/a.toml")
    );
    assert_eq!(
        applet_registry_path(os(""), os("/x"), os("/h")),
        PathBuf::from("/x/fluxor/applets.toml")
    );
    assert_eq!(
        applet_registry_path(None, os(""), os("/h")),
        PathBuf::from("/h/.local/share/fluxor/applets.toml")
    );
}

#[test]
fn an_applet_is_named_by_its_link_or_by_exec() {
    let args = |v: &[&str]| v.iter().map(OsString::from).collect::<Vec<_>>();
    let name = |v: &[&str]| applet_name(&args(v)).map(|n| n.into_string().unwrap());
    assert_eq!(
        name(&["/home/u/bin/spectra", "convert", "a.png"]),
        Some("spectra".into())
    );
    assert_eq!(
        name(&["fluxor", "exec", "spectra", "--", "x"]),
        Some("spectra".into())
    );
    assert_eq!(
        name(&[
            "fluxor",
            "-v",
            "exec",
            "--ca",
            "ca.pem",
            "--identity",
            "c,k",
            "zedex"
        ]),
        Some("zedex".into())
    );
    assert_eq!(name(&["fluxor", "exec", "--", "spectra"]), None);
    assert_eq!(name(&["fluxor", "build", "spectra"]), None);
    assert_eq!(name(&["fluxor"]), None);
}

#[test]
fn an_applet_launches_for_the_project_it_was_installed_from() {
    let dir = scratch("registry");
    let app = dir.join("app");
    std::fs::create_dir_all(app.join("target/fluxor/pkg")).unwrap();
    std::fs::write(app.join("fluxor.toml"), "[project]\nname = \"app\"\n").unwrap();
    // As the CLI writes it: one inline table a line, values in Rust's quoting.
    let registry = format!(
        "# fluxor applet registry: name -> installed package\n[applets]\n\
         rec = {{ package = {:?}, runtime = \"/r\", project = {:?} }}\n\
         bare = {{ package = {:?} }}\n\
         lost = {{ package = \"/nowhere/pkg\" }}\n",
        "/elsewhere/pkg",
        "/projects/sp\u{e9}\"cial\\x",
        app.join("target/fluxor/pkg").display().to_string(),
    );
    assert_eq!(
        applet_project(&registry, "rec"),
        Some(PathBuf::from("/projects/sp\u{e9}\"cial\\x"))
    );
    assert_eq!(applet_project(&registry, "bare"), Some(app.clone()));
    assert_eq!(applet_project(&registry, "lost"), None);
    assert_eq!(applet_project(&registry, "absent"), None);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_applet_runs_its_projects_pinned_cli_from_anywhere() {
    let dir = scratch("applet");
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
    std::fs::create_dir_all(&app).unwrap();
    std::fs::write(app.join("fluxor.toml"), "[project]\nname = \"app\"\n").unwrap();
    std::fs::write(
        app.join("fluxor.lock"),
        lock_entry("fluxor", TRIPLE, &pinned),
    )
    .unwrap();
    let registry = dir.join("applets.toml");
    std::fs::write(
        &registry,
        format!(
            "[applets]\nviewer = {{ package = \"/pkg\", project = {:?} }}\n",
            app.display().to_string()
        ),
    )
    .unwrap();
    let outside = dir.join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    let env = [("FLUXOR_APPLETS", registry.to_str().unwrap())];

    let ran_pinned = |o: std::process::Output| {
        assert!(o.status.code().is_some(), "{o:?}");
        o.status.success()
    };
    // A link and `exec` run the installing project's CLI, whatever the
    // applet's own argv says (`update` here is the applet's word, not a verb).
    assert!(ran_pinned(launch_as(
        "viewer",
        &outside,
        &store,
        &["update"],
        &env
    )));
    assert!(ran_pinned(launch(
        &outside,
        &store,
        &["exec", "viewer"],
        &env
    )));
    // An applet the registry lacks is the working directory's project's.
    assert!(!ran_pinned(launch_as("other", &outside, &store, &[], &env)));
    assert!(ran_pinned(launch(&app, &store, &["exec", "other"], &env)));
    assert!(!ran_pinned(launch_as(
        "viewer",
        &outside,
        &store,
        &[],
        &[env[0], ("FLUXOR_PINNED_CLI", "0")]
    )));
    let _ = std::fs::remove_dir_all(&dir);
}
