//! `fluxor build` (no args) / `test` / `lint` / `clean` — the lifecycle
//! verbs, and `fluxor help --make`, the generated `make help` block.
//!
//! A hand-written recipe makes each stage mean whatever its author had
//! in mind, so the same target name diverges repo by repo. The verbs
//! here read the project's shape — root `Cargo.toml`,
//! `[ci.cargo] host_tools_crate`, `modules/` + `[ci].targets`,
//! `[ci.setup]` and `[ci.test] scripts`, `tests/harness/` and a root
//! `tests/`, and whether the cargo tree `#[path]`-mounts the staged
//! `target/fluxor` tree — and do what that shape implies. A Makefile recipe becomes one delegation.
//!
//! Every stage the shape does not call for is *omitted*, not skipped: a
//! crate-less project's `build` is the module build alone, and that is
//! the whole recipe, not a recipe with a hole in it.
//!
//! These verbs are the **developer loop**, not the gate. `fluxor ci` is
//! the gate: it runs every phase even after a failure, adds the lint /
//! hygiene / template / lockfile / skew phases, and stamps its green
//! digest. The lifecycle verbs fail fast, like a `set -e` recipe.

use std::path::{Path, PathBuf};

use crate::error::{Error, Result};
use crate::{ci, modules_build};

/// What a checkout's shape implies for the lifecycle verbs.
#[derive(Debug, Clone)]
pub struct Shape {
    pub project_root: PathBuf,
    /// `[project].name`, or the directory basename when unadopted.
    pub name: String,
    /// A root `Cargo.toml` exists.
    pub has_cargo: bool,
    /// `[ci.cargo] host_tools_crate` — or the conventional `tools/`
    /// crate — resolved to a directory that exists. The kernel-rooted
    /// workspaces (fluxor itself) can't build at the root under default
    /// features, so cargo runs here instead; `fluxor ci`'s unit-test phase uses
    /// the same resolution.
    pub host_tools: Option<PathBuf>,
    /// `modules/` exists and `[ci].targets` names at least one target,
    /// so `fluxor modules build --all` has something to do.
    pub has_modules: bool,
    /// A cargo-visible source file `#[path]`-mounts something under
    /// `target/fluxor/`, so a wiped `target/` must be re-materialised
    /// before cargo reads the mount.
    pub mounts_staged: bool,
    /// `[ci.setup] scripts` — what every suite reads is provisioned first.
    pub setup_scripts: Vec<String>,
    /// `[ci.test] scripts` globs — the project's runtime gate.
    pub test_scripts: Vec<String>,
    /// A root `tests/` directory exists, so the root package may carry
    /// integration tests. The unit-test phase selects target kinds and so
    /// cannot reach them; the integration lane is what does.
    pub has_root_tests: bool,
    /// `tests/harness/` exists — a sub-workspace holding the project's
    /// integration suites, which `fluxor ci`'s integration-test phase runs.
    /// Tracked here so the `test` VERB runs it too: a lane the gate covers and
    /// the verb skips makes `make test` quietly weaker than `make ci`, which
    /// is the one thing a lifecycle verb must never be.
    pub has_harness_crate: bool,
}

impl Shape {
    /// Where cargo runs for BUILD and CLIPPY, and whether that directory is a
    /// workspace root.
    ///
    /// Resolved through `ci::cargo_host_tools_dir`, the same call the test
    /// lanes make, so a `host_tools_crate` pointing at the root collapses to
    /// the root site here too rather than selecting a second, subtly
    /// different one.
    fn cargo_site(&self) -> Option<(PathBuf, bool)> {
        match self.host_tools.as_ref() {
            Some(p) => Some((p.clone(), false)),
            None => self.has_cargo.then(|| (self.project_root.clone(), true)),
        }
    }

    /// The unit lane, from this shape's own facts.
    fn unit_site(&self) -> Option<(PathBuf, Vec<&'static str>)> {
        ci::unit_site_for(
            &self.project_root,
            self.host_tools.as_deref(),
            self.has_cargo,
        )
    }

    /// The integration lanes, from this shape's own facts.
    fn integration_sites(&self) -> Vec<(&'static str, PathBuf, Vec<&'static str>)> {
        ci::integration_sites_for(
            &self.project_root,
            self.host_tools.as_deref(),
            self.has_cargo,
            self.has_harness_crate,
            self.has_root_tests,
        )
    }

    /// Every distinct cargo workspace root the lifecycle verbs build in.
    ///
    /// `clean` is the inverse of `build` / `test` / `ci`: it reaches exactly
    /// the build state those verbs create, and nothing else. What makes that
    /// more than one directory is that a `cargo clean` removes the target dir
    /// of the workspace it runs in, and a sub-workspace declaring its own
    /// `[workspace]` is NOT reachable from the root — `tests/harness/` is
    /// excluded by the root manifest and owns a target dir the root clean
    /// cannot see. A site missed here is build state no verb removes.
    ///
    /// Deliberately not included: a `target/` under a directory no verb
    /// builds in (residue from running cargo by hand there), the OCI store
    /// (shared across projects — `store gc`'s business, and sweeping it would
    /// destroy sibling projects' pins), and deploy staging.
    ///
    /// The root comes last. Its target dir holds the SDK crates `fluxor sync`
    /// stages (`target/fluxor/fluxor-abi`, ...), which the other workspaces
    /// depend on by path; cargo cannot load, and so cannot clean, a workspace
    /// whose path dependencies are gone.
    fn cargo_clean_sites(&self) -> Vec<PathBuf> {
        let mut sites: Vec<PathBuf> = Vec::new();
        let add = |sites: &mut Vec<PathBuf>, dir: PathBuf| {
            if dir.join("Cargo.toml").is_file() && !sites.contains(&dir) {
                sites.push(dir);
            }
        };

        // A host-tools crate that is a member of the root workspace shares the
        // root's target dir and is already covered; one that stands alone (no
        // root manifest, or its own `[workspace]`) owns a target dir of its own.
        if let Some(tools) = &self.host_tools {
            if !self.has_cargo || declares_own_workspace(tools) {
                add(&mut sites, tools.clone());
            }
        }

        // Standalone host crates one level under `tools/` — the shape quantum
        // and wave have, where there is no root workspace and each crate is
        // its own. `[ci.test] scripts` build these, so clean owes them too.
        let tools_root = self.project_root.join("tools");
        if tools_root.is_dir() {
            let mut entries: Vec<PathBuf> = std::fs::read_dir(&tools_root)
                .into_iter()
                .flatten()
                .filter_map(std::result::Result::ok)
                .map(|e| e.path())
                .filter(|p| p.join("Cargo.toml").is_file())
                .collect();
            entries.sort();
            for dir in entries {
                if !self.has_cargo || declares_own_workspace(&dir) {
                    add(&mut sites, dir);
                }
            }
        }

        // The integration sub-workspace. Its `[workspace]` is why the root
        // clean cannot reach it, and it is the largest target dir in the tree.
        if self.has_harness_crate {
            add(&mut sites, self.project_root.join("tests/harness"));
        }

        if self.has_cargo {
            add(&mut sites, self.project_root.clone());
        }

        sites
    }
}

/// Whether `dir`'s manifest declares its own `[workspace]`, making it a
/// workspace root rather than a member of an enclosing one.
fn declares_own_workspace(dir: &Path) -> bool {
    std::fs::read_to_string(dir.join("Cargo.toml"))
        .ok()
        .and_then(|raw| raw.parse::<toml::Table>().ok())
        .is_some_and(|v| v.get("workspace").is_some())
}

/// Read the project's shape off disk.
pub fn shape(project_root: &Path) -> Shape {
    let name = crate::project::project_identity(project_root)
        .ok()
        .flatten()
        .map(|i| i.name)
        .or_else(|| {
            project_root
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
        })
        .unwrap_or_else(|| "project".to_string());

    // One resolver, so a `host_tools_crate` naming the root collapses to the
    // root site here exactly as it does for the gate.
    let host_tools = ci::cargo_host_tools_dir(project_root);

    Shape {
        project_root: project_root.to_path_buf(),
        name,
        has_cargo: project_root.join("Cargo.toml").is_file(),
        host_tools,
        has_modules: project_root.join("modules").is_dir() && !ci_targets(project_root).is_empty(),
        mounts_staged: mounts_staged_tree(project_root),
        setup_scripts: ci::load_setup_scripts(project_root).unwrap_or_default(),
        test_scripts: ci::load_test_scripts(project_root).unwrap_or_default(),
        has_root_tests: project_root.join("tests").is_dir(),
        has_harness_crate: project_root.join("tests/harness").exists(),
    }
}

/// `fluxor.toml::[ci].targets`, empty when absent or unreadable.
fn ci_targets(project_root: &Path) -> Vec<String> {
    #[derive(serde::Deserialize)]
    struct Top {
        ci: Option<Ci>,
    }
    #[derive(serde::Deserialize)]
    struct Ci {
        targets: Option<Vec<String>>,
    }
    std::fs::read_to_string(project_root.join("fluxor.toml"))
        .ok()
        .and_then(|raw| toml::from_str::<Top>(&raw).ok())
        .and_then(|t| t.ci)
        .and_then(|c| c.targets)
        .unwrap_or_default()
}

/// Directories that are never part of the cargo tree: build output, the
/// vendored upstream checkout, and `modules/` (PIC sources, built by
/// `fluxor modules build`, which stages the tree itself).
const NON_CARGO_DIRS: &[&str] = &[
    "target",
    ".git",
    ".git-shadow",
    "deps",
    "modules",
    "node_modules",
    ".venv",
    ".context",
];

/// Does cargo read the staged tree: a source file `#[path]`-mounts it, or
/// a manifest takes a path dependency on a crate staged there (the SDK
/// crates a module-mounting test links)?
///
/// Detected, never hard-coded: the mount is what makes staging a
/// build-order dependency, and which projects have one changes.
///
/// The test is not "the text mentions `target/fluxor`" — it is that a
/// `#[path]` attribute's or a dependency's own relative path, resolved
/// against the file holding it, lands inside *this* checkout's
/// `target/fluxor`. Prose, runtime path joins, and a fixture string in
/// someone's unit test all mention the directory; none of them make cargo
/// read it.
fn mounts_staged_tree(project_root: &Path) -> bool {
    let staged = project_root.join("target/fluxor");
    for entry in walkdir::WalkDir::new(project_root)
        .into_iter()
        .filter_entry(|e| {
            e.depth() == 0
                || !e.file_type().is_dir()
                || !NON_CARGO_DIRS.contains(&e.file_name().to_string_lossy().as_ref())
        })
        .filter_map(std::result::Result::ok)
    {
        if entry.file_type().is_dir() {
            continue;
        }
        let Some(dir) = entry.path().parent() else {
            continue;
        };
        if entry.file_name() == "Cargo.toml" {
            if std::fs::read_to_string(entry.path()).is_ok_and(|text| {
                dependency_paths(&text)
                    .iter()
                    .any(|rel| lexical_join(dir, rel).starts_with(&staged))
            }) {
                return true;
            }
            continue;
        }
        if entry.path().extension().is_none_or(|e| e != "rs") {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(entry.path()) else {
            continue;
        };
        if text
            .lines()
            .filter_map(path_attr_value)
            .any(|rel| lexical_join(dir, rel).starts_with(&staged))
        {
            return true;
        }
    }
    false
}

/// The `path` of every dependency a cargo manifest declares, in any of its
/// dependency tables (`[dependencies]`, `[dev-dependencies]`,
/// `[build-dependencies]`, their `[target.*]` forms and
/// `[workspace.dependencies]`).
fn dependency_paths(manifest: &str) -> Vec<String> {
    const TABLES: [&str; 3] = ["dependencies", "dev-dependencies", "build-dependencies"];
    fn collect(table: Option<&toml::Value>, out: &mut Vec<String>) {
        let Some(deps) = table.and_then(toml::Value::as_table) else {
            return;
        };
        out.extend(
            deps.values()
                .filter_map(|d| d.get("path").and_then(toml::Value::as_str))
                .map(str::to_string),
        );
    }
    let Ok(doc) = toml::from_str::<toml::Value>(manifest) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for t in TABLES {
        collect(doc.get(t), &mut out);
    }
    if let Some(targets) = doc.get("target").and_then(toml::Value::as_table) {
        for cfg in targets.values() {
            for t in TABLES {
                collect(cfg.get(t), &mut out);
            }
        }
    }
    collect(
        doc.get("workspace").and_then(|w| w.get("dependencies")),
        &mut out,
    );
    out
}

/// The literal of a `#[path = "…"]` attribute line, if this is one.
fn path_attr_value(line: &str) -> Option<&str> {
    let rest = line.trim_start().strip_prefix("#[path")?;
    let rest = rest.trim_start().strip_prefix('=')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(&rest[..end])
}

/// Resolve `rel` against `base` textually — `..` pops, `.` is dropped.
/// Lexical, not filesystem: the staged tree may not exist yet, which is
/// precisely the case staging is for.
fn lexical_join(base: &Path, rel: &str) -> PathBuf {
    let mut out = base.to_path_buf();
    for part in rel.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            p => out.push(p),
        }
    }
    out
}

// ── the verbs ───────────────────────────────────────────────────────────

/// Announce a step before running it: a verb stands where a recipe that
/// echoes its commands would, so the command stays visible.
fn step(cmd: &str) {
    println!("\x1b[1;36m+\x1b[0m {cmd}");
}

/// `fluxor build` with no config argument — the lifecycle build.
///
/// Stage (only when the cargo tree mounts `target/fluxor`), build the
/// cargo tree, build the modules. A crate-less project builds modules
/// alone; a module-less project builds cargo alone.
///
/// The tree that builds the CLI ([`crate::tree_cli::is_cli_tree`]) builds
/// everything its publish ships, so `make && make publish` works from any
/// state: first the ABI-surface pin ([`ensure_abi_pin`]), re-running the
/// build under a CLI carrying it when it moved; then the cargo tree and the
/// modules; then every runtime ([`build_runtimes`]), and a record of the
/// sources they were built from, which the publish holds them to.
pub fn build(project_root: &Path, verbose: bool) -> Result<()> {
    let cli_tree = crate::tree_cli::is_cli_tree(project_root);
    if cli_tree {
        ensure_abi_pin(project_root)?;
    }
    // Hashed before anything builds: an edit made while the build runs
    // leaves the record behind the tree, which the publish then refuses.
    let runtime_inputs = if cli_tree {
        Some(crate::store_publish::runtime_inputs_digest(project_root)?)
    } else {
        None
    };

    let _cli = ci::RunningCli::hold();
    let s = shape(project_root);
    let mut did_something = false;

    // Staging comes first and stands alone: a wiped `target/` must
    // re-materialise before anything reads the mount, and the reader is
    // not always cargo — wave's standalone harness crates are reached by
    // a `[ci.test]` script, with no workspace in between.
    if s.mounts_staged {
        step("fluxor sync   (the tree mounts target/fluxor)");
        let staged = crate::store_sync::ensure_synced(&s.project_root)?;
        for line in &staged {
            println!("  {line}");
        }
        did_something = true;
    }

    if let Some((dir, workspace)) = s.cargo_site() {
        // `--all-targets`: the build verb compiles the test and bench targets
        // too. Narrowing it would not save the work, only move it — the
        // unit-test phase of `fluxor ci` builds the same targets over the same
        // site, so in the `make && make ci` sequence the cost is paid either
        // way. Paying it here is what lets `make` alone notice that a test
        // stopped compiling.
        let args: &[&str] = if workspace {
            &["build", "--workspace", "--all-targets"]
        } else {
            &["build", "--all-targets"]
        };
        step(&cargo_label(&s, &dir, args));
        ci::cargo_in(&dir, args).map_err(Error::Config)?;
        did_something = true;
    }

    if s.has_modules {
        step("fluxor modules build --all");
        run_modules_build(&s, verbose)?;
        did_something = true;
    }

    if let Some(inputs) = runtime_inputs {
        build_runtimes(project_root, &inputs)?;
        did_something = true;
    }

    if !did_something {
        println!("nothing to build: no cargo tree and no modules with `[ci].targets`");
    }
    Ok(())
}

/// Set by the build that rebuilt the CLI for a moved ABI-surface pin, to
/// the pin, on the CLI it re-runs under; that CLI must carry it.
const ENV_ABI_PIN_REEXEC: &str = "FLUXOR_ABI_PIN_REEXEC";

/// Bring the ABI-surface pin current before anything builds against it.
///
/// The pin sites are regenerated when stale (`fluxor abi-regen`'s writer).
/// When the tree's pin is not the one compiled into this CLI, the CLI is
/// rebuilt from the tree and the build re-runs under it, once: modules,
/// kernels and the published set all carry the CLI's pin, and a CLI of
/// another epoch would stamp them wrong. Returns when this CLI carries the
/// tree's pin.
fn ensure_abi_pin(root: &Path) -> Result<()> {
    if !crate::abi_pin::has_abi_surface(root) {
        return Ok(());
    }
    let plan = crate::abi_pin::compute(root)?;
    if !plan.stale_sites()?.is_empty() {
        step("fluxor abi-regen");
        plan.write()?;
    }
    let compiled: String = crate::hash::abi_surface_digest()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if plan.digest_hex == compiled {
        return Ok(());
    }
    if std::env::var_os(ENV_ABI_PIN_REEXEC).is_some_and(|v| v == plan.digest_hex.as_str()) {
        return Err(Error::Config(format!(
            "the CLI rebuilt for ABI-surface pin {} carries {}: the tree's pin and the \
             CLI built from it disagree — run `fluxor abi-regen --check`",
            &plan.digest_hex[..12],
            &compiled[..12]
        )));
    }
    println!(
        "ABI-surface pin moved from {} to {}: rebuilding the CLI and building under it",
        &compiled[..12],
        &plan.digest_hex[..12]
    );
    let host = crate::publish::detect_host_target()?;
    step(&format!(
        "cargo build --release -p fluxor-tools --target {host}"
    ));
    crate::tree_cli::build_cli(root, &host)?;
    Err(crate::tree_cli::exec_cli(
        root,
        &host,
        &[(ENV_ABI_PIN_REEXEC, std::ffi::OsStr::new(&plan.digest_hex))],
    ))
}

/// One build `fluxor build` runs to make the runtimes a publish ships.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RuntimeBuild {
    /// `cargo <args>` at the root.
    Cargo(Vec<String>),
    /// `tools/firmware.sh <target>`: a board's kernel image, or a host
    /// token's kernel (the wasm kernel with its browser host files).
    Firmware(String),
}

impl RuntimeBuild {
    fn label(&self) -> String {
        match self {
            RuntimeBuild::Cargo(args) => format!("cargo {}", args.join(" ")),
            RuntimeBuild::Firmware(target) => format!("tools/firmware.sh {target}"),
        }
    }
}

/// What the target catalog says builds the host runtimes: each process
/// host's runtime binary with its cargo features (`[build] runtime_bin`,
/// `[build] cargo_features`), the packages of the host crates beside it
/// (the providers), and, per foreign triple, the host token whose kernel
/// builds for it (`[build] rust_target`).
struct RuntimeRecipes {
    process_bins: Vec<(String, Vec<String>)>,
    host_packages: Vec<String>,
    tokens: Vec<(String, String)>,
}

impl RuntimeRecipes {
    /// The recipes of the CLI this is, over the checkout at `root`.
    fn of_catalog(root: &Path) -> RuntimeRecipes {
        RuntimeRecipes {
            process_bins: ci::process_runtime_builds()
                .into_iter()
                .map(|(_, bin, features)| (bin, features))
                .collect(),
            host_packages: ci::host_crate_packages(root),
            tokens: crate::target::hosts()
                .filter_map(|h| {
                    Some((
                        h.str("build", "rust_target")?.to_string(),
                        h.name.to_string(),
                    ))
                })
                .collect(),
        }
    }
}

/// The builds that make `runtimes` (the publish's enumeration,
/// [`crate::store_publish::runtimes_to_publish`]) on `host`, in order: the
/// release host binaries first, then each kernel, one firmware build per
/// board or host token, one after another (they share cargo's target dirs).
///
/// - the CLI (`fluxor`) builds with the launcher and the rig observers,
///   the binaries `make install` puts on PATH and the rig's search path;
/// - a process host's runtime binary builds with its host's cargo features;
/// - the host crates' binaries (the providers) build in one cargo run;
/// - a runtime of another triple (the wasm kernel and the browser host
///   files beside it) builds through the host token for that triple;
/// - a board kernel image builds through its board id.
///
/// A runtime none of these makes is refused: publish would ship it, and
/// nothing would build it.
fn runtime_builds(
    runtimes: &[crate::store_publish::Runtime],
    host: &str,
    recipes: &RuntimeRecipes,
) -> Result<Vec<RuntimeBuild>> {
    use crate::oci_store::RuntimePlacement;
    let cargo = |args: &[&str]| {
        let mut v: Vec<String> = args.iter().map(|a| (*a).to_string()).collect();
        v.extend(["--target".to_string(), host.to_string()]);
        RuntimeBuild::Cargo(v)
    };
    let mut cli = false;
    let mut process_bins: Vec<&(String, Vec<String>)> = Vec::new();
    let mut packages: Vec<&str> = Vec::new();
    let mut firmware: Vec<String> = Vec::new();
    for (target, name, placement) in runtimes {
        let kernel = match placement {
            RuntimePlacement::Board => Some(target.clone()),
            RuntimePlacement::Release if target != host => Some(
                recipes
                    .tokens
                    .iter()
                    .find(|(triple, _)| triple == target)
                    .map(|(_, token)| token.clone())
                    .ok_or_else(|| {
                        Error::Config(format!(
                            "runtime {target}/{name}: no host target builds for {target}, so \
                             `fluxor build` cannot make it"
                        ))
                    })?,
            ),
            RuntimePlacement::Release => None,
        };
        if let Some(k) = kernel {
            if !firmware.contains(&k) {
                firmware.push(k);
            }
        } else if name == "fluxor" {
            cli = true;
        } else if let Some(bin) = recipes.process_bins.iter().find(|(bin, _)| bin == name) {
            if !process_bins.contains(&bin) {
                process_bins.push(bin);
            }
        } else if recipes.host_packages.iter().any(|p| p == name) {
            packages.push(name);
        } else {
            return Err(Error::Config(format!(
                "runtime {target}/{name}: `fluxor build` has no build for it (it builds the \
                 CLI, each process host's runtime binary and host crates, and the kernels \
                 of the target registry)"
            )));
        }
    }
    let mut out = Vec::new();
    if cli {
        out.push(cargo(&[
            "build",
            "--release",
            "-p",
            "fluxor-tools",
            "-p",
            "fluxor-launcher",
            "-p",
            "fluxor-rig-observers",
        ]));
    }
    for (bin, features) in process_bins {
        let features = features.join(",");
        out.push(cargo(&[
            "build",
            "--release",
            "--bin",
            bin,
            "--no-default-features",
            "--features",
            &features,
        ]));
    }
    packages.dedup();
    if !packages.is_empty() {
        let mut args = vec!["build", "--release", "--bins"];
        for p in &packages {
            args.extend(["-p", *p]);
        }
        out.push(cargo(&args));
    }
    out.extend(firmware.into_iter().map(RuntimeBuild::Firmware));
    Ok(out)
}

/// Build every runtime `fluxor publish` ships for the CLI's tree, then
/// record them with `inputs`, the digest of the sources they were built
/// from ([`crate::store_publish::RUNTIMES_STAMP`]).
fn build_runtimes(root: &Path, inputs: &str) -> Result<()> {
    let identity = crate::publish::require_project_identity(root)?;
    let runtimes = crate::store_publish::runtimes_to_publish(root, &identity)?;
    let host = crate::publish::detect_host_target()?;
    let builds = runtime_builds(&runtimes, &host, &RuntimeRecipes::of_catalog(root))?;
    for b in &builds {
        step(&b.label());
        match b {
            RuntimeBuild::Cargo(args) => {
                let args: Vec<&str> = args.iter().map(String::as_str).collect();
                ci::cargo_in(root, &args).map_err(Error::Config)?;
            }
            RuntimeBuild::Firmware(target) => {
                let status = std::process::Command::new(root.join("tools/firmware.sh"))
                    .arg(target)
                    .current_dir(root)
                    .status()
                    .map_err(|e| Error::Config(format!("tools/firmware.sh: spawn failed: {e}")))?;
                if !status.success() {
                    return Err(Error::Config(format!(
                        "tools/firmware.sh {target} exited {}",
                        status.code().unwrap_or(-1)
                    )));
                }
            }
        }
    }
    let stamp = crate::store_publish::write_runtimes_stamp(root, inputs, &runtimes)?;
    println!(
        "  Runtimes: built {} for publish, recorded in {}",
        runtimes.len(),
        stamp.strip_prefix(root).unwrap_or(&stamp).display()
    );
    Ok(())
}

/// `fluxor test` — `[ci.setup] scripts`, then the cargo unit tests, the
/// integration suites (`tests/harness/`, a root `tests/`) and the
/// `[ci.test] scripts`.
///
/// A project runs whichever of these it has. Every lane is the one the
/// gate runs, from the same definition, and the scripts run through
/// `fluxor ci`'s own setup and project-e2e runners, so `make test` and
/// the gate agree on what "the tests passed" means.
pub fn test(project_root: &Path, _verbose: bool) -> Result<()> {
    let _cli = ci::RunningCli::hold();
    let s = shape(project_root);
    let mut did_something = false;

    // The unit half and the integration half both come from `ci`, which is
    // where the gate reads them too. A lane the gate covers and this verb
    // skips makes `make test` quietly weaker than `make ci`; a lane this verb
    // covers and the gate skips is worse, because then the gate is the weaker
    // of the two. One definition is what rules out both.
    // Setup first, as in the gate: the suites below read what it provides.
    if !s.setup_scripts.is_empty() {
        step(&format!(
            "[ci.setup] scripts: {}",
            s.setup_scripts.join(", ")
        ));
        ci::run_setup_scripts(&s.project_root, &s.setup_scripts, true).map_err(Error::Config)?;
    }

    if let Some((dir, args)) = s.unit_site() {
        let argv: Vec<&str> = args.clone();
        step(&cargo_label(&s, &dir, &argv));
        ci::cargo_in(&dir, &argv).map_err(Error::Config)?;
        did_something = true;
    }

    for (label, dir, args) in s.integration_sites() {
        let argv: Vec<&str> = args.clone();
        step(label);
        ci::cargo_in(&dir, &argv).map_err(Error::Config)?;
        did_something = true;
    }

    if !s.test_scripts.is_empty() {
        step(&format!("[ci.test] scripts: {}", s.test_scripts.join(", ")));
        ci::run_test_scripts(&s.project_root, &s.test_scripts, true).map_err(Error::Config)?;
        did_something = true;
    }

    if !did_something {
        println!("nothing to test: no cargo tree, no tests/harness, no `[ci.test] scripts`");
    }
    Ok(())
}

/// `fluxor lint` — the gate's host-tree lints, for the edit loop.
///
/// `cargo fmt --all -- --check` at the root and one `cargo clippy
/// --all-targets --all-features -- -D warnings` at the cargo site (the
/// host-tools crate, else the workspace root with `--workspace`) where a
/// cargo tree exists, then `fluxor lint hygiene`, always. The gate's other
/// lint phases stay in `fluxor ci`: the module fmt and clippy sweeps over
/// every PIC source and, in the kernel workspace, the per-target clippy
/// matrix.
pub fn lint(project_root: &Path) -> Result<()> {
    let _cli = ci::RunningCli::hold();
    let s = shape(project_root);

    if s.has_cargo {
        // fmt parses, it does not build, so it always runs at the root
        // and covers every member — including a kernel workspace's.
        step("cargo fmt --all -- --check");
        ci::cargo_in(&s.project_root, &["fmt", "--all", "--", "--check"]).map_err(Error::Config)?;
    }
    if let Some((dir, workspace)) = s.cargo_site() {
        let args: &[&str] = if workspace {
            &[
                "clippy",
                "--workspace",
                "--all-targets",
                "--all-features",
                "--",
                "-D",
                "warnings",
            ]
        } else {
            &[
                "clippy",
                "--all-targets",
                "--all-features",
                "--",
                "-D",
                "warnings",
            ]
        };
        step(&cargo_label(&s, &dir, args));
        ci::cargo_in(&dir, args).map_err(Error::Config)?;
    }

    step("fluxor lint hygiene");
    ci::run_hygiene(&s.project_root).map_err(Error::Config)?;
    println!("hygiene clean");
    Ok(())
}

/// `fluxor clean` — module artefacts and the target dir of every cargo
/// workspace the other verbs build in.
pub fn clean(project_root: &Path) -> Result<()> {
    let _cli = ci::RunningCli::hold();
    let s = shape(project_root);

    if s.has_modules {
        step("fluxor modules clean");
        let removed = modules_build::clean(&modules_build::BuildOpts {
            project_root: s.project_root.clone(),
            selector: modules_build::TargetSelector::All,
            out_root: s.project_root.join("target/fluxor"),
            strict: false,
            verbose: false,
            modules: Vec::new(),
        })?;
        println!("  removed {removed} artefact file(s)");
    }
    // Every cargo workspace root the other verbs build in, not just this
    // one. `tests/harness/` declares its own `[workspace]` and is excluded
    // by the root manifest, so a root `cargo clean` cannot reach it — and it
    // is the largest target dir in the tree. A verb that leaves most of the
    // build state behind cannot be used to reach a cold build, which is what
    // clean is for.
    for site in s.cargo_clean_sites() {
        let label = match site.strip_prefix(&s.project_root) {
            Ok(rel) if rel.as_os_str().is_empty() => "cargo clean".to_string(),
            Ok(rel) => format!("cd {} && cargo clean", rel.display()),
            Err(_) => format!("cd {} && cargo clean", site.display()),
        };
        step(&label);
        ci::cargo_in(&site, &["clean"]).map_err(Error::Config)?;
    }
    Ok(())
}

/// Render a cargo invocation the way it would be typed, including the
/// `cd` when it does not run at the project root.
fn cargo_label(s: &Shape, dir: &Path, args: &[&str]) -> String {
    let cmd = format!("cargo {}", args.join(" "));
    match dir.strip_prefix(&s.project_root) {
        Ok(rel) if rel.as_os_str().is_empty() => cmd,
        Ok(rel) => format!("cd {} && {cmd}", rel.display()),
        Err(_) => format!("cd {} && {cmd}", dir.display()),
    }
}

/// `fluxor modules build --all` with the standard's output root, in the
/// lenient mode the developer loop uses (`--strict` is the gate's).
fn run_modules_build(s: &Shape, verbose: bool) -> Result<()> {
    let report = modules_build::run(&modules_build::BuildOpts {
        project_root: s.project_root.clone(),
        selector: modules_build::TargetSelector::All,
        out_root: s.project_root.join("target/fluxor"),
        strict: false,
        verbose,
        modules: Vec::new(),
    })?;
    // An empty report means discovery found no module to build. Say so:
    // printing nothing at all reads as a step that did not run, and the
    // whole point of reporting per-target counts is that the operator can
    // see what the build actually covered.
    if report.per_target.is_empty() {
        println!("  Modules: none — this project has no module tree");
    }
    for tr in &report.per_target {
        println!(
            "  Modules ({}/{}): built {} of {}, up-to-date {}, skipped {}, failed {}",
            tr.target,
            tr.abi,
            tr.built.len(),
            tr.built.len() + tr.up_to_date.len() + tr.skipped.len() + tr.failed.len(),
            tr.up_to_date.len(),
            tr.skipped.len(),
            tr.failed.len(),
        );
        for (name, reason) in &tr.failed {
            eprintln!("  FAILED:  {name} — {reason}");
        }
    }
    if report.ok() {
        return Ok(());
    }
    let failed: Vec<String> = report
        .per_target
        .iter()
        .flat_map(|t| t.failed.iter().map(|(n, _)| format!("{}/{n}", t.target)))
        .collect();
    Err(Error::Module(format!(
        "module build failed: {}",
        failed.join(", ")
    )))
}

// ── `fluxor help --make` ────────────────────────────────────────────────

/// Non-lifecycle targets a project's Makefile defines, each with the
/// first line of the comment block above it as its description.
///
/// `install` is omitted: it is described in the lifecycle block above
/// for the project that ships the CLI, and absent everywhere else.
fn project_targets(project_root: &Path) -> Vec<(String, String)> {
    let Ok(text) = std::fs::read_to_string(project_root.join("Makefile")) else {
        return Vec::new();
    };
    let lifecycle: Vec<&str> = crate::makefile_lint::LIFECYCLE
        .iter()
        .map(|(n, _)| *n)
        .collect();
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    for t in crate::makefile_lint::parse(&text) {
        if lifecycle.contains(&t.name.as_str()) || t.name == "install" {
            continue;
        }
        // Walk back over the contiguous comment block; its first line is
        // the one-line summary a reader wants.
        let mut i = t.line.saturating_sub(1);
        let mut first = String::new();
        while i > 0 && lines[i - 1].trim_start().starts_with('#') {
            first = lines[i - 1]
                .trim_start()
                .trim_start_matches('#')
                .trim()
                .to_string();
            i -= 1;
        }
        out.push((t.name.clone(), first));
    }
    out
}

/// Generate the canonical `make help` block for this checkout.
///
/// A Makefile's `help:` target is `@fluxor help --make`, so the text can
/// never drift from the CLI or fall behind the scripts in the tree: the
/// script list is a directory walk, not a hand-kept list, and the
/// lifecycle lines say what the verbs actually do for *this* shape.
pub fn make_help(project_root: &Path) -> String {
    let s = shape(project_root);
    let mut out = String::new();
    let mut line = |t: &str| {
        out.push_str(t);
        out.push('\n');
    };

    line(&format!("{} lifecycle:", s.name));
    line(&format!("  make build     {}", describe_build(&s)));
    line(&format!("  make test      {}", describe_test(&s)));
    line(&format!("  make lint      {}", describe_lint(&s)));
    line("  make ci        fluxor ci — the full gate (lints, hygiene, tests,");
    line("                 strict module build, lockfile checks)");
    line("  make publish   fluxor publish — publish this project's artifacts");
    line("                 into the local OCI store");
    line(&format!("  make clean     {}", describe_clean(&s)));
    if is_fluxor_itself(&s) {
        line("  make install   one-time bootstrap: build everything, publish it into");
        line("                 the store, install the resolving launcher");
    }

    // Targets beyond the lifecycle set. Read from the Makefile rather
    // than listed here: they are the project's own, and a generated
    // help block that omits them makes them undiscoverable — which is
    // the failure `help` exists to prevent.
    let extra = project_targets(&s.project_root);
    if !extra.is_empty() {
        line("");
        line("Project targets:");
        for (name, desc) in &extra {
            line(&column(&format!("make {name}"), desc));
        }
    }

    line("");
    line("Not make targets (use the CLI directly):");
    for (cmd, desc) in [
        (
            "fluxor modules build [--target …]",
            "PIC modules for one target",
        ),
        ("fluxor modules list", "module inventory"),
        ("fluxor run <config>", "bring-up"),
        ("fluxor update / fluxor sync", "store consumption"),
        ("fluxor build --check <graph>", "graph validation"),
        ("fluxor inspect [subject]", "project / config / store info"),
        ("fluxor store ls", "local OCI store contents"),
    ] {
        line(&column(cmd, desc));
    }
    for name in applet_names(&s.project_root) {
        line(&column(
            &format!("fluxor install {name}"),
            "register the CLI applet",
        ));
        line(&column(&format!("fluxor exec {name} -- <cmd>"), "run it"));
    }

    let scripts = project_scripts(&s.project_root);
    if !scripts.is_empty() {
        line("");
        line("Project scripts (run directly; `(ci)` = wired into `fluxor ci`):");
        let gated = ci_gated_scripts(&s);
        let width = scripts.iter().map(String::len).max().unwrap_or(0);
        for sc in &scripts {
            let mark = if gated.contains(sc) { "  (ci)" } else { "" };
            line(&format!("  {sc:width$}{mark}"));
        }
    }

    line("");
    line(&format!("One-time setup: {}", setup_line(&s)));
    out
}

/// One "  command    description" line of the not-a-make-target block,
/// on the block's column — never closing up to zero spaces when the
/// command overruns it.
fn column(cmd: &str, desc: &str) -> String {
    const COL: usize = 36;
    // Columns are character counts: `…` and `—` are multi-byte, and
    // `len()` would knock the whole block out of alignment.
    let pad = COL.saturating_sub(cmd.chars().count()).max(1);
    format!("  {cmd}{}{desc}", " ".repeat(pad))
}

/// The fluxor checkout is the one that installs the CLI; everyone else
/// consumes it. The discriminator is the tools crate itself: this source
/// file, or a `tools/Cargo.toml` naming the `fluxor-tools` package.
fn is_fluxor_itself(s: &Shape) -> bool {
    s.project_root.join("tools/src/lifecycle.rs").is_file()
        || std::fs::read_to_string(s.project_root.join("tools/Cargo.toml")).is_ok_and(|t| {
            t.contains("name              = \"fluxor-tools\"")
                || t.contains("name = \"fluxor-tools\"")
        })
}

fn describe_build(s: &Shape) -> String {
    let mut parts = Vec::new();
    if s.mounts_staged {
        parts.push("stage target/fluxor".to_string());
    }
    if s.cargo_site().is_some() {
        parts.push("cargo build --all-targets".to_string());
    }
    if s.has_modules {
        parts.push("PIC modules".to_string());
    }
    if crate::tree_cli::is_cli_tree(&s.project_root) {
        parts.push("every runtime publish ships (CLI, host runtimes, kernels)".to_string());
    }
    if parts.is_empty() {
        parts.push("nothing to build".to_string());
    }
    format!("fluxor build — {}", parts.join(" + "))
}

fn describe_test(s: &Shape) -> String {
    let mut parts = Vec::new();
    if s.unit_site().is_some() {
        parts.push("cargo test".to_string());
    }
    // Named by the tree each lane runs in, which is what a reader wants from
    // `make help` — the phase label is the gate's vocabulary, not theirs.
    for (_, dir, _) in s.integration_sites() {
        let rel = dir.strip_prefix(&s.project_root).unwrap_or(&dir);
        parts.push(if rel.as_os_str().is_empty() {
            "tests/".to_string()
        } else {
            rel.display().to_string()
        });
    }
    if !s.test_scripts.is_empty() {
        parts.push("e2e scripts".to_string());
    }
    if parts.is_empty() {
        parts.push("nothing to test".to_string());
    }
    format!("fluxor test — {}", parts.join(" + "))
}

fn describe_lint(s: &Shape) -> String {
    if s.has_cargo {
        "fluxor lint — rustfmt --check + clippy -D warnings + hygiene".to_string()
    } else {
        "fluxor lint — hygiene".to_string()
    }
}

fn describe_clean(s: &Shape) -> String {
    let mut parts = Vec::new();
    if s.has_modules {
        parts.push("module artefacts".to_string());
    }
    if !s.cargo_clean_sites().is_empty() {
        parts.push("cargo clean".to_string());
    }
    if parts.is_empty() {
        parts.push("nothing to clean".to_string());
    }
    format!("fluxor clean — {}", parts.join(" + "))
}

/// The one-time bootstrap line: how *this* checkout gets a `fluxor` on
/// PATH. Never `cargo install` — that shadows the launcher.
fn setup_line(s: &Shape) -> String {
    if is_fluxor_itself(s) {
        return "make install   (builds and publishes everything, installs the launcher)"
            .to_string();
    }
    for candidate in ["deps/fluxor", "../fluxor"] {
        if s.project_root.join(candidate).join("Makefile").is_file() {
            return format!("make -C {candidate} install");
        }
    }
    "make -C ../fluxor install".to_string()
}

/// The applets this project ships: `packaging/applet/<name>/`.
fn applet_names(project_root: &Path) -> Vec<String> {
    crate::packaging::discover(project_root)
        .packages
        .into_iter()
        .filter(|(k, _)| *k == crate::packaging::Kind::Applet)
        .filter_map(|(_, p)| crate::packaging::read_package(&p).ok().map(|b| b.name))
        .collect()
}

/// Every shell and Python script under `tools/` and `scripts/`,
/// recursively, as repo-relative paths. A walk, not a list: a hand-kept
/// list falls behind the tree, and a script it leaves out is invisible.
fn project_scripts(project_root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    for top in ["tools", "scripts"] {
        let dir = project_root.join(top);
        if !dir.is_dir() {
            continue;
        }
        for entry in walkdir::WalkDir::new(&dir)
            .into_iter()
            .filter_entry(|e| {
                e.depth() == 0
                    || !e.file_type().is_dir()
                    || !NON_CARGO_DIRS.contains(&e.file_name().to_string_lossy().as_ref())
            })
            .filter_map(std::result::Result::ok)
        {
            if entry.file_type().is_dir() {
                continue;
            }
            let p = entry.path();
            if p.extension().is_some_and(|e| e == "sh" || e == "py") {
                if let Ok(rel) = p.strip_prefix(project_root) {
                    out.push(rel.to_string_lossy().into_owned());
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Which of those scripts the gate actually runs (`[ci.setup] scripts`,
/// `[ci.test] scripts`, and the scripts a phase runs by name) — the
/// difference between "in the gate" and "advertised as in the gate".
fn ci_gated_scripts(s: &Shape) -> std::collections::BTreeSet<String> {
    let mut paths = Vec::new();
    for glob in s.setup_scripts.iter().chain(&s.test_scripts) {
        ci::expand_glob(&s.project_root, glob, &mut paths);
    }
    paths
        .into_iter()
        .filter_map(|p| {
            p.strip_prefix(&s.project_root)
                .ok()
                .map(|r| r.to_string_lossy().into_owned())
        })
        .chain(ci::runs_kernel_link(&s.project_root).then(|| ci::KERNEL_LINK_SCRIPT.to_string()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `make help` marks the kernel-link phase's build script as gated in
    /// the kernel workspace, where that phase runs it.
    #[test]
    fn the_kernel_link_script_is_marked_gated_in_the_kernel_workspace() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("tools/ sits in the fluxor checkout");
        assert!(ci_gated_scripts(&shape(root)).contains(ci::KERNEL_LINK_SCRIPT));
        let other = tempfile::tempdir().unwrap();
        assert!(
            ci_gated_scripts(&shape(other.path())).is_empty(),
            "a project that is not the kernel workspace runs no kernel-link phase"
        );
    }

    #[test]
    fn a_path_dependency_on_a_staged_crate_is_a_mount() {
        let root = tempfile::tempdir().unwrap();
        let write = |rel: &str, text: &str| {
            let p = root.path().join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        };
        write(
            "Cargo.toml",
            "[package]\nname = \"p\"\nversion = \"0.0.1\"\n\
             [dependencies]\nlocal = { path = \"crates/local\" }\n",
        );
        assert!(
            !mounts_staged_tree(root.path()),
            "a sibling path crate is not the staged tree"
        );
        write(
            "Cargo.toml",
            "[package]\nname = \"p\"\nversion = \"0.0.1\"\n\
             [dev-dependencies]\nfluxor-abi = { path = \"target/fluxor/fluxor-abi\" }\n",
        );
        assert!(
            mounts_staged_tree(root.path()),
            "a dev-dependency staged by sync is"
        );
        write("Cargo.toml", "[workspace]\nmembers = [\"tests/harness\"]\n");
        write(
            "tests/harness/Cargo.toml",
            "[package]\nname = \"h\"\nversion = \"0.0.1\"\n\
             [target.'cfg(unix)'.dependencies]\nfluxor-rt = { path = \"../../target/fluxor/fluxor-rt\" }\n",
        );
        assert!(
            mounts_staged_tree(root.path()),
            "resolved against the manifest that holds it"
        );
    }

    #[test]
    fn path_attr_value_reads_only_real_path_attributes() {
        assert_eq!(
            path_attr_value(r#"    #[path = "../../target/fluxor/x.rs"]"#),
            Some("../../target/fluxor/x.rs")
        );
        // Prose and runtime path joins are not mounts.
        assert_eq!(
            path_attr_value("// The path moves to `../target/fluxor/lib.rs`"),
            None
        );
        assert_eq!(
            path_attr_value(r#"    PathBuf::from(r).join("target/fluxor/x.wasm")"#),
            None
        );
    }

    #[test]
    fn a_mount_counts_only_when_it_lands_in_this_checkouts_staged_tree() {
        let root = Path::new("/p");
        let staged = root.join("target/fluxor");
        // A consumer's `tests/` mount — one level up into target/.
        assert!(lexical_join(
            &root.join("tests"),
            "../target/fluxor/fluxor-abi/src/lib.rs"
        )
        .starts_with(&staged));
        // wave/spectra's `tests/harness/src/lib.rs` shape — three levels up.
        assert!(lexical_join(
            &root.join("tests/harness/src"),
            "../../../target/fluxor/fluxor-abi/src/lib.rs"
        )
        .starts_with(&staged));
        // fluxor's own `tools/src/hygiene.rs` carries that exact literal
        // inside a test fixture string; three levels up from `tools/src`
        // escapes the checkout entirely, so it is not a mount here.
        assert!(!lexical_join(
            &root.join("tools/src"),
            "../../../target/fluxor/fluxor-abi/src/lib.rs"
        )
        .starts_with(&staged));
    }

    /// Every lane `fluxor test` runs, `fluxor ci` runs too.
    ///
    /// The two read one definition, so this holds by construction rather than
    /// by both being edited together. It is asserted over the shapes the fleet
    /// actually has, because a divergence between the two is invisible from
    /// either side alone.
    #[test]
    fn the_test_verb_never_runs_a_lane_the_gate_skips() {
        let root = PathBuf::from("/p");
        let shapes = [
            ("crate-less, harness only", false, None, true, false),
            (
                "root workspace with integration tests",
                true,
                None,
                false,
                true,
            ),
            ("root workspace, no tests dir", true, None, false, false),
            (
                "host-tools sub-crate",
                true,
                Some(root.join("tools")),
                true,
                true,
            ),
        ];
        for (what, has_cargo, host_tools, has_harness, has_root_tests) in shapes {
            let s = Shape {
                project_root: root.clone(),
                name: "p".into(),
                has_cargo,
                host_tools: host_tools.clone(),
                has_modules: false,
                mounts_staged: false,
                setup_scripts: Vec::new(),
                test_scripts: Vec::new(),
                has_root_tests,
                has_harness_crate: has_harness,
            };
            assert_eq!(
                s.unit_site(),
                ci::unit_site_for(&root, host_tools.as_deref(), has_cargo),
                "{what}: the verb's unit lane must be the gate's"
            );
            assert_eq!(
                s.integration_sites(),
                ci::integration_sites_for(
                    &root,
                    host_tools.as_deref(),
                    has_cargo,
                    has_harness,
                    has_root_tests
                ),
                "{what}: the verb's integration lanes must be the gate's"
            );
        }
    }

    /// A root package's `tests/` is swept, because the unit lane cannot reach
    /// it: naming `--lib --bins` turns cargo's default target selection off,
    /// so integration tests are excluded there by construction.
    #[test]
    fn a_root_packages_integration_tests_are_swept_by_a_lane_of_their_own() {
        let root = PathBuf::from("/p");
        let unit = ci::unit_site_for(&root, None, true).expect("a cargo root has a unit lane");
        assert!(
            unit.1.contains(&"--lib") && unit.1.contains(&"--bins"),
            "the unit lane selects target kinds, which is why the sweep exists"
        );
        let lanes = ci::integration_sites_for(&root, None, true, false, true);
        assert_eq!(
            lanes.len(),
            1,
            "a root `tests/` with no harness still needs one lane"
        );
        assert_eq!(lanes[0].1, root);
        assert!(lanes[0].2.contains(&"--tests"));

        // A host-tools crate means the root cannot build on the host, so
        // sweeping it would fail for that reason rather than for a test's.
        assert!(
            ci::integration_sites_for(&root, Some(&root.join("tools")), true, false, true)
                .is_empty(),
            "the root sweep must not run when the root is not host-buildable"
        );
    }

    /// A sub-workspace that declares its own `[workspace]` is invisible to the
    /// root `cargo clean`, so `clean` has to name it. `tests/harness/` is that
    /// shape and holds the largest target dir in the tree.
    #[test]
    fn clean_reaches_the_harness_sub_workspace_and_the_root() {
        let dir = std::env::temp_dir().join(format!(
            "fluxor-clean-sites-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("tests/harness")).unwrap();
        std::fs::create_dir_all(dir.join("tools")).unwrap();
        std::fs::write(dir.join("Cargo.toml"), "[workspace]\nmembers = []\n").unwrap();
        // A member crate: shares the root target dir, so it is NOT a site.
        std::fs::write(dir.join("tools/Cargo.toml"), "[package]\nname = \"t\"\n").unwrap();
        // A sub-workspace: owns its own target dir, so it IS a site.
        std::fs::write(
            dir.join("tests/harness/Cargo.toml"),
            "[workspace]\n[package]\nname = \"h\"\n",
        )
        .unwrap();

        let s = Shape {
            project_root: dir.clone(),
            name: "p".into(),
            has_cargo: true,
            host_tools: Some(dir.join("tools")),
            has_modules: false,
            mounts_staged: false,
            setup_scripts: Vec::new(),
            test_scripts: Vec::new(),
            has_root_tests: true,
            has_harness_crate: true,
        };

        let sites = s.cargo_clean_sites();
        assert_eq!(
            sites,
            vec![dir.join("tests/harness"), dir.clone()],
            "the sub-workspace, then the root whose target dir holds the staged \
             SDK crates the sub-workspace depends on, and not the member crate"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A crate-less project (quantum's shape: no root manifest, standalone
    /// host crates under `tools/`) still has build state, and clean still owes
    /// it, even though no cargo site sits above those crates.
    #[test]
    fn clean_reaches_standalone_tools_crates_without_a_root_workspace() {
        let dir = std::env::temp_dir().join(format!(
            "fluxor-clean-sites-standalone-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        for c in ["ci", "wire_lint"] {
            std::fs::create_dir_all(dir.join("tools").join(c)).unwrap();
            std::fs::write(
                dir.join("tools").join(c).join("Cargo.toml"),
                format!("[package]\nname = \"{c}\"\n"),
            )
            .unwrap();
        }

        let s = Shape {
            project_root: dir.clone(),
            name: "q".into(),
            has_cargo: false,
            host_tools: None,
            has_modules: true,
            mounts_staged: false,
            setup_scripts: Vec::new(),
            test_scripts: vec!["tools/ci/host_crates.sh".into()],
            has_root_tests: false,
            has_harness_crate: false,
        };

        assert_eq!(
            s.cargo_clean_sites(),
            vec![dir.join("tools/ci"), dir.join("tools/wire_lint")],
            "each standalone host crate owns a target dir"
        );
        assert_eq!(
            describe_clean(&s),
            "fluxor clean — module artefacts + cargo clean",
            "`make help` names the cargo clean a crate-less project still runs"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cargo_site_prefers_the_host_tools_crate_over_the_root() {
        let root = PathBuf::from("/p");
        let s = Shape {
            project_root: root.clone(),
            name: "p".into(),
            has_cargo: true,
            host_tools: Some(root.join("tools")),
            has_modules: false,
            mounts_staged: false,
            setup_scripts: Vec::new(),
            test_scripts: Vec::new(),
            has_root_tests: false,
            has_harness_crate: false,
        };
        assert_eq!(s.cargo_site(), Some((root.join("tools"), false)));
    }

    #[test]
    fn cargo_site_is_the_workspace_root_without_a_host_tools_crate() {
        let root = PathBuf::from("/p");
        let s = Shape {
            project_root: root.clone(),
            name: "p".into(),
            has_cargo: true,
            host_tools: None,
            has_modules: false,
            mounts_staged: false,
            setup_scripts: Vec::new(),
            test_scripts: Vec::new(),
            has_root_tests: false,
            has_harness_crate: false,
        };
        assert_eq!(s.cargo_site(), Some((root, true)));
    }

    #[test]
    fn cargo_site_is_absent_for_a_crate_less_project() {
        let s = Shape {
            project_root: PathBuf::from("/p"),
            name: "p".into(),
            has_cargo: false,
            host_tools: None,
            has_modules: true,
            mounts_staged: false,
            setup_scripts: Vec::new(),
            test_scripts: vec!["tools/e2e/*.sh".into()],
            has_root_tests: false,
            has_harness_crate: false,
        };
        assert_eq!(s.cargo_site(), None);
        assert_eq!(describe_build(&s), "fluxor build — PIC modules".to_string());
        assert_eq!(describe_test(&s), "fluxor test — e2e scripts".to_string());
        assert_eq!(describe_clean(&s), "fluxor clean — module artefacts");
        let bare = Shape {
            has_modules: false,
            ..s
        };
        assert_eq!(describe_clean(&bare), "fluxor clean — nothing to clean");
    }

    /// A project whose ONLY cargo tree is `tests/harness/` must still have it
    /// tested by the verb.
    ///
    /// This is wave's shape: no root manifest, host crates each declaring
    /// their own `[workspace]`, so `cargo_site()` is `None` and the harness is
    /// invisible to every other lane. `fluxor ci` runs it regardless,
    /// and a verb that skipped what the gate covers would make `make test`
    /// green over hundreds of unrun integration tests — which is the one thing
    /// a lifecycle verb must never be.
    #[test]
    fn a_harness_only_project_still_gets_a_test_lane() {
        let s = Shape {
            project_root: PathBuf::from("/p"),
            name: "p".into(),
            has_cargo: false,
            host_tools: None,
            has_modules: true,
            mounts_staged: false,
            setup_scripts: Vec::new(),
            test_scripts: Vec::new(),
            has_root_tests: false,
            has_harness_crate: true,
        };
        assert_eq!(s.cargo_site(), None, "no cargo tree reaches the harness");
        assert_eq!(
            describe_test(&s),
            "fluxor test — tests/harness".to_string(),
            "the harness lane must be announced, or `make help` under-describes \
             what `make test` runs"
        );
    }

    #[test]
    fn cargo_label_shows_the_cd_only_when_it_leaves_the_root() {
        let root = PathBuf::from("/p");
        let s = Shape {
            project_root: root.clone(),
            name: "p".into(),
            has_cargo: true,
            host_tools: None,
            has_modules: false,
            mounts_staged: false,
            setup_scripts: Vec::new(),
            test_scripts: Vec::new(),
            has_root_tests: false,
            has_harness_crate: false,
        };
        assert_eq!(cargo_label(&s, &root, &["test"]), "cargo test");
        assert_eq!(
            cargo_label(&s, &root.join("tools"), &["test"]),
            "cd tools && cargo test"
        );
    }

    #[test]
    fn make_help_uses_store_vocabulary_and_lists_scripts() {
        let dir =
            std::env::temp_dir().join(format!("fluxor-lifecycle-help-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("tools/e2e")).unwrap();
        std::fs::create_dir_all(dir.join("scripts")).unwrap();
        std::fs::write(dir.join("fluxor.toml"), "[project]\nname = \"demo\"\n").unwrap();
        std::fs::write(dir.join("tools/e2e/graph.sh"), "#!/bin/bash\n").unwrap();
        std::fs::write(dir.join("scripts/bringup.sh"), "#!/bin/bash\n").unwrap();

        let text = make_help(&dir);
        assert!(text.starts_with("demo lifecycle:"), "{text}");
        assert!(!text.to_lowercase().contains("registry"), "{text}");
        assert!(text.contains("local OCI store"), "{text}");
        assert!(text.contains("tools/e2e/graph.sh"), "{text}");
        assert!(text.contains("scripts/bringup.sh"), "{text}");
        assert!(text.contains("One-time setup:"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }
    /// Project targets are read from the Makefile, so a project's own
    /// additions cannot be missing from generated help — the failure
    /// `help` exists to prevent. The summary is the FIRST line of the
    /// comment block above the target, so an author controls it.
    #[test]
    fn project_targets_reads_extras_with_their_first_comment_line() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("Makefile"),
            "build:\n\tfluxor build\n\n             # stage the shadow files\n             #\n             # a second paragraph nobody wants in help\n             shadow-add:\n\t@git shadow add -f\n\n             install:\n\tcargo install\n",
        )
        .unwrap();
        let got = project_targets(dir.path());
        assert_eq!(
            got,
            vec![(
                "shadow-add".to_string(),
                "stage the shadow files".to_string()
            )],
            "lifecycle and install are omitted; the extra keeps its first comment line"
        );
    }

    /// Every runtime the publish enumerates has its build, host binaries
    /// first, then one firmware build per board or host token; a runtime of
    /// another triple builds through the host token for that triple, and a
    /// runtime nothing builds is refused.
    #[test]
    fn every_published_runtime_has_its_build() {
        use super::{runtime_builds, RuntimeBuild, RuntimeRecipes};
        use crate::oci_store::RuntimePlacement::{Board, Release};
        let host = "x86_64-unknown-hostos";
        let browser = "wasm32-unknown-unknown";
        let recipes = RuntimeRecipes {
            process_bins: vec![("fluxor-node".into(), vec!["host-node".into()])],
            host_packages: vec![
                "fluxor-provider-eth".into(),
                "fluxor-provider-net".into(),
                "fluxor-host-lane".into(),
            ],
            tokens: vec![(browser.into(), "wasm".into())],
        };
        let r = |t: &str, n: &str, p| (t.to_string(), n.to_string(), p);
        let runtimes = vec![
            r(host, "fluxor-node", Release),
            r(host, "fluxor-provider-eth", Release),
            r(host, "fluxor-provider-net", Release),
            r(browser, "runtime.html", Release),
            r(browser, "fluxor.wasm", Release),
            r(host, "fluxor", Release),
            r("pi5", "firmware.elf", Board),
            r("pi5", "firmware.bin", Board),
            r("pico2w", "firmware.elf", Board),
        ];
        let got = runtime_builds(&runtimes, host, &recipes).unwrap();
        let labels: Vec<String> = got.iter().map(RuntimeBuild::label).collect();
        assert_eq!(
            labels,
            vec![
                format!(
                    "cargo build --release -p fluxor-tools -p fluxor-launcher -p \
                     fluxor-rig-observers --target {host}"
                ),
                format!(
                    "cargo build --release --bin fluxor-node --no-default-features --features \
                     host-node --target {host}"
                ),
                format!(
                    "cargo build --release --bins -p fluxor-provider-eth -p fluxor-provider-net \
                     --target {host}"
                ),
                "tools/firmware.sh wasm".to_string(),
                "tools/firmware.sh pi5".to_string(),
                "tools/firmware.sh pico2w".to_string(),
            ]
        );

        let err = runtime_builds(&[r(host, "mystery", Release)], host, &recipes)
            .unwrap_err()
            .to_string();
        assert!(err.contains("mystery"), "{err}");
        let err = runtime_builds(
            &[r("riscv64gc-unknown-none-elf", "k", Release)],
            host,
            &recipes,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("riscv64gc-unknown-none-elf"), "{err}");
    }

    /// The build plan is drawn from the publish's own enumeration: for this
    /// checkout, every board kernel and the wasm kernel publish ships has a
    /// firmware build, and the CLI a cargo one.
    #[test]
    fn the_checkouts_publish_set_is_what_the_build_makes() {
        use super::{runtime_builds, RuntimeBuild, RuntimeRecipes};
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let identity = crate::publish::require_project_identity(&root).unwrap();
        let runtimes = crate::store_publish::runtimes_to_publish(&root, &identity).unwrap();
        let host = crate::publish::detect_host_target().unwrap();
        let builds = runtime_builds(&runtimes, &host, &RuntimeRecipes::of_catalog(&root)).unwrap();
        for (target, name, placement) in &runtimes {
            if *placement == crate::oci_store::RuntimePlacement::Board {
                assert!(
                    builds.contains(&RuntimeBuild::Firmware(target.clone())),
                    "{target}/{name}: {builds:?}"
                );
            }
        }
        assert!(
            builds.contains(&RuntimeBuild::Firmware("wasm".to_string())),
            "{builds:?}"
        );
        assert!(
            builds.iter().any(|b| b.label().contains("-p fluxor-tools")),
            "{builds:?}"
        );
    }
}
