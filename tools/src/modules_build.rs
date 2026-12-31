//! `fluxor modules build` — orchestrate the PIC / wasm module build.
//!
//! In-process discovery + compile + pack pipeline.
//!
//! Output layout:
//!
//! ```text
//! <out>/<abi>/modules/<name>.{o,elf,fmod}      (PIC module ABIs)
//! <out>/<abi>/modules/<name>.{wasm,fmod}       (wasm32)
//! ```
//!
//! `<out>` defaults to `<project_root>/target/fluxor`. The flat
//! `<project_root>/target/<silicon>/` layout is selected by passing
//! `--out target`.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::SystemTime;

use crate::error::{Error, Result};
use crate::modules::{pack_fmod, pack_fmod_wasm};

mod sdk_rlibs;

/// Per-ABI compile recipe — target triple, extra rustflags, and linker
/// invocation. One recipe per buildable module ABI
/// (`crate::runtime_abi::ABIS`); every runtime that loads the ABI loads
/// the same bytes.
#[derive(Debug, Clone)]
struct AbiSpec {
    abi_id: &'static str,
    /// `rustc --target` triple for module compilation.
    module_target: &'static str,
    /// Extra `rustc` flags appended after the standard `-O -C
    /// relocation-model=pie` flags. Empty for most targets.
    extra_rustflags: &'static [&'static str],
    /// Linker invocation. `None` selects the wasm path (cdylib
    /// crate-type, no separate linker step).
    linker: Option<LinkerSpec>,
}

#[derive(Debug, Clone)]
struct LinkerSpec {
    /// First argv of the linker process, e.g. `"arm-none-eabi-ld"` or
    /// `"rust-lld"`.
    program: &'static str,
    /// Flavor argument prepended (e.g. `-flavor gnu` for `rust-lld`).
    flavor: Option<&'static str>,
}

const ABI_SPECS: &[AbiSpec] = &[
    AbiSpec {
        abi_id: "thumbv6m",
        module_target: "thumbv6m-none-eabi",
        extra_rustflags: &[],
        linker: Some(LinkerSpec {
            program: "arm-none-eabi-ld",
            flavor: None,
        }),
    },
    AbiSpec {
        abi_id: "thumbv8m",
        // Soft-float, though the kernel is `eabihf`: see `module_target` in
        // targets/silicon/rp2350.toml.
        module_target: "thumbv8m.main-none-eabi",
        extra_rustflags: &[],
        linker: Some(LinkerSpec {
            program: "arm-none-eabi-ld",
            flavor: None,
        }),
    },
    AbiSpec {
        abi_id: "aarch64",
        // The ABI floor: AES + SHA2 + NEON, so the inline-asm crypto
        // paths in `crates/fluxor-sdk/src/crypto/aes_gcm.rs` activate.
        //
        // `-strict-align`: `aarch64-unknown-none` assumes the MMU may be
        // off, where every access is Device memory and an unaligned one
        // faults, so by default LLVM never emits one — a struct copy it
        // cannot prove aligned becomes a call to memcpy, a word read from a
        // byte slice a chain of byte loads. Module code never runs that
        // way: on the Pi 5 and on QEMU virt the kernel enables the MMU, with
        // alignment checking off, before any module is loaded
        // (`arch/aarch64/boot_mmu.rs`), and under a process host's runtime a module is
        // ordinary user memory. Device memory reaches a module only through
        // BAR, device-window or peripheral addresses, which drivers touch
        // with aligned scalar volatile accesses — the compiler knows their
        // alignment either way. Allowed unaligned access, a struct copy or a
        // word read from a byte slice is one load and one store.
        module_target: "aarch64-unknown-none",
        extra_rustflags: &["-C", "target-feature=+aes,+sha2,+neon,-strict-align"],
        linker: Some(LinkerSpec {
            program: "rust-lld",
            flavor: Some("gnu"),
        }),
    },
    AbiSpec {
        abi_id: "wasm32",
        module_target: "wasm32-unknown-unknown",
        // wasm modules build as cdylib with `-C opt-level=z -C
        // strip=symbols`. Added below in `compile_module_wasm`.
        extra_rustflags: &[],
        linker: None,
    },
];

fn abi_spec(abi: &str) -> Option<&'static AbiSpec> {
    ABI_SPECS.iter().find(|s| s.abi_id == abi)
}

/// Resolve a user-supplied module-build target name to the module ABI
/// its artefacts are built for, via the `targets/` registry.
///
/// Module builds take silicon and host ids only: a board name is a
/// level error (build the board's silicon instead). Every target that
/// shares an ABI shares its artefacts (`crate::runtime_abi`).
pub fn resolve_abi(target: &str, project_root: &Path) -> Result<String> {
    let desc = crate::target::load_target(target, project_root)?;
    if let Some(board) = &desc.board_id {
        return Err(Error::Config(format!(
            "'{board}' is a board id; module builds take silicon and host ids only \
             (use `--target {}`)",
            desc.id
        )));
    }
    Ok(desc.module_abi().to_string())
}

/// Caller-facing build options.
#[derive(Debug, Clone)]
pub struct BuildOpts {
    pub project_root: PathBuf,
    pub selector: TargetSelector,
    pub out_root: PathBuf,
    pub strict: bool,
    pub verbose: bool,
    /// Build only these modules (`--module`): a module type, which takes
    /// every variant of it, or one variant's artefact name
    /// (`<type>-<variant>`). Empty builds every module.
    pub modules: Vec<String>,
}

impl BuildOpts {
    /// Whether `--module` selects `cand`.
    fn selects(&self, cand: &Candidate) -> bool {
        self.modules.is_empty()
            || self
                .modules
                .iter()
                .any(|m| *m == cand.name || *m == cand.embed_name)
    }
}

#[derive(Debug, Clone)]
pub enum TargetSelector {
    /// Build for a single target. Resolved via `resolve_abi`.
    One(String),
    /// Build for every target listed in `fluxor.toml::[ci].targets`.
    All,
}

/// Result of a build run. Aggregates per-target outcomes; one
/// `TargetReport` per selected target.
#[derive(Debug, Default)]
pub struct BuildReport {
    pub per_target: Vec<TargetReport>,
}

impl BuildReport {
    pub fn ok(&self) -> bool {
        self.per_target.iter().all(|t| t.failed.is_empty())
    }
}

#[derive(Debug)]
pub struct TargetReport {
    pub target: String,
    pub abi: String,
    pub built: Vec<String>,
    pub up_to_date: Vec<String>,
    pub skipped: Vec<(String, String)>,
    pub failed: Vec<(String, String)>,
}

/// Discovered module candidate.
#[derive(Debug, Clone)]
struct Candidate {
    /// Artifact name — the `.fmod`/`.o`/`.elf` filename stem. For a
    /// variant candidate this carries the `-<variant>` suffix (default
    /// variant stays unsuffixed); the suffix exists ONLY here.
    name: String,
    /// Name embedded in the fmod header — always the base module type.
    /// Graphs bind by `fnv1a(type_name)`, so this must never carry a
    /// variant suffix.
    embed_name: String,
    dir: PathBuf,
    entry: PathBuf,
    manifest: PathBuf,
    /// The module's, or the variant's own where its row states some.
    hardware_targets: Vec<String>,
    /// 1 (Source) / 2 (Transformer) / 3 (Sink) / 4 (EventHandler), from
    /// the manifest's `type`; Transformer when it names none.
    type_id: u8,
    /// Rust edition passed to `rustc --edition`. Defaults to "2021";
    /// 2024 is blocked on the SDK adopting `#[unsafe(no_mangle)]`.
    edition: String,
    /// `[[variant]]` name this candidate builds, if any. Drives the
    /// embedded-manifest port filtering in `pack_fmod`.
    variant: Option<String>,
    /// `--cfg feature="…"` flags for this candidate (the variant's
    /// feature set). Empty for non-variant modules — they get no
    /// feature cfg arguments at all.
    features: Vec<String>,
    /// Accepted values for `--check-cfg=cfg(feature, values(…))`: the
    /// union of every variant's features plus the `host-test` cfg.
    /// Only populated (and only emitted) for variant
    /// candidates.
    check_cfg_features: Vec<String>,
    /// `[build] wasm_opt_level` from the manifest — per-module rustc
    /// `opt-level` for the wasm target. `None` keeps the default.
    wasm_opt_level: Option<String>,
    /// `[build] opt_level` from the manifest — per-module rustc
    /// `opt-level` for a native target. `None` keeps the default.
    opt_level: Option<String>,
    /// `[build] wasm_target_features` — wasm features the module compiles
    /// with. Empty compiles for the baseline.
    wasm_target_features: Vec<String>,
    /// `[host_provider]`: a host provider realises the module. Inventoried,
    /// never built — it has no source of its own.
    host_provider: bool,
}

#[derive(serde::Deserialize)]
struct ManifestRaw {
    #[serde(default)]
    hardware_targets: Option<Vec<String>>,
    /// Refused: `[host_provider]` declares a module with no entry file.
    #[serde(default)]
    builtin: Option<toml::Value>,
    /// `[host_provider]`: a host provider realises the module, so the
    /// directory carries no entry file and there is nothing to build.
    #[serde(default)]
    host_provider: Option<toml::Value>,
    #[serde(default, rename = "type")]
    type_str: Option<String>,
    #[serde(default)]
    entry: Option<String>,
    #[serde(default)]
    edition: Option<String>,
    #[serde(default)]
    variant: Option<Vec<VariantRaw>>,
    #[serde(default)]
    build: Option<BuildRaw>,
}

/// Raw `[build]` table as discovery sees it — only the key the build
/// itself consumes. Full validation shares
/// `manifest::validate_wasm_opt_level` with the manifest parse.
#[derive(serde::Deserialize, Default)]
struct BuildRaw {
    #[serde(default)]
    wasm_opt_level: Option<String>,
    #[serde(default)]
    opt_level: Option<String>,
    #[serde(default)]
    wasm_target_features: Vec<String>,
}

/// Raw `[[variant]]` row as discovery sees it. Full validation
/// (omit_ports vs declared ports, name syntax) lives in
/// `Manifest::from_toml_for_target`; discovery checks only what it
/// needs to expand candidates correctly. Unknown keys are rejected
/// here too (matching `TomlVariant`) so a typo'd row fails at
/// discovery instead of after the compile, at pack.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct VariantRaw {
    name: String,
    #[serde(default)]
    features: Vec<String>,
    #[serde(default)]
    default: bool,
    /// The targets this variant is built for, a part of the module's; the
    /// module's where the key is left out.
    #[serde(default)]
    hardware_targets: Option<Vec<String>>,
    /// `omit_ports` and `omit_capabilities`, checked against the declared
    /// ports and capabilities by `Manifest::from_toml_for_target`;
    /// discovery only admits the keys.
    #[serde(default, rename = "omit_ports")]
    _omit_ports: Vec<String>,
    #[serde(default, rename = "omit_capabilities")]
    _omit_capabilities: Vec<String>,
    /// `[variant.capacities]`, resolved and checked by
    /// `Manifest::from_toml_for_target`; discovery only admits the key.
    #[serde(default, rename = "capacities")]
    _capacities: Option<toml::Value>,
    /// `[variant.ports.<name>.facts]`, parsed and checked by
    /// `Manifest::from_toml_for_target`; discovery only admits the key.
    #[serde(default, rename = "ports")]
    _ports: Option<toml::Value>,
}

/// Editions `rustc` accepts. Kept explicit so a manifest typo
/// fails discovery loudly instead of surfacing as an opaque rustc error.
const SUPPORTED_EDITIONS: &[&str] = &["2015", "2018", "2021", "2024"];

/// Every module the project declares, buildable or not — the
/// inventory `fluxor modules list` reports.
fn discover_all(project_root: &Path) -> Result<Vec<Candidate>> {
    let mut out = Vec::new();
    for dir in crate::manifest::module_layers(project_root) {
        let root = project_root.join(dir);
        if !root.is_dir() {
            continue;
        }
        for entry in walkdir::WalkDir::new(&root)
            .min_depth(2)
            .max_depth(3)
            .into_iter()
            .filter_map(std::result::Result::ok)
        {
            if entry.file_name() != "manifest.toml" {
                continue;
            }
            let manifest = entry.path().to_path_buf();
            let dir = manifest
                .parent()
                .ok_or_else(|| Error::Module(format!("orphan manifest: {}", manifest.display())))?
                .to_path_buf();
            let name = dir
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or_else(|| Error::Module(format!("unreadable module dir: {}", dir.display())))?
                .to_string();
            // `-` separates a type from its variant in an artefact name
            // (`<type>-<variant>`), so a type name never carries one: that is
            // what lets a pin named `T-<v>` be read as a variant of `T` alone.
            if name.contains('-') {
                return Err(Error::Module(format!(
                    "{}: module directory '{name}' names a type with `-`, which separates a \
                     type from its variant in artefact names; rename it (`_` is allowed)",
                    dir.display()
                )));
            }
            let raw_text = std::fs::read_to_string(&manifest).map_err(Error::from)?;
            let raw: ManifestRaw = toml::from_str(&raw_text)
                .map_err(|e| Error::Module(format!("{}: {e}", manifest.display())))?;
            if raw.builtin.is_some() {
                return Err(Error::Module(format!(
                    "{}: `builtin` is no manifest key: a module is code (a `.fmod`) or a \
                     host provider's, which `[host_provider]` declares",
                    manifest.display()
                )));
            }
            let host_provider = raw.host_provider.is_some();
            let entry_rel = raw.entry.unwrap_or_else(|| "mod.rs".to_string());
            let entry = dir.join(&entry_rel);
            let type_id = resolve_type_id(raw.type_str.as_deref())
                .map_err(|e| Error::Module(format!("{}: {e}", manifest.display())))?;
            let edition = raw.edition.unwrap_or_else(|| "2021".to_string());
            if !SUPPORTED_EDITIONS.contains(&edition.as_str()) {
                return Err(Error::Module(format!(
                    "{}: unsupported edition {edition:?} (expected one of {SUPPORTED_EDITIONS:?})",
                    manifest.display()
                )));
            }
            let hardware_targets = raw.hardware_targets.unwrap_or_default();
            let build = raw.build.unwrap_or_default();
            let wasm_opt_level = build.wasm_opt_level;
            let opt_level = build.opt_level;
            for level in [&wasm_opt_level, &opt_level].into_iter().flatten() {
                crate::manifest::validate_wasm_opt_level(level)
                    .map_err(|e| Error::Module(format!("{}: {e}", manifest.display())))?;
            }
            let wasm_target_features = build.wasm_target_features;
            crate::manifest::validate_wasm_target_features(&wasm_target_features)
                .map_err(|e| Error::Module(format!("{}: {e}", manifest.display())))?;
            match raw.variant {
                None => out.push(Candidate {
                    name: name.clone(),
                    embed_name: name,
                    dir: dir.clone(),
                    entry,
                    manifest,
                    hardware_targets,
                    type_id,
                    edition,
                    variant: None,
                    features: Vec::new(),
                    check_cfg_features: Vec::new(),
                    wasm_opt_level: wasm_opt_level.clone(),
                    opt_level: opt_level.clone(),
                    wasm_target_features: wasm_target_features.clone(),
                    host_provider,
                }),
                Some(variants) => {
                    // Expansion-level validation only; the full table
                    // check (omit_ports, name syntax) runs in
                    // `Manifest::from_toml_for_target` at pack time.
                    let defaults = variants.iter().filter(|v| v.default).count();
                    if defaults != 1 {
                        return Err(Error::Module(format!(
                            "{}: [[variant]] table needs exactly one `default = true` \
                             entry (found {defaults})",
                            manifest.display()
                        )));
                    }
                    // `--check-cfg` accepted values: union of every
                    // variant's features + the `host-test` cfg the SDK
                    // dual-build uses.
                    let mut all: Vec<String> = variants
                        .iter()
                        .flat_map(|v| v.features.iter().cloned())
                        .collect();
                    all.push(HOST_TEST_FEATURE.to_string());
                    all.sort();
                    all.dedup();
                    for v in &variants {
                        // A variant's own targets decide which shelves it is
                        // on: an empty or a wrong list is refused here, by the
                        // manifest's own rule, before anything is built.
                        if v.hardware_targets.is_some() {
                            crate::manifest::module_hardware_targets(&hardware_targets)
                                .and_then(|module| {
                                    crate::manifest::variant_hardware_targets(
                                        &v.name,
                                        v.default,
                                        v.hardware_targets.as_deref(),
                                        module,
                                    )
                                })
                                .map_err(|e| {
                                    Error::Module(format!("{}: {e}", manifest.display()))
                                })?;
                        }
                        let artifact = crate::module_resolver::artifact_name(
                            &name,
                            (!v.default).then_some(v.name.as_str()),
                        );
                        out.push(Candidate {
                            name: artifact,
                            embed_name: name.clone(),
                            dir: dir.clone(),
                            entry: entry.clone(),
                            manifest: manifest.clone(),
                            hardware_targets: v
                                .hardware_targets
                                .clone()
                                .unwrap_or_else(|| hardware_targets.clone()),
                            type_id,
                            edition: edition.clone(),
                            variant: Some(v.name.clone()),
                            features: v.features.clone(),
                            check_cfg_features: all.clone(),
                            wasm_opt_level: wasm_opt_level.clone(),
                            opt_level: opt_level.clone(),
                            wasm_target_features: wasm_target_features.clone(),
                            host_provider,
                        });
                    }
                }
            }
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    // Artifact names must be unique across the whole set: a variant
    // suffix (`<module>-<variant>`) can collide with another module
    // DIRECTORY of that literal name, and both would race for the same
    // `<name>.fmod` in out_dir — whichever built last would win.
    for pair in out.windows(2) {
        if pair[0].name == pair[1].name {
            return Err(Error::Module(format!(
                "artifact name collision: '{}.fmod' is produced by both {} and {} — \
                 rename the variant or the module",
                pair[0].name,
                pair[0].manifest.display(),
                pair[1].manifest.display()
            )));
        }
    }
    Ok(out)
}

/// The buildable subset of the inventory: a `[host_provider]` manifest
/// declares a module a host provider realises, with no source of its own,
/// so the build, fmt, and clippy sweeps never see it.
fn discover(project_root: &Path) -> Result<Vec<Candidate>> {
    Ok(discover_all(project_root)?
        .into_iter()
        .filter(|c| !c.host_provider)
        .collect())
}

/// The feature the SDK dual-build gates on: set when module sources are
/// compiled into the host test harness, absent in a PIC build. Every module
/// may name it, so it is always an accepted `--check-cfg` value.
const HOST_TEST_FEATURE: &str = "host-test";

/// `--cfg fluxor_abi="<id>"` plus its accepted-value list.
///
/// Emitted for EVERY module, unlike `cfg_feature_args` which is empty for
/// non-variant candidates. Without it a module cannot discover which module ABI it
/// is being compiled for, so capacity constants that differ per die have to be
/// keyed on `target_arch` — and that makes thumbv6m indistinguishable from
/// thumbv8m, handing RP2040 the RP2350 table sizes. The two parts' state arenas
/// differ by 3.75x (64 KiB against 240 KiB), so that is not a rounding error:
/// `profile_embedded` currently sizes `ip`'s connection table, http's
/// connection slots and the body pool for the larger die and the smaller one
/// pays it.
///
/// A distinct cfg from the kernel's `fluxor_platform` rather than a reuse of
/// the name: the kernel's value set separates one host's platform feature from another's,
/// while modules are compiled per module ABI. One name admitting two
/// different value sets would be worse than two accurate names.
///
/// Because this changes every module's rustc invocation, the first build after
/// it lands recompiles everything once.
///
/// `cfg(test)` is declared here because passing any `--check-cfg` turns cfg
/// checking on for every name in the compilation, and these are raw `rustc`
/// invocations: cargo declares `test` for its own builds, nothing declares it
/// for ours. Modules carry `#[cfg(test)]` blocks that the host harness
/// compiles, so without this line every one of them is an unexpected-cfg
/// error under `--strict`.
fn cfg_abi_args(spec: &AbiSpec) -> Vec<String> {
    let values = crate::runtime_abi::ABIS
        .iter()
        .map(|a| format!("\"{}\"", a.id))
        .collect::<Vec<_>>()
        .join(", ");
    vec![
        "--cfg".to_string(),
        format!("fluxor_abi=\"{}\"", spec.abi_id),
        "--check-cfg".to_string(),
        format!("cfg(fluxor_abi, values({values}))"),
        "--check-cfg".to_string(),
        "cfg(test)".to_string(),
    ]
}

/// `--cfg feature="…"` for a variant candidate's features, plus the
/// `--check-cfg` accepted-value list every module needs.
///
/// Only variant candidates ENABLE a feature. Every module DECLARES the
/// value set, because the SDK dual-build gates on `feature = "host-test"`
/// throughout and a module that never enables a feature still names one.
/// `host-test` is therefore the floor rather than a variant's contribution:
/// a non-variant candidate carries an empty `check_cfg_features` and would
/// otherwise leave `feature` undeclared while silicon checking is on.
fn cfg_feature_args(cand: &Candidate) -> Vec<String> {
    let mut args = Vec::new();
    for f in &cand.features {
        args.push("--cfg".to_string());
        args.push(format!("feature=\"{f}\""));
    }
    let mut accepted: Vec<&str> = cand
        .check_cfg_features
        .iter()
        .map(String::as_str)
        .chain(cand.features.iter().map(String::as_str))
        .chain(std::iter::once(HOST_TEST_FEATURE))
        .collect();
    accepted.sort_unstable();
    accepted.dedup();
    let values = accepted
        .iter()
        .map(|f| format!("\"{f}\""))
        .collect::<Vec<_>>()
        .join(", ");
    args.push("--check-cfg".to_string());
    args.push(format!("cfg(feature, values({values}))"));
    args
}

/// The module-type byte `pack_fmod` writes: the dataflow role the manifest's
/// `type` names, `Transformer` when it names none. It carries no authority —
/// what a module may call is its grants — so an unknown name is a manifest
/// error rather than a default.
fn resolve_type_id(manifest_type: Option<&str>) -> Result<u8> {
    match manifest_type {
        None | Some("Transformer") => Ok(2),
        Some("Source") => Ok(1),
        Some("Sink") => Ok(3),
        Some("EventHandler") => Ok(4),
        Some(t) => Err(Error::Module(format!(
            "unknown module type `{t}`: a module is a Source, Transformer, Sink or EventHandler"
        ))),
    }
}

fn matches_abi(c: &Candidate, abi: &str) -> bool {
    crate::runtime_abi::module_on_abi(&c.hardware_targets, abi)
}

/// A `manifest.toml` under `modules/` declares a module, and one the layer walk
/// cannot see would never be built: nothing would report it, and a build of
/// the rest would read as a build of everything.
fn refuse_manifests_outside_layers(project_root: &Path) -> Result<()> {
    let root = project_root.join("modules");
    if !root.is_dir() {
        return Ok(());
    }
    let seen: std::collections::BTreeSet<PathBuf> = discover_all(project_root)?
        .into_iter()
        .map(|c| c.manifest)
        .collect();
    let outside: Vec<String> = walkdir::WalkDir::new(&root)
        .into_iter()
        .filter_entry(|e| e.file_name() != "target")
        .filter_map(std::result::Result::ok)
        .filter(|e| e.file_name() == "manifest.toml" && !seen.contains(e.path()))
        .map(|e| {
            e.path()
                .strip_prefix(project_root)
                .unwrap_or(e.path())
                .display()
                .to_string()
        })
        .collect();
    if outside.is_empty() {
        return Ok(());
    }
    Err(Error::Module(format!(
        "{} manifest(s) outside the module layers, which nothing would build: {}. A module \
         lives at `<layer>/<name>/` or `<layer>/<group>/<name>/`, a layer being one of {}",
        outside.len(),
        outside.join(", "),
        crate::manifest::module_layers(project_root).join(", "),
    )))
}

/// Public entry point. Drives discovery, per-target compile, and pack.
pub fn run(opts: &BuildOpts) -> Result<BuildReport> {
    // Staged consumption state (source trees under `target/fluxor/<name>/`,
    // reached by module `#[path]` includes) is lockfile-recorded but lives in
    // `target/`, so `cargo clean` wipes it; replay the lockfile before
    // building rather than demanding a manual re-sync.
    crate::store_sync::ensure_synced(&opts.project_root)
        .map_err(|e| crate::error::Error::Config(e.to_string()))?;
    refuse_manifests_outside_layers(&opts.project_root)?;
    // The target matrix only means something when there is something to
    // build, so discovery comes first. A portable-core-only repo has no
    // module tree and declares no `[ci].targets` — the `fluxor.toml` schema
    // gate refuses that key when nothing needs targeting — and an empty
    // build is the honest report for it.
    let candidates = discover(&opts.project_root)?;
    let unknown: Vec<&str> = opts
        .modules
        .iter()
        .filter(|m| {
            !candidates
                .iter()
                .any(|c| **m == c.name || **m == c.embed_name)
        })
        .map(String::as_str)
        .collect();
    if !unknown.is_empty() {
        return Err(Error::Module(format!(
            "--module names no module of this project: {}",
            unknown.join(", ")
        )));
    }
    if candidates.is_empty() {
        return Ok(BuildReport::default());
    }
    let targets = match &opts.selector {
        TargetSelector::One(t) => vec![t.clone()],
        TargetSelector::All => resolve_all_targets(&opts.project_root)?,
    };
    let mut report = BuildReport::default();
    // Targets that share a module ABI share its shelf: build it once.
    let mut shelves = std::collections::BTreeSet::new();
    for target in targets {
        if !shelves.insert(resolve_abi(&target, &opts.project_root)?) {
            continue;
        }
        report
            .per_target
            .push(build_one_target(&target, &candidates, opts)?);
    }
    Ok(report)
}

/// Outcome of a module-source lint sweep (fmt or clippy).
#[derive(Debug, Default)]
pub struct ModuleLintReport {
    /// Number of module sources checked.
    pub checked: usize,
    /// How many of `checked` were satisfied from the stamp ledger rather
    /// than by spawning a process. Reported so an instant sweep reads as
    /// "nothing changed" and not as "nothing ran".
    pub cached: usize,
    /// `(source, first-diagnostic)` for each source that failed.
    pub failed: Vec<(String, String)>,
}

impl ModuleLintReport {
    pub fn ok(&self) -> bool {
        self.failed.is_empty()
    }

    /// Comma-joined list of the sources that failed, for a phase message.
    pub fn failed_summary(&self) -> String {
        self.failed
            .iter()
            .map(|(s, _)| s.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// `rustfmt --check` every `.rs` source under the project's `modules/`
/// tree. Formatting is target-independent, so each file is checked once.
///
/// This is the fmod-only counterpart to `cargo fmt --check`: a project
/// that is all PIC modules with no host cargo workspace still gets its
/// module sources format-gated in `fluxor ci`. Covers both module entry
/// files and shared `include!`d fragments (which compile only inside a
/// module but are still standalone-formattable item lists).
///
/// Each file is parsed under its owning module's declared edition
/// (`manifest.toml::edition`); files outside any module dir (shared
/// fragments) use the "2021" default the manifest parser applies.
pub fn fmt_check_modules(project_root: &Path, verbose: bool) -> Result<ModuleLintReport> {
    let mut report = ModuleLintReport::default();
    let modules_root = project_root.join("modules");
    if !modules_root.exists() {
        return Ok(report);
    }
    // Best-effort: a malformed manifest is the clippy/build phases'
    // diagnostic to raise, not a reason to abandon the format sweep.
    let candidates = discover(project_root).unwrap_or_default();

    // The ledger records the mtime of each file that last passed, so an
    // unchanged tree costs one read rather than a `rustfmt` process per
    // source — there are several hundred under `modules/`.
    let ledger_path = project_root.join("target/fluxor/fmt-check.stamp");
    let passed = read_stamp_ledger(&ledger_path);

    let mut files: Vec<(PathBuf, String, &str)> = Vec::new();
    for entry in walkdir::WalkDir::new(&modules_root)
        .into_iter()
        .filter_map(std::result::Result::ok)
    {
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("rs") {
            continue;
        }
        report.checked += 1;
        if stamp_matches(&passed, path) {
            report.cached += 1;
            continue;
        }
        let rel = path
            .strip_prefix(project_root)
            .unwrap_or(path)
            .display()
            .to_string();
        let edition = candidates
            .iter()
            .find(|c| path.starts_with(&c.dir))
            .map_or("2021", |c| c.edition.as_str());
        files.push((path.to_path_buf(), rel, edition));
    }

    let results = parallel_map(&files, |(path, rel, edition)| {
        if verbose {
            eprintln!("[modules] rustfmt --check {rel}");
        }
        let out = Command::new("rustfmt")
            .arg("--check")
            .arg("--edition")
            .arg(*edition)
            .arg(path)
            .output();
        (path.clone(), rel.clone(), out)
    });

    let mut fresh = passed;
    for (path, rel, out) in results {
        let out =
            out.map_err(|e| Error::Module(format!("rustfmt: {e} (is rustfmt installed?)")))?;
        if out.status.success() {
            if let Some(m) = mtime(&path) {
                fresh.insert(path, m);
            }
        } else {
            report.failed.push((rel, "formatting differs".to_string()));
        }
    }
    // Only a clean sweep may be recorded: a ledger written over a failing run
    // would mark the offending file as passed and the next run would skip it.
    if report.failed.is_empty() {
        write_stamp_ledger(&ledger_path, &fresh);
    }
    Ok(report)
}

/// Run `clippy-driver` over every module source using the same target,
/// edition, and PIC flags the strict build uses. This is the fmod-only
/// counterpart to `cargo clippy`: a project with no host crate still gets
/// a real clippy gate on its PIC modules.
///
/// Each module is linted once, against the first configured target it
/// builds for — clippy diagnostics are effectively target-invariant.
pub fn clippy_check_modules(project_root: &Path, verbose: bool) -> Result<ModuleLintReport> {
    crate::store_sync::ensure_synced(project_root)
        .map_err(|e| crate::error::Error::Config(e.to_string()))?;
    // As for the build: discovery first, so a portable-core-only repo (no
    // module manifests, and so no `[ci].targets`, which the schema gate
    // refuses there) lints nothing rather than failing on the absent matrix.
    let candidates = discover(project_root)?;
    if candidates.is_empty() {
        return Ok(ModuleLintReport::default());
    }
    let targets = resolve_all_targets(project_root)?;
    let scratch = project_root.join("target/fluxor/clippy");
    std::fs::create_dir_all(&scratch)?;
    let mut report = ModuleLintReport::default();

    // Pick the target for each module first, then lint only the ones whose
    // sources have moved since their `.rmeta` was written. Without that
    // freshness check this sweep is a second full type-check of the whole
    // tree on every run, on top of the build.
    let mut jobs: Vec<(&Candidate, String, &AbiSpec, PathBuf)> = Vec::new();
    for cand in &candidates {
        // Lint against the first configured target this module builds for.
        let Some((target, spec)) = targets.iter().find_map(|t| {
            let abi = resolve_abi(t, project_root).ok()?;
            let spec = abi_spec(&abi)?;
            // wasm builds as a cdylib and has no PIC lint surface here.
            if spec.linker.is_none() || !matches_abi(cand, &abi) {
                None
            } else {
                Some((t.clone(), spec))
            }
        }) else {
            // wasm-only (or no configured target matches): nothing to lint
            // here, but say so rather than dropping the module silently.
            if verbose {
                eprintln!(
                    "[modules] clippy skip {} (no configured PIC target builds it)",
                    cand.name
                );
            }
            continue;
        };
        report.checked += 1;
        let rmeta = scratch.join(format!("{}.rmeta", cand.name));
        // The `.rmeta` this sweep already emits doubles as its stamp: if it
        // is newer than every source the module compiles from, the verdict
        // it recorded still holds.
        if mtime(&rmeta).is_some_and(|m| sources_older_than(cand, m, project_root)) {
            report.cached += 1;
            continue;
        }
        jobs.push((cand, target, spec, rmeta));
    }

    // The crates the modules link, once per ABI the jobs need. Built
    // strictly: a warning in them is a warning in every module.
    let mut sdks: std::collections::BTreeMap<&str, sdk_rlibs::SdkLibs> = Default::default();
    for (_, _, spec, _) in &jobs {
        if !sdks.contains_key(spec.abi_id) {
            let libs = sdk_rlibs::ensure(
                project_root,
                &project_root.join("target/fluxor"),
                spec,
                true,
                verbose,
            )?;
            sdks.insert(spec.abi_id, libs);
        }
    }
    let results = parallel_map(&jobs, |(cand, target, spec, rmeta)| {
        if verbose {
            eprintln!("[modules] clippy-driver {} ({target})", cand.name);
        }
        // A stale `.rmeta` left behind by a failing run would look fresh to
        // the check above on the next pass, so remove it before writing.
        let _ = std::fs::remove_file(rmeta);
        let out = Command::new("clippy-driver")
            .arg(format!("--crate-type={PIC_CRATE_TYPE}"))
            .arg("--edition")
            .arg(&cand.edition)
            .arg("--target")
            .arg(spec.module_target)
            .arg("-O")
            .arg("-C")
            .arg(format!(
                "relocation-model={}",
                pic_relocation_model(spec.module_target)
            ))
            .args(spec.extra_rustflags)
            .args(cfg_abi_args(spec))
            .args(cfg_feature_args(cand))
            .args(sdks[spec.abi_id].extern_args())
            .envs([sdks[spec.abi_id].env()])
            .arg("-D")
            .arg("warnings")
            .arg("--emit=metadata")
            .arg("-o")
            .arg(rmeta)
            .arg(&cand.entry)
            .output();
        (cand.name.clone(), out)
    });

    for (name, out) in results {
        let out = out.map_err(|e| {
            Error::Module(format!(
                "clippy-driver: {e} (install the clippy component: `rustup component add clippy`)"
            ))
        })?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let first = stderr
                .lines()
                .find(|l| l.starts_with("error") || l.starts_with("warning"))
                .unwrap_or("clippy reported errors")
                .to_string();
            // The summary carries one line per module; `--verbose` shows
            // the whole diagnostic so a failure can be fixed from the log.
            if verbose {
                eprintln!("[modules] clippy {name}:\n{stderr}");
            }
            report.failed.push((name, first));
        }
    }
    Ok(report)
}

/// The ABI shelf each declared target builds into.
///
/// `target/fluxor/<abi>/modules/` is keyed by module ABI, while `[ci].targets`
/// names targets — silicon and hosts, several of which share an ABI — so the
/// mapping is many-to-one and has to be resolved rather than assumed.
///
/// A consumer of the built artefacts wants exactly this set: a shelf outside it
/// is not part of what this project declares it produces, whatever is lying in
/// it.
pub fn declared_shelves(project_root: &Path) -> Result<std::collections::BTreeSet<String>> {
    // Declaring no targets is a valid shape — a project with no module tree
    // has no shelves — and the answer to "which are declared" is then the
    // empty set, not an error. `resolve_all_targets` refuses instead, because
    // it answers a different question: `build --all` asked to build nothing is
    // a mistake worth naming.
    let targets = match resolve_all_targets(project_root) {
        Ok(t) => t,
        Err(_) => return Ok(std::collections::BTreeSet::new()),
    };
    let mut out = std::collections::BTreeSet::new();
    for target in targets {
        out.insert(resolve_abi(&target, project_root)?);
    }
    Ok(out)
}

fn resolve_all_targets(project_root: &Path) -> Result<Vec<String>> {
    let cfg_path = project_root.join("fluxor.toml");
    if !cfg_path.exists() {
        return Err(Error::Module(
            "no `fluxor.toml` — `--all` requires `[ci].targets`".to_string(),
        ));
    }
    let raw = std::fs::read_to_string(&cfg_path)?;
    #[derive(serde::Deserialize)]
    struct Top {
        ci: Option<Ci>,
    }
    #[derive(serde::Deserialize)]
    struct Ci {
        targets: Option<Vec<String>>,
    }
    let parsed: Top = toml::from_str(&raw)?;
    let targets = parsed.ci.and_then(|c| c.targets).unwrap_or_default();
    if targets.is_empty() {
        return Err(Error::Module(
            "fluxor.toml has no `[ci].targets` — `--all` needs at least one target".to_string(),
        ));
    }
    Ok(targets)
}

fn build_one_target(
    target: &str,
    candidates: &[Candidate],
    opts: &BuildOpts,
) -> Result<TargetReport> {
    let abi = resolve_abi(target, &opts.project_root)?;
    let spec = abi_spec(&abi).ok_or_else(|| {
        Error::Module(format!(
            "module ABI `{abi}` (target `{target}`) is not buildable yet — buildable: {}",
            ABI_SPECS
                .iter()
                .map(|s| s.abi_id)
                .collect::<Vec<_>>()
                .join(", ")
        ))
    })?;
    let out_dir = opts.out_root.join(&abi).join("modules");
    std::fs::create_dir_all(&out_dir)?;
    // One build writes an ABI's modules at a time: rustc's staging
    // directories, objects and `.fmod`s are named by module, so a second
    // build of the project would remove what the first is writing. A later
    // build waits, then finds the first's modules up to date.
    let lock_path = out_dir.join(".build.lock");
    let _building = crate::file_lock::FileLock::exclusive(&lock_path, || {
        eprintln!(
            "  waiting for another build of {} modules ({})",
            abi,
            out_dir.display()
        );
    })
    .map_err(|e| Error::Module(format!("{}: {e}", lock_path.display())))?;

    let mut report = TargetReport {
        target: target.to_string(),
        abi: abi.clone(),
        built: Vec::new(),
        up_to_date: Vec::new(),
        skipped: Vec::new(),
        failed: Vec::new(),
    };

    // Select first, compile second. Each compile is an independent `rustc`
    // plus a link with no shared state, so they run on a bounded pool; across
    // the four targets there are upwards of 150 of them. Selection stays
    // sequential and ordered, so the report reads the same however many jobs
    // ran.
    let mut pending: Vec<(&Candidate, PathBuf)> = Vec::new();
    for cand in candidates {
        if !matches_abi(cand, &abi) || !opts.selects(cand) {
            continue;
        }
        // A manifest pointing at a missing entry is a broken module, not an
        // absent one, and whatever artefact it last built is no answer.
        if !cand.entry.exists() {
            report.failed.push((
                cand.name.clone(),
                format!("entry `{}` not found", cand.entry.display()),
            ));
            continue;
        }
        let out_path = out_dir.join(format!("{}.fmod", cand.name));
        if is_up_to_date(
            cand,
            &out_path,
            &opts.project_root,
            opts.strict,
            &compile_key(spec),
        ) {
            report.up_to_date.push(cand.name.clone());
            continue;
        }
        pending.push((cand, out_path));
    }

    // Per-item progress, so a multi-minute build is not silent. On a terminal
    // this redraws in place; piped to a log it emits one line per module,
    // because a log full of carriage returns is worse than no progress.
    // The crates every module links, built (or found current) once for the
    // target's ABI before any module compiles against them.
    let sdk = if pending.is_empty() {
        None
    } else {
        Some(sdk_rlibs::ensure(
            &opts.project_root,
            &opts.out_root,
            spec,
            opts.strict,
            opts.verbose,
        )?)
    };
    // The region every PIC module of this ABI links into, read once from
    // the catalog.
    let image_region = if spec.linker.is_some() && !pending.is_empty() {
        module_image_region_bytes(spec.abi_id, &opts.project_root)?
    } else {
        0
    };
    let total = pending.len();
    let done = std::sync::atomic::AtomicUsize::new(0);
    let interactive = std::io::IsTerminal::is_terminal(&std::io::stderr());
    let results = parallel_map(&pending, |(cand, out_path)| {
        let n = done.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        if interactive {
            eprint!("\r     [{n:>3}/{total}] {target} {:<28}", cand.name);
        } else if opts.verbose {
            eprintln!("     [{n:>3}/{total}] {target} {}", cand.name);
        }
        let sdk = sdk.as_ref().expect("built above for a non-empty batch");
        let r = if spec.linker.is_none() {
            compile_module_wasm(cand, spec, &out_dir, opts, sdk)
        } else {
            compile_module_pic(cand, spec, &out_dir, opts, sdk, image_region)
        };
        (cand.name.clone(), out_path.clone(), r)
    });

    if interactive && total > 0 {
        eprintln!("\r     [{total}/{total}] {target} done{:<28}", "");
    }
    for (name, out_path, build_result) in results {
        match build_result {
            Ok(BuildOutcome::Built) => {
                // Beside the artefact, so a later run can tell a lenient
                // build from a strict one (they are byte-identical).
                write_stamp(&out_path, opts.strict, &compile_key(spec));
                report.built.push(name);
            }
            Ok(BuildOutcome::Skipped(reason)) => {
                report.skipped.push((name, reason));
            }
            Err(e) => {
                report.failed.push((name, e.to_string()));
            }
        }
    }
    Ok(report)
}

enum BuildOutcome {
    Built,
    /// wasm modules that compile but don't export the canonical
    /// `module_init_wasm` + `module_step_wasm` symbols are not viable
    /// wasm payloads; skipped with a reason.
    Skipped(String),
}

fn is_up_to_date(
    cand: &Candidate,
    out_path: &Path,
    project_root: &Path,
    want_strict: bool,
    module_target: &str,
) -> bool {
    let out_mtime = match mtime(out_path) {
        Some(m) => m,
        None => return false,
    };
    // Strictness is part of the cache key, because it is part of the compile:
    // `-D warnings` and `-W warnings` produce a byte-identical artefact, so
    // neither the mtimes below nor the embedded ABI digest can tell the two
    // apart. Without this key, `make` (lenient) followed by `make ci`
    // (strict) would leave every `.fmod` looking up to date and the strict
    // gate would never run — a warning built leniently would pass the gate on
    // the same machine and fail only where the artefact happened to be absent.
    //
    // Ordered, not equal: an artefact built strictly satisfies a lenient
    // request, so only lenient-then-strict invalidates.
    if want_strict && !stamped_strict(out_path) {
        return false;
    }
    // The target is part of the compile as well, and nothing else here can
    // see it: a silicon whose module target changes (say, from `eabihf` to
    // soft-float) leaves every source older than every object, and the
    // objects would be re-packed for a target they were not compiled for.
    // The key carries the silicon's target features too (`compile_key`), for
    // the same reason.
    if stamped_target(out_path).as_deref() != Some(module_target) {
        return false;
    }
    if !sources_older_than(cand, out_mtime, project_root) {
        return false;
    }
    // ABI-surface freshness — the precise invalidation trigger. Mtime cannot
    // catch a digest change that comes from a deep SDK edit (kernel_abi.rs,
    // wire.rs, contracts/*, platform/*, internal/*) or a regenerated digest
    // const: those files are reached via `include!` and aren't in `inputs`
    // (and needn't be individually enumerated). Instead compare the digest
    // the existing `.fmod` embeds against the current surface directly —
    // any change to the surface, from any source, invalidates exactly the
    // modules that predate it. This is what makes `fluxor modules build`
    // sufficient after an ABI change, with no `modules clean` step: a stale
    // artifact rebuilds automatically instead of surviving to be rejected
    // at packaging.
    match crate::modules::ModuleInfo::from_file(out_path) {
        Ok(info) if info.manifest.abi_surface == Some(crate::hash::abi_surface_digest()) => {}
        _ => return false,
    }
    true
}

fn mtime(p: &Path) -> Option<SystemTime> {
    p.metadata().ok()?.modified().ok()
}

/// Whether every source this candidate compiles from is older than `stamp`.
///
/// Shared by the build cache and by the fmt / clippy sweeps, which need the
/// same question answered about a different artefact. Keeping one walk means
/// a sweep cannot disagree with the build about what "unchanged" means.
fn sources_older_than(cand: &Candidate, stamp: SystemTime, project_root: &Path) -> bool {
    if mtime(&cand.manifest).is_some_and(|m| m > stamp) {
        return false;
    }
    // The crates every module links, `module.ld` among them.
    if sdk_rlibs::newest_source(project_root).is_some_and(|m| m > stamp) {
        return false;
    }
    // Source tree under the module dir — any .rs newer than the artefact
    // invalidates it.
    for entry in walkdir::WalkDir::new(&cand.dir)
        .into_iter()
        .filter_map(std::result::Result::ok)
    {
        if entry.path().extension().and_then(|s| s.to_str()) != Some("rs") {
            continue;
        }
        if let Some(im) = mtime(entry.path()) {
            if im > stamp {
                return false;
            }
        }
    }
    // Project-local sources pulled in by `include!` — shared cores that live
    // OUTSIDE the module directory (the common pattern: many modules include
    // one `modules/common/*.rs`). The walk above cannot see them, so without
    // this a shared-core edit leaves every consumer looking up to date and
    // silently ships stale device code.
    includes_are_older(&cand.dir, stamp)
}

/// Run `f` over `items` on a bounded pool, returning results in input order.
///
/// The module pipeline is a few hundred independent `rustc` / `rustfmt` /
/// `clippy-driver` processes with no shared state, and it ran them one at a
/// time on a machine with four cores. This is the smallest thing that fixes
/// that: a scoped pool over a shared cursor, no dependency added.
///
/// Input order is preserved because a gate that lists failures in a different
/// order on every run is a gate people stop reading.
fn parallel_map<T, R, F>(items: &[T], f: F) -> Vec<R>
where
    T: Sync,
    R: Send,
    F: Fn(&T) -> R + Sync,
{
    let jobs = job_limit().min(items.len());
    if jobs <= 1 {
        return items.iter().map(f).collect();
    }
    let slots: Vec<std::sync::Mutex<Option<R>>> =
        items.iter().map(|_| std::sync::Mutex::new(None)).collect();
    let cursor = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..jobs {
            scope.spawn(|| loop {
                let i = cursor.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let Some(item) = items.get(i) else { return };
                let r = f(item);
                *slots[i].lock().expect("slot mutex poisoned") = Some(r);
            });
        }
    });
    slots
        .into_iter()
        .map(|m| {
            m.into_inner()
                .expect("slot mutex poisoned")
                .expect("every index is visited exactly once")
        })
        .collect()
}

/// How many child processes to run at once.
///
/// `FLUXOR_BUILD_JOBS` / `CARGO_BUILD_JOBS` first — a shared rig host may not
/// want every core — then the machine's parallelism, then 1.
fn job_limit() -> usize {
    std::env::var("FLUXOR_BUILD_JOBS")
        .or_else(|_| std::env::var("CARGO_BUILD_JOBS"))
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|n| *n > 0)
        .or_else(|| std::thread::available_parallelism().ok().map(Into::into))
        .unwrap_or(1)
}

/// Read a `mtime<TAB>path` ledger. A missing or malformed line is simply
/// absent from the map, so the worst a damaged ledger costs is a re-check.
fn read_stamp_ledger(path: &Path) -> std::collections::HashMap<PathBuf, SystemTime> {
    let mut out = std::collections::HashMap::new();
    let Ok(body) = std::fs::read_to_string(path) else {
        return out;
    };
    for line in body.lines() {
        let Some((nanos, file)) = line.split_once('\t') else {
            continue;
        };
        let Ok(n) = nanos.parse::<u64>() else {
            continue;
        };
        out.insert(
            PathBuf::from(file),
            SystemTime::UNIX_EPOCH + std::time::Duration::from_nanos(n),
        );
    }
    out
}

/// Write the ledger, best-effort: losing it costs a re-check, never a
/// wrong answer, so a failure here must not fail the sweep.
fn write_stamp_ledger(path: &Path, entries: &std::collections::HashMap<PathBuf, SystemTime>) {
    let mut rows: Vec<String> = entries
        .iter()
        .filter_map(|(p, t)| {
            let n = t.duration_since(SystemTime::UNIX_EPOCH).ok()?.as_nanos();
            Some(format!("{n}\t{}", p.display()))
        })
        .collect();
    rows.sort();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = std::fs::write(path, rows.join("\n"));
}

/// Whether `path`'s current mtime is the one recorded as having passed.
fn stamp_matches(ledger: &std::collections::HashMap<PathBuf, SystemTime>, path: &Path) -> bool {
    match (ledger.get(path), mtime(path)) {
        (Some(recorded), Some(now)) => *recorded == now,
        _ => false,
    }
}

/// Path of the sidecar recording how `out_path` was built.
fn stamp_path(out_path: &Path) -> PathBuf {
    let mut p = out_path.as_os_str().to_os_string();
    p.push(".stamp");
    PathBuf::from(p)
}

/// Whether the artefact at `out_path` was built with warnings denied.
///
/// A missing or unreadable stamp reads as "not strict", so an artefact built
/// before stamps existed is rebuilt once under the gate rather than trusted.
fn stamped_strict(out_path: &Path) -> bool {
    std::fs::read_to_string(stamp_path(out_path))
        .map(|s| s.lines().any(|l| l.trim() == "strict=1"))
        .unwrap_or(false)
}

/// The target triple the artefact at `out_path` was compiled for, if stamped.
///
/// A stamp from before the target was recorded answers `None`, so such an
/// artefact is rebuilt once rather than trusted.
fn stamped_target(out_path: &Path) -> Option<String> {
    std::fs::read_to_string(stamp_path(out_path))
        .ok()?
        .lines()
        .find_map(|l| l.trim().strip_prefix("target=").map(str::to_string))
}

/// What the stamp records as the compile's target: the triple, and the
/// target features a silicon adds to it. A feature change — `-strict-align`
/// on bcm2712, say — changes the code as surely as a new triple does and
/// leaves every source older than every object, so it has to invalidate
/// the same way. Equal to the bare triple where a silicon adds nothing.
/// `--remap-path-prefix` for a module compile: the project root becomes the
/// project's directory name, as the SDK rlibs' sources become theirs. A panic
/// location names its source file, and the artefact is published, so it names
/// the file the project tree knows, not where this machine keeps it: the same
/// source builds the same bytes in any checkout.
fn remap_args(project_root: &Path) -> Vec<String> {
    let name = project_root.file_name().map_or_else(
        || "project".to_string(),
        |n| n.to_string_lossy().into_owned(),
    );
    let mut roots = vec![project_root.to_path_buf()];
    if let Ok(canonical) = project_root.canonicalize() {
        if canonical != project_root {
            roots.push(canonical);
        }
    }
    roots
        .iter()
        .map(|r| format!("--remap-path-prefix={}={name}", r.display()))
        .collect()
}

fn compile_key(spec: &AbiSpec) -> String {
    // The crate type, relocation model and codegen units are part of the
    // compile (they decide how a module's data is reached,
    // `PIC_CRATE_TYPE`, and what code it gets), so an artefact built under
    // others rebuilds. wasm builds as a cdylib with no relocation model;
    // its codegen units still count.
    // Source paths are remapped to the project's name (`remap_args`); an
    // artefact built before that carries this machine's paths and rebuilds.
    let mut key = format!("{} remap-path-prefix", spec.module_target);
    if spec.linker.is_some() {
        key.push_str(&format!(
            " crate-type={PIC_CRATE_TYPE} relocation-model={}",
            pic_relocation_model(spec.module_target)
        ));
    }
    for flag in MODULE_CODEGEN_ARGS.iter().skip(1) {
        key.push(' ');
        key.push_str(flag);
    }
    // What makes the text a module includes; what it is made of is the crates'
    // sources, which the build compares by time.
    key.push_str(&format!(" generator={}", sdk_rlibs::generator()));
    for flag in spec.extra_rustflags {
        key.push(' ');
        key.push_str(flag);
    }
    key
}

/// Record how this artefact was built, beside it.
fn write_stamp(out_path: &Path, strict: bool, module_target: &str) {
    let body = format!("strict={}\ntarget={module_target}\n", u8::from(strict));
    let _ = std::fs::write(stamp_path(out_path), body);
}

/// Whether every file transitively reachable from `dir`'s `.rs` sources via
/// `include!("…")` is older than `out_mtime`.
///
/// Follows the include graph rather than guessing at a directory convention, so
/// it holds for any layout, and tracks a `visited` set so an include cycle or a
/// diamond terminates. Paths that don't resolve are ignored: a missing include
/// is the compiler's error to report, not a reason to rebuild forever.
fn includes_are_older(dir: &Path, out_mtime: SystemTime) -> bool {
    let mut visited = std::collections::HashSet::new();
    let mut queue: Vec<std::path::PathBuf> = walkdir::WalkDir::new(dir)
        .into_iter()
        .filter_map(std::result::Result::ok)
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("rs"))
        .map(|e| e.path().to_path_buf())
        .collect();

    while let Some(path) = queue.pop() {
        let canonical = path.canonicalize().unwrap_or_else(|_| path.clone());
        if !visited.insert(canonical) {
            continue;
        }
        let Ok(src) = std::fs::read_to_string(&path) else {
            continue;
        };
        let base = path.parent().unwrap_or(Path::new("."));
        for target in include_paths(&src) {
            let resolved = base.join(&target);
            let Ok(resolved) = resolved.canonicalize() else {
                continue;
            };
            if let Some(im) = mtime(&resolved) {
                if im > out_mtime {
                    return false;
                }
            }
            queue.push(resolved);
        }
    }
    true
}

/// Every file transitively reachable from `dir`'s `.rs` sources via
/// `#[path = "…"]` / `include!`-family references that lives OUTSIDE
/// `dir` — the inputs a module-directory walk cannot see (the truffle
/// pattern: a module whose `mod.rs` is `#[path]`-mounted shared
/// source elsewhere in the tree). Deduped, sorted, and confined to
/// `allowed_roots` (project root + workspace-member roots): a
/// reference escaping every root is not a build input of this
/// checkout. Unresolvable paths are ignored — cfg'd variants and
/// macro-generated paths are the compiler's business, not a hashing
/// failure.
pub fn transitive_source_refs(dir: &Path, allowed_roots: &[PathBuf]) -> Vec<PathBuf> {
    let roots: Vec<PathBuf> = allowed_roots
        .iter()
        .filter_map(|r| r.canonicalize().ok())
        .collect();
    let dir_canon = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
    let mut visited = std::collections::HashSet::new();
    let mut out = std::collections::BTreeSet::new();
    let mut queue: Vec<PathBuf> = walkdir::WalkDir::new(dir)
        .into_iter()
        .filter_map(std::result::Result::ok)
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("rs"))
        .map(|e| e.path().to_path_buf())
        .collect();
    while let Some(path) = queue.pop() {
        let canonical = match path.canonicalize() {
            Ok(c) => c,
            Err(_) => continue,
        };
        if !visited.insert(canonical.clone()) {
            continue;
        }
        if !canonical.starts_with(&dir_canon) {
            if !roots.iter().any(|r| canonical.starts_with(r)) {
                continue;
            }
            out.insert(canonical.clone());
        }
        let Ok(src) = std::fs::read_to_string(&canonical) else {
            continue;
        };
        let base = canonical.parent().unwrap_or(Path::new("."));
        for target in include_paths(&src) {
            let resolved = base.join(&target);
            if resolved.is_file() {
                queue.push(resolved);
            }
        }
    }
    out.into_iter().collect()
}

/// Extract the literal paths from `include!("…")` / `include_str!` /
/// `include_bytes!` invocations and `#[path = "…"]` module attributes
/// in `src`. Both reach source files the directory walk cannot see, so
/// both feed the staleness graph and the input digest identically.
fn include_paths(src: &str) -> Vec<String> {
    let mut out = source_ref_macro_paths(src);
    out.extend(path_attr_paths(src));
    out
}

/// `#[path = "…"]` string literals. Resolution is relative to the
/// containing file, same as the include macros — the compiler's exact
/// nested-inline-module rule is richer, but a miss only means an
/// unresolvable path, which callers ignore by contract.
fn path_attr_paths(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(hit) = src[from..].find("#[path") {
        let after = from + hit + "#[path".len();
        from = after;
        let rest = src[after..].trim_start();
        let Some(rest) = rest.strip_prefix('=') else {
            continue;
        };
        let rest = rest.trim_start();
        let Some(rest) = rest.strip_prefix('"') else {
            continue;
        };
        if let Some(end) = rest.find('"') {
            out.push(rest[..end].to_string());
        }
    }
    out
}

fn source_ref_macro_paths(src: &str) -> Vec<String> {
    const MACROS: [&str; 3] = ["include!", "include_str!", "include_bytes!"];
    let mut out = Vec::new();
    for mac in MACROS {
        let mut from = 0;
        while let Some(hit) = src[from..].find(mac) {
            let after = from + hit + mac.len();
            from = after;
            // Skip whitespace and the opening delimiter, then take the string
            // literal. Anything else (a macro-generated path, say) is ignored.
            let rest = src[after..].trim_start();
            let Some(rest) = rest
                .strip_prefix('(')
                .or_else(|| rest.strip_prefix('['))
                .or_else(|| rest.strip_prefix('{'))
            else {
                continue;
            };
            let rest = rest.trim_start();
            let Some(rest) = rest.strip_prefix('"') else {
                continue;
            };
            if let Some(end) = rest.find('"') {
                out.push(rest[..end].to_string());
            }
        }
    }
    out
}

/// The crate type a PIC module compiles as.
///
/// A module is a leaf: the kernel reaches it only through its `#[no_mangle]`
/// C entry points, and no crate links against its Rust items. `staticlib`
/// says exactly that, and with `pic_relocation_model` it decides how the
/// module's own data is reached. Under `lib`, every `pub` item reachable from
/// the crate root is exported — and the SDK is mounted textually at every
/// module's crate root, so every `pub static` it or the module declares is —
/// and under `relocation-model=pic` an exported item is preemptible, so code
/// reaches it through a GOT entry. The GOT holds link-time addresses that the
/// loader never relocates, in a section the packer does not carry: the read
/// faults (or, where the linker happens to relax the access, works — so the
/// defect came and went with instruction scheduling). Under `staticlib` only
/// the C entry points are exported; every other item is internal, and
/// internal data is reached PC-relative like a `const`.
const PIC_CRATE_TYPE: &str = "staticlib";

/// The relocation model PIC code for `target` (a module, and the crates it
/// links) compiles under.
///
/// `pie`, not `pic`: both keep every address the code forms relative to the
/// code (and both make LLVM lower a `match` of literals on AArch64 to a table
/// of relative offsets, where `static` would store absolute pointers), but
/// under `pie` an item the module itself defines is never preemptible, so the
/// C entry points the crate does export — `module_step`, whose address a
/// module may take — are reached PC-relative too, not through a GOT.
///
/// Thumb takes `ropi`: code and read-only data are reached PC-relative
/// whoever defines them, which is the module's whole model (its image is
/// placed anywhere, and it holds no writable static). Under `pie` an item
/// another crate defines is a declaration rustc does not mark local, and at
/// `opt-level=z` LLVM calls a function three or more times in one block
/// through a register (`blx` is the shorter encoding), loading the address
/// through a GOT. A generic SDK function the module instantiates makes those
/// calls to the SDK's private helpers, so which ones went through the GOT
/// depended on the caller's inlining. Under `ropi` none can.
fn pic_relocation_model(target: &str) -> &'static str {
    if target.starts_with("thumb") {
        "ropi"
    } else {
        "pie"
    }
}

/// The LLVM option every PIC compile (a module and the crates it links)
/// runs under: `-switch-to-lookup=false` keeps SimplifyCFG from lowering a
/// dense `match` whose arms are values to a lookup table of those values.
///
/// For a `match` returning `&str`, `&[u8]` or `fn` pointers the table is one
/// of absolute addresses in `.rodata`/`.data.rel.ro`, which the loader never
/// relocates; at `opt-level=z` LLVM builds one wherever the switch is dense
/// enough, on aarch64 as on Thumb, so a module that names `z` for the size
/// could not build. With the conversion off the switch stays a switch: a
/// jump table of PC-relative offsets (`tbb`, `adr` + `ldrsw`), or compares,
/// and each arm forms its address in code. Switch-to-lookup is a transform
/// of the middle end (`SimplifyCFGOptions::ConvertSwitchToLookupTable`),
/// and the `cl::opt` overrides the pipeline's setting whenever it is given;
/// `-C llvm-args` is the stable channel to it (`-Z no-jump-tables` is
/// nightly, and would also take the harmless code tables away). What
/// `relocation_refusals` refuses after this is a table the source spelled
/// out (a `const`/`static` of references), named by symbol and section.
const PIC_LLVM_ARGS: &[&str] = &["-C", "llvm-args=-switch-to-lookup=false"];

/// A module compiles as one codegen unit, as the SDK rlibs do: every
/// function of the crate is in reach of the inliner, so the code a build
/// gets does not hang on how rustc partitioned the crate, and the image is
/// smaller (no partition-boundary copies of generic and inline code).
const MODULE_CODEGEN_ARGS: &[&str] = &["-C", "codegen-units=1"];

fn compile_module_pic(
    cand: &Candidate,
    spec: &AbiSpec,
    out_dir: &Path,
    opts: &BuildOpts,
    sdk: &sdk_rlibs::SdkLibs,
    image_region: u64,
) -> Result<BuildOutcome> {
    let obj_path = out_dir.join(format!("{}.o", cand.name));
    let asm_path = out_dir.join(format!("{}.s", cand.name));
    let elf_path = out_dir.join(format!("{}.elf", cand.name));
    let out_path = out_dir.join(format!("{}.fmod", cand.name));

    // 1) Compile to relocatable object.
    let mut rustc = Command::new("rustc");
    rustc
        .arg(format!("--crate-type={PIC_CRATE_TYPE}"))
        .arg("--edition")
        .arg(&cand.edition)
        .arg("--target")
        .arg(spec.module_target)
        .arg("-C")
        .arg(format!(
            "opt-level={}",
            // `-O` is opt-level=2. A module that names its own takes it:
            // one that links a whole engine may need the smaller code more
            // than the faster code, and that is its own trade rather than
            // every module's.
            cand.opt_level.as_deref().unwrap_or("2")
        ))
        .arg("-C")
        .arg(format!(
            "relocation-model={}",
            pic_relocation_model(spec.module_target)
        ))
        .args(PIC_LLVM_ARGS)
        .args(MODULE_CODEGEN_ARGS)
        .args(remap_args(&opts.project_root))
        .args(spec.extra_rustflags)
        .args(cfg_abi_args(spec))
        .args(cfg_feature_args(cand))
        .args(sdk.extern_args())
        .envs([sdk.env()]);
    if opts.strict {
        // `-D warnings` upgrades unfulfilled `#[expect(...)]` and
        // every other warning into a hard error, which is what a
        // strict build means.
        rustc.arg("-D").arg("warnings");
    } else {
        rustc.arg("-W").arg("warnings");
        // Even in lenient mode, unfulfilled lint expectations must
        // fail so `#[expect]` stays honest.
        rustc.arg("-D").arg("unfulfilled_lint_expectations");
    }
    // The assembly comes from the same code generation as the object, and
    // is where the module's stack depth is read (`stack_depth`). rustc stages
    // both in its output directory under the crate's name, which every module
    // shares, so each compile gets a directory of its own.
    let scratch = out_dir.join(format!("{}.rustc", cand.name));
    std::fs::create_dir_all(&scratch)
        .map_err(|e| Error::Module(format!("{}: {e}", scratch.display())))?;
    rustc
        .arg("--out-dir")
        .arg(&scratch)
        .arg(format!(
            "--emit=obj={},asm={}",
            obj_path.display(),
            asm_path.display()
        ))
        .arg(&cand.entry);
    if opts.verbose {
        eprintln!("[modules] rustc {cand_name}", cand_name = cand.name);
    }
    let compiled = run_step(
        rustc,
        "rustc",
        &out_dir.join(format!("{}.log", cand.name)),
        opts.verbose,
    );
    let _ = std::fs::remove_dir_all(&scratch);
    compiled?;
    let obj = std::fs::read(&obj_path)
        .map_err(|e| Error::Module(format!("{}: {e}", obj_path.display())))?;
    // Refused in a lenient build as well as a strict one: unlike a warning,
    // each of these is an artefact that reads a wrong address at run time.
    relocation_refusals(&obj)?.into_result(&cand.name)?;

    // 2) Link object → PIC ELF.
    let ld_script = pick_linker_script(cand, &opts.project_root);
    if opts.verbose {
        eprintln!("[modules] link  {cand_name}", cand_name = cand.name);
    }
    if let Err(e) = link_module(
        spec,
        &ld_script,
        image_region,
        &obj_path,
        &elf_path,
        sdk,
        &cand.name,
    ) {
        let _ = std::fs::remove_file(&asm_path);
        return Err(e);
    }

    // The walk reads the module and the crates it links, as the link kept
    // them, as one call graph: the module's own assembly calls into them by
    // name.
    let mut asm_set = vec![asm_path.clone()];
    asm_set.extend(sdk.asm().iter().cloned());
    let elf = std::fs::read(&elf_path)
        .map_err(|e| Error::Module(format!("{}: {e}", elf_path.display())))?;
    let linked = sdk_rlibs::elf_functions(&elf)?;
    let stack = measure_stack(&asm_set, spec.module_target, &linked);
    // The object is what links; the assembly has been read.
    let _ = std::fs::remove_file(&asm_path);
    let measured_stack = match stack {
        Ok(d) => {
            if opts.verbose {
                eprintln!(
                    "[modules] stack {} {} B via {}",
                    cand.name,
                    d.bytes,
                    d.path
                        .iter()
                        .map(|s| crate::stack_depth::demangle(s))
                        .collect::<Vec<_>>()
                        .join(" > ")
                );
            }
            Some(d.bytes)
        }
        Err(why) => {
            if opts.verbose {
                eprintln!("[modules] stack {} unbounded: {why}", cand.name);
            }
            None
        }
    };

    // 3) Pack ELF → .fmod (in-process, no subshell). Header name is the
    // BASE module type (`embed_name`), never the variant-suffixed
    // filename — graphs bind by fnv1a(type_name).
    pack_fmod(
        &elf_path,
        &out_path,
        &cand.embed_name,
        cand.type_id,
        Some(&cand.manifest),
        crate::modules::PackContext {
            abi: Some(spec.abi_id),
            variant: cand.variant.as_deref(),
            measured_stack,
        },
    )?;
    Ok(BuildOutcome::Built)
}

/// Link module `name`'s object into its PIC ELF against the crates it
/// links, then hold what the link kept of a crate judged as linked to the
/// position-independence rules ([`sdk_rlibs::SdkLibs::check_as_linked`]).
/// The symbol `module.ld` states its region's `LENGTH` as: the link defines
/// it (`--defsym`) to the ABI's figure, [`module_image_region_bytes`].
pub const MODULE_IMAGE_LENGTH_SYMBOL: &str = "__fluxor_module_image_length";

/// The bytes a module image of `abi` may link into: the largest
/// `MAX_MODULE_CODE_SIZE` (`TargetDescriptor::module_code_kb`, the kernel's
/// own figure) of any target of the catalog that loads the ABI. Module
/// images are per ABI, so the link admits what some runtime of the ABI can
/// load; `fluxor build` then holds each image to the ceiling of the target
/// it packs for (`check_code_ceiling`).
pub fn module_image_region_bytes(abi: &str, project_root: &Path) -> Result<u64> {
    let mut largest_kb: Option<u32> = None;
    for name in crate::target::list_targets(project_root) {
        let desc = crate::target::load_target(&name, project_root)?;
        if desc.module_abi() != abi {
            continue;
        }
        if let Some(kb) = desc.module_code_kb {
            largest_kb = Some(largest_kb.map_or(kb, |l| l.max(kb)));
        }
    }
    largest_kb.map(|kb| u64::from(kb) * 1024).ok_or_else(|| {
        Error::Module(format!(
            "no target of the catalog loads '{abi}' modules with a kernel ceiling              (`MAX_MODULE_CODE_SIZE`), so there is no region to link them into"
        ))
    })
}

fn link_module(
    spec: &AbiSpec,
    ld_script: &Path,
    image_region: u64,
    obj_path: &Path,
    elf_path: &Path,
    sdk: &sdk_rlibs::SdkLibs,
    name: &str,
) -> Result<()> {
    let linker = spec.linker.as_ref().expect("PIC path requires linker");
    let mut ld = Command::new(linker.program);
    if let Some(flavor) = linker.flavor {
        ld.arg("-flavor").arg(flavor);
    }
    ld.arg("-T")
        .arg(ld_script)
        .arg(format!(
            "--defsym={MODULE_IMAGE_LENGTH_SYMBOL}={image_region}"
        ))
        .arg("--gc-sections")
        .arg("--no-undefined")
        // The runtime's ABI attestation and its `module_init`: rooting them
        // keeps the runtime's object (its entry, panic handler and
        // intrinsics) in every module.
        .arg("--undefined=FLUXOR_ABI_SURFACE")
        .arg("--undefined=module_init")
        .arg("-o")
        .arg(elf_path)
        .arg(obj_path)
        .arg("--start-group")
        .args(sdk.rlibs())
        .arg("--end-group")
        // What the link loads (twice: GNU ld names archive members only
        // then) and what it drops, so what it keeps of a crate judged as
        // linked can be judged.
        .arg("--trace")
        .arg("--trace")
        .arg("--print-gc-sections");
    let linked = ld
        .output()
        .map_err(|e| Error::Module(format!("linker: {e}")))?;
    let report = format!(
        "{}{}",
        String::from_utf8_lossy(&linked.stdout),
        String::from_utf8_lossy(&linked.stderr)
    );
    if !linked.status.success() {
        let script = std::fs::read_to_string(ld_script).unwrap_or_default();
        // A module's own script may state a literal region of its own.
        let region = if script.contains(MODULE_IMAGE_LENGTH_SYMBOL) {
            Some(image_region)
        } else {
            image_region_bytes(&script)
        };
        if let Some(refusal) = image_region_refusal(name, &report, region) {
            return Err(Error::Module(refusal));
        }
        let tail: Vec<&str> = report
            .lines()
            .filter(|l| {
                !l.contains("removing unused section ")
                    && !l.ends_with(".o)")
                    && !l.ends_with(".o")
                    && !l.ends_with(".rlib")
            })
            .collect();
        let tail = &tail[tail.len().saturating_sub(20)..];
        return Err(Error::Module(format!(
            "linker exited {}\n    {}",
            linked.status.code().unwrap_or(-1),
            tail.join("\n    ")
        )));
    }
    sdk.check_as_linked(&report, name)
}

/// The length in bytes of the one region a module image is linked into, as
/// a link script `script` states it literally (`LENGTH = 512K`); `None`
/// where it states none, or names a symbol.
fn image_region_bytes(script: &str) -> Option<u64> {
    let after = script.split("LENGTH").nth(1)?;
    let value = after.trim_start().strip_prefix('=')?.trim_start();
    let digits: String = value.chars().take_while(char::is_ascii_digit).collect();
    let n: u64 = digits.parse().ok()?;
    Some(match value[digits.len()..].chars().next() {
        Some('K') => n * 1024,
        Some('M') => n * 1024 * 1024,
        _ => n,
    })
}

/// What a link that overflowed the module image region of `region` bytes
/// says to the module's author, or `None` when `report` is some other
/// failure. The linker names its own region and a section; the author needs
/// the module, its size against the limit, and where large constant data
/// goes instead.
fn image_region_refusal(name: &str, report: &str, region: Option<u64>) -> Option<String> {
    // lld: "section '.rodata' will not fit in region 'FLASH': overflowed by
    // 5768 bytes"; GNU ld: "region `FLASH' overflowed by 5768 bytes".
    let over = report
        .lines()
        .filter(|l| l.contains("will not fit in region") || l.contains("overflowed by"))
        .filter_map(|l| {
            let tail = l.split("overflowed by").nth(1)?;
            tail.split_whitespace().next()?.parse::<u64>().ok()
        })
        .max();
    if over.is_none() && !report.contains("will not fit in region") {
        return None;
    }
    let limit = region.map_or_else(
        || "the module image region".to_string(),
        |r| format!("the {} KiB ({r} B) module image region", r / 1024),
    );
    let size = match (over, region) {
        (Some(over), Some(region)) => format!("is {} B, {over} B past", region + over),
        (Some(over), None) => format!("is {over} B past"),
        (None, _) => "does not fit".to_string(),
    };
    Some(format!(
        "module '{name}': its image (code and constant data) {size} {limit}, the most one \
         module may link. Data of that size belongs in a program the instance reads in \
         place, not in the module: name the file with `program:` on the module's graph \
         entry (or give it as an asset to a param that takes one) and read it with \
         `PROGRAM_INFO`."
    ))
}

/// The module's worst-case stack depth, read from the assembly its compile
/// wrote. `Err` says why the call graph has no bound (recursion, a frame
/// sized at run time); such a module must declare its depth.
fn measure_stack(
    asm_paths: &[PathBuf],
    triple: &str,
    linked: &std::collections::BTreeSet<String>,
) -> std::result::Result<crate::stack_depth::Depth, String> {
    let isa = crate::stack_depth::Isa::for_target(triple)
        .ok_or_else(|| format!("no stack reading for {triple}"))?;
    let mut asm = String::new();
    for p in asm_paths {
        asm.push_str(&std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?);
        asm.push('\n');
    }
    // Entry points are the module's own: the first file.
    let module_asm = std::fs::read_to_string(&asm_paths[0])
        .map_err(|e| format!("{}: {e}", asm_paths[0].display()))?;
    let roots = crate::stack_depth::entry_points(&module_asm);
    let roots: Vec<&str> = roots.iter().map(String::as_str).collect();
    crate::stack_depth::worst_case(&asm, isa, &roots, &|f| linked.contains(f))
}

/// What a module object holds that cannot work once the kernel places the
/// module: each a way the code would read a wrong address at run time. A
/// module is copied to wherever the kernel puts it, the loader applies no
/// relocation, and the image is mapped read-only and shared by every instance.
#[derive(Debug, Default)]
struct Refusals {
    /// Sections carrying an ABSOLUTE relocation: a stored address the linker
    /// fills in for a fixed load address (exemptions below).
    absolute: Vec<String>,
    /// Symbols the code reaches through a GOT entry. The entry is a stored
    /// link-time address like any absolute one, in a `.got` the packer does
    /// not carry. Under `PIC_CRATE_TYPE` and `pic_relocation_model` nothing
    /// the module defines goes this way, with one exception rustc makes: a
    /// static exported by name (`#[no_mangle]`, `#[export_name]`) whose
    /// initializer it emits as another type (any table not of bytes) loses
    /// its local marking. The rest is what the module does not define.
    got: Vec<String>,
    /// Writable statics the code reaches (`static mut`, a static with
    /// interior mutability, `.bss`, `COMMON`). The image is read-only — and
    /// one copy serves every instance — and `.bss` is not in it at all.
    writable: Vec<String>,
}

impl Refusals {
    fn is_empty(&self) -> bool {
        self.absolute.is_empty() && self.got.is_empty() && self.writable.is_empty()
    }

    /// `Err` naming every offence and its remedy, for module `name`.
    fn into_result(self, name: &str) -> Result<()> {
        if self.is_empty() {
            return Ok(());
        }
        let mut why = Vec::new();
        if !self.absolute.is_empty() {
            why.push(format!(
                "absolute pointers in {} — usual cause: a `match` that RETURNS \
                 `&[u8]`/`&str` literals (it lowers to a table of pointers), or a \
                 `const`/`static` holding references; hold names in a \
                 `name_table!` instead",
                self.absolute.join(", ")
            ));
        }
        if !self.got.is_empty() {
            why.push(format!(
                "read through a GOT entry: {} — a GOT holds link-time addresses \
                 the loader never relocates; drop `#[no_mangle]`/`#[export_name]` \
                 from data the module reads, and define it in the module",
                self.got.join(", ")
            ));
        }
        if !self.writable.is_empty() {
            why.push(format!(
                "writable static {} — a module image is read-only and shared by \
                 every instance; keep mutable state in the state block \
                 (sized by `module_facts!`), and declare read-only tables as a plain \
                 `static` or `const` with no interior mutability",
                self.writable.join(", ")
            ));
        }
        Err(Error::Module(format!(
            "{name}: {} (a module is loaded at an arbitrary address with no \
             relocation applied; see docs/architecture/module_architecture.md, \
             \"Position-independent data\")",
            why.join("; ")
        )))
    }
}

/// The offences in a relocatable object (`Refusals`).
///
/// Of absolute relocations, two shapes are exempt, each decided from the object's structure rather
/// than from a name, so neither can hide a table that code reads:
///
/// - A data section nothing in the object references — a retention static
///   (`#[used]`, kept alive by the linker script, never loaded by code). A
///   table code reads is always reached by a relocation from that code, so it
///   cannot pass this test whatever it is called.
/// - A section that is exactly one `core::panic::Location`: `[ptr][len][line]
///   [col]`, `2 * ptr + 8` bytes, a single absolute relocation at offset 0 to
///   `len` bytes ending in `.rs`. Code does reference it — the panic call site
///   passes it — but its one pointer is read only by a panic already under
///   way. A read `[&str; N]` table is the wrong size or carries more than one
///   pointer, so it cannot pass either.
///
/// An executable section is never exempt.
///
/// GOT and writable-data references are judged from any allocated section, so
/// code and data alike: a reference from a non-allocated section (debug info)
/// is never executed.
fn relocation_refusals(obj: &[u8]) -> Result<Refusals> {
    relocation_refusals_in(obj, &|_| true)
}

/// [`relocation_refusals`] over the sections `judged` names: a relocation
/// counts only when the section it is written into is one of them.
fn relocation_refusals_in(obj: &[u8], judged: &dyn Fn(&str) -> bool) -> Result<Refusals> {
    struct Shdr {
        name: u64,
        ty: u64,
        flags: u64,
        off: u64,
        size: u64,
        link: u64,
        info: u64,
        entsize: u64,
    }
    let bad = || Error::Module("object: malformed ELF".into());
    let u16_at = |o: usize| -> Result<u64> {
        let b = obj
            .get(o..o.checked_add(2).ok_or_else(bad)?)
            .ok_or_else(bad)?;
        Ok(u64::from(u16::from_le_bytes([b[0], b[1]])))
    };
    let u32_at = |o: usize| -> Result<u64> {
        let b = obj
            .get(o..o.checked_add(4).ok_or_else(bad)?)
            .ok_or_else(bad)?;
        Ok(u64::from(u32::from_le_bytes([b[0], b[1], b[2], b[3]])))
    };
    let u64_at = |o: usize| -> Result<u64> {
        let b = obj
            .get(o..o.checked_add(8).ok_or_else(bad)?)
            .ok_or_else(bad)?;
        Ok(u64::from_le_bytes(b.try_into().map_err(|_| bad())?))
    };
    let at = |base: u64, add: u64| -> Result<usize> {
        base.checked_add(add)
            .and_then(|o| usize::try_from(o).ok())
            .ok_or_else(bad)
    };
    if obj.get(0..4) != Some(b"\x7fELF") || obj.get(5) != Some(&1) {
        return Err(bad());
    }
    let elf64 = obj.get(4) == Some(&2);
    let machine = u16_at(18)?;
    let (shoff, shentsize, shnum, shstrndx) = if elf64 {
        (u64_at(40)?, u16_at(58)?, u16_at(60)?, u16_at(62)?)
    } else {
        (u32_at(32)?, u16_at(46)?, u16_at(48)?, u16_at(50)?)
    };
    let header = |i: u64| -> Result<Shdr> {
        let h = at(shoff, i.checked_mul(shentsize).ok_or_else(bad)?)?;
        Ok(if elf64 {
            Shdr {
                name: u32_at(h)?,
                ty: u32_at(h + 4)?,
                flags: u64_at(h + 8)?,
                off: u64_at(h + 24)?,
                size: u64_at(h + 32)?,
                link: u32_at(h + 40)?,
                info: u32_at(h + 44)?,
                entsize: u64_at(h + 56)?,
            }
        } else {
            Shdr {
                name: u32_at(h)?,
                ty: u32_at(h + 4)?,
                flags: u32_at(h + 8)?,
                off: u32_at(h + 16)?,
                size: u32_at(h + 20)?,
                link: u32_at(h + 24)?,
                info: u32_at(h + 28)?,
                entsize: u32_at(h + 36)?,
            }
        })
    };
    // The bytes section `shndx` holds from `from`, up to a NUL.
    let text = |shndx: u64, from: u64| -> Result<&[u8]> {
        let h = header(shndx)?;
        let s = obj.get(at(h.off, from)?..at(h.off, h.size)?).unwrap_or(&[]);
        Ok(&s[..s.iter().position(|&c| c == 0).unwrap_or(s.len())])
    };
    let name = |off: u64| -> Result<String> {
        Ok(String::from_utf8_lossy(text(shstrndx, off)?).into_owned())
    };
    // The absolute address types, per machine: stored addresses, and the
    // instruction forms that build one from immediates.
    let absolute = |ty: u64| match machine {
        // ABS64, ABS32, ABS16; MOVW_UABS_G0..G3 (and _NC), MOVW_SABS_G0..G2.
        183 => (257..=259).contains(&ty) || (263..=272).contains(&ty),
        // ABS32, TARGET1 (ABS32 to every linker this build uses), MOVW_ABS_NC,
        // MOVT_ABS, THM_MOVW_ABS_NC, THM_MOVT_ABS.
        40 => matches!(ty, 2 | 38 | 43 | 44 | 47 | 48),
        62 => ty == 1 || ty == 10 || ty == 11, // x86-64: 64, 32, 32S
        243 => ty == 1 || ty == 2,             // RISC-V: 32, 64
        _ => false,
    };
    // The types that make the linker build a GOT entry, or address the GOT.
    let through_got = |ty: u64| match machine {
        // MOVW_GOTOFF_G0..G3, GOTREL64/32, GOT_LD_PREL19, LD64_GOTOFF_LO15,
        // ADR_GOT_PAGE, LD64_GOT_LO12_NC, LD64_GOTPAGE_LO15.
        183 => (300..=313).contains(&ty),
        // GOTOFF32, BASE_PREL, GOT_BREL, GOT_ABS, GOT_PREL, GOT_BREL12,
        // GOTOFF12, GOTRELAX.
        40 => matches!(ty, 24..=26 | 95..=99),
        62 => matches!(ty, 3 | 9 | 41 | 42), // x86-64: GOT32, GOTPCREL(X)
        243 => ty == 20,                     // RISC-V: GOT_HI20
        _ => false,
    };
    // One relocation entry: (offset in its target, type, symbol index, addend).
    let entry = |rel: &Shdr, e: u64| -> Result<(u64, u64, u64, u64)> {
        let r = at(rel.off, e)?;
        let rela = rel.ty == 4;
        Ok(if elf64 {
            let info = u64_at(r + 8)?;
            let addend = if rela { u64_at(r + 16)? } else { 0 };
            (u64_at(r)?, info & 0xffff_ffff, info >> 32, addend)
        } else {
            let info = u32_at(r + 4)?;
            let addend = if rela { u32_at(r + 8)? } else { 0 };
            (u32_at(r)?, info & 0xff, info >> 8, addend)
        })
    };
    // The (value, section) a symbol index names.
    let symbol = |symtab: &Shdr, sym: u64| -> Result<(u64, u64)> {
        let s = at(symtab.off, sym.checked_mul(symtab.entsize).ok_or_else(bad)?)?;
        Ok(if elf64 {
            (u64_at(s + 8)?, u16_at(s + 6)?)
        } else {
            (u32_at(s + 4)?, u16_at(s + 14)?)
        })
    };
    // A symbol's name as the source spells it: a section symbol is named by
    // its section, every other by the symbol table's string table.
    let symbol_name = |symtab: &Shdr, sym: u64| -> Result<String> {
        let s = at(symtab.off, sym.checked_mul(symtab.entsize).ok_or_else(bad)?)?;
        let (st_name, st_info) = if elf64 {
            (u32_at(s)?, u64::from(*obj.get(s + 4).ok_or_else(bad)?))
        } else {
            (u32_at(s)?, u64::from(*obj.get(s + 12).ok_or_else(bad)?))
        };
        const STT_SECTION: u64 = 3;
        if st_info & 0xf == STT_SECTION {
            let (_, shndx) = symbol(symtab, sym)?;
            return name(header(shndx)?.name);
        }
        let raw = String::from_utf8_lossy(text(symtab.link, st_name)?).into_owned();
        Ok(crate::stack_depth::demangle(&raw))
    };
    // The named symbols of section `shndx` whose bytes hold one of `offsets`:
    // the item a refused address sits in, as the source names it. A table
    // the compiler made has no symbol of its own; its section is named for it.
    let symbols_holding = |symtab: &Shdr, shndx: u64, offsets: &[u64]| -> Result<Vec<String>> {
        let mut names = Vec::new();
        if symtab.entsize == 0 {
            return Ok(names);
        }
        let count = symtab.size / symtab.entsize;
        for sym in 0..count {
            let s = at(symtab.off, sym.checked_mul(symtab.entsize).ok_or_else(bad)?)?;
            let (st_name, st_info, st_shndx, value, size) = if elf64 {
                (
                    u32_at(s)?,
                    u64::from(*obj.get(s + 4).ok_or_else(bad)?),
                    u16_at(s + 6)?,
                    u64_at(s + 8)?,
                    u64_at(s + 16)?,
                )
            } else {
                (
                    u32_at(s)?,
                    u64::from(*obj.get(s + 12).ok_or_else(bad)?),
                    u16_at(s + 14)?,
                    u32_at(s + 4)?,
                    u32_at(s + 8)?,
                )
            };
            const STT_SECTION: u64 = 3;
            const STT_FILE: u64 = 4;
            if st_shndx != shndx || st_name == 0 || matches!(st_info & 0xf, STT_SECTION | STT_FILE)
            {
                continue;
            }
            let holds = |o: u64| o >= value && (o < value.saturating_add(size) || o == value);
            if offsets.iter().any(|&o| holds(o)) {
                let n = symbol_name(symtab, sym)?;
                if !names.contains(&n) {
                    names.push(n);
                }
            }
        }
        Ok(names)
    };
    // Relocation sections: SHT_RELA (4) or SHT_REL (9), with a usable entry size.
    let rel_sections = || -> Result<Vec<Shdr>> {
        let mut v = Vec::new();
        for i in 0..shnum {
            let h = header(i)?;
            if (h.ty == 4 || h.ty == 9) && h.entsize != 0 {
                v.push(h);
            }
        }
        Ok(v)
    };
    let rels = rel_sections()?;
    // The functions whose code addresses section `shndx`: where the source
    // reads a refused table, which a table the compiler made (a promoted
    // `&CONST`, `anon.*`) is otherwise not located by.
    let users = |shndx: u64| -> Result<Vec<String>> {
        let mut names: Vec<String> = Vec::new();
        for rel in &rels {
            let code = header(rel.info)?;
            if code.flags & 0x4 == 0 {
                continue;
            }
            let symtab = header(rel.link)?;
            let mut offsets = Vec::new();
            let mut e = 0u64;
            while e.checked_add(rel.entsize).is_some_and(|n| n <= rel.size) {
                let (r_off, _, sym, _) = entry(rel, e)?;
                e += rel.entsize;
                if sym != 0 && symbol(&symtab, sym)?.1 == shndx {
                    offsets.push(r_off);
                }
            }
            if offsets.is_empty() {
                continue;
            }
            for n in symbols_holding(&symtab, rel.info, &offsets)? {
                if !names.contains(&n) {
                    names.push(n);
                }
            }
        }
        Ok(names)
    };

    // Every section some OTHER section's relocation points into. A section
    // index at or past SHN_LORESERVE (0xff00) is a special marker, not a section.
    let mut referenced = vec![false; usize::try_from(shnum).map_err(|_| bad())?];
    for rel in &rels {
        let symtab = header(rel.link)?;
        let mut e = 0u64;
        while e.checked_add(rel.entsize).is_some_and(|n| n <= rel.size) {
            let (_, _, sym, _) = entry(rel, e)?;
            e += rel.entsize;
            let (_, shndx) = symbol(&symtab, sym)?;
            if shndx != 0 && shndx < 0xff00 && shndx != rel.info {
                if let Some(slot) = usize::try_from(shndx)
                    .ok()
                    .and_then(|i| referenced.get_mut(i))
                {
                    *slot = true;
                }
            }
        }
    }

    const SHF_WRITE: u64 = 0x1;
    const SHF_ALLOC: u64 = 0x2;
    const SHF_EXECINSTR: u64 = 0x4;
    const SHT_NOBITS: u64 = 8;
    const SHN_COMMON: u64 = 0xfff2;
    let mut found = Refusals::default();

    // Whether symbol `sym` of a relocation written into section `into` is
    // writable data.
    let writable_data = |symtab: &Shdr, sym: u64, into: u64| -> Result<bool> {
        let (_, shndx) = symbol(symtab, sym)?;
        Ok(if shndx == SHN_COMMON {
            true
        } else if shndx == 0 || shndx >= 0xff00 || shndx == into {
            false
        } else {
            let h = header(shndx)?;
            // `.data.rel.ro` is constant data LLVM marks writable only
            // because a dynamic linker would patch its pointers; this
            // build has none, its pointers are judged as absolute
            // relocations, and the linker script places it in `.rodata`.
            let relro = name(h.name)?.starts_with(".data.rel.ro");
            h.flags & SHF_ALLOC != 0 && (h.ty == SHT_NOBITS || (h.flags & SHF_WRITE != 0 && !relro))
        })
    };

    // GOT and writable-data references, from every allocated section.
    for rel in &rels {
        let into = header(rel.info)?;
        if into.flags & SHF_ALLOC == 0 || !judged(&name(into.name)?) {
            continue;
        }
        let symtab = header(rel.link)?;
        let mut e = 0u64;
        while e.checked_add(rel.entsize).is_some_and(|n| n <= rel.size) {
            let (_, ty, sym, _) = entry(rel, e)?;
            e += rel.entsize;
            if sym == 0 {
                continue;
            }
            if through_got(ty) {
                found.got.push(symbol_name(&symtab, sym)?);
                continue;
            }
            if writable_data(&symtab, sym, rel.info)? {
                found.writable.push(symbol_name(&symtab, sym)?);
            }
        }
    }
    found.got.sort();
    found.got.dedup();
    found.writable.sort();
    found.writable.dedup();

    // Absolute relocations.
    let ptr = if elf64 { 8u64 } else { 4 };
    for rel in &rels {
        let target = header(rel.info)?;
        if !judged(&name(target.name)?) {
            continue;
        }
        let symtab = header(rel.link)?;
        // Every absolute relocation into this section: (offset, bytes it points at).
        let mut absolutes: Vec<(u64, u64, u64)> = Vec::new(); // (r_off, shndx, address)
        let mut e = 0u64;
        while e.checked_add(rel.entsize).is_some_and(|n| n <= rel.size) {
            let (r_off, ty, sym, addend) = entry(rel, e)?;
            e += rel.entsize;
            // The address of writable data (a literal pool's word under
            // `ropi`) is refused once, as the writable static it reaches.
            if !absolute(ty) || (sym != 0 && writable_data(&symtab, sym, rel.info)?) {
                continue;
            }
            // A REL entry keeps its addend in the word it relocates.
            let addend = if rel.ty == 4 {
                addend
            } else {
                u32_at(at(target.off, r_off)?)?
            };
            let (value, shndx) = symbol(&symtab, sym)?;
            absolutes.push((r_off, shndx, value.wrapping_add(addend)));
        }
        if absolutes.is_empty() {
            continue;
        }
        let executable = target.flags & SHF_EXECINSTR != 0;
        let unreferenced = !referenced
            .get(usize::try_from(rel.info).map_err(|_| bad())?)
            .copied()
            .unwrap_or(false);
        // Exactly one `core::panic::Location`.
        let location = || -> Result<bool> {
            let [(0, shndx, addr)] = absolutes[..] else {
                return Ok(false);
            };
            if target.size != 2 * ptr + 8 {
                return Ok(false);
            }
            let len = if elf64 {
                u64_at(at(target.off, ptr)?)?
            } else {
                u32_at(at(target.off, ptr)?)?
            };
            let path = header(shndx)?;
            let from = at(path.off, addr)?;
            let Some(to) = usize::try_from(len).ok().and_then(|l| from.checked_add(l)) else {
                return Ok(false);
            };
            let inside = to <= at(path.off, path.size)?;
            Ok(len > 0 && inside && obj.get(from..to).is_some_and(|b| b.ends_with(b".rs")))
        };
        if executable || !(unreferenced || location()?) {
            let section = name(target.name)?;
            let offsets: Vec<u64> = absolutes.iter().map(|&(o, _, _)| o).collect();
            let holders = symbols_holding(&symtab, rel.info, &offsets)?;
            let held = if holders.is_empty() {
                section
            } else {
                format!("{} in {section}", holders.join(", "))
            };
            let used = if executable {
                Vec::new()
            } else {
                users(rel.info)?
            };
            found.absolute.push(match used.len() {
                0 => held,
                n @ 1..=4 => format!("{held} (read by {})", used[..n].join(", ")),
                n => format!(
                    "{held} (read by {} and {} more)",
                    used[..4].join(", "),
                    n - 4
                ),
            });
        }
    }
    Ok(found)
}

fn compile_module_wasm(
    cand: &Candidate,
    spec: &AbiSpec,
    out_dir: &Path,
    opts: &BuildOpts,
    sdk: &sdk_rlibs::SdkLibs,
) -> Result<BuildOutcome> {
    let wasm_path = out_dir.join(format!("{}.wasm", cand.name));
    let out_path = out_dir.join(format!("{}.fmod", cand.name));

    let mut rustc = Command::new("rustc");
    rustc
        .arg("--crate-type=cdylib")
        .arg("--edition")
        .arg(&cand.edition)
        .arg("--target")
        .arg(spec.module_target)
        .arg("-C")
        .arg(format!(
            "opt-level={}",
            cand.wasm_opt_level.as_deref().unwrap_or("z")
        ))
        .arg("-C")
        .arg("strip=symbols")
        .args(MODULE_CODEGEN_ARGS)
        .args(remap_args(&opts.project_root));
    if !cand.wasm_target_features.is_empty() {
        let plus: Vec<String> = cand
            .wasm_target_features
            .iter()
            .map(|f| format!("+{f}"))
            .collect();
        rustc
            .arg("-C")
            .arg(format!("target-feature={}", plus.join(",")));
    }
    rustc
        .args(cfg_abi_args(spec))
        .args(cfg_feature_args(cand))
        .args(sdk.extern_args())
        .envs([sdk.env()]);
    if opts.strict {
        rustc.arg("-D").arg("warnings");
    } else {
        rustc.arg("-W").arg("warnings");
        rustc.arg("-D").arg("unfulfilled_lint_expectations");
    }
    rustc.arg("-o").arg(&wasm_path).arg(&cand.entry);
    if opts.verbose {
        eprintln!("[modules] rustc (wasm) {cand_name}", cand_name = cand.name);
    }
    let outcome = run_step_capture(rustc, "rustc")?;
    let log = out_dir.join(format!("{}.log", cand.name));
    if outcome.success {
        let _ = std::fs::remove_file(&log);
    } else {
        let _ = std::fs::remove_file(&wasm_path);
        let _ = std::fs::remove_file(&out_path);
        let detail = failure_detail(&outcome.stderr, &log, opts.verbose);
        // A module that declares `wasm` in `hardware_targets` must compile for
        // wasm, so a failure there is real breakage (an SDK ABI change, say)
        // and fails the build. A module that does not claim wasm is legitimately
        // not a wasm payload, and skipping it is correct.
        if cand.hardware_targets.iter().any(|t| t == "wasm") {
            return Err(Error::Module(format!(
                "{}: declares `wasm` target but wasm32 compile failed:{detail}",
                cand.name
            )));
        }
        return Ok(BuildOutcome::Skipped(format!(
            "wasm32 compile failed (module does not declare `wasm`):{detail}"
        )));
    }

    // Verify the wasm exports the canonical wasm-payload entry
    // points. Symbol-name grep over the binary is the same heuristic
    // shell tooling uses, so the accepted module set is identical.
    let wasm_bytes = std::fs::read(&wasm_path)?;
    let has_init = needle_in(&wasm_bytes, b"module_init_wasm");
    let has_step = needle_in(&wasm_bytes, b"module_step_wasm");
    if !has_init || !has_step {
        let _ = std::fs::remove_file(&wasm_path);
        let _ = std::fs::remove_file(&out_path);
        // As for a failed compile: a module that declares `wasm` owes a wasm
        // payload, and `publish` refuses a project whose declared shelf is
        // missing it, so the build fails here rather than at publish.
        if cand.hardware_targets.iter().any(|t| t == "wasm") {
            return Err(Error::Module(format!(
                "{}: declares `wasm` target but exports no module_init_wasm + \
                 module_step_wasm (`fluxor_rt::wasm_entry!()`)",
                cand.name
            )));
        }
        return Ok(BuildOutcome::Skipped(
            "compiles for wasm32 but missing module_init_wasm + module_step_wasm exports"
                .to_string(),
        ));
    }

    pack_fmod_wasm(
        &wasm_path,
        &out_path,
        &cand.embed_name,
        cand.type_id,
        Some(&cand.manifest),
        Some(spec.abi_id),
        cand.variant.as_deref(),
    )?;
    Ok(BuildOutcome::Built)
}

fn pick_linker_script(cand: &Candidate, project_root: &Path) -> PathBuf {
    // 1. Per-module override wins.
    let local = cand.dir.join("module.ld");
    if local.exists() {
        return local;
    }
    // 2. The runtime's, from `crates/fluxor-rt` here or the synced tree in
    //    any other project. Absent both, the conventional path, so the
    //    link error names a place to look.
    sdk_rlibs::module_ld(project_root).unwrap_or_else(|| project_root.join("modules/module.ld"))
}

/// Run a compile or link step, capturing its diagnostics into the error.
///
/// Captured rather than inherited. Several of these run at a time, and a
/// child writing to a shared stderr interleaves with — and shreds — the
/// in-place progress line. Folding the output into the returned error
/// attaches it to the module that produced it, which is where a reader needs
/// it when four compiles are in flight.
/// Run a build step; on failure its whole stderr is written to `log` (a
/// failed module's `<name>.log` beside its artefact, removed when it
/// builds) and the error carries [`failure_detail`].
fn run_step(mut cmd: Command, name: &str, log: &Path, verbose: bool) -> Result<()> {
    let out = cmd
        .output()
        .map_err(|e| Error::Module(format!("{name}: {e}")))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(Error::Module(format!(
            "{name} exited {}{}",
            out.status.code().unwrap_or(-1),
            failure_detail(&stderr, log, verbose)
        )));
    }
    let _ = std::fs::remove_file(log);
    Ok(())
}

/// Lines of a failed step's stderr an error shows without `--verbose`.
const FAILURE_TAIL_LINES: usize = 20;

/// What an error says of a failed step's `stderr`: all of it under
/// `verbose`, else its last [`FAILURE_TAIL_LINES`] (rustc and ld put the
/// diagnostic that matters last), then where the whole of it was written.
fn failure_detail(stderr: &str, log: &Path, verbose: bool) -> String {
    let lines: Vec<&str> = stderr.lines().collect();
    let shown = if verbose {
        &lines[..]
    } else {
        &lines[lines.len().saturating_sub(FAILURE_TAIL_LINES)..]
    };
    let mut detail = String::new();
    if shown.len() < lines.len() {
        detail.push_str(&format!(
            "\n    ({} earlier lines; --verbose shows them)",
            lines.len() - shown.len()
        ));
    }
    for l in shown {
        detail.push_str("\n    ");
        detail.push_str(l);
    }
    if std::fs::write(log, stderr).is_ok() {
        detail.push_str(&format!("\n    full output: {}", log.display()));
    }
    detail
}

struct CaptureOutcome {
    success: bool,
    stderr: String,
}

fn run_step_capture(mut cmd: Command, name: &str) -> Result<CaptureOutcome> {
    let output = cmd
        .output()
        .map_err(|e| Error::Module(format!("{name}: {e}")))?;
    Ok(CaptureOutcome {
        success: output.status.success(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    })
}

fn needle_in(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// `fluxor modules clean` — remove every `.fmod` (and adjacent `.o` /
/// `.elf` / `.wasm` intermediates) under the resolved output root.
pub fn clean(opts: &BuildOpts) -> Result<usize> {
    let mut removed = 0usize;
    if !opts.out_root.exists() {
        return Ok(0);
    }
    for entry in walkdir::WalkDir::new(&opts.out_root)
        .into_iter()
        .filter_map(std::result::Result::ok)
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let ext = entry.path().extension().and_then(|s| s.to_str());
        if matches!(ext, Some("fmod" | "o" | "elf" | "wasm" | "stamp" | "log"))
            && std::fs::remove_file(entry.path()).is_ok()
        {
            removed += 1;
        }
    }
    Ok(removed)
}

/// `fluxor modules list` — human-readable inventory of every module
/// discovered under the project's `modules/` tree.
///
/// Reports the whole inventory, host-provider modules included: they are
/// modules a graph can bind, they just carry no source to build.
pub fn list(project_root: &Path) -> Result<Vec<ModuleSummary>> {
    let cands = discover_all(project_root)?;
    Ok(cands
        .into_iter()
        .map(|c| ModuleSummary {
            name: c.name,
            entry: c.entry,
            manifest: c.manifest,
            hardware_targets: c.hardware_targets,
            type_id: c.type_id,
            host_provider: c.host_provider,
        })
        .collect())
}

#[derive(Debug)]
pub struct ModuleSummary {
    pub name: String,
    pub entry: PathBuf,
    pub manifest: PathBuf,
    pub hardware_targets: Vec<String>,
    pub type_id: u8,
    /// A host provider realises it (`[host_provider]`): no entry file
    /// exists at `entry`.
    pub host_provider: bool,
}

/// The project-relative `target/fluxor/<abi>/modules` directory whose
/// artefacts a target LOADS, from a descriptor the caller already holds: the
/// default [`select_module_root`] falls back to. Every target sharing an ABI
/// shares the directory.
pub fn modules_dir_for(desc: &crate::target::TargetDescriptor) -> PathBuf {
    PathBuf::from("target/fluxor")
        .join(desc.module_abi())
        .join("modules")
}

/// The default location of a target's modules: `<out_root>/<abi>/modules`.
///
/// This is the layout alone. A consumer that reads `.fmod` bytes must go
/// through [`module_root`] (or [`select_module_root`]), which puts the
/// explicit `--module-root` and `$FLUXOR_MODULE_ROOT` ahead of it.
pub fn resolve(project_root: &Path, out_root: &Path, target: &str) -> PathBuf {
    // A BOARD is a legitimate subject here even though it is not a
    // legitimate build target: its modules live on its silicon's ABI
    // shelf, and where they live is the whole question. An unknown name
    // still gets a deterministic answer: the caller is printing a path.
    let abi = crate::target::load_target(target, project_root)
        .map(|d| d.module_abi().to_string())
        .unwrap_or_else(|_| target.to_string());
    out_root.join(abi).join("modules")
}

/// Environment variable naming the module root: the directory holding
/// the `.fmod` artefacts for the target being operated on.
pub const ENV_MODULE_ROOT: &str = "FLUXOR_MODULE_ROOT";

/// The module root for a target named by `target`: [`select_module_root`]
/// over [`resolve`]'s default location.
pub fn module_root(
    explicit: Option<&Path>,
    project_root: &Path,
    out_root: &Path,
    target: &str,
) -> Result<PathBuf> {
    select_module_root(explicit, resolve(project_root, out_root, target))
}

/// THE module-root resolution, shared by every subcommand that locates
/// `.fmod` artefacts (`run` including `--replicas`, `build`, `flash`,
/// `modules resolve`, package staging). Order:
///
///   1. the explicit `--module-root <path>`;
///   2. `$FLUXOR_MODULE_ROOT` (an empty value counts as unset);
///   3. `default_dir`, the project's `target/fluxor/<abi>/modules`.
///
/// A root chosen by 1 or 2 is a statement of intent, so it is validated
/// and never replaced: it must name an existing directory that holds at
/// least one `.fmod`, otherwise resolution fails naming where the path
/// came from. Relative paths are taken against the current directory. The
/// default is returned as given, existing or not: asking where the
/// artefacts will be built is legitimate before they exist, and consumers
/// that need the bytes report the missing directory themselves.
pub fn select_module_root(explicit: Option<&Path>, default_dir: PathBuf) -> Result<PathBuf> {
    let cwd = std::env::current_dir()
        .map_err(|e| Error::Config(format!("cannot resolve a module root: current dir: {e}")))?;
    select_module_root_with(
        explicit,
        std::env::var_os(ENV_MODULE_ROOT).as_deref(),
        &cwd,
        default_dir,
    )
}

fn select_module_root_with(
    explicit: Option<&Path>,
    env: Option<&std::ffi::OsStr>,
    cwd: &Path,
    default_dir: PathBuf,
) -> Result<PathBuf> {
    let (raw, origin) = match (explicit, env) {
        (Some(p), _) => (p, "--module-root".to_string()),
        (None, Some(v)) if !v.is_empty() => (Path::new(v), format!("${ENV_MODULE_ROOT}")),
        _ => return Ok(default_dir),
    };
    if raw.as_os_str().is_empty() {
        return Err(Error::Config(format!("{origin} is an empty path")));
    }
    let root = cwd.join(raw);
    if !root.is_dir() {
        return Err(Error::Config(format!(
            "{origin} names {}, which is not a directory",
            root.display()
        )));
    }
    std::fs::read_dir(&root)
        .map_err(|e| Error::Config(format!("{origin}: reading {}: {e}", root.display())))?;
    if !holds_fmod(&root) {
        return Err(Error::Config(format!(
            "{origin} names {}, which holds no .fmod modules",
            root.display()
        )));
    }
    Ok(root)
}

/// Whether `dir` is a directory holding at least one `.fmod`.
pub fn holds_fmod(dir: &Path) -> bool {
    std::fs::read_dir(dir).is_ok_and(|entries| {
        entries
            .filter_map(|e| e.ok())
            .any(|e| e.path().extension().is_some_and(|x| x == "fmod"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The crates a module links, built for `spec` under one directory the
    /// tests share and cached across runs (the stamps keep them current).
    /// One build at a time: two tests of one binary would otherwise write
    /// the same files at once.
    fn test_rlibs(spec: &AbiSpec) -> sdk_rlibs::SdkLibs {
        static ONE_BUILD: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _held = ONE_BUILD
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        sdk_rlibs::ensure(
            &repo_root(),
            &repo_root().join("target/fluxor-tests"),
            spec,
            true,
            false,
        )
        .expect("the crates build")
    }

    /// A module too large for the image region is refused in the author's
    /// terms: the module, its size against the region the link script
    /// states, and where data of that size goes. Any other link failure is
    /// left to the linker's own words.
    #[test]
    fn an_oversize_module_image_is_refused_naming_the_module_and_the_region() {
        let script = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../crates/fluxor-rt/module.ld"),
        )
        .unwrap();
        // The runtime's script takes its region from the link; a module's
        // own may state one.
        assert!(script.contains(MODULE_IMAGE_LENGTH_SYMBOL));
        assert_eq!(image_region_bytes(&script), None);
        assert_eq!(
            image_region_bytes("MEMORY { FLASH (rx) : ORIGIN = 0, LENGTH = 512K }"),
            Some(512 * 1024)
        );
        let lld = "rust-lld: error: section '.rodata' will not fit in region 'FLASH': \
                   overflowed by 5768 bytes\nrust-lld: error: section '.data' will not fit in \
                   region 'FLASH': overflowed by 5768 bytes\n";
        let gnu = "ld: mod.elf section `.rodata' will not fit in region `FLASH'\n\
                   ld: region `FLASH' overflowed by 5768 bytes\n";
        for report in [lld, gnu] {
            let e =
                image_region_refusal("glyph_atlas", report, Some(512 * 1024)).expect("an overflow");
            assert!(
                e.contains("module 'glyph_atlas'")
                    && e.contains("is 530056 B, 5768 B past")
                    && e.contains("512 KiB (524288 B)")
                    && e.contains("`program:`")
                    && !e.contains("FLASH"),
                "{e}"
            );
        }
        assert_eq!(
            image_region_refusal("m", "rust-lld: error: undefined symbol: memchr\n", None),
            None
        );
    }

    /// A repo of portable cores only (a module tree with no manifests, so
    /// no `[ci].targets`) lints nothing, as its build builds nothing.
    #[test]
    fn module_clippy_over_no_module_manifests_lints_nothing() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join("fluxor.toml"),
            "[project]\nname = \"p\"\nversion = \"0.0.1\"\n",
        )
        .unwrap();
        std::fs::create_dir_all(root.path().join("modules/common")).unwrap();
        std::fs::write(
            root.path().join("modules/common/core.rs"),
            "pub fn f() {}\n",
        )
        .unwrap();
        let report = clippy_check_modules(root.path(), false).unwrap();
        assert_eq!(report.checked, 0);
        assert!(report.failed.is_empty());
    }

    /// A minimal little-endian relocatable object: `.shstrtab`, a string
    /// section holding `pointee`, a symbol table whose symbol 1 names that
    /// section, then for each `(target, reloc_type)` a data section and a
    /// relocation section with one entry of that type, through symbol 1.
    fn object(elf64: bool, machine: u16, relocs: &[(&str, u32)], pointee: &[u8]) -> Vec<u8> {
        let mut names = vec![0u8];
        let mut name = |s: &str| {
            let at = names.len() as u32;
            names.extend_from_slice(s.as_bytes());
            names.push(0);
            at
        };
        // (name, type, offset-in-body, size, link, info, entsize)
        type Sh = (u32, u32, usize, usize, u32, u32, usize);
        let mut shdrs: Vec<Sh> = vec![(0, 0, 0, 0, 0, 0, 0)];
        let shstr = name(".shstrtab");
        let rodata = name(".rodata.str");
        let symtab = name(".symtab");
        let mut body: Vec<u8> = Vec::new();
        shdrs.push((shstr, 3, 0, 0, 0, 0, 0)); // 1: filled in below
        let at = body.len();
        body.extend_from_slice(pointee);
        body.push(0);
        shdrs.push((rodata, 1, at, pointee.len() + 1, 0, 0, 0)); // 2
        let sym_ent = if elf64 { 24 } else { 16 };
        let at = body.len();
        body.extend_from_slice(&vec![0u8; sym_ent]); // symbol 0: null
        let mut sym = vec![0u8; sym_ent];
        if elf64 {
            sym[6..8].copy_from_slice(&2u16.to_le_bytes());
        } else {
            sym[14..16].copy_from_slice(&2u16.to_le_bytes());
        }
        body.extend_from_slice(&sym); // symbol 1: section 2, value 0
        shdrs.push((symtab, 2, at, 2 * sym_ent, 0, 0, sym_ent)); // 3
        let mut pending = Vec::new();
        for (target, ty) in relocs {
            pending.push((name(target), name(&format!(".rela{target}")), *ty));
        }
        for (t, r, ty) in pending {
            let data_idx = shdrs.len() as u32;
            let at = body.len();
            body.extend_from_slice(&[0u8; 8]);
            shdrs.push((t, 1, at, 8, 0, 0, 0));
            let at = body.len();
            let entsize = if elf64 { 24 } else { 8 };
            if elf64 {
                body.extend_from_slice(&0u64.to_le_bytes());
                body.extend_from_slice(&((1u64 << 32) | u64::from(ty)).to_le_bytes());
                body.extend_from_slice(&0i64.to_le_bytes());
            } else {
                body.extend_from_slice(&0u32.to_le_bytes());
                body.extend_from_slice(&((1u32 << 8) | ty).to_le_bytes());
            }
            let kind = if elf64 { 4 } else { 9 };
            shdrs.push((r, kind, at, entsize, 3, data_idx, entsize));
        }
        let names_at = body.len();
        body.extend_from_slice(&names);
        shdrs[1].2 = names_at;
        shdrs[1].3 = names.len();
        let ehsize = if elf64 { 64 } else { 52 };
        let shentsize = if elf64 { 64 } else { 40 };
        let shoff = ehsize + body.len();
        let mut out = vec![0u8; ehsize];
        out[0..4].copy_from_slice(b"\x7fELF");
        out[4] = if elf64 { 2 } else { 1 };
        out[5] = 1;
        out[18..20].copy_from_slice(&machine.to_le_bytes());
        let n = shdrs.len() as u16;
        if elf64 {
            out[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
            out[58..60].copy_from_slice(&(shentsize as u16).to_le_bytes());
            out[60..62].copy_from_slice(&n.to_le_bytes());
            out[62..64].copy_from_slice(&1u16.to_le_bytes());
        } else {
            out[32..36].copy_from_slice(&(shoff as u32).to_le_bytes());
            out[46..48].copy_from_slice(&(shentsize as u16).to_le_bytes());
            out[48..50].copy_from_slice(&n.to_le_bytes());
            out[50..52].copy_from_slice(&1u16.to_le_bytes());
        }
        out.extend_from_slice(&body);
        for (nm, ty, off, size, link, info, ent) in shdrs {
            let mut h = vec![0u8; shentsize];
            let off = if ty == 0 { 0 } else { ehsize + off };
            h[0..4].copy_from_slice(&nm.to_le_bytes());
            h[4..8].copy_from_slice(&ty.to_le_bytes());
            if elf64 {
                h[24..32].copy_from_slice(&(off as u64).to_le_bytes());
                h[32..40].copy_from_slice(&(size as u64).to_le_bytes());
                h[40..44].copy_from_slice(&link.to_le_bytes());
                h[44..48].copy_from_slice(&info.to_le_bytes());
                h[56..64].copy_from_slice(&(ent as u64).to_le_bytes());
            } else {
                h[16..20].copy_from_slice(&(off as u32).to_le_bytes());
                h[20..24].copy_from_slice(&(size as u32).to_le_bytes());
                h[24..28].copy_from_slice(&link.to_le_bytes());
                h[28..32].copy_from_slice(&info.to_le_bytes());
                h[36..40].copy_from_slice(&(ent as u32).to_le_bytes());
            }
            out.extend_from_slice(&h);
        }
        out
    }

    /// One source holding every shape the lint has to tell apart, compiled
    /// the way `modules build` compiles a PIC module. Real objects, because the
    /// question is what rustc emits — a hand-built ELF can only restate the
    /// rule it is meant to test.
    const LINT_CASES: &str = r#"
#![no_std]
#[panic_handler] fn p(_: &core::panic::PanicInfo) -> ! { loop {} }
// A retention static: kept by the linker script, never read.
#[used] pub static _KEEP_RETAINED: [unsafe extern "C" fn(*mut u8, u8, usize); 1] = [nop];
unsafe extern "C" fn nop(_: *mut u8, _: u8, _: usize) {}
// A table named like a retention static that code DOES read.
pub static _KEEP_READ: [&[u8]; 2] = [b"alpha", b"beta"];
#[no_mangle] pub extern "C" fn read_keep(i: usize) -> *const u8 { _KEEP_READ[i & 1].as_ptr() }
// A read table whose every string ends in `.rs`, like a panic location's.
pub static RS_NAMES: [&[u8]; 2] = [b"src/a.rs", b"src/b.rs"];
#[no_mangle] pub extern "C" fn read_rs(i: usize) -> *const u8 { RS_NAMES[i & 1].as_ptr() }
// A bounds check: its panic location is a `core::panic::Location`.
#[no_mangle] pub extern "C" fn index(s: &[u8; 4], i: usize) -> u8 { s[i] }
// A `match` returning literals: lowered to a table of pointers.
#[no_mangle] pub extern "C" fn name(i: u8) -> *const u8 {
    (match i { 0 => b"zero" as &[u8], 1 => b"one", 2 => b"two", _ => b"many" }).as_ptr()
}
"#;

    fn compiled(target: &str) -> Vec<u8> {
        compiled_source(target, "lint", LINT_CASES)
    }

    /// `source` compiled as `modules build` compiles a PIC module, at `-O`
    /// and without `PIC_LLVM_ARGS`: what the lint sees of the raw codegen.
    fn compiled_source(target: &str, tag: &str, source: &str) -> Vec<u8> {
        compiled_with(target, tag, source, &["-O"])
    }

    /// `source` compiled for `target` under `PIC_CRATE_TYPE` and
    /// `pic_relocation_model`, with `extra` rustc arguments.
    fn compiled_with(target: &str, tag: &str, source: &str, extra: &[&str]) -> Vec<u8> {
        let dir =
            std::env::temp_dir().join(format!("fluxor-{tag}-{}-{target}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        let src = dir.join("cases.rs");
        let obj = dir.join("cases.o");
        std::fs::write(&src, source).expect("write source");
        let out = std::process::Command::new("rustc")
            .args(["--target", target, "--crate-type", PIC_CRATE_TYPE])
            .args(extra)
            .arg("-C")
            .arg(format!("relocation-model={}", pic_relocation_model(target)))
            .args(["--emit", "obj", "-o"])
            .arg(&obj)
            .arg(&src)
            .output()
            .expect("rustc runs");
        assert!(
            out.status.success(),
            "rustc --target {target}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let bytes = std::fs::read(&obj).expect("object");
        let _ = std::fs::remove_dir_all(&dir);
        bytes
    }

    /// Every table code reads is refused, whatever it is called and whatever
    /// its strings end in; a retention static and a panic location pass.
    ///
    /// A `match` returning literals builds no table of absolute pointers
    /// under the target's relocation model: on AArch64 LLVM lowers it to a
    /// table of PC-relative offsets (`PREL32`), and under `ropi` on Thumb
    /// to no table of addresses at all. A `static` of references is
    /// absolute everywhere.
    #[test]
    fn the_lint_refuses_every_table_code_reads_and_nothing_else() {
        for target in [
            "thumbv6m-none-eabi",
            "thumbv8m.main-none-eabi",
            "aarch64-unknown-none",
        ] {
            let found = relocation_refusals(&compiled(target))
                .expect("parses")
                .absolute;
            let has = |needle: &str| found.iter().any(|s| s.contains(needle));
            assert!(
                !has("switch.table.name"),
                "{target}: match table: {found:?}"
            );
            assert!(
                has("_KEEP_READ"),
                "{target}: a read `_KEEP_` table passed: {found:?}"
            );
            assert!(
                has("RS_NAMES"),
                "{target}: a read table of `.rs` names passed: {found:?}"
            );
            assert!(
                !has("_KEEP_RETAINED"),
                "{target}: retention static refused: {found:?}"
            );
            assert!(
                !has(".Lanon"),
                "{target}: panic location refused: {found:?}"
            );
            assert_eq!(found.len(), 2, "{target}: {found:?}");
        }
    }

    /// The shapes `opt-level=z` lowers to lookup tables of addresses: a dense
    /// `match` returning `&str`, and one returning `fn` pointers, each
    /// indexed by a value the compiler cannot see.
    const SWITCH_CASES: &str = r#"
#![no_std]
#[panic_handler] fn p(_: &core::panic::PanicInfo) -> ! { loop {} }
#[inline(never)] fn f0(x: u32) -> u32 { x.wrapping_add(1) }
#[inline(never)] fn f1(x: u32) -> u32 { x.wrapping_mul(3) }
#[inline(never)] fn f2(x: u32) -> u32 { x ^ 0x55 }
#[inline(never)] fn f3(x: u32) -> u32 { x >> 1 }
#[inline(never)] fn f4(x: u32) -> u32 { x << 2 }
#[inline(never)] fn f5(x: u32) -> u32 { !x }
#[inline(never)] fn f6(x: u32) -> u32 { x.rotate_left(5) }
#[inline(never)] fn f7(x: u32) -> u32 { x.wrapping_sub(9) }
fn name(i: u8) -> &'static str {
    match i {
        0 => "zero", 1 => "one", 2 => "two", 3 => "three", 4 => "four", 5 => "five",
        6 => "six", 7 => "seven", 8 => "eight", 9 => "nine", _ => "many",
    }
}
fn op(i: u8) -> fn(u32) -> u32 {
    match i { 0 => f0, 1 => f1, 2 => f2, 3 => f3, 4 => f4, 5 => f5, 6 => f6, _ => f7 }
}
#[no_mangle] pub extern "C" fn name_len(i: u8) -> usize { name(i).len() }
#[no_mangle] pub extern "C" fn name_ptr(i: u8) -> *const u8 { name(i).as_ptr() }
#[no_mangle] pub extern "C" fn apply(i: u8, x: u32) -> u32 { op(i)(x) }
"#;

    /// At `opt-level=z`, a dense `match` returning `&str` or `fn` pointers
    /// builds clean on every PIC ABI under `PIC_LLVM_ARGS` — and, so the
    /// flag is known to be what makes it so, is refused without it on at
    /// least one of them.
    #[test]
    fn switch_to_lookup_off_keeps_a_dense_match_free_of_address_tables_at_z() {
        let mut refused_without = 0;
        for target in PIC_TRIPLES {
            let with: Vec<&str> = ["-C", "opt-level=z"]
                .into_iter()
                .chain(PIC_LLVM_ARGS.iter().copied())
                .collect();
            let found =
                relocation_refusals(&compiled_with(target, "switch-on", SWITCH_CASES, &with))
                    .expect("parses");
            assert!(
                found.is_empty(),
                "{target}: at z under PIC_LLVM_ARGS: {found:?}"
            );
            let bare = relocation_refusals(&compiled_with(
                target,
                "switch-off",
                SWITCH_CASES,
                &["-C", "opt-level=z"],
            ))
            .expect("parses")
            .absolute;
            if !bare.is_empty() {
                refused_without += 1;
                assert!(
                    bare.iter().any(|s| s.contains("switch.table")),
                    "{target}: without the flag, the refusal names the table's section: {bare:?}"
                );
            }
        }
        assert!(
            refused_without > 0,
            "no PIC ABI builds an address table at z without the flag; the flag is inert"
        );
    }

    /// A reference to a constant the compiler promotes to a static: `&KEY`
    /// for `KEY: &[u8]` is a `&'static &[u8]`, the `&[u8]` (an absolute
    /// pointer) in an anonymous `.data.rel.ro` item. `black_box` keeps the
    /// reference from folding away, as a comparison through `&&[u8]` the
    /// optimiser does not inline keeps it.
    const PROMOTED_CASES: &str = r#"
#![no_std]
#[panic_handler] fn p(_: &core::panic::PanicInfo) -> ! { loop {} }
const KEY: &[u8] = b"viewBox";
#[inline(never)]
fn view_box_key() -> &'static &'static [u8] { core::hint::black_box(&KEY) }
#[no_mangle]
pub extern "C" fn key_len() -> usize { view_box_key().len() }
"#;

    /// A promoted constant is refused at `opt-level=z` (and every other),
    /// and the refusal names the function that reads it, since the item it
    /// sits in is anonymous.
    #[test]
    fn a_promoted_constant_is_refused_naming_the_function_that_reads_it() {
        for target in PIC_TRIPLES {
            let with: Vec<&str> = ["-C", "opt-level=z"]
                .into_iter()
                .chain(PIC_LLVM_ARGS.iter().copied())
                .collect();
            let found =
                relocation_refusals(&compiled_with(target, "promoted", PROMOTED_CASES, &with))
                    .expect("parses")
                    .absolute;
            assert!(
                found
                    .iter()
                    .any(|s| s.contains("read by") && s.contains("view_box_key")),
                "{target}: {found:?}"
            );
        }
    }

    /// Read-only data of every shape a module declares, each read at an index
    /// the compiler cannot see, so each read is a load from the table. Byte
    /// values are not uniform, so no read folds to a constant.
    const DATA_CASES: &str = r#"
#![no_std]
#[panic_handler] fn p(_: &core::panic::PanicInfo) -> ! { loop {} }
const fn bytes<const N: usize>(seed: u8) -> [u8; N] {
    let mut o = [0u8; N]; let mut i = 0;
    while i < N { o[i] = (i as u8).wrapping_mul(seed).wrapping_add(i as u8 >> 3); i += 1; }
    o
}
const fn words<const N: usize>() -> [u32; N] {
    let mut o = [0u32; N]; let mut i = 0;
    while i < N { o[i] = (i as u32).wrapping_mul(2_654_435_761); i += 1; }
    o
}
pub static BIG_STATIC: [u8; 24155] = bytes(3);
pub static SMALL_STATIC: [u8; 24] = bytes(5);
pub static WORD_STATIC: [u32; 300] = words();
static PRIVATE_STATIC: [u8; 300] = bytes(7);
mod nested { pub static NESTED_STATIC: [u8; 300] = super::bytes(9); }
pub const CONST_ARRAY: [u8; 300] = bytes(11);
pub const CONST_SLICE: &[u8] = &bytes::<300>(13);
#[no_mangle] pub extern "C" fn big(i: usize) -> u8 { BIG_STATIC[i % 24155] }
#[no_mangle] pub extern "C" fn small(i: usize) -> u8 { SMALL_STATIC[i % 24] }
#[no_mangle] pub extern "C" fn word(i: usize) -> u32 { WORD_STATIC[i % 300] }
#[no_mangle] pub extern "C" fn private(i: usize) -> u8 { PRIVATE_STATIC[i % 300] }
#[no_mangle] pub extern "C" fn nested(i: usize) -> u8 { nested::NESTED_STATIC[i % 300] }
#[no_mangle] pub extern "C" fn array(i: usize) -> u8 { CONST_ARRAY[i % 300] }
#[no_mangle] pub extern "C" fn slice(i: usize) -> u8 { CONST_SLICE[i % 300] }
// The address of an entry point the crate exports, as a probe pokes its code.
#[no_mangle] pub extern "C" fn module_step(s: *mut u8) -> i32 { s as i32 }
#[no_mangle] pub extern "C" fn step_addr() -> *const u32 { module_step as *const u32 }
"#;

    /// The statics a module cannot have, each one the code reaches.
    const REFUSED_CASES: &str = r#"
#![no_std]
#[panic_handler] fn p(_: &core::panic::PanicInfo) -> ! { loop {} }
use core::sync::atomic::{AtomicU32, Ordering};
pub static mut COUNTER_MUT: u32 = 7;
pub static mut ZEROED_MUT: [u8; 64] = [0; 64];
pub static TICKS_ATOMIC: AtomicU32 = AtomicU32::new(3);
// Exported by name and not of bytes: under `pie` rustc reaches it through
// the GOT.
#[no_mangle] pub static EXPORTED_TABLE: [u32; 4] = [1, 2, 3, 4];
#[no_mangle] pub extern "C" fn bump() -> u32 {
    unsafe { COUNTER_MUT += 1; COUNTER_MUT }
}
#[no_mangle] pub extern "C" fn zero(i: usize, v: u8) -> u8 {
    unsafe { ZEROED_MUT[i & 63] = v; ZEROED_MUT[(i >> 6) & 63] }
}
#[no_mangle] pub extern "C" fn tick() -> u32 {
    let v = TICKS_ATOMIC.load(Ordering::Relaxed);
    TICKS_ATOMIC.store(v.wrapping_add(1), Ordering::Relaxed);
    v
}
#[no_mangle] pub extern "C" fn exported(i: usize) -> u32 { EXPORTED_TABLE[i & 3] }
"#;

    const PIC_TRIPLES: [&str; 3] = [
        "thumbv6m-none-eabi",
        "thumbv8m.main-none-eabi",
        "aarch64-unknown-none",
    ];

    /// A pointer-free read-only table is reached PC-relative whatever it is
    /// declared as: a `pub static` at the crate root (where the SDK's textual
    /// mount puts every table) included — the shape that, built as a `lib`,
    /// went through a GOT the image did not carry and faulted on first use.
    #[test]
    fn read_only_tables_of_every_shape_pass() {
        for target in PIC_TRIPLES {
            let found =
                relocation_refusals(&compiled_source(target, "data", DATA_CASES)).expect("parses");
            assert!(found.is_empty(), "{target}: {found:?}");
        }
    }

    /// What the build refuses — in a lenient build as in a strict one — is
    /// each writable static the code reaches, named, and data read through a
    /// GOT entry, named; and the message carries the remedy.
    #[test]
    fn writable_statics_and_got_reads_are_refused_by_name() {
        for target in PIC_TRIPLES {
            let found = relocation_refusals(&compiled_source(target, "refused", REFUSED_CASES))
                .expect("parses");
            let writable = |n: &str| found.writable.iter().any(|s| s.contains(n));
            for name in ["COUNTER_MUT", "ZEROED_MUT", "TICKS_ATOMIC"] {
                assert!(writable(name), "{target}: {name} not refused: {found:?}");
            }
            // A writable static is refused as one, not again as a table.
            assert!(found.absolute.is_empty(), "{target}: {found:?}");
            // `ropi` reaches even an exported table PC-relative; `pie` reads
            // it through the GOT.
            let ropi = pic_relocation_model(target) == "ropi";
            assert_eq!(
                found.got.iter().any(|s| s.contains("EXPORTED_TABLE")),
                !ropi,
                "{target}: a `#[no_mangle]` table: {found:?}"
            );
            let msg = found.into_result("probe").expect_err("refused").to_string();
            let got: &[&str] = if ropi {
                &[]
            } else {
                &["read through a GOT entry", "EXPORTED_TABLE", "#[no_mangle]"]
            };
            for needle in [
                "probe: ",
                "writable static",
                "COUNTER_MUT",
                "state block",
                "Position-independent data",
            ]
            .iter()
            .chain(got)
            {
                assert!(msg.contains(needle), "{target}: no `{needle}` in: {msg}");
            }
        }
    }

    fn targeted_project(root: &Path) -> BuildOpts {
        std::fs::write(
            root.join("fluxor.toml"),
            "[project]\nname = \"p\"\n[ci]\ntargets = [\"bcm2712\"]\n",
        )
        .unwrap();
        // The project's own descriptor: the test reads no catalog outside it.
        let silicon = root.join("targets/silicon");
        std::fs::create_dir_all(&silicon).unwrap();
        std::fs::copy(
            repo_root().join("targets/silicon/bcm2712.toml"),
            silicon.join("bcm2712.toml"),
        )
        .unwrap();
        BuildOpts {
            project_root: root.to_path_buf(),
            selector: TargetSelector::All,
            out_root: root.join("target/fluxor"),
            strict: false,
            verbose: false,
            modules: Vec::new(),
        }
    }

    fn manifest_at(root: &Path, dir: &str) {
        let m = root.join(dir);
        std::fs::create_dir_all(&m).unwrap();
        std::fs::write(
            m.join("manifest.toml"),
            "version = \"1.0.0\"\nhardware_targets = [\"bcm2712\"]\n",
        )
        .unwrap();
    }

    /// A missing entry fails the module rather than dropping it from the
    /// count, even with an artefact from an earlier build sitting on the shelf.
    #[test]
    fn a_module_whose_entry_is_missing_fails_the_build() {
        let dir = tempfile::tempdir().unwrap();
        let opts = targeted_project(dir.path());
        manifest_at(dir.path(), "modules/app/gone");
        let shelf = dir.path().join("target/fluxor/aarch64/modules");
        std::fs::create_dir_all(&shelf).unwrap();
        std::fs::write(shelf.join("gone.fmod"), b"stale").unwrap();

        let report = run(&opts).unwrap();
        assert!(!report.ok());
        let failed = &report.per_target[0].failed;
        assert_eq!(failed.len(), 1, "{failed:?}");
        assert_eq!(failed[0].0, "gone");
        assert!(failed[0].1.contains("not found"), "{}", failed[0].1);
    }

    /// A module with a variant, `web`, for one of its three targets.
    fn manifest_with_a_web_variant(root: &Path, web_targets: &str) {
        let m = root.join("modules/app/scene");
        std::fs::create_dir_all(&m).unwrap();
        std::fs::write(
            m.join("manifest.toml"),
            format!(
                "version = \"1.0.0\"\nhardware_targets = [\"bcm2712\", \"rp2350\", \"wasm\"]\n\n\
                 [[variant]]\nname = \"full\"\nfeatures = []\ndefault = true\n\n\
                 [[variant]]\nname = \"web\"\nfeatures = [\"web\"]\n\
                 hardware_targets = [{web_targets}]\n"
            ),
        )
        .unwrap();
    }

    /// A variant is a candidate on the shelves of its own targets alone, as
    /// a module is on those of its: elsewhere the build neither fails nor
    /// skips it, whatever an earlier build left there, and the inventory a
    /// publish reads lists it with its own targets.
    #[test]
    fn a_variant_is_built_for_its_own_targets_alone() {
        let dir = tempfile::tempdir().unwrap();
        let opts = targeted_project(dir.path());
        manifest_with_a_web_variant(dir.path(), "\"wasm\"");
        let shelf = dir.path().join("target/fluxor/aarch64/modules");
        std::fs::create_dir_all(&shelf).unwrap();
        std::fs::write(shelf.join("scene-web.fmod"), b"left over").unwrap();

        // The module has no entry file, so each candidate is a failure.
        let report = run(&opts).unwrap();
        let aarch64 = &report.per_target[0];
        let failed: Vec<&str> = aarch64.failed.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(failed, ["scene"]);
        assert!(aarch64.skipped.is_empty() && aarch64.up_to_date.is_empty());

        let on = |abi: &str| -> Vec<String> {
            list(dir.path())
                .unwrap()
                .into_iter()
                .filter(|m| crate::runtime_abi::module_on_abi(&m.hardware_targets, abi))
                .map(|m| m.name)
                .collect()
        };
        assert_eq!(on("wasm32"), ["scene", "scene-web"]);
        assert_eq!(on("aarch64"), ["scene"]);
        assert_eq!(on("thumbv8m"), ["scene"]);
    }

    /// Discovery refuses a variant's targets by the manifest's rule: an
    /// empty list, which would read as a portable module's, and a target the
    /// module does not name.
    #[test]
    fn a_variant_s_targets_are_checked_before_anything_is_built() {
        for (targets, why) in [("", "empty"), ("\"wasm\", \"rp2040\"", "`rp2040`")] {
            let dir = tempfile::tempdir().unwrap();
            manifest_with_a_web_variant(dir.path(), targets);
            let e = discover_all(dir.path()).expect_err("refused").to_string();
            assert!(
                e.contains("scene/manifest.toml") && e.contains("'web'") && e.contains(why),
                "{e}"
            );
        }
    }

    /// `draw_raster`'s GPU build is for the targets with a provider that
    /// draws, and is on no Thumb shelf, where its image has no room.
    #[test]
    fn the_rasteriser_s_gpu_build_is_where_a_gpu_is() {
        let all = discover(&repo_root()).expect("discovery");
        let gpu = all
            .iter()
            .find(|c| c.name == "draw_raster-gpu")
            .expect("draw_raster's `gpu` variant");
        for (abi, built) in [
            ("aarch64", true),
            ("wasm32", true),
            ("thumbv8m", false),
            ("thumbv6m", false),
        ] {
            assert_eq!(matches_abi(gpu, abi), built, "{abi}");
        }
    }

    /// `--module` builds the modules it names and leaves the rest; a name
    /// no module has is refused before anything builds.
    #[test]
    fn module_selects_the_modules_it_names() {
        let dir = tempfile::tempdir().unwrap();
        let mut opts = targeted_project(dir.path());
        manifest_at(dir.path(), "modules/app/one");
        manifest_at(dir.path(), "modules/app/two");
        let failed = |opts: &BuildOpts| -> Vec<String> {
            run(opts).unwrap().per_target[0]
                .failed
                .iter()
                .map(|(n, _)| n.clone())
                .collect()
        };
        assert_eq!(failed(&opts), ["one", "two"]);
        opts.modules = vec!["two".into()];
        assert_eq!(failed(&opts), ["two"]);
        opts.modules = vec!["three".into(), "one".into()];
        let e = run(&opts).unwrap_err().to_string();
        assert!(
            e.contains("--module names no module of this project: three"),
            "{e}"
        );
    }

    /// A failed compile keeps its whole stderr in `<name>.log` beside the
    /// artefact and says where; the error shows the tail, or all of it under
    /// `--verbose`. A build that succeeds removes the log.
    #[test]
    fn a_failed_compile_writes_its_whole_output_to_a_log() {
        let Some(spec) = abi_spec("aarch64") else {
            panic!("aarch64 recipe");
        };
        let dir = tempfile::tempdir().unwrap();
        let entry = dir.path().join("mod.rs");
        // Thirty errors, each several lines of rustc output.
        let broken: String = (0..30)
            .map(|i| format!("pub fn f{i}() -> u8 {{ \"not a u8\" }}\n"))
            .collect();
        std::fs::write(&entry, format!("#![no_std]\n{broken}")).unwrap();
        let mut cand = candidate(&["bcm2712"]);
        cand.name = "broken_probe".into();
        cand.dir = dir.path().to_path_buf();
        cand.entry = entry;
        let sdk = test_rlibs(spec);
        let log = dir.path().join("broken_probe.log");
        for verbose in [false, true] {
            let opts = BuildOpts {
                project_root: repo_root(),
                selector: TargetSelector::One("bcm2712".into()),
                out_root: dir.path().join("out"),
                strict: false,
                verbose,
                modules: Vec::new(),
            };
            let err = match compile_module_pic(&cand, spec, dir.path(), &opts, &sdk, 1 << 20) {
                Ok(_) => panic!("a module that does not compile built"),
                Err(e) => e.to_string(),
            };
            let whole = std::fs::read_to_string(&log).unwrap();
            assert_eq!(whole.matches("mismatched types").count(), 30, "{whole}");
            assert!(
                err.contains(&format!("full output: {}", log.display())),
                "{err}"
            );
            if verbose {
                assert_eq!(err.matches("mismatched types").count(), 30, "{err}");
            } else {
                assert!(err.contains("earlier lines; --verbose shows them"), "{err}");
                assert!(err.matches("mismatched types").count() < 30, "{err}");
            }
        }
    }

    /// A host-provider module carries no entry, and that is not a failure;
    /// a manifest saying `builtin` fails the build by its key.
    #[test]
    fn a_host_provider_module_needs_no_entry() {
        let dir = tempfile::tempdir().unwrap();
        let opts = targeted_project(dir.path());
        let m = dir
            .path()
            .join(crate::test_host::sub("modules/platform/$HOST/kernel_side"));
        std::fs::create_dir_all(&m).unwrap();
        std::fs::write(
            m.join("manifest.toml"),
            "version = \"1.0.0\"\nhardware_targets = [\"process\"]\n\
             [host_provider]\nruntime = \"fluxor-provider-example\"\n",
        )
        .unwrap();
        let report = run(&opts).unwrap();
        assert!(report.ok());
        std::fs::write(
            m.join("manifest.toml"),
            "version = \"1.0.0\"\nbuiltin = true\n",
        )
        .unwrap();
        let err = run(&opts).expect_err("`builtin` is refused").to_string();
        assert!(err.contains("[host_provider]"), "{err}");
    }

    /// A manifest the layer walk cannot see is refused by name, whether it is
    /// the only one in the project or sits beside modules that do build.
    #[test]
    fn a_manifest_outside_the_layers_fails_the_build() {
        for (flat, deep) in [(true, false), (false, true)] {
            let dir = tempfile::tempdir().unwrap();
            let opts = targeted_project(dir.path());
            let at = if flat {
                "modules/flat_one"
            } else {
                "modules/app/a/b/too_deep"
            };
            manifest_at(dir.path(), at);
            let err = run(&opts).expect_err(at).to_string();
            assert!(
                err.contains(&format!("{at}/manifest.toml")) && err.contains("outside"),
                "flat={flat} deep={deep}: {err}"
            );
        }
    }

    /// A module that composes and encodes a graph through `fluxor_contracts`
    /// links, on both linkers: what it carries of the crate is position
    /// independent.
    const CONTRACTS_COMPOSES: &str = r#"
#![no_std]
use fluxor_contracts::graph::{self, plan, EdgeRecord, Endpoint, GraphSpec, ModuleRecord};
use fluxor_rt as _;
#[no_mangle]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(out: *mut u8) -> i32 {
    let module = ModuleRecord { name_hash: graph::name_hash(b"probe"), ..ModuleRecord::default() };
    let modules = [module; 2];
    let edges = [EdgeRecord { from: Endpoint::New(0), to: Endpoint::New(1), ..EdgeRecord::default() }];
    let (mut order, mut indeg) = ([0u16; 2], [0u16; 2]);
    if plan::order(2, &edges, false, &mut order, &mut indeg).is_err() {
        return -1;
    }
    let spec = GraphSpec { order: &order, modules: &modules, edges: &edges, ..GraphSpec::default() };
    // SAFETY: the caller lends 256 bytes.
    let out = unsafe { core::slice::from_raw_parts_mut(out, 256) };
    match graph::encode_into(&spec, out) { Ok(n) => n as i32, Err(_) => -1 }
}
"#;

    /// A module that reaches the crate's table of attribute keys: a table of
    /// pointers, which no module may carry.
    const CONTRACTS_NAME_TABLE: &str = r#"
#![no_std]
use fluxor_rt as _;
#[no_mangle]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(key: *const u8, len: usize) -> bool {
    // SAFETY: the caller lends `len` bytes of UTF-8.
    let key = unsafe { core::str::from_utf8_unchecked(core::slice::from_raw_parts(key, len)) };
    fluxor_contracts::observability::is_valid_attribute_key(key)
}
"#;

    /// The contracts crate is judged as each module links it: a module that
    /// composes a graph through it builds, and one that reaches a table of
    /// pointers in it is refused, naming the crate — on lld (aarch64) and on
    /// GNU ld (thumb) alike, whose link reports differ.
    #[test]
    fn a_module_carries_only_what_it_reaches_of_the_contracts_crate() {
        for abi in ["aarch64", "thumbv8m", "thumbv6m"] {
            let spec = abi_spec(abi).expect("recipe");
            let sdk = test_rlibs(spec);
            let dir = tempfile::tempdir().unwrap();
            let link = |tag: &str, source: &str| -> Result<()> {
                let src = dir.path().join(format!("{tag}.rs"));
                let obj = dir.path().join(format!("{tag}.o"));
                std::fs::write(&src, source).unwrap();
                let out = Command::new("rustc")
                    .args(["--crate-type", PIC_CRATE_TYPE, "--edition", "2021"])
                    .args(["--target", spec.module_target, "-O"])
                    .arg("-C")
                    .arg(format!(
                        "relocation-model={}",
                        pic_relocation_model(spec.module_target)
                    ))
                    .args(spec.extra_rustflags)
                    .args(cfg_abi_args(spec))
                    .args(sdk.extern_args())
                    .arg("--out-dir")
                    .arg(dir.path())
                    .arg(format!("--emit=obj={}", obj.display()))
                    .arg(&src)
                    .output()
                    .expect("rustc runs");
                assert!(
                    out.status.success(),
                    "{abi} {tag}: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
                let ld = sdk_rlibs::module_ld(&repo_root()).expect("module.ld");
                let region = module_image_region_bytes(abi, &repo_root()).expect("a region");
                link_module(
                    spec,
                    &ld,
                    region,
                    &obj,
                    &dir.path().join(format!("{tag}.elf")),
                    &sdk,
                    tag,
                )
            };
            if let Err(e) = link("composes", CONTRACTS_COMPOSES) {
                panic!("{abi}: a module composing a graph is refused: {e}");
            }
            let err = match link("name_table", CONTRACTS_NAME_TABLE) {
                Ok(()) => panic!("{abi}: a module reaching a pointer table linked"),
                Err(e) => e.to_string(),
            };
            assert!(
                err.contains("name_table (through fluxor_contracts)")
                    && err.contains("absolute pointers"),
                "{abi}: {err}"
            );
        }
    }

    /// The build step itself refuses, strict or lenient, before it links: a
    /// module whose code writes a `static mut` never becomes an artefact.
    #[test]
    fn the_build_refuses_a_writable_static_in_either_mode() {
        let Some(spec) = abi_spec("aarch64") else {
            panic!("aarch64 recipe");
        };
        for strict in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let entry = dir.path().join("mod.rs");
            std::fs::write(&entry, REFUSED_CASES).unwrap();
            let mut cand = candidate(&["bcm2712"]);
            cand.name = "refused_probe".into();
            cand.dir = dir.path().to_path_buf();
            cand.entry = entry;
            let opts = BuildOpts {
                project_root: repo_root(),
                selector: TargetSelector::One("bcm2712".into()),
                out_root: dir.path().join("out"),
                strict,
                verbose: false,
                modules: Vec::new(),
            };
            // The crates a module links, cached across runs: the stamp keeps
            // them current.
            let sdk = test_rlibs(spec);
            let err = match compile_module_pic(&cand, spec, dir.path(), &opts, &sdk, 1 << 20) {
                Ok(_) => panic!("strict={strict}: a writable static built"),
                Err(e) => e.to_string(),
            };
            assert!(
                err.contains("refused_probe: ")
                    && err.contains("writable static")
                    && err.contains("COUNTER_MUT"),
                "strict={strict}: {err}"
            );
            assert!(
                !dir.path().join("refused_probe.fmod").exists(),
                "strict={strict}: an artefact was written"
            );
        }
    }

    /// The size-built fixture (`modules/fixtures/switch_probe`, `opt_level =
    /// "z"`, a dense `match` of `&str` and of `fn` pointers) builds as an
    /// artefact on every PIC ABI: what `fluxor modules build` does for it,
    /// one module at a time.
    #[test]
    fn the_switch_probe_fixture_builds_at_z_on_every_pic_abi() {
        let fixture = repo_root().join("modules/fixtures/switch_probe");
        for (abi, target) in [
            ("aarch64", "bcm2712"),
            ("thumbv8m", "rp2350"),
            ("thumbv6m", "rp2040"),
        ] {
            let spec = abi_spec(abi).expect("recipe");
            let dir = tempfile::tempdir().unwrap();
            let mut cand = candidate(&[target]);
            cand.name = "switch_probe".into();
            cand.embed_name = "switch_probe".into();
            cand.dir = fixture.clone();
            cand.entry = fixture.join("mod.rs");
            cand.manifest = fixture.join("manifest.toml");
            cand.opt_level = Some("z".into());
            let opts = BuildOpts {
                project_root: repo_root(),
                selector: TargetSelector::One(target.into()),
                out_root: dir.path().join("out"),
                strict: true,
                verbose: false,
                modules: Vec::new(),
            };
            let sdk = test_rlibs(spec);
            let region = module_image_region_bytes(abi, &repo_root()).expect("a region");
            if let Err(e) = compile_module_pic(&cand, spec, dir.path(), &opts, &sdk, region) {
                panic!("{abi}: switch_probe at z: {e}");
            }
            assert!(
                dir.path().join("switch_probe.fmod").exists(),
                "{abi}: no artefact"
            );
        }
    }

    /// The reference rasteriser built for size on Thumb: every build
    /// `draw_raster` has there at `opt_level = "z"`, as a consumer that instantiates
    /// the generic painter in its own crate builds it. At `z` LLVM calls a
    /// helper used three times in a block through a register; the helpers
    /// are the SDK's, and each such call must still reach its callee
    /// PC-relative (`pic_relocation_model`), not through a GOT.
    #[test]
    fn the_rasteriser_builds_at_z_on_thumb() {
        let all = discover(&repo_root()).expect("discovery");
        let builds: Vec<&Candidate> = all
            .iter()
            .filter(|c| c.embed_name == "draw_raster")
            .collect();
        assert!(builds.len() >= 3, "draw_raster's builds");
        for (abi, target) in [("thumbv8m", "rp2350"), ("thumbv6m", "rp2040")] {
            let spec = abi_spec(abi).expect("recipe");
            let sdk = test_rlibs(spec);
            let region = module_image_region_bytes(abi, &repo_root()).expect("a region");
            for build in builds.iter().filter(|b| matches_abi(b, abi)) {
                let dir = tempfile::tempdir().unwrap();
                let mut cand = (*build).clone();
                cand.opt_level = Some("z".into());
                let opts = BuildOpts {
                    project_root: repo_root(),
                    selector: TargetSelector::One(target.into()),
                    out_root: dir.path().join("out"),
                    strict: true,
                    verbose: false,
                    modules: Vec::new(),
                };
                if let Err(e) = compile_module_pic(&cand, spec, dir.path(), &opts, &sdk, region) {
                    panic!("{abi}: {} at z: {e}", cand.name);
                }
            }
        }
    }

    #[test]
    fn position_independent_relocations_pass() {
        // AArch64 PREL32 (261) and ARM REL32 (3) are position independent.
        assert!(
            relocation_refusals(&object(true, 183, &[(".text.f", 261)], b""))
                .unwrap()
                .is_empty()
        );
        assert!(
            relocation_refusals(&object(false, 40, &[(".text.f", 3)], b""))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn a_truncated_object_is_an_error_not_a_panic() {
        let o = object(true, 183, &[(".data.rel.ro.table", 257)], b"create");
        for cut in [0, 3, 20, 63, o.len() / 2] {
            let _ = relocation_refusals(&o[..cut]);
        }
        assert!(relocation_refusals(b"not an elf").is_err());
    }

    fn repo_root() -> PathBuf {
        let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        p.pop();
        p
    }

    /// A project with no module tree builds nothing, and that is a report
    /// rather than an error.
    ///
    /// The two halves are one rule seen from both sides. A portable-core-only
    /// repo declares no `[ci].targets` — the `fluxor.toml` schema gate refuses
    /// the key when nothing needs targeting — so resolving the target matrix
    /// before discovering candidates makes such a project unbuildable by
    /// construction. But the requirement itself has to survive: a repo that
    /// *does* have modules and declares no targets is genuinely
    /// misconfigured, and must still be told so.
    #[test]
    fn a_project_with_no_modules_builds_nothing_but_one_with_modules_still_needs_targets() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(
            root.join("fluxor.toml"),
            "[project]\nname = \"core_only\"\n",
        )
        .unwrap();

        let opts = BuildOpts {
            project_root: root.to_path_buf(),
            selector: TargetSelector::All,
            out_root: root.join("target/fluxor"),
            strict: false,
            verbose: false,
            modules: Vec::new(),
        };
        let report = run(&opts).expect("a project with no module tree is not a build failure");
        assert!(
            report.per_target.is_empty(),
            "nothing was discovered, so there is nothing to report per target"
        );
        assert!(report.ok(), "an empty build is a passing build");

        // Now give it a module. The missing target matrix becomes a real
        // fault again, because there is now something that needs targeting.
        let m = root.join("modules/fixtures/probe");
        std::fs::create_dir_all(&m).unwrap();
        std::fs::write(
            m.join("manifest.toml"),
            "version = \"1.0.0\"\nhardware_targets = [\"process\"]\n",
        )
        .unwrap();
        std::fs::write(m.join("mod.rs"), "// entry\n").unwrap();

        let err = run(&opts).expect_err("a module with no declared target is misconfigured");
        assert!(
            err.to_string().contains("[ci].targets"),
            "the diagnostic must name the missing key, not the symptom: {err}"
        );
    }

    /// `modules_dir_for` and `resolve` send every target — silicon, host
    /// or board — to its module ABI's shelf. A path built from the target's
    /// own name (`target/fluxor/<host>/modules`) is never written.
    #[test]
    fn every_target_loads_from_its_abi_shelf() {
        let root = repo_root();
        let out = root.join("target/fluxor");
        for (target, want) in [
            (crate::test_host::host(), "aarch64"),
            ("bcm2712", "aarch64"),
            ("pi5", "aarch64"),
            ("rp2350", "thumbv8m"),
            ("rp2040", "thumbv6m"),
            ("wasm", "wasm32"),
        ] {
            let desc = crate::target::load_target(target, &root)
                .unwrap_or_else(|e| panic!("{target} target loads: {e}"));
            assert_eq!(
                modules_dir_for(&desc),
                PathBuf::from("target/fluxor").join(want).join("modules"),
                "{target} must load {want}'s modules"
            );
            assert_eq!(resolve(&root, &out, target), out.join(want).join("modules"));
        }
        // An unknown name still gets a deterministic answer.
        assert_eq!(
            resolve(&root, &out, "not-a-target"),
            out.join("not-a-target").join("modules")
        );
    }

    /// `-D warnings` and `-W warnings` produce a byte-identical `.fmod`, so
    /// without the stamp nothing distinguishes a lenient build from a strict
    /// one and `make` followed by `make ci` leaves the strict gate with
    /// nothing to do.
    ///
    /// The rule is ordered, not equal: strict satisfies a lenient request,
    /// lenient does not satisfy a strict one.
    #[test]
    fn strictness_is_part_of_the_module_cache_key() {
        let dir = std::env::temp_dir().join(format!(
            "fluxor-stamp-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("thing.fmod");
        std::fs::write(&out, b"artefact").unwrap();

        // No stamp at all — an artefact from before stamps existed. Must not
        // be trusted to satisfy the gate.
        assert!(
            !stamped_strict(&out),
            "a missing stamp must read as not-strict, not as strict"
        );

        write_stamp(&out, false, "thumbv8m.main-none-eabi");
        assert!(!stamped_strict(&out), "a lenient build records lenient");

        write_stamp(&out, true, "thumbv8m.main-none-eabi");
        assert!(stamped_strict(&out), "a strict build records strict");
        assert_eq!(
            std::fs::read_to_string(stamp_path(&out)).unwrap(),
            "strict=1\ntarget=thumbv8m.main-none-eabi\n"
        );
        assert_eq!(
            stamped_target(&out).as_deref(),
            Some("thumbv8m.main-none-eabi"),
            "the target is part of the key: a changed module target rebuilds"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_abi_uses_registry() {
        let root = repo_root();
        assert_eq!(resolve_abi("rp2350", &root).unwrap(), "thumbv8m");
        assert_eq!(resolve_abi("rp2040", &root).unwrap(), "thumbv6m");
        assert_eq!(resolve_abi("wasm", &root).unwrap(), "wasm32");
        assert_eq!(resolve_abi("bcm2712", &root).unwrap(), "aarch64");
        assert_eq!(
            resolve_abi(crate::test_host::host(), &root).unwrap(),
            "aarch64"
        );
        // Boards are a level error in module-build slots.
        let err = resolve_abi("pi5", &root).unwrap_err().to_string();
        assert!(err.contains("board id"), "{err}");
        assert!(err.contains("bcm2712"), "{err}");
    }

    #[test]
    fn resolve_type_id_reads_the_manifest_alone() {
        assert_eq!(resolve_type_id(Some("Source")).unwrap(), 1);
        assert_eq!(resolve_type_id(Some("Transformer")).unwrap(), 2);
        assert_eq!(resolve_type_id(Some("Sink")).unwrap(), 3);
        assert_eq!(resolve_type_id(Some("EventHandler")).unwrap(), 4);
        assert_eq!(resolve_type_id(None).unwrap(), 2);
        // A type carries no authority, so the old privileged one is not a
        // type at all, and neither is a misspelling.
        assert!(resolve_type_id(Some("Protocol")).is_err());
        assert!(resolve_type_id(Some("Mystery")).is_err());
    }

    /// Discovery walks the one layer list, so a `platform/` module is
    /// found — and a `[host_provider]` manifest there declares a module
    /// with no entry file, so it must be skipped as a non-candidate
    /// rather than diagnosed as a broken module.
    #[test]
    fn discovery_covers_layers_and_skips_host_provider_modules() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        let native = root.join(crate::test_host::sub("modules/platform/$HOST/host_thing"));
        std::fs::create_dir_all(&native).unwrap();
        std::fs::write(
            native.join("manifest.toml"),
            "version = \"1.0.0\"\nhardware_targets = [\"process\"]\n\
             [host_provider]\nruntime = \"fluxor-provider-example\"\n",
        )
        .unwrap();

        let real = root.join("modules/fixtures/probe");
        std::fs::create_dir_all(&real).unwrap();
        std::fs::write(real.join("manifest.toml"), "version = \"1.0.0\"\n").unwrap();
        std::fs::write(real.join("mod.rs"), "// probe\n").unwrap();

        // The inventory sees both layers…
        let all = discover_all(root).unwrap();
        let mut names: Vec<&str> = all.iter().map(|c| c.name.as_str()).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            vec!["host_thing", "probe"],
            "the layer list must reach platform/ and fixtures/"
        );
        // …and the build set does not include the declaration.
        let buildable = discover(root).unwrap();
        let names: Vec<&str> = buildable.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["probe"],
            "host-provider modules are not build candidates"
        );
    }

    #[test]
    fn every_buildable_abi_has_a_recipe() {
        for a in crate::runtime_abi::ABIS {
            assert_eq!(abi_spec(a.id).is_some(), a.buildable, "{}", a.id);
        }
    }

    fn candidate(targets: &[&str]) -> Candidate {
        Candidate {
            name: "x".into(),
            dir: PathBuf::new(),
            entry: PathBuf::new(),
            manifest: PathBuf::new(),
            hardware_targets: targets.iter().map(|t| t.to_string()).collect(),
            type_id: 2,
            edition: "2021".into(),
            embed_name: "x".into(),
            variant: None,
            features: Vec::new(),
            check_cfg_features: Vec::new(),
            wasm_opt_level: None,
            opt_level: None,
            wasm_target_features: Vec::new(),
            host_provider: false,
        }
    }

    /// A module is built onto every shelf a runtime it names loads: a
    /// hosted-only module lands on the aarch64 shelf like a bare-metal one,
    /// whichever target asked for the shelf.
    #[test]
    fn a_module_is_built_for_every_abi_its_runtimes_load() {
        assert!(matches_abi(&candidate(&[]), "thumbv8m"));
        assert!(matches_abi(
            &candidate(&[crate::test_host::host()]),
            "aarch64"
        ));
        assert!(!matches_abi(
            &candidate(&[crate::test_host::host()]),
            "thumbv8m"
        ));
        assert!(matches_abi(&candidate(&["bcm2712"]), "aarch64"));
        assert!(!matches_abi(&candidate(&["bcm2712"]), "thumbv6m"));
        assert!(matches_abi(&candidate(&["rp2350", "wasm"]), "wasm32"));
    }

    #[test]
    fn include_paths_finds_every_include_macro_form() {
        let src = r#"
            include!("../common/agg_core.rs");
            include_str!("banner.txt");
            include_bytes!( "blob.bin" );
            include!(concat!(env!("OUT_DIR"), "/gen.rs"));
        "#;
        let got = include_paths(src);
        assert!(got.contains(&"../common/agg_core.rs".to_string()));
        assert!(got.contains(&"banner.txt".to_string()));
        assert!(
            got.contains(&"blob.bin".to_string()),
            "whitespace before the literal is fine"
        );
        assert_eq!(
            got.len(),
            3,
            "a macro-generated path has no literal to follow"
        );
    }

    #[test]
    fn include_paths_finds_path_attributes() {
        let src = r#"
            #[path = "../../shared/core.rs"]
            mod core;
            #[path="sibling.rs"]
            mod sib;
            #[path
                = "spread.rs"]
            mod spread;
        "#;
        let got = include_paths(src);
        assert!(got.contains(&"../../shared/core.rs".to_string()));
        assert!(got.contains(&"sibling.rs".to_string()));
        assert!(got.contains(&"spread.rs".to_string()));
    }

    #[test]
    fn transitive_source_refs_walks_path_mounts_within_roots() {
        let scratch = tempfile::tempdir().unwrap();
        let pr = scratch.path().join("proj");
        let mod_dir = pr.join("modules/app/demo");
        std::fs::create_dir_all(&mod_dir).unwrap();
        std::fs::create_dir_all(pr.join("shared")).unwrap();
        // module → shared/core.rs (#[path]) → shared/deep.rs (include!),
        // plus a reference escaping the project root that must be dropped.
        std::fs::write(
            mod_dir.join("mod.rs"),
            "#[path = \"../../../shared/core.rs\"]\nmod core;\n",
        )
        .unwrap();
        std::fs::write(
            pr.join("shared/core.rs"),
            "include!(\"deep.rs\");\n#[path = \"../../outside.rs\"]\nmod out;\n",
        )
        .unwrap();
        std::fs::write(pr.join("shared/deep.rs"), "pub fn d() {}\n").unwrap();
        std::fs::write(scratch.path().join("outside.rs"), "pub fn o() {}\n").unwrap();

        let refs = transitive_source_refs(&mod_dir, std::slice::from_ref(&pr));
        let names: Vec<String> = refs
            .iter()
            .filter_map(|p| p.file_name().map(|s| s.to_string_lossy().to_string()))
            .collect();
        assert!(names.contains(&"core.rs".to_string()), "{names:?}");
        assert!(
            names.contains(&"deep.rs".to_string()),
            "recursion through a #[path] mount must follow include!: {names:?}"
        );
        assert!(
            !names.contains(&"outside.rs".to_string()),
            "references escaping every allowed root are not inputs: {names:?}"
        );
    }

    #[test]
    fn a_shared_core_edit_invalidates_a_module_that_includes_it() {
        // A core OUTSIDE the module directory, reached only via `include!`,
        // must still invalidate the module that includes it — otherwise
        // editing the core silently ships a stale .fmod.
        let tmp = std::env::temp_dir().join(format!("fluxbuild-{}", std::process::id()));
        let moddir = tmp.join("app/thing");
        let common = tmp.join("common");
        std::fs::create_dir_all(&moddir).unwrap();
        std::fs::create_dir_all(&common).unwrap();
        let core = common.join("core.rs");
        std::fs::write(&core, "// core").unwrap();
        std::fs::write(moddir.join("mod.rs"), "include!(\"../../common/core.rs\");").unwrap();

        // An output newer than everything: fresh.
        let future = SystemTime::now() + std::time::Duration::from_secs(3600);
        assert!(includes_are_older(&moddir, future));

        // An output older than the core: stale, via the include edge alone.
        let past = SystemTime::now() - std::time::Duration::from_secs(3600);
        assert!(!includes_are_older(&moddir, past));

        std::fs::remove_dir_all(&tmp).ok();
    }

    /// A scratch directory under the temp dir holding `n` `.fmod` files.
    fn module_dir(tag: &str, n: usize) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("fluxor-module-root-{tag}-{}", std::process::id()));
        std::fs::remove_dir_all(&d).ok();
        std::fs::create_dir_all(&d).unwrap();
        for i in 0..n {
            std::fs::write(d.join(format!("m{i}.fmod")), b"x").unwrap();
        }
        d
    }

    /// Explicit beats the environment, which beats the project default.
    #[test]
    fn module_root_order_is_flag_then_env_then_project() {
        let flag = module_dir("flag", 1);
        let env = module_dir("env", 1);
        let default = PathBuf::from("/nonexistent/project/target/fluxor/bcm2712/modules");
        let cwd = Path::new("/");
        let got = select_module_root_with(Some(&flag), Some(env.as_os_str()), cwd, default.clone())
            .unwrap();
        assert_eq!(got, flag);
        let got =
            select_module_root_with(None, Some(env.as_os_str()), cwd, default.clone()).unwrap();
        assert_eq!(got, env);
        let got = select_module_root_with(None, None, cwd, default.clone()).unwrap();
        assert_eq!(
            got, default,
            "the default is returned even when it does not exist"
        );
        std::fs::remove_dir_all(flag).ok();
        std::fs::remove_dir_all(env).ok();
    }

    /// An empty `$FLUXOR_MODULE_ROOT` is unset, not an error and not "".
    #[test]
    fn module_root_empty_env_is_unset() {
        let default = PathBuf::from("/d/modules");
        let got = select_module_root_with(
            None,
            Some(std::ffi::OsStr::new("")),
            Path::new("/"),
            default.clone(),
        )
        .unwrap();
        assert_eq!(got, default);
    }

    /// A relative root is taken against the current directory.
    #[test]
    fn module_root_relative_path_resolves_against_cwd() {
        let base = module_dir("rel", 0);
        let sub = base.join("mods");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(sub.join("a.fmod"), b"x").unwrap();
        let got =
            select_module_root_with(Some(Path::new("mods")), None, &base, PathBuf::from("/d"))
                .unwrap();
        assert_eq!(got, base.join("mods"));
        let got = select_module_root_with(
            None,
            Some(std::ffi::OsStr::new("mods")),
            &base,
            PathBuf::from("/d"),
        )
        .unwrap();
        assert_eq!(got, base.join("mods"));
        std::fs::remove_dir_all(base).ok();
    }

    /// A missing, empty-path or `.fmod`-less explicit root is an error that
    /// names its origin; it never falls back to the environment or default.
    #[test]
    fn module_root_bad_explicit_root_is_an_error_never_a_fallback() {
        let env = module_dir("fb", 1);
        let default = PathBuf::from("/d/modules");
        let cwd = Path::new("/");
        let missing = select_module_root_with(
            Some(Path::new("/definitely/not/here")),
            Some(env.as_os_str()),
            cwd,
            default.clone(),
        )
        .unwrap_err()
        .to_string();
        assert!(missing.contains("--module-root") && missing.contains("not a directory"));
        let empty_path = select_module_root_with(Some(Path::new("")), None, cwd, default.clone())
            .unwrap_err()
            .to_string();
        assert!(empty_path.contains("empty path"));
        let no_fmod = module_dir("nofmod", 0);
        let e = select_module_root_with(Some(&no_fmod), None, cwd, default.clone())
            .unwrap_err()
            .to_string();
        assert!(e.contains("holds no .fmod"), "{e}");
        let e = select_module_root_with(None, Some(no_fmod.as_os_str()), cwd, default)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("$FLUXOR_MODULE_ROOT") && e.contains("holds no .fmod"),
            "{e}"
        );
        std::fs::remove_dir_all(env).ok();
        std::fs::remove_dir_all(no_fmod).ok();
    }
}
