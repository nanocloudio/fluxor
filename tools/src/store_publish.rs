//! Store publish — the single store-write path behind `fluxor
//! publish`: every artifact kind (source trees, fmods, runtimes, the
//! CLI) staged under one publish transaction and committed in one
//! locked index swap. Each manifest is annotated with the epoch and its
//! token-canonical input digest; the provenance, source rev and — when
//! the last green `fluxor ci` covered the same inputs — the ci digest
//! are filed in the store's provenance table beside it. Lib-only (the
//! store engine layering): the bin reaches it via
//! `fluxor_tools::store_publish`, mirroring `store_cli`.

use std::path::{Path, PathBuf};

use crate::error::{Error, Result};
use crate::publish::{detect_host_target, require_project_identity};

use crate::oci_store::{ArtifactMeta, OciStore, Prepared};
use std::collections::BTreeMap;

/// Walk a directory into sorted `(rel_path, bytes)` pairs, skipping
/// VCS/build residue. The optional `prefix` maps the tree under a path
/// prefix in the artifact (e.g. `crates/fluxor-contracts/src/**` shipped as `src/**`).
/// The walked trees are real
/// directories — no symlink dereference is needed. The result
/// satisfies `canonical_tar`'s ordering contract and reproduces the
/// shape `fluxor sync` extracts.
pub(crate) fn collect_tree(root: &Path, prefix: Option<&str>) -> Result<Vec<(String, Vec<u8>)>> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).map_err(Error::Io)? {
            let entry = entry.map_err(Error::Io)?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name == ".git" || name == "target" || name.starts_with('.') {
                continue;
            }
            let path = entry.path();
            let md = std::fs::metadata(&path).map_err(Error::Io)?;
            if md.is_dir() {
                stack.push(path);
            } else if md.is_file() {
                let rel = path
                    .strip_prefix(root)
                    .map_err(|_| Error::Config(format!("walk escaped root: {}", path.display())))?
                    .to_string_lossy()
                    .replace('\\', "/");
                let rel = match prefix {
                    Some(p) => format!("{p}/{rel}"),
                    None => rel,
                };
                out.push((rel, std::fs::read(&path).map_err(Error::Io)?));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// Token-canonical input digest over a file set: `.rs` files hash by
/// their canonicalized token stream (comment/format churn is
/// digest-neutral, same property as the srcpin), everything else by
/// raw bytes; each entry folds its path so renames move the digest.
pub(crate) fn input_digest_hex(files: &[(String, Vec<u8>)]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    for (path, bytes) in files {
        h.update(path.as_bytes());
        h.update([0u8]);
        if path.ends_with(".rs") {
            if let Ok(text) = std::str::from_utf8(bytes) {
                h.update(crate::hash::canonicalize_source(text).as_bytes());
            } else {
                h.update(bytes);
            }
        } else {
            h.update(bytes);
        }
        h.update([0xFFu8]);
    }
    let d = h.finalize();
    d.iter().map(|b| format!("{b:02x}")).collect()
}

/// Token-canonical content digest of a MATERIALISED source tree, computed
/// the same way `input_digest_hex` computes a publisher's.
///
/// The publish side walks the published tree under its tar prefix, if
/// any; the consumer side walks the extracted `target/fluxor/<name>/`,
/// whose entries already carry that prefix. Both therefore present the same
/// `(rel_path, bytes)` set, so the two digests are equal exactly when the
/// extracted tree still holds the bytes that were published. Dotfiles are
/// skipped by `collect_tree`, so the stamp does not hash itself.
///
/// This is what makes the sync stamp a CHECKABLE claim rather than an
/// assertion: a hand-edit inside an extracted tree moves this digest while
/// leaving the recorded artifact digest untouched.
pub(crate) fn tree_content_digest(root: &Path) -> Result<String> {
    Ok(input_digest_hex(&collect_tree(root, None)?))
}

/// Where `fluxor ci` records the input digests it went green on:
/// `target/fluxor/.ci-green.toml` (`name = "hex"` lines). Publish
/// records the ci digest only for artifacts whose current input digest
/// appears here — information, never a gate.
pub fn ci_green_stamp_path(project_root: &Path) -> PathBuf {
    project_root.join("target/fluxor/.ci-green.toml")
}

fn read_ci_stamp(project_root: &Path) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Ok(text) = std::fs::read_to_string(ci_green_stamp_path(project_root)) {
        for line in text.lines() {
            if let Some((k, v)) = line.split_once('=') {
                out.insert(k.trim().to_string(), v.trim().trim_matches('"').to_string());
            }
        }
    }
    out
}

/// The trees one source artifact takes in: each `(dir, tar prefix)`.
type SourceParts = Vec<(PathBuf, Option<&'static str>)>;

/// Source-artifact candidates for a project, as `(name, parts)`, each part
/// a `(dir, tar prefix)` the artifact's tree takes in. Fluxor publishes the
/// four crates every module links — `fluxor-abi`, `fluxor-sdk`,
/// `fluxor-rt`, each its `crates/<name>` tree unprefixed, and
/// `fluxor-contracts` = its `Cargo.toml` and `src/**`, the crate without its
/// tests — so `fluxor sync`
/// stages each at `target/fluxor/<name>/` where the module build compiles it
/// to an rlib; and `fluxor-catalog`, its `stacks/`, `targets/` and the
/// manifests of the host-provider modules its runtimes carry (`modules/platform/`),
/// which a consumer resolves stacks, target descriptors and those modules'
/// ports from once synced. A
/// sibling publishes `modules/common/**` as `<project>-common`, unprefixed.
fn source_candidates(pr: &Path, project_name: &str) -> Vec<(String, SourceParts)> {
    if project_name == "fluxor" {
        let one = |name: &str, dir: PathBuf, prefix| (name.to_string(), vec![(dir, prefix)]);
        [
            one("fluxor-abi", pr.join("crates/fluxor-abi"), None),
            one("fluxor-sdk", pr.join("crates/fluxor-sdk"), None),
            one("fluxor-rt", pr.join("crates/fluxor-rt"), None),
            (
                "fluxor-contracts".to_string(),
                vec![
                    (
                        pr.join("crates/fluxor-contracts/Cargo.toml"),
                        Some("Cargo.toml"),
                    ),
                    (pr.join("crates/fluxor-contracts/src"), Some("src")),
                ],
            ),
            (
                crate::project::CATALOG_SOURCE.to_string(),
                vec![
                    (pr.join("stacks"), Some("stacks")),
                    (pr.join("targets"), Some("targets")),
                    (pr.join("modules/platform"), Some("modules/platform")),
                ],
            ),
        ]
        .into_iter()
        .filter(|(_, parts)| parts.iter().all(|(p, _)| p.exists()))
        .collect()
    } else {
        let common = pr.join("modules/common");
        if common.is_dir() {
            vec![(format!("{project_name}-common"), vec![(common, None)])]
        } else {
            Vec::new()
        }
    }
}

/// Why each module a Fluxor stack (`stacks/*.toml`) injects that Fluxor owns
/// would reach a consumer with no manifest, one refusal per module. A
/// consumer composes a stack from the published catalog and wires the
/// modules it injects by their ports. A Fluxor module ships its manifest
/// either as a host-provider module's manifest under `modules/platform/`, which
/// the catalog carries, or inside the `.fmod` artifact of a module Fluxor
/// publishes. A module Fluxor does not own is the consumer's to supply, from
/// its own tree or a dependency's pins. Empty when every Fluxor module a
/// stack injects ships.
pub fn catalog_stack_refusals(pr: &Path) -> Result<Vec<String>> {
    #[derive(serde::Deserialize)]
    struct StackFile {
        #[serde(default)]
        variant: Vec<Injection>,
        #[serde(default)]
        overlay: Vec<Injection>,
    }
    #[derive(serde::Deserialize)]
    struct Injection {
        #[serde(default)]
        modules: Vec<Injected>,
    }
    #[derive(serde::Deserialize)]
    struct Injected {
        name: String,
        #[serde(rename = "type")]
        type_name: Option<String>,
    }

    let platform = pr.join("modules/platform");
    // Fluxor's modules whose manifest reaches no consumer, with why.
    let mut unshipped = std::collections::BTreeMap::new();
    for m in crate::modules_build::list(pr)? {
        let why = if m.host_provider {
            (!m.manifest.starts_with(&platform)).then_some(
                "a host-provider module outside modules/platform/, which the catalog carries",
            )
        } else {
            crate::manifest::publish_withheld(&m.manifest)?
                .is_some()
                .then_some("a module withheld from publishing")
        };
        if let Some(why) = why {
            unshipped.insert(m.name, why);
        }
    }

    let dir = pr.join("stacks");
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut stacks: Vec<PathBuf> = std::fs::read_dir(&dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "toml"))
        .collect();
    stacks.sort();
    let mut refusals = Vec::new();
    for path in stacks {
        let rel = path.strip_prefix(pr).unwrap_or(&path).display().to_string();
        let file: StackFile = toml::from_str(&std::fs::read_to_string(&path)?)
            .map_err(|e| Error::Config(format!("{rel}: {e}")))?;
        let mut named = std::collections::BTreeSet::new();
        for m in file
            .variant
            .iter()
            .chain(&file.overlay)
            .flat_map(|i| &i.modules)
        {
            let ty = m.type_name.as_deref().unwrap_or(&m.name);
            if let Some(why) = unshipped.get(ty) {
                if named.insert(ty.to_string()) {
                    refusals.push(format!(
                        "{rel} injects Fluxor's module '{ty}', whose manifest no consumer \
                         receives: it is {why}"
                    ));
                }
            }
        }
    }
    Ok(refusals)
}

/// The files of a source artifact's `parts`, in one sorted tree. A part is
/// a directory, walked under its prefix, or a single file, stored at its
/// prefix.
fn collect_source(parts: &[(PathBuf, Option<&'static str>)]) -> Result<Vec<(String, Vec<u8>)>> {
    let mut files = Vec::new();
    for (path, prefix) in parts {
        if path.is_file() {
            let name = match prefix {
                Some(p) => p.to_string(),
                None => path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default(),
            };
            files.push((name, std::fs::read(path).map_err(Error::Io)?));
        } else {
            files.extend(collect_tree(path, *prefix)?);
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(files)
}

/// Per-artifact input digests for everything the project publishes —
/// the shared walk behind publish annotation and the ci green stamp
/// (`fluxor ci` writes exactly this map on a green run; publish
/// records the ci digest where current digests match it).
pub fn project_input_digests(pr: &Path) -> Result<BTreeMap<String, String>> {
    let identity = require_project_identity(pr)?;
    let mut out = BTreeMap::new();
    for (name, parts) in source_candidates(pr, &identity.name) {
        out.insert(name, input_digest_hex(&collect_source(&parts)?));
    }
    // Roots a module's out-of-dir source references may resolve
    // within: this project plus every workspace-member checkout.
    let mut ref_roots: Vec<PathBuf> = vec![pr.to_path_buf()];
    if let Ok(Some(ws)) = crate::workspace::load_workspace() {
        ref_roots.extend(ws.workspace.members.iter().cloned());
    }
    for m in crate::modules_build::list(pr)? {
        // A host provider realises a host-provider module: it builds no
        // `.fmod`, so publish emits no artifact to carry its input digest.
        // Including it here would report a staleness no publish could ever
        // clear.
        if m.host_provider {
            continue;
        }
        // A withheld module is outside the published set for the same
        // reason: nothing will ever be published to clear its staleness.
        if crate::manifest::publish_withheld(&m.manifest)?.is_some() {
            continue;
        }
        let Some(dir) = m.manifest.parent() else {
            continue;
        };
        let mut files = collect_tree(dir, None)?;
        // Sources reached via `#[path]`/`include!` OUTSIDE the module
        // directory are build inputs too — without them an edit to a
        // shared `#[path]`-mounted file leaves the digest (and thus
        // publish/ci staleness) unmoved while the artifact changes.
        for extra in crate::modules_build::transitive_source_refs(dir, &ref_roots) {
            let label = ref_roots
                .iter()
                .filter_map(|r| {
                    let root = r.canonicalize().ok()?;
                    let rel = extra.strip_prefix(&root).ok()?;
                    Some((root.components().count(), root, rel.to_path_buf()))
                })
                .max_by_key(|(depth, _, _)| *depth)
                .map(|(_, root, rel)| {
                    let base = root
                        .file_name()
                        .map(|s| s.to_string_lossy().to_string())
                        .unwrap_or_default();
                    format!("extern:{base}/{}", rel.to_string_lossy().replace('\\', "/"))
                })
                .unwrap_or_else(|| format!("extern:{}", extra.to_string_lossy()));
            if let Ok(bytes) = std::fs::read(&extra) {
                files.push((label, bytes));
            }
        }
        files.sort_by(|a, b| a.0.cmp(&b.0));
        // Deliberately NOT suffixed with the ABI-surface epoch. The epoch
        // is published per artifact in its own `io.fluxor.abi-surface`
        // annotation, and admissibility against it is a separate question
        // from whether this module's own inputs moved. Folding it in here
        // made one surface edit read as "every module is stale", which no
        // per-module publish could clear and which is exactly the
        // repo-level signal per-artifact digests exist to replace.
        out.insert(m.name, input_digest_hex(&files));
    }
    Ok(out)
}

/// How a publish should treat manifests it displaces that other
/// checkouts are still pinning.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PublishMode {
    /// Compute and print the displacement report and the tags a publish
    /// would retire, then stop without writing anything. The report is a
    /// pure function of the prepared manifests, the index and the pin
    /// ledger, so what it describes is exactly what a real publish would
    /// then do.
    pub dry_run: bool,
    /// Refuse the publish if it would displace (repoint or retire) a
    /// manifest another checkout pins; a refused publish writes nothing.
    /// The right default for a release publish and the
    /// wrong one for the fifteen local publishes a working session does,
    /// which is why it is a flag and not a setting.
    pub strict_pins: bool,
}

/// Refuse to publish from `project_root` unless it is a git checkout whose
/// tree under the project matches `HEAD`: no change to a tracked file,
/// staged or not, and no untracked file `.gitignore` does not exclude. What
/// a publish ships is then the build of the revision its provenance names.
pub fn require_clean_tree(project_root: &Path) -> Result<()> {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(project_root)
        .args(["status", "--porcelain", "--untracked-files=all", "--", "."])
        .output()
        .map_err(|e| Error::Config(format!("a publish reads the tree's git status: {e}")))?;
    if !out.status.success() {
        return Err(Error::Config(format!(
            "{} is not a git checkout: a publish ships a committed tree; commit it first",
            project_root.display()
        )));
    }
    let status = String::from_utf8_lossy(&out.stdout);
    let changed: Vec<&str> = status.lines().collect();
    if changed.is_empty() {
        return Ok(());
    }
    const SHOWN: usize = 8;
    let more = changed.len().saturating_sub(SHOWN);
    Err(Error::Config(format!(
        "{} has uncommitted changes, and a publish ships a committed tree; commit first:\n  {}{}",
        project_root.display(),
        changed[..changed.len().min(SHOWN)].join("\n  "),
        if more > 0 {
            format!("\n  … and {more} more")
        } else {
            String::new()
        }
    )))
}

/// The whole-project publish onto the store. Returns the committed tag
/// names. `only` filters kinds: empty = everything publishable.
pub fn publish_project_to_store(
    project_root: &Path,
    only: &[&str],
    verbose: bool,
) -> Result<Vec<String>> {
    publish_project_with_mode(project_root, only, verbose, PublishMode::default())
}

/// `publish_project_to_store` with explicit displacement handling.
pub fn publish_project_with_mode(
    project_root: &Path,
    only: &[&str],
    verbose: bool,
    mode: PublishMode,
) -> Result<Vec<String>> {
    publish_project_into(project_root, only, verbose, mode, None, &|_, _| {
        Ok(Vec::new())
    })
}

/// What a publish stages beside the project's own artefacts: its stacks and
/// packages, each prepared against the store and the project's module
/// artefacts as they will stand after the publish (`own`). Staged before
/// anything is written, so one that cannot be published refuses the whole
/// publish.
pub type Shippables<'a> = &'a dyn Fn(&OciStore, &crate::stack::OwnModules) -> Result<Vec<Prepared>>;

/// `publish_project_with_mode` into the store at `store_dir`, or the
/// default store (`$FLUXOR_STORE`, else the XDG data dir) when `None`, with
/// the `shippables` it stages joining the same plan: one plan, one commit,
/// and a dry run that stages exactly what the publish would.
pub fn publish_project_into(
    project_root: &Path,
    only: &[&str],
    verbose: bool,
    mode: PublishMode,
    store_dir: Option<&Path>,
    shippables: Shippables<'_>,
) -> Result<Vec<String>> {
    let pr = project_root.to_path_buf();
    let identity = require_project_identity(&pr)?;
    let epoch_hex: String = crate::hash::abi_surface_digest()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let rev = crate::oci_store::git_source_rev(&pr);
    let ci_stamp = read_ci_stamp(&pr);
    let input_digests = project_input_digests(&pr)?;
    let want = |k: &str| only.is_empty() || only.contains(&k);
    // The fingerprint every published module must carry when this
    // workspace has a signing key.
    let signer = crate::signing::seed(None, &pr)?.map(|s| crate::signing::fingerprint(&s));

    let store_root = match store_dir {
        Some(d) => d.to_path_buf(),
        None => crate::oci_store::store_root()?,
    };
    let store = OciStore::open(store_root.clone())?;

    // Retire tags for modules this project no longer has, as part of the
    // publish plan.
    //
    // A publish that only ever ADDED tags would leave a module deleted from
    // the source tree holding its artefact in the store forever, at whatever
    // ABI epoch it was last built against. Every consumer resolving this
    // project would then see a mixed-epoch set and refuse to sync, naming a
    // module nobody can rebuild because its source is gone — and `fluxor
    // update` cannot resolve that, since there is nothing left to advance it
    // to. Retirement is what keeps the published set a function of the
    // current tree rather than of every tree there has ever been.
    //
    // The retired tags join the same plan as the repointed ones: one index
    // swap drops them, the displacement report and `--strict-pins` see
    // them, and a dry run or a refusal leaves them exactly where they were.
    //
    // Only this project's own module tags, and only when the fmod sweep
    // will actually run — a `--only source` publish has no opinion about
    // which modules exist.
    let withheld = if want("fmod") {
        withheld_artifacts(&pr)?
    } else {
        BTreeMap::new()
    };

    // What this project DECLARES it builds, not what happens to be on
    // disk. The two diverge, and the divergence is one-way: `modules build
    // --all` refreshes the declared targets, while a shelf left behind by a
    // retired target or a one-off `--target X` is refreshed by nothing. A
    // sweep over the directory listing therefore meets artefacts that no
    // verb in the project can bring up to date, and a stale one of those
    // blocks every publish with advice that cannot succeed — `build --all`
    // does not reach it.
    let declared = if want("fmod") {
        crate::modules_build::declared_shelves(&pr)?
    } else {
        std::collections::BTreeSet::new()
    };

    let mut retire = if want("fmod") {
        modules_to_retire(&store, &pr, &identity.name, &withheld, &declared)?
    } else {
        Vec::new()
    };
    if want("runtime") {
        let expected = runtimes_to_publish(&pr, &identity)?;
        retire.extend(runtimes_to_retire(
            &store.read_index()?,
            &identity.name,
            &identity.runtimes,
            &expected,
        ));
        retire.sort();
        retire.dedup();
    }
    if want(crate::data::KIND) {
        let names: Vec<String> = crate::packaging::discover(&pr)
            .data
            .iter()
            .filter_map(|p| p.file_stem()?.to_str().map(str::to_string))
            .collect();
        retire.extend(outputs_to_retire(
            &store.read_index()?,
            &identity.name,
            &names,
        ));
        retire.sort();
        retire.dedup();
    }
    let mut prepared: Vec<Prepared> = Vec::new();

    let meta_for = |name: &str, input_hex: Option<&str>, ci: &BTreeMap<String, String>| {
        let ci_hex = input_hex
            .and_then(|d| ci.get(name).filter(|s| s.as_str() == d))
            .cloned();
        (input_hex.map(str::to_string), ci_hex)
    };

    // Source trees ([`source_candidates`]): fluxor's module crates and its
    // catalog; siblings publish modules/common/** as `<name>-common`.
    if want("source") {
        if identity.name == "fluxor" {
            let refusals = catalog_stack_refusals(&pr)?;
            if !refusals.is_empty() {
                return Err(Error::Config(format!(
                    "the {} would publish stacks a consumer cannot wire:\n  {}",
                    crate::project::CATALOG_SOURCE,
                    refusals.join("\n  ")
                )));
            }
        }
        for (name, parts) in source_candidates(&pr, &identity.name) {
            let files = collect_source(&parts)?;
            let input_hex = input_digests
                .get(&name)
                .cloned()
                .unwrap_or_else(|| input_digest_hex(&files));
            let (input, ci) = meta_for(&name, Some(&input_hex), &ci_stamp);
            let meta = ArtifactMeta {
                project: &identity.name,
                provenance: "local-build",
                source_rev: rev.as_deref(),
                abi_surface_hex: &epoch_hex,
                input_digest_hex: input.as_deref(),
                ci_digest_hex: ci.as_deref(),
            };
            prepared.push(store.prepare_source(&name, &identity.version, &files, &meta)?);
            if verbose {
                println!("prepared source {name} ({} files)", files.len());
            }
        }
    }

    // fmods: every built artifact across every configured target shelf.
    if want("fmod") {
        // Ownership map: only fmods whose module directory lives in
        // this project's own tree are published; synced upstream
        // copies in the same shelf are not ours.
        let owned: BTreeMap<String, (PathBuf, Vec<String>)> = crate::modules_build::list(&pr)?
            .into_iter()
            .filter_map(|m| {
                m.manifest
                    .parent()
                    .map(|d| (m.name, (d.to_path_buf(), m.hardware_targets)))
            })
            .collect();
        // A shelf on disk outside the declared set is skipped rather than
        // failed, and reported below so it is visible rather than silent.
        let mut orphaned: Vec<String> = Vec::new();
        // Every (artefact, shelf) actually prepared, checked below against
        // every one the project declares.
        let mut prepared_fmods: std::collections::BTreeSet<(String, String)> =
            std::collections::BTreeSet::new();
        let shelf_root = pr.join("target/fluxor");
        if shelf_root.is_dir() {
            for target_dir in std::fs::read_dir(&shelf_root).map_err(Error::Io)? {
                let target_dir = target_dir.map_err(Error::Io)?.path();
                let target = target_dir
                    .file_name()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_default();
                let modules_dir = target_dir.join("modules");
                if !modules_dir.is_dir() {
                    continue;
                }
                if !declared.contains(&target) {
                    // Only worth naming if it holds artefacts of OURS; a shelf
                    // of synced upstream copies is not this project's concern.
                    let ours = std::fs::read_dir(&modules_dir)
                        .map(|rd| {
                            rd.filter_map(std::result::Result::ok).any(|e| {
                                let p = e.path();
                                p.extension().is_some_and(|x| x == "fmod")
                                    && p.file_stem()
                                        .and_then(|n| n.to_str())
                                        .is_some_and(|n| owned.contains_key(n))
                            })
                        })
                        .unwrap_or(false);
                    if ours {
                        orphaned.push(target);
                    }
                    continue;
                }
                let mut fmods: Vec<PathBuf> = std::fs::read_dir(&modules_dir)
                    .map_err(Error::Io)?
                    .filter_map(std::result::Result::ok)
                    .map(|e| e.path())
                    .filter(|p| p.extension().is_some_and(|e| e == "fmod"))
                    .collect();
                fmods.sort();
                for fmod in fmods {
                    let name = fmod
                        .file_stem()
                        .map(|s| s.to_string_lossy().to_string())
                        .unwrap_or_default();
                    let Some((src_dir, runtimes)) = owned.get(&name) else {
                        continue;
                    };
                    if withheld.contains_key(&name) {
                        continue;
                    }
                    // The build's own rule: a module belongs on a shelf only
                    // when a runtime it names loads that ABI. An artefact the
                    // build left there before the manifest narrowed is not
                    // this project's current output.
                    if !crate::runtime_abi::module_on_abi(runtimes, &target) {
                        continue;
                    }
                    let bytes = std::fs::read(&fmod).map_err(Error::Io)?;
                    // The artefact must have been BUILT against the surface
                    // it is about to be labelled with.
                    //
                    // `abi_surface_hex` below comes from the current source
                    // tree, so without this a `.fmod` left over from an
                    // earlier surface is republished wearing a fresh epoch:
                    // the annotation says one thing, the bytes say another,
                    // and every downstream `fluxor sync` then either refuses
                    // with a confusing message or — worse — loads a module
                    // that speaks a retired wire format. That is not
                    // hypothetical: a `storage.object` change published this
                    // way had a new-format caller talking to an old-format
                    // provider, and a create-only write and a
                    // compare-and-swap silently became the same call.
                    //
                    // `fluxor modules build` does not rebuild when only the
                    // SDK surface moved, so "I rebuilt everything" is not
                    // enough on its own — `fluxor modules clean` first is.
                    if let Ok(info) = crate::modules::ModuleInfo::from_file(&fmod) {
                        if let Some(embedded) = info.manifest.abi_surface {
                            let current = crate::hash::abi_surface_digest();
                            if embedded != current {
                                let short = |d: &[u8; 32]| {
                                    d.iter()
                                        .take(6)
                                        .map(|b| format!("{b:02x}"))
                                        .collect::<String>()
                                };
                                return Err(Error::Module(format!(
                                    "{}: built against ABI surface {} but the current surface \
                                     is {} — run `fluxor modules build --all` before \
                                     publishing. The build cache keys on the embedded \
                                     surface digest, so a moved surface rebuilds this \
                                     artefact without a `modules clean` first",
                                    fmod.display(),
                                    short(&embedded),
                                    short(&current),
                                )));
                            }
                        }
                    }
                    // A workspace that signs publishes only what it signed:
                    // a kernel image with its root admits nothing else
                    // ungated.
                    if let Some(fp) = &signer {
                        let signed_by_key =
                            crate::modules::ModuleInfo::from_file(&fmod).is_ok_and(|i| {
                                i.manifest.signature.is_some()
                                    && i.manifest.signer_fp.as_ref() == Some(fp)
                            });
                        if !signed_by_key {
                            return Err(Error::Module(format!(
                                "{}: not signed by this workspace's signing key — run `fluxor \
                                 modules build`, which signs every module with it",
                                fmod.display()
                            )));
                        }
                    }
                    let Some(input_hex) = input_digests.get(&name).cloned() else {
                        continue;
                    };
                    let (input, ci) = meta_for(&name, Some(&input_hex), &ci_stamp);
                    let manifest_toml = std::fs::read_to_string(src_dir.join("manifest.toml")).ok();
                    let meta = ArtifactMeta {
                        project: &identity.name,
                        provenance: "local-build",
                        source_rev: rev.as_deref(),
                        abi_surface_hex: &epoch_hex,
                        input_digest_hex: input.as_deref(),
                        ci_digest_hex: ci.as_deref(),
                    };
                    prepared.push(store.prepare_module(
                        &name,
                        &target,
                        &identity.version,
                        &bytes,
                        manifest_toml.as_deref(),
                        &meta,
                    )?);
                    prepared_fmods.insert((name.clone(), target.clone()));
                }
            }
        }
        // All or nothing. A module whose artefact is missing from a shelf it
        // declares keeps its PREVIOUS tag in the store, at whatever epoch that
        // was built against, while its siblings move on — and a consumer then
        // refuses the whole project as a mixed-epoch set. A build that failed
        // for one module must fail the publish, not thin it.
        let mut missing: Vec<String> = Vec::new();
        for m in crate::modules_build::list(&pr)? {
            if m.host_provider || withheld.contains_key(&m.name) {
                continue;
            }
            // The same rule the build uses: a module belongs on every
            // declared shelf a runtime it names loads.
            for abi in &declared {
                if crate::runtime_abi::module_on_abi(&m.hardware_targets, abi)
                    && !prepared_fmods.contains(&(m.name.clone(), abi.clone()))
                {
                    missing.push(format!("{abi}/{}", m.name));
                }
            }
        }
        if !missing.is_empty() {
            missing.sort();
            missing.dedup();
            return Err(Error::Module(format!(
                "publish refused: {} module artefact(s) are missing from shelves this \
                 project declares: {}. Publishing without them would leave their earlier \
                 tags in the store at a different ABI epoch, which every consumer refuses \
                 as a mixed set — run `fluxor modules build --all` and fix what fails",
                missing.len(),
                missing.join(", "),
            )));
        }
        // Said on every publish, so a withheld module is never mistaken for
        // one that was forgotten.
        for (name, reason) in &withheld {
            println!("  withheld {name}: {reason}");
        }
        // Named, not swallowed. A shelf no target declares is build residue
        // that nothing in the project refreshes, so it will sit there until
        // someone is told it exists.
        if !orphaned.is_empty() {
            orphaned.sort();
            println!(
                "  note: {} shelf/shelves under target/fluxor/ hold artefacts of this \
                 project but no `[ci].targets` entry builds them: {}. Not published, and \
                 not refreshed by `fluxor modules build --all`. `fluxor modules clean` \
                 removes them; add the target to `[ci].targets` to keep them.",
                orphaned.len(),
                orphaned.join(", "),
            );
        }
    }

    // Runtimes ([`runtimes_to_publish`]): `[project].runtimes` binaries,
    // and for fluxor the CLI and every board's kernel image.
    //
    // In the tree that builds the CLI, `fluxor build` builds every one of
    // them and records the sources it built them from
    // ([`RUNTIMES_STAMP`]); a runtime that is missing, or was built from
    // other sources than the tree's, is refused rather than published at
    // this tree's epoch. Each carries that inputs digest.
    if want("runtime") {
        let expected = runtimes_to_publish(&pr, &identity)?;
        let runtime_inputs = if crate::tree_cli::is_cli_tree(&pr) {
            let inputs = runtime_inputs_digest(&pr)?;
            let refusals = runtime_refusals(
                &expected,
                |(target, name, placement)| placement.path(&pr, target, name).is_file(),
                read_runtimes_stamp(&pr).as_ref(),
                &inputs,
            );
            if !refusals.is_empty() {
                let refusal = format!(
                    "{}'s runtimes are not all built from this tree, and a publish ships \
                     every one:\n  {}\nrun `make` (`fluxor build`), which builds them all and \
                     records the sources it built them from, then publish",
                    identity.name,
                    refusals.join("\n  ")
                );
                if !mode.dry_run {
                    return Err(Error::Config(refusal));
                }
                println!("\nthe publish would refuse: {refusal}");
            }
            Some(inputs)
        } else {
            None
        };
        for (target, name, placement) in expected {
            let bin = placement.path(&pr, &target, &name);
            if WASM_HOST_FILES.contains(&name.as_str()) {
                if !placement.path(&pr, &target, WASM_KERNEL).is_file() {
                    if verbose {
                        println!("runtime {name}: {WASM_KERNEL} for {target} not built — skipped");
                    }
                    continue;
                }
                require_host_file_current(&pr, &bin, &name)?;
            } else if !bin.is_file() {
                if verbose {
                    println!("runtime {name}: not built at {} — skipped", bin.display());
                }
                continue;
            }
            let bytes = std::fs::read(&bin).map_err(Error::Io)?;
            // Reading and hashing a runtime is the one step of a publish that
            // takes real time, so it says what it is doing while it does it.
            println!(
                "  runtime {name} for {target} ({:.1} MB) — hashing",
                bytes.len() as f64 / 1_048_576.0
            );
            let meta = ArtifactMeta {
                project: &identity.name,
                provenance: "local-build",
                source_rev: rev.as_deref(),
                abi_surface_hex: &epoch_hex,
                input_digest_hex: runtime_inputs.as_deref(),
                ci_digest_hex: None,
            };
            prepared.push(store.prepare_runtime(
                &name,
                &identity.version,
                &target,
                placement,
                &bytes,
                &meta,
            )?);
        }
    }

    // What the store is holding, said out loud once per publish.
    //
    // Quarantined blobs accumulate unbounded otherwise: `gc` runs only when
    // someone types it, and nobody types it for a number they have never
    // seen. Reporting is not collecting — `gc` stays the only verb that
    // deletes, for the reason its own doc gives.
    if let Some(line) = crate::store_maint::usage(&store_root).report(5.0) {
        println!("  {line}");
    }

    // The project's module artefacts as they will stand after this
    // publish: the staged ones when it publishes modules, else the
    // published ones. Stacks take their own-module references from them.
    let retire_refs: Vec<String> = retire.iter().map(|(r, _)| r.clone()).collect();
    let own = if want("fmod") {
        let plan = store.plan_publish(
            &store.read_index()?,
            &identity.name,
            &identity.version,
            &prepared,
            None,
            &retire_refs,
        )?;
        let artifacts = plan
            .new_descs
            .iter()
            .filter_map(|d| {
                crate::store_resolve::artifact_from_descriptor(d)
                    .ok()
                    .flatten()
            })
            .filter(|a| a.kind == "module" && a.project == identity.name)
            .collect();
        crate::stack::OwnModules::new(&store, artifacts, &plan.manifest_blobs)
    } else {
        crate::stack::OwnModules::published(&store, &identity.name)
    };
    prepared.extend(shippables(&store, &own)?);

    // A project with no publishable artifacts still gets its project
    // index: `<name>/meta:latest` over an empty child set. Vacuous
    // truth — downstream consumers (the ci live-staleness gate, sync)
    // read the index to answer "is anything stale?", and for a
    // zero-artifact project the honest answer is "no", not "unknown".
    if prepared.is_empty() {
        println!("published empty project index (no artifacts)");
    }

    let deps = crate::project::dependencies(&pr)
        .unwrap_or_default()
        .iter()
        .map(|d| d.name.clone())
        .collect::<Vec<_>>()
        .join(",");
    let deps = if deps.is_empty() { None } else { Some(deps) };

    // One plan, made before anything is written: the dry run, the strict
    // gate and the commit all read it, so none can describe a publish other
    // than the one that follows, and a refusal leaves the store untouched.
    // The index lock is taken here, once everything is staged: staging a
    // stack or package resolves modules through the store, which takes the
    // same lock to open it. The plan is made under the lock, so no other
    // publish lands between it and the commit.
    let txn = store.begin_publish()?;
    let index = store.read_index()?;
    let plan = store.plan_publish(
        &index,
        &identity.name,
        &identity.version,
        &prepared,
        deps.as_deref(),
        &retire_refs,
    )?;
    // The published set moves to this tree's epoch as a whole, or not at
    // all ([`tags_left_behind`]). A dry run reports what the publish would
    // refuse: ci's packaging check stages a subset of kinds while the tree
    // is ahead of the store.
    let moving: std::collections::BTreeSet<String> =
        plan.repointed.union(&plan.retired).cloned().collect();
    let behind = tags_left_behind(
        &index.manifests,
        &moving,
        &identity.name,
        &identity.version,
        &epoch_hex,
        |d| {
            let ann = crate::oci_store::ANN_ABI_SURFACE;
            Ok(match d.annotations.get(ann) {
                Some(epoch) => Some(epoch.clone()),
                None => store.read_manifest(d)?.annotations.get(ann).cloned(),
            })
        },
    )?;
    if !behind.is_empty() {
        let refusal = format!(
            "this publish would leave {} of {}'s artefacts at another epoch than this \
             tree's {}, a mixed set every consumer refuses:\n  {}\nbuild them and publish \
             them with the rest",
            behind.len(),
            identity.name,
            &epoch_hex[..12],
            behind.join("\n  ")
        );
        if !mode.dry_run {
            return Err(Error::Config(refusal));
        }
        println!("\nthe publish would refuse: {refusal}");
    }
    if mode.dry_run || mode.strict_pins {
        let report = store.displacement_report(&plan, &pr)?;
        print!(
            "\npublish {} {} — displacement report{}",
            identity.name,
            identity.version,
            if report.is_empty() {
                "\n\n  nothing another checkout pins is moving.\n".to_string()
            } else {
                crate::oci_store::render_displacement(&report)
            }
        );
        if mode.strict_pins && !report.is_empty() {
            return Err(Error::Config(format!(
                "--strict-pins: this publish would displace {} manifest(s) that other \
                 checkouts pin (listed above). Their pins stay resolvable — the ledger \
                 keeps them live — but they will go stale. Re-run without --strict-pins \
                 to proceed",
                report.len()
            )));
        }
        if mode.dry_run {
            for (reference, why) in &retire {
                println!("would retire {reference} ({why})");
            }
            // The caller says "nothing was written" once it has listed the
            // rest of its sweep.
            return Ok(Vec::new());
        }
    }

    let (committed, report) = store.commit_plan(&txn, plan, prepared, Some(&pr))?;
    if verbose {
        for (reference, why) in &retire {
            println!("retired {reference} ({why})");
        }
    }
    if !report.is_empty() {
        eprint!(
            "\npublish {} {} — displacement report{}",
            identity.name,
            identity.version,
            crate::oci_store::render_displacement(&report)
        );
        eprintln!("  Every pin above stays resolvable: the store's pin ledger holds them live.\n");
    }
    let tags: Vec<String> = committed
        .iter()
        .filter_map(|d| d.annotations.get(crate::oci_store::ANN_REF_NAME).cloned())
        .collect();

    Ok(tags)
}

/// The kernel image files of a board, as `tools/firmware.sh` writes them.
pub const BOARD_KERNEL_FILES: [&str; 2] = ["firmware.elf", "firmware.bin"];

/// The wasm kernel's runtime name, a `<triple>/fluxor.wasm` entry of
/// `[project].runtimes`.
pub const WASM_KERNEL: &str = "fluxor.wasm";

/// Where the browser host files live in the Fluxor tree.
pub const WASM_HOST_SOURCE: &str = "src/platform/wasm/host";

/// The files a browser page loads beside the wasm kernel: the shell, the
/// kernel's import surface and its module and surface bindings, the worker,
/// the table of gamepads in their own numbering, the surface traits
/// authority, the overlay renderer, and the endpoint runtime with its
/// stylesheet.
/// `tools/firmware.sh wasm` copies each from [`WASM_HOST_SOURCE`] beside
/// `fluxor.wasm` in `target/<triple>/release/`; they publish as runtimes of
/// the same triple, so `fluxor sync` installs them beside the kernel they
/// were built with, at its epoch.
pub const WASM_HOST_FILES: [&str; 8] = [
    "runtime.html",
    "host_shims.js",
    "fluxor-worker.js",
    "gamepads.txt",
    "surface_runtime.js",
    "browser_overlay_runtime.js",
    "endpoint_runtime.js",
    "browser_surface.css",
];

/// One runtime a project publishes: `(target, name, placement)`, the target
/// a host or foreign triple or, for a board kernel image, the board id.
pub type Runtime = (String, String, crate::oci_store::RuntimePlacement);

/// Every runtime a project publishes, as `(target, name, placement)`:
/// its `[project].runtimes` binaries ([`runtime_entry`]); for fluxor, the
/// CLI, the browser host files ([`WASM_HOST_FILES`]) beside each wasm
/// kernel it declares, and each board's kernel image
/// ([`BOARD_KERNEL_FILES`] under `target/<board>/`) for every board in its
/// target registry, so a consumer builds a firmware image, runs a board's
/// rig scenario and serves a browser page from what `fluxor sync`
/// materialises, with no Fluxor checkout.
///
/// The one enumeration: `fluxor publish` ships exactly these, and the
/// lifecycle `fluxor build` of the CLI's tree builds exactly these.
pub fn runtimes_to_publish(
    pr: &Path,
    identity: &crate::project::ProjectIdentity,
) -> Result<Vec<Runtime>> {
    use crate::oci_store::RuntimePlacement;
    let mut names = identity.runtimes.clone();
    if identity.name == "fluxor" && !names.iter().any(|n| n == "fluxor") {
        names.push("fluxor".to_string());
    }
    let host = detect_host_target()?;
    let mut out = Vec::new();
    for entry in names {
        let (triple, name) = runtime_entry(&entry, &host)?;
        if identity.name == "fluxor" && name == WASM_KERNEL {
            for file in WASM_HOST_FILES {
                out.push((triple.clone(), file.to_string(), RuntimePlacement::Release));
            }
        }
        out.push((triple, name, RuntimePlacement::Release));
    }
    if identity.name == "fluxor" {
        for target in crate::target::list_targets_under(pr) {
            let Ok(t) = crate::target::load_target(&target, pr) else {
                continue;
            };
            if t.kind != crate::target::TargetKind::Board || t.build_id() != target {
                continue;
            }
            for file in BOARD_KERNEL_FILES {
                out.push((target.clone(), file.to_string(), RuntimePlacement::Board));
            }
        }
    }
    Ok(out)
}

/// A browser host file publishes with the wasm kernel it sits beside, and
/// only as the tree's bytes: the copy `tools/firmware.sh wasm` placed must
/// be there and equal [`WASM_HOST_SOURCE`]`/<name>`. A kernel published
/// without its host files, or beside a copy older than the tree, would give
/// consumers an import surface the kernel was not built with.
fn require_host_file_current(pr: &Path, built: &Path, name: &str) -> Result<()> {
    let source = pr.join(WASM_HOST_SOURCE).join(name);
    let tree = std::fs::read(&source)
        .map_err(|e| Error::Config(format!("browser host file {}: {e}", source.display())))?;
    match std::fs::read(built) {
        Ok(bytes) if bytes == tree => Ok(()),
        Ok(_) => Err(Error::Config(format!(
            "{} is not the tree's {WASM_HOST_SOURCE}/{name} — run `make` (`fluxor build`) \
             before publishing",
            built.display()
        ))),
        Err(_) => Err(Error::Config(format!(
            "the wasm kernel is built but {} is not beside it — run `make` \
             (`fluxor build`) before publishing",
            built.display()
        ))),
    }
}

/// Artefact names whose module manifest declares `[publish] withheld`,
/// mapped to the declared reason. Keyed by ARTEFACT name, so every variant of
/// a withheld module is withheld with it.
/// One `[project].runtimes` entry as `(triple, binary name)`. A bare name is
/// a binary built for the host, at `target/<host>/release/<name>`; a
/// `<triple>/<name>` entry is one built for another triple (the wasm kernel,
/// `wasm32-unknown-unknown/fluxor.wasm`), at `target/<triple>/release/<name>`.
/// That is the path `fluxor sync` writes a pinned runtime to, so a consumer
/// finds the binary where the owner built it.
fn runtime_entry(entry: &str, host: &str) -> Result<(String, String)> {
    let (triple, name) = match entry.split_once('/') {
        Some((triple, name)) => (triple, name),
        None => (host, entry),
    };
    let single = |v: &str| !v.is_empty() && v != "." && v != ".." && !v.contains(['/', '\\']);
    if !single(triple) || !single(name) {
        return Err(Error::Config(format!(
            "[project].runtimes entry {entry:?} is neither `<name>` nor `<triple>/<name>`"
        )));
    }
    Ok((triple.to_string(), name.to_string()))
}

fn withheld_artifacts(project_root: &Path) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    for m in crate::modules_build::list(project_root)? {
        if let Some(reason) = crate::manifest::publish_withheld(&m.manifest)? {
            out.insert(m.name, reason);
        }
    }
    Ok(out)
}

/// The store tags of modules that are no longer in `project_root`, and of
/// modules whose manifest withholds them from publication, each with the
/// reason. Nothing is removed here: the tags join the publish plan.
///
/// A withheld module must not stay resolvable at whatever digest it was last
/// published with: consumers would keep syncing an artefact the project has
/// stopped vouching for. Nor may a tag on a shelf the project no longer
/// declares, or one for a module no longer built for that ABI: this publish
/// prepares nothing to repoint it, so without retirement it would sit in
/// the project index beside the current artefacts at whatever inputs and
/// epoch it was last built with, and every reader of the index — the ci
/// staleness gate first — would take it for the module's current state.
/// After a publish, this project's module tags are exactly the set it
/// prepared.
fn modules_to_retire(
    store: &OciStore,
    project_root: &Path,
    project: &str,
    withheld: &BTreeMap<String, String>,
    declared: &std::collections::BTreeSet<String>,
) -> Result<Vec<(String, &'static str)>> {
    let live: BTreeMap<String, Vec<String>> = crate::modules_build::list(project_root)?
        .into_iter()
        .map(|m| (m.name, m.hardware_targets))
        .collect();
    // An empty module list means "this project builds no modules", which is
    // true of plenty of them — but it is also what a failed enumeration
    // looks like, and retiring every module tag on the strength of that
    // would be catastrophic and silent. Nothing is retired without at least
    // one live module to compare against.
    if live.is_empty() {
        return Ok(Vec::new());
    }
    let index = store.read_index()?;
    let mut stale: Vec<(String, &'static str)> = Vec::new();
    for d in &index.manifests {
        let Some(reference) = d.annotations.get(crate::oci_store::ANN_REF_NAME) else {
            continue;
        };
        if d.annotations
            .get(crate::oci_store::ANN_PROJECT)
            .map(String::as_str)
            != Some(project)
        {
            continue;
        }
        // Only module artefacts: stacks, source trees, runtimes and the
        // project index each have their own owner in the publish.
        if d.annotations
            .get(crate::oci_store::ANN_KIND)
            .map(String::as_str)
            != Some("module")
        {
            continue;
        }
        // A module tag is `<target>/<name>:<ver>`.
        let Some((body, _ver)) = reference.rsplit_once(':') else {
            continue;
        };
        let Some((shelf, name)) = body.rsplit_once('/') else {
            continue;
        };
        if shelf == "src" || shelf == "run" || name == "meta" || shelf.contains('/') {
            continue;
        }
        if withheld.contains_key(name) {
            stale.push((reference.clone(), "module withheld"));
        } else if let Some(runtimes) = live.get(name) {
            // A project that declares no shelf publishes no fmods and has no
            // opinion about which shelves exist.
            if !declared.is_empty() && !declared.contains(shelf) {
                stale.push((reference.clone(), "shelf no longer declared"));
            } else if !crate::runtime_abi::module_on_abi(runtimes, shelf) {
                stale.push((reference.clone(), "module no longer built for this ABI"));
            }
        } else {
            stale.push((reference.clone(), "module no longer in the source tree"));
        }
    }
    stale.sort();
    stale.dedup();
    Ok(stale)
}

/// Whether `s` reads as a target triple: an architecture the toolchains
/// name, then at least two more fields (`aarch64-unknown-none`,
/// `wasm32-unknown-unknown`). A runtime name's own dashes
/// (`provider-net-...`) never start with an architecture.
fn is_target_triple(s: &str) -> bool {
    const ARCHES: [&str; 9] = [
        "aarch64",
        "x86_64",
        "i686",
        "arm",
        "armv7",
        "thumbv6m",
        "thumbv7em",
        "thumbv8m.main",
        "wasm32",
    ];
    let mut fields = s.split('-');
    fields
        .next()
        .is_some_and(|a| ARCHES.contains(&a) || a.starts_with("riscv"))
        && fields.count() >= 2
}

/// The runtime tags this project no longer produces, each with the reason.
///
/// A runtime tag is `fluxor/run/<name>-<target>:<ver>`, filed under the
/// publishing project. Two kinds leave: a board kernel image
/// ([`BOARD_KERNEL_FILES`]) for a board the target registry no longer
/// declares, and a release binary whose name `[project].runtimes` no longer
/// lists. Without this a retired board's last image would stay in the
/// project index at the epoch it was built with, and every consumer's
/// `fluxor update` would pin it beside the current set. A release binary for
/// another host triple is kept: this tree declares names, not the hosts the
/// owner builds on. Matching only ever errs towards keeping a tag.
fn runtimes_to_retire(
    index: &crate::oci_store::ImageIndex,
    project: &str,
    runtimes: &[String],
    expected: &[(String, String, crate::oci_store::RuntimePlacement)],
) -> Vec<(String, &'static str)> {
    // An empty expected set looks like a failed enumeration: retire nothing.
    if expected.is_empty() {
        return Vec::new();
    }
    let boards: std::collections::BTreeSet<&str> = expected
        .iter()
        .filter(|(_, name, _)| BOARD_KERNEL_FILES.contains(&name.as_str()))
        .map(|(target, _, _)| target.as_str())
        .collect();
    let mut names: Vec<String> = runtimes
        .iter()
        .map(|e| {
            e.rsplit_once('/')
                .map_or(e.as_str(), |(_, n)| n)
                .to_string()
        })
        .collect();
    names.extend(expected.iter().map(|(_, n, _)| n.clone()));
    let mut stale = Vec::new();
    for d in &index.manifests {
        let Some(reference) = d.annotations.get(crate::oci_store::ANN_REF_NAME) else {
            continue;
        };
        if d.annotations
            .get(crate::oci_store::ANN_PROJECT)
            .map(String::as_str)
            != Some(project)
        {
            continue;
        }
        let Some((body, _ver)) = reference.rsplit_once(':') else {
            continue;
        };
        let Some(rest) = body.strip_prefix("fluxor/run/") else {
            continue;
        };
        if let Some(board) = BOARD_KERNEL_FILES
            .iter()
            .find_map(|f| rest.strip_prefix(f).and_then(|r| r.strip_prefix('-')))
        {
            if !boards.contains(board) {
                stale.push((reference.clone(), "board no longer declared"));
            }
            continue;
        }
        if !names.iter().any(|n| {
            rest.strip_prefix(n.as_str())
                .and_then(|r| r.strip_prefix('-'))
                .is_some_and(is_target_triple)
        }) {
            stale.push((reference.clone(), "runtime no longer declared"));
        }
    }
    stale.sort();
    stale.dedup();
    stale
}

/// The tags of outputs this project published that `packaging/data/` no
/// longer declares (`names`), each with the reason: a deleted output leaves
/// the published set with the publish that follows.
fn outputs_to_retire(
    index: &crate::oci_store::ImageIndex,
    project: &str,
    names: &[String],
) -> Vec<(String, &'static str)> {
    let prefix = format!("{project}/{}/", crate::data::KIND);
    let mut stale: Vec<(String, &'static str)> = index
        .manifests
        .iter()
        .filter(|d| {
            d.annotations
                .get(crate::oci_store::ANN_PROJECT)
                .map(String::as_str)
                == Some(project)
        })
        .filter_map(|d| d.annotations.get(crate::oci_store::ANN_REF_NAME))
        .filter(|r| {
            r.strip_prefix(&prefix)
                .and_then(|rest| rest.rsplit_once(':'))
                .is_some_and(|(name, _)| !names.iter().any(|n| n == name))
        })
        .map(|r| (r.clone(), "output no longer declared"))
        .collect();
    stale.sort();
    stale.dedup();
    stale
}

/// This project's current tags (`:<version>` and `:latest`) in the store's
/// `index` that a publish at `epoch_hex`, moving the tags in `moving`
/// (those it repoints or retires), would leave at another epoch, one line
/// each, with what brings it current.
///
/// A publish moves the project's set to its tree's epoch as a whole. A tag
/// it neither repoints nor retires keeps the epoch it was published at, and
/// beside the repointed ones it makes a mixed-epoch set that every
/// consumer's `fluxor update` refuses. The sweep skips a runtime or board
/// kernel that is not built, and `--only` skips whole kinds; either can
/// leave one. `epoch_of` reads a tag's epoch from its manifest (`None` for
/// a manifest that carries none, the project index).
fn tags_left_behind(
    index: &[crate::oci_store::Descriptor],
    moving: &std::collections::BTreeSet<String>,
    project: &str,
    version: &str,
    epoch_hex: &str,
    epoch_of: impl Fn(&crate::oci_store::Descriptor) -> Result<Option<String>>,
) -> Result<Vec<String>> {
    use crate::oci_store::{ANN_PROJECT, ANN_REF_NAME};
    let current = |d: &crate::oci_store::Descriptor| -> Option<(String, String)> {
        if d.annotations.get(ANN_PROJECT).map(String::as_str) != Some(project) {
            return None;
        }
        let reference = d.annotations.get(ANN_REF_NAME)?;
        let (body, ver) = reference.rsplit_once(':')?;
        (ver == version || ver == "latest").then(|| (body.to_string(), reference.clone()))
    };
    // One line per artefact: its `:<version>` tag, else its `:latest`.
    let mut by_body: BTreeMap<String, &crate::oci_store::Descriptor> = BTreeMap::new();
    for d in index {
        let Some((body, reference)) = current(d) else {
            continue;
        };
        if moving.contains(&reference) {
            continue;
        }
        if reference.ends_with(":latest") && by_body.contains_key(&body) {
            continue;
        }
        by_body.insert(body, d);
    }
    let mut out = Vec::new();
    for (body, d) in by_body {
        let Some(epoch) = epoch_of(d)? else {
            continue;
        };
        if epoch == epoch_hex {
            continue;
        }
        let reference = &d.annotations[ANN_REF_NAME];
        let short = &epoch[..epoch.len().min(12)];
        let remedy = if body.strip_prefix("fluxor/run/").is_some_and(|rest| {
            BOARD_KERNEL_FILES
                .iter()
                .any(|f| rest.strip_prefix(f).is_some_and(|r| r.starts_with('-')))
        }) {
            "a board kernel: `make` (`fluxor build`) builds it".to_string()
        } else {
            "not built, or a kind this publish leaves out: `make` (`fluxor build`) builds \
             everything a publish ships"
                .to_string()
        };
        out.push(format!("{reference} (at {short}): {remedy}"));
    }
    Ok(out)
}

/// Record a green `fluxor ci` run: the per-artifact input digests the
/// gate just covered, written to `target/fluxor/.ci-green.toml`.
pub fn write_ci_green_stamp(project_root: &Path) -> Result<PathBuf> {
    let digests = project_input_digests(project_root)?;
    let path = ci_green_stamp_path(project_root);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(Error::Io)?;
    }
    let mut text = String::from(
        "# Written by `fluxor ci` on a green run: artifact name -> input digest.\n\
         # `fluxor publish` records the ci digest in the provenance table where these match.\n",
    );
    for (name, hex) in &digests {
        text.push_str(&format!("{name} = \"{hex}\"\n"));
    }
    std::fs::write(&path, text).map_err(Error::Io)?;
    Ok(path)
}

/// Where the lifecycle `fluxor build` of the CLI's tree records the runtimes
/// it built and the sources it built them from, relative to the root.
/// `fluxor publish` reads it to refuse a runtime the build did not make from
/// the tree as it stands.
pub const RUNTIMES_STAMP: &str = "target/fluxor/.runtimes.toml";

/// Directories the runtimes of the CLI's tree are built from, each hashed
/// under its own path:
///
/// - `src/` — the kernel crate every board kernel, the wasm kernel and
///   each process host's runtime binary compile, the browser host files
///   among it;
/// - `crates/` — the ABI, SDK, runtime, contracts, launcher and UEFI loader
///   crates the kernels and the CLI link;
/// - `hosts/` — each process host's lane and provider binaries;
/// - `targets/` — the board, silicon and host descriptors the kernel's
///   build script and `tools/firmware.sh` read (features, link origins,
///   board facts);
/// - `linker/` and `firmware/` — the link scripts and the boot blobs the
///   kernel's build script takes in;
/// - `tools/src/`, `tools/rig-observers/` — the CLI and the rig observers;
/// - `tools/img/` — the image checks `tools/firmware.sh` holds every RP
///   kernel to.
///
/// `tools/tests/`, `tools/ci/` and the bench trees are not inputs of any
/// binary, and are left out so editing a test does not stale a build.
const RUNTIME_INPUT_TREES: [&str; 9] = [
    "src",
    "crates",
    "hosts",
    "targets",
    "linker",
    "firmware",
    "tools/src",
    "tools/rig-observers",
    "tools/img",
];

/// Single files the runtimes are built from: the root package's manifest,
/// lockfile and build script, the cargo configuration (host RUSTFLAGS, the
/// default target), the toolchain file, the CLI's manifest and build script,
/// and the script that builds every kernel.
const RUNTIME_INPUT_FILES: [&str; 8] = [
    "Cargo.toml",
    "Cargo.lock",
    "build.rs",
    ".cargo/config.toml",
    "rust-toolchain.toml",
    "tools/Cargo.toml",
    "tools/build.rs",
    "tools/firmware.sh",
];

/// The parts [`runtime_inputs_digest`] hashes, those present in the tree.
fn runtime_input_parts(pr: &Path) -> SourceParts {
    let mut parts: SourceParts = Vec::new();
    for rel in RUNTIME_INPUT_TREES {
        let dir = pr.join(rel);
        if dir.is_dir() {
            parts.push((dir, Some(rel)));
        }
    }
    for rel in RUNTIME_INPUT_FILES {
        let file = pr.join(rel);
        if file.is_file() {
            parts.push((file, Some(rel)));
        }
    }
    parts
}

/// One token-canonical digest over everything the runtime set is built
/// from ([`RUNTIME_INPUT_TREES`], [`RUNTIME_INPUT_FILES`]).
///
/// One digest for the whole set, not one per runtime: the kernels, the
/// hosted runtime and the CLI share most of these sources (`src/`, the
/// crates, the target registry), `fluxor build` builds the set as a whole,
/// and a publish ships it as a whole, so a per-runtime digest would name no
/// remedy the single one does not.
///
/// Python's bytecode caches are left out: running the image checks writes
/// them beside the scripts mid-build, and they are no source.
pub fn runtime_inputs_digest(pr: &Path) -> Result<String> {
    let files: Vec<(String, Vec<u8>)> = collect_source(&runtime_input_parts(pr))?
        .into_iter()
        .filter(|(path, _)| !path.split('/').any(|part| part == "__pycache__"))
        .collect();
    Ok(input_digest_hex(&files))
}

/// What [`RUNTIMES_STAMP`] records: the inputs digest the runtimes were
/// built at and each runtime built, as `<target>/<name>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimesStamp {
    pub inputs: String,
    pub runtimes: std::collections::BTreeSet<String>,
}

/// A runtime's key in [`RuntimesStamp::runtimes`].
pub fn runtime_key(target: &str, name: &str) -> String {
    format!("{target}/{name}")
}

/// Record a runtime build: `runtimes`, built from sources at `inputs`.
pub fn write_runtimes_stamp(pr: &Path, inputs: &str, runtimes: &[Runtime]) -> Result<PathBuf> {
    let path = pr.join(RUNTIMES_STAMP);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(Error::Io)?;
    }
    let mut text = String::from(
        "# Written by `fluxor build` once it built every runtime `fluxor publish` ships:\n\
         # the digest of the sources they were built from, and each runtime built.\n\
         # `fluxor publish` refuses a runtime missing here or built at another digest.\n",
    );
    text.push_str(&format!("inputs = \"{inputs}\"\n"));
    text.push_str("runtimes = [\n");
    let keys: std::collections::BTreeSet<String> = runtimes
        .iter()
        .map(|(target, name, _)| runtime_key(target, name))
        .collect();
    for key in keys {
        text.push_str(&format!("    \"{key}\",\n"));
    }
    text.push_str("]\n");
    std::fs::write(&path, text).map_err(Error::Io)?;
    Ok(path)
}

/// The recorded runtime build, or `None` when there is none or it does not
/// read as one: either way nothing vouches for the runtimes on disk.
pub fn read_runtimes_stamp(pr: &Path) -> Option<RuntimesStamp> {
    #[derive(serde::Deserialize)]
    struct Raw {
        inputs: String,
        runtimes: Vec<String>,
    }
    let text = std::fs::read_to_string(pr.join(RUNTIMES_STAMP)).ok()?;
    let raw: Raw = toml::from_str(&text).ok()?;
    Some(RuntimesStamp {
        inputs: raw.inputs,
        runtimes: raw.runtimes.into_iter().collect(),
    })
}

/// Why the `expected` runtimes cannot publish, one line each: a runtime
/// not on disk (`built` says which are), no recorded build, a build from
/// other sources than the tree's `inputs`, or a runtime the recorded build
/// did not make. Empty when every runtime is the tree's.
fn runtime_refusals(
    expected: &[Runtime],
    built: impl Fn(&Runtime) -> bool,
    stamp: Option<&RuntimesStamp>,
    inputs: &str,
) -> Vec<String> {
    let mut out: Vec<String> = expected
        .iter()
        .filter(|r| !built(r))
        .map(|(target, name, _)| format!("{}: not built", runtime_key(target, name)))
        .collect();
    let short = |d: &str| d.chars().take(12).collect::<String>();
    match stamp {
        None => out.push(format!(
            "no runtime build is recorded ({RUNTIMES_STAMP} is absent or unreadable)"
        )),
        Some(stamp) if stamp.inputs != inputs => out.push(format!(
            "the runtimes were built from other sources than the tree's (built at {}, \
             the tree is at {})",
            short(&stamp.inputs),
            short(inputs)
        )),
        Some(stamp) => out.extend(
            expected
                .iter()
                .map(|(target, name, _)| runtime_key(target, name))
                .filter(|key| !stamp.runtimes.contains(key))
                .map(|key| format!("{key}: not made by the recorded runtime build")),
        ),
    }
    out
}

#[cfg(test)]
mod tests {

    /// A runtime tag for a board the registry no longer declares, or for a
    /// runtime name the project no longer lists, retires with the publish;
    /// a declared board's images, a release binary for another host triple
    /// and another project's runtimes stay.
    /// An output `packaging/data/` no longer declares retires, both its
    /// tags; a declared one, and another project's, stay.
    #[test]
    fn outputs_the_tree_no_longer_declares_retire() {
        use super::outputs_to_retire;
        use crate::oci_store::{
            Annotations, Descriptor, ImageIndex, ANN_PROJECT, ANN_REF_NAME, MT_OCI_INDEX,
            MT_OCI_MANIFEST,
        };
        let tag = |project: &str, r: &str| {
            let mut a = Annotations::new();
            a.insert(ANN_PROJECT.into(), project.into());
            a.insert(ANN_REF_NAME.into(), r.into());
            Descriptor {
                media_type: MT_OCI_MANIFEST.into(),
                digest: "sha256:00".into(),
                size: 0,
                annotations: a,
            }
        };
        let index = ImageIndex {
            schema_version: 2,
            media_type: MT_OCI_INDEX.into(),
            manifests: vec![
                tag("fonts", "fonts/data/latin:0.1.0"),
                tag("fonts", "fonts/data/latin:latest"),
                tag("fonts", "fonts/data/greek:0.1.0"),
                tag("fonts", "fonts/data/greek:latest"),
                tag("fonts", "stack/fonts:0.1.0"),
                tag("other", "other/data/greek:0.1.0"),
            ],
        };
        let got: Vec<String> = outputs_to_retire(&index, "fonts", &["latin".to_string()])
            .into_iter()
            .map(|(r, _)| r)
            .collect();
        assert_eq!(got, ["fonts/data/greek:0.1.0", "fonts/data/greek:latest"]);
    }

    #[test]
    fn runtimes_the_tree_no_longer_produces_retire() {
        use super::runtimes_to_retire;
        use crate::oci_store::{
            Annotations, Descriptor, ImageIndex, RuntimePlacement, ANN_PROJECT, ANN_REF_NAME,
            MT_OCI_INDEX, MT_OCI_MANIFEST,
        };
        let tag = |project: &str, r: &str| {
            let mut a = Annotations::new();
            a.insert(ANN_PROJECT.into(), project.into());
            a.insert(ANN_REF_NAME.into(), r.into());
            Descriptor {
                media_type: MT_OCI_MANIFEST.into(),
                digest: "sha256:00".into(),
                size: 0,
                annotations: a,
            }
        };
        let index = ImageIndex {
            schema_version: 2,
            media_type: MT_OCI_INDEX.into(),
            manifests: vec![
                tag("fluxor", "fluxor/run/firmware.bin-pi5:0.0.1"),
                tag("fluxor", "fluxor/run/firmware.elf-pi5:latest"),
                tag("fluxor", "fluxor/run/firmware.bin-qemu-virt:0.0.1"),
                tag("fluxor", "fluxor/run/firmware.elf-qemu-virt:latest"),
                tag(
                    "fluxor",
                    "fluxor/run/fluxor-node-aarch64-unknown-none:0.0.1",
                ),
                tag("fluxor", "fluxor/run/fluxor-node-x86_64-unknown-none:0.0.1"),
                tag("fluxor", "fluxor/run/fluxor-aarch64-unknown-none:0.0.1"),
                tag(
                    "fluxor",
                    "fluxor/run/fluxor-provider-midi-aarch64-unknown-none:0.0.1",
                ),
                tag("fluxor", "aarch64/tls:0.0.1"),
                tag("acorn", "fluxor/run/acorn-agent-aarch64-unknown-none:0.0.1"),
            ],
        };
        let expected = vec![
            (
                "aarch64-unknown-none".to_string(),
                "fluxor-node".to_string(),
                RuntimePlacement::Release,
            ),
            (
                "aarch64-unknown-none".to_string(),
                "fluxor".to_string(),
                RuntimePlacement::Release,
            ),
            (
                "pi5".to_string(),
                "firmware.elf".to_string(),
                RuntimePlacement::Board,
            ),
            (
                "pi5".to_string(),
                "firmware.bin".to_string(),
                RuntimePlacement::Board,
            ),
        ];
        let runtimes = vec!["fluxor-node".to_string()];
        let got: Vec<String> = runtimes_to_retire(&index, "fluxor", &runtimes, &expected)
            .into_iter()
            .map(|(r, _)| r)
            .collect();
        assert_eq!(
            got,
            vec![
                "fluxor/run/firmware.bin-qemu-virt:0.0.1".to_string(),
                "fluxor/run/firmware.elf-qemu-virt:latest".to_string(),
                "fluxor/run/fluxor-provider-midi-aarch64-unknown-none:0.0.1".to_string(),
            ]
        );
        assert!(
            runtimes_to_retire(&index, "fluxor", &runtimes, &[]).is_empty(),
            "an empty expected set retires nothing"
        );
    }
    use super::publish_project_to_store;
    use std::collections::BTreeMap;

    /// GAP: transitive `#[path]`/`include!` staleness. A module whose
    /// sources reach a file OUTSIDE the module directory must fold
    /// that file into its input digest — an edit there is a real input
    /// change, and the publish/ci staleness machinery keys on this
    /// digest.
    #[test]
    fn transitively_included_file_outside_module_dir_moves_the_digest() {
        let scratch = tempfile::tempdir().unwrap();
        let pr = scratch.path().join("proj");
        let mod_dir = pr.join("modules/app/demo");
        std::fs::create_dir_all(&mod_dir).unwrap();
        std::fs::create_dir_all(pr.join("shared")).unwrap();
        std::fs::write(
            pr.join("fluxor.toml"),
            "[project]\nname = \"testproj\"\nversion = \"0.0.1\"\n",
        )
        .unwrap();
        std::fs::write(mod_dir.join("manifest.toml"), "version = \"0.1.0\"\n").unwrap();
        std::fs::write(
            mod_dir.join("mod.rs"),
            "#[path = \"../../../shared/core.rs\"]\nmod core;\n",
        )
        .unwrap();
        std::fs::write(pr.join("shared/core.rs"), "pub fn v() -> u32 { 1 }\n").unwrap();

        // No workspace file: roots = the project only.
        let _env = crate::oci_store::test_env_lock();
        std::env::set_var("FLUXOR_WORKSPACE", scratch.path().join("no-workspace.toml"));
        let before = super::project_input_digests(&pr).unwrap();
        std::fs::write(pr.join("shared/core.rs"), "pub fn v() -> u32 { 2 }\n").unwrap();
        let after = super::project_input_digests(&pr).unwrap();
        std::env::remove_var("FLUXOR_WORKSPACE");

        let d0 = before.get("demo").expect("module digest present");
        let d1 = after.get("demo").expect("module digest present");
        assert_ne!(
            d0, d1,
            "an edit to a #[path]-mounted file outside the module dir must move the digest"
        );
    }

    /// A withheld module is left out of the publish, its earlier tags are
    /// retired, and its inputs drop out of the staleness map — while every
    /// other module in the project still publishes.
    #[test]
    fn withheld_module_is_not_published_and_its_old_tags_retire() {
        let scratch = tempfile::tempdir().unwrap();
        let pr = scratch.path().join("proj");
        for name in ["kept", "held"] {
            let dir = pr.join("modules/app").join(name);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("manifest.toml"), "version = \"0.1.0\"\n").unwrap();
            std::fs::write(dir.join("mod.rs"), "pub fn v() {}\n").unwrap();
        }
        std::fs::write(
            pr.join("fluxor.toml"),
            "[project]\nname = \"heldproj\"\nversion = \"0.0.1\"\n\n[ci]\ntargets = [\"bcm2712\"]\n",
        )
        .unwrap();
        let silicon = pr.join("targets/silicon");
        std::fs::create_dir_all(&silicon).unwrap();
        std::fs::copy(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../targets/silicon/bcm2712.toml"),
            silicon.join("bcm2712.toml"),
        )
        .unwrap();
        let shelf = pr.join("target/fluxor/aarch64/modules");
        std::fs::create_dir_all(&shelf).unwrap();
        std::fs::write(shelf.join("kept.fmod"), b"kept-bytes").unwrap();
        std::fs::write(shelf.join("held.fmod"), b"held-bytes").unwrap();

        let store_dir = scratch.path().join("store");
        let _env = crate::oci_store::test_env_lock();
        std::env::set_var("FLUXOR_STORE", &store_dir);
        std::env::set_var("FLUXOR_WORKSPACE", scratch.path().join("no-workspace.toml"));

        let first = publish_project_to_store(&pr, &[], false).unwrap();
        assert!(first.iter().any(|t| t == "aarch64/held:0.0.1"), "{first:?}");

        std::fs::write(
            pr.join("modules/app/held/manifest.toml"),
            "version = \"0.1.0\"\n\n[publish]\nwithheld = \"licence provenance open\"\n",
        )
        .unwrap();
        // A dry run moves no tag, the retirement included.
        super::publish_project_with_mode(
            &pr,
            &[],
            false,
            super::PublishMode {
                dry_run: true,
                strict_pins: false,
            },
        )
        .unwrap();
        let held_after_dry_run = crate::oci_store::OciStore::open(&store_dir)
            .unwrap()
            .resolve("aarch64/held:0.0.1")
            .is_ok();
        let second = publish_project_to_store(&pr, &[], false).unwrap();
        let digests = super::project_input_digests(&pr).unwrap();
        let store = crate::oci_store::OciStore::open(&store_dir).unwrap();
        let held_resolves = store.resolve("aarch64/held:0.0.1").is_ok();
        std::env::remove_var("FLUXOR_STORE");
        std::env::remove_var("FLUXOR_WORKSPACE");

        assert!(
            second.iter().any(|t| t == "aarch64/kept:0.0.1"),
            "{second:?}"
        );
        assert!(!second.iter().any(|t| t.contains("/held:")), "{second:?}");
        assert!(held_after_dry_run, "a dry run retired a tag");
        assert!(
            !held_resolves,
            "a withheld module's earlier tag must be retired"
        );
        assert!(digests.contains_key("kept"));
        assert!(!digests.contains_key("held"));
    }

    /// A module tag on a shelf this publish prepares nothing for is retired:
    /// one for an ABI the module is no longer built for, and one on a shelf
    /// the project no longer declares. Left in place, either would sit in the
    /// project index beside the current artefacts and read as the module's
    /// state.
    #[test]
    fn tags_on_shelves_the_publish_no_longer_fills_retire() {
        let scratch = tempfile::tempdir().unwrap();
        let pr = scratch.path().join("proj");
        let dir = pr.join("modules/app/kept");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("mod.rs"), "pub fn v() {}\n").unwrap();
        let silicon = pr.join("targets/silicon");
        std::fs::create_dir_all(&silicon).unwrap();
        for chip in ["bcm2712", "rp2350"] {
            std::fs::copy(
                std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join(format!("../targets/silicon/{chip}.toml")),
                silicon.join(format!("{chip}.toml")),
            )
            .unwrap();
        }
        for abi in ["aarch64", "thumbv8m"] {
            let shelf = pr.join("target/fluxor").join(abi).join("modules");
            std::fs::create_dir_all(&shelf).unwrap();
            std::fs::write(shelf.join("kept.fmod"), format!("{abi}-bytes")).unwrap();
        }
        let declare = |targets: &str| {
            std::fs::write(
                pr.join("fluxor.toml"),
                format!(
                    "[project]\nname = \"shelfproj\"\nversion = \"0.0.1\"\n\n[ci]\ntargets = [{targets}]\n"
                ),
            )
            .unwrap();
        };
        let name_runtimes = |runtimes: &str| {
            std::fs::write(
                dir.join("manifest.toml"),
                format!("version = \"0.1.0\"\nhardware_targets = [{runtimes}]\n"),
            )
            .unwrap();
        };

        let store_dir = scratch.path().join("store");
        let _env = crate::oci_store::test_env_lock();
        let _scope = crate::oci_store::EnvScope::set(&[
            ("FLUXOR_STORE", &store_dir),
            (
                "FLUXOR_WORKSPACE",
                &scratch.path().join("no-workspace.toml"),
            ),
        ]);
        let store = crate::oci_store::OciStore::open(&store_dir).unwrap();
        let on_shelf = |abi: &str| store.resolve(&format!("{abi}/kept:0.0.1")).is_ok();

        declare("\"bcm2712\", \"rp2350\"");
        name_runtimes("\"bcm2712\", \"rp2350\"");
        publish_project_to_store(&pr, &[], false).unwrap();
        assert!(on_shelf("aarch64") && on_shelf("thumbv8m"));

        // The module stops naming rp2350. Its thumbv8m artefact is still on
        // disk, which is not the same as being its current output.
        name_runtimes("\"bcm2712\"");
        publish_project_to_store(&pr, &[], false).unwrap();
        assert!(on_shelf("aarch64"), "the aarch64 tag stays");
        assert!(
            !on_shelf("thumbv8m"),
            "a tag for an ABI the module is no longer built for retires"
        );

        name_runtimes("\"bcm2712\", \"rp2350\"");
        publish_project_to_store(&pr, &[], false).unwrap();
        assert!(on_shelf("thumbv8m"));

        // A variant built for fewer targets than its module: what an earlier
        // build left of it on another shelf is neither published nor missed,
        // and the tag it had there retires.
        for abi in ["aarch64", "thumbv8m"] {
            let shelf = pr.join("target/fluxor").join(abi).join("modules");
            std::fs::write(shelf.join("kept-wide.fmod"), format!("{abi}-wide")).unwrap();
        }
        let wide_for = |targets: &str| {
            std::fs::write(
                dir.join("manifest.toml"),
                format!(
                    "version = \"0.1.0\"\nhardware_targets = [\"bcm2712\", \"rp2350\"]\n\n\
                     [[variant]]\nname = \"plain\"\nfeatures = []\ndefault = true\n\n\
                     [[variant]]\nname = \"wide\"\nfeatures = [\"wide\"]\n{targets}"
                ),
            )
            .unwrap();
        };
        let wide_on = |abi: &str| store.resolve(&format!("{abi}/kept-wide:0.0.1")).is_ok();
        wide_for("");
        publish_project_to_store(&pr, &[], false).unwrap();
        assert!(wide_on("aarch64") && wide_on("thumbv8m"));
        wide_for("hardware_targets = [\"bcm2712\"]\n");
        publish_project_to_store(&pr, &[], false).unwrap();
        assert!(wide_on("aarch64") && !wide_on("thumbv8m"));
        assert!(on_shelf("thumbv8m"), "the default variant's stays");
        std::fs::remove_file(pr.join("target/fluxor/thumbv8m/modules/kept-wide.fmod")).unwrap();
        publish_project_to_store(&pr, &[], false).expect("nothing is missing there");

        // The project stops declaring rp2350 altogether.
        declare("\"bcm2712\"");
        publish_project_to_store(&pr, &[], false).unwrap();
        assert!(on_shelf("aarch64"));
        assert!(
            !on_shelf("thumbv8m"),
            "a tag on a shelf the project no longer declares retires"
        );
    }

    /// Every file under `root`, by relative path, with its bytes.
    fn tree_bytes(root: &std::path::Path) -> BTreeMap<String, Vec<u8>> {
        fn walk(
            root: &std::path::Path,
            dir: &std::path::Path,
            out: &mut BTreeMap<String, Vec<u8>>,
        ) {
            for e in std::fs::read_dir(dir).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    walk(root, &p, out);
                } else {
                    let rel = p.strip_prefix(root).unwrap().to_string_lossy().into_owned();
                    out.insert(rel, std::fs::read(&p).unwrap());
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(root, root, &mut out);
        out
    }

    /// A publish that `--strict-pins` refuses, or a dry run, leaves the
    /// store byte for byte as it was — the retirement of a withheld module
    /// another checkout pins included, and no blob of the refused publish
    /// staged — and the refusal is what that retirement triggers.
    #[test]
    fn a_refused_or_dry_run_publish_leaves_the_store_untouched() {
        let scratch = tempfile::tempdir().unwrap();
        let pr = scratch.path().join("proj");
        for name in ["kept", "held"] {
            let dir = pr.join("modules/app").join(name);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("manifest.toml"), "version = \"0.1.0\"\n").unwrap();
            std::fs::write(dir.join("mod.rs"), "pub fn v() {}\n").unwrap();
        }
        std::fs::write(
            pr.join("fluxor.toml"),
            "[project]\nname = \"heldproj\"\nversion = \"0.0.1\"\n\n[ci]\ntargets = [\"bcm2712\"]\n",
        )
        .unwrap();
        let silicon = pr.join("targets/silicon");
        std::fs::create_dir_all(&silicon).unwrap();
        std::fs::copy(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../targets/silicon/bcm2712.toml"),
            silicon.join("bcm2712.toml"),
        )
        .unwrap();
        let shelf = pr.join("target/fluxor/aarch64/modules");
        std::fs::create_dir_all(&shelf).unwrap();
        std::fs::write(shelf.join("kept.fmod"), b"kept-bytes").unwrap();
        std::fs::write(shelf.join("held.fmod"), b"held-bytes").unwrap();

        let store_dir = scratch.path().join("store");
        let no_workspace = scratch.path().join("no-workspace.toml");
        let _env = crate::oci_store::test_env_lock();
        let _scope = crate::oci_store::EnvScope::set(&[
            ("FLUXOR_STORE", &store_dir),
            ("FLUXOR_WORKSPACE", &no_workspace),
        ]);
        publish_project_to_store(&pr, &[], false).unwrap();
        let store = crate::oci_store::OciStore::open(&store_dir).unwrap();
        let held = store.resolve("aarch64/held:0.0.1").unwrap().digest;

        // Another checkout pins the module about to be withheld.
        let outsider = scratch.path().join("outsider");
        std::fs::create_dir_all(&outsider).unwrap();
        std::fs::write(
            outsider.join("fluxor.lock"),
            format!(
                "[[artifact]]\nkind = \"module\"\nname = \"held\"\nproject = \"heldproj\"\n\
                 target = \"aarch64\"\ndigest = \"{held}\"\nreference = \"aarch64/held:0.0.1\"\n"
            ),
        )
        .unwrap();
        crate::store_pins::adopt(store.root(), &outsider).unwrap();

        std::fs::write(
            pr.join("modules/app/held/manifest.toml"),
            "version = \"0.1.0\"\n\n[publish]\nwithheld = \"licence provenance open\"\n",
        )
        .unwrap();
        // New bytes too, so a publish that staged before refusing would
        // leave a blob behind.
        std::fs::write(shelf.join("kept.fmod"), b"kept-bytes-v2").unwrap();
        let before = tree_bytes(&store_dir);

        let strict = super::PublishMode {
            dry_run: false,
            strict_pins: true,
        };
        let err = super::publish_project_with_mode(&pr, &[], false, strict)
            .unwrap_err()
            .to_string();
        assert!(err.contains("--strict-pins"), "{err}");
        assert!(
            tree_bytes(&store_dir) == before,
            "a refused publish changed the store"
        );

        let dry = super::PublishMode {
            dry_run: true,
            strict_pins: false,
        };
        super::publish_project_with_mode(&pr, &[], false, dry).unwrap();
        assert!(
            tree_bytes(&store_dir) == before,
            "a dry run changed the store"
        );

        // The same publish without the gate retires the tag in its one swap.
        publish_project_to_store(&pr, &[], false).unwrap();
        assert!(store.resolve("aarch64/held:0.0.1").is_err());
        assert!(
            store.has_blob(&held),
            "the outsider's pin still holds the bytes"
        );
    }

    /// A declared module with no artefact on a declared shelf refuses the whole
    /// publish, naming it — the alternative is a store that mixes epochs.
    #[test]
    fn a_missing_declared_artefact_refuses_the_publish() {
        let scratch = tempfile::tempdir().unwrap();
        let pr = scratch.path().join("proj");
        for name in ["built", "unbuilt"] {
            let dir = pr.join("modules/app").join(name);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(
                dir.join("manifest.toml"),
                "version = \"0.1.0\"\nhardware_targets = [\"bcm2712\"]\n",
            )
            .unwrap();
            std::fs::write(dir.join("mod.rs"), "pub fn v() {}\n").unwrap();
        }
        std::fs::write(
            pr.join("fluxor.toml"),
            "[project]\nname = \"gapproj\"\nversion = \"0.0.1\"\n\n[ci]\ntargets = [\"bcm2712\"]\n",
        )
        .unwrap();
        let silicon = pr.join("targets/silicon");
        std::fs::create_dir_all(&silicon).unwrap();
        std::fs::copy(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../targets/silicon/bcm2712.toml"),
            silicon.join("bcm2712.toml"),
        )
        .unwrap();
        let shelf = pr.join("target/fluxor/aarch64/modules");
        std::fs::create_dir_all(&shelf).unwrap();
        std::fs::write(shelf.join("built.fmod"), b"built-bytes").unwrap();

        let store_dir = scratch.path().join("store");
        let _env = crate::oci_store::test_env_lock();
        std::env::set_var("FLUXOR_STORE", &store_dir);
        std::env::set_var("FLUXOR_WORKSPACE", scratch.path().join("no-workspace.toml"));
        let err = publish_project_to_store(&pr, &[], false)
            .unwrap_err()
            .to_string();
        let store_exists = store_dir.join("index.json").exists()
            && crate::oci_store::OciStore::open(&store_dir)
                .and_then(|s| s.resolve("aarch64/built:0.0.1"))
                .is_ok();
        std::env::remove_var("FLUXOR_STORE");
        std::env::remove_var("FLUXOR_WORKSPACE");

        assert!(err.contains("aarch64/unbuilt"), "{err}");
        assert!(
            !store_exists,
            "nothing may be published when one artefact is missing"
        );
    }

    /// `[publish]` without a reason is refused: nobody could lift it.
    #[test]
    fn withheld_requires_a_reason() {
        let err = crate::manifest::Manifest::from_toml_str_for_target(
            "version = \"0.1.0\"\n\n[publish]\nwithheld = \"  \"\n",
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("withheld"), "{err}");
    }

    /// GAP: a zero-artifact project still publishes its (empty)
    /// project index, so `<name>/meta:latest` resolves and the ci
    /// live-staleness phase can answer "vacuously fresh" instead of
    /// hard-failing on a missing index.
    #[test]
    fn zero_artifact_project_publishes_empty_index() {
        let scratch = tempfile::tempdir().unwrap();
        let pr = scratch.path().join("proj");
        std::fs::create_dir_all(&pr).unwrap();
        std::fs::write(
            pr.join("fluxor.toml"),
            "[project]\nname = \"emptyproj\"\nversion = \"0.0.1\"\n",
        )
        .unwrap();

        let store_dir = scratch.path().join("store");
        let _env = crate::oci_store::test_env_lock();
        std::env::set_var("FLUXOR_STORE", &store_dir);
        let tags = publish_project_to_store(&pr, &[], false).unwrap();
        let store = crate::oci_store::OciStore::open(&store_dir).unwrap();
        let desc = store.resolve("emptyproj/meta:latest").unwrap();
        let bytes = store.read_blob(&desc.digest).unwrap();
        std::env::remove_var("FLUXOR_STORE");

        assert!(
            tags.iter().any(|t| t == "emptyproj/meta:latest"),
            "project index missing: {tags:?}"
        );
        let idx: crate::oci_store::ImageIndex = serde_json::from_slice(&bytes).unwrap();
        assert!(idx.manifests.is_empty(), "index children should be empty");
    }

    /// End-to-end over a scratch project + scratch store: a sibling
    /// with a `modules/common` tree publishes one source artifact,
    /// tagged `:ver` + `:latest`, plus its project index — all in one
    /// commit. Exercises canonical_tar → prepare_source →
    /// commit_publish → sweep wiring hermetically.
    #[test]
    fn sibling_common_tree_publishes_source_and_index() {
        let scratch = tempfile::tempdir().unwrap();
        let pr = scratch.path().join("proj");
        std::fs::create_dir_all(pr.join("modules/common")).unwrap();
        std::fs::write(
            pr.join("fluxor.toml"),
            "[project]\nname = \"testproj\"\nversion = \"0.0.1\"\n",
        )
        .unwrap();
        std::fs::write(
            pr.join("modules/common/core.rs"),
            "pub fn forty_two() -> u32 { 42 }\n",
        )
        .unwrap();

        let store_dir = scratch.path().join("store");
        // Env var routes store_root(); env is process-global, so hold
        // the shared env lock while it is set.
        let _env = crate::oci_store::test_env_lock();
        std::env::set_var("FLUXOR_STORE", &store_dir);
        let tags = publish_project_to_store(&pr, &["source"], false).unwrap();
        std::env::remove_var("FLUXOR_STORE");

        assert!(
            tags.iter()
                .any(|t| t == "testproj/src/testproj-common:0.0.1"),
            "canonical tag missing: {tags:?}"
        );
        assert!(
            tags.iter()
                .any(|t| t == "testproj/src/testproj-common:latest"),
            ":latest tag missing: {tags:?}"
        );
        assert!(
            tags.iter().any(|t| t == "testproj/meta:latest"),
            "project index missing: {tags:?}"
        );

        // The store on disk is a valid OCI layout with the tar blob.
        let store = crate::oci_store::OciStore::open(&store_dir).unwrap();
        let desc = store
            .resolve("testproj/src/testproj-common:latest")
            .unwrap();
        let manifest = store.read_manifest(&desc).unwrap();
        assert_eq!(
            manifest
                .annotations
                .get(crate::oci_store::ANN_KIND)
                .map(String::as_str),
            Some("source")
        );
        assert!(manifest
            .annotations
            .contains_key(crate::oci_store::ANN_ABI_SURFACE));
        assert!(manifest
            .annotations
            .contains_key(crate::oci_store::ANN_INPUT_DIGEST));
        let tar = store.read_blob(&manifest.layers[0].digest).unwrap();
        assert_eq!(&tar[257..262], b"ustar");
    }

    /// A publish moves the project's set to one epoch or refuses: an
    /// artefact it would leave at another epoch (here a source tree the
    /// publish does not carry) names itself, and nothing is written. A dry
    /// run reports the refusal and succeeds.
    #[test]
    fn a_publish_that_would_leave_an_artefact_at_another_epoch_is_refused() {
        use crate::oci_store::{ArtifactMeta, OciStore};
        let scratch = tempfile::tempdir().unwrap();
        let pr = scratch.path().join("proj");
        std::fs::create_dir_all(pr.join("modules/common")).unwrap();
        std::fs::write(
            pr.join("fluxor.toml"),
            "[project]\nname = \"testproj\"\nversion = \"0.0.1\"\n",
        )
        .unwrap();
        std::fs::write(pr.join("modules/common/core.rs"), "pub fn v() {}\n").unwrap();

        let store_dir = scratch.path().join("store");
        let _env = crate::oci_store::test_env_lock();
        std::env::set_var("FLUXOR_STORE", &store_dir);
        std::env::set_var("FLUXOR_WORKSPACE", scratch.path().join("no-workspace.toml"));

        // An artefact of this project published at another epoch.
        let stale_epoch = "00".repeat(32);
        let store = OciStore::open(store_dir.clone()).unwrap();
        let meta = ArtifactMeta {
            project: "testproj",
            provenance: "local-build",
            source_rev: None,
            abi_surface_hex: &stale_epoch,
            input_digest_hex: None,
            ci_digest_hex: None,
        };
        let stale = store
            .prepare_source(
                "testproj-extra",
                "0.0.1",
                &[("extra.rs".to_string(), b"pub fn e() {}\n".to_vec())],
                &meta,
            )
            .unwrap();
        let txn = store.begin_publish().unwrap();
        let plan = store
            .plan_publish(
                &store.read_index().unwrap(),
                "testproj",
                "0.0.1",
                std::slice::from_ref(&stale),
                None,
                &[],
            )
            .unwrap();
        store.commit_plan(&txn, plan, vec![stale], None).unwrap();
        drop(txn);
        let before = tree_bytes(&store_dir);

        let refused = publish_project_to_store(&pr, &["source"], false);
        let dry = super::publish_project_with_mode(
            &pr,
            &["source"],
            false,
            super::PublishMode {
                dry_run: true,
                ..Default::default()
            },
        );
        let after = tree_bytes(&store_dir);
        std::env::remove_var("FLUXOR_STORE");
        std::env::remove_var("FLUXOR_WORKSPACE");

        let err = refused.unwrap_err().to_string();
        assert!(
            err.contains("testproj/src/testproj-extra:0.0.1 (at 000000000000)"),
            "{err}"
        );
        assert!(
            !err.contains("testproj-common"),
            "the repointed artefact is current: {err}"
        );
        assert!(
            dry.is_ok(),
            "a dry run reports, it does not refuse: {dry:?}"
        );
        assert!(before == after, "a refused publish writes nothing");
    }

    /// A tag left behind names `make` as what brings it current; another
    /// project's tags, moving tags and tags at the publish's epoch are not
    /// left behind; an artefact's `:latest` and `:<version>` make one line.
    #[test]
    fn a_tag_left_behind_names_the_lifecycle_build() {
        use super::tags_left_behind;
        use crate::oci_store::{Descriptor, ANN_PROJECT, ANN_REF_NAME};
        let tag = |project: &str, r: &str| {
            let mut a = BTreeMap::new();
            a.insert(ANN_PROJECT.into(), project.into());
            a.insert(ANN_REF_NAME.into(), r.into());
            Descriptor {
                media_type: crate::oci_store::MT_OCI_MANIFEST.into(),
                digest: format!("sha256:{r}"),
                size: 0,
                annotations: a,
            }
        };
        let descs = vec![
            tag("fluxor", "fluxor/run/firmware.bin-pi5:latest"),
            tag("fluxor", "fluxor/run/firmware.bin-pi5:0.0.1"),
            tag("fluxor", "fluxor/run/firmware.elf-pico2w:0.0.1"),
            tag("fluxor", "aarch64/tls:0.0.1"),
            tag("fluxor", "aarch64/dns:0.0.1"),
            tag("fluxor", "aarch64/dns:0.0.0"),
            tag("fluxor", "fluxor/meta:latest"),
            tag("acorn", "aarch64/acorn_store:0.0.1"),
        ];
        let moving: std::collections::BTreeSet<String> =
            ["fluxor/run/firmware.elf-pico2w:0.0.1".to_string()].into();
        let epoch_of = |d: &Descriptor| {
            let r = &d.annotations[ANN_REF_NAME];
            Ok(if r.starts_with("fluxor/meta") {
                None
            } else if r.starts_with("aarch64/tls") {
                Some("bb".repeat(32))
            } else {
                Some("aa".repeat(32))
            })
        };
        let got = tags_left_behind(
            &descs,
            &moving,
            "fluxor",
            "0.0.1",
            &"bb".repeat(32),
            epoch_of,
        )
        .unwrap();
        assert_eq!(
            got,
            vec![
                "aarch64/dns:0.0.1 (at aaaaaaaaaaaa): not built, or a kind this publish leaves \
                 out: `make` (`fluxor build`) builds everything a publish ships"
                    .to_string(),
                "fluxor/run/firmware.bin-pi5:0.0.1 (at aaaaaaaaaaaa): a board kernel: `make` \
                 (`fluxor build`) builds it"
                    .to_string(),
            ]
        );
    }

    /// Fluxor publishes the three module crates as their own trees,
    /// unprefixed, `fluxor-contracts` = its `Cargo.toml` and `src/**`, and
    /// `fluxor-catalog` = its `stacks/`, `targets/` and host-provider
    /// manifests (`modules/platform/`) in one tree.
    #[test]
    fn fluxor_publishes_the_module_crates_contracts_and_catalog() {
        let scratch = tempfile::tempdir().unwrap();
        let pr = scratch.path().join("fluxor");
        for c in ["fluxor-abi", "fluxor-sdk", "fluxor-rt"] {
            std::fs::create_dir_all(pr.join("crates").join(c).join("src")).unwrap();
            std::fs::write(pr.join("crates").join(c).join("src/lib.rs"), "#![no_std]\n").unwrap();
        }
        std::fs::create_dir_all(pr.join("crates/fluxor-contracts/src")).unwrap();
        std::fs::write(
            pr.join("fluxor.toml"),
            "[project]\nname = \"fluxor\"\nversion = \"0.0.1\"\n",
        )
        .unwrap();
        std::fs::write(
            pr.join("crates/fluxor-contracts/src/lib.rs"),
            "pub mod contracts {}\n",
        )
        .unwrap();
        std::fs::write(
            pr.join("crates/fluxor-contracts/Cargo.toml"),
            "[package]\nname = \"fluxor-contracts\"\n",
        )
        .unwrap();
        // The crate's own tests stay in the checkout.
        std::fs::create_dir_all(pr.join("crates/fluxor-contracts/tests")).unwrap();
        std::fs::write(
            pr.join("crates/fluxor-contracts/tests/t.rs"),
            "#[test]\nfn t() {}\n",
        )
        .unwrap();
        std::fs::create_dir_all(pr.join("stacks")).unwrap();
        std::fs::write(pr.join("stacks/audio.toml"), "name = \"audio\"\n").unwrap();
        std::fs::create_dir_all(pr.join("targets/boards")).unwrap();
        std::fs::write(pr.join("targets/boards/b.toml"), "[board]\n").unwrap();
        let native = pr.join(crate::test_host::sub("modules/platform/$HOST/$NET"));
        std::fs::create_dir_all(&native).unwrap();
        std::fs::write(native.join("manifest.toml"), "version = \"0.1.0\"\n").unwrap();

        let store_dir = scratch.path().join("store");
        let _env = crate::oci_store::test_env_lock();
        std::env::set_var("FLUXOR_STORE", &store_dir);
        let tags = publish_project_to_store(&pr, &["source"], false).unwrap();
        std::env::remove_var("FLUXOR_STORE");

        for c in ["fluxor-abi", "fluxor-sdk", "fluxor-rt"] {
            assert!(
                tags.iter().any(|t| *t == format!("fluxor/src/{c}:latest")),
                "{c}: {tags:?}"
            );
        }
        assert!(
            tags.iter()
                .any(|t| t == "fluxor/src/fluxor-contracts:latest"),
            "{tags:?}"
        );

        let store = crate::oci_store::OciStore::open(&store_dir).unwrap();
        let first_entry_name = |reference: &str| {
            let desc = store.resolve(reference).unwrap();
            let manifest = store.read_manifest(&desc).unwrap();
            let tar = store.read_blob(&manifest.layers[0].digest).unwrap();
            std::str::from_utf8(&tar[0..100])
                .unwrap()
                .trim_end_matches('\0')
                .to_string()
        };
        assert_eq!(
            first_entry_name("fluxor/src/fluxor-abi:latest"),
            "src/lib.rs"
        );
        assert_eq!(
            first_entry_name("fluxor/src/fluxor-contracts:latest"),
            "Cargo.toml"
        );
        let contracts =
            super::collect_source(&super::source_candidates(&pr, "fluxor")[3].1).unwrap();
        assert_eq!(
            contracts
                .iter()
                .map(|(n, _)| n.as_str())
                .collect::<Vec<_>>(),
            ["Cargo.toml", "src/lib.rs"]
        );
        assert!(
            tags.iter().any(|t| t == "fluxor/src/fluxor-catalog:latest"),
            "{tags:?}"
        );
        let catalog = super::collect_source(&super::source_candidates(&pr, "fluxor")[4].1).unwrap();
        assert_eq!(
            catalog.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(),
            [
                crate::test_host::sub("modules/platform/$HOST/$NET/manifest.toml").as_str(),
                "stacks/audio.toml",
                "targets/boards/b.toml"
            ]
        );
        assert_eq!(
            first_entry_name("fluxor/src/fluxor-catalog:latest"),
            crate::test_host::sub("modules/platform/$HOST/$NET/manifest.toml")
        );
    }

    /// A stack may inject a module its consumer supplies, but not one of
    /// Fluxor's own whose manifest no consumer receives: a host-provider module's
    /// manifest outside `modules/platform/` is refused, naming the stack and
    /// the module; under `modules/platform/` it ships.
    #[test]
    fn a_stack_injecting_a_fluxor_module_no_consumer_can_wire_is_refused() {
        let scratch = tempfile::tempdir().unwrap();
        let pr = scratch.path();
        std::fs::write(
            pr.join("fluxor.toml"),
            "[project]\nname = \"fluxor\"\nversion = \"0.0.1\"\n",
        )
        .unwrap();
        std::fs::create_dir_all(pr.join("stacks")).unwrap();
        std::fs::write(
            pr.join("stacks/net.toml"),
            crate::test_host::sub(
                "[stack]\nname = \"net\"\n\n[[variant]]\nmatch = { family = \"$HOST\" }\n\
             modules = [{ name = \"net\", type = \"$NET\" }, { name = \"http\" }]\n",
            ),
        )
        .unwrap();
        let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let native = repo.join(crate::test_host::sub(
            "modules/platform/$HOST/$NET/manifest.toml",
        ));
        let place = |layer: &str| {
            let dir = pr.join(layer).join(crate::test_host::host_net());
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::copy(&native, dir.join("manifest.toml")).unwrap();
            dir
        };

        let misplaced = place("modules/foundation");
        let refusals = super::catalog_stack_refusals(pr).unwrap();
        assert_eq!(refusals.len(), 1, "{refusals:?}");
        assert!(
            refusals[0].contains("stacks/net.toml")
                && refusals[0].contains(&crate::test_host::sub("'$NET'"))
                && refusals[0].contains("outside modules/platform/"),
            "{refusals:?}"
        );

        std::fs::remove_dir_all(misplaced).unwrap();
        place(&crate::test_host::sub("modules/platform/$HOST"));
        assert_eq!(
            super::catalog_stack_refusals(pr).unwrap(),
            Vec::<String>::new()
        );
    }

    /// Fluxor's runtime set carries every browser host file beside the wasm
    /// kernel, at the path `fluxor sync` installs the kernel: one triple, one
    /// release directory. A project that declares no wasm kernel carries none.
    #[test]
    fn the_wasm_kernel_publishes_with_its_browser_host_files() {
        use super::{runtimes_to_publish, WASM_HOST_FILES, WASM_KERNEL};
        use crate::oci_store::RuntimePlacement;
        let scratch = tempfile::tempdir().unwrap();
        let pr = scratch.path();
        let set = |runtimes: &str| {
            std::fs::write(
                pr.join("fluxor.toml"),
                format!(
                    "[project]\nname = \"fluxor\"\nversion = \"0.0.1\"\nruntimes = {runtimes}\n"
                ),
            )
            .unwrap();
            let identity = crate::publish::require_project_identity(pr).unwrap();
            runtimes_to_publish(pr, &identity).unwrap()
        };
        let with = set("[\"wasm32-unknown-unknown/fluxor.wasm\"]");
        let kernel = with.iter().find(|(_, n, _)| n == WASM_KERNEL).unwrap();
        let kernel_path = kernel.2.path(pr, &kernel.0, &kernel.1);
        assert_eq!(
            kernel_path,
            pr.join("target/wasm32-unknown-unknown/release/fluxor.wasm")
        );
        for file in WASM_HOST_FILES {
            let (target, name, placement) = with
                .iter()
                .find(|(_, n, _)| n == file)
                .unwrap_or_else(|| panic!("{file} not published: {with:?}"));
            assert_eq!(*placement, RuntimePlacement::Release, "{file}");
            assert_eq!(
                placement.path(pr, target, name),
                kernel_path.with_file_name(file),
                "{file} lands beside the kernel"
            );
        }
        let without = set("[\"fluxor-node\"]");
        assert!(
            without
                .iter()
                .all(|(_, n, _)| !WASM_HOST_FILES.contains(&n.as_str())),
            "{without:?}"
        );
    }

    /// A bare runtime is the host's; `<triple>/<name>` names another
    /// triple's build. Anything that would escape `target/<triple>/release/`
    /// is refused.
    #[test]
    fn runtime_entries_name_a_triple_or_the_host() {
        let host = &crate::test_host::sub("$TRIPLE");
        assert_eq!(
            super::runtime_entry(&crate::test_host::sub("$BIN"), host).unwrap(),
            (host.to_string(), crate::test_host::sub("$BIN"))
        );
        assert_eq!(
            super::runtime_entry("wasm32-unknown-unknown/fluxor.wasm", host).unwrap(),
            (
                "wasm32-unknown-unknown".to_string(),
                "fluxor.wasm".to_string()
            )
        );
        for bad in [
            "",
            "/fluxor.wasm",
            "wasm32/",
            "a/b/c",
            "../x",
            "x/..",
            "a\\b",
        ] {
            assert!(super::runtime_entry(bad, host).is_err(), "{bad:?}");
        }
    }

    /// The runtime stamp reads back what it recorded, and a publish of the
    /// CLI's tree refuses a runtime that is missing, a tree with no recorded
    /// build, a build from other sources and a runtime the build did not
    /// make, each naming it.
    #[test]
    fn a_missing_or_stale_runtime_is_refused() {
        use super::{
            read_runtimes_stamp, runtime_refusals, write_runtimes_stamp, Runtime, RUNTIMES_STAMP,
        };
        use crate::oci_store::RuntimePlacement;
        let scratch = tempfile::tempdir().unwrap();
        let pr = scratch.path();
        let expected: Vec<Runtime> = vec![
            (
                "x86_64-unknown-hostos".into(),
                "fluxor".into(),
                RuntimePlacement::Release,
            ),
            ("pi5".into(), "firmware.bin".into(), RuntimePlacement::Board),
        ];
        let inputs = "ab".repeat(32);
        assert_eq!(read_runtimes_stamp(pr), None);
        write_runtimes_stamp(pr, &inputs, &expected).unwrap();
        let stamp = read_runtimes_stamp(pr).unwrap();
        assert_eq!(stamp.inputs, inputs);
        assert!(stamp.runtimes.contains("pi5/firmware.bin"), "{stamp:?}");

        let all = |_: &Runtime| true;
        assert!(runtime_refusals(&expected, all, Some(&stamp), &inputs).is_empty());

        let no_pi5 = |r: &Runtime| r.0 != "pi5";
        assert_eq!(
            runtime_refusals(&expected, no_pi5, Some(&stamp), &inputs),
            vec!["pi5/firmware.bin: not built".to_string()]
        );

        let got = runtime_refusals(&expected, all, None, &inputs);
        assert!(got[0].contains(RUNTIMES_STAMP), "{got:?}");

        let got = runtime_refusals(&expected, all, Some(&stamp), &"cd".repeat(32));
        assert_eq!(got.len(), 1, "{got:?}");
        assert!(
            got[0].contains("abababababab") && got[0].contains("cdcdcdcdcdcd"),
            "{got:?}"
        );

        let mut more = expected.clone();
        more.push((
            "pico2w".into(),
            "firmware.bin".into(),
            RuntimePlacement::Board,
        ));
        assert_eq!(
            runtime_refusals(&more, all, Some(&stamp), &inputs),
            vec!["pico2w/firmware.bin: not made by the recorded runtime build".to_string()]
        );
    }

    /// The inputs digest moves with a kernel source and the board registry,
    /// and not with a test of the tools or a Python bytecode cache.
    #[test]
    fn the_runtime_inputs_digest_covers_what_the_runtimes_are_built_from() {
        use super::runtime_inputs_digest;
        let scratch = tempfile::tempdir().unwrap();
        let pr = scratch.path();
        for (rel, body) in [
            ("src/lib.rs", "pub fn k() {}\n"),
            ("targets/boards/pi5.toml", "[board]\n"),
            ("tools/firmware.sh", "#!/bin/bash\n"),
            ("tools/tests/t.rs", "#[test]\nfn t() {}\n"),
            ("tools/img/__pycache__/c.pyc", "bytecode"),
        ] {
            std::fs::create_dir_all(pr.join(rel).parent().unwrap()).unwrap();
            std::fs::write(pr.join(rel), body).unwrap();
        }
        let base = runtime_inputs_digest(pr).unwrap();
        std::fs::write(pr.join("tools/tests/t.rs"), "#[test]\nfn u() {}\n").unwrap();
        std::fs::write(pr.join("tools/img/__pycache__/c.pyc"), "other").unwrap();
        assert_eq!(runtime_inputs_digest(pr).unwrap(), base);
        std::fs::write(pr.join("src/lib.rs"), "pub fn k2() {}\n").unwrap();
        let moved = runtime_inputs_digest(pr).unwrap();
        assert_ne!(moved, base);
        std::fs::write(
            pr.join("targets/boards/pi5.toml"),
            "[board]\nsilicon = \"x\"\n",
        )
        .unwrap();
        assert_ne!(runtime_inputs_digest(pr).unwrap(), moved);
    }

    /// In the CLI's tree a publish with an unbuilt runtime is refused,
    /// naming `make`, and writes nothing.
    #[test]
    fn the_cli_tree_refuses_to_publish_an_unbuilt_runtime() {
        let scratch = tempfile::tempdir().unwrap();
        let pr = scratch.path().join("fluxor");
        std::fs::create_dir_all(pr.join("tools")).unwrap();
        std::fs::write(
            pr.join("fluxor.toml"),
            "[project]\nname = \"fluxor\"\nversion = \"0.0.1\"\n",
        )
        .unwrap();
        std::fs::write(
            pr.join("tools/Cargo.toml"),
            "[package]\nname = \"fluxor-tools\"\n",
        )
        .unwrap();
        let store_dir = scratch.path().join("store");
        let _env = crate::oci_store::test_env_lock();
        std::env::set_var("FLUXOR_STORE", &store_dir);
        std::env::set_var("FLUXOR_WORKSPACE", scratch.path().join("no-workspace.toml"));
        let got = publish_project_to_store(&pr, &["runtime"], false);
        std::env::remove_var("FLUXOR_STORE");
        std::env::remove_var("FLUXOR_WORKSPACE");
        let err = got.unwrap_err().to_string();
        assert!(
            err.contains("/fluxor: not built") && err.contains("`make`"),
            "{err}"
        );
        assert!(
            !store_dir.join("index.json").exists() || {
                let store = crate::oci_store::OciStore::open(&store_dir).unwrap();
                store.resolve("fluxor/meta:latest").is_err()
            }
        );
    }
}
