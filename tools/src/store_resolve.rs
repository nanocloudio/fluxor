//! Resolve + lockfile — the uniform `[[artifact]]` lockfile over the
//! OCI store. Lib-only (the store engine layering): the bin reaches
//! it via `fluxor_tools::store_resolve`.
//!
//! One shape for every project: `[[artifact]]` entries
//! `{kind, name, project, target?, digest, reference}`. The lockfile
//! is always the resolver; `resolve_project` walks the dependencies'
//! project indexes (`<dep>/meta:latest`), and `cmd_update` writes the
//! pins (optionally from a snapshot): every dependency's modules, sources
//! and runtimes, and every stack and package the project references by name
//! ([`references`]). Epoch validation (`check_epoch`) enforces the
//! two sync-time rules: set homogeneity for everyone, currency for
//! live workspace members only.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::oci_store::{
    Descriptor, ImageIndex, ImageManifest, OciStore, ANN_ABI_SURFACE, ANN_KIND, ANN_MODULE_NAME,
    ANN_PROJECT, ANN_REF_NAME, ANN_RUNTIME_TRIPLE, ANN_TARGET,
};

const LOCKFILE_NAME: &str = "fluxor.lock";

// ── Lockfile shape ────────────────────────────────────────────────────

/// One pinned artifact — the uniform lockfile entry for every kind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Artifact {
    /// `module` | `source` | `runtime` | `package` | `stack` | `data`.
    pub kind: String,
    /// Artifact name (module name, source-tree name, runtime binary
    /// name, package name, stack name).
    pub name: String,
    /// Publishing project (`io.fluxor.project`).
    pub project: String,
    /// Module ABI for modules, host triple for runtimes; absent
    /// for sources, packages and stacks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Artifact-manifest digest (`sha256:<hex>`) — the identity.
    pub digest: String,
    /// The tag the pin was resolved from — informational.
    pub reference: String,
    /// Content address of what the manifest DELIVERS: a digest over its
    /// layer digests, in order.
    ///
    /// Recorded, never resolved by. The manifest digest stays the
    /// identity, because it is what carries the artifact's target, epoch
    /// and `manifest.toml` metadata, and resolving from a bare layer
    /// would let ports and bytes drift apart. What this field buys is
    /// diagnosis: `fluxor update` can say "77 pins moved, 0 changed"
    /// instead of reporting churn as change, and `fluxor store fsck` can
    /// tell a lost artifact from a renamed one — the difference between
    /// a recoverable pin and a dead one.
    ///
    /// Not the input digest, which is NOT a content address: it hashes a
    /// module's declared sources, not the toolchain or the catalog, and
    /// two artifacts with different bytes can and do share one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
}

/// Content address of a manifest: a digest over its layer digests in
/// manifest order. Independent of the manifest's annotations by construction.
pub fn content_digest(manifest: &ImageManifest) -> String {
    let joined = manifest
        .layers
        .iter()
        .map(|l| l.digest.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    crate::oci_store::sha256_hex_prefixed(joined.as_bytes())
}

/// The whole `fluxor.lock`: one `[[artifact]]` list, nothing else.
/// `deny_unknown_fields` is load-bearing — without it any other
/// top-level section deserializes to an empty pin set, and a lockfile
/// that reads as "zero pins" is indistinguishable from a valid empty
/// one.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreLock {
    #[serde(default, rename = "artifact")]
    pub artifacts: Vec<Artifact>,
    /// The catalog (`stacks/` + `targets/`) these pins were resolved
    /// against.
    ///
    /// The catalog is the one input to a build that nothing pins. It
    /// is read live from the fluxor checkout while the modules it
    /// configures come from the digests above, so the two move
    /// independently: a stack edited in a sibling checkout changes every
    /// downstream build immediately, with no publish and no `update`. A
    /// stack that references parameters a pinned module does not yet
    /// have breaks the consumer's build with a message naming a
    /// parameter its own config never mentioned.
    ///
    /// Recording the catalog here does not freeze it; it makes the drift
    /// observable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog: Option<Catalog>,
}

/// The catalog stamp recorded in `fluxor.lock`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Catalog {
    /// Digest over every `stacks/*.toml` and `targets/**/*.toml` in the
    /// install root, by sorted relative path.
    pub digest: String,
}

/// Digest the catalog at `install_root` — every `stacks/*.toml` and
/// `targets/**/*.toml`, hashed by sorted relative path so the result
/// depends on content and naming and not on directory order.
///
/// Returns `None` when the root holds no catalog to digest.
pub fn catalog_digest(install_root: &Path) -> Option<String> {
    use sha2::{Digest, Sha256};

    fn collect(dir: &Path, base: &Path, out: &mut Vec<(String, Vec<u8>)>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                collect(&path, base, out);
            } else if path.extension().is_some_and(|e| e == "toml") {
                if let (Ok(rel), Ok(bytes)) = (path.strip_prefix(base), fs::read(&path)) {
                    out.push((rel.to_string_lossy().replace('\\', "/"), bytes));
                }
            }
        }
    }

    let mut files = Vec::new();
    collect(&install_root.join("stacks"), install_root, &mut files);
    collect(&install_root.join("targets"), install_root, &mut files);
    if files.is_empty() {
        return None;
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let mut h = Sha256::new();
    for (rel, bytes) in &files {
        h.update(rel.as_bytes());
        h.update([0u8]);
        h.update((bytes.len() as u64).to_le_bytes());
        h.update(bytes);
    }
    let out = h.finalize();
    let mut s = String::from("sha256:");
    for b in out {
        s.push_str(&format!("{b:02x}"));
    }
    Some(s)
}

pub fn lockfile_path(project_root: &Path) -> PathBuf {
    project_root.join(LOCKFILE_NAME)
}

/// Read `fluxor.lock`. A missing file is `Ok(None)` — `fluxor update`
/// creates it. Anything present but unreadable is a hard error naming
/// the verb that rewrites it: `deny_unknown_fields` on [`StoreLock`]
/// turns a file of some other shape into a parse failure rather than a
/// silent zero-pin read.
pub fn read_store_lock(project_root: &Path) -> Result<Option<StoreLock>> {
    let path = lockfile_path(project_root);
    if !path.exists() {
        return Ok(None);
    }
    let text = fs::read_to_string(&path)?;
    let parsed: StoreLock = toml::from_str(&text).map_err(|e| {
        Error::Config(format!(
            "{} does not parse: {} — correct it, or delete it (and with it every pin \
             it holds) and run `fluxor update`",
            path.display(),
            e.to_string().trim_end()
        ))
    })?;
    Ok(Some(parsed))
}

/// Refuse module pins whose `target` is not a module ABI
/// (`crate::runtime_abi::ABIS`): such a pin names no shelf and resolves
/// nothing, and consuming the lock as though it had no pin would build from
/// whatever happens to be on disk. `fluxor update` rewrites every module pin
/// and is the way out.
pub fn check_module_pin_targets(artifacts: &[Artifact]) -> Result<()> {
    let stale: Vec<String> = artifacts
        .iter()
        .filter(|a| a.kind == "module")
        .filter(|a| {
            a.target
                .as_deref()
                .is_some_and(|t| crate::runtime_abi::abi(t).is_none())
        })
        .map(|a| format!("{} ({})", a.name, a.target.as_deref().unwrap_or("")))
        .collect();
    if stale.is_empty() {
        return Ok(());
    }
    Err(Error::Config(format!(
        "fluxor.lock pins {} module(s) for a target that is not a module ABI: {} — \
         run `fluxor update` to re-pin them",
        stale.len(),
        stale.join(", ")
    )))
}

/// Stable lockfile order: sort by (kind, project, name, target) and
/// drop duplicate identities (first wins).
pub fn sort_entries(entries: &mut Vec<Artifact>) {
    entries.sort_by(|a, b| {
        a.kind
            .cmp(&b.kind)
            .then_with(|| a.project.cmp(&b.project))
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.target.cmp(&b.target))
    });
    entries.dedup_by(|a, b| {
        a.kind == b.kind && a.project == b.project && a.name == b.name && a.target == b.target
    });
}

/// Write `fluxor.lock` (sorted, atomic replace). Callers hold the
/// advisory lock (`crate::lockfile::lock_lockfile`) around the whole
/// read-modify-write transaction — this fn never takes it itself, so
/// one guard can span resolve → materialise → write.
///
/// The catalog stamp is the digest of the discovered install root's
/// catalog, or absent when no install root is found.
pub fn write_store_lock(project_root: &Path, entries: &[Artifact]) -> Result<PathBuf> {
    let catalog = crate::project::install_root(project_root)
        .and_then(|r| catalog_digest(&r.path))
        .map(|digest| Catalog { digest });
    write_store_lock_stamped(project_root, entries, catalog)
}

/// Write `fluxor.lock` carrying the given catalog stamp. The rendering
/// depends only on its arguments; install-root discovery (environment,
/// workspace file, executable path) stays in [`write_store_lock`].
fn write_store_lock_stamped(
    project_root: &Path,
    entries: &[Artifact],
    catalog: Option<Catalog>,
) -> Result<PathBuf> {
    let mut sorted = entries.to_vec();
    sort_entries(&mut sorted);
    let lock = StoreLock {
        artifacts: sorted,
        catalog,
    };
    let path = lockfile_path(project_root);
    let mut body = String::new();
    body.push_str("# fluxor.lock — generated, edit via `fluxor update`\n");
    body.push_str("# Pinned store artifacts: one [[artifact]] entry per resolved digest.\n\n");
    let serialised = toml::to_string_pretty(&lock)
        .map_err(|e| Error::Config(format!("serialise lockfile: {e}")))?;
    body.push_str(&serialised);
    let tmp = path.with_extension(format!("lock.tmp.{}", std::process::id()));
    fs::write(&tmp, body)?;
    fs::File::open(&tmp)?.sync_all()?;
    if let Err(e) = fs::rename(&tmp, &path) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    register_pins(project_root, &lock.artifacts);
    Ok(path)
}

/// Tell the store which digests this checkout is now holding.
///
/// Every writer of a lockfile comes through here, so a checkout
/// registers itself when it first writes one — no list to maintain, and
/// no way to be a consumer the collector cannot see. A checkout under
/// the system temporary directory registers nothing: it is made to be
/// deleted, and the ledger lists what a collection must spare, so an
/// entry for it would only ever name a directory that is gone.
/// Registration never fails the caller: it is a liveness improvement,
/// and a store whose ledger cannot be written is not a reason to fail an
/// update.
pub fn register_pins(project_root: &Path, artifacts: &[Artifact]) {
    if is_transient(project_root) {
        return;
    }
    let Ok(store_root) = crate::oci_store::store_root() else {
        return;
    };
    let digests = artifacts.iter().map(|a| a.digest.clone()).collect();
    crate::store_pins::register(&store_root, project_root, &digests);
}

/// Whether `checkout` lives under the system temporary directory.
fn is_transient(checkout: &Path) -> bool {
    let temp = std::env::temp_dir();
    let temp = temp.canonicalize().unwrap_or(temp);
    checkout
        .canonicalize()
        .unwrap_or_else(|_| checkout.to_path_buf())
        .starts_with(temp)
}

/// Fill in each entry's content address from the manifest it pins.
/// A pin whose manifest cannot be read keeps `None` — unknown is not
/// the same claim as "no layers", and reporting must be able to tell
/// them apart.
pub(crate) fn fill_content(store: &OciStore, entries: &mut [Artifact]) {
    for e in entries.iter_mut() {
        if let Ok(bytes) = store.read_blob(&e.digest) {
            if let Ok(m) = serde_json::from_slice::<ImageManifest>(&bytes) {
                e.content = Some(content_digest(&m));
            }
        }
    }
}

// ── Descriptor → Artifact extraction ──────────────────────────────────

/// Interpret an index child (project-index or snapshot child) as a
/// lockfile artifact. Returns `None` for descriptors that are not
/// pinnable artifacts (nested indexes, unknown kinds).
pub fn artifact_from_descriptor(d: &Descriptor) -> Result<Option<Artifact>> {
    let Some(kind) = d.annotations.get(ANN_KIND) else {
        return Ok(None);
    };
    let reference = d.annotations.get(ANN_REF_NAME).cloned().ok_or_else(|| {
        Error::Config(format!(
            "index child {} carries no ref-name annotation — corrupt project index",
            d.digest
        ))
    })?;
    let project = d.annotations.get(ANN_PROJECT).cloned().unwrap_or_default();
    let tag_body = reference
        .rsplit_once(':')
        .map_or(reference.as_str(), |(body, _ver)| body);
    let last_segment = tag_body.rsplit('/').next().unwrap_or(tag_body).to_string();
    let artifact = match kind.as_str() {
        "module" => Artifact {
            kind: kind.clone(),
            name: d
                .annotations
                .get(ANN_MODULE_NAME)
                .cloned()
                .unwrap_or(last_segment),
            project,
            target: d.annotations.get(ANN_TARGET).cloned(),
            digest: d.digest.clone(),
            reference,
            // Filled by `fill_content` where a store is in hand; this
            // fn reads a descriptor alone.
            content: None,
        },
        "source" => Artifact {
            kind: kind.clone(),
            name: last_segment,
            project,
            target: None,
            digest: d.digest.clone(),
            reference,
            // Filled by `fill_content` where a store is in hand; this
            // fn reads a descriptor alone.
            content: None,
        },
        "runtime" => {
            let triple = d.annotations.get(ANN_RUNTIME_TRIPLE).cloned();
            // Ref shape: `fluxor/run/<name>-<triple>:<ver>`.
            let name = triple
                .as_deref()
                .and_then(|t| last_segment.strip_suffix(&format!("-{t}")))
                .map(str::to_string)
                .unwrap_or(last_segment);
            Artifact {
                kind: kind.clone(),
                name,
                project,
                target: triple,
                digest: d.digest.clone(),
                reference,
                content: None,
            }
        }
        "package" | "stack" | "data" => Artifact {
            kind: kind.clone(),
            name: last_segment,
            project,
            target: None,
            digest: d.digest.clone(),
            reference,
            // Filled by `fill_content` where a store is in hand; this
            // fn reads a descriptor alone.
            content: None,
        },
        _ => return Ok(None),
    };
    Ok(Some(artifact))
}

// ── Resolution ────────────────────────────────────────────────────────

/// The module ABIs this project builds for, from `fluxor.toml::[ci].targets`
/// (each mapped through `resolve_abi`). `None` when the list is absent or
/// empty — the caller then pins every module child rather than guessing.
fn ci_target_abis(project_root: &Path) -> Result<Option<BTreeSet<String>>> {
    let path = project_root.join("fluxor.toml");
    if !path.exists() {
        return Ok(None);
    }
    #[derive(Deserialize)]
    struct Top {
        ci: Option<Ci>,
    }
    #[derive(Deserialize)]
    struct Ci {
        targets: Option<Vec<String>>,
    }
    let raw = fs::read_to_string(&path)?;
    let parsed: Top = toml::from_str(&raw)
        .map_err(|e| Error::Config(format!("parse {}: {e}", path.display())))?;
    let targets = parsed.ci.and_then(|c| c.targets).unwrap_or_default();
    if targets.is_empty() {
        return Ok(None);
    }
    let mut abis = BTreeSet::new();
    for t in targets {
        abis.insert(crate::modules_build::resolve_abi(&t, project_root)?);
    }
    Ok(Some(abis))
}

fn read_image_index(store: &OciStore, digest: &str) -> Result<ImageIndex> {
    let bytes = store.read_blob(digest)?;
    serde_json::from_slice(&bytes)
        .map_err(|e| Error::Config(format!("corrupt index {digest}: {e}")))
}

/// Every pinnable child of one dependency's project index
/// (`<dep>/meta:latest`).
fn dependency_index(store: &OciStore, dep: &str) -> Result<Vec<Artifact>> {
    let meta_ref = format!("{dep}/meta:latest");
    let desc = store.resolve(&meta_ref).map_err(|_| {
        Error::Config(format!(
            "dependency '{dep}' has no published index ('{meta_ref}' not in store) — \
             run `fluxor publish` in {dep}"
        ))
    })?;
    let idx = read_image_index(store, &desc.digest)?;
    let mut out = Vec::new();
    for child in &idx.manifests {
        if let Some(a) = artifact_from_descriptor(child)? {
            out.push(a);
        }
    }
    Ok(out)
}

/// Resolve one dependency's pinnable artifacts from its project index
/// (`<dep>/meta:latest`): every source and runtime child, plus module
/// children whose target is in `abis` (all of them when `None`). Its
/// stacks and packages are pinned only when referenced ([`references`]).
pub(crate) fn resolve_dependency(
    store: &OciStore,
    dep: &str,
    abis: Option<&BTreeSet<String>>,
) -> Result<Vec<Artifact>> {
    let mut out: Vec<Artifact> = dependency_index(store, dep)?
        .into_iter()
        .filter(|a| pinned_for(a, abis))
        .collect();
    fill_content(store, &mut out);
    Ok(out)
}

/// Whether a dependency's index child is pinned for a project building for
/// `abis`: every source and runtime, and a module whose target is among
/// `abis` (every module when `None`).
fn pinned_for(a: &Artifact, abis: Option<&BTreeSet<String>>) -> bool {
    match a.kind.as_str() {
        "source" | "runtime" => true,
        "module" => match (abis, a.target.as_deref()) {
            (Some(set), Some(t)) => set.contains(t),
            // No target list, or an untargeted module child: pin
            // rather than silently drop.
            _ => true,
        },
        _ => false,
    }
}

/// Whether `dep` has a published project index to resolve from.
pub(crate) fn dependency_published(store: &OciStore, dep: &str) -> bool {
    store.resolve(&format!("{dep}/meta:latest")).is_ok()
}

/// The stacks and packages a project references by name.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct References {
    /// Every `include[].stack` name in a graph the project versions — the
    /// graph's own and its `workloads[].include` — other than the
    /// project's own `packaging/stack/<name>.yaml` and other than a stack
    /// it also binds (that one resolves once, the bound way).
    pub stacks: BTreeSet<String>,
    /// `fluxor.toml::[uses.stacks]`, bound name → stack, other than a
    /// binding to the project's own packaged stack. A binding is a
    /// reference whether or not a graph uses it: a CLI verb's graph is no
    /// file `references` can see.
    pub bound: BTreeMap<String, String>,
    /// `fluxor.toml::[uses] packages`, other than the project's own
    /// `packaging/` packages.
    pub packages: BTreeSet<String>,
    /// Every published output a file the project versions names by
    /// `from: "@<project>/<name>:<version>"`.
    pub data: BTreeSet<crate::data::Reference>,
}

/// What this project references by name: every stack a graph it versions
/// includes by name (a file path is not a reference), every stack its
/// `[uses.stacks]` binds, and every package its `[uses] packages` declares.
/// Its own packaged stacks and packages resolve to themselves and are not
/// references. A nested project's graphs are its own. A graph's
/// `stack: "@<name>"` with no `[uses.stacks]` entry is refused here,
/// naming the graph, so an unbound name is found when the pins are
/// written rather than at the first composition.
pub fn references(project_root: &Path) -> Result<References> {
    let mut refs = References::default();
    let bindings = crate::project::bound_stacks(project_root).map_err(Error::Config)?;
    let me = crate::project::project_identity(project_root)
        .ok()
        .flatten()
        .map(|i| i.name);
    for rel in crate::project::tracked_files(project_root, &["*.yaml", "*.yml"]) {
        let path = project_root.join(&rel);
        if !crate::project::is_own_file(project_root, &path) {
            continue;
        }
        let Some(doc) = fs::read_to_string(&path)
            .ok()
            .and_then(|t| serde_yaml::from_str::<serde_yaml::Value>(&t).ok())
        else {
            continue;
        };
        // The graph's own includes, and each of its workloads'.
        let workloads = doc
            .get(crate::stack::WORKLOADS_KEY)
            .and_then(serde_yaml::Value::as_sequence)
            .map(|w| w.as_slice())
            .unwrap_or_default();
        let includes = std::iter::once(&doc)
            .chain(workloads)
            .filter_map(|scope| scope.get(crate::stack::INCLUDE_KEY))
            .filter_map(serde_yaml::Value::as_sequence)
            .flatten();
        for inc in includes {
            let Some(name) = inc.get("stack").and_then(serde_yaml::Value::as_str) else {
                continue;
            };
            if let Some(bound) = crate::stack::bound_name(name) {
                if let Err(why) = crate::stack::resolve_binding(bound, project_root) {
                    let alias = inc
                        .get("as")
                        .and_then(serde_yaml::Value::as_str)
                        .unwrap_or("?");
                    return Err(Error::Config(format!(
                        "{}: include '{alias}' (`{name}`): {why}",
                        path.display()
                    )));
                }
            } else if crate::stack::is_stack_name(name)
                && !crate::packaging::stack_path(project_root, name).is_file()
            {
                refs.stacks.insert(name.to_string());
            }
        }
        // A build-time asset builds through a bound name, held to the same
        // rule: the binding, pinned below with every other, must be there.
        let assets = doc
            .get("assets")
            .and_then(serde_yaml::Value::as_sequence)
            .map(|a| a.as_slice())
            .unwrap_or_default();
        for asset in assets {
            let Some(build) = asset.get("build").and_then(serde_yaml::Value::as_str) else {
                continue;
            };
            let name = asset
                .get("name")
                .and_then(serde_yaml::Value::as_str)
                .unwrap_or("?");
            let why = match crate::stack::bound_name(build) {
                Some(bound) => crate::stack::resolve_binding(bound, project_root).err(),
                None => Some("an asset builds through a bound name, `build: \"@<name>\"`".into()),
            };
            if let Some(why) = why {
                return Err(Error::Config(format!(
                    "{}: asset '{name}' (`build: {build}`): {why}",
                    path.display()
                )));
            }
        }
        // So does a step that gives a param its bytes, in a graph or in a
        // stack document.
        let Ok(doc) = serde_json::to_value(&doc) else {
            continue;
        };
        let mut named = Vec::new();
        crate::data::references_in(&doc, &mut named);
        for r in named {
            let r = r.map_err(|why| Error::Config(format!("{}: {why}", path.display())))?;
            if me.as_deref() == Some(r.project.as_str()) {
                return Err(Error::Config(format!(
                    "{}: `from: \"{r}\"` names an output this project publishes — it builds \
                     from the step in {}/{}.yaml, never from its own publish",
                    path.display(),
                    crate::data::DIR,
                    r.name
                )));
            }
            refs.data.insert(r);
        }
        for site in crate::build_step::sites(&doc) {
            let build = site.step(&doc).get(crate::build_step::BUILD_KEY);
            let bound = build
                .and_then(serde_json::Value::as_str)
                .and_then(crate::stack::bound_name);
            let why = match bound {
                Some(bound) => crate::stack::resolve_binding(bound, project_root).err(),
                None => Some("a step builds through a bound name, `build: \"@<name>\"`".into()),
            };
            if let Some(why) = why {
                return Err(Error::Config(format!(
                    "{}: {}: {why}",
                    path.display(),
                    site.label(&doc)
                )));
            }
        }
    }
    for (bound, stack) in bindings {
        if !crate::packaging::stack_path(project_root, &stack).is_file() {
            refs.stacks.remove(&stack);
            refs.bound.insert(bound, stack);
        }
    }
    for name in crate::project::used_packages(project_root).map_err(Error::Config)? {
        if crate::packaging::package_path(project_root, &name).is_none() {
            refs.packages.insert(name);
        }
    }
    Ok(refs)
}

/// The one artifact of `kind` named `name` among the dependencies' indexes,
/// or a refusal: none publishes it, or more than one does. Stack and package
/// names are ecosystem-unique, so two publishers is an ambiguity this
/// project cannot settle by guessing.
fn find_reference<'a>(
    indexes: &'a [(String, Vec<Artifact>)],
    kind: &str,
    name: &str,
) -> Result<&'a Artifact> {
    let found: Vec<(&str, &Artifact)> = indexes
        .iter()
        .flat_map(|(dep, arts)| arts.iter().map(move |a| (dep.as_str(), a)))
        .filter(|(_, a)| a.kind == kind && a.name == name)
        .collect();
    match found.as_slice() {
        [(_, a)] => Ok(a),
        [] => Err(Error::Config(format!(
            "{kind} '{name}' is referenced, but no dependency publishes it (dependencies: {}) \
             — declare the project that publishes it under [dependencies]",
            if indexes.is_empty() {
                "none".to_string()
            } else {
                indexes
                    .iter()
                    .map(|(d, _)| d.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        ))),
        many => Err(Error::Config(format!(
            "{kind} '{name}' is published by more than one dependency ({}); {kind} names are \
             unique across the ecosystem — one of them must rename it",
            many.iter().map(|(d, _)| *d).collect::<Vec<_>>().join(", ")
        ))),
    }
}

/// The one stack named `stack` among every project index in the store,
/// for the bindings `via` that name it, or a refusal: none publishes it,
/// or more than one does. A bound stack resolves outside `[dependencies]`
/// — declaring its publisher would pin the publisher's whole module set,
/// which a binding exists to avoid. Publishing refuses a stack name
/// another project holds, but a store can still come to hold two (indexes
/// pulled from different registries), so the matches are counted, never
/// guessed between.
fn find_bound<'a>(
    indexes: &'a [(String, Vec<Artifact>)],
    stack: &str,
    via: &[&str],
) -> Result<&'a Artifact> {
    let found: Vec<(&str, &Artifact)> = indexes
        .iter()
        .flat_map(|(p, arts)| arts.iter().map(move |a| (p.as_str(), a)))
        .filter(|(_, a)| a.kind == crate::stack::KIND && a.name == stack)
        .collect();
    let bindings = via
        .iter()
        .map(|b| format!("`{b} = \"{stack}\"`"))
        .collect::<Vec<_>>()
        .join(", ");
    match found.as_slice() {
        [(_, a)] => Ok(a),
        [] => Err(Error::Config(format!(
            "[uses.stacks] {bindings}: no project index in the store publishes stack \
             '{stack}' ({} index(es) searched) — publish it from its project, or bind \
             another stack",
            indexes.len()
        ))),
        many => Err(Error::Config(format!(
            "[uses.stacks] {bindings}: stack '{stack}' is published by more than one project \
             ({}); stack names are unique across the ecosystem — one of them must rename it",
            many.iter().map(|(p, _)| *p).collect::<Vec<_>>().join(", ")
        ))),
    }
}

/// Every project index in the store but `me`'s own (its stacks resolve
/// from its `packaging/`).
fn every_index(store: &OciStore, me: Option<&str>) -> Result<Vec<(String, Vec<Artifact>)>> {
    let mut out = Vec::new();
    for project in store.project_indexes()? {
        if Some(project.as_str()) == me {
            continue;
        }
        let arts = dependency_index(store, &project)?;
        out.push((project, arts));
    }
    Ok(out)
}

/// Pin every reference into `out`: each stack with the module references
/// it carries, and each package, from the dependency that publishes it;
/// each bound stack, with its module references, from whichever project
/// index publishes it. Returns, for each digest a binding pinned, the
/// bindings it was pinned for, so a later refusal can name them.
fn pin_references(
    project_root: &Path,
    store: &OciStore,
    refs: &References,
    out: &mut Vec<Artifact>,
) -> Result<BTreeMap<String, Vec<String>>> {
    let mut via: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for r in &refs.data {
        let tag = r.tag();
        let d = store.resolve(&tag).map_err(|_| {
            Error::Config(format!(
                "output `{r}` is named, but the store holds no `{tag}` — publish it from \
                 project '{}' (`fluxor publish`)",
                r.project
            ))
        })?;
        let mut a = artifact_from_descriptor(&d)?
            .filter(|a| a.kind == crate::data::KIND)
            .ok_or_else(|| Error::Config(format!("`{tag}` is no published output")))?;
        if let Ok(m) = store.read_manifest(&d) {
            a.content = Some(content_digest(&m));
        }
        out.push(a);
    }
    if refs.stacks.is_empty() && refs.packages.is_empty() && refs.bound.is_empty() {
        return Ok(via);
    }
    let mut indexes = Vec::new();
    for dep in crate::project::dependencies(project_root).map_err(Error::Config)? {
        let arts = dependency_index(store, &dep.name)?;
        indexes.push((dep.name, arts));
    }
    let me = crate::project::project_identity(project_root)
        .ok()
        .flatten()
        .map(|i| i.name);
    for name in &refs.stacks {
        let stack = find_reference(&indexes, crate::stack::KIND, name)?.clone();
        crate::stack::derived_pins(store, &stack, out, me.as_deref())?;
    }
    for name in &refs.packages {
        let package = find_reference(&indexes, "package", name)?.clone();
        crate::stack::derived_pins(store, &package, out, me.as_deref())?;
    }
    if refs.bound.is_empty() {
        return Ok(via);
    }
    // Bound name(s) per stack: two names may bind one stack, which is
    // pinned once.
    let mut by_stack: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (bound, stack) in &refs.bound {
        by_stack.entry(stack).or_default().push(bound);
    }
    let all = every_index(store, me.as_deref())?;
    for (name, bindings) in by_stack {
        let stack = find_bound(&all, name, &bindings)?.clone();
        let held: BTreeSet<String> = out.iter().map(|a| a.digest.clone()).collect();
        crate::stack::derived_pins(store, &stack, out, me.as_deref())?;
        for a in out.iter().filter(|a| !held.contains(&a.digest)) {
            via.entry(a.digest.clone())
                .or_default()
                .extend(bindings.iter().map(|b| format!("@{b}")));
        }
    }
    Ok(via)
}

/// Resolve every declared `[dependencies]` project against the store's
/// project indexes. This is `fluxor update`'s work: pin each dep's
/// sources and runtimes, plus its modules for this project's
/// `[ci].targets`.
pub fn resolve_project(project_root: &Path) -> Result<Vec<Artifact>> {
    let deps = crate::project::dependencies(project_root).map_err(Error::Config)?;
    let store = OciStore::open(crate::oci_store::store_root()?)?;
    let mut offered = Vec::new();
    for dep in deps {
        offered.extend(resolve_dependency(&store, &dep.name, None)?);
    }
    // `[ci] targets` names resolve through a target catalog, and a project
    // with no `targets/` of its own reads the one it pins: stage that catalog
    // where `fluxor sync` does before the names are resolved, so the pins
    // that need the catalog never wait on pins that carry it.
    for catalog in offered
        .iter()
        .filter(|a| a.kind == "source" && a.name == crate::project::CATALOG_SOURCE)
    {
        crate::store_sync::materialize_artifact(&store, project_root, catalog)?;
    }
    let abis = ci_target_abis(project_root)?;
    let mut out: Vec<Artifact> = offered
        .into_iter()
        .filter(|a| pinned_for(a, abis.as_ref()))
        .collect();
    sort_entries(&mut out);
    Ok(out)
}

/// `fluxor update` in the consolidated flow: without `--from`, pin the
/// deps' latest published state and every reference the project makes by
/// name ([`references`]) — a reference no longer made has no pin; with
/// `--from snapshot/<name>`, the snapshot's children replace the pins
/// wholesale. A lockfile that does not parse is an error, so a damaged
/// lock is corrected by hand or deleted rather than overwritten unread.
pub fn cmd_update(project_root: &Path, from_snapshot: Option<&str>) -> Result<()> {
    let _guard = crate::lockfile::lock_lockfile(project_root)?;
    let before = read_store_lock(project_root)?
        .map(|l| l.artifacts)
        .unwrap_or_default();
    let entries = match from_snapshot {
        None => {
            let mut out = resolve_project(project_root)?;
            let refs = references(project_root)?;
            let store = OciStore::open(crate::oci_store::store_root()?)?;
            let via = pin_references(project_root, &store, &refs, &mut out)?;
            sort_entries(&mut out);
            // The homogeneity rule `fluxor sync` holds the set to, checked
            // before the set is written, so a set spanning two epochs is
            // refused here — naming the binding a pin came from — rather
            // than written and refused at the next sync. Currency (a live
            // member at the checkout's epoch) stays sync's: update pins
            // published state.
            check_epoch_via(
                &out,
                &store,
                &BTreeMap::new(),
                &via,
                "the project whose artefact is behind publishes it again, built from its \
                 current tree (`fluxor publish` there), then `fluxor update`",
            )?;
            out
        }
        Some(name) => {
            let store = OciStore::open(crate::oci_store::store_root()?)?;
            let reference = if name.starts_with("snapshot/") {
                name.to_string()
            } else {
                format!("snapshot/{name}")
            };
            let desc = store.resolve(&reference)?;
            let idx = read_image_index(&store, &desc.digest)?;
            let mut out = Vec::new();
            for child in &idx.manifests {
                if let Some(a) = artifact_from_descriptor(child)? {
                    out.push(a);
                }
            }
            sort_entries(&mut out);
            fill_content(&store, &mut out);
            out
        }
    };
    let path = write_store_lock(project_root, &entries)?;
    println!(
        "wrote {} ({} artifact(s): {})",
        path.display(),
        entries.len(),
        describe_update(&before, &entries)
    );
    if let Some(note) = withdrawal_note(project_root, &before, &entries) {
        eprintln!("{note}");
    }
    Ok(())
}

/// How one pin changed across an update.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PinChange {
    /// Same digest — the pin did not move at all.
    Same,
    /// The digest moved but the artifact did not: identical content
    /// address. A publish that changed nothing must never produce this,
    /// so a non-zero count is the standing check that provenance stays
    /// outside the manifest.
    SameContent,
    /// The artifact changed.
    Changed,
}

fn classify(old: &Artifact, new: &Artifact) -> PinChange {
    if old.digest == new.digest {
        return PinChange::Same;
    }
    match (&old.content, &new.content) {
        // Same bytes under a new manifest digest: the label names the
        // observable, that the content did not move.
        (Some(a), Some(b)) if a == b => PinChange::SameContent,
        _ => PinChange::Changed,
    }
}

/// One line describing what an update actually did.
///
/// A bare artifact count cannot distinguish 77 modules changing from a
/// publish that changed nothing and re-published every manifest. Reporting
/// `0 changed` for the second case is the difference between a treadmill
/// and a signal, and a non-zero `same content` count is the standing check
/// that provenance is still outside the manifest.
fn describe_update(before: &[Artifact], after: &[Artifact]) -> String {
    if before.is_empty() {
        return format!("{} new", after.len());
    }
    let key = |a: &Artifact| {
        (
            a.kind.clone(),
            a.project.clone(),
            a.name.clone(),
            a.target.clone(),
        )
    };
    let old: BTreeMap<_, _> = before.iter().map(|a| (key(a), a)).collect();
    let mut counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    for a in after {
        let label = match old.get(&key(a)).map(|o| classify(o, a)) {
            None => "new",
            Some(PinChange::Same) => "unchanged",
            Some(PinChange::SameContent) => "same content",
            Some(PinChange::Changed) => "changed",
        };
        *counts.entry(label).or_default() += 1;
    }
    let retired = before.len()
        - after
            .iter()
            .filter(|a| old.contains_key(&key(a)))
            .count()
            .min(before.len());
    if retired > 0 {
        counts.insert("retired", retired);
    }
    // Always name "changed", even at zero: its absence is the answer
    // most of the time, and an omitted zero reads as an unanswered
    // question.
    counts.entry("changed").or_default();
    counts
        .iter()
        .map(|(k, v)| format!("{v} {k}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Name the digests this update stops holding that somebody else still
/// does — the withdrawal side of the pin ledger.
///
/// A consumer advancing its own pins is correct and unremarkable, and it
/// is also the event that can leave another checkout's pin as the last
/// thing keeping a manifest reachable. The store can see both sides; the
/// checkout doing it cannot.
fn withdrawal_note(project_root: &Path, before: &[Artifact], after: &[Artifact]) -> Option<String> {
    let kept: BTreeSet<&str> = after.iter().map(|a| a.digest.as_str()).collect();
    let dropped: Vec<&Artifact> = before
        .iter()
        .filter(|a| !kept.contains(a.digest.as_str()))
        .collect();
    if dropped.is_empty() {
        return None;
    }
    let store_root = crate::oci_store::store_root().ok()?;
    let holders = crate::store_pins::holders(&store_root).ok()?;
    let mut lines = Vec::new();
    for a in dropped {
        let others = holders.others(&a.digest, project_root);
        if others.is_empty() {
            continue;
        }
        lines.push(format!(
            "note: dropping {} {}; {} still pin it",
            a.reference,
            short_hex(a.digest.strip_prefix("sha256:").unwrap_or(&a.digest)),
            others.join(" and ")
        ));
    }
    (!lines.is_empty()).then(|| lines.join("\n"))
}

/// A project never pins what it publishes itself: nothing builds against
/// its own published artefacts (it builds them), and its own stacks and
/// packages resolve from its `packaging/`. A pin of one's own artifact is a
/// dependency on oneself — the next build needs a publish that needs that
/// build — so it is refused where it would be followed.
pub(crate) fn refuse_own_pins(project_root: &Path, entries: &[Artifact]) -> Result<()> {
    let Ok(Some(me)) = crate::project::project_identity(project_root) else {
        return Ok(());
    };
    if let Some(own) = entries.iter().find(|e| e.project == me.name) {
        return Err(Error::Config(format!(
            "{} pins `{}` ({} `{}`), an artifact this project publishes itself — a project \
             does not depend on its own artifacts. Run `fluxor update` to rewrite the pins; \
             the project's own stacks and packages resolve from its packaging/.",
            project_root.join(LOCKFILE_NAME).display(),
            own.reference,
            own.kind,
            own.name,
        )));
    }
    Ok(())
}

// ── Epoch validation ──────────────────────────────────────────────────

/// Read a blob the lockfile pins, mapping absence onto the one
/// recovery message every pin-follows-a-missing-blob path shares.
pub(crate) fn read_pinned_blob(store: &OciStore, name: &str, digest: &str) -> Result<Vec<u8>> {
    store.read_blob(digest).map_err(|_| {
        Error::Config(format!(
            "artifact '{name}' ({digest}) no longer in store — run `fluxor update`"
        ))
    })
}

/// Read a layer blob a present manifest references. This is NOT
/// "artifact no longer in store" — the manifest is right there; a blob
/// it references is gone or damaged underneath it, which is a store
/// integrity fault. `read_blob`'s own message distinguishes absent from
/// unreadable from failed-integrity, so it is carried through verbatim
/// rather than collapsed.
///
/// Re-publishing alone does not repair the pin: a runtime layer is
/// `sha256(binary)` with no reproducible-build normalisation, so a
/// republish mints a NEW manifest while this pinned one stays broken.
/// The remedies that actually terminate are a republish FOLLOWED BY
/// `fluxor update` (which rewrites the pins), or a re-pull for a store
/// populated from a registry — which is also the only remedy a remote
/// consumer, with no producing repo, can reach.
pub(crate) fn read_manifest_layer_blob(
    store: &OciStore,
    name: &str,
    manifest_digest: &str,
    layer_digest: &str,
) -> Result<Vec<u8>> {
    store.read_blob(layer_digest).map_err(|e| {
        Error::Config(format!(
            "artifact '{name}': manifest {manifest_digest} is present but the layer it \
             references cannot be read ({e}) — the store is inconsistent. Re-publish the \
             artifact in its producing repo and then run `fluxor update` to repin, or \
             re-run `fluxor store pull` if this store was populated from a registry"
        ))
    })
}

/// Read a pinned artifact's manifest by its lockfile digest — the
/// lockfile-side counterpart to `OciStore::read_manifest`, which takes
/// an index descriptor.
pub(crate) fn read_pinned_manifest(store: &OciStore, entry: &Artifact) -> Result<ImageManifest> {
    let bytes = read_pinned_blob(store, &entry.name, &entry.digest)?;
    serde_json::from_slice(&bytes)
        .map_err(|e| Error::Config(format!("corrupt manifest {}: {e}", entry.digest)))
}

/// The current ecosystem epoch (hex): the CLI's compiled-in const, the
/// epoch of the Fluxor it was published with. Only when the workspace names
/// fluxor's checkout among its `live_trees` is the epoch computed from that
/// TREE (`abi_pin::compute`), for a build made against Fluxor work not yet
/// published; a tree that does not compute is then an error naming it.
pub fn current_epoch_hex(live_projects: &BTreeMap<String, PathBuf>) -> Result<String> {
    let trees: Vec<PathBuf> = match crate::workspace::load_workspace() {
        Ok(Some(ws)) => ws
            .workspace
            .live_trees
            .iter()
            .map(|t| t.canonicalize().unwrap_or_else(|_| t.clone()))
            .collect(),
        _ => Vec::new(),
    };
    for path in live_projects.values() {
        let canon = path.canonicalize().unwrap_or_else(|_| path.clone());
        if crate::abi_pin::has_abi_surface(path) && trees.contains(&canon) {
            return crate::abi_pin::compute(path)
                .map(|p| p.digest_hex)
                .map_err(|e| {
                    Error::Config(format!(
                        "the live Fluxor tree {} (a workspace `live_trees` entry) has no \
                         computable ABI epoch: {e} — fix the tree, or remove it from \
                         `live_trees` to build against published Fluxor",
                        path.display()
                    ))
                });
        }
    }
    Ok(crate::hash::abi_surface_digest()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

/// The two epoch rules over one resolved artifact set:
///
/// 1. **Homogeneity, for everyone**: every artifact must carry the
///    same `io.fluxor.abi-surface`; a mixed set is a hard error naming
///    `fluxor update`. An artifact with no epoch annotation is a hard
///    error naming `fluxor publish` in its producer.
/// 2. **Currency, for live members only**: a live member's artifacts
///    must additionally match the current epoch; mismatch is a hard
///    error naming `fluxor workspace publish`.
///
/// `live_projects` maps workspace-member project names to their
/// checkout paths (the fluxor member's tree feeds the current-epoch
/// computation).
pub fn check_epoch(
    entries: &[Artifact],
    store: &OciStore,
    live_projects: &BTreeMap<String, PathBuf>,
) -> Result<()> {
    check_epoch_via(
        entries,
        store,
        live_projects,
        &BTreeMap::new(),
        "run `fluxor update` to advance the whole set",
    )
}

/// [`check_epoch`], naming in a refusal the bindings (`via`: digest → the
/// `@<name>`s it was pinned for) an offending entry came from, and
/// `remedy` for a mixed set.
fn check_epoch_via(
    entries: &[Artifact],
    store: &OciStore,
    live_projects: &BTreeMap<String, PathBuf>,
    via: &BTreeMap<String, Vec<String>>,
    remedy: &str,
) -> Result<()> {
    let who = |e: &Artifact| match via.get(&e.digest) {
        Some(b) => format!("'{}' ({}, pinned for {})", e.name, e.project, b.join(", ")),
        None => format!("'{}' ({})", e.name, e.project),
    };
    let mut set_epoch: Option<(String, String)> = None; // (epoch, exemplar)
    let mut live_entries: Vec<(&Artifact, String)> = Vec::new();
    for e in entries {
        let annotations = read_pinned_manifest(store, e)?.annotations;
        let Some(epoch) = annotations.get(ANN_ABI_SURFACE) else {
            return Err(Error::Config(format!(
                "artifact '{}' ({}) carries no epoch annotation — run `fluxor publish` in {}",
                e.name, e.reference, e.project
            )));
        };
        match &set_epoch {
            None => set_epoch = Some((epoch.clone(), who(e))),
            Some((first, exemplar)) if first != epoch => {
                return Err(Error::Config(format!(
                    "mixed-epoch artifact set: {} is at epoch {} but {exemplar} is at \
                     {} — {remedy}",
                    who(e),
                    short_hex(epoch),
                    short_hex(first),
                )));
            }
            Some(_) => {}
        }
        if live_projects.contains_key(&e.project) {
            live_entries.push((e, epoch.clone()));
        }
    }
    if !live_entries.is_empty() {
        let current = current_epoch_hex(live_projects)?;
        for (e, epoch) in live_entries {
            if epoch != current {
                return Err(Error::Config(format!(
                    "artifact '{}' ({}) was published at epoch {} but the current surface \
                     is {} — run `fluxor workspace publish`",
                    e.name,
                    e.project,
                    short_hex(&epoch),
                    short_hex(&current),
                )));
            }
        }
    }
    Ok(())
}

fn short_hex(hex: &str) -> &str {
    &hex[..hex.len().min(12)]
}

// ── Tests ─────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(kind: &str, project: &str, name: &str, target: Option<&str>) -> Artifact {
        Artifact {
            kind: kind.into(),
            name: name.into(),
            project: project.into(),
            target: target.map(str::to_string),
            digest: format!("sha256:{}", "ab".repeat(32)),
            reference: format!("{project}/{name}:0.0.1"),
            content: None,
        }
    }

    /// A checkout under the temporary directory is made to be deleted;
    /// registering it would only ever name a directory that is gone.
    #[test]
    fn a_checkout_under_the_temp_dir_registers_nothing() {
        let scratch = tempfile::tempdir().unwrap();
        let store = scratch.path().join("store");
        crate::oci_store::OciStore::open(&store).unwrap();
        let _lock = crate::oci_store::test_env_lock();
        let _env = crate::oci_store::EnvScope::set(&[("FLUXOR_STORE", store.as_path())]);
        let checkout = scratch.path().join("checkout");
        std::fs::create_dir_all(&checkout).unwrap();
        register_pins(
            &checkout,
            &[entry("module", "fluxor", "tls", Some("aarch64"))],
        );
        assert!(crate::store_pins::entries(&store).unwrap().is_empty());
    }

    #[test]
    fn a_module_pin_for_a_non_abi_target_is_refused() {
        let pin = |target: &str| Artifact {
            kind: "module".into(),
            name: "tls".into(),
            project: "fluxor".into(),
            target: Some(target.into()),
            digest: "sha256:00".into(),
            reference: format!("{target}/tls:0.0.1"),
            content: None,
        };
        assert!(check_module_pin_targets(&[pin("aarch64"), pin("thumbv8m")]).is_ok());
        let err = check_module_pin_targets(&[pin("aarch64"), pin("bcm2712")])
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("tls (bcm2712)") && err.contains("fluxor update"),
            "{err}"
        );
    }

    #[test]
    fn lockfile_roundtrip_is_sorted_and_stable() {
        let dir = tempfile::tempdir().unwrap();
        let entries = vec![
            entry("source", "wave", "wave-common", None),
            entry("module", "fluxor", "tls", Some("bcm2712")),
            entry("module", "fluxor", "tls", Some(crate::test_host::host())),
        ];
        let stamp = Catalog {
            digest: format!("sha256:{}", "ef".repeat(32)),
        };
        write_store_lock_stamped(dir.path(), &entries, Some(stamp.clone())).unwrap();
        let read_back = read_store_lock(dir.path()).unwrap().unwrap();
        assert_eq!(read_back.artifacts.len(), 3);
        assert_eq!(
            read_back.catalog.as_ref().map(|c| c.digest.as_str()),
            Some(stamp.digest.as_str())
        );
        // Sorted by (kind, project, name, target): modules first.
        assert_eq!(read_back.artifacts[0].name, "tls");
        assert_eq!(read_back.artifacts[0].target.as_deref(), Some("bcm2712"));
        assert_eq!(read_back.artifacts[2].kind, "source");
        // Byte-stable across a rewrite.
        let one = std::fs::read(lockfile_path(dir.path())).unwrap();
        write_store_lock_stamped(dir.path(), &read_back.artifacts, read_back.catalog).unwrap();
        let two = std::fs::read(lockfile_path(dir.path())).unwrap();
        assert_eq!(one, two);
    }

    #[test]
    fn missing_lockfile_is_none_and_unreadable_is_a_hard_error() {
        let dir = tempfile::tempdir().unwrap();
        assert!(read_store_lock(dir.path()).unwrap().is_none());
        std::fs::write(
            dir.path().join("fluxor.lock"),
            "lockfile_version = 1\ngenerated_by = \"fluxor 0.1.0\"\n\n[[crate]]\n\
             name = \"fluxor-abi\"\nversion = \"1.0.0\"\nhash = \"h\"\nsource = \"s\"\n",
        )
        .unwrap();
        let err = read_store_lock(dir.path()).unwrap_err().to_string();
        assert!(err.contains("run `fluxor update`"), "{err}");
    }

    /// `fluxor update` refuses a lockfile it cannot parse rather than
    /// rewriting it: the package pins inside are recorded nowhere else.
    #[test]
    fn update_refuses_a_lockfile_that_does_not_parse() {
        let _env = crate::oci_store::test_env_lock();
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("fluxor.toml"),
            "[project]\nname = \"consumer\"\nversion = \"0.0.1\"\n",
        )
        .unwrap();
        let store_dir = dir.path().join("store");
        let no_workspace = dir.path().join("no-workspace.toml");
        let _scope = crate::oci_store::EnvScope::set(&[
            ("FLUXOR_STORE", &store_dir),
            ("FLUXOR_WORKSPACE", &no_workspace),
        ]);
        let package = entry("package", "svc", "web", None);
        write_store_lock_stamped(dir.path(), std::slice::from_ref(&package), None).unwrap();
        let path = lockfile_path(dir.path());
        let mut text = std::fs::read_to_string(&path).unwrap();
        text.insert_str(0, "stray = 1\n");
        std::fs::write(&path, &text).unwrap();

        let err = cmd_update(dir.path(), None).unwrap_err().to_string();
        assert!(err.contains("does not parse"), "{err}");
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            text,
            "lock rewritten"
        );
    }

    #[test]
    fn a_self_pin_is_refused_where_it_would_be_followed() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("fluxor.toml"),
            "[project]\nname = \"fluxor\"\nversion = \"0.0.1\"\n",
        )
        .unwrap();
        let own = entry("package", "fluxor", "dns_service", None);
        let theirs = entry("package", "wave", "http_service", None);
        write_store_lock_stamped(dir.path(), &[theirs, own], None).unwrap();
        let err = crate::store_sync::ensure_synced(dir.path())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("dns_service") && err.contains("publishes itself"),
            "{err}"
        );
    }

    // ── references are the pins ────────────────────────────────────────

    /// Publish stack `name` (no module references) from project `owner`.
    fn publish_stack(store: &OciStore, owner: &str, name: &str) {
        publish_stack_at(store, owner, name, "00");
    }

    /// [`publish_stack`] at ABI-surface epoch `epoch`.
    fn publish_stack_at(store: &OciStore, owner: &str, name: &str, epoch: &str) {
        let text =
            format!("stack: {name}\nversion: 0.1.0\nmodules:\n  - name: out\n    type: cli_out\n");
        let reference = format!("stack/{name}:0.1.0");
        let meta = crate::oci_store::ArtifactMeta {
            project: owner,
            provenance: crate::oci_store::PROVENANCE_LOCAL,
            source_rev: None,
            abi_surface_hex: epoch,
            input_digest_hex: None,
            ci_digest_hex: None,
        };
        let txn = store.begin_publish().unwrap();
        let prepared = vec![store
            .prepare_stack(
                &crate::oci_store::StackArtifact {
                    stack_yaml: text.as_bytes(),
                    modules_json: b"[]",
                    ref_name: &reference,
                },
                &meta,
            )
            .unwrap()];
        let index = store.read_index().unwrap();
        let plan = store
            .plan_publish(&index, owner, "0.1.0", &prepared, None, &[])
            .unwrap();
        store.commit_plan(&txn, plan, prepared, None).unwrap();
    }

    /// Publish `bytes` as output `name` of project `owner` at 0.1.0,
    /// requiring `requires`.
    fn publish_output(store: &OciStore, owner: &str, name: &str, bytes: &[u8], requires: &[&str]) {
        let reference = format!("{owner}/data/{name}:0.1.0");
        let requires: Vec<String> = requires.iter().map(|r| r.to_string()).collect();
        let provenance = crate::data::test_provenance(bytes);
        let meta = crate::oci_store::ArtifactMeta {
            project: owner,
            provenance: crate::oci_store::PROVENANCE_LOCAL,
            source_rev: None,
            abi_surface_hex: "00",
            input_digest_hex: Some(&provenance.key),
            ci_digest_hex: None,
        };
        let provenance = serde_json::to_vec(&provenance).unwrap();
        let txn = store.begin_publish().unwrap();
        let prepared = vec![store
            .prepare_data(
                &crate::oci_store::DataArtifact {
                    name,
                    bytes,
                    media_type: crate::oci_store::MT_FLUXOR_DATA,
                    requires: &requires,
                    provenance: &provenance,
                    ref_name: &reference,
                },
                &meta,
            )
            .unwrap()];
        let index = store.read_index().unwrap();
        let plan = store
            .plan_publish(&index, owner, "0.1.0", &prepared, None, &[])
            .unwrap();
        store.commit_plan(&txn, plan, prepared, None).unwrap();
    }

    fn git(root: &Path, args: &[&str]) {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(root)
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}");
    }

    /// A consumer of `deps`, in git, whose example graph includes `stack`
    /// by name.
    fn consumer(root: &Path, deps: &[&str], include: Option<&str>) {
        let deps: String = deps.iter().map(|d| format!("{d} = \"0.1\"\n")).collect();
        std::fs::write(
            root.join("fluxor.toml"),
            format!(
                "[project]\nname = \"consumer\"\nversion = \"0.0.1\"\n\n[dependencies]\n{deps}"
            ),
        )
        .unwrap();
        std::fs::create_dir_all(root.join("examples")).unwrap();
        let graph = match include {
            Some(name) => crate::test_host::sub(&format!(
                "target: $HOST\ninclude:\n  - stack: {name}\n    as: v\nmodules: []\n"
            )),
            None => crate::test_host::sub("target: $HOST\nmodules: []\n"),
        };
        std::fs::write(root.join("examples/g.yaml"), graph).unwrap();
        if !root.join(".git").is_dir() {
            git(root, &["init", "-q"]);
        }
        git(root, &["add", "-A"]);
    }

    #[test]
    fn update_pins_what_the_project_references_and_drops_what_it_no_longer_does() {
        let _env = crate::oci_store::test_env_lock();
        let dir = tempfile::tempdir().unwrap();
        let store_dir = dir.path().join("store");
        let no_workspace = dir.path().join("no-workspace.toml");
        let _scope = crate::oci_store::EnvScope::set(&[
            ("FLUXOR_STORE", &store_dir),
            ("FLUXOR_WORKSPACE", &no_workspace),
        ]);
        let store = OciStore::open(&store_dir).unwrap();
        publish_stack(&store, "storage", "vol");
        let root = dir.path().join("consumer");
        std::fs::create_dir_all(&root).unwrap();

        // Referenced: pinned from the dependency that publishes it.
        consumer(&root, &["storage"], Some("vol"));
        assert_eq!(
            references(&root).unwrap().stacks,
            ["vol".to_string()].into()
        );
        cmd_update(&root, None).unwrap();
        let lock = read_store_lock(&root).unwrap().unwrap();
        assert!(
            lock.artifacts
                .iter()
                .any(|a| a.kind == "stack" && a.name == "vol" && a.project == "storage"),
            "{:?}",
            lock.artifacts
        );

        // A path include is not a reference; the project's own packaged
        // stack is not either.
        std::fs::create_dir_all(root.join("packaging/stack")).unwrap();
        std::fs::write(root.join("packaging/stack/mine.yaml"), "stack: mine\n").unwrap();
        std::fs::write(
            root.join("examples/own.yaml"),
            "include:\n  - stack: mine\n    as: m\n  - stack: ../packaging/stack/mine.yaml\n    as: n\n",
        )
        .unwrap();
        git(&root, &["add", "-A"]);
        assert_eq!(
            references(&root).unwrap().stacks,
            ["vol".to_string()].into()
        );

        // No longer referenced: the next update drops the pin.
        consumer(&root, &["storage"], None);
        cmd_update(&root, None).unwrap();
        let lock = read_store_lock(&root).unwrap().unwrap();
        assert!(
            !lock.artifacts.iter().any(|a| a.kind == "stack"),
            "{:?}",
            lock.artifacts
        );
    }

    #[test]
    fn a_stack_a_workload_includes_by_name_is_a_reference() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("consumer");
        std::fs::create_dir_all(&root).unwrap();
        consumer(&root, &[], None);
        std::fs::write(
            root.join("examples/w.yaml"),
            crate::test_host::sub("target: $HOST\nmodules: []\nworkloads:\n  - include:\n      - stack: wvol\n        \
             as: v\n      - stack: ../w.yaml\n        as: p\n    modules: []\n"),
        )
        .unwrap();
        git(&root, &["add", "-A"]);
        assert_eq!(
            references(&root).unwrap().stacks,
            ["wvol".to_string()].into(),
            "a workload's include by name is pinned as a graph's is; a path is not a reference"
        );
    }

    #[test]
    fn a_reference_two_dependencies_publish_or_none_does_is_refused() {
        let _env = crate::oci_store::test_env_lock();
        let dir = tempfile::tempdir().unwrap();
        let store_dir = dir.path().join("store");
        let no_workspace = dir.path().join("no-workspace.toml");
        let _scope = crate::oci_store::EnvScope::set(&[
            ("FLUXOR_STORE", &store_dir),
            ("FLUXOR_WORKSPACE", &no_workspace),
        ]);
        let store = OciStore::open(&store_dir).unwrap();
        publish_stack(&store, "alpha", "vol");
        // One store refuses a second publisher of a name; dependencies read
        // from indexes that disagree are refused all the same.
        let index = vec![
            (
                "alpha".to_string(),
                vec![entry("stack", "alpha", "vol", None)],
            ),
            (
                "beta".to_string(),
                vec![entry("stack", "beta", "vol", None)],
            ),
        ];
        let e = find_reference(&index, "stack", "vol")
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("stack 'vol' is published by more than one dependency (alpha, beta)"),
            "{e}"
        );

        let root = dir.path().join("consumer");
        std::fs::create_dir_all(&root).unwrap();
        consumer(&root, &["alpha"], Some("ghost"));
        let e = cmd_update(&root, None).unwrap_err().to_string();
        assert!(
            e.contains(
                "stack 'ghost' is referenced, but no dependency publishes it (dependencies: alpha)"
            ),
            "{e}"
        );
        assert!(read_store_lock(&root).unwrap().is_none(), "nothing written");
    }

    /// A published output a graph names by `from:` is pinned from its tag,
    /// with no dependency on its publisher, and reads back as its bytes and
    /// requirements; one the store does not hold refuses the update, and a
    /// project never names its own.
    #[test]
    fn a_named_output_is_pinned_from_its_tag_and_reads_back() {
        let _env = crate::oci_store::test_env_lock();
        let dir = tempfile::tempdir().unwrap();
        let store_dir = dir.path().join("store");
        let no_workspace = dir.path().join("no-workspace.toml");
        let _scope = crate::oci_store::EnvScope::set(&[
            ("FLUXOR_STORE", &store_dir),
            ("FLUXOR_WORKSPACE", &no_workspace),
        ]);
        let store = OciStore::open(&store_dir).unwrap();
        publish_output(
            &store,
            "fonts",
            "latin",
            b"glyphs",
            &["font.atlas", "font.kern"],
        );
        let root = dir.path().join("consumer");
        std::fs::create_dir_all(&root).unwrap();
        consumer(&root, &[], None);
        let graph = |from: &str| {
            std::fs::write(
                root.join("examples/g.yaml"),
                crate::test_host::sub(&format!(
                    "target: $HOST\nmodules:\n  - name: m\n    type: cli_out\n    \
                     image: {{ from: \"{from}\" }}\n"
                )),
            )
            .unwrap();
            git(&root, &["add", "-A"]);
        };

        graph("@fonts/latin:0.1.0");
        cmd_update(&root, None).unwrap();
        let lock = read_store_lock(&root).unwrap().unwrap();
        let pins: Vec<(&str, &str, &str)> = lock
            .artifacts
            .iter()
            .map(|a| (a.kind.as_str(), a.project.as_str(), a.reference.as_str()))
            .collect();
        assert_eq!(pins, [("data", "fonts", "fonts/data/latin:0.1.0")]);
        let r = crate::data::reference("@fonts/latin:0.1.0")
            .unwrap()
            .unwrap();
        let pinned = crate::data::pinned(&root, &r).unwrap();
        assert_eq!(std::fs::read(&pinned.file).unwrap(), b"glyphs");
        assert_eq!(pinned.requires, ["font.atlas", "font.kern"]);

        graph("@fonts/latin:0.2.0");
        let e = cmd_update(&root, None).unwrap_err().to_string();
        assert!(e.contains("holds no `fonts/data/latin:0.2.0`"), "{e}");

        graph("@consumer/own:0.0.1");
        let e = cmd_update(&root, None).unwrap_err().to_string();
        assert!(e.contains("names an output this project publishes"), "{e}");
    }

    /// Append `text` to the consumer's `fluxor.toml` and restage.
    fn bind(root: &Path, text: &str) {
        let path = root.join("fluxor.toml");
        let mut toml = std::fs::read_to_string(&path).unwrap();
        toml.push_str(text);
        std::fs::write(&path, toml).unwrap();
        git(root, &["add", "-A"]);
    }

    /// A `[uses.stacks]` binding pins its stack from whichever project index
    /// publishes it — no `[dependencies]` entry, so none of the publisher's
    /// other artefacts — whether or not a graph uses it; removing it drops
    /// the pin.
    #[test]
    fn a_binding_pins_its_stack_without_a_dependency() {
        let _env = crate::oci_store::test_env_lock();
        let dir = tempfile::tempdir().unwrap();
        let store_dir = dir.path().join("store");
        let no_workspace = dir.path().join("no-workspace.toml");
        let _scope = crate::oci_store::EnvScope::set(&[
            ("FLUXOR_STORE", &store_dir),
            ("FLUXOR_WORKSPACE", &no_workspace),
        ]);
        let store = OciStore::open(&store_dir).unwrap();
        publish_stack(&store, "web", "web_files");
        publish_stack(&store, "web", "web_unused");
        let root = dir.path().join("consumer");
        std::fs::create_dir_all(&root).unwrap();
        consumer(&root, &[], Some("\"@file_server\""));

        // A graph's unbound name is refused at update, naming the graph.
        let e = cmd_update(&root, None).unwrap_err().to_string();
        assert!(
            e.contains("examples/g.yaml: include 'v' (`@file_server`): `file_server` is not bound"),
            "{e}"
        );
        assert!(read_store_lock(&root).unwrap().is_none(), "nothing written");

        // Bound: pinned from the one index publishing it, and nothing else
        // of that project's.
        bind(&root, "\n[uses.stacks]\nfile_server = \"web_files\"\n");
        let refs = references(&root).unwrap();
        assert!(refs.stacks.is_empty(), "{refs:?}");
        assert_eq!(
            refs.bound,
            [("file_server".to_string(), "web_files".to_string())].into()
        );
        cmd_update(&root, None).unwrap();
        let lock = read_store_lock(&root).unwrap().unwrap();
        let names: Vec<(&str, &str)> = lock
            .artifacts
            .iter()
            .map(|a| (a.kind.as_str(), a.name.as_str()))
            .collect();
        assert_eq!(names, [("stack", "web_files")], "{:?}", lock.artifacts);

        // A binding is a reference with no graph using it.
        consumer(&root, &[], None);
        bind(&root, "\n[uses.stacks]\nfile_server = \"web_files\"\n");
        assert_eq!(references(&root).unwrap().bound.len(), 1);

        // A binding to the project's own stack resolves to its file and is
        // not pinned; removing every binding drops the pin.
        std::fs::create_dir_all(root.join("packaging/stack")).unwrap();
        std::fs::write(
            root.join("packaging/stack/web_files.yaml"),
            "stack: web_files\n",
        )
        .unwrap();
        git(&root, &["add", "-A"]);
        assert!(references(&root).unwrap().bound.is_empty());
        cmd_update(&root, None).unwrap();
        let lock = read_store_lock(&root).unwrap().unwrap();
        assert!(lock.artifacts.is_empty(), "{:?}", lock.artifacts);
    }

    /// A name used only by a build-time asset is held to the rule an
    /// include's is: unbound, the update is refused naming the graph; bound,
    /// it is pinned like any binding.
    #[test]
    fn a_name_only_an_asset_builds_through_is_bound_and_pinned() {
        let _env = crate::oci_store::test_env_lock();
        let dir = tempfile::tempdir().unwrap();
        let store_dir = dir.path().join("store");
        let no_workspace = dir.path().join("no-workspace.toml");
        let _scope = crate::oci_store::EnvScope::set(&[
            ("FLUXOR_STORE", &store_dir),
            ("FLUXOR_WORKSPACE", &no_workspace),
        ]);
        let store = OciStore::open(&store_dir).unwrap();
        publish_stack(&store, "docs", "doc_pack");
        let root = dir.path().join("consumer");
        std::fs::create_dir_all(&root).unwrap();
        consumer(&root, &[], None);
        std::fs::write(
            root.join("examples/g.yaml"),
            crate::test_host::sub("target: $HOST\nassets:\n  - { name: page.doc, build: \"@packer\", from: page.html }\n\
             modules: []\n"),
        )
        .unwrap();
        git(&root, &["add", "-A"]);

        let e = cmd_update(&root, None).unwrap_err().to_string();
        assert!(
            e.contains(
                "examples/g.yaml: asset 'page.doc' (`build: @packer`): `packer` is not bound"
            ),
            "{e}"
        );
        assert!(read_store_lock(&root).unwrap().is_none(), "nothing written");

        bind(&root, "\n[uses.stacks]\npacker = \"doc_pack\"\n");
        assert_eq!(
            references(&root).unwrap().bound,
            [("packer".to_string(), "doc_pack".to_string())].into()
        );
        cmd_update(&root, None).unwrap();
        let lock = read_store_lock(&root).unwrap().unwrap();
        assert!(
            lock.artifacts
                .iter()
                .any(|a| a.kind == "stack" && a.name == "doc_pack"),
            "{:?}",
            lock.artifacts
        );
    }

    /// A binding naming a stack no index publishes, or more than one, is
    /// refused naming the binding, the stack and the projects.
    #[test]
    fn a_binding_no_index_or_several_publish_is_refused() {
        let _env = crate::oci_store::test_env_lock();
        let dir = tempfile::tempdir().unwrap();
        let store_dir = dir.path().join("store");
        let no_workspace = dir.path().join("no-workspace.toml");
        let _scope = crate::oci_store::EnvScope::set(&[
            ("FLUXOR_STORE", &store_dir),
            ("FLUXOR_WORKSPACE", &no_workspace),
        ]);
        let store = OciStore::open(&store_dir).unwrap();
        publish_stack(&store, "web", "web_files");
        let root = dir.path().join("consumer");
        std::fs::create_dir_all(&root).unwrap();
        consumer(&root, &[], None);
        bind(&root, "\n[uses.stacks]\nfile_server = \"ghost\"\n");
        let e = cmd_update(&root, None).unwrap_err().to_string();
        assert!(
            e.contains(
                "[uses.stacks] `file_server = \"ghost\"`: no project index in the store \
                        publishes stack 'ghost'"
            ),
            "{e}"
        );

        let index = vec![
            (
                "alpha".to_string(),
                vec![entry("stack", "alpha", "vol", None)],
            ),
            (
                "beta".to_string(),
                vec![entry("stack", "beta", "vol", None)],
            ),
        ];
        let e = find_bound(&index, "vol", &["store", "disk"])
            .unwrap_err()
            .to_string();
        assert!(
            e.contains(
                "`store = \"vol\"`, `disk = \"vol\"`: stack 'vol' is published by more \
                        than one project (alpha, beta)"
            ),
            "{e}"
        );
    }

    /// `fluxor update` holds the set it writes to one epoch, naming the
    /// binding an offending pin came from, and writes nothing.
    #[test]
    fn update_refuses_a_mixed_epoch_set_naming_the_binding() {
        let _env = crate::oci_store::test_env_lock();
        let dir = tempfile::tempdir().unwrap();
        let store_dir = dir.path().join("store");
        let no_workspace = dir.path().join("no-workspace.toml");
        let _scope = crate::oci_store::EnvScope::set(&[
            ("FLUXOR_STORE", &store_dir),
            ("FLUXOR_WORKSPACE", &no_workspace),
        ]);
        let store = OciStore::open(&store_dir).unwrap();
        publish_stack_at(&store, "storage", "vol", "00");
        publish_stack_at(&store, "web", "web_files", "11");
        let root = dir.path().join("consumer");
        std::fs::create_dir_all(&root).unwrap();
        consumer(&root, &["storage"], Some("vol"));
        bind(&root, "\n[uses.stacks]\nfile_server = \"web_files\"\n");
        let e = cmd_update(&root, None).unwrap_err().to_string();
        assert!(e.contains("mixed-epoch artifact set"), "{e}");
        assert!(
            e.contains("'web_files' (web, pinned for @file_server)"),
            "{e}"
        );
        assert!(read_store_lock(&root).unwrap().is_none(), "nothing written");
    }

    #[test]
    fn packages_run_by_name_are_declared_under_uses() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(
            root.join("fluxor.toml"),
            "[project]\nname = \"c\"\n\n[uses]\npackages = [\"object-store\", \"tool\"]\n",
        )
        .unwrap();
        // `tool` is the project's own applet: it resolves from packaging/.
        std::fs::create_dir_all(root.join("packaging/applet/tool")).unwrap();
        std::fs::write(
            root.join("packaging/applet/tool/workload.toml"),
            "[workload]\nname = \"tool\"\n",
        )
        .unwrap();
        assert_eq!(
            references(root).unwrap().packages,
            ["object-store".to_string()].into()
        );
        let index = vec![
            (
                "storage".to_string(),
                vec![entry("package", "storage", "object-store", None)],
            ),
            (
                "control".to_string(),
                vec![entry("stack", "control", "object-store", None)],
            ),
        ];
        assert_eq!(
            find_reference(&index, "package", "object-store")
                .unwrap()
                .project,
            "storage"
        );
    }

    /// A project nested in another's tree, versioned by that tree's shadow
    /// repository rather than a repository of its own, references what its
    /// own graphs include, and nothing of its enclosing project's.
    #[test]
    fn a_nested_project_versioned_by_an_enclosing_shadow_repo_references_its_graphs() {
        let dir = tempfile::tempdir().unwrap();
        let outer = dir.path().join("outer");
        let app = outer.join("examples/app");
        std::fs::create_dir_all(app.join("packaging/service/svc")).unwrap();
        std::fs::write(outer.join(".gitignore"), "/examples/app/\n").unwrap();
        std::fs::write(
            outer.join("outer.yaml"),
            crate::test_host::sub(
                "target: $HOST\ninclude:\n  - stack: outer_stack\n    as: o\nmodules: []\n",
            ),
        )
        .unwrap();
        std::fs::write(app.join(".fluxor"), "").unwrap();
        std::fs::write(
            app.join("fluxor.toml"),
            "[project]\nname = \"app\"\nversion = \"0.0.1\"\n",
        )
        .unwrap();
        std::fs::write(
            app.join(crate::test_host::sub("packaging/service/svc/$HOST.yaml")),
            crate::test_host::sub(
                "target: $HOST\ninclude:\n  - stack: vol\n    as: v\nmodules: []\n",
            ),
        )
        .unwrap();
        git(&outer, &["init", "-q"]);
        git(&outer, &["add", "-A"]);
        git(
            &outer,
            &["--git-dir", ".git-shadow", "--work-tree", ".", "init", "-q"],
        );
        git(
            &outer,
            &[
                "--git-dir",
                ".git-shadow",
                "--work-tree",
                ".",
                "add",
                "-f",
                "examples/app",
            ],
        );
        assert_eq!(references(&app).unwrap().stacks, ["vol".to_string()].into());
        assert_eq!(
            references(&outer).unwrap().stacks,
            ["outer_stack".to_string()].into()
        );
    }

    /// The catalog stamp is its digest and nothing else: a lock is
    /// committed by every machine, so it carries no one machine's layout
    /// (an install-root path), and an unknown field is refused rather than
    /// ignored.
    #[test]
    fn a_catalog_stamp_carries_a_digest_only() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            lockfile_path(dir.path()),
            "artifact = []\n\n[catalog]\ndigest = \"sha256:abc\"\n\
             source = \"/home/someone/checkout\"\n",
        )
        .unwrap();
        assert!(read_store_lock(dir.path()).is_err());

        let stamp = Catalog {
            digest: "sha256:abc".into(),
        };
        write_store_lock_stamped(dir.path(), &[], Some(stamp)).unwrap();
        let text = std::fs::read_to_string(lockfile_path(dir.path())).unwrap();
        assert!(text.contains("[catalog]"), "got:\n{text}");
        assert!(!text.contains("source ="), "got:\n{text}");
        assert_eq!(
            read_store_lock(dir.path())
                .unwrap()
                .unwrap()
                .catalog
                .unwrap()
                .digest,
            "sha256:abc"
        );
    }
}
