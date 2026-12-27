//! Sync — the one-path materialiser over the OCI store, behind
//! `fluxor sync` / `fluxor workspace publish`. Lib-only (the store
//! engine layering): the bin reaches it via
//! `fluxor_tools::store_sync`.
//!
//! One path: resolve (lockfile, `:latest` write-through for workspace
//! members) → verify blob digest → verify epoch → materialise — with
//! the lockfile written ONCE, after every artifact materialises
//! successfully, under the advisory lock held for the whole run. A
//! failed tree step must never leave a committed pin describing a tree
//! that doesn't exist.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::error::{Error, Result};
use crate::oci_store::{
    OciStore, RuntimePlacement, ANN_ABI_SURFACE, ANN_INPUT_DIGEST, ANN_REF_NAME, MT_FLUXOR_RUNTIME,
    MT_FLUXOR_SOURCE,
};
use crate::store_resolve::{
    read_manifest_layer_blob, read_pinned_manifest, read_store_lock, resolve_dependency,
    sort_entries, write_store_lock, Artifact,
};

/// Stamp file inside an extracted source tree, recording what the tree
/// was materialised from and what it held when it was written:
///
/// ```text
/// sha256:<artifact digest>      // which revision — matches fluxor.lock
/// content:<hex>                 // what the tree held — token-canonical
/// ```
///
/// The two lines answer different questions, and only the second is
/// checkable. `sha256:` names a revision — a claim about where the bytes came
/// from, which an edit inside the tree leaves standing, so on its own it lets
/// a consumer diverge from its own pin with nothing able to notice.
/// `content:` is the bytes themselves, recomputed from the tree on demand by
/// [`crate::store_publish::tree_content_digest`] with no store access and no
/// network, so a consumer can verify itself offline. It is the same
/// token-canonical walk the publisher hashes, so the value also equals the
/// artifact's published input digest.
///
/// A stamp carrying no `content:` line states nothing verifiable about the
/// tree, so the tree is treated as unverified and re-materialised. The reader
/// accepts the shorter shape rather than rejecting it: re-extraction is cheap
/// and leaves the tree correct either way.
const SYNC_STAMP: &str = ".fluxor-sync-stamp";

/// What a sync stamp records. `content` is `None` when the stamp carries no
/// content line, which makes the tree unverifiable rather than wrong.
#[derive(Debug, Clone)]
pub struct SyncStamp {
    pub digest: String,
    pub content: Option<String>,
}

/// Parse a stamp file. Line 1 is the artifact digest; a later `content:<hex>`
/// line carries the tree digest.
pub fn read_sync_stamp(tree: &Path) -> Option<SyncStamp> {
    let text = fs::read_to_string(tree.join(SYNC_STAMP)).ok()?;
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    let digest = lines.next()?.to_string();
    let content = lines.find_map(|l| l.strip_prefix("content:").map(str::to_string));
    Some(SyncStamp { digest, content })
}

/// What one `sync_project` run did (or, dry-run, would do).
#[derive(Debug, Default)]
pub struct SyncReport {
    /// The final pin set (written to the lockfile unless dry-run).
    pub entries: Vec<Artifact>,
    /// One line per materialised (or would-be-materialised) artifact.
    pub materialized: Vec<String>,
    /// Per-artifact staleness advisories (already printed; never block).
    pub warnings: Vec<String>,
    /// False on dry-run.
    pub lockfile_written: bool,
}

/// Workspace members as project-name → checkout-path. A member whose
/// `fluxor.toml` is unreadable contributes nothing: a broken dev-local
/// convenience must not fail an otherwise valid build.
fn member_projects() -> Result<BTreeMap<String, PathBuf>> {
    let mut out = BTreeMap::new();
    let Some(ws) = crate::workspace::load_workspace()? else {
        return Ok(out);
    };
    for member in &ws.workspace.members {
        if let Ok(Some(identity)) = crate::project::project_identity(member) {
            out.insert(identity.name, member.clone());
        }
    }
    Ok(out)
}

/// `wave/src/wave-common:0.0.3` → `wave/src/wave-common:latest`.
fn latest_form(reference: &str) -> String {
    match reference.rsplit_once(':') {
        Some((body, _ver)) => format!("{body}:latest"),
        None => format!("{reference}:latest"),
    }
}

/// Prefer recording the canonical (versioned) tag over `:latest` in
/// the lockfile: find another index descriptor holding the same digest
/// under the same tag body. Falls back to the `:latest` ref itself.
fn canonical_ref_for(store: &OciStore, digest: &str, latest_ref: &str) -> String {
    let body = latest_ref.rsplit_once(':').map(|(b, _)| b).unwrap_or("");
    if let Ok(index) = store.read_index() {
        for d in &index.manifests {
            if d.digest != digest {
                continue;
            }
            if let Some(r) = d.annotations.get(ANN_REF_NAME) {
                if !r.ends_with(":latest") && r.rsplit_once(':').map(|(b, _)| b) == Some(body) {
                    return r.clone();
                }
            }
        }
    }
    latest_ref.to_string()
}

/// The whole sync: resolve → epoch check → staleness advisory →
/// materialise → write the lockfile once. `dry_run` performs the
/// resolution and checks but touches neither the tree nor the
/// lockfile.
pub fn sync_project(project_root: &Path, dry_run: bool) -> Result<SyncReport> {
    let store = OciStore::open(crate::oci_store::store_root()?)?;
    let members = member_projects()?;
    // Advisory lock held for the WHOLE run (resolve → materialise →
    // write) so a concurrent update/pin can neither interleave nor be
    // clobbered.
    let _guard = crate::lockfile::lock_lockfile(project_root)?;

    // (b) Start from the lockfile; write-through `:latest` for
    // workspace members, keep everyone else's pins verbatim.
    let existing = read_store_lock(project_root)?
        .map(|l| l.artifacts)
        .unwrap_or_default();
    crate::store_resolve::check_module_pin_targets(&existing)?;
    let mut entries: Vec<Artifact> = Vec::new();
    for e in &existing {
        if let Some(member_path) = members.get(&e.project) {
            let latest = latest_form(&e.reference);
            let desc = store.resolve(&latest).map_err(|_| {
                Error::Config(format!(
                    "'{latest}' not published — run `fluxor publish` in {}",
                    member_path.display()
                ))
            })?;
            let mut ne = e.clone();
            ne.reference = canonical_ref_for(&store, &desc.digest, &latest);
            ne.digest = desc.digest;
            entries.push(ne);
        } else {
            entries.push(e.clone());
        }
    }
    // Missing-entry addition (the declared pinned-means-pinned
    // exception, made safe by the epoch check below): every artifact a
    // declared dependency publishes that the lockfile does not pin yet
    // resolves latest and is added, so an artifact a pinned project adds
    // later reaches its consumers. A pinned project keeps the module
    // ABIs its pins already cover; a project with no module pins takes
    // every ABI.
    let deps = crate::project::dependencies(project_root).map_err(Error::Config)?;
    for dep in &deps {
        let pinned: Vec<&Artifact> = entries.iter().filter(|e| e.project == dep.name).collect();
        if !pinned.is_empty() && !crate::store_resolve::dependency_published(&store, &dep.name) {
            continue;
        }
        let abis: BTreeSet<String> = pinned
            .iter()
            .filter(|e| e.kind == "module")
            .filter_map(|e| e.target.clone())
            .collect();
        let held: BTreeSet<(String, String, Option<String>)> = pinned
            .iter()
            .map(|e| (e.kind.clone(), e.name.clone(), e.target.clone()))
            .collect();
        let offered = resolve_dependency(&store, &dep.name, (!abis.is_empty()).then_some(&abis))?;
        entries.extend(
            offered
                .into_iter()
                .filter(|a| !held.contains(&(a.kind.clone(), a.name.clone(), a.target.clone()))),
        );
    }
    sort_entries(&mut entries);

    // (c) Epoch rules over the whole resolved set.
    crate::store_resolve::check_epoch(&entries, &store, &members)?;

    // (d) Per-artifact staleness advisory for live members — warn,
    // never block.
    let warnings = staleness_advisories(&store, &entries, &members)?;
    for w in &warnings {
        eprintln!("{w}");
    }

    // (e) Materialise every artifact; (f) only then write the
    // lockfile, still under the guard taken at entry.
    let mut report = SyncReport {
        entries: entries.clone(),
        warnings,
        ..SyncReport::default()
    };
    for e in &entries {
        if dry_run {
            report.materialized.push(format!(
                "would materialise {} '{}' ({})",
                e.kind, e.name, e.digest
            ));
        } else {
            report
                .materialized
                .push(materialize_artifact(&store, project_root, e)?);
        }
    }
    if !dry_run {
        write_store_lock(project_root, &entries)?;
        report.lockfile_written = true;
    }
    Ok(report)
}

/// Compare each live member's current inputs against its published
/// artifacts. Exact on both sides; wording claims only what was
/// measured. Modules and sources compare input digests; runtimes
/// compare the published binary against the member's build output,
/// which is the same question asked directly.
fn staleness_advisories(
    store: &OciStore,
    entries: &[Artifact],
    members: &BTreeMap<String, PathBuf>,
) -> Result<Vec<String>> {
    let mut warnings = Vec::new();
    let mut member_digests: BTreeMap<&str, BTreeMap<String, String>> = BTreeMap::new();
    for e in entries {
        let Some(member_path) = members.get(&e.project) else {
            continue;
        };
        if e.kind == "runtime" {
            if runtime_differs_from_build(store, e, member_path)? {
                warnings.push(format!(
                    "warning: runtime '{}' differs from the build on disk ({}) \
                     — run `fluxor publish`",
                    e.name, e.project
                ));
            }
            continue;
        }
        if e.kind != "module" && e.kind != "source" {
            continue;
        }
        let annotations = read_pinned_manifest(store, e)?.annotations;
        let current = match member_digests.entry(e.project.as_str()) {
            std::collections::btree_map::Entry::Occupied(o) => o.into_mut(),
            std::collections::btree_map::Entry::Vacant(v) => {
                // The comparison reads the member's working tree, which may
                // hold work in progress; an advisory it cannot make is said
                // so, and the build goes on with the published pins.
                match crate::store_publish::project_input_digests(member_path) {
                    Ok(d) => v.insert(d),
                    Err(err) => {
                        warnings.push(format!(
                            "warning: cannot compare {} with its checkout {} ({err}); \
                             building against what it published",
                            e.project,
                            member_path.display()
                        ));
                        v.insert(BTreeMap::new())
                    }
                }
            }
        };
        if let (Some(published), Some(now)) =
            (annotations.get(ANN_INPUT_DIGEST), current.get(&e.name))
        {
            if published != now {
                warnings.push(format!(
                    "warning: {} '{}' inputs changed since publish ({})",
                    e.kind, e.name, e.project
                ));
            }
        }
    }
    Ok(warnings)
}

/// True when the member has a built binary for this runtime and its
/// content differs from the published one. Absent build output is not
/// a difference — after `make clean` there is nothing to compare.
fn runtime_differs_from_build(store: &OciStore, e: &Artifact, member: &Path) -> Result<bool> {
    let (Some(target), Some(published)) = (e.target.as_deref(), runtime_layer_digest(store, e)?)
    else {
        return Ok(false);
    };
    let placement = RuntimePlacement::of(&read_pinned_manifest(store, e)?.annotations);
    let bin = placement.path(member, target, &e.name);
    let Ok(bytes) = fs::read(&bin) else {
        return Ok(false);
    };
    Ok(crate::oci_store::sha256_hex_prefixed(&bytes) != published)
}

fn runtime_layer_digest(store: &OciStore, e: &Artifact) -> Result<Option<String>> {
    Ok(read_pinned_manifest(store, e)?
        .layers
        .into_iter()
        .find(|l| l.media_type == MT_FLUXOR_RUNTIME)
        .map(|l| l.digest))
}

// ── Materialisation ───────────────────────────────────────────────────

/// `value` as one path component: a name or target taken from a lockfile
/// entry or a package's `workload.json` becomes a directory or file name
/// under the project tree, so it may hold no separator and cannot be `.`,
/// `..` or empty.
fn path_component<'a>(what: &str, value: &'a str) -> Result<&'a str> {
    if value.is_empty()
        || value == "."
        || value == ".."
        || value.bytes().any(|b| b == b'/' || b == b'\\' || b == 0)
    {
        return Err(Error::Config(format!(
            "{what} {value:?} is not a single path component — refusing to materialise it"
        )));
    }
    Ok(value)
}

fn missing_layer_err(e: &Artifact) -> Error {
    Error::Config(format!(
        "artifact '{}' ({}) has no payload layer — corrupt manifest",
        e.name, e.digest
    ))
}

/// Materialise one lockfile entry into the project tree. Every write
/// verifies blob bytes against their digest (via `read_blob`).
pub(crate) fn materialize_artifact(
    store: &OciStore,
    project_root: &Path,
    e: &Artifact,
) -> Result<String> {
    match e.kind.as_str() {
        "module" => {
            let manifest = read_pinned_manifest(store, e)?;
            let layer = manifest
                .layers
                .iter()
                .find(|l| l.media_type == crate::oci_store::MT_FLUXOR_MODULE)
                .ok_or_else(|| missing_layer_err(e))?;
            let bytes = read_manifest_layer_blob(store, &e.name, &e.digest, &layer.digest)?;
            let target = e
                .target
                .as_deref()
                .ok_or_else(|| Error::Config(format!("module '{}' pin has no target", e.name)))?;
            let dest = project_root
                .join("target/fluxor")
                .join(path_component("module target", target)?)
                .join("modules")
                .join(format!("{}.fmod", path_component("module name", &e.name)?));
            if !file_matches(&dest, &bytes) {
                write_file_atomic(&dest, &bytes, false)?;
            }
            Ok(format!("module {} → {}", e.name, dest.display()))
        }
        "source" => {
            let manifest = read_pinned_manifest(store, e)?;
            let layer = manifest
                .layers
                .iter()
                .find(|l| l.media_type == MT_FLUXOR_SOURCE)
                .ok_or_else(|| missing_layer_err(e))?;
            let dest = project_root
                .join("target/fluxor")
                .join(path_component("source name", &e.name)?);
            // Skip only when the stamp names this revision AND the tree
            // still holds the bytes that revision published. Re-extraction
            // is the one thing that puts an edited tree right, so gating it
            // on the revision alone would make an edited tree permanent:
            // the stamp still names the pinned revision, and every sync
            // after the edit short-circuits on that.
            if let Some(stamp) = read_sync_stamp(&dest) {
                if stamp.digest == e.digest
                    && stamp.content.as_deref()
                        == Some(crate::store_publish::tree_content_digest(&dest)?.as_str())
                {
                    return Ok(format!("source {} up to date ({})", e.name, dest.display()));
                }
            }
            let tar = read_manifest_layer_blob(store, &e.name, &e.digest, &layer.digest)?;
            extract_tree_atomic(&tar, &dest, &e.digest)?;
            Ok(format!("source {} → {}", e.name, dest.display()))
        }
        "runtime" => {
            let manifest = read_pinned_manifest(store, e)?;
            let layer = manifest
                .layers
                .iter()
                .find(|l| l.media_type == MT_FLUXOR_RUNTIME)
                .ok_or_else(|| missing_layer_err(e))?;
            let bytes = read_manifest_layer_blob(store, &e.name, &e.digest, &layer.digest)?;
            let target = e
                .target
                .as_deref()
                .ok_or_else(|| Error::Config(format!("runtime '{}' pin has no target", e.name)))?;
            let dest = RuntimePlacement::of(&manifest.annotations).path(
                project_root,
                path_component("runtime target", target)?,
                path_component("runtime name", &e.name)?,
            );
            if !file_matches(&dest, &bytes) {
                write_file_atomic(&dest, &bytes, true)?;
            }
            Ok(format!("runtime {} → {}", e.name, dest.display()))
        }
        "package" => materialize_package(
            store,
            e,
            &package_dir(project_root, path_component("package name", &e.name)?),
        ),
        // A stack is read from the store by the build that includes it;
        // sync proves its layers are present and intact.
        "stack" => {
            let pinned = crate::stack::read_pinned(store, e)?;
            Ok(format!(
                "stack {} ({} module reference(s); included from the store)",
                e.name,
                pinned.modules.len()
            ))
        }
        // A published output is read from the store by the build that
        // names it; sync proves its bytes are present and intact.
        crate::data::KIND => {
            let pinned = crate::data::read(store, e)?;
            Ok(format!(
                "output {} ({}; read from the store)",
                e.reference,
                if pinned.requires.is_empty() {
                    "requires nothing".to_string()
                } else {
                    format!("requires {}", pinned.requires.join(", "))
                }
            ))
        }
        other => Err(Error::Config(format!(
            "artifact '{}' has kind '{other}', which sync does not know how to materialise",
            e.name
        ))),
    }
}

/// Where a pinned package materialises: `target/fluxor/packages/<name>/`.
pub fn package_dir(project_root: &Path, name: &str) -> PathBuf {
    project_root.join("target/fluxor/packages").join(name)
}

/// Materialise one pinned package into `dest`, its process host
/// implementations flat and its pages under their target's name:
///
/// ```text
/// <dest>/workload.json  graph.yaml  resources.json
/// <dest>/modules/<module>.fmod      # every module the graphs pin
/// <dest>/wasm/graph.<i>.yaml  resources.<i>.json  stack.file_server.yaml
/// <dest>/wasm/assets.<i>/<name>     # every asset its steps built
/// <dest>/wasm/modules/              # every module the pages pin
/// <dest>/wasm/host-modules/         # every module their server pins
/// <dest>/.fluxor-sync-stamp         # artifact digest + content digest
/// ```
///
/// A package whose process host target has several implementations (an
/// applet's verbs) carries `graph.<i>.yaml` and `resources.<i>.json` for
/// each instead ([`crate::workload::implementation_files`]).
///
/// Every layer is read through `read_blob`, which hashes it against its
/// layer digest, and is then held to `workload.json`: each graph, resource
/// profile, stack and asset must be the bytes its implementation pins, and each
/// module the bytes its module reference pins. A run launches from
/// exactly these files, so a package is never paired with modules other than
/// the ones it was published with. Skipped when the stamp names this
/// artifact and the tree still holds the bytes it was written with.
pub fn materialize_package(store: &OciStore, e: &Artifact, dest: &Path) -> Result<String> {
    use crate::oci_store::{
        sha256_hex_prefixed, MT_FLUXOR_DATA, MT_FLUXOR_GRAPH, MT_FLUXOR_MODULE,
        MT_FLUXOR_RESOURCES, MT_FLUXOR_STACK, MT_FLUXOR_WORKLOAD,
    };
    if let Some(stamp) = read_sync_stamp(dest) {
        if stamp.digest == e.digest
            && carries_module_manifests(&dest.join("modules"))
            && stamp.content.as_deref()
                == Some(crate::store_publish::tree_content_digest(dest)?.as_str())
        {
            return Ok(format!(
                "package {} up to date ({})",
                e.name,
                dest.display()
            ));
        }
    }
    let manifest = read_pinned_manifest(store, e)?;
    // A layer by media type and the file name it carries: the one titled
    // so, else, for a target's one implementation, the first of its type.
    let layer = |mt: &str, title: &str| -> Result<Vec<u8>> {
        let of_type = || manifest.layers.iter().filter(|l| l.media_type == mt);
        let titled = |l: &&crate::oci_store::Descriptor| {
            l.annotations
                .get(crate::oci_store::ANN_TITLE)
                .map(String::as_str)
                == Some(title)
        };
        let plain = matches!(title, "workload.json" | "graph.yaml" | "resources.json");
        let l = of_type()
            .find(titled)
            .or_else(|| of_type().next().filter(|_| plain))
            .ok_or_else(|| missing_layer_err(e))?;
        read_manifest_layer_blob(store, &e.name, &e.digest, &l.digest)
    };
    let workload_json = layer(MT_FLUXOR_WORKLOAD, "workload.json")?;
    let workload =
        crate::workload::parse_manifest(std::str::from_utf8(&workload_json).map_err(|err| {
            Error::Config(format!(
                "workload package '{}': workload.json: {err}",
                e.name
            ))
        })?)
        .map_err(|err| Error::Config(format!("workload package '{}': {err}", e.name)))?;
    // Every implementation of the first process host target it names, flat
    // here; and every page, under its own target's name, as an emitted
    // package carries it.
    let target = workload
        .implementations
        .iter()
        .find(|i| crate::target::is_process_family(&i.target.family))
        .map(|i| &i.target);
    let imps: Vec<(usize, &crate::workload::Implementation)> = workload
        .implementations
        .iter()
        .enumerate()
        .filter(|(_, i)| i.page_host.is_some() || Some(&i.target) == target)
        .collect();
    if imps.is_empty() {
        return Err(Error::Config(format!(
            "workload package '{}' has no process host implementation or page to materialise",
            e.name
        )));
    }
    let mut documents: Vec<(PathBuf, Vec<u8>)> = Vec::new();
    // Each modules directory, and what goes in it.
    let mut pinned_modules: Vec<(PathBuf, &crate::workload::ModuleRef)> = Vec::new();
    for (i, imp) in &imps {
        let dir = match imp.page_host {
            Some(_) => PathBuf::from(crate::target::PAGE_FAMILY),
            None => PathBuf::new(),
        };
        let (graph, resources) = crate::workload::implementation_files(&workload, *i);
        let mut files = vec![
            (MT_FLUXOR_GRAPH, graph, &imp.graph.digest),
            (MT_FLUXOR_RESOURCES, resources, &imp.resources.digest),
        ];
        // Each stack it pins, by its file's title.
        files.extend(imp.build_stacks.iter().map(|bs| {
            (
                MT_FLUXOR_STACK,
                crate::workload::build_stack_file(&bs.binding),
                &bs.digest,
            )
        }));
        // Each built asset it carries. Its name is the publisher's, and
        // becomes a file's.
        for a in &imp.assets {
            path_component(
                &format!("workload package '{}' asset name", e.name),
                &a.name,
            )?;
            files.push((
                MT_FLUXOR_DATA,
                crate::workload::asset_file(*i, &a.name),
                &a.digest,
            ));
        }
        for (mt, file, pinned) in files {
            let at = dir.join(&file);
            if documents.iter().any(|(n, _)| *n == at) {
                continue;
            }
            let bytes = layer(mt, &file)?;
            let actual = sha256_hex_prefixed(&bytes);
            if &actual != pinned {
                return Err(Error::Config(format!(
                    "workload package '{}': the {file} layer is {actual} but workload.json pins \
                     {pinned}",
                    e.name
                )));
            }
            documents.push((at, bytes));
        }
        let served = imp.page_host.iter().flat_map(|h| {
            h.modules
                .iter()
                .map(|m| (crate::workload::PAGE_HOST_MODULES, m))
        });
        for (sub, m) in imp.modules.iter().map(|m| ("modules", m)).chain(served) {
            path_component(
                &format!("workload package '{}' module name", e.name),
                &m.name,
            )?;
            let at = dir.join(sub);
            if !pinned_modules
                .iter()
                .any(|(d, o)| *d == at && o.name == m.name)
            {
                pinned_modules.push((at, m));
            }
        }
    }
    // Each module carries the manifest it was published with: a package's
    // modules are published artefacts (its publish refuses one that is
    // not), found by the digest of their bytes, so a launch of the package
    // resolves them from the package alone.
    let digests: Vec<&str> = pinned_modules
        .iter()
        .map(|(_, m)| m.digest.as_str())
        .collect();
    let found = store.module_manifests_by_fmod(&digests)?;
    let mut modules: Vec<(PathBuf, Vec<u8>)> = Vec::new();
    for (dir, m) in &pinned_modules {
        let l = manifest
            .layers
            .iter()
            .find(|l| l.media_type == MT_FLUXOR_MODULE && l.digest == m.digest)
            .ok_or_else(|| {
                Error::Config(format!(
                    "workload package '{}' pins module '{}' at {} but carries no layer with that digest",
                    e.name, m.name, m.digest
                ))
            })?;
        let text = found.get(&m.digest).ok_or_else(|| {
            Error::Config(format!(
                "workload package '{}' pins module '{}' at {}, and no module artefact in the \
                 store carries those bytes, so its manifest cannot be materialised with it — \
                 publish the module (`fluxor publish`) and sync again",
                e.name, m.name, m.digest
            ))
        })?;
        modules.push((
            dir.join(format!("{}.fmod", m.name)),
            read_manifest_layer_blob(store, &e.name, &e.digest, &l.digest)?,
        ));
        modules.push((
            dir.join(format!(
                "{}.{}",
                m.name,
                crate::module_resolver::PACKAGED_MANIFEST_EXT
            )),
            text.clone(),
        ));
    }
    install_tree_atomic(dest, &e.digest, |tmp| {
        fs::write(tmp.join("workload.json"), &workload_json)?;
        // A package without a module still has the directory it looks in.
        fs::create_dir_all(tmp.join("modules"))?;
        for (file, bytes) in documents.iter().chain(&modules) {
            let at = tmp.join(file);
            if let Some(dir) = at.parent() {
                fs::create_dir_all(dir)?;
            }
            fs::write(at, bytes)?;
        }
        Ok(())
    })?;
    Ok(format!(
        "package {} ({} module(s)) → {}",
        e.name,
        pinned_modules.len(),
        dest.display()
    ))
}

/// Whether every `.fmod` in a materialised package's `modules/` has its
/// manifest beside it.
fn carries_module_manifests(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return true;
    };
    entries.flatten().all(|e| {
        let p = e.path();
        p.extension().is_none_or(|x| x != "fmod")
            || p.with_extension(crate::module_resolver::PACKAGED_MANIFEST_EXT)
                .is_file()
    })
}

/// Materialise the package `fluxor.lock` pins under `name`, if it pins one,
/// and return its directory. Replays the pin; never re-resolves a tag.
pub fn ensure_package(project_root: &Path, name: &str) -> Result<Option<PathBuf>> {
    let Some(lock) = read_store_lock(project_root)? else {
        return Ok(None);
    };
    let Some(e) = lock
        .artifacts
        .iter()
        .find(|a| a.kind == "package" && a.name == name)
    else {
        return Ok(None);
    };
    let store = OciStore::open(crate::oci_store::store_root()?)?;
    let dest = package_dir(project_root, path_component("package name", name)?);
    materialize_package(&store, e, &dest)?;
    Ok(Some(dest))
}

/// The package names `fluxor.lock` pins, for messages that list them.
pub fn pinned_packages(project_root: &Path) -> Vec<String> {
    read_store_lock(project_root)
        .ok()
        .flatten()
        .map(|l| {
            l.artifacts
                .into_iter()
                .filter(|a| a.kind == "package")
                .map(|a| a.name)
                .collect()
        })
        .unwrap_or_default()
}

fn file_matches(path: &Path, bytes: &[u8]) -> bool {
    fs::read(path)
        .map(|on_disk| on_disk == bytes)
        .unwrap_or(false)
}

/// Write `bytes` to `path` through a file beside it renamed into place: a
/// reader never sees a partial file, and a process that has `path` open or
/// mapped keeps the bytes it opened.
pub fn write_file_atomic(path: &Path, bytes: &[u8], executable: bool) -> Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| Error::Config(format!("no parent dir for {}", path.display())))?;
    fs::create_dir_all(dir)?;
    // One temporary name per write, so two writers of one path in a process
    // (concurrent builds of one asset key) never share it.
    static WRITES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".tmp.{}.{}.{}",
        std::process::id(),
        WRITES.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        path.file_name().unwrap_or_default().to_string_lossy()
    ));
    fs::write(&tmp, bytes)?;
    #[cfg(unix)]
    if executable {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755))?;
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    Ok(())
}

/// Extract a canonical (plain ustar, uncompressed) tar into `dest`,
/// via temp dir + atomic swap (see [`install_tree_atomic`]).
fn extract_tree_atomic(tar: &[u8], dest: &Path, digest: &str) -> Result<()> {
    install_tree_atomic(dest, digest, |tmp| extract_ustar(tar, tmp))
}

/// Build a tree in a temp dir beside `dest` with `fill`, stamp it with the
/// artifact digest and the tree's content digest, then swap it into place,
/// so a completed `dest` always carries its stamp and a failed fill leaves
/// the previous tree standing.
fn install_tree_atomic(
    dest: &Path,
    digest: &str,
    fill: impl FnOnce(&Path) -> Result<()>,
) -> Result<()> {
    let parent = dest
        .parent()
        .ok_or_else(|| Error::Config(format!("no parent dir for {}", dest.display())))?;
    fs::create_dir_all(parent)?;
    let base = dest.file_name().unwrap_or_default().to_string_lossy();
    // The build directory is private to this call (process and sequence
    // number), so concurrent fills never share one; the swap below is
    // serialised by the lock.
    static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = parent.join(format!(".sync-tmp-{base}-{}-{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp)?;
    if let Err(err) = fill(&tmp) {
        let _ = fs::remove_dir_all(&tmp);
        return Err(err);
    }
    // Digest the tree before the stamp joins it (dotfiles are skipped by
    // `collect_tree`, so the order is belt-and-braces rather than load-bearing).
    let content = crate::store_publish::tree_content_digest(&tmp)?;
    fs::write(
        tmp.join(SYNC_STAMP),
        format!("{digest}\ncontent:{content}\n"),
    )?;
    // Two processes materialising the same destination (a `run` beside a
    // `sync` in a shared checkout) take turns: the second finds the first's
    // identical tree in place and leaves it alone rather than racing the
    // swap. The lock is advisory and dies with its holder, so a crash
    // strands no lock; the lock file itself stays, empty.
    let lock_path = parent.join(format!(".sync-lock-{base}"));
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&lock_path)?;
    lock.lock()
        .map_err(|e| Error::Config(format!("lock {}: {e}", lock_path.display())))?;
    if let Some(stamp) = read_sync_stamp(dest) {
        if stamp.digest == digest
            && stamp.content.as_deref() == Some(content.as_str())
            && crate::store_publish::tree_content_digest(dest)? == content
        {
            let _ = fs::remove_dir_all(&tmp);
            return Ok(());
        }
    }
    // Under the lock, so one name serves every process, and a displaced
    // tree a crashed swap left behind is cleared by the next one.
    let old = parent.join(format!(".sync-old-{base}"));
    let _ = fs::remove_dir_all(&old);
    if dest.exists() {
        if let Err(err) = fs::rename(dest, &old) {
            let _ = fs::remove_dir_all(&tmp);
            return Err(err.into());
        }
    }
    if let Err(err) = fs::rename(&tmp, dest) {
        // Best-effort rollback of the displaced tree.
        let _ = fs::rename(&old, dest);
        let _ = fs::remove_dir_all(&tmp);
        return Err(err.into());
    }
    let _ = fs::remove_dir_all(&old);
    Ok(())
}

/// Minimal ustar reader matching `canonical_tar`'s writer: regular
/// files only, clean relative paths, uncompressed. Absolute paths, `.` and
/// `..` components, a path that appears twice and a size field that is not
/// plain octal are rejected; archive mode/owner bits are ignored.
fn extract_ustar(tar: &[u8], dest: &Path) -> Result<()> {
    let mut off = 0usize;
    let mut seen: BTreeSet<String> = BTreeSet::new();
    while off + 512 <= tar.len() {
        let hdr = &tar[off..off + 512];
        if hdr.iter().all(|&b| b == 0) {
            break; // terminator
        }
        let name = header_str(&hdr[0..100]);
        let prefix = header_str(&hdr[345..500]);
        let size = octal_field(&hdr[124..136])?;
        let typeflag = hdr[156];
        off += 512;
        let end = off
            .checked_add(size)
            .ok_or_else(|| Error::Config("tar entry size overflows".into()))?;
        let data = tar
            .get(off..end)
            .ok_or_else(|| Error::Config("truncated tar archive".into()))?;
        off = end.saturating_add((512 - size % 512) % 512);
        if typeflag != b'0' && typeflag != 0 {
            return Err(Error::Config(format!(
                "tar entry '{name}' is not a regular file (type {typeflag:#x}) — \
                 canonical source tars carry regular files only"
            )));
        }
        let path = if prefix.is_empty() {
            name.to_string()
        } else {
            format!("{prefix}/{name}")
        };
        if path.starts_with('/')
            || path
                .split('/')
                .any(|c| c.is_empty() || c == "." || c == "..")
        {
            return Err(Error::Config(format!(
                "tar entry has unsafe path {path:?} — refusing"
            )));
        }
        if !seen.insert(path.clone()) {
            return Err(Error::Config(format!(
                "tar entry {path:?} appears twice — refusing"
            )));
        }
        let out = dest.join(&path);
        if let Some(dir) = out.parent() {
            fs::create_dir_all(dir)?;
        }
        fs::write(&out, data)?;
    }
    Ok(())
}

fn header_str(field: &[u8]) -> &str {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    std::str::from_utf8(&field[..end]).unwrap_or("")
}

/// A NUL- or space-terminated octal number. Anything else (a base-256
/// size, stray bytes) is an error rather than a size of zero, which would
/// read the entry's data as the next header.
fn octal_field(field: &[u8]) -> Result<usize> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    let digits = field[..end].trim_ascii();
    if digits.is_empty() {
        return Ok(0);
    }
    let bad = || {
        Error::Config(format!(
            "bad tar size field {:?}",
            String::from_utf8_lossy(field)
        ))
    };
    if !digits.iter().all(|b| (b'0'..=b'7').contains(b)) {
        return Err(bad());
    }
    std::str::from_utf8(digits)
        .ok()
        .and_then(|s| usize::from_str_radix(s, 8).ok())
        .ok_or_else(bad)
}

// ── ensure_synced ─────────────────────────────────────────────────────

/// Replay the lockfile digests only — never re-resolving a tag. The
/// pre-flight other commands call before consuming the synced tree.
pub fn ensure_synced(project_root: &Path) -> Result<Vec<String>> {
    let entries = read_store_lock(project_root)?
        .map(|l| l.artifacts)
        .unwrap_or_default();
    crate::store_resolve::refuse_own_pins(project_root, &entries)?;
    crate::store_resolve::check_module_pin_targets(&entries)?;
    let deps = crate::project::dependencies(project_root).map_err(Error::Config)?;
    for dep in &deps {
        if !entries.iter().any(|e| e.project == dep.name) {
            return Err(Error::Config(format!(
                "dependency '{}' has no lockfile entry — run `fluxor sync`",
                dep.name
            )));
        }
    }
    if entries.is_empty() {
        return Ok(Vec::new());
    }
    let store = OciStore::open(crate::oci_store::store_root()?)?;
    let mut done = Vec::new();
    for e in &entries {
        done.push(materialize_artifact(&store, project_root, e)?);
    }
    Ok(done)
}

// ── workspace publish ─────────────────────────────────────────────────

/// One member's outcome in a `workspace publish` run.
#[derive(Debug)]
pub enum MemberOutcome {
    /// Published artifacts all match current input digests.
    UpToDate,
    /// Dirty artifacts found; dry-run reported without acting.
    WouldPublish(Vec<String>),
    /// Built (when it owns modules) and published.
    Published(Vec<String>),
}

/// `fluxor workspace publish`: for every workspace member
/// whose input digests differ from its published artifacts, run that
/// member's module build and publish it — topologically ordered by the
/// members' checkout-side `fluxor.toml` dependency declarations. Abort
/// at the first member failure; the already-published topological
/// prefix stands.
///
/// Members are never cargo-built here: runtimes/CLI binaries are
/// published as found (consistent with `publish_project_to_store`'s
/// skip-if-unbuilt behaviour).
pub fn workspace_publish(dry_run: bool) -> Result<Vec<(String, MemberOutcome)>> {
    let Some(ws) = crate::workspace::load_workspace()? else {
        return Err(Error::Config(
            "no workspace (~/.fluxor/workspace.toml) — `workspace publish` needs live members"
                .into(),
        ));
    };
    let mut members: Vec<(String, PathBuf)> = Vec::new();
    for path in &ws.workspace.members {
        // A member without a parseable `[project]` table is a
        // pre-adoption checkout (listed in the workspace ahead of its
        // fluxor.toml). It cannot be named, ordered, or published, so
        // it is skipped with an advisory; the run continues. A member
        // that parses but later fails to build/publish still aborts.
        let identity = match crate::project::project_identity(path) {
            Ok(Some(identity)) => identity,
            Ok(None) | Err(_) => {
                println!(
                    "workspace publish: {} — no fluxor.toml [project] — \
                     pre-adoption member, skipped",
                    path.display()
                );
                continue;
            }
        };
        members.push((identity.name, path.clone()));
    }
    let order = topo_order(&members)?;

    let store = OciStore::open(crate::oci_store::store_root()?)?;
    let current_root = crate::project::root();
    let mut outcomes = Vec::new();
    for (name, path) in order {
        let current = crate::store_publish::project_input_digests(&path)?;
        let published = published_artifacts(&store, &name)?;
        let epoch = current_epoch_hex();
        // Epoch drift counts as dirty here even when sources are
        // untouched: the published artifact carries a stale epoch
        // annotation, and only a rebuild + restage can refresh it.
        let dirty: Vec<String> = stale_artifacts(&current, &epoch, published.as_ref())
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        if dirty.is_empty() && published.is_some() {
            outcomes.push((name, MemberOutcome::UpToDate));
            continue;
        }
        if dry_run {
            outcomes.push((name, MemberOutcome::WouldPublish(dirty)));
            continue;
        }
        // Materialise this member's dependencies BEFORE building it.
        //
        // Without this an ABI-surface move cannot proceed: the member still
        // holds the prior SDK under `target/fluxor/`, compiles against
        // it, and the freshly built module embeds the OLD surface digest —
        // which packaging then rejects with "compiled against a different
        // ABI surface", in a member nobody edited. Topological order is what
        // makes syncing here safe: every dependency has already been
        // published at the current epoch by the time we reach a dependent,
        // so the mixed-epoch guard cannot trip.
        //
        // Best effort by intent, not by accident: a member that cannot
        // resolve (a pre-adoption checkout, or one whose deps this workspace
        // does not own) is left to the build below to succeed or fail on its
        // own terms. Refusing here would make `workspace publish` stricter
        // than the build it is about to run.
        if let Err(e) = sync_project(&path, false) {
            println!("workspace publish: {name} — sync skipped ({e})");
        }
        // Build the member's modules when it owns any. Errors abort
        // the run — the published topological prefix stands.
        if !crate::modules_build::list(&path)?.is_empty() {
            build_member(&name, &path, &current_root)?;
        }
        // Its sync may have moved the lock: the member publishes only once
        // that is committed too.
        crate::store_publish::require_clean_tree(&path)?;
        let tags = crate::store_publish::publish_project_to_store(&path, &[], false)?;
        outcomes.push((name, MemberOutcome::Published(tags)));
    }
    Ok(outcomes)
}

/// What one published artifact records about how it was built: the
/// token-canonical digest of its own inputs, and the ABI-surface epoch
/// it was compiled against. The two answer different questions —
/// "must this be rebuilt?" and "is this admissible here?" — so they are
/// carried and compared separately.
#[derive(Debug, Clone, Default)]
struct PublishedArtifact {
    input_digest: Option<String>,
    epoch: Option<String>,
}

/// Published build state from `<project>/meta:latest`, every child of
/// each artifact name (a module has one per ABI shelf); `None` when the
/// project has never been published.
fn published_artifacts(
    store: &OciStore,
    project: &str,
) -> Result<Option<BTreeMap<String, Vec<PublishedArtifact>>>> {
    let Ok(desc) = store.resolve(&format!("{project}/meta:latest")) else {
        return Ok(None);
    };
    let bytes = store.read_blob(&desc.digest)?;
    let idx: crate::oci_store::ImageIndex = serde_json::from_slice(&bytes)
        .map_err(|e| Error::Config(format!("corrupt project index {}: {e}", desc.digest)))?;
    index_artifacts(&idx).map(Some)
}

/// The artifacts of a project index whose sources staleness compares, by
/// name. A stack and a published output are left out: neither carries a
/// digest of the project's sources, and either may share a module's name
/// (a build step's stack is usually named for its module), so counting it
/// would report that module stale however often it is published.
fn index_artifacts(
    idx: &crate::oci_store::ImageIndex,
) -> Result<BTreeMap<String, Vec<PublishedArtifact>>> {
    let mut out = BTreeMap::new();
    for child in &idx.manifests {
        let Some(a) = crate::store_resolve::artifact_from_descriptor(child)? else {
            continue;
        };
        if a.kind == "stack" || a.kind == crate::data::KIND {
            continue;
        }
        out.entry(a.name)
            .or_insert_with(Vec::new)
            .push(PublishedArtifact {
                input_digest: child.annotations.get(ANN_INPUT_DIGEST).cloned(),
                epoch: child.annotations.get(ANN_ABI_SURFACE).cloned(),
            });
    }
    Ok(out)
}

/// Why one artifact is not current against what is published.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StaleReason {
    /// Never published.
    Absent,
    /// The artifact's own sources moved.
    Inputs,
    /// The sources are unchanged, but the artifact was compiled against a
    /// different ABI surface than this checkout presents. It must be
    /// rebuilt and restaged to carry a current epoch, but nothing about
    /// the module itself was edited — worth saying separately, because a
    /// whole project reporting this means one surface edit, not N module
    /// edits.
    Epoch,
}

impl StaleReason {
    const fn label(self) -> &'static str {
        match self {
            Self::Absent => "unpublished",
            Self::Inputs => "sources changed",
            Self::Epoch => "ABI surface moved",
        }
    }
}

/// Compare a checkout's current artifact inputs against what is
/// published, at `epoch`. Returns one entry per artifact that is not
/// current, in artifact-name order. An artifact is current only when
/// every published child of it is: a module whose shelves were published
/// at different inputs or epochs has at least one shelf behind.
fn stale_artifacts(
    current: &BTreeMap<String, String>,
    epoch: &str,
    published: Option<&BTreeMap<String, Vec<PublishedArtifact>>>,
) -> Vec<(String, StaleReason)> {
    let Some(published) = published else {
        // No published index at all: every artifact is a first publish.
        return current
            .keys()
            .map(|k| (k.clone(), StaleReason::Absent))
            .collect();
    };
    let mut out = Vec::new();
    for (name, digest) in current {
        let Some(entries) = published.get(name).filter(|e| !e.is_empty()) else {
            out.push((name.clone(), StaleReason::Absent));
            continue;
        };
        if entries
            .iter()
            .any(|e| e.input_digest.as_deref() != Some(digest.as_str()))
        {
            out.push((name.clone(), StaleReason::Inputs));
        } else if entries
            .iter()
            .any(|e| e.epoch.as_deref().is_some_and(|e| e != epoch))
        {
            // Source artifacts carry no epoch; only modules do, so a
            // missing annotation is not drift.
            out.push((name.clone(), StaleReason::Epoch));
        }
    }
    out
}

/// Render a stale set as one human line: artifacts grouped by reason, so
/// "every module, ABI surface moved" reads as the single cause it is
/// rather than as N independent problems.
fn describe_stale(stale: &[(String, StaleReason)]) -> String {
    let mut groups: BTreeMap<&'static str, Vec<&str>> = BTreeMap::new();
    for (name, reason) in stale {
        groups.entry(reason.label()).or_default().push(name);
    }
    groups
        .into_iter()
        .map(|(reason, names)| {
            // Past a handful, the list stops informing and starts hiding
            // the reason, which is the part that tells you what to do.
            if names.len() > 6 {
                format!("{} artifacts: {reason}", names.len())
            } else {
                format!("{}: {reason}", names.join(", "))
            }
        })
        .collect::<Vec<_>>()
        .join("; ")
}

// ── ci live-staleness gate ────────────────────────────────────────────

/// Current ABI-surface epoch as lower-case hex.
fn current_epoch_hex() -> String {
    crate::hash::abi_surface_digest()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Whether the `fluxor ci` live-staleness phase acts on what it finds.
///
/// It reports on **workspace-member dependencies** only. A project's own
/// publish state is deliberately not checked: nothing builds against its
/// own published artefacts, so comparing the checkout to them says
/// nothing about the build. `fluxor workspace status` is where publish
/// state lives.
///
/// Even for a dependency the finding is informational. A pinned build
/// resolves the *published* artefact, which is what pinning means; an
/// upstream checkout sitting ahead of it means the author has newer work
/// you are not seeing, not that this build is wrong. The conditions that
/// would make it wrong — a module compiled against a different ABI
/// surface, a lockfile that no longer resolves, a skewed CLI — are
/// separate phases that fail on their own account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StalenessScope {
    /// Report and continue. The default.
    #[default]
    Report,
    /// Fail when a member dependency is behind what it published. For a
    /// release gate, where the whole member set must be publishable
    /// together.
    Fail,
}

impl StalenessScope {
    /// Parse the `[ci] live_staleness` key.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "report" => Some(Self::Report),
            "fail" => Some(Self::Fail),
            _ => None,
        }
    }
}

/// The `fluxor ci` live-staleness check.
///
/// For every workspace-member project among this project's
/// [`upstream_projects`] (its declared dependencies, and the publisher of
/// each stack its lock pins), compare the member checkout's current
/// per-artifact input digests against the published `io.fluxor.input-digest`
/// annotations in `<member>/meta:latest`, and the checkout's ABI-surface
/// epoch against each artifact's published `io.fluxor.abi-surface`.
///
/// The two comparisons are reported as distinct causes. An artifact
/// whose sources moved differs from one whose epoch moved: the first
/// changed, the second had the ground move under it. Reading a whole
/// module set as "ABI surface moved" names a single cause, where a bare
/// list of every module names none.
///
/// Returns `Ok(None)` when there is no workspace file, or when this
/// project declares no workspace-member dependencies — the root project
/// of the family declares none, and a phase with nothing to compare
/// skips rather than inventing a comparison against itself.
pub fn live_staleness_report(project_root: &Path) -> Result<Option<Vec<String>>> {
    if crate::workspace::load_workspace()?.is_none() {
        return Ok(None);
    }
    let members = member_projects()?;

    // Upstream projects (declared dependencies, and the publishers of the
    // stacks the lock pins) that are workspace members. Deliberately not
    // including this project: see `StalenessScope`.
    let me = crate::project::project_identity(project_root)
        .ok()
        .flatten()
        .map(|i| i.name);
    let mut relevant: Vec<(String, PathBuf)> = Vec::new();
    for name in upstream_projects(project_root)? {
        if Some(&name) == me.as_ref() {
            continue;
        }
        if let Some(path) = members.get(&name) {
            relevant.push((name, path.clone()));
        }
    }
    if relevant.is_empty() {
        return Ok(None);
    }

    let store = OciStore::open(crate::oci_store::store_root()?)?;
    let epoch = current_epoch_hex();
    let mut findings = Vec::new();
    for (name, path) in relevant {
        let current = crate::store_publish::project_input_digests(&path)?;
        match published_artifacts(&store, &name)? {
            None => findings.push(format!(
                "dependency '{name}' has never been published — run \
                 `fluxor publish` in that checkout"
            )),
            Some(published) => {
                let stale = stale_artifacts(&current, &epoch, Some(&published));
                if !stale.is_empty() {
                    findings.push(format!(
                        "dependency '{name}' has unpublished changes ({}); this build \
                         resolves what it published",
                        describe_stale(&stale)
                    ));
                }
            }
        }
    }
    Ok(Some(findings))
}

/// Findings about materialised source trees, split by what is known, because
/// the two states demand different answers.
///
/// `drift` is a tree that disagrees with a recorded fact — known wrong, and a
/// failure. `unverifiable` is a tree whose bytes cannot be checked at all;
/// nothing is known to be wrong, so it is reported rather than failed, but it
/// is reported, because an unverifiable tree is exactly where drift goes
/// unseen.
#[derive(Debug, Default)]
pub struct MaterialisationReport {
    pub drift: Vec<String>,
    pub unverifiable: Vec<String>,
}

impl MaterialisationReport {
    pub fn is_clean(&self) -> bool {
        self.drift.is_empty() && self.unverifiable.is_empty()
    }
}

/// Verify every materialised SOURCE tree against the pin this project itself
/// recorded. `Ok(None)` when the project pins no source artifact.
///
/// Two independent claims are checked, and they fail for different reasons:
///
/// - **stamp vs lockfile** — the tree was materialised from a revision the
///   project does not pin. A hand-edited `fluxor.lock`, or a sync interrupted
///   between extraction and the lockfile write.
/// - **tree vs stamp** — the tree does not hold the bytes it was materialised
///   from. An edit inside `target/fluxor/<artifact>/`, which is generated and
///   is nobody's to edit.
///
/// What this deliberately does NOT ask is whether the pinned revision is the
/// newest one upstream published. That is `live-staleness`'s question, and it
/// is a judgement: building what you pinned while upstream moves on is a
/// defensible state. This question is not a judgement — a project whose disk
/// disagrees with its own lockfile is incoherent whatever upstream is doing —
/// so it can be answered absolutely without that absoluteness reaching
/// upstream. Editing the SDK in the producing project fails no consumer's CI.
/// Half-updating a consumer does.
pub fn materialisation_report(project_root: &Path) -> Result<Option<MaterialisationReport>> {
    let Some(lock) = read_store_lock(project_root)? else {
        return Ok(None);
    };
    let sources: Vec<&Artifact> = lock
        .artifacts
        .iter()
        .filter(|a| a.kind == "source")
        .collect();
    if sources.is_empty() {
        return Ok(None);
    }
    let mut r = MaterialisationReport::default();
    // Every unverifiable tree has the same cause and the same one-command
    // answer, so they are named together on one line. Repeating the sentence
    // per artifact buries the cause — which is the part that says what to do
    // — under its own restatements (same reasoning as `describe_stale`).
    let mut unverifiable: Vec<&str> = Vec::new();
    for e in sources {
        let dest = project_root.join("target/fluxor").join(&e.name);
        if !dest.is_dir() {
            r.drift.push(format!(
                "source '{}' is pinned in fluxor.lock but not materialised at {} — run `fluxor sync`",
                e.name,
                dest.display()
            ));
            continue;
        }
        let Some(stamp) = read_sync_stamp(&dest) else {
            unverifiable.push(&e.name);
            continue;
        };
        if stamp.digest != e.digest {
            r.drift.push(format!(
                "source '{}' was materialised from {} but fluxor.lock pins {} — run `fluxor sync`",
                e.name, stamp.digest, e.digest
            ));
            continue;
        }
        let actual = crate::store_publish::tree_content_digest(&dest)?;
        match stamp.content.as_deref() {
            Some(recorded) if recorded == actual => {}
            // Drift is named one tree at a time: each carries its own two
            // digests, and those are what a reader acts on.
            Some(recorded) => r.drift.push(format!(
                "source '{}' at {} does not hold the bytes it was materialised from: \
                 expected content {recorded}, found {actual}. This tree is generated — \
                 revert the edit in the project that publishes '{}', republish, then run \
                 `fluxor sync`",
                e.name,
                dest.display(),
                e.name
            )),
            None => unverifiable.push(&e.name),
        }
    }
    if !unverifiable.is_empty() {
        r.unverifiable.push(format!(
            "{} source tree(s) under target/fluxor ({}) have no content digest recorded, so \
             their bytes cannot be verified against the revisions fluxor.lock pins — run \
             `fluxor sync` to re-materialise them",
            unverifiable.len(),
            unverifiable.join(", ")
        ));
    }
    Ok(Some(r))
}

/// Run one member's module build: the current process's own project
/// goes through the lib fns; other checkouts spawn the installed
/// `fluxor` CLI so their build resolves against their own tree.
fn build_member(name: &str, path: &Path, current_root: &Path) -> Result<()> {
    let same = path
        .canonicalize()
        .ok()
        .zip(current_root.canonicalize().ok())
        .is_some_and(|(a, b)| a == b);
    if same {
        let report = crate::modules_build::run(&crate::modules_build::BuildOpts {
            project_root: path.to_path_buf(),
            selector: crate::modules_build::TargetSelector::All,
            out_root: path.join("target/fluxor"),
            strict: false,
            verbose: false,
            modules: Vec::new(),
        })?;
        if !report.ok() {
            return Err(Error::Config(format!(
                "workspace publish: module build failed in member '{name}'"
            )));
        }
        return Ok(());
    }
    let status = std::process::Command::new("fluxor")
        .args(["modules", "build", "--all"])
        .current_dir(path)
        .status()
        .map_err(|e| Error::Config(format!("spawn fluxor in {}: {e}", path.display())))?;
    if !status.success() {
        return Err(Error::Config(format!(
            "workspace publish: `fluxor modules build --all` failed in member '{name}' \
             ({})",
            path.display()
        )));
    }
    Ok(())
}

/// The projects a checkout builds against: its `fluxor.toml`
/// `[dependencies]`, and the publisher of each stack its `fluxor.lock`
/// pins. A bound stack (`[uses.stacks]`) resolves outside
/// `[dependencies]`, so its publisher is an edge only the lock records;
/// without it a member binding another member's stack could be synced
/// before that stack is republished at a new epoch.
fn upstream_projects(path: &Path) -> Result<BTreeSet<String>> {
    let mut out: BTreeSet<String> = crate::project::dependencies(path)
        .map_err(Error::Config)?
        .into_iter()
        .map(|d| d.name)
        .collect();
    if let Some(lock) = read_store_lock(path)? {
        out.extend(
            lock.artifacts
                .into_iter()
                .filter(|a| a.kind == crate::stack::KIND)
                .map(|a| a.project),
        );
    }
    Ok(out)
}

/// Topological order over the member set by each member's
/// [`upstream_projects`] (upstream first).
fn topo_order(members: &[(String, PathBuf)]) -> Result<Vec<(String, PathBuf)>> {
    let names: BTreeSet<&str> = members.iter().map(|(n, _)| n.as_str()).collect();
    let mut deps_of: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for (name, path) in members {
        deps_of.insert(
            name,
            upstream_projects(path)?
                .into_iter()
                .filter(|d| names.contains(d.as_str()) && d != name)
                .collect(),
        );
    }
    let mut ordered: Vec<(String, PathBuf)> = Vec::new();
    let mut placed: BTreeSet<String> = BTreeSet::new();
    let mut remaining: Vec<&(String, PathBuf)> = members.iter().collect();
    while !remaining.is_empty() {
        let before = remaining.len();
        remaining.retain(|(name, path)| {
            let ready = deps_of[name.as_str()].iter().all(|d| placed.contains(d));
            if ready {
                ordered.push((name.clone(), path.clone()));
                placed.insert(name.clone());
            }
            !ready
        });
        if remaining.len() == before {
            let cycle: Vec<&str> = remaining.iter().map(|(n, _)| n.as_str()).collect();
            return Err(Error::Config(format!(
                "dependency cycle among workspace members: {}",
                cycle.join(", ")
            )));
        }
    }
    Ok(ordered)
}

// ── Tests ─────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oci_store::ArtifactMeta;

    /// Serialise every FLUXOR_STORE / FLUXOR_WORKSPACE-touching test
    /// (env vars are process-global; cargo runs tests threaded).
    fn env_lock() -> crate::project::test_env::EnvLockGuard {
        crate::oci_store::test_env_lock()
    }

    use crate::oci_store::EnvScope;

    /// A member that pins another member's stack — a bound stack, which
    /// adds no `[dependencies]` entry — is ordered after it, and counts it
    /// as upstream.
    #[test]
    fn a_pinned_stacks_publisher_is_ordered_first() {
        let dir = tempfile::tempdir().unwrap();
        let member = |name: &str, lock: &str| {
            let root = dir.path().join(name);
            std::fs::create_dir_all(&root).unwrap();
            std::fs::write(
                root.join("fluxor.toml"),
                format!("[project]\nname = \"{name}\"\nversion = \"0\"\n"),
            )
            .unwrap();
            if !lock.is_empty() {
                std::fs::write(crate::store_resolve::lockfile_path(&root), lock).unwrap();
            }
            (name.to_string(), root)
        };
        let lock = "[[artifact]]\nkind = \"stack\"\nproject = \"web\"\nname = \"web_files\"\n\
                    reference = \"stack/web_files:0.1.0\"\ndigest = \"sha256:00\"\n";
        let consumer = member("app", lock);
        let provider = member("web", "");
        assert_eq!(
            upstream_projects(&consumer.1).unwrap(),
            ["web".to_string()].into()
        );
        let order = topo_order(&[consumer, provider]).unwrap();
        let names: Vec<&str> = order.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["web", "app"]);
    }

    /// A materialised package carries each module's manifest beside its
    /// `.fmod`: the one the module artefact carrying those bytes was
    /// published with. A package whose module no published artefact carries
    /// is refused, naming the module.
    #[test]
    fn a_materialised_package_carries_its_modules_manifests() {
        use crate::oci_store::{
            publish_module, sha256_hex_prefixed, ModulePublish, PackageArtifact,
            PROVENANCE_PUBLISHED,
        };
        let dir = tempfile::tempdir().unwrap();
        let store = OciStore::open(dir.path().join("store")).unwrap();
        let fmod = b"router-fmod".to_vec();
        let resources = br#"{"modules":1,"edges":0,"stateBytes":1024,"bufferBytes":0}"#.to_vec();
        let graph = b"modules: []\n".to_vec();
        let host_family = crate::test_host::family();
        let workload = format!(
            r#"{{
  "schemaVersion": 1,
  "name": "demo",
  "version": "1.0.0",
  "contract": {{
    "configSchema": {{ "digest": "sha256:{cfg}" }},
    "health": {{ "readiness": "r", "liveness": "l" }},
    "update": {{ "drainTimeoutMs": 1000, "statePolicy": "discard" }}
  }},
  "implementations": [ {{
    "target": {{ "family": "{host_family}", "architecture": "aarch64", "fluxorAbi": 1 }},
    "graph": {{ "digest": "{graph_d}" }},
    "modules": [ {{ "name": "router", "digest": "{fmod_d}" }} ],
    "resources": {{ "digest": "{res_d}" }},
    "bindings": {{ "imports": {{}}, "exports": {{}}, "health": {{ "r": "m.r", "l": "m.l" }} }}
  }} ]
}}"#,
            cfg = "ab".repeat(32),
            graph_d = sha256_hex_prefixed(&graph),
            res_d = sha256_hex_prefixed(&resources),
            fmod_d = sha256_hex_prefixed(&fmod),
        );
        let meta = ArtifactMeta {
            project: "proj",
            provenance: PROVENANCE_PUBLISHED,
            source_rev: None,
            abi_surface_hex: "ee",
            input_digest_hex: None,
            ci_digest_hex: None,
        };
        let modules = vec![("router".to_string(), fmod.clone())];
        let txn = store.begin_publish().unwrap();
        let prepared = store
            .prepare_package(
                &PackageArtifact {
                    workload_json: &workload,
                    documents: &[
                        ("resources.json".to_string(), resources.clone()),
                        ("graph.yaml".to_string(), graph.clone()),
                    ],
                    modules: &modules,
                    ref_name: "demo:1.0.0",
                },
                &meta,
            )
            .unwrap();
        store
            .commit_publish(&txn, "proj", "0.1.0", vec![prepared], None)
            .unwrap();
        drop(txn);
        let desc = store.resolve("demo:1.0.0").unwrap();
        let pin = Artifact {
            kind: "package".into(),
            name: "demo".into(),
            project: "proj".into(),
            target: None,
            digest: desc.digest.clone(),
            reference: "demo:1.0.0".into(),
            content: None,
        };

        let dest = dir.path().join("demo");
        let e = materialize_package(&store, &pin, &dest)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("module 'router'") && e.contains("publish the module"),
            "{e}"
        );

        let manifest = "[module]\nname = \"router\"\n";
        publish_module(
            &store,
            &ModulePublish {
                name: "router",
                target: "aarch64",
                fmod_bytes: &fmod,
                manifest_toml: Some(manifest),
                provenance: PROVENANCE_PUBLISHED,
                source_rev: None,
                ref_name: "aarch64/router:0.1.0",
            },
        )
        .unwrap();
        materialize_package(&store, &pin, &dest).unwrap();
        assert_eq!(
            std::fs::read(dest.join("modules/router.fmod")).unwrap(),
            fmod
        );
        assert_eq!(
            std::fs::read_to_string(dest.join("modules/router.toml")).unwrap(),
            manifest
        );
    }

    /// A verb package publishes each implementation's graph and resource
    /// profile as a layer of its own, titled with its file name, and
    /// materialises each beside the others, every one held to its pin.
    #[test]
    fn a_verb_package_round_trips_each_implementations_documents() {
        use crate::oci_store::{
            publish_module, sha256_hex_prefixed, ModulePublish, PackageArtifact, ANN_TITLE,
            PROVENANCE_PUBLISHED,
        };
        let dir = tempfile::tempdir().unwrap();
        let store = OciStore::open(dir.path().join("store")).unwrap();
        let fmod = b"router-fmod".to_vec();
        let docs: Vec<(Vec<u8>, Vec<u8>)> = (0..2)
            .map(|i| {
                (
                    format!(r#"{{"modules":{i},"edges":0,"stateBytes":0,"bufferBytes":0}}"#)
                        .into_bytes(),
                    format!("modules: []\n# {i}\n").into_bytes(),
                )
            })
            .collect();
        let host_family = crate::test_host::family();
        let imp = |i: usize, verb: &str, params: &str| {
            format!(
                r#"{{ "target": {{ "family": "{host_family}", "architecture": "aarch64", "fluxorAbi": 1 }},
    "graph": {{ "digest": "{}" }},
    "modules": [ {{ "name": "router", "digest": "{}" }} ],
    "resources": {{ "digest": "{}" }},
    "bindings": {{ "health": {{ "r": "m.r", "l": "m.l" }} }},
    "verb": "{verb}"{params} }}"#,
                sha256_hex_prefixed(&docs[i].1),
                sha256_hex_prefixed(&fmod),
                sha256_hex_prefixed(&docs[i].0),
            )
        };
        let workload = format!(
            r#"{{ "schemaVersion": 1, "name": "tool", "version": "1.0.0", "role": "cli",
  "contract": {{
    "configSchema": {{ "digest": "sha256:{cfg}" }},
    "health": {{ "readiness": "r", "liveness": "l" }},
    "update": {{ "drainTimeoutMs": 1000, "statePolicy": "discard" }}
  }},
  "implementations": [ {a}, {b} ],
  "params": {{ "n": {{ "type": "integer", "default": 1 }} }},
  "verbs": [
    {{ "name": "a", "options": [ {{ "long": "n", "type": "integer", "default": 1, "param": "n" }} ] }},
    {{ "name": "b" }}
  ]
}}"#,
            cfg = "ab".repeat(32),
            a = imp(0, "a", r#", "params": ["n"]"#),
            b = imp(1, "b", ""),
        );
        let report =
            crate::workload::validate(&crate::workload::parse_manifest(&workload).unwrap());
        assert!(report.is_ok(), "{:?}", report.errors);
        let meta = ArtifactMeta {
            project: "proj",
            provenance: PROVENANCE_PUBLISHED,
            source_rev: None,
            abi_surface_hex: "ee",
            input_digest_hex: None,
            ci_digest_hex: None,
        };
        let modules = vec![("router".to_string(), fmod.clone())];
        let documents: Vec<(String, Vec<u8>)> = vec![
            ("resources.0.json".into(), docs[0].0.clone()),
            ("graph.0.yaml".into(), docs[0].1.clone()),
            ("resources.1.json".into(), docs[1].0.clone()),
            ("graph.1.yaml".into(), docs[1].1.clone()),
        ];
        let prepare = |documents: &[(String, Vec<u8>)]| {
            store.prepare_package(
                &PackageArtifact {
                    workload_json: &workload,
                    documents,
                    modules: &modules,
                    ref_name: "tool:1.0.0",
                },
                &meta,
            )
        };
        // A document under another implementation's name is refused.
        let mut swapped = documents.clone();
        swapped[1].0 = "graph.1.yaml".into();
        let e = prepare(&swapped).err().unwrap().to_string();
        assert!(
            e.contains("graph.1.yaml") && e.contains("not pinned"),
            "{e}"
        );

        let txn = store.begin_publish().unwrap();
        let prepared = prepare(&documents).unwrap();
        store
            .commit_publish(&txn, "proj", "0.1.0", vec![prepared], None)
            .unwrap();
        drop(txn);
        let desc = store.resolve("tool:1.0.0").unwrap();
        let titles: Vec<String> = store
            .read_manifest(&desc)
            .unwrap()
            .layers
            .iter()
            .filter_map(|l| l.annotations.get(ANN_TITLE).cloned())
            .collect();
        assert_eq!(
            titles,
            [
                "workload.json",
                "resources.0.json",
                "graph.0.yaml",
                "resources.1.json",
                "graph.1.yaml",
                "router.fmod"
            ]
        );
        publish_module(
            &store,
            &ModulePublish {
                name: "router",
                target: "aarch64",
                fmod_bytes: &fmod,
                manifest_toml: Some("[module]\nname = \"router\"\n"),
                provenance: PROVENANCE_PUBLISHED,
                source_rev: None,
                ref_name: "aarch64/router:0.1.0",
            },
        )
        .unwrap();
        let pin = Artifact {
            kind: "package".into(),
            name: "tool".into(),
            project: "proj".into(),
            target: None,
            digest: desc.digest.clone(),
            reference: "tool:1.0.0".into(),
            content: None,
        };
        let dest = dir.path().join("tool");
        materialize_package(&store, &pin, &dest).unwrap();
        for (name, bytes) in &documents {
            assert_eq!(&std::fs::read(dest.join(name)).unwrap(), bytes, "{name}");
        }
        assert!(!dest.join("graph.yaml").exists());
        assert_eq!(
            std::fs::read(dest.join("modules/router.fmod")).unwrap(),
            fmod
        );
    }

    /// A package's build-step stacks are layers of their own, of the stack
    /// media type and titled with their file: staged only when pinned,
    /// materialised beside the graph, and each held to its pin.
    #[test]
    fn a_package_round_trips_its_build_step_stacks() {
        use crate::oci_store::{
            publish_module, sha256_hex_prefixed, ModulePublish, PackageArtifact, ANN_TITLE,
            MT_FLUXOR_STACK, PROVENANCE_PUBLISHED,
        };
        let dir = tempfile::tempdir().unwrap();
        let store = OciStore::open(dir.path().join("store")).unwrap();
        let fmod = b"baker-fmod".to_vec();
        let resources = br#"{"modules":0,"edges":0,"stateBytes":0,"bufferBytes":0}"#.to_vec();
        let graph = b"modules: []\nassets:\n  - { name: a, build: \"@baker\", from: x }\n".to_vec();
        let stack = b"stack: font_bake\nmodules:\n  - name: font_bake\nwiring: []\n".to_vec();
        let workload = format!(
            r#"{{ "schemaVersion": 1, "name": "tool", "version": "1.0.0", "role": "cli",
  "contract": {{
    "configSchema": {{ "digest": "sha256:{cfg}" }},
    "health": {{ "readiness": "r", "liveness": "l" }},
    "update": {{ "drainTimeoutMs": 1000, "statePolicy": "discard" }}
  }},
  "implementations": [ {{
    "target": {{ "family": "{family}", "architecture": "aarch64", "fluxorAbi": 1 }},
    "graph": {{ "digest": "{g}" }},
    "modules": [ {{ "name": "font_bake", "digest": "{m}" }} ],
    "resources": {{ "digest": "{r}" }},
    "bindings": {{ "health": {{ "r": "m.r", "l": "m.l" }} }},
    "buildStacks": [ {{ "binding": "baker", "stack": "font_bake", "digest": "{st}" }} ]
  }} ]
}}"#,
            cfg = "ab".repeat(32),
            family = crate::test_host::family(),
            g = sha256_hex_prefixed(&graph),
            m = sha256_hex_prefixed(&fmod),
            r = sha256_hex_prefixed(&resources),
            st = sha256_hex_prefixed(&stack),
        );
        let parsed = crate::workload::parse_manifest(&workload).unwrap();
        let report = crate::workload::validate(&parsed);
        assert!(report.is_ok(), "{:?}", report.errors);
        assert_eq!(parsed.implementations[0].build_stacks[0].stack, "font_bake");
        let meta = ArtifactMeta {
            project: "proj",
            provenance: PROVENANCE_PUBLISHED,
            source_rev: None,
            abi_surface_hex: "ee",
            input_digest_hex: None,
            ci_digest_hex: None,
        };
        let modules = vec![("font_bake".to_string(), fmod.clone())];
        let file = crate::workload::build_stack_file("baker");
        assert_eq!(file, "stack.baker.yaml");
        let documents: Vec<(String, Vec<u8>)> = vec![
            ("resources.json".into(), resources.clone()),
            ("graph.yaml".into(), graph.clone()),
            (file.clone(), stack.clone()),
        ];
        let prepare = |documents: &[(String, Vec<u8>)]| {
            store.prepare_package(
                &PackageArtifact {
                    workload_json: &workload,
                    documents,
                    modules: &modules,
                    ref_name: "tool:1.0.0",
                },
                &meta,
            )
        };
        // A stack document with other bytes than its pin is refused.
        let mut other = documents.clone();
        other[2].1 = b"stack: font_bake\n".to_vec();
        let e = prepare(&other).err().unwrap().to_string();
        assert!(e.contains(&file) && e.contains("not pinned"), "{e}");

        let txn = store.begin_publish().unwrap();
        let prepared = prepare(&documents).unwrap();
        store
            .commit_publish(&txn, "proj", "0.1.0", vec![prepared], None)
            .unwrap();
        drop(txn);
        let desc = store.resolve("tool:1.0.0").unwrap();
        let layers = store.read_manifest(&desc).unwrap().layers;
        let stack_layer = layers
            .iter()
            .find(|l| l.annotations.get(ANN_TITLE) == Some(&file))
            .expect("the stack is a layer titled with its file");
        assert_eq!(stack_layer.media_type, MT_FLUXOR_STACK);
        publish_module(
            &store,
            &ModulePublish {
                name: "font_bake",
                target: "aarch64",
                fmod_bytes: &fmod,
                manifest_toml: Some("[module]\nname = \"font_bake\"\n"),
                provenance: PROVENANCE_PUBLISHED,
                source_rev: None,
                ref_name: "aarch64/font_bake:0.1.0",
            },
        )
        .unwrap();
        let pin = Artifact {
            kind: "package".into(),
            name: "tool".into(),
            project: "proj".into(),
            target: None,
            digest: desc.digest.clone(),
            reference: "tool:1.0.0".into(),
            content: None,
        };
        let dest = dir.path().join("tool");
        materialize_package(&store, &pin, &dest).unwrap();
        for (name, bytes) in &documents {
            assert_eq!(&std::fs::read(dest.join(name)).unwrap(), bytes, "{name}");
        }
    }

    /// A page's package carries modules for two ABIs, the browser's and its
    /// server's, and one name may be a module of both: each is published,
    /// found again by its bytes, and laid out on its own side with its own
    /// manifest. The files its build steps wrote are layers of their own,
    /// laid out where its graph names them.
    #[test]
    fn a_package_round_trips_a_page_with_a_module_of_both_sides() {
        use crate::oci_store::{
            publish_module, sha256_hex_prefixed, ModulePublish, PackageArtifact, ANN_TITLE,
            MT_FLUXOR_DATA, PROVENANCE_PUBLISHED,
        };
        use crate::workload::{asset_file, build_stack_file, FILE_SERVER, PAGE_HOST_MODULES};
        let dir = tempfile::tempdir().unwrap();
        let store = OciStore::open(dir.path().join("store")).unwrap();
        // `(module ABI, bytes, manifest, where a launch reads it)`.
        let sides = [
            (
                "wasm32",
                b"pipe for a browser".to_vec(),
                "[module]\nname = \"pipe\"\n# a browser's\n",
                "modules",
            ),
            (
                "aarch64",
                b"pipe for its server".to_vec(),
                "[module]\nname = \"pipe\"\n# its server's\n",
                PAGE_HOST_MODULES,
            ),
        ];
        let resources = br#"{"modules":1,"edges":0,"stateBytes":0,"bufferBytes":0}"#.to_vec();
        let graph = b"modules:\n  - name: pipe\nwiring: []\n".to_vec();
        let stack = b"stack: web_files\nmodules:\n  - name: pipe\nwiring: []\n".to_vec();
        let font = b"\0 the pack a step baked".to_vec();
        let workload = format!(
            r#"{{ "schemaVersion": 1, "name": "tool", "version": "1.0.0", "role": "cli",
  "contract": {{
    "configSchema": {{ "digest": "sha256:{cfg}" }},
    "health": {{ "readiness": "r", "liveness": "l" }},
    "update": {{ "drainTimeoutMs": 1000, "statePolicy": "discard" }}
  }},
  "implementations": [ {{
    "target": {{ "family": "{page}", "architecture": "wasm32", "fluxorAbi": 1 }},
    "graph": {{ "digest": "{g}" }},
    "modules": [ {{ "name": "pipe", "digest": "{browser}" }} ],
    "resources": {{ "digest": "{r}" }},
    "bindings": {{ "health": {{ "r": "m.r", "l": "m.l" }} }},
    "verb": "serve",
    "buildStacks": [ {{ "binding": "{FILE_SERVER}", "stack": "web_files", "digest": "{st}" }} ],
    "pageHost": {{
      "target": {{ "family": "{family}", "architecture": "aarch64", "fluxorAbi": 1 }},
      "modules": [ {{ "name": "pipe", "digest": "{server}" }} ]
    }},
    "assets": [ {{ "name": "page.gpk", "digest": "{asset}" }} ]
  }} ],
  "verbs": [ {{ "name": "serve" }} ]
}}"#,
            cfg = "ab".repeat(32),
            page = crate::target::PAGE_FAMILY,
            family = crate::test_host::family(),
            g = sha256_hex_prefixed(&graph),
            browser = sha256_hex_prefixed(&sides[0].1),
            server = sha256_hex_prefixed(&sides[1].1),
            r = sha256_hex_prefixed(&resources),
            st = sha256_hex_prefixed(&stack),
            asset = sha256_hex_prefixed(&font),
        );
        let report =
            crate::workload::validate(&crate::workload::parse_manifest(&workload).unwrap());
        assert!(report.is_ok(), "{:?}", report.errors);
        let meta = ArtifactMeta {
            project: "proj",
            provenance: PROVENANCE_PUBLISHED,
            source_rev: None,
            abi_surface_hex: "ee",
            input_digest_hex: None,
            ci_digest_hex: None,
        };
        let documents: Vec<(String, Vec<u8>)> = vec![
            ("resources.0.json".into(), resources),
            ("graph.0.yaml".into(), graph),
            (build_stack_file(FILE_SERVER), stack),
            (asset_file(0, "page.gpk"), font),
        ];
        let modules: Vec<(String, Vec<u8>)> = sides
            .iter()
            .map(|(_, bytes, ..)| ("pipe".to_string(), bytes.clone()))
            .collect();
        let prepare_with = |documents: &[(String, Vec<u8>)], modules: &[(String, Vec<u8>)]| {
            store.prepare_package(
                &PackageArtifact {
                    workload_json: &workload,
                    documents,
                    modules,
                    ref_name: "tool:1.0.0",
                },
                &meta,
            )
        };
        let prepare = |modules: &[(String, Vec<u8>)]| prepare_with(&documents, modules);
        // An asset of other bytes than the pinned ones is not published.
        let mut other = documents.clone();
        other.last_mut().unwrap().1.push(0);
        let e = prepare_with(&other, &modules).err().unwrap().to_string();
        assert!(e.contains("assets.0/page.gpk"), "{e}");
        // The browser's module does not stand in for its server's.
        let e = prepare(&modules[..1]).err().unwrap().to_string();
        assert!(
            e.contains("'pipe'") && e.contains(&sha256_hex_prefixed(&sides[1].1)),
            "{e}"
        );

        let txn = store.begin_publish().unwrap();
        let prepared = prepare(&modules).unwrap();
        store
            .commit_publish(&txn, "proj", "0.1.0", vec![prepared], None)
            .unwrap();
        drop(txn);
        let desc = store.resolve("tool:1.0.0").unwrap();
        let layers = store.read_manifest(&desc).unwrap().layers;
        let asset = layers
            .iter()
            .find(|l| {
                l.annotations
                    .get(ANN_TITLE)
                    .is_some_and(|t| t == "assets.0/page.gpk")
            })
            .unwrap();
        assert_eq!(asset.media_type, MT_FLUXOR_DATA);
        let titled = layers
            .iter()
            .filter(|l| {
                l.annotations
                    .get(ANN_TITLE)
                    .is_some_and(|t| t == "pipe.fmod")
            })
            .count();
        assert_eq!(titled, 2);
        for (abi, bytes, manifest, _) in &sides {
            publish_module(
                &store,
                &ModulePublish {
                    name: "pipe",
                    target: abi,
                    fmod_bytes: bytes,
                    manifest_toml: Some(manifest),
                    provenance: PROVENANCE_PUBLISHED,
                    source_rev: None,
                    ref_name: &format!("{abi}/pipe:0.1.0"),
                },
            )
            .unwrap();
        }
        let pin = Artifact {
            kind: "package".into(),
            name: "tool".into(),
            project: "proj".into(),
            target: None,
            digest: desc.digest.clone(),
            reference: "tool:1.0.0".into(),
            content: None,
        };
        let dest = dir.path().join("tool");
        materialize_package(&store, &pin, &dest).unwrap();
        let page = dest.join(crate::target::PAGE_FAMILY);
        for (name, bytes) in &documents {
            assert_eq!(&std::fs::read(page.join(name)).unwrap(), bytes, "{name}");
        }
        for (abi, bytes, manifest, at) in &sides {
            let fmod = page.join(at).join("pipe.fmod");
            assert_eq!(&std::fs::read(&fmod).unwrap(), bytes, "{abi}");
            let beside = fmod.with_extension(crate::module_resolver::PACKAGED_MANIFEST_EXT);
            assert_eq!(&std::fs::read_to_string(beside).unwrap(), manifest, "{abi}");
        }
        // Nothing of a page is a process host's, and what it wrote it knows
        // again.
        assert_eq!(std::fs::read_dir(dest.join("modules")).unwrap().count(), 0);
        assert!(!dest.join("graph.0.yaml").exists());
        let again = materialize_package(&store, &pin, &dest).unwrap();
        assert!(again.contains("up to date"), "{again}");
    }

    /// A name or target that is not one path component never reaches a
    /// path join: a package's module name is publisher-authored.
    #[test]
    fn path_components_refuse_separators_and_dots() {
        for ok in ["tls", "bcm2712", &crate::test_host::sub("$TRIPLE"), "a.b"] {
            assert!(path_component("name", ok).is_ok(), "{ok}");
        }
        for bad in ["", ".", "..", "../x", "a/b", "a\\b", "x\0y"] {
            assert!(path_component("name", bad).is_err(), "{bad:?}");
        }
    }

    /// A tar naming one path twice is refused rather than silently taking
    /// the later copy; a size field running past the archive is a
    /// truncation error, not a panic.
    #[test]
    fn extract_ustar_refuses_duplicates_and_overruns() {
        let one =
            crate::oci_store::canonical_tar(&[("a.txt".to_string(), b"hi".to_vec())]).unwrap();
        let body = &one[..one.len() - 1024];
        let mut twice = body.to_vec();
        twice.extend_from_slice(body);
        twice.extend_from_slice(&[0u8; 1024]);
        let dir = tempfile::tempdir().unwrap();
        let err = extract_ustar(&twice, dir.path()).unwrap_err().to_string();
        assert!(err.contains("appears twice"), "{err}");

        let dir = tempfile::tempdir().unwrap();
        extract_ustar(&one, dir.path()).unwrap();
        assert_eq!(std::fs::read(dir.path().join("a.txt")).unwrap(), b"hi");

        let mut huge = one.clone();
        huge[124..136].copy_from_slice(b"77777777777\0");
        let dir = tempfile::tempdir().unwrap();
        let err = extract_ustar(&huge, dir.path()).unwrap_err().to_string();
        assert!(err.contains("truncated"), "{err}");
    }

    /// A size field that is not plain octal fails; read as zero it would
    /// turn the entry's data block into a header naming a second file.
    #[test]
    fn extract_ustar_refuses_a_non_octal_size() {
        let tar = crate::oci_store::canonical_tar(&[(
            "a.txt".to_string(),
            b"evil.txt\0".iter().copied().chain([0u8; 502]).collect(),
        )])
        .unwrap();
        let mut binary = tar.clone();
        binary[124..136].copy_from_slice(&[0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0]);
        let dir = tempfile::tempdir().unwrap();
        let err = extract_ustar(&binary, dir.path()).unwrap_err().to_string();
        assert!(err.contains("bad tar size field"), "{err}");
        assert!(!dir.path().join("evil.txt").exists());

        // `.` components are refused like `..`: no two spellings of a path.
        let dotted =
            crate::oci_store::canonical_tar(&[("./a".to_string(), b"x".to_vec())]).unwrap();
        let dir = tempfile::tempdir().unwrap();
        assert!(extract_ustar(&dotted, dir.path()).is_err());
    }

    /// Two materialisations of one destination leave one consistent tree:
    /// the second finds the first's identical tree in place.
    #[test]
    fn install_tree_atomic_is_idempotent_for_an_identical_tree() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("tree");
        let fill = |tmp: &Path| -> Result<()> {
            std::fs::write(tmp.join("f"), b"bytes")?;
            Ok(())
        };
        install_tree_atomic(&dest, "sha256:aa", fill).unwrap();
        // A dotfile is outside the content digest, so it survives only if
        // the second install leaves the tree in place rather than swapping.
        std::fs::write(dest.join(".marker"), b"").unwrap();
        install_tree_atomic(&dest, "sha256:aa", fill).unwrap();
        assert_eq!(std::fs::read(dest.join("f")).unwrap(), b"bytes");
        assert!(
            dest.join(".marker").exists(),
            "an identical tree was swapped"
        );
        // An edited tree is put right, not trusted by its stamp.
        std::fs::write(dest.join("f"), b"edited").unwrap();
        install_tree_atomic(&dest, "sha256:aa", fill).unwrap();
        assert_eq!(std::fs::read(dest.join("f")).unwrap(), b"bytes");
        assert!(!dest.join(".marker").exists());
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(".sync-tmp-") || n.starts_with(".sync-old-"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    /// Concurrent installs of one destination each succeed and leave one
    /// whole tree: no fill shares another's build directory, and the swap
    /// is taken in turn.
    #[test]
    fn concurrent_installs_of_one_destination_all_succeed() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("tree");
        let workers: Vec<_> = (0..8)
            .map(|_| {
                let dest = dest.clone();
                std::thread::spawn(move || {
                    install_tree_atomic(&dest, "sha256:aa", |tmp| {
                        std::fs::write(tmp.join("f"), b"bytes")?;
                        std::thread::sleep(std::time::Duration::from_millis(30));
                        std::fs::write(tmp.join("g"), b"more")?;
                        Ok(())
                    })
                })
            })
            .collect();
        for w in workers {
            w.join().unwrap().unwrap();
        }
        assert_eq!(std::fs::read(dest.join("f")).unwrap(), b"bytes");
        assert_eq!(std::fs::read(dest.join("g")).unwrap(), b"more");
        assert!(read_sync_stamp(&dest).is_some());
    }

    fn fake_project(root: &Path, name: &str, deps: &[&str]) {
        std::fs::create_dir_all(root).unwrap();
        let mut toml = format!("[project]\nname = \"{name}\"\nversion = \"0.0.1\"\n");
        if !deps.is_empty() {
            toml.push_str("\n[dependencies]\n");
            for d in deps {
                toml.push_str(&format!("{d} = \"0.0.1\"\n"));
            }
        }
        std::fs::write(root.join("fluxor.toml"), toml).unwrap();
    }

    /// (1) Publish a fake producer's source artifact, then sync a
    /// consumer that depends on it: lockfile written with the pin,
    /// tar extracted, stamp correct.
    #[test]
    fn sync_pins_extracts_and_stamps() {
        let _env = env_lock();
        let scratch = tempfile::tempdir().unwrap();
        let producer = scratch.path().join("producer");
        fake_project(&producer, "producer", &[]);
        std::fs::create_dir_all(producer.join("modules/common")).unwrap();
        std::fs::write(
            producer.join("modules/common/core.rs"),
            "pub fn forty_two() -> u32 { 42 }\n",
        )
        .unwrap();
        let consumer = scratch.path().join("consumer");
        fake_project(&consumer, "consumer", &["producer"]);

        let _scope = EnvScope::set(&[
            ("FLUXOR_STORE", &scratch.path().join("store")),
            // No workspace file: pinned-only mode, no live members.
            (
                "FLUXOR_WORKSPACE",
                &scratch.path().join("no-workspace.toml"),
            ),
        ]);
        crate::store_publish::publish_project_to_store(&producer, &["source"], false).unwrap();

        let report = sync_project(&consumer, false).unwrap();
        assert!(report.lockfile_written);
        assert_eq!(report.entries.len(), 1);
        let entry = &report.entries[0];
        assert_eq!(entry.kind, "source");
        assert_eq!(entry.name, "producer-common");
        assert_eq!(entry.project, "producer");
        assert!(entry.digest.starts_with("sha256:"));

        // Lockfile carries the pin.
        let lock = read_store_lock(&consumer).unwrap().unwrap();
        assert_eq!(lock.artifacts, report.entries);

        // Tree extracted byte-for-byte; stamp records BOTH which revision
        // was extracted and what the tree held when it was written.
        let tree = consumer.join("target/fluxor/producer-common");
        assert_eq!(
            std::fs::read_to_string(tree.join("core.rs")).unwrap(),
            "pub fn forty_two() -> u32 { 42 }\n"
        );
        let stamp = read_sync_stamp(&tree).unwrap();
        assert_eq!(stamp.digest, entry.digest);
        assert_eq!(
            stamp.content.as_deref(),
            Some(
                crate::store_publish::tree_content_digest(&tree)
                    .unwrap()
                    .as_str()
            ),
            "the recorded content digest must be recomputable from the tree"
        );

        // Second sync: stamp short-circuits the extraction.
        let again = sync_project(&consumer, false).unwrap();
        assert!(
            again.materialized[0].contains("up to date"),
            "{:?}",
            again.materialized
        );

        // …but only while the tree still holds those bytes. An edit inside
        // a generated tree is the drift this stamp exists to catch: the
        // artifact digest still matches, so a digest-only check would
        // short-circuit on it forever.
        std::fs::write(tree.join("core.rs"), "pub fn forty_two() -> u32 { 43 }\n").unwrap();
        let report = materialisation_report(&consumer).unwrap().unwrap();
        assert_eq!(report.drift.len(), 1, "{report:?}");
        assert!(
            report.drift[0].contains("does not hold the bytes"),
            "{report:?}"
        );
        let healed = sync_project(&consumer, false).unwrap();
        assert!(
            !healed.materialized[0].contains("up to date"),
            "a modified tree must be re-extracted, got {:?}",
            healed.materialized
        );
        assert_eq!(
            std::fs::read_to_string(tree.join("core.rs")).unwrap(),
            "pub fn forty_two() -> u32 { 42 }\n"
        );
        assert!(materialisation_report(&consumer)
            .unwrap()
            .unwrap()
            .is_clean());

        // ensure_synced replays without re-resolving and stays green.
        let replayed = ensure_synced(&consumer).unwrap();
        assert_eq!(replayed.len(), 1);
    }

    /// Fluxor publishes each board's kernel image beside its other
    /// runtimes, and a consumer's sync writes it where a firmware-image
    /// build and a rig scenario read it, `target/<board>/`: a consumer
    /// needs no Fluxor checkout to build or flash a board.
    #[test]
    fn a_boards_kernel_image_reaches_a_consumer_through_sync() {
        let _env = env_lock();
        let scratch = tempfile::tempdir().unwrap();
        let fluxor = scratch.path().join("fluxor");
        fake_project(&fluxor, "fluxor", &[]);
        let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        for rel in ["targets/boards/pico2w.toml", "targets/silicon/rp2350.toml"] {
            let to = fluxor.join(rel);
            std::fs::create_dir_all(to.parent().unwrap()).unwrap();
            std::fs::copy(repo.join(rel), &to).unwrap();
        }
        let built = fluxor.join("target/pico2w");
        std::fs::create_dir_all(&built).unwrap();
        std::fs::write(built.join("firmware.elf"), b"\x7fELF kernel").unwrap();
        std::fs::write(built.join("firmware.bin"), b"kernel image").unwrap();
        let consumer = scratch.path().join("consumer");
        fake_project(&consumer, "consumer", &["fluxor"]);

        let _scope = EnvScope::set(&[
            ("FLUXOR_STORE", &scratch.path().join("store")),
            (
                "FLUXOR_WORKSPACE",
                &scratch.path().join("no-workspace.toml"),
            ),
        ]);
        let tags =
            crate::store_publish::publish_project_to_store(&fluxor, &["runtime"], false).unwrap();
        for file in crate::store_publish::BOARD_KERNEL_FILES {
            assert!(
                tags.iter()
                    .any(|t| t == &format!("fluxor/run/{file}-pico2w:latest")),
                "{file}: {tags:?}"
            );
        }

        let report = sync_project(&consumer, false).unwrap();
        let kernels: Vec<_> = report
            .entries
            .iter()
            .filter(|e| e.kind == "runtime" && e.target.as_deref() == Some("pico2w"))
            .collect();
        assert_eq!(kernels.len(), 2, "{:?}", report.entries);
        assert_eq!(
            std::fs::read(consumer.join("target/pico2w/firmware.bin")).unwrap(),
            b"kernel image"
        );
        assert_eq!(
            std::fs::read(consumer.join("target/pico2w/firmware.elf")).unwrap(),
            b"\x7fELF kernel"
        );
        assert!(
            !consumer.join("target/pico2w/release").exists(),
            "a kernel image is a board's, not a cargo release binary"
        );
    }

    /// The browser host files publish as runtimes of the wasm kernel's
    /// triple, at its epoch, and a consumer's sync writes each beside
    /// `fluxor.wasm` in `target/wasm32-unknown-unknown/release/`, byte for
    /// byte the tree's. A copy that is missing or older than the tree
    /// refuses the publish, and without a built kernel none is published.
    #[test]
    fn the_browser_host_files_reach_a_consumer_beside_the_wasm_kernel() {
        use crate::store_publish::{publish_project_to_store, WASM_HOST_FILES, WASM_HOST_SOURCE};
        let _env = env_lock();
        let scratch = tempfile::tempdir().unwrap();
        let fluxor = scratch.path().join("fluxor");
        fake_project(&fluxor, "fluxor", &[]);
        let toml = std::fs::read_to_string(fluxor.join("fluxor.toml")).unwrap();
        std::fs::write(
            fluxor.join("fluxor.toml"),
            format!("{toml}runtimes = [\"wasm32-unknown-unknown/fluxor.wasm\"]\n"),
        )
        .unwrap();
        let source = fluxor.join(WASM_HOST_SOURCE);
        let release = fluxor.join("target/wasm32-unknown-unknown/release");
        std::fs::create_dir_all(&source).unwrap();
        std::fs::create_dir_all(&release).unwrap();
        let bytes = |file: &str| format!("// {file}\n").into_bytes();
        for file in WASM_HOST_FILES {
            std::fs::write(source.join(file), bytes(file)).unwrap();
            std::fs::write(release.join(file), bytes(file)).unwrap();
        }
        let consumer = scratch.path().join("consumer");
        fake_project(&consumer, "consumer", &["fluxor"]);
        let store_dir = scratch.path().join("store");
        let _scope = EnvScope::set(&[
            ("FLUXOR_STORE", &store_dir),
            (
                "FLUXOR_WORKSPACE",
                &scratch.path().join("no-workspace.toml"),
            ),
        ]);
        let host_tag = |file: &str| format!("fluxor/run/{file}-wasm32-unknown-unknown:latest");

        // No kernel: the host files have nothing to sit beside.
        let tags = publish_project_to_store(&fluxor, &["runtime"], false).unwrap();
        assert!(
            WASM_HOST_FILES.iter().all(|f| !tags.contains(&host_tag(f))),
            "{tags:?}"
        );

        std::fs::write(release.join("fluxor.wasm"), b"\0asm kernel").unwrap();
        std::fs::write(release.join("host_shims.js"), b"// an older shim\n").unwrap();
        let err = publish_project_to_store(&fluxor, &["runtime"], false)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("host_shims.js") && err.contains("not the tree's"),
            "{err}"
        );
        std::fs::remove_file(release.join("host_shims.js")).unwrap();
        let err = publish_project_to_store(&fluxor, &["runtime"], false)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("host_shims.js") && err.contains("not beside it"),
            "{err}"
        );
        let store = OciStore::open(store_dir.clone()).unwrap();
        assert!(store
            .resolve("fluxor/run/fluxor.wasm-wasm32-unknown-unknown:latest")
            .is_err());

        std::fs::write(release.join("host_shims.js"), bytes("host_shims.js")).unwrap();
        let tags = publish_project_to_store(&fluxor, &["runtime"], false).unwrap();
        for file in WASM_HOST_FILES {
            assert!(tags.contains(&host_tag(file)), "{file}: {tags:?}");
        }

        let report = sync_project(&consumer, false).unwrap();
        let wasm: Vec<&Artifact> = report
            .entries
            .iter()
            .filter(|e| {
                e.kind == "runtime" && e.target.as_deref() == Some("wasm32-unknown-unknown")
            })
            .collect();
        assert_eq!(
            wasm.len(),
            WASM_HOST_FILES.len() + 1,
            "{:?}",
            report.entries
        );
        let epoch = |e: &Artifact| {
            read_pinned_manifest(&store, e)
                .unwrap()
                .annotations
                .get(ANN_ABI_SURFACE)
                .cloned()
                .unwrap()
        };
        let kernel = wasm.iter().find(|e| e.name == "fluxor.wasm").unwrap();
        assert!(wasm.iter().all(|e| epoch(e) == epoch(kernel)));
        let synced = consumer.join("target/wasm32-unknown-unknown/release");
        assert_eq!(
            std::fs::read(synced.join("fluxor.wasm")).unwrap(),
            b"\0asm kernel"
        );
        for file in WASM_HOST_FILES {
            assert_eq!(
                std::fs::read(synced.join(file)).unwrap(),
                std::fs::read(source.join(file)).unwrap(),
                "{file}"
            );
        }
    }

    /// A Fluxor checkout publishing the four crates every module links and,
    /// with `catalog`, its `stacks/`, `targets/` (the `rp2040` silicon
    /// descriptor) and native-module manifests as the catalog.
    fn fake_fluxor(root: &Path, catalog: bool) {
        fake_project(root, "fluxor", &[]);
        for dir in [
            "crates/fluxor-abi",
            "crates/fluxor-sdk",
            "crates/fluxor-rt",
            "crates/fluxor-contracts/src",
        ] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
            std::fs::write(root.join(dir).join("lib.rs"), "pub fn f() {}\n").unwrap();
        }
        std::fs::write(
            root.join("crates/fluxor-contracts/Cargo.toml"),
            "[package]\nname = \"fluxor-contracts\"\n",
        )
        .unwrap();
        if catalog {
            let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
            std::fs::create_dir_all(root.join("stacks")).unwrap();
            std::fs::write(root.join("stacks/README.md"), "stacks\n").unwrap();
            let rel = "targets/silicon/rp2040.toml";
            std::fs::create_dir_all(root.join(rel).parent().unwrap()).unwrap();
            std::fs::copy(repo.join(rel), root.join(rel)).unwrap();
            let native = &crate::test_host::sub("modules/platform/$HOST/$NET/manifest.toml");
            std::fs::create_dir_all(root.join(native).parent().unwrap()).unwrap();
            std::fs::copy(repo.join(native), root.join(native)).unwrap();
        }
    }

    /// A lock written before a pinned project published an artifact gains
    /// that artifact at the next sync: the catalog Fluxor publishes beside
    /// the four crates reaches a consumer whose lock pins only the crates.
    #[test]
    fn sync_adds_an_artifact_a_pinned_project_publishes_later() {
        let _env = env_lock();
        let scratch = tempfile::tempdir().unwrap();
        let fluxor = scratch.path().join("fluxor");
        let consumer = scratch.path().join("consumer");
        fake_project(&consumer, "consumer", &["fluxor"]);
        let _scope = EnvScope::set(&[
            ("FLUXOR_STORE", &scratch.path().join("store")),
            (
                "FLUXOR_WORKSPACE",
                &scratch.path().join("no-workspace.toml"),
            ),
        ]);

        fake_fluxor(&fluxor, false);
        crate::store_publish::publish_project_to_store(&fluxor, &["source"], false).unwrap();
        let first = sync_project(&consumer, false).unwrap();
        assert_eq!(first.entries.len(), 4, "{:?}", first.entries);

        fake_fluxor(&fluxor, true);
        crate::store_publish::publish_project_to_store(&fluxor, &["source"], false).unwrap();
        let second = sync_project(&consumer, false).unwrap();
        let names: Vec<&str> = second.entries.iter().map(|e| e.name.as_str()).collect();
        assert!(
            names.contains(&crate::project::CATALOG_SOURCE),
            "the catalog is pinned: {names:?}"
        );
        assert_eq!(second.entries.len(), 5, "{names:?}");
        assert!(consumer
            .join(crate::project::SYNCED_CATALOG)
            .join("targets/silicon/rp2040.toml")
            .is_file());
        assert!(consumer
            .join(crate::project::SYNCED_CATALOG)
            .join(crate::test_host::sub(
                "modules/platform/$HOST/$NET/manifest.toml"
            ))
            .is_file());
    }

    /// `fluxor update` resolves `[ci] targets` through the catalog it is
    /// pinning: a project with no `targets/` of its own, no install root
    /// and no lock names a target Fluxor publishes.
    #[test]
    fn update_resolves_targets_through_the_catalog_it_pins() {
        let _env = env_lock();
        let scratch = tempfile::tempdir().unwrap();
        let fluxor = scratch.path().join("fluxor");
        fake_fluxor(&fluxor, true);
        let consumer = scratch.path().join("consumer");
        fake_project(&consumer, "consumer", &["fluxor"]);
        let mut toml = std::fs::read_to_string(consumer.join("fluxor.toml")).unwrap();
        toml.push_str("\n[ci]\ntargets = [\"rp2040\"]\n");
        std::fs::write(consumer.join("fluxor.toml"), toml).unwrap();
        let no_install = scratch.path().join("no-install");
        let _scope = EnvScope::set(&[
            ("FLUXOR_STORE", &scratch.path().join("store")),
            (
                "FLUXOR_WORKSPACE",
                &scratch.path().join("no-workspace.toml"),
            ),
            (crate::project::ENV_PROJECT_ROOT, &consumer),
            (crate::project::ENV_INSTALL_ROOT, &no_install),
        ]);
        crate::store_publish::publish_project_to_store(&fluxor, &["source"], false).unwrap();

        crate::store_resolve::cmd_update(&consumer, None).unwrap();
        let lock = read_store_lock(&consumer).unwrap().unwrap();
        assert!(
            lock.artifacts
                .iter()
                .any(|a| a.name == crate::project::CATALOG_SOURCE),
            "{:?}",
            lock.artifacts
        );
        assert!(consumer
            .join(crate::project::SYNCED_CATALOG)
            .join("targets/silicon/rp2040.toml")
            .is_file());
    }

    /// A consumer builds against what Fluxor published while Fluxor's
    /// working tree holds an edit that does not parse: a workspace member
    /// is used through its published pins. Only a project that names the
    /// tree among the workspace's `live_trees` reads it, and is then refused
    /// naming the tree.
    #[test]
    fn a_member_tree_mid_edit_reaches_only_a_project_that_reads_it_live() {
        let _env = env_lock();
        let scratch = tempfile::tempdir().unwrap();
        let fluxor = scratch.path().join("fluxor-checkout");
        fake_project(&fluxor, "producer", &[]);
        std::fs::create_dir_all(fluxor.join("modules/common")).unwrap();
        std::fs::write(fluxor.join("modules/common/core.rs"), "pub fn f() {}\n").unwrap();
        let consumer = scratch.path().join("consumer");
        fake_project(&consumer, "consumer", &["producer"]);
        let store = scratch.path().join("store");
        let ws = scratch.path().join("workspace.toml");
        let _scope = EnvScope::set(&[("FLUXOR_STORE", &store), ("FLUXOR_WORKSPACE", &ws)]);
        crate::store_publish::publish_project_to_store(&fluxor, &["source"], false).unwrap();

        // The checkout, after publishing, holds an ABI surface whose
        // registry does not parse: another session's edit in progress.
        let surface = fluxor.join("crates/fluxor-abi/src/abi_surface");
        std::fs::create_dir_all(&surface).unwrap();
        std::fs::write(surface.join("srcpin.rs"), "").unwrap();
        std::fs::create_dir_all(fluxor.join("crates/fluxor-abi/registry")).unwrap();
        std::fs::write(
            fluxor.join("crates/fluxor-abi/registry/registry.toml"),
            "[[contract]\ngrant = \n",
        )
        .unwrap();
        assert!(
            crate::abi_pin::compute(&fluxor).is_err(),
            "the tree is broken"
        );

        let workspace = |live: bool| {
            let live = if live {
                format!("\"{}\"", fluxor.display())
            } else {
                String::new()
            };
            std::fs::write(
                &ws,
                format!(
                    "[workspace]\nmembers = [\"{}\"]\nlive_trees = [{live}]\n",
                    fluxor.display()
                ),
            )
            .unwrap();
        };

        workspace(false);
        let report = sync_project(&consumer, false).expect("built against the published pins");
        assert_eq!(report.entries.len(), 1);
        assert!(consumer
            .join("target/fluxor/producer-common/core.rs")
            .is_file());

        workspace(true);
        let e = sync_project(&consumer, false).unwrap_err().to_string();
        assert!(
            e.contains("the live Fluxor tree")
                && e.contains(&fluxor.display().to_string())
                && e.contains("live_trees"),
            "{e}"
        );
    }

    /// A producer republish (retag) must never break a workspace
    /// member's existing pin: the member's lockfile pins a manifest
    /// digest, so the retag sweep must keep that manifest's whole
    /// closure — layer blobs included — and the member's next sync
    /// must still materialise.
    #[test]
    fn producer_republish_keeps_member_pin_consumable() {
        let _env = env_lock();
        let scratch = tempfile::tempdir().unwrap();
        let producer = scratch.path().join("producer");
        fake_project(&producer, "producer", &[]);
        std::fs::create_dir_all(producer.join("modules/common")).unwrap();
        std::fs::write(producer.join("modules/common/core.rs"), "pub fn a() {}\n").unwrap();
        let consumer = scratch.path().join("consumer");
        fake_project(&consumer, "consumer", &["producer"]);
        // The consumer is a workspace member, so its lockfile pins are
        // sweep roots.
        let ws_file = scratch.path().join("workspace.toml");
        std::fs::write(
            &ws_file,
            format!(
                "[workspace]\nmembers = [\"{}\"]\n",
                consumer.to_str().unwrap()
            ),
        )
        .unwrap();

        let _scope = EnvScope::set(&[
            ("FLUXOR_STORE", &scratch.path().join("store")),
            ("FLUXOR_WORKSPACE", &ws_file),
        ]);
        crate::store_publish::publish_project_to_store(&producer, &["source"], false).unwrap();
        let report = sync_project(&consumer, false).unwrap();
        let pinned = report.entries[0].digest.clone();

        // Producer republishes changed content: the old manifest is
        // displaced from the index and swept.
        std::fs::write(producer.join("modules/common/core.rs"), "pub fn b() {}\n").unwrap();
        crate::store_publish::publish_project_to_store(&producer, &["source"], false).unwrap();

        // The pinned manifest AND every blob it references survive.
        let store = OciStore::open(scratch.path().join("store")).unwrap();
        let manifest =
            read_pinned_manifest(&store, &report.entries[0]).expect("pinned manifest readable");
        for l in &manifest.layers {
            assert!(
                store.has_blob(&l.digest),
                "layer {} of pinned manifest {pinned} swept — dangling manifest",
                l.digest
            );
        }
        // A cleaned checkout re-materialises from the pinned blobs, so
        // this replay actually reads the layer.
        std::fs::remove_dir_all(consumer.join("target")).unwrap();
        ensure_synced(&consumer).expect("member pin still materialises after producer republish");
    }

    /// (2) A mixed-epoch set is the exact hard error naming
    /// `fluxor update`.
    #[test]
    fn mixed_epoch_set_is_a_hard_error() {
        let scratch = tempfile::tempdir().unwrap();
        let store = OciStore::open(scratch.path().join("store")).unwrap();
        for (project, epoch) in [("alpha", "aa11"), ("beta", "bb22")] {
            let txn = store.begin_publish().unwrap();
            let meta = ArtifactMeta {
                project,
                provenance: "local-build",
                source_rev: None,
                abi_surface_hex: epoch,
                input_digest_hex: Some("cafe"),
                ci_digest_hex: None,
            };
            let prepared = store
                .prepare_source(
                    &format!("{project}-common"),
                    "0.0.1",
                    &[("core.rs".to_string(), b"pub fn x() {}\n".to_vec())],
                    &meta,
                )
                .unwrap();
            store
                .commit_publish(&txn, project, "0.0.1", vec![prepared], None)
                .unwrap();
        }
        let mut entries = Vec::new();
        for project in ["alpha", "beta"] {
            let idx_desc = store.resolve(&format!("{project}/meta:latest")).unwrap();
            let idx: crate::oci_store::ImageIndex =
                serde_json::from_slice(&store.read_blob(&idx_desc.digest).unwrap()).unwrap();
            for child in &idx.manifests {
                entries.push(
                    crate::store_resolve::artifact_from_descriptor(child)
                        .unwrap()
                        .unwrap(),
                );
            }
        }
        assert_eq!(entries.len(), 2);
        let err = crate::store_resolve::check_epoch(&entries, &store, &BTreeMap::new())
            .unwrap_err()
            .to_string();
        assert!(err.contains("mixed-epoch artifact set"), "{err}");
        assert!(err.contains("run `fluxor update`"), "{err}");
    }

    /// (3) A failed materialisation leaves the lockfile untouched.
    #[test]
    fn sync_failure_leaves_lockfile_untouched() {
        let _env = env_lock();
        let scratch = tempfile::tempdir().unwrap();
        let producer = scratch.path().join("producer");
        fake_project(&producer, "producer", &[]);
        std::fs::create_dir_all(producer.join("modules/common")).unwrap();
        std::fs::write(producer.join("modules/common/core.rs"), "pub fn y() {}\n").unwrap();
        let consumer = scratch.path().join("consumer");
        fake_project(&consumer, "consumer", &["producer"]);

        let _scope = EnvScope::set(&[
            ("FLUXOR_STORE", &scratch.path().join("store")),
            (
                "FLUXOR_WORKSPACE",
                &scratch.path().join("no-workspace.toml"),
            ),
        ]);
        crate::store_publish::publish_project_to_store(&producer, &["source"], false).unwrap();

        // Blow away the tar layer blob so materialisation must fail
        // after resolution succeeds.
        let store = OciStore::open(scratch.path().join("store")).unwrap();
        let desc = store
            .resolve("producer/src/producer-common:latest")
            .unwrap();
        let manifest = store.read_manifest(&desc).unwrap();
        std::fs::remove_file(store.blob_path(&manifest.layers[0].digest).unwrap()).unwrap();

        let err = sync_project(&consumer, false).unwrap_err().to_string();
        assert!(
            err.contains(&format!(
                "manifest {} is present but the layer it references cannot be read",
                desc.digest
            )),
            "{err}"
        );
        // The underlying `read_blob` cause survives, naming the layer
        // and distinguishing absence from corruption.
        assert!(
            err.contains(&format!("blob {} not in store", manifest.layers[0].digest)),
            "{err}"
        );
        // The remedy must be one that terminates: republish alone mints
        // a new manifest and leaves this pin broken.
        assert!(
            err.contains("run `fluxor update` to repin")
                && err.contains("re-run `fluxor store pull`"),
            "{err}"
        );
        assert!(
            !lockfile_path_exists(&consumer),
            "failed materialisation must not commit a pin"
        );
    }

    /// The other half of the pair: the manifest itself is gone, not a
    /// layer under it. That IS "no longer in store", and `fluxor update`
    /// alone repairs it (the tag now names a different manifest), so the
    /// two messages must stay distinct.
    #[test]
    fn missing_pinned_manifest_names_fluxor_update() {
        let _env = env_lock();
        let scratch = tempfile::tempdir().unwrap();
        let producer = scratch.path().join("producer");
        fake_project(&producer, "producer", &[]);
        std::fs::create_dir_all(producer.join("modules/common")).unwrap();
        std::fs::write(producer.join("modules/common/core.rs"), "pub fn w() {}\n").unwrap();
        let consumer = scratch.path().join("consumer");
        fake_project(&consumer, "consumer", &["producer"]);

        let _scope = EnvScope::set(&[
            ("FLUXOR_STORE", &scratch.path().join("store")),
            (
                "FLUXOR_WORKSPACE",
                &scratch.path().join("no-workspace.toml"),
            ),
        ]);
        crate::store_publish::publish_project_to_store(&producer, &["source"], false).unwrap();
        let report = sync_project(&consumer, false).unwrap();
        let pinned = report.entries[0].digest.clone();

        // Delete the pinned manifest blob and force a re-materialisation
        // from the existing lockfile.
        let store = OciStore::open(scratch.path().join("store")).unwrap();
        std::fs::remove_file(store.blob_path(&pinned).unwrap()).unwrap();
        std::fs::remove_dir_all(consumer.join("target")).unwrap();

        let err = ensure_synced(&consumer).unwrap_err().to_string();
        assert!(
            err.contains(&format!(
                "({pinned}) no longer in store — run `fluxor update`"
            )),
            "{err}"
        );
    }

    fn lockfile_path_exists(pr: &Path) -> bool {
        crate::store_resolve::lockfile_path(pr).exists()
    }

    /// The canonical-tar extractor round-trips the writer and rejects
    /// traversal.
    #[test]
    fn ustar_extractor_roundtrip_and_traversal_guard() {
        let files = vec![
            ("a/mod.rs".to_string(), b"pub fn a() {}\n".to_vec()),
            ("b.rs".to_string(), vec![7u8; 513]),
        ];
        let tar = crate::oci_store::canonical_tar(&files).unwrap();
        let dir = tempfile::tempdir().unwrap();
        extract_ustar(&tar, dir.path()).unwrap();
        assert_eq!(
            std::fs::read(dir.path().join("a/mod.rs")).unwrap(),
            b"pub fn a() {}\n"
        );
        assert_eq!(
            std::fs::read(dir.path().join("b.rs")).unwrap(),
            vec![7u8; 513]
        );

        // Hand-craft a traversal entry: reuse a valid header and
        // corrupt the name (checksum is not what protects us here).
        let mut evil = tar.clone();
        evil[0..12].copy_from_slice(b"../evil.rs\0\0");
        assert!(extract_ustar(&evil, dir.path()).is_err());
    }

    /// The ci live-staleness gate: no workspace file → `None` (skip);
    /// a member dependency that has never published, or has unpublished
    /// work → one finding naming it; published and current → nothing.
    #[test]
    fn live_staleness_gate_states() {
        let _env = env_lock();
        let scratch = tempfile::tempdir().unwrap();
        let producer = scratch.path().join("producer");
        fake_project(&producer, "producer", &[]);
        std::fs::create_dir_all(producer.join("modules/common")).unwrap();
        std::fs::write(producer.join("modules/common/core.rs"), "pub fn z() {}\n").unwrap();
        let consumer = scratch.path().join("consumer");
        fake_project(&consumer, "consumer", &["producer"]);

        // (0) No workspace file → skip.
        let no_ws = scratch.path().join("no-workspace.toml");
        let _scope = EnvScope::set(&[
            ("FLUXOR_STORE", &scratch.path().join("store")),
            ("FLUXOR_WORKSPACE", &no_ws),
        ]);
        assert!(live_staleness_report(&consumer).unwrap().is_none());

        // (1) Dependency never published → one finding naming it.
        let ws_file = scratch.path().join("workspace.toml");
        std::fs::write(
            &ws_file,
            format!("[workspace]\nmembers = [\"{}\"]\n", producer.display()),
        )
        .unwrap();
        std::env::set_var("FLUXOR_WORKSPACE", &ws_file);
        let found = live_staleness_report(&consumer).unwrap().unwrap();
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("never been published"), "{found:?}");

        // (2) Published and unchanged → nothing.
        crate::store_publish::publish_project_to_store(&producer, &["source"], false).unwrap();
        let found = live_staleness_report(&consumer).unwrap().unwrap();
        assert!(found.is_empty(), "{found:?}");

        // (3) Dependency edited since publish → one finding naming the
        // artifact and the cause.
        std::fs::write(
            producer.join("modules/common/core.rs"),
            "pub fn z() -> u32 { 9 }\n",
        )
        .unwrap();
        let found = live_staleness_report(&consumer).unwrap().unwrap();
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("producer-common"), "{found:?}");
        assert!(found[0].contains("sources changed"), "{found:?}");
    }

    /// A stack named for its module (`font_bake`) carries no input
    /// digest; the module is current when its own digest matches.
    #[test]
    fn a_stack_sharing_a_module_name_is_not_staleness() {
        use crate::oci_store::{Descriptor, ImageIndex, ANN_KIND, ANN_MODULE_NAME};
        let child = |kind: &str, reference: &str, input: Option<&str>| {
            let mut annotations = crate::oci_store::Annotations::new();
            annotations.insert(ANN_KIND.into(), kind.into());
            annotations.insert(ANN_REF_NAME.into(), reference.into());
            if kind == "module" {
                annotations.insert(ANN_MODULE_NAME.into(), "font_bake".into());
            }
            if let Some(d) = input {
                annotations.insert(ANN_INPUT_DIGEST.into(), d.into());
            }
            Descriptor {
                media_type: "application/vnd.oci.image.manifest.v1+json".into(),
                digest: format!("sha256:{:064}", reference.len()),
                size: 1,
                annotations,
            }
        };
        let idx = ImageIndex {
            schema_version: 2,
            media_type: "application/vnd.oci.image.index.v1+json".into(),
            manifests: vec![
                child("module", "aarch64/font_bake:0.0.1", Some("abc")),
                child("stack", "stack/font_bake:0.1.0", None),
            ],
        };
        let published = index_artifacts(&idx).unwrap();
        let current = BTreeMap::from([("font_bake".to_string(), "abc".to_string())]);
        assert!(stale_artifacts(&current, "e", Some(&published)).is_empty());
        let edited = BTreeMap::from([("font_bake".to_string(), "def".to_string())]);
        assert_eq!(
            stale_artifacts(&edited, "e", Some(&published)),
            vec![("font_bake".to_string(), StaleReason::Inputs)]
        );
    }

    /// The root project of the family declares no dependencies. The phase
    /// must have nothing to say about it — it must not compare the
    /// checkout against its own published artefacts, which is a
    /// comparison no build depends on.
    #[test]
    fn a_project_with_no_member_dependencies_skips() {
        let _env = env_lock();
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().join("root");
        fake_project(&root, "root", &[]);
        std::fs::create_dir_all(root.join("modules/common")).unwrap();
        std::fs::write(root.join("modules/common/core.rs"), "pub fn z() {}\n").unwrap();

        // `root` is itself a workspace member, and has never published.
        let ws_file = scratch.path().join("workspace.toml");
        std::fs::write(
            &ws_file,
            format!("[workspace]\nmembers = [\"{}\"]\n", root.display()),
        )
        .unwrap();
        let _scope = EnvScope::set(&[
            ("FLUXOR_STORE", &scratch.path().join("store")),
            ("FLUXOR_WORKSPACE", &ws_file),
        ]);

        assert!(
            live_staleness_report(&root).unwrap().is_none(),
            "a project with no member dependencies has nothing to compare"
        );
    }

    /// An artifact whose sources are untouched but whose published epoch
    /// differs is stale for a DIFFERENT reason, and says so. The two are
    /// separable only because the epoch is its own annotation rather than a
    /// term in the input digest: folded in, an ABI-surface move would be
    /// indistinguishable from an edit, and a whole project's worth of
    /// modules would each report a source change nobody made.
    #[test]
    fn epoch_drift_is_a_distinct_reason_from_an_edit() {
        let child = |input: &str, epoch: &str| PublishedArtifact {
            input_digest: Some(input.to_string()),
            epoch: Some(epoch.to_string()),
        };
        let published = |input: &str, epoch: &str| {
            let mut m = BTreeMap::new();
            m.insert("mod_a".to_string(), vec![child(input, epoch)]);
            m
        };
        let mut current = BTreeMap::new();
        current.insert("mod_a".to_string(), "aaaa".to_string());

        // Same inputs, same epoch → current.
        let map = published("aaaa", "e1");
        assert!(stale_artifacts(&current, "e1", Some(&map)).is_empty());

        // Same inputs, moved epoch → stale, but as a restage not an edit.
        let map = published("aaaa", "e0");
        assert_eq!(
            stale_artifacts(&current, "e1", Some(&map)),
            vec![("mod_a".to_string(), StaleReason::Epoch)]
        );

        // Edited inputs → reported as the edit, not as epoch drift, even
        // when both moved: the edit is the actionable fact.
        let map = published("bbbb", "e0");
        assert_eq!(
            stale_artifacts(&current, "e1", Some(&map)),
            vec![("mod_a".to_string(), StaleReason::Inputs)]
        );

        // A source artifact carries no epoch annotation; a missing one is
        // not drift.
        let mut map = published("aaaa", "e0");
        map.get_mut("mod_a").unwrap()[0].epoch = None;
        assert!(stale_artifacts(&current, "e1", Some(&map)).is_empty());

        // A module publishes one child per ABI shelf. It is current only
        // when every one of them is: a shelf left behind at older inputs
        // is a shelf a consumer may resolve, whichever child reads first.
        let mut map = published("aaaa", "e1");
        map.get_mut("mod_a").unwrap().push(child("bbbb", "e0"));
        assert_eq!(
            stale_artifacts(&current, "e1", Some(&map)),
            vec![("mod_a".to_string(), StaleReason::Inputs)]
        );
        let mut map = published("aaaa", "e1");
        map.get_mut("mod_a").unwrap().push(child("aaaa", "e0"));
        assert_eq!(
            stale_artifacts(&current, "e1", Some(&map)),
            vec![("mod_a".to_string(), StaleReason::Epoch)]
        );
    }

    /// A whole module set going stale for one reason must read as one
    /// cause, not as a wall of names that hides it.
    #[test]
    fn describe_stale_groups_large_sets_by_reason() {
        let many: Vec<(String, StaleReason)> = (0..40)
            .map(|i| (format!("mod_{i}"), StaleReason::Epoch))
            .collect();
        let line = describe_stale(&many);
        assert_eq!(line, "40 artifacts: ABI surface moved");

        // A small set still names its artifacts, which is what makes the
        // message actionable when it is actionable.
        let few = vec![
            ("fat32".to_string(), StaleReason::Inputs),
            ("nvme".to_string(), StaleReason::Inputs),
        ];
        assert_eq!(describe_stale(&few), "fat32, nvme: sources changed");
    }

    /// `ensure_synced` on a declared dependency with no pin names
    /// `fluxor sync`.
    #[test]
    fn ensure_synced_requires_entries_for_declared_deps() {
        let scratch = tempfile::tempdir().unwrap();
        let consumer = scratch.path().join("consumer");
        fake_project(&consumer, "consumer", &["producer"]);
        let err = ensure_synced(&consumer).unwrap_err().to_string();
        assert!(
            err.contains("dependency 'producer' has no lockfile entry — run `fluxor sync`"),
            "{err}"
        );
    }

    /// Runtime staleness is measured against the binary itself: equal
    /// bytes are quiet, different bytes warn, and a cleaned tree with
    /// no build output is quiet because nothing was measured.
    #[test]
    fn runtime_staleness_compares_the_binary_not_the_rev() {
        let scratch = tempfile::tempdir().unwrap();
        let store = OciStore::open(scratch.path().join("store")).unwrap();
        let member = scratch.path().join("fluxor");
        let bin = member.join("target/host-triple/release/fluxor");
        std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
        std::fs::write(&bin, b"published build\n").unwrap();

        let txn = store.begin_publish().unwrap();
        let meta = ArtifactMeta {
            project: "fluxor",
            provenance: "local-build",
            source_rev: None,
            abi_surface_hex: "aa11",
            input_digest_hex: None,
            ci_digest_hex: None,
        };
        let prepared = store
            .prepare_runtime(
                "fluxor",
                "0.0.1",
                "host-triple",
                RuntimePlacement::Release,
                b"published build\n",
                &meta,
            )
            .unwrap();
        let refs = store
            .commit_publish(&txn, "fluxor", "0.0.1", vec![prepared], None)
            .unwrap();
        let entry = Artifact {
            kind: "runtime".into(),
            name: "fluxor".into(),
            project: "fluxor".into(),
            target: Some("host-triple".into()),
            digest: refs[0].digest.clone(),
            reference: "fluxor/run/fluxor-host-triple:0.0.1".into(),
            content: None,
        };

        assert!(!runtime_differs_from_build(&store, &entry, &member).unwrap());
        std::fs::write(&bin, b"rebuilt, not republished\n").unwrap();
        assert!(runtime_differs_from_build(&store, &entry, &member).unwrap());
        std::fs::remove_file(&bin).unwrap();
        assert!(!runtime_differs_from_build(&store, &entry, &member).unwrap());
    }
}
