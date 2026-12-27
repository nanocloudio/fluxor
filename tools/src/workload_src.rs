//! Workload package source, emission and launch.
//!
//! A thin TOML source manifest — non-derivable fields only — from which
//! `fluxor build <workload.toml>` emits the package format the agent
//! consumes (`workload.json` + `resources.json` + `graph.yaml`), plus the
//! per-target node image (`node.img`) of this project's own build. Emitting a
//! package calls the same `build_one` a plain `fluxor build <graph>` calls,
//! so a package's blobs are byte-for-byte what building the graph directly
//! produces.
//!
//! Package-layout rule: the source manifest REFERENCES a whole per-target
//! graph file, one per implementation. It never merges, patches or
//! synthesises graphs — a target's graph is the file checked in for it, so
//! what shipped can be read as-is. A graph that includes stacks
//! (`include:`) ships expanded: the includes resolve against the graph's own
//! location when the package is emitted, so the package is whole without the
//! files and pins its source tree held, and everything read from it — its
//! module references, its state sum, a run's module check — sees the
//! stacks' modules. The source manifest is identity only; the package's
//! params are its graph's `params:`, carried in the package's graph and in
//! `workload.json`.
//!
//! Layout emitted under `target/fluxor/<name>/`:
//!
//! ```text
//! target/fluxor/<name>/
//!   workload.json                    # all implementations
//!   <target>/{workload.json, graph.yaml, resources.json,   # flat triple —
//!             node.img,                                   # agent-committable
//!             modules/<artifact>.{fmod,toml}}             # what a launch loads
//! ```
//!
//! A target with more than one implementation — an applet's verbs and their
//! selections ([`fluxor_tools::applet_verbs`]) — carries each one's graph
//! and resource profile as `graph.<i>.yaml` and `resources.<i>.json`, `<i>`
//! its index in `workload.json`, beside one `modules/` holding every module
//! they pin ([`fluxor_tools::workload::implementation_files`]).
//!
//! A page — an applet's implementation for the browser, which a launch
//! serves ([`fluxor_tools::workload::PageHost`]) — lies under `wasm/`: its
//! numbered documents, what the build steps of its `assets:` wrote in
//! `assets.<i>/`, the browser's `modules/`, its file server's
//! `stack.file_server.yaml`, and that stack's modules, built for the host
//! that serves it, in `host-modules/`.
//!
//! `workload.json` is duplicated into each target dir so that dir is
//! directly consumable by `fluxor agent commit --package`, which expects the
//! flat triple in one directory. The package pins each artifact by sha256 in
//! `workload.json`, and every consumer re-hashes the files it reads and
//! refuses a mismatch.
//!
//! Only implementations for a process host (`[kernel] process`) and pages
//! are emitted; other implementations are skipped with a notice.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::build_step::AssetSteps;
use crate::error::{Error, Result};
use fluxor_tools::packaging::SourceManifest;
use fluxor_tools::params::{self, ParamSpec, ParamValue};
use fluxor_tools::workload::{
    asset_file, validate, AssetRef, Bindings, Contract, DigestRef, Export, Health, Implementation,
    ModuleRef, PageHost, ResourceProfileDoc, Target, UpdatePolicy, WorkloadManifest,
    ASSET_DIR_PREFIX, FILE_SERVER, PAGE_HOST_MODULES,
};

/// The package source manifest, read by the one reader `fluxor ci` and the
/// publish sweep check with ([`fluxor_tools::packaging::parse_source_manifest`]).
fn parse_source_manifest(text: &str) -> Result<SourceManifest> {
    fluxor_tools::packaging::parse_source_manifest(text).map_err(Error::Config)
}

// ============================================================================
// Graph facts (derived, never declared)
// ============================================================================

/// The graph facts a package derives rather than declares: its module
/// entries, its first module's type, and the module/edge counts that seed
/// the resource profile. Platform-stack modules are NOT counted — they are
/// node substrate, not workload footprint.
struct GraphFacts {
    entries: Vec<serde_json::Value>,
    first_module: Option<String>,
    modules: u16,
    edges: u16,
}

/// The facts of a package graph. The graph is the expanded one
/// ([`resolve_graph`]): facts read from a graph that still includes stacks
/// would miss their modules, so one is refused.
fn graph_facts(template: &str) -> Result<GraphFacts> {
    let doc = params::parse_graph(template).map_err(Error::Config)?.doc;
    if includes_stacks(&doc) {
        return Err(Error::Config(
            "the graph still includes stacks; a package carries its graph with every \
             include expanded — emit the package again"
                .into(),
        ));
    }
    let modules = doc
        .get("modules")
        .and_then(|m| m.as_sequence())
        .cloned()
        .unwrap_or_default();
    let entries: Vec<serde_json::Value> = modules
        .iter()
        .map(|m| serde_json::to_value(m).map_err(|e| Error::Config(e.to_string())))
        .collect::<Result<_>>()?;
    let first_module = entries
        .first()
        .map(|e| {
            crate::module_resolver::entry_identity(e)
                .map(|(_, ty, _)| ty.to_string())
                .ok_or_else(|| Error::Config("graph module without name/type".into()))
        })
        .transpose()?;
    let edges = doc
        .get("wiring")
        .and_then(|w| w.as_sequence())
        .map(|w| w.len())
        .unwrap_or(0);
    Ok(GraphFacts {
        modules: modules.len() as u16,
        first_module,
        entries,
        edges: edges as u16,
    })
}

/// What a package pins of its graph's modules.
#[derive(Default)]
struct PackageModules {
    /// Each artefact's name and bytes, in declaration order.
    artefacts: Vec<(String, Vec<u8>)>,
    /// Each artefact's name and the `manifest.toml` text it resolved with.
    manifests: Vec<(String, String)>,
    /// The resident state they record, in bytes.
    state: u64,
    /// How many record none.
    unknown: usize,
    /// The artefacts that are the project's own modules.
    own: Vec<String>,
    /// The artefacts holding the `host_process.exec` grant.
    exec_grant: Vec<String>,
    /// The module ABI they are built for.
    abi: String,
}

impl PackageModules {
    /// Add the artefacts of `more`, built for the same ABI, that this does
    /// not hold, with their manifests. The state sum and the grants stay
    /// those of the graph's own.
    fn merge(&mut self, more: PackageModules) {
        if self.abi.is_empty() {
            self.abi = more.abi;
        }
        for (artefact, manifest) in more.artefacts.into_iter().zip(more.manifests) {
            if !self.artefacts.iter().any(|(n, _)| *n == artefact.0) {
                self.artefacts.push(artefact);
                self.manifests.push(manifest);
            }
        }
        for name in more.own {
            if !self.own.contains(&name) {
                self.own.push(name);
            }
        }
    }

    /// The references an implementation pins them by.
    fn refs(&self) -> Vec<ModuleRef> {
        self.artefacts
            .iter()
            .map(|(name, bytes)| ModuleRef {
                name: name.clone(),
                digest: sha256_ref(bytes),
            })
            .collect()
    }

    /// Add them to what a package's publish carries, one artefact once.
    fn pack(self, into: &mut Vec<EmittedModule>) {
        for (name, bytes) in self.artefacts {
            if !into.iter().any(|m| m.name == name && m.abi == self.abi) {
                into.push(EmittedModule {
                    own: self.own.contains(&name),
                    name,
                    bytes,
                    abi: self.abi.clone(),
                });
            }
        }
    }
}

/// The module artefacts a package pins for the modules `facts` names, each
/// resolved as the build of its graph resolves it ([`pin_modules`]).
fn package_modules(
    facts: &GraphFacts,
    r: &crate::module_resolver::ModuleResolver,
) -> Result<PackageModules> {
    // The `trust_store` a run's composer adds for `trust = "system"`.
    let added = crate::config::package_needs_trust_store(&facts.entries)
        .then(|| serde_json::json!({ "name": "trust_store" }));
    let named = facts
        .entries
        .iter()
        .chain(added.iter())
        .map(|entry| {
            let (name, ty, variant) = crate::module_resolver::entry_identity(entry)
                .ok_or_else(|| Error::Config("graph module without name/type".into()))?;
            r.require(name, ty, variant)
        })
        .collect::<Result<Vec<_>>>()?;
    pin_modules(&named, r)
}

/// `modules` as a package pins them: name and bytes, in the order given, two
/// instances of one artefact once. A host-provider module, which the host
/// realises, is pinned by none. Returns the artefacts and the resident state
/// they record (`module_facts!`, read at pack time), with the number that
/// record none.
fn pin_modules(
    modules: &[std::rc::Rc<crate::module_resolver::ModuleArtifact>],
    r: &crate::module_resolver::ModuleResolver,
) -> Result<PackageModules> {
    let fixtures = r.project_root().join("modules/fixtures");
    let mut out: Vec<(String, Vec<u8>)> = Vec::new();
    let mut manifests: Vec<(String, String)> = Vec::new();
    let mut own: Vec<String> = Vec::new();
    let mut exec_grant: Vec<String> = Vec::new();
    let (mut state, mut unknown) = (0u64, 0usize);
    for a in modules {
        if a.is_host_provider() || out.iter().any(|(n, _)| *n == a.artifact) {
            continue;
        }
        // fixtures/ modules are test instruments, never part of a shipped
        // workload package.
        if a.source_dir().is_some_and(|d| d.starts_with(&fixtures)) {
            return Err(Error::Config(format!(
                "module '{}' is a fixtures-layer test instrument and cannot be referenced \
                 by a workload package",
                a.type_name
            )));
        }
        let info = a.module_info()?.expect("a PIC module");
        match info.manifest.state_bytes_64 {
            0 => unknown += 1,
            n => state += n as u64 * 64,
        }
        if matches!(a.origin, crate::module_resolver::Origin::Tree { .. }) {
            own.push(a.artifact.clone());
        }
        if holds_exec_grant(&info.manifest)? {
            exec_grant.push(a.artifact.clone());
        }
        manifests.push((a.artifact.clone(), r.manifest_text(a)?));
        out.push((a.artifact.clone(), info.data.clone()));
    }
    Ok(PackageModules {
        artefacts: out,
        manifests,
        state,
        unknown,
        own,
        exec_grant,
        abi: match r.abi() {
            crate::module_resolver::Abi::Module(abi) => abi.clone(),
            crate::module_resolver::Abi::Unplaced => String::new(),
        },
    })
}

/// The stacks a package graph composes with by bound name, `bindings` (its
/// build steps', `assets:` `build: "@<binding>"`, or a page's file server),
/// each resolved as `project_root` binds it and pinned by
/// the digest of its document, with the document; and the modules those
/// stacks compose, resolved by `r`. A stack whose own
/// params take build steps is carried with their bytes written out, as the
/// graph is.
fn bound_stacks(
    bindings: &[String],
    graph_path: &Path,
    project_root: &Path,
    r: &crate::module_resolver::ModuleResolver,
    verbose: bool,
) -> Result<(
    Vec<(fluxor_tools::workload::BuildStackRef, String)>,
    PackageModules,
)> {
    let at = |e: String| Error::Config(format!("{}: {e}", graph_path.display()));
    let ctx = fluxor_tools::stack::IncludeContext {
        graph_dir: fluxor_tools::stack::graph_dir(graph_path),
        project_root,
        store_root: None,
        params: &BTreeMap::new(),
    };
    let mut pins = Vec::new();
    let mut entries: Vec<serde_json::Value> = Vec::new();
    for binding in bindings.iter().cloned() {
        let (stack, text) = fluxor_tools::stack::bound_document(&binding, &ctx)
            .map_err(|e| at(format!("`@{binding}`: {e}")))?;
        let text = match stack.with_inline_steps() {
            Some(modules) => bake_stack(modules, &text, graph_path, r, verbose)
                .map_err(|e| at(format!("`@{binding}`, stack '{}': {e}", stack.name)))?,
            None => text,
        };
        entries.extend(stack.module_identities());
        pins.push((
            fluxor_tools::workload::BuildStackRef {
                binding,
                stack: stack.name,
                digest: sha256_ref(text.as_bytes()),
            },
            text,
        ));
    }
    let facts = GraphFacts {
        modules: entries.len() as u16,
        first_module: None,
        entries,
        edges: 0,
    };
    Ok((pins, package_modules(&facts, r)?))
}

/// A stack document's `text` with the bytes of its inline build steps
/// written out: `modules` is the stack's, its steps marked with the
/// document's directory.
fn bake_stack(
    mut modules: serde_json::Value,
    text: &str,
    graph_path: &Path,
    r: &crate::module_resolver::ModuleResolver,
    verbose: bool,
) -> std::result::Result<String, String> {
    crate::build_step::settle_for_package(&mut modules, Path::new("."), AssetSteps::AtLaunch)?;
    crate::graph_assets::build_params(
        &mut modules,
        graph_path,
        r,
        crate::graph_assets::Steps::Run { verbose },
    )
    .map_err(|e| e.to_string())?;
    let mut doc: serde_yaml::Value = serde_yaml::from_str(text).map_err(|e| e.to_string())?;
    doc["modules"] = serde_yaml::to_value(&modules["modules"]).map_err(|e| e.to_string())?;
    serde_yaml::to_string(&doc).map_err(|e| e.to_string())
}

/// The process host a page is served by where it is launched, which is the
/// build host, and the resolver of its modules.
fn page_server(
    project_root: &Path,
) -> Result<(
    crate::target::TargetDescriptor,
    crate::module_resolver::ModuleResolver,
)> {
    let host = crate::target::load_target(crate::target::build_host()?.name, project_root)?;
    let shelf = project_root.join(crate::modules_build::modules_dir_for(&host));
    let r = crate::module_resolver::ModuleResolver::for_project(
        project_root,
        crate::module_resolver::Abi::Module(host.module_abi().to_string()),
        Some(shelf),
    )?;
    Ok((host, r))
}

/// How `workload.json` names the target `desc`.
fn implementation_target(desc: &crate::target::TargetDescriptor) -> Target {
    Target {
        family: desc.family.clone(),
        architecture: desc.module_abi().to_string(),
        fluxor_abi: 1,
    }
}

/// Check that this machine's process host composes what serves a page: the
/// graph a launch writes for it, around the `@file_server` `project_root`
/// binds. `dir`, under the project, is where the check writes.
fn check_page_server(project_root: &Path, dir: &Path, verbose: bool) -> Result<()> {
    let host = crate::target::build_host()?.name;
    let graph = dir.join("page_host.yaml");
    let doc = crate::scenario::host_graph(host, 1, &project_root.join("target"));
    std::fs::write(
        &graph,
        serde_yaml::to_string(&doc).map_err(|e| Error::Config(e.to_string()))?,
    )?;
    crate::build_one_from(&graph, Some(&dir.join("page_host.img")), None, verbose)
        .map(|_| ())
        .map_err(|e| Error::Config(format!("what serves its page does not build: {e}")))
}

/// Does a module of `manifest` hold the `host_process.exec` grant, which
/// every host-command op needs.
fn holds_exec_grant(manifest: &crate::manifest::Manifest) -> Result<bool> {
    let bit = fluxor_abi::registry::grant::HOST_PROCESS_EXEC;
    Ok(manifest.grant_set()?[1] & (1u64 << bit) != 0)
}

/// Refuse a `[host_process] allow` no module of the package can use: the
/// commands are run only by a module holding `host_process.exec`, so a
/// declaration without one is a grant nothing asked for.
fn check_host_process(
    package: &str,
    allow: &[String],
    exec_grant: &[String],
) -> std::result::Result<(), String> {
    if allow.is_empty() || !exec_grant.is_empty() {
        return Ok(());
    }
    Err(format!(
        "workload package '{package}' declares [host_process] allow = [{}], but none of its \
         modules holds the `host_process.exec` grant that running a host command needs",
        allow
            .iter()
            .map(|c| format!("\"{c}\""))
            .collect::<Vec<_>>()
            .join(", ")
    ))
}

/// A package's `modules/`: each module it pins as the `.fmod` and the
/// `manifest.toml` (`<artifact>.toml`) it was packed with, so a launch of
/// the package resolves its modules from the package alone. Whatever an
/// earlier emit left there is replaced.
fn write_package_modules(
    dir: &Path,
    modules: &[(String, Vec<u8>)],
    manifests: &[(String, String)],
) -> Result<()> {
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir)?;
    for (name, bytes) in modules {
        std::fs::write(dir.join(format!("{name}.fmod")), bytes)?;
    }
    for (name, text) in manifests {
        std::fs::write(
            dir.join(format!(
                "{name}.{}",
                crate::module_resolver::PACKAGED_MANIFEST_EXT
            )),
            text,
        )?;
    }
    Ok(())
}

/// Remove the documents an earlier emission left in a target directory —
/// its `graph.yaml`, `resources.json` and per-implementation
/// `graph.<i>.yaml`, `resources.<i>.json` and `assets.<i>/` — so none
/// outlives the layout that wrote it.
fn remove_documents(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let name = e.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let document = ((name.starts_with("graph.") || name.starts_with("stack."))
            && name.ends_with(".yaml"))
            || (name.starts_with("resources.") && name.ends_with(".json"));
        if document {
            let _ = std::fs::remove_file(e.path());
        } else if name.starts_with(ASSET_DIR_PREFIX) {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
}

/// Does the graph include a stack: an `include:` of its own, or one in any
/// of its `workloads:` entries (each expands in its own scope).
fn includes_stacks(doc: &serde_yaml::Value) -> bool {
    use fluxor_tools::stack::{INCLUDE_KEY, WORKLOADS_KEY};
    doc.get(INCLUDE_KEY).is_some()
        || doc
            .get(WORKLOADS_KEY)
            .and_then(serde_yaml::Value::as_sequence)
            .is_some_and(|w| w.iter().any(|x| x.get(INCLUDE_KEY).is_some()))
}

/// Write each of `assets`, a page's built ones by the file its graph names,
/// under `dir`, the directory that graph lies in.
fn write_assets(dir: &Path, assets: &[(String, Vec<u8>)]) -> Result<()> {
    for (file, bytes) in assets {
        let at = dir.join(file);
        if let Some(parent) = at.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(at, bytes)?;
    }
    Ok(())
}

/// A graph as [`resolve_graph`] leaves it.
pub(crate) struct ResolvedGraph {
    pub text: String,
    /// The graph's params, by name.
    pub params: BTreeMap<String, ParamSpec>,
    /// What the steps of a page's `assets:` wrote, by asset, in declaration
    /// order. The text names each as the file [`asset_file`] gives.
    pub assets: Vec<(String, Vec<u8>)>,
}

/// The resolve pass: the graph file at `graph_path`, whose text is
/// `written`, built for `target`, as one that needs nothing of its build
/// steps, its includes or its pins, and the graph's params. The text as
/// written when it includes no stack, gives no param its bytes by a build
/// step or a published output and names no static page, else the graph with
/// every include expanded against the graph's own location and
/// `project_root`'s pins, and the bytes of every such step, output and page
/// written out (`{hex: …}`, with the `requires:` its step said), its
/// `params:` kept. The steps run here, so
/// what carries the graph needs nothing of theirs: no source, no stack, no
/// module, no store. A module's variant is chosen where the graph composes,
/// from the `requires:` it carries, so it builds to the image its source
/// does.
///
/// `page` is the index of the implementation the graph is of a package, for
/// a page's: the steps of its `assets:` run here too, and the package
/// carries what they wrote as files beside the graph. Those of any other
/// graph are left for the launch, which has the files they read.
///
/// A workload package carries this graph, and `fluxor build <graph>
/// --emit=graph` writes it. The expansion reads the graph as the build
/// does, so the resolved graph is what building the source graph would have
/// built, and its `${param:<name>}` placeholders — the graph's own, and
/// those it forwards into its includes — stay for a run to render.
pub(crate) fn resolve_graph(
    graph_path: &Path,
    written: String,
    project_root: &Path,
    target: &crate::target::TargetDescriptor,
    page: Option<usize>,
    module_root: Option<&Path>,
    verbose: bool,
) -> Result<ResolvedGraph> {
    let at = |e: String| Error::Config(format!("{}: {e}", graph_path.display()));
    let (mut doc, declared) =
        fluxor_tools::stack::read_expanded(graph_path, project_root, None).map_err(at)?;
    let steps = match page {
        Some(_) => AssetSteps::AtEmit,
        None => AssetSteps::AtLaunch,
    };
    crate::build_step::settle_for_package(
        &mut doc,
        fluxor_tools::stack::graph_dir(graph_path),
        steps,
    )
    .map_err(at)?;
    let builds = !crate::build_step::sites(&doc).is_empty()
        || !crate::data::blob_values(&doc).is_empty()
        || (page.is_some() && !crate::graph_assets::build_bindings(&doc).is_empty());
    let raw: serde_yaml::Value =
        serde_yaml::from_str(&written).map_err(|e| at(format!("parse graph: {e}")))?;
    let paged =
        fluxor_tools::static_page::embed(&mut doc, fluxor_tools::stack::graph_dir(graph_path))
            .map_err(at)?;
    if !includes_stacks(&raw) && !builds && !paged {
        return Ok(ResolvedGraph {
            text: written,
            params: declared,
            assets: Vec::new(),
        });
    }
    let mut assets = Vec::new();
    if builds {
        let r = crate::module_resolver::ModuleResolver::for_graph(
            &doc,
            graph_path,
            Some(target),
            module_root,
        )?;
        match page {
            Some(index) => {
                assets = crate::graph_assets::build_page(
                    &mut doc,
                    graph_path,
                    &r,
                    &|name| asset_file(index, name),
                    verbose,
                )?;
            }
            None => crate::graph_assets::build_params(
                &mut doc,
                graph_path,
                &r,
                crate::graph_assets::Steps::Run { verbose },
            )?,
        }
    }
    // Only a platform stack reads the mark, and a graph without one has
    // nothing to carry it to.
    if doc.get("platform").is_none() {
        fluxor_tools::stack::strip_stack_member_marks(&mut doc);
    }
    if let (Some(obj), false) = (doc.as_object_mut(), declared.is_empty()) {
        let schema = serde_json::to_value(&declared).map_err(|e| at(e.to_string()))?;
        obj.insert(params::PARAMS_KEY.to_string(), schema);
    }
    let text = serde_yaml::to_string(&doc).map_err(|e| at(format!("serialise graph: {e}")))?;
    Ok(ResolvedGraph {
        text,
        params: declared,
        assets,
    })
}

fn sha256_ref(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(bytes);
    let out = h.finalize();
    let mut s = String::from("sha256:");
    for b in out {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

// ============================================================================
// Emission
// ============================================================================

/// What an emission is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Emit {
    /// Use on this node: a graph without params is built into the package's
    /// `node.img`, as `fluxor build <graph>` builds it. A launch composes
    /// its own image against the runtime it runs, and never runs this one.
    Run,
    /// A publish: the package's documents and modules are what ships, and
    /// the node that runs it composes its own image. Every graph is built as
    /// a check ([`crate::config::compose_as_check`]) and no `node.img` is
    /// kept.
    Publish,
}

/// An emitted package: its root (`target/fluxor/<name>/`) and every module
/// artefact its `workload.json` pins, once each.
pub struct EmittedPackage {
    pub root: PathBuf,
    pub modules: Vec<EmittedModule>,
}

/// One module artefact an emitted package pins.
pub struct EmittedModule {
    pub name: String,
    pub bytes: Vec<u8>,
    /// The module ABI it is built for: a page's browser and the host that
    /// serves it load different ones.
    pub abi: String,
    /// Whether it is the producing project's own, which its publish must
    /// publish beside the package.
    pub own: bool,
}

/// Emit the committed package (+ per-target blobs) from a thin source
/// manifest.
pub fn emit_package(
    manifest_path: &Path,
    module_root: Option<&Path>,
    purpose: Emit,
    verbose: bool,
) -> Result<EmittedPackage> {
    let text = std::fs::read_to_string(manifest_path)
        .map_err(|e| Error::Config(format!("read {}: {e}", manifest_path.display())))?;
    let src = parse_source_manifest(&text)?;
    let manifest_dir = manifest_path.parent().unwrap_or(Path::new("."));
    let project_root = crate::project::root_for_config(manifest_path);
    let package_root = project_root.join("target/fluxor").join(&src.workload.name);

    let exports: Vec<Export> = src
        .exports
        .iter()
        .map(|e| Export {
            name: e.name.clone(),
            protocol: e.protocol.clone(),
            port: e.port,
        })
        .collect();

    let mut implementations = Vec::new();
    let mut first_module_for_health: Option<String> = None;
    let mut emitted_targets: Vec<(String, PathBuf)> = Vec::new();
    let mut page_host_checked = false;

    // graph.yaml: the graph file as written, its includes expanded and the
    // bytes of its params' build steps written out — its
    // bytes are the digest the agent verifies at commit. For a graph with
    // params it is the template; a run renders it. Everything below reads
    // the expanded graph, so the module references, the state sum and the
    // build all see the modules the includes contribute. Only a process
    // host's implementations and the pages one serves are emitted; the
    // others are named, not silently dropped.
    let mut graphs = Vec::new();
    for imp in &src.implementations {
        let host = crate::target::load_target(&imp.target, &project_root)?;
        let emitted = host.is_process()
            || fluxor_tools::packaging::is_emitted(&imp.target, imp.verb.as_deref());
        if !emitted {
            println!(
                "  skipping [[implementation]] target '{}' (emits a process host's, or a page \
                 naming its verb)",
                imp.target
            );
            continue;
        }
        let graph_path = manifest_dir.join(&imp.graph);
        let written = std::fs::read_to_string(&graph_path)
            .map_err(|e| Error::Config(format!("read graph {}: {e}", graph_path.display())))?;
        // Emitted, and no process host's: a page.
        let page = (!host.is_process()).then_some(graphs.len());
        let resolved = resolve_graph(
            &graph_path,
            written,
            &project_root,
            &host,
            page,
            module_root,
            verbose,
        )?;
        graphs.push((imp, host, graph_path, resolved));
    }
    let verbs = src.verbs();
    let identity = fluxor_tools::packaging::PackageSource {
        name: src.workload.name.clone(),
        role: src.workload.role.clone(),
        implementations: Vec::new(),
        implementation_verbs: Vec::new(),
        verbs: verbs.clone(),
    };
    let declared: Vec<_> = graphs
        .iter()
        .map(|(imp, _, _, g)| (imp.verb.as_deref(), &g.params))
        .collect();
    let params = fluxor_tools::packaging::package_params(&identity, &declared)
        .map_err(|e| Error::Config(format!("{}: {e}", manifest_path.display())))?;
    // A target's implementations share its directory: each carries its
    // documents under its index, and its `modules/` holds what they all pin.
    let per_target = |t: &str| graphs.iter().filter(|(i, ..)| i.target == t).count();
    let counts: Vec<usize> = graphs.iter().map(|(i, ..)| per_target(&i.target)).collect();
    // Each modules directory a target directory carries, and what is in it.
    let mut carried: BTreeMap<PathBuf, PackageModules> = BTreeMap::new();
    let mut cleared: Vec<PathBuf> = Vec::new();

    for (index, (imp, host, graph_path, resolved)) in graphs.into_iter().enumerate() {
        let ResolvedGraph {
            text: template,
            params: graph_params,
            assets,
        } = resolved;
        // What the graph's steps built, by the file it names each as.
        let assets: Vec<(AssetRef, (String, Vec<u8>))> = assets
            .into_iter()
            .map(|(name, bytes)| {
                let digest = sha256_ref(&bytes);
                let file = asset_file(index, &name);
                (AssetRef { name, digest }, (file, bytes))
            })
            .collect();
        let (asset_refs, assets): (Vec<AssetRef>, Vec<(String, Vec<u8>)>) =
            assets.into_iter().unzip();
        let page = !host.is_process();
        let single = counts[index] == 1 && !page;
        let (graph_file, resources_file) = if single {
            ("graph.yaml".to_string(), "resources.json".to_string())
        } else {
            (
                format!("graph.{index}.yaml"),
                format!("resources.{index}.json"),
            )
        };
        let graph_bytes = template.clone().into_bytes();
        let facts = graph_facts(&template)
            .map_err(|e| Error::Config(format!("{}: {e}", graph_path.display())))?;
        if first_module_for_health.is_none() {
            first_module_for_health = facts.first_module.clone();
        }

        let target_dir = package_root.join(&imp.target);
        if !cleared.contains(&target_dir) {
            remove_documents(&target_dir);
            cleared.push(target_dir.clone());
        }
        std::fs::create_dir_all(&target_dir)?;

        std::fs::write(target_dir.join(&graph_file), &graph_bytes)?;
        write_assets(&target_dir, &assets)?;
        let doc = serde_json::to_value(params::parse_graph(&template).map_err(Error::Config)?.doc)
            .map_err(|e| Error::Config(e.to_string()))?;
        if page {
            fluxor_tools::packaging::page_port(&doc)
                .map_err(|e| Error::Config(format!("{}: {e}", graph_path.display())))?;
        }
        let r = crate::module_resolver::ModuleResolver::for_graph(
            &doc,
            &graph_path,
            Some(&host),
            module_root,
        )?;

        // State arena demand, derived from the modules the graph names: each
        // `.fmod` records its own resident state (`module_facts!`,
        // read at pack time), so the sum is the footprint the kernel will
        // carve and the composer charges against `NodeCapacity.state_bytes`.
        // An explicit `[resources] state_bytes` overrides the measurement, for
        // a workload that reserves headroom for a module that grows under
        // load. Modules that publish no figure contribute 0 and are counted,
        // so a partial sum is visible as such.
        let mut modules = package_modules(&facts, &r)?;
        let (derived_state, unknown_state_modules) = (modules.state, modules.unknown);
        check_host_process(
            &src.workload.name,
            &src.host_process.allow,
            &modules.exec_grant,
        )
        .map_err(|e| Error::Config(format!("{}: {e}", manifest_path.display())))?;
        // The stacks a launch composes with by bound name, pinned with their
        // modules, so it composes from the package alone: those its graph's
        // assets build through, or what serves a page. The latter runs on
        // the host that serves the page, so its modules are that host's and
        // lie apart from the browser's.
        let server = page.then(|| page_server(&project_root)).transpose()?;
        let bindings = match &server {
            Some(_) => vec![FILE_SERVER.to_string()],
            None => crate::graph_assets::build_bindings(&doc),
        };
        let (build_stacks, theirs) = bound_stacks(
            &bindings,
            &graph_path,
            &project_root,
            server.as_ref().map_or(&r, |(_, r)| r),
            verbose,
        )?;
        for (pin, text) in &build_stacks {
            std::fs::write(
                target_dir.join(fluxor_tools::workload::build_stack_file(&pin.binding)),
                text,
            )?;
        }
        let page_host = match server {
            Some((server, _)) => {
                let target = implementation_target(&server);
                let refs = theirs.refs();
                carried
                    .entry(target_dir.join(PAGE_HOST_MODULES))
                    .or_default()
                    .merge(theirs);
                Some(PageHost {
                    target,
                    modules: refs,
                })
            }
            None => {
                modules.merge(theirs);
                None
            }
        };
        let module_count = modules.artefacts.len();
        // A node admits a graph on its state; a page runs in a browser, which
        // admits nothing.
        if unknown_state_modules > 0 && page_host.is_none() {
            eprintln!(
                "  note: {unknown_state_modules} of {module_count} module(s) do not publish a \
                 state size; the derived state_bytes ({derived_state}) is a partial sum"
            );
        }

        // resources.json: counts derived from the graph, capacities from the
        // source manifest's [resources] where it states them.
        let resources = ResourceProfileDoc {
            modules: facts.modules,
            edges: facts.edges,
            state_bytes: src
                .resources
                .state_bytes
                .unwrap_or_else(|| derived_state.min(u32::MAX as u64) as u32),
            buffer_bytes: src.resources.buffer_bytes.unwrap_or(16384),
            endpoints: src.resources.endpoints.unwrap_or(exports.len() as u16),
            domains: src.resources.domains.unwrap_or(1),
            state_schemas: BTreeMap::new(),
        };
        let resources_bytes =
            serde_json::to_vec_pretty(&resources).map_err(|e| Error::Config(e.to_string()))?;
        std::fs::write(target_dir.join(&resources_file), &resources_bytes)?;

        // Per-target blobs: this project's build of the graph, by the same
        // `build_one` a plain `fluxor build <graph>` calls, so a package's
        // blobs are identical to building the graph on its own.
        //
        // A graph with parameters has no blobs of its own: what it builds
        // depends on the values a run supplies. It is still built here,
        // rendered with its defaults and examples, so a template the
        // builder refuses never becomes a package, and any blobs an earlier
        // emit left behind are removed so nothing can launch them. A
        // publish builds every graph that way: what it ships is the
        // documents and the modules. A build whose image is kept nowhere is
        // a check, which binds no host runtime.
        let is_applet = src.workload.role == fluxor_tools::packaging::Kind::Applet.role();
        // An applet's graph is composed as one: the rules that hold only for
        // an applet's graph key on it. A page's runs in a browser, which
        // has nothing of the person's to give it.
        let as_applet = |build: &dyn Fn() -> Result<()>| {
            if is_applet && !page {
                fluxor_tools::packaging::with_applet(&src.workload.name, build)
            } else {
                build()
            }
        };
        // The modules composing the graph adds to the ones it names (its
        // `platform:` ones, a `tee` or `merge` where one port is wired to
        // several, the variant a value's `requires` chose), which a launch of
        // the package composes from too.
        let composed = std::cell::RefCell::new(PackageModules::default());
        let note = |built: crate::BuildResult| -> Result<()> {
            *composed.borrow_mut() = pin_modules(built.modules.artifacts(), &r)?;
            Ok(())
        };
        if graph_params.is_empty() && single && purpose == Emit::Run {
            as_applet(&|| {
                crate::build_one_from(
                    &graph_path,
                    Some(&target_dir.join("node.img")),
                    module_root,
                    verbose,
                )
                .and_then(note)
            })?;
        } else {
            let _ = std::fs::remove_file(target_dir.join("node.img"));
            let check_dir = project_root.join("target/fluxor/run").join(format!(
                "{}-emit-{}",
                src.workload.name,
                std::process::id()
            ));
            std::fs::create_dir_all(&check_dir)?;
            // A graph that names files the package carries is checked as the
            // package carries it, beside them.
            write_assets(&check_dir, &assets)?;
            let check_graph = if graph_params.is_empty() && assets.is_empty() {
                graph_path.clone()
            } else {
                let values = params::check_values(
                    &graph_params,
                    fluxor_tools::stack::graph_dir(&graph_path),
                )
                .map_err(|e| Error::Config(format!("{}: {e}", graph_path.display())))?;
                let rendered = params::render_graph_text(&template, &values)
                    .map_err(|e| Error::Config(format!("{}: {e}", graph_path.display())))?;
                let at = check_dir.join("graph.yaml");
                std::fs::write(&at, rendered)?;
                at
            };
            // The check's report is held: one line says what it checked.
            let built = crate::report::held(verbose, || {
                crate::config::compose_as_check(|| {
                    as_applet(&|| {
                        crate::build_one_from(
                            &check_graph,
                            Some(&check_dir.join("node.img")),
                            module_root,
                            verbose,
                        )
                        .and_then(note)
                    })?;
                    // One server serves every page of a package.
                    if page && !page_host_checked {
                        page_host_checked = true;
                        check_page_server(&project_root, &check_dir, verbose)?;
                    }
                    Ok(())
                })
            });
            if built.is_ok() && !verbose {
                println!("  {}: composes (checked)", graph_path.display());
            }
            let _ = std::fs::remove_dir_all(&check_dir);
            built.map_err(|e| {
                if graph_params.is_empty() {
                    e
                } else {
                    Error::Config(format!(
                        "{} rendered with its defaults and examples does not build: {e}",
                        graph_path.display()
                    ))
                }
            })?;
        }

        modules.merge(composed.into_inner());
        let module_refs = modules.refs();
        carried
            .entry(target_dir.join("modules"))
            .or_default()
            .merge(modules);

        let mut export_bindings = BTreeMap::new();
        for e in &src.exports {
            export_bindings.insert(e.name.clone(), e.binding.clone());
        }

        implementations.push(Implementation {
            target: implementation_target(&host),
            graph: DigestRef {
                digest: sha256_ref(&graph_bytes),
            },
            modules: module_refs,
            resources: DigestRef {
                digest: sha256_ref(&resources_bytes),
            },
            external_nodes: Vec::new(),
            bindings: Bindings {
                imports: BTreeMap::new(),
                exports: export_bindings,
                health: BTreeMap::new(), // filled below (shared contract names)
            },
            verb: imp.verb.clone(),
            when: imp.when.clone(),
            params: if verbs.is_empty() {
                Vec::new()
            } else {
                graph_params.keys().cloned().collect()
            },
            build_stacks: build_stacks.into_iter().map(|(pin, _)| pin).collect(),
            page_host,
            assets: asset_refs,
        });
        emitted_targets.push((imp.target.clone(), target_dir));
    }

    if implementations.is_empty() {
        return Err(Error::Config(
            "no implementation emitted (a process host's is, and a page naming its verb)".into(),
        ));
    }
    let mut package_carries: Vec<EmittedModule> = Vec::new();
    for (dir, modules) in carried {
        write_package_modules(&dir, &modules.artefacts, &modules.manifests)?;
        modules.pack(&mut package_carries);
    }
    // Health: contract signal names are workload-scoped; bindings default to
    // the first graph module's ready/progress signals.
    let anchor = first_module_for_health.unwrap_or_else(|| src.workload.name.clone());
    let ready_sig = format!("{}.ready", src.workload.name);
    let live_sig = format!("{}.progress", src.workload.name);
    let ready_target = src
        .health
        .readiness
        .clone()
        .unwrap_or_else(|| format!("{anchor}.ready"));
    let live_target = src
        .health
        .liveness
        .clone()
        .unwrap_or_else(|| format!("{anchor}.progress"));
    for imp in &mut implementations {
        imp.bindings
            .health
            .insert(ready_sig.clone(), ready_target.clone());
        imp.bindings
            .health
            .insert(live_sig.clone(), live_target.clone());
    }

    let manifest = WorkloadManifest {
        schema_version: 1,
        name: src.workload.name.clone(),
        version: src.workload.version.clone(),
        role: src.workload.role.clone(),
        contract: Contract {
            imports: Vec::new(),
            exports,
            // The contract's config identity: the digest of the SOURCE
            // manifest itself — the one document the configuration derives
            // from. (Consumers verify graph/resources digests; this one is
            // an identity, not an artifact pin.)
            config_schema: DigestRef {
                digest: sha256_ref(text.as_bytes()),
            },
            health: Health {
                readiness: ready_sig,
                liveness: live_sig,
            },
            update: UpdatePolicy {
                drain_timeout_ms: 5000,
                state_policy: "discard".into(),
            },
        },
        implementations,
        params,
        verbs,
        default_verb: src.workload.default_verb.clone(),
        host_process: fluxor_tools::workload::HostProcess {
            allow: src.host_process.allow.clone(),
        },
    };

    // The emitted manifest must pass the same validation the agent applies
    // at commit, so a package the agent would refuse fails here.
    let report = validate(&manifest);
    if !report.is_ok() {
        return Err(Error::Config(format!(
            "emitted workload.json fails validation: {}",
            report.errors.join("; ")
        )));
    }

    let manifest_bytes =
        serde_json::to_vec_pretty(&manifest).map_err(|e| Error::Config(e.to_string()))?;
    std::fs::create_dir_all(&package_root)?;
    std::fs::write(package_root.join("workload.json"), &manifest_bytes)?;
    // Duplicate into each target dir: the agent consumes a FLAT triple
    // (workload.json beside graph.yaml + resources.json) from one directory.
    for (_, dir) in &emitted_targets {
        std::fs::write(dir.join("workload.json"), &manifest_bytes)?;
    }

    println!(
        "Emitted workload package '{}' v{} ({} target(s)) -> {}",
        manifest.name,
        manifest.version,
        emitted_targets.len(),
        package_root.display()
    );
    Ok(EmittedPackage {
        root: package_root,
        modules: package_carries,
    })
}

// ============================================================================
// Resolve + run
// ============================================================================

/// The package `path` names, as the package runner takes it: a workload
/// source manifest (a `.toml` carrying a `[workload]` table) is itself; a
/// package root or target subdir (a dir carrying `workload.json`) is itself;
/// a source package dir (a dir carrying a source `workload.toml`) is its
/// manifest. Anything else (graph YAMLs, scenario files, stack profiles,
/// module manifests, board configs, `Cargo.toml`) is no package and is left
/// to the regular run dispatch.
pub fn package_at(path: &Path) -> Option<PathBuf> {
    if path.is_dir() {
        if path.join("workload.json").is_file() {
            return Some(path.to_path_buf());
        }
        let source = path.join(fluxor_tools::packaging::PACKAGE_MANIFEST);
        return is_source_manifest(&source).then_some(source);
    }
    is_source_manifest(path).then(|| path.to_path_buf())
}

/// Is `path` a workload source manifest — a `.toml` carrying a `[workload]`
/// table? The table is the marker that distinguishes a workload manifest from
/// any other `.toml` (stack profiles, module manifests, board configs,
/// `Cargo.toml`), which must fall through to normal handling.
pub fn is_source_manifest(path: &Path) -> bool {
    path.extension().is_some_and(|e| e == "toml")
        && std::fs::read_to_string(path)
            .ok()
            // `toml::Table`'s FromStr parses a DOCUMENT; `toml::Value`'s
            // parses a single value expression and rejects every real
            // manifest — the sniff must use the document parse.
            .and_then(|t| t.parse::<toml::Table>().ok())
            .is_some_and(|v| v.get("workload").is_some_and(toml::Value::is_table))
}

/// The parameter values one `fluxor run` was given: `--param name=value`
/// flags and an optional `--params <file.toml>`.
#[derive(Debug, Default)]
pub struct RunParams {
    pub flags: Vec<String>,
    pub file: Option<PathBuf>,
    /// `--module-root`: where a source manifest's build reads `.fmod`s from.
    /// A launch runs the modules the built package carries.
    pub module_root: Option<PathBuf>,
}

impl RunParams {
    pub fn is_empty(&self) -> bool {
        self.flags.is_empty() && self.file.is_none()
    }

    /// The values as the params model takes them.
    pub fn values(&self) -> Result<params::Values> {
        let file = match &self.file {
            Some(path) => params::read_values_file(path).map_err(Error::Config)?,
            None => BTreeMap::new(),
        };
        let flags = self
            .flags
            .iter()
            .map(|raw| params::parse_flag(raw))
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Error::Config)?;
        Ok(params::Values::Given {
            file,
            file_dir: self
                .file
                .as_deref()
                .and_then(Path::parent)
                .map(Path::to_path_buf),
            flags,
        })
    }

    /// Check the values against `schema` and fill defaults. Every refusal is
    /// reported before anything is built or started.
    fn resolve(
        &self,
        package: &str,
        schema: &BTreeMap<String, ParamSpec>,
    ) -> Result<BTreeMap<String, ParamValue>> {
        self.values()?.resolve(schema, Path::new(".")).map_err(|e| {
            Error::Config(format!(
                "workload package '{package}' refuses this run:\n{e}"
            ))
        })
    }
}

/// `fluxor run <package>`: run a workload package, with the operator's
/// `--ca` anchors appended to its client-mode tls/quic instances for this
/// run when given, and `app_args` passed to the program as `fluxor exec`
/// passes an applet's. `<package>` is what [`package_at`] names; a name
/// resolves through [`package_by_name`]. `fluxor exec` is the installed
/// applet form, see [`exec_applet`].
pub fn run_package(
    path: &Path,
    app_args: &[String],
    params: &RunParams,
    ca: Option<&Path>,
    verbose: bool,
) -> Result<()> {
    let launched = launch_package(
        path,
        app_args,
        None,
        None,
        Operator { ca, identity: None },
        params,
        verbose,
    );
    // An applet's run ends as `fluxor exec` ends it: with its own status,
    // or with the launcher's code for what refused it.
    if package_role(path).as_deref() == Some(fluxor_tools::packaging::Kind::Applet.role()) {
        exit_applet(launched);
    }
    launched.map_err(LaunchError::into_error)
}

/// The role of the package `path` names, when it can be read: a source
/// manifest's, else its `workload.json`'s (flat, or the emitted root's).
fn package_role(path: &Path) -> Option<String> {
    if path.extension().is_some_and(|e| e == "toml") {
        return fluxor_tools::packaging::read_package(path)
            .ok()
            .map(|p| p.role);
    }
    let text = std::fs::read_to_string(path.join("workload.json")).ok()?;
    fluxor_tools::workload::parse_manifest(&text)
        .ok()
        .map(|m| m.role)
}

/// Why a launch did not run its program: the argv was refused (a usage
/// error), or the package could not be composed or launched.
#[derive(Debug)]
pub enum LaunchError {
    Usage(String),
    Unavailable(Error),
}

impl LaunchError {
    /// The refusal as a plain error, for a run that is no applet's.
    fn into_error(self) -> Error {
        match self {
            LaunchError::Usage(m) => Error::Config(m),
            LaunchError::Unavailable(e) => e,
        }
    }
}

impl From<Error> for LaunchError {
    fn from(e: Error) -> Self {
        LaunchError::Unavailable(e)
    }
}

impl From<std::io::Error> for LaunchError {
    fn from(e: std::io::Error) -> Self {
        LaunchError::Unavailable(e.into())
    }
}

/// The exit code of an applet argv the launcher refuses (`EX_USAGE`'s
/// common shell meaning, as `getopt` tools use it).
pub const EXIT_USAGE: i32 = 2;
/// The exit code of an applet that could not be composed or launched
/// (`EX_UNAVAILABLE`).
pub const EXIT_UNAVAILABLE: i32 = 69;

/// End an applet's launch: a launch that ran its program has already exited
/// with the program's status, so `Ok` is one that printed help or a graph
/// (0); a usage refusal exits [`EXIT_USAGE`] and anything else
/// [`EXIT_UNAVAILABLE`], each saying why on stderr.
fn exit_applet(launched: std::result::Result<(), LaunchError>) -> ! {
    match launched {
        Ok(()) => std::process::exit(0),
        Err(LaunchError::Usage(m)) => {
            eprintln!("{m}");
            std::process::exit(EXIT_USAGE)
        }
        Err(LaunchError::Unavailable(e)) => {
            eprintln!("\x1b[1;31mError:\x1b[0m {e}");
            std::process::exit(EXIT_UNAVAILABLE)
        }
    }
}

/// The package `fluxor run <name>` runs: the project's own
/// `packaging/<service|applet>/<name>/workload.toml`, else the package its
/// `fluxor.lock` pins under `name` (materialised as `fluxor sync` would), or
/// a refusal naming both.
pub fn package_by_name(name: &str) -> Result<PathBuf> {
    let project_root = crate::project::root();
    if let Some(own) = fluxor_tools::packaging::package_path(&project_root, name) {
        return Ok(own);
    }
    if let Some(dir) = crate::store_sync::ensure_package(&project_root, name)
        .map_err(|e| Error::Config(e.to_string()))?
    {
        return Ok(dir);
    }
    let pinned = crate::store_sync::pinned_packages(&project_root);
    Err(Error::Config(format!(
        "'{name}' is neither a path, this project's own package (packaging/service/{name}/ or \
         packaging/applet/{name}/), nor a package pinned in {} (pinned packages: {}) — list it \
         in fluxor.toml `[uses] packages` and run `fluxor update` to pin it from the \
         dependency that publishes it",
        fluxor_tools::store_resolve::lockfile_path(&project_root).display(),
        if pinned.is_empty() {
            "none".to_string()
        } else {
            pinned.join(", ")
        }
    )))
}

/// Read a source manifest's parameter schema — the `params:` of the graphs
/// it emits — without building anything, so a run's values are refused before the
/// emit that precedes it. Returns its name, role and params.
fn source_params(path: &Path) -> Result<(String, String, BTreeMap<String, ParamSpec>)> {
    let src = fluxor_tools::packaging::read_package(path).map_err(Error::Config)?;
    let mut declared = Vec::new();
    for ((target, graph), verb) in src.implementations.iter().zip(&src.implementation_verbs) {
        let project_root = crate::project::root_for_config(path);
        if !crate::target::load_target(target, &project_root).is_ok_and(|t| t.is_process())
            && !fluxor_tools::packaging::is_emitted(target, verb.as_deref())
        {
            continue;
        }
        let text = std::fs::read_to_string(graph)
            .map_err(|e| Error::Config(format!("read {}: {e}", graph.display())))?;
        let g = params::parse_graph(&text)
            .map_err(|e| Error::Config(format!("{}: {e}", graph.display())))?;
        declared.push((verb.as_deref(), g.params));
    }
    let declared: Vec<_> = declared.iter().map(|(v, d)| (*v, d)).collect();
    let params = fluxor_tools::packaging::package_params(&src, &declared).map_err(Error::Config)?;
    Ok((src.name, src.role, params))
}

/// Write the node image `image` to `out` with the certificates of `pem`
/// appended to every client-mode tls/quic instance of its config, re-signed
/// with `seed`, and say what was widened. The
/// operator channel reads PEM only (the build-time `trust` parameter is
/// the one that also takes raw DER), and a block whose base64 does not
/// decode is skipped rather than failing the run. A file that yields no
/// certificate that way, more anchors than an instance holds or one over
/// the DER ceiling, and an instance whose table would overflow, are each
/// an error naming what failed; a graph with no client instance is
/// reported, not an error, since the flag then has nothing to widen.
pub fn write_widened_image(
    image: &Path,
    out: &Path,
    pem: &Path,
    seed: Option<&[u8; 32]>,
) -> Result<()> {
    let text = std::fs::read_to_string(pem)
        .map_err(|e| Error::Config(format!("--ca: could not read '{}': {e}", pem.display())))?;
    let anchors = crate::trust_anchors::pem_certificates(&text);
    if anchors.is_empty() {
        return Err(Error::Config(format!(
            "--ca: no CERTIFICATE block decodes in '{}'",
            pem.display()
        )));
    }
    let img = std::fs::read(image)?;
    let what = image.display().to_string();
    let header = crate::node_image::read(&img, &what)?;
    let (widened, report) =
        crate::trust_anchors::append_operator_anchors(header.config(&img), &anchors)
            .map_err(|e| Error::Config(format!("--ca: {e}")))?;
    std::fs::write(
        out,
        crate::node_image::with_config(&img, &widened, seed, &what)?,
    )?;
    if report.instances.is_empty() {
        eprintln!(
            "  --ca: {} anchor(s) in '{}', but the graph has no client-mode tls/quic instance to widen",
            anchors.len(),
            pem.display()
        );
    } else {
        eprintln!(
            "  --ca: {} anchor(s) from '{}' appended to {} client instance(s)",
            anchors.len(),
            pem.display(),
            report.instances.len()
        );
    }
    Ok(())
}

/// What the operator brings to one run, beside the package: trust anchors to
/// widen client instances with (`--ca`), and a client identity (`--identity`).
#[derive(Clone, Copy)]
struct Operator<'a> {
    ca: Option<&'a Path>,
    identity: Option<&'a (PathBuf, PathBuf)>,
}

/// The operator identity a run of applet `name` brings: `CERT,KEY` when
/// given, else `$HOME/.config/<name>/client.der` + `client.key.der` when
/// both exist, else none.
fn operator_identity(name: &str, given: Option<&str>) -> Result<Option<(PathBuf, PathBuf)>> {
    if let Some(spec) = given {
        let (cert, key) = spec.split_once(',').ok_or_else(|| {
            Error::Config(format!(
                "--identity takes CERT,KEY (DER files), got '{spec}'"
            ))
        })?;
        return Ok(Some((PathBuf::from(cert), PathBuf::from(key))));
    }
    let Some(home) = std::env::var_os("HOME") else {
        return Ok(None);
    };
    let dir = PathBuf::from(home).join(".config").join(name);
    let (cert, key) = (dir.join("client.der"), dir.join("client.key.der"));
    Ok((cert.is_file() && key.is_file()).then_some((cert, key)))
}

/// Write the node image `image` to `out` with the operator's identity given
/// to every client-mode tls instance of its config that names none,
/// re-signed with `seed`, and say so when asked.
fn write_identity_image(
    image: &Path,
    out: &Path,
    cert: &Path,
    key: &Path,
    seed: Option<&[u8; 32]>,
    verbose: bool,
) -> Result<()> {
    let read = |p: &Path| {
        std::fs::read(p).map_err(|e| {
            Error::Config(format!("--identity: could not read '{}': {e}", p.display()))
        })
    };
    let (cert_der, key_der) = (read(cert)?, read(key)?);
    let img = std::fs::read(image)?;
    let what = image.display().to_string();
    let header = crate::node_image::read(&img, &what)?;
    let (given, report) =
        crate::trust_anchors::append_operator_identity(header.config(&img), &cert_der, &key_der)
            .map_err(|e| Error::Config(format!("--identity: {e}")))?;
    write_private(
        out,
        &crate::node_image::with_config(&img, &given, seed, &what)?,
    )?;
    if verbose {
        eprintln!(
            "  --identity: '{}' given to {} client instance(s)",
            cert.display(),
            report.instances.len()
        );
    }
    Ok(())
}

/// The param schema of each module packed in a node image's module table
/// (`fmod::table`), by type-name hash.
fn image_schemas(table: &[u8]) -> std::collections::HashMap<u32, crate::schema::ParamSchema> {
    use fluxor_abi::wire::fmod::{header, table as t};
    use fluxor_abi::wire::le::{u16_at, u32_at};
    let mut out = std::collections::HashMap::new();
    let Some(count) = u16_at(table, t::MODULE_COUNT).map(usize::from) else {
        return out;
    };
    for i in 0..count {
        let e = t::HEADER_SIZE + i * t::ENTRY_SIZE;
        let (Some(hash), Some(off), Some(size)) = (
            u32_at(table, e + t::ENTRY_NAME_HASH),
            u32_at(table, e + t::ENTRY_OFFSET),
            u32_at(table, e + t::ENTRY_SIZE_AT),
        ) else {
            break;
        };
        let Some(fmod) = table.get(off as usize..off as usize + size as usize) else {
            continue;
        };
        let Some(h) = header::Header::read(fmod) else {
            continue;
        };
        let at = header::SIZE
            + h.code_size as usize
            + h.data_size as usize
            + h.export_count as usize * 8;
        let schema = fmod.get(at..at + h.schema_size as usize).unwrap_or(&[]);
        if let Some(ps) = crate::schema::ParamSchema::from_bytes(schema) {
            out.insert(hash, ps);
        }
    }
    out
}

/// The node image `image` with what `launch` has for its graph's placeholders
/// (`${applet:data_dir}`, `${launch:…}`) given, re-signed with `seed`; `None`
/// when the graph names none, and then no directory is made.
fn launched_image(
    image: &Path,
    launch: &fluxor_tools::packaging::Launch<'_>,
    seed: Option<&[u8; 32]>,
) -> Result<Option<Vec<u8>>> {
    let img = std::fs::read(image)?;
    let what = image.display().to_string();
    let header = crate::node_image::read(&img, &what)?;
    let schemas = image_schemas(header.modules(&img));
    let bound = |hash: u32, tag: u8| {
        let p = schemas.get(&hash)?.params.iter().find(|p| p.tag == tag)?;
        Some((p.min, p.max))
    };
    let give = |value: &[u8]| launch.value(value);
    let (config, given) =
        crate::trust_anchors::give_launch_values(header.config(&img), &give, &bound)
            .map_err(Error::Config)?;
    if given.instances.is_empty() {
        return Ok(None);
    }
    Ok(Some(crate::node_image::with_config(
        &img, &config, seed, &what,
    )?))
}

/// A package's `workload.json`, parsed and held to the same validation the
/// agent applies at commit.
fn load_manifest(text: &str) -> Result<WorkloadManifest> {
    let manifest = fluxor_tools::workload::parse_manifest(text).map_err(Error::Config)?;
    let report = validate(&manifest);
    if !report.is_ok() {
        return Err(Error::Config(format!(
            "workload package '{}' failed validation: {}",
            manifest.name,
            report.errors.join("; ")
        )));
    }
    Ok(manifest)
}

/// What one launch writes — its rendered graph, the image composed from
/// it, the copies given the applet's data directory, the operator's trust
/// anchors or the operator's key — in a directory only its owner can enter,
/// outside every project tree: under `$XDG_RUNTIME_DIR` (per user, in
/// memory, cleared at logout) when that is set, else under a per-user
/// directory in the system temporary directory. A project tree is backed
/// up, synced and committed, and a package's tree is its producer's: a
/// launch writes into neither. The directory is removed when the launch
/// ends by any path.
struct LaunchScratch {
    dir: PathBuf,
}

impl LaunchScratch {
    fn create(name: &str) -> Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        let root = launch_root()?;
        sweep_dead_launches(&root);
        let dir = root.join(format!("{name}-{}", std::process::id()));
        // A directory a crashed launch with this pid left behind.
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
        Ok(LaunchScratch { dir })
    }
}

impl Drop for LaunchScratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The per-user root [`LaunchScratch`] directories live under, created
/// `0700` and refused unless it is a real directory this user owns that no
/// one else can enter: in a shared temporary directory another user could
/// have made the name first.
fn launch_root() -> Result<PathBuf> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    // SAFETY: `geteuid` takes no arguments and cannot fail.
    let uid = unsafe { libc::geteuid() };
    let root = match std::env::var_os("XDG_RUNTIME_DIR").filter(|d| !d.is_empty()) {
        Some(runtime) => PathBuf::from(runtime).join("fluxor-run"),
        None => std::env::temp_dir().join(format!("fluxor-run-{uid}")),
    };
    match std::fs::DirBuilder::new().mode(0o700).create(&root) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    let meta = std::fs::symlink_metadata(&root)?;
    if !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o077 != 0 {
        return Err(Error::Config(format!(
            "{}: not a private directory of this user; refusing to launch from it",
            root.display()
        )));
    }
    Ok(root)
}

/// Remove the directories of launches whose process is gone: a launch
/// killed outright never ran its cleanup.
fn sweep_dead_launches(root: &Path) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = name
            .to_str()
            .and_then(|n| n.rsplit_once('-'))
            .and_then(|(_, pid)| pid.parse::<libc::pid_t>().ok())
        else {
            continue;
        };
        // SAFETY: signal 0 only asks whether `pid` exists.
        let gone = pid > 0
            && unsafe { libc::kill(pid, 0) } != 0
            && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
        if gone {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

/// Write `bytes` to a new file at `path` that only its owner can read.
fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let _ = std::fs::remove_file(path);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(bytes)?;
    Ok(())
}

/// Launch a package's implementation for this machine's process host. `installed` is what an applet
/// was installed with: the runtime it runs and the project whose signing
/// key, target definition and Fluxor catalog its image is composed with;
/// without it, the package's own project and its staged runtime. `applet`
/// marks an applet run: the
/// runtime keeps its own log records out of the program's stderr — fd 2 is
/// the program's alone — and files them under the applet's name instead, so
/// a CLI package's output is only what the program itself wrote.
///
/// Every launch composes the image it runs ([`compose_for_launch`]): the
/// package's template is rendered with the run's checked values and
/// composed against the modules the package carries in its `modules/`, each
/// `.fmod` verified against the digest `workload.json` pins and read with
/// the manifest it was packed with, and against the runtime this launch
/// runs. Nothing is resolved from the current directory's project or its
/// `fluxor.lock`. A `node.img` the package's producer built is never what a
/// launch runs.
///
/// A page is composed the same way, into the bundle a browser loads, and
/// what the launch runs is its server ([`compose_page`]): the launch says
/// where the page is once it answers, and lasts until it is stopped.
fn launch_package(
    path: &Path,
    app_args: &[String],
    installed: Option<&AppletEntry>,
    applet: Option<&str>,
    operator: Operator<'_>,
    params: &RunParams,
    verbose: bool,
) -> std::result::Result<(), LaunchError> {
    let Operator { ca, identity } = operator;

    // A source manifest builds first; running is then resolving the fresh
    // package it emitted. Its values are checked before that build, and its
    // report goes to stderr: a launch's stdout is the program's.
    let dir = if path.extension().is_some_and(|e| e == "toml") {
        let (name, role, schema) = source_params(path)?;
        if role == fluxor_tools::packaging::Kind::Applet.role() {
            refuse_applet_values(&name, params)?;
        } else {
            params.resolve(&name, &schema)?;
        }
        let _report = crate::StdoutToStderr::hold();
        crate::report::held(verbose, || {
            emit_package(path, params.module_root.as_deref(), Emit::Run, verbose)
        })?
        .root
    } else {
        path.to_path_buf()
    };

    // The documents: a flat dir (materialised package or target subdir)
    // carries them itself; an emitted root carries them per target.
    let manifest_dir = if dir.join("workload.json").is_file() {
        dir.clone()
    } else {
        dir.join(crate::target::build_host()?.name)
    };
    let manifest_text = std::fs::read_to_string(manifest_dir.join("workload.json"))
        .map_err(|e| Error::Config(format!("{}: workload.json: {e}", dir.display())))?;
    let manifest = load_manifest(&manifest_text)?;
    let is_applet = manifest.role == fluxor_tools::packaging::Kind::Applet.role();
    let candidates = fluxor_tools::workload::launchable_implementations(&manifest)
        .map_err(|e| Error::Config(format!("{e} to run")))?;
    // A verb package's argv chooses its implementation and gives its graph's
    // values; any other package runs its first implementation for this
    // host, an applet with its whole argv and a service with the run's
    // values.
    let (index, values, app_args, print_graph) = if manifest.verbs.is_empty() {
        let values = if is_applet {
            refuse_applet_values(&manifest.name, params)?;
            BTreeMap::new()
        } else {
            params.resolve(&manifest.name, &manifest.params)?
        };
        (candidates[0], values, app_args.to_vec(), false)
    } else {
        refuse_applet_values(&manifest.name, params)?;
        let shown = applet.unwrap_or(&manifest.name);
        match choose(&manifest, &candidates, shown, app_args)? {
            Some(chosen) => chosen,
            None => return Ok(()),
        }
    };
    let imp = &manifest.implementations[index];
    if imp.page_host.is_some() {
        refuse_program_arguments(applet.unwrap_or(&manifest.name), imp, &app_args)?;
        if ca.is_some() {
            return Err(Error::Config(
                "--ca widens a program's TLS clients, and this verb serves a page, which runs \
                 in a browser and trusts what the browser does"
                    .into(),
            )
            .into());
        }
    }
    let (graph_file, resources_file) =
        fluxor_tools::workload::implementation_files(&manifest, index);

    // The target subdir: the dir itself when it carries the graph (a flat
    // dir), else `<root>/<family>`.
    let target_dir = if dir.join(&graph_file).is_file() {
        dir.clone()
    } else {
        dir.join(&imp.target.family)
    };

    // Same artifact discipline as the agent — different consumers, one trust
    // model: the graph and resources bytes must hash to the digests the
    // manifest pins, and a mismatch refuses the run rather than warning.
    for (file, pinned) in [
        (&graph_file, &imp.graph.digest),
        (&resources_file, &imp.resources.digest),
    ] {
        let bytes = std::fs::read(target_dir.join(file))
            .map_err(|e| Error::Config(format!("{}: {file}: {e}", target_dir.display())))?;
        let actual = sha256_ref(&bytes);
        if &actual != pinned {
            return Err(Error::Config(format!(
                "package {file}: digest mismatch (manifest pins {pinned}, artifact is {actual})"
            ))
            .into());
        }
    }
    if print_graph {
        // The graph the argv runs, rendered and expanded; per-operator
        // values (`${applet:data_dir}`, `${launch:…}`) stay as written.
        let template = std::fs::read_to_string(target_dir.join(&graph_file))?;
        let rendered = params::render_graph_text(&template, &values).map_err(Error::Config)?;
        print!("{rendered}");
        return Ok(());
    }

    let project_root = match installed {
        Some(entry) => entry.project()?,
        None => crate::project::root_for_config(&dir),
    };
    let runtime = installed.and_then(|e| e.runtime.as_deref());
    // A recorded runtime is the one this package's modules were packed
    // against. If it has gone, say so and name it: running the package
    // against whatever binary the current directory resolves to would
    // substitute a different ABI, and the mismatch would surface as a
    // module refusing to load rather than as the missing binary.
    let runtime_bin = match runtime {
        Some(r) if r.exists() => r.to_path_buf(),
        Some(r) => {
            return Err(Error::Config(format!(
                "the runtime this applet was installed against is gone: {}\n\
                 Reinstall it (`fluxor install`) so it records the \
                 runtime it should run on.",
                r.display()
            ))
            .into());
        }
        None => crate::project::build_host_runtime(&project_root)?,
    };
    if !runtime_bin.exists() {
        return Err(Error::Config(format!(
            "runtime binary not found at {}. Run 'make build' first.",
            runtime_bin.display()
        ))
        .into());
    }

    // Every launch composes the image it runs, against the runtime it runs:
    // the image pins the providers beside that binary, so an image composed
    // for another runtime, or before this one was rebuilt, is never run.
    // Parameter values, the operator's trust anchors and key reach what the
    // launch writes, so its directory is private and goes away on every exit
    // path.
    let scratch = LaunchScratch::create(&manifest.name)?;
    let module_root = target_dir.join("modules");
    verify_package_modules(&module_root, &imp.modules)?;
    // The stacks the implementation pins, each held to its pin
    // and given to the composition as the only stacks a bound name
    // resolves to: never the installing project's `[uses.stacks]`.
    let stacks_dir = scratch.dir.join("stacks");
    std::fs::create_dir_all(&stacks_dir)?;
    for pin in &imp.build_stacks {
        let file = fluxor_tools::workload::build_stack_file(&pin.binding);
        let bytes = std::fs::read(target_dir.join(&file)).map_err(|e| {
            Error::Config(format!(
                "package stack `@{}`: {} ({e}) — re-emit the package or re-sync it",
                pin.binding,
                target_dir.join(&file).display()
            ))
        })?;
        let actual = sha256_ref(&bytes);
        if actual != pin.digest {
            return Err(Error::Config(format!(
                "package {file}: digest mismatch (manifest pins {}, artifact is {actual})",
                pin.digest
            ))
            .into());
        }
        std::fs::write(stacks_dir.join(&file), &bytes)?;
    }
    let template = std::fs::read_to_string(target_dir.join(&graph_file))?;
    let rendered = params::render_graph_text(&template, &values).map_err(Error::Config)?;
    // Only the pinned modules are verified above, so the rendered graph may
    // load nothing else: a value substituted into a module name would
    // otherwise pull in an unverified artefact.
    let facts = graph_facts(&rendered)?;
    let graph = scratch.dir.join("graph.yaml");
    let runs_on = match &imp.page_host {
        Some(_) => imp.target.family.as_str(),
        None => crate::target::build_host()?.name,
    };
    let r = crate::module_resolver::ModuleResolver::for_package(
        &project_root,
        &crate::target::load_target(runs_on, &project_root)?,
        &module_root,
    )?;
    let mut exec_grant = Vec::new();
    for entry in &facts.entries {
        let (name, ty, variant) = crate::module_resolver::entry_identity(entry)
            .ok_or_else(|| Error::Config("graph module without name/type".into()))?;
        let a = r.require(name, ty, variant)?;
        if a.is_host_provider() {
            continue;
        }
        if !imp.modules.iter().any(|m| m.name == a.artifact) {
            return Err(Error::Config(format!(
                "the rendered graph loads module '{}', which package '{}' does not pin",
                a.artifact, manifest.name
            ))
            .into());
        }
        if let Some(info) = a.module_info()? {
            if holds_exec_grant(&info.manifest)? {
                exec_grant.push(a.artifact.clone());
            }
        }
    }
    // The record is held to what its emission was: a host command only for
    // a package whose modules can run one.
    check_host_process(&manifest.name, &manifest.host_process.allow, &exec_grant)
        .map_err(Error::Config)?;
    std::fs::write(&graph, rendered)?;
    // The files the graph names beside itself, each held to its pin.
    let assets = imp
        .assets
        .iter()
        .map(|a| {
            let file = asset_file(index, &a.name);
            let at = target_dir.join(&file);
            let bytes = std::fs::read(&at).map_err(|e| {
                Error::Config(format!(
                    "package asset '{}': {} ({e}) — re-emit the package or re-sync it",
                    a.name,
                    at.display()
                ))
            })?;
            let actual = sha256_ref(&bytes);
            if actual != a.digest {
                return Err(Error::Config(format!(
                    "package asset '{}': {} is {actual} but the package pins {} — re-emit the \
                     package or re-sync it",
                    a.name,
                    at.display(),
                    a.digest
                )));
            }
            Ok((file, bytes))
        })
        .collect::<Result<Vec<_>>>()?;
    write_assets(&scratch.dir, &assets)?;
    let report = compose_report(is_applet, verbose, std::env::var_os("FLUXOR_LOG"));
    let mut image = scratch.dir.join("node.img");
    let composition = LaunchComposition {
        graph: &graph,
        output: &image,
        package_modules: &module_root,
        package_stacks: &stacks_dir,
        runtime: &runtime_bin,
        applet: is_applet.then_some(manifest.name.as_str()),
        project_root: &project_root,
        assets: &scratch.dir.join("assets"),
        log: &scratch.dir.join("compose.log"),
    };
    if let Some(host) = &imp.page_host {
        let server_modules = target_dir.join(PAGE_HOST_MODULES);
        verify_package_modules(&server_modules, &host.modules)?;
        let page = compose_page(&composition, &server_modules, &scratch.dir, report, verbose)?;
        return serve_page(page, &runtime_bin, applet, scratch, verbose);
    }
    compose_for_launch(&composition, report, verbose)?;
    // A changed config is re-signed with this workspace's key, as the build
    // signed it.
    let seed = crate::signing::seed(None, &project_root)?;
    // What the graph asks of its launch is given to this run's copy, as the
    // operator's identity is below: the package's name, and directories
    // resolved for the person running it and made on first use.
    let launch = fluxor_tools::packaging::Launch {
        package: &manifest.name,
        applet: applet.unwrap_or(&manifest.name),
        var: &|k| std::env::var_os(k),
    };
    if let Some(given) = launched_image(&image, &launch, seed.as_ref())? {
        let out = scratch.dir.join("graph.launched.img");
        std::fs::write(&out, given)?;
        image = out;
    }
    // `--ca` widens this run's copy only; the package stays byte-identical.
    if let Some(pem) = ca {
        let widened = scratch.dir.join("graph.operator.img");
        write_widened_image(&image, &widened, pem, seed.as_ref())?;
        image = widened;
    }
    // The operator's identity is given the same way, to this run's copy.
    if let Some((cert, key)) = identity {
        let given = scratch.dir.join("graph.identity.img");
        write_identity_image(&image, &given, cert, key, seed.as_ref(), verbose)?;
        image = given;
    }

    // A dev run says what it runs; an applet run is the program's, and says
    // nothing of its own unless asked (`-v`).
    if verbose || applet.is_none() {
        eprintln!(
            "Running package '{}' v{} ({}): {} --image {}",
            manifest.name,
            manifest.version,
            imp.target.family,
            runtime_bin.display(),
            image.display()
        );
    }
    let mut cmd = std::process::Command::new(&runtime_bin);
    cmd.arg("--image").arg(&image);
    // The host commands the package declares, and only those: a package
    // that declares none runs none.
    if !manifest.host_process.allow.is_empty() {
        cmd.arg("--proc-allow")
            .arg(manifest.host_process.allow.join(","));
    }
    log_as_applet(&mut cmd, applet, verbose);
    if !app_args.is_empty() {
        cmd.arg("--").args(app_args);
    }
    // Die-with-parent (see `tie_to_parent`): a killed/timeouted `fluxor exec`
    // must not orphan a runtime that never exits on its own. A stop signal
    // is passed on so the runtime drains first (see `run_tied`).
    let status = crate::run_tied(&mut cmd);
    end_launch(status, scratch)
}

/// Hold each of `modules` in `dir` to the digest its package pins it at,
/// with the manifest it was packed with beside it.
fn verify_package_modules(dir: &Path, modules: &[ModuleRef]) -> Result<()> {
    for m in modules {
        let toml = dir.join(format!(
            "{}.{}",
            m.name,
            crate::module_resolver::PACKAGED_MANIFEST_EXT
        ));
        if !toml.is_file() {
            return Err(Error::Config(format!(
                "package module '{}': the package carries no manifest for it ({}) — re-emit \
                 the package (`fluxor build <workload.toml>`) or re-sync it",
                m.name,
                toml.display()
            )));
        }
        let fmod = dir.join(format!("{}.fmod", m.name));
        let bytes = std::fs::read(&fmod).map_err(|e| {
            Error::Config(format!(
                "package module '{}': {} ({e})",
                m.name,
                fmod.display()
            ))
        })?;
        let actual = sha256_ref(&bytes);
        if actual != m.digest {
            return Err(Error::Config(format!(
                "package module '{}': {} is {actual} but the package pins {} — \
                 re-emit the package or re-sync it",
                m.name,
                fmod.display(),
                m.digest
            )));
        }
    }
    Ok(())
}

/// A page ready to serve: the image of its server, the facts directory that
/// server is to report in, and the port it listens on.
struct Page {
    image: PathBuf,
    facts: PathBuf,
    port: u16,
}

/// Compose the page `c` describes in `dir`, the launch's own directory, and
/// what serves it. The bundle is built from the package's modules as any
/// launch's image is; the document root holds it with the browser host files
/// of the project the launch composes for; and the server is the graph
/// [`crate::scenario::host_graph`] writes around the package's
/// `@file_server`, composed from `server_modules` against the runtime that
/// runs it. Nothing is written outside `dir`.
fn compose_page(
    c: &LaunchComposition<'_>,
    server_modules: &Path,
    dir: &Path,
    report: ComposeReport,
    verbose: bool,
) -> Result<Page> {
    let doc: serde_json::Value = serde_yaml::from_str(&std::fs::read_to_string(c.graph)?)
        .map_err(|e| Error::Config(format!("{}: {e}", c.graph.display())))?;
    let port = fluxor_tools::packaging::page_port(&doc).map_err(Error::Config)?;
    refuse_taken_port(port)?;
    let bundle = c.graph.with_extension("wasm");
    let bundle = LaunchComposition {
        output: &bundle,
        applet: None,
        ..*c
    };
    let root = crate::scenario::write_page_root(c.graph, c.project_root, dir)?;
    let server_graph = dir.join("server.yaml");
    let server = crate::scenario::host_graph(crate::target::build_host()?.name, port, &root);
    std::fs::write(
        &server_graph,
        serde_yaml::to_string(&server).map_err(|e| Error::Config(e.to_string()))?,
    )?;
    let image = dir.join("server.img");
    let server = LaunchComposition {
        graph: &server_graph,
        output: &image,
        package_modules: server_modules,
        applet: None,
        log: &dir.join("server.log"),
        ..*c
    };
    // Two compositions that share nothing: a cartridge takes seconds to
    // compress, and the server is composed meanwhile.
    let (page, served) = std::thread::scope(|s| {
        let served = s.spawn(|| compose_for_launch(&server, report, verbose));
        let page = compose_for_launch(&bundle, report, verbose);
        (page, served.join())
    });
    page?;
    served.map_err(|_| Error::Config("composing the page's server panicked".into()))??;
    Ok(Page {
        image,
        facts: dir.join("facts"),
        port,
    })
}

/// Refuse a port something on this machine already listens on, before
/// anything is composed for it.
fn refuse_taken_port(port: u16) -> Result<()> {
    match std::net::TcpListener::bind(("0.0.0.0", port)) {
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => Err(Error::Config(format!(
            "port {port} is in use: something is already served at http://localhost:{port}/ — \
             stop it first"
        ))),
        // Anything else is the server's to report.
        _ => Ok(()),
    }
}

/// How long a page's server has to answer before its launch gives up.
const PAGE_SERVER_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// Run the server of `page` until it is stopped, saying on stdout where the
/// page is once the server has bound its port. That line is the launch's:
/// the program runs in the browser and has no stream here.
fn serve_page(
    page: Page,
    runtime: &Path,
    applet: Option<&str>,
    scratch: LaunchScratch,
    verbose: bool,
) -> std::result::Result<(), LaunchError> {
    std::fs::create_dir_all(&page.facts)?;
    let mut cmd = std::process::Command::new(runtime);
    // The runtime names its node facts directory beside its `--plan`; no
    // plan file is there, so none is staged.
    cmd.arg("--image")
        .arg(&page.image)
        .arg("--plan")
        .arg(page.facts.join("plan"));
    log_as_applet(&mut cmd, applet, verbose);
    let status = crate::run_tied_until(&mut cmd, |server| {
        let started = std::time::Instant::now();
        loop {
            // A server that has ended says why itself, by its status and its
            // log.
            if server.try_wait()?.is_some() {
                return Ok(());
            }
            if fluxor_tools::node_agent::read_bound_endpoints_at(&page.facts)
                .is_some_and(|bound| bound.iter().any(|b| b.port == page.port))
            {
                println!("http://localhost:{}/ (Ctrl-C to stop)", page.port);
                return Ok(());
            }
            if started.elapsed() >= PAGE_SERVER_WAIT {
                return Err(std::io::Error::other(format!(
                    "the page's server did not bind port {} within {} s",
                    page.port,
                    PAGE_SERVER_WAIT.as_secs()
                )));
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    });
    end_launch(status, scratch)
}

/// Exec mode, as the runtime sees it: its log records go to the applet's
/// log directory, and fd 2 stays the program's. `verbose` mirrors every
/// record to stderr as well.
fn log_as_applet(cmd: &mut std::process::Command, applet: Option<&str>, verbose: bool) {
    if let Some(name) = applet {
        cmd.arg("--exec").arg(name);
        if verbose {
            cmd.arg("--exec-log-stderr");
        }
    }
}

/// End a launch as its runtime ended: by the same signal, or with its exit
/// code. A CLI package's exit code IS the deliverable: it is propagated
/// verbatim rather than wrapped in a tool error, so a shell sees what the
/// program returned. Returns only when the runtime could not be run.
fn end_launch(
    status: std::io::Result<std::process::ExitStatus>,
    scratch: LaunchScratch,
) -> std::result::Result<(), LaunchError> {
    // `exit` below skips destructors.
    drop(scratch);
    let status = status?;
    crate::exit_if_signalled(&status);
    std::process::exit(status.code().unwrap_or(1));
}

/// A page's program runs in a browser, which hands it no argv: tokens after
/// `--` are refused rather than dropped.
fn refuse_program_arguments(
    applet: &str,
    imp: &Implementation,
    tail: &[String],
) -> std::result::Result<(), LaunchError> {
    if tail.is_empty() {
        return Ok(());
    }
    Err(LaunchError::Usage(format!(
        "{applet} {}: it serves a page, which takes no arguments after `--` (got '{}')",
        imp.verb.as_deref().unwrap_or_default(),
        tail.join(" ")
    )))
}

/// Refuse `--param`/`--params` for an applet: its values are its argv.
fn refuse_applet_values(name: &str, params: &RunParams) -> std::result::Result<(), LaunchError> {
    if params.is_empty() {
        return Ok(());
    }
    Err(LaunchError::Usage(format!(
        "{name}: an applet takes its values on its argv, never --param or --params"
    )))
}

/// What a verb package's argv runs: the implementation chosen among
/// `candidates` (this host's), its graph's values, the tail its program
/// gets, and whether to print the graph instead. `None` when the argv
/// asked for help, which is printed here.
#[allow(clippy::type_complexity, reason = "one call site destructures it")]
fn choose(
    manifest: &WorkloadManifest,
    candidates: &[usize],
    applet: &str,
    argv: &[String],
) -> std::result::Result<
    Option<(usize, BTreeMap<String, ParamValue>, Vec<String>, bool)>,
    LaunchError,
> {
    use fluxor_tools::applet_verbs::{self as av, Parsed};
    let surface = av::Surface {
        applet,
        default_verb: manifest.default_verb.as_deref(),
        verbs: &manifest.verbs,
        candidates: candidates
            .iter()
            .filter_map(|&index| {
                let imp = &manifest.implementations[index];
                Some(av::Candidate {
                    index,
                    verb: imp.verb.as_deref()?,
                    when: &imp.when,
                    params: &imp.params,
                    page: imp.page_host.is_some(),
                })
            })
            .collect(),
    };
    let usage = |u: av::Usage| LaunchError::Usage(u.render(applet));
    let inv = match av::parse(&surface, argv).map_err(usage)? {
        Parsed::Help(text) => {
            print!("{text}");
            return Ok(None);
        }
        Parsed::Run(inv) => inv,
    };
    let cwd = std::env::current_dir()?;
    let chosen = av::select(&surface, &inv, &cwd).map_err(usage)?;
    Ok(Some((
        chosen.index,
        chosen.values,
        inv.tail,
        inv.print_graph,
    )))
}

/// The image one launch composes: the rendered graph, where the image goes,
/// the package's verified modules, the runtime the launch runs, the applet whose
/// graph it is, the project whose signing key and target definition it
/// takes, where its build steps write, and where the composer's report is
/// kept.
#[derive(Clone, Copy)]
struct LaunchComposition<'a> {
    graph: &'a Path,
    output: &'a Path,
    package_modules: &'a Path,
    /// The stacks the package pins, verified
    /// ([`fluxor_tools::stack::with_package_stacks`]).
    package_stacks: &'a Path,
    runtime: &'a Path,
    applet: Option<&'a str>,
    project_root: &'a Path,
    /// Where the graph's build steps write the assets they build: the
    /// launch's own directory, never the project's tree.
    assets: &'a Path,
    log: &'a Path,
}

/// Where a launch's composer report goes. A launch's stdout is the
/// program's, so the report never goes there.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ComposeReport {
    /// A service or CLI package's run, or an applet's with `-v` or
    /// `FLUXOR_LOG`: on stderr.
    OnStderr,
    /// An applet run: kept in the launch's log, and printed on stderr only
    /// when the composition fails. Both of an applet's streams are the
    /// program's.
    OnFailure,
}

/// Where a launch's composer report goes: an applet's package, however it
/// is launched (installed, `fluxor exec`, or `fluxor run` on the package),
/// keeps it in the launch's log unless the run is verbose or `FLUXOR_LOG`
/// asks for logs; a service or a CLI package shows it on stderr.
fn compose_report(
    is_applet: bool,
    verbose: bool,
    log: Option<std::ffi::OsString>,
) -> ComposeReport {
    if !is_applet || verbose || log.is_some_and(|l| !l.is_empty()) {
        ComposeReport::OnStderr
    } else {
        ComposeReport::OnFailure
    }
}

/// Compose a launch's image in a child of this CLI (`compose-launch`), so
/// every line the composer writes, and every process a build step starts,
/// goes where `report` says and nowhere else. The child runs in the
/// launch's directory with the project root named, since the rendered
/// graph lies outside every project tree.
fn compose_for_launch(
    c: &LaunchComposition<'_>,
    report: ComposeReport,
    verbose: bool,
) -> Result<()> {
    // The child has another working directory, so every path it is given is
    // absolute.
    let mut cmd = crate::ci::self_invoke();
    cmd.arg("compose-launch").arg(std::path::absolute(c.graph)?);
    for (flag, path) in [
        ("--output", c.output),
        ("--package-modules", c.package_modules),
        ("--package-stacks", c.package_stacks),
        ("--runtime", c.runtime),
        ("--assets-dir", c.assets),
    ] {
        cmd.arg(flag).arg(std::path::absolute(path)?);
    }
    if let Some(name) = c.applet {
        cmd.arg("--applet").arg(name);
    }
    if verbose {
        cmd.arg("--verbose");
    }
    cmd.env(
        crate::project::ENV_PROJECT_ROOT,
        std::path::absolute(c.project_root)?,
    )
    .current_dir(c.graph.parent().unwrap_or(Path::new(".")))
    .stdin(std::process::Stdio::null());
    match report {
        ComposeReport::OnStderr => {
            cmd.stdout(std::io::stderr());
        }
        ComposeReport::OnFailure => {
            let log = std::fs::File::create(c.log)?;
            cmd.stdout(log.try_clone()?).stderr(log);
        }
    }
    let status = cmd
        .status()
        .map_err(|e| Error::Config(format!("compose the launch's image: {e}")))?;
    if status.success() {
        return Ok(());
    }
    if report == ComposeReport::OnFailure {
        if let Ok(text) = std::fs::read_to_string(c.log) {
            eprint!("{text}");
        }
    }
    Err(Error::Config(format!(
        "composing the image this launch runs failed ({status})"
    )))
}

/// `fluxor compose-launch`: compose the image a launch runs
/// ([`compose_for_launch`]) from the package modules in `package_modules`
/// alone, pinning the providers beside `runtime`, as an applet's graph when
/// `applet` names one. Its build steps compose around the stacks in
/// `package_stacks` alone, the ones the package pins, and write under
/// `assets`, the launch's own directory, so concurrent launches never share
/// an output and the installing project's tree is never written.
#[allow(
    clippy::too_many_arguments,
    reason = "one argument per `compose-launch` flag"
)]
pub fn compose_launch_image(
    graph: &Path,
    output: &Path,
    package_modules: &Path,
    package_stacks: &Path,
    runtime: &Path,
    applet: Option<&str>,
    assets: Option<&Path>,
    verbose: bool,
) -> Result<()> {
    if let Some(dir) = assets {
        crate::graph_assets::set_assets_root(dir);
    }
    let compose = || {
        fluxor_tools::stack::with_package_stacks(package_stacks, || {
            crate::module_resolver::with_package_modules(package_modules, || {
                crate::config::compose_on_runtime(runtime, || {
                    crate::build_one_from(graph, Some(output), Some(package_modules), verbose)
                        .map(|_| ())
                })
            })
        })
    };
    match applet {
        Some(name) => fluxor_tools::packaging::with_applet(name, compose),
        None => compose(),
    }
}

// ============================================================================
// Applet registry + exec
// ============================================================================

/// The on-disk applet catalogue: `[applets]` name → absolute package path.
/// Deliberately separate from the `cli` stack: the stack is the harness a
/// CLI package is built against, the catalogue is the per-user record of
/// which built packages are installed under which names. Installing or
/// removing an applet must never edit a stack. Same root discipline as the
/// OCI store:
/// `$FLUXOR_APPLETS` override, else `$XDG_DATA_HOME/fluxor/applets.toml`,
/// else `~/.local/share/fluxor/applets.toml`.
fn registry_path() -> PathBuf {
    if let Some(p) = std::env::var_os("FLUXOR_APPLETS").filter(|v| !v.is_empty()) {
        return PathBuf::from(p);
    }
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(xdg).join("fluxor").join("applets.toml");
    }
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(home).join(".local/share/fluxor/applets.toml");
    }
    PathBuf::from("applets.toml")
}

/// One catalogue entry: the cached package, the runtime it was built
/// against when the installing project had one staged, and the project it
/// was installed from, whose signing key, target definition and Fluxor
/// catalog its launches compose with.
#[derive(Clone, Debug)]
pub struct AppletEntry {
    pub package: PathBuf,
    pub runtime: Option<PathBuf>,
    pub project: Option<PathBuf>,
}

impl AppletEntry {
    /// The project a launch of this applet composes for: the one recorded
    /// at install, else the project the package lies in. A package outside
    /// every project with none recorded is refused, never composed for
    /// whatever project the current directory is in.
    fn project(&self) -> Result<PathBuf> {
        if let Some(p) = &self.project {
            return Ok(p.clone());
        }
        crate::project::discover_from(&self.package)
            .map(|r| r.path)
            .ok_or_else(|| {
                Error::Config(format!(
                    "applet package {} records no project it was installed from — reinstall \
                     it (`fluxor install`)",
                    self.package.display()
                ))
            })
    }
}

fn load_registry() -> Result<BTreeMap<String, AppletEntry>> {
    let path = registry_path();
    let Ok(text) = std::fs::read_to_string(&path) else {
        return Ok(BTreeMap::new()); // absent → empty catalogue
    };
    let doc: toml::Value = toml::from_str(&text)
        .map_err(|e| Error::Config(format!("applet registry {}: {e}", path.display())))?;
    let mut out = BTreeMap::new();
    if let Some(t) = doc.get("applets").and_then(|v| v.as_table()) {
        for (k, v) in t {
            if let Some(package) = v.get("package").and_then(|b| b.as_str()) {
                out.insert(
                    k.clone(),
                    AppletEntry {
                        package: PathBuf::from(package),
                        runtime: v.get("runtime").and_then(|r| r.as_str()).map(PathBuf::from),
                        project: v.get("project").and_then(|r| r.as_str()).map(PathBuf::from),
                    },
                );
            }
        }
    }
    Ok(out)
}

fn save_registry(reg: &BTreeMap<String, AppletEntry>) -> Result<()> {
    let path = registry_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut text = String::from("# fluxor applet registry: name -> installed package\n[applets]\n");
    for (k, v) in reg {
        let mut fields = vec![format!("package = {:?}", v.package.display().to_string())];
        if let Some(runtime) = &v.runtime {
            fields.push(format!("runtime = {:?}", runtime.display().to_string()));
        }
        if let Some(project) = &v.project {
            fields.push(format!("project = {:?}", project.display().to_string()));
        }
        text.push_str(&format!("{k} = {{ {} }}\n", fields.join(", ")));
    }
    std::fs::write(&path, text)?;
    Ok(())
}

/// `fluxor install <package>`: register an applet name → cached package path.
/// Accepts a source manifest (emits first) or a package dir; the name defaults
/// to the package's `workload.json` name. `--link <dir>` drops a busybox
/// symlink `<dir>/<name> → fluxor` so `<name> args…` dispatches via argv[0].
pub fn install_applet(
    package: &Path,
    name: Option<&str>,
    link: Option<&Path>,
    verbose: bool,
) -> Result<()> {
    // The emit is on the way to the install: its report is held.
    let emit = |source: &Path| {
        crate::report::held(verbose, || emit_package(source, None, Emit::Run, verbose))
    };
    let dir = if package.extension().is_some_and(|e| e == "toml") {
        emit(package)?.root
    } else if !package.exists() {
        // Not a path: a name. The project's own package is emitted from its
        // packaging/; a sibling's CLI is consumed as the published artifact
        // this project pins, never as a checkout, materialised into the
        // applet cache.
        let name = package.to_string_lossy();
        match fluxor_tools::packaging::package_path(&crate::project::root(), &name) {
            Some(own) => emit(&own)?.root,
            None => materialize_pinned_package(&name, verbose)?,
        }
    } else {
        package.to_path_buf()
    };
    let dir = dir
        .canonicalize()
        .map_err(|e| Error::Config(format!("{}: {e}", dir.display())))?;
    let manifest_text = std::fs::read_to_string(dir.join("workload.json"))
        .map_err(|e| Error::Config(format!("{}: workload.json: {e}", dir.display())))?;
    let manifest = load_manifest(&manifest_text)?;
    if !manifest.params.is_empty() && manifest.verbs.is_empty() {
        return Err(Error::Config(format!(
            "workload package '{}' is a service with parameters; an applet takes argv — run it with \
             `fluxor run {} --param name=value`",
            manifest.name, manifest.name
        )));
    }
    let applet = name.unwrap_or(&manifest.name).to_string();

    // The runtime the package was built against: the installing project's
    // staged binary, recorded so `exec` runs it from any directory. What the
    // lockfile names is materialised first: `fluxor update` rewrites the lock
    // without touching the tree, so the staged binary can otherwise be an
    // older kernel than the project is pinned to.
    let project_root = crate::project::root_for_config(&dir);
    if let Err(e) = crate::store_sync::ensure_synced(&project_root) {
        eprintln!("warning: could not sync the pinned artifacts before install: {e}");
    }
    let runtime = crate::project::build_host_runtime(&project_root)
        .ok()
        .filter(|r| r.exists())
        .map(|r| r.canonicalize().unwrap_or(r));
    let mut reg = load_registry()?;
    reg.insert(
        applet.clone(),
        AppletEntry {
            package: dir.clone(),
            runtime,
            project: Some(project_root.canonicalize().unwrap_or(project_root)),
        },
    );
    save_registry(&reg)?;
    println!("installed applet '{applet}' -> {}", dir.display());

    if let Some(bin_dir) = link {
        std::fs::create_dir_all(bin_dir)?;
        // Under the launcher this process is the CLI blob of the moment; the
        // link must outlive the epoch, so it points at the launcher itself.
        let exe = match std::env::var_os("FLUXOR_LAUNCHER")
            .map(PathBuf::from)
            .filter(|p| p.is_file())
        {
            Some(launcher) => launcher,
            None => {
                std::env::current_exe().map_err(|e| Error::Config(format!("current_exe: {e}")))?
            }
        };
        let dest = bin_dir.join(&applet);
        let _ = std::fs::remove_file(&dest);
        std::os::unix::fs::symlink(&exe, &dest)
            .map_err(|e| Error::Config(format!("symlink {}: {e}", dest.display())))?;
        println!("linked {} -> {}", dest.display(), exe.display());
    }
    Ok(())
}

/// `fluxor exec <name> [-- args…]`, and busybox dispatch by argv[0].
/// Resolution order, first match wins: an exact name in the applet
/// registry, then a package built in this project (`target/fluxor/<name>/`),
/// else an error listing the applets that ARE known. Nothing is compiled:
/// each launch composes the package's image from its pinned modules,
/// against the runtime it runs, and says nothing of that composition unless
/// it fails or `-v` asks. Exits with the program's status; with
/// [`EXIT_USAGE`] when the launcher refuses the argv, and
/// [`EXIT_UNAVAILABLE`] when the applet could not be composed or launched.
pub fn exec_applet(
    name: &str,
    args: &[String],
    ca: Option<&Path>,
    identity: Option<&str>,
    verbose: bool,
) -> ! {
    exit_applet(exec(name, args, ca, identity, verbose))
}

fn exec(
    name: &str,
    args: &[String],
    ca: Option<&Path>,
    identity: Option<&str>,
    verbose: bool,
) -> std::result::Result<(), LaunchError> {
    let identity = operator_identity(name, identity)?;
    let identity = identity.as_ref();
    let reg = load_registry()?;
    if let Some(entry) = reg.get(name) {
        if entry.package.join("workload.json").is_file() {
            return launch_package(
                &entry.package,
                args,
                Some(entry),
                Some(name),
                Operator { ca, identity },
                &RunParams::default(),
                verbose,
            );
        }
        return Err(Error::Config(format!(
            "applet '{name}' points at {} but no package is there — re-run `fluxor install`",
            entry.package.display()
        ))
        .into());
    }
    // Project-local fallback: a package built in this tree.
    let project = crate::project::root().join("target/fluxor").join(name);
    if project.join("workload.json").is_file() {
        return launch_package(
            &project,
            args,
            None,
            Some(name),
            Operator { ca, identity },
            &RunParams::default(),
            verbose,
        );
    }
    let known: Vec<&str> = reg.keys().map(String::as_str).collect();
    Err(Error::Config(format!(
        "unknown applet '{name}' (known: {})",
        if known.is_empty() {
            "none installed".to_string()
        } else {
            known.join(", ")
        }
    ))
    .into())
}

/// Where the runtime files an applet's log records, kept out of the
/// program's own stderr: `$XDG_STATE_HOME/fluxor/exec/<name>/`, else
/// `~/.local/state/fluxor/exec/<name>/`. The runtime resolves it the same way.
fn exec_logs_dir(name: &str) -> PathBuf {
    let base = if let Some(xdg) = std::env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
        PathBuf::from(xdg)
    } else if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        PathBuf::from(home).join(".local/state")
    } else {
        PathBuf::from(".")
    };
    base.join("fluxor").join("exec").join(name)
}

/// `fluxor applet logs <name>`: the runtime's records from the applet's
/// latest run — or every kept run with `--all` — the last `tail` lines
/// of each. Runs are files named by their start time and pid.
pub fn applet_logs(name: &str, tail: usize, all: bool) -> Result<()> {
    let dir = exec_logs_dir(name);
    let mut runs: Vec<PathBuf> = std::fs::read_dir(&dir)
        .map(|entries| {
            entries
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.extension().is_some_and(|e| e == "log"))
                .collect()
        })
        .unwrap_or_default();
    runs.sort();
    if runs.is_empty() {
        return Err(Error::Config(format!(
            "no runs of applet '{name}' recorded under {}",
            dir.display()
        )));
    }
    let chosen: Vec<&PathBuf> = if all {
        runs.iter().collect()
    } else {
        runs.iter().rev().take(1).collect()
    };
    for (index, run) in chosen.iter().enumerate() {
        if all {
            if index > 0 {
                println!();
            }
            println!("== {}", run.display());
        }
        let text = std::fs::read_to_string(run)
            .map_err(|e| Error::Config(format!("{}: {e}", run.display())))?;
        let lines: Vec<&str> = text.lines().collect();
        let skip = if tail == 0 {
            0
        } else {
            lines.len().saturating_sub(tail)
        };
        for line in &lines[skip..] {
            println!("{line}");
        }
    }
    Ok(())
}

/// Materialise the package this project pins under `name` as a runnable
/// package dir under the applet cache (`$XDG_DATA_HOME/fluxor/applets/<name>/`):
/// the same digest-verified flat layout `fluxor sync` writes (documents +
/// the package's own `modules/`). Each `exec` composes its image from them
/// against the runtime it runs.
fn materialize_pinned_package(name: &str, verbose: bool) -> Result<PathBuf> {
    use fluxor_tools::oci_store::{self, OciStore};
    let project_root = crate::project::root();
    let artifact = fluxor_tools::store_resolve::read_store_lock(&project_root)
        .map_err(|e| Error::Config(e.to_string()))?
        .and_then(|l| {
            l.artifacts
                .into_iter()
                .find(|a| a.kind == "package" && a.name == name)
        })
        .ok_or_else(|| {
            Error::Config(format!(
                "'{name}' is neither a path, this project's own package, nor a package pinned in \
                 {} — list it in fluxor.toml `[uses] packages` and run `fluxor update`",
                fluxor_tools::store_resolve::lockfile_path(&project_root).display()
            ))
        })?;
    let store = OciStore::open(oci_store::store_root().map_err(|e| Error::Config(e.to_string()))?)
        .map_err(|e| Error::Config(e.to_string()))?;
    let cache_root = match std::env::var_os("XDG_DATA_HOME") {
        Some(x) if !x.is_empty() => PathBuf::from(x),
        _ => PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".local/share"),
    }
    .join("fluxor/applets")
    .join(&artifact.name);
    crate::store_sync::materialize_package(&store, &artifact, &cache_root)
        .map_err(|e| Error::Config(e.to_string()))?;
    let manifest_text = std::fs::read_to_string(cache_root.join("workload.json"))?;
    let manifest = load_manifest(&manifest_text)?;
    if !manifest.params.is_empty() && manifest.verbs.is_empty() {
        return Err(Error::Config(format!(
            "workload package '{}' is a service with parameters; an applet takes argv — run it with \
             `fluxor run {} --param name=value`",
            manifest.name, manifest.name
        )));
    }
    if verbose {
        println!(
            "materialised pinned package {} ({}) -> {}",
            artifact.reference,
            artifact.digest,
            cache_root.display()
        );
    }
    Ok(cache_root)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An applet's composer report stays in its launch's log, however the
    /// package is launched, unless `-v` or a non-empty `FLUXOR_LOG` asks;
    /// every other role reports on stderr.
    #[test]
    fn an_applet_launch_keeps_the_composer_report_unless_asked() {
        use ComposeReport::{OnFailure, OnStderr};
        let log = |v: &str| Some(std::ffi::OsString::from(v));
        for (is_applet, verbose, env, want) in [
            (true, false, None, OnFailure),
            (true, false, log(""), OnFailure),
            (true, true, None, OnStderr),
            (true, false, log("info"), OnStderr),
            (false, false, None, OnStderr),
        ] {
            assert!(
                compose_report(is_applet, verbose, env.clone()) == want,
                "{is_applet} {verbose} {env:?}"
            );
        }
    }

    const MANIFEST: &str = r#"
[workload]
name = "dns"
version = "1.0.0"
role = "service"

[[implementation]]
target = "$HOST"
graph = "$HOST.yaml"

[[export]]
name = "dns"
protocol = "udp"
port = 15353
binding = "dns.net_out"

[resources]
state_bytes = 131072
buffer_bytes = 32768
"#;

    /// [`MANIFEST`] naming the fixture process host.
    fn test_manifest() -> String {
        crate::test_host::sub(MANIFEST)
    }

    #[test]
    fn source_manifest_parses_thin_fields_only() {
        let m = parse_source_manifest(&test_manifest()).unwrap();
        assert_eq!(m.workload.name, "dns");
        assert_eq!(m.workload.role, "service");
        assert_eq!(m.implementations.len(), 1);
        assert_eq!(
            m.implementations[0].graph,
            crate::test_host::sub("$HOST.yaml")
        );
        assert_eq!(m.exports[0].port, 15353);
        assert_eq!(m.exports[0].binding, "dns.net_out");
        assert_eq!(m.resources.state_bytes, Some(131072));
    }

    #[test]
    fn role_is_service_or_cli_and_kind_is_not_accepted() {
        // `role`, not `kind` — `kind` means scenario in fluxor — and the
        // only accepted roles are `service` and `cli`.
        let bad = test_manifest().replace("role = \"service\"", "role = \"daemon\"");
        assert!(parse_source_manifest(&bad).is_err());
        let cli = test_manifest().replace("role = \"service\"", "role = \"cli\"");
        assert_eq!(parse_source_manifest(&cli).unwrap().workload.role, "cli");
    }

    #[test]
    fn params_belong_to_the_graph_not_the_manifest() {
        let svc = format!(
            "{}\n[params.port]\ntype = \"integer\"\ndefault = 15353\n",
            test_manifest()
        );
        let e = parse_source_manifest(&svc).err().unwrap().to_string();
        assert!(e.contains("`[params]` belongs to the graph"), "{e}");
    }

    #[test]
    fn host_commands_are_declared_by_bare_name_once() {
        let m = parse_source_manifest(&format!(
            "{}\n[host_process]\nallow = [\"find\", \"git\"]\n",
            test_manifest()
        ))
        .unwrap();
        assert_eq!(m.host_process.allow, ["find", "git"]);
        assert!(parse_source_manifest(&test_manifest())
            .unwrap()
            .host_process
            .allow
            .is_empty());
        for (allow, want) in [
            ("[\"/usr/bin/find\"]", "is not a command name"),
            ("[\"find -x\"]", "is not a command name"),
            ("[\"a,b\"]", "is not a command name"),
            ("[\"\"]", "is not a command name"),
            ("[\"git\", \"git\"]", "named twice"),
        ] {
            let e = parse_source_manifest(&format!(
                "{}\n[host_process]\nallow = {allow}\n",
                test_manifest()
            ))
            .err()
            .unwrap_or_else(|| panic!("allow = {allow} is refused"));
            assert!(e.to_string().contains(want), "allow = {allow}: {e}");
        }
        let e = parse_source_manifest(&format!(
            "{}\n[host_process]\nallow = []\nroot = \"/srv\"\n",
            test_manifest()
        ))
        .err()
        .unwrap();
        assert!(e.to_string().contains("unknown field"), "{e}");
    }

    #[test]
    fn host_commands_need_a_module_holding_the_exec_grant() {
        let allow = ["find".to_string()];
        let e = check_host_process("pkg", &allow, &[]).unwrap_err();
        assert!(e.contains("host_process.exec"), "{e}");
        assert!(e.contains("\"find\""), "{e}");
        assert!(check_host_process("pkg", &allow, &["runner".into()]).is_ok());
        assert!(check_host_process("pkg", &[], &[]).is_ok());
    }

    #[test]
    fn a_package_is_named_by_manifest_source_dir_or_built_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let source = tmp.path().join("source");
        std::fs::create_dir(&source).unwrap();
        let manifest = source.join("workload.toml");
        std::fs::write(&manifest, test_manifest()).unwrap();
        assert_eq!(package_at(&manifest), Some(manifest.clone()));
        assert_eq!(package_at(&source), Some(manifest));

        let built = tmp.path().join("built");
        std::fs::create_dir(&built).unwrap();
        std::fs::write(built.join("workload.json"), "{}").unwrap();
        assert_eq!(package_at(&built), Some(built.clone()));

        // A graph, a dir holding one, and a `.toml` without `[workload]` are
        // no package.
        let other = tmp.path().join("other");
        std::fs::create_dir(&other).unwrap();
        std::fs::write(other.join("graph.yaml"), "target: pi5\n").unwrap();
        std::fs::write(other.join("workload.toml"), "[project]\nname = \"x\"\n").unwrap();
        assert_eq!(package_at(&other), None);
        assert_eq!(package_at(&other.join("graph.yaml")), None);
        assert_eq!(package_at(&other.join("workload.toml")), None);
    }

    #[test]
    fn graph_facts_carry_every_module_entry() {
        let f = graph_facts(&crate::test_host::sub(
            "target: $HOST\nmodules:\n  - name: cli_in\n  - name: tool\n  - name: cli_out\n",
        ))
        .unwrap();
        assert_eq!(f.modules, 3);
        assert_eq!(f.first_module.as_deref(), Some("cli_in"));
        assert_eq!(f.entries.len(), 3);
    }

    #[test]
    fn unknown_keys_and_unsafe_names_are_refused() {
        for (from, to, want) in [
            ("[resources]", "[resorces]", "unknown field"),
            (
                "buffer_bytes = 32768",
                "buffer_bytes = 32768\nbogus = 1",
                "unknown field",
            ),
            (
                "name = \"dns\"",
                "name = \"../escape\"",
                "not a workload name",
            ),
            ("name = \"dns\"", "name = \"a/b\"", "not a workload name"),
            ("name = \"dns\"", "name = \"..\"", "not a workload name"),
            ("name = \"dns\"", "name = \"\"", "not a workload name"),
        ] {
            let text = test_manifest().replacen(from, to, 1);
            let e = parse_source_manifest(&text).err().unwrap().to_string();
            assert!(e.contains(want), "{to}: {e}");
        }
        assert!(parse_source_manifest(&test_manifest().replacen(
            "name = \"dns\"",
            "name = \"dns-2_a.b\"",
            1
        ))
        .is_ok());
    }

    #[test]
    fn graph_facts_count_own_modules_and_wiring_only() {
        let f = graph_facts(
            &crate::test_host::sub("target: $HOST\nplatform:\n  net: {}\nmodules:\n  - name: dns\n    port: 15353\nwiring:\n  - from: $NET.net_out\n    to: dns.net_in\n  - from: dns.net_out\n    to: $NET.net_in\n"),
        )
        .unwrap();
        // The platform stack's net module is substrate, not footprint.
        assert_eq!(f.modules, 1);
        assert_eq!(f.entries.len(), 1);
        assert_eq!(f.edges, 2);
    }

    #[test]
    fn graph_facts_refuse_a_graph_whose_includes_are_not_expanded() {
        let e = graph_facts(&crate::test_host::sub(
            "target: $HOST\ninclude:\n  - stack: s.yaml\n    as: s\nmodules: []\n",
        ))
        .err()
        .unwrap()
        .to_string();
        assert!(e.contains("still includes stacks"), "{e}");
        let e = graph_facts(&crate::test_host::sub(
            "target: $HOST\nmodules: []\nworkloads:\n  - include:\n      - stack: s.yaml\n        \
             as: s\n",
        ))
        .err()
        .unwrap()
        .to_string();
        assert!(
            e.contains("still includes stacks"),
            "a workload's include too: {e}"
        );
    }

    #[test]
    fn a_package_graph_carries_a_workloads_include_expanded() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("s.yaml"),
            "stack: s\nexports:\n  out: a.out\nmodules:\n  - name: a\n    type: echo_worker\n",
        )
        .unwrap();
        let graph = dir.path().join("g.yaml");
        let text = &crate::test_host::sub(
            "target: $HOST\nmodules: []\nworkloads:\n  - include:\n      - stack: s.yaml\n        \
                    as: s\n    modules: []\n",
        );
        std::fs::write(&graph, text).unwrap();
        let carried = resolve_graph(
            &graph,
            text.to_string(),
            dir.path(),
            &crate::target::load_target(
                crate::test_host::host(),
                Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/..")),
            )
            .unwrap(),
            None,
            None,
            false,
        )
        .unwrap()
        .text;
        let doc: serde_yaml::Value = serde_yaml::from_str(&carried).unwrap();
        let w = &doc["workloads"][0];
        assert!(w.get("include").is_none(), "{carried}");
        assert_eq!(w["modules"][0]["name"].as_str(), Some("s_a"), "{carried}");
        assert_eq!(w["modules"][0]["type"].as_str(), Some("echo_worker"));
    }

    /// `fluxor run <name>` looks the name up in the project the command runs
    /// in — its own packaging/ first, then its pins. A project nested inside
    /// another resolves to itself, not to the enclosing one.
    #[test]
    #[allow(
        clippy::undocumented_unsafe_blocks,
        reason = "env mutation serialised by project::test_env::ENV_LOCK, as in project.rs"
    )]
    fn a_package_name_resolves_in_the_working_directorys_project() {
        let _g = crate::project::test_env::ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let saved = std::env::var_os(crate::project::ENV_PROJECT_ROOT);
        unsafe { std::env::remove_var(crate::project::ENV_PROJECT_ROOT) };
        let tmp = tempfile::tempdir().unwrap();
        let outer = tmp.path().canonicalize().unwrap();
        let inner = outer.join("app");
        std::fs::create_dir(&inner).unwrap();
        std::fs::write(outer.join(".fluxor"), b"").unwrap();
        std::fs::write(inner.join(".fluxor"), b"").unwrap();
        let own = inner.join("packaging/applet/tool/workload.toml");
        std::fs::create_dir_all(own.parent().unwrap()).unwrap();
        std::fs::write(&own, "[workload]\nname = \"tool\"\n").unwrap();
        let cwd = std::env::current_dir().unwrap();
        std::env::set_current_dir(&inner).unwrap();
        let refused = package_by_name("absent_package");
        let found = package_by_name("tool");
        std::env::set_current_dir(&cwd).unwrap();
        if let Some(v) = saved {
            unsafe { std::env::set_var(crate::project::ENV_PROJECT_ROOT, v) };
        }
        assert_eq!(
            found.unwrap(),
            own,
            "the project's own package, no pin needed"
        );
        let e = refused.err().unwrap().to_string();
        let lock = inner.join("fluxor.lock");
        assert!(e.contains(&format!("pinned in {} ", lock.display())), "{e}");
    }
}
