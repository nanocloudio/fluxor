//! The one answer to "which artefact is module type T in variant V, for this
//! project and this module ABI".
//!
//! [`ModuleResolver::resolve`] returns a [`ModuleArtifact`]: its manifest
//! (variant applied), its `.fmod` (when built), whether a host provider
//! realises it, its ISR export and its source directory all come from that
//! one value, read from one origin. Nothing else in the tools opens a module's `manifest.toml` or
//! `.fmod` to find a module of a graph, reads `fluxor.lock` module pins, or
//! builds a `<type>-<variant>` name.
//!
//! Precedence, for `(T, V)` with key `K = artifact_name(T, V)`:
//!
//! 1. **Pins, authoritative for the type family.** A pin named `T` or
//!    `T-<v>` for any ABI makes the type pinned: the tree and the catalog are
//!    never consulted for it, and a miss is an error. The pin named `K` for
//!    this ABI answers; when `V` is set and no pin is named `K`, the pin
//!    named `T` answers exactly when `V` is its default variant. A module
//!    the project defines in its own tree and also pins from a dependency is
//!    refused as ambiguous.
//! 2. **The project's tree**: its module layers and the graph's
//!    `module_search_paths`, every one inside the project. A type in two of
//!    these places is refused as ambiguous.
//! 3. **Fluxor's catalog** (the install root), for host-provider modules only.
//!
//! A launch of a workload package resolves against the package alone
//! ([`with_package_modules`]): each module it carries, as the `.fmod` and
//! `manifest.toml` it was packed with, then the catalog for host-provider
//! modules. No `fluxor.lock`, tree or search path is read, so what a package
//! runs is the same from any directory and inside any project.
//!
//! Nothing else is read: no working directory, no sibling checkout.

use crate::error::{Error, Result};
use crate::manifest::{module_layers, Manifest};
use crate::modules::ModuleInfo;
use std::cell::{OnceCell, RefCell};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;

/// The one name a module build is published, pinned and shelved under:
/// `<type>` for the default variant, `<type>-<variant>` otherwise.
pub fn artifact_name(type_name: &str, variant: Option<&str>) -> String {
    match variant {
        Some(v) => format!("{type_name}-{v}"),
        None => type_name.to_string(),
    }
}

/// Is `name` the artefact of `type_name` or of one of its variants. Sound
/// because a module type name never contains `-` (`modules_build` refuses
/// one), so `T-<v>` can only be a variant of `T`.
fn in_family(name: &str, type_name: &str) -> bool {
    name == type_name
        || name
            .strip_prefix(type_name)
            .and_then(|r| r.strip_prefix('-'))
            .is_some_and(|v| {
                !v.is_empty() && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            })
}

/// The suffix of a packaged module's manifest, beside its `.fmod`:
/// `<artifact>.toml`.
pub const PACKAGED_MANIFEST_EXT: &str = "toml";

thread_local! {
    /// The package whose modules the resolvers made inside
    /// [`with_package_modules`] resolve against.
    static PACKAGE: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
}

/// Run `f`, whose graph resolvers ([`ModuleResolver::for_graph`]) resolve
/// against the package modules in `dir` alone, then Fluxor's catalog for
/// host-provider modules.
pub fn with_package_modules<R>(dir: &Path, f: impl FnOnce() -> R) -> R {
    let outer = PACKAGE.with(|p| p.replace(Some(dir.to_path_buf())));
    let r = f();
    PACKAGE.with(|p| p.replace(outer));
    r
}

/// The package modules the current scope resolves against, inside
/// [`with_package_modules`].
pub fn package_scope() -> Option<PathBuf> {
    PACKAGE.with(|p| p.borrow().clone())
}

/// Which build of a module a resolution is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Abi {
    /// The module ABI a target loads (`TargetDescriptor::module_abi`).
    Module(String),
    /// No ABI: a member placed on another node, or a graph naming no target.
    /// Only manifests are asked, so every pin of an artefact must carry the
    /// same manifest, and no `.fmod` is read.
    Unplaced,
}

impl Abi {
    fn name(&self) -> Option<&str> {
        match self {
            Abi::Module(a) => Some(a),
            Abi::Unplaced => None,
        }
    }
}

/// Where a resolved module comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin {
    /// A `fluxor.lock` module pin, served by the store.
    Pinned {
        reference: String,
        digest: String,
        project: String,
    },
    /// A module directory in this project's layers or on the graph's
    /// `module_search_paths`.
    Tree { dir: PathBuf },
    /// A host-provider module directory in Fluxor's catalog (the install root).
    Catalog { dir: PathBuf },
    /// A module a workload package carries, in its `modules/` directory.
    Packaged { dir: PathBuf },
}

/// One resolved module: manifest, bytes and facts from one origin.
#[derive(Debug)]
pub struct ModuleArtifact {
    pub type_name: String,
    pub variant: Option<String>,
    /// The artefact that resolved: `artifact_name(type, variant)`, or the
    /// bare type when `variant` is that type's default.
    pub artifact: String,
    pub origin: Origin,
    /// The artefact's manifest with `variant` applied, for the resolver's ABI.
    pub manifest: Manifest,
    fmod: Option<PathBuf>,
    info: OnceCell<ModuleInfo>,
}

impl ModuleArtifact {
    /// A host provider realises it (`[host_provider]`): no `.fmod`, its
    /// params schema in its manifest.
    pub fn is_host_provider(&self) -> bool {
        self.manifest.host_provider.is_some()
    }

    /// The module's source directory, for a module of a tree.
    pub fn source_dir(&self) -> Option<&Path> {
        match &self.origin {
            Origin::Tree { dir } | Origin::Catalog { dir } => Some(dir),
            Origin::Pinned { .. } | Origin::Packaged { .. } => None,
        }
    }

    /// Whether a `.fmod` of this artefact is at hand.
    pub fn is_built(&self) -> bool {
        self.fmod.is_some()
    }

    /// The packed module, read once. `Ok(None)` for a host-provider module; `Err`
    /// naming the artefact and the remedy when a PIC module has no build.
    pub fn module_info(&self) -> Result<Option<&ModuleInfo>> {
        if self.is_host_provider() {
            return Ok(None);
        }
        if let Some(info) = self.info.get() {
            return Ok(Some(info));
        }
        let Some(path) = &self.fmod else {
            let why = match &self.origin {
                Origin::Tree { .. } => format!(
                    "is not built: run `fluxor modules build` (no {}.fmod on the module shelf)",
                    self.artifact
                ),
                Origin::Pinned { .. } => {
                    "was resolved without a module ABI, so it has no .fmod".to_string()
                }
                Origin::Catalog { .. } => "is a catalog module, which is never packed".to_string(),
                Origin::Packaged { dir } => format!(
                    "is not carried by the package: no {}.fmod in {}",
                    self.artifact,
                    dir.display()
                ),
            };
            return Err(Error::Module(format!("{} {why}", self.label())));
        };
        let info = ModuleInfo::from_file(path)
            .map_err(|e| Error::Module(format!("{} ({}): {e}", self.label(), self.from())))?;
        Ok(Some(self.info.get_or_init(|| info)))
    }

    /// Raw `define_params!` bytes of a built PIC module.
    pub fn schema_bytes(&self) -> Result<Option<&[u8]>> {
        Ok(self.module_info()?.and_then(|i| i.schema.as_deref()))
    }

    /// Whether the module exports `module_isr_entry`: the built `.fmod`'s
    /// header bit, else a scan of its source. `Err` when neither is at hand.
    pub fn exports_isr_entry(&self) -> Result<bool> {
        if self.fmod.is_some() {
            let info = self.module_info()?.expect("a built module is code");
            return Ok(fluxor_abi::wire::fmod::header::Header::read(&info.data)
                .is_some_and(|h| h.flags & fluxor_abi::wire::fmod::header::flag::ISR != 0));
        }
        match self.source_dir() {
            Some(dir) => Ok(crate::manifest::check_module_exports_isr_entry(dir).is_ok()),
            None => Err(Error::Module(format!(
                "{} has neither a build nor a source tree, so its `module_isr_entry` export \
                 cannot be verified",
                self.label()
            ))),
        }
    }

    /// `module 'T'` or `module 'T' variant 'V'`, for messages.
    pub fn label(&self) -> String {
        match &self.variant {
            Some(v) => format!("module '{}' variant '{v}'", self.type_name),
            None => format!("module '{}'", self.type_name),
        }
    }

    /// Where it resolved, for messages.
    pub fn from(&self) -> String {
        match &self.origin {
            Origin::Pinned {
                reference, digest, ..
            } => format!("pin {reference} ({digest})"),
            Origin::Tree { dir } | Origin::Catalog { dir } | Origin::Packaged { dir } => {
                dir.display().to_string()
            }
        }
    }
}

/// The places a resolver reads, stated by its caller.
#[derive(Debug, Clone)]
pub struct ResolverSpec {
    /// The project the graph belongs to (`project::root_for_config`).
    pub project_root: PathBuf,
    pub abi: Abi,
    /// Where `fluxor modules build` shelves this project's `.fmod`s.
    pub shelf: Option<PathBuf>,
    /// The graph's `module_search_paths`, absolute; each must lie inside
    /// the project.
    pub search_paths: Vec<PathBuf>,
    /// Fluxor's catalog for this project (`project::install_root`).
    pub install_root: Option<PathBuf>,
    /// The OCI store; `None` is the configured one (`oci_store::store_root`).
    pub store_dir: Option<PathBuf>,
    /// A workload package's `modules/`: each module it carries as
    /// `<artifact>.fmod` beside its manifest, `<artifact>.toml`. When set,
    /// these and the catalog's host-provider modules are all that resolve: no
    /// `fluxor.lock`, tree or search path is read.
    pub package: Option<PathBuf>,
}

/// A `fluxor.lock` module pin.
type Pin = crate::store_resolve::Artifact;

type Answer = std::result::Result<Option<Rc<ModuleArtifact>>, String>;

/// Resolves the modules of one graph (or one project's stacks and packages).
pub struct ModuleResolver {
    spec: ResolverSpec,
    /// The runtime of the graph's target. `None` where only the ABI is
    /// known, or neither.
    runtime: Option<String>,
    pins: Rc<Vec<Pin>>,
    store: Rc<OnceCell<std::result::Result<crate::oci_store::OciStore, String>>>,
    cache: RefCell<HashMap<(String, Option<String>), Answer>>,
}

impl ModuleResolver {
    /// The resolver for `spec`. Refuses a search path outside the project and
    /// a `fluxor.lock` that cannot be read.
    pub fn new(spec: ResolverSpec) -> Result<Self> {
        let project = spec
            .project_root
            .canonicalize()
            .unwrap_or_else(|_| spec.project_root.clone());
        let mut search_paths = Vec::new();
        let tree_paths: &[PathBuf] = if spec.package.is_some() {
            &[]
        } else {
            &spec.search_paths
        };
        for p in tree_paths {
            let canon = p.canonicalize().unwrap_or_else(|_| p.clone());
            if !canon.starts_with(&project) {
                return Err(Error::Config(format!(
                    "module search path {} is outside project {}: a module of another \
                     project resolves from its pin — declare the dependency, run `fluxor \
                     update`, and drop the entry",
                    p.display(),
                    project.display()
                )));
            }
            if !search_paths.contains(&canon) {
                search_paths.push(canon);
            }
        }
        let lock = match spec.package {
            Some(_) => None,
            None => crate::store_resolve::read_store_lock(&project).map_err(|e| {
                Error::Config(format!(
                    "{}/fluxor.lock is unreadable: {e}",
                    project.display()
                ))
            })?,
        };
        let mut pins = Vec::new();
        if let Some(lock) = lock {
            crate::store_resolve::check_module_pin_targets(&lock.artifacts)
                .map_err(|e| Error::Config(e.to_string()))?;
            pins.extend(lock.artifacts.into_iter().filter(|a| a.kind == "module"));
        }
        // The project's own catalog is its tree, which a package's
        // resolution does not read: there the catalog is kept.
        let install_root = spec
            .install_root
            .as_ref()
            .map(|p| p.canonicalize().unwrap_or_else(|_| p.clone()))
            .filter(|p| *p != project || spec.package.is_some());
        Ok(ModuleResolver {
            spec: ResolverSpec {
                project_root: project,
                search_paths,
                install_root,
                ..spec
            },
            runtime: None,
            pins: Rc::new(pins),
            store: Rc::new(OnceCell::new()),
            cache: RefCell::new(HashMap::new()),
        })
    }

    /// This resolver for a graph that runs under `runtime`, which decides
    /// between the builds of a type that share an ABI ([`Self::runs_here`]).
    fn under(self, runtime: Option<&str>) -> Self {
        ModuleResolver {
            runtime: runtime.map(str::to_string),
            ..self
        }
    }

    /// Whether a build for the runtimes of `mask` runs where the graph does:
    /// under its runtime, or, where only the ABI is known, under one that
    /// loads it. For a member with neither it is its own node's to say.
    fn runs_here(&self, mask: u16) -> bool {
        match (&self.runtime, &self.spec.abi) {
            (Some(rt), _) => crate::runtime_abi::runtime(rt).is_none_or(|r| mask & r.bit != 0),
            (None, Abi::Module(abi)) => crate::runtime_abi::mask_on_abi(mask, abi),
            (None, Abi::Unplaced) => true,
        }
    }

    /// Refuse the variant `m` describes where it does not run and another
    /// variant of the type does. An artefact of it an earlier build left on
    /// the shelf is no answer.
    fn refuse_variant_elsewhere(&self, type_name: &str, m: &Manifest) -> Result<()> {
        let place = self
            .runtime
            .as_deref()
            .or(self.spec.abi.name())
            .unwrap_or_default();
        match m.variant_refusal(type_name, place, &|mask| self.runs_here(mask)) {
            Some(why) => Err(Error::Config(why)),
            None => Ok(()),
        }
    }

    /// The resolver for one graph: the project anchored at the config, the
    /// ABI of its target (none: [`Abi::Unplaced`]), the shelf `--module-root`
    /// / `$FLUXOR_MODULE_ROOT` / `target/fluxor/<abi>/modules`, the YAML's
    /// `module_search_paths` (config-relative), and the project's catalog.
    /// Inside [`with_package_modules`], the package's modules instead of the
    /// lock, the tree and the shelf.
    pub fn for_graph(
        config: &serde_json::Value,
        config_path: &Path,
        target: Option<&crate::target::TargetDescriptor>,
        module_root: Option<&Path>,
    ) -> Result<Self> {
        let project_root = crate::project::root_for_config(config_path);
        let config_dir = config_path.parent().unwrap_or(Path::new("."));
        let config_dir = if config_dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            config_dir
        };
        let search_paths = config
            .get("module_search_paths")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|e| e.as_str())
                    .map(|s| std::path::absolute(config_dir.join(s)).unwrap_or_default())
                    .collect()
            })
            .unwrap_or_default();
        let package = package_scope();
        let (abi, shelf) = match (target, &package) {
            (Some(desc), Some(dir)) => (
                Abi::Module(desc.module_abi().to_string()),
                Some(dir.clone()),
            ),
            (Some(desc), None) => (
                Abi::Module(desc.module_abi().to_string()),
                Some(crate::modules_build::select_module_root(
                    module_root,
                    project_root.join(crate::modules_build::modules_dir_for(desc)),
                )?),
            ),
            (None, _) => (Abi::Unplaced, None),
        };
        let install_root = crate::project::install_root(&project_root).map(|r| r.path);
        Self::new(ResolverSpec {
            project_root,
            abi,
            shelf,
            search_paths,
            install_root,
            store_dir: None,
            package,
        })
        .map(|r| r.under(target.map(|t| t.runtime())))
    }

    /// The resolver a launch of a package resolves its graph with: the
    /// package's modules in `dir`, then the catalog of `project_root`, the
    /// project the launch composes for.
    pub fn for_package(
        project_root: &Path,
        target: &crate::target::TargetDescriptor,
        dir: &Path,
    ) -> Result<Self> {
        Self::new(ResolverSpec {
            project_root: project_root.to_path_buf(),
            abi: Abi::Module(target.module_abi().to_string()),
            shelf: Some(dir.to_path_buf()),
            search_paths: Vec::new(),
            install_root: crate::project::install_root(project_root).map(|r| r.path),
            store_dir: None,
            package: Some(dir.to_path_buf()),
        })
        .map(|r| r.under(Some(target.runtime())))
    }

    /// The resolver for a project's own stacks and packages: no graph
    /// search paths.
    pub fn for_project(project_root: &Path, abi: Abi, shelf: Option<PathBuf>) -> Result<Self> {
        Self::new(ResolverSpec {
            project_root: project_root.to_path_buf(),
            abi,
            shelf,
            search_paths: Vec::new(),
            install_root: crate::project::install_root(project_root).map(|r| r.path),
            store_dir: None,
            package: None,
        })
    }

    /// The same lock, store and roots with no ABI: for members placed on
    /// another node, whose manifests alone are asked.
    pub fn unplaced(&self) -> Self {
        ModuleResolver {
            spec: ResolverSpec {
                abi: Abi::Unplaced,
                shelf: None,
                ..self.spec.clone()
            },
            runtime: None,
            pins: Rc::clone(&self.pins),
            store: Rc::clone(&self.store),
            cache: RefCell::new(HashMap::new()),
        }
    }

    /// The places this resolver reads.
    pub fn spec(&self) -> &ResolverSpec {
        &self.spec
    }

    pub fn abi(&self) -> &Abi {
        &self.spec.abi
    }

    pub fn project_root(&self) -> &Path {
        &self.spec.project_root
    }

    /// `(T, V)` resolved: `Ok(None)` when nothing pins the type family and
    /// no root has `T`. A `V` that does not run where the graph does, though
    /// other variants of `T` do, is refused naming those.
    pub fn resolve(
        &self,
        type_name: &str,
        variant: Option<&str>,
    ) -> Result<Option<Rc<ModuleArtifact>>> {
        let key = (type_name.to_string(), variant.map(str::to_string));
        if let Some(hit) = self.cache.borrow().get(&key) {
            return hit.clone().map_err(Error::Config);
        }
        let answer = self
            .resolve_uncached(type_name, variant)
            .and_then(|a| {
                if let Some(a) = &a {
                    self.refuse_variant_elsewhere(type_name, &a.manifest)?;
                }
                Ok(a.map(Rc::new))
            })
            .map_err(|e| match e {
                Error::Config(m) | Error::Module(m) => m,
                other => other.to_string(),
            });
        self.cache.borrow_mut().insert(key, answer.clone());
        answer.map_err(Error::Config)
    }

    /// [`resolve`](Self::resolve), with absence an error naming everything
    /// searched. `label` names the instance.
    pub fn require(
        &self,
        label: &str,
        type_name: &str,
        variant: Option<&str>,
    ) -> Result<Rc<ModuleArtifact>> {
        let who = if label == type_name {
            format!("module '{label}'")
        } else {
            format!("module '{label}' (type '{type_name}')")
        };
        match self.resolve(type_name, variant) {
            Ok(Some(a)) => Ok(a),
            Ok(None) => Err(Error::Config(format!(
                "{who} resolves nowhere: {}",
                self.absence(type_name, variant)
            ))),
            Err(e) => Err(Error::Config(format!("{who}: {}", message(e)))),
        }
    }

    /// Why `T` resolved nowhere: every place searched, and the near misses.
    fn absence(&self, type_name: &str, variant: Option<&str>) -> String {
        if self.spec.package.is_some() {
            return self.searched().join(", ");
        }
        let mut out = format!(
            "not pinned in fluxor.lock, {} (`fluxor inspect <graph>` shows where a graph's \
             modules resolve from)",
            self.searched().join(", ")
        );
        if let Some(dir) = self.catalog_dir(type_name) {
            out.push_str(&format!(
                "; {} is a module of Fluxor's catalog that is code, so this project \
                 has no build of it — pin it from fluxor (`fluxor update`)",
                dir.display()
            ));
        }
        if let Some(shelf) = &self.spec.shelf {
            let bare = shelf.join(format!("{}.fmod", artifact_name(type_name, variant)));
            if bare.is_file() {
                out.push_str(&format!(
                    "; found only as a bare .fmod at {}, which carries no manifest to check \
                     its wiring against — pin it, or give its source",
                    bare.display()
                ));
            }
        }
        out
    }

    /// The places searched, in order.
    pub fn searched(&self) -> Vec<String> {
        if let Some(dir) = &self.spec.package {
            let mut out = vec![format!(
                "not carried by the package (no <artifact>.{PACKAGED_MANIFEST_EXT} in {})",
                dir.display()
            )];
            match &self.spec.install_root {
                Some(i) => out.push(format!(
                    "not a host-provider module of Fluxor's catalog at {}",
                    i.display()
                )),
                None => out.push("no Fluxor catalog found".to_string()),
            }
            return out;
        }
        let all = module_layers(&self.spec.project_root);
        let layers: Vec<&str> = all
            .iter()
            .map(|l| l.trim_start_matches("modules/"))
            .collect();
        let mut out = vec![format!(
            "not under {}/modules/{{{}}}",
            self.spec.project_root.display(),
            layers.join(",")
        )];
        if !self.spec.search_paths.is_empty() {
            let s: Vec<String> = self
                .spec
                .search_paths
                .iter()
                .map(|p| p.display().to_string())
                .collect();
            out.push(format!("not in module_search_paths [{}]", s.join(", ")));
        }
        match &self.spec.install_root {
            Some(i) => out.push(format!(
                "not a host-provider module of Fluxor's catalog at {}",
                i.display()
            )),
            None => out.push("no Fluxor catalog found".to_string()),
        }
        out
    }

    /// Every module entry resolved strictly: one error listing every
    /// refusal and every absent module. An entry is a type name or a
    /// `{name, type, variant}` map; one image carries one build of a type,
    /// so a type named with two variants is refused.
    pub fn graph_modules(&self, entries: &[serde_json::Value]) -> Result<GraphModules> {
        let mut out = GraphModules {
            project_root: self.spec.project_root.clone(),
            ..GraphModules::default()
        };
        let mut errors = Vec::new();
        let mut variants: HashMap<String, Option<String>> = HashMap::new();
        for entry in entries {
            let Some((name, ty, variant)) = entry_identity(entry) else {
                errors.push(format!("module entry {entry} names no module"));
                continue;
            };
            match variants.get(ty) {
                Some(seen) if seen.as_deref() != variant => {
                    errors.push(format!(
                        "module type '{ty}' is used with conflicting variants ('{}' vs '{}') — \
                         one image carries one build of a module type; align the graph, its \
                         workloads and workload_modules on a single variant",
                        seen.as_deref().unwrap_or("<default>"),
                        variant.unwrap_or("<default>"),
                    ));
                    continue;
                }
                Some(_) => {}
                None => {
                    variants.insert(ty.to_string(), variant.map(str::to_string));
                }
            }
            match self.require(name, ty, variant) {
                Ok(a) => {
                    out.insert(name, a);
                }
                Err(e) => errors.push(message(e)),
            }
        }
        if errors.is_empty() {
            Ok(out)
        } else {
            errors.dedup();
            Err(Error::Config(errors.join("\n")))
        }
    }

    /// Every pin of `artifact` across ABIs, as the lock records them.
    pub fn pins_of(&self, artifact: &str) -> Vec<Pin> {
        self.pins
            .iter()
            .filter(|p| p.name == artifact)
            .cloned()
            .collect()
    }

    fn store(&self) -> Result<&crate::oci_store::OciStore> {
        self.store
            .get_or_init(|| {
                let root = match &self.spec.store_dir {
                    Some(d) => d.clone(),
                    None => crate::oci_store::store_root().map_err(|e| e.to_string())?,
                };
                crate::oci_store::OciStore::open(root).map_err(|e| e.to_string())
            })
            .as_ref()
            .map_err(|e| Error::Config(format!("cannot open the OCI store: {e}")))
    }

    /// The directories of the project's tree holding `T`.
    fn tree_dirs(&self, type_name: &str) -> Vec<PathBuf> {
        let mut found: Vec<PathBuf> = Vec::new();
        let layers = module_layers(&self.spec.project_root)
            .into_iter()
            .map(|l| self.spec.project_root.join(l));
        for root in layers.chain(self.spec.search_paths.iter().cloned()) {
            let dir = root.join(type_name);
            if dir.join("manifest.toml").is_file() {
                let canon = dir.canonicalize().unwrap_or(dir);
                if !found.contains(&canon) {
                    found.push(canon);
                }
            }
        }
        found
    }

    /// `T` in Fluxor's catalog, host provider or code.
    fn catalog_dir(&self, type_name: &str) -> Option<PathBuf> {
        let install = self.spec.install_root.as_ref()?;
        module_layers(install)
            .into_iter()
            .map(|l| install.join(l).join(type_name))
            .find(|d| d.join("manifest.toml").is_file())
    }

    fn resolve_uncached(
        &self,
        type_name: &str,
        variant: Option<&str>,
    ) -> Result<Option<ModuleArtifact>> {
        if let Some(dir) = &self.spec.package {
            if let Some(a) = self.materialise_packaged(type_name, variant, dir)? {
                return Ok(Some(a));
            }
            if let Some(dir) = self.catalog_dir(type_name) {
                let a = self.materialise_dir(type_name, variant, &dir, true)?;
                if a.is_host_provider() {
                    return Ok(Some(a));
                }
            }
            return Ok(None);
        }
        let family: Vec<&Pin> = self
            .pins
            .iter()
            .filter(|p| in_family(&p.name, type_name))
            .collect();
        let tree = self.tree_dirs(type_name);
        if !family.is_empty() {
            if let Some(dir) = tree.first() {
                return Err(Error::Config(format!(
                    "module type '{type_name}' is ambiguous: the project defines it at {} and \
                     its fluxor.lock pins it from project '{}' ({}); rename the project's own \
                     module",
                    dir.display(),
                    family[0].project,
                    family[0].reference
                )));
            }
            return self.resolve_pinned(type_name, variant, &family).map(Some);
        }
        match tree.as_slice() {
            [] => {}
            [dir] => {
                return self
                    .materialise_dir(type_name, variant, dir, false)
                    .map(Some)
            }
            [a, b, ..] => {
                return Err(Error::Config(format!(
                    "module type '{type_name}' is ambiguous: the project has it at {} and at \
                     {}; only one of them can be the module `fluxor modules build` shelves",
                    a.display(),
                    b.display()
                )))
            }
        }
        if let Some(dir) = self.catalog_dir(type_name) {
            let a = self.materialise_dir(type_name, variant, &dir, true)?;
            if a.is_host_provider() {
                return Ok(Some(a));
            }
        }
        Ok(None)
    }

    fn resolve_pinned(
        &self,
        type_name: &str,
        variant: Option<&str>,
        family: &[&Pin],
    ) -> Result<ModuleArtifact> {
        let key = artifact_name(type_name, variant);
        let usable: Vec<&Pin> = match &self.spec.abi {
            Abi::Module(a) => family
                .iter()
                .copied()
                .filter(|p| p.target.as_deref() == Some(a))
                .collect(),
            Abi::Unplaced => family.to_vec(),
        };
        if usable.is_empty() {
            let mut abis: Vec<&str> = family.iter().filter_map(|p| p.target.as_deref()).collect();
            abis.sort_unstable();
            abis.dedup();
            return Err(Error::Config(format!(
                "module '{type_name}' is pinned in fluxor.lock for {}, not {}; pin it for this \
                 target",
                abis.join(", "),
                self.spec.abi.name().unwrap_or("this target")
            )));
        }
        let named =
            |n: &str| -> Vec<&Pin> { usable.iter().copied().filter(|p| p.name == n).collect() };
        let (pins, via_bare) = match named(&key) {
            k if !k.is_empty() => (k, false),
            _ if variant.is_some() => (named(type_name), true),
            _ => (Vec::new(), false),
        };
        if pins.is_empty() {
            let mut names: Vec<&str> = usable.iter().map(|p| p.name.as_str()).collect();
            names.sort_unstable();
            names.dedup();
            return Err(Error::Config(format!(
                "module '{type_name}' is pinned as {}, not as {key}",
                names.join(", ")
            )));
        }
        let artifact = self.materialise_pin(type_name, variant, pins[0])?;
        if self.spec.abi == Abi::Unplaced {
            let text = self.pin_manifest_text(pins[0])?;
            for p in &pins[1..] {
                if self.pin_manifest_text(p)? != text {
                    return Err(Error::Config(format!(
                        "module '{key}' is pinned for several targets with differing manifests; \
                         name the target to resolve it"
                    )));
                }
            }
        }
        if via_bare && default_variant(&artifact.manifest) != variant {
            // Its project has no artefact of it to pin for this target.
            self.refuse_variant_elsewhere(type_name, &artifact.manifest)?;
            return Err(Error::Config(format!(
                "module '{type_name}' is pinned as {type_name}, not as {key}"
            )));
        }
        Ok(artifact)
    }

    /// The `manifest.toml` text a pin's artefact carries.
    fn pin_manifest_text(&self, pin: &Pin) -> Result<String> {
        let at = |why: String| {
            Error::Config(format!(
                "module '{}' is pinned in fluxor.lock but pin {} ({}) cannot be served: {why}",
                pin.name, pin.reference, pin.digest
            ))
        };
        let image = self.pin_image(pin).map_err(&at)?;
        let bytes = self
            .store()
            .map_err(|e| at(message(e)))?
            .module_manifest_toml_blob(&image)
            .map_err(|e| at(e.to_string()))?
            .ok_or_else(|| at("its artefact carries no manifest.toml layer".to_string()))?;
        String::from_utf8(bytes)
            .map_err(|e| at(format!("its manifest.toml layer is not UTF-8: {e}")))
    }

    fn pin_image(&self, pin: &Pin) -> std::result::Result<crate::oci_store::ImageManifest, String> {
        let store = self.store().map_err(message)?;
        let bytes = store.read_blob(&pin.digest).map_err(|e| e.to_string())?;
        serde_json::from_slice(&bytes).map_err(|e| format!("corrupt manifest: {e}"))
    }

    /// One pin's artefact: its manifest layer and its `.fmod` layer, from one
    /// image manifest.
    fn materialise_pin(
        &self,
        type_name: &str,
        variant: Option<&str>,
        pin: &Pin,
    ) -> Result<ModuleArtifact> {
        let label = format!("pin {} ({})", pin.reference, pin.digest);
        let text = self.pin_manifest_text(pin)?;
        let manifest = accept(&text, self.spec.abi.name(), variant).map_err(|why| {
            Error::Config(format!(
                "module '{type_name}' is pinned in fluxor.lock but its pinned manifest ({label}) \
                 is rejected: {why}"
            ))
        })?;
        let fmod = match &self.spec.abi {
            Abi::Unplaced => None,
            Abi::Module(_) => {
                let image = self.pin_image(pin).map_err(Error::Config)?;
                let (_, path) = self
                    .store()?
                    .module_fmod_blob(&image)
                    .map_err(|e| Error::Config(format!("{label}: {e}")))?;
                Some(path)
            }
        };
        Ok(ModuleArtifact {
            type_name: type_name.to_string(),
            variant: variant.map(str::to_string),
            artifact: pin.name.clone(),
            origin: Origin::Pinned {
                reference: pin.reference.clone(),
                digest: pin.digest.clone(),
                project: pin.project.clone(),
            },
            manifest,
            fmod,
            info: OnceCell::new(),
        })
    }

    /// A module a package carries: `<K>.toml` and `<K>.fmod` in `dir`, or,
    /// when `V` is that type's default variant, the plain `<T>` pair.
    fn materialise_packaged(
        &self,
        type_name: &str,
        variant: Option<&str>,
        dir: &Path,
    ) -> Result<Option<ModuleArtifact>> {
        let key = artifact_name(type_name, variant);
        let mut names = vec![key.clone()];
        if variant.is_some() {
            names.push(type_name.to_string());
        }
        for name in names {
            let path = dir.join(format!("{name}.{PACKAGED_MANIFEST_EXT}"));
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            let manifest = accept(&text, self.spec.abi.name(), variant).map_err(|why| {
                Error::Config(format!(
                    "module '{type_name}' is carried by the package at {} but its manifest is \
                     rejected: {why}",
                    path.display()
                ))
            })?;
            if name != key && default_variant(&manifest) != variant {
                continue;
            }
            let fmod = match &self.spec.abi {
                Abi::Module(_) => Some(dir.join(format!("{name}.fmod"))).filter(|p| p.is_file()),
                Abi::Unplaced => None,
            };
            return Ok(Some(ModuleArtifact {
                type_name: type_name.to_string(),
                variant: variant.map(str::to_string),
                artifact: name,
                origin: Origin::Packaged {
                    dir: dir.to_path_buf(),
                },
                manifest,
                fmod,
                info: OnceCell::new(),
            }));
        }
        Ok(None)
    }

    /// The `manifest.toml` text `a` was resolved from: a package carries it
    /// beside the module's `.fmod`.
    pub fn manifest_text(&self, a: &ModuleArtifact) -> Result<String> {
        let read = |path: PathBuf| {
            std::fs::read_to_string(&path)
                .map_err(|e| Error::Config(format!("{}: {e}", path.display())))
        };
        match &a.origin {
            Origin::Tree { dir } | Origin::Catalog { dir } => read(dir.join("manifest.toml")),
            Origin::Packaged { dir } => {
                read(dir.join(format!("{}.{PACKAGED_MANIFEST_EXT}", a.artifact)))
            }
            Origin::Pinned { digest, .. } => {
                let pin = self
                    .pins
                    .iter()
                    .find(|p| &p.digest == digest)
                    .ok_or_else(|| {
                        Error::Config(format!("{}: no pin {digest} in fluxor.lock", a.label()))
                    })?;
                self.pin_manifest_text(pin)
            }
        }
    }

    /// A module directory's artefact: its `manifest.toml`, and the shelf's
    /// `.fmod` of the same artefact name.
    fn materialise_dir(
        &self,
        type_name: &str,
        variant: Option<&str>,
        dir: &Path,
        catalog: bool,
    ) -> Result<ModuleArtifact> {
        let path = dir.join("manifest.toml");
        let manifest = std::fs::read_to_string(&path)
            .map_err(|e| format!("cannot read it: {e}"))
            .and_then(|text| {
                let m = accept(&text, self.spec.abi.name(), None)?;
                if m.host_provider.is_some() {
                    if let Some(v) = variant {
                        return Err(format!(
                            "variant '{v}' requested, but a host provider realises the type — \
                             a host-provider module has no variants; drop `variant:`"
                        ));
                    }
                    return Ok(m);
                }
                accept(&text, self.spec.abi.name(), variant)
            })
            .map_err(|why| {
                Error::Config(format!(
                    "module '{type_name}' was found at {} but its manifest is rejected: {why}",
                    path.display()
                ))
            })?;
        let artifact = if variant.is_none() || default_variant(&manifest) == variant {
            type_name.to_string()
        } else {
            artifact_name(type_name, variant)
        };
        let fmod = match (
            &self.spec.shelf,
            manifest.host_provider.is_some() || catalog,
        ) {
            (Some(shelf), false) => {
                Some(shelf.join(format!("{artifact}.fmod"))).filter(|p| p.is_file())
            }
            _ => None,
        };
        let dir = dir.to_path_buf();
        Ok(ModuleArtifact {
            type_name: type_name.to_string(),
            variant: variant.map(str::to_string),
            artifact,
            origin: if catalog {
                Origin::Catalog { dir }
            } else {
                Origin::Tree { dir }
            },
            manifest,
            fmod,
            info: OnceCell::new(),
        })
    }
}

/// The modules of one graph, by instance name.
#[derive(Default)]
pub struct GraphModules {
    by_name: HashMap<String, Rc<ModuleArtifact>>,
    /// Distinct artefacts in first-use order, one per type.
    order: Vec<Rc<ModuleArtifact>>,
    project_root: PathBuf,
}

impl GraphModules {
    fn insert(&mut self, name: &str, a: Rc<ModuleArtifact>) {
        if !self.order.iter().any(|o| o.type_name == a.type_name) {
            self.order.push(Rc::clone(&a));
        }
        self.by_name.insert(name.to_string(), a);
    }

    /// The project the modules were resolved for.
    pub fn project_root(&self) -> &Path {
        &self.project_root
    }

    pub fn get(&self, name: &str) -> Option<&Rc<ModuleArtifact>> {
        self.by_name.get(name)
    }

    /// Instance name → manifest, the map the graph validators read.
    pub fn manifests(&self) -> HashMap<String, Manifest> {
        self.by_name
            .iter()
            .map(|(n, a)| (n.clone(), a.manifest.clone()))
            .collect()
    }

    /// Add the modules of `types` (`tee`, `merge`: the fans a composed graph
    /// runs) not already present.
    pub fn add_types(&mut self, r: &ModuleResolver, types: &[&str]) -> Result<()> {
        for ty in types {
            if self.order.iter().any(|a| a.type_name == *ty) {
                continue;
            }
            let a = r.require(ty, ty, None)?;
            self.insert(ty, a);
        }
        Ok(())
    }

    /// The image's module table: each PIC type's packed module once, built
    /// against the current ABI surface.
    pub fn table(&self) -> Result<Vec<ModuleInfo>> {
        let mut out = Vec::new();
        for a in &self.order {
            let Some(info) = a.module_info()? else {
                continue;
            };
            verify_abi_surface(info, a)?;
            out.push(info.clone());
        }
        Ok(out)
    }

    /// Every distinct artefact, one per type, in first-use order.
    pub fn artifacts(&self) -> &[Rc<ModuleArtifact>] {
        &self.order
    }
}

/// Require a packed module's ABI-surface attestation to equal the current
/// surface: a module built against another surface would be refused by the
/// device at load.
fn verify_abi_surface(info: &ModuleInfo, a: &ModuleArtifact) -> Result<()> {
    let current = crate::hash::abi_surface_digest();
    match info.manifest.abi_surface {
        Some(packed) if packed == current => Ok(()),
        Some(packed) => Err(Error::Module(format!(
            "{} ({}): built against a different ABI surface (module attests {}, current is \
             {}) — rebuild it with `fluxor modules build`. See docs/architecture/abi_surface.md",
            a.label(),
            a.from(),
            crate::hash::hex(&packed[..6]),
            crate::hash::hex(&current[..6]),
        ))),
        None => Err(Error::Module(format!(
            "{} ({}): carries no ABI-surface attestation — rebuild it with `fluxor modules \
             build`. See docs/architecture/abi_surface.md",
            a.label(),
            a.from(),
        ))),
    }
}

/// `(name, type, variant)` of a module entry: a type name, or a map with a
/// `name`, an optional `type` (defaulting to the name) and `variant`.
pub fn entry_identity(entry: &serde_json::Value) -> Option<(&str, &str, Option<&str>)> {
    if let Some(s) = entry.as_str() {
        return Some((s, s, None));
    }
    let name = entry
        .get("name")
        .and_then(|v| v.as_str())
        .or_else(|| entry.get("type").and_then(|v| v.as_str()))?;
    let ty = entry.get("type").and_then(|v| v.as_str()).unwrap_or(name);
    Some((name, ty, entry.get("variant").and_then(|v| v.as_str())))
}

/// Every module entry a node image carries: the graph's `modules:`, each
/// resident workload's modules, and the `workload_modules:` types a workload
/// may be staged with at run time.
pub fn image_entries(config: &serde_json::Value) -> Result<Vec<serde_json::Value>> {
    let mut out: Vec<serde_json::Value> = config
        .get("modules")
        .and_then(|m| m.as_array())
        .cloned()
        .unwrap_or_default();
    if let Some(workloads) = config.get("workloads").and_then(|w| w.as_array()) {
        for (pi, w) in workloads.iter().enumerate() {
            for (li, m) in w
                .get("modules")
                .and_then(|m| m.as_array())
                .into_iter()
                .flatten()
                .enumerate()
            {
                let mut m = m.clone();
                if let Some(obj) = m.as_object_mut() {
                    let ty = obj
                        .get("type")
                        .or_else(|| obj.get("name"))
                        .cloned()
                        .unwrap_or_default();
                    obj.insert("type".into(), ty);
                    obj.insert(
                        "name".into(),
                        serde_json::Value::String(format!("__workload{pi}__m{li}")),
                    );
                }
                out.push(m);
            }
        }
    }
    if let Some(list) = config.get("workload_modules").and_then(|l| l.as_array()) {
        for (i, m) in list.iter().enumerate() {
            let (ty, variant) = if let Some(t) = m.as_str() {
                (t, None)
            } else if let Some(t) = m.get("type").and_then(|t| t.as_str()) {
                (t, m.get("variant").cloned())
            } else {
                return Err(Error::Config(format!(
                    "workload_modules entry {m} names no module type: give a type name or \
                     {{type, variant}}"
                )));
            };
            let mut e = serde_json::json!({ "name": format!("__staged{i}"), "type": ty });
            if let Some(v) = variant {
                e["variant"] = v;
            }
            out.push(e);
        }
    }
    Ok(out)
}

// ============================================================================
// Variants chosen from what outputs require
// ============================================================================
//
// A blob param's value may say what its bytes need of the module that runs
// them: `{hex: "…", requires: ["<engine>.<feature>", …]}`. For each module
// type such a value is placed on, the composer picks the one build of the
// type the image carries: the variant whose capabilities cover what the
// outputs require and what wired peers claim of it (a port's
// `requires_capability`), that omits no port the graph wires, and that no
// other such variant is smaller than. The choice is written as `variant:`,
// so every later pass sees it as if the graph had named it. A type no
// output places requirements on keeps the variant the graph names, or its
// default. Capability names are opaque: only the engine's own manifest and
// the outputs built for it say them.

/// The key under which a blob value lists the capabilities its bytes need.
pub const REQUIRES_KEY: &str = "requires";

/// The module-entry key under which a build records, by param, what the
/// bytes of the assets it placed on the param require.
pub const ASSET_REQUIRES_KEY: &str = "asset_requires";

/// One capability a module must provide, and what asks it: an output
/// (`<instance>.<param>`) or a peer's port (`<peer>.<port>`).
#[derive(Clone, Debug)]
struct Need {
    capability: String,
    by: String,
}

/// The variant chosen for one module instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChosenVariant {
    /// The workload whose `modules:` hold the instance; `None` for the
    /// graph's own.
    pub workload: Option<usize>,
    /// The instance's name in that scope.
    pub instance: String,
    /// The variant to name; `None` for the type's default build.
    pub variant: Option<String>,
}

/// The blob values of a module entry that carry `requires`, and the assets
/// the build placed on it that require anything, each as
/// `(param, capabilities)`, in the entry's order. A param is read under
/// its own name or inside a `params:` wrapper; a blob value is a `{hex}` or
/// `{bytes}` mapping, or a list of them. `requires` is a list of non-empty
/// strings; anything else is refused.
fn output_requires(entry: &serde_json::Value) -> std::result::Result<Vec<Need>, String> {
    use serde_json::Value;
    let Some(obj) = entry.as_object() else {
        return Ok(Vec::new());
    };
    let wrapped = obj.get("params").and_then(Value::as_object);
    let pairs = obj
        .iter()
        .filter(|(k, _)| k.as_str() != "params")
        .chain(wrapped.into_iter().flatten());
    let mut out = Vec::new();
    // What the assets the build placed on a param require, as the build
    // recorded it.
    let placed = obj.get(ASSET_REQUIRES_KEY).and_then(Value::as_object);
    for (param, caps) in placed.into_iter().flatten() {
        out.extend(
            caps.as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(|c| Need {
                    capability: c.to_string(),
                    by: param.clone(),
                }),
        );
    }
    for (param, value) in pairs {
        let blobs: Vec<&Value> = match value {
            Value::Array(items) => items.iter().collect(),
            v => vec![v],
        };
        for blob in blobs {
            let Some(b) = blob.as_object() else {
                continue;
            };
            if !(b.contains_key("hex") || b.contains_key("bytes")) {
                continue;
            }
            let Some(req) = b.get(REQUIRES_KEY) else {
                continue;
            };
            let names = req
                .as_array()
                .filter(|a| a.iter().all(|n| n.as_str().is_some_and(|n| !n.is_empty())));
            let Some(names) = names else {
                return Err(format!(
                    "param '{param}': `{REQUIRES_KEY}` lists the capabilities the bytes need, \
                     each a non-empty string, got {req}"
                ));
            };
            out.extend(names.iter().filter_map(Value::as_str).map(|c| Need {
                capability: c.to_string(),
                by: param.clone(),
            }));
        }
    }
    Ok(out)
}

/// One build of a module type, as the choice compares them.
struct Candidate {
    /// The variant's name; `None` for a type that declares no variants.
    name: Option<String>,
    default: bool,
    /// The runtimes it is built for.
    hardware_targets: u16,
    capabilities: std::collections::BTreeSet<String>,
    ports: std::collections::BTreeSet<String>,
}

impl Candidate {
    fn label(&self) -> String {
        self.name
            .as_deref()
            .map_or_else(|| "its one build".to_string(), |n| format!("variant '{n}'"))
    }

    /// The need this build does not provide, if any: a declared capability
    /// provides itself and every parent of it.
    fn lacks<'a>(&self, needs: &'a [Need]) -> Option<&'a Need> {
        needs.iter().find(|n| {
            !self.capabilities.iter().any(|d| {
                fluxor_contracts::vocabulary::capability_and_parents(d).any(|p| p == n.capability)
            })
        })
    }

    /// A wired port this build omits, if any.
    fn omits<'a>(&self, wired: &'a std::collections::BTreeSet<String>) -> Option<&'a String> {
        wired.iter().find(|p| !self.ports.contains(*p))
    }

    /// Every capability and port of `self` is `other`'s, and `other` has
    /// more.
    fn smaller_than(&self, other: &Candidate) -> bool {
        self.capabilities.is_subset(&other.capabilities)
            && self.ports.is_subset(&other.ports)
            && (self.capabilities != other.capabilities || self.ports != other.ports)
    }
}

/// The builds of a module type its manifest describes: each variant's
/// capabilities and ports are the module's less what that variant omits.
/// `m` is one build's manifest, its own omissions already removed, so the
/// module's are that build's plus what it omits.
fn candidates(m: &Manifest) -> Vec<Candidate> {
    use std::collections::BTreeSet;
    let built = m.selected_variant.as_deref();
    let own = m
        .variants
        .iter()
        .find(|v| built.map_or(v.default, |b| v.name == b));
    let capabilities: BTreeSet<String> = m
        .capabilities
        .iter()
        .chain(own.into_iter().flat_map(|d| d.omit_capabilities.iter()))
        .cloned()
        .collect();
    let ports: BTreeSet<String> = m
        .ports
        .iter()
        .filter_map(|p| p.name.clone())
        .chain(own.into_iter().flat_map(|d| d.omit_ports.iter().cloned()))
        .collect();
    if m.variants.is_empty() {
        return vec![Candidate {
            name: None,
            default: true,
            hardware_targets: m.hardware_targets,
            capabilities,
            ports,
        }];
    }
    m.variants
        .iter()
        .map(|v| Candidate {
            name: Some(v.name.clone()),
            default: v.default,
            hardware_targets: v.hardware_targets,
            capabilities: capabilities
                .iter()
                .filter(|c| !v.omit_capabilities.contains(*c))
                .cloned()
                .collect(),
            ports: ports
                .iter()
                .filter(|p| !v.omit_ports.contains(*p))
                .cloned()
                .collect(),
        })
        .collect()
}

/// The build of module type `ty` that runs where the graph does (`runs`, by
/// its runtimes), covers `needs` and omits none of `wired`, and that no other
/// such build is smaller than: `None` for the default build. With `named`,
/// that variant is checked instead of chosen.
fn choose(
    ty: &str,
    m: &Manifest,
    needs: &[Need],
    wired: &std::collections::BTreeSet<String>,
    named: Option<&str>,
    runs: &dyn Fn(u16) -> bool,
) -> std::result::Result<Option<String>, String> {
    let (here, elsewhere): (Vec<Candidate>, Vec<Candidate>) = candidates(m)
        .into_iter()
        .partition(|c| runs(c.hardware_targets));
    // A type with no build here at all is the placement check's to refuse.
    let (all, elsewhere) = if here.is_empty() {
        (elsewhere, Vec::new())
    } else {
        (here, elsewhere)
    };
    let fits = |c: &Candidate| -> std::result::Result<(), String> {
        if let Some(n) = c.lacks(needs) {
            return Err(format!(
                "{} of module type '{ty}' does not provide `{}`, which {} requires",
                c.label(),
                n.capability,
                n.by
            ));
        }
        if let Some(p) = c.omits(wired) {
            return Err(format!(
                "{} of module type '{ty}' omits port '{p}', which the graph wires",
                c.label()
            ));
        }
        Ok(())
    };
    if let Some(v) = named {
        // An undeclared name is the resolver's to refuse.
        if let Some(c) = all.iter().find(|c| c.name.as_deref() == Some(v)) {
            fits(c)?;
        }
        return Ok(Some(v.to_string()));
    }
    let covering: Vec<&Candidate> = all.iter().filter(|c| fits(c).is_ok()).collect();
    if covering.is_empty() {
        let unprovided = needs.iter().find(|n| {
            all.iter()
                .all(|c| c.lacks(std::slice::from_ref(*n)).is_some())
        });
        let why = match unprovided {
            Some(n) => format!(
                "`{}`, which {} requires, is provided by no build of module type '{ty}'",
                n.capability, n.by
            ),
            None => format!(
                "no one build of module type '{ty}' covers what its outputs and peers require \
                 with the ports the graph wires: {}",
                all.iter()
                    .filter_map(|c| fits(c).err())
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
        };
        let other: String = elsewhere
            .iter()
            .filter(|c| fits(c).is_ok())
            .map(|c| {
                let on: Vec<&str> = crate::runtime_abi::runtimes_in(c.hardware_targets)
                    .map(|r| r.id)
                    .collect();
                format!(
                    "; {} covers it and runs on {} alone",
                    c.label(),
                    on.join(", ")
                )
            })
            .collect();
        return Err(why + &other);
    }
    let minimal: Vec<&&Candidate> = covering
        .iter()
        .filter(|c| !covering.iter().any(|o| o.smaller_than(c)))
        .collect();
    match minimal.as_slice() {
        [one] if one.default => Ok(None),
        [one] => Ok(one.name.clone()),
        several => Err(format!(
            "{} of module type '{ty}' each cover what its outputs and peers require, and none \
             is smaller than the others; name one with `variant:`",
            several
                .iter()
                .map(|c| c.label())
                .collect::<Vec<_>>()
                .join(" and ")
        )),
    }
}

/// The variant each module instance takes because of what its type's
/// outputs require, for every type some blob value places requirements on:
/// one entry per instance of such a type that names no variant itself. An
/// instance that names one is checked against the requirements instead.
/// The resolve pass writes these as `variant:` into the graph it emits;
/// [`write_chosen_variants`] writes them into a graph being built.
pub fn chosen_variants(
    config: &serde_json::Value,
    r: &ModuleResolver,
) -> Result<Vec<ChosenVariant>> {
    chosen_variants_by(config, &|ty, variant| r.resolve(ty, variant), &|mask| {
        r.runs_here(mask)
    })
}

/// Write [`chosen_variants`] into `config`: each instance a requirement
/// chose a non-default variant for names it, as if the graph had.
pub fn write_chosen_variants(config: &mut serde_json::Value, r: &ModuleResolver) -> Result<()> {
    let chosen = chosen_variants(config, r)?;
    apply_chosen(config, &chosen);
    Ok(())
}

/// Name in `config` the variant `chosen` gives each instance, where it is
/// not the default build.
pub fn apply_chosen(config: &mut serde_json::Value, chosen: &[ChosenVariant]) {
    use serde_json::Value;
    for c in chosen {
        let Some(v) = &c.variant else {
            continue;
        };
        let scope = match c.workload {
            None => Some(&mut *config),
            Some(i) => config.get_mut("workloads").and_then(|w| w.get_mut(i)),
        };
        let Some(Value::Array(modules)) = scope.and_then(|s| s.get_mut("modules")) else {
            continue;
        };
        for entry in modules.iter_mut() {
            if entry_identity(entry).map(|(n, _, _)| n) != Some(c.instance.as_str()) {
                continue;
            }
            if let Value::String(name) = entry {
                *entry = serde_json::json!({ "name": name.clone() });
            }
            if let Some(obj) = entry.as_object_mut() {
                obj.insert("variant".into(), Value::String(v.clone()));
            }
        }
    }
}

/// A way of resolving a module type's build, by type and variant.
type ResolveBuild<'a> = dyn Fn(&str, Option<&str>) -> Result<Option<Rc<ModuleArtifact>>> + 'a;

/// [`chosen_variants`] over any way of resolving a type's build, and of
/// telling from its runtimes whether one runs where the graph does.
fn chosen_variants_by(
    config: &serde_json::Value,
    resolve: &ResolveBuild<'_>,
    runs: &dyn Fn(u16) -> bool,
) -> Result<Vec<ChosenVariant>> {
    use serde_json::Value;
    use std::collections::{BTreeMap, BTreeSet};

    struct Use<'a> {
        workload: Option<usize>,
        name: &'a str,
        variant: Option<&'a str>,
    }
    #[derive(Default)]
    struct TypeUse<'a> {
        uses: Vec<Use<'a>>,
        outputs: Vec<Need>,
    }

    let mut scopes: Vec<(Option<usize>, &Value)> = vec![(None, config)];
    if let Some(w) = config.get("workloads").and_then(Value::as_array) {
        scopes.extend(w.iter().enumerate().map(|(i, w)| (Some(i), w)));
    }
    let mut types: BTreeMap<&str, TypeUse<'_>> = BTreeMap::new();
    for &(workload, scope) in &scopes {
        let at = |name: &str| match workload {
            None => format!("module '{name}'"),
            Some(i) => format!("workload {i}: module '{name}'"),
        };
        for entry in scope
            .get("modules")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some((name, ty, variant)) = entry_identity(entry) else {
                continue;
            };
            let needs =
                output_requires(entry).map_err(|e| Error::Config(format!("{}: {e}", at(name))))?;
            let t = types.entry(ty).or_default();
            t.uses.push(Use {
                workload,
                name,
                variant,
            });
            t.outputs.extend(needs.into_iter().map(|n| Need {
                by: format!("output {name}.{}", n.by),
                ..n
            }));
        }
    }

    let mut chosen = Vec::new();
    for (ty, t) in types.iter().filter(|(_, t)| !t.outputs.is_empty()) {
        let named = t.uses.iter().find_map(|u| u.variant);
        let Some(artifact) = resolve(ty, named)? else {
            continue;
        };
        let mut needs = t.outputs.clone();
        let mut wired: BTreeSet<String> = BTreeSet::new();
        for u in &t.uses {
            let Some(&(_, scope)) = scopes.iter().find(|(w, _)| *w == u.workload) else {
                continue;
            };
            let modules = scope.get("modules").and_then(Value::as_array);
            for edge in scope
                .get("wiring")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let end = |k: &str| {
                    edge.get(k)
                        .and_then(Value::as_str)
                        .and_then(|s| s.split_once('.'))
                };
                let (Some(from), Some(to)) = (end("from"), end("to")) else {
                    continue;
                };
                for (own, peer) in [(from, to), (to, from)] {
                    if own.0 != u.name {
                        continue;
                    }
                    wired.insert(own.1.to_string());
                    // What the peer's port claims of this module. A peer
                    // that does not resolve is the resolver's to report.
                    let peer_entry = modules
                        .into_iter()
                        .flatten()
                        .find(|e| entry_identity(e).map(|(n, _, _)| n) == Some(peer.0));
                    let Some((_, peer_type, pvar)) = peer_entry.and_then(entry_identity) else {
                        continue;
                    };
                    let Ok(Some(pa)) = resolve(peer_type, pvar) else {
                        continue;
                    };
                    let claim = pa
                        .manifest
                        .ports
                        .iter()
                        .find(|p| p.name.as_deref() == Some(peer.1))
                        .and_then(|p| p.requires_capability.clone())
                        .filter(|c| {
                            !fluxor_contracts::vocabulary::PROVIDER_SURFACES.contains(&c.as_str())
                        });
                    if let Some(capability) = claim {
                        needs.push(Need {
                            capability,
                            by: format!("{}.{}", peer.0, peer.1),
                        });
                    }
                }
            }
        }
        let variant =
            choose(ty, &artifact.manifest, &needs, &wired, named, runs).map_err(Error::Config)?;
        if named.is_some() {
            continue;
        }
        chosen.extend(t.uses.iter().map(|u| ChosenVariant {
            workload: u.workload,
            instance: u.name.to_string(),
            variant: variant.clone(),
        }));
    }
    Ok(chosen)
}

/// The variant a manifest's plain `<type>.fmod` carries.
fn default_variant(m: &Manifest) -> Option<&str> {
    m.variants
        .iter()
        .find(|v| v.default)
        .map(|v| v.name.as_str())
}

/// A manifest's text parsed for `abi` with `variant` applied: with none
/// named, the default variant's, which is the build the plain `<type>.fmod`
/// carries (its facts and heap terms are that artefact's).
fn accept(
    text: &str,
    abi: Option<&str>,
    variant: Option<&str>,
) -> std::result::Result<Manifest, String> {
    let mut m = Manifest::from_toml_str_for_target(text, abi).map_err(message)?;
    let chosen = variant.or_else(|| default_variant(&m)).map(str::to_string);
    if let Some(v) = chosen {
        m.apply_variant(&v).map_err(message)?;
    }
    Ok(m)
}

/// An error's message without its kind's prefix.
fn message(e: Error) -> String {
    match e {
        Error::Config(m) | Error::Module(m) => m,
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::accept;

    /// A graph naming no variant gets the plain `<type>.fmod`, which is the
    /// default variant's build: its heap terms count, as the named
    /// variant's would.
    #[test]
    fn no_variant_named_is_the_default_variant_s_build() {
        let text = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../modules/foundation/draw_raster/manifest.toml"),
        )
        .expect("draw_raster's manifest");
        let tags = |variant| {
            let m = accept(&text, Some("wasm32"), variant).expect("accepted");
            m.heap_per_param
                .expect("a heap rule")
                .params
                .iter()
                .map(|t| t.tag)
                .filter(|t| (34..=36).contains(t))
                .collect::<Vec<_>>()
        };
        assert_eq!(tags(None), [34, 35, 36]);
        assert_eq!(tags(Some("full")), [34, 35, 36]);
        assert!(tags(Some("panel")).is_empty());
    }
}

#[cfg(test)]
mod variant_choice_tests {
    use super::*;
    use serde_json::json;

    /// An engine with two capabilities and a debug port: `full` has them
    /// all, `lean` none, `regex` and `big` one capability each.
    const ENGINE: &str = "version = \"0.1.0\"\n\
        capabilities = [\"eng.regex\", \"eng.big_int\"]\n\n\
        [[ports]]\nname = \"result\"\ndirection = \"output\"\ncontent_type = \"OctetStream\"\n\n\
        [[ports]]\nname = \"debug\"\ndirection = \"output\"\ncontent_type = \"OctetStream\"\n\n\
        [[variant]]\nname = \"full\"\nfeatures = []\ndefault = true\n\n\
        [[variant]]\nname = \"lean\"\nfeatures = [\"lean\"]\n\
        omit_capabilities = [\"eng.regex\", \"eng.big_int\"]\nomit_ports = [\"debug\"]\n\n\
        [[variant]]\nname = \"regex\"\nfeatures = [\"regex\"]\n\
        omit_capabilities = [\"eng.big_int\"]\nomit_ports = [\"debug\"]\n\n\
        [[variant]]\nname = \"big\"\nfeatures = [\"big\"]\n\
        omit_capabilities = [\"eng.regex\"]\nomit_ports = [\"debug\"]\n";

    /// A consumer whose input claims `eng.big_int` of what feeds it.
    const CONSUMER: &str = "version = \"0.1.0\"\n\n\
        [[ports]]\nname = \"feed\"\ndirection = \"input\"\ncontent_type = \"OctetStream\"\n\
        requires_capability = \"eng.big_int\"\n";

    fn artifact(ty: &str, text: &str) -> Rc<ModuleArtifact> {
        Rc::new(ModuleArtifact {
            type_name: ty.into(),
            variant: None,
            artifact: ty.into(),
            origin: Origin::Tree {
                dir: PathBuf::new(),
            },
            manifest: accept(text, None, None).expect("manifest"),
            fmod: None,
            info: OnceCell::new(),
        })
    }

    fn chosen_for(config: &serde_json::Value, engine: &str) -> Result<Vec<ChosenVariant>> {
        let eng = artifact("eng", engine);
        let cli = artifact("cli", CONSUMER);
        let resolve = |ty: &str, _: Option<&str>| -> Result<Option<Rc<ModuleArtifact>>> {
            Ok(match ty {
                "eng" => Some(eng.clone()),
                "cli" => Some(cli.clone()),
                _ => None,
            })
        };
        chosen_variants_by(config, &resolve, &|_| true)
    }

    /// An engine for two chips and every process host, whose `wide` build
    /// has all it can do and is for the process hosts, and whose `regex`
    /// build is for all but one of the chips.
    const PLACED: &str = "version = \"0.1.0\"\n\
        hardware_targets = [\"rp2350\", \"bcm2712\", \"process\"]\n\
        capabilities = [\"eng.regex\", \"eng.big_int\"]\n\n\
        [[ports]]\nname = \"result\"\ndirection = \"output\"\ncontent_type = \"OctetStream\"\n\n\
        [[ports]]\nname = \"debug\"\ndirection = \"output\"\ncontent_type = \"OctetStream\"\n\n\
        [[variant]]\nname = \"plain\"\nfeatures = []\ndefault = true\n\
        omit_capabilities = [\"eng.big_int\"]\n\n\
        [[variant]]\nname = \"regex\"\nfeatures = [\"regex\"]\n\
        hardware_targets = [\"bcm2712\", \"process\"]\n\
        omit_capabilities = [\"eng.big_int\"]\nomit_ports = [\"debug\"]\n\n\
        [[variant]]\nname = \"wide\"\nfeatures = [\"wide\"]\n\
        hardware_targets = [\"process\"]\n";

    /// A resolver for a graph on `abi`, under `runtime` where that is known,
    /// over a project in `dir` whose tree has [`PLACED`] as `eng`, with an
    /// artefact of every build on the shelf.
    fn placed(dir: &Path, abi: &str, runtime: Option<&str>) -> ModuleResolver {
        let module = dir.join("modules/app/eng");
        let shelf = dir.join("shelf");
        for d in [&module, &shelf] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(module.join("manifest.toml"), PLACED).unwrap();
        for name in ["eng", "eng-regex", "eng-wide"] {
            std::fs::write(shelf.join(format!("{name}.fmod")), b"built").unwrap();
        }
        ModuleResolver::new(ResolverSpec {
            project_root: dir.to_path_buf(),
            abi: Abi::Module(abi.into()),
            shelf: Some(shelf),
            search_paths: Vec::new(),
            install_root: None,
            store_dir: Some(dir.join("store")),
            package: None,
        })
        .unwrap()
        .under(runtime)
    }

    /// The choice is among the builds that run on the graph's target: one
    /// for another runtime is not chosen though it shares the ABI, and is
    /// named when it alone would have done.
    #[test]
    fn a_variant_for_another_target_is_not_chosen() {
        let dir = tempfile::tempdir().unwrap();
        let on = |abi: &str, runtime: &str, requires: &str| {
            let wired = json!([{"from": "e.result", "to": "sink.in"}]);
            chosen_variants(
                &graph(json!([requires]), wired),
                &placed(dir.path(), abi, Some(runtime)),
            )
            .map(|c| variant_of(&c, "e"))
        };
        assert_eq!(
            on("aarch64", "bcm2712", "eng.regex").unwrap(),
            Some("regex".into())
        );
        assert_eq!(
            on("thumbv8m", "rp2350", "eng.regex").unwrap(),
            None,
            "the smaller `regex` build is not for this chip"
        );
        let host = crate::test_host::host_runtime();
        assert_eq!(
            on("aarch64", host, "eng.big_int").unwrap(),
            Some("wide".into())
        );
        let e = on("aarch64", "bcm2712", "eng.big_int")
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("is provided by no build of module type 'eng'")
                && e.contains(&format!(
                    "variant 'wide' covers it and runs on {host} alone"
                )),
            "{e}"
        );
    }

    /// A graph that names a variant on a target it is not built for is told
    /// which variants run there, whatever the shelf holds; the runtime
    /// decides where it is known, and the ABI where it is not.
    #[test]
    fn a_named_variant_for_another_target_is_refused_naming_those_for_this_one() {
        let dir = tempfile::tempdir().unwrap();
        let host = crate::test_host::host_runtime();
        for (abi, runtime) in [("aarch64", Some("bcm2712")), ("thumbv8m", None)] {
            let r = placed(dir.path(), abi, runtime);
            let e = message(r.require("e", "eng", Some("wide")).unwrap_err());
            let place = runtime.unwrap_or(abi);
            assert!(
                e.starts_with("module 'e' (type 'eng'): variant 'wide' of eng")
                    && e.contains(&format!("runs on `{host}`, not on `{place}`"))
                    && e.contains("'plain' (the default)"),
                "{e}"
            );
            assert_eq!(e.contains("'regex'"), abi == "aarch64", "{e}");
            r.require("e", "eng", None).expect("the default runs there");
            r.unplaced()
                .require("e", "eng", Some("wide"))
                .expect("a member of another node is that node's to place");
        }
        for runtime in [Some(host), None] {
            let a = placed(dir.path(), "aarch64", runtime)
                .require("e", "eng", Some("wide"))
                .expect("its own target");
            assert!(a.is_built());
        }
    }

    /// One engine instance `e` whose `prog` output requires `requires`.
    fn graph(requires: serde_json::Value, wiring: serde_json::Value) -> serde_json::Value {
        json!({
            "modules": [
                {"name": "e", "type": "eng", "prog": {"hex": "00", "requires": requires}},
                {"name": "c", "type": "cli"},
            ],
            "wiring": wiring,
        })
    }

    fn variant_of(chosen: &[ChosenVariant], instance: &str) -> Option<String> {
        chosen
            .iter()
            .find(|c| c.instance == instance)
            .unwrap_or_else(|| panic!("no choice for {instance}: {chosen:?}"))
            .variant
            .clone()
    }

    #[test]
    fn an_output_takes_the_smallest_variant_that_covers_it() {
        let out = json!([{"from": "e.result", "to": "sink.in"}]);
        let chosen = chosen_for(&graph(json!(["eng.regex"]), out.clone()), ENGINE).unwrap();
        assert_eq!(variant_of(&chosen, "e"), Some("regex".into()));
        let chosen = chosen_for(&graph(json!(["eng.regex", "eng.big_int"]), out), ENGINE).unwrap();
        assert_eq!(
            variant_of(&chosen, "e"),
            None,
            "only the default build covers both, and it is named by naming none"
        );
    }

    #[test]
    fn a_wired_port_and_a_peer_s_claim_count_as_requirements() {
        let debug = json!([{"from": "e.debug", "to": "sink.in"}]);
        let chosen = chosen_for(&graph(json!(["eng.regex"]), debug), ENGINE).unwrap();
        assert_eq!(variant_of(&chosen, "e"), None, "only `full` keeps `debug`");
        let claimed = json!([{"from": "e.result", "to": "c.feed"}]);
        let chosen = chosen_for(&graph(json!(["eng.regex"]), claimed), ENGINE).unwrap();
        assert_eq!(
            variant_of(&chosen, "e"),
            None,
            "`c.feed` claims `eng.big_int`, which with `eng.regex` only `full` has"
        );
    }

    #[test]
    fn a_capability_no_build_provides_fails_naming_it_and_the_output() {
        let e = chosen_for(&graph(json!(["eng.jit"]), json!([])), ENGINE)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("`eng.jit`, which output e.prog requires, is provided by no build"),
            "{e}"
        );
    }

    #[test]
    fn two_minimal_variants_are_refused_naming_both() {
        let twin = format!(
            "{ENGINE}\n[[variant]]\nname = \"regex_b\"\nfeatures = [\"regex_b\"]\n\
             omit_capabilities = [\"eng.big_int\"]\nomit_ports = [\"debug\"]\n"
        );
        let e = chosen_for(&graph(json!(["eng.regex"]), json!([])), &twin)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("variant 'regex' and variant 'regex_b'") && e.contains("`variant:`"),
            "{e}"
        );
    }

    #[test]
    fn a_named_variant_is_checked_not_chosen() {
        let mut g = graph(json!(["eng.regex"]), json!([]));
        g["modules"][0]["variant"] = json!("lean");
        let e = chosen_for(&g, ENGINE).unwrap_err().to_string();
        assert!(
            e.contains("variant 'lean' of module type 'eng' does not provide `eng.regex`"),
            "{e}"
        );
        g["modules"][0]["variant"] = json!("full");
        assert!(chosen_for(&g, ENGINE).unwrap().is_empty());
    }

    #[test]
    fn a_type_without_requirements_keeps_its_default() {
        let g = json!({"modules": [{"name": "e", "type": "eng", "prog": {"hex": "00"}}]});
        assert!(chosen_for(&g, ENGINE).unwrap().is_empty());
    }

    #[test]
    fn requires_must_list_capability_names() {
        for bad in [json!("eng.regex"), json!([""]), json!([1])] {
            let e = chosen_for(&graph(bad, json!([])), ENGINE)
                .unwrap_err()
                .to_string();
            assert!(
                e.contains("module 'e': param 'prog'") && e.contains("non-empty string"),
                "{e}"
            );
        }
    }

    #[test]
    fn a_type_with_no_variants_is_its_one_build() {
        let single = "version = \"0.1.0\"\ncapabilities = [\"eng.regex\"]\n";
        let chosen = chosen_for(&graph(json!(["eng.regex"]), json!([])), single).unwrap();
        assert_eq!(variant_of(&chosen, "e"), None);
        let e = chosen_for(&graph(json!(["eng.big_int"]), json!([])), single)
            .unwrap_err()
            .to_string();
        assert!(e.contains("`eng.big_int`"), "{e}");
    }

    #[test]
    fn the_choice_is_written_into_the_instance_s_own_scope() {
        let mut g = json!({
            "modules": [],
            "workloads": [{"modules": [
                {"name": "e", "type": "eng",
                 "prog": [{"hex": "00", "requires": ["eng.big_int"]}]},
            ]}],
        });
        let chosen = chosen_for(&g, ENGINE).unwrap();
        assert_eq!(
            chosen,
            [ChosenVariant {
                workload: Some(0),
                instance: "e".into(),
                variant: Some("big".into()),
            }]
        );
        apply_chosen(&mut g, &chosen);
        assert_eq!(g["workloads"][0]["modules"][0]["variant"], "big");
    }
}
