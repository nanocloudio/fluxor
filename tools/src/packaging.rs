//! What a project ships, and only that: everything under `packaging/`.
//!
//! ```text
//! <project>/
//!   packaging/
//!     stack/<name>.yaml             published stacks
//!     service/<name>/workload.toml  service workload packages (graph beside it)
//!     applet/<name>/workload.toml   applet (CLI) workload packages
//! ```
//!
//! [`discover`] is the one discovery: `fluxor publish` publishes exactly
//! what it finds, and `fluxor ci` checks exactly that, the way the publish
//! will read it ([`check_package`], [`crate::stack::check_publishable`]). A
//! directory with its own `fluxor.toml` or `.fluxor` is another project and
//! ships its own. Graphs anywhere else — examples, tests — are never
//! published, though a graph anywhere may include a packaged stack by path.
//!
//! A workload package's `workload.toml` carries identity only: `[workload]` name,
//! version and role, and one `[[implementation]]` per target naming its
//! graph. The package's params are its graph's `params:`. An applet may
//! also declare verbs (`[[verb]]`, [`crate::applet_verbs`]), the one
//! exception: one option spans the graphs of a verb, so its declaration
//! sits beside the implementations it selects among.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::applet_verbs::{self, Selector, Verb, VerbTable};
use crate::build_step::AssetSteps;
use crate::params::{self, ParamSpec, ParamValue};

/// Where a project's published stacks live.
pub const STACK_DIR: &str = "packaging/stack";
/// Where a project's service workload packages live, one directory each.
pub const SERVICE_DIR: &str = "packaging/service";
/// Where a project's applet (CLI) workload packages live, one directory each.
pub const APPLET_DIR: &str = "packaging/applet";
/// A package's source manifest, in its own directory.
pub const PACKAGE_MANIFEST: &str = "workload.toml";

/// What kind of package a directory holds: the `role` its manifest must
/// declare.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// `packaging/service/<name>/`, `role = "service"`.
    Service,
    /// `packaging/applet/<name>/`, `role = "cli"`.
    Applet,
}

impl Kind {
    /// The `role` a manifest of this kind declares.
    pub fn role(self) -> &'static str {
        match self {
            Kind::Service => "service",
            Kind::Applet => "cli",
        }
    }

    fn dir(self) -> &'static str {
        match self {
            Kind::Service => SERVICE_DIR,
            Kind::Applet => APPLET_DIR,
        }
    }
}

/// Everything a project ships, each list sorted.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Shippables {
    /// `packaging/stack/*.yaml`.
    pub stacks: Vec<PathBuf>,
    /// `packaging/{service,applet}/*/workload.toml`, services first.
    pub packages: Vec<(Kind, PathBuf)>,
    /// `packaging/data/*.yaml`, each a published output.
    pub data: Vec<PathBuf>,
}

impl Shippables {
    /// Whether the project ships nothing.
    pub fn is_empty(&self) -> bool {
        self.stacks.is_empty() && self.packages.is_empty() && self.data.is_empty()
    }
}

fn entries(dir: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|rd| rd.flatten().map(|e| e.path()).collect())
        .unwrap_or_default();
    out.sort();
    out
}

/// The project's shippables: exactly `packaging/stack/*.yaml`,
/// `packaging/service/*/workload.toml`, `packaging/applet/*/workload.toml`
/// and `packaging/data/*.yaml`, none inside a nested project.
pub fn discover(project_root: &Path) -> Shippables {
    let own = |p: &PathBuf| p.is_file() && crate::project::is_own_file(project_root, p);
    let yaml_in = |dir: &str| -> Vec<PathBuf> {
        entries(&project_root.join(dir))
            .into_iter()
            .filter(|p| p.extension().is_some_and(|e| e == "yaml"))
            .filter(own)
            .collect()
    };
    let stacks = yaml_in(STACK_DIR);
    let data = yaml_in(crate::data::DIR);
    let mut packages = Vec::new();
    for kind in [Kind::Service, Kind::Applet] {
        packages.extend(
            entries(&project_root.join(kind.dir()))
                .into_iter()
                .map(|d| d.join(PACKAGE_MANIFEST))
                .filter(own)
                .map(|p| (kind, p)),
        );
    }
    Shippables {
        stacks,
        packages,
        data,
    }
}

/// Where the project's own stack `name` lives.
pub fn stack_path(project_root: &Path, name: &str) -> PathBuf {
    project_root.join(STACK_DIR).join(format!("{name}.yaml"))
}

/// The project's own package `name`, service or applet, when it ships one.
pub fn package_path(project_root: &Path, name: &str) -> Option<PathBuf> {
    if !crate::workload::is_workload_name(name) {
        return None;
    }
    [Kind::Service, Kind::Applet]
        .iter()
        .map(|k| project_root.join(k.dir()).join(name).join(PACKAGE_MANIFEST))
        .find(|p| p.is_file() && crate::project::is_own_file(project_root, p))
}

/// `[workload]` — identity + role. `service` implementations carry the
/// health/update contract and the lease/drain machinery; `cli` carries the
/// stdio/exit surface (argv after `--`, stdout/stderr, exit code). `role`
/// accepts only `service` or `cli`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadTable {
    pub name: String,
    pub version: String,
    #[serde(default = "default_role")]
    pub role: String,
    /// The verb an argv whose first token names none runs.
    pub default_verb: Option<String>,
}

fn default_role() -> String {
    "service".to_string()
}

/// `[[implementation]]` — one per-target graph file, referenced whole and
/// never merged with anything. In a verb package each process host
/// implementation names the `verb` it serves and, with `when`, the values
/// of the verb's selecting options it is chosen for. One for the browser
/// that names a verb is a page ([`page_port`]), which a launch serves.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImplementationTable {
    pub target: String,
    pub graph: String,
    pub verb: Option<String>,
    #[serde(default)]
    pub when: BTreeMap<String, ParamValue>,
}

/// `[[export]]` — a declared endpoint plus its graph binding (the binding is
/// not derivable from the graph; `validate()` requires one per export).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportTable {
    pub name: String,
    pub protocol: String,
    pub port: u16,
    pub binding: String,
}

/// `[resources]` — the non-derivable footprint overrides. Module and edge
/// counts are derived from the graph; these are capacity declarations.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourcesTable {
    pub state_bytes: Option<u32>,
    pub buffer_bytes: Option<u32>,
    pub endpoints: Option<u16>,
    pub domains: Option<u8>,
}

/// `[health]` — contract signal names bind to graph targets. Defaults:
/// signals `<name>.ready`/`<name>.progress` bound to the first graph
/// module's `ready`/`progress`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthTable {
    pub readiness: Option<String>,
    pub liveness: Option<String>,
}

/// `[host_process]` — the host commands the package's modules run through
/// the node's command runner (`host_process::PROC_SPAWN`). Each is a bare
/// command name the host finds on its `PATH`; a launch gives the runtime
/// exactly this list and nothing else runs. Declaring any needs a module of
/// the package holding the `host_process.exec` grant.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostProcessTable {
    #[serde(default)]
    pub allow: Vec<String>,
}

/// A package's source manifest, `workload.toml`: identity, one
/// `[[implementation]]` per target, and what the graph cannot declare
/// (`[[export]]`, `[resources]`, `[health]`, `[host_process]`). Unknown keys
/// are refused.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceManifest {
    pub workload: WorkloadTable,
    #[serde(default, rename = "verb")]
    pub verbs: Vec<VerbTable>,
    #[serde(default, rename = "implementation")]
    pub implementations: Vec<ImplementationTable>,
    #[serde(default, rename = "export")]
    pub exports: Vec<ExportTable>,
    #[serde(default)]
    pub resources: ResourcesTable,
    #[serde(default)]
    pub health: HealthTable,
    #[serde(default)]
    pub host_process: HostProcessTable,
}

/// Parse and check a source manifest: its shape, a workload name, a role of
/// `service` or `cli`, and at least one implementation. A `[params]` table is
/// refused: a package's params are its graph's `params:`. The one reader of
/// `workload.toml`, so what `fluxor ci` and the publish sweep check is what
/// the package emission reads.
pub fn parse_source_manifest(text: &str) -> Result<SourceManifest, String> {
    if toml::from_str::<toml::Table>(text).is_ok_and(|t| t.contains_key("params")) {
        return Err(
            "source manifest: `[params]` belongs to the graph — declare each under `params:` \
             in the graph YAML the `[[implementation]]` names, with the same fields"
                .into(),
        );
    }
    let m: SourceManifest = toml::from_str(text).map_err(|e| format!("source manifest: {e}"))?;
    if !crate::workload::is_workload_name(&m.workload.name) {
        return Err(format!(
            "workload.name '{}' is not a workload name (ASCII letters, digits, '.', '_' or '-', \
             starting with a letter or digit, at most 64 bytes)",
            m.workload.name
        ));
    }
    if m.workload.role != "service" && m.workload.role != "cli" {
        return Err(format!(
            "workload.role must be 'service' or 'cli' (got '{}')",
            m.workload.role
        ));
    }
    if m.implementations.is_empty() {
        return Err("source manifest declares no [[implementation]]".into());
    }
    if let Some(e) = crate::workload::host_command_errors(&m.host_process.allow).first() {
        return Err(format!("[host_process] allow: {e}"));
    }
    let selectors: Vec<Selector<'_>> = m
        .implementations
        .iter()
        .enumerate()
        .map(|(i, imp)| Selector {
            label: format!("[[implementation]] {i} ({})", imp.graph),
            target: imp.target.clone(),
            process: crate::target::is_process_target(&imp.target),
            page: crate::target::is_page_target(&imp.target),
            verb: imp.verb.as_deref(),
            when: &imp.when,
        })
        .collect();
    let errors = applet_verbs::validate(
        &m.workload.role,
        m.workload.default_verb.as_deref(),
        &m.verbs(),
        &selectors,
    );
    if !errors.is_empty() {
        return Err(format!("source manifest: {}", errors.join("; ")));
    }
    Ok(m)
}

impl SourceManifest {
    /// Its `[[verb]]` tables as `workload.json` carries them.
    pub fn verbs(&self) -> Vec<Verb> {
        self.verbs.iter().cloned().map(Verb::from).collect()
    }
}

/// The identity a package's source manifest declares.
#[derive(Clone, Debug)]
pub struct PackageSource {
    pub name: String,
    pub role: String,
    /// `(target, graph path)` per `[[implementation]]`, the path resolved
    /// against the manifest's directory.
    pub implementations: Vec<(String, PathBuf)>,
    /// The verb each `[[implementation]]` serves, in the same order.
    pub implementation_verbs: Vec<Option<String>>,
    /// Its verbs; empty for a package without them.
    pub verbs: Vec<Verb>,
}

/// Read a package source manifest's identity ([`parse_source_manifest`]),
/// each graph path resolved against the manifest's directory.
pub fn read_package(path: &Path) -> Result<PackageSource, String> {
    let at = |e: String| format!("{}: {e}", path.display());
    let text = std::fs::read_to_string(path).map_err(|e| at(e.to_string()))?;
    let m = parse_source_manifest(&text).map_err(at)?;
    let dir = path.parent().unwrap_or(Path::new("."));
    let verbs = m.verbs();
    Ok(PackageSource {
        name: m.workload.name,
        role: m.workload.role,
        implementation_verbs: m.implementations.iter().map(|i| i.verb.clone()).collect(),
        implementations: m
            .implementations
            .into_iter()
            .map(|i| (i.target, dir.join(i.graph)))
            .collect(),
        verbs,
    })
}

/// Whether an implementation for `target` serving `verb` is emitted, and as
/// what a launch runs: a process host's own graph, or a page it serves
/// ([`crate::workload::PageHost`]). Any other is named and left out.
pub fn is_emitted(target: &str, verb: Option<&str>) -> bool {
    crate::target::is_process_target(target)
        || (crate::target::is_page_target(target) && verb.is_some())
}

/// The port a page's graph `doc` is served on, from its inline `scenario:`
/// block: the one `fluxor run` reads, so the graph is served the same way
/// either way it is started. A package carries no scenario or shell file and
/// a page runs no process of its own, so the block is held to the graph
/// alone: `host: { port: … }` and one `serve: main` at `/`.
pub fn page_port(doc: &serde_json::Value) -> Result<u16, String> {
    let s = doc
        .get("scenario")
        .and_then(serde_json::Value::as_object)
        .ok_or(
            "a page's graph says how it is served: add `scenario: { name: …, host: { port: … }, \
             bindings: [{ serve: main }] }`",
        )?;
    if let Some(key) = s
        .keys()
        .find(|k| !["name", "host", "bindings"].contains(&k.as_str()))
    {
        return Err(format!(
            "`scenario.{key}`: a page in a package is its graph alone, served as `main`; it \
             takes `name`, `host` and `bindings`"
        ));
    }
    let main_at_root = |b: &serde_json::Value| {
        b.as_object().is_some_and(|b| {
            b.get("serve").and_then(serde_json::Value::as_str) == Some("main")
                && b.iter().all(|(k, v)| {
                    k == "serve" || (k == "prefix" && v.as_str().is_some_and(|p| p == "/"))
                })
        })
    };
    let bindings = s.get("bindings").and_then(serde_json::Value::as_array);
    if !bindings.is_some_and(|b| b.len() == 1 && main_at_root(&b[0])) {
        return Err(
            "`scenario.bindings`: a page in a package is served as one `serve: main` at `/`".into(),
        );
    }
    let host = s.get("host").and_then(serde_json::Value::as_object);
    if let Some((key, _)) = host
        .iter()
        .flat_map(|h| h.iter())
        .find(|(k, _)| *k != "port")
    {
        return Err(format!(
            "`scenario.host.{key}`: a page in a package is served by the file server the package \
             pins; it takes `port`"
        ));
    }
    host.and_then(|h| h.get("port"))
        .and_then(serde_json::Value::as_u64)
        .and_then(|p| u16::try_from(p).ok())
        .filter(|p| *p != 0)
        .ok_or_else(|| "`scenario.host.port`: a page is served on a port, 1 to 65535".into())
}

/// A package's params, from each emitted implementation's verb and
/// declared `params:`. Without verbs, every such implementation declares
/// alike, and an applet's graph declares none: it takes argv. In a verb
/// package each graph declares what its verb's options bind
/// ([`applet_verbs::bind_params`]), and the package's params are all of
/// them, one declaration per name.
pub fn package_params(
    src: &PackageSource,
    graphs: &[(Option<&str>, &BTreeMap<String, ParamSpec>)],
) -> Result<BTreeMap<String, ParamSpec>, String> {
    if !src.verbs.is_empty() {
        let bound: Vec<(&str, &BTreeMap<String, ParamSpec>)> = graphs
            .iter()
            .map(|(verb, declared)| (verb.unwrap_or_default(), *declared))
            .collect();
        return applet_verbs::bind_params(&src.verbs, &bound)
            .map_err(|errors| format!("workload package '{}': {}", src.name, errors.join("; ")));
    }
    let graphs: Vec<&BTreeMap<String, ParamSpec>> = graphs.iter().map(|(_, d)| *d).collect();
    let first = graphs.first().map(|g| (*g).clone()).unwrap_or_default();
    if graphs.iter().any(|g| *g != &first) {
        return Err(format!(
            "workload package '{}': its process host graphs declare different `params:`; one package has one \
             set of params",
            src.name
        ));
    }
    if src.role == "cli" && !first.is_empty() {
        return Err(format!(
            "workload package '{}' is an applet (role = \"cli\") and its graph declares `params:`; an \
             applet takes argv",
            src.name
        ));
    }
    Ok(first)
}

/// A package source manifest checked the way the publish reads it: its
/// identity, its place (`packaging/<service|applet>/<name>/workload.toml`
/// of `project_root`, with the role its directory names), and the graph of
/// each implementation it emits ([`is_emitted`]) read with its includes
/// expanded and rendered with its params' defaults and examples, a page's
/// held to what a package serves ([`page_port`]). Returns `(graph path,
/// rendered expanded graph)` per such implementation, for
/// `fluxor build --check`.
pub fn check_package(path: &Path, project_root: &Path) -> Result<Vec<(PathBuf, String)>, String> {
    let src = read_package(path)?;
    let at = |e: String| format!("{}: {e}", path.display());
    if !crate::workload::is_workload_name(&src.name) {
        return Err(at(format!(
            "workload name '{}' is not a workload name",
            src.name
        )));
    }
    let kind = kind_of(path, project_root);
    let expected = project_root
        .join(kind.dir())
        .join(&src.name)
        .join(PACKAGE_MANIFEST);
    if std::path::absolute(&expected).ok() != std::path::absolute(path).ok() {
        return Err(at(format!(
            "workload package '{}' publishes from {} — a package's directory under packaging/service/ or \
             packaging/applet/ is named for it",
            src.name,
            expected.display()
        )));
    }
    if src.role != kind.role() {
        return Err(at(format!(
            "role '{}' under {}; a package there declares role = \"{}\"",
            src.role,
            kind.dir(),
            kind.role()
        )));
    }
    let emitted: Vec<(&str, &PathBuf, Option<&str>)> = src
        .implementations
        .iter()
        .zip(&src.implementation_verbs)
        .map(|((t, g), v)| (t.as_str(), g, v.as_deref()))
        .filter(|(t, _, v)| is_emitted(t, *v))
        .collect();
    if emitted.is_empty() {
        return Err(at(
            "no implementation to check (a process host's, or a page naming its verb)".into(),
        ));
    }
    let mut read = Vec::new();
    for (target, graph, verb) in &emitted {
        let at = |e: String| format!("{}: {e}", graph.display());
        let (mut doc, declared) =
            crate::stack::read_expanded(graph, project_root, None).map_err(at)?;
        // A page's `assets:` are built as its package is emitted.
        let steps = if crate::target::is_page_target(target) {
            page_port(&doc).map_err(at)?;
            AssetSteps::AtEmit
        } else {
            AssetSteps::AtLaunch
        };
        crate::build_step::settle_for_package(&mut doc, crate::stack::graph_dir(graph), steps)
            .map_err(at)?;
        read.push((*graph, *verb, doc, declared));
    }
    let declared: Vec<_> = read.iter().map(|(_, v, _, p)| (*v, p)).collect();
    package_params(&src, &declared).map_err(at)?;
    read.into_iter()
        .map(|(graph, _, doc, declared)| {
            let values = params::check_values(&declared, crate::stack::graph_dir(graph))?;
            let yaml = serde_yaml::to_value(&doc).map_err(|e| e.to_string())?;
            let mut rendered = params::render(&yaml, &values)?;
            crate::stack::drop_disabled(&mut rendered)?;
            serde_yaml::to_string(&rendered)
                .map(|t| (graph.clone(), t))
                .map_err(|e| e.to_string())
        })
        .collect::<Result<Vec<_>, String>>()
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// The kind of package directory `path` sits in, by its grandparent: `path`
/// as given, which may be relative to the working directory.
fn kind_of(path: &Path, project_root: &Path) -> Kind {
    let path = std::path::absolute(path).ok();
    let dir = path
        .as_deref()
        .and_then(Path::parent)
        .and_then(Path::parent);
    let applets = std::path::absolute(project_root.join(APPLET_DIR)).ok();
    if dir.is_some() && dir == applets.as_deref() {
        Kind::Applet
    } else {
        Kind::Service
    }
}

// ============================================================================
// Applet builds
// ============================================================================
//
// An applet's graph is checked when its package is emitted, and every
// `fluxor exec` of it composes the image it runs. What differs per
// operator is given to that image at exec: the operator's client identity
// (`--identity`, else `$HOME/.config/<name>/client.der` + `client.key.der`)
// and the applet's own data directory, which the graph names with
// [`APPLET_DATA_DIR`]. The composer learns that the graph it composes is an
// applet's from [`with_applet`], which the package emission and each
// launch's composition wrap around the build: the rules that hold only for
// an applet's graph key on it.

/// The applet's own data directory, as a graph names it: a string param
/// whose value is this placeholder, or begins with it and a `/`, is given
/// the directory [`user_data_dir`] resolves when `fluxor exec` runs the
/// applet. Only an applet's graph names it.
pub const APPLET_DATA_DIR: &str = "${applet:data_dir}";

/// What every applet placeholder begins with.
const APPLET_PLACEHOLDER: &str = "${applet:";

/// The name of the package being launched, as a graph names it: a string
/// param that is exactly this. Any graph may name it, so a stack can ask which
/// application includes it.
pub const LAUNCH_APP: &str = "${launch:app}";

/// The data directory of the person a package is launched for, as a graph
/// names it: a string param that is this, a `/`, and a path whose first
/// component names whose directory it is (`${launch:user_data}/<project>`).
/// Any graph may name it, so what one project keeps is one place whichever
/// application includes it.
pub const LAUNCH_USER_DATA: &str = "${launch:user_data}";

/// What every launch placeholder begins with.
const LAUNCH_PLACEHOLDER: &str = "${launch:";

thread_local! {
    /// The applet whose graph is being built; `None` outside [`with_applet`].
    static APPLET: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

/// Run `f` (the build of applet `name`'s graph) as an applet build.
pub fn with_applet<R>(name: &str, f: impl FnOnce() -> R) -> R {
    let outer = APPLET.with(|a| a.replace(Some(name.to_string())));
    let r = f();
    APPLET.with(|a| a.replace(outer));
    r
}

/// The applet whose graph is being built, inside [`with_applet`].
pub fn applet_being_built() -> Option<String> {
    APPLET.with(|a| a.borrow().clone())
}

/// Refuse an applet placeholder `doc` may not carry: any, outside an applet
/// build; inside one, any but [`APPLET_DATA_DIR`] at the start of a value,
/// alone or followed by a `/`.
pub fn check_applet_placeholders(doc: &serde_json::Value) -> Result<(), String> {
    fn walk(v: &serde_json::Value, applet: Option<&str>) -> Result<(), String> {
        match v {
            serde_json::Value::String(s) => check(s, applet),
            serde_json::Value::Array(a) => a.iter().try_for_each(|x| walk(x, applet)),
            serde_json::Value::Object(o) => o.iter().try_for_each(|(k, x)| {
                if k.contains(APPLET_PLACEHOLDER) {
                    return Err(format!(
                        "`{k}`: an applet placeholder names a value, never a key"
                    ));
                }
                walk(x, applet)
            }),
            _ => Ok(()),
        }
    }
    fn check(s: &str, applet: Option<&str>) -> Result<(), String> {
        if !s.contains(APPLET_PLACEHOLDER) {
            return Ok(());
        }
        if applet.is_none() {
            return Err(format!(
                "\"{s}\": `{APPLET_PLACEHOLDER}…}}` is given by `fluxor exec` to a cli applet, \
                 and this graph is not built as one: only the graph of a `role = \"cli\"` \
                 package, built from its workload.toml (`fluxor build`, `fluxor install` or \
                 `fluxor exec` of the package), may name `{APPLET_DATA_DIR}`"
            ));
        }
        let well_placed = s.strip_prefix(APPLET_DATA_DIR).is_some_and(|rest| {
            (rest.is_empty() || rest.starts_with('/')) && !rest.contains(APPLET_PLACEHOLDER)
        });
        if !well_placed {
            return Err(format!(
                "\"{s}\": the one applet placeholder is `{APPLET_DATA_DIR}`, at the start of a \
                 value: `{APPLET_DATA_DIR}` or `{APPLET_DATA_DIR}/<path>`"
            ));
        }
        Ok(())
    }
    let applet = applet_being_built();
    walk(doc, applet.as_deref())
}

/// Refuse a launch placeholder `doc` may not carry: any but [`LAUNCH_APP`]
/// alone and [`LAUNCH_USER_DATA`] followed by a path that names a directory of
/// its own and leaves it by no `..`.
pub fn check_launch_placeholders(doc: &serde_json::Value) -> Result<(), String> {
    match doc {
        serde_json::Value::String(s) if s.contains(LAUNCH_PLACEHOLDER) => {
            let path = s.strip_prefix(LAUNCH_USER_DATA).and_then(user_data_path);
            let placed = s == LAUNCH_APP || path.is_some_and(|p| !p.contains(LAUNCH_PLACEHOLDER));
            if !placed {
                return Err(format!(
                    "\"{s}\": a launch placeholder is `{LAUNCH_APP}` as the whole value, or \
                     `{LAUNCH_USER_DATA}/<project>[/<path>]` with no empty, `.` or `..` component"
                ));
            }
            Ok(())
        }
        serde_json::Value::Array(a) => a.iter().try_for_each(check_launch_placeholders),
        serde_json::Value::Object(o) => o.iter().try_for_each(|(k, x)| {
            if k.contains(LAUNCH_PLACEHOLDER) {
                return Err(format!(
                    "`{k}`: a launch placeholder names a value, never a key"
                ));
            }
            check_launch_placeholders(x)
        }),
        _ => Ok(()),
    }
}

/// The path after [`LAUNCH_USER_DATA`] in a value that names it well: its
/// leading `/` taken off, every component a plain name.
fn user_data_path(rest: &str) -> Option<&str> {
    let path = rest.strip_prefix('/')?;
    path.split('/')
        .all(|c| !matches!(c, "" | "." | ".."))
        .then_some(path)
}

/// Who a package is launched as and for, which its graph's launch
/// placeholders are given.
pub struct Launch<'a> {
    /// The package's own name: what [`LAUNCH_APP`] is given.
    pub package: &'a str,
    /// The name an applet is executed under, whose directory
    /// [`APPLET_DATA_DIR`] is.
    pub applet: &'a str,
    /// The environment the person's directories are found in.
    pub var: &'a dyn Fn(&str) -> Option<std::ffi::OsString>,
}

impl Launch<'_> {
    /// What a param value that names a placeholder is at this launch; `None`
    /// when it names none. A directory it names is made on first use.
    pub fn value(&self, value: &[u8]) -> Result<Option<Vec<u8>>, String> {
        use std::os::unix::ffi::OsStringExt;
        if value == LAUNCH_APP.as_bytes() {
            return Ok(Some(self.package.as_bytes().to_vec()));
        }
        let after = |placeholder: &str| value.strip_prefix(placeholder.as_bytes());
        if let Some(rest) =
            after(APPLET_DATA_DIR).filter(|r| matches!(r.first(), None | Some(b'/')))
        {
            let mut dir = self.dir(self.applet)?.into_os_string().into_vec();
            dir.extend_from_slice(rest);
            return Ok(Some(dir));
        }
        let path = after(LAUNCH_USER_DATA)
            .and_then(|r| std::str::from_utf8(r).ok())
            .and_then(user_data_path);
        let Some(path) = path else {
            return Ok(None);
        };
        let (project, rest) = path.split_at(path.find('/').unwrap_or(path.len()));
        let mut dir = self.dir(project)?.into_os_string().into_vec();
        dir.extend_from_slice(rest.as_bytes());
        Ok(Some(dir))
    }

    fn dir(&self, name: &str) -> Result<PathBuf, String> {
        ensure_user_data_dir(name, self.var)
    }
}

/// The directory `name` keeps its data in, from the environment `var` reads:
/// `$XDG_DATA_HOME/<name>` when that is an absolute path, else
/// `$HOME/.local/share/<name>`. No trailing separator.
pub fn user_data_dir(
    name: &str,
    var: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Result<PathBuf, String> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') {
        return Err(format!("'{name}' cannot name a data directory of its own"));
    }
    let absolute = |k: &str| {
        var(k)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    if let Some(xdg) = absolute("XDG_DATA_HOME") {
        return Ok(xdg.join(name));
    }
    match absolute("HOME") {
        Some(home) => Ok(home.join(".local/share").join(name)),
        None => Err(format!(
            "'{name}' keeps a data directory, and neither $XDG_DATA_HOME nor $HOME is an \
             absolute path to put it under"
        )),
    }
}

/// [`user_data_dir`], made on first use: its parents as the umask has
/// them, the directory itself readable by its owner alone. One that exists
/// is kept as it is.
pub fn ensure_user_data_dir(
    name: &str,
    var: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Result<PathBuf, String> {
    use std::os::unix::fs::DirBuilderExt;
    let dir = user_data_dir(name, var)?;
    if dir.is_dir() {
        return Ok(dir);
    }
    if let Some(parent) = dir.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
        Ok(()) => Ok(dir),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && dir.is_dir() => Ok(dir),
        Err(e) => Err(format!("{}: {e}", dir.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(root: &Path, rel: &str, text: &str) {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }

    const PACKAGE: &str =
        "[workload]\nname = \"N\"\nversion = \"1\"\nrole = \"R\"\n\n[[implementation]]\n\
         target = \"$HOST\"\ngraph = \"$HOST.yaml\"\n";

    fn package(root: &Path, dir: &str, name: &str, role: &str) {
        write(
            root,
            &format!("{dir}/{name}/workload.toml"),
            &crate::test_host::sub(PACKAGE)
                .replace("\"N\"", &format!("\"{name}\""))
                .replace("\"R\"", &format!("\"{role}\"")),
        );
        write(
            root,
            &format!("{dir}/{name}/{}.yaml", crate::test_host::host()),
            &crate::test_host::sub("target: $HOST\nmodules:\n  - name: out\n    type: cli_out\n"),
        );
    }

    #[test]
    fn discovery_finds_exactly_the_packaging_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write(root, "fluxor.toml", "[project]\nname = \"p\"\n");
        write(root, "packaging/stack/a.yaml", "stack: a\nmodules: [x]\n");
        write(root, "packaging/stack/b.yaml", "stack: b\nmodules: [x]\n");
        write(
            root,
            "packaging/data/font.yaml",
            "build: \"@baker\"\nfrom: f.ttf\n",
        );
        package(root, "packaging/service", "svc", "service");
        package(root, "packaging/applet", "tool", "cli");
        // Not shippables: another extension, a nested stack directory, the
        // flat package form, a stack elsewhere, examples, a nested project.
        write(root, "packaging/stack/c.yml", "stack: c\nmodules: [x]\n");
        write(
            root,
            "packaging/stack/deep/d.yaml",
            "stack: d\nmodules: [x]\n",
        );
        write(root, "packaging/service/workload.toml", PACKAGE);
        write(root, "stacks/e.yaml", "stack: e\nmodules: [x]\n");
        package(root, "examples", "demo", "service");
        write(root, "examples/demo/stack.yaml", "stack: s\nmodules: [x]\n");
        package(root, "packaging/service", "inner", "service");
        write(root, "packaging/service/inner/.fluxor", "");
        write(
            root,
            "packaging/applet/nested/fluxor.toml",
            "[project]\nname = \"n\"\n",
        );
        package(root, "packaging/applet", "nested", "cli");

        let s = discover(root);
        assert_eq!(
            s.stacks,
            vec![
                root.join("packaging/stack/a.yaml"),
                root.join("packaging/stack/b.yaml")
            ]
        );
        assert_eq!(
            s.packages,
            vec![
                (
                    Kind::Service,
                    root.join("packaging/service/svc/workload.toml")
                ),
                (
                    Kind::Applet,
                    root.join("packaging/applet/tool/workload.toml")
                ),
            ]
        );
        assert_eq!(
            package_path(root, "tool"),
            Some(root.join("packaging/applet/tool/workload.toml"))
        );
        assert_eq!(package_path(root, "demo"), None);
        assert_eq!(package_path(root, "inner"), None);
        assert_eq!(s.data, vec![root.join("packaging/data/font.yaml")]);
    }

    /// A manifest is of the kind its directory says, named from the working
    /// directory or in full.
    #[test]
    fn a_packages_kind_is_its_directorys_however_it_is_named() {
        let here = std::env::current_dir().unwrap();
        for (at, want) in [
            ("packaging/applet/tool/workload.toml", Kind::Applet),
            ("packaging/service/svc/workload.toml", Kind::Service),
        ] {
            assert_eq!(kind_of(Path::new(at), &here), want, "{at}");
            assert_eq!(kind_of(&here.join(at), &here), want, "{at}");
        }
    }

    #[test]
    fn a_package_is_checked_at_its_place_with_its_role() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        package(root, "packaging/service", "svc", "service");
        package(root, "packaging/applet", "tool", "cli");
        let checked =
            check_package(&root.join("packaging/service/svc/workload.toml"), root).unwrap();
        assert_eq!(checked.len(), 1);
        check_package(&root.join("packaging/applet/tool/workload.toml"), root).unwrap();

        package(root, "packaging/applet", "wrong", "service");
        let e =
            check_package(&root.join("packaging/applet/wrong/workload.toml"), root).unwrap_err();
        assert!(e.contains("declares role = \"cli\""), "{e}");

        write(
            root,
            "packaging/service/other/workload.toml",
            &crate::test_host::sub(PACKAGE)
                .replace("\"N\"", "\"svc2\"")
                .replace("\"R\"", "\"service\""),
        );
        let e =
            check_package(&root.join("packaging/service/other/workload.toml"), root).unwrap_err();
        assert!(e.contains("named for it"), "{e}");
    }

    #[test]
    fn workload_params_belong_to_the_graph() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("workload.toml");
        std::fs::write(
            &p,
            format!("{PACKAGE}\n[params.port]\ntype = \"integer\"\ndefault = 1\n"),
        )
        .unwrap();
        let e = read_package(&p).unwrap_err();
        assert!(e.contains("`[params]` belongs to the graph"), "{e}");
    }

    #[test]
    fn an_applet_graph_declares_no_params() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        package(root, "packaging/applet", "tool", "cli");
        write(
            root,
            &crate::test_host::sub("packaging/applet/tool/$HOST.yaml"),
            &crate::test_host::sub("target: $HOST\nparams:\n  n: {type: integer, default: 1}\nmodules:\n  - name: out\n    \
             type: cli_out\n    level: ${param:n}\n"),
        );
        let e = check_package(&root.join("packaging/applet/tool/workload.toml"), root).unwrap_err();
        assert!(e.contains("an applet takes argv"), "{e}");
    }

    const VERB_PACKAGE: &str = "[workload]\nname = \"tool\"\nversion = \"1\"\nrole = \"cli\"\n\
         default_verb = \"a\"\n\n[[verb]]\nname = \"a\"\noption = [{ long = \"n\", type = \
         \"integer\", default = 1, min = 0, max = 9, param = \"n\" }]\n\n[[verb]]\nname = \"b\"\n\n\
         [[implementation]]\ntarget = \"$HOST\"\nverb = \"a\"\ngraph = \"a.yaml\"\n\n\
         [[implementation]]\ntarget = \"$HOST\"\nverb = \"b\"\ngraph = \"b.yaml\"\n";

    /// A verb package: each graph declares the params its verb's options
    /// bind, checked as the publish reads it; a param no option binds, a
    /// binding wider than its param, and verbs on a service are refused.
    #[test]
    fn a_verb_packages_options_bind_its_graphs_params() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let dir = "packaging/applet/tool";
        let graph = |params: &str, level: &str| {
            crate::test_host::sub(&format!(
                "target: $HOST\n{params}modules:\n  - name: out\n    type: cli_out\n{level}"
            ))
        };
        write(
            root,
            &format!("{dir}/workload.toml"),
            &crate::test_host::sub(VERB_PACKAGE),
        );
        write(
            root,
            &format!("{dir}/a.yaml"),
            &graph(
                "params:\n  n: {type: integer, default: 1, min: 0, max: 9}\n",
                "    level: ${param:n}\n",
            ),
        );
        write(root, &format!("{dir}/b.yaml"), &graph("", ""));
        let manifest = root.join(dir).join("workload.toml");
        assert_eq!(check_package(&manifest, root).unwrap().len(), 2);

        write(
            root,
            &format!("{dir}/b.yaml"),
            &graph(
                "params:\n  m: {type: integer, default: 1}\n",
                "    level: ${param:m}\n",
            ),
        );
        let e = check_package(&manifest, root).unwrap_err();
        assert!(e.contains("declares param 'm', and no option"), "{e}");

        write(root, &format!("{dir}/b.yaml"), &graph("", ""));
        write(
            root,
            &format!("{dir}/a.yaml"),
            &graph(
                "params:\n  n: {type: integer, default: 1, min: 0, max: 5}\n",
                "    level: ${param:n}\n",
            ),
        );
        let e = check_package(&manifest, root).unwrap_err();
        assert!(e.contains("--n cannot bind param 'n'"), "{e}");

        let service = crate::test_host::sub(VERB_PACKAGE).replace("\"cli\"", "\"service\"");
        let e = parse_source_manifest(&service).unwrap_err();
        assert!(e.contains("verbs are an applet's"), "{e}");
        let e = parse_source_manifest(
            &crate::test_host::sub(VERB_PACKAGE).replace("verb = \"b\"\ngraph", "graph"),
        )
        .unwrap_err();
        assert!(e.contains("names the verb it serves"), "{e}");
    }

    const PAGE: &str = "target: wasm\nparams:\n  game: {type: file, required: true, example: \
         game.bin}\nscenario:\n  name: page\n  host: {port: 9000}\n  bindings:\n    - serve: main\n\
         assets:\n  - {path: \"${param:game}\", name: game}\nmodules:\n  - name: screen\n    type: \
         wasm_browser_canvas\nwiring: []\n";

    /// A browser graph that names its verb is a page: it is checked as the
    /// publish emits it, held to what a package serves. One that names none
    /// is nothing a launch runs.
    #[test]
    fn a_page_is_an_implementation_when_it_names_its_verb() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let dir = "packaging/applet/tool";
        let manifest = "[workload]\nname = \"tool\"\nversion = \"1\"\nrole = \"cli\"\n\n[[verb]]\n\
             name = \"serve\"\noperand = [{ name = \"game\", type = \"file\", required = true, \
             example = \"game.bin\", param = \"game\" }]\n\n[[implementation]]\ntarget = \
             \"wasm\"\nverb = \"serve\"\ngraph = \"page.yaml\"\n";
        write(root, &format!("{dir}/workload.toml"), manifest);
        write(root, &format!("{dir}/page.yaml"), PAGE);
        write(root, &format!("{dir}/game.bin"), "a game");
        let at = root.join(dir).join("workload.toml");
        let checked = check_package(&at, root).unwrap();
        assert_eq!(checked.len(), 1);
        assert!(checked[0].1.contains("game.bin"), "{}", checked[0].1);

        write(
            root,
            &format!("{dir}/page.yaml"),
            &PAGE.replace("- serve: main", "- serve: other"),
        );
        let e = check_package(&at, root).unwrap_err();
        assert!(
            e.contains("page.yaml") && e.contains("one `serve: main` at `/`"),
            "{e}"
        );

        // An asset a step builds is built as the package is emitted, from
        // files beside the graph; not from what a launch gives.
        let built = |from: &str| {
            PAGE.replace(
                "assets:\n",
                &format!("assets:\n  - {{name: font, build: \"@baker\", from: {from}}}\n"),
            )
        };
        write(root, &format!("{dir}/page.yaml"), &built("font.ttf"));
        assert_eq!(check_package(&at, root).unwrap().len(), 1);
        write(
            root,
            &format!("{dir}/page.yaml"),
            &built("\"${param:game}\""),
        );
        let e = check_package(&at, root).unwrap_err();
        assert!(
            e.contains("page.yaml") && e.contains("asset 'font': `from` depends on param 'game'"),
            "{e}"
        );

        let unnamed = manifest.replace("verb = \"serve\"\ngraph", "graph");
        let e = parse_source_manifest(&unnamed).unwrap_err();
        assert!(
            e.contains("'serve' has no process host or page implementation"),
            "{e}"
        );
        assert!(is_emitted("wasm", Some("serve")) && !is_emitted("wasm", None));
        assert!(is_emitted(crate::test_host::host(), None));
        assert!(!is_emitted("rp2350", Some("serve")));
    }

    /// The port a page is served on, and everything of a `scenario:` a
    /// package's page has no use for, or nowhere to carry.
    #[test]
    fn a_page_is_its_graph_alone_on_one_port() {
        let port = |edit: &[(&str, &str)]| {
            let text = edit
                .iter()
                .fold(PAGE.to_string(), |t, (from, to)| t.replace(from, to));
            page_port(&serde_yaml::from_str(&text).unwrap())
        };
        assert_eq!(port(&[]), Ok(9000));
        assert_eq!(
            port(&[("- serve: main", "- {serve: main, prefix: /}")]),
            Ok(9000)
        );
        let main = "    - serve: main\n";
        for (edit, says) in [
            (("scenario:", "scenery:"), "says how it is served"),
            (
                ("  name: page\n", "  name: page\n  sequential: true\n"),
                "`scenario.sequential`",
            ),
            ((main, ""), "one `serve: main` at `/`"),
            (
                (main, "    - serve: main\n    - {serve: main, prefix: /b}\n"),
                "one `serve: main` at `/`",
            ),
            (
                ("- serve: main", "- {serve: main, prefix: /app}"),
                "one `serve: main` at `/`",
            ),
            (
                ("- serve: main", "- {list: games, formats: [.gb]}"),
                "one `serve: main` at `/`",
            ),
            (
                ("port: 9000", "port: 9000, tls: true"),
                "`scenario.host.tls`",
            ),
            (("port: 9000", "port: 0"), "1 to 65535"),
            (("port: 9000", "port: 70000"), "1 to 65535"),
            (("port: 9000", "port: \"9000\""), "1 to 65535"),
        ] {
            let e = port(&[edit]).unwrap_err();
            assert!(e.contains(says), "{edit:?}: {e}");
        }
    }

    /// `${applet:data_dir}` is `$XDG_DATA_HOME/<name>` when that is
    /// absolute, else `$HOME/.local/share/<name>`; a relative or empty
    /// variable is passed over, and a name that is no single directory
    /// component is refused.
    #[test]
    fn an_applets_data_dir_follows_the_xdg_base_directories() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| {
                pairs
                    .iter()
                    .find(|(n, _)| *n == k)
                    .map(|(_, v)| std::ffi::OsString::from(v))
            }
        };
        let both = env(&[("XDG_DATA_HOME", "/x/data"), ("HOME", "/home/op")]);
        assert_eq!(
            user_data_dir("phasor", both).unwrap(),
            PathBuf::from("/x/data/phasor")
        );
        let home = env(&[("HOME", "/home/op")]);
        assert_eq!(
            user_data_dir("phasor", home).unwrap(),
            PathBuf::from("/home/op/.local/share/phasor")
        );
        let relative = env(&[("XDG_DATA_HOME", "data"), ("HOME", "/home/op")]);
        assert_eq!(
            user_data_dir("phasor", relative).unwrap(),
            PathBuf::from("/home/op/.local/share/phasor")
        );
        let empty = env(&[("XDG_DATA_HOME", ""), ("HOME", "/home/op")]);
        assert_eq!(
            user_data_dir("phasor", empty).unwrap(),
            PathBuf::from("/home/op/.local/share/phasor")
        );
        let e = user_data_dir("phasor", env(&[])).unwrap_err();
        assert!(e.contains("neither $XDG_DATA_HOME nor $HOME"), "{e}");
        for bad in ["", ".", "..", "a/b"] {
            assert!(
                user_data_dir(bad, env(&[("HOME", "/h")])).is_err(),
                "{bad:?}"
            );
        }
    }

    /// The directory is made on first use, owner-only, and one that exists
    /// is kept as it is.
    #[test]
    fn an_applets_data_dir_is_made_owner_only_on_first_use() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("share").into_os_string();
        let var = move |k: &str| (k == "XDG_DATA_HOME").then(|| base.clone());
        let dir = ensure_user_data_dir("tool", &var).unwrap();
        assert_eq!(dir, tmp.path().join("share/tool"));
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o750)).unwrap();
        std::fs::write(dir.join("kept"), b"x").unwrap();
        assert_eq!(ensure_user_data_dir("tool", &var).unwrap(), dir);
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o750, "an existing directory is kept as it is");
        assert!(dir.join("kept").is_file());
    }

    /// Outside an applet build any applet placeholder is refused, naming why;
    /// inside one only `${applet:data_dir}` at the start of a value is
    /// taken.
    #[test]
    fn applet_placeholders_are_an_applet_graphs_alone() {
        let graph = |dir: &str| serde_json::json!({"modules": [{"name": "store", "dir": dir, "params": {}}]});
        let e = check_applet_placeholders(&graph("${applet:data_dir}")).unwrap_err();
        assert!(e.contains("this graph is not built as one"), "{e}");
        assert!(check_applet_placeholders(&graph("/var/lib/x")).is_ok());
        with_applet("tool", || {
            assert_eq!(applet_being_built().as_deref(), Some("tool"));
            for ok in ["${applet:data_dir}", "${applet:data_dir}/store", "/plain"] {
                assert!(check_applet_placeholders(&graph(ok)).is_ok(), "{ok}");
            }
            for bad in [
                "${applet:config_dir}",
                "/x/${applet:data_dir}",
                "${applet:data_dir}store",
                "${applet:data_dir}/${applet:data_dir}",
            ] {
                let e = check_applet_placeholders(&graph(bad)).unwrap_err();
                assert!(e.contains("the one applet placeholder"), "{bad}: {e}");
            }
            let key = serde_json::json!({"modules": [{"${applet:data_dir}": 1}]});
            assert!(check_applet_placeholders(&key).is_err());
        });
        assert_eq!(
            applet_being_built(),
            None,
            "the context ends with the build"
        );
    }

    /// `${launch:app}` is a whole value and `${launch:user_data}` begins a
    /// path into a named directory; any graph may carry either, and nothing
    /// else spelled like one.
    #[test]
    fn launch_placeholders_are_the_two_there_are() {
        let graph = |v: &str| serde_json::json!({"modules": [{"name": "m", "dir": v}]});
        for ok in [
            "${launch:app}",
            "${launch:user_data}/kagi",
            "${launch:user_data}/kagi/items",
            "/plain",
        ] {
            assert!(check_launch_placeholders(&graph(ok)).is_ok(), "{ok}");
        }
        for bad in [
            "${launch:user}",
            "x${launch:app}",
            "${launch:app}/x",
            "${launch:user_data}",
            "${launch:user_data}/",
            "${launch:user_data}kagi",
            "${launch:user_data}/../x",
            "${launch:user_data}/kagi/../../x",
            "${launch:user_data}/kagi//x",
            "/x/${launch:user_data}/kagi",
            "${launch:user_data}/${launch:app}",
        ] {
            let e = check_launch_placeholders(&graph(bad)).unwrap_err();
            assert!(e.contains("a launch placeholder is"), "{bad}: {e}");
        }
        let key = serde_json::json!({"modules": [{"${launch:app}": 1}]});
        assert!(check_launch_placeholders(&key).is_err());
    }

    /// A launch names its package and the person's directory; only the
    /// project's own directory is made, and only by a value that names it.
    #[test]
    fn a_launch_gives_its_package_and_the_persons_directory() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().as_os_str().to_os_string();
        let var = move |k: &str| (k == "XDG_DATA_HOME").then(|| base.clone());
        let launch = Launch {
            package: "conclave",
            applet: "mail",
            var: &var,
        };
        let given = |v: &str| {
            launch
                .value(v.as_bytes())
                .unwrap()
                .map(|b| String::from_utf8(b).unwrap())
        };
        assert_eq!(given("${launch:app}").as_deref(), Some("conclave"));
        for none in ["plain", "${launch:app}x", "${launch:user_data}/../x", ""] {
            assert_eq!(given(none), None, "{none}");
        }
        assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0);
        let at = |rel: &str| Some(tmp.path().join(rel).display().to_string());
        assert_eq!(given("${launch:user_data}/kagi/items"), at("kagi/items"));
        let mode = |rel: &str| {
            std::fs::metadata(tmp.path().join(rel))
                .unwrap()
                .permissions()
        };
        assert_eq!(mode("kagi").mode() & 0o777, 0o700);
        assert!(
            !tmp.path().join("kagi/items").exists(),
            "the module's to make"
        );
        assert_eq!(given("${launch:user_data}/kagi"), at("kagi"));
        assert_eq!(given("${applet:data_dir}/store"), at("mail/store"));
    }
}
