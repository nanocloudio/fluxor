//! Fluxor workload-package manifest: parse, validate, target-select, and extract
//! the resource footprint.
//!
//! The manifest (`application/vnd.nanocloud.fluxor.workload.v1+json`) separates a
//! portable **contract** (typed imports/exports, config schema, health/lifecycle
//! signals, update policy) from per-target **implementations** (graph, modules,
//! resource profile, optional OCI-backed external nodes, and the bindings that
//! wire the contract to that implementation's graph).
//!
//! Validation enforces the manifest contract rules: every required import,
//! export, and health signal is bound exactly once in each implementation;
//! OCI-backed external-node ports correspond to a declared export and the image
//! is digest-pinned; every digest field is well-formed. The resource footprint that
//! feeds the scheduler reservation (`compose::ResourceProfile`) is extracted from
//! the implementation's digest-pinned resource profile document.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::applet_verbs::{Selector, Verb};
use crate::compose::{OwnerUid, ResourceProfile};
use crate::params::{ParamSpec, ParamValue};

fn default_role() -> String {
    "service".to_string()
}

// ============================================================================
// Manifest types
// ============================================================================

/// A `sha256:<hex>` content reference.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DigestRef {
    pub digest: String,
}

impl DigestRef {
    /// True when the digest is a well-formed `sha256:<64 lowercase hex>`.
    pub fn is_well_formed(&self) -> bool {
        is_sha256(&self.digest)
    }
}

/// A typed capability the workload imports from the system substrate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Import {
    pub name: String,
    pub contract: String,
    pub version: u32,
}

/// A named network endpoint the workload exports.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Export {
    pub name: String,
    pub protocol: String,
    pub port: u16,
}

/// Aggregate health/lifecycle signal names declared by the contract.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Health {
    pub readiness: String,
    pub liveness: String,
}

/// Update/drain policy. `state_policy` is `preserve-compatible` (carry module
/// state across an update when its state-schema digest is unchanged) or
/// `discard` (start the new generation from empty state).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdatePolicy {
    pub drain_timeout_ms: u32,
    pub state_policy: String,
}

/// The portable, target-independent workload contract.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Contract {
    #[serde(default)]
    pub imports: Vec<Import>,
    #[serde(default)]
    pub exports: Vec<Export>,
    pub config_schema: DigestRef,
    pub health: Health,
    pub update: UpdatePolicy,
}

/// Target selector for one implementation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Target {
    /// Silicon or host token from the closed set of target families, never
    /// a board id.
    pub family: String,
    pub architecture: String,
    pub fluxor_abi: u32,
}

/// A module referenced by an implementation graph.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModuleRef {
    pub name: String,
    pub digest: String,
}

/// A build-step stack an implementation pins (`buildStacks`): the stack a
/// build step of its graph (`assets:` `build: "@<binding>"`) composes
/// around, carried as the document [`build_stack_file`] names beside the
/// graph, its digest the document's bytes. Its modules are among the
/// implementation's `modules`. A launch composes the step from this
/// document, never from the installing project's `[uses.stacks]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildStackRef {
    /// The bound name the graph's build steps name (`@<binding>`).
    pub binding: String,
    /// The stack's own name (`stack:`).
    pub stack: String,
    pub digest: String,
}

/// The document a package carries the build-step stack bound to `binding`
/// as, in its target directory and as the layer of the stored package.
pub fn build_stack_file(binding: &str) -> String {
    format!("stack.{binding}.yaml")
}

/// The bound name (`@<name>`) of the stack that serves a document root over
/// HTTP: what a scenario's host includes, and what a page pins. A project
/// binds it under `[uses.stacks]`; the interface the stack meets is
/// `docs/architecture/wasm_browser_host.md` § Serving: params `port`
/// (integer) and `root` (string, an absolute directory), exports `net_in` /
/// `net_out` (`NetProto`).
pub const FILE_SERVER: &str = "file_server";

/// The directory, beside an implementation's `modules/`, a package carries a
/// page's [`PageHost`] modules in. One name may be a module of both, built
/// for each side.
pub const PAGE_HOST_MODULES: &str = "host-modules";

/// An asset a page carries as a file (`assets`): what a build step of its
/// graph wrote when the package was emitted, in the file [`asset_file`]
/// names, its digest the file's bytes. The graph names the file by that
/// path, relative to itself.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssetRef {
    /// The asset's name (`${asset:<name>}`).
    pub name: String,
    pub digest: String,
}

/// The file a package carries asset `name` of implementation `index` as,
/// beside that implementation's graph and as a layer of the stored package.
pub fn asset_file(index: usize, name: &str) -> String {
    format!("{ASSET_DIR_PREFIX}{index}/{name}")
}

/// What the name of a directory of [`asset_file`]s starts with.
pub const ASSET_DIR_PREFIX: &str = "assets.";

/// What serves a page where it is launched (`pageHost`). A page is an
/// implementation whose graph runs in a browser: its `modules` are the
/// browser's, and a launch bundles them, then runs this process host's
/// runtime on the file server the package pins (`buildStacks`, bound to
/// [`FILE_SERVER`]), whose own modules, built for this host, are here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PageHost {
    pub target: Target,
    #[serde(default)]
    pub modules: Vec<ModuleRef>,
}

/// One bridge between an OCI-backed node's proxy port and a container endpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InterfaceBinding {
    pub proxy_port: String,
    pub kind: String,
    pub container_port: u16,
}

/// A process-host OCI-backed graph node. `execution_class` is `external-hosted`;
/// `image` must be digest-pinned.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExternalNode {
    pub module: String,
    pub executor: String,
    pub execution_class: String,
    pub image: String,
    #[serde(default)]
    pub interface_bindings: Vec<InterfaceBinding>,
}

/// Wiring of the contract onto an implementation's graph. Keys are contract
/// names (imports/exports) or signal names (health); values are graph targets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bindings {
    #[serde(default)]
    pub imports: BTreeMap<String, String>,
    #[serde(default)]
    pub exports: BTreeMap<String, String>,
    #[serde(default)]
    pub health: BTreeMap<String, String>,
}

/// One target-specific implementation of the workload contract.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Implementation {
    pub target: Target,
    pub graph: DigestRef,
    #[serde(default)]
    pub modules: Vec<ModuleRef>,
    pub resources: DigestRef,
    #[serde(default)]
    pub external_nodes: Vec<ExternalNode>,
    pub bindings: Bindings,
    /// The verb this implementation serves, in a verb package
    /// ([`crate::applet_verbs`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verb: Option<String>,
    /// The values of its verb's selecting options it is chosen for; a key
    /// it omits matches any value.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub when: BTreeMap<String, ParamValue>,
    /// The params its graph declares, by name, in a verb package: each is
    /// declared in the manifest's `params`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub params: Vec<String>,
    /// The build-step stacks its graph's `assets:` name, one per binding;
    /// a page's file server ([`FILE_SERVER`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub build_stacks: Vec<BuildStackRef>,
    /// What serves it, when it is a page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_host: Option<PageHost>,
    /// The built assets a page carries, in the order its graph declares them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assets: Vec<AssetRef>,
}

impl Implementation {
    /// Every module it pins: its graph's, then what serves it.
    pub fn pinned_modules(&self) -> impl Iterator<Item = &ModuleRef> {
        self.modules
            .iter()
            .chain(self.page_host.iter().flat_map(|h| &h.modules))
    }
}

/// A parsed workload package manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkloadManifest {
    pub schema_version: u32,
    pub name: String,
    pub version: String,
    /// `service` (a long-running graph with the health/update contract) or
    /// `cli` (an applet: argv in, stdout and an exit code out).
    #[serde(default = "default_role")]
    pub role: String,
    pub contract: Contract,
    #[serde(default)]
    pub implementations: Vec<Implementation>,
    /// A service's run-time parameters: its process host graph's `params:`. The
    /// shipped graph names them as `${param:<name>}`; its digest is the
    /// unrendered graph's, and a run substitutes values checked against this
    /// schema ([`crate::params`]). A verb package carries here every param
    /// its graphs declare, one declaration per name, which its options
    /// bind; a `cli` package without verbs declares none.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<String, ParamSpec>,
    /// An applet's verbs ([`crate::applet_verbs`]): its argv's first token
    /// picks one, and its options become the chosen graph's params.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verbs: Vec<Verb>,
    /// The verb an argv whose first token names none runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_verb: Option<String>,
    /// The host commands the package's modules run through the node's
    /// command runner: the source manifest's `[host_process] allow`. A
    /// launch gives the runtime exactly this list; a package without it
    /// runs none.
    #[serde(default, skip_serializing_if = "HostProcess::is_empty")]
    pub host_process: HostProcess,
}

/// What a package may run on its host (`hostProcess`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostProcess {
    /// Bare command names ([`is_host_command`]), each once.
    #[serde(default)]
    pub allow: Vec<String>,
}

impl HostProcess {
    pub fn is_empty(&self) -> bool {
        self.allow.is_empty()
    }
}

/// Is `name` a host command a package may name: a bare executable name the
/// host finds on its `PATH` — an ASCII letter or digit, then letters,
/// digits, `.`, `_`, `+` or `-`, at most 64 bytes. A path is not one: where
/// a tool lies is the host's, which a package cannot know.
pub fn is_host_command(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_alphanumeric())
        && name.len() <= 64
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}

/// What is wrong with a host-command allowlist: each entry that is not a
/// command name, and each named twice.
pub fn host_command_errors(allow: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for (i, name) in allow.iter().enumerate() {
        if !is_host_command(name) {
            out.push(format!(
                "'{name}' is not a command name (a bare name the host finds on its PATH: \
                 ASCII letters, digits, '.', '_', '+' or '-', starting with a letter or digit, \
                 at most 64 bytes)"
            ));
        } else if allow[..i].contains(name) {
            out.push(format!("'{name}' is named twice"));
        }
    }
    out
}

/// The resource-footprint document referenced by an implementation's
/// `resources` digest (`application/vnd.nanocloud.fluxor.resources.v1+json`).
/// The build tool emits it: module and edge counts and the state size are
/// derived from the graph and its built modules, and the capacities are the
/// source manifest's `[resources]` declarations. The numbers are what the
/// scheduler reserves.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceProfileDoc {
    pub modules: u16,
    pub edges: u16,
    pub state_bytes: u32,
    pub buffer_bytes: u32,
    #[serde(default)]
    pub endpoints: u16,
    #[serde(default)]
    pub domains: u8,
    /// Per-module state-schema digests. An update compares them per module to
    /// classify the change: an unchanged digest lets `preserve-compatible`
    /// carry that module's state forward, a changed one forces it discarded.
    #[serde(default)]
    pub state_schemas: BTreeMap<String, String>,
}

impl ResourceProfileDoc {
    /// Project to the scheduler-reservation footprint consumed by `compose`.
    pub fn to_compose(&self) -> ResourceProfile {
        ResourceProfile {
            modules: self.modules,
            edges: self.edges,
            state_bytes: self.state_bytes,
            buffer_bytes: self.buffer_bytes,
            endpoints: self.endpoints,
            domains: self.domains,
        }
    }
}

// ============================================================================
// Parsing
// ============================================================================

/// Parse a workload manifest from JSON bytes.
pub fn parse_manifest(json: &str) -> Result<WorkloadManifest, String> {
    serde_json::from_str(json).map_err(|e| format!("manifest parse error: {e}"))
}

/// Parse a resource-profile document from JSON bytes.
pub fn parse_resource_profile(json: &str) -> Result<ResourceProfileDoc, String> {
    serde_json::from_str(json).map_err(|e| format!("resource profile parse error: {e}"))
}

// ============================================================================
// Validation
// ============================================================================

/// Outcome of validating a manifest: a list of human-readable problems, each
/// naming the exact offending field path (e.g. `implementations[0].graph.digest`)
/// rather than a summary, so the author can go straight to the field.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidationReport {
    pub errors: Vec<String>,
}

impl ValidationReport {
    pub fn is_ok(&self) -> bool {
        self.errors.is_empty()
    }
    fn push(&mut self, msg: impl Into<String>) {
        self.errors.push(msg.into());
    }
}

/// Is `name` a workload name: an ASCII letter or digit, then letters,
/// digits, `.`, `_` or `-`, at most 64 bytes. A name becomes a path
/// component (`target/fluxor/<name>/`, `target/fluxor/packages/<name>/`) and
/// an OCI tag, so it can hold no separator and cannot be `.` or `..`.
pub fn is_workload_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_alphanumeric())
        && name.len() <= 64
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Is `name` a module name: an ASCII letter or digit, then letters, digits,
/// `_` or `-`, at most 64 bytes. A package names its modules in
/// `workload.json`, and the name becomes a file name (`<name>.fmod`) wherever
/// the package is materialised, so it can hold no separator or `.`.
pub fn is_module_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_alphanumeric())
        && name.len() <= 64
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn is_sha256(s: &str) -> bool {
    match s.strip_prefix("sha256:") {
        Some(hex) => hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        None => false,
    }
}

/// An OCI image reference is digest-pinned when it carries an `@sha256:<hex>`.
fn is_digest_pinned_image(image: &str) -> bool {
    match image.split_once('@') {
        Some((_, digest)) => is_sha256(digest),
        None => false,
    }
}

/// Validate a manifest against the contract rules: `schemaVersion` is 1 and the
/// name a [`is_workload_name`]; `role` is `service` or `cli`, a service's
/// parameter schema is well-formed and a `cli` declares none; every digest
/// field is a well-formed `sha256:<64 hex>`; both health signals are non-empty and bound in every implementation; every
/// declared import and export is bound exactly once per implementation, with no
/// binding that matches no declaration; `statePolicy` is one of the two known
/// values; at least one implementation exists; and every OCI-backed external
/// node is `external-hosted`, digest-pinned, and bridges only declared exports
/// over a known bridge kind. Returns a report; empty `errors` means valid.
pub fn validate(m: &WorkloadManifest) -> ValidationReport {
    let mut r = ValidationReport::default();

    if m.schema_version != 1 {
        r.push(format!(
            "schemaVersion: unsupported value {} (expected 1)",
            m.schema_version
        ));
    }
    if !is_workload_name(&m.name) {
        r.push(format!(
            "name: '{}' is not a workload name (ASCII letters, digits, '.', '_' or '-', \
             starting with a letter or digit, at most 64 bytes)",
            m.name
        ));
    }
    match m.role.as_str() {
        "service" => {
            for e in crate::params::validate_schema(&m.params) {
                r.push(format!("params: {e}"));
            }
        }
        "cli" if !m.params.is_empty() && m.verbs.is_empty() => {
            r.push("params: a cli applet takes argv; parameters belong to services");
        }
        "cli" => {
            for e in crate::params::validate_schema(&m.params) {
                r.push(format!("params: {e}"));
            }
        }
        other => r.push(format!("role: unsupported '{other}' (service | cli)")),
    }
    if !m.contract.config_schema.is_well_formed() {
        r.push("contract.configSchema.digest: not a sha256: digest");
    }
    if m.contract.health.readiness.trim().is_empty() {
        r.push("contract.health.readiness: must not be empty");
    }
    if m.contract.health.liveness.trim().is_empty() {
        r.push("contract.health.liveness: must not be empty");
    }
    match m.contract.update.state_policy.as_str() {
        "preserve-compatible" | "discard" => {}
        other => r.push(format!(
            "contract.update.statePolicy: unsupported '{other}' (preserve-compatible | discard)"
        )),
    }
    if m.implementations.is_empty() {
        r.push("implementations: at least one is required");
    }
    for e in host_command_errors(&m.host_process.allow) {
        r.push(format!("hostProcess.allow: {e}"));
    }
    validate_verbs(m, &mut r);

    for (i, imp) in m.implementations.iter().enumerate() {
        validate_implementation(m, imp, i, &mut r);
    }
    r
}

/// The verb rules ([`crate::applet_verbs::validate`]) and, in a verb
/// package, the binding of every implementation's declared params by its
/// verb's options ([`crate::applet_verbs::bind_params`]), each declared in
/// `params` and the union of them all being `params`.
fn validate_verbs(m: &WorkloadManifest, r: &mut ValidationReport) {
    let selectors: Vec<Selector<'_>> = m
        .implementations
        .iter()
        .enumerate()
        .map(|(i, imp)| Selector {
            label: format!("implementations[{i}]"),
            target: format!(
                "{}/{}/{}",
                imp.target.family, imp.target.architecture, imp.target.fluxor_abi
            ),
            process: true,
            page: imp.page_host.is_some(),
            verb: imp.verb.as_deref(),
            when: &imp.when,
        })
        .collect();
    for e in crate::applet_verbs::validate(&m.role, m.default_verb.as_deref(), &m.verbs, &selectors)
    {
        r.push(format!("verbs: {e}"));
    }
    if m.verbs.is_empty() {
        for (i, imp) in m.implementations.iter().enumerate() {
            if !imp.params.is_empty() {
                r.push(format!(
                    "implementations[{i}].params: only a verb package's implementations name \
                     their params"
                ));
            }
        }
        return;
    }
    let mut declared: Vec<BTreeMap<String, ParamSpec>> = Vec::new();
    for (i, imp) in m.implementations.iter().enumerate() {
        let mut d = BTreeMap::new();
        for name in &imp.params {
            match m.params.get(name) {
                Some(spec) => {
                    d.insert(name.clone(), spec.clone());
                }
                None => r.push(format!(
                    "implementations[{i}].params: '{name}' is not declared in params"
                )),
            }
        }
        declared.push(d);
    }
    let graphs: Vec<(&str, &BTreeMap<String, ParamSpec>)> = m
        .implementations
        .iter()
        .zip(&declared)
        .filter_map(|(imp, d)| imp.verb.as_deref().map(|v| (v, d)))
        .collect();
    match crate::applet_verbs::bind_params(&m.verbs, &graphs) {
        Ok(all) => {
            for name in m.params.keys().filter(|n| !all.contains_key(*n)) {
                r.push(format!(
                    "params: '{name}' is declared by no implementation's graph"
                ));
            }
        }
        Err(errors) => {
            for e in errors {
                r.push(format!("verbs: {e}"));
            }
        }
    }
}

/// The graph and resource-profile file names implementation `index` of `m`
/// is carried under in its target's directory: `graph.yaml` and
/// `resources.json` when it is the only implementation of its target, else
/// `graph.<index>.yaml` and `resources.<index>.json`. A page's are always
/// numbered: the store carries them beside a process host's.
pub fn implementation_files(m: &WorkloadManifest, index: usize) -> (String, String) {
    let imp = &m.implementations[index];
    let alone = m
        .implementations
        .iter()
        .filter(|i| i.target == imp.target)
        .count()
        == 1;
    if alone && imp.page_host.is_none() {
        ("graph.yaml".into(), "resources.json".into())
    } else {
        (
            format!("graph.{index}.yaml"),
            format!("resources.{index}.json"),
        )
    }
}

/// Each of `modules` has a module name and a digest.
fn validate_modules(at: &str, modules: &[ModuleRef], r: &mut ValidationReport) {
    for (j, md) in modules.iter().enumerate() {
        if !is_module_name(&md.name) {
            r.push(format!(
                "{at}[{j}]: name {:?} is not a module name (letters, digits, `_`, `-`; at most 64)",
                md.name
            ));
        }
        if !is_sha256(&md.digest) {
            r.push(format!("{at}[{j}] ({}): digest not sha256:", md.name));
        }
    }
}

/// A page is a browser's implementation of a verb, served by a process host
/// with the one stack it pins, its file server.
fn validate_page(at: &str, imp: &Implementation, host: &PageHost, r: &mut ValidationReport) {
    if imp.target.family != crate::target::PAGE_FAMILY {
        r.push(format!(
            "{at}: a '{}' implementation is no page (only a '{}' one is served to a browser)",
            imp.target.family,
            crate::target::PAGE_FAMILY
        ));
    }
    if imp.verb.is_none() {
        r.push(format!("{at}: a page names the verb it serves"));
    }
    if !crate::target::is_process_family(&host.target.family) {
        r.push(format!(
            "{at}.target: '{}' is no process host",
            host.target.family
        ));
    }
    if !matches!(imp.build_stacks.as_slice(), [one] if one.binding == FILE_SERVER) {
        r.push(format!(
            "{at}: a page pins one stack in buildStacks, bound to `{FILE_SERVER}`"
        ));
    }
    validate_modules(&format!("{at}.modules"), &host.modules, r);
}

fn validate_implementation(
    m: &WorkloadManifest,
    imp: &Implementation,
    idx: usize,
    r: &mut ValidationReport,
) {
    let p = format!("implementations[{idx}]");

    if !imp.graph.is_well_formed() {
        r.push(format!("{p}.graph.digest: not a sha256: digest"));
    }
    if !imp.resources.is_well_formed() {
        r.push(format!("{p}.resources.digest: not a sha256: digest"));
    }
    validate_modules(&format!("{p}.modules"), &imp.modules, r);
    if let Some(host) = &imp.page_host {
        validate_page(&format!("{p}.pageHost"), imp, host, r);
    }

    for (j, bs) in imp.build_stacks.iter().enumerate() {
        let at = format!("{p}.buildStacks[{j}] (@{})", bs.binding);
        if !crate::stack::is_stack_name(&bs.binding) {
            r.push(format!("{at}: binding is not a stack name"));
        }
        if !crate::stack::is_stack_name(&bs.stack) {
            r.push(format!("{at}: stack {:?} is not a stack name", bs.stack));
        }
        if !is_sha256(&bs.digest) {
            r.push(format!("{at}: digest not sha256:"));
        }
        if imp.build_stacks[..j]
            .iter()
            .any(|o| o.binding == bs.binding)
        {
            r.push(format!("{at}: the binding is pinned twice"));
        }
    }

    if !imp.assets.is_empty() && imp.page_host.is_none() {
        r.push(format!(
            "{p}.assets: only a page carries its assets as files; a process host's are built at \
             launch"
        ));
    }
    for (j, a) in imp.assets.iter().enumerate() {
        let at = format!("{p}.assets[{j}]");
        if let Err(e) = crate::build_step::check_asset_name(&a.name) {
            r.push(format!("{at}: {e}"));
        }
        if !is_sha256(&a.digest) {
            r.push(format!("{at} ({}): digest not sha256:", a.name));
        }
        if imp.assets[..j].iter().any(|o| o.name == a.name) {
            r.push(format!("{at}: '{}' is carried twice", a.name));
        }
    }

    // Every required import bound exactly once.
    for imp_decl in &m.contract.imports {
        if !imp.bindings.imports.contains_key(&imp_decl.name) {
            r.push(format!(
                "{p}.bindings.imports: missing binding for required import '{}'",
                imp_decl.name
            ));
        }
    }
    for key in imp.bindings.imports.keys() {
        if !m.contract.imports.iter().any(|i| &i.name == key) {
            r.push(format!(
                "{p}.bindings.imports: '{key}' does not match any contract import"
            ));
        }
    }

    // Every export bound exactly once.
    for exp in &m.contract.exports {
        if !imp.bindings.exports.contains_key(&exp.name) {
            r.push(format!(
                "{p}.bindings.exports: missing binding for export '{}'",
                exp.name
            ));
        }
    }
    for key in imp.bindings.exports.keys() {
        if !m.contract.exports.iter().any(|e| &e.name == key) {
            r.push(format!(
                "{p}.bindings.exports: '{key}' does not match any contract export"
            ));
        }
    }

    // Both health signals bound.
    for sig in [&m.contract.health.readiness, &m.contract.health.liveness] {
        if !imp.bindings.health.contains_key(sig) {
            r.push(format!(
                "{p}.bindings.health: missing binding for health signal '{sig}'"
            ));
        }
    }

    // External nodes: digest-pinned image, external-hosted class, and every
    // interface binding's proxy port must be a declared contract export.
    for (k, en) in imp.external_nodes.iter().enumerate() {
        let ep = format!("{p}.externalNodes[{k}] ({})", en.module);
        if en.execution_class != "external-hosted" {
            r.push(format!(
                "{ep}.executionClass: must be 'external-hosted', got '{}'",
                en.execution_class
            ));
        }
        if !is_digest_pinned_image(&en.image) {
            r.push(format!(
                "{ep}.image: must be digest-pinned (…@sha256:<hex>), got '{}'",
                en.image
            ));
        }
        for (b, ib) in en.interface_bindings.iter().enumerate() {
            if !m.contract.exports.iter().any(|e| e.name == ib.proxy_port) {
                r.push(format!(
                    "{ep}.interfaceBindings[{b}].proxyPort: '{}' is not a declared contract export",
                    ib.proxy_port
                ));
            }
            match ib.kind.as_str() {
                "tcp" | "udp" | "unix" | "stdio" => {}
                other => r.push(format!(
                    "{ep}.interfaceBindings[{b}].kind: unsupported bridge kind '{other}'"
                )),
            }
        }
    }
}

// ============================================================================
// Target selection: an implementation is chosen by exact match on the full
// target triple, never by fallback or nearest fit
// ============================================================================

/// Select the implementation matching `(family, architecture, fluxor_abi)`.
pub fn select_implementation<'a>(
    m: &'a WorkloadManifest,
    family: &str,
    architecture: &str,
    fluxor_abi: u32,
) -> Option<&'a Implementation> {
    m.implementations.iter().find(|imp| {
        imp.target.family == family
            && imp.target.architecture == architecture
            && imp.target.fluxor_abi == fluxor_abi
    })
}

/// The implementation a launch on this machine selects: the one for the
/// build host's `[target] family` and module ABI at Fluxor ABI 1
/// (`crate::target::build_host`). The refusal names what was looked for.
pub fn select_for_build_host(m: &WorkloadManifest) -> Result<&Implementation, String> {
    let i = build_host_implementations(m)?[0];
    Ok(&m.implementations[i])
}

/// The indexes of every implementation of `m` for this machine's process
/// host, in declaration order. The refusal names what was looked for.
pub fn build_host_implementations(m: &WorkloadManifest) -> Result<Vec<usize>, String> {
    for_build_host(m, |imp| &imp.target)
}

/// The indexes of every implementation of `m` a launch on this machine can
/// run, in declaration order: those its process host runs, and the pages
/// that host serves. What a verb package's argv chooses among.
pub fn launchable_implementations(m: &WorkloadManifest) -> Result<Vec<usize>, String> {
    for_build_host(m, |imp| {
        imp.page_host.as_ref().map_or(&imp.target, |h| &h.target)
    })
}

/// The indexes of the implementations whose `target` is this machine's
/// process host.
fn for_build_host(
    m: &WorkloadManifest,
    target: impl Fn(&Implementation) -> &Target,
) -> Result<Vec<usize>, String> {
    let host = crate::target::build_host().map_err(|e| e.to_string())?;
    let family = host.str("target", "family").unwrap_or(host.name);
    let abi = host.str("target", "module_abi").unwrap_or_default();
    let found: Vec<usize> = m
        .implementations
        .iter()
        .enumerate()
        .filter(|(_, imp)| {
            let t = target(imp);
            t.family == family && t.architecture == abi && t.fluxor_abi == 1
        })
        .map(|(i, _)| i)
        .collect();
    if found.is_empty() {
        return Err(format!(
            "workload package '{}' has no {family}/{abi}/abi-1 implementation",
            m.name
        ));
    }
    Ok(found)
}

// ============================================================================
// Deterministic subgraph namespacing: each workload's modules are qualified into a
// per-workload namespace before they join the single device graph
// ============================================================================

/// Qualify a workload-local module name into its globally-unique composed-graph name
/// `workload/<namespace>/<owner-uid-hex>/<module>`. Deterministic and collision-free
/// across workloads (the owner uid disambiguates), so two workloads can declare a module of
/// the same local name without clashing in the composed device graph.
pub fn qualify_module(namespace: &str, owner_uid: &OwnerUid, module: &str) -> String {
    use std::fmt::Write;
    let mut hex = String::with_capacity(32);
    for b in owner_uid {
        let _ = write!(hex, "{b:02x}");
    }
    format!("workload/{namespace}/{hex}/{module}")
}

/// Qualify every module in an implementation, in manifest-declaration order
/// (deterministic — the order feeds the composition layout).
pub fn qualify_implementation_modules(
    namespace: &str,
    owner_uid: &OwnerUid,
    imp: &Implementation,
) -> Vec<String> {
    imp.modules
        .iter()
        .map(|m| qualify_module(namespace, owner_uid, &m.name))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A Quantum-shaped package exercising the full manifest shape (digests are
    /// synthetic but valid 64-hex; the process host impl carries an OCI-backed broker
    /// node).
    fn quantum_manifest_json() -> String {
        let d = format!("sha256:{}", "ab".repeat(32)); // 64 hex
        let host_family = crate::test_host::family();
        format!(
            r#"{{
  "schemaVersion": 1,
  "name": "quantum",
  "version": "1.0.0",
  "contract": {{
    "imports": [
      {{ "name": "network", "contract": "network.ethernet", "version": 1 }},
      {{ "name": "keyVault", "contract": "key.vault", "version": 1 }}
    ],
    "exports": [ {{ "name": "mqtt", "protocol": "tcp", "port": 1883 }} ],
    "configSchema": {{ "digest": "{d}" }},
    "health": {{ "readiness": "quantum.ready", "liveness": "quantum.progress" }},
    "update": {{ "drainTimeoutMs": 30000, "statePolicy": "preserve-compatible" }}
  }},
  "implementations": [
    {{
      "target": {{ "family": "bcm2712", "architecture": "aarch64", "fluxorAbi": 1 }},
      "graph": {{ "digest": "{d}" }},
      "modules": [ {{ "name": "protocol_router", "digest": "{d}" }} ],
      "resources": {{ "digest": "{d}" }},
      "bindings": {{
        "imports": {{ "network": "platform.net0", "keyVault": "platform.keys" }},
        "exports": {{ "mqtt": "protocol_router.mqtt" }},
        "health": {{ "quantum.ready": "protocol_router.ready", "quantum.progress": "protocol_router.progress" }}
      }}
    }},
    {{
      "target": {{ "family": "{host_family}", "architecture": "aarch64", "fluxorAbi": 1 }},
      "graph": {{ "digest": "{d}" }},
      "modules": [ {{ "name": "protocol_router", "digest": "{d}" }} ],
      "resources": {{ "digest": "{d}" }},
      "externalNodes": [
        {{
          "module": "broker",
          "executor": "{host_family}.oci",
          "executionClass": "external-hosted",
          "image": "registry.example/broker@{d}",
          "interfaceBindings": [ {{ "proxyPort": "mqtt", "kind": "tcp", "containerPort": 1883 }} ]
        }}
      ],
      "bindings": {{
        "imports": {{ "network": "platform.net0", "keyVault": "platform.keys" }},
        "exports": {{ "mqtt": "broker.mqtt" }},
        "health": {{ "quantum.ready": "broker.ready", "quantum.progress": "broker.progress" }}
      }}
    }}
  ]
}}"#
        )
    }

    #[test]
    fn quantum_package_parses_and_validates() {
        let m = parse_manifest(&quantum_manifest_json()).expect("parse");
        assert_eq!(m.name, "quantum");
        assert_eq!(m.implementations.len(), 2);
        let report = validate(&m);
        assert!(report.is_ok(), "expected valid, got {:?}", report.errors);
    }

    #[test]
    fn round_trips_through_json() {
        let m = parse_manifest(&quantum_manifest_json()).unwrap();
        let json = serde_json::to_string(&m).unwrap();
        let m2 = parse_manifest(&json).unwrap();
        assert_eq!(m, m2);
    }

    #[test]
    fn host_commands_are_omitted_when_none_and_checked_when_some() {
        let mut m = parse_manifest(&quantum_manifest_json()).unwrap();
        assert!(m.host_process.is_empty());
        let json = serde_json::to_string(&m).unwrap();
        assert!(!json.contains("hostProcess"), "{json}");

        m.host_process.allow = vec!["find".into(), "git".into()];
        let json = serde_json::to_string(&m).unwrap();
        assert!(
            json.contains(r#""hostProcess":{"allow":["find","git"]}"#),
            "{json}"
        );
        assert_eq!(parse_manifest(&json).unwrap(), m);
        assert!(validate(&m).is_ok());

        m.host_process.allow = vec!["/bin/sh".into(), "git".into(), "git".into()];
        let errors = validate(&m).errors;
        assert_eq!(errors.len(), 2, "{errors:?}");
        assert!(
            errors[0].contains("'/bin/sh' is not a command name"),
            "{errors:?}"
        );
        assert!(errors[1].contains("'git' is named twice"), "{errors:?}");
    }

    #[test]
    fn target_selection_picks_the_right_impl() {
        let m = parse_manifest(&quantum_manifest_json()).unwrap();
        let bcm = select_implementation(&m, "bcm2712", "aarch64", 1).unwrap();
        assert!(bcm.external_nodes.is_empty());
        let hosted = select_implementation(&m, crate::test_host::family(), "aarch64", 1).unwrap();
        assert_eq!(hosted.external_nodes.len(), 1);
        assert!(select_implementation(&m, "rp2350", "thumbv8m", 1).is_none());
    }

    /// A verb package: what its `workload.json` carries, and how a CLI that
    /// predates verbs reads it. Such a CLI ignores the fields it does not
    /// know, which leaves a `cli` package with params, and that it has
    /// always refused: the package fails closed instead of running its
    /// first graph.
    #[test]
    fn a_verb_package_validates_and_fails_closed_without_verbs() {
        let mut m = parse_manifest(&quantum_manifest_json()).unwrap();
        m.role = "cli".into();
        m.contract.imports.clear();
        m.contract.exports.clear();
        let host = m.implementations[1].target.clone();
        for imp in &mut m.implementations {
            imp.bindings.imports.clear();
            imp.bindings.exports.clear();
            imp.external_nodes.clear();
            imp.target = host.clone();
        }
        let verbs = r#"[
            {"name": "convert", "options": [
                {"long": "format", "type": "string", "values": ["mp4", "mkv"], "default": "mp4", "selects": true},
                {"long": "crf", "type": "integer", "default": 23, "min": 0, "max": 51, "param": "quality"}
            ]}
        ]"#;
        m.verbs = serde_json::from_str(verbs).unwrap();
        m.default_verb = Some("convert".into());
        m.params = serde_json::from_str(
            r#"{"quality": {"type": "integer", "default": 23, "min": 0, "max": 51}}"#,
        )
        .unwrap();
        for (imp, format) in m.implementations.iter_mut().zip(["mp4", "mkv"]) {
            imp.verb = Some("convert".into());
            imp.when = [("format".to_string(), ParamValue::String(format.into()))].into();
            imp.params = vec!["quality".into()];
        }
        let report = validate(&m);
        assert!(report.is_ok(), "{:?}", report.errors);
        assert_eq!(
            implementation_files(&m, 1),
            ("graph.1.yaml".to_string(), "resources.1.json".to_string())
        );

        // Read as a CLI without verbs reads it.
        let mut json: serde_json::Value = serde_json::to_value(&m).unwrap();
        json.as_object_mut().unwrap().remove("verbs");
        json.as_object_mut().unwrap().remove("defaultVerb");
        for imp in json["implementations"].as_array_mut().unwrap() {
            for k in ["verb", "when", "params"] {
                imp.as_object_mut().unwrap().remove(k);
            }
        }
        let old = parse_manifest(&json.to_string()).unwrap();
        let errors = validate(&old).errors.join("\n");
        assert!(errors.contains("a cli applet takes argv"), "{errors}");

        // Overlapping selections, an unbound param, and verbs on a service.
        let mut overlap = m.clone();
        overlap.implementations[1].when.clear();
        assert!(validate(&overlap).errors.join("\n").contains("overlap"));
        let mut unbound = m.clone();
        unbound.implementations[0].params.push("ghost".into());
        assert!(validate(&unbound)
            .errors
            .join("\n")
            .contains("'ghost' is not declared in params"));
        let mut service = m.clone();
        service.role = "service".into();
        assert!(validate(&service)
            .errors
            .join("\n")
            .contains("verbs are an applet's"));
    }

    /// The Quantum package as an applet of two verbs: `serve`, a page this
    /// machine's process host serves, and `dump`, that host's own graph.
    fn page_manifest() -> WorkloadManifest {
        let mut m = parse_manifest(&quantum_manifest_json()).unwrap();
        m.role = "cli".into();
        m.contract.imports.clear();
        m.contract.exports.clear();
        for imp in &mut m.implementations {
            imp.bindings.imports.clear();
            imp.bindings.exports.clear();
            imp.external_nodes.clear();
        }
        let host = m.implementations[1].target.clone();
        m.verbs = serde_json::from_str(r#"[{"name": "serve"}, {"name": "dump"}]"#).unwrap();
        m.implementations[1].verb = Some("dump".into());
        let digest = m.implementations[0].graph.digest.clone();
        let page = &mut m.implementations[0];
        page.verb = Some("serve".into());
        page.target = Target {
            family: crate::target::PAGE_FAMILY.into(),
            architecture: "wasm32".into(),
            fluxor_abi: 1,
        };
        page.build_stacks = vec![BuildStackRef {
            binding: FILE_SERVER.into(),
            stack: "web_files".into(),
            digest: digest.clone(),
        }];
        page.page_host = Some(PageHost {
            target: host,
            modules: vec![ModuleRef {
                name: "http".into(),
                digest,
            }],
        });
        m
    }

    /// A page is what a launch on its host serves: chosen among like that
    /// host's own graphs, and never one of the graphs a node runs.
    #[test]
    fn a_page_is_launched_where_its_host_is() {
        let m = page_manifest();
        let report = validate(&m);
        assert!(report.is_ok(), "{:?}", report.errors);
        assert_eq!(
            parse_manifest(&serde_json::to_string(&m).unwrap()).unwrap(),
            m
        );
        if crate::target::build_host().is_ok() {
            assert_eq!(launchable_implementations(&m).unwrap(), [0, 1]);
            assert_eq!(build_host_implementations(&m).unwrap(), [1]);
            let mut pages = m.clone();
            pages.implementations.truncate(1);
            assert_eq!(launchable_implementations(&pages).unwrap(), [0]);
            assert!(build_host_implementations(&pages).is_err());
        }
        // Numbered though each is its target's only one: the store keeps
        // them side by side.
        assert_eq!(implementation_files(&m, 0).0, "graph.0.yaml");
        assert_eq!(implementation_files(&m, 1).0, "graph.yaml");
        let pinned: Vec<&str> = m.implementations[0]
            .pinned_modules()
            .map(|r| r.name.as_str())
            .collect();
        assert_eq!(pinned, ["protocol_router", "http"]);
    }

    /// What a page's steps built it carries as files, one path segment
    /// each, in a directory of its implementation's; nothing else does.
    #[test]
    fn a_page_carries_its_built_assets_as_files() {
        let digest = format!("sha256:{}", "ab".repeat(32));
        let with = |index: usize, names: &[&str], digest: &str| {
            let mut m = page_manifest();
            m.implementations[index].assets = names
                .iter()
                .map(|n| AssetRef {
                    name: (*n).into(),
                    digest: digest.into(),
                })
                .collect();
            m
        };
        let m = with(0, &["page.doc", "face.gpk.0"], &digest);
        assert!(validate(&m).is_ok(), "{:?}", validate(&m).errors);
        assert_eq!(
            parse_manifest(&serde_json::to_string(&m).unwrap()).unwrap(),
            m
        );
        assert_eq!(asset_file(0, "page.doc"), "assets.0/page.doc");
        for (m, want) in [
            (
                with(1, &["page.doc"], &digest),
                "implementations[1].assets: only a page",
            ),
            (with(0, &["../page.doc"], &digest), "is not an asset name"),
            (with(0, &[".."], &digest), "is not an asset name"),
            (with(0, &["a", "a"], &digest), "'a' is carried twice"),
            (
                with(0, &["a"], "sha256:00"),
                "assets[0] (a): digest not sha256:",
            ),
        ] {
            let e = validate(&m).errors.join("\n");
            assert!(e.contains(want), "{want}: {e}");
        }
        // A package that carries none is the bytes it was.
        assert!(!serde_json::to_string(&page_manifest())
            .unwrap()
            .contains("\"assets\""));
    }

    #[test]
    fn a_page_names_its_verb_its_host_and_its_one_server() {
        let refused = |edit: &dyn Fn(&mut Implementation)| {
            let mut m = page_manifest();
            edit(&mut m.implementations[0]);
            validate(&m).errors.join("\n")
        };
        let e = refused(&|i| i.target.family = crate::test_host::family().into());
        assert!(e.contains("is no page"), "{e}");
        let e = refused(&|i| i.verb = None);
        assert!(e.contains("a page names the verb it serves"), "{e}");
        let e = refused(&|i| i.page_host.as_mut().unwrap().target.family = "rp2350".into());
        assert!(e.contains("'rp2350' is no process host"), "{e}");
        let e = refused(&|i| i.build_stacks.clear());
        assert!(e.contains("one stack in buildStacks"), "{e}");
        let e = refused(&|i| i.build_stacks[0].binding = "baker".into());
        assert!(e.contains("bound to `file_server`"), "{e}");
        let e = refused(&|i| i.page_host.as_mut().unwrap().modules[0].name = "../http".into());
        assert!(
            e.contains("pageHost.modules[0]") && e.contains("is not a module name"),
            "{e}"
        );
    }

    /// A package with one implementation per target keeps its documents'
    /// names and serialises no verb field, so its bytes are what they were.
    #[test]
    fn a_verbless_package_is_unchanged() {
        let m = parse_manifest(&quantum_manifest_json()).unwrap();
        assert_eq!(
            implementation_files(&m, 0),
            ("graph.yaml".to_string(), "resources.json".to_string())
        );
        let json = serde_json::to_string(&m).unwrap();
        for key in ["verbs", "defaultVerb", "\"verb\"", "\"when\"", "\"params\""] {
            assert!(!json.contains(key), "{key}: {json}");
        }
    }

    #[test]
    fn missing_import_binding_is_rejected_with_path() {
        let mut m = parse_manifest(&quantum_manifest_json()).unwrap();
        m.implementations[0].bindings.imports.remove("keyVault");
        let report = validate(&m);
        assert!(!report.is_ok());
        assert!(report
            .errors
            .iter()
            .any(|e| e.contains("implementations[0].bindings.imports") && e.contains("keyVault")));
    }

    #[test]
    fn unsafe_module_names_and_uppercase_digests_are_rejected() {
        let good = quantum_manifest_json();
        for bad in ["../../etc/x", "a/b", "a.b", "", "-x"] {
            let json = good.replace(
                "\"protocol_router\", \"digest\"",
                &format!("\"{bad}\", \"digest\""),
            );
            let m = parse_manifest(&json).unwrap();
            let report = validate(&m);
            assert!(
                report
                    .errors
                    .iter()
                    .any(|e| e.contains("not a module name")),
                "{bad:?}: {:?}",
                report.errors
            );
        }
        let upper = good.replace(&"ab".repeat(32), &"AB".repeat(32));
        let m = parse_manifest(&upper).unwrap();
        assert!(!validate(&m).is_ok());
        assert!(is_module_name("protocol_router") && is_module_name("tls-variant1"));
    }

    #[test]
    fn unpinned_external_image_is_rejected() {
        let mut m = parse_manifest(&quantum_manifest_json()).unwrap();
        m.implementations[1].external_nodes[0].image = "registry.example/broker:latest".into();
        let report = validate(&m);
        assert!(report.errors.iter().any(|e| e.contains("digest-pinned")));
    }

    #[test]
    fn external_proxy_port_must_be_declared_export() {
        let mut m = parse_manifest(&quantum_manifest_json()).unwrap();
        m.implementations[1].external_nodes[0].interface_bindings[0].proxy_port = "amqp".into();
        let report = validate(&m);
        assert!(report
            .errors
            .iter()
            .any(|e| e.contains("proxyPort") && e.contains("amqp")));
    }

    #[test]
    fn bad_state_policy_and_digest_rejected() {
        let mut m = parse_manifest(&quantum_manifest_json()).unwrap();
        m.contract.update.state_policy = "yolo".into();
        m.contract.config_schema.digest = "notadigest".into();
        let report = validate(&m);
        assert!(report.errors.iter().any(|e| e.contains("statePolicy")));
        assert!(report.errors.iter().any(|e| e.contains("configSchema")));
    }

    #[test]
    fn resource_profile_extracts_to_compose() {
        let json = r#"{
            "modules": 12, "edges": 18, "stateBytes": 262144, "bufferBytes": 65536,
            "endpoints": 3, "domains": 1,
            "stateSchemas": { "protocol_router": "sha256:00" }
        }"#;
        let doc = parse_resource_profile(json).expect("parse");
        let rp = doc.to_compose();
        assert_eq!(rp.modules, 12);
        assert_eq!(rp.edges, 18);
        assert_eq!(rp.state_bytes, 262144);
        assert_eq!(rp.buffer_bytes, 65536);
        assert_eq!(rp.endpoints, 3);
        assert_eq!(rp.domains, 1);
    }

    #[test]
    fn module_namespacing_is_deterministic_and_collision_free() {
        let mut uid_a = [0u8; 16];
        uid_a[0] = 0xab;
        let uid_b = [0xcdu8; 16];

        let n1 = qualify_module("default", &uid_a, "protocol_router");
        let n2 = qualify_module("default", &uid_a, "protocol_router");
        assert_eq!(n1, n2, "deterministic");
        assert!(n1.starts_with("workload/default/ab"));
        assert!(n1.ends_with("/protocol_router"));

        // same local name, different workloads → distinct qualified names
        let other = qualify_module("default", &uid_b, "protocol_router");
        assert_ne!(n1, other);

        let m = parse_manifest(&quantum_manifest_json()).unwrap();
        let qualified = qualify_implementation_modules("ns", &uid_a, &m.implementations[0]);
        assert_eq!(qualified.len(), 1);
        assert_eq!(
            qualified[0],
            qualify_module("ns", &uid_a, "protocol_router")
        );
    }
}
