//! Build steps as a graph writes them: the keys one takes, and the inline
//! form, `{ build: "@<name>", from: <path>, params: {…}, output: <export>,
//! timeout_s: <s> }`, that gives a blob param its bytes.
//!
//! A step's stack gives one output per byte export it names, other than the
//! reserved `diagnostics`, `exit` and `requires` ([`RESERVED_EXPORTS`]);
//! `output:` picks the one a step's value is, `output` when unwritten. A
//! step builds from a file or directory, from an earlier asset's output
//! (`from: "${asset:<name>}"`), or from a published output the project pins
//! (`from: "@<project>/<name>:<version>"`, [`crate::data`]), and its params
//! may name earlier assets too.
//!
//! The same keys make a build step of an `assets:` entry, which gives a file
//! a module opens; an inline step gives bytes inside the config. This module
//! reads both, finds the inline ones in a graph and settles where their
//! `from` lies. Running a step, and putting its bytes in the graph, is the
//! CLI's `graph_assets`.
//!
//! A relative `from` is relative to the file the step is written in. A
//! stack's steps are marked with their document's directory as the document
//! is read ([`mark`]), since expanding an include loses it; [`settle`] makes
//! every `from` absolute once the graph's params are rendered.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use serde_json::{json, Map, Value};

use crate::params::MAX_LIST_ITEMS;

/// The key that makes a mapping a build step.
pub const BUILD_KEY: &str = "build";

/// The keys an inline step takes.
const INLINE_KEYS: &[&str] = &[BUILD_KEY, "from", "params", "output", "timeout_s"];

/// The export a step's value is when it names none.
pub const DEFAULT_OUTPUT: &str = "output";

/// Exports of a build-step stack that are no output: what the step says
/// (`diagnostics`), its status (`exit`), and what its outputs need of the
/// engines that run them (`requires`).
pub const RESERVED_EXPORTS: &[&str] = &["diagnostics", "exit", "requires"];

/// The placeholders a step keeps until it runs: an earlier asset's file,
/// and the build's own context (`${build:target}`, `${build:runtime}`).
const STEP_PLACEHOLDERS: &[&str] = &["${asset:", "${build:"];

/// The directory of the stack document a step was written in, recorded on
/// the step between reading the document and [`settle`]. Never written by
/// hand, and never in a graph this crate hands on.
const BASE_KEY: &str = "_from_base";

/// Keys of a module entry whose values name shared or grouped data rather
/// than one param's value.
const SHARED_KEYS: &[&str] = &["preset", "presets", "voices"];

/// A build step's keys, read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spec {
    /// The name the project binds under `[uses.stacks]`.
    pub binding: String,
    /// What it builds from, as written: one path, or each of a list's.
    pub from: Vec<String>,
    /// Whether `from` was written as a list.
    pub list: bool,
    /// The step's own params.
    pub params: BTreeMap<String, Value>,
    /// The export of the step's stack its value is ([`DEFAULT_OUTPUT`]
    /// when unwritten).
    pub output: String,
    /// The wall-clock bound the step states, seconds.
    pub timeout_s: Option<u32>,
}

/// Read the keys of build step `m`, which holds `build:`. The caller checks
/// for keys a step does not take.
pub fn parse(m: &Map<String, Value>) -> Result<Spec, String> {
    let timeout_s = match m.get("timeout_s") {
        None => None,
        Some(v) => match v.as_u64().and_then(|n| u32::try_from(n).ok()) {
            Some(n) if n > 0 => Some(n),
            _ => {
                return Err(
                    "`timeout_s:` is the bound the build step runs under, a positive integer \
                     of seconds"
                        .into(),
                )
            }
        },
    };
    let mut params = BTreeMap::new();
    match m.get("params") {
        None => {}
        Some(Value::Object(p)) => {
            for (k, v) in p {
                if k == "input" {
                    return Err(
                        "`params:` cannot set `input` — the build step's `input` is \
                                `from:`"
                            .into(),
                    );
                }
                if !matches!(v, Value::String(_) | Value::Number(_) | Value::Bool(_)) {
                    return Err(format!(
                        "`params: {k}` must be a string, a number or a boolean"
                    ));
                }
                params.insert(k.clone(), v.clone());
            }
        }
        Some(_) => return Err("`params:` must be a map of the build step's params".into()),
    }
    let build = match m.get(BUILD_KEY) {
        Some(Value::String(s)) => s.as_str(),
        _ => return Err("`build:` must be a string".into()),
    };
    let binding = crate::stack::bound_name(build).ok_or_else(|| {
        format!(
            "`build: {build:?}` must name a bound stack, `@<name>`, that [uses.stacks] in \
             fluxor.toml binds"
        )
    })?;
    const FROM: &str = "`from:` is a path, or a list of paths";
    let (from, list) = match m.get("from") {
        None => {
            return Err(format!(
                "a build step (`build: {build:?}`) needs `from:`, the file or directory it \
                 builds from, relative to the file it is written in"
            ))
        }
        Some(Value::String(s)) => (vec![s.clone()], false),
        Some(Value::Array(items)) => {
            if items.len() > MAX_LIST_ITEMS {
                return Err(format!(
                    "`from:` lists {} paths; a list entry builds at most {MAX_LIST_ITEMS}",
                    items.len()
                ));
            }
            let paths = items
                .iter()
                .map(|i| i.as_str().map(str::to_string).ok_or(FROM))
                .collect::<Result<Vec<_>, _>>()?;
            (paths, true)
        }
        Some(_) => return Err(FROM.into()),
    };
    let output = match m.get("output") {
        None => DEFAULT_OUTPUT.to_string(),
        Some(Value::String(o)) if !o.is_empty() && !RESERVED_EXPORTS.contains(&o.as_str()) => {
            o.clone()
        }
        Some(_) => {
            return Err(format!(
                "`output:` names the export of the step's stack its value is: a name, none of \
                 {}",
                RESERVED_EXPORTS.join(", ")
            ))
        }
    };
    Ok(Spec {
        binding: binding.to_string(),
        from,
        list,
        params,
        output,
        timeout_s,
    })
}

/// The asset a `from:` names when it is an earlier asset's output,
/// `${asset:<name>}` and nothing else.
pub fn from_asset(from: &str) -> Option<&str> {
    from.strip_prefix("${asset:")?
        .strip_suffix('}')
        .filter(|n| !n.is_empty() && !n.contains(['$', '{', '}']))
}

/// Whether `text` holds a placeholder other than the ones a step keeps
/// until it runs ([`STEP_PLACEHOLDERS`]).
fn holds_foreign_placeholder(text: &str) -> bool {
    text.match_indices("${")
        .any(|(at, _)| !STEP_PLACEHOLDERS.iter().any(|p| text[at..].starts_with(p)))
}

/// [`parse`] for an inline step: no other key, and one `from`.
pub fn parse_inline(m: &Map<String, Value>) -> Result<Spec, String> {
    if let Some(k) = m.keys().find(|k| !INLINE_KEYS.contains(&k.as_str())) {
        return Err(format!(
            "unknown key `{k}` (a build step that gives a param its bytes takes {})",
            INLINE_KEYS.join(", ")
        ));
    }
    let spec = parse(m)?;
    if spec.list {
        return Err(
            "`from:` is one path here: a step gives one blob; a blob list takes one step per \
             element"
                .into(),
        );
    }
    Ok(spec)
}

/// [`parse_inline`] for a step of a stack document, as [`mark`] left it, its
/// placeholders unrendered; and the file or directory it builds from, where
/// that does not depend on a param of the stack.
pub fn parse_marked(step: &Value) -> Result<(Spec, Option<PathBuf>), String> {
    let mut m = step.as_object().cloned().unwrap_or_default();
    let base = m.remove(BASE_KEY);
    let spec = parse_inline(&m)?;
    let base = Path::new(base.as_ref().and_then(Value::as_str).unwrap_or_default());
    let from = &spec.from[0];
    let path = (!from.contains("${") && !crate::data::is_reference(from))
        .then(|| absolute(&base.join(from)));
    Ok((spec, path))
}

/// `p` made absolute against the working directory, `.` and `..` removed
/// lexically, so a check and a build name the same path for it.
pub fn absolute(p: &Path) -> PathBuf {
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(p)
    };
    let mut out = PathBuf::new();
    for c in abs.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

// ============================================================================
// Inline steps in a graph
// ============================================================================

/// Whether `v` is written as a build step: a mapping with `build:`, naming a
/// bound stack or beside a `from:`. A group of nested params may have a
/// member called `build`, and has neither.
fn is_step(v: &Value) -> bool {
    v.get(BUILD_KEY)
        .is_some_and(|b| b.as_str().is_some_and(|s| s.starts_with('@')) || v.get("from").is_some())
}

/// One inline step of a graph: the module param whose value, or whose list's
/// element, it is.
#[derive(Clone, Debug)]
pub struct Site {
    /// JSON pointer to the module entry.
    entry: String,
    /// JSON pointer to the step.
    step: String,
    /// `module '<instance>'`, after its workload when it has one.
    module: String,
    /// The module instance.
    pub instance: String,
    /// The param.
    pub param: String,
    /// The element of the param's list, when its value is one.
    element: Option<usize>,
}

impl Site {
    /// The module entry the step is a param of.
    pub fn entry<'a>(&self, graph: &'a Value) -> &'a Value {
        graph.pointer(&self.entry).unwrap_or(&Value::Null)
    }

    /// The step as it stands in `graph`.
    pub fn step<'a>(&self, graph: &'a Value) -> &'a Value {
        graph.pointer(&self.step).unwrap_or(&Value::Null)
    }

    /// Put `value` where the step stands.
    pub fn set(&self, graph: &mut Value, value: Value) {
        if let Some(at) = graph.pointer_mut(&self.step) {
            *at = value;
        }
    }

    /// The param, with its element when its value is a list.
    fn place(&self) -> String {
        match self.element {
            Some(i) => format!("{}[{i}]", self.param),
            None => self.param.clone(),
        }
    }

    /// `<instance>.<param>`, for a build's report.
    pub fn name(&self) -> String {
        format!("{}.{}", self.instance, self.place())
    }

    /// How a refusal names the step: its module, param, binding and `from`.
    pub fn label(&self, graph: &Value) -> String {
        let step = self.step(graph);
        let show = |key: &str| match step.get(key) {
            Some(v) => format!("`{key}: {v}`"),
            None => format!("no `{key}:`"),
        };
        format!(
            "{} param '{}' ({}, {})",
            self.module,
            self.place(),
            show(BUILD_KEY),
            show("from")
        )
    }
}

/// One reference token of a JSON pointer.
fn token(key: &str) -> String {
    key.replace('~', "~0").replace('/', "~1")
}

/// Where the first build step inside `v` stands, `at` naming `v`.
fn find_step(v: &Value, at: &str) -> Option<String> {
    if is_step(v) {
        return Some(at.to_string());
    }
    match v {
        Value::Array(a) => a
            .iter()
            .enumerate()
            .find_map(|(i, x)| find_step(x, &format!("{at}[{i}]"))),
        Value::Object(m) => m
            .iter()
            .find_map(|(k, x)| find_step(x, &format!("{at}.{k}"))),
        _ => None,
    }
}

/// Every inline step of `graph`, in order, and where the first one stands
/// that gives no param its value.
fn walk(graph: &Value) -> (Vec<Site>, Option<String>) {
    let mut sites = Vec::new();
    let mut stray = None;
    let mut scope = |modules: Option<&Value>, root: String, within: &str| {
        for (i, entry) in modules
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .enumerate()
        {
            let Some(map) = entry.as_object() else {
                continue;
            };
            let instance = map.get("name").and_then(Value::as_str).unwrap_or("?");
            let module = format!("{within}module '{instance}'");
            let entry_at = format!("{root}/{i}");
            let mut param = |key: &str, value: &Value, at: String| {
                let site = |step: String, element| Site {
                    entry: entry_at.clone(),
                    step,
                    module: module.clone(),
                    instance: instance.to_string(),
                    param: key.to_string(),
                    element,
                };
                let named = format!("{module} `{key}`");
                if SHARED_KEYS.contains(&key) {
                    stray = stray.take().or_else(|| find_step(value, &named));
                } else if is_step(value) {
                    sites.push(site(at, None));
                } else if let Some(list) = value.as_array() {
                    for (n, item) in list.iter().enumerate() {
                        if is_step(item) {
                            sites.push(site(format!("{at}/{n}"), Some(n)));
                        } else {
                            let named = format!("{named}[{n}]");
                            stray = stray.take().or_else(|| find_step(item, &named));
                        }
                    }
                } else {
                    stray = stray.take().or_else(|| find_step(value, &named));
                }
            };
            for (key, value) in map {
                let at = format!("{entry_at}/{}", token(key));
                match value.as_object() {
                    Some(inner) if key == "params" && !is_step(value) => {
                        for (k, v) in inner {
                            param(k, v, format!("{at}/{}", token(k)));
                        }
                    }
                    _ => param(key, value, at),
                }
            }
        }
    };
    scope(graph.get("modules"), "/modules".into(), "");
    let workloads = graph
        .get(crate::stack::WORKLOADS_KEY)
        .and_then(Value::as_array);
    for (i, w) in workloads.into_iter().flatten().enumerate() {
        let within = match w.get("name").and_then(Value::as_str) {
            Some(n) => format!("workload '{n}' "),
            None => format!("workload {i} "),
        };
        scope(
            w.get("modules"),
            format!("/{}/{i}/modules", crate::stack::WORKLOADS_KEY),
            &within,
        );
    }
    // Everywhere else: the graph's own keys, and each workload's.
    let rest = |m: &Value, skip: &[&str], at: &str| {
        m.as_object().and_then(|m| {
            m.iter()
                .filter(|(k, _)| !skip.contains(&k.as_str()))
                .find_map(|(k, v)| find_step(v, &format!("{at}`{k}`")))
        })
    };
    let skip = [
        "modules",
        crate::stack::WORKLOADS_KEY,
        "assets",
        crate::params::PARAMS_KEY,
    ];
    stray = stray.or_else(|| rest(graph, &skip, "")).or_else(|| {
        workloads
            .into_iter()
            .flatten()
            .enumerate()
            .find_map(|(i, w)| rest(w, &["modules"], &format!("workload {i} ")))
    });
    (sites, stray)
}

/// Every inline step of `graph`: of its modules, then of each workload's.
pub fn sites(graph: &Value) -> Vec<Site> {
    walk(graph).0
}

/// Refuse a build step that gives no module param its value.
fn refuse_stray(graph: &Value) -> Result<(), String> {
    match walk(graph).1 {
        None => Ok(()),
        Some(at) => Err(format!(
            "{at}: a build step stands here. A step with no name of its own is the whole \
             value of a module's blob param, or one element of a blob list; `data:` and \
             `presets:` take none"
        )),
    }
}

/// Check the inline steps a file holds as it is written, its placeholders
/// unrendered: each stands where one may, and carries no key the build
/// records. `whole` holds each to every rule of its keys as well, for a
/// document whose steps' shape takes no params (a stack's).
pub(crate) fn check_written(graph: &Value, whole: bool) -> Result<(), String> {
    refuse_stray(graph)?;
    for site in sites(graph) {
        let Some(step) = site.step(graph).as_object() else {
            continue;
        };
        let at = |e: String| format!("{}: {e}", site.label(graph));
        if step.contains_key(BASE_KEY) {
            return Err(at(format!("unknown key `{BASE_KEY}`")));
        }
        if whole {
            parse_inline(step).map_err(at)?;
        }
    }
    Ok(())
}

/// Record on every inline step of `modules`, a stack document's, the
/// directory the document is in.
pub(crate) fn mark(modules: Vec<Value>, dir: &Path) -> Vec<Value> {
    let mut graph = json!({ "modules": modules });
    let base = Value::String(absolute(dir).display().to_string());
    for site in sites(&graph) {
        if let Some(step) = graph.pointer_mut(&site.step).and_then(Value::as_object_mut) {
            step.insert(BASE_KEY.into(), base.clone());
        }
    }
    match graph["modules"].take() {
        Value::Array(m) => m,
        _ => Vec::new(),
    }
}

/// The first string of a step's `from` or `params` that `holds`, with the
/// key it is under.
fn holding<'a>(step: &'a Value, holds: impl Fn(&str) -> bool) -> Option<(String, &'a str)> {
    let text = |v: &'a Value| v.as_str().filter(|s| holds(s));
    if let Some(s) = step.get("from").and_then(text) {
        return Some(("from".into(), s));
    }
    step.get("params")
        .and_then(Value::as_object)?
        .iter()
        .find_map(|(k, v)| text(v).map(|s| (format!("params: {k}"), s)))
}

/// Settle the inline steps of `graph`, its includes expanded and its params
/// rendered: each is held to the rules of its keys, refused when a
/// placeholder other than an asset's or the build's is left in its `from` or
/// `params`, and its `from` made absolute against the stack document it was
/// written in, else `dir`, the graph's directory, unless it names an
/// earlier asset.
pub fn settle(graph: &mut Value, dir: &Path) -> Result<(), String> {
    refuse_stray(graph)?;
    for site in sites(graph) {
        let label = site.label(graph);
        let at = |e: String| format!("{label}: {e}");
        let mut step = site.step(graph).clone();
        let base = step
            .as_object_mut()
            .and_then(|m| m.remove(BASE_KEY))
            .and_then(|b| b.as_str().map(PathBuf::from))
            .unwrap_or_else(|| absolute(dir));
        if let Some((key, text)) = holding(&step, holds_foreign_placeholder) {
            return Err(at(format!(
                "`{key}` is {text:?} once the graph's params are rendered. A build step takes \
                 `${{param:<name>}}`, an earlier asset's `${{asset:<name>}}` and the build's \
                 `${{build:target}}` or `${{build:runtime}}`, and no other placeholder"
            )));
        }
        let spec = match step.as_object() {
            Some(m) => parse_inline(m).map_err(at)?,
            None => continue,
        };
        let from = &spec.from[0];
        if let Some(r) = crate::data::reference(from) {
            r.map_err(at)?;
        } else if from_asset(from).is_none() {
            if from.contains("${") {
                return Err(at(format!(
                    "`from: {from:?}`: a step builds from a path, from an earlier asset, \
                     `${{asset:<name>}}` alone, or from a published output"
                )));
            }
            step["from"] = Value::String(absolute(&base.join(from)).display().to_string());
        }
        site.set(graph, step);
    }
    Ok(())
}

/// [`settle`] for a graph a workload package carries, its params not
/// rendered: what a package cannot carry is refused. An inline step runs as
/// the package is emitted, before any param has a value; and the launch
/// reads the graph from a directory of its own, where a relative path of an
/// `assets:` entry names nothing.
pub fn settle_for_package(graph: &mut Value, dir: &Path) -> Result<(), String> {
    const PARAM: &str = "${param:";
    for site in sites(graph) {
        let step = site.step(graph);
        let held = holding(step, |s| s.contains(PARAM)).or_else(|| {
            let build = step.get(BUILD_KEY)?.as_str()?;
            build
                .contains(PARAM)
                .then(|| (BUILD_KEY.to_string(), build))
        });
        if let Some((key, text)) = held {
            let name = text
                .split_once(PARAM)
                .and_then(|(_, rest)| rest.split_once('}'))
                .map_or("?", |(n, _)| n);
            return Err(format!(
                "{}: `{key}` depends on param '{name}', which has no value until a launch \
                 gives it one, and a package carries the bytes the step wrote when it was \
                 emitted. Write the value out, or build a file at launch with an `assets:` \
                 entry",
                site.label(graph)
            ));
        }
    }
    refuse_relative_assets(graph)?;
    settle(graph, dir)
}

/// Refuse an `assets:` entry of a package's graph that names its file
/// relative to the graph. A path that opens with a placeholder is the
/// launch's to give.
fn refuse_relative_assets(graph: &Value) -> Result<(), String> {
    let relative = |v: &Value| {
        v.as_str()
            .filter(|s| {
                !s.starts_with("${") && !crate::data::is_reference(s) && Path::new(s).is_relative()
            })
            .map(str::to_string)
    };
    let entries = graph.get("assets").and_then(Value::as_array);
    for (i, entry) in entries.into_iter().flatten().enumerate() {
        let pinned = entry.get(BUILD_KEY).is_none()
            && entry
                .get("from")
                .and_then(Value::as_str)
                .is_some_and(crate::data::is_reference);
        if pinned {
            let name = entry.get("name").and_then(Value::as_str).unwrap_or("?");
            return Err(format!(
                "asset '{name}': a package carries no published output as a file, and a launch \
                 has no pin to read it from. Give a blob param its bytes with `{{ from: … }}`, \
                 or take the file from the launch, as a `file` param"
            ));
        }
        let found = relative(entry).map(|p| ("path", p)).or_else(|| {
            ["path", "from"].into_iter().find_map(|key| {
                let v = entry.get(key)?;
                let path = match v.as_array() {
                    Some(list) => list.iter().find_map(relative),
                    None => relative(v),
                };
                path.map(|p| (key, p))
            })
        });
        if let Some((key, path)) = found {
            let name = match entry.get("name").and_then(Value::as_str) {
                Some(n) => format!("asset '{n}'"),
                None => format!("assets[{i}]"),
            };
            return Err(format!(
                "{name}: `{key}: {path}` is relative to the graph's directory, and a package \
                 does not carry that file: a launch would not find it. Take the file from the \
                 launch, as a `file` param, or give a blob param its bytes with an inline \
                 build step"
            ));
        }
    }
    Ok(())
}

/// A step's key from its parts, each length-prefixed after a domain tag:
/// the composed image, the runtime, the source, then the keys of the assets
/// its params name, in the order they name them. The build cache files a
/// step's outputs under it, and a published output's provenance
/// (`data::Provenance`) states it with its parts.
pub fn step_key(
    image: &[u8; 32],
    runtime: &[u8; 32],
    source: &[u8; 32],
    named: &[[u8; 32]],
) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"fluxor.asset.step\0");
    for part in [image, runtime, source] {
        h.update(32u64.to_le_bytes());
        h.update(part);
    }
    h.update((named.len() as u64).to_le_bytes());
    for k in named {
        h.update(k);
    }
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn graph(yaml: &str) -> Value {
        serde_yaml::from_str(yaml).unwrap()
    }

    const PLACES: &str = "
modules:
  - { name: a, type: t, plan: { build: '@c', from: x } }
  - { name: b, type: t, params: { plan: { build: '@c', from: ../y } } }
  - { name: c, type: t, plans: [ { hex: '00' }, { build: '@c', from: /z }, named ] }
  - { name: d, type: t, version: { build: 3 }, label: { build: nightly } }
workloads:
  - name: w
    modules:
      - { name: e, type: t, plan: { build: '@c', from: x } }
";

    #[test]
    fn steps_are_found_where_a_param_takes_its_value() {
        let g = graph(PLACES);
        let names: Vec<String> = sites(&g).iter().map(Site::name).collect();
        assert_eq!(names, ["a.plan", "b.plan", "c.plans[1]", "e.plan"]);
        assert_eq!(
            sites(&g)[3].label(&g),
            "workload 'w' module 'e' param 'plan' (`build: \"@c\"`, `from: \"x\"`)"
        );
    }

    #[test]
    fn from_settles_against_the_graph() {
        let mut g = graph(PLACES);
        settle(&mut g, Path::new("/p/examples")).unwrap();
        assert_eq!(g["modules"][0]["plan"]["from"], "/p/examples/x");
        assert_eq!(g["modules"][1]["params"]["plan"]["from"], "/p/y");
        assert_eq!(g["modules"][2]["plans"][1]["from"], "/z");
        assert_eq!(
            g["workloads"][0]["modules"][0]["plan"]["from"],
            "/p/examples/x"
        );
    }

    #[test]
    fn a_marked_step_settles_against_its_document() {
        let g = graph(PLACES);
        let modules = mark(g["modules"].as_array().unwrap().clone(), Path::new("/s"));
        let mut g = json!({ "modules": modules });
        settle(&mut g, Path::new("/p")).unwrap();
        assert_eq!(
            g["modules"][0]["plan"],
            json!({ "build": "@c", "from": "/s/x" }),
            "and the mark is gone"
        );
        assert_eq!(g["modules"][1]["params"]["plan"]["from"], "/y");
    }

    #[test]
    fn a_step_elsewhere_is_refused_naming_where() {
        for (yaml, at) in [
            ("data: { p: { build: '@c', from: x } }", "`data`.p"),
            (
                "modules: [ { name: a, presets: [ { build: '@c', from: x } ] } ]",
                "module 'a' `presets`[0]",
            ),
            (
                "modules: [ { name: a, plan: { env: P, default: { build: '@c' } } } ]",
                "module 'a' `plan`.default",
            ),
            (
                "modules: [ { name: a, plans: [ [ { build: '@c' } ] ] } ]",
                "module 'a' `plans`[0][0]",
            ),
            (
                "workloads: [ { data: { p: { build: '@c' } } } ]",
                "workload 0 `data`.p",
            ),
        ] {
            let e = settle(&mut graph(yaml), Path::new("/p")).unwrap_err();
            assert!(
                e.starts_with(&format!("{at}: a build step stands here")),
                "{e}"
            );
        }
    }

    #[test]
    fn a_malformed_step_is_refused_naming_it() {
        for (step, want) in [
            ("{ build: '@c' }", "needs `from:`"),
            ("{ build: c, from: x }", "must name a bound stack"),
            ("{ build: '@c', from: [x] }", "`from:` is one path here"),
            ("{ build: '@c', from: x, name: n }", "unknown key `name`"),
            ("{ build: '@c', from: x, hex: '00' }", "unknown key `hex`"),
            ("{ build: '@c', from: x, timeout_s: 0 }", "positive integer"),
            (
                "{ build: '@c', from: x, params: { input: y } }",
                "cannot set `input`",
            ),
            (
                "{ build: '@c', from: x, params: { k: 'a${launch:app}' } }",
                "`params: k` is \"a${launch:app}\"",
            ),
        ] {
            let yaml = format!("modules: [ {{ name: a, type: t, plan: {step} }} ]");
            let e = settle(&mut graph(&yaml), Path::new("/p")).unwrap_err();
            assert!(e.starts_with("module 'a' param 'plan' ("), "{e}");
            assert!(e.contains(want), "{step}: {e}");
        }
        let marked =
            graph("modules: [ { name: a, plan: { build: '@c', from: x, _from_base: /q } } ]");
        assert!(check_written(&marked, false)
            .unwrap_err()
            .contains("unknown key `_from_base`"));
    }

    #[test]
    fn a_package_refuses_what_only_a_launch_could_give() {
        let refuse = |yaml: &str| settle_for_package(&mut graph(yaml), Path::new("/p"));
        for step in [
            "{ build: '@c', from: '${param:which}.plan' }",
            "{ build: '@c', from: x, params: { p: '${param:which}' } }",
        ] {
            let e = refuse(&format!("modules: [ {{ name: a, plan: {step} }} ]")).unwrap_err();
            assert!(e.contains("depends on param 'which'"), "{e}");
        }
        for (assets, want) in [
            ("[ art/a.png ]", "assets[0]: `path: art/a.png`"),
            ("[ { name: a, path: b } ]", "asset 'a': `path: b`"),
            (
                "[ { name: a, build: '@c', from: b } ]",
                "asset 'a': `from: b`",
            ),
            (
                "[ { name: a, build: '@c', from: [ /x, b ] } ]",
                "asset 'a': `from: b`",
            ),
        ] {
            let e = refuse(&format!("assets: {assets}")).unwrap_err();
            assert!(e.starts_with(want), "{e}");
        }
        refuse("assets: [ /a.png, { name: f, build: '@c', from: '${param:f}' } ]").unwrap();
    }
}
