//! Parameters: one typed model for graphs, stacks and workload packages.
//!
//! Any runnable graph, a published stack and a workload package's graph declare
//! `params:` with one schema (type, default, required, min/max, values,
//! description, example) and name a value as `${param:<name>}`. A package's
//! params are its graph's params. A run supplies values (`--param`,
//! `--params`); a check renders with each param's default, else its example.
//!
//! Substitution works on the PARSED graph, never on its text. A scalar that
//! is exactly one placeholder becomes a typed node (integer, boolean or
//! string); a string scalar with placeholders inside other text is
//! interpolated, and a boolean parameter may not appear there: it only
//! stands alone as a whole value.
//! A value is data: a value spliced into YAML text could open a mapping,
//! close a quote or add a module, and a parsed-tree substitution has no
//! syntax for a value to reach. A value is substituted once and never
//! rescanned.
//!
//! A string default may name the build that runs a build step:
//! `${build:target}`, the target the including graph builds for, and
//! `${build:runtime}`, that target's runtime. The build step fills it in
//! before its stack is composed, and the step's value is checked as any
//! other; anywhere else such a default is refused, and a check renders the
//! param's example instead.
//!
//! A graph is never read against the environment, and neither is a stack.
//! A `${VAR}` or `${VAR:-default}` in either is refused, pointing at
//! `params:`: a value that comes from the caller is a param the caller
//! passes.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Most parameters one service may declare. A service with more knobs than
/// this is configuring its internals through the run surface, which is what
/// the graph is for; the ceiling also bounds every per-run check below.
pub const MAX_PARAMS: usize = 64;

/// Longest string value, in bytes, a parameter accepts — from a default, an
/// example, `--param` or a `--params` file. Values are paths, hosts and
/// identifiers; a multi-kilobyte value is a file's contents, and a file is
/// passed by path, as a `file` parameter.
pub const MAX_PARAM_STRING_BYTES: usize = 4096;

/// The placeholder a default names the build that runs a build step by.
pub const BUILD_PLACEHOLDER: &str = "${build:";

/// What a default may name of the build: [`BUILD_PLACEHOLDER`]`<name>}`.
pub const BUILD_NAMES: [&str; 2] = ["target", "runtime"];

/// Whether `v` names the build: a default only a build step fills in.
pub fn names_build(v: &ParamValue) -> bool {
    matches!(v, ParamValue::String(s) if s.contains(BUILD_PLACEHOLDER))
}

/// Each `${build:<name>}` in `s` replaced by what `value` gives `name`;
/// an unclosed placeholder, or a name not in [`BUILD_NAMES`], is refused.
pub fn render_build(s: &str, value: impl Fn(&str) -> String) -> Result<String, String> {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(pos) = rest.find(BUILD_PLACEHOLDER) {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + BUILD_PLACEHOLDER.len()..];
        let end = after
            .find('}')
            .ok_or_else(|| format!("unclosed `{BUILD_PLACEHOLDER}` in {s:?}"))?;
        let name = &after[..end];
        if !BUILD_NAMES.contains(&name) {
            return Err(format!(
                "`{BUILD_PLACEHOLDER}{name}}}` names nothing of the build: it knows \
                 `target` and `runtime`"
            ));
        }
        out.push_str(&value(name));
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

/// The refusal of a default that names the build where no build step
/// fills it in.
pub fn build_default_unfilled(name: &str) -> String {
    format!(
        "param '{name}' defaults to the build that runs a build step \
         (`${{build:…}}`), and nothing here is one: give it a value"
    )
}

/// Longest parameter name, in bytes.
pub const MAX_PARAM_NAME_BYTES: usize = 64;

/// Most values one string parameter's `values:` enumeration lists.
pub const MAX_PARAM_VALUES: usize = 64;

/// Most files one list parameter takes. A list names the files one build
/// step repeats over (one asset each), and each element is a build.
pub const MAX_LIST_ITEMS: usize = 16;

/// The placeholder opener: `${param:<name>}`.
const PLACEHOLDER: &str = "${param:";

// ============================================================================
// Schema
// ============================================================================

/// A declared parameter's type.
///
/// A `file` is a path to a file the consumer supplies at run time — a CA
/// bundle, a certificate, a key — that the graph names where a module takes
/// a path (`cert_file: ${param:cert}`, `trust: ${param:ca}`). Its
/// value renders as the file's absolute path, and a run is refused before
/// anything is built when the file is not there. It has no default: the
/// file is the consumer's, not the package's. Its example names a sample
/// relative to the source manifest, which the checks build with.
///
/// A file param declared `list: true` takes any number of files, at most
/// [`MAX_LIST_ITEMS`], each held to a file's rules. Its value renders as a
/// sequence of absolute paths, and a graph names it only as the whole
/// `from:` of a build step in `assets:`, which builds one asset per file.
/// An optional list is empty when none is given; a required one takes at
/// least one file and declares an example list.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ParamType {
    String,
    Integer,
    Boolean,
    File,
}

impl ParamType {
    pub(crate) fn label(self) -> &'static str {
        match self {
            ParamType::String => "a string",
            ParamType::Integer => "an integer",
            ParamType::Boolean => "a boolean",
            ParamType::File => "a file path",
        }
    }
}

/// One parameter value, typed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ParamValue {
    Boolean(bool),
    Integer(i64),
    String(String),
    /// A list parameter's values, in order.
    List(Vec<String>),
}

impl ParamValue {
    /// The type of the value, or of each element of a list.
    pub fn ty(&self) -> ParamType {
        match self {
            ParamValue::Boolean(_) => ParamType::Boolean,
            ParamValue::Integer(_) => ParamType::Integer,
            ParamValue::String(_) | ParamValue::List(_) => ParamType::String,
        }
    }

    /// How a message names its type.
    fn label(&self) -> &'static str {
        match self {
            ParamValue::List(_) => "a list",
            v => v.ty().label(),
        }
    }

    /// Whether this value can be a `ty`: a file is carried as its path.
    fn is(&self, ty: ParamType) -> bool {
        self.ty() == ty || (ty == ParamType::File && self.ty() == ParamType::String)
    }

    fn to_yaml(&self) -> serde_yaml::Value {
        match self {
            ParamValue::Boolean(b) => serde_yaml::Value::Bool(*b),
            ParamValue::Integer(i) => serde_yaml::Value::Number((*i).into()),
            ParamValue::String(s) => serde_yaml::Value::String(s.clone()),
            ParamValue::List(items) => serde_yaml::Value::Sequence(
                items
                    .iter()
                    .map(|s| serde_yaml::Value::String(s.clone()))
                    .collect(),
            ),
        }
    }
}

/// One declared parameter, as `workload.json` carries it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParamSpec {
    #[serde(rename = "type")]
    pub ty: ParamType,
    /// A list of files rather than one ([`ParamType`]). Only a file is a
    /// list.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub list: bool,
    #[serde(default)]
    pub required: bool,
    /// The value an optional parameter takes when none is given. Required
    /// for an optional parameter, refused on a required one. An optional
    /// list declares none: it is empty when none is given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<ParamValue>,
    /// Integer bounds, inclusive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<i64>,
    /// A string's enumeration: the only values it takes, at most
    /// [`MAX_PARAM_VALUES`]. Empty takes any string.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// A representative value. Required for a required parameter: the ci
    /// gate renders the graph with defaults and examples and holds it to
    /// the build's own validation, so a required parameter without one would
    /// leave a graph nothing can check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub example: Option<ParamValue>,
}

impl ParamSpec {
    /// Whether `other` takes the same values: the same type, bounds,
    /// enumeration and default. A description and an example say something
    /// of one graph, not of what a param takes.
    pub fn takes_the_same(&self, other: &ParamSpec) -> bool {
        let plain = |s: &ParamSpec| ParamSpec {
            description: None,
            example: None,
            ..s.clone()
        };
        plain(self) == plain(other)
    }
}

/// One `params:` entry as written. Values stay TOML until
/// they are checked against the declared type, so a wrong type is reported
/// as exactly that rather than as an untagged-enum mismatch.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ParamSource {
    #[serde(rename = "type")]
    ty: ParamType,
    #[serde(default)]
    list: bool,
    #[serde(default)]
    required: bool,
    default: Option<toml::Value>,
    min: Option<i64>,
    max: Option<i64>,
    #[serde(default)]
    values: Vec<String>,
    description: Option<String>,
    example: Option<toml::Value>,
}

/// Is `name` a parameter name: `[a-z][a-z0-9_]*`, at most
/// [`MAX_PARAM_NAME_BYTES`].
pub fn is_param_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    matches!(bytes.next(), Some(b'a'..=b'z'))
        && name.len() <= MAX_PARAM_NAME_BYTES
        && bytes.all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_'))
}

fn toml_type_word(v: &toml::Value) -> &'static str {
    match v {
        toml::Value::String(_) => "a string",
        toml::Value::Integer(_) => "an integer",
        toml::Value::Float(_) => "a float",
        toml::Value::Boolean(_) => "a boolean",
        toml::Value::Datetime(_) => "a datetime",
        toml::Value::Array(_) => "an array",
        toml::Value::Table(_) => "a table",
    }
}

/// A TOML value as the declared type, or an error naming both.
pub(crate) fn typed_toml(what: &str, ty: ParamType, v: &toml::Value) -> Result<ParamValue, String> {
    match (ty, v) {
        (ParamType::String | ParamType::File, toml::Value::String(s)) => {
            Ok(ParamValue::String(s.clone()))
        }
        (ParamType::Integer, toml::Value::Integer(i)) => Ok(ParamValue::Integer(*i)),
        (ParamType::Boolean, toml::Value::Boolean(b)) => Ok(ParamValue::Boolean(*b)),
        _ => Err(format!(
            "{what} must be {}, got {}",
            ty.label(),
            toml_type_word(v)
        )),
    }
}

/// A TOML value as a declaration's type: for a list, an array whose every
/// element is the element type.
pub(crate) fn typed_toml_spec(
    what: &str,
    spec: &ParamSpec,
    v: &toml::Value,
) -> Result<ParamValue, String> {
    if !spec.list {
        return typed_toml(what, spec.ty, v);
    }
    let toml::Value::Array(items) = v else {
        return Err(format!(
            "{what} must be a list of {}s, got {}",
            spec.ty.label().trim_start_matches("a "),
            toml_type_word(v)
        ));
    };
    let mut out = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        match typed_toml(&format!("{what}[{i}]"), spec.ty, item)? {
            ParamValue::String(s) => out.push(s),
            other => {
                return Err(format!(
                    "{what}[{i}] must be a string, got {}",
                    other.label()
                ))
            }
        }
    }
    Ok(ParamValue::List(out))
}

/// The key a graph, stack or package graph declares its params under.
pub const PARAMS_KEY: &str = "params";

/// Parse a `params:` mapping. Shape errors (an unknown key, an unknown type,
/// a value of the wrong type) are reported here; the cross-field rules are
/// [`validate_schema`]'s.
pub fn parse_params(v: &serde_yaml::Value) -> Result<BTreeMap<String, ParamSpec>, String> {
    let table = match v {
        serde_yaml::Value::Null => return Ok(BTreeMap::new()),
        serde_yaml::Value::Mapping(_) => match toml::Value::try_from(v) {
            Ok(toml::Value::Table(t)) => t,
            Ok(_) => return Err("`params:` must be a mapping".into()),
            Err(e) => return Err(format!("params: {e}")),
        },
        _ => {
            return Err(
                "`params:` must be a mapping of name to declaration (type, default, \
                 required, min, max, values, description, example)"
                    .into(),
            )
        }
    };
    let mut out = BTreeMap::new();
    for (name, value) in &table {
        let src: ParamSource = value
            .clone()
            .try_into()
            .map_err(|e| format!("params.{name}: {e}"))?;
        let mut spec = ParamSpec {
            ty: src.ty,
            list: src.list,
            required: src.required,
            default: None,
            min: src.min,
            max: src.max,
            values: src.values.clone(),
            description: src.description.clone(),
            example: None,
        };
        let typed = |field: &str, v: &Option<toml::Value>| -> Result<Option<ParamValue>, String> {
            v.as_ref()
                .map(|v| typed_toml_spec(&format!("params.{name}.{field}"), &spec, v))
                .transpose()
        };
        let default = typed("default", &src.default)?;
        let example = typed("example", &src.example)?;
        spec.default = default;
        spec.example = example;
        out.insert(name.clone(), spec);
    }
    Ok(out)
}

/// A value against its parameter's declaration: type, integer bounds,
/// string length, no NUL byte in a string, and a string inside its
/// `values:` when it declares them. A list is held to [`MAX_LIST_ITEMS`]
/// (and to at least one element when required), and each element to the
/// element type's rules.
pub(crate) fn check_value(name: &str, spec: &ParamSpec, v: &ParamValue) -> Result<(), String> {
    match (spec.list, v) {
        (true, ParamValue::List(items)) => {
            if items.len() > MAX_LIST_ITEMS {
                return Err(format!(
                    "param '{name}' lists {} values; a list holds at most {MAX_LIST_ITEMS} \
                     (MAX_LIST_ITEMS)",
                    items.len()
                ));
            }
            if spec.required && items.is_empty() {
                return Err(format!(
                    "param '{name}' is a required list and takes at least one value"
                ));
            }
            let one = ParamSpec {
                list: false,
                ..spec.clone()
            };
            for item in items {
                check_value(name, &one, &ParamValue::String(item.clone()))?;
            }
            return Ok(());
        }
        (true, other) => {
            return Err(format!(
                "param '{name}' is a list of {}s, got {}",
                spec.ty.label().trim_start_matches("a "),
                other.label()
            ))
        }
        (false, ParamValue::List(_)) => {
            return Err(format!("param '{name}' is {}, got a list", spec.ty.label()))
        }
        (false, _) => {}
    }
    if !v.is(spec.ty) {
        return Err(format!(
            "param '{name}' is {}, got {}",
            spec.ty.label(),
            v.ty().label()
        ));
    }
    match v {
        ParamValue::Integer(i) => {
            if let Some(min) = spec.min.filter(|min| i < min) {
                return Err(format!("param '{name}' = {i} is below its minimum {min}"));
            }
            if let Some(max) = spec.max.filter(|max| i > max) {
                return Err(format!("param '{name}' = {i} is above its maximum {max}"));
            }
        }
        ParamValue::String(s) if s.contains('\0') => {
            return Err(format!("param '{name}' contains a NUL byte"));
        }
        ParamValue::String(s) if s.len() > MAX_PARAM_STRING_BYTES => {
            return Err(format!(
                "param '{name}' is {} bytes long; a parameter string holds at most \
                 {MAX_PARAM_STRING_BYTES} (MAX_PARAM_STRING_BYTES)",
                s.len()
            ));
        }
        ParamValue::String(s) if !spec.values.is_empty() && !spec.values.contains(s) => {
            return Err(format!(
                "param '{name}' = {s:?} is not one of its values: {}",
                spec.values.join(", ")
            ));
        }
        _ => {}
    }
    Ok(())
}

/// The schema's own rules. Returns every violation, each naming its param.
pub fn validate_schema(params: &BTreeMap<String, ParamSpec>) -> Vec<String> {
    let mut errors = Vec::new();
    if params.len() > MAX_PARAMS {
        errors.push(format!(
            "{} params declared; a graph declares at most {MAX_PARAMS} (MAX_PARAMS)",
            params.len()
        ));
    }
    for (name, spec) in params {
        if !is_param_name(name) {
            errors.push(format!(
                "param name '{name}' is not [a-z][a-z0-9_]* of at most {MAX_PARAM_NAME_BYTES} bytes"
            ));
        }
        errors.extend(spec_errors(name, spec, true));
    }
    errors
}

/// One declaration's own rules, each violation naming `name`. An optional
/// declaration needs a default unless `needs_default` is false: an applet
/// option whose value can come from another option's
/// ([`crate::applet_verbs`]) may have none.
pub fn spec_errors(name: &str, spec: &ParamSpec, needs_default: bool) -> Vec<String> {
    let mut errors = Vec::new();
    if spec.required && spec.default.is_some() {
        errors.push(format!(
            "param '{name}' is required and also declares a default; a required value has none"
        ));
    }
    if spec.list && spec.ty != ParamType::File {
        errors.push(format!(
            "param '{name}' is a list of {}s; a list is of files, one build step per file",
            spec.ty.label().trim_start_matches("a ")
        ));
    }
    if needs_default && !spec.list && !spec.required && spec.default.is_none() {
        errors.push(format!(
            "param '{name}' is optional but declares no default; an omitted value must still render"
        ));
    }
    if spec.ty == ParamType::File && spec.default.is_some() {
        errors.push(format!(
            "param '{name}' is a file and declares a default; the file is the caller's — \
             declare it required, with an example"
        ));
    }
    if spec.required && spec.example.is_none() {
        errors.push(format!(
            "param '{name}' is required but declares no example; the ci gate renders the graph \
             with one"
        ));
    }
    if spec.ty != ParamType::Integer && (spec.min.is_some() || spec.max.is_some()) {
        errors.push(format!(
            "param '{name}' declares min/max but is {}; bounds apply to integers only",
            spec.ty.label()
        ));
    }
    if let (Some(min), Some(max)) = (spec.min, spec.max) {
        if min > max {
            errors.push(format!("param '{name}' has min {min} above max {max}"));
        }
    }
    errors.extend(values_errors(name, spec));
    if let Some(d) = spec.default.as_ref().filter(|d| names_build(d)) {
        if spec.ty != ParamType::String || spec.list {
            errors.push(format!(
                "param '{name}' is {} and its default names the build; only a string's may",
                spec.ty.label()
            ));
        }
        if let ParamValue::String(s) = d {
            if let Err(e) = render_build(s, |_| String::new()) {
                errors.push(format!("param '{name}' default: {e}"));
            }
        }
        if spec.example.is_none() {
            errors.push(format!(
                "param '{name}' defaults to the build (`${{build:…}}`) and gives no \
                 example; a check renders its example"
            ));
        }
    }
    for (field, v) in [("default", &spec.default), ("example", &spec.example)] {
        if let Some(v) = v.as_ref().filter(|v| field == "example" || !names_build(v)) {
            if let Err(e) = check_value(name, spec, v) {
                errors.push(format!("{field}: {e}"));
            }
        }
    }
    errors
}

/// What is wrong with a declaration's `values:`: on anything but a string,
/// more than [`MAX_PARAM_VALUES`], an empty or over-long entry, or one
/// listed twice.
fn values_errors(name: &str, spec: &ParamSpec) -> Vec<String> {
    let mut errors = Vec::new();
    if spec.values.is_empty() {
        return errors;
    }
    if spec.ty != ParamType::String {
        errors.push(format!(
            "param '{name}' declares values but is {}; an enumeration is a string's",
            spec.ty.label()
        ));
    }
    if spec.values.len() > MAX_PARAM_VALUES {
        errors.push(format!(
            "param '{name}' lists {} values; an enumeration holds at most {MAX_PARAM_VALUES} \
             (MAX_PARAM_VALUES)",
            spec.values.len()
        ));
    }
    for (i, v) in spec.values.iter().enumerate() {
        if v.is_empty() || v.len() > MAX_PARAM_STRING_BYTES || v.contains('\0') {
            errors.push(format!(
                "param '{name}' value {v:?} is not a value: non-empty, no NUL, at most \
                 {MAX_PARAM_STRING_BYTES} bytes"
            ));
        } else if spec.values[..i].contains(v) {
            errors.push(format!("param '{name}' lists value {v:?} twice"));
        }
    }
    errors
}

/// The value every parameter takes when the graph is checked without a
/// caller: its default, else its example. A file example names a sample
/// relative to `source_dir`, the declaring document's directory, and is
/// refused when the sample is not there.
pub fn check_values(
    params: &BTreeMap<String, ParamSpec>,
    source_dir: &Path,
) -> Result<BTreeMap<String, ParamValue>, String> {
    let mut out = BTreeMap::new();
    let mut errors = Vec::new();
    for (name, spec) in params {
        // An optional list is empty by default; its example, when it
        // declares one, is what a check builds, so the list is exercised.
        let Some(v) = spec
            .default
            .clone()
            .filter(|d| !names_build(d))
            .or_else(|| spec.example.clone())
            .or_else(|| spec.list.then(|| ParamValue::List(Vec::new())))
        else {
            continue;
        };
        let v = match (spec.ty, v) {
            (ParamType::File, ParamValue::String(p)) => {
                match existing_file(name, &source_dir.join(&p)) {
                    Ok(abs) => ParamValue::String(abs),
                    Err(e) => {
                        errors.push(format!("example: {e}"));
                        continue;
                    }
                }
            }
            (ParamType::File, ParamValue::List(items)) => {
                let mut abs = Vec::with_capacity(items.len());
                for p in items {
                    match existing_file(name, &source_dir.join(&p)) {
                        Ok(a) => abs.push(a),
                        Err(e) => errors.push(format!("example: {e}")),
                    }
                }
                ParamValue::List(abs)
            }
            (_, v) => v,
        };
        out.insert(name.clone(), v);
    }
    if errors.is_empty() {
        Ok(out)
    } else {
        Err(errors.join("; "))
    }
}

/// `path` as an absolute path to a file that can be read, or an error
/// naming parameter `name`.
pub(crate) fn existing_file(name: &str, path: &Path) -> Result<String, String> {
    let abs = std::path::absolute(path)
        .map_err(|e| format!("param '{name}': {}: {e}", path.display()))?;
    std::fs::File::open(&abs)
        .and_then(|f| f.metadata())
        .map_err(|e| format!("param '{name}': {}: {e}", abs.display()))
        .and_then(|m| {
            if m.is_file() {
                Ok(())
            } else {
                Err(format!("param '{name}': {} is not a file", abs.display()))
            }
        })?;
    abs.into_os_string()
        .into_string()
        .map_err(|_| format!("param '{name}': {} is not UTF-8", path.display()))
}

// ============================================================================
// Placeholders
// ============================================================================

enum Piece<'a> {
    Text(&'a str),
    Param(&'a str),
}

/// Split a string scalar into literal text and `${param:<name>}` pieces.
fn split(s: &str) -> Result<Vec<Piece<'_>>, String> {
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(pos) = rest.find(PLACEHOLDER) {
        if pos > 0 {
            out.push(Piece::Text(&rest[..pos]));
        }
        let after = &rest[pos + PLACEHOLDER.len()..];
        let end = after
            .find('}')
            .ok_or_else(|| format!("unclosed `{PLACEHOLDER}` in {s:?}"))?;
        let name = &after[..end];
        if !is_param_name(name) {
            return Err(format!(
                "`{PLACEHOLDER}{name}}}` in {s:?}: '{name}' is not a parameter name \
                 ([a-z][a-z0-9_]*)"
            ));
        }
        out.push(Piece::Param(name));
        rest = &after[end + 1..];
    }
    if !rest.is_empty() {
        out.push(Piece::Text(rest));
    }
    Ok(out)
}

/// Every parameter a parsed graph references. A placeholder in a mapping
/// KEY is refused: only values are parameterised, so the graph's shape is
/// the publisher's alone.
pub fn placeholders(doc: &serde_yaml::Value) -> Result<BTreeSet<String>, String> {
    fn walk(v: &serde_yaml::Value, out: &mut BTreeSet<String>) -> Result<(), String> {
        match v {
            serde_yaml::Value::String(s) => {
                for p in split(s)? {
                    if let Piece::Param(n) = p {
                        out.insert(n.to_string());
                    }
                }
            }
            serde_yaml::Value::Sequence(seq) => {
                for item in seq {
                    walk(item, out)?;
                }
            }
            serde_yaml::Value::Mapping(map) => {
                for (k, item) in map {
                    if let Some(key) = k.as_str().filter(|key| key.contains(PLACEHOLDER)) {
                        return Err(format!(
                            "placeholder in mapping key {key:?}: only values may be parameterised"
                        ));
                    }
                    walk(item, out)?;
                }
            }
            serde_yaml::Value::Tagged(t) => walk(&t.value, out)?,
            _ => {}
        }
        Ok(())
    }
    let mut out = BTreeSet::new();
    walk(doc, &mut out)?;
    Ok(out)
}

/// Every placeholder declared, every declared param referenced. `what`
/// names the declaring document in the message: `graph` or `stack`.
pub fn check_references(
    params: &BTreeMap<String, ParamSpec>,
    used: &BTreeSet<String>,
    what: &str,
) -> Vec<String> {
    let mut errors = Vec::new();
    let declared: Vec<&str> = params.keys().map(String::as_str).collect();
    let declared = if declared.is_empty() {
        "none".to_string()
    } else {
        declared.join(", ")
    };
    for name in used {
        if !params.contains_key(name) {
            errors.push(format!(
                "the {what} references `{PLACEHOLDER}{name}}}` but `params:` declares no \
                 '{name}' (declared: {declared})"
            ));
        }
    }
    for name in params.keys() {
        if !used.contains(name) {
            errors.push(format!(
                "param '{name}' is declared but the {what} never references \
                 `{PLACEHOLDER}{name}}}`"
            ));
        }
    }
    errors
}

/// Substitute `values` into a parsed graph.
pub fn render(
    doc: &serde_yaml::Value,
    values: &BTreeMap<String, ParamValue>,
) -> Result<serde_yaml::Value, String> {
    let value_of = |name: &str| {
        values
            .get(name)
            .ok_or_else(|| format!("no value for `{PLACEHOLDER}{name}}}`"))
    };
    Ok(match doc {
        serde_yaml::Value::String(s) => {
            let pieces = split(s)?;
            match pieces.as_slice() {
                [Piece::Param(name)] => value_of(name)?.to_yaml(),
                _ if pieces.iter().any(|p| matches!(p, Piece::Param(_))) => {
                    let mut text = String::with_capacity(s.len());
                    for p in &pieces {
                        match p {
                            Piece::Text(t) => text.push_str(t),
                            Piece::Param(name) => match value_of(name)? {
                                ParamValue::String(v) => text.push_str(v),
                                ParamValue::Integer(i) => text.push_str(&i.to_string()),
                                ParamValue::Boolean(_) => {
                                    return Err(format!(
                                        "`{PLACEHOLDER}{name}}}` is a boolean inside other text in \
                                         {s:?}; a boolean may only stand alone as a whole value"
                                    ));
                                }
                                ParamValue::List(_) => {
                                    return Err(format!(
                                        "`{PLACEHOLDER}{name}}}` is a list inside other text in \
                                         {s:?}; a list is the whole `from:` of a build step"
                                    ));
                                }
                            },
                        }
                    }
                    serde_yaml::Value::String(text)
                }
                _ => doc.clone(),
            }
        }
        serde_yaml::Value::Sequence(seq) => serde_yaml::Value::Sequence(
            seq.iter()
                .map(|v| render(v, values))
                .collect::<Result<_, _>>()?,
        ),
        serde_yaml::Value::Mapping(map) => {
            let mut out = serde_yaml::Mapping::with_capacity(map.len());
            for (k, v) in map {
                out.insert(k.clone(), render(v, values)?);
            }
            serde_yaml::Value::Mapping(out)
        }
        serde_yaml::Value::Tagged(t) => {
            serde_yaml::Value::Tagged(Box::new(serde_yaml::value::TaggedValue {
                tag: t.tag.clone(),
                value: render(&t.value, values)?,
            }))
        }
        other => other.clone(),
    })
}

// ============================================================================
// Graphs
// ============================================================================

/// Is `s` an environment reference: `${NAME}` or `${NAME:-default}` with a
/// POSIX name? `${param:<name>}` and `${file:<path>}` are not: their
/// prefix ends in `:` and carries no `-`.
fn environment_reference(s: &str) -> Option<&str> {
    let mut rest = s;
    while let Some(pos) = rest.find("${") {
        let after = &rest[pos + 2..];
        let end = after.find('}').unwrap_or(after.len());
        let expr = &after[..end];
        let name = expr.split_once(":-").map_or(expr, |(n, _)| n);
        let mut bytes = name.bytes();
        let posix = matches!(bytes.next(), Some(b) if b.is_ascii_alphabetic() || b == b'_')
            && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_');
        if posix && end < after.len() {
            return Some(&rest[pos..pos + 2 + end + 1]);
        }
        rest = after;
    }
    None
}

/// Refuse a graph or a stack that reads the environment: neither is
/// substituted against it, so a `${VAR}` left in one would reach a module as
/// text. `what` names the document, `graph` or `stack`, and how its value
/// arrives instead.
pub(crate) fn refuse_environment(doc: &serde_yaml::Value, what: &str) -> Result<(), String> {
    fn first(v: &serde_yaml::Value) -> Option<&str> {
        match v {
            serde_yaml::Value::String(s) => environment_reference(s),
            serde_yaml::Value::Sequence(seq) => seq.iter().find_map(first),
            serde_yaml::Value::Mapping(map) => {
                map.iter().find_map(|(k, v)| first(k).or_else(|| first(v)))
            }
            serde_yaml::Value::Tagged(t) => first(&t.value),
            _ => None,
        }
    }
    let Some(r) = first(doc) else {
        return Ok(());
    };
    let supplied = if what == "stack" {
        "the including graph binds it in its `include:` entry"
    } else {
        "a caller passes it with `--param <name>=<value>`"
    };
    Err(format!(
        "`{r}` reads the environment, and a {what} is never substituted against it — \
         declare the value under `params:` and name it `${{param:<name>}}`; {supplied}"
    ))
}

/// Where a graph names a list param: only as the whole `from:` of an
/// `assets:` entry, which builds one asset per element. Anywhere else a list
/// would make the graph's shape, or a module's value, a function of how many
/// files a run gives. Returns every misplaced reference.
fn list_placement(doc: &serde_yaml::Value, params: &BTreeMap<String, ParamSpec>) -> Vec<String> {
    let is_list = |n: &str| params.get(n).is_some_and(|s| s.list);
    fn walk(
        v: &serde_yaml::Value,
        at: &str,
        is_list: &dyn Fn(&str) -> bool,
        out: &mut Vec<String>,
    ) {
        match v {
            serde_yaml::Value::String(s) => {
                for p in split(s).unwrap_or_default() {
                    if let Piece::Param(n) = p {
                        if is_list(n) {
                            out.push(format!(
                                "{at}: `{PLACEHOLDER}{n}}}` is a list, which a graph names only \
                                 as the whole `from:` of a build step in `assets:`"
                            ));
                        }
                    }
                }
            }
            serde_yaml::Value::Sequence(seq) => {
                for (i, item) in seq.iter().enumerate() {
                    walk(item, &format!("{at}[{i}]"), is_list, out);
                }
            }
            serde_yaml::Value::Mapping(map) => {
                for (k, item) in map {
                    let key = k.as_str().unwrap_or("?");
                    walk(item, &format!("{at}.{key}"), is_list, out);
                }
            }
            serde_yaml::Value::Tagged(t) => walk(&t.value, at, is_list, out),
            _ => {}
        }
    }
    let mut out = Vec::new();
    let Some(map) = doc.as_mapping() else {
        return out;
    };
    for (k, v) in map {
        let key = k.as_str().unwrap_or("?");
        if key != "assets" {
            walk(v, key, &is_list, &mut out);
            continue;
        }
        let Some(entries) = v.as_sequence() else {
            walk(v, key, &is_list, &mut out);
            continue;
        };
        for (i, entry) in entries.iter().enumerate() {
            let at = format!("assets[{i}]");
            let Some(fields) = entry.as_mapping() else {
                walk(entry, &at, &is_list, &mut out);
                continue;
            };
            for (fk, fv) in fields {
                let field = fk.as_str().unwrap_or("?");
                let whole = fv.as_str().and_then(|s| match split(s).ok()?.as_slice() {
                    [Piece::Param(n)] => Some(n.to_string()),
                    _ => None,
                });
                if field == "from" && whole.is_some() {
                    continue;
                }
                walk(fv, &format!("{at}.{field}"), &is_list, &mut out);
            }
        }
    }
    out
}

/// A parsed graph: its document without `params:`, and its checked schema.
#[derive(Clone, Debug)]
pub struct Graph {
    /// The document, `params:` removed, placeholders unrendered.
    pub doc: serde_yaml::Value,
    /// The declared params.
    pub params: BTreeMap<String, ParamSpec>,
}

/// Parse graph text: refuse an environment reference, take the declared
/// `params:` and check them, and check every placeholder is declared and
/// every declared param referenced. Every violation is reported together.
pub fn parse_graph(text: &str) -> Result<Graph, String> {
    let mut doc: serde_yaml::Value =
        serde_yaml::from_str(text).map_err(|e| format!("parse graph: {e}"))?;
    refuse_environment(&doc, "graph")?;
    let declared = doc
        .as_mapping_mut()
        .and_then(|m| m.remove(PARAMS_KEY))
        .unwrap_or(serde_yaml::Value::Null);
    let params = parse_params(&declared)?;
    let mut errors = validate_schema(&params);
    match placeholders(&doc) {
        Ok(used) => errors.extend(check_references(&params, &used, "graph")),
        Err(e) => errors.push(e),
    }
    errors.extend(list_placement(&doc, &params));
    if errors.is_empty() {
        Ok(Graph { doc, params })
    } else {
        Err(errors.join("\n"))
    }
}

/// Graph text → the graph one run builds: parse, check, substitute
/// `values`, drop what a disabled include brought in
/// ([`crate::stack::drop_disabled`]), serialise without `params:`.
pub fn render_graph_text(
    template: &str,
    values: &BTreeMap<String, ParamValue>,
) -> Result<String, String> {
    let graph = parse_graph(template)?;
    let mut rendered = render(&graph.doc, values)?;
    crate::stack::drop_disabled(&mut rendered)?;
    serde_yaml::to_string(&rendered).map_err(|e| format!("serialise graph: {e}"))
}

/// What the graphs one command reads are rendered with.
#[derive(Clone, Debug)]
pub enum Values {
    /// A check: every param's default, else its example.
    Check,
    /// A run or a build: the values a caller gave (`--params` file, then
    /// `--param` flags), with defaults for the rest. A `file` param's path
    /// in the values file is relative to `file_dir`, the values file's
    /// directory.
    Given {
        file: BTreeMap<String, toml::Value>,
        file_dir: Option<PathBuf>,
        flags: Vec<(String, String)>,
    },
}

impl Values {
    /// Resolve the values a graph declaring `params` renders with. A `file`
    /// example is relative to `graph_dir`.
    pub fn resolve(
        &self,
        params: &BTreeMap<String, ParamSpec>,
        graph_dir: &Path,
    ) -> Result<BTreeMap<String, ParamValue>, String> {
        match self {
            Values::Check => check_values(params, graph_dir),
            Values::Given {
                file,
                file_dir,
                flags,
            } => {
                let mut file = file.clone();
                if let Some(dir) = file_dir {
                    let anchor = |v: &mut toml::Value| {
                        if let toml::Value::String(p) = v {
                            *p = dir.join(&*p).to_string_lossy().into_owned();
                        }
                    };
                    for (name, v) in file.iter_mut() {
                        if !params.get(name).is_some_and(|s| s.ty == ParamType::File) {
                            continue;
                        }
                        match v {
                            toml::Value::Array(items) => items.iter_mut().for_each(anchor),
                            v => anchor(v),
                        }
                    }
                }
                resolve_values(params, &file, flags)
            }
        }
    }
}

static VALUES: std::sync::OnceLock<Values> = std::sync::OnceLock::new();

/// Is this process checking graphs (`fluxor build --check`) rather than
/// building or running them? A check validates a graph without the
/// deployment's files: a certificate, key or trust bundle a module embeds
/// at build (`cert_file`, `key_file`, `trust` written `${file:…}`, the form
/// for targets with no file surface at runtime) is decoded when it is there
/// and stood in for at a nominal size when it is not, so an example does
/// not depend on a file only its operator has. A build still reads every
/// one of them and fails on a missing one. A bare path is the module's to
/// read at runtime, and neither a check nor a build reads it.
pub fn checking() -> bool {
    matches!(VALUES.get(), Some(Values::Check))
}

/// Set what this process renders graphs with. The command's dispatch sets
/// it once, before any graph is read; unset is a build given no values.
pub fn set_values(values: Values) {
    let _ = VALUES.set(values);
}

/// The values a graph declaring `params` renders with in this process. A
/// `file` example is relative to `graph_dir`.
pub fn values_for(
    params: &BTreeMap<String, ParamSpec>,
    graph_dir: &Path,
) -> Result<BTreeMap<String, ParamValue>, String> {
    match VALUES.get() {
        Some(v) => v.resolve(params, graph_dir),
        None => resolve_values(params, &BTreeMap::new(), &[]),
    }
}

// ============================================================================
// Run-time values
// ============================================================================

/// One `--param name=value`.
pub fn parse_flag(raw: &str) -> Result<(String, String), String> {
    let (name, value) = raw
        .split_once('=')
        .ok_or_else(|| format!("--param {raw:?}: expected NAME=VALUE"))?;
    Ok((name.to_string(), value.to_string()))
}

/// A `--params` values file: one flat TOML table of `name = value`, a list
/// param's value an array.
pub fn read_values_file(path: &Path) -> Result<BTreeMap<String, toml::Value>, String> {
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("--params {}: {e}", path.display()))?;
    let table: toml::Table =
        toml::from_str(&text).map_err(|e| format!("--params {}: {e}", path.display()))?;
    let mut out = BTreeMap::new();
    for (k, v) in table {
        if matches!(v, toml::Value::Table(_)) {
            return Err(format!(
                "--params {}: '{k}' is {}; a values file is one flat table of name = value",
                path.display(),
                toml_type_word(&v)
            ));
        }
        out.insert(k, v);
    }
    Ok(out)
}

/// A `--param` string as the declared type.
fn typed_flag(name: &str, ty: ParamType, raw: &str) -> Result<ParamValue, String> {
    match ty {
        ParamType::String | ParamType::File => Ok(ParamValue::String(raw.to_string())),
        ParamType::Integer => raw.parse::<i64>().map(ParamValue::Integer).map_err(|_| {
            format!("--param {name}={raw}: '{name}' is an integer, and {raw:?} is not one")
        }),
        ParamType::Boolean => match raw {
            "true" => Ok(ParamValue::Boolean(true)),
            "false" => Ok(ParamValue::Boolean(false)),
            _ => Err(format!(
                "--param {name}={raw}: '{name}' is a boolean (true or false)"
            )),
        },
    }
}

/// The values one run uses: the `--params` file, overridden by `--param`
/// flags, with defaults for the rest. A list param takes its flag once per
/// element, in order (`--param font=a --param font=b`); flags for it replace
/// the file's array, and an optional list none gives is empty. Every
/// refusal — an unknown name, a
/// missing required value, a type or range error, a file that is not there,
/// values given to a graph that declares no params — is collected and
/// reported together. A file value becomes the file's absolute path; a
/// relative one is taken from the working directory (the caller makes a
/// values file's paths relative to that file first).
pub fn resolve_values(
    params: &BTreeMap<String, ParamSpec>,
    file: &BTreeMap<String, toml::Value>,
    flags: &[(String, String)],
) -> Result<BTreeMap<String, ParamValue>, String> {
    if params.is_empty() {
        if file.is_empty() && flags.is_empty() {
            return Ok(BTreeMap::new());
        }
        return Err(
            "this graph declares no params; --param and --params do not apply to it".into(),
        );
    }
    let declared = params
        .keys()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(", ");
    let mut errors = Vec::new();
    let mut values: BTreeMap<String, ParamValue> = BTreeMap::new();

    for (name, v) in file {
        let Some(spec) = params.get(name) else {
            errors.push(format!(
                "unknown param '{name}' in --params (declared: {declared})"
            ));
            continue;
        };
        match typed_toml_spec(&format!("--params '{name}'"), spec, v)
            .and_then(|pv| check_value(name, spec, &pv).map(|()| pv))
        {
            Ok(pv) => {
                values.insert(name.clone(), pv);
            }
            Err(e) => errors.push(e),
        }
    }

    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut lists: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for (name, raw) in flags {
        let Some(spec) = params.get(name) else {
            errors.push(format!("unknown param '{name}' (declared: {declared})"));
            continue;
        };
        if spec.list {
            lists.entry(name).or_default().push(raw.clone());
            continue;
        }
        if !seen.insert(name) {
            errors.push(format!("--param {name} is given more than once"));
            continue;
        }
        match typed_flag(name, spec.ty, raw)
            .and_then(|pv| check_value(name, spec, &pv).map(|()| pv))
        {
            Ok(pv) => {
                values.insert(name.clone(), pv);
            }
            Err(e) => errors.push(e),
        }
    }
    for (name, items) in lists {
        let pv = ParamValue::List(items);
        match check_value(name, &params[name], &pv) {
            Ok(()) => {
                values.insert(name.to_string(), pv);
            }
            Err(e) => errors.push(e),
        }
    }

    for (name, spec) in params {
        if spec.ty == ParamType::File {
            match values.get(name) {
                Some(ParamValue::String(p)) => match existing_file(name, Path::new(p)) {
                    Ok(abs) => {
                        values.insert(name.clone(), ParamValue::String(abs));
                    }
                    Err(e) => errors.push(e),
                },
                Some(ParamValue::List(items)) => {
                    let mut abs = Vec::with_capacity(items.len());
                    for p in items {
                        match existing_file(name, Path::new(p)) {
                            Ok(a) => abs.push(a),
                            Err(e) => errors.push(e),
                        }
                    }
                    values.insert(name.clone(), ParamValue::List(abs));
                }
                _ => {}
            }
        }
        if values.contains_key(name) {
            continue;
        }
        match &spec.default {
            Some(d) if names_build(d) => errors.push(build_default_unfilled(name)),
            Some(d) => {
                values.insert(name.clone(), d.clone());
            }
            None if spec.list && !spec.required => {
                values.insert(name.clone(), ParamValue::List(Vec::new()));
            }
            None => errors.push(format!(
                "missing required param '{name}'{}",
                spec.description
                    .as_deref()
                    .map(|d| format!(" ({d})"))
                    .unwrap_or_default()
            )),
        }
    }

    if errors.is_empty() {
        Ok(values)
    } else {
        Err(errors.join("\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `params:` mapping, parsed and validated.
    fn schema(yaml: &str) -> Result<BTreeMap<String, ParamSpec>, String> {
        let v: serde_yaml::Value = serde_yaml::from_str(yaml).unwrap();
        let params = parse_params(&v)?;
        let errors = validate_schema(&params);
        if errors.is_empty() {
            Ok(params)
        } else {
            Err(errors.join("; "))
        }
    }

    #[test]
    fn a_default_may_name_the_build_and_only_a_build_step_fills_it() {
        let p = schema(
            "t: { type: string, default: \"${build:runtime}\", values: [bcm2712, rp2350], \
             example: bcm2712 }",
        )
        .unwrap();
        assert!(names_build(p["t"].default.as_ref().unwrap()));
        let e = resolve_values(&p, &BTreeMap::new(), &[]).unwrap_err();
        assert!(e.contains("param 't' defaults to the build"), "{e}");
        let given = resolve_values(&p, &BTreeMap::new(), &[("t".into(), "rp2350".into())]);
        assert_eq!(given.unwrap()["t"], ParamValue::String("rp2350".into()));
        let checked = check_values(&p, Path::new(".")).unwrap();
        assert_eq!(checked["t"], ParamValue::String("bcm2712".into()));

        for (yaml, says) in [
            (
                "t: { type: string, default: \"${build:runtime}\" }",
                "gives no example",
            ),
            (
                "t: { type: string, default: \"${build:host}\", example: x }",
                "names nothing of the build",
            ),
            (
                "t: { type: string, default: \"${build:runtime\", example: x }",
                "unclosed",
            ),
        ] {
            let e = schema(yaml).unwrap_err();
            assert!(e.contains(says), "{yaml}: {e}");
        }
        assert_eq!(
            render_build("--t=${build:target}/${build:runtime}", |n| n.to_uppercase()),
            Ok("--t=TARGET/RUNTIME".into())
        );
    }

    const GOOD: &str = r#"
port:
  type: integer
  default: 9100
  min: 1
  max: 65535
  description: TCP port
wal_dir:
  type: string
  required: true
  example: /var/lib/wal
verbose:
  type: boolean
  default: false
"#;

    #[test]
    fn a_well_formed_schema_parses() {
        let p = schema(GOOD).unwrap();
        assert_eq!(p["port"].default, Some(ParamValue::Integer(9100)));
        assert!(p["wal_dir"].required);
        assert_eq!(p["verbose"].ty, ParamType::Boolean);
    }

    #[test]
    fn schema_refusals_are_precise() {
        let cases: &[(&str, &str)] = &[
            (
                "p: {type: integer, required: true, default: 1, example: 1}",
                "required and also declares a default",
            ),
            (
                "p: {type: integer, default: x}",
                "default must be an integer, got a string",
            ),
            (
                "p: {type: integer, default: 0, min: 1}",
                "below its minimum 1",
            ),
            (
                "p: {type: integer, default: 5, min: 9, max: 2}",
                "min 9 above max 2",
            ),
            ("p: {type: string, default: a, min: 1}", "integers only"),
            ("P: {type: string, default: a}", "not [a-z]"),
            (
                "p: {type: string, default: a, bogus: 1}",
                "unknown field `bogus`",
            ),
            ("p: {type: float, default: 1.0}", "unknown variant"),
            ("p: {type: string}", "declares no default"),
            ("p: {type: string, required: true}", "declares no example"),
            (
                "p: {type: integer, default: 1, values: [a]}",
                "an enumeration is a string's",
            ),
            (
                "p: {type: string, default: c, values: [a, b]}",
                "is not one of its values: a, b",
            ),
            (
                "p: {type: string, default: a, values: [a, a]}",
                "lists value \"a\" twice",
            ),
            (
                "p: {type: string, default: a, values: [a, \"\"]}",
                "is not a value",
            ),
        ];
        for (text, want) in cases {
            let e = schema(text).unwrap_err();
            assert!(e.contains(want), "{text}\n→ {e}\n(wanted {want:?})");
        }
    }

    /// A string's `values:` is the only values it takes, from any source,
    /// and the refusal lists them.
    #[test]
    fn an_enumerated_string_takes_only_its_values() {
        let p = schema("codec: {type: string, default: h264, values: [h264, hevc, vp8]}").unwrap();
        assert_eq!(p["codec"].values, ["h264", "hevc", "vp8"]);
        let v = resolve_values(&p, &BTreeMap::new(), &[("codec".into(), "vp8".into())]).unwrap();
        assert_eq!(v["codec"], ParamValue::String("vp8".into()));
        let e =
            resolve_values(&p, &BTreeMap::new(), &[("codec".into(), "av1".into())]).unwrap_err();
        assert!(
            e.contains("\"av1\" is not one of its values: h264, hevc, vp8"),
            "{e}"
        );
        let mut many = String::from("s: {type: string, default: v0, values: [");
        for i in 0..=MAX_PARAM_VALUES {
            many.push_str(&format!("v{i}, "));
        }
        many.push_str("]}");
        assert!(schema(&many).unwrap_err().contains("MAX_PARAM_VALUES"));
        let json = serde_json::to_string(&p).unwrap();
        assert!(json.contains(r#""values":["h264","hevc","vp8"]"#), "{json}");
        let plain = schema("n: {type: integer, default: 1}").unwrap();
        assert!(!serde_json::to_string(&plain).unwrap().contains("values"));
    }

    #[test]
    fn the_param_ceiling_and_string_ceiling_refuse() {
        let mut text = String::new();
        for i in 0..=MAX_PARAMS {
            text.push_str(&format!("p{i}: {{type: integer, default: 1}}\n"));
        }
        assert!(schema(&text).unwrap_err().contains("MAX_PARAMS"));
        let long = "x".repeat(MAX_PARAM_STRING_BYTES + 1);
        let e = schema(&format!("s: {{type: string, default: {long}}}\n")).unwrap_err();
        assert!(e.contains("MAX_PARAM_STRING_BYTES"), "{e}");
    }

    #[test]
    fn exact_placeholders_become_typed_nodes_and_embedded_ones_interpolate() {
        let g = parse_graph(&format!(
            "params:\n{}\nmodules:\n  - name: m\n    port: ${{param:port}}\n    on: \
             ${{param:verbose}}\n    path: \"${{param:wal_dir}}/seg-${{param:port}}\"\n",
            GOOD.lines()
                .map(|l| format!("  {l}"))
                .collect::<Vec<_>>()
                .join("\n")
        ))
        .unwrap();
        assert_eq!(
            g.params.keys().collect::<Vec<_>>(),
            vec!["port", "verbose", "wal_dir"]
        );
        assert!(g.doc.get(PARAMS_KEY).is_none(), "params: is taken off");
        let values: BTreeMap<String, ParamValue> = [
            ("port".to_string(), ParamValue::Integer(9200)),
            ("verbose".to_string(), ParamValue::Boolean(true)),
            ("wal_dir".to_string(), ParamValue::String("/w".into())),
        ]
        .into();
        let out = render(&g.doc, &values).unwrap();
        let m = &out["modules"][0];
        assert_eq!(m["port"], serde_yaml::Value::Number(9200.into()));
        assert_eq!(m["on"], serde_yaml::Value::Bool(true));
        assert_eq!(m["path"], serde_yaml::Value::String("/w/seg-9200".into()));
    }

    #[test]
    fn a_graph_that_reads_the_environment_is_refused() {
        for text in [
            "modules:\n  - name: m\n    port: ${PORT}\n",
            "modules:\n  - name: m\n    host: \"a-${HOST:-x}\"\n",
            "modules:\n  - name: m\n    list: [\"${_U1}\"]\n",
        ] {
            let e = parse_graph(text).unwrap_err();
            assert!(
                e.contains("reads the environment") && e.contains("params:"),
                "{text}: {e}"
            );
        }
        // Neither a param, a file source spec, nor a comment is one.
        let g = parse_graph(
            "# ${HOME} in a comment\nparams:\n  p: {type: string, default: a}\nmodules:\n  \
             - name: m\n    a: ${param:p}\n    trust: \"${file:ca.pem}\"\n    b: \"$5 ${ x\"\n",
        )
        .unwrap();
        assert_eq!(
            g.doc["modules"][0]["trust"].as_str(),
            Some("${file:ca.pem}")
        );
    }

    #[test]
    fn a_value_cannot_inject_yaml() {
        let template = "params:\n  p: {type: string, default: a}\nmodules:\n  - name: m\n    \
                        path: ${param:p}\n    label: \"x-${param:p}\"\n";
        let evil = "a\n  - name: injected\n    path: ${HOME}";
        let values: BTreeMap<String, ParamValue> =
            [("p".to_string(), ParamValue::String(evil.into()))].into();
        let text = render_graph_text(template, &values).unwrap();
        let reread: serde_yaml::Value = serde_yaml::from_str(&text).unwrap();
        let modules = reread["modules"].as_sequence().unwrap();
        assert_eq!(modules.len(), 1);
        assert_eq!(modules[0]["path"].as_str(), Some(evil));
        assert_eq!(
            modules[0]["label"].as_str().map(str::to_string),
            Some(format!("x-{evil}"))
        );
        assert!(reread.get(PARAMS_KEY).is_none());
    }

    #[test]
    fn booleans_cannot_sit_inside_text_and_keys_cannot_be_placeholders() {
        let doc: serde_yaml::Value = serde_yaml::from_str("a: \"x${param:b}\"\n").unwrap();
        let values: BTreeMap<String, ParamValue> =
            [("b".to_string(), ParamValue::Boolean(true))].into();
        assert!(render(&doc, &values).unwrap_err().contains("boolean"));
        let doc: serde_yaml::Value = serde_yaml::from_str("\"${param:k}\": 1\n").unwrap();
        assert!(placeholders(&doc).unwrap_err().contains("mapping key"));
        let doc: serde_yaml::Value = serde_yaml::from_str("a: \"${param:Bad}\"\n").unwrap();
        assert!(placeholders(&doc)
            .unwrap_err()
            .contains("not a parameter name"));
        let doc: serde_yaml::Value = serde_yaml::from_str("a: \"${param:open\"\n").unwrap();
        assert!(placeholders(&doc).unwrap_err().contains("unclosed"));
    }

    #[test]
    fn references_must_match_declarations_both_ways() {
        let p = schema(GOOD).unwrap();
        let used: BTreeSet<String> = ["port", "wal_dir", "ghost"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let errors = check_references(&p, &used, "graph").join("; ");
        assert!(
            errors.contains("`${param:ghost}` but `params:` declares no 'ghost'"),
            "{errors}"
        );
        assert!(
            errors.contains("param 'verbose' is declared but the graph never references"),
            "{errors}"
        );
        let e =
            parse_graph("params:\n  n: {type: integer, default: 1}\nmodules: []\n").unwrap_err();
        assert!(e.contains("param 'n' is declared"), "{e}");
    }

    #[test]
    fn run_values_resolve_and_refuse() {
        let p = schema(GOOD).unwrap();
        let flag = |s: &str| parse_flag(s).unwrap();

        let v = resolve_values(&p, &BTreeMap::new(), &[flag("wal_dir=/w")]).unwrap();
        assert_eq!(v["port"], ParamValue::Integer(9100));
        assert_eq!(v["verbose"], ParamValue::Boolean(false));

        // The flag overrides the file.
        let file: BTreeMap<String, toml::Value> = [
            ("port".to_string(), toml::Value::Integer(1000)),
            ("wal_dir".to_string(), toml::Value::String("/f".into())),
        ]
        .into();
        let v = resolve_values(&p, &file, &[flag("port=2000")]).unwrap();
        assert_eq!(v["port"], ParamValue::Integer(2000));
        assert_eq!(v["wal_dir"], ParamValue::String("/f".into()));

        let e = resolve_values(&p, &BTreeMap::new(), &[flag("bogus=1")]).unwrap_err();
        assert!(
            e.contains("unknown param 'bogus' (declared: port, verbose, wal_dir)"),
            "{e}"
        );
        assert!(e.contains("missing required param 'wal_dir'"), "{e}");
        let e = resolve_values(
            &p,
            &BTreeMap::new(),
            &[flag("wal_dir=/w"), flag("port=abc")],
        )
        .unwrap_err();
        assert!(e.contains("'port' is an integer"), "{e}");
        let e = resolve_values(
            &p,
            &BTreeMap::new(),
            &[flag("wal_dir=/w"), flag("port=70000")],
        )
        .unwrap_err();
        assert!(e.contains("above its maximum 65535"), "{e}");
        let e = resolve_values(
            &p,
            &BTreeMap::new(),
            &[flag("wal_dir=/w"), flag("verbose=yes")],
        )
        .unwrap_err();
        assert!(e.contains("boolean"), "{e}");
        let file: BTreeMap<String, toml::Value> =
            [("port".to_string(), toml::Value::String("1".into()))].into();
        let e = resolve_values(&p, &file, &[flag("wal_dir=/w")]).unwrap_err();
        assert!(e.contains("must be an integer, got a string"), "{e}");
        let e = resolve_values(
            &p,
            &BTreeMap::new(),
            &[flag("wal_dir=/a"), flag("wal_dir=/b")],
        )
        .unwrap_err();
        assert!(e.contains("more than once"), "{e}");

        let e = resolve_values(&BTreeMap::new(), &BTreeMap::new(), &[flag("port=1")]).unwrap_err();
        assert!(e.contains("declares no params"), "{e}");
        assert!(resolve_values(&BTreeMap::new(), &BTreeMap::new(), &[]).is_ok());
    }

    #[test]
    fn every_missing_required_param_is_named() {
        let p = schema(
            "a: {type: string, required: true, example: x}\n\
             b: {type: integer, required: true, example: 1, description: the b}\n",
        )
        .unwrap();
        let e = resolve_values(&p, &BTreeMap::new(), &[]).unwrap_err();
        assert!(e.contains("missing required param 'a'"), "{e}");
        assert!(e.contains("missing required param 'b' (the b)"), "{e}");
    }

    /// A scratch directory holding `ca.pem`, unique to this test.
    fn scratch_with_ca(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("fluxor-file-param-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("testdata")).unwrap();
        std::fs::write(dir.join("testdata/ca.pem"), "pem").unwrap();
        dir
    }

    const FILE_SCHEMA: &str =
        "ca: {type: file, required: true, example: testdata/ca.pem, description: CA bundle}\n";

    #[test]
    fn a_file_param_is_required_and_has_no_default() {
        assert!(schema(FILE_SCHEMA).is_ok());
        let e = schema("ca: {type: file, default: /etc/ca.pem}").unwrap_err();
        assert!(e.contains("is a file and declares a default"), "{e}");
        let e = schema("ca: {type: file, required: true, example: 3}").unwrap_err();
        assert!(e.contains("must be a file path, got an integer"), "{e}");
    }

    #[test]
    fn a_file_value_is_its_absolute_path_and_must_be_there() {
        let flag = |s: &str| parse_flag(s).unwrap();
        let dir = scratch_with_ca("run");
        let p = schema(FILE_SCHEMA).unwrap();
        let ca = dir.join("testdata/ca.pem");
        let v = resolve_values(
            &p,
            &BTreeMap::new(),
            &[flag(&format!("ca={}", ca.display()))],
        )
        .unwrap();
        assert_eq!(v["ca"], ParamValue::String(ca.display().to_string()));

        let missing = dir.join("nope.pem");
        let e = resolve_values(
            &p,
            &BTreeMap::new(),
            &[flag(&format!("ca={}", missing.display()))],
        )
        .unwrap_err();
        assert!(e.contains("param 'ca'") && e.contains("nope.pem"), "{e}");
        let e = resolve_values(
            &p,
            &BTreeMap::new(),
            &[flag(&format!("ca={}", dir.display()))],
        )
        .unwrap_err();
        assert!(e.contains("is not a file"), "{e}");

        // The graph names it where a module takes a path, alone or inside a
        // `${file:..}` source spec.
        let template = "params:\n  ca: {type: file, required: true, example: x}\nmodules:\n  \
                        - name: tls\n    trust: \"${file:${param:ca}}\"\n    \
                        cert_file: ${param:ca}\n";
        let text = render_graph_text(template, &v).unwrap();
        let reread: serde_yaml::Value = serde_yaml::from_str(&text).unwrap();
        let m = &reread["modules"][0];
        assert_eq!(
            m["trust"],
            serde_yaml::Value::String(format!("${{file:{}}}", ca.display()))
        );
        assert_eq!(
            m["cert_file"],
            serde_yaml::Value::String(ca.display().to_string())
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_file_example_is_a_sample_beside_the_declaring_document() {
        let dir = scratch_with_ca("check");
        let p = schema(FILE_SCHEMA).unwrap();
        let v = check_values(&p, &dir).unwrap();
        assert_eq!(
            v["ca"],
            ParamValue::String(dir.join("testdata/ca.pem").display().to_string())
        );
        let e = check_values(&p, &dir.join("elsewhere")).unwrap_err();
        assert!(e.contains("example: param 'ca'"), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    const LIST_SCHEMA: &str = "fonts: {type: file, list: true, example: [testdata/ca.pem]}\n";

    #[test]
    fn a_list_is_of_files_and_declares_no_default() {
        let p = schema(LIST_SCHEMA).unwrap();
        assert!(p["fonts"].list && !p["fonts"].required);
        assert!(schema("fonts: {type: file, list: true}").is_ok());
        let cases: &[(&str, &str)] = &[
            (
                "f: {type: string, list: true, example: [a]}",
                "a list is of files",
            ),
            (
                "f: {type: file, list: true, default: [a]}",
                "is a file and declares a default",
            ),
            (
                "f: {type: file, list: true, required: true, example: []}",
                "takes at least one value",
            ),
            (
                "f: {type: file, list: true, required: true}",
                "declares no example",
            ),
            (
                "f: {type: file, list: true, example: a}",
                "must be a list of file paths, got a string",
            ),
            (
                "f: {type: file, example: [a]}",
                "must be a file path, got an array",
            ),
        ];
        for (text, want) in cases {
            let e = schema(text).unwrap_err();
            assert!(e.contains(want), "{text}\n→ {e}\n(wanted {want:?})");
        }
        let json = serde_json::to_string(&p).unwrap();
        assert!(json.contains(r#""list":true"#), "{json}");
        let back: BTreeMap<String, ParamSpec> = serde_json::from_str(&json).unwrap();
        assert_eq!(back, p);
        let one = schema(FILE_SCHEMA).unwrap();
        assert!(!serde_json::to_string(&one).unwrap().contains("list"));
    }

    #[test]
    fn a_list_takes_its_flag_once_per_file_and_is_empty_when_none_is_given() {
        let flag = |s: &str| parse_flag(s).unwrap();
        let dir = scratch_with_ca("list");
        std::fs::write(dir.join("testdata/b.pem"), "pem").unwrap();
        let a = dir.join("testdata/ca.pem").display().to_string();
        let b = dir.join("testdata/b.pem").display().to_string();
        let p = schema(LIST_SCHEMA).unwrap();

        let v = resolve_values(&p, &BTreeMap::new(), &[]).unwrap();
        assert_eq!(v["fonts"], ParamValue::List(Vec::new()));
        let v = resolve_values(
            &p,
            &BTreeMap::new(),
            &[flag(&format!("fonts={b}")), flag(&format!("fonts={a}"))],
        )
        .unwrap();
        assert_eq!(v["fonts"], ParamValue::List(vec![b.clone(), a.clone()]));

        // A values file gives an array; flags replace it.
        let file: BTreeMap<String, toml::Value> = [(
            "fonts".to_string(),
            toml::Value::Array(vec![toml::Value::String(a.clone())]),
        )]
        .into();
        let v = resolve_values(&p, &file, &[]).unwrap();
        assert_eq!(v["fonts"], ParamValue::List(vec![a.clone()]));
        let v = resolve_values(&p, &file, &[flag(&format!("fonts={b}"))]).unwrap();
        assert_eq!(v["fonts"], ParamValue::List(vec![b.clone()]));

        let e = resolve_values(
            &p,
            &BTreeMap::new(),
            &[flag(&format!("fonts={a}")), flag("fonts=/nope/x.pem")],
        )
        .unwrap_err();
        assert!(e.contains("param 'fonts'") && e.contains("x.pem"), "{e}");
        let many: Vec<(String, String)> = (0..=MAX_LIST_ITEMS)
            .map(|_| ("fonts".to_string(), a.clone()))
            .collect();
        let e = resolve_values(&p, &BTreeMap::new(), &many).unwrap_err();
        assert!(e.contains("MAX_LIST_ITEMS"), "{e}");
        let file: BTreeMap<String, toml::Value> =
            [("fonts".to_string(), toml::Value::String(a.clone()))].into();
        let e = resolve_values(&p, &file, &[]).unwrap_err();
        assert!(e.contains("must be a list of file paths"), "{e}");

        let required =
            schema("fonts: {type: file, list: true, required: true, example: [x]}").unwrap();
        let e = resolve_values(&required, &BTreeMap::new(), &[]).unwrap_err();
        assert!(e.contains("missing required param 'fonts'"), "{e}");

        // A check takes the example, each path beside the declaring document.
        let v = check_values(&p, &dir).unwrap();
        assert_eq!(v["fonts"], ParamValue::List(vec![a.clone()]));
        let bare = schema("fonts: {type: file, list: true}").unwrap();
        assert_eq!(
            check_values(&bare, &dir).unwrap()["fonts"],
            ParamValue::List(Vec::new())
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_list_renders_only_as_the_whole_from_of_a_build_step() {
        let template = "params:\n  fonts: {type: file, list: true}\nassets:\n  - { name: f.gpk, \
                        build: \"@bake\", from: \"${param:fonts}\" }\nmodules:\n  - name: m\n";
        let values: BTreeMap<String, ParamValue> = [(
            "fonts".to_string(),
            ParamValue::List(vec!["/a.ttf".into(), "/b.ttf".into()]),
        )]
        .into();
        let text = render_graph_text(template, &values).unwrap();
        let reread: serde_yaml::Value = serde_yaml::from_str(&text).unwrap();
        assert_eq!(
            reread["assets"][0]["from"],
            serde_yaml::from_str::<serde_yaml::Value>("[/a.ttf, /b.ttf]").unwrap()
        );
        for (misplaced, at) in [
            ("modules:\n  - name: m\n    fonts: ${param:fonts}\n", "modules[0].fonts"),
            (
                "assets:\n  - { name: f, build: \"@b\", from: \"x/${param:fonts}\" }\n",
                "assets[0].from",
            ),
            (
                "assets:\n  - { name: f, build: \"@b\", from: a, params: { p: \"${param:fonts}\" } }\n",
                "assets[0].params.p",
            ),
            ("assets:\n  - \"${param:fonts}\"\n", "assets[0]"),
            (
                "include:\n  - { stack: \"@s\", as: s, params: { f: \"${param:fonts}\" } }\n",
                "include[0].params.f",
            ),
        ] {
            let e = parse_graph(&format!(
                "params:\n  fonts: {{type: file, list: true}}\n{misplaced}"
            ))
            .unwrap_err();
            assert!(
                e.contains(&format!("{at}: `${{param:fonts}}` is a list")),
                "{misplaced}: {e}"
            );
        }
    }

    #[test]
    fn workload_json_round_trips_the_schema() {
        let p = schema(GOOD).unwrap();
        let json = serde_json::to_string(&p).unwrap();
        let back: BTreeMap<String, ParamSpec> = serde_json::from_str(&json).unwrap();
        assert_eq!(back, p);
        assert!(serde_json::from_str::<ParamSpec>(r#"{"type":"string","extra":1}"#).is_err());
    }
}
