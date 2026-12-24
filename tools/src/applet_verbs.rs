//! Applet verbs and compose-time options.
//!
//! A `role = "cli"` package may declare verbs: `[[verb]]` in its
//! `workload.toml`, each with typed options and operands, and each process host
//! `[[implementation]]` naming the verb it serves and, with `when`, the
//! values of the verb's selecting options it is chosen for. The fluxor CLI
//! parses an applet's argv before composing anything: the first argument
//! picks the verb, the options and operands become the params of the graph
//! the selection names, and only the tokens after the first `--` reach the
//! program's `cli_in`. A package without verbs is unchanged: its whole argv
//! goes to `cli_in`.
//!
//! Everything here is a pure function of the argv and the package: the
//! parse reads no environment, no directory and no file's content, so one
//! argv composes one graph. A `file` value is made absolute against the
//! working directory and must name a readable file, which can refuse a run
//! but never changes the graph chosen.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::params::{self, ParamSpec, ParamType, ParamValue};

/// Most verbs one package declares.
pub const MAX_VERBS: usize = 32;
/// Most options and operands one verb declares.
pub const MAX_ARGS: usize = params::MAX_PARAMS;
/// Most selecting options and operands one verb declares.
pub const MAX_SELECTING: usize = 4;
/// Most implementations one verb package declares.
pub const MAX_IMPLEMENTATIONS: usize = 128;
/// Most aliases one option declares.
pub const MAX_ALIASES: usize = 4;
/// Longest verb name, in bytes.
pub const MAX_VERB_NAME_BYTES: usize = 32;
/// Longest option or operand name, in bytes.
pub const MAX_ARG_NAME_BYTES: usize = params::MAX_PARAM_NAME_BYTES;

/// The reserved token that prints help and composes nothing.
pub const HELP: &str = "--help";
/// The reserved token that prints the rendered graph and composes nothing.
pub const PRINT_GRAPH: &str = "--print-graph";
/// The one value of a verb's `forward`.
pub const FORWARD_ALL: &str = "all";
/// A `default_from` rule: the extension of the named option's value.
pub const BY_EXTENSION: &str = "extension";
/// A `default_from` rule: the scheme of the named `file` option's value,
/// one of its `urls` when the value is such a URL, else [`PATH_SCHEME`].
pub const BY_SCHEME: &str = "scheme";
/// What [`BY_SCHEME`] gives for a value that is a path.
pub const PATH_SCHEME: &str = "file";

// ============================================================================
// Declarations, as `workload.json` carries them
// ============================================================================

/// One verb: a topology the first argument picks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Verb {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    /// `all`: every token after the verb reaches `cli_in` as it is, for a
    /// module that parses its own argv. Such a verb declares no options.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forward: Option<String>,
    /// Positional operands, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub operands: Vec<Arg>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<Arg>,
}

/// One option (`long`, with `short` and `aliases`) or operand (`name`),
/// typed as a param is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Arg {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub long: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(rename = "type")]
    pub ty: ParamType,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<ParamValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<i64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub example: Option<ParamValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_from: Option<DefaultFrom>,
    /// Its value chooses among the verb's implementations (`when`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub selects: bool,
    /// A file option given once per file (`--font a.ttf --font b.ttf`),
    /// binding a list param; absent, the list is empty.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub multiple: bool,
    /// The URL schemes a `file` value may also be (`urls = ["http",
    /// "https"]`): a value `<scheme>://…` of one of them is passed as it
    /// is, neither made absolute nor checked for a file.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub urls: Vec<String>,
    /// The graph param it binds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub param: Option<String>,
    /// Graph params its value sets: for each of its `values`, the literal
    /// each param takes (`--format apng` setting `container` and `format`).
    /// Every value sets the same params.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sets: BTreeMap<String, BTreeMap<String, ParamValue>>,
}

/// Where an option without a value on argv takes one from: another option's
/// value, by a rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DefaultFrom {
    pub option: String,
    pub by: String,
}

impl Arg {
    /// The name it is keyed by: an option's `long`, an operand's `name`.
    pub fn key(&self) -> &str {
        self.long.as_deref().or(self.name.as_deref()).unwrap_or("")
    }

    /// How a message names it: `--long` or `<name>`.
    pub fn shown(&self) -> String {
        match (&self.long, &self.name) {
            (Some(l), _) => format!("--{l}"),
            (None, Some(n)) => format!("<{n}>"),
            (None, None) => "<?>".into(),
        }
    }

    /// Its type and value rules as a param declaration.
    pub fn spec(&self) -> ParamSpec {
        ParamSpec {
            ty: self.ty,
            list: self.multiple,
            required: self.required,
            default: self.default.clone(),
            min: self.min,
            max: self.max,
            values: self.values.clone(),
            description: self.description.clone(),
            example: self.example.clone(),
        }
    }

    fn is_option(&self) -> bool {
        self.long.is_some()
    }

    /// Whether its value sets param `p` (`sets`).
    fn sets_param(&self, p: &str) -> bool {
        self.sets.values().any(|m| m.contains_key(p))
    }

    /// Whether it gives graph param `p` a value: binds it or sets it.
    fn gives(&self, p: &str) -> bool {
        self.param.as_deref() == Some(p) || self.sets_param(p)
    }
}

impl Verb {
    /// Every option and operand.
    pub fn args(&self) -> impl Iterator<Item = &Arg> {
        self.options.iter().chain(&self.operands)
    }

    /// The option or operand keyed `key`.
    pub fn arg(&self, key: &str) -> Option<&Arg> {
        self.args().find(|a| a.key() == key)
    }

    fn forwards_all(&self) -> bool {
        self.forward.as_deref() == Some(FORWARD_ALL)
    }

    fn by_long(&self, long: &str) -> Option<&Arg> {
        self.options
            .iter()
            .find(|a| a.long.as_deref() == Some(long) || a.aliases.iter().any(|x| x == long))
    }

    fn by_short(&self, c: char) -> Option<&Arg> {
        let mut buf = [0u8; 4];
        let c = &*c.encode_utf8(&mut buf);
        self.options.iter().find(|a| a.short.as_deref() == Some(c))
    }
}

// ============================================================================
// Declarations, as `workload.toml` writes them
// ============================================================================

/// `[[verb]]` in a source manifest.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerbTable {
    pub name: String,
    pub summary: Option<String>,
    pub forward: Option<String>,
    #[serde(default)]
    pub operand: Vec<ArgTable>,
    #[serde(default)]
    pub option: Vec<ArgTable>,
}

/// One `option = [...]` or `operand = [...]` entry of a `[[verb]]`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArgTable {
    pub long: Option<String>,
    pub short: Option<String>,
    #[serde(default)]
    pub aliases: Vec<String>,
    pub name: Option<String>,
    #[serde(rename = "type")]
    pub ty: ParamType,
    #[serde(default)]
    pub required: bool,
    pub default: Option<ParamValue>,
    pub min: Option<i64>,
    pub max: Option<i64>,
    #[serde(default)]
    pub values: Vec<String>,
    pub description: Option<String>,
    pub example: Option<ParamValue>,
    pub default_from: Option<DefaultFrom>,
    #[serde(default)]
    pub selects: bool,
    #[serde(default)]
    pub multiple: bool,
    #[serde(default)]
    pub urls: Vec<String>,
    pub param: Option<String>,
    #[serde(default)]
    pub sets: BTreeMap<String, BTreeMap<String, ParamValue>>,
}

impl From<ArgTable> for Arg {
    fn from(a: ArgTable) -> Self {
        Arg {
            long: a.long,
            short: a.short,
            aliases: a.aliases,
            name: a.name,
            ty: a.ty,
            required: a.required,
            default: a.default,
            min: a.min,
            max: a.max,
            values: a.values,
            description: a.description,
            example: a.example,
            default_from: a.default_from,
            selects: a.selects,
            multiple: a.multiple,
            urls: a.urls,
            param: a.param,
            sets: a.sets,
        }
    }
}

impl From<VerbTable> for Verb {
    fn from(v: VerbTable) -> Self {
        Verb {
            name: v.name,
            summary: v.summary,
            forward: v.forward,
            operands: v.operand.into_iter().map(Arg::from).collect(),
            options: v.option.into_iter().map(Arg::from).collect(),
        }
    }
}

// ============================================================================
// Validation
// ============================================================================

/// One implementation as the verb rules see it.
#[derive(Clone, Debug)]
pub struct Selector<'a> {
    /// How a message names it (`[[implementation]] 2`, `implementations[2]`).
    pub label: String,
    /// What its target is compared by: two implementations of one target
    /// and verb may not overlap.
    pub target: String,
    /// Whether it is a process host's: every one of those takes argv, and
    /// must name its verb.
    pub process: bool,
    /// Whether it is a page's (`crate::target::is_page_target`): one that
    /// names a verb is served to a browser by the launch, and one that names
    /// none is not emitted.
    pub page: bool,
    pub verb: Option<&'a str>,
    pub when: &'a BTreeMap<String, ParamValue>,
}

/// Is `s` a verb name: `[a-z][a-z0-9-]*`, at most [`MAX_VERB_NAME_BYTES`].
pub fn is_verb_name(s: &str) -> bool {
    s.len() <= MAX_VERB_NAME_BYTES && is_dashed_name(s)
}

/// Is `s` an option or operand name: `[a-z][a-z0-9-]*`, at most
/// [`MAX_ARG_NAME_BYTES`].
pub fn is_arg_name(s: &str) -> bool {
    s.len() <= MAX_ARG_NAME_BYTES && is_dashed_name(s)
}

fn is_dashed_name(s: &str) -> bool {
    let mut b = s.bytes();
    matches!(b.next(), Some(b'a'..=b'z'))
        && b.all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

/// The rules of a package's verbs and of how its implementations name them,
/// without its graphs: every violation, each naming where it is. A package
/// that declares no verbs may have no implementation naming one.
pub fn validate(
    role: &str,
    default_verb: Option<&str>,
    verbs: &[Verb],
    imps: &[Selector<'_>],
) -> Vec<String> {
    let mut errors = Vec::new();
    if verbs.is_empty() {
        if let Some(d) = default_verb {
            errors.push(format!(
                "default_verb '{d}': the package declares no [[verb]]"
            ));
        }
        for imp in imps {
            if imp.verb.is_some() || !imp.when.is_empty() {
                errors.push(format!(
                    "{}: names a verb or a `when`, and the package declares no [[verb]]",
                    imp.label
                ));
            }
        }
        return errors;
    }
    if role != "cli" {
        errors.push(format!(
            "[[verb]]: verbs are an applet's (role = \"cli\"), and this package's role is \
             '{role}'"
        ));
    }
    if verbs.len() > MAX_VERBS {
        errors.push(format!(
            "{} verbs declared; a package declares at most {MAX_VERBS} (MAX_VERBS)",
            verbs.len()
        ));
    }
    for (i, v) in verbs.iter().enumerate() {
        if !is_verb_name(&v.name) {
            errors.push(format!(
                "verb '{}' is not a verb name ([a-z][a-z0-9-]*, at most {MAX_VERB_NAME_BYTES} \
                 bytes)",
                v.name
            ));
        }
        if verbs[..i].iter().any(|w| w.name == v.name) {
            errors.push(format!("verb '{}' is declared twice", v.name));
        }
        errors.extend(
            verb_errors(v)
                .into_iter()
                .map(|e| format!("verb '{}': {e}", v.name)),
        );
    }
    if let Some(d) = default_verb {
        if !verbs.iter().any(|v| v.name == d) {
            errors.push(format!("default_verb '{d}' names no declared verb"));
        }
    }
    if imps.len() > MAX_IMPLEMENTATIONS {
        errors.push(format!(
            "{} implementations declared; a verb package declares at most \
             {MAX_IMPLEMENTATIONS} (MAX_IMPLEMENTATIONS)",
            imps.len()
        ));
    }
    for imp in imps {
        let Some(name) = imp.verb else {
            if imp.process {
                errors.push(format!(
                    "{}: a verb package's process host implementation names the verb it serves \
                     (`verb = \"<name>\"`)",
                    imp.label
                ));
            }
            continue;
        };
        let Some(verb) = verbs.iter().find(|v| v.name == name) else {
            errors.push(format!("{}: verb '{name}' is not declared", imp.label));
            continue;
        };
        for (key, value) in imp.when {
            match verb.arg(key).filter(|a| a.selects) {
                None => errors.push(format!(
                    "{}: `when` key '{key}' is no selecting option or operand of verb '{name}'",
                    imp.label
                )),
                Some(a) => {
                    let fits = match (a.ty, value) {
                        (ParamType::Boolean, ParamValue::Boolean(_)) => true,
                        (ParamType::String, ParamValue::String(s)) => a.values.contains(s),
                        _ => false,
                    };
                    if !fits {
                        errors.push(format!(
                            "{}: `when` {key} = {} is not a value {} takes{}",
                            imp.label,
                            shown_value(value),
                            a.shown(),
                            if a.values.is_empty() {
                                String::new()
                            } else {
                                format!(" ({})", a.values.join(", "))
                            }
                        ));
                    }
                }
            }
        }
    }
    for v in verbs {
        if !imps
            .iter()
            .any(|i| (i.process || i.page) && i.verb == Some(v.name.as_str()))
        {
            errors.push(format!(
                "verb '{}' has no process host or page implementation",
                v.name
            ));
        }
    }
    for (i, a) in imps.iter().enumerate() {
        for b in &imps[..i] {
            // A page is launched on every process host, so it stands beside
            // each one's implementations.
            let apart = a.target != b.target && !a.page && !b.page;
            if a.verb.is_none() || a.verb != b.verb || apart {
                continue;
            }
            let differ = a
                .when
                .iter()
                .any(|(k, v)| b.when.get(k).is_some_and(|w| w != v));
            if !differ {
                errors.push(format!(
                    "{} and {} overlap: both serve verb '{}' for one target, and no `when` key \
                     both name tells them apart",
                    b.label,
                    a.label,
                    a.verb.unwrap_or_default()
                ));
            }
        }
    }
    errors
}

/// The rules of one verb's own declarations.
fn verb_errors(v: &Verb) -> Vec<String> {
    let mut errors = Vec::new();
    if let Some(f) = v.forward.as_deref() {
        if f != FORWARD_ALL {
            errors.push(format!(
                "forward = \"{f}\": the one value is \"{FORWARD_ALL}\""
            ));
        } else if !v.options.is_empty() || !v.operands.is_empty() {
            errors.push(
                "forward = \"all\" gives every token after the verb to the program, so the verb \
                 declares no options or operands"
                    .into(),
            );
        }
    }
    let count = v.options.len() + v.operands.len();
    if count > MAX_ARGS {
        errors.push(format!(
            "{count} options and operands declared; a verb declares at most {MAX_ARGS} (MAX_ARGS)"
        ));
    }
    let selecting = v.args().filter(|a| a.selects).count();
    if selecting > MAX_SELECTING {
        errors.push(format!(
            "{selecting} selecting options and operands; a verb declares at most \
             {MAX_SELECTING} (MAX_SELECTING)"
        ));
    }
    for a in &v.options {
        if a.name.is_some() {
            errors.push(format!(
                "option {}: an option has `long`, not `name`",
                a.shown()
            ));
        }
        match a.long.as_deref() {
            Some(l) if !is_arg_name(l) => errors.push(format!(
                "option '--{l}': a long name is [a-z][a-z0-9-]*, at most {MAX_ARG_NAME_BYTES} bytes"
            )),
            _ => {}
        }
        if let Some(s) = &a.short {
            let mut cs = s.chars();
            let one = cs.next().is_some_and(|c| c.is_ascii_alphanumeric()) && cs.next().is_none();
            if !one {
                errors.push(format!(
                    "option {}: short '{s}' is not one ASCII letter or digit",
                    a.shown()
                ));
            }
        }
        if a.aliases.len() > MAX_ALIASES {
            errors.push(format!(
                "option {}: {} aliases; an option has at most {MAX_ALIASES}",
                a.shown(),
                a.aliases.len()
            ));
        }
        for x in &a.aliases {
            if !is_arg_name(x) {
                errors.push(format!(
                    "option {}: alias '{x}' is not [a-z][a-z0-9-]*",
                    a.shown()
                ));
            }
        }
    }
    let mut optional_seen = false;
    for a in &v.operands {
        if a.long.is_some() || a.short.is_some() || !a.aliases.is_empty() {
            errors.push(format!(
                "operand {}: an operand has `name` only, not `long`, `short` or `aliases`",
                a.shown()
            ));
        }
        match a.name.as_deref() {
            None => errors.push("an operand without `name`".into()),
            Some(n) if !is_arg_name(n) => errors.push(format!(
                "operand '{n}': a name is [a-z][a-z0-9-]*, at most {MAX_ARG_NAME_BYTES} bytes"
            )),
            _ => {}
        }
        if a.ty == ParamType::Boolean {
            errors.push(format!(
                "operand {}: an operand is a value, never a boolean; declare a flag",
                a.shown()
            ));
        }
        if a.required && optional_seen {
            errors.push(format!(
                "operand {}: a required operand follows an optional one",
                a.shown()
            ));
        }
        optional_seen |= !a.required;
    }
    // Every name an argv token can spell, once.
    let mut names: Vec<&str> = Vec::new();
    for a in v.args() {
        let spelled = a
            .long
            .iter()
            .chain(a.name.iter())
            .chain(a.aliases.iter())
            .map(String::as_str);
        for n in spelled {
            if names.contains(&n) {
                errors.push(format!("'{n}' names two options or operands"));
            }
            names.push(n);
            if n == "help" || n == "print-graph" {
                errors.push(format!("'--{n}' is reserved"));
            }
        }
    }
    let mut shorts: Vec<&str> = Vec::new();
    for s in v.options.iter().filter_map(|a| a.short.as_deref()) {
        if shorts.contains(&s) {
            errors.push(format!("short '-{s}' names two options"));
        }
        shorts.push(s);
    }
    let booleans: Vec<&str> = v
        .options
        .iter()
        .filter(|a| a.ty == ParamType::Boolean)
        .flat_map(|a| a.long.iter().chain(a.aliases.iter()).map(String::as_str))
        .collect();
    for n in &names {
        if let Some(x) = n.strip_prefix("no-").filter(|x| booleans.contains(x)) {
            errors.push(format!(
                "'--{n}' is refused: it is the negation of the boolean '--{x}'"
            ));
        }
    }
    let mut bound: Vec<&str> = Vec::new();
    for a in v.args() {
        let at = |e: String| {
            format!(
                "{} {}: {e}",
                if a.is_option() { "option" } else { "operand" },
                a.shown()
            )
        };
        // An optional file has no default (the file is the caller's): when
        // absent, its param is bound by no value, so only an implementation
        // that does not declare it may run.
        let needs_default = a.default_from.is_none() && a.ty != ParamType::File;
        for e in params::spec_errors(&a.shown(), &a.spec(), needs_default) {
            errors.push(at(e));
        }
        if a.param.is_none() && !a.selects && a.sets.is_empty() {
            errors.push(at("binds no param, sets none and selects nothing".into()));
        }
        if !a.sets.is_empty() {
            errors.extend(sets_errors(a).into_iter().map(&at));
            let first = a.sets.values().next().into_iter().flat_map(|m| m.keys());
            for p in first {
                if bound.contains(&p.as_str()) {
                    errors.push(at(format!(
                        "param '{p}' is bound twice; one option or operand binds a param"
                    )));
                }
                bound.push(p);
            }
        }
        if let Some(p) = a.param.as_deref() {
            if !params::is_param_name(p) {
                errors.push(at(format!(
                    "param '{p}' is not a param name ([a-z][a-z0-9_]*)"
                )));
            }
            if bound.contains(&p) {
                errors.push(at(format!(
                    "param '{p}' is bound twice; one option or operand binds a param"
                )));
            }
            bound.push(p);
        }
        if a.multiple && !a.is_option() {
            errors.push(at(
                "an operand is given once; `multiple` is an option's, given once per file".into(),
            ));
        }
        errors.extend(urls_errors(a).into_iter().map(&at));
        if let Some(d) = &a.default_from {
            if v.arg(&d.option).is_some_and(|from| from.multiple) {
                errors.push(at(format!(
                    "default_from names {}, which takes several files and so has no one {}",
                    v.arg(&d.option).map_or_else(String::new, Arg::shown),
                    d.by
                )));
            }
        }
        if a.selects
            && !(a.ty == ParamType::Boolean || (a.ty == ParamType::String && !a.values.is_empty()))
        {
            errors.push(at(
                "a selecting option is a boolean or a string with `values`".into(),
            ));
        }
        if let Some(d) = &a.default_from {
            if d.by != BY_EXTENSION && d.by != BY_SCHEME {
                errors.push(at(format!(
                    "default_from by = \"{}\": the rules are \"{BY_EXTENSION}\" and \
                     \"{BY_SCHEME}\"",
                    d.by
                )));
            }
            if a.values.is_empty() || a.ty != ParamType::String {
                errors.push(at(format!(
                    "default_from takes {} {}, so it is on a string with `values`",
                    if d.by == BY_SCHEME { "a" } else { "an" },
                    d.by
                )));
            }
            if d.by == BY_SCHEME {
                match v.arg(&d.option) {
                    Some(from) if from.ty == ParamType::File && !from.urls.is_empty() => {
                        let gives = std::iter::once(PATH_SCHEME)
                            .chain(from.urls.iter().map(String::as_str));
                        let missing: Vec<&str> =
                            gives.filter(|g| !a.values.iter().any(|x| x == g)).collect();
                        if !missing.is_empty() {
                            errors.push(at(format!(
                                "default_from by = \"{BY_SCHEME}\" gives {} for {}, which are \
                                 not among its values",
                                missing.join(", "),
                                from.shown()
                            )));
                        }
                    }
                    Some(from) => errors.push(at(format!(
                        "default_from by = \"{BY_SCHEME}\" names {}, which is no file with `urls`",
                        from.shown()
                    ))),
                    None => {}
                }
            }
            match v.arg(&d.option) {
                None => errors.push(at(format!(
                    "default_from names '{}', no option or operand of the verb",
                    d.option
                ))),
                Some(from) if from.key() == a.key() => {
                    errors.push(at("default_from names the option itself".into()))
                }
                Some(from) if !matches!(from.ty, ParamType::String | ParamType::File) => errors
                    .push(at(format!(
                        "default_from names {}, which is not a string or a file",
                        from.shown()
                    ))),
                Some(_) => {}
            }
            if a.required {
                errors.push(at("a required option takes no default_from".into()));
            }
        }
    }
    errors
}

/// The rules of an argument's `urls`: a `file`'s, each a lowercase URL
/// scheme other than [`PATH_SCHEME`], named once.
fn urls_errors(a: &Arg) -> Vec<String> {
    let mut errors = Vec::new();
    if a.urls.is_empty() {
        return errors;
    }
    if a.ty != ParamType::File {
        errors.push("`urls` are a file's: the URL schemes its value may be besides a path".into());
    }
    for (i, u) in a.urls.iter().enumerate() {
        let scheme = u.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
            && u.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'+' | b'-' | b'.')
            });
        if !scheme {
            errors.push(format!(
                "`urls` entry '{u}' is not a lowercase URL scheme ([a-z][a-z0-9+.-]*)"
            ));
        } else if u == PATH_SCHEME {
            errors.push(format!(
                "`urls` entry '{PATH_SCHEME}': a path is a file's own value"
            ));
        }
        if a.urls[..i].contains(u) {
            errors.push(format!("`urls` names '{u}' twice"));
        }
    }
    errors
}

/// The rules of an option's `sets`: it is keyed by the option's values, every
/// value sets the same params, and each names a param.
fn sets_errors(a: &Arg) -> Vec<String> {
    let mut errors = Vec::new();
    if a.ty != ParamType::String || a.values.is_empty() {
        errors.push(
            "`sets` is keyed by the option's values, so it is on a string with `values`".into(),
        );
        return errors;
    }
    for k in a.sets.keys() {
        if !a.values.contains(k) {
            errors.push(format!(
                "sets names '{k}', which is not one of its values ({})",
                a.values.join(", ")
            ));
        }
    }
    for v in &a.values {
        if !a.sets.contains_key(v) {
            errors.push(format!(
                "sets gives nothing for its value '{v}'; every value sets the same params"
            ));
        }
    }
    let mut entries = a.sets.iter();
    if let Some((first, params)) = entries.next() {
        for p in params.keys().filter(|p| !params::is_param_name(p)) {
            errors.push(format!(
                "sets param '{p}', which is not a param name ([a-z][a-z0-9_]*)"
            ));
        }
        let names: Vec<&String> = params.keys().collect();
        for (k, other) in entries {
            if other.keys().collect::<Vec<_>>() != names {
                errors.push(format!(
                    "sets '{k}' names other params than '{first}'; every value sets the same params"
                ));
            }
        }
        if names.is_empty() {
            errors.push(format!("sets '{first}' names no param"));
        }
    }
    errors
}

/// The graph params every verb package's implementation declares, checked
/// against its verbs: one declaration per name across the package's graphs,
/// each graph's description and example its own;
/// every param a verb's graph declares bound by exactly one option or
/// operand of that verb, which may be forwarded into it (same type, an
/// integer's range and a string's `values` inside the param's); every
/// binding naming a param one of the verb's graphs declares. `graphs` holds
/// each emitted implementation's verb and declared params. Returns the
/// package's params, one declaration per name, as the first graph to declare
/// it does.
pub fn bind_params(
    verbs: &[Verb],
    graphs: &[(&str, &BTreeMap<String, ParamSpec>)],
) -> Result<BTreeMap<String, ParamSpec>, Vec<String>> {
    let mut errors = Vec::new();
    let mut all: BTreeMap<String, ParamSpec> = BTreeMap::new();
    for (_, declared) in graphs {
        for (name, spec) in *declared {
            match all.get(name) {
                Some(seen) if !seen.takes_the_same(spec) => errors.push(format!(
                    "param '{name}' is declared differently by two of the package's graphs; a \
                     param name has one declaration across a package"
                )),
                Some(_) => {}
                None => {
                    all.insert(name.clone(), spec.clone());
                }
            }
        }
    }
    for v in verbs {
        let declared: Vec<&BTreeMap<String, ParamSpec>> = graphs
            .iter()
            .filter(|(verb, _)| *verb == v.name)
            .map(|(_, d)| *d)
            .collect();
        for d in &declared {
            for name in d.keys() {
                if !v.args().any(|a| a.gives(name)) {
                    errors.push(format!(
                        "verb '{}': its graph declares param '{name}', and no option or operand \
                         of the verb binds or sets it",
                        v.name
                    ));
                }
            }
        }
        for a in v.args() {
            for (value, set) in &a.sets {
                for (p, literal) in set {
                    if !declared.iter().any(|d| d.contains_key(p)) {
                        errors.push(format!(
                            "verb '{}': {} sets param '{p}', which none of the verb's graphs \
                             declares",
                            v.name,
                            a.shown()
                        ));
                        continue;
                    }
                    let Some(spec) = all.get(p) else { continue };
                    if spec.ty == ParamType::File {
                        errors.push(format!(
                            "verb '{}': {} sets param '{p}', a file; a file is the caller's to name",
                            v.name,
                            a.shown()
                        ));
                    } else if let Err(e) = params::check_value(p, spec, literal) {
                        errors.push(format!("verb '{}': {} {value} sets {e}", v.name, a.shown()));
                    }
                }
            }
            let Some(p) = a.param.as_deref() else {
                continue;
            };
            if !declared.iter().any(|d| d.contains_key(p)) {
                errors.push(format!(
                    "verb '{}': {} binds param '{p}', which none of the verb's graphs declares",
                    v.name,
                    a.shown()
                ));
                continue;
            }
            if let Some(spec) = all.get(p) {
                if let Err(e) = crate::stack::forwardable(p, &a.spec(), spec) {
                    errors.push(format!(
                        "verb '{}': {} cannot bind param '{p}', whose type, range or values it \
                         reaches outside ({e})",
                        v.name,
                        a.shown()
                    ));
                }
            }
        }
    }
    if errors.is_empty() {
        Ok(all)
    } else {
        Err(errors)
    }
}

// ============================================================================
// Argv
// ============================================================================

/// One implementation a launch may choose: its index in `workload.json`,
/// the verb it serves, its `when`, the params its graph declares, and whether
/// it is a page, whose program runs in a browser and is handed no argv.
#[derive(Clone, Debug)]
pub struct Candidate<'a> {
    pub index: usize,
    pub verb: &'a str,
    pub when: &'a BTreeMap<String, ParamValue>,
    pub params: &'a [String],
    pub page: bool,
}

/// A verb package's command line surface, for one target.
#[derive(Clone, Debug)]
pub struct Surface<'a> {
    pub applet: &'a str,
    pub default_verb: Option<&'a str>,
    pub verbs: &'a [Verb],
    pub candidates: Vec<Candidate<'a>>,
}

impl Surface<'_> {
    /// Whether all `verb` runs here is pages, so that no argument after `--`
    /// has a program to go to.
    fn serves_pages(&self, verb: &str) -> bool {
        let mut own = self.candidates.iter().filter(|c| c.verb == verb).peekable();
        own.peek().is_some() && own.all(|c| c.page)
    }

    /// The tail of a usage line: the program's own arguments, when there is a
    /// program to take them.
    fn tail(pages: bool) -> &'static str {
        if pages {
            ""
        } else {
            " [-- <args>...]"
        }
    }
}

/// A refused argv: the verb it was parsed for, when one was, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Usage {
    pub verb: Option<String>,
    pub message: String,
}

impl Usage {
    fn new(verb: Option<&Verb>, message: impl Into<String>) -> Self {
        Usage {
            verb: verb.map(|v| v.name.clone()),
            message: message.into(),
        }
    }

    /// The two lines a usage error prints on stderr:
    /// `<applet> <verb>: <message>` and a `--help` hint.
    pub fn render(&self, applet: &str) -> String {
        let at = match &self.verb {
            Some(v) => format!("{applet} {v}"),
            None => applet.to_string(),
        };
        format!("{at}: {}\nTry '{at} {HELP}'.", self.message)
    }
}

/// What an argv asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Parsed<'a> {
    /// `--help`: this text on stdout, nothing composed.
    Help(String),
    /// A run of `verb`.
    Run(Invocation<'a>),
}

/// A parsed argv: the verb, the values argv gave (by option or operand
/// key, typed), the tail `cli_in` gets, and whether to print the graph
/// instead of running it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invocation<'a> {
    pub verb: &'a Verb,
    pub given: BTreeMap<String, ParamValue>,
    pub tail: Vec<String>,
    pub print_graph: bool,
}

/// Parse an applet's argv against its verbs. Reserved tokens (`--help`,
/// `--print-graph`) are taken in option position anywhere before the first
/// `--`. The verb is the first other token; one that names no verb starts
/// the default verb's parse, and without a default is refused. Then, up to
/// the first `--`: `--long=v`, `--long v`, `-s v`, `-sv`, `--flag`,
/// `--no-flag`, and `-abc` when every letter is a boolean flag; a
/// value-taking option consumes the next token whatever it is; longs match
/// exactly; every other token, a lone `-` included, is the next operand.
/// The tokens after the first `--` are the tail, later `--` included. A
/// verb with `forward = "all"` takes every token after it as the tail.
/// `--help` wins over every refusal in the same argv.
pub fn parse<'a>(s: &Surface<'a>, argv: &[String]) -> Result<Parsed<'a>, Usage> {
    let mut help = false;
    let mut print_graph = false;
    let mut i = 0;
    while let Some(t) = argv.get(i) {
        match t.as_str() {
            HELP => help = true,
            PRINT_GRAPH => print_graph = true,
            _ => break,
        }
        i += 1;
    }
    let named = argv
        .get(i)
        .filter(|t| t.as_str() != "--")
        .and_then(|t| s.verbs.iter().find(|v| &v.name == t));
    let verb = match named {
        Some(v) => {
            i += 1;
            v
        }
        None => match s
            .default_verb
            .and_then(|d| s.verbs.iter().find(|v| v.name == d))
        {
            // `<applet> --help` is the applet's help, a default verb or not.
            Some(_) if help => return Ok(Parsed::Help(applet_help(s))),
            Some(v) => v,
            None => {
                let mut head = argv[i..].iter().take_while(|t| t.as_str() != "--");
                if help || head.any(|t| t == HELP) {
                    return Ok(Parsed::Help(applet_help(s)));
                }
                let verbs = s.verbs.iter().map(|v| v.name.as_str()).collect::<Vec<_>>();
                return Err(Usage::new(
                    None,
                    match argv.get(i).filter(|t| t.as_str() != "--") {
                        Some(t) => format!("'{t}' is not a verb (verbs: {})", verbs.join(", ")),
                        None => format!("no verb given (verbs: {})", verbs.join(", ")),
                    },
                ));
            }
        },
    };
    if verb.forwards_all() {
        if help {
            return Ok(Parsed::Help(verb_help(s, verb)));
        }
        return Ok(Parsed::Run(Invocation {
            verb,
            given: BTreeMap::new(),
            tail: argv[i..].to_vec(),
            print_graph,
        }));
    }

    let end = argv[i..]
        .iter()
        .position(|t| t == "--")
        .map_or(argv.len(), |p| i + p);
    let tail = argv.get(end + 1..).unwrap_or_default().to_vec();
    let mut first: Option<String> = None;
    let mut fail = |m: String| {
        first.get_or_insert(m);
    };
    let mut given: BTreeMap<String, ParamValue> = BTreeMap::new();
    let mut operand = 0usize;
    while i < end {
        let t = argv[i].as_str();
        i += 1;
        if t == HELP {
            help = true;
            continue;
        }
        if t == PRINT_GRAPH {
            print_graph = true;
            continue;
        }
        if let Some(body) = t.strip_prefix("--") {
            let (name, inline) = match body.split_once('=') {
                Some((n, v)) => (n, Some(v)),
                None => (body, None),
            };
            let negated = name
                .strip_prefix("no-")
                .and_then(|x| verb.by_long(x))
                .filter(|a| a.ty == ParamType::Boolean && verb.by_long(name).is_none());
            if let Some(a) = negated {
                match inline {
                    Some(_) => fail(format!("'--{name}' takes no value")),
                    None => set(&mut given, a, ParamValue::Boolean(false), &mut fail),
                }
                continue;
            }
            let Some(a) = verb.by_long(name) else {
                fail(format!("unknown option '--{name}'"));
                continue;
            };
            if a.ty == ParamType::Boolean {
                match inline {
                    Some(_) => fail(format!("'--{name}' takes no value")),
                    None => set(&mut given, a, ParamValue::Boolean(true), &mut fail),
                }
                continue;
            }
            let raw = match inline {
                Some(v) => v.to_string(),
                None if i < end => {
                    i += 1;
                    argv[i - 1].clone()
                }
                None => {
                    fail(format!("'--{name}' needs a value"));
                    continue;
                }
            };
            match typed(a, &raw) {
                Ok(v) => set(&mut given, a, v, &mut fail),
                Err(e) => fail(e),
            }
            continue;
        }
        if let Some(letters) = t.strip_prefix('-').filter(|l| !l.is_empty()) {
            let mut chars = letters.char_indices();
            let Some((_, c)) = chars.next() else {
                continue;
            };
            let Some(a) = verb.by_short(c) else {
                fail(format!("unknown option '-{c}'"));
                continue;
            };
            if a.ty != ParamType::Boolean {
                let rest = &letters[c.len_utf8()..];
                let raw = if !rest.is_empty() {
                    rest.to_string()
                } else if i < end {
                    i += 1;
                    argv[i - 1].clone()
                } else {
                    fail(format!("'-{c}' needs a value"));
                    continue;
                };
                match typed(a, &raw) {
                    Ok(v) => set(&mut given, a, v, &mut fail),
                    Err(e) => fail(e),
                }
                continue;
            }
            set(&mut given, a, ParamValue::Boolean(true), &mut fail);
            for (_, c) in chars {
                match verb.by_short(c) {
                    Some(b) if b.ty == ParamType::Boolean => {
                        set(&mut given, b, ParamValue::Boolean(true), &mut fail)
                    }
                    _ => fail(format!(
                        "'{t}': '-{c}' is not a boolean flag, and a bundle holds boolean flags \
                         only"
                    )),
                }
            }
            continue;
        }
        match verb.operands.get(operand) {
            Some(a) => {
                operand += 1;
                match typed(a, t) {
                    Ok(v) => set(&mut given, a, v, &mut fail),
                    Err(e) => fail(e),
                }
            }
            None => fail(format!("unexpected operand '{t}'")),
        }
    }
    if help {
        return Ok(Parsed::Help(verb_help(s, verb)));
    }
    if let Some(m) = first {
        return Err(Usage::new(Some(verb), m));
    }
    let missing: Vec<String> = verb
        .args()
        .filter(|a| a.required && !given.contains_key(a.key()))
        .map(Arg::shown)
        .collect();
    if !missing.is_empty() {
        return Err(Usage::new(
            Some(verb),
            format!("missing {}", missing.join(", ")),
        ));
    }
    Ok(Parsed::Run(Invocation {
        verb,
        given,
        tail,
        print_graph,
    }))
}

/// Record `a`'s value: a `multiple` option's appended to its list, at most
/// [`params::MAX_LIST_ITEMS`]; any other's refusing a second one.
fn set(
    given: &mut BTreeMap<String, ParamValue>,
    a: &Arg,
    v: ParamValue,
    fail: &mut impl FnMut(String),
) {
    if a.multiple {
        let ParamValue::String(item) = v else {
            return fail(format!("{} takes a file", a.shown()));
        };
        let entry = given
            .entry(a.key().to_string())
            .or_insert_with(|| ParamValue::List(Vec::new()));
        if let ParamValue::List(items) = entry {
            if items.len() == params::MAX_LIST_ITEMS {
                return fail(format!(
                    "{} is given more than {} times",
                    a.shown(),
                    params::MAX_LIST_ITEMS
                ));
            }
            items.push(item);
        }
        return;
    }
    if given.insert(a.key().to_string(), v).is_some() {
        fail(format!("{} is given more than once", a.shown()));
    }
}

/// A token as `a`'s typed value, checked against its declaration.
fn typed(a: &Arg, raw: &str) -> Result<ParamValue, String> {
    let v = match a.ty {
        ParamType::Integer => raw
            .parse::<i64>()
            .map(ParamValue::Integer)
            .map_err(|_| format!("{} takes an integer, got '{raw}'", a.shown()))?,
        ParamType::Boolean => match raw {
            "true" => ParamValue::Boolean(true),
            "false" => ParamValue::Boolean(false),
            _ => return Err(format!("{} takes true or false, got '{raw}'", a.shown())),
        },
        ParamType::String | ParamType::File => ParamValue::String(raw.to_string()),
    };
    check(a, &v)?;
    Ok(v)
}

/// `v` against `a`'s bounds, `values`, NUL and length rules.
fn check(a: &Arg, v: &ParamValue) -> Result<(), String> {
    match v {
        ParamValue::Integer(i) => {
            if let Some(min) = a.min.filter(|m| i < m) {
                return Err(format!("{} = {i} is below its minimum {min}", a.shown()));
            }
            if let Some(max) = a.max.filter(|m| i > m) {
                return Err(format!("{} = {i} is above its maximum {max}", a.shown()));
            }
        }
        ParamValue::String(s) if s.contains('\0') => {
            return Err(format!("{} contains a NUL byte", a.shown()));
        }
        ParamValue::String(s) if s.len() > params::MAX_PARAM_STRING_BYTES => {
            return Err(format!(
                "{} is {} bytes long; a value holds at most {}",
                a.shown(),
                s.len(),
                params::MAX_PARAM_STRING_BYTES
            ));
        }
        ParamValue::String(s) if !a.values.is_empty() && !a.values.contains(s) => {
            return Err(format!(
                "{} = {s} is not one of: {}",
                a.shown(),
                a.values.join(", ")
            ));
        }
        _ => {}
    }
    Ok(())
}

/// The extension `by = "extension"` takes from `value`: the text after the
/// last `.` of its final path component, ASCII-lowercased; none when that
/// component has no `.`, ends in one, or is a dot-file's name.
pub fn extension(value: &str) -> Option<String> {
    let last = value.rsplit('/').next().unwrap_or(value);
    let (stem, ext) = last.rsplit_once('.')?;
    (!stem.is_empty() && !ext.is_empty()).then(|| ext.to_ascii_lowercase())
}

/// What a launch runs: the implementation chosen and the values of the
/// params its graph declares.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Selection {
    pub index: usize,
    pub values: BTreeMap<String, ParamValue>,
}

/// Choose the implementation an invocation runs and the values its graph
/// renders with. Each selecting option's value is the one argv gave, else
/// its `default_from` (when argv gives the named option), else its own
/// default; the implementation is the one of the verb whose `when` every
/// value matches (a key a `when` omits matches any). A missing combination,
/// a selecting value nothing gives, an option given for a graph that does
/// not declare its param, an optional file absent for a graph that reads
/// it, and a `file` value naming no readable file are refused. A file value
/// that is a URL of one of its `urls` is passed as it is; any other is made
/// absolute against `cwd`.
pub fn select(s: &Surface<'_>, inv: &Invocation<'_>, cwd: &Path) -> Result<Selection, Usage> {
    let verb = inv.verb;
    let usage = |m: String| Usage::new(Some(verb), m);
    let candidates: Vec<&Candidate<'_>> = s
        .candidates
        .iter()
        .filter(|c| c.verb == verb.name)
        .collect();
    let mut finals: BTreeMap<&str, ParamValue> = BTreeMap::new();
    let mut unresolved: BTreeMap<&str, String> = BTreeMap::new();
    for a in verb.args() {
        match final_value(verb, a, &inv.given) {
            Ok(Some(v)) => {
                finals.insert(a.key(), v);
            }
            Ok(None) => {}
            Err(m) => {
                unresolved.insert(a.key(), m);
            }
        }
    }
    let needed: Vec<&str> = verb
        .args()
        .filter(|a| a.selects && candidates.iter().any(|c| c.when.contains_key(a.key())))
        .map(Arg::key)
        .collect();
    for &key in &needed {
        if !finals.contains_key(key) {
            let a = verb.arg(key).expect("a declared key");
            return Err(usage(unresolved.remove(key).unwrap_or_else(|| {
                format!("{} chooses the implementation; give it", a.shown())
            })));
        }
    }
    let chosen = candidates
        .iter()
        .find(|c| {
            c.when
                .iter()
                .all(|(k, v)| finals.get(k.as_str()) == Some(v))
        })
        .ok_or_else(|| {
            let asked = needed
                .iter()
                .map(|&k| format!("--{k}={}", shown_value(&finals[k])))
                .collect::<Vec<_>>()
                .join(" ");
            let have = candidates
                .iter()
                .map(|c| when_label(verb, c.when))
                .collect::<Vec<_>>()
                .join(", ");
            usage(format!("no implementation for {asked} (have: {have})"))
        })?;
    for key in inv.given.keys() {
        let a = verb.arg(key).expect("a parsed key");
        let Some(p) = a.param.as_deref() else {
            continue;
        };
        if a.selects || chosen.params.iter().any(|x| x == p) {
            continue;
        }
        let applies: Vec<String> = candidates
            .iter()
            .filter(|c| c.params.iter().any(|x| x == p))
            .map(|c| when_label(verb, c.when))
            .collect();
        return Err(usage(format!(
            "{} applies to {}",
            a.shown(),
            applies.join(", ")
        )));
    }
    let mut values = BTreeMap::new();
    for p in chosen.params {
        let a = verb
            .args()
            .find(|a| a.gives(p))
            .ok_or_else(|| usage(format!("nothing binds param '{p}'")))?;
        let v = match finals.get(a.key()) {
            Some(v) => v.clone(),
            None => {
                return Err(usage(unresolved.remove(a.key()).unwrap_or_else(|| {
                    if a.required || chosen.when.is_empty() {
                        format!("missing {}", a.shown())
                    } else {
                        format!(
                            "missing {}: the {} implementation reads it",
                            a.shown(),
                            when_label(verb, chosen.when)
                        )
                    }
                })))
            }
        };
        let v = match (a.ty, v) {
            (_, ParamValue::String(chosen)) if a.param.as_deref() != Some(p.as_str()) => a
                .sets
                .get(&chosen)
                .and_then(|set| set.get(p))
                .cloned()
                .ok_or_else(|| usage(format!("{} {chosen} sets no param '{p}'", a.shown())))?,
            (ParamType::File, ParamValue::String(path)) => {
                ParamValue::String(file_value(a, &path, cwd).map_err(usage)?)
            }
            (ParamType::File, ParamValue::List(paths)) => ParamValue::List(
                paths
                    .iter()
                    .map(|path| file_value(a, path, cwd))
                    .collect::<Result<_, _>>()
                    .map_err(usage)?,
            ),
            (_, v) => v,
        };
        values.insert(p.clone(), v);
    }
    Ok(Selection {
        index: chosen.index,
        values,
    })
}

/// `a`'s value when argv gives none: its `default_from` when argv gives the
/// option it names, else its own default. `Ok(None)` when neither gives
/// one; `Err` when the named option's value has no extension `a` takes.
fn final_value(
    verb: &Verb,
    a: &Arg,
    given: &BTreeMap<String, ParamValue>,
) -> Result<Option<ParamValue>, String> {
    if let Some(v) = given.get(a.key()) {
        return Ok(Some(v.clone()));
    }
    if a.multiple {
        return Ok(Some(ParamValue::List(Vec::new())));
    }
    if let Some(d) = &a.default_from {
        let from = verb.arg(&d.option);
        if let Some(ParamValue::String(text)) = given.get(&d.option) {
            let flag = match &a.short {
                Some(s) => format!("-{s}"),
                None => a.shown(),
            };
            if d.by == BY_SCHEME {
                let scheme = from.map_or(PATH_SCHEME, |f| scheme(f, text));
                let from = from.map_or_else(|| d.option.clone(), Arg::shown);
                return if a.values.iter().any(|v| v == scheme) {
                    Ok(Some(ParamValue::String(scheme.to_string())))
                } else {
                    Err(format!(
                        "{from} '{text}': its scheme '{scheme}' is not one of {} ({}); give {flag}",
                        a.shown(),
                        a.values.join(", ")
                    ))
                };
            }
            let from = from.map_or_else(|| d.option.clone(), Arg::shown);
            return match extension(text) {
                Some(ext) if a.values.contains(&ext) => Ok(Some(ParamValue::String(ext))),
                Some(ext) => Err(format!(
                    "{from} '{text}': its extension '{ext}' is not one of {} ({}); give {flag}",
                    a.shown(),
                    a.values.join(", ")
                )),
                None => Err(format!(
                    "{from} '{text}' has no extension to choose {} from; give {flag}",
                    a.shown()
                )),
            };
        }
    }
    Ok(a.default.clone())
}

/// The URL scheme of `value` when it is `<scheme>://…` for one of `a`'s
/// `urls` (the scheme matched without regard to case), else
/// [`PATH_SCHEME`]: what `a` takes it as.
pub fn scheme<'a>(a: &'a Arg, value: &str) -> &'a str {
    value
        .split_once("://")
        .and_then(|(s, _)| a.urls.iter().find(|u| u.eq_ignore_ascii_case(s)))
        .map_or(PATH_SCHEME, String::as_str)
}

/// A `file` value as a launch passes it: a URL `a` takes as it is, else an
/// absolute path to a readable file (made absolute against `cwd`), or a
/// refusal naming `a`.
fn file_value(a: &Arg, value: &str, cwd: &Path) -> Result<String, String> {
    if scheme(a, value) != PATH_SCHEME {
        return Ok(value.to_string());
    }
    readable_file(a, &cwd.join(value))
}

/// `path` as an absolute path to a readable file, or a refusal naming `a`.
fn readable_file(a: &Arg, path: &Path) -> Result<String, String> {
    let abs = std::path::absolute(path).map_err(|e| format!("{}: {e}", a.shown()))?;
    match std::fs::File::open(&abs).and_then(|f| f.metadata()) {
        Ok(m) if m.is_file() => abs
            .into_os_string()
            .into_string()
            .map_err(|_| format!("{}: {} is not UTF-8", a.shown(), path.display())),
        Ok(_) => Err(format!("{}: {} is not a file", a.shown(), abs.display())),
        Err(e) => Err(format!("{}: {}: {e}", a.shown(), abs.display())),
    }
}

fn shown_value(v: &ParamValue) -> String {
    match v {
        ParamValue::String(s) => s.clone(),
        ParamValue::Integer(i) => i.to_string(),
        ParamValue::Boolean(b) => b.to_string(),
        ParamValue::List(items) => items.join(", "),
    }
}

/// How help and refusals name one implementation: its `when`, as options,
/// in the verb's declaration order; `(any)` for none.
fn when_label(verb: &Verb, when: &BTreeMap<String, ParamValue>) -> String {
    let parts: Vec<String> = verb
        .args()
        .filter_map(|a| when.get(a.key()).map(|v| (a, v)))
        .map(|(a, v)| match (a.is_option(), v) {
            (true, ParamValue::Boolean(true)) => a.shown(),
            (true, ParamValue::Boolean(false)) => format!("--no-{}", a.key()),
            (true, v) => format!("{}={}", a.shown(), shown_value(v)),
            (false, v) => format!("{}={}", a.shown(), shown_value(v)),
        })
        .collect();
    if parts.is_empty() {
        "(any)".into()
    } else {
        parts.join(" ")
    }
}

// ============================================================================
// Help
// ============================================================================

/// Two columns, the left padded to its widest entry.
fn columns(rows: &[(String, String)]) -> String {
    let width = rows.iter().map(|(l, _)| l.len()).max().unwrap_or(0);
    rows.iter()
        .map(|(l, r)| {
            if r.is_empty() {
                format!("  {l}\n")
            } else {
                format!("  {l:width$}  {r}\n")
            }
        })
        .collect()
}

/// `<applet> --help`: the verbs, their summaries and the default verb.
pub fn applet_help(s: &Surface<'_>) -> String {
    let mut out = format!(
        "Usage: {} <verb> [options]{}\n\nVerbs:\n",
        s.applet,
        Surface::tail(s.verbs.iter().all(|v| s.serves_pages(&v.name)))
    );
    let rows: Vec<(String, String)> = s
        .verbs
        .iter()
        .map(|v| {
            let mut r = v.summary.clone().unwrap_or_default();
            if s.default_verb == Some(v.name.as_str()) {
                r.push_str(if r.is_empty() {
                    "(default)"
                } else {
                    " (default)"
                });
            }
            (v.name.clone(), r)
        })
        .collect();
    out.push_str(&columns(&rows));
    out.push_str(&format!(
        "\n'{} <verb> {HELP}' lists a verb's options. '{PRINT_GRAPH}' prints the graph an argv \
         runs, and composes nothing.\n",
        s.applet
    ));
    out
}

/// `<applet> <verb> --help`: each option's and operand's type, values,
/// default, `default_from`, bounds and description, and the combinations
/// the verb has an implementation for.
pub fn verb_help(s: &Surface<'_>, v: &Verb) -> String {
    let mut out = String::new();
    if v.forwards_all() {
        out.push_str(&format!("Usage: {} {} [<args>...]\n", s.applet, v.name));
    } else {
        let operands: String = v
            .operands
            .iter()
            .map(|a| {
                if a.required {
                    format!(" {}", a.shown())
                } else {
                    format!(" [{}]", a.shown())
                }
            })
            .collect();
        out.push_str(&format!(
            "Usage: {} {} [options]{operands}{}\n",
            s.applet,
            v.name,
            Surface::tail(s.serves_pages(&v.name))
        ));
    }
    if let Some(summary) = &v.summary {
        out.push_str(&format!("\n{summary}\n"));
    }
    if v.forwards_all() {
        out.push_str("\nEvery argument after the verb goes to the program as it is.\n");
        return out;
    }
    let describe = |a: &Arg| -> String {
        let mut parts: Vec<String> = Vec::new();
        if a.required {
            parts.push("required".into());
        }
        if a.multiple {
            parts.push(format!(
                "repeatable, once per file, at most {}",
                params::MAX_LIST_ITEMS
            ));
        }
        if !a.values.is_empty() {
            parts.push(format!("one of {}", a.values.join(", ")));
        }
        if !a.urls.is_empty() {
            parts.push(format!("a path, or a URL ({})", a.urls.join(", ")));
        }
        match (a.min, a.max) {
            (Some(lo), Some(hi)) => parts.push(format!("{lo}..={hi}")),
            (Some(lo), None) => parts.push(format!("at least {lo}")),
            (None, Some(hi)) => parts.push(format!("at most {hi}")),
            (None, None) => {}
        }
        if let Some(d) = &a.default_from {
            let from = v
                .arg(&d.option)
                .map_or_else(|| d.option.clone(), Arg::shown);
            parts.push(match &a.default {
                Some(own) => format!(
                    "default: the {} of {from} when given, else {}",
                    d.by,
                    shown_value(own)
                ),
                None => format!("default: the {} of {from}", d.by),
            });
        } else if let Some(d) = &a.default {
            parts.push(format!("default {}", shown_value(d)));
        }
        if let Some(e) = &a.example {
            parts.push(format!("e.g. {}", shown_value(e)));
        }
        if a.selects {
            parts.push("selects the implementation".into());
        }
        for (value, set) in &a.sets {
            let each: Vec<String> = set
                .iter()
                .map(|(p, v)| format!("{p}={}", shown_value(v)))
                .collect();
            parts.push(format!("{value} sets {}", each.join(", ")));
        }
        let mut text = parts.join("; ");
        if let Some(d) = &a.description {
            if !text.is_empty() {
                text.push_str(". ");
            }
            text.push_str(d);
        }
        text
    };
    let kind = |a: &Arg| match a.ty {
        ParamType::String => "<string>",
        ParamType::Integer => "<integer>",
        ParamType::File => "<file>",
        ParamType::Boolean => "",
    };
    if !v.operands.is_empty() {
        out.push_str("\nOperands:\n");
        let rows: Vec<(String, String)> = v
            .operands
            .iter()
            .map(|a| (format!("{} {}", a.shown(), kind(a)), describe(a)))
            .collect();
        out.push_str(&columns(&rows));
    }
    out.push_str("\nOptions:\n");
    let mut rows: Vec<(String, String)> = v
        .options
        .iter()
        .map(|a| {
            let mut names: Vec<String> = Vec::new();
            if let Some(s) = &a.short {
                names.push(format!("-{s}"));
            }
            names.push(a.shown());
            names.extend(a.aliases.iter().map(|x| format!("--{x}")));
            if a.ty == ParamType::Boolean {
                names.push(format!("--no-{}", a.key()));
            }
            let left = match kind(a) {
                "" => names.join(", "),
                k => format!("{} {k}", names.join(", ")),
            };
            (left, describe(a))
        })
        .collect();
    rows.push((
        PRINT_GRAPH.into(),
        "print the graph this argv runs, and exit".into(),
    ));
    rows.push((HELP.into(), "print this help, and exit".into()));
    out.push_str(&columns(&rows));
    let combos: Vec<String> = s
        .candidates
        .iter()
        .filter(|c| c.verb == v.name && !c.when.is_empty())
        .map(|c| when_label(v, c.when))
        .collect();
    if !combos.is_empty() {
        out.push_str("\nImplementations:\n");
        for c in combos {
            out.push_str(&format!("  {c}\n"));
        }
    }
    if !s.serves_pages(&v.name) {
        out.push_str("\nArguments after `--` go to the program.\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The RFC's `spectra` package, plus a boolean flag and a forwarding verb.
    const SPECTRA: &str = r#"
[[verb]]
name = "convert"
summary = "Convert a media file to another codec or container"
operand = [{ name = "input", type = "file", required = true, example = "in.mkv", param = "input" }]
option = [
  { long = "output", short = "o", type = "string", required = true, example = "out.mp4", param = "output" },
  { long = "format", short = "f", type = "string", values = ["mp4", "mkv", "webm"], default_from = { option = "output", by = "extension" }, selects = true },
  { long = "codec", type = "string", values = ["h264", "hevc", "vp8"], default = "h264", selects = true, param = "codec" },
  { long = "crf", type = "integer", default = 23, min = 0, max = 51, param = "quality" },
  { long = "faststart", short = "s", type = "boolean", default = false, param = "faststart" },
  { long = "verbose", short = "v", type = "boolean", default = false, param = "verbose" },
]

[[verb]]
name = "probe"
summary = "Describe a media file"
operand = [{ name = "input", type = "string", required = true, example = "in.mkv", param = "input" }]

[[verb]]
name = "raw"
forward = "all"
"#;

    #[derive(Deserialize)]
    struct Doc {
        #[serde(rename = "verb")]
        verbs: Vec<VerbTable>,
    }

    fn verbs(text: &str) -> Vec<Verb> {
        toml::from_str::<Doc>(text)
            .unwrap()
            .verbs
            .into_iter()
            .map(Verb::from)
            .collect()
    }

    fn when(pairs: &[(&str, &str)]) -> BTreeMap<String, ParamValue> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), ParamValue::String(v.to_string())))
            .collect()
    }

    struct Fixture {
        verbs: Vec<Verb>,
        whens: Vec<(&'static str, BTreeMap<String, ParamValue>, Vec<String>)>,
    }

    fn spectra() -> Fixture {
        let p = |names: &[&str]| names.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        Fixture {
            verbs: verbs(SPECTRA),
            whens: vec![
                (
                    "convert",
                    when(&[("format", "mp4"), ("codec", "h264")]),
                    p(&[
                        "input",
                        "output",
                        "codec",
                        "quality",
                        "faststart",
                        "verbose",
                    ]),
                ),
                (
                    "convert",
                    when(&[("format", "webm"), ("codec", "vp8")]),
                    p(&["input", "output", "codec", "quality", "verbose"]),
                ),
                (
                    "convert",
                    when(&[("format", "mkv")]),
                    p(&["input", "output", "codec", "quality", "verbose"]),
                ),
                ("probe", BTreeMap::new(), p(&["input"])),
                ("raw", BTreeMap::new(), p(&[])),
            ],
        }
    }

    impl Fixture {
        fn surface(&self, default_verb: Option<&'static str>) -> Surface<'_> {
            Surface {
                applet: "spectra",
                default_verb,
                verbs: &self.verbs,
                candidates: self
                    .whens
                    .iter()
                    .enumerate()
                    .map(|(index, (verb, when, params))| Candidate {
                        index,
                        verb,
                        when,
                        params,
                        page: false,
                    })
                    .collect(),
            }
        }
    }

    fn argv(s: &str) -> Vec<String> {
        s.split_whitespace().map(str::to_string).collect()
    }

    fn run<'a>(s: &Surface<'a>, a: &str) -> Invocation<'a> {
        match parse(s, &argv(a)) {
            Ok(Parsed::Run(inv)) => inv,
            other => panic!("{a}: {other:?}"),
        }
    }

    fn refused(s: &Surface<'_>, a: &str) -> String {
        match parse(s, &argv(a)) {
            Err(u) => u.message,
            other => panic!("{a}: expected a refusal, got {other:?}"),
        }
    }

    fn st(v: &str) -> ParamValue {
        ParamValue::String(v.into())
    }

    #[test]
    fn the_declarations_validate() {
        let f = spectra();
        let sel: Vec<Selector<'_>> = f
            .whens
            .iter()
            .enumerate()
            .map(|(i, (verb, when, _))| Selector {
                label: format!("[[implementation]] {i}"),
                target: "host".into(),
                process: true,
                page: false,
                verb: Some(*verb),
                when,
            })
            .collect();
        assert_eq!(
            validate("cli", Some("convert"), &f.verbs, &sel),
            Vec::<String>::new()
        );
        let e = validate("service", None, &f.verbs, &sel).join("\n");
        assert!(e.contains("verbs are an applet's"), "{e}");
    }

    /// (argv) → (verb, values, tail): every token shape of §4.2.
    #[test]
    fn argv_parses_to_verb_values_and_tail() {
        let f = spectra();
        let s = f.surface(Some("convert"));
        type Row<'a> = (&'a str, &'a str, &'a [(&'a str, ParamValue)], &'a [&'a str]);
        let table: &[Row<'_>] = &[
            (
                "convert a.mkv --output=o.mp4",
                "convert",
                &[("input", st("a.mkv")), ("output", st("o.mp4"))],
                &[],
            ),
            (
                "convert --output o.mp4 a.mkv",
                "convert",
                &[("input", st("a.mkv")), ("output", st("o.mp4"))],
                &[],
            ),
            (
                "convert -oo.mp4 a.mkv",
                "convert",
                &[("input", st("a.mkv")), ("output", st("o.mp4"))],
                &[],
            ),
            (
                "convert -o - -f mkv a.mkv",
                "convert",
                &[
                    ("input", st("a.mkv")),
                    ("output", st("-")),
                    ("format", st("mkv")),
                ],
                &[],
            ),
            ("convert a.mkv -o o.mp4 --crf -1", "convert", &[], &[]),
            (
                "convert a.mkv -o o.mp4 -sv",
                "convert",
                &[
                    ("input", st("a.mkv")),
                    ("output", st("o.mp4")),
                    ("faststart", ParamValue::Boolean(true)),
                    ("verbose", ParamValue::Boolean(true)),
                ],
                &[],
            ),
            (
                "convert a.mkv -o o.mp4 --no-faststart",
                "convert",
                &[
                    ("input", st("a.mkv")),
                    ("output", st("o.mp4")),
                    ("faststart", ParamValue::Boolean(false)),
                ],
                &[],
            ),
            (
                "convert a.mkv -o o.mp4 -- --crf 9 -- x",
                "convert",
                &[("input", st("a.mkv")), ("output", st("o.mp4"))],
                &["--crf", "9", "--", "x"],
            ),
            // An option before the default verb's operand.
            (
                "-o o.mp4 a.mkv",
                "convert",
                &[("input", st("a.mkv")), ("output", st("o.mp4"))],
                &[],
            ),
            // A lone `-` is an operand.
            ("probe -", "probe", &[("input", st("-"))], &[]),
            ("raw --crf 1 -- x", "raw", &[], &["--crf", "1", "--", "x"]),
        ];
        for (a, verb, values, tail) in table {
            if a.contains("--crf -1") {
                let e = refused(&s, a);
                assert_eq!(e, "--crf = -1 is below its minimum 0", "{a}");
                continue;
            }
            let inv = run(&s, a);
            assert_eq!(inv.verb.name, *verb, "{a}");
            let want: BTreeMap<String, ParamValue> = values
                .iter()
                .map(|(k, v)| (k.to_string(), v.clone()))
                .collect();
            assert_eq!(inv.given, want, "{a}");
            assert_eq!(
                inv.tail,
                tail.iter().map(|t| t.to_string()).collect::<Vec<_>>(),
                "{a}"
            );
            assert!(!inv.print_graph);
        }
        let inv = run(&s, "convert a.mkv -o o.mp4 --crf 7");
        assert_eq!(inv.given["crf"], ParamValue::Integer(7));
    }

    #[test]
    fn argv_refusals_name_what_is_wrong() {
        let f = spectra();
        let s = f.surface(Some("convert"));
        for (a, want) in [
            ("convert a.mkv -o x --bogus", "unknown option '--bogus'"),
            ("convert a.mkv -o x --out y", "unknown option '--out'"),
            ("convert a.mkv -o", "'-o' needs a value"),
            ("convert a.mkv -o x b.mkv", "unexpected operand 'b.mkv'"),
            (
                "convert a.mkv -o x -o y",
                "--output is given more than once",
            ),
            (
                "convert a.mkv -o x -s --no-faststart",
                "--faststart is given more than once",
            ),
            (
                "convert a.mkv -o x --crf abc",
                "--crf takes an integer, got 'abc'",
            ),
            (
                "convert a.mkv -o x --crf 99",
                "--crf = 99 is above its maximum 51",
            ),
            (
                "convert a.mkv -o x --codec av1",
                "--codec = av1 is not one of: h264, hevc, vp8",
            ),
            (
                "convert a.mkv -o x --faststart=yes",
                "'--faststart' takes no value",
            ),
            (
                "convert a.mkv -o x -so",
                "'-so': '-o' is not a boolean flag",
            ),
            ("convert a.mkv", "missing --output"),
            ("convert -o x", "missing <input>"),
        ] {
            let e = refused(&s, a);
            assert!(e.contains(want), "{a}: {e}");
        }
        let no_default = f.surface(None);
        assert_eq!(
            refused(&no_default, "bogus a"),
            "'bogus' is not a verb (verbs: convert, probe, raw)"
        );
        assert_eq!(
            refused(&no_default, ""),
            "no verb given (verbs: convert, probe, raw)"
        );
        let u = parse(&s, &argv("convert a.mkv")).unwrap_err();
        assert_eq!(
            u.render("spectra"),
            "spectra convert: missing --output\nTry 'spectra convert --help'."
        );
    }

    #[test]
    fn reserved_tokens_are_taken_anywhere_before_the_tail_and_help_wins() {
        let f = spectra();
        let s = f.surface(Some("convert"));
        assert!(matches!(parse(&s, &argv("--help")), Ok(Parsed::Help(h)) if h.contains("Verbs:")));
        let none = f.surface(None);
        assert!(
            matches!(parse(&none, &argv("--help")), Ok(Parsed::Help(h)) if h.contains("Verbs:"))
        );
        assert!(matches!(
            parse(&none, &argv("bogus --help")),
            Ok(Parsed::Help(_))
        ));
        for a in [
            "convert --help",
            "--help convert",
            "convert --bogus --help",
            "a.mkv --help",
        ] {
            match parse(&s, &argv(a)) {
                Ok(Parsed::Help(h)) => assert!(h.contains("Usage: spectra convert"), "{a}: {h}"),
                other => panic!("{a}: {other:?}"),
            }
        }
        // After `--` it is the program's; as an option's value it is a value.
        let inv = run(&s, "convert a.mkv -o --help -- --help");
        assert_eq!(inv.given["output"], st("--help"));
        assert_eq!(inv.tail, ["--help"]);
        let inv = run(&s, "--print-graph convert a.mkv -o x");
        assert!(inv.print_graph);
        let inv = run(&s, "convert a.mkv --print-graph -o x");
        assert!(inv.print_graph);
        // A forwarding verb takes `--help` after it as the program's.
        let inv = run(&s, "raw --help");
        assert_eq!(inv.tail, ["--help"]);
    }

    #[test]
    fn selection_follows_argv_then_default_from_then_default() {
        let f = spectra();
        let s = f.surface(Some("convert"));
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.mkv"), b"x").unwrap();
        let pick = |a: &str| select(&s, &run(&s, a), dir.path());
        let sel = pick("a.mkv -o OUT.MP4").unwrap();
        assert_eq!(sel.index, 0);
        assert_eq!(sel.values["codec"], st("h264"));
        assert_eq!(sel.values["quality"], ParamValue::Integer(23));
        assert_eq!(
            sel.values["input"],
            st(&dir.path().join("a.mkv").display().to_string())
        );
        assert_eq!(pick("a.mkv -o o.webm --codec vp8").unwrap().index, 1);
        assert_eq!(pick("a.mkv -o - -f mkv").unwrap().index, 2);
        assert_eq!(
            pick("a.mkv -o x.webm --codec hevc -f mkv").unwrap().index,
            2
        );
        for (a, want) in [
            (
                "a.mkv -o o.webm",
                "no implementation for --format=webm --codec=h264 (have: --format=mp4 \
                 --codec=h264, --format=webm --codec=vp8, --format=mkv)",
            ),
            (
                "a.mkv -o -",
                "--output '-' has no extension to choose --format from; give -f",
            ),
            (
                "a.mkv -o a.b/out",
                "has no extension to choose --format from; give -f",
            ),
            (
                "a.mkv -o o.avi",
                "its extension 'avi' is not one of --format",
            ),
            (
                "a.mkv -o o.mkv --faststart",
                "--faststart applies to --format=mp4 --codec=h264",
            ),
            ("missing.mkv -o o.mp4", "missing.mkv"),
        ] {
            let e = pick(a).unwrap_err().message;
            assert!(e.contains(want), "{a}: {e}");
        }
        // A defaulted option a graph does not declare is ignored.
        assert!(!pick("a.mkv -o o.mkv")
            .unwrap()
            .values
            .contains_key("faststart"));
    }

    #[test]
    fn extensions_come_from_the_final_component() {
        assert_eq!(extension("out.MP4").as_deref(), Some("mp4"));
        assert_eq!(extension("dir.d/out.mkv").as_deref(), Some("mkv"));
        assert_eq!(extension("a.b/out"), None);
        assert_eq!(extension("-"), None);
        assert_eq!(extension("out."), None);
        assert_eq!(extension(".hidden"), None);
    }

    fn one_verb(options: &str) -> Vec<String> {
        let text = format!("[[verb]]\nname = \"v\"\noption = [{options}]\n");
        let v = verbs(&text);
        let w = BTreeMap::new();
        validate(
            "cli",
            None,
            &v,
            &[Selector {
                label: "i".into(),
                target: "host".into(),
                process: true,
                page: false,
                verb: Some("v"),
                when: &w,
            }],
        )
    }

    #[test]
    fn declaration_refusals_are_precise() {
        for (opts, want) in [
            ("{ long = \"Bad\", type = \"string\", default = \"a\", param = \"p\" }", "a long name is"),
            ("{ long = \"help\", type = \"boolean\", default = false, param = \"p\" }", "'--help' is reserved"),
            ("{ long = \"x\", aliases = [\"print-graph\"], type = \"boolean\", default = false, param = \"p\" }", "'--print-graph' is reserved"),
            ("{ long = \"x\", short = \"ab\", type = \"boolean\", default = false, param = \"p\" }", "is not one ASCII letter"),
            ("{ long = \"x\", aliases = [\"a\", \"b\", \"c\", \"d\", \"e\"], type = \"boolean\", default = false, param = \"p\" }", "at most 4"),
            ("{ long = \"x\", type = \"boolean\", default = false, param = \"p\" }, { long = \"no-x\", type = \"boolean\", default = false, param = \"q\" }", "negation of the boolean '--x'"),
            ("{ long = \"x\", type = \"string\", default = \"a\", param = \"p\" }, { long = \"y\", aliases = [\"x\"], type = \"string\", default = \"a\", param = \"q\" }", "'x' names two"),
            ("{ long = \"x\", short = \"a\", type = \"string\", default = \"a\", param = \"p\" }, { long = \"y\", short = \"a\", type = \"string\", default = \"a\", param = \"q\" }", "short '-a' names two"),
            ("{ long = \"x\", type = \"integer\", default = 1, values = [\"a\"], param = \"p\" }", "an enumeration is a string's"),
            ("{ long = \"x\", type = \"string\", default = \"a\" }", "binds no param, sets none and selects nothing"),
            ("{ long = \"x\", type = \"string\", default = \"a\", selects = true }", "a boolean or a string with `values`"),
            ("{ long = \"x\", type = \"string\", default = \"a\", param = \"p\" }, { long = \"y\", type = \"string\", default = \"a\", param = \"p\" }", "bound twice"),
            ("{ long = \"x\", type = \"string\", values = [\"a\"], default_from = { option = \"nope\", by = \"extension\" }, selects = true }", "names 'nope'"),
            ("{ long = \"x\", type = \"string\", values = [\"a\"], default_from = { option = \"x\", by = \"sniff\" }, selects = true }", "the rules are \"extension\" and \"scheme\""),
            ("{ long = \"x\", type = \"string\", default = \"z\", values = [\"a\"], param = \"p\" }", "not one of its values"),
            ("{ long = \"x\", type = \"string\", param = \"p\" }", "declares no default"),
            ("{ long = \"x\", type = \"string\", default = \"a\", sets = { a = { p = \"1\" } } }", "on a string with `values`"),
            ("{ long = \"x\", type = \"string\", values = [\"a\", \"b\"], default = \"a\", sets = { a = { p = \"1\" } } }", "sets gives nothing for its value 'b'"),
            ("{ long = \"x\", type = \"string\", values = [\"a\"], default = \"a\", sets = { a = { p = \"1\" }, c = { p = \"2\" } } }", "sets names 'c', which is not one of its values"),
            ("{ long = \"x\", type = \"string\", values = [\"a\", \"b\"], default = \"a\", sets = { a = { p = \"1\" }, b = { q = \"2\" } } }", "sets 'b' names other params than 'a'"),
            ("{ long = \"x\", type = \"string\", values = [\"a\"], default = \"a\", sets = { a = { P = \"1\" } } }", "sets param 'P', which is not a param name"),
            ("{ long = \"x\", type = \"string\", values = [\"a\"], default = \"a\", sets = { a = { p = \"1\" } } }, { long = \"y\", type = \"string\", default = \"a\", param = \"p\" }", "param 'p' is bound twice"),
        ] {
            let e = one_verb(opts).join("\n");
            assert!(e.contains(want), "{opts}\n→ {e}\n(wanted {want:?})");
        }
        let many: Vec<String> = (0..5)
            .map(|i| {
                format!(
                    "{{ long = \"s{i}\", type = \"boolean\", default = false, selects = true }}"
                )
            })
            .collect();
        assert!(one_verb(&many.join(", "))
            .join("\n")
            .contains("MAX_SELECTING"));
        assert!(toml::from_str::<Doc>("[[verb]]\nname = \"v\"\nbogus = 1\n").is_err());
        assert!(toml::from_str::<Doc>(
            "[[verb]]\nname = \"v\"\noption = [{ long = \"x\", type = \"string\", bogus = 1 }]\n"
        )
        .is_err());
    }

    #[test]
    fn implementations_must_name_their_verb_and_never_overlap() {
        let v = verbs(
            "[[verb]]\nname = \"c\"\noption = [\n  { long = \"f\", type = \"string\", values = [\"a\", \"b\"], default = \"a\", selects = true },\n  { long = \"g\", type = \"boolean\", default = false, selects = true },\n]\n",
        );
        let check = |whens: &[BTreeMap<String, ParamValue>], verb: Option<&str>| {
            let sel: Vec<Selector<'_>> = whens
                .iter()
                .enumerate()
                .map(|(i, w)| Selector {
                    label: format!("i{i}"),
                    target: "host".into(),
                    process: true,
                    page: false,
                    verb,
                    when: w,
                })
                .collect();
            validate("cli", None, &v, &sel).join("\n")
        };
        let fa = when(&[("f", "a")]);
        let fb = when(&[("f", "b")]);
        let mut g = BTreeMap::new();
        g.insert("g".to_string(), ParamValue::Boolean(true));
        assert_eq!(check(&[fa.clone(), fb.clone()], Some("c")), "");
        // An omitted key matches any value, so `{}` overlaps `{f = a}`.
        assert!(check(&[fa.clone(), BTreeMap::new()], Some("c")).contains("overlap"));
        // Keys neither both name tell nothing apart.
        assert!(check(&[fa.clone(), g.clone()], Some("c")).contains("overlap"));
        assert!(check(&[when(&[("f", "z")])], Some("c")).contains("is not a value --f takes"));
        assert!(check(&[when(&[("h", "a")])], Some("c")).contains("no selecting option"));
        assert!(check(std::slice::from_ref(&fa), None).contains("names the verb it serves"));
        assert!(check(&[fa], Some("d")).contains("verb 'd' is not declared"));
        let none = BTreeMap::new();
        let e = validate(
            "cli",
            Some("x"),
            &[],
            &[Selector {
                label: "i0".into(),
                target: "host".into(),
                process: true,
                page: false,
                verb: Some("c"),
                when: &none,
            }],
        )
        .join("\n");
        assert!(e.contains("declares no [[verb]]"), "{e}");
    }

    /// A page is served by whichever process host launches it: it is an
    /// implementation of its verb alone, and may not be chosen where a
    /// process host's own would be.
    #[test]
    fn a_page_implements_its_verb_beside_every_host() {
        fn on<'a>(
            target: &str,
            page: bool,
            verb: Option<&'a str>,
            when: &'a BTreeMap<String, ParamValue>,
        ) -> Selector<'a> {
            Selector {
                label: format!("{target} {when:?}"),
                target: target.into(),
                process: !page,
                page,
                verb,
                when,
            }
        }
        let v = verbs(
            "[[verb]]\nname = \"serve\"\noption = [{ long = \"t\", type = \"string\", values = \
             [\"a\", \"b\"], default = \"a\", selects = true }]\n",
        );
        let (a, b) = (when(&[("t", "a")]), when(&[("t", "b")]));
        let check = |imps: &[Selector<'_>]| validate("cli", Some("serve"), &v, imps).join("\n");
        let page = |when| on("web", true, Some("serve"), when);
        assert_eq!(check(&[page(&a), page(&b)]), "");
        assert_eq!(check(&[page(&a), on("host", false, Some("serve"), &b)]), "");
        for host in ["host", "other"] {
            let e = check(&[page(&a), on(host, false, Some("serve"), &a)]);
            assert!(e.contains("overlap"), "{e}");
        }
        // A browser graph that names no verb is not launched, so it
        // implements none.
        let e = check(&[on("web", true, None, &a)]);
        assert!(
            e.contains("verb 'serve' has no process host or page implementation"),
            "{e}"
        );
    }

    /// Two graphs may describe one param, and give an example of it, each in
    /// its own words; what it takes is declared once.
    #[test]
    fn a_params_description_and_example_are_its_graphs_own() {
        let v = verbs(
            "[[verb]]\nname = \"serve\"\noperand = [{ name = \"game\", type = \"file\", required = \
             true, example = \"a.gb\", param = \"game\" }]\n",
        );
        let game = |example: &str, required: bool| -> BTreeMap<String, ParamSpec> {
            let spec = ParamSpec {
                list: false,
                ty: ParamType::File,
                required,
                default: None,
                min: None,
                max: None,
                values: Vec::new(),
                description: Some(format!("like {example}")),
                example: Some(st(example)),
            };
            [("game".to_string(), spec)].into()
        };
        let (gb, n64) = (game("a.gb", true), game("a.z64", true));
        let all = bind_params(&v, &[("serve", &gb), ("serve", &n64)]).unwrap();
        assert_eq!(all["game"].example, Some(st("a.gb")), "the first graph's");
        let optional = game("a.z64", false);
        let e = bind_params(&v, &[("serve", &gb), ("serve", &optional)])
            .unwrap_err()
            .join("\n");
        assert!(e.contains("'game' is declared differently"), "{e}");
    }

    #[test]
    fn options_bind_declared_params_by_the_forward_rule() {
        let f = spectra();
        let spec = |ty: ParamType| ParamSpec {
            list: false,
            ty,
            required: true,
            default: None,
            min: None,
            max: None,
            values: Vec::new(),
            description: None,
            example: Some(st("x")),
        };
        let mut g: BTreeMap<String, ParamSpec> = BTreeMap::new();
        g.insert("input".into(), spec(ParamType::File));
        let probe: BTreeMap<String, ParamSpec> =
            [("input".to_string(), spec(ParamType::String))].into();
        // One name, two declarations.
        let e = bind_params(&f.verbs, &[("convert", &g), ("probe", &probe)]).unwrap_err();
        assert!(e.join("\n").contains("declared differently"), "{e:?}");
        // An unbound param, and a binding no graph declares.
        let mut extra = g.clone();
        extra.insert("ghost".into(), spec(ParamType::String));
        let e = bind_params(&f.verbs[..1], &[("convert", &extra)])
            .unwrap_err()
            .join("\n");
        assert!(e.contains("declares param 'ghost', and no option"), "{e}");
        assert!(
            e.contains("--output binds param 'output', which none"),
            "{e}"
        );
        // The forward rule: a narrower param refuses a wider option.
        let quality = ParamSpec {
            list: false,
            ty: ParamType::Integer,
            required: false,
            default: Some(ParamValue::Integer(23)),
            min: Some(10),
            max: Some(40),
            values: Vec::new(),
            description: None,
            example: None,
        };
        let mut narrow = g.clone();
        narrow.insert("quality".into(), quality);
        let e = bind_params(&f.verbs[..1], &[("convert", &narrow)])
            .unwrap_err()
            .join("\n");
        assert!(
            e.contains("--crf cannot bind param 'quality'") && e.contains("0..=51"),
            "{e}"
        );
    }

    /// An optional `file` option (no default: the file is the caller's)
    /// binds its param only when given; a selecting option derived from it
    /// by `default_from` falls back to its own default when it is absent,
    /// so the implementation that reads no font runs.
    #[test]
    fn an_optional_file_selects_through_its_derived_option() {
        const RENDER: &str = r#"
[[verb]]
name = "render"
operand = [{ name = "page", type = "file", required = true, example = "a.html", param = "page" }]
option = [
  { long = "font", type = "file", param = "font" },
  { long = "font-kind", type = "string", values = ["ttf", "otf", "none"], default = "none", default_from = { option = "font", by = "extension" }, selects = true },
  { long = "model", type = "file", param = "model" },
]
"#;
        let p = |names: &[&str]| names.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let f = Fixture {
            verbs: verbs(RENDER),
            whens: vec![
                (
                    "render",
                    when(&[("font-kind", "none")]),
                    p(&["page", "model"]),
                ),
                (
                    "render",
                    when(&[("font-kind", "ttf")]),
                    p(&["page", "font"]),
                ),
            ],
        };
        let w = [
            when(&[("font-kind", "none")]),
            when(&[("font-kind", "ttf")]),
        ];
        let selectors: Vec<Selector<'_>> = w
            .iter()
            .map(|when| Selector {
                label: "i".into(),
                target: "host".into(),
                process: true,
                page: false,
                verb: Some("render"),
                when,
            })
            .collect();
        assert_eq!(
            validate("cli", Some("render"), &f.verbs, &selectors),
            Vec::<String>::new()
        );
        let s = f.surface(Some("render"));
        let dir = tempfile::tempdir().unwrap();
        for n in ["a.html", "f.ttf", "m.json"] {
            std::fs::write(dir.path().join(n), b"x").unwrap();
        }
        let pick = |a: &str| select(&s, &run(&s, a), dir.path());
        let abs = |n: &str| st(&dir.path().join(n).display().to_string());

        let sel = pick("a.html --font f.ttf").unwrap();
        assert_eq!(sel.index, 1);
        assert_eq!(sel.values["font"], abs("f.ttf"));

        let sel = pick("a.html --model m.json").unwrap();
        assert_eq!(sel.index, 0);
        assert_eq!(sel.values["model"], abs("m.json"));
        assert!(!sel.values.contains_key("font"));

        for (a, want) in [
            (
                "a.html",
                "missing --model: the --font-kind=none implementation reads it",
            ),
            (
                "a.html --font f.otf --model m.json",
                "no implementation for --font-kind=otf",
            ),
            (
                "a.html --font f.woff",
                "its extension 'woff' is not one of --font-kind",
            ),
            (
                "a.html --font f.ttf --model m.json",
                "--model applies to --font-kind=none",
            ),
        ] {
            let e = pick(a).unwrap_err().message;
            assert!(e.contains(want), "{a}: {e}");
        }
        let Ok(Parsed::Help(h)) = parse(&s, &argv("render --help")) else {
            panic!()
        };
        assert!(
            h.contains("default: the extension of --font when given, else none"),
            "{h}"
        );
    }

    /// A `file` operand with `urls` passes a URL of one of them as it is,
    /// and a selecting option derived from it `by = "scheme"` picks the URL
    /// implementation for it and the file implementation for a path; a
    /// missing local file, or a URL of a scheme the operand does not take,
    /// is still a usage error.
    #[test]
    fn a_file_operand_takes_the_urls_it_declares() {
        const RENDER: &str = r#"
[[verb]]
name = "render"
operand = [{ name = "input", type = "file", required = true, example = "a.html", urls = ["http", "https"], param = "input" }]
option = [
  { long = "source", type = "string", values = ["file", "http", "https"], default_from = { option = "input", by = "scheme" }, selects = true },
]
"#;
        let p = |names: &[&str]| names.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let f = Fixture {
            verbs: verbs(RENDER),
            whens: ["file", "http", "https"]
                .into_iter()
                .map(|s| ("render", when(&[("source", s)]), p(&["input"])))
                .collect(),
        };
        let w: Vec<_> = ["file", "http", "https"]
            .into_iter()
            .map(|s| when(&[("source", s)]))
            .collect();
        let selectors: Vec<Selector<'_>> = w
            .iter()
            .map(|when| Selector {
                label: "i".into(),
                target: "host".into(),
                process: true,
                page: false,
                verb: Some("render"),
                when,
            })
            .collect();
        assert_eq!(
            validate("cli", Some("render"), &f.verbs, &selectors),
            Vec::<String>::new()
        );
        let s = f.surface(Some("render"));
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("x.html"), b"x").unwrap();
        let pick = |a: &str| select(&s, &run(&s, a), dir.path());

        let sel = pick("https://h/x.html").unwrap();
        assert_eq!(sel.index, 2);
        assert_eq!(sel.values["input"], st("https://h/x.html"));
        // The scheme matches without regard to case; the value is as given.
        let sel = pick("HTTP://h/x").unwrap();
        assert_eq!(sel.index, 1);
        assert_eq!(sel.values["input"], st("HTTP://h/x"));
        let sel = pick("./x.html").unwrap();
        assert_eq!(sel.index, 0);
        assert_eq!(
            sel.values["input"],
            st(&dir.path().join("x.html").display().to_string())
        );
        for a in ["missing.html", "ftp://h/x.html"] {
            let e = pick(a).unwrap_err().message;
            assert!(
                e.contains("<input>: ") && e.contains("No such file"),
                "{a}: {e}"
            );
        }
        // Given, the selecting option wins over the scheme.
        assert_eq!(pick("--source file ./x.html").unwrap().index, 0);

        let Ok(Parsed::Help(h)) = parse(&s, &argv("render --help")) else {
            panic!()
        };
        assert!(h.contains("a path, or a URL (http, https)"), "{h}");
        assert!(h.contains("default: the scheme of <input>"), "{h}");
    }

    #[test]
    fn urls_are_a_files_lowercase_schemes() {
        for (options, want) in [
            (
                "{ long = \"x\", type = \"string\", urls = [\"http\"], param = \"p\" }",
                "`urls` are a file's",
            ),
            (
                "{ long = \"x\", type = \"file\", urls = [\"file\"], param = \"p\" }",
                "a path is a file's own value",
            ),
            (
                "{ long = \"x\", type = \"file\", urls = [\"HTTP\"], param = \"p\" }",
                "is not a lowercase URL scheme",
            ),
            (
                "{ long = \"x\", type = \"file\", urls = [\"http\", \"http\"], param = \"p\" }",
                "names 'http' twice",
            ),
            (
                "{ long = \"x\", type = \"file\", param = \"p\" }, { long = \"k\", type = \"string\", values = [\"file\"], default_from = { option = \"x\", by = \"scheme\" }, selects = true }",
                "names --x, which is no file with `urls`",
            ),
            (
                "{ long = \"x\", type = \"file\", urls = [\"https\"], param = \"p\" }, { long = \"k\", type = \"string\", values = [\"file\"], default_from = { option = \"x\", by = \"scheme\" }, selects = true }",
                "gives https for --x, which are not among its values",
            ),
        ] {
            let e = one_verb(options).join("\n");
            assert!(e.contains(want), "{options}: {e}");
        }
    }

    /// A `multiple` file option is given once per file and binds a list
    /// param; absent, the list is empty, and one graph serves both.
    #[test]
    fn a_multiple_option_is_given_once_per_file() {
        const RENDER: &str = r#"
[[verb]]
name = "render"
operand = [{ name = "page", type = "file", required = true, example = "a.html", param = "page" }]
option = [{ long = "font", short = "f", type = "file", multiple = true, param = "fonts" }]
"#;
        let p = |names: &[&str]| names.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let f = Fixture {
            verbs: verbs(RENDER),
            whens: vec![("render", BTreeMap::new(), p(&["page", "fonts"]))],
        };
        let none = BTreeMap::new();
        let selectors = [Selector {
            label: "i".into(),
            target: "host".into(),
            process: true,
            page: false,
            verb: Some("render"),
            when: &none,
        }];
        assert_eq!(
            validate("cli", Some("render"), &f.verbs, &selectors),
            Vec::<String>::new()
        );
        let mut graph: BTreeMap<String, ParamSpec> = BTreeMap::new();
        graph.insert("page".into(), f.verbs[0].operands[0].spec());
        graph.insert("fonts".into(), f.verbs[0].options[0].spec());
        assert!(graph["fonts"].list);
        assert!(bind_params(&f.verbs, &[("render", &graph)]).is_ok());
        let mut one = graph.clone();
        one.get_mut("fonts").unwrap().list = false;
        let e = bind_params(&f.verbs, &[("render", &one)])
            .unwrap_err()
            .join("\n");
        assert!(
            e.contains("takes one value, and the graph forwards a param that takes a list"),
            "{e}"
        );

        let s = f.surface(Some("render"));
        let dir = tempfile::tempdir().unwrap();
        for n in ["a.html", "a.ttf", "b.otf"] {
            std::fs::write(dir.path().join(n), b"x").unwrap();
        }
        let pick = |a: &str| select(&s, &run(&s, a), dir.path());
        let abs = |n: &str| dir.path().join(n).display().to_string();
        let sel = pick("a.html --font b.otf -f a.ttf").unwrap();
        assert_eq!(
            sel.values["fonts"],
            ParamValue::List(vec![abs("b.otf"), abs("a.ttf")])
        );
        let sel = pick("a.html").unwrap();
        assert_eq!(sel.values["fonts"], ParamValue::List(Vec::new()));
        let e = pick("a.html --font c.ttf").unwrap_err().message;
        assert!(e.contains("--font") && e.contains("c.ttf"), "{e}");
        let many = format!(
            "a.html{}",
            " --font a.ttf".repeat(params::MAX_LIST_ITEMS + 1)
        );
        assert!(refused(&s, &many).contains("is given more than"));
        let Ok(Parsed::Help(h)) = parse(&s, &argv("render --help")) else {
            panic!()
        };
        assert!(h.contains("repeatable, once per file"), "{h}");

        let json = serde_json::to_string(&f.verbs[0]).unwrap();
        assert!(json.contains(r#""multiple":true"#), "{json}");
        let back: Verb = serde_json::from_str(&json).unwrap();
        assert_eq!(back, f.verbs[0]);
    }

    #[test]
    fn a_multiple_option_is_a_file_option_that_derives_nothing() {
        for (opts, want) in [
            (
                "{ long = \"x\", type = \"string\", multiple = true, param = \"p\" }",
                "a list is of files",
            ),
            (
                "{ long = \"x\", type = \"file\", multiple = true, param = \"p\" }, { long = \"k\", type = \"string\", values = [\"a\"], default = \"a\", default_from = { option = \"x\", by = \"extension\" }, selects = true }",
                "default_from names --x, which takes several files",
            ),
        ] {
            let e = one_verb(opts).join("\n");
            assert!(e.contains(want), "{opts}\n→ {e}\n(wanted {want:?})");
        }
        let e = verbs(
            "[[verb]]\nname = \"v\"\noperand = [{ name = \"x\", type = \"file\", multiple = true, param = \"p\" }]\n",
        );
        let errors = verb_errors(&e[0]).join("\n");
        assert!(errors.contains("an operand is given once"), "{errors}");
    }

    #[test]
    fn help_lists_verbs_options_and_combinations() {
        let f = spectra();
        let s = f.surface(Some("convert"));
        let top = applet_help(&s);
        assert!(
            top.contains("convert  Convert a media file to another codec or container (default)"),
            "{top}"
        );
        let Ok(Parsed::Help(h)) = parse(&s, &argv("convert --help")) else {
            panic!()
        };
        for want in [
            "Usage: spectra convert [options] <input> [-- <args>...]",
            "-o, --output <string>",
            "required; e.g. out.mp4",
            "one of mp4, mkv, webm; default: the extension of --output; selects the implementation",
            "0..=51; default 23",
            "-s, --faststart, --no-faststart",
            "--format=mp4 --codec=h264",
        ] {
            assert!(h.contains(want), "{want}\n{h}");
        }
        assert_eq!(h, verb_help(&s, &f.verbs[0]), "help is a pure function");
    }

    /// A page's program runs in a browser: a verb that serves one offers it no
    /// arguments, and nor does the applet once every verb does.
    #[test]
    fn a_pages_help_offers_no_arguments_to_its_program() {
        let f = spectra();
        let mut s = f.surface(None);
        for c in s.candidates.iter_mut().filter(|c| c.verb == "convert") {
            c.page = true;
        }
        let h = verb_help(&s, &f.verbs[0]);
        assert!(
            h.starts_with("Usage: spectra convert [options] <input>\n"),
            "{h}"
        );
        assert!(!h.contains("go to the program"), "{h}");
        let usage = "Usage: spectra <verb> [options]";
        let h = applet_help(&s);
        assert!(h.starts_with(&format!("{usage} [-- <args>...]\n")), "{h}");
        for c in &mut s.candidates {
            c.page = true;
        }
        let h = applet_help(&s);
        assert!(h.starts_with(&format!("{usage}\n")), "{h}");
    }

    /// One option's value sets several graph params (`--format apng` sets
    /// the container and the pixel format): each value sets the same
    /// params, the graph declares them, and a launch renders the literals
    /// of the value argv (or the default) gives.
    #[test]
    fn an_option_value_sets_the_params_it_names() {
        const SNAP: &str = r#"
[[verb]]
name = "snap"
operand = [{ name = "page", type = "string", required = true, example = "a.html", param = "page" }]
option = [
  { long = "format", type = "string", values = ["png", "apng", "gif"], default = "png", sets = { png = { container = "png", pixel = "rgba8" }, apng = { container = "apng", pixel = "rgba8" }, gif = { container = "gif", pixel = "indexed8" } } },
]
"#;
        let p = |names: &[&str]| names.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let f = Fixture {
            verbs: verbs(SNAP),
            whens: vec![("snap", BTreeMap::new(), p(&["page", "container", "pixel"]))],
        };
        let w = BTreeMap::new();
        let sel = [Selector {
            label: "i".into(),
            target: "host".into(),
            process: true,
            page: false,
            verb: Some("snap"),
            when: &w,
        }];
        assert_eq!(
            validate("cli", Some("snap"), &f.verbs, &sel),
            Vec::<String>::new()
        );
        let spec = |values: &[&str]| ParamSpec {
            list: false,
            ty: ParamType::String,
            required: true,
            default: None,
            min: None,
            max: None,
            values: values.iter().map(|v| v.to_string()).collect(),
            description: None,
            example: Some(st(values.first().copied().unwrap_or("x"))),
        };
        let graph: BTreeMap<String, ParamSpec> = [
            ("page".to_string(), spec(&[])),
            ("container".to_string(), spec(&["png", "apng", "gif"])),
            ("pixel".to_string(), spec(&["rgba8", "indexed8"])),
        ]
        .into();
        assert!(bind_params(&f.verbs, &[("snap", &graph)]).is_ok());
        // A literal outside the param's values, a set param no graph
        // declares, and a file param a value would name, are refused.
        let mut narrow = graph.clone();
        narrow.insert("pixel".into(), spec(&["rgba8"]));
        let e = bind_params(&f.verbs, &[("snap", &narrow)])
            .unwrap_err()
            .join("\n");
        assert!(
            e.contains("--format gif sets param 'pixel' = \"indexed8\" is not one of its values"),
            "{e}"
        );
        let mut less = graph.clone();
        less.remove("pixel");
        let e = bind_params(&f.verbs, &[("snap", &less)])
            .unwrap_err()
            .join("\n");
        assert!(e.contains("--format sets param 'pixel', which none"), "{e}");
        let mut file = graph.clone();
        file.insert(
            "pixel".into(),
            ParamSpec {
                ty: ParamType::File,
                ..spec(&[])
            },
        );
        let e = bind_params(&f.verbs, &[("snap", &file)])
            .unwrap_err()
            .join("\n");
        assert!(e.contains("a file is the caller's to name"), "{e}");
        // Unset, a graph param no option gives.
        let mut more = graph.clone();
        more.insert("speed".into(), spec(&[]));
        let e = bind_params(&f.verbs, &[("snap", &more)])
            .unwrap_err()
            .join("\n");
        assert!(
            e.contains("no option or operand of the verb binds or sets it"),
            "{e}"
        );

        let s = f.surface(Some("snap"));
        let dir = tempfile::tempdir().unwrap();
        let pick = |a: &str| select(&s, &run(&s, a), dir.path()).unwrap().values;
        let v = pick("a.html --format apng");
        assert_eq!(v["container"], st("apng"));
        assert_eq!(v["pixel"], st("rgba8"));
        assert_eq!(v["page"], st("a.html"));
        let v = pick("a.html --format=gif");
        assert_eq!(
            (&v["container"], &v["pixel"]),
            (&st("gif"), &st("indexed8"))
        );
        assert_eq!(pick("a.html")["container"], st("png"));
        assert!(refused(&s, "a.html --format webp").contains("--format"));
        let Ok(Parsed::Help(h)) = parse(&s, &argv("snap --help")) else {
            panic!()
        };
        assert!(
            h.contains("apng sets container=apng, pixel=rgba8")
                && h.contains("gif sets container=gif, pixel=indexed8"),
            "{h}"
        );
    }
}
