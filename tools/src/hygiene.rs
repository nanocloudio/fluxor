//! Hygiene scanner — AST-based lint over the source tree.
//!
//!   1. Parse Rust as AST via `syn`.
//!   2. Per-file checks:
//!      - Inline-test ban for layers listed in
//!        `fluxor.toml::[ci.hygiene].forbid_inline_tests`. Strict
//!        mode bans every form; permissive mode allows a bottom-of-
//!        file `#[cfg(test)] mod tests { … }` block sized to
//!        `max_inline_lines`.
//!      - Suppression discipline: every `#[allow(...)]` / `#[expect(...)]`
//!        (outer or inner) carries `reason = "..."`; an inner one is
//!        permitted only for a `(file, lint)` pair a
//!        `[[ci.hygiene.allow_crate_root]]` row names; in product source no
//!        module-level `dead_code` suppression stands, and no two sites give
//!        the same reason word for word.
//!      - SDK-mount rule: `#[path]`/`include!` mounts must read the
//!        staged, digest-verified `target/fluxor/**` tree, never a
//!        raw `deps/<project>/modules/{sdk,common}/` checkout.
//!      - Pending-write rule: in `modules/**`, a storage write's
//!        return code (`storage.object` PUT/DELETE/PUT_STREAMED_COMMIT/RETAIN,
//!        `storage.namespace` RENAME/DELETE/BIND) must go straight
//!        into `write_answer(...)`, because the write may answer
//!        `IN_PROGRESS`. There is no exemption row; classify the answer.
//!      - Vocabulary rule: the portable surface, the kernel, the power
//!        surface and the architecture docs name no Unix credential or
//!        platform mechanism (a host's or silicon's `[vocabulary]`), and
//!        no file of the repo names an orchestrator's nouns, outside a
//!        reasoned `vocabulary-exempt` block.
//!      - Descriptor-hygiene rule: in every process host's
//!        `src/platform/<host>/`, every descriptor-creating call its TOML's
//!        `[descriptors]` table names carries its close-on-exec flag and
//!        every spawned `Command` sweeps inherited descriptors.
//!   3. Whole-repo checks:
//!      - Module-structure rules over `modules/**`.
//!      - Shadow-guard rules over the shadow-tracked test layers.
//!      - Repo-file conformance (files a standard mandates at root).
//!   4. Skip directories named `generated/`, `target/`, `.git/`,
//!      `node_modules/`, `.context/`; skip files starting with
//!      `// @generated` on the first line.
//!   5. Single-pass — emit every violation, exit non-zero at end.
//!   6. Validate exemptions: paths must exist, `expires` must not be
//!      in the past, and the file must still violate the named rule
//!      (otherwise the exemption has silently rotted).

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use syn::visit::Visit;
use syn::{Attribute, ItemMod, Meta};

/// One discrete rule the scanner enforces. Matches the `rule = "..."`
/// discriminator carried on every violation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Rule {
    InlineTests,
    AllowWithoutReason,
    ModuleStructure,
    ShadowGuard,
    SdkMount,
    RepoFiles,
    ConsumerNaming,
    CrateRootAllow,
    DuplicateReason,
    ModuleDeadCode,
    PendingWrite,
    TenancyVocabulary,
    RetiredVocabulary,
    DescriptorHygiene,
    AbiLiteral,
    RasterMagic,
}

impl Rule {
    /// Long-form guidance for a rule, printed once per report rather than
    /// repeated on every violation.
    ///
    /// A rule with more than one legitimate remedy needs to say which applies
    /// when, and saying it on every line turns the advice into the noise it
    /// was meant to prevent.
    pub fn guidance(self) -> Option<&'static str> {
        match self {
            Rule::CrateRootAllow => Some(
                "crate-root-allow: a `#![allow(...)]` or `#![expect(...)]` at the top of a \
                 file suppresses the lint for everything in it, including code written later that is \
                 accidentally dead. Two remedies, and which one applies depends on where \
                 the cause lives.\n\
                 \n  \
                 The cause is code in THIS file: move the attribute onto the item, and \
                 prefer `#[expect(..., reason = \"...\")]`. `#[expect]` fails the build \
                 once the lint stops firing, so a suppression cannot outlive its cause; \
                 an `#[allow]` goes on silently covering whatever arrives under it. The \
                 exception is a suppression that is target-conditional — `#[expect]` is \
                 an error in a configuration where the lint does NOT fire, so a lint \
                 that fires on one target and not another stays `#[allow]` with a reason.\n\
                 \n  \
                 The lint is a fact about the whole crate — `unsafe_code` in a crate that \
                 is the module side of a raw-pointer ABI, `print_stdout` in a binary whose \
                 output is its interface: declare the exact files and lints, naming that \
                 fact. A pair the list does not name fails, and so does a listed pair \
                 that no file carries any more:\n\
                 \n  \
                 [[ci.hygiene.allow_crate_root]]\n  \
                 files = [\"src/lib.rs\"]\n  \
                 lints = [\"unsafe_code\"]\n  \
                 reason = \"\"\"The kernel's platform layers are MMIO and raw pointers \
                 throughout.\"\"\"",
            ),
            Rule::DuplicateReason => Some(
                "duplicate-reason: a suppression's reason says why the lint is wrong at \
                 THAT site. The same text at two sites is a boilerplate reason, which can \
                 be true of at most one of them; say what each site is, or remove the \
                 suppression by fixing the code.",
            ),
            Rule::ModuleDeadCode => Some(
                "module-dead-code: `#![allow(dead_code)]` (or an `allow(dead_code)` on a \
                 `mod` item) hides every dead item in the module, including ones written \
                 later. Delete what is dead on every target, gate the caller's module \
                 rather than the item, or put a reasoned `#[expect]`/`#[allow]` on the one \
                 item that needs it.",
            ),
            _ => None,
        }
    }

    /// The rule a `rule = "..."` name in a config row names.
    pub fn from_name(name: &str) -> Option<Rule> {
        [
            Rule::InlineTests,
            Rule::AllowWithoutReason,
            Rule::CrateRootAllow,
            Rule::DuplicateReason,
            Rule::ModuleDeadCode,
            Rule::ModuleStructure,
            Rule::ShadowGuard,
            Rule::SdkMount,
            Rule::RepoFiles,
            Rule::ConsumerNaming,
            Rule::PendingWrite,
            Rule::TenancyVocabulary,
            Rule::RetiredVocabulary,
            Rule::DescriptorHygiene,
            Rule::AbiLiteral,
            Rule::RasterMagic,
        ]
        .into_iter()
        .find(|r| r.as_str() == name)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Rule::InlineTests => "inline-tests",
            Rule::AllowWithoutReason => "allow-without-reason",
            Rule::CrateRootAllow => "crate-root-allow",
            Rule::DuplicateReason => "duplicate-reason",
            Rule::ModuleDeadCode => "module-dead-code",
            Rule::ModuleStructure => "module-structure",
            Rule::ShadowGuard => "shadow-guard",
            Rule::SdkMount => "sdk-mount",
            Rule::RepoFiles => "repo-files",
            Rule::ConsumerNaming => "consumer-naming",
            Rule::PendingWrite => "pending-write",
            Rule::TenancyVocabulary => "tenancy-vocabulary",
            Rule::RetiredVocabulary => "retired-vocabulary",
            Rule::DescriptorHygiene => "descriptor-hygiene",
            Rule::AbiLiteral => "abi-literal",
            Rule::RasterMagic => "raster-magic",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Strict,
    Permissive,
}

#[derive(Debug, Default, Deserialize)]
struct FluxorToml {
    #[serde(default)]
    ci: CiTable,
}

#[derive(Debug, Default, Deserialize)]
struct CiTable {
    #[serde(default)]
    hygiene: HygieneTable,
}

#[derive(Debug, Default, Deserialize)]
struct HygieneTable {
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    forbid_inline_tests: Vec<String>,
    #[serde(default)]
    max_inline_lines: Option<usize>,
    /// `[[ci.hygiene.allow_crate_root]]` rows: the files, the lints each
    /// relaxes at its root, and why.
    #[serde(default)]
    allow_crate_root: Vec<AllowCrateRootRow>,
    /// `[[ci.hygiene.ratchet]]` rows: findings a rule still has in one file,
    /// counted.
    #[serde(default)]
    ratchet: Vec<RatchetRow>,
}

#[derive(Debug, Clone, Deserialize)]
struct RatchetRow {
    rule: String,
    path: String,
    count: usize,
    reason: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct AllowCrateRootRow {
    /// Repo-relative file paths, `/`-separated.
    files: Vec<String>,
    /// The lints each file relaxes at its root, as the attribute spells them
    /// (`unsafe_code`, `clippy::print_stderr`).
    lints: Vec<String>,
    /// Why. Required: an exemption without a reason is a conformance
    /// failure, not an escape hatch.
    reason: String,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub mode: Mode,
    pub forbid_inline_tests: Vec<String>,
    pub max_inline_lines: usize,
    /// The exact `(file, lint)` pairs where a crate-root `#![allow(...)]` or
    /// `#![expect(...)]` is permitted, each row with the reason.
    ///
    /// The lint standard bans crate-root allows outright, which a crate whose
    /// whole nature is the lint (a raw-pointer ABI, a binary whose output is
    /// its interface) cannot satisfy. The escape is a structured row naming
    /// each file and lint exactly, with its reason: a pair the rows do not
    /// name fails, and so does a named pair no file carries any more.
    pub allow_crate_root: Vec<CrateRootAllow>,
    /// Findings a rule still has in one file, as a ratchet: exactly `count`
    /// findings of `rule` in `path` are the allowance. More fail as usual;
    /// fewer fail too, naming the count the row should now carry, so an
    /// allowance only ever goes down. Each row carries why the findings
    /// cannot go yet.
    pub ratchet: Vec<Ratchet>,
}

/// One `[[ci.hygiene.allow_crate_root]]` row: every `(file, lint)` pair of
/// its cross product is permitted, and must be present.
#[derive(Debug, Clone)]
pub struct CrateRootAllow {
    pub files: Vec<String>,
    pub lints: Vec<String>,
    pub reason: String,
}

impl CrateRootAllow {
    fn permits(&self, file: &str, lint: &str) -> bool {
        self.files.iter().any(|f| f == file) && self.lints.iter().any(|l| l == lint)
    }
}

/// One `[[ci.hygiene.ratchet]]` row.
#[derive(Debug, Clone)]
pub struct Ratchet {
    pub rule: Rule,
    /// Repo-relative path, `/`-separated.
    pub path: String,
    pub count: usize,
    pub reason: String,
}

impl Default for Config {
    fn default() -> Self {
        // Defaults match the standard text: strict mode, both modules
        // and src under the inline-test ban, 80-line cap for the
        // (unused-by-default) permissive mode.
        Self {
            mode: Mode::Strict,
            forbid_inline_tests: vec!["modules".to_string(), "src".to_string()],
            max_inline_lines: 80,
            // Empty: a project that declares no exemption gets the standard's
            // flat ban, which is the right default for a single-target tree.
            allow_crate_root: Vec::new(),
            ratchet: Vec::new(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("reading {path}: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("parsing {path}: {source}")]
    Parse {
        path: PathBuf,
        source: toml::de::Error,
    },
    #[error("unknown hygiene mode {0:?}: expected \"strict\" or \"permissive\"")]
    UnknownMode(String),
    #[error("`[[ci.hygiene.ratchet]]` names unknown rule {0:?}")]
    UnknownRatchetRule(String),
    #[error("`[[ci.hygiene.ratchet]]` row for {0} carries no reason")]
    RatchetWithoutReason(String),
    #[error(
        "`[[ci.hygiene.allow_crate_root]]` row {0}: `files`, `lints` and `reason` must each be \
         non-empty"
    )]
    CrateRootAllowIncomplete(usize),
}

impl Config {
    /// Load `<project_root>/fluxor.toml`. A missing file yields the
    /// defaults, so a project without one is scanned against the
    /// prescribed baseline.
    pub fn load(project_root: &Path) -> Result<Self, ConfigError> {
        let path = project_root.join("fluxor.toml");
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(&path).map_err(|source| ConfigError::Read {
            path: path.clone(),
            source,
        })?;
        let parsed: FluxorToml = toml::from_str(&raw).map_err(|source| ConfigError::Parse {
            path: path.clone(),
            source,
        })?;
        let h = parsed.ci.hygiene;
        let mode = match h.mode.as_deref() {
            None | Some("strict") => Mode::Strict,
            Some("permissive") => Mode::Permissive,
            Some(other) => return Err(ConfigError::UnknownMode(other.to_string())),
        };
        Ok(Self {
            mode,
            forbid_inline_tests: if h.forbid_inline_tests.is_empty() {
                vec!["modules".to_string(), "src".to_string()]
            } else {
                h.forbid_inline_tests
            },
            max_inline_lines: h.max_inline_lines.unwrap_or(80),
            allow_crate_root: h
                .allow_crate_root
                .into_iter()
                .enumerate()
                .map(|(i, e)| {
                    if e.files.is_empty() || e.lints.is_empty() || e.reason.trim().is_empty() {
                        return Err(ConfigError::CrateRootAllowIncomplete(i + 1));
                    }
                    Ok(CrateRootAllow {
                        files: e.files,
                        lints: e.lints,
                        reason: e.reason,
                    })
                })
                .collect::<Result<_, _>>()?,
            ratchet: h
                .ratchet
                .into_iter()
                .map(|r| {
                    let rule = Rule::from_name(&r.rule)
                        .ok_or_else(|| ConfigError::UnknownRatchetRule(r.rule.clone()))?;
                    if r.reason.trim().is_empty() {
                        return Err(ConfigError::RatchetWithoutReason(r.path.clone()));
                    }
                    Ok(Ratchet {
                        rule,
                        path: r.path,
                        count: r.count,
                        reason: r.reason,
                    })
                })
                .collect::<Result<_, _>>()?,
        })
    }
}

#[derive(Debug, Clone)]
pub struct Violation {
    pub path: PathBuf,
    pub line: usize,
    pub rule: Rule,
    pub message: String,
}

#[derive(Debug, Default)]
pub struct Report {
    pub violations: Vec<Violation>,
    pub files_scanned: usize,
}

impl Report {
    pub fn ok(&self) -> bool {
        self.violations.is_empty()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ScanError {
    #[error("walking project root {root}: {source}")]
    Walk {
        root: PathBuf,
        source: walkdir::Error,
    },
}

/// Walk `project_root`, parse every `.rs` file as Rust, and apply the
/// hygiene rules in `config`. Returns a one-pass diagnostic set.
pub fn scan(project_root: &Path, config: &Config) -> Result<Report, ScanError> {
    let mut report = Report::default();

    // fluxor owns the SDK sources; every other repo consumes them from
    // the staged tree. `crates/fluxor-abi/src/abi_surface.rs` is the same marker
    // the ABI pin test keys off.
    let sdk_owner = project_root
        .join("crates/fluxor-abi/src/abi_surface.rs")
        .is_file();

    // Files whose inline tests actually run on the host (see
    // `host_compiled_closure`). The inline-tests rule does not apply to
    // them: it exists because a `#[cfg(test)]` block in a `no_std`
    // module compiles away unnoticed, and these blocks do not.
    let host_compiled = host_compiled_closure(project_root);

    // Opcode constants are often defined by the module that mounts a
    // shared body which calls with them, so the pending-write rule reads
    // them repo-wide.
    let write_consts = repo_write_op_consts(project_root);

    // The consumer names the consumer-naming rule guards, the checkout's
    // own among them.
    let consumers = consumer_projects(project_root);

    let walker = walkdir::WalkDir::new(project_root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| !should_skip(e));

    // Every crate-root `(file, lint)` the walk meets, for the stale-row
    // check; and every product suppression's reason, with its sites.
    let mut crate_root_found: HashSet<(String, String)> = HashSet::new();
    let mut reasons: std::collections::BTreeMap<String, Vec<(PathBuf, usize)>> =
        std::collections::BTreeMap::new();

    for entry in walker {
        let entry = entry.map_err(|source| ScanError::Walk {
            root: project_root.to_path_buf(),
            source,
        })?;
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let ext = path.extension().and_then(|s| s.to_str());
        if !matches!(ext, Some("rs" | "md" | "js" | "html")) {
            continue;
        }
        let rel = match path.strip_prefix(project_root) {
            Ok(r) => r.to_path_buf(),
            Err(_) => continue,
        };
        if matches!(ext, Some("js" | "html")) {
            if let Ok(content) = fs::read_to_string(path) {
                report.files_scanned += 1;
                report
                    .violations
                    .extend(scan_raster_magic_text(&rel, &content));
                if sdk_owner {
                    report
                        .violations
                        .extend(scan_retired_identifiers(&rel, &content));
                }
            }
            continue;
        }
        if ext == Some("md") {
            // Prose is held to the vocabulary rule only, and only in the
            // repo that owns the surface it describes.
            if sdk_owner && is_retired_vocabulary_scope(&rel) {
                if let Ok(content) = fs::read_to_string(path) {
                    report.files_scanned += 1;
                    report
                        .violations
                        .extend(scan_tenancy_vocabulary(&rel, &content));
                    report
                        .violations
                        .extend(scan_retired_vocabulary(&rel, &content));
                }
            }
            if sdk_owner {
                if let Ok(content) = fs::read_to_string(path) {
                    report
                        .violations
                        .extend(scan_orchestrator_vocabulary(&rel, &content));
                    report
                        .violations
                        .extend(scan_retired_identifiers(&rel, &content));
                }
            }
            continue;
        }
        let content = match fs::read_to_string(path) {
            Ok(c) => c,
            Err(_) => continue,
        };
        if is_generated_marker(&content) {
            continue;
        }
        report.files_scanned += 1;

        let layer = classify_layer(&rel);
        let layer = if host_compiled.contains(&rel) {
            Layer::Tests // host-compiled: inline tests run, so the rule is moot
        } else {
            layer
        };
        let (mut file_violations, file_suppressions) =
            scan_file_with_suppressions(&rel, &content, layer, config);
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        let product = classify_layer(&rel) != Layer::Tests;
        for sup in file_suppressions {
            if sup.inner {
                for lint in &sup.lints {
                    crate_root_found.insert((rel_str.clone(), lint.clone()));
                }
            }
            if product {
                if let Some(reason) = &sup.reason {
                    reasons
                        .entry(reason.clone())
                        .or_default()
                        .push((rel.clone(), sup.line));
                }
            }
        }
        // Only in the repo that OWNS the SDK: a consumer's vendored copy
        // is not its to rename.
        if sdk_owner {
            file_violations.extend(scan_consumer_naming(&rel, &content, &consumers));
            file_violations.extend(scan_tenancy_vocabulary(&rel, &content));
            file_violations.extend(scan_orchestrator_vocabulary(&rel, &content));
            file_violations.extend(scan_retired_vocabulary(&rel, &content));
            file_violations.extend(scan_retired_identifiers(&rel, &content));
        }
        file_violations.extend(scan_sdk_mounts(&rel, &content));
        file_violations.extend(scan_pending_writes(&rel, &content, &write_consts));
        file_violations.extend(scan_descriptor_hygiene(&rel, &content));
        file_violations.extend(scan_abi_literals(&rel, &content));
        file_violations.extend(scan_raster_magic(&rel, &content));
        report.violations.extend(file_violations);
    }

    report.violations.extend(stale_crate_root_rows(
        &config.allow_crate_root,
        &crate_root_found,
    ));
    report.violations.extend(duplicate_reasons(&reasons));

    scan_module_structure(project_root, &mut report);
    scan_shadow_guard(project_root, &mut report);
    scan_repo_files(project_root, &mut report);

    apply_ratchets(&mut report, &config.ratchet);

    report.violations.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then(a.line.cmp(&b.line))
            .then_with(|| (a.rule as u8).cmp(&(b.rule as u8)))
    });
    Ok(report)
}

/// A listed crate-root pair that no file carries: the row outlived its cause.
fn stale_crate_root_rows(
    rows: &[CrateRootAllow],
    found: &HashSet<(String, String)>,
) -> Vec<Violation> {
    let mut out = Vec::new();
    for row in rows {
        for file in &row.files {
            for lint in &row.lints {
                if !found.contains(&(file.clone(), lint.clone())) {
                    out.push(Violation {
                        path: PathBuf::from(file),
                        line: 0,
                        rule: Rule::CrateRootAllow,
                        message: format!(
                            "`[[ci.hygiene.allow_crate_root]]` permits `{lint}` here, but the \
                             file carries no crate-root allow of it: remove the pair from the row"
                        ),
                    });
                }
            }
        }
    }
    out
}

/// Every product site whose suppression reason is word for word another
/// site's.
fn duplicate_reasons(
    reasons: &std::collections::BTreeMap<String, Vec<(PathBuf, usize)>>,
) -> Vec<Violation> {
    let mut out = Vec::new();
    for (reason, sites) in reasons {
        if sites.len() < 2 {
            continue;
        }
        let short: String = reason.chars().take(72).collect();
        for (path, line) in sites {
            out.push(Violation {
                path: path.clone(),
                line: *line,
                rule: Rule::DuplicateReason,
                message: format!(
                    "the reason \"{short}{}\" is given at {} sites; say why at this one",
                    if short.len() < reason.len() {
                        "…"
                    } else {
                        ""
                    },
                    sites.len()
                ),
            });
        }
    }
    out
}

/// Hold each ratchet row's findings to its count: exactly `count` are the
/// allowance and leave the report; more stay in it, with a line saying so;
/// fewer leave it and are replaced by one finding asking for the row to be
/// lowered.
fn apply_ratchets(report: &mut Report, ratchets: &[Ratchet]) {
    for r in ratchets {
        let path = PathBuf::from(&r.path);
        let found = report
            .violations
            .iter()
            .filter(|v| v.rule == r.rule && v.path == path)
            .count();
        if found > r.count {
            report.violations.push(Violation {
                path,
                line: 0,
                rule: r.rule,
                message: format!(
                    "{found} `{}` finding(s) against a ratchet allowance of {} ({})",
                    r.rule.as_str(),
                    r.count,
                    r.reason.trim()
                ),
            });
            continue;
        }
        report
            .violations
            .retain(|v| !(v.rule == r.rule && v.path == path));
        if found < r.count {
            report.violations.push(Violation {
                path,
                line: 0,
                rule: r.rule,
                message: format!(
                    "the ratchet allows {} `{}` finding(s) and {found} remain: lower the \
                     `[[ci.hygiene.ratchet]]` row's count to {found}{}",
                    r.count,
                    r.rule.as_str(),
                    if found == 0 { " (remove the row)" } else { "" }
                ),
            });
        }
    }
}

/// Structure rules for the `modules/` tree: a module is a directory, never a crate; layer placement
/// must agree with the manifest; in-module `tests/` must be declared.
/// All findings report under `Rule::ModuleStructure`.
fn scan_module_structure(project_root: &Path, report: &mut Report) {
    let modules_root = project_root.join("modules");
    if !modules_root.is_dir() {
        return;
    }
    let push = |rel: PathBuf, message: String, report: &mut Report| {
        report.violations.push(Violation {
            path: rel,
            line: 0,
            rule: Rule::ModuleStructure,
            message,
        });
    };

    for entry in walkdir::WalkDir::new(&modules_root)
        .follow_links(false)
        .into_iter()
        .filter_map(std::result::Result::ok)
    {
        let rel = match entry.path().strip_prefix(project_root) {
            Ok(r) => r.to_path_buf(),
            Err(_) => continue,
        };
        let name = entry.file_name().to_string_lossy();

        // Rule: no cargo build system anywhere under modules/**.
        if entry.file_type().is_file() && (name == "Cargo.toml" || name == "Cargo.lock") {
            push(
                rel,
                format!(
                    "{name} under modules/ — a module is a directory, never a crate; \
                     host tests `#[path]`-mount the module core from `tests/harness/`, not a shim crate"
                ),
                report,
            );
            continue;
        }
        if entry.file_type().is_dir() && name == "target" {
            push(
                rel,
                "build-output directory under modules/ — stray cargo artefacts; delete it"
                    .to_string(),
                report,
            );
            continue;
        }

        // Module-directory rules key off manifest.toml presence.
        if !(entry.file_type().is_file() && name == "manifest.toml") {
            continue;
        }
        let module_dir = match entry.path().parent() {
            Some(d) => d.to_path_buf(),
            None => continue,
        };
        let module_rel = match module_dir.strip_prefix(project_root) {
            Ok(r) => r.to_path_buf(),
            Err(_) => continue,
        };
        let manifest = fs::read_to_string(entry.path()).unwrap_or_default();

        // Entry file must exist (`entry = "..."` override, default
        // mod.rs) — except for a module a host provider realises
        // (`[host_provider]`), which carries no module source of its own.
        let is_host_provider = manifest
            .lines()
            .map(str::trim)
            .any(|l| l == "[host_provider]");
        let entry_file = manifest
            .lines()
            .find_map(|l| {
                let l = l.trim();
                l.strip_prefix("entry")
                    .and_then(|r| r.trim().strip_prefix('='))
                    .map(|v| v.trim().trim_matches('"').to_string())
            })
            .unwrap_or_else(|| "mod.rs".to_string());
        if !is_host_provider && !module_dir.join(&entry_file).is_file() {
            push(
                module_rel.clone(),
                format!("module entry file `{entry_file}` missing"),
                report,
            );
        }

        // Tests live in the repo-root `tests/` tree, never under a module
        // — and never as a manifest
        // `[test]` lane.
        if module_dir.join("tests").is_dir() {
            push(
                module_rel.clone(),
                "tests/ directory under a module — relocate to the repo-root `tests/` tree"
                    .to_string(),
                report,
            );
        }
        if manifest.contains("[test]") {
            push(
                module_rel.clone(),
                "manifest `[test]` section — the module-local test lane is retired; tests \
                 live in the repo-root `tests/` tree"
                    .to_string(),
                report,
            );
        }

        // Layer placement must agree with the module's hardware_targets,
        // which stand before the first table: a `[[variant]]` has its own.
        let targets_line = manifest
            .lines()
            .map(str::trim)
            .take_while(|l| !l.starts_with('['))
            .find(|l| l.starts_with("hardware_targets"))
            .unwrap_or("")
            .to_string();
        let tokens = hardware_target_tokens(&targets_line);
        let module_rel_str = module_rel.to_string_lossy().replace('\\', "/");
        let platforms = host_platform_layers(project_root);
        if let Some((layer, runtime)) = platforms
            .iter()
            .find(|(layer, _)| module_rel_str.starts_with(&format!("{PLATFORM_LAYERS}/{layer}/")))
        {
            if tokens != [runtime.as_str()] {
                push(
                    module_rel.clone(),
                    format!(
                        "platform/{layer} module must declare exactly hardware_targets = \
                         [\"{runtime}\"] (found: {targets_line})"
                    ),
                    report,
                );
            }
        }
        if module_rel_str.starts_with("modules/drivers/") {
            let hosted = tokens.iter().find(|t| {
                **t == crate::target::PROCESS_CLASS
                    || platforms.iter().any(|(_, runtime)| runtime == *t)
            });
            if let Some(t) = hosted {
                push(
                    module_rel.clone(),
                    format!(
                        "drivers/ modules are silicon-bound; a host platform (`{t}`) in \
                         hardware_targets belongs under platform/ (found: {targets_line})"
                    ),
                    report,
                );
            }
        }
    }
}

/// The layer directory a host's platform modules live under.
const PLATFORM_LAYERS: &str = "modules/platform";

/// The platform layers that are a host's: each `modules/platform/<h>/` of
/// `project_root` where `<h>` is a host target (`targets/host/<h>.toml` of
/// the project, or of the CLI's catalog), with the runtime that host's TOML
/// names (`<h>` where none is read).
fn host_platform_layers(project_root: &Path) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(project_root.join(PLATFORM_LAYERS)) else {
        return out;
    };
    for e in entries.flatten() {
        if !e.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let Some(h) = e.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let own = project_root.join("targets/host").join(format!("{h}.toml"));
        let catalog = crate::target::catalog_target(&h).filter(|t| t.is_host());
        let runtime = if own.is_file() {
            fs::read_to_string(&own)
                .ok()
                .and_then(|t| toml::from_str::<toml::Table>(&t).ok())
                .and_then(|d| {
                    d.get("target")?
                        .get("runtime")?
                        .as_str()
                        .map(str::to_string)
                })
                .unwrap_or_else(|| h.clone())
        } else if let Some(t) = catalog {
            t.runtime().unwrap_or(&h).to_string()
        } else {
            continue;
        };
        out.push((h, runtime));
    }
    out.sort();
    out
}

/// The tokens of a manifest's `hardware_targets = [..]` line.
fn hardware_target_tokens(line: &str) -> Vec<&str> {
    let Some((_, list)) = line.split_once('=') else {
        return Vec::new();
    };
    list.trim()
        .trim_start_matches('[')
        .split(']')
        .next()
        .unwrap_or("")
        .split(',')
        .map(|t| t.trim().trim_matches('"'))
        .filter(|t| !t.is_empty())
        .collect()
}

/// Record one whole-repo violation (a finding about the repo's shape
/// rather than about one file's contents).
fn push_repo_violation(report: &mut Report, rel: PathBuf, rule: Rule, message: String) {
    report.violations.push(Violation {
        path: rel,
        line: 0,
        rule,
        message,
    });
}

/// The tree layers the test-tracking standard shadow-tracks. `fuzz/` and
/// `fixtures/` are listed by the standard and by the projects that use
/// them; `tools/rig/` is the standard's named extra tree — the rig
/// mechanism backends and bench tooling, which describe benches the way
/// `tests/hardware/` does. A layer only participates when it exists on
/// disk.
const SHADOW_TIERS: [&str; 6] = [
    "tests",
    "benches",
    "examples",
    "fixtures",
    "fuzz",
    "tools/rig",
];

/// Shadow-tracking conformance —
/// the native replacement for the per-repo `tools/ci-shadow-guard.sh`
/// copies. For every layer that exists on disk:
///
/// - a repo with a shadow repo (`.git-shadow/`) must exclude the layer
///   from the primary repo, un-exclude it in `.git-shadow/info/exclude`,
///   and actually have it committed there (an initialised-but-unborn
///   shadow repo versions nothing);
/// - a repo with no shadow repo must not gitignore the layer — a
///   gitignored-only layer exists on exactly one machine and has no
///   recovery path (the explicit failure mode of shadow tracking).
fn scan_shadow_guard(project_root: &Path, report: &mut Report) {
    let shadow_dir = project_root.join(".git-shadow");
    let has_shadow = shadow_dir.is_dir();
    let gitignore = fs::read_to_string(project_root.join(".gitignore")).unwrap_or_default();
    let shadow_exclude =
        fs::read_to_string(shadow_dir.join("info").join("exclude")).unwrap_or_default();

    let present: Vec<&str> = SHADOW_TIERS
        .iter()
        .copied()
        .filter(|t| project_root.join(t).is_dir())
        .collect();

    if !has_shadow {
        for layer in present {
            if !ignore_file_lists_layer(&gitignore, layer, false) {
                continue;
            }
            push_repo_violation(
                report,
                PathBuf::from(layer),
                Rule::ShadowGuard,
                format!(
                    "`{layer}/` is gitignored in the primary repo and there is no `.git-shadow/` \
                     — its contents are versioned nowhere and exist only on this machine. \
                     Set up shadow tracking (init `.git-shadow`, invert the \
                     excludes, `git shadow add -A && git shadow commit`), or drop `{layer}/` from \
                     .gitignore and track it in the primary repo"
                ),
            );
        }
        return;
    }

    let born = shadow_repo_is_born(&shadow_dir);
    if !born {
        push_repo_violation(
            report,
            PathBuf::from(".git-shadow"),
            Rule::ShadowGuard,
            "`.git-shadow/` is initialised but has no commits — the shadow-tracked layers are \
             versioned nowhere, which is compliance shape without compliance. Run \
             `git shadow add -A && git shadow commit -m \"Initial shadow-tracked tests/benches\"`"
                .to_string(),
        );
    }

    for layer in present {
        // A layer the primary repo tracks is primary-tracked by choice —
        // fluxor's `examples/` is the onboarding catalog the docs link
        // to, and demanding `/examples/` in .gitignore would untrack it
        // to satisfy a rule about where tests live. The layer-wide
        // exclusion checks below do not apply to it; the per-file check
        // still does, because a layer can be tracked in PART.
        if primary_tracks_layer(project_root, layer) {
            report_unversioned(project_root, layer, &shadow_dir, report);
            continue;
        }
        if !ignore_file_lists_layer(&gitignore, layer, false) {
            push_repo_violation(
                report,
                PathBuf::from(layer),
                Rule::ShadowGuard,
                format!(
                    "`{layer}/` is a shadow-tracked layer but is not excluded from the primary \
                     repo — add `/{layer}/` to .gitignore, or it reaches the shared remote"
                ),
            );
        }
        if !ignore_file_lists_layer(&shadow_exclude, layer, true) {
            push_repo_violation(
                report,
                PathBuf::from(layer),
                Rule::ShadowGuard,
                format!(
                    "`{layer}/` is not un-excluded in .git-shadow/info/exclude — the shadow repo \
                     tracks nothing under it, so the layer is versioned nowhere. Add `!/{layer}/` \
                     there"
                ),
            );
            continue;
        }
        if born && shadow_layer_is_empty(&shadow_dir, project_root, layer) {
            push_repo_violation(
                report,
                PathBuf::from(layer),
                Rule::ShadowGuard,
                format!(
                    "`{layer}/` exists on disk and is un-excluded in .git-shadow/info/exclude, but \
                     no file under it is committed in the shadow repo — run \
                     `git shadow add -A {layer} && git shadow commit`"
                ),
            );
        }
    }
}

/// Does an exclude file list `layer`? `negated` selects the shadow
/// repo's inverted form (`!/tests/`) over the primary form (`/tests/`).
/// All four anchoring spellings git accepts are recognised.
fn ignore_file_lists_layer(contents: &str, layer: &str, negated: bool) -> bool {
    contents.lines().any(|line| {
        let line = line.trim();
        let Some(rest) = (if negated {
            line.strip_prefix('!')
        } else if line.starts_with('!') || line.starts_with('#') {
            None
        } else {
            Some(line)
        }) else {
            return false;
        };
        let rest = rest.trim_start_matches('/').trim_end_matches('/');
        rest == layer
    })
}

/// A git repository is "born" once a branch ref exists — loose under
/// `refs/heads/` or in `packed-refs`. Read from the git-dir directly so
/// the check works without invoking git.
/// Files under a layer that are versioned NOWHERE — not in the primary
/// repo, not in the shadow repo, not ignored.
///
/// A layer is not all-or-nothing: tracked files can sit beside files that
/// are in neither repo and not ignored. A layer-level predicate sees the
/// tracked ones and says nothing about the rest, so the check is per
/// file.
///
/// `git ls-files --others --exclude-standard` is the repo's own answer
/// for "untracked and not ignored"; subtracting what the shadow repo
/// tracks leaves exactly the files that would vanish with the directory.
fn report_unversioned(project_root: &Path, layer: &str, shadow_dir: &Path, report: &mut Report) {
    let list = |dir: Option<&Path>, args: &[&str]| -> Vec<String> {
        let mut c = std::process::Command::new("git");
        if let Some(d) = dir {
            c.arg("--git-dir")
                .arg(d)
                .arg("--work-tree")
                .arg(project_root);
        }
        c.args(args).arg("--").arg(layer).current_dir(project_root);
        c.output()
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default()
    };

    let shadowed: HashSet<String> = if shadow_dir.is_dir() {
        list(Some(shadow_dir), &["ls-files"]).into_iter().collect()
    } else {
        HashSet::new()
    };
    let nowhere: Vec<String> = list(None, &["ls-files", "--others", "--exclude-standard"])
        .into_iter()
        .filter(|f| !shadowed.contains(f))
        .collect();
    if nowhere.is_empty() {
        return;
    }
    let sample: Vec<&str> = nowhere.iter().take(3).map(String::as_str).collect();
    push_repo_violation(
        report,
        PathBuf::from(layer),
        Rule::ShadowGuard,
        format!(
            "{} file(s) under `{layer}/` are versioned nowhere — untracked in the primary \
             repo, absent from the shadow repo, and not ignored (e.g. {}). Track them, \
             shadow-add them, or ignore them; leaving them is losing them",
            nowhere.len(),
            sample.join(", ")
        ),
    );
}

/// Does the primary repo track anything under this layer? A non-empty
/// `git ls-files <layer>` is the only signal that settles it, and it is
/// the repo's own answer rather than a list this rule would have to
/// keep.
fn primary_tracks_layer(project_root: &Path, layer: &str) -> bool {
    std::process::Command::new("git")
        .args(["ls-files", "--", layer])
        .current_dir(project_root)
        .output()
        .is_ok_and(|o| !o.stdout.is_empty())
}

fn shadow_repo_is_born(shadow_dir: &Path) -> bool {
    let heads = shadow_dir.join("refs").join("heads");
    let loose = walkdir::WalkDir::new(&heads)
        .follow_links(false)
        .into_iter()
        .filter_map(std::result::Result::ok)
        .any(|e| e.file_type().is_file());
    if loose {
        return true;
    }
    fs::read_to_string(shadow_dir.join("packed-refs"))
        .is_ok_and(|s| s.lines().any(|l| l.contains("refs/heads/")))
}

/// Is `layer` absent from the shadow repo's committed tree? Needs git
/// itself (the tree is packed); if git can't be run the check is
/// skipped rather than guessed at, so it never reports a false
/// violation on a machine without git.
fn shadow_layer_is_empty(shadow_dir: &Path, project_root: &Path, layer: &str) -> bool {
    let out = std::process::Command::new("git")
        .arg("--git-dir")
        .arg(shadow_dir)
        .arg("--work-tree")
        .arg(project_root)
        .args(["ls-tree", "-r", "--name-only", "HEAD", "--", layer])
        .output();
    match out {
        Ok(o) if o.status.success() => o.stdout.is_empty(),
        _ => false,
    }
}

/// SDK-mount rule. The ABI, the SDK, the module runtime and the contracts are
/// four crates a module links (`fluxor_abi`, `fluxor_sdk`, `fluxor_rt`,
/// `fluxor_contracts`); no file anywhere mounts their source by `#[path]` or
/// `include!` — not from `crates/`, not from the tree
/// `fluxor sync` stages under `target/fluxor/`, not from a `deps/` checkout.
/// A mount compiles a second copy whose types are not the crate's and whose
/// digest nothing checks.
///
/// A sibling's shared source tree is still mounted, from the staged
/// `target/fluxor/<project>-common/` and never a raw `deps/` checkout: a
/// `deps/` mount has no pin, no digest and no staleness signal.
fn scan_sdk_mounts(rel: &Path, src: &str) -> Vec<Violation> {
    let mut out = Vec::new();
    for (idx, line) in src.lines().enumerate() {
        let trimmed = line.trim_start();
        if !(trimmed.starts_with("#[path") || trimmed.contains("include!(")) {
            continue;
        }
        let Some(open) = line.find('"') else {
            continue;
        };
        let path = line[open + 1..].split('"').next().unwrap_or("");
        let contracts = path.contains("fluxor-contracts/");
        let message = if contracts {
            format!(
                "mounts fluxor-contracts source (`{path}`): it is a crate — a module imports \
                 it, linked without `alloc` (`use fluxor_contracts::graph::{{self, plan}};`, \
                 `graph::encode_into`, the `plan` passes), and a cargo project depends on the \
                 staged crate (`fluxor-contracts = {{ path = \"target/fluxor/fluxor-contracts\" }}`) \
                 instead of compiling a copy"
            )
        } else if ["fluxor-abi/", "fluxor-sdk/", "fluxor-rt/", "modules/sdk/"]
            .iter()
            .any(|c| path.contains(c))
        {
            format!(
                "mounts SDK source (`{path}`): the ABI, the SDK and the runtime are crates — \
                 import them (`use fluxor_abi as abi; use fluxor_rt::*;`, \
                 `use fluxor_sdk::crypto::sha256::*;`) and let the module build link them"
            )
        } else if path.contains("deps/") && path.contains("/modules/common/") {
            "raw `deps/` source mount — no pin, no digest, no staleness signal. Mount the \
             staged tree `target/fluxor/<project>-common/...` that `fluxor sync` materialises"
                .to_string()
        } else {
            continue;
        };
        out.push(Violation {
            path: rel.to_path_buf(),
            line: idx + 1,
            rule: Rule::SdkMount,
            message,
        });
    }
    out
}

/// Repo-file conformance: files a standard *states* a project carries
/// at its root. Only standard-grounded entries live here — a required
/// file with no standard behind it would be exactly the hand-written
/// variant this rule exists to remove.
///
/// - `clippy.toml` — the workspace-shared `clippy.toml` at repo root, for the lints that take
///   configuration rather than a level. Checked for Cargo workspaces
///   only; a repo with no workspace root has nothing to share.
///
/// `rustfmt.toml`, `rust-toolchain.toml` and `LICENSE` are deliberately
/// absent: no standard states whether a project carries them, so the
/// spread across the ecosystem is an open owner decision, not a
/// violation.
/// Sibling projects that consume this SDK. Names, not common words: a
/// list that included `wave` or `sector` would fire on ordinary prose.
///
/// Public names only. A consumer whose name is not public is guarded by
/// the checkout that knows it ([`consumer_projects`]): one name per line
/// in the untracked `.git/info/consumer-projects`, and/or the comma- or
/// space-separated `$FLUXOR_CONSUMER_PROJECTS`, so the rule never
/// publishes the names it keeps out.
const CONSUMER_PROJECTS: &[&str] = &[
    "ceptra",
    "clustor",
    "dreamcatcher",
    "filament",
    "grove",
    "loam",
    "spectra",
    "truffle",
    "zedex",
];

/// The per-checkout consumer list under the repository's git directory.
const CONSUMER_PROJECTS_FILE: &str = "info/consumer-projects";
/// The environment's additional consumer names.
const CONSUMER_PROJECTS_ENV: &str = "FLUXOR_CONSUMER_PROJECTS";

/// Every consumer name the consumer-naming rule guards in `project_root`:
/// [`CONSUMER_PROJECTS`], then the checkout's own list, then the
/// environment's, lowercased and without repeats.
fn consumer_projects(project_root: &Path) -> Vec<String> {
    let file = git_dir(project_root)
        .and_then(|d| fs::read_to_string(d.join(CONSUMER_PROJECTS_FILE)).ok())
        .unwrap_or_default();
    let env = std::env::var(CONSUMER_PROJECTS_ENV).unwrap_or_default();
    consumer_names(&file, &env)
}

/// [`consumer_projects`] from the file's and the environment's text. A
/// file line is one name; `#` starts a comment. The environment separates
/// names by commas or whitespace.
fn consumer_names(file: &str, env: &str) -> Vec<String> {
    let mut out: Vec<String> = CONSUMER_PROJECTS.iter().map(|s| s.to_string()).collect();
    let from_file = file
        .lines()
        .map(|l| l.split('#').next().unwrap_or("").trim());
    let from_env = env.split(|c: char| c == ',' || c.is_whitespace());
    for name in from_file.chain(from_env) {
        let name = name.trim().to_ascii_lowercase();
        if !name.is_empty() && !out.contains(&name) {
            out.push(name);
        }
    }
    out
}

/// The repository's git directory: `.git`, or the directory a `.git` file
/// names (`gitdir: <path>`, a worktree or submodule).
fn git_dir(project_root: &Path) -> Option<PathBuf> {
    let dot = project_root.join(".git");
    if dot.is_dir() {
        return Some(dot);
    }
    let text = fs::read_to_string(&dot).ok()?;
    let rel = text.trim().strip_prefix("gitdir:")?.trim();
    Some(project_root.join(rel))
}

/// Whether `rel` is part of the normative surface — the contracts and SDK
/// a consumer compiles against.
fn is_normative_surface(rel: &Path) -> bool {
    let p = rel.to_string_lossy().replace('\\', "/");
    p.starts_with("crates/fluxor-contracts/src/")
        || p.starts_with("crates/fluxor-abi/")
        || p.starts_with("crates/fluxor-sdk/")
        || p.starts_with("crates/fluxor-rt/")
}

/// Storage write opcodes whose answer may be `IN_PROGRESS`
/// (`crates/fluxor-abi/src/contracts/storage/object.rs`, "Writes: `IN_PROGRESS` means ask again
/// with the same request"): `storage.object` PUT, DELETE, PUT_STREAMED_COMMIT
/// and RETAIN, and `storage.namespace` RENAME, DELETE and BIND.
/// Read from the registry, never restated: a renumbering moves them with it.
const STORAGE_WRITE_OPS: [u64; 7] = {
    use fluxor_abi::registry::{storage_namespace as ns, storage_object as obj};
    [
        obj::PUT as u64,
        obj::DELETE as u64,
        obj::PUT_STREAMED_COMMIT as u64,
        obj::RETAIN as u64,
        ns::RENAME as u64,
        ns::DELETE as u64,
        ns::BIND as u64,
    ]
};

/// pending-write: a storage write's return code must go straight into
/// `write_answer(...)`, so the `WriteAnswer` it becomes makes every caller
/// say what a pending write means to it.
///
/// A write is any call or method call — `provider_call`, a syscall-table
/// field, a module's own wrapper — one of whose arguments names a write
/// opcode: an SDK path (`object::PUT`, `ns::DELETE`, …), an integer
/// literal, or a constant (this file's, or one the whole repo defines only
/// as a write opcode). A wrapper handed a write opcode returns the write's
/// answer, so it is classified where it is called. An opcode chosen at run
/// time from a variable is not seen. Module sources only.
fn scan_pending_writes(
    rel: &Path,
    src: &str,
    repo_consts: &std::collections::HashSet<String>,
) -> Vec<Violation> {
    use syn::spanned::Spanned;
    if !rel.starts_with("modules") {
        return Vec::new();
    }
    let Ok(file) = syn::parse_file(src) else {
        return Vec::new();
    };
    // This file's own constants, by value, and the repo's unambiguous
    // write-opcode names.
    let mut consts: std::collections::HashMap<String, u64> = file_int_consts(&file);
    for name in repo_consts {
        consts.entry(name.clone()).or_insert(STORAGE_WRITE_OPS[0]);
    }

    fn callee_name(f: &syn::Expr) -> Option<String> {
        match f {
            syn::Expr::Path(p) => p.path.segments.last().map(|s| s.ident.to_string()),
            syn::Expr::Field(x) => match &x.member {
                syn::Member::Named(i) => Some(i.to_string()),
                _ => None,
            },
            syn::Expr::Paren(p) => callee_name(&p.expr),
            _ => None,
        }
    }
    struct Finder<'c> {
        consts: &'c std::collections::HashMap<String, u64>,
        rel: &'c Path,
        out: Vec<Violation>,
        /// Inside the argument of a `write_answer(...)`, directly.
        covered: u32,
    }
    impl Finder<'_> {
        fn names_write(&self, e: &syn::Expr) -> bool {
            match e {
                syn::Expr::Cast(c) => self.names_write(&c.expr),
                syn::Expr::Paren(p) => self.names_write(&p.expr),
                syn::Expr::Lit(_) => int_value(e).is_some_and(|v| STORAGE_WRITE_OPS.contains(&v)),
                syn::Expr::Path(p) => {
                    if p.path.segments.len() == 1 {
                        let name = p.path.segments[0].ident.to_string();
                        return self
                            .consts
                            .get(&name)
                            .is_some_and(|v| STORAGE_WRITE_OPS.contains(v));
                    }
                    is_write_op_path(e)
                }
                _ => false,
            }
        }
        fn is_write_call(&self, e: &syn::Expr) -> bool {
            match e {
                syn::Expr::Call(c) => c.args.iter().any(|a| self.names_write(a)),
                syn::Expr::MethodCall(m) => m.args.iter().any(|a| self.names_write(a)),
                syn::Expr::Paren(p) => self.is_write_call(&p.expr),
                syn::Expr::Unsafe(u) => {
                    u.block.stmts.len() == 1
                        && matches!(&u.block.stmts[0], syn::Stmt::Expr(x, None) if self.is_write_call(x))
                }
                _ => false,
            }
        }
        fn flag(&mut self, line: usize) {
            self.out.push(Violation {
                path: self.rel.to_path_buf(),
                line,
                rule: Rule::PendingWrite,
                message: "a storage write's return code must go straight into \
                          `write_answer(...)`: its answer may be `IN_PROGRESS`, \
                          meaning ask again with the same request"
                    .to_string(),
            });
        }
    }
    impl<'a> Visit<'a> for Finder<'_> {
        fn visit_expr_call(&mut self, c: &'a syn::ExprCall) {
            if callee_name(&c.func).as_deref() == Some("write_answer") {
                // The answer is classified: the write inside is not a
                // finding, though its own arguments are still looked at.
                self.covered += 1;
                syn::visit::visit_expr_call(self, c);
                self.covered -= 1;
                return;
            }
            let call = syn::Expr::Call(c.clone());
            if self.is_write_call(&call) {
                if self.covered == 0 {
                    self.flag(c.span().start().line);
                }
                let saved = self.covered;
                self.covered = 0;
                syn::visit::visit_expr_call(self, c);
                self.covered = saved;
                return;
            }
            let saved = self.covered;
            self.covered = 0;
            syn::visit::visit_expr_call(self, c);
            self.covered = saved;
        }
        fn visit_expr_method_call(&mut self, m: &'a syn::ExprMethodCall) {
            let call = syn::Expr::MethodCall(m.clone());
            if self.is_write_call(&call) && self.covered == 0 {
                self.flag(m.span().start().line);
            }
            let saved = self.covered;
            self.covered = 0;
            syn::visit::visit_expr_method_call(self, m);
            self.covered = saved;
        }
        fn visit_expr_unsafe(&mut self, u: &'a syn::ExprUnsafe) {
            // `write_answer(unsafe { call(...) })` covers the call inside.
            syn::visit::visit_expr_unsafe(self, u);
        }
    }
    let mut f = Finder {
        consts: &consts,
        rel,
        out: Vec::new(),
        covered: 0,
    };
    f.visit_file(&file);
    f.out
}

/// An integer literal's value, through casts and parentheses.
fn int_value(e: &syn::Expr) -> Option<u64> {
    match e {
        syn::Expr::Lit(l) => match &l.lit {
            syn::Lit::Int(i) => i.base10_parse::<u64>().ok(),
            _ => None,
        },
        syn::Expr::Cast(c) => int_value(&c.expr),
        syn::Expr::Paren(p) => int_value(&p.expr),
        _ => None,
    }
}

/// Whether `e` is an SDK path naming a storage write opcode
/// (`object::PUT`, `ns::DELETE`, …).
fn is_write_op_path(e: &syn::Expr) -> bool {
    let syn::Expr::Path(p) = e else {
        return false;
    };
    let segs: Vec<String> = p
        .path
        .segments
        .iter()
        .map(|s| s.ident.to_string())
        .collect();
    if segs.len() < 2 {
        return false;
    }
    let name = segs[segs.len() - 1].as_str();
    let owner = segs[segs.len() - 2].to_ascii_lowercase();
    let object = owner.contains("obj");
    let namespace = owner == "ns" || owner.contains("namespace");
    (object && matches!(name, "PUT" | "DELETE" | "PUT_STREAMED_COMMIT" | "RETAIN"))
        || (namespace && matches!(name, "RENAME" | "DELETE" | "BIND"))
}

/// Every integer constant a file defines, by name. A constant that aliases
/// an SDK write opcode by path counts as that opcode.
fn file_int_consts(file: &syn::File) -> std::collections::HashMap<String, u64> {
    struct Consts(std::collections::HashMap<String, u64>);
    impl<'a> Visit<'a> for Consts {
        fn visit_item_const(&mut self, c: &'a syn::ItemConst) {
            if let Some(v) = int_value(&c.expr) {
                self.0.insert(c.ident.to_string(), v);
            } else if is_write_op_path(&c.expr) {
                self.0.insert(c.ident.to_string(), STORAGE_WRITE_OPS[0]);
            }
            syn::visit::visit_item_const(self, c);
        }
    }
    let mut c = Consts(std::collections::HashMap::new());
    c.visit_file(file);
    c.0
}

/// Constant names that, everywhere the repo defines them, name a storage
/// write opcode. A name some definition gives another value is ambiguous
/// and left out.
fn repo_write_op_consts(project_root: &Path) -> std::collections::HashSet<String> {
    let mut seen: std::collections::HashMap<String, bool> = std::collections::HashMap::new();
    let walker = walkdir::WalkDir::new(project_root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| !should_skip(e));
    for entry in walker.flatten() {
        let path = entry.path();
        if !entry.file_type().is_file() || path.extension().and_then(|s| s.to_str()) != Some("rs") {
            continue;
        }
        let Ok(src) = fs::read_to_string(path) else {
            continue;
        };
        if !src.contains("const ") {
            continue;
        }
        let Ok(file) = syn::parse_file(&src) else {
            continue;
        };
        for (name, v) in file_int_consts(&file) {
            let write = STORAGE_WRITE_OPS.contains(&v);
            let e = seen.entry(name).or_insert(write);
            *e = *e && write;
        }
    }
    seen.into_iter()
        .filter(|(_, w)| *w)
        .map(|(n, _)| n)
        .collect()
}

/// A contract must not be defined by naming the consumer that happens to
/// implement it.
///
/// Fluxor's contracts and SDK are what a consumer compiles against, so a
/// comment there saying a record *is* some project's record inverts the
/// ownership: it makes fluxor's surface read as an implementation of a
/// downstream artefact, and leaves the next reader unsure which side is
/// normative. Name the role — "a reservation provider", "a log-structured
/// store" — and the contract stands on its own.
///
/// Deliberately scoped to the normative surface. A guide pointing a reader
/// at the repository where audio codecs live is orienting them, not
/// defining a contract, and is fine.
fn scan_consumer_naming(rel: &Path, src: &str, consumers: &[String]) -> Vec<Violation> {
    if !is_normative_surface(rel) {
        return Vec::new();
    }
    let mut out = Vec::new();
    for (i, line) in src.lines().enumerate() {
        let lower = line.to_ascii_lowercase();
        for name in consumers {
            if !word_appears(&lower, name) {
                continue;
            }
            out.push(Violation {
                path: rel.to_path_buf(),
                line: i + 1,
                rule: Rule::ConsumerNaming,
                message: format!(
                    "names the consumer project `{name}` in the normative surface — a contract \
                     defined by reference to one of its implementers inverts the ownership; name \
                     the role it plays instead"
                ),
            });
        }
    }
    out
}

/// Unix credentials: what a portable contract must never carry. A workload
/// reaches what its owner was granted, inside a root of its own; a user,
/// group, mode bit or identity switch is a host-process mechanism, and lives
/// only in that platform's own contract (`crates/fluxor-abi/src/platform/<host>/`).
const UNIX_CREDENTIAL_WORDS: &[&str] = &[
    "gid",
    "setuid",
    "setgid",
    "setresuid",
    "setresgid",
    "setgroups",
    "initgroups",
    "passwd",
    "chmod",
    "chown",
    "umask",
    "st_uid",
    "st_gid",
    "st_mode",
];

/// An orchestrator's nouns, matched whatever their case: they belong to the
/// orchestrator built on Fluxor, not to Fluxor, which says workload, owner
/// and node agent.
const ORCHESTRATOR_WORDS: &[&str] = &["kubelet", "kubernetes", "k8s", "kubectl", "downward api"];

/// An orchestrator's object kinds, matched case-sensitively (each is also an
/// English word or an identifier fragment in lower case). Fluxor's own words
/// for what they stand for are a projection, a volume and a workload.
const ORCHESTRATOR_KINDS: &[&str] = &[
    "ConfigMap",
    "ConfigMaps",
    "AtomicWriter",
    "PersistentVolume",
    "PersistentVolumes",
    "PersistentVolumeClaim",
    "PersistentVolumeClaims",
    "hostPath",
    "DaemonSet",
    "DaemonSets",
    "StatefulSet",
    "StatefulSets",
    "ReplicaSet",
    "ReplicaSets",
];

/// Host mechanisms: how one platform realizes a portable concept. They belong
/// to that platform (`src/platform/<p>/`, `crates/fluxor-abi/src/platform/<p>/`); a
/// portable surface, the kernel and the architecture docs say what is
/// guaranteed, not which host facility guarantees it. `bridge` and `uid` are
/// deliberately absent: both are ordinary portable words here (a channel
/// bridge, an owner uid). A host's own mechanism names are its TOML's
/// `[vocabulary] mechanisms` ([`mechanism_words`] adds every host's).
const MECHANISM_WORDS: &[&str] = &[
    "veth",
    "chroot",
    "iptables",
    "ip6tables",
    "ebtables",
    "netfilter",
    "sysctl",
    "ip_forward",
    "pivot_root",
    "cni",
    "conntrack",
    "masquerade",
    "rp_filter",
];

/// The table of a host or silicon TOML naming that platform's own mechanisms.
const VOCABULARY_TABLE: &str = "vocabulary";

/// The mechanism words the vocabulary rule refuses: [`MECHANISM_WORDS`] and
/// the `[vocabulary] mechanisms` of every catalog host and silicon, each
/// lowercased (lines are matched lowercased, so `MessageChannel` and `WFE`
/// are written as their platform spells them). A board adds none of its own:
/// its mechanisms are its base's.
fn mechanism_words() -> Vec<String> {
    let mut words: Vec<String> = MECHANISM_WORDS.iter().map(|w| w.to_string()).collect();
    for t in crate::target::catalog().iter().filter(|t| !t.is_board()) {
        for w in t.strs(VOCABULARY_TABLE, "mechanisms") {
            let w = w.to_ascii_lowercase();
            if !words.contains(&w) {
                words.push(w);
            }
        }
    }
    words
}

/// Opens a block the vocabulary rule skips: a ruling that must name a backend
/// (what one host's realization of a contract is, say). The marker carries its
/// reason after a colon, and the block ends at [`VOCABULARY_EXEMPT_END`]. In
/// Rust a comment (`// vocabulary-exempt-begin: …`), in Markdown an HTML
/// comment (`<!-- vocabulary-exempt-begin: … -->`), so neither renders.
const VOCABULARY_EXEMPT_BEGIN: &str = "vocabulary-exempt-begin";
/// Closes a [`VOCABULARY_EXEMPT_BEGIN`] block.
const VOCABULARY_EXEMPT_END: &str = "vocabulary-exempt-end";

/// Whether `rel` is part of the portable surface: the normative surface
/// less a platform's own contracts, which may name that platform's
/// mechanisms.
fn is_portable_surface(rel: &Path) -> bool {
    let p = rel.to_string_lossy().replace('\\', "/");
    is_normative_surface(rel) && !p.starts_with("crates/fluxor-abi/src/platform/")
}

/// Whether `rel` is an architecture document: the prose that states the
/// rulings the portable surface implements.
fn is_architecture_doc(rel: &Path) -> bool {
    rel.to_string_lossy()
        .replace('\\', "/")
        .starts_with("docs/architecture/")
}

/// Whether `rel` states power facts for every target: the tools' ladder
/// parser and power report (`tools/src/target_power.rs`, `tools/src/power*`)
/// and the power modules (`modules/power/`). A ladder names its states as
/// data in the target TOMLs; the code that reads and reports them is portable.
fn is_power_surface(rel: &Path) -> bool {
    let p = rel.to_string_lossy().replace('\\', "/");
    p == "tools/src/target_power.rs"
        || p.starts_with("tools/src/power")
        || p.starts_with("modules/power/")
}

/// Whether `rel` is held to the vocabulary rule: the portable surface, the
/// portable kernel, the power surface and the architecture docs.
fn is_vocabulary_scope(rel: &Path) -> bool {
    let p = rel.to_string_lossy().replace('\\', "/");
    is_portable_surface(rel)
        || p.starts_with("src/kernel/")
        || is_power_surface(rel)
        || is_architecture_doc(rel)
}

/// How a vocabulary violation names the scope its file is in.
fn vocabulary_scope_name(rel: &Path) -> &'static str {
    if is_architecture_doc(rel) {
        "an architecture doc"
    } else if is_portable_surface(rel) {
        "the portable surface"
    } else if is_power_surface(rel) {
        "the power surface"
    } else {
        "the portable kernel"
    }
}

/// The portable surface speaks of owners and grants, never of Unix
/// credentials, an orchestrator's nouns or a host's mechanisms. Each is a sign
/// of a contract taking the shape of one host or one consumer: a portable `fs`
/// that reported a uid would invite every provider to enforce one, and none of
/// the bare-metal ones has a user to enforce. The kernel and the architecture
/// docs are held to the same words, so the surface is not described in a
/// vocabulary it may not use; a ruling that must name a backend sits in a
/// reasoned `vocabulary-exempt` block.
fn scan_tenancy_vocabulary(rel: &Path, src: &str) -> Vec<Violation> {
    if !is_vocabulary_scope(rel) {
        return Vec::new();
    }
    let violation = |line: usize, message: String| Violation {
        path: rel.to_path_buf(),
        line,
        rule: Rule::TenancyVocabulary,
        message,
    };
    let scope = vocabulary_scope_name(rel);
    let mechanism_words = mechanism_words();
    let mut out = Vec::new();
    let mut open_at: Option<usize> = None;
    for (i, line) in src.lines().enumerate() {
        if line.contains(VOCABULARY_EXEMPT_END) {
            if open_at.take().is_none() {
                out.push(violation(
                    i + 1,
                    format!("`{VOCABULARY_EXEMPT_END}` closes no open exempt block"),
                ));
            }
            continue;
        }
        if let Some(at) = line.find(VOCABULARY_EXEMPT_BEGIN) {
            if let Some(prev) = open_at {
                out.push(violation(
                    i + 1,
                    format!("exempt block opened while the one from line {prev} is still open"),
                ));
            }
            let reason = line[at + VOCABULARY_EXEMPT_BEGIN.len()..]
                .trim_start_matches(':')
                .trim()
                .trim_end_matches("-->")
                .trim();
            if reason.is_empty() {
                out.push(violation(
                    i + 1,
                    format!(
                        "`{VOCABULARY_EXEMPT_BEGIN}` carries no reason — say why this ruling \
                         must name a backend"
                    ),
                ));
            }
            open_at = Some(i + 1);
            continue;
        }
        if open_at.is_some() {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        for word in UNIX_CREDENTIAL_WORDS {
            if word_appears(&lower, word) {
                out.push(violation(
                    i + 1,
                    format!(
                        "names the Unix credential `{word}` in {scope} — what a \
                         workload may reach is a grant on its owner, made real inside a root of \
                         its own; a credential belongs to the host-process platform \
                         (`src/platform/<host>/`, `crates/fluxor-abi/src/platform/<host>/`)"
                    ),
                ));
            }
        }
        for word in &mechanism_words {
            if word_appears(&lower, word) {
                out.push(violation(
                    i + 1,
                    format!(
                        "names the platform mechanism `{word}` in {scope} — say what \
                         is guaranteed, not which platform facility realizes it; mechanisms live in \
                         `src/platform/<p>/` and `crates/fluxor-abi/src/platform/<p>/`, and a ruling that \
                         must name a backend goes inside a `{VOCABULARY_EXEMPT_BEGIN}: <reason>` \
                         … `{VOCABULARY_EXEMPT_END}` block"
                    ),
                ));
            }
        }
    }
    if let Some(at) = open_at {
        out.push(violation(
            at,
            format!("exempt block never closed with `{VOCABULARY_EXEMPT_END}`"),
        ));
    }
    out
}

/// The retired synonyms of the runtime vocabulary, each with the one term
/// that replaces it (`docs/architecture/vocabulary.md`). Matched as words
/// (an identifier part counts: `install_base_graph` holds `base_graph`) on
/// the lowercased line, except `pod`, matched as written so the
/// plain-old-data `POD` stays a word of its own.
const RETIRED_WORDS: &[(&str, &str)] = &[
    ("tenant", "owner"),
    ("tenants", "owners"),
    ("base graph", "node graph"),
    ("boot graph", "node graph"),
    ("system graph", "node graph"),
    ("root graph", "node graph"),
    ("application graph", "node graph"),
    ("base_graph", "node_graph"),
    ("boot_graph", "node_graph"),
    ("system_graph", "node_graph"),
    ("root_graph", "node_graph"),
    ("application_graph", "node_graph"),
    ("system owner", "node owner"),
    ("owner_system", "`OWNER_NODE`"),
    ("workload_uid", "owner uid (`owner_uid`)"),
    ("graph image", "node image"),
    ("graph images", "node images"),
    ("boot image", "firmware image"),
    ("boot images", "firmware images"),
    ("combined image", "firmware image"),
    ("service bundle", "workload package"),
    ("service bundles", "workload packages"),
    ("applet bundle", "workload package"),
    ("protection domain", "isolation region"),
    ("isolation domain", "isolation region"),
    ("index domain", "index range"),
    ("id domain", "id range"),
    ("slot domain", "slot range"),
    ("dimdomain", "`DimKind`"),
    ("publish bundle", "`fluxor publish package`"),
    ("[uses] bundles", "`[uses] packages`"),
    ("kind = \"bundle\"", "`kind = \"package\"`"),
    ("fluxor/bundles", "`target/fluxor/packages`"),
    ("desired_bundle_digest", "`desired_package_digest`"),
    ("bundle_missing", "`PACKAGE_MISSING`"),
    ("--bundle", "`--package`"),
    ("--bundles", "`--packages`"),
    ("bundle-digest", "`--package-digest`"),
    ("running bundle", "\"Running package\""),
    ("boot_bundle", "`firmware_image`"),
    ("artifact_bundle_dir", "`artifact_dir`"),
    ("attachment bundle", "attachment share set"),
    ("bundle_magic", "`SHARE_SET_MAGIC`"),
    ("graph.img", "`node.img`"),
    ("emit=image", "`--emit=node`"),
    ("emit=combined", "`--emit=firmware`"),
    ("publish image", "`fluxor publish node`"),
    ("target_id", "the node id (`node_id`)"),
    ("target-id", "`--node-id`"),
    ("workload-uid", "`--owner-uid`"),
    ("graph runner", "domain loop"),
    ("domain runner", "domain loop"),
    ("shared runner", "domain loop"),
    ("pre-tick", "pre-pass"),
    (
        "step_modules",
        "a tick pass (`pass::tick_all`, `pass::run`)",
    ),
    ("step_domain_modules", "a domain's tick pass (`pass::run`)"),
    ("step_woken_modules", "a wake pass (`PassKind::Wake`)"),
    (
        "step_resident_graphs",
        "a tick pass (`pass::tick_all`, `pass::run`)",
    ),
    ("exec_order_offset", "`exec_offset`"),
    ("kernel fan", "a tee or merge module"),
    ("built-in module", "native module"),
    ("built-in modules", "native modules"),
    ("builtin module", "native module"),
    ("builtin modules", "native modules"),
    ("built-ins", "native modules"),
    ("all-builtin", "native-only"),
];

/// `tier`: an execution mode is `tick`, `poll`, `timer` or `irq`, and every
/// other tier the tree once named has a name of its own (elastic region,
/// trust class, module layer, surface, custody). The retired `tier:` key the
/// composer refuses is allowed where it is quoted as a key.
const TIER_WORDS: &[&str] = &["tier", "tiers", "tiered"];

/// The retired `tier` key, quoted where the composer refuses it by name.
const QUOTED_TIER_KEY: &[&str] = &["`tier`", "\"tier\"", "`tier:`"];

/// `pod` and its forms, matched case-sensitively.
const RETIRED_POD: &[&str] = &["pod", "pods", "Pod", "Pods"];

/// Whether `rel` is held to the retired-vocabulary rule: the kernel and its
/// platforms, the tools, the crates (the contracts among them) and the docs. This file
/// is where the words are defined, so it is not.
fn is_retired_vocabulary_scope(rel: &Path) -> bool {
    let p = rel.to_string_lossy().replace('\\', "/");
    p != "tools/src/hygiene.rs"
        && (p.starts_with("src/")
            || p.starts_with("tools/src/")
            || p.starts_with("crates/")
            || p.starts_with("docs/"))
}

/// Fluxor's own answer vocabulary (D20): a negative return value is a
/// registry `[[answer]]` row, named `answer::INVALID`, never a host's
/// `errno` name. The retired names, matched case-sensitively as whole
/// identifiers, each with the row that replaced it. `ERROR` is not here: it
/// is also a log level, a message type and the English word, so the retired
/// `answer::FAILED` row is caught only on its `errno::` path.
const RETIRED_ANSWER_NAMES: &[(&str, &str)] = &[
    ("EACCES", "DENIED"),
    ("EFAULT", "BAD_ADDRESS"),
    ("ENXIO", "NO_UNIT"),
    ("EBADF", "BAD_HANDLE"),
    ("EIO", "IO_FAILED"),
    ("EAGAIN", "RETRY"),
    ("ENOMEM", "NO_MEMORY"),
    ("ENOSPC", "NO_SPACE"),
    ("EROFS", "READ_ONLY"),
    ("E2BIG", "TOO_BIG"),
    ("EEXIST", "EXISTS"),
    ("EISDIR", "IS_DIRECTORY"),
    ("ENOTDIR", "NOT_DIRECTORY"),
    ("ENFILE", "TOO_MANY_OPEN"),
    ("EXDEV", "CROSS_DEVICE"),
    ("ENOTEMPTY", "NOT_EMPTY"),
    ("ESRCH", "NO_SUBJECT"),
    ("EBUSY", "BUSY"),
    ("ENODEV", "NO_DEVICE"),
    ("ENOEXEC", "NOT_EXECUTABLE"),
    ("EINVAL", "INVALID"),
    ("EINPROGRESS", "IN_PROGRESS"),
    ("ENOSYS", "UNKNOWN_OP"),
    ("ENOENT", "NOT_FOUND"),
    ("ERANGE", "SHORT_BUFFER"),
    ("EOVERFLOW", "OVERFLOW"),
    ("ENOTSUP", "WRONG_MODE"),
    ("EMSGSIZE", "MESSAGE_TOO_LONG"),
    ("EADDRINUSE", "ADDRESS_IN_USE"),
    ("EADDRNOTAVAIL", "ADDRESS_UNAVAILABLE"),
    ("ENETUNREACH", "UNREACHABLE"),
    ("ENOBUFS", "NO_BUFFERS"),
    ("ENOTCONN", "NOT_CONNECTED"),
    ("ETIMEDOUT", "TIMED_OUT"),
    ("ECONNREFUSED", "REFUSED"),
    ("ERETAINED", "RETAINED"),
    ("E_AGAIN", "RETRY"),
    ("E_BUSY", "BUSY"),
    ("E_CONNREFUSED", "REFUSED"),
    ("E_INPROGRESS", "IN_PROGRESS"),
    ("E_INVAL", "INVALID"),
    ("E_IO", "IO_FAILED"),
    ("E_NOSYS", "UNKNOWN_OP"),
    ("E_NOMEM", "NO_MEMORY"),
    ("E_NOENT", "NOT_FOUND"),
    ("E_EXIST", "EXISTS"),
    ("E_BADF", "BAD_HANDLE"),
    ("E_ACCES", "DENIED"),
    ("E_NODEV", "NO_DEVICE"),
    ("E_MSGSIZE", "MESSAGE_TOO_LONG"),
];

/// A kernel handle is a `handle` and a provider's open file a `file` (D20's
/// three words); these identifiers named either one `fd`. A host descriptor
/// in a host binding keeps the host's word and is not matched here.
const RETIRED_HANDLE_IDENTIFIERS: &[(&str, &str)] = &[
    ("fd_poll", "handle_poll"),
    ("fd_poll_multi", "handle_poll_multi"),
    ("dev_fd_poll", "dev_handle_poll"),
    ("timer_fd", "timer_handle"),
    ("dma_fd", "dma_handle"),
    ("platform_dma_fd", "platform_dma_handle"),
    ("PLATFORM_DMA_FD", "PLATFORM_DMA_HANDLE"),
    ("MAX_DMA_FDS", "MAX_DMA_HANDLES"),
    ("DMA_FD_BASE", "DMA_HANDLE_BASE"),
    ("DMA_FD_SLOTS", "DMA_HANDLE_SLOTS"),
    ("DMA_FD_VTABLE", "DMA_HANDLE_VTABLE"),
    ("DmaFdSlot", "DmaHandleSlot"),
    ("dma_fd_create", "dma_handle_create"),
    ("dma_fd_free", "dma_handle_free"),
    ("dma_fd_start", "dma_handle_start"),
    ("dma_fd_poll", "dma_handle_poll"),
    ("dma_fd_restart", "dma_handle_restart"),
    ("dma_fd_queue", "dma_handle_queue"),
    ("dma_fd_poll_ready", "dma_handle_poll_ready"),
    ("is_dma_fd_handle", "is_dma_handle"),
    ("release_dma_fds_owned_by", "release_dma_handles_owned_by"),
    ("fd_handle", "the handle's holder (`dma_handle`)"),
    ("fd_index", "handle_index"),
    ("fd_slot", "handle_slot"),
    ("owned_fd", "owned_handle"),
    ("msix_vec_fd", "msix_vec_handle"),
    ("bridge_fd", "bridge_handle"),
    ("watch_fd", "watch_handle"),
    ("zio_fd", "zio_file"),
    ("fs_fd", "fs_file"),
    ("dir_fd", "dir_file"),
    ("fd_pos", "file_pos"),
    ("fd_pos_valid", "file_pos_valid"),
    ("log_fd", "log_file"),
    ("wal_fd", "wal_file"),
    ("fd_cache", "file_cache"),
    ("fd_tag", "open_tag"),
    ("TAG_FD", "TAG_FILE"),
    ("FD_LEND", "DMA_LEND"),
    ("FD_POLL", "HANDLE_POLL"),
];

/// The host-binding places, where a host's own `errno` names and
/// descriptors are the host's words for the host's values: each process
/// host's platform directory, its provider crates and its ABI platform tree.
fn host_binding_places() -> Vec<String> {
    crate::target::process_hosts()
        .flat_map(|h| {
            [
                format!("src/platform/{}/", h.name),
                format!("hosts/{}/", h.name),
                format!("crates/fluxor-abi/src/platform/{}/", h.name),
            ]
        })
        .collect()
}

/// Whether `rel` is held to the retired-identifier rule: the retired-word
/// scope plus `modules/` and the browser host's scripts, outside the
/// host-binding places.
fn is_retired_identifier_scope(rel: &Path) -> bool {
    let p = rel.to_string_lossy().replace('\\', "/");
    if host_binding_places()
        .iter()
        .any(|h| p.starts_with(h.as_str()))
    {
        return false;
    }
    is_retired_vocabulary_scope(rel)
        || p.starts_with("modules/")
        || (p.starts_with("src/platform/wasm/host/")
            && (p.ends_with(".js") || p.ends_with(".html")))
}

/// Whether `needle` appears in `hay` as a whole identifier, matched
/// case-sensitively: no letter, digit or `_` on either side. A name a
/// `libc::` path qualifies is the C library's, not Fluxor's, and is skipped.
fn identifier_appears(hay: &str, needle: &str) -> bool {
    let bytes = hay.as_bytes();
    let ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut from = 0;
    while let Some(rel) = hay[from..].find(needle) {
        let at = from + rel;
        let end = at + needle.len();
        let before_ok = at == 0 || !ident(bytes[at - 1]);
        let after_ok = end >= bytes.len() || !ident(bytes[end]);
        if before_ok && after_ok && !hay[..at].ends_with("libc::") {
            return true;
        }
        from = end;
    }
    false
}

/// Whether `line` names the retired `errno` module: an `errno::` path, a
/// path ending `::errno`, or `mod errno`. The word in prose ("a host
/// errno") is not the module.
fn names_errno_module(line: &str) -> bool {
    let bytes = line.as_bytes();
    let ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut from = 0;
    while let Some(rel) = line[from..].find("errno") {
        let at = from + rel;
        let end = at + "errno".len();
        let before_ok = at == 0 || !ident(bytes[at - 1]);
        let after_ok = end >= bytes.len() || !ident(bytes[end]);
        if before_ok && after_ok {
            let path_after = line[end..].starts_with("::");
            let path_before = line[..at].ends_with("::");
            let declared = line[..at].trim_end().ends_with("mod") && {
                let head = line[..at].trim_end();
                let h = head.as_bytes();
                h.len() == 3 || !ident(h[h.len() - 4])
            };
            if path_after || path_before || declared {
                return true;
            }
        }
        from = end;
    }
    false
}

/// D20: the retired `errno` vocabulary (the `E…` names, `errno::` paths,
/// the `errno` module) and the retired `fd` identifiers are refused with
/// the name that replaced each. A page that must name them — the D20 map —
/// sits in a reasoned `vocabulary-exempt` block.
fn scan_retired_identifiers(rel: &Path, src: &str) -> Vec<Violation> {
    if !is_retired_identifier_scope(rel) {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut exempt = false;
    for (i, line) in src.lines().enumerate() {
        if line.contains(VOCABULARY_EXEMPT_END) {
            exempt = false;
            continue;
        }
        if line.contains(VOCABULARY_EXEMPT_BEGIN) {
            exempt = true;
            continue;
        }
        if exempt {
            continue;
        }
        let mut refuse = |word: &str, instead: &str| {
            out.push(Violation {
                path: rel.to_path_buf(),
                line: i + 1,
                rule: Rule::RetiredVocabulary,
                message: format!("`{word}` is a retired identifier: say {instead}"),
            });
        };
        if names_errno_module(line) {
            refuse("errno", "`answer` (`answer::INVALID`)");
        }
        for (word, instead) in RETIRED_ANSWER_NAMES {
            if identifier_appears(line, word) {
                refuse(word, &format!("`{instead}`"));
            }
        }
        for (word, instead) in RETIRED_HANDLE_IDENTIFIERS {
            if identifier_appears(line, word) {
                refuse(word, &format!("`{instead}`"));
            }
        }
    }
    out
}

/// The first numbered execution tier on `line` (`Tier 2`, `tier1b`,
/// `isr_tier2_…`): `tier` not inside a longer word's tail, then an optional
/// space, `_` or `-`, then a digit.
fn numbered_tier(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    let b = lower.as_bytes();
    let mut from = 0;
    while let Some(rel) = lower[from..].find("tier") {
        let at = from + rel;
        let before_ok = at == 0 || !b[at - 1].is_ascii_alphabetic();
        let mut end = at + 4;
        if end < b.len() && matches!(b[end], b' ' | b'_' | b'-') {
            end += 1;
        }
        if before_ok && end < b.len() && b[end].is_ascii_digit() {
            return true;
        }
        from = at + 4;
    }
    false
}

/// One term per concept: a retired synonym of the runtime vocabulary (an
/// owner is not a tenant, the graph a node boots is its node graph, an
/// execution mode is not a numbered tier) is refused with the term that
/// replaced it. A page that must name the retired words — the vocabulary's
/// own table of them — sits in a reasoned `vocabulary-exempt` block.
fn scan_retired_vocabulary(rel: &Path, src: &str) -> Vec<Violation> {
    if !is_retired_vocabulary_scope(rel) {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut exempt = false;
    for (i, line) in src.lines().enumerate() {
        if line.contains(VOCABULARY_EXEMPT_END) {
            exempt = false;
            continue;
        }
        if line.contains(VOCABULARY_EXEMPT_BEGIN) {
            exempt = true;
            continue;
        }
        if exempt {
            continue;
        }
        let mut refuse = |word: &str, instead: &str| {
            out.push(Violation {
                path: rel.to_path_buf(),
                line: i + 1,
                rule: Rule::RetiredVocabulary,
                message: format!("`{word}` is a retired word: say {instead}"),
            });
        };
        let lower = line.to_ascii_lowercase();
        for (word, instead) in RETIRED_WORDS {
            if word_appears(&lower, word) {
                refuse(word, instead);
            }
        }
        if RETIRED_POD.iter().any(|w| word_appears(line, w)) {
            refuse("pod", "workload, owner or node agent");
        }
        if numbered_tier(line) {
            refuse(
                "a numbered tier",
                "the execution mode (`tick`, `poll`, `timer`, `irq`) or pre-pass; a workload \
                 CREATE's parts are its header and its options",
            );
        } else {
            let mut bare = lower.clone();
            for key in QUOTED_TIER_KEY {
                bare = bare.replace(key, "");
            }
            if TIER_WORDS.iter().any(|w| word_appears(&bare, w)) {
                refuse(
                    "tier",
                    "the execution mode, or the thing's own name: elastic region, trust class, \
                     module layer, surface, custody",
                );
            }
        }
    }
    out
}

/// Files under a process host's `src/platform/<host>/` the
/// descriptor-hygiene rule does not read, each with its reason. Reviewed: a
/// row here is a file whose descriptors are made safe some other way, never a
/// file nobody fixed.
const DESCRIPTOR_HYGIENE_EXEMPT: &[(&str, &str)] = &[];

/// The table of a process host's TOML naming its descriptor-creating calls.
const DESCRIPTORS_TABLE: &str = "descriptors";

/// One process host's descriptor table: its platform directory
/// (`src/platform/<host>/`), its descriptor-creating calls and how each is
/// made close-on-exec (`None`: the call cannot take the flag, so its
/// flag-taking sibling is used instead), and the raw system calls whose names
/// differ from those wrappers.
struct DescriptorTable {
    dir: String,
    calls: Vec<(&'static str, Option<&'static str>)>,
    syscalls: Vec<(&'static str, Option<&'static str>)>,
}

/// `[descriptors] calls` / `syscalls` of a host TOML: `[["name", "FLAG"],
/// ["name", ""]]`, an empty flag where the call cannot take one.
fn descriptor_rows(
    host: &'static crate::target::CatalogTarget,
    key: &str,
) -> Vec<(&'static str, Option<&'static str>)> {
    host.value(DESCRIPTORS_TABLE, key)
        .and_then(toml::Value::as_array)
        .map(|rows| {
            rows.iter()
                .filter_map(|r| {
                    let r = r.as_array()?;
                    let name = r.first()?.as_str()?;
                    let flag = r
                        .get(1)
                        .and_then(toml::Value::as_str)
                        .filter(|f| !f.is_empty());
                    Some((name, flag))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Every process host's descriptor table, from its TOML's `[descriptors]`.
fn descriptor_tables() -> Vec<DescriptorTable> {
    crate::target::process_hosts()
        .filter(|h| h.table(DESCRIPTORS_TABLE).is_some())
        .map(|h| DescriptorTable {
            dir: format!("src/platform/{}/", h.name),
            calls: descriptor_rows(h, "calls"),
            syscalls: descriptor_rows(h, "syscalls"),
        })
        .collect()
}

/// The argument text of the call whose `(` is at `open`, up to its matching
/// `)` (or the end of the source).
fn call_args(src: &str, open: usize) -> &str {
    let mut depth = 0usize;
    for (k, c) in src[open..].char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return &src[open + 1..open + k];
                }
            }
            _ => {}
        }
    }
    &src[open + 1..]
}

/// A workload starts holding only what it was granted (`workload` contract):
/// on a process host, every descriptor the runtime creates is close-on-exec from the
/// call that creates it, and every child the runtime spawns sweeps what it
/// inherited anyway. Setting the flag afterwards with `fcntl` leaves a window
/// in which another thread's fork inherits the descriptor, so the flag must be
/// in the creating call. `dup2` onto stdio is how a child is given its stdio,
/// and is allowed; any other `dup2` is a descriptor without the flag.
///
/// Calls are recognized by their `libc::` path, through the wrapper
/// (`libc::socket(..)`) or raw (`libc::syscall(libc::SYS_socket, ..)`); a
/// descriptor-creating call reached any other way, and `openat2`, is not
/// seen.
fn scan_descriptor_hygiene(rel: &Path, src: &str) -> Vec<Violation> {
    let p = rel.to_string_lossy().replace('\\', "/");
    let tables = descriptor_tables();
    let Some(table) = tables.iter().find(|t| p.starts_with(&t.dir)) else {
        return Vec::new();
    };
    if DESCRIPTOR_HYGIENE_EXEMPT.iter().any(|(f, _)| *f == p) {
        return Vec::new();
    }
    // Comments may name the calls; only code is checked.
    let code: String = src
        .lines()
        .map(|l| {
            let t = l.trim_start();
            if t.starts_with("//") {
                ""
            } else {
                l
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    let line_of = |at: usize| code[..at].bytes().filter(|b| *b == b'\n').count() + 1;
    let violation = |at: usize, message: String| Violation {
        path: rel.to_path_buf(),
        line: line_of(at),
        rule: Rule::DescriptorHygiene,
        message,
    };
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(off) = code[from..].find("libc::") {
        let at = from + off;
        let name_start = at + "libc::".len();
        let name_len = code[name_start..]
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
            .count();
        let mut name = &code[name_start..name_start + name_len];
        from = name_start + name_len;
        if code.as_bytes().get(from) != Some(&b'(') {
            continue;
        }
        let mut args = call_args(&code, from);
        // `libc::syscall(libc::SYS_<name>, rest..)` is the call `<name>(rest..)`.
        let mut raw = false;
        if name == "syscall" {
            let (number, rest) = args.split_once(',').unwrap_or((args, ""));
            let Some(sys) = number.trim().strip_prefix("libc::SYS_") else {
                continue;
            };
            name = sys;
            args = rest;
            raw = true;
        }
        let call = if raw {
            format!("libc::syscall(libc::SYS_{name}, ..)")
        } else {
            format!("libc::{name}")
        };
        if name == "dup2" {
            let target = args.rsplit(',').next().unwrap_or("").trim();
            let stdio = matches!(
                target,
                "0" | "1"
                    | "2"
                    | "libc::STDIN_FILENO"
                    | "libc::STDOUT_FILENO"
                    | "libc::STDERR_FILENO"
            );
            if !stdio {
                out.push(violation(
                    at,
                    format!(
                        "`{call}` onto a descriptor other than stdio leaves it without \
                         close-on-exec — use `libc::dup3(.., O_CLOEXEC)`"
                    ),
                ));
            }
            continue;
        }
        if name == "fcntl" {
            if args.contains("F_DUPFD") && !args.contains("F_DUPFD_CLOEXEC") {
                out.push(violation(
                    at,
                    "`fcntl(F_DUPFD)` makes a descriptor without close-on-exec — use \
                     `F_DUPFD_CLOEXEC`"
                        .to_string(),
                ));
            }
            continue;
        }
        let no_syscalls = Vec::new();
        let found = table
            .calls
            .iter()
            .chain(if raw { &table.syscalls } else { &no_syscalls })
            .find(|(n, _)| *n == name);
        let Some((_, flag)) = found else {
            continue;
        };
        match flag {
            None => out.push(violation(
                at,
                format!(
                    "`{call}` cannot create a close-on-exec descriptor — use its \
                     flag-taking sibling with the close-on-exec flag, so no fork in another \
                     thread inherits it"
                ),
            )),
            Some(flag) if !args.contains(flag) => out.push(violation(
                at,
                format!(
                    "`{call}` without `{flag}` — every descriptor the runtime creates is \
                     close-on-exec at creation (a workload starts holding only what it was \
                     granted)"
                ),
            )),
            Some(_) => {}
        }
    }
    // Every std `Command` the runtime spawns sweeps inherited descriptors.
    let spawns = code.matches("Command::new(").count();
    let sweeps = code.matches("sweep_on_exec(").count();
    if spawns > sweeps {
        let at = code.find("Command::new(").unwrap_or(0);
        out.push(violation(
            at,
            format!(
                "{spawns} `Command::new` but {sweeps} `descriptors::sweep_on_exec` — every \
                 process the runtime spawns starts with stdio and none of the runtime's \
                 descriptors"
            ),
        ));
    }
    out
}

/// No file of the repo speaks an orchestrator's vocabulary: its nouns and
/// object kinds name the orchestrator built on Fluxor, and Fluxor's surface,
/// hosts, modules, tools and tests say workload, owner, node agent,
/// projection and volume. This file defines the words, so it is not read; a
/// ruling that must name them sits in a reasoned `vocabulary-exempt` block.
fn scan_orchestrator_vocabulary(rel: &Path, src: &str) -> Vec<Violation> {
    if rel.to_string_lossy().replace('\\', "/") == "tools/src/hygiene.rs" {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut exempt = false;
    for (i, line) in src.lines().enumerate() {
        if line.contains(VOCABULARY_EXEMPT_END) {
            exempt = false;
            continue;
        }
        if line.contains(VOCABULARY_EXEMPT_BEGIN) {
            exempt = true;
            continue;
        }
        if exempt {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        let found = ORCHESTRATOR_WORDS
            .iter()
            .find(|w| word_appears(&lower, w))
            .or_else(|| ORCHESTRATOR_KINDS.iter().find(|w| word_appears(line, w)));
        if let Some(word) = found {
            out.push(Violation {
                path: rel.to_path_buf(),
                line: i + 1,
                rule: Rule::TenancyVocabulary,
                message: format!(
                    "names the orchestrator's `{word}` — say workload, owner, node agent, \
                     projection or volume; an orchestrator's vocabulary lives in the \
                     orchestrator"
                ),
            });
        }
    }
    out
}

/// Whether `needle` appears in `hay` as a whole word.
fn word_appears(hay: &str, needle: &str) -> bool {
    let bytes = hay.as_bytes();
    let mut from = 0;
    while let Some(rel) = hay[from..].find(needle) {
        let at = from + rel;
        let before_ok = at == 0 || !bytes[at - 1].is_ascii_alphanumeric();
        let end = at + needle.len();
        let after_ok = end >= bytes.len() || !bytes[end].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        from = at + needle.len();
    }
    false
}

fn scan_repo_files(project_root: &Path, report: &mut Report) {
    let root_manifest = project_root.join("Cargo.toml");
    let Ok(manifest) = fs::read_to_string(&root_manifest) else {
        return;
    };
    if !manifest
        .lines()
        .any(|l| l.trim_start().starts_with("[workspace"))
    {
        return;
    }
    if project_root.join("clippy.toml").is_file() {
        return;
    }
    push_repo_violation(
        report,
        PathBuf::from("Cargo.toml"),
        Rule::RepoFiles,
        "workspace root carries no `clippy.toml` — the \
         configuration-taking lints (`disallowed-macros`, `disallowed-methods`) are configured \
         in a workspace-shared `clippy.toml` at the repo root; without it those lints are \
         unconfigured and silently enforce nothing"
            .to_string(),
    );
}

fn should_skip(entry: &walkdir::DirEntry) -> bool {
    if !entry.file_type().is_dir() {
        return false;
    }
    let name = entry.file_name().to_string_lossy();
    matches!(
        name.as_ref(),
        "target" | ".git" | ".git-shadow" | "node_modules" | "generated" | ".context"
    )
}

/// An ABI number is declared once, in the ABI registry
/// (`crates/fluxor-abi/registry/registry.toml`); everywhere else names it through the
/// generated `abi::registry`. A `u32` constant spelled as a four-digit hex
/// literal whose high byte is a registered opcode class restates an opcode.
fn scan_abi_literals(rel: &Path, src: &str) -> Vec<Violation> {
    use std::sync::OnceLock;
    static PAT: OnceLock<regex::Regex> = OnceLock::new();
    let pat = PAT.get_or_init(|| {
        regex::Regex::new(
            r"\bconst\s+([A-Z][A-Z0-9_]*)\s*:\s*u32\s*=\s*0x([0-9A-Fa-f]{2})([0-9A-Fa-f]{2})\s*;",
        )
        .expect("abi-literal pattern")
    });
    static ID_PAT: OnceLock<regex::Regex> = OnceLock::new();
    let id_pat = ID_PAT.get_or_init(|| {
        regex::Regex::new(
            r"\bconst\s+([A-Z0-9_]*CONTRACT[A-Z0-9_]*)\s*:\s*u(?:8|16|32|64)\s*=\s*0x([0-9A-Fa-f]{1,4})\s*;",
        )
        .expect("abi-literal id pattern")
    });
    let mut out = Vec::new();
    for (i, line) in src.lines().enumerate() {
        let code = line.split("//").next().unwrap_or("");
        for c in id_pat.captures_iter(code) {
            let id = u32::from_str_radix(&c[2], 16).unwrap_or(u32::MAX);
            if fluxor_abi::registry::class_registered(id) {
                out.push(Violation {
                    path: rel.to_path_buf(),
                    line: i + 1,
                    rule: Rule::AbiLiteral,
                    message: format!(
                        "`{}` restates a contract id: name it as `abi::registry::<contract>::ID`",
                        &c[1]
                    ),
                });
            }
        }
        for c in pat.captures_iter(code) {
            let class = u32::from_str_radix(&c[2], 16).unwrap_or(0);
            // Class 0x00 cannot be told from a small constant by its spelling.
            if class != 0 && fluxor_abi::registry::class_registered(class) {
                out.push(Violation {
                    path: rel.to_path_buf(),
                    line: i + 1,
                    rule: Rule::AbiLiteral,
                    message: format!(
                        "`{}` restates an opcode of class {class:#04x}: name it through \
                         `abi::registry` (declared in crates/fluxor-abi/registry/registry.toml)",
                        &c[1]
                    ),
                });
            }
        }
    }
    out
}

/// The one file that spells the raster region header's magic.
const RASTER_MAGIC_HOME: &str = "crates/fluxor-abi/src/contracts/video_raster.rs";

/// The raster region header's magic, read from its one definition.
const RASTER_MAGIC: [u8; 4] = fluxor_abi::contracts::video_raster::MAGIC;

/// The raster region header's magic is spelled once, in
/// [`RASTER_MAGIC_HOME`]; every reader and writer names
/// `abi::contracts::video_raster::MAGIC`. Anywhere else, a string or
/// byte-string literal that is the magic, or a four-element array literal of
/// its bytes, restates it. Literals inside macro invocations count: the scan
/// is over the file's tokens.
fn scan_raster_magic(rel: &Path, src: &str) -> Vec<Violation> {
    use proc_macro2::{Delimiter, TokenStream, TokenTree};
    if rel == Path::new(RASTER_MAGIC_HOME) {
        return Vec::new();
    }
    // A byte of the magic as an integer or byte literal.
    fn byte(lit: &proc_macro2::Literal) -> Option<u8> {
        match syn::parse_str::<syn::Lit>(&lit.to_string()).ok()? {
            syn::Lit::Int(i) => i.base10_parse::<u8>().ok(),
            syn::Lit::Byte(b) => Some(b.value()),
            syn::Lit::Char(c) => u8::try_from(c.value()).ok(),
            _ => None,
        }
    }
    // The elements of a bracketed group, when it is a list of four byte
    // literals.
    fn four_bytes(stream: &TokenStream) -> Option<[u8; 4]> {
        let mut out = [0u8; 4];
        let mut n = 0;
        let mut want_comma = false;
        for tt in stream.clone() {
            match tt {
                TokenTree::Literal(l) if !want_comma && n < 4 => {
                    out[n] = byte(&l)?;
                    n += 1;
                    want_comma = true;
                }
                TokenTree::Punct(p) if want_comma && p.as_char() == ',' => want_comma = false,
                _ => return None,
            }
        }
        (n == 4).then_some(out)
    }
    fn walk(stream: TokenStream, rel: &Path, out: &mut Vec<Violation>) {
        for tt in stream {
            let (line, what) = match &tt {
                TokenTree::Literal(l) => {
                    let restated = match syn::parse_str::<syn::Lit>(&l.to_string()) {
                        Ok(syn::Lit::Str(s)) => s.value().as_bytes() == RASTER_MAGIC,
                        Ok(syn::Lit::ByteStr(b)) => b.value() == RASTER_MAGIC,
                        _ => false,
                    };
                    if !restated {
                        continue;
                    }
                    (l.span().start().line, "a literal")
                }
                TokenTree::Group(g) => {
                    if g.delimiter() == Delimiter::Bracket
                        && four_bytes(&g.stream()) == Some(RASTER_MAGIC)
                    {
                        (g.span().start().line, "an array")
                    } else {
                        walk(g.stream(), rel, out);
                        continue;
                    }
                }
                _ => continue,
            };
            out.push(Violation {
                path: rel.to_path_buf(),
                line,
                rule: Rule::RasterMagic,
                message: format!(
                    "{what} restates the raster region header's magic: name it as \
                     `abi::contracts::video_raster::MAGIC` (defined once, in \
                     {RASTER_MAGIC_HOME})"
                ),
            });
        }
    }
    let mut out = Vec::new();
    // A file that does not lex is reported by `scan_file`.
    if let Ok(stream) = src.parse::<TokenStream>() {
        walk(stream, rel, &mut out);
    }
    out
}

/// The text half of [`scan_raster_magic`], over `.js` and `.html`: script
/// writes no raster header (a module does, through the ABI crate), so the
/// magic's text or its bytes spelled as a hex list anywhere in such a file
/// is a second definition.
fn scan_raster_magic_text(rel: &Path, src: &str) -> Vec<Violation> {
    use std::sync::OnceLock;
    static PAT: OnceLock<regex::Regex> = OnceLock::new();
    let pat = PAT.get_or_init(|| {
        let text = regex::escape(std::str::from_utf8(&RASTER_MAGIC).expect("the magic is ASCII"));
        let hex = RASTER_MAGIC
            .iter()
            .map(|b| format!("0x{b:02x}"))
            .collect::<Vec<_>>()
            .join(r"\s*,\s*");
        regex::Regex::new(&format!("{text}|(?i:{hex})")).expect("raster-magic pattern")
    });
    src.lines()
        .enumerate()
        .filter(|(_, line)| pat.is_match(line))
        .map(|(i, _)| Violation {
            path: rel.to_path_buf(),
            line: i + 1,
            rule: Rule::RasterMagic,
            message: format!(
                "script restates the raster region header's magic: a raster header is \
                 written and read by a module through `abi::contracts::video_raster` \
                 (defined once, in {RASTER_MAGIC_HOME})"
            ),
        })
        .collect()
}

fn is_generated_marker(content: &str) -> bool {
    content
        .lines()
        .next()
        .is_some_and(|line| line.trim_start() == "// @generated")
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Layer {
    /// `modules/**` — raw `rustc` PIC build; inline tests compile
    /// silently away on the no_std target.
    Modules,
    /// Everything else under any workspace member's source tree.
    Src,
    /// `tests/**`, `benches/**`, `examples/**`, `fuzz/**` — test home
    /// already. No inline-test enforcement, but allow-discipline still
    /// applies.
    Tests,
}

fn classify_layer(rel: &Path) -> Layer {
    // Any directory component named tests/benches/examples/fuzz puts
    // the file in the tests layer — covers root `tests/`, workspace
    // member `tools/tests/`, and nested module test dirs like
    // `modules/foundation/tls/tests/`.
    let comps: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    if comps
        .iter()
        .any(|c| matches!(c.as_str(), "tests" | "benches" | "examples" | "fuzz"))
    {
        return Layer::Tests;
    }
    if comps.first().is_some_and(|c| c == "modules") {
        return Layer::Modules;
    }
    Layer::Src
}

/// Every file reachable by `#[path]` from a host-compiled root.
///
/// The inline-tests rule bans `#[cfg(test)]` under `modules/` because a
/// `no_std` module compiles the block away and the tests silently never
/// run. That reasoning stops exactly where the file is ALSO pulled into
/// a host build: the same block is compiled and executed there, which is
/// the outcome the rule wants.
///
/// The roots are the files a product crate compiles: those under `src/`
/// (a crate lib that mounts module surfaces). A test that mounts a module
/// file does not make it host-compiled: the test runs, the module ships
/// `no_std`, and an inline block in it is still compiled away there. From
/// each root the mounts are followed transitively — a lib that mounts
/// `abi.rs` makes that file host-compiled, and anything it mounts in turn.
///
/// Derived, never listed: the alternative is an exemption row per file,
/// each saying the same sentence.
fn host_compiled_closure(project_root: &Path) -> HashSet<PathBuf> {
    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut queue: Vec<PathBuf> = Vec::new();

    for entry in walkdir::WalkDir::new(project_root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| !should_skip(e))
        .filter_map(std::result::Result::ok)
    {
        let path = entry.path();
        let Ok(rel) = path.strip_prefix(project_root) else {
            continue;
        };
        // A product root: cargo compiles it, so what it mounts is host code.
        if path.extension().is_some_and(|e| e == "rs") && classify_layer(rel) == Layer::Src {
            queue.push(rel.to_path_buf());
        }
    }

    while let Some(rel) = queue.pop() {
        if !seen.insert(rel.clone()) {
            continue;
        }
        let Ok(text) = fs::read_to_string(project_root.join(&rel)) else {
            continue;
        };
        let Some(dir) = rel.parent() else { continue };
        for line in text.lines() {
            if let Some(target) = mount_target(line) {
                queue.push(lexical_join(dir, &target));
            }
        }
    }
    seen
}

/// The file a line mounts, by either mechanism: `#[path = "…"]` on a
/// `mod`, or `include!("…")`. Both splice a source file into the
/// compiling crate, so both carry host-compilation to their target, and
/// following only one would miss what the other mounts.
pub fn mount_target(line: &str) -> Option<String> {
    let t = line.trim();
    let rest = match (t.strip_prefix("#[path"), t.find("include!(")) {
        (Some(after), _) => after.trim_start().strip_prefix('=')?,
        (None, Some(i)) => &t[i + "include!(".len()..],
        (None, None) => return None,
    };
    let q = rest.find('"')?;
    let tail = &rest[q + 1..];
    Some(tail[..tail.find('"')?].to_string())
}

/// Resolve `rel` against `base` textually — `..` pops, `.` is dropped.
pub fn lexical_join(base: &Path, rel: &str) -> PathBuf {
    let mut out = base.to_path_buf();
    for part in rel.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            p => out.push(p),
        }
    }
    out
}

fn layer_forbids_inline_tests(layer: Layer, config: &Config) -> bool {
    match layer {
        Layer::Modules => config.forbid_inline_tests.iter().any(|s| s == "modules"),
        Layer::Src => config.forbid_inline_tests.iter().any(|s| s == "src"),
        Layer::Tests => false,
    }
}

#[cfg(test)]
fn scan_file(rel: &Path, src: &str, layer: Layer, config: &Config) -> Vec<Violation> {
    scan_file_with_suppressions(rel, src, layer, config).0
}

/// One `#[allow]` or `#[expect]` the scan met.
#[derive(Debug, Clone)]
struct Suppression {
    line: usize,
    /// `#![...]`: the whole enclosing module's (or crate's) scope.
    inner: bool,
    /// The lints, as spelled (`dead_code`, `clippy::print_stderr`).
    lints: Vec<String>,
    /// The `reason = "..."` text, whitespace collapsed.
    reason: Option<String>,
}

fn scan_file_with_suppressions(
    rel: &Path,
    src: &str,
    layer: Layer,
    config: &Config,
) -> (Vec<Violation>, Vec<Suppression>) {
    let mut out = Vec::new();
    let parsed = match syn::parse_file(src) {
        Ok(p) => p,
        Err(e) => {
            out.push(Violation {
                path: rel.to_path_buf(),
                line: e.span().start().line,
                // A file that will not parse cannot be checked against
                // any rule, so the rule field is a placeholder — the
                // message is the finding.
                rule: Rule::AllowWithoutReason,
                message: format!("syn parse error: {e}"),
            });
            return (out, Vec::new());
        }
    };

    // Identify the bottom-of-file `mod tests` block (permissive carve-
    // out). The visitor consults this pointer to suppress inline-test
    // diagnostics on attributes *inside* the permitted block — the
    // outer `#[cfg(test)]` on the block itself is still reported via
    // an explicit size diagnostic at the file root.
    let permitted_trailing_id: Option<*const ItemMod> =
        if layer == Layer::Src && config.mode == Mode::Permissive {
            file_trailing_permitted_mod(&parsed).map(|m| m as *const ItemMod)
        } else {
            None
        };

    let mut visitor = HygieneVisitor {
        rel,
        violations: &mut out,
        inline_test_forbidden: layer_forbids_inline_tests(layer, config),
        permissive_src: layer == Layer::Src && config.mode == Mode::Permissive,
        max_inline_lines: config.max_inline_lines,
        permitted_trailing: permitted_trailing_id,
        in_permitted_depth: 0,
        allow_crate_root: &config.allow_crate_root,
        product: classify_layer(rel) != Layer::Tests,
        suppressions: Vec::new(),
    };
    visitor.visit_file(&parsed);
    let suppressions = std::mem::take(&mut visitor.suppressions);
    (out, suppressions)
}

fn file_trailing_permitted_mod(file: &syn::File) -> Option<&ItemMod> {
    let last = file.items.last()?;
    if let syn::Item::Mod(m) = last {
        if is_permitted_trailing_test_mod(m) {
            return Some(m);
        }
    }
    None
}

struct HygieneVisitor<'a> {
    rel: &'a Path,
    violations: &'a mut Vec<Violation>,
    inline_test_forbidden: bool,
    permissive_src: bool,
    max_inline_lines: usize,
    /// Pointer to the trailing `mod tests` that's exempt from the
    /// inline-test ban (permissive mode only). Compared by identity
    /// rather than by content so a duplicate `mod tests` earlier in
    /// the file still gets flagged.
    permitted_trailing: Option<*const ItemMod>,
    /// Recursion depth currently inside the permitted trailing block;
    /// while > 0, inline-test attrs/items are suppressed.
    in_permitted_depth: usize,
    /// The `(file, lint)` pairs where a crate-root allow is declared permitted.
    allow_crate_root: &'a [CrateRootAllow],
    /// Product source (not a test, bench, example or fuzz tree): held to the
    /// module-dead-code rule, and its reasons to the duplicate-reason rule.
    product: bool,
    /// Every `#[allow]`/`#[expect]` met, in order.
    suppressions: Vec<Suppression>,
}

impl<'a> HygieneVisitor<'a> {
    fn check_allow(&mut self, attr: &Attribute) {
        if !attr_is_allow(attr) {
            return;
        }
        if has_reason_kv(attr) {
            return;
        }
        let line = attr.pound_token.span.start().line;
        let is_inner = matches!(attr.style, syn::AttrStyle::Inner(_));
        self.violations.push(Violation {
            path: self.rel.to_path_buf(),
            line,
            rule: Rule::AllowWithoutReason,
            message: format!(
                "`#{}[{}(...)]` missing `reason = \"...\"`",
                if is_inner { "!" } else { "" },
                attr_kind(attr)
            ),
        });
    }

    /// Record a suppression, and hold an inner one to the crate-root list
    /// and, in product source, to the module-dead-code rule.
    fn check_suppression(&mut self, attr: &Attribute, exempt: &[CrateRootAllow]) {
        // `exempt` is passed in rather than read from `self` so the borrow
        // checker can see it does not alias `self.violations`.
        if !attr_is_allow(attr) {
            return;
        }
        let line = attr.pound_token.span.start().line;
        let inner = matches!(attr.style, syn::AttrStyle::Inner(_));
        let (lints, reason) = suppression_parts(attr);
        if inner {
            let rel = self.rel.to_string_lossy().replace('\\', "/");
            for lint in &lints {
                if !exempt.iter().any(|row| row.permits(&rel, lint)) {
                    self.violations.push(Violation {
                        path: self.rel.to_path_buf(),
                        line,
                        rule: Rule::CrateRootAllow,
                        message: format!(
                            "crate-root `#![{}({lint})]` — unbounded in scope and in time, \
                             and no `[[ci.hygiene.allow_crate_root]]` row names this file and lint",
                            attr_kind(attr)
                        ),
                    });
                }
            }
            if self.product && lints.iter().any(|l| is_dead_code_lint(l)) {
                self.violations.push(Violation {
                    path: self.rel.to_path_buf(),
                    line,
                    rule: Rule::ModuleDeadCode,
                    message: format!(
                        "module-level `#![{}(dead_code)]` hides every dead item in the module",
                        attr_kind(attr)
                    ),
                });
            }
        }
        self.suppressions.push(Suppression {
            line,
            inner,
            lints,
            reason,
        });
    }

    /// An outer `#[allow(dead_code)]` on a `mod` item is a module-level
    /// suppression too.
    fn check_mod_dead_code(&mut self, m: &ItemMod) {
        if !self.product {
            return;
        }
        for attr in &m.attrs {
            if !attr_is_allow(attr) || matches!(attr.style, syn::AttrStyle::Inner(_)) {
                continue;
            }
            let (lints, _) = suppression_parts(attr);
            if lints.iter().any(|l| is_dead_code_lint(l)) {
                self.violations.push(Violation {
                    path: self.rel.to_path_buf(),
                    line: attr.pound_token.span.start().line,
                    rule: Rule::ModuleDeadCode,
                    message: format!(
                        "`#[{}(dead_code)]` on `mod {}` hides every dead item in the module",
                        attr_kind(attr),
                        m.ident
                    ),
                });
            }
        }
    }

    fn check_inline_test_attr(&mut self, attr: &Attribute) {
        if !self.inline_test_forbidden || self.in_permitted_depth > 0 {
            return;
        }
        if let Some(message) = is_inline_test_attr(attr) {
            self.violations.push(Violation {
                path: self.rel.to_path_buf(),
                line: attr.pound_token.span.start().line,
                rule: Rule::InlineTests,
                message,
            });
        }
    }

    fn check_oversize_trailing(&mut self, m: &ItemMod) {
        if let Some(over) = trailing_mod_exceeds(m, self.max_inline_lines) {
            self.violations.push(Violation {
                path: self.rel.to_path_buf(),
                line: m.mod_token.span.start().line,
                rule: Rule::InlineTests,
                message: format!(
                    "trailing `mod {}` is {over} lines — exceeds max_inline_lines cap",
                    m.ident
                ),
            });
        }
    }
}

impl<'a, 'ast> Visit<'ast> for HygieneVisitor<'a> {
    fn visit_attribute(&mut self, attr: &'ast Attribute) {
        // Allow-discipline runs everywhere — including inside the
        // permitted trailing block, where we still want to catch
        // `#[allow(dead_code)]` without a reason.
        self.check_allow(attr);
        let exempt = self.allow_crate_root;
        self.check_suppression(attr, exempt);
        self.check_inline_test_attr(attr);
    }

    fn visit_item_mod(&mut self, m: &'ast ItemMod) {
        self.check_mod_dead_code(m);
        let is_permitted = self
            .permitted_trailing
            .is_some_and(|ptr| std::ptr::eq(ptr, m));
        if is_permitted {
            self.check_oversize_trailing(m);
        } else if self.inline_test_forbidden
            && self.in_permitted_depth == 0
            && is_test_named_mod(&m.ident)
        {
            self.violations.push(Violation {
                path: self.rel.to_path_buf(),
                line: m.mod_token.span.start().line,
                rule: Rule::InlineTests,
                message: format!("`mod {}` looks like an inline test module", m.ident),
            });
        }
        let _ = self.permissive_src; // referenced via permitted_trailing
        if is_permitted {
            self.in_permitted_depth += 1;
        }
        syn::visit::visit_item_mod(self, m);
        if is_permitted {
            self.in_permitted_depth -= 1;
        }
    }
}

/// A lint suppression: `allow` or `expect`. Both silence the lint, and
/// both are held to the same discipline.
fn attr_is_allow(attr: &Attribute) -> bool {
    attr.path().is_ident("allow") || attr.path().is_ident("expect")
}

fn attr_kind(attr: &Attribute) -> &'static str {
    if attr.path().is_ident("expect") {
        "expect"
    } else {
        "allow"
    }
}

/// `dead_code`, or a group that contains it.
fn is_dead_code_lint(lint: &str) -> bool {
    matches!(lint, "dead_code" | "unused")
}

/// The lints a suppression names and its reason (whitespace collapsed).
fn suppression_parts(attr: &Attribute) -> (Vec<String>, Option<String>) {
    use syn::punctuated::Punctuated;
    let Ok(items) = attr.parse_args_with(Punctuated::<Meta, syn::Token![,]>::parse_terminated)
    else {
        return (Vec::new(), None);
    };
    let mut lints = Vec::new();
    let mut reason = None;
    for item in items {
        match item {
            Meta::Path(p) => lints.push(path_to_string(&p)),
            Meta::NameValue(nv) if nv.path.is_ident("reason") => {
                if let syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Str(s),
                    ..
                }) = &nv.value
                {
                    reason = Some(s.value().split_whitespace().collect::<Vec<_>>().join(" "));
                }
            }
            _ => {}
        }
    }
    (lints, reason)
}

/// Does the attribute carry a `reason = "..."` keyword argument?
/// Tokens-level walk: we don't constrain reason placement — clippy
/// accepts `#[allow(lint, reason = "...")]` and `#[allow(lint_a,
/// lint_b, reason = "...")]` alike.
fn has_reason_kv(attr: &Attribute) -> bool {
    let Meta::List(list) = &attr.meta else {
        return false;
    };
    let tokens = list.tokens.to_string();
    // Cheap textual check: `reason = "..."` substring with a string
    // literal directly after. Avoid false positives on a lint named
    // `reason`: ensure `reason` is followed by `=`.
    let bytes = tokens.as_bytes();
    let needle = b"reason";
    let mut i = 0;
    while i + needle.len() <= bytes.len() {
        if &bytes[i..i + needle.len()] == needle {
            // Boundary: previous char must not be an identifier char.
            let prev_ok = i == 0 || !is_ident_byte(bytes[i - 1]);
            // Next non-space char must be '='.
            let mut j = i + needle.len();
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if prev_ok && j < bytes.len() && bytes[j] == b'=' {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Is this attribute one of the inline-test markers? Returns the
/// diagnostic message when it is, `None` otherwise.
fn is_inline_test_attr(attr: &Attribute) -> Option<String> {
    let path = attr.path();
    let last = path.segments.last()?;
    let last_ident = last.ident.to_string();

    // `#[test]`, `#[tokio::test]`, `#[some_crate::test]` — last
    // segment must equal "test". Bare `#[test]` is the cargo built-in.
    if last_ident == "test" {
        return Some(format!(
            "`#[{}]` is an inline test attribute",
            path_to_string(path)
        ));
    }

    // `#[cfg(test)]` / `#[cfg(any(test, …))]` — meta-list whose
    // *predicate* contains `test` as an identifier (not as a string-
    // literal value inside `feature = "host-test"`, target_os triples
    // that happen to mention test, etc.).
    if last_ident == "cfg" {
        if let Meta::List(list) = &attr.meta {
            if predicate_mentions_test_ident(list.tokens.clone()) {
                return Some("`#[cfg(test)]` selects code only for the test build".to_string());
            }
        }
    }

    // `#[cfg_attr(<predicate>, …)]` — same idea, predicate is the
    // first argument. We still walk the full token tree; the `test`
    // ident only fires inside the predicate (the attribute part is
    // separated by a comma but a stray `test` ident there is also
    // suspicious).
    if last_ident == "cfg_attr" {
        if let Meta::List(list) = &attr.meta {
            if predicate_mentions_test_ident(list.tokens.clone()) {
                return Some(
                    "`#[cfg_attr(test, …)]` conditionally applies attributes only at test time"
                        .to_string(),
                );
            }
        }
    }

    None
}

fn path_to_string(p: &syn::Path) -> String {
    let mut s = String::new();
    if p.leading_colon.is_some() {
        s.push_str("::");
    }
    for (i, seg) in p.segments.iter().enumerate() {
        if i > 0 {
            s.push_str("::");
        }
        s.push_str(&seg.ident.to_string());
    }
    s
}

/// Walk a `cfg`/`cfg_attr` predicate token stream and return true if
/// `test` appears as a bare identifier — not as part of a longer
/// identifier (`test_runner`) and not inside a string literal
/// (`feature = "host-test"`, `target_os = "test_os"`).
fn predicate_mentions_test_ident(tokens: proc_macro2::TokenStream) -> bool {
    use proc_macro2::TokenTree;
    for tt in tokens {
        match tt {
            TokenTree::Ident(i) if i == "test" => return true,
            TokenTree::Group(g) => {
                if predicate_mentions_test_ident(g.stream()) {
                    return true;
                }
            }
            // Idents that are not `test`, punctuation, and literals
            // (string/byte/integer/float) all skipped — only the bare
            // `test` ident in predicate position should fire.
            _ => {}
        }
    }
    false
}

fn is_test_named_mod(ident: &syn::Ident) -> bool {
    let s = ident.to_string();
    s == "tests" || s == "test"
}

/// Permitted trailing block predicate. Standard permissive form:
/// `#[cfg(test)] mod tests { ... }` as the last item in the file.
fn is_permitted_trailing_test_mod(m: &ItemMod) -> bool {
    if !is_test_named_mod(&m.ident) {
        return false;
    }
    // Inline body required — `mod tests;` (file-extension form) is a
    // different shape and doesn't qualify.
    if m.content.is_none() {
        return false;
    }
    // Must carry `#[cfg(test)]` — otherwise the block would compile
    // into production builds, which is never the user's intent.
    m.attrs.iter().any(|a| {
        a.path().is_ident("cfg")
            && matches!(
                &a.meta,
                Meta::List(list) if predicate_mentions_test_ident(list.tokens.clone()),
            )
    })
}

/// Returns `Some(line_count)` if the module body exceeds the cap.
fn trailing_mod_exceeds(m: &ItemMod, cap: usize) -> Option<usize> {
    let (brace, _items) = m.content.as_ref()?;
    let start = brace.span.open().start().line;
    let end = brace.span.close().end().line;
    let span_lines = end.saturating_sub(start);
    if span_lines > cap {
        Some(span_lines)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan_str(src: &str, layer: Layer, config: &Config) -> Vec<Violation> {
        scan_file(Path::new("dummy.rs"), src, layer, config)
    }

    #[test]
    fn tenancy_vocabulary_is_refused_on_the_portable_surface_only() {
        let src =
            "/// mode: u32, uid: u32, gid: u32\n/// a Pod's state\nconst OWNER_UID: u8 = 0;\n";
        let v = scan_tenancy_vocabulary(
            Path::new("crates/fluxor-abi/src/contracts/storage/fs.rs"),
            src,
        );
        let words: Vec<_> = v.iter().map(|v| (v.line, v.message.clone())).collect();
        assert_eq!(v.len(), 1, "{words:?}");
        assert!(v[0].line == 1 && v[0].message.contains("`gid`"));
        assert!(
            scan_tenancy_vocabulary(
                Path::new(&crate::test_host::sub(
                    "crates/fluxor-abi/src/platform/$HOST/host_process.rs"
                )),
                src
            )
            .is_empty(),
            "a platform's own contract names its own mechanisms"
        );
        assert!(scan_tenancy_vocabulary(
            Path::new(&crate::test_host::sub("src/platform/$HOST/node_command.rs")),
            src
        )
        .is_empty());
    }

    #[test]
    fn mechanism_words_are_refused_in_the_kernel_and_docs_outside_exempt_blocks() {
        // Two of a host's own mechanism words, from its TOML's `[vocabulary]`.
        let host_words: Vec<String> = crate::target::hosts()
            .flat_map(|h| h.strs(VOCABULARY_TABLE, "mechanisms"))
            .map(str::to_ascii_lowercase)
            .collect();
        let (w0, w1) = (host_words[0].as_str(), host_words[1].as_str());
        let src = format!(
            "// the provider renders {w0}\n// vocabulary-exempt-begin: names the host backend\n// veth pairs and {w1}\n// vocabulary-exempt-end\n// a channel bridge, an owner uid\n"
        );
        let src = src.as_str();
        let v = scan_tenancy_vocabulary(Path::new("src/kernel/workload/lanes.rs"), src);
        assert_eq!(
            v.len(),
            1,
            "{:?}",
            v.iter().map(|v| &v.message).collect::<Vec<_>>()
        );
        assert!(
            v[0].line == 1
                && v[0]
                    .message
                    .contains(&format!("`{w0}` in the portable kernel"))
        );
        let md = format!(
            "Driven by kubernetes.\n<!-- vocabulary-exempt-begin: host ruling -->\n{w1} v2\n<!-- vocabulary-exempt-end -->\n"
        );
        let md = md.as_str();
        // The orchestrator's nouns are the tree-wide rule's
        // (`scan_orchestrator_vocabulary`), not this one's.
        assert!(scan_tenancy_vocabulary(Path::new("docs/architecture/x.md"), md).is_empty());
        let v = scan_orchestrator_vocabulary(Path::new("docs/architecture/x.md"), md);
        assert_eq!(v.len(), 1);
        assert!(v[0].line == 1 && v[0].message.contains("`kubernetes`"));
        assert!(
            scan_tenancy_vocabulary(
                Path::new(&crate::test_host::sub("src/platform/$HOST/providers.rs")),
                src
            )
            .is_empty(),
            "a platform names its own mechanisms"
        );
        assert!(scan_tenancy_vocabulary(Path::new("docs/guides/x.md"), md).is_empty());
    }

    #[test]
    fn platform_words_load_lowercased_from_hosts_and_silicon() {
        let words = mechanism_words();
        assert!(words.iter().all(|w| *w == w.to_ascii_lowercase()));
        // A silicon's word and a host's mixed-case word, each written as its
        // platform spells it, are refused in the portable kernel.
        let silicon = crate::target::catalog()
            .iter()
            .filter(|t| !t.is_board() && !t.is_host())
            .flat_map(|t| t.strs(VOCABULARY_TABLE, "mechanisms"))
            .next()
            .expect("a silicon names its mechanisms");
        let mixed = crate::target::hosts()
            .flat_map(|h| h.strs(VOCABULARY_TABLE, "mechanisms"))
            .find(|w| *w != w.to_ascii_lowercase())
            .expect("a host names a mixed-case mechanism");
        for word in [silicon, mixed] {
            let src = format!("// parks the core with {word}\n");
            let v = scan_tenancy_vocabulary(Path::new("src/kernel/exec/x.rs"), &src);
            assert_eq!(v.len(), 1, "{word}");
            assert!(v[0]
                .message
                .contains(&format!("`{}`", word.to_ascii_lowercase())));
        }
    }

    #[test]
    fn power_surface_is_held_to_the_vocabulary_rule() {
        let silicon = crate::target::catalog()
            .iter()
            .filter(|t| !t.is_board() && !t.is_host())
            .flat_map(|t| t.strs(VOCABULARY_TABLE, "mechanisms"))
            .next()
            .expect("a silicon names its mechanisms");
        let src = format!("// state 0 is {silicon}\n");
        for p in [
            "tools/src/target_power.rs",
            "tools/src/power_report.rs",
            "modules/power/governor/mod.rs",
        ] {
            let v = scan_tenancy_vocabulary(Path::new(p), &src);
            assert_eq!(v.len(), 1, "{p}");
            assert!(v[0].message.contains("the power surface"), "{p}");
        }
        for p in [
            "modules/drivers/flash_rp/mod.rs",
            "src/platform/rp/power.rs",
        ] {
            assert!(
                scan_tenancy_vocabulary(Path::new(p), &src).is_empty(),
                "{p}"
            );
        }
    }

    #[test]
    fn retired_answer_and_fd_identifiers_are_refused() {
        // Hits: an old name, an `errno::` path, the module, an `E_` alias,
        // a retired fd identifier, in a module and in the browser host.
        let src = "return errno::EINVAL;\nuse fluxor_abi::kernel_abi::errno;\npub mod errno {}\n\
                   if rc == EAGAIN {}\nlet r = E_AGAIN;\ndev_fd_poll(sys, h, 1);\n\
                   s.timer_fd = -1;\n";
        let v = scan_retired_identifiers(Path::new("modules/foundation/a/mod.rs"), src);
        let lines: Vec<_> = v.iter().map(|v| (v.line, v.message.clone())).collect();
        assert_eq!(
            v.iter().map(|v| v.line).collect::<Vec<_>>(),
            vec![1, 1, 2, 3, 4, 5, 6, 7],
            "{lines:?}"
        );
        assert!(v[0].message.contains("`answer`"));
        assert!(v[1].message.contains("`INVALID`"));
        assert!(v[5].message.contains("`RETRY`"));
        assert!(v[6].message.contains("`dev_handle_poll`"));
        let js = "return ERRNO.EINVAL;\nreturn ANSWER.INVALID;\n";
        let v = scan_retired_identifiers(Path::new("src/platform/wasm/host/host_shims.js"), js);
        assert_eq!(v.iter().map(|v| v.line).collect::<Vec<_>>(), vec![1]);
        // Misses: the new names, `ERROR` (a log level too), the English
        // word, a host errno in prose, a `libc::` name, names inside longer
        // identifiers, a host descriptor's `fd`.
        let clean = "return answer::INVALID;\nLevel::Error => \"ERROR\",\n// an error\n\
                     // a host errno becomes an answer\nif e == libc::EAGAIN {}\n\
                     const NBD_EIO: u32 = 5;\nlet EINVALID = 1;\nlet fd = as_raw_fd();\n\
                     fn nbd_errno() {}\nreturn answer::FAILED;\n";
        assert!(
            scan_retired_identifiers(Path::new("modules/foundation/a/mod.rs"), clean).is_empty()
        );
        // The host-binding places keep the host's words; out-of-scope trees
        // are not read.
        let places = host_binding_places();
        assert!(!places.is_empty(), "the catalog names a process host");
        for place in places
            .iter()
            .map(|d| format!("{d}a.rs"))
            .chain(["tests/harness/tests/a.rs".to_string()])
        {
            assert!(
                scan_retired_identifiers(Path::new(&place), src).is_empty(),
                "{place}"
            );
        }
        let md = "`EINVAL`\n<!-- vocabulary-exempt-begin: the D20 map -->\n| EINVAL | INVALID |\n<!-- vocabulary-exempt-end -->\n";
        let v = scan_retired_identifiers(Path::new("docs/architecture/x.md"), md);
        assert_eq!(v.iter().map(|v| v.line).collect::<Vec<_>>(), vec![1]);
    }

    #[test]
    fn an_orchestrators_vocabulary_is_refused_anywhere_in_the_repo() {
        let src = "/// a projection's files whole (a ConfigMap or Secret)\n\
                   // the reader (kubectl / an HTTP client)\n\
                   /// the configmap key, a config map\n\
                   /// the Downward API's fields\n\
                   /// a PersistentVolumeClaim on a hostPath\n\
                   // vocabulary-exempt-begin: quotes the orchestrator's own field\n\
                   /// spec.volumes[].hostPath\n\
                   // vocabulary-exempt-end\n\
                   /// the K8s node agent\n";
        for place in [
            crate::test_host::sub("hosts/$HOST/lane/src/served.rs"),
            "tools/src/agent_cli.rs".into(),
            "modules/foundation/a/mod.rs".into(),
            "tests/harness/tests/a.rs".into(),
            crate::test_host::sub("docs/hosts/$HOST/storage.md"),
            "src/kernel/a.rs".into(),
        ] {
            let v = scan_orchestrator_vocabulary(Path::new(&place), src);
            let lines: Vec<_> = v.iter().map(|v| (v.line, v.message.clone())).collect();
            assert_eq!(
                v.iter().map(|v| v.line).collect::<Vec<_>>(),
                vec![1, 2, 4, 5, 9],
                "{place}: {lines:?}"
            );
            assert!(v[0].message.contains("`ConfigMap`"));
            assert!(v[1].message.contains("`kubectl`"));
            assert!(v[2].message.contains("`downward api`"));
            assert!(v[4].message.contains("`k8s`"));
        }
        assert!(scan_orchestrator_vocabulary(Path::new("tools/src/hygiene.rs"), src).is_empty());
    }

    #[test]
    fn retired_words_are_refused_with_their_replacement() {
        let src = "/// a Pod's state\n/// a plain old data struct (POD)\n/// one tenant per slot\n\
                   fn install_base_graph() {}\n/// the Tier 1b handler, isr_tier2_entry\n\
                   /// workload_uid: u64\n/// Tier B elastic, frontier1, maintenance\n";
        let v = scan_retired_vocabulary(Path::new("tools/src/agent_cli.rs"), src);
        let lines: Vec<_> = v.iter().map(|v| (v.line, v.message.clone())).collect();
        assert_eq!(
            v.iter().map(|v| v.line).collect::<Vec<_>>(),
            vec![1, 3, 4, 5, 6, 7],
            "{lines:?}"
        );
        assert!(v[0].message.contains("workload, owner or node agent"));
        assert!(v[1].message.contains("say owner"));
        assert!(v[2].message.contains("say node_graph"));
        assert!(v[3].message.contains("`tick`, `poll`, `timer`, `irq`"));
        assert!(v[4].message.contains("`owner_uid`"));
        assert!(v[5].message.contains("elastic region"));
        for out_of_scope in ["tests/harness/tests/a.rs", "modules/foundation/a/mod.rs"] {
            assert!(scan_retired_vocabulary(Path::new(out_of_scope), src).is_empty());
        }
        let v = scan_retired_vocabulary(
            Path::new("src/kernel/a.rs"),
            "// the vault tier\n// unknown key `tier`\n// the graph image\n// a frontier\n",
        );
        assert_eq!(v.iter().map(|v| v.line).collect::<Vec<_>>(), vec![1, 3]);
        let v = scan_retired_vocabulary(
            Path::new("docs/guides/x.md"),
            "`fluxor publish bundle`\nthe wasm bundle\na CA bundle\n`--emit=combined`\n\
             `graph.img`\n`--bundles`\nthe node's `target_id`\nkind = \"bundle\"\n\
             target_idx\n",
        );
        let lines: Vec<_> = v.iter().map(|v| (v.line, v.message.clone())).collect();
        assert_eq!(
            v.iter().map(|v| v.line).collect::<Vec<_>>(),
            vec![1, 4, 5, 6, 7, 8],
            "{lines:?}"
        );
        assert!(v[0].message.contains("`fluxor publish package`"));
        assert!(v[1].message.contains("`--emit=firmware`"));
        assert!(v[2].message.contains("`node.img`"));
        assert!(v[4].message.contains("`node_id`"));
        let md = "A tenant.\n<!-- vocabulary-exempt-begin: the retired words -->\n| tenant | owner |\n<!-- vocabulary-exempt-end -->\n";
        let v = scan_retired_vocabulary(Path::new("docs/guides/x.md"), md);
        assert_eq!(v.iter().map(|v| v.line).collect::<Vec<_>>(), vec![1]);
        let v = scan_retired_vocabulary(
            Path::new("src/kernel/a.rs"),
            "// the graph runner\n// the pre-tick slot\n// see step_woken_modules\n\
             // a built-in module\n// the native module\n// the cargo built-in\n\
             // the pre-pass\n// instantiates only built-ins\n",
        );
        let lines: Vec<_> = v.iter().map(|v| (v.line, v.message.clone())).collect();
        assert_eq!(
            v.iter().map(|v| v.line).collect::<Vec<_>>(),
            vec![1, 2, 3, 4, 8],
            "{lines:?}"
        );
        assert!(v[0].message.contains("say domain loop"));
        assert!(v[1].message.contains("say pre-pass"));
        assert!(v[2].message.contains("`PassKind::Wake`"));
        assert!(v[3].message.contains("say native module"));
        assert!(v[4].message.contains("say native modules"));
    }

    #[test]
    fn vocabulary_exempt_blocks_need_a_reason_and_an_end() {
        let v = scan_tenancy_vocabulary(
            Path::new("src/kernel/a.rs"),
            "// vocabulary-exempt-begin\n// veth\n",
        );
        assert_eq!(
            v.len(),
            2,
            "{:?}",
            v.iter().map(|v| &v.message).collect::<Vec<_>>()
        );
        assert!(v[0].message.contains("no reason"));
        assert!(v[1].message.contains("never closed"));
        let v = scan_tenancy_vocabulary(Path::new("src/kernel/a.rs"), "// vocabulary-exempt-end\n");
        assert_eq!(v.len(), 1);
    }

    /// A module under a host's platform layer names exactly that host's
    /// runtime; a driver names no host runtime and not the `process` class.
    /// The layers are the directories under `modules/platform/` whose name is
    /// a host target, discovered rather than listed.
    #[test]
    fn platform_layers_and_drivers_follow_the_hosts() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let host = crate::test_host::host();
        let write = |rel: &str, targets: &str| {
            let d = root.join(rel);
            fs::create_dir_all(&d).unwrap();
            fs::write(
                d.join("manifest.toml"),
                format!("version = \"1.0.0\"\nhardware_targets = {targets}\n"),
            )
            .unwrap();
        };
        let layer = crate::test_host::platform_layer();
        write(&format!("{layer}/exact"), &format!("[\"{host}\"]"));
        write(&format!("{layer}/class"), "[\"process\"]");
        write(
            &format!("{layer}/two"),
            &format!("[\"{host}\", \"bcm2712\"]"),
        );
        write("modules/drivers/metal", "[\"bcm2712\", \"rp2350\"]");
        write(
            "modules/drivers/hosted",
            &format!("[\"bcm2712\", \"{host}\"]"),
        );
        write("modules/drivers/classed", "[\"bcm2712\", \"process\"]");
        // A variant's targets are not its module's, which names none.
        let unnamed = root.join(format!("{layer}/unnamed"));
        fs::create_dir_all(&unnamed).unwrap();
        fs::write(
            unnamed.join("manifest.toml"),
            format!(
                "version = \"1.0.0\"\n\n[[variant]]\nname = \"one\"\nfeatures = []\n\
                 default = true\nhardware_targets = [\"{host}\"]\n"
            ),
        )
        .unwrap();
        // A directory under modules/platform/ that is no host is no layer.
        write("modules/platform/qemu_like/m", "[\"bcm2712\"]");
        let layers = host_platform_layers(root);
        assert_eq!(
            layers,
            vec![(
                host.to_string(),
                crate::test_host::host_runtime().to_string()
            )]
        );
        let mut report = Report::default();
        scan_module_structure(root, &mut report);
        let flagged: Vec<String> = report
            .violations
            .iter()
            .filter(|v| v.message.contains("hardware_targets"))
            .map(|v| v.path.to_string_lossy().replace('\\', "/"))
            .collect();
        let mut flagged = flagged;
        flagged.sort();
        assert_eq!(
            flagged,
            vec![
                "modules/drivers/classed".to_string(),
                "modules/drivers/hosted".to_string(),
                format!("{layer}/class"),
                format!("{layer}/two"),
                format!("{layer}/unnamed"),
            ],
            "{:?}",
            report
                .violations
                .iter()
                .map(|v| &v.message)
                .collect::<Vec<_>>()
        );
        assert_eq!(
            hardware_target_tokens("hardware_targets = [\"a\", \"b\"]"),
            ["a", "b"]
        );
        assert!(hardware_target_tokens("").is_empty());
    }

    #[test]
    fn descriptor_calls_need_close_on_exec_at_creation() {
        let src = "fn f() {\n    let a = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);\n    let b = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);\n    let c = libc::open(\n        p,\n        libc::O_RDONLY | libc::O_CLOEXEC,\n    );\n    libc::pipe(fds.as_mut_ptr());\n    libc::dup2(w, libc::STDOUT_FILENO);\n    libc::dup2(w, 9);\n    libc::fcntl(fd, libc::F_DUPFD, 3);\n    libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3);\n    // libc::open(p, 0) in a comment\n}\n";
        let v = scan_descriptor_hygiene(
            Path::new(&crate::test_host::sub("src/platform/$HOST/providers.rs")),
            src,
        );
        let lines: Vec<_> = v.iter().map(|v| v.line).collect();
        assert_eq!(
            lines,
            vec![2, 8, 10, 11],
            "{:?}",
            v.iter().map(|v| &v.message).collect::<Vec<_>>()
        );
        assert!(v.iter().all(|v| v.rule == Rule::DescriptorHygiene));
        assert!(
            scan_descriptor_hygiene(Path::new("src/kernel/x.rs"), src).is_empty(),
            "a process host's platform only"
        );
    }

    #[test]
    fn raw_descriptor_syscalls_need_close_on_exec_too() {
        let src = "fn a() {\n    libc::syscall(libc::SYS_pipe2, fds.as_mut_ptr(), 0);\n    libc::syscall(libc::SYS_pipe2, fds.as_mut_ptr(), libc::O_CLOEXEC);\n    libc::syscall(libc::SYS_open_tree, dfd, p, 0);\n    libc::syscall(libc::SYS_getrandom, buf, len, 0);\n    libc::syscall(libc::SYS_dup, fd);\n    libc::syscall(libc::SYS_socket, libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);\n}\n";
        let v = scan_descriptor_hygiene(
            Path::new(&crate::test_host::sub("src/platform/$HOST/host_mount.rs")),
            src,
        );
        let lines: Vec<_> = v.iter().map(|v| v.line).collect();
        assert_eq!(
            lines,
            vec![2, 4, 6],
            "{:?}",
            v.iter().map(|v| &v.message).collect::<Vec<_>>()
        );
        assert!(v[0]
            .message
            .contains("`libc::syscall(libc::SYS_pipe2, ..)` without `O_CLOEXEC`"));
        assert!(v[1].message.contains("OPEN_TREE_CLOEXEC"));
        assert!(v[2]
            .message
            .contains("cannot create a close-on-exec descriptor"));
    }

    #[test]
    fn every_spawned_command_sweeps_inherited_descriptors() {
        let bare = "fn f() { let c = std::process::Command::new(\"tool\"); }\n";
        let v = scan_descriptor_hygiene(
            Path::new(&crate::test_host::sub("src/platform/$HOST/providers.rs")),
            bare,
        );
        assert_eq!(v.len(), 1);
        let swept =
            "fn f() { let mut c = Command::new(\"tool\"); descriptors::sweep_on_exec(&mut c); }\n";
        assert!(scan_descriptor_hygiene(
            Path::new(&crate::test_host::sub("src/platform/$HOST/providers.rs")),
            swept
        )
        .is_empty());
    }

    fn strict() -> Config {
        Config {
            mode: Mode::Strict,
            forbid_inline_tests: vec!["modules".into(), "src".into()],
            max_inline_lines: 80,
            allow_crate_root: Vec::new(),
            ratchet: Vec::new(),
        }
    }

    fn permissive(cap: usize) -> Config {
        Config {
            mode: Mode::Permissive,
            forbid_inline_tests: vec!["modules".into(), "src".into()],
            max_inline_lines: cap,
            allow_crate_root: Vec::new(),
            ratchet: Vec::new(),
        }
    }

    #[test]
    fn flags_bare_test_attribute() {
        let src = "#[test]\nfn t() {}\n";
        let v = scan_str(src, Layer::Modules, &strict());
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].rule, Rule::InlineTests);
    }

    #[test]
    fn flags_path_qualified_test_attribute() {
        let src = "#[tokio::test]\nasync fn t() {}\n";
        let v = scan_str(src, Layer::Modules, &strict());
        assert!(v.iter().any(|v| v.rule == Rule::InlineTests));
    }

    #[test]
    fn flags_cfg_test() {
        let src = "#[cfg(test)]\nmod tests {}\n";
        let v = scan_str(src, Layer::Modules, &strict());
        assert!(v
            .iter()
            .any(|v| v.rule == Rule::InlineTests && v.message.contains("cfg(test)")));
    }

    #[test]
    fn flags_cfg_attr_test() {
        let src = "#[cfg_attr(test, derive(Debug))]\nstruct S;\n";
        let v = scan_str(src, Layer::Modules, &strict());
        assert!(v.iter().any(|v| v.rule == Rule::InlineTests));
    }

    #[test]
    fn flags_mod_tests_item() {
        let src = "mod tests { fn t() {} }\n";
        let v = scan_str(src, Layer::Modules, &strict());
        assert!(v
            .iter()
            .any(|v| v.rule == Rule::InlineTests && v.message.contains("mod tests")));
    }

    #[test]
    fn tests_layer_skips_inline_test_ban() {
        let src = "#[test]\nfn t() {}\n";
        let v = scan_str(src, Layer::Tests, &strict());
        assert!(v.iter().all(|v| v.rule != Rule::InlineTests));
    }

    #[test]
    fn permissive_allows_trailing_tests_mod() {
        let src = r#"
fn prod() {}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn t() {}
}
"#;
        let v = scan_str(src, Layer::Src, &permissive(80));
        assert_eq!(v.len(), 0, "got: {v:?}");
    }

    #[test]
    fn permissive_caps_oversize_trailing_tests_mod() {
        let mut body = String::new();
        for i in 0..200 {
            body.push_str(&format!("    let _x{i} = {i};\n"));
        }
        let src = format!(
            "fn prod() {{}}\n\n#[cfg(test)]\nmod tests {{\n    #[test]\n    fn t() {{\n{body}    }}\n}}\n"
        );
        let v = scan_str(&src, Layer::Src, &permissive(80));
        assert!(
            v.iter()
                .any(|v| v.rule == Rule::InlineTests
                    && v.message.contains("exceeds max_inline_lines"))
        );
    }

    #[test]
    fn permissive_flags_interleaved_inline_test() {
        // `#[cfg(test)] mod tests` not at the bottom — flagged.
        let src = r#"
#[cfg(test)]
mod tests {
    #[test] fn t() {}
}

fn prod_after() {}
"#;
        let v = scan_str(src, Layer::Src, &permissive(80));
        assert!(v.iter().any(|v| v.rule == Rule::InlineTests));
    }

    #[test]
    fn allow_with_reason_passes() {
        let src = r#"
#[allow(dead_code, reason = "needed for ABI")]
fn f() {}
"#;
        let v = scan_str(src, Layer::Tests, &strict());
        assert!(v.iter().all(|v| v.rule != Rule::AllowWithoutReason));
    }

    #[test]
    fn allow_without_reason_is_flagged() {
        let src = "#[allow(dead_code)]\nfn f() {}\n";
        let v = scan_str(src, Layer::Tests, &strict());
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].rule, Rule::AllowWithoutReason);
    }

    #[test]
    fn inner_allow_without_reason_is_flagged() {
        let src = "#![allow(unused_mut)]\n";
        let v = scan_str(src, Layer::Tests, &strict());
        // Two rules fire, and both are right: the attribute carries no
        // reason, AND it is a crate-root allow no row names.
        assert_eq!(v.len(), 2, "{v:?}");
        assert!(v.iter().any(|x| x.rule == Rule::AllowWithoutReason));
        assert!(v.iter().any(|x| x.rule == Rule::CrateRootAllow));
    }

    #[test]
    fn expect_without_reason_is_flagged() {
        let v = scan_str(
            "#[expect(unused_mut)]\nfn f() {}\n",
            Layer::Tests,
            &strict(),
        );
        assert_eq!(v.len(), 1, "{v:?}");
        assert_eq!(v[0].rule, Rule::AllowWithoutReason);
        assert!(v[0].message.contains("expect"), "{v:?}");
    }

    fn crate_root_row(files: &[&str], lints: &[&str]) -> CrateRootAllow {
        CrateRootAllow {
            files: files.iter().map(|f| (*f).to_string()).collect(),
            lints: lints.iter().map(|l| (*l).to_string()).collect(),
            reason: "the test's own file".into(),
        }
    }

    /// A crate-root allow is permitted only for a `(file, lint)` pair a row
    /// names: another lint in the same file, or the same lint in another
    /// file, still fails.
    #[test]
    fn only_a_listed_file_and_lint_permit_a_crate_root_allow() {
        let src = "#![allow(unsafe_code, reason = \"raw-pointer ABI\")]\n";
        let mut cfg = strict();
        assert_eq!(
            scan_str(src, Layer::Modules, &cfg).len(),
            1,
            "undeclared: the crate-root rule fires"
        );
        cfg.allow_crate_root = vec![crate_root_row(&["dummy.rs"], &["unsafe_code"])];
        assert!(
            scan_str(src, Layer::Modules, &cfg).is_empty(),
            "declared: nothing fires"
        );
        cfg.allow_crate_root = vec![crate_root_row(&["dummy.rs"], &["clippy::print_stderr"])];
        assert_eq!(scan_str(src, Layer::Modules, &cfg).len(), 1, "another lint");
        cfg.allow_crate_root = vec![crate_root_row(&["src/lib.rs"], &["unsafe_code"])];
        assert_eq!(scan_str(src, Layer::Modules, &cfg).len(), 1, "another file");
        let expect = "#![expect(unsafe_code, reason = \"raw-pointer ABI\")]\n";
        cfg.allow_crate_root = Vec::new();
        assert_eq!(
            scan_str(expect, Layer::Modules, &cfg)
                .iter()
                .filter(|v| v.rule == Rule::CrateRootAllow)
                .count(),
            1,
            "an inner expect is a crate-root suppression too"
        );
    }

    /// A listed pair no file carries fails, naming the pair to remove.
    #[test]
    fn a_listed_pair_no_file_carries_is_stale() {
        let rows = vec![crate_root_row(
            &["src/lib.rs"],
            &["unsafe_code", "clippy::print_stdout"],
        )];
        let mut found = HashSet::new();
        found.insert(("src/lib.rs".to_string(), "unsafe_code".to_string()));
        let v = stale_crate_root_rows(&rows, &found);
        assert_eq!(v.len(), 1, "{v:?}");
        assert_eq!(v[0].path, PathBuf::from("src/lib.rs"));
        assert!(v[0].message.contains("clippy::print_stdout"), "{v:?}");
        found.insert(("src/lib.rs".to_string(), "clippy::print_stdout".to_string()));
        assert!(stale_crate_root_rows(&rows, &found).is_empty());
    }

    /// The same reason at two product sites flags both; a reason given once
    /// does not.
    #[test]
    fn a_reason_repeated_across_sites_is_flagged_at_each() {
        let mut reasons = std::collections::BTreeMap::new();
        reasons.insert(
            "kept for diagnostic use".to_string(),
            vec![
                (PathBuf::from("src/a.rs"), 3),
                (PathBuf::from("src/b.rs"), 9),
            ],
        );
        reasons.insert(
            "a chunk is at most 255 bytes".to_string(),
            vec![(PathBuf::from("src/c.rs"), 1)],
        );
        let v = duplicate_reasons(&reasons);
        assert_eq!(v.len(), 2, "{v:?}");
        assert!(v.iter().all(|x| x.rule == Rule::DuplicateReason));
        assert!(v
            .iter()
            .any(|x| x.path == Path::new("src/a.rs") && x.line == 3));
        assert!(v
            .iter()
            .any(|x| x.path == Path::new("src/b.rs") && x.line == 9));
    }

    /// Reasons are compared with their whitespace collapsed, so re-wrapping a
    /// copied reason does not make it a different one.
    #[test]
    fn a_suppression_reason_is_read_with_whitespace_collapsed() {
        let src = "#[allow(dead_code, reason = \"kept   for \\\n    diagnostics\")]\nfn f() {}\n";
        let (_, sups) =
            scan_file_with_suppressions(Path::new("src/a.rs"), src, Layer::Src, &strict());
        assert_eq!(sups.len(), 1);
        assert_eq!(sups[0].lints, vec!["dead_code".to_string()]);
        assert_eq!(sups[0].reason.as_deref(), Some("kept for diagnostics"));
    }

    /// Module-level `dead_code` in product source fails, as an inner
    /// attribute or an outer one on a `mod` item; on one item it does not, nor
    /// in a test tree.
    #[test]
    fn module_level_dead_code_is_refused_in_product_source() {
        let rule = |path: &str, src: &str| {
            scan_file(
                Path::new(path),
                src,
                classify_layer(Path::new(path)),
                &strict(),
            )
            .into_iter()
            .filter(|v| v.rule == Rule::ModuleDeadCode)
            .count()
        };
        let inner = "#![allow(dead_code, reason = \"x\")]\n";
        assert_eq!(rule("src/kernel/a.rs", inner), 1);
        assert_eq!(rule("modules/foundation/x/mod.rs", inner), 1);
        assert_eq!(
            rule("src/kernel/a.rs", "#![expect(unused, reason = \"x\")]\n"),
            1,
            "`unused` contains dead_code"
        );
        assert_eq!(rule("tests/harness/tests/common/rig.rs", inner), 0);
        let on_mod = "#[allow(dead_code, reason = \"x\")]\nmod m {}\n";
        assert_eq!(rule("src/kernel/a.rs", on_mod), 1);
        let on_fn = "#[expect(dead_code, reason = \"x\")]\nfn f() {}\n";
        assert_eq!(rule("src/kernel/a.rs", on_fn), 0);
    }

    #[test]
    fn classify_layer_resolves_workspace_member_tests() {
        assert_eq!(
            classify_layer(Path::new("modules/foo/mod.rs")),
            Layer::Modules
        );
        assert_eq!(classify_layer(Path::new("tests/foo.rs")), Layer::Tests);
        assert_eq!(
            classify_layer(Path::new("tools/tests/foo.rs")),
            Layer::Tests
        );
        assert_eq!(classify_layer(Path::new("tools/src/foo.rs")), Layer::Src);
        assert_eq!(classify_layer(Path::new("src/lib.rs")), Layer::Src);
        // Nested test dirs anywhere in the path land in the tests layer —
        // a per-module test suite under `modules/foo/tests/` should not
        // be treated as no_std PIC code.
        assert_eq!(
            classify_layer(Path::new("modules/foundation/tls/tests/crypto_kat.rs")),
            Layer::Tests
        );
        assert_eq!(
            classify_layer(Path::new("modules/foundation/http/benches/decode.rs")),
            Layer::Tests
        );
    }

    #[test]
    fn generated_marker_skips_file() {
        let src = "// @generated\n#[allow(dead_code)]\nfn f() {}\n";
        // is_generated_marker is called by the walker before scan_file
        // — emulate that boundary here.
        assert!(is_generated_marker(src));
    }

    #[test]
    fn reason_substring_inside_lint_name_is_not_confused() {
        // Lint named `reasonable_thing` shouldn't satisfy the reason
        // requirement — there's no `=` following the prefix.
        let src = "#[allow(clippy::reasonable_thing)]\nfn f() {}\n";
        let v = scan_str(src, Layer::Tests, &strict());
        assert_eq!(v.len(), 1, "should still be flagged: {v:?}");
        assert_eq!(v[0].rule, Rule::AllowWithoutReason);
    }

    #[test]
    fn feature_string_containing_test_is_not_a_cfg_test() {
        // `#[cfg(feature = "host-test")]` and
        // `#[cfg_attr(not(feature = "host-test"), no_std)]` are the
        // canonical dual-build gates in fluxor. The literal string
        // contains "test" but the predicate doesn't reference the
        // bare `test` cfg.
        let src = r#"
#[cfg(feature = "host-test")]
fn f() {}

#[cfg_attr(not(feature = "host-test"), no_std)]
extern crate alloc;
"#;
        let v = scan_str(src, Layer::Modules, &strict());
        assert!(
            v.iter().all(|v| v.rule != Rule::InlineTests),
            "host-test feature gate should not be flagged: {v:?}"
        );
    }

    // ---- shadow-guard / sdk-mount / repo-files fixtures ----

    /// Hermetic project root under the process temp dir. Dropped by
    /// the caller via `fs::remove_dir_all` at the end of each test.
    struct TempRoot(PathBuf);

    impl TempRoot {
        fn new(tag: &str) -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let dir = std::env::temp_dir().join(format!(
                "fluxor-hygiene-{tag}-{}-{nanos}",
                std::process::id()
            ));
            fs::create_dir_all(&dir).expect("create temp root");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }

        fn dir(&self, rel: &str) -> &Self {
            fs::create_dir_all(self.0.join(rel)).expect("create dir");
            self
        }

        fn file(&self, rel: &str, body: &str) -> &Self {
            let p = self.0.join(rel);
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent).expect("create parent");
            }
            fs::write(p, body).expect("write file");
            self
        }
    }

    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn shadow_report(root: &TempRoot, _config: &Config) -> Vec<Violation> {
        let mut report = Report::default();
        scan_shadow_guard(root.path(), &mut report);
        report.violations
    }

    /// `tools/rig/` is a nested layer: its ignore lines are
    /// `/tools/rig/` and `!/tools/rig/`, and both spellings resolve.
    #[test]
    fn shadow_guard_reads_a_nested_layer() {
        assert!(ignore_file_lists_layer(
            "/tests/\n/tools/rig/\n",
            "tools/rig",
            false
        ));
        assert!(ignore_file_lists_layer(
            "/*\n!/tools/rig/\n",
            "tools/rig",
            true
        ));
        assert!(!ignore_file_lists_layer("/tools/\n", "tools/rig", false));
    }

    #[test]
    fn shadow_guard_flags_gitignored_layer_with_no_shadow_repo() {
        let root = TempRoot::new("noshadow");
        root.dir("tests").file(".gitignore", "target/\n/tests/\n");
        let v = shadow_report(&root, &strict());
        assert_eq!(v.len(), 1, "got: {v:?}");
        assert_eq!(v[0].rule, Rule::ShadowGuard);
        assert_eq!(v[0].path, Path::new("tests"));
        assert!(v[0].message.contains("versioned nowhere"));
    }

    #[test]
    fn shadow_guard_ignores_primary_tracked_layer() {
        // Not gitignored, no shadow repo: the primary repo tracks it.
        // Converging that state is a separate decision, not this rule's.
        let root = TempRoot::new("tracked");
        root.dir("tests").file(".gitignore", "target/\n");
        assert!(shadow_report(&root, &strict()).is_empty());
    }

    #[test]
    fn shadow_guard_flags_unborn_shadow_repo() {
        let root = TempRoot::new("unborn");
        root.dir("tests")
            .dir(".git-shadow/refs/heads")
            .file(".gitignore", "/tests/\n")
            .file(".git-shadow/info/exclude", "/*\n!/tests/\n");
        let v = shadow_report(&root, &strict());
        assert_eq!(v.len(), 1, "got: {v:?}");
        assert_eq!(v[0].path, Path::new(".git-shadow"));
        assert!(v[0].message.contains("no commits"));
    }

    #[test]
    fn shadow_guard_flags_layer_missing_from_shadow_exclude() {
        // lattice's silent hole: benches/ shadow-tracked in the comment,
        // absent from the exclude file, so the shadow repo tracks none
        // of it.
        let root = TempRoot::new("hole");
        root.dir("tests")
            .dir("benches")
            .file(".git-shadow/refs/heads/main", "0".repeat(40).as_str())
            .file(".gitignore", "/tests/\n/benches/\n")
            .file(".git-shadow/info/exclude", "/*\n!/tests/\n");
        let v = shadow_report(&root, &strict());
        assert_eq!(v.len(), 1, "got: {v:?}");
        assert_eq!(v[0].path, Path::new("benches"));
        assert!(v[0].message.contains("un-excluded"));
    }

    #[test]
    fn shadow_guard_flags_layer_not_excluded_from_primary() {
        let root = TempRoot::new("leak");
        root.dir("examples")
            .file(".git-shadow/refs/heads/main", "0".repeat(40).as_str())
            .file(".gitignore", "target/\n")
            .file(".git-shadow/info/exclude", "/*\n!/examples/\n");
        let v = shadow_report(&root, &strict());
        assert_eq!(v.len(), 1, "got: {v:?}");
        assert!(v[0].message.contains("shared remote"));
    }

    #[test]
    fn shadow_guard_accepts_a_conformant_setup() {
        let root = TempRoot::new("ok");
        root.dir("tests")
            .dir("examples")
            .file(".git-shadow/refs/heads/main", "0".repeat(40).as_str())
            .file(".gitignore", "target/\n/tests/\n/examples/\n")
            .file(
                ".git-shadow/info/exclude",
                "/*\n!/tests/\n!/examples/\n!/.gitignore\n",
            );
        // `shadow_layer_is_empty` needs a real git object store; the
        // fixture has none, so the check declines rather than guesses.
        assert!(shadow_report(&root, &strict()).is_empty());
    }

    #[test]
    fn ignore_spellings_all_match() {
        for spelling in ["/tests/", "/tests", "tests/", "tests"] {
            assert!(
                ignore_file_lists_layer(spelling, "tests", false),
                "{spelling}"
            );
            assert!(
                ignore_file_lists_layer(&format!("!{spelling}"), "tests", true),
                "!{spelling}"
            );
        }
        // A negation is not an exclusion, a comment is not a rule, and
        // a longer path is not the layer.
        assert!(!ignore_file_lists_layer("!/tests/", "tests", false));
        assert!(!ignore_file_lists_layer("#/tests/", "tests", false));
        assert!(!ignore_file_lists_layer("/tests/fixtures/", "tests", false));
    }

    #[test]
    fn shadow_born_detects_packed_refs() {
        let root = TempRoot::new("packed");
        root.file(
            ".git-shadow/packed-refs",
            "# pack-refs with: peeled\nabc123 refs/heads/main\n",
        );
        assert!(shadow_repo_is_born(&root.path().join(".git-shadow")));
        let bare = TempRoot::new("bare");
        bare.dir(".git-shadow/refs/heads");
        assert!(!shadow_repo_is_born(&bare.path().join(".git-shadow")));
    }

    #[test]
    fn sdk_mount_flags_every_mount_of_the_crates() {
        // Spelled at run time: written out, these lines would be mounts this
        // very rule refuses in this file.
        let (path, inc) = ("#[path", "include!(");
        let src = format!(
            "\n{path} = \"../../../deps/fluxor/crates/fluxor-abi/src/lib.rs\"]\nmod abi;\n\
             {inc}\"../../../target/fluxor/fluxor-rt/src/lib.rs\");\n\
             {inc}\"../../sdk/crypto/sha256.rs\");\n\
             {inc}\"../../crates/fluxor-sdk/src/crypto/sha256.rs\");\n"
        );
        let v = scan_sdk_mounts(Path::new("modules/app/x/mod.rs"), &src);
        assert_eq!(
            v.iter().map(|v| v.line).collect::<Vec<_>>(),
            [2, 4, 6],
            "got: {v:?}"
        );
        assert!(v
            .iter()
            .all(|v| v.rule == Rule::SdkMount && v.message.contains("crates")));
    }

    #[test]
    fn sdk_mount_flags_every_mount_of_the_contracts_crate() {
        // Spelled at run time, as above.
        let (path, inc) = ("#[path", "include!(");
        let src = format!(
            "\n{path} = \"../../../target/fluxor/fluxor-contracts/src/lib.rs\"]\nmod fluxor_contracts;\n\
             {inc}\"../../../deps/fluxor/crates/fluxor-contracts/src/graph.rs\");\n\
             {path} = \"crates/fluxor-contracts/src/graph/plan.rs\"]\nmod plan;\n\
             use fluxor_contracts::graph;\n"
        );
        let v = scan_sdk_mounts(Path::new("modules/app/x/mod.rs"), &src);
        assert_eq!(
            v.iter().map(|v| v.line).collect::<Vec<_>>(),
            [2, 4, 5],
            "got: {v:?}"
        );
        assert!(v.iter().all(|v| v.rule == Rule::SdkMount
            && v.message.contains("fluxor-contracts")
            && v.message.contains("use fluxor_contracts::graph")));
    }

    /// The magic, spelled at run time so this file does not restate it.
    fn magic() -> String {
        String::from_utf8(RASTER_MAGIC.to_vec()).unwrap()
    }

    #[test]
    fn raster_magic_flags_each_literal_form_outside_its_home() {
        let m = magic();
        let hex = RASTER_MAGIC.map(|b| format!("{b:#04x}")).join(", ");
        let chars = RASTER_MAGIC.map(|b| format!("b'{}'", b as char)).join(", ");
        let src = format!(
            "const A: &[u8; 4] = b\"{m}\";\n\
             const B: &str = \"{m}\";\n\
             const C: [u8; 4] = [{hex}];\n\
             const D: [u8; 4] = [{chars}];\n\
             fn f(h: &[u8]) -> bool {{ assert_eq!(&h[..4], b\"{m}\"); h.starts_with(&[{hex}]) }}\n"
        );
        let v = scan_raster_magic(Path::new("modules/app/x/mod.rs"), &src);
        assert_eq!(
            v.iter().map(|v| v.line).collect::<Vec<_>>(),
            [1, 2, 3, 4, 5, 5],
            "got: {v:?}"
        );
        assert!(v
            .iter()
            .all(|v| v.rule == Rule::RasterMagic && v.message.contains("video_raster::MAGIC")));
        // Its one definition.
        assert!(scan_raster_magic(Path::new(RASTER_MAGIC_HOME), &src).is_empty());
    }

    #[test]
    fn raster_magic_accepts_prose_other_arrays_and_the_named_constant() {
        let m = magic();
        let src = format!(
            "// A {m} header opens every region.\n\
             /// `{m}`\n\
             const MSG: &str = \"bad {m} header\";\n\
             const OTHER: [u8; 4] = [0x53, 0x52, 0x46, 0x32];\n\
             const LONGER: [u8; 5] = [0x53, 0x52, 0x46, 0x31, 0x00];\n\
             use fluxor_abi::contracts::video_raster::MAGIC;\n\
             fn f(h: &[u8]) -> bool {{ h.starts_with(&MAGIC) }}\n"
        );
        let v = scan_raster_magic(
            Path::new(&crate::test_host::sub("src/platform/$HOST/x.rs")),
            &src,
        );
        assert!(v.is_empty(), "got: {v:?}");
    }

    #[test]
    fn raster_magic_text_rule_flags_script_and_markup() {
        let m = magic();
        let js = format!(
            "const a = '{m}';\n\
             const b = [0x53, 0x52, 0x46, 0x31];\n\
             const c = new Uint8Array([0x53,0X52 , 0x46,\t0x31]);\n\
             const d = [0x53, 0x52, 0x46];\n\
             // nothing here\n"
        );
        for file in ["src/platform/wasm/host/host_shims.js", "docs/demo.html"] {
            let v = scan_raster_magic_text(Path::new(file), &js);
            assert_eq!(
                v.iter().map(|v| v.line).collect::<Vec<_>>(),
                [1, 2, 3],
                "got: {v:?}"
            );
            assert!(v.iter().all(|v| v.rule == Rule::RasterMagic));
        }
    }

    #[test]
    fn sdk_mount_flags_sibling_common_tree() {
        let src = "#[path = \"../../../deps/sibling/modules/common/kv.rs\"]\nmod kv;\n";
        let v = scan_sdk_mounts(Path::new("modules/app/x/mod.rs"), src);
        assert_eq!(v.len(), 1, "got: {v:?}");
        assert!(v[0].message.contains("<project>-common"));
    }

    #[test]
    fn sdk_mount_accepts_imports_and_module_local_mounts() {
        let (path, inc) = ("#[path", "include!(");
        let src = format!(
            "\nuse fluxor_abi as abi;\nuse fluxor_rt::*;\n{inc}\"cid_route.rs\");\n\
             {path} = \"../../../target/fluxor/sibling-common/kv.rs\"]\nmod kv;\n\
             {path} = \"../../../deps/fluxor/modules/foundation/http/mod.rs\"]\nmod http;\n"
        );
        assert!(scan_sdk_mounts(Path::new("modules/app/x/mod.rs"), &src).is_empty());
    }

    fn repo_files_report(root: &TempRoot, _config: &Config) -> Vec<Violation> {
        let mut report = Report::default();
        scan_repo_files(root.path(), &mut report);
        report.violations
    }

    #[test]
    fn repo_files_requires_clippy_toml_in_a_workspace() {
        let root = TempRoot::new("noclippy");
        root.file("Cargo.toml", "[workspace]\nmembers = [\"a\"]\n");
        let v = repo_files_report(&root, &strict());
        assert_eq!(v.len(), 1, "got: {v:?}");
        assert_eq!(v[0].rule, Rule::RepoFiles);
        assert!(v[0].message.contains("clippy.toml"));
    }

    #[test]
    fn repo_files_passes_with_clippy_toml() {
        let root = TempRoot::new("clippy");
        root.file("Cargo.toml", "[workspace]\n")
            .file("clippy.toml", "disallowed-macros = []\n");
        assert!(repo_files_report(&root, &strict()).is_empty());
    }

    #[test]
    fn repo_files_skips_a_non_workspace_repo() {
        let root = TempRoot::new("nows");
        root.file("Cargo.toml", "[package]\nname = \"x\"\n");
        assert!(repo_files_report(&root, &strict()).is_empty());
    }

    #[test]
    fn repo_files_does_not_invent_ungrounded_requirements() {
        // rustfmt.toml / rust-toolchain.toml / LICENSE are absent from
        // this fixture and no standard mandates them, so the rule stays
        // silent about them.
        let root = TempRoot::new("ungrounded");
        root.file("Cargo.toml", "[workspace]\n")
            .file("clippy.toml", "\n");
        assert!(repo_files_report(&root, &strict()).is_empty());
    }

    #[test]
    fn test_runner_ident_is_not_a_cfg_test() {
        // `#[cfg(test_runner)]` (a custom cfg flag containing the
        // letters `test` as a prefix) must not match the bare `test`
        // ident.
        let src = "#[cfg(test_runner)]\nfn f() {}\n";
        let v = scan_str(src, Layer::Modules, &strict());
        assert!(v.iter().all(|v| v.rule != Rule::InlineTests));
    }

    /// A module source pulled into a host build is not what the
    /// inline-tests rule is about: its `#[cfg(test)]` block compiles and
    /// runs there. Both mounting mechanisms carry that, and following
    /// only `#[path]` left every `include!`-mounted core still flagged.
    #[test]
    fn mount_target_reads_both_mounting_mechanisms() {
        assert_eq!(
            mount_target("#[path = \"../../common/ssh_wire.rs\"]").as_deref(),
            Some("../../common/ssh_wire.rs")
        );
        assert_eq!(
            mount_target("include!(\"../../../modules/common/sector_dedup.rs\");").as_deref(),
            Some("../../../modules/common/sector_dedup.rs")
        );
        assert_eq!(mount_target("let p = \"not a mount\";"), None);
    }

    /// Only a product crate's source makes a module file host-compiled. A
    /// test that mounts one runs its own code; the module still ships
    /// `no_std`, where an inline block in it compiles away.
    #[test]
    fn only_product_source_makes_a_mounted_module_host_compiled() {
        let root = TempRoot::new("closure");
        root.file(
            "tests/harness/tests/t.rs",
            "#[path = \"../../../modules/a/mod.rs\"]\nmod a;\n",
        )
        .file("src/lib.rs", "#[path = \"../modules/b/mod.rs\"]\nmod b;\n")
        .file("modules/a/mod.rs", "\n")
        .file("modules/b/mod.rs", "\n");
        let closure = host_compiled_closure(root.path());
        assert!(closure.contains(Path::new("modules/b/mod.rs")));
        assert!(!closure.contains(Path::new("modules/a/mod.rs")));
    }

    fn finding(path: &str, rule: Rule) -> Violation {
        Violation {
            path: PathBuf::from(path),
            line: 1,
            rule,
            message: String::new(),
        }
    }

    fn ratchet(path: &str, count: usize) -> Ratchet {
        Ratchet {
            rule: Rule::InlineTests,
            path: path.to_string(),
            count,
            reason: "moves with the next digest".to_string(),
        }
    }

    #[test]
    fn a_ratchet_absorbs_exactly_its_count_and_only_its_rule_and_file() {
        let mut report = Report {
            violations: vec![
                finding("m/x.rs", Rule::InlineTests),
                finding("m/x.rs", Rule::InlineTests),
                finding("m/x.rs", Rule::AllowWithoutReason),
                finding("m/y.rs", Rule::InlineTests),
            ],
            files_scanned: 2,
        };
        apply_ratchets(&mut report, &[ratchet("m/x.rs", 2)]);
        let left: Vec<_> = report
            .violations
            .iter()
            .map(|v| (v.path.to_string_lossy().into_owned(), v.rule))
            .collect();
        assert_eq!(
            left,
            vec![
                ("m/x.rs".to_string(), Rule::AllowWithoutReason),
                ("m/y.rs".to_string(), Rule::InlineTests),
            ]
        );
    }

    #[test]
    fn a_ratchet_over_its_count_keeps_every_finding() {
        let mut report = Report {
            violations: vec![
                finding("m/x.rs", Rule::InlineTests),
                finding("m/x.rs", Rule::InlineTests),
            ],
            files_scanned: 1,
        };
        apply_ratchets(&mut report, &[ratchet("m/x.rs", 1)]);
        assert_eq!(
            report.violations.len(),
            3,
            "both findings and the over-count line"
        );
        assert!(report.violations[2].message.contains("allowance of 1"));
    }

    #[test]
    fn a_ratchet_under_its_count_asks_to_be_lowered() {
        let mut report = Report {
            violations: vec![finding("m/x.rs", Rule::InlineTests)],
            files_scanned: 1,
        };
        apply_ratchets(&mut report, &[ratchet("m/x.rs", 3)]);
        assert_eq!(report.violations.len(), 1);
        assert!(
            report.violations[0].message.contains("count to 1"),
            "{}",
            report.violations[0].message
        );
    }

    #[test]
    fn lexical_join_resolves_parent_hops() {
        assert_eq!(
            lexical_join(
                std::path::Path::new("tools/cli/tests"),
                "../../../modules/common/x.rs"
            ),
            std::path::PathBuf::from("modules/common/x.rs")
        );
    }

    fn pending(src: &str) -> usize {
        let none = std::collections::HashSet::new();
        scan_pending_writes(std::path::Path::new("modules/app/x/mod.rs"), src, &none).len()
    }

    #[test]
    fn consumer_names_come_from_the_list_the_checkout_and_the_environment() {
        let names = consumer_names(
            "# private consumers\nAlpha\n\n  beta # ours\nclustor\n",
            "gamma, delta  epsilon",
        );
        for n in [
            "clustor", "loam", "alpha", "beta", "gamma", "delta", "epsilon",
        ] {
            assert!(names.iter().any(|x| x == n), "{n} missing from {names:?}");
        }
        assert_eq!(
            names.iter().filter(|x| *x == "clustor").count(),
            1,
            "a name listed twice is guarded once"
        );
        assert_eq!(consumer_names("", "").len(), CONSUMER_PROJECTS.len());

        let surface = Path::new("crates/fluxor-abi/src/contracts/net/net_proto.rs");
        let src = "/// the record alpha writes\nconst A: u8 = 0;\n";
        assert_eq!(scan_consumer_naming(surface, src, &names).len(), 1);
        assert!(
            scan_consumer_naming(surface, src, &consumer_names("", "")).is_empty(),
            "a name is guarded only where the checkout or the environment lists it"
        );
    }

    #[test]
    fn the_checkout_list_is_read_from_its_git_directory() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join(".git/info")).unwrap();
        std::fs::write(dir.path().join(".git/info/consumer-projects"), "omega\n").unwrap();
        assert!(consumer_projects(dir.path()).iter().any(|n| n == "omega"));

        // A worktree's `.git` file names its git directory.
        let wt = tempfile::tempdir().unwrap();
        std::fs::write(
            wt.path().join(".git"),
            format!("gitdir: {}\n", dir.path().join(".git").display()),
        )
        .unwrap();
        assert!(consumer_projects(wt.path()).iter().any(|n| n == "omega"));
    }

    #[test]
    fn a_storage_write_must_be_classified() {
        let bare = "fn f(sys: &S) { let rc = (sys.provider_call)(-1, obj::PUT, p, n); }";
        assert_eq!(
            pending(bare),
            1,
            "a field-called PUT whose code is used raw"
        );
        let ok = "fn f(sys: &S) { match write_answer((sys.provider_call)(-1, obj::PUT, p, n)) { _ => {} } }";
        assert_eq!(pending(ok), 0, "classified at the call");
        let path = "fn f() { let rc = provider_call(-1, abi::contracts::storage::namespace::DELETE, p, n); }";
        assert_eq!(pending(path), 1, "a namespace DELETE by full path");
    }

    #[test]
    fn a_write_is_known_by_its_literal_or_a_constant() {
        let lit =
            "fn f() { provider_call(-1, fluxor_abi::registry::storage_object::DELETE, p, n); }";
        assert_eq!(pending(lit), 1);
        let retain =
            "fn f() { provider_call(-1, fluxor_abi::registry::storage_object::RETAIN, p, n); }";
        assert_eq!(pending(retain), 1, "a RETAIN is a write");
        let retain = "fn f() { provider_call(-1, obj::RETAIN, p, n); }";
        assert_eq!(pending(retain), 1, "a RETAIN by name");
        let konst =
            "const OBJ_COMMIT: u32 = fluxor_abi::registry::storage_object::PUT_STREAMED_COMMIT; fn f() { provider_call(h, OBJ_COMMIT, p, 0); }";
        assert_eq!(pending(konst), 1);
        let alias = "const OBJ_PUT: u32 = abi::contracts::storage::object::PUT; fn f() { provider_call(-1, OBJ_PUT, p, n); }";
        assert_eq!(pending(alias), 1, "a constant aliasing the SDK's opcode");
    }

    #[test]
    fn a_constant_defined_by_the_mounting_module_counts() {
        let mut repo = std::collections::HashSet::new();
        repo.insert("OBJ_PUT".to_string());
        let shared = "fn put(sys: &S) -> i32 { (sys.provider_call)(-1, OBJ_PUT, p, n) }";
        let v = scan_pending_writes(
            std::path::Path::new("modules/app/_shared/store.rs"),
            shared,
            &repo,
        );
        assert_eq!(v.len(), 1);
    }

    #[test]
    fn a_wrapper_handed_a_write_opcode_is_a_write() {
        let m = "fn f(s: &S) { let rc = unsafe { s.call(h, obj::PUT_STREAMED_COMMIT, p, n) }; }";
        assert_eq!(pending(m), 1);
        let ok = "fn f(s: &S) { let a = write_answer(unsafe { s.call(h, obj::PUT_STREAMED_COMMIT, p, n) }); }";
        assert_eq!(pending(ok), 0);
        let nested = "fn f() { write_answer(g(provider_call(-1, obj::PUT, p, n))); }";
        assert_eq!(pending(nested), 1, "only the direct argument is classified");
    }

    #[test]
    fn reads_and_other_contracts_are_not_writes() {
        let get = "fn f() { provider_call(-1, obj::GET, p, n); provider_call(-1, fluxor_abi::registry::storage_object::GET, p, n); }";
        assert_eq!(pending(get), 0);
        let fs_delete = "fn f() { provider_call(-1, fs::DELETE, p, n); }";
        assert_eq!(pending(fs_delete), 0, "fs is not the storage write surface");
        let open = "fn f() { provider_call(-1, obj::PUT_STREAMED_OPEN, p, n); }";
        assert_eq!(pending(open), 0, "opening a streamed write decides nothing");
    }
}
