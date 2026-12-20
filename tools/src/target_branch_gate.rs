//! `fluxor ci` phase `target-branch`: the kernel branches on capabilities,
//! never on a chip, board, host or architecture.
//!
//! Under `src/kernel/**/*.rs`:
//!
//! - every cfg predicate (`#[cfg(..)]`, `#![cfg(..)]`, the predicate of
//!   `#[cfg_attr(PRED, ..)]`, `cfg!(..)`) names only `feature = "X"` for an X
//!   in Cargo.toml `[package.metadata.fluxor.kernel] capabilities`, a bare
//!   build cfg in `capability_cfgs`, or `test`, combined with `all`, `any`
//!   and `not`;
//! - no path reaches `crate::platform` or `crate::arch` (a platform is
//!   reached through the HAL tables, atomics as `crate::atomic`).
//!
//! Comments and string literals are not code and are not read. Each listed
//! capability must be a declared Cargo feature.

use std::path::Path;

/// The tree the rule holds over.
pub const KERNEL_DIR: &str = "src/kernel";

/// The allow list Cargo.toml declares.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Allow {
    pub capabilities: Vec<String>,
    pub capability_cfgs: Vec<String>,
}

/// Read the allow list from Cargo.toml's text. `Err` names what is missing
/// or malformed, or a capability that is not a declared feature.
pub fn allow_list(cargo_toml: &str) -> Result<Allow, Vec<String>> {
    let doc: toml::Table =
        toml::from_str(cargo_toml).map_err(|e| vec![format!("Cargo.toml: {e}")])?;
    let table = doc
        .get("package")
        .and_then(|p| p.get("metadata"))
        .and_then(|m| m.get("fluxor"))
        .and_then(|f| f.get("kernel"))
        .and_then(toml::Value::as_table)
        .ok_or_else(|| {
            vec![
                "Cargo.toml: no [package.metadata.fluxor.kernel] table: it lists the \
                  capabilities src/kernel may branch on"
                    .to_string(),
            ]
        })?;
    let mut errors = Vec::new();
    let strings = |key: &str, errors: &mut Vec<String>| -> Vec<String> {
        match table.get(key) {
            None => Vec::new(),
            Some(toml::Value::Array(a)) => a
                .iter()
                .filter_map(|v| match v.as_str() {
                    Some(s) => Some(s.to_string()),
                    None => {
                        errors.push(format!(
                            "Cargo.toml: [package.metadata.fluxor.kernel] {key}: {v} is not a string"
                        ));
                        None
                    }
                })
                .collect(),
            Some(other) => {
                errors.push(format!(
                    "Cargo.toml: [package.metadata.fluxor.kernel] {key} is a list of strings, not {other}"
                ));
                Vec::new()
            }
        }
    };
    let capabilities = strings("capabilities", &mut errors);
    let capability_cfgs = strings("capability_cfgs", &mut errors);
    let features = doc.get("features").and_then(toml::Value::as_table);
    for c in &capabilities {
        if !features.is_some_and(|f| f.contains_key(c)) {
            errors.push(format!(
                "Cargo.toml: capability {c:?} in [package.metadata.fluxor.kernel] is not a \
                 declared [features] entry"
            ));
        }
    }
    if errors.is_empty() {
        Ok(Allow {
            capabilities,
            capability_cfgs,
        })
    } else {
        Err(errors)
    }
}

// ── Tokens ──────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    /// An identifier or keyword, `$crate` included.
    Ident(String),
    /// A string literal's contents (escapes left as written).
    Str(String),
    /// One punctuation character; `::` is two `:`.
    Punct(char),
}

/// Tokens of `src` with their 1-based lines; comments dropped, string, char
/// and numeric literals reduced so nothing inside them reads as code.
fn tokenize(src: &str) -> Vec<(Tok, usize)> {
    let b = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    let mut line = 1;
    let at = |i: usize| b.get(i).copied().unwrap_or(0);
    while i < b.len() {
        let c = b[i];
        match c {
            b'\n' => {
                line += 1;
                i += 1;
            }
            b'/' if at(i + 1) == b'/' => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if at(i + 1) == b'*' => {
                let mut depth = 1;
                i += 2;
                while i < b.len() && depth > 0 {
                    if b[i] == b'/' && at(i + 1) == b'*' {
                        depth += 1;
                        i += 2;
                    } else if b[i] == b'*' && at(i + 1) == b'/' {
                        depth -= 1;
                        i += 2;
                    } else {
                        if b[i] == b'\n' {
                            line += 1;
                        }
                        i += 1;
                    }
                }
            }
            b'"' => {
                let start_line = line;
                let (s, next, lines) = quoted(b, i + 1);
                out.push((Tok::Str(s), start_line));
                line += lines;
                i = next;
            }
            b'r' if at(i + 1) == b'"'
                || (at(i + 1) == b'#' && matches!(at(i + 2), b'"' | b'#')) =>
            {
                let start_line = line;
                let mut j = i + 1;
                let mut hashes = 0;
                while at(j) == b'#' {
                    hashes += 1;
                    j += 1;
                }
                j += 1; // the opening quote
                let body = j;
                loop {
                    if j >= b.len() {
                        break;
                    }
                    if b[j] == b'"' && (1..=hashes).all(|k| at(j + k) == b'#') {
                        break;
                    }
                    if b[j] == b'\n' {
                        line += 1;
                    }
                    j += 1;
                }
                let s = String::from_utf8_lossy(&b[body..j.min(b.len())]).into_owned();
                out.push((Tok::Str(s), start_line));
                i = (j + 1 + hashes).min(b.len());
            }
            b'b' if at(i + 1) == b'"' => {
                i += 1;
            }
            b'\'' => {
                // A char literal ('x', '\n', '\u{..}') or a lifetime ('a).
                if at(i + 1) == b'\\' {
                    let mut j = i + 2;
                    while j < b.len() && b[j] != b'\'' && b[j] != b'\n' {
                        j += 1;
                    }
                    i = j + 1;
                } else if at(i + 2) == b'\'' {
                    i += 3;
                } else {
                    // A lifetime, or a multi-byte char literal.
                    let mut j = i + 1;
                    while j < b.len() && (b[j] == b'_' || b[j].is_ascii_alphanumeric()) {
                        j += 1;
                    }
                    if at(j) == b'\'' {
                        j += 1;
                    } else if j == i + 1 {
                        // A non-ASCII char literal: skip to its closing quote.
                        while j < b.len() && b[j] != b'\'' && b[j] != b'\n' {
                            j += 1;
                        }
                        j += 1;
                    }
                    i = j;
                }
            }
            c if c == b'_' || c == b'$' || c.is_ascii_alphabetic() => {
                let start = i;
                i += 1;
                while i < b.len() && (b[i] == b'_' || b[i].is_ascii_alphanumeric()) {
                    i += 1;
                }
                out.push((
                    Tok::Ident(String::from_utf8_lossy(&b[start..i]).into_owned()),
                    line,
                ));
            }
            c if c.is_ascii_digit() => {
                while i < b.len() && (b[i] == b'_' || b[i] == b'.' || b[i].is_ascii_alphanumeric())
                {
                    i += 1;
                }
            }
            c if c.is_ascii_whitespace() => i += 1,
            c if c.is_ascii() => {
                out.push((Tok::Punct(c as char), line));
                i += 1;
            }
            _ => i += 1,
        }
    }
    out
}

/// A string literal's body from just past its opening quote: `(contents,
/// index past the closing quote, newlines inside)`.
fn quoted(b: &[u8], mut i: usize) -> (String, usize, usize) {
    let start = i;
    let mut lines = 0;
    while i < b.len() && b[i] != b'"' {
        if b[i] == b'\\' {
            i += 1;
        }
        if i < b.len() && b[i] == b'\n' {
            lines += 1;
        }
        i += 1;
    }
    let s = String::from_utf8_lossy(&b[start..i.min(b.len())]).into_owned();
    (s, (i + 1).min(b.len()), lines)
}

fn is_punct(t: Option<&(Tok, usize)>, c: char) -> bool {
    matches!(t, Some((Tok::Punct(p), _)) if *p == c)
}

// ── The rule ────────────────────────────────────────────────────────────

/// Check one predicate's tokens (between its outer parentheses); push each
/// name it may not use.
fn check_predicate(toks: &[(Tok, usize)], allow: &Allow, rel: &str, errors: &mut Vec<String>) {
    let mut i = 0;
    while i < toks.len() {
        match &toks[i].0 {
            Tok::Ident(name) if matches!(name.as_str(), "all" | "any" | "not") => {
                i += 1;
            }
            Tok::Ident(name) => {
                let line = toks[i].1;
                let value = if is_punct(toks.get(i + 1), '=') {
                    match toks.get(i + 2) {
                        Some((Tok::Str(v), _)) => Some(v.clone()),
                        _ => Some(String::new()),
                    }
                } else {
                    None
                };
                let ok = match (name.as_str(), &value) {
                    ("feature", Some(v)) => allow.capabilities.iter().any(|c| c == v),
                    ("test", None) => true,
                    (n, None) => allow.capability_cfgs.iter().any(|c| c == n),
                    _ => false,
                };
                if !ok {
                    let shown = match &value {
                        Some(v) => format!("{name} = \"{v}\""),
                        None => name.clone(),
                    };
                    errors.push(format!(
                        "{rel}:{line}: cfg `{shown}` is not a kernel capability; src/kernel may \
                         branch only on features in [package.metadata.fluxor.kernel] \
                         capabilities ({}), the build cfgs in capability_cfgs ({}), and `test`",
                        allow.capabilities.join(", "),
                        allow.capability_cfgs.join(", ")
                    ));
                }
                i += if value.is_some() { 3 } else { 1 };
            }
            _ => i += 1,
        }
    }
}

/// The index of the `)` closing the `(` at `open`, or the end.
fn close_of(toks: &[(Tok, usize)], open: usize) -> usize {
    let mut depth = 0usize;
    for (j, (t, _)) in toks.iter().enumerate().skip(open) {
        match t {
            Tok::Punct('(') | Tok::Punct('[') => depth += 1,
            Tok::Punct(')') | Tok::Punct(']') => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return j;
                }
            }
            _ => {}
        }
    }
    toks.len()
}

/// The end of `cfg_attr`'s predicate: the first `,` at depth one.
fn predicate_end(toks: &[(Tok, usize)], open: usize, close: usize) -> usize {
    let mut depth = 0usize;
    for (j, (t, _)) in toks.iter().enumerate().take(close).skip(open) {
        match t {
            Tok::Punct('(') | Tok::Punct('[') => depth += 1,
            Tok::Punct(')') | Tok::Punct(']') => depth = depth.saturating_sub(1),
            Tok::Punct(',') if depth == 1 => return j,
            _ => {}
        }
    }
    close
}

/// Every violation in one file's source.
pub fn check_source(rel: &str, src: &str, allow: &Allow) -> Vec<String> {
    let toks = tokenize(src);
    let mut errors = Vec::new();
    for i in 0..toks.len() {
        let (t, line) = &toks[i];
        let Tok::Ident(name) = t else { continue };
        match name.as_str() {
            // `cfg(` inside an attribute, or `cfg!(`.
            "cfg" | "cfg_attr" => {
                // An attribute's `cfg`/`cfg_attr` follows `[`, or a `,` inside a
                // `cfg_attr`'s attribute list.
                let prev = toks.get(i.wrapping_sub(1));
                let attr = is_punct(prev, '[') || is_punct(prev, ',');
                let mac = name == "cfg" && is_punct(toks.get(i + 1), '!');
                let open = if mac { i + 2 } else { i + 1 };
                if !(attr || mac) || !is_punct(toks.get(open), '(') {
                    continue;
                }
                let close = close_of(&toks, open);
                let end = if name == "cfg_attr" {
                    predicate_end(&toks, open, close)
                } else {
                    close
                };
                check_predicate(
                    &toks[open + 1..end.min(toks.len())],
                    allow,
                    rel,
                    &mut errors,
                );
            }
            "crate" | "$crate" => {
                if !(is_punct(toks.get(i + 1), ':') && is_punct(toks.get(i + 2), ':')) {
                    continue;
                }
                let mut reached = Vec::new();
                match toks.get(i + 3) {
                    Some((Tok::Ident(n), _)) => reached.push(n.clone()),
                    Some((Tok::Punct('{'), _)) => {
                        // A grouped import: the first segment of each item.
                        let close = close_brace(&toks, i + 3);
                        let mut depth = 0usize;
                        let mut expect = true;
                        for (t, _) in &toks[i + 3..close] {
                            match t {
                                Tok::Punct('{') => {
                                    depth += 1;
                                    expect = depth == 1;
                                }
                                Tok::Punct('}') => depth = depth.saturating_sub(1),
                                Tok::Punct(',') if depth == 1 => expect = true,
                                Tok::Ident(n) if expect && depth == 1 => {
                                    reached.push(n.clone());
                                    expect = false;
                                }
                                _ => {
                                    if depth == 1 {
                                        expect = false;
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
                for seg in reached {
                    if seg == "platform" || seg == "arch" {
                        errors.push(format!(
                            "{rel}:{line}: path `{name}::{seg}` reaches a platform or \
                             architecture from src/kernel; reach the platform through the HAL \
                             tables (kernel::sys::hal), atomics as `crate::atomic`"
                        ));
                    }
                }
            }
            _ => {}
        }
    }
    errors
}

/// The index of the `}` closing the `{` at `open`, or the end.
fn close_brace(toks: &[(Tok, usize)], open: usize) -> usize {
    let mut depth = 0usize;
    for (j, (t, _)) in toks.iter().enumerate().skip(open) {
        match t {
            Tok::Punct('{') => depth += 1,
            Tok::Punct('}') => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return j;
                }
            }
            _ => {}
        }
    }
    toks.len()
}

/// Check `files` (`(path relative to the repo root, source)`) against the
/// allow list in `cargo_toml`. Every violation, in file order.
pub fn check<'a>(
    cargo_toml: &str,
    files: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Vec<String> {
    let allow = match allow_list(cargo_toml) {
        Ok(a) => a,
        Err(e) => return e,
    };
    files
        .into_iter()
        .flat_map(|(rel, src)| check_source(rel, src, &allow))
        .collect()
}

/// The `.rs` files under `dir`, relative to `root`, sorted.
fn rust_files(root: &Path, dir: &Path, out: &mut Vec<String>) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            rust_files(root, &path, out)?;
        } else if path.extension().is_some_and(|e| e == "rs") {
            if let Ok(rel) = path.strip_prefix(root) {
                out.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    Ok(())
}

/// The gate over a project: `Ok(None)` for a project with no `src/kernel`
/// (nothing to hold), `Ok(Some(violations))` otherwise.
pub fn scan(project_root: &Path) -> Result<Option<Vec<String>>, String> {
    let kernel = project_root.join(KERNEL_DIR);
    if !kernel.is_dir() {
        return Ok(None);
    }
    let cargo = std::fs::read_to_string(project_root.join("Cargo.toml"))
        .map_err(|e| format!("Cargo.toml: {e}"))?;
    let mut rels = Vec::new();
    rust_files(project_root, &kernel, &mut rels).map_err(|e| format!("{KERNEL_DIR}: {e}"))?;
    rels.sort();
    let mut sources = Vec::with_capacity(rels.len());
    for rel in &rels {
        let text =
            std::fs::read_to_string(project_root.join(rel)).map_err(|e| format!("{rel}: {e}"))?;
        sources.push(text);
    }
    Ok(Some(check(
        &cargo,
        rels.iter()
            .map(String::as_str)
            .zip(sources.iter().map(String::as_str)),
    )))
}

/// The `fluxor ci` phase body: `Ok` with nothing to hold or no violation.
pub fn run(project_root: &Path) -> Result<(), String> {
    match scan(project_root)? {
        None => Ok(()),
        Some(v) if v.is_empty() => Ok(()),
        Some(v) => Err(format!(
            "{} target branch(es) in {KERNEL_DIR}:\n  {}",
            v.len(),
            v.join("\n  ")
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CARGO: &str = r#"
[package]
name = "k"

[features]
smp = []
kernel-vm = []
rp = []

[package.metadata.fluxor.kernel]
capabilities = ["smp", "kernel-vm"]
capability_cfgs = ["fluxor_planned_tables"]
"#;

    fn errs(src: &str) -> Vec<String> {
        check(CARGO, [("src/kernel/x.rs", src)])
    }

    #[test]
    fn allowed_feature_passes() {
        assert!(errs("#[cfg(feature = \"smp\")]\nfn f() {}").is_empty());
    }

    #[test]
    fn banned_feature_names_file_line_and_cfg() {
        let e = errs("fn a() {}\n#[cfg(feature = \"rp\")]\nfn f() {}");
        assert_eq!(e.len(), 1);
        assert!(
            e[0].starts_with("src/kernel/x.rs:2: cfg `feature = \"rp\"`"),
            "{}",
            e[0]
        );
    }

    #[test]
    fn bare_build_cfg_allowed_or_banned() {
        assert!(errs("#[cfg(not(fluxor_planned_tables))]\nfn f() {}").is_empty());
        let e = errs("#[cfg(fluxor_process)]\nfn f() {}");
        assert_eq!(e.len(), 1);
        assert!(e[0].contains("`fluxor_process`"));
    }

    #[test]
    fn target_arch_and_valued_build_cfg_banned() {
        assert_eq!(
            errs("#[cfg(target_arch = \"aarch64\")]\nfn f() {}").len(),
            1
        );
        assert_eq!(
            errs("#[cfg(fluxor_planned_tables = \"x\")]\nfn f() {}").len(),
            1
        );
        assert_eq!(errs("#[cfg(fluxor_profile = \"mcu\")]\nfn f() {}").len(), 1);
    }

    #[test]
    fn nested_combinators_check_every_leaf() {
        assert!(errs(
            "#[cfg(all(feature = \"smp\", not(any(test, fluxor_planned_tables))))]\nfn f() {}"
        )
        .is_empty());
        let e =
            errs("#[cfg(all(feature = \"smp\", not(any(feature = \"rp\", armv6m))))]\nfn f() {}");
        assert_eq!(e.len(), 2, "{e:?}");
    }

    #[test]
    fn cfg_attr_checks_only_its_predicate() {
        assert!(
            errs("#[cfg_attr(feature = \"smp\", link_section = \".data.x\")]\nfn f() {}")
                .is_empty()
        );
        assert!(errs("#[cfg_attr(test, allow(dead_code))]\nfn f() {}").is_empty());
        let e = errs("#[cfg_attr(feature = \"rp\", link_section = \".data.x\")]\nfn f() {}");
        assert_eq!(e.len(), 1);
    }

    #[test]
    fn nested_cfg_inside_cfg_attr_is_checked() {
        let e = errs("#[cfg_attr(test, cfg(feature = \"rp\"))]\nfn f() {}");
        assert_eq!(e.len(), 1, "{e:?}");
    }

    #[test]
    fn cfg_macro_and_inner_attribute() {
        assert_eq!(errs("const A: bool = cfg!(feature = \"rp\");").len(), 1);
        assert!(errs("const A: bool = cfg!(feature = \"kernel-vm\");").is_empty());
        assert_eq!(errs("#![cfg(target_os = \"none\")]").len(), 1);
    }

    #[test]
    fn comments_and_strings_are_not_code() {
        let src = "//! `cfg(fluxor_process)` and `crate::platform::rp::config`\n\
                   /// #[cfg(feature = \"rp\")] crate::arch::x\n\
                   /* #[cfg(armv6m)] /* nested */ crate::arch */\n\
                   const S: &str = \"#[cfg(feature = \\\"rp\\\")] crate::platform::x\";\n\
                   const R: &str = r#\"cfg!(armv6m) crate::arch\"#;\n\
                   fn f<'a>(c: char) -> bool { c == '\"' || c == '[' }\n";
        assert!(errs(src).is_empty(), "{:?}", errs(src));
    }

    #[test]
    fn multi_line_attribute() {
        let src = "#[cfg(all(\n    feature = \"smp\",\n    target_arch = \"arm\",\n))]\nfn f() {}";
        let e = errs(src);
        assert_eq!(e.len(), 1);
        assert!(e[0].starts_with("src/kernel/x.rs:3:"), "{}", e[0]);
    }

    #[test]
    fn banned_paths() {
        assert_eq!(errs("fn f() { crate::platform::chip::X; }").len(), 1);
        assert_eq!(errs("use crate::arch::atomic::AtomicU32;").len(), 1);
        assert_eq!(
            errs("macro_rules! m { () => { $crate::arch::x() } }").len(),
            1
        );
        assert_eq!(
            errs("use crate::{kernel::x, arch::atomic, platform};").len(),
            2
        );
        assert_eq!(errs("use crate::{kernel::{arch, platform}};").len(), 0);
        assert!(errs("use crate::atomic::{AtomicU32, Ordering};").is_empty());
        assert!(errs("use crate::kernel::sys::hal;").is_empty());
        let e = errs("fn f() {}\nfn g() { crate::platform::x() }");
        assert!(
            e[0].starts_with("src/kernel/x.rs:2: path `crate::platform`"),
            "{}",
            e[0]
        );
    }

    #[test]
    fn missing_metadata_is_an_error() {
        let e = check(
            "[package]\nname = \"k\"\n[features]\nsmp = []\n",
            [("src/kernel/x.rs", "")],
        );
        assert_eq!(e.len(), 1);
        assert!(e[0].contains("[package.metadata.fluxor.kernel]"));
    }

    #[test]
    fn capability_must_be_a_feature() {
        let cargo = "[package]\nname = \"k\"\n[features]\nsmp = []\n\
                     [package.metadata.fluxor.kernel]\ncapabilities = [\"smp\", \"warp\"]\n";
        let e = check(cargo, std::iter::empty());
        assert_eq!(e.len(), 1);
        assert!(e[0].contains("\"warp\""));
    }

    /// The real tree, for a reading of where it stands:
    /// `cargo test --lib target_branch_gate::tests::real_tree -- --ignored --nocapture`.
    #[test]
    #[ignore = "reads the whole tree; run by hand for a reading"]
    fn real_tree() {
        // `FLUXOR_GATE_ROOT` scans another checkout of the tree.
        let root = std::env::var_os("FLUXOR_GATE_ROOT")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join(".."));
        let v = scan(&root).expect("scan").expect("src/kernel");
        let mut per: std::collections::BTreeMap<String, usize> = Default::default();
        for e in &v {
            let file = e.split(':').next().unwrap_or("").to_string();
            *per.entry(file).or_default() += 1;
        }
        for (f, n) in &per {
            eprintln!("{n:5} {f}");
        }
        eprintln!("{} total", v.len());
    }
}
