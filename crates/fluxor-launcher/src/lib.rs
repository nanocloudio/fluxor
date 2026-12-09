//! What the launcher decides before it execs: where the store is, which
//! index digests name a blob, and a descriptor of the CLI blob the kernel
//! will execute.

use std::ffi::OsString;
use std::fs::File;
use std::io::{Seek, SeekFrom};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

mod hosts;

/// The store root, by the rule the CLI's `oci_store::store_root` applies:
/// `$FLUXOR_STORE`, else `$XDG_DATA_HOME/fluxor/store`, else
/// `$HOME/.local/share/fluxor/store`. An empty `$FLUXOR_STORE` or
/// `$XDG_DATA_HOME` counts as unset; with none of the three set there is no
/// root.
pub fn store_root_from(
    fluxor_store: Option<OsString>,
    xdg_data_home: Option<OsString>,
    home: Option<OsString>,
) -> Option<PathBuf> {
    if let Some(v) = fluxor_store.filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(v));
    }
    if let Some(xdg) = xdg_data_home.filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(xdg).join("fluxor").join("store"));
    }
    home.map(|h| PathBuf::from(h).join(".local/share/fluxor/store"))
}

/// The 64-hex body of a `sha256:` digest, or `None`: a digest read from the
/// index becomes a path under `blobs/sha256/`, so nothing else may.
pub fn digest_hex(d: &str) -> Option<&str> {
    d.strip_prefix("sha256:")
        .filter(|h| h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

/// Return a descriptor the kernel may execute.
///
/// OCI runtime blobs are executable in a live store, but a portable store can
/// cross an archive or filesystem that does not preserve Unix mode bits.  The
/// blob remains content-addressed; only its missing execution metadata needs
/// reconstructing.  Keep the store read-only and stage those bytes in an
/// anonymous file rather than mutating shared store state.
pub fn executable_file(file: File) -> std::io::Result<File> {
    if file.metadata()?.permissions().mode() & 0o111 != 0 {
        return Ok(file);
    }

    let mut staged = hosts::anonymous_file()?;
    std::io::copy(&mut &file, &mut staged)?;
    staged.set_permissions(std::fs::Permissions::from_mode(0o700))?;
    staged.seek(SeekFrom::Start(0))?;
    Ok(staged)
}

/// Set to `0` to keep the launcher (and the CLI's own check) from handing
/// off to a fluxor checkout's CLI: inside the tree, the store's CLI runs.
pub const ENV_TREE_CLI: &str = "FLUXOR_TREE_CLI";

/// Set by a handoff on the process it execs, to the root of the tree whose
/// CLI that process is. A process that finds the same root does not build
/// it again.
pub const ENV_TREE_CLI_HANDOFF: &str = "FLUXOR_TREE_CLI_HANDOFF";

/// The fluxor checkout `start` lies in: the nearest directory at or above it
/// that is the tree building the CLI ([`is_cli_tree`]). Project discovery
/// walks up from the working directory the same way; this walk keeps going
/// past a project nested inside the checkout, because its CLI is still the
/// checkout's.
pub fn cli_tree_root(start: &Path) -> Option<PathBuf> {
    let mut dir = start.to_path_buf();
    loop {
        if is_cli_tree(&dir) {
            return Some(dir);
        }
        if !dir.pop() {
            return None;
        }
    }
}

/// Whether `dir` is a project root (`fluxor.toml`) whose `tools/Cargo.toml`
/// is the `fluxor-tools` package: the tree the CLI is built from.
pub fn is_cli_tree(dir: &Path) -> bool {
    dir.join("fluxor.toml").is_file()
        && std::fs::read_to_string(dir.join("tools/Cargo.toml"))
            .is_ok_and(|text| package_name(&text).as_deref() == Some("fluxor-tools"))
}

/// `[package] name` of a cargo manifest, read line by line: the launcher
/// carries no TOML parser, and the key it needs is a plain string.
fn package_name(manifest: &str) -> Option<String> {
    let mut in_package = false;
    for line in manifest.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_package = line == "[package]";
            continue;
        }
        if !in_package {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if key.trim() == "name" {
            let value = value.split('#').next().unwrap_or_default().trim();
            return Some(value.trim_matches('"').to_string());
        }
    }
    None
}

/// The CLI a tree builds for `host`, at the path cargo writes it.
pub fn tree_cli_path(root: &Path, host: &str) -> PathBuf {
    root.join("target")
        .join(host)
        .join("release")
        .join("fluxor")
}

/// The host triple, from `rustc -vV`'s `host:` line.
pub fn host_triple_from(rustc_vv: &str) -> Option<String> {
    rustc_vv
        .lines()
        .find_map(|l| l.strip_prefix("host: "))
        .map(|h| h.trim().to_string())
        .filter(|h| !h.is_empty())
}

/// Set to `0` to run the store's `:latest` CLI inside a project whose
/// `fluxor.lock` pins another.
pub const ENV_PINNED_CLI: &str = "FLUXOR_PINNED_CLI";

/// The project root override the CLI honours, honoured here the same way.
pub const ENV_PROJECT_ROOT: &str = "FLUXOR_PROJECT_ROOT";

/// The project `start` lies in, by the CLI's discovery rule: `$FLUXOR_PROJECT_ROOT`
/// when it names a directory, else the nearest directory at or above `start`
/// holding a `fluxor.toml`, a `.fluxor` marker, or both `targets/` and
/// `stacks/`.
pub fn project_root(start: &Path, env_root: Option<OsString>) -> Option<PathBuf> {
    if let Some(root) = env_root.map(PathBuf::from).filter(|p| p.is_dir()) {
        return Some(root);
    }
    let mut dir = start.to_path_buf();
    loop {
        if dir.join("fluxor.toml").is_file()
            || dir.join(".fluxor").is_file()
            || (dir.join("targets").is_dir() && dir.join("stacks").is_dir())
        {
            return Some(dir);
        }
        if !dir.pop() {
            return None;
        }
    }
}

/// The manifest digest of the CLI a `fluxor.lock` pins for `triple`: its
/// `[[artifact]]` of kind `runtime`, name `fluxor` and that target. The lock
/// is generated as flat `key = "value"` lines under `[[artifact]]` headers,
/// and the launcher carries no TOML parser, so it reads those lines.
pub fn pinned_cli(lock: &str, triple: &str) -> Option<String> {
    let mut found = None;
    let mut record: Option<Vec<(String, String)>> = None;
    let mut close = |record: Option<Vec<(String, String)>>| {
        let Some(fields) = record else { return };
        let get = |k: &str| {
            fields
                .iter()
                .find(|(key, _)| key == k)
                .map(|(_, v)| v.as_str())
        };
        if get("kind") == Some("runtime")
            && get("name") == Some("fluxor")
            && get("target") == Some(triple)
        {
            if let Some(d) = get("digest").filter(|d| digest_hex(d).is_some()) {
                found = Some(d.to_string());
            }
        }
    };
    for line in lock.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            close(record.take());
            if line == "[[artifact]]" {
                record = Some(Vec::new());
            }
            continue;
        }
        let Some(fields) = record.as_mut() else {
            continue;
        };
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim();
        if let Some(v) = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
            fields.push((key.trim().to_string(), v.to_string()));
        }
    }
    close(record.take());
    found
}

/// The subcommand an argument list names: the first argument after argv[0]
/// that is not a flag (the CLI's one global flag, `-v`, takes no value).
pub fn subcommand(args: &[OsString]) -> Option<&OsString> {
    args.iter()
        .skip(1)
        .find(|a| !a.as_encoded_bytes().starts_with(b"-"))
}

/// The applet registry, by the CLI's rule: `$FLUXOR_APPLETS`, else
/// `$XDG_DATA_HOME/fluxor/applets.toml`, else
/// `~/.local/share/fluxor/applets.toml`. Empty values count as unset.
pub fn applet_registry_path(
    applets: Option<OsString>,
    xdg_data_home: Option<OsString>,
    home: Option<OsString>,
) -> PathBuf {
    let set = |v: Option<OsString>| v.filter(|v| !v.is_empty()).map(PathBuf::from);
    if let Some(p) = set(applets) {
        return p;
    }
    if let Some(xdg) = set(xdg_data_home) {
        return xdg.join("fluxor").join("applets.toml");
    }
    if let Some(home) = set(home) {
        return home.join(".local/share/fluxor/applets.toml");
    }
    PathBuf::from("applets.toml")
}

/// The applet a launch runs: argv[0]'s name when it is an applet link (not
/// `fluxor`), else the `<NAME>` of `fluxor exec <NAME>`, past the flags
/// `exec` takes (`--ca` and `--identity` carry a value) and before `--`.
pub fn applet_name(args: &[OsString]) -> Option<OsString> {
    let stem = Path::new(args.first()?).file_stem()?;
    if stem != "fluxor" {
        return Some(stem.to_os_string());
    }
    let exec = args.iter().position(|a| Some(a) == subcommand(args))?;
    if args[exec] != "exec" {
        return None;
    }
    let mut rest = args[exec + 1..].iter();
    while let Some(a) = rest.next() {
        let bytes = a.as_encoded_bytes();
        if bytes == b"--" {
            return None;
        }
        if bytes == b"--ca" || bytes == b"--identity" {
            rest.next();
        } else if !bytes.starts_with(b"-") {
            return Some(a.clone());
        }
    }
    None
}

/// The project an installed applet launches for, from the registry's text:
/// the `project` its entry records, else the project its `package` lies in
/// ([`project_root`], never the variable). The CLI writes each entry as one
/// `name = { key = "value", … }` line with the values in Rust's string
/// quoting, and the launcher carries no TOML parser, so it reads that line.
pub fn applet_project(registry: &str, name: &str) -> Option<PathBuf> {
    let fields = registry.lines().find_map(|line| {
        let (key, rest) = line.split_once('=')?;
        (key.trim() == name).then(|| inline_strings(rest.trim()))?
    })?;
    let get = |k: &str| fields.iter().find(|(key, _)| key == k).map(|(_, v)| v);
    if let Some(project) = get("project") {
        return Some(PathBuf::from(project));
    }
    project_root(Path::new(get("package")?), None)
}

/// The `key = "value"` pairs of an inline table, `None` when it is not one.
fn inline_strings(table: &str) -> Option<Vec<(String, String)>> {
    let mut rest = table.strip_prefix('{')?.trim_start();
    let mut out = Vec::new();
    while !rest.starts_with('}') {
        let (key, after) = rest.split_once('=')?;
        let (value, after) = quoted(after.trim_start())?;
        out.push((key.trim().to_string(), value));
        rest = after.trim_start();
        rest = rest.strip_prefix(',').unwrap_or(rest).trim_start();
        if rest.is_empty() {
            return None;
        }
    }
    Some(out)
}

/// A string in Rust's quoting at the start of `s`, and what follows it.
fn quoted(s: &str) -> Option<(String, &str)> {
    let body = s.strip_prefix('"')?;
    let mut chars = body.char_indices();
    let mut out = String::new();
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return Some((out, &body[i + 1..])),
            '\\' => out.push(match chars.next()?.1 {
                'n' => '\n',
                't' => '\t',
                'r' => '\r',
                '0' => '\0',
                'u' => {
                    let (_, '{') = chars.next()? else {
                        return None;
                    };
                    let mut code = 0u32;
                    loop {
                        let d = chars.next()?.1;
                        if d == '}' {
                            break;
                        }
                        code = code.checked_mul(16)?.checked_add(d.to_digit(16)?)?;
                    }
                    char::from_u32(code)?
                }
                other => other,
            }),
            c => out.push(c),
        }
    }
    None
}

/// Whether a launch runs the store's `:latest` CLI even inside a project
/// that pins one: `update` and `sync` are the verbs that move a project's
/// pins to upstream's newest state (`sync` for the artifacts of workspace
/// members), so the CLI that writes them is the newest one, the one those
/// pins then name. Every other verb runs on the surface the project pins.
pub fn runs_latest(subcommand: Option<&OsString>) -> bool {
    subcommand.is_some_and(|s| s == "update" || s == "sync")
}
