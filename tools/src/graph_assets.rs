//! A graph's `assets:`: the files it declares, the ones it builds at build
//! time through a bound stack, and the `${asset:<name>}` placeholder its
//! module params name one by.
//!
//! An entry is a path (`- some/file.png`, or `{ path: …, name: … }`), or a
//! build step: `{ name: <n>, build: "@<bound>", from: <path>, params: {…} }`.
//! A build step composes a graph for the build host (the process host the
//! tools run on) around the stack the project binds to `<bound>`
//! ([`build_step_graph`]), runs it on the project's runtime for that host
//! with `input` set to the absolute path of `from` and its `params` beside
//! it (a `${asset:<name>}` there names an asset declared earlier, and
//! resolves to its file), and keeps what it writes
//! to `output` as the asset's file, `target/assets/<n>` under the project.
//! From there a built asset is a file like any other: a wasm bundle bakes it
//! into its `fluxor.assets` section.
//!
//! A build step whose `from:` is a list (a list param, `from:
//! ${param:fonts}`, or a literal sequence) builds one asset per element, in
//! order, each its own step: element `i` of list `<n>` is the asset
//! `<n>.<i>`. The list's name names them all: `${asset:<n>}` resolves to
//! each element's value joined by `,`, and to `""` when the list is empty.
//! A module reads such a value with `fluxor_rt::asset::each`. An element is
//! named through its list, never on its own: how many there are is the
//! run's choice. A path entry whose `path:` is a list is one the same way.
//!
//! `${asset:<name>}` resolves by the graph's target family: `asset://<name>`
//! on wasm (out of the bundle) and on a process host (the file the node
//! image's asset table names, [`ASSET_FILES_KEY`]), and on a family whose
//! node image carries programs (rp2, bcm, uefi) a program of the module
//! instance whose param names it, `program:<slot>`. Resolving it never runs
//! a build step, so a check renders the path a build would write.
//!
//! A blob param takes a build step as its value
//! ([`fluxor_tools::build_step`]): the same step, its output put in the
//! graph as the param's bytes ([`build_params`]) rather than kept as a file.
//!
//! The interface a build-step stack meets is documented in
//! `docs/architecture/stacks.md` (Build-time assets).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use serde_json::{json, Value};

use crate::build_step::{self, absolute};
use crate::data;
use crate::error::{Error, Result};
use crate::module_resolver::ModuleResolver;

/// The graph key that declares assets.
pub const ASSETS_KEY: &str = "assets";

/// The placeholder a value names an asset by: `${asset:<name>}`.
const PLACEHOLDER: &str = "${asset:";

/// The alias a build step's stack is included as in its graph.
const STEP_ALIAS: &str = "build";

/// Where a declared asset's bytes come from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    /// A file, absolute.
    File(PathBuf),
    /// Built at build time by the stack bound to `binding`, from `from`
    /// (absolute; a file or a directory, or `${asset:<name>}`, an earlier
    /// asset's file), given `params` beside `input`, its bytes the stack's
    /// export `output`, within `timeout_s` seconds of wall clock (`None`:
    /// the stack's own bound, else [`DEFAULT_STEP_TIMEOUT_S`]). The bound is
    /// not part of the step's cache key: it changes when the step may run,
    /// never what it builds.
    Build {
        binding: String,
        from: PathBuf,
        params: BTreeMap<String, Value>,
        output: String,
        timeout_s: Option<u32>,
    },
}

/// The wall-clock bound a build step runs under when neither the asset nor
/// its stack states one, seconds.
pub const DEFAULT_STEP_TIMEOUT_S: u32 = 600;

/// One asset: an `assets:` entry, or one element of a list entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asset {
    pub name: String,
    pub source: Source,
    /// The list entry this asset is an element of, by the list's name.
    pub list: Option<String>,
}

/// The assets a graph declares, and the names of its list entries.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Declared {
    /// Every asset, a list's elements in place of the list, in order.
    pub assets: Vec<Asset>,
    /// Every list entry's name, an empty list's included.
    pub lists: BTreeSet<String>,
    /// What each published output an entry names requires, by asset.
    pub pinned_requires: BTreeMap<String, Vec<String>>,
}

/// Why a name finds no asset.
enum Missing {
    /// No asset and no list has the name.
    Undeclared,
    /// It is an element of the list named.
    Element(String),
}

impl Declared {
    /// The assets `name` stands for, by index: a list's elements in order
    /// (none for an empty list), or the one asset.
    fn lookup(&self, name: &str) -> std::result::Result<Vec<usize>, Missing> {
        if self.lists.contains(name) {
            return Ok(self
                .assets
                .iter()
                .enumerate()
                .filter(|(_, a)| a.list.as_deref() == Some(name))
                .map(|(i, _)| i)
                .collect());
        }
        match self.assets.iter().position(|a| a.name == name) {
            Some(i) => match &self.assets[i].list {
                Some(list) => Err(Missing::Element(list.clone())),
                None => Ok(vec![i]),
            },
            None => Err(Missing::Undeclared),
        }
    }

    /// Whether `name` names a list entry.
    fn is_list(&self, name: &str) -> bool {
        self.lists.contains(name)
    }
}

/// A refusal for a `${asset:<name>}` that names an element of a list.
fn element_refusal(name: &str, list: &str) -> String {
    format!(
        "`{PLACEHOLDER}{name}}}` names one element of list '{list}'; how many elements a list \
         has is the run's choice, so its elements are named together, `{PLACEHOLDER}{list}}}`"
    )
}

/// `items` joined by `,` for a list's value, refused when one holds a `,`,
/// which would split it in two.
fn join_list(list: &str, items: &[String]) -> std::result::Result<String, String> {
    if let Some(bad) = items.iter().find(|i| i.contains(',')) {
        return Err(format!(
            "list asset '{list}': {bad:?} holds a `,`, and a list's value is its elements \
             joined by `,`"
        ));
    }
    Ok(items.join(","))
}

/// What builds an asset, as a key: a digest of the bound stack, `from:`, and
/// its params with every `${asset:}` resolved to the file it names. Two
/// graphs that build one name from different inputs have different keys, so
/// each keeps its own bytes; the same inputs share one output.
fn inputs_key(binding: &str, from: &Path, params: &BTreeMap<String, Value>) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(binding.as_bytes());
    h.update([0]);
    h.update(from.display().to_string().as_bytes());
    h.update([0]);
    // A BTreeMap serialises in key order: one text per params set.
    h.update(serde_json::to_string(params).unwrap_or_default().as_bytes());
    h.finalize()[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Where this process writes the assets it builds when not under its
/// project: a package launch's own directory ([`set_assets_root`]).
static ASSETS_ROOT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// Build every asset this process builds under `dir` instead of the
/// project's `target/assets/`: a package launch composes in its own
/// directory, so concurrent launches never share an output and the
/// installing project's tree is never written. Set once, before any graph
/// is read.
pub fn set_assets_root(dir: &Path) {
    let _ = ASSETS_ROOT.set(dir.to_path_buf());
}

/// The directory built assets go under: [`set_assets_root`]'s, else the
/// project's `target/assets/`.
fn assets_root(project_root: &Path) -> PathBuf {
    ASSETS_ROOT
        .get()
        .cloned()
        .unwrap_or_else(|| project_root.join("target/assets"))
}

/// Where a built asset's bytes land: `target/assets/<key>/<name>`, `<key>`
/// its [`inputs_key`].
pub fn output_path(project_root: &Path, key: &str, name: &str) -> PathBuf {
    assets_root(project_root).join(key).join(name)
}

/// Where a built asset's build-step graph and its image are written:
/// `target/assets/.build/<key>/<name>/`, beside the outputs and never one of
/// them.
pub fn work_dir(project_root: &Path, key: &str, name: &str) -> PathBuf {
    assets_root(project_root)
        .join(".build")
        .join(key)
        .join(name)
}

/// The per-user cache of built assets, keyed by content: a step whose
/// inputs have not changed is not run again.
///
/// A step's key is SHA-256 over its composed image (which holds the bound
/// stack as resolved, its modules and pins, and every param), the runtime
/// that runs it, the content of its `from`, and the keys of the assets its
/// params name. The cache holds one file per key under
/// `$XDG_CACHE_HOME/fluxor/assets/` (else `~/.cache/fluxor/assets/`), and
/// beside it `<key>.deps`: every file the step read (the runtime's
/// `--depfile`) with its digest, so a file a param names by path is part of
/// what the entry stands for. An entry is used only while each of those
/// files still has its digest; one without its `.deps` is not used.
pub mod cache {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, OnceLock};

    use sha2::{Digest, Sha256};

    /// The environment variable that chooses how a build uses the cache:
    /// `use` (the default), `refresh` (run every step and replace its
    /// entry) or `verify` (run every step and refuse one whose bytes differ
    /// from its entry). `fluxor ci` runs with `verify`.
    pub const MODE_ENV: &str = crate::ci::ASSET_CACHE_ENV;

    /// The bytes the cache keeps before the least recently used entries
    /// go.
    pub const LIMIT_BYTES: u64 = 2 << 30;

    /// How a build uses the cache.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Mode {
        Use,
        Refresh,
        Verify,
    }

    /// The mode [`MODE_ENV`] names.
    pub fn mode() -> Result<Mode, String> {
        match std::env::var(MODE_ENV).as_deref() {
            Err(_) | Ok("") | Ok("use") => Ok(Mode::Use),
            Ok("refresh") => Ok(Mode::Refresh),
            Ok("verify") => Ok(Mode::Verify),
            Ok(other) => Err(format!(
                "{MODE_ENV}={other}: the asset cache mode is `use`, `refresh` or `verify`"
            )),
        }
    }

    /// The cache directory, or `None` where there is no home to put it in.
    pub fn root() -> Option<PathBuf> {
        if let Some(x) = std::env::var_os("XDG_CACHE_HOME").filter(|v| !v.is_empty()) {
            return Some(PathBuf::from(x).join("fluxor/assets"));
        }
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(|h| PathBuf::from(h).join(".cache/fluxor/assets"))
    }

    fn hex(d: &[u8]) -> String {
        d.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// SHA-256 of a file's bytes.
    pub fn file_digest(path: &Path) -> std::io::Result<[u8; 32]> {
        use std::io::Read;
        let mut h = Sha256::new();
        let mut f = std::fs::File::open(path)?;
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
        }
        Ok(h.finalize().into())
    }

    /// A runtime binary's digest, read once per process: one build runs
    /// many steps on the same runtime.
    pub fn runtime_digest(path: &Path) -> std::io::Result<[u8; 32]> {
        static SEEN: OnceLock<Mutex<BTreeMap<PathBuf, [u8; 32]>>> = OnceLock::new();
        let seen = SEEN.get_or_init(|| Mutex::new(BTreeMap::new()));
        if let Some(d) = seen.lock().ok().and_then(|m| m.get(path).copied()) {
            return Ok(d);
        }
        let d = file_digest(path)?;
        if let Ok(mut m) = seen.lock() {
            m.insert(path.to_path_buf(), d);
        }
        Ok(d)
    }

    /// The content digest of a `from`: a file's bytes, or a directory's
    /// tree. A tree is every entry below it in byte order of its relative
    /// path, each `(path, kind, executable bit, content digest)` for a file
    /// and `(path, kind)` for a directory; times and owners are not read. A
    /// symbolic link is refused: its target is not part of the tree.
    pub fn source_digest(path: &Path) -> Result<[u8; 32], String> {
        let meta =
            std::fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "{}: a symbolic link is not a source",
                path.display()
            ));
        }
        if meta.is_file() {
            return file_digest(path).map_err(|e| format!("{}: {e}", path.display()));
        }
        let mut entries: Vec<(Vec<u8>, PathBuf)> = Vec::new();
        collect(path, path, &mut entries)?;
        entries.sort();
        let mut h = Sha256::new();
        h.update(b"fluxor.asset.tree\0");
        for (rel, abs) in entries {
            let m =
                std::fs::symlink_metadata(&abs).map_err(|e| format!("{}: {e}", abs.display()))?;
            h.update((rel.len() as u64).to_le_bytes());
            h.update(&rel);
            if m.is_dir() {
                h.update(b"d");
            } else {
                use std::os::unix::fs::PermissionsExt;
                h.update(if m.permissions().mode() & 0o111 != 0 {
                    b"x"
                } else {
                    b"f"
                });
                h.update(file_digest(&abs).map_err(|e| format!("{}: {e}", abs.display()))?);
            }
        }
        Ok(h.finalize().into())
    }

    fn collect(root: &Path, dir: &Path, out: &mut Vec<(Vec<u8>, PathBuf)>) -> Result<(), String> {
        let read = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        for entry in read {
            let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
            let p = entry.path();
            let ft = entry
                .file_type()
                .map_err(|e| format!("{}: {e}", p.display()))?;
            if ft.is_symlink() {
                return Err(format!(
                    "{}: a symbolic link is not part of a source tree",
                    p.display()
                ));
            }
            let rel = p
                .strip_prefix(root)
                .map_err(|e| e.to_string())?
                .as_os_str()
                .as_encoded_bytes()
                .to_vec();
            out.push((rel, p.clone()));
            if ft.is_dir() {
                collect(root, &p, out)?;
            }
        }
        Ok(())
    }

    pub use crate::build_step::step_key;

    /// The entry for `key` in `dir`.
    pub fn entry(dir: &Path, key: &[u8; 32]) -> PathBuf {
        dir.join(hex(key))
    }

    /// The suffix of an entry's list of the files its step read.
    pub const DEPS_SUFFIX: &str = ".deps";

    fn deps_of(entry: &Path) -> PathBuf {
        let mut p = entry.as_os_str().to_owned();
        p.push(DEPS_SUFFIX);
        PathBuf::from(p)
    }

    /// The files a step read, each with its digest now, from a depfile
    /// (absolute paths, each ended by a NUL), in byte order and once each.
    /// A file gone since is refused: the step read something it no longer
    /// can.
    pub fn read_deps(depfile: &Path) -> Result<Vec<(PathBuf, [u8; 32])>, String> {
        use std::os::unix::ffi::OsStrExt;
        let raw = match std::fs::read(depfile) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(format!("{}: {e}", depfile.display())),
        };
        let paths: std::collections::BTreeSet<&[u8]> =
            raw.split(|&b| b == 0).filter(|p| !p.is_empty()).collect();
        paths
            .into_iter()
            .map(|p| {
                let path = PathBuf::from(std::ffi::OsStr::from_bytes(p));
                let d = file_digest(&path).map_err(|e| format!("{}: {e}", path.display()))?;
                Ok((path, d))
            })
            .collect()
    }

    /// Whether every file of an entry's `.deps` still has its digest.
    fn deps_hold(entry: &Path) -> bool {
        use std::os::unix::ffi::OsStrExt;
        let Ok(raw) = std::fs::read(deps_of(entry)) else {
            return false;
        };
        let mut fields = raw.split(|&b| b == 0);
        loop {
            let Some(digest) = fields.next().filter(|d| !d.is_empty()) else {
                return true;
            };
            let Some(path) = fields.next() else {
                return false;
            };
            let now = file_digest(Path::new(std::ffi::OsStr::from_bytes(path)));
            if now.map(|d| hex(&d).into_bytes()).ok().as_deref() != Some(digest) {
                return false;
            }
        }
    }

    /// The cached bytes for `key`, marking the entry used; `None` when there
    /// is none or a file its step read has changed.
    pub fn get(dir: &Path, key: &[u8; 32]) -> Option<Vec<u8>> {
        let p = entry(dir, key);
        if !deps_hold(&p) {
            return None;
        }
        let bytes = std::fs::read(&p).ok()?;
        if let Ok(f) = std::fs::File::options().write(true).open(&p) {
            let _ = f.set_modified(std::time::SystemTime::now());
        }
        Some(bytes)
    }

    /// Keep `bytes` as the entry for `key`, with `deps` (the files its step
    /// read and their digests), each written whole by rename, the list
    /// first; then drop the least recently used entries past `limit` bytes.
    pub fn put(
        dir: &Path,
        key: &[u8; 32],
        bytes: &[u8],
        deps: &[(PathBuf, [u8; 32])],
        limit: u64,
    ) -> Result<(), String> {
        use std::os::unix::ffi::OsStrExt;
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let mut list = Vec::new();
        for (path, d) in deps {
            list.extend_from_slice(hex(d).as_bytes());
            list.push(0);
            list.extend_from_slice(path.as_os_str().as_bytes());
            list.push(0);
        }
        let at = entry(dir, key);
        crate::store_sync::write_file_atomic(&deps_of(&at), &list, false)
            .map_err(|e| e.to_string())?;
        crate::store_sync::write_file_atomic(&at, bytes, false).map_err(|e| e.to_string())?;
        evict(dir, limit).map_err(|e| format!("{}: {e}", dir.display()))
    }

    fn evict(dir: &Path, limit: u64) -> std::io::Result<()> {
        let mut entries: Vec<(std::time::SystemTime, u64, PathBuf)> = Vec::new();
        for e in std::fs::read_dir(dir)?.flatten() {
            let Ok(m) = e.metadata() else { continue };
            // Only entries: a write in progress is a dot-file, and an
            // entry's `.deps` goes with it.
            let name = e.file_name().to_string_lossy().into_owned();
            if !m.is_file() || name.starts_with('.') || name.ends_with(DEPS_SUFFIX) {
                continue;
            }
            entries.push((m.modified()?, m.len(), e.path()));
        }
        let mut total: u64 = entries.iter().map(|e| e.1).sum();
        entries.sort();
        for (_, len, path) in entries {
            if total <= limit {
                break;
            }
            if std::fs::remove_file(&path).is_ok() {
                let _ = std::fs::remove_file(deps_of(&path));
                total -= len;
            }
        }
        Ok(())
    }
}

/// A step's `from`: the file of the earlier asset it names
/// (`${asset:<name>}`) through `file`, the pinned bytes of a published
/// output it names (`@<project>/<name>:<version>`), else the path as
/// written.
fn step_from(
    from: &Path,
    file: &dyn Fn(&str) -> std::result::Result<String, String>,
    project_root: &Path,
) -> std::result::Result<PathBuf, String> {
    let text = from.to_str().unwrap_or_default();
    if let Some(name) = build_step::from_asset(text) {
        return Ok(PathBuf::from(file(name)?));
    }
    match data::reference(text) {
        Some(r) => Ok(data::pinned(project_root, &r?)?.file),
        None => Ok(from.to_path_buf()),
    }
}

/// A build step's params with each `${asset:<name>}` resolved through
/// `file`.
fn step_params(
    params: &BTreeMap<String, Value>,
    file: &dyn Fn(&str) -> std::result::Result<String, String>,
) -> std::result::Result<BTreeMap<String, Value>, String> {
    params
        .iter()
        .map(|(k, v)| Ok((k.clone(), substitute(v, file)?)))
        .collect()
}

/// What `${asset:<name>}` in a build step's params resolves to: the file of
/// the asset declared earlier, or a list's element files joined by `,`.
/// `files` holds the files of the assets before the step.
fn file_value(
    declared: &Declared,
    files: &[PathBuf],
    name: &str,
) -> std::result::Result<String, String> {
    let earlier = Declared {
        assets: declared.assets[..files.len()].to_vec(),
        lists: declared.lists.clone(),
        pinned_requires: BTreeMap::new(),
    };
    match earlier.lookup(name) {
        Ok(at) if declared.is_list(name) => join_list(
            name,
            &at.iter()
                .map(|&i| files[i].display().to_string())
                .collect::<Vec<_>>(),
        ),
        Ok(at) => Ok(at
            .first()
            .map(|&i| files[i].display().to_string())
            .unwrap_or_default()),
        Err(Missing::Element(list)) => Err(element_refusal(name, &list)),
        Err(Missing::Undeclared) => Err(format!(
            "`{PLACEHOLDER}{name}}}` names no asset declared before the step"
        )),
    }
}

/// The file that holds each asset's bytes, in declaration order: a path
/// entry's own file, a built one's [`output_path`]. A build step's params
/// name only assets declared before it ([`parse`] holds them to that), so
/// their files are known when its key is taken.
pub fn asset_files(declared: &Declared, project_root: &Path) -> Result<Vec<PathBuf>> {
    let mut files: Vec<PathBuf> = Vec::with_capacity(declared.assets.len());
    for asset in &declared.assets {
        let file = match &asset.source {
            Source::File(p) => p.clone(),
            Source::Build {
                binding,
                from,
                params,
                ..
            } => {
                let earlier = |name: &str| file_value(declared, &files, name);
                let params = step_params(params, &earlier).map_err(|e| {
                    Error::Config(format!("asset '{}': `params:`: {e}", asset.name))
                })?;
                let from = step_from(from, &earlier, project_root)
                    .map_err(|e| Error::Config(format!("asset '{}': `from:`: {e}", asset.name)))?;
                output_path(
                    project_root,
                    &inputs_key(binding, &from, &params),
                    &asset.name,
                )
            }
        };
        files.push(file);
    }
    Ok(files)
}

/// Whether `name` is the name element `<list>.<i>` of list `list` would
/// take, for some `i`.
fn is_element_name(name: &str, list: &str) -> bool {
    name.strip_prefix(list)
        .and_then(|rest| rest.strip_prefix('.'))
        .is_some_and(|i| !i.is_empty() && i.bytes().all(|b| b.is_ascii_digit()))
}

/// The assets `config` (the graph read from `graph`) declares, a list
/// entry's elements in its place. A relative `path:` or `from:` is relative
/// to the graph's directory.
pub fn parse(config: &Value, graph: &Path) -> Result<Vec<Asset>> {
    Ok(declared(config, graph)?.assets)
}

/// The assets `config` (the graph read from `graph`) declares, and its list
/// entries' names.
pub fn declared(config: &Value, graph: &Path) -> Result<Declared> {
    let Some(entries) = config.get(ASSETS_KEY) else {
        return Ok(Declared::default());
    };
    let entries = entries.as_array().ok_or_else(|| {
        Error::Config(format!(
            "graph `{}`: `assets:` must be a list",
            graph.display()
        ))
    })?;
    let base = absolute(crate::stack::graph_dir(graph));
    let project_root = crate::project::root_for_config(graph);
    let mut out = Declared::default();
    // Each entry's name, for the refusals that span entries.
    let mut names: Vec<(usize, String, bool)> = Vec::with_capacity(entries.len());
    for (i, entry) in entries.iter().enumerate() {
        let at =
            |why: String| Error::Config(format!("graph `{}`: assets[{i}]: {why}", graph.display()));
        let (name, list, assets) = parse_entry(entry, &base, &project_root).map_err(at)?;
        build_step::check_asset_name(&name).map_err(at)?;
        if names.iter().any(|(_, n, _)| *n == name) {
            return Err(at(format!("asset '{name}' is declared twice")));
        }
        for asset in &assets {
            build_step::check_asset_name(&asset.name).map_err(at)?;
            let Source::Build { params, from, .. } = &asset.source else {
                continue;
            };
            if let Some(named) = from.to_str().and_then(build_step::from_asset) {
                if out.is_list(named) {
                    return Err(at(format!(
                        "`from:` names list '{named}'; a step builds from one asset's file"
                    )));
                }
                match out.lookup(named) {
                    Ok(_) => {}
                    Err(Missing::Element(list)) => {
                        return Err(at(format!("`from:`: {}", element_refusal(named, &list))))
                    }
                    Err(Missing::Undeclared) => {
                        return Err(at(format!(
                            "`from:` names `{PLACEHOLDER}{named}}}`, which is not an asset \
                             declared before '{name}' — a step builds from assets declared \
                             earlier in `assets:`, which build first"
                        )))
                    }
                }
            }
            for (key, value) in params {
                if let Some(list) = list_in_text(value, &|n| out.is_list(n)) {
                    return Err(at(list_in_text_refusal(&format!("`params: {key}`"), &list)));
                }
                for named in placeholders(value).map_err(at)? {
                    match out.lookup(&named) {
                        Ok(_) => {}
                        Err(Missing::Element(list)) => {
                            return Err(at(format!(
                                "`params:`: {}",
                                element_refusal(&named, &list)
                            )))
                        }
                        Err(Missing::Undeclared) => {
                            return Err(at(format!(
                                "`params:` names `{PLACEHOLDER}{named}}}`, which is not an \
                                 asset declared before '{name}' — a build step's params name \
                                 assets declared earlier in `assets:`, which build first"
                            )))
                        }
                    }
                }
            }
        }
        if list {
            out.lists.insert(name.clone());
        }
        let pinned = entry
            .get("build")
            .is_none()
            .then(|| {
                entry
                    .get("from")
                    .and_then(Value::as_str)
                    .and_then(data::reference)
            })
            .flatten();
        if let Some(Ok(r)) = pinned {
            let requires = data::pinned(&project_root, &r).map_err(at)?.requires;
            if !requires.is_empty() {
                out.pinned_requires.insert(name.clone(), requires);
            }
        }
        names.push((i, name, list));
        out.assets.extend(assets);
    }
    for (i, name, _) in &names {
        if let Some((_, list, _)) = names
            .iter()
            .find(|(_, l, is_list)| *is_list && is_element_name(name, l))
        {
            return Err(Error::Config(format!(
                "graph `{}`: assets[{i}]: '{name}' is the name an element of list '{list}' \
                 takes; name it otherwise",
                graph.display()
            )));
        }
    }
    Ok(out)
}

/// The basename a path entry is named by when it gives no `name:`.
fn basename(path: &str) -> String {
    Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(path)
        .to_string()
}

/// One `assets:` entry, its paths made absolute against `base`: its name,
/// whether it is a list, and its assets (a list's elements, or the one). An
/// entry with no `build:` whose `from:` names a published output is the
/// output's pinned bytes, as `project_root` pins them.
fn parse_entry(
    entry: &Value,
    base: &Path,
    project_root: &Path,
) -> std::result::Result<(String, bool, Vec<Asset>), String> {
    let one = |asset: Asset| Ok((asset.name.clone(), false, vec![asset]));
    let m = match entry {
        Value::String(path) => {
            return one(Asset {
                name: basename(path),
                source: Source::File(absolute(&base.join(path))),
                list: None,
            })
        }
        Value::Object(m) => m,
        _ => return Err("must be a path, or a map with `path:` or `build:` and `from:`".into()),
    };
    if let Some(k) = m.keys().find(|k| {
        !matches!(
            k.as_str(),
            "name" | "path" | "build" | "from" | "params" | "output" | "timeout_s"
        )
    }) {
        return Err(format!(
            "unknown key `{k}` (an entry takes name, and path or build + from + params + \
             output + timeout_s)"
        ));
    }
    let text = |key: &str| match m.get(key) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(format!("`{key}:` must be a string")),
    };
    let name = text("name")?;
    if let (None, Some(Value::Array(items))) = (m.get("build"), m.get("path")) {
        return parse_files(m, name, items, base);
    }
    let path = text("path")?;
    if m.get("build").is_none() {
        if let Some(key) = ["timeout_s", "params", "output"]
            .iter()
            .find(|k| m.contains_key(**k))
        {
            return Err(format!(
                "`{key}:` belongs to a build step (`build: \"@<name>\"`)"
            ));
        }
        let pinned = match m.get("from") {
            Some(Value::String(from)) => data::reference(from),
            _ => None,
        };
        if let Some(r) = pinned {
            let r = r?;
            if path.is_some() {
                return Err("takes `path:` or a published output's `from:`, not both".into());
            }
            let file = data::pinned(project_root, &r)?.file;
            return one(Asset {
                name: name.map_or_else(|| r.name.clone(), str::to_string),
                source: Source::File(file),
                list: None,
            });
        }
        return match path {
            Some(_) if m.contains_key("from") => Err(
                "`from:` belongs to a build step (`build: \"@<name>\"`) or names a published \
                 output (`@<project>/<name>:<version>`); a path entry names its file with \
                 `path:`"
                    .into(),
            ),
            Some(path) => one(Asset {
                name: name.map_or_else(|| basename(path), str::to_string),
                source: Source::File(absolute(&base.join(path))),
                list: None,
            }),
            None => Err(
                "names no file: give `path:`, a published output's `from:`, or \
                 `build: \"@<name>\"` with `from:`"
                    .into(),
            ),
        };
    }
    if path.is_some() {
        return Err(
            "takes `path:` or `build:`, not both — a path names a file; a build makes one".into(),
        );
    }
    let step = build_step::parse(m)?;
    let name = name.ok_or_else(|| {
        format!(
            "a build step (`build: \"@{}\"`) needs a `name:`",
            step.binding
        )
    })?;
    let build = |name: String, from: &str, list: Option<String>| Asset {
        name,
        source: Source::Build {
            binding: step.binding.clone(),
            from: if build_step::from_asset(from).is_some() || data::is_reference(from) {
                PathBuf::from(from)
            } else {
                absolute(&base.join(from))
            },
            params: step.params.clone(),
            output: step.output.clone(),
            timeout_s: step.timeout_s,
        },
        list,
    };
    if !step.list {
        return one(build(name.to_string(), &step.from[0], None));
    }
    let assets = step
        .from
        .iter()
        .enumerate()
        .map(|(i, f)| build(format!("{name}.{i}"), f, Some(name.to_string())))
        .collect();
    Ok((name.to_string(), true, assets))
}

/// A path entry whose `path:` is a list, `items`: an asset per file, named
/// together by the entry's `name` as a build step's list is.
fn parse_files(
    m: &serde_json::Map<String, Value>,
    name: Option<&str>,
    items: &[Value],
    base: &Path,
) -> std::result::Result<(String, bool, Vec<Asset>), String> {
    if let Some(k) = m.keys().find(|k| !matches!(k.as_str(), "name" | "path")) {
        return Err(format!(
            "`{k}:` belongs to a build step (`build: \"@<name>\"`)"
        ));
    }
    let name = name.ok_or("a list of paths needs a `name:`, which names its files together")?;
    if items.len() > fluxor_tools::params::MAX_LIST_ITEMS {
        return Err(format!(
            "`path:` lists {} files; a list entry holds at most {}",
            items.len(),
            fluxor_tools::params::MAX_LIST_ITEMS
        ));
    }
    let assets = items
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let path = p.as_str().ok_or("`path:` is a path, or a list of paths")?;
            Ok(Asset {
                name: format!("{name}.{i}"),
                source: Source::File(absolute(&base.join(path))),
                list: Some(name.to_string()),
            })
        })
        .collect::<std::result::Result<_, String>>()?;
    Ok((name.to_string(), true, assets))
}

/// The digest of an asset's content: its file's bytes, or its directory's
/// tree.
pub fn content_digest(file: &Path) -> std::result::Result<[u8; 32], String> {
    let real = std::fs::canonicalize(file).map_err(|e| format!("{}: {e}", file.display()))?;
    cache::source_digest(&real)
}

/// `(name, file)` for every asset, as a bundle bakes them: a list's
/// elements each under its own name.
pub fn files(config: &Value, graph: &Path, project_root: &Path) -> Result<Vec<(String, PathBuf)>> {
    let declared = declared(config, graph)?;
    let files = asset_files(&declared, project_root)?;
    Ok(declared
        .assets
        .into_iter()
        .map(|a| a.name)
        .zip(files)
        .collect())
}

// ============================================================================
// `${asset:<name>}`
// ============================================================================

/// The asset names a value's `${asset:<name>}` placeholders name.
fn placeholders(v: &Value) -> std::result::Result<Vec<String>, String> {
    let Value::String(s) = v else {
        return Ok(Vec::new());
    };
    let mut names = Vec::new();
    let mut rest = s.as_str();
    while let Some(pos) = rest.find(PLACEHOLDER) {
        let after = &rest[pos + PLACEHOLDER.len()..];
        let end = after
            .find('}')
            .ok_or_else(|| format!("unclosed `{PLACEHOLDER}` in {s:?}"))?;
        names.push(after[..end].to_string());
        rest = &after[end + 1..];
    }
    Ok(names)
}

/// `v` with each `${asset:<name>}` replaced by `file(name)`.
fn substitute(
    v: &Value,
    file: &dyn Fn(&str) -> std::result::Result<String, String>,
) -> std::result::Result<Value, String> {
    let Value::String(s) = v else {
        return Ok(v.clone());
    };
    let mut text = String::with_capacity(s.len());
    let mut rest = s.as_str();
    while let Some(pos) = rest.find(PLACEHOLDER) {
        text.push_str(&rest[..pos]);
        let after = &rest[pos + PLACEHOLDER.len()..];
        let Some(end) = after.find('}') else {
            break;
        };
        text.push_str(&file(&after[..end])?);
        rest = &after[end + 1..];
    }
    text.push_str(rest);
    Ok(Value::String(text))
}

/// Does any value of the graph `config`, outside its `assets:` declarations,
/// name an asset?
pub fn names_an_asset(config: &Value) -> bool {
    fn any(v: &Value) -> bool {
        match v {
            Value::String(s) => s.contains(PLACEHOLDER),
            Value::Array(a) => a.iter().any(any),
            Value::Object(m) => m.values().any(any),
            _ => false,
        }
    }
    match config {
        Value::Object(m) => m.iter().any(|(k, v)| k != ASSETS_KEY && any(v)),
        other => any(other),
    }
}

/// The module-entry key the resolver records the params it resolved under,
/// for the composer to hold against the module's manifest
/// (`[[params]] asset = true`). Never written by hand and never a wire
/// param.
pub const ASSET_PARAMS_KEY: &str = "asset_params";

/// The module-entry key the resolver records, beside [`ASSET_PARAMS_KEY`],
/// the params whose value is a list asset (`${asset:<list>}`), for the
/// composer to hold against the module's manifest (`[[params]] asset =
/// "list"`). Never written by hand and never a wire param.
pub const ASSET_LIST_PARAMS_KEY: &str = "asset_list_params";

/// The module-entry key the resolver records, beside [`ASSET_PARAMS_KEY`],
/// the assets each of those params named, as written (an asset, or a list),
/// by param. Never written by hand and never a wire param.
pub const ASSET_NAMES_KEY: &str = "asset_names";

/// The module-entry key a build records, from [`ASSET_NAMES_KEY`] once the
/// assets have built, the capabilities the bytes of each param's assets
/// require, by param: what the module's variant is chosen against. Never
/// written by hand and never a wire param.
pub const ASSET_REQUIRES_KEY: &str = crate::module_resolver::ASSET_REQUIRES_KEY;

/// The graph key the resolver records a process host's asset table under:
/// each declared asset's name and the absolute path of its file, which the
/// composer writes into the node image (`ASST`) for the host's `fs` to open
/// `asset://<name>` by. A param carries the name, never the path, so a
/// deep checkout makes no value longer. Never written by hand.
pub const ASSET_FILES_KEY: &str = "asset_files";

/// The asset table [`resolve_placeholders`] recorded in `config`, in
/// declaration order; empty when it recorded none.
pub fn recorded_files(config: &Value) -> Vec<(String, String)> {
    config
        .get(ASSET_FILES_KEY)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|e| {
            Some((
                e.get("name")?.as_str()?.to_string(),
                e.get("file")?.as_str()?.to_string(),
            ))
        })
        .collect()
}

/// Programs one node image holds (`modules::build_program_section`).
const MAX_GRAPH_PROGRAMS: usize = 255;

/// Programs one module instance owns: a slot is a byte.
const MAX_INSTANCE_PROGRAMS: usize = 256;

/// How a target family hands a module an asset.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mechanism {
    /// `asset://<name>`, out of the bundle's asset section.
    BundleUrl,
    /// `asset://<name>`, the file the node image's asset table names.
    File,
    /// A program of the module instance, named `program:<slot>`.
    Program,
}

fn mechanism(family: &str) -> Option<Mechanism> {
    match family {
        "wasm" => Some(Mechanism::BundleUrl),
        "rp2" | "bcm" | "uefi" => Some(Mechanism::Program),
        f if crate::target::is_process_family(f) => Some(Mechanism::File),
        _ => None,
    }
}

/// Refuse a graph whose module entry carries [`ASSET_PARAMS_KEY`] as
/// written: the key is the resolver's record, and one written by hand would
/// claim a param names an asset the resolver never saw.
pub fn refuse_written_asset_params(config: &Value, graph: &Path) -> Result<()> {
    if config.get(ASSET_FILES_KEY).is_some() {
        return Err(Error::Config(format!(
            "graph `{}`: `{ASSET_FILES_KEY}` is recorded by the build from `assets:` on a \
             process host; it is not written in a graph",
            graph.display()
        )));
    }
    for entry in module_entries(config) {
        if let Some(key) = [
            ASSET_PARAMS_KEY,
            ASSET_LIST_PARAMS_KEY,
            ASSET_NAMES_KEY,
            ASSET_REQUIRES_KEY,
        ]
        .into_iter()
        .find(|k| entry.get(k).is_some())
        {
            let name = entry.get("name").and_then(Value::as_str).unwrap_or("?");
            return Err(Error::Config(format!(
                "graph `{}`: module '{name}': `{key}` is recorded by the build \
                 for each param that names an asset (`{PLACEHOLDER}<name>}}`); it is not \
                 written in a graph",
                graph.display()
            )));
        }
    }
    Ok(())
}

/// Every module entry of `config`: the node graph's and each workload's.
fn module_entries(config: &Value) -> Vec<&Value> {
    fn list(v: Option<&Value>) -> Vec<&Value> {
        v.and_then(Value::as_array)
            .map(|a| a.iter().collect())
            .unwrap_or_default()
    }
    let mut out = list(config.get("modules"));
    for w in list(config.get("workloads")) {
        out.extend(list(w.get("modules")));
    }
    out
}

/// The one asset a value names when it is `${asset:<name>}` and nothing
/// else.
fn whole_placeholder(v: &Value) -> Option<&str> {
    let s = v.as_str()?;
    let name = s.strip_prefix(PLACEHOLDER)?.strip_suffix('}')?;
    (!name.contains('}') && !name.contains(PLACEHOLDER)).then_some(name)
}

/// The first list `v` names anywhere but as its whole value: inside a
/// longer string, or in a sequence or mapping. A list's value is its
/// elements joined by `,`, and only a param whose whole value it is records
/// that it takes one ([`ASSET_LIST_PARAMS_KEY`]).
fn list_in_text(v: &Value, is_list: &dyn Fn(&str) -> bool) -> Option<String> {
    fn any(v: &Value, is_list: &dyn Fn(&str) -> bool) -> Option<String> {
        match v {
            Value::String(_) => placeholders(v).ok()?.into_iter().find(|n| is_list(n)),
            Value::Array(a) => a.iter().find_map(|x| any(x, is_list)),
            Value::Object(m) => m.values().find_map(|x| any(x, is_list)),
            _ => None,
        }
    }
    if whole_placeholder(v).is_some() {
        return None;
    }
    any(v, is_list)
}

/// The refusal for list `name` named at `at` other than as its whole value.
fn list_in_text_refusal(at: &str, name: &str) -> String {
    format!(
        "{at}: `{PLACEHOLDER}{name}}}` is a list asset inside a longer or nested value; a \
         list's value is its elements joined by `,`, so it is the whole value"
    )
}

/// Whether `v` holds a placeholder at any depth.
fn holds_placeholder(v: &Value) -> bool {
    match v {
        Value::String(s) => s.contains(PLACEHOLDER),
        Value::Array(a) => a.iter().any(holds_placeholder),
        Value::Object(m) => m.values().any(holds_placeholder),
        _ => false,
    }
}

/// Replace every placeholder in `v`, at any depth, by `value_of(name)`.
fn substitute_all(
    v: &mut Value,
    value_of: &dyn Fn(&str) -> std::result::Result<String, String>,
) -> std::result::Result<(), String> {
    match v {
        Value::String(s) if s.contains(PLACEHOLDER) => {
            let mut text = String::with_capacity(s.len());
            let mut rest = s.as_str();
            while let Some(pos) = rest.find(PLACEHOLDER) {
                text.push_str(&rest[..pos]);
                let after = &rest[pos + PLACEHOLDER.len()..];
                let end = after
                    .find('}')
                    .ok_or_else(|| format!("unclosed `{PLACEHOLDER}` in {s:?}"))?;
                text.push_str(&value_of(&after[..end])?);
                rest = &after[end + 1..];
            }
            text.push_str(rest);
            *s = text;
        }
        Value::Array(a) => {
            for item in a {
                substitute_all(item, value_of)?;
            }
        }
        Value::Object(m) => {
            for item in m.values_mut() {
                substitute_all(item, value_of)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// The programs a module entry names, as a list: `programs:`, or its one
/// `program:` as the first of one.
fn program_count(entry: &Value) -> usize {
    match (entry.get("program"), entry.get("programs")) {
        (_, Some(Value::Array(list))) => list.len(),
        (Some(_), _) => 1,
        _ => 0,
    }
}

/// Resolve every `${asset:<name>}` in `config`'s values by the graph's
/// target `family`, and record on each module entry the params that named
/// one ([`ASSET_PARAMS_KEY`]).
///
/// On `wasm` and on a process host's family a placeholder becomes
/// `asset://<name>`, as a whole value or inside a longer one; on a process
/// host the declared assets' files are recorded under [`ASSET_FILES_KEY`]
/// for the node image's asset table. On a
/// family whose node image carries programs (`rp2`, `bcm`, `uefi`) a module
/// param whose whole value is the placeholder makes the asset a program of
/// that instance: an entry `{ file, kind: <name> }` appended to the entry's
/// `programs:` (its one `program:` becoming the first of the list), in the
/// order of the param names that name it, and the param's value becomes
/// `program:<slot>`. Two params of one instance naming one asset share the
/// slot; each instance has its own copy. There a placeholder anywhere else
/// is refused: inside a longer value, outside a module's params, or in a
/// workload's module, whose image carries no programs.
///
/// Substitution is on the parsed tree, never on text. Nothing is built here.
pub fn resolve_placeholders(
    config: &mut Value,
    graph: &Path,
    family: &str,
    project_root: &Path,
) -> Result<()> {
    if !names_an_asset(config) {
        return Ok(());
    }
    let listed = declared(config, graph)?;
    let files = asset_files(&listed, project_root)?;
    let declared: Vec<(String, PathBuf)> = listed
        .assets
        .iter()
        .map(|a| a.name.clone())
        .zip(files.iter().cloned())
        .collect();
    // The assets a name stands for: `(name, file)` of each, a list's
    // elements in order.
    let file_of = |name: &str| -> Members {
        match listed.lookup(name) {
            Ok(at) => Ok(at.into_iter().map(|i| declared[i].clone()).collect()),
            Err(Missing::Element(list)) => Err(element_refusal(name, &list)),
            Err(Missing::Undeclared) => {
                let names: Vec<&str> = listed
                    .assets
                    .iter()
                    .filter(|a| a.list.is_none())
                    .map(|a| a.name.as_str())
                    .chain(listed.lists.iter().map(String::as_str))
                    .collect();
                let names = if names.is_empty() {
                    "none".to_string()
                } else {
                    names.join(", ")
                };
                Err(format!(
                    "`{PLACEHOLDER}{name}}}` names no asset — `assets:` declares: {names}"
                ))
            }
        }
    };
    let is_list = |name: &str| listed.is_list(name);
    let fail = |e: String| Error::Config(format!("graph `{}`: {e}", graph.display()));
    let first = || {
        fn find(v: &Value) -> Option<String> {
            match v {
                Value::String(_) => placeholders(v).ok()?.into_iter().next(),
                Value::Array(a) => a.iter().find_map(find),
                Value::Object(m) => m.values().find_map(find),
                _ => None,
            }
        }
        config
            .as_object()
            .and_then(|m| {
                m.iter()
                    .filter(|(k, _)| k.as_str() != ASSETS_KEY)
                    .find_map(|(_, v)| find(v))
            })
            .unwrap_or_default()
    };
    let Some(mechanism) = mechanism(family) else {
        return Err(fail(format!(
            "`{PLACEHOLDER}{}}}`: target family '{family}' gives a module no asset — \
             `${{asset:}}` resolves on wasm and on a process host (to `asset://<name>`) and \
             on rp2, bcm and uefi (to a program of the module instance, `program:<slot>`)",
            first()
        )));
    };
    let value_of = |name: &str| -> std::result::Result<String, String> {
        let items: Vec<String> = file_of(name)?
            .into_iter()
            .map(|(asset, file)| match mechanism {
                Mechanism::BundleUrl | Mechanism::File => format!("asset://{asset}"),
                Mechanism::Program => file.display().to_string(),
            })
            .collect();
        if is_list(name) {
            join_list(name, &items)
        } else {
            Ok(items.into_iter().next().unwrap_or_default())
        }
    };
    // Outside a module's params a placeholder is text to substitute, or on a
    // program family nothing a module could read.
    let elsewhere = |v: &mut Value, at: &str| -> std::result::Result<(), String> {
        if !holds_placeholder(v) {
            return Ok(());
        }
        if mechanism == Mechanism::Program {
            return Err(format!(
                "{at} names an asset, but on {family} an asset is a program of the module \
                 instance whose param names it: write `{PLACEHOLDER}<name>}}` as the whole \
                 value of a module param"
            ));
        }
        if let Some(list) = list_in_text(v, &is_list) {
            return Err(list_in_text_refusal(at, &list));
        }
        substitute_all(v, &value_of)
    };

    let mut graph_programs: usize = config
        .get("modules")
        .and_then(Value::as_array)
        .map_or(0, |ms| ms.iter().map(program_count).sum());
    let Some(top) = config.as_object_mut() else {
        return Ok(());
    };
    for (key, value) in top.iter_mut() {
        match key.as_str() {
            ASSETS_KEY => {}
            "modules" => {
                for entry in value.as_array_mut().into_iter().flatten() {
                    resolve_module(
                        entry,
                        true,
                        family,
                        mechanism,
                        &file_of,
                        &value_of,
                        &is_list,
                        &mut graph_programs,
                    )
                    .map_err(&fail)?;
                }
            }
            "workloads" => {
                for workload in value.as_array_mut().into_iter().flatten() {
                    let Some(w) = workload.as_object_mut() else {
                        elsewhere(workload, "`workloads`").map_err(&fail)?;
                        continue;
                    };
                    for (wkey, wvalue) in w.iter_mut() {
                        if wkey == "modules" {
                            for entry in wvalue.as_array_mut().into_iter().flatten() {
                                resolve_module(
                                    entry,
                                    false,
                                    family,
                                    mechanism,
                                    &file_of,
                                    &value_of,
                                    &is_list,
                                    &mut graph_programs,
                                )
                                .map_err(&fail)?;
                            }
                        } else {
                            elsewhere(wvalue, &format!("`workloads` `{wkey}`")).map_err(&fail)?;
                        }
                    }
                }
            }
            other => elsewhere(value, &format!("`{other}`")).map_err(&fail)?,
        }
    }
    if mechanism == Mechanism::File {
        let table = declared
            .iter()
            .map(|(name, file)| json!({ "name": name, "file": file.display().to_string() }))
            .collect();
        top.insert(ASSET_FILES_KEY.to_string(), Value::Array(table));
    }
    Ok(())
}

/// The assets a `${asset:<name>}` stands for, `(name, file)` of each, or why
/// it names none.
type Members = std::result::Result<Vec<(String, PathBuf)>, String>;

/// Resolve the placeholders of one module entry and record the params that
/// held one, and those whose value is a list. `node` is a module of the
/// node graph, which owns programs; a workload's module does not.
#[allow(
    clippy::too_many_arguments,
    reason = "the resolver's per-graph context, passed through one call per module entry"
)]
fn resolve_module(
    entry: &mut Value,
    node: bool,
    family: &str,
    mechanism: Mechanism,
    file_of: &dyn Fn(&str) -> Members,
    value_of: &dyn Fn(&str) -> std::result::Result<String, String>,
    is_list: &dyn Fn(&str) -> bool,
    graph_programs: &mut usize,
) -> std::result::Result<(), String> {
    if !holds_placeholder(entry) {
        return Ok(());
    }
    let name = entry
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("?")
        .to_string();
    let own_programs = program_count(entry);
    let Some(map) = entry.as_object_mut() else {
        return Ok(());
    };
    // The params that name an asset, sorted by name: a key of the entry, or
    // of its `params:` wrapper.
    let mut params: BTreeSet<(String, bool)> = BTreeSet::new();
    for (key, value) in map.iter() {
        if key == "params" {
            if let Some(inner) = value.as_object() {
                for (k, v) in inner {
                    if holds_placeholder(v) {
                        params.insert((k.clone(), true));
                    }
                }
                continue;
            }
        }
        if holds_placeholder(value) {
            params.insert((key.clone(), false));
        }
    }
    let at = |param: &str| format!("module '{name}': `{param}`");
    // Programs this entry gains, by asset name.
    let mut slots: BTreeMap<String, usize> = BTreeMap::new();
    let mut appended: Vec<Value> = Vec::new();
    // The params whose value is a list asset.
    let mut lists: BTreeSet<String> = BTreeSet::new();
    // The assets each param names, as written.
    let mut names: serde_json::Map<String, Value> = serde_json::Map::new();
    for (param, wrapped) in &params {
        let value = if *wrapped {
            map.get_mut("params").and_then(|p| p.get_mut(param))
        } else {
            map.get_mut(param)
        };
        let Some(value) = value else {
            continue;
        };
        let named = placeholders(value).map_err(|e| format!("{}: {e}", at(param)))?;
        names.insert(
            param.clone(),
            Value::Array(named.into_iter().map(Value::String).collect()),
        );
        if let Some(list) = list_in_text(value, is_list) {
            return Err(list_in_text_refusal(&at(param), &list));
        }
        if whole_placeholder(value).is_some_and(is_list) {
            lists.insert(param.clone());
        }
        if mechanism != Mechanism::Program {
            substitute_all(value, value_of).map_err(|e| format!("{}: {e}", at(param)))?;
            continue;
        }
        if !node {
            return Err(format!(
                "{}: names an asset, but a workload's modules own no programs: on {family} \
                 an asset is a program in the node image, and the kernel finds programs only \
                 for the node graph's own modules",
                at(param)
            ));
        }
        if matches!(param.as_str(), "program" | "programs") {
            return Err(format!(
                "{}: a program is a file; an asset becomes one through the param that names \
                 it (`<param>: {PLACEHOLDER}<name>}}`)",
                at(param)
            ));
        }
        let Some(asset) = whole_placeholder(value).map(str::to_string) else {
            return Err(format!(
                "{}: {value} embeds an asset in a longer value, but on {family} an asset is \
                 a program of the instance, named `program:<slot>`, not a path to extend: \
                 give the param the placeholder as its whole value",
                at(param)
            ));
        };
        // Each asset the placeholder stands for, a list's elements in
        // order, is a program of the instance.
        let members = file_of(&asset).map_err(|e| format!("{}: {e}", at(param)))?;
        let mut refs: Vec<String> = Vec::with_capacity(members.len());
        for (member, file) in members {
            let slot = match slots.get(&member) {
                Some(&slot) => slot,
                None => {
                    let slot = own_programs + appended.len();
                    if slot >= MAX_INSTANCE_PROGRAMS {
                        return Err(format!(
                            "{}: asset '{member}' would be program {slot} of the instance; an \
                             instance owns at most {MAX_INSTANCE_PROGRAMS}",
                            at(param)
                        ));
                    }
                    *graph_programs += 1;
                    if *graph_programs > MAX_GRAPH_PROGRAMS {
                        return Err(format!(
                            "{}: asset '{member}' is program {} of the graph; a node image \
                             holds at most {MAX_GRAPH_PROGRAMS}",
                            at(param),
                            *graph_programs
                        ));
                    }
                    appended.push(json!({ "file": file.display().to_string(), "kind": member }));
                    slots.insert(member, slot);
                    slot
                }
            };
            refs.push(format!("program:{slot}"));
        }
        *value = Value::String(refs.join(","));
    }
    if !appended.is_empty() {
        let mut list = match (map.remove("program"), map.remove("programs")) {
            (Some(_), Some(_)) => {
                return Err(format!(
                    "module '{name}': name its programs with `program` or `programs`, not both"
                ))
            }
            (Some(one), None) => vec![one],
            (None, Some(Value::Array(list))) => list,
            (None, Some(_)) => return Err(format!("module '{name}': `programs` is a list")),
            (None, None) => Vec::new(),
        };
        list.extend(appended);
        map.insert("programs".to_string(), Value::Array(list));
    }
    map.insert(
        ASSET_PARAMS_KEY.to_string(),
        Value::Array(
            params
                .iter()
                .map(|(p, _)| p.clone())
                .collect::<BTreeSet<String>>()
                .into_iter()
                .map(Value::String)
                .collect(),
        ),
    );
    if !lists.is_empty() {
        map.insert(
            ASSET_LIST_PARAMS_KEY.to_string(),
            Value::Array(lists.into_iter().map(Value::String).collect()),
        );
    }
    map.insert(ASSET_NAMES_KEY.to_string(), Value::Object(names));
    Ok(())
}

/// Make each relative `path:` and `from:` in `config`'s `assets:`, and each
/// inline build step's `from:`, absolute against `base`, the directory of the
/// graph they were written in, so the graph still names the same files once
/// written elsewhere (a scenario's work directory). An asset's value carrying
/// a placeholder is left as written; a step's keeps its placeholder under
/// `base`, where the step's own rule puts it.
pub fn anchor(config: &mut Value, base: &Path) {
    for site in build_step::sites(config) {
        let mut step = site.step(config).clone();
        let Some(from) = step.get("from").and_then(Value::as_str) else {
            continue;
        };
        if Path::new(from).is_relative() {
            let from = if from.contains("${") {
                absolute(base).join(from)
            } else {
                absolute(&base.join(from))
            };
            step["from"] = Value::String(from.display().to_string());
            site.set(config, step);
        }
    }
    let Some(entries) = config.get_mut(ASSETS_KEY).and_then(Value::as_array_mut) else {
        return;
    };
    let fix = |v: &mut Value| {
        if let Value::String(s) = v {
            if !s.contains("${") && Path::new(s.as_str()).is_relative() {
                *s = absolute(&base.join(s.as_str())).display().to_string();
            }
        }
    };
    for entry in entries {
        match entry {
            Value::String(_) => fix(entry),
            Value::Object(m) => {
                for key in ["path", "from"] {
                    match m.get_mut(key) {
                        Some(Value::Array(items)) => items.iter_mut().for_each(fix),
                        Some(v) => fix(v),
                        None => {}
                    }
                }
            }
            _ => {}
        }
    }
}

// ============================================================================
// Build steps
// ============================================================================

/// The file ports of `cli_out` a step's outputs go to: `(export, port,
/// file)` for each of the stack's byte exports other than `diagnostics` and
/// `exit` (`requires` included), in name order, the file named under the
/// step's `files_dir`. A stack with more than `cli_out` has file ports is
/// refused.
pub fn step_files(
    exports: &BTreeSet<String>,
) -> std::result::Result<Vec<(String, String, String)>, String> {
    let outs: Vec<&String> = exports
        .iter()
        .filter(|e| *e == "requires" || !build_step::RESERVED_EXPORTS.contains(&e.as_str()))
        .collect();
    const FILES: usize = 8;
    if outs.len() > FILES {
        return Err(format!(
            "the stack exports {} outputs ({}); a build step gives at most {FILES}",
            outs.len(),
            outs.iter()
                .map(|o| o.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    Ok(outs
        .into_iter()
        .enumerate()
        .map(|(k, e)| (e.clone(), format!("file{k}_in"), format!("file{k}")))
        .collect())
}

/// The graph a build step runs: the bound stack included as `build`, its
/// `input` the step's `from` and its params beside it, on the build host's
/// `cli` platform. Each output (and `requires`) goes to a file of `cli_out`
/// under `files_dir` ([`step_files`]); `diagnostics` to standard error and
/// `exit` to the run's status.
pub fn build_step_graph(
    host: &str,
    binding: &str,
    input: &Path,
    params: &BTreeMap<String, Value>,
    files: &[(String, String, String)],
    exports: &BTreeSet<String>,
    files_dir: &Path,
) -> Value {
    let mut p = serde_json::Map::new();
    p.insert("input".into(), Value::String(input.display().to_string()));
    for (k, v) in params {
        p.insert(k.clone(), v.clone());
    }
    let mut wiring: Vec<Value> = files
        .iter()
        .map(|(export, port, _)| {
            json!({ "from": format!("{STEP_ALIAS}.{export}"), "to": format!("cli_out.{port}") })
        })
        .collect();
    if exports.contains("diagnostics") {
        wiring.push(json!({ "from": format!("{STEP_ALIAS}.diagnostics"), "to": "cli_out.err_in" }));
    }
    if exports.contains("exit") {
        wiring.push(json!({ "from": format!("{STEP_ALIAS}.exit"), "to": "cli_out.exit_in" }));
    }
    json!({
        "target": host,
        "platform": { "cli": { "files_dir": files_dir.display().to_string() } },
        "include": [{
            "stack": format!("@{binding}"),
            "as": STEP_ALIAS,
            "params": p,
        }],
        "wiring": wiring,
    })
}

/// The bound names `config`'s build steps name (`build: "@<name>"`), in
/// declaration order, each once.
pub fn build_bindings(config: &Value) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let entries = config
        .get(ASSETS_KEY)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    for entry in entries {
        let Some(b) = entry
            .get("build")
            .and_then(Value::as_str)
            .and_then(crate::stack::bound_name)
        else {
            continue;
        };
        if !out.iter().any(|o| o == b) {
            out.push(b.to_string());
        }
    }
    out
}

/// Is `line` the runtime's log rather than a line the build step wrote to
/// its diagnostics: a record of its own (`[<time> <LEVEL> …] …`), or a host
/// provider's (`fluxor-provider-<name>: <LEVEL> …`)? A provider's error is
/// kept: it may be all there is to say why the step failed.
fn is_runtime_log(line: &str) -> bool {
    let provider = line
        .strip_prefix("fluxor-provider-")
        .and_then(|l| l.split_once(": "));
    if let Some((_, rest)) = provider {
        return matches!(
            rest.split_whitespace().next(),
            Some("WARN" | "INFO" | "DEBUG" | "TRACE")
        );
    }
    let Some(rest) = line.strip_prefix('[') else {
        return false;
    };
    let mut words = rest.split_whitespace();
    let _time = words.next();
    matches!(
        words.next(),
        Some("ERROR" | "WARN" | "INFO" | "DEBUG" | "TRACE")
    )
}

/// The build step's own diagnostics: its stderr without the runtime's log.
fn diagnostics(stderr: &str) -> Vec<&str> {
    stderr
        .lines()
        .filter(|l| !l.trim().is_empty() && !is_runtime_log(l))
        .collect()
}

/// Hold the `assets:` of `config` (the graph read from `graph`) to what
/// they name: a declared file opens, and a build step's binding names a
/// stack that fits it ([`check_bound`]) and its `from` exists. A file that
/// is not there is a refusal here rather than a module that finds nothing
/// to open when the graph runs.
fn check_assets(config: &Value, graph: &Path) -> Result<()> {
    let project_root = crate::project::root_for_config(graph);
    for asset in declared(config, graph)?.assets {
        match &asset.source {
            Source::File(path) => openable(path).map_err(|e| {
                Error::Config(format!(
                    "graph `{}`: asset '{}': {}: {e}",
                    graph.display(),
                    asset.name,
                    path.display()
                ))
            })?,
            Source::Build {
                binding,
                from,
                output,
                ..
            } => {
                check_bound(binding, output, &project_root, &mut Vec::new())
                    .and_then(|_| check_from(from, &project_root))
                    .map_err(|e| {
                        Error::Config(format!("{}: {e}", step_label(graph, &asset.name, binding)))
                    })?;
            }
        }
    }
    Ok(())
}

/// Open `path`, a file or a directory, for reading.
fn openable(path: &Path) -> std::io::Result<()> {
    if std::fs::metadata(path)?.is_dir() {
        std::fs::read_dir(path).map(drop)
    } else {
        std::fs::File::open(path).map(drop)
    }
}

/// Refuse a step whose `from` is not there. One that builds from an
/// earlier asset's output is there once that asset has built; one that
/// builds from a published output, once the project pins it.
fn check_from(from: &Path, project_root: &Path) -> std::result::Result<(), String> {
    let text = from.to_str().unwrap_or_default();
    if let Some(r) = data::reference(text) {
        return data::pinned(project_root, &r?).map(drop);
    }
    if from.exists() || build_step::from_asset(text).is_some() {
        Ok(())
    } else {
        Err(format!("`from:` {} does not exist", from.display()))
    }
}

/// The stack a build step's `binding` names, held to a build step's
/// interface (it gives `output`, and no more outputs than a step carries);
/// and, since a stack's own params may take build steps, each of those held
/// to the same rules. `through` is the bindings that lead to this one: a
/// step that builds through itself would never end.
fn check_bound(
    binding: &str,
    output: &str,
    project_root: &Path,
    through: &mut Vec<String>,
) -> std::result::Result<(), String> {
    if through.iter().any(|b| b == binding) {
        let chain: String = through.iter().map(|b| format!("@{b} → ")).collect();
        return Err(format!("the step builds through itself: {chain}@{binding}"));
    }
    let stack = crate::stack::load_bound(
        binding,
        &crate::stack::IncludeContext {
            graph_dir: project_root,
            project_root,
            store_root: None,
            params: &BTreeMap::new(),
        },
    )?;
    check_output(&stack, output)?;
    step_files(&stack.exports.keys().cloned().collect())?;
    let Some(modules) = stack.with_inline_steps() else {
        return Ok(());
    };
    through.push(binding.to_string());
    for site in build_step::sites(&modules) {
        let at = |e: String| format!("stack '{}': {}: {e}", stack.name, site.label(&modules));
        let (spec, from) = build_step::parse_marked(site.step(&modules)).map_err(at)?;
        if let Some(from) = from {
            check_from(&from, project_root).map_err(at)?;
        }
        check_bound(&spec.binding, &spec.output, project_root, through).map_err(at)?;
        check_blob_anywhere(&site, &modules, project_root).map_err(at)?;
    }
    through.pop();
    Ok(())
}

/// How a build uses the asset cache: its directory (`None` where there is
/// none) and its mode, and the steps this process has run.
struct CacheUse {
    dir: Option<PathBuf>,
    mode: cache::Mode,
    ran: Arc<Ran>,
}

impl CacheUse {
    /// This process's: the user's cache, as [`cache::MODE_ENV`] says, and
    /// one record of the steps run.
    fn own() -> Result<Self> {
        static RAN: OnceLock<Arc<Ran>> = OnceLock::new();
        Ok(CacheUse {
            dir: cache::root(),
            mode: cache::mode().map_err(Error::Config)?,
            ran: Arc::clone(RAN.get_or_init(Arc::default)),
        })
    }
}

/// The steps a process has run, by what they build from ([`Ran::key`]). One
/// command reads a graph several times over, and several params may take one
/// step's outputs: identical steps run once, in every cache mode.
#[derive(Default)]
struct Ran(Mutex<BTreeMap<[u8; 32], Built>>);

impl Ran {
    /// What makes two steps of one process the same: the project that binds
    /// them, the binding, `from` and its content, the params, and the keys
    /// of the assets they name. Which output a step's value is does not
    /// enter: one run gives all of them.
    fn key(project_root: &Path, step: &BuildStep<'_>, source: &[u8; 32]) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(inputs_key(&step.binding, &step.from, &step.params));
        h.update(project_root.as_os_str().as_encoded_bytes());
        h.update([0]);
        h.update(source);
        for k in &step.named {
            h.update(k);
        }
        h.finalize().into()
    }

    fn get(&self, key: &[u8; 32]) -> Option<Built> {
        self.0.lock().ok()?.get(key).cloned()
    }

    fn put(&self, key: [u8; 32], built: &Built) {
        if let Ok(mut m) = self.0.lock() {
            m.insert(key, built.clone());
        }
    }
}

/// What a step built: its content key, its outputs and where they came
/// from.
#[derive(Clone)]
struct Built {
    key: [u8; 32],
    outputs: Arc<Outputs>,
    origin: Arc<Origin>,
}

/// Where a step's outputs come from: the parts of its key, what its
/// composed image holds, and the media type its stack declares for each
/// export. One output's [`data::Provenance`] is drawn from it.
#[derive(Debug)]
struct Origin {
    binding: String,
    image: [u8; 32],
    modules: Vec<[u8; 32]>,
    config: Option<[u8; 32]>,
    runtime: [u8; 32],
    source: [u8; 32],
    inputs: Vec<[u8; 32]>,
    key: [u8; 32],
    media_types: BTreeMap<String, String>,
}

impl Origin {
    /// The composed image's modules and config, by digest, where the image
    /// is a node image.
    fn image_parts(image: &[u8]) -> (Vec<[u8; 32]>, Option<[u8; 32]>) {
        use crate::oci_store::{explode_image, MT_FLUXOR_CONFIG_BIN, MT_FLUXOR_MODULE};
        use sha2::{Digest, Sha256};
        let Ok(layers) = explode_image(image) else {
            return (Vec::new(), None);
        };
        let digest = |b: &[u8]| -> [u8; 32] { Sha256::digest(b).into() };
        let modules = layers
            .iter()
            .filter(|l| l.media_type == MT_FLUXOR_MODULE)
            .map(|l| digest(l.bytes))
            .collect();
        let config = layers
            .iter()
            .find(|l| l.media_type == MT_FLUXOR_CONFIG_BIN)
            .map(|l| digest(l.bytes));
        (modules, config)
    }

    /// The provenance of the bytes the step gave on `output`.
    fn provenance(&self, output: &str, bytes: &[u8]) -> crate::data::Provenance {
        use crate::data::hex;
        use sha2::{Digest, Sha256};
        crate::data::Provenance {
            stack: self.binding.clone(),
            output: output.to_string(),
            image: hex(&self.image),
            modules: self.modules.iter().map(|d| hex(d)).collect(),
            config: self.config.as_ref().map(|d| hex(d)),
            runtime: hex(&self.runtime),
            source: hex(&self.source),
            inputs: self.inputs.iter().map(|d| hex(d)).collect(),
            key: hex(&self.key),
            digest: hex(&Sha256::digest(bytes)),
        }
    }
}

/// A step's outputs: each one's bytes by the export of its stack that gave
/// it, and the capabilities each requires of the engine that runs it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Outputs {
    pub bytes: BTreeMap<String, Vec<u8>>,
    pub requires: BTreeMap<String, Vec<String>>,
}

/// What separates the output from the capability in a line of `requires`.
pub const REQUIRES_SEPARATOR: char = '\u{1f}';

impl Outputs {
    /// The outputs from the files a step wrote, by export. `requires`, when
    /// the stack exports it, is one requirement a line: the output's name,
    /// [`REQUIRES_SEPARATOR`], then one capability. A capability is any text
    /// without white space or the separator; an engine names its own.
    pub fn read(mut files: BTreeMap<String, Vec<u8>>) -> std::result::Result<Outputs, String> {
        let raw = files.remove("requires").unwrap_or_default();
        let text = String::from_utf8(raw)
            .map_err(|_| "what it wrote to `requires` is not text".to_string())?;
        let mut requires: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for line in text.lines().filter(|l| !l.is_empty()) {
            let (output, capability) = line.split_once(REQUIRES_SEPARATOR).ok_or_else(|| {
                format!("`requires` line {line:?} is not an output's name, 0x1F, then a capability")
            })?;
            if !files.contains_key(output) {
                return Err(format!(
                    "`requires` names output '{output}', which the step does not give"
                ));
            }
            if capability.is_empty()
                || capability.contains(|c: char| c == REQUIRES_SEPARATOR || c.is_whitespace())
            {
                return Err(format!(
                    "`requires` line {line:?}: a capability is one word with no 0x1F"
                ));
            }
            let caps = requires.entry(output.to_string()).or_default();
            if !caps.iter().any(|c| c == capability) {
                caps.push(capability.to_string());
            }
        }
        for caps in requires.values_mut() {
            caps.sort();
        }
        Ok(Outputs {
            bytes: files,
            requires,
        })
    }

    /// Output `name`'s bytes, refused naming the outputs there are.
    fn output(&self, name: &str) -> std::result::Result<&[u8], String> {
        self.bytes.get(name).map(Vec::as_slice).ok_or_else(|| {
            format!(
                "the step gives no output '{name}'; it gives {}",
                self.bytes.keys().cloned().collect::<Vec<_>>().join(", ")
            )
        })
    }

    /// One line of a report: each output and its size.
    fn summary(&self) -> String {
        self.bytes
            .iter()
            .map(|(n, b)| format!("{n} {} bytes", b.len()))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// A step's outputs as one cache entry: a framing mark, then per file its
/// name and its bytes, each length-prefixed.
mod bundle {
    use std::collections::BTreeMap;

    const MARK: &[u8; 4] = b"FXSO";

    pub fn encode(files: &BTreeMap<String, Vec<u8>>) -> Vec<u8> {
        let mut out = MARK.to_vec();
        for (name, bytes) in files {
            out.extend_from_slice(&(name.len() as u32).to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
            out.extend_from_slice(bytes);
        }
        out
    }

    /// `None` for bytes no [`encode`] wrote.
    pub fn decode(b: &[u8]) -> Option<BTreeMap<String, Vec<u8>>> {
        let mut rest = b.strip_prefix(MARK.as_slice())?;
        let mut files = BTreeMap::new();
        while !rest.is_empty() {
            let (n, r) = rest.split_at_checked(4)?;
            let n = u32::from_le_bytes(n.try_into().ok()?) as usize;
            let (name, r) = r.split_at_checked(n)?;
            let (len, r) = r.split_at_checked(8)?;
            let len = usize::try_from(u64::from_le_bytes(len.try_into().ok()?)).ok()?;
            let (bytes, r) = r.split_at_checked(len)?;
            files.insert(String::from_utf8(name.to_vec()).ok()?, bytes.to_vec());
            rest = r;
        }
        Some(files)
    }
}

/// A build step composed: the image that runs it, the runtime that runs
/// the image, the bound stack's name, the wall-clock bound it runs under,
/// the file each of its outputs lands in, by export, and the media type the
/// stack declares for each export that has one.
struct Composed {
    image: PathBuf,
    runtime: PathBuf,
    stack: String,
    timeout: std::time::Duration,
    outputs: Vec<(String, PathBuf)>,
    media_types: BTreeMap<String, String>,
}

/// How a build composes one step's image: `(step, label, graph, project
/// root, verbose)`. A build composes through [`compose_step`].
type Compose = dyn Fn(&BuildStep<'_>, &str, &Path, &Path, bool) -> Result<Composed> + Sync;

use fluxor_tools::params::BUILD_PLACEHOLDER;

/// What a step's params may name of the build that runs it:
/// `${build:target}`, the target the graph builds for, and
/// `${build:runtime}`, that target's runtime. A stack forwards them to a
/// toolchain that checks or lowers for the target, and its own param may
/// default to them: the step fills such a default in here, so the
/// step's value, and with it its key, is this build's.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct BuildContext {
    target: String,
    runtime: String,
}

impl BuildContext {
    fn of(config: &Value, graph: &Path) -> Result<BuildContext> {
        let root = crate::project::root_for_config(graph);
        let target =
            crate::project::graph_target(config.get("target").and_then(Value::as_str), &root)?;
        let runtime = crate::target::load_target(&target, &root)?
            .runtime()
            .to_string();
        Ok(BuildContext { target, runtime })
    }

    fn render_text(&self, s: &str) -> std::result::Result<String, String> {
        fluxor_tools::params::render_build(s, |name| match name {
            "target" => self.target.clone(),
            _ => self.runtime.clone(),
        })
    }
}

/// The build context `config` (read from `graph`) gives its steps, read
/// once, and only when a step names it.
struct Context<'a> {
    config: &'a Value,
    graph: &'a Path,
    read: Option<BuildContext>,
}

impl<'a> Context<'a> {
    fn new(config: &'a Value, graph: &'a Path) -> Self {
        Context {
            config,
            graph,
            read: None,
        }
    }

    fn build(&mut self) -> Result<&BuildContext> {
        if self.read.is_none() {
            self.read = Some(BuildContext::of(self.config, self.graph)?);
        }
        Ok(self.read.get_or_insert_with(BuildContext::default))
    }

    /// `params` for a step through `binding`, with each param the step
    /// leaves out whose default names the build added, and each
    /// `${build:<name>}` rendered.
    fn render(
        &mut self,
        binding: &str,
        params: &BTreeMap<String, Value>,
    ) -> Result<BTreeMap<String, Value>> {
        let mut params = params.clone();
        let root = crate::project::root_for_config(self.graph);
        // A binding that does not load adds nothing here: composing the
        // step loads it again, and that refusal names it.
        let declared = crate::stack::load_bound(
            binding,
            &crate::stack::IncludeContext {
                graph_dir: self.graph.parent().unwrap_or(Path::new(".")),
                project_root: &root,
                store_root: None,
                params: &BTreeMap::new(),
            },
        )
        .map(|stack| stack.params)
        .unwrap_or_default();
        for (name, spec) in &declared {
            if let Some(fluxor_tools::params::ParamValue::String(d)) = spec
                .default
                .as_ref()
                .filter(|d| fluxor_tools::params::names_build(d))
            {
                params
                    .entry(name.clone())
                    .or_insert_with(|| Value::String(d.clone()));
            }
        }
        let mut out = BTreeMap::new();
        for (k, v) in params {
            let v = match v {
                Value::String(s) if s.contains(BUILD_PLACEHOLDER) => Value::String(
                    self.build()?
                        .render_text(&s)
                        .map_err(|e| Error::Config(format!("`params: {k}`: {e}")))?,
                ),
                v => v,
            };
            out.insert(k, v);
        }
        Ok(out)
    }
}

/// What a graph's assets are: their declarations, each one's file, each
/// built one's content key, which a step that names it takes into its own,
/// and the capabilities each built one's bytes require.
struct AssetsBuilt {
    declared: Declared,
    files: Vec<PathBuf>,
    keys: BTreeMap<String, [u8; 32]>,
    requires: BTreeMap<String, Vec<String>>,
    /// Each built one's origin and the export of its step it is.
    origins: BTreeMap<String, (Arc<Origin>, String)>,
}

impl AssetsBuilt {
    /// The assets of `config` as declared, none built: what a check, or a
    /// command whose steps name no asset, resolves against.
    fn unbuilt(config: &Value, graph: &Path) -> Result<AssetsBuilt> {
        let declared = declared(config, graph)?;
        let files = asset_files(&declared, &crate::project::root_for_config(graph))?;
        Ok(AssetsBuilt {
            requires: declared.pinned_requires.clone(),
            declared,
            files,
            keys: BTreeMap::new(),
            origins: BTreeMap::new(),
        })
    }

    /// The file `${asset:<name>}` names.
    fn file(&self, name: &str) -> std::result::Result<String, String> {
        file_value(&self.declared, &self.files, name)
    }

    /// The content keys of the assets `values` name, in the order they name
    /// them: a built one's key, a declared file's content.
    fn named<'v>(
        &self,
        values: impl IntoIterator<Item = &'v Value>,
    ) -> std::result::Result<Vec<[u8; 32]>, String> {
        let mut named = Vec::new();
        for v in values {
            for name in placeholders(v)? {
                let at = self.declared.lookup(&name).map_err(|m| match m {
                    Missing::Element(list) => element_refusal(&name, &list),
                    Missing::Undeclared => {
                        format!("`{PLACEHOLDER}{name}}}` names no asset the graph declares")
                    }
                })?;
                for i in at {
                    let member = &self.declared.assets[i];
                    named.push(match self.keys.get(&member.name) {
                        Some(k) => *k,
                        None => cache::source_digest(&self.files[i])?,
                    });
                }
            }
        }
        Ok(named)
    }
}

/// Build every asset `config` (the graph read from `graph`) declares with
/// `build:`, writing each to [`output_path`]. Assets build in waves: each
/// wave every asset whose named assets have built, its steps run side by
/// side. A failed step fails the build, naming the asset, the binding and
/// the stack, with the step's diagnostics.
fn build_steps(
    config: &Value,
    graph: &Path,
    verbose: bool,
    cache: &CacheUse,
    compose: &Compose,
) -> Result<AssetsBuilt> {
    let mut built = AssetsBuilt::unbuilt(config, graph)?;
    let n = built.declared.assets.len();
    let project_root = crate::project::root_for_config(graph);
    let mut context = Context::new(config, graph);
    // Each asset's step's inputs: the assets its `from` and params name.
    let mut deps: Vec<Vec<usize>> = Vec::with_capacity(n);
    let mut done = vec![false; n];
    for (i, asset) in built.declared.assets.iter().enumerate() {
        let Source::Build { from, params, .. } = &asset.source else {
            deps.push(Vec::new());
            done[i] = true;
            continue;
        };
        let mut names: Vec<String> = Vec::new();
        for v in params.values() {
            names.extend(placeholders(v).map_err(Error::Config)?);
        }
        if let Some(name) = from.to_str().and_then(build_step::from_asset) {
            names.push(name.to_string());
        }
        let mut on: Vec<usize> = Vec::new();
        for name in names {
            on.extend(built.declared.lookup(&name).unwrap_or_default());
        }
        deps.push(on);
    }
    loop {
        let wave: Vec<usize> = (0..n)
            .filter(|&i| !done[i] && deps[i].iter().all(|&d| done[d]))
            .collect();
        if wave.is_empty() {
            break;
        }
        let mut steps = Vec::with_capacity(wave.len());
        for &i in &wave {
            let asset = &built.declared.assets[i];
            let Source::Build {
                binding,
                from,
                params,
                output,
                timeout_s,
            } = &asset.source
            else {
                continue;
            };
            let label = step_label(graph, &asset.name, binding);
            let at = |e: String| Error::Config(format!("{label}: {e}"));
            let named = built.named(params.values()).map_err(at)?;
            let file = |name: &str| built.file(name);
            let params = step_params(params, &file).map_err(at)?;
            let params = context.render(binding, &params).map_err(|e| at(bare(e)))?;
            let from = step_from(from, &file, &project_root).map_err(at)?;
            let key = inputs_key(binding, &from, &params);
            steps.push(BuildStep {
                kind: "asset",
                name: asset.name.clone(),
                label: label.clone(),
                binding: binding.clone(),
                from,
                params,
                output: output.clone(),
                target: Some(output_path(&project_root, &key, &asset.name)),
                work_dir: work_dir(&project_root, &key, &asset.name),
                named,
                cache,
                timeout_s: *timeout_s,
            });
        }
        let results = match run_steps(&steps, graph, &project_root, verbose, compose) {
            Ok(r) => r,
            Err(e) => {
                // A stale asset from an earlier build must not stand in for
                // one this build could not make.
                for step in &steps {
                    if let Some(t) = &step.target {
                        let _ = std::fs::remove_file(t);
                    }
                }
                return Err(e);
            }
        };
        for (step, b) in steps.iter().zip(&results) {
            let bytes = b
                .outputs
                .output(&step.output)
                .map_err(|e| Error::Config(format!("{}: {e}", step.label)))?;
            if let Some(t) = &step.target {
                if !std::fs::read(t).is_ok_and(|was| was == bytes) {
                    crate::store_sync::write_file_atomic(t, bytes, false)
                        .map_err(|e| Error::Config(format!("{}: {e}", step.label)))?;
                }
            }
            built.keys.insert(step.name.clone(), b.key);
            built.origins.insert(
                step.name.clone(),
                (Arc::clone(&b.origin), step.output.clone()),
            );
            if let Some(caps) = b.outputs.requires.get(&step.output) {
                built.requires.insert(step.name.clone(), caps.clone());
            }
        }
        for i in wave {
            done[i] = true;
        }
    }
    Ok(built)
}

// ============================================================================
// A blob param's build step
// ============================================================================

/// What becomes of the build steps of a graph.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Steps {
    /// They run: a build, or a comparison of what two graphs build.
    Run { verbose: bool },
    /// A check: none runs and no earlier output is read. Each inline step
    /// is held to its rules and stands as a nominal number of bytes.
    StandIn,
}

/// Bytes a param is checked at when a check does not run the step that
/// gives it its value.
const CHECK_NOMINAL_BLOB: u32 = 1024;

/// The bytes one blob carries: its length is a `u16`.
const MAX_BLOB_BYTES: usize = u16::MAX as usize;

/// One inline step, checked.
struct Inline {
    site: build_step::Site,
    /// The graph, module, param, binding and `from`, for a refusal.
    label: String,
    spec: build_step::Spec,
    from: PathBuf,
    /// The bytes it is checked at.
    nominal: usize,
}

impl Inline {
    /// Whether the step builds from an asset, or its params name one.
    fn names_an_asset(&self) -> bool {
        self.from
            .to_str()
            .and_then(build_step::from_asset)
            .is_some()
            || self
                .spec
                .params
                .values()
                .any(|v| v.as_str().is_some_and(|s| s.contains(PLACEHOLDER)))
    }
}

/// Build all `config` (the graph read from `graph`, its modules resolved by
/// `r`) builds: its `assets:` entries ([`build_steps`]) and its inline steps,
/// each inline step replaced by its bytes ([`build_params`]). Every
/// asset and step is checked before any step runs. What every command that
/// encodes a graph calls, before platform stacks expand.
pub fn build_graph(config: &mut Value, graph: &Path, r: &ModuleResolver, how: Steps) -> Result<()> {
    give_pinned(config, graph)?;
    check_assets(config, graph)?;
    let steps = inline_steps(config, graph, r, how)?;
    let cache = CacheUse::own()?;
    let assets = match how {
        Steps::Run { verbose } => build_steps(config, graph, verbose, &cache, &compose_step)?,
        Steps::StandIn => AssetsBuilt::unbuilt(config, graph)?,
    };
    record_asset_requires(config, &assets, recorded_names);
    give_bytes(config, graph, steps, how, &cache, &compose_step, &assets)
}

/// The assets each param of a module entry names, by param.
type NamedByParam = Vec<(String, Vec<String>)>;

/// [`NamedByParam`] as the resolver recorded it ([`ASSET_NAMES_KEY`]), once it
/// has put values in the placeholders' place.
fn recorded_names(entry: &serde_json::Map<String, Value>) -> NamedByParam {
    let recorded = entry.get(ASSET_NAMES_KEY).and_then(Value::as_object);
    recorded
        .into_iter()
        .flatten()
        .map(|(param, named)| {
            let named = named.as_array().into_iter().flatten();
            let named = named.filter_map(Value::as_str).map(str::to_string);
            (param.clone(), named.collect())
        })
        .collect()
}

/// The same, in a graph as written: its placeholders still say it.
fn written_names(entry: &serde_json::Map<String, Value>) -> NamedByParam {
    let wrapped = entry.get("params").and_then(Value::as_object);
    entry
        .iter()
        .filter(|(k, _)| k.as_str() != "params")
        .chain(wrapped.into_iter().flatten())
        .map(|(param, v)| (param.clone(), placeholders(v).unwrap_or_default()))
        .collect()
}

/// Record on each module entry the capabilities its params' built assets
/// require ([`ASSET_REQUIRES_KEY`]), from the assets `names_of` says each
/// param names: a list's elements each count.
fn record_asset_requires(
    config: &mut Value,
    assets: &AssetsBuilt,
    names_of: fn(&serde_json::Map<String, Value>) -> NamedByParam,
) {
    if assets.requires.is_empty() {
        return;
    }
    let mut scopes: Vec<String> = vec!["/modules".into()];
    let workloads = config
        .get(crate::stack::WORKLOADS_KEY)
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    scopes.extend((0..workloads).map(|i| format!("/{}/{i}/modules", crate::stack::WORKLOADS_KEY)));
    for scope in scopes {
        let Some(Value::Array(entries)) = config.pointer_mut(&scope) else {
            continue;
        };
        for entry in entries.iter_mut().filter_map(Value::as_object_mut) {
            let mut by_param = serde_json::Map::new();
            for (param, names) in names_of(entry) {
                let mut caps: BTreeSet<String> = BTreeSet::new();
                for name in &names {
                    for i in assets.declared.lookup(name).unwrap_or_default() {
                        let member = &assets.declared.assets[i].name;
                        caps.extend(assets.requires.get(member).into_iter().flatten().cloned());
                    }
                }
                if !caps.is_empty() {
                    by_param.insert(
                        param,
                        Value::Array(caps.into_iter().map(Value::String).collect()),
                    );
                }
            }
            if !by_param.is_empty() {
                entry.insert(ASSET_REQUIRES_KEY.into(), Value::Object(by_param));
            }
        }
    }
}

/// Replace every inline step of `config` by what it builds, as
/// `{hex: "…"}` (with `requires:`, the capabilities the step says its
/// output needs, when it says any), so that everything after reads a value
/// written out. The graph's `assets:` build only when an inline step builds
/// from one: a command that compares graphs, or carries one in a package,
/// opens no other asset's file.
pub fn build_params(
    config: &mut Value,
    graph: &Path,
    r: &ModuleResolver,
    how: Steps,
) -> Result<()> {
    give_pinned(config, graph)?;
    let steps = inline_steps(config, graph, r, how)?;
    let cache = CacheUse::own()?;
    let assets = match how {
        Steps::Run { verbose } if steps.iter().any(Inline::names_an_asset) => {
            build_steps(config, graph, verbose, &cache, &compose_step)?
        }
        _ => AssetsBuilt::unbuilt(config, graph)?,
    };
    give_bytes(config, graph, steps, how, &cache, &compose_step, &assets)
}

/// [`build_params`] for a page's graph a package carries, and every step
/// under its `assets:` run as well: a browser runs none, so the package
/// carries what they write. Each such entry becomes a path entry naming the
/// file `file_of` gives its asset, relative to the graph; the assets come
/// back with their bytes, in declaration order, for the caller to put there.
///
/// An entry that waits for a launch (its file is a param's) is left as
/// written: no step here depends on one ([`build_step::settle_for_package`]).
/// What the built assets require of the modules that open them is settled
/// here too, as the `variant:` of each, since a file says nothing of it.
pub fn build_page(
    config: &mut Value,
    graph: &Path,
    r: &ModuleResolver,
    file_of: &dyn Fn(&str) -> String,
    verbose: bool,
) -> Result<Vec<(String, Vec<u8>)>> {
    let how = Steps::Run { verbose };
    give_pinned(config, graph)?;
    let mut fixed = config.clone();
    if let Some(entries) = fixed.get_mut(ASSETS_KEY).and_then(Value::as_array_mut) {
        entries.retain(|e| !build_step::waits_for_launch(e));
    }
    check_assets(&fixed, graph)?;
    let steps = inline_steps(config, graph, r, how)?;
    let cache = CacheUse::own()?;
    let assets = build_steps(&fixed, graph, verbose, &cache, &compose_step)?;
    give_bytes(config, graph, steps, how, &cache, &compose_step, &assets)?;

    let mut asks = config.clone();
    record_asset_requires(&mut asks, &assets, written_names);
    let chosen = crate::module_resolver::chosen_variants(&asks, r)?;
    crate::module_resolver::apply_chosen(config, &chosen);

    let mut carried = Vec::new();
    for (asset, file) in assets.declared.assets.iter().zip(&assets.files) {
        if matches!(asset.source, Source::Build { .. }) {
            let bytes = std::fs::read(file).map_err(|e| {
                Error::Config(format!(
                    "graph `{}`: asset '{}': {}: {e}",
                    graph.display(),
                    asset.name,
                    file.display()
                ))
            })?;
            carried.push((asset.name.clone(), bytes));
        }
    }
    let entries = config.get_mut(ASSETS_KEY).and_then(Value::as_array_mut);
    for entry in entries.into_iter().flatten() {
        let Some(name) = entry
            .get("build")
            .and_then(|_| entry.get("name"))
            .and_then(Value::as_str)
        else {
            continue;
        };
        let path = if assets.declared.is_list(name) {
            let members = assets.declared.lookup(name).unwrap_or_default();
            let files = members.into_iter().map(|i| &assets.declared.assets[i].name);
            Value::Array(files.map(|n| Value::String(file_of(n))).collect())
        } else {
            Value::String(file_of(name))
        };
        *entry = json!({ "name": name, "path": path });
    }
    Ok(carried)
}

/// Put in `config` the pinned bytes of each blob param whose whole value
/// names a published output, `{ from: "@<project>/<name>:<version>" }`, as
/// `{hex: "…"}` with the capabilities they require. No step runs for them.
fn give_pinned(config: &mut Value, graph: &Path) -> Result<()> {
    let project_root = crate::project::root_for_config(graph);
    for (at, text) in data::blob_values(config) {
        let refused = |e: String| {
            Error::Config(format!(
                "graph `{}`: {at}: `from: {text}`: {e}",
                graph.display()
            ))
        };
        let r = data::reference(&text)
            .unwrap_or_else(|| Err(format!("`{text}` names no published output")))
            .map_err(refused)?;
        let pinned = data::pinned(&project_root, &r).map_err(refused)?;
        let bytes = std::fs::read(&pinned.file)
            .map_err(|e| refused(format!("{}: {e}", pinned.file.display())))?;
        if bytes.len() > MAX_BLOB_BYTES {
            return Err(refused(format!(
                "the output is {} bytes, over the {MAX_BLOB_BYTES} a blob carries",
                bytes.len()
            )));
        }
        if let Some(v) = config.pointer_mut(&at) {
            *v = blob_value(&bytes, pinned.requires);
        }
    }
    Ok(())
}

/// A blob param's value, its bytes written out, with the capabilities they
/// require when they require any.
fn blob_value(bytes: &[u8], requires: Vec<String>) -> Value {
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    if requires.is_empty() {
        json!({ "hex": hex })
    } else {
        json!({ "hex": hex, "requires": requires })
    }
}

/// What a published output builds: its bytes, the capabilities they
/// require, and the step's content key.
pub struct BuiltOutput {
    pub bytes: Vec<u8>,
    pub requires: Vec<String>,
    /// The media type the step's stack declares for the output, if any.
    pub media_type: Option<String>,
    pub provenance: crate::data::Provenance,
}

/// Run the step a published-output document (`path`) holds, as an
/// `assets:` entry of a graph of its own, and return the output it names.
pub fn build_output(doc: &data::Document, path: &Path, verbose: bool) -> Result<BuiltOutput> {
    let mut entry = doc.step.clone();
    entry.insert("name".into(), Value::String(doc.name.clone()));
    let config = json!({ ASSETS_KEY: [Value::Object(entry)] });
    check_assets(&config, path)?;
    let cache = CacheUse::own()?;
    let built = build_steps(&config, path, verbose, &cache, &compose_step)?;
    let file = built
        .files
        .first()
        .ok_or_else(|| Error::Config(format!("{}: the document builds nothing", path.display())))?;
    let bytes = std::fs::read(file)
        .map_err(|e| Error::Config(format!("{}: {}: {e}", path.display(), file.display())))?;
    let (origin, output) = built.origins.get(&doc.name).ok_or_else(|| {
        Error::Config(format!(
            "{}: the document's step did not run",
            path.display()
        ))
    })?;
    Ok(BuiltOutput {
        requires: built.requires.get(&doc.name).cloned().unwrap_or_default(),
        media_type: origin.media_types.get(output).cloned(),
        provenance: origin.provenance(output, &bytes),
        bytes,
    })
}

/// The inline steps of `config`, each held to its rules: its binding names a
/// stack that fits a build step, its `from` exists, and its param is a blob.
fn inline_steps(
    config: &Value,
    graph: &Path,
    r: &ModuleResolver,
    how: Steps,
) -> Result<Vec<Inline>> {
    let project_root = crate::project::root_for_config(graph);
    build_step::sites(config)
        .into_iter()
        .map(|site| {
            let label = format!("graph `{}`: {}", graph.display(), site.label(config));
            let at = |e: String| Error::Config(format!("{label}: {e}"));
            let step = site.step(config).as_object().cloned().unwrap_or_default();
            let spec = build_step::parse_inline(&step).map_err(at)?;
            let from = PathBuf::from(&spec.from[0]);
            check_from(&from, &project_root).map_err(at)?;
            check_bound(&spec.binding, &spec.output, &project_root, &mut Vec::new()).map_err(at)?;
            let nominal = check_blob(&site, config, r, how).map_err(at)?;
            Ok(Inline {
                site,
                label,
                spec,
                from,
                nominal,
            })
        })
        .collect()
}

/// Check the inline steps of `modules`, a stack document's on its own: what
/// [`inline_steps`] checks, a param's type by every module ABI the project
/// has a build of its module for ([`check_blob_anywhere`]).
pub fn check_stack_steps(modules: &Value, stack: &Path) -> Result<()> {
    let project_root = crate::project::root_for_config(stack);
    for site in build_step::sites(modules) {
        let at = |e: String| {
            Error::Config(format!(
                "stack `{}`: {}: {e}",
                stack.display(),
                site.label(modules)
            ))
        };
        let step = site.step(modules).as_object().cloned().unwrap_or_default();
        let spec = build_step::parse_inline(&step).map_err(at)?;
        check_from(Path::new(&spec.from[0]), &project_root).map_err(at)?;
        check_bound(&spec.binding, &spec.output, &project_root, &mut Vec::new()).map_err(at)?;
        check_blob_anywhere(&site, modules, &project_root).map_err(at)?;
    }
    Ok(())
}

/// Refuse an inline step of a stack on a param that is no blob. A stack has
/// no target, so its module is asked for under every module ABI the
/// project's targets name, and each build found must give the param the
/// type. A module the project has nowhere is refused; one it has not built
/// yet declares no types to read, and the check says so.
fn check_blob_anywhere(
    site: &build_step::Site,
    modules: &Value,
    project_root: &Path,
) -> std::result::Result<(), String> {
    let (name, ty, variant) = crate::module_resolver::entry_identity(site.entry(modules))
        .ok_or("the module has no name or type")?;
    if [Some(ty), variant]
        .into_iter()
        .flatten()
        .any(|t| t.contains("${"))
    {
        return Ok(());
    }
    let mut seen = BTreeSet::new();
    let mut missing = None;
    let (mut found, mut typed) = (false, false);
    for target in crate::target::list_targets(project_root) {
        let desc = crate::target::load_target(&target, project_root).map_err(bare)?;
        let abi = desc.module_abi().to_string();
        if abi.is_empty() || !seen.insert(abi.clone()) {
            continue;
        }
        let shelf = project_root.join(crate::modules_build::modules_dir_for(&desc));
        let r = ModuleResolver::for_project(
            project_root,
            crate::module_resolver::Abi::Module(abi),
            Some(shelf),
        )
        .map_err(bare)?;
        match r.require(name, ty, variant) {
            Err(e) => missing = Some(bare(e)),
            Ok(module) => {
                found = true;
                if let Some(schema) = crate::schema::param_schema(&module).map_err(bare)? {
                    blob_param(&schema, ty, &site.param)?;
                    typed = true;
                }
            }
        }
    }
    if !found {
        return Err(missing.unwrap_or_else(|| "the project has no target".to_string()));
    }
    if !typed {
        crate::report::err(format_args!(
            "  {}: module type '{ty}' is not built, so the param's type is not checked",
            site.name()
        ));
    }
    Ok(())
}

/// An error's text without the prefix of the refusal it goes into.
fn bare(e: Error) -> String {
    match e {
        Error::Config(m) | Error::Module(m) => m,
        e => e.to_string(),
    }
}

/// The blob param `param` of module type `ty`, whose params are `schema`:
/// refused when there is none or it is of another type.
fn blob_param<'a>(
    schema: &'a crate::schema::ParamSchema,
    ty: &str,
    param: &str,
) -> std::result::Result<&'a crate::schema::SchemaParam, String> {
    use crate::schema::ParamType;
    let found = schema
        .find(param)
        .ok_or_else(|| format!("module type '{ty}' has no param '{param}'"))?;
    let what = match found.ptype {
        ParamType::Blob => return Ok(found),
        ParamType::U8 => "a u8",
        ParamType::U16 => "a u16",
        ParamType::U32 => "a u32",
        ParamType::Str | ParamType::StrChunked => "a string",
        ParamType::U16Array => "a u16 array",
    };
    Err(format!(
        "`build:` gives bytes, which only a blob param takes, and '{param}' of module type \
         '{ty}' is {what}"
    ))
}

/// Refuse an inline step on a param that is no blob. Returns the bytes the
/// param is checked at: [`CHECK_NOMINAL_BLOB`], held inside the bounds the
/// param declares.
fn check_blob(
    site: &build_step::Site,
    config: &Value,
    r: &ModuleResolver,
    how: Steps,
) -> std::result::Result<usize, String> {
    let (name, ty, variant) = crate::module_resolver::entry_identity(site.entry(config))
        .ok_or("the module has no name or type")?;
    let module = r.require(name, ty, variant).map_err(bare)?;
    let Some(schema) = crate::schema::param_schema(&module).map_err(bare)? else {
        // Not built, so its params' types are not at hand: a check goes on
        // as it does for the module's other params, and a build cannot.
        return match (how, module.module_info()) {
            (Steps::Run { .. }, Err(e)) => Err(bare(e)),
            _ => Ok(CHECK_NOMINAL_BLOB as usize),
        };
    };
    let param = blob_param(&schema, ty, &site.param)?;
    Ok(CHECK_NOMINAL_BLOB.max(param.min).min(param.max) as usize)
}

/// Put in `config` the bytes of each of `steps`, or their stand-ins, the
/// assets they name resolved against `assets`. The steps run side by side
/// ([`run_steps`]).
fn give_bytes(
    config: &mut Value,
    graph: &Path,
    steps: Vec<Inline>,
    how: Steps,
    cache: &CacheUse,
    compose: &Compose,
    assets: &AssetsBuilt,
) -> Result<()> {
    let project_root = crate::project::root_for_config(graph);
    let mut context = Context::new(config, graph);
    let mut resolved = Vec::with_capacity(steps.len());
    for step in &steps {
        let at = |e: String| Error::Config(format!("{}: {e}", step.label));
        let file = |name: &str| assets.file(name);
        let params = step_params(&step.spec.params, &file).map_err(at)?;
        let from = step_from(&step.from, &file, &project_root).map_err(at)?;
        let named = match how {
            Steps::StandIn => Vec::new(),
            Steps::Run { .. } => assets.named(step.spec.params.values()).map_err(at)?,
        };
        resolved.push((params, from, named));
    }
    let values: Vec<(Vec<u8>, Vec<String>)> = match how {
        Steps::StandIn => steps
            .iter()
            .map(|step| {
                crate::report::err(format_args!(
                    "  {}: built by @{} from {}; checked at a nominal {} bytes",
                    step.site.name(),
                    step.spec.binding,
                    step.from.display(),
                    step.nominal
                ));
                (vec![0; step.nominal], Vec::new())
            })
            .collect(),
        Steps::Run { verbose } => {
            let mut runs = Vec::with_capacity(steps.len());
            for (step, (params, from, named)) in steps.iter().zip(resolved) {
                let params = context
                    .render(&step.spec.binding, &params)
                    .map_err(|e| Error::Config(format!("{}: {}", step.label, bare(e))))?;
                let key = inputs_key(&step.spec.binding, &from, &params);
                runs.push(BuildStep {
                    kind: "param",
                    name: step.site.name(),
                    label: step.label.clone(),
                    binding: step.spec.binding.clone(),
                    from,
                    params,
                    output: step.spec.output.clone(),
                    target: None,
                    work_dir: work_dir(&project_root, &key, INLINE_DIR),
                    named,
                    cache,
                    timeout_s: step.spec.timeout_s,
                });
            }
            let built = run_steps(&runs, graph, &project_root, verbose, compose)?;
            let mut values = Vec::with_capacity(runs.len());
            for (step, b) in runs.iter().zip(built) {
                let bytes = b
                    .outputs
                    .output(&step.output)
                    .map_err(|e| Error::Config(format!("{}: {e}", step.label)))?;
                let requires = b
                    .outputs
                    .requires
                    .get(&step.output)
                    .cloned()
                    .unwrap_or_default();
                values.push((bytes.to_vec(), requires));
            }
            values
        }
    };
    for (step, (bytes, requires)) in steps.into_iter().zip(values) {
        if bytes.len() > MAX_BLOB_BYTES {
            return Err(Error::Config(format!(
                "{}: the step wrote {} bytes, over the {MAX_BLOB_BYTES} a blob carries",
                step.label,
                bytes.len()
            )));
        }
        step.site.set(config, blob_value(&bytes, requires));
    }
    Ok(())
}

/// The work directory of an inline step, under its inputs' key. A leading
/// `.` keeps it apart from every asset's, whose name has none.
const INLINE_DIR: &str = ".inline";

/// The bound a step runs under: the asset's own, else its stack's, else
/// [`DEFAULT_STEP_TIMEOUT_S`].
fn step_timeout(asset: Option<u32>, stack: Option<u32>) -> std::time::Duration {
    std::time::Duration::from_secs(u64::from(asset.or(stack).unwrap_or(DEFAULT_STEP_TIMEOUT_S)))
}

/// Why a build step did not produce an output.
enum StepFailure {
    /// The runtime could not be started.
    Spawn(std::io::Error),
    /// The step ran past its bound and was killed with every process in its
    /// group; what it had written to stderr.
    TimedOut(String),
}

/// Run a build step's `cmd` to completion within `timeout`, its stdout and
/// stderr captured, its stdin closed.
///
/// The step is tied to this process (`cli::commands_c::tie_to_parent`: it
/// dies with `fluxor build`, so a killed build leaves no runtime behind)
/// and runs in a process group of its own, so that at the bound it is
/// killed together with every process it spawned: a runtime forks a spawner
/// and its host providers, and each of those is tied to its parent in turn.
/// `run_tied` is not used here: it waits with no bound and leaves the step's
/// streams on the terminal, and a step's stdout is the asset's bytes.
fn run_step(
    mut cmd: std::process::Command,
    timeout: std::time::Duration,
) -> std::result::Result<std::process::Output, StepFailure> {
    use std::os::unix::process::CommandExt as _;
    use std::process::Stdio;
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    let mut child = crate::tie_to_parent(&mut cmd)
        .and_then(|c| c.spawn())
        .map_err(StepFailure::Spawn)?;
    let pid = child.id() as i32;
    // Both pipes drained as they fill, so a step that writes more than a
    // pipe holds to either is never stalled on the other.
    let drain = |mut r: Option<std::process::ChildStdout>,
                 mut e: Option<std::process::ChildStderr>| {
        let out = std::thread::spawn(move || {
            let mut v = Vec::new();
            if let Some(r) = r.as_mut() {
                let _ = std::io::Read::read_to_end(r, &mut v);
            }
            v
        });
        let err = std::thread::spawn(move || {
            let mut v = Vec::new();
            if let Some(e) = e.as_mut() {
                let _ = std::io::Read::read_to_end(e, &mut v);
            }
            v
        });
        (out, err)
    };
    let (out, err) = drain(child.stdout.take(), child.stderr.take());
    let started = std::time::Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().map_err(StepFailure::Spawn)? {
            break Some(status);
        }
        if started.elapsed() >= timeout {
            break None;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    let Some(status) = status else {
        // SAFETY: the group is the step's own (`process_group(0)`), led by
        // a child this process spawned and has not reaped.
        unsafe {
            libc::kill(-pid, libc::SIGKILL);
        }
        let _ = child.wait();
        let _ = out.join();
        let stderr = err.join().unwrap_or_default();
        return Err(StepFailure::TimedOut(
            String::from_utf8_lossy(&stderr).into_owned(),
        ));
    };
    Ok(std::process::Output {
        status,
        stdout: out.join().unwrap_or_default(),
        stderr: err.join().unwrap_or_default(),
    })
}

/// How a refusal names one build step.
fn step_label(graph: &Path, name: &str, binding: &str) -> String {
    format!(
        "graph `{}`: asset '{name}' (`build: \"@{binding}\"`)",
        graph.display()
    )
}

/// One build step, its inputs resolved.
struct BuildStep<'a> {
    /// What it builds, for a report: `asset` or `param`.
    kind: &'static str,
    name: String,
    /// How a refusal names it: its graph, what it builds and its binding.
    label: String,
    binding: String,
    from: PathBuf,
    params: BTreeMap<String, Value>,
    /// The export of its stack its value is.
    output: String,
    /// Where its value lands ([`output_path`]), when it builds a file.
    target: Option<PathBuf>,
    /// Where its build-step graph, its image and its outputs are written
    /// ([`work_dir`]).
    work_dir: PathBuf,
    /// The content keys of the assets its params name, in order.
    named: Vec<[u8; 32]>,
    cache: &'a CacheUse,
    /// The step's own wall-clock bound, seconds.
    timeout_s: Option<u32>,
}

/// Refuse a stack that does not give the output a step takes.
fn check_output(stack: &crate::stack::Stack, output: &str) -> std::result::Result<(), String> {
    if stack.exports.contains_key(output) {
        return Ok(());
    }
    Err(format!(
        "the stack exports no `{output}` — a build step's value is one of its stack's byte \
         exports (`output` unless the step names another with `output:`); it exports: {}",
        stack.exports.keys().cloned().collect::<Vec<_>>().join(", ")
    ))
}

/// The directory, under a step's work directory, its outputs are written
/// in: the runtime runs in the work directory, and its graph names this.
const STEP_OUT_DIR: &str = "out";

/// Compose a build step's image around the stack its binding names,
/// against the runtime of the build host, under the step's work directory;
/// its outputs are written under `<work dir>/out`.
fn compose_step(
    step: &BuildStep<'_>,
    what: &str,
    graph: &Path,
    project_root: &Path,
    verbose: bool,
) -> Result<Composed> {
    let dir = &step.work_dir;
    let stack = crate::stack::load_bound(
        &step.binding,
        &crate::stack::IncludeContext {
            graph_dir: dir,
            project_root,
            store_root: None,
            params: &BTreeMap::new(),
        },
    )
    .map_err(|e| Error::Config(format!("{what}: {e}")))?;
    let what = format!("{what}, stack '{}'", stack.name);
    let timeout = step_timeout(step.timeout_s, stack.timeout_s);
    check_output(&stack, &step.output).map_err(|e| Error::Config(format!("{what}: {e}")))?;
    let exports: BTreeSet<String> = stack.exports.keys().cloned().collect();
    let files = step_files(&exports).map_err(|e| Error::Config(format!("{what}: {e}")))?;
    // Relative, so the composed image, and with it the step's key, names
    // nothing of where this build keeps its work: the step runs in `dir`.
    let files_dir = Path::new(STEP_OUT_DIR);

    let graph_value = build_step_graph(
        crate::target::build_host()?.name,
        &step.binding,
        &step.from,
        &step.params,
        &files,
        &exports,
        files_dir,
    );
    let yaml = serde_yaml::to_string(&graph_value)
        .map_err(|e| Error::Config(format!("{what}: serialise build-step graph: {e}")))?;
    let step_path = dir.join("build.yaml");
    std::fs::write(
        &step_path,
        format!(
            "# Auto-generated by `fluxor build {}` for {} '{}'.\n\
             # DO NOT EDIT — overwritten on every build.\n{yaml}",
            graph.display(),
            step.kind,
            step.name
        ),
    )?;
    // The step's image runs here, so it pins this node's providers even
    // inside a check. Its report is held: the step's own line says what it
    // built.
    let built = crate::report::held(verbose, || {
        crate::config::compose_to_run(|| {
            crate::build_one_from(&step_path, Some(&dir.join("node.img")), None, verbose)
        })
    })
    .map_err(|e| Error::Config(format!("{what}: building its build-step graph: {e}")))?;

    let runtime = built.runtime.clone().ok_or_else(|| {
        Error::Config(format!(
            "{what}: the build-step graph's target is no process host with a runtime binary"
        ))
    })?;
    if !runtime.is_file() {
        return Err(Error::Config(format!(
            "{what}: no host runtime at {} to run the build step — run `fluxor sync`",
            runtime.display()
        )));
    }
    Ok(Composed {
        image: built.output_path,
        runtime,
        media_types: stack.media_types,
        stack: stack.name,
        timeout,
        outputs: files
            .into_iter()
            .map(|(export, _, file)| (export, dir.join(STEP_OUT_DIR).join(file)))
            .collect(),
    })
}

/// A step ready to run, or already done: by this process, or in the cache.
enum Prepared {
    Done(Built),
    Run(Box<Job>),
}

/// A composed step's run: everything [`execute`] needs, owned.
struct Job {
    what: String,
    kind: &'static str,
    name: String,
    binding: String,
    stack: String,
    from: PathBuf,
    key: [u8; 32],
    /// The step's identity in this process ([`Ran::key`]).
    same: [u8; 32],
    /// `verify`: what the cache holds for the key, to compare.
    cached: Option<Vec<u8>>,
    image: PathBuf,
    runtime: PathBuf,
    /// Where the step runs: its outputs land under it ([`STEP_OUT_DIR`]).
    work_dir: PathBuf,
    depfile: PathBuf,
    timeout: std::time::Duration,
    outputs: Vec<(String, PathBuf)>,
    cache_dir: Option<PathBuf>,
    ran: Arc<Ran>,
    origin: Arc<Origin>,
}

/// Compose `step` and take its key, or find it done: by this process, or
/// in the cache.
fn prepare(
    step: &BuildStep<'_>,
    graph: &Path,
    project_root: &Path,
    verbose: bool,
    compose: &Compose,
) -> Result<Prepared> {
    let what = step.label.clone();
    if !step.from.exists() {
        return Err(Error::Config(format!(
            "{what}: `from:` {} does not exist",
            step.from.display()
        )));
    }
    let source =
        cache::source_digest(&step.from).map_err(|e| Error::Config(format!("{what}: {e}")))?;
    let same = Ran::key(project_root, step, &source);
    if let Some(built) = step.cache.ran.get(&same) {
        return Ok(Prepared::Done(built));
    }
    std::fs::create_dir_all(&step.work_dir)?;
    let Composed {
        image,
        runtime,
        stack,
        timeout,
        outputs,
        media_types,
    } = compose(step, &what, graph, project_root, verbose)?;
    let what = format!("{what}, stack '{stack}'");
    // The step's content key: what runs (the composed image), what runs it,
    // and what it reads.
    let image_digest = cache::file_digest(&image)
        .map_err(|e| Error::Config(format!("{what}: {}: {e}", image.display())))?;
    let runtime_digest = cache::runtime_digest(&runtime)
        .map_err(|e| Error::Config(format!("{what}: {}: {e}", runtime.display())))?;
    let key = cache::step_key(&image_digest, &runtime_digest, &source, &step.named);
    let image_bytes = std::fs::read(&image)
        .map_err(|e| Error::Config(format!("{what}: {}: {e}", image.display())))?;
    let (modules, config) = Origin::image_parts(&image_bytes);
    let origin = Arc::new(Origin {
        binding: step.binding.clone(),
        image: image_digest,
        modules,
        config,
        runtime: runtime_digest,
        source,
        inputs: step.named.clone(),
        key,
        media_types,
    });
    let (cache_dir, mode) = (step.cache.dir.clone(), step.cache.mode);
    let cached = match (mode, &cache_dir) {
        (cache::Mode::Refresh, _) | (_, None) => None,
        (_, Some(d)) => cache::get(d, &key),
    };
    let decoded = cached.as_deref().and_then(bundle::decode);
    if let (cache::Mode::Use, Some(files)) = (mode, decoded) {
        let outputs = Outputs::read(files)
            .map_err(|e| Error::Config(format!("{what}: the cached outputs: {e}")))?;
        eprintln!(
            "  {} '{}': from cache (@{}, stack '{stack}', key {}): {}",
            step.kind,
            step.name,
            step.binding,
            short(&key),
            outputs.summary()
        );
        let built = Built {
            key,
            outputs: Arc::new(outputs),
            origin,
        };
        step.cache.ran.put(same, &built);
        return Ok(Prepared::Done(built));
    }
    Ok(Prepared::Run(Box::new(Job {
        what,
        kind: step.kind,
        name: step.name.clone(),
        binding: step.binding.clone(),
        stack,
        from: step.from.clone(),
        key,
        same,
        // Only `verify` compares a run with the entry; `use` reached here
        // with no entry it could read, and the run replaces it.
        cached: cached.filter(|_| mode == cache::Mode::Verify),
        image,
        runtime,
        depfile: step.work_dir.join("read.deps"),
        work_dir: step.work_dir.clone(),
        timeout,
        outputs,
        cache_dir,
        ran: Arc::clone(&step.cache.ran),
        origin,
    })))
}

/// A key's first six bytes, as a report shows it.
fn short(key: &[u8; 32]) -> String {
    key[..6].iter().map(|b| format!("{b:02x}")).collect()
}

/// Run a composed step: its runtime on its image, then its outputs read
/// from the files the run wrote, held to the cache in `verify`, and put in
/// the cache.
fn execute(job: &Job, verbose: bool) -> Result<Built> {
    let what = &job.what;
    let _ = std::fs::remove_file(&job.depfile);
    let mut cmd = std::process::Command::new(&job.runtime);
    cmd.arg("--image")
        .arg(&job.image)
        .arg("--depfile")
        .arg(&job.depfile);
    cmd.current_dir(&job.work_dir);
    let output = match run_step(cmd, job.timeout) {
        Ok(o) => o,
        Err(StepFailure::Spawn(e)) => {
            return Err(Error::Config(format!(
                "{what}: running {}: {e}",
                job.runtime.display()
            )))
        }
        Err(StepFailure::TimedOut(stderr)) => {
            if verbose {
                eprint!("{stderr}");
            }
            return Err(Error::Config(format!(
                "build step {} exceeded {} s ({what}, building from {})",
                job.name,
                job.timeout.as_secs(),
                job.from.display()
            )));
        }
    };
    let stderr = String::from_utf8_lossy(&output.stderr);
    if verbose {
        eprint!("{stderr}");
    }
    // Each output's file is in place only once its stream ended whole
    // (`cli_out`); an export that is no output (`requires`) may be empty.
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut failure = (!output.status.success()).then(|| match output.status.code() {
        Some(code) => format!("exited with status {code}"),
        None => format!("was stopped ({})", output.status),
    });
    if failure.is_none() {
        for (export, file) in &job.outputs {
            match std::fs::read(file) {
                Ok(b) if b.is_empty() && export != "requires" => {
                    failure = Some(format!("produced no `{export}`"));
                    break;
                }
                Ok(b) => {
                    files.insert(export.clone(), b);
                }
                Err(_) => {
                    failure = Some(format!("did not write `{export}` whole"));
                    break;
                }
            }
        }
    }
    if let Some(failure) = failure {
        let lines = diagnostics(&stderr);
        let detail = if lines.is_empty() {
            "\n  (the build step wrote no diagnostics; `fluxor build -v` shows the runtime's log)"
                .to_string()
        } else {
            lines.iter().map(|l| format!("\n  {l}")).collect()
        };
        return Err(Error::Config(format!(
            "{what}: building from {} {failure}:{detail}",
            job.from.display()
        )));
    }
    let short = short(&job.key);
    let entry = bundle::encode(&files);
    if let Some(was) = &job.cached {
        // `verify`: the same inputs must make the same entry, or the cache
        // could stand in for a different output.
        if *was != entry {
            return Err(Error::Config(format!(
                "{what}: the step is not deterministic — the same inputs (key {short}) built \
                 different outputs before and now, though every file it read was unchanged; a \
                 build step writes the same bytes for the same inputs"
            )));
        }
    }
    let outputs =
        Outputs::read(files.clone()).map_err(|e| Error::Config(format!("{what}: {e}")))?;
    if let Some(d) = &job.cache_dir {
        let deps = cache::read_deps(&job.depfile)
            .map_err(|e| Error::Config(format!("{what}: what the step read: {e}")))?;
        cache::put(d, &job.key, &entry, &deps, cache::LIMIT_BYTES)
            .map_err(|e| Error::Config(format!("{what}: the asset cache: {e}")))?;
    }
    eprintln!(
        "  {} '{}': built by @{} (stack '{}', key {short}): {}",
        job.kind,
        job.name,
        job.binding,
        job.stack,
        outputs.summary()
    );
    // A step that succeeds may still have something to say (a glyph a font
    // bake left out); its diagnostics are shown, as a failure's are.
    if !verbose {
        for line in diagnostics(&stderr) {
            eprintln!("    {}: {line}", job.name);
        }
    }
    let built = Built {
        key: job.key,
        outputs: Arc::new(outputs),
        origin: Arc::clone(&job.origin),
    };
    job.ran.put(job.same, &built);
    Ok(built)
}

/// Run `steps`, giving each its outputs in order. Composing reads and
/// writes the composer's process-wide state, so steps are composed one
/// after another; their runs, each a process of its own, go side by side,
/// as many at once as the build host has cores. Steps alike run once.
fn run_steps(
    steps: &[BuildStep<'_>],
    graph: &Path,
    project_root: &Path,
    verbose: bool,
    compose: &Compose,
) -> Result<Vec<Built>> {
    let mut prepared = Vec::with_capacity(steps.len());
    for step in steps {
        prepared.push(prepare(step, graph, project_root, verbose, compose)?);
    }
    // The first of each identity runs; a later alike takes its outputs.
    let mut first: BTreeMap<[u8; 32], usize> = BTreeMap::new();
    let mut runs: Vec<usize> = Vec::new();
    for (k, p) in prepared.iter().enumerate() {
        if let Prepared::Run(job) = p {
            if let std::collections::btree_map::Entry::Vacant(e) = first.entry(job.same) {
                e.insert(k);
                runs.push(k);
            }
        }
    }
    let ran = in_parallel(runs.len(), |r| match &prepared[runs[r]] {
        Prepared::Run(job) => execute(job, verbose),
        Prepared::Done(b) => Ok(b.clone()),
    });
    let mut by_index: BTreeMap<usize, Built> = BTreeMap::new();
    for (r, result) in runs.iter().zip(ran) {
        let built = result.ok_or_else(|| Error::Config("a build step's run was lost".into()))??;
        by_index.insert(*r, built);
    }
    prepared
        .into_iter()
        .map(|p| match p {
            Prepared::Done(b) => Ok(b),
            Prepared::Run(job) => first
                .get(&job.same)
                .and_then(|k| by_index.get(k))
                .cloned()
                .ok_or_else(|| Error::Config(format!("{}: its run was lost", job.what))),
        })
        .collect()
}

/// `f(0) .. f(n - 1)`, as many at once as the host has cores; each result
/// in its place, `None` only for a run whose thread died.
fn in_parallel<T: Send>(n: usize, f: impl Fn(usize) -> T + Sync) -> Vec<Option<T>> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let width = std::thread::available_parallelism()
        .map_or(1, std::num::NonZero::get)
        .min(n)
        .max(1);
    let next = AtomicUsize::new(0);
    let slots: Vec<Mutex<Option<T>>> = (0..n).map(|_| Mutex::new(None)).collect();
    std::thread::scope(|s| {
        for _ in 0..width {
            s.spawn(|| loop {
                let k = next.fetch_add(1, Ordering::Relaxed);
                if k >= n {
                    break;
                }
                let r = f(k);
                if let Ok(mut slot) = slots[k].lock() {
                    *slot = Some(r);
                }
            });
        }
    });
    slots
        .into_iter()
        .map(|m| m.into_inner().ok().flatten())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each asset's file under project root `/p`.
    fn files_of(assets: &[Asset]) -> Vec<PathBuf> {
        files_under(assets, Path::new("/p"))
    }

    /// Each asset's file under project root `root`.
    fn files_under(assets: &[Asset], root: &Path) -> Vec<PathBuf> {
        let declared = Declared {
            assets: assets.to_vec(),
            ..Declared::default()
        };
        asset_files(&declared, root).unwrap()
    }

    /// A graph from YAML naming the fixture process host as `$HOST`.
    fn graph(yaml: &str) -> Value {
        serde_yaml::from_str(&crate::test_host::sub(yaml)).unwrap()
    }

    const DECLARED: &str = "target: $HOST\nassets:\n  - { name: page.doc, build: \"@compiler\", \
                            from: ../docs/page.html }\n  - { path: art/logo.png, name: logo }\n  \
                            - art/font.bin\nmodules:\n  - name: m\n    document: \
                            ${asset:page.doc}\n    logo: \"logo at ${asset:logo}\"\n    font: \
                            ${asset:font.bin}\n";

    #[test]
    fn entries_parse_with_paths_relative_to_the_graph() {
        let g = Path::new("/p/examples/probe/g.yaml");
        let assets = parse(&graph(DECLARED), g).unwrap();
        assert_eq!(
            assets,
            vec![
                Asset {
                    name: "page.doc".into(),
                    source: Source::Build {
                        binding: "compiler".into(),
                        from: "/p/examples/docs/page.html".into(),
                        params: BTreeMap::new(),
                        output: "output".into(),
                        timeout_s: None,
                    },
                    list: None,
                },
                Asset {
                    name: "logo".into(),
                    source: Source::File("/p/examples/probe/art/logo.png".into()),
                    list: None,
                },
                Asset {
                    name: "font.bin".into(),
                    source: Source::File("/p/examples/probe/art/font.bin".into()),
                    list: None,
                },
            ]
        );
        let key = inputs_key(
            "compiler",
            Path::new("/p/examples/docs/page.html"),
            &BTreeMap::new(),
        );
        assert_eq!(
            asset_files(
                &Declared {
                    assets: assets.clone(),
                    ..Declared::default()
                },
                Path::new("/p")
            )
            .unwrap(),
            [
                PathBuf::from(format!("/p/target/assets/{key}/page.doc")),
                PathBuf::from("/p/examples/probe/art/logo.png"),
                PathBuf::from("/p/examples/probe/art/font.bin"),
            ]
        );
    }

    #[test]
    fn malformed_entries_are_refused_naming_the_entry() {
        let g = Path::new("/p/g.yaml");
        let refuse = |entry: &str| {
            parse(&graph(&format!("assets:\n  - {entry}\n")), g)
                .unwrap_err()
                .to_string()
        };
        for (entry, want) in [
            (
                "{ name: a, path: x, build: \"@c\", from: y }",
                "takes `path:` or `build:`, not both",
            ),
            ("{ name: a, build: \"@c\" }", "needs `from:`"),
            ("{ build: \"@c\", from: y }", "needs a `name:`"),
            (
                "{ name: a, build: compiler, from: y }",
                "must name a bound stack, `@<name>`",
            ),
            (
                "{ name: a, path: x, from: y }",
                "`from:` belongs to a build step",
            ),
            ("{ name: a }", "names no file"),
            ("{ name: a, path: x, size: 3 }", "unknown key `size`"),
            (
                "{ name: a, path: x, params: { k: v } }",
                "`params:` belongs to a build step",
            ),
            (
                "{ name: a, build: \"@c\", from: y, params: [1] }",
                "`params:` must be a map",
            ),
            (
                "{ name: a, build: \"@c\", from: y, params: { input: z } }",
                "cannot set `input`",
            ),
            (
                "{ name: a, build: \"@c\", from: y, params: { k: [1] } }",
                "`params: k` must be a string, a number or a boolean",
            ),
            (
                "{ name: a, build: \"@c\", from: y, params: { k: \"${asset:b}\" } }",
                "names `${asset:b}`, which is not an asset declared before 'a'",
            ),
            ("{ name: a/b, path: x }", "'a/b' is not an asset name"),
            (
                "{ name: a, build: 3, from: y }",
                "`build:` must be a string",
            ),
            ("7", "must be a path, or a map"),
        ] {
            let e = refuse(entry);
            assert!(e.contains("graph `/p/g.yaml`: assets[0]: "), "{entry}: {e}");
            assert!(e.contains(want), "{entry}: {e}");
        }
        let e = parse(&graph("assets:\n  - { name: a, path: x }\n  - y/a\n"), g)
            .unwrap_err()
            .to_string();
        assert!(e.contains("assets[1]: asset 'a' is declared twice"), "{e}");
    }

    #[test]
    fn a_placeholder_is_a_bundle_url_on_wasm() {
        let mut g = graph(DECLARED);
        resolve_placeholders(
            &mut g,
            Path::new("/p/examples/probe/g.yaml"),
            "wasm",
            Path::new("/p"),
        )
        .unwrap();
        let m = &g["modules"][0];
        assert_eq!(m["document"], "asset://page.doc");
        assert_eq!(m["logo"], "logo at asset://logo");
        assert_eq!(m["font"], "asset://font.bin");
        // The declarations themselves are left as written.
        assert_eq!(g["assets"], graph(DECLARED)["assets"]);
    }

    #[test]
    fn a_placeholder_is_an_asset_url_on_a_process_host_and_the_image_names_its_file() {
        let mut g = graph(DECLARED);
        resolve_placeholders(
            &mut g,
            Path::new("/p/examples/probe/g.yaml"),
            crate::test_host::family(),
            Path::new("/p"),
        )
        .unwrap();
        let m = &g["modules"][0];
        let key = inputs_key(
            "compiler",
            Path::new("/p/examples/docs/page.html"),
            &BTreeMap::new(),
        );
        assert_eq!(m["document"], "asset://page.doc");
        assert_eq!(m["logo"], "logo at asset://logo");
        assert_eq!(m["font"], "asset://font.bin");
        // The table the node image carries: every declared asset's file, in
        // declaration order, built or not.
        let files = recorded_files(&g);
        assert!(
            files.contains(&(
                "page.doc".into(),
                format!("/p/target/assets/{key}/page.doc")
            )),
            "{files:?}"
        );
        assert!(files.contains(&("logo".into(), "/p/examples/probe/art/logo.png".into())));
        assert!(files.contains(&("font.bin".into(), "/p/examples/probe/art/font.bin".into())));
        let names: Vec<String> = parse(&graph(DECLARED), Path::new("/p/examples/probe/g.yaml"))
            .unwrap()
            .into_iter()
            .map(|a| a.name)
            .collect();
        assert_eq!(
            files.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>(),
            names
        );
        // A long checkout makes no param longer.
        let mut deep = graph(DECLARED);
        let root = format!("/{}", "d".repeat(900));
        resolve_placeholders(
            &mut deep,
            &Path::new(&root).join("examples/probe/g.yaml"),
            crate::test_host::family(),
            Path::new(&root),
        )
        .unwrap();
        assert_eq!(deep["modules"][0]["font"], "asset://font.bin");
        // Neither wasm nor a program family records a table.
        assert!(recorded_files(&resolved(DECLARED, "wasm")).is_empty());
    }

    #[test]
    fn a_written_asset_table_is_refused() {
        let g: Value = serde_yaml::from_str(
            "modules: [{ name: m }]\nasset_files: [{ name: a, file: /etc/passwd }]\n",
        )
        .unwrap();
        let e = refuse_written_asset_params(&g, Path::new("g.yaml"))
            .unwrap_err()
            .to_string();
        assert!(e.contains("`asset_files` is recorded by the build"), "{e}");
    }

    #[test]
    fn a_placeholder_is_refused_on_a_family_without_assets_and_when_unknown() {
        let g = Path::new("/p/examples/g.yaml");
        let e = resolve_placeholders(&mut graph(DECLARED), g, "esp32", Path::new("/p"))
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("graph `/p/examples/g.yaml`: `${asset:page.doc}`: target family 'esp32' gives a module no asset")
                && e.contains("wasm")
                && e.contains("process host")
                && e.contains("rp2, bcm and uefi"),
            "{e}"
        );
        let mut unknown = graph(
            "target: wasm\nassets: [a.bin]\nmodules:\n  - { name: m, f: \"${asset:b.bin}\" }\n",
        );
        let e = resolve_placeholders(&mut unknown, g, "wasm", Path::new("/p"))
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("graph `/p/examples/g.yaml`: module 'm': `f`: `${asset:b.bin}` names no asset — `assets:` declares: a.bin"),
            "{e}"
        );
        let mut none = graph("modules:\n  - { name: m, f: \"${asset:b.bin}\" }\n");
        let e = resolve_placeholders(&mut none, g, crate::test_host::family(), Path::new("/p"))
            .unwrap_err()
            .to_string();
        assert!(e.contains("declares: none"), "{e}");
        // A graph naming no asset is untouched, whatever its target.
        let mut plain = graph("assets: [{ name: x, build: nope }]\nmodules: [{ name: m }]\n");
        resolve_placeholders(&mut plain, g, "esp32", Path::new("/p")).unwrap();
        assert_eq!(plain["modules"][0].get(ASSET_PARAMS_KEY), None);
    }

    /// A graph of two instances of one type and one of another, each naming
    /// assets by whole-value params.
    const PROGRAMS: &str =
        "assets:\n  - { path: art/fonts.gpk, name: fonts }\n  - art/page.doc\n  \
                            - art/rom.bin\nmodules:\n  - name: view_a\n    type: view\n    \
                            fonts: ${asset:fonts}\n    document: ${asset:page.doc}\n    \
                            backup: ${asset:fonts}\n  - name: view_b\n    type: view\n    \
                            params: { document: \"${asset:page.doc}\" }\n  - name: plain\n    \
                            speed: 3\n";

    fn resolved(yaml: &str, family: &str) -> Value {
        let mut g = graph(yaml);
        resolve_placeholders(
            &mut g,
            Path::new("/p/examples/probe/g.yaml"),
            family,
            Path::new("/p"),
        )
        .unwrap();
        g
    }

    fn refused(yaml: &str, family: &str) -> String {
        resolve_placeholders(
            &mut graph(yaml),
            Path::new("/p/examples/probe/g.yaml"),
            family,
            Path::new("/p"),
        )
        .unwrap_err()
        .to_string()
    }

    /// On a family whose node image carries programs, an asset is a program
    /// of the instance: appended to its `programs:` in the order of the
    /// param names, the param holding its slot. Two params of one instance
    /// naming one asset share the slot; each instance has its own copy.
    #[test]
    fn a_whole_value_placeholder_is_a_program_of_the_instance() {
        for family in ["rp2", "bcm", "uefi"] {
            let g = resolved(PROGRAMS, family);
            let a = &g["modules"][0];
            // Params sorted: backup, document, fonts.
            assert_eq!(a["backup"], "program:0", "{family}");
            assert_eq!(a["document"], "program:1");
            assert_eq!(a["fonts"], "program:0");
            assert_eq!(
                a["programs"],
                json!([
                    { "file": "/p/examples/probe/art/fonts.gpk", "kind": "fonts" },
                    { "file": "/p/examples/probe/art/page.doc", "kind": "page.doc" },
                ])
            );
            assert_eq!(a[ASSET_PARAMS_KEY], json!(["backup", "document", "fonts"]));
            let b = &g["modules"][1];
            assert_eq!(b["params"]["document"], "program:0");
            assert_eq!(
                b["programs"],
                json!([{ "file": "/p/examples/probe/art/page.doc", "kind": "page.doc" }])
            );
            assert_eq!(b[ASSET_PARAMS_KEY], json!(["document"]));
            // A module that names no asset is left as written.
            assert_eq!(g["modules"][2], graph(PROGRAMS)["modules"][2]);
        }
    }

    /// A graph whose build step's `from:` is a list of two fonts, with an
    /// empty list beside it.
    const LISTED: &str = "target: $HOST\nassets:\n  - { name: f.gpk, build: \"@bake\", \
                          from: [a.ttf, /fonts/b.otf], params: { size: 16 } }\n  - { name: none, \
                          build: \"@bake\", from: [] }\n  - doc.html\nmodules:\n  - name: m\n    \
                          fonts: ${asset:f.gpk}\n    extra: ${asset:none}\n    doc: \
                          ${asset:doc.html}\n";

    /// A list entry is one build step per element, named `<list>.<i>`; an
    /// empty one builds nothing and is still a list.
    #[test]
    fn a_list_from_builds_one_asset_per_element() {
        let g = Path::new("/p/examples/probe/g.yaml");
        let d = declared(&graph(LISTED), g).unwrap();
        let names: Vec<&str> = d.assets.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(names, ["f.gpk.0", "f.gpk.1", "doc.html"]);
        assert_eq!(d.lists, BTreeSet::from(["f.gpk".into(), "none".into()]));
        let froms: Vec<PathBuf> = d
            .assets
            .iter()
            .filter_map(|a| match &a.source {
                Source::Build { from, params, .. } => {
                    assert_eq!(params["size"], json!(16));
                    Some(from.clone())
                }
                Source::File(_) => None,
            })
            .collect();
        assert_eq!(
            froms,
            [
                PathBuf::from("/p/examples/probe/a.ttf"),
                PathBuf::from("/fonts/b.otf")
            ]
        );
        assert_eq!(d.assets[0].list.as_deref(), Some("f.gpk"));
        assert_eq!(d.assets[2].list, None);
        let files = asset_files(&d, Path::new("/p")).unwrap();
        assert_ne!(files[0], files[1], "each element is its own step");
        assert!(files[0].ends_with("f.gpk.0") && files[1].ends_with("f.gpk.1"));
    }

    #[test]
    fn a_list_entry_is_refused_where_its_elements_would_be_ambiguous() {
        let g = Path::new("/p/g.yaml");
        let refuse = |assets: &str| {
            declared(&graph(&format!("target: $HOST\nassets:\n{assets}")), g)
                .unwrap_err()
                .to_string()
        };
        for (assets, want) in [
            (
                "  - { name: f, build: \"@b\", from: [a] }\n  - { path: x, name: f.0 }\n",
                "'f.0' is the name an element of list 'f' takes",
            ),
            (
                "  - { path: x, name: f.12 }\n  - { name: f, build: \"@b\", from: [a] }\n",
                "'f.12' is the name an element of list 'f' takes",
            ),
            (
                "  - { name: \"a,b\", build: \"@b\", from: [a] }\n",
                "is not an asset name",
            ),
            (
                "  - { name: f, build: \"@b\", from: [a] }\n  - { name: g, build: \"@b\", from: \
                 x, params: { p: \"${asset:f.0}\" } }\n",
                "names one element of list 'f'",
            ),
            (
                "  - { name: f, build: \"@b\", from: [a] }\n  - { name: g, build: \"@b\", from: \
                 x, params: { p: \"${asset:f}/x\" } }\n",
                "`params: p`: `${asset:f}` is a list asset inside a longer or nested value",
            ),
            (
                "  - { name: f, build: \"@b\", from: [a, 3] }\n",
                "`from:` is a path, or a list of paths",
            ),
            (
                "  - { name: f, path: x, from: [a] }\n",
                "belongs to a build step",
            ),
        ] {
            let e = refuse(assets);
            assert!(e.contains(want), "{assets}\n→ {e}\n(wanted {want:?})");
        }
        let many = format!(
            "  - {{ name: f, build: \"@b\", from: [{}] }}\n",
            vec!["a"; fluxor_tools::params::MAX_LIST_ITEMS + 1].join(", ")
        );
        assert!(refuse(&many).contains("builds at most"));
        // A name with the list's prefix but no index is another asset.
        assert!(declared(
            &graph("target: $HOST\nassets:\n  - { name: f, build: \"@b\", from: [a] }\n  - { path: x, name: f.x }\n"),
            g
        )
        .is_ok());
    }

    /// A path entry may list its files: an asset each, named together as a
    /// build step's list is, and nothing builds.
    #[test]
    fn a_list_path_names_its_files_together() {
        let g = Path::new("/p/examples/g.yaml");
        let mut graph_of = graph(
            "target: $HOST\nassets:\n  - { name: f, path: [a.gpk, /fonts/b.gpk] }\n  - { name: \
             none, path: [] }\nmodules:\n  - { name: m, fonts: \"${asset:f}\", extra: \
             \"${asset:none}\" }\n",
        );
        let d = declared(&graph_of, g).unwrap();
        let named: Vec<(&str, &Source)> = d
            .assets
            .iter()
            .map(|a| (a.name.as_str(), &a.source))
            .collect();
        assert_eq!(
            named,
            [
                ("f.0", &Source::File("/p/examples/a.gpk".into())),
                ("f.1", &Source::File("/fonts/b.gpk".into())),
            ]
        );
        assert_eq!(d.lists, BTreeSet::from(["f".into(), "none".into()]));
        assert!(build_bindings(&graph_of).is_empty());
        resolve_placeholders(
            &mut graph_of,
            g,
            crate::test_host::family(),
            Path::new("/p"),
        )
        .unwrap();
        assert_eq!(graph_of["modules"][0]["fonts"], "asset://f.0,asset://f.1");
        assert_eq!(graph_of["modules"][0]["extra"], "");

        let many = vec!["a"; fluxor_tools::params::MAX_LIST_ITEMS + 1].join(", ");
        for (entry, want) in [
            ("{ path: [a] }".to_string(), "needs a `name:`"),
            ("{ name: f, path: [a, 3] }".into(), "or a list of paths"),
            (format!("{{ name: f, path: [{many}] }}"), "holds at most"),
            (
                "{ name: f, path: [a], params: {} }".into(),
                "`params:` belongs to a build step",
            ),
        ] {
            let e = declared(&graph(&format!("target: $HOST\nassets: [ {entry} ]\n")), g)
                .unwrap_err()
                .to_string();
            assert!(e.contains(want), "{entry}: {e}");
        }
    }

    /// What a built asset requires is asked of each module whose param names
    /// it, read from the graph as written: directly on the entry, under its
    /// `params:`, and for each element of a list.
    #[test]
    fn a_graph_as_written_says_which_modules_open_a_built_asset() {
        let g = Path::new("/p/g.yaml");
        let mut config = graph(
            "target: $HOST\nassets:\n  - { name: a, build: \"@b\", from: x }\n  - { name: l, \
             build: \"@b\", from: [x, y] }\nmodules:\n  - { name: one, doc: \"${asset:a}\" }\n  \
             - { name: two, params: { docs: \"${asset:l}\" } }\n  - { name: three, n: 1 }\n",
        );
        let mut built = AssetsBuilt::unbuilt(&config, g).unwrap();
        built.requires = BTreeMap::from([
            ("a".to_string(), vec!["eng.x".to_string()]),
            ("l.0".to_string(), vec!["eng.y".to_string()]),
            ("l.1".to_string(), vec!["eng.x".to_string()]),
        ]);
        record_asset_requires(&mut config, &built, written_names);
        let asked = |i: usize| config["modules"][i].get(ASSET_REQUIRES_KEY).cloned();
        assert_eq!(asked(0), Some(json!({ "doc": ["eng.x"] })));
        assert_eq!(asked(1), Some(json!({ "docs": ["eng.x", "eng.y"] })));
        assert_eq!(asked(2), None);
    }

    /// A list names its elements joined by `,`, on every family, and an
    /// empty one names none.
    #[test]
    fn a_list_asset_resolves_to_its_elements_joined() {
        let g = resolved(LISTED, crate::test_host::family());
        let m = &g["modules"][0];
        assert_eq!(m["fonts"], "asset://f.gpk.0,asset://f.gpk.1");
        assert_eq!(m["extra"], "");
        assert_eq!(m["doc"], "asset://doc.html");
        assert_eq!(m[ASSET_PARAMS_KEY], json!(["doc", "extra", "fonts"]));
        assert_eq!(m[ASSET_LIST_PARAMS_KEY], json!(["extra", "fonts"]));
        let table: Vec<String> = recorded_files(&g).into_iter().map(|(n, _)| n).collect();
        assert_eq!(table, ["f.gpk.0", "f.gpk.1", "doc.html"]);

        let wasm = resolved(&LISTED.replace("$HOST", "wasm"), "wasm");
        assert_eq!(
            wasm["modules"][0]["fonts"],
            "asset://f.gpk.0,asset://f.gpk.1"
        );

        for family in ["rp2", "bcm", "uefi"] {
            let g = resolved(LISTED, family);
            let m = &g["modules"][0];
            // Params sorted: doc, extra, fonts.
            assert_eq!(m["doc"], "program:0", "{family}");
            assert_eq!(m["extra"], "");
            assert_eq!(m["fonts"], "program:1,program:2");
            let kinds: Vec<&str> = m["programs"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| p["kind"].as_str().unwrap())
                .collect();
            assert_eq!(kinds, ["doc.html", "f.gpk.0", "f.gpk.1"]);
            assert_eq!(m[ASSET_LIST_PARAMS_KEY], json!(["extra", "fonts"]));
        }
    }

    #[test]
    fn a_list_asset_is_a_whole_value_and_named_through_its_list() {
        let with = |module: &str| {
            format!(
                "target: $HOST\nassets:\n  - {{ name: f, build: \"@b\", from: [a, b] }}\n\
                 modules:\n  - name: m\n{module}"
            )
        };
        for family in [crate::test_host::family(), "rp2"] {
            let e = refused(&with("    fonts: \"x,${asset:f}\"\n"), family);
            assert!(
                e.contains("is a list asset inside a longer or nested value"),
                "{family}: {e}"
            );
            for nested in [
                "    fonts: [\"${asset:f}\"]\n",
                "    opts: { faces: \"${asset:f}\" }\n",
            ] {
                let e = refused(&with(nested), family);
                assert!(
                    e.contains("is a list asset inside a longer or nested value"),
                    "{family}: {nested}: {e}"
                );
            }
            let e = refused(&with("    fonts: ${asset:f.1}\n"), family);
            assert!(e.contains("names one element of list 'f'"), "{family}: {e}");
        }
        let e = refused(
            &with("    a: 1\nother: \"${asset:f}/x\"\n"),
            crate::test_host::family(),
        );
        assert!(
            e.contains("is a list asset inside a longer or nested value"),
            "{e}"
        );
    }

    /// A build step's params name a list declared before it: its element
    /// files, joined; a file holding `,` is refused.
    #[test]
    fn a_build_param_names_a_list_by_its_files_joined() {
        let g = Path::new("/p/g.yaml");
        let config = graph(
            "target: $HOST\nassets:\n  - { name: f, build: \"@b\", from: [a, b] }\n  - { name: \
             d, build: \"@c\", from: d.html, params: { fonts: \"${asset:f}\" } }\n",
        );
        let d = declared(&config, g).unwrap();
        let files = asset_files(&d, Path::new("/p")).unwrap();
        let Source::Build { params, .. } = &d.assets[2].source else {
            panic!("a build step");
        };
        let resolved = step_params(params, &|n: &str| file_value(&d, &files[..2], n)).unwrap();
        assert_eq!(
            resolved["fonts"],
            json!(format!("{},{}", files[0].display(), files[1].display()))
        );
        let e = asset_files(&d, Path::new("/p,q")).unwrap_err().to_string();
        assert!(e.contains("holds a `,`"), "{e}");
    }

    /// The instance's own programs keep their slots; assets follow them. A
    /// single `program:` becomes the first entry of `programs:`.
    #[test]
    fn asset_slots_follow_the_instances_declared_programs() {
        let one =
            "assets: [art/rom.bin]\nmodules:\n  - name: m\n    program: \"${file:boot.bin}\"\n    \
                   rom: ${asset:rom.bin}\n";
        let g = resolved(one, "rp2");
        let m = &g["modules"][0];
        assert_eq!(m.get("program"), None);
        assert_eq!(
            m["programs"],
            json!([
                "${file:boot.bin}",
                { "file": "/p/examples/probe/art/rom.bin", "kind": "rom.bin" },
            ])
        );
        assert_eq!(m["rom"], "program:1");

        let list = "assets: [art/rom.bin]\nmodules:\n  - name: m\n    programs: [a.bin, { file: b.bin, kind: b }]\n    \
                    rom: ${asset:rom.bin}\n";
        let g = resolved(list, "bcm");
        assert_eq!(g["modules"][0]["rom"], "program:2");
        assert_eq!(g["modules"][0]["programs"].as_array().unwrap().len(), 3);

        let both = "assets: [art/rom.bin]\nmodules:\n  - name: m\n    program: a.bin\n    programs: [b.bin]\n    \
                    rom: ${asset:rom.bin}\n";
        assert!(refused(both, "rp2").contains("`program` or `programs`, not both"));
    }

    /// The packed section a resolved graph yields names each instance as
    /// the owner of its own copy, by asset name.
    #[test]
    fn the_resolved_graph_packs_a_program_per_instance() {
        let dir = tempfile::tempdir().unwrap();
        let art = dir.path().join("art");
        std::fs::create_dir_all(&art).unwrap();
        std::fs::write(art.join("fonts.gpk"), b"FONTS-FONTS").unwrap();
        std::fs::write(art.join("page.doc"), [7u8; 5000]).unwrap();
        std::fs::write(art.join("rom.bin"), b"rom").unwrap();
        let mut g = graph(PROGRAMS);
        resolve_placeholders(&mut g, &dir.path().join("g.yaml"), "rp2", dir.path()).unwrap();
        let programs = crate::modules::collect_programs(&g).unwrap();
        let view = crate::hash::fnv1a_hash(b"view");
        let seen: Vec<(u32, u8, u8, u32, usize, &str, &str)> = programs
            .iter()
            .map(|p| {
                (
                    p.type_hash,
                    p.ordinal,
                    p.slot,
                    p.kind,
                    p.bytes.len(),
                    p.owner.as_str(),
                    p.label.as_str(),
                )
            })
            .collect();
        let fonts = crate::hash::fnv1a_hash(b"fonts");
        let page = crate::hash::fnv1a_hash(b"page.doc");
        assert_eq!(
            seen,
            [
                (view, 0, 0, fonts, 11, "view_a", "fonts"),
                (view, 0, 1, page, 5000, "view_a", "page.doc"),
                (view, 1, 0, page, 5000, "view_b", "page.doc"),
            ]
        );
        assert!(programs.iter().all(|p| p.format == [0u8; 32]));

        // The section, read back by the layout `kernel_abi::program` states.
        use fluxor_abi::kernel_abi::program as pg;
        let section = crate::modules::build_program_section(&programs).unwrap();
        let u32_at = |at: usize| fluxor_abi::wire::le::read_u32(&section, at);
        assert_eq!(u32_at(0), pg::SECTION_MAGIC);
        assert_eq!(section[5], 3);
        assert_eq!(u32_at(8) as usize, section.len());
        let mut regions = Vec::new();
        for (n, p) in programs.iter().enumerate().take(3) {
            let e = pg::HEADER_LEN + n * pg::ENTRY_LEN;
            assert_eq!(
                (u32_at(e), section[e + 4], section[e + 5]),
                (p.type_hash, p.ordinal, p.slot)
            );
            assert_eq!(u32_at(e + 8), p.kind);
            let (at, len) = (u32_at(e + 12) as usize, u32_at(e + 16) as usize);
            assert_eq!(&section[at..at + len], &p.bytes[..]);
            assert_eq!(at % pg::PROGRAM_ALIGN, 0);
            assert_eq!(&section[e + 32..e + 64], &[0u8; 32]);
            regions.push((u32_at(e + 20) as usize, u32_at(e + 24) as usize));
        }
        // One region an owner, on a page of its own, disjoint from the other's.
        assert_eq!(regions[0], regions[1]);
        assert_ne!(regions[0], regions[2]);
        assert!(regions.iter().all(|r| r.0 % pg::OWNER_ALIGN == 0));
        assert!(regions[0].0 + regions[0].1 <= regions[2].0);
        assert_eq!(
            crate::modules::program_regions(&programs).unwrap(),
            [
                crate::modules::ProgramRegion {
                    owner: "view_a".into(),
                    offset: regions[0].0,
                    len: regions[0].1
                },
                crate::modules::ProgramRegion {
                    owner: "view_b".into(),
                    offset: regions[2].0,
                    len: regions[2].1
                },
            ]
        );
    }

    /// Every family records the params that named an asset, whole value or
    /// embedded, and the values on wasm and a process host are what a module opens
    /// through the `fs` contract.
    #[test]
    fn the_params_that_name_an_asset_are_recorded_on_every_family() {
        let wasm = resolved(DECLARED, "wasm");
        assert_eq!(
            wasm["modules"][0][ASSET_PARAMS_KEY],
            json!(["document", "font", "logo"])
        );
        let hosted = resolved(DECLARED, crate::test_host::family());
        assert_eq!(
            hosted["modules"][0][ASSET_PARAMS_KEY],
            json!(["document", "font", "logo"])
        );
        let rp = resolved(PROGRAMS, "rp2");
        assert_eq!(
            rp["modules"][0][ASSET_PARAMS_KEY],
            json!(["backup", "document", "fonts"])
        );
        // Under `params:`, in a workload's module and inside a list.
        let nested = "target: $HOST\nassets: [a.bin]\nmodules:\n  - name: m\n    params: { f: \"${asset:a.bin}\" }\n    \
                      list: [x, \"${asset:a.bin}\"]\nworkloads:\n  - name: w\n    modules:\n      - { name: wm, g: \"${asset:a.bin}\" }\n\
                      data:\n  note: { content: \"${asset:a.bin}\" }\n";
        let g = resolved(nested, crate::test_host::family());
        let file = "asset://a.bin";
        assert_eq!(g["modules"][0]["params"]["f"], file);
        assert_eq!(g["modules"][0]["list"][1], file);
        assert_eq!(g["modules"][0][ASSET_PARAMS_KEY], json!(["f", "list"]));
        assert_eq!(g["workloads"][0]["modules"][0]["g"], file);
        assert_eq!(
            g["workloads"][0]["modules"][0][ASSET_PARAMS_KEY],
            json!(["g"])
        );
        assert_eq!(g["data"]["note"]["content"], file);
    }

    /// A program reference is not a path to extend, and only a node
    /// module's param owns one.
    #[test]
    fn a_program_family_refuses_an_asset_that_is_not_a_whole_param_value() {
        let e = refused(DECLARED, "rp2");
        assert!(
            e.contains("module 'm': `logo`")
                && e.contains("\"logo at ${asset:logo}\"")
                && e.contains("embeds an asset in a longer value")
                && e.contains("program:<slot>"),
            "{e}"
        );
        let list = "assets: [a.bin]\nmodules:\n  - { name: m, list: [\"${asset:a.bin}\"] }\n";
        assert!(refused(list, "bcm").contains("module 'm': `list`"));
        let program = "assets: [a.bin]\nmodules:\n  - { name: m, program: \"${asset:a.bin}\" }\n";
        assert!(refused(program, "rp2").contains("a program is a file"));
        let elsewhere = "assets: [a.bin]\nmodules: [{ name: m }]\ndata:\n  note: { content: \"${asset:a.bin}\" }\n";
        let e = refused(elsewhere, "uefi");
        assert!(
            e.contains("`data` names an asset") && e.contains("whole"),
            "{e}"
        );
    }

    /// A workload image carries no program section: on a program family an
    /// asset in a workload's module is refused, naming it and the reason.
    #[test]
    fn a_program_family_refuses_an_asset_in_a_workloads_module() {
        let w = "assets: [a.bin]\nmodules: [{ name: node }]\nworkloads:\n  - name: w\n    modules:\n      - { name: wm, rom: \"${asset:a.bin}\" }\n";
        let e = refused(w, "bcm");
        assert!(
            e.contains("module 'wm': `rom`")
                && e.contains("a workload's modules own no programs")
                && e.contains("node image"),
            "{e}"
        );
        // The same graph on a process host reads the file by name.
        let hosted = resolved(w, crate::test_host::family());
        assert_eq!(hosted["workloads"][0]["modules"][0]["rom"], "asset://a.bin");
        assert_eq!(
            recorded_files(&hosted),
            [("a.bin".to_string(), "/p/examples/probe/a.bin".to_string())]
        );
    }

    /// The limits a section holds count assets, and the refusal names the
    /// one that crossed.
    #[test]
    fn the_asset_that_crosses_a_program_limit_is_named() {
        // 255 programs a graph: 254 declared, then two assets.
        let mut y = String::from("assets: [a.bin, b.bin]\nmodules:\n");
        for i in 0..254 {
            y.push_str(&format!("  - {{ name: m{i}, program: p.bin }}\n"));
        }
        y.push_str("  - { name: last, x: \"${asset:a.bin}\", y: \"${asset:b.bin}\" }\n");
        let e = refused(&y, "rp2");
        assert!(
            e.contains("module 'last': `y`")
                && e.contains("asset 'b.bin' is program 256 of the graph")
                && e.contains("at most 255"),
            "{e}"
        );
        // 256 programs an instance.
        let own: Vec<String> = (0..256).map(|i| format!("p{i}.bin")).collect();
        let y = format!(
            "assets: [a.bin]\nmodules:\n  - {{ name: m, programs: [{}], x: \"${{asset:a.bin}}\" }}\n",
            own.join(", ")
        );
        let e = refused(&y, "rp2");
        assert!(
            e.contains("asset 'a.bin' would be program 256 of the instance")
                && e.contains("at most 256"),
            "{e}"
        );
    }

    /// The key is the build's record, never written in a graph.
    #[test]
    fn a_written_asset_params_key_is_refused() {
        let g = Path::new("/p/g.yaml");
        for y in [
            "modules:\n  - { name: m, asset_params: [f], f: /some/file }\n",
            "modules: [{ name: n }]\nworkloads:\n  - name: w\n    modules:\n      - { name: m, asset_params: [] }\n",
        ] {
            let e = refuse_written_asset_params(&graph(y), g)
                .unwrap_err()
                .to_string();
            assert!(
                e.contains("graph `/p/g.yaml`: module 'm': `asset_params`")
                    && e.contains("not written in a graph"),
                "{e}"
            );
        }
        refuse_written_asset_params(&graph(DECLARED), g).unwrap();
    }

    #[test]
    fn the_build_step_graph_wires_what_the_stack_exports() {
        let all: BTreeSet<String> = ["output", "glyphs", "requires", "diagnostics", "exit"]
            .into_iter()
            .map(String::from)
            .collect();
        let files = step_files(&all).unwrap();
        assert_eq!(
            files,
            vec![
                (
                    "glyphs".to_string(),
                    "file0_in".to_string(),
                    "file0".to_string()
                ),
                (
                    "output".to_string(),
                    "file1_in".to_string(),
                    "file1".to_string()
                ),
                (
                    "requires".to_string(),
                    "file2_in".to_string(),
                    "file2".to_string()
                ),
            ]
        );
        let g = build_step_graph(
            crate::test_host::host(),
            "compiler",
            Path::new("/p/docs/page.html"),
            &BTreeMap::new(),
            &files,
            &all,
            Path::new("out"),
        );
        assert_eq!(
            g,
            json!({
                "target": crate::test_host::host(),
                "platform": { "cli": { "files_dir": "out" } },
                "include": [{
                    "stack": "@compiler",
                    "as": "build",
                    "params": { "input": "/p/docs/page.html" },
                }],
                "wiring": [
                    { "from": "build.glyphs", "to": "cli_out.file0_in" },
                    { "from": "build.output", "to": "cli_out.file1_in" },
                    { "from": "build.requires", "to": "cli_out.file2_in" },
                    { "from": "build.diagnostics", "to": "cli_out.err_in" },
                    { "from": "build.exit", "to": "cli_out.exit_in" },
                ],
            })
        );
        let only: BTreeSet<String> = ["output".to_string()].into();
        let params: BTreeMap<String, Value> = [
            ("fonts".to_string(), json!("/p/target/assets/a.gpk")),
            ("sizes".to_string(), json!(16)),
        ]
        .into();
        let files = step_files(&only).unwrap();
        let g = build_step_graph(
            crate::test_host::host(),
            "compiler",
            Path::new("/in"),
            &params,
            &files,
            &only,
            Path::new("out"),
        );
        assert_eq!(
            g["include"][0]["params"],
            json!({ "input": "/in", "fonts": "/p/target/assets/a.gpk", "sizes": 16 })
        );
        assert_eq!(
            g["wiring"],
            json!([{ "from": "build.output", "to": "cli_out.file0_in" }])
        );
        // More outputs than `cli_out` has file ports: refused, naming them.
        let many: BTreeSet<String> = (0..9).map(|i| format!("o{i}")).collect();
        let e = step_files(&many).unwrap_err();
        assert!(e.contains("9 outputs") && e.contains("at most 8"), "{e}");
    }

    /// `requires` is one requirement a line; each output's capabilities
    /// are kept once each, in order, and a line naming no output the step
    /// gives, or no capability, is refused.
    #[test]
    fn requires_reads_one_capability_a_line_per_output() {
        let files = |req: &str| -> BTreeMap<String, Vec<u8>> {
            [
                ("output".to_string(), b"code".to_vec()),
                ("table".to_string(), b"tab".to_vec()),
                ("requires".to_string(), req.as_bytes().to_vec()),
            ]
            .into()
        };
        let o = Outputs::read(files(
            "output\u{1f}vm.regex\ntable\u{1f}vm.bigint\noutput\u{1f}vm.bigint\n\
             output\u{1f}vm.regex\n",
        ))
        .unwrap();
        assert_eq!(o.bytes.len(), 2, "`requires` is no output");
        assert_eq!(o.requires["output"], ["vm.bigint", "vm.regex"]);
        assert_eq!(o.requires["table"], ["vm.bigint"]);
        assert_eq!(o.output("table").unwrap(), b"tab");
        assert!(o
            .output("other")
            .unwrap_err()
            .contains("gives output, table"));
        assert!(Outputs::read(files("")).unwrap().requires.is_empty());
        for bad in [
            "nope\u{1f}x\n",
            "output\u{1f}\n",
            "output x\n",
            "output\u{1f}a b\n",
        ] {
            assert!(Outputs::read(files(bad)).is_err(), "{bad:?}");
        }
    }

    /// A cache entry carries every output whole, and bytes it did not
    /// write read as none.
    #[test]
    fn a_cache_entry_bundles_every_output() {
        let files: BTreeMap<String, Vec<u8>> = [
            ("output".to_string(), vec![1, 2, 3]),
            ("requires".to_string(), Vec::new()),
            ("table".to_string(), vec![0; 300]),
        ]
        .into();
        let b = bundle::encode(&files);
        assert_eq!(bundle::decode(&b), Some(files));
        assert_eq!(bundle::decode(&b[..b.len() - 1]), None);
        assert_eq!(bundle::decode(b"pack"), None);
    }

    /// `${build:target}` and `${build:runtime}` render to the build's own;
    /// a name the build does not know is refused.
    #[test]
    fn build_placeholders_render_the_builds_target_and_runtime() {
        let ctx = BuildContext {
            target: "board".into(),
            runtime: "metal".into(),
        };
        assert_eq!(
            ctx.render_text("--target=${build:target}/${build:runtime}")
                .unwrap(),
            "--target=board/metal"
        );
        assert_eq!(ctx.render_text("plain").unwrap(), "plain");
        assert!(ctx.render_text("${build:host}").is_err());
        assert!(ctx.render_text("${build:target").is_err());
    }

    #[test]
    fn build_params_name_earlier_assets_by_their_files() {
        let g = Path::new("/p/examples/g.yaml");
        let config = graph(
            "assets:\n  - { name: a.gpk, build: \"@baker\", from: ../f.ttf, params: { sizes: \
             \"16,24\" } }\n  - { name: d, build: \"@c\", from: ../d.html, params: { fonts: \
             \"${asset:a.gpk},${asset:a.gpk}\" } }\n",
        );
        let listed = declared(&config, g).unwrap();
        let Source::Build { params, .. } = &listed.assets[1].source else {
            panic!("a build step");
        };
        let files = asset_files(&listed, Path::new("/p")).unwrap();
        let file = |name: &str| file_value(&listed, &files[..1], name);
        let a = files[0].display().to_string();
        assert_eq!(
            substitute(&params["fonts"], &file).unwrap(),
            json!(format!("{a},{a}"))
        );
        // The second step's key covers the file the first resolves to.
        let resolved = step_params(params, &file).unwrap();
        assert_eq!(
            files[1],
            output_path(
                Path::new("/p"),
                &inputs_key("c", Path::new("/p/d.html"), &resolved),
                "d"
            )
        );
        // Declared after the step that names it: refused.
        let late = graph(
            "assets:\n  - { name: d, build: \"@c\", from: x, params: { f: \"${asset:a}\" } }\n  \
             - { name: a, path: y }\n",
        );
        let e = parse(&late, g).unwrap_err().to_string();
        assert!(e.contains("assets[0]: `params:` names `${asset:a}`"), "{e}");
    }

    /// Two graphs that build one asset name from different params keep
    /// their own bytes; the same inputs name the same file.
    #[test]
    fn one_name_built_from_different_inputs_lands_in_different_files() {
        let g = Path::new("/p/examples/g.yaml");
        let bake = |sizes: &str| {
            let config = graph(&format!(
                "assets:\n  - {{ name: mono.gpk, build: \"@baker\", from: ../f.ttf, params: \
                 {{ sizes: \"{sizes}\" }} }}\n"
            ));
            files_of(&parse(&config, g).unwrap()).remove(0)
        };
        let (a, b) = (bake("16"), bake("24"));
        assert_ne!(a, b, "different params, different files");
        assert_eq!(a, bake("16"), "the same inputs, the same file");
        for f in [&a, &b] {
            assert_eq!(f.file_name().and_then(|n| n.to_str()), Some("mono.gpk"));
            assert!(f.starts_with("/p/target/assets"));
        }
        // From another source or through another stack: another file too.
        let other = graph(
            "assets:\n  - { name: mono.gpk, build: \"@baker\", from: ../g.ttf, params: { sizes: \
             \"16\" } }\n",
        );
        assert_ne!(files_of(&parse(&other, g).unwrap())[0], a);
    }

    #[test]
    fn diagnostics_drop_the_runtime_log() {
        let stderr = "[2026-11-08T10:00:00Z INFO  fluxor_runtime] loading config\n\
                      page.html:3:7: error: unknown property `colour`\n\
                      [1762596000000 WARN  fluxor::kernel] slow step\n\n\
                      fluxor-provider-terminal: INFO [cli] exit code latched: 1\n\
                      fluxor-provider-terminal: ERROR [cli] `file0_in` ended short\n\
                      page.css:9:1: error: unclosed block\n";
        assert_eq!(
            diagnostics(stderr),
            [
                "page.html:3:7: error: unknown property `colour`",
                "fluxor-provider-terminal: ERROR [cli] `file0_in` ended short",
                "page.css:9:1: error: unclosed block"
            ]
        );
    }

    #[test]
    fn relative_asset_paths_anchor_to_the_graph() {
        let mut g = graph(
            "assets:\n  - a/b.png\n  - { name: d, build: \"@c\", from: ../d.html }\n  \
             - { path: \"${param:rom}\", name: rom }\n  - /abs/x\n",
        );
        anchor(&mut g, Path::new("/p/examples"));
        assert_eq!(
            g["assets"],
            json!([
                "/p/examples/a/b.png",
                { "name": "d", "build": "@c", "from": "/p/d.html" },
                { "path": "${param:rom}", "name": "rom" },
                "/abs/x",
            ])
        );
    }

    /// A tree's digest follows names, bytes and the executable bit, not
    /// times; a link in it is refused.
    #[test]
    fn a_source_tree_digest_reads_content_not_times() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("src");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("a.html"), "<p>a").unwrap();
        std::fs::write(root.join("sub/b.css"), "p{}").unwrap();
        let d0 = cache::source_digest(&root).unwrap();
        // Rewriting the same bytes moves the times only.
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(root.join("a.html"), "<p>a").unwrap();
        assert_eq!(cache::source_digest(&root).unwrap(), d0);
        std::fs::write(root.join("sub/b.css"), "p{x}").unwrap();
        let d1 = cache::source_digest(&root).unwrap();
        assert_ne!(d1, d0, "content");
        std::fs::rename(root.join("sub/b.css"), root.join("sub/c.css")).unwrap();
        assert_ne!(cache::source_digest(&root).unwrap(), d1, "names");
        {
            use std::os::unix::fs::PermissionsExt;
            let before = cache::source_digest(&root).unwrap();
            std::fs::set_permissions(root.join("a.html"), std::fs::Permissions::from_mode(0o755))
                .unwrap();
            assert_ne!(
                cache::source_digest(&root).unwrap(),
                before,
                "executable bit"
            );
        }
        // A file's digest is its bytes'.
        assert_eq!(
            cache::source_digest(&root.join("a.html")).unwrap(),
            cache::file_digest(&root.join("a.html")).unwrap()
        );
        std::os::unix::fs::symlink(root.join("a.html"), root.join("l")).unwrap();
        let e = cache::source_digest(&root).unwrap_err();
        assert!(e.contains("symbolic link"), "{e}");
        assert!(cache::source_digest(&root.join("l")).is_err());
    }

    /// Every part of a step's key moves it: what runs, what runs it, what
    /// it reads, and the assets it names, in order.
    #[test]
    fn every_part_of_a_step_moves_its_key() {
        let (i, r, s, a, b) = ([1u8; 32], [2u8; 32], [3u8; 32], [4u8; 32], [5u8; 32]);
        let k = cache::step_key(&i, &r, &s, &[a, b]);
        assert_eq!(k, cache::step_key(&i, &r, &s, &[a, b]));
        for other in [
            cache::step_key(&[9; 32], &r, &s, &[a, b]),
            cache::step_key(&i, &[9; 32], &s, &[a, b]),
            cache::step_key(&i, &r, &[9; 32], &[a, b]),
            cache::step_key(&i, &r, &s, &[b, a]),
            cache::step_key(&i, &r, &s, &[a]),
            cache::step_key(&r, &i, &s, &[a, b]),
        ] {
            assert_ne!(other, k);
        }
    }

    /// Entries are whole files by key; past the limit the least recently
    /// used go, and reading one marks it used.
    #[test]
    fn the_cache_keeps_entries_and_drops_the_least_recently_used() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let (k1, k2, k3) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        assert_eq!(cache::get(d, &k1), None);
        cache::put(d, &k1, &[1; 100], &[], 1000).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        cache::put(d, &k2, &[2; 100], &[], 1000).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        // k1 read: now k2 is the least recently used.
        assert_eq!(cache::get(d, &k1), Some(vec![1; 100]));
        std::thread::sleep(std::time::Duration::from_millis(20));
        cache::put(d, &k3, &[3; 100], &[], 250).unwrap();
        assert_eq!(cache::get(d, &k2), None, "evicted");
        assert_eq!(cache::get(d, &k1), Some(vec![1; 100]));
        assert_eq!(cache::get(d, &k3), Some(vec![3; 100]));
        assert!(std::fs::read_dir(d)
            .unwrap()
            .flatten()
            .all(|e| !e.file_name().to_string_lossy().starts_with(".tmp")));
        // An evicted entry's list of what its step read goes with it.
        assert!(!PathBuf::from(format!("{}.deps", cache::entry(d, &k2).display())).exists());
    }

    /// An entry stands for the files its step read: it is used while each
    /// still has the digest it had, and not once one changes or goes. An
    /// entry with no list of what its step read is not used.
    #[test]
    fn a_cache_entry_is_used_only_while_the_files_its_step_read_are_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().join("cache");
        let read = dir.path().join("font.ttf");
        let other = dir.path().join("sizes.txt");
        std::fs::write(&read, b"glyphs v1").unwrap();
        std::fs::write(&other, b"16").unwrap();
        // The runtime's depfile: absolute paths, NUL-ended, repeats and all.
        let depfile = dir.path().join("step.deps");
        let mut raw = Vec::new();
        for p in [&read, &other, &read] {
            raw.extend_from_slice(p.as_os_str().as_encoded_bytes());
            raw.push(0);
        }
        std::fs::write(&depfile, &raw).unwrap();
        let deps = cache::read_deps(&depfile).unwrap();
        assert_eq!(
            deps.iter().map(|(p, _)| p.clone()).collect::<Vec<_>>(),
            [read.clone(), other.clone()],
            "each file once, in order"
        );
        let key = [9u8; 32];
        cache::put(&d, &key, b"pack", &deps, 1 << 20).unwrap();
        assert_eq!(cache::get(&d, &key), Some(b"pack".to_vec()));
        std::fs::write(&read, b"glyphs v2").unwrap();
        assert_eq!(cache::get(&d, &key), None, "a file the step read changed");
        std::fs::write(&read, b"glyphs v1").unwrap();
        assert_eq!(
            cache::get(&d, &key),
            Some(b"pack".to_vec()),
            "and changed back"
        );
        std::fs::remove_file(&other).unwrap();
        assert_eq!(cache::get(&d, &key), None, "a file the step read is gone");
        // A step that read nothing it was not told of keeps an empty list;
        // an entry without one is not used.
        let none = [8u8; 32];
        cache::put(&d, &none, b"x", &[], 1 << 20).unwrap();
        assert_eq!(cache::get(&d, &none), Some(b"x".to_vec()));
        std::fs::remove_file(format!("{}.deps", cache::entry(&d, &none).display())).unwrap();
        assert_eq!(cache::get(&d, &none), None);
        // A missing depfile is a step that read nothing.
        assert!(cache::read_deps(&dir.path().join("absent"))
            .unwrap()
            .is_empty());
    }

    /// A build step through a name the project does not bind is refused
    /// before anything is built, naming the asset and the line to add.
    #[test]
    fn an_unbound_build_step_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(
            root.join("fluxor.toml"),
            "[project]\nname = \"p\"\nversion = \"0.0.1\"\n",
        )
        .unwrap();
        std::fs::create_dir_all(root.join("examples")).unwrap();
        std::fs::write(root.join("page.html"), "<p>").unwrap();
        let g = root.join("examples/g.yaml");
        let config =
            graph("assets:\n  - { name: page.doc, build: \"@compiler\", from: ../page.html }\n");
        let e = check_assets(&config, &g).unwrap_err().to_string();
        assert!(
            e.contains(
                "asset 'page.doc' (`build: \"@compiler\"`): `compiler` is not bound — add \
                        `compiler = \"<stack>\"` under [uses.stacks]"
            ),
            "{e}"
        );
    }

    #[test]
    fn timeout_s_is_a_build_steps_bound_outside_its_key() {
        let g = Path::new("/p/g.yaml");
        let one = parse(
            &graph("assets:\n  - { name: a, build: \"@c\", from: x, timeout_s: 5 }\n"),
            g,
        )
        .unwrap();
        let Source::Build {
            timeout_s, params, ..
        } = &one[0].source
        else {
            panic!("a build step");
        };
        assert_eq!(*timeout_s, Some(5));
        // Not part of the key: the same inputs name the same file whatever
        // the bound.
        let none = parse(
            &graph("assets:\n  - { name: a, build: \"@c\", from: x }\n"),
            g,
        )
        .unwrap();
        assert_eq!(files_of(&one), files_of(&none));
        assert!(params.is_empty());
        assert_eq!(step_timeout(Some(5), Some(9)).as_secs(), 5);
        assert_eq!(step_timeout(None, Some(9)).as_secs(), 9);
        assert_eq!(
            step_timeout(None, None).as_secs(),
            u64::from(DEFAULT_STEP_TIMEOUT_S)
        );
        let refuse = |entry: &str| {
            parse(&graph(&format!("assets:\n  - {entry}\n")), g)
                .unwrap_err()
                .to_string()
        };
        for (entry, want) in [
            (
                "{ name: a, path: x, timeout_s: 5 }",
                "`timeout_s:` belongs to a build step",
            ),
            (
                "{ name: a, build: \"@c\", from: x, timeout_s: 0 }",
                "a positive integer of seconds",
            ),
            (
                "{ name: a, build: \"@c\", from: x, timeout_s: soon }",
                "a positive integer of seconds",
            ),
        ] {
            let e = refuse(entry);
            assert!(e.contains(want), "{entry}: {e}");
        }
        let stack = crate::stack::Stack::parse(
            "stack: s\ntimeout_s: 30\nexports:\n  output: m.out\nmodules:\n  - name: m\n    \
             type: debug\nwiring: []\n",
        )
        .unwrap();
        assert_eq!(stack.timeout_s, Some(30));
        let e = crate::stack::Stack::parse(
            "stack: s\ntimeout_s: -1\nmodules:\n  - name: m\n    type: debug\nwiring: []\n",
        )
        .unwrap_err();
        assert!(e.contains("`timeout_s:` is the bound"), "{e}");
    }

    /// The parent of `pid` from `/proc/<pid>/stat`, `None` when it is gone.
    fn parent_of(pid: u32) -> Option<u32> {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let after = stat.rsplit(") ").next()?;
        after.split_whitespace().nth(1)?.parse().ok()
    }

    /// Every live process whose chain of parents reaches `ancestor`, by
    /// walking `/proc/*/stat`, and every live process whose command line
    /// carries `token` (a descendant the kill orphaned has been given a new
    /// parent, so the chain alone would not find it).
    fn survivors(ancestor: u32, token: &str) -> Vec<u32> {
        let mut found = Vec::new();
        for entry in std::fs::read_dir("/proc").unwrap().flatten() {
            let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            if pid == ancestor || pid == std::process::id() {
                continue;
            }
            let mut p = pid;
            let mut descends = false;
            // `ancestor` 0 asks for the token alone: every chain ends at 0.
            for _ in 0..if ancestor > 1 { 64 } else { 0 } {
                match parent_of(p) {
                    Some(pp) if pp == ancestor => {
                        descends = true;
                        break;
                    }
                    Some(pp) if pp > 1 => p = pp,
                    _ => break,
                }
            }
            let cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
            let carries = !token.is_empty() && String::from_utf8_lossy(&cmdline).contains(token);
            if descends || carries {
                found.push(pid);
            }
        }
        found
    }

    /// Whether some live process's command line carries `token`.
    fn any_with(token: &str) -> bool {
        !survivors(0, token).is_empty()
    }

    #[test]
    fn the_proc_walk_finds_descendants_by_chain_and_by_token() {
        let token = format!("{}", token().parse::<u32>().unwrap() + 3);
        let mut sh = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!("sleep {token} & wait"))
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while survivors(sh.id(), "").is_empty() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert_eq!(
            survivors(sh.id(), "").len(),
            1,
            "the sleep descends from sh"
        );
        assert!(any_with(&token), "found by its token");
        // Made at run time, so no other process's command line (a shell
        // holding this file's text, say) can carry it.
        assert!(!any_with(&format!("absent-{}-{token}", std::process::id())));
        let pids = survivors(sh.id(), &token);
        let _ = sh.kill();
        for p in pids {
            // SAFETY: a signal to a pid this test found under its own child;
            // `kill` has no memory-safety precondition.
            unsafe {
                libc::kill(p as i32, libc::SIGKILL);
            }
        }
        let _ = sh.wait();
    }

    const HELPER_ENV: &str = "FLUXOR_BUILD_STEP_HELPER";

    /// This test binary re-run as `name` with `token`, as the step or the
    /// build under test.
    fn helper(name: &str, token: &str) -> std::process::Command {
        let mut c = std::process::Command::new(std::env::current_exe().unwrap());
        c.args(["--exact", name, "--nocapture", "--test-threads", "1"])
            .env(HELPER_ENV, token)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        c
    }

    /// Stands in for a runtime: a process tied to its parent that spawns a
    /// provider tied to it (`sleep <token>`) and waits. Returns at once
    /// unless run as a helper.
    #[test]
    fn helper_runtime_with_a_tied_provider() {
        let Ok(token) = std::env::var(HELPER_ENV) else {
            return;
        };
        let mut sleep = std::process::Command::new("sleep");
        sleep.arg(&token);
        let mut child = crate::tie_to_parent(&mut sleep).unwrap().spawn().unwrap();
        let _ = child.wait();
    }

    /// Stands in for `fluxor build`: runs the runtime helper as a step with
    /// a long bound. Returns at once unless run as a helper.
    #[test]
    fn helper_build_running_a_step() {
        let Ok(token) = std::env::var(HELPER_ENV) else {
            return;
        };
        let _ = run_step(
            helper(
                "graph_assets::tests::helper_runtime_with_a_tied_provider",
                &token,
            ),
            std::time::Duration::from_secs(600),
        );
    }

    /// A seconds value no other process sleeps for: a token the test finds
    /// its descendants by.
    fn token() -> String {
        format!("{}", 100_000 + (std::process::id() % 50_000) * 7)
    }

    /// A step that never returns fails at its bound, naming it, and nothing
    /// it spawned survives: the runtime stand-in, the provider it tied, and a
    /// process in its group that nothing tied.
    #[test]
    fn a_step_past_its_bound_is_killed_with_everything_it_spawned() {
        let token = format!("{}", token().parse::<u32>().unwrap() + 1);
        let runtime = helper(
            "graph_assets::tests::helper_runtime_with_a_tied_provider",
            &token,
        );
        let mut cmd = std::process::Command::new("sh");
        cmd.arg("-c")
            .arg(format!("sleep {token} & exec \"$0\" \"$@\""))
            .arg(runtime.get_program())
            .args(runtime.get_args())
            .env(HELPER_ENV, &token);
        let started = std::time::Instant::now();
        let r = run_step(cmd, std::time::Duration::from_secs(1));
        assert!(
            matches!(r, Err(StepFailure::TimedOut(_))),
            "a never-returning step times out"
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(3));
        // Everything in the group was killed with the step; the kill is
        // asynchronous, so a moment is allowed for the kernel to reap.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while any_with(&token) && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let left: Vec<String> = survivors(0, &token)
            .into_iter()
            .map(|pid| {
                let cmd = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
                let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
                format!("{pid}: {} [{}]", String::from_utf8_lossy(&cmd), stat.trim())
            })
            .collect();
        assert!(
            left.is_empty(),
            "no process of the step survives its bound: {left:?}"
        );
    }

    /// A killed build leaves no descendant: the step dies with it, and the
    /// provider the step tied dies with the step, checked by walking the
    /// parent chains in `/proc` and by the token on every command line.
    #[test]
    fn a_killed_build_leaves_no_descendant() {
        let token = format!("{}", token().parse::<u32>().unwrap() + 2);
        let mut build = helper("graph_assets::tests::helper_build_running_a_step", &token)
            .spawn()
            .unwrap();
        let pid = build.id();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while !any_with(&token) && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(any_with(&token), "the build's step started its provider");
        assert!(
            !survivors(pid, &token).is_empty(),
            "the provider descends from the build"
        );
        // SAFETY: our own child, not yet reaped.
        unsafe {
            libc::kill(pid as i32, libc::SIGKILL);
        }
        let _ = build.wait();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while !survivors(pid, &token).is_empty() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(
            survivors(pid, &token).is_empty(),
            "nothing the build spawned survives it"
        );
    }

    /// A project whose graph builds through `@copy`, composed by a stand-in
    /// for the composer: a step's "image" is its `input` and params as shell
    /// assignments, and its "runtime" a script that reads them, counts its
    /// run in `runs` and writes `body`'s output. Everything else — the key,
    /// the cache, the run, the checks — is the build's own.
    struct Bench {
        _dir: tempfile::TempDir,
        root: PathBuf,
        graph: PathBuf,
        cache: PathBuf,
        runs: PathBuf,
        script: PathBuf,
    }

    impl Bench {
        fn new(body: &str) -> Bench {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().canonicalize().unwrap();
            std::fs::write(
                root.join("fluxor.toml"),
                "[project]\nname = \"p\"\nversion = \"0.0.1\"\n\n[uses.stacks]\ncopy = \"copy\"\n",
            )
            .unwrap();
            std::fs::create_dir_all(root.join("examples")).unwrap();
            let graph = root.join("examples/g.yaml");
            std::fs::write(&graph, "# the graph under test\n").unwrap();
            let runs = root.join("runs");
            let script = root.join("runtime.sh");
            // Written by another process, so no descriptor of this one ever
            // holds the script open for writing when it is run.
            // A step's output is the file `$OUT` names, as `cli_out` writes
            // a step's `output`.
            let text = format!(
                "#!/bin/sh\n. \"$2\"\necho run >> '{}'\nmkdir -p \"$(dirname \"$OUT\")\"\n\
                 ( {body}\n) > \"$OUT\"\n",
                runs.display()
            );
            let mut w = std::process::Command::new("sh")
                .arg("-c")
                .arg("cat > \"$0\" && chmod +x \"$0\"")
                .arg(&script)
                .stdin(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            std::io::Write::write_all(&mut w.stdin.take().unwrap(), text.as_bytes()).unwrap();
            assert!(w.wait().unwrap().success());
            Bench {
                cache: root.join("cache"),
                _dir: dir,
                root,
                graph,
                runs,
                script,
            }
        }

        fn write(&self, name: &str, text: &str) {
            std::fs::write(self.root.join(name), text).unwrap();
        }

        /// How many times a step process has run.
        fn runs(&self) -> usize {
            std::fs::read_to_string(&self.runs)
                .map(|t| t.lines().count())
                .unwrap_or(0)
        }

        /// The cache's entries: every file not being written.
        fn entries(&self) -> usize {
            std::fs::read_dir(&self.cache)
                .map(|d| {
                    d.flatten()
                        .filter(|e| {
                            let name = e.file_name().to_string_lossy().into_owned();
                            !name.starts_with('.') && !name.ends_with(cache::DEPS_SUFFIX)
                        })
                        .count()
                })
                .unwrap_or(0)
        }

        fn build(&self, yaml: &str, mode: cache::Mode) -> Result<()> {
            let script = self.script.clone();
            let compose = move |step: &BuildStep<'_>,
                                _: &str,
                                _: &Path,
                                _: &Path,
                                _: bool|
                  -> Result<Composed> {
                let out = step.work_dir.join("out/file0");
                let mut image =
                    format!("INPUT='{}'\nOUT='{}'\n", step.from.display(), out.display());
                for (k, v) in &step.params {
                    image.push_str(&format!("P_{k}='{}'\n", v.as_str().unwrap_or_default()));
                }
                let path = step.work_dir.join("node.img");
                crate::store_sync::write_file_atomic(&path, image.as_bytes(), false)?;
                Ok(Composed {
                    image: path,
                    runtime: script.clone(),
                    stack: "copy".into(),
                    timeout: step_timeout(step.timeout_s, None),
                    outputs: vec![("output".into(), out)],
                    media_types: BTreeMap::new(),
                })
            };
            build_steps(
                &graph(yaml),
                &self.graph,
                false,
                &CacheUse {
                    dir: Some(self.cache.clone()),
                    mode,
                    ran: Arc::default(),
                },
                &compose,
            )
            .map(drop)
        }

        /// The bytes asset `name` of `yaml` holds.
        fn asset(&self, yaml: &str, name: &str) -> Vec<u8> {
            let assets = parse(&graph(yaml), &self.graph).unwrap();
            let files = files_under(&assets, &self.root);
            let (_, file) = assets
                .iter()
                .zip(&files)
                .find(|(a, _)| a.name == name)
                .unwrap();
            std::fs::read(file).unwrap()
        }
    }

    const COPY: &str = "cat \"$INPUT\"\nif [ -n \"$P_with\" ]; then cat \"$P_with\"; fi";

    const ONE: &str = "assets:\n  - { name: a, build: \"@copy\", from: ../x.txt }\n";

    /// A step builds from an earlier asset's output: the chain runs in
    /// order, the second step reading the first's file, and a change at
    /// the start runs both again.
    #[test]
    fn a_step_builds_from_an_earlier_assets_output() {
        const CHAIN: &str = "assets:\n  - { name: a, build: \"@copy\", from: ../x.txt }\n  - \
                             { name: b, build: \"@copy\", from: \"${asset:a}\", params: { \
                             with: ../y.txt } }\n";
        let b = Bench::new(COPY);
        b.write("x.txt", "one\n");
        b.write("y.txt", "two\n");
        let chain = CHAIN.replace("../y.txt", &b.root.join("y.txt").display().to_string());
        b.build(&chain, cache::Mode::Use).unwrap();
        assert_eq!(b.runs(), 2);
        assert_eq!(b.asset(&chain, "b"), b"one\ntwo\n");
        b.write("x.txt", "three\n");
        b.build(&chain, cache::Mode::Use).unwrap();
        assert_eq!(b.runs(), 4, "the change at the start runs the chain again");
        assert_eq!(b.asset(&chain, "b"), b"three\ntwo\n");
        // A step may not build from an asset declared after it.
        let late = graph(
            "assets:\n  - { name: b, build: \"@copy\", from: \"${asset:a}\" }\n  - { name: a, \
             path: y }\n",
        );
        let e = parse(&late, &b.graph).unwrap_err().to_string();
        assert!(e.contains("`from:` names `${asset:a}`"), "{e}");
    }

    /// A second build of unchanged inputs takes the asset from the cache
    /// and starts no step process; rewriting `from` with the same bytes
    /// changes nothing.
    #[test]
    fn a_second_build_is_a_hit_and_runs_no_step_process() {
        let b = Bench::new(COPY);
        b.write("x.txt", "one\n");
        b.build(ONE, cache::Mode::Use).unwrap();
        assert_eq!(b.runs(), 1);
        assert_eq!(b.asset(ONE, "a"), b"one\n");
        assert_eq!(b.entries(), 1);
        // The output removed: only the cache can give it back.
        let assets = parse(&graph(ONE), &b.graph).unwrap();
        std::fs::remove_file(&files_under(&assets, &b.root)[0]).unwrap();
        b.build(ONE, cache::Mode::Use).unwrap();
        assert_eq!(b.runs(), 1, "a hit runs no step");
        assert_eq!(b.asset(ONE, "a"), b"one\n");
        b.write("x.txt", "one\n");
        b.build(ONE, cache::Mode::Use).unwrap();
        assert_eq!(b.runs(), 1, "the same bytes rewritten are still a hit");
        b.write("x.txt", "two\n");
        b.build(ONE, cache::Mode::Use).unwrap();
        assert_eq!(b.runs(), 2, "other bytes miss");
        assert_eq!(b.asset(ONE, "a"), b"two\n");
        assert_eq!(b.entries(), 2);
    }

    /// A file a step reads that no key names (here a param's path) is part
    /// of its entry through the runtime's depfile: unchanged it is a hit,
    /// changed the step runs again.
    #[test]
    fn a_file_a_step_reads_by_a_params_path_misses_when_it_changes() {
        // The runtime appends each file it opens, NUL-ended, to `--depfile`.
        let b = Bench::new("cat \"$INPUT\"\ncat \"$P_with\"\nprintf '%s\\0' \"$P_with\" >> \"$4\"");
        b.write("x.txt", "x\n");
        b.write("z.txt", "z1\n");
        let with = b.root.join("z.txt");
        let g = format!(
            "assets:\n  - {{ name: a, build: \"@copy\", from: ../x.txt, params: {{ with: \"{}\" }} }}\n",
            with.display()
        );
        b.build(&g, cache::Mode::Use).unwrap();
        assert_eq!(b.asset(&g, "a"), b"x\nz1\n");
        b.build(&g, cache::Mode::Use).unwrap();
        assert_eq!(b.runs(), 1, "unchanged: a hit");
        b.write("z.txt", "z2\n");
        b.build(&g, cache::Mode::Use).unwrap();
        assert_eq!(b.runs(), 2, "the file the step read changed: it runs again");
        assert_eq!(b.asset(&g, "a"), b"x\nz2\n");
        assert_eq!(b.entries(), 1, "the entry is replaced, its key unchanged");
    }

    /// A step whose params name an earlier built asset is keyed by that
    /// asset's key, not its path (which does not move): a change upstream
    /// misses downstream too, and a change downstream alone reruns only it.
    #[test]
    fn an_asset_chain_misses_downstream_when_upstream_changes() {
        let chain = "assets:\n  - { name: a, build: \"@copy\", from: ../x.txt }\n  - { name: b, \
                     build: \"@copy\", from: ../y.txt, params: { with: \"${asset:a}\" } }\n";
        let b = Bench::new(COPY);
        b.write("x.txt", "x1\n");
        b.write("y.txt", "y1\n");
        b.build(chain, cache::Mode::Use).unwrap();
        assert_eq!(b.runs(), 2);
        assert_eq!(b.asset(chain, "b"), b"y1\nx1\n");
        b.build(chain, cache::Mode::Use).unwrap();
        assert_eq!(b.runs(), 2, "nothing changed: both hit");
        b.write("x.txt", "x2\n");
        b.build(chain, cache::Mode::Use).unwrap();
        assert_eq!(b.runs(), 4, "upstream changed: both run");
        assert_eq!(b.asset(chain, "b"), b"y1\nx2\n");
        b.write("y.txt", "y2\n");
        b.build(chain, cache::Mode::Use).unwrap();
        assert_eq!(b.runs(), 5, "downstream changed: it alone runs");
        assert_eq!(b.asset(chain, "b"), b"y2\nx2\n");
    }

    /// A step that fails, and one killed at its bound, leave no cache entry
    /// and no asset: the next build runs them again.
    #[test]
    fn a_failed_or_timed_out_step_is_not_cached() {
        let failing = Bench::new("echo broken >&2\nexit 3");
        failing.write("x.txt", "x\n");
        let e = failing
            .build(ONE, cache::Mode::Use)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("exited with status 3") && e.contains("broken"),
            "{e}"
        );
        assert_eq!(failing.entries(), 0);
        let _ = failing.build(ONE, cache::Mode::Use);
        assert_eq!(failing.runs(), 2, "a failure is run again");

        let slow = Bench::new("cat \"$INPUT\"\nsleep 30");
        slow.write("x.txt", "x\n");
        let bounded = "assets:\n  - { name: a, build: \"@copy\", from: ../x.txt, timeout_s: 1 }\n";
        let e = slow
            .build(bounded, cache::Mode::Use)
            .unwrap_err()
            .to_string();
        assert!(e.contains("build step a exceeded 1 s"), "{e}");
        assert_eq!(slow.entries(), 0);
        let assets = parse(&graph(bounded), &slow.graph).unwrap();
        assert!(!files_under(&assets, &slow.root)[0].exists());
    }

    /// `verify` (what `fluxor ci` runs with) reruns every step and refuses
    /// one whose bytes differ from its entry: a step that writes its clock.
    /// A step that writes the same bytes passes.
    #[test]
    fn the_determinism_check_refuses_a_step_that_writes_its_clock() {
        let clock = Bench::new("date +%s%N");
        clock.write("x.txt", "x\n");
        clock.build(ONE, cache::Mode::Use).unwrap();
        let e = clock
            .build(ONE, cache::Mode::Verify)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("asset 'a'")
                && e.contains("stack 'copy'")
                && e.contains("not deterministic"),
            "{e}"
        );
        assert_eq!(clock.runs(), 2);
        let assets = parse(&graph(ONE), &clock.graph).unwrap();
        assert!(
            !files_under(&assets, &clock.root)[0].exists(),
            "a refused step leaves no asset"
        );

        let same = Bench::new(COPY);
        same.write("x.txt", "x\n");
        same.build(ONE, cache::Mode::Use).unwrap();
        same.build(ONE, cache::Mode::Verify).unwrap();
        assert_eq!(same.runs(), 2, "verify runs the step");
    }

    /// Two builds of one key at once both succeed with the same bytes, and
    /// the cache holds one entry for it.
    #[test]
    fn two_concurrent_builds_of_one_key_both_succeed() {
        let b = Bench::new("sleep 1\ncat \"$INPUT\"");
        b.write("x.txt", "same\n");
        let (one, two) = std::thread::scope(|s| {
            let one = s.spawn(|| b.build(ONE, cache::Mode::Use));
            let two = s.spawn(|| b.build(ONE, cache::Mode::Use));
            (one.join().unwrap(), two.join().unwrap())
        });
        one.unwrap();
        two.unwrap();
        assert_eq!(b.runs(), 2, "both missed and ran");
        assert_eq!(b.asset(ONE, "a"), b"same\n");
        assert_eq!(b.entries(), 1);
        let leftovers: Vec<_> = std::fs::read_dir(&b.cache)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with('.'))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }
}
