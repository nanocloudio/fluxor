//! Local OCI image-layout content store for `.fmod` modules and workload
//! packages.
//!
//! Layout is the standard OCI image layout: `oci-layout` marker,
//! `blobs/sha256/<hex>` content-addressed blobs, and `index.json` holding one
//! descriptor per tagged artifact. Artifacts are OCI image manifests whose
//! `artifactType` is a fluxor media type (one per artifact kind, spelled
//! `application/vnd.nanocloud.fluxor.<kind>.v1`).
//!
//! Three sibling directories carry what the manifests deliberately do not:
//!
//! - `provenance/<hex>.toml` — how a manifest came to be published
//!   ([`ProvenanceRow`]): `local-build` vs `published`, the git revision,
//!   the ci digest. Queryable, not guessed, and outside the manifest so
//!   that recording it cannot move the digest everything pins.
//! - `pins/` — the pin ledger (`store_pins`): which checkouts hold which
//!   digests, and therefore what the collector must not touch.
//! - `quarantine/` — blobs a sweep could not prove live. Any read
//!   restores them; only `fluxor store gc` deletes.
//!
//! Offline-first invariant: nothing in this module touches the network.
//! Publishing writes only into the local store; consumption reads only
//! from it. Identical bytes hash to identical digests and are stored once.
//!
//! Determinism, and it is load-bearing rather than decorative: manifest
//! JSON is serialized from field-ordered structs (no timestamps) and
//! carries only facts derived from the artifact, so re-publishing
//! unchanged content yields byte-identical manifests and therefore
//! identical digests. A publish that changed nothing displaces nothing,
//! sweeps nothing and moves no downstream pin; and promotion between
//! environments is a re-tag of an existing digest, never a rebuild.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

// ── Media types ──────────────────────────────────────────────────────
//
// Every fluxor artifact kind has exactly one media type, spelled
// `application/vnd.nanocloud.fluxor.<kind>.v1` plus an optional encoding
// suffix (`+json`, `+yaml`, `+toml`, `+tar`, `+bin`). A manifest's
// `artifactType` is the media type of what it delivers, so a consumer
// can admit or reject an artifact from the manifest alone.

pub const MT_OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
pub const MT_OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
pub const MT_OCI_EMPTY: &str = "application/vnd.oci.empty.v1+json";
pub const MT_FLUXOR_MODULE: &str = "application/vnd.nanocloud.fluxor.module.v1";
pub const MT_FLUXOR_WORKLOAD: &str = "application/vnd.nanocloud.fluxor.workload.v1+json";
pub const MT_FLUXOR_GRAPH: &str = "application/vnd.nanocloud.fluxor.graph.v1+yaml";
pub const MT_FLUXOR_RESOURCES: &str = "application/vnd.nanocloud.fluxor.resources.v1+json";
/// A published stack (`fluxor publish stack`): the artifact
/// type, and its stack-document layer.
pub const MT_FLUXOR_STACK: &str = "application/vnd.nanocloud.fluxor.stack.v1+yaml";
/// A stack's module references: the module artifacts, per target, its
/// modules resolve to, as `fluxor.lock` entries.
pub const MT_FLUXOR_STACK_MODULES: &str = "application/vnd.nanocloud.fluxor.stack.modules.v1+json";
/// Bytes a build step wrote. A published output (`packaging/data/<name>.yaml`):
/// the artifact type, and its bytes' media type unless the stack that made
/// them declares one. In a workload package, each built asset a page carries.
pub const MT_FLUXOR_DATA: &str = "application/vnd.nanocloud.fluxor.data.v1";
/// A published output's provenance (`data::Provenance`), its second layer.
pub const MT_FLUXOR_DATA_PROVENANCE: &str =
    "application/vnd.nanocloud.fluxor.data.provenance.v1+json";
/// Module manifest.toml metadata carried alongside the `.fmod` layer.
pub const MT_FLUXOR_MODULE_META: &str = "application/vnd.nanocloud.fluxor.module.manifest.v1+toml";
/// A NODE IMAGE (`fluxor build --emit=node`): FXSL header + modules
/// blob + config blob — the packaged deployable graph, the sanctioned
/// OTA delivery unit (on RP it is what a flash A/B graph slot holds).
/// The header's own sha256/ABI-pin/epoch travel inside the layer; the
/// annotations mirror target/epoch so admission can happen from the
/// manifest alone, before the layer is fetched.
pub const MT_FLUXOR_IMAGE: &str = "application/vnd.nanocloud.fluxor.image.v1";
/// A workload that brings its own modules: the artifact type, and its graph
/// layer, the workload's composed graph (`fluxor_contracts::graph`). Each
/// module is a `MT_FLUXOR_MODULE` layer.
pub const MT_FLUXOR_WORKLOAD_IMAGE: &str = "application/vnd.nanocloud.fluxor.workload-image.v1";
pub const MT_FLUXOR_FLXA: &str = "application/vnd.nanocloud.fluxor.flxa.v1";
/// A workload image's config blob: what a puller needs to know before it
/// asks a node to run the image, as JSON — `env`, every param the image's
/// graph binds to the workload's environment ([`WorkloadEnvBinding`]), so an
/// orchestrator can refuse a workload that does not give a required name before
/// the node's `CREATE` would. Content-addressed with the manifest, and read
/// with one blob fetch after it ([`workload_image_config`]).
pub const MT_FLUXOR_WORKLOAD_IMAGE_CONFIG: &str =
    "application/vnd.nanocloud.fluxor.workload-image.config.v1+json";
/// A workload-image module layer's FNV-1a name hash, as the graph names it.
pub const ANN_MODULE_NAME_HASH: &str = "io.fluxor.module.name-hash";
/// A workload image's module ABI (`aarch64`, …).
pub const ANN_MODULE_ABI: &str = "io.fluxor.module.abi";
/// A complete firmware image (e.g. Pi 5 `kernel_2712.img`): kernel +
/// embedded graph, delivered to a staging host (TFTP root, SD writer),
/// never consumed by a running device directly.
pub const MT_FLUXOR_FIRMWARE: &str = "application/vnd.nanocloud.fluxor.firmware.v1";
/// The non-payload prefix of a node image (FXSL header + module-table
/// header + entry array): the first layer of a LAYERED image manifest.
/// The remaining layers are the raw fmods (`MT_FLUXOR_MODULE`) and the
/// compiled config (`MT_FLUXOR_CONFIG_BIN`), each carrying an
/// `io.fluxor.image.offset` annotation; a consumer reassembles the
/// byte-exact image by placing blobs at their offsets and zero-filling
/// the deterministic alignment gaps.
pub const MT_FLUXOR_IMAGE_SKELETON: &str = "application/vnd.nanocloud.fluxor.image.skeleton.v1";
/// Compiled binary graph config.
pub const MT_FLUXOR_CONFIG_BIN: &str = "application/vnd.nanocloud.fluxor.config.v1+bin";
/// The program section's index: its header and entries, which say where
/// each program lies (`kernel_abi::program`).
pub const MT_FLUXOR_PROGRAMS: &str = "application/vnd.nanocloud.fluxor.programs.v1";
/// One program of a node image's program section: a compiled output's
/// bytes, as published, so every image carrying it shares one blob.
pub const MT_FLUXOR_PROGRAM: &str = "application/vnd.nanocloud.fluxor.program.v1";
/// Byte offset of a layer within its reassembled node image (decimal).
pub const ANN_IMAGE_OFFSET: &str = "io.fluxor.image.offset";
/// Staged source tree (canonical uncompressed tar) — the SDK /
/// `<project>-common` trees that consumers `#[path]`/`include!` after
/// `fluxor sync` extraction.
pub const MT_FLUXOR_SOURCE: &str = "application/vnd.nanocloud.fluxor.source.v1+tar";
/// Host runtime binary (one layer per host triple), `fluxor/run/`
/// namespace only — including the `fluxor` CLI itself.
pub const MT_FLUXOR_RUNTIME: &str = "application/vnd.nanocloud.fluxor.runtime.v1";

// ── Annotation keys ───────────────────────────────────────────────────

pub const ANN_REF_NAME: &str = "org.opencontainers.image.ref.name";
pub const ANN_TITLE: &str = "org.opencontainers.image.title";
pub const ANN_KIND: &str = "io.fluxor.kind";
pub const ANN_TARGET: &str = "io.fluxor.module.target";
pub const ANN_MODULE_NAME: &str = "io.fluxor.module.name";
/// The ecosystem epoch: the ABI-surface digest the artifact was built
/// against. Sync verifies set homogeneity (everyone) and currency
/// (live members) on this annotation; an artifact without it is not
/// consumable.
pub const ANN_ABI_SURFACE: &str = "io.fluxor.abi-surface";
/// Token-canonical digest of the artifact's actual inputs, stamped at
/// publish — the per-artifact staleness signal and `workspace publish`
/// work-list key.
pub const ANN_INPUT_DIGEST: &str = "io.fluxor.input-digest";
/// Host triple of a runtime artifact's binary layer.
pub const ANN_RUNTIME_TRIPLE: &str = "io.fluxor.runtime.triple";
/// A published output's requirements: the capabilities its bytes need of
/// the engine that runs them, joined by `,`.
pub const ANN_DATA_REQUIRES: &str = "io.fluxor.data.requires";
/// Where a runtime lands under a project's `target/`: `release` or `board`
/// ([`RuntimePlacement`]).
pub const ANN_RUNTIME_PLACEMENT: &str = "io.fluxor.runtime.placement";

/// Where a runtime artifact is built, and where `fluxor sync` writes it,
/// under a project's `target/`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuntimePlacement {
    /// A binary cargo builds: `target/<triple>/release/<name>`, its target
    /// a host triple (a process host's runtime, the wasm kernel).
    Release,
    /// A board's kernel image: `target/<board>/<name>`, its target the
    /// board id, where `tools/firmware.sh` writes `firmware.elf` and
    /// `firmware.bin` and a firmware-image build reads them.
    Board,
}

impl RuntimePlacement {
    /// The annotation value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Release => "release",
            Self::Board => "board",
        }
    }

    /// The placement a manifest's annotations name.
    pub fn of(annotations: &Annotations) -> Self {
        match annotations.get(ANN_RUNTIME_PLACEMENT).map(String::as_str) {
            Some("board") => Self::Board,
            _ => Self::Release,
        }
    }

    /// The runtime `name` built for `target`, under `project_root`.
    pub fn path(self, project_root: &Path, target: &str, name: &str) -> PathBuf {
        match self {
            Self::Release => project_root
                .join("target")
                .join(target)
                .join("release")
                .join(name),
            Self::Board => project_root.join("target").join(target).join(name),
        }
    }
}

pub const PROVENANCE_LOCAL: &str = "local-build";
pub const PROVENANCE_PUBLISHED: &str = "published";

/// How one manifest came to be published: facts about the publishing
/// RUN, not about the artifact.
///
/// They live beside the manifest rather than inside it. `source-rev`
/// changes on every commit, so carrying it in the manifest would rewrite
/// the manifest and move its digest while the layers were untouched —
/// and a lockfile pins the manifest digest, so a publish that changed
/// nothing would orphan every pin everywhere and leave the displaced
/// manifest to the garbage collector. One artifact would exist under as
/// many digests as it had commits, differing in nothing but this field.
///
/// Keeping them beside the manifest instead of inside it makes the
/// manifest a pure function of content and identity, so re-publishing
/// unchanged content yields byte-identical bytes, `put_blob` dedupes,
/// nothing is displaced and no sweep runs. It also makes promotion
/// `local-build` → `published` a re-tag of an existing digest rather than a
/// rewrite.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProvenanceRow {
    /// `local-build` or `published`.
    pub provenance: String,
    /// Git revision of the publishing tree, when known.
    pub source_rev: Option<String>,
    /// Input digest the project's ci gate last passed on, when known.
    pub ci_digest: Option<String>,
}

impl ProvenanceRow {
    pub fn new(provenance: &str) -> ProvenanceRow {
        ProvenanceRow {
            provenance: provenance.to_string(),
            source_rev: None,
            ci_digest: None,
        }
    }

    #[must_use]
    pub fn with_rev(mut self, rev: Option<&str>) -> ProvenanceRow {
        self.source_rev = rev.map(str::to_string);
        self
    }

    #[must_use]
    pub fn with_ci(mut self, ci: Option<&str>) -> ProvenanceRow {
        self.ci_digest = ci.map(str::to_string);
        self
    }

    /// One `[[record]]` block. Rendering is the identity used for
    /// append-dedup, so it must be stable field-for-field.
    fn render(&self) -> String {
        let mut s = format!("[[record]]\nprovenance = \"{}\"\n", self.provenance);
        if let Some(rev) = &self.source_rev {
            s.push_str(&format!("source-rev = \"{rev}\"\n"));
        }
        if let Some(ci) = &self.ci_digest {
            s.push_str(&format!("ci-digest = \"{ci}\"\n"));
        }
        s.push('\n');
        s
    }

    fn parse_all(text: &str) -> Vec<ProvenanceRow> {
        let mut out: Vec<ProvenanceRow> = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if line == "[[record]]" {
                out.push(ProvenanceRow::default());
                continue;
            }
            let Some(row) = out.last_mut() else { continue };
            let Some((key, value)) = line.split_once(" = ") else {
                continue;
            };
            let value = value.trim().trim_matches('"').to_string();
            match key {
                "provenance" => row.provenance = value,
                "source-rev" => row.source_rev = Some(value),
                "ci-digest" => row.ci_digest = Some(value),
                _ => {}
            }
        }
        out
    }

    /// `local-build @ 1a2b3c4d5e6f` — the one-line form both `store ls`
    /// and `fluxor inspect` print.
    pub fn summary(&self) -> String {
        match &self.source_rev {
            Some(rev) => format!("{} @ {}", self.provenance, &rev[..rev.len().min(12)]),
            None => self.provenance.clone(),
        }
    }
}

/// The canonical OCI empty blob `{}` used as artifact config.
const EMPTY_CONFIG: &[u8] = b"{}";

// ── Wire structs (field order fixed → deterministic JSON) ─────────────

/// Ordered map alias: BTreeMap gives sorted, stable annotation encoding.
pub type Annotations = std::collections::BTreeMap<String, String>;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Descriptor {
    #[serde(rename = "mediaType")]
    pub media_type: String,
    pub digest: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Annotations::is_empty")]
    pub annotations: Annotations,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ImageManifest {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    #[serde(rename = "mediaType")]
    pub media_type: String,
    #[serde(rename = "artifactType", skip_serializing_if = "Option::is_none")]
    pub artifact_type: Option<String>,
    pub config: Descriptor,
    pub layers: Vec<Descriptor>,
    #[serde(default, skip_serializing_if = "Annotations::is_empty")]
    pub annotations: Annotations,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ImageIndex {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    #[serde(rename = "mediaType")]
    pub media_type: String,
    #[serde(default)]
    pub manifests: Vec<Descriptor>,
}

// ── Store root resolution ─────────────────────────────────────────────

/// Resolve the store root: `$FLUXOR_STORE` override, else
/// `$XDG_DATA_HOME/fluxor/store`, else `$HOME/.local/share/fluxor/store`.
pub fn store_root() -> Result<PathBuf> {
    if let Some(v) = crate::project::env_var("FLUXOR_STORE") {
        if !v.is_empty() {
            return Ok(PathBuf::from(v));
        }
    }
    if let Some(xdg) = crate::project::env_var("XDG_DATA_HOME") {
        if !xdg.is_empty() {
            return Ok(PathBuf::from(xdg).join("fluxor").join("store"));
        }
    }
    let home = crate::project::env_var("HOME").ok_or_else(|| {
        Error::Config(
            "cannot resolve store root: none of $FLUXOR_STORE, $XDG_DATA_HOME, $HOME set".into(),
        )
    })?;
    Ok(PathBuf::from(home)
        .join(".local")
        .join("share")
        .join("fluxor")
        .join("store"))
}

// ── Store ─────────────────────────────────────────────────────────────

pub struct OciStore {
    root: PathBuf,
}

impl OciStore {
    /// Open (creating if needed) an OCI image-layout store at `root`.
    /// Rejects a directory that exists but is not an OCI layout.
    pub fn open(root: impl Into<PathBuf>) -> Result<OciStore> {
        let root = root.into();
        let marker = root.join("oci-layout");
        let init_sentinel = root.join(".fluxor-store-init");
        // Pre-lock guard: refuse to touch a non-empty directory that is
        // neither a store (oci-layout) nor OUR interrupted init
        // (.fluxor-store-init) — a Fluxor-specific sentinel, not a generic
        // filename, is what authorizes writing into an existing directory.
        // Done before creating the lock file so a foreign directory is left
        // completely untouched (not even an index.lock).
        if root.is_dir() && !marker.exists() && !init_sentinel.exists() {
            let has_other = fs::read_dir(&root)?
                .filter_map(|e| e.ok())
                .any(|e| e.file_name() != "index.lock");
            if has_other {
                return Err(Error::Config(format!(
                    "{} exists, is not empty, and is not a fluxor store — \
                     refusing to initialize over it",
                    root.display()
                )));
            }
        }
        // Create the root so the lock can live in it, then do ALL
        // initialization under the index lock — first-open, recovery, and
        // every later mutation share one critical section.
        fs::create_dir_all(&root)?;
        let store = OciStore { root };
        let _lock = store.lock_index()?;
        let index = store.root.join("index.json");

        if marker.exists() {
            let text = fs::read_to_string(&marker)?;
            let v: serde_json::Value = serde_json::from_str(&text)
                .map_err(|e| Error::Config(format!("corrupt {}: {e}", marker.display())))?;
            if v.get("imageLayoutVersion").and_then(|v| v.as_str()) != Some("1.0.0") {
                return Err(Error::Config(format!(
                    "{}: unsupported imageLayoutVersion (want 1.0.0)",
                    marker.display()
                )));
            }
            // The marker is written LAST during init, so a store carrying it
            // MUST have an index. A missing index here is corruption, not a
            // fresh state — silently recreating an empty one would orphan
            // every blob and lose all tag metadata. Fail loudly instead.
            if !index.exists() {
                return Err(Error::Config(format!(
                    "{}: oci-layout marker present but index.json is missing — \
                     corrupt store (refusing to silently reinitialize and orphan blobs)",
                    store.root.display()
                )));
            }
            return Ok(store);
        }

        // No marker. Recovery (our sentinel present) or fresh init. Re-check
        // foreign-ness under the lock (race-safe), gating recovery on the
        // Fluxor-specific sentinel — generic names like index.json or blobs/
        // are NOT adopted unless the sentinel proves this is our own init.
        let recovering = init_sentinel.exists();
        if !recovering {
            let has_other = fs::read_dir(&store.root)?
                .filter_map(|e| e.ok())
                .any(|e| e.file_name() != "index.lock");
            if has_other {
                return Err(Error::Config(format!(
                    "{} exists, is not empty, and is not a fluxor store — \
                     refusing to initialize over it",
                    store.root.display()
                )));
            }
            // Claim the directory BEFORE writing anything else, so a crash
            // mid-init leaves the sentinel for the next open to recover.
            fs::write(&init_sentinel, b"fluxor-oci-store-init\n")?;
        }
        // Redirection guard: refuse a symlinked blobs/ (could send writes
        // outside the store).
        let blobs = store.root.join("blobs");
        if fs::symlink_metadata(&blobs)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            return Err(Error::Config(format!(
                "{}: blobs is a symlink — refusing",
                store.root.display()
            )));
        }
        fs::create_dir_all(blobs.join("sha256"))?;
        if !index.exists() {
            let empty = ImageIndex {
                schema_version: 2,
                media_type: "application/vnd.oci.image.index.v1+json".into(),
                manifests: Vec::new(),
            };
            write_atomic(&index, serde_json::to_string(&empty)?.as_bytes())?;
        }
        // Marker LAST: its presence certifies a fully-formed store.
        fs::write(&marker, b"{\"imageLayoutVersion\":\"1.0.0\"}")?;
        let _ = fs::remove_file(&init_sentinel);
        drop(_lock);
        Ok(store)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Validate a `sha256:<hex>` digest and return its hex body.
    fn digest_hex(digest: &str) -> Result<&str> {
        let hex = digest
            .strip_prefix("sha256:")
            .ok_or_else(|| Error::Config(format!("digest '{digest}' is not sha256:-prefixed")))?;
        if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(Error::Config(format!("malformed digest '{digest}'")));
        }
        Ok(hex)
    }

    /// Where a swept blob waits instead of being deleted (see
    /// [`OciStore::sweep_with_roots`]).
    pub fn quarantine_dir(&self) -> PathBuf {
        self.root.join("quarantine")
    }

    /// Path of the blob for `sha256:<hex>` digest (whether or not
    /// present).
    ///
    /// A blob the sweep quarantined is HEALED here: it is moved back
    /// into `blobs/` and the caller never learns it was ever away. That
    /// is the whole point of quarantining rather than deleting — a
    /// sweep that could not prove a blob unpinned is undone the moment
    /// something proves it wrong by asking for it.
    pub fn blob_path(&self, digest: &str) -> Result<PathBuf> {
        let hex = Self::digest_hex(digest)?;
        let path = self.root.join("blobs").join("sha256").join(hex);
        if !path.exists() {
            let held = self.quarantine_dir().join(hex);
            if held.exists() {
                if let Some(parent) = path.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let _ = fs::rename(&held, &path);
            }
        }
        Ok(path)
    }

    /// Whether the store holds these bytes — in `blobs/` or waiting in
    /// quarantine. Quarantine is not absence: any read restores it.
    ///
    /// Unlike [`OciStore::blob_path`] this never moves anything. A query
    /// that healed as a side effect would make the collector's own mark
    /// pass resurrect every candidate it considered.
    pub fn has_blob(&self, digest: &str) -> bool {
        Self::digest_hex(digest)
            .map(|hex| {
                self.root.join("blobs").join("sha256").join(hex).exists()
                    || self.quarantine_dir().join(hex).exists()
            })
            .unwrap_or(false)
    }

    /// Whether `digest` is currently quarantined — `fsck` reports this;
    /// nothing else needs to know, because every read heals.
    pub fn is_quarantined(&self, digest: &str) -> bool {
        Self::digest_hex(digest)
            .map(|hex| {
                !self.root.join("blobs").join("sha256").join(hex).exists()
                    && self.quarantine_dir().join(hex).exists()
            })
            .unwrap_or(false)
    }

    // ── Provenance side table ─────────────────────────────────────────

    fn provenance_dir(&self) -> PathBuf {
        self.root.join("provenance")
    }

    /// Append one provenance record for `digest`, unless an identical
    /// record is already filed.
    ///
    /// Append rather than replace: one manifest is legitimately
    /// published from several revisions — that is the NORMAL case, since
    /// a rebuild of unchanged sources yields the same manifest — and a
    /// table that kept only the last row would throw away the record of
    /// every other publish.
    pub fn record_provenance(&self, digest: &str, row: &ProvenanceRow) -> Result<()> {
        let hex = Self::digest_hex(digest)?;
        let path = self.provenance_dir().join(format!("{hex}.toml"));
        let existing = fs::read_to_string(&path).unwrap_or_default();
        let rendered = row.render();
        if existing.contains(&rendered) {
            return Ok(());
        }
        fs::create_dir_all(self.provenance_dir())?;
        let mut body = if existing.is_empty() {
            String::from(
                "# fluxor provenance — how this manifest came to be published.\n\
                 # Append-only; the manifest carries only facts about its content.\n\n",
            )
        } else {
            existing
        };
        body.push_str(&rendered);
        write_atomic(&path, body.as_bytes())
    }

    /// Every provenance record filed for `digest`, oldest first.
    pub fn provenance_of(&self, digest: &str) -> Vec<ProvenanceRow> {
        let Ok(hex) = Self::digest_hex(digest) else {
            return Vec::new();
        };
        let path = self.provenance_dir().join(format!("{hex}.toml"));
        let Ok(text) = fs::read_to_string(path) else {
            return Vec::new();
        };
        ProvenanceRow::parse_all(&text)
    }

    /// The most recent provenance record for `digest`.
    pub fn latest_provenance(&self, digest: &str) -> Option<ProvenanceRow> {
        self.provenance_of(digest).pop()
    }

    /// Store bytes content-addressed; returns `(digest, size)`. Writing an
    /// already-present blob verifies it (content addressing means the path
    /// name promises the bytes); a corrupt existing blob is repaired in
    /// place with the correct content rather than silently trusted.
    pub fn put_blob(&self, bytes: &[u8]) -> Result<(String, u64)> {
        let digest = sha256_hex_prefixed(bytes);
        let path = self.blob_path(&digest)?;
        let healthy = match fs::read(&path) {
            Ok(existing) => sha256_hex_prefixed(&existing) == digest,
            Err(_) => false,
        };
        if !healthy {
            write_atomic(&path, bytes)?;
        }
        Ok((digest, bytes.len() as u64))
    }

    /// Read a blob and verify its bytes hash to the digest that names it —
    /// every consumer gets integrity for free; a substituted or corrupted
    /// file under a content-addressed path is an error, never data.
    ///
    /// The three failure modes are distinct and stay distinct in the
    /// message: absent, present but unreadable (`DENIED`, `IO_FAILED`), and
    /// present but failing integrity. Callers word remedies off them —
    /// a corrupt blob is not a missing one.
    pub fn read_blob(&self, digest: &str) -> Result<Vec<u8>> {
        let path = self.blob_path(digest)?;
        let bytes = fs::read(&path).map_err(|e| {
            let what = if e.kind() == std::io::ErrorKind::NotFound {
                "not in store"
            } else {
                "unreadable in store"
            };
            Error::Config(format!("blob {digest} {what} {}: {e}", self.root.display()))
        })?;
        if sha256_hex_prefixed(&bytes) != digest {
            return Err(Error::Config(format!(
                "blob {digest} failed integrity verification in store {}",
                self.root.display()
            )));
        }
        Ok(bytes)
    }

    /// Exclusive advisory lock over index mutations. Concurrent publishers
    /// (e.g. two sibling-repo builds publishing into the shared store)
    /// serialize their read-modify-write of index.json here; blob writes
    /// need no lock (content-addressed, idempotent).
    fn lock_index(&self) -> Result<fs::File> {
        let lock_path = self.root.join("index.lock");
        let f = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&lock_path)?;
        f.lock()
            .map_err(|e| Error::Config(format!("lock {}: {e}", lock_path.display())))?;
        Ok(f)
    }

    pub fn read_index(&self) -> Result<ImageIndex> {
        let text = fs::read_to_string(self.root.join("index.json"))?;
        serde_json::from_str(&text).map_err(|e| Error::Config(format!("corrupt index.json: {e}")))
    }

    fn write_index(&self, index: &ImageIndex) -> Result<()> {
        write_atomic(
            &self.root.join("index.json"),
            serde_json::to_string(index)?.as_bytes(),
        )
    }

    /// Publish an artifact manifest and tag it. Docker-like tag semantics:
    /// a tag is a mutable pointer — re-tagging replaces the descriptor that
    /// previously held the same `ref.name`. The same manifest digest may be
    /// listed under several tags.
    pub fn tag_manifest(&self, manifest: &ImageManifest, ref_name: &str) -> Result<Descriptor> {
        let _index_lock = self.lock_index()?;
        self.tag_manifest_locked(manifest, ref_name)
    }

    /// Body of `tag_manifest` for callers that already hold the index lock
    /// (the publish operations, which must cover their blob writes and the
    /// index update in ONE critical section — otherwise a concurrent
    /// `remove`'s sweep can delete just-written blobs before their
    /// descriptor lands in the index).
    fn tag_manifest_locked(&self, manifest: &ImageManifest, ref_name: &str) -> Result<Descriptor> {
        let bytes = serde_json::to_vec(manifest)?;
        self.tag_manifest_bytes_locked(&bytes, manifest, ref_name)
    }

    /// Tag a manifest whose exact bytes the caller holds — a pulled
    /// manifest keeps the digest the registry knows it by. The bytes must
    /// parse as an [`ImageManifest`]; they are stored verbatim.
    pub fn tag_manifest_bytes(&self, bytes: &[u8], ref_name: &str) -> Result<Descriptor> {
        let manifest: ImageManifest = serde_json::from_slice(bytes)
            .map_err(|e| Error::Config(format!("manifest does not parse: {e}")))?;
        let _index_lock = self.lock_index()?;
        self.tag_manifest_bytes_locked(bytes, &manifest, ref_name)
    }

    fn tag_manifest_bytes_locked(
        &self,
        bytes: &[u8],
        manifest: &ImageManifest,
        ref_name: &str,
    ) -> Result<Descriptor> {
        let (digest, size) = self.put_blob(bytes)?;
        let mut annotations = manifest.annotations.clone();
        annotations.insert(ANN_REF_NAME.into(), ref_name.to_string());
        let desc = Descriptor {
            media_type: MT_OCI_MANIFEST.into(),
            digest,
            size,
            annotations,
        };
        let mut index = self.read_index()?;
        let displaced: Vec<Descriptor> = index
            .manifests
            .iter()
            .filter(|d| {
                d.annotations.get(ANN_REF_NAME).map(String::as_str) == Some(ref_name)
                    && d.digest != desc.digest
            })
            .cloned()
            .collect();
        index
            .manifests
            .retain(|d| d.annotations.get(ANN_REF_NAME).map(String::as_str) != Some(ref_name));
        index.manifests.push(desc.clone());
        self.write_index(&index)?;

        // Retagging is the only way a manifest leaves the index without
        // `remove`; sweep the displaced closure now or its blobs become
        // unreachable through the API forever (unbounded growth under
        // repeated `latest` publishes). A sweep that cannot prove itself safe
        // leaves the blobs in place and warns rather than failing the
        // publish — a bounded leak is preferable to a failed publish.
        if !displaced.is_empty() {
            match self.sweep_with_roots(&index, &displaced) {
                Ok(_removed) => {}
                Err(e) => eprintln!(
                    "warning: retag of '{ref_name}' could not sweep the displaced \
                     artifact ({e}); its blobs remain until a future remove"
                ),
            }
        }
        Ok(desc)
    }

    /// Every project this store holds an index for: each `<project>/meta:latest`
    /// descriptor annotated `io.fluxor.kind = project-index`, by its
    /// `io.fluxor.project`, sorted. A bound stack resolves among these
    /// rather than among a project's `[dependencies]`.
    pub fn project_indexes(&self) -> Result<Vec<String>> {
        let mut out: Vec<String> = self
            .read_index()?
            .manifests
            .iter()
            .filter(|d| d.annotations.get(ANN_KIND).map(String::as_str) == Some("project-index"))
            .filter_map(|d| {
                let project = d.annotations.get(ANN_PROJECT)?;
                let latest = format!("{project}/meta:latest");
                (d.annotations.get(ANN_REF_NAME) == Some(&latest)).then(|| project.clone())
            })
            .collect();
        out.sort();
        out.dedup();
        Ok(out)
    }

    /// Resolve a reference — a tag (`name:ver`), a full `sha256:<hex>`
    /// digest, or an unambiguous digest-hex prefix — to its descriptor.
    pub fn resolve(&self, reference: &str) -> Result<Descriptor> {
        let index = self.read_index()?;
        if let Some(d) = index
            .manifests
            .iter()
            .find(|d| d.annotations.get(ANN_REF_NAME).map(String::as_str) == Some(reference))
        {
            return Ok(d.clone());
        }
        let hex = reference.strip_prefix("sha256:").unwrap_or(reference);
        if !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            let matches: Vec<&Descriptor> = index
                .manifests
                .iter()
                .filter(|d| {
                    d.digest
                        .strip_prefix("sha256:")
                        .unwrap_or("")
                        .starts_with(hex)
                })
                .collect();
            match matches.len() {
                1 => return Ok(matches[0].clone()),
                n if n > 1 => {
                    return Err(Error::Config(format!(
                        "reference '{reference}' is ambiguous ({n} matches)"
                    )))
                }
                _ => {}
            }
        }
        Err(Error::Config(format!(
            "reference '{reference}' not found in store {}",
            self.root.display()
        )))
    }

    pub fn read_manifest(&self, desc: &Descriptor) -> Result<ImageManifest> {
        let bytes = self.read_blob(&desc.digest)?;
        serde_json::from_slice(&bytes)
            .map_err(|e| Error::Config(format!("corrupt manifest {}: {e}", desc.digest)))
    }

    /// The `.fmod` layer of a module artifact: `(layer digest, blob path)`.
    /// Errors when the manifest is not a module artifact or the blob is
    /// missing from the store.
    pub fn module_fmod_blob(&self, manifest: &ImageManifest) -> Result<(String, PathBuf)> {
        if manifest.artifact_type.as_deref() != Some(MT_FLUXOR_MODULE) {
            return Err(Error::Config(format!(
                "artifact is not a fluxor module (artifactType {:?})",
                manifest.artifact_type
            )));
        }
        let layer = manifest
            .layers
            .iter()
            .find(|l| l.media_type == MT_FLUXOR_MODULE)
            .ok_or_else(|| Error::Config("module artifact has no .fmod layer".into()))?;
        // Content verification, not an existence check: a pinned module
        // whose layer is damaged fails here rather than at consume time.
        // `read_blob` hashes the bytes against the digest.
        self.read_blob(&layer.digest)?;
        Ok((layer.digest.clone(), self.blob_path(&layer.digest)?))
    }

    /// Return the verified bytes of a module artifact's `manifest.toml`
    /// layer, or `None` if the artifact carries none.
    /// The symmetric partner of `module_fmod_blob`: wiring/port
    /// resolution needs the manifest a pinned module ships alongside its
    /// `.fmod`, so a store-only module resolves BOTH layers from the same
    /// content-addressed artifact and its ports can never diverge from its
    /// bytes. `read_blob` hashes the bytes against the layer digest.
    pub fn module_manifest_toml_blob(&self, manifest: &ImageManifest) -> Result<Option<Vec<u8>>> {
        if manifest.artifact_type.as_deref() != Some(MT_FLUXOR_MODULE) {
            return Err(Error::Config(format!(
                "artifact is not a fluxor module (artifactType {:?})",
                manifest.artifact_type
            )));
        }
        let Some(layer) = manifest
            .layers
            .iter()
            .find(|l| l.media_type == MT_FLUXOR_MODULE_META)
        else {
            return Ok(None);
        };
        Ok(Some(self.read_blob(&layer.digest)?))
    }

    /// The `manifest.toml` each `.fmod` in `digests` was published with,
    /// by `.fmod` digest: the metadata layer of the module artefact whose
    /// `.fmod` layer is those bytes. A digest no module artefact carries is
    /// absent from the answer.
    pub fn module_manifests_by_fmod(
        &self,
        digests: &[&str],
    ) -> Result<std::collections::BTreeMap<String, Vec<u8>>> {
        let mut found = std::collections::BTreeMap::new();
        if digests.is_empty() {
            return Ok(found);
        }
        for d in &self.read_index()?.manifests {
            if d.annotations.get(ANN_KIND).map(String::as_str) != Some("module") {
                continue;
            }
            let Ok(manifest) = self.read_manifest(d) else {
                continue;
            };
            let Some(fmod) = manifest
                .layers
                .iter()
                .find(|l| l.media_type == MT_FLUXOR_MODULE)
                .map(|l| l.digest.clone())
            else {
                continue;
            };
            if !digests.contains(&fmod.as_str()) || found.contains_key(&fmod) {
                continue;
            }
            if let Some(text) = self.module_manifest_toml_blob(&manifest)? {
                found.insert(fmod, text);
                if found.len() == digests.len() {
                    break;
                }
            }
        }
        Ok(found)
    }

    /// Remove a reference from the index, then delete every blob no longer
    /// reachable from any remaining indexed manifest. Content shared with
    /// other tags survives (content addressing does the refcounting).
    pub fn remove(&self, reference: &str) -> Result<Vec<String>> {
        let _index_lock = self.lock_index()?;
        let victim = self.resolve(reference)?;
        let mut index = self.read_index()?;
        // Remove by exact descriptor identity: a tag removes one pointer; a
        // digest reference removes every tag of that manifest.
        let by_tag = victim.annotations.get(ANN_REF_NAME).map(String::as_str) == Some(reference);
        let survives = |d: &Descriptor| {
            if by_tag {
                d.annotations.get(ANN_REF_NAME).map(String::as_str) != Some(reference)
            } else {
                d.digest != victim.digest
            }
        };
        // Fail-closed validation FIRST, before any mutation: every manifest
        // that will remain live must be readable (its closure feeds the
        // keep-set) — via `add_closure`, which understands both image
        // manifests and image indexes (project indexes, snapshots). If this
        // errors, the index is untouched and the command is safely
        // retryable.
        let mut probe = BTreeSet::new();
        let mut probe_kinds = BTreeMap::new();
        for d in index.manifests.iter().filter(|d| survives(d)) {
            self.add_closure(d, &mut probe, &mut probe_kinds)
                .map_err(|e| {
                    Error::Config(format!(
                        "refusing to remove: live manifest {} is unreadable ({e})",
                        d.digest
                    ))
                })?;
        }
        index.manifests.retain(survives);
        self.write_index(&index)?;

        // Sweep the victim's now-unreachable closure. Readability of every
        // remaining manifest was proven above, before the index write.
        self.sweep_with_roots(&index, core::slice::from_ref(&victim))
    }
}

// ── Publish operations ────────────────────────────────────────────────

/// Everything needed to publish one built module into the store.
pub struct ModulePublish<'a> {
    pub name: &'a str,
    /// Target the `.fmod` was built for (e.g. `bcm2712`, a process host).
    pub target: &'a str,
    pub fmod_bytes: &'a [u8],
    /// The module's `manifest.toml` text, carried as a metadata layer.
    pub manifest_toml: Option<&'a str>,
    /// `local-build` or `published`.
    pub provenance: &'a str,
    /// Git revision of the publishing tree (annotated when known).
    pub source_rev: Option<&'a str>,
    /// Tag, e.g. `blinky:1.2.0`.
    pub ref_name: &'a str,
}

/// Publish one `.fmod` as an OCI artifact. Returns the tagged descriptor.
pub fn publish_module(store: &OciStore, m: &ModulePublish<'_>) -> Result<Descriptor> {
    // One critical section over blob writes + index update (see
    // `tag_manifest_locked`).
    let _index_lock = store.lock_index()?;
    let (config_digest, config_size) = store.put_blob(EMPTY_CONFIG)?;
    let (fmod_digest, fmod_size) = store.put_blob(m.fmod_bytes)?;

    let mut layers = vec![Descriptor {
        media_type: MT_FLUXOR_MODULE.into(),
        digest: fmod_digest,
        size: fmod_size,
        annotations: one_annotation(ANN_TITLE, &format!("{}.fmod", m.name)),
    }];
    if let Some(toml_text) = m.manifest_toml {
        let (d, s) = store.put_blob(toml_text.as_bytes())?;
        layers.push(Descriptor {
            media_type: MT_FLUXOR_MODULE_META.into(),
            digest: d,
            size: s,
            annotations: one_annotation(ANN_TITLE, "manifest.toml"),
        });
    }

    let mut annotations = Annotations::new();
    annotations.insert(ANN_KIND.into(), "module".into());
    annotations.insert(ANN_MODULE_NAME.into(), m.name.into());
    annotations.insert(ANN_TARGET.into(), m.target.into());

    let manifest = ImageManifest {
        schema_version: 2,
        media_type: MT_OCI_MANIFEST.into(),
        artifact_type: Some(MT_FLUXOR_MODULE.into()),
        config: Descriptor {
            media_type: MT_OCI_EMPTY.into(),
            digest: config_digest,
            size: config_size,
            annotations: Annotations::new(),
        },
        layers,
        annotations,
    };
    {
        let desc = store.tag_manifest_locked(&manifest, m.ref_name)?;
        store.record_provenance(
            &desc.digest,
            &ProvenanceRow::new(m.provenance).with_rev(m.source_rev),
        )?;
        Ok(desc)
    }
}

/// Everything needed to publish a device artifact (node image or
/// firmware image) into the store. `epoch` is the image header's epoch
/// (image kind only); `abi_surface_hex` is the surface digest the
/// artifact was built against, mirrored from the image header pin so a
/// consumer can reject an incompatible artifact from the manifest
/// alone.
pub struct DeviceArtifactPublish<'a> {
    /// `"image"` or `"firmware"`.
    pub kind: &'a str,
    pub bytes: &'a [u8],
    pub name: &'a str,
    pub target: &'a str,
    pub epoch: Option<u64>,
    pub abi_surface_hex: Option<&'a str>,
    pub provenance: &'a str,
    pub source_rev: Option<&'a str>,
    pub ref_name: &'a str,
}

/// Image-header epoch annotation (`io.fluxor.image.epoch`, decimal).
pub const ANN_IMAGE_EPOCH: &str = "io.fluxor.image.epoch";

/// One layer of an exploded node image: the blob plus where it sits in
/// the reassembled image.
pub struct ImageLayer<'a> {
    pub media_type: &'a str,
    pub bytes: &'a [u8],
    pub offset: usize,
    /// Human-facing layer title (module name, "skeleton", "config").
    pub title: &'a str,
}

/// Explode a packed node image into its layered form: skeleton (all
/// bytes before the first fmod or the program section), one layer per
/// fmod, the program section's index and one layer per program when there
/// is one, and one config layer. A program's layer is its bytes alone, so
/// an output carried by many images, or by an image and its update, is one
/// blob, which an update copies from the running image rather than fetch.
/// Pure function over the FXSL/FXMT formats — returns borrowed slices
/// into `image`. The layers, placed at their offsets with zero-filled
/// gaps, reproduce the hashed regions of `image` byte-for-byte (the
/// modules-to-config alignment gap is outside the hashed regions).
pub fn explode_image(image: &[u8]) -> Result<Vec<ImageLayer<'_>>> {
    const FXSL_MAGIC: u32 = 0x4C53_5846;
    const FXMT_MAGIC: u32 = 0x544D_5846;
    use fluxor_abi::wire::fmod::table::{
        ENTRY_OFFSET, ENTRY_SIZE, ENTRY_SIZE_AT, HEADER_SIZE as TABLE_HEADER_SIZE, MODULE_COUNT,
    };
    if image.len() < 96 || u32::from_le_bytes(image[0..4].try_into().unwrap()) != FXSL_MAGIC {
        return Err(Error::Config("not a node image (no FXSL header)".into()));
    }
    let modules_offset = u32::from_le_bytes(image[16..20].try_into().unwrap()) as usize;
    let modules_size = u32::from_le_bytes(image[20..24].try_into().unwrap()) as usize;
    let config_offset = u32::from_le_bytes(image[24..28].try_into().unwrap()) as usize;
    let config_size = u32::from_le_bytes(image[28..32].try_into().unwrap()) as usize;
    if modules_offset + modules_size > image.len() || config_offset + config_size > image.len() {
        return Err(Error::Config("image regions out of bounds".into()));
    }
    let table = &image[modules_offset..modules_offset + modules_size];
    if table.len() < TABLE_HEADER_SIZE
        || u32::from_le_bytes(table[0..4].try_into().unwrap()) != FXMT_MAGIC
    {
        return Err(Error::Config("image has no FXMT module table".into()));
    }
    let count = u16::from_le_bytes([table[MODULE_COUNT], table[MODULE_COUNT + 1]]) as usize;
    if TABLE_HEADER_SIZE + count * ENTRY_SIZE > table.len() {
        return Err(Error::Config("module table entries out of bounds".into()));
    }
    let mut layers = Vec::with_capacity(count + 2);
    // Entries are laid out in payload order; the skeleton ends where
    // the first fmod begins.
    let mut fmods: Vec<(usize, usize)> = Vec::with_capacity(count); // (table-rel offset, size)
    for i in 0..count {
        let e = TABLE_HEADER_SIZE + i * ENTRY_SIZE;
        let off = u32::from_le_bytes(
            table[e + ENTRY_OFFSET..e + ENTRY_OFFSET + 4]
                .try_into()
                .unwrap(),
        ) as usize;
        let size = u32::from_le_bytes(
            table[e + ENTRY_SIZE_AT..e + ENTRY_SIZE_AT + 4]
                .try_into()
                .unwrap(),
        ) as usize;
        if off + size > table.len() {
            return Err(Error::Config(format!("fmod {i} out of table bounds")));
        }
        fmods.push((off, size));
    }
    // The program section, when the table names one (`kernel_abi::program`):
    // a layer of its own, or reassembly would zero-fill it and the image's
    // digest would not match.
    use crate::modules::{sdk_layout::kernel_abi::program as pg, TABLE_PROGRAMS_AT};
    let programs_at = u32::from_le_bytes(
        table[TABLE_PROGRAMS_AT..TABLE_PROGRAMS_AT + 4]
            .try_into()
            .unwrap(),
    ) as usize;
    let programs = if programs_at != 0 {
        if programs_at + pg::HEADER_LEN > table.len() {
            return Err(Error::Config("program section out of bounds".into()));
        }
        let size = u32::from_le_bytes(table[programs_at + 8..programs_at + 12].try_into().unwrap())
            as usize;
        if programs_at + size > table.len() {
            return Err(Error::Config("program section out of bounds".into()));
        }
        Some((programs_at, size))
    } else {
        None
    };
    let skeleton_end = fmods
        .iter()
        .map(|&(o, _)| o)
        .chain(programs.map(|(at, _)| at))
        .min()
        .unwrap_or(table.len());
    layers.push(ImageLayer {
        media_type: MT_FLUXOR_IMAGE_SKELETON,
        bytes: &image[0..modules_offset + skeleton_end],
        offset: 0,
        title: "skeleton",
    });
    for &(off, size) in &fmods {
        layers.push(ImageLayer {
            media_type: MT_FLUXOR_MODULE,
            bytes: &table[off..off + size],
            offset: modules_offset + off,
            title: "fmod",
        });
    }
    if let Some((at, size)) = programs {
        let section = &table[at..at + size];
        let (index, spans) = program_spans(section)?;
        layers.push(ImageLayer {
            media_type: MT_FLUXOR_PROGRAMS,
            bytes: &section[..index],
            offset: modules_offset + at,
            title: "programs",
        });
        for (off, len) in spans {
            layers.push(ImageLayer {
                media_type: MT_FLUXOR_PROGRAM,
                bytes: &section[off..off + len],
                offset: modules_offset + at + off,
                title: "program",
            });
        }
    }
    layers.push(ImageLayer {
        media_type: MT_FLUXOR_CONFIG_BIN,
        bytes: &image[config_offset..config_offset + config_size],
        offset: config_offset,
        title: "config",
    });
    // Payload order for deterministic manifests and sequential fetch.
    layers.sort_by_key(|l| l.offset);
    Ok(layers)
}

/// A program section's index length (header and entries) and each
/// program's `(offset, length)` in it, empty programs left out. Refused
/// unless the index and the programs, placed on zeros, are the section
/// byte for byte, so the layers reassemble the image exactly.
fn program_spans(section: &[u8]) -> Result<(usize, Vec<(usize, usize)>)> {
    use crate::modules::sdk_layout::kernel_abi::program as pg;
    let bad = || Error::Config("program section entries out of bounds".into());
    let count = *section.get(5).ok_or_else(bad)? as usize;
    let index = pg::HEADER_LEN + count * pg::ENTRY_LEN;
    if index > section.len() {
        return Err(bad());
    }
    let mut rebuilt = vec![0u8; section.len()];
    rebuilt[..index].copy_from_slice(&section[..index]);
    let mut spans = Vec::with_capacity(count);
    for i in 0..count {
        let e = &section[pg::HEADER_LEN + i * pg::ENTRY_LEN..][..pg::ENTRY_LEN];
        let r = |o: usize| u32::from_le_bytes([e[o], e[o + 1], e[o + 2], e[o + 3]]) as usize;
        let (off, len) = (r(12), r(16));
        let end = off.checked_add(len).filter(|&end| end <= section.len());
        if off < index || end.is_none() {
            return Err(bad());
        }
        if len != 0 {
            rebuilt[off..off + len].copy_from_slice(&section[off..off + len]);
            spans.push((off, len));
        }
    }
    if rebuilt != section {
        return Err(Error::Config(
            "the program section holds bytes outside its index and programs".into(),
        ));
    }
    Ok((index, spans))
}

/// Publish a LAYERED node image: skeleton + per-fmod + program section +
/// config layers, each layer annotated with its byte offset in the
/// reassembled image so a consumer can rebuild the exact bytes. Fmod
/// layer blobs are byte-identical to individually published module
/// artifacts, so the store (and any registry) deduplicates them.
pub fn publish_layered_image(
    store: &OciStore,
    a: &DeviceArtifactPublish<'_>,
) -> Result<Descriptor> {
    let layers_src = explode_image(a.bytes)?;
    let _index_lock = store.lock_index()?;
    let (config_digest, config_size) = store.put_blob(EMPTY_CONFIG)?;
    let mut layers = Vec::with_capacity(layers_src.len());
    for l in &layers_src {
        let (d, sz) = store.put_blob(l.bytes)?;
        let mut ann = one_annotation(ANN_IMAGE_OFFSET, &l.offset.to_string());
        ann.insert(ANN_TITLE.into(), l.title.into());
        layers.push(Descriptor {
            media_type: l.media_type.into(),
            digest: d,
            size: sz,
            annotations: ann,
        });
    }
    let mut annotations = Annotations::new();
    annotations.insert(ANN_KIND.into(), a.kind.into());
    annotations.insert(ANN_MODULE_NAME.into(), a.name.into());
    annotations.insert(ANN_TARGET.into(), a.target.into());
    if let Some(e) = a.epoch {
        annotations.insert(ANN_IMAGE_EPOCH.into(), e.to_string());
    }
    if let Some(hex) = a.abi_surface_hex {
        annotations.insert(ANN_ABI_SURFACE.into(), hex.into());
    }
    let manifest = ImageManifest {
        schema_version: 2,
        media_type: MT_OCI_MANIFEST.into(),
        artifact_type: Some(MT_FLUXOR_IMAGE.into()),
        config: Descriptor {
            media_type: MT_OCI_EMPTY.into(),
            digest: config_digest,
            size: config_size,
            annotations: Annotations::new(),
        },
        layers,
        annotations,
    };
    {
        let desc = store.tag_manifest_locked(&manifest, a.ref_name)?;
        store.record_provenance(
            &desc.digest,
            &ProvenanceRow::new(a.provenance).with_rev(a.source_rev),
        )?;
        Ok(desc)
    }
}

/// One module of a workload image.
pub struct WorkloadModule {
    pub name: String,
    pub name_hash: u32,
    pub bytes: Vec<u8>,
}

/// One param a workload image's graph binds to the workload's environment
/// (`{env: NAME}`), as `workload-image.json` lists it under `env` and the
/// image's config blob carries it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkloadEnvBinding {
    /// The environment name (`NAME` of a `NAME=VALUE` entry).
    pub name: String,
    /// The module whose param it fills, as the graph names it.
    pub module: String,
    /// The param it fills.
    pub param: String,
    /// No entry for `name` refuses the `CREATE` (no default stands in).
    pub required: bool,
}

/// One endpoint a workload image listens on, as `workload-image.json`
/// lists it under `endpoints` and the image's config blob carries it. The
/// image asks for it; its creator grants it (`CREATE`'s `net`/`endpoint`
/// option) or the workload is refused that listen.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkloadEndpoint {
    /// `tcp` or `udp`.
    pub protocol: String,
    /// 1..=65535.
    pub port: u16,
}

/// A workload image's config blob ([`MT_FLUXOR_WORKLOAD_IMAGE_CONFIG`]).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkloadImageConfig {
    /// Every env binding, in the order the image lists them.
    #[serde(default)]
    pub env: Vec<WorkloadEnvBinding>,
    /// Every endpoint the image listens on, in the order it lists them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub endpoints: Vec<WorkloadEndpoint>,
}

impl WorkloadImageConfig {
    /// The names a workload must give, each once, in first-listed order.
    pub fn required_env(&self) -> Vec<&str> {
        let mut out: Vec<&str> = Vec::new();
        for b in self.env.iter().filter(|b| b.required) {
            if !out.contains(&b.name.as_str()) {
                out.push(&b.name);
            }
        }
        out
    }
}

/// A workload image manifest's config ([`WorkloadImageConfig`]), read from
/// its config blob. `None` for a manifest that is not a workload image's.
pub fn workload_image_config(
    store: &OciStore,
    manifest: &ImageManifest,
) -> Result<Option<WorkloadImageConfig>> {
    if manifest.config.media_type != MT_FLUXOR_WORKLOAD_IMAGE_CONFIG {
        return Ok(None);
    }
    let bytes = store.read_blob(&manifest.config.digest)?;
    serde_json::from_slice(&bytes).map(Some).map_err(|e| {
        Error::Config(format!(
            "workload image config {}: {e}",
            manifest.config.digest
        ))
    })
}

pub struct WorkloadImagePublish<'a> {
    pub name: &'a str,
    pub target: &'a str,
    pub module_abi: &'a str,
    pub abi_surface_hex: &'a str,
    /// The workload's composed graph.
    pub graph: &'a [u8],
    pub modules: &'a [WorkloadModule],
    /// The image's env bindings, carried in its config blob.
    pub env: &'a [WorkloadEnvBinding],
    /// The endpoints it listens on, carried in its config blob.
    pub endpoints: &'a [WorkloadEndpoint],
    pub provenance: &'a str,
    pub source_rev: Option<&'a str>,
    pub ref_name: &'a str,
}

/// Publish a workload image: its composed graph, then one layer per module in
/// the order the image lists them. A module layer's digest is the sha256 of
/// its `.fmod` bytes, which is the pin a node's kernel admits it by — so a
/// node pins exactly what the manifest names, and a registry stores a module
/// shared by many images once. The config is a [`WorkloadImageConfig`]
/// ([`MT_FLUXOR_WORKLOAD_IMAGE_CONFIG`]): the image's env bindings and the
/// endpoints it listens on, so a puller learns the names a workload must
/// give and the endpoints to grant it from the manifest and one blob, before
/// it asks a node.
pub fn publish_workload_image(
    store: &OciStore,
    a: &WorkloadImagePublish<'_>,
) -> Result<Descriptor> {
    let _index_lock = store.lock_index()?;
    let config = serde_json::to_vec(&WorkloadImageConfig {
        env: a.env.to_vec(),
        endpoints: a.endpoints.to_vec(),
    })
    .map_err(|e| Error::Config(format!("workload image config: {e}")))?;
    let (config_digest, config_size) = store.put_blob(&config)?;
    let mut layers = Vec::with_capacity(a.modules.len() + 1);
    let (fd, fsz) = store.put_blob(a.graph)?;
    layers.push(Descriptor {
        media_type: MT_FLUXOR_FLXA.into(),
        digest: fd,
        size: fsz,
        annotations: one_annotation(ANN_TITLE, "graph.flxa"),
    });
    for m in a.modules {
        let (d, sz) = store.put_blob(&m.bytes)?;
        let mut ann = one_annotation(ANN_TITLE, &format!("{}.fmod", m.name));
        ann.insert(ANN_MODULE_NAME.into(), m.name.clone());
        ann.insert(ANN_MODULE_NAME_HASH.into(), m.name_hash.to_string());
        layers.push(Descriptor {
            media_type: MT_FLUXOR_MODULE.into(),
            digest: d,
            size: sz,
            annotations: ann,
        });
    }
    let mut annotations = Annotations::new();
    annotations.insert(ANN_KIND.into(), "workload-image".into());
    annotations.insert(ANN_MODULE_NAME.into(), a.name.into());
    annotations.insert(ANN_TARGET.into(), a.target.into());
    annotations.insert(ANN_MODULE_ABI.into(), a.module_abi.into());
    annotations.insert(ANN_ABI_SURFACE.into(), a.abi_surface_hex.into());
    let manifest = ImageManifest {
        schema_version: 2,
        media_type: MT_OCI_MANIFEST.into(),
        artifact_type: Some(MT_FLUXOR_WORKLOAD_IMAGE.into()),
        config: Descriptor {
            media_type: MT_FLUXOR_WORKLOAD_IMAGE_CONFIG.into(),
            digest: config_digest,
            size: config_size,
            annotations: Annotations::new(),
        },
        layers,
        annotations,
    };
    let desc = store.tag_manifest_locked(&manifest, a.ref_name)?;
    store.record_provenance(
        &desc.digest,
        &ProvenanceRow::new(a.provenance).with_rev(a.source_rev),
    )?;
    Ok(desc)
}

/// Publish a device artifact (node image / firmware image) as a
/// one-layer OCI artifact. Unlike project artifacts these are
/// *deployment encodings*: they exist so a device (node image) or a
/// staging host (firmware) can pull them from a registry — the
/// store-side consume paths never read them.
pub fn publish_device_artifact(
    store: &OciStore,
    a: &DeviceArtifactPublish<'_>,
) -> Result<Descriptor> {
    let media_type = match a.kind {
        "image" => MT_FLUXOR_IMAGE,
        "firmware" => MT_FLUXOR_FIRMWARE,
        other => {
            return Err(Error::Config(format!(
                "unknown device artifact kind '{other}' (image|firmware)"
            )))
        }
    };
    let _index_lock = store.lock_index()?;
    let (config_digest, config_size) = store.put_blob(EMPTY_CONFIG)?;
    let (blob_digest, blob_size) = store.put_blob(a.bytes)?;
    let layers = vec![Descriptor {
        media_type: media_type.into(),
        digest: blob_digest,
        size: blob_size,
        annotations: one_annotation(ANN_TITLE, a.name),
    }];
    let mut annotations = Annotations::new();
    annotations.insert(ANN_KIND.into(), a.kind.into());
    annotations.insert(ANN_MODULE_NAME.into(), a.name.into());
    annotations.insert(ANN_TARGET.into(), a.target.into());
    if let Some(e) = a.epoch {
        annotations.insert(ANN_IMAGE_EPOCH.into(), e.to_string());
    }
    if let Some(hex) = a.abi_surface_hex {
        annotations.insert(ANN_ABI_SURFACE.into(), hex.into());
    }
    let manifest = ImageManifest {
        schema_version: 2,
        media_type: MT_OCI_MANIFEST.into(),
        artifact_type: Some(media_type.into()),
        config: Descriptor {
            media_type: MT_OCI_EMPTY.into(),
            digest: config_digest,
            size: config_size,
            annotations: Annotations::new(),
        },
        layers,
        annotations,
    };
    {
        let desc = store.tag_manifest_locked(&manifest, a.ref_name)?;
        store.record_provenance(
            &desc.digest,
            &ProvenanceRow::new(a.provenance).with_rev(a.source_rev),
        )?;
        Ok(desc)
    }
}

// ── Source / runtime artifacts + transactional batch publish ─────────
//
// The consolidated publish path: every
// artifact kind is prepared (blobs staged, manifest built) and then a
// whole publish commits in ONE locked index write — partial publish is
// impossible by construction. Each artifact is tagged both `name:ver`
// and `name:latest` (the tag `:latest` IS "most recently published
// digest"; version strings are labels under never-bump).

/// Project-association annotation: which project published an artifact.
/// The project index is derived from it, so ownership never has to be
/// inferred from tag shapes or name prefixes.
pub const ANN_PROJECT: &str = "io.fluxor.project";

/// What a publish will do to the index, before it does it.
///
/// Produced by [`OciStore::plan_publish`], which writes nothing: the
/// digests here are hashed from the very bytes the commit will store, so
/// `fluxor publish --dry-run` and the publish that follows it cannot
/// disagree.
pub struct PublishPlan {
    /// Descriptors the index will hold after the swap.
    pub new_descs: Vec<Descriptor>,
    /// Tags this publish repoints.
    pub repointed: BTreeSet<String>,
    /// Tags this publish removes without replacing (modules deleted from
    /// the source tree or withheld); only those the index holds.
    pub retired: BTreeSet<String>,
    /// Descriptors the swap drops: manifests that were reachable by tag
    /// and will not be afterwards.
    pub displaced: Vec<Descriptor>,
    /// `(digest, bytes)` for each prepared manifest.
    pub manifest_blobs: Vec<(String, Vec<u8>)>,
    /// `(digest, bytes)` of the project index.
    pub index_blob: (String, Vec<u8>),
}

/// One manifest a publish will displace that somebody else still pins.
#[derive(Debug, Clone)]
pub struct DisplacedPin {
    /// Every tag moving off it — a manifest normally wears both
    /// `name:version` and `name:latest`, and reporting it twice would
    /// say a publish displaces twice as much as it does.
    pub references: Vec<String>,
    pub old_digest: String,
    /// The digest the tag moves to; empty when the publish retires it.
    pub new_digest: String,
    /// Identical layers AND identical input digest: the publish is doing
    /// nothing to this artifact but moving its name.
    pub content_unchanged: bool,
    /// No workspace member pins the old digest: it is held up by the
    /// ledger alone, which is exactly the coupling worth naming.
    pub outside_members: bool,
    /// Workspace-member checkouts still pinning the old digest.
    pub members: Vec<String>,
    /// Non-member checkouts still pinning it.
    pub outsiders: Vec<String>,
}

impl DisplacedPin {
    /// The versioned tag when there is one — `name:latest` names a
    /// moving pointer, and a pin is never resolved from one.
    pub fn reference(&self) -> &str {
        self.references
            .iter()
            .find(|r| !r.ends_with(":latest"))
            .or_else(|| self.references.first())
            .map_or("", String::as_str)
    }

    /// Every holder, members first.
    pub fn holders(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .members
            .iter()
            .map(|m| format!("{m} (member)"))
            .collect();
        out.extend(self.outsiders.iter().cloned());
        out
    }
}

/// Render a displacement report as the block a publish prints. Empty
/// when nothing anybody pins is moving — which, once provenance lives
/// outside the manifest, is the normal case.
pub fn render_displacement(report: &[DisplacedPin]) -> String {
    if report.is_empty() {
        return String::new();
    }
    let short = |d: &str| -> String {
        d.strip_prefix("sha256:")
            .unwrap_or(d)
            .chars()
            .take(12)
            .collect()
    };
    let mut s = format!(
        "\n  {} manifest(s) will be displaced and are pinned elsewhere:\n\n",
        report.len()
    );
    for p in report {
        if p.new_digest.is_empty() {
            s.push_str(&format!(
                "    {:<26} {} retired\n",
                p.reference(),
                short(&p.old_digest)
            ));
        } else {
            s.push_str(&format!(
                "    {:<26} {} → {}   content {}\n",
                p.reference(),
                short(&p.old_digest),
                short(&p.new_digest),
                if p.content_unchanged {
                    "UNCHANGED"
                } else {
                    "changed"
                }
            ));
        }
        s.push_str(&format!("      pinned by  {}", p.holders().join(", ")));
        if p.outside_members {
            s.push_str("   ← no workspace member pins this");
        }
        s.push('\n');
    }
    let unchanged = report.iter().filter(|p| p.content_unchanged).count();
    if unchanged > 0 {
        s.push_str(&format!(
            "\n  {unchanged} of {} keep their content: identical layers, identical input-digest.\n",
            report.len()
        ));
    }
    s
}

/// Everything a workload-package publish stages.
pub struct PackageArtifact<'a> {
    pub workload_json: &'a str,
    /// `(file name, bytes)` of each implementation's resource profile and
    /// graph, in that order per implementation, named as
    /// [`crate::workload::implementation_files`] names them:
    /// `resources.json` and `graph.yaml` for a target's one implementation;
    /// then each build-step stack it pins, as
    /// [`crate::workload::build_stack_file`] names it (a layer of
    /// [`MT_FLUXOR_STACK`]), and each built asset it carries, as
    /// [`crate::workload::asset_file`] names it ([`MT_FLUXOR_DATA`]).
    pub documents: &'a [(String, Vec<u8>)],
    /// `(module name, .fmod bytes)` for every module an implementation
    /// pins. A name two of them pin for different ABIs is here once for each.
    pub modules: &'a [(String, Vec<u8>)],
    /// Canonical tag, `<name>:<version>` unless overridden.
    pub ref_name: &'a str,
}

/// Everything a published output's publish stages.
pub struct DataArtifact<'a> {
    /// The output's name.
    pub name: &'a str,
    /// Its bytes.
    pub bytes: &'a [u8],
    /// The media type of its bytes.
    pub media_type: &'a str,
    /// The capabilities they require of their engine, sorted.
    pub requires: &'a [String],
    /// Its provenance (`data::Provenance`), serialised.
    pub provenance: &'a [u8],
    /// Canonical tag, `<project>/data/<name>:<version>`.
    pub ref_name: &'a str,
}

/// Everything a stack publish stages.
pub struct StackArtifact<'a> {
    /// The stack document, as written.
    pub stack_yaml: &'a [u8],
    /// Its module references (`fluxor.lock` entries, JSON).
    pub modules_json: &'a [u8],
    /// Canonical tag, `stack/<name>:<version>` unless overridden.
    pub ref_name: &'a str,
}

/// A prepared-but-uncommitted artifact: the manifest is built and its
/// blobs are held in memory, hashed but not yet written; the store is
/// untouched until `commit_publish` writes the blobs and swaps the tags.
/// Produced under the caller's batch lock by the `prepare_*` fns.
pub struct Prepared {
    pub manifest: ImageManifest,
    /// The bytes behind every digest the manifest names.
    staged: Vec<StagedBlob>,
    /// Canonical tag, e.g. `bcm2712/tls:0.0.1` or `fluxor/src/fluxor-abi:0.0.1`.
    pub ref_name: String,
    /// Moving tag repointed on every publish, e.g. `bcm2712/tls:latest`.
    pub latest_ref: String,
    /// How this publishing run produced it — filed beside the manifest
    /// by `commit_publish`, never inside it.
    pub provenance: ProvenanceRow,
}

/// One blob a prepared artifact will write at commit.
struct StagedBlob {
    bytes: Vec<u8>,
    /// Runtime binaries are executed in place (`fexecve` of the blob), so
    /// they carry the x bit.
    executable: bool,
}

/// Hash `bytes` and hold them for the commit: `(digest, size)`.
fn stage(staged: &mut Vec<StagedBlob>, bytes: &[u8], executable: bool) -> (String, u64) {
    let digest = sha256_hex_prefixed(bytes);
    staged.push(StagedBlob {
        bytes: bytes.to_vec(),
        executable,
    });
    (digest, bytes.len() as u64)
}

/// Common annotation payload every prepared artifact carries.
pub struct ArtifactMeta<'a> {
    pub project: &'a str,
    pub provenance: &'a str,
    pub source_rev: Option<&'a str>,
    /// The ecosystem epoch (hex) the artifact was built against.
    pub abi_surface_hex: &'a str,
    /// Token-canonical input digest (hex); `None` for runtimes, whose
    /// binary layer digest already identifies their inputs.
    pub input_digest_hex: Option<&'a str>,
    /// Input digest the project's ci gate last passed on, when known.
    pub ci_digest_hex: Option<&'a str>,
}

/// The annotations a manifest carries: facts DERIVED FROM THE ARTIFACT,
/// and nothing else.
///
/// Provenance, source revision and ci digest are facts about the
/// publishing run, and they live in the provenance side table
/// ([`ProvenanceRow`]) precisely so that re-publishing unchanged content
/// cannot move the digest everything downstream pins.
fn base_annotations(kind: &str, meta: &ArtifactMeta<'_>) -> Annotations {
    let mut a = Annotations::new();
    a.insert(ANN_KIND.into(), kind.into());
    a.insert(ANN_PROJECT.into(), meta.project.into());
    a.insert(ANN_ABI_SURFACE.into(), meta.abi_surface_hex.into());
    if let Some(d) = meta.input_digest_hex {
        a.insert(ANN_INPUT_DIGEST.into(), d.into());
    }
    a
}

/// The provenance of one prepared artifact, filed beside its manifest
/// at commit time.
fn base_provenance(meta: &ArtifactMeta<'_>) -> ProvenanceRow {
    ProvenanceRow::new(meta.provenance)
        .with_rev(meta.source_rev)
        .with_ci(meta.ci_digest_hex)
}

/// Held for the duration of one publish transaction: blob staging via
/// the `prepare_*` fns and the final `commit_publish` all happen under
/// this one advisory lock, so a concurrent `remove`'s sweep can never
/// delete staged-but-uncommitted blobs.
pub struct PublishLock {
    /// The index lock, released when this drops.
    _index: fs::File,
}

impl OciStore {
    /// Open a publish transaction (see [`PublishLock`]).
    pub fn begin_publish(&self) -> Result<PublishLock> {
        Ok(PublishLock {
            _index: self.lock_index()?,
        })
    }

    /// Stage a module artifact for a batch commit — `publish_module`'s
    /// body without the tagging, plus the consolidated annotations.
    pub fn prepare_module(
        &self,
        name: &str,
        target: &str,
        version: &str,
        fmod_bytes: &[u8],
        manifest_toml: Option<&str>,
        meta: &ArtifactMeta<'_>,
    ) -> Result<Prepared> {
        let mut staged = Vec::new();
        let (config_digest, config_size) = stage(&mut staged, EMPTY_CONFIG, false);
        let (fmod_digest, fmod_size) = stage(&mut staged, fmod_bytes, false);
        let mut layers = vec![Descriptor {
            media_type: MT_FLUXOR_MODULE.into(),
            digest: fmod_digest,
            size: fmod_size,
            annotations: one_annotation(ANN_TITLE, &format!("{name}.fmod")),
        }];
        if let Some(toml_text) = manifest_toml {
            let (d, s) = stage(&mut staged, toml_text.as_bytes(), false);
            layers.push(Descriptor {
                media_type: MT_FLUXOR_MODULE_META.into(),
                digest: d,
                size: s,
                annotations: one_annotation(ANN_TITLE, "manifest.toml"),
            });
        }
        let mut annotations = base_annotations("module", meta);
        annotations.insert(ANN_MODULE_NAME.into(), name.into());
        annotations.insert(ANN_TARGET.into(), target.into());
        let manifest = ImageManifest {
            schema_version: 2,
            media_type: MT_OCI_MANIFEST.into(),
            artifact_type: Some(MT_FLUXOR_MODULE.into()),
            config: Descriptor {
                media_type: MT_OCI_EMPTY.into(),
                digest: config_digest,
                size: config_size,
                annotations: Annotations::new(),
            },
            layers,
            annotations,
        };
        Ok(Prepared {
            manifest,
            staged,
            ref_name: format!("{target}/{name}:{version}"),
            latest_ref: format!("{target}/{name}:latest"),
            provenance: base_provenance(meta),
        })
    }

    /// Stage a source-tree artifact: one canonical-tar layer.
    /// `files` must satisfy `canonical_tar`'s ordering contract.
    pub fn prepare_source(
        &self,
        name: &str,
        version: &str,
        files: &[(String, Vec<u8>)],
        meta: &ArtifactMeta<'_>,
    ) -> Result<Prepared> {
        let tar = canonical_tar(files)?;
        let mut staged = Vec::new();
        let (config_digest, config_size) = stage(&mut staged, EMPTY_CONFIG, false);
        let (tar_digest, tar_size) = stage(&mut staged, &tar, false);
        let manifest = ImageManifest {
            schema_version: 2,
            media_type: MT_OCI_MANIFEST.into(),
            artifact_type: Some(MT_FLUXOR_SOURCE.into()),
            config: Descriptor {
                media_type: MT_OCI_EMPTY.into(),
                digest: config_digest,
                size: config_size,
                annotations: Annotations::new(),
            },
            layers: vec![Descriptor {
                media_type: MT_FLUXOR_SOURCE.into(),
                digest: tar_digest,
                size: tar_size,
                annotations: one_annotation(ANN_TITLE, &format!("{name}.tar")),
            }],
            annotations: base_annotations("source", meta),
        };
        Ok(Prepared {
            manifest,
            staged,
            ref_name: format!("{}/src/{name}:{version}", meta.project),
            latest_ref: format!("{}/src/{name}:latest", meta.project),
            provenance: base_provenance(meta),
        })
    }

    /// Stage a runtime artifact: one binary layer for one host triple.
    /// Namespace is `fluxor/run/` only — a sibling publishing a runtime
    /// is a design error, enforced here rather than documented around.
    pub fn prepare_runtime(
        &self,
        name: &str,
        version: &str,
        triple: &str,
        placement: RuntimePlacement,
        binary: &[u8],
        meta: &ArtifactMeta<'_>,
    ) -> Result<Prepared> {
        if meta.project != "fluxor" {
            return Err(Error::Config(format!(
                "runtime artifacts are fluxor's alone (a sibling \"runtime\" is a graph \
                 on a process host's runtime); refusing to publish runtime '{name}' from project '{}'",
                meta.project
            )));
        }
        let mut staged = Vec::new();
        let (config_digest, config_size) = stage(&mut staged, EMPTY_CONFIG, false);
        let (bin_digest, bin_size) = stage(&mut staged, binary, true);
        let mut annotations = base_annotations("runtime", meta);
        annotations.insert(ANN_RUNTIME_TRIPLE.into(), triple.into());
        annotations.insert(ANN_RUNTIME_PLACEMENT.into(), placement.as_str().into());
        let manifest = ImageManifest {
            schema_version: 2,
            media_type: MT_OCI_MANIFEST.into(),
            artifact_type: Some(MT_FLUXOR_RUNTIME.into()),
            config: Descriptor {
                media_type: MT_OCI_EMPTY.into(),
                digest: config_digest,
                size: config_size,
                annotations: Annotations::new(),
            },
            layers: vec![Descriptor {
                media_type: MT_FLUXOR_RUNTIME.into(),
                digest: bin_digest,
                size: bin_size,
                annotations: one_annotation(ANN_TITLE, name),
            }],
            annotations,
        };
        Ok(Prepared {
            manifest,
            staged,
            ref_name: format!("fluxor/run/{name}-{triple}:{version}"),
            latest_ref: format!("fluxor/run/{name}-{triple}:latest"),
            provenance: base_provenance(meta),
        })
    }

    /// Stage a workload package: `workload.json`, each implementation's
    /// resource profile and graph (`resources.json` and `graph.yaml`, or
    /// `resources.<i>.json` and `graph.<i>.yaml` where a target has several
    /// implementations), and one module layer per module the manifest pins.
    ///
    /// A package is self-contained: it carries the `.fmod` bytes it pins
    /// rather than pointing at module artifacts that must be published
    /// first, so pinning a package pins everything one run of it loads. Each
    /// module's bytes must hash to the digest `workload.json` pins for it,
    /// and the graph and resource profile must be bytes some implementation
    /// pins; a package whose parts disagree with its own manifest is refused
    /// rather than published. Package names carry no project namespace, so a
    /// name another project already publishes a package under is refused,
    /// naming both owners.
    pub fn prepare_package(
        &self,
        b: &PackageArtifact<'_>,
        meta: &ArtifactMeta<'_>,
    ) -> Result<Prepared> {
        let manifest = crate::workload::parse_manifest(b.workload_json).map_err(Error::Config)?;
        let report = crate::workload::validate(&manifest);
        if !report.is_ok() {
            return Err(Error::Config(format!(
                "workload package '{}' failed validation: {}",
                manifest.name,
                report.errors.join("; ")
            )));
        }
        // Each document is a file some implementation is carried under, with
        // the bytes that implementation pins.
        let mut pinned: BTreeMap<String, Vec<&str>> = BTreeMap::new();
        for (i, imp) in manifest.implementations.iter().enumerate() {
            let (graph, resources) = crate::workload::implementation_files(&manifest, i);
            pinned.entry(graph).or_default().push(&imp.graph.digest);
            pinned
                .entry(resources)
                .or_default()
                .push(&imp.resources.digest);
            for bs in &imp.build_stacks {
                pinned
                    .entry(crate::workload::build_stack_file(&bs.binding))
                    .or_default()
                    .push(&bs.digest);
            }
            for a in &imp.assets {
                pinned
                    .entry(crate::workload::asset_file(i, &a.name))
                    .or_default()
                    .push(&a.digest);
            }
        }
        if b.documents.is_empty() {
            return Err(Error::Config(
                "the package carries no graph or resource profile".into(),
            ));
        }
        for (name, bytes) in b.documents {
            let digest = sha256_hex_prefixed(bytes);
            if !pinned
                .get(name)
                .is_some_and(|d| d.contains(&digest.as_str()))
            {
                return Err(Error::Config(format!(
                    "{name} ({digest}) is not pinned by any implementation"
                )));
            }
        }

        let body = b
            .ref_name
            .rsplit_once(':')
            .map_or(b.ref_name, |(body, _)| body);
        for d in &self.read_index()?.manifests {
            let is_package = d.annotations.get(ANN_KIND).map(String::as_str) == Some("package");
            let same_name = d
                .annotations
                .get(ANN_REF_NAME)
                .and_then(|r| r.rsplit_once(':'))
                .is_some_and(|(rb, _)| rb == body);
            let owner = d.annotations.get(ANN_PROJECT).map(String::as_str);
            if is_package && same_name && owner != Some(meta.project) {
                return Err(Error::Config(format!(
                    "package name '{body}' is already published by project '{}'; refusing to \
                     publish it from '{}' (package names are ecosystem-unique)",
                    owner.unwrap_or("<unannotated>"),
                    meta.project
                )));
            }
        }

        let mut staged = Vec::new();
        let mut module_layers: Vec<Descriptor> = Vec::new();
        let mut problems: Vec<String> = Vec::new();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let given: Vec<(&str, String, &[u8])> = b
            .modules
            .iter()
            .map(|(name, bytes)| (name.as_str(), sha256_hex_prefixed(bytes), &bytes[..]))
            .collect();
        for imp in &manifest.implementations {
            for mr in imp.pinned_modules() {
                if !seen.insert(mr.digest.clone()) {
                    continue;
                }
                let named: Vec<_> = given.iter().filter(|(n, ..)| *n == mr.name).collect();
                let Some((_, _, bytes)) = named.iter().find(|(_, d, _)| *d == mr.digest) else {
                    problems.push(match named.first() {
                        None => format!("module '{}' ({}) has no built .fmod", mr.name, mr.digest),
                        Some((_, actual, _)) => format!(
                            "module '{}': the .fmod is {actual} but workload.json pins {} — \
                             re-emit the package from the modules it should carry",
                            mr.name, mr.digest
                        ),
                    });
                    continue;
                };
                let (digest, size) = stage(&mut staged, bytes, false);
                module_layers.push(Descriptor {
                    media_type: MT_FLUXOR_MODULE.into(),
                    digest,
                    size,
                    annotations: one_annotation(ANN_TITLE, &format!("{}.fmod", mr.name)),
                });
            }
        }
        if !problems.is_empty() {
            return Err(Error::Config(format!(
                "workload package '{}': {}",
                manifest.name,
                problems.join("; ")
            )));
        }

        let (config_digest, config_size) = stage(&mut staged, EMPTY_CONFIG, false);
        let (wl_digest, wl_size) = stage(&mut staged, b.workload_json.as_bytes(), false);
        let mut layers = vec![Descriptor {
            media_type: MT_FLUXOR_WORKLOAD.into(),
            digest: wl_digest,
            size: wl_size,
            annotations: one_annotation(ANN_TITLE, "workload.json"),
        }];
        for (name, bytes) in b.documents {
            let (digest, size) = stage(&mut staged, bytes, false);
            layers.push(Descriptor {
                media_type: if name.starts_with("graph.") {
                    MT_FLUXOR_GRAPH
                } else if name.starts_with("stack.") {
                    MT_FLUXOR_STACK
                } else if name.starts_with(crate::workload::ASSET_DIR_PREFIX) {
                    MT_FLUXOR_DATA
                } else {
                    MT_FLUXOR_RESOURCES
                }
                .into(),
                digest,
                size,
                annotations: one_annotation(ANN_TITLE, name),
            });
        }
        layers.extend(module_layers);
        let manifest = ImageManifest {
            schema_version: 2,
            media_type: MT_OCI_MANIFEST.into(),
            artifact_type: Some(MT_FLUXOR_WORKLOAD.into()),
            config: Descriptor {
                media_type: MT_OCI_EMPTY.into(),
                digest: config_digest,
                size: config_size,
                annotations: Annotations::new(),
            },
            layers,
            annotations: base_annotations("package", meta),
        };
        Ok(Prepared {
            manifest,
            staged,
            ref_name: b.ref_name.to_string(),
            latest_ref: format!("{body}:latest"),
            provenance: base_provenance(meta),
        })
    }

    /// Stage a published stack: the document and its module references,
    /// each a layer. A stack name is ecosystem-unique, as a package's is:
    /// a consumer includes it by name.
    pub fn prepare_stack(
        &self,
        stack: &StackArtifact<'_>,
        meta: &ArtifactMeta<'_>,
    ) -> Result<Prepared> {
        let body = stack
            .ref_name
            .rsplit_once(':')
            .map_or(stack.ref_name, |(body, _)| body);
        for d in &self.read_index()?.manifests {
            let is_stack = d.annotations.get(ANN_KIND).map(String::as_str) == Some("stack");
            let same_name = d
                .annotations
                .get(ANN_REF_NAME)
                .and_then(|r| r.rsplit_once(':'))
                .is_some_and(|(rb, _)| rb == body);
            let owner = d.annotations.get(ANN_PROJECT).map(String::as_str);
            if is_stack && same_name && owner != Some(meta.project) {
                return Err(Error::Config(format!(
                    "stack '{}' is already published by project '{}'; refusing to \
                     publish it from '{}' (stack names are ecosystem-unique)",
                    body.strip_prefix(crate::stack::TAG_PREFIX).unwrap_or(body),
                    owner.unwrap_or("<unannotated>"),
                    meta.project
                )));
            }
        }
        let mut staged = Vec::new();
        let (config_digest, config_size) = stage(&mut staged, EMPTY_CONFIG, false);
        let (doc_digest, doc_size) = stage(&mut staged, stack.stack_yaml, false);
        let (mods_digest, mods_size) = stage(&mut staged, stack.modules_json, false);
        let manifest = ImageManifest {
            schema_version: 2,
            media_type: MT_OCI_MANIFEST.into(),
            artifact_type: Some(MT_FLUXOR_STACK.into()),
            config: Descriptor {
                media_type: MT_OCI_EMPTY.into(),
                digest: config_digest,
                size: config_size,
                annotations: Annotations::new(),
            },
            layers: vec![
                Descriptor {
                    media_type: MT_FLUXOR_STACK.into(),
                    digest: doc_digest,
                    size: doc_size,
                    annotations: one_annotation(ANN_TITLE, "stack.yaml"),
                },
                Descriptor {
                    media_type: MT_FLUXOR_STACK_MODULES.into(),
                    digest: mods_digest,
                    size: mods_size,
                    annotations: one_annotation(ANN_TITLE, "modules.json"),
                },
            ],
            annotations: base_annotations("stack", meta),
        };
        Ok(Prepared {
            manifest,
            staged,
            ref_name: stack.ref_name.to_string(),
            latest_ref: format!("{body}:latest"),
            provenance: base_provenance(meta),
        })
    }

    /// Stage a published output: a layer of its bytes, annotated with the
    /// capabilities they require, and a layer of its provenance. Its name
    /// is its project's, so the tag carries the project.
    pub fn prepare_data(
        &self,
        data: &DataArtifact<'_>,
        meta: &ArtifactMeta<'_>,
    ) -> Result<Prepared> {
        let body = data
            .ref_name
            .rsplit_once(':')
            .map_or(data.ref_name, |(body, _)| body);
        let mut staged = Vec::new();
        let (config_digest, config_size) = stage(&mut staged, EMPTY_CONFIG, false);
        let (digest, size) = stage(&mut staged, data.bytes, false);
        let (prov_digest, prov_size) = stage(&mut staged, data.provenance, false);
        let mut annotations = base_annotations("data", meta);
        if !data.requires.is_empty() {
            annotations.insert(ANN_DATA_REQUIRES.into(), data.requires.join(","));
        }
        let manifest = ImageManifest {
            schema_version: 2,
            media_type: MT_OCI_MANIFEST.into(),
            artifact_type: Some(MT_FLUXOR_DATA.into()),
            config: Descriptor {
                media_type: MT_OCI_EMPTY.into(),
                digest: config_digest,
                size: config_size,
                annotations: Annotations::new(),
            },
            layers: vec![
                Descriptor {
                    media_type: data.media_type.into(),
                    digest,
                    size,
                    annotations: one_annotation(ANN_TITLE, data.name),
                },
                Descriptor {
                    media_type: MT_FLUXOR_DATA_PROVENANCE.into(),
                    digest: prov_digest,
                    size: prov_size,
                    annotations: Annotations::new(),
                },
            ],
            annotations,
        };
        Ok(Prepared {
            manifest,
            staged,
            ref_name: data.ref_name.to_string(),
            latest_ref: format!("{body}:latest"),
            provenance: base_provenance(meta),
        })
    }

    /// What a publish WOULD do to the index, computed without writing
    /// anything.
    ///
    /// `commit_publish` and `publish_preview` both go through here, so a
    /// dry run cannot describe a different publish from the one that
    /// follows it: the manifest digests are hashed from exactly the
    /// bytes the commit will store.
    pub fn plan_publish(
        &self,
        index: &ImageIndex,
        project: &str,
        version: &str,
        prepared: &[Prepared],
        deps_annotation: Option<&str>,
        retire: &[String],
    ) -> Result<PublishPlan> {
        let retired: BTreeSet<String> = index
            .manifests
            .iter()
            .filter_map(|d| d.annotations.get(ANN_REF_NAME))
            .filter(|r| retire.contains(r))
            .cloned()
            .collect();
        let mut new_descs: Vec<Descriptor> = Vec::new();
        let mut repointed: BTreeSet<String> = BTreeSet::new();
        let mut manifest_blobs: Vec<(String, Vec<u8>)> = Vec::new();

        for p in prepared {
            let bytes = serde_json::to_vec(&p.manifest)?;
            let digest = sha256_hex_prefixed(&bytes);
            let size = bytes.len() as u64;
            manifest_blobs.push((digest.clone(), bytes));
            for r in [&p.ref_name, &p.latest_ref] {
                let mut annotations = p.manifest.annotations.clone();
                annotations.insert(ANN_REF_NAME.into(), r.clone());
                new_descs.push(Descriptor {
                    media_type: MT_OCI_MANIFEST.into(),
                    digest: digest.clone(),
                    size,
                    annotations,
                });
                repointed.insert(r.clone());
            }
        }

        // Project index: an OCI image index over every artifact this
        // project currently publishes (the batch, plus prior artifacts
        // of the project whose refs the batch did not repoint).
        let mut children: Vec<Descriptor> = new_descs
            .iter()
            .filter(|d| {
                d.annotations
                    .get(ANN_REF_NAME)
                    .is_some_and(|r| !r.ends_with(":latest"))
            })
            .cloned()
            .collect();
        for d in &index.manifests {
            let same_project = d.annotations.get(ANN_PROJECT).map(String::as_str) == Some(project);
            let is_meta = d
                .annotations
                .get(ANN_REF_NAME)
                .is_some_and(|r| r.starts_with(&format!("{project}/meta:")));
            let displaced_ref = d.annotations.get(ANN_REF_NAME).is_some_and(|r| {
                repointed.contains(r) || retired.contains(r) || r.ends_with(":latest")
            });
            if same_project && !is_meta && !displaced_ref {
                children.push(d.clone());
            }
        }
        let mut idx_annotations = Annotations::new();
        idx_annotations.insert(ANN_KIND.into(), "project-index".into());
        idx_annotations.insert(ANN_PROJECT.into(), project.into());
        if let Some(deps) = deps_annotation {
            idx_annotations.insert("io.fluxor.deps".into(), deps.into());
        }
        let project_index = ImageIndex {
            schema_version: 2,
            media_type: MT_OCI_INDEX.into(),
            manifests: children,
        };
        let idx_bytes = serde_json::to_vec(&project_index)?;
        let idx_digest = sha256_hex_prefixed(&idx_bytes);
        let idx_size = idx_bytes.len() as u64;
        for r in [
            format!("{project}/meta:{version}"),
            format!("{project}/meta:latest"),
        ] {
            let mut annotations = idx_annotations.clone();
            annotations.insert(ANN_REF_NAME.into(), r.clone());
            new_descs.push(Descriptor {
                media_type: MT_OCI_INDEX.into(),
                digest: idx_digest.clone(),
                size: idx_size,
                annotations,
            });
            repointed.insert(r);
        }

        let displaced: Vec<Descriptor> = index
            .manifests
            .iter()
            .filter(|d| {
                d.annotations
                    .get(ANN_REF_NAME)
                    .is_some_and(|r| repointed.contains(r) || retired.contains(r))
                    && !new_descs.iter().any(|n| n.digest == d.digest)
            })
            .cloned()
            .collect();

        Ok(PublishPlan {
            new_descs,
            repointed,
            retired,
            displaced,
            manifest_blobs,
            index_blob: (idx_digest, idx_bytes),
        })
    }

    /// Everything a publish would displace that some checkout on this
    /// machine is still pinning — computed BEFORE anything is written.
    ///
    /// This is the report that turns an invisible coupling into a
    /// decision. A consumer's pin is protected by the ledger, but a pin
    /// going stale is still that consumer's problem to know about, and
    /// the publisher is the only party who can see it coming.
    pub fn displacement_report(
        &self,
        plan: &PublishPlan,
        publisher: &Path,
    ) -> Result<Vec<DisplacedPin>> {
        let holders = crate::store_pins::holders(&self.root)?;
        // Keyed by the DISPLACED DIGEST, not by tag: one manifest wears
        // `name:version` and `name:latest`, and both move together.
        let mut by_digest: BTreeMap<String, DisplacedPin> = BTreeMap::new();
        for old in &plan.displaced {
            let Some(reference) = old.annotations.get(ANN_REF_NAME) else {
                continue;
            };
            let others = holders.others(&old.digest, publisher);
            if others.is_empty() {
                continue;
            }
            if let Some(existing) = by_digest.get_mut(&old.digest) {
                existing.references.push(reference.clone());
                continue;
            }
            let new_digest = plan
                .new_descs
                .iter()
                .find(|n| n.annotations.get(ANN_REF_NAME) == Some(reference))
                .map(|n| n.digest.clone())
                .unwrap_or_default();
            by_digest.insert(
                old.digest.clone(),
                DisplacedPin {
                    references: vec![reference.clone()],
                    content_unchanged: self.same_content(&old.digest, &new_digest, plan),
                    outside_members: !holders.any_member(&old.digest),
                    members: others
                        .iter()
                        .filter(|h| holders.members.contains(*h))
                        .cloned()
                        .collect(),
                    outsiders: others
                        .iter()
                        .filter(|h| !holders.members.contains(*h))
                        .cloned()
                        .collect(),
                    old_digest: old.digest.clone(),
                    new_digest,
                },
            );
        }
        let mut out: Vec<DisplacedPin> = by_digest.into_values().collect();
        for p in &mut out {
            p.references.sort();
        }
        out.sort_by_key(|p| p.reference().to_string());
        Ok(out)
    }

    /// Whether two manifests deliver the same artifact: identical layer
    /// digests AND identical input digest.
    ///
    /// Both conditions, never one. The input digest is not a content
    /// address: it hashes a module's declared sources and not the
    /// toolchain or the catalog, so two manifests can share one and
    /// still deliver different `.fmod` bytes. The layer list alone would
    /// miss a re-targeting. Together they are the honest claim.
    fn same_content(&self, old: &str, new: &str, plan: &PublishPlan) -> bool {
        let Ok(old_m) = self
            .read_blob(old)
            .and_then(|b| Ok(serde_json::from_slice::<ImageManifest>(&b)?))
        else {
            return false;
        };
        let Some(new_m) = plan
            .manifest_blobs
            .iter()
            .find(|(d, _)| d == new)
            .and_then(|(_, b)| serde_json::from_slice::<ImageManifest>(b).ok())
        else {
            return false;
        };
        let layers = |m: &ImageManifest| -> Vec<String> {
            m.layers.iter().map(|l| l.digest.clone()).collect()
        };
        layers(&old_m) == layers(&new_m)
            && old_m.annotations.get(ANN_INPUT_DIGEST) == new_m.annotations.get(ANN_INPUT_DIGEST)
    }

    /// Commit a whole publish: stage every manifest blob, then repoint
    /// every tag (`name:ver` + `name:latest`) and rewrite the project
    /// index in ONE index write under the lock. Afterwards, sweep
    /// displaced closures with the full liveness root set (tags ∪
    /// snapshot children ∪ every pin in the ledger).
    ///
    /// Returns the committed descriptors and the displacement report,
    /// computed before the index write so the caller can print it
    /// whether or not the sweep then finds anything to do.
    pub fn commit_publish(
        &self,
        _txn: &PublishLock,
        project: &str,
        version: &str,
        prepared: Vec<Prepared>,
        deps_annotation: Option<&str>,
    ) -> Result<Vec<Descriptor>> {
        let plan = self.plan_publish(
            &self.read_index()?,
            project,
            version,
            &prepared,
            deps_annotation,
            &[],
        )?;
        self.commit_plan(_txn, plan, prepared, None)
            .map(|(descs, _)| descs)
    }

    /// Commit `plan`, which [`plan_publish`](Self::plan_publish) made from
    /// `prepared` against the index this transaction holds locked, plus
    /// the displacement report. `publisher` is the checkout doing the
    /// publishing — its own pins are not somebody else's problem, so they
    /// are excluded from the report.
    ///
    /// Nothing is written before this call: the caller can plan, report
    /// and refuse with the store exactly as it was.
    pub fn commit_plan(
        &self,
        _txn: &PublishLock,
        plan: PublishPlan,
        prepared: Vec<Prepared>,
        publisher: Option<&Path>,
    ) -> Result<(Vec<Descriptor>, Vec<DisplacedPin>)> {
        let mut index = self.read_index()?;

        // Before any mutation, while the displaced manifests are still
        // readable: who else is holding what this publish is about to
        // move off its tag.
        let report = match publisher {
            Some(p) => self.displacement_report(&plan, p).unwrap_or_default(),
            None => Vec::new(),
        };

        for blob in prepared.iter().flat_map(|p| &p.staged) {
            let (digest, _) = self.put_blob(&blob.bytes)?;
            // Executed in place by the launcher, which needs the x bit on
            // the file itself. Idempotent on re-publish.
            #[cfg(unix)]
            if blob.executable {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(self.blob_path(&digest)?, fs::Permissions::from_mode(0o755))?;
            }
        }
        for (_digest, bytes) in &plan.manifest_blobs {
            self.put_blob(bytes)?;
        }
        self.put_blob(&plan.index_blob.1)?;

        // Provenance travels beside the manifest, not inside it, so an
        // unchanged artifact re-published from a later commit is the
        // SAME manifest with one more row filed against it.
        for (p, (digest, _)) in prepared.iter().zip(&plan.manifest_blobs) {
            self.record_provenance(digest, &p.provenance)?;
        }

        // The single swap: drop every repointed and retired ref, append
        // the batch.
        index.manifests.retain(|d| {
            d.annotations
                .get(ANN_REF_NAME)
                .is_none_or(|r| !plan.repointed.contains(r) && !plan.retired.contains(r))
        });
        index.manifests.extend(plan.new_descs.clone());
        self.write_index(&index)?;

        if !plan.displaced.is_empty() {
            match self.sweep_with_roots(&index, &plan.displaced) {
                Ok(_removed) => {}
                Err(e) => eprintln!(
                    "warning: publish could not sweep displaced artifacts ({e}); \
                     their blobs remain until a future sweep"
                ),
            }
        }
        Ok((plan.new_descs, report))
    }

    /// Create (or repoint) a snapshot: one OCI index over `children`,
    /// tagged `snapshot/<name>`. Snapshots are GC roots — everything
    /// reachable from one survives every sweep.
    pub fn create_snapshot(&self, name: &str, children: Vec<Descriptor>) -> Result<Descriptor> {
        let _index_lock = self.lock_index()?;
        let snap = ImageIndex {
            schema_version: 2,
            media_type: MT_OCI_INDEX.into(),
            manifests: children,
        };
        let bytes = serde_json::to_vec(&snap)?;
        let (digest, size) = self.put_blob(&bytes)?;
        let ref_name = format!("snapshot/{name}");
        let mut annotations = Annotations::new();
        annotations.insert(ANN_KIND.into(), "snapshot".into());
        annotations.insert(ANN_REF_NAME.into(), ref_name.clone());
        let desc = Descriptor {
            media_type: MT_OCI_INDEX.into(),
            digest,
            size,
            annotations,
        };
        let mut index = self.read_index()?;
        index
            .manifests
            .retain(|d| d.annotations.get(ANN_REF_NAME) != Some(&ref_name));
        index.manifests.push(desc.clone());
        self.write_index(&index)?;
        Ok(desc)
    }

    /// Closure-add one descriptor's reachable digests into `live`,
    /// traversing both image manifests and image indexes (project
    /// indexes, snapshots). Every digest visited is filed in `kinds` by
    /// its descriptor media type, which is the only place that
    /// classification is available without re-reading the blob.
    fn add_closure(
        &self,
        d: &Descriptor,
        live: &mut BTreeSet<String>,
        kinds: &mut BTreeMap<String, BlobKind>,
    ) -> Result<()> {
        record_kind(
            kinds,
            &d.digest,
            if d.media_type == MT_OCI_INDEX {
                BlobKind::Index
            } else {
                BlobKind::Manifest
            },
        );
        if !live.insert(d.digest.clone()) {
            return Ok(());
        }
        if d.media_type == MT_OCI_INDEX {
            let bytes = self.read_blob(&d.digest)?;
            let idx: ImageIndex = serde_json::from_slice(&bytes)?;
            for child in &idx.manifests {
                self.add_closure(child, live, kinds)?;
            }
            return Ok(());
        }
        let m = self.read_manifest(d)?;
        live.insert(m.config.digest.clone());
        record_kind(kinds, &m.config.digest, kind_of(&m.config.media_type));
        for l in &m.layers {
            live.insert(l.digest.clone());
            record_kind(kinds, &l.digest, kind_of(&l.media_type));
        }
        Ok(())
    }

    /// Closure-add a digest known only by value (a lockfile pin, whose
    /// entry carries no media type). A pinned digest may name a
    /// manifest or an index: everything IT references is live too — a
    /// pinned manifest must keep its config and layer blobs, or the
    /// store is left holding a dangling manifest (JSON present,
    /// referenced blob gone).
    ///
    /// A pin whose blob is ABSENT contributes just itself and is not an
    /// error: a direct layer pin has no closure, and a pin the store
    /// never held cannot be walked. A pin whose blob is PRESENT but
    /// unreadable — failed integrity verification, `DENIED`, `IO_FAILED` — is
    /// an error: its closure is unknowable, so the sweep must fail
    /// closed rather than assume the pin references nothing.
    fn add_closure_by_digest(
        &self,
        digest: &str,
        live: &mut BTreeSet<String>,
        kinds: &mut BTreeMap<String, BlobKind>,
    ) -> Result<()> {
        if !live.insert(digest.to_string()) {
            return Ok(());
        }
        if !self.has_blob(digest) {
            return Ok(());
        }
        let bytes = self.read_blob(digest)?;
        // An image manifest requires `config` + `layers`, which an
        // index lacks; `ImageIndex.manifests` defaults, so the index
        // parse must come second and gate on its media type.
        if let Ok(m) = serde_json::from_slice::<ImageManifest>(&bytes) {
            record_kind(kinds, digest, BlobKind::Manifest);
            live.insert(m.config.digest.clone());
            record_kind(kinds, &m.config.digest, kind_of(&m.config.media_type));
            for l in &m.layers {
                live.insert(l.digest.clone());
                record_kind(kinds, &l.digest, kind_of(&l.media_type));
            }
            return Ok(());
        }
        if let Ok(idx) = serde_json::from_slice::<ImageIndex>(&bytes) {
            if idx.media_type == MT_OCI_INDEX {
                record_kind(kinds, digest, BlobKind::Index);
                for child in &idx.manifests {
                    self.add_closure_by_digest(&child.digest, live, kinds)?;
                }
            }
        }
        Ok(())
    }

    /// The store's ONE garbage collector. Sweep `victims`' closures
    /// against the full liveness root set: every index tag (traversed
    /// through indexes — a project-index descriptor is never parsed as
    /// a manifest), plus every `sha256:` digest any checkout on this
    /// machine pins (`store_pins`) — each pin expanded through ITS
    /// closure, so a pinned manifest keeps every blob it references.
    ///
    /// The root class is every checkout, not workspace members alone:
    /// the ledger asks the question that decides the outcome — is anyone
    /// holding this? — rather than whether the holder appears on a
    /// hand-maintained list. A manifest pinned only by a checkout the
    /// sweep cannot see would be deleted, and a rebuild yields a
    /// different digest, so it would be gone rather than re-derivable.
    ///
    /// An unreadable ledger entry or member lockfile — or a pin whose
    /// blob is present but unreadable — fails CLOSED for the sweep only:
    /// warn and quarantine nothing; the publish that triggered the sweep
    /// has already succeeded.
    ///
    /// Nothing here deletes. Doomed blobs are MOVED to `quarantine/`,
    /// from which any read restores them; only `fluxor store gc` unlinks
    /// bytes, and only after they have sat there long enough.
    ///
    /// Invariant: no blob referenced by any manifest still present in
    /// the store is ever quarantined, and quarantining runs strictly in
    /// kind order — indexes, then the manifests they list, then leaves.
    /// An interrupted sweep therefore leaves orphaned bytes, never a
    /// referent-missing index or manifest.
    fn sweep_with_roots(&self, index: &ImageIndex, victims: &[Descriptor]) -> Result<Vec<String>> {
        let mut live: BTreeSet<String> = BTreeSet::new();
        let mut kinds: BTreeMap<String, BlobKind> = BTreeMap::new();
        for d in &index.manifests {
            self.add_closure(d, &mut live, &mut kinds).map_err(|e| {
                Error::Config(format!("live manifest {} is unreadable ({e})", d.digest))
            })?;
        }
        for digest in crate::store_pins::root_digests(&self.root)? {
            self.add_closure_by_digest(&digest, &mut live, &mut kinds)
                .map_err(|e| Error::Config(format!("pinned blob {digest} is unreadable ({e})")))?;
        }
        let mut candidates: BTreeSet<String> = BTreeSet::new();
        for v in victims {
            candidates.insert(v.digest.clone());
            let mut c = BTreeSet::new();
            if self.add_closure(v, &mut c, &mut kinds).is_ok() {
                candidates.extend(c);
            }
        }
        let mut doomed: Vec<&String> = candidates.difference(&live).collect();
        // Stable by kind: a referent always outlives its referrer.
        doomed.sort_by_key(|d| kinds.get(*d).copied().unwrap_or(BlobKind::Leaf));
        let quarantine = self.quarantine_dir();
        if !doomed.is_empty() {
            fs::create_dir_all(&quarantine)?;
        }
        let mut removed = Vec::new();
        for digest in doomed {
            let Ok(hex) = Self::digest_hex(digest) else {
                continue;
            };
            let Ok(p) = self.blob_path(digest) else {
                continue;
            };
            // Move, never unlink. A sweep cannot prove a blob unpinned —
            // it can only prove it did not find a root — and the cost of
            // being wrong is an artifact nobody can rebuild to the same
            // digest. Quarantined bytes come back automatically the next
            // time anything asks for them (`blob_path`), and are deleted
            // only by the explicit `fluxor store gc`.
            if quarantine_move(&p, &quarantine.join(hex)) {
                removed.push(digest.clone());
            }
        }
        Ok(removed)
    }
}

/// Move a blob into quarantine and stamp the move as its modification time.
/// Retention counts from when a blob was quarantined, and a rename keeps the
/// time its bytes were first written, so an old blob quarantined today would
/// otherwise expire on the next `gc`. A blob whose time cannot be stamped is
/// moved back and left live.
fn quarantine_move(from: &Path, to: &Path) -> bool {
    if fs::rename(from, to).is_err() {
        return false;
    }
    let stamped = fs::File::open(to)
        .and_then(|f| f.set_modified(std::time::SystemTime::now()))
        .is_ok();
    if !stamped {
        let _ = fs::rename(to, from);
    }
    stamped
}

/// What one `fluxor store gc` did.
#[derive(Debug, Default)]
pub struct GcReport {
    /// Blobs moved into quarantine by this run.
    pub quarantined: Vec<String>,
    /// Quarantined blobs deleted because they aged out.
    pub deleted: Vec<String>,
    /// Bytes reclaimed by those deletions.
    pub bytes_freed: u64,
    /// Ledger entries dropped (`--forget-missing` only).
    pub forgotten: Vec<PathBuf>,
    /// Quarantined blobs still inside the retention window.
    pub held: usize,
}

impl OciStore {
    /// Every blob reachable from the index, plus every pinned digest's
    /// closure — the full live set, for `gc` and `fsck`.
    ///
    /// Unlike the sweep's internal walk this NEVER errors on a bad
    /// manifest: a report that stops at the first damaged blob cannot
    /// tell you how much damage there is. Unreadable referrers are
    /// returned instead, and the caller decides.
    pub fn live_closure(&self) -> Result<(BTreeSet<String>, Vec<String>)> {
        let index = self.read_index()?;
        let mut live: BTreeSet<String> = BTreeSet::new();
        let mut damaged: Vec<String> = Vec::new();
        let mut stack: Vec<String> = index.manifests.iter().map(|d| d.digest.clone()).collect();
        for digest in crate::store_pins::root_digests(&self.root)? {
            stack.push(digest);
        }
        while let Some(digest) = stack.pop() {
            if !live.insert(digest.clone()) {
                continue;
            }
            if !self.has_blob(&digest) {
                continue;
            }
            let Ok(bytes) = self.read_blob(&digest) else {
                damaged.push(digest);
                continue;
            };
            if let Ok(m) = serde_json::from_slice::<ImageManifest>(&bytes) {
                live.insert(m.config.digest.clone());
                live.extend(m.layers.iter().map(|l| l.digest.clone()));
                continue;
            }
            if let Ok(idx) = serde_json::from_slice::<ImageIndex>(&bytes) {
                if idx.media_type == MT_OCI_INDEX {
                    stack.extend(idx.manifests.iter().map(|c| c.digest.clone()));
                }
            }
        }
        Ok((live, damaged))
    }

    /// Full mark-and-sweep plus quarantine expiry — the ONLY verb in the
    /// store that deletes bytes.
    ///
    /// The displacement sweep is triggered by a retag and only ever
    /// considers the victim's own closure, so a blob spared once — it
    /// was pinned at that instant — is never a candidate again and
    /// leaks for good. Unreachable bytes therefore accumulate without
    /// bound, and the sweep's attention stays on the one closure it was
    /// handed, which is where the pinned blobs are. This is the other
    /// half: a deliberate, whole-store pass an operator runs, with a
    /// retention window, rather than a reflex on a hot path.
    pub fn gc(&self, retain_days: u64, forget_missing: bool) -> Result<GcReport> {
        let _lock = self.lock_index()?;
        let mut report = GcReport::default();
        if forget_missing {
            report.forgotten = crate::store_pins::forget_missing(&self.root)?;
        }
        let (live, damaged) = self.live_closure()?;
        if !damaged.is_empty() {
            return Err(Error::Config(format!(
                "refusing to collect: {} referrer(s) are present but unreadable, so what \
                 they keep alive is unknowable (first: {}) — run `fluxor store fsck`",
                damaged.len(),
                damaged[0]
            )));
        }

        let blobs = self.root.join("blobs").join("sha256");
        let quarantine = self.quarantine_dir();
        let mut doomed: Vec<String> = Vec::new();
        if blobs.is_dir() {
            for entry in fs::read_dir(&blobs)? {
                let name = entry?.file_name().to_string_lossy().to_string();
                if name.len() != 64 {
                    continue;
                }
                let digest = format!("sha256:{name}");
                if !live.contains(&digest) {
                    doomed.push(digest);
                }
            }
        }
        doomed.sort();
        if !doomed.is_empty() {
            fs::create_dir_all(&quarantine)?;
        }
        for digest in &doomed {
            let hex = Self::digest_hex(digest)?;
            if quarantine_move(&blobs.join(hex), &quarantine.join(hex)) {
                report.quarantined.push(digest.clone());
            }
        }

        // Expiry: quarantined bytes that have sat out the retention
        // window and that nothing has asked for (a read would have
        // healed them straight back into `blobs/`).
        let cutoff = std::time::SystemTime::now()
            .checked_sub(std::time::Duration::from_secs(retain_days * 86_400));
        if quarantine.is_dir() {
            for entry in fs::read_dir(&quarantine)? {
                let entry = entry?;
                let name = entry.file_name().to_string_lossy().to_string();
                if name.len() != 64 {
                    continue;
                }
                let meta = entry.metadata()?;
                let aged = match (cutoff, meta.modified().ok()) {
                    (Some(cutoff), Some(modified)) => modified < cutoff,
                    // No clock to compare against: keep. Deleting on a
                    // guess is the failure mode this whole path exists
                    // to avoid.
                    _ => false,
                };
                if aged {
                    let size = meta.len();
                    if fs::remove_file(entry.path()).is_ok() {
                        report.deleted.push(format!("sha256:{name}"));
                        report.bytes_freed += size;
                    }
                } else {
                    report.held += 1;
                }
            }
        }
        Ok(report)
    }
}

/// Where a blob sits in the reference hierarchy, learned from the
/// descriptor that names it during the closure walk. Ordering is
/// deletion order: an index is deleted before the manifests it lists,
/// a manifest before the leaves it references.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum BlobKind {
    Index,
    Manifest,
    Leaf,
}

fn kind_of(media_type: &str) -> BlobKind {
    match media_type {
        MT_OCI_INDEX => BlobKind::Index,
        MT_OCI_MANIFEST => BlobKind::Manifest,
        _ => BlobKind::Leaf,
    }
}

/// File a digest's kind, keeping the strongest classification seen: one
/// digest may be reached both as a manifest descriptor and as some
/// other manifest's layer, and the referrer kind is what deletion order
/// must respect.
fn record_kind(kinds: &mut BTreeMap<String, BlobKind>, digest: &str, kind: BlobKind) {
    let slot = kinds.entry(digest.to_string()).or_insert(kind);
    *slot = (*slot).min(kind);
}

// ── Canonical tar ─────────────────────────────────────────────────────

/// Build a canonical, uncompressed ustar archive from `(path, bytes)`
/// entries: paths sorted and unique, mtime 0, uid/gid 0 (empty names),
/// mode 0644, no directory entries, two zero blocks at the end.
/// Property: identical file content ⇒ identical archive bytes ⇒
/// identical layer digest — the store's identity for source-tree
/// artifacts.
/// No compression: gzip is nondeterministic across implementations and
/// blobs are local.
pub fn canonical_tar(files: &[(String, Vec<u8>)]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut prev: Option<&str> = None;
    for (path, bytes) in files {
        if path.starts_with('/') || path.split('/').any(|c| c == ".." || c.is_empty()) {
            return Err(Error::Config(format!(
                "canonical tar: path must be clean and relative: {path:?}"
            )));
        }
        if let Some(p) = prev {
            if p >= path.as_str() {
                return Err(Error::Config(format!(
                    "canonical tar: paths must be strictly sorted ({p:?} !< {path:?})"
                )));
            }
        }
        prev = Some(path.as_str());

        // ustar name/prefix split: name ≤ 100 bytes, prefix ≤ 155.
        let (prefix, name) = if path.len() <= 100 {
            ("", path.as_str())
        } else {
            let split = path[..path.len().min(156)]
                .rfind('/')
                .filter(|&i| path.len() - i - 1 <= 100 && i <= 155)
                .ok_or_else(|| {
                    Error::Config(format!("canonical tar: path too long for ustar: {path:?}"))
                })?;
            (&path[..split], &path[split + 1..])
        };

        let mut hdr = [0u8; 512];
        hdr[0..name.len()].copy_from_slice(name.as_bytes());
        hdr[100..108].copy_from_slice(b"0000644\0");
        hdr[108..116].copy_from_slice(b"0000000\0"); // uid
        hdr[116..124].copy_from_slice(b"0000000\0"); // gid
        let size_octal = format!("{:011o}\0", bytes.len());
        hdr[124..136].copy_from_slice(size_octal.as_bytes());
        hdr[136..148].copy_from_slice(b"00000000000\0"); // mtime 0
        hdr[148..156].copy_from_slice(b"        "); // checksum placeholder
        hdr[156] = b'0'; // regular file
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        // uname/gname left empty; devmajor/devminor zero.
        hdr[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
        let checksum: u32 = hdr.iter().map(|&b| b as u32).sum();
        let ck = format!("{checksum:06o}\0 ");
        hdr[148..156].copy_from_slice(ck.as_bytes());

        out.extend_from_slice(&hdr);
        out.extend_from_slice(bytes);
        let pad = (512 - bytes.len() % 512) % 512;
        out.extend(std::iter::repeat_n(0u8, pad));
    }
    out.extend(std::iter::repeat_n(0u8, 1024));
    Ok(out)
}

#[cfg(test)]
mod canonical_tar_tests {
    use super::canonical_tar;

    #[test]
    fn deterministic_and_extractable_shape() {
        let files = vec![
            ("a/mod.rs".to_string(), b"pub fn a() {}\n".to_vec()),
            ("b.rs".to_string(), vec![0u8; 513]),
        ];
        let one = canonical_tar(&files).unwrap();
        let two = canonical_tar(&files).unwrap();
        assert_eq!(one, two, "identical input must yield identical bytes");
        // 2 headers + 1 block + 2 blocks data + 2 terminator blocks.
        assert_eq!(one.len(), 512 * 7);
        // ustar magic present in each header.
        assert_eq!(&one[257..262], b"ustar");
    }

    #[test]
    fn rejects_unsorted_and_unclean_paths() {
        let unsorted = vec![
            ("b.rs".to_string(), Vec::new()),
            ("a.rs".to_string(), Vec::new()),
        ];
        assert!(canonical_tar(&unsorted).is_err());
        let dotdot = vec![("../x.rs".to_string(), Vec::new())];
        assert!(canonical_tar(&dotdot).is_err());
    }
}

// ── Helpers ───────────────────────────────────────────────────────────

pub fn sha256_hex_prefixed(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    format!("sha256:{hex}")
}

/// Process-wide serialisation for tests that mutate `FLUXOR_STORE` /
/// `FLUXOR_WORKSPACE`: env vars are process-global and cargo runs the
/// lib tests threaded, so every env-touching test holds this guard.
/// It is the crate's one env mutex, `project::test_env::ENV_LOCK`, so these
/// tests also exclude the project-discovery tests that set the same
/// variables.
#[cfg(test)]
pub(crate) fn test_env_lock() -> crate::project::test_env::EnvLockGuard {
    crate::project::test_env::ENV_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Scoped env override for tests: set on construction, restored to the
/// prior value (or unset) on drop. Restoration must survive a panic
/// between set and unset, or a failing test leaks a path naming a
/// deleted tempdir into every later env-touching test — `test_env_lock`
/// recovers from poisoning, so the leak is not contained by the guard.
#[cfg(test)]
pub(crate) struct EnvScope {
    saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
}

#[cfg(test)]
impl EnvScope {
    pub(crate) fn set(pairs: &[(&'static str, &Path)]) -> EnvScope {
        let saved = pairs
            .iter()
            .map(|(k, v)| {
                let old = std::env::var_os(k);
                std::env::set_var(k, v);
                (*k, old)
            })
            .collect();
        EnvScope { saved }
    }
}

#[cfg(test)]
impl Drop for EnvScope {
    fn drop(&mut self) {
        for (k, old) in self.saved.drain(..) {
            match old {
                Some(v) => std::env::set_var(k, v),
                None => std::env::remove_var(k),
            }
        }
    }
}

fn one_annotation(key: &str, value: &str) -> Annotations {
    let mut a = Annotations::new();
    a.insert(key.into(), value.into());
    a
}

/// `git rev-parse HEAD` of `dir`, best effort — a non-repo yields `None`.
pub fn git_source_rev(dir: &Path) -> Option<String> {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let rev = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!rev.is_empty()).then_some(rev)
}

/// Write via temp file + rename so a crash never leaves a torn file where a
/// reader looks. Temp lives in the destination directory (same filesystem)
/// and carries a per-process-unique suffix so concurrent writers of the
/// same destination never collide on the temp name.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let dir = path
        .parent()
        .ok_or_else(|| Error::Config(format!("no parent dir for {}", path.display())))?;
    fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(
        ".tmp.{}.{}.{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed),
        path.file_name().unwrap_or_default().to_string_lossy()
    ));
    fs::write(&tmp, bytes)?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal synthetic node image (FXSL header + FXMT table
    /// with two fmods + config), explode it, and reassemble from the
    /// layers with zero-filled gaps — the hashed regions must be
    /// byte-identical, which is exactly the device-side contract.
    #[test]
    fn explode_image_roundtrips_byte_exact() {
        const HDR: usize = 256;
        let modules_offset = 4096usize;
        // FXMT (`fluxor_abi::wire::fmod::table`): header + 2 entries, fmods
        // laid out as build_module_table lays them.
        use fluxor_abi::wire::fmod::table as t;
        let fmod_a = vec![0xAAu8; 300];
        let fmod_b = vec![0xBBu8; 150];
        let a_off = 4096 - 72; // table-relative; code at 4096
        let b_off = 2 * 4096 - 72;
        let table_len = b_off + fmod_b.len();
        let mut table = vec![0u8; table_len];
        table[0..4].copy_from_slice(&0x544D_5846u32.to_le_bytes());
        table[t::VERSION..t::VERSION + 2].copy_from_slice(&1u16.to_le_bytes());
        table[t::MODULE_COUNT..t::MODULE_COUNT + 2].copy_from_slice(&2u16.to_le_bytes());
        for (i, (off, data)) in [(a_off, &fmod_a), (b_off, &fmod_b)].iter().enumerate() {
            let e = t::HEADER_SIZE + i * t::ENTRY_SIZE;
            table[e + t::ENTRY_NAME_HASH..e + t::ENTRY_NAME_HASH + 4]
                .copy_from_slice(&(0x1111u32 * (i as u32 + 1)).to_le_bytes());
            table[e + t::ENTRY_OFFSET..e + t::ENTRY_OFFSET + 4]
                .copy_from_slice(&(*off as u32).to_le_bytes());
            table[e + t::ENTRY_SIZE_AT..e + t::ENTRY_SIZE_AT + 4]
                .copy_from_slice(&(data.len() as u32).to_le_bytes());
        }
        table[a_off..a_off + fmod_a.len()].copy_from_slice(&fmod_a);
        table[b_off..b_off + fmod_b.len()].copy_from_slice(&fmod_b);
        let config = vec![0xCCu8; 90];
        let config_offset = (modules_offset + table_len).div_ceil(256) * 256;
        let mut image = vec![0xFFu8; config_offset + config.len()];
        image[0..4].copy_from_slice(&0x4C53_5846u32.to_le_bytes());
        image[4] = 1;
        image[16..20].copy_from_slice(&(modules_offset as u32).to_le_bytes());
        image[20..24].copy_from_slice(&(table_len as u32).to_le_bytes());
        image[24..28].copy_from_slice(&(config_offset as u32).to_le_bytes());
        image[28..32].copy_from_slice(&(config.len() as u32).to_le_bytes());
        image[modules_offset..modules_offset + table_len].copy_from_slice(&table);
        image[config_offset..config_offset + config.len()].copy_from_slice(&config);
        let _ = HDR;

        let layers = explode_image(&image).unwrap();
        assert_eq!(layers.len(), 4); // skeleton + 2 fmods + config
        assert_eq!(layers[0].media_type, MT_FLUXOR_IMAGE_SKELETON);
        assert_eq!(layers[0].offset, 0);
        assert_eq!(layers[3].media_type, MT_FLUXOR_CONFIG_BIN);

        // Reassemble: place layers at offsets, zero-fill gaps.
        let mut out = vec![0u8; image.len()];
        for l in &layers {
            out[l.offset..l.offset + l.bytes.len()].copy_from_slice(l.bytes);
        }
        // Hashed regions must match byte-for-byte (the modules→config
        // alignment gap is outside them and may differ: 0xFF vs 0).
        assert_eq!(
            out[modules_offset..modules_offset + table_len],
            image[modules_offset..modules_offset + table_len]
        );
        assert_eq!(
            out[config_offset..config_offset + config.len()],
            image[config_offset..config_offset + config.len()]
        );
        // Fmod layer blobs are the raw fmod bytes (store-dedup contract).
        assert_eq!(layers[1].bytes, &fmod_a[..]);
        assert_eq!(layers[2].bytes, &fmod_b[..]);
    }

    /// An image whose table names a program section explodes into the
    /// section's index and one layer per program, each its bytes alone, and
    /// reassembly reproduces the section.
    #[test]
    fn explode_image_lays_each_program_out_as_a_layer() {
        use crate::modules::{build_program_section, ProgramBlob};
        let program = |type_hash: u32, slot: u8, bytes: &[u8]| ProgramBlob {
            type_hash,
            ordinal: 0,
            slot,
            kind: 0,
            format: [0; 32],
            bytes: bytes.to_vec(),
            owner: "m".into(),
            label: "p".into(),
        };
        let section = build_program_section(&[
            program(0xA, 0, b"compiled output"),
            program(0xA, 1, &[7u8; 5000]),
            program(0xB, 0, b"compiled output"),
        ])
        .unwrap();
        let modules_offset = 4096usize;
        let mut table = vec![0u8; 4096];
        table[0..4].copy_from_slice(&0x544D_5846u32.to_le_bytes());
        use fluxor_abi::wire::fmod::table as t;
        table[t::VERSION..t::VERSION + 2].copy_from_slice(&1u16.to_le_bytes());
        table[t::PROGRAM_SECTION_OFFSET..t::PROGRAM_SECTION_OFFSET + 4]
            .copy_from_slice(&4096u32.to_le_bytes());
        table.extend_from_slice(&section);
        let config = vec![0xCCu8; 64];
        let config_offset = (modules_offset + table.len()).div_ceil(256) * 256;
        let mut image = vec![0xFFu8; config_offset + config.len()];
        image[0..4].copy_from_slice(&0x4C53_5846u32.to_le_bytes());
        image[4] = 1;
        image[16..20].copy_from_slice(&(modules_offset as u32).to_le_bytes());
        image[20..24].copy_from_slice(&(table.len() as u32).to_le_bytes());
        image[24..28].copy_from_slice(&(config_offset as u32).to_le_bytes());
        image[28..32].copy_from_slice(&(config.len() as u32).to_le_bytes());
        image[modules_offset..modules_offset + table.len()].copy_from_slice(&table);
        image[config_offset..config_offset + config.len()].copy_from_slice(&config);
        let layers = explode_image(&image).unwrap();
        let index = layers
            .iter()
            .find(|l| l.media_type == MT_FLUXOR_PROGRAMS)
            .expect("the section's index");
        assert_eq!(index.offset, modules_offset + 4096);
        assert_eq!(index.bytes.len(), 16 + 3 * 64);
        let programs: Vec<&[u8]> = layers
            .iter()
            .filter(|l| l.media_type == MT_FLUXOR_PROGRAM)
            .map(|l| l.bytes)
            .collect();
        assert_eq!(programs.len(), 3);
        assert_eq!(
            programs
                .iter()
                .filter(|b| **b == b"compiled output")
                .count(),
            2,
            "a program's layer is its bytes alone, so equal outputs are one blob"
        );
        let mut out = vec![0u8; image.len()];
        for l in &layers {
            out[l.offset..l.offset + l.bytes.len()].copy_from_slice(l.bytes);
        }
        assert_eq!(
            out[modules_offset..modules_offset + table.len()],
            image[modules_offset..modules_offset + table.len()]
        );

        // A section with bytes no layer carries would not reassemble.
        let mut stray = image.clone();
        stray[modules_offset + 4096 + section.len() - 1] = 1;
        assert!(explode_image(&stray).is_err());
    }

    fn temp_store() -> (tempfile::TempDir, OciStore) {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = OciStore::open(dir.path().join("store")).expect("open");
        (dir, store)
    }

    #[test]
    fn open_creates_valid_layout_and_is_idempotent() {
        let (dir, store) = temp_store();
        assert!(store.root().join("oci-layout").exists());
        assert!(store.root().join("index.json").exists());
        assert!(store.root().join("blobs").join("sha256").is_dir());
        // Re-open succeeds.
        OciStore::open(dir.path().join("store")).expect("reopen");
    }

    #[test]
    fn open_rejects_bad_layout_version() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("store");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("oci-layout"), b"{\"imageLayoutVersion\":\"9.9\"}").unwrap();
        assert!(OciStore::open(&root).is_err());
    }

    /// A digest is spelled in lowercase hex only: an uppercase spelling
    /// would name a second file for the same bytes, and could never match
    /// the digest the bytes hash to.
    #[test]
    fn digests_are_lowercase_hex_only() {
        let (_d, store) = temp_store();
        let (digest, _) = store.put_blob(b"bytes").unwrap();
        assert!(store.blob_path(&digest).is_ok());
        let upper = format!("sha256:{}", digest[7..].to_uppercase());
        assert!(store.blob_path(&upper).is_err());
        assert!(store.read_blob(&upper).is_err());
        assert!(!store.has_blob(&upper));
    }

    /// An empty `$FLUXOR_STORE` is unset, not the relative path "".
    #[test]
    fn an_empty_store_variable_falls_through() {
        let _env = test_env_lock();
        let saved = (
            std::env::var_os("FLUXOR_STORE"),
            std::env::var_os("XDG_DATA_HOME"),
        );
        std::env::set_var("FLUXOR_STORE", "");
        std::env::set_var("XDG_DATA_HOME", "/xdg");
        let root = store_root();
        match saved.0 {
            Some(v) => std::env::set_var("FLUXOR_STORE", v),
            None => std::env::remove_var("FLUXOR_STORE"),
        }
        match saved.1 {
            Some(v) => std::env::set_var("XDG_DATA_HOME", v),
            None => std::env::remove_var("XDG_DATA_HOME"),
        }
        assert_eq!(root.unwrap(), PathBuf::from("/xdg/fluxor/store"));
    }

    #[test]
    fn blobs_are_content_addressed_and_deduped() {
        let (_dir, store) = temp_store();
        let (d1, s1) = store.put_blob(b"hello").unwrap();
        let (d2, _) = store.put_blob(b"hello").unwrap();
        assert_eq!(d1, d2);
        assert_eq!(s1, 5);
        assert_eq!(store.read_blob(&d1).unwrap(), b"hello");
        assert_eq!(
            d1,
            "sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }

    /// A workload image's config blob carries its env bindings, so a puller
    /// reads the names a workload must give from the manifest and one blob; an
    /// image that binds none carries an empty list, and a manifest that is
    /// not a workload image's has no workload config.
    #[test]
    fn a_workload_image_config_carries_its_env_bindings() {
        let (_dir, store) = temp_store();
        let modules = [WorkloadModule {
            name: "probe".into(),
            name_hash: 0x1234_5678,
            bytes: b"FMOD-probe".to_vec(),
        }];
        let bind = |name: &str, param: &str, required: bool| WorkloadEnvBinding {
            name: name.into(),
            module: "probe".into(),
            param: param.into(),
            required,
        };
        let env = [
            bind("TOKEN", "token", true),
            bind("PORT", "port", false),
            bind("TOKEN", "token_copy", true),
        ];
        let publish = |env: &[WorkloadEnvBinding], tag: &str| {
            publish_workload_image(
                &store,
                &WorkloadImagePublish {
                    name: "probe",
                    target: crate::test_host::host(),
                    module_abi: "aarch64",
                    abi_surface_hex: "00",
                    graph: b"FLXG",
                    modules: &modules,
                    env,
                    endpoints: &[],
                    provenance: PROVENANCE_LOCAL,
                    source_rev: None,
                    ref_name: tag,
                },
            )
            .expect("publish")
        };
        let desc = publish(&env, "probe:1");
        let m = store.read_manifest(&desc).unwrap();
        assert_eq!(m.config.media_type, MT_FLUXOR_WORKLOAD_IMAGE_CONFIG);
        assert_eq!(m.artifact_type.as_deref(), Some(MT_FLUXOR_WORKLOAD_IMAGE));
        let raw: serde_json::Value =
            serde_json::from_slice(&store.read_blob(&m.config.digest).unwrap()).unwrap();
        assert_eq!(raw["env"][0]["name"], "TOKEN");
        assert_eq!(raw["env"][0]["required"], true);
        assert_eq!(raw["env"][1]["param"], "port");
        let cfg = workload_image_config(&store, &m)
            .unwrap()
            .expect("a workload image");
        assert_eq!(cfg.env, env);
        assert_eq!(cfg.required_env(), ["TOKEN"]);

        let none = publish(&[], "probe:2");
        let m = store.read_manifest(&none).unwrap();
        let cfg = workload_image_config(&store, &m).unwrap().unwrap();
        assert!(cfg.env.is_empty() && cfg.required_env().is_empty());
        assert_ne!(
            none.digest, desc.digest,
            "the env list is part of the image"
        );

        let module = publish_test_module(&store, "blinky", b"FMOD-bytes", "blinky:1");
        let m = store.read_manifest(&module).unwrap();
        assert!(workload_image_config(&store, &m).unwrap().is_none());
    }

    fn publish_test_module(store: &OciStore, name: &str, bytes: &[u8], tag: &str) -> Descriptor {
        publish_module(
            store,
            &ModulePublish {
                name,
                target: "aarch64",
                fmod_bytes: bytes,
                manifest_toml: Some("version = \"1.0.0\"\n"),
                provenance: PROVENANCE_LOCAL,
                source_rev: Some("deadbeef"),
                ref_name: tag,
            },
        )
        .expect("publish")
    }

    #[test]
    fn module_publish_roundtrip() {
        let (_dir, store) = temp_store();
        let desc = publish_test_module(&store, "blinky", b"FMOD-bytes", "blinky:1.0.0");
        assert_eq!(
            desc.annotations.get(ANN_REF_NAME).map(String::as_str),
            Some("blinky:1.0.0")
        );
        let resolved = store.resolve("blinky:1.0.0").unwrap();
        assert_eq!(resolved.digest, desc.digest);
        let manifest = store.read_manifest(&resolved).unwrap();
        assert_eq!(manifest.artifact_type.as_deref(), Some(MT_FLUXOR_MODULE));
        // Provenance is filed BESIDE the manifest, never inside it, so a
        // re-publish from a later commit cannot move the digest every
        // downstream lockfile pins.
        assert!(
            !manifest.annotations.contains_key("io.fluxor.provenance")
                && !manifest.annotations.contains_key("io.fluxor.source-rev"),
            "manifest annotations must describe the artifact, not the publishing run: {:?}",
            manifest.annotations
        );
        let row = store
            .latest_provenance(&desc.digest)
            .expect("provenance row");
        assert_eq!(row.provenance, PROVENANCE_LOCAL);
        assert_eq!(row.source_rev.as_deref(), Some("deadbeef"));
        // fmod layer bytes readable and correct.
        let fmod_layer = &manifest.layers[0];
        assert_eq!(fmod_layer.media_type, MT_FLUXOR_MODULE);
        assert_eq!(store.read_blob(&fmod_layer.digest).unwrap(), b"FMOD-bytes");
    }

    #[test]
    fn publishing_is_deterministic() {
        let (_dir, s1) = temp_store();
        let (_dir2, s2) = temp_store();
        let d1 = publish_test_module(&s1, "blinky", b"FMOD-bytes", "blinky:1.0.0");
        let d2 = publish_test_module(&s2, "blinky", b"FMOD-bytes", "blinky:1.0.0");
        assert_eq!(d1.digest, d2.digest, "same inputs → same manifest digest");
    }

    #[test]
    fn retag_replaces_pointer_and_digest_ref_resolves() {
        let (_dir, store) = temp_store();
        let old = publish_test_module(&store, "blinky", b"v1", "blinky:latest");
        let new = publish_test_module(&store, "blinky", b"v2", "blinky:latest");
        assert_ne!(old.digest, new.digest);
        assert_eq!(store.resolve("blinky:latest").unwrap().digest, new.digest);
        // Only one descriptor holds the tag.
        let index = store.read_index().unwrap();
        let holders = index
            .manifests
            .iter()
            .filter(|d| {
                d.annotations.get(ANN_REF_NAME).map(String::as_str) == Some("blinky:latest")
            })
            .count();
        assert_eq!(holders, 1);
        // Digest-prefix resolution still reaches the untagged old manifest? No —
        // retag dropped it from the index entirely; the new one resolves by prefix.
        let hex = new.digest.strip_prefix("sha256:").unwrap();
        assert_eq!(store.resolve(&hex[..12]).unwrap().digest, new.digest);
    }

    #[test]
    fn remove_deletes_unreferenced_blobs_but_keeps_shared_ones() {
        // Sweep liveness includes member lockfiles; point at a file that
        // does not exist so the roots are the index alone.
        let _env = test_env_lock();
        let (_dir, store) = temp_store();
        std::env::set_var("FLUXOR_WORKSPACE", _dir.path().join("no-workspace.toml"));
        // Two tags over the same fmod bytes → shared blob.
        let a = publish_test_module(&store, "blinky", b"shared", "blinky:1.0.0");
        let _b = publish_test_module(&store, "blinky", b"shared", "blinky:1.0.1");
        // Same content + annotations → identical manifests; the tags share
        // everything. Removing one tag must keep all blobs.
        let removed = store.remove("blinky:1.0.0").unwrap();
        assert!(removed.is_empty(), "shared blobs must survive: {removed:?}");
        assert!(store.resolve("blinky:1.0.1").is_ok());
        assert!(store.resolve("blinky:1.0.0").is_err());

        // Remove the last tag → its closure is swept (config blob is shared
        // with nothing now, fmod blob too).
        let manifest = store.read_manifest(&a).unwrap();
        let removed = store.remove("blinky:1.0.1").unwrap();
        std::env::remove_var("FLUXOR_WORKSPACE");
        assert!(removed.contains(&manifest.layers[0].digest));
        // Swept, not deleted. A sweep can only ever prove it did not FIND
        // a root, and the cost of being wrong is an artifact nobody can
        // rebuild to the same digest — so the bytes wait in quarantine,
        // where any read brings them back, until `fluxor store gc`.
        assert!(store.is_quarantined(&manifest.layers[0].digest));
        assert_eq!(
            store.read_blob(&manifest.layers[0].digest).unwrap(),
            b"shared"
        );
        assert!(
            !store.is_quarantined(&manifest.layers[0].digest),
            "reading a quarantined blob must restore it"
        );
    }

    /// Every sweep — publish/retag and `store rm` alike — runs the same
    /// liveness root set, so a blob pinned ONLY by a workspace member's
    /// `fluxor.lock` (no tag reaches it) is never evicted. Before the
    /// sweeps were unified, both paths used index-closure liveness only
    /// and evicted the member's pinned blob out from under it.
    #[test]
    fn member_lockfile_pinned_blob_survives_retag_and_remove() {
        let _env = test_env_lock();
        let dir = tempfile::tempdir().expect("tempdir");
        let store = OciStore::open(dir.path().join("store")).expect("open");

        // A member checkout whose lockfile pins the fmod bytes' digest.
        let member = dir.path().join("member");
        std::fs::create_dir_all(&member).unwrap();
        let pinned = sha256_hex_prefixed(b"pinned");
        std::fs::write(
            member.join("fluxor.lock"),
            format!("[[artifact]]\nname = \"widget\"\ndigest = \"{pinned}\"\n"),
        )
        .unwrap();
        let ws_file = dir.path().join("workspace.toml");
        std::fs::write(
            &ws_file,
            format!(
                "[workspace]\nmembers = [\"{}\"]\n",
                member.to_str().unwrap()
            ),
        )
        .unwrap();
        let _scope = EnvScope::set(&[("FLUXOR_WORKSPACE", &ws_file)]);

        // (a) A retag that displaces the only manifest reaching the blob.
        publish_test_module(&store, "widget", b"pinned", "widget:latest");
        assert!(store.has_blob(&pinned), "publish stored the fmod blob");
        publish_test_module(&store, "widget", b"changed", "widget:latest");
        assert!(
            store.has_blob(&pinned),
            "retag swept a blob pinned by a member lockfile"
        );

        // (b) A `store rm` of the only tag reaching the blob.
        publish_test_module(&store, "blinky", b"pinned", "blinky:1.0.0");
        let removed = store.remove("blinky:1.0.0").unwrap();
        assert!(
            !removed.contains(&pinned),
            "store rm reported sweeping a member-pinned blob: {removed:?}"
        );
        assert!(
            store.has_blob(&pinned),
            "store rm swept a blob pinned by a member lockfile"
        );
    }

    /// A member lockfile pins a MANIFEST digest — the shape `fluxor.lock`
    /// actually writes. Liveness must cover the pinned manifest's whole
    /// closure: keeping the manifest blob while sweeping its config/layer
    /// blobs leaves a dangling manifest (JSON present, referenced blob
    /// gone), which every consume path then misreports as the artifact
    /// being absent.
    #[test]
    fn member_pinned_manifest_keeps_its_closure_across_retag() {
        let _env = test_env_lock();
        let dir = tempfile::tempdir().expect("tempdir");
        let store = OciStore::open(dir.path().join("store")).expect("open");

        let old = publish_test_module(&store, "widget", b"epoch-one", "widget:latest");
        let old_manifest = store.read_manifest(&old).unwrap();

        let member = dir.path().join("member");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::write(
            member.join("fluxor.lock"),
            format!(
                "[[artifact]]\nname = \"widget\"\ndigest = \"{}\"\n",
                old.digest
            ),
        )
        .unwrap();
        let ws_file = dir.path().join("workspace.toml");
        std::fs::write(
            &ws_file,
            format!(
                "[workspace]\nmembers = [\"{}\"]\n",
                member.to_str().unwrap()
            ),
        )
        .unwrap();
        let _scope = EnvScope::set(&[("FLUXOR_WORKSPACE", &ws_file)]);
        publish_test_module(&store, "widget", b"epoch-two", "widget:latest");

        assert!(
            store.has_blob(&old.digest),
            "pinned manifest blob must survive the retag sweep"
        );
        assert!(
            store.has_blob(&old_manifest.config.digest),
            "pinned manifest's config blob must survive the retag sweep"
        );
        for l in &old_manifest.layers {
            assert!(
                store.has_blob(&l.digest),
                "pinned manifest's layer {} must survive the retag sweep",
                l.digest
            );
        }
    }

    /// A sweep deletes strictly in kind order — index, then the
    /// manifests it lists, then leaves — so an interrupted sweep can
    /// only ever leave orphaned bytes, never a structural blob pointing
    /// at a deleted referent.
    #[test]
    fn sweep_deletes_referrers_before_referents() {
        let _env = test_env_lock();
        let dir = tempfile::tempdir().expect("tempdir");
        let store = OciStore::open(dir.path().join("store")).expect("open");
        let ws_file = dir.path().join("no-workspace.toml");
        let _scope = EnvScope::set(&[("FLUXOR_WORKSPACE", &ws_file)]);

        let a = publish_test_module(&store, "alpha", b"alpha-bytes", "alpha:latest");
        let b = publish_test_module(&store, "beta", b"beta-bytes", "beta:latest");
        let snap = store
            .create_snapshot("set", vec![a.clone(), b.clone()])
            .unwrap();
        // Untag both modules: the snapshot alone keeps them reachable.
        store.remove("alpha:latest").unwrap();
        store.remove("beta:latest").unwrap();

        let layers: Vec<String> = [&a, &b]
            .iter()
            .flat_map(|d| store.read_manifest(d).unwrap().layers)
            .map(|l| l.digest)
            .collect();

        let removed = store.remove("snapshot/set").unwrap();
        let pos = |d: &str| removed.iter().position(|r| r == d).expect("swept");
        assert_eq!(pos(&snap.digest), 0, "index must unlink first: {removed:?}");
        let last_manifest = pos(&a.digest).max(pos(&b.digest));
        for l in &layers {
            assert!(
                pos(l) > last_manifest,
                "leaf {l} unlinked before a manifest referencing it: {removed:?}"
            );
        }
    }

    /// A pinned manifest whose blob is PRESENT but corrupt has an
    /// unknowable closure: its config and layers may also sit inside a
    /// displaced victim's closure (content-addressed layers dedupe
    /// across artifacts), so proceeding would sweep them and leave the
    /// pin dangling. The sweep must fail closed — warn, delete nothing.
    #[test]
    fn corrupt_pinned_manifest_aborts_the_sweep() {
        let _env = test_env_lock();
        let dir = tempfile::tempdir().expect("tempdir");
        let store = OciStore::open(dir.path().join("store")).expect("open");

        // `widget` is published, pinned by a member, then displaced —
        // reachable only through the pin, exactly the case the pinned
        // closure exists to protect.
        let shared = b"shared-payload";
        let pinned = publish_test_module(&store, "widget", shared, "widget:latest");
        let pinned_manifest = store.read_manifest(&pinned).unwrap();
        let shared_layer = pinned_manifest.layers[0].digest.clone();

        let member = dir.path().join("member");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::write(
            member.join("fluxor.lock"),
            format!(
                "[[artifact]]\nname = \"widget\"\ndigest = \"{}\"\n",
                pinned.digest
            ),
        )
        .unwrap();
        let ws_file = dir.path().join("workspace.toml");
        std::fs::write(
            &ws_file,
            format!(
                "[workspace]\nmembers = [\"{}\"]\n",
                member.to_str().unwrap()
            ),
        )
        .unwrap();
        let _scope = EnvScope::set(&[("FLUXOR_WORKSPACE", &ws_file)]);
        publish_test_module(&store, "widget", b"widget-two", "widget:latest");

        // `gadget` publishes the SAME payload bytes, so it shares the
        // pinned manifest's layer blob; displacing it makes that shared
        // layer a sweep candidate.
        publish_test_module(&store, "gadget", shared, "gadget:latest");
        std::fs::write(
            store.blob_path(&pinned.digest).unwrap(),
            b"truncated-manifest",
        )
        .unwrap();
        publish_test_module(&store, "gadget", b"gadget-two", "gadget:latest");

        assert!(
            store.has_blob(&shared_layer),
            "sweep deleted the pinned manifest's layer despite being unable to read the pin"
        );
        assert!(
            store.has_blob(&pinned_manifest.config.digest),
            "sweep deleted the pinned manifest's config despite being unable to read the pin"
        );
    }

    struct PackageFixture {
        workload: String,
        resources: Vec<u8>,
        graph: Vec<u8>,
        modules: Vec<(String, Vec<u8>)>,
    }

    fn package_fixture() -> PackageFixture {
        let resources = br#"{"modules":1,"edges":0,"stateBytes":1024,"bufferBytes":0}"#.to_vec();
        let graph = b"modules: []\n".to_vec();
        let fmod = b"router-fmod".to_vec();
        let cfg = format!("sha256:{}", "ab".repeat(32));
        let host_family = crate::test_host::family();
        let workload = format!(
            r#"{{
  "schemaVersion": 1,
  "name": "demo",
  "version": "1.0.0",
  "contract": {{
    "configSchema": {{ "digest": "{cfg}" }},
    "health": {{ "readiness": "r", "liveness": "l" }},
    "update": {{ "drainTimeoutMs": 1000, "statePolicy": "discard" }}
  }},
  "implementations": [ {{
    "target": {{ "family": "{host_family}", "architecture": "aarch64", "fluxorAbi": 1 }},
    "graph": {{ "digest": "{graph_d}" }},
    "modules": [ {{ "name": "router", "digest": "{fmod_d}" }} ],
    "resources": {{ "digest": "{res_d}" }},
    "bindings": {{ "imports": {{}}, "exports": {{}}, "health": {{ "r": "m.r", "l": "m.l" }} }}
  }} ]
}}"#,
            graph_d = sha256_hex_prefixed(&graph),
            res_d = sha256_hex_prefixed(&resources),
            fmod_d = sha256_hex_prefixed(&fmod),
        );
        PackageFixture {
            workload,
            resources,
            graph,
            modules: vec![("router".to_string(), fmod)],
        }
    }

    fn package_meta(project: &str) -> ArtifactMeta<'_> {
        ArtifactMeta {
            project,
            provenance: PROVENANCE_PUBLISHED,
            source_rev: None,
            abi_surface_hex: "ee",
            input_digest_hex: None,
            ci_digest_hex: None,
        }
    }

    fn prepare(store: &OciStore, f: &PackageFixture, project: &str) -> Result<Prepared> {
        store.prepare_package(
            &PackageArtifact {
                workload_json: &f.workload,
                documents: &[
                    ("resources.json".to_string(), f.resources.clone()),
                    ("graph.yaml".to_string(), f.graph.clone()),
                ],
                modules: &f.modules,
                ref_name: "demo:1.0.0",
            },
            &package_meta(project),
        )
    }

    fn refusal(store: &OciStore, f: &PackageFixture, project: &str) -> String {
        match prepare(store, f, project) {
            Ok(_) => panic!("expected the package to be refused"),
            Err(e) => e.to_string(),
        }
    }

    #[test]
    fn package_publish_is_self_contained_and_joins_the_project_index() {
        let (_dir, store) = temp_store();
        let f = package_fixture();
        let txn = store.begin_publish().unwrap();
        let prepared = prepare(&store, &f, "proj").expect("prepare package");
        store
            .commit_publish(&txn, "proj", "0.1.0", vec![prepared], None)
            .expect("commit package");
        drop(txn);

        let desc = store.resolve("demo:latest").unwrap();
        let m = store.read_manifest(&desc).unwrap();
        assert_eq!(m.artifact_type.as_deref(), Some(MT_FLUXOR_WORKLOAD));
        // workload + resources + graph + the module's own bytes
        assert_eq!(m.layers.len(), 4);
        assert_eq!(
            store.read_blob(&m.layers[3].digest).unwrap(),
            b"router-fmod".to_vec()
        );
        assert_eq!(
            m.annotations.get(ANN_KIND).map(String::as_str),
            Some("package")
        );
        assert_eq!(
            m.annotations.get(ANN_PROJECT).map(String::as_str),
            Some("proj")
        );
        assert_eq!(
            m.annotations.get(ANN_ABI_SURFACE).map(String::as_str),
            Some("ee")
        );
        assert!(!m.annotations.contains_key("io.fluxor.provenance"));
        assert_eq!(store.resolve("demo:1.0.0").unwrap().digest, desc.digest);

        let meta = store.resolve("proj/meta:latest").unwrap();
        let idx: ImageIndex =
            serde_json::from_slice(&store.read_blob(&meta.digest).unwrap()).unwrap();
        assert!(
            idx.manifests.iter().any(|c| c.digest == desc.digest),
            "the package is a child of its project's index"
        );
        let row = store
            .latest_provenance(&desc.digest)
            .expect("provenance row");
        assert_eq!(row.provenance, PROVENANCE_PUBLISHED);
    }

    #[test]
    fn package_publish_refuses_module_bytes_that_are_not_the_pinned_ones() {
        let (_dir, store) = temp_store();
        let mut f = package_fixture();
        f.modules = vec![("router".to_string(), b"rebuilt-since".to_vec())];
        let _txn = store.begin_publish().unwrap();
        let err = refusal(&store, &f, "proj");
        assert!(err.contains("workload.json pins"), "{err}");
        f.modules.clear();
        let err = refusal(&store, &f, "proj");
        assert!(err.contains("has no built .fmod"), "{err}");
    }

    #[test]
    fn package_publish_rejects_unpinned_artifacts() {
        let (_dir, store) = temp_store();
        let mut f = package_fixture();
        f.graph = b"tampered: true\n".to_vec();
        let _txn = store.begin_publish().unwrap();
        let err = refusal(&store, &f, "proj");
        assert!(err.contains("not pinned"), "{err}");
    }

    #[test]
    fn a_package_name_belongs_to_one_project() {
        let (_dir, store) = temp_store();
        let f = package_fixture();
        let txn = store.begin_publish().unwrap();
        let prepared = prepare(&store, &f, "first").unwrap();
        store
            .commit_publish(&txn, "first", "0.1.0", vec![prepared], None)
            .unwrap();
        let err = refusal(&store, &f, "second");
        assert!(
            err.contains("already published by project 'first'") && err.contains("'second'"),
            "{err}"
        );
        // The owner republishes freely.
        assert!(prepare(&store, &f, "first").is_ok());
    }

    #[test]
    fn resolve_rejects_ambiguity_and_unknown() {
        let (_dir, store) = temp_store();
        assert!(store.resolve("nope:1").is_err());
        publish_test_module(&store, "a", b"aaa", "a:1");
        publish_test_module(&store, "b", b"bbb", "b:1");
        // Empty-prefix ambiguity is caught by the hexdigit check upstream;
        // a single hex char shared by both digests must error if ambiguous.
        let index = store.read_index().unwrap();
        let d0 = index.manifests[0].digest.strip_prefix("sha256:").unwrap();
        let d1 = index.manifests[1].digest.strip_prefix("sha256:").unwrap();
        let common: String = d0
            .chars()
            .zip(d1.chars())
            .take_while(|(a, b)| a == b)
            .map(|(a, _)| a)
            .collect();
        if !common.is_empty() {
            assert!(store.resolve(&common).is_err());
        }
        // Full unique prefix resolves.
        assert_eq!(store.resolve(d0).unwrap().digest, index.manifests[0].digest);
    }

    #[test]
    fn read_blob_rejects_tampered_and_put_blob_heals() {
        let (_dir, store) = temp_store();
        let (digest, _) = store.put_blob(b"payload").unwrap();
        let path = store.blob_path(&digest).unwrap();
        std::fs::write(&path, b"tampered").unwrap();
        assert!(
            store.read_blob(&digest).is_err(),
            "tampered blob must not read"
        );
        // Re-putting the true content repairs the store.
        store.put_blob(b"payload").unwrap();
        assert_eq!(store.read_blob(&digest).unwrap(), b"payload");
    }

    #[test]
    fn concurrent_publishes_preserve_every_tag() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("store");
        OciStore::open(&root).unwrap();
        let threads: Vec<_> = (0..8)
            .map(|i| {
                let root = root.clone();
                std::thread::spawn(move || {
                    let store = OciStore::open(&root).unwrap();
                    publish_module(
                        &store,
                        &ModulePublish {
                            name: "m",
                            target: "aarch64",
                            fmod_bytes: format!("bytes-{i}").as_bytes(),
                            manifest_toml: None,
                            provenance: PROVENANCE_LOCAL,
                            source_rev: None,
                            ref_name: &format!("m:{i}"),
                        },
                    )
                    .expect("publish");
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let store = OciStore::open(&root).unwrap();
        for i in 0..8 {
            assert!(
                store.resolve(&format!("m:{i}")).is_ok(),
                "tag m:{i} lost under concurrency"
            );
        }
    }

    #[test]
    fn retag_sweeps_displaced_closure_but_keeps_shared_blobs() {
        let (_dir, store) = temp_store();
        let old = publish_test_module(&store, "blinky", b"v1-bytes", "blinky:latest");
        let old_manifest = store.read_manifest(&old).unwrap();
        let old_fmod = old_manifest.layers[0].digest.clone();
        // The manifest.toml layer bytes are shared between v1 and v2
        // (same fixture text) and must survive the retag sweep.
        let shared_meta = old_manifest.layers[1].digest.clone();

        let new = publish_test_module(&store, "blinky", b"v2-bytes", "blinky:latest");
        assert_ne!(old.digest, new.digest);
        // Displaced closure is swept — into quarantine, not oblivion.
        assert!(
            store.is_quarantined(&old.digest),
            "old manifest must be swept"
        );
        assert!(
            store.is_quarantined(&old_fmod),
            "old fmod layer must be swept"
        );
        // Shared + current content is never even a candidate.
        assert!(store.has_blob(&shared_meta), "shared layer must survive");
        assert!(!store.is_quarantined(&shared_meta));
        let new_manifest = store.read_manifest(&new).unwrap();
        assert_eq!(
            store.read_blob(&new_manifest.layers[0].digest).unwrap(),
            b"v2-bytes"
        );
    }

    #[test]
    fn open_refuses_arbitrary_nonempty_directory() {
        let dir = tempfile::tempdir().unwrap();
        // Non-empty directory without the layout marker → refused, untouched.
        let victim = dir.path().join("home");
        std::fs::create_dir_all(&victim).unwrap();
        std::fs::write(victim.join("precious.txt"), b"data").unwrap();
        assert!(OciStore::open(&victim).is_err());
        assert!(!victim.join("oci-layout").exists(), "must not initialize");
        assert!(!victim.join("blobs").exists());

        // Empty existing directory → initialized normally.
        let empty = dir.path().join("empty");
        std::fs::create_dir_all(&empty).unwrap();
        OciStore::open(&empty).expect("empty dir initializes");
        // Re-open of a real store still works.
        OciStore::open(&empty).expect("reopen");
    }

    #[test]
    fn open_recovers_sentinel_init_but_refuses_foreign_and_detects_corruption() {
        let tmp = tempfile::tempdir().unwrap();

        // A genuine interrupted init carries OUR sentinel plus half-written
        // artifacts. It must RECOVER into a valid store, not brick.
        let half = tmp.path().join("half");
        std::fs::create_dir_all(half.join("blobs").join("sha256")).unwrap();
        std::fs::write(half.join(".fluxor-store-init"), b"fluxor-oci-store-init\n").unwrap();
        let store = OciStore::open(&half).expect("recover sentinel init");
        assert!(half.join("oci-layout").exists());
        assert!(
            !half.join(".fluxor-store-init").exists(),
            "sentinel cleared"
        );
        publish_test_module(&store, "m", b"bytes", "m:1");
        assert!(store.resolve("m:1").is_ok());

        // An UNRELATED directory that merely happens to contain generic names
        // (index.json, blobs/) but NO sentinel must be refused, and left
        // untouched — no oci-layout, no index.lock, no blobs adoption.
        let unrelated = tmp.path().join("unrelated");
        std::fs::create_dir_all(&unrelated).unwrap();
        std::fs::write(unrelated.join("index.json"), b"{\"not\":\"ours\"}").unwrap();
        assert!(OciStore::open(&unrelated).is_err());
        assert!(!unrelated.join("oci-layout").exists());
        assert!(
            !unrelated.join("index.lock").exists(),
            "foreign dir left untouched"
        );
        assert!(!unrelated.join("blobs").exists());

        // Foreign content with arbitrary files is refused too.
        let foreign = tmp.path().join("foreign");
        std::fs::create_dir_all(&foreign).unwrap();
        std::fs::write(foreign.join("passwords.txt"), b"secret").unwrap();
        assert!(OciStore::open(&foreign).is_err());

        // A store whose marker survives but whose index.json was lost is
        // CORRUPTION, not a recoverable/fresh state — reject rather than
        // silently reinitialize and orphan every blob.
        let corrupt = tmp.path().join("corrupt");
        OciStore::open(&corrupt).unwrap(); // make a real store
        std::fs::remove_file(corrupt.join("index.json")).unwrap();
        match OciStore::open(&corrupt) {
            Err(e) => assert!(e.to_string().contains("corrupt store"), "{e}"),
            Ok(_) => panic!("marker-without-index must be rejected as corruption"),
        }

        // A symlinked blobs/ (redirection attempt) under our sentinel is
        // refused.
        let redir = tmp.path().join("redir");
        std::fs::create_dir_all(&redir).unwrap();
        std::fs::write(redir.join(".fluxor-store-init"), b"x\n").unwrap();
        let elsewhere = tmp.path().join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, redir.join("blobs")).unwrap();
        assert!(OciStore::open(&redir).is_err());
    }

    // ── Pin stability ────────────────────────────────────────────────
    //
    // A publish that changes nothing must change nothing, and a publish
    // that DOES change something must not destroy the version it
    // displaced. The two rules meet here: provenance sits beside the
    // manifest so an unchanged artifact re-publishes byte-identically,
    // and the sweep treats every checkout's pins as roots so a displaced
    // manifest somebody still holds is not collected.
    //
    // These drive the real batch-publish path (`prepare_module` +
    // `commit_publish`), because that is what `fluxor publish` runs and
    // it is where the displacement sweep is triggered.

    /// A store, one workspace MEMBER that pins nothing, and one
    /// NON-member checkout — the shape in which membership and holding
    /// disagree.
    struct PinFixture {
        _dir: tempfile::TempDir,
        _scope: EnvScope,
        store: OciStore,
        outsider: PathBuf,
    }

    fn pin_fixture() -> PinFixture {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = OciStore::open(dir.path().join("store")).expect("open");

        let member = dir.path().join("member");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::write(member.join("fluxor.lock"), "artifact = []\n").unwrap();

        let outsider = dir.path().join("outsider");
        std::fs::create_dir_all(&outsider).unwrap();

        let ws_file = dir.path().join("workspace.toml");
        std::fs::write(
            &ws_file,
            format!(
                "[workspace]\nmembers = [\"{}\"]\n",
                member.to_str().unwrap()
            ),
        )
        .unwrap();
        let _scope = EnvScope::set(&[("FLUXOR_WORKSPACE", &ws_file)]);
        PinFixture {
            _dir: dir,
            _scope,
            store,
            outsider,
        }
    }

    /// Publish `rp2350/tls:0.0.1` from `rev`, carrying `fmod`. Input
    /// digest and epoch are fixed: only the git revision and the bytes
    /// vary, which is what separates a re-stamp from a real change.
    fn publish_tls(store: &OciStore, rev: &str, fmod: &[u8]) -> Descriptor {
        const TOML: &str = "version = \"1.0.0\"\n";
        let meta = ArtifactMeta {
            project: "fluxor",
            provenance: PROVENANCE_LOCAL,
            source_rev: Some(rev),
            abi_surface_hex: "3ce0e712ede1",
            input_digest_hex: Some("c9918a03e139"),
            ci_digest_hex: None,
        };
        let txn = store.begin_publish().expect("begin publish");
        let prepared = store
            .prepare_module("tls", "thumbv8m", "0.0.1", fmod, Some(TOML), &meta)
            .expect("prepare");
        let descs = store
            .commit_publish(&txn, "fluxor", "0.0.1", vec![prepared], None)
            .expect("commit");
        descs
            .into_iter()
            .find(|d| {
                d.annotations.get(ANN_REF_NAME).map(String::as_str) == Some("thumbv8m/tls:0.0.1")
            })
            .expect("versioned tag in the publish result")
    }

    /// Write the outsider's lockfile and register it with the store, the
    /// way `fluxor update` does.
    fn outsider_pins(fx: &PinFixture, digest: &str) {
        std::fs::write(
            fx.outsider.join("fluxor.lock"),
            format!(
                "[[artifact]]\nkind = \"module\"\nname = \"tls\"\n\
                 project = \"fluxor\"\ntarget = \"thumbv8m\"\n\
                 digest = \"{digest}\"\nreference = \"thumbv8m/tls:0.0.1\"\n"
            ),
        )
        .unwrap();
        let n = crate::store_pins::adopt(fx.store.root(), &fx.outsider).expect("adopt");
        assert_eq!(n, 1, "the outsider registered exactly one pin");
    }

    /// CHURN. Re-publishing byte-identical content from a later commit
    /// must leave the manifest digest exactly where it was — no pin
    /// moves, nothing is displaced, no sweep runs.
    #[test]
    fn republishing_unchanged_content_does_not_move_the_manifest_digest() {
        let _env = test_env_lock();
        let fx = pin_fixture();
        const FMOD: &[u8] = b"identical-fmod-bytes";

        let first = publish_tls(&fx.store, "dbec8a4b73e5", FMOD);
        let first_manifest = fx.store.read_manifest(&first).unwrap();

        let second = publish_tls(&fx.store, "abad0790a752", FMOD);
        let second_manifest = fx.store.read_manifest(&second).unwrap();

        assert_eq!(
            first_manifest.layers, second_manifest.layers,
            "fixture error: the two publishes did not carry identical layers"
        );
        assert_eq!(
            first.digest, second.digest,
            "a publish that changed no content moved the manifest digest \
             ({} -> {}), which orphans every pin of this artifact everywhere",
            first.digest, second.digest
        );

        // Both revisions are on record; the manifest carries neither.
        let rows = fx.store.provenance_of(&first.digest);
        assert_eq!(rows.len(), 2, "both publishing runs are recorded: {rows:?}");
        assert_eq!(rows[0].source_rev.as_deref(), Some("dbec8a4b73e5"));
        assert_eq!(rows[1].source_rev.as_deref(), Some("abad0790a752"));
    }

    /// DESTRUCTION. When the content DOES change, the manifest the
    /// publish displaces is still pinned by a checkout that is not a
    /// workspace member. Its pin must keep resolving: membership decides
    /// who is epoch-checked, not who is allowed to hold a digest.
    #[test]
    fn a_publish_does_not_destroy_a_manifest_pinned_only_by_a_non_member() {
        let _env = test_env_lock();
        let fx = pin_fixture();

        let first = publish_tls(&fx.store, "dbec8a4b73e5", b"v1-bytes");
        let first_manifest = fx.store.read_manifest(&first).unwrap();
        outsider_pins(&fx, &first.digest);

        let second = publish_tls(&fx.store, "abad0790a752", b"v2-bytes");
        assert_ne!(first.digest, second.digest, "the content did change");

        assert!(
            fx.store.has_blob(&first.digest),
            "publish destroyed manifest {} — the only checkout pinning it is not a \
             workspace member",
            first.digest
        );
        assert!(
            !fx.store.is_quarantined(&first.digest),
            "a ledger pin is a root"
        );
        for l in &first_manifest.layers {
            assert!(
                fx.store.has_blob(&l.digest),
                "publish destroyed layer {} of a manifest a non-member pins",
                l.digest
            );
        }
        assert_eq!(
            fx.store
                .read_blob(&first_manifest.layers[0].digest)
                .unwrap(),
            b"v1-bytes"
        );
    }

    /// The publisher learns, before it writes anything, whose pins its
    /// publish is about to leave behind — and the dry run describes the
    /// publish that would actually follow it.
    #[test]
    fn the_displacement_report_names_holders_before_the_index_moves() {
        let _env = test_env_lock();
        let fx = pin_fixture();
        let first = publish_tls(&fx.store, "dbec8a4b73e5", b"v1-bytes");
        outsider_pins(&fx, &first.digest);

        let meta = ArtifactMeta {
            project: "fluxor",
            provenance: PROVENANCE_LOCAL,
            source_rev: Some("abad0790a752"),
            abi_surface_hex: "3ce0e712ede1",
            input_digest_hex: Some("c9918a03e139"),
            ci_digest_hex: None,
        };
        let txn = fx.store.begin_publish().unwrap();
        let prepared = fx
            .store
            .prepare_module("tls", "thumbv8m", "0.0.1", b"v2-bytes", None, &meta)
            .unwrap();
        let index = fx.store.read_index().unwrap();
        let plan = fx
            .store
            .plan_publish(
                &index,
                "fluxor",
                "0.0.1",
                std::slice::from_ref(&prepared),
                None,
                &[],
            )
            .unwrap();
        // The publisher is a third directory: the outsider's pin is
        // somebody else's problem, which is the whole point.
        let publisher = fx._dir.path().join("publisher");
        std::fs::create_dir_all(&publisher).unwrap();
        let report = fx.store.displacement_report(&plan, &publisher).unwrap();

        assert_eq!(
            report.len(),
            1,
            "one MANIFEST is displaced, though it wears two tags: {report:?}"
        );
        assert_eq!(report[0].reference(), "thumbv8m/tls:0.0.1");
        assert_eq!(
            report[0].references,
            vec!["thumbv8m/tls:0.0.1", "thumbv8m/tls:latest"]
        );
        assert_eq!(report[0].old_digest, first.digest);
        assert!(!report[0].content_unchanged, "the bytes did change");
        assert_eq!(report[0].outsiders, vec!["outsider".to_string()]);
        assert!(
            report[0].outside_members,
            "no workspace member pins it — the line that names the coupling"
        );
        assert!(render_displacement(&report).contains("no workspace member pins this"));

        // Nothing was written: the plan is pure, so the dry run is honest.
        assert_eq!(
            fx.store.resolve("thumbv8m/tls:0.0.1").unwrap().digest,
            first.digest
        );
        drop(txn);
    }

    /// A manifest nobody pins is still not deleted: it waits in
    /// quarantine, and asking for it brings it back.
    #[test]
    fn an_unpinned_displaced_manifest_is_quarantined_not_deleted() {
        let _env = test_env_lock();
        let fx = pin_fixture();
        let first = publish_tls(&fx.store, "dbec8a4b73e5", b"v1-bytes");
        let layers = fx.store.read_manifest(&first).unwrap().layers;
        publish_tls(&fx.store, "abad0790a752", b"v2-bytes");

        assert!(fx.store.is_quarantined(&first.digest));
        // A read heals it — the sweep proved it did not find a root, not
        // that there was none.
        assert!(fx.store.read_blob(&first.digest).is_ok());
        assert!(!fx.store.is_quarantined(&first.digest));
        assert_eq!(fx.store.read_blob(&layers[0].digest).unwrap(), b"v1-bytes");
    }

    /// The whole-store collector: it reclaims what the displacement
    /// sweep never revisits, and it keeps everything any checkout pins.
    #[test]
    fn gc_collects_the_unreachable_and_keeps_every_pin() {
        let _env = test_env_lock();
        let fx = pin_fixture();
        let first = publish_tls(&fx.store, "dbec8a4b73e5", b"v1-bytes");
        outsider_pins(&fx, &first.digest);
        publish_tls(&fx.store, "abad0790a752", b"v2-bytes");

        // An orphan the displacement sweep will never consider: it is in
        // no victim's closure, so only a whole-store pass finds it.
        let (orphan, _) = fx.store.put_blob(b"nobody references these bytes").unwrap();

        let report = fx.store.gc(30, false).unwrap();
        assert!(
            report.quarantined.contains(&orphan),
            "gc must find orphans the displacement sweep never revisits"
        );
        assert!(report.deleted.is_empty(), "nothing has aged out yet");
        assert!(
            !report.quarantined.contains(&first.digest),
            "a pinned manifest is a root, whoever holds it"
        );
        assert!(fx.store.has_blob(&first.digest));

        // Retention counts from the quarantine, not from when the bytes
        // were written: an orphan written long ago survives its first gc.
        let (old_orphan, _) = fx.store.put_blob(b"written long ago").unwrap();
        let long_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(90 * 86_400);
        std::fs::File::open(fx.store.blob_path(&old_orphan).unwrap())
            .unwrap()
            .set_modified(long_ago)
            .unwrap();
        let report = fx.store.gc(30, false).unwrap();
        assert!(report.quarantined.contains(&old_orphan));
        assert!(report.deleted.is_empty(), "{:?}", report.deleted);
        assert!(fx.store.has_blob(&old_orphan), "still recoverable");
        let report = fx.store.gc(30, false).unwrap();
        assert!(!report.deleted.contains(&old_orphan));

        // Zero retention: quarantined bytes go for good. This is the only
        // verb in the store that deletes.
        let report = fx.store.gc(0, false).unwrap();
        assert!(report.deleted.contains(&orphan));
        assert!(!fx.store.has_blob(&orphan));
        assert!(fx.store.has_blob(&first.digest), "the pin still holds");
    }

    /// `fsck` names a dead pin, its holder, and the fact that it is a
    /// loss rather than a repair job.
    #[test]
    fn fsck_reports_a_dead_pin_against_the_checkout_holding_it() {
        let _env = test_env_lock();
        let fx = pin_fixture();
        let first = publish_tls(&fx.store, "dbec8a4b73e5", b"v1-bytes");
        outsider_pins(&fx, &first.digest);
        // Lose the pinned manifest's bytes.
        std::fs::remove_file(fx.store.blob_path(&first.digest).unwrap()).unwrap();

        let report = crate::store_maint::fsck(&fx.store, false).unwrap();
        let outsider = report
            .checkouts
            .iter()
            .find(|c| c.label == "outsider")
            .expect("the outsider is in the ledger");
        assert!(!outsider.member);
        assert_eq!(outsider.sole, 1, "it is the only holder");
        assert_eq!(outsider.unmembered, 1, "no member holds it either");
        assert_eq!(outsider.notable.len(), 1);
        assert!(outsider.notable[0].1.is_fault());
        assert!(crate::store_maint::render(&report).contains("DEAD"));
    }
}
