//! Published outputs: bytes a build step made, published once as a data
//! artefact and pinned by every project that uses them.
//!
//! A project publishes an output from `packaging/data/<name>.yaml`, a
//! document holding one build step: the keys an inline step takes (`build`,
//! `from`, `params`, `output`, `timeout_s`). `fluxor publish` runs the step
//! and publishes the output it names as `<project>/data/<name>:<version>`,
//! the project's version: a layer of its bytes, of the media type the step's
//! stack declares for that export (`media_types:`), annotated with the
//! capabilities the step said they require of their engine, and a layer of
//! its [`Provenance`].
//!
//! The provenance is checked wherever the output is read for a build: it
//! must name the bytes it travels with and add up to the key it states. It
//! never reaches a device, which runs only what its image's signature
//! covers.
//!
//! A consumer names one as a source, `from: "@<project>/<name>:<version>"`:
//! where a step builds from, as an `assets:` entry with no `build:`, or as a
//! blob param's whole value `{ from: … }`. `fluxor update` pins every one a
//! project names; a build reads the pinned bytes from the store and runs no
//! step for them.

use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

use serde::{Deserialize, Serialize};

use crate::oci_store::{OciStore, ANN_DATA_REQUIRES, ANN_INPUT_DIGEST, MT_FLUXOR_DATA_PROVENANCE};
use crate::store_resolve::{self, Artifact};

/// The artefact kind, as `io.fluxor.kind` and `fluxor.lock` name it.
pub const KIND: &str = "data";

/// Where a project's published outputs are declared, one document each.
pub const DIR: &str = "packaging/data";

/// What separates the capabilities in [`ANN_DATA_REQUIRES`].
pub const REQUIRES_JOIN: char = ',';

/// A published output, as a consumer names it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Reference {
    pub project: String,
    pub name: String,
    pub version: String,
}

impl Reference {
    /// The store tag it is published under.
    pub fn tag(&self) -> String {
        format!("{}/{KIND}/{}:{}", self.project, self.name, self.version)
    }
}

impl std::fmt::Display for Reference {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "@{}/{}:{}", self.project, self.name, self.version)
    }
}

/// One path segment of a reference: lowercase letters, digits, `_`, `-`.
fn is_segment(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Whether `text` is written as a published output's reference: `@`, then a
/// `/` before any `:`. A bound stack's name, `@<name>`, has none.
pub fn is_reference(text: &str) -> bool {
    text.strip_prefix('@')
        .is_some_and(|rest| rest.split(':').next().is_some_and(|p| p.contains('/')))
}

/// `@<project>/<name>:<version>`, read. `None` when `text` is not written as
/// a reference; a refusal when it is, and is malformed.
pub fn reference(text: &str) -> Option<Result<Reference, String>> {
    if !is_reference(text) {
        return None;
    }
    let rest = &text[1..];
    let parsed = rest.split_once(':').and_then(|(path, version)| {
        let (project, name) = path.split_once('/')?;
        (is_segment(project) && is_segment(name) && crate::stack::is_version(version)).then(|| {
            Reference {
                project: project.into(),
                name: name.into(),
                version: version.into(),
            }
        })
    });
    Some(parsed.ok_or_else(|| {
        format!(
            "`{text}` names a published output as `@<project>/<name>:<version>`: lowercase \
             names, and a version other than `latest`"
        )
    }))
}

/// Where a published output came from: the parts of the key its step ran
/// under (`build_step::step_key`), what the step's image holds, and the
/// digest of the bytes. Digests are lowercase hex.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    /// The stack the step was bound to, as its binding names it.
    pub stack: String,
    /// The export of the stack the output is.
    pub output: String,
    /// The composed step image: the stack's modules and the params.
    pub image: String,
    /// Each module the image carries, in its table's order.
    pub modules: Vec<String>,
    /// The image's config, the step's params composed.
    pub config: Option<String>,
    /// The runtime that ran the image.
    pub runtime: String,
    /// The step's source.
    pub source: String,
    /// The keys of the steps whose outputs its params name, in order.
    pub inputs: Vec<String>,
    /// The step's key, from the four parts above.
    pub key: String,
    /// The output's bytes.
    pub digest: String,
}

/// Lowercase hex of `bytes`.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex32(s: &str, what: &str) -> Result<[u8; 32], String> {
    let bytes: Option<Vec<u8>> = (s.len() == 64)
        .then(|| {
            (0..32)
                .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok())
                .collect()
        })
        .flatten();
    bytes
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| format!("the provenance's {what} is not a SHA-256 digest"))
}

impl Provenance {
    /// Refuse a provenance that does not hold together: its key is not the
    /// key of its parts, or it does not name `bytes`.
    pub fn check(&self, bytes: &[u8]) -> Result<(), String> {
        use sha2::{Digest, Sha256};
        let inputs = self
            .inputs
            .iter()
            .map(|i| unhex32(i, "input"))
            .collect::<Result<Vec<_>, _>>()?;
        let key = crate::build_step::step_key(
            &unhex32(&self.image, "image")?,
            &unhex32(&self.runtime, "runtime")?,
            &unhex32(&self.source, "source")?,
            &inputs,
        );
        if hex(&key) != self.key {
            return Err(format!(
                "the provenance's key {} is not the key of its parts ({})",
                self.key,
                hex(&key)
            ));
        }
        let digest = hex(&Sha256::digest(bytes));
        if digest != self.digest {
            return Err(format!(
                "the provenance names bytes {}, not the output's {digest}",
                self.digest
            ));
        }
        Ok(())
    }
}

/// A pinned output's bytes in the store.
#[derive(Clone, Debug)]
pub struct Pinned {
    /// The blob holding the bytes, checked against its digest.
    pub file: PathBuf,
    /// The capabilities they require of the engine that runs them.
    pub requires: Vec<String>,
}

/// The output `r` names, as `project_root`'s `fluxor.lock` pins it.
pub fn pinned(project_root: &Path, r: &Reference) -> Result<Pinned, String> {
    let lock = store_resolve::read_store_lock(project_root)
        .map_err(|e| e.to_string())?
        .unwrap_or_default();
    let entry = lock
        .artifacts
        .iter()
        .find(|a| a.kind == KIND && a.reference == r.tag())
        .ok_or_else(|| {
            format!(
                "output `{r}` is not pinned in {} — `fluxor update` pins every published \
                 output the project names",
                store_resolve::lockfile_path(project_root).display()
            )
        })?;
    let store = OciStore::open(crate::oci_store::store_root().map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    read(&store, entry).map_err(|e| format!("output `{r}`: {e}"))
}

/// A pinned output's bytes, checked against their digest, and its
/// provenance, checked against them and against the key its manifest
/// states.
pub fn read(store: &OciStore, e: &Artifact) -> crate::error::Result<Pinned> {
    let bad = |what: String| {
        crate::error::Error::Config(format!("{} ({}): {what}", e.reference, e.digest))
    };
    let manifest = store_resolve::read_pinned_manifest(store, e)?;
    let [layer, prov] = manifest.layers.as_slice() else {
        return Err(bad(format!(
            "carries {} layers, not an output's two (its bytes and their provenance)",
            manifest.layers.len()
        )));
    };
    if prov.media_type != MT_FLUXOR_DATA_PROVENANCE {
        return Err(bad(format!(
            "its second layer is {}, not provenance",
            prov.media_type
        )));
    }
    let bytes = store_resolve::read_manifest_layer_blob(store, &e.name, &e.digest, &layer.digest)?;
    let prov = store_resolve::read_manifest_layer_blob(store, &e.name, &e.digest, &prov.digest)?;
    let prov: Provenance = serde_json::from_slice(&prov)
        .map_err(|err| bad(format!("its provenance does not read: {err}")))?;
    prov.check(&bytes).map_err(bad)?;
    if manifest.annotations.get(ANN_INPUT_DIGEST) != Some(&prov.key) {
        return Err(bad(format!(
            "its provenance's key {} is not the input digest its manifest states",
            prov.key
        )));
    }
    let requires = manifest
        .annotations
        .get(ANN_DATA_REQUIRES)
        .map(|s| {
            s.split(REQUIRES_JOIN)
                .filter(|c| !c.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    Ok(Pinned {
        file: store.blob_path(&layer.digest)?,
        requires,
    })
}

/// Every published output `doc` names: each `from:` holding a reference,
/// alone or in a list, wherever it stands.
pub fn references_in(doc: &Value, out: &mut Vec<Result<Reference, String>>) {
    match doc {
        Value::Object(m) => {
            match m.get("from") {
                Some(Value::String(s)) => out.extend(reference(s)),
                Some(Value::Array(items)) => {
                    out.extend(items.iter().filter_map(Value::as_str).filter_map(reference))
                }
                _ => {}
            }
            for v in m.values() {
                references_in(v, out);
            }
        }
        Value::Array(items) => items.iter().for_each(|v| references_in(v, out)),
        _ => {}
    }
}

/// Where a blob param's whole value is a published output, `{ from: … }`,
/// as JSON pointers, with what each names: on each module of `graph` and
/// of each of its workloads, directly or under `params:`, or as an element
/// of a list.
pub fn blob_values(graph: &Value) -> Vec<(String, String)> {
    fn named(v: &Value) -> Option<&str> {
        let m = v.as_object()?;
        let from = m.get("from")?.as_str()?;
        (m.len() == 1 && is_reference(from)).then_some(from)
    }
    fn param(v: &Value, at: String, out: &mut Vec<(String, String)>) {
        if let Some(r) = named(v) {
            out.push((at, r.to_string()));
        } else if let Some(items) = v.as_array() {
            for (i, item) in items.iter().enumerate() {
                if let Some(r) = named(item) {
                    out.push((format!("{at}/{i}"), r.to_string()));
                }
            }
        }
    }
    fn scope(modules: Option<&Value>, root: &str, out: &mut Vec<(String, String)>) {
        let entries = modules.and_then(Value::as_array).into_iter().flatten();
        for (i, entry) in entries.enumerate() {
            let Some(map) = entry.as_object() else {
                continue;
            };
            for (k, v) in map {
                let at = format!("{root}/{i}/{}", token(k));
                match v.as_object() {
                    Some(inner) if k == "params" && named(v).is_none() => {
                        for (pk, pv) in inner {
                            param(pv, format!("{at}/{}", token(pk)), out);
                        }
                    }
                    _ => param(v, at, out),
                }
            }
        }
    }
    let mut out = Vec::new();
    scope(graph.get("modules"), "/modules", &mut out);
    let workloads = graph
        .get(crate::stack::WORKLOADS_KEY)
        .and_then(Value::as_array);
    for (i, w) in workloads.into_iter().flatten().enumerate() {
        scope(
            w.get("modules"),
            &format!("/{}/{i}/modules", crate::stack::WORKLOADS_KEY),
            &mut out,
        );
    }
    out
}

/// One reference token of a JSON pointer.
fn token(key: &str) -> String {
    key.replace('~', "~0").replace('/', "~1")
}

/// A published-output document, read: its name and its step, as an inline
/// step's keys.
pub struct Document {
    pub name: String,
    pub step: Map<String, Value>,
}

/// Read `packaging/data/<name>.yaml`.
pub fn read_document(path: &Path) -> Result<Document, String> {
    let name = path
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|n| is_segment(n))
        .ok_or_else(|| {
            format!(
                "{}: an output is named by its file, lowercase letters, digits, `_` and `-`",
                path.display()
            )
        })?
        .to_string();
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let doc: Value = serde_yaml::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    let Value::Object(step) = doc else {
        return Err(format!("{}: an output document is a map", path.display()));
    };
    crate::build_step::parse_inline(&step).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(Document { name, step })
}

/// A provenance that holds together, for the bytes `bytes`.
#[cfg(test)]
pub(crate) fn test_provenance(bytes: &[u8]) -> Provenance {
    use sha2::{Digest, Sha256};
    let (image, runtime, source) = ([1u8; 32], [2u8; 32], [3u8; 32]);
    Provenance {
        stack: "@baker".into(),
        output: "output".into(),
        image: hex(&image),
        modules: vec![hex(&[4u8; 32])],
        config: Some(hex(&[5u8; 32])),
        runtime: hex(&runtime),
        source: hex(&source),
        inputs: Vec::new(),
        key: hex(&crate::build_step::step_key(&image, &runtime, &source, &[])),
        digest: hex(&Sha256::digest(bytes)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_provenance_holds_only_for_its_bytes_and_its_parts() {
        let p = test_provenance(b"compiled");
        assert_eq!(p.check(b"compiled"), Ok(()));
        assert!(p.check(b"other bytes").unwrap_err().contains("names bytes"));
        let mut moved = p.clone();
        moved.runtime = hex(&[9u8; 32]);
        assert!(moved
            .check(b"compiled")
            .unwrap_err()
            .contains("not the key of its parts"));
        let mut forged = p.clone();
        forged.inputs.push(hex(&[7u8; 32]));
        assert!(
            forged.check(b"compiled").is_err(),
            "an input is part of the key"
        );
        let mut bad = p;
        bad.image = "zz".into();
        assert!(bad
            .check(b"compiled")
            .unwrap_err()
            .contains("not a SHA-256"));
    }

    #[test]
    fn a_reference_names_project_output_and_version() {
        let r = reference("@fonts/latin:1.2.0").unwrap().unwrap();
        assert_eq!(r.tag(), "fonts/data/latin:1.2.0");
        assert_eq!(r.to_string(), "@fonts/latin:1.2.0");
        assert!(
            reference("@baker").is_none(),
            "a bound name is no reference"
        );
        assert!(reference("fonts/latin:1.2.0").is_none());
        assert!(reference("@fonts/latin").unwrap().is_err());
        assert!(reference("@fonts/latin:latest").unwrap().is_err());
        assert!(reference("@Fonts/latin:1.0.0").unwrap().is_err());
    }

    #[test]
    fn blob_values_are_found_on_modules_and_in_workloads() {
        let graph = serde_json::json!({
            "modules": [
                { "name": "a", "image": { "from": "@p/x:1.0.0" } },
                { "name": "b", "params": { "list": [ { "hex": "00" }, { "from": "@p/y:1.0.0" } ] } },
                { "name": "c", "image": { "from": "@p/z:1.0.0", "build": "@s" } },
            ],
            "workloads": [ { "modules": [ { "name": "d", "image": { "from": "@p/w:2.0.0" } } ] } ],
        });
        assert_eq!(
            blob_values(&graph),
            [
                ("/modules/0/image".to_string(), "@p/x:1.0.0".to_string()),
                ("/modules/1/params/list/1".into(), "@p/y:1.0.0".into()),
                ("/workloads/0/modules/0/image".into(), "@p/w:2.0.0".into()),
            ]
        );
        let mut refs = Vec::new();
        references_in(&graph, &mut refs);
        assert_eq!(refs.len(), 4, "a step's `from` is a reference too");
    }
}
