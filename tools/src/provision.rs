//! Provisioned params on the tool side: the keys an image requires, the
//! record `fluxor provision` writes, and the UF2 it is written as.
//!
//! The record's format and the references a module's params carry are the
//! contract's (`fluxor_contracts::provision`). Here they meet the image: an
//! application image's config carries one reference per provisioned param,
//! so the keys it requires are read from the config itself and nothing
//! beside it can disagree with them; a record is checked against those keys,
//! and written into the board's provisioning sector
//! (`flash_layout::GraphFlash::provision`), alone or in one UF2 with the
//! image.
//!
//! A value is never printed: what this module reports names keys only, so a
//! secret given to `--set-file` (a Wi-Fi password) reaches the record and
//! nothing else.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::error::{Error, Result};
use crate::modules::sdk_layout::flash_layout::{GraphFlash, PROVISION_SIZE, XIP_BASE};
use crate::uf2;
pub use fluxor_contracts::provision as record;

/// The keys an image's config requires, each with the `<module>.<param>`
/// that names it, in key order.
pub fn required_keys(config: &[u8]) -> Result<BTreeMap<String, BTreeSet<String>>> {
    let decoded = fluxor_contracts::boot_config::decode(config)
        .map_err(|e| Error::Config(format!("the image's config does not decode: {e:?}")))?;
    let mut keys: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for m in decoded.graph().composed().modules() {
        for r in record::refs(m.params) {
            let r = r.ok_or_else(|| {
                Error::Config(
                    "the image's config holds a provisioning reference that does not decode".into(),
                )
            })?;
            keys.entry(String::from_utf8_lossy(r.key).into_owned())
                .or_default()
                .insert(String::from_utf8_lossy(r.label).into_owned());
        }
    }
    Ok(keys)
}

/// The config of the node image a firmware UF2 carries after its kernel.
pub fn uf2_config(memory: &BTreeMap<u32, u8>) -> Result<Vec<u8>> {
    let (at, header) = crate::find_node_image(memory)?;
    uf2::extract_region(
        memory,
        at + header.config_offset,
        header.config_size as usize,
    )
    .ok_or_else(|| Error::Config("the node image's config is not in the file".into()))
}

/// The config of a node image file (`node.img`, as a process host runs).
pub fn node_image_config(image: &[u8], what: &str) -> Result<Vec<u8>> {
    let header = crate::node_image::read(image, what)?;
    let at = header.config_offset as usize;
    image
        .get(at..at + header.config_size as usize)
        .map(<[u8]>::to_vec)
        .ok_or_else(|| Error::Config(format!("{what}: the node image's config is cut short")))
}

/// The provisioning record a UF2 writes, if it writes one: the first
/// sector-aligned address in it holding a record that decodes.
pub fn uf2_record(memory: &BTreeMap<u32, u8>) -> Option<Vec<u8>> {
    let sector = PROVISION_SIZE;
    let first = memory.keys().next()?.next_multiple_of(sector);
    let last = *memory.keys().next_back()?;
    let magic = record::MAGIC.to_le_bytes();
    let mut at = first;
    while at <= last {
        if uf2::extract_region(memory, at, 4).as_deref() == Some(&magic[..]) {
            if let Some(bytes) = uf2::extract_region(memory, at, sector as usize) {
                if record::Record::decode(&bytes).is_some() {
                    return Some(bytes);
                }
            }
        }
        at += sector;
    }
    None
}

/// The record a `--provision` file holds: the file itself, or the record a
/// UF2 writes.
pub fn record_from_file(path: &Path) -> Result<Vec<u8>> {
    let bytes =
        std::fs::read(path).map_err(|e| Error::Config(format!("{}: {e}", path.display())))?;
    if record::Record::decode(&bytes).is_some() {
        return Ok(bytes);
    }
    let memory = uf2::parse_uf2(&bytes).map_err(|_| {
        Error::Config(format!(
            "{} holds no provisioning record (neither a record nor a UF2 writing one)",
            path.display()
        ))
    })?;
    uf2_record(&memory).ok_or_else(|| {
        Error::Config(format!(
            "{}: the UF2 writes no provisioning record",
            path.display()
        ))
    })
}

// ── Values ──────────────────────────────────────────────────────────────

/// The values a record is made from: key to value, a later source
/// overriding an earlier one.
#[derive(Clone, Debug, Default)]
pub struct Values {
    map: BTreeMap<String, String>,
}

impl Values {
    /// Take the flat `provision` object of a JSON document (a Nanocloud
    /// claim, or anything else shaped so): string to string.
    pub fn add_json(&mut self, path: &Path) -> Result<()> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| Error::Config(format!("--values {}: {e}", path.display())))?;
        let doc: serde_json::Value = serde_json::from_str(&text)
            .map_err(|e| Error::Config(format!("--values {}: not JSON: {e}", path.display())))?;
        let obj = doc
            .get("provision")
            .and_then(serde_json::Value::as_object)
            .ok_or_else(|| {
                Error::Config(format!(
                    "--values {}: no `provision` object of key to string",
                    path.display()
                ))
            })?;
        for (k, v) in obj {
            let v = v.as_str().ok_or_else(|| {
                Error::Config(format!(
                    "--values {}: `provision.{k}` is not a string",
                    path.display()
                ))
            })?;
            self.set(k, v)?;
        }
        Ok(())
    }

    /// `--set k=v`.
    pub fn add_assignment(&mut self, kv: &str) -> Result<()> {
        let (k, v) = kv
            .split_once('=')
            .ok_or_else(|| Error::Config(format!("--set takes KEY=VALUE, got '{}'", key_of(kv))))?;
        self.set(k, v)
    }

    /// `--set-file k=path`: the file's contents, as they are. The value is
    /// a secret, and no message names more of it than its key.
    pub fn add_file(&mut self, kp: &str) -> Result<()> {
        let (k, p) = kp
            .split_once('=')
            .ok_or_else(|| Error::Config(format!("--set-file takes KEY=PATH, got '{kp}'")))?;
        let bytes =
            std::fs::read(p).map_err(|e| Error::Config(format!("--set-file {k}: {p}: {e}")))?;
        let v = String::from_utf8(bytes)
            .map_err(|_| Error::Config(format!("--set-file {k}: {p} is not UTF-8")))?;
        // A file written by an editor or `echo` ends in a newline that is
        // no part of a password.
        let v = v.strip_suffix('\n').unwrap_or(&v);
        let v = v.strip_suffix('\r').unwrap_or(v);
        self.set(k, v)
    }

    fn set(&mut self, k: &str, v: &str) -> Result<()> {
        if !record::valid_key(k.as_bytes()) {
            return Err(Error::Config(format!(
                "'{k}' is not a provisioning key: 1..={} of [a-z0-9._-]",
                record::MAX_KEY
            )));
        }
        if v.len() > record::MAX_VALUE {
            return Err(Error::Config(format!(
                "the value of '{k}' is {} bytes, over the {} one entry holds",
                v.len(),
                record::MAX_VALUE
            )));
        }
        self.map.insert(k.to_string(), v.to_string());
        Ok(())
    }

    /// The keys given, in order.
    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.map.keys().map(String::as_str)
    }

    /// The record of these values, in key order.
    pub fn record(&self) -> Result<Vec<u8>> {
        let entries: Vec<(&[u8], &[u8])> = self
            .map
            .iter()
            .map(|(k, v)| (k.as_bytes(), v.as_bytes()))
            .collect();
        record::encode(&entries).map_err(|e| match e {
            record::RecordError::TooBig => Error::Config(format!(
                "the record is {} bytes, over the {}-byte sector it is written to",
                record::encoded_len(entries.iter().copied()),
                record::MAX_RECORD
            )),
            other => Error::Config(format!("the record does not encode: {other:?}")),
        })
    }
}

/// The key part of a `--set` argument, for a message that must not echo a
/// value.
fn key_of(kv: &str) -> &str {
    kv.split_once('=').map_or(kv, |(k, _)| k)
}

/// The keys `required` names that `given` lacks.
pub fn missing<'a>(
    required: &'a BTreeMap<String, BTreeSet<String>>,
    given: &Values,
) -> Vec<(&'a str, &'a BTreeSet<String>)> {
    required
        .iter()
        .filter(|(k, _)| !given.map.contains_key(*k))
        .map(|(k, labels)| (k.as_str(), labels))
        .collect()
}

// ── UF2 ─────────────────────────────────────────────────────────────────

/// The UF2 blocks of `record` in the board's provisioning sector, the rest
/// of the sector erased.
pub fn record_uf2(rec: &[u8], layout: &GraphFlash, family: u32) -> Result<Vec<u8>> {
    let size = PROVISION_SIZE as usize;
    if rec.len() > size {
        return Err(Error::Config(format!(
            "the record is {} bytes, over the {size}-byte sector",
            rec.len()
        )));
    }
    let mut sector = vec![0xFFu8; size];
    sector[..rec.len()].copy_from_slice(rec);
    Ok(uf2::create_uf2_blocks(
        &sector,
        XIP_BASE + layout.provision,
        family,
    ))
}

/// One UF2 holding an application image's blocks and a record's: what a
/// first flash copies once. The image must write nothing at or past its
/// board's graph slots.
pub fn merge_uf2(image: &[u8], record_blocks: &[u8], layout: &GraphFlash) -> Result<Vec<u8>> {
    uf2::check_application(image, layout)?;
    let mut out = image.to_vec();
    out.extend_from_slice(record_blocks);
    uf2::fix_uf2_block_numbers(&mut out);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layout() -> GraphFlash {
        crate::modules::sdk_layout::flash_layout::graph_flash(4 * 1024 * 1024, 0xA0000)
    }

    #[test]
    fn values_take_a_claim_then_override_it() {
        let dir =
            std::env::temp_dir().join(format!("fluxor-provision-values-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let claim = dir.join("claim.json");
        std::fs::write(
            &claim,
            r#"{"kind":"DeviceClaim","provision":{"device.name":"sensor-1","mqtt.server_name":"mqtt.t1"}}"#,
        )
        .unwrap();
        let psk = dir.join("psk.txt");
        std::fs::write(&psk, "hunter2\n").unwrap();
        let mut v = Values::default();
        v.add_json(&claim).unwrap();
        v.add_assignment("mqtt.server_name=mqtt.t2").unwrap();
        v.add_file(&format!("wifi.psk={}", psk.display())).unwrap();
        let rec = v.record().unwrap();
        let r = record::Record::decode(&rec).unwrap();
        assert_eq!(r.get(b"device.name"), Some(&b"sensor-1"[..]));
        assert_eq!(
            r.get(b"mqtt.server_name"),
            Some(&b"mqtt.t2"[..]),
            "--set wins"
        );
        assert_eq!(
            r.get(b"wifi.psk"),
            Some(&b"hunter2"[..]),
            "the newline is no part"
        );
        // A refusal names the key, never the value.
        let e = v.add_assignment("Bad.Key=s3cret").unwrap_err().to_string();
        assert!(e.contains("Bad.Key") && !e.contains("s3cret"), "{e}");
        let e = v.add_assignment("novalue").unwrap_err().to_string();
        assert!(e.contains("novalue"), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_record_uf2_writes_the_provisioning_sector_alone() {
        let g = layout();
        let mut v = Values::default();
        v.add_assignment("wifi.ssid=Workshop").unwrap();
        let rec = v.record().unwrap();
        let blocks = record_uf2(&rec, &g, uf2::UF2_FAMILY_RP2350).unwrap();
        let memory = uf2::parse_uf2(&blocks).unwrap();
        assert_eq!(*memory.keys().next().unwrap(), XIP_BASE + g.provision);
        assert_eq!(
            *memory.keys().next_back().unwrap(),
            XIP_BASE + g.provision + PROVISION_SIZE - 1
        );
        let found = uf2_record(&memory).expect("the record");
        assert_eq!(&found[..rec.len()], rec.as_slice());
    }
}
