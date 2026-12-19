//! Provisioned params on the tool side: the keys an image declares, the
//! record bound it derives from them, the record `fluxor provision` writes,
//! and where it is written: a board's provisioning sector, or the trailer
//! after a node image.
//!
//! The record's format and the references a module's params carry are the
//! contract's (`fluxor_contracts::provision`). Here they meet the image: an
//! image's config carries one reference per provisioned param, so the keys
//! it declares — each required, or with a default — and the most bytes its
//! record can take are read from the config itself, and nothing beside it
//! can disagree with them. A record is checked against those keys and that
//! bound, and written into an RP board's provisioning sector
//! (`flash_layout::GraphFlash::provision`), alone or in one UF2 with the
//! image, or after any other node image as its trailer.
//!
//! A value is never printed: what this module reports names keys only, so a
//! secret given to `--set-file` (a Wi-Fi password) reaches the record and
//! nothing else.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::error::{Error, Result};
use crate::modules::sdk_layout::flash_layout::{GraphFlash, PROVISION_SIZE, XIP_BASE};
use crate::uf2;
use fluxor_abi::wire::node_image;
pub use fluxor_contracts::provision as record;

/// What an image's references say of one key.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyUse {
    /// The `<module>.<param>` of every param that names it.
    pub labels: BTreeSet<String>,
    /// Some param names it with no default: a record must hold it.
    pub required: bool,
    /// Some param takes it as a blob: its value is bytes, not text.
    pub blob: bool,
    /// The names an enum's value may be: those every enum param naming the
    /// key takes, in the first one's order. Empty when no enum names it.
    pub names: Vec<String>,
}

/// Every reference an image's config carries, by the module that carries it.
/// A config the boot codec does not read carries none.
fn with_refs<T>(config: &[u8], f: impl FnOnce(&[record::Ref<'_>]) -> T) -> Result<T> {
    let Ok(decoded) = fluxor_contracts::boot_config::decode(config) else {
        return Ok(f(&[]));
    };
    let mut refs = Vec::new();
    for m in decoded.graph().composed().modules() {
        for r in record::refs(m.params) {
            refs.push(r.ok_or_else(|| {
                Error::Config(
                    "the image's config holds a provisioning reference that does not decode".into(),
                )
            })?);
        }
    }
    Ok(f(&refs))
}

/// The keys an image's config declares, in key order.
pub fn keys(config: &[u8]) -> Result<BTreeMap<String, KeyUse>> {
    with_refs(config, |refs| {
        let mut keys: BTreeMap<String, KeyUse> = BTreeMap::new();
        let mut named: BTreeSet<&[u8]> = BTreeSet::new();
        for r in refs {
            let k = keys
                .entry(String::from_utf8_lossy(r.key).into_owned())
                .or_default();
            k.labels
                .insert(String::from_utf8_lossy(r.label).into_owned());
            k.required |= !r.has_default;
            k.blob |= r.kind == record::KIND_BLOB;
            if r.kind == record::KIND_ENUM {
                let these: Vec<String> = r
                    .choice_names()
                    .map(|n| String::from_utf8_lossy(n).into_owned())
                    .collect();
                if named.insert(r.key) {
                    k.names = these;
                } else {
                    k.names.retain(|n| these.contains(n));
                }
            }
        }
        keys
    })
}

/// The most bytes the record of an image whose config is `config` takes
/// (`provision::record_bound`): what its header declares, 0 for an image
/// that takes no record.
pub fn record_bound(config: &[u8]) -> Result<u32> {
    let n = with_refs(config, record::record_bound)?;
    u32::try_from(n).map_err(|_| {
        Error::Config(format!(
            "the image's provisioning record could take {n} bytes, past what a header states"
        ))
    })
}

/// Where an RP board of flash partition `layout` keeps the node's record:
/// the address of its provisioning sector, which the image header names.
pub fn record_addr(layout: &GraphFlash) -> u64 {
    u64::from(XIP_BASE + layout.provision)
}

/// Refuse an image whose record bound does not fit the `room` bytes `place`
/// keeps the record in.
pub fn check_record_room(bound: u32, room: u64, place: &str) -> Result<()> {
    if u64::from(bound) > room {
        return Err(Error::Config(format!(
            "the graph's provisioned params can take a {bound}-byte provisioning record, more \
             than the {room} bytes {place} keeps it in: provision fewer or shorter values, or \
             give them defaults the image carries"
        )));
    }
    Ok(())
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

/// A node image in a file of raw bytes: a process host's graph file, whose
/// header opens it, or a RAM-loaded firmware image, whose header lies on a
/// 256-byte boundary after the kernel. Its header's offset in the file and
/// the header.
pub fn find_raw_image(bytes: &[u8], what: &str) -> Result<(usize, node_image::Header)> {
    let mut at = 0usize;
    while at + node_image::HEADER_SIZE <= bytes.len() {
        let rest = &bytes[at..];
        if rest[..4] == node_image::MAGIC.to_le_bytes() {
            if let Ok(h) = node_image::Header::decode(rest, rest.len() as u64) {
                return Ok((at, h));
            }
        }
        at += 256;
    }
    Err(Error::Config(format!("{what} holds no node image")))
}

/// `file`, a raw image holding a node image at `at`, with `rec` as that
/// image's trailer: everything up to the payload's end, then the record.
/// A trailer the file already carries is replaced.
pub fn with_trailer(
    file: &[u8],
    at: usize,
    header: &node_image::Header,
    rec: &[u8],
) -> Result<Vec<u8>> {
    if !header.record_is_trailer() {
        return Err(Error::Config(format!(
            "the node image keeps its record at {:#x}, not after its payload: write the record              there (a UF2 or --flash for an RP board)",
            header.record_addr
        )));
    }
    if rec.len() as u64 > u64::from(header.record_bound) {
        return Err(Error::Config(format!(
            "the record is {} bytes, over the {}-byte bound the image declares",
            rec.len(),
            header.record_bound
        )));
    }
    let end = at + header.record_at() as usize;
    let mut out = file
        .get(..end)
        .ok_or_else(|| Error::Config("the node image is cut short".into()))?
        .to_vec();
    out.extend_from_slice(rec);
    Ok(out)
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
                if let Some(r) = record::Record::decode(&bytes) {
                    return Some(bytes[..r.encoded_len()].to_vec());
                }
            }
        }
        at += sector;
    }
    None
}

/// The record a raw image carries as its trailer, if it carries one.
pub fn trailer_record(bytes: &[u8]) -> Option<Vec<u8>> {
    let (at, h) = find_raw_image(bytes, "").ok()?;
    let window = h.record_window(bytes.get(at..)?);
    record::Record::decode(window).map(|r| window[..r.encoded_len()].to_vec())
}

/// The record a `--provision` file holds: the file itself, the record a UF2
/// writes, or the trailer of a node image.
pub fn record_from_file(path: &Path) -> Result<Vec<u8>> {
    let bytes =
        std::fs::read(path).map_err(|e| Error::Config(format!("{}: {e}", path.display())))?;
    if let Some(r) = record::Record::decode(&bytes) {
        return Ok(bytes[..r.encoded_len()].to_vec());
    }
    let found = match uf2::parse_uf2(&bytes) {
        Ok(memory) => uf2_record(&memory),
        Err(_) => trailer_record(&bytes),
    };
    found.ok_or_else(|| {
        Error::Config(format!(
            "{} holds no provisioning record (neither a record, a UF2 writing one, nor a node \
             image carrying one)",
            path.display()
        ))
    })
}

// ── Values ──────────────────────────────────────────────────────────────

/// The values a record is made from: key to value, a later source
/// overriding an earlier one.
#[derive(Clone, Debug, Default)]
pub struct Values {
    map: BTreeMap<String, Value>,
}

/// One value as given.
#[derive(Clone, Debug)]
struct Value {
    bytes: Vec<u8>,
    /// Read from a file (`--set-file`): a text value loses the line end an
    /// editor leaves; a blob keeps its bytes.
    from_file: bool,
}

impl Values {
    /// Take the flat `provision` object of a JSON document: string to
    /// string.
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
            self.set(k, v.as_bytes().to_vec(), false)?;
        }
        Ok(())
    }

    /// `--set k=v`.
    pub fn add_assignment(&mut self, kv: &str) -> Result<()> {
        let (k, v) = kv
            .split_once('=')
            .ok_or_else(|| Error::Config(format!("--set takes KEY=VALUE, got '{}'", key_of(kv))))?;
        self.set(k, v.as_bytes().to_vec(), false)
    }

    /// `--set-file k=path`: the file's contents. The value is a secret, and
    /// no message names more of it than its key.
    pub fn add_file(&mut self, kp: &str) -> Result<()> {
        let (k, p) = kp
            .split_once('=')
            .ok_or_else(|| Error::Config(format!("--set-file takes KEY=PATH, got '{kp}'")))?;
        let bytes =
            std::fs::read(p).map_err(|e| Error::Config(format!("--set-file {k}: {p}: {e}")))?;
        self.set(k, bytes, true)
    }

    fn set(&mut self, k: &str, bytes: Vec<u8>, from_file: bool) -> Result<()> {
        if !record::valid_key(k.as_bytes()) {
            return Err(Error::Config(format!(
                "'{k}' is not a provisioning key: 1..={} of [a-z0-9._-]",
                record::MAX_KEY
            )));
        }
        if bytes.len() > record::MAX_VALUE {
            return Err(Error::Config(format!(
                "the value of '{k}' is {} bytes, over the {} one entry holds",
                bytes.len(),
                record::MAX_VALUE
            )));
        }
        self.map.insert(k.to_string(), Value { bytes, from_file });
        Ok(())
    }

    /// The keys given, in order.
    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.map.keys().map(String::as_str)
    }

    /// Whether a value for `key` was given.
    pub fn has(&self, key: &str) -> bool {
        self.map.contains_key(key)
    }

    /// The record of these values, in key order. A value read from a file
    /// loses one trailing line end (`\n` or `\r\n`), a file an editor or
    /// `echo` wrote, unless `blobs` names its key: a blob's bytes are its
    /// value whole.
    pub fn record(&self, blobs: &BTreeSet<String>) -> Result<Vec<u8>> {
        let values: Vec<(&[u8], &[u8])> = self
            .map
            .iter()
            .map(|(k, v)| {
                let mut b = v.bytes.as_slice();
                if v.from_file && !blobs.contains(k) {
                    b = b.strip_suffix(b"\n").unwrap_or(b);
                    b = b.strip_suffix(b"\r").unwrap_or(b);
                }
                (k.as_bytes(), b)
            })
            .collect();
        record::encode(&values)
            .map_err(|e| Error::Config(format!("the record does not encode: {e:?}")))
    }
}

/// The key part of a `--set` argument, for a message that must not echo a
/// value.
fn key_of(kv: &str) -> &str {
    kv.split_once('=').map_or(kv, |(k, _)| k)
}

/// The required keys `keys` names that `given` lacks.
pub fn missing<'a>(
    keys: &'a BTreeMap<String, KeyUse>,
    given: &Values,
) -> Vec<(&'a str, &'a BTreeSet<String>)> {
    keys.iter()
        .filter(|(k, u)| u.required && !given.has(k))
        .map(|(k, u)| (k.as_str(), &u.labels))
        .collect()
}

/// The keys of a record whose values the image's params do not take: a
/// number not of its width or out of its bounds, a string or blob too
/// long, no PEM certificate. Named, never their values.
pub fn malformed(config: &[u8], rec: &[u8]) -> Result<Vec<(String, String)>> {
    let r = record::Record::decode(rec)
        .ok_or_else(|| Error::Config("the record does not decode".into()))?;
    with_refs(config, |refs| {
        refs.iter()
            .filter(|rf| r.get(rf.key).is_some())
            .filter_map(|rf| match record::check(rf, Some(&r)) {
                Err(record::Unresolved::Malformed { key, label }) => Some((
                    String::from_utf8_lossy(key).into_owned(),
                    String::from_utf8_lossy(label).into_owned(),
                )),
                _ => None,
            })
            .collect()
    })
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
        let rec = v.record(&BTreeSet::new()).unwrap();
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
        let rec = v.record(&BTreeSet::new()).unwrap();
        let blocks = record_uf2(&rec, &g, uf2::UF2_FAMILY_RP2350).unwrap();
        let memory = uf2::parse_uf2(&blocks).unwrap();
        assert_eq!(*memory.keys().next().unwrap(), XIP_BASE + g.provision);
        assert_eq!(
            *memory.keys().next_back().unwrap(),
            XIP_BASE + g.provision + PROVISION_SIZE - 1
        );
        let found = uf2_record(&memory).expect("the record");
        assert_eq!(found, rec);
    }

    /// A blob read from a file keeps its bytes whole; text loses the line
    /// end an editor leaves.
    #[test]
    fn a_blob_from_a_file_keeps_its_line_end() {
        let dir =
            std::env::temp_dir().join(format!("fluxor-provision-blob-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("cal.bin");
        std::fs::write(&f, [0x01u8, 0xFF, 0x0A]).unwrap();
        let mut v = Values::default();
        v.add_file(&format!("cal={}", f.display())).unwrap();
        v.add_file(&format!("name={}", f.display())).unwrap();
        let blobs: BTreeSet<String> = ["cal".to_string()].into();
        let rec = v.record(&blobs).unwrap();
        let r = record::Record::decode(&rec).unwrap();
        assert_eq!(r.get(b"cal"), Some(&[0x01u8, 0xFF, 0x0A][..]));
        assert_eq!(r.get(b"name"), Some(&[0x01u8, 0xFF][..]));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A record is the trailer after a node image: a file holding the image
    /// at any 256-byte boundary takes it after the payload, within the
    /// bound the header declares, and gives it back.
    #[test]
    fn a_record_rides_after_a_node_image() {
        let config = vec![0x22u8; 40];
        let mut img = crate::node_image::compose(&[0x11u8; 64], &config, 3, 0, None).unwrap();
        let bound = 64u32;
        img[node_image::RECORD_BOUND_AT..node_image::RECORD_BOUND_AT + 4]
            .copy_from_slice(&bound.to_le_bytes());
        let mut file = vec![0x5Au8; 512];
        file.extend_from_slice(&img);
        let (at, h) = find_raw_image(&file, "f").expect("found after the kernel");
        assert_eq!(at, 512);
        let mut v = Values::default();
        v.add_assignment("device.name=sensor-1").unwrap();
        let rec = v.record(&BTreeSet::new()).unwrap();
        let out = with_trailer(&file, at, &h, &rec).unwrap();
        assert_eq!(out.len(), 512 + h.end() as usize + rec.len());
        assert_eq!(trailer_record(&out), Some(rec.clone()));
        let again = with_trailer(&out, at, &h, &rec).unwrap();
        assert_eq!(again, out, "a trailer is replaced, never stacked");
        let mut big = Values::default();
        big.add_assignment(&format!("k={}", "x".repeat(80)))
            .unwrap();
        let e = with_trailer(&file, at, &h, &big.record(&BTreeSet::new()).unwrap())
            .unwrap_err()
            .to_string();
        assert!(e.contains("64-byte bound"), "{e}");
    }

    #[test]
    fn a_bound_past_its_room_is_refused() {
        assert!(check_record_room(4096, 4096, "the sector").is_ok());
        let e = check_record_room(4097, 4096, "the sector")
            .unwrap_err()
            .to_string();
        assert!(e.contains("4097") && e.contains("4096"), "{e}");
    }
}
