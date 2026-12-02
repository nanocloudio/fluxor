use fluxor_contracts::params_tlv;

// Runtime parameter overrides on Linux: the file-backed twin of the RP
// flash sector.
//
// The contract is the same on both platforms and so is the timing: a stored
// value is read ONCE at boot into a RAM table and merged into a module's
// compiled parameters immediately before it is instantiated. Nothing is
// re-read while a graph runs, because a parameter that changed under a
// module mid-step would be a different module than the one that started.
//
// What differs is only the medium. RP writes a flash sector; here it is a
// file, named by `--param-store` or defaulting beside the rest of a
// workload's state. The layout is deliberately the simplest thing that
// round-trips:
//
//     "FXPS" version:u8=1 count:u8
//     [module_id:u8][tag:u8][value_len:u8][value[value_len]] * count
//
// A file that does not parse is ignored with a warning rather than failing
// the boot: an override store is an operator's convenience, and a corrupt
// one must not be the reason a deployment will not start. The compiled
// parameter is always a valid answer.

use std::sync::OnceLock;

const MAGIC: &[u8; 4] = b"FXPS";
const VERSION: u8 = 1;

/// As many overrides as the RP sector holds, so a deployment that works on
/// one platform is not surprised by the other.
const MAX_OVERRIDES: usize = 32;
/// The contract's own ceiling on one stored value.
const MAX_VALUE: usize = 250;

/// One stored override: module `module_id`'s param `tag` is `value`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Override {
    pub module_id: u8,
    pub tag: u8,
    pub value: Vec<u8>,
}

static TABLE: OnceLock<Vec<Override>> = OnceLock::new();

/// The provisioning record's bytes, from `--provision`: empty when none was
/// named, or when the file does not hold one that decodes.
static PROVISION: OnceLock<Vec<u8>> = OnceLock::new();

/// The provisioning record, read once.
fn provision_record() -> Option<fluxor_contracts::provision::Record<'static>> {
    let bytes = PROVISION.get_or_init(|| {
        let Some(path) = &super::flags::get().provision else {
            return Vec::new();
        };
        match std::fs::read(path) {
            Ok(b) => match fluxor_contracts::provision::Record::decode(&b) {
                Some(r) => {
                    crate::info!(
                        "[provision] record holds {} key(s), from {}",
                        r.len(),
                        path.display()
                    );
                    b
                }
                None => {
                    crate::warn!(
                        "[provision] {} does not hold a provisioning record; none is used",
                        path.display()
                    );
                    Vec::new()
                }
            },
            Err(e) => {
                crate::warn!("[provision] {}: {e}; no record is used", path.display());
                Vec::new()
            }
        }
    });
    fluxor_contracts::provision::Record::decode(bytes)
}

fn store_path() -> Option<std::path::PathBuf> {
    if let Some(p) = &super::flags::get().param_store {
        return Some(p.clone());
    }
    let base = std::env::var_os("XDG_STATE_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".local/state"))
        })?;
    Some(base.join("fluxor/params.bin"))
}

fn parse(bytes: &[u8]) -> Option<Vec<Override>> {
    if bytes.len() < 6 || &bytes[..4] != MAGIC || bytes[4] != VERSION {
        return None;
    }
    let count = usize::from(bytes[5]);
    if count > MAX_OVERRIDES {
        return None;
    }
    let mut out = Vec::with_capacity(count);
    let mut at = 6usize;
    for _ in 0..count {
        let module_id = *bytes.get(at)?;
        let tag = *bytes.get(at + 1)?;
        let len = usize::from(*bytes.get(at + 2)?);
        if len > MAX_VALUE {
            return None;
        }
        let value = bytes.get(at + 3..at + 3 + len)?.to_vec();
        at += 3 + len;
        out.push(Override {
            module_id,
            tag,
            value,
        });
    }
    Some(out)
}

/// The store at `path`: `Err` when it cannot be read, `Ok(None)` when it
/// does not parse as a store, else its overrides.
pub fn load(path: &std::path::Path) -> std::io::Result<Option<Vec<Override>>> {
    Ok(parse(&std::fs::read(path)?))
}

/// Read the store once. Called at boot, before any module is instantiated.
pub fn boot_scan() {
    let _ = TABLE.get_or_init(|| {
        let Some(path) = store_path() else {
            return Vec::new();
        };
        let Ok(loaded) = load(&path) else {
            return Vec::new();
        };
        match loaded {
            Some(table) => {
                if !table.is_empty() {
                    crate::info!(
                        "[params] {} runtime override(s) from {}",
                        table.len(),
                        path.display()
                    );
                }
                table
            }
            None => {
                crate::warn!(
                    "[params] {} does not parse as a parameter store; ignoring it",
                    path.display()
                );
                Vec::new()
            }
        }
    });
}

fn table() -> &'static [Override] {
    boot_scan();
    TABLE.get().map(Vec::as_slice).unwrap_or(&[])
}

/// The store's one-byte id for module `module_id`, or `None` when the id does
/// not fit one: no stored override can address that module, so it gets its
/// compiled params. Never a clamp — folding every high id onto 255 would hand
/// those modules the overrides stored for module 255.
fn stored_id(module_id: u16) -> Option<u8> {
    u8::try_from(module_id).ok()
}

/// Where a module's compiled params and its stored overrides are merged, one
/// instance at a time (`RuntimeParams::Merged`). Grown to the merge it holds:
/// there is no fixed ceiling on a merged block.
static MERGED: std::sync::Mutex<Vec<u8>> = std::sync::Mutex::new(Vec::new());

/// The params module `module_id` is handed: its compiled params in place
/// when it has neither a provisioned param nor a stored override, else its
/// compiled params with its provisioned params resolved from the
/// provisioning record and the stored overrides merged over them, in
/// `MERGED`, sized to what the merge needs and valid until the next call.
/// `Unprovisioned` (said once, in the log) when a provisioned param has no
/// value the record gives it.
pub fn merged_params(module_id: u16, compiled: &[u8]) -> crate::kernel::sys::hal::RuntimeParams {
    use crate::kernel::sys::hal::RuntimeParams;
    use fluxor_contracts::provision;
    // The store addresses a module by a one-byte id, so a module whose id is
    // past it has no override (`stored_id`).
    let id = stored_id(module_id);
    let mine = || {
        table()
            .iter()
            .filter(move |o| id.is_some_and(|id| o.module_id == id))
    };
    let n = mine().count();
    let provisioned = provision::has_refs(compiled);
    if n == 0 && !provisioned {
        return RuntimeParams::Compiled;
    }
    let value_bytes: usize = mine().map(|o| o.value.len()).sum();
    let record = if provisioned {
        provision_record()
    } else {
        None
    };
    let resolved = if provisioned {
        provision::resolved_bound(compiled, record.as_ref())
    } else {
        compiled.len()
    };
    // Room for every override entry, plus the header and terminator the
    // compiled params may lack.
    let max = resolved + params_tlv::merge_room(n, value_bytes);
    let mut buf = MERGED.lock().unwrap_or_else(|e| e.into_inner());
    buf.clear();
    buf.resize(max, 0);
    let len = if provisioned {
        match provision::resolve(compiled, record.as_ref(), &mut buf[..resolved]) {
            Ok(len) => len,
            Err(why) => return RuntimeParams::unprovisioned(why),
        }
    } else {
        buf[..compiled.len()].copy_from_slice(compiled);
        compiled.len()
    };
    if n == 0 {
        return RuntimeParams::Merged(buf.as_ptr(), len);
    }
    // Inserted before the basic section's terminator; the terminator and the
    // extended entries after it (certificates, keys, trust bundles) move up
    // whole, so a module with an override keeps its trust anchors.
    let merged =
        params_tlv::merge_overrides(&mut buf, len, mine().map(|o| (o.tag, o.value.as_slice())));
    if merged.dropped != 0 {
        crate::warn!(
            "[params] {} override(s) for module {} do not fit; compiled values stand",
            merged.dropped,
            module_id
        );
    }
    // The Vec's heap block outlives the guard: nothing touches it until the
    // next call, which is the lifetime promised.
    RuntimeParams::Merged(buf.as_ptr(), merged.len)
}

/// Write a store file. The CLI uses this to turn operator intent — an
/// applet's `--grant http=<origins>`, say — into the parameter a module
/// reads at instantiation, without the module learning where it came from.
pub fn write_store(path: &std::path::Path, entries: &[(u8, u8, Vec<u8>)]) -> std::io::Result<()> {
    if entries.len() > MAX_OVERRIDES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "too many overrides",
        ));
    }
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.push(u8::try_from(entries.len()).unwrap_or(0));
    for (module_id, tag, value) in entries {
        if value.len() > MAX_VALUE {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "override value too long",
            ));
        }
        out.push(*module_id);
        out.push(*tag);
        out.push(u8::try_from(value.len()).unwrap_or(0));
        out.extend_from_slice(value);
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, out)
}
