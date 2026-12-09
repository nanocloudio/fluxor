//! Module Table Generation and Packing
//!
//! Creates the flash-resident module table from .fmod files.
//! Also provides ELF parsing to create .fmod files from compiled objects.

use std::path::Path;

use crate::error::{Error, Result};
pub use crate::hash::fnv1a_hash;
use crate::manifest::{self, Manifest};

/// Module table magic: "FXMT" (Fluxor Module Table)
pub const MODULE_TABLE_MAGIC: u32 = 0x544D5846;

/// Module magic: "FXMD" (Fluxor Module)
pub const MODULE_MAGIC: u32 = 0x444D5846;

/// Current table version
pub const TABLE_VERSION: u8 = 1;

/// Maximum modules in one FXMT table. The count byte in the table header is
/// a u8, so the format itself allows 255. The kernel's per-target module-slot
/// ceiling (`MAX_MODULES`, `src/kernel/config.rs`, mirrored by
/// `capacity::kernel_max_modules`) is enforced where the boot blob is built,
/// not here.
pub const MAX_TABLE_MODULES: usize = 128;

/// Module table header size (`fluxor_abi::wire::fmod::table`).
pub const TABLE_HEADER_SIZE: usize = fluxor_abi::wire::fmod::table::HEADER_SIZE;

/// Module table entry size.
pub const ENTRY_SIZE: usize = fluxor_abi::wire::fmod::table::ENTRY_SIZE;

/// Information about a module to embed
#[derive(Debug, Clone)]
pub struct ModuleInfo {
    pub name: String,
    pub name_hash: u32,
    pub module_type: u8,
    /// Module can safely consume from mailbox channels (header flags bit 0)
    pub mailbox_safe: bool,
    /// Module uses buffer_acquire_inplace to modify buffer (header flags bit 1)
    pub in_place_writer: bool,
    /// Module exports module_drain for live reconfigure (header flags bit 3).
    /// Used by `fluxor inspect` for transition-plan display.
    pub drain_capable: bool,
    /// Raw param schema bytes (if module uses define_params! macro)
    pub schema: Option<Vec<u8>>,
    /// Module manifest (always present in ABI v2)
    pub manifest: Manifest,
    pub data: Vec<u8>,
}

impl ModuleInfo {
    /// Bytes of code in the packed module (its header's `code_size`).
    pub fn code_size(&self) -> usize {
        fluxor_abi::wire::fmod::header::Header::read(&self.data).map_or(0, |h| h.code_size as usize)
    }

    /// Load module from .fmod file
    pub fn from_file(path: &Path) -> Result<Self> {
        let data = std::fs::read(path)?;

        if data.len() < MODULE_HEADER_SIZE {
            return Err(Error::Module(format!(
                "Module file too small: {} bytes (need at least {})",
                data.len(),
                MODULE_HEADER_SIZE,
            )));
        }

        let h = fluxor_abi::wire::fmod::header::Header::read(&data)
            .ok_or_else(|| Error::Module("module header truncated".into()))?;
        if h.magic != MODULE_MAGIC {
            return Err(Error::Module(format!(
                "Invalid module magic: 0x{:08x}",
                h.magic
            )));
        }
        use fluxor_abi::wire::fmod::header::flag;
        let name = String::from_utf8_lossy(h.name_bytes()).to_string();
        let module_type = h.module_type;
        let mailbox_safe = h.flags & flag::MAILBOX_SAFE != 0;
        let in_place_writer = h.flags & flag::IN_PLACE_WRITER != 0;
        let drain_capable = h.flags & flag::DRAIN != 0;
        let schema_size = h.schema_size as usize;
        let manifest_size = h.manifest_size as usize;
        let export_table_size = h.export_count as usize * 8;
        let schema_offset =
            MODULE_HEADER_SIZE + h.code_size as usize + h.data_size as usize + export_table_size;

        let schema = if schema_size >= 4 && schema_offset + schema_size <= data.len() {
            Some(data[schema_offset..schema_offset + schema_size].to_vec())
        } else {
            None
        };

        // Read manifest (follows schema). Distinguish "no manifest"
        // (manifest_size == 0, a legitimate bare module) from "manifest
        // declared but overrunning the file" (a corrupt/truncated artifact),
        // which must fail loud rather than silently yield an empty,
        // permission-less manifest to `fluxor inspect` and config validation.
        // Mirrors `cmd_sign`'s "fmod truncated before manifest" rejection.
        let manifest_offset = schema_offset + schema_size;
        let manifest = if manifest_size == 0 {
            Manifest::default()
        } else if manifest_offset + manifest_size <= data.len() {
            Manifest::from_bytes(&data[manifest_offset..manifest_offset + manifest_size])?
        } else {
            return Err(Error::Module(format!(
                "{}: manifest overruns file — header declares manifest_size={manifest_size} \
                 at offset {manifest_offset} but file is only {} bytes",
                name,
                data.len(),
            )));
        };

        let name_hash = fnv1a_hash(name.as_bytes());

        Ok(Self {
            name,
            name_hash,
            module_type,
            mailbox_safe,
            in_place_writer,
            drain_capable,
            schema,
            manifest,
            data,
        })
    }
}

/// Build module table binary from list of modules
pub fn build_module_table(modules: &[ModuleInfo]) -> Result<Vec<u8>> {
    if modules.len() > MAX_TABLE_MODULES {
        return Err(Error::Module(format!(
            "Too many modules: {} > {}",
            modules.len(),
            MAX_TABLE_MODULES
        )));
    }

    // Calculate total size (with 4-byte alignment padding between .fmod entries).
    // ARM Thumb code requires 2-byte aligned addresses; we use 4-byte for safety.
    // Each .fmod's code_base = fmod_start + MODULE_HEADER_SIZE, so if fmod_start is
    // 4-byte aligned, code_base is also 4-byte aligned.
    let entries_size = modules.len() * ENTRY_SIZE;
    let mut data_size: usize = 0;
    let mut offsets = Vec::new();
    let mut data_offset = TABLE_HEADER_SIZE + entries_size;

    for module in modules {
        // Align code start (offset + MODULE_HEADER_SIZE) to page boundary for aarch64 ADRP.
        let code_start = data_offset + MODULE_HEADER_SIZE;
        let aligned_code = (code_start + 4095) & !4095; // round up to page
        let padding = aligned_code - MODULE_HEADER_SIZE - data_offset;
        data_offset += padding;
        data_size += padding;

        offsets.push(data_offset);
        data_offset += module.data.len();
        data_size += module.data.len();
    }

    // The table ends on a page as well: an isolated module's code region is
    // drawn to page alignment, so the bytes after the last module's image
    // must be the table's own pad, not whatever the image places next.
    let total_size = if modules.is_empty() {
        TABLE_HEADER_SIZE
    } else {
        (TABLE_HEADER_SIZE + entries_size + data_size).next_multiple_of(4096)
    };
    let mut result = Vec::with_capacity(total_size);

    // Header (`fluxor_abi::wire::fmod::table`): magic, version, module
    // count, total size, program-section offset (0 until a section is
    // appended).
    result.extend_from_slice(&MODULE_TABLE_MAGIC.to_le_bytes());
    result.extend_from_slice(&u16::from(TABLE_VERSION).to_le_bytes());
    result.extend_from_slice(&(modules.len() as u16).to_le_bytes());
    result.extend_from_slice(&(total_size as u32).to_le_bytes());
    result.extend_from_slice(&0u32.to_le_bytes());

    // Entries: name hash, offset, size.
    for (i, module) in modules.iter().enumerate() {
        result.extend_from_slice(&module.name_hash.to_le_bytes());
        result.extend_from_slice(&(offsets[i] as u32).to_le_bytes());
        result.extend_from_slice(&(module.data.len() as u32).to_le_bytes());
    }

    // Module data (with alignment padding — code must start at page boundary)
    for module in modules.iter() {
        // Pad so that offset + MODULE_HEADER_SIZE is page-aligned
        while !(result.len() + MODULE_HEADER_SIZE).is_multiple_of(4096) {
            result.push(0);
        }
        result.extend_from_slice(&module.data);
    }
    result.resize(total_size, 0);

    assert_eq!(result.len(), total_size);

    Ok(result)
}

/// Layouts the kernel reads, from the SDK through `fluxor-abi`, so the packer writes the
/// one definition the kernel and modules compile against: the program
/// section (`kernel_abi::program`) and the node-image header
/// (`flash_layout::GRAPH_SLOT_*`).
pub mod sdk_layout {
    pub use fluxor_abi::kernel_abi;
    pub use fluxor_abi::platform::rp::flash_layout;
}

use sdk_layout::kernel_abi::program as pg;

/// One program a module instance owns, as the graph declared it.
#[derive(Debug, Clone)]
pub struct ProgramBlob {
    /// FNV-1a of the owning module's type name.
    pub type_hash: u32,
    /// Which instance of that type, counting from 0 in graph order.
    pub ordinal: u8,
    /// Which of the instance's programs (its position in `programs:`).
    pub slot: u8,
    /// FNV-1a of the declared kind, or 0.
    pub kind: u32,
    /// The digest the producer names its format by, or zeros.
    pub format: [u8; 32],
    pub bytes: Vec<u8>,
    /// The module instance that owns it, as the graph names it.
    pub owner: String,
    /// What the graph calls it: its `kind:` (an asset's name) where it has
    /// one, else its file.
    pub label: String,
}

/// The programs a graph's modules own, in graph order.
///
/// A module entry names them with `program:` (one) or `programs:` (a list).
/// Each is a `${file:<path>}` spec, a bare path, or a map
/// `{ file, kind, format }`: `kind` a name hashed into the section, `format`
/// 64 hex digits the producer names its format by. Paths resolve as every
/// other `${file:}` does, from where the build runs. The owner is the
/// module's type (`type:`, or its `name:` when it gives none) and its
/// ordinal among modules of that type in graph order, which is how the
/// kernel finds a caller's programs.
pub fn collect_programs(config: &serde_json::Value) -> Result<Vec<ProgramBlob>> {
    let mut out = Vec::new();
    let Some(mods) = config.get("modules").and_then(|m| m.as_array()) else {
        return Ok(out);
    };
    let mut seen: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for m in mods {
        let Some(name) = m.get("name").and_then(|n| n.as_str()) else {
            continue;
        };
        // The module's type: `type:` when the entry names one (its `name:` is
        // then the instance's), else the name. The kernel records the type.
        let ty = m.get("type").and_then(|t| t.as_str()).unwrap_or(name);
        let ordinal = {
            let c = seen.entry(ty.to_string()).or_insert(0);
            let o = *c;
            *c += 1;
            o
        };
        let list: Vec<&serde_json::Value> = match (m.get("program"), m.get("programs")) {
            (Some(_), Some(_)) => {
                return Err(Error::Config(format!(
                    "module '{name}': name its programs with `program` or `programs`, not both"
                )))
            }
            (Some(p), None) => vec![p],
            (None, Some(serde_json::Value::Array(ps))) => ps.iter().collect(),
            (None, Some(_)) => {
                return Err(Error::Config(format!(
                    "module '{name}': `programs` is a list"
                )))
            }
            (None, None) => continue,
        };
        let Ok(ordinal) = u8::try_from(ordinal) else {
            return Err(Error::Config(format!(
                "module '{name}': more than 256 instances of type '{ty}' before it; \
                 a program's owner is named by a one-byte ordinal"
            )));
        };
        if list.len() > 256 {
            let over = &list[256];
            let label = over
                .get("kind")
                .or_else(|| over.get("file"))
                .and_then(|v| v.as_str())
                .or_else(|| over.as_str())
                .unwrap_or("?");
            return Err(Error::Config(format!(
                "module '{name}': more than 256 programs: '{label}' is program 257"
            )));
        }
        for (slot, spec) in list.into_iter().enumerate() {
            let (path, kind, format) = match spec {
                serde_json::Value::String(s) => (s.clone(), None, None),
                serde_json::Value::Object(o) => (
                    o.get("file")
                        .and_then(|f| f.as_str())
                        .ok_or_else(|| {
                            Error::Config(format!("module '{name}': a program map needs `file`"))
                        })?
                        .to_string(),
                    o.get("kind").and_then(|k| k.as_str()).map(str::to_string),
                    o.get("format").and_then(|f| f.as_str()).map(str::to_string),
                ),
                _ => {
                    return Err(Error::Config(format!(
                        "module '{name}': a program is a path or a map"
                    )))
                }
            };
            let path = crate::trust_anchors::file_source(&path)
                .map(str::to_string)
                .unwrap_or(path);
            let bytes = std::fs::read(&path)
                .map_err(|e| Error::Config(format!("module '{name}': program '{path}': {e}")))?;
            let format = match format {
                Some(hex) => parse_format_digest(&hex).ok_or_else(|| {
                    Error::Config(format!(
                        "module '{name}': program format '{hex}' is not 64 hex digits"
                    ))
                })?,
                None => [0u8; 32],
            };
            out.push(ProgramBlob {
                type_hash: fnv1a_hash(ty.as_bytes()),
                ordinal,
                slot: slot as u8,
                kind: kind.as_deref().map_or(0, |k| fnv1a_hash(k.as_bytes())),
                format,
                bytes,
                owner: name.to_string(),
                label: kind.unwrap_or_else(|| path.clone()),
            });
        }
    }
    Ok(out)
}

/// A program's `format`: 32 bytes as 64 hex digits.
fn parse_format_digest(hex: &str) -> Option<[u8; 32]> {
    let hex = hex.as_bytes();
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        let pair = std::str::from_utf8(&hex[2 * i..2 * i + 2]).ok()?;
        *b = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(out)
}

/// Where a section's programs lie.
struct ProgramLayout {
    /// Indices into the programs, in owner order.
    order: Vec<usize>,
    /// Per program: its offset, and its owner's region offset and length.
    placed: Vec<(usize, usize, usize)>,
    /// The section's length.
    total: usize,
}

/// Lay `programs` out as [`build_program_section`] documents.
fn place_programs(programs: &[ProgramBlob]) -> Result<ProgramLayout> {
    if programs.len() > 255 {
        return Err(Error::Config(format!(
            "more than 255 programs in one graph: '{}' of module '{}' is program {}",
            programs[255].label, programs[255].owner, 256
        )));
    }
    // Entries in owner order, so an owner's programs are contiguous.
    let mut order: Vec<usize> = (0..programs.len()).collect();
    order.sort_by_key(|&i| (programs[i].type_hash, programs[i].ordinal, programs[i].slot));
    let mut data_at = pg::HEADER_LEN + programs.len() * pg::ENTRY_LEN;
    let mut placed = vec![(0usize, 0usize, 0usize); programs.len()]; // offset, region_off, region_len
    let mut k = 0;
    while k < order.len() {
        let owner = (programs[order[k]].type_hash, programs[order[k]].ordinal);
        let start = data_at.next_multiple_of(pg::OWNER_ALIGN);
        let mut at = start;
        let mut j = k;
        while j < order.len() && (programs[order[j]].type_hash, programs[order[j]].ordinal) == owner
        {
            at = at.next_multiple_of(pg::PROGRAM_ALIGN);
            placed[order[j]].0 = at;
            at += programs[order[j]].bytes.len();
            j += 1;
        }
        // A region is never empty, so an MPU can draw it.
        let region_len = (at - start).max(1).next_multiple_of(pg::PROGRAM_ALIGN);
        for &i in &order[k..j] {
            placed[i].1 = start;
            placed[i].2 = region_len;
        }
        data_at = start + region_len;
        k = j;
    }
    let total = data_at.next_multiple_of(pg::OWNER_ALIGN);
    if total > u32::MAX as usize {
        return Err(Error::Config("program section larger than 4 GiB".into()));
    }
    Ok(ProgramLayout {
        order,
        placed,
        total,
    })
}

/// One owner's region of a program section: the span an isolated instance
/// is granted over its programs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramRegion {
    /// The owning module instance, as the graph names it.
    pub owner: String,
    /// The region's offset from the section's start, and its length.
    pub offset: usize,
    pub len: usize,
}

/// Each owner's region in the section [`build_program_section`] packs for
/// `programs`, in section order.
pub fn program_regions(programs: &[ProgramBlob]) -> Result<Vec<ProgramRegion>> {
    if programs.is_empty() {
        return Ok(Vec::new());
    }
    let layout = place_programs(programs)?;
    let mut out: Vec<ProgramRegion> = Vec::new();
    for &i in &layout.order {
        let (_, offset, len) = layout.placed[i];
        if out.last().is_none_or(|r| r.offset != offset) {
            out.push(ProgramRegion {
                owner: programs[i].owner.clone(),
                offset,
                len,
            });
        }
    }
    Ok(out)
}

/// The program section for `programs`, laid out as `kernel_abi::program`
/// documents: the entries in owner order, each owner's programs together in
/// a region that starts on a 4 KiB boundary and is a whole number of 32-byte
/// granules, each program on a 32-byte boundary, and the section a whole
/// number of 4 KiB pages. The kernel refuses a section that is not laid out
/// this way. Empty when there are no programs.
pub fn build_program_section(programs: &[ProgramBlob]) -> Result<Vec<u8>> {
    if programs.is_empty() {
        return Ok(Vec::new());
    }
    let ProgramLayout {
        order,
        placed,
        total,
    } = place_programs(programs)?;
    let mut out = vec![0u8; total];
    out[0..4].copy_from_slice(&pg::SECTION_MAGIC.to_le_bytes());
    out[4] = pg::SECTION_VERSION;
    out[5] = programs.len() as u8;
    out[8..12].copy_from_slice(&(total as u32).to_le_bytes());
    for (n, &i) in order.iter().enumerate() {
        let p = &programs[i];
        let e = pg::HEADER_LEN + n * pg::ENTRY_LEN;
        out[e..e + 4].copy_from_slice(&p.type_hash.to_le_bytes());
        out[e + 4] = p.ordinal;
        out[e + 5] = p.slot;
        out[e + 8..e + 12].copy_from_slice(&p.kind.to_le_bytes());
        out[e + 12..e + 16].copy_from_slice(&(placed[i].0 as u32).to_le_bytes());
        out[e + 16..e + 20].copy_from_slice(&(p.bytes.len() as u32).to_le_bytes());
        out[e + 20..e + 24].copy_from_slice(&(placed[i].1 as u32).to_le_bytes());
        out[e + 24..e + 28].copy_from_slice(&(placed[i].2 as u32).to_le_bytes());
        out[e + 32..e + 64].copy_from_slice(&p.format);
        out[placed[i].0..placed[i].0 + p.bytes.len()].copy_from_slice(&p.bytes);
    }
    Ok(out)
}

/// Byte offset, in the module-table header, of the program section's offset
/// from the table's start (0 = none).
pub const TABLE_PROGRAMS_AT: usize = fluxor_abi::wire::fmod::table::PROGRAM_SECTION_OFFSET;

/// The module table with the graph's program section after it: the
/// section starts on the first 4 KiB boundary at or past the table's end,
/// and the table header names its offset at [`TABLE_PROGRAMS_AT`].
pub fn build_module_table_with_programs(
    modules: &[ModuleInfo],
    programs: &[ProgramBlob],
) -> Result<Vec<u8>> {
    let mut table = build_module_table(modules)?;
    let section = build_program_section(programs)?;
    if section.is_empty() {
        return Ok(table);
    }
    let at = table.len().next_multiple_of(pg::OWNER_ALIGN);
    table.resize(at, 0);
    table[TABLE_PROGRAMS_AT..TABLE_PROGRAMS_AT + 4].copy_from_slice(&(at as u32).to_le_bytes());
    table.extend_from_slice(&section);
    Ok(table)
}

// =============================================================================
// ELF Parsing and Module Packing
// =============================================================================

/// Module header size (must match firmware's `ModuleHeader::SIZE`).
pub use fluxor_abi::wire::fmod::MODULE_HEADER_SIZE;

/// ABI version byte stamped into every packed module header. Sourced
/// from `crate::wire` so the pack tool, the kernel loader, and the
/// SDK agree.
pub use crate::wire::ABI_VERSION;

/// Result of packing a module
#[derive(Debug)]
pub struct PackResult {
    pub name: String,
    pub code_size: usize,
    pub data_size: usize,
    pub exports: Vec<(String, u32, u32)>, // (name, offset, hash)
    pub total_size: usize,
}

/// ELF section info
#[derive(Debug, Default)]
struct ElfSection {
    name: String,
    /// `sh_flags` (`SHF_ALLOC` = 0x2: the section occupies the image).
    flags: u64,
    addr: usize,
    data: Vec<u8>,
    size: usize,
}

/// ELF symbol info
#[derive(Debug)]
struct ElfSymbol {
    name: String,
    value: u32,
    bind: u8,
    sym_type: u8,
    section_idx: u16,
}

/// Parse ELF file (32 or 64-bit) and extract sections and symbols
fn parse_elf(data: &[u8]) -> Result<(Vec<ElfSection>, Vec<ElfSymbol>)> {
    // Verify ELF magic
    if data.len() < 64 || &data[0..4] != b"\x7fELF" {
        return Err(Error::Module("Not a valid ELF file".into()));
    }

    let elf64 = data[4] == 2;
    if data[4] != 1 && data[4] != 2 {
        return Err(Error::Module(
            "Unknown ELF class (expected 32 or 64)".into(),
        ));
    }

    // Little-endian check
    if data[5] != 1 {
        return Err(Error::Module("Only little-endian ELF is supported".into()));
    }

    // Read ELF header fields — offsets differ between ELF32 and ELF64
    let (e_shoff, e_shentsize, e_shnum, e_shstrndx) = if elf64 {
        let off = u64::from_le_bytes(data[40..48].try_into().unwrap()) as usize;
        let ent = u16::from_le_bytes([data[58], data[59]]) as usize;
        let num = u16::from_le_bytes([data[60], data[61]]) as usize;
        let str = u16::from_le_bytes([data[62], data[63]]) as usize;
        (off, ent, num, str)
    } else {
        let off = u32::from_le_bytes([data[32], data[33], data[34], data[35]]) as usize;
        let ent = u16::from_le_bytes([data[46], data[47]]) as usize;
        let num = u16::from_le_bytes([data[48], data[49]]) as usize;
        let str = u16::from_le_bytes([data[50], data[51]]) as usize;
        (off, ent, num, str)
    };

    if e_shoff == 0 || e_shnum == 0 {
        return Err(Error::Module("ELF file has no section headers".into()));
    }

    // Helper: read section header fields (offset, size, addr differ for ELF32/64)
    let sh_offset_size_addr = |sh_off: usize| -> (usize, usize, usize) {
        if elf64 {
            let addr =
                u64::from_le_bytes(data[sh_off + 16..sh_off + 24].try_into().unwrap()) as usize;
            let off =
                u64::from_le_bytes(data[sh_off + 24..sh_off + 32].try_into().unwrap()) as usize;
            let sz =
                u64::from_le_bytes(data[sh_off + 32..sh_off + 40].try_into().unwrap()) as usize;
            (off, sz, addr)
        } else {
            let addr = u32::from_le_bytes([
                data[sh_off + 12],
                data[sh_off + 13],
                data[sh_off + 14],
                data[sh_off + 15],
            ]) as usize;
            let off = u32::from_le_bytes([
                data[sh_off + 16],
                data[sh_off + 17],
                data[sh_off + 18],
                data[sh_off + 19],
            ]) as usize;
            let sz = u32::from_le_bytes([
                data[sh_off + 20],
                data[sh_off + 21],
                data[sh_off + 22],
                data[sh_off + 23],
            ]) as usize;
            (off, sz, addr)
        }
    };

    // First pass: find section header string table
    let shstrtab_hdr_off = e_shoff + e_shstrndx * e_shentsize;
    let (shstrtab_off, shstrtab_size, _) = sh_offset_size_addr(shstrtab_hdr_off);
    let shstrtab = &data[shstrtab_off..shstrtab_off + shstrtab_size];

    // Second pass: read all sections
    let mut sections = Vec::new();
    let mut symtab_idx = None;
    let mut strtab_idx = None;

    for i in 0..e_shnum {
        let sh_off = e_shoff + i * e_shentsize;
        let sh_name_idx = u32::from_le_bytes([
            data[sh_off],
            data[sh_off + 1],
            data[sh_off + 2],
            data[sh_off + 3],
        ]) as usize;
        let sh_type = u32::from_le_bytes([
            data[sh_off + 4],
            data[sh_off + 5],
            data[sh_off + 6],
            data[sh_off + 7],
        ]);
        let (sh_offset, sh_size, sh_addr) = sh_offset_size_addr(sh_off);
        let sh_flags = if elf64 {
            u64::from_le_bytes(data[sh_off + 8..sh_off + 16].try_into().unwrap())
        } else {
            u64::from(u32::from_le_bytes([
                data[sh_off + 8],
                data[sh_off + 9],
                data[sh_off + 10],
                data[sh_off + 11],
            ]))
        };

        // Get section name
        let name_end = shstrtab[sh_name_idx..]
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(0);
        let name =
            String::from_utf8_lossy(&shstrtab[sh_name_idx..sh_name_idx + name_end]).to_string();

        // Track symtab and strtab indices
        if sh_type == 2 {
            // SHT_SYMTAB
            symtab_idx = Some(sections.len());
        }
        if name == ".strtab" {
            strtab_idx = Some(sections.len());
        }

        // Extract section data (skip NOBITS sections like .bss)
        let section_data = if sh_type != 8 && sh_size > 0 && sh_offset + sh_size <= data.len() {
            data[sh_offset..sh_offset + sh_size].to_vec()
        } else {
            Vec::new()
        };

        sections.push(ElfSection {
            name,
            flags: sh_flags,
            addr: sh_addr,
            data: section_data,
            size: sh_size,
        });
    }

    // Parse symbols if we have both symtab and strtab
    let mut symbols = Vec::new();
    if let (Some(symtab_i), Some(strtab_i)) = (symtab_idx, strtab_idx) {
        let symtab = &sections[symtab_i].data;
        let strtab = &sections[strtab_i].data;

        // ELF32 symbol: 16 bytes. ELF64 symbol: 24 bytes.
        let sym_size = if elf64 { 24 } else { 16 };
        for i in (0..symtab.len()).step_by(sym_size) {
            if i + sym_size > symtab.len() {
                break;
            }

            let (st_name, st_value, st_info, st_shndx) = if elf64 {
                // ELF64: name(4), info(1), other(1), shndx(2), value(8), size(8)
                let name = u32::from_le_bytes(symtab[i..i + 4].try_into().unwrap()) as usize;
                let info = symtab[i + 4];
                let shndx = u16::from_le_bytes([symtab[i + 6], symtab[i + 7]]);
                let value = u64::from_le_bytes(symtab[i + 8..i + 16].try_into().unwrap()) as u32;
                (name, value, info, shndx)
            } else {
                // ELF32: name(4), value(4), size(4), info(1), other(1), shndx(2)
                let name = u32::from_le_bytes(symtab[i..i + 4].try_into().unwrap()) as usize;
                let value = u32::from_le_bytes(symtab[i + 4..i + 8].try_into().unwrap());
                let info = symtab[i + 12];
                let shndx = u16::from_le_bytes([symtab[i + 14], symtab[i + 15]]);
                (name, value, info, shndx)
            };

            // Get symbol name
            if st_name < strtab.len() {
                let name_end = strtab[st_name..].iter().position(|&b| b == 0).unwrap_or(0);
                let name =
                    String::from_utf8_lossy(&strtab[st_name..st_name + name_end]).to_string();

                symbols.push(ElfSymbol {
                    name,
                    value: st_value,
                    bind: st_info >> 4,
                    sym_type: st_info & 0xf,
                    section_idx: st_shndx,
                });
            }
        }
    }

    Ok((sections, symbols))
}

/// The ABI surface a project pins, found by walking up from the ELF, with
/// whether that project OWNS the ABI source (`crates/fluxor-abi/`) or consumes
/// a synced copy of it (`target/fluxor/fluxor-abi/`) — the two are told
/// apart because they are put right by different commands. `None` when
/// neither pin is found or it does not parse.
fn project_sdk_pin(elf: &Path) -> Option<([u8; 32], bool)> {
    let mut dir = elf.parent();
    while let Some(d) = dir {
        for (rel, owns_sdk) in [
            ("target/fluxor/fluxor-abi/src/abi_surface/srcpin.rs", false),
            ("crates/fluxor-abi/src/abi_surface/srcpin.rs", true),
        ] {
            let pin = d.join(rel);
            if !pin.is_file() {
                continue;
            }
            let text = std::fs::read_to_string(&pin).ok()?;
            // The generated const is a bracketed list of `0x..` bytes;
            // parse the first 32 after the declaration. Anchored on the
            // declaration rather than the bare name so a doc comment that
            // mentions the const is not mistaken for it.
            let at = text.find("ABI_SURFACE_DIGEST: [u8; 32] = [")?;
            let bytes: Vec<u8> = text[at..]
                .split(|c: char| !c.is_ascii_hexdigit() && c != 'x')
                .filter_map(|tok| tok.strip_prefix("0x"))
                .filter_map(|h| u8::from_str_radix(h, 16).ok())
                .take(32)
                .collect();
            let digest: [u8; 32] = bytes.try_into().ok()?;
            return Some((digest, owns_sdk));
        }
        dir = d.parent();
    }
    None
}

/// What to actually DO about a module whose embedded surface is not the one
/// this tool carries. Rebuilding from source is the answer only when the
/// project's SDK already pins the tool's surface; otherwise the project's
/// pin says which of the two is behind, and a rebuild would reproduce the
/// same digest and the same refusal.
fn abi_surface_advice(elf: &Path, embedded: &[u8; 32], current: &[u8; 32]) -> &'static str {
    const REBUILD: &str = "rebuild it from source with `fluxor modules build`";
    let Some((pin, owns_sdk)) = project_sdk_pin(elf) else {
        return REBUILD;
    };
    if &pin == current {
        REBUILD
    } else if &pin == embedded && owns_sdk {
        "this tool is behind the SDK source it is built from — run `make` \
         (`fluxor build`) in that tree, which rebuilds the CLI from it, and pack again"
    } else if &pin == embedded {
        "this tool is behind the project's SDK copy — update it with \
         `fluxor update` and pack again"
    } else if owns_sdk {
        "the SDK source pins neither digest — run `make` (`fluxor build`) in \
         that tree, which regenerates the pin and rebuilds"
    } else {
        "the project's SDK copy is behind this tool — run `fluxor sync` (or \
         `fluxor workspace publish` from the root) and then rebuild"
    }
}

/// Read the compile-time ABI-surface attestation embedded by the SDK
/// (`runtime.rs` `FLUXOR_ABI_SURFACE`, a 32-byte `.rodata` static). Returns
/// `None` when the symbol is absent (an ELF not linked against the SDK runtime).
fn read_embedded_abi_surface(sections: &[ElfSection], symbols: &[ElfSymbol]) -> Option<[u8; 32]> {
    // Substring match: the symbol is mangled (per-crate) to avoid host-link
    // collisions when several modules link together (harness), so the exact
    // name varies but always contains the identifier.
    let sym = symbols
        .iter()
        .find(|s| s.name.contains("FLUXOR_ABI_SURFACE"))?;
    let sec = sections.get(sym.section_idx as usize)?;
    let start = (sym.value as usize).checked_sub(sec.addr)?;
    let bytes = sec.data.get(start..start + 32)?;
    let mut out = [0u8; 32];
    out.copy_from_slice(bytes);
    Some(out)
}

/// Read the module's resident state size out of the ELF, as data.
///
/// Emitted by the SDK's `module_facts!` macro
/// (`crates/fluxor-rt/src/state.rs`) as a `#[used] static u32` carrying the same
/// `size_of::<ModuleState>()` an instance needs.
/// Reading it here is what lets the composer sum a graph's state arena demand
/// before a device tries to load it, instead of taking a hand-typed number.
///
/// `None` for a module that has not adopted the macro — recorded as "unknown"
/// rather than guessed, so the gap is a measured number. Same mangled-symbol
/// substring match as `read_embedded_abi_surface`, and for the same reason.
fn read_embedded_state_bytes(sections: &[ElfSection], symbols: &[ElfSymbol]) -> Option<u32> {
    let sym = symbols
        .iter()
        .find(|s| s.name.contains("FLUXOR_MODULE_STATE_BYTES"))?;
    let sec = sections.get(sym.section_idx as usize)?;
    let start = (sym.value as usize).checked_sub(sec.addr)?;
    let bytes = sec.data.get(start..start + 4)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// Read the module's declared worst-case stack depth out of the ELF, as data.
///
/// Emitted by the SDK's `module_facts!`'s `stack:` macro
/// (`crates/fluxor-rt/src/state.rs`). `None` for a module that has not
/// declared; the composer decides per target what an undeclared depth means.
fn read_embedded_stack_bytes(sections: &[ElfSection], symbols: &[ElfSymbol]) -> Option<u32> {
    let sym = symbols
        .iter()
        .find(|s| s.name.contains("FLUXOR_MODULE_STACK_BYTES"))?;
    let sec = sections.get(sym.section_idx as usize)?;
    let start = (sym.value as usize).checked_sub(sec.addr)?;
    let bytes = sec.data.get(start..start + 4)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// Read the module's declared heap arena out of the ELF, as data (the SDK's
/// `module_facts!`'s `arena:`). `None` for a module that has not declared.
fn read_embedded_arena_bytes(sections: &[ElfSection], symbols: &[ElfSymbol]) -> Option<u32> {
    let sym = symbols
        .iter()
        .find(|s| s.name.contains("FLUXOR_MODULE_ARENA_BYTES"))?;
    let sec = sections.get(sym.section_idx as usize)?;
    let start = (sym.value as usize).checked_sub(sec.addr)?;
    let bytes = sec.data.get(start..start + 4)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// Read the module's port record bounds out of the ELF, as data
/// (`module_facts!`'s `records:`): `(direction, index, bytes)` per entry.
/// `None` for a module that declares none.
fn read_embedded_records(
    sections: &[ElfSection],
    symbols: &[ElfSymbol],
) -> Option<Vec<(u8, u8, u32)>> {
    let sym = symbols
        .iter()
        .find(|s| s.name.contains("FLUXOR_MODULE_RECORDS"))?;
    let sec = sections.get(sym.section_idx as usize)?;
    let start = (sym.value as usize).checked_sub(sec.addr)?;
    let word = |i: usize| -> Option<u32> {
        let b = sec.data.get(start + 4 * i..start + 4 * i + 4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let n = word(0)? as usize;
    let mut out = Vec::with_capacity(n);
    for k in 0..n {
        let key = word(1 + 2 * k)?;
        out.push(((key >> 8) as u8, key as u8, word(2 + 2 * k)?));
    }
    Some(out)
}

/// Hold a module's stated record bounds (`module_facts!`'s `records:`) and
/// its manifest's port figures (`max_record` on an output, `accepts_record`
/// on an input) equal: every entry names a port whose manifest states the
/// same figure, and every `NetProto` port has an entry. The code sizes its
/// frames and scratch from the one, the composer checks edges against the
/// other, so a drift between them is a frame one side cannot handle.
fn check_record_bounds(
    name: &str,
    manifest: &Manifest,
    stated: Option<&[(u8, u8, u32)]>,
) -> Result<()> {
    let stated = stated.unwrap_or(&[]);
    let figure = |p: &crate::manifest::PortSpec| {
        if p.direction == 1 {
            ("max_record", p.max_record)
        } else {
            ("accepts_record", p.accepts_record)
        }
    };
    for &(dir, index, bytes) in stated {
        let Some(port) = manifest.find_port_spec(dir, index) else {
            return Err(Error::Module(format!(
                "{name}: `module_facts!` states a record bound for {} port {index}, which \
                 its manifest does not declare",
                ["input", "output", "control"]
                    .get(dir as usize)
                    .unwrap_or(&"input")
            )));
        };
        let (key, declared) = figure(port);
        if declared != bytes {
            return Err(Error::Module(format!(
                "{name}: port `{}` declares `{key} = {declared}` but `module_facts!` states \
                 {bytes} B for this build — make them the same figure",
                port.name.as_deref().unwrap_or("?")
            )));
        }
    }
    for port in &manifest.ports {
        if crate::manifest::CONTENT_TYPES.get(port.content_type as usize) != Some(&"NetProto") {
            continue;
        }
        let dir = port.direction;
        if !stated.iter().any(|&(d, i, _)| d == dir && i == port.index) {
            let (key, _) = figure(port);
            return Err(Error::Module(format!(
                "{name}: NetProto port `{}` has no record bound in `module_facts!` — add \
                 `{} {} NAME = <{key}>` to its `records:`",
                port.name.as_deref().unwrap_or("?"),
                ["in", "out", "ctrl"].get(dir as usize).unwrap_or(&"in"),
                port.index
            )));
        }
    }
    Ok(())
}

/// A `[capacities] heap_from_params` rule's `base` — or a `heap_per_demand`
/// or `heap_per_param` rule's, for a type with no `heap_from_params` rule —
/// is the module type's default heap cap, which the composer grows from. It
/// is a copy of a figure the module computes, so `pack` holds the two equal
/// for the very build it packs — this ABI, this variant: the module must declare its arena
/// (`module_facts!`'s `arena:`) and the manifest's `base`, resolved for
/// both, must be that figure. A drifted `base` would size every derived cap
/// wrong, too small (the module refuses its params) or too large (the
/// ledger charges what is never used).
fn check_heap_rule_base(
    input: &Path,
    manifest: &Manifest,
    declared_arena: Option<u32>,
    abi: Option<&str>,
    variant: Option<&str>,
) -> Result<()> {
    // `heap_per_demand` states its own `base` only when the type has no heap
    // rule; either way one `base` is the figure the composer grows from.
    let (key, base) = match (
        manifest.heap_from_params.as_ref(),
        manifest.heap_per_demand.as_ref().and_then(|r| r.base),
        manifest.heap_per_param.as_ref().and_then(|r| r.base),
    ) {
        (Some(rule), ..) => ("heap_from_params", rule.base),
        (None, Some(base), _) => ("heap_per_demand", base),
        (None, None, Some(base)) => ("heap_per_param", base),
        (None, None, None) => return Ok(()),
    };
    let build = format!(
        "{} / variant {}",
        abi.unwrap_or("<no abi>"),
        variant.unwrap_or("<default>")
    );
    match declared_arena {
        Some(bytes) if bytes == base => Ok(()),
        Some(bytes) => Err(Error::Module(format!(
            "{}: `[capacities] {key}.base` is {base} B for {build}, but this build \
             declares a {bytes} B arena — set `base` to {bytes} for this ABI and variant",
            input.display(),
        ))),
        None => Err(Error::Module(format!(
            "{}: declares `[capacities] {key}` but no arena \
             (`module_facts!`'s `arena:`), so its `base` cannot be checked against \
             the build ({build})",
            input.display()
        ))),
    }
}

/// `(tag, type id, name, default)` of each param a `define_params!` schema
/// (`fluxor_abi::wire::param_schema`) declares.
pub(crate) fn schema_params(schema: &[u8]) -> Vec<(u8, u8, String, u32)> {
    let mut out = Vec::new();
    fluxor_abi::wire::param_schema::for_each_param(schema, |p| {
        out.push((
            p.tag,
            p.ptype,
            String::from_utf8_lossy(p.name).into_owned(),
            p.default,
        ));
    });
    out
}

/// `[capacities] heap_cap` against the arena the build just read: the cap is
/// room above the declared arena, so a type without one has nothing to grow
/// from, and a cap at or below it would leave nothing to grow into (below
/// it, the instance's cap would shrink the working set the kernel commits).
fn check_heap_cap(name: &str, m: &Manifest) -> Result<()> {
    let Some(&cap) = m.capacities.get(manifest::HEAP_CAP_KEY) else {
        return Ok(());
    };
    let key = manifest::HEAP_CAP_KEY;
    if m.arena_bytes == 0 {
        return Err(Error::Module(format!(
            "{name}: `[capacities] {key} = {cap}` but the module declares no arena \
             (`module_facts!` `arena:`); declare the working set there, and the cap above it"
        )));
    }
    if cap <= m.arena_bytes {
        return Err(Error::Module(format!(
            "{name}: `[capacities] {key} = {cap}` is not above the module's declared arena of \
             {} B (`module_facts!` `arena:`); the cap is the room the heap grows into above \
             that working set. Raise it, or drop it to keep the declared arena as the cap",
            m.arena_bytes
        )));
    }
    Ok(())
}

/// The `[capacities]` rules that read an instance's params TLV name params
/// by tag, and a tag no param carries counts as nothing: a heap sized as if
/// the params were empty, a demand of zero. So `pack` holds each rule's tags
/// to the module's own param schema (`define_params!`): every
/// `heap_from_params` tag is a param, and every `demand_from_params` tag a
/// string param (`str` or `str_chunked`), whose value the rule splits into
/// entries, or an integer param (`u8`, `u16`, `u32`), whose value it counts.
fn check_param_rule_tags(input: &Path, manifest: &Manifest, schema: &[u8]) -> Result<()> {
    // One tag, one param, before any rule reads the schema: both params
    // would be packed under the tag and read as the first. The SDK macro
    // refuses this at compile time; a hand-built schema is refused here.
    let params = schema_params(schema);
    if let Some((tag, first, second)) = params.iter().enumerate().find_map(|(i, a)| {
        params[..i]
            .iter()
            .find(|b| b.0 == a.0)
            .map(|b| (a.0, b.2.as_str(), a.2.as_str()))
    }) {
        return Err(Error::Module(format!(
            "{}: params `{first}` and `{second}` share tag {tag} in the module's \
             `define_params!` schema — give each param its own tag",
            input.display()
        )));
    }
    // A per-param heap rule counts integer params by value, and restates
    // each one's schema default — the count of an instance that leaves it
    // unset.
    let wired_terms = manifest.heap_when_wired.iter().flat_map(|r| &r.params);
    for term in manifest
        .heap_per_param
        .iter()
        .flat_map(|r| &r.params)
        .chain(wired_terms)
    {
        match params.iter().find(|p| p.0 == term.tag) {
            // `schema::ParamType` ids: 0 `u8`, 1 `u16`, 2 `u32`.
            Some((_, 0..=2, name, default)) if *default != term.default => {
                return Err(Error::Module(format!(
                    "{}: `[capacities] heap_per_param` counts param '{name}' (tag {}) with \
                     `default = {}`, but it defaults to {default} in the module's \
                     `define_params!` schema — set `default` to {default}",
                    input.display(),
                    term.tag,
                    term.default
                )));
            }
            Some((_, 0..=2, ..)) => {}
            found => {
                let found = match found {
                    Some((_, _, name, _)) => format!("param '{name}', not an integer"),
                    None => "no param in the module's `define_params!` schema".to_string(),
                };
                return Err(Error::Module(format!(
                    "{}: `[capacities] heap_per_param` counts params tag {}, which is {found}; \
                     each term must name a `u8`, `u16` or `u32` param, whose value is the count",
                    input.display(),
                    term.tag
                )));
            }
        }
    }
    let rules: Vec<(&str, &[u8], bool)> = manifest
        .heap_from_params
        .as_ref()
        .map(|r| ("heap_from_params", r.tags.as_slice(), false))
        .into_iter()
        .chain(
            manifest
                .demand_from_params
                .iter()
                .map(|r| ("demand_from_params", r.tags.as_slice(), true)),
        )
        .collect();
    if rules.is_empty() {
        return Ok(());
    }
    for (key, tags, strings) in rules {
        for &tag in tags {
            let param = params.iter().find(|p| p.0 == tag);
            // `schema::ParamType` ids: 0 `u8`, 1 `u16`, 2 `u32`, 3 `str`,
            // 6 `str_chunked`.
            if param.is_some_and(|p| !strings || matches!(p.1, 0..=3 | 6)) {
                continue;
            }
            let found = match param {
                Some((_, _, name, _)) => format!("param '{name}', neither a string nor an integer"),
                None => "no param in the module's `define_params!` schema".to_string(),
            };
            let want = if strings {
                "a `str` or `str_chunked` param, whose entries it counts, or a `u8`, `u16` or \
                 `u32` param, whose value it counts"
            } else {
                "a param the module declares"
            };
            return Err(Error::Module(format!(
                "{}: `[capacities] {key}` counts params tag {tag}, which is {found}; each tag \
                 must name {want} — correct `tags` to the module's own",
                input.display()
            )));
        }
    }
    Ok(())
}

/// A param-bound fact names an integer param of the module's own schema
/// (`define_params!`), and a numeric fact named like one binds it
/// (`manifest::check_fact_params`).
fn check_schema_fact_params(input: &Path, manifest: &Manifest, schema: &[u8]) -> Result<()> {
    let params = schema_params(schema);
    // `schema::ParamType` ids: 0 `u8`, 1 `u16`, 2 `u32`.
    let named: Vec<(&str, bool)> = params
        .iter()
        .map(|(_, ty, name, _)| (name.as_str(), *ty <= 2))
        .collect();
    manifest::check_fact_params(manifest, &named)
        .and_then(|()| check_set_fact_enums(manifest, schema))
        .map_err(|e| Error::Module(format!("{}: {e}", input.display())))
}

/// A set fact bound to a param (`formats = { param = "format" }`) takes the
/// enum name of the instance's value, so the param is an enum and each of
/// its names is a value the fact admits.
fn check_set_fact_enums(manifest: &Manifest, schema: &[u8]) -> Result<()> {
    use fluxor_contracts::vocabulary::{fact_rule, facts_for, surface_capability, FactRule};
    let mut enums: Vec<(String, Vec<String>)> = Vec::new();
    fluxor_abi::wire::param_schema::for_each_param(schema, |p| {
        let mut names = Vec::new();
        p.for_each_enum(|n, _| names.push(String::from_utf8_lossy(n).into_owned()));
        enums.push((String::from_utf8_lossy(p.name).into_owned(), names));
    });
    for port in &manifest.ports {
        let Some(schema) = crate::manifest::CONTENT_TYPES
            .get(usize::from(port.content_type))
            .and_then(|ct| surface_capability(ct))
            .and_then(facts_for)
        else {
            continue;
        };
        let name = port.name.as_deref().unwrap_or("<unnamed>");
        for (fact, param) in &port.fact_params {
            let Some(&(_, admitted)) = schema.iter().find(|(n, _)| n == fact) else {
                continue;
            };
            if fact_rule(fact, admitted) != FactRule::Subset {
                continue;
            }
            let names = enums
                .iter()
                .find(|(n, _)| n == param)
                .map(|(_, e)| e.as_slice())
                .unwrap_or_default();
            if names.is_empty() {
                return Err(Error::Module(format!(
                    "port `{name}`: set fact `{fact}` is bound to param `{param}`, which has no \
                     enum names; a set fact takes the name of the param's value"
                )));
            }
            if let Some(bad) = names.iter().find(|n| !admitted.contains(&n.as_str())) {
                return Err(Error::Module(format!(
                    "port `{name}`: param `{param}`'s value `{bad}` is not admitted for fact \
                     `{fact}`. Expected one of: {}.",
                    admitted.join(", ")
                )));
            }
        }
    }
    Ok(())
}

/// A `[[resources]]` claim's `selector_param` or `selector_table` names the
/// param whose value the composer reads as the volume, or the table of
/// volumes, the claim reaches. A name the module's schema (`define_params!`)
/// does not declare as a `str` param reads as absent in every graph — the
/// default provider, or no volume at all, whatever the module does at
/// runtime — so `pack` refuses it, naming the claim and the params the
/// schema does declare.
///
/// Each `active_when_params` name is held to the same rule: a name the schema
/// does not declare as a `str` param is never set in any graph, so the claim
/// would read as unexercised everywhere and pass every provider check
/// unexamined.
fn check_claim_selector_params(input: &Path, manifest: &Manifest, schema: &[u8]) -> Result<()> {
    let params = schema_params(schema);
    for claim in &manifest.resources {
        let selector = match &claim.selector {
            manifest::ClaimSelector::Param(name) => Some(("selector_param", name)),
            manifest::ClaimSelector::Table(name) => Some(("selector_table", name)),
            _ => None,
        };
        let named = selector.into_iter().chain(
            claim
                .active_when_params
                .iter()
                .map(|n| ("active_when_params", n)),
        );
        for (key, name) in named {
            check_claim_param(input, claim, &params, key, name)?;
        }
    }
    Ok(())
}

/// One claim key naming one param: it must be a `str` param of the schema.
fn check_claim_param(
    input: &Path,
    claim: &manifest::ResourceClaim,
    params: &[(u8, u8, String, u32)],
    key: &str,
    name: &str,
) -> Result<()> {
    // `schema::ParamType` id 3: `str`, whose default is the empty string.
    if params.iter().any(|p| p.2 == name && p.1 == 3) {
        return Ok(());
    }
    let strs = params
        .iter()
        .filter(|p| p.1 == 3)
        .map(|p| format!("`{}`", p.2))
        .collect::<Vec<_>>();
    let found = match params.iter().find(|p| p.2 == name) {
        Some(_) => format!("`{name}` is not a `str` param"),
        None => format!("the module's `define_params!` schema has no param `{name}`"),
    };
    let what = if key == "active_when_params" {
        "names a param whose value exercises the claim"
    } else {
        "names the param that says which volume the claim reaches"
    };
    Err(Error::Module(format!(
        "{}: the `{}` claim's `{key} = \"{name}\"` {what}, but {found}; name one of the \
         module's `str` params ({})",
        input.display(),
        manifest::contract_name_to_str(claim.device_class),
        if strs.is_empty() {
            "it has none".to_string()
        } else {
            strs.join(", ")
        }
    )))
}

/// The output sections a module image carries: code and read-only data (laid
/// out as linked), the data section after them, and the parameter schema.
const CARRIED_SECTIONS: &[&str] = &[".text", ".rodata", ".data", ".param_schema"];

/// Refuse a linked module that holds an allocated section the image does not
/// carry. Code that reaches such a section — a `.got` above all, which holds
/// link-time addresses and is what a `pub static` read under a `lib` build
/// produced — reads whatever lies past the image's code at run time. The
/// object-level check in `modules build` names the symbol; this is the
/// backstop for an ELF linked by any other route or script.
fn refuse_uncarried_sections(input: &Path, sections: &[ElfSection]) -> Result<()> {
    const SHF_ALLOC: u64 = 0x2;
    let stray: Vec<&str> = sections
        .iter()
        .filter(|s| s.flags & SHF_ALLOC != 0 && s.size > 0)
        .map(|s| s.name.as_str())
        .filter(|n| !CARRIED_SECTIONS.contains(n))
        .collect();
    if stray.is_empty() {
        return Ok(());
    }
    Err(Error::Module(format!(
        "{}: linked module holds {} outside the image it packs into ({}), so \
         code that reaches it reads a wrong address at run time — a `.got` \
         means data reached through a GOT entry; see \
         docs/architecture/module_architecture.md, \"Position-independent data\"",
        input.display(),
        stray.join(", "),
        CARRIED_SECTIONS.join(", "),
    )))
}

/// Find a section by name
fn find_section<'a>(sections: &'a [ElfSection], name: &str) -> Option<&'a ElfSection> {
    sections.iter().find(|s| s.name == name)
}

/// Write a fully-formed artifact to `output` atomically: write a sibling
/// temp file, then `rename` it over the target. `rename(2)` is atomic within a
/// filesystem, so an interrupted or killed build (Ctrl-C, OOM, kill) can never
/// leave a truncated or 0-byte `.fmod` behind — the previous complete file
/// survives, or nothing is written. This matters because downstream workspace
/// members *symlink* to these artifacts (`fluxor sync`), so a partially-written
/// file would be observed as a corrupt/empty module across every consumer. (A
/// plain `std::fs::write` truncates the target to 0 bytes before writing —
/// exactly the window this closes.)
fn write_atomic(output: &Path, data: &[u8]) -> std::io::Result<()> {
    // Same-directory temp keeps the rename on one filesystem (a cross-fs rename
    // is not atomic). The `.tmp` sibling is never matched by `*.fmod` scans.
    let mut tmp = output.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = std::path::PathBuf::from(tmp);
    std::fs::write(&tmp, data)?;
    // Read back what actually landed, before publishing it. A writer that
    // reports success while leaving a short or empty artefact is the worst
    // failure this path has: the build prints `failed 0`, the artefact is
    // corrupt, and the damage surfaces later — in another repo, as a load
    // error, with nothing pointing back here. Verify at the point of
    // production so it cannot be reported as built.
    verify_written(&tmp, data.len())?;
    std::fs::rename(&tmp, output)?;
    // And again after the rename: this is the file consumers symlink to, so
    // confirm the published artefact is the one just verified.
    verify_written(output, data.len())
}

/// Fail unless `path` is exactly `expected` bytes on disk. On mismatch the
/// file is removed rather than left behind: a short artefact that survives
/// would be picked up by the next consumer, whereas a missing one is rebuilt.
fn verify_written(path: &Path, expected: usize) -> std::io::Result<()> {
    let landed = std::fs::metadata(path)?.len();
    if landed as usize == expected {
        return Ok(());
    }
    let _ = std::fs::remove_file(path);
    Err(std::io::Error::other(format!(
        "{}: wrote {expected} bytes but {landed} landed on disk — the artefact \
         was truncated or replaced while being written",
        path.display(),
    )))
}

/// What the build knows about an artefact beyond its ELF.
#[derive(Debug, Default, Clone, Copy)]
pub struct PackContext<'a> {
    /// The module ABI the module was built for, when the build knows it.
    pub abi: Option<&'a str>,
    /// The variant this artefact is, if it is one.
    pub variant: Option<&'a str>,
    /// Worst-case stack depth the build measured from the call graph.
    pub measured_stack: Option<u32>,
}

/// Pack ELF object into .fmod format (ABI v2 with manifest)
pub fn pack_fmod(
    input: &Path,
    output: &Path,
    name: &str,
    module_type: u8,
    manifest_path: Option<&Path>,
    ctx: PackContext<'_>,
) -> Result<PackResult> {
    let PackContext {
        abi: target_abi,
        variant,
        measured_stack,
    } = ctx;
    let elf_data = std::fs::read(input)?;
    let (sections, symbols) = parse_elf(&elf_data)?;
    refuse_uncarried_sections(input, &sections)?;

    // Extract section data
    let text_section = find_section(&sections, ".text");
    let rodata_section = find_section(&sections, ".rodata");
    let text_data = text_section.map(|s| &s.data[..]).unwrap_or(&[]);
    let rodata_data = rodata_section.map(|s| &s.data[..]).unwrap_or(&[]);
    let text_addr = text_section.map(|s| s.addr).unwrap_or(0);
    let rodata_addr = rodata_section.map(|s| s.addr).unwrap_or(0);
    let data_data = find_section(&sections, ".data")
        .map(|s| &s.data[..])
        .unwrap_or(&[]);

    // The param schema (`define_params!`), exactly as long as its own
    // header and entries say; a section that is not one is refused.
    let schema_data: &[u8] = match find_section(&sections, ".param_schema") {
        Some(sec) if !sec.data.is_empty() => {
            let len = fluxor_abi::wire::param_schema::schema_len(&sec.data).ok_or_else(|| {
                Error::Module(format!(
                    "{}: its `.param_schema` section is not a param schema",
                    input.display()
                ))
            })?;
            // The linker pads the section to its output alignment, with
            // zeros; anything else past the schema is not the schema's.
            if sec.data[len..].iter().any(|&b| b != 0) {
                return Err(Error::Module(format!(
                    "{}: its `.param_schema` section holds {} bytes past its schema",
                    input.display(),
                    sec.data.len() - len
                )));
            }
            &sec.data[..len]
        }
        _ => &[],
    };

    // Combine code sections (text + rodata), preserving ELF layout.
    // ADRP on aarch64 uses PC-relative page addressing — the relative offset between
    // .text and .rodata must match the linker's placement exactly.
    let code_data = if !rodata_data.is_empty() && rodata_addr > text_addr {
        let gap = rodata_addr - text_addr;
        let mut v = Vec::with_capacity(gap + rodata_data.len());
        v.extend_from_slice(text_data);
        v.resize(gap, 0); // pad to preserve rodata offset
        v.extend_from_slice(rodata_data);
        v
    } else {
        let mut v = Vec::with_capacity(text_data.len() + rodata_data.len());
        v.extend_from_slice(text_data);
        v.extend_from_slice(rodata_data);
        v
    };

    let code_size = code_data.len();
    let data_size = data_data.len();

    // Find module_init offset
    // Build export table: the module's entry points, the registry's list,
    // which the kernel's export-hash table is generated from too. Every
    // other fact about the module is in its manifest.
    let export_names = fluxor_abi::registry::entry_point::NAMES;

    let mut exports: Vec<(String, u32, u32)> = Vec::new();
    for sym in &symbols {
        // STB_GLOBAL = 1, STT_FUNC = 2
        if sym.bind == 1 && sym.sym_type == 2 && export_names.contains(&sym.name.as_str()) {
            let hash = fnv1a_hash(sym.name.as_bytes());
            exports.push((sym.name.clone(), sym.value, hash));
        }
    }

    // Load or create manifest
    let mut module_manifest = if let Some(mp) = manifest_path {
        Manifest::from_toml_for_target(mp, target_abi)?
    } else {
        // Auto-detect: look for manifest.toml next to the input ELF
        let auto_path = input
            .parent()
            .unwrap_or(Path::new("."))
            .join("manifest.toml");
        if auto_path.exists() {
            Manifest::from_toml_for_target(&auto_path, target_abi)?
        } else {
            Manifest::default()
        }
    };

    // Variant specialization: the manifest this
    // fmod embeds is the VARIANT's manifest — omitted ports filtered
    // out, retained ports keeping their indices — so the artifact's
    // advertised port surface matches what was actually compiled in.
    if let Some(v) = variant {
        module_manifest.apply_variant(v)?;
    }
    check_heap_rule_base(
        input,
        &module_manifest,
        read_embedded_arena_bytes(&sections, &symbols),
        target_abi,
        variant,
    )?;
    check_param_rule_tags(input, &module_manifest, schema_data)?;
    check_claim_selector_params(input, &module_manifest, schema_data)?;
    check_schema_fact_params(input, &module_manifest, schema_data)?;

    // Compute integrity hash over code + data sections (use code_data which preserves layout)
    module_manifest.integrity_hash = Some(manifest::compute_integrity(&code_data, data_data));
    // ABI-surface attestation: take the digest the compiler embedded in the
    // ELF and require it to equal this packer's surface. Copying the embedded
    // value (rather than stamping the packer's own) is what attests
    // compilation provenance — an ELF built against a different surface, e.g.
    // a stale object repacked under current tools, is rejected here.
    let current_surface = crate::hash::abi_surface_digest();
    match read_embedded_abi_surface(&sections, &symbols) {
        Some(embedded) if embedded == current_surface => {
            module_manifest.abi_surface = Some(embedded);
        }
        Some(embedded) => {
            // Which side is behind decides the advice. Telling a caller to
            // rebuild when the SDK or the tool is the stale one sends them
            // round a loop that cannot converge: the rebuild reproduces the
            // same digest and the same refusal.
            let hint = abi_surface_advice(input, &embedded, &current_surface);
            return Err(Error::Module(format!(
                "{}: compiled against a different ABI surface (module embeds {}, \
                 current is {}) — {}",
                input.display(),
                crate::hash::hex(&embedded[..6]),
                crate::hash::hex(&current_surface[..6]),
                hint,
            )));
        }
        None => {
            return Err(Error::Module(format!(
                "{}: no embedded ABI-surface attestation — rebuild it from source \
                 with `fluxor modules build`",
                input.display(),
            )));
        }
    }

    // Resident state size, MEASURED off the artefact being packed rather than
    // declared. Same shape as the ABI-surface attestation above: the compiler
    // embedded the value, the packer copies it, so the manifest cannot claim a
    // footprint the code does not have. Absent for a module that has not
    // adopted `module_facts!` — left at 0 ("unknown") rather than
    // guessed, since a wrong state size would be admitted by a composer that
    // trusts it.
    // Every module states its facts; the kernel never asks it.
    let Some(bytes) = read_embedded_state_bytes(&sections, &symbols) else {
        return Err(Error::Module(format!(
            "{name}: states no facts — add `fluxor_rt::module_facts! {{ state: <State type> }}` \
             at the crate root"
        )));
    };
    // Round UP into 64-byte units: the recorded figure must never be an
    // understatement of what the state arena has to provide.
    module_manifest.state_bytes_64 = bytes.div_ceil(64);

    // Stack depth: what the build measured from the call graph, or what the
    // author declared where the graph has no bound. A declaration is a floor
    // and never lowers a measurement — one below it is refused, since the
    // composer would admit the module on a figure its own code exceeds.
    let declared = read_embedded_stack_bytes(&sections, &symbols).unwrap_or(0);
    if let Some(measured) = measured_stack {
        if declared != 0 && declared < measured {
            return Err(Error::Module(format!(
                "{name}: declares {declared} B of stack but its call graph reaches \
                 {measured} B. Raise `module_facts!`'s `stack:` or shorten the \
                 path (`fluxor modules build -v` names it)."
            )));
        }
    }
    let stack = declared.max(measured_stack.unwrap_or(0));
    module_manifest.stack_bytes_64 = u16::try_from(stack.div_ceil(64)).unwrap_or(u16::MAX);

    // Heap arena: the declared figure (0 for none), so the loader sizes the
    // arena from the manifest.
    module_manifest.arena_bytes = read_embedded_arena_bytes(&sections, &symbols).unwrap_or(0);
    check_heap_cap(name, &module_manifest)?;

    // Record bounds: the figures the code sizes its frames by
    // (`module_facts!`'s `records:`) are the manifest's, port for port.
    check_record_bounds(
        name,
        &module_manifest,
        read_embedded_records(&sections, &symbols).as_deref(),
    )?;

    // Provider-ness: the manifest names the contracts, the dispatch entry
    // point serves them. One without the other is a module that cannot be
    // registered, or a dispatch nothing reaches.
    let has_dispatch = exports
        .iter()
        .any(|(n, _, _)| n == "module_provider_dispatch");
    if module_manifest.provider_contracts.is_empty() == has_dispatch {
        return Err(Error::Module(format!(
            "{name}: {}",
            if has_dispatch {
                "defines `module_provider_dispatch` but its manifest names no \
                 `provider_contracts`"
            } else {
                "its manifest names `provider_contracts` but it defines no \
                 `module_provider_dispatch`"
            }
        )));
    }

    // A contract claim outside the grant word is refused here, before
    // anything is packed.
    module_manifest.grant_set()?;
    // A grant's `when` names a parameter; the manifest carries its tag and
    // the schema's default reading of it, because the kernel has neither.
    module_manifest.resolve_conditions(schema_data)?;
    // `[lanes]` names its capacity param; the kernel reads it by tag.
    module_manifest.resolve_lanes(schema_data)?;
    let manifest_bytes = module_manifest.to_bytes();

    // Calculate sizes
    let export_table_size = exports.len() * 8; // 4 bytes hash + 4 bytes offset
                                               // Export table is stored immediately after code + data in the file.
                                               // BSS is not stored, so it must not be included here.
    let schema_size = schema_data.len();
    let manifest_size = manifest_bytes.len();
    let total_size = MODULE_HEADER_SIZE
        + code_size
        + data_size
        + export_table_size
        + schema_size
        + manifest_size;

    // The module header (`fluxor_abi::wire::fmod::header`). Its flag bits
    // are the manifest's facts, plus `DRAIN` / `ISR` for the entry points the
    // module defines.
    use fluxor_abi::wire::fmod::header::{flag, Header};
    let defines = |entry: &str| exports.iter().any(|(n, _, _)| n == entry);
    let mut flags = module_manifest.facts.header_flags();
    if defines("module_drain") {
        flags |= flag::DRAIN;
    }
    if defines("module_isr_entry") {
        flags |= flag::ISR;
    }
    let name_bytes = header_name(name)?;
    // `step_period` counts SCHEDULER TICKS, so on a mechanism-(b) domain —
    // one whose tick cadence the pacer varies — the wall-clock period it
    // implies (step_period_ticks × domain_tick_us) warps. The adaptive
    // validator therefore rejects a non-zero value on such a domain unless
    // the module declares `timer_class = "wall_clock"`.
    let header = Header {
        magic: MODULE_MAGIC,
        version: TABLE_VERSION,
        abi_version: ABI_VERSION,
        module_type,
        flags,
        code_size: code_size as u32,
        data_size: data_size as u32,
        export_count: exports.len() as u16,
        schema_size: schema_size as u16,
        manifest_size: manifest_size as u16,
        step_period: module_manifest.step_period_ticks,
        step_phase: 0,
        name: name_bytes,
    }
    .to_bytes()
    .to_vec();

    // Build export table
    let mut export_table = Vec::with_capacity(export_table_size);
    for (_, offset, hash) in &exports {
        export_table.extend_from_slice(&hash.to_le_bytes());
        export_table.extend_from_slice(&offset.to_le_bytes());
    }

    // Write output file: header + code + data + exports + schema + manifest
    let mut output_data = Vec::with_capacity(total_size);
    output_data.extend_from_slice(&header);
    output_data.extend_from_slice(&code_data);
    output_data.extend_from_slice(data_data);
    output_data.extend_from_slice(&export_table);
    output_data.extend_from_slice(schema_data);
    output_data.extend_from_slice(&manifest_bytes);

    write_atomic(output, &output_data)?;

    Ok(PackResult {
        name: name.to_string(),
        code_size,
        data_size,
        exports,
        total_size,
    })
}

/// The header's name field for module `name`: its bytes and a terminating
/// zero. A name that does not fit is refused, never cut: the kernel and the
/// browser host know a module by the name its image holds.
fn header_name(name: &str) -> Result<[u8; fluxor_abi::wire::fmod::header::NAME_LEN]> {
    use fluxor_abi::wire::fmod::header::NAME_LEN;
    if name.len() >= NAME_LEN {
        return Err(Error::Module(format!(
            "module name `{name}` is {} bytes; a module name is at most {} bytes",
            name.len(),
            NAME_LEN - 1
        )));
    }
    let mut bytes = [0u8; NAME_LEN];
    bytes[..name.len()].copy_from_slice(name.as_bytes());
    Ok(bytes)
}

/// Pack a wasm32 module into a `.fmod` envelope.
///
/// Same envelope layout as `pack_fmod`, but the code payload is the
/// raw `.wasm` bytes verbatim (no ELF parsing, no section concat, no
/// symbol-table walk). The resulting `.fmod` is suitable for
/// inclusion in `modules.bin` for a `target: wasm` build, where the
/// kernel reads the code section, calls `host_instantiate_module` on
/// the wasm bytes, then resolves `module_init` / `module_new` /
/// `module_step` by export name via `host_invoke_module`.
///
/// Differences vs `pack_fmod`:
///   - `data_size = 0`, `bss_size = 0` — wasm modules manage their
///     own linear memory; the host engine handles allocation at
///     instantiation.
///   - `init_offset = 0` — sentinel meaning "use export-name lookup,
///     not symbol-table-offset jump". The kernel's wasm loader
///     dispatches by name through `host_invoke_module`.
///   - Empty export table — wasm payload's exports are discovered via
///     the engine after instantiation, not stored in the envelope.
///   - Header reserved byte 0 bit 5 set — `wasm_payload` flag the
///     kernel checks to dispatch via `host_instantiate_module`
///     instead of PIC-load semantics.
///
/// Manifest, schema, and integrity hash are preserved unchanged.
pub fn pack_fmod_wasm(
    input: &Path,
    output: &Path,
    name: &str,
    module_type: u8,
    manifest_path: Option<&Path>,
    target_abi: Option<&str>,
    variant: Option<&str>,
) -> Result<PackResult> {
    let wasm_data = std::fs::read(input)?;

    // Sanity check that the input is a wasm binary. The first 8 bytes
    // are the wasm magic (`\0asm`) plus version 1 (LE).
    if wasm_data.len() < 8 || &wasm_data[..4] != b"\0asm" {
        return Err(Error::Module(format!(
            "{}: not a wasm binary (missing \\0asm magic at offset 0)",
            input.display()
        )));
    }

    // On wasm32 `#[link_section]` places the schema in a custom section of
    // that name.
    let schema_owned = param_schema_in_wasm(&wasm_data)
        .map_err(|e| Error::Module(format!("{}: {e}", input.display())))?
        .unwrap_or_default();
    let schema_data: &[u8] = &schema_owned;

    // Load or create manifest.
    let mut module_manifest = if let Some(mp) = manifest_path {
        Manifest::from_toml_for_target(mp, target_abi)?
    } else {
        let auto_path = input
            .parent()
            .unwrap_or(Path::new("."))
            .join("manifest.toml");
        if auto_path.exists() {
            Manifest::from_toml_for_target(&auto_path, target_abi)?
        } else {
            Manifest::default()
        }
    };

    // Variant specialization — same contract as the PIC path: the
    // embedded manifest is the variant's filtered port table.
    if let Some(v) = variant {
        module_manifest.apply_variant(v)?;
    }
    check_param_rule_tags(input, &module_manifest, schema_data)?;
    check_claim_selector_params(input, &module_manifest, schema_data)?;
    check_schema_fact_params(input, &module_manifest, schema_data)?;

    // Integrity hash over the wasm code payload. Empty data section.
    module_manifest.integrity_hash = Some(manifest::compute_integrity(&wasm_data, &[]));
    // Compilation provenance for wasm: the SDK compiles the 32-byte
    // `FLUXOR_ABI_SURFACE` static into the wasm module's data, so a module
    // built against the current surface contains that digest verbatim.
    // Require its presence — a module built against a different surface
    // embeds a different digest, so the current bytes are absent and it is
    // rejected. A window scan suffices; resolving the wasm data segment is
    // unnecessary since a specific sha256 cannot plausibly occur by chance.
    //
    // The attestation is PACKER-STAMPED here, unlike the PIC path above,
    // which copies the digest out of the ELF's own symbol: the scan proves
    // the current digest occurs in the payload, and the packer then writes
    // its own `current_surface` into the manifest. The two are equal by the
    // check, so the stamp is no weaker as a value; what it does not prove is
    // which data segment carried it (a module embedding several digests
    // passes if one of them is current). The kernel's loader checks this
    // stamp like any module's (`validate_module`); the wasm instructions
    // themselves are the host engine's to verify.
    let current_surface = crate::hash::abi_surface_digest();
    if !wasm_data
        .windows(32)
        .any(|w| w == current_surface.as_slice())
    {
        return Err(Error::Module(format!(
            "{}: wasm module does not embed the current ABI surface ({}) — \
             built against a different SDK; rebuild from source with `fluxor modules build`",
            input.display(),
            crate::hash::hex(&current_surface[..6]),
        )));
    }
    module_manifest.abi_surface = Some(current_surface);

    // A contract claim outside the grant word is refused here, before
    // anything is packed.
    module_manifest.grant_set()?;
    // A grant's `when` names a parameter; the manifest carries its tag and
    // the schema's default reading of it, because the kernel has neither.
    module_manifest.resolve_conditions(schema_data)?;
    // `[lanes]` names its capacity param; the kernel reads it by tag.
    module_manifest.resolve_lanes(schema_data)?;
    let manifest_bytes = module_manifest.to_bytes();

    // Layout: header + wasm code + (no data) + (no exports) + schema + manifest
    let code_size = wasm_data.len();
    let data_size = 0usize;
    let schema_size = schema_data.len();
    let manifest_size = manifest_bytes.len();
    let total_size = MODULE_HEADER_SIZE + code_size + schema_size + manifest_size;

    // The same header as a PIC module's, with `WASM_PAYLOAD` set and no
    // exports: the wasm kernel calls the module by export name.
    use fluxor_abi::wire::fmod::header::{flag, Header};
    let name_bytes = header_name(name)?;
    let header = Header {
        magic: MODULE_MAGIC,
        version: TABLE_VERSION,
        abi_version: ABI_VERSION,
        module_type,
        flags: module_manifest.facts.header_flags() | flag::WASM_PAYLOAD,
        code_size: code_size as u32,
        data_size: data_size as u32,
        export_count: 0,
        schema_size: schema_size as u16,
        manifest_size: manifest_size as u16,
        step_period: module_manifest.step_period_ticks,
        step_phase: 0,
        name: name_bytes,
    }
    .to_bytes();

    let mut output_data = Vec::with_capacity(total_size);
    output_data.extend_from_slice(&header);
    output_data.extend_from_slice(&wasm_data);
    output_data.extend_from_slice(schema_data);
    output_data.extend_from_slice(&manifest_bytes);

    write_atomic(output, &output_data)?;

    Ok(PackResult {
        name: name.to_string(),
        code_size,
        data_size,
        exports: Vec::new(),
        total_size,
    })
}

/// Read a LEB128 `u32` at `at`: the value and the offset past it.
fn leb_u32(b: &[u8], mut at: usize) -> Option<(u32, usize)> {
    let mut v: u32 = 0;
    for shift in (0..35).step_by(7) {
        let byte = *b.get(at)?;
        at += 1;
        v |= u32::from(byte & 0x7F).checked_shl(shift)?;
        if byte & 0x80 == 0 {
            return Some((v, at));
        }
    }
    None
}

/// The `define_params!` schema of a wasm module: the content of its
/// `.param_schema` custom section, which `#[link_section]` emits on wasm32.
/// `None` for a module that declares no params; `Err` for a malformed
/// module or a section that is not a schema.
fn param_schema_in_wasm(wasm: &[u8]) -> std::result::Result<Option<Vec<u8>>, String> {
    let mut at = 8usize;
    let mut found: Option<Vec<u8>> = None;
    while at < wasm.len() {
        let id = wasm[at];
        let (size, body) = leb_u32(wasm, at + 1).ok_or("a section's size is malformed")?;
        let end = body
            .checked_add(size as usize)
            .filter(|&e| e <= wasm.len())
            .ok_or("a section runs past the module")?;
        if id == 0 {
            let (n, name_at) = leb_u32(wasm, body).ok_or("a custom section's name is malformed")?;
            let content = name_at + n as usize;
            if content <= end && &wasm[name_at..content] == b".param_schema" {
                if found.is_some() {
                    return Err("it carries two `.param_schema` sections".into());
                }
                let bytes = &wasm[content..end];
                let len = fluxor_abi::wire::param_schema::schema_len(bytes)
                    .filter(|&l| l == bytes.len())
                    .ok_or("its `.param_schema` section is not one param schema")?;
                found = Some(bytes[..len].to_vec());
            }
        }
        at = end;
    }
    Ok(found)
}

#[cfg(test)]
mod tests {

    /// A set fact bound to a param needs an enum param whose every name the
    /// fact admits.
    #[test]
    fn a_set_fact_binds_only_an_enum_whose_names_it_admits() {
        use fluxor_abi::wire::param_schema::{encode_into, ty, Entry};
        let m = crate::manifest::Manifest::from_toml_str_for_target(
            "version = \"0.1.0\"\n[[ports]]\nname = \"pixels\"\ndirection = \"output\"\n\
             content_type = \"VideoRaster\"\n[ports.facts]\nformats = { param = \"format\" }\n",
            None,
        )
        .expect("parses");
        let schema = |enums: &[(&str, u8)]| {
            let entries = [Entry {
                tag: 1,
                ptype: ty::U8,
                default: 0,
                min: 0,
                max: 255,
                name: "format",
                enums,
            }];
            let mut b = vec![0u8; 64];
            let n = encode_into(&entries, &mut b);
            b.truncate(n);
            b
        };
        super::check_set_fact_enums(&m, &schema(&[("rgb565", 0), ("rgba8", 1)]))
            .expect("both admitted");
        let e = super::check_set_fact_enums(&m, &schema(&[]))
            .unwrap_err()
            .to_string();
        assert!(e.contains("no enum names"), "{e}");
        let e = super::check_set_fact_enums(&m, &schema(&[("rgb565", 0), ("cmyk", 1)]))
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("`cmyk` is not admitted for fact `formats`"),
            "{e}"
        );
        // A set fact takes a table only as a param binding.
        let e = crate::manifest::Manifest::from_toml_str_for_target(
            "version = \"0.1.0\"\n[[ports]]\nname = \"p\"\ndirection = \"output\"\n\
             content_type = \"VideoRaster\"\n[ports.facts]\nformats = { other = 1 }\n",
            None,
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("enum params"), "{e}");
    }

    /// A module's header holds its whole name, zero-terminated; a name that
    /// would not fit is refused rather than cut to a different name.
    #[test]
    fn a_module_name_is_held_whole_or_refused() {
        use super::header_name;
        let held = header_name("wasm_browser_button").expect("fits");
        assert_eq!(&held[..19], b"wasm_browser_button");
        assert!(held[19..].iter().all(|&b| b == 0));
        assert!(
            header_name(&"n".repeat(31)).is_ok(),
            "31 bytes and the terminator fit"
        );
        let err = header_name("wasm_browser_touch_gamepad_overlay").expect_err("34 bytes");
        assert!(err.to_string().contains("at most 31 bytes"), "{err}");
    }

    /// `module_facts!`'s record bounds and the manifest's port figures are
    /// one figure: a drift, an entry naming no port, and a NetProto port with
    /// no entry are all refused at pack.
    #[test]
    fn record_bounds_hold_code_and_manifest_equal() {
        use super::check_record_bounds;
        let toml = r#"
version = "1.0.0"
hardware_targets = ["process"]

[[ports]]
name = "net_in"
direction = "input"
content_type = "NetProto"
accepts_record = 1483

[[ports]]
name = "net_out"
direction = "output"
content_type = "NetProto"
max_record = { default = 1603, aarch64 = 8195 }
"#;
        let m = crate::manifest::Manifest::from_toml_str_for_target(toml, Some("aarch64")).unwrap();
        check_record_bounds("m", &m, Some(&[(0, 0, 1483), (1, 0, 8195)])).unwrap();
        let e = check_record_bounds("m", &m, Some(&[(0, 0, 1483), (1, 0, 1603)]))
            .unwrap_err()
            .to_string();
        assert!(e.contains("max_record = 8195") && e.contains("1603"), "{e}");
        let e = check_record_bounds("m", &m, Some(&[(0, 0, 1483)]))
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("net_out") && e.contains("no record bound"),
            "{e}"
        );
        let e = check_record_bounds("m", &m, Some(&[(0, 0, 1483), (1, 0, 8195), (1, 3, 9)]))
            .unwrap_err()
            .to_string();
        assert!(e.contains("output port 3"), "{e}");
        assert!(check_record_bounds("m", &m, None).is_err());
    }

    /// A NetProto port states its bound in the manifest, or the manifest is
    /// refused.
    #[test]
    fn a_netproto_port_without_its_bound_is_refused() {
        let toml = r#"
version = "1.0.0"
hardware_targets = ["process"]

[[ports]]
name = "net_in"
direction = "input"
content_type = "NetProto"
"#;
        let e = crate::manifest::Manifest::from_toml_str_for_target(toml, None)
            .unwrap_err()
            .to_string();
        assert!(e.contains("accepts_record"), "{e}");
    }

    fn blob(type_hash: u32, ordinal: u8, slot: u8, bytes: &[u8]) -> ProgramBlob {
        ProgramBlob {
            type_hash,
            ordinal,
            slot,
            kind: 7,
            format: [slot; 32],
            bytes: bytes.to_vec(),
            owner: format!("{type_hash:x}.{ordinal}"),
            label: format!("program {slot}"),
        }
    }

    /// The section names every program by owner and slot, each owner's run
    /// starts on a page, each program on 32 bytes, and the bytes are there.
    #[test]
    fn program_section_lays_owners_out_on_pages() {
        let ps = [
            blob(0xB, 0, 0, b"second owner"),
            blob(0xA, 0, 1, &[2u8; 100]),
            blob(0xA, 0, 0, &[1u8; 33]),
        ];
        let sec = build_program_section(&ps).unwrap();
        assert_eq!(&sec[0..4], b"FXPG");
        assert_eq!(sec[4], 1);
        assert_eq!(sec[5], 3);
        assert_eq!(
            u32::from_le_bytes(sec[8..12].try_into().unwrap()) as usize,
            sec.len()
        );
        assert_eq!(sec.len() % 4096, 0);
        let entry = |n: usize| {
            let e = &sec[16 + n * 64..16 + (n + 1) * 64];
            let r = |o: usize| u32::from_le_bytes(e[o..o + 4].try_into().unwrap()) as usize;
            (r(0) as u32, e[4], e[5], r(12), r(16), r(20), r(24), e[32])
        };
        // Owner order, then slot.
        let (t0, _, s0, off0, len0, roff0, rlen0, f0) = entry(0);
        let (t1, _, s1, off1, len1, roff1, rlen1, _) = entry(1);
        let (t2, _, _, off2, len2, roff2, _, _) = entry(2);
        assert_eq!((t0, s0, t1, s1, t2), (0xA, 0, 0xA, 1, 0xB));
        assert_eq!(f0, 0);
        assert_eq!(roff0 % 4096, 0);
        assert_eq!((roff0, rlen0), (roff1, rlen1), "one region per owner");
        assert_eq!(off1 % 32, 0);
        assert!(off1 >= off0 + len0 && off1 + len1 <= roff1 + rlen1);
        assert_eq!(rlen0 % 32, 0);
        assert_eq!(roff2 % 4096, 0);
        assert!(roff2 >= roff0 + rlen0, "owners never share a page");
        assert_eq!(&sec[off0..off0 + len0], &[1u8; 33][..]);
        assert_eq!(&sec[off2..off2 + len2], b"second owner");
    }

    /// The table header names the section, and the section starts on the
    /// page after the table.
    #[test]
    fn module_table_points_at_its_program_section() {
        let t = build_module_table_with_programs(&[], &[blob(1, 0, 0, b"x")]).unwrap();
        let at = u32::from_le_bytes(
            t[TABLE_PROGRAMS_AT..TABLE_PROGRAMS_AT + 4]
                .try_into()
                .unwrap(),
        ) as usize;
        assert_eq!(at, 4096);
        assert_eq!(&t[at..at + 4], b"FXPG");
        let none = build_module_table_with_programs(&[], &[]).unwrap();
        assert_eq!(&none[10..14], &[0u8; 4]);
    }

    /// Programs come from the graph: one or a list, a path or a map, owned
    /// by the module's type and its ordinal among modules of that type.
    #[test]
    fn programs_are_collected_with_their_owners() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a.bin");
        let b = dir.path().join("b.bin");
        std::fs::write(&a, b"aaa").unwrap();
        std::fs::write(&b, b"bbbb").unwrap();
        let cfg = serde_json::json!({ "modules": [
            { "name": "x", "program": format!("${{file:{}}}", a.display()) },
            { "name": "y" },
            { "name": "x2", "type": "x", "programs": [
                b.display().to_string(),
                { "file": a.display().to_string(), "kind": "phasor", "format": "11".repeat(32) }
            ] }
        ]});
        let ps = collect_programs(&cfg).unwrap();
        assert_eq!(ps.len(), 3);
        assert_eq!(
            (ps[0].ordinal, ps[0].slot, ps[0].bytes.as_slice()),
            (0, 0, &b"aaa"[..])
        );
        assert_eq!(
            (ps[1].ordinal, ps[1].slot, ps[1].bytes.as_slice()),
            (1, 0, &b"bbbb"[..])
        );
        assert_eq!((ps[2].ordinal, ps[2].slot), (1, 1));
        assert_eq!(ps[2].kind, fnv1a_hash(b"phasor"));
        assert_eq!(ps[2].format, [0x11; 32]);
        assert_eq!(ps[0].type_hash, fnv1a_hash(b"x"));
        let both = serde_json::json!({ "modules": [ { "name": "x", "program": "a", "programs": ["b"] } ] });
        assert!(collect_programs(&both).is_err());
    }

    use super::*;

    /// `pack` holds a heap rule's `base` to the arena the build declares,
    /// for the ABI and variant it packs, and refuses one it cannot check.
    #[test]
    fn heap_rule_base_must_be_the_declared_arena() {
        const TOML: &str = "version = \"1.0.0\"\n\
            [[variant]]\nname = \"full\"\nfeatures = []\ndefault = true\n\
            [[variant]]\nname = \"slim\"\nfeatures = []\n\
            [variant.capacities.heap_from_params]\nbase = { default = 50, thumbv6m = 5 }\n\
            [capacities]\nheap_from_params = { tags = [2], base = { default = 900, thumbv6m = 90 } }\n";
        let at = |abi: &str, variant: &str| {
            let mut m = Manifest::from_toml_str_for_target(TOML, Some(abi)).unwrap();
            m.apply_variant(variant).unwrap();
            m
        };
        let p = Path::new("http.elf");
        let ok = |abi, v, arena| check_heap_rule_base(p, &at(abi, v), arena, Some(abi), Some(v));
        ok("aarch64", "full", Some(900)).expect("matches");
        ok("thumbv6m", "full", Some(90)).expect("per ABI");
        ok("aarch64", "slim", Some(50)).expect("per variant");
        ok("thumbv6m", "slim", Some(5)).expect("per ABI and variant");
        let e = ok("aarch64", "slim", Some(900)).unwrap_err().to_string();
        assert!(
            e.contains("is 50 B for aarch64 / variant slim") && e.contains("set `base` to 900"),
            "{e}"
        );
        let e = ok("aarch64", "full", None).unwrap_err().to_string();
        assert!(e.contains("module_facts!"), "{e}");
        // No rule: nothing to check.
        check_heap_rule_base(p, &Manifest::default(), None, None, None).expect("no rule");
    }

    /// A `heap_per_demand` rule's own `base` (a type with no heap rule) is
    /// held to the declared arena the same way.
    #[test]
    fn heap_per_demand_base_must_be_the_declared_arena() {
        const TOML: &str = "version = \"1.0.0\"\n[capacities]\n\
            heap_per_demand = { pool = \"store_subs\", bytes_each = 96, base = 4096 }\n";
        let m = Manifest::from_toml_str_for_target(TOML, Some("aarch64")).unwrap();
        let p = Path::new("store.elf");
        check_heap_rule_base(p, &m, Some(4096), Some("aarch64"), None).expect("matches");
        let e = check_heap_rule_base(p, &m, Some(8192), Some("aarch64"), None)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("heap_per_demand.base` is 4096 B") && e.contains("set `base` to 8192"),
            "{e}"
        );
    }

    /// `[capacities] heap_cap` is room above the declared arena: pack
    /// refuses it at or below the arena, and on a type that declares none,
    /// naming both figures.
    #[test]
    fn heap_cap_must_be_above_the_declared_arena() {
        let mut m = Manifest::default();
        m.capacities.insert(manifest::HEAP_CAP_KEY.into(), 65536);
        m.arena_bytes = 4096;
        check_heap_cap("store_big", &m).expect("room above the arena");
        for arena in [65536, 131072] {
            m.arena_bytes = arena;
            let e = check_heap_cap("store_big", &m).unwrap_err().to_string();
            assert!(
                e.contains("heap_cap = 65536") && e.contains(&format!("{arena} B")),
                "{e}"
            );
        }
        m.arena_bytes = 0;
        let e = check_heap_cap("store_big", &m).unwrap_err().to_string();
        assert!(e.contains("declares no arena"), "{e}");
        check_heap_cap("kv", &Manifest::default()).expect("no cap, nothing to check");
    }

    /// `heap_when_wired` names a declared port and adds to a figure another
    /// rule states; its terms are held to the schema like `heap_per_param`'s;
    /// a variant that omits the port drops the rule.
    #[test]
    fn heap_when_wired_is_held_to_the_module_and_its_ports() {
        const TOML: &str = "version = \"1.0.0\"\n\
            [[ports]]\nname = \"cont_in\"\ndirection = \"input\"\nindex = 2\n\
            content_type = \"OctetStream\"\n\
            [[variant]]\nname = \"full\"\nfeatures = []\ndefault = true\n\
            [[variant]]\nname = \"client\"\nfeatures = [\"client\"]\nomit_ports = [\"cont_in\"]\n\
            [capacities]\n\
            heap_per_param = { base = 64, params = [{ tag = 3, default = 2, bytes_each = 100 }] }\n\
            heap_when_wired = [{ port = \"cont_in\", bytes = { default = 5000, thumbv6m = 500 }, \
            params = [{ tag = 3, default = 2, bytes_each = 40 }] }]\n";
        let mut m = Manifest::from_toml_str_for_target(TOML, Some("thumbv6m")).unwrap();
        let rule = &m.heap_when_wired[0];
        assert_eq!((rule.port.as_str(), rule.bytes), ("cont_in", 500));
        assert_eq!(rule.extra_for(&[]), (500 + 80, vec![(3, 2, 40)]));
        let p = Path::new("tc.elf");
        let schema = |default: u32| {
            let mut s = vec![0x53, 0x50, 1, 1];
            s.extend_from_slice(&crate::schema::raw_param(3, 1, default, "sessions"));
            s
        };
        check_param_rule_tags(p, &m, &schema(2)).expect("a u16 defaulting to 2");
        let e = check_param_rule_tags(p, &m, &schema(9))
            .unwrap_err()
            .to_string();
        assert!(e.contains("defaults to 9"), "{e}");
        m.apply_variant("client").unwrap();
        assert!(
            m.heap_when_wired.is_empty(),
            "the omitted port takes its rule"
        );

        let e = Manifest::from_toml_str_for_target(
            &TOML.replace("port = \"cont_in\"", "port = \"nowhere\""),
            None,
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("names port `nowhere`"), "{e}");
        let e = Manifest::from_toml_str_for_target(
            &TOML.replace(
                "heap_per_param = { base = 64, params = [{ tag = 3, default = 2, bytes_each = 100 }] }\n",
                "",
            ),
            None,
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("which no rule states"), "{e}");
    }

    /// `heap_per_param` is held at pack to the module: its `base` to the
    /// declared arena, its tag to an integer param of the schema, and its
    /// `default` to that param's schema default. Refused at manifest load:
    /// a missing or doubled `base`, and a type stating both per-unit rules.
    #[test]
    fn heap_per_param_is_held_to_the_module_it_sizes() {
        const TOML: &str = "version = \"1.0.0\"\n[capacities]\n\
            heap_per_param = { base = 4096, params = [{ tag = 3, default = 2, bytes_each = \
            { default = 4000, thumbv6m = 2000 } }] }\n";
        let m = Manifest::from_toml_str_for_target(TOML, Some("thumbv6m")).unwrap();
        let rule = m.heap_per_param.clone().unwrap();
        let t = &rule.params[0];
        assert_eq!(
            (t.tag, t.default, t.bytes_each, rule.base),
            (3, 2, 2000, Some(4096))
        );
        let p = Path::new("tc.elf");
        check_heap_rule_base(p, &m, Some(4096), Some("thumbv6m"), None).expect("matches");
        let e = check_heap_rule_base(p, &m, Some(8192), Some("thumbv6m"), None)
            .unwrap_err()
            .to_string();
        assert!(e.contains("heap_per_param.base` is 4096 B"), "{e}");

        let schema = |ty: u8, default: u32| {
            let mut s = vec![0x53, 0x50, 1, 1];
            s.extend_from_slice(&crate::schema::raw_param(3, ty, default, "flows"));
            s
        };
        check_param_rule_tags(p, &m, &schema(1, 2)).expect("a u16 defaulting to 2");
        let e = check_param_rule_tags(p, &m, &schema(1, 8))
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("defaults to 8") && e.contains("set `default` to 8"),
            "{e}"
        );
        let e = check_param_rule_tags(p, &m, &schema(3, 2))
            .unwrap_err()
            .to_string();
        assert!(e.contains("param 'flows', not an integer"), "{e}");
        let e = check_param_rule_tags(p, &m, &[0x53, 0x50, 1, 0])
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("no param in the module's `define_params!` schema"),
            "{e}"
        );

        for (toml, want) in [
            (
                "heap_per_param = { params = [{ tag = 3, default = 2, bytes_each = 64 }] }",
                "heap_per_param has no `base`",
            ),
            (
                "heap_from_params = { tags = [1], base = 4096 }\n\
                 heap_per_param = { base = 4096, params = [{ tag = 3, default = 2, bytes_each = 64 }] }",
                "drop `base` here",
            ),
            (
                "heap_per_demand = { pool = \"store_subs\", bytes_each = 96, base = 4096 }\n\
                 heap_per_param = { base = 4096, params = [{ tag = 3, default = 2, bytes_each = 64 }] }",
                "drop `base` here",
            ),
            ("heap_per_param = { base = 64, params = [] }", "params is empty"),
            (
                "heap_per_param = { base = 64, params = [{ tag = 3, default = 2, bytes_each = 64 }, \
                 { tag = 3, default = 2, bytes_each = 8 }] }",
                "tag 3 is counted twice",
            ),
        ] {
            let e = Manifest::from_toml_str_for_target(
                &format!("version = \"1.0.0\"\n[capacities]\n{toml}\n"),
                None,
            )
            .unwrap_err()
            .to_string();
            assert!(e.contains(want), "{toml}: {e}");
        }
    }

    /// Two params on one tag are refused at pack, rule or no rule, naming
    /// both: the packer would put either value under the tag and the module
    /// would read it as the first.
    #[test]
    fn two_params_on_one_tag_are_refused_at_pack() {
        let mut schema = vec![0x53, 0x50, 1, 2];
        for name in ["capacity", "step_budget_us"] {
            schema.extend_from_slice(&crate::schema::raw_param(54, 2, 0, name));
        }
        let p = Path::new("store_source.elf");
        let e = check_param_rule_tags(p, &Manifest::default(), &schema)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("`capacity` and `step_budget_us` share tag 54"),
            "{e}"
        );
    }

    /// A claim's `selector_param` names one of the module's own `str`
    /// params; any other name is refused at pack.
    #[test]
    fn a_selector_param_names_a_str_param_of_the_module() {
        let mut schema = vec![0x53, 0x50, 1, 2];
        for (tag, ty, name) in [(1u8, 3u8, "path"), (4, 3, "volume")] {
            schema.extend_from_slice(&crate::schema::raw_param(tag, ty, 0, name));
        }
        let claim = |param: &str| {
            Manifest::from_toml_str_for_target(
                &format!(
                    "version = \"0.1.0\"\n\n[[resources]]\nrequires_contract = \"fs\"\n\
                     access = \"write\"\nselector_param = \"{param}\"\n"
                ),
                None,
            )
            .expect("manifest")
        };
        let p = Path::new("file_block.elf");
        check_claim_selector_params(p, &claim("volume"), &schema).expect("a str param");
        let e = check_claim_selector_params(p, &claim("volum"), &schema)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("`fs` claim's `selector_param = \"volum\"`")
                && e.contains("has no param `volum`")
                && e.contains("`path`, `volume`"),
            "{e}"
        );
        schema[5] = 2; // `path` becomes a `u32`
        let e = check_claim_selector_params(p, &claim("path"), &schema)
            .unwrap_err()
            .to_string();
        assert!(e.contains("`path` is not a `str` param"), "{e}");
    }

    /// Every `active_when_params` name is one of the module's own `str`
    /// params: a name the schema lacks is never set, so the claim would
    /// read as unexercised in every graph.
    #[test]
    fn active_when_params_name_str_params_of_the_module() {
        let mut schema = vec![0x53, 0x50, 1, 3];
        for (tag, ty, name) in [
            (1u8, 3u8, "routes_prefix"),
            (2, 3, "table_volume"),
            (3, 2, "depth"),
        ] {
            schema.extend_from_slice(&crate::schema::raw_param(tag, ty, 0, name));
        }
        let claim = |active: &str| {
            Manifest::from_toml_str_for_target(
                &format!(
                    "version = \"0.1.0\"\n\n[[resources]]\nrequires_contract = \"storage.namespace\"\n\
                     access = \"read\"\nselector_param = \"table_volume\"\n\
                     active_when_params = [{active}]\n"
                ),
                None,
            )
            .expect("manifest")
        };
        let p = Path::new("http.elf");
        check_claim_selector_params(p, &claim("\"routes_prefix\""), &schema).expect("a str param");
        let e =
            check_claim_selector_params(p, &claim("\"routes_prefix\", \"route_prefix\""), &schema)
                .unwrap_err()
                .to_string();
        assert!(
            e.contains("`active_when_params = \"route_prefix\"` names a param whose value exercises the claim")
                && e.contains("has no param `route_prefix`")
                && e.contains("`routes_prefix`, `table_volume`"),
            "{e}"
        );
        let e = check_claim_selector_params(p, &claim("\"depth\""), &schema)
            .unwrap_err()
            .to_string();
        assert!(e.contains("`depth` is not a `str` param"), "{e}");
    }

    /// A `[capacities]` rule's tags name the module's own params: every
    /// `heap_from_params` tag a param, every `demand_from_params` tag a
    /// string or integer param; anything else is refused at pack, naming the
    /// tag.
    #[test]
    fn param_rule_tags_must_name_the_module_params() {
        // `define_params!` schema: tag 1 `prefix` (str), 2 `paths`
        // (str_chunked), 3 `depth` (u32), 4 `notes` (u16 array).
        let mut schema = vec![0x53, 0x50, 1, 4];
        for (tag, ty, name) in [
            (1u8, 3u8, "prefix"),
            (2, 6, "paths"),
            (3, 2, "depth"),
            (4, 4, "notes"),
        ] {
            schema.extend_from_slice(&crate::schema::raw_param(tag, ty, 0, name));
        }
        let p = Path::new("watch.elf");
        let parse = |caps: &str| {
            Manifest::from_toml_str_for_target(
                &format!("version = \"1.0.0\"\n[capacities]\n{caps}"),
                Some("aarch64"),
            )
            .unwrap()
        };
        let demand = |tags: &str| {
            parse(&format!(
                "demand_from_params = {{ pool = \"store_subs\", tags = {tags} }}\n"
            ))
        };
        check_param_rule_tags(p, &demand("[1, 2, 3]"), &schema).expect("string and integer");
        let e = check_param_rule_tags(p, &demand("[1, 4]"), &schema)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("tag 4") && e.contains("'notes'") && e.contains("integer"),
            "{e}"
        );
        let e = check_param_rule_tags(p, &demand("[9]"), &schema)
            .unwrap_err()
            .to_string();
        assert!(e.contains("tag 9") && e.contains("no param"), "{e}");
        let heap = parse("heap_from_params = { tags = [3], base = 64 }\n");
        check_param_rule_tags(p, &heap, &schema).expect("any param's bytes count");
        let heap = parse("heap_from_params = { tags = [9], base = 64 }\n");
        assert!(check_param_rule_tags(p, &heap, &schema).is_err());
        // A module with no schema has no params for a rule to count.
        assert!(check_param_rule_tags(p, &demand("[1]"), &[]).is_err());
        check_param_rule_tags(p, &Manifest::default(), &[]).expect("no rule");
    }

    /// A wasm module's schema is its `.param_schema` custom section, read
    /// whole; a section that is not one schema is refused.
    #[test]
    fn a_wasm_modules_schema_is_its_custom_section() {
        use fluxor_abi::wire::param_schema::{encode, encoded_len, ty, Entry};
        const E: &[Entry<'static>] = &[
            Entry {
                tag: 2,
                ptype: ty::STR,
                default: 0,
                min: 0,
                max: 96,
                name: "namespace",
                enums: &[],
            },
            Entry {
                tag: 4,
                ptype: ty::STR_CHUNKED,
                default: 0,
                min: 0,
                max: 4096,
                name: "capability",
                enums: &[],
            },
        ];
        let schema: [u8; encoded_len(E)] = encode(E);
        let custom = |name: &[u8], body: &[u8]| {
            let mut c = vec![name.len() as u8];
            c.extend_from_slice(name);
            c.extend_from_slice(body);
            let mut s = vec![0u8, c.len() as u8];
            s.extend_from_slice(&c);
            s
        };
        let mut wasm = b"\0asm\x01\0\0\0".to_vec();
        wasm.extend_from_slice(&custom(b"other", &[1, 2, 3]));
        wasm.extend_from_slice(&custom(b".param_schema", &schema));
        assert_eq!(param_schema_in_wasm(&wasm).unwrap(), Some(schema.to_vec()));
        let mut none = b"\0asm\x01\0\0\0".to_vec();
        none.extend_from_slice(&custom(b"other", &[1]));
        assert_eq!(param_schema_in_wasm(&none).unwrap(), None);
        let mut bad = b"\0asm\x01\0\0\0".to_vec();
        bad.extend_from_slice(&custom(b".param_schema", &schema[..schema.len() - 1]));
        assert!(param_schema_in_wasm(&bad).is_err());
    }

    #[test]
    fn test_fnv1a_hash() {
        assert_eq!(fnv1a_hash(b"format"), 0xb99d8552);
        assert_eq!(fnv1a_hash(b"set_gain"), 0xe5587e57);
    }

    #[test]
    fn test_empty_table() {
        let table = build_module_table(&[]).unwrap();
        assert_eq!(table.len(), TABLE_HEADER_SIZE);
        assert_eq!(
            u32::from_le_bytes([table[0], table[1], table[2], table[3]]),
            MODULE_TABLE_MAGIC
        );
    }

    /// Every module's code starts on a page, and the table ends on one: an
    /// isolated module's code region is drawn to page alignment, so what
    /// lies past the last module's image must be the table's own pad.
    #[test]
    fn a_module_table_places_code_on_pages_and_ends_on_one() {
        let module = |name: &str, code: usize| ModuleInfo {
            name: name.to_string(),
            name_hash: fnv1a_hash(name.as_bytes()),
            module_type: 1,
            mailbox_safe: false,
            in_place_writer: false,
            drain_capable: false,
            schema: None,
            manifest: Manifest::default(),
            data: vec![0xAB; MODULE_HEADER_SIZE + code],
        };
        let table = build_module_table(&[module("a", 100), module("b", 5000)]).unwrap();
        assert_eq!(table.len() % 4096, 0, "the table ends on a page");
        let at = fluxor_abi::wire::fmod::table::TOTAL_SIZE;
        let total = u32::from_le_bytes(table[at..at + 4].try_into().unwrap()) as usize;
        assert_eq!(total, table.len(), "the header states the padded size");
        for i in 0..2 {
            let at = TABLE_HEADER_SIZE + i * ENTRY_SIZE + 4;
            let offset =
                u32::from_le_bytes([table[at], table[at + 1], table[at + 2], table[at + 3]])
                    as usize;
            assert_eq!(
                (offset + MODULE_HEADER_SIZE) % 4096,
                0,
                "module {i}'s code starts on a page"
            );
        }
        let last_end = {
            let at = TABLE_HEADER_SIZE + ENTRY_SIZE + 4;
            let offset =
                u32::from_le_bytes([table[at], table[at + 1], table[at + 2], table[at + 3]])
                    as usize;
            offset + MODULE_HEADER_SIZE + 5000
        };
        assert!(
            table[last_end..].iter().all(|&b| b == 0),
            "only pad follows the last module"
        );
    }

    /// A writer that produces a short artefact must fail loudly at the point
    /// of production, not leave a corrupt `.fmod` that reports as built. The
    /// failure this guards is silent: an empty artefact passes every build
    /// gate and only surfaces later, in another repo, as a load error.
    #[test]
    fn write_atomic_rejects_a_short_write() {
        let dir = std::env::temp_dir().join(format!("fluxwrite-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("m.fmod");

        // Honest write succeeds and lands whole.
        write_atomic(&path, &[7u8; 128]).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 128);

        // A mismatch between what we claim to write and what lands is caught.
        let err = verify_written(&path, 999).unwrap_err();
        assert!(
            format!("{err}").contains("landed on disk"),
            "expected a size-mismatch error, got: {err}"
        );
        // …and the bad artefact is removed rather than left for a consumer.
        assert!(!path.exists(), "short artefact must not survive");

        std::fs::remove_dir_all(&dir).ok();
    }
}
