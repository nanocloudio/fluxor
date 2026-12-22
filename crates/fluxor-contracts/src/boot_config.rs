//! The boot configuration: one checksummed blob of tagged sections, and its
//! one codec, which the composer, the kernel and the tests all link.
//!
//! ```text
//! header   magic "FXCF" | total_len u32 | crc32 u32 | section_count u16 | 0 u16
//! section  tag u32 | len u32 | payload[len] | zero pad to 8
//! ```
//!
//! Every field is little-endian. `crc32` (IEEE, bitwise) covers
//! `[12, total_len)`, so every byte the kernel acts on lies inside
//! `total_len` and under the checksum; bytes past `total_len` are not part
//! of the blob. Sections are found by tag, in any order. An unknown tag, a
//! repeated tag, a section that runs past `total_len`, a non-zero pad byte,
//! bytes left after the stated sections, or a blob without [`tag::GRAPH`]
//! refuses the whole blob: there is no skip path.
//!
//! Sections:
//!
//! ```text
//! GRPH  domain_count u8 | 0 u8 | tick_us u16 | graph_sample_rate u32 | retain u64
//!       domain × domain_count:  tick_us u16 | tick_min_us u16 | tick_max_us u16
//!                               | exec_mode u8 | adaptive_flags u8
//!       the composed graph (`crate::graph`), owned by the system: no owner,
//!       no caps, no flags
//!       `retain` is the memory islands (`crate::power::Islands`) the
//!       node's retained data occupies as the build placed it
//!       (`crate::graph::plan::carve_zones`): what a state that boots the
//!       node again must keep. Every island where the build grants no such
//!       state.
//! HWRP  the platform's hardware payload, decoded by the platform that
//!       declares one; the codec carries it as bytes
//! WKLD  count u16 | (blob_len u32 | 0 u8 | endpoint_count u8
//!       | (protocol u8 | port u16) × endpoint_count | composed graph) × count
//! ENVL  count u16 | (pool u16 | n u32) × count
//! DMND  count u16 | (pool u16 | n u32) × count
//! ASST  count u16 | (name_len u8 | path_len u16 | name | path) × count
//!       the file a process host's `fs` opens for `asset://<name>`; names
//!       are one path segment, unique, and neither holds a NUL; at most
//!       `ASSETS_MAX` of them
//! ```
//!
//! Decoding allocates nothing: [`decode`] validates every section once and
//! returns views that borrow from the blob, so a module's params are read
//! where they lie. Counts are bounded here only by their field widths; the
//! kernel's capacity profile bounds them further and names the limit it
//! refuses on. Encoding (feature `alloc`) is [`encode`].

use crate::checksum::crc32;
use crate::le;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;

/// `"FXCF"` read as a little-endian u32.
pub const MAGIC: u32 = u32::from_le_bytes(*b"FXCF");

/// Bytes of the blob header.
pub const HEADER_LEN: usize = 16;

/// Bytes of a section's `tag | len` head.
pub const SECTION_HEAD_LEN: usize = 8;

/// Every section starts on this boundary from the blob's first byte.
pub const SECTION_ALIGN: usize = 8;

/// First byte the checksum covers: everything after `crc32` itself.
pub const CRC_START: usize = 12;

/// Section tags: four ASCII bytes, read as a little-endian u32.
pub mod tag {
    /// The graph: modules, edges, domains.
    pub const GRAPH: u32 = u32::from_le_bytes(*b"GRPH");
    /// The platform's hardware payload.
    pub const HARDWARE: u32 = u32::from_le_bytes(*b"HWRP");
    /// Resident workloads admitted at boot.
    pub const WORKLOADS: u32 = u32::from_le_bytes(*b"WKLD");
    /// The capacity envelope: each pool's live-add reserve.
    pub const ENVELOPE: u32 = u32::from_le_bytes(*b"ENVL");
    /// Declared demand: what the graph's modules will ask of each pool.
    pub const DEMAND: u32 = u32::from_le_bytes(*b"DMND");
    /// The asset table: each asset name's file on a process host.
    pub const ASSETS: u32 = u32::from_le_bytes(*b"ASST");
    /// The node's operating states and what runs in each
    /// (`crate::policy`).
    pub const POLICY: u32 = u32::from_le_bytes(*b"PLCY");

    /// Every tag a blob may carry, each at most once.
    pub const ALL: [u32; 7] = [GRAPH, HARDWARE, WORKLOADS, ENVELOPE, DEMAND, ASSETS, POLICY];
}

/// Bytes of the graph section's own header.
pub const GRAPH_HEAD_LEN: usize = 16;
/// Bytes of one domain record.
pub const DOMAIN_LEN: usize = 8;
/// Bytes of one envelope or demand entry.
pub const POOL_ENTRY_LEN: usize = 6;
/// Bytes of a workload record before its endpoints.
pub const WORKLOAD_HEAD_LEN: usize = 6;
/// Bytes of one endpoint a workload record grants: `protocol u8 | port u16`.
pub const WORKLOAD_ENDPOINT_LEN: usize = 3;
/// Bytes of an asset record before its name and path.
pub const ASSET_HEAD_LEN: usize = 3;
/// Most assets an `ASST` section names.
pub const ASSETS_MAX: u16 = 1024;

/// Domain `adaptive_flags` bit: adaptive cadence.
pub const ADAPTIVE_CADENCE: u8 = 0x01;
const ADAPTIVE_FLAGS_KNOWN: u8 = ADAPTIVE_CADENCE;

// ── Records ─────────────────────────────────────────────────────────────────

/// What an edge's ring is, for placement.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum EdgeClass {
    /// Same domain.
    #[default]
    Local = 0,
    /// The buffer is managed by a DMA controller.
    DmaOwned = 1,
    /// The edge joins modules in different domains.
    CrossCore = 2,
    /// A zero-copy NIC descriptor ring.
    NicRing = 3,
}

/// How a domain's modules are stepped. Two families: cooperative (`Tick`,
/// `Poll`) with the full syscall surface, and interrupt (`Timer`, `Irq`)
/// with the bridge-only surface.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ExecMode {
    /// One pass per tick.
    #[default]
    Tick = 0,
    /// Passes back to back, waiting for an event when idle.
    Poll = 1,
    /// Stepped at the domain's fixed cadence under the interrupt contract.
    Timer = 2,
    /// Each module's entry runs from its own interrupt.
    Irq = 3,
}

impl ExecMode {
    /// The mode a wire byte names, or `None` for a byte no mode has.
    #[must_use]
    pub const fn from_u8(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::Tick),
            1 => Some(Self::Poll),
            2 => Some(Self::Timer),
            3 => Some(Self::Irq),
            _ => None,
        }
    }

    /// The mode's graph-config spelling (`exec:`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Tick => "tick",
            Self::Poll => "poll",
            Self::Timer => "timer",
            Self::Irq => "irq",
        }
    }

    /// The mode a graph-config spelling names.
    #[must_use]
    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "tick" => Some(Self::Tick),
            "poll" => Some(Self::Poll),
            "timer" => Some(Self::Timer),
            "irq" => Some(Self::Irq),
            _ => None,
        }
    }

    /// Whether the mode runs its modules under the interrupt contract.
    #[must_use]
    pub const fn is_interrupt(self) -> bool {
        matches!(self, Self::Timer | Self::Irq)
    }
}

/// One execution domain.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DomainRecord {
    /// The domain's tick; 0 takes the graph's. A `Timer` domain's period.
    pub tick_us: u16,
    pub tick_min_us: u16,
    pub tick_max_us: u16,
    pub exec_mode: ExecMode,
    pub adaptive_flags: u8,
}

/// One envelope or demand entry: a resource pool and its count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolEntry {
    pub pool: u16,
    pub n: u32,
}

/// One resident workload: the endpoints its owner is granted and its
/// composed graph.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkloadRecord<'a> {
    /// The endpoints the workload may listen on, each `protocol u8 | port
    /// u16` ([`WORKLOAD_ENDPOINT_LEN`] bytes; `protocol` an IP protocol
    /// number). The graph's author grants them; the kernel answers them as
    /// the owner's `net.endpoint` grants.
    pub endpoints: &'a [u8],
    pub blob: &'a [u8],
}

// ── Errors ──────────────────────────────────────────────────────────────────

/// Why a blob was refused. Each names what it found, so a boot log says which
/// section and which field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// Fewer bytes than a header.
    Short {
        len: usize,
    },
    BadMagic {
        found: u32,
    },
    /// The header's reserved half-word is not zero.
    ReservedHeader,
    /// `total_len` is under a header, not a multiple of the section
    /// alignment, or past the bytes given.
    TotalLen {
        total_len: usize,
        available: usize,
    },
    Checksum {
        stored: u32,
        computed: u32,
    },
    UnknownSection {
        tag: u32,
        offset: usize,
    },
    DuplicateSection {
        tag: u32,
        offset: usize,
    },
    /// A section's head or payload runs past `total_len`.
    TruncatedSection {
        tag: u32,
        offset: usize,
    },
    /// A section's pad bytes are not zero.
    Padding {
        tag: u32,
        offset: usize,
    },
    /// Bytes remain inside `total_len` after `section_count` sections.
    TrailingBytes {
        offset: usize,
    },
    MissingGraph,
    /// The graph section's composed graph is refused by its codec.
    Graph(crate::graph::DecodeError),
    /// A section's payload disagrees with its own counts or holds a value
    /// outside its field.
    Malformed {
        tag: u32,
        what: &'static str,
    },
}

impl DecodeError {
    /// A short name for the refusal, for a log line that carries no
    /// formatting machinery (a microcontroller kernel); [`Self::detail`]
    /// gives its numbers.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match *self {
            Self::Short { .. } => "short",
            Self::BadMagic { .. } => "magic",
            Self::ReservedHeader => "reserved",
            Self::TotalLen { .. } => "total_len",
            Self::Checksum { .. } => "checksum",
            Self::UnknownSection { .. } => "unknown section",
            Self::DuplicateSection { .. } => "repeated section",
            Self::TruncatedSection { .. } => "truncated section",
            Self::Padding { .. } => "padding",
            Self::TrailingBytes { .. } => "trailing bytes",
            Self::MissingGraph => "no GRPH",
            Self::Graph(e) => e.kind(),
            Self::Malformed { what, .. } => what,
        }
    }

    /// The refusal's two numbers: a tag, magic or stored checksum first,
    /// then an offset, length or computed checksum (0 where none applies).
    #[must_use]
    pub const fn detail(&self) -> (u32, usize) {
        match *self {
            Self::Short { len } => (0, len),
            Self::BadMagic { found } => (found, 0),
            Self::TotalLen { total_len, .. } => (0, total_len),
            Self::Checksum { stored, computed } => (stored, computed as usize),
            Self::UnknownSection { tag, offset }
            | Self::DuplicateSection { tag, offset }
            | Self::TruncatedSection { tag, offset }
            | Self::Padding { tag, offset } => (tag, offset),
            Self::TrailingBytes { offset } => (0, offset),
            Self::Malformed { tag, .. } => (tag, 0),
            Self::Graph(e) => (tag::GRAPH, e.detail()),
            Self::ReservedHeader | Self::MissingGraph => (0, 0),
        }
    }
}

/// The four ASCII bytes of a tag, for logs.
#[must_use]
pub const fn tag_bytes(tag: u32) -> [u8; 4] {
    tag.to_le_bytes()
}

impl core::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let name = |tag: u32| {
            let b = tag_bytes(tag);
            if b.iter().all(u8::is_ascii_graphic) {
                [b[0] as char, b[1] as char, b[2] as char, b[3] as char]
            } else {
                ['?'; 4]
            }
        };
        match *self {
            Self::Short { len } => write!(f, "blob of {len} bytes is shorter than its header"),
            Self::BadMagic { found } => write!(f, "bad magic {found:#010x}"),
            Self::ReservedHeader => write!(f, "header reserved field is not zero"),
            Self::TotalLen {
                total_len,
                available,
            } => write!(
                f,
                "total_len {total_len} does not fit the {available} bytes given"
            ),
            Self::Checksum { stored, computed } => {
                write!(
                    f,
                    "checksum mismatch stored={stored:#010x} computed={computed:#010x}"
                )
            }
            Self::UnknownSection { tag, offset } => {
                let n = name(tag);
                write!(
                    f,
                    "unknown section {tag:#010x} ({}{}{}{}) at {offset}",
                    n[0], n[1], n[2], n[3]
                )
            }
            Self::DuplicateSection { tag, offset } => {
                let n = name(tag);
                write!(
                    f,
                    "section {}{}{}{} repeated at {offset}",
                    n[0], n[1], n[2], n[3]
                )
            }
            Self::TruncatedSection { tag, offset } => {
                let n = name(tag);
                write!(
                    f,
                    "section {}{}{}{} at {offset} runs past total_len",
                    n[0], n[1], n[2], n[3]
                )
            }
            Self::Padding { tag, offset } => {
                let n = name(tag);
                write!(
                    f,
                    "section {}{}{}{} at {offset} has non-zero padding",
                    n[0], n[1], n[2], n[3]
                )
            }
            Self::TrailingBytes { offset } => write!(f, "bytes after the last section at {offset}"),
            Self::MissingGraph => write!(f, "no GRPH section"),
            Self::Graph(e) => write!(f, "section GRPH: {e}"),
            Self::Malformed { tag, what } => {
                let n = name(tag);
                write!(f, "section {}{}{}{}: {what}", n[0], n[1], n[2], n[3])
            }
        }
    }
}

// ── Decode ──────────────────────────────────────────────────────────────────

const fn padded(len: usize) -> usize {
    len.next_multiple_of(SECTION_ALIGN)
}

/// A decoded blob: views into the bytes [`decode`] validated.
#[derive(Clone, Copy, Debug)]
pub struct BootConfig<'a> {
    total_len: usize,
    checksum: u32,
    graph: Graph<'a>,
    hardware: Option<&'a [u8]>,
    workloads: Option<Workloads<'a>>,
    envelope: Option<PoolEntries<'a>>,
    demand: Option<PoolEntries<'a>>,
    assets: Option<Assets<'a>>,
    policy: Option<crate::policy::Policy<'a>>,
}

impl<'a> BootConfig<'a> {
    /// Bytes the blob occupies, header to last pad byte.
    #[must_use]
    pub const fn total_len(&self) -> usize {
        self.total_len
    }

    /// The header's CRC-32, which [`decode`] verified.
    #[must_use]
    pub const fn checksum(&self) -> u32 {
        self.checksum
    }

    #[must_use]
    pub const fn graph(&self) -> &Graph<'a> {
        &self.graph
    }

    /// The `HWRP` payload, if the blob carries one.
    #[must_use]
    pub const fn hardware(&self) -> Option<&'a [u8]> {
        self.hardware
    }

    /// The resident workloads, if the blob carries a `WKLD` section.
    #[must_use]
    pub const fn workloads(&self) -> Option<Workloads<'a>> {
        self.workloads
    }

    /// The capacity envelope, if the blob carries an `ENVL` section.
    #[must_use]
    pub const fn envelope(&self) -> Option<PoolEntries<'a>> {
        self.envelope
    }

    /// The declared demand, if the blob carries a `DMND` section.
    #[must_use]
    pub const fn demand(&self) -> Option<PoolEntries<'a>> {
        self.demand
    }

    /// The asset table, if the blob carries an `ASST` section.
    #[must_use]
    pub const fn assets(&self) -> Option<Assets<'a>> {
        self.assets
    }

    /// The node's operating states, if the blob carries a `PLCY` section:
    /// absent, the node has one operating state and every module runs.
    #[must_use]
    pub const fn policy(&self) -> Option<crate::policy::Policy<'a>> {
        self.policy
    }
}

/// The graph section.
#[derive(Clone, Copy, Debug)]
pub struct Graph<'a> {
    pub tick_us: u16,
    pub graph_sample_rate: u32,
    /// The memory islands the node's retained data occupies.
    pub retain: crate::power::Islands,
    domain_count: u8,
    domains: &'a [u8],
    composed: crate::graph::ComposedGraph<'a>,
}

impl<'a> Graph<'a> {
    #[must_use]
    pub const fn domain_count(&self) -> u8 {
        self.domain_count
    }

    /// The domain records, in domain-id order.
    pub fn domains(&self) -> impl ExactSizeIterator<Item = DomainRecord> + 'a {
        crate::records::<DOMAIN_LEN>(self.domains).map(|r| read_domain(r))
    }

    /// The composed graph: modules, edges and stepping order.
    #[must_use]
    pub const fn composed(&self) -> crate::graph::ComposedGraph<'a> {
        self.composed
    }

    /// Bytes of params across every module record.
    #[must_use]
    pub fn params_bytes(&self) -> usize {
        self.composed.modules().map(|m| m.params.len()).sum()
    }
}

fn read_domain(r: &[u8]) -> DomainRecord {
    DomainRecord {
        tick_us: le::read_u16(r, 0),
        tick_min_us: le::read_u16(r, 2),
        tick_max_us: le::read_u16(r, 4),
        // `decode_graph` refused every byte that names no mode.
        exec_mode: ExecMode::from_u8(r[6]).unwrap_or_default(),
        adaptive_flags: r[7],
    }
}

/// The resident workloads of a validated `WKLD` section.
#[derive(Clone, Copy, Debug)]
pub struct Workloads<'a> {
    count: u16,
    records: &'a [u8],
}

impl<'a> Workloads<'a> {
    #[must_use]
    pub const fn count(&self) -> u16 {
        self.count
    }

    /// The workloads, in blob order.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = WorkloadRecord<'a>> + 'a {
        let mut bytes = self.records;
        (0..self.count).map(move |_| {
            // The records were bounded at decode; the reads stay checked
            // all the same, so none can panic.
            let len = le::read_u32(bytes, 0) as usize;
            let eps = usize::from(bytes.get(5).copied().unwrap_or(0)) * WORKLOAD_ENDPOINT_LEN;
            let at = (WORKLOAD_HEAD_LEN + eps).min(bytes.len());
            let endpoints = bytes.get(WORKLOAD_HEAD_LEN..at).unwrap_or(&[]);
            let end = (at + len).min(bytes.len());
            let blob = bytes.get(at..end).unwrap_or(&[]);
            bytes = bytes.get(end..).unwrap_or(&[]);
            WorkloadRecord { endpoints, blob }
        })
    }
}

/// The entries of a validated `ENVL` or `DMND` section.
#[derive(Clone, Copy, Debug)]
pub struct PoolEntries<'a> {
    records: &'a [u8],
}

impl<'a> PoolEntries<'a> {
    #[must_use]
    pub const fn len(&self) -> usize {
        self.records.len() / POOL_ENTRY_LEN
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn iter(&self) -> impl ExactSizeIterator<Item = PoolEntry> + 'a {
        crate::records::<POOL_ENTRY_LEN>(self.records).map(|r| PoolEntry {
            pool: le::read_u16(r, 0),
            n: le::read_u32(r, 2),
        })
    }
}

/// One asset of an `ASST` section: its name and the file that holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AssetFile<'a> {
    pub name: &'a [u8],
    pub path: &'a [u8],
}

/// The records of a validated `ASST` section.
#[derive(Clone, Copy, Debug)]
pub struct Assets<'a> {
    count: u16,
    records: &'a [u8],
}

impl<'a> Assets<'a> {
    #[must_use]
    pub const fn len(&self) -> usize {
        self.count as usize
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn iter(&self) -> impl ExactSizeIterator<Item = AssetFile<'a>> + 'a {
        let records = self.records;
        let mut off = 0;
        (0..usize::from(self.count)).map(move |_| {
            let (asset, next) = asset_at(records, off);
            off = next;
            asset
        })
    }

    /// The file asset `name` lies in, if the table names it.
    #[must_use]
    pub fn file(&self, name: &[u8]) -> Option<&'a [u8]> {
        self.iter().find(|a| a.name == name).map(|a| a.path)
    }
}

/// The asset record at `off` of a validated section, and the offset after it.
fn asset_at(records: &[u8], off: usize) -> (AssetFile<'_>, usize) {
    let name_len = usize::from(records[off]);
    let path_len = usize::from(le::read_u16(records, off + 1));
    let name = off + ASSET_HEAD_LEN;
    let path = name + name_len;
    (
        AssetFile {
            name: &records[name..path],
            path: &records[path..path + path_len],
        },
        path + path_len,
    )
}

/// Whether `name` may name an asset: one path segment, not starting with
/// `.`, no NUL.
#[must_use]
pub fn is_asset_name(name: &[u8]) -> bool {
    !name.is_empty() && name[0] != b'.' && !name.iter().any(|&b| b == b'/' || b == 0)
}

/// Validate a blob and return views into it. `bytes` may run past the blob
/// (a mapped window); only `total_len` of it is read.
///
/// # Errors
/// The first thing that makes the blob unusable; see [`DecodeError`].
pub fn decode(bytes: &[u8]) -> Result<BootConfig<'_>, DecodeError> {
    if bytes.len() < HEADER_LEN {
        return Err(DecodeError::Short { len: bytes.len() });
    }
    let magic = le::read_u32(bytes, 0);
    if magic != MAGIC {
        return Err(DecodeError::BadMagic { found: magic });
    }
    let total_len = le::read_u32(bytes, 4) as usize;
    if total_len < HEADER_LEN || !total_len.is_multiple_of(SECTION_ALIGN) || total_len > bytes.len()
    {
        return Err(DecodeError::TotalLen {
            total_len,
            available: bytes.len(),
        });
    }
    let blob = &bytes[..total_len];
    let stored = le::read_u32(blob, 8);
    let computed = crc32(&blob[CRC_START..]);
    if stored != computed {
        return Err(DecodeError::Checksum { stored, computed });
    }
    let section_count = le::read_u16(blob, 12);
    if le::read_u16(blob, 14) != 0 {
        return Err(DecodeError::ReservedHeader);
    }

    let mut found: [Option<&[u8]>; tag::ALL.len()] = [None; tag::ALL.len()];
    let mut off = HEADER_LEN;
    for _ in 0..section_count {
        if off + SECTION_HEAD_LEN > total_len {
            return Err(DecodeError::TruncatedSection {
                tag: if off + 4 <= total_len {
                    le::read_u32(blob, off)
                } else {
                    0
                },
                offset: off,
            });
        }
        let t = le::read_u32(blob, off);
        let len = le::read_u32(blob, off + 4) as usize;
        let Some(slot) = tag::ALL.iter().position(|&k| k == t) else {
            return Err(DecodeError::UnknownSection {
                tag: t,
                offset: off,
            });
        };
        if found[slot].is_some() {
            return Err(DecodeError::DuplicateSection {
                tag: t,
                offset: off,
            });
        }
        let start = off + SECTION_HEAD_LEN;
        if len > total_len - start || padded(start + len) > total_len {
            return Err(DecodeError::TruncatedSection {
                tag: t,
                offset: off,
            });
        }
        let end = start + len;
        let next = padded(end);
        if blob[end..next].iter().any(|&b| b != 0) {
            return Err(DecodeError::Padding {
                tag: t,
                offset: off,
            });
        }
        found[slot] = Some(&blob[start..end]);
        off = next;
    }
    if off != total_len {
        return Err(DecodeError::TrailingBytes { offset: off });
    }

    let [graph, hardware, workloads, envelope, demand, assets, policy] = found;
    Ok(BootConfig {
        total_len,
        checksum: stored,
        graph: decode_graph(graph.ok_or(DecodeError::MissingGraph)?)?,
        hardware,
        workloads: workloads.map(decode_workloads).transpose()?,
        envelope: envelope
            .map(|p| decode_pool_entries(tag::ENVELOPE, p))
            .transpose()?,
        demand: demand
            .map(|p| decode_pool_entries(tag::DEMAND, p))
            .transpose()?,
        assets: assets.map(decode_assets).transpose()?,
        policy: policy
            .map(|p| crate::policy::decode(p).map_err(|what| malformed(tag::POLICY, what)))
            .transpose()?,
    })
}

const fn malformed(tag: u32, what: &'static str) -> DecodeError {
    DecodeError::Malformed { tag, what }
}

fn decode_graph(p: &[u8]) -> Result<Graph<'_>, DecodeError> {
    let bad = |what| malformed(tag::GRAPH, what);
    if p.len() < GRAPH_HEAD_LEN {
        return Err(bad("shorter than its header"));
    }
    let domain_count = p[0];
    if p[1] != 0 {
        return Err(bad("reserved byte is not zero"));
    }
    let tick_us = le::read_u16(p, 2);
    let graph_sample_rate = le::read_u32(p, 4);
    let retain = crate::power::Islands(
        u64::from(le::read_u32(p, 8)) | (u64::from(le::read_u32(p, 12)) << 32),
    );
    let domains_end = GRAPH_HEAD_LEN + usize::from(domain_count) * DOMAIN_LEN;
    if domains_end > p.len() {
        return Err(bad("domain records past the section"));
    }
    let domains = &p[GRAPH_HEAD_LEN..domains_end];
    if domains
        .chunks_exact(DOMAIN_LEN)
        .any(|r| r[7] & !ADAPTIVE_FLAGS_KNOWN != 0)
    {
        return Err(bad("unknown adaptive flag"));
    }
    if domains
        .chunks_exact(DOMAIN_LEN)
        .any(|r| ExecMode::from_u8(r[6]).is_none())
    {
        return Err(bad("unknown execution mode"));
    }
    let composed = crate::graph::decode(&p[domains_end..]).map_err(DecodeError::Graph)?;
    let h = composed.header();
    if h.flags != 0 || h.owner_uid != [0; 16] || h.state_cap != 0 || h.buffer_cap != 0 {
        return Err(bad("the node graph names an owner, caps or flags"));
    }
    Ok(Graph {
        tick_us,
        graph_sample_rate,
        retain,
        domain_count,
        domains,
        composed,
    })
}

fn decode_workloads(p: &[u8]) -> Result<Workloads<'_>, DecodeError> {
    let bad = |what| malformed(tag::WORKLOADS, what);
    if p.len() < 2 {
        return Err(bad("shorter than its count"));
    }
    let count = le::read_u16(p, 0);
    let mut off = 2;
    for _ in 0..count {
        if p.len() - off < WORKLOAD_HEAD_LEN {
            return Err(bad("workload record past the section"));
        }
        let len = le::read_u32(p, off) as usize;
        if p[off + 4] != 0 {
            return Err(bad("reserved workload byte is not zero"));
        }
        let eps = usize::from(p[off + 5]) * WORKLOAD_ENDPOINT_LEN;
        if eps > p.len() - off - WORKLOAD_HEAD_LEN {
            return Err(bad("workload endpoints past the section"));
        }
        if len > p.len() - off - WORKLOAD_HEAD_LEN - eps {
            return Err(bad("workload blob past the section"));
        }
        off += WORKLOAD_HEAD_LEN + eps + len;
    }
    if off != p.len() {
        return Err(bad("bytes after the last workload"));
    }
    Ok(Workloads {
        count,
        records: &p[2..],
    })
}

fn decode_pool_entries(t: u32, p: &[u8]) -> Result<PoolEntries<'_>, DecodeError> {
    if p.len() < 2 || p.len() - 2 != usize::from(le::read_u16(p, 0)) * POOL_ENTRY_LEN {
        return Err(malformed(
            t,
            "entry count disagrees with the section length",
        ));
    }
    Ok(PoolEntries { records: &p[2..] })
}

/// Whether `bytes` holds a NUL. `<[u8]>::contains` calls `memchr`, which a
/// module's image does not link, so modules decoding a blob scan by hand.
fn holds_nul(bytes: &[u8]) -> bool {
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0 {
            return true;
        }
        i += 1;
    }
    false
}

fn decode_assets(p: &[u8]) -> Result<Assets<'_>, DecodeError> {
    let bad = |what| malformed(tag::ASSETS, what);
    if p.len() < 2 {
        return Err(bad("shorter than its count"));
    }
    let count = le::read_u16(p, 0);
    if count > ASSETS_MAX {
        return Err(bad("more assets than ASSETS_MAX"));
    }
    let records = &p[2..];
    let mut off = 0;
    for _ in 0..count {
        if records.len() - off < ASSET_HEAD_LEN {
            return Err(bad("asset record past the section"));
        }
        let lens = usize::from(records[off]) + usize::from(le::read_u16(records, off + 1));
        if lens > records.len() - off - ASSET_HEAD_LEN {
            return Err(bad("asset name or path past the section"));
        }
        let (asset, next) = asset_at(records, off);
        if !is_asset_name(asset.name) {
            return Err(bad("an asset name is not one path segment"));
        }
        if asset.path.is_empty() || holds_nul(asset.path) {
            return Err(bad("an asset path is empty or holds a NUL"));
        }
        let mut earlier = 0;
        while earlier < off {
            let (seen, after) = asset_at(records, earlier);
            if seen.name == asset.name {
                return Err(bad("an asset is named twice"));
            }
            earlier = after;
        }
        off = next;
    }
    if off != records.len() {
        return Err(bad("bytes after the last asset"));
    }
    Ok(Assets { count, records })
}

/// Write `retain` into a valid blob's graph section ([`Graph::retain`]) and
/// its checksum again: the build places the retained data once the modules'
/// state sizes are known, after the blob is encoded.
///
/// # Errors
/// What [`decode`] refuses of `blob`.
pub fn set_retain(blob: &mut [u8], retain: crate::power::Islands) -> Result<(), DecodeError> {
    decode(blob)?;
    let total_len = le::read_u32(blob, 4) as usize;
    let mut off = HEADER_LEN;
    // `decode` found the graph section among the stated ones.
    while le::read_u32(blob, off) != tag::GRAPH {
        let len = le::read_u32(blob, off + 4) as usize;
        off = padded(off + SECTION_HEAD_LEN + len);
    }
    let at = off + SECTION_HEAD_LEN + 8;
    blob[at..at + 8].copy_from_slice(&retain.0.to_le_bytes());
    let crc = crc32(&blob[CRC_START..total_len]);
    blob[8..12].copy_from_slice(&crc.to_le_bytes());
    Ok(())
}

// ── Encode ──────────────────────────────────────────────────────────────────

/// What [`encode`] builds a blob from.
#[derive(Clone, Copy, Debug)]
pub struct BootConfigSpec<'a> {
    pub tick_us: u16,
    pub graph_sample_rate: u32,
    /// The memory islands the node's retained data occupies
    /// ([`Graph::retain`]).
    pub retain: crate::power::Islands,
    pub domains: &'a [DomainRecord],
    /// The composed graph; its owner, caps and authority flag are written
    /// as the system's (zero) whatever the spec says.
    pub graph: crate::graph::GraphSpec<'a>,
    /// The `HWRP` payload; `None` leaves the section out.
    pub hardware: Option<&'a [u8]>,
    /// `None` leaves the `WKLD` section out.
    pub workloads: Option<&'a [WorkloadRecord<'a>]>,
    /// `None` leaves the `ENVL` section out.
    pub envelope: Option<&'a [PoolEntry]>,
    /// `None` leaves the `DMND` section out.
    pub demand: Option<&'a [PoolEntry]>,
    /// `None` leaves the `ASST` section out.
    pub assets: Option<&'a [AssetFile<'a>]>,
    /// The `PLCY` payload (`crate::policy::encode`); `None` leaves it out.
    pub policy: Option<&'a [u8]>,
}

impl Default for BootConfigSpec<'_> {
    /// An empty graph that keeps every island: no reboot state is granted
    /// until the build places the graph's data and says what it occupies.
    fn default() -> Self {
        Self {
            tick_us: 0,
            graph_sample_rate: 0,
            retain: crate::power::Islands::ALL,
            domains: &[],
            graph: crate::graph::GraphSpec::default(),
            hardware: None,
            workloads: None,
            envelope: None,
            demand: None,
            assets: None,
            policy: None,
        }
    }
}

/// Why [`encode`] could not represent a spec: the field that does not fit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncodeError(pub &'static str);

impl core::fmt::Display for EncodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "boot config: {} does not fit its field", self.0)
    }
}

#[cfg(feature = "alloc")]
fn count_u16(n: usize, what: &'static str) -> Result<u16, EncodeError> {
    u16::try_from(n).map_err(|_| EncodeError(what))
}

#[cfg(feature = "alloc")]
fn len_u32(n: usize, what: &'static str) -> Result<u32, EncodeError> {
    u32::try_from(n).map_err(|_| EncodeError(what))
}

/// Encode a spec. Sections are written in the order of [`tag::ALL`]; a
/// decoder accepts any order.
///
/// # Errors
/// A count, length or bit field that its slot cannot hold.
#[cfg(feature = "alloc")]
pub fn encode(spec: &BootConfigSpec<'_>) -> Result<Vec<u8>, EncodeError> {
    let mut sections: Vec<(u32, Vec<u8>)> = Vec::new();
    sections.push((tag::GRAPH, encode_graph(spec)?));
    if let Some(hw) = spec.hardware {
        sections.push((tag::HARDWARE, hw.to_vec()));
    }
    if let Some(w) = spec.workloads {
        sections.push((tag::WORKLOADS, encode_workloads(w)?));
    }
    if let Some(e) = spec.envelope {
        sections.push((tag::ENVELOPE, encode_pool_entries(e, "envelope entries")?));
    }
    if let Some(d) = spec.demand {
        sections.push((tag::DEMAND, encode_pool_entries(d, "demand entries")?));
    }
    if let Some(a) = spec.assets {
        sections.push((tag::ASSETS, encode_assets(a)?));
    }
    if let Some(p) = spec.policy {
        crate::policy::decode(p).map_err(|_| EncodeError("policy"))?;
        sections.push((tag::POLICY, p.to_vec()));
    }

    let mut out = Vec::new();
    out.extend_from_slice(&MAGIC.to_le_bytes());
    out.extend_from_slice(&[0; 8]); // total_len, crc32: filled below
    out.extend_from_slice(&count_u16(sections.len(), "section count")?.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    for (t, payload) in &sections {
        out.extend_from_slice(&t.to_le_bytes());
        out.extend_from_slice(&len_u32(payload.len(), "section length")?.to_le_bytes());
        out.extend_from_slice(payload);
        out.resize(padded(out.len()), 0);
    }
    let total = len_u32(out.len(), "total_len")?;
    out[4..8].copy_from_slice(&total.to_le_bytes());
    let crc = crc32(&out[CRC_START..]);
    out[8..12].copy_from_slice(&crc.to_le_bytes());
    Ok(out)
}

#[cfg(feature = "alloc")]
fn encode_graph(spec: &BootConfigSpec<'_>) -> Result<Vec<u8>, EncodeError> {
    let mut p = Vec::new();
    p.push(u8::try_from(spec.domains.len()).map_err(|_| EncodeError("domain count"))?);
    p.push(0);
    p.extend_from_slice(&spec.tick_us.to_le_bytes());
    p.extend_from_slice(&spec.graph_sample_rate.to_le_bytes());
    p.extend_from_slice(&spec.retain.0.to_le_bytes());
    for d in spec.domains {
        if d.adaptive_flags & !ADAPTIVE_FLAGS_KNOWN != 0 {
            return Err(EncodeError("domain adaptive flags"));
        }
        p.extend_from_slice(&d.tick_us.to_le_bytes());
        p.extend_from_slice(&d.tick_min_us.to_le_bytes());
        p.extend_from_slice(&d.tick_max_us.to_le_bytes());
        p.push(d.exec_mode as u8);
        p.push(d.adaptive_flags);
    }
    let system = crate::graph::GraphSpec {
        creator_authority: false,
        owner_uid: [0; 16],
        state_cap: 0,
        buffer_cap: 0,
        ..spec.graph
    };
    let composed = crate::graph::encode(&system).map_err(|e| match e {
        crate::graph::EncodeError::Field(what) => EncodeError(what),
        crate::graph::EncodeError::BufferTooSmall { .. } => EncodeError("composed graph"),
    })?;
    p.extend_from_slice(&composed);
    Ok(p)
}

#[cfg(feature = "alloc")]
fn encode_workloads(w: &[WorkloadRecord<'_>]) -> Result<Vec<u8>, EncodeError> {
    let mut p = Vec::new();
    p.extend_from_slice(&count_u16(w.len(), "workload count")?.to_le_bytes());
    for r in w {
        p.extend_from_slice(&len_u32(r.blob.len(), "workload blob")?.to_le_bytes());
        p.push(0);
        if !r.endpoints.len().is_multiple_of(WORKLOAD_ENDPOINT_LEN) {
            return Err(EncodeError("workload endpoints"));
        }
        p.push(
            u8::try_from(r.endpoints.len() / WORKLOAD_ENDPOINT_LEN)
                .map_err(|_| EncodeError("workload endpoint count"))?,
        );
        p.extend_from_slice(r.endpoints);
        p.extend_from_slice(r.blob);
    }
    Ok(p)
}

#[cfg(feature = "alloc")]
fn encode_pool_entries(e: &[PoolEntry], what: &'static str) -> Result<Vec<u8>, EncodeError> {
    let mut p = Vec::new();
    p.extend_from_slice(&count_u16(e.len(), what)?.to_le_bytes());
    for x in e {
        p.extend_from_slice(&x.pool.to_le_bytes());
        p.extend_from_slice(&x.n.to_le_bytes());
    }
    Ok(p)
}

#[cfg(feature = "alloc")]
fn encode_assets(a: &[AssetFile<'_>]) -> Result<Vec<u8>, EncodeError> {
    let mut p = Vec::new();
    let count = count_u16(a.len(), "asset count")?;
    if count > ASSETS_MAX {
        return Err(EncodeError("asset count"));
    }
    p.extend_from_slice(&count.to_le_bytes());
    for (i, x) in a.iter().enumerate() {
        if !is_asset_name(x.name) || a[..i].iter().any(|y| y.name == x.name) {
            return Err(EncodeError("asset name"));
        }
        if x.path.is_empty() || x.path.contains(&0) {
            return Err(EncodeError("asset path"));
        }
        p.push(u8::try_from(x.name.len()).map_err(|_| EncodeError("asset name"))?);
        p.extend_from_slice(
            &u16::try_from(x.path.len())
                .map_err(|_| EncodeError("asset path"))?
                .to_le_bytes(),
        );
        p.extend_from_slice(x.name);
        p.extend_from_slice(x.path);
    }
    Ok(p)
}
