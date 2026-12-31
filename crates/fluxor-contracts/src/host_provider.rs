//! A host-provider module's implementation record: how the host realises a
//! module whose manifest declares `[host_provider]` — an executable the host
//! runs, reached over a lane — as the composer writes it and the kernel's
//! host-provider hook reads it.
//!
//! The record rides the module's params TLV as one extended entry
//! ([`PARAMS_TAG`], after the basic section's terminator), so the kernel's
//! own tags (level, protection, restarts) stay where every reader finds them.
//! A module record carrying it is flagged `graph::MODULE_FLAG_HOST_PROVIDER`.
//!
//! ```text
//! magic u32 "FXHP" | flags u8 | overload u8 | lanes u8 | runtime_len u8
//! | pin [32] | serves_count u8 | channel_count u8 | args_len u16
//! | privileges u16
//! | runtime [runtime_len]
//! | contract u16 × serves_count
//! | (input u8 | output u8 | entry_len u8 | entry [entry_len]) × channel_count
//! | args [args_len]
//! ```
//!
//! Every integer is little-endian. `pin` is the SHA-256 of the provider
//! binary the image runs, meaningful when [`FLAG_PINNED`] is set (a check
//! image pins nothing, and the host refuses to start an unpinned provider).
//! A channel's `entry` is one `channel_table` item (`content_type:framing:
//! max_record`); `input` and `output` are the module's own port indices the
//! channel carries each way, [`NO_PORT`] for none. `args` is the provider's
//! argument (`provider_args` words). `privileges` are the named privileges
//! the host grants the provider (`privilege` bits, from the
//! manifest's `[host_provider] privileges`), and nothing else beyond an
//! ordinary process of its host; the host's spawner starts the provider
//! from this record as the image it read carries it, and the SHA-256 of
//! the record's bytes is the reference the runtime names it by
//! (`host_lane::spawner`). The runtime name and every entry are
//! ASCII; `args` is UTF-8. Bytes after `args`, an unknown flag, overload or
//! privilege, more than [`MAX_CHANNELS`] channels, or a channel carrying no port refuse
//! the record.

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

/// `"FXHP"` read as a little-endian u32.
pub const MAGIC: u32 = u32::from_le_bytes(*b"FXHP");

/// The extended params entry the record rides in.
pub const PARAMS_TAG: u8 = 0x48;

/// The instance state a host-provider module charges to the state arena:
/// what the host's hook holds for it there.
pub const STATE_BYTES: u32 = 64;

/// The most channels one record carries: one for each input and one for each
/// output a graph edge can name.
pub const MAX_CHANNELS: usize = 32;
const _: () = assert!(MAX_CHANNELS == 2 * (crate::graph::MAX_PORT_INDEX as usize + 1));

/// The most peers one provider is linked to.
pub const PEERS_MAX: usize = 8;

/// A channel side that carries no port.
pub const NO_PORT: u8 = 0xFF;

/// Bytes before the variable parts.
pub const HEAD_LEN: usize = 46;

/// Flag: `pin` names the binary the host may run.
pub const FLAG_PINNED: u8 = 0x01;
const FLAGS_KNOWN: u8 = FLAG_PINNED;

/// What a provider may do beyond an ordinary process of its host, by name.
/// The runtime grants a provider a set of these; each host's binding maps a
/// name to its own mechanism, and a name it cannot grant is not granted.
pub mod privilege {
    /// Administer a network: its addresses, routes and packet policy.
    pub const NETWORK_ADMIN: u16 = 1 << 0;
    /// Send and receive whole link-layer frames.
    pub const RAW_FRAMES: u16 = 1 << 1;
    /// Listen on the ports the host reserves for privileged services.
    pub const LOW_PORTS: u16 = 1 << 2;
    /// Read the host's input devices.
    pub const INPUT: u16 = 1 << 3;
    /// Drive the host's display and graphics devices.
    pub const DISPLAY: u16 = 1 << 4;
    /// Play and capture through the host's sound devices.
    pub const AUDIO: u16 = 1 << 5;
    /// Mount and unmount filesystems at the places the operator's policy
    /// names.
    pub const MOUNT: u16 = 1 << 6;
    /// Read and write any file beneath the volume roots the operator's
    /// policy names, whoever owns it, and give it an owner and a mode.
    pub const FILE_AUTHORITY: u16 = 1 << 7;
    /// Give a workload a sandbox of its own: its own namespaces, control
    /// group, root and mounts inside it.
    pub const ISOLATE: u16 = 1 << 8;
    /// Run a workload under an identity of the provider's range, other
    /// than the provider's own.
    pub const IDENTITY: u16 = 1 << 9;
    /// Every privilege defined.
    pub const KNOWN: u16 = NETWORK_ADMIN
        | RAW_FRAMES
        | LOW_PORTS
        | INPUT
        | DISPLAY
        | AUDIO
        | MOUNT
        | FILE_AUTHORITY
        | ISOLATE
        | IDENTITY;

    /// Every name [`from_name`] takes, in bit order.
    pub const NAMES: &[&str] = &[
        "network_admin",
        "raw_frames",
        "low_ports",
        "input",
        "display",
        "audio",
        "mount",
        "file_authority",
        "isolate",
        "identity",
    ];

    /// The bit a manifest's `[host_provider] privileges` name stands for:
    /// `network_admin`, `raw_frames`, `low_ports`, `input`, `display`,
    /// `audio`, `mount`, `file_authority`, `isolate`, `identity`.
    pub fn from_name(name: &str) -> Option<u16> {
        match name {
            "network_admin" => Some(NETWORK_ADMIN),
            "raw_frames" => Some(RAW_FRAMES),
            "low_ports" => Some(LOW_PORTS),
            "input" => Some(INPUT),
            "display" => Some(DISPLAY),
            "audio" => Some(AUDIO),
            "mount" => Some(MOUNT),
            "file_authority" => Some(FILE_AUTHORITY),
            "isolate" => Some(ISOLATE),
            "identity" => Some(IDENTITY),
            _ => None,
        }
    }

    /// The name of one privilege bit, for a stated reason.
    pub const fn name(bit: u16) -> &'static str {
        match bit {
            NETWORK_ADMIN => "network administration",
            RAW_FRAMES => "raw link-layer frames",
            LOW_PORTS => "privileged ports",
            INPUT => "input devices",
            DISPLAY => "display devices",
            AUDIO => "sound devices",
            MOUNT => "host mounts",
            FILE_AUTHORITY => "authority over volume files",
            ISOLATE => "workload sandboxes",
            IDENTITY => "workload identities",
            _ => "a privilege",
        }
    }
}

/// The selector name a host provider's layer of `contract` is keyed by,
/// for a contract the platform serves itself as well: `fs`, whose default
/// is the host's own file system for the node, while a host provider's `fs`
/// is the node's volumes, reached by binding the name `volumes`
/// (`kernel::BIND`); `workload`, whose default is the kernel's own graph
/// backend, while a host provider's runs workloads as host processes,
/// reached by binding the name `host`; and `host_process`, whose default is
/// the commands the node runs itself, while a host provider's states what
/// it realises of a host-process source, reached by `host` as well. `None`
/// for a contract the provider serves as its default.
pub fn keyed_by(contract: &str) -> Option<&'static str> {
    match contract {
        "fs" => Some(VOLUMES),
        "workload" | "host_process" => Some(HOST),
        _ => None,
    }
}

/// The name a host provider's `fs` is bound by: the node's volumes.
pub const VOLUMES: &str = "volumes";

/// The name a host provider's `workload` and `host_process` are bound by:
/// workloads run as host processes.
pub const HOST: &str = "host";

/// What the lane does with a record its provider's ring cannot take.
pub mod overload {
    /// Hold it, and so its producer.
    pub const BLOCK: u8 = 0;
    /// Drop the oldest record held.
    pub const DROP_OLDEST: u8 = 1;
    /// Drop the newest.
    pub const DROP_NEWEST: u8 = 2;
}

/// Why a record was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordError {
    /// Shorter than its head or its stated parts.
    Truncated,
    /// Not `"FXHP"`.
    Magic,
    /// An unknown flag or overload value.
    Field,
    /// More channels than [`MAX_CHANNELS`], or a channel with no port.
    Channels,
    /// A name or entry that is not ASCII, or an argument that is not UTF-8.
    Text,
    /// Bytes after the argument.
    Trailing,
    /// Too long for its length field (encoding).
    TooLong,
}

/// One channel: the table entry and the module ports it carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Channel<'a> {
    pub entry: &'a str,
    /// The input port whose records go to the provider, or [`NO_PORT`].
    pub input: u8,
    /// The output port the provider's records come out on, or [`NO_PORT`].
    pub output: u8,
}

/// A decoded record, borrowing from the bytes it was read from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record<'a> {
    pub runtime: &'a str,
    pub pin: Option<[u8; 32]>,
    pub overload: u8,
    /// Dynamic lanes the provider carries, reached by the module's name hash.
    pub lanes: u8,
    /// The named privileges the host grants it (`privilege`).
    pub privileges: u16,
    serves: &'a [u8],
    channels: &'a [u8],
    channel_count: usize,
    pub args: &'a str,
}

impl<'a> Record<'a> {
    /// The contracts the provider serves, in order.
    pub fn serves(&self) -> impl Iterator<Item = u16> + 'a {
        self.serves
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
    }

    /// How many contracts the provider serves.
    pub fn serves_count(&self) -> usize {
        self.serves.len() / 2
    }

    /// The channels, index = lane channel.
    pub fn channels(&self) -> Channels<'a> {
        Channels {
            rest: self.channels,
            left: self.channel_count,
        }
    }

    /// How many channels.
    pub fn channel_count(&self) -> usize {
        self.channel_count
    }
}

/// The channels of a [`Record`].
#[derive(Clone)]
pub struct Channels<'a> {
    rest: &'a [u8],
    left: usize,
}

impl<'a> Iterator for Channels<'a> {
    type Item = Channel<'a>;
    fn next(&mut self) -> Option<Channel<'a>> {
        if self.left == 0 {
            return None;
        }
        let (&input, r) = self.rest.split_first()?;
        let (&output, r) = r.split_first()?;
        let (&n, r) = r.split_first()?;
        let entry = r.get(..usize::from(n))?;
        self.rest = r.get(usize::from(n)..)?;
        self.left -= 1;
        Some(Channel {
            entry: core::str::from_utf8(entry).ok()?,
            input,
            output,
        })
    }
}

fn take(b: &[u8], n: usize) -> Result<(&[u8], &[u8]), RecordError> {
    if b.len() < n {
        return Err(RecordError::Truncated);
    }
    Ok(b.split_at(n))
}

fn ascii(b: &[u8]) -> Result<&str, RecordError> {
    if !b.is_ascii() {
        return Err(RecordError::Text);
    }
    core::str::from_utf8(b).map_err(|_| RecordError::Text)
}

/// Read `bytes` as a record, validating every part once.
pub fn decode(bytes: &[u8]) -> Result<Record<'_>, RecordError> {
    let (head, rest) = take(bytes, HEAD_LEN)?;
    if u32::from_le_bytes([head[0], head[1], head[2], head[3]]) != MAGIC {
        return Err(RecordError::Magic);
    }
    let flags = head[4];
    let overload = head[5];
    let lanes = head[6];
    let runtime_len = usize::from(head[7]);
    let mut pin = [0u8; 32];
    pin.copy_from_slice(&head[8..40]);
    let serves_count = usize::from(head[40]);
    let channel_count = usize::from(head[41]);
    let args_len = usize::from(u16::from_le_bytes([head[42], head[43]]));
    let privileges = u16::from_le_bytes([head[44], head[45]]);
    if flags & !FLAGS_KNOWN != 0
        || overload > overload::DROP_NEWEST
        || privileges & !privilege::KNOWN != 0
    {
        return Err(RecordError::Field);
    }
    if channel_count > MAX_CHANNELS {
        return Err(RecordError::Channels);
    }
    let (runtime, rest) = take(rest, runtime_len)?;
    let runtime = ascii(runtime)?;
    let (serves, rest) = take(rest, 2 * serves_count)?;
    let mut at = 0usize;
    for _ in 0..channel_count {
        let (h, r) = take(&rest[at..], 3)?;
        if h[0] == NO_PORT && h[1] == NO_PORT {
            return Err(RecordError::Channels);
        }
        let (entry, _) = take(r, usize::from(h[2]))?;
        ascii(entry)?;
        at += 3 + entry.len();
    }
    let (channels, rest) = rest.split_at(at);
    let (args, rest) = take(rest, args_len)?;
    let args = core::str::from_utf8(args).map_err(|_| RecordError::Text)?;
    if !rest.is_empty() {
        return Err(RecordError::Trailing);
    }
    Ok(Record {
        runtime,
        pin: (flags & FLAG_PINNED != 0).then_some(pin),
        overload,
        lanes,
        privileges,
        serves,
        channels,
        channel_count,
        args,
    })
}

/// What [`encode`] writes.
#[cfg(feature = "alloc")]
pub struct Spec<'a> {
    pub runtime: &'a str,
    pub pin: Option<[u8; 32]>,
    pub overload: u8,
    pub lanes: u8,
    /// The named privileges granted (`privilege` bits).
    pub privileges: u16,
    pub serves: &'a [u16],
    /// `(entry, input port, output port)`, [`NO_PORT`] for a side not carried.
    pub channels: &'a [(&'a str, u8, u8)],
    pub args: &'a str,
}

/// The record `spec` states. `TooLong` for a part past its length field,
/// `Channels` past [`MAX_CHANNELS`] or for a channel carrying no port,
/// `Text` for a name or entry that is not ASCII.
#[cfg(feature = "alloc")]
pub fn encode(spec: &Spec<'_>) -> Result<Vec<u8>, RecordError> {
    let byte = |n: usize| u8::try_from(n).map_err(|_| RecordError::TooLong);
    if spec.channels.len() > MAX_CHANNELS {
        return Err(RecordError::Channels);
    }
    if !spec.runtime.is_ascii() {
        return Err(RecordError::Text);
    }
    if spec.privileges & !privilege::KNOWN != 0 {
        return Err(RecordError::Field);
    }
    let mut out = Vec::new();
    out.extend_from_slice(&MAGIC.to_le_bytes());
    out.push(if spec.pin.is_some() { FLAG_PINNED } else { 0 });
    out.push(spec.overload);
    out.push(spec.lanes);
    out.push(byte(spec.runtime.len())?);
    out.extend_from_slice(&spec.pin.unwrap_or([0; 32]));
    out.push(byte(spec.serves.len())?);
    out.push(byte(spec.channels.len())?);
    let args_len = u16::try_from(spec.args.len()).map_err(|_| RecordError::TooLong)?;
    out.extend_from_slice(&args_len.to_le_bytes());
    out.extend_from_slice(&spec.privileges.to_le_bytes());
    out.extend_from_slice(spec.runtime.as_bytes());
    for c in spec.serves {
        out.extend_from_slice(&c.to_le_bytes());
    }
    for &(entry, input, output) in spec.channels {
        if input == NO_PORT && output == NO_PORT {
            return Err(RecordError::Channels);
        }
        if !entry.is_ascii() {
            return Err(RecordError::Text);
        }
        out.push(input);
        out.push(output);
        out.push(byte(entry.len())?);
        out.extend_from_slice(entry.as_bytes());
    }
    out.extend_from_slice(spec.args.as_bytes());
    Ok(out)
}

/// The record in an extended entry [`PARAMS_TAG`] of a params TLV, after the
/// basic section's terminator. `None` when the blob carries none.
pub fn find_in_params(params: &[u8]) -> Option<&[u8]> {
    let end = crate::params_tlv::terminator_at(params, params.len())?;
    let mut p = end + 2;
    while p + 4 <= params.len() {
        let tag = params[p];
        if params[p + 1] != 0 {
            return None;
        }
        let len = usize::from(u16::from_be_bytes([params[p + 2], params[p + 3]]));
        let payload = params.get(p + 4..p + 4 + len)?;
        if tag == PARAMS_TAG {
            return Some(payload);
        }
        p += 4 + len;
    }
    None
}
