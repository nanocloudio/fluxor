//! The spawner: the one process of a host that holds the privilege the node
//! was started with, and the parent of every provider.
//!
//! The runtime runs node modules that parse untrusted input, so the lane
//! contract assumes it may be compromised once it has started parsing. What
//! decides which provider runs, with which privileges, arguments and
//! environment, therefore never comes from the runtime: it comes from the
//! spawner, which reads it from the operator before the runtime parses
//! anything.
//!
//! # Terms
//!
//! - **Spawner.** Started by the runtime first, before the runtime reads
//!   any argument, file or image, as a process of its own (its own address
//!   space, never a copy of the runtime's). It reads the operator's policy
//!   and the node image itself, and builds its allow-list of records from
//!   them. It starts every provider, each with exactly what that provider's
//!   record and the policy grant, and starts nothing else.
//! - **Session.** One spawner and one client, the runtime that started it.
//!   The spawner authenticates its client when the session opens and serves
//!   no other. The session ends when its channel reaches its end, from
//!   either side: the spawner then ends, and every provider of the session
//!   ends with it (the lane's *Lifetime*). The runtime treats the
//!   spawner's end as fatal. The spawner ignores the interrupts a terminal
//!   or a process group delivers: the runtime's ordered stop drives it.
//! - **Control channel.** The same kind of channel a lane's is (whole
//!   messages up to [`PACKET_MAX`](super::PACKET_MAX) bytes, in order,
//!   carrying handles), joining the runtime and the spawner alone.
//! - **Record.** What the spawner starts a provider from, whole and its
//!   own: the implementation record (`host_provider`: runtime name, pin,
//!   privileges, arguments) of the image it read, joined with what the
//!   host's binding states for that runtime name (the environment names
//!   passed from the spawner's own environment, whether it serves the
//!   run's terminal, the identity it runs under) and the words the spawner
//!   tells from the operator's policy. The runtime names a record by its
//!   **record reference**: the SHA-256 of the implementation record's bytes
//!   as the image carries them. No field of a record crosses from the
//!   runtime.
//! - **Told words.** The runtime may add, for the provider it asks for,
//!   only words that carry no authority ([`RUNTIME_TOLD`]: its clock origin
//!   and the sizes of the mailbox ports the graph edges give). A `SPAWN`
//!   with any other word is refused.
//! - **Execution.** The spawner finds the provider's binary by the record's
//!   runtime name in the policy's provider directory itself, refusing any
//!   path that leaves that directory or passes through an alias, and runs
//!   exactly the bytes it hashed against the record's pin (the lane's
//!   *Execution*).
//! - **Identity.** No provider runs as the host's most privileged user. A
//!   provider runs under an identity the policy names and holds the named
//!   privileges of its record, which the binding maps to its own
//!   mechanisms, and nothing else. A provider holding a secret runs under
//!   an identity of its own that the runtime cannot inspect.
//! - **Child.** The spawner's name for a provider it started, issued in
//!   `SPAWNED`, never reused within a session. `SIGNAL` and `EXITED` name
//!   children, never the host's process identifiers; a child the spawner
//!   did not start in this session is no child.
//! - **Records are the image's.** The image the spawner read at the
//!   session's start is authoritative: it came from the operator before the
//!   runtime existed, and its signature, when the host has a signing root,
//!   guards it at rest. The spawner's record set is fixed for its session:
//!   a live add carries no host provider (the kernel refuses one, and so
//!   does the composer); host providers enter with the node image, at boot
//!   or by a signed image-slot update followed by a session restart.
//! - **Link.** A provider-to-provider channel the spawner makes between two
//!   providers when the image declares the pair (a record's `link` argument
//!   names its peer's module, or two records name each other's instance in
//!   their `provider_args::PEERS`), handed to each as it starts, beside its
//!   lane: a duplex channel that keeps message boundaries and carries
//!   handles, as [`super::link`] states. The runtime never holds either
//!   end.
//!
//! # Messages
//!
//! Every message is one control-channel message, its first byte the kind.
//! Every integer is little-endian.
//!
//! | kind | body | from | meaning |
//! |---|---|---|---|
//! | `IMAGE` | `[reason: UTF-8]` + 0 or 1 handle | spawner, first | the image bytes it read, sealed (the runtime runs exactly these); with no handle, it could not read the image, and why |
//! | `SPAWN` | `[request:u32][instance:u16][record:32][told_len:u16][told]` + 1 handle | runtime | start the provider of record reference `record` for module instance `instance`, on that lane end (the handle), told `told` (`provider_args` words, [`RUNTIME_TOLD`] only) |
//! | `SPAWNED` | `[request:u32][child:u32][process:u32]` | spawner | started as `child`; `process` is the host's identifier of it, stated for logs alone |
//! | `REFUSED` | `[request:u32][reason:u8][why: UTF-8]` | spawner | not started ([`refused`]) |
//! | `EXITED` | `[child:u32][status:i32]` | spawner | `child` has ended: its exit status, or the negated number of the host signal that ended it |
//! | `SIGNAL` | `[child:u32][signal:u8]` | runtime | end `child` ([`signal`]); a child that is not, or no longer, running is ignored |

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

pub const IMAGE: u8 = 64;
pub const SPAWN: u8 = 65;
pub const SPAWNED: u8 = 66;
pub const REFUSED: u8 = 67;
pub const EXITED: u8 = 68;
pub const SIGNAL: u8 = 69;

/// The only words the runtime may tell a provider through `SPAWN`: those
/// that carry no authority.
pub const RUNTIME_TOLD: &[&str] = &["clock_origin_us", "mailbox_bytes"];

/// The handles each message carries.
pub mod handles {
    /// `IMAGE`: the sealed image, or none when it could not be read.
    pub const IMAGE_MAX: usize = 1;
    /// `SPAWN`: the provider's end of its lane's control channel.
    pub const SPAWN: usize = 1;
}

/// `SIGNAL`'s signals.
pub mod signal {
    /// Finish and exit.
    pub const TERM: u8 = 1;
    /// End now.
    pub const KILL: u8 = 2;
}

/// `REFUSED` reasons.
pub mod refused {
    /// No record by that reference: the image the spawner read carries
    /// none.
    pub const UNKNOWN: u8 = 1;
    /// A told word the runtime may not tell, or words that do not parse.
    pub const TOLD: u8 = 2;
    /// No provider binary of the record's runtime name in the provider
    /// directory, or one reached only through an alias.
    pub const ABSENT: u8 = 3;
    /// The binary is not the one the record pins.
    pub const PIN: u8 = 4;
    /// No identity the policy allows the provider to run under.
    pub const IDENTITY: u8 = 5;
    /// The process did not start.
    pub const START: u8 = 6;
    /// The message carried another number or kind of handles.
    pub const HANDLES: u8 = 7;
    /// A message the spawner does not take.
    pub const PROTOCOL: u8 = 8;
}

/// A `SPAWN` message, its handle aside.
#[cfg(feature = "alloc")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spawn {
    pub request: u32,
    pub instance: u16,
    pub record: [u8; 32],
    pub told: Vec<u8>,
}

#[cfg(feature = "alloc")]
impl Spawn {
    /// Bytes before the told words.
    pub const HEAD: usize = 1 + 4 + 2 + 32 + 2;

    /// The message, or `None` when the told words do not fit one.
    pub fn encode(&self) -> Option<Vec<u8>> {
        if self.told.len() > super::PACKET_MAX - Self::HEAD {
            return None;
        }
        let mut p = Vec::with_capacity(Self::HEAD + self.told.len());
        p.push(SPAWN);
        p.extend_from_slice(&self.request.to_le_bytes());
        p.extend_from_slice(&self.instance.to_le_bytes());
        p.extend_from_slice(&self.record);
        p.extend_from_slice(&(self.told.len() as u16).to_le_bytes());
        p.extend_from_slice(&self.told);
        Some(p)
    }

    pub fn parse(p: &[u8]) -> Option<Spawn> {
        if p.len() < Self::HEAD || p[0] != SPAWN {
            return None;
        }
        let told_len = usize::from(u16::from_le_bytes([p[39], p[40]]));
        if p.len() != Self::HEAD + told_len {
            return None;
        }
        let mut record = [0u8; 32];
        record.copy_from_slice(&p[7..39]);
        Some(Spawn {
            request: u32::from_le_bytes([p[1], p[2], p[3], p[4]]),
            instance: u16::from_le_bytes([p[5], p[6]]),
            record,
            told: p[Self::HEAD..].to_vec(),
        })
    }
}

/// A `SPAWNED` message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Spawned {
    pub request: u32,
    pub child: u32,
    /// The host's identifier of the process: for statement alone.
    pub process: u32,
}

impl Spawned {
    pub const LEN: usize = 1 + 4 + 4 + 4;

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut p = [0u8; Self::LEN];
        p[0] = SPAWNED;
        p[1..5].copy_from_slice(&self.request.to_le_bytes());
        p[5..9].copy_from_slice(&self.child.to_le_bytes());
        p[9..13].copy_from_slice(&self.process.to_le_bytes());
        p
    }

    pub fn parse(p: &[u8]) -> Option<Spawned> {
        if p.len() != Self::LEN || p[0] != SPAWNED {
            return None;
        }
        Some(Spawned {
            request: u32::from_le_bytes([p[1], p[2], p[3], p[4]]),
            child: u32::from_le_bytes([p[5], p[6], p[7], p[8]]),
            process: u32::from_le_bytes([p[9], p[10], p[11], p[12]]),
        })
    }
}

/// A `REFUSED` message.
#[cfg(feature = "alloc")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    pub request: u32,
    pub reason: u8,
    /// Why, for the runtime's log.
    pub why: Vec<u8>,
}

#[cfg(feature = "alloc")]
impl Refused {
    pub const HEAD: usize = 1 + 4 + 1;

    /// The message; a reason longer than one message carries is cut.
    pub fn encode(&self) -> Vec<u8> {
        let room = super::PACKET_MAX - Self::HEAD;
        let why = &self.why[..self.why.len().min(room)];
        let mut p = Vec::with_capacity(Self::HEAD + why.len());
        p.push(REFUSED);
        p.extend_from_slice(&self.request.to_le_bytes());
        p.push(self.reason);
        p.extend_from_slice(why);
        p
    }

    pub fn parse(p: &[u8]) -> Option<Refused> {
        if p.len() < Self::HEAD || p[0] != REFUSED {
            return None;
        }
        Some(Refused {
            request: u32::from_le_bytes([p[1], p[2], p[3], p[4]]),
            reason: p[5],
            why: p[Self::HEAD..].to_vec(),
        })
    }
}

/// An `EXITED` message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Exited {
    pub child: u32,
    pub status: i32,
}

impl Exited {
    pub const LEN: usize = 1 + 4 + 4;

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut p = [0u8; Self::LEN];
        p[0] = EXITED;
        p[1..5].copy_from_slice(&self.child.to_le_bytes());
        p[5..9].copy_from_slice(&self.status.to_le_bytes());
        p
    }

    pub fn parse(p: &[u8]) -> Option<Exited> {
        if p.len() != Self::LEN || p[0] != EXITED {
            return None;
        }
        Some(Exited {
            child: u32::from_le_bytes([p[1], p[2], p[3], p[4]]),
            status: i32::from_le_bytes([p[5], p[6], p[7], p[8]]),
        })
    }
}

/// A `SIGNAL` message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signal {
    pub child: u32,
    /// One of [`signal`].
    pub signal: u8,
}

impl Signal {
    pub const LEN: usize = 1 + 4 + 1;

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut p = [0u8; Self::LEN];
        p[0] = SIGNAL;
        p[1..5].copy_from_slice(&self.child.to_le_bytes());
        p[5] = self.signal;
        p
    }

    /// The message, or `None` for any signal outside [`signal`].
    pub fn parse(p: &[u8]) -> Option<Signal> {
        if p.len() != Self::LEN || p[0] != SIGNAL || !matches!(p[5], signal::TERM | signal::KILL) {
            return None;
        }
        Some(Signal {
            child: u32::from_le_bytes([p[1], p[2], p[3], p[4]]),
            signal: p[5],
        })
    }
}

/// Whether every word of `told` (`provider_args` words) is one the runtime
/// may tell ([`RUNTIME_TOLD`]). Words that do not parse are not.
#[cfg(feature = "alloc")]
pub fn told_admissible(told: &str) -> bool {
    match crate::provider_args::parse(told) {
        Ok(words) => words
            .iter()
            .all(|(k, _)| RUNTIME_TOLD.contains(&k.as_str())),
        Err(_) => false,
    }
}
