//! A provider-to-provider link: a channel the spawner makes between two
//! providers when the node image declares the pair, so that one hands the
//! other what it alone may open, and the runtime never holds it.
//!
//! The link is the same kind of channel a lane's control channel is
//! (whole messages up to [`PACKET_MAX`](super::PACKET_MAX) bytes, in
//! order, carrying handles). The runtime never sees it. A provider treats
//! what arrives on it as it treats what arrives on its lane: a peer's
//! word, copied out and checked before use.
//!
//! # The spawner's link channel
//!
//! A provider whose record declares a peer is started with one more
//! channel beside its lane: the **link channel**, from the spawner alone,
//! on which the spawner hands it each link to a peer (`PEER`). A provider
//! has one link to each of its peers, at most [`PEERS_MAX`] of them, and
//! knows each by its place in its record's list of peers. Each start of
//! either provider makes a fresh link: when a provider starts while a peer
//! of its runs, the spawner makes the pair and hands one end to each, the
//! peer's over the peer's link channel — so a provider that restarts is
//! linked again, and its peer learns of the new link from the spawner, never
//! from the runtime. A provider none of whose peers runs is handed nothing
//! until one starts. A link whose other end closes is the peer's end:
//! what the peer said over it no longer holds (its owners, its pictures are
//! gone with it). A `PEER` replaces the link held at the same place.
//!
//! | kind | body | from | meaning |
//! |---|---|---|---|
//! | `PEER` | `[at:u8]` + 1 handle | spawner, on the link channel | the provider's end of a fresh link to the peer at place `at` of its record's list, replacing any it held there |
//!
//! # The workload provider and the network provider
//!
//! The workload provider realises each owner's host process and opens a
//! handle that administers the owner's own network from inside the owner's
//! own domain, so the handle carries no authority over the host's; the
//! network provider gives the owner its address through it. A record of the
//! pair declares one peer, at place 0.
//!
//! | kind | body | from | meaning |
//! |---|---|---|---|
//! | `OWNER` | `[slot:u16][generation:u32][owner_uid:16][process:u32]` + 0 or 1 handle | workload provider | an owner's host process: the host's identifier of its root process (never 0), and a handle that administers the owner's network |
//! | `OWNER_GONE` | `[slot:u16][generation:u32]` | workload provider | that owner's process is gone |
//!
//! # A provider that draws and a provider that shows
//!
//! One provider draws pictures and the other shows them, both on one GPU,
//! and a finished picture goes from the first to the second in memory both
//! have open. The pair is an output of the drawing provider's module wired
//! to an input of the showing one's (`provider_args::PEERS`). The drawing
//! provider makes up to [`PICTURES_MAX`] pictures, its **slots**, and hands
//! each over once. From then on the messages say which side holds a slot,
//! and only the side that holds it touches its memory. Each side waits for
//! its own work on a picture before it gives the slot away, so neither
//! waits for the other's.
//!
//! | kind | body | from | meaning |
//! |---|---|---|---|
//! | `PICTURE` | `[slot:u8][0:u16][width:u32][height:u32][format:u32][bytes:u64][device:16][driver:16]` + 1 handle | drawing provider | here is the picture of `slot`, replacing any that slot had, in memory of `bytes` bytes on that GPU under that driver; the showing provider holds it |
//! | `FILLED` | `[slot:u8][0:u16][lease:u64]` | drawing provider | the slot's picture is the frame of `lease` (0: the picture that tests the path); the showing provider holds it |
//! | `FREE` | `[slot:u8]` | showing provider | the slot is the drawing provider's again |
//! | `REFUSED` | `[slot:u8][why:u8]` | showing provider | the slot's picture is forgotten, and why ([`refused`]); the slot is the drawing provider's again, with nothing in it |

pub use crate::host_provider::PEERS_MAX;

/// The spawner's `PEER`: a fresh link to one of its peers, its one handle.
pub const PEER: u8 = 3;

/// `PEER` carries exactly the provider's end of the link.
pub const PEER_HANDLES: usize = 1;

/// A `PEER` message, its handle aside.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Peer {
    /// The peer's place in the record's list of peers.
    pub at: u8,
}

impl Peer {
    /// Bytes of a `PEER` message.
    pub const LEN: usize = 1 + 1;

    pub fn encode(&self) -> [u8; Self::LEN] {
        [PEER, self.at]
    }

    /// The message, or `None` for a place past [`PEERS_MAX`].
    pub fn parse(p: &[u8]) -> Option<Peer> {
        match *p {
            [PEER, at] if usize::from(at) < PEERS_MAX => Some(Peer { at }),
            _ => None,
        }
    }
}

/// An owner's host process, and with it the handle of its network.
pub const OWNER: u8 = 1;
/// That owner's process is gone.
pub const OWNER_GONE: u8 = 2;

/// `OWNER` carries none, or the one handle that administers the owner's
/// network.
pub const OWNER_HANDLES_MAX: usize = 1;

/// An owner fact, as `OWNER` carries it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnerFact {
    pub slot: u16,
    pub generation: u32,
    pub owner_uid: [u8; 16],
    /// The host's identifier of the owner's root process, never 0: a fact
    /// is sent once that process exists.
    pub process: u32,
}

impl OwnerFact {
    /// Bytes of an `OWNER` message.
    pub const LEN: usize = 1 + 2 + 4 + 16 + 4;

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut p = [0u8; Self::LEN];
        p[0] = OWNER;
        p[1..3].copy_from_slice(&self.slot.to_le_bytes());
        p[3..7].copy_from_slice(&self.generation.to_le_bytes());
        p[7..23].copy_from_slice(&self.owner_uid);
        p[23..27].copy_from_slice(&self.process.to_le_bytes());
        p
    }

    pub fn parse(p: &[u8]) -> Option<OwnerFact> {
        if p.len() != Self::LEN || p[0] != OWNER {
            return None;
        }
        let process = u32::from_le_bytes([p[23], p[24], p[25], p[26]]);
        if process == 0 {
            return None;
        }
        let mut owner_uid = [0u8; 16];
        owner_uid.copy_from_slice(&p[7..23]);
        Some(OwnerFact {
            slot: u16::from_le_bytes([p[1], p[2]]),
            generation: u32::from_le_bytes([p[3], p[4], p[5], p[6]]),
            owner_uid,
            process,
        })
    }
}

/// An `OWNER_GONE` message.
pub fn owner_gone(slot: u16, generation: u32) -> [u8; 7] {
    let mut p = [0u8; 7];
    p[0] = OWNER_GONE;
    p[1..3].copy_from_slice(&slot.to_le_bytes());
    p[3..7].copy_from_slice(&generation.to_le_bytes());
    p
}

/// `(slot, generation)` of an `OWNER_GONE` message.
pub fn parse_owner_gone(p: &[u8]) -> Option<(u16, u32)> {
    if p.len() != 7 || p[0] != OWNER_GONE {
        return None;
    }
    Some((
        u16::from_le_bytes([p[1], p[2]]),
        u32::from_le_bytes([p[3], p[4], p[5], p[6]]),
    ))
}

/// A slot's picture, and with it the handle of its memory.
pub const PICTURE: u8 = 4;
/// A slot's picture is a finished frame.
pub const FILLED: u8 = 5;
/// A slot is the drawing provider's again.
pub const FREE: u8 = 6;
/// A slot's picture was not taken.
pub const REFUSED: u8 = 7;

/// The most pictures one link carries: one on the screen, one that waits to
/// replace it, and one being filled.
pub const PICTURES_MAX: usize = 3;

/// `PICTURE` carries exactly the handle of the picture's memory.
pub const PICTURE_HANDLES: usize = 1;

/// Why a picture was refused (`REFUSED`'s `why`).
pub mod refused {
    /// It is another GPU's, or was made under another driver.
    pub const OTHER_DEVICE: u8 = 1;
    /// This side's driver opens no picture of another process.
    pub const CANNOT_SHARE: u8 = 2;
    /// A size or format this side does not show.
    pub const SHAPE: u8 = 3;
    /// The picture that tests the path did not arrive as it was drawn.
    pub const PIXELS: u8 = 4;
}

/// Whether `slot` is one a link has.
fn slot_ok(slot: u8) -> bool {
    usize::from(slot) < PICTURES_MAX
}

/// A `PICTURE` message, its handle aside. What it says of the picture is the
/// drawing provider's word: the reader checks the size, the format and the
/// bytes against what it opens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Picture {
    pub slot: u8,
    /// Its size in pixels.
    pub width: u32,
    pub height: u32,
    /// Its format, one of the GPU contract's `FORMAT_*`.
    pub format: u32,
    /// The size of its memory.
    pub bytes: u64,
    /// The GPU it lies on and the driver that made it, as that driver names
    /// itself and the GPU to every process of the host.
    pub device: [u8; 16],
    pub driver: [u8; 16],
}

impl Picture {
    /// Bytes of a `PICTURE` message.
    pub const LEN: usize = 1 + 1 + 2 + 4 + 4 + 4 + 8 + 16 + 16;

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut p = [0u8; Self::LEN];
        p[0] = PICTURE;
        p[1] = self.slot;
        p[4..8].copy_from_slice(&self.width.to_le_bytes());
        p[8..12].copy_from_slice(&self.height.to_le_bytes());
        p[12..16].copy_from_slice(&self.format.to_le_bytes());
        p[16..24].copy_from_slice(&self.bytes.to_le_bytes());
        p[24..40].copy_from_slice(&self.device);
        p[40..56].copy_from_slice(&self.driver);
        p
    }

    /// The message, or `None` for a slot past [`PICTURES_MAX`] or a reserved
    /// byte that is not 0.
    pub fn parse(p: &[u8]) -> Option<Picture> {
        if p.len() != Self::LEN || p[0] != PICTURE || !slot_ok(p[1]) || p[2..4] != [0; 2] {
            return None;
        }
        let word = |at: usize| u32::from_le_bytes([p[at], p[at + 1], p[at + 2], p[at + 3]]);
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&p[16..24]);
        let mut device = [0u8; 16];
        device.copy_from_slice(&p[24..40]);
        let mut driver = [0u8; 16];
        driver.copy_from_slice(&p[40..56]);
        Some(Picture {
            slot: p[1],
            width: word(4),
            height: word(8),
            format: word(12),
            bytes: u64::from_le_bytes(bytes),
            device,
            driver,
        })
    }
}

/// A `FILLED` message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Filled {
    pub slot: u8,
    /// The lease of the frame the picture holds, as the frame's record names
    /// it; 0 for the picture that tests the path.
    pub lease: u64,
}

impl Filled {
    /// Bytes of a `FILLED` message.
    pub const LEN: usize = 1 + 1 + 2 + 8;

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut p = [0u8; Self::LEN];
        p[0] = FILLED;
        p[1] = self.slot;
        p[4..12].copy_from_slice(&self.lease.to_le_bytes());
        p
    }

    /// The message, or `None` for a slot past [`PICTURES_MAX`] or a reserved
    /// byte that is not 0.
    pub fn parse(p: &[u8]) -> Option<Filled> {
        if p.len() != Self::LEN || p[0] != FILLED || !slot_ok(p[1]) || p[2..4] != [0; 2] {
            return None;
        }
        let mut lease = [0u8; 8];
        lease.copy_from_slice(&p[4..12]);
        Some(Filled {
            slot: p[1],
            lease: u64::from_le_bytes(lease),
        })
    }
}

/// A `FREE` message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Free {
    pub slot: u8,
}

impl Free {
    /// Bytes of a `FREE` message.
    pub const LEN: usize = 1 + 1;

    pub fn encode(&self) -> [u8; Self::LEN] {
        [FREE, self.slot]
    }

    /// The message, or `None` for a slot past [`PICTURES_MAX`].
    pub fn parse(p: &[u8]) -> Option<Free> {
        match *p {
            [FREE, slot] if slot_ok(slot) => Some(Free { slot }),
            _ => None,
        }
    }
}

/// A `REFUSED` message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused {
    pub slot: u8,
    /// One of [`refused`].
    pub why: u8,
}

impl Refused {
    /// Bytes of a `REFUSED` message.
    pub const LEN: usize = 1 + 1 + 1;

    pub fn encode(&self) -> [u8; Self::LEN] {
        [REFUSED, self.slot, self.why]
    }

    /// The message, or `None` for a slot past [`PICTURES_MAX`] or a reason
    /// outside [`refused`].
    pub fn parse(p: &[u8]) -> Option<Refused> {
        match *p {
            [REFUSED, slot, why]
                if slot_ok(slot) && (refused::OTHER_DEVICE..=refused::PIXELS).contains(&why) =>
            {
                Some(Refused { slot, why })
            }
            _ => None,
        }
    }
}
