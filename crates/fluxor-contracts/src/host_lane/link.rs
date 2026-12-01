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
//! on which the spawner hands it each link to its peer (`PEER`). Each start
//! of either provider makes a fresh link: when a provider starts while its
//! peer runs, the spawner makes the pair and hands one end to each, the
//! peer's over the peer's link channel — so a provider that restarts is
//! linked again, and its peer learns of the new link from the spawner, never
//! from the runtime. A provider whose peer is not running is handed nothing
//! until the peer starts. A link whose other end closes is the peer's end:
//! what the peer said over it no longer holds (its owners are gone with
//! it). A provider holds one link at a time; a `PEER` replaces the one it
//! held.
//!
//! | kind | body | from | meaning |
//! |---|---|---|---|
//! | `PEER` | (none) + 1 handle | spawner, on the link channel | the provider's end of a fresh link to its peer, replacing any it held |
//!
//! The one pair the contract defines is the workload provider and the
//! network provider: the workload provider realises each owner's host
//! process and opens a handle that administers the owner's own network from
//! inside the owner's own domain, so the handle carries no authority over
//! the host's; the network provider gives the owner its address through it.
//!
//! | kind | body | from | meaning |
//! |---|---|---|---|
//! | `OWNER` | `[slot:u16][generation:u32][owner_uid:16][process:u32]` + 0 or 1 handle | workload provider | an owner's host process: the host's identifier of its root process (never 0), and a handle that administers the owner's network |
//! | `OWNER_GONE` | `[slot:u16][generation:u32]` | workload provider | that owner's process is gone |

/// The spawner's `PEER`: a fresh link to the peer, its one handle.
pub const PEER: u8 = 3;

/// `PEER` carries exactly the provider's end of the link.
pub const PEER_HANDLES: usize = 1;

/// A `PEER` message, its handle aside.
pub const fn peer() -> [u8; 1] {
    [PEER]
}

/// Whether `p` is a `PEER` message, its handle aside.
pub fn is_peer(p: &[u8]) -> bool {
    p == [PEER]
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
