//! A dynamic lane's open set: what its provider has open for the lane's
//! consumer, as the runtime knows it, so that a provider ending is one the
//! consumer is told of and the next provider can carry on from.
//!
//! The set is made of *items*: a service, a connection, a command taken and
//! not yet answered. The provider numbers each, never the same number twice,
//! and keeps the runtime told of it by *notes*: a note is a record on the
//! lane's UP ring marked [`ring::NOTE`](super::ring::NOTE) that restates one
//! item whole. It is the runtime's alone and is never handed to the
//! consumer. An item has two parts, either of which may be empty:
//!
//! - `owed`: the event, a whole record of the lane, that the consumer is told
//!   if the provider ends while the item stands;
//! - `kept`: what the next provider needs to take the item up, in the
//!   provider's own terms, which the runtime does not read.
//!
//! An item may also have a *handle*, which its provider gave the runtime to
//! hold (`KEEP`): the thing itself, which then outlives the provider. An item
//! with nothing owed and nothing kept is no item: such a note removes it.
//!
//! A note is committed with the event it goes with, by one store of the
//! ring's producer index, so the runtime has both or neither. A provider
//! notes what it takes from the lane before it takes it: the note of a
//! command states how far the DOWN ring is then read, and the command is
//! released after. So when a provider ends, each command is either still on
//! the ring, and the next provider's, or stands in the open set, and owes its
//! answer.
//!
//! When a provider ends, an item whose handle the runtime holds and that has
//! something kept survives, and the consumer is told nothing of it. Of every
//! other item the consumer is told what is owed, in the order of their
//! numbers; an item with something kept then stays, owing nothing.
//!
//! # A note's bytes
//!
//! `[item: u64][taken: u64][owed_len: u8][owed][kept]`, little-endian, the
//! kept bytes the rest. `taken` is how far the DOWN ring is read, as its
//! consumer index counts.

/// Bytes before what is owed.
pub const HEAD: usize = 8 + 8 + 1;
/// The most bytes an item owes: one short event.
pub const OWED_MAX: usize = 32;
/// The most bytes an item keeps.
pub const KEPT_MAX: usize = 32;
/// Bytes of the longest note.
pub const MAX: usize = HEAD + OWED_MAX + KEPT_MAX;
/// What a lane's UP ring holds beyond the room its records need: the notes
/// of commands taken while the consumer reads nothing.
pub const ROOM: usize = 16 << 10;

/// One item, as a note states it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Note<'a> {
    /// The item's number.
    pub item: u64,
    /// How far the lane's DOWN ring is read.
    pub taken: u64,
    /// The event the consumer is told if the provider ends.
    pub owed: &'a [u8],
    /// What the next provider needs to take the item up.
    pub kept: &'a [u8],
}

impl<'a> Note<'a> {
    /// Write the note to `out`; its length, or `None` when a part is longer
    /// than it may be.
    pub fn encode(&self, out: &mut [u8; MAX]) -> Option<usize> {
        if self.owed.len() > OWED_MAX || self.kept.len() > KEPT_MAX {
            return None;
        }
        let parts: [&[u8]; 5] = [
            &self.item.to_le_bytes(),
            &self.taken.to_le_bytes(),
            &[self.owed.len() as u8],
            self.owed,
            self.kept,
        ];
        let mut at = 0;
        for part in parts {
            out.get_mut(at..at + part.len())?.copy_from_slice(part);
            at += part.len();
        }
        Some(at)
    }

    /// The note `p` is, or `None` when it is not exactly one.
    pub fn parse(p: &'a [u8]) -> Option<Note<'a>> {
        let (item, rest) = p.split_first_chunk::<8>()?;
        let (taken, rest) = rest.split_first_chunk::<8>()?;
        let (&owed_len, rest) = rest.split_first()?;
        let (owed, kept) = rest.split_at_checked(usize::from(owed_len))?;
        if owed.len() > OWED_MAX || kept.len() > KEPT_MAX {
            return None;
        }
        Some(Note {
            item: u64::from_le_bytes(*item),
            taken: u64::from_le_bytes(*taken),
            owed,
            kept,
        })
    }

    /// Whether it says the item is no more.
    pub fn is_drop(&self) -> bool {
        self.owed.is_empty() && self.kept.is_empty()
    }
}
