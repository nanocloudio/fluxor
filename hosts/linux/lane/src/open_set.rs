//! A dynamic lane's open set (`fluxor_contracts::host_lane::note`) on this
//! host: one item as its provider states it ([`Item`]), the set as the
//! runtime keeps it ([`OpenSet`]), and an item handed to the provider that is
//! to take it up ([`Handed`]).

use std::collections::BTreeMap;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::atomic::{AtomicUsize, Ordering};

pub use fluxor_contracts::host_lane::note::{Note, KEPT_MAX, MAX, OWED_MAX};
use fluxor_contracts::host_lane::{handles, note, Resume, Resumed};

/// Sockets this process holds for its providers at once, over every lane,
/// and never more than half of what it may have open ([`room`]). One given
/// past them is not held: its item ends with the provider.
pub const HELD_MAX: usize = 1024;

/// Sockets held now, over every lane.
static HELD: AtomicUsize = AtomicUsize::new(0);

/// Whether this process may hold one more socket for a provider: what it
/// holds for others leaves it the descriptors it needs itself.
pub(crate) fn room() -> bool {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `lim` is writable for the call.
    let known = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } == 0;
    let half = usize::try_from(lim.rlim_cur / 2).unwrap_or(usize::MAX);
    known && HELD.load(Ordering::Relaxed) < half.min(HELD_MAX)
}

/// Up to `N` bytes in place.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Short<const N: usize> {
    len: u8,
    bytes: [u8; N],
}

impl<const N: usize> Short<N> {
    fn new(of: &[u8]) -> Short<N> {
        let mut bytes = [0; N];
        bytes[..of.len()].copy_from_slice(of);
        Short {
            len: of.len() as u8,
            bytes,
        }
    }

    fn get(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

impl<const N: usize> core::fmt::Debug for Short<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.get().fmt(f)
    }
}

/// One item of an open set, stated whole.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Item {
    /// The provider's number for it.
    pub number: u64,
    owed: Short<OWED_MAX>,
    kept: Short<KEPT_MAX>,
}

impl Item {
    /// Item `number`: `owed` is the event its consumer is told if the
    /// provider ends, `kept` what the next provider needs to take it up. A
    /// part longer than [`OWED_MAX`] or [`KEPT_MAX`] is a fault of the
    /// provider's own and panics.
    pub fn new(number: u64, owed: &[u8], kept: &[u8]) -> Item {
        Item {
            number,
            owed: Short::new(owed),
            kept: Short::new(kept),
        }
    }

    /// Item `number` is no more.
    pub fn gone(number: u64) -> Item {
        Item::new(number, &[], &[])
    }

    /// The event its consumer is told if the provider ends.
    pub fn owed(&self) -> &[u8] {
        self.owed.get()
    }

    /// What the next provider needs to take it up.
    pub fn kept(&self) -> &[u8] {
        self.kept.get()
    }

    /// The length of the note stating it.
    pub fn note_len(&self) -> usize {
        note::HEAD + self.owed().len() + self.kept().len()
    }

    /// Write the note stating it, the DOWN ring read to `taken`; its length.
    pub fn note(&self, taken: u64, out: &mut [u8; MAX]) -> usize {
        Note {
            item: self.number,
            taken,
            owed: self.owed(),
            kept: self.kept(),
        }
        .encode(out)
        .expect("an item's parts are within a note's")
    }
}

/// An item an earlier provider left open, handed to this one.
#[derive(Debug)]
pub struct Handed {
    pub number: u64,
    /// What the provider that opened it kept.
    pub kept: Vec<u8>,
    /// The thing itself, when the runtime held it.
    pub handle: Option<OwnedFd>,
}

/// A socket the runtime holds for an item. Closing it waits for nothing,
/// whatever its provider asked of the socket.
#[derive(Debug)]
struct Held(OwnedFd);

impl Held {
    fn new(socket: OwnedFd) -> Held {
        HELD.fetch_add(1, Ordering::Relaxed);
        Held(socket)
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        HELD.fetch_sub(1, Ordering::Relaxed);
        let none = libc::linger {
            l_onoff: 0,
            l_linger: 0,
        };
        // SAFETY: `none` is live for the call, its size given. A socket that
        // has no such option closes at once as it is.
        unsafe {
            libc::setsockopt(
                self.0.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_LINGER,
                (&raw const none).cast(),
                core::mem::size_of_val(&none) as libc::socklen_t,
            );
        }
    }
}

/// What a dynamic lane has open, as its provider's notes tell the runtime.
#[derive(Debug, Default)]
pub struct OpenSet {
    items: BTreeMap<u64, Item>,
    handles: BTreeMap<u64, Held>,
}

impl OpenSet {
    /// Whether nothing is open.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Items open.
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Handles held.
    pub fn held(&self) -> usize {
        self.handles.len()
    }

    /// The items, in the order of their numbers.
    pub fn items(&self) -> impl Iterator<Item = &Item> {
        self.items.values()
    }

    /// The item note `n` states is now as it says.
    pub fn state(&mut self, n: &Note<'_>) {
        if n.is_drop() {
            self.items.remove(&n.item);
        } else {
            self.items.insert(n.item, Item::new(n.item, n.owed, n.kept));
        }
    }

    /// Hold `handle` for item `number`.
    pub fn hold(&mut self, number: u64, handle: OwnedFd) {
        self.handles.insert(number, Held::new(handle));
    }

    /// Close the handle held for item `number`.
    pub fn let_go(&mut self, number: u64) {
        self.handles.remove(&number);
    }

    /// The provider has ended: the events its consumer is to be told, in the
    /// order of their items. What is left is what the next provider takes
    /// up: the items that survive as they were, and of the others those with
    /// something kept, owing nothing.
    pub fn end(&mut self) -> Vec<Vec<u8>> {
        let mut told = Vec::new();
        let handles = &self.handles;
        self.items.retain(|number, i| {
            if handles.contains_key(number) && !i.kept().is_empty() {
                return true;
            }
            if !i.owed().is_empty() {
                told.push(i.owed().to_vec());
            }
            *i = Item::new(*number, &[], i.kept());
            !i.kept().is_empty()
        });
        let items = &self.items;
        self.handles.retain(|number, _| items.contains_key(number));
        told
    }

    /// No provider takes any of it up: the events its consumer is to be told
    /// of everything still owed, in order. Nothing is left, and every handle
    /// is closed.
    pub fn give_up(&mut self) -> Vec<Vec<u8>> {
        self.handles.clear();
        std::mem::take(&mut self.items)
            .into_values()
            .filter(|i| !i.owed().is_empty())
            .map(|i| i.owed().to_vec())
            .collect()
    }

    /// The `RESUME` messages that hand the set to lane `key` of the next
    /// provider, each with the handles it carries: copies, the set keeping
    /// its own.
    pub fn resume(&self, key: u8) -> Vec<(Resume, Vec<&OwnedFd>)> {
        let mut out: Vec<(Resume, Vec<&OwnedFd>)> = Vec::new();
        for i in self.items.values().filter(|i| !i.kept().is_empty()) {
            let handle = self.handles.get(&i.number).map(|h| &h.0);
            let full = out
                .last()
                .is_none_or(|(r, h)| r.items.len() == Resume::ITEMS_MAX || h.len() == handles::MAX);
            if full {
                let items = Vec::new();
                out.push((Resume { key, items }, Vec::new()));
            }
            let Some((r, h)) = out.last_mut() else {
                break;
            };
            r.items.push(Resumed {
                item: i.number,
                held: handle.is_some(),
                kept: i.kept().to_vec(),
            });
            h.extend(handle);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn handle() -> OwnedFd {
        std::fs::File::open("/dev/null").unwrap().into()
    }

    fn set(items: &[(u64, &[u8], &[u8], bool)]) -> OpenSet {
        let mut s = OpenSet::default();
        for &(item, owed, kept, held) in items {
            if held {
                s.hold(item, handle());
            }
            s.state(&Note {
                item,
                taken: 0,
                owed,
                kept,
            });
        }
        s
    }

    fn left(s: &OpenSet) -> Vec<(u64, &[u8], &[u8])> {
        s.items
            .values()
            .map(|i| (i.number, i.owed(), i.kept()))
            .collect()
    }

    /// What survives, what is told and in which order, and what stays
    /// reserved: once, however often a provider ends before the next takes
    /// the set up.
    #[test]
    fn an_end_tells_what_is_owed_and_keeps_what_is_held() {
        let mut s = set(&[
            (7, b"lost", b"id", false),
            (1, b"served", b"listener", true),
            (9, b"refused", b"", false),
            (3, b"", b"id", false),
            (4, b"closing", b"", true),
        ]);
        assert_eq!(
            s.end(),
            [b"closing".to_vec(), b"lost".to_vec(), b"refused".to_vec()]
        );
        let after: Vec<(u64, &[u8], &[u8])> = vec![
            (1, b"served", b"listener"),
            (3, b"", b"id"),
            (7, b"", b"id"),
        ];
        assert_eq!(left(&s), after);
        assert_eq!(s.held(), 1, "nothing is held for what is no more");
        assert_eq!(s.end(), Vec::<Vec<u8>>::new());
        assert_eq!(left(&s), after);
        assert_eq!(s.give_up(), [b"served".to_vec()]);
        assert!(s.is_empty() && s.held() == 0);
    }

    /// A handle given for an item no note ever stated goes at the end, and
    /// one let go leaves its item to be told.
    #[test]
    fn a_handle_without_its_item_is_closed() {
        let mut s = set(&[(2, b"served", b"listener", true)]);
        s.hold(5, handle());
        s.let_go(2);
        assert_eq!(s.end(), [b"served".to_vec()]);
        assert_eq!(s.held(), 0);
        assert_eq!(left(&s), [(2, &b""[..], &b"listener"[..])]);
    }

    /// A set is handed on whole, in as many messages as it takes, each
    /// within what one carries.
    #[test]
    fn a_set_is_handed_on_whole() {
        let mut s = OpenSet::default();
        let n = 3 * Resume::ITEMS_MAX as u64;
        for item in 0..n {
            if item < 2 * handles::MAX as u64 {
                s.hold(item, handle());
            }
            s.state(&Note {
                item,
                taken: 0,
                owed: b"x",
                kept: &[1; KEPT_MAX],
            });
        }
        // One that keeps nothing is not the next provider's.
        s.state(&Note {
            item: n,
            taken: 0,
            owed: b"x",
            kept: &[],
        });
        let all = s.resume(6);
        let mut seen = 0;
        for (r, h) in &all {
            assert_eq!(r.key, 6);
            assert_eq!(r.items.iter().filter(|i| i.held).count(), h.len());
            assert!(r.encode().is_some(), "each is one message");
            for i in &r.items {
                assert_eq!(i.item, seen);
                assert_eq!(i.held, seen < 2 * handles::MAX as u64);
                seen += 1;
            }
        }
        assert_eq!(seen, n);
        assert!(OpenSet::default().resume(0).is_empty());
    }
}
