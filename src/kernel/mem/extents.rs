//! Free extents: the one bookkeeping shape every kernel allocator keeps for
//! the memory it has handed back.
//!
//! A list of disjoint `[lo, hi)` ranges, sorted by address and coalesced as
//! they arrive, over storage the owner chooses: a fixed array for a host
//! test, a plan-sized [`Table`](super::table::Table) for an arena
//! ([`super::arena`]), a block carved for itself by the zone
//! ([`super::zone`]). Blocks one owner carved one beside another merge back
//! into a few extents as they are handed back, in any order, and a later
//! allocation takes from the smallest extent that holds it before the owner
//! takes fresh memory.
//!
//! Bytes the list cannot hold — a block that coalesces with nothing while
//! every slot is in use and is smaller than all of them, the sliver an
//! aligned take leaves above itself with no slot free for it, or a block that
//! overlaps one the list holds — are counted in
//! [`dropped`](FreeExtents::dropped) and never reused. An owner sizes its
//! list so this cannot happen: disjoint extents number at most one more than
//! the live blocks between them.
//!
//! Pure arithmetic: no statics, no locks, no `crate` paths, so a host test
//! drives it with the very functions the kernel runs.

/// One free range, `[lo, hi)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Extent {
    pub lo: usize,
    pub hi: usize,
}

impl Extent {
    /// An unused slot.
    pub const EMPTY: Self = Self { lo: 0, hi: 0 };

    const fn len(&self) -> usize {
        self.hi - self.lo
    }
}

/// The new carve floor for `bytes` at `align` below `floor`, in a range whose
/// bottom is `lo`. `None` when the range cannot hold it. `align` is a power of
/// two, raised to 16; the floor is rounded down to it.
pub const fn carve_down(floor: usize, lo: usize, bytes: usize, align: usize) -> Option<usize> {
    let align = if align < 16 { 16 } else { align };
    let Some(top) = floor.checked_sub(bytes) else {
        return None;
    };
    let new = top & !(align - 1);
    if new < lo {
        None
    } else {
        Some(new)
    }
}

/// Disjoint free extents over storage `S`, at most `S`'s length of them.
pub struct FreeExtents<S> {
    slots: S,
    len: usize,
    dropped: usize,
}

impl<const N: usize> FreeExtents<[Extent; N]> {
    /// An empty list of `N` slots.
    pub const fn new() -> Self {
        Self::over([Extent::EMPTY; N])
    }
}

impl<const N: usize> Default for FreeExtents<[Extent; N]> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S> FreeExtents<S> {
    /// An empty list over `slots`.
    pub const fn over(slots: S) -> Self {
        Self {
            slots,
            len: 0,
            dropped: 0,
        }
    }

    /// Extents held.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether no extent is held.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Bytes given back that the list could not hold.
    pub const fn dropped(&self) -> usize {
        self.dropped
    }

    /// Forget every extent and the drop count: the range they lay in is
    /// planned afresh.
    pub fn clear(&mut self) {
        self.len = 0;
        self.dropped = 0;
    }

    /// The storage.
    pub fn slots(&self) -> &S {
        &self.slots
    }

    /// The storage, for an owner that moves or sizes it.
    pub fn slots_mut(&mut self) -> &mut S {
        &mut self.slots
    }
}

impl<S: AsRef<[Extent]> + AsMut<[Extent]>> FreeExtents<S> {
    /// Slots the storage holds.
    pub fn capacity(&self) -> usize {
        self.slots.as_ref().len()
    }

    /// Extent `i` as `(lo, hi)`, in address order.
    pub fn get(&self, i: usize) -> Option<(usize, usize)> {
        if i < self.len {
            let e = self.slots.as_ref()[i];
            Some((e.lo, e.hi))
        } else {
            None
        }
    }

    /// Bytes held for reuse.
    pub fn bytes(&self) -> usize {
        self.slots.as_ref()[..self.len]
            .iter()
            .map(Extent::len)
            .sum()
    }

    fn remove(&mut self, i: usize) {
        let len = self.len;
        self.slots.as_mut().copy_within(i + 1..len, i);
        self.len -= 1;
    }

    fn insert(&mut self, i: usize, lo: usize, hi: usize) {
        let len = self.len;
        let s = self.slots.as_mut();
        s.copy_within(i..len, i + 1);
        s[i] = Extent { lo, hi };
        self.len += 1;
    }

    /// Hand back `[at, at + bytes)`. It joins the extent that ends where it
    /// starts and the one that starts where it ends. One that joins neither
    /// while the list is full replaces the smallest extent when it is larger,
    /// and is dropped otherwise. A block that overlaps an extent the list
    /// holds, or runs past the top of the address space, is a block handed
    /// back twice or never handed out: it is dropped, so the list never holds
    /// a byte twice and never hands one out twice.
    pub fn give(&mut self, at: usize, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let Some(end) = at.checked_add(bytes) else {
            self.dropped += bytes;
            return;
        };
        let cap = self.capacity();
        let s = self.slots.as_ref();
        let mut i = 0;
        while i < self.len && s[i].lo < at {
            i += 1;
        }
        let overlaps_prev = i > 0 && s[i - 1].hi > at;
        let overlaps_next = i < self.len && s[i].lo < end;
        if overlaps_prev || overlaps_next {
            self.dropped += bytes;
            return;
        }
        let joins_prev = i > 0 && s[i - 1].hi == at;
        let joins_next = i < self.len && s[i].lo == end;
        match (joins_prev, joins_next) {
            (true, true) => {
                let hi = s[i].hi;
                self.slots.as_mut()[i - 1].hi = hi;
                self.remove(i);
            }
            (true, false) => self.slots.as_mut()[i - 1].hi = end,
            (false, true) => self.slots.as_mut()[i].lo = at,
            (false, false) => {
                if self.len < cap {
                    self.insert(i, at, end);
                    return;
                }
                if self.len == 0 {
                    self.dropped += bytes;
                    return;
                }
                let mut smallest = 0;
                for k in 1..self.len {
                    if s[k].len() < s[smallest].len() {
                        smallest = k;
                    }
                }
                let small = s[smallest].len();
                if small >= bytes {
                    self.dropped += bytes;
                    return;
                }
                self.dropped += small;
                self.remove(smallest);
                let s = self.slots.as_ref();
                let mut i = 0;
                while i < self.len && s[i].lo < at {
                    i += 1;
                }
                self.insert(i, at, end);
            }
        }
    }

    /// Take `bytes` at `align` (a power of two, at least 16, as
    /// [`carve_down`] rounds it) off the top of the smallest extent that
    /// holds them, so a large extent is kept whole for a large ask. `None`
    /// when no extent does.
    pub fn take(&mut self, bytes: usize, align: usize) -> Option<usize> {
        if bytes == 0 {
            return None;
        }
        let cap = self.capacity();
        let s = self.slots.as_ref();
        let mut best: Option<(usize, usize)> = None;
        for (i, e) in s[..self.len].iter().enumerate() {
            if let Some(at) = carve_down(e.hi, e.lo, bytes, align) {
                if best.is_none_or(|(b, _)| e.len() < s[b].len()) {
                    best = Some((i, at));
                }
            }
        }
        let (i, at) = best?;
        let Extent { lo, hi } = s[i];
        let end = at + bytes;
        // What stays: the part below the block, and the sliver alignment
        // left above it.
        match (lo < at, end < hi) {
            (true, true) => {
                self.slots.as_mut()[i].hi = at;
                if self.len < cap {
                    self.insert(i + 1, end, hi);
                } else {
                    self.dropped += hi - end;
                }
            }
            (true, false) => self.slots.as_mut()[i].hi = at,
            (false, true) => self.slots.as_mut()[i].lo = end,
            (false, false) => self.remove(i),
        }
        Some(at)
    }

    /// The highest extent's base when that extent ends at `mark`, removing
    /// it: the free memory directly below a bump mark, which the mark
    /// retreats over instead of keeping it on the list.
    pub fn take_below(&mut self, mark: usize) -> Option<usize> {
        let last = self.len.checked_sub(1)?;
        let e = self.slots.as_ref()[last];
        if e.hi != mark {
            return None;
        }
        self.len = last;
        Some(e.lo)
    }

    /// Copy every extent into `to`, which holds at least [`len`](Self::len)
    /// slots: the list's storage is moving.
    pub fn copy_into(&self, to: &mut [Extent]) {
        to[..self.len].copy_from_slice(&self.slots.as_ref()[..self.len]);
    }
}
