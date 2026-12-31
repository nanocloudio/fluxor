// Byte ranges of a stream buffer.
//
// A stream's two buffers each start at a moving point: the send buffer at
// the first byte not acknowledged, the receive buffer at the first byte the
// application has not taken. Loss leaves holes in both. The receiver notes
// which bytes past a gap it holds, and the sender which sent bytes it owes
// again, each as a short sorted list of ranges measured from that point.

/// Ranges one stream half keeps. Eight losses apart in one flight of a
/// stream are more than a congestion window that is cut at the first of
/// them usually meets.
pub const MAX_STREAM_RANGES: usize = 8;

/// Up to `N` ranges `[start, end)` of a stream buffer: lowest first, none
/// empty, and no two overlapping or touching.
#[derive(Clone, Copy)]
pub struct Ranges<const N: usize> {
    at: [(u16, u16); N],
    n: u8,
}

// A range's ends are held in sixteen bits.
const _: () = assert!(BIDI_SEND_BUF <= u16::MAX as usize);
const _: () = assert!(BIDI_RECV_BUF <= u16::MAX as usize);
const _: () = assert!(UNI_SEND_BUF <= u16::MAX as usize);
const _: () = assert!(UNI_RECV_BUF <= u16::MAX as usize);

impl<const N: usize> Ranges<N> {
    pub const fn empty() -> Self {
        Self {
            at: [(0, 0); N],
            n: 0,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.n == 0
    }

    pub fn clear(&mut self) {
        self.n = 0;
    }

    fn list(&self) -> &[(u16, u16)] {
        self.at.get(..usize::from(self.n)).unwrap_or(&[])
    }

    /// Append a range above every one held, unless it is empty. False when
    /// there is no place for it.
    fn push(&mut self, start: u16, end: u16) -> bool {
        if start >= end {
            return true;
        }
        let Some(place) = self.at.get_mut(usize::from(self.n)) else {
            return false;
        };
        *place = (start, end);
        self.n += 1;
        true
    }

    /// The lowest range.
    pub fn first(&self) -> Option<(usize, usize)> {
        let &(start, end) = self.list().first()?;
        Some((usize::from(start), usize::from(end)))
    }

    /// One past the highest byte in any range; 0 with none.
    pub fn end(&self) -> usize {
        self.list().last().map_or(0, |&(_, end)| usize::from(end))
    }

    /// Bytes in the ranges together.
    pub fn bytes(&self) -> usize {
        self.list().iter().map(|&(s, e)| usize::from(e - s)).sum()
    }

    /// Add `[start, end)`, joining what it overlaps or touches. False, and
    /// nothing changed, when that would take one range more than `N`.
    pub fn insert(&mut self, start: usize, end: usize) -> bool {
        if start >= end {
            return true;
        }
        let (Ok(mut lo), Ok(mut hi)) = (u16::try_from(start), u16::try_from(end)) else {
            return false;
        };
        let mut out = Self::empty();
        let mut fits = true;
        let mut placed = false;
        for &(s, e) in self.list() {
            if e < lo {
                fits &= out.push(s, e);
            } else if s > hi {
                if !placed {
                    placed = true;
                    fits &= out.push(lo, hi);
                }
                fits &= out.push(s, e);
            } else {
                lo = lo.min(s);
                hi = hi.max(e);
            }
        }
        if !placed {
            fits &= out.push(lo, hi);
        }
        if fits {
            *self = out;
        }
        fits
    }

    /// Add `[start, end)`, and where that would take one range more than
    /// `N`, fill the smallest gap there is: the set then names some bytes
    /// nobody added, and none that were added are left out.
    pub fn insert_joining(&mut self, start: usize, end: usize) {
        if self.insert(start, end) {
            return;
        }
        let mut gap = (0, usize::MAX);
        let mut narrower = |from: usize, to: usize| {
            if from < to && to - from < gap.1 - gap.0 {
                gap = (from, to);
            }
        };
        let mut below: Option<usize> = None;
        for &(s, e) in self.list() {
            let (s, e) = (usize::from(s), usize::from(e));
            if let Some(below) = below {
                narrower(below, s);
            }
            // The gap between this range and the new one, on whichever
            // side it lies.
            narrower(e, start);
            narrower(end, s);
            below = Some(e);
        }
        self.insert(gap.0, gap.1);
        self.insert(start, end);
    }

    /// Take `[start, end)` out. A range it would split when there is no
    /// place for the second part is left whole.
    pub fn remove(&mut self, start: usize, end: usize) {
        let lo = u16::try_from(start).unwrap_or(u16::MAX);
        let hi = u16::try_from(end).unwrap_or(u16::MAX);
        if lo >= hi {
            return;
        }
        let mut out = Self::empty();
        for &(s, e) in self.list() {
            if !out.push(s, e.min(lo)) || !out.push(s.max(hi), e) {
                return;
            }
        }
        *self = out;
    }

    /// Take the lowest range out.
    pub fn pop_first(&mut self) {
        if let Some((_, end)) = self.first() {
            self.remove(0, end);
        }
    }

    /// The buffer's start moved up by `n` bytes: every range is `n` lower,
    /// and what lay below the new start is gone.
    pub fn shift(&mut self, n: usize) {
        let n = u16::try_from(n).unwrap_or(u16::MAX);
        let mut out = Self::empty();
        for &(s, e) in self.list() {
            out.push(s.saturating_sub(n), e.saturating_sub(n));
        }
        *self = out;
    }

    /// The lowest part of `[from, to)` that is in no range.
    pub fn first_gap(&self, from: usize, to: usize) -> Option<(usize, usize)> {
        let mut at = from;
        for &(s, e) in self.list() {
            let (s, e) = (usize::from(s), usize::from(e));
            if e <= at {
                continue;
            }
            if s > at {
                return (at < to).then_some((at, to.min(s)));
            }
            at = e;
        }
        (at < to).then_some((at, to))
    }
}
