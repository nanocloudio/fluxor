//! The chip word: which cores are quiet, whether the last of them has
//! claimed the chip for a `chip` state, and a generation that every change
//! to the quiet moves. One word, so one read sees all three at once.
//!
//! ```text
//! bits 0..7   a quiet bit per core
//! bit  8      CLAIM: the last quiet core is entering a chip state
//! bits 9..31  the generation (wraps)
//! ```
//!
//! - A core writes its statement slot only while its quiet bit is clear,
//!   then sets the bit ([`Chip::quiet`]). The core whose bit completes the
//!   online set is the last: it reads every slot ([`Chip::fold`]) and
//!   selects for the chip.
//! - A core leaving its quiet clears its bit and moves the generation in
//!   one compare-and-swap ([`Chip::leave`]); a core coming online or going
//!   offline moves it too. So a word that has not changed proves no core
//!   left, came or went since it was read, and that every slot read under
//!   it is the one its core wrote before it set its bit.
//! - The last core claims the chip with a compare-and-swap of the word it
//!   read to the same word with CLAIM ([`Chip::claim`]). It fails, and the
//!   core backs off to its own `core` state, when anything moved since.
//! - While CLAIM is set no quiet bit clears: a core that wakes rings the
//!   claimer once (an entry not yet finished sees the ring at its last
//!   look and backs off) and waits for the claim to drop. The claimer drops
//!   it as soon as its entry is past the steps every core must be quiet
//!   for ([`Chip::release`]), and at the latest as it leaves.

use crate::atomic::{AtomicU32, Ordering};
use core::cell::UnsafeCell;
use fluxor_contracts::power::chip::{fold, Quiet};

/// The quiet bits.
pub const QUIET: u32 = 0xFF;
/// The claim bit.
pub const CLAIM: u32 = 1 << 8;
/// One step of the generation.
pub const GEN_ONE: u32 = 1 << 9;

/// The chip word, the online cores and each core's quiet, for `N` cores.
pub struct Chip<const N: usize> {
    word: AtomicU32,
    /// A bit per core that runs a domain loop.
    online: AtomicU32,
    /// The core holding the claim, plus one; 0 for none.
    holder: AtomicU32,
    slots: [UnsafeCell<Quiet>; N],
}

// SAFETY: each slot is written only by its own core while that core's quiet
// bit is clear, and read only under a word that shows the bit set; a read
// that raced a write is discarded, because the write was preceded by a
// leave that moved the generation the reader's claim compares.
unsafe impl<const N: usize> Sync for Chip<N> {}

impl<const N: usize> Default for Chip<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Chip<N> {
    /// Core 0 online, nothing quiet.
    pub const fn new() -> Self {
        assert!(N >= 1 && N <= 8, "a quiet bit per core, eight at most");
        Self {
            word: AtomicU32::new(0),
            online: AtomicU32::new(1),
            holder: AtomicU32::new(0),
            slots: [const { UnsafeCell::new(Quiet::IDLE) }; N],
        }
    }

    /// The word now.
    pub fn word(&self) -> u32 {
        self.word.load(Ordering::SeqCst)
    }

    /// The online cores, a bit each.
    pub fn online(&self) -> u32 {
        self.online.load(Ordering::SeqCst)
    }

    /// Whether `core` is quiet in the word.
    pub fn is_quiet(&self, core: usize) -> bool {
        core < N && self.word() & (1 << core) != 0
    }

    /// Core `core` comes online (`on`) or goes offline: the generation moves
    /// with it, so a claim read before the change fails. `ring` rings a
    /// claimer that holds the chip meanwhile.
    pub fn set_online(&self, core: usize, on: bool, ring: impl FnMut(usize)) {
        if core >= N {
            return;
        }
        let bit = 1u32 << core;
        if on {
            self.online.fetch_or(bit, Ordering::SeqCst);
        } else {
            self.online.fetch_and(!bit, Ordering::SeqCst);
        }
        self.change(usize::MAX, 0, ring);
    }

    /// Core `core` is quiet under `q`: its slot written, then its bit set.
    /// `Some(word)` when its bit completed the online set and no claim is
    /// held: it is the last, and `word` is what it claims under.
    pub fn quiet(&self, core: usize, q: Quiet) -> Option<u32> {
        if core >= N {
            return None;
        }
        // SAFETY: `core`'s own slot, written by `core` while its bit is clear
        // (see the `Sync` impl).
        unsafe { self.slots[core].get().write_volatile(q) };
        let bit = 1u32 << core;
        let prev = self.word.fetch_or(bit, Ordering::SeqCst);
        let word = prev | bit;
        let online = self.online.load(Ordering::SeqCst) & QUIET;
        (prev & bit == 0 && word & CLAIM == 0 && word & QUIET == online).then_some(word)
    }

    /// The chip's quiet under `word`: every quiet core's slot folded. Valid
    /// only while the word is still `word`, which [`Chip::claim`] checks.
    pub fn fold(&self, word: u32) -> Quiet {
        fold((0..N).filter(|&c| word & (1 << c) != 0).map(|c| {
            // SAFETY: core `c`'s bit is set in `word`; a read that races
            // its next write is discarded by the claim (see the `Sync` impl).
            unsafe { self.slots[c].get().read_volatile() }
        }))
    }

    /// Claim the chip for core `core` under `word`, the word it found itself
    /// last in: `Some(claimed)`, the word as claimed; none when anything
    /// moved since, and the core backs off.
    pub fn claim(&self, core: usize, word: u32) -> Option<u32> {
        let claimed = word | CLAIM;
        self.word
            .compare_exchange(word, claimed, Ordering::SeqCst, Ordering::SeqCst)
            .ok()?;
        self.holder.store(core as u32 + 1, Ordering::SeqCst);
        Some(claimed)
    }

    /// Whether the claim `claimed` still holds: the platform's look inside
    /// its masked region, beside its look at the rung word.
    pub fn holds(&self, claimed: u32) -> bool {
        self.word() == claimed
    }

    /// Drop the claim `core` holds, if it holds one: the cores may leave
    /// their quiet again.
    pub fn release(&self, core: usize) {
        if self
            .holder
            .compare_exchange(core as u32 + 1, 0, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            self.word.fetch_and(!CLAIM, Ordering::SeqCst);
        }
    }

    /// Core `core` leaves its quiet: its bit cleared and the generation moved
    /// in one step, a claim it holds dropped with them. A no-op when its bit
    /// is clear. A claim another core holds is waited out, its holder rung
    /// once (`ring`).
    pub fn leave(&self, core: usize, ring: impl FnMut(usize)) {
        if core >= N {
            return;
        }
        self.change(core, 1 << core, ring);
    }

    /// Clear `bit` (none: only move the generation) for `core` and move the
    /// generation, dropping `core`'s claim with it; while another core holds
    /// the claim, ring it once and wait.
    fn change(&self, core: usize, bit: u32, mut ring: impl FnMut(usize)) {
        let mine = core < N
            && self
                .holder
                .compare_exchange(core as u32 + 1, 0, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok();
        let mut rang = None;
        loop {
            let w = self.word.load(Ordering::SeqCst);
            if bit != 0 && w & bit == 0 && !(mine && w & CLAIM != 0) {
                return;
            }
            if w & CLAIM != 0 && !mine {
                let holder = self.holder.load(Ordering::SeqCst);
                if holder != 0 && rang != Some(w) {
                    ring(holder as usize - 1);
                    rang = Some(w);
                }
                core::hint::spin_loop();
                continue;
            }
            let claim = if mine { CLAIM } else { 0 };
            let next = (w & !bit & !claim).wrapping_add(GEN_ONE);
            if self
                .word
                .compare_exchange(w, next, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                return;
            }
        }
    }
}
