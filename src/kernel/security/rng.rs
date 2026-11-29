//! The kernel's random pool: a SHA-256 ratchet its platform's entropy sources
//! seed, and that every draw stirs with whatever fresh source bytes the
//! platform has for it.
//!
//! No byte handed out is a source's raw output: each 32-byte block is a hash
//! of the pool, and the pool ratchets after every draw, so bytes already
//! handed out cannot be recomputed from it.
//!
//! A source reaches the pool one of two ways. A fast one (a TRNG answering in
//! microseconds) [`Pool::seed`]s it whole. A slow one (a ring oscillator that
//! gives a bit per ten microseconds) [`Pool::absorb`]s each sample as it is
//! taken, outside any module's step; the samples are conditioned into a
//! running hash, and only when they are credited with [`SEED_BITS`] of
//! entropy is that hash folded into the pool, so the pool never moves on a
//! guessable handful of bits. Until a source has seeded it the pool hands out
//! nothing: [`Pool::fill`] answers `EAGAIN`, and a caller asks again later.

use core::cell::UnsafeCell;

use super::crypto::sha256::{wipe_bytes, Sha256};
use crate::arch::atomic::{AtomicBool, Ordering};
use crate::kernel::sys::errno;

/// The entropy a slow source's samples must be credited with before they are
/// folded into the pool: the first fold seeds it, and each later one reseeds.
pub const SEED_BITS: u32 = 256;

/// Samples conditioned so far, not yet folded into the pool.
struct Pending {
    hash: Sha256,
    bits: u32,
}

/// One pool. Draws from any core serialise on its lock.
pub struct Pool {
    lock: AtomicBool,
    seeded: AtomicBool,
    state: UnsafeCell<[u8; 32]>,
    pending: UnsafeCell<Pending>,
}

// SAFETY: `state` and `pending` are read and written only by the holder of
// `lock`.
unsafe impl Sync for Pool {}

impl Pool {
    pub const fn new() -> Self {
        Pool {
            lock: AtomicBool::new(false),
            seeded: AtomicBool::new(false),
            state: UnsafeCell::new([0; 32]),
            pending: UnsafeCell::new(Pending {
                hash: Sha256::new(),
                bits: 0,
            }),
        }
    }

    fn with_state<R>(&self, f: impl FnOnce(&mut [u8; 32], &mut Pending) -> R) -> R {
        while self
            .lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        // SAFETY: the lock is held, so no other reference to either exists.
        let r = f(unsafe { &mut *self.state.get() }, unsafe {
            &mut *self.pending.get()
        });
        self.lock.store(false, Ordering::Release);
        r
    }

    /// Mix `material` into the pool at once. `entropic` says whether any of
    /// it came from an entropy source (a timer reading alone does not): only
    /// then is the pool seeded and drawable.
    pub fn seed(&self, material: &[&[u8]], entropic: bool) {
        self.with_state(|state, _| {
            let mut h = Sha256::new();
            h.update(state);
            for m in material {
                h.update(m);
            }
            *state = digest_wiped(&mut h);
        });
        if entropic {
            self.seeded.store(true, Ordering::Release);
        }
    }

    /// Condition `raw`, a slow source's samples, credited with `bits` of
    /// entropy. Once the samples absorbed since the last fold are credited
    /// with [`SEED_BITS`], their hash is folded into the pool, which seeds
    /// it. Returns whether this call folded.
    pub fn absorb(&self, raw: &[u8], bits: u32) -> bool {
        let folded = self.with_state(|state, pending| {
            pending.hash.update(raw);
            pending.bits = pending.bits.saturating_add(bits);
            if pending.bits < SEED_BITS {
                return false;
            }
            let mut digest = digest_wiped(&mut pending.hash);
            pending.bits = 0;
            let mut h = Sha256::new();
            h.update(state);
            h.update(&[3]);
            h.update(&digest);
            *state = digest_wiped(&mut h);
            wipe_bytes(&mut digest);
            true
        });
        if folded {
            self.seeded.store(true, Ordering::Release);
        }
        folded
    }

    /// Whether a source has seeded the pool.
    pub fn seeded(&self) -> bool {
        self.seeded.load(Ordering::Acquire)
    }

    /// Fill `buf` from the pool, stirred with `fresh` (a draw's own source
    /// bytes, empty where the platform has none to give per draw). Returns 0,
    /// or `EAGAIN` while no source has seeded the pool: the
    /// `HalOps::csprng_fill` contract.
    pub fn fill(&self, buf: &mut [u8], fresh: &[u8]) -> i32 {
        if !self.seeded() {
            return errno::EAGAIN;
        }
        self.with_state(|state, _| {
            for (block, chunk) in (0u64..).zip(buf.chunks_mut(32)) {
                let mut h = Sha256::new();
                h.update(state);
                h.update(&[1]);
                h.update(&block.to_le_bytes());
                h.update(fresh);
                let mut out = digest_wiped(&mut h);
                chunk.copy_from_slice(&out[..chunk.len()]);
                wipe_bytes(&mut out);
            }
            let mut h = Sha256::new();
            h.update(state);
            h.update(&[2]);
            h.update(fresh);
            *state = digest_wiped(&mut h);
        });
        0
    }
}

/// `h`'s digest, with `h` wiped: nothing hashed into the pool stays behind
/// in a hasher.
fn digest_wiped(h: &mut Sha256) -> [u8; 32] {
    let d = h.finalize_in_place();
    h.wipe();
    d
}

impl Default for Pool {
    fn default() -> Self {
        Self::new()
    }
}
