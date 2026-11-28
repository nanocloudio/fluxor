//! The kernel's random pool: a SHA-256 ratchet a platform seeds once from its
//! entropy sources and stirs with fresh source bytes on every draw.
//!
//! No byte handed out is a source's raw output: each 32-byte block is a hash
//! of the pool, and the pool ratchets after every draw, so bytes already
//! handed out cannot be recomputed from it. A pool no source seeded hands out
//! nothing: [`Pool::fill`] answers -1, and the callers (the key vault, sealing
//! nonces) refuse rather than run on guessable bytes.

use core::cell::UnsafeCell;

use super::crypto::sha256::Sha256;
use crate::arch::atomic::{AtomicBool, Ordering};

/// One pool. Draws from any core serialise on its lock.
pub struct Pool {
    lock: AtomicBool,
    seeded: AtomicBool,
    state: UnsafeCell<[u8; 32]>,
}

// SAFETY: `state` is read and written only by the holder of `lock`.
unsafe impl Sync for Pool {}

impl Pool {
    pub const fn new() -> Self {
        Pool {
            lock: AtomicBool::new(false),
            seeded: AtomicBool::new(false),
            state: UnsafeCell::new([0; 32]),
        }
    }

    fn with_state<R>(&self, f: impl FnOnce(&mut [u8; 32]) -> R) -> R {
        while self
            .lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        // SAFETY: the lock is held, so no other reference to `state` exists.
        let r = f(unsafe { &mut *self.state.get() });
        self.lock.store(false, Ordering::Release);
        r
    }

    /// Mix `material` into the pool. `entropic` says whether any of it came
    /// from an entropy source (a timer reading alone does not): only then is
    /// the pool seeded and drawable.
    pub fn seed(&self, material: &[&[u8]], entropic: bool) {
        self.with_state(|state| {
            let mut h = Sha256::new();
            h.update(state);
            for m in material {
                h.update(m);
            }
            *state = h.finalize();
        });
        if entropic {
            self.seeded.store(true, Ordering::Release);
        }
    }

    /// Whether a source has seeded the pool.
    pub fn seeded(&self) -> bool {
        self.seeded.load(Ordering::Acquire)
    }

    /// Fill `buf` from the pool, stirred with `fresh` (a draw's own source
    /// bytes, empty where the platform has none to give per draw). Returns 0,
    /// or -1 when no source has seeded the pool — the `HalOps::csprng_fill`
    /// contract.
    pub fn fill(&self, buf: &mut [u8], fresh: &[u8]) -> i32 {
        if !self.seeded() {
            return -1;
        }
        self.with_state(|state| {
            for (block, chunk) in (0u64..).zip(buf.chunks_mut(32)) {
                let mut h = Sha256::new();
                h.update(state);
                h.update(&[1]);
                h.update(&block.to_le_bytes());
                h.update(fresh);
                let out = h.finalize();
                chunk.copy_from_slice(&out[..chunk.len()]);
            }
            let mut h = Sha256::new();
            h.update(state);
            h.update(&[2]);
            h.update(fresh);
            *state = h.finalize();
        });
        0
    }
}

impl Default for Pool {
    fn default() -> Self {
        Self::new()
    }
}
