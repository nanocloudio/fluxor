//! SHA-256 and HMAC-SHA-256, one compression a step, over a message given
//! as parts: the running state and, for an HMAC, the inner digest kept
//! between steps, so a computation that paces its work can spread a hash's
//! compressions across calls (the technique of `rfc6979`, for any message).
//!
//! Each step assembles its block from the message's parts and the FIPS
//! 180-4 padding and compresses it, so the step count depends on the
//! message's length alone. The caller gives the same parts to every step
//! of one hash; the parts are read, never kept.

use crate::crypto::sha256::{compress, wipe_bytes};

const IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// The blocks SHA-256 compresses for a message of `len` bytes.
pub const fn sha256_blocks(len: usize) -> usize {
    // A shift: the SDK keeps clear of `div_ceil`.
    (len + 9 + 63) >> 6
}

/// The steps of an HMAC-SHA-256 over a message of `len` bytes: the inner
/// hash over the key block and the message, then the outer key block and
/// the outer block over the inner digest.
pub const fn hmac_sha256_steps(len: usize) -> usize {
    sha256_blocks(64 + len) + 2
}

/// The total length of `parts`.
fn parts_len(parts: &[&[u8]]) -> usize {
    let mut n = 0;
    for p in parts {
        n += p.len();
    }
    n
}

/// Copy bytes `from..` of the concatenation of `parts` into `dst`, until
/// `dst` is full or the parts end; the number copied.
fn gather(parts: &[&[u8]], from: usize, dst: &mut [u8]) -> usize {
    let mut skip = from;
    let mut at = 0;
    for p in parts {
        if at == dst.len() {
            break;
        }
        if skip >= p.len() {
            skip -= p.len();
            continue;
        }
        let src = &p[skip..];
        skip = 0;
        let room = dst.len() - at;
        let n = if src.len() < room { src.len() } else { room };
        dst[at..at + n].copy_from_slice(&src[..n]);
        at += n;
    }
    at
}

fn digest_bytes(h: &[u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 8 {
        let w = h[i].to_be_bytes();
        out[4 * i] = w[0];
        out[4 * i + 1] = w[1];
        out[4 * i + 2] = w[2];
        out[4 * i + 3] = w[3];
        i += 1;
    }
    out
}

fn wipe_words(w: &mut [u32; 8]) {
    let mut i = 0;
    while i < 8 {
        // SAFETY: `i < 8` indexes inside the array; volatile keeps the
        // stores.
        unsafe { core::ptr::write_volatile(w.as_mut_ptr().add(i), 0) };
        i += 1;
    }
}

/// A SHA-256 in hand: the running state and the block that runs next.
pub struct Sha256Job {
    h: [u32; 8],
    block: u16,
}

impl Sha256Job {
    pub const fn new() -> Self {
        Self { h: IV, block: 0 }
    }

    /// One compression of the hash of `head` (one whole block, when given)
    /// followed by the concatenation of `parts`. The digest when this step
    /// compressed the last block; the job then stands ready for a fresh
    /// hash. `head` is read only by the first step.
    pub fn step(&mut self, head: Option<&[u8; 64]>, parts: &[&[u8]]) -> Option<[u8; 32]> {
        let head_len = if head.is_some() { 64 } else { 0 };
        let len = head_len + parts_len(parts);
        let blocks = sha256_blocks(len);
        let b = usize::from(self.block);
        if b == 0 {
            self.h = IV;
        }
        let start = b * 64;
        let mut block = [0u8; 64];
        match head {
            Some(head) if start < head_len => block.copy_from_slice(head),
            _ => {
                if start < len {
                    gather(parts, start - head_len, &mut block);
                }
            }
        }
        if len >= start && len < start + 64 {
            block[len - start] = 0x80;
        }
        if b + 1 >= blocks {
            let bits = (len as u64 * 8).to_be_bytes();
            block[56..].copy_from_slice(&bits);
        }
        compress(&mut self.h, &block);
        wipe_bytes(&mut block);
        if b + 1 < blocks {
            self.block += 1;
            return None;
        }
        self.block = 0;
        let out = digest_bytes(&self.h);
        wipe_words(&mut self.h);
        Some(out)
    }

    /// Wipe the running state and stand ready for a fresh hash.
    pub fn zeroise(&mut self) {
        wipe_words(&mut self.h);
        *self = Self::new();
    }
}

impl Default for Sha256Job {
    fn default() -> Self {
        Self::new()
    }
}

/// An HMAC-SHA-256 in hand: the hash running, and the inner digest once
/// the inner hash is done.
pub struct HmacSha256Job {
    sha: Sha256Job,
    inner: [u8; 32],
    outer: bool,
}

/// `key`, at most one block, padded to a block and XORed with `pad`.
fn key_block(key: &[u8], pad: u8) -> [u8; 64] {
    let mut block = [pad; 64];
    for (b, k) in block.iter_mut().zip(key) {
        *b ^= *k;
    }
    block
}

impl HmacSha256Job {
    pub const fn new() -> Self {
        Self {
            sha: Sha256Job::new(),
            inner: [0; 32],
            outer: false,
        }
    }

    /// One compression of the HMAC under `key` (at most a block, 64 bytes)
    /// of the concatenation of `msg`. The MAC when this step completed it;
    /// the job then stands ready for a fresh HMAC.
    pub fn step(&mut self, key: &[u8], msg: &[&[u8]]) -> Option<[u8; 32]> {
        let first = self.sha.block == 0;
        if !self.outer {
            let mut kb = if first {
                key_block(key, 0x36)
            } else {
                [0u8; 64]
            };
            let done = self.sha.step(Some(&kb), msg);
            wipe_bytes(&mut kb);
            if let Some(mut d) = done {
                self.inner = d;
                wipe_bytes(&mut d);
                self.outer = true;
            }
            return None;
        }
        let mut kb = if first {
            key_block(key, 0x5c)
        } else {
            [0u8; 64]
        };
        let done = self.sha.step(Some(&kb), &[&self.inner]);
        wipe_bytes(&mut kb);
        if done.is_some() {
            self.zeroise();
        }
        done
    }

    /// Wipe the running state and the inner digest and stand ready for a
    /// fresh HMAC.
    pub fn zeroise(&mut self) {
        self.sha.zeroise();
        wipe_bytes(&mut self.inner);
        *self = Self::new();
    }
}

impl Default for HmacSha256Job {
    fn default() -> Self {
        Self::new()
    }
}
