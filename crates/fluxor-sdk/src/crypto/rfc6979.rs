//! The RFC 6979 §3.2 nonce generator for a 256-bit group order, one
//! SHA-256 compression a step: the K and V of its HMAC-DRBG, the running
//! hash and the inner digest of the HMAC in hand kept between steps, so a
//! signer that paces its work can spread a nonce's compressions across
//! calls.
//!
//! An HMAC-SHA-256 under the 32-byte K is the inner key block, the
//! message's blocks with their padding, the outer key block and the outer
//! block over the inner digest: five compressions for the 97-byte rounds of
//! steps d. and f., four for the 32- and 33-byte messages. A nonce without
//! a retry is 22 compressions.
//!
//! The private key and the hash are given again to each step rather than
//! kept. A candidate is offered once V is ready; the caller checks it lies
//! in `[1, n-1]` and either takes it or rejects it, which runs the
//! retry's two HMACs before the next candidate (RFC 6979 §3.2 h.3). The
//! retry, taken with probability about 2^-32, is the one data-dependent
//! step count, and it reveals only that a discarded candidate was out of
//! range.

use crate::crypto::sha256::{compress, wipe_bytes};
use crate::crypto::zeroize::zeroize;

/// K = HMAC_K(V || 0x00 || x || h1).
const ROUND_00: u8 = 0;
/// V = HMAC_K(V).
const V_AFTER_00: u8 = 1;
/// K = HMAC_K(V || 0x01 || x || h1).
const ROUND_01: u8 = 2;
const V_AFTER_01: u8 = 3;
/// V = HMAC_K(V), offered as the candidate.
const CANDIDATE: u8 = 4;
/// K = HMAC_K(V || 0x00).
const RETRY_K: u8 = 5;
const RETRY_V: u8 = 6;

const IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// The generator's state between steps.
pub struct Rfc6979 {
    k: [u8; 32],
    v: [u8; 32],
    /// The running SHA-256 state of the HMAC in hand.
    h: [u32; 8],
    /// The inner digest, once the inner hash is done.
    inner: [u32; 8],
    stage: u8,
    /// The compression of the stage's HMAC that runs next.
    block: u8,
}

/// The length of the HMAC message of `stage`.
const fn message_len(stage: u8) -> usize {
    match stage {
        ROUND_00 | ROUND_01 => 97,
        RETRY_K => 33,
        _ => 32,
    }
}

impl Rfc6979 {
    /// Steps a. to c.: V all ones, K all zeros.
    pub const fn new() -> Self {
        Self {
            k: [0; 32],
            v: [1; 32],
            h: IV,
            inner: [0; 8],
            stage: ROUND_00,
            block: 0,
        }
    }

    /// `hash` as the 32 bytes the generator takes: its leading 32 bytes, or
    /// left-padded with zeros when shorter.
    pub fn h1(hash: &[u8]) -> [u8; 32] {
        let mut h1 = [0u8; 32];
        if hash.len() >= 32 {
            h1.copy_from_slice(&hash[..32]);
        } else {
            h1[32 - hash.len()..].copy_from_slice(hash);
        }
        h1
    }

    /// The message blocks of the stage's inner hash after its key block.
    fn message_blocks(&self) -> u8 {
        if message_len(self.stage) + 9 > 64 {
            2
        } else {
            1
        }
    }

    /// Whether the next step completes a candidate.
    pub fn offers(&self) -> bool {
        self.stage == CANDIDATE && self.block == self.message_blocks() + 2
    }

    /// Byte `t` of the stage's HMAC message.
    fn message_byte(&self, t: usize, x: &[u8; 32], h1: &[u8; 32]) -> u8 {
        if t < 32 {
            return byte(&self.v, t);
        }
        match self.stage {
            ROUND_00 | ROUND_01 => {
                if t == 32 {
                    self.stage >> 1
                } else if t < 65 {
                    byte(x, t - 33)
                } else {
                    byte(h1, t - 65)
                }
            }
            _ => 0,
        }
    }

    /// Message block `b` (0-based) of the inner hash, padding included: the
    /// inner hash runs over the 64-byte key block and the message.
    fn inner_block(&self, b: usize, x: &[u8; 32], h1: &[u8; 32]) -> [u8; 64] {
        let len = message_len(self.stage);
        let last = usize::from(self.message_blocks()) - 1;
        let bits = ((64 + len) as u64 * 8).to_be_bytes();
        let mut block = [0u8; 64];
        let mut i = 0;
        while i < 64 {
            let t = b * 64 + i;
            block[i] = if t < len {
                self.message_byte(t, x, h1)
            } else if t == len {
                0x80
            } else if b == last && i >= 56 {
                byte(&bits, i - 56)
            } else {
                0
            };
            i += 1;
        }
        block
    }

    /// K, padded to a block, XORed with `pad`.
    fn key_block(&self, pad: u8) -> [u8; 64] {
        let mut block = [pad; 64];
        let mut i = 0;
        while i < 32 {
            block[i] ^= self.k[i];
            i += 1;
        }
        block
    }

    /// The outer hash's last block: the inner digest and its padding.
    fn outer_block(&self) -> [u8; 64] {
        let mut block = [0u8; 64];
        let mut i = 0;
        while i < 8 {
            let w = self.inner[i].to_be_bytes();
            block[4 * i] = w[0];
            block[4 * i + 1] = w[1];
            block[4 * i + 2] = w[2];
            block[4 * i + 3] = w[3];
            i += 1;
        }
        block[32] = 0x80;
        // (64 + 32) bytes, in bits.
        block[62] = 0x03;
        block
    }

    /// One compression of the HMAC in hand, with private key `x` over
    /// `h1`. The candidate nonce (big endian) when this step produced one.
    pub fn step(&mut self, x: &[u8; 32], h1: &[u8; 32]) -> Option<[u8; 32]> {
        let blocks = self.message_blocks();
        let mut block = if self.block == 0 {
            self.h = IV;
            self.key_block(0x36)
        } else if self.block <= blocks {
            self.inner_block(usize::from(self.block - 1), x, h1)
        } else if self.block == blocks + 1 {
            self.inner = self.h;
            self.h = IV;
            self.key_block(0x5c)
        } else {
            self.outer_block()
        };
        compress(&mut self.h, &block);
        wipe_bytes(&mut block);
        if self.block <= blocks + 1 {
            self.block += 1;
            return None;
        }
        self.block = 0;
        let mut out = [0u8; 32];
        let mut i = 0;
        while i < 8 {
            let w = self.h[i].to_be_bytes();
            out[4 * i] = w[0];
            out[4 * i + 1] = w[1];
            out[4 * i + 2] = w[2];
            out[4 * i + 3] = w[3];
            i += 1;
        }
        let offered = self.stage == CANDIDATE;
        match self.stage {
            ROUND_00 | ROUND_01 | RETRY_K => self.k = out,
            _ => self.v = out,
        }
        zeroize(&mut out);
        self.stage = match self.stage {
            ROUND_00 => V_AFTER_00,
            V_AFTER_00 => ROUND_01,
            ROUND_01 => V_AFTER_01,
            RETRY_K => RETRY_V,
            _ => CANDIDATE,
        };
        if offered {
            Some(self.v)
        } else {
            None
        }
    }

    /// The candidate last offered is out of range: the retry follows.
    pub fn reject(&mut self) {
        self.stage = RETRY_K;
        self.block = 0;
    }

    /// Wipe K, V and the hash state and stand ready for a fresh nonce.
    pub fn zeroise(&mut self) {
        zeroize(&mut self.k);
        zeroize(&mut self.v);
        let mut i = 0;
        while i < 8 {
            // SAFETY: `i < 8` indexes inside both arrays; volatile keeps
            // the stores.
            unsafe {
                core::ptr::write_volatile(self.h.as_mut_ptr().add(i), 0);
                core::ptr::write_volatile(self.inner.as_mut_ptr().add(i), 0);
            }
            i += 1;
        }
        *self = Self::new();
    }
}

/// `bytes[i]`, or 0 past the end.
#[inline(always)]
fn byte<const N: usize>(bytes: &[u8; N], i: usize) -> u8 {
    match bytes.get(i) {
        Some(b) => *b,
        None => 0,
    }
}

impl Default for Rfc6979 {
    fn default() -> Self {
        Self::new()
    }
}
