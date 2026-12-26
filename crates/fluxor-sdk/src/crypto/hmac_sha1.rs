//! HMAC-SHA-1 (RFC 2104), streamed, with the key pads compressed once.
//!
//! For the protocols that fix SHA-1 for their integrity check: STUN
//! MESSAGE-INTEGRITY (RFC 8489), SRTP's AES_CM_128_HMAC_SHA1_80 (RFC 3711)
//! and TOTP's default (RFC 6238). It is not a [`HashAlg`] of
//! [`super::hmac`]: that enum is what TLS, HKDF and DNSSEC select among, and
//! SHA-1 is selectable in none of them.
//!
//! The message runs through one 64-byte block buffer, so there is no ceiling
//! on its length and no copy of it: every byte given is covered by the MAC.
//! The MAC is the full 20 bytes; truncation (SRTP's 10, TOTP's dynamic
//! offset) is the caller's.
//!
//! [`HashAlg`]: super::hmac::HashAlg

use crate::crypto::sha1::sha1_block;
use crate::crypto::zeroize::zeroize;

/// The MAC's length.
pub const HMAC_SHA1_LEN: usize = 20;

/// SHA-1's block length.
const BLOCK: usize = 64;

/// SHA-1's initial chaining value (FIPS 180-4 §5.3.1).
const IV: [u32; 5] = [
    0x6745_2301,
    0xEFCD_AB89,
    0x98BA_DCFE,
    0x1032_5476,
    0xC3D2_E1F0,
];

/// An HMAC-SHA-1 key: the SHA-1 states after its inner and outer pads.
///
/// Building one costs two SHA-1 blocks; each MAC after that costs only the
/// message's blocks plus one outer block. The key bytes are not kept, but
/// the states are as good as the key: [`wipe`](Self::wipe) them when the key
/// is done with. Not `Copy`, so no copy of them is made unseen.
#[derive(Clone)]
pub struct HmacSha1Key {
    inner: [u32; 5],
    outer: [u32; 5],
}

impl HmacSha1Key {
    /// The all-zero states [`wipe`](Self::wipe) leaves, for a holder built
    /// before its key is known.
    pub const fn zeroed() -> Self {
        Self {
            inner: [0; 5],
            outer: [0; 5],
        }
    }

    /// Prepare `key`. A key longer than the 64-byte block is hashed first
    /// (RFC 2104 §2).
    pub fn new(key: &[u8]) -> Self {
        let mut k = [0u8; BLOCK];
        if key.len() > BLOCK {
            let mut d = crate::crypto::sha1::sha1(key);
            k[..HMAC_SHA1_LEN].copy_from_slice(&d);
            zeroize(&mut d);
        } else {
            k[..key.len()].copy_from_slice(key);
        }
        let mut pad = [0u8; BLOCK];
        let mut i = 0;
        while i < BLOCK {
            pad[i] = k[i] ^ 0x36;
            i += 1;
        }
        let mut inner = IV;
        sha1_block(&mut inner, &pad);
        i = 0;
        while i < BLOCK {
            pad[i] = k[i] ^ 0x5C;
            i += 1;
        }
        let mut outer = IV;
        sha1_block(&mut outer, &pad);
        zeroize(&mut pad);
        zeroize(&mut k);
        Self { inner, outer }
    }

    /// The MAC over the concatenation of `parts`, in order. Where the part
    /// boundaries fall does not change it.
    pub fn mac_parts(&self, parts: &[&[u8]], out: &mut [u8; HMAC_SHA1_LEN]) {
        let mut h = [0u32; 5];
        h.copy_from_slice(&self.inner);
        let mut block = [0u8; BLOCK];
        let mut fill = 0usize;
        // The inner hash covers the pad block before the message.
        let mut total = BLOCK as u64;
        for part in parts {
            total = total.wrapping_add(part.len() as u64);
            let mut at = 0usize;
            while at < part.len() {
                let left = part.len() - at;
                if fill == 0 && left >= BLOCK {
                    sha1_block(&mut h, &part[at..at + BLOCK]);
                    at += BLOCK;
                    continue;
                }
                let take = if left < BLOCK - fill {
                    left
                } else {
                    BLOCK - fill
                };
                block[fill..fill + take].copy_from_slice(&part[at..at + take]);
                fill += take;
                at += take;
                if fill == BLOCK {
                    sha1_block(&mut h, &block);
                    fill = 0;
                }
            }
        }
        let mut inner_digest = [0u8; HMAC_SHA1_LEN];
        finish(&mut h, &mut block, fill, total, &mut inner_digest);

        h.copy_from_slice(&self.outer);
        block[..HMAC_SHA1_LEN].copy_from_slice(&inner_digest);
        finish(
            &mut h,
            &mut block,
            HMAC_SHA1_LEN,
            (BLOCK + HMAC_SHA1_LEN) as u64,
            out,
        );
        wipe_state(&mut h);
        zeroize(&mut block);
        zeroize(&mut inner_digest);
    }

    /// Zero both states. The key MACs nothing correctly after this.
    pub fn wipe(&mut self) {
        wipe_state(&mut self.inner);
        wipe_state(&mut self.outer);
    }

    /// Whether both states are zero, as [`wipe`](Self::wipe) leaves them.
    pub fn is_wiped(&self) -> bool {
        let mut acc = 0u32;
        let mut i = 0;
        while i < 5 {
            acc |= self.inner[i] | self.outer[i];
            i += 1;
        }
        acc == 0
    }
}

/// HMAC-SHA-1 of the concatenation of `parts` under `key`, in one call. The
/// prepared key is wiped before it returns.
pub fn hmac_sha1_parts(key: &[u8], parts: &[&[u8]], out: &mut [u8; HMAC_SHA1_LEN]) {
    let mut k = HmacSha1Key::new(key);
    k.mac_parts(parts, out);
    k.wipe();
}

/// Zero a SHA-1 state through [`zeroize`], whose volatile writes the
/// compiler cannot drop.
fn wipe_state(h: &mut [u32; 5]) {
    // SAFETY: `h` is 20 initialised bytes, any bit pattern of which is a
    // valid `u32`, borrowed exclusively for the call.
    let bytes = unsafe { core::slice::from_raw_parts_mut(h.as_mut_ptr().cast::<u8>(), 20) };
    zeroize(bytes);
}

/// Pad the final `fill` bytes of `block`, `total` bytes having been hashed in
/// all, and write the digest.
fn finish(
    h: &mut [u32; 5],
    block: &mut [u8; BLOCK],
    fill: usize,
    total: u64,
    out: &mut [u8; HMAC_SHA1_LEN],
) {
    block[fill] = 0x80;
    let mut i = fill + 1;
    while i < BLOCK {
        block[i] = 0;
        i += 1;
    }
    if fill + 1 > BLOCK - 8 {
        sha1_block(h, block);
        i = 0;
        while i < BLOCK - 8 {
            block[i] = 0;
            i += 1;
        }
    }
    block[BLOCK - 8..].copy_from_slice(&total.wrapping_mul(8).to_be_bytes());
    sha1_block(h, block);
    i = 0;
    while i < 5 {
        out[i * 4..i * 4 + 4].copy_from_slice(&h[i].to_be_bytes());
        i += 1;
    }
}
