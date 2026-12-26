//! One packet sealed in place.
//!
//! The first bytes of the packet stay in the clear but are authenticated,
//! the rest is encrypted, and up to eight bytes that are not part of the
//! packet are authenticated behind it. What the clear bytes, those eight and
//! the nonce mean is the caller's: nothing here reads them.
//!
//! | Suite | Encryption of the rest | Tag |
//! |---|---|---|
//! | [`Suite::Aes128CtrHmacSha1`] | AES-128 in counter mode from the block `(salt XOR (00 00 ‖ nonce)) ‖ 00 00` | the first 10 bytes of HMAC-SHA-1 over the packet and what follows it |
//! | [`Suite::Aes128Gcm`], [`Suite::Aes256Gcm`] | AES-GCM with the IV `salt XOR nonce` | the GCM tag, the clear bytes and what follows the packet as its associated data |
//!
//! These are the shapes RFC 3711 and RFC 7714 give a packet's protection.
//! One nonce serves one packet under a key; keeping to that is the
//! caller's.
//!
//! [`keystream_key`] makes such a key out of another key's counter-mode
//! keystream, from the same block a packet starts from: the derivation of
//! RFC 3711 §4.3.

use crate::crypto::aes_gcm::{AesGcm, AesKey};
use crate::crypto::hmac_sha1::{HmacSha1Key, HMAC_SHA1_LEN};
use crate::crypto::zeroize::zeroize;

/// The nonce's length.
pub const NONCE_LEN: usize = 12;
/// Room for the longest tag.
pub const TAG_MAX: usize = 16;

const CTR_SALT: usize = 14;
const GCM_SALT: usize = 12;
const MAC_KEY: usize = 20;
const CTR_TAG: usize = 10;
const GCM_TAG: usize = 16;

/// How a packet key seals.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Suite {
    /// AES-128 in counter mode, HMAC-SHA-1 cut to 80 bits.
    Aes128CtrHmacSha1,
    /// AES-128-GCM.
    Aes128Gcm,
    /// AES-256-GCM.
    Aes256Gcm,
}

impl Suite {
    /// The key's length: the cipher's key, the salt, and the MAC's key
    /// where the suite has one, in that order.
    pub const fn key_len(self) -> usize {
        match self {
            Suite::Aes128CtrHmacSha1 => 16 + CTR_SALT + MAC_KEY,
            Suite::Aes128Gcm => 16 + GCM_SALT,
            Suite::Aes256Gcm => 32 + GCM_SALT,
        }
    }

    /// The tag's length.
    pub const fn tag_len(self) -> usize {
        match self {
            Suite::Aes128CtrHmacSha1 => CTR_TAG,
            _ => GCM_TAG,
        }
    }
}

/// A packet key, expanded. The holder wipes it.
pub struct PacketKey {
    suite: Suite,
    /// The cipher's schedule, and GHASH's subkey under a GCM suite.
    gcm: AesGcm,
    mac: HmacSha1Key,
    salt: [u8; CTR_SALT],
}

/// `N` bytes of `b` from `at`, zero past its end.
#[inline(always)]
fn part<const N: usize>(b: &[u8], at: usize) -> [u8; N] {
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N && at + i < b.len() {
        out[i] = b[at + i];
        i += 1;
    }
    out
}

/// Counter mode's first block under `salt` and `nonce`: `(salt XOR (00 00 ‖
/// nonce)) ‖ 00 00`.
fn counter(salt: &[u8; CTR_SALT], nonce: &[u8; NONCE_LEN]) -> [u8; 16] {
    let mut ctr = [0u8; 16];
    let mut i = 0;
    while i < CTR_SALT {
        ctr[i] = salt[i];
        i += 1;
    }
    i = 0;
    while i < NONCE_LEN {
        ctr[2 + i] ^= nonce[i];
        i += 1;
    }
    ctr
}

/// Fill `out` with the parts of a key made from AES counter-mode keystream:
/// for each of `parts`, the first `len` bytes of the keystream under `key`
/// from the block its nonce gives beside `salt`, one part after another.
///
/// `key` is 16 or 32 bytes, `salt` 14 or 12, a short one followed by two
/// zeros. False, with `out` zeroed, for any other and for parts that do not
/// add up to `out`. No two parts may have one nonce: they would hold the
/// same bytes.
pub fn keystream_key(
    key: &[u8],
    salt: &[u8],
    parts: impl Iterator<Item = ([u8; NONCE_LEN], usize)>,
    out: &mut [u8],
) -> bool {
    zeroize(out);
    if salt.len() != CTR_SALT && salt.len() != GCM_SALT {
        return false;
    }
    let mut aes = match key.len() {
        16 => {
            let mut k: [u8; 16] = part(key, 0);
            let aes = AesKey::expand_128(&k);
            zeroize(&mut k);
            aes
        }
        32 => {
            let mut k: [u8; 32] = part(key, 0);
            let aes = AesKey::expand_256(&k);
            zeroize(&mut k);
            aes
        }
        _ => return false,
    };
    let salt: [u8; CTR_SALT] = part(salt, 0);
    let mut at = 0usize;
    let mut whole = true;
    for (nonce, len) in parts {
        let Some(o) = at.checked_add(len).and_then(|end| out.get_mut(at..end)) else {
            whole = false;
            break;
        };
        aes.ctr_xor(&mut counter(&salt, &nonce), o);
        at += len;
    }
    aes.wipe();
    whole &= at == out.len();
    if !whole {
        zeroize(out);
    }
    whole
}

impl PacketKey {
    /// The all-zero key [`wipe`](Self::wipe) leaves, for a holder built
    /// before its key is known.
    pub const fn zeroed() -> Self {
        Self {
            suite: Suite::Aes128CtrHmacSha1,
            gcm: AesGcm::zeroed(),
            mac: HmacSha1Key::zeroed(),
            salt: [0; CTR_SALT],
        }
    }

    /// Expand `key`; `None` unless it is [`Suite::key_len`] long.
    pub fn new(suite: Suite, key: &[u8]) -> Option<Self> {
        let mut out = Self::zeroed();
        if out.expand(suite, key) {
            Some(out)
        } else {
            None
        }
    }

    /// Expand `key` in place; false, and nothing done, unless it is
    /// [`Suite::key_len`] long.
    pub fn expand(&mut self, suite: Suite, key: &[u8]) -> bool {
        if key.len() != suite.key_len() {
            return false;
        }
        self.wipe();
        self.suite = suite;
        match suite {
            Suite::Aes128CtrHmacSha1 => {
                let mut k: [u8; 16] = part(key, 0);
                let mut m: [u8; MAC_KEY] = part(key, 16 + CTR_SALT);
                self.gcm.aes = AesKey::expand_128(&k);
                self.mac = HmacSha1Key::new(&m);
                self.salt = part(key, 16);
                zeroize(&mut k);
                zeroize(&mut m);
            }
            Suite::Aes128Gcm => {
                let mut k: [u8; 16] = part(key, 0);
                self.gcm = AesGcm::new_128(&k);
                self.salt = part(key, 16);
                zeroize(&mut k);
            }
            Suite::Aes256Gcm => {
                let mut k: [u8; 32] = part(key, 0);
                self.gcm = AesGcm::new_256(&k);
                self.salt = part(key, 32);
                zeroize(&mut k);
            }
        }
        true
    }

    /// GCM's IV: the salt's twelve bytes XOR the nonce.
    fn iv(&self, nonce: &[u8; NONCE_LEN]) -> [u8; NONCE_LEN] {
        let mut iv = *nonce;
        let mut i = 0;
        while i < NONCE_LEN {
            iv[i] ^= self.salt[i];
            i += 1;
        }
        iv
    }

    /// The counter-mode suite's tag over the sealed packet and `tail`.
    fn mac(&self, data: &[u8], tail: &[u8]) -> [u8; TAG_MAX] {
        let mut full = [0u8; HMAC_SHA1_LEN];
        self.mac.mac_parts(&[data, tail], &mut full);
        let mut tag = [0u8; TAG_MAX];
        let mut i = 0;
        while i < CTR_TAG {
            tag[i] = full[i];
            i += 1;
        }
        zeroize(&mut full);
        tag
    }

    /// Seal `data` in place, its first `head_len` bytes left clear, and
    /// return the tag, zero past [`Suite::tag_len`]. `None` when `head_len`
    /// is past the packet's end.
    pub fn seal(
        &self,
        nonce: &[u8; NONCE_LEN],
        head_len: usize,
        tail: &[u8],
        data: &mut [u8],
    ) -> Option<[u8; TAG_MAX]> {
        if head_len > data.len() {
            return None;
        }
        if self.suite == Suite::Aes128CtrHmacSha1 {
            let mut ctr = counter(&self.salt, nonce);
            self.gcm
                .aes
                .ctr_xor(&mut ctr, data.split_at_mut(head_len).1);
            return Some(self.mac(data, tail));
        }
        let (head, body) = data.split_at_mut(head_len);
        Some(self.gcm.encrypt_parts(&self.iv(nonce), &[head, tail], body))
    }

    /// Open `data` in place if `tag` is its tag, which is checked first and
    /// in constant time: a packet that is not opened is left as it came,
    /// and no byte of it is ever decrypted.
    pub fn open(
        &self,
        nonce: &[u8; NONCE_LEN],
        head_len: usize,
        tail: &[u8],
        data: &mut [u8],
        tag: &[u8; TAG_MAX],
    ) -> bool {
        if head_len > data.len() {
            return false;
        }
        if self.suite == Suite::Aes128CtrHmacSha1 {
            let mut want = self.mac(data, tail);
            let mut diff = 0u8;
            let mut i = 0;
            while i < CTR_TAG {
                diff |= want[i] ^ tag[i];
                i += 1;
            }
            zeroize(&mut want);
            if diff != 0 {
                return false;
            }
            let mut ctr = counter(&self.salt, nonce);
            self.gcm
                .aes
                .ctr_xor(&mut ctr, data.split_at_mut(head_len).1);
            return true;
        }
        let (head, body) = data.split_at_mut(head_len);
        self.gcm
            .decrypt_parts(&self.iv(nonce), &[head, tail], body, tag)
    }

    /// Volatile-zero the key.
    pub fn wipe(&mut self) {
        self.gcm.wipe();
        self.mac.wipe();
        zeroize(&mut self.salt);
    }
}

/// What a packet costs, in two steps: the instructions it takes, counted on
/// the thumbv8m build and rounded up, and what those are worth of a call's
/// share ([`price`](cost::price)). A core without a pacing profile compares
/// nothing.
pub mod cost {
    use super::Suite;

    /// Two blocks through the cipher, for a 16-byte key and a 32-byte one.
    pub const PAIR_128: u32 = 3_560;
    pub const PAIR_256: u32 = 4_840;
    /// One block of GHASH.
    pub const GHASH_BLOCK: u32 = 1_200;
    /// One block of SHA-1.
    pub const SHA1_BLOCK: u32 = 1_950;
    /// What every packet takes besides: the counter block, the last block's
    /// handling, the wipes.
    pub const FIXED_CTR: u32 = 500;
    pub const FIXED_GCM: u32 = 1_100;
    /// A key's expansion.
    pub const EXPAND_CTR: u32 = 13_000;
    pub const EXPAND_GCM_128: u32 = 12_500;
    pub const EXPAND_GCM_256: u32 = 16_300;

    /// The figure for expanding a key of `suite`.
    pub const fn expand(suite: Suite) -> u32 {
        match suite {
            Suite::Aes128CtrHmacSha1 => EXPAND_CTR,
            Suite::Aes128Gcm => EXPAND_GCM_128,
            Suite::Aes256Gcm => EXPAND_GCM_256,
        }
    }

    /// The figure for sealing or opening a packet of `len` bytes, `head_len`
    /// of them clear, with `tail_len` behind it, under an expanded key.
    pub const fn packet(suite: Suite, head_len: usize, len: usize, tail_len: usize) -> u32 {
        let blocks = len.saturating_sub(head_len).div_ceil(16) as u32;
        match suite {
            Suite::Aes128CtrHmacSha1 => {
                // Padding takes nine bytes, and the outer hash one block.
                let mac = (len + tail_len + 9).div_ceil(64) as u32 + 1;
                FIXED_CTR + blocks.div_ceil(2) * PAIR_128 + mac * SHA1_BLOCK
            }
            Suite::Aes128Gcm | Suite::Aes256Gcm => {
                let pair = match suite {
                    Suite::Aes256Gcm => PAIR_256,
                    _ => PAIR_128,
                };
                // The tag's mask is a block too, and the lengths are one of
                // the hash.
                let hashed = (head_len + tail_len).div_ceil(16) as u32 + blocks + 1;
                FIXED_GCM + (blocks + 1).div_ceil(2) * pair + hashed * GHASH_BLOCK
            }
        }
    }

    /// What making a key takes before its parts, the schedule of the key it
    /// comes from above all: 16 bytes of that, and 32.
    pub const MAKE_128: u32 = 7_500;
    pub const MAKE_256: u32 = 10_100;
    /// What a part takes besides its blocks.
    pub const PART: u32 = 450;

    /// The figure for [`keystream_key`](super::keystream_key) under a key of
    /// `key_len` bytes, with parts of `lens`.
    pub fn keystream_key(key_len: usize, lens: impl Iterator<Item = usize>) -> u32 {
        let (make, pair) = if key_len == 32 {
            (MAKE_256, PAIR_256)
        } else {
            (MAKE_128, PAIR_128)
        };
        make + lens
            .map(|n| PART + n.div_ceil(32) as u32 * pair)
            .sum::<u32>()
    }

    /// Fetching a packet's code from flash, at the pacing profile's rate:
    /// about 1,100 lines of it, 340 µs on an RP2350. An estimate from the
    /// size of the code; `examples/pico2w/packet_bench.yaml` measures it.
    pub const FETCH: u32 = 8_500;
    /// The part of the profile's rate an instruction takes once its line is
    /// in the cache: a packet is loops, so 1.5 cycles of the profile's six.
    /// An estimate, measured as [`FETCH`] is.
    pub const CACHED_PART: u32 = 4;

    /// What `instructions` of a packet's work are worth of a call's share.
    ///
    /// The profile's rate bounds a short unit, whose code the cache holds
    /// none of: every line is fetched for the few instructions on it. A
    /// packet fetches its code once and then runs it from the cache, so the
    /// fetch is priced by itself and the rest at the cache's rate.
    pub const fn price(instructions: u32) -> u32 {
        FETCH.saturating_add(instructions.div_ceil(CACHED_PART))
    }
}
