//! ChaCha20-Poly1305 (RFC 8439 §2.8) in bounded steps, byte for byte the
//! AEAD of `chacha20::chacha20_poly1305_encrypt` / `_decrypt`: a step is
//! the one-time key, [`CHUNK`] bytes of associated data into the MAC,
//! [`CHUNK`] bytes of text sealed (keystream, then MAC) or authenticated,
//! the tag, or [`CHUNK`] bytes of an authenticated text decrypted. An open
//! authenticates the whole text before decrypting any of it, and compares
//! the tag in constant time.
//!
//! The step sequence depends on the lengths alone. The caller gives the
//! same associated data and text buffer to every step of one AEAD.

use crate::crypto::chacha20::{chacha20_block_dispatch, chacha20_xor, Poly1305};
use crate::crypto::pace::Meter;
use crate::crypto::zeroize::zeroize;

/// Bytes a step seals, authenticates or decrypts: one ChaCha20 block.
pub const CHUNK: usize = 64;

/// What a step does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AeadUnit {
    /// The Poly1305 one-time key from the keystream's block 0.
    Key,
    /// [`CHUNK`] bytes of associated data into the MAC, the last chunk
    /// with its padding.
    Aad,
    /// [`CHUNK`] bytes of plaintext encrypted and their ciphertext into
    /// the MAC.
    Seal,
    /// [`CHUNK`] bytes of ciphertext into the MAC.
    Mac,
    /// The text's padding and the lengths into the MAC, the tag, and on an
    /// open its constant-time comparison.
    Tag,
    /// [`CHUNK`] bytes of authenticated ciphertext decrypted.
    Xor,
}

const IDLE: u8 = 0;
const KEY: u8 = 1;
const AAD: u8 = 2;
const TEXT: u8 = 3;
const TAG: u8 = 4;
const XOR: u8 = 5;

/// What a step came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AeadStep {
    /// More steps remain.
    Pending,
    /// A seal's tag; the job is wiped.
    Sealed([u8; 16]),
    /// An open authenticated and decrypted the text; the job is wiped.
    Opened,
    /// An open's tag did not verify; the text is untouched and the job
    /// wiped.
    Refused,
}

/// A ChaCha20-Poly1305 seal or open in hand.
pub struct ChaChaPolyJob {
    key: [u8; 32],
    nonce: [u8; 12],
    mac: Option<Poly1305>,
    phase: u8,
    open: bool,
    /// Where the phase's next chunk starts.
    at: usize,
}

impl ChaChaPolyJob {
    /// No AEAD in hand.
    pub const fn empty() -> Self {
        Self {
            key: [0; 32],
            nonce: [0; 12],
            mac: None,
            phase: IDLE,
            open: false,
            at: 0,
        }
    }

    /// A seal (`open` false) or an open under `key` and `nonce`.
    pub fn start(key: &[u8; 32], nonce: &[u8; 12], open: bool) -> Self {
        let mut j = Self::empty();
        j.key = *key;
        j.nonce = *nonce;
        j.open = open;
        j.phase = KEY;
        j
    }

    pub fn is_active(&self) -> bool {
        self.phase != IDLE
    }

    /// The step [`step`](Self::step) runs next.
    pub fn next_unit(&self) -> Option<AeadUnit> {
        Some(match self.phase {
            KEY => AeadUnit::Key,
            AAD => AeadUnit::Aad,
            TEXT if self.open => AeadUnit::Mac,
            TEXT => AeadUnit::Seal,
            TAG => AeadUnit::Tag,
            XOR => AeadUnit::Xor,
            _ => return None,
        })
    }

    /// The phase after `phase` for associated data of `aad_len` bytes and
    /// a text of `text_len`, skipping an empty one.
    fn after(&self, phase: u8, aad_len: usize, text_len: usize) -> u8 {
        match phase {
            KEY if aad_len > 0 => AAD,
            KEY | AAD if text_len > 0 => TEXT,
            KEY | AAD | TEXT => TAG,
            TAG if self.open && text_len > 0 => XOR,
            _ => IDLE,
        }
    }

    /// One step over `aad` and `text` (the plaintext to seal or the
    /// ciphertext to open, transformed in place); `tag` is the tag an open
    /// checks, ignored by a seal.
    pub fn step(&mut self, aad: &[u8], text: &mut [u8], tag: &[u8; 16]) -> AeadStep {
        match self.phase {
            KEY => {
                let mut block = chacha20_block_dispatch(&self.key, 0, &self.nonce);
                let mut pk = [0u8; 32];
                pk.copy_from_slice(&block[..32]);
                self.mac = Some(Poly1305::new(&pk));
                zeroize(&mut pk);
                zeroize(&mut block);
                self.phase = self.after(KEY, aad.len(), text.len());
                self.at = 0;
            }
            AAD => {
                let end = chunk_end(self.at, aad.len());
                if let Some(mac) = self.mac.as_mut() {
                    mac.update(&aad[self.at..end]);
                    if end == aad.len() {
                        pad16(mac, aad.len());
                    }
                }
                self.at = end;
                if end == aad.len() {
                    self.phase = self.after(AAD, aad.len(), text.len());
                    self.at = 0;
                }
            }
            TEXT => {
                let end = chunk_end(self.at, text.len());
                let chunk = &mut text[self.at..end];
                if !self.open {
                    chacha20_xor(&self.key, counter(self.at), &self.nonce, chunk);
                }
                if let Some(mac) = self.mac.as_mut() {
                    mac.update(chunk);
                }
                self.at = end;
                if end == text.len() {
                    self.phase = TAG;
                    self.at = 0;
                }
            }
            TAG => {
                let computed = match self.mac.take() {
                    Some(mut mac) => {
                        pad16(&mut mac, text.len());
                        let mut lens = [0u8; 16];
                        lens[..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
                        lens[8..].copy_from_slice(&(text.len() as u64).to_le_bytes());
                        mac.update(&lens);
                        mac.finalize()
                    }
                    None => [0u8; 16],
                };
                if !self.open {
                    self.zeroise();
                    return AeadStep::Sealed(computed);
                }
                let mut diff = 0u8;
                let mut i = 0;
                while i < 16 {
                    diff |= computed[i] ^ tag[i];
                    i += 1;
                }
                if diff != 0 {
                    self.zeroise();
                    return AeadStep::Refused;
                }
                self.phase = self.after(TAG, aad.len(), text.len());
                self.at = 0;
                if self.phase == IDLE {
                    self.zeroise();
                    return AeadStep::Opened;
                }
            }
            XOR => {
                let end = chunk_end(self.at, text.len());
                chacha20_xor(
                    &self.key,
                    counter(self.at),
                    &self.nonce,
                    &mut text[self.at..end],
                );
                self.at = end;
                if end == text.len() {
                    self.zeroise();
                    return AeadStep::Opened;
                }
            }
            _ => {}
        }
        AeadStep::Pending
    }

    /// As many steps as `meter` holds, each priced by [`cost::of`]:
    /// `Pending` while steps remain for a later meter.
    pub fn advance(
        &mut self,
        meter: &mut Meter,
        aad: &[u8],
        text: &mut [u8],
        tag: &[u8; 16],
    ) -> AeadStep {
        while let Some(unit) = self.next_unit() {
            if !meter.take(cost::of(unit)) {
                return AeadStep::Pending;
            }
            match self.step(aad, text, tag) {
                AeadStep::Pending => {}
                done => return done,
            }
        }
        AeadStep::Pending
    }

    /// Wipe the key, the MAC and the position and stand idle.
    pub fn zeroise(&mut self) {
        zeroize(&mut self.key);
        zeroize(&mut self.nonce);
        // Poly1305 wipes its key and accumulator when dropped.
        self.mac = None;
        *self = Self::empty();
    }
}

impl Default for ChaChaPolyJob {
    fn default() -> Self {
        Self::empty()
    }
}

/// The end of the chunk that starts at `at` in a buffer of `len` bytes.
fn chunk_end(at: usize, len: usize) -> usize {
    if len - at > CHUNK {
        at + CHUNK
    } else {
        len
    }
}

/// The ChaCha20 block counter of text offset `at`, a multiple of
/// [`CHUNK`]: the text starts at block 1.
fn counter(at: usize) -> u32 {
    (at / CHUNK) as u32 + 1
}

/// Zeros into `mac` up to the next 16-byte boundary after `len` bytes.
fn pad16(mac: &mut Poly1305, len: usize) {
    let pad = (16 - (len % 16)) % 16;
    if pad > 0 {
        let zeros = [0u8; 16];
        mac.update(&zeros[..pad]);
    }
}

/// The instructions each [`AeadUnit`] of a job executes on a paced core
/// (`opt-level=2`, one codegen unit, ROPI): an upper bound measured under
/// QEMU `-icount`, each figure at most 10% above it, Cortex-M33
/// (thumbv8m.main) and Cortex-M0 (thumbv6m) figures. Cores that do the
/// work whole spend an unbounded meter and never read them.
pub mod cost {
    use super::AeadUnit;

    #[cfg(not(all(target_arch = "arm", not(target_has_atomic = "ptr"))))]
    mod figures {
        pub const KEY: u32 = 2_100;
        pub const AAD: u32 = 1_450;
        pub const SEAL: u32 = 3_800;
        pub const MAC: u32 = 1_450;
        pub const TAG: u32 = 1_500;
        pub const XOR: u32 = 2_450;
    }
    #[cfg(all(target_arch = "arm", not(target_has_atomic = "ptr")))]
    mod figures {
        pub const KEY: u32 = 3_450;
        pub const AAD: u32 = 7_000;
        pub const SEAL: u32 = 10_400;
        pub const MAC: u32 = 6_850;
        pub const TAG: u32 = 4_600;
        pub const XOR: u32 = 3_900;
    }
    pub use figures::*;

    /// What `unit` costs.
    pub const fn of(unit: AeadUnit) -> u32 {
        match unit {
            AeadUnit::Key => KEY,
            AeadUnit::Aad => AAD,
            AeadUnit::Seal => SEAL,
            AeadUnit::Mac => MAC,
            AeadUnit::Tag => TAG,
            AeadUnit::Xor => XOR,
        }
    }

    /// The dearest unit.
    pub const MAX: u32 = {
        let mut m = KEY;
        let all = [AAD, SEAL, MAC, TAG, XOR];
        let mut i = 0;
        while i < all.len() {
            if all[i] > m {
                m = all[i];
            }
            i += 1;
        }
        m
    };
}
