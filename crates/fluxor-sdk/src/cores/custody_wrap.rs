//! The destination-bound key wrap `key_vault`'s `KEY_WRAP` / `KEY_UNWRAP`
//! perform, as a pure core: the one implementation the vault and anything
//! checking its objects share.

use crate::crypto::aead_job::{AeadStep, AeadUnit, ChaChaPolyJob};
use crate::crypto::hmac::{hmac_parts, HashAlg};
use crate::crypto::hmac_job::HmacSha256Job;
use crate::crypto::pace::Meter;

// The `key_vault` module answers KEY_WRAP and KEY_UNWRAP with exactly this
// code; it is here so that anything holding the same inputs — a host tool
// standing in for a vault, a peer checking a transfer — computes the same
// bytes rather than a model of them. The core
// holds no key and draws no randomness: the caller supplies the ECDH shared
// secret (computed in its vault from the ephemeral scalar it drew, or from
// the recipient's private key on unwrap) and the nonce.
//
// The wrapped object (`FXKW`, `contracts/key_vault.rs` `wrap`):
//
//   magic        [4]   = b"FXKW"
//   eph_pub      [65]  the ephemeral P-256 agreement key (uncompressed)
//   attest       [32]  the destination's composition digest
//   nonce        [12]
//   sealed       [7 + key_len]  ChaCha20-Poly1305 under the KEK,
//                AAD = the 113 header bytes before it (magic to nonce),
//                plaintext = [suite:u16 LE][usage:u32 LE][key_len:u8][key]
//   tag          [16]
//
// The whole header is authenticated, so an object opens only exactly as
// it was sealed: `eph_pub` is not in the KEK's derivation, and the ECDH
// secret is the x-coordinate alone, so without it in the AAD the point's
// negation (the same x) would open the same key from a different object.
//
// KEK = HKDF-SHA256 (RFC 5869), one block:
//   salt = attest, ikm = ECDH shared secret,
//   info = "fluxor key_wrap" ‖ dest_pub ‖ 0x01
// Salting with the destination's composition digest is what binds the wrap
// to it: a vault opens the object only while its own composition is the one
// attested, and only with the private half of `dest_pub`.
//

/// The object's magic.
pub const KW_MAGIC: [u8; 4] = *b"FXKW";
/// An uncompressed P-256 public point.
pub const KW_PUB_LEN: usize = 65;
pub const KW_ATTEST_OFF: usize = 4 + KW_PUB_LEN;
pub const KW_NONCE_OFF: usize = KW_ATTEST_OFF + 32;
pub const KW_SEALED_OFF: usize = KW_NONCE_OFF + 12;
/// `[suite:u16][usage:u32][key_len:u8]` before the key bytes.
pub const KW_SEALED_PREFIX: usize = 2 + 4 + 1;
pub const KW_TAG_LEN: usize = 16;
/// The longest key one object carries (its length is a byte).
pub const KW_KEY_MAX: usize = 255;
/// HKDF info label.
pub const KW_INFO: [u8; 15] = *b"fluxor key_wrap";

/// Why an object does not open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KwWhy {
    /// Too short, too long, or not `FXKW`.
    Malformed,
    /// It names another composition than the one the opener is.
    Composition,
    /// The AEAD refused it: another recipient, or altered.
    Tag,
    /// It opened, but the sealed prefix is impossible (its length).
    Contents,
    /// The output buffer cannot hold it.
    Capacity,
}

/// The length of the object wrapping a `key_len`-byte key.
pub const fn kw_wrapped_len(key_len: usize) -> usize {
    KW_SEALED_OFF + KW_SEALED_PREFIX + key_len + KW_TAG_LEN
}

fn kw_hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut out = [0u8; 32];
    hmac_parts(HashAlg::Sha256, key, parts, &mut out);
    out
}

fn kw_zero(b: &mut [u8]) {
    for x in b.iter_mut() {
        // SAFETY: `x` is a live, exclusively borrowed byte.
        unsafe { core::ptr::write_volatile(x, 0) };
    }
}

/// The key-encryption key for a wrap to `dest_pub` bound to `attest`.
pub fn kw_kek(shared: &[u8; 32], attest: &[u8; 32], dest_pub: &[u8]) -> [u8; 32] {
    let mut prk = kw_hmac(attest, &[shared]);
    let okm = kw_hmac(&prk, &[&KW_INFO, dest_pub, &[1u8]]);
    kw_zero(&mut prk);
    okm
}

/// A key as it goes into a wrapped object: its suite, the usage it is
/// permitted, and its bytes.
#[derive(Clone, Copy)]
pub struct KwKey<'a> {
    pub suite: u16,
    pub usage: u32,
    pub bytes: &'a [u8],
}

/// Seal `key` into `out` as an object for the holder of `dest_pub`'s
/// private half, under the composition `attest`.
/// `shared` is the ECDH secret of the ephemeral scalar behind `eph_pub` and
/// `dest_pub`; `nonce` must never repeat under one KEK (a fresh ephemeral
/// key per wrap makes every KEK fresh). The object's length, or `None` when
/// `key` is too long, `dest_pub` longer than a P-256 point or `out` too
/// short. [`KwSealJob`] run whole.
pub fn kw_seal(
    shared: &[u8; 32],
    eph_pub: &[u8; KW_PUB_LEN],
    dest_pub: &[u8],
    attest: &[u8; 32],
    nonce: &[u8; 12],
    key: &KwKey<'_>,
    out: &mut [u8],
) -> Option<usize> {
    if out.len() < kw_wrapped_len(key.bytes.len()) {
        return None;
    }
    let mut job = KwSealJob::start(shared, eph_pub, dest_pub, attest, nonce, key);
    loop {
        match job.advance(out, &mut Meter::unbounded()) {
            KwSealStep::Pending => {}
            KwSealStep::Done(n) => return Some(n),
            KwSealStep::Failed => return None,
        }
    }
}

/// The composition digest an object names, if it is shaped as one.
pub fn kw_attest(blob: &[u8]) -> Option<[u8; 32]> {
    if blob.len() < kw_wrapped_len(0) || blob[..4] != KW_MAGIC {
        return None;
    }
    let mut a = [0u8; 32];
    a.copy_from_slice(&blob[KW_ATTEST_OFF..KW_ATTEST_OFF + 32]);
    Some(a)
}

/// The ephemeral public key an object carries, which the opener's vault
/// agrees with to compute `shared`.
pub fn kw_eph_pub(blob: &[u8]) -> Option<&[u8]> {
    kw_attest(blob)?;
    Some(&blob[4..4 + KW_PUB_LEN])
}

/// What an opened object holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KwOpened {
    pub suite: u16,
    pub usage: u32,
    pub key_len: usize,
}
/// Open `blob` as its recipient: `shared` is the ECDH secret of the
/// recipient's private key and the object's ephemeral key, `my_pub` the
/// recipient's public key, `composition` what the opener's vault attests it
/// is now. The key goes to `key_out`; nothing is written there unless the
/// object opens whole. [`KwOpenJob`] run whole.
pub fn kw_open(
    shared: &[u8; 32],
    my_pub: &[u8],
    composition: &[u8; 32],
    blob: &[u8],
    key_out: &mut [u8],
) -> Result<KwOpened, KwWhy> {
    let mut job = KwOpenJob::start(shared, my_pub, composition, blob);
    loop {
        match job.advance(key_out, &mut Meter::unbounded()) {
            KwOpenStep::Pending => {}
            KwOpenStep::Done(opened) => return Ok(opened),
            KwOpenStep::Refused(why) => return Err(why),
        }
    }
}

// ── Paced ────────────────────────────────────────────────────────────────
//
// A seal or an open in units a vault's meter spends: one SHA-256
// compression of the KEK's HKDF a unit, then the AEAD a ChaCha20 block a
// unit (`aead_job`), then the object's assembly. The job holds its inputs
// from `start`, so a caller re-entering it each call gives only the output
// buffer, and only the call that ends the job writes it.

/// A unit of a [`KwSealJob`] or a [`KwOpenJob`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unit {
    /// One SHA-256 compression of the KEK's derivation.
    Block,
    /// The AEAD's one-time key.
    AeadKey,
    /// A chunk of the header into the MAC.
    Aad,
    /// A chunk of the sealed fields encrypted and authenticated.
    Seal,
    /// A chunk of the sealed fields authenticated.
    Mac,
    /// The tag, and on an open its comparison.
    Tag,
    /// A chunk of the authenticated fields decrypted.
    Xor,
    /// The object assembled into the output, or the key checked and
    /// written out.
    Out,
}

impl Unit {
    pub const fn cost(self) -> u32 {
        match self {
            Unit::Block => cost::BLOCK,
            Unit::AeadKey => cost::AEAD_KEY,
            Unit::Aad => cost::AAD,
            Unit::Seal => cost::SEAL,
            Unit::Mac => cost::MAC,
            Unit::Tag => cost::TAG,
            Unit::Xor => cost::XOR,
            Unit::Out => cost::OUT,
        }
    }
}

fn aead_unit(u: AeadUnit) -> Unit {
    match u {
        AeadUnit::Key => Unit::AeadKey,
        AeadUnit::Aad => Unit::Aad,
        AeadUnit::Seal => Unit::Seal,
        AeadUnit::Mac => Unit::Mac,
        AeadUnit::Tag => Unit::Tag,
        AeadUnit::Xor => Unit::Xor,
    }
}

const IDLE: u8 = 0;
const REFUSED: u8 = 1;
const PRK: u8 = 2;
const KEK: u8 = 3;
const AEAD: u8 = 4;
const OUT: u8 = 5;

/// The sealed fields of the widest object.
const SEALED_MAX: usize = KW_SEALED_PREFIX + KW_KEY_MAX;

/// The HKDF of [`kw_kek`], one compression a call: `prk` from `shared`
/// under `attest`, then the KEK under `prk`. The KEK in `prk` once done.
fn kek_unit(
    hmac: &mut HmacSha256Job,
    phase: &mut u8,
    prk: &mut [u8; 32],
    shared: &[u8; 32],
    attest: &[u8],
    dest_pub: &[u8],
) -> bool {
    if *phase == PRK {
        if let Some(mut d) = hmac.step(attest, &[shared]) {
            *prk = d;
            kw_zero(&mut d);
            *phase = KEK;
        }
        return false;
    }
    let mut key = *prk;
    let done = hmac.step(&key, &[&KW_INFO, dest_pub, &[1u8]]);
    kw_zero(&mut key);
    match done {
        Some(mut d) => {
            *prk = d;
            kw_zero(&mut d);
            true
        }
        None => false,
    }
}

/// What a [`KwSealJob::advance`] call came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KwSealStep {
    /// More units remain.
    Pending,
    /// The object, this many bytes, is in the output. The job is wiped.
    Done(usize),
    /// The key is too long, `dest_pub` longer than a P-256 point, or the
    /// output too short for the object. The job is wiped.
    Failed,
}

/// A [`kw_seal`] in hand.
pub struct KwSealJob {
    phase: u8,
    header: [u8; KW_SEALED_OFF],
    dest_pub: [u8; KW_PUB_LEN],
    dest_len: u8,
    shared: [u8; 32],
    /// The PRK, then the KEK.
    prk: [u8; 32],
    sealed: [u8; SEALED_MAX],
    sealed_len: u16,
    tag: [u8; KW_TAG_LEN],
    hmac: HmacSha256Job,
    aead: ChaChaPolyJob,
}

impl KwSealJob {
    /// No seal in hand.
    pub const fn empty() -> Self {
        Self {
            phase: IDLE,
            header: [0; KW_SEALED_OFF],
            dest_pub: [0; KW_PUB_LEN],
            dest_len: 0,
            shared: [0; 32],
            prk: [0; 32],
            sealed: [0; SEALED_MAX],
            sealed_len: 0,
            tag: [0; KW_TAG_LEN],
            hmac: HmacSha256Job::new(),
            aead: ChaChaPolyJob::empty(),
        }
    }

    /// A seal of `key` as [`kw_seal`] takes it, for [`cost::START`]; a key
    /// longer than
    /// [`KW_KEY_MAX`] or a `dest_pub` longer than [`KW_PUB_LEN`] answers
    /// [`KwSealStep::Failed`] at the first [`advance`](Self::advance).
    pub fn start(
        shared: &[u8; 32],
        eph_pub: &[u8; KW_PUB_LEN],
        dest_pub: &[u8],
        attest: &[u8; 32],
        nonce: &[u8; 12],
        key: &KwKey<'_>,
    ) -> Self {
        let mut j = Self::empty();
        j.phase = REFUSED;
        let key_len = key.bytes.len();
        if key_len > KW_KEY_MAX || dest_pub.len() > KW_PUB_LEN {
            return j;
        }
        j.header[..4].copy_from_slice(&KW_MAGIC);
        j.header[4..4 + KW_PUB_LEN].copy_from_slice(eph_pub);
        j.header[KW_ATTEST_OFF..KW_ATTEST_OFF + 32].copy_from_slice(attest);
        j.header[KW_NONCE_OFF..KW_NONCE_OFF + 12].copy_from_slice(nonce);
        j.dest_pub[..dest_pub.len()].copy_from_slice(dest_pub);
        j.dest_len = dest_pub.len() as u8;
        j.shared = *shared;
        j.sealed[0..2].copy_from_slice(&key.suite.to_le_bytes());
        j.sealed[2..6].copy_from_slice(&key.usage.to_le_bytes());
        j.sealed[6] = key_len as u8;
        j.sealed[7..7 + key_len].copy_from_slice(key.bytes);
        j.sealed_len = (KW_SEALED_PREFIX + key_len) as u16;
        j.phase = PRK;
        j
    }

    pub fn is_active(&self) -> bool {
        self.phase != IDLE
    }

    /// The unit [`advance`](Self::advance) runs next: `None` when idle or
    /// refused, which takes no unit.
    pub fn next_unit(&self) -> Option<Unit> {
        match self.phase {
            PRK | KEK => Some(Unit::Block),
            AEAD => self.aead.next_unit().map(aead_unit),
            OUT => Some(Unit::Out),
            _ => None,
        }
    }

    /// The figure of the unit [`advance`](Self::advance) runs next; 0 when
    /// none does.
    pub fn next_unit_cost(&self) -> u32 {
        match self.next_unit() {
            Some(u) => u.cost(),
            None => 0,
        }
    }

    /// Run units of the seal while `meter` allows; the call that ends it
    /// writes the object to `out`.
    pub fn advance(&mut self, out: &mut [u8], meter: &mut Meter) -> KwSealStep {
        if self.phase == REFUSED {
            self.zeroise();
            return KwSealStep::Failed;
        }
        while let Some(unit) = self.next_unit() {
            if !meter.take(unit.cost()) {
                break;
            }
            match self.phase {
                PRK | KEK => {
                    let dest = &self.dest_pub[..usize::from(self.dest_len)];
                    let attest = &self.header[KW_ATTEST_OFF..KW_ATTEST_OFF + 32];
                    if kek_unit(
                        &mut self.hmac,
                        &mut self.phase,
                        &mut self.prk,
                        &self.shared,
                        attest,
                        dest,
                    ) {
                        let mut nonce = [0u8; 12];
                        nonce.copy_from_slice(&self.header[KW_NONCE_OFF..KW_NONCE_OFF + 12]);
                        self.aead = ChaChaPolyJob::start(&self.prk, &nonce, false);
                        kw_zero(&mut self.prk);
                        kw_zero(&mut self.shared);
                        self.phase = AEAD;
                    }
                }
                AEAD => {
                    let n = usize::from(self.sealed_len);
                    let step = self
                        .aead
                        .step(&self.header, &mut self.sealed[..n], &[0; 16]);
                    if let AeadStep::Sealed(tag) = step {
                        self.tag = tag;
                        self.phase = OUT;
                    }
                }
                _ => {
                    let n = usize::from(self.sealed_len);
                    let need = KW_SEALED_OFF + n + KW_TAG_LEN;
                    if out.len() < need {
                        self.zeroise();
                        return KwSealStep::Failed;
                    }
                    out[..KW_SEALED_OFF].copy_from_slice(&self.header);
                    out[KW_SEALED_OFF..KW_SEALED_OFF + n].copy_from_slice(&self.sealed[..n]);
                    out[KW_SEALED_OFF + n..need].copy_from_slice(&self.tag);
                    self.zeroise();
                    return KwSealStep::Done(need);
                }
            }
        }
        KwSealStep::Pending
    }

    /// Wipe the secret, the KEK, the key and the AEAD and stand idle.
    pub fn zeroise(&mut self) {
        kw_zero(&mut self.shared);
        kw_zero(&mut self.prk);
        kw_zero(&mut self.sealed);
        self.hmac.zeroise();
        self.aead.zeroise();
        self.phase = IDLE;
        self.sealed_len = 0;
    }
}

impl Default for KwSealJob {
    fn default() -> Self {
        Self::empty()
    }
}

/// What a [`KwOpenJob::advance`] call came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KwOpenStep {
    /// More units remain.
    Pending,
    /// The key is in the output. The job is wiped.
    Done(KwOpened),
    /// The object does not open, and why. Nothing was written; the job is
    /// wiped.
    Refused(KwWhy),
}

/// A [`kw_open`] in hand.
pub struct KwOpenJob {
    phase: u8,
    why: KwWhy,
    header: [u8; KW_SEALED_OFF],
    my_pub: [u8; KW_PUB_LEN],
    my_len: u8,
    shared: [u8; 32],
    /// The PRK, then the KEK.
    prk: [u8; 32],
    sealed: [u8; SEALED_MAX],
    sealed_len: u16,
    tag: [u8; KW_TAG_LEN],
    hmac: HmacSha256Job,
    aead: ChaChaPolyJob,
}

impl KwOpenJob {
    /// No open in hand.
    pub const fn empty() -> Self {
        Self {
            phase: IDLE,
            why: KwWhy::Malformed,
            header: [0; KW_SEALED_OFF],
            my_pub: [0; KW_PUB_LEN],
            my_len: 0,
            shared: [0; 32],
            prk: [0; 32],
            sealed: [0; SEALED_MAX],
            sealed_len: 0,
            tag: [0; KW_TAG_LEN],
            hmac: HmacSha256Job::new(),
            aead: ChaChaPolyJob::empty(),
        }
    }

    /// An open as [`kw_open`] takes it, for [`cost::START`]. The object's
    /// shape and composition
    /// are checked here; a refused object answers
    /// [`KwOpenStep::Refused`] at the first [`advance`](Self::advance). A
    /// `my_pub` longer than a P-256 point opens nothing [`kw_seal`] seals
    /// ([`KwWhy::Tag`]).
    pub fn start(shared: &[u8; 32], my_pub: &[u8], composition: &[u8; 32], blob: &[u8]) -> Self {
        let mut j = Self::empty();
        j.phase = REFUSED;
        let Some(attest) = kw_attest(blob) else {
            return j;
        };
        if blob.len() > kw_wrapped_len(KW_KEY_MAX) {
            return j;
        }
        let mut diff = 0u8;
        for i in 0..32 {
            diff |= attest[i] ^ composition[i];
        }
        if diff != 0 {
            j.why = KwWhy::Composition;
            return j;
        }
        if my_pub.len() > KW_PUB_LEN {
            j.why = KwWhy::Tag;
            return j;
        }
        let sealed_len = blob.len() - KW_SEALED_OFF - KW_TAG_LEN;
        j.header.copy_from_slice(&blob[..KW_SEALED_OFF]);
        j.sealed[..sealed_len].copy_from_slice(&blob[KW_SEALED_OFF..KW_SEALED_OFF + sealed_len]);
        j.sealed_len = sealed_len as u16;
        j.tag.copy_from_slice(&blob[KW_SEALED_OFF + sealed_len..]);
        j.my_pub[..my_pub.len()].copy_from_slice(my_pub);
        j.my_len = my_pub.len() as u8;
        j.shared = *shared;
        j.phase = PRK;
        j
    }

    pub fn is_active(&self) -> bool {
        self.phase != IDLE
    }

    /// The unit [`advance`](Self::advance) runs next: `None` when idle or
    /// refused, which takes no unit.
    pub fn next_unit(&self) -> Option<Unit> {
        match self.phase {
            PRK | KEK => Some(Unit::Block),
            AEAD => self.aead.next_unit().map(aead_unit),
            OUT => Some(Unit::Out),
            _ => None,
        }
    }

    /// The figure of the unit [`advance`](Self::advance) runs next; 0 when
    /// none does.
    pub fn next_unit_cost(&self) -> u32 {
        match self.next_unit() {
            Some(u) => u.cost(),
            None => 0,
        }
    }

    /// Run units of the open while `meter` allows; the call that ends it
    /// writes the key to `key_out`.
    pub fn advance(&mut self, key_out: &mut [u8], meter: &mut Meter) -> KwOpenStep {
        if self.phase == REFUSED {
            let why = self.why;
            self.zeroise();
            return KwOpenStep::Refused(why);
        }
        while let Some(unit) = self.next_unit() {
            if !meter.take(unit.cost()) {
                break;
            }
            match self.phase {
                PRK | KEK => {
                    let mine = &self.my_pub[..usize::from(self.my_len)];
                    let attest = &self.header[KW_ATTEST_OFF..KW_ATTEST_OFF + 32];
                    if kek_unit(
                        &mut self.hmac,
                        &mut self.phase,
                        &mut self.prk,
                        &self.shared,
                        attest,
                        mine,
                    ) {
                        let mut nonce = [0u8; 12];
                        nonce.copy_from_slice(&self.header[KW_NONCE_OFF..KW_NONCE_OFF + 12]);
                        self.aead = ChaChaPolyJob::start(&self.prk, &nonce, true);
                        kw_zero(&mut self.prk);
                        kw_zero(&mut self.shared);
                        self.phase = AEAD;
                    }
                }
                AEAD => {
                    let n = usize::from(self.sealed_len);
                    let tag = self.tag;
                    match self.aead.step(&self.header, &mut self.sealed[..n], &tag) {
                        AeadStep::Opened => self.phase = OUT,
                        AeadStep::Refused => {
                            self.zeroise();
                            return KwOpenStep::Refused(KwWhy::Tag);
                        }
                        _ => {}
                    }
                }
                _ => {
                    let sealed_len = usize::from(self.sealed_len);
                    let key_len = usize::from(self.sealed[6]);
                    if KW_SEALED_PREFIX + key_len != sealed_len {
                        self.zeroise();
                        return KwOpenStep::Refused(KwWhy::Contents);
                    }
                    if key_out.len() < key_len {
                        self.zeroise();
                        return KwOpenStep::Refused(KwWhy::Capacity);
                    }
                    key_out[..key_len].copy_from_slice(&self.sealed[KW_SEALED_PREFIX..sealed_len]);
                    let s = &self.sealed;
                    let opened = KwOpened {
                        suite: u16::from_le_bytes([s[0], s[1]]),
                        usage: u32::from_le_bytes([s[2], s[3], s[4], s[5]]),
                        key_len,
                    };
                    self.zeroise();
                    return KwOpenStep::Done(opened);
                }
            }
        }
        KwOpenStep::Pending
    }

    /// Wipe the secret, the KEK, the fields and the AEAD and stand idle.
    pub fn zeroise(&mut self) {
        kw_zero(&mut self.shared);
        kw_zero(&mut self.prk);
        kw_zero(&mut self.sealed);
        self.hmac.zeroise();
        self.aead.zeroise();
        self.phase = IDLE;
        self.sealed_len = 0;
    }
}

impl Default for KwOpenJob {
    fn default() -> Self {
        Self::empty()
    }
}

/// What each [`Unit`] costs, in instructions of the module build
/// (`opt-level=2`, one codegen unit, ROPI): an upper bound on the
/// instructions the unit executes, as measured under QEMU `-icount`, with
/// each figure at most 10% above it. Cortex-M33 (thumbv8m.main)
/// figures, and Cortex-M0 (thumbv6m) figures; cores that do the work whole
/// spend an unbounded meter and never read them.
pub mod cost {
    #[cfg(not(all(target_arch = "arm", not(target_has_atomic = "ptr"))))]
    mod figures {
        /// [`super::super::KwSealJob::start`] or [`super::super::KwOpenJob::start`]: the inputs copied into the job, which the caller charges
        /// to its meter before starting it.
        pub const START: u32 = 4_800;
        /// One SHA-256 compression of the KEK's HKDF, its block gathered.
        pub const BLOCK: u32 = 4_100;
        /// The ChaCha20 block of the Poly1305 key, and the MAC's set-up.
        pub const AEAD_KEY: u32 = 2_100;
        /// A chunk of header into the MAC.
        pub const AAD: u32 = 1_750;
        /// A chunk of the sealed fields: a ChaCha20 block and the MAC.
        pub const SEAL: u32 = 3_800;
        /// A chunk of the sealed fields into the MAC.
        pub const MAC: u32 = 1_600;
        /// The lengths, the tag, and an open's comparison.
        pub const TAG: u32 = 1_600;
        /// A chunk of the sealed fields decrypted: a ChaCha20 block.
        pub const XOR: u32 = 2_450;
        /// The object assembled, or the key checked and written out, and
        /// the job wiped.
        pub const OUT: u32 = 2_950;
    }
    #[cfg(all(target_arch = "arm", not(target_has_atomic = "ptr")))]
    mod figures {
        pub const START: u32 = 6_600;
        pub const BLOCK: u32 = 8_100;
        pub const AEAD_KEY: u32 = 3_450;
        pub const AAD: u32 = 7_000;
        pub const SEAL: u32 = 10_400;
        pub const MAC: u32 = 6_850;
        pub const TAG: u32 = 4_800;
        pub const XOR: u32 = 3_900;
        pub const OUT: u32 = 3_900;
    }
    pub use figures::*;
}
