//! Recovery shares, as a pure core: 2-of-3 Shamir over GF(2^8) and the
//! envelope (`FXSE`, `contracts/key_vault.rs` `share`) that seals one share
//! to one recipient. `key_vault`'s `SHARE_SPLIT`, `SHARE_REWRAP` and
//! `SHARE_COMBINE` run exactly this code; anything holding the same inputs
//! (a recipient opening its envelope, a host tool standing in for a vault)
//! computes the same bytes.
//!
//! A 32-byte key is split bytewise with the AES field polynomial
//! `x^8 + x^4 + x^3 + x + 1`, share indices 1, 2 and 3, and one independent
//! random coefficient per byte. Every operation on secret bytes runs in
//! constant time; only the share indices, which are public, choose a path.
//! The core holds no key and draws no randomness: the caller supplies the
//! coefficients, the anti-replay id, the ephemeral public key and the ECDH
//! agreement.

use crate::crypto::aead_job::{AeadStep, AeadUnit, ChaChaPolyJob};
use crate::crypto::hmac_job::{HmacSha256Job, Sha256Job};
#[cfg(not(all(target_arch = "arm", not(target_has_atomic = "ptr"))))]
use crate::crypto::p256;
#[cfg(all(target_arch = "arm", not(target_has_atomic = "ptr")))]
use crate::crypto::p256_m0 as p256;
use crate::crypto::pace::Meter;
use crate::crypto::sha256::Sha256;
use crate::crypto::zeroize::zeroize;
use abi::contracts::key_vault::share as env;
use abi::wire::le;
use fluxor_abi as abi;

/// Multiply in GF(2^8), constant time.
fn gf_mul(a: u8, b: u8) -> u8 {
    let mut a = a;
    let mut b = b;
    let mut p = 0u8;
    let mut i = 0;
    while i < 8 {
        p ^= a & 0u8.wrapping_sub(b & 1);
        let carry = 0u8.wrapping_sub(a >> 7);
        a = (a << 1) ^ (0x1B & carry);
        b >>= 1;
        i += 1;
    }
    p
}

/// Inverse in GF(2^8) of a public, non-zero element: `a^254`.
fn gf_inv(a: u8) -> u8 {
    let mut r = 1u8;
    let mut i = 0;
    while i < 254 {
        r = gf_mul(r, a);
        i += 1;
    }
    r
}

/// Split `secret` into shares for indices 1, 2 and 3 with `coeff` as the
/// per-byte random coefficient: `y_i = secret ^ coeff·i`.
pub fn split(secret: &[u8; 32], coeff: &[u8; 32], shares: &mut [[u8; 32]; 3]) {
    for (s, share) in shares.iter_mut().enumerate() {
        let x = s as u8 + 1;
        for j in 0..32 {
            share[j] = secret[j] ^ gf_mul(coeff[j], x);
        }
    }
}

/// Reconstruct from two shares with distinct non-zero indices: Lagrange
/// interpolation at 0. `None` for a repeated or zero index.
pub fn combine(xa: u8, ya: &[u8; 32], xb: u8, yb: &[u8; 32], out: &mut [u8; 32]) -> Option<()> {
    if xa == 0 || xb == 0 || xa == xb {
        return None;
    }
    // l_a(0) = x_b / (x_a - x_b), l_b(0) = x_a / (x_a - x_b); subtraction is
    // XOR in characteristic 2.
    let d = gf_inv(xa ^ xb);
    let la = gf_mul(xb, d);
    let lb = gf_mul(xa, d);
    for j in 0..32 {
        out[j] = gf_mul(ya[j], la) ^ gf_mul(yb[j], lb);
    }
    Some(())
}

/// SHA-256 of a public key: how an envelope names its recipient.
pub fn thumbprint(public: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(public);
    h.finalize()
}

/// The fields an envelope binds besides its share.
pub struct Binding<'a> {
    pub aead: u16,
    pub purpose: u8,
    pub set_id: &'a [u8],
    pub resource: &'a [u8],
    pub epoch: u32,
    pub fence: u64,
    pub expiry_ms: u64,
    pub policy: &'a [u8],
}

/// Whether an envelope can be sealed under `aead` on this target: AES-GCM
/// only where AES runs in constant time and the core seals an envelope
/// whole, since a step's share on a paced core does not hold its one unit.
pub fn aead_supported(aead: u16) -> bool {
    match aead {
        env::aead::CHACHA20_POLY1305 => true,
        env::aead::AES_256_GCM => {
            crate::crypto::aes_gcm::AES_IS_CONSTANT_TIME && crate::crypto::pace::PROFILE.is_none()
        }
        _ => false,
    }
}

/// AES-256-GCM under a zero nonce, whole: a seal (`tag` written) or an
/// open (`tag` checked); whether it held. Every envelope's key is derived
/// from a fresh ephemeral agreement and the envelope's own header, so no
/// key ever seals twice.
fn aes_gcm(open: bool, key: &[u8; 32], aad: &[u8], data: &mut [u8], tag: &mut [u8; 16]) -> bool {
    let nonce = [0u8; 12];
    let mut gcm = crate::crypto::aes_gcm::AesGcm::new_256(key);
    let ok = if open {
        gcm.decrypt(&nonce, aad, data, tag)
    } else {
        *tag = gcm.encrypt(&nonce, aad, data);
        true
    };
    gcm.wipe();
    ok
}

/// Whether `recipient` is a key a share can be sealed to: an
/// uncompressed P-256 point on the curve.
pub fn recipient_valid(recipient: &[u8]) -> bool {
    recipient.len() == env::P256_PUB_LEN && p256::public_point_is_valid(recipient)
}

/// Seal share `index ‖ y` to `recipient` (an uncompressed P-256 public
/// key, [`recipient_valid`]) into `out`, which is [`env::P256_LEN`]
/// bytes, under `b.aead` ([`aead_supported`]). `anti_replay` is fresh per
/// envelope; `eph_pub` is the envelope's fresh ephemeral key and `shared`
/// its agreement with the recipient, consumed here. [`SealJob`] run whole.
#[allow(
    clippy::too_many_arguments,
    reason = "the envelope's binding, share, recipient and the caller's fresh values, each its own"
)]
pub fn seal(
    out: &mut [u8; env::P256_LEN],
    b: &Binding<'_>,
    index: u8,
    y: &[u8; 32],
    recipient: &[u8],
    anti_replay: &[u8; 16],
    eph_pub: &[u8; 65],
    shared: [u8; 32],
) -> bool {
    let mut job = SealJob::start(b, index, y, recipient, anti_replay, eph_pub, shared);
    loop {
        match job.advance(out, &mut Meter::unbounded()) {
            SealStep::Pending => {}
            SealStep::Done => return true,
            SealStep::Failed => return false,
        }
    }
}

/// An envelope binding as a split or rewrap argument carries it
/// (`share::grant`).
#[derive(Clone, Copy)]
pub struct Grant {
    pub aead: u16,
    pub purpose: u8,
    pub set_id: [u8; 16],
    pub resource: [u8; 16],
    pub epoch: u32,
    pub fence: u64,
    pub expiry_ms: u64,
    pub policy: [u8; 32],
}

impl Grant {
    /// Read the `share::grant` layout from the front of `b`, which is at
    /// least `share::grant::LEN` bytes.
    pub fn read(b: &[u8]) -> Self {
        use abi::contracts::key_vault::share::grant as g;
        let mut set_id = [0u8; 16];
        set_id.copy_from_slice(&b[g::SET_ID..g::SET_ID + 16]);
        let mut resource = [0u8; 16];
        resource.copy_from_slice(&b[g::RESOURCE..g::RESOURCE + 16]);
        let mut policy = [0u8; 32];
        policy.copy_from_slice(&b[g::POLICY..g::POLICY + 32]);
        Self {
            aead: le::read_u16(b, g::AEAD),
            purpose: b[g::PURPOSE],
            set_id,
            resource,
            epoch: le::read_u32(b, g::EPOCH),
            fence: le::read_u64(b, g::FENCE),
            expiry_ms: le::read_u64(b, g::EXPIRY),
            policy,
        }
    }

    /// Whether an envelope can be sealed under this grant.
    pub fn valid(&self) -> bool {
        aead_supported(self.aead)
            && matches!(
                self.purpose,
                env::purpose::ATTACHMENT | env::purpose::RECOVERY
            )
    }

    /// This grant, carrying over what the share in `envelope` IS: its set,
    /// resource, epoch and AEAD.
    pub fn carrying(&self, envelope: &[u8]) -> Self {
        let mut g = *self;
        g.set_id
            .copy_from_slice(&envelope[env::SET_ID..env::SET_ID + 16]);
        g.resource
            .copy_from_slice(&envelope[env::RESOURCE..env::RESOURCE + 16]);
        g.epoch = u32::from_le_bytes([
            envelope[env::EPOCH],
            envelope[env::EPOCH + 1],
            envelope[env::EPOCH + 2],
            envelope[env::EPOCH + 3],
        ]);
        g.aead = aead_of(envelope);
        g
    }

    pub fn binding(&self) -> Binding<'_> {
        Binding {
            aead: self.aead,
            purpose: self.purpose,
            set_id: &self.set_id,
            resource: &self.resource,
            epoch: self.epoch,
            fence: self.fence,
            expiry_ms: self.expiry_ms,
            policy: &self.policy,
        }
    }
}

/// Why an envelope did not open.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OpenError {
    /// Not a well-formed v1 envelope, or its tag does not verify.
    Malformed,
    /// Wrapped to another recipient than the opener.
    NotRecipient,
}

/// The envelope's encapsulation: what the recipient agrees against.
pub fn encapsulation(envelope: &[u8]) -> &[u8] {
    &envelope[env::ENC..env::ENC + env::P256_PUB_LEN]
}

/// Open `envelope` given the recipient's agreement with its encapsulation
/// (`shared`) and the recipient's public key. On success the share's `y` is
/// in `y_out` and the (authenticated) index is returned. [`OpenJob`] run
/// whole.
///
/// The agreement is an argument rather than a private key so that a
/// recipient key held in any backend can open an envelope.
pub fn open(
    envelope: &[u8],
    shared: &[u8; 32],
    recipient_pub: &[u8],
    y_out: &mut [u8; 32],
) -> Result<u8, OpenError> {
    let mut job = OpenJob::start(envelope, shared, recipient_pub);
    loop {
        match job.advance(y_out, &mut Meter::unbounded()) {
            OpenStep::Pending => {}
            OpenStep::Done(index) => return Ok(index),
            OpenStep::Refused(why) => return Err(why),
        }
    }
}

/// The envelope's AEAD suite id.
pub fn aead_of(envelope: &[u8]) -> u16 {
    le::read_u16(envelope, env::AEAD)
}

/// Whether `envelope` has the shape of a v1 P-256 envelope this target can
/// open: magic, KEM, AEAD, threshold, count, index and length.
pub fn well_formed(envelope: &[u8]) -> bool {
    envelope.len() == env::P256_LEN
        && envelope[..4] == env::MAGIC
        && le::read_u16(envelope, env::KEM) == env::kem::P256
        && le::read_u16(envelope, env::ENC_LEN) as usize == env::P256_PUB_LEN
        && aead_supported(aead_of(envelope))
        && envelope[env::THRESHOLD] == env::THRESHOLD_V1
        && envelope[env::COUNT] == env::COUNT_V1
        && (1..=env::COUNT_V1).contains(&envelope[env::INDEX])
        && matches!(
            envelope[env::PURPOSE],
            env::purpose::ATTACHMENT | env::purpose::RECOVERY
        )
}

// ── Paced ────────────────────────────────────────────────────────────────
//
// A seal or an open in units a vault's meter spends: the recipient's curve
// check, one SHA-256 compression of the thumbprint or the envelope key's
// HKDF a unit, then the AEAD a ChaCha20 block a unit (`aead_job`), then
// the envelope's or the share's release. The job holds its inputs from
// `start`, so a caller re-entering it each call gives only the output, and
// only the call that ends the job writes it.

/// The header: every byte before the ciphertext.
const HDR: usize = env::ENC + env::P256_PUB_LEN;
/// The envelope key's HKDF label.
const LABEL: &[u8; 14] = b"share/envelope";

/// A unit of a [`SealJob`] or an [`OpenJob`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unit {
    /// A unit of the recipient's curve equation (`p256::PointCheck`).
    Check,
    /// One SHA-256 compression of the thumbprint or the envelope key's
    /// derivation.
    Block,
    /// The AEAD's one-time key.
    AeadKey,
    /// A chunk of the header into the MAC.
    Aad,
    /// The share encrypted and authenticated.
    Seal,
    /// The share's ciphertext authenticated.
    Mac,
    /// The tag, and on an open its comparison.
    Tag,
    /// The share's ciphertext decrypted.
    Xor,
    /// AES-256-GCM whole.
    AesGcm,
    /// The envelope written out, or the share's index checked and its `y`
    /// written out.
    Out,
}

impl Unit {
    pub const fn cost(self) -> u32 {
        match self {
            Unit::Check => cost::CHECK,
            Unit::Block => cost::BLOCK,
            Unit::AeadKey => cost::AEAD_KEY,
            Unit::Aad => cost::AAD,
            Unit::Seal => cost::SEAL,
            Unit::Mac => cost::MAC,
            Unit::Tag => cost::TAG,
            Unit::Xor => cost::XOR,
            Unit::AesGcm => cost::AES_GCM,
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
const CHECK: u8 = 2;
const THUMB: u8 = 3;
const PRK: u8 = 4;
const KEY: u8 = 5;
const AEAD: u8 = 6;
const AES: u8 = 7;
const OUT: u8 = 8;

/// The unit of `phase`, the AEAD's own when it runs.
fn unit_of(phase: u8, aead: &ChaChaPolyJob) -> Option<Unit> {
    match phase {
        CHECK => Some(Unit::Check),
        THUMB | PRK | KEY => Some(Unit::Block),
        AEAD => aead.next_unit().map(aead_unit),
        AES => Some(Unit::AesGcm),
        OUT => Some(Unit::Out),
        _ => None,
    }
}

/// One compression of the envelope key's HKDF: `prk` from `shared`, then
/// the key over the header. The key in `k` once done.
fn key_unit(
    hmac: &mut HmacSha256Job,
    phase: &mut u8,
    k: &mut [u8; 32],
    shared: &mut [u8; 32],
    header: &[u8],
) -> bool {
    if *phase == PRK {
        if let Some(mut d) = hmac.step(abi::contracts::key_vault::derive::SALT, &[&shared[..]]) {
            *k = d;
            zeroize(&mut d);
            zeroize(shared);
            *phase = KEY;
        }
        return false;
    }
    let mut prk = *k;
    let done = hmac.step(&prk, &[LABEL, header, &[1u8]]);
    zeroize(&mut prk);
    match done {
        Some(mut d) => {
            *k = d;
            zeroize(&mut d);
            true
        }
        None => false,
    }
}

/// What a [`SealJob::advance`] call came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealStep {
    /// More units remain.
    Pending,
    /// The envelope is in the output. The job is wiped.
    Done,
    /// The recipient is not a P-256 point, or the AEAD is not one
    /// [`aead_supported`] admits. Nothing was written; the job is wiped.
    Failed,
}

/// A [`seal`] in hand.
pub struct SealJob {
    phase: u8,
    aead_id: u16,
    /// The envelope as it is built: the header, then `index ‖ y` sealed in
    /// place, then the tag.
    env: [u8; env::P256_LEN],
    recipient: [u8; env::P256_PUB_LEN],
    /// The recipient's curve check while `CHECK` runs, else empty.
    check: p256::PointCheck,
    shared: [u8; 32],
    /// The PRK, then the envelope key.
    k: [u8; 32],
    sha: Sha256Job,
    hmac: HmacSha256Job,
    aead: ChaChaPolyJob,
}

impl SealJob {
    /// No seal in hand.
    pub const fn empty() -> Self {
        Self {
            phase: IDLE,
            aead_id: 0,
            env: [0; env::P256_LEN],
            recipient: [0; env::P256_PUB_LEN],
            check: p256::PointCheck::empty(),
            shared: [0; 32],
            k: [0; 32],
            sha: Sha256Job::new(),
            hmac: HmacSha256Job::new(),
            aead: ChaChaPolyJob::empty(),
        }
    }

    /// A seal as [`seal`] takes it, `shared` consumed, for
    /// [`cost::START`]. A recipient of
    /// another length than a P-256 point, or an AEAD [`aead_supported`]
    /// refuses, answers [`SealStep::Failed`] at the first
    /// [`advance`](Self::advance); the curve equation is the first units.
    pub fn start(
        b: &Binding<'_>,
        index: u8,
        y: &[u8; 32],
        recipient: &[u8],
        anti_replay: &[u8; 16],
        eph_pub: &[u8; 65],
        shared: [u8; 32],
    ) -> Self {
        let mut shared = shared;
        let mut j = Self::empty();
        j.phase = REFUSED;
        let check = match p256::PointCheck::start(recipient) {
            Some(c) if recipient.len() == env::P256_PUB_LEN && aead_supported(b.aead) => c,
            _ => {
                zeroize(&mut shared);
                return j;
            }
        };
        j.check = check;
        let out = &mut j.env;
        out[..4].copy_from_slice(&env::MAGIC);
        out[env::KEM..env::KEM + 2].copy_from_slice(&env::kem::P256.to_le_bytes());
        out[env::AEAD..env::AEAD + 2].copy_from_slice(&b.aead.to_le_bytes());
        out[env::PURPOSE] = b.purpose;
        out[env::INDEX] = index;
        out[env::THRESHOLD] = env::THRESHOLD_V1;
        out[env::COUNT] = env::COUNT_V1;
        out[env::SET_ID..env::SET_ID + 16].copy_from_slice(b.set_id);
        out[env::RESOURCE..env::RESOURCE + 16].copy_from_slice(b.resource);
        out[env::EPOCH..env::EPOCH + 4].copy_from_slice(&b.epoch.to_le_bytes());
        out[env::FENCE..env::FENCE + 8].copy_from_slice(&b.fence.to_le_bytes());
        out[env::EXPIRY..env::EXPIRY + 8].copy_from_slice(&b.expiry_ms.to_le_bytes());
        out[env::ANTI_REPLAY..env::ANTI_REPLAY + 16].copy_from_slice(anti_replay);
        out[env::POLICY..env::POLICY + 32].copy_from_slice(b.policy);
        out[env::ENC_LEN..env::ENC_LEN + 2]
            .copy_from_slice(&(env::P256_PUB_LEN as u16).to_le_bytes());
        out[env::ENC..env::ENC + env::P256_PUB_LEN].copy_from_slice(eph_pub);
        out[HDR] = index;
        out[HDR + 1..HDR + env::SHARE_LEN].copy_from_slice(y);
        j.recipient.copy_from_slice(recipient);
        j.shared = shared;
        zeroize(&mut shared);
        j.aead_id = b.aead;
        j.phase = CHECK;
        j
    }

    pub fn is_active(&self) -> bool {
        self.phase != IDLE
    }

    /// The unit [`advance`](Self::advance) runs next: `None` when idle or
    /// refused, which takes no unit.
    pub fn next_unit(&self) -> Option<Unit> {
        unit_of(self.phase, &self.aead)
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
    /// writes the envelope to `out`.
    pub fn advance(&mut self, out: &mut [u8; env::P256_LEN], meter: &mut Meter) -> SealStep {
        if self.phase == REFUSED {
            self.zeroise();
            return SealStep::Failed;
        }
        while let Some(unit) = self.next_unit() {
            if !meter.take(unit.cost()) {
                break;
            }
            match self.phase {
                CHECK => match self.check.step() {
                    None => {}
                    Some(true) => {
                        self.check = p256::PointCheck::empty();
                        self.phase = THUMB;
                    }
                    Some(false) => {
                        self.zeroise();
                        return SealStep::Failed;
                    }
                },
                THUMB => {
                    if let Some(d) = self.sha.step(None, &[&self.recipient]) {
                        self.env[env::RECIPIENT..env::RECIPIENT + 32].copy_from_slice(&d);
                        self.phase = PRK;
                    }
                }
                PRK | KEY => {
                    let (head, _) = self.env.split_at(HDR);
                    if key_unit(
                        &mut self.hmac,
                        &mut self.phase,
                        &mut self.k,
                        &mut self.shared,
                        head,
                    ) {
                        if self.aead_id == env::aead::AES_256_GCM {
                            self.phase = AES;
                        } else {
                            self.aead = ChaChaPolyJob::start(&self.k, &[0; 12], false);
                            zeroize(&mut self.k);
                            self.phase = AEAD;
                        }
                    }
                }
                AEAD => {
                    let (head, body) = self.env.split_at_mut(HDR);
                    let (ct, tag) = body.split_at_mut(env::SHARE_LEN);
                    if let AeadStep::Sealed(t) = self.aead.step(head, ct, &[0; 16]) {
                        tag.copy_from_slice(&t);
                        self.phase = OUT;
                    }
                }
                AES => {
                    let (head, body) = self.env.split_at_mut(HDR);
                    let (ct, tag) = body.split_at_mut(env::SHARE_LEN);
                    let mut t = [0u8; 16];
                    aes_gcm(false, &self.k, head, ct, &mut t);
                    zeroize(&mut self.k);
                    tag.copy_from_slice(&t);
                    self.phase = OUT;
                }
                _ => {
                    out.copy_from_slice(&self.env);
                    self.zeroise();
                    return SealStep::Done;
                }
            }
        }
        SealStep::Pending
    }

    /// Wipe the secret, the keys, the share and the hashes and stand idle.
    pub fn zeroise(&mut self) {
        zeroize(&mut self.shared);
        zeroize(&mut self.k);
        zeroize(&mut self.env);
        self.check = p256::PointCheck::empty();
        self.sha.zeroise();
        self.hmac.zeroise();
        self.aead.zeroise();
        self.phase = IDLE;
    }
}

impl Default for SealJob {
    fn default() -> Self {
        Self::empty()
    }
}

/// What an [`OpenJob::advance`] call came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenStep {
    /// More units remain.
    Pending,
    /// The share's `y` is in the output; its index. The job is wiped.
    Done(u8),
    /// The envelope does not open, and why. Nothing was written; the job
    /// is wiped.
    Refused(OpenError),
}

/// An [`open`] in hand.
pub struct OpenJob {
    phase: u8,
    why: OpenError,
    aead_id: u16,
    /// The envelope; its ciphertext is opened in place.
    env: [u8; env::P256_LEN],
    recipient: [u8; env::P256_PUB_LEN],
    recipient_len: u8,
    shared: [u8; 32],
    /// The PRK, then the envelope key.
    k: [u8; 32],
    sha: Sha256Job,
    hmac: HmacSha256Job,
    aead: ChaChaPolyJob,
}

impl OpenJob {
    /// No open in hand.
    pub const fn empty() -> Self {
        Self {
            phase: IDLE,
            why: OpenError::Malformed,
            aead_id: 0,
            env: [0; env::P256_LEN],
            recipient: [0; env::P256_PUB_LEN],
            recipient_len: 0,
            shared: [0; 32],
            k: [0; 32],
            sha: Sha256Job::new(),
            hmac: HmacSha256Job::new(),
            aead: ChaChaPolyJob::empty(),
        }
    }

    /// An open as [`open`] takes it, for [`cost::START`]. The envelope's
    /// shape is checked here;
    /// a refused envelope answers [`OpenStep::Refused`] at the first
    /// [`advance`](Self::advance). A `recipient_pub` longer than a P-256
    /// point is no envelope's recipient.
    pub fn start(envelope: &[u8], shared: &[u8; 32], recipient_pub: &[u8]) -> Self {
        let mut j = Self::empty();
        j.phase = REFUSED;
        if !well_formed(envelope) {
            return j;
        }
        if recipient_pub.len() > env::P256_PUB_LEN {
            j.why = OpenError::NotRecipient;
            return j;
        }
        j.env.copy_from_slice(envelope);
        j.aead_id = aead_of(envelope);
        j.recipient[..recipient_pub.len()].copy_from_slice(recipient_pub);
        j.recipient_len = recipient_pub.len() as u8;
        j.shared = *shared;
        j.phase = THUMB;
        j
    }

    pub fn is_active(&self) -> bool {
        self.phase != IDLE
    }

    /// The unit [`advance`](Self::advance) runs next: `None` when idle or
    /// refused, which takes no unit.
    pub fn next_unit(&self) -> Option<Unit> {
        unit_of(self.phase, &self.aead)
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
    /// writes the share's `y` to `y_out`.
    pub fn advance(&mut self, y_out: &mut [u8; 32], meter: &mut Meter) -> OpenStep {
        if self.phase == REFUSED {
            let why = self.why;
            self.zeroise();
            return OpenStep::Refused(why);
        }
        while let Some(unit) = self.next_unit() {
            if !meter.take(unit.cost()) {
                break;
            }
            match self.phase {
                THUMB => {
                    let public = &self.recipient[..usize::from(self.recipient_len)];
                    if let Some(d) = self.sha.step(None, &[public]) {
                        if d != self.env[env::RECIPIENT..env::RECIPIENT + 32] {
                            self.zeroise();
                            return OpenStep::Refused(OpenError::NotRecipient);
                        }
                        self.phase = PRK;
                    }
                }
                PRK | KEY => {
                    let (head, _) = self.env.split_at(HDR);
                    if key_unit(
                        &mut self.hmac,
                        &mut self.phase,
                        &mut self.k,
                        &mut self.shared,
                        head,
                    ) {
                        if self.aead_id == env::aead::AES_256_GCM {
                            self.phase = AES;
                        } else {
                            self.aead = ChaChaPolyJob::start(&self.k, &[0; 12], true);
                            zeroize(&mut self.k);
                            self.phase = AEAD;
                        }
                    }
                }
                AEAD => {
                    let (head, body) = self.env.split_at_mut(HDR);
                    let (ct, tag) = body.split_at_mut(env::SHARE_LEN);
                    let mut t = [0u8; 16];
                    t.copy_from_slice(tag);
                    match self.aead.step(head, ct, &t) {
                        AeadStep::Opened => self.phase = OUT,
                        AeadStep::Refused => {
                            self.zeroise();
                            return OpenStep::Refused(OpenError::Malformed);
                        }
                        _ => {}
                    }
                }
                AES => {
                    let (head, body) = self.env.split_at_mut(HDR);
                    let (ct, tag) = body.split_at_mut(env::SHARE_LEN);
                    let mut t = [0u8; 16];
                    t.copy_from_slice(tag);
                    let ok = aes_gcm(true, &self.k, head, ct, &mut t);
                    zeroize(&mut self.k);
                    if !ok {
                        self.zeroise();
                        return OpenStep::Refused(OpenError::Malformed);
                    }
                    self.phase = OUT;
                }
                _ => {
                    // The sealed index must be the header's: the header is
                    // what the pairing checks read.
                    let index = self.env[env::INDEX];
                    if self.env[HDR] != index {
                        self.zeroise();
                        return OpenStep::Refused(OpenError::Malformed);
                    }
                    y_out.copy_from_slice(&self.env[HDR + 1..HDR + env::SHARE_LEN]);
                    self.zeroise();
                    return OpenStep::Done(index);
                }
            }
        }
        OpenStep::Pending
    }

    /// Wipe the secret, the keys, the share and the hashes and stand idle.
    pub fn zeroise(&mut self) {
        zeroize(&mut self.shared);
        zeroize(&mut self.k);
        zeroize(&mut self.env);
        self.sha.zeroise();
        self.hmac.zeroise();
        self.aead.zeroise();
        self.phase = IDLE;
    }
}

impl Default for OpenJob {
    fn default() -> Self {
        Self::empty()
    }
}

/// What each [`Unit`] costs, in instructions of the module build
/// (`opt-level=2`, one codegen unit, ROPI): an upper bound on the
/// instructions the unit executes under ChaCha20-Poly1305, as measured
/// under QEMU `-icount`, with each figure at most 10% above it. Cortex-M33 (thumbv8m.main)
/// figures, and Cortex-M0 (thumbv6m) figures; cores that do the work whole
/// spend an unbounded meter and never read them.
pub mod cost {
    #[cfg(not(all(target_arch = "arm", not(target_has_atomic = "ptr"))))]
    mod figures {
        /// [`super::super::SealJob::start`] or [`super::super::OpenJob::start`]: the inputs copied into the job, which the caller charges
        /// to its meter before starting it.
        pub const START: u32 = 4_100;
        /// A unit of the recipient's curve equation.
        pub const CHECK: u32 = 5_000;
        /// One SHA-256 compression, its block gathered.
        pub const BLOCK: u32 = 4_700;
        /// The ChaCha20 block of the Poly1305 key, and the MAC's set-up.
        pub const AEAD_KEY: u32 = 2_250;
        /// A chunk of header into the MAC.
        pub const AAD: u32 = 1_550;
        /// The share: a ChaCha20 block and the MAC.
        pub const SEAL: u32 = 2_900;
        /// The share's ciphertext into the MAC.
        pub const MAC: u32 = 950;
        /// The lengths, the tag, and an open's comparison.
        pub const TAG: u32 = 1_950;
        /// The share decrypted: a ChaCha20 block.
        pub const XOR: u32 = 2_600;
        /// The envelope or the share released, and the job wiped.
        pub const OUT: u32 = 1_850;
    }
    #[cfg(all(target_arch = "arm", not(target_has_atomic = "ptr")))]
    mod figures {
        pub const START: u32 = 7_000;
        pub const CHECK: u32 = 8_400;
        pub const BLOCK: u32 = 8_700;
        pub const AEAD_KEY: u32 = 3_450;
        pub const AAD: u32 = 6_850;
        pub const SEAL: u32 = 6_850;
        pub const MAC: u32 = 3_600;
        pub const TAG: u32 = 5_300;
        pub const XOR: u32 = 3_950;
        pub const OUT: u32 = 2_000;
    }
    pub use figures::*;

    /// AES-256-GCM whole. [`super::aead_supported`] admits it only on a core
    /// no pacing profile bounds: no meter there reads this figure.
    pub const AES_GCM: u32 = u32::MAX;
}
