// ── Suites ──────────────────────────────────────────────────────────────
//
// What this build serves: the variant's suites. Every length, usage mask
// and enumeration flows from `suite_private_len`, so `DESCRIBE_SUITE` and
// the ops cannot disagree about what is supported.

/// P-256 group order n (big-endian). Every P-256 scalar this vault holds
/// lies in [1, n-1].
const P256_ORDER_BE: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
];

/// The ML-DSA parameter set a suite names, `None` without ML-DSA.
#[cfg(feature = "ml_dsa")]
const fn ml_dsa_set_for(suite: u16) -> Option<ml_dsa::MlDsaSet> {
    match suite {
        kv::suite::ML_DSA_44 => Some(ml_dsa::MlDsaSet::MlDsa44),
        kv::suite::ML_DSA_65 => Some(ml_dsa::MlDsaSet::MlDsa65),
        kv::suite::ML_DSA_87 => Some(ml_dsa::MlDsaSet::MlDsa87),
        _ => None,
    }
}

/// Whether `suite` is an ML-DSA suite this build serves.
const fn is_ml_dsa(suite: u16) -> bool {
    #[cfg(feature = "ml_dsa")]
    {
        ml_dsa_set_for(suite).is_some()
    }
    #[cfg(not(feature = "ml_dsa"))]
    {
        let _ = suite;
        false
    }
}

/// Scratch for ML-DSA: one workspace at the widest dimensions serves all
/// three sets, with staging for a signature and a public key. From the heap
/// (`pq`, `full` variants).
#[cfg(feature = "ml_dsa")]
#[repr(C)]
struct MlScratch {
    ws: ml_dsa::SignWorkspace<{ ml_dsa::K_MAX }, { ml_dsa::L_MAX }>,
    sig: [u8; ml_dsa::SIG_MAX],
    pk: [u8; ml_dsa::PK_MAX],
    /// The one ML-DSA signature in hand, paced over `ws`.
    job: ml_dsa::MlDsaSignJob,
    /// The one ML-DSA public key being derived (`Derive`), paced over `ws`
    /// into `pk`, which holds it once derived.
    public: ml_dsa::MlDsaPublicJob,
    /// The workspace holds an abandoned job's secrets from this word on,
    /// which the vault's steps wipe (`ml_wipe_step`); `None` when clean.
    dirty_from: Option<usize>,
}

/// Abandon the ML-DSA scratch's jobs: their state wiped now, the
/// workspace by the vault's steps, a bounded piece each.
#[cfg(feature = "ml_dsa")]
fn ml_abandon(s: &mut State) {
    let m = ml(s);
    if m.job.is_active() || m.public.is_active() {
        m.dirty_from = Some(0);
    }
    m.job.zeroise();
    m.public.zeroise();
}

/// One of the vault's steps on a dirty ML-DSA workspace.
fn ml_wipe_step(s: &mut State) {
    #[cfg(feature = "ml_dsa")]
    {
        if s.ml.is_null() || ml(s).dirty_from.is_none() {
            return;
        }
        // A job running in the workspace wipes it whole when it ends.
        if ml_derive_busy(s)
            || tape_holds_ml(s)
            || jobs(s).iter().any(|j| matches!(j.work, Work::MlDsa))
        {
            ml(s).dirty_from = None;
            return;
        }
        let mut meter = call_meter(s, 0);
        let m = ml(s);
        while let Some(from) = m.dirty_from {
            if !meter.take(ml_dsa::ml_dsa_cost::WIPE) {
                break;
            }
            m.dirty_from = if ml_dsa::wipe_words(&mut m.ws, from) {
                None
            } else {
                Some(from + ml_dsa::WIPE_WORDS)
            };
        }
    }
    let _ = s;
}

#[cfg(feature = "ml_dsa")]
fn ml(s: &mut State) -> &mut MlScratch {
    // SAFETY: taken from the heap at construction, one call at a time.
    unsafe { &mut *s.ml }
}

/// RSA keys this vault holds and the one signing job over them. A CRT key
/// is kilobytes, so an RSA slot's `data[0]` names an entry here. Two
/// entries: an identity and its successor during a rotation.
#[cfg(feature = "rsa")]
const RSA_ENTRIES: usize = 2;

#[cfg(feature = "rsa")]
#[repr(C)]
struct RsaScratch {
    keys: [rsa::RsaPrivateKey; RSA_ENTRIES],
    job: rsa::RsaSignJob,
    /// The slot whose signature `job` holds, or -1.
    job_slot: i32,
}

#[cfg(feature = "rsa")]
fn rsa_scratch(s: &mut State) -> &mut RsaScratch {
    // SAFETY: taken from the heap at construction, one call at a time.
    unsafe { &mut *s.rsa }
}

#[cfg(feature = "rsa")]
fn rsa_init(s: &mut State) {
    let r = s.rsa;
    // SAFETY: `r` names a whole `RsaScratch` of this instance's heap.
    unsafe {
        core::ptr::write(
            r,
            RsaScratch {
                keys: [rsa::RsaPrivateKey::empty(), rsa::RsaPrivateKey::empty()],
                job: rsa::RsaSignJob::new(),
                job_slot: -1,
            },
        );
    }
}

/// Free slot `i`'s RSA entry, if it names one.
#[cfg(feature = "rsa")]
fn rsa_release(s: &mut State, i: usize) {
    let sl = slots(s)[i];
    if is_rsa_suite(sl.suite) && sl.key_len == 1 {
        let entry = usize::from(sl.data[0]);
        if entry < RSA_ENTRIES {
            rsa_scratch(s).keys[entry].zeroize();
        }
    }
}

#[cfg(feature = "rsa")]
const fn rsa_suite_for_bits(bits: usize) -> u16 {
    match bits {
        2048 => kv::suite::RSA_2048,
        3072 => kv::suite::RSA_3072,
        4096 => kv::suite::RSA_4096,
        _ => kv::suite::NONE,
    }
}

const fn is_rsa_suite(suite: u16) -> bool {
    matches!(
        suite,
        kv::suite::RSA_2048 | kv::suite::RSA_3072 | kv::suite::RSA_4096
    )
}

/// Whether a key of `suite` is never made from nothing here: an RSA identity,
/// a secret two ends agreed, or a packet key, one half of an agreement.
const fn imported_only(suite: u16) -> bool {
    is_rsa_suite(suite) || suite == kv::suite::SECRET || packet_suite(suite).is_some()
}

/// Private-key length for a suite, or 0 when this build cannot use it.
const fn suite_private_len(suite: u16) -> usize {
    match suite {
        kv::suite::P256 | kv::suite::ED25519 => 32,
        kv::suite::AEAD_KEY | kv::suite::HMAC_SHA256 | kv::suite::KDF_KEY => 32,
        // Only where the block cipher is constant-time and a unit, sealed
        // whole whatever its length, is no matter of a caller's step.
        kv::suite::AEAD_AES256_GCM
            if fluxor_sdk::crypto::aes_gcm::AES_IS_CONSTANT_TIME
                && fluxor_sdk::crypto::pace::PROFILE.is_none() =>
        {
            32
        }
        kv::suite::AES128_CTR_HMAC_SHA1_80
        | kv::suite::AES128_GCM_SALTED
        | kv::suite::AES256_GCM_SALTED => match packet_suite(suite) {
            Some(p) if fluxor_sdk::crypto::aes_gcm::AES_IS_CONSTANT_TIME => p.key_len(),
            _ => 0,
        },
        // At its ceiling. Packet keys are all it makes, so it is where they
        // are.
        kv::suite::SECRET if fluxor_sdk::crypto::aes_gcm::AES_IS_CONSTANT_TIME => {
            kv::secret::MAX_LEN
        }
        // The ML-DSA private key held is the 32-byte FIPS 204 seed.
        #[cfg(feature = "ml_dsa")]
        _ if ml_dsa_set_for(suite).is_some() => ml_dsa::SEED_LEN,
        // The PKCS#1 RSAPrivateKey DER with CRT fields, at its ceiling.
        #[cfg(feature = "rsa")]
        kv::suite::RSA_2048 => 1216,
        #[cfg(feature = "rsa")]
        kv::suite::RSA_3072 => 1792,
        #[cfg(feature = "rsa")]
        kv::suite::RSA_4096 => 2368,
        _ => 0,
    }
}

/// Public-key length for a suite, or 0.
const fn suite_public_len(suite: u16) -> usize {
    match suite {
        kv::suite::P256 => 65,
        kv::suite::ED25519 => 32,
        kv::suite::RSA_2048 => 270,
        kv::suite::RSA_3072 => 398,
        kv::suite::RSA_4096 => 526,
        #[cfg(feature = "ml_dsa")]
        _ => match ml_dsa_set_for(suite) {
            Some(set) => set.params().pk_len,
            None => 0,
        },
        #[cfg(not(feature = "ml_dsa"))]
        _ => 0,
    }
}

/// Signature length for a suite, or 0.
const fn suite_signature_len(suite: u16) -> usize {
    match suite {
        kv::suite::P256 | kv::suite::ED25519 => 64,
        kv::suite::HMAC_SHA256 => 32,
        kv::suite::RSA_2048 => 256,
        kv::suite::RSA_3072 => 384,
        kv::suite::RSA_4096 => 512,
        #[cfg(feature = "ml_dsa")]
        _ => match ml_dsa_set_for(suite) {
            Some(set) => set.params().sig_len,
            None => 0,
        },
        #[cfg(not(feature = "ml_dsa"))]
        _ => 0,
    }
}

/// What this vault permits for a suite it supports.
const fn suite_usage(suite: u16) -> u32 {
    use kv::usage as u;
    match suite {
        // Imported each boot by an operator's tooling; the record format is
        // sized for a 64-byte key.
        kv::suite::RSA_2048 | kv::suite::RSA_3072 | kv::suite::RSA_4096 => {
            u::SIGN | u::EXPORT_PUBLIC
        }
        kv::suite::P256 => u::SIGN | u::VERIFY | u::AGREE | u::EXPORT_PUBLIC | u::PERSIST | u::WRAP,
        kv::suite::ED25519 => u::SIGN | u::VERIFY | u::EXPORT_PUBLIC | u::PERSIST | u::WRAP,
        kv::suite::AEAD_KEY | kv::suite::AEAD_AES256_GCM => {
            u::SEAL | u::OPEN | u::PERSIST | u::WRAP
        }
        kv::suite::KDF_KEY => u::DERIVE | u::PERSIST | u::WRAP,
        kv::suite::HMAC_SHA256 => u::SIGN | u::VERIFY | u::PERSIST | u::WRAP,
        kv::suite::AES128_CTR_HMAC_SHA1_80
        | kv::suite::AES128_GCM_SALTED
        | kv::suite::AES256_GCM_SALTED => u::SEAL | u::OPEN,
        kv::suite::SECRET => u::DERIVE,
        _ if is_ml_dsa(suite) => u::SIGN | u::VERIFY | u::EXPORT_PUBLIC | u::PERSIST,
        _ => 0,
    }
}

/// The sign mode `suite` takes, or `None` for a suite that does not sign.
/// It is the one the suite actually uses: a P-256 key handed `RAW` would
/// sign a message as though it were a digest.
const fn sign_mode_of(suite: u16) -> Option<u8> {
    match suite {
        kv::suite::P256 => Some(kv::sign_mode::DIGEST),
        kv::suite::ED25519 | kv::suite::HMAC_SHA256 => Some(kv::sign_mode::RAW),
        kv::suite::RSA_2048 | kv::suite::RSA_3072 | kv::suite::RSA_4096 => {
            Some(kv::sign_mode::DIGEST)
        }
        _ if is_ml_dsa(suite) => Some(kv::sign_mode::RAW),
        _ => None,
    }
}

/// Whether `suite` signs as a resumable job.
const fn signs_resumably(suite: u16) -> bool {
    suite == kv::suite::P256
        || suite == kv::suite::ED25519
        || is_rsa_suite(suite)
        || is_ml_dsa(suite)
}

/// True iff `k` (big-endian) is a valid P-256 scalar: 1 <= k < n.
fn p256_scalar_in_range(k: &[u8; 32]) -> bool {
    let mut less_than_n = false;
    for i in 0..32 {
        if k[i] < P256_ORDER_BE[i] {
            less_than_n = true;
            break;
        }
        if k[i] > P256_ORDER_BE[i] {
            return false;
        }
    }
    less_than_n && k.iter().any(|&b| b != 0)
}

/// Generate a fresh private key for `suite` into `out`, which is
/// `suite_private_len(suite)` bytes.
fn generate_into(s: &mut State, suite: u16, out: &mut [u8]) -> bool {
    match suite {
        kv::suite::AEAD_KEY
        | kv::suite::AEAD_AES256_GCM
        | kv::suite::HMAC_SHA256
        | kv::suite::KDF_KEY
        | kv::suite::ED25519 => out.len() == 32 && op_random(s, &mut out[..32]),
        kv::suite::P256 => {
            if out.len() != 32 {
                return false;
            }
            // Rejection sampling into [1, n-1].
            for _ in 0..128 {
                if !op_random(s, &mut out[..32]) {
                    return false;
                }
                let mut scalar = [0u8; 32];
                scalar.copy_from_slice(out);
                let ok = p256_scalar_in_range(&scalar);
                zeroize(&mut scalar);
                if ok {
                    return true;
                }
            }
            false
        }
        _ if is_ml_dsa(suite) => out.len() == 32 && op_random(s, &mut out[..32]),
        _ => false,
    }
}

/// Slot `idx`'s public key into `out`, whose length is
/// `suite_public_len` of the slot's suite: the one derived already, else
/// whole, or on a replay through its tape (`replay.rs`).
fn write_public(s: &mut State, idx: usize, out: &mut [u8]) -> bool {
    let pub_len = out.len();
    let sl = slots(s)[idx];
    if suite_public_len(sl.suite) == 0 {
        return pub_len == 0;
    }
    if usize::from(sl.key_len) != 32 {
        return false;
    }
    if derived_public(s, idx, out) {
        return true;
    }
    let mut priv_key = [0u8; 32];
    priv_key.copy_from_slice(&sl.data[..32]);
    let ok = match sl.suite {
        kv::suite::P256 if pub_len == 65 => match op_p256_public(s, &priv_key) {
            Some(pk) => {
                out.copy_from_slice(&pk);
                true
            }
            None => false,
        },
        kv::suite::ED25519 if pub_len == 32 => match op_ed25519_public(s, &priv_key) {
            Some(pk) => {
                out.copy_from_slice(&pk);
                true
            }
            None => false,
        },
        #[cfg(feature = "ml_dsa")]
        suite => match ml_dsa_set_for(suite) {
            Some(set) if pub_len == set.params().pk_len => op_ml_dsa_public(s, set, &priv_key, out),
            _ => false,
        },
        #[cfg(not(feature = "ml_dsa"))]
        _ => false,
    };
    zeroize(&mut priv_key);
    ok
}

/// A public key being derived for one slot (P-256, Ed25519, ML-DSA), metered like
/// a signature (`call_meter`) by the vault's own steps (`derive_step`), and
/// kept once derived. On a microcontroller the whole multiplication is many
/// calls' worth. All-zero is "none".
#[repr(C)]
struct Derive {
    /// The slot's index plus one; 0 for none.
    slot: u16,
    /// The point is derived and in `point`, `len` bytes of it (an ML-DSA
    /// key's is in `MlScratch::pk`, `len` 0).
    ready: bool,
    len: u8,
    point: [u8; 65],
    st: DeriveWork,
}

/// A derivation's computation. Tagged first, so all-zero is `Idle`.
#[repr(u8)]
#[allow(
    clippy::large_enum_variant,
    reason = "the one vault-step derivation is sized for Ed25519's public-key job; a module has no heap to box into"
)]
enum DeriveWork {
    Idle,
    P256(p256::PublicKeyState),
    Ed25519(ed25519::Ed25519PublicJob),
    /// `MlScratch::public`.
    #[cfg(feature = "ml_dsa")]
    MlDsa,
}

impl DeriveWork {
    /// Wipe the computation; an ML-DSA one's job is wiped by
    /// `derive_drop_of`.
    fn zeroise(&mut self) {
        match self {
            DeriveWork::P256(st) => st.zeroise(),
            DeriveWork::Ed25519(j) => j.zeroise(),
            _ => {}
        }
        *self = DeriveWork::Idle;
    }
}

/// Whether `suite`'s public key is derived by the vault's steps.
const fn derives_paced(suite: u16) -> bool {
    suite == kv::suite::P256 || suite == kv::suite::ED25519 || is_ml_dsa(suite)
}

/// Whether an ML-DSA derivation holds the ML-DSA workspace.
#[cfg(feature = "ml_dsa")]
fn ml_derive_busy(s: &State) -> bool {
    matches!(s.derive.st, DeriveWork::MlDsa)
}

/// Give up an ML-DSA derivation's hold on the ML-DSA scratch (its
/// workspace, and `pk` holding its key), before work that writes them.
#[cfg(feature = "ml_dsa")]
fn ml_scratch_release(s: &mut State) {
    let held = usize::from(s.derive.slot);
    if held != 0 && s.derive.len == 0 && is_ml_dsa(slots(s)[held - 1].suite) {
        derive_drop_of(s, held - 1);
    }
}

/// Slot `idx`'s derived public key into `out`, if it is derived and `out`
/// is its length.
fn derived_public(s: &mut State, idx: usize, out: &mut [u8]) -> bool {
    let d = &s.derive;
    if usize::from(d.slot) != idx + 1 || !d.ready {
        return false;
    }
    if d.len != 0 {
        if out.len() != usize::from(d.len) {
            return false;
        }
        out.copy_from_slice(&d.point[..out.len()]);
        return true;
    }
    #[cfg(feature = "ml_dsa")]
    if let Some(set) = ml_dsa_set_for(slots(s)[idx].suite) {
        let n = set.params().pk_len;
        if out.len() == n {
            out.copy_from_slice(&ml(s).pk[..n]);
            return true;
        }
    }
    false
}

/// Forget a derivation for slot `i`: its key is being replaced or wiped.
fn derive_drop_of(s: &mut State, i: usize) {
    if usize::from(s.derive.slot) == i + 1 {
        #[cfg(feature = "ml_dsa")]
        if s.derive.len == 0 && is_ml_dsa(slots(s)[i].suite) {
            if !s.derive.ready {
                ml_abandon(s);
            }
            zeroize(&mut ml(s).pk);
        }
        s.derive.st.zeroise();
        s.derive.slot = 0;
        s.derive.ready = false;
    }
}

/// Advance the derivation in hand by what `meter` allows.
fn derive_advance(s: &mut State, mut meter: Meter) {
    if s.derive.slot == 0 || s.derive.ready {
        return;
    }
    let idx = usize::from(s.derive.slot) - 1;
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&slots(s)[idx].data[..32]);
    let d = &mut s.derive;
    match &mut d.st {
        DeriveWork::P256(st) => {
            if let Some(point) = st.advance(&mut meter) {
                d.point = point;
                d.len = 65;
                d.ready = true;
            }
        }
        DeriveWork::Ed25519(j) => {
            if let Some(point) = j.advance(&seed, &mut meter) {
                d.point[..32].copy_from_slice(&point);
                d.len = 32;
                d.ready = true;
            }
        }
        #[cfg(feature = "ml_dsa")]
        DeriveWork::MlDsa => {
            let suite = slots(s)[idx].suite;
            if let Some(set) = ml_dsa_set_for(suite) {
                let n = set.params().pk_len;
                let m = ml(s);
                match m
                    .public
                    .advance(&seed, &mut m.ws, &mut m.pk[..n], &mut meter)
                {
                    ml_dsa::MlDsaStep::Pending => {}
                    ml_dsa::MlDsaStep::Done(_) => {
                        s.derive.len = 0;
                        s.derive.ready = true;
                    }
                    // Wiped already: the slot answers FAILED on its next
                    // ask, as a whole derivation that failed would.
                    ml_dsa::MlDsaStep::Failed(_) => {
                        s.derive.slot = 0;
                        s.derive.st = DeriveWork::Idle;
                    }
                }
            }
            zeroize(&mut seed);
            if s.derive.ready {
                s.derive.st = DeriveWork::Idle;
            }
            return;
        }
        DeriveWork::Idle => {}
    }
    if d.ready {
        d.st.zeroise();
    }
    zeroize(&mut seed);
}

/// One of the vault's own steps on the derivation in hand.
fn derive_step(s: &mut State) {
    let meter = call_meter(s, 0);
    derive_advance(s, meter);
}

/// Slot `idx`'s public key into `out`, as `write_public`, where a caller
/// may come back for it: a P-256, Ed25519 or ML-DSA key's point is derived as
/// metered work by the vault's own steps, and `RETRY` answers until it is;
/// where the meter is unbounded it is derived in this call. Any other key
/// is answered at once.
fn public_or_retry(s: &mut State, idx: usize, out: &mut [u8]) -> Result<(), i32> {
    let sl = slots(s)[idx];
    if !derives_paced(sl.suite) {
        return if write_public(s, idx, out) {
            Ok(())
        } else {
            Err(FAILED)
        };
    }
    if out.len() != suite_public_len(sl.suite) {
        return Err(FAILED);
    }
    derive_begin(s, idx)?;
    if derived_public(s, idx, out) {
        Ok(())
    } else {
        Err(FAILED)
    }
}

/// Slot `idx`'s public key derived: `Ok` once it is, `RETRY` while it is
/// being derived (started here if no other is), or the refusal.
fn derive_begin(s: &mut State, idx: usize) -> Result<(), i32> {
    let sl = slots(s)[idx];
    if !derives_paced(sl.suite) || usize::from(sl.key_len) != 32 {
        return Err(FAILED);
    }
    if usize::from(s.derive.slot) == idx + 1 {
        return if s.derive.ready { Ok(()) } else { Err(RETRY) };
    }
    // One derivation at a time; another slot's waits for it.
    if s.derive.slot != 0 && !s.derive.ready {
        return Err(RETRY);
    }
    let st = match sl.suite {
        kv::suite::P256 => {
            let mut priv_key = [0u8; 32];
            priv_key.copy_from_slice(&sl.data[..32]);
            let started = p256::public_key_init(&priv_key, 0);
            zeroize(&mut priv_key);
            let Some(st) = started else {
                return Err(FAILED);
            };
            DeriveWork::P256(st)
        }
        kv::suite::ED25519 => DeriveWork::Ed25519(ed25519::Ed25519PublicJob::start()),
        #[cfg(feature = "ml_dsa")]
        su => {
            let Some(set) = ml_dsa_set_for(su) else {
                return Err(FAILED);
            };
            // The workspace is the signature's too: a signature under way
            // finishes first.
            let now = now_ms(s);
            if shared_state_busy(s, Shared::MlDsa, now) || tape_holds_ml(s) {
                return Err(RETRY);
            }
            ml_scratch_release(s);
            ml(s).public = ml_dsa::MlDsaPublicJob::start(set);
            DeriveWork::MlDsa
        }
        #[cfg(not(feature = "ml_dsa"))]
        _ => return Err(FAILED),
    };
    let held = usize::from(s.derive.slot);
    if held != 0 {
        derive_drop_of(s, held - 1);
    }
    let d = &mut s.derive;
    d.st = st;
    d.slot = (idx + 1) as u16;
    d.ready = false;
    d.len = 0;
    // The asking call has spent its share on the open; a bounded meter
    // leaves the derivation to the vault's steps.
    let meter = call_meter(s, 0);
    if meter.is_unbounded() {
        derive_advance(s, meter);
    }
    if s.derive.ready {
        Ok(())
    } else {
        Err(RETRY)
    }
}

/// The record of the first suite this vault supports at or after `cursor`,
/// the token's P-256 record standing in for its own when `custody = token`
/// (a labelled persisted P-256 key is made there).
fn suite_record(s: &State, cursor: u16) -> Option<kv::describe_suite::Record> {
    use kv::describe_suite as ds;
    let mut c = cursor;
    while c <= kv::suite::MAX_ID {
        if c == kv::suite::P256 && s.custody == custody_mode::TOKEN {
            // `GENERATE` sends P-256 to the token: its record, which takes
            // no private key and signs whole.
            return Some(ds::Record {
                suite: c,
                next: c + 1,
                usage: abi::contracts::key_custody::USAGE,
                priv_len: 0,
                pub_len: 65,
                sig_len: 64,
                secret_len: 32,
                flags: ds::flags::GENERATE,
            });
        }
        let priv_len = suite_private_len(c);
        if priv_len != 0 {
            let mut flags = ds::flags::IMPORT;
            if !imported_only(c) {
                flags |= ds::flags::GENERATE;
            }
            if signs_resumably(c) {
                flags |= ds::flags::RESUMABLE_SIGN;
            }
            return Some(ds::Record {
                suite: c,
                next: c + 1,
                usage: suite_usage(c),
                priv_len: priv_len as u16,
                pub_len: suite_public_len(c) as u16,
                sig_len: suite_signature_len(c) as u16,
                secret_len: if c == kv::suite::P256 { 32 } else { 0 },
                flags,
            });
        }
        c += 1;
    }
    None
}

/// `DESCRIBE_SUITE`.
fn describe_suite(s: &State, arg: &mut [u8]) -> i32 {
    use kv::describe_suite as ds;
    let Some(cursor) = ds::parse_cursor(arg) else {
        return INVALID;
    };
    if arg.len() < ds::LEN {
        return INVALID;
    }
    match suite_record(s, cursor) {
        Some(r) => {
            arg[..ds::LEN].copy_from_slice(&ds::encode(&r));
            ds::LEN as i32
        }
        None => NOT_FOUND,
    }
}
