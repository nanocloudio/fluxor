// ── Replayed ops ────────────────────────────────────────────────────────
//
// An op that runs a curve operation inside a larger answer (`ECDH`,
// `GENERATE`, `PUBLIC`, the attestations, `KEY_WRAP` / `KEY_UNWRAP`, the
// share ops) runs whole where the meter is unbounded. Where it is not, the
// op is replayed: the caller repeats the identical call (the resumable rule
// of the `key_vault` contract), the op runs again from its top, and every
// curve operation and random draw in it goes through this tape. A draw
// answers what it drew the first time; a curve operation answers its
// recorded result, or advances under the call's meter and makes the op
// answer `RETRY` until it is done. The op's own work outside those is cheap
// (encodings, an AEAD over a key, a hash of a record), and nothing it
// changes outlives a call that answers `RETRY`: every op writes its answer,
// mints or consumes only after its last curve operation.
//
// The tape is one for the vault: one replayed op is under way at a time,
// another caller's answers `BUSY` until it ends or is left idle past
// `kv::sign::JOB_IDLE_MS`.

/// Results a replayed op may record (a share split's three seals, each an
/// ephemeral key, an agreement and the envelope, are the most).
const TAPE_RESULTS: usize = 9;
/// Random bytes a replayed op may draw (a share split: its coefficient,
/// and per seal an anti-replay id and an ephemeral scalar).
const TAPE_RANDOM: usize = 192;
/// A recorded result's widest input check and output.
const TAPE_ITEM: usize = 65;

/// What a recorded result is.
mod tape_kind {
    pub const P256_PUBLIC: u8 = 1;
    pub const ECDH: u8 = 2;
    pub const ED25519_PUBLIC: u8 = 3;
    pub const P256_SIGN: u8 = 4;
    pub const ED25519_SIGN: u8 = 5;
    pub const HASH: u8 = 6;
    #[cfg(feature = "ml_dsa")]
    pub const ML_DSA_SIGN: u8 = 7;
    #[cfg(feature = "ml_dsa")]
    pub const ML_DSA_PUBLIC: u8 = 8;
    pub const POINT_CHECK: u8 = 9;
    pub const KW_SEAL: u8 = 10;
    pub const KW_OPEN: u8 = 11;
    pub const SHARE_SEAL: u8 = 12;
    pub const SHARE_OPEN: u8 = 13;
}

/// Share envelopes a replayed op may record (a split's three).
const TAPE_ENVELOPES: usize = 3;

/// The curve operation in hand. Tagged first, so an all-zero tape (the
/// state's zeroed form) holds none.
#[repr(u8)]
#[allow(
    clippy::large_enum_variant,
    reason = "the vault keeps one replay tape, sized for its largest curve job (ECDH); a module has no heap to box into"
)]
enum Prim {
    Idle,
    P256Public(p256::PublicKeyState),
    Ecdh(p256::EcdhJob),
    Ed25519Public(ed25519::Ed25519PublicJob),
    P256Sign(p256::SignJob),
    Ed25519Sign(ed25519::Ed25519SignJob),
    /// A hash and the bytes of its input fed.
    Hash(Sha256, usize),
    /// `MlScratch::job`, signing into `MlScratch::sig`.
    #[cfg(feature = "ml_dsa")]
    MlDsaSign,
    /// `MlScratch::public`, deriving into `MlScratch::pk`.
    #[cfg(feature = "ml_dsa")]
    MlDsaPublic,
    PointCheck(p256::PointCheck, u32),
    KwSeal(custody_wrap::KwSealJob),
    KwOpen(custody_wrap::KwOpenJob),
    ShareSeal(key_share::SealJob),
    ShareOpen(key_share::OpenJob),
}

struct Tape {
    /// An op is recorded here.
    active: bool,
    /// The op is running in this call: draws and curve operations go
    /// through the tape.
    live: bool,
    /// A curve operation of this call is not done: the op answers `RETRY`.
    pending: bool,
    /// The op answers this, whatever it returns (a replay that diverged).
    refused: i32,
    /// The ML-DSA scratch is the op's (a signature in it, or recorded
    /// there): no ML-DSA job or derivation may take it.
    #[cfg(feature = "ml_dsa")]
    ml_held: bool,
    occupancy: [u8; 8],
    handle: i32,
    request: Request,
    touched: u64,
    meter: Meter,
    random: [u8; TAPE_RANDOM],
    random_len: u16,
    random_at: u16,
    kinds: [u8; TAPE_RESULTS],
    input_lens: [u16; TAPE_RESULTS],
    inputs: [[u8; TAPE_ITEM]; TAPE_RESULTS],
    results: [[u8; TAPE_ITEM]; TAPE_RESULTS],
    /// Share envelopes recorded, in order; `envelopes_len` of them.
    envelopes: [[u8; kv::share::P256_LEN]; TAPE_ENVELOPES],
    envelopes_len: u8,
    /// Results recorded, and the next this call asks for.
    done: u8,
    at: u8,
    prim: Prim,
}

impl Tape {
    const fn empty() -> Self {
        Self {
            active: false,
            live: false,
            pending: false,
            refused: 0,
            #[cfg(feature = "ml_dsa")]
            ml_held: false,
            occupancy: [0xFF; 8],
            handle: -1,
            request: Request::empty(),
            touched: 0,
            meter: Meter::unbounded(),
            random: [0; TAPE_RANDOM],
            random_len: 0,
            random_at: 0,
            kinds: [0; TAPE_RESULTS],
            input_lens: [0; TAPE_RESULTS],
            inputs: [[0; TAPE_ITEM]; TAPE_RESULTS],
            results: [[0; TAPE_ITEM]; TAPE_RESULTS],
            envelopes: [[0; kv::share::P256_LEN]; TAPE_ENVELOPES],
            envelopes_len: 0,
            done: 0,
            at: 0,
            prim: Prim::Idle,
        }
    }

    /// Forget the op: its draws (ephemeral scalars), results (agreements)
    /// and the operation in hand.
    fn wipe(&mut self) {
        match &mut self.prim {
            Prim::P256Public(st) => st.zeroise(),
            Prim::Ecdh(j) => j.zeroise(),
            Prim::Ed25519Public(j) => j.zeroise(),
            Prim::P256Sign(j) => j.zeroise(),
            Prim::Ed25519Sign(j) => j.zeroise(),
            Prim::Hash(h, _) => *h = Sha256::new(),
            Prim::KwSeal(j) => j.zeroise(),
            Prim::KwOpen(j) => j.zeroise(),
            Prim::ShareSeal(j) => j.zeroise(),
            Prim::ShareOpen(j) => j.zeroise(),
            _ => {}
        }
        zeroize(&mut self.random);
        for r in self.results.iter_mut() {
            zeroize(r);
        }
        for e in self.envelopes.iter_mut() {
            zeroize(e);
        }
        *self = Self::empty();
    }
}

/// Forget the op on the tape, and an ML-DSA signature it holds in the
/// ML-DSA scratch.
fn tape_wipe(s: &mut State) {
    // A caller refused while the tape was another's may now take it.
    waiters_moved(s);
    #[cfg(feature = "ml_dsa")]
    if s.tape.ml_held {
        ml_abandon(s);
    }
    s.tape.wipe();
}

/// Start or resume the replay of `request` (op `request.op` through
/// `handle`): `Ok(true)` when the op runs on the tape, `Ok(false)` when it
/// runs whole, or the refusal.
fn replay_begin(s: &mut State, handle: i32, request: &Request, max_unit: u32) -> Result<bool, i32> {
    let meter = call_meter(s, fluxor_sdk::crypto::pace::VAULT_CALL_OVERHEAD);
    if meter.is_unbounded() {
        return Ok(false);
    }
    if !meter.holds(max_unit) {
        return Err(TIMED_OUT);
    }
    let Some(c) = caller(s) else {
        return Err(INVALID);
    };
    let now = now_ms(s);
    let t = &s.tape;
    let same =
        t.active && t.occupancy == c.occupancy && t.handle == handle && t.request.matches(request);
    if !same {
        if t.active && now.saturating_sub(t.touched) < kv::sign::JOB_IDLE_MS {
            return Err(BUSY);
        }
        tape_wipe(s);
        let t = &mut s.tape;
        t.active = true;
        t.occupancy = c.occupancy;
        t.handle = handle;
        t.request = *request;
    }
    let t = &mut s.tape;
    t.touched = now;
    t.live = true;
    t.pending = false;
    t.refused = 0;
    t.at = 0;
    t.random_at = 0;
    t.meter = meter;
    Ok(true)
}

/// The dearest unit a replayed op may run.
const REPLAY_MAX_UNIT: u32 = {
    let ec = if p256::cost::MAX_UNIT > ed25519::ed25519_cost::MAX_UNIT {
        p256::cost::MAX_UNIT
    } else {
        ed25519::ed25519_cost::MAX_UNIT
    };
    #[cfg(feature = "ml_dsa")]
    let ec = if ml_dsa::ml_dsa_cost::MAX_UNIT > ec {
        ml_dsa::ml_dsa_cost::MAX_UNIT
    } else {
        ec
    };
    ec
};

/// Run `op` for `request` through `handle`: whole, or replayed.
fn replayed(
    s: &mut State,
    handle: i32,
    request: &Request,
    op: impl FnOnce(&mut State) -> i32,
) -> i32 {
    let live = match replay_begin(s, handle, request, REPLAY_MAX_UNIT) {
        Ok(live) => live,
        Err(e) => return e,
    };
    let rc = op(s);
    replay_end(s, live, rc)
}

/// The answer of a replayed op that returned `rc`.
fn replay_end(s: &mut State, live: bool, rc: i32) -> i32 {
    if !live {
        return rc;
    }
    s.tape.live = false;
    if s.tape.pending {
        return RETRY;
    }
    if s.tape.refused != 0 {
        let e = s.tape.refused;
        tape_wipe(s);
        return e;
    }
    // A RETRY of the op's own (the store, a token) asks again with the
    // same draws; any other answer ends it.
    if rc != RETRY {
        tape_wipe(s);
    }
    rc
}

/// Drop a replay through slot `i`'s key: the key is being replaced or
/// wiped.
fn replay_drop_of(s: &mut State, i: usize) {
    let handle = slot_handle(s, i);
    let t = &s.tape;
    if t.active && !t.live && t.handle == handle {
        tape_wipe(s);
    }
}

/// Fill `out` with random bytes: the kernel's, or on a replay what the
/// same draw answered the first time.
fn op_random(s: &mut State, out: &mut [u8]) -> bool {
    if !s.tape.live {
        return random(s, out);
    }
    let n = out.len();
    let at = usize::from(s.tape.random_at);
    let len = usize::from(s.tape.random_len);
    if s.tape.pending || s.tape.refused != 0 {
        return false;
    }
    if at + n <= len {
        out.copy_from_slice(&s.tape.random[at..at + n]);
        s.tape.random_at += n as u16;
        return true;
    }
    if at != len || at + n > TAPE_RANDOM {
        s.tape.refused = FAILED;
        return false;
    }
    if !random(s, out) {
        return false;
    }
    let t = &mut s.tape;
    t.random[at..at + n].copy_from_slice(out);
    t.random_len += n as u16;
    t.random_at += n as u16;
    true
}

/// The next curve operation of a replay.
enum Turn {
    /// Recorded: its result.
    Ready([u8; TAPE_ITEM]),
    /// To run (or running) as result `at`.
    Run,
    /// The op stops here: a curve operation is pending, or the replay
    /// diverged.
    Stop,
}

/// Whether the op's next curve operation, of `kind` over `input`, is
/// recorded, to run, or stopped.
fn tape_turn(s: &mut State, kind: u8, input: &[u8]) -> Turn {
    let t = &mut s.tape;
    if t.pending || t.refused != 0 {
        return Turn::Stop;
    }
    let at = usize::from(t.at);
    let n = input.len().min(TAPE_ITEM);
    if at < usize::from(t.done) {
        if t.kinds[at] != kind
            || usize::from(t.input_lens[at]) != input.len()
            || t.inputs[at][..n] != input[..n]
        {
            t.refused = FAILED;
            return Turn::Stop;
        }
        t.at += 1;
        return Turn::Ready(t.results[at]);
    }
    if at >= TAPE_RESULTS || input.len() > usize::from(u16::MAX) {
        t.refused = FAILED;
        return Turn::Stop;
    }
    Turn::Run
}

/// Whether a curve operation is in hand (it is always result `at`'s: one
/// runs until it is recorded).
fn prim_started(s: &State) -> bool {
    !matches!(s.tape.prim, Prim::Idle)
}

/// Record the result of the operation in hand.
fn tape_record(s: &mut State, kind: u8, input: &[u8], out: &[u8]) {
    let t = &mut s.tape;
    let at = usize::from(t.at);
    let n = input.len().min(TAPE_ITEM);
    t.kinds[at] = kind;
    t.input_lens[at] = input.len() as u16;
    t.inputs[at] = [0; TAPE_ITEM];
    t.inputs[at][..n].copy_from_slice(&input[..n]);
    t.results[at] = [0; TAPE_ITEM];
    t.results[at][..out.len()].copy_from_slice(out);
    t.done += 1;
    t.at += 1;
    t.prim = Prim::Idle;
}

/// The operation in hand did not finish this call.
fn tape_pending(s: &mut State) {
    s.tape.pending = true;
    // The op's repeat advances it (or finds what the vault's steps derived).
    s.waiters = WAITERS_MOVED;
}

/// `private_key`'s P-256 public key, uncompressed.
fn op_p256_public(s: &mut State, private_key: &[u8; 32]) -> Option<[u8; 65]> {
    if !s.tape.live {
        return p256::public_key_from_scalar(private_key);
    }
    match tape_turn(s, tape_kind::P256_PUBLIC, &[]) {
        Turn::Ready(r) => return Some(r),
        Turn::Stop => return None,
        Turn::Run => {}
    }
    if !prim_started(s) {
        s.tape.prim = Prim::P256Public(p256::public_key_init(private_key, 0)?);
    }
    let t = &mut s.tape;
    let done = match &mut t.prim {
        Prim::P256Public(st) => st.advance(&mut t.meter),
        _ => None,
    };
    match done {
        Some(pk) => {
            if let Prim::P256Public(st) = &mut s.tape.prim {
                st.zeroise();
            }
            tape_record(s, tape_kind::P256_PUBLIC, &[], &pk);
            Some(pk)
        }
        None => {
            tape_pending(s);
            None
        }
    }
}

/// The P-256 agreement of `private_key` with `peer`: `None` for a peer
/// that is not a point on the curve (or a pending replay).
fn op_ecdh(s: &mut State, private_key: &[u8; 32], peer: &[u8]) -> Option<[u8; 32]> {
    if !s.tape.live {
        return p256::ecdh_shared_secret(private_key, peer);
    }
    match tape_turn(s, tape_kind::ECDH, peer) {
        Turn::Ready(r) => {
            let mut x = [0u8; 32];
            x.copy_from_slice(&r[..32]);
            return Some(x);
        }
        Turn::Stop => return None,
        Turn::Run => {}
    }
    if !prim_started(s) {
        // Started in place: the job is too large to build beside the tape.
        s.tape.prim = Prim::Ecdh(p256::EcdhJob::empty());
        if let Prim::Ecdh(j) = &mut s.tape.prim {
            j.begin(private_key, peer);
        }
    }
    let t = &mut s.tape;
    let step = match &mut t.prim {
        Prim::Ecdh(j) => j.advance(&mut t.meter),
        _ => p256::EcdhStep::Invalid,
    };
    match step {
        p256::EcdhStep::Pending => {
            tape_pending(s);
            None
        }
        p256::EcdhStep::Done(x) => {
            tape_record(s, tape_kind::ECDH, peer, &x);
            Some(x)
        }
        p256::EcdhStep::Invalid => {
            s.tape.prim = Prim::Idle;
            None
        }
    }
}

/// `seed`'s Ed25519 public key.
fn op_ed25519_public(s: &mut State, seed: &[u8; 32]) -> Option<[u8; 32]> {
    if !s.tape.live {
        return Some(ed25519::ed25519_public_key(seed));
    }
    match tape_turn(s, tape_kind::ED25519_PUBLIC, &[]) {
        Turn::Ready(r) => {
            let mut p = [0u8; 32];
            p.copy_from_slice(&r[..32]);
            return Some(p);
        }
        Turn::Stop => return None,
        Turn::Run => {}
    }
    if !prim_started(s) {
        s.tape.prim = Prim::Ed25519Public(ed25519::Ed25519PublicJob::start());
    }
    let t = &mut s.tape;
    let done = match &mut t.prim {
        Prim::Ed25519Public(j) => j.advance(seed, &mut t.meter),
        _ => None,
    };
    match done {
        Some(p) => {
            if let Prim::Ed25519Public(j) = &mut s.tape.prim {
                j.zeroise();
            }
            tape_record(s, tape_kind::ED25519_PUBLIC, &[], &p);
            Some(p)
        }
        None => {
            tape_pending(s);
            None
        }
    }
}

/// ECDSA P-256 over `digest` with `private_key`, `r ‖ s` low-s.
fn op_p256_sign(s: &mut State, private_key: &[u8; 32], digest: &[u8]) -> Option<[u8; 64]> {
    if !s.tape.live {
        return p256::ecdsa_sign(private_key, digest);
    }
    match tape_turn(s, tape_kind::P256_SIGN, digest) {
        Turn::Ready(r) => {
            let mut sig = [0u8; 64];
            sig.copy_from_slice(&r[..64]);
            return Some(sig);
        }
        Turn::Stop => return None,
        Turn::Run => {}
    }
    if !prim_started(s) {
        s.tape.prim = Prim::P256Sign(p256::SignJob::start());
    }
    let t = &mut s.tape;
    let step = match &mut t.prim {
        Prim::P256Sign(j) => j.advance(private_key, digest, &mut t.meter),
        _ => p256::SignStep::Invalid,
    };
    match step {
        p256::SignStep::Pending => {
            tape_pending(s);
            None
        }
        p256::SignStep::Done(sig) => {
            tape_record(s, tape_kind::P256_SIGN, digest, &sig);
            Some(sig)
        }
        p256::SignStep::Invalid => {
            s.tape.prim = Prim::Idle;
            None
        }
    }
}

/// Ed25519 over `msg` with `seed`.
fn op_ed25519_sign(s: &mut State, seed: &[u8; 32], msg: &[u8]) -> Option<[u8; 64]> {
    if !s.tape.live {
        return Some(ed25519::ed25519_sign(seed, msg));
    }
    match tape_turn(s, tape_kind::ED25519_SIGN, msg) {
        Turn::Ready(r) => {
            let mut sig = [0u8; 64];
            sig.copy_from_slice(&r[..64]);
            return Some(sig);
        }
        Turn::Stop => return None,
        Turn::Run => {}
    }
    if !prim_started(s) {
        s.tape.prim = Prim::Ed25519Sign(ed25519::Ed25519SignJob::start());
    }
    let t = &mut s.tape;
    let step = match &mut t.prim {
        Prim::Ed25519Sign(j) => j.advance(seed, msg, &mut t.meter),
        _ => ed25519::Ed25519Step::Invalid,
    };
    match step {
        ed25519::Ed25519Step::Pending => {
            tape_pending(s);
            None
        }
        ed25519::Ed25519Step::Done(sig) => {
            tape_record(s, tape_kind::ED25519_SIGN, msg, &sig);
            Some(sig)
        }
        ed25519::Ed25519Step::Invalid => {
            s.tape.prim = Prim::Idle;
            s.tape.refused = INVALID;
            None
        }
    }
}

/// SHA-256 over `parts`, `check` naming what it hashes: whole, or on a
/// replay one compression a unit (each priced a
/// [`p256::cost::NONCE_BLOCK`], an HMAC-DRBG step's figure, which one
/// compression is within; the padding's last two a unit of two) and
/// recorded, so a later call answers it without hashing again.
fn op_hash_parts(s: &mut State, check: &[u8], parts: &[&[u8]]) -> Option<[u8; 32]> {
    if !s.tape.live {
        let mut h = Sha256::new();
        for p in parts {
            h.update(p);
        }
        return Some(h.finalize());
    }
    match tape_turn(s, tape_kind::HASH, check) {
        Turn::Ready(r) => {
            let mut h = [0u8; 32];
            h.copy_from_slice(&r[..32]);
            return Some(h);
        }
        Turn::Stop => return None,
        Turn::Run => {}
    }
    if !prim_started(s) {
        s.tape.prim = Prim::Hash(Sha256::new(), 0);
    }
    let total: usize = parts.iter().map(|p| p.len()).sum();
    let t = &mut s.tape;
    let Prim::Hash(h, fed) = &mut t.prim else {
        t.refused = FAILED;
        return None;
    };
    while *fed < total {
        if !t.meter.take(p256::cost::NONCE_BLOCK) {
            t.pending = true;
            return None;
        }
        // One block of the concatenation: a compression.
        let end = (*fed + 64).min(total);
        let mut at = 0;
        for p in parts {
            let (lo, hi) = (at, at + p.len());
            let from = (*fed).max(lo);
            let to = end.min(hi);
            if from < to {
                h.update(&p[from - lo..to - lo]);
            }
            at = hi;
        }
        *fed = end;
    }
    if !t.meter.take(2 * p256::cost::NONCE_BLOCK) {
        t.pending = true;
        return None;
    }
    let digest = h.clone().finalize();
    // The state may be an HMAC's keyed one.
    *h = Sha256::new();
    tape_record(s, tape_kind::HASH, check, &digest);
    Some(digest)
}

/// The SHA-256 of `msg`, as [`op_hash_parts`].
fn op_sha256(s: &mut State, msg: &[u8]) -> Option<[u8; 32]> {
    let check = &msg[..msg.len().min(TAPE_ITEM)];
    op_hash_parts(s, check, &[msg])
}

/// HMAC-SHA256 of `msg` under `key` (at most a block), as two
/// [`op_hash_parts`]; `check` names the computation without the key.
fn op_hmac(s: &mut State, key: &[u8], msg: &[u8], check: &[u8]) -> Option<[u8; 32]> {
    if !s.tape.live || key.len() > 64 {
        if s.tape.live {
            s.tape.refused = FAILED;
            return None;
        }
        return Some(hmac_sha256(key, &[msg]));
    }
    let mut pad = [0x36u8; 64];
    for (p, k) in pad.iter_mut().zip(key) {
        *p ^= k;
    }
    let inner = op_hash_parts(s, check, &[&pad, msg]);
    for p in pad.iter_mut() {
        *p ^= 0x36 ^ 0x5c;
    }
    let outer = match inner {
        Some(mut inner) => {
            let o = op_hash_parts(s, check, &[&pad, &inner]);
            zeroize(&mut inner);
            o
        }
        None => None,
    };
    zeroize(&mut pad);
    outer
}

/// ML-DSA over `msg` with `seed` under `set`, the signature into `out`
/// (its length): whole, or on a replay as the paced job in the ML-DSA
/// scratch, its signature kept there once recorded.
#[cfg(feature = "ml_dsa")]
fn op_ml_dsa_sign(
    s: &mut State,
    set: ml_dsa::MlDsaSet,
    seed: &[u8; 32],
    msg: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    let n = set.params().sig_len;
    if out.len() < n {
        return None;
    }
    if !s.tape.live {
        ml_scratch_release(s);
        let m = ml(s);
        let signed = ml_dsa::ml_dsa_sign_seed(set, seed, &[], msg, &mut m.ws, out).is_ok();
        m.ws.zeroize();
        return signed.then_some(n);
    }
    let check = &msg[..msg.len().min(TAPE_ITEM)];
    match tape_turn(s, tape_kind::ML_DSA_SIGN, check) {
        Turn::Ready(_) => {
            out[..n].copy_from_slice(&ml(s).sig[..n]);
            return Some(n);
        }
        Turn::Stop => return None,
        Turn::Run => {}
    }
    if !prim_started(s) {
        // The scratch is a signature's or a derivation's: wait for it.
        let now = now_ms(s);
        if shared_state_busy(s, Shared::MlDsa, now) || ml_derive_busy(s) {
            tape_pending(s);
            return None;
        }
        ml(s).job = ml_dsa::MlDsaSignJob::start(set);
        s.tape.prim = Prim::MlDsaSign;
        s.tape.ml_held = true;
    }
    let mut meter = s.tape.meter;
    let m = ml(s);
    let step = m
        .job
        .advance(seed, &[], msg, &mut m.ws, &mut m.sig[..n], &mut meter);
    s.tape.meter = meter;
    match step {
        ml_dsa::MlDsaStep::Pending => {
            tape_pending(s);
            None
        }
        ml_dsa::MlDsaStep::Done(len) => {
            tape_record(s, tape_kind::ML_DSA_SIGN, check, &[]);
            out[..len].copy_from_slice(&ml(s).sig[..len]);
            Some(len)
        }
        ml_dsa::MlDsaStep::Failed(_) => {
            s.tape.prim = Prim::Idle;
            s.tape.refused = FAILED;
            None
        }
    }
}

/// The ML-DSA public key of `seed` under `set` into `out`: whole, or on a
/// replay as the paced derivation in the ML-DSA scratch, the key kept in
/// its `pk` once recorded.
#[cfg(feature = "ml_dsa")]
fn op_ml_dsa_public(s: &mut State, set: ml_dsa::MlDsaSet, seed: &[u8; 32], out: &mut [u8]) -> bool {
    let n = set.params().pk_len;
    if out.len() != n {
        return false;
    }
    if !s.tape.live {
        ml_scratch_release(s);
        let m = ml(s);
        let ok = ml_dsa::ml_dsa_public_key(set, seed, &mut m.ws, &mut m.pk[..n]).is_ok();
        m.ws.zeroize();
        if ok {
            out.copy_from_slice(&m.pk[..n]);
        }
        return ok;
    }
    match tape_turn(s, tape_kind::ML_DSA_PUBLIC, &[]) {
        Turn::Ready(_) => {
            out.copy_from_slice(&ml(s).pk[..n]);
            return true;
        }
        Turn::Stop => return false,
        Turn::Run => {}
    }
    if !prim_started(s) {
        let now = now_ms(s);
        if shared_state_busy(s, Shared::MlDsa, now) || ml_derive_busy(s) {
            tape_pending(s);
            return false;
        }
        ml_scratch_release(s);
        ml(s).public = ml_dsa::MlDsaPublicJob::start(set);
        s.tape.prim = Prim::MlDsaPublic;
        s.tape.ml_held = true;
    }
    let mut meter = s.tape.meter;
    let m = ml(s);
    let step = m
        .public
        .advance(seed, &mut m.ws, &mut m.pk[..n], &mut meter);
    s.tape.meter = meter;
    match step {
        ml_dsa::MlDsaStep::Pending => {
            tape_pending(s);
            false
        }
        ml_dsa::MlDsaStep::Done(_) => {
            tape_record(s, tape_kind::ML_DSA_PUBLIC, &[], &[]);
            out.copy_from_slice(&ml(s).pk[..n]);
            true
        }
        ml_dsa::MlDsaStep::Failed(_) => {
            s.tape.prim = Prim::Idle;
            s.tape.refused = FAILED;
            false
        }
    }
}

/// Whether a replay holds the ML-DSA scratch.
#[cfg(feature = "ml_dsa")]
fn tape_holds_ml(s: &State) -> bool {
    s.tape.active && s.tape.ml_held
}

/// Whether `point` is a P-256 public point: whole, or on a replay checked
/// in units ([`p256::PointCheck`], each priced as `key_share::cost::CHECK`)
/// and recorded. `None` while a replay is not done.
fn op_point_valid(s: &mut State, point: &[u8]) -> Option<bool> {
    if !s.tape.live {
        return Some(p256::public_point_is_valid(point));
    }
    let check = &point[..point.len().min(TAPE_ITEM)];
    match tape_turn(s, tape_kind::POINT_CHECK, check) {
        Turn::Ready(r) => return Some(r[0] == 1),
        Turn::Stop => return None,
        Turn::Run => {}
    }
    if !prim_started(s) {
        let Some(c) = p256::PointCheck::start(point) else {
            tape_record(s, tape_kind::POINT_CHECK, check, &[0]);
            return Some(false);
        };
        s.tape.prim = Prim::PointCheck(c, 0);
    }
    let t = &mut s.tape;
    let mut verdict = None;
    if let Prim::PointCheck(c, ran) = &mut t.prim {
        while *ran < p256::PointCheck::STEPS {
            if !t.meter.take(key_share::cost::CHECK) {
                break;
            }
            *ran += 1;
            if let Some(v) = c.step() {
                verdict = Some(v);
            }
        }
    }
    match verdict {
        Some(v) => {
            tape_record(s, tape_kind::POINT_CHECK, check, &[u8::from(v)]);
            Some(v)
        }
        None => {
            tape_pending(s);
            None
        }
    }
}

/// Seal `key` for `dest_pub` into `out` (`custody_wrap::kw_seal`): whole,
/// or on a replay as its paced job, `out` written on the call it ends. The
/// op's last step: nothing is recorded after it.
#[allow(
    clippy::too_many_arguments,
    reason = "the seal's inputs, as `custody_wrap::kw_seal` takes them"
)]
fn op_kw_seal(
    s: &mut State,
    shared: &[u8; 32],
    eph_pub: &[u8; 65],
    dest_pub: &[u8],
    attest: &[u8; 32],
    nonce: &[u8; 12],
    key: &custody_wrap::KwKey<'_>,
    out: &mut [u8],
) -> Option<usize> {
    if !s.tape.live {
        return custody_wrap::kw_seal(shared, eph_pub, dest_pub, attest, nonce, key, out);
    }
    match tape_turn(s, tape_kind::KW_SEAL, &[]) {
        Turn::Ready(_) | Turn::Stop => return None,
        Turn::Run => {}
    }
    if !prim_started(s) {
        if !s.tape.meter.take(custody_wrap::cost::START) {
            tape_pending(s);
            return None;
        }
        s.tape.prim = Prim::KwSeal(custody_wrap::KwSealJob::start(
            shared, eph_pub, dest_pub, attest, nonce, key,
        ));
    }
    let t = &mut s.tape;
    let step = match &mut t.prim {
        Prim::KwSeal(j) => j.advance(out, &mut t.meter),
        _ => custody_wrap::KwSealStep::Failed,
    };
    match step {
        custody_wrap::KwSealStep::Pending => {
            tape_pending(s);
            None
        }
        custody_wrap::KwSealStep::Done(n) => {
            tape_record(s, tape_kind::KW_SEAL, &[], &[]);
            Some(n)
        }
        custody_wrap::KwSealStep::Failed => {
            s.tape.prim = Prim::Idle;
            None
        }
    }
}

/// Open `blob` into `key_out` (`custody_wrap::kw_open`): whole, or on a
/// replay as its paced job, `key_out` written on the call it ends. The
/// op's last curve-or-envelope step.
fn op_kw_open(
    s: &mut State,
    shared: &[u8; 32],
    my_pub: &[u8],
    composition: &[u8; 32],
    blob: &[u8],
    key_out: &mut [u8],
) -> Option<Result<custody_wrap::KwOpened, custody_wrap::KwWhy>> {
    if !s.tape.live {
        return Some(custody_wrap::kw_open(
            shared,
            my_pub,
            composition,
            blob,
            key_out,
        ));
    }
    match tape_turn(s, tape_kind::KW_OPEN, &[]) {
        Turn::Ready(_) | Turn::Stop => return None,
        Turn::Run => {}
    }
    if !prim_started(s) {
        if !s.tape.meter.take(custody_wrap::cost::START) {
            tape_pending(s);
            return None;
        }
        s.tape.prim = Prim::KwOpen(custody_wrap::KwOpenJob::start(
            shared,
            my_pub,
            composition,
            blob,
        ));
    }
    let t = &mut s.tape;
    let step = match &mut t.prim {
        Prim::KwOpen(j) => j.advance(key_out, &mut t.meter),
        _ => custody_wrap::KwOpenStep::Refused(custody_wrap::KwWhy::Malformed),
    };
    match step {
        custody_wrap::KwOpenStep::Pending => {
            tape_pending(s);
            None
        }
        custody_wrap::KwOpenStep::Done(o) => {
            tape_record(s, tape_kind::KW_OPEN, &[], &[]);
            Some(Ok(o))
        }
        custody_wrap::KwOpenStep::Refused(why) => {
            s.tape.prim = Prim::Idle;
            Some(Err(why))
        }
    }
}

/// Seal a share envelope into `out` (`key_share::seal`): whole, or on a
/// replay as its paced job, the envelope recorded so a later call answers
/// it without sealing again.
#[allow(
    clippy::too_many_arguments,
    reason = "the seal's inputs, as `key_share::seal` takes them"
)]
fn op_share_seal(
    s: &mut State,
    out: &mut [u8; kv::share::P256_LEN],
    b: &key_share::Binding<'_>,
    index: u8,
    y: &[u8; 32],
    recipient: &[u8],
    anti_replay: &[u8; 16],
    eph_pub: &[u8; 65],
    shared: [u8; 32],
) -> bool {
    if !s.tape.live {
        return key_share::seal(out, b, index, y, recipient, anti_replay, eph_pub, shared);
    }
    let mut shared = shared;
    match tape_turn(s, tape_kind::SHARE_SEAL, recipient) {
        Turn::Ready(r) => {
            zeroize(&mut shared);
            let e = usize::from(r[0]);
            if e >= TAPE_ENVELOPES {
                return false;
            }
            out.copy_from_slice(&s.tape.envelopes[e]);
            return true;
        }
        Turn::Stop => {
            zeroize(&mut shared);
            return false;
        }
        Turn::Run => {}
    }
    if !prim_started(s) {
        if usize::from(s.tape.envelopes_len) >= TAPE_ENVELOPES
            || !s.tape.meter.take(key_share::cost::START)
        {
            zeroize(&mut shared);
            if usize::from(s.tape.envelopes_len) >= TAPE_ENVELOPES {
                s.tape.refused = FAILED;
            } else {
                tape_pending(s);
            }
            return false;
        }
        s.tape.prim = Prim::ShareSeal(key_share::SealJob::start(
            b,
            index,
            y,
            recipient,
            anti_replay,
            eph_pub,
            shared,
        ));
    } else {
        zeroize(&mut shared);
    }
    let t = &mut s.tape;
    let step = match &mut t.prim {
        Prim::ShareSeal(j) => j.advance(out, &mut t.meter),
        _ => key_share::SealStep::Failed,
    };
    match step {
        key_share::SealStep::Pending => {
            tape_pending(s);
            false
        }
        key_share::SealStep::Done => {
            let e = usize::from(s.tape.envelopes_len);
            s.tape.envelopes[e] = *out;
            s.tape.envelopes_len += 1;
            tape_record(s, tape_kind::SHARE_SEAL, recipient, &[e as u8]);
            true
        }
        key_share::SealStep::Failed => {
            s.tape.prim = Prim::Idle;
            false
        }
    }
}

/// Open a share envelope into `y_out` (`key_share::open`): whole, or on a
/// replay as its paced job, `y` and the index recorded.
fn op_share_open(
    s: &mut State,
    envelope: &[u8],
    shared: &[u8; 32],
    recipient_pub: &[u8],
    y_out: &mut [u8; 32],
) -> Option<Result<u8, key_share::OpenError>> {
    if !s.tape.live {
        return Some(key_share::open(envelope, shared, recipient_pub, y_out));
    }
    let check = &envelope[..envelope.len().min(TAPE_ITEM)];
    match tape_turn(s, tape_kind::SHARE_OPEN, check) {
        Turn::Ready(r) => {
            y_out.copy_from_slice(&r[1..33]);
            return Some(Ok(r[0]));
        }
        Turn::Stop => return None,
        Turn::Run => {}
    }
    if !prim_started(s) {
        if !s.tape.meter.take(key_share::cost::START) {
            tape_pending(s);
            return None;
        }
        s.tape.prim = Prim::ShareOpen(key_share::OpenJob::start(envelope, shared, recipient_pub));
    }
    let t = &mut s.tape;
    let step = match &mut t.prim {
        Prim::ShareOpen(j) => j.advance(y_out, &mut t.meter),
        _ => key_share::OpenStep::Refused(key_share::OpenError::Malformed),
    };
    match step {
        key_share::OpenStep::Pending => {
            tape_pending(s);
            None
        }
        key_share::OpenStep::Done(index) => {
            let mut r = [0u8; 33];
            r[0] = index;
            r[1..].copy_from_slice(y_out);
            tape_record(s, tape_kind::SHARE_OPEN, check, &r);
            zeroize(&mut r);
            Some(Ok(index))
        }
        key_share::OpenStep::Refused(why) => {
            s.tape.prim = Prim::Idle;
            Some(Err(why))
        }
    }
}
