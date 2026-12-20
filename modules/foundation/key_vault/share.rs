// ── Recovery shares ─────────────────────────────────────────────────────
//
// 2-of-3 Shamir shares of a 32-byte key, each sealed to one recipient
// (`cores::key_share`). A 32-byte key leaves this vault only as shares
// sealed to their recipients, and comes back only into a handle.

/// Suites a share split may carry, and a reconstruction may yield.
const fn splittable(suite: u16) -> bool {
    matches!(
        suite,
        kv::suite::KDF_KEY | kv::suite::AEAD_KEY | kv::suite::AEAD_AES256_GCM
    )
}

/// Whether a reconstructed key of `suite` with `usage` may be made: a
/// 32-byte symmetric suite, uses it has, never persisted.
const fn session_key_admissible(suite: u16, usage: u32) -> bool {
    splittable(suite)
        && suite_private_len(suite) == 32
        && usage != 0
        && usage & !suite_usage(suite) == 0
        && usage & kv::usage::PERSIST == 0
}

/// A fresh anti-replay id.
fn anti_replay_id(s: &mut State) -> Option<[u8; 16]> {
    let mut id = [0u8; 16];
    op_random(s, &mut id).then_some(id)
}

/// Seal share `index ‖ y` to `recipient` under `b` into `out`, with a fresh
/// anti-replay id and ephemeral key (`key_share::seal`); `false` if the
/// recipient is not a point, entropy fails, or a replay is not done.
fn seal_share(
    s: &mut State,
    out: &mut [u8; kv::share::P256_LEN],
    b: &key_share::Binding<'_>,
    index: u8,
    y: &[u8; 32],
    recipient: &[u8],
) -> bool {
    // The agreement checks the recipient is a point before it uses it,
    // and the seal checks it again: no whole check here.
    let (Some(id), Some(mut eph)) = (anti_replay_id(s), random_p256_scalar(s)) else {
        return false;
    };
    let eph_pub = op_p256_public(s, &eph);
    let shared = match eph_pub {
        Some(_) => op_ecdh(s, &eph, recipient),
        None => None,
    };
    zeroize(&mut eph);
    match (eph_pub, shared) {
        (Some(eph_pub), Some(shared)) => {
            op_share_seal(s, out, b, index, y, recipient, &id, &eph_pub, shared)
        }
        (_, Some(mut shared)) => {
            zeroize(&mut shared);
            false
        }
        _ => false,
    }
}

/// A fresh P-256 scalar in [1, n-1].
fn random_p256_scalar(s: &mut State) -> Option<[u8; 32]> {
    let mut k = [0u8; 32];
    if generate_into(s, kv::suite::P256, &mut k) {
        Some(k)
    } else {
        zeroize(&mut k);
        None
    }
}

// ── Consumed envelopes ──
//
// An envelope reconstructs a key once: this ring holds the anti-replay ids
// of the last `consumed` envelopes a reconstruction used.

fn consumed_ring(s: &mut State) -> &mut [[u8; 16]] {
    // SAFETY: `consumed` names `n_consumed` entries of this instance's heap.
    unsafe { core::slice::from_raw_parts_mut(s.consumed, usize::from(s.n_consumed)) }
}

fn consumed(s: &mut State, id: &[u8]) -> bool {
    let live = usize::from(s.consumed_live);
    consumed_ring(s).iter().take(live).any(|c| c[..] == *id)
}

fn consume(s: &mut State, id: &[u8]) {
    let next = usize::from(s.consumed_next);
    consumed_ring(s)[next].copy_from_slice(id);
    s.consumed_next = ((next + 1) % usize::from(s.n_consumed)) as u16;
    if s.consumed_live < s.n_consumed {
        s.consumed_live += 1;
    }
}

/// `SHARE_SPLIT`: the key of slot `i` as three envelopes, one per
/// recipient, or none.
fn share_split(s: &mut State, i: usize, arg: &[u8], out: &mut [u8]) -> i32 {
    use kv::share::{self as sh, split as a};
    if arg.len() < a::ARG_LEN {
        return INVALID;
    }
    let sl = slots(s)[i];
    if !splittable(sl.suite) || sl.key_len != 32 {
        return INVALID;
    }
    if !sl.permits(kv::usage::WRAP) {
        return DENIED;
    }
    let grant = key_share::Grant::read(&arg[..sh::grant::LEN]);
    if !grant.valid() {
        return INVALID;
    }
    if out.len() < a::OUT_LEN {
        return SHORT_BUFFER;
    }
    let out = &mut out[..a::OUT_LEN];
    let recipients = &arg[a::RECIPIENTS..a::ARG_LEN];
    let mut coeff = [0u8; 32];
    if !op_random(s, &mut coeff) {
        return FAILED;
    }
    let mut secret = [0u8; 32];
    secret.copy_from_slice(&sl.data[..32]);
    let mut shares = [[0u8; 32]; 3];
    key_share::split(&secret, &coeff, &mut shares);
    zeroize(&mut secret);
    zeroize(&mut coeff);
    let mut envelope = [0u8; sh::P256_LEN];
    let binding = grant.binding();
    let mut rc = a::OUT_LEN as i32;
    for (k, share) in shares.iter().enumerate() {
        let recipient = &recipients[k * sh::P256_PUB_LEN..(k + 1) * sh::P256_PUB_LEN];
        let sealed = seal_share(s, &mut envelope, &binding, k as u8 + 1, share, recipient);
        if !sealed {
            rc = INVALID;
            break;
        }
        out[k * sh::P256_LEN..(k + 1) * sh::P256_LEN].copy_from_slice(&envelope);
    }
    for share in shares.iter_mut() {
        zeroize(share);
    }
    if rc < 0 {
        // No partial set.
        out.fill(0);
    }
    rc
}

/// `Ok` when an envelope has no expiry or has not reached it. An expiry
/// with no wall clock, or a clock the platform knows is unsynchronised, is
/// refused: an unchecked grant is not one.
fn unexpired(s: &State, envelope: &[u8]) -> Result<(), i32> {
    use abi::kernel_abi::trusted_time as tt;
    let expiry = le::read_u64(envelope, kv::share::EXPIRY);
    if expiry == 0 {
        return Ok(());
    }
    // SAFETY: read-only kernel queries.
    let (now, trusted) = unsafe { (dev_unix_millis(s.sys()), dev_trusted_unix(s.sys())) };
    let class = trusted[tt::OFF_SOURCE_CLASS];
    let synced = trusted[tt::OFF_FLAGS] & tt::flags::SYNCHRONIZED != 0;
    if now == 0 || (class >= tt::source::NETWORK_SYNC && !synced) {
        return Err(DENIED);
    }
    if now >= expiry {
        Err(DENIED)
    } else {
        Ok(())
    }
}

/// ECDH on `opener` against `peer`, with the opener's public key: the
/// agreement a share envelope opens under, in whichever custody holds it.
/// The secret lands in `shared` and nowhere else.
fn agree(
    s: &mut State,
    jk: &JobKey,
    opener: usize,
    peer: &[u8],
    shared: &mut [u8; 32],
) -> Result<[u8; 65], i32> {
    let sl = slots(s)[opener];
    #[cfg(not(target_arch = "arm"))]
    if sl.flags & FLAG_TOKEN != 0 {
        return token_agree(s, jk, opener, peer, shared);
    }
    #[cfg(target_arch = "arm")]
    let _ = jk;
    if sl.suite != kv::suite::P256 || sl.key_len != 32 {
        return Err(INVALID);
    }
    if !sl.permits(kv::usage::AGREE) || !sl.permits(kv::usage::EXPORT_PUBLIC) {
        return Err(DENIED);
    }
    let mut public = [0u8; 65];
    let wrote = write_public(s, opener, &mut public);
    let mut priv_key = [0u8; 32];
    priv_key.copy_from_slice(&sl.data[..32]);
    let r = if wrote {
        op_ecdh(s, &priv_key, peer)
    } else {
        None
    };
    zeroize(&mut priv_key);
    // A curve operation still under way: the caller asks again, and
    // nothing (a held share among it) is dropped.
    if s.tape.pending {
        return Err(RETRY);
    }
    if !wrote {
        return Err(FAILED);
    }
    match r {
        Some(mut x) => {
            shared.copy_from_slice(&x);
            zeroize(&mut x);
            Ok(public)
        }
        None => Err(INVALID),
    }
}

/// Open `envelope` with `opener`: the share's index and `y`.
fn open_share(
    s: &mut State,
    jk: &JobKey,
    opener: usize,
    envelope: &[u8],
    y: &mut [u8; 32],
) -> Result<u8, i32> {
    if !key_share::well_formed(envelope) {
        return Err(INVALID);
    }
    let mut shared = [0u8; 32];
    let public = agree(
        s,
        jk,
        opener,
        key_share::encapsulation(envelope),
        &mut shared,
    )?;
    let opened = op_share_open(s, envelope, &shared, &public, y);
    zeroize(&mut shared);
    let Some(opened) = opened else {
        // An envelope job still under way: the caller asks again.
        return Err(if s.tape.pending { RETRY } else { FAILED });
    };
    opened.map_err(|e| match e {
        key_share::OpenError::NotRecipient => DENIED,
        key_share::OpenError::Malformed => INVALID,
    })
}

/// `SHARE_REWRAP`: the envelope in `data`, opened with `opener`, sealed to
/// another recipient.
fn share_rewrap(s: &mut State, opener: i32, args: &[u8], data: &mut [u8]) -> i32 {
    use kv::share::{self as sh, rewrap as a};
    if args.len() < a::ARG_LEN || data.len() < sh::P256_LEN {
        return INVALID;
    }
    let jk = job_key(s, kv::SHARE_REWRAP, opener, args, data);
    let o = match resolve(s, opener) {
        Ok(i) => i,
        Err(e) => return e,
    };
    let grant = key_share::Grant::read(&args[..sh::grant::LEN]);
    if !grant.valid() {
        return INVALID;
    }
    let mut envelope = [0u8; sh::P256_LEN];
    envelope.copy_from_slice(&data[..sh::P256_LEN]);
    let recipient = &args[a::RECIPIENT..a::RECIPIENT + sh::P256_PUB_LEN];
    let mut y = [0u8; 32];
    let index = match open_share(s, &jk, o, &envelope, &mut y) {
        Ok(ix) => ix,
        Err(e) => return token_settle(s, &jk, e),
    };
    token_done(s, &jk);
    if let Err(e) = unexpired(s, &envelope) {
        zeroize(&mut y);
        return e;
    }
    let carried = grant.carrying(&envelope);
    let mut out = [0u8; sh::P256_LEN];
    let sealed = seal_share(s, &mut out, &carried.binding(), index, &y, recipient);
    zeroize(&mut y);
    if !sealed {
        return INVALID;
    }
    data[..sh::P256_LEN].copy_from_slice(&out);
    sh::P256_LEN as i32
}

// ── Reconstruction, one envelope per call ──
//
// `SHARE_COMBINE` opens one envelope per call. The first share is held here
// for its caller until the second arrives, a refusal drops it, or its
// caller's occupancy ends.

/// Callers that may hold a first share at once.
const MAX_HELD: usize = 4;

#[repr(C)]
#[derive(Clone, Copy)]
struct HeldShare {
    /// The caller's occupancy; all-0xFF for a free entry.
    owner: [u8; 8],
    used: u8,
    index: u8,
    aead: [u8; 2],
    epoch: [u8; 4],
    suite: u16,
    _pad: u16,
    usage: u32,
    set_id: [u8; 16],
    resource: [u8; 16],
    anti_replay: [u8; 16],
    y: [u8; 32],
}

impl HeldShare {
    const fn empty() -> Self {
        Self {
            owner: [0xFF; 8],
            used: 0,
            index: 0,
            aead: [0; 2],
            epoch: [0; 4],
            suite: 0,
            _pad: 0,
            usage: 0,
            set_id: [0; 16],
            resource: [0; 16],
            anti_replay: [0; 16],
            y: [0; 32],
        }
    }

    fn clear(&mut self) {
        zeroize(&mut self.y);
        *self = Self::empty();
    }
}

/// Shares held for occupancies that have ended are nobody's.
fn share_owner_released(s: &mut State) {
    for k in 0..MAX_HELD {
        let h = s.held[k];
        if h.used != 0 && !occupancy_live(s, &h.owner) {
            s.held[k].clear();
        }
    }
}

/// `SHARE_COMBINE`.
fn share_combine(s: &mut State, opener: i32, args: &[u8], env: &[u8]) -> i32 {
    let jk = job_key(s, kv::SHARE_COMBINE, opener, args, env);
    let Some(who) = caller(s) else {
        return INVALID;
    };
    share_owner_released(s);
    let mine = s
        .held
        .iter()
        .position(|h| h.used != 0 && h.owner == who.occupancy);
    let rc = combine_step(s, &jk, opener, args, env, who, mine);
    if rc == RETRY {
        return rc;
    }
    token_done(s, &jk);
    if rc == IN_PROGRESS {
        // The first share is held: the caller's next call brings the other.
        s.waiters = WAITERS_MOVED;
    }
    // A refusal drops the share held; a reconstruction spends it.
    if rc != IN_PROGRESS {
        if let Some(m) = mine {
            s.held[m].clear();
        }
    }
    rc
}

/// One `SHARE_COMBINE` call: hold the first share (`IN_PROGRESS`), or
/// reconstruct from the share held and this one.
fn combine_step(
    s: &mut State,
    jk: &JobKey,
    opener: i32,
    args: &[u8],
    env: &[u8],
    who: Caller,
    mine: Option<usize>,
) -> i32 {
    use kv::share::{self as sh, combine as a};
    if args.len() < a::ARG_LEN {
        return INVALID;
    }
    let suite = u16::from_le_bytes([args[a::TARGET_SUITE], args[a::TARGET_SUITE + 1]]);
    let usage = u32::from_le_bytes([
        args[a::TARGET_USAGE],
        args[a::TARGET_USAGE + 1],
        args[a::TARGET_USAGE + 2],
        args[a::TARGET_USAGE + 3],
    ]);
    if !session_key_admissible(suite, usage) {
        return INVALID;
    }
    if !key_share::well_formed(env) {
        return INVALID;
    }
    if env[sh::RESOURCE..sh::RESOURCE + 16] != args[a::RESOURCE..a::RESOURCE + 16]
        || env[sh::EPOCH..sh::EPOCH + 4] != args[a::EPOCH..a::EPOCH + 4]
    {
        return DENIED;
    }
    if let Err(e) = unexpired(s, env) {
        return e;
    }
    if consumed(s, &env[sh::ANTI_REPLAY..sh::ANTI_REPLAY + 16]) {
        return DENIED;
    }
    let pairs = mine.map(|m| {
        let h = &s.held[m];
        h.set_id[..] == env[sh::SET_ID..sh::SET_ID + 16]
            && h.resource[..] == env[sh::RESOURCE..sh::RESOURCE + 16]
            && h.epoch[..] == env[sh::EPOCH..sh::EPOCH + 4]
            && h.aead[..] == env[sh::AEAD..sh::AEAD + 2]
            && h.suite == suite
            && h.usage == usage
    });
    if pairs == Some(true) && s.held[mine.unwrap_or(0)].index == env[sh::INDEX] {
        return INVALID;
    }
    let o = match resolve(s, opener) {
        Ok(i) => i,
        Err(e) => return e,
    };
    let mut y = [0u8; 32];
    let index = match open_share(s, jk, o, env, &mut y) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let Some(m) = mine.filter(|_| pairs == Some(true)) else {
        // A first share, or one of another set than the share held: held,
        // replacing whatever this caller held.
        let Some(k) = mine.or_else(|| s.held.iter().position(|h| h.used == 0)) else {
            zeroize(&mut y);
            return NO_MEMORY;
        };
        let h = &mut s.held[k];
        h.clear();
        h.used = 1;
        h.owner = who.occupancy;
        h.set_id.copy_from_slice(&env[sh::SET_ID..sh::SET_ID + 16]);
        h.resource
            .copy_from_slice(&env[sh::RESOURCE..sh::RESOURCE + 16]);
        h.epoch.copy_from_slice(&env[sh::EPOCH..sh::EPOCH + 4]);
        h.aead.copy_from_slice(&env[sh::AEAD..sh::AEAD + 2]);
        h.suite = suite;
        h.usage = usage;
        h.anti_replay
            .copy_from_slice(&env[sh::ANTI_REPLAY..sh::ANTI_REPLAY + 16]);
        h.index = index;
        h.y = y;
        zeroize(&mut y);
        return IN_PROGRESS;
    };
    let first = s.held[m];
    if consumed(s, &first.anti_replay) {
        zeroize(&mut y);
        return DENIED;
    }
    let mut key = [0u8; 32];
    let combined = key_share::combine(first.index, &first.y, index, &y, &mut key);
    zeroize(&mut y);
    if combined.is_none() {
        zeroize(&mut key);
        return INVALID;
    }
    let handle = import_session_key(s, suite, usage, &key);
    zeroize(&mut key);
    if handle >= 0 {
        consume(s, &first.anti_replay);
        consume(s, &env[sh::ANTI_REPLAY..sh::ANTI_REPLAY + 16]);
    }
    handle
}

/// Import `key` as a never-persisted key of the caller's.
fn import_session_key(s: &mut State, suite: u16, usage: u32, key: &[u8; 32]) -> i32 {
    if !session_key_admissible(suite, usage) {
        return INVALID;
    }
    let Some((c, scope)) = caller_scope(s) else {
        return INVALID;
    };
    let Some(idx) = alloc_slot(s) else {
        return NO_MEMORY;
    };
    fill_slot(s, idx, suite, usage, key, FLAG_IN_USE);
    mint(s, idx, c, scope)
}
