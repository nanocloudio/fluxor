// ── Jobs: signing in bounded calls ──────────────────────────────────────
//
// An op whose work is not cheap inside one caller step runs as a job kept
// against the key (`key_vault` contract, "Resumable ops"): the call that
// starts it answers RETRY, each identical call advances it, and the last
// writes the answer. A job is its key's handle, the op, and the request it
// was started with ([`Request`]), matched exactly on every repeat.
//
// Each call spends a [`Meter`] (`call_meter`): the instructions the
// deadline the kernel's guard holds the calling step to leaves a provider
// call on this target, and no more than `sign_bits` allows. Every unit the
// job runs is priced in the SDK's `cost` tables, so no call outlasts its
// share of the caller's step whatever the key or input. A meter that cannot
// hold the job's dearest unit is refused (`TIMED_OUT`) before any work:
// running one unit past the share would overrun the step it was given.

/// The longest input prefix a [`Request`] holds.
const REQUEST_HEAD: usize = 72;
/// The input suffix a [`Request`] holds past its prefix.
const REQUEST_TAIL: usize = 32;

/// What a job was asked: its op, mode and input, held whole when the input
/// is at most `REQUEST_HEAD + REQUEST_TAIL` bytes (a digest, a peer key, a
/// short message), else by its length, prefix and suffix. A longer input is
/// read again by the job itself on every call that uses it, and the SDK job
/// checks it is the one it started on (Ed25519 prints each pass; ML-DSA
/// reads its message once, on the starting call).
#[derive(Clone, Copy)]
struct Request {
    op: u32,
    mode: u8,
    len: u16,
    head: [u8; REQUEST_HEAD],
    tail: [u8; REQUEST_TAIL],
}

impl Request {
    const fn empty() -> Self {
        Self {
            op: 0,
            mode: 0,
            len: 0,
            head: [0; REQUEST_HEAD],
            tail: [0; REQUEST_TAIL],
        }
    }

    fn of(op: u32, mode: u8, input: &[u8]) -> Self {
        Self::of2(op, mode, input, &[])
    }

    /// The request of `a ‖ b` (an op's `arg` and its input in `data`).
    fn of2(op: u32, mode: u8, a: &[u8], b: &[u8]) -> Self {
        let mut r = Self::empty();
        r.op = op;
        r.mode = mode;
        let len = a.len() + b.len();
        r.len = len.min(usize::from(u16::MAX)) as u16;
        let byte = |i: usize| if i < a.len() { a[i] } else { b[i - a.len()] };
        let h = len.min(REQUEST_HEAD);
        for i in 0..h {
            r.head[i] = byte(i);
        }
        let t = (len - h).min(REQUEST_TAIL);
        for i in 0..t {
            r.tail[i] = byte(len - t + i);
        }
        r
    }

    fn matches(&self, other: &Request) -> bool {
        self.op == other.op
            && self.mode == other.mode
            && self.len == other.len
            && self.head == other.head
            && self.tail == other.tail
    }
}

/// A job's computation.
#[allow(
    clippy::large_enum_variant,
    reason = "each SIGN job entry is sized for the widest signer (Ed25519 with its message prints), a fixed table with no heap to box into"
)]
enum Work {
    Idle,
    P256(p256::SignJob),
    Ed25519(ed25519::Ed25519SignJob),
    /// The vault's one RSA job (`RsaScratch::job`).
    #[cfg(feature = "rsa")]
    Rsa,
    /// The vault's one ML-DSA job (`MlScratch`).
    #[cfg(feature = "ml_dsa")]
    MlDsa,
}

struct SignJob {
    /// The key's slot, or -1 for a free entry.
    slot: i32,
    /// The handle the job was started through.
    handle: i32,
    request: Request,
    /// When the job was last advanced (ms since boot).
    touched: u64,
    work: Work,
}

impl SignJob {
    const fn empty() -> Self {
        Self {
            slot: -1,
            handle: -1,
            request: Request::empty(),
            touched: 0,
            work: Work::Idle,
        }
    }

    fn idle(&self, now: u64) -> bool {
        now.saturating_sub(self.touched) >= kv::sign::JOB_IDLE_MS
    }

    /// Wipe the job: its secrets, then the entry. The RSA and ML-DSA state is
    /// the vault's, wiped by `job_clear`.
    fn clear(&mut self) {
        match &mut self.work {
            Work::P256(j) => j.zeroise(),
            Work::Ed25519(j) => j.zeroise(),
            _ => {}
        }
        self.work = Work::Idle;
        self.slot = -1;
        self.handle = -1;
        self.request = Request::empty();
    }
}

/// A job's bytes, as `manifest.toml`'s `sign_jobs` capacity sizes it (the
/// Ed25519 job, with its message prints, is the widest).
const SIGN_JOB_BYTES: usize = 1040;
const _: () = assert!(core::mem::size_of::<SignJob>() <= SIGN_JOB_BYTES);

fn jobs(s: &mut State) -> &mut [SignJob] {
    // SAFETY: `jobs` names `n_jobs` entries of this instance's heap, taken
    // and initialised at construction; one call at a time.
    unsafe { core::slice::from_raw_parts_mut(s.jobs, usize::from(s.n_jobs)) }
}

/// What one call (or one of the vault's own steps) may spend, `overhead`
/// instructions of it already spent: the target's share of the deadline
/// the kernel's guard holds the calling step to (`pace::PROFILE`, at the
/// clock the core runs), no more than `sign_bits` comb columns' worth when
/// the graph sets it, unbounded where a core does the work whole.
fn call_meter(s: &State, overhead: u32) -> Meter {
    // SAFETY: the kernel's table, live for the instance.
    let deadline = unsafe { dev_step_deadline_us(s.sys()) };
    let meter = Meter::for_call(overhead, deadline, s.sys_hz);
    let meter = if s.sign_bits == 0 {
        meter
    } else {
        meter.capped(u32::from(s.sign_bits).saturating_mul(p256::cost::COLUMN))
    };
    // SAFETY: `syscalls` is the kernel's table, which outlives every
    // instance and so every call's meter.
    unsafe {
        meter.on_clock(
            clock_us,
            s.syscalls as *const u8,
            s.call_start_us,
            overhead,
            s.sys_hz,
        )
    }
}

/// Microseconds now, from the kernel table at `ctx`: the clock a call's
/// meter is held to, so units that cost this core more than their pinned
/// price still end the call inside its share.
unsafe fn clock_us(ctx: *const u8) -> u32 {
    // SAFETY: `call_meter` passes the kernel's table.
    unsafe { dev_micros(&*(ctx as *const SyscallTable)) as u32 }
}

/// The meter of a call that advances a job whose dearest unit is
/// `max_unit`, or `TIMED_OUT` when the call's share cannot hold it.
fn job_meter(s: &State, max_unit: u32) -> Result<Meter, i32> {
    let meter = call_meter(s, fluxor_sdk::crypto::pace::VAULT_CALL_OVERHEAD);
    if meter.holds(max_unit) {
        Ok(meter)
    } else {
        Err(TIMED_OUT)
    }
}

/// The dearest unit of `suite`'s signing job on slot `idx`.
fn sign_max_unit(s: &mut State, idx: usize) -> u32 {
    let sl = slots(s)[idx];
    match sl.suite {
        kv::suite::P256 => p256::cost::MAX_UNIT,
        kv::suite::ED25519 => ed25519::ed25519_cost::MAX_UNIT,
        #[cfg(feature = "rsa")]
        su if is_rsa_suite(su) => {
            let entry = usize::from(sl.data[0]);
            if sl.key_len != 1 || entry >= RSA_ENTRIES {
                return 0;
            }
            let key = &rsa_scratch(s).keys[entry];
            rsa::rsa_cost::max_unit(key.p.len.max(key.q.len), key.n.len)
        }
        #[cfg(feature = "ml_dsa")]
        su if is_ml_dsa(su) => ml_dsa::ml_dsa_cost::MAX_UNIT,
        _ => 0,
    }
}

/// Drop every job on slot `i`, its public key's derivation among them.
fn drop_jobs_of(s: &mut State, i: usize) {
    derive_drop_of(s, i);
    replay_drop_of(s, i);
    for j in 0..usize::from(s.n_jobs) {
        if jobs(s)[j].slot == i as i32 {
            job_clear(s, j);
        }
    }
}

/// Wipe job `j` and the vault-wide state it holds.
fn job_clear(s: &mut State, j: usize) {
    // A caller refused for want of a job may now take this one.
    waiters_moved(s);
    match jobs(s)[j].work {
        #[cfg(feature = "rsa")]
        Work::Rsa => {
            let r = rsa_scratch(s);
            r.job.zeroize();
            r.job_slot = -1;
        }
        #[cfg(feature = "ml_dsa")]
        Work::MlDsa => ml_abandon(s),
        _ => {}
    }
    jobs(s)[j].clear();
}

/// Which vault-wide job state a job holds.
#[cfg(any(feature = "rsa", feature = "ml_dsa"))]
#[derive(Clone, Copy, PartialEq, Eq)]
enum Shared {
    #[cfg(feature = "rsa")]
    Rsa,
    #[cfg(feature = "ml_dsa")]
    MlDsa,
}

/// Whether the vault-wide state `want` names is held by a live job; an
/// idle holder gives way.
#[cfg(any(feature = "rsa", feature = "ml_dsa"))]
fn shared_state_busy(s: &mut State, want: Shared, now: u64) -> bool {
    for j in 0..usize::from(s.n_jobs) {
        let held = match jobs(s)[j].work {
            #[cfg(feature = "rsa")]
            Work::Rsa => Some(Shared::Rsa),
            #[cfg(feature = "ml_dsa")]
            Work::MlDsa => Some(Shared::MlDsa),
            _ => None,
        };
        let holds = held == Some(want);
        if holds {
            if !jobs(s)[j].idle(now) {
                return true;
            }
            job_clear(s, j);
        }
    }
    false
}

/// Find or start the job for `request` on slot `idx` through `handle`:
/// `Ok(Some(j))` to advance an existing one, `Ok(None)` when a job was
/// started (the call answers RETRY), or the refusal.
fn job_for(
    s: &mut State,
    idx: usize,
    handle: i32,
    request: Request,
    start: impl FnOnce(&mut State, usize) -> Result<Work, i32>,
) -> Result<Option<usize>, i32> {
    let now = now_ms(s);
    if let Some(j) = jobs(s)
        .iter()
        .position(|j| j.slot == idx as i32 && j.handle == handle)
    {
        if jobs(s)[j].request.matches(&request) {
            jobs(s)[j].touched = now;
            return Ok(Some(j));
        }
        // Another job on this key is under way; one left alone past the
        // idle bound was abandoned and gives way.
        if !jobs(s)[j].idle(now) {
            return Err(BUSY);
        }
        job_clear(s, j);
    }
    let free = match jobs(s).iter().position(|j| j.slot < 0) {
        Some(f) => f,
        None => match jobs(s).iter().position(|j| j.idle(now)) {
            Some(stale) => {
                job_clear(s, stale);
                stale
            }
            None => return Err(BUSY),
        },
    };
    let work = start(s, idx)?;
    let job = &mut jobs(s)[free];
    job.work = work;
    job.slot = idx as i32;
    job.handle = handle;
    job.request = request;
    job.touched = now;
    // The job is there to advance: the call that advances it is the next.
    s.waiters = WAITERS_MOVED;
    Ok(None)
}

/// `SIGN` on slot `idx`.
fn sign(s: &mut State, idx: usize, handle: i32, arg: &mut [u8], buf: &mut [u8]) -> i32 {
    let Some((mode, input_len)) = kv::sign::parse(arg) else {
        return INVALID;
    };
    let sl = slots(s)[idx];
    if !sl.permits(kv::usage::SIGN) {
        return DENIED;
    }
    #[cfg(not(target_arch = "arm"))]
    if sl.flags & FLAG_TOKEN != 0 {
        return token_sign(s, idx, handle, mode, input_len, arg, buf);
    }
    let sig_len = suite_signature_len(sl.suite);
    let Some(want_mode) = sign_mode_of(sl.suite) else {
        return UNKNOWN_OP;
    };
    if sig_len == 0 {
        return UNKNOWN_OP;
    }
    if mode != want_mode
        || input_len == 0
        || input_len > buf.len()
        || input_len > usize::from(u16::MAX)
    {
        return INVALID;
    }
    if (sl.suite == kv::suite::P256 && input_len > kv::sign::DIGEST_MAX)
        || (is_rsa_suite(sl.suite) && input_len != 32)
    {
        return INVALID;
    }
    if buf.len() < sig_len {
        kv::sign::set_len(arg, sig_len);
        return SHORT_BUFFER;
    }
    if signs_resumably(sl.suite) {
        return sign_job(s, idx, handle, mode, input_len, buf, sig_len);
    }
    if sl.suite != kv::suite::HMAC_SHA256 {
        return UNKNOWN_OP;
    }
    // An HMAC tag is a SHA-256 compression a block of the input and four
    // more; a call whose share cannot hold them is refused, so the caller
    // sizes its input to its step.
    let blocks = ((input_len as u32).saturating_add(9 + 63) >> 6) + 4;
    if !call_meter(s, fluxor_sdk::crypto::pace::VAULT_CALL_OVERHEAD)
        .holds(blocks.saturating_mul(p256::cost::NONCE_BLOCK))
    {
        return TIMED_OUT;
    }
    let mut tag = hmac_sha256(&sl.data[..32], &[&buf[..input_len]]);
    buf[..32].copy_from_slice(&tag);
    zeroize(&mut tag);
    32
}

/// Run `SIGN` on slot `idx` as a job: start it (RETRY), advance it
/// (RETRY), or finish it (the signature over `buf`, its length).
fn sign_job(
    s: &mut State,
    idx: usize,
    handle: i32,
    mode: u8,
    input_len: usize,
    buf: &mut [u8],
    sig_len: usize,
) -> i32 {
    let request = Request::of(kv::SIGN, mode, &buf[..input_len]);
    // One meter for the call: its share is what the job advances on, and
    // a share that cannot hold the job's dearest unit is refused before
    // any job is taken.
    let max_unit = sign_max_unit(s, idx);
    let meter = match job_meter(s, max_unit) {
        Ok(m) => m,
        Err(e) => return e,
    };
    let input = &buf[..input_len];
    let started = job_for(s, idx, handle, request, |s, idx| start_sign(s, idx, input));
    match started {
        Ok(Some(j)) => advance_job(s, j, idx, meter, input_len, buf, sig_len),
        Ok(None) => RETRY,
        Err(e) => e,
    }
}

/// The computation of a signature by slot `idx` over `input`, or the
/// refusal.
fn start_sign(s: &mut State, idx: usize, input: &[u8]) -> Result<Work, i32> {
    let sl = slots(s)[idx];
    match sl.suite {
        kv::suite::P256 => {
            let mut priv_key = [0u8; 32];
            priv_key.copy_from_slice(&sl.data[..32]);
            let valid = p256::private_key_is_valid(&priv_key);
            zeroize(&mut priv_key);
            if !valid {
                return Err(INVALID);
            }
            Ok(Work::P256(p256::SignJob::start()))
        }
        kv::suite::ED25519 => Ok(Work::Ed25519(ed25519::Ed25519SignJob::start())),
        #[cfg(feature = "rsa")]
        su if is_rsa_suite(su) => {
            let entry = usize::from(sl.data[0]);
            if sl.key_len != 1 || entry >= RSA_ENTRIES {
                return Err(INVALID);
            }
            let now = now_ms(s);
            if shared_state_busy(s, Shared::Rsa, now) {
                return Err(BUSY);
            }
            let mut salt = [0u8; 32];
            if !random(s, &mut salt) {
                return Err(FAILED);
            }
            let r = rsa_scratch(s);
            let key = &r.keys[entry];
            let k = key.n.byte_len();
            let mut em = [0u8; rsa::RSA_BYTES_MAX];
            if !rsa::rsa_pss_encode(
                rsa::RsaHash::Sha256,
                input,
                &salt,
                &mut em[..k],
                key.n.bits(),
            ) || !r.job.start(key, &em[..k])
            {
                return Err(FAILED);
            }
            r.job_slot = idx as i32;
            Ok(Work::Rsa)
        }
        #[cfg(feature = "ml_dsa")]
        su if is_ml_dsa(su) => {
            let now = now_ms(s);
            if shared_state_busy(s, Shared::MlDsa, now) || ml_derive_busy(s) || tape_holds_ml(s) {
                return Err(BUSY);
            }
            ml_dsa_start(s, idx, input)?;
            Ok(Work::MlDsa)
        }
        _ => {
            let _ = input;
            Err(UNKNOWN_OP)
        }
    }
}

/// Advance job `j` by one call's budget: RETRY, or the signature written
/// over `buf` and its length.
fn advance_job(
    s: &mut State,
    j: usize,
    idx: usize,
    mut meter: Meter,
    input_len: usize,
    buf: &mut [u8],
    sig_len: usize,
) -> i32 {
    let mut key = [0u8; 32];
    key.copy_from_slice(&slots(s)[idx].data[..32]);
    let rc = match &mut jobs(s)[j].work {
        Work::P256(job) => match job.advance(&key, &buf[..input_len], &mut meter) {
            p256::SignStep::Pending => RETRY,
            p256::SignStep::Done(sig) => {
                buf[..64].copy_from_slice(&sig);
                64
            }
            p256::SignStep::Invalid => INVALID,
        },
        Work::Ed25519(job) => match job.advance(&key, &buf[..input_len], &mut meter) {
            ed25519::Ed25519Step::Pending => RETRY,
            ed25519::Ed25519Step::Done(sig) => {
                buf[..64].copy_from_slice(&sig);
                64
            }
            ed25519::Ed25519Step::Invalid => INVALID,
        },
        #[cfg(feature = "rsa")]
        Work::Rsa => {
            let entry = usize::from(slots(s)[idx].data[0]);
            let r = rsa_scratch(s);
            let rkey = &r.keys[entry];
            if r.job.advance(rkey, &mut meter) == rsa::RsaStep::Pending {
                RETRY
            } else {
                let signature = r.job.signature();
                let n = signature.len();
                buf[..n].copy_from_slice(signature);
                n as i32
            }
        }
        #[cfg(feature = "ml_dsa")]
        Work::MlDsa => ml_dsa_advance(s, idx, &mut meter, buf, input_len, sig_len),
        _ => FAILED,
    };
    zeroize(&mut key);
    let _ = sig_len;
    if rc != RETRY {
        job_clear(s, j);
    } else {
        // The job advanced in this call: its next call advances it again.
        s.waiters = WAITERS_MOVED;
    }
    rc
}

/// Start slot `idx`'s ML-DSA signature in the vault's one ML-DSA job.
#[cfg(feature = "ml_dsa")]
fn ml_dsa_start(s: &mut State, idx: usize, input: &[u8]) -> Result<(), i32> {
    let Some(set) = ml_dsa_set_for(slots(s)[idx].suite) else {
        return Err(UNKNOWN_OP);
    };
    let _ = input;
    ml(s).job = ml_dsa::MlDsaSignJob::start(set);
    Ok(())
}

/// Advance the ML-DSA job by `meter` over `buf[..input_len]` with slot
/// `idx`'s seed: RETRY, or the signature written over `buf` and its length.
/// The job wipes its workspace in units before it answers.
#[cfg(feature = "ml_dsa")]
fn ml_dsa_advance(
    s: &mut State,
    idx: usize,
    meter: &mut Meter,
    buf: &mut [u8],
    input_len: usize,
    sig_len: usize,
) -> i32 {
    let mut seed = [0u8; ml_dsa::SEED_LEN];
    seed.copy_from_slice(&slots(s)[idx].data[..ml_dsa::SEED_LEN]);
    let m = ml(s);
    let step = m.job.advance(
        &seed,
        &[],
        &buf[..input_len],
        &mut m.ws,
        &mut m.sig[..sig_len],
        meter,
    );
    zeroize(&mut seed);
    match step {
        ml_dsa::MlDsaStep::Pending => RETRY,
        ml_dsa::MlDsaStep::Done(n) => {
            buf[..n].copy_from_slice(&m.sig[..n]);
            n as i32
        }
        ml_dsa::MlDsaStep::Failed(_) => FAILED,
    }
}

/// Sign `msg` with slot `idx` in its suite's convention (ECDSA over its
/// SHA-256 for P-256), the signature into `out`: whole, or on a replay
/// through its tape (`replay.rs`).
fn sign_bytes(s: &mut State, idx: usize, msg: &[u8], out: &mut [u8]) -> Option<usize> {
    let sl = slots(s)[idx];
    #[cfg(feature = "ml_dsa")]
    if let Some(set) = ml_dsa_set_for(sl.suite) {
        let mut seed = [0u8; ml_dsa::SEED_LEN];
        seed.copy_from_slice(&sl.data[..ml_dsa::SEED_LEN]);
        let signed = op_ml_dsa_sign(s, set, &seed, msg, out);
        zeroize(&mut seed);
        return signed;
    }
    let mut priv_key = [0u8; 32];
    priv_key.copy_from_slice(&sl.data[..32]);
    let sig = match sl.suite {
        kv::suite::P256 => match op_sha256(s, msg) {
            Some(digest) => op_p256_sign(s, &priv_key, &digest),
            None => None,
        },
        kv::suite::ED25519 => op_ed25519_sign(s, &priv_key, msg),
        _ => None,
    };
    zeroize(&mut priv_key);
    let sig = sig?;
    let n = out.len().min(64);
    out[..n].copy_from_slice(&sig[..n]);
    Some(n)
}
