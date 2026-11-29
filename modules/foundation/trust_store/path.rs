// Path building and validation over the anchor table.
//
// The chain a VERIFY carries is a set, not a path: its first certificate is
// the leaf and the rest are candidates, in any order and any number up to the
// contract's ten. The walk is depth first from the leaf. At each certificate
// it first tries every anchor whose subject is that certificate's issuer
// (found by subject hash in the sorted table, then compared whole), then
// every candidate whose subject is, skipping one already on the path (same
// key and subject), to at most `MAX_SUB_CA` intermediates. A path is accepted
// at the first anchor under which every signature on it verifies and every
// name constraint above each certificate admits it.
//
// An anchor is a subject, a key and the name constraints it carries
// (RFC 5280 §6.1.1(d)): its own validity, basic constraints and key usage
// are not judged, so a root in the store vouches for what it signs whatever
// it says of itself. Every certificate on the path below the anchor is
// judged on its own before its issuer is looked for: within its validity
// window at the time the consumer supplied; the leaf not a CA; every
// intermediate a CA (basicConstraints cA) whose pathLenConstraint admits the
// intermediates beneath it, and whose keyUsage, when present, asserts
// keyCertSign; extended key usage, when present, naming serverAuth (an
// absent extension restricts nothing); no critical extension the walk does
// not interpret. Revocation is not consulted.
//
// The walk is resumable. Its whole position — the path, each level's next
// anchor and candidate, the anchor being tried and how far its signatures
// and constraints have got, every signature verdict so far — is a `Job`,
// kept by the store for the request until it is answered. One call spends
// at most `SIGNATURES_PER_CALL` signature checks, `STEPS_PER_CALL`
// expansions and anchor probes and about `NAMES_PER_CALL` name comparisons,
// then answers "not yet"; the consumer asks again on a later step and the
// walk carries on where it stopped. Over the whole request it spends at most
// `MAX_SIGNATURES` signature checks, `MAX_CALLS` candidate expansions and
// `MAX_NAME_CHECKS` name comparisons, past which the chain is refused, so a
// request is answered in a bounded number of calls.
//
// A refusal reports the most specific failure among the paths tried, so a
// chain that reached an anchor and failed there is not reported as an
// unknown issuer. Only a certificate on a path is judged: one that does not
// parse, or that issued nothing on the way, is never a reason.

/// Most intermediates between a leaf and its anchor.
const MAX_SUB_CA: usize = 6;
/// Signature checks one request may spend.
const MAX_SIGNATURES: u16 = 100;
/// Candidate expansions one request may spend.
const MAX_CALLS: u32 = 200_000;
/// Name-constraint comparisons one request may spend.
const MAX_NAME_CHECKS: u32 = 250_000;
/// Signature checks one call may spend.
const SIGNATURES_PER_CALL: u8 = 1;
/// Expansions and anchor probes one call may spend.
const STEPS_PER_CALL: u32 = 512;
/// Name comparisons one call may begin with: a certificate is judged
/// against a constraint whole, so a call may run past it by one
/// certificate's names.
const NAMES_PER_CALL: u32 = 8192;

/// Why a path was refused. Ordered by [`Fail::rank`] when the walk keeps
/// the most specific of several.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Fail {
    /// No anchor and no candidate issued the certificate.
    UnknownIssuer,
    /// A certificate or one of its extensions does not parse.
    Malformed,
    /// A name constraint does not parse, or is not one the walk can read.
    MalformedConstraint,
    /// More intermediates than `MAX_SUB_CA`.
    Depth,
    /// A critical extension the walk does not interpret.
    UnsupportedCritical,
    /// A signature or key in a suite this build does not verify.
    UnsupportedAlgorithm,
    /// `notBefore` after `notAfter`.
    InvalidValidity,
    /// The leaf is a CA, or an issuer is not one.
    CaMisuse,
    /// An intermediate whose keyUsage does not assert keyCertSign.
    NotCertSigner,
    /// More intermediates beneath a CA than its pathLenConstraint allows.
    PathLen,
    /// A name outside a permitted subtree, inside an excluded one, or under
    /// a constraint the walk cannot apply.
    NameConstraint,
    /// Extended key usage present without serverAuth.
    Eku,
    /// A signature that does not verify under its issuer's key.
    Signature,
    /// Outside its validity window.
    Expired,
    /// One of the walk's bounds was spent.
    Budget,
}

impl Fail {
    fn rank(self) -> u16 {
        match self {
            Fail::Expired => 290,
            Fail::Signature => 260,
            Fail::Eku => 240,
            Fail::NameConstraint => 230,
            Fail::PathLen => 220,
            Fail::NotCertSigner => 215,
            Fail::CaMisuse => 210,
            Fail::InvalidValidity => 190,
            Fail::UnsupportedAlgorithm => 140,
            Fail::UnsupportedCritical => 130,
            Fail::Depth => 61,
            Fail::MalformedConstraint => 50,
            Fail::Malformed => 10,
            Fail::UnknownIssuer | Fail::Budget => 0,
        }
    }

    /// The more specific of two failures; the earlier on a tie.
    fn most_specific(self, other: Fail) -> Fail {
        if self.rank() >= other.rank() {
            self
        } else {
            other
        }
    }

    /// The contract's advisory reason for this failure.
    fn reason(self) -> u8 {
        match self {
            Fail::UnknownIssuer => wire::reason::UNKNOWN_CA,
            Fail::Expired | Fail::InvalidValidity => wire::reason::EXPIRED,
            Fail::Eku => wire::reason::BAD_PURPOSE,
            Fail::Malformed | Fail::Signature | Fail::UnsupportedAlgorithm => {
                wire::reason::MALFORMED
            }
            _ => wire::reason::OTHER,
        }
    }
}

/// What one request may still spend.
#[repr(C)]
#[derive(Clone, Copy)]
struct Budget {
    signatures: u16,
    calls: u32,
    names: u32,
}

impl Budget {
    const fn new() -> Self {
        Self {
            signatures: MAX_SIGNATURES,
            calls: MAX_CALLS,
            names: MAX_NAME_CHECKS,
        }
    }

    fn signature(&mut self) -> bool {
        spend(&mut self.signatures)
    }

    fn call(&mut self) -> bool {
        spend(&mut self.calls)
    }

    fn name_comparison(&mut self) -> bool {
        spend(&mut self.names)
    }
}

fn spend<T: Copy + PartialEq + core::ops::SubAssign + From<u8>>(n: &mut T) -> bool {
    if *n == T::from(0) {
        return false;
    }
    *n -= T::from(1);
    true
}

/// One certificate of the chain, parsed once per call.
struct Cert<'a> {
    der: &'a [u8],
    x: X509Cert<'a>,
    exts: CertExts,
}

/// Parse `der` as a chain member; `None` when it is not a certificate. Its
/// extensions are judged when it is on a path.
fn parse_member(der: &[u8]) -> Option<Cert<'_>> {
    let x = parse_certificate(der)?;
    let exts = parse_extensions(der, x.ext_off, x.ext_len);
    Some(Cert { der, x, exts })
}

/// FNV-1a over a subject Name: the anchor table's sort key.
fn subject_hash(name: &[u8]) -> u32 {
    let mut h: u32 = 0x811C_9DC5;
    let mut i = 0;
    while i < name.len() {
        h ^= u32::from(name[i]);
        h = h.wrapping_mul(0x0100_0193);
        i += 1;
    }
    h
}

/// One level of the path: what is left to try above its certificate.
#[repr(C)]
#[derive(Clone, Copy)]
struct Level {
    /// 0: not yet judged on its own; 1: trying anchors; 2: candidates.
    stage: u8,
    /// The next candidate's chain index.
    cand: u8,
    /// Intermediates beneath this certificate.
    sub_ca: u8,
    /// The most specific failure of what was tried above it.
    err: Fail,
    /// The next anchor's position in the sorted table.
    anchor_pos: u16,
}

/// A signature verdict already reached: `subject` (a chain index) under
/// `issuer` (a chain index, or `ANCHOR_BIT` with the anchor's position).
#[repr(C)]
#[derive(Clone, Copy)]
struct Memo {
    subject: u8,
    ok: u8,
    issuer: u16,
}

const ANCHOR_BIT: u16 = 0x8000;

/// The anchor attempt's phase.
mod attempt {
    pub const NONE: u8 = 0;
    pub const SIGNATURES: u8 = 1;
    pub const CONSTRAINTS: u8 = 2;
}

/// One request's walk, kept between calls. Valid at all-zero bytes.
#[repr(C)]
struct Job {
    live: u8,
    /// Intermediates on the path.
    used: u8,
    /// Chain indices of the intermediates, leaf upward.
    at: [u8; MAX_SUB_CA],
    attempt: u8,
    /// The path position whose signature, or whose constraints, are next.
    attempt_k: u8,
    /// The certificate the constraints above `attempt_k` are judged on next.
    attempt_j: u8,
    _pad: u8,
    attempt_anchor: u16,
    memos: u16,
    levels: [Level; MAX_SUB_CA + 1],
    budget: Budget,
    touched_ms: u64,
    /// SHA-256 of the request: a consumer asks again with the same bytes.
    digest: [u8; 32],
    memo: [Memo; MAX_SIGNATURES as usize],
}

impl Job {
    /// Begin the walk for a new request.
    fn start(&mut self, digest: [u8; 32], now_ms: u64) {
        // SAFETY: every field of `Job` is valid at all-zero bytes.
        unsafe { core::ptr::write_bytes(self as *mut Job, 0, 1) };
        self.live = 1;
        self.digest = digest;
        self.touched_ms = now_ms;
        self.budget = Budget::new();
    }

    /// The chain index of the `k`th certificate up the path (0 the leaf).
    fn node(&self, k: usize) -> usize {
        if k == 0 {
            0
        } else {
            usize::from(self.at[k - 1])
        }
    }

    fn memo_of(&self, subject: usize, issuer: u16) -> Option<bool> {
        let mut i = 0;
        while i < usize::from(self.memos) {
            let m = self.memo[i];
            if usize::from(m.subject) == subject && m.issuer == issuer {
                return Some(m.ok != 0);
            }
            i += 1;
        }
        None
    }

    fn remember(&mut self, subject: usize, issuer: u16, ok: bool) {
        let n = usize::from(self.memos);
        if n < self.memo.len() {
            self.memo[n] = Memo {
                subject: subject as u8,
                ok: u8::from(ok),
                issuer,
            };
            self.memos += 1;
        }
    }
}

/// What one call may still spend.
struct Allow {
    signatures: u8,
    steps: u32,
    names: u32,
}

impl Allow {
    const fn new() -> Self {
        Self {
            signatures: SIGNATURES_PER_CALL,
            steps: STEPS_PER_CALL,
            names: NAMES_PER_CALL,
        }
    }

    fn step(&mut self) -> bool {
        spend(&mut self.steps)
    }
}

/// Where one call left the walk.
enum Progress {
    /// The path search ended: accepted, or the reason it was refused.
    Done(Result<(), Fail>),
    /// The call's allowance ran out; ask again.
    Pending,
}

/// The anchors and the chain one call walks.
struct Walk<'a> {
    store: &'a [u8],
    /// Sorted by `subject_hash`.
    anchors: &'a [Anchor],
    certs: [Option<Cert<'a>>; wire::MAX_CHAIN],
    n: usize,
    now: u64,
}

impl<'a> Walk<'a> {
    fn cert(&self, i: usize) -> Option<&Cert<'a>> {
        self.certs.get(i).and_then(|c| c.as_ref())
    }

    fn anchor_der(&self, pos: usize) -> &'a [u8] {
        let Some(a) = self.anchors.get(pos) else {
            return &[];
        };
        let off = a.off as usize;
        self.store.get(off..off + a.len as usize).unwrap_or(&[])
    }

    fn anchor_subject(&self, pos: usize) -> &'a [u8] {
        let Some(a) = self.anchors.get(pos) else {
            return &[];
        };
        let off = a.subject_off as usize;
        self.store
            .get(off..off + a.subject_len as usize)
            .unwrap_or(&[])
    }

    /// The first table position whose subject hash is at least `h`.
    fn first_anchor(&self, h: u32) -> usize {
        let (mut lo, mut hi) = (0usize, self.anchors.len());
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if self.anchors[mid].subject_hash < h {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        lo
    }

    /// The checks a certificate passes whatever issued it, as the leaf
    /// (`leaf`) or as an issuer with `sub_ca` intermediates beneath it.
    fn independent(&self, c: &Cert<'_>, leaf: bool, sub_ca: usize) -> Result<(), Fail> {
        if c.exts.malformed {
            return Err(Fail::Malformed);
        }
        if c.exts.unknown_critical {
            return Err(Fail::UnsupportedCritical);
        }
        if c.x.not_before > c.x.not_after {
            return Err(Fail::InvalidValidity);
        }
        if self.now < c.x.not_before || self.now > c.x.not_after {
            return Err(Fail::Expired);
        }
        let is_ca = c.exts.bc_present && c.exts.bc_is_ca;
        if leaf {
            if is_ca {
                return Err(Fail::CaMisuse);
            }
        } else {
            if !is_ca {
                return Err(Fail::CaMisuse);
            }
            if let Some(limit) = c.exts.bc_path_len {
                if sub_ca as u64 > u64::from(limit) {
                    return Err(Fail::PathLen);
                }
            }
            if c.exts.ku_present && c.exts.ku_bits & KU_KEY_CERT_SIGN == 0 {
                return Err(Fail::NotCertSigner);
            }
        }
        if c.exts.eku_present && !c.exts.eku_server_auth {
            return Err(Fail::Eku);
        }
        Ok(())
    }

    /// Whether a certificate with `c`'s key and subject is on the path.
    fn on_path(&self, job: &Job, c: &Cert<'_>) -> bool {
        let mut k = 0;
        while k <= usize::from(job.used) {
            if let Some(p) = self.cert(job.node(k)) {
                if pubkey_eq(p.x.public_key, c.x.public_key)
                    && der_bytes_eq(p.x.subject_raw, c.x.subject_raw)
                {
                    return true;
                }
            }
            k += 1;
        }
        false
    }

    /// Fold `f` into the level beneath and step down to it; the search's
    /// end when there is none, or the bound was spent.
    fn pop(&self, job: &mut Job, f: Fail) -> Option<Progress> {
        if f == Fail::Budget || job.used == 0 {
            return Some(Progress::Done(Err(f)));
        }
        job.used -= 1;
        let l = &mut job.levels[usize::from(job.used)];
        l.err = l.err.most_specific(f);
        None
    }

    /// Carry the walk on from where `job` stands, within one call's
    /// allowance.
    fn resume(&self, job: &mut Job) -> Progress {
        let mut allow = Allow::new();
        loop {
            let used = usize::from(job.used);
            let Some(head) = self.cert(job.node(used)) else {
                return Progress::Done(Err(Fail::Malformed));
            };
            let issuer = head.x.issuer_raw;
            match job.levels[used].stage {
                0 => {
                    if let Err(f) =
                        self.independent(head, used == 0, usize::from(job.levels[used].sub_ca))
                    {
                        if let Some(p) = self.pop(job, f) {
                            return p;
                        }
                        continue;
                    }
                    job.levels[used].stage = 1;
                    job.levels[used].anchor_pos = self.first_anchor(subject_hash(issuer)) as u16;
                }
                1 => {
                    if job.attempt != attempt::NONE {
                        match self.attempt(job, &mut allow) {
                            None => return Progress::Pending,
                            Some(Ok(())) => return Progress::Done(Ok(())),
                            Some(Err(Fail::Budget)) => return Progress::Done(Err(Fail::Budget)),
                            Some(Err(f)) => {
                                let l = &mut job.levels[used];
                                l.err = l.err.most_specific(f);
                                l.anchor_pos += 1;
                                job.attempt = attempt::NONE;
                            }
                        }
                        continue;
                    }
                    let pos = usize::from(job.levels[used].anchor_pos);
                    let h = subject_hash(issuer);
                    if self.anchors.get(pos).is_some_and(|a| a.subject_hash == h) {
                        if !allow.step() {
                            return Progress::Pending;
                        }
                        if !der_bytes_eq(self.anchor_subject(pos), issuer) {
                            job.levels[used].anchor_pos += 1;
                            continue;
                        }
                        job.attempt = attempt::SIGNATURES;
                        job.attempt_anchor = pos as u16;
                        job.attempt_k = used as u8;
                    } else {
                        job.levels[used].stage = 2;
                        job.levels[used].cand = 1;
                    }
                }
                _ => {
                    let i = usize::from(job.levels[used].cand);
                    if i >= self.n {
                        let f = job.levels[used].err;
                        if let Some(p) = self.pop(job, f) {
                            return p;
                        }
                        continue;
                    }
                    let Some(c) = self.cert(i) else {
                        job.levels[used].cand += 1;
                        continue;
                    };
                    if !der_bytes_eq(c.x.subject_raw, issuer) || self.on_path(job, c) {
                        job.levels[used].cand += 1;
                        continue;
                    }
                    if !allow.step() {
                        return Progress::Pending;
                    }
                    if !job.budget.call() {
                        return Progress::Done(Err(Fail::Budget));
                    }
                    job.levels[used].cand += 1;
                    if used >= MAX_SUB_CA {
                        let l = &mut job.levels[used];
                        l.err = l.err.most_specific(Fail::Depth);
                        continue;
                    }
                    let sub_ca = job.levels[used].sub_ca + u8::from(used > 0);
                    job.at[used] = i as u8;
                    job.used += 1;
                    job.levels[used + 1] = Level {
                        stage: 0,
                        cand: 1,
                        sub_ca,
                        err: Fail::UnknownIssuer,
                        anchor_pos: 0,
                    };
                }
            }
        }
    }

    /// The anchor attempt in progress: every signature from the anchor
    /// down, then every name constraint. `None` when the call's allowance
    /// ran out first.
    fn attempt(&self, job: &mut Job, allow: &mut Allow) -> Option<Result<(), Fail>> {
        let top = usize::from(job.used);
        let pos = usize::from(job.attempt_anchor);
        let anchor_der = self.anchor_der(pos);
        let Some(anchor) = parse_certificate(anchor_der) else {
            return Some(Err(Fail::Malformed));
        };
        while job.attempt == attempt::SIGNATURES {
            let k = usize::from(job.attempt_k);
            let subject = job.node(k);
            let Some(c) = self.cert(subject) else {
                return Some(Err(Fail::Malformed));
            };
            let (key_suite, key, issuer_id) = if k == top {
                (anchor.key_suite, anchor.public_key, ANCHOR_BIT | pos as u16)
            } else {
                let i = job.node(k + 1);
                let Some(ic) = self.cert(i) else {
                    return Some(Err(Fail::Malformed));
                };
                (ic.x.key_suite, ic.x.public_key, i as u16)
            };
            let ok = match job.memo_of(subject, issuer_id) {
                Some(ok) => ok,
                None => {
                    if allow.signatures == 0 {
                        return None;
                    }
                    if !job.budget.signature() {
                        return Some(Err(Fail::Budget));
                    }
                    allow.signatures -= 1;
                    let ok = verify_cert_signature(c.der, key_suite, key);
                    job.remember(subject, issuer_id, ok);
                    ok
                }
            };
            if !ok {
                return Some(Err(
                    if !suite::is_implemented(c.x.suite) || !suite::is_implemented(key_suite) {
                        Fail::UnsupportedAlgorithm
                    } else {
                        Fail::Signature
                    },
                ));
            }
            if k == 0 {
                job.attempt = attempt::CONSTRAINTS;
                job.attempt_k = top as u8;
                job.attempt_j = top as u8;
            } else {
                job.attempt_k -= 1;
            }
        }

        let anchor_exts = parse_extensions(anchor_der, anchor.ext_off, anchor.ext_len);
        loop {
            let k = usize::from(job.attempt_k);
            let j = usize::from(job.attempt_j);
            // The constraints above position `k`: the anchor's for the top,
            // else those of the certificate that issued it.
            let constraints = if k == top {
                anchor_exts
                    .name_constraints
                    .and_then(|(s, l, _)| anchor_der.get(s..s + l))
            } else {
                let Some(ic) = self.cert(job.node(k + 1)) else {
                    return Some(Err(Fail::Malformed));
                };
                ic.exts
                    .name_constraints
                    .and_then(|(s, l, _)| ic.der.get(s..s + l))
            };
            if let Some(nc) = constraints {
                if allow.names == 0 {
                    return None;
                }
                let Some(c) = self.cert(job.node(j)) else {
                    return Some(Err(Fail::Malformed));
                };
                let before = job.budget.names;
                if let Some(f) = cert_within(c.der, &c.exts, nc, &mut job.budget) {
                    return Some(Err(f));
                }
                allow.names = allow.names.saturating_sub(before - job.budget.names);
                if j > 0 {
                    job.attempt_j -= 1;
                    continue;
                }
            }
            if k == 0 {
                return Some(Ok(()));
            }
            job.attempt_k -= 1;
            job.attempt_j = job.attempt_k;
        }
    }
}

/// Parse the chain (leaf first) into a walk over the anchors.
fn walk_for<'a>(store: &'a [u8], anchors: &'a [Anchor], chain: &[&'a [u8]], now: u64) -> Walk<'a> {
    let n = chain.len().min(wire::MAX_CHAIN);
    Walk {
        store,
        anchors,
        certs: core::array::from_fn(|i| if i < n { parse_member(chain[i]) } else { None }),
        n,
        now,
    }
}

/// The leaf's own refusals, decided before any walk: `Some(reason)` for a
/// leaf that is not a certificate or carries a critical extension the walk
/// does not interpret.
fn leaf_refusal(walk: &Walk<'_>) -> Option<u8> {
    match walk.cert(0) {
        None => Some(wire::reason::MALFORMED),
        Some(c) if c.exts.malformed => Some(wire::reason::MALFORMED),
        Some(c) if c.exts.unknown_critical => Some(wire::reason::OTHER),
        Some(_) => None,
    }
}

/// Carry `job` on for `chain` (leaf first) and `expected` at `now`: `None`
/// while the walk is unfinished, else `Ok` for a trusted chain or the
/// contract reason.
fn judge(walk: &Walk<'_>, job: &mut Job, expected: Expected<'_>) -> Option<Result<(), u8>> {
    if let Some(reason) = leaf_refusal(walk) {
        return Some(Err(reason));
    }
    match walk.resume(job) {
        Progress::Pending => None,
        Progress::Done(Err(f)) => Some(Err(f.reason())),
        Progress::Done(Ok(())) => {
            let leaf = walk.cert(0)?;
            Some(match leaf_names(leaf.der, &leaf.exts, expected) {
                Ok(true) => Ok(()),
                Ok(false) => Err(wire::reason::NAME_MISMATCH),
                Err(f) => Err(f.reason()),
            })
        }
    }
}
