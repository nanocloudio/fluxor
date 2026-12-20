//! trust_store — the `trust` contract over a host's public root store.
//!
//! A consumer hands this module a chain, the name it expects and the time
//! it believes (`abi::contracts::trust` VERIFY); the module builds a path
//! from the chain to an anchor of the store and answers TRUSTED or REFUSED,
//! with the checks it applied. No anchor crosses the contract.
//!
//! **The store.** One PEM (or concatenated DER) bundle, read at construction
//! through the `fs` contract: `bundle` when the graph names one, otherwise
//! the first of the distributions' locations that opens
//! (`/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/tls/certs/ca-bundle.crt`,
//! `/etc/ssl/ca-bundle.pem`, `/etc/ssl/cert.pem`). Every CERTIFICATE block
//! that parses, with a key this build verifies, becomes an anchor, up to
//! `anchors` of them; any other is skipped and counted. A default location
//! that cannot be read, does not decode or holds no anchor gives way to the
//! next. Until the read ends VERIFY answers `RETRY`. A store that cannot be
//! had leaves every chain refused as `UNKNOWN_CA` with no checks claimed: a
//! graph that asked for the host's trust and cannot have it is not given
//! anything wider. The store is read once.
//!
//! **The verdict** (path.rs, names.rs): an unordered chain is built into a
//! path of at most six intermediates to an anchor; validity, CA shape,
//! pathLenConstraint, keyUsage keyCertSign, serverAuth EKU and RFC 5280
//! name constraints are applied along it, then the name is matched against
//! the leaf's SANs. Every verdict, refusals included, claims `PATH | NAME |
//! TIME | EKU | CONSTRAINTS`; revocation is not consulted. Only the SERVER
//! purpose is served: a CLIENT request is refused as `BAD_PURPOSE`. A
//! request with no time is refused as `NO_TIME`.
//!
//! **Pacing.** The walk is resumable (path.rs): one VERIFY call spends at
//! most one signature check and a bounded number of expansions, keeps the
//! walk in an entry of the `jobs` table keyed by the request's SHA-256, and
//! answers `RETRY` until it is done; the consumer asks again with the same
//! request on a later step. An entry not asked about for five seconds is
//! reused.
//!
//! Parameters: `bundle` (an absolute path), `bundle_kb` (decoded bytes the
//! store may take), `anchors` (the anchor table) and `jobs` (walks in flight
//! at once), the last three sizing the heap.

#![cfg_attr(not(feature = "host-test"), no_std)]
#![cfg_attr(not(feature = "host-test"), no_main)]
#![deny(clippy::unwrap_used)]

use core::ffi::c_void;

use abi::contracts::trust as wire;
use abi::registry::answer::{INVALID, RETRY, UNKNOWN_OP};
use abi::SyscallTable;
use fluxor_abi as abi;
use fluxor_rt::*;

// The signature suites the shared certificate code verifies.
pub use fluxor_sdk::crypto::ed25519::*;
pub use fluxor_sdk::crypto::p256::*;
pub use fluxor_sdk::crypto::p384::*;
pub use fluxor_sdk::crypto::sha256::*;
pub use fluxor_sdk::crypto::sha3::*;
pub use fluxor_sdk::crypto::sha384::*;
// ml_dsa.rs needs sha3.rs's SHAKE in scope; x509.rs needs ml_dsa.rs for
// post-quantum certificate suites.
pub use fluxor_sdk::crypto::ml_dsa::*;
pub use fluxor_sdk::crypto::rsa::*;
// Certificate parsing and signature checks, shared with tls; every
// signature family it knows is verified here.
const X509_RSA: bool = true;
const X509_ML_DSA: bool = true;
include!("../tls/x509.rs");
// The `fs` read and PEM decoder, shared with tls.
include!("../tls/cred_read.rs");
include!("names.rs");
include!("path.rs");

/// Where the distributions keep the concatenated public roots, NUL
/// separated, tried in order when the graph names no `bundle`. One string
/// rather than a table of slices: a position-independent image relocates
/// no address held in data.
const BUNDLE_CANDIDATES: &[u8] = b"/etc/ssl/certs/ca-certificates.crt\0\
/etc/pki/tls/certs/ca-bundle.crt\0\
/etc/ssl/ca-bundle.pem\0\
/etc/ssl/cert.pem";

/// The `i`th candidate location, or `None` past the last.
fn candidate(i: u8) -> Option<&'static [u8]> {
    let mut at = 0usize;
    let mut k = 0u8;
    while at <= BUNDLE_CANDIDATES.len() {
        let mut end = at;
        while end < BUNDLE_CANDIDATES.len() && BUNDLE_CANDIDATES[end] != 0 {
            end += 1;
        }
        if k == i {
            return Some(&BUNDLE_CANDIDATES[at..end]);
        }
        k += 1;
        at = end + 1;
    }
    None
}

/// Pumps of the bundle read one step may spend (each up to
/// `CRED_READS_PER_STEP` reads of `CRED_CHUNK` bytes).
const PUMPS_PER_STEP: usize = 16;

/// The checks every verdict claims: the policy the walk applies.
const CHECKS_APPLIED: u8 = wire::check::PATH
    | wire::check::NAME
    | wire::check::TIME
    | wire::check::EKU
    | wire::check::CONSTRAINTS;

/// Where the store stands.
mod phase {
    /// Reading the bundle.
    pub const LOADING: u8 = 0;
    /// Read: `anchor_count` anchors, possibly none.
    pub const READY: u8 = 1;
}

/// One anchor: its certificate and its subject Name, as offsets into the
/// store.
#[repr(C)]
#[derive(Clone, Copy)]
struct Anchor {
    off: u32,
    len: u32,
    subject_off: u32,
    subject_len: u32,
    /// [`subject_hash`] of the subject: the table is sorted by it.
    subject_hash: u32,
}

/// Bytes of one entry of the walk table (`[capacities]`, tag 4): a `Job`
/// fits in it.
const JOB_BYTES: usize = 768;
const _: () = assert!(core::mem::size_of::<Job>() <= JOB_BYTES);
const _: () = assert!(core::mem::size_of::<Anchor>() == 20);

/// A walk not asked about for this long is abandoned and its entry reused:
/// its consumer gave up on the handshake.
const JOB_IDLE_MS: u64 = 5000;

#[repr(C)]
pub struct State {
    syscalls: *const SyscallTable,
    // ── Parameters ──
    bundle_kb: u16,
    max_anchors: u16,
    /// The graph named the bundle: no other location is tried.
    explicit: bool,
    bad_bundle: bool,
    // ── The store ──
    phase: u8,
    /// The candidate location being read, when none is explicit.
    candidate: u8,
    file: CredFile,
    store: *mut u8,
    store_cap: usize,
    store_len: usize,
    anchors: *mut Anchor,
    anchor_count: u16,
    // ── The walks in flight ──
    n_jobs: u8,
    /// A VERIFY was answered `RETRY` and is owed a notice
    /// (`WAITERS_OWED`), due at the next step (`WAITERS_MOVED`).
    waiters: u8,
    jobs: *mut Job,
}

/// `waiters`: a `RETRY` is owed a notice when what it waits on moves.
const WAITERS_OWED: u8 = 1;
/// `waiters`: the notice is due at the next step.
const WAITERS_MOVED: u8 = 2;

impl State {
    fn sys(&self) -> &SyscallTable {
        // SAFETY: set at construction to the kernel's table, which outlives
        // every instance.
        unsafe { &*self.syscalls }
    }

    /// The store's decoded bytes.
    fn store(&self) -> &[u8] {
        if self.store.is_null() {
            return &[];
        }
        // SAFETY: `store` holds `store_cap` heap bytes, of which the first
        // `store_len` are written.
        unsafe { core::slice::from_raw_parts(self.store, self.store_len) }
    }
}

mod params_def {
    use super::{p_u16, p_u8, State};

    fluxor_rt::define_params! {
        State;

        1, bundle, str, 0, max super::CRED_PATH_MAX
            => |s, d, len| {
                s.file.set_path(core::slice::from_raw_parts(d, len));
                s.bad_bundle = s.file.bad_path;
            };

        2, bundle_kb, u16, 256, range 4..=4096
            => |s, d, len| { s.bundle_kb = p_u16(d, len, 0, 256); };

        3, anchors, u16, 256, range 1..=4096
            => |s, d, len| { s.max_anchors = p_u16(d, len, 0, 256); };

        4, jobs, u8, 8, range 1..=64
            => |s, d, len| { s.n_jobs = p_u8(d, len, 0, 8); };
    }
}

// ── Kernel services ─────────────────────────────────────────────────────

/// Log `parts` concatenated at `level` (1 error, 2 warn, 3 info).
fn log(s: &State, level: u8, parts: &[&[u8]]) {
    let mut line = [0u8; 384];
    let mut n = 0;
    for p in parts {
        let k = p.len().min(line.len() - n);
        line[n..n + k].copy_from_slice(&p[..k]);
        n += k;
    }
    // SAFETY: `line` is live for the call.
    unsafe { dev_log(s.sys(), level, line.as_ptr(), n) };
}

/// `v` in decimal.
fn decimal(v: u32, out: &mut [u8; 10]) -> &[u8] {
    // SAFETY: ten bytes hold any u32.
    let n = unsafe { fmt_u32_raw(out.as_mut_ptr(), v) };
    &out[..n]
}

/// `n` bytes from the heap, or null.
fn take(s: &State, n: usize) -> *mut u8 {
    let Ok(b) = u32::try_from(n) else {
        return core::ptr::null_mut();
    };
    if b == 0 {
        return core::ptr::null_mut();
    }
    // SAFETY: the kernel's heap allocator, for this instance's heap.
    unsafe { heap_alloc(s.sys(), b) }
}

// ── The store ───────────────────────────────────────────────────────────

/// Point the read at `path`, dropping any read in progress.
fn aim(s: &mut State, path: &[u8]) {
    // SAFETY: the kernel's table.
    unsafe { s.file.abandon(&*s.syscalls) };
    s.file.path_len = 0;
    s.file.bad_path = false;
    s.file.set_path(path);
}

/// Index the decoded store: every top-level certificate that parses and
/// whose key this build verifies becomes an anchor, up to the table; the
/// table is then sorted by subject hash. The anchors admitted.
fn index(s: &mut State) -> u16 {
    let mut count: u16 = 0;
    let mut skipped: u32 = 0;
    {
        let store = s.store();
        let base = store.as_ptr() as usize;
        let mut pos = 0usize;
        while pos < store.len() {
            let Some((_, _, total)) = der_tlv(store, pos) else {
                skipped += 1;
                break;
            };
            let der = &store[pos..pos + total];
            let entry = (store[pos] == TAG_SEQUENCE)
                .then(|| parse_certificate(der))
                .flatten()
                .filter(|x| {
                    suite::is_implemented(x.key_suite)
                        && !parse_extensions(der, x.ext_off, x.ext_len).malformed
                })
                .map(|x| Anchor {
                    off: pos as u32,
                    len: total as u32,
                    subject_off: (x.subject_raw.as_ptr() as usize - base) as u32,
                    subject_len: x.subject_raw.len() as u32,
                    subject_hash: subject_hash(x.subject_raw),
                });
            match entry {
                Some(e) if count < s.max_anchors => {
                    // SAFETY: `count < max_anchors`, the table's length.
                    unsafe { s.anchors.add(usize::from(count)).write(e) };
                    count += 1;
                }
                _ => skipped += 1,
            }
            pos += total;
        }
    }
    s.anchor_count = count;
    sort_anchors(s);
    let (mut a, mut b) = ([0u8; 10], [0u8; 10]);
    let path = s.file.path();
    log(
        s,
        3,
        &[
            b"[trust_store] system store: ",
            decimal(u32::from(count), &mut a),
            b" anchor(s) from ",
            path,
            b", ",
            decimal(skipped, &mut b),
            b" skipped",
        ],
    );
    count
}

/// Sort the anchor table by subject hash (insertion sort: once, at load).
fn sort_anchors(s: &mut State) {
    let n = usize::from(s.anchor_count);
    if s.anchors.is_null() || n < 2 {
        return;
    }
    // SAFETY: `anchors` holds `anchor_count` written entries.
    let t = unsafe { core::slice::from_raw_parts_mut(s.anchors, n) };
    let mut i = 1;
    while i < n {
        let e = t[i];
        let mut k = i;
        while k > 0 && t[k - 1].subject_hash > e.subject_hash {
            t[k] = t[k - 1];
            k -= 1;
        }
        t[k] = e;
        i += 1;
    }
}

/// The store could not be had: every chain is refused.
fn settle_empty(s: &mut State, why: &[&[u8]]) {
    log(s, 2, why);
    s.anchor_count = 0;
    s.store_len = 0;
    s.phase = phase::READY;
}

/// The location being read gave no anchor (`why`): the next distribution
/// location, or — explicit, or none left — refuse every chain.
fn give_up_on(s: &mut State, why: &[u8]) {
    let mut p = [0u8; CRED_PATH_MAX];
    let n = s.file.path().len();
    p[..n].copy_from_slice(s.file.path());
    let mut e = [0u8; 10];
    let answer = decimal(s.file.answer.unsigned_abs(), &mut e);
    let unreadable = why == b"unreadable";
    log(
        s,
        2,
        &[
            b"[trust_store] ",
            if unreadable { b"cannot read " } else { b"" },
            &p[..n],
            if unreadable { b" (answer " } else { why },
            if unreadable { answer } else { b"" },
            if unreadable { b")" } else { b"" },
        ],
    );
    if !s.explicit {
        s.candidate += 1;
        s.store_len = 0;
        if let Some(next) = candidate(s.candidate) {
            aim(s, next);
            return;
        }
        settle_empty(
            s,
            &[b"[trust_store] no system CA bundle found; every chain will be refused"],
        );
    } else {
        settle_empty(s, &[b"[trust_store] every chain will be refused"]);
    }
}

/// Spend this step's share of the bundle read.
/// True when the slice was spent with the read still under way (the next
/// step reads on); false when the read ended or waits on the `fs` provider.
fn load_step(s: &mut State) -> bool {
    let mut pumps = 0;
    while s.phase == phase::LOADING && pumps < PUMPS_PER_STEP {
        pumps += 1;
        let raw_max = s.store_cap.saturating_mul(2);
        // SAFETY: `store` holds `store_cap` heap bytes; the kernel's table.
        let rc = unsafe { s.file.pump(&*s.syscalls, s.store, s.store_cap, raw_max) };
        match rc {
            // The `fs` provider answered "not yet": it wakes this module.
            CF_PENDING => return false,
            CF_SLICE => {}
            CF_DONE => {
                s.store_len = s.file.len;
                if index(s) > 0 {
                    s.phase = phase::READY;
                } else {
                    give_up_on(s, b" holds no anchor");
                }
            }
            CF_MALFORMED => give_up_on(s, b" is not a PEM or DER bundle within bundle_kb"),
            _ => give_up_on(s, b"unreadable"),
        }
    }
    s.phase == phase::LOADING
}

// ── VERIFY ──────────────────────────────────────────────────────────────

fn answer(out: &mut [u8], result: u8, checks: u8, reason: u8) {
    out[wire::verdict::RESULT] = result;
    out[wire::verdict::CHECKS] = checks;
    out[wire::verdict::REASON] = reason;
    out[wire::OUT_LEN - 1] = 0;
}

/// The walk entry for the request whose digest is `digest`: its own, a free
/// one, or one abandoned for `JOB_IDLE_MS`. `None` when every entry is busy.
fn job_for<'a>(s: &'a mut State, digest: &[u8; 32], now_ms: u64) -> Option<&'a mut Job> {
    if s.jobs.is_null() {
        return None;
    }
    // SAFETY: `jobs` holds `n_jobs` entries, each valid at all-zero bytes.
    let jobs = unsafe { core::slice::from_raw_parts_mut(s.jobs, usize::from(s.n_jobs)) };
    let mut free = None;
    for (i, j) in jobs.iter().enumerate() {
        if j.live != 0 && j.digest == *digest {
            jobs[i].touched_ms = now_ms;
            return jobs.get_mut(i);
        }
        if free.is_none() && (j.live == 0 || now_ms.saturating_sub(j.touched_ms) > JOB_IDLE_MS) {
            free = Some(i);
        }
    }
    let j = jobs.get_mut(free?)?;
    j.start(*digest, now_ms);
    Some(j)
}

/// VERIFY on `handle = -1`: the request in `data`, the verdict written to
/// `arg`. 0 for a verdict, refusals included; `INVALID` for a handle-scoped
/// call, a short `arg` or a request that does not decode; `UNKNOWN_OP` for any
/// other opcode. `RETRY` while the store is being read, while every walk
/// entry is busy, and while this request's walk is unfinished: the consumer
/// asks again, with the same request, on a later step.
fn dispatch(s: &mut State, handle: i32, opcode: u32, arg: &mut [u8], data: &[u8]) -> i32 {
    if opcode != wire::VERIFY {
        return UNKNOWN_OP;
    }
    if handle >= 0 {
        return INVALID;
    }
    let Some(out) = arg.get_mut(..wire::OUT_LEN) else {
        return INVALID;
    };
    let Some(request) = wire::parse_request(data) else {
        return INVALID;
    };
    if s.phase == phase::LOADING {
        return RETRY;
    }
    if request.purpose != wire::purpose::SERVER {
        answer(out, wire::result::REFUSED, 0, wire::reason::BAD_PURPOSE);
        return 0;
    }
    if request.unix_seconds == 0 {
        answer(out, wire::result::REFUSED, 0, wire::reason::NO_TIME);
        return 0;
    }
    if s.anchor_count == 0 {
        answer(out, wire::result::REFUSED, 0, wire::reason::UNKNOWN_CA);
        return 0;
    }
    let Some(expected) = expected_name(request.name) else {
        answer(out, wire::result::REFUSED, 0, wire::reason::NAME_MISMATCH);
        return 0;
    };
    let mut chain: [&[u8]; wire::MAX_CHAIN] = [&[]; wire::MAX_CHAIN];
    let mut n = 0;
    for der in request.certs() {
        chain[n] = der;
        n += 1;
    }
    let digest = {
        let mut h = Sha256::new();
        h.update(data);
        h.finalize()
    };
    // SAFETY: a read-only kernel query.
    let now_ms = unsafe { dev_millis(s.sys()) };
    let (store, anchors) = (s.store as *const u8, s.anchors as *const Anchor);
    let (store_len, anchor_count) = (s.store_len, usize::from(s.anchor_count));
    let Some(job) = job_for(s, &digest, now_ms) else {
        return RETRY;
    };
    // SAFETY: the store and the anchor table are the instance's heap,
    // written once at load and only read from here on; the job entry is a
    // separate allocation.
    let (store, anchors) = unsafe {
        (
            core::slice::from_raw_parts(store, store_len),
            core::slice::from_raw_parts(anchors, anchor_count),
        )
    };
    let walk = walk_for(store, anchors, &chain[..n], request.unix_seconds);
    let Some(verdict) = judge(&walk, job, expected) else {
        // The walk advanced this call: its repeat advances it again.
        s.waiters = WAITERS_MOVED;
        return RETRY;
    };
    job.live = 0;
    // A request refused for want of a walk entry may now take this one.
    if s.waiters != 0 {
        s.waiters = WAITERS_MOVED;
    }
    match verdict {
        Ok(()) => answer(
            out,
            wire::result::TRUSTED,
            CHECKS_APPLIED,
            wire::reason::NONE,
        ),
        Err(reason) => answer(out, wire::result::REFUSED, CHECKS_APPLIED, reason),
    }
    0
}

// ── Construction ────────────────────────────────────────────────────────

fn construct(s: &mut State) -> i32 {
    if s.bad_bundle {
        log(
            s,
            1,
            &[b"[trust_store] refusing to construct: `bundle` must be an absolute path of at most 255 bytes"],
        );
        return abi::answer::FAILED;
    }
    s.store_cap = usize::from(s.bundle_kb) * 1024;
    s.store = take(s, s.store_cap);
    s.anchors = take(
        s,
        usize::from(s.max_anchors) * core::mem::size_of::<Anchor>(),
    )
    .cast();
    s.jobs = take(s, usize::from(s.n_jobs) * core::mem::size_of::<Job>()).cast();
    if !s.jobs.is_null() {
        // SAFETY: `jobs` names `n_jobs` fresh entries; all-zero is free.
        unsafe { core::ptr::write_bytes(s.jobs, 0, usize::from(s.n_jobs)) };
    }
    if s.store.is_null() || s.anchors.is_null() || s.jobs.is_null() {
        log(
            s,
            1,
            &[b"[trust_store] refusing to construct: the heap does not hold `bundle_kb`, `anchors` and `jobs`"],
        );
        return abi::answer::FAILED;
    }
    s.explicit = s.file.configured();
    if !s.explicit {
        if let Some(first) = candidate(0) {
            aim(s, first);
        }
    }
    s.phase = phase::LOADING;
    0
}

/// The heap besides the param-sized tables (`[capacities] heap_per_param`
/// `base`): the allocator's rounding of the two.
const HEAP_BASE: usize = 256;

fluxor_rt::module_facts! { state: State, arena: HEAP_BASE }

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes, `syscalls` the kernel's syscall table, and `params`
/// the config TLV blob of `params_len` bytes (may be null when it is empty).
#[cfg_attr(not(feature = "host-test"), no_mangle)]
#[cfg_attr(not(feature = "host-test"), link_section = ".text.module_new")]
pub unsafe extern "C" fn module_new(
    _in_chan: i32,
    _out_chan: i32,
    _ctrl_chan: i32,
    params: *const u8,
    params_len: usize,
    state: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    if syscalls.is_null() || state.is_null() {
        return INVALID;
    }
    if state_size < core::mem::size_of::<State>() {
        return abi::answer::NO_MEMORY;
    }
    // SAFETY: the loader hands a block of at least `State`'s size, zeroed
    // here before it is read as one; every field is valid at all-zero bytes
    // but the read's descriptor, set to none before the params are applied.
    let s = unsafe {
        core::ptr::write_bytes(state, 0, core::mem::size_of::<State>());
        let s = &mut *(state as *mut State);
        s.syscalls = syscalls as *const SyscallTable;
        s.file.handle = -1;
        params_def::set_defaults(s);
        if !params.is_null() && params_len > 0 {
            params_def::parse_tlv(s, params, params_len);
        }
        s
    };
    construct(s)
}

#[cfg_attr(not(feature = "host-test"), no_mangle)]
#[cfg_attr(not(feature = "host-test"), link_section = ".text.module_step")]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    if state.is_null() {
        return StepReturn::error(abi::answer::FAILED);
    }
    // SAFETY: the kernel passes the block `module_new` initialised.
    let s = unsafe { &mut *(state as *mut State) };
    // SAFETY: set at construction to the kernel's table; not a borrow of `s`.
    let sys: &SyscallTable = unsafe { &*s.syscalls };
    if s.phase == phase::LOADING {
        if load_step(s) {
            // SAFETY: the kernel's table.
            unsafe { dev_wake_self(sys) };
        }
        if s.phase != phase::LOADING && s.waiters != 0 {
            // The bundle is settled: VERIFY answers now.
            s.waiters = WAITERS_MOVED;
        }
    }
    if s.waiters == WAITERS_MOVED {
        s.waiters = 0;
        // SAFETY: the kernel's table.
        unsafe { dev_notify_waiters(sys) };
    } else if s.waiters == WAITERS_OWED && s.phase != phase::LOADING {
        // Every walk entry was busy: one left idle is free after
        // `JOB_IDLE_MS`, when the request is told to ask again.
        s.waiters = WAITERS_MOVED;
        // SAFETY: the kernel's table.
        unsafe { dev_wake_in(sys, (JOB_IDLE_MS as u32).saturating_mul(1000)) };
    }
    StepReturn::Continue
}

/// # Safety
/// Kernel provider-dispatch entry point: `state` is the instance block this
/// module's `module_new` initialised, `arg` points to `arg_len` bytes and
/// `data` to `data_len` bytes (either may be null when its length is 0),
/// disjoint and valid for the call.
#[cfg_attr(
    not(feature = "host-test"),
    link_section = ".text.module_provider_dispatch"
)]
#[cfg_attr(not(feature = "host-test"), export_name = "module_provider_dispatch")]
pub unsafe extern "C" fn trust_store_dispatch(
    state: *mut u8,
    handle: i32,
    opcode: u32,
    arg: *mut u8,
    arg_len: usize,
    data: *mut u8,
    data_len: usize,
) -> i32 {
    if state.is_null() {
        return INVALID;
    }
    // SAFETY: the kernel passes the state block `module_new` initialised.
    let s = unsafe { &mut *(state as *mut State) };
    let a: &mut [u8] = if arg.is_null() || arg_len == 0 {
        &mut []
    } else {
        // SAFETY: the caller named `arg_len` bytes at `arg` for the call.
        unsafe { core::slice::from_raw_parts_mut(arg, arg_len) }
    };
    let d: &[u8] = if data.is_null() || data_len == 0 {
        &[]
    } else {
        // SAFETY: the caller named `data_len` bytes at `data`, disjoint
        // from `arg`, for the call.
        unsafe { core::slice::from_raw_parts(data, data_len) }
    };
    let rc = dispatch(s, handle, opcode, a, d);
    if rc == RETRY && s.waiters == 0 {
        s.waiters = WAITERS_OWED;
    }
    if s.waiters == WAITERS_MOVED || (s.waiters == WAITERS_OWED && s.phase != phase::LOADING) {
        // The notice (or the idle wait behind it) is this store's own step.
        // SAFETY: the kernel's table.
        unsafe { dev_wake_self(s.sys()) };
    }
    rc
}
