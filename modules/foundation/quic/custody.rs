// Vault-to-vault custody of a connection's continuity key (CT_QUIC), as
// `tls`'s (`tls/continuity.rs`): each flow's record is sealed under a key
// the vault derives from the continuity master (`quic-continuity-master`,
// a KDF key) for that flow and ownership epoch; a standby opens it when its
// vault holds that key — derived from the same master (a deployment that
// distributes it), or moved to it by `CMD_SC_CUSTODY`: the standby's vault
// attests a fresh recipient over the transfer's challenge (ATTEST, signed by
// its custody identity `quic-custody`), the primary's checks the evidence
// and its signature and wraps the flow's key to it bound to the attested
// composition (WRAP), the standby's unwraps it (UNWRAP) and keeps it for
// the flow until a shadow has opened with it. The key is in no frame.
//
// The primary's WRAP checks that the evidence is whole and self-consistent:
// it answers this transfer's challenge, names a fresh, unpersisted P-256
// agreement key whose thumbprint is the public key carried, and verifies
// under the signer it names. Whether that signer is the host the transfer
// was decided for, and its composition one to trust, is not this module's
// question: the coordinator answers it before it sends the WRAP. A
// recipient opens one wrapped key once and is destroyed with it, so a
// wrapped key replayed later finds no recipient to open it.

/// The continuity master (a KDF key) and the per-flow key's label.
const QCONT_MASTER_LABEL: &[u8] = b"quic-continuity-master";
const CONT_KEY_LABEL: &[u8] = b"quic/continuity";
/// This host's custody identity (a P-256 signing key).
const CUSTODY_ID_LABEL: &[u8] = b"quic-custody";
/// Key entries: derived, imported and recipient keys for the shadows and
/// the flows moving out.
pub const QCONT_KEYS: usize = 2 + 2 * MAX_SHADOW_SLOTS;

#[derive(Clone, Copy)]
pub struct ContKey {
    kind: u8,
    flow: [u8; CONT_FLOW_ID_BYTES],
    epoch: u32,
    handle: i32,
    stamp: u32,
    used: bool,
}

const KEY_FREE: u8 = 0;
const KEY_DERIVED: u8 = 1;
const KEY_IMPORTED: u8 = 2;
const KEY_RECIPIENT: u8 = 3;

pub const EMPTY_CONT_KEY: ContKey = ContKey {
    kind: KEY_FREE,
    flow: [0; CONT_FLOW_ID_BYTES],
    epoch: 0,
    handle: -1,
    stamp: 0,
    used: false,
};

unsafe fn cont_vault_open_or_generate(
    sys: &SyscallTable,
    suite: u16,
    usage: u32,
    label: &[u8],
    pub_out: &mut [u8],
) -> i32 {
    let mut arg = [0u8; kv::open::MAX_ARG];
    let req = kv::open::Request {
        suite,
        usage,
        flags: 0,
        label,
    };
    let Some(n) = kv::open::encode(&mut arg, &req) else {
        return abi::answer::FAILED;
    };
    (sys.provider_call)(
        -1,
        kv::OPEN_OR_GENERATE,
        arg.as_mut_ptr(),
        n,
        pub_out.as_mut_ptr(),
        pub_out.len(),
    )
}

/// Free a vault handle.
unsafe fn cont_vault_destroy(sys: &SyscallTable, handle: i32) {
    if handle >= 0 {
        let _ = (sys.provider_call)(
            handle,
            kv::DESTROY,
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
            0,
        );
    }
}

/// The continuity master's handle, opening (or generating) it on first use;
/// the vault's negative answer when it cannot answer (`RETRY` while a
/// master it just made is not yet durable).
unsafe fn cont_master(s: &mut QuicState) -> i32 {
    if s.continuity.master >= 0 {
        return s.continuity.master;
    }
    let sys = &*s.syscalls;
    s.continuity.master = cont_vault_open_or_generate(
        sys,
        kv::suite::KDF_KEY,
        kv::usage::DERIVE | kv::usage::PERSIST,
        QCONT_MASTER_LABEL,
        &mut [],
    );
    s.continuity.master
}

/// Derive `flow`'s sealing key at `epoch` from the master: an AEAD key that
/// seals, opens and may leave this vault wrapped to an attested recipient.
unsafe fn cont_derive_key(s: &mut QuicState, flow: &[u8; CONT_FLOW_ID_BYTES], epoch: u32) -> i32 {
    let master = cont_master(s);
    if master < 0 {
        return master;
    }
    let mut ctx = [0u8; CONT_FLOW_ID_BYTES + 4];
    ctx[..CONT_FLOW_ID_BYTES].copy_from_slice(flow);
    ctx[CONT_FLOW_ID_BYTES..].copy_from_slice(&epoch.to_le_bytes());
    let mut arg = [0u8; kv::derive::LABEL + 16 + CONT_FLOW_ID_BYTES + 4];
    let req = kv::derive::Request {
        suite: kv::suite::AEAD_KEY,
        usage: kv::usage::SEAL | kv::usage::OPEN | kv::usage::WRAP,
        label: CONT_KEY_LABEL,
        context: &ctx,
    };
    let Some(n) = kv::derive::encode(&mut arg, &req) else {
        return abi::answer::FAILED;
    };
    let sys = &*s.syscalls;
    let rc = (sys.provider_call)(
        master,
        kv::DERIVE,
        arg.as_mut_ptr(),
        n,
        core::ptr::null_mut(),
        0,
    );
    if rc < 0 {
        abi::answer::FAILED
    } else {
        rc
    }
}

/// Whether a live connection or a shadow of this instance is `(flow, epoch)`.
fn cont_key_referenced(s: &QuicState, k: &ContKey) -> bool {
    s.conns
        .iter()
        .any(|c| c.phase != ConnPhase::Idle && c.cont_epoch == k.epoch && c.cont_flow_id == k.flow)
        || s.continuity
            .shadows
            .iter()
            .any(|sd| sd.phase != ShadowPhase::Free && sd.epoch == k.epoch && sd.flow_id == k.flow)
}

/// The key entry of `kind` (a mask of kinds) for `(flow, epoch)`.
fn cont_key_find(s: &QuicState, kinds: &[u8], flow: &[u8], epoch: u32) -> Option<usize> {
    s.continuity
        .keys
        .iter()
        .position(|k| kinds.contains(&k.kind) && k.epoch == epoch && flow_eq(&k.flow, flow))
}

/// A free key entry: an empty one, else the one least worth keeping — a
/// derived key nothing references (it can be derived again), then the
/// oldest entry nothing references. `None` when every one is in use.
unsafe fn cont_key_alloc(s: &mut QuicState) -> Option<usize> {
    if let Some(i) = s.continuity.keys.iter().position(|k| k.kind == KEY_FREE) {
        return Some(i);
    }
    let mut pick: Option<usize> = None;
    let mut i = 0;
    while i < QCONT_KEYS {
        let k = s.continuity.keys[i];
        if !cont_key_referenced(s, &k) {
            let better = match pick {
                None => true,
                Some(p) => {
                    let q = &s.continuity.keys[p];
                    (k.kind == KEY_DERIVED && q.kind != KEY_DERIVED)
                        || ((k.kind == KEY_DERIVED) == (q.kind == KEY_DERIVED) && k.stamp < q.stamp)
                }
            };
            if better {
                pick = Some(i);
            }
        }
        i += 1;
    }
    let p = pick?;
    cont_key_free(s, p);
    Some(p)
}

unsafe fn cont_key_free(s: &mut QuicState, i: usize) {
    let sys = &*s.syscalls;
    cont_vault_destroy(sys, s.continuity.keys[i].handle);
    s.continuity.keys[i] = EMPTY_CONT_KEY;
}

unsafe fn cont_key_put(
    s: &mut QuicState,
    i: usize,
    kind: u8,
    flow: &[u8; CONT_FLOW_ID_BYTES],
    epoch: u32,
    handle: i32,
) {
    s.continuity.key_stamp = s.continuity.key_stamp.wrapping_add(1);
    s.continuity.keys[i] = ContKey {
        kind,
        flow: *flow,
        epoch,
        handle,
        stamp: s.continuity.key_stamp,
        used: false,
    };
}

/// The sealing key of `(flow, epoch)`: one a custody transfer brought, else
/// this vault's derivation from its master. -1 when neither is possible.
unsafe fn cont_flow_key(s: &mut QuicState, flow: &[u8; CONT_FLOW_ID_BYTES], epoch: u32) -> i32 {
    if let Some(i) = cont_key_find(s, &[KEY_IMPORTED], flow, epoch) {
        s.continuity.keys[i].used = true;
        return s.continuity.keys[i].handle;
    }
    if let Some(i) = cont_key_find(s, &[KEY_DERIVED], flow, epoch) {
        return s.continuity.keys[i].handle;
    }
    let Some(i) = cont_key_alloc(s) else {
        return abi::answer::FAILED;
    };
    let h = cont_derive_key(s, flow, epoch);
    if h < 0 {
        return if h == answer::RETRY {
            h
        } else {
            abi::answer::FAILED
        };
    }
    cont_key_put(s, i, KEY_DERIVED, flow, epoch, h);
    h
}

/// Let go of keys nothing needs: a derived key no connection or shadow is
/// keyed by, and an unwrapped one whose shadow has opened with it and gone.
/// A recipient waits for its UNWRAP (or for eviction).
pub(crate) unsafe fn cont_keys_sweep(s: &mut QuicState) {
    let mut i = 0;
    while i < QCONT_KEYS {
        let k = s.continuity.keys[i];
        let stale = match k.kind {
            KEY_DERIVED => !cont_key_referenced(s, &k),
            KEY_IMPORTED => k.used && !cont_key_referenced(s, &k),
            _ => false,
        };
        if stale {
            cont_key_free(s, i);
        }
        i += 1;
    }
}

unsafe fn custody_reply(
    s: &mut QuicState,
    flow: &[u8],
    epoch: u32,
    op: u8,
    status: u8,
    reason: u8,
    bytes: &[u8],
) {
    let mut body = [0u8; 2 + sc::custody::EVIDENCE_MAX];
    let n = bytes.len().min(sc::custody::EVIDENCE_MAX);
    body[0] = op;
    body[1] = reason;
    body[2..2 + n].copy_from_slice(&bytes[..n]);
    let _ = cont_reply(s, flow, epoch, sc::CR_CUSTODY, status, &body[..2 + n]);
}

/// This host's custody identity and its public key, opened on first use:
/// its handle, `RETRY` or `BUSY` while the vault is still answering it
/// (the identical call is made again at the next step), else `FAILED`.
unsafe fn custody_signer(s: &mut QuicState) -> i32 {
    if s.continuity.signer_open {
        return s.continuity.signer;
    }
    let sys = &*s.syscalls;
    let mut pubk = [0u8; sc::custody::PUB_LEN];
    let h = cont_vault_open_or_generate(
        sys,
        kv::suite::P256,
        kv::usage::SIGN | kv::usage::EXPORT_PUBLIC | kv::usage::PERSIST,
        CUSTODY_ID_LABEL,
        &mut pubk,
    );
    if h == answer::RETRY || h == abi::answer::BUSY {
        return h;
    }
    if h < 0 {
        return abi::answer::FAILED;
    }
    s.continuity.signer = h;
    s.continuity.signer_pub = pubk;
    s.continuity.signer_open = true;
    h
}

unsafe fn handle_custody(s: &mut QuicState, p: &[u8]) {
    use sc::custody as cu;
    if p.len() < sc::FLOW_HEADER_LEN + 1 {
        return;
    }
    let mut flow = [0u8; CONT_FLOW_ID_BYTES];
    flow.copy_from_slice(&p[..16]);
    let epoch = u32::from_le_bytes([p[16], p[17], p[18], p[19]]);
    let op = p[20];
    let body = &p[21..];
    if op == cu::ATTEST && custody_attest_pending(s) && p.len() == CUSTODY_ATTEST_CMD_LEN {
        s.continuity.attest_held[..p.len()].copy_from_slice(p);
        s.continuity.attest_held_len = p.len() as u8;
        return;
    }
    let r = match op {
        cu::ATTEST => custody_attest(s, &flow, epoch, body),
        cu::WRAP => custody_wrap(s, &flow, epoch, body),
        cu::UNWRAP => custody_unwrap(s, &flow, epoch, body),
        _ => Err((sc::STATUS_UNSUPPORTED, 0)),
    };
    let r = match r {
        Err(VAULT_PENDING) if hold_for_vault(s, sc::CMD_SC_CUSTODY, p, CONT_VAULT_MS) => return,
        Err(VAULT_JOB) if hold_for_vault(s, sc::CMD_SC_CUSTODY, p, CUSTODY_VAULT_MS) => return,
        Err(VAULT_PENDING) | Err(VAULT_JOB) => Err((sc::STATUS_NO_CAPACITY, cu::why::VAULT)),
        r => r,
    };
    if let Err((status, reason)) = r {
        custody_reply(s, &flow, epoch, op, status, reason, &[]);
    }
}

type CustodyResult = Result<(), (u8, u8)>;

/// A custody op waiting on the vault to make the continuity master durable
/// (`hold_for_vault`); never answered.
const VAULT_PENDING: (u8, u8) = (sc::STATUS_NOT_READY, sc::custody::why::VAULT);

/// A custody op whose vault call is a job under way, or waits on another
/// (`RETRY`, `BUSY`): the command is held and made again, identically, at
/// the next step (`hold_for_vault`); never answered.
const VAULT_JOB: (u8, u8) = (sc::STATUS_NOT_READY, 0);

/// Milliseconds a command may wait for the vault to make the continuity
/// master durable before it is refused (`ContinuityState::vault_held`):
/// the medium's write, not a computation, so only a store that has stopped
/// answering is given up on.
const CONT_VAULT_MS: u64 = 5_000;

/// The largest command held for the vault: a custody WRAP (flow header,
/// op, challenge, the vouched signer, evidence).
pub const VAULT_HELD_MAX: usize =
    sc::FLOW_HEADER_LEN + 1 + 32 + sc::custody::PUB_LEN + sc::custody::EVIDENCE_MAX;

/// A command the vault cannot answer yet (`RETRY`, `BUSY`) is held whole
/// and handled again at the next step, the commands behind it unread.
/// False once it has waited `limit_ms`: it is answered as refused.
unsafe fn hold_for_vault(s: &mut QuicState, msg_type: u8, p: &[u8], limit_ms: u64) -> bool {
    let now = dev_millis(&*s.syscalls).max(1);
    let c = &mut s.continuity;
    if c.vault_held_since == 0 {
        c.vault_held_since = now;
    }
    if p.len() > VAULT_HELD_MAX || now.wrapping_sub(c.vault_held_since) > limit_ms {
        return false;
    }
    c.vault_held[..p.len()].copy_from_slice(p);
    c.vault_held_len = p.len() as u16;
    c.vault_held_type = msg_type;
    true
}

/// A custody ATTEST in flight (`ContinuityState::attest`): four vault
/// calls in turn — the custody identity opened, the recipient made, its
/// record taken over the challenge, the record signed. A vault that bounds
/// its calls runs each as a job of several, so each is issued once a step,
/// the identical call each time (`custody_attest_step`), and the evidence
/// is answered when the signature arrives.
#[derive(Clone, Copy)]
pub struct CustodyAttest {
    /// The vault call the ATTEST waits on (`ATTEST_*`); `ATTEST_IDLE` when
    /// none is in flight.
    phase: u8,
    /// The phase's call has answered `RETRY` or `BUSY`: it ran as a vault
    /// job, and the phase after it starts at the next step.
    waited: bool,
    /// The recipient the record attests; -1 until it is made.
    recipient: i32,
    name: [u8; CONT_FLOW_ID_BYTES],
    epoch: u32,
    /// When the ATTEST arrived (`dev_millis`).
    since_ms: u64,
    /// The transfer's challenge: the input every `ATTEST_KEY` repeats.
    challenge: [u8; 32],
    rpub: [u8; sc::custody::PUB_LEN],
    record: [u8; sc::custody::RECORD_LEN],
    /// The record's SHA-256: the input every SIGN of the job repeats.
    digest: [u8; 32],
}

/// No ATTEST in flight.
const ATTEST_IDLE: u8 = 0;
/// Opening the custody identity (`OPEN_OR_GENERATE`).
const ATTEST_SIGNER: u8 = 1;
/// Making the recipient (`GENERATE`).
const ATTEST_RECIPIENT: u8 = 2;
/// Taking the recipient's record over the challenge (`ATTEST_KEY`).
const ATTEST_RECORD: u8 = 3;
/// Signing the record's digest with the custody identity (`SIGN`).
const ATTEST_SIGN: u8 = 4;

pub const NO_CUSTODY_ATTEST: CustodyAttest = CustodyAttest {
    phase: ATTEST_IDLE,
    waited: false,
    recipient: -1,
    name: [0; CONT_FLOW_ID_BYTES],
    epoch: 0,
    since_ms: 0,
    challenge: [0; 32],
    rpub: [0; sc::custody::PUB_LEN],
    record: [0; sc::custody::RECORD_LEN],
    digest: [0; 32],
};

/// An ATTEST command's payload: the flow header, the op and the challenge.
/// One that arrives while another is in flight is held whole until that
/// one is answered (`ContinuityState::attest_held`).
pub const CUSTODY_ATTEST_CMD_LEN: usize = sc::FLOW_HEADER_LEN + 1 + 32;

/// Milliseconds a custody op's vault work may take before it is refused:
/// an ATTEST's calls together, a WRAP's or an UNWRAP's one. Wall-clock, not
/// steps: how many steps the vault's jobs need depends on the target, how
/// many a second holds on the graph's tick. Generous against the slowest
/// target's P-256 work, so only a vault that has stopped answering is
/// given up on.
const CUSTODY_VAULT_MS: u64 = 30_000;

/// Whether an ATTEST is in flight.
fn custody_attest_pending(s: &QuicState) -> bool {
    s.continuity.attest.phase != ATTEST_IDLE
}

/// Whether a custody op waits on the vault: an ATTEST in flight, or a WRAP
/// or UNWRAP held for its job (`hold_for_vault`).
#[cfg(feature = "host-test")]
fn custody_pending(s: &QuicState) -> bool {
    custody_attest_pending(s)
        || (s.continuity.vault_held_len != 0 && s.continuity.vault_held_type == sc::CMD_SC_CUSTODY)
}

/// ATTEST `[challenge:32]`: a fresh recipient under `name`, its record
/// taken from the vault and signed by the custody identity, a vault call a
/// phase (`custody_attest_step`); the evidence is answered when the
/// signature arrives.
unsafe fn custody_attest(
    s: &mut QuicState,
    name: &[u8; CONT_FLOW_ID_BYTES],
    epoch: u32,
    body: &[u8],
) -> CustodyResult {
    use sc::custody as cu;
    if body.len() != 32 {
        return Err((sc::STATUS_CORRUPT, cu::why::EVIDENCE));
    }
    // A later ATTEST under the same name replaces the recipient.
    if let Some(i) = cont_key_find(s, &[KEY_RECIPIENT], name, epoch) {
        cont_key_free(s, i);
    }
    let mut job = NO_CUSTODY_ATTEST;
    job.phase = ATTEST_SIGNER;
    job.challenge.copy_from_slice(body);
    job.name = *name;
    job.epoch = epoch;
    job.since_ms = dev_millis(&*s.syscalls);
    s.continuity.attest = job;
    custody_attest_step(s);
    Ok(())
}

/// The ATTEST's call for its phase, made from what the job holds so every
/// repeat is the identical call; an answer that completes the phase is
/// taken into the job, a signature into `sig`. The vault's answer.
unsafe fn custody_attest_call(s: &mut QuicState, sig: &mut [u8; sc::custody::SIG_MAX]) -> i32 {
    use sc::custody as cu;
    // Every phase is paced work in the vault, on the step's share.
    if !claim_step_share(s) {
        return abi::answer::RETRY;
    }
    let sys = &*s.syscalls;
    match s.continuity.attest.phase {
        ATTEST_SIGNER => custody_signer(s),
        ATTEST_RECIPIENT => {
            let mut rpub = [0u8; cu::PUB_LEN];
            let mut g = kv::generate::encode(
                kv::suite::P256,
                kv::usage::AGREE | kv::usage::EXPORT_PUBLIC,
                0,
            );
            let h = (sys.provider_call)(
                -1,
                kv::GENERATE,
                g.as_mut_ptr(),
                g.len(),
                rpub.as_mut_ptr(),
                rpub.len(),
            );
            if h >= 0 {
                if kv::generate::len(&g) != Some(cu::PUB_LEN) {
                    cont_vault_destroy(sys, h);
                    return abi::answer::FAILED;
                }
                s.continuity.attest.recipient = h;
                s.continuity.attest.rpub = rpub;
            }
            h
        }
        ATTEST_RECORD => {
            // The vault's record of the recipient over the challenge, which
            // the custody identity signs (P-256: ECDSA over the record's
            // SHA-256).
            let mut record = [0u8; cu::RECORD_LEN];
            let mut a = [0u8; kv::attest_key::ARG_LEN];
            a.copy_from_slice(&s.continuity.attest.challenge);
            let rc = (sys.provider_call)(
                s.continuity.attest.recipient,
                kv::ATTEST_KEY,
                a.as_mut_ptr(),
                a.len(),
                record.as_mut_ptr(),
                record.len(),
            );
            if rc >= 0 {
                if rc != cu::RECORD_LEN as i32 {
                    return abi::answer::FAILED;
                }
                s.continuity.attest.record = record;
                s.continuity.attest.digest = sha256(&record);
            }
            rc
        }
        _ => {
            sig.fill(0);
            sig[..32].copy_from_slice(&s.continuity.attest.digest);
            let mut arg = kv::sign::encode(kv::sign_mode::DIGEST, 32);
            let rc = (sys.provider_call)(
                s.continuity.signer,
                kv::SIGN,
                arg.as_mut_ptr(),
                arg.len(),
                sig.as_mut_ptr(),
                sig.len(),
            );
            if rc >= 0 && rc != cu::SIG_MAX as i32 {
                return abi::answer::FAILED;
            }
            rc
        }
    }
}

/// Advance the ATTEST in flight: its phase's vault call, the identical
/// call each step while it answers `RETRY` or `BUSY`, until every phase has
/// answered — then the recipient is kept under its name and the evidence
/// answered — or one refuses, or the whole outlasts `CUSTODY_VAULT_MS`. A
/// phase answered on its first call goes on to the next in the same step;
/// one that ran as a vault job leaves the next to the next step, so a step
/// spends one job's share of the vault. An ATTEST held meanwhile is handled
/// once this one is answered.
unsafe fn custody_attest_step(s: &mut QuicState) {
    if !custody_attest_pending(s) {
        return;
    }
    let mut sig = [0u8; sc::custody::SIG_MAX];
    loop {
        let rc = custody_attest_call(s, &mut sig);
        if rc == answer::RETRY || rc == abi::answer::BUSY {
            let since = s.continuity.attest.since_ms;
            if dev_millis(&*s.syscalls).wrapping_sub(since) > CUSTODY_VAULT_MS {
                custody_attest_end(s, false, &sig);
            } else {
                s.continuity.attest.waited = true;
            }
            return;
        }
        if rc < 0 {
            custody_attest_end(s, false, &sig);
            return;
        }
        if s.continuity.attest.phase == ATTEST_SIGN {
            custody_attest_end(s, true, &sig);
            return;
        }
        s.continuity.attest.phase += 1;
        if s.continuity.attest.waited {
            s.continuity.attest.waited = false;
            return;
        }
    }
}

/// End the ATTEST in flight: `signed`, with the custody identity's
/// signature `sig` over its record, keep the recipient under its name and
/// answer the evidence; unsigned, or with no key entry to keep it in,
/// destroy the recipient and answer the refusal. Then handle an ATTEST held
/// behind it.
unsafe fn custody_attest_end(s: &mut QuicState, signed: bool, sig: &[u8; sc::custody::SIG_MAX]) {
    use sc::custody as cu;
    let job = s.continuity.attest;
    s.continuity.attest = NO_CUSTODY_ATTEST;
    let slot = if signed { cont_key_alloc(s) } else { None };
    match slot {
        Some(slot) => {
            let sig_len = cu::SIG_MAX;
            let mut ev = [0u8; cu::EVIDENCE_MAX];
            ev[..cu::RECORD_LEN].copy_from_slice(&job.record);
            ev[cu::RECIPIENT..cu::RECIPIENT + cu::PUB_LEN].copy_from_slice(&job.rpub);
            ev[cu::SIGNER..cu::SIGNER + cu::PUB_LEN].copy_from_slice(&s.continuity.signer_pub);
            ev[cu::SIG_LEN..cu::SIG_LEN + 2].copy_from_slice(&(sig_len as u16).to_le_bytes());
            ev[cu::SIG..cu::SIG + sig_len].copy_from_slice(sig);
            cont_key_put(s, slot, KEY_RECIPIENT, &job.name, job.epoch, job.recipient);
            custody_reply(
                s,
                &job.name,
                job.epoch,
                cu::ATTEST,
                sc::STATUS_OK,
                0,
                &ev[..cu::SIG + sig_len],
            );
        }
        None => {
            cont_vault_destroy(&*s.syscalls, job.recipient);
            custody_reply(
                s,
                &job.name,
                job.epoch,
                cu::ATTEST,
                sc::STATUS_NO_CAPACITY,
                cu::why::VAULT,
                &[],
            );
        }
    }
    let held = s.continuity.attest_held_len as usize;
    if held != 0 {
        let cmd = s.continuity.attest_held;
        s.continuity.attest_held_len = 0;
        handle_custody(s, &cmd[..held]);
    }
}

/// WRAP `[challenge:32][signer:65][evidence]`: the flow's sealing key,
/// wrapped to the attested recipient.
unsafe fn custody_wrap(
    s: &mut QuicState,
    flow: &[u8; CONT_FLOW_ID_BYTES],
    epoch: u32,
    body: &[u8],
) -> CustodyResult {
    use sc::custody as cu;
    let refuse = |why| Err((sc::STATUS_CORRUPT, why));
    if body.len() < 32 + cu::PUB_LEN + cu::SIG + 1
        || body.len() > 32 + cu::PUB_LEN + cu::EVIDENCE_MAX
    {
        return refuse(cu::why::EVIDENCE);
    }
    let challenge = &body[..32];
    // The custody identity the coordinator's authority vouched for: the
    // evidence must be signed by it, and name it. The key the evidence
    // carries decides nothing by itself.
    let vouched = &body[32..32 + cu::PUB_LEN];
    let ev = &body[32 + cu::PUB_LEN..];
    let sig_len = u16::from_le_bytes([ev[cu::SIG_LEN], ev[cu::SIG_LEN + 1]]) as usize;
    if sig_len != cu::SIG_MAX || cu::SIG + sig_len != ev.len() {
        return refuse(cu::why::EVIDENCE);
    }
    let record = &ev[..cu::RECORD_LEN];
    let recipient = &ev[cu::RECIPIENT..cu::RECIPIENT + cu::PUB_LEN];
    let signer = &ev[cu::SIGNER..cu::SIGNER + cu::PUB_LEN];
    let sig = &ev[cu::SIG..];
    if signer != vouched {
        return refuse(cu::why::SIGNATURE);
    }
    use kv::attest_key as ak;
    if record[..4] != ak::MAGIC {
        return refuse(cu::why::EVIDENCE);
    }
    if record[ak::R_CHALLENGE..ak::R_CHALLENGE + 32] != *challenge {
        return refuse(cu::why::CHALLENGE);
    }
    let usage = u32::from_le_bytes([
        record[ak::R_USAGE],
        record[ak::R_USAGE + 1],
        record[ak::R_USAGE + 2],
        record[ak::R_USAGE + 3],
    ]);
    let suite = u16::from_le_bytes([record[ak::R_SUITE], record[ak::R_SUITE + 1]]);
    if suite != kv::suite::P256
        || usage & kv::usage::AGREE == 0
        || usage & (kv::usage::PERSIST | kv::usage::WRAP) != 0
        || record[ak::R_PERSISTED] != 0
        || record[ak::R_THUMBPRINT..ak::R_THUMBPRINT + 32] != sha256(recipient)
    {
        return refuse(cu::why::RECIPIENT);
    }
    let sys = &*s.syscalls;
    // VERIFY with the signer's public key: `data` = digest ‖ sig ‖ pub.
    let digest = sha256(record);
    let mut v = [0u8; 32 + cu::SIG_MAX + cu::PUB_LEN];
    v[..32].copy_from_slice(&digest);
    v[32..32 + cu::SIG_MAX].copy_from_slice(sig);
    v[32 + cu::SIG_MAX..].copy_from_slice(signer);
    let mut va = kv::verify::encode(32, cu::SIG_MAX as u16, cu::PUB_LEN as u16);
    if (sys.provider_call)(
        -1,
        kv::VERIFY,
        va.as_mut_ptr(),
        va.len(),
        v.as_mut_ptr(),
        v.len(),
    ) != 1
    {
        return refuse(cu::why::SIGNATURE);
    }
    // The flow must be a live connection of this instance at this epoch:
    // the key it seals under is what moves.
    let Some(idx) = find_live_by_flow(s, flow) else {
        return Err((sc::STATUS_UNKNOWN_SESSION, cu::why::NO_FLOW));
    };
    if s.conns[idx].cont_epoch != epoch {
        return Err((sc::STATUS_STALE_EPOCH, cu::why::NO_FLOW));
    }
    let key = cont_flow_key(s, flow, epoch);
    if key == answer::RETRY {
        return Err(VAULT_PENDING);
    }
    if key < 0 {
        return Err((sc::STATUS_NO_CAPACITY, cu::why::VAULT));
    }
    let mut blob = [0u8; cu::WRAPPED_LEN];
    let mut dest = [0u8; kv::wrap::EPH_PUB_LEN];
    dest.copy_from_slice(recipient);
    let mut attest = [0u8; 32];
    attest.copy_from_slice(&record[ak::R_COMPOSITION..ak::R_COMPOSITION + 32]);
    let mut w = kv::key_wrap::encode(&dest, &attest);
    let sys = &*s.syscalls;
    let rc = (sys.provider_call)(
        key,
        kv::KEY_WRAP,
        w.as_mut_ptr(),
        w.len(),
        blob.as_mut_ptr(),
        blob.len(),
    );
    if rc == answer::RETRY || rc == abi::answer::BUSY {
        return Err(VAULT_JOB);
    }
    if rc != cu::WRAPPED_LEN as i32 {
        return Err((sc::STATUS_NO_CAPACITY, cu::why::VAULT));
    }
    custody_reply(s, flow, epoch, cu::WRAP, sc::STATUS_OK, 0, &blob);
    Ok(())
}

/// UNWRAP `[name:16][wrapped]`: the key the recipient `name` was attested
/// for, held for `(flow, epoch)` until a shadow imports with it.
unsafe fn custody_unwrap(
    s: &mut QuicState,
    flow: &[u8; CONT_FLOW_ID_BYTES],
    epoch: u32,
    body: &[u8],
) -> CustodyResult {
    use sc::custody as cu;
    if body.len() != 16 + cu::WRAPPED_LEN {
        return Err((sc::STATUS_CORRUPT, cu::why::EVIDENCE));
    }
    let name = &body[..16];
    let blob = &body[16..];
    let Some(ri) = cont_key_find(s, &[KEY_RECIPIENT], name, epoch) else {
        return Err((sc::STATUS_UNKNOWN_SESSION, cu::why::NO_RECIPIENT));
    };
    let recipient = s.continuity.keys[ri].handle;
    let sys = &*s.syscalls;
    // Unwrapped over a copy, so a repeat of the call sends the held
    // command's bytes again.
    let mut u = [0u8; cu::WRAPPED_LEN];
    u.copy_from_slice(blob);
    let key = (sys.provider_call)(
        recipient,
        kv::KEY_UNWRAP,
        core::ptr::null_mut(),
        0,
        u.as_mut_ptr(),
        u.len(),
    );
    if key == answer::RETRY || key == abi::answer::BUSY {
        return Err(VAULT_JOB);
    }
    if key < 0 {
        return Err((sc::STATUS_CORRUPT, cu::why::VAULT));
    }
    // The recipient has opened its one object and is spent, whatever it
    // held.
    cont_vault_destroy(sys, recipient);
    s.continuity.keys[ri] = EMPTY_CONT_KEY;
    // It must be a sealing key, as the primary's are.
    let mut d = [0u8; kv::describe::ARG_LEN];
    let rc = (sys.provider_call)(
        key,
        kv::DESCRIBE,
        d.as_mut_ptr(),
        d.len(),
        core::ptr::null_mut(),
        0,
    );
    let (suite, usage) = kv::describe::parse(&d).map_or((0, 0), |x| (x.suite, x.usage));
    if rc < 0
        || suite != kv::suite::AEAD_KEY
        || usage & (kv::usage::SEAL | kv::usage::OPEN) != kv::usage::SEAL | kv::usage::OPEN
    {
        cont_vault_destroy(sys, key);
        return Err((sc::STATUS_CORRUPT, cu::why::VAULT));
    }
    // Its slot holds the flow's key now.
    while let Some(i) = cont_key_find(s, &[KEY_IMPORTED, KEY_DERIVED], flow, epoch) {
        cont_key_free(s, i);
    }
    cont_key_put(s, ri, KEY_IMPORTED, flow, epoch, key);
    custody_reply(s, flow, epoch, cu::UNWRAP, sc::STATUS_OK, 0, &[]);
    Ok(())
}
