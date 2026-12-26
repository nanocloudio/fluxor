// A served identity whose key is born in the vault and whose certificate
// arrives at runtime.
//
// `identity_label` names a P-256 key the vault opens, or generates the first
// time (`OPEN_OR_GENERATE`, SIGN | EXPORT_PUBLIC | PERSIST). The private half
// never exists outside the vault: CertificateVerify signs through it exactly
// as a `key_file` identity deposited at construction does. What the graph
// cannot embed is the certificate, because the key did not exist when the
// graph was built — so the instance asks for one.
//
//   identity_req  out[4]  [0x5B][len:2 LE = 65][SEC1 uncompressed point]
//                         every ID_REQ_PERIOD_MS while uncertified, and again
//                         once two thirds of the certificate's lifetime have
//                         passed (the current one is served meanwhile)
//   identity_cert in[3]   [0x5C][len:2 LE][leaf DER ‖ issuer DER ‖ …]
//                         the chain presented to peers, leaf first
//
// With `identity_request: csr` the request is a PKCS#10 instead of the bare
// point, so an issuer that takes proof of possession can have it:
//
//   identity_req  out[4]  [0x5D][len:2 LE][CertificationRequest DER]
//                         version 0, subject `CN=<identity_subject>` (empty
//                         when unset), the key's SubjectPublicKeyInfo, no
//                         attributes, signed ecdsa-with-SHA256 in the vault
//
// The vault signs exactly one shape here, built by this module from the key
// it holds and a subject from its params: the request asserts nothing but
// "this key, under this name", which a certificate for the key asserts
// anyway. No other module, and no caller-supplied bytes, reach the key's
// signature. It is built once per key and sent again as it is; a request is
// public, and replaying it gains nothing without the key.
//
// Both ports carry net_proto-framed messages. A chain is read off
// `identity_cert` only once its whole frame is buffered, and a frame larger
// than the inbox is dropped whole, so the port never holds part of one.
//
// A chain is taken only when its leaf parses and certifies THIS key; any
// other is dropped and counted, so a confused or hostile issuer cannot make
// the instance present a certificate it cannot prove possession of. Under
// `trust_issuer` it must also be a certification path from the leaf up to
// its last certificate, which becomes a trust anchor. Until a
// chain is taken no handshake proceeds past the point where one would be
// presented: there is nothing honest to present.
//
// A vault that is not yet readable (`RETRY` while the node's store comes up)
// is retried; no key is generated in its place, since one generated now would
// be replaced by the persisted one later and every certificate for it lost.

const ID_MSG_REQ: u8 = 0x5B;
const ID_MSG_CERT: u8 = 0x5C;
const ID_MSG_CSR: u8 = 0x5D;
/// `identity_request`: what `identity_req` carries.
const ID_REQUEST_POINT: u8 = 0;
const ID_REQUEST_CSR: u8 = 1;
/// Longest `identity_subject` (a CN): a request stays one short-form name.
pub const IDENTITY_SUBJECT_MAX: usize = 64;
/// Largest request this module builds: a 64-byte CN, the key, a 72-byte
/// signature and their DER, rounded up.
const ID_CSR_MAX: usize = 288;
/// Between certificate requests, and between vault retries after a refusal.
const ID_REQ_PERIOD_MS: u64 = 1000;
/// Between vault retries while the store is not yet readable.
const ID_OPEN_RETRY_MS: u64 = 100;
pub const IDENTITY_LABEL_MAX: usize = 64;
const ID_POINT_LEN: usize = 65;

/// No label: the identity, if any, came from `cert_file` / `key_file`.
const ID_NONE: u8 = 0;
/// The key is not open yet.
const ID_OPENING: u8 = 1;
/// The key is open; no certificate has been taken.
const ID_UNCERTIFIED: u8 = 2;
/// A certificate for the key is held and presented.
const ID_CERTIFIED: u8 = 3;

/// The label-held identity's state, embedded in `TlsState`.
struct LabelIdentity {
    label: [u8; IDENTITY_LABEL_MAX],
    label_len: u8,
    /// The label was longer than `IDENTITY_LABEL_MAX`; construction refuses.
    overflow: u8,
    state: u8,
    point: [u8; ID_POINT_LEN],
    /// `dev_millis` at which the next open attempt / request is due.
    next_at: u64,
    /// `dev_millis` after which the held certificate is renewed; 0 = never.
    renew_at: u64,
    /// Chains dropped because they did not certify this key or did not parse.
    refused: u32,
    /// Handshakes refused because no certificate was held yet.
    early: u32,
    /// Client dials refused (`RETRY`) because no certificate was held yet.
    early_dials: u32,
    /// `trust_issuer`: the held chain's issuer is also a trust anchor.
    trust_issuer: u8,
    /// Anchors the graph configured; an adopted issuer sits after them.
    static_anchors: u8,
    /// Bumped each time an issuer is written to the adopted slot. A walk
    /// records it with the anchor it chose (`DeferredLinks::generation`),
    /// so a link still stepping when a renewal writes over the slot fails
    /// cleanly instead of reading key bytes from a different anchor.
    adopted_generation: u32,
    /// `identity_request` (ID_REQUEST_*); out of range refuses construction.
    request_form: u8,
    subject: [u8; IDENTITY_SUBJECT_MAX],
    subject_len: u8,
    /// `identity_subject` was longer than `IDENTITY_SUBJECT_MAX` or not
    /// printable; construction refuses.
    subject_bad: u8,
    /// The signed request, once built (`csr_len` > 0); one per key. Before
    /// then, its unsigned info (`csr_info_len` > 0) while the vault signs
    /// `csr_digest`, built once rather than on every call of the signature.
    csr: [u8; ID_CSR_MAX],
    csr_len: u16,
    csr_info_len: u16,
    csr_digest: [u8; 32],
    /// The vault refused to sign the request; said once.
    csr_refused: u8,
    /// One `identity_cert` frame: its net_proto header, then the chain
    /// (`ID_INBOX_BYTES`). Taken from the heap only where a graph wires
    /// `identity_cert` (`carve_tables`); empty otherwise, so a frame cannot
    /// arrive into it.
    inbox: HeapTable<u8>,
    /// `trust_issuer`: the issuer path of the chain in `inbox`, checked a
    /// link at a time over steps. Taken from the heap only where
    /// `trust_issuer` is set (`carve_tables`).
    issuer: HeapTable<IssuerCheck>,
}

impl LabelIdentity {
    fn set_label(&mut self, d: &[u8]) {
        if d.len() > IDENTITY_LABEL_MAX {
            self.overflow = 1;
            return;
        }
        // SAFETY: d.len() <= IDENTITY_LABEL_MAX, checked above.
        unsafe { core::ptr::copy_nonoverlapping(d.as_ptr(), self.label.as_mut_ptr(), d.len()) };
        self.label_len = d.len() as u8;
    }
    fn configured(&self) -> bool {
        self.label_len > 0
    }
    fn set_subject(&mut self, d: &[u8]) {
        // A CN of printable ASCII: the request carries it as a UTF8String,
        // and a name an issuer cannot read back as text is no name.
        if d.len() > IDENTITY_SUBJECT_MAX || d.iter().any(|&c| !(0x20..0x7F).contains(&c)) {
            self.subject_bad = 1;
            return;
        }
        // SAFETY: d.len() <= IDENTITY_SUBJECT_MAX, checked above.
        unsafe { core::ptr::copy_nonoverlapping(d.as_ptr(), self.subject.as_mut_ptr(), d.len()) };
        self.subject_len = d.len() as u8;
    }
}

// ── The PKCS#10 request (RFC 2986), in the one shape this module builds ──

const DER_SPKI_P256_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A,
    0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];
/// AlgorithmIdentifier ecdsa-with-SHA256, parameters absent (RFC 5758).
const DER_ALG_ECDSA_SHA256: [u8; 12] = [
    0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02,
];
const DER_OID_CN: [u8; 5] = [0x06, 0x03, 0x55, 0x04, 0x03];

/// A DER header (tag, minimal length) at `out[at..]`; where its value starts.
/// `None` past `out` or past a two-byte length.
fn der_head(out: &mut [u8], at: usize, tag: u8, len: usize) -> Option<usize> {
    let mut h = [tag, 0, 0, 0];
    let n = if len < 0x80 {
        h[1] = len as u8;
        2
    } else if len < 0x100 {
        h[1] = 0x81;
        h[2] = len as u8;
        3
    } else if len < 0x10000 {
        h[1] = 0x82;
        h[2] = (len >> 8) as u8;
        h[3] = len as u8;
        4
    } else {
        return None;
    };
    out.get_mut(at..at + n)?.copy_from_slice(&h[..n]);
    Some(at + n)
}

fn der_put(out: &mut [u8], at: usize, b: &[u8]) -> Option<usize> {
    out.get_mut(at..at + b.len())?.copy_from_slice(b);
    Some(at + b.len())
}

/// The CertificationRequestInfo for `point` under `CN=<subject>` (no RDN
/// when `subject` is empty): its DER length in `out`.
pub fn csr_info(point: &[u8; ID_POINT_LEN], subject: &[u8], out: &mut [u8]) -> Option<usize> {
    let name_len = if subject.is_empty() {
        0
    } else {
        // SEQUENCE { SET { SEQUENCE { OID cn, UTF8String } } }, all short.
        2 + 2 + DER_OID_CN.len() + 2 + subject.len()
    };
    let body = 3 + 2 + name_len + DER_SPKI_P256_PREFIX.len() + ID_POINT_LEN + 2;
    let mut at = der_head(out, 0, 0x30, body)?;
    at = der_put(out, at, &[0x02, 0x01, 0x00])?;
    at = der_head(out, at, 0x30, name_len)?;
    if !subject.is_empty() {
        at = der_head(out, at, 0x31, name_len - 2)?;
        at = der_head(out, at, 0x30, name_len - 4)?;
        at = der_put(out, at, &DER_OID_CN)?;
        at = der_head(out, at, 0x0C, subject.len())?;
        at = der_put(out, at, subject)?;
    }
    at = der_put(out, at, &DER_SPKI_P256_PREFIX)?;
    at = der_put(out, at, point)?;
    der_put(out, at, &[0xA0, 0x00])
}

/// One INTEGER of a signature: `v` (32 bytes, big-endian, unsigned) minimal.
fn der_uint(out: &mut [u8], at: usize, v: &[u8; 32]) -> Option<usize> {
    let mut z = 0;
    while z < 31 && v[z] == 0 {
        z += 1;
    }
    let pad = usize::from(v[z] & 0x80 != 0);
    let mut at = der_head(out, at, 0x02, pad + 32 - z)?;
    if pad == 1 {
        at = der_put(out, at, &[0])?;
    }
    der_put(out, at, &v[z..])
}

/// The whole CertificationRequest: `info` and its signature `r ‖ s`.
pub fn csr_finish(info: &[u8], sig: &[u8; 64], out: &mut [u8]) -> Option<usize> {
    let mut r = [0u8; 32];
    let mut s = [0u8; 32];
    r.copy_from_slice(&sig[..32]);
    s.copy_from_slice(&sig[32..]);
    let mut ecdsa = [0u8; 72];
    let mut n = der_uint(&mut ecdsa, 2, &r)?;
    n = der_uint(&mut ecdsa, n, &s)?;
    // Both INTEGERs fit 70 bytes, so the SEQUENCE header is two.
    ecdsa[0] = 0x30;
    ecdsa[1] = (n - 2) as u8;
    let bits = 1 + n;
    let body = info.len() + DER_ALG_ECDSA_SHA256.len() + 2 + bits;
    let mut at = der_head(out, 0, 0x30, body)?;
    at = der_put(out, at, info)?;
    at = der_put(out, at, &DER_ALG_ECDSA_SHA256)?;
    at = der_head(out, at, 0x03, bits)?;
    at = der_put(out, at, &[0])?;
    der_put(out, at, &ecdsa[..n])
}

/// Build and sign this key's request through the vault, one stage a step:
/// the info and its digest on one, then the vault's signature, one call a
/// step, so the vault's share of a step is never added to the building.
/// `Some(true)` once held, `Some(false)` while under way (asked again next
/// step), `None` when the info could not be built or the vault refused.
unsafe fn identity_build_csr(s: &mut TlsState) -> Option<bool> {
    if s.label_id.csr_info_len == 0 {
        let n = (s.label_id.subject_len as usize).min(IDENTITY_SUBJECT_MAX);
        let mut subject = [0u8; IDENTITY_SUBJECT_MAX];
        subject[..n].copy_from_slice(&s.label_id.subject[..n]);
        let point = s.label_id.point;
        let info_len = csr_info(&point, &subject[..n], &mut s.label_id.csr)?;
        s.label_id.csr_digest = sha256(&s.label_id.csr[..info_len]);
        s.label_id.csr_info_len = info_len as u16;
        return Some(false);
    }
    // DIGEST, because this IS the digest; resumable, so the identical call
    // is made again next step while the vault's job runs.
    if !claim_step_share(s) {
        return Some(false);
    }
    let digest = s.label_id.csr_digest;
    let mut sig = [0u8; 64];
    match vault_sign_digest(s, &digest, &mut sig) {
        VaultSign::Done(64) => {}
        VaultSign::Pending => return Some(false),
        _ => {
            s.label_id.csr_info_len = 0;
            return None;
        }
    }
    let info_len = s.label_id.csr_info_len as usize;
    let mut csr = [0u8; ID_CSR_MAX];
    let len = csr_finish(&s.label_id.csr[..info_len], &sig, &mut csr);
    s.label_id.csr_info_len = 0;
    let len = len?;
    s.label_id.csr[..len].copy_from_slice(&csr[..len]);
    s.label_id.csr_len = len as u16;
    Some(true)
}

/// May a handshake present this instance's certificate now? Always, for a
/// file identity; for a label identity only once one is held.
fn identity_presentable(s: &TlsState) -> bool {
    s.creds.ready() && (s.label_id.state == ID_NONE || s.label_id.state == ID_CERTIFIED)
}

/// May a client dial now? A label identity that holds no certificate yet
/// (and so, under `trust_issuer`, no adopted anchor either) could neither
/// present itself nor verify a peer of its runtime authority: a dial now
/// would fail its handshake and cost the peer one. Refused with `RETRY`
/// on the requester's tag instead, which a consumer's backoff redials; a
/// file identity, or none, may always dial.
fn identity_dialable(s: &TlsState) -> bool {
    // Credentials named by path and not yet read: nothing to present, and
    // perhaps no anchor to verify the peer against.
    if !s.creds.ready() {
        return false;
    }
    if !s.label_id.configured() {
        return true;
    }
    // Under `trust_issuer` a chain is taken only with its issuer adopted
    // (`identity_take_chain`), so a certified identity has its anchor.
    s.label_id.state == ID_CERTIFIED
}

/// Count, and say on the first and every 64th, a dial refused because the
/// label identity is not certified yet.
unsafe fn identity_refuse_dial(s: &mut TlsState) {
    s.label_id.early_dials = s.label_id.early_dials.wrapping_add(1);
    if s.label_id.early_dials & 63 == 1 {
        let sys = &*s.syscalls;
        let msg: &[u8] = if s.creds.ready() {
            b"[tls] identity not yet certified: dial refused RETRY"
        } else {
            b"[tls] credentials not yet read from their files: dial refused RETRY"
        };
        dev_log(sys, 2, msg.as_ptr(), msg.len());
    }
}

/// Refuse a session that reached its Certificate with nothing to present.
/// Counted, and logged on the first and every 64th, so a client hammering a
/// node that is still coming up does not flood the log.
unsafe fn identity_refuse_early(s: &mut TlsState) {
    s.label_id.early = s.label_id.early.wrapping_add(1);
    if s.label_id.early & 63 == 1 {
        let sys = &*s.syscalls;
        let msg: &[u8] = if s.creds.ready() {
            b"[tls] identity not yet certified: handshake refused"
        } else {
            b"[tls] credentials not yet read from their files: handshake refused"
        };
        dev_log(sys, 2, msg.as_ptr(), msg.len());
    }
}

/// `OPEN_OR_GENERATE` the label's key. True once open.
unsafe fn identity_open(s: &mut TlsState, now: u64) -> bool {
    let sys = &*s.syscalls;
    const USAGE: u32 = kv::usage::SIGN | kv::usage::EXPORT_PUBLIC | kv::usage::PERSIST;
    let n = (s.label_id.label_len as usize).min(IDENTITY_LABEL_MAX);
    let mut point = [0u8; ID_POINT_LEN];
    let mut arg = [0u8; kv::open::HEADER + IDENTITY_LABEL_MAX];
    let req = kv::open::Request {
        suite: kv::suite::P256,
        usage: USAGE,
        flags: 0,
        label: &s.label_id.label[..n],
    };
    let Some(alen) = kv::open::encode(&mut arg, &req) else {
        return false;
    };
    // A generation is paced work in the vault, on the step's share.
    if !claim_step_share(s) {
        return false;
    }
    let rc = (sys.provider_call)(
        -1,
        kv::OPEN_OR_GENERATE,
        arg.as_mut_ptr(),
        alen,
        point.as_mut_ptr(),
        point.len(),
    );
    if rc == abi::answer::RETRY {
        s.label_id.next_at = now + ID_OPEN_RETRY_MS;
        return false;
    }
    let got = kv::open::len(&arg).unwrap_or(0);
    if rc >= 0 && (got != ID_POINT_LEN || point[0] != 0x04) {
        // A key opened under the label that is not an uncompressed P-256
        // point is no use here; its slot is freed (the persisted key stays)
        // before the open is retried.
        (sys.provider_call)(
            rc,
            kv::DESTROY,
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
            0,
        );
    }
    if rc < 0 || got != ID_POINT_LEN || point[0] != 0x04 {
        // A refusal (another suite under the label, a vault without room) is
        // the operator's to fix; retried slowly so a fix takes without a
        // restart, and said once.
        if s.label_id.next_at == 0 {
            let msg = b"[tls] identity: the vault refused the label's P-256 key";
            dev_log(sys, 1, msg.as_ptr(), msg.len());
        }
        s.label_id.next_at = now + ID_REQ_PERIOD_MS;
        return false;
    }
    s.key_vault_handle = rc;
    s.label_id.point = point;
    s.label_id.state = ID_UNCERTIFIED;
    s.label_id.next_at = now;
    let msg = b"[tls] identity key open; requesting a certificate";
    dev_log(sys, 3, msg.as_ptr(), msg.len());
    true
}

/// Take a chain off `identity_cert` if it certifies this key.
unsafe fn identity_take_chain(s: &mut TlsState, now: u64) -> bool {
    // A chain whose issuer path is being checked holds the inbox: no frame
    // is taken until it has its verdict.
    if s.label_id
        .issuer
        .first()
        .is_some_and(|c| c.phase != IC_IDLE)
    {
        return issuer_check_step(s, now);
    }
    let sys = &*s.syscalls;
    let port = s.identity_cert_in;
    let cap = s.label_id.inbox.len();
    let (msg_type, copied, pl) =
        net_read_frame_sized(sys, port, s.label_id.inbox.as_mut_ptr(), cap);
    if msg_type == 0 {
        return false;
    }
    if msg_type != ID_MSG_CERT || copied != pl || pl == 0 || s.label_id.state < ID_UNCERTIFIED {
        s.label_id.refused = s.label_id.refused.wrapping_add(1);
        return true;
    }
    let chain = core::slice::from_raw_parts(s.label_id.inbox.as_ptr().add(NET_FRAME_HDR), pl);
    let leaf_len = match der_tlv(chain, 0) {
        Some((_, _, consumed)) if consumed > 0 && consumed <= pl => consumed,
        _ => 0,
    };
    let leaf = parse_certificate(core::slice::from_raw_parts(chain.as_ptr(), leaf_len));
    let ok = leaf.is_some_and(|c| c.public_key == s.label_id.point);
    if !ok {
        s.label_id.refused = s.label_id.refused.wrapping_add(1);
        let msg = b"[tls] identity: dropped a chain that does not certify this key";
        dev_log(sys, 1, msg.as_ptr(), msg.len());
        return true;
    }
    if s.label_id.trust_issuer != 0 {
        if !issuer_check_begin(s, pl) {
            identity_drop_unpathed(s);
        }
        return true;
    }
    identity_accept_chain(s, pl, now);
    true
}

/// Count and say a chain dropped because it is not a certification path
/// to an issuer that can be an anchor.
unsafe fn identity_drop_unpathed(s: &mut TlsState) {
    let sys = &*s.syscalls;
    s.label_id.refused = s.label_id.refused.wrapping_add(1);
    let msg =
        b"[tls] identity: dropped a chain that is not a path to an issuer that can be an anchor";
    dev_log(sys, 1, msg.as_ptr(), msg.len());
}

/// Hold the `pl`-byte chain in the inbox as this key's certificate, and
/// time its renewal.
unsafe fn identity_accept_chain(s: &mut TlsState, pl: usize, now: u64) {
    let sys = &*s.syscalls;
    let chain = core::slice::from_raw_parts(s.label_id.inbox.as_ptr().add(NET_FRAME_HDR), pl);
    let leaf_len = match der_tlv(chain, 0) {
        Some((_, _, consumed)) if consumed > 0 && consumed <= pl => consumed,
        _ => 0,
    };
    let lifetime = parse_certificate(&chain[..leaf_len])
        .map_or(0, |c| c.not_after.saturating_sub(c.not_before));
    core::ptr::copy_nonoverlapping(chain.as_ptr(), s.cert.as_mut_ptr(), pl);
    s.cert_len = pl;
    own_cert_changed(s);
    s.label_id.state = ID_CERTIFIED;
    // Renewed at two thirds of its lifetime, measured from now rather than
    // from notBefore: monotonic time needs no trusted clock.
    s.label_id.renew_at = if lifetime == 0 {
        0
    } else {
        now.saturating_add(lifetime.saturating_mul(2000) / 3)
    };
    let mut line = [0u8; 96];
    let l = line.as_mut_ptr();
    let mut w = id_put(l, 0, b"[tls] identity certified: chain ");
    w += fmt_u32_raw(l.add(w), pl as u32);
    w = id_put(l, w, b" bytes, renews in ");
    w += fmt_u32_raw(l.add(w), (lifetime * 2 / 3).min(u32::MAX as u64) as u32);
    w = id_put(l, w, b" s");
    dev_log(sys, 3, l, w);
}

/// An issuer-path check's phases: a link's shape (names, CA constraints,
/// suites), checked first in a step; its tbsCertificate's digest, a unit
/// at a time; its signature, on a metered job (the handshake's
/// `VerifyJob`, or the instance's RSA job).
const IC_IDLE: u8 = 0;
const IC_SHAPE: u8 = 1;
const IC_DIGEST: u8 = 2;
const IC_VERIFY: u8 = 3;
const IC_RSA: u8 = 4;

/// The `rsa_owner` of the instance's RSA job while an issuer path's RSA
/// signature runs on it.
const RSA_OWNER_ISSUER: i32 = i32::MAX;

/// `trust_issuer`'s check of a chain held in the inbox: each certificate
/// must name the next as its issuer and carry that issuer's signature, and
/// every certificate above the leaf must be a CA permitted to sign
/// certificates within its path-length constraint (RFC 5280 §4.2.1.3,
/// §4.2.1.9) and no weaker than what it signs. Lifetimes are left to the
/// peers' walks, which judge the anchor's under their own clock policy.
/// The signatures run on the step's meter, a link at a time, as the
/// handshake's chain links do.
pub struct IssuerCheck {
    phase: u8,
    link: u8,
    count: u8,
    chain_len: u16,
    spans: [(u16, u16); MAX_CHAIN_LEN],
    /// The link in hand, from its shape check: the subject's signature
    /// suite, and its tbsCertificate, signature and issuer key as spans of
    /// the chain.
    suite: u16,
    tbs: (u16, u16),
    sig: (u16, u16),
    key: (u16, u16),
    digest: DigestJob,
    hash: [u8; MAX_HASH_LEN],
    verify: VerifyJob,
}

impl IssuerCheck {
    /// No check in hand.
    const fn idle() -> Self {
        Self {
            phase: IC_IDLE,
            link: 0,
            count: 0,
            chain_len: 0,
            spans: [(0, 0); MAX_CHAIN_LEN],
            suite: 0,
            tbs: (0, 0),
            sig: (0, 0),
            key: (0, 0),
            digest: DigestJob::Idle,
            hash: [0; MAX_HASH_LEN],
            verify: VerifyJob::Idle,
        }
    }
}

/// Begin checking the issuer path of the `pl`-byte chain in the inbox:
/// false, and nothing held, unless it frames as two to `MAX_CHAIN_LEN`
/// certificates.
unsafe fn issuer_check_begin(s: &mut TlsState, pl: usize) -> bool {
    let chain = core::slice::from_raw_parts(s.label_id.inbox.as_ptr().add(NET_FRAME_HDR), pl);
    let Some(c) = s.label_id.issuer.first_mut() else {
        return false;
    };
    let (mut pos, mut count) = (0usize, 0usize);
    while pos < chain.len() {
        let Some((_, _, total)) = der_tlv(chain, pos) else {
            return false;
        };
        if total == 0 || pos + total > chain.len() || count >= MAX_CHAIN_LEN {
            return false;
        }
        c.spans[count] = (pos as u16, total as u16);
        count += 1;
        pos += total;
    }
    if count < 2 {
        return false;
    }
    c.count = count as u8;
    c.chain_len = pl as u16;
    c.link = 0;
    c.digest = DigestJob::Idle;
    c.phase = IC_SHAPE;
    true
}

/// One step of the held issuer-path check, on the step's meter. True when
/// it did anything; on its verdict the chain is taken (its issuer the
/// adopted anchor) or dropped.
unsafe fn issuer_check_step(s: &mut TlsState, now: u64) -> bool {
    meter_on_clock(s);
    let mut meter = s.step_meter;
    let verdict = issuer_check_run(s, &mut meter);
    s.step_meter = meter;
    let Some(ok) = verdict else {
        return true;
    };
    let pl = usize::from(s.label_id.issuer[0].chain_len);
    s.label_id.issuer[0].phase = IC_IDLE;
    s.label_id.issuer[0].verify = VerifyJob::Idle;
    s.label_id.issuer[0].digest = DigestJob::Idle;
    if s.rsa_owner == RSA_OWNER_ISSUER {
        s.rsa_owner = -1;
    }
    if ok && identity_adopt_issuer(s, pl) {
        identity_accept_chain(s, pl, now);
    } else {
        identity_drop_unpathed(s);
    }
    true
}

/// The span of `part`, a subslice of `chain`, as offsets into it.
fn span_in(chain: &[u8], part: &[u8]) -> (u16, u16) {
    let at = (part.as_ptr() as usize).wrapping_sub(chain.as_ptr() as usize);
    (at as u16, part.len() as u16)
}

fn at_span(chain: &[u8], (at, len): (u16, u16)) -> &[u8] {
    chain
        .get(usize::from(at)..usize::from(at) + usize::from(len))
        .unwrap_or(&[])
}

/// Run the held check while `meter` allows: `None` while units remain,
/// then whether the chain is a certification path to its last certificate.
unsafe fn issuer_check_run(s: &mut TlsState, meter: &mut Meter) -> Option<bool> {
    let rows = rsa_rows(s);
    let rsa_free =
        s.rsa_owner < 0 || s.rsa_owner == RSA_OWNER_ISSUER || !rsa_holder_verifying(s, s.rsa_owner);
    let inbox = s.label_id.inbox.as_ptr().add(NET_FRAME_HDR);
    let rsa: *mut [RsaVerifyJob] = &mut s.rsa_verify[..];
    let owner: *mut i32 = &mut s.rsa_owner;
    let c = &mut s.label_id.issuer[0];
    let chain = core::slice::from_raw_parts(inbox, usize::from(c.chain_len));
    loop {
        let i = usize::from(c.link);
        if i + 1 >= usize::from(c.count) {
            return Some(true);
        }
        match c.phase {
            IC_SHAPE => {
                // Two certificates parsed and compared: a step's opening
                // work, before any unit spends the share.
                if meter.started() && !meter.is_unbounded() {
                    return None;
                }
                let subject_der = at_span(chain, c.spans[i]);
                let issuer_der = at_span(chain, c.spans[i + 1]);
                let (Some(subject), Some(issuer)) = (
                    parse_certificate(subject_der),
                    parse_certificate(issuer_der),
                ) else {
                    return Some(false);
                };
                if !der_bytes_eq(subject.issuer_raw, issuer.subject_raw)
                    || check_ca_shape(&issuer, issuer_der, i) != CERT_OK
                    || !suite::is_implemented(issuer.key_suite)
                    || suite::is_downgrade(issuer.key_suite, subject.key_suite)
                    || !suite::key_signs(issuer.key_suite, subject.suite)
                    || !key_is_valid(issuer.key_suite, issuer.public_key)
                {
                    return Some(false);
                }
                c.suite = subject.suite;
                c.tbs = span_in(chain, subject.tbs_raw);
                c.sig = span_in(chain, subject.signature);
                c.key = span_in(chain, issuer.public_key);
                match subject.suite {
                    suite::ED25519 => {
                        if subject.sig_alg != OID_ED25519
                            || !start_ed25519_verify(
                                &mut c.verify,
                                issuer.public_key,
                                subject.signature,
                            )
                        {
                            return Some(false);
                        }
                        c.phase = IC_VERIFY;
                    }
                    suite::ECDSA_P256_SHA256 => {
                        if subject.sig_alg != OID_ECDSA_SHA256 {
                            return Some(false);
                        }
                        c.digest.begin(HashAlg::Sha256);
                        c.phase = IC_DIGEST;
                    }
                    suite::ECDSA_P384_SHA384 => {
                        if subject.sig_alg != OID_ECDSA_SHA384 {
                            return Some(false);
                        }
                        c.digest.begin(HashAlg::Sha384);
                        c.phase = IC_DIGEST;
                    }
                    suite::RSA_PKCS1_SHA256 if X509_RSA => {
                        c.digest.begin(HashAlg::Sha256);
                        c.phase = IC_DIGEST;
                    }
                    suite::RSA_PKCS1_SHA384 if X509_RSA => {
                        c.digest.begin(HashAlg::Sha384);
                        c.phase = IC_DIGEST;
                    }
                    // ML-DSA verifies whole: only where the meter is
                    // unbounded, the builds that carry it.
                    _ if meter.is_unbounded() => {
                        if !verify_cert_signature(subject_der, issuer.key_suite, issuer.public_key)
                        {
                            return Some(false);
                        }
                        c.link += 1;
                    }
                    _ => return Some(false),
                }
            }
            IC_DIGEST => {
                let d = c
                    .digest
                    .advance_by(at_span(chain, c.tbs), meter, LINK_DIGEST_CHUNK)?;
                c.hash = d;
                let key = at_span(chain, c.key);
                let sig = at_span(chain, c.sig);
                match c.suite {
                    suite::ECDSA_P256_SHA256 => {
                        if !start_ecdsa_verify(&mut c.verify, key, &d[..32], sig) {
                            return Some(false);
                        }
                        c.phase = IC_VERIFY;
                    }
                    suite::ECDSA_P384_SHA384 => {
                        if !start_ecdsa384_verify(&mut c.verify, key, &d[..48], sig) {
                            return Some(false);
                        }
                        c.phase = IC_VERIFY;
                    }
                    _ => {
                        // RSA, on the instance's job once no handshake is
                        // verifying on it; the digest stays in hand
                        // (`Done`) until the job starts.
                        if !rsa_free {
                            return None;
                        }
                        let Some(job) = (*rsa).first_mut() else {
                            return Some(false);
                        };
                        let Some(pk) = rsa_public_key_parse(key) else {
                            return Some(false);
                        };
                        if !meter.take(RsaVerifyJob::start_cost(pk.n)) {
                            return None;
                        }
                        if !job.start(pk.n, pk.e, sig) {
                            return Some(false);
                        }
                        *owner = RSA_OWNER_ISSUER;
                        c.phase = IC_RSA;
                    }
                }
                c.digest = DigestJob::Idle;
            }
            IC_VERIFY => {
                let msg: &[u8] = if c.suite == suite::ED25519 {
                    at_span(chain, c.tbs)
                } else {
                    &[]
                };
                if !c.verify.step(meter, msg)? {
                    return Some(false);
                }
                c.verify = VerifyJob::Idle;
                c.link += 1;
                c.phase = IC_SHAPE;
            }
            IC_RSA => {
                let Some(job) = (*rsa).first_mut() else {
                    return Some(false);
                };
                if job.advance(meter, rows) == RsaStep::Pending {
                    return None;
                }
                let ok = if c.suite == suite::RSA_PKCS1_SHA256 {
                    rsa_pkcs1_v15_check(RsaHash::Sha256, &c.hash[..32], job.encoded_message())
                } else {
                    rsa_pkcs1_v15_check(RsaHash::Sha384, &c.hash[..48], job.encoded_message())
                };
                *owner = -1;
                if !ok {
                    return Some(false);
                }
                c.link += 1;
                c.phase = IC_SHAPE;
            }
            _ => return Some(false),
        }
    }
}

/// `trust_issuer`: make the last certificate of the `pl`-byte chain in the
/// inbox (its issuer, its path checked by [`IssuerCheck`]) the trust anchor
/// after the configured ones, replacing one an earlier chain adopted. An
/// authority minted at runtime — a node's own — is what the instance's
/// peers chain to, and the graph could not name it. False, and nothing
/// changed, unless the issuer fits a slot.
unsafe fn identity_adopt_issuer(s: &mut TlsState, pl: usize) -> bool {
    let c = &s.label_id.issuer[0];
    let (at, len) = c.spans[usize::from(c.count) - 1];
    let (at, len) = (usize::from(at), usize::from(len));
    let base = s.label_id.static_anchors as usize;
    if at + len > pl || len > MAX_CERT_LEN || base >= s.anchors.len() {
        return false;
    }
    let issuer =
        core::slice::from_raw_parts(s.label_id.inbox.as_ptr().add(NET_FRAME_HDR + at), len);
    // A session still stepping links read from the slot fails them on the
    // generation, never on bytes of the replacement.
    s.label_id.adopted_generation = s.label_id.adopted_generation.wrapping_add(1);
    s.anchors[base][..len].copy_from_slice(issuer);
    s.anchor_lens[base] = len as u16;
    s.anchor_count = (base + 1) as u8;
    true
}

/// Ask for a certificate: the key's public point on `identity_req`.
unsafe fn identity_request(s: &mut TlsState, now: u64) -> bool {
    let sys = &*s.syscalls;
    let port = s.identity_req_out;
    if port < 0 {
        return false;
    }
    let poll = (sys.channel_poll)(port, 0x02);
    if poll <= 0 || (poll as u32 & 0x02) == 0 {
        return false;
    }
    let mut frame = [0u8; 3 + ID_CSR_MAX];
    let len = if s.label_id.request_form == ID_REQUEST_CSR {
        if s.label_id.csr_len == 0 {
            match identity_build_csr(s) {
                Some(true) => {}
                Some(false) => return false,
                None => {
                    if s.label_id.csr_refused == 0 {
                        s.label_id.csr_refused = 1;
                        let msg =
                            b"[tls] identity: the vault refused to sign the certificate request";
                        dev_log(sys, 1, msg.as_ptr(), msg.len());
                    }
                    s.label_id.next_at = now + ID_REQ_PERIOD_MS;
                    return false;
                }
            }
        }
        let n = s.label_id.csr_len as usize;
        frame[0] = ID_MSG_CSR;
        frame[3..3 + n].copy_from_slice(&s.label_id.csr[..n]);
        n
    } else {
        frame[0] = ID_MSG_REQ;
        frame[3..3 + ID_POINT_LEN].copy_from_slice(&s.label_id.point);
        ID_POINT_LEN
    };
    frame[1..3].copy_from_slice(&(len as u16).to_le_bytes());
    let frame = &frame[..3 + len];
    if (sys.channel_write)(port, frame.as_ptr(), frame.len()) == frame.len() as i32 {
        s.label_id.next_at = now + ID_REQ_PERIOD_MS;
        return true;
    }
    false
}

/// One step of the label identity. True when it did anything.
unsafe fn identity_step(s: &mut TlsState) -> bool {
    // Anchors named by path are installed before an issuer is adopted
    // after them (`creds_install` places the adopted slot), so a label
    // identity waits for its instance's files.
    if s.label_id.state == ID_NONE || !s.creds.ready() {
        return false;
    }
    let sys = &*s.syscalls;
    let now = dev_millis(sys);
    let mut did = false;
    if s.label_id.state == ID_OPENING {
        if now < s.label_id.next_at {
            return false;
        }
        // The open (a key's generation and its persisting, on a first
        // boot) is this step's vault call; the request starts on the next.
        return identity_open(s, now);
    }
    if s.identity_cert_in >= 0 && identity_take_chain(s, now) {
        did = true;
    }
    let due = match s.label_id.state {
        ID_UNCERTIFIED => true,
        ID_CERTIFIED => s.label_id.renew_at != 0 && now >= s.label_id.renew_at,
        _ => false,
    };
    if due && now >= s.label_id.next_at && identity_request(s, now) {
        did = true;
    }
    did
}

/// The clock (`dev_millis`) the label identity next acts on: an open or a
/// request due, or the held certificate's renewal. `None` while it waits
/// on its instance's files, an issuer's chain, or nothing.
fn identity_next_wake(s: &TlsState) -> Option<u64> {
    if s.label_id.state == ID_NONE || !s.creds.ready() {
        return None;
    }
    match s.label_id.state {
        ID_OPENING | ID_UNCERTIFIED => Some(s.label_id.next_at),
        ID_CERTIFIED if s.label_id.renew_at != 0 => {
            Some(s.label_id.renew_at.max(s.label_id.next_at))
        }
        _ => None,
    }
}

/// Construction-time admission of a label identity. `None` when admitted.
unsafe fn identity_admit(s: &mut TlsState) -> Option<&'static [u8]> {
    if s.label_id.overflow != 0 {
        return Some(b"[tls] refusing to construct: identity_label exceeds 64 bytes");
    }
    if s.label_id.subject_bad != 0 {
        return Some(b"[tls] refusing to construct: identity_subject is longer than 64 bytes or not printable ASCII");
    }
    if s.label_id.request_form > ID_REQUEST_CSR {
        return Some(b"[tls] refusing to construct: identity_request is point or csr");
    }
    if !s.label_id.configured() {
        if s.label_id.request_form != ID_REQUEST_POINT || s.label_id.subject_len != 0 {
            return Some(b"[tls] refusing to construct: identity_request and identity_subject describe an identity_label's request, and there is none");
        }
        if s.label_id.trust_issuer != 0 {
            return Some(b"[tls] refusing to construct: trust_issuer takes its authority from an identity_label chain, and there is none");
        }
        return None;
    }
    if s.cert_len > 0
        || s.key_len > 0
        || s.creds.files[CRED_CERT].configured()
        || s.creds.files[CRED_KEY].configured()
    {
        return Some(b"[tls] refusing to construct: identity_label names the identity; cert_file / key_file would name a second one");
    }
    if s.identity_cert_in < 0 || s.identity_req_out < 0 {
        return Some(b"[tls] refusing to construct: identity_label needs identity_req and identity_cert wired to an issuer");
    }
    if s.label_id.trust_issuer != 0
        && s.peer_auth != PROFILE_CA_DNS
        && s.peer_auth != PROFILE_CA_URI
    {
        return Some(b"[tls] refusing to construct: trust_issuer adopts an authority, and only a CA profile (ca_dns, ca_uri) verifies chains against one");
    }
    if s.label_id.trust_issuer != 0 && s.anchor_count as usize >= s.anchors.len() {
        return Some(b"[tls] refusing to construct: trust_issuer adopts an anchor after the configured ones, and they already fill the instance's `anchors`");
    }
    s.label_id.static_anchors = s.anchor_count;
    s.label_id.state = ID_OPENING;
    s.label_id.next_at = 0;
    None
}

/// Append `text` at `at` in a 96-byte log line; the new end.
unsafe fn id_put(line: *mut u8, at: usize, text: &[u8]) -> usize {
    core::ptr::copy_nonoverlapping(text.as_ptr(), line.add(at), text.len());
    at + text.len()
}

// ── Credentials named by path (cred_file.rs) ─────────────────────────────

/// Construction-time admission of `cert_file` / `key_file` / `trust` named
/// by path. `None` when admitted. Each credential has one source: a path
/// read at runtime, or a blob the builder embedded, never both.
fn creds_admit(s: &TlsState) -> Option<&'static [u8]> {
    if s.creds.bad_path() {
        return Some(b"[tls] refusing to construct: cert_file / key_file / trust must be an absolute path of at most 255 bytes");
    }
    if s.creds.files[CRED_CERT].configured() && s.cert_len > 0 {
        return Some(b"[tls] refusing to construct: cert_file names a file read at runtime and an embedded chain");
    }
    if s.creds.files[CRED_KEY].configured() && (s.key_len > 0 || s.key_refused) {
        return Some(b"[tls] refusing to construct: key_file names a file read at runtime and an embedded key");
    }
    if s.creds.files[CRED_TRUST].configured()
        && (s.anchor_count > s.anchor_operator || s.trust_system)
    {
        return Some(
            b"[tls] refusing to construct: trust names a file read at runtime and another source",
        );
    }
    None
}

/// Where each credential file decodes: the staging buffers on `CRED_ROTATE`
/// targets, else straight into the live ones (read once, before the
/// instance is ready, so nothing is using them). Trust decodes as one
/// bundle over the anchor slots after the operator's.
unsafe fn creds_dests(s: &mut TlsState) -> [(*mut u8, usize); CRED_SLOTS] {
    let op = s.anchor_operator as usize;
    if CRED_ROTATE {
        [
            (s.cred_stage_cert.as_mut_ptr(), CRED_STAGE_CERT),
            (s.cred_stage_key.as_mut_ptr(), CRED_STAGE_KEY),
            (s.cred_stage_trust.as_mut_ptr(), s.cred_stage_trust.len()),
        ]
    } else {
        [
            (s.cert.as_mut_ptr(), MAX_CERT_CHAIN_BYTES),
            (s.key.as_mut_ptr(), MAX_KEY_LEN),
            (
                (s.anchors.as_mut_ptr() as *mut u8).add(op * MAX_CERT_LEN),
                s.anchors.len().saturating_sub(op) * MAX_CERT_LEN,
            ),
        ]
    }
}

/// Is a handshake in flight, using the credentials a rotation would
/// replace (a certificate presented, a signature or a chain walk taking
/// several steps)?
fn creds_in_use(s: &TlsState) -> bool {
    s.sessions
        .iter()
        .any(|x| matches!(x.state, SessionState::Allocated | SessionState::Handshaking))
}

/// The generation a deferred chain walk records for anchor slot `i`: the
/// adopted issuer's slot counts renewals, every other slot counts the
/// replacements of the anchors read from `trust`. The top bit keeps the
/// two counts from ever meeting at one value.
fn anchor_generation(s: &TlsState, i: usize) -> u32 {
    if s.label_id.trust_issuer != 0 && i == s.label_id.static_anchors as usize {
        s.label_id.adopted_generation | 0x8000_0000
    } else {
        s.trust_epoch & 0x7FFF_FFFF
    }
}

/// One step of the credential files. True when it installed or refused a
/// set.
unsafe fn creds_step(s: &mut TlsState) -> bool {
    if STREAM_CLIENT || !s.creds.configured() {
        return false;
    }
    let sys = &*s.syscalls;
    let dest = creds_dests(s);
    if s.creds.step(sys, b"[tls]", &dest) != CS_CANDIDATE {
        return false;
    }
    if s.creds.ready && creds_in_use(s) && !s.creds.deferred_long_enough(sys) {
        return false;
    }
    match creds_install(s, &dest) {
        Ok(()) => s.creds.adopt(sys, b"[tls]"),
        Err((slot, why)) => s.creds.refuse(sys, b"[tls]", slot, why),
    }
    true
}

/// Validate the files just read and install them: all of them, or none
/// while the credentials in use stay. `Err((slot, why))` names the file.
unsafe fn creds_install(
    s: &mut TlsState,
    dest: &[(*mut u8, usize); CRED_SLOTS],
) -> Result<(), (usize, &'static [u8])> {
    let sys = &*s.syscalls;
    let cert_on = s.creds.files[CRED_CERT].configured();
    let key_on = s.creds.files[CRED_KEY].configured();
    let trust_on = s.creds.files[CRED_TRUST].configured();
    let cert_len = s.creds.files[CRED_CERT].len;
    let key_len = s.creds.files[CRED_KEY].len;
    let trust_len = s.creds.files[CRED_TRUST].len;
    let op = s.anchor_operator as usize;
    let issuer_room = usize::from(s.label_id.trust_issuer != 0);

    // ── Validate everything before anything changes.
    if cert_on {
        let chain = core::slice::from_raw_parts(dest[CRED_CERT].0, cert_len);
        if cert_len > MAX_CERT_CHAIN_BYTES || !chain_parses(chain) {
            return Err((
                CRED_CERT,
                b"does not hold a certificate chain this module presents (leaf first, at most 3072 bytes)",
            ));
        }
    }
    if key_on {
        let key = core::slice::from_raw_parts(dest[CRED_KEY].0, key_len);
        if key_len == 0 || key_len > MAX_KEY_LEN {
            return Err((
                CRED_KEY,
                b"is not a key this module holds (at most 2400 bytes)",
            ));
        }
        let rsa = rsa_identity_suite(key);
        let mut scalar = [0u8; 48];
        let ec = identity_ec_scalar(key, &mut scalar);
        zeroize(&mut scalar);
        if rsa.is_none() && ec != 32 && ec != 48 {
            return Err((
                CRED_KEY,
                b"is not a P-256, P-384 or RSA-2048/3072/4096 private key",
            ));
        }
        if rsa.is_some_and(|suite| !vault_holds_suite(sys, suite)) {
            return Err((
                CRED_KEY,
                b"is an RSA key, and this target's vault does not hold RSA",
            ));
        }
    }
    let mut n_trust = 0;
    if trust_on {
        let room = s.anchors.len().saturating_sub(op + issuer_room);
        match count_certificates(dest[CRED_TRUST].0, trust_len, MAX_CERT_LEN, room, s.peer_auth) {
            Some(n) => n_trust = n,
            None => {
                return Err((
                    CRED_TRUST,
                    b"does not hold trust anchors this module takes (CA certificates of at most 2048 bytes under a CA profile, at most the instance's `anchors` with the operator's and an adopted issuer)",
                ))
            }
        }
    }

    // ── Install.
    if cert_on {
        core::ptr::copy(dest[CRED_CERT].0, s.cert.as_mut_ptr(), cert_len);
        s.cert_len = cert_len;
        own_cert_changed(s);
    }
    if key_on {
        let old = s.key_vault_handle;
        core::ptr::copy(dest[CRED_KEY].0, s.key.as_mut_ptr(), key_len);
        s.key_len = key_len;
        s.key_vault_handle = -1;
        if CRED_ROTATE {
            // The staged copy is not needed past this point.
            core::ptr::write_bytes(dest[CRED_KEY].0, 0, key_len);
        }
        let deposited = identity_key_deposit(s);
        if old >= 0 {
            (sys.provider_call)(
                old,
                kv::DESTROY,
                core::ptr::null_mut(),
                0,
                core::ptr::null_mut(),
                0,
            );
        }
        if deposited.is_err() {
            // Read at runtime, the key is deposited once: a vault that is
            // not reachable yet refuses it like any other.
            identity_key_wipe(s);
            // Validated above against the vault's presence; a vault that
            // then refuses the key leaves no identity to serve.
            s.creds.ready = false;
            return Err((CRED_KEY, b"was refused by the vault"));
        }
    }
    if trust_on {
        let base = (s.anchors.as_mut_ptr() as *mut u8).add(op * MAX_CERT_LEN);
        let old_static = s.label_id.static_anchors as usize;
        let new_static = op + n_trust;
        let adopted = s.label_id.trust_issuer != 0 && s.anchor_count as usize > old_static;
        let move_issuer = |s: &mut TlsState| {
            if adopted && old_static != new_static {
                let (a, b) = (old_static, new_static);
                let len = s.anchor_lens[a] as usize;
                let src = s.anchors[a].as_ptr();
                let dst = s.anchors[b].as_mut_ptr();
                core::ptr::copy(src, dst, len);
                s.anchor_lens[b] = len as u16;
            }
        };
        if new_static > old_static {
            move_issuer(s);
        }
        let mut written = [0u16; MAX_ANCHORS];
        let _ = split_certificates(
            dest[CRED_TRUST].0,
            trust_len,
            base,
            MAX_CERT_LEN,
            s.anchors.len() - op,
            s.peer_auth,
            &mut written,
        );
        let mut k = 0;
        while k < n_trust {
            s.anchor_lens[op + k] = written[k];
            k += 1;
        }
        if new_static < old_static {
            move_issuer(s);
        }
        s.anchor_count = (new_static + usize::from(adopted)) as u8;
        s.label_id.static_anchors = new_static as u8;
        // Every walk that chose an anchor before now reads no key from
        // the table it chose from.
        s.trust_epoch = s.trust_epoch.wrapping_add(1);
        s.label_id.adopted_generation = s.label_id.adopted_generation.wrapping_add(1);
    }
    Ok(())
}

/// Whether the key vault describes `suite`: the suite it imports and signs.
unsafe fn vault_holds_suite(sys: &SyscallTable, suite: u16) -> bool {
    let mut arg = kv::describe_suite::encode_cursor(suite);
    let rc = (sys.provider_call)(
        -1,
        kv::DESCRIBE_SUITE,
        arg.as_mut_ptr(),
        arg.len(),
        core::ptr::null_mut(),
        0,
    );
    rc >= 0
        && kv::describe_suite::parse(&arg)
            .is_some_and(|r| r.suite == suite && r.flags & kv::describe_suite::flags::IMPORT != 0)
}
