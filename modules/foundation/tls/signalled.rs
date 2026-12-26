// Certificates the signalling vouches for (`peer_auth: signalled`).
//
// Two ends that meet through a signalling path tell each other there which
// certificate they will present, by its fingerprint, and neither name nor
// chain says more. The peer proves the key of whatever certificate it
// presents, as under any profile, and its session is announced; until the
// consumer names that certificate (`secure_session::CMD_SESSION_CONFIRM`) no
// data passes and nothing is exported. The consumer is told the fingerprint
// of this instance's own certificate in turn, to signal.

/// What a session knows of the certificate its peer presented.
struct PeerCert {
    /// From the handshake's end until the consumer names the certificate.
    unconfirmed: bool,
    /// The certificate is being hashed: bytes behind it.
    hashed: u16,
    /// Confirmed by this, or the session ends.
    due_ms: u64,
    /// The SHA-256 of the whole certificate, running and then made.
    hash: Sha256,
    print: [u8; ss::FINGERPRINT_LEN],
}

impl PeerCert {
    const fn empty() -> Self {
        Self {
            unconfirmed: false,
            hashed: 0,
            due_ms: 0,
            hash: Sha256::new(),
            print: [0; ss::FINGERPRINT_LEN],
        }
    }
}

/// Session `idx`'s handshake is done: its wait for a confirmation starts.
unsafe fn confirm_session_ready(s: &mut TlsState, idx: usize) {
    if s.peer_auth != PROFILE_SIGNALLED {
        return;
    }
    let due = dev_millis(&*s.syscalls).saturating_add(u64::from(s.confirm_ms));
    let c: &mut PeerCert = &mut s.sessions[idx].peer_cert;
    c.unconfirmed = true;
    c.due_ms = due;
}

/// End a session nothing confirmed in time. True when it did.
unsafe fn confirm_step(s: &mut TlsState, idx: usize, now: u64) -> bool {
    if !session_unconfirmed(&s.sessions[idx]) || now < s.sessions[idx].peer_cert.due_ms {
        return false;
    }
    session_fail(
        s,
        idx,
        SITE_UNCONFIRMED,
        b"[tls] session ended: nothing confirmed its peer's certificate in time",
    );
    true
}

/// When a session's wait for its confirmation is over; `None` without one.
fn confirm_due(sess: &TlsSession) -> Option<u64> {
    (sess.state == SessionState::Ready && session_unconfirmed(sess)).then(|| sess.peer_cert.due_ms)
}

/// Hash the leaf of a peer's Certificate message (`body`) held in session
/// `idx`'s scratch, `ABSORB_CHUNK` bytes a unit of the step's meter. True
/// once it is whole, or there is none to hash.
unsafe fn hash_peer_cert(s: &mut TlsState, idx: usize, body: &[u8]) -> bool {
    let Some(leaf) = parse_certificate_msg(body) else {
        return true;
    };
    let mut meter = s.step_meter;
    let c: &mut PeerCert = &mut s.sessions[idx].peer_cert;
    loop {
        let at = usize::from(c.hashed);
        if at >= leaf.len() {
            break;
        }
        let n = (leaf.len() - at).min(ABSORB_CHUNK);
        let blocks = ((n + 63) >> 6) as u32;
        if !meter.take(blocks * hkdf_cost::SHA256_BLOCK) {
            s.step_meter = meter;
            return false;
        }
        c.hash.update(&leaf[at..at + n]);
        c.hashed = (at + n) as u16;
    }
    s.step_meter = meter;
    if c.hashed > 0 {
        c.print = c.hash.finalize_in_place();
        c.hash = Sha256::new();
        c.hashed = 0;
    }
    true
}

/// `CMD_SESSION_CONFIRM`: the fingerprints the consumer was signalled for
/// the peer of a session. One that is the peer's certificate releases it,
/// none ends it. Of a session that waits for none, and of none this module
/// has, it says nothing.
unsafe fn session_confirm(s: &mut TlsState, payload: &[u8]) {
    let Some((conn_id, prints)) = ss::confirm_parts(payload) else {
        let msg = b"[tls] a session confirmation of no known shape was dropped";
        dev_log(&*s.syscalls, 2, msg.as_ptr(), msg.len());
        return;
    };
    let si = find_session_by_conn_id(s, conn_id);
    if si < 0 {
        return;
    }
    let idx = si as usize;
    let now = dev_millis(&*s.syscalls);
    let sess = &mut s.sessions[idx];
    if sess.state != SessionState::Ready || !session_unconfirmed(sess) {
        return;
    }
    let matched = prints
        .chunks_exact(ss::FINGERPRINT_LEN)
        .any(|p| der_bytes_eq(p, &sess.peer_cert.print));
    if matched {
        sess.peer_cert.unconfirmed = false;
        // A request made while it waited starts its time here.
        sess.exporter.due_ms = now.saturating_add(u64::from(ss::TAKE_WITHIN_MS));
        let msg = b"[tls] session confirmed: its peer holds the certificate signalled";
        dev_log(&*s.syscalls, 3, msg.as_ptr(), msg.len());
        return;
    }
    session_fail(
        s,
        idx,
        SITE_WRONG_CERT,
        b"[tls] session ended: its peer's certificate is not the one signalled",
    );
}

/// Whether this instance tells its consumer the fingerprint of its own
/// certificate: one whose peers signalling vouches for, or whose sessions
/// stand for traffic beside them, whose consumer signals it in turn.
fn own_cert_asked(s: &TlsState) -> bool {
    keys_other_traffic(s) || s.peer_auth == PROFILE_SIGNALLED
}

/// Tell the consumer the certificate this instance presents, by its
/// fingerprint: when there is one, and whenever it is another. The hash
/// runs `ABSORB_CHUNK` bytes a unit of the step's meter, and starts over if
/// the certificate changes under it.
unsafe fn own_cert_step(s: &mut TlsState) -> bool {
    if !s.own_cert_due || !own_cert_asked(s) || s.clear_owed_len > 0 {
        return false;
    }
    let len = s.cert_len.min(MAX_CERT_CHAIN_BYTES);
    let leaf = match der_tlv(&s.cert[..len], 0) {
        Some((_, _, whole)) => whole,
        None => {
            s.own_cert_due = false;
            return false;
        }
    };
    while usize::from(s.own_cert_hashed) < leaf {
        let at = usize::from(s.own_cert_hashed);
        let n = (leaf - at).min(ABSORB_CHUNK);
        let blocks = ((n + 63) >> 6) as u32;
        if !s.step_meter.take(blocks * hkdf_cost::SHA256_BLOCK) {
            return true;
        }
        s.own_cert_hash.update(&s.cert[at..at + n]);
        s.own_cert_hashed = (at + n) as u16;
    }
    let print = s.own_cert_hash.finalize_in_place();
    own_cert_changed(s);
    s.own_cert_due = false;
    if !s.own_cert_told || s.own_cert != print {
        s.own_cert = print;
        s.own_cert_told = true;
        let _ = clear_ctl(s, ss::MSG_OWN_CERT, &print);
    }
    true
}

/// The certificate this instance presents has been put in place.
fn own_cert_changed(s: &mut TlsState) {
    s.own_cert_due = true;
    s.own_cert_hashed = 0;
    s.own_cert_hash = Sha256::new();
}
