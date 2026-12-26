// The exporter (RFC 8446 §7.5, RFC 9147 §5.9): secrets of a session its
// consumer asks for by label.
//
// An instance whose sessions stand for traffic beside them keeps each
// session's exporter master secret until the session ends. The consumer asks
// for a label and a length (`secure_session::CMD_SESSION_EXPORT`); what
// comes out goes into the key vault as one secret, on offer, and the
// consumer is told what takes it. What the label means and which keys the
// secret holds are the consumer's. No byte of it leaves this module any
// other way, and none is logged.
//
// A session has one request in hand. One that comes before that is settled
// is answered `BUSY`, in its turn: answers carry no name of their own, so
// they go in the order of the requests. A request nothing can come of in
// time ends the session, and with it the wait.
//
// The work is staged, a unit on the step's crypto meter at a time.

// Where a session's request stands (`Exporter::stage`).
/// None is in hand.
const EXPORT_IDLE: u8 = 0;
/// `buf` holds the label until the first unit, then what is made of the
/// secret; `done` units are behind it.
const EXPORT_MAKE: u8 = 1;
/// `buf` is the secret, for the vault to take.
const EXPORT_STORE: u8 = 2;
/// The vault has it. It goes on offer once the consumer can be told.
const EXPORT_OFFER: u8 = 3;
/// `buf` is the answer, owed.
const EXPORT_TELL: u8 = 4;

/// How soon a vault that is not there yet is asked again.
const EXPORT_RETRY_MS: u64 = 10;

/// The longest digest an exporter runs under.
const EXPORT_HASH_MAX: usize = 48;

const _: () = assert!(
    ss::SECRET_LEN <= ss::EXPORT_LEN_MAX
        && ss::EXPORT_LABEL_MAX <= ss::EXPORT_LEN_MAX
        // An export's first unit costs what any other label's does.
        && 2 + 1 + 6 + ss::EXPORT_LABEL_MAX + 1 + 32 + 1 + 9 <= 2 * 64
);
// Every target this module serves DTLS on has a vault that takes a secret:
// it does where AES runs in constant time.
const _: () = assert!(STREAM_CLIENT || AES_IS_CONSTANT_TIME);

/// What a datagram session holds for the secrets its consumer asks for.
struct Exporter {
    /// The exporter master secret, from the handshake's end to the
    /// session's; `live` while there is one.
    master: [u8; EXPORT_HASH_MAX],
    live: bool,
    stage: u8,
    done: u8,
    /// Requests that came while another was in hand, each owed a `BUSY`.
    behind: u8,
    /// The label's length and the secret's, of the request in hand.
    label_len: u8,
    len: u8,
    /// The label's own secret, while `stage` is `EXPORT_MAKE`.
    own: [u8; EXPORT_HASH_MAX],
    buf: [u8; ss::EXPORT_LEN_MAX],
    /// The vault's handle on the last secret, -1 with none. A seat given up
    /// keeps it until the step closes it (`export_let_go`).
    handle: i32,
    /// The request in hand is settled by this, or the session ends.
    due_ms: u64,
    /// Until this, `handle` is on offer.
    lent_ms: u64,
    /// Not before this is a vault that answered `RETRY` asked again.
    again_ms: u64,
}

impl Exporter {
    const fn empty() -> Self {
        Self {
            master: [0; EXPORT_HASH_MAX],
            live: false,
            stage: EXPORT_IDLE,
            done: 0,
            behind: 0,
            label_len: 0,
            len: 0,
            own: [0; EXPORT_HASH_MAX],
            buf: [0; ss::EXPORT_LEN_MAX],
            handle: -1,
            due_ms: 0,
            lent_ms: 0,
            again_ms: 0,
        }
    }

    /// The seat is given up: everything goes but the vault's handle.
    fn reset(&mut self) {
        zeroize(&mut self.master);
        zeroize(&mut self.own);
        zeroize(&mut self.buf);
        let handle = self.handle;
        *self = Self::empty();
        self.handle = handle;
        // Its session is over, and so is the offer.
        self.lent_ms = 0;
    }

    /// Take a request in hand.
    fn begin(&mut self, label: &[u8], len: u16) {
        self.buf[..label.len()].copy_from_slice(label);
        self.label_len = label.len() as u8;
        self.len = len as u8;
        self.done = 0;
        self.again_ms = 0;
        self.stage = EXPORT_MAKE;
    }

    /// Owe the answer `a`.
    fn answer(&mut self, a: &ss::Secret) {
        self.buf[..ss::SECRET_LEN].copy_from_slice(&ss::secret(a));
        self.stage = EXPORT_TELL;
    }
}

/// Session `idx`'s handshake is done: keep its exporter master secret.
/// Called while the master secret is still there, which it comes from.
unsafe fn export_session_ready(s: &mut TlsState, idx: usize) {
    if !keys_other_traffic(s) {
        return;
    }
    let sess = &mut s.sessions[idx];
    let hl = sess.driver.suite.hash_len();
    if let Some(ks) = sess.driver.key_schedule.as_ref() {
        ks.derive_exporter_master(
            &sess.driver.server_finished_hash[..hl],
            &mut sess.exporter.master,
        );
        sess.exporter.live = true;
        s.step_meter.spend(hkdf_cost::HKDF_OP);
    }
}

/// `CMD_SESSION_EXPORT`. Read off the lane only with no control frame kept,
/// so an answer made here always goes.
unsafe fn session_export(s: &mut TlsState, payload: &[u8]) {
    let Some(&[c0, c1]) = payload.get(..2) else {
        let msg = b"[tls] an export request of no known shape was dropped";
        dev_log(&*s.syscalls, 2, msg.as_ptr(), msg.len());
        return;
    };
    let conn_id = u16::from_le_bytes([c0, c1]);
    let si = find_session_by_conn_id(s, conn_id);
    // Its session has ended, which the consumer is told or was.
    if si < 0 || s.sessions[si as usize].state != SessionState::Ready {
        return;
    }
    let idx = si as usize;
    if DGRAM_PARTS == 0 || !s.sessions[idx].driver.dtls {
        let no = ss::Secret::refused(conn_id, abi::answer::UNKNOWN_OP as i8);
        let _ = clear_ctl(s, ss::MSG_SESSION_SECRET, &ss::secret(&no));
        return;
    }
    let now = dev_millis(&*s.syscalls);
    let e: &Exporter = &s.sessions[idx].exporter;
    if e.stage != EXPORT_IDLE || e.behind > 0 {
        if e.behind == u8::MAX {
            session_fail(
                s,
                idx,
                SITE_EXPORT,
                b"[tls] session ended: its consumer asks for secrets and reads no answers",
            );
            return;
        }
        s.sessions[idx].exporter.behind += 1;
        return;
    }
    let lent = export_still_lent(s, idx, now);
    let e: &mut Exporter = &mut s.sessions[idx].exporter;
    e.due_ms = now.saturating_add(u64::from(ss::TAKE_WITHIN_MS));
    match ss::export_parts(payload) {
        _ if !e.live => e.answer(&ss::Secret::refused(conn_id, abi::answer::UNKNOWN_OP as i8)),
        None => e.answer(&ss::Secret::refused(conn_id, abi::answer::INVALID as i8)),
        Some(_) if lent => e.answer(&ss::Secret::refused(conn_id, abi::answer::BUSY as i8)),
        Some(r) => e.begin(r.label, r.len),
    }
}

/// Whether the last secret of session `idx` still waits to be taken. Once
/// it does not, this module's handle on it goes.
unsafe fn export_still_lent(s: &mut TlsState, idx: usize, now: u64) -> bool {
    let e: &Exporter = &s.sessions[idx].exporter;
    if e.handle < 0 {
        return false;
    }
    if now < e.lent_ms {
        // The giver of a key on offer is refused every op but its
        // withdrawal; one that was taken is no key of the giver's.
        let mut arg = [0u8; kv::describe::ARG_LEN];
        let rc = ((*s.syscalls).provider_call)(
            e.handle,
            kv::DESCRIBE,
            arg.as_mut_ptr(),
            arg.len(),
            core::ptr::null_mut(),
            0,
        );
        if rc == abi::answer::DENIED {
            return true;
        }
    }
    export_close(s, idx);
    false
}

/// Close this module's handle on session `idx`'s last secret.
unsafe fn export_close(s: &mut TlsState, idx: usize) {
    let e: &mut Exporter = &mut s.sessions[idx].exporter;
    let handle = core::mem::replace(&mut e.handle, -1);
    e.lent_ms = 0;
    if handle >= 0 {
        ((*s.syscalls).provider_call)(
            handle,
            kv::DESTROY,
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
            0,
        );
    }
}

/// Close the handle of a seat whose session is over, or whose offer has run
/// out: a secret the consumer took is its own by then, and one it did not
/// take goes. Asked of every seat, every step.
unsafe fn export_let_go(s: &mut TlsState, idx: usize, now: u64) {
    let sess = &s.sessions[idx];
    let e: &Exporter = &sess.exporter;
    // One not yet on offer is the request's in hand.
    let held = e.stage == EXPORT_OFFER || now < e.lent_ms;
    if e.handle >= 0 && (sess.state != SessionState::Ready || !held) {
        export_close(s, idx);
    }
}

/// Carry a Ready session's request on as far as the step allows. True when
/// something was done.
unsafe fn export_step(s: &mut TlsState, idx: usize, now: u64) -> bool {
    let sess = &s.sessions[idx];
    let e: &Exporter = &sess.exporter;
    if (e.stage == EXPORT_IDLE && e.behind == 0) || session_unconfirmed(sess) {
        return false;
    }
    if e.stage != EXPORT_IDLE && now >= e.due_ms {
        session_fail(
            s,
            idx,
            SITE_EXPORT,
            b"[tls] session ended: a secret of it could not be handed over in time",
        );
        return true;
    }
    if now < e.again_ms {
        return false;
    }
    let mut did = false;
    while s.sessions[idx].state == SessionState::Ready {
        let on = match s.sessions[idx].exporter.stage {
            EXPORT_MAKE => export_make(s, idx),
            EXPORT_STORE => export_store(s, idx, now),
            EXPORT_OFFER => export_offer(s, idx, now),
            _ => export_tell(s, idx),
        };
        if !on {
            break;
        }
        did = true;
    }
    did
}

/// One unit of the exporter, as the step's meter allows.
unsafe fn export_make(s: &mut TlsState, idx: usize) -> bool {
    if !s.step_meter.take(hkdf_cost::HKDF_OP) {
        return false;
    }
    let sess = &mut s.sessions[idx];
    let alg = sess.driver.suite.hash_alg();
    export_next(&mut sess.exporter, alg, label_prefix(sess.driver.dtls));
    true
}

/// The exporter (RFC 8446 §7.5, no context), a unit at a time: the label's
/// own secret out of the exporter master secret, then a block of
/// HKDF-Expand, each one HMAC. After the last, `e` is at `EXPORT_STORE`.
#[inline(never)]
fn export_next(e: &mut Exporter, alg: HashAlg, prefix: &[u8]) {
    let hl = alg.digest_len();
    let total = usize::from(e.len);
    let mut empty = [0u8; EXPORT_HASH_MAX];
    hash(alg, &[], &mut empty[..hl]);
    if e.done == 0 {
        derive_secret_prefixed(
            alg,
            prefix,
            &e.master[..hl],
            &e.buf[..usize::from(e.label_len)],
            &empty[..hl],
            &mut e.own[..hl],
        );
        e.done = 1;
        return;
    }
    let at = usize::from(e.done - 1) * hl;
    let n = (total - at).min(hl);
    let len = (total as u16).to_be_bytes();
    let label = [prefix.len() as u8 + 8];
    let ctx = [hl as u8];
    let counter = [e.done];
    let mut block = [0u8; EXPORT_HASH_MAX];
    hmac_parts(
        alg,
        &e.own[..hl],
        &[
            &e.buf[at.saturating_sub(hl)..at],
            &len,
            &label,
            prefix,
            b"exporter",
            &ctx,
            &empty[..hl],
            &counter,
        ],
        &mut block[..hl],
    );
    e.buf[at..at + n].copy_from_slice(&block[..n]);
    zeroize(&mut block);
    e.done += 1;
    if at + n == total {
        zeroize(&mut e.own);
        e.stage = EXPORT_STORE;
    }
}

/// The vault took no secret of session `idx`: the session ends.
unsafe fn export_refused(s: &mut TlsState, idx: usize) {
    session_fail(
        s,
        idx,
        SITE_EXPORT,
        b"[tls] session ended: the key vault has no room for a secret of it",
    );
}

/// Store the secret.
#[inline(never)]
unsafe fn export_store(s: &mut TlsState, idx: usize, now: u64) -> bool {
    // The vault works on the step this call is made in.
    if !claim_step_share(s) {
        return false;
    }
    let sys = &*s.syscalls;
    let e: &mut Exporter = &mut s.sessions[idx].exporter;
    let mut arg = kv::store::encode(kv::suite::SECRET, kv::usage::DERIVE);
    let h = (sys.provider_call)(
        -1,
        kv::STORE,
        arg.as_mut_ptr(),
        arg.len(),
        e.buf.as_mut_ptr(),
        usize::from(e.len),
    );
    if h == abi::answer::RETRY {
        e.again_ms = now + EXPORT_RETRY_MS;
        return false;
    }
    zeroize(&mut e.buf);
    if h < 0 {
        export_refused(s, idx);
        return true;
    }
    e.handle = h;
    e.stage = EXPORT_OFFER;
    true
}

/// Put the secret on offer and make the answer: once the consumer knows of
/// the session and its lane has room, so that the time the offer runs is the
/// consumer's.
unsafe fn export_offer(s: &mut TlsState, idx: usize, now: u64) -> bool {
    if announce_owed(&s.sessions[idx]) || s.clear_owed_len > 0 {
        return false;
    }
    let sys = &*s.syscalls;
    let room = (sys.channel_poll)(s.clear_out, POLL_OUT);
    if room <= 0 || (room as u32 & POLL_OUT) == 0 || !claim_step_share(s) {
        return false;
    }
    let mut token = kv::offer::encode(ss::TAKE_WITHIN_MS);
    let rc = (sys.provider_call)(
        s.sessions[idx].exporter.handle,
        kv::OFFER,
        token.as_mut_ptr(),
        token.len(),
        core::ptr::null_mut(),
        0,
    );
    if rc < 0 {
        export_refused(s, idx);
        return true;
    }
    let conn_id = s.sessions[idx].conn_id;
    let e: &mut Exporter = &mut s.sessions[idx].exporter;
    let until = now.saturating_add(u64::from(ss::TAKE_WITHIN_MS));
    let len = u16::from(e.len);
    e.answer(&ss::Secret {
        conn_id,
        status: 0,
        len,
        token,
    });
    e.lent_ms = until;
    e.due_ms = until;
    true
}

/// Write the answer owed, then a `BUSY` for each request behind it. After
/// the kept control frame, as everything on the lane goes.
unsafe fn export_tell(s: &mut TlsState, idx: usize) -> bool {
    let conn_id = s.sessions[idx].conn_id;
    let e: &Exporter = &s.sessions[idx].exporter;
    let first = e.stage == EXPORT_TELL;
    if !first && e.behind == 0 {
        return false;
    }
    let mut rec = [0u8; ss::SECRET_LEN];
    if first {
        rec.copy_from_slice(&e.buf[..ss::SECRET_LEN]);
    } else {
        let busy = ss::Secret::refused(conn_id, abi::answer::BUSY as i8);
        rec = ss::secret(&busy);
    }
    if announce_owed(&s.sessions[idx])
        || s.clear_owed_len > 0
        || !tls_write_raw_frame(
            &*s.syscalls,
            s.clear_out,
            ss::MSG_SESSION_SECRET,
            rec.as_ptr(),
            rec.len() as u16,
        )
    {
        s.frame_write_dropped = s.frame_write_dropped.wrapping_add(1);
        return false;
    }
    let e: &mut Exporter = &mut s.sessions[idx].exporter;
    if first {
        zeroize(&mut e.buf);
        e.stage = EXPORT_IDLE;
    } else {
        e.behind -= 1;
    }
    true
}

/// The earliest clock a seat's exporter is due at, `now` for work the next
/// step carries on; `None` for a seat that waits on nothing of its own.
fn export_next_due(sess: &TlsSession, now: u64) -> Option<u64> {
    let e: &Exporter = &sess.exporter;
    if sess.state != SessionState::Ready {
        return (e.handle >= 0).then_some(now);
    }
    // An offer that runs out is withdrawn.
    let lent = (e.handle >= 0 && e.lent_ms != 0).then_some(e.lent_ms);
    if session_unconfirmed(sess) {
        return lent;
    }
    let own = match e.stage {
        // The answers behind wait for the lane's room, which wakes the
        // instance.
        EXPORT_IDLE => return lent,
        EXPORT_MAKE | EXPORT_STORE => e.again_ms.max(now),
        // The consumer's reading, or the lane's room, wakes the instance.
        EXPORT_OFFER if !announce_owed(sess) => now,
        _ => e.due_ms,
    };
    Some(lent.map_or(own, |l| l.min(own)))
}
