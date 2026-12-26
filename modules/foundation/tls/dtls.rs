// DTLS 1.3 over the datagram contract (RFC 9147): the record discipline
// that makes a session's bytes datagram-shaped. One session pool, one
// handshake driver, one record codec (dtls_record.rs); what differs from
// the stream is here — the cookie exchange that precedes any server
// state, message sequencing and reassembly, flights with their
// retransmission timer, ACKs, per-epoch keys and replay windows, and the
// client's dial to its configured peer.
//
// Shapes shared with the stream path and reused as they are:
//   `recv_buf`   queues whole datagrams, `[len u16 LE][datagram]`.
//   `retx_buf`   holds the plaintext of the current flight (handshake
//                messages in TLS form), for retransmission.
//   `read_keys`/`write_keys` are the current epoch's; `Dgram` keeps the
//                neighbours an epoch change leaves live.
//   `record_scratch` + `clear_pending_*` carry decrypted application data
//                to the consumer exactly as a stream record's does.

// ─── Limits ─────────────────────────────────────────────────────────────

/// The largest datagram this module sends or queues: the contract's.
const DTLS_DATAGRAM_MAX: usize = abi::contracts::net::datagram::PAYLOAD_MAX;
/// Handshake bytes one record carries. A protected record of this size is
/// 5 + 12 + 1024 + 1 + 16 bytes, well inside one datagram with room for
/// the short records of the same flight beside it.
const DTLS_HS_FRAGMENT_MAX: usize = 1024;
/// Application plaintext one `CMD_SEND` may carry over DTLS: one record,
/// one datagram (header, inner type, tag). A longer message is dropped
/// and counted; a datagram consumer sends messages, not a stream.
const DTLS_APP_PLAINTEXT_MAX: usize = DTLS_DATAGRAM_MAX - DTLS_UNIFIED_HDR_LEN - 1 - 16;
const _: () = assert!(DTLS_APP_PLAINTEXT_MAX <= CLEAR_CHUNK_MAX);
/// Messages one flight may hold. A server flight is ServerHello,
/// EncryptedExtensions, CertificateRequest, Certificate,
/// CertificateVerify and Finished; a client's at most Certificate,
/// CertificateVerify and Finished.
const DTLS_FLIGHT_MSGS: usize = 8;
/// Records of the current flight whose acknowledgement is awaited: every
/// fragment of every message, plus the retransmissions in flight.
const DTLS_FLIGHT_RECORDS: usize = 24;
/// Record numbers one ACK of ours names: the records of the peer's
/// current flight that were processed or buffered (RFC 9147 §7).
const DTLS_ACK_MAX: usize = 12;
/// Records in one transmission (RFC 9147 §5.8.3: SHOULD NOT exceed 10).
const DTLS_TX_RECORDS_MAX: usize = 10;
/// Retransmission timer (RFC 9147 §5.8.2): 1 s, doubling to 60 s; 400 ms
/// at first where traffic beside the session waits for it, as a call does.
const DTLS_RETX_INITIAL_MS: u32 = 1000;
const DTLS_RETX_INITIAL_CALL_MS: u32 = 400;
const DTLS_RETX_MAX_MS: u32 = 60_000;
/// A flight still unacknowledged after this many retransmissions is given
/// up: the peer is gone, and the session ends.
const DTLS_RETX_GIVE_UP: u8 = 8;
/// The client's redial backoff after its session ends: 1 s doubling to
/// 60 s, back to 1 s once a handshake completes.
const DTLS_REDIAL_INITIAL_MS: u32 = 1000;
const DTLS_REDIAL_MAX_MS: u32 = 60_000;
/// The cookie key turns over at this cadence; the previous key is still
/// honoured, so a cookie is good for at least this long.
const DTLS_COOKIE_ROTATE_MS: u64 = 60_000;
/// Default `dtls_idle_ms`: a Ready session that hears nothing for a minute
/// is released.
const DTLS_IDLE_DEFAULT_MS: u32 = 60_000;
/// A HelloRetryRequest with a cookie, in TLS form: header, version, random,
/// empty session id, suite, compression, and the supported_versions,
/// key_share and cookie extensions.
const DTLS_HRR_MAX: usize = 4 + 2 + 32 + 1 + 2 + 1 + 2 + 6 + 6 + 6 + DTLS_COOKIE_MAX;
/// Epochs of a session: 0 plaintext, 2 handshake, 3 the first application
/// epoch, 4 and up after KeyUpdates (RFC 9147 §6.1). Epoch 1 (early data)
/// is never used.
const DTLS_EPOCH_HANDSHAKE: u16 = 2;
const DTLS_EPOCH_APP: u16 = 3;
/// A datagram queued in `recv_buf` is prefixed by its length.
const DTLS_QUEUE_HDR: usize = 2;
/// Retransmissions of a datagram-shaped `MSG_PEER` tail: `[family][addr
/// 16][port]`.
const _: () = assert!(PEER_TAIL == 1 + 16 + 2);

// ─── Per-session datagram state ─────────────────────────────────────────

/// One handshake message of the current flight, stored in TLS form in
/// `retx_buf[off .. off + len]`.
#[derive(Clone, Copy)]
struct FlightMsg {
    off: u16,
    len: u16,
    /// The epoch the message was first sealed under: a retransmission
    /// seals it under the same epoch's keys.
    epoch: u16,
    msg_seq: u16,
    /// Body bytes of the message this transmission has already put on the
    /// wire: one that had to wait for a later step goes on from there.
    done_off: u16,
    sent: bool,
    acked: bool,
}

impl FlightMsg {
    const EMPTY: Self = Self {
        off: 0,
        len: 0,
        epoch: 0,
        msg_seq: 0,
        done_off: 0,
        sent: false,
        acked: false,
    };
}

/// One record of the current flight on the wire: which message it
/// carried, and whether the peer acknowledged it.
#[derive(Clone, Copy)]
struct FlightRec {
    epoch: u16,
    seq: u64,
    msg: u8,
    acked: bool,
}

impl FlightRec {
    const EMPTY: Self = Self {
        epoch: 0,
        seq: 0,
        msg: 0,
        acked: false,
    };
}

/// The handshake message being reassembled into `driver.in_buf`.
#[derive(Clone, Copy)]
struct RxMessage {
    active: bool,
    msg_type: u8,
    msg_len: u32,
    ranges: FragRanges,
}

impl RxMessage {
    const EMPTY: Self = Self {
        active: false,
        msg_type: 0,
        msg_len: 0,
        ranges: FragRanges::new(),
    };
}

/// The rest of a handshake record whose first messages are with the driver:
/// taken once it has run, since what it reads moves where the next message
/// is put. Offsets into `recv_buf`, whose head the record's datagram is.
#[derive(Clone, Copy)]
struct HsRest {
    live: bool,
    epoch: u16,
    seq: u64,
    /// The next fragment's header, the end of the fragments, and the end of
    /// the record.
    at: u16,
    end: u16,
    rec_end: u16,
}

impl HsRest {
    const NONE: Self = Self {
        live: false,
        epoch: 0,
        seq: 0,
        at: 0,
        end: 0,
        rec_end: 0,
    };
}

/// What a session over datagrams keeps beside the stream's state.
struct Dgram {
    /// The peer, network order; the key a datagram is routed by.
    peer_ip: [u8; 4],
    peer_port: u16,
    /// Current epochs (RFC 9147 §6.1).
    send_epoch: u16,
    recv_epoch: u16,
    /// Record-number encryption keys of the current epochs (§4.2.3).
    sn_write: [u8; 32],
    sn_read: [u8; 32],
    /// The handshake epoch's write keys, kept after the application keys
    /// are installed so the Finished flight can be retransmitted.
    hs_write_keys: TrafficKeys,
    hs_sn_write: [u8; 32],
    hs_write_live: bool,
    /// The previous read epoch's keys and window: a peer's retransmission
    /// of its last flight, or its last records before a KeyUpdate, still
    /// open (§8).
    prev_read_keys: TrafficKeys,
    prev_sn_read: [u8; 32],
    prev_window: ReplayWindow,
    prev_epoch: u16,
    prev_read_live: bool,
    /// Replay window of the current read epoch (§4.5.3).
    window: ReplayWindow,
    /// Sequence of the next epoch-0 record this side sends.
    plain_send_seq: u64,
    /// Handshake message sequencing (§5.2).
    next_send_msg_seq: u16,
    next_recv_msg_seq: u16,
    rx: RxMessage,
    rest: HsRest,
    /// An opened record of application data the session may not pass on yet
    /// (`session_unconfirmed`), at the head of the queue.
    held: HsRest,
    /// A server session: the tag of the cookie its hello carried, which
    /// tells that hello arriving again from another handshake's.
    cookie_tag: [u8; COOKIE_TAG_LEN],
    /// The current flight: messages and the records that carried them.
    flight: [FlightMsg; DTLS_FLIGHT_MSGS],
    flight_len: u8,
    flight_bytes: u16,
    recs: [FlightRec; DTLS_FLIGHT_RECORDS],
    recs_len: u8,
    /// Retransmission timer: when it fires, the interval, how often it has,
    /// and the interval a flight begins with.
    retx_at_ms: u64,
    retx_ms: u32,
    retx_count: u8,
    retx_first_ms: u32,
    /// The peer repeated its flight: ours goes again (§5.8.1), once it has
    /// gone out whole. The peer is there, so the timer does not back off for
    /// it and it counts toward giving up nothing.
    resend_asked: bool,
    /// Records of the peer's current flight to acknowledge (§7).
    ack_list: [(u16, u64); DTLS_ACK_MAX],
    ack_len: u8,
    ack_due: bool,
    /// Wall-clock millisecond of the last record accepted from the peer.
    last_rx_ms: u64,
    /// A KeyUpdate of ours is in the flight; the write keys turn over when
    /// it is acknowledged (§8).
    ku_pending: bool,
    /// Offset into the datagram at the head of the queue.
    queue_off: u16,
    /// Datagrams dropped for want of queue room.
    queue_dropped: u32,
}

impl Dgram {
    const fn empty() -> Self {
        Self {
            peer_ip: [0; 4],
            peer_port: 0,
            send_epoch: 0,
            recv_epoch: 0,
            sn_write: [0; 32],
            sn_read: [0; 32],
            hs_write_keys: TrafficKeys::empty(),
            hs_sn_write: [0; 32],
            hs_write_live: false,
            prev_read_keys: TrafficKeys::empty(),
            prev_sn_read: [0; 32],
            prev_window: ReplayWindow::new(),
            prev_epoch: 0,
            prev_read_live: false,
            window: ReplayWindow::new(),
            plain_send_seq: 0,
            next_send_msg_seq: 0,
            next_recv_msg_seq: 0,
            rx: RxMessage::EMPTY,
            rest: HsRest::NONE,
            held: HsRest::NONE,
            cookie_tag: [0; COOKIE_TAG_LEN],
            flight: [FlightMsg::EMPTY; DTLS_FLIGHT_MSGS],
            flight_len: 0,
            flight_bytes: 0,
            recs: [FlightRec::EMPTY; DTLS_FLIGHT_RECORDS],
            recs_len: 0,
            retx_at_ms: 0,
            retx_ms: DTLS_RETX_INITIAL_MS,
            retx_count: 0,
            retx_first_ms: DTLS_RETX_INITIAL_MS,
            resend_asked: false,
            ack_list: [(0, 0); DTLS_ACK_MAX],
            ack_len: 0,
            ack_due: false,
            last_rx_ms: 0,
            ku_pending: false,
            queue_off: 0,
            queue_dropped: 0,
        }
    }

    fn reset(&mut self) {
        zeroize(&mut self.sn_write);
        zeroize(&mut self.sn_read);
        zeroize(&mut self.hs_sn_write);
        zeroize(&mut self.prev_sn_read);
        zeroize(&mut self.hs_write_keys.key);
        zeroize(&mut self.hs_write_keys.iv);
        zeroize(&mut self.prev_read_keys.key);
        zeroize(&mut self.prev_read_keys.iv);
        *self = Self::empty();
    }

    fn matches(&self, ip: &[u8; 4], port: u16) -> bool {
        self.peer_ip == *ip && self.peer_port == port
    }

    /// Whether the current flight still waits on the peer.
    fn flight_outstanding(&self) -> bool {
        let mut i = 0;
        while i < self.flight_len as usize {
            if !self.flight[i].acked {
                return true;
            }
            i += 1;
        }
        false
    }

    fn clear_flight(&mut self) {
        self.flight_len = 0;
        self.flight_bytes = 0;
        self.recs_len = 0;
        self.retx_at_ms = 0;
        self.retx_ms = self.retx_first_ms;
        self.retx_count = 0;
        self.resend_asked = false;
    }

    /// The interval this session's flights are first repeated after.
    fn set_first_retx(&mut self, ms: u32) {
        self.retx_first_ms = ms;
        self.retx_ms = ms;
    }

    /// Whether every message of the current flight has been on the wire.
    fn flight_sent(&self) -> bool {
        self.flight[..self.flight_len as usize]
            .iter()
            .all(|m| m.sent)
    }

    fn note_ack(&mut self, epoch: u16, seq: u64) {
        let mut i = 0;
        while i < self.ack_len as usize {
            if self.ack_list[i] == (epoch, seq) {
                self.ack_due = true;
                return;
            }
            i += 1;
        }
        if (self.ack_len as usize) < DTLS_ACK_MAX {
            self.ack_list[self.ack_len as usize] = (epoch, seq);
            self.ack_len += 1;
        }
        self.ack_due = true;
    }
}

/// `MSG_PEER`'s tail for a v4 peer: `[AF_INET][addr 4 + 12 zero][port LE]`.
fn dgram_peer_tail(ip: &[u8; 4], port: u16) -> [u8; PEER_TAIL] {
    let mut tail = [0u8; PEER_TAIL];
    tail[0] = net_proto::AF_INET;
    tail[1..5].copy_from_slice(ip);
    let pt = port.to_le_bytes();
    tail[17] = pt[0];
    tail[18] = pt[1];
    tail
}

// ─── Sending ────────────────────────────────────────────────────────────

/// One datagram to `(ip, port)` through the bound endpoint. False when the
/// channel had no room or the endpoint is not bound; the datagram is lost,
/// as a datagram may be, and counted.
unsafe fn dgram_send_raw(s: &mut TlsState, ip: &[u8; 4], port: u16, data: &[u8]) -> bool {
    let sys = &*s.syscalls;
    let to = DgPeer::V4 {
        ip: u32::from_be_bytes(*ip),
        port,
    };
    let n = s.dgram_ep.send_to(
        sys,
        s.cipher_out,
        to,
        data,
        s.net_scratch.as_mut_ptr(),
        NET_SCRATCH_SIZE,
    );
    if n == 0 {
        s.frame_write_dropped = s.frame_write_dropped.wrapping_add(1);
        return false;
    }
    s.tlm.bytes_out = s.tlm.bytes_out.wrapping_add(data.len() as u32);
    true
}

/// The session's record `rec` as one datagram to its peer. The stream's
/// `write_record_now` ends here for a datagram session.
unsafe fn dgram_send_record(s: &mut TlsState, idx: usize, rec: *const u8, total: usize) -> bool {
    let (ip, port) = {
        let d: &Dgram = &s.sessions[idx].dgram;
        (d.peer_ip, d.peer_port)
    };
    let data = core::slice::from_raw_parts(rec, total);
    dgram_send_raw(s, &ip, port, data)
}

/// Seal `plaintext_len` bytes at `rec[5..]` as one record of `sess` under
/// its current write epoch. Epoch 0 writes a plaintext record (13-byte
/// header; the caller passes `inner_ct` as the content type), which only a
/// handshake message or an alert may be. The record's total length, or
/// `None` when the keys refuse.
unsafe fn dgram_seal_current(
    sess: &mut TlsSession,
    inner_ct: u8,
    plaintext_len: usize,
    rec: &mut [u8],
) -> Option<usize> {
    let d: &mut Dgram = &mut sess.dgram;
    if d.send_epoch == 0 {
        // Plaintext: the payload sits at rec[5..]; the 13-byte header
        // needs it at rec[13..].
        if rec.len() < DTLS_PLAINTEXT_HDR_LEN + plaintext_len || plaintext_len > 0xFFFF {
            return None;
        }
        core::ptr::copy(
            rec.as_ptr().add(DTLS_UNIFIED_HDR_LEN),
            rec.as_mut_ptr().add(DTLS_PLAINTEXT_HDR_LEN),
            plaintext_len,
        );
        let mut hdr = [0u8; DTLS_PLAINTEXT_HDR_LEN];
        build_plaintext_header(inner_ct, 0, d.plain_send_seq, plaintext_len, &mut hdr);
        d.plain_send_seq = d.plain_send_seq.wrapping_add(1);
        rec[..DTLS_PLAINTEXT_HDR_LEN].copy_from_slice(&hdr);
        return Some(DTLS_PLAINTEXT_HDR_LEN + plaintext_len);
    }
    let suite = sess.driver.suite;
    let key_len = suite.key_len();
    seal_dtls_record(
        suite,
        &mut sess.write_keys,
        &d.sn_write[..key_len],
        d.send_epoch,
        inner_ct,
        plaintext_len,
        rec,
    )
}

/// Begin sealing the clear side's next message, `len` bytes at the head of
/// `clear_in`, as the one record a datagram message is, over steps: read
/// into `tx_stall` (a datagram session never holds a stalled record there),
/// framed, its record number taken, and the job's first units run on what
/// the step has left. True: the message is the job's, or was dropped.
unsafe fn dgram_seal_begin(s: &mut TlsState, idx: usize, len: usize) -> bool {
    let sys = &*s.syscalls;
    let sess = &mut s.sessions[idx];
    (sys.channel_read)(
        s.clear_in,
        sess.tx_stall.as_mut_ptr().add(DTLS_UNIFIED_HDR_LEN),
        len,
    );
    sess.wh.clear_total = sess.wh.clear_total.wrapping_add(len as u64);
    let suite = sess.driver.suite;
    let key_len = suite.key_len();
    let epoch = sess.dgram.send_epoch;
    let begun = if epoch == 0 {
        None
    } else {
        begin_dtls_seal(
            suite,
            &mut sess.write_keys,
            &sess.dgram.sn_write[..key_len],
            epoch,
            CT_APPLICATION_DATA,
            len,
            &mut sess.tx_stall[..WIRE_RECORD_MAX],
        )
    };
    let Some((mut key, nonce, data_len, total)) = begun else {
        s.dgram_oversize_dropped = s.dgram_oversize_dropped.wrapping_add(1);
        return true;
    };
    sess.aead = ChaChaPolyJob::start(&key, &nonce, false);
    zeroize(&mut key);
    sess.aead_on = AEAD_DGRAM_SEAL;
    sess.aead_epoch = epoch;
    sess.aead_text = data_len as u16;
    sess.aead_total = total as u16;
    dgram_seal_drive(s, idx);
    true
}

/// Continue session `idx`'s datagram seal on what the step has left; the
/// record, once sealed, goes out. One whose epoch's keys were replaced
/// meanwhile is lost, as a datagram may be.
unsafe fn dgram_seal_drive(s: &mut TlsState, idx: usize) {
    if s.sessions[idx].aead_on != AEAD_DGRAM_SEAL {
        return;
    }
    let sess = &mut s.sessions[idx];
    let data_len = sess.aead_text as usize;
    let mut hdr = [0u8; DTLS_UNIFIED_HDR_LEN];
    hdr.copy_from_slice(&sess.tx_stall[..DTLS_UNIFIED_HDR_LEN]);
    let text = sess.tx_stall.as_mut_ptr().add(DTLS_UNIFIED_HDR_LEN);
    let job: *mut ChaChaPolyJob = &mut sess.aead;
    let step = aead_job_run(s, job, &hdr, text, data_len, &[0u8; 16]);
    let sess = &mut s.sessions[idx];
    let tag = match step {
        AeadStep::Pending => return,
        AeadStep::Sealed(tag) => tag,
        AeadStep::Opened | AeadStep::Refused => {
            sess.aead_on = AEAD_NONE;
            return;
        }
    };
    sess.aead_on = AEAD_NONE;
    if sess.dgram.send_epoch != sess.aead_epoch {
        return;
    }
    let suite = sess.driver.suite;
    let key_len = suite.key_len();
    end_dtls_seal(
        suite,
        &sess.dgram.sn_write[..key_len],
        data_len,
        &tag,
        &mut sess.tx_stall,
    );
    let total = sess.aead_total as usize;
    let mut rec = [0u8; WIRE_RECORD_MAX];
    rec[..total].copy_from_slice(&sess.tx_stall[..total]);
    if let EmitOutcome::Failed = emit_record(s, idx, rec.as_ptr(), total) {
        let msg: &[u8] = b"[tls] record not emitted; session->Error";
        dev_log(&*s.syscalls, 3, msg.as_ptr(), msg.len());
        s.sessions[idx].state = SessionState::Error;
        s.sessions[idx].err_site = 3;
        s.last_err_site = 3;
    }
}

/// A plaintext alert at epoch 0 to a peer without a session: the stateless
/// server's refusal (RFC 9147 §5.1: `illegal_parameter` for a bad cookie).
/// `seq` is the record number of the hello it answers: a server that keeps
/// no count of its own numbers an answer as the record it answers.
unsafe fn dgram_send_plain_alert(
    s: &mut TlsState,
    ip: &[u8; 4],
    port: u16,
    seq: u64,
    description: u8,
) {
    let body = build_alert(description);
    let mut rec = [0u8; DTLS_PLAINTEXT_HDR_LEN + 2];
    let mut hdr = [0u8; DTLS_PLAINTEXT_HDR_LEN];
    build_plaintext_header(CT_ALERT, 0, seq, 2, &mut hdr);
    rec[..DTLS_PLAINTEXT_HDR_LEN].copy_from_slice(&hdr);
    rec[DTLS_PLAINTEXT_HDR_LEN..].copy_from_slice(&body);
    let _ = dgram_send_raw(s, ip, port, &rec);
}

// ─── Keys and epochs ────────────────────────────────────────────────────

/// Called once the handshake keys are installed on `read_keys` /
/// `write_keys`: epoch 2 both ways, with the record-number keys.
unsafe fn dgram_handshake_keys_installed(sess: &mut TlsSession) {
    let suite = sess.driver.suite;
    let Some(ks) = sess.driver.key_schedule.as_ref() else {
        return;
    };
    let hl = ks.hash_len;
    let (w_secret, r_secret) = if sess.driver.is_server {
        (&ks.server_hs_secret[..hl], &ks.client_hs_secret[..hl])
    } else {
        (&ks.client_hs_secret[..hl], &ks.server_hs_secret[..hl])
    };
    let d: &mut Dgram = &mut sess.dgram;
    derive_sn_key(suite, w_secret, &mut d.sn_write);
    derive_sn_key(suite, r_secret, &mut d.sn_read);
    d.send_epoch = DTLS_EPOCH_HANDSHAKE;
    d.recv_epoch = DTLS_EPOCH_HANDSHAKE;
    d.window = ReplayWindow::new();
    d.prev_read_live = false;
}

/// Called once the application keys are installed: epoch 3 both ways. The
/// handshake write keys stay for the flight still awaiting its
/// acknowledgement; the handshake read keys stay for the peer's
/// retransmission of its last flight.
unsafe fn dgram_app_keys_installed(
    sess: &mut TlsSession,
    hs_read: TrafficKeys,
    hs_write: TrafficKeys,
) {
    let suite = sess.driver.suite;
    let Some(ks) = sess.driver.key_schedule.as_ref() else {
        return;
    };
    let hl = ks.hash_len;
    let (w_secret, r_secret) = if sess.driver.is_server {
        (&ks.server_app_secret[..hl], &ks.client_app_secret[..hl])
    } else {
        (&ks.client_app_secret[..hl], &ks.server_app_secret[..hl])
    };
    let d: &mut Dgram = &mut sess.dgram;
    d.hs_write_keys = hs_write;
    d.hs_sn_write = d.sn_write;
    d.hs_write_live = true;
    d.prev_read_keys = hs_read;
    d.prev_sn_read = d.sn_read;
    d.prev_window = d.window;
    d.prev_epoch = d.recv_epoch;
    d.prev_read_live = true;
    derive_sn_key(suite, w_secret, &mut d.sn_write);
    derive_sn_key(suite, r_secret, &mut d.sn_read);
    d.send_epoch = DTLS_EPOCH_APP;
    d.recv_epoch = DTLS_EPOCH_APP;
    d.window = ReplayWindow::new();
}

/// After `rotate_traffic_keys(sess, true)`: the peer's KeyUpdate moved its
/// epoch on. The retired keys stay live until a record opens under the
/// new ones.
unsafe fn dgram_after_read_rotation(sess: &mut TlsSession, retired: TrafficKeys) {
    let suite = sess.driver.suite;
    let is_server = sess.driver.is_server;
    let Some(ks) = sess.driver.key_schedule.as_ref() else {
        return;
    };
    let hl = ks.hash_len;
    let secret = if is_server {
        &ks.client_app_secret[..hl]
    } else {
        &ks.server_app_secret[..hl]
    };
    let d: &mut Dgram = &mut sess.dgram;
    d.prev_read_keys = retired;
    d.prev_sn_read = d.sn_read;
    d.prev_window = d.window;
    d.prev_epoch = d.recv_epoch;
    d.prev_read_live = true;
    derive_sn_key(suite, secret, &mut d.sn_read);
    d.recv_epoch = d.recv_epoch.wrapping_add(1);
    d.window = ReplayWindow::new();
}

/// After `rotate_traffic_keys(sess, false)`: our KeyUpdate was
/// acknowledged, the new write epoch begins. The retired epoch's keys are
/// not kept: everything sealed under them was acknowledged or is lost.
unsafe fn dgram_after_write_rotation(sess: &mut TlsSession) {
    let suite = sess.driver.suite;
    let is_server = sess.driver.is_server;
    let Some(ks) = sess.driver.key_schedule.as_ref() else {
        return;
    };
    let hl = ks.hash_len;
    let secret = if is_server {
        &ks.server_app_secret[..hl]
    } else {
        &ks.client_app_secret[..hl]
    };
    let d: &mut Dgram = &mut sess.dgram;
    derive_sn_key(suite, secret, &mut d.sn_write);
    d.send_epoch = d.send_epoch.wrapping_add(1);
    d.hs_write_live = false;
    d.ku_pending = false;
}

// ─── Flights ────────────────────────────────────────────────────────────

/// Move every complete handshake message in `driver.out_buf` into the
/// flight, then put the flight's unsent messages on the wire. The stream's
/// `record_drain_outbound` for a datagram session.
unsafe fn dgram_drain_outbound(s: &mut TlsState, idx: usize) {
    loop {
        let sess = &mut s.sessions[idx];
        if sess.driver.out_len < 4 {
            break;
        }
        let body_len = ((sess.driver.out_buf[1] as usize) << 16)
            | ((sess.driver.out_buf[2] as usize) << 8)
            | (sess.driver.out_buf[3] as usize);
        let total = 4 + body_len;
        if total > sess.driver.out_len {
            break;
        }
        let d: &mut Dgram = &mut sess.dgram;
        let off = d.flight_bytes as usize;
        if d.flight_len as usize >= DTLS_FLIGHT_MSGS
            || off + total > RETX_BUF_SIZE
            || total > u16::MAX as usize
        {
            // A flight this module cannot hold whole cannot be
            // retransmitted whole: the session ends rather than sending a
            // flight it could not repeat.
            sess.state = SessionState::Error;
            sess.err_site = 60;
            s.last_err_site = 60;
            return;
        }
        sess.retx_buf[off..off + total].copy_from_slice(&sess.driver.out_buf[..total]);
        let d: &mut Dgram = &mut sess.dgram;
        d.flight[d.flight_len as usize] = FlightMsg {
            off: off as u16,
            len: total as u16,
            epoch: d.send_epoch,
            msg_seq: d.next_send_msg_seq,
            done_off: 0,
            sent: false,
            acked: false,
        };
        d.flight_len += 1;
        d.flight_bytes = (off + total) as u16;
        d.next_send_msg_seq = d.next_send_msg_seq.wrapping_add(1);
        let remain = sess.driver.out_len - total;
        if remain > 0 {
            core::ptr::copy(
                sess.driver.out_buf.as_ptr().add(total),
                sess.driver.out_buf.as_mut_ptr(),
                remain,
            );
        }
        sess.driver.out_len = remain;
    }
    dgram_emit_flight(s, idx, Emit::New);
}

/// What a call of `dgram_emit_flight` puts on the wire.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Emit {
    /// The flight's messages that have not gone yet.
    New,
    /// Every unacknowledged one again: the timer fired.
    Timer,
    /// The same, because the peer repeated its own flight.
    Asked,
}

/// Put the flight's messages (`what`) on the wire as fragments, coalesced
/// into datagrams, at most `DTLS_TX_RECORDS_MAX` records and, protected,
/// each a unit of the step's share (`record_unit`); what does not go this
/// step goes on from there next. Starts the retransmission timer when
/// anything awaits acknowledgement.
// Its datagram staging stays off the step's frame until it is called.
#[inline(never)]
unsafe fn dgram_emit_flight(s: &mut TlsState, idx: usize, what: Emit) {
    let resend = what != Emit::New;
    let sys = &*s.syscalls;
    let now = dev_millis(sys);
    let mut dg = [0u8; DTLS_DATAGRAM_MAX];
    let mut dg_len = 0usize;
    let mut records = 0usize;
    if resend {
        let d: &mut Dgram = &mut s.sessions[idx].dgram;
        let mut j = 0;
        while j < d.flight_len as usize {
            if !d.flight[j].acked {
                dgram_forget_records_of(d, j as u8);
                d.flight[j].sent = false;
                d.flight[j].done_off = 0;
            }
            j += 1;
        }
    }
    let mut waits = false;
    let mut i = 0;
    while i < s.sessions[idx].dgram.flight_len as usize && records < DTLS_TX_RECORDS_MAX && !waits {
        let m = s.sessions[idx].dgram.flight[i];
        if m.sent {
            i += 1;
            continue;
        }
        let msg_type = s.sessions[idx].retx_buf[m.off as usize];
        let body_len = m.len as usize - 4;
        // Within one datagram, and within the peer's record-size limit.
        let frag_max = DTLS_HS_FRAGMENT_MAX.min(s.sessions[idx].hs_fragment_max as usize);
        let mut frag_off = m.done_off as usize;
        while frag_off < body_len && records < DTLS_TX_RECORDS_MAX {
            // A protected fragment carries what the step's meter can seal
            // now, the record number's mask a further ChaCha20 block; the
            // rest of the message goes on a later step.
            let fits = if m.epoch != 0 {
                record_content_now(s, DTLS_HS_HEADER_LEN + 64)
            } else {
                usize::MAX
            };
            let frag_len = (body_len - frag_off).min(frag_max).min(fits);
            if frag_len == 0
                || (m.epoch != 0
                    && record_unit(s, DTLS_HS_HEADER_LEN + frag_len + 1 + 64) != RecordUnit::Run)
            {
                waits = true;
                break;
            }
            let hs = HsFrag {
                msg_type,
                msg_len: body_len,
                message_seq: m.msg_seq,
                frag_off,
                frag_len,
            };
            // The sealed record is at most header + hs header + fragment
            // + inner type + tag, padded to 16 content bytes.
            let bound = DTLS_PLAINTEXT_HDR_LEN + DTLS_HS_HEADER_LEN + frag_len.max(16) + 1 + 16;
            if dg_len + bound > DTLS_DATAGRAM_MAX && dg_len > 0 {
                let (ip, port) = {
                    let d: &Dgram = &s.sessions[idx].dgram;
                    (d.peer_ip, d.peer_port)
                };
                let _ = dgram_send_raw(s, &ip, port, &dg[..dg_len]);
                dg_len = 0;
            }
            let n = match dgram_build_hs_record(
                &mut s.sessions[idx],
                m.epoch,
                &hs,
                m.off as usize + 4 + frag_off,
                i as u8,
                &mut dg[dg_len..],
            ) {
                Some(n) => n,
                None => {
                    s.sessions[idx].state = SessionState::Error;
                    s.sessions[idx].err_site = 61;
                    s.last_err_site = 61;
                    return;
                }
            };
            dg_len += n;
            records += 1;
            frag_off += frag_len;
        }
        if frag_off < body_len {
            // Out of records or of the step's share: the message goes on
            // from here next time, its records sent so far kept for
            // acknowledgement.
            s.sessions[idx].dgram.flight[i].done_off = frag_off as u16;
            break;
        }
        s.sessions[idx].dgram.flight[i].sent = true;
        s.sessions[idx].dgram.flight[i].done_off = 0;
        i += 1;
    }
    if dg_len > 0 {
        let (ip, port) = {
            let d: &Dgram = &s.sessions[idx].dgram;
            (d.peer_ip, d.peer_port)
        };
        let _ = dgram_send_raw(s, &ip, port, &dg[..dg_len]);
    }
    let d: &mut Dgram = &mut s.sessions[idx].dgram;
    if d.flight_outstanding() && (d.retx_at_ms == 0 || resend) {
        if what == Emit::Timer {
            d.retx_ms = d.retx_ms.saturating_mul(2).min(DTLS_RETX_MAX_MS);
            d.retx_count = d.retx_count.saturating_add(1);
        }
        d.retx_at_ms = now.saturating_add(u64::from(d.retx_ms));
    }
}

/// Drop the record entries of flight message `msg` (it is about to be
/// re-sent under fresh record numbers).
fn dgram_forget_records_of(d: &mut Dgram, msg: u8) {
    let mut w = 0;
    let mut r = 0;
    while r < d.recs_len as usize {
        if d.recs[r].msg != msg {
            d.recs[w] = d.recs[r];
            w += 1;
        }
        r += 1;
    }
    d.recs_len = w as u8;
}

/// One handshake record at `out[0..]`: the fragment `hs` of the flight
/// message whose body sits in `retx_buf` at `body_off`, sealed under
/// `epoch` — 0 plaintext, the current write epoch, or the retained
/// handshake epoch. Records the record number for acknowledgement.
unsafe fn dgram_build_hs_record(
    sess: &mut TlsSession,
    epoch: u16,
    hs: &HsFrag,
    body_off: usize,
    msg: u8,
    out: &mut [u8],
) -> Option<usize> {
    let suite = sess.driver.suite;
    let key_len = suite.key_len();
    let plain_len = DTLS_HS_HEADER_LEN + hs.frag_len;
    let mut hs_hdr = [0u8; DTLS_HS_HEADER_LEN];
    build_hs_header(hs, &mut hs_hdr);
    if epoch == 0 {
        let total = DTLS_PLAINTEXT_HDR_LEN + plain_len;
        if out.len() < total {
            return None;
        }
        let seq = sess.dgram.plain_send_seq;
        let mut hdr = [0u8; DTLS_PLAINTEXT_HDR_LEN];
        build_plaintext_header(CT_HANDSHAKE, 0, seq, plain_len, &mut hdr);
        out[..DTLS_PLAINTEXT_HDR_LEN].copy_from_slice(&hdr);
        out[DTLS_PLAINTEXT_HDR_LEN..DTLS_PLAINTEXT_HDR_LEN + DTLS_HS_HEADER_LEN]
            .copy_from_slice(&hs_hdr);
        out[DTLS_PLAINTEXT_HDR_LEN + DTLS_HS_HEADER_LEN..total]
            .copy_from_slice(&sess.retx_buf[body_off..body_off + hs.frag_len]);
        sess.dgram.plain_send_seq = seq.wrapping_add(1);
        dgram_note_record(&mut sess.dgram, 0, seq, msg)?;
        return Some(total);
    }
    if out.len() < DTLS_UNIFIED_HDR_LEN + plain_len + 1 + 16 {
        return None;
    }
    out[DTLS_UNIFIED_HDR_LEN..DTLS_UNIFIED_HDR_LEN + DTLS_HS_HEADER_LEN].copy_from_slice(&hs_hdr);
    out[DTLS_UNIFIED_HDR_LEN + DTLS_HS_HEADER_LEN..DTLS_UNIFIED_HDR_LEN + plain_len]
        .copy_from_slice(&sess.retx_buf[body_off..body_off + hs.frag_len]);
    let d: &mut Dgram = &mut sess.dgram;
    let (keys, sn): (&mut TrafficKeys, &[u8]) = if epoch == d.send_epoch {
        (&mut sess.write_keys, &d.sn_write[..key_len])
    } else if d.hs_write_live && epoch == DTLS_EPOCH_HANDSHAKE {
        (&mut d.hs_write_keys, &d.hs_sn_write[..key_len])
    } else {
        return None;
    };
    let seq = keys.seq;
    let n = seal_dtls_record(suite, keys, sn, epoch, CT_HANDSHAKE, plain_len, out)?;
    dgram_note_record(&mut sess.dgram, epoch, seq, msg)?;
    Some(n)
}

fn dgram_note_record(d: &mut Dgram, epoch: u16, seq: u64, msg: u8) -> Option<()> {
    if d.recs_len as usize >= DTLS_FLIGHT_RECORDS {
        return None;
    }
    d.recs[d.recs_len as usize] = FlightRec {
        epoch,
        seq,
        msg,
        acked: false,
    };
    d.recs_len += 1;
    Some(())
}

/// The peer acknowledged record `(epoch, seq)`: every flight message all
/// of whose records are acknowledged is done. True when the flight is.
fn dgram_take_ack(d: &mut Dgram, epoch: u16, seq: u64) -> bool {
    let mut i = 0;
    while i < d.recs_len as usize {
        if d.recs[i].epoch == epoch && d.recs[i].seq == seq {
            d.recs[i].acked = true;
        }
        i += 1;
    }
    let mut m = 0;
    while m < d.flight_len as usize {
        if !d.flight[m].acked && d.flight[m].sent {
            let mut all = true;
            let mut any = false;
            let mut r = 0;
            while r < d.recs_len as usize {
                if d.recs[r].msg == m as u8 {
                    any = true;
                    all &= d.recs[r].acked;
                }
                r += 1;
            }
            if any && all {
                d.flight[m].acked = true;
            }
        }
        m += 1;
    }
    if d.flight_outstanding() {
        false
    } else {
        d.clear_flight();
        true
    }
}

/// The peer's next flight began: ours is implicitly acknowledged (RFC 9147
/// §7), and the acknowledgement list of its previous flight is over.
fn dgram_peer_flight_began(d: &mut Dgram) {
    if !d.ku_pending {
        d.clear_flight();
    }
    d.ack_len = 0;
    d.ack_due = false;
}

// ─── Receiving ──────────────────────────────────────────────────────────

/// Queue `data` (one datagram) on the session. A full queue drops it, as
/// the network might have.
unsafe fn dgram_enqueue(s: &mut TlsState, idx: usize, data: &[u8]) {
    let sess = &mut s.sessions[idx];
    let need = DTLS_QUEUE_HDR + data.len();
    if data.len() > DTLS_DATAGRAM_MAX || sess.recv_len + need > RECV_BUF_SIZE {
        sess.dgram.queue_dropped = sess.dgram.queue_dropped.wrapping_add(1);
        return;
    }
    let at = sess.recv_len;
    let len = (data.len() as u16).to_le_bytes();
    sess.recv_buf[at] = len[0];
    sess.recv_buf[at + 1] = len[1];
    sess.recv_buf[at + 2..at + need].copy_from_slice(data);
    sess.recv_len += need;
    s.tlm.bytes_in = s.tlm.bytes_in.wrapping_add(data.len() as u32);
}

/// Drop the datagram at the head of the queue.
fn dgram_pop_head(sess: &mut TlsSession) {
    if sess.recv_len < DTLS_QUEUE_HDR {
        sess.recv_len = 0;
        sess.dgram.queue_off = 0;
        return;
    }
    let len = u16::from_le_bytes([sess.recv_buf[0], sess.recv_buf[1]]) as usize;
    let consumed = (DTLS_QUEUE_HDR + len).min(sess.recv_len);
    let remain = sess.recv_len - consumed;
    if remain > 0 {
        // SAFETY: both ranges lie inside `recv_buf`; `copy` allows overlap.
        unsafe {
            core::ptr::copy(
                sess.recv_buf.as_ptr().add(consumed),
                sess.recv_buf.as_mut_ptr(),
                remain,
            );
        }
    }
    sess.recv_len = remain;
    sess.dgram.queue_off = 0;
}

/// What the record at the head of the queue is, before it is opened.
enum DgRecord {
    /// Nothing queued.
    Empty,
    /// A plaintext record: content type and the span of its body.
    Plain { ct: u8, off: usize, len: usize },
    /// A protected record: its header and the span of the whole record.
    Protected {
        hdr: UnifiedHdr,
        off: usize,
        len: usize,
    },
    /// Bytes that are not a record: the rest of the datagram is dropped.
    Garbage,
}

fn dgram_head_record(sess: &TlsSession) -> DgRecord {
    if sess.recv_len < DTLS_QUEUE_HDR {
        return DgRecord::Empty;
    }
    let dg_len = u16::from_le_bytes([sess.recv_buf[0], sess.recv_buf[1]]) as usize;
    let start = DTLS_QUEUE_HDR + sess.dgram.queue_off as usize;
    let end = DTLS_QUEUE_HDR + dg_len;
    if start >= end || end > sess.recv_len {
        return DgRecord::Garbage;
    }
    let d = &sess.recv_buf[start..end];
    match record_is_plaintext(d[0]) {
        Some(true) => match parse_plaintext_header(d) {
            Some(h) if h.epoch == 0 && DTLS_PLAINTEXT_HDR_LEN + h.len <= d.len() => {
                DgRecord::Plain {
                    ct: h.content_type,
                    off: start + DTLS_PLAINTEXT_HDR_LEN,
                    len: h.len,
                }
            }
            _ => DgRecord::Garbage,
        },
        Some(false) => match parse_unified_header(d) {
            Some(h) if !h.cid => DgRecord::Protected {
                off: start,
                len: h.hdr_len + h.body_len,
                hdr: h,
            },
            _ => DgRecord::Garbage,
        },
        None => DgRecord::Garbage,
    }
}

/// Advance past the record occupying `[start, start + len)` of the head
/// datagram; pop it when exhausted.
fn dgram_consume(sess: &mut TlsSession, rec_end: usize) {
    let dg_len = u16::from_le_bytes([sess.recv_buf[0], sess.recv_buf[1]]) as usize;
    if rec_end >= DTLS_QUEUE_HDR + dg_len {
        dgram_pop_head(sess);
    } else {
        sess.dgram.queue_off = (rec_end - DTLS_QUEUE_HDR) as u16;
    }
}

/// Take one record from the queue: open it, and act on it. True when a
/// record was consumed (processed or dropped); false when nothing could be
/// — the queue is empty, or its head waits on keys the handshake is about
/// to install. The stream's `record_drain_inbound_one` and
/// `try_decrypt_forward` both, for a datagram session.
unsafe fn dgram_drain_inbound_one(s: &mut TlsState, idx: usize) -> bool {
    let sys = &*s.syscalls;
    // Same guard as the stream's: a complete handshake message in hand may
    // install new keys, and the next record must be opened after that.
    if s.sessions[idx].state == SessionState::Handshaking
        && s.sessions[idx].driver.has_complete_message()
    {
        s.hs_intake_deferred = s.hs_intake_deferred.wrapping_add(1);
        return false;
    }
    if s.sessions[idx].state != SessionState::Handshaking
        && s.sessions[idx].state != SessionState::Ready
    {
        return false;
    }
    // A record held for the consumer owns `record_scratch`; nothing else
    // is opened until it has gone.
    if s.clear_pending_len > 0 {
        return false;
    }
    let rest = s.sessions[idx].dgram.rest;
    if rest.live {
        // The record at the head is open and part taken.
        s.sessions[idx].dgram.rest = HsRest::NONE;
        dgram_take_handshake_fragments(s, idx, rest);
        return true;
    }
    let held = s.sessions[idx].dgram.held;
    if held.live {
        // The record at the head is open, and its data may pass now or not.
        if session_unconfirmed(&s.sessions[idx]) {
            return false;
        }
        s.sessions[idx].dgram.held = HsRest::NONE;
        let (at, end) = (usize::from(held.at), usize::from(held.end));
        dgram_forward_app_data(s, idx, at, end - at);
        dgram_consume(&mut s.sessions[idx], usize::from(held.rec_end));
        return true;
    }
    let head = dgram_head_record(&s.sessions[idx]);
    match head {
        DgRecord::Empty => false,
        DgRecord::Garbage => {
            dgram_pop_head(&mut s.sessions[idx]);
            true
        }
        DgRecord::Plain { ct, off, len } => {
            let end = off + len;
            // Plaintext is legal only before this side has read keys
            // (RFC 9147 §4.1), and only as a handshake message or an alert.
            let d: &Dgram = &s.sessions[idx].dgram;
            if d.recv_epoch != 0 {
                dgram_consume(&mut s.sessions[idx], end);
                return true;
            }
            let now = dev_millis(sys);
            if ct == CT_ALERT {
                let desc = if len == 2 {
                    Some(s.sessions[idx].recv_buf[off + 1])
                } else {
                    None
                };
                dgram_consume(&mut s.sessions[idx], end);
                if let Some(desc) = desc {
                    dgram_take_alert(s, idx, desc);
                }
                return true;
            }
            if ct != CT_HANDSHAKE {
                dgram_consume(&mut s.sessions[idx], end);
                return true;
            }
            s.sessions[idx].dgram.last_rx_ms = now;
            let whole = HsRest {
                live: true,
                epoch: 0,
                seq: 0,
                at: off as u16,
                end: end as u16,
                rec_end: end as u16,
            };
            dgram_take_handshake_fragments(s, idx, whole);
            true
        }
        DgRecord::Protected { hdr, off, len } => {
            let end = off + len;
            match dgram_open(s, idx, &hdr, off, len) {
                Open::Dropped => {
                    dgram_consume(&mut s.sessions[idx], end);
                    true
                }
                Open::Wait => false,
                Open::Record {
                    epoch,
                    seq,
                    inner_ct,
                    pt_off,
                    pt_len,
                } => {
                    s.sessions[idx].dgram.last_rx_ms = dev_millis(sys);
                    s.sessions[idx].ku_records = s.sessions[idx].ku_records.saturating_add(1);
                    match inner_ct {
                        CT_HANDSHAKE => {
                            let whole = HsRest {
                                live: true,
                                epoch,
                                seq,
                                at: pt_off as u16,
                                end: (pt_off + pt_len) as u16,
                                rec_end: end as u16,
                            };
                            dgram_take_handshake_fragments(s, idx, whole);
                            return true;
                        }
                        CT_DTLS_ACK => {
                            dgram_take_ack_record(s, idx, pt_off, pt_len);
                        }
                        CT_ALERT => {
                            if pt_len == 2 {
                                let desc = s.sessions[idx].recv_buf[pt_off + 1];
                                dgram_consume(&mut s.sessions[idx], end);
                                dgram_take_alert(s, idx, desc);
                                return true;
                            }
                        }
                        CT_APPLICATION_DATA => {
                            if session_unconfirmed(&s.sessions[idx]) && pt_len > 0 {
                                s.sessions[idx].dgram.held = HsRest {
                                    live: true,
                                    epoch,
                                    seq,
                                    at: pt_off as u16,
                                    end: (pt_off + pt_len) as u16,
                                    rec_end: end as u16,
                                };
                                return false;
                            }
                            if s.sessions[idx].state == SessionState::Ready && pt_len > 0 {
                                dgram_forward_app_data(s, idx, pt_off, pt_len);
                            }
                        }
                        _ => {}
                    }
                    dgram_consume(&mut s.sessions[idx], end);
                    true
                }
            }
        }
    }
}

enum Open {
    Dropped,
    Wait,
    Record {
        epoch: u16,
        seq: u64,
        inner_ct: u8,
        pt_off: usize,
        pt_len: usize,
    },
}

/// The epoch whose keys come after `epoch`'s: the handshake's follow the
/// plaintext, epoch 1 being early data's (RFC 9147 §6.1), which no session
/// here takes.
const fn dgram_epoch_after(epoch: u16) -> u16 {
    if epoch == 0 {
        DTLS_EPOCH_HANDSHAKE
    } else {
        epoch.wrapping_add(1)
    }
}

/// Open the protected record at `recv_buf[off .. off + len]` in place
/// under the keys of the epoch its header names: the current read epoch,
/// the retained previous one, or — held, not dropped, while the handshake
/// is about to derive them — the next.
unsafe fn dgram_open(
    s: &mut TlsState,
    idx: usize,
    hdr: &UnifiedHdr,
    off: usize,
    len: usize,
) -> Open {
    // The record's text and its record number's mask, a further block:
    // whole when the step's meter holds it, otherwise a job over steps
    // (`AEAD_DGRAM_OPEN`) while the record stays at the queue's head.
    let resumed = s.sessions[idx].aead_on == AEAD_DGRAM_OPEN;
    let unit = if resumed {
        RecordUnit::Job
    } else {
        record_unit(s, len.saturating_sub(hdr.hdr_len + TAG_LEN) + 64)
    };
    let sess = &mut s.sessions[idx];
    let suite = sess.driver.suite;
    let key_len = suite.key_len();
    let d: &mut Dgram = &mut sess.dgram;
    let lo = hdr.epoch_lo;
    let which = if d.recv_epoch & 3 == lo as u16 && sess.read_keys.key_len != 0 {
        0
    } else if d.prev_read_live && d.prev_epoch & 3 == lo as u16 {
        1
    } else if dgram_epoch_after(d.recv_epoch) & 3 == lo as u16 {
        // Ahead of our keys. Held while the handshake is deriving them
        // (the peer coalesced its flight with the hello that carries the
        // key share); dropped otherwise, as a datagram may be.
        let deriving = matches!(
            sess.driver.hs_state,
            HandshakeState::ClientDeriveHandshakeKeys
                | HandshakeState::DeriveHandshakeKeys
                | HandshakeState::DeriveAppKeys
        ) || (sess.driver.hs_state == HandshakeState::RecvClientHello
            && d.recv_epoch == 0);
        return if sess.state == SessionState::Handshaking && deriving {
            Open::Wait
        } else {
            Open::Dropped
        };
    } else {
        return Open::Dropped;
    };
    let (keys, sn, window, epoch) = if which == 0 {
        (
            &mut sess.read_keys,
            &d.sn_read[..key_len],
            &mut d.window,
            d.recv_epoch,
        )
    } else {
        (
            &mut d.prev_read_keys,
            &d.prev_sn_read[..key_len],
            &mut d.prev_window,
            d.prev_epoch,
        )
    };
    let recv_high = window.high;
    let rec = &mut sess.recv_buf[off..off + len];
    let opened = if unit == RecordUnit::Run || suite != CipherSuite::ChaCha20Poly1305 {
        match open_dtls_record(suite, keys, sn, recv_high, hdr, rec) {
            Some(o) => o,
            None => return Open::Dropped,
        }
    } else {
        let body = hdr.hdr_len;
        if !resumed {
            let Some((seq, _)) = unmask_dtls_record(suite, keys, sn, recv_high, hdr, rec) else {
                return Open::Dropped;
            };
            let nonce = keys.nonce();
            let mut key = [0u8; 32];
            key.copy_from_slice(&keys.key);
            sess.aead = ChaChaPolyJob::start(&key, &nonce, true);
            zeroize(&mut key);
            sess.aead_on = AEAD_DGRAM_OPEN;
            sess.aead_seq = seq;
        }
        let data_end = body + hdr.body_len - TAG_LEN;
        let mut aad = [0u8; DTLS_UNIFIED_HDR_LEN];
        aad[..body].copy_from_slice(&rec[..body]);
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&rec[data_end..data_end + TAG_LEN]);
        let text = rec.as_mut_ptr().add(body);
        let job: *mut ChaChaPolyJob = &mut sess.aead;
        let step = aead_job_run(s, job, &aad[..body], text, data_end - body, &tag);
        let sess = &mut s.sessions[idx];
        match step {
            AeadStep::Pending => return Open::Wait,
            AeadStep::Opened => sess.aead_on = AEAD_NONE,
            AeadStep::Refused | AeadStep::Sealed(_) => {
                sess.aead_on = AEAD_NONE;
                return Open::Dropped;
            }
        }
        let seq = sess.aead_seq;
        let d: &mut Dgram = &mut sess.dgram;
        let (keys, window) = if which == 0 {
            (&mut sess.read_keys, &mut d.window)
        } else {
            (&mut d.prev_read_keys, &mut d.prev_window)
        };
        keys.seq = seq;
        let Some((inner_ct, pt_len)) = dtls_inner(&sess.recv_buf[off + body..off + data_end])
        else {
            return Open::Dropped;
        };
        if !window.is_fresh(seq) {
            return Open::Dropped;
        }
        window.accept(seq);
        return Open::Record {
            epoch,
            seq,
            inner_ct,
            pt_off: off + body,
            pt_len,
        };
    };
    if !window.is_fresh(opened.seq) {
        return Open::Dropped;
    }
    window.accept(opened.seq);
    Open::Record {
        epoch,
        seq: opened.seq,
        inner_ct: opened.inner_ct,
        pt_off: off + hdr.hdr_len,
        pt_len: opened.pt_len,
    }
}

/// The handshake fragments of the record at the head of the queue, from
/// `rec.at` on, and then the record itself consumed. A message completed
/// while the handshake runs goes to the driver first: the record waits with
/// what is left of it (`Dgram::rest`).
unsafe fn dgram_take_handshake_fragments(s: &mut TlsState, idx: usize, mut rec: HsRest) {
    let end = rec.end as usize;
    while rec.at as usize + DTLS_HS_HEADER_LEN <= end {
        let pos = rec.at as usize;
        let Some(hs) = parse_hs_header(&s.sessions[idx].recv_buf[pos..end]) else {
            break;
        };
        let body_start = pos + DTLS_HS_HEADER_LEN;
        rec.at = (body_start + hs.frag_len) as u16;
        dgram_take_fragment(s, idx, rec.epoch, rec.seq, &hs, body_start);
        let sess = &mut s.sessions[idx];
        if sess.state == SessionState::Handshaking
            && sess.driver.has_complete_message()
            && (rec.at as usize) < end
        {
            sess.dgram.rest = rec;
            return;
        }
    }
    dgram_consume(&mut s.sessions[idx], rec.rec_end as usize);
}

/// Whether a handshake message of the peer's is part taken.
fn dgram_part_message(sess: &TlsSession) -> bool {
    let d: &Dgram = &sess.dgram;
    d.rx.active
}

/// One handshake fragment (RFC 9147 §5.2, §5.5): a message behind the next
/// expected is the peer's retransmission — acknowledged again, and our own
/// flight re-sent if it still waits; one ahead is dropped; the next is
/// reassembled into `driver.in_buf`.
unsafe fn dgram_take_fragment(
    s: &mut TlsState,
    idx: usize,
    epoch: u16,
    seq: u64,
    hs: &HsFrag,
    body_off: usize,
) {
    let sess = &mut s.sessions[idx];
    let d: &mut Dgram = &mut sess.dgram;
    if hs.message_seq < d.next_recv_msg_seq {
        // Already processed: the peer did not see our next flight, or our
        // acknowledgement. Both are repeated (§7).
        if epoch >= DTLS_EPOCH_HANDSHAKE {
            d.note_ack(epoch, seq);
        }
        d.resend_asked = d.flight_outstanding();
        return;
    }
    if hs.message_seq > d.next_recv_msg_seq {
        return;
    }
    // A message belongs to the epoch its flight is sent under. In plaintext
    // that is the ServerHello alone, a client's first word from its peer;
    // anyone may write such a record, so another is dropped, not answered.
    let fits = match epoch {
        0 => {
            sess.driver.hs_state == HandshakeState::RecvServerHello
                && !sess.driver.has_complete_message()
        }
        DTLS_EPOCH_HANDSHAKE => d.recv_epoch == DTLS_EPOCH_HANDSHAKE,
        _ => true,
    };
    if !fits {
        return;
    }
    if !d.rx.active {
        // The first fragment of the peer's next message. A new message
        // from the peer is the start of its next flight only when nothing
        // of ours is still being reassembled.
        if sess.driver.in_len + 4 + hs.msg_len > HS_IN_BUF_SIZE || hs.msg_len > 0x00FF_FFFF {
            sess.state = SessionState::Error;
            sess.err_site = 62;
            s.last_err_site = 62;
            return;
        }
        d.rx = RxMessage {
            active: true,
            msg_type: hs.msg_type,
            msg_len: hs.msg_len as u32,
            ranges: FragRanges::new(),
        };
        dgram_peer_flight_began(d);
    } else if d.rx.msg_type != hs.msg_type || d.rx.msg_len as usize != hs.msg_len {
        return;
    }
    if !d
        .rx
        .ranges
        .insert(hs.frag_off as u32, (hs.frag_off + hs.frag_len) as u32)
    {
        return;
    }
    let dst = sess.driver.in_len + 4 + hs.frag_off;
    // SAFETY: `recv_buf` and `driver.in_buf` are disjoint fields of the
    // session; the spans were bounds-checked against both buffers.
    core::ptr::copy_nonoverlapping(
        sess.recv_buf.as_ptr().add(body_off),
        sess.driver.in_buf.as_mut_ptr().add(dst),
        hs.frag_len,
    );
    if epoch >= DTLS_EPOCH_HANDSHAKE {
        d.note_ack(epoch, seq);
        // During the handshake the acknowledgement is implicit in our next
        // flight; it is sent explicitly once Ready (the final flight and
        // post-handshake messages, §7) or when the peer repeats itself.
        if sess.state != SessionState::Ready {
            d.ack_due = false;
        }
    }
    if !d.rx.ranges.covers(d.rx.msg_len) {
        return;
    }
    let at = sess.driver.in_len;
    let n = d.rx.msg_len as usize;
    sess.driver.in_buf[at] = d.rx.msg_type;
    sess.driver.in_buf[at + 1] = (n >> 16) as u8;
    sess.driver.in_buf[at + 2] = (n >> 8) as u8;
    sess.driver.in_buf[at + 3] = n as u8;
    sess.driver.in_len = at + 4 + n;
    d.next_recv_msg_seq = d.next_recv_msg_seq.wrapping_add(1);
    d.rx = RxMessage::EMPTY;
    let ready = sess.state == SessionState::Ready;
    if ready {
        // A post-handshake message is acknowledged (§7) and acted on.
        d.ack_due = true;
        drive_post_handshake(s, idx);
    }
}

/// An ACK record from the peer (RFC 9147 §7).
unsafe fn dgram_take_ack_record(s: &mut TlsState, idx: usize, off: usize, len: usize) {
    let mut numbers = [(0u64, 0u64); DTLS_FLIGHT_RECORDS];
    let count = {
        let sess = &s.sessions[idx];
        match parse_dtls_ack_body(&sess.recv_buf[off..off + len], &mut numbers) {
            Some(n) => n,
            None => return,
        }
    };
    let mut done = false;
    for &(epoch, seq) in &numbers[..count] {
        if epoch <= u16::MAX as u64 {
            done |= dgram_take_ack(&mut s.sessions[idx].dgram, epoch as u16, seq);
        }
    }
    if done && s.sessions[idx].dgram.ku_pending {
        // Our KeyUpdate reached the peer: the new write epoch begins (§8).
        if !rotate_traffic_keys(&mut s.sessions[idx], false) {
            s.sessions[idx].state = SessionState::Error;
            s.sessions[idx].err_site = 63;
            s.last_err_site = 63;
            return;
        }
        dgram_after_write_rotation(&mut s.sessions[idx]);
    }
}

/// The peer's alert: close_notify ends the session cleanly, anything else
/// fails it.
unsafe fn dgram_take_alert(s: &mut TlsState, idx: usize, description: u8) {
    if description == ALERT_CLOSE_NOTIFY {
        close_session(s, idx);
    } else {
        s.sessions[idx].state = SessionState::Error;
        s.sessions[idx].err_site = 64;
        s.last_err_site = 64;
    }
}

/// Decrypted application data at `recv_buf[off .. off + len]` to the
/// consumer, through `record_scratch` as a stream record's plaintext goes.
unsafe fn dgram_forward_app_data(s: &mut TlsState, idx: usize, off: usize, len: usize) {
    let n = len.min(RECV_BUF_SIZE);
    let ct_ptr = core::ptr::addr_of_mut!(s.record_scratch) as *mut u8;
    // SAFETY: `record_scratch` and the session's `recv_buf` are disjoint
    // fields of `TlsState`; `n` fits both.
    core::ptr::copy_nonoverlapping(s.sessions[idx].recv_buf.as_ptr().add(off), ct_ptr, n);
    let conn_id = s.sessions[idx].conn_id;
    let mut fwd = 0usize;
    if drain_clear_record(s, idx, conn_id, &mut fwd, n) {
        note_delivered(s, idx, n);
    } else {
        s.clear_pending_off = fwd;
        s.clear_pending_len = n;
        s.clear_pending_conn = conn_id;
        s.clear_pending_idx = idx as u16;
    }
}

// ─── Stateless intake ───────────────────────────────────────────────────

/// A datagram from `(ip, port)`. Routed to its session, or — a server's
/// ClientHello from a peer without one, or a peer starting over — taken
/// through the cookie exchange (RFC 9147 §5.1) before any session exists.
unsafe fn dgram_intake(s: &mut TlsState, ip: &[u8; 4], port: u16, data: &[u8]) {
    let existing = dgram_find_session(s, ip, port);
    if s.mode != MODE_CLIENT && dgram_is_plain_client_hello(data) {
        dgram_plain_hello_records(s, ip, port, data, existing);
        return;
    }
    match existing {
        Some(idx) => dgram_enqueue(s, idx, data),
        None => {
            s.dgram_unroutable = s.dgram_unroutable.wrapping_add(1);
        }
    }
}

fn dgram_find_session(s: &TlsState, ip: &[u8; 4], port: u16) -> Option<usize> {
    let mut i = 0;
    while i < s.sessions.len() {
        let sess = &s.sessions[i];
        if sess.state != SessionState::Idle && sess.dgram.matches(ip, port) {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Whether the datagram opens with a plaintext epoch-0 handshake record
/// carrying a ClientHello, or a fragment of one.
fn dgram_is_plain_client_hello(data: &[u8]) -> bool {
    let Some(h) = parse_plaintext_header(data) else {
        return false;
    };
    if h.content_type != CT_HANDSHAKE || h.epoch != 0 {
        return false;
    }
    let body = &data[DTLS_PLAINTEXT_HDR_LEN..];
    match parse_hs_header(body) {
        Some(f) => f.msg_type == HT_CLIENT_HELLO,
        None => false,
    }
}

/// A whole ClientHello as it arrived: its message sequence, its body, and
/// the number of the record that completed it.
struct PlainHello<'a> {
    message_seq: u16,
    record_seq: u64,
    body: &'a [u8],
}

/// Every plaintext handshake record of a datagram that opens with a
/// ClientHello: one that is whole is taken where it lies, a fragment is
/// collected (dtls_hello.rs), and the hello either completes is acted on
/// with what follows it in the datagram.
unsafe fn dgram_plain_hello_records(
    s: &mut TlsState,
    ip: &[u8; 4],
    port: u16,
    data: &[u8],
    existing: Option<usize>,
) {
    let now = dev_millis(&*s.syscalls);
    let mut at = 0;
    while let Some(h) = parse_plaintext_header(&data[at..]) {
        if h.content_type != CT_HANDSHAKE || h.epoch != 0 {
            return;
        }
        let rec_end = at + DTLS_PLAINTEXT_HDR_LEN + h.len;
        let mut pos = at + DTLS_PLAINTEXT_HDR_LEN;
        while pos < rec_end {
            let hs = parse_hs_header(&data[pos..rec_end]);
            let Some(f) = hs.filter(|f| f.msg_type == HT_CLIENT_HELLO) else {
                s.dgram_hello_dropped = s.dgram_hello_dropped.wrapping_add(1);
                return;
            };
            let from = pos + DTLS_HS_HEADER_LEN;
            pos = from + f.frag_len;
            let part = &data[from..pos];
            if f.frag_len == f.msg_len {
                let hello = PlainHello {
                    message_seq: f.message_seq,
                    record_seq: h.seq,
                    body: part,
                };
                dgram_stateless_client_hello(s, ip, port, &hello, &data[rec_end..], existing);
                return;
            }
            let whole = hello_take(
                &mut s.dgram_hellos,
                &mut s.dgram_hello_dropped,
                ip,
                port,
                &f,
                part,
                now,
            );
            if let Some(slot) = whole {
                let held = &s.dgram_hellos[slot];
                // SAFETY: the slot is this instance's heap, and nothing on
                // the path below takes a fragment, the one thing that
                // writes it.
                let body = core::slice::from_raw_parts(held.body.as_ptr(), usize::from(held.len));
                let hello = PlainHello {
                    message_seq: held.message_seq,
                    record_seq: h.seq,
                    body,
                };
                dgram_stateless_client_hello(s, ip, port, &hello, &data[rec_end..], existing);
                s.dgram_hellos[slot].live = false;
                return;
            }
        }
        at = rec_end;
    }
}

/// The hello that opened session `idx`, arriving again: the peer has not
/// seen our answer to it. During the handshake our flight goes again, under
/// the same keys and new record numbers (RFC 9147 §5.8.1); after it, the
/// peer has long moved on.
fn dgram_hello_repeated(s: &mut TlsState, idx: usize) {
    let sess = &mut s.sessions[idx];
    if sess.state == SessionState::Handshaking && sess.dgram.flight_outstanding() {
        sess.dgram.resend_asked = true;
    }
}

/// The server's stateless half of the handshake. A ClientHello without a
/// cookie is answered with a HelloRetryRequest carrying one (the hash of
/// the hello, the suite and whether a share was requested, sealed to the
/// peer's address); one with a valid cookie allocates the session, with
/// the transcript it would have had, and the hello is fed to the driver.
/// Until then every answer takes the record number of the hello it answers,
/// and the session counts on from the number of its own: the peer drops a
/// number it has seen (RFC 9147 §4.5.1). `rest` is what the datagram
/// carried behind the hello.
// Its staging stays off the step's frame until it is called.
#[inline(never)]
unsafe fn dgram_stateless_client_hello(
    s: &mut TlsState,
    ip: &[u8; 4],
    port: u16,
    hello: &PlainHello<'_>,
    rest: &[u8],
    existing: Option<usize>,
) {
    if s.dgram_consumer_gone {
        return;
    }
    let sys = &*s.syscalls;
    let body = hello.body;
    let seq = hello.record_seq;
    let Some(ch) = parse_client_hello_for(body, true) else {
        s.dgram_hello_dropped = s.dgram_hello_dropped.wrapping_add(1);
        return;
    };
    if let (Some(idx), Some(tag)) = (existing, ch.cookie.and_then(cookie_tag_of)) {
        let sess = &s.sessions[idx];
        if sess.driver.is_server && sess.dgram.cookie_tag == tag {
            dgram_hello_repeated(s, idx);
            return;
        }
    }
    if ch.supported_versions != Some(DTLS13_VERSION) {
        dgram_send_plain_alert(s, ip, port, seq, ALERT_PROTOCOL_VERSION);
        return;
    }
    let Some(suite) = select_cipher_suite(ch.cipher_suites) else {
        dgram_send_plain_alert(s, ip, port, seq, ALERT_HANDSHAKE_FAILURE);
        return;
    };
    if let Err(alert) = srtp_answer(s, ch.srtp_profiles) {
        dgram_send_plain_alert(s, ip, port, seq, alert);
        return;
    }
    let share_ok = matches!(ch.key_share_x25519, Some(k) if X25519_OFFERED && k.len() == X25519_SHARE_LEN)
        || matches!(ch.key_share, Some((_, k)) if public_point_is_valid(k));
    dgram_cookie_keys_ready(s);
    let Some(cookie_bytes) = ch.cookie else {
        if hello.message_seq != 0 {
            return;
        }
        // The hash of this hello, in TLS form, under the suite's hash.
        let mut t = Transcript::new(suite.hash_alg());
        let mut hdr4 = [0u8; 4];
        hdr4[0] = HT_CLIENT_HELLO;
        hdr4[1] = (body.len() >> 16) as u8;
        hdr4[2] = (body.len() >> 8) as u8;
        hdr4[3] = body.len() as u8;
        t.update(&hdr4);
        t.update(body);
        let cookie = Cookie {
            suite_id: suite.id(),
            group: if share_ok { 0 } else { GROUP_SECP256R1 },
            hash: t.current_hash(),
            hash_len: suite.hash_len(),
        };
        let mut sealed = [0u8; DTLS_COOKIE_MAX];
        let n = cookie_seal(&s.cookie_keys[0], ip, port, &cookie, &mut sealed);
        dgram_send_hrr(s, ip, port, seq, suite, &sealed[..n], !share_ok);
        return;
    };
    let Some(cookie) = cookie_open(&s.cookie_keys, ip, port, cookie_bytes) else {
        dgram_send_plain_alert(s, ip, port, seq, ALERT_ILLEGAL_PARAMETER);
        return;
    };
    let request_share = cookie.group != 0;
    if cookie.suite_id != suite.id()
        || hello.message_seq != 1
        || (request_share && !matches!(ch.key_share, Some((_, k)) if public_point_is_valid(k)))
    {
        dgram_send_plain_alert(s, ip, port, seq, ALERT_ILLEGAL_PARAMETER);
        return;
    }
    // A valid cookie from a peer with a session: it started over (§5.11),
    // and the old session ends. Where its consumer cannot be told now, the
    // hello is left to come again: the new session's frames never stand
    // before the old one's end.
    if let Some(old) = existing {
        if dgram_dialling(&s.sessions[old]) {
            if !random_before(&s.sessions[old].driver.client_random, ch.random) {
                s.dgram_hello_dropped = s.dgram_hello_dropped.wrapping_add(1);
                return;
            }
            s.sessions[old].err_site = SITE_DIALLED_BACK;
        }
        if !dgram_end_session(s, old) {
            return;
        }
    }
    let conn_id = dgram_next_id(s);
    let Some(idx) = alloc_session_for_conn(s, conn_id) else {
        s.sess_refused = s.sess_refused.wrapping_add(1);
        return;
    };
    {
        let sess = &mut s.sessions[idx];
        sess.driver.is_server = true;
        sess.driver.dtls = true;
        sess.held_msg_type = NET_MSG_ACCEPTED;
        sess.cipher_flags = 0;
        sess.clear_flags = 0;
        sess.state = SessionState::Handshaking;
        sess.hs_deadline_ms = dev_millis(sys).saturating_add(u64::from(s.handshake_deadline_ms));
        sess.downstream = net_proto::Dial::none(net_proto::REQUESTER_TAG_NONE);
        sess.driver.hs_state = HandshakeState::RecvSecondClientHello;
    }
    s.sess_handshaking_total = s.sess_handshaking_total.wrapping_add(1);
    init_session_crypto(s, idx);
    let retx_first = dgram_first_retx_ms(s);
    let sess = &mut s.sessions[idx];
    sess.driver.suite = suite;
    sess.driver.hrr_sent = true;
    sess.peer = dgram_peer_tail(ip, port);
    sess.peer_have = true;
    sess.peer_pending = true;
    sess.dgram.peer_ip = *ip;
    sess.dgram.peer_port = port;
    sess.dgram.plain_send_seq = seq;
    sess.dgram.cookie_tag = cookie_tag_of(cookie_bytes).unwrap_or_default();
    sess.dgram.set_first_retx(retx_first);
    sess.dgram.next_send_msg_seq = 1;
    sess.dgram.next_recv_msg_seq = 2;
    sess.dgram.last_rx_ms = dev_millis(sys);
    // The transcript this session would have run: message_hash(CH1) and
    // the HelloRetryRequest the cookie came in (RFC 8446 §4.4.1).
    let hl = suite.hash_len();
    let mut t = Transcript::new(suite.hash_alg());
    let mut synthetic = [0u8; 4 + 48];
    synthetic[0] = 254;
    synthetic[3] = hl as u8;
    synthetic[4..4 + hl].copy_from_slice(&cookie.hash[..hl]);
    t.update(&synthetic[..4 + hl]);
    let hrr_len = build_hello_retry_request(
        &[],
        suite,
        true,
        cookie_bytes,
        request_share,
        &mut sess.driver.scratch,
    );
    t.update(&sess.driver.scratch[..hrr_len]);
    sess.driver.transcript = Some(t);
    // The hello itself, in TLS form, as the driver reads messages.
    let n = body.len();
    sess.driver.in_buf[0] = HT_CLIENT_HELLO;
    sess.driver.in_buf[1] = (n >> 16) as u8;
    sess.driver.in_buf[2] = (n >> 8) as u8;
    sess.driver.in_buf[3] = n as u8;
    sess.driver.in_buf[4..4 + n].copy_from_slice(body);
    sess.driver.in_len = 4 + n;
    s.tlm.bytes_in = s.tlm.bytes_in.wrapping_add(n as u32);
    // Anything else the datagram carried (an early record of the client's
    // next flight) is queued behind the hello.
    if !rest.is_empty() {
        dgram_enqueue(s, idx, rest);
    }
}

/// Whether `sess` is a dial of this instance's still under way.
fn dgram_dialling(sess: &TlsSession) -> bool {
    sess.state == SessionState::Handshaking && !sess.driver.is_server
}

/// Which of two peers that dial each other gives way, the same at both ends:
/// the one whose hello's random is the lower. Its dial is answered `BUSY`,
/// and the session the other's makes takes its place.
fn random_before(mine: &[u8; 32], theirs: &[u8]) -> bool {
    for (m, t) in mine.iter().zip(theirs) {
        if m != t {
            return m < t;
        }
    }
    false
}

/// The interval a session's flights are first repeated after: a call is
/// being set up where the session is to key other traffic (RFC 9147
/// §5.8.2).
fn dgram_first_retx_ms(s: &TlsState) -> u32 {
    if keys_other_traffic(s) {
        DTLS_RETX_INITIAL_CALL_MS
    } else {
        DTLS_RETX_INITIAL_MS
    }
}

/// The connection id of the next datagram session: past every id a session
/// still holds, so a session that lasts for days is never confused with
/// another.
fn dgram_next_id(s: &mut TlsState) -> u16 {
    while find_session_by_conn_id(s, s.next_generation) != NO_SESSION {
        s.next_generation = match s.next_generation.wrapping_add(1) {
            0 => 1,
            g => g,
        };
    }
    s.next_generation
}

/// A HelloRetryRequest with `cookie` as one plaintext record to `(ip,
/// port)`, under the number `seq` of the hello's own record; no state is
/// kept.
#[allow(
    clippy::too_many_arguments,
    reason = "the answer is made from the peer's address, its hello's number and the choices the cookie seals, with no state to hold them"
)]
unsafe fn dgram_send_hrr(
    s: &mut TlsState,
    ip: &[u8; 4],
    port: u16,
    seq: u64,
    suite: CipherSuite,
    cookie: &[u8],
    request_share: bool,
) {
    let mut msg = [0u8; DTLS_HRR_MAX];
    let msg_len = build_hello_retry_request(&[], suite, true, cookie, request_share, &mut msg);
    let body_len = msg_len - 4;
    let mut out = [0u8; DTLS_PLAINTEXT_HDR_LEN + DTLS_HS_HEADER_LEN + DTLS_HRR_MAX];
    let plain_len = DTLS_HS_HEADER_LEN + body_len;
    let mut hdr = [0u8; DTLS_PLAINTEXT_HDR_LEN];
    build_plaintext_header(CT_HANDSHAKE, 0, seq, plain_len, &mut hdr);
    out[..DTLS_PLAINTEXT_HDR_LEN].copy_from_slice(&hdr);
    let hs = HsFrag {
        msg_type: HT_SERVER_HELLO,
        msg_len: body_len,
        message_seq: 0,
        frag_off: 0,
        frag_len: body_len,
    };
    let mut hs_hdr = [0u8; DTLS_HS_HEADER_LEN];
    build_hs_header(&hs, &mut hs_hdr);
    out[DTLS_PLAINTEXT_HDR_LEN..DTLS_PLAINTEXT_HDR_LEN + DTLS_HS_HEADER_LEN]
        .copy_from_slice(&hs_hdr);
    let total = DTLS_PLAINTEXT_HDR_LEN + plain_len;
    out[DTLS_PLAINTEXT_HDR_LEN + DTLS_HS_HEADER_LEN..total].copy_from_slice(&msg[4..msg_len]);
    let _ = dgram_send_raw(s, ip, port, &out[..total]);
}

/// The cookie keys exist and are no older than their cadence: the current
/// one is turned over, the previous one still honoured.
unsafe fn dgram_cookie_keys_ready(s: &mut TlsState) {
    let sys = &*s.syscalls;
    let now = dev_millis(sys);
    if s.cookie_have && now.saturating_sub(s.cookie_rotated_ms) < DTLS_COOKIE_ROTATE_MS {
        return;
    }
    let mut fresh = [0u8; 32];
    if dev_csprng_fill(sys, fresh.as_mut_ptr(), 32) < 0 {
        // No entropy: the current key stays (a first key that never
        // arrives leaves cookies unverifiable, and no session forms).
        return;
    }
    if s.cookie_have {
        s.cookie_keys[1] = s.cookie_keys[0];
    } else {
        s.cookie_keys[1] = fresh;
    }
    s.cookie_keys[0] = fresh;
    s.cookie_have = true;
    s.cookie_rotated_ms = now;
}

/// End session `idx` from the datagram side: the consumer told, the slot
/// reset. False, the session left as it is, while the consumer cannot be
/// told.
unsafe fn dgram_end_session(s: &mut TlsState, idx: usize) -> bool {
    let sess = &s.sessions[idx];
    let told = sess.state == SessionState::Closed && sess.peer_closed & PEER_CLOSED_OWED == 0;
    if !told && !tell_session_ended(s, idx) {
        return false;
    }
    s.free_peer_closed = s.free_peer_closed.wrapping_add(1);
    s.sessions[idx].reset();
    true
}

// ─── The client's dial ──────────────────────────────────────────────────

/// Open the client's session to its configured peer.
unsafe fn dgram_dial(s: &mut TlsState) {
    // The identity expected of the peer: `verify_hostname` when set, else
    // the address dialled, as an `iPAddress`.
    let (ip, port) = (s.dtls_peer, s.dtls_peer_port);
    let expected = connect_expected(s, &net_proto::Target::V4(ip));
    let dial = net_proto::Dial::none(net_proto::REQUESTER_TAG_NONE);
    if dgram_open_client(s, &ip, port, dial, &expected) {
        s.dgram_redial_at_ms = u64::MAX;
    }
}

/// The consumer's `CMD_CONNECT_TO` on a DTLS instance: a session from the
/// instance's own port to the IPv4 address it names. `Ok`: the dial is
/// answered by the session, once — `MSG_CONNECTED`, or the error it ends
/// on — and not made again. `Err`: the answer it is refused with now. `to`
/// is `None` for a target of another kind.
unsafe fn dgram_connect(
    s: &mut TlsState,
    to: Option<([u8; 4], u16)>,
    flags: u8,
    dial: net_proto::Dial,
) -> Result<(), i32> {
    if s.dtls_authority.offered() {
        // It keeps a session with the one peer it is configured with.
        return Err(abi::answer::WRONG_MODE);
    }
    // Its records come from an IPv4 address, and nothing here resolves one.
    let Some((ip, port)) = to.filter(|(ip, port)| *port != 0 && *ip != [0; 4]) else {
        return Err(abi::answer::INVALID);
    };
    if flags & !flag::REQUESTABLE != 0 {
        return Err(abi::answer::INVALID);
    }
    let expected = connect_expected(s, &net_proto::Target::V4(ip));
    if !connect_admissible(s, expected.1) {
        return Err(abi::answer::DENIED);
    }
    if !identity_dialable(s) {
        identity_refuse_dial(s);
        return Err(abi::answer::RETRY);
    }
    if !clock_dialable(s, &*s.syscalls) {
        clock_refuse_dial(s);
        return Err(abi::answer::RETRY);
    }
    if !s.dgram_ep.is_ready() {
        return Err(abi::answer::RETRY);
    }
    if let Some(i) = dgram_find_session(s, &ip, port) {
        // One session a peer: its records are told apart by their address.
        return Err(match s.sessions[i].state {
            SessionState::Closed | SessionState::Error => abi::answer::RETRY,
            _ => abi::answer::BUSY,
        });
    }
    if dgram_open_client(s, &ip, port, dial, &expected) {
        Ok(())
    } else {
        Err(abi::answer::NO_MEMORY)
    }
}

/// Open a client session to `(ip, port)`, answered on `dial` and expecting
/// `expected` (`connect_expected`) of its peer. False with every seat taken.
unsafe fn dgram_open_client(
    s: &mut TlsState,
    ip: &[u8; 4],
    port: u16,
    dial: net_proto::Dial,
    expected: &([u8; MAX_EXPECTED_DNS], u8, bool),
) -> bool {
    let sys = &*s.syscalls;
    let conn_id = dgram_next_id(s);
    let Some(idx) = alloc_session_for_conn(s, conn_id) else {
        s.sess_refused = s.sess_refused.wrapping_add(1);
        return false;
    };
    let retx_first = dgram_first_retx_ms(s);
    {
        let sess = &mut s.sessions[idx];
        sess.driver.is_server = false;
        sess.driver.dtls = true;
        sess.held_msg_type = NET_MSG_CONNECTED;
        sess.downstream = dial;
        sess.cipher_flags = 0;
        sess.clear_flags = 0;
        sess.state = SessionState::Handshaking;
        sess.hs_deadline_ms = dev_millis(sys).saturating_add(u64::from(s.handshake_deadline_ms));
        sess.driver.hs_state = HandshakeState::SendClientHello;
        sess.peer = dgram_peer_tail(ip, port);
        sess.peer_have = true;
        sess.peer_pending = true;
        sess.dgram.peer_ip = *ip;
        sess.dgram.peer_port = port;
        sess.dgram.set_first_retx(retx_first);
        sess.dgram.last_rx_ms = dev_millis(sys);
        (sess.expected, sess.expected_len, sess.expected_is_ip) = *expected;
    }
    s.sess_handshaking_total = s.sess_handshaking_total.wrapping_add(1);
    init_session_crypto(s, idx);
    true
}

// ─── The step ───────────────────────────────────────────────────────────

/// The datagram side of `cipher_in`: the bound endpoint's events. Replaces
/// the stream's frame loop on a UDP instance.
unsafe fn dgram_cipher_in(s: &mut TlsState, did_work: &mut bool) {
    let sys = &*s.syscalls;
    s.dgram_ep.poll_bind(
        sys,
        s.cipher_out,
        s.dtls_port,
        s.net_scratch.as_mut_ptr(),
        NET_SCRATCH_SIZE,
    );
    let mut drained = 0u32;
    while drained < TLS_INBOUND_DRAIN_BUDGET && net_in_readable(sys, s.cipher_in) {
        drained += 1;
        *did_work = true;
        // A datagram frame is read whole into `rec_scratch`, which is
        // module state rather than stack and holds the largest frame.
        let scratch = s.rec_scratch.as_mut_ptr();
        let ev = dg_recv(sys, s.cipher_in, scratch, s.rec_scratch.len());
        match ev {
            Some(DgEvent::Bound {
                ep_id,
                local_port,
                requester_tag,
            }) => {
                if s.dgram_ep.on_bound(ep_id, local_port, requester_tag) {
                    s.accept_port = local_port;
                    // The instance's own bind: no request of the consumer's
                    // asked for it, so it carries no one's tag.
                    let out = net_proto::bound(&net_proto::Bound {
                        conn_id: 0,
                        local_port,
                        flags_granted: 0,
                        requester_tag: net_proto::REQUESTER_TAG_NONE,
                    });
                    let _ = clear_ctl(s, NET_MSG_BOUND, &out);
                }
            }
            Some(DgEvent::Rx {
                ep_id,
                src_ip,
                src_port,
                data,
                len,
                ..
            }) => {
                if !s.dgram_ep.owns(ep_id) {
                    continue;
                }
                let ip = src_ip.to_be_bytes();
                // Copied out of the receive scratch: the intake writes
                // records (an alert, a HelloRetryRequest) through the same
                // module while it reads the datagram.
                let mut dgm = [0u8; DTLS_DATAGRAM_MAX];
                let n = len.min(DTLS_DATAGRAM_MAX);
                core::ptr::copy_nonoverlapping(data, dgm.as_mut_ptr(), n);
                dgram_intake(s, &ip, src_port, &dgm[..n]);
            }
            Some(DgEvent::Err {
                ep_id,
                requester_tag,
                ..
            }) => {
                if s.dgram_ep.on_error(sys, ep_id, requester_tag) {
                    continue;
                }
                if s.dgram_ep.owns(ep_id) {
                    dgram_endpoint_lost(s);
                }
            }
            Some(DgEvent::Closed { ep_id }) => {
                if s.dgram_ep.owns(ep_id) {
                    dgram_endpoint_lost(s);
                }
            }
            None => {}
        }
    }
}

/// The bound endpoint is gone: every session with it; the bind is retried.
unsafe fn dgram_endpoint_lost(s: &mut TlsState) {
    let mut i = 0;
    while i < s.sessions.len() {
        // One whose consumer cannot be told yet keeps its seat until it is
        // (`Closed`).
        if s.sessions[i].state != SessionState::Idle && !dgram_end_session(s, i) {
            s.sessions[i].state = SessionState::Closed;
            s.sessions[i].peer_closed |= PEER_CLOSED_OWED;
        }
        i += 1;
    }
    s.dgram_ep = DatagramEndpoint::new();
    s.accept_port = 0;
    s.dgram_redial_at_ms = 0;
}

/// Whether the module this instance serves has finished: its lane has
/// ended, its last requests read. Nothing will read what a session brings,
/// and nothing is left to close one.
unsafe fn dgram_consumer_has_gone(s: &TlsState) -> bool {
    if s.clear_in < 0 {
        return false;
    }
    let ready = ((*s.syscalls).channel_poll)(s.clear_in, POLL_IN | POLL_HUP);
    ready > 0 && ready as u32 & (POLL_IN | POLL_HUP) == POLL_HUP
}

/// Timers and acknowledgements, once per step: retransmission, idle
/// release, the client's dial and redial, and the ACKs owed.
unsafe fn dgram_step(s: &mut TlsState, did_work: &mut bool) {
    let sys = &*s.syscalls;
    let now = dev_millis(sys);
    s.dgram_consumer_gone = dgram_consumer_has_gone(s);
    let mut i = 0;
    let mut any_live = false;
    while i < s.sessions.len() {
        export_let_go(s, i, now);
        let st = s.sessions[i].state;
        if st == SessionState::Idle {
            i += 1;
            continue;
        }
        any_live = true;
        if s.dgram_consumer_gone && (st == SessionState::Handshaking || st == SessionState::Ready) {
            if s.sessions[i].write_keys.key_len != 0 {
                send_alert(s, i, ALERT_CLOSE_NOTIFY, false);
            }
            close_session(s, i);
            *did_work = true;
            i += 1;
            continue;
        }
        if st == SessionState::Handshaking || st == SessionState::Ready {
            let (asked, retx_due, give_up) = {
                let d: &Dgram = &s.sessions[i].dgram;
                let waits = d.flight_outstanding();
                (
                    waits && d.resend_asked && d.flight_sent(),
                    waits && d.retx_at_ms != 0 && now >= d.retx_at_ms,
                    d.retx_count >= DTLS_RETX_GIVE_UP,
                )
            };
            if asked {
                s.sessions[i].dgram.resend_asked = false;
                dgram_emit_flight(s, i, Emit::Asked);
                *did_work = true;
            } else if retx_due {
                if give_up {
                    s.sessions[i].state = SessionState::Error;
                    s.sessions[i].err_site = SITE_FLIGHT_GIVEN_UP;
                    s.last_err_site = SITE_FLIGHT_GIVEN_UP;
                } else {
                    dgram_emit_flight(s, i, Emit::Timer);
                    *did_work = true;
                }
            }
        }
        if st == SessionState::Ready {
            let idle = now.saturating_sub(s.sessions[i].dgram.last_rx_ms);
            if s.dtls_idle_ms != 0 && idle >= u64::from(s.dtls_idle_ms) {
                // Nothing heard: the peer is gone or silent. Told, best
                // effort, and released.
                send_alert(s, i, ALERT_CLOSE_NOTIFY, false);
                close_session(s, i);
                i += 1;
                continue;
            }
            // The write keys retire at the sequence limit: a KeyUpdate goes
            // out and the rotation waits on its acknowledgement.
            if s.sessions[i].write_keys.seq >= KEY_UPDATE_SEQ_LIMIT
                && !s.sessions[i].dgram.ku_pending
            {
                dgram_queue_key_update(s, i, KEY_UPDATE_NOT_REQUESTED);
            }
            if s.sessions[i].dgram.ack_due && s.sessions[i].dgram.send_epoch >= DTLS_EPOCH_HANDSHAKE
            {
                dgram_send_ack(s, i);
                *did_work = true;
            }
        }
        i += 1;
    }
    hello_expire(&mut s.dgram_hellos, &mut s.dgram_hello_dropped, now);
    // A client with an `authority` dials it once bound, and again after its
    // session ends, with backoff.
    if dgram_redials(s) && s.dgram_ep.is_ready() && !any_live {
        if s.dgram_redial_at_ms == u64::MAX {
            // The session just ended.
            s.dgram_redial_at_ms = now.saturating_add(u64::from(s.dgram_redial_ms));
            s.dgram_redial_ms = s.dgram_redial_ms.saturating_mul(2).min(DTLS_REDIAL_MAX_MS);
        } else if now >= s.dgram_redial_at_ms {
            if s.dgram_redial_ms == 0 {
                s.dgram_redial_ms = DTLS_REDIAL_INITIAL_MS;
            }
            dgram_dial(s);
            *did_work = true;
        }
    }
}

/// Whether this instance keeps a session with one peer of its own: a client
/// with an `authority`, for as long as it has a consumer.
fn dgram_redials(s: &TlsState) -> bool {
    s.mode == MODE_CLIENT && s.dtls_authority.offered() && !s.dgram_consumer_gone
}

/// The earliest clock (`dev_millis`) `dgram_step` acts on: a flight's
/// retransmission, a Ready session's idle release, its keys' or its
/// confirmation's limit, a fragmented hello's giving up, the client's
/// redial, or the endpoint's bind backoff (`now_us` is `dev_micros`). `None` when no
/// datagram timer runs.
fn dgram_next_wake(s: &TlsState, now_ms: u64, now_us: u64) -> Option<u64> {
    let mut due = u64::MAX;
    let mut any_live = false;
    for sess in s.sessions.iter() {
        let st = sess.state;
        for at in [export_next_due(sess, now_ms), confirm_due(sess)] {
            due = due.min(at.unwrap_or(u64::MAX));
        }
        if st == SessionState::Idle {
            continue;
        }
        any_live = true;
        let d: &Dgram = &sess.dgram;
        if (st == SessionState::Handshaking || st == SessionState::Ready)
            && d.flight_outstanding()
            && d.retx_at_ms != 0
        {
            due = due.min(d.retx_at_ms);
        }
        if st == SessionState::Ready && s.dtls_idle_ms != 0 {
            due = due.min(d.last_rx_ms.saturating_add(u64::from(s.dtls_idle_ms)));
        }
    }
    if let Some(at) = hello_next_due(&s.dgram_hellos) {
        due = due.min(at);
    }
    if dgram_redials(s) && s.dgram_ep.is_ready() && !any_live {
        due = due.min(if s.dgram_redial_at_ms == u64::MAX {
            now_ms
        } else {
            s.dgram_redial_at_ms
        });
    }
    if s.dgram_ep.phase == BindPhase::Backoff {
        let left_us = s.dgram_ep.backoff_until_micros.saturating_sub(now_us) as u32;
        due = due.min(now_ms + u64::from(left_us / 1000) + 1);
    }
    if due == u64::MAX {
        None
    } else {
        Some(due)
    }
}

/// The acknowledgement owed for the peer's current flight, as one ACK
/// record under the current write epoch (RFC 9147 §7).
unsafe fn dgram_send_ack(s: &mut TlsState, idx: usize) {
    let mut numbers = [(0u64, 0u64); DTLS_ACK_MAX];
    let count = {
        let d: &Dgram = &s.sessions[idx].dgram;
        let mut i = 0;
        while i < d.ack_len as usize {
            numbers[i] = (u64::from(d.ack_list[i].0), d.ack_list[i].1);
            i += 1;
        }
        d.ack_len as usize
    };
    // Increasing order, as the body is specified.
    let mut a = 1;
    while a < count {
        let mut b = a;
        while b > 0 && numbers[b - 1] > numbers[b] {
            numbers.swap(b - 1, b);
            b -= 1;
        }
        a += 1;
    }
    let mut rec = [0u8; DTLS_UNIFIED_HDR_LEN + 2 + 16 * DTLS_ACK_MAX + 1 + 16 + 16];
    let body_len = build_dtls_ack_body(&numbers[..count], &mut rec[DTLS_UNIFIED_HDR_LEN..]);
    let total = match dgram_seal_current(&mut s.sessions[idx], CT_DTLS_ACK, body_len, &mut rec) {
        Some(n) => n,
        None => return,
    };
    if dgram_send_record(s, idx, rec.as_ptr(), total) {
        s.sessions[idx].dgram.ack_due = false;
    }
}

/// Queue a KeyUpdate of ours as a flight message: it is retransmitted
/// until acknowledged, and the write keys turn over then (RFC 9147 §8).
unsafe fn dgram_queue_key_update(s: &mut TlsState, idx: usize, request_update: u8) {
    let mut msg = [0u8; 8];
    let n = build_key_update(request_update, &mut msg);
    let sess = &mut s.sessions[idx];
    if !sess.driver.write_handshake_message(&msg[..n]) {
        return;
    }
    sess.dgram.ku_pending = true;
    dgram_drain_outbound(s, idx);
}

/// `send_key_update` for a datagram session: the message is queued and
/// acknowledged before the keys rotate, so the outcome is `Held`.
unsafe fn dgram_send_key_update(s: &mut TlsState, idx: usize, request_update: u8) -> EmitOutcome {
    if s.sessions[idx].dgram.ku_pending {
        return EmitOutcome::Held;
    }
    dgram_queue_key_update(s, idx, request_update);
    // Any rotation of ours answers a request the peer made.
    s.sessions[idx].cont.ku_answer_owed = false;
    EmitOutcome::Held
}

/// The datagram side of the Ready loop: every record the queue holds, up
/// to a budget, so one burst of datagrams does not monopolise the step.
unsafe fn dgram_drain_ready(s: &mut TlsState, idx: usize) {
    let mut budget = TLS_INBOUND_DRAIN_BUDGET;
    while budget > 0 && s.sessions[idx].state == SessionState::Ready {
        if !dgram_drain_inbound_one(s, idx) {
            break;
        }
        budget -= 1;
    }
}
