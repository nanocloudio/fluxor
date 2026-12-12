// Record-agnostic handshake driver.
//
// Owns every piece of TLS 1.3 handshake state that does NOT depend on
// the record layer: the state machine cursor, key schedule, transcript,
// ECDH key material, peer key share, peer cert pubkey, server random,
// ALPN selection, and the handshake-message reassembly scratch.
//
// Excluded — and left in `TlsSession` — is everything record-coupled:
// the inbound/outbound record buffers, the AEAD traffic keys (`read_keys`
// / `write_keys`), the retx buffer, and the net_proto session state.
// TLS-over-TCP, DTLS-over-UDP and QUIC all drive this one driver and
// supply their own record / packet protection layers.

/// Encryption levels exposed by TLS 1.3 (RFC 8446 §7.1) and consumed by
/// QUIC (RFC 9001 §4). For TLS-over-TCP and DTLS-over-UDP only one
/// level is active at any moment; QUIC may have multiple levels in
/// flight simultaneously.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum EncLevel {
    Initial,
    Handshake,
    OneRtt,
}

/// Per-handshake-message stack buffer used both for building outbound
/// messages and returning inbound messages. Sized to fit a 1561-byte
/// curl-style ClientHello with extensions plus the longest server
/// flight component (a Certificate message carrying a chain).
pub const SCRATCH_SIZE: usize = 4096;

/// Most handshake plaintext one inbound record may carry. A record
/// beyond this cannot be taken whole, and taking it in pieces would mean
/// consuming a record partially — so it is refused rather than stalled
/// on. A peer coalescing more than a full message's worth into one
/// record is outside what this queue can assemble.
pub const HS_RECORD_PLAINTEXT_MAX: usize = SCRATCH_SIZE;

/// Inbound plaintext-handshake-byte queue. A handshake message is a byte
/// stream over records, so this is where a message is assembled: it must
/// hold any message `read_handshake_message` is prepared to return, plus
/// one further record, or an incomplete message and the record that
/// would complete it could not be held at the same time and the session
/// would stall rather than progress.
pub const HS_IN_BUF_SIZE: usize = SCRATCH_SIZE + HS_RECORD_PLAINTEXT_MAX;

/// Outbound queue. Holds whole messages this endpoint has built; the
/// record writer fragments them across records on the way out, so the
/// queue only has to hold one message at a time.
pub const HS_OUT_BUF_SIZE: usize = SCRATCH_SIZE;

/// The widest peer subject key an implemented suite carries: an RSA-4096
/// RSAPublicKey. Sized by the suite registry so a new suite cannot be
/// admitted without room for its key.
pub const PEER_KEY_MAX: usize = suite::max_public_key_len(suite::RSA_4096);

const _: () = assert!(HS_IN_BUF_SIZE >= SCRATCH_SIZE + HS_RECORD_PLAINTEXT_MAX);
const _: () = assert!(HS_OUT_BUF_SIZE >= SCRATCH_SIZE);

/// The longest principal a verified peer is reported under — the
/// `peer_identity` contract's MAX_PRINCIPAL (tls asserts the two agree). A
/// longer URI is refused by the URI rule (`uri_well_formed`): a peer is
/// never accepted under a name its session could not report.
pub const PEER_PRINCIPAL_MAX: usize = 128;

/// All record-agnostic TLS 1.3 handshake state.
pub struct HandshakeDriver {
    pub hs_state: HandshakeState,
    pub suite: CipherSuite,
    pub is_server: bool,
    pub hrr_sent: bool,
    /// The handshake runs over datagrams (DTLS 1.3, RFC 9147): the `dtls13`
    /// key-schedule prefix, the 0xFEFC version, no legacy session id, no
    /// CCS, and a cookie round before any server state.
    pub dtls: bool,
    /// The client's own hello random, kept so the hello sent after a
    /// HelloRetryRequest repeats it (RFC 8446 §4.1.2).
    pub client_random: [u8; 32],
    /// The cookie the peer's HelloRetryRequest asked the next ClientHello
    /// to carry (RFC 9147 §5.1), `cookie_len` bytes.
    pub cookie: [u8; DTLS_COOKIE_MAX],
    pub cookie_len: u8,
    /// Client side: set when the server sent a CertificateRequest, so after the
    /// server's Finished we present our own Certificate + CertificateVerify
    /// (mTLS client auth) before our Finished.
    pub client_cert_requested: bool,

    pub key_schedule: Option<KeySchedule>,
    pub transcript: Option<Transcript>,

    pub ecdh_private: [u8; 32],
    pub ecdh_public: [u8; 65],
    /// The P-256 agreement in progress, metered.
    pub ecdh_state: EcdhJob,
    pub peer_key_share: [u8; 65],
    pub peer_key_share_len: u8,

    /// X25519 agreement material (RFC 7748). The private value is the
    /// raw 32 random bytes: `x25519_public_key` and
    /// `x25519_shared_secret` clamp internally, so storing a
    /// pre-clamped copy would only give the same scalar two encodings.
    pub x25519_private: [u8; 32],
    pub x25519_public: [u8; 32],
    /// The X25519 ladder in flight: the key pair before the hello that
    /// carries the share, the agreement after the peer's. Stepped at the
    /// same bit budget as the P-256 ladder.
    pub x25519_state: X25519State,
    /// Whether `x25519_public` holds the key pair this handshake offers.
    pub x25519_pub_ready: u8,
    /// A P-256 handshake waiting for a key from the module's pool, which
    /// its background refill is minting.
    pub ecdh_key_pending: bool,

    /// Negotiated named group — `GROUP_X25519` or `GROUP_SECP256R1`.
    /// Chosen by the server from what the client offered, echoed to the
    /// client in the ServerHello key_share, and read back here to pick
    /// which private value completes the agreement.
    pub group: u16,

    /// The metered ECDSA signature of a CertificateVerify signed in the
    /// module under a P-384 identity, run on the step's meter
    /// (`p384_cost`) so concurrent handshakes share the step.
    pub ecdsa_sign_job384: Ecdsa384SignJob,

    pub peer_cert_pubkey: [u8; PEER_KEY_MAX],
    pub peer_cert_pubkey_len: u16,
    /// The accepted leaf's validity window, Unix seconds, as it states it
    /// (`peer_identity` reports it; whether it was enforced is the
    /// VALIDITY check flag's to say).
    pub peer_cert_not_before: u64,
    pub peer_cert_not_after: u64,
    /// Under `ca_uri`: the leaf's URI SAN that satisfied `verify_uri` — the
    /// principal `peer_identity` reports (empty: none verified).
    pub peer_principal: [u8; PEER_PRINCIPAL_MAX],
    pub peer_principal_len: u8,
    /// The suite the peer's leaf key belongs to, which decides which
    /// CertificateVerify schemes it may sign with and how its bytes are read.
    pub peer_cert_key_suite: u16,

    /// Chain-link signatures the walk deferred to a stepped verification,
    /// and the CertificateVerify awaiting one. While either is pending the
    /// received message is held in `scratch` (its length in `held_len`),
    /// because the verification reads the signature and the signed bytes
    /// from there across ticks.
    pub deferred_links: DeferredLinks,
    /// The ECDSA or Ed25519 signature in verification: per driver, since
    /// it is ladder states rather than the kilobytes of the instance's RSA
    /// job. One at a time, so the curves share the slot.
    pub verify: VerifyJob,
    pub held_len: u16,
    /// A received Certificate message taken in across steps: its length
    /// in `scratch` (0 for none), the bytes of it the transcript has
    /// absorbed, and where its chain's walk stands.
    pub intake_len: u16,
    pub intake_absorbed: u16,
    pub chain_walk: ChainWalk,
    /// The walk accepted the chain and the leaf's key is bound next.
    pub intake_walked: bool,
    /// The digest of the deferred link in hand's tbsCertificate, hashed a
    /// unit at a time before its ECDSA or RSA verification starts and held
    /// for the RSA job's end check.
    pub link_digest: DigestJob,
    /// The RSA-PSS check of the peer's CertificateVerify, unmasking the
    /// job's encoded message a unit at a time once its exponentiation ends.
    pub pss_check: RsaPssCheck,
    /// The Finished key `finished_step` derived a unit ahead of the
    /// Finished it keys, and whether it holds one.
    pub finished_key: [u8; 48],
    pub finished_key_ready: bool,
    /// Whether the signature in hand has its verification begun: on the
    /// instance's RSA job, or on one of the driver's own jobs above.
    pub rsa_job_active: u8,
    /// Pump calls the deferred verification has taken so far, for the
    /// line that reports it.
    pub verify_steps: u16,
    /// The peer's chain was accepted by the platform (`trust: "system"`)
    /// rather than walked against this instance's anchors.
    pub chain_by_platform: bool,
    /// The platform has not answered for the held Certificate message yet
    /// (`trust` VERIFY answered `RETRY`): it is asked again each step.
    pub platform_pending: bool,
    /// The CertificateVerify scheme, signature span, and the content's
    /// digest the job verifies (for Ed25519, which signs the content
    /// itself, the transcript hash the content is built from).
    pub cv_scheme: u16,
    pub cv_sig_off: u16,
    pub cv_sig_len: u16,
    pub cv_hash: [u8; 48],
    /// Where the driver goes once the job is done.
    pub after_verify: HandshakeState,
    pub peer_session_id: [u8; 32],
    pub peer_session_id_len: u8,

    pub server_random: [u8; 32],

    pub alpn_selected: [u8; 16],
    pub alpn_selected_len: u8,

    pub server_finished_hash: [u8; 48],

    /// Transcript hash captured at the moment the client's Finished
    /// has been processed (server view). RFC 8446 §4.6.1: the
    /// resumption_master_secret is derived from this hash. We snapshot
    /// it because subsequent post-handshake messages (NewSessionTicket,
    /// KeyUpdate) extend the transcript and would change the value.
    pub client_finished_hash: [u8; 48],

    pub hs_accum_len: usize,
    pub scratch: [u8; SCRATCH_SIZE],

    /// Plaintext input queue — the record/transport layer fills this with
    /// post-decrypt handshake bytes (or pre-encryption plaintext for
    /// Initial-level records), and the driver consumes it via
    /// `read_handshake_message`. This queue and `out_buf` are the only
    /// handshake-driver entry points any transport sees: the TLS record
    /// bridge, the DTLS record bridge and QUIC's CRYPTO frames all meet
    /// the state machine here.
    pub in_buf: [u8; HS_IN_BUF_SIZE],
    pub in_len: usize,

    /// Plaintext output queue — the driver writes ready-to-emit handshake
    /// bytes here via `write_handshake_message`, and the record/transport
    /// layer drains whole messages from the head, fragmenting them to fit
    /// its own records or packets.
    pub out_buf: [u8; HS_OUT_BUF_SIZE],
    pub out_len: usize,
}

/// Write every field of `*$p` where it lies: one store, or one memset for an
/// array, per field, so a value tens of kilobytes long is never assembled on
/// the stack and moved into place. Fields under `nested` are written in place
/// by the function named. The pattern after the writes names the same fields
/// without `..`, so a field the list leaves out does not compile.
macro_rules! write_fields_in_place {
    ($p:ident: $ty:ident { $($f:ident: $v:expr),* $(,)? } $(nested { $($nf:ident: $init:path),* $(,)? })?) => {{
        $( core::ptr::addr_of_mut!((*$p).$f).write($v); )*
        $($( $init(core::ptr::addr_of_mut!((*$p).$nf)); )*)?
        if false {
            let $ty { $($f: _,)* $($($nf: _,)*)? } = &*$p;
        }
    }};
}

impl HandshakeDriver {
    pub const fn empty() -> Self {
        let mut d = core::mem::MaybeUninit::<Self>::uninit();
        // SAFETY: `init_in_place` writes every field of the driver.
        unsafe {
            Self::init_in_place(d.as_mut_ptr());
            d.assume_init()
        }
    }

    /// Write the empty driver into `p` field by field (`write_fields_in_place`).
    ///
    /// # Safety
    /// `p` is valid for writes of a `HandshakeDriver` and holds no value
    /// that needs dropping.
    pub const unsafe fn init_in_place(p: *mut Self) {
        write_fields_in_place!(p: HandshakeDriver {
            hs_state: HandshakeState::RecvClientHello,
            suite: CipherSuite::ChaCha20Poly1305,
            is_server: false,
            hrr_sent: false,
            dtls: false,
            client_random: [0; 32],
            cookie: [0; DTLS_COOKIE_MAX],
            cookie_len: 0,
            client_cert_requested: false,
            key_schedule: None,
            transcript: None,
            ecdh_private: [0; 32],
            ecdh_public: [0; 65],
            ecdh_state: EcdhJob::empty(),
            peer_key_share: [0; 65],
            peer_key_share_len: 0,
            x25519_private: [0; 32],
            x25519_public: [0; 32],
            x25519_state: X25519State::empty(),
            x25519_pub_ready: 0,
            ecdh_key_pending: false,
            group: GROUP_SECP256R1,
            ecdsa_sign_job384: Ecdsa384SignJob::empty(),
            peer_cert_pubkey: [0; PEER_KEY_MAX],
            peer_cert_pubkey_len: 0,
            peer_cert_not_before: 0,
            peer_cert_not_after: 0,
            peer_principal: [0; PEER_PRINCIPAL_MAX],
            peer_principal_len: 0,
            peer_cert_key_suite: suite::UNKNOWN,
            deferred_links: DeferredLinks::empty(),
            verify: VerifyJob::Idle,
            held_len: 0,
            intake_len: 0,
            intake_absorbed: 0,
            chain_walk: ChainWalk::probing(),
            intake_walked: false,
            link_digest: DigestJob::Idle,
            pss_check: RsaPssCheck::new(),
            finished_key: [0; 48],
            finished_key_ready: false,
            rsa_job_active: 0,
            verify_steps: 0,
            chain_by_platform: false,
            platform_pending: false,
            cv_scheme: 0,
            cv_sig_off: 0,
            cv_sig_len: 0,
            cv_hash: [0; 48],
            after_verify: HandshakeState::Error,
            peer_session_id: [0; 32],
            peer_session_id_len: 0,
            server_random: [0; 32],
            alpn_selected: [0; 16],
            alpn_selected_len: 0,
            server_finished_hash: [0; 48],
            client_finished_hash: [0; 48],
            hs_accum_len: 0,
            scratch: [0; SCRATCH_SIZE],
            in_buf: [0; HS_IN_BUF_SIZE],
            in_len: 0,
            out_buf: [0; HS_OUT_BUF_SIZE],
            out_len: 0,
        });
    }

    pub fn reset(&mut self) {
        // Volatile, so the wipe of the secrets is not elided as dead stores.
        // SAFETY: each pointer comes from a live `&mut` to an element of a
        // 32-byte array, and `i < 32` indexes it in bounds.
        unsafe {
            let mut i = 0;
            while i < 32 {
                core::ptr::write_volatile(&mut self.ecdh_private[i], 0);
                core::ptr::write_volatile(&mut self.x25519_private[i], 0);
                core::ptr::write_volatile(&mut self.server_random[i], 0);
                i += 1;
            }
        }
        self.hrr_sent = false;
        self.dtls = false;
        self.client_random = [0; 32];
        self.cookie_len = 0;
        self.client_cert_requested = false;
        self.hs_accum_len = 0;
        self.peer_key_share_len = 0;
        self.group = GROUP_SECP256R1;
        self.peer_cert_pubkey_len = 0;
        self.peer_cert_not_before = 0;
        self.peer_cert_not_after = 0;
        self.peer_principal_len = 0;
        self.peer_cert_key_suite = suite::UNKNOWN;
        self.deferred_links.clear();
        self.verify = VerifyJob::Idle;
        self.ecdsa_sign_job384.zeroise();
        self.held_len = 0;
        self.intake_len = 0;
        self.intake_absorbed = 0;
        self.chain_walk = ChainWalk::probing();
        self.intake_walked = false;
        self.link_digest = DigestJob::Idle;
        self.pss_check = RsaPssCheck::new();
        zeroize(&mut self.finished_key);
        self.finished_key_ready = false;
        self.rsa_job_active = 0;
        self.cv_scheme = 0;
        self.cv_sig_off = 0;
        self.cv_sig_len = 0;
        self.after_verify = HandshakeState::Error;
        self.alpn_selected_len = 0;
        self.peer_session_id_len = 0;
        self.in_len = 0;
        self.out_len = 0;
        self.ecdh_state.zeroise();
        self.x25519_state.zeroise();
        self.x25519_state = X25519State::empty();
        self.x25519_pub_ready = 0;
        self.ecdh_key_pending = false;
        if let Some(ks) = self.key_schedule.as_mut() {
            ks.wipe();
        }
        self.key_schedule = None;
        self.transcript = None;
        // Handshake plaintext: what the peer sent, the message being
        // verified, and what was queued to go out.
        zeroize(&mut self.in_buf);
        zeroize(&mut self.scratch);
        zeroize(&mut self.out_buf);
    }

    /// Append `bytes` (post-decrypt plaintext handshake bytes) to the
    /// driver's input queue. The level parameter is informational; the
    /// driver tracks the active level via `hs_state` for TLS / DTLS,
    /// while QUIC supplies it explicitly via CRYPTO frames.
    ///
    /// Returns the number of bytes accepted; on overflow returns less
    /// than `bytes.len()` and the caller is responsible for retrying.
    /// The DTLS record bridge and QUIC's CRYPTO reassembler enter here;
    /// the TLS-over-TCP bridge appends to `in_buf` directly, having
    /// already settled capacity before it moved any AEAD sequence.
    pub fn feed_handshake(&mut self, _level: EncLevel, bytes: &[u8]) -> usize {
        let space = HS_IN_BUF_SIZE - self.in_len;
        let n = if bytes.len() < space {
            bytes.len()
        } else {
            space
        };
        if n == 0 {
            return 0;
        }
        self.in_buf[self.in_len..self.in_len + n].copy_from_slice(&bytes[..n]);
        self.in_len += n;
        n
    }

    /// Drain up to `out.len()` ready-to-emit handshake bytes into `out`.
    /// Returns the number of bytes written. The level parameter is
    /// informational; the driver knows internally what level it is at.
    /// A copying drain for a transport that wants the bytes in its own
    /// buffer; the TLS, DTLS and QUIC bridges instead frame messages in
    /// place from the head of `out_buf`.
    pub fn poll_handshake(&mut self, _level: EncLevel, out: &mut [u8]) -> usize {
        if self.out_len == 0 {
            return 0;
        }
        let n = if out.len() < self.out_len {
            out.len()
        } else {
            self.out_len
        };
        out[..n].copy_from_slice(&self.out_buf[..n]);
        self.out_buf.copy_within(n..self.out_len, 0);
        self.out_len -= n;
        n
    }

    /// Returns the current traffic secret for the requested level and
    /// direction. `send = true` returns the secret used to derive keys
    /// for the local peer's outbound traffic; `send = false` returns
    /// the inbound secret.
    ///
    /// `Initial` returns `None` because TLS 1.3 / DTLS 1.3 / QUIC v1
    /// derive the Initial keys from a known salt + connection id, not
    /// from a handshake-derived secret.
    pub fn read_secret(&self, level: EncLevel, send: bool) -> Option<&[u8]> {
        let ks = self.key_schedule.as_ref()?;
        let hl = ks.hash_len;
        match (level, send, self.is_server) {
            (EncLevel::Initial, _, _) => None,
            // send=true asks for the local outbound secret.
            (EncLevel::Handshake, true, true) => Some(&ks.server_hs_secret[..hl]),
            (EncLevel::Handshake, true, false) => Some(&ks.client_hs_secret[..hl]),
            (EncLevel::Handshake, false, true) => Some(&ks.client_hs_secret[..hl]),
            (EncLevel::Handshake, false, false) => Some(&ks.server_hs_secret[..hl]),
            (EncLevel::OneRtt, true, true) => Some(&ks.server_app_secret[..hl]),
            (EncLevel::OneRtt, true, false) => Some(&ks.client_app_secret[..hl]),
            (EncLevel::OneRtt, false, true) => Some(&ks.client_app_secret[..hl]),
            (EncLevel::OneRtt, false, false) => Some(&ks.server_app_secret[..hl]),
        }
    }

    pub fn is_handshake_complete(&self) -> bool {
        matches!(self.hs_state, HandshakeState::Complete)
    }

    pub fn is_handshake_error(&self) -> bool {
        matches!(self.hs_state, HandshakeState::Error)
    }

    /// Drain one complete handshake message (4-byte header + body) from
    /// `in_buf` into a fresh stack buffer. Returns
    /// `(msg_buf, total_len, hs_msg_type)` or None if a complete
    /// message isn't available yet. On size overflow (message larger
    /// than SCRATCH_SIZE), the driver moves to `HandshakeState::Error`
    /// and returns None.
    ///
    /// Used by both the TLS-over-TCP record bridge and the DTLS bridge
    /// (`dtls_recv_into_driver` ultimately appends bytes via
    /// `feed_handshake`; the pump_* logic then calls this method to
    /// pull complete messages out).
    /// # Safety
    /// `in_buf` is owned by `self` and sized `HS_IN_BUF_SIZE`; the
    /// bounds-checks above ensure the message length fits in scratch.
    /// True when `in_buf` already holds a COMPLETE handshake message that
    /// `read_handshake_message` would return.
    ///
    /// The record layer uses this as back-pressure: it must not take another
    /// record off the wire while a buffered message is still unprocessed,
    /// because processing that message can change the read keys. RFC 8446
    /// §5.1 lets a peer put several handshake messages in one record, so the
    /// client's Certificate, CertificateVerify and Finished routinely arrive
    /// together — and a server that consumed only the Certificate and then
    /// reached for the next record would be reaching for a record the client
    /// had already encrypted under its APPLICATION key, with the server's
    /// handshake key still installed. That decrypts to nothing, with a valid
    /// key, at a valid sequence number.
    #[must_use]
    pub fn has_complete_message(&self) -> bool {
        if self.in_len < 4 {
            return false;
        }
        let msg_body_len = ((self.in_buf[1] as usize) << 16)
            | ((self.in_buf[2] as usize) << 8)
            | (self.in_buf[3] as usize);
        let total = 4 + msg_body_len;
        // A message too large to ever read is not "complete" — it is a
        // failure `read_handshake_message` reports, and deferring on it
        // forever would wedge the session instead.
        total <= SCRATCH_SIZE && self.in_len >= total
    }

    /// Take the next whole handshake message off `in_buf` into `scratch`,
    /// answering its total length (header included) and type, or `None`
    /// while it is incomplete. A message longer than `scratch` fails the
    /// handshake. The message lives in `scratch` until the next build or
    /// read replaces it: a pump that holds it for a stepped job sets
    /// `held_len` and copies nothing.
    ///
    /// # Safety
    /// No obligation beyond the signature: both raw copies are bounded by
    /// `total <= SCRATCH_SIZE` and `total <= in_len`, checked above.
    pub unsafe fn read_handshake_message(&mut self) -> Option<(usize, u8)> {
        if self.in_len < 4 {
            return None;
        }
        let msg_type = self.in_buf[0];
        let msg_body_len = ((self.in_buf[1] as usize) << 16)
            | ((self.in_buf[2] as usize) << 8)
            | (self.in_buf[3] as usize);
        let total = 4 + msg_body_len;
        if total > SCRATCH_SIZE {
            self.hs_state = HandshakeState::Error;
            return None;
        }
        if self.in_len < total {
            return None;
        }
        core::ptr::copy_nonoverlapping(self.in_buf.as_ptr(), self.scratch.as_mut_ptr(), total);
        let remain = self.in_len - total;
        if remain > 0 {
            core::ptr::copy(
                self.in_buf.as_ptr().add(total),
                self.in_buf.as_mut_ptr(),
                remain,
            );
        }
        self.in_len = remain;
        Some((total, msg_type))
    }

    /// Append the first `len` bytes of `scratch` — a message just built
    /// there — to `out_buf`, with [`Self::write_handshake_message`]'s
    /// overflow answer; no copy of the message is made on the way.
    ///
    /// # Safety
    /// `scratch` and `out_buf` are disjoint fields of `self`; the `len >
    /// space` guard keeps the write in bounds.
    pub unsafe fn write_scratch_message(&mut self, len: usize) -> bool {
        let space = HS_OUT_BUF_SIZE - self.out_len;
        if len > space || len > SCRATCH_SIZE {
            return false;
        }
        core::ptr::copy_nonoverlapping(
            self.scratch.as_ptr(),
            self.out_buf.as_mut_ptr().add(self.out_len),
            len,
        );
        self.out_len += len;
        true
    }

    /// Append `msg` (4-byte handshake header + body) to `out_buf`.
    /// Returns false on overflow — caller retries on the next pump
    /// tick. The TLS / DTLS / QUIC record (or packet) bridge drains
    /// these messages and frames them appropriately.
    ///
    /// # Safety
    /// `out_buf` is owned by `self`; the `msg.len() > space` guard
    /// keeps the `copy_nonoverlapping` write in-bounds.
    pub unsafe fn write_handshake_message(&mut self, msg: &[u8]) -> bool {
        let space = HS_OUT_BUF_SIZE - self.out_len;
        if msg.len() > space {
            return false;
        }
        core::ptr::copy_nonoverlapping(
            msg.as_ptr(),
            self.out_buf.as_mut_ptr().add(self.out_len),
            msg.len(),
        );
        self.out_len += msg.len();
        true
    }
}

// ── Peer verification shared by every transport ──────────────────────
//
// tls, dtls and quic mount this file; the CertificateVerify check, the
// peer-key binding and the stepped RSA pump live here so the three cannot
// drift apart on what a peer has to prove.

/// Verify a peer's CertificateVerify message against the captured
/// peer cert public key, update the transcript, and advance to the
/// next state. Server-side (mTLS, verifying the client) goes to
/// RecvClientFinished; client-side (verifying the server) goes to
/// RecvFinished. Caller picks the next state via `driver.is_server`
/// implicitly.
///
/// # Safety
/// No obligation beyond the signature; unsafe only because it reads the
/// message through [`HandshakeDriver::read_handshake_message`].
#[inline(never)]
pub unsafe fn pump_recv_certificate_verify_core(driver: &mut HandshakeDriver) -> bool {
    let (len, msg_type) = match driver.read_handshake_message() {
        Some(t) => t,
        None => return false,
    };
    // SAFETY: the message was placed in the driver's scratch by the read
    // above and is read before anything on this path writes the scratch.
    let data: &[u8] = core::slice::from_raw_parts(driver.scratch.as_ptr(), len);
    if msg_type != HT_CERTIFICATE_VERIFY {
        driver.hs_state = HandshakeState::Error;
        return true;
    }
    if driver.peer_cert_pubkey_len == 0 {
        driver.hs_state = HandshakeState::Error;
        return true;
    }
    let hl = driver.suite.hash_len();
    let transcript_hash = match &driver.transcript {
        Some(t) => t.current_hash(),
        None => {
            driver.hs_state = HandshakeState::Error;
            return true;
        }
    };
    // We're verifying the OTHER side's CV. As server we're checking
    // a client cert (mTLS); as client we're checking the server.
    let context: &[u8] = if driver.is_server {
        b"TLS 1.3, client CertificateVerify"
    } else {
        b"TLS 1.3, server CertificateVerify"
    };
    let mut vc = [0u8; 200];
    let vc_len = build_verify_content(context, &transcript_hash[..hl], hl, &mut vc);
    let cv_body = &data[4..len];
    // The announced scheme must be one the peer's key may sign with; the
    // content is hashed under that scheme's digest.
    let Some((announced, sig)) = parse_certificate_verify(cv_body) else {
        driver.hs_state = HandshakeState::Error;
        return true;
    };
    let Some(scheme) = scheme_for_peer_key(driver.peer_cert_key_suite, announced) else {
        driver.hs_state = HandshakeState::Error;
        return true;
    };
    let next = if driver.is_server {
        HandshakeState::RecvClientFinished
    } else {
        HandshakeState::RecvFinished
    };
    // The signature check is a stepped job — RSA-PSS on the instance's
    // exponentiation, ECDSA and Ed25519 on the driver's own jobs — so the
    // message is held in `scratch`: the job reads the signature from it
    // and the transcript takes the message once it verifies. RSA-PSS and
    // ECDSA sign a digest of the content, kept in `cv_hash` for the pump to
    // begin the job with. Ed25519 signs the content itself: `cv_hash` keeps
    // the transcript hash it is built from, and the pump rebuilds it for
    // every step of the job.
    if scheme == SIG_ED25519 {
        driver.cv_hash[..hl].copy_from_slice(&transcript_hash[..hl]);
    } else if scheme_hash_len(scheme) == 48 {
        driver.cv_hash[..48].copy_from_slice(&sha384(&vc[..vc_len]));
    } else {
        driver.cv_hash[..32].copy_from_slice(&sha256(&vc[..vc_len]));
    }
    let sig_off = 4 + (sig.as_ptr() as usize - cv_body.as_ptr() as usize);
    driver.held_len = len as u16;
    driver.cv_scheme = scheme;
    driver.cv_sig_off = sig_off as u16;
    driver.cv_sig_len = sig.len() as u16;
    driver.rsa_job_active = 0;
    driver.after_verify = next;
    driver.verify_steps = 0;
    driver.hs_state = HandshakeState::VerifyPeerSignature;
    true
}

/// Bind the accepted leaf's subject public key and its suite to `driver`.
/// Called only after the chain was accepted, so downstream code's use of
/// `peer_cert_pubkey_len > 0` as the marker that a real identity was bound
/// stays true.
pub fn bind_peer_cert_key_core(driver: &mut HandshakeDriver, cert_der: &[u8]) -> u32 {
    let cert = match parse_certificate(cert_der) {
        Some(c) => c,
        None => return CERT_ERR_MALFORMED,
    };
    let pk = cert.public_key;
    if !key_is_valid(cert.key_suite, pk) || pk.len() > PEER_KEY_MAX {
        return CERT_ERR_BAD_KEY;
    }
    driver.peer_cert_pubkey[..pk.len()].copy_from_slice(pk);
    driver.peer_cert_pubkey_len = pk.len() as u16;
    driver.peer_cert_not_before = cert.not_before;
    driver.peer_cert_not_after = cert.not_after;
    driver.peer_cert_key_suite = cert.key_suite;
    CERT_OK
}

/// What one step of the instance job did for a driver.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RsaPump {
    /// Still going, or waiting for the job.
    Progress,
    /// Every deferred signature verified; the driver has moved to
    /// `after_verify`.
    Done,
    /// A signature did not verify.
    Failed,
}

/// A signature in verification on one driver: a chain link's or the peer's
/// CertificateVerify, one at a time, so the curves' jobs share one slot.
#[allow(
    clippy::large_enum_variant,
    reason = "a driver verifies one chain link or CertificateVerify at a time, so each curve's job shares the one slot carved per session; module code cannot box"
)]
pub enum VerifyJob {
    Idle,
    P256(EcdsaVerifyJob),
    P384(Ecdsa384VerifyJob),
    Ed25519(Ed25519VerifyJob),
}

impl VerifyJob {
    /// One step of the job: its units while `meter` allows. Ed25519 signs
    /// the message itself, which every step is given again (`message`, the
    /// same bytes each time); the ECDSA jobs were begun with its digest.
    /// `Some(verified)` once it has finished; an idle slot verified
    /// nothing.
    fn step(&mut self, meter: &mut Meter, message: &[u8]) -> Option<bool> {
        match self {
            VerifyJob::Idle => Some(false),
            VerifyJob::P256(job) => match job.advance(meter) {
                VerifyStep::Pending => None,
                VerifyStep::Done(ok) => Some(ok),
            },
            VerifyJob::P384(job) => match job.advance(meter) {
                Verify384Step::Pending => None,
                Verify384Step::Done(ok) => Some(ok),
            },
            VerifyJob::Ed25519(job) => match job.advance(message, meter) {
                Ed25519VerifyStep::Pending => None,
                Ed25519VerifyStep::Done(ok) => Some(ok),
            },
        }
    }
}

// The jobs' starts, each out of line and writing its job into the driver's
// slot: the SDK returns a job by value, kilobytes each, and inlined into the
// pump the three arms' temporaries and the RSA arm sat in one frame on the
// deepest path every client handshake walks.

/// Start the Ed25519 verification of `sig` into `job`, metered: its units
/// run under the step's meter, each step given the message.
#[inline(never)]
fn start_ed25519_verify(job: &mut VerifyJob, key: &[u8], sig: &[u8]) -> bool {
    let (Ok(key), Ok(signature)) = (<&[u8; 32]>::try_from(key), <&[u8; 64]>::try_from(sig)) else {
        return false;
    };
    if !matches!(job, VerifyJob::Ed25519(_)) {
        *job = VerifyJob::Ed25519(Ed25519VerifyJob::empty());
    }
    let VerifyJob::Ed25519(started) = job else {
        return false;
    };
    started.begin(key, signature)
}

/// Start the ECDSA P-256 verification of the DER signature `sig` over
/// `hash` into `job`, metered: its units run under the step's meter.
#[inline(never)]
fn start_ecdsa_verify(job: &mut VerifyJob, key: &[u8], hash: &[u8], sig: &[u8]) -> bool {
    let Some(raw) = parse_der_signature(sig) else {
        return false;
    };
    if !matches!(job, VerifyJob::P256(_)) {
        *job = VerifyJob::P256(EcdsaVerifyJob::empty());
    }
    let VerifyJob::P256(started) = job else {
        return false;
    };
    started.begin(key, hash, &raw)
}

/// Start the ECDSA P-384 verification of the DER signature `sig` over
/// `hash` into `job`, metered: its units run under the step's meter.
#[inline(never)]
fn start_ecdsa384_verify(job: &mut VerifyJob, key: &[u8], hash: &[u8], sig: &[u8]) -> bool {
    let Some(raw) = parse_der_signature384(sig) else {
        return false;
    };
    if !matches!(job, VerifyJob::P384(_)) {
        *job = VerifyJob::P384(Ecdsa384VerifyJob::empty());
    }
    let VerifyJob::P384(started) = job else {
        return false;
    };
    started.begin(key, hash, &raw)
}

/// The content a CertificateVerify signs (RFC 8446 §4.4.3), from the
/// transcript hash kept in `cv_hash`, into `out`; its length.
fn certificate_verify_content(driver: &HandshakeDriver, out: &mut [u8; 200]) -> usize {
    // We verify the other side's: the client's as a server (mTLS), the
    // server's as a client.
    let context: &[u8] = if driver.is_server {
        b"TLS 1.3, client CertificateVerify"
    } else {
        b"TLS 1.3, server CertificateVerify"
    };
    let hl = driver.suite.hash_len();
    build_verify_content(context, &driver.cv_hash[..hl], hl, out)
}

/// The bytes of a deferred link's tbsCertificate hashed a unit: a SHA-384
/// unit of 64 bytes is charged at most two SHA-512 compressions (28,000
/// instructions on a Cortex-M33), within the step's share.
const LINK_DIGEST_CHUNK: usize = 64;

/// `rsa_job_active` once the peer's CertificateVerify has verified and
/// the transcript has still to absorb it.
const VERIFIED_ABSORB: u8 = 2;

/// Drive the verify jobs for `driver`, which is in `VerifyChain`
/// (deferred chain links, read from the held message and `anchor`) or
/// `VerifyPeerSignature` (the held CertificateVerify). An RSA signature
/// runs on the instance job `job` (the one entry; a build without RSA
/// chain verification passes none, and the signature fails): its start
/// and at most `rows` of its units a call, each while `meter` holds its
/// figure (`rsa_cost`, priced by the modulus's limbs); an ECDSA or Ed25519
/// one runs units of the driver's own job while `meter` allows. The caller
/// has already decided this driver may use the instance job.
#[inline(never)]
pub fn rsa_verify_pump_core(
    driver: &mut HandshakeDriver,
    job: &mut [RsaVerifyJob],
    anchor: &[u8],
    rows: usize,
    meter: &mut Meter,
) -> RsaPump {
    let held = driver.held_len as usize;
    if !(4..=SCRATCH_SIZE).contains(&held) {
        return RsaPump::Failed;
    }
    driver.verify_steps = driver.verify_steps.wrapping_add(1);
    match driver.hs_state {
        HandshakeState::VerifyChain => {
            if !driver.deferred_links.pending() {
                driver.hs_state = driver.after_verify;
                driver.held_len = 0;
                return RsaPump::Done;
            }
            let link = driver.deferred_links.links[driver.deferred_links.next as usize];
            let ecdsa = link.sig_suite == suite::ECDSA_P256_SHA256;
            let ecdsa384 = link.sig_suite == suite::ECDSA_P384_SHA384;
            let ed25519 = link.sig_suite == suite::ED25519;
            if driver.rsa_job_active == 0 {
                let message = &driver.scratch[4..held];
                let Some((tbs, sig, key_bytes)) = deferred_link_bytes(&link, message, anchor)
                else {
                    return RsaPump::Failed;
                };
                // The tbsCertificate's digest, a unit at a time: an ECDSA
                // job begins with it and an RSA job's end check reads it.
                let mut digest = [0u8; MAX_HASH_LEN];
                if !ed25519 {
                    if driver.link_digest.is_idle() {
                        let alg = match link.sig_suite {
                            suite::ECDSA_P384_SHA384 | suite::RSA_PKCS1_SHA384 => HashAlg::Sha384,
                            _ => HashAlg::Sha256,
                        };
                        driver.link_digest.begin(alg);
                    }
                    match driver.link_digest.advance_by(tbs, meter, LINK_DIGEST_CHUNK) {
                        Some(d) => digest = d,
                        None => return RsaPump::Progress,
                    }
                }
                if ed25519 {
                    if !start_ed25519_verify(&mut driver.verify, key_bytes, sig) {
                        return RsaPump::Failed;
                    }
                } else if ecdsa {
                    if !start_ecdsa_verify(&mut driver.verify, key_bytes, &digest[..32], sig) {
                        return RsaPump::Failed;
                    }
                } else if ecdsa384 {
                    if !start_ecdsa384_verify(&mut driver.verify, key_bytes, &digest[..48], sig) {
                        return RsaPump::Failed;
                    }
                } else if !X509_RSA {
                    return RsaPump::Failed;
                } else {
                    let Some(job) = job.first_mut() else {
                        return RsaPump::Failed;
                    };
                    let Some(key) = rsa_public_key_parse(key_bytes) else {
                        return RsaPump::Failed;
                    };
                    if !meter.take(RsaVerifyJob::start_cost(key.n)) {
                        return RsaPump::Progress;
                    }
                    if !job.start(key.n, key.e, sig) {
                        return RsaPump::Failed;
                    }
                }
                driver.rsa_job_active = 1;
            }
            let ok = if ed25519 || ecdsa || ecdsa384 {
                // Ed25519 is given the tbsCertificate again, from the held
                // message, at every step.
                let tbs = if ed25519 {
                    match deferred_link_bytes(&link, &driver.scratch[4..held], anchor) {
                        Some((tbs, _, _)) => tbs,
                        None => return RsaPump::Failed,
                    }
                } else {
                    &[]
                };
                match driver.verify.step(meter, tbs) {
                    None => return RsaPump::Progress,
                    Some(ok) => ok,
                }
            } else if !X509_RSA {
                return RsaPump::Failed;
            } else {
                let Some(job) = job.first_mut() else {
                    return RsaPump::Failed;
                };
                if job.advance(meter, rows) == RsaStep::Pending {
                    return RsaPump::Progress;
                }
                let Some(digest) = driver.link_digest.advance(&[], meter) else {
                    return RsaPump::Failed;
                };
                deferred_link_rsa_digest_check(&link, &digest, job.encoded_message())
            };
            driver.rsa_job_active = 0;
            driver.link_digest = DigestJob::Idle;
            if !ok {
                return RsaPump::Failed;
            }
            if let Some(digest) = deferred_link_digest(&link, &driver.scratch[4..held], anchor) {
                driver.deferred_links.verified.insert(digest);
            }
            driver.deferred_links.next += 1;
            if driver.deferred_links.pending() {
                return RsaPump::Progress;
            }
            driver.hs_state = driver.after_verify;
            driver.held_len = 0;
            RsaPump::Done
        }
        HandshakeState::VerifyPeerSignature => {
            if driver.rsa_job_active != VERIFIED_ABSORB {
                let ecdsa = driver.cv_scheme == SIG_ECDSA_SECP256R1_SHA256;
                let ecdsa384 = driver.cv_scheme == SIG_ECDSA_SECP384R1_SHA384;
                let ed25519 = driver.cv_scheme == SIG_ED25519;
                if driver.rsa_job_active == 0 {
                    let Some(sig) = driver.scratch.get(
                        driver.cv_sig_off as usize
                            ..(driver.cv_sig_off + driver.cv_sig_len) as usize,
                    ) else {
                        return RsaPump::Failed;
                    };
                    let pk = &driver.peer_cert_pubkey[..driver.peer_cert_pubkey_len as usize];
                    if ed25519 {
                        if !start_ed25519_verify(&mut driver.verify, pk, sig) {
                            return RsaPump::Failed;
                        }
                    } else if ecdsa {
                        if !start_ecdsa_verify(&mut driver.verify, pk, &driver.cv_hash[..32], sig) {
                            return RsaPump::Failed;
                        }
                    } else if ecdsa384 {
                        if !start_ecdsa384_verify(
                            &mut driver.verify,
                            pk,
                            &driver.cv_hash[..48],
                            sig,
                        ) {
                            return RsaPump::Failed;
                        }
                    } else if !X509_RSA {
                        return RsaPump::Failed;
                    } else {
                        let Some(job) = job.first_mut() else {
                            return RsaPump::Failed;
                        };
                        let Some(key) = rsa_public_key_parse(pk) else {
                            return RsaPump::Failed;
                        };
                        if !meter.take(RsaVerifyJob::start_cost(key.n)) {
                            return RsaPump::Progress;
                        }
                        if !job.start(key.n, key.e, sig) {
                            return RsaPump::Failed;
                        }
                    }
                    driver.rsa_job_active = 1;
                }
                let ok = if ed25519 || ecdsa || ecdsa384 {
                    // Ed25519 signs the content itself, rebuilt from the
                    // transcript hash at every step.
                    let mut content = [0u8; 200];
                    let len = if ed25519 {
                        certificate_verify_content(driver, &mut content)
                    } else {
                        0
                    };
                    match driver.verify.step(meter, &content[..len]) {
                        None => return RsaPump::Progress,
                        Some(ok) => ok,
                    }
                } else if !X509_RSA {
                    return RsaPump::Failed;
                } else {
                    let Some(job) = job.first_mut() else {
                        return RsaPump::Failed;
                    };
                    if job.advance(meter, rows) == RsaStep::Pending {
                        return RsaPump::Progress;
                    }
                    let pk = &driver.peer_cert_pubkey[..driver.peer_cert_pubkey_len as usize];
                    let Some(key) = rsa_public_key_parse(pk) else {
                        return RsaPump::Failed;
                    };
                    let hl = scheme_hash_len(driver.cv_scheme);
                    let hash = if hl == 48 {
                        RsaHash::Sha384
                    } else {
                        RsaHash::Sha256
                    };
                    match driver.pss_check.advance(
                        hash,
                        &driver.cv_hash[..hl],
                        job.encoded_message_mut(),
                        rsa_public_key_bits(&key),
                        meter,
                    ) {
                        None => return RsaPump::Progress,
                        Some(ok) => ok,
                    }
                };
                driver.pss_check = RsaPssCheck::new();
                if !ok {
                    driver.rsa_job_active = 0;
                    return RsaPump::Failed;
                }
                driver.rsa_job_active = VERIFIED_ABSORB;
            }
            // The message the transcript takes is the one that verified,
            // absorbed as a unit of its blocks.
            let blocks = (held as u32 + 63) >> 6;
            if !meter.take(blocks * hkdf_cost::SHA256_BLOCK) {
                return RsaPump::Progress;
            }
            driver.rsa_job_active = 0;
            if let Some(ref mut t) = driver.transcript {
                t.update(&driver.scratch[..held]);
            }
            driver.hs_state = driver.after_verify;
            driver.held_len = 0;
            RsaPump::Done
        }
        _ => RsaPump::Failed,
    }
}
