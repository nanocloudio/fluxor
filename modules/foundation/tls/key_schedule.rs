// TLS 1.3 Key Schedule (RFC 8446 Section 7.1)
// Derives handshake and application traffic keys from shared secret

/// Key schedule state for a TLS 1.3 connection
pub struct KeySchedule {
    pub suite: CipherSuite,
    pub alg: HashAlg,
    pub hash_len: usize,
    /// DTLS 1.3 derivations carry the `dtls13` label prefix (RFC 9147
    /// §5.9); TLS 1.3 and QUIC carry `tls13 `. One schedule shape, two
    /// key separations.
    pub dtls: bool,
    pub early_secret: [u8; 48],
    pub handshake_secret: [u8; 48],
    pub master_secret: [u8; 48],
    pub client_hs_secret: [u8; 48],
    pub server_hs_secret: [u8; 48],
    pub client_app_secret: [u8; 48],
    pub server_app_secret: [u8; 48],
    /// A staged derivation's inputs, held between its operations: the
    /// ECDH secret and the transcript hash it derives under.
    shared: [u8; 32],
    context: [u8; 48],
    /// A staged derivation's traffic keys as their halves are derived:
    /// write key, write IV, read key, read IV (`STAGED_*`).
    staged: [u8; STAGED_LEN],
    /// The next operation of the staged derivation in progress.
    next_op: u8,
}

/// The HKDF operations of a staged handshake derivation, one a unit
/// (`handshake_op`): the early secret, "derived", the handshake secret,
/// the two handshake traffic secrets and the four traffic-key halves.
pub const HANDSHAKE_OPS: u8 = 9;
/// The HKDF operations of a staged application derivation (`app_op`):
/// "derived", the master secret, the two application traffic secrets and
/// the four traffic-key halves.
pub const APP_OPS: u8 = 8;

const STAGED_WRITE_KEY: usize = 0;
const STAGED_WRITE_IV: usize = 32;
const STAGED_READ_KEY: usize = 44;
const STAGED_READ_IV: usize = 76;
const STAGED_LEN: usize = 88;

/// SHA-256 and SHA-384 of the empty string: the context of the
/// schedule's "derived" steps.
const EMPTY_SHA256: [u8; 32] = [
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
    0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
];
const EMPTY_SHA384: [u8; 48] = [
    0x38, 0xb0, 0x60, 0xa7, 0x51, 0xac, 0x96, 0x38, 0x4c, 0xd9, 0x32, 0x7e, 0xb1, 0xb1, 0xe3, 0x6a,
    0x21, 0xfd, 0xb7, 0x11, 0x14, 0xbe, 0x07, 0x43, 0x4c, 0x0c, 0xc7, 0xbf, 0x63, 0xf6, 0xe1, 0xda,
    0x27, 0x4e, 0xde, 0xbf, 0xe7, 0x6f, 0x65, 0xfb, 0xd5, 0x1a, 0xd2, 0xf1, 0x48, 0x98, 0xb9, 0x5b,
];

impl KeySchedule {
    /// A TLS 1.3 schedule (the `tls13 ` prefix).
    pub fn new(suite: CipherSuite) -> Self {
        Self::for_protocol(suite, false)
    }

    /// The label prefix this schedule derives under.
    pub fn prefix(&self) -> &'static [u8] {
        label_prefix(self.dtls)
    }

    pub fn for_protocol(suite: CipherSuite, dtls: bool) -> Self {
        let mut ks = Self::unseeded(suite, dtls);
        ks.derive_early();
        ks
    }

    /// A schedule whose early secret is not derived yet: the first
    /// operation of a staged handshake derivation derives it.
    pub fn unseeded(suite: CipherSuite, dtls: bool) -> Self {
        Self {
            suite,
            alg: suite.hash_alg(),
            hash_len: suite.hash_len(),
            dtls,
            early_secret: [0; 48],
            handshake_secret: [0; 48],
            master_secret: [0; 48],
            client_hs_secret: [0; 48],
            server_hs_secret: [0; 48],
            client_app_secret: [0; 48],
            server_app_secret: [0; 48],
            shared: [0; 32],
            context: [0; 48],
            staged: [0; STAGED_LEN],
            next_op: 0,
        }
    }

    /// Early Secret = HKDF-Extract(0, 0...0): without a PSK the input is
    /// hash_len zero bytes.
    fn derive_early(&mut self) {
        let hl = self.hash_len;
        let zero_ikm = [0u8; 48];
        hkdf_extract(self.alg, &[], &zero_ikm[..hl], &mut self.early_secret[..hl]);
    }

    /// The hash of the empty string under this schedule's hash.
    fn empty_hash(&self) -> &'static [u8] {
        match self.alg {
            HashAlg::Sha256 => &EMPTY_SHA256,
            HashAlg::Sha384 => &EMPTY_SHA384,
        }
    }

    /// `out` = Derive-Secret(`secret`, `label`, `context`) under this
    /// schedule's hash and prefix.
    fn derive_into(&self, secret: &[u8], label: &[u8], context: &[u8], out: &mut [u8]) {
        let hl = self.hash_len;
        derive_secret_prefixed(
            self.alg,
            self.prefix(),
            &secret[..hl],
            label,
            context,
            &mut out[..hl],
        );
    }

    /// `secret` = HKDF-Extract(`secret`, `ikm`): the extraction of the
    /// next secret over the "derived" value held in its place.
    fn extract_over(&self, secret: &mut [u8; 48], ikm: &[u8]) {
        let hl = self.hash_len;
        let mut salt = *secret;
        hkdf_extract(self.alg, &salt[..hl], ikm, &mut secret[..hl]);
        zeroize(&mut salt);
    }

    /// Derive handshake secrets from ECDH shared secret and transcript hash
    /// (hash of ClientHello..ServerHello)
    pub fn derive_handshake_secrets(&mut self, ecdh_shared: &[u8; 32], transcript_hash: &[u8]) {
        let mut op = 1;
        while op < 5 {
            self.handshake_secret_op(op, ecdh_shared, transcript_hash);
            op += 1;
        }
    }

    /// Operations 0 to 4 of the handshake derivation.
    fn handshake_secret_op(&mut self, op: u8, ecdh_shared: &[u8; 32], transcript_hash: &[u8]) {
        let empty = self.empty_hash();
        match op {
            0 => self.derive_early(),
            1 => {
                // Derive-Secret(Early Secret, "derived", ""), held where
                // the handshake secret is extracted to.
                let mut derived = [0u8; 48];
                self.derive_into(&self.early_secret, b"derived", empty, &mut derived);
                self.handshake_secret = derived;
                zeroize(&mut derived);
            }
            2 => {
                // Handshake Secret = HKDF-Extract(Derived, ECDH). The early
                // secret is no longer needed.
                let mut secret = self.handshake_secret;
                self.extract_over(&mut secret, ecdh_shared);
                self.handshake_secret = secret;
                zeroize(&mut secret);
                zeroize(&mut self.early_secret);
            }
            3 => {
                let mut out = [0u8; 48];
                self.derive_into(
                    &self.handshake_secret,
                    b"c hs traffic",
                    transcript_hash,
                    &mut out,
                );
                self.client_hs_secret = out;
                zeroize(&mut out);
            }
            _ => {
                let mut out = [0u8; 48];
                self.derive_into(
                    &self.handshake_secret,
                    b"s hs traffic",
                    transcript_hash,
                    &mut out,
                );
                self.server_hs_secret = out;
                zeroize(&mut out);
            }
        }
    }

    /// Derive application traffic secrets from transcript hash
    /// (hash of ClientHello..server Finished)
    pub fn derive_app_secrets(&mut self, transcript_hash: &[u8]) {
        let mut op = 0;
        while op < 4 {
            self.app_secret_op(op, transcript_hash);
            op += 1;
        }
    }

    /// Operations 0 to 3 of the application derivation.
    fn app_secret_op(&mut self, op: u8, transcript_hash: &[u8]) {
        let empty = self.empty_hash();
        match op {
            0 => {
                // Derive-Secret(Handshake Secret, "derived", ""), held where
                // the master secret is extracted to.
                let mut derived = [0u8; 48];
                self.derive_into(&self.handshake_secret, b"derived", empty, &mut derived);
                self.master_secret = derived;
                zeroize(&mut derived);
            }
            1 => {
                // Master Secret = HKDF-Extract(Derived, 0)
                let zero = [0u8; 48];
                let mut secret = self.master_secret;
                self.extract_over(&mut secret, &zero[..self.hash_len]);
                self.master_secret = secret;
                zeroize(&mut secret);
            }
            2 => {
                let mut out = [0u8; 48];
                self.derive_into(
                    &self.master_secret,
                    b"c ap traffic",
                    transcript_hash,
                    &mut out,
                );
                self.client_app_secret = out;
                zeroize(&mut out);
            }
            _ => {
                let mut out = [0u8; 48];
                self.derive_into(
                    &self.master_secret,
                    b"s ap traffic",
                    transcript_hash,
                    &mut out,
                );
                self.server_app_secret = out;
                zeroize(&mut out);
                // Nothing after the application secrets is derived from
                // the handshake secret.
                zeroize(&mut self.handshake_secret);
            }
        }
    }

    /// Hold the inputs of a staged handshake derivation: the ECDH secret
    /// and the transcript hash through ServerHello.
    pub fn stage_handshake_inputs(&mut self, ecdh_shared: &[u8; 32], transcript_hash: &[u8]) {
        self.shared = *ecdh_shared;
        let n = transcript_hash.len().min(48);
        self.context[..n].copy_from_slice(&transcript_hash[..n]);
    }

    /// Operation `op` (below [`HANDSHAKE_OPS`]) of a staged handshake
    /// derivation over the inputs `stage_handshake_inputs` held. The
    /// secrets are those of `derive_handshake_secrets` after
    /// `for_protocol`; operations 5 to 8 derive the traffic-key halves
    /// that `take_staged_keys` hands out, for the side `is_server` names.
    pub fn handshake_op(&mut self, op: u8, is_server: bool) {
        if op < 5 {
            let shared = self.shared;
            let context = self.context;
            self.handshake_secret_op(op, &shared, &context[..self.hash_len]);
            if op == 2 {
                zeroize(&mut self.shared);
            }
            return;
        }
        let (write, read) = if is_server {
            (self.server_hs_secret, self.client_hs_secret)
        } else {
            (self.client_hs_secret, self.server_hs_secret)
        };
        self.traffic_half(op - 5, &write, &read);
        if op == HANDSHAKE_OPS - 1 {
            zeroize(&mut self.context);
        }
    }

    /// Operation `op` (below [`APP_OPS`]) of a staged application
    /// derivation under `transcript_hash` (through the server's Finished):
    /// the secrets of `derive_app_secrets`, then the traffic-key halves
    /// for the side `is_server` names.
    pub fn app_op(&mut self, op: u8, transcript_hash: &[u8], is_server: bool) {
        if op < 4 {
            self.app_secret_op(op, transcript_hash);
            return;
        }
        let (write, read) = if is_server {
            (self.server_app_secret, self.client_app_secret)
        } else {
            (self.client_app_secret, self.server_app_secret)
        };
        self.traffic_half(op - 4, &write, &read);
    }

    /// One half of the staged traffic keys, as `TrafficKeys::from_secret_for`
    /// derives it: 0 the write key, 1 the write IV, 2 the read key, 3 the
    /// read IV.
    fn traffic_half(&mut self, half: u8, write: &[u8; 48], read: &[u8; 48]) {
        let hl = self.hash_len;
        let key_len = self.suite.key_len();
        let secret = if half < 2 { &write[..hl] } else { &read[..hl] };
        let (label, at, len): (&[u8], usize, usize) = match half {
            0 => (b"key", STAGED_WRITE_KEY, key_len),
            1 => (b"iv", STAGED_WRITE_IV, 12),
            2 => (b"key", STAGED_READ_KEY, key_len),
            _ => (b"iv", STAGED_READ_IV, 12),
        };
        let mut out = [0u8; 32];
        hkdf_expand_label_prefixed(self.alg, self.prefix(), secret, label, &[], &mut out[..len]);
        self.staged[at..at + len].copy_from_slice(&out[..len]);
        zeroize(&mut out);
    }

    /// Run the staged handshake derivation's operations while `meter`
    /// holds one ([`hkdf_cost::HKDF_OP`] each); the `(write, read)` traffic
    /// keys once the last has run.
    pub fn advance_handshake(
        &mut self,
        is_server: bool,
        meter: &mut Meter,
    ) -> Option<(TrafficKeys, TrafficKeys)> {
        while self.next_op < HANDSHAKE_OPS {
            if !meter.take(hkdf_cost::HKDF_OP) {
                return None;
            }
            self.handshake_op(self.next_op, is_server);
            self.next_op += 1;
        }
        self.next_op = 0;
        Some(self.take_staged_keys())
    }

    /// Run the staged application derivation's operations under
    /// `transcript_hash` while `meter` holds one; the `(write, read)`
    /// traffic keys once the last has run.
    pub fn advance_app(
        &mut self,
        transcript_hash: &[u8],
        is_server: bool,
        meter: &mut Meter,
    ) -> Option<(TrafficKeys, TrafficKeys)> {
        while self.next_op < APP_OPS {
            if !meter.take(hkdf_cost::HKDF_OP) {
                return None;
            }
            self.app_op(self.next_op, transcript_hash, is_server);
            self.next_op += 1;
        }
        self.next_op = 0;
        Some(self.take_staged_keys())
    }

    /// The `(write, read)` traffic keys the staged halves make, which are
    /// wiped.
    pub fn take_staged_keys(&mut self) -> (TrafficKeys, TrafficKeys) {
        let key_len = self.suite.key_len();
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&self.staged[STAGED_WRITE_IV..STAGED_WRITE_IV + 12]);
        let write = TrafficKeys::from_parts(
            self.suite,
            &self.staged[STAGED_WRITE_KEY..STAGED_WRITE_KEY + key_len],
            &iv,
        );
        iv.copy_from_slice(&self.staged[STAGED_READ_IV..STAGED_READ_IV + 12]);
        let read = TrafficKeys::from_parts(
            self.suite,
            &self.staged[STAGED_READ_KEY..STAGED_READ_KEY + key_len],
            &iv,
        );
        zeroize(&mut iv);
        zeroize(&mut self.staged);
        (write, read)
    }

    /// Wipe the master secret once the last derivation that needs it has
    /// run: TLS after the application secrets, QUIC after the resumption
    /// master.
    pub fn wipe_master(&mut self) {
        zeroize(&mut self.master_secret);
    }

    /// Wipe every secret the schedule holds.
    pub fn wipe(&mut self) {
        zeroize(&mut self.shared);
        zeroize(&mut self.context);
        zeroize(&mut self.staged);
        zeroize(&mut self.early_secret);
        zeroize(&mut self.handshake_secret);
        zeroize(&mut self.master_secret);
        zeroize(&mut self.client_hs_secret);
        zeroize(&mut self.server_hs_secret);
        zeroize(&mut self.client_app_secret);
        zeroize(&mut self.server_app_secret);
    }

    /// Compute Finished verify_data
    pub fn compute_finished(&self, base_key: &[u8]) -> [u8; 48] {
        let hl = self.hash_len;
        let alg = self.alg;

        // finished_key = HKDF-Expand-Label(BaseKey, "finished", "", Hash.length)
        let mut finished_key = [0u8; 48];
        hkdf_expand_label_prefixed(
            alg,
            self.prefix(),
            &base_key[..hl],
            b"finished",
            &[],
            &mut finished_key[..hl],
        );

        // Return the finished_key — the actual verify_data is HMAC(finished_key, transcript_hash)
        // computed by caller with the current transcript hash
        finished_key
    }

    /// HMAC for Finished verify_data
    pub fn finished_verify_data(&self, finished_key: &[u8], transcript_hash: &[u8]) -> [u8; 48] {
        let hl = self.hash_len;
        let mut out = [0u8; 48];
        hmac(
            self.alg,
            &finished_key[..hl],
            transcript_hash,
            &mut out[..hl],
        );
        out
    }
}

/// 0-RTT / resumption key schedule additions (RFC 8446 §7.1).
///
/// The early secret is HKDF-Extract(0, PSK). For non-resumed handshakes
/// PSK = 0^hash_len; for resumed handshakes it's the per-ticket PSK
/// derived from the resumption_master_secret + ticket_nonce.
impl KeySchedule {
    /// Re-seed the early secret using an external PSK. Call this BEFORE
    /// `derive_handshake_secrets` on a resumption attempt; the PSK
    /// becomes part of the key schedule chain.
    pub fn seed_psk(&mut self, psk: &[u8]) {
        let alg = self.alg;
        let hl = self.hash_len;
        // Early Secret = HKDF-Extract(salt=0, IKM=PSK)
        hkdf_extract(alg, &[], psk, &mut self.early_secret[..hl]);
    }

    /// Derive `client_early_traffic_secret` from the early secret +
    /// transcript hash through the truncated ClientHello (i.e. up to
    /// but not including the binders array, RFC 8446 §4.2.11.2).
    pub fn derive_client_early_traffic(&self, ch_truncated_hash: &[u8], out: &mut [u8]) {
        let alg = self.alg;
        let hl = self.hash_len;
        derive_secret_prefixed(
            alg,
            self.prefix(),
            &self.early_secret[..hl],
            b"c e traffic",
            ch_truncated_hash,
            &mut out[..hl],
        );
    }

    /// Compute the PSK binder. binder = HMAC(finished_key,
    /// hash(truncated CH)) where finished_key =
    /// HKDF-Expand-Label(binder_key, "finished", "", hash_len) and
    /// binder_key = Derive-Secret(early_secret, "res binder", hash("")).
    pub fn psk_binder(&self, ch_truncated_hash: &[u8]) -> [u8; 48] {
        let alg = self.alg;
        let hl = self.hash_len;
        let mut binder_key = [0u8; 48];
        derive_secret_prefixed(
            alg,
            self.prefix(),
            &self.early_secret[..hl],
            b"res binder",
            self.empty_hash(),
            &mut binder_key[..hl],
        );
        let mut finished_key = [0u8; 48];
        hkdf_expand_label_prefixed(
            alg,
            self.prefix(),
            &binder_key[..hl],
            b"finished",
            &[],
            &mut finished_key[..hl],
        );
        let mut out = [0u8; 48];
        hmac(alg, &finished_key[..hl], ch_truncated_hash, &mut out[..hl]);
        out
    }

    /// Derive resumption_master_secret from master_secret + transcript
    /// hash through client Finished (RFC 8446 §7.1).
    pub fn derive_resumption_master(&self, transcript_hash: &[u8], out: &mut [u8]) {
        let alg = self.alg;
        let hl = self.hash_len;
        derive_secret_prefixed(
            alg,
            self.prefix(),
            &self.master_secret[..hl],
            b"res master",
            transcript_hash,
            &mut out[..hl],
        );
    }

    /// Derive exporter_master_secret from master_secret + transcript hash
    /// through server Finished (RFC 8446 §7.1, §7.5).
    pub fn derive_exporter_master(&self, transcript_hash: &[u8], out: &mut [u8; 48]) {
        self.derive_into(&self.master_secret, b"exp master", transcript_hash, out);
    }

    /// Derive a PSK from RMS + ticket_nonce (RFC 8446 §4.6.1):
    /// PSK = HKDF-Expand-Label(RMS, "resumption", ticket_nonce, hash_len)
    pub fn ticket_psk(&self, rms: &[u8], ticket_nonce: &[u8], out: &mut [u8]) {
        let alg = self.alg;
        let hl = self.hash_len;
        hkdf_expand_label_prefixed(
            alg,
            self.prefix(),
            &rms[..hl],
            b"resumption",
            ticket_nonce,
            &mut out[..hl],
        );
    }
}

/// Advance one direction's application traffic secret in place, per
/// RFC 8446 §7.2:
///
///   application_traffic_secret_N+1 =
///       HKDF-Expand-Label(application_traffic_secret_N,
///                         "traffic upd", "", Hash.length)
///
/// The caller derives fresh `TrafficKeys` from the new secret and
/// restarts that direction's record sequence at zero. Free-standing
/// rather than a `KeySchedule` method so the caller can hold a mutable
/// borrow of the single secret being advanced.
/// The HKDF label prefix of a protocol: `dtls13` for DTLS 1.3, `tls13 `
/// otherwise (RFC 8446 §7.1, RFC 9147 §5.9).
pub fn label_prefix(dtls: bool) -> &'static [u8] {
    if dtls {
        LABEL_PREFIX_DTLS13
    } else {
        LABEL_PREFIX_TLS13
    }
}

pub fn advance_traffic_secret(alg: HashAlg, hash_len: usize, dtls: bool, secret: &mut [u8; 48]) {
    let mut next = [0u8; 48];
    hkdf_expand_label_prefixed(
        alg,
        label_prefix(dtls),
        &secret[..hash_len],
        b"traffic upd",
        &[],
        &mut next[..hash_len],
    );
    *secret = next;
    zeroize(&mut next);
}
