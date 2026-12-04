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
}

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
        let alg = suite.hash_alg();
        let hash_len = suite.hash_len();

        // Early Secret = HKDF-Extract(0, 0...0)
        // Without PSK, IKM is hash_len zero bytes
        let zero_ikm = [0u8; 48];
        let mut early = [0u8; 48];
        hkdf_extract(alg, &[], &zero_ikm[..hash_len], &mut early[..hash_len]);

        Self {
            suite,
            alg,
            hash_len,
            dtls,
            early_secret: early,
            handshake_secret: [0; 48],
            master_secret: [0; 48],
            client_hs_secret: [0; 48],
            server_hs_secret: [0; 48],
            client_app_secret: [0; 48],
            server_app_secret: [0; 48],
        }
    }

    /// Derive handshake secrets from ECDH shared secret and transcript hash
    /// (hash of ClientHello..ServerHello)
    pub fn derive_handshake_secrets(&mut self, ecdh_shared: &[u8; 32], transcript_hash: &[u8]) {
        let hl = self.hash_len;
        let alg = self.alg;

        // Derive-Secret(Early Secret, "derived", "")
        let mut empty_hash = [0u8; 48];
        hash_empty(alg, &mut empty_hash[..hl]);

        let mut derived = [0u8; 48];
        derive_secret_prefixed(
            alg,
            self.prefix(),
            &self.early_secret[..hl],
            b"derived",
            &empty_hash[..hl],
            &mut derived[..hl],
        );

        // Handshake Secret = HKDF-Extract(Derived, ECDH)
        hkdf_extract(
            alg,
            &derived[..hl],
            ecdh_shared,
            &mut self.handshake_secret[..hl],
        );

        // The early secret and the intermediate HKDF derivation are no
        // longer needed once the handshake secret has been extracted.
        zeroize(&mut self.early_secret);
        zeroize(&mut derived);

        // client/server handshake traffic secrets
        derive_secret_prefixed(
            alg,
            self.prefix(),
            &self.handshake_secret[..hl],
            b"c hs traffic",
            transcript_hash,
            &mut self.client_hs_secret[..hl],
        );
        derive_secret_prefixed(
            alg,
            self.prefix(),
            &self.handshake_secret[..hl],
            b"s hs traffic",
            transcript_hash,
            &mut self.server_hs_secret[..hl],
        );
    }

    /// Derive application traffic secrets from transcript hash
    /// (hash of ClientHello..server Finished)
    pub fn derive_app_secrets(&mut self, transcript_hash: &[u8]) {
        let hl = self.hash_len;
        let alg = self.alg;

        // Derive-Secret(Handshake Secret, "derived", "")
        let mut empty_hash = [0u8; 48];
        hash_empty(alg, &mut empty_hash[..hl]);

        let mut derived = [0u8; 48];
        derive_secret_prefixed(
            alg,
            self.prefix(),
            &self.handshake_secret[..hl],
            b"derived",
            &empty_hash[..hl],
            &mut derived[..hl],
        );

        // Master Secret = HKDF-Extract(Derived, 0)
        let zero = [0u8; 48];
        hkdf_extract(
            alg,
            &derived[..hl],
            &zero[..hl],
            &mut self.master_secret[..hl],
        );

        zeroize(&mut derived);

        // Application traffic secrets
        derive_secret_prefixed(
            alg,
            self.prefix(),
            &self.master_secret[..hl],
            b"c ap traffic",
            transcript_hash,
            &mut self.client_app_secret[..hl],
        );
        derive_secret_prefixed(
            alg,
            self.prefix(),
            &self.master_secret[..hl],
            b"s ap traffic",
            transcript_hash,
            &mut self.server_app_secret[..hl],
        );

        // Nothing after the application secrets is derived from the
        // handshake secret.
        zeroize(&mut self.handshake_secret);
    }

    /// Wipe the master secret once the last derivation that needs it has
    /// run: TLS after the application secrets, QUIC after the resumption
    /// master.
    pub fn wipe_master(&mut self) {
        zeroize(&mut self.master_secret);
    }

    /// Wipe every secret the schedule holds.
    pub fn wipe(&mut self) {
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
        let mut empty_hash = [0u8; 48];
        hash_empty(alg, &mut empty_hash[..hl]);
        let mut binder_key = [0u8; 48];
        derive_secret_prefixed(
            alg,
            self.prefix(),
            &self.early_secret[..hl],
            b"res binder",
            &empty_hash[..hl],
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

/// Hash of empty input for the selected algorithm
fn hash_empty(alg: HashAlg, out: &mut [u8]) {
    match alg {
        HashAlg::Sha256 => {
            let h = Sha256::new();
            let digest = h.finalize();
            let n = if out.len() < 32 { out.len() } else { 32 };
            // SAFETY: pointer arithmetic over fixed-size key-schedule scalars
            // (HKDF output, traffic secret slots).
            unsafe {
                core::ptr::copy_nonoverlapping(digest.as_ptr(), out.as_mut_ptr(), n);
            }
        }
        HashAlg::Sha384 => {
            let h = Sha384::new();
            let digest = h.finalize();
            let n = if out.len() < 48 { out.len() } else { 48 };
            // SAFETY: pointer arithmetic over fixed-size key-schedule scalars
            // (HKDF output, traffic secret slots).
            unsafe {
                core::ptr::copy_nonoverlapping(digest.as_ptr(), out.as_mut_ptr(), n);
            }
        }
    }
}
