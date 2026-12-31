// QUIC handshake pump — same TLS 1.3 state machine as the TLS module
// (and identical wire bytes for ClientHello / ServerHello / EE / etc.)
// driven via the HandshakeDriver queue API. The only places this
// differs from `tls/mod.rs::pump_*` are the key-installation hooks:
// we plug QUIC's `install_handshake_keys` / `install_one_rtt_keys`
// in instead of populating TLS-style TrafficKeys.

/// The only cipher suite QUIC packet protection implements:
/// TLS_AES_128_GCM_SHA256 (0x1301). `keys.rs::secret_to_keys` derives a
/// 16-byte key under SHA-256 and `wire.rs` uses `AesGcm::new_128` + AES
/// header protection — there is no ChaCha20/AES-256 packet-protection
/// path. The client therefore offers ONLY this suite (so a compliant
/// server can't pick something we can't encrypt with) and rejects any
/// other suite in the ServerHello rather than negotiating then failing.
const QUIC_PACKET_SUITES: &[u16] = &[0x1301];

/// True if the client's TLS cipher-suites list (2-byte big-endian ids,
/// back to back) contains `want`.
fn cipher_suites_offer(client_suites: &[u8], want: u16) -> bool {
    let mut i = 0;
    while i + 1 < client_suites.len() {
        let cs = ((client_suites[i] as u16) << 8) | (client_suites[i + 1] as u16);
        if cs == want {
            return true;
        }
        i += 2;
    }
    false
}

unsafe fn pump_session(s: &mut QuicState, idx: usize) -> bool {
    // The packet read just before may have ended the connection, and a
    // handshake that ended goes no further.
    if s.conns[idx].phase != ConnPhase::Handshaking {
        return false;
    }
    // Handshake bytes a full driver could not take earlier go first.
    deliver_crypto(&mut s.conns[idx], EncLevel::Initial);
    deliver_crypto(&mut s.conns[idx], EncLevel::Handshake);
    let st = s.conns[idx].driver.hs_state;
    // First-contact attribution: the longest single handshake step since
    // boot, and which state it was, ride the `[quic] hb` beat (`fcs=`/`fcu=`).
    // The costliest step is a connection's first contact, which happens
    // before telemetry has attached, so a one-shot log of the offending
    // state is never seen off-board; keeping a running maximum and carrying
    // it on a recurring beat makes it readable whenever a capture attaches.
    let t0 = dev_micros(&*s.syscalls);
    let progressed = pump_session_inner(s, idx, st);
    let dt = dev_micros(&*s.syscalls).wrapping_sub(t0) as u32;
    if dt > s.fc_max_us {
        s.fc_max_us = dt;
        s.fc_max_state = st as u8;
    }
    progressed
}

unsafe fn pump_session_inner(s: &mut QuicState, idx: usize, st: HandshakeState) -> bool {
    match st {
        // Server states
        HandshakeState::RecvClientHello => pump_recv_client_hello(s, idx),
        HandshakeState::RecvSecondClientHello => pump_recv_client_hello(s, idx),
        HandshakeState::SendHelloRetryRequest => pump_send_hello_retry(s, idx),
        HandshakeState::SendServerHello => pump_send_server_hello(s, idx),
        HandshakeState::DeriveHandshakeKeys => pump_derive_handshake_keys(s, idx),
        HandshakeState::SendEncryptedExtensions => pump_send_encrypted_extensions(s, idx),
        HandshakeState::SendCertificateRequest => pump_send_certificate_request(s, idx),
        HandshakeState::SendCertificate => pump_send_certificate(s, idx),
        HandshakeState::SendCertificateVerify => pump_send_certificate_verify(s, idx),
        HandshakeState::SendFinished => pump_send_finished(s, idx),
        HandshakeState::RecvClientCert => pump_recv_client_cert(s, idx),
        HandshakeState::RecvClientCertVerify => pump_recv_client_cert_verify(s, idx),
        HandshakeState::RecvClientFinished => pump_recv_client_finished(s, idx),
        HandshakeState::DeriveAppKeys => pump_derive_app_keys(s, idx),
        // Client states
        HandshakeState::SendClientHello => pump_send_client_hello(s, idx),
        HandshakeState::RecvServerHello => pump_recv_server_hello(s, idx),
        HandshakeState::ClientDeriveHandshakeKeys => pump_derive_handshake_keys(s, idx),
        HandshakeState::RecvEncryptedExtensions => pump_recv_encrypted_extensions(s, idx),
        HandshakeState::RecvCertificate => pump_recv_certificate(s, idx),
        HandshakeState::RecvCertificateVerify => pump_recv_certificate_verify(s, idx),
        HandshakeState::VerifyChain | HandshakeState::VerifyPeerSignature => {
            pump_rsa_verify(s, idx)
        }
        HandshakeState::RecvFinished => pump_recv_server_finished(s, idx),
        HandshakeState::SendClientFinished => pump_send_client_finished(s, idx),
        HandshakeState::ClientDeriveAppKeys => pump_derive_app_keys(s, idx),
        HandshakeState::Complete => {
            note_peer_facts(s, idx);
            let conn = &mut s.conns[idx];
            if conn.is_server {
                // Only HANDSHAKE_DONE confirms the handshake to the client
                // (RFC 9001 §4.1.2).
                conn.pending_handshake_done = true;
            }
            conn.phase = ConnPhase::Established;
            let sys = &*s.syscalls;
            dev_log(
                sys,
                3,
                b"[quic] handshake complete".as_ptr(),
                b"[quic] handshake complete".len(),
            );
            true
        }
        HandshakeState::Error => {
            s.conns[idx].phase = ConnPhase::Errored;
            true
        }
        _ => false,
    }
}

/// Server ALPN selection (RFC 7301 §3.2): walk the module's configured
/// list (comma-separated tokens, server-preference order) and return the
/// first entry the client also offered. `cfg` is the raw `alpn` config
/// bytes; `offered` is the client's ALPN ProtocolNameList payload (the
/// inner list `ClientHelloInfo::alpn_protos` points at). Returns the
/// matched token (a sub-slice of `cfg`), or `None` on no overlap / empty
/// config — in which case no ALPN is negotiated.
fn select_alpn<'a>(cfg: &'a [u8], offered: &[u8]) -> Option<&'a [u8]> {
    for want in cfg.split(|&b| b == b',') {
        if want.is_empty() {
            continue;
        }
        for have in alpn_iter(offered) {
            if have == want {
                return Some(want);
            }
        }
    }
    None
}

/// Client ALPN validation (RFC 7301 §3.1): was `proto` (the protocol the
/// server selected in EncryptedExtensions) actually offered by us in the
/// ClientHello? `offered_cfg` is the raw `alpn` config (comma-separated
/// tokens). A server selection the client never offered MUST be rejected,
/// not adopted.
///
/// The tokens are opaque here — this compares byte strings against the
/// list WE sent, and holds no opinion about what any of them mean. An
/// empty config means the shared TLS layer wrote its own default offer, so
/// the question of what that offer contains is asked of the code that
/// wrote it rather than restated in this transport.
fn alpn_offered_contains(offered_cfg: &[u8], proto: &[u8]) -> bool {
    if offered_cfg.is_empty() {
        return tls_default_alpn_offers(proto);
    }
    offered_cfg
        .split(|&b| b == b',')
        .any(|t| !t.is_empty() && t == proto)
}

#[inline(never)]
unsafe fn pump_recv_client_hello(s: &mut QuicState, idx: usize) -> bool {
    let sys = &*s.syscalls;
    let driver = &mut s.conns[idx].driver;

    let (total, msg_type) = match driver.read_handshake_message() {
        Some(t) => t,
        None => return false,
    };
    // SAFETY: the message was placed in the driver's scratch by the read
    // above and is read before anything on this path writes the scratch.
    let msg: &[u8] = core::slice::from_raw_parts(driver.scratch.as_ptr(), total);
    if msg_type != HT_CLIENT_HELLO {
        driver.hs_state = HandshakeState::Error;
        return true;
    }
    let hs_data = &msg[..total];
    let ch = match parse_client_hello(&msg[4..total]) {
        Some(c) => c,
        None => {
            driver.hs_state = HandshakeState::Error;
            return true;
        }
    };
    // Detect resumption: client offered pre_shared_key + psk_dhe_ke.
    let mut psk_accepted = false;
    let mut accepted_psk: [u8; 48] = [0; 48];
    let mut accepted_psk_len: usize = 0;
    // A PSK offer is honoured whenever a sealing key can open the ticket;
    // it buys the one-round-trip resumption and nothing else. A server that
    // authenticates its clients (`verify_peer`) completes every handshake
    // in full instead: a resumed handshake carries no CertificateRequest
    // (RFC 8446 §4.3.2), so the client's identity would be the ticket's
    // word, and this server issues no ticket to begin with.
    if s.ticket_key[0] >= 0 && ch.psk_dhe_offered && s.verify_peer == 0 {
        if let Some(offer) = ch.pre_shared_key {
            // The first identity in OfferedPsks is the only one tried; its
            // binder is the first binder.
            let binders_off_in_body = offer.binders_off;
            let id_first = psk_identity_iter(offer.identities).next();
            let binder_first = psk_binder_iter(offer.binders).next();
            if let (Some((id_bytes, _age)), Some(client_binder)) = (id_first, binder_first) {
                let ticket_ok = id_bytes.len() >= 1 + 12 + 16
                    && id_bytes.len() <= MAX_TICKET_LEN
                    && (id_bytes[0] & 1) as usize == id_bytes[0] as usize;
                if ticket_ok {
                    let parity = id_bytes[0] as usize;
                    let key = s.ticket_key[parity];
                    let digest = ticket_digest(id_bytes);
                    let now_ms = dev_millis(sys);
                    // A ticket opens only under the key that sealed it and
                    // the replay scope it was minted in, so both must be
                    // in hand before there is anything to open.
                    let sealing = if key >= 0 {
                        replay_scope(&mut s.replay_scope, sys)
                    } else {
                        None
                    };
                    if ticket_claim_held(&s.ticket_seen, &digest, now_ms) {
                        // Single-use covers every resumption, not only the
                        // ones carrying early data: a ticket accepted
                        // twice also correlates two connections as one
                        // client. The refusal is metered by log and the
                        // handshake continues as a full one.
                        let msg = b"[quic] ticket replay rejected";
                        dev_log(sys, 2, msg.as_ptr(), msg.len());
                    } else if let Some(scope) = sealing {
                        let aad = ticket_aad(parity as u8, &scope);
                        let mut pt = [0u8; TICKET_PT_LEN];
                        let n = vault_open(sys, key, &aad, &id_bytes[1..], &mut pt);
                        if n == TICKET_PT_LEN {
                            let suite_id = u16::from_le_bytes([pt[0], pt[1]]);
                            let rms_len = pt[2] as usize;
                            let age_add = u32::from_le_bytes([pt[51], pt[52], pt[53], pt[54]]);
                            let _ = age_add;
                            let issue_ms = u64::from_le_bytes([
                                pt[55], pt[56], pt[57], pt[58], pt[59], pt[60], pt[61], pt[62],
                            ]);
                            let lifetime_s = u32::from_le_bytes([pt[63], pt[64], pt[65], pt[66]]);
                            // RFC 8446 §4.6.1 — ticket lifetime check.
                            // `issue_ms` is this instance's uptime
                            // reading, and the AAD has already established
                            // that the ticket was minted here, so the two
                            // readings are on one timeline.
                            let elapsed_ms = now_ms.saturating_sub(issue_ms);
                            let lifetime_ok = elapsed_ms <= (lifetime_s as u64) * 1000;
                            if lifetime_ok && rms_len <= 48 {
                                let nonce = &pt[67..75];
                                let suite = match CipherSuite::from_id(suite_id) {
                                    Some(c) => c,
                                    None => {
                                        driver.hs_state = HandshakeState::Error;
                                        return true;
                                    }
                                };
                                let hl = suite.hash_len();
                                if rms_len == hl {
                                    let ks = KeySchedule::new(suite);
                                    let mut psk = [0u8; 48];
                                    ks.ticket_psk(&pt[3..3 + hl], nonce, &mut psk[..hl]);
                                    // Recompute binder over partial-CH bytes
                                    // [0..binders_off_in_body+4 (HS hdr)].
                                    let partial_full_len = 4 + binders_off_in_body;
                                    let mut partial_t = Transcript::new(suite.hash_alg());
                                    partial_t.update(&hs_data[..partial_full_len]);
                                    let partial_hash = partial_t.current_hash();
                                    let mut ks2 = KeySchedule::new(suite);
                                    ks2.seed_psk(&psk[..hl]);
                                    let expected = ks2.psk_binder(&partial_hash[..hl]);
                                    if client_binder.len() == hl {
                                        let mut diff = 0u8;
                                        let mut k = 0;
                                        while k < hl {
                                            diff |= client_binder[k] ^ expected[k];
                                            k += 1;
                                        }
                                        // The claim is what makes the
                                        // acceptance single-use, so it is
                                        // taken first: an acceptance the
                                        // store could not record is an
                                        // acceptance with nothing behind
                                        // it. A full store refuses, and
                                        // the handshake completes in full
                                        // — slower, never unprotected.
                                        if diff == 0
                                            && ticket_claim(
                                                &mut s.ticket_seen[..],
                                                digest,
                                                issue_ms.saturating_add((lifetime_s as u64) * 1000),
                                                now_ms,
                                            )
                                        {
                                            psk_accepted = true;
                                            accepted_psk[..hl].copy_from_slice(&psk[..hl]);
                                            accepted_psk_len = hl;
                                        }
                                    }
                                }
                            }
                        }
                        let mut z = 0;
                        while z < pt.len() {
                            core::ptr::write_volatile(pt.as_mut_ptr().add(z), 0);
                            z += 1;
                        }
                    }
                }
            }
        }
    }
    if ch.supported_versions != Some(0x0304) {
        driver.hs_state = HandshakeState::Error;
        return true;
    }
    // RFC 9001 §8.2: a QUIC server MUST receive a transport_parameters
    // extension; the value's `initial_source_connection_id` MUST equal
    // the SCID the client placed in its first Initial header (which we
    // stashed as `peer_cid` during alloc_server_connection).
    let tp = match ch.transport_parameters {
        Some(t) => t,
        None => {
            driver.hs_state = HandshakeState::Error;
            return true;
        }
    };
    let peer_cid_len = s.conns[idx].peer_cid_len as usize;
    let mut peer_cid_buf = [0u8; MAX_CID_LEN];
    core::ptr::copy_nonoverlapping(
        s.conns[idx].peer_cid.as_ptr(),
        peer_cid_buf.as_mut_ptr(),
        peer_cid_len,
    );
    // RFC 9000 §18.2 / RFC 9221 §3: the client's flow-control, stream-count
    // and datagram limits bind what this server sends, and its idle timeout
    // folds into ours (the smaller is the connection's).
    s.conns[idx].idle_timeout_ms = u64::from(s.idle_timeout_ms);
    if !accept_peer_transport_params(
        &mut s.conns[idx],
        tp,
        &peer_cid_buf[..peer_cid_len],
        None,
        None,
    ) {
        return true;
    }
    let driver = &mut s.conns[idx].driver;
    // QUIC packet protection here is implemented for AES-128-GCM-SHA256
    // ONLY (keys.rs::secret_to_keys derives a 16-byte key under SHA256 and
    // wire.rs uses AesGcm::new_128 + AES header protection — there is no
    // ChaCha20/AES-256 packet-protection path). The shared
    // `select_cipher_suite` prefers ChaCha20 when the client offers it
    // (great for the TLS-over-TCP record layer, which does implement all
    // three), so using it here makes the ServerHello advertise a suite we
    // then can't actually encrypt with — the peer derives ChaCha keys and
    // every Handshake/1-RTT packet fails to decrypt. Pin AES-128-GCM, which
    // is mandatory-to-implement in TLS 1.3 (RFC 8446 §9.1) so every
    // compliant client offers it.
    driver.suite = if cipher_suites_offer(ch.cipher_suites, 0x1301) {
        CipherSuite::Aes128Gcm
    } else {
        driver.hs_state = HandshakeState::Error;
        return true;
    };
    if ch.session_id.len() <= 32 {
        core::ptr::copy_nonoverlapping(
            ch.session_id.as_ptr(),
            driver.peer_session_id.as_mut_ptr(),
            ch.session_id.len(),
        );
        driver.peer_session_id_len = ch.session_id.len() as u8;
    }
    if driver.transcript.is_none() {
        driver.transcript = Some(Transcript::new(driver.suite.hash_alg()));
    }
    match ch.key_share {
        Some((_, key_data)) if key_data.len() <= 65 => {
            core::ptr::copy_nonoverlapping(
                key_data.as_ptr(),
                driver.peer_key_share.as_mut_ptr(),
                key_data.len(),
            );
            driver.peer_key_share_len = key_data.len() as u8;
        }
        _ => {
            // RFC 8446 §4.1.4 HRR fallback (no P-256 share).
            if driver.hrr_sent {
                driver.hs_state = HandshakeState::Error;
                return true;
            }
            if let Some(ref mut t) = driver.transcript {
                t.update(hs_data);
            }
            driver.hs_state = HandshakeState::SendHelloRetryRequest;
            return true;
        }
    }
    if let Some(ref mut t) = driver.transcript {
        t.update(hs_data);
    }
    if dev_csprng_fill(sys, driver.server_random.as_mut_ptr(), 32) < 0 {
        driver.hs_state = HandshakeState::Error;
        return true;
    }
    driver.hs_state = HandshakeState::SendServerHello;
    // Stash PSK acceptance state on the conn so SendServerHello +
    // SendEncryptedExtensions + SendCertificate know whether to
    // emit the PSK-bearing variants. Also install 0-RTT keys if the
    // client offered early_data (so we can decrypt subsequent 0-RTT
    // packets).
    if psk_accepted {
        let conn = &mut s.conns[idx];
        conn.psk[..accepted_psk_len].copy_from_slice(&accepted_psk[..accepted_psk_len]);
        conn.psk_len = accepted_psk_len as u8;
        conn.psk_selected = true;
        // A resumed handshake completes in one round trip and carries no
        // early data: this transport never accepts `early_data`, so a
        // client's 0-RTT packets are refused (RFC 9001 §4.6.1).
        let _ = ch.early_data;
    }

    // ── ALPN selection (RFC 7301 §3.2) ─────────────────────────────
    // Placed after the PSK block so no `driver` borrow is live. When an
    // `alpn` list is configured, pick the server's first configured
    // token the client also offered and latch it on the connection; it
    // is echoed in EncryptedExtensions and reported to the application
    // on MSG_MUX_SESSION_OPENED as opaque bytes.
    //
    // The selection is a byte-string intersection and nothing more. This
    // module does not recognise any protocol token, so the selected
    // value changes no behaviour here — what runs on the session is the
    // application's decision, made from the token we hand it.
    let mut sel_buf = [0u8; MAX_ALPN];
    let mut sel_len = 0usize;
    // RFC 7301 §3.2, fail-closed: an EXPLICITLY configured ALPN list means
    // the application requires a negotiated protocol. The server MUST then
    // either select exactly one overlapping token or abort with a fatal
    // no_application_protocol alert. There is no silent fallback — that
    // would route the connection over a protocol neither side agreed on.
    // A client that omits the ALPN extension entirely is also rejected
    // (it cannot satisfy our requirement). With NO ALPN configured the
    // port is the transparent byte stream instead, and negotiation does
    // not apply.
    let mut alpn_fatal = false;
    if s.alpn_cfg_len > 0 {
        match ch.alpn_protos {
            Some(offered) => {
                let cfg = &s.alpn_cfg[..s.alpn_cfg_len];
                match select_alpn(cfg, offered) {
                    // A selected token is always a sub-slice of our own
                    // config, which validation caps at MAX_ALPN; the length
                    // guard is defensive (a non-fitting token fails closed).
                    Some(sel) if sel.len() <= MAX_ALPN => {
                        sel_len = sel.len();
                        sel_buf[..sel_len].copy_from_slice(sel);
                    }
                    _ => {
                        // No overlap (or malformed/oversize) → fail closed.
                        alpn_fatal = true;
                    }
                }
            }
            // Configured list but the client offered no ALPN at all.
            None => alpn_fatal = true,
        }
    }
    let conn = &mut s.conns[idx];
    if alpn_fatal {
        conn.driver.hs_state = HandshakeState::Error;
        let m = b"[quic] ALPN no overlap - no_application_protocol";
        dev_log(sys, 2, m.as_ptr(), m.len());
        return true;
    }
    conn.alpn_selected[..sel_len].copy_from_slice(&sel_buf[..sel_len]);
    conn.alpn_selected_len = sel_len as u8;
    true
}

#[inline(never)]
unsafe fn pump_send_hello_retry(s: &mut QuicState, idx: usize) -> bool {
    let driver = &mut s.conns[idx].driver;
    let sid_len = driver.peer_session_id_len as usize;
    let msg_len = build_hello_retry_request(
        &driver.peer_session_id[..sid_len],
        driver.suite,
        false,
        &[],
        true,
        &mut driver.scratch,
    );
    if let Some(ref mut t) = driver.transcript {
        let ch1_hash = t.current_hash();
        let hl = driver.suite.hash_len();
        *t = Transcript::new(driver.suite.hash_alg());
        let mut synthetic = [0u8; 4 + 48];
        synthetic[0] = 254;
        synthetic[3] = hl as u8;
        core::ptr::copy_nonoverlapping(ch1_hash.as_ptr(), synthetic.as_mut_ptr().add(4), hl);
        t.update(&synthetic[..4 + hl]);
        t.update(&driver.scratch[..msg_len]);
    }
    if !driver.write_scratch_message(msg_len) {
        return false;
    }
    driver.hrr_sent = true;
    driver.hs_state = HandshakeState::RecvSecondClientHello;
    true
}

#[inline(never)]
unsafe fn pump_send_server_hello(s: &mut QuicState, idx: usize) -> bool {
    let psk_selected = s.conns[idx].psk_selected;
    let driver = &mut s.conns[idx].driver;
    let msg_len = if psk_selected {
        build_server_hello_psk(
            &driver.server_random,
            &driver.peer_session_id[..driver.peer_session_id_len as usize],
            driver.suite,
            &driver.ecdh_public,
            0, /* selected_identity = first identity */
            &mut driver.scratch,
        )
    } else {
        {
            // QUIC completes P-256 only; it offers no X25519 share, so
            // the group here is fixed rather than negotiated.
            let mut share = [0u8; P256_SHARE_LEN];
            core::ptr::copy_nonoverlapping(
                driver.ecdh_public.as_ptr(),
                share.as_mut_ptr(),
                P256_SHARE_LEN,
            );
            build_server_hello(
                &driver.server_random,
                &driver.peer_session_id[..driver.peer_session_id_len as usize],
                false,
                driver.suite,
                GROUP_SECP256R1,
                &share,
                &mut driver.scratch,
            )
        }
    };
    if let Some(ref mut t) = driver.transcript {
        t.update(&driver.scratch[..msg_len]);
    }
    if !driver.write_scratch_message(msg_len) {
        return false;
    }
    driver.hs_state = HandshakeState::DeriveHandshakeKeys;
    true
}

unsafe fn pump_derive_handshake_keys(s: &mut QuicState, idx: usize) -> bool {
    // The P-256 agreement, its units while the step's meter allows; the job
    // wipes itself as it ends.
    let mut meter = s.step_meter;
    let conn = &mut s.conns[idx];
    {
        let driver = &mut conn.driver;
        if !driver.ecdh_state.is_active() {
            let peer = &driver.peer_key_share[..driver.peer_key_share_len as usize];
            driver.ecdh_state.begin(&driver.ecdh_private, peer);
        }
    }
    let step = conn.driver.ecdh_state.advance(&mut meter);
    s.step_meter = meter;
    let conn = &mut s.conns[idx];
    let shared = match step {
        EcdhStep::Pending => return false,
        EcdhStep::Done(v) => v,
        EcdhStep::Invalid => {
            conn.driver.hs_state = HandshakeState::Error;
            return true;
        }
    };
    let transcript_hash = match &conn.driver.transcript {
        Some(t) => t.current_hash(),
        None => {
            conn.driver.hs_state = HandshakeState::Error;
            return true;
        }
    };
    let hl = conn.driver.suite.hash_len();
    // RFC 8446 §7.1 — on a PSK-resumed handshake the early_secret
    // (and therefore the handshake_secret derivation chain) is seeded
    // by the PSK rather than zero IKM. We carry the seeded
    // key_schedule across pump_recv_client_hello → here on the server
    // path; on the client path pump_send_client_hello also seeds.
    let mut ks = if conn.psk_len > 0 {
        let mut k = KeySchedule::new(conn.driver.suite);
        let plen = conn.psk_len as usize;
        let mut psk_buf = [0u8; 48];
        psk_buf[..plen].copy_from_slice(&conn.psk[..plen]);
        k.seed_psk(&psk_buf[..plen]);
        k
    } else {
        KeySchedule::new(conn.driver.suite)
    };
    ks.derive_handshake_secrets(&shared, &transcript_hash[..hl]);
    conn.driver.key_schedule = Some(ks);

    // Install QUIC Handshake-level keys (key/iv/hp under "quic"
    // labels) — different label set than TLS-over-TCP's TrafficKeys.
    install_handshake_keys(conn);
    if conn.driver.in_len > 0 {
        // Bytes of the Initial level behind the hello: no message crosses a
        // key change (RFC 8446 §5.1).
        conn.fail(ERR_PROTOCOL_VIOLATION);
        return true;
    }

    if conn.is_server {
        conn.driver.hs_state = HandshakeState::SendEncryptedExtensions;
    } else {
        conn.driver.hs_state = HandshakeState::RecvEncryptedExtensions;
    }
    true
}

#[inline(never)]
unsafe fn pump_send_encrypted_extensions(s: &mut QuicState, idx: usize) -> bool {
    let mut tp = [0u8; TP_BUF_LEN];
    let scid_len = s.conns[idx].our_cid_len as usize;
    let mut scid_buf = [0u8; MAX_CID_LEN];
    core::ptr::copy_nonoverlapping(
        s.conns[idx].our_cid.as_ptr(),
        scid_buf.as_mut_ptr(),
        scid_len,
    );
    let orig_dcid_len = s.conns[idx].original_dcid_len as usize;
    let mut orig_buf = [0u8; MAX_CID_LEN];
    core::ptr::copy_nonoverlapping(
        s.conns[idx].original_dcid.as_ptr(),
        orig_buf.as_mut_ptr(),
        orig_dcid_len,
    );
    // RFC 9000 §7.3 — server MUST emit retry_source_connection_id when
    // a Retry was issued. Our `retry_source_cid` for the post-retry
    // connection equals `our_cid` (we keep the same SCID across Retry
    // and ServerHello), so a single byte buffer would suffice — but we
    // capture it explicitly so future divergence (e.g., per-flight
    // SCID rotation) doesn't silently confuse the client.
    let used_retry = s.conns[idx].used_retry;
    let rsc_len = s.conns[idx].retry_source_cid_len as usize;
    let mut rsc_buf = [0u8; MAX_CID_LEN];
    if used_retry {
        core::ptr::copy_nonoverlapping(
            s.conns[idx].retry_source_cid.as_ptr(),
            rsc_buf.as_mut_ptr(),
            rsc_len,
        );
    }
    let rsc_opt = if used_retry {
        Some(&rsc_buf[..rsc_len])
    } else {
        None
    };
    let reset_token = reset_token_for(s, &scid_buf[..scid_len]);
    let tp_len = build_transport_params_server(
        &scid_buf[..scid_len],
        &orig_buf[..orig_dcid_len],
        rsc_opt,
        s.disable_migration != 0,
        u64::from(s.idle_timeout_ms),
        advertised_max_ack_delay(s),
        &reset_token,
        &mut tp,
    );
    let psk_selected = s.conns[idx].psk_selected;
    let client_auth = s.verify_peer != 0;
    // Echo the negotiated ALPN (RFC 7301) back to the client in
    // EncryptedExtensions. Empty when no ALPN was negotiated → omitted
    // by the builder, preserving the pre-ALPN wire shape.
    let alpn_len = s.conns[idx].alpn_selected_len as usize;
    let mut alpn_buf = [0u8; MAX_ALPN];
    alpn_buf[..alpn_len].copy_from_slice(&s.conns[idx].alpn_selected[..alpn_len]);
    let driver = &mut s.conns[idx].driver;
    let msg_len =
        build_encrypted_extensions_ext(&mut driver.scratch, &alpn_buf[..alpn_len], &tp[..tp_len]);
    if let Some(ref mut t) = driver.transcript {
        t.update(&driver.scratch[..msg_len]);
    }
    if !driver.write_scratch_message(msg_len) {
        return false;
    }
    // RFC 8446 §4.4.2: PSK resumption skips Certificate +
    // CertificateVerify entirely. A server asking the client for its
    // certificate asks before presenting its own (§4.3.2).
    driver.hs_state = if psk_selected {
        HandshakeState::SendFinished
    } else if client_auth {
        HandshakeState::SendCertificateRequest
    } else {
        HandshakeState::SendCertificate
    };
    true
}

/// Server, `verify_peer`: ask the client for a certificate — an empty
/// request context and this endpoint's signature schemes.
#[inline(never)]
unsafe fn pump_send_certificate_request(s: &mut QuicState, idx: usize) -> bool {
    let driver = &mut s.conns[idx].driver;
    let msg_len = build_certificate_request(&mut driver.scratch);
    if let Some(ref mut t) = driver.transcript {
        t.update(&driver.scratch[..msg_len]);
    }
    if !driver.write_scratch_message(msg_len) {
        return false;
    }
    driver.hs_state = HandshakeState::SendCertificate;
    true
}

#[inline(never)]
unsafe fn pump_send_certificate(s: &mut QuicState, idx: usize) -> bool {
    let cert_len = if s.cert_len <= MAX_CERT_LEN {
        s.cert_len
    } else {
        0
    };
    let driver = &mut s.conns[idx].driver;
    // A client asked for a certificate it does not hold answers with an
    // empty Certificate and no CertificateVerify (RFC 8446 §4.4.2.4); the
    // server decides whether that is enough.
    if !driver.is_server && (cert_len == 0 || s.key_len == 0) {
        let msg = [HT_CERTIFICATE, 0, 0, 4, 0, 0, 0, 0];
        if let Some(ref mut t) = driver.transcript {
            t.update(&msg);
        }
        if !driver.write_handshake_message(&msg) {
            return false;
        }
        driver.hs_state = HandshakeState::SendClientFinished;
        return true;
    }
    let cert = core::slice::from_raw_parts(s.cert.as_ptr(), cert_len);
    let msg_len = build_certificate(cert, &mut driver.scratch);
    if let Some(ref mut t) = driver.transcript {
        t.update(&driver.scratch[..msg_len]);
    }
    if !driver.write_scratch_message(msg_len) {
        return false;
    }
    driver.hs_state = HandshakeState::SendCertificateVerify;
    true
}

/// Ladder bits per `module_step` for the handshake's P-256 scalar
/// multiplications, as a `u8` for the crypto API.
///
/// The param is a `u16` so 256 is expressible; the ladder takes a `u8`
/// where 0 means "the whole thing". Those meet at 256 → 0, which is the
/// only value that needs translating.
fn ladder_bits_per_step(s: &QuicState) -> u8 {
    if s.ecdh_bits_per_step >= 256 {
        0
    } else {
        s.ecdh_bits_per_step as u8
    }
}

/// The P-384 identity's CertificateVerify: `ecdsa_secp384r1_sha384` over
/// the verify content, the driver's metered signature (`Ecdsa384SignJob`)
/// run on the step's meter. The digest is taken when it begins.
#[inline(never)]
unsafe fn pump_send_certificate_verify_p384(s: &mut QuicState, idx: usize) -> bool {
    if !s.conns[idx].driver.ecdsa_sign_job384.is_active() {
        let driver = &mut s.conns[idx].driver;
        let hl = driver.suite.hash_len();
        let transcript_hash = match &driver.transcript {
            Some(t) => t.current_hash(),
            None => {
                driver.hs_state = HandshakeState::Error;
                return true;
            }
        };
        let context = cv_context(driver.is_server);
        let mut verify_content = [0u8; 200];
        let vc_len = build_verify_content(context, &transcript_hash[..hl], hl, &mut verify_content);
        let vc_hash = sha384(&verify_content[..vc_len]);
        let mut scalar = [0u8; 48];
        let n = identity_ec_scalar(&s.key[..s.key_len], &mut scalar);
        let started = n == 48
            && s.conns[idx]
                .driver
                .ecdsa_sign_job384
                .begin(&scalar, &vc_hash);
        zeroize(&mut scalar);
        if !started {
            s.conns[idx].driver.hs_state = HandshakeState::Error;
        }
        return true;
    }
    let mut meter = s.step_meter;
    let step = s.conns[idx].driver.ecdsa_sign_job384.advance(&mut meter);
    s.step_meter = meter;
    let raw_sig = match step {
        Sign384Step::Pending => return false,
        Sign384Step::Done(sig) => sig,
    };
    let driver = &mut s.conns[idx].driver;
    let (der_sig, der_len) = encode_der_signature384(&raw_sig);
    let msg_len = build_certificate_verify(
        SIG_ECDSA_SECP384R1_SHA384,
        &der_sig,
        der_len,
        &mut driver.scratch,
    );
    if let Some(ref mut t) = driver.transcript {
        t.update(&driver.scratch[..msg_len]);
    }
    if !driver.write_scratch_message(msg_len) {
        return false;
    }
    driver.hs_state = after_own_certificate_verify(driver.is_server);
    true
}

// The CertificateVerify context strings (RFC 8446 §4.4.3), by role.
fluxor_rt::name_table!(
    CV_CONTEXT = [
        b"TLS 1.3, client CertificateVerify",
        b"TLS 1.3, server CertificateVerify"
    ]
);

/// The CertificateVerify context for the role signing it (RFC 8446 §4.4.3).
fn cv_context(is_server: bool) -> &'static [u8] {
    CV_CONTEXT.get(if is_server { 1 } else { 0 })
}

/// After this side's CertificateVerify: its Finished, in the role's flow.
fn after_own_certificate_verify(is_server: bool) -> HandshakeState {
    if is_server {
        HandshakeState::SendFinished
    } else {
        HandshakeState::SendClientFinished
    }
}

/// The instructions this module's metered computations may spend in a
/// step: the target's budget in the deadline the guard enforces on it, at
/// the core's clock.
fn sign_meter(s: &QuicState) -> Meter {
    // SAFETY: the kernel's table, live for the instance.
    let deadline = unsafe { dev_step_deadline_us(&*s.syscalls) };
    Meter::for_call(0, deadline, s.sys_hz)
}

/// What a step may spend on its metered computations (verifications, the
/// P-256 agreement, a CertificateVerify signature), all of them together:
/// `sign_meter`'s budget; where no step profile prices the units (a host),
/// `ecdh_bits_per_step` below 256 paces it instead, one unit a step, as tls
/// does. Taken once a step into `step_meter`.
fn crypto_meter(s: &QuicState) -> Meter {
    let meter = sign_meter(s);
    if meter.is_unbounded() && ladder_bits_per_step(s) != 0 {
        Meter::instructions(0)
    } else {
        meter
    }
}

/// Whether a vault call that may spend the provider's share of this step
/// can be made now: only while no metered computation has run in the step,
/// which the call then takes the meter's place of. The caller that is
/// refused asks again next step.
fn claim_step_share(s: &mut QuicState) -> bool {
    if s.step_meter.started() {
        return false;
    }
    s.step_meter.exhaust();
    true
}

/// The P-256 identity scalar, from a bare 32-byte key or its DER.
unsafe fn identity_p256_key(s: &QuicState, out: &mut [u8; 32]) {
    if s.key_len == 32 {
        core::ptr::copy_nonoverlapping(s.key.as_ptr(), out.as_mut_ptr(), 32);
    } else if s.key_len > 32 {
        extract_ec_private_key(&s.key[..s.key_len], out);
    }
}

/// Emit CertificateVerify, its signature metered across as many steps as
/// the target's step budget calls for.
///
/// The digest is built once, when the signature starts; each call then runs
/// the job's units while `sign_meter` allows, and the message is emitted
/// once the signature is done. A P-384 identity signs on the same terms
/// with the driver's `Ecdsa384SignJob`.
///
/// Incremental because the non-incremental `ecdsa_sign` is a whole
/// constant-time scalar multiplication in a single step. On a host that is
/// a slow millisecond; on a bare-metal target the step guard terminates the
/// module for it, and the transport vanishes mid-handshake with no error
/// the peer can see.
#[inline(never)]
unsafe fn pump_send_certificate_verify(s: &mut QuicState, idx: usize) -> bool {
    {
        let mut scalar = [0u8; 48];
        let n = identity_ec_scalar(&s.key[..s.key_len], &mut scalar);
        zeroize(&mut scalar);
        if n == 48 {
            return pump_send_certificate_verify_p384(s, idx);
        }
    }

    // RFC 6979: the nonce is derived deterministically from the key and the
    // digest inside the job, so no CSPRNG draw is needed here, and a
    // deterministic nonce cannot be weakened by a poor entropy source at
    // exactly the wrong moment.
    if !s.conns[idx].cv_job.is_active() {
        let conn = &mut s.conns[idx];
        let hl = conn.driver.suite.hash_len();
        let transcript_hash = match &conn.driver.transcript {
            Some(t) => t.current_hash(),
            None => {
                conn.driver.hs_state = HandshakeState::Error;
                return true;
            }
        };
        let context = cv_context(conn.driver.is_server);
        let mut verify_content = [0u8; 200];
        let vc_len = build_verify_content(context, &transcript_hash[..hl], hl, &mut verify_content);
        conn.cv_digest = sha256(&verify_content[..vc_len]);
        conn.cv_job = SignJob::start();
    }

    let mut meter = s.step_meter;
    let mut priv_key = [0u8; 32];
    identity_p256_key(s, &mut priv_key);
    let conn = &mut s.conns[idx];
    let digest = conn.cv_digest;
    let step = conn.cv_job.advance(&priv_key, &digest, &mut meter);
    zeroize(&mut priv_key);
    s.step_meter = meter;
    let conn = &mut s.conns[idx];
    let raw_sig = match step {
        SignStep::Pending => return false,
        SignStep::Done(sig) => sig,
        SignStep::Invalid => {
            // The configured identity key is not a usable P-256 scalar
            // (absent, or outside [1, n-1]).
            conn.driver.hs_state = HandshakeState::Error;
            return true;
        }
    };
    let driver = &mut conn.driver;

    let (der_sig, der_len) = encode_der_signature(&raw_sig);
    let msg_len = build_certificate_verify(
        SIG_ECDSA_SECP256R1_SHA256,
        &der_sig,
        der_len,
        &mut driver.scratch,
    );
    if let Some(ref mut t) = driver.transcript {
        t.update(&driver.scratch[..msg_len]);
    }
    if !driver.write_scratch_message(msg_len) {
        return false;
    }
    driver.hs_state = after_own_certificate_verify(driver.is_server);
    true
}

#[inline(never)]
unsafe fn pump_send_finished(s: &mut QuicState, idx: usize) -> bool {
    let client_auth = s.verify_peer != 0 && !s.conns[idx].psk_selected;
    let driver = &mut s.conns[idx].driver;
    let hl = driver.suite.hash_len();
    let transcript_hash = match &driver.transcript {
        Some(t) => t.current_hash(),
        None => {
            driver.hs_state = HandshakeState::Error;
            return true;
        }
    };
    let ks = match &driver.key_schedule {
        Some(k) => k,
        None => {
            driver.hs_state = HandshakeState::Error;
            return true;
        }
    };
    let finished_key = ks.compute_finished(&ks.server_hs_secret);
    let verify_data = ks.finished_verify_data(&finished_key[..hl], &transcript_hash[..hl]);
    let msg_len = build_finished(&verify_data[..hl], hl, &mut driver.scratch);
    if let Some(ref mut t) = driver.transcript {
        t.update(&driver.scratch[..msg_len]);
    }
    if let Some(ref t) = driver.transcript {
        driver.server_finished_hash = t.current_hash();
    }
    if !driver.write_scratch_message(msg_len) {
        return false;
    }
    // A client that was asked for its certificate sends it, and the proof
    // of its key, before its Finished.
    driver.hs_state = if client_auth {
        HandshakeState::RecvClientCert
    } else {
        HandshakeState::RecvClientFinished
    };
    true
}

/// Server, `verify_peer`: the client's Certificate. Its chain is verified
/// to the trust anchors for client authentication (no name rule: a client
/// is identified by its issuer, not by a host it serves) and its key bound
/// for the CertificateVerify that follows. Under `verify_peer: 2` an empty
/// Certificate admits the client with no identity; under `1` it is refused.
#[inline(never)]
unsafe fn pump_recv_client_cert(s: &mut QuicState, idx: usize) -> bool {
    let trust_epoch = s.trust_epoch;
    let optional = s.verify_peer == VERIFY_PEER_OPTIONAL;
    // The anchor table is read through a raw pointer: the connection is
    // borrowed mutably below, and the table is a disjoint field of stable
    // module storage.
    let anchors = anchor_set(&*(s as *const QuicState));
    let sys_ptr = s.syscalls;
    let conn = &mut s.conns[idx];
    let (len, msg_type) = match conn.driver.read_handshake_message() {
        Some(t) => t,
        None => return false,
    };
    // SAFETY: the message was placed in the driver's scratch by the read
    // above and is read before anything on this path writes the scratch.
    let data: &[u8] = core::slice::from_raw_parts(conn.driver.scratch.as_ptr(), len);
    // RFC 8446 §4.4.2.4: the client MUST answer a CertificateRequest with
    // a Certificate; anything else, a Finished that skips it included, is a
    // protocol error.
    if msg_type != HT_CERTIFICATE {
        conn.driver.hs_state = HandshakeState::Error;
        return true;
    }
    if let Some(ref mut t) = conn.driver.transcript {
        t.update(&data[..len]);
    }
    let body = &data[4..len];
    if certificate_msg_is_empty(body) {
        if optional {
            conn.anonymous_peer = true;
            conn.driver.hs_state = HandshakeState::RecvClientFinished;
        } else {
            let sys = &*sys_ptr;
            let msg = b"[quic] client auth FAIL no certificate presented";
            dev_log(sys, 2, msg.as_ptr(), msg.len());
            conn.driver.hs_state = HandshakeState::Error;
        }
        return true;
    }
    let sys = &*sys_ptr;
    if anchors.is_empty() {
        let msg = b"[quic] client auth FAIL no trust anchor";
        dev_log(sys, 2, msg.as_ptr(), msg.len());
        conn.driver.hs_state = HandshakeState::Error;
        return true;
    }
    let mut deferred = core::mem::replace(&mut conn.driver.deferred_links, DeferredLinks::empty());
    let rc = verify_chain_with(
        body,
        &ChainPolicy {
            profile: PROFILE_CA_DNS,
            anchors,
            expected_dns: &[],
            expected_ip: &[],
            expected_uri: &[],
            allowed_suites: suite::IMPLEMENTED,
            now_unix_secs: 0,
            require_clock: false,
            require_eku: EKU_CLIENT_AUTH,
        },
        Some(&mut deferred),
    );
    // The anchors read from `trust` may be replaced while the links step; a
    // link then reads no key (`selected_anchor`).
    deferred.generation = trust_epoch;
    conn.driver.deferred_links = deferred;
    if rc != 0 {
        let msg = b"[quic] client auth FAIL chain";
        dev_log(sys, 2, msg.as_ptr(), msg.len());
        conn.driver.hs_state = HandshakeState::Error;
        return true;
    }
    let leaf_der = match parse_certificate_msg(body) {
        Some(d) => d,
        None => {
            conn.driver.hs_state = HandshakeState::Error;
            return true;
        }
    };
    if bind_peer_cert_key_core(&mut conn.driver, leaf_der) != CERT_OK {
        conn.driver.hs_state = HandshakeState::Error;
        return true;
    }
    // A chain whose RSA links were deferred is verified by the instance
    // job before the CertificateVerify is read; the message is held for it.
    if conn.driver.deferred_links.pending() {
        conn.driver.held_len = len as u16;
        conn.driver.rsa_job_active = 0;
        conn.driver.after_verify = HandshakeState::RecvClientCertVerify;
        conn.driver.verify_steps = 0;
        conn.driver.hs_state = HandshakeState::VerifyChain;
    } else {
        conn.driver.hs_state = HandshakeState::RecvClientCertVerify;
    }
    true
}

/// Server, `verify_peer`: the client's CertificateVerify, checked as a
/// client checks a server's; the core reads the role from the driver and
/// goes on to the client's Finished.
#[inline(never)]
unsafe fn pump_recv_client_cert_verify(s: &mut QuicState, idx: usize) -> bool {
    pump_recv_certificate_verify_core(&mut s.conns[idx].driver)
}

/// Whether the handshake message `msg` is a Finished carrying exactly the
/// `expected` verify data (RFC 8446 §4.4.4). The peer sets the message's
/// length, so one of any other is refused before it is compared.
pub fn finished_matches(msg: &[u8], expected: &[u8]) -> bool {
    let Some(fin) = msg.get(4..) else {
        return false;
    };
    if fin.len() != expected.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in fin.iter().zip(expected) {
        diff |= a ^ b;
    }
    diff == 0
}

#[inline(never)]
unsafe fn pump_recv_client_finished(s: &mut QuicState, idx: usize) -> bool {
    let driver = &mut s.conns[idx].driver;
    let (len, msg_type) = match driver.read_handshake_message() {
        Some(t) => t,
        None => return false,
    };
    // SAFETY: the message was placed in the driver's scratch by the read
    // above and is read before anything on this path writes the scratch.
    let data: &[u8] = core::slice::from_raw_parts(driver.scratch.as_ptr(), len);
    if msg_type != HT_FINISHED {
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
    let ks = match &driver.key_schedule {
        Some(k) => k,
        None => {
            driver.hs_state = HandshakeState::Error;
            return true;
        }
    };
    let finished_key = ks.compute_finished(&ks.client_hs_secret);
    let expected = ks.finished_verify_data(&finished_key[..hl], &transcript_hash[..hl]);
    if !finished_matches(data, &expected[..hl]) {
        driver.hs_state = HandshakeState::Error;
        return true;
    }
    if let Some(ref mut t) = driver.transcript {
        t.update(&data[..len]);
    }
    // Capture transcript hash through client Finished — RFC 8446
    // §4.6.1 RMS derivation reads this snapshot.
    if let Some(ref t) = driver.transcript {
        driver.client_finished_hash = t.current_hash();
    }
    driver.hs_state = HandshakeState::DeriveAppKeys;
    true
}

unsafe fn pump_derive_app_keys(s: &mut QuicState, idx: usize) -> bool {
    let conn = &mut s.conns[idx];
    let hl = conn.driver.suite.hash_len();
    let transcript_hash = conn.driver.server_finished_hash;
    if let Some(ref mut ks) = conn.driver.key_schedule {
        ks.derive_app_secrets(&transcript_hash[..hl]);
    }
    install_one_rtt_keys(conn);
    if conn.driver.in_len > 0 {
        // As at the handshake keys.
        conn.fail(ERR_PROTOCOL_VIOLATION);
        return true;
    }
    conn.driver.hs_state = HandshakeState::Complete;
    // Server-only: now that we have master_secret + the
    // client_finished_hash, derive RMS and queue a NewSessionTicket
    // for emission over 1-RTT (RFC 8446 §4.6.1). Resumption is offered
    // whenever a sealing key exists; whether 0-RTT early data is
    // admitted on it is `enable_0rtt`'s separate decision.
    let sealing = s.ticket_key[s.ticket_parity as usize] >= 0 && s.verify_peer == 0;
    if conn.is_server && sealing && !conn.session_ticket_handled {
        emit_new_session_ticket(s, idx);
        s.conns[idx].session_ticket_handled = true;
    }
    true
}

/// Server: build a NewSessionTicket message + write into the
/// handshake driver's `out_buf` so emit_crypto_packet picks it up
/// at OneRtt level. Also stores the (RMS, suite, age_add) in
/// the ticket — the session state, sealed — so any host holding the key
/// generation can validate a subsequent resumed CH.
unsafe fn emit_new_session_ticket(s: &mut QuicState, idx: usize) {
    let sys = &*s.syscalls;
    let hl = s.conns[idx].driver.suite.hash_len();
    let suite_id = s.conns[idx].driver.suite.id();
    // Derive resumption_master_secret from master_secret + client
    // Finished transcript hash.
    let mut rms = [0u8; 48];
    let cf_hash = s.conns[idx].driver.client_finished_hash;
    if let Some(ks) = s.conns[idx].driver.key_schedule.as_mut() {
        ks.derive_resumption_master(&cf_hash[..hl], &mut rms[..hl]);
        ks.wipe_master();
    } else {
        return;
    }
    // Resumption that cannot be sealed is not offered, and the handshake
    // stays a full one. That needs both a key and a replay scope: a
    // ticket outliving the store that records its use is a replay waiting
    // for the next restart.
    let parity = s.ticket_parity as usize;
    let key = s.ticket_key[parity];
    if key < 0 {
        return;
    }
    let Some(scope) = replay_scope(&mut s.replay_scope, sys) else {
        return;
    };
    // Random ticket_age_add + 8-byte nonce; with no entropy, no ticket.
    let mut age_add_buf = [0u8; 4];
    let mut nonce = [0u8; 8];
    if dev_csprng_fill(sys, age_add_buf.as_mut_ptr(), 4) < 0
        || dev_csprng_fill(sys, nonce.as_mut_ptr(), 8) < 0
    {
        return;
    }
    let age_add = ((age_add_buf[0] as u32) << 24)
        | ((age_add_buf[1] as u32) << 16)
        | ((age_add_buf[2] as u32) << 8)
        | (age_add_buf[3] as u32);
    let now_ms = dev_millis(sys);
    let lifetime_s: u32 = 7200;
    // The ticket IS the session state, sealed: suite, RMS, age_add, issue
    // time, lifetime and the nonce the PSK derives from. Nothing is kept
    // here; any host holding this key generation can open it.
    let mut pt = [0u8; TICKET_PT_LEN];
    pt[0..2].copy_from_slice(&suite_id.to_le_bytes());
    pt[2] = hl as u8;
    pt[3..3 + hl].copy_from_slice(&rms[..hl]);
    pt[51..55].copy_from_slice(&age_add.to_le_bytes());
    pt[55..63].copy_from_slice(&now_ms.to_le_bytes());
    pt[63..67].copy_from_slice(&lifetime_s.to_le_bytes());
    pt[67..75].copy_from_slice(&nonce);
    let aad = ticket_aad(parity as u8, &scope);
    let mut ticket_bytes = [0u8; MAX_TICKET_LEN];
    ticket_bytes[0] = parity as u8;
    let sealed = vault_seal(sys, key, &aad, &pt, &mut ticket_bytes[1..]);
    let mut i = 0;
    while i < pt.len() {
        core::ptr::write_volatile(pt.as_mut_ptr().add(i), 0);
        i += 1;
    }
    if sealed == 0 {
        return;
    }
    let ticket_len = 1 + sealed;
    let mut nst = [0u8; 256];
    let n = build_new_session_ticket(
        lifetime_s,
        age_add,
        &nonce,
        &ticket_bytes[..ticket_len],
        // max_early_data_size — advertised only when early data would be
        // admitted; a ticket without it still resumes in one round trip.
        if s.enable_0rtt != 0 { 4096 } else { 0 },
        &mut nst,
    );
    if n == 0 {
        return;
    }
    // Queue into the handshake driver's out_buf — drain_outbound
    // sends it as a CRYPTO frame at OneRtt level.
    let _ = s.conns[idx].driver.write_handshake_message(&nst[..n]);
}

// --------------------------- Client flow ---------------------------

#[inline(never)]
unsafe fn pump_send_client_hello(s: &mut QuicState, idx: usize) -> bool {
    let sys = &*s.syscalls;
    // Snapshot the configured ALPN list into a local before borrowing the
    // connection's driver, so the client offers its configured QUIC
    // protocols (e.g. `mqtt`,`h3`) in the ClientHello instead of the
    // TCP/HTTP `h2,http/1.1` default. Empty → builder keeps the default.
    let alpn_len = s.alpn_cfg_len.min(MAX_ALPN_CFG);
    let mut alpn_buf = [0u8; MAX_ALPN_CFG];
    alpn_buf[..alpn_len].copy_from_slice(&s.alpn_cfg[..alpn_len]);
    let alpn = &alpn_buf[..alpn_len];
    // Build transport_parameters first so we can pass it as an
    // extension to build_client_hello.
    let mut tp = [0u8; TP_BUF_LEN];
    let scid_len = s.conns[idx].our_cid_len as usize;
    let mut scid_buf = [0u8; MAX_CID_LEN];
    core::ptr::copy_nonoverlapping(
        s.conns[idx].our_cid.as_ptr(),
        scid_buf.as_mut_ptr(),
        scid_len,
    );
    s.conns[idx].idle_timeout_ms = u64::from(s.idle_timeout_ms);
    let tp_len = build_transport_params_client(
        &scid_buf[..scid_len],
        s.disable_migration != 0,
        u64::from(s.idle_timeout_ms),
        advertised_max_ack_delay(s),
        &mut tp,
    );

    let psk_len = s.conns[idx].psk_len as usize;
    let psk_id_len = s.conns[idx].psk_identity_len as usize;
    let resumption = psk_len > 0 && psk_id_len > 0;
    // The name the ClientHello carries (RFC 6066 §3): the override when
    // set, else the authority's name. A peer reached by address gets none.
    let mut sni_buf = [0u8; 64];
    let sni_len = expected_name(s, &mut sni_buf);
    let sni = &sni_buf[..sni_len];

    let mut random = [0u8; 32];
    let mut session_id = [0u8; 32];
    if dev_csprng_fill(sys, random.as_mut_ptr(), 32) < 0
        || dev_csprng_fill(sys, session_id.as_mut_ptr(), 32) < 0
    {
        s.conns[idx].driver.hs_state = HandshakeState::Error;
        return true;
    }

    if resumption {
        // Build CH carrying pre_shared_key + psk_key_exchange_modes and
        // no early_data: a resumption is one round trip, never 0-RTT.
        // Compute the binder over the partial-CH transcript (RFC 8446
        // §4.2.11.2).
        let mut psk_id_buf = [0u8; MAX_TICKET_LEN];
        psk_id_buf[..psk_id_len].copy_from_slice(&s.conns[idx].psk_identity[..psk_id_len]);
        let mut psk_buf = [0u8; 48];
        psk_buf[..psk_len].copy_from_slice(&s.conns[idx].psk[..psk_len]);
        let driver = &mut s.conns[idx].driver;
        driver.peer_session_id = session_id;
        driver.peer_session_id_len = 32;
        let suite = driver.suite;
        let hl = suite.hash_len();
        // First pass: build CH with binder placeholder zeros.
        let hello = ClientHelloOffer {
            random: &random,
            session_id: &session_id,
            dtls: false,
            cookie: &[],
            p256_share: &driver.ecdh_public,
            x25519_share: None,
            suites: QUIC_PACKET_SUITES,
            quic_tp: &tp[..tp_len],
            alpn,
            srtp_profiles: &[],
            sni,
            record_size_limit: 0,
            max_fragment_length: 0,
        };
        let psk = PskOffer {
            identity: &psk_id_buf[..psk_id_len],
            // obfuscated_age = (real_age + ticket_age_add) mod 2^32;
            // we send 0 since the loopback peer doesn't enforce.
            obfuscated_age: 0,
            binder_len: hl,
            early_data: false,
        };
        let (msg_len, binders_off_in_body, binder_off_in_body) =
            build_client_hello_psk(&hello, &psk, &mut driver.scratch);
        // Compute the partial-CH transcript hash. The binder covers
        // bytes [0..binders_off_in_body] of the CH body PLUS the
        // 4-byte handshake header. body_off in `driver.scratch`
        // accounts for the header.
        let partial_full_len = 4 + binders_off_in_body;
        let mut partial_t = Transcript::new(suite.hash_alg());
        partial_t.update(&driver.scratch[..partial_full_len]);
        let partial_hash = partial_t.current_hash();
        // Seed the early secret with the PSK + compute binder.
        let mut ks = KeySchedule::new(suite);
        ks.seed_psk(&psk_buf[..hl]);
        let binder = ks.psk_binder(&partial_hash[..hl]);
        // Patch the binder into the CH.
        psk_overwrite_binder(
            &mut driver.scratch[..msg_len],
            4 + binder_off_in_body,
            &binder[..hl],
        );
        // Derive client_early_traffic_secret over the FULL CH (which
        // includes the now-correct binder) — RFC 8446 §7.1 says
        // "c e traffic" uses ClientHello transcript hash.
        let mut full_t = Transcript::new(suite.hash_alg());
        full_t.update(&driver.scratch[..msg_len]);
        // Persist key_schedule on driver for later derivations.
        driver.transcript = Some(full_t);
        driver.key_schedule = Some(ks);
        if !driver.write_scratch_message(msg_len) {
            return false;
        }
        driver.hs_state = HandshakeState::RecvServerHello;
        return true;
    }
    let driver = &mut s.conns[idx].driver;
    driver.peer_session_id = session_id;
    driver.peer_session_id_len = 32;
    let hello = ClientHelloOffer {
        random: &random,
        session_id: &session_id,
        dtls: false,
        cookie: &[],
        p256_share: &driver.ecdh_public,
        x25519_share: None,
        suites: QUIC_PACKET_SUITES,
        quic_tp: &tp[..tp_len],
        alpn,
        srtp_profiles: &[],
        sni,
        record_size_limit: 0,
        max_fragment_length: 0,
    };
    let msg_len = build_client_hello(&hello, &mut driver.scratch);
    driver.transcript = Some(Transcript::for_offer(QUIC_PACKET_SUITES));
    if let Some(ref mut t) = driver.transcript {
        t.update(&driver.scratch[..msg_len]);
    }
    if !driver.write_scratch_message(msg_len) {
        return false;
    }
    driver.hs_state = HandshakeState::RecvServerHello;
    true
}

#[inline(never)]
unsafe fn pump_recv_server_hello(s: &mut QuicState, idx: usize) -> bool {
    let driver = &mut s.conns[idx].driver;
    let (total, msg_type) = match driver.read_handshake_message() {
        Some(t) => t,
        None => return false,
    };
    // SAFETY: the message was placed in the driver's scratch by the read
    // above and is read before anything on this path writes the scratch.
    let msg: &[u8] = core::slice::from_raw_parts(driver.scratch.as_ptr(), total);
    if msg_type != HT_SERVER_HELLO {
        driver.hs_state = HandshakeState::Error;
        return true;
    }
    let hs_data = &msg[..total];
    let sh = match parse_server_hello(&msg[4..total]) {
        Some(h) => h,
        None => {
            driver.hs_state = HandshakeState::Error;
            return true;
        }
    };
    if sh.supported_version != Some(0x0304) {
        driver.hs_state = HandshakeState::Error;
        return true;
    }
    if sh.random.len() == 32 && sh.random == HRR_RANDOM {
        driver.hs_state = HandshakeState::Error;
        return true;
    }
    // QUIC packet protection only implements AES-128-GCM-SHA256, so a
    // server that selected ChaCha20/AES-256 (even though it parses as a
    // known suite) must be rejected here — otherwise we'd "negotiate"
    // and then fail every Handshake/1-RTT packet en/decrypt. We only
    // offered 0x1301, so a compliant server can't reach this branch.
    if sh.cipher_suite != 0x1301 {
        driver.hs_state = HandshakeState::Error;
        return true;
    }
    driver.suite = match CipherSuite::from_id(sh.cipher_suite) {
        Some(cs) => cs,
        None => {
            driver.hs_state = HandshakeState::Error;
            return true;
        }
    };
    if let Some(ref mut t) = driver.transcript {
        t.set_alg(driver.suite.hash_alg());
    }
    match sh.key_share {
        Some((_, key_data)) if key_data.len() <= 65 => {
            core::ptr::copy_nonoverlapping(
                key_data.as_ptr(),
                driver.peer_key_share.as_mut_ptr(),
                key_data.len(),
            );
            driver.peer_key_share_len = key_data.len() as u8;
        }
        _ => {
            driver.hs_state = HandshakeState::Error;
            return true;
        }
    }
    if let Some(ref mut t) = driver.transcript {
        t.update(hs_data);
    }
    // Resumption: server confirmed our PSK by including a
    // pre_shared_key extension with the selected_identity (we always
    // offer index 0, so we accept any value here as "matched").
    if sh.psk_identity.is_some() && s.conns[idx].psk_len > 0 {
        s.conns[idx].psk_selected = true;
    } else if s.conns[idx].psk_len > 0 {
        // The server declined the offered ticket (RFC 8446 §4.2.11): the
        // handshake goes on in full, from the key schedule without a PSK.
        let conn = &mut s.conns[idx];
        let hl = conn.driver.suite.hash_len();
        if let Some(ref mut ks) = conn.driver.key_schedule {
            ks.seed_psk(&[0u8; 48][..hl]);
        }
    }
    let driver = &mut s.conns[idx].driver;
    driver.hs_state = HandshakeState::ClientDeriveHandshakeKeys;
    true
}

#[inline(never)]
unsafe fn pump_recv_encrypted_extensions(s: &mut QuicState, idx: usize) -> bool {
    // Snapshot the ALPN list we offered in our ClientHello so the
    // server's selection can be validated against it (RFC 7301 §3.1)
    // without re-borrowing `s` after `conn` is taken. Empty == the TLS
    // default offer (h2, http/1.1).
    let mut offered_cfg = [0u8; MAX_ALPN_CFG];
    let offered_cfg_len = s.alpn_cfg_len.min(MAX_ALPN_CFG);
    offered_cfg[..offered_cfg_len].copy_from_slice(&s.alpn_cfg[..offered_cfg_len]);
    let conn = &mut s.conns[idx];
    let (len, msg_type) = match conn.driver.read_handshake_message() {
        Some(t) => t,
        None => return false,
    };
    // SAFETY: the message was placed in the driver's scratch by the read
    // above and is read before anything on this path writes the scratch.
    let data: &[u8] = core::slice::from_raw_parts(conn.driver.scratch.as_ptr(), len);
    if msg_type != HT_ENCRYPTED_EXTENSIONS {
        conn.driver.hs_state = HandshakeState::Error;
        return true;
    }
    // Extract + validate the server's transport_parameters. RFC 9001
    // §8.2: a QUIC client MUST receive a transport_parameters
    // extension; its `initial_source_connection_id` MUST equal the
    // server's SCID from its first Initial (we stash that as
    // `peer_cid` during alloc_client_connection's reply processing —
    // for the client it ends up in `peer_cid` after we receive
    // ServerHello), and `original_destination_connection_id` MUST
    // equal the DCID we put in our first Initial (we stashed that
    // as `original_dcid`).
    let tp = match parse_encrypted_extensions_for_quic(&data[4..len]) {
        Some(t) => t,
        None => {
            conn.driver.hs_state = HandshakeState::Error;
            return true;
        }
    };
    let peer_cid_len = conn.peer_cid_len as usize;
    let orig_dcid_len = conn.original_dcid_len as usize;
    let mut peer_cid_buf = [0u8; MAX_CID_LEN];
    core::ptr::copy_nonoverlapping(
        conn.peer_cid.as_ptr(),
        peer_cid_buf.as_mut_ptr(),
        peer_cid_len,
    );
    let mut orig_buf = [0u8; MAX_CID_LEN];
    core::ptr::copy_nonoverlapping(
        conn.original_dcid.as_ptr(),
        orig_buf.as_mut_ptr(),
        orig_dcid_len,
    );
    // RFC 9000 §7.3: when the client used Retry, it MUST validate that
    // the server echoes back the Retry's SCID via `retry_source_cid`.
    let used_retry = conn.used_retry;
    let rsc_len = conn.retry_source_cid_len as usize;
    let mut rsc_buf = [0u8; MAX_CID_LEN];
    if used_retry {
        core::ptr::copy_nonoverlapping(
            conn.retry_source_cid.as_ptr(),
            rsc_buf.as_mut_ptr(),
            rsc_len,
        );
    }
    let rsc_opt = if used_retry {
        Some(&rsc_buf[..rsc_len])
    } else {
        None
    };
    // RFC 9000 §18.2 / RFC 9221 §3: capture the server's flow-control,
    // stream-count and datagram limits in one pass, and apply them
    // before any application stream can exist on this connection.
    if !accept_peer_transport_params(
        conn,
        tp,
        &peer_cid_buf[..peer_cid_len],
        Some(&orig_buf[..orig_dcid_len]),
        rsc_opt,
    ) {
        return true;
    }
    // RFC 7301: latch the server-negotiated ALPN verbatim, as opaque
    // bytes. It reaches the application on MSG_MUX_SESSION_OPENED; this
    // module never tests its value.
    if let Some(proto) = parse_encrypted_extensions_alpn(&data[4..len]) {
        // RFC 7301 §3.1: the client MUST fail the connection if the
        // server selects a protocol the client did not offer (or one
        // that doesn't fit our fixed store) — never silently adopt an
        // unrequested protocol.
        if proto.len() > MAX_ALPN || !alpn_offered_contains(&offered_cfg[..offered_cfg_len], proto)
        {
            conn.driver.hs_state = HandshakeState::Error;
            return true;
        }
        // Latch the negotiated protocol verbatim (never truncated).
        conn.alpn_selected[..proto.len()].copy_from_slice(proto);
        conn.alpn_selected_len = proto.len() as u8;
    } else if offered_cfg_len > 0 {
        // Fail-closed (RFC 7301 §3.1): we offered an EXPLICIT ALPN list, so
        // the server omitting the ALPN extension means it negotiated none
        // of our required protocols. Abort rather than silently fall back
        // to a non-negotiated protocol.
        conn.driver.hs_state = HandshakeState::Error;
        let m = b"[quic] server omitted ALPN despite our offer - abort";
        let sys = &*s.syscalls;
        dev_log(sys, 2, m.as_ptr(), m.len());
        return true;
    }
    if let Some(ref mut t) = conn.driver.transcript {
        t.update(&data[..len]);
    }
    // RFC 8446 §4.4.2 — resumed handshake skips Cert/CertVerify; the
    // next message we expect is server Finished.
    conn.driver.hs_state = if conn.psk_selected {
        HandshakeState::RecvFinished
    } else {
        HandshakeState::RecvCertificate
    };
    true
}

/// The peer's expected DNS name, copied into `out`: `verify_hostname`
/// when set, else the `authority`'s name. 0 for a peer reached by address
/// with no override — such a peer is verified by its iPAddress instead.
fn expected_name(s: &QuicState, out: &mut [u8; 64]) -> usize {
    let src: &[u8] = if s.verify_hostname_len > 0 {
        &s.verify_hostname[..s.verify_hostname_len]
    } else {
        &s.peer_name[..s.peer_name_len as usize]
    };
    let n = src.len().min(out.len());
    out[..n].copy_from_slice(&src[..n]);
    n
}

/// A client dialled by name learns the peer's address from the first
/// packet that authenticates; from then on its datagrams go to that
/// address rather than through the resolver.
fn learn_peer_address(conn: &mut QuicConnection) {
    if !conn.is_server && !conn.peer.has_address() && conn.recv_ip != [0; 16] {
        conn.peer.ip = conn.recv_ip;
        conn.peer.port = conn.recv_port;
    }
}

#[inline(never)]
unsafe fn pump_recv_certificate(s: &mut QuicState, idx: usize) -> bool {
    let trust_epoch = s.trust_epoch;
    // Capture the verify-peer config before borrowing the connection
    // mutably.
    let verify_peer = s.verify_peer != 0;
    // The anchor table is read through a raw pointer: the connection is
    // borrowed mutably below, and the table is a disjoint field of stable
    // module storage.
    let anchors = if verify_peer {
        anchor_set(&*(s as *const QuicState))
    } else {
        AnchorSet::empty()
    };
    // The identity the leaf must hold: a name (the override or the
    // authority's), else the authority's address as an iPAddress SAN.
    let mut host_buf = [0u8; 64];
    let host_len = if verify_peer {
        expected_name(s, &mut host_buf)
    } else {
        0
    };
    let expected_ip = s.peer_v4;
    let ip_len = if verify_peer && host_len == 0 && expected_ip != [0; 4] {
        4
    } else {
        0
    };
    let sys_ptr = s.syscalls;

    let conn = &mut s.conns[idx];
    let (len, msg_type) = match conn.driver.read_handshake_message() {
        Some(t) => t,
        None => return false,
    };
    // SAFETY: the message was placed in the driver's scratch by the read
    // above and is read before anything on this path writes the scratch.
    let data: &[u8] = core::slice::from_raw_parts(conn.driver.scratch.as_ptr(), len);
    // The server may ask for this side's certificate between its
    // EncryptedExtensions and its Certificate (RFC 8446 §4.3.2): noted, so
    // it is presented after the server's Finished, and folded into the
    // transcript; the Certificate is still to come.
    if msg_type == HT_CERTIFICATE_REQUEST && !conn.driver.client_cert_requested {
        if let Some(ref mut t) = conn.driver.transcript {
            t.update(&data[..len]);
        }
        conn.driver.client_cert_requested = true;
        return true;
    }
    if msg_type != HT_CERTIFICATE {
        conn.driver.hs_state = HandshakeState::Error;
        return true;
    }
    if let Some(ref mut t) = conn.driver.transcript {
        t.update(&data[..len]);
    }
    let body = &data[4..len];
    let leaf_der = match parse_certificate_msg(body) {
        Some(d) => d,
        None => {
            conn.driver.hs_state = HandshakeState::Error;
            return true;
        }
    };
    if bind_peer_cert_key_core(&mut conn.driver, leaf_der) != CERT_OK {
        conn.driver.hs_state = HandshakeState::Error;
        return true;
    }
    if verify_peer {
        let sys = &*sys_ptr;
        if anchors.is_empty() || (host_len == 0 && ip_len == 0) {
            // verify_peer requested but there is no trust anchor, or no
            // identity to require — fail closed rather than silently
            // skipping.
            let msg = b"[quic] cert chain FAIL no trust anchor / peer identity";
            dev_log(sys, 2, msg.as_ptr(), msg.len());
            conn.driver.hs_state = HandshakeState::Error;
            return true;
        }
        let mut deferred =
            core::mem::replace(&mut conn.driver.deferred_links, DeferredLinks::empty());
        let rc = verify_cert_chain_with(
            body,
            &anchors,
            &host_buf[..host_len],
            &expected_ip[..ip_len],
            Some(&mut deferred),
        );
        // The anchors read from `trust` may be replaced while the links
        // step; a link then reads no key (`selected_anchor`).
        deferred.generation = trust_epoch;
        conn.driver.deferred_links = deferred;
        if rc != 0 {
            let mut buf = [0u8; 48];
            let prefix = b"[quic] cert chain FAIL rc=";
            let mut p = 0;
            while p < prefix.len() {
                buf[p] = prefix[p];
                p += 1;
            }
            let mut rc_v = rc;
            let mut digits = [0u8; 10];
            let mut nd = 0;
            if rc_v == 0 {
                digits[nd] = b'0';
                nd += 1;
            } else {
                while rc_v > 0 && nd < digits.len() {
                    digits[nd] = b'0' + (rc_v % 10) as u8;
                    rc_v /= 10;
                    nd += 1;
                }
            }
            let mut k = nd;
            while k > 0 && p < buf.len() {
                k -= 1;
                buf[p] = digits[k];
                p += 1;
            }
            dev_log(sys, 2, buf.as_ptr(), p);
            conn.driver.hs_state = HandshakeState::Error;
            return true;
        }
        // The walk accepted the chain; any link it deferred is still to
        // be stepped, and the handshake is held below until it is.
        let msg = b"[quic] cert chain walk OK";
        dev_log(sys, 3, msg.as_ptr(), msg.len());
    }
    // A chain whose RSA links were deferred is verified by the instance
    // job before the CertificateVerify is read; the message is held for it.
    if conn.driver.deferred_links.pending() {
        conn.driver.held_len = len as u16;
        conn.driver.rsa_job_active = 0;
        conn.driver.after_verify = HandshakeState::RecvCertificateVerify;
        conn.driver.verify_steps = 0;
        conn.driver.hs_state = HandshakeState::VerifyChain;
    } else {
        conn.driver.hs_state = HandshakeState::RecvCertificateVerify;
    }
    true
}

/// Whether connection `holder` (an `rsa_owner` value) is still a live
/// handshake in `VerifyChain` or `VerifyPeerSignature`.
///
/// The instance has one verification job, so the connection holding it must
/// give it up when it stops verifying. One that errors, closes or is reset
/// mid-verification never reaches the pump's release, so its claim lapses
/// here instead; the next holder starts a job of its own, because a driver
/// reset clears `rsa_job_active`.
fn rsa_holder_verifying(s: &QuicState, holder: i32) -> bool {
    let Some(conn) = usize::try_from(holder).ok().and_then(|i| s.conns.get(i)) else {
        return false;
    };
    conn.phase == ConnPhase::Handshaking
        && matches!(
            conn.driver.hs_state,
            HandshakeState::VerifyChain | HandshakeState::VerifyPeerSignature
        )
}

/// Drive the instance job for a connection in `VerifyChain` or
/// `VerifyPeerSignature`.
unsafe fn pump_rsa_verify(s: &mut QuicState, idx: usize) -> bool {
    let owner = idx as i32;
    if s.rsa_owner >= 0 && s.rsa_owner != owner && rsa_holder_verifying(s, s.rsa_owner) {
        return false;
    }
    s.rsa_owner = owner;
    let rows = if s.rsa_rows_per_step == 0 {
        usize::MAX
    } else {
        s.rsa_rows_per_step as usize
    };
    let selected = selected_anchor(s, &s.conns[idx].driver.deferred_links);
    let anchor = core::slice::from_raw_parts(selected.as_ptr(), selected.len());
    let job: *mut RsaVerifyJob = &mut s.rsa_verify;
    let mut meter = s.step_meter;
    let outcome = rsa_verify_pump_core(
        &mut s.conns[idx].driver,
        core::slice::from_mut(&mut *job),
        anchor,
        rows,
        &mut meter,
    );
    s.step_meter = meter;
    match outcome {
        RsaPump::Progress => true,
        RsaPump::Done => {
            s.rsa_owner = -1;
            true
        }
        RsaPump::Failed => {
            s.rsa_owner = -1;
            let sys = &*s.syscalls;
            let msg = b"[quic] cert chain FAIL rsa signature";
            dev_log(sys, 2, msg.as_ptr(), msg.len());
            s.conns[idx].driver.hs_state = HandshakeState::Error;
            true
        }
    }
}

#[inline(never)]
unsafe fn pump_recv_certificate_verify(s: &mut QuicState, idx: usize) -> bool {
    pump_recv_certificate_verify_core(&mut s.conns[idx].driver)
}

#[inline(never)]
unsafe fn pump_recv_server_finished(s: &mut QuicState, idx: usize) -> bool {
    let driver = &mut s.conns[idx].driver;
    let (len, msg_type) = match driver.read_handshake_message() {
        Some(t) => t,
        None => return false,
    };
    // SAFETY: the message was placed in the driver's scratch by the read
    // above and is read before anything on this path writes the scratch.
    let data: &[u8] = core::slice::from_raw_parts(driver.scratch.as_ptr(), len);
    if msg_type != HT_FINISHED {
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
    let verified = match &driver.key_schedule {
        Some(ks) => {
            let finished_key = ks.compute_finished(&ks.server_hs_secret);
            let expected = ks.finished_verify_data(&finished_key[..hl], &transcript_hash[..hl]);
            finished_matches(data, &expected[..hl])
        }
        None => false,
    };
    if !verified {
        driver.hs_state = HandshakeState::Error;
        return true;
    }
    if let Some(ref mut t) = driver.transcript {
        t.update(&data[..len]);
    }
    if let Some(ref t) = driver.transcript {
        driver.server_finished_hash = t.current_hash();
    }
    // Asked for a certificate, this side presents it — or an empty one —
    // before its Finished.
    driver.hs_state = if driver.client_cert_requested {
        HandshakeState::SendCertificate
    } else {
        HandshakeState::SendClientFinished
    };
    true
}

// ---------------------------------------------------------------------
// Inbound drain — process one QUIC packet from the connection's
// staging buffer. Returns true on a successful packet processing.
// ---------------------------------------------------------------------

/// Whether connection `idx`'s inbound buffer may take a new datagram, whose
/// first byte is `first`: empty, or emptied now by reading what it holds.
///
/// A client's first data arrives right behind its Finished, often in one
/// step with it. So a handshake goes on here before a packet that waits for
/// its keys keeps anything out, within one budget for all the datagrams of a
/// step: `handshake_us` is what handshakes have taken of it since the first.
///
/// A packet parked for keys not yet installed keeps the buffer against
/// another that would wait as it does, and gives it up to a packet of an
/// earlier level. Those keys come from what an earlier level carries, so a
/// 1-RTT packet that kept out the client's Finished would wait for good.
unsafe fn inbound_free(s: &mut QuicState, idx: usize, first: u8, handshake_us: &mut u64) -> bool {
    while drain_inbound_one(s, idx) {}
    let conn = &s.conns[idx];
    if conn.phase == ConnPhase::Handshaking && conn.inbound_off < conn.inbound_len {
        let t_start = dev_micros(&*s.syscalls).wrapping_sub(*handshake_us);
        drive_handshake(s, idx, t_start);
        *handshake_us = dev_micros(&*s.syscalls).wrapping_sub(t_start);
    }
    let conn = &mut s.conns[idx];
    if conn.inbound_off >= conn.inbound_len {
        return true;
    }
    if packet_stage(first) < packet_stage(conn.inbound[conn.inbound_off]) {
        mark_inbound_consumed(conn);
        return true;
    }
    false
}

/// Where in the handshake the packet a header's first byte begins is sent:
/// each stage's keys come from the one before.
fn packet_stage(first: u8) -> u8 {
    if first & 0x80 == 0 {
        return 2;
    }
    match (first >> 4) & 0x03 {
        PKT_HANDSHAKE => 1,
        _ => 0,
    }
}

/// Drop the long-header packet at the read cursor and go on to what its
/// datagram carries behind it: true when there is more to read. A packet
/// whose header does not say how long it is takes the rest with it.
fn skip_long_packet(conn: &mut QuicConnection) -> bool {
    let at = conn.inbound_off;
    let end = conn.inbound_len;
    let len = conn.inbound.get(at..end).and_then(long_packet_len);
    match len {
        Some(n) if n > 0 && at + n < end => {
            conn.inbound_off = at + n;
            true
        }
        _ => {
            mark_inbound_consumed(conn);
            false
        }
    }
}

unsafe fn drain_inbound_one(s: &mut QuicState, idx: usize) -> bool {
    // Captured before the long-lived `conn` borrow so the post-auth
    // migration check below can consult it without re-borrowing `s`.
    let migration_enabled = s.disable_migration == 0;
    if s.conns[idx].phase == ConnPhase::Closed {
        // Closing (RFC 9000 §10.2.1): a late packet from the peer means it
        // has not seen the close, so it goes again, at most once a probe
        // timeout. Draining (§10.2.2): nothing is sent. Either way the
        // packet is not read.
        let now = dev_millis(&*s.syscalls);
        let conn = &s.conns[idx];
        let pto = u64::from(conn.pto_app()).max(1);
        let resend = conn.close_sent
            && !conn.close_received
            && now.saturating_sub(conn.close_resend_ms) >= pto;
        if resend {
            // One that finds `net_out` full is lost like any datagram: the
            // peer's next late packet draws it again.
            let code = s.conns[idx].close_code;
            let _ = emit_connection_close(s, idx, code, 0, &[]);
        }
        mark_inbound_consumed(&mut s.conns[idx]);
        return false;
    }
    let conn = &mut s.conns[idx];
    if conn.inbound_len == 0 || conn.inbound_off >= conn.inbound_len {
        return false;
    }
    let off = conn.inbound_off;
    let avail = conn.inbound_len - off;
    let first = conn.inbound[off];
    let is_long = first & 0x80 != 0;

    if is_long {
        if first & 0x40 == 0 {
            mark_inbound_consumed(conn);
            return false;
        }
        // Version check (RFC 9000 §17.2.1). A long header naming a version
        // this connection does not speak is unauthenticated: it changes
        // nothing on a connection that exists, whoever sent it (a Version
        // Negotiation packet for an unmatched Initial is answered
        // statelessly at admission). The one thing a client does with
        // one is read a Version Negotiation packet (version 0) before it
        // has processed any packet of the server's: a list without
        // version 1 means the server does not speak this build's QUIC and
        // the attempt ends, silently (RFC 9000 §6.2); a list with it, or a
        // packet after any authenticated one, is ignored.
        if avail < 5 {
            mark_inbound_consumed(conn);
            return false;
        }
        let version = ((conn.inbound[off + 1] as u32) << 24)
            | ((conn.inbound[off + 2] as u32) << 16)
            | ((conn.inbound[off + 3] as u32) << 8)
            | (conn.inbound[off + 4] as u32);
        if version != QUIC_V1 {
            if version == 0
                && !conn.is_server
                && conn.phase == ConnPhase::Handshaking
                && !conn.rx_authenticated
                && !vn_lists_v1(&conn.inbound[off..off + avail])
            {
                conn.phase = ConnPhase::Closed;
                let sys = &*s.syscalls;
                let m = b"[quic] the server offers no version this build speaks";
                dev_log(sys, 2, m.as_ptr(), m.len());
            }
            mark_inbound_consumed(&mut s.conns[idx]);
            return false;
        }
        let pkt_type = (s.conns[idx].inbound[off] >> 4) & 0x03;

        // Client side: a Retry packet (type=3) is fielded BEFORE we
        // attempt AEAD-decrypt — Retry has no AEAD, only a 16-byte
        // integrity tag covering a "Retry Pseudo-Packet".
        if pkt_type == PKT_RETRY {
            return handle_retry(s, idx, off, avail);
        }

        let level = match pkt_type {
            PKT_INITIAL => EncLevel::Initial,
            PKT_HANDSHAKE => EncLevel::Handshake,
            // 0-RTT: no early data is accepted, so no key opens it. What
            // the datagram carries behind it is read.
            _ => return skip_long_packet(&mut s.conns[idx]),
        };

        // For server: if this is the first Initial we've seen, we
        // need to install initial keys from the DCID the client put
        // in the packet. Peek the DCID without decrypting.
        if s.conns[idx].is_server && pkt_type == PKT_INITIAL && !s.conns[idx].initial.keys_set {
            // Decision: issue Retry, validate token, or proceed.
            let action = peek_initial_for_retry(s, idx, off, avail);
            match action {
                InitialAction::IssueRetry {
                    dcid,
                    scid,
                    scid_len,
                } => {
                    emit_retry(s, idx, &dcid, &scid[..usize::from(scid_len)]);
                    // Drop the slot — we don't keep state.
                    s.conns[idx].phase = ConnPhase::Idle;
                    mark_inbound_consumed(&mut s.conns[idx]);
                    return false;
                }
                InitialAction::Reject => {
                    s.conns[idx].phase = ConnPhase::Errored;
                    mark_inbound_consumed(&mut s.conns[idx]);
                    return false;
                }
                InitialAction::Proceed {
                    used_retry,
                    odcid_for_tp,
                    odcid_len_for_tp,
                    dcid_buf,
                    dcid_len,
                    scid_buf,
                    scid_len,
                } => {
                    let conn = &mut s.conns[idx];
                    if used_retry {
                        // Retry-bound second Initial. ODCID for TP is
                        // the value extracted from the validated token
                        // (= client's first-Initial DCID); our_cid is
                        // the DCID the client used here (= the SCID
                        // the server picked in the Retry packet). RSC
                        // == our_cid (we keep one SCID across Retry +
                        // ServerHello).
                        conn.used_retry = true;
                        // A valid Retry token proves the client's address
                        // (RFC 9000 §8.1).
                        conn.peer_validated = true;
                        conn.last_valid_peer = conn.peer;
                        conn.original_dcid[..odcid_len_for_tp]
                            .copy_from_slice(&odcid_for_tp[..odcid_len_for_tp]);
                        conn.original_dcid_len = odcid_len_for_tp as u8;
                        // Override the random our_cid set in
                        // alloc_server_connection with the DCID the
                        // client used in this Initial.
                        conn.our_cid[..dcid_len].copy_from_slice(&dcid_buf[..dcid_len]);
                        conn.our_cid_len = dcid_len as u8;
                        conn.retry_source_cid[..dcid_len].copy_from_slice(&dcid_buf[..dcid_len]);
                        conn.retry_source_cid_len = dcid_len as u8;
                    } else {
                        conn.original_dcid[..dcid_len].copy_from_slice(&dcid_buf[..dcid_len]);
                        conn.original_dcid_len = dcid_len as u8;
                    }
                    install_initial_keys(conn, &dcid_buf[..dcid_len]);
                    conn.peer_cid[..scid_len].copy_from_slice(&scid_buf[..scid_len]);
                    conn.peer_cid_len = scid_len as u8;
                }
            }
        }

        let conn = &mut s.conns[idx];

        let space = match level {
            EncLevel::Initial => &mut conn.initial,
            EncLevel::Handshake => &mut conn.handshake,
            _ => {
                mark_inbound_consumed(conn);
                return false;
            }
        };
        if space.discarded {
            // RFC 9001 §4.9: this space's keys are gone; its packets are
            // dropped unread, and those behind them read.
            return skip_long_packet(conn);
        }
        if !space.keys_set {
            // Keys for this level not yet installed — leave the bytes
            // in place so the next pump iteration (which may install
            // handshake keys) can retry.
            return false;
        }
        let read_keys = space.read_keys;
        let hp = space.read_keys.hp_aes;
        let largest_recv = space.largest_recv_pn;
        let mut pkt_copy = [0u8; QUIC_DGRAM_MAX];
        core::ptr::copy_nonoverlapping(
            conn.inbound.as_ptr().add(off),
            pkt_copy.as_mut_ptr(),
            avail,
        );
        let parsed = match parse_long_packet(&read_keys, &hp, largest_recv, &mut pkt_copy[..avail])
        {
            Some(p) => p,
            None => {
                // One packet that does not open says nothing of the next
                // (RFC 9000 §12.2).
                count_aead_failure(conn);
                return skip_long_packet(conn);
            }
        };
        // A packet number is used once (RFC 9000 §12.3): a copy of a
        // packet already received is dropped before its frames, and the
        // packets coalesced after it are read.
        if space.ack_tracker.discards(parsed.pn) {
            conn.rx_duplicates = conn.rx_duplicates.wrapping_add(1);
            conn.inbound_off += parsed.total_consumed;
            if conn.inbound_off >= conn.inbound_len {
                mark_inbound_consumed(conn);
            }
            return true;
        }
        // RFC 9000 §17.2: the reserved bits read zero once header
        // protection is off; anything else ends the connection.
        if pkt_copy[0] & 0x0C != 0 {
            conn.fail(ERR_PROTOCOL_VIOLATION);
            mark_inbound_consumed(conn);
            return false;
        }
        space.largest_recv_pn = if parsed.pn > space.largest_recv_pn {
            parsed.pn
        } else {
            space.largest_recv_pn
        };
        // Idle-timeout activity stamp (RFC 9000 §10.1).
        let now_ms = dev_millis(&*s.syscalls);
        conn.last_activity_ms = now_ms;
        conn.rx_authenticated = true;
        conn.eliciting_since_rx = false;
        conn.idle_first_deadline_ms = 0;
        learn_peer_address(conn);

        if !conn.is_server && pkt_type == PKT_INITIAL && parsed.scid_len > 0 {
            let scid_off = parsed.scid_off;
            let n = parsed.scid_len;
            core::ptr::copy_nonoverlapping(
                pkt_copy.as_ptr().add(scid_off),
                conn.peer_cid.as_mut_ptr(),
                n,
            );
            conn.peer_cid_len = n as u8;
        }

        let payload = &pkt_copy[parsed.payload_off..parsed.payload_off + parsed.payload_len];
        let now_ms = dev_millis(&*s.syscalls);
        // Migration is a 1-RTT concern only; the non-probing flag is
        // unused at Initial / Handshake level.
        let mut np_ignored = false;
        conn.rx_unaccepted = false;
        process_frames(conn, level, payload, now_ms, &mut np_ignored);
        let conn_eliciting = conn.rx_eliciting;
        // Acknowledged once processed, unless part of it could not be taken
        // (RFC 9000 §13.1).
        if !conn.rx_unaccepted {
            let space = match level {
                EncLevel::Initial => &mut conn.initial,
                _ => &mut conn.handshake,
            };
            // Owed at once only for an ack-eliciting packet (§13.2.1).
            space.ack_pending |= conn_eliciting;
            space.ack_tracker.record(parsed.pn, now_ms);
        }
        // A Handshake packet from the client proves it holds its address
        // (RFC 9000 §8.1), and ends the server's use of Initial keys (RFC
        // 9001 §4.9.1).
        if conn.is_server && matches!(level, EncLevel::Handshake) {
            conn.peer_validated = true;
            conn.last_valid_peer = conn.peer;
            conn.discard_space(EncLevel::Initial);
        }

        // Advance past this packet — coalesced peer per RFC 9000 §12.2
        // may follow with another packet in the same datagram.
        conn.inbound_off += parsed.total_consumed;
        if conn.inbound_off >= conn.inbound_len {
            mark_inbound_consumed(conn);
        }
        true
    } else {
        // 1-RTT short header — RFC 9000 §17.2: cannot be coalesced
        // (no length field), so it occupies the entire remaining
        // datagram tail.
        if first & 0x40 == 0 {
            mark_inbound_consumed(conn);
            return false;
        }
        // Read once the handshake is complete: before that there are no keys
        // for it, or no session yet to give what it brings to.
        if !conn.one_rtt.keys_set || conn.phase != ConnPhase::Established {
            return false;
        }
        // Turned away unread, as a loss the peer repairs by resending: a
        // strict receive horizon with no room for another number the
        // standby has not confirmed, or a quiesced connection whose bytes
        // belong to the flow's next owner. Either way the mirror stands.
        if recv_hold_full(conn) {
            mark_inbound_consumed(conn);
            s.cont_hold_dropped = s.cont_hold_dropped.wrapping_add(1);
            return false;
        }
        if conn.cont_quiesce == Quiesce::Stopped {
            mark_inbound_consumed(conn);
            s.cont_quiesce_dropped = s.cont_quiesce_dropped.wrapping_add(1);
            return false;
        }
        let dcid_len = conn.our_cid_len as usize;
        let largest_recv = conn.one_rtt.largest_recv_pn;
        let mut pkt_copy = [0u8; QUIC_DGRAM_MAX];
        core::ptr::copy_nonoverlapping(
            conn.inbound.as_ptr().add(off),
            pkt_copy.as_mut_ptr(),
            avail,
        );
        // RFC 9001 §6.2 — KEY_PHASE bit (0x04) is masked by header
        // protection. Try the current keys first; on AEAD failure
        // and a phase mismatch, retry with the next-phase keys
        // (which were pre-derived in install_one_rtt_keys).
        let read_keys = conn.one_rtt.read_keys;
        let hp = conn.one_rtt.read_keys.hp_aes;
        let mut decrypt_result = parse_one_rtt_packet(
            &read_keys,
            &hp,
            dcid_len,
            largest_recv,
            &mut pkt_copy[..avail],
        );
        let mut rotated = false;
        let mut from_prev = false;
        if decrypt_result.is_none() && conn.one_rtt.next_keys_ready {
            // Decrypt failed under the current keys; retry with the
            // pre-derived next-phase keys (RFC 9001 §6.1 key update).
            // parse_one_rtt_packet mutates the ciphertext in place,
            // so re-copy from `inbound` first.
            core::ptr::copy_nonoverlapping(
                conn.inbound.as_ptr().add(off),
                pkt_copy.as_mut_ptr(),
                avail,
            );
            let next_read_keys = conn.one_rtt.next_read_keys;
            let next_hp = conn.one_rtt.next_read_keys.hp_aes;
            decrypt_result = parse_one_rtt_packet(
                &next_read_keys,
                &next_hp,
                dcid_len,
                largest_recv,
                &mut pkt_copy[..avail],
            );
            if decrypt_result.is_some() {
                rotated = true;
            }
        }
        // RFC 9001 §6.5 — a packet of the previous phase still decrypts
        // under the retained old read keys: every one until the peer has
        // followed to the current phase, which it may not know of yet
        // (§6.1), and for the retention window after that a reordered one.
        // This is NOT a rotation.
        if decrypt_result.is_none() && conn.one_rtt.prev_read_valid {
            let followed = conn.phase_first_recv_pn != u64::MAX;
            let since = dev_millis(&*s.syscalls).saturating_sub(conn.one_rtt.prev_read_since_ms);
            if !followed || since <= KEY_UPDATE_RETENTION_MS {
                core::ptr::copy_nonoverlapping(
                    conn.inbound.as_ptr().add(off),
                    pkt_copy.as_mut_ptr(),
                    avail,
                );
                let prev_keys = conn.one_rtt.prev_read_keys;
                let prev_hp = conn.one_rtt.prev_read_keys.hp_aes;
                decrypt_result = parse_one_rtt_packet(
                    &prev_keys,
                    &prev_hp,
                    dcid_len,
                    largest_recv,
                    &mut pkt_copy[..avail],
                );
                from_prev = decrypt_result.is_some();
            } else {
                conn.one_rtt.prev_read_valid = false;
            }
        }
        let (body_off, body_len, pn) = match decrypt_result {
            Some(t) => t,
            None => {
                // RFC 9000 §10.3.1: a datagram that opens under no key and
                // ends in a token the peer gave is its stateless reset —
                // the peer has no state for this connection, so this
                // endpoint drains and sends nothing more.
                if avail >= STATELESS_RESET_MIN
                    && conn.is_peer_reset_token(&conn.inbound[off + avail - 16..off + avail])
                {
                    conn.phase = ConnPhase::Closed;
                    conn.close_received = true;
                    mark_inbound_consumed(conn);
                    let msg = b"[quic] stateless reset received";
                    dev_log(&*s.syscalls, 3, msg.as_ptr(), msg.len());
                    return false;
                }
                count_aead_failure(conn);
                mark_inbound_consumed(conn);
                return false;
            }
        };
        // A copy of a packet already received changes nothing: not the
        // key phase, the path, the idle timer or the frames (RFC 9000
        // §12.3).
        if conn.discards_one_rtt(pn) {
            conn.rx_duplicates = conn.rx_duplicates.wrapping_add(1);
            mark_inbound_consumed(conn);
            return true;
        }
        // RFC 9000 §17.3.1: the reserved bits read zero once header
        // protection is off; anything else ends the connection.
        if pkt_copy[0] & 0x18 != 0 {
            conn.fail(ERR_PROTOCOL_VIOLATION);
            mark_inbound_consumed(conn);
            return false;
        }
        // RFC 9001 §6.4: a packet of the retired phase numbered above one
        // already received in the current phase was sealed under keys its
        // sender had already left. §6.1: a further update before we have acknowledged
        // a packet of the current phase is one the peer may not make.
        if (from_prev && pn > conn.phase_first_recv_pn) || (rotated && !conn.peer_phase_acked) {
            conn.fail(ERR_KEY_UPDATE);
            mark_inbound_consumed(conn);
            return false;
        }
        learn_peer_address(conn);
        if rotated {
            // The local sender flips with the peer's (RFC 9001 §6.1).
            promote_key_phase(conn);
            conn.peer_phase_acked = false;
            let sys = &*s.syscalls;
            let msg = b"[quic] key update accepted";
            dev_log(sys, 4, msg.as_ptr(), msg.len());
            if conn.cont_mirror && mirror_key_phase(sys, s.cont_out, conn) == 0 {
                mirror_abandon(sys, s.cont_out, conn);
            }
        }
        if !from_prev {
            // The first packet of a phase, whichever side began it, says
            // that the peer has left the one before.
            if conn.phase_first_recv_pn == u64::MAX {
                conn.one_rtt.prev_read_since_ms = dev_millis(&*s.syscalls);
            }
            conn.phase_first_recv_pn = conn.phase_first_recv_pn.min(pn);
        }
        let highest = pn >= conn.one_rtt.largest_recv_pn;
        conn.one_rtt.largest_recv_pn = if pn > conn.one_rtt.largest_recv_pn {
            pn
        } else {
            conn.one_rtt.largest_recv_pn
        };
        // Server: receipt of an ack-eliciting 1-RTT packet confirms
        // the handshake (RFC 9001 §4.1.2).
        if conn.is_server {
            conn.handshake_confirmed = true;
        }
        let payload = &pkt_copy[body_off..body_off + body_len];
        let now_ms = dev_millis(&*s.syscalls);
        // Idle-timeout activity stamp, as for a long-header packet: an
        // authenticated 1-RTT packet restarts the timer (RFC 9000 §10.1),
        // and the next ack-eliciting send may restart it again.
        conn.last_activity_ms = now_ms;
        conn.rx_authenticated = true;
        conn.eliciting_since_rx = false;
        conn.idle_first_deadline_ms = 0;
        let mut non_probing = false;
        process_one_rtt_payload(
            &*s.syscalls,
            s.cont_out,
            conn,
            pn,
            payload,
            now_ms,
            &mut non_probing,
        );
        arm_migration_if_new_path(conn, &*s.syscalls, migration_enabled, non_probing, highest);
        mark_inbound_consumed(conn);
        mux_deliver_datagrams(s, idx);
        true
    }
}

/// Process a 1-RTT packet's frames, then acknowledge it — unless part of
/// it could not be taken (RFC 9000 §13.1: a packet is acknowledged only
/// once everything in it is processed, so the peer sends what was not
/// taken again), or the mirror holds the acknowledgement until the standby
/// has confirmed the number.
pub(crate) unsafe fn process_one_rtt_payload(
    sys: &SyscallTable,
    cont_out: i32,
    conn: &mut QuicConnection,
    pn: u64,
    payload: &[u8],
    now_ms: u64,
    non_probing: &mut bool,
) {
    if conn.discards_one_rtt(pn) {
        conn.rx_duplicates = conn.rx_duplicates.wrapping_add(1);
        return;
    }
    conn.rx_unaccepted = false;
    process_frames(conn, EncLevel::OneRtt, payload, now_ms, non_probing);
    if !conn.rx_unaccepted && !on_one_rtt_received(sys, cont_out, conn, pn) {
        // Owed at once only for an ack-eliciting packet (RFC 9000 §13.2.1).
        conn.one_rtt.ack_pending |= conn.rx_eliciting;
        conn.one_rtt.ack_tracker.record(pn, now_ms);
    }
}

/// RFC 9000 §9 connection migration, decided ONLY after a 1-RTT packet
/// has been AEAD-authenticated AND parsed, and ONLY for a NON-probing
/// packet (§9.1) that is the highest-numbered received (§9.3), so a
/// reordered packet from an old address cannot pull the connection back.
///
/// The source (`recv_*`, recorded at ingest) differing from `peer` means
/// the peer has migrated there. Sending moves to the new address at once
/// (§9.3) — bounded by three times what it has sent until it answers a
/// PATH_CHALLENGE (§8, §9.3.1) — and the previously active path is
/// challenged too, so a forwarded copy cannot move the connection
/// unnoticed (§9.3.3). A packet from the last validated address while a
/// new one is still unproven returns there without validation (§9.3). A
/// peer that moved onto our spare connection ID is answered on a spare of
/// its own (§9.5).
///
/// Arming pre-auth would let a spoofed packet bearing a known DCID
/// redirect traffic; arming on a probing-only packet would let path
/// probes themselves drive migration.
pub(crate) unsafe fn arm_migration_if_new_path(
    conn: &mut QuicConnection,
    sys: &SyscallTable,
    migration_enabled: bool,
    non_probing: bool,
    highest: bool,
) {
    if !(migration_enabled && non_probing && conn.handshake_confirmed && highest) {
        return;
    }
    let from = PeerAddr {
        ip: conn.recv_ip,
        port: conn.recv_port,
    };
    if conn.peer.matches(&from.ip, from.port) {
        return;
    }
    if !conn.peer_validated && conn.last_valid_peer.matches(&from.ip, from.port) {
        conn.peer = from;
        conn.peer_validated = true;
        conn.path_validating = false;
        conn.path_challenge_tx_pending = false;
        return;
    }
    // Both paths' challenges come from the CSPRNG before anything moves: a
    // challenge an off-path attacker could predict would let it answer for
    // an address it does not hold (RFC 9000 §8.2.1). With no entropy the
    // connection stays where it is; the peer's next packet asks again.
    let mut challenge = [0u8; 8];
    let mut old_challenge = [0u8; 8];
    if dev_csprng_fill(sys, challenge.as_mut_ptr(), 8) < 0
        || dev_csprng_fill(sys, old_challenge.as_mut_ptr(), 8) < 0
    {
        return;
    }
    if conn.peer_validated {
        conn.last_valid_peer = conn.peer;
    }
    conn.path_reset_rtt = conn.last_valid_peer.ip != from.ip;
    conn.path_first_pn = conn.one_rtt.next_send_pn;
    conn.peer = from;
    conn.peer_validated = false;
    conn.amp_rx = conn.recv_len as u64;
    conn.amp_tx = 0;

    let now = dev_millis(sys);
    conn.cand_ip = from.ip;
    conn.cand_port = from.port;
    conn.path_challenge_data = challenge;
    conn.path_validating = true;
    conn.path_validate_ms = now;
    conn.path_challenge_tx_ms = 0;
    conn.path_challenge_tx_pending = true;

    if conn.old_path_cid_retire {
        // A previous move's old path is still being probed: that ends now.
        conn.finish_old_path();
    }
    conn.old_path = conn.last_valid_peer;
    conn.old_path_challenge_data = old_challenge;
    conn.old_path_validating = true;
    conn.old_path_challenge_tx_pending = true;

    if conn.recv_dcid_seq != conn.peer_dcid_seq {
        conn.peer_dcid_seq = conn.recv_dcid_seq;
        conn.rotate_peer_cid();
    }
}

fn mark_inbound_consumed(conn: &mut QuicConnection) {
    conn.inbound_len = 0;
    conn.inbound_off = 0;
}

// ---------------------------------------------------------------------
// Retry plumbing (RFC 9000 §17.2.5 + §8.1.2 + RFC 9001 §5.8).
// ---------------------------------------------------------------------

enum InitialAction {
    IssueRetry {
        dcid: [u8; MAX_CID_LEN],
        scid: [u8; MAX_CID_LEN],
        scid_len: u8,
    },
    Reject,
    Proceed {
        used_retry: bool,
        odcid_for_tp: [u8; MAX_CID_LEN],
        odcid_len_for_tp: usize,
        dcid_buf: [u8; MAX_CID_LEN],
        dcid_len: usize,
        scid_buf: [u8; MAX_CID_LEN],
        scid_len: usize,
    },
}

/// Server: peek into a freshly-arrived Initial header to determine
/// whether to issue a Retry, validate a Retry token, or proceed
/// directly. Does not decrypt; only reads cleartext header fields.
unsafe fn peek_initial_for_retry(
    s: &mut QuicState,
    idx: usize,
    off: usize,
    avail: usize,
) -> InitialAction {
    if avail < 7 {
        return InitialAction::Reject;
    }
    let inb = &s.conns[idx].inbound;
    let dcid_len = inb[off + 5] as usize;
    if 6 + dcid_len + 1 > avail || dcid_len > MAX_CID_LEN {
        return InitialAction::Reject;
    }
    let mut dcid_buf = [0u8; MAX_CID_LEN];
    core::ptr::copy_nonoverlapping(inb.as_ptr().add(off + 6), dcid_buf.as_mut_ptr(), dcid_len);
    let scid_len_off = 6 + dcid_len;
    let scid_len = inb[off + scid_len_off] as usize;
    if scid_len_off + 1 + scid_len > avail || scid_len > MAX_CID_LEN {
        return InitialAction::Reject;
    }
    let mut scid_buf = [0u8; MAX_CID_LEN];
    core::ptr::copy_nonoverlapping(
        inb.as_ptr().add(off + scid_len_off + 1),
        scid_buf.as_mut_ptr(),
        scid_len,
    );

    let mut p = scid_len_off + 1 + scid_len;
    if p >= avail {
        return InitialAction::Reject;
    }
    // Token-length varint.
    let after = &inb[off + p..off + avail];
    let (token_len_v, n_tlen) = match varint_decode(after.as_ptr(), after.len()) {
        Some(t) => t,
        None => return InitialAction::Reject,
    };
    p += n_tlen;
    let token_len = token_len_v as usize;
    if p + token_len > avail {
        return InitialAction::Reject;
    }
    let mut token_buf = [0u8; MAX_RETRY_TOKEN_LEN];
    if token_len > 0 && token_len <= MAX_RETRY_TOKEN_LEN {
        core::ptr::copy_nonoverlapping(
            inb.as_ptr().add(off + p),
            token_buf.as_mut_ptr(),
            token_len,
        );
    }

    if s.require_retry != 0 {
        if token_len == 0 {
            // Issue a Retry (server picks a fresh SCID for the Retry).
            // The Retry's SCID becomes the client's new DCID; we use
            // it as our_cid post-retry too. It is the id the whole
            // post-Retry connection is addressed by, so it is minted as
            // every other server CID is — routable under
            // `cid_route_key` — and declined rather than emitted zero
            // without entropy.
            let mut new_scid = [0u8; MAX_CID_LEN];
            let new_len = mint_server_cid(s, &mut new_scid);
            if new_len == 0 {
                s.rng_cid_fail = s.rng_cid_fail.wrapping_add(1);
                return InitialAction::Reject;
            }
            return InitialAction::IssueRetry {
                dcid: scid_buf,
                scid: new_scid,
                scid_len: new_len,
            };
        }
        // Validate token.
        if token_len > MAX_RETRY_TOKEN_LEN {
            return InitialAction::Reject;
        }
        let peer_ip = s.conns[idx].peer.ip;
        let peer_port = s.conns[idx].peer.port;
        let mut odcid_buf = [0u8; MAX_CID_LEN];
        let odcid_len = match validate_retry_token(
            s,
            &token_buf[..token_len],
            &peer_ip,
            peer_port,
            &mut odcid_buf,
        ) {
            Some(n) => n,
            None => return InitialAction::Reject,
        };
        return InitialAction::Proceed {
            used_retry: true,
            odcid_for_tp: odcid_buf,
            odcid_len_for_tp: odcid_len,
            dcid_buf,
            dcid_len,
            scid_buf,
            scid_len,
        };
    }

    InitialAction::Proceed {
        used_retry: false,
        odcid_for_tp: [0u8; MAX_CID_LEN],
        odcid_len_for_tp: 0,
        dcid_buf,
        dcid_len,
        scid_buf,
        scid_len,
    }
}

/// Server: build + send a Retry packet. `client_first_scid` was the
/// SCID in the client's first Initial — becomes our DCID. `new_scid`
/// is the SCID we want the client to use as DCID for the next Initial.
unsafe fn emit_retry(
    s: &mut QuicState,
    idx: usize,
    client_first_scid: &[u8; MAX_CID_LEN],
    new_scid: &[u8],
) {
    let off = s.conns[idx].inbound_off;
    let inb = &s.conns[idx].inbound;
    if off + 7 > s.conns[idx].inbound_len {
        return;
    }
    let dcid_len = inb[off + 5] as usize;
    let mut odcid = [0u8; MAX_CID_LEN];
    if dcid_len > MAX_CID_LEN {
        return;
    }
    core::ptr::copy_nonoverlapping(inb.as_ptr().add(off + 6), odcid.as_mut_ptr(), dcid_len);
    let scid_len_off = 6 + dcid_len;
    let scid_len = inb[off + scid_len_off] as usize;
    if scid_len > MAX_CID_LEN {
        return;
    }
    let _ = client_first_scid; // already captured above

    // Build retry token.
    let mut token = [0u8; MAX_RETRY_TOKEN_LEN];
    let peer_ip = s.conns[idx].peer.ip;
    let peer_port = s.conns[idx].peer.port;
    let token_len = build_retry_token(s, &peer_ip, peer_port, &odcid[..dcid_len], &mut token);
    if token_len == 0 {
        return;
    }

    let mut pkt = [0u8; QUIC_DGRAM_MAX];
    let n = build_retry_packet(
        &odcid[..dcid_len],
        // DCID of Retry = peer's SCID.
        &s.conns[idx].inbound[off + scid_len_off + 1..off + scid_len_off + 1 + scid_len],
        new_scid,
        &token[..token_len],
        &mut pkt,
    );
    if n == 0 {
        return;
    }
    let sys = &*s.syscalls;
    let peer = s.conns[idx].peer;
    let _ = send_datagram(
        sys,
        s.net_out,
        &s.endpoint,
        // A server answers the address the packet came from.
        &[],
        &peer,
        &pkt[..n],
        &mut s.net_scratch,
    );
    dev_log(
        sys,
        3,
        b"[quic] retry sent".as_ptr(),
        b"[quic] retry sent".len(),
    );
}

/// Client: handle a freshly-arrived Retry packet. Validates the
/// integrity tag against the original DCID, captures the new SCID +
/// token, re-derives Initial keys, resets handshake driver / Initial
/// space, and re-emits the ClientHello with the token included in the
/// next Initial header.
unsafe fn handle_retry(s: &mut QuicState, idx: usize, off: usize, avail: usize) -> bool {
    if s.conns[idx].is_server {
        // Servers never accept Retry packets.
        mark_inbound_consumed(&mut s.conns[idx]);
        return false;
    }
    if s.conns[idx].used_retry
        || s.conns[idx].rx_authenticated
        || s.conns[idx].phase != ConnPhase::Handshaking
    {
        // RFC 9000 §17.2.5 — one Retry per connection, and none once a
        // packet of the server's has been processed: a Retry is
        // unauthenticated, so after that point it changes nothing.
        mark_inbound_consumed(&mut s.conns[idx]);
        return false;
    }
    let mut pkt = [0u8; QUIC_DGRAM_MAX];
    let n = if avail < QUIC_DGRAM_MAX {
        avail
    } else {
        QUIC_DGRAM_MAX
    };
    core::ptr::copy_nonoverlapping(s.conns[idx].inbound.as_ptr().add(off), pkt.as_mut_ptr(), n);
    let odcid_len = s.conns[idx].original_dcid_len as usize;
    let mut odcid_buf = [0u8; MAX_CID_LEN];
    core::ptr::copy_nonoverlapping(
        s.conns[idx].original_dcid.as_ptr(),
        odcid_buf.as_mut_ptr(),
        odcid_len,
    );
    let parsed = match parse_retry_packet(&pkt[..n], &odcid_buf[..odcid_len]) {
        Some(p) => p,
        None => {
            // Integrity tag failure: drop.
            mark_inbound_consumed(&mut s.conns[idx]);
            return false;
        }
    };
    if parsed.token_len > MAX_RETRY_TOKEN_LEN || parsed.scid_len > MAX_CID_LEN {
        mark_inbound_consumed(&mut s.conns[idx]);
        return false;
    }
    // Capture token + retry_source_cid.
    let conn = &mut s.conns[idx];
    conn.retry_token[..parsed.token_len]
        .copy_from_slice(&pkt[parsed.token_off..parsed.token_off + parsed.token_len]);
    conn.retry_token_len = parsed.token_len;
    conn.retry_source_cid[..parsed.scid_len]
        .copy_from_slice(&pkt[parsed.scid_off..parsed.scid_off + parsed.scid_len]);
    conn.retry_source_cid_len = parsed.scid_len as u8;
    conn.used_retry = true;

    // New peer_cid (= DCID we'll use in next Initial) = Retry's SCID.
    conn.peer_cid[..parsed.scid_len]
        .copy_from_slice(&pkt[parsed.scid_off..parsed.scid_off + parsed.scid_len]);
    conn.peer_cid_len = parsed.scid_len as u8;

    // Re-derive Initial keys from the new DCID.
    let mut new_dcid = [0u8; MAX_CID_LEN];
    new_dcid[..parsed.scid_len]
        .copy_from_slice(&pkt[parsed.scid_off..parsed.scid_off + parsed.scid_len]);
    install_initial_keys(conn, &new_dcid[..parsed.scid_len]);

    // Reset the Initial-level state so the re-sent ClientHello starts
    // at PN 0, offset 0 again. Other levels' state is untouched.
    conn.initial.next_send_pn = 0;
    conn.initial.largest_recv_pn = 0;
    conn.initial.crypto_recv_offset = 0;
    conn.crypto_send[0] = SendHalf::empty();
    conn.hs_crypto_frames[0] = [CryptoChunk::empty(); SENT_PACKET_RING];
    let mut p = 0;
    while p < SENT_PACKET_RING {
        if conn.initial.sent_packets[p].live && conn.initial.sent_packets[p].in_flight {
            let b = conn.initial.sent_packets[p].bytes as u64;
            conn.bytes_in_flight = conn.bytes_in_flight.saturating_sub(b);
        }
        conn.initial.clear_sent(p);
        p += 1;
    }
    conn.initial.ack_pending = false;
    conn.initial.ack_tracker = AckTracker::new();
    conn.initial.reassembler.reset();
    conn.initial.last_emitted_len = 0;
    conn.initial.last_emitted_ms = 0;
    conn.initial.peer_acked_seen = false;

    // Re-prime the handshake driver to re-emit ClientHello. Retry
    // does NOT factor into the TLS transcript (RFC 9001 §8.1), so we
    // start a fresh transcript at the new ClientHello. We keep the
    // ECDH keypair from the slot's `eph_private/public` so the second
    // ClientHello carries the same key_share — saves a costly P-256
    // keygen and exercises the same shared-secret derivation path.
    let saved_eph_priv = s.eph_private[idx];
    let saved_eph_pub = s.eph_public[idx];
    let conn = &mut s.conns[idx];
    conn.driver.reset();
    conn.driver.is_server = false;
    conn.driver.hs_state = HandshakeState::SendClientHello;
    conn.driver.suite = CipherSuite::ChaCha20Poly1305;
    conn.driver.ecdh_private = saved_eph_priv;
    conn.driver.ecdh_public = saved_eph_pub;

    mark_inbound_consumed(conn);
    let sys = &*s.syscalls;
    dev_log(
        sys,
        3,
        b"[quic] retry recv'd".as_ptr(),
        b"[quic] retry recv'd".len(),
    );
    true
}

/// Answer a long header of a version this server does not speak, for no
/// connection, with a Version Negotiation packet listing the one it does
/// (RFC 9000 §6.1): stateless, to the address the datagram came from, and
/// never longer than the datagram that drew it. `head` is the datagram's
/// first bytes, both connection IDs within them.
pub(crate) unsafe fn emit_version_negotiation(
    s: &mut QuicState,
    ip: &[u8; 16],
    port: u16,
    head: &[u8],
) {
    if head.len() < 7 {
        return;
    }
    let dcid_len = usize::from(head[5]);
    if dcid_len > MAX_CID_LEN || 6 + dcid_len + 1 > head.len() {
        return;
    }
    let scid_off = 6 + dcid_len;
    let scid_len = usize::from(head[scid_off]);
    if scid_len > MAX_CID_LEN || scid_off + 1 + scid_len > head.len() {
        return;
    }
    // Mirror DCID/SCID — the peer's SCID becomes our DCID and vice versa.
    let peer_dcid = &head[6..6 + dcid_len];
    let peer_scid = &head[scid_off + 1..scid_off + 1 + scid_len];
    let mut pkt = [0u8; QUIC_DGRAM_MAX];
    let n = build_version_negotiation(peer_scid, peer_dcid, &mut pkt);
    if n == 0 {
        return;
    }
    let sys = &*s.syscalls;
    let peer = PeerAddr { ip: *ip, port };
    let _ = send_datagram(
        sys,
        s.net_out,
        &s.endpoint,
        // A server answers the address the packet came from.
        &[],
        &peer,
        &pkt[..n],
        &mut s.net_scratch,
    );
}

/// Walk and dispatch every frame in a decrypted packet payload. Sets
/// `*non_probing` true if the packet carried at least one NON-probing
/// frame (RFC 9000 §9.1: probing frames are exactly PATH_CHALLENGE,
/// PATH_RESPONSE, NEW_CONNECTION_ID, and PADDING; all others — STREAM,
/// CRYPTO, ACK, PING, … — are non-probing). The caller uses this to gate
/// connection migration: a packet from a new path that contains only
/// probing frames must NOT trigger path validation toward that address.
/// RFC 9000 §12.4: the frame types a packet of `level` may carry. Initial
/// and Handshake packets carry only what the handshake needs; every type
/// reaches a 1-RTT packet.
fn frame_allowed_at(level: EncLevel, frame_type: u8) -> bool {
    match level {
        EncLevel::OneRtt => true,
        EncLevel::Initial | EncLevel::Handshake => matches!(
            frame_type,
            FRAME_PADDING
                | FRAME_PING
                | FRAME_ACK
                | FRAME_ACK_ECN
                | FRAME_CRYPTO
                | FRAME_CONNECTION_CLOSE_TRANSPORT
        ),
    }
}

unsafe fn process_frames(
    conn: &mut QuicConnection,
    level: EncLevel,
    payload: &[u8],
    now_ms: u64,
    non_probing: &mut bool,
) {
    let mut pos = 0;
    let mut saw_crypto = false;
    conn.rx_eliciting = false;
    while pos < payload.len() {
        let frame_type = payload[pos];
        if !frame_allowed_at(level, frame_type) {
            conn.fail(ERR_PROTOCOL_VIOLATION);
            return;
        }
        if !matches!(
            frame_type,
            FRAME_PADDING
                | FRAME_ACK
                | FRAME_ACK_ECN
                | FRAME_CONNECTION_CLOSE_TRANSPORT
                | FRAME_CONNECTION_CLOSE_APP
        ) {
            conn.rx_eliciting = true;
        }
        // RFC 9000 §9.1 frame classification — anything outside the four
        // probing frame types makes this a non-probing packet. The PADDING
        // run (frame_type == 0) is handled in its arm below.
        if !matches!(
            frame_type,
            FRAME_PADDING | FRAME_PATH_CHALLENGE | FRAME_PATH_RESPONSE | FRAME_NEW_CONNECTION_ID
        ) {
            *non_probing = true;
        }
        match frame_type {
            FRAME_PADDING => {
                // Skip runs of zero bytes.
                while pos < payload.len() && payload[pos] == 0 {
                    pos += 1;
                }
            }
            FRAME_PING => {
                pos += 1;
            }
            FRAME_CRYPTO => {
                pos += 1;
                let after = &payload[pos..];
                let (offset, off_len) = match varint_decode(after.as_ptr(), after.len()) {
                    Some(t) => t,
                    None => {
                        conn.fail(ERR_FRAME_ENCODING);
                        return;
                    }
                };
                pos += off_len;
                let after = &payload[pos..];
                let (length_v, len_len) = match varint_decode(after.as_ptr(), after.len()) {
                    Some(t) => t,
                    None => {
                        conn.fail(ERR_FRAME_ENCODING);
                        return;
                    }
                };
                pos += len_len;
                let length = length_v as usize;
                if pos + length > payload.len() {
                    conn.fail(ERR_FRAME_ENCODING);
                    return;
                }
                handle_crypto_frame(conn, level, offset, &payload[pos..pos + length]);
                saw_crypto = true;
                pos += length;
            }
            FRAME_ACK | FRAME_ACK_ECN => {
                pos += 1;
                let after = &payload[pos..];
                let (largest, n1) = match varint_decode(after.as_ptr(), after.len()) {
                    Some(t) => t,
                    None => {
                        conn.fail(ERR_FRAME_ENCODING);
                        return;
                    }
                };
                pos += n1;
                let after = &payload[pos..];
                let (delay, n2) = match varint_decode(after.as_ptr(), after.len()) {
                    Some(t) => t,
                    None => {
                        conn.fail(ERR_FRAME_ENCODING);
                        return;
                    }
                };
                pos += n2;
                let ack_delay_ms = conn.peer_ack_delay_ms(level, delay);
                let after = &payload[pos..];
                let (range_count, n3) = match varint_decode(after.as_ptr(), after.len()) {
                    Some(t) => t,
                    None => {
                        conn.fail(ERR_FRAME_ENCODING);
                        return;
                    }
                };
                pos += n3;
                let after = &payload[pos..];
                let (first_range, n4) = match varint_decode(after.as_ptr(), after.len()) {
                    Some(t) => t,
                    None => {
                        conn.fail(ERR_FRAME_ENCODING);
                        return;
                    }
                };
                pos += n4;
                // RFC 9000 §13.1: acknowledging a number never sent is a
                // protocol violation.
                let next_send_pn = match level {
                    EncLevel::Initial => conn.initial.next_send_pn,
                    EncLevel::Handshake => conn.handshake.next_send_pn,
                    EncLevel::OneRtt => conn.one_rtt.next_send_pn,
                };
                if largest >= next_send_pn {
                    conn.fail(ERR_PROTOCOL_VIOLATION);
                    return;
                }
                // Walk the ranges + collect the set of acked PNs. RFC
                // 9000 §19.3.1: the first range covers
                // [largest - first_range .. largest]; subsequent ranges
                // descend, each preceded by a gap. A range that would
                // reach below zero is a malformed frame.
                if first_range > largest {
                    conn.fail(ERR_FRAME_ENCODING);
                    return;
                }
                let mut ack_ranges: [(u64, u64); 16] = [(0, 0); 16];
                let mut nranges = 0usize;
                let r0_low = largest - first_range;
                if nranges < ack_ranges.len() {
                    ack_ranges[nranges] = (r0_low, largest);
                    nranges += 1;
                }
                let mut cur_low = r0_low;
                let mut k = 0u64;
                while k < range_count {
                    let after = &payload[pos..];
                    let (gap, ng) = match varint_decode(after.as_ptr(), after.len()) {
                        Some(t) => t,
                        None => {
                            conn.fail(ERR_FRAME_ENCODING);
                            return;
                        }
                    };
                    pos += ng;
                    let after = &payload[pos..];
                    let (rng, nr) = match varint_decode(after.as_ptr(), after.len()) {
                        Some(t) => t,
                        None => {
                            conn.fail(ERR_FRAME_ENCODING);
                            return;
                        }
                    };
                    pos += nr;
                    // RFC 9000 §19.3.1 — gap = (cur_low - 2) - new_high.
                    if cur_low < gap.saturating_add(2) || rng > cur_low - gap - 2 {
                        conn.fail(ERR_FRAME_ENCODING);
                        return;
                    }
                    let new_high = cur_low - gap - 2;
                    let new_low = new_high - rng;
                    if nranges < ack_ranges.len() {
                        ack_ranges[nranges] = (new_low, new_high);
                        nranges += 1;
                    }
                    cur_low = new_low;
                    k += 1;
                }
                if frame_type == FRAME_ACK_ECN {
                    let mut e = 0;
                    while e < 3 {
                        let after = &payload[pos..];
                        let (_v, nv) = match varint_decode(after.as_ptr(), after.len()) {
                            Some(t) => t,
                            None => {
                                conn.fail(ERR_FRAME_ENCODING);
                                return;
                            }
                        };
                        pos += nv;
                        e += 1;
                    }
                }
                // Per RFC 9002 §5.3, only sample RTT when the largest
                // newly-acked packet was ack-eliciting AND we have a
                // matching record in our sent-packet ring.
                let mut new_rtt_sample: Option<u32> = None;
                let mut acked_bytes_total: u64 = 0;
                // Ring slots acknowledged / declared lost by this frame, so
                // what the packets carried can be released or requeued once
                // the packet-space borrow ends.
                let mut acked_slots: u64 = 0;
                let mut lost_slots: u64 = 0;
                {
                    let space = match level {
                        EncLevel::Initial => &mut conn.initial,
                        EncLevel::Handshake => &mut conn.handshake,
                        EncLevel::OneRtt => &mut conn.one_rtt,
                    };
                    if !space.peer_acked_seen || largest > space.peer_acked_largest {
                        space.peer_acked_largest = largest;
                        space.peer_acked_seen = true;
                    }
                    // For each acked PN in our ranges, walk the sent
                    // ring + clear it. Sum the bytes of newly-acked
                    // ack-eliciting packets to drive cc.
                    let mut ri = 0;
                    while ri < nranges {
                        let (lo, hi) = ack_ranges[ri];
                        let mut ix = 0;
                        while ix < SENT_PACKET_RING {
                            let p = space.sent_packets[ix];
                            if p.live && p.pn >= lo && p.pn <= hi {
                                if p.in_flight {
                                    acked_bytes_total =
                                        acked_bytes_total.saturating_add(p.bytes as u64);
                                }
                                // Not of a packet that went to an address
                                // the peer has left (RFC 9000 §9.4).
                                if p.pn == largest
                                    && p.ack_eliciting
                                    && p.in_flight
                                    && p.sent_ms > 0
                                {
                                    let dt = now_ms.saturating_sub(p.sent_ms);
                                    if dt < u32::MAX as u64 {
                                        new_rtt_sample = Some(dt as u32);
                                    }
                                }
                                space.clear_sent(ix);
                                acked_slots |= 1 << ix;
                            }
                            ix += 1;
                        }
                        ri += 1;
                    }
                    if space.last_emitted_len > 0 && space.last_emitted_pn <= largest {
                        space.last_emitted_len = 0;
                        space.last_emitted_ms = 0;
                    }
                }
                if let Some(sample) = new_rtt_sample {
                    conn.rtt.update(sample, ack_delay_ms);
                    if conn.rtt.first_ms == 0 {
                        conn.rtt.first_ms = now_ms.max(1);
                    }
                }
                // RFC 9001 §6.1: a locally-initiated key update is
                // confirmed once the peer acknowledges a packet sent in the
                // new phase. Only then may another update begin.
                if matches!(level, EncLevel::OneRtt)
                    && conn.key_update_awaiting_ack
                    && conn.one_rtt.peer_acked_seen
                    && conn.one_rtt.peer_acked_largest >= conn.key_update_first_pn
                {
                    conn.key_update_awaiting_ack = false;
                }
                // RFC 9002 §6.1 loss detection: a packet is lost if one
                // `PACKET_THRESHOLD` or more after it is acknowledged
                // (§6.1.1) or it was sent more than 9/8 × max(srtt,
                // latest_rtt) ago (§6.1.2).
                let mut total_lost: u64 = 0;
                let mut latest_lost_ms: u64 = 0;
                {
                    let space = match level {
                        EncLevel::Initial => &mut conn.initial,
                        EncLevel::Handshake => &mut conn.handshake,
                        EncLevel::OneRtt => &mut conn.one_rtt,
                    };
                    let rtt_max = conn.rtt.smoothed_rtt.max(conn.rtt.latest_rtt) as u64;
                    let time_threshold_ms = rtt_max + (rtt_max >> 3);
                    let mut ix = 0;
                    while ix < SENT_PACKET_RING {
                        let p = space.sent_packets[ix];
                        if !p.live {
                            ix += 1;
                            continue;
                        }
                        let mut lost = false;
                        if space.peer_acked_seen
                            && p.pn.saturating_add(PACKET_THRESHOLD) <= space.peer_acked_largest
                        {
                            lost = true;
                        }
                        // The time threshold applies only to packets sent
                        // before the largest acknowledged (RFC 9002 §6.1).
                        if !lost
                            && space.peer_acked_seen
                            && p.pn < space.peer_acked_largest
                            && time_threshold_ms > 0
                            && p.sent_ms > 0
                            && now_ms.saturating_sub(p.sent_ms) > time_threshold_ms
                        {
                            lost = true;
                        }
                        if lost {
                            if p.in_flight {
                                total_lost = total_lost.saturating_add(p.bytes as u64);
                                latest_lost_ms = latest_lost_ms.max(p.sent_ms);
                            }
                            space.clear_sent(ix);
                            lost_slots |= 1 << ix;
                        }
                        ix += 1;
                    }
                }
                // Drive congestion control (RFC 9002 §B), the losses first: a
                // window they reduce is not grown by what was sent before they
                // were noticed. Whether it was in use is asked while these
                // packets still count in flight.
                let may_grow = conn.window_may_grow();
                if total_lost > 0 {
                    conn.cc_on_loss(total_lost, latest_lost_ms, now_ms);
                    conn.cc_on_persistent_congestion(level, lost_slots, acked_slots);
                }
                if acked_bytes_total > 0 {
                    let mut growing: u64 = 0;
                    let mut newest: u64 = 0;
                    let space = match level {
                        EncLevel::Initial => &conn.initial,
                        EncLevel::Handshake => &conn.handshake,
                        EncLevel::OneRtt => &conn.one_rtt,
                    };
                    for (ix, p) in space.sent_packets.iter().enumerate() {
                        // A record keeps its fields when it stops being live.
                        if acked_slots & (1 << ix) == 0 || !p.in_flight {
                            continue;
                        }
                        newest = newest.max(p.sent_ms);
                        if may_grow && !conn.in_recovery(p.sent_ms) {
                            growing = growing.saturating_add(u64::from(p.bytes));
                        }
                    }
                    conn.acked_sent_ms = conn.acked_sent_ms.max(newest);
                    conn.cc_on_ack(acked_bytes_total, growing);
                }
                if acked_slots != 0 {
                    conn.pto_count = 0;
                }
                // What the packets carried, the lost ones first: a range a
                // lost packet and an acknowledged one both carried arrived.
                let one_rtt = matches!(level, EncLevel::OneRtt);
                let mut ix = 0;
                while ix < SENT_PACKET_RING {
                    if lost_slots & (1 << ix) != 0 {
                        if one_rtt {
                            conn.on_one_rtt_lost(ix);
                        } else {
                            conn.on_hs_lost(level, ix);
                        }
                    }
                    ix += 1;
                }
                let mut ix = 0;
                while ix < SENT_PACKET_RING {
                    if acked_slots & (1 << ix) != 0 {
                        if one_rtt {
                            conn.on_one_rtt_acked(ix);
                        } else {
                            conn.on_hs_acked(level, ix);
                        }
                    }
                    ix += 1;
                }
                if one_rtt {
                    conn.release_acked_streams();
                } else {
                    conn.release_hs_crypto(level);
                }
            }
            FRAME_NEW_CONNECTION_ID => {
                pos += 1;
                let after = &payload[pos..];
                let (seq, n1) = match varint_decode(after.as_ptr(), after.len()) {
                    Some(t) => t,
                    None => {
                        conn.fail(ERR_FRAME_ENCODING);
                        return;
                    }
                };
                pos += n1;
                let after = &payload[pos..];
                let (retire_prior_to, n2) = match varint_decode(after.as_ptr(), after.len()) {
                    Some(t) => t,
                    None => {
                        conn.fail(ERR_FRAME_ENCODING);
                        return;
                    }
                };
                pos += n2;
                if pos >= payload.len() {
                    conn.fail(ERR_FRAME_ENCODING);
                    return;
                }
                let cid_len = payload[pos] as usize;
                pos += 1;
                // RFC 9000 §19.15: the ID length and the retirement
                // threshold are bounded by the frame itself.
                if cid_len == 0
                    || cid_len > MAX_CID_LEN
                    || pos + cid_len + 16 > payload.len()
                    || retire_prior_to > seq
                {
                    conn.fail(ERR_FRAME_ENCODING);
                    return;
                }
                let cid = &payload[pos..pos + cid_len];
                let token = &payload[pos + cid_len..pos + cid_len + 16];
                pos += cid_len + 16;
                let repeat = seq == conn.peer_cid_seq
                    || (conn.spare_peer_cid_len > 0 && seq == conn.spare_peer_cid_seq);
                if repeat || seq < conn.peer_cid_seq {
                    // Already held, or older than the one in use.
                } else if seq < retire_prior_to {
                    // RFC 9000 §5.1.2: retired as it arrives.
                    conn.queue_retire(seq);
                } else {
                    // Keep one unused peer ID, the next path's (§5.1.1). A
                    // spare still in force would make three active IDs
                    // against our limit of two.
                    if conn.spare_peer_cid_len > 0 {
                        if conn.spare_peer_cid_seq >= retire_prior_to {
                            conn.fail(ERR_CONNECTION_ID_LIMIT);
                            return;
                        }
                        conn.queue_retire(conn.spare_peer_cid_seq);
                    }
                    conn.spare_peer_cid[..cid_len].copy_from_slice(cid);
                    conn.spare_peer_cid_len = cid_len as u8;
                    conn.spare_peer_cid_seq = seq;
                    conn.spare_peer_reset_token.copy_from_slice(token);
                }
                // §5.1.2: the ID we send with is retired, so sending moves
                // to the spare; or we are waiting on one to send on a new
                // path at all.
                if retire_prior_to > conn.peer_cid_seq {
                    if conn.old_path_validating {
                        conn.finish_old_path();
                    }
                    conn.rotate_peer_cid();
                    conn.finish_old_path();
                } else if conn.peer_cid_starved && conn.spare_peer_cid_len > 0 {
                    conn.rotate_peer_cid();
                }
            }
            FRAME_RETIRE_CONNECTION_ID => {
                pos += 1;
                let after = &payload[pos..];
                let (seq, n) = match varint_decode(after.as_ptr(), after.len()) {
                    Some(t) => t,
                    None => {
                        conn.fail(ERR_FRAME_ENCODING);
                        return;
                    }
                };
                pos += n;
                // RFC 9000 §19.16: the peer has stopped using our ID `seq`.
                // One we never issued is a protocol violation.
                if seq >= conn.next_cid_seq {
                    conn.fail(ERR_PROTOCOL_VIOLATION);
                    return;
                }
                if conn.alt_cid_len > 0 && seq == conn.alt_cid_seq {
                    // The spare is gone: a replacement is issued.
                    conn.alt_cid_len = 0;
                    conn.alt_cid_issued = false;
                } else if seq == conn.our_cid_seq && conn.alt_cid_len > 0 {
                    // The peer moved onto the spare, which is now our ID;
                    // a new spare is issued for its next move.
                    conn.our_cid = conn.alt_cid;
                    conn.our_cid_len = conn.alt_cid_len;
                    conn.our_cid_seq = conn.alt_cid_seq;
                    conn.alt_cid_len = 0;
                    conn.alt_cid_issued = false;
                }
            }
            FRAME_CONNECTION_CLOSE_TRANSPORT | FRAME_CONNECTION_CLOSE_APP => {
                let app = frame_type == FRAME_CONNECTION_CLOSE_APP;
                pos += 1;
                let after = &payload[pos..];
                let (err, n) = match varint_decode(after.as_ptr(), after.len()) {
                    Some(t) => t,
                    None => {
                        conn.fail(ERR_FRAME_ENCODING);
                        return;
                    }
                };
                pos += n;
                if !app {
                    let after = &payload[pos..];
                    let (_fc, nn) = match varint_decode(after.as_ptr(), after.len()) {
                        Some(t) => t,
                        None => {
                            conn.fail(ERR_FRAME_ENCODING);
                            return;
                        }
                    };
                    pos += nn;
                }
                let after = &payload[pos..];
                let (rlen, nr) = match varint_decode(after.as_ptr(), after.len()) {
                    Some(t) => t,
                    None => {
                        conn.fail(ERR_FRAME_ENCODING);
                        return;
                    }
                };
                pos += nr;
                let rl = rlen as usize;
                if pos + rl > payload.len() {
                    conn.fail(ERR_FRAME_ENCODING);
                    return;
                }
                pos += rl;
                // RFC 9000 §10.2.2 — the peer closed: this endpoint drains,
                // sending nothing more, and the sweep frees the slot once
                // the peer's late packets can no longer arrive.
                conn.phase = ConnPhase::Closed;
                conn.close_received = true;
                let _ = err;
            }
            FRAME_RESET_STREAM => {
                pos += 1;
                let after = &payload[pos..];
                let (sid, n1) = match varint_decode(after.as_ptr(), after.len()) {
                    Some(t) => t,
                    None => {
                        conn.fail(ERR_FRAME_ENCODING);
                        return;
                    }
                };
                pos += n1;
                let after = &payload[pos..];
                let (err, n2) = match varint_decode(after.as_ptr(), after.len()) {
                    Some(t) => t,
                    None => {
                        conn.fail(ERR_FRAME_ENCODING);
                        return;
                    }
                };
                pos += n2;
                let after = &payload[pos..];
                let (final_size, n3) = match varint_decode(after.as_ptr(), after.len()) {
                    Some(t) => t,
                    None => {
                        conn.fail(ERR_FRAME_ENCODING);
                        return;
                    }
                };
                pos += n3;
                // The peer abandoned the stream. Terminal for its receive
                // half, and the application error code is its own — we
                // carry it across without interpreting it.
                if matches!(level, EncLevel::OneRtt) {
                    handle_reset_stream(conn, sid, err, final_size);
                }
            }
            FRAME_STOP_SENDING => {
                pos += 1;
                let after = &payload[pos..];
                let (sid, n1) = match varint_decode(after.as_ptr(), after.len()) {
                    Some(t) => t,
                    None => {
                        conn.fail(ERR_FRAME_ENCODING);
                        return;
                    }
                };
                pos += n1;
                let after = &payload[pos..];
                let (err, n2) = match varint_decode(after.as_ptr(), after.len()) {
                    Some(t) => t,
                    None => {
                        conn.fail(ERR_FRAME_ENCODING);
                        return;
                    }
                };
                pos += n2;
                // Handled explicitly: an unrecognised frame abandons the
                // rest of the packet, so a peer cancelling one stream
                // would otherwise cost every frame coalesced behind it,
                // ACKs included.
                if matches!(level, EncLevel::OneRtt) {
                    handle_stop_sending(conn, sid, err);
                }
            }
            FRAME_MAX_STREAM_DATA => {
                pos += 1;
                let after = &payload[pos..];
                let (sid, n1) = match varint_decode(after.as_ptr(), after.len()) {
                    Some(t) => t,
                    None => {
                        conn.fail(ERR_FRAME_ENCODING);
                        return;
                    }
                };
                pos += n1;
                let after = &payload[pos..];
                let (maximum, n2) = match varint_decode(after.as_ptr(), after.len()) {
                    Some(t) => t,
                    None => {
                        conn.fail(ERR_FRAME_ENCODING);
                        return;
                    }
                };
                pos += n2;
                if matches!(level, EncLevel::OneRtt) {
                    handle_max_stream_data(conn, sid, maximum);
                }
            }
            FRAME_MAX_DATA => {
                pos += 1;
                let after = &payload[pos..];
                let (maximum, n1) = match varint_decode(after.as_ptr(), after.len()) {
                    Some(t) => t,
                    None => {
                        conn.fail(ERR_FRAME_ENCODING);
                        return;
                    }
                };
                pos += n1;
                if maximum > conn.send_max_data {
                    conn.send_max_data = maximum;
                    conn.data_blocked_pending = false;
                }
            }
            FRAME_MAX_STREAMS_BIDI | FRAME_MAX_STREAMS_UNI => {
                let is_bidi = payload[pos] == FRAME_MAX_STREAMS_BIDI;
                pos += 1;
                let after = &payload[pos..];
                let (maximum, n1) = match varint_decode(after.as_ptr(), after.len()) {
                    Some(t) => t,
                    None => {
                        conn.fail(ERR_FRAME_ENCODING);
                        return;
                    }
                };
                pos += n1;
                // Cumulative, not an increment (RFC 9000 §19.11): treating
                // it as a delta would grant far less than the peer meant.
                if is_bidi {
                    if maximum > conn.peer_max_streams_bidi {
                        conn.peer_max_streams_bidi = maximum;
                        conn.streams_blocked_bidi_pending = false;
                    }
                } else if maximum > conn.peer_max_streams_uni {
                    conn.peer_max_streams_uni = maximum;
                    conn.streams_blocked_uni_pending = false;
                }
            }
            FRAME_DATA_BLOCKED | FRAME_STREAMS_BLOCKED_BIDI | FRAME_STREAMS_BLOCKED_UNI => {
                // The peer is telling us it wants more credit. We grant
                // credit from consumption and reclamation, so there is no
                // extra action here — but the frame must be CONSUMED, or
                // the rest of the packet is abandoned with it.
                pos += 1;
                let after = &payload[pos..];
                let (_v, n1) = match varint_decode(after.as_ptr(), after.len()) {
                    Some(t) => t,
                    None => {
                        conn.fail(ERR_FRAME_ENCODING);
                        return;
                    }
                };
                pos += n1;
            }
            FRAME_STREAM_DATA_BLOCKED => {
                pos += 1;
                let after = &payload[pos..];
                let (_sid, n1) = match varint_decode(after.as_ptr(), after.len()) {
                    Some(t) => t,
                    None => {
                        conn.fail(ERR_FRAME_ENCODING);
                        return;
                    }
                };
                pos += n1;
                let after = &payload[pos..];
                let (_v, n2) = match varint_decode(after.as_ptr(), after.len()) {
                    Some(t) => t,
                    None => {
                        conn.fail(ERR_FRAME_ENCODING);
                        return;
                    }
                };
                pos += n2;
            }
            FRAME_HANDSHAKE_DONE => {
                pos += 1;
                // RFC 9000 §19.20: only a server sends it. RFC 9001
                // §4.1.2: the client's handshake is confirmed by it.
                if conn.is_server {
                    conn.fail(ERR_PROTOCOL_VIOLATION);
                    return;
                }
                conn.handshake_confirmed = true;
            }
            FRAME_NEW_TOKEN => {
                pos += 1;
                let after = &payload[pos..];
                let (tlen, n) = match varint_decode(after.as_ptr(), after.len()) {
                    Some(t) => t,
                    None => {
                        conn.fail(ERR_FRAME_ENCODING);
                        return;
                    }
                };
                pos += n;
                let tl = tlen as usize;
                // RFC 9000 §19.7: only a server sends one, and never an
                // empty one. A client keeps no address-validation tokens
                // across connections, so the token is read and left.
                if conn.is_server || tl == 0 || pos + tl > payload.len() {
                    conn.fail(if conn.is_server {
                        ERR_PROTOCOL_VIOLATION
                    } else {
                        ERR_FRAME_ENCODING
                    });
                    return;
                }
                pos += tl;
            }
            t if (FRAME_STREAM_BASE..=FRAME_STREAM_END).contains(&t) => {
                pos += 1;
                let after = &payload[pos..];
                let (sf, n) = match parse_stream(t, after) {
                    Some(t) => t,
                    None => {
                        conn.fail(ERR_FRAME_ENCODING);
                        return;
                    }
                };
                pos += n;
                if matches!(level, EncLevel::OneRtt) {
                    handle_stream_frame(conn, &sf);
                }
            }
            FRAME_PATH_CHALLENGE => {
                // RFC 9000 §8.2.2 / §19.17: echo the 8 challenge bytes
                // back in a PATH_RESPONSE, sent on the network path the
                // challenge ARRIVED on (§8.2.2) — which need not be the
                // validated `peer` when the peer is probing a new path.
                // Record that source 4-tuple (the datagram source captured
                // in `recv_*`) so `emit_path_response` targets it.
                pos += 1;
                let after = &payload[pos..];
                let data = match parse_path_data(after) {
                    Some(d) => d,
                    None => {
                        conn.fail(ERR_FRAME_ENCODING);
                        return;
                    }
                };
                pos += 8;
                conn.path_response_data = data;
                conn.path_response_to_ip = conn.recv_ip;
                conn.path_response_to_port = conn.recv_port;
                conn.path_response_rx_len = conn.recv_len;
                conn.path_response_tx_pending = true;
            }
            FRAME_PATH_RESPONSE => {
                // RFC 9000 §8.2.3: a PATH_RESPONSE echoing our challenge
                // validates the path the challenge was SENT on, whichever
                // path the response arrives on — requiring the same path
                // is what §8.2.2 forbids the initiator to enforce. The
                // eight bytes are unpredictable and only readable inside
                // the connection's protection, so echoing them is proof.
                pos += 1;
                let after = &payload[pos..];
                let data = match parse_path_data(after) {
                    Some(d) => d,
                    None => {
                        conn.fail(ERR_FRAME_ENCODING);
                        return;
                    }
                };
                pos += 8;
                if conn.path_validating && data == conn.path_challenge_data {
                    conn.path_validating = false;
                    conn.path_challenge_tx_pending = false;
                    if !conn.peer_validated && conn.peer.matches(&conn.cand_ip, conn.cand_port) {
                        conn.peer_validated = true;
                        conn.last_valid_peer = conn.peer;
                        conn.restart_path();
                    }
                    if !conn.challenge_expanded {
                        // The address is proven but not the path MTU: a
                        // second challenge follows, expanded now that the
                        // allowance permits it (§8.2.1).
                        conn.challenge_refresh = true;
                        conn.path_validating = true;
                        conn.path_validate_ms = now_ms;
                        conn.path_challenge_tx_ms = 0;
                        conn.path_challenge_tx_pending = true;
                    }
                }
                if conn.old_path_validating && data == conn.old_path_challenge_data {
                    conn.finish_old_path();
                }
            }
            FRAME_DATAGRAM_NOLEN | FRAME_DATAGRAM_LEN => {
                let t = frame_type;
                pos += 1;
                let after = &payload[pos..];
                let (data, n) = match parse_datagram(t, after) {
                    Some(t) => t,
                    None => {
                        conn.fail(ERR_FRAME_ENCODING);
                        return;
                    }
                };
                pos += n;
                // A frame larger than the limit this endpoint advertised,
                // its type and length counted, ends the connection (RFC
                // 9221 §3).
                if 1 + n > DATAGRAM_FRAME_MAX {
                    conn.fail(ERR_PROTOCOL_VIOLATION);
                    return;
                }
                let at = conn.dgram_rx_len;
                let end = at + 2 + data.len();
                if let Some([lo, hi, place @ ..]) = conn.dgram_rx.get_mut(at..end) {
                    [*lo, *hi] = (data.len() as u16).to_le_bytes();
                    place.copy_from_slice(data);
                    conn.dgram_rx_len = end;
                }
            }
            _ => {
                // RFC 9000 §12.4: a frame type this endpoint does not know.
                conn.fail(ERR_FRAME_ENCODING);
                return;
            }
        }
    }
    if saw_crypto {
        deliver_crypto(conn, level);
    }
}

/// Handle an inbound STREAM frame.
///
/// On the framed mux surface every stream — including client bidi stream
/// 0 — is an ordinary pool slot, routed by the direction bit of its id
/// (RFC 9000 §2.1). On the transparent (no-ALPN) byte-stream surface there
/// is only one stream, and it lands in the connection's single-stream
/// receive buffer.
///
/// Partial overlap is accepted. On the framed surface what arrives past a
/// gap is held (`RecvHalf`), except on a connection paired for a takeover:
/// a checkpoint has no place for bytes past a gap, and one that has been
/// acknowledged does not come again. There, and on the single stream, it is
/// dropped and the peer's retransmission brings it back.
unsafe fn handle_stream_frame(conn: &mut QuicConnection, sf: &StreamFrame<'_>) {
    if !conn.framed_app_surface {
        if sf.stream_id != 0 {
            return;
        }
        let base = conn.stream_recv_off;
        let frame_end = sf.offset + sf.data.len() as u64;
        if frame_end <= base {
            return;
        }
        if conn.cont_quiesce != Quiesce::No {
            // It holds nothing past a gap, so nothing more is waited for.
            conn.rx_unaccepted = true;
            return;
        }
        let data_slice = if sf.offset < base {
            let s = (base - sf.offset) as usize;
            &sf.data[s..]
        } else if sf.offset == base {
            sf.data
        } else {
            conn.rx_unaccepted = true;
            return;
        };
        let space = conn.stream_recv_buf.len() - conn.stream_recv_buf_len;
        let n = data_slice.len().min(space);
        if n < data_slice.len() {
            conn.rx_unaccepted = true;
        }
        if n == 0 && !data_slice.is_empty() {
            return;
        }
        core::ptr::copy_nonoverlapping(
            data_slice.as_ptr(),
            conn.stream_recv_buf
                .as_mut_ptr()
                .add(conn.stream_recv_buf_len),
            n,
        );
        conn.stream_recv_buf_len += n;
        conn.stream_recv_off += n as u64;
        if sf.fin && n == data_slice.len() {
            conn.stream_recv_fin = true;
        }
        return;
    }

    // RFC 9000 §2.1: bit 1 of `stream_id` is 0 for bidi, 1 for uni, and
    // bit 0 names the initiator (0 = client).
    let is_bidi = (sf.stream_id & 0x2) == 0;
    let peer_opened = ((sf.stream_id & 0x1) == 0) == conn.is_server;
    let found = if is_bidi {
        bidi_find(conn, sf.stream_id).is_some()
    } else {
        uni_find(conn, sf.stream_id).is_some()
    };
    if !found {
        let index = sf.stream_id >> 2;
        if peer_opened {
            let (finished, granted) = if is_bidi {
                (&conn.peer_bidi_finished, conn.max_streams_bidi_granted)
            } else {
                (&conn.peer_uni_finished, conn.max_streams_uni_granted)
            };
            if finished.contains(index) {
                // A late copy for a stream already done: taken, not
                // reopened.
                return;
            }
            if index >= granted {
                // RFC 9000 §4.6: past the credit this endpoint granted.
                conn.fail(ERR_STREAM_LIMIT);
                return;
            }
        } else {
            let opened = if is_bidi {
                conn.next_bidi_idx
            } else {
                conn.next_uni_idx
            };
            if index < opened {
                // A late copy for one of our streams, already done.
                return;
            }
            // RFC 9000 §19.8: a stream of ours this endpoint never opened.
            conn.fail(ERR_STREAM_STATE);
            return;
        }
    } else if !is_bidi && !peer_opened {
        // Our unidirectional stream has no receive half (RFC 9000 §19.8).
        conn.fail(ERR_STREAM_STATE);
        return;
    }
    let intake = conn.intake();
    if is_bidi {
        let slot_idx = match bidi_find(conn, sf.stream_id) {
            Some(i) => i,
            None => match bidi_alloc(conn, sf.stream_id, false) {
                Some(i) => i,
                None => {
                    conn.rx_unaccepted = true;
                    return;
                }
            },
        };
        let room = conn.recv_max_data.saturating_sub(conn.recv_high_total);
        let slot = &mut conn.bidi_streams[slot_idx];
        if slot.abort.recv_reset {
            let final_size = slot.recv.final_size;
            settle_ingest(conn, after_reset(sf, final_size));
            return;
        }
        let taken = slot.recv.ingest(sf, slot.flow.recv_max_data, room, intake);
        settle_ingest(conn, taken);
        return;
    }

    let slot_idx = match uni_find(conn, sf.stream_id) {
        Some(i) => i,
        None => match uni_alloc(conn, sf.stream_id, false) {
            Some(i) => i,
            None => {
                conn.rx_unaccepted = true;
                return;
            }
        },
    };
    let room = conn.recv_max_data.saturating_sub(conn.recv_high_total);
    let slot = &mut conn.uni_streams[slot_idx];
    if slot.abort.recv_reset {
        let final_size = slot.recv.final_size;
        settle_ingest(conn, after_reset(sf, final_size));
        return;
    }
    let taken = slot.recv.ingest(sf, slot.flow.recv_max_data, room, intake);
    settle_ingest(conn, taken);
}

/// A STREAM frame for a stream the peer has reset: it was sent before the
/// reset and arrived after, so its bytes are abandoned with the rest (RFC
/// 9000 §3.2). It still may not contradict the final size.
fn after_reset(sf: &StreamFrame<'_>, final_size: u64) -> Ingest {
    let end = sf.offset.saturating_add(sf.data.len() as u64);
    let contradicts = end > final_size || (sf.fin && end != final_size);
    Ingest {
        grew: 0,
        all_taken: true,
        error: if contradicts { ERR_FINAL_SIZE } else { 0 },
    }
}

/// Apply a slot's verdict to the connection: the window spent, the
/// acknowledgement withheld, or the connection failed.
fn settle_ingest(conn: &mut QuicConnection, taken: Ingest) {
    if taken.error != 0 {
        conn.fail(taken.error);
        return;
    }
    conn.recv_high_total = conn.recv_high_total.saturating_add(taken.grew);
    if !taken.all_taken {
        conn.rx_unaccepted = true;
    }
}

/// Mark a stream's receive half terminally reset by the peer
/// (RFC 9000 §19.4), carrying the peer's opaque application error code
/// through to whoever owns the stream. The frame's final size is the
/// stream's (§4.5): below what has arrived, or other than a size already
/// declared, it is FINAL_SIZE_ERROR, and what it adds is spent against
/// the connection window like data (§4.1). A reset of our own
/// send-only stream has no receive half to end (§19.4).
unsafe fn handle_reset_stream(
    conn: &mut QuicConnection,
    stream_id: u64,
    app_error: u64,
    final_size: u64,
) {
    if !conn.framed_app_surface {
        return;
    }
    let is_bidi = (stream_id & 0x2) == 0;
    let peer_opened = ((stream_id & 0x1) == 0) == conn.is_server;
    if !is_bidi && !peer_opened {
        conn.fail(ERR_STREAM_STATE);
        return;
    }
    // A reset is the first the receiver may hear of a stream the peer
    // opened: it takes a slot like data would, within the credit granted.
    let index = stream_id >> 2;
    let found = if is_bidi {
        bidi_find(conn, stream_id).is_some()
    } else {
        uni_find(conn, stream_id).is_some()
    };
    if !found {
        let (finished, granted) = if is_bidi {
            (&conn.peer_bidi_finished, conn.max_streams_bidi_granted)
        } else {
            (&conn.peer_uni_finished, conn.max_streams_uni_granted)
        };
        if finished.contains(index) {
            return;
        }
        if index >= granted {
            conn.fail(ERR_STREAM_LIMIT);
            return;
        }
        let opened = if is_bidi {
            bidi_alloc(conn, stream_id, false)
        } else {
            uni_alloc(conn, stream_id, false)
        };
        if opened.is_none() {
            conn.rx_unaccepted = true;
            return;
        }
    }
    let room = conn.recv_max_data.saturating_sub(conn.recv_high_total);
    let (recv_high, recv_final, stream_window) = if is_bidi {
        match bidi_find(conn, stream_id) {
            Some(k) => {
                let st = &conn.bidi_streams[k];
                (st.recv.high, st.recv.final_size, st.flow.recv_max_data)
            }
            None => return,
        }
    } else {
        match uni_find(conn, stream_id) {
            Some(k) => {
                let st = &conn.uni_streams[k];
                (st.recv.high, st.recv.final_size, st.flow.recv_max_data)
            }
            None => return,
        }
    };
    if final_size < recv_high || (recv_final != FINAL_SIZE_UNKNOWN && final_size != recv_final) {
        conn.fail(ERR_FINAL_SIZE);
        return;
    }
    let grew = final_size - recv_high;
    if final_size > stream_window || grew > room {
        conn.fail(ERR_FLOW_CONTROL);
        return;
    }
    conn.recv_high_total = conn.recv_high_total.saturating_add(grew);
    // What the peer sent, or said it sent, and the application never got is
    // given back to the connection window here: no one else can. The first
    // reset settles it; a repeated one adds nothing.
    let mut undelivered = 0;
    if is_bidi {
        if let Some(k) = bidi_find(conn, stream_id) {
            let st = &mut conn.bidi_streams[k];
            if !st.abort.recv_reset {
                undelivered = final_size.saturating_sub(st.recv.taken());
            }
            st.abort.recv_reset = true;
            st.abort.recv_reset_error = app_error;
            // Bytes buffered behind a reset are bytes the peer has
            // abandoned. Delivering them would let the application act
            // on a prefix of a message the sender withdrew.
            st.recv.reset(final_size);
        }
    } else if let Some(k) = uni_find(conn, stream_id) {
        let st = &mut conn.uni_streams[k];
        if !st.abort.recv_reset {
            undelivered = final_size.saturating_sub(st.recv.taken());
        }
        st.abort.recv_reset = true;
        st.abort.recv_reset_error = app_error;
        st.recv.reset(final_size);
    }
    conn.abandon_received(undelivered);
}

/// Record a peer STOP_SENDING (RFC 9000 §19.5). Not terminal: it asks
/// our application to stop producing, and the application answers with a
/// reset of its own choosing.
unsafe fn handle_stop_sending(conn: &mut QuicConnection, stream_id: u64, app_error: u64) {
    if !conn.framed_app_surface {
        return;
    }
    if (stream_id & 0x2) == 0 {
        if let Some(k) = bidi_find(conn, stream_id) {
            conn.bidi_streams[k].abort.recv_stop = true;
            conn.bidi_streams[k].abort.recv_stop_error = app_error;
        }
    } else if let Some(k) = uni_find(conn, stream_id) {
        conn.uni_streams[k].abort.recv_stop = true;
        conn.uni_streams[k].abort.recv_stop_error = app_error;
    }
}

/// Raise a stream's send window on MAX_STREAM_DATA (RFC 9000 §19.10).
unsafe fn handle_max_stream_data(conn: &mut QuicConnection, stream_id: u64, maximum: u64) {
    if !conn.framed_app_surface {
        return;
    }
    // Windows only ever move forward: a reordered frame carrying a
    // smaller maximum must not retract credit we already used.
    if (stream_id & 0x2) == 0 {
        if let Some(k) = bidi_find(conn, stream_id) {
            let f = &mut conn.bidi_streams[k].flow;
            if maximum > f.send_max_data {
                f.send_max_data = maximum;
                f.send_blocked_pending = false;
            }
        }
    } else if let Some(k) = uni_find(conn, stream_id) {
        let f = &mut conn.uni_streams[k].flow;
        if maximum > f.send_max_data {
            f.send_max_data = maximum;
            f.send_blocked_pending = false;
        }
    }
}

/// Feed a CRYPTO frame's data into the HandshakeDriver, reassembling
/// out-of-order arrivals via the per-EncLevel `CryptoReassembler`.
/// Duplicate prefixes are silently truncated; gaps are filled in as
/// later frames arrive.
unsafe fn handle_crypto_frame(
    conn: &mut QuicConnection,
    level: EncLevel,
    offset: u64,
    data: &[u8],
) {
    let space = match level {
        EncLevel::Initial => &mut conn.initial,
        EncLevel::Handshake => &mut conn.handshake,
        EncLevel::OneRtt => &mut conn.one_rtt,
    };

    // Skip any prefix that's already been delivered.
    let base = space.crypto_recv_offset;
    if offset + data.len() as u64 <= base {
        return; // Pure duplicate.
    }
    let (skip, data) = if offset < base {
        let s = (base - offset) as usize;
        (s, &data[s..])
    } else {
        (0, data)
    };
    let rel_off = (offset + skip as u64 - base) as usize;
    let (_, whole) = space.reassembler.insert(rel_off, data);
    if !whole {
        conn.rx_unaccepted = true;
    }
}

/// Hand the contiguous CRYPTO bytes at the front of a level's hold to the
/// handshake driver, as many as it has room for. Whatever it cannot take
/// yet stays in the hold and is offered again on the next pump, so no
/// received byte is lost to a full driver. Called once per packet, after
/// every CRYPTO frame in it has landed, so the cost is the bytes
/// delivered and not a pass per frame.
unsafe fn deliver_crypto(conn: &mut QuicConnection, level: EncLevel) {
    let high = match level {
        EncLevel::Initial => conn.initial.reassembler.contiguous_high,
        EncLevel::Handshake => conn.handshake.reassembler.contiguous_high,
        EncLevel::OneRtt => conn.one_rtt.reassembler.contiguous_high,
    };
    if high == 0 || matches!(conn.phase, ConnPhase::Errored) {
        return;
    }
    // Handshake bytes belong to the level they came in at (RFC 9001
    // §4.1.3): once the keys of the next are in, that level has said all it
    // had to say, and more of it would reach the driver as if it had been
    // sent under the newer keys.
    let over = match level {
        EncLevel::Initial => conn.handshake.keys_set,
        EncLevel::Handshake => conn.one_rtt.keys_set,
        EncLevel::OneRtt => false,
    };
    if over {
        conn.fail(ERR_PROTOCOL_VIOLATION);
        return;
    }
    // Post-handshake CRYPTO at OneRtt = NewSessionTicket / KeyUpdate
    // / handshake_done extensions (RFC 8446 §4.6 + §4.6.3). We bypass
    // the in_buf queue and parse directly so we don't confuse the
    // pump_recv_* readers that look at in_buf. Otherwise the driver takes
    // what it has room for straight from the hold (a field disjoint from
    // the driver); the rest stays for the next pass.
    let taken = if matches!(level, EncLevel::OneRtt) && !conn.is_server {
        let mut tmp = [0u8; CRYPTO_HOLD_LEN];
        core::ptr::copy_nonoverlapping(
            conn.one_rtt.reassembler.buf.as_ptr(),
            tmp.as_mut_ptr(),
            high,
        );
        handle_post_handshake_crypto(conn, &tmp[..high]);
        high
    } else {
        match level {
            EncLevel::Initial => conn
                .driver
                .feed_handshake(level, &conn.initial.reassembler.buf[..high]),
            EncLevel::Handshake => conn
                .driver
                .feed_handshake(level, &conn.handshake.reassembler.buf[..high]),
            EncLevel::OneRtt => conn
                .driver
                .feed_handshake(level, &conn.one_rtt.reassembler.buf[..high]),
        }
    };
    let space = match level {
        EncLevel::Initial => &mut conn.initial,
        EncLevel::Handshake => &mut conn.handshake,
        EncLevel::OneRtt => &mut conn.one_rtt,
    };
    space.reassembler.shift(taken);
    space.crypto_recv_offset += taken as u64;
}

/// Client-side post-handshake CRYPTO bytes: the only message we
/// recognise is NewSessionTicket (handshake type 4). On parse, we
/// derive the ticket-specific PSK + cache it for future resumption.
unsafe fn handle_post_handshake_crypto(conn: &mut QuicConnection, mut data: &[u8]) {
    // The peer may concatenate multiple post-handshake messages —
    // walk them. Each starts with a 4-byte handshake header.
    while data.len() >= 4 {
        let msg_type = data[0];
        let body_len = ((data[1] as usize) << 16) | ((data[2] as usize) << 8) | (data[3] as usize);
        if 4 + body_len > data.len() {
            break;
        }
        let body = &data[4..4 + body_len];
        // The first NewSessionTicket is the one this connection keeps: its
        // PSK is the last derivation from the master secret.
        if msg_type == 4
        /* HT_NEW_SESSION_TICKET */
        && !conn.session_ticket_handled
        {
            if let Some(parsed) = parse_new_session_ticket(body) {
                let _ = parsed.lifetime_s;
                let _ = parsed; // surfaced via the conn-level callback
                                // Derive the per-ticket PSK = HKDF-Expand-Label(
                                //   resumption_master_secret, "resumption", ticket_nonce, hash_len
                                // ). For that we need the RMS — derive it now from
                                // master_secret + client Finished hash if not already.
                                // The client uses its own server_finished_hash plus the
                                // post-finished transcript update — for simplicity we
                                // re-derive RMS using the current transcript hash
                                // (which on the client at this point includes its own
                                // Finished, equivalent to the server's view).
                conn.session_ticket_handled = true;
                // Stash identity + parsed bytes on the conn for the
                // outer pump to copy into the client_tickets cache.
                let id_len = parsed.ticket.len().min(conn.psk_identity.len());
                conn.psk_identity[..id_len].copy_from_slice(&parsed.ticket[..id_len]);
                conn.psk_identity_len = id_len as u8;
                // PSK derivation: needs RMS + nonce. Compute RMS from
                // current key_schedule + transcript.
                let hl = conn.driver.suite.hash_len();
                let mut rms = [0u8; 48];
                let transcript_hash = match &conn.driver.transcript {
                    Some(t) => t.current_hash(),
                    None => return,
                };
                if let Some(ks) = conn.driver.key_schedule.as_mut() {
                    ks.derive_resumption_master(&transcript_hash[..hl], &mut rms[..hl]);
                    ks.wipe_master();
                    let mut psk = [0u8; 48];
                    ks.ticket_psk(&rms[..hl], parsed.nonce, &mut psk[..hl]);
                    conn.psk[..hl].copy_from_slice(&psk[..hl]);
                    conn.psk_len = hl as u8;
                }
            }
        }
        data = &data[4 + body_len..];
    }
}

// ---------------------------------------------------------------------
// Outbound drain — pull queued handshake bytes, frame as CRYPTO,
// pack into a packet of the appropriate EncLevel, send via UDP.
// ---------------------------------------------------------------------

fn current_send_level(conn: &QuicConnection) -> EncLevel {
    if conn.one_rtt.keys_set
        && (matches!(conn.driver.hs_state, HandshakeState::Complete)
            || matches!(conn.driver.hs_state, HandshakeState::ClientDeriveAppKeys)
            || matches!(conn.driver.hs_state, HandshakeState::DeriveAppKeys))
    {
        EncLevel::OneRtt
    } else if conn.handshake.keys_set {
        EncLevel::Handshake
    } else {
        EncLevel::Initial
    }
}

/// What a packet may carry besides its space's ACK. A frame is packed when
/// its field allows it and something of its kind waits.
#[derive(Clone, Copy)]
struct Fill {
    /// Every frame that elicits an acknowledgement but the two below.
    control: bool,
    /// STREAM frames.
    streams: bool,
    /// DATAGRAM frames, and whether STREAM frames are packed before them.
    datagrams: bool,
    streams_first: bool,
    /// Most bytes of frames, however much a packet has room for.
    room: usize,
}

impl Fill {
    const ALL: Self = Self {
        control: true,
        streams: true,
        datagrams: true,
        streams_first: false,
        room: usize::MAX,
    };
    /// An acknowledgement alone: congestion control or a full sent-packet
    /// ring holds the rest, and an ACK is not congestion-controlled (RFC
    /// 9002 §A.1, §7).
    const ACK: Self = Self {
        control: false,
        streams: false,
        datagrams: false,
        ..Self::ALL
    };
}

unsafe fn drain_outbound(s: &mut QuicState, idx: usize) {
    // A connection that the packet just read ended sends nothing but its
    // CONNECTION_CLOSE, and none when the peer closed it (RFC 9000 §10.2).
    if !matches!(
        s.conns[idx].phase,
        ConnPhase::Handshaking | ConnPhase::Established
    ) {
        return;
    }
    // Migration: emit dedicated, destination-scoped path-validation
    // packets FIRST and separately, each alone in its packet so it can be
    // expanded to prove the path (RFC 9000 §8.2).
    //  • PATH_CHALLENGE → the path under validation.
    //  • PATH_RESPONSE  → the path the peer's PATH_CHALLENGE arrived on
    //    (`path_response_to_*`), which may differ from `peer` when the
    //    peer is probing a new path during its own migration.
    //  • PATH_CHALLENGE → the previous path after a migration (§9.3.3).
    if s.conns[idx].path_validating && s.conns[idx].path_challenge_tx_pending {
        emit_path_challenge(s, idx);
    }
    if s.conns[idx].path_response_tx_pending {
        emit_path_response(s, idx);
    }
    if s.conns[idx].old_path_validating && s.conns[idx].old_path_challenge_tx_pending {
        emit_old_path_challenge(s, idx);
    }
    loop {
        // CRYPTO bytes the driver produces move into the connection's own
        // send buffer for their space, where they stay until the peer
        // acknowledges them: a lost range is sent again in a new packet.
        move_driver_crypto(&mut s.conns[idx]);

        let level;
        let mut fill = Fill::ALL;
        // Read only for a session that sends datagrams, whose room for them
        // is a matter of time.
        let now_ms = if s.conns[idx].dgram_used_ms != 0 {
            dev_millis(&*s.syscalls)
        } else {
            0
        };
        {
            let conn = &s.conns[idx];

            // Survey 1-RTT ack-eliciting work pending across every
            // source: HANDSHAKE_DONE, the abrupt-termination and credit
            // frames of both stream pools and of the connection, stream
            // data, and datagrams. Each adds ack-eliciting frames to the
            // packet and so must be gated by congestion control under
            // RFC 9002 §7.
            let has_extra_pending = {
                let mut found = false;
                let mut k = 0;
                while k < MAX_UNI_STREAMS {
                    let st = &conn.uni_streams[k];
                    if st.allocated
                        && ((st.locally_initiated && st.flow.send_blocked_pending)
                            || (st.abort.reset_pending && !st.abort.reset_emitted)
                            || (st.abort.stop_pending && !st.abort.stop_emitted)
                            || st.flow.recv_max_data_tx_pending)
                    {
                        found = true;
                        break;
                    }
                    k += 1;
                }
                if !found {
                    let mut k = 0;
                    while k < MAX_BIDI_STREAMS {
                        let st = &conn.bidi_streams[k];
                        if st.allocated
                            && (st.flow.send_blocked_pending
                                || (st.abort.reset_pending && !st.abort.reset_emitted)
                                || (st.abort.stop_pending && !st.abort.stop_emitted)
                                || st.flow.recv_max_data_tx_pending)
                        {
                            found = true;
                            break;
                        }
                        k += 1;
                    }
                }
                if !found {
                    found = conn.max_streams_tx_pending
                        || conn.max_streams_uni_tx_pending
                        || conn.max_data_tx_pending
                        || conn.data_blocked_pending
                        || conn.streams_blocked_bidi_pending
                        || conn.streams_blocked_uni_pending;
                }
                found
            };
            let control = conn.pending_handshake_done
                || conn.retire_tx_pending()
                || conn.ping_pending
                || conn.crypto_send[2].has_pending()
                || has_extra_pending
                || conn.new_cid_tx_pending;
            // Stream data waits its turn while the session keeps room for
            // datagrams, save what a probe brings again (RFC 9002 §6.2.4).
            let probe = conn.pto_probes > 0;
            let streams = conn.stream_data_waits();
            let stream_bytes = if streams && conn.keeps_datagram_room(now_ms) {
                Some(conn.stream_bytes_in_flight())
            } else {
                None
            };
            let streams_go = streams
                && (probe || stream_bytes.is_none_or(|bytes| conn.stream_share_left(bytes)));
            // When stream data that may go is due its turn, datagrams wait
            // until the window has room for a full packet, and that packet
            // is filled with stream data first. Without this, datagrams
            // that take every byte as it frees would hold it up for good.
            // The turn needs no timer: whatever the window holds back waits
            // for a packet in flight, whose acknowledgement or loss timer
            // wakes the sender.
            let streams_turn = stream_bytes.is_some() && streams_go && conn.stream_turn_due(now_ms);
            let datagrams = conn.dgram_tx.smallest();

            // Initial and Handshake packets are exempt from congestion
            // control so an early window collapse cannot deadlock the
            // handshake; every ack-eliciting 1-RTT packet is gated
            // (RFC 9002 §7), except a probe a timeout owes (§6.2.4): it
            // goes when the window has room for a full packet. A datagram
            // is worth little late, so for one it is the packet's real
            // size that has to fit, and the control frames that wait go
            // with it.
            let init_ok = conn.space_usable(EncLevel::Initial);
            let hs_ok = conn.space_usable(EncLevel::Handshake);
            let init_data =
                init_ok && (conn.crypto_send[0].has_pending() || conn.hs_ping_pending[0]);
            let hs_data = hs_ok && (conn.crypto_send[1].has_pending() || conn.hs_ping_pending[1]);
            let one_rtt_ok = conn.space_usable(EncLevel::OneRtt);
            let one_rtt_data = one_rtt_ok && (control || streams_go || datagrams.is_some());
            let full_room = probe || conn.cc_can_send(MAX_DATAGRAM_SIZE);
            let window_left = window_payload_room(conn);
            let datagram_fits = one_rtt_ok
                && !streams_turn
                && datagrams.is_some_and(|len| DATAGRAM_FRAME_HEADER + len <= window_left);

            // The lowest space with anything to send goes first.
            let elicits = if init_data || (init_ok && conn.initial.ack_pending) {
                level = EncLevel::Initial;
                init_data
            } else if hs_data || (hs_ok && conn.handshake.ack_pending) {
                level = EncLevel::Handshake;
                hs_data
            } else if one_rtt_data && full_room {
                level = EncLevel::OneRtt;
                fill.streams = streams_go;
                fill.streams_first = probe || streams_turn;
                true
            } else if datagram_fits {
                level = EncLevel::OneRtt;
                fill.streams = false;
                fill.room = window_left;
                true
            } else if conn.one_rtt.ack_pending && one_rtt_ok {
                level = EncLevel::OneRtt;
                fill = Fill::ACK;
                false
            } else {
                return;
            };

            // Ring-full back-pressure gate. An ack-eliciting packet needs a
            // free slot in its space's sent-packet ring, or incoming ACKs
            // could no longer find it and `bytes_in_flight` would never be
            // credited back. Pure-ACK packets aren't tracked, so a pending
            // ACK still ships.
            if elicits {
                let space = match level {
                    EncLevel::Initial => &conn.initial,
                    EncLevel::Handshake => &conn.handshake,
                    EncLevel::OneRtt => &conn.one_rtt,
                };
                if !space.has_free_sent_slot() {
                    if space.ack_pending {
                        fill = Fill::ACK;
                    } else {
                        return;
                    }
                }
            }
        }
        if !emit_crypto_packet(s, idx, level, fill) {
            // No packet went on the wire — the channel, the path's
            // allowance, or a build failure held it. The pending state
            // survives for the next tick; looping would only rebuild the
            // same refusal.
            return;
        }
    }
}

/// Move what the handshake driver has produced into the send buffer of the
/// space it belongs to, as much as fits. What does not fit waits in the
/// driver until acknowledgements free room.
unsafe fn move_driver_crypto(conn: &mut QuicConnection) {
    let n = conn.driver.out_len;
    if n == 0 {
        return;
    }
    let i = space_index(current_send_level(conn));
    let n = n.min(conn.crypto_send[i].space());
    if n == 0 {
        return;
    }
    let mut moved = [0u8; QUIC_CRYPTO_BUF];
    moved[..n].copy_from_slice(&conn.driver.out_buf[..n]);
    if conn.crypto_send[i].stage(&moved[..n]) {
        let remain = conn.driver.out_len - n;
        conn.driver.out_buf.copy_within(n..n + remain, 0);
        conn.driver.out_len = remain;
    }
}

/// RFC 9001 §6 key update — INITIATION. The responder path (flipping on
/// receipt of a new peer phase) lives in `drain_inbound_one`. Initiation is
/// a protocol exchange with prerequisites: only after handshake
/// confirmation, only when any prior update has been acknowledged, and only
/// when the operational knob asks for it. It flips the phase, promotes the
/// pre-derived next-phase keys to current, retains the previous read keys
/// until the peer has followed and the reordering window after that is
/// over, and pre-derives the following generation. The packet-number
/// reservation is NOT reset.
/// A packet that failed authentication, counted against the AEAD
/// integrity limit (RFC 9001 §6.6): past it the connection ends rather
/// than let forgeries accumulate against the key.
fn count_aead_failure(conn: &mut QuicConnection) {
    conn.aead_failures = conn.aead_failures.saturating_add(1);
    if conn.aead_failures > AEAD_INTEGRITY_LIMIT && conn.phase == ConnPhase::Established {
        conn.fail(ERR_AEAD_LIMIT);
    }
}

/// Begin a key update when `threshold` packets have gone out in the
/// current phase, and in any case before the AEAD confidentiality limit
/// (RFC 9001 §6.6) is reached; a connection that cannot rotate by then
/// ends with AEAD_LIMIT_REACHED.
unsafe fn maybe_initiate_key_update(conn: &mut QuicConnection, threshold: u32) {
    let threshold = if threshold == 0 {
        AEAD_CONFIDENTIALITY_LIMIT
    } else {
        threshold.min(AEAD_CONFIDENTIALITY_LIMIT)
    };
    // An endpoint that only acknowledges draws no acknowledgement of its
    // own packets, and an update waits for one: a PING asks for it, once a
    // phase, half way to the threshold and never in the phase's first
    // packet.
    if conn.key_update_awaiting_ack && conn.one_rtt_pkts_since_phase == (threshold / 2).max(1) {
        conn.ping_pending = true;
    }
    if !conn.one_rtt.keys_set || conn.one_rtt_pkts_since_phase < threshold {
        return;
    }
    if !conn.handshake_confirmed || !conn.one_rtt.next_keys_ready || conn.key_update_awaiting_ack {
        if conn.one_rtt_pkts_since_phase >= AEAD_CONFIDENTIALITY_LIMIT {
            conn.fail(ERR_AEAD_LIMIT);
        }
        return;
    }
    promote_key_phase(conn);
}

/// Build and send one packet in `level`'s space: its ACK, then a CRYPTO
/// frame from the space's send buffer (a repair of a lost range first),
/// then — at 1-RTT — every other pending frame `fill` allows.
///
/// Returns whether a packet went on the wire. When it did not, no state
/// moved and the caller must not loop back into the same emit this tick;
/// what was pending retries on a later one. Every mutation (packet number,
/// ACK state, send buffers, pending flags) is deferred to the success path
/// so a build or send failure leaves no "sent" residue.
unsafe fn emit_crypto_packet(s: &mut QuicState, idx: usize, level: EncLevel, fill: Fill) -> bool {
    let sys = &*s.syscalls;

    // 1-RTT emission is gated by the send packet-number reservation and is
    // where a key update is initiated (both RFC 9001 §6 and §13.7.2 apply
    // only to the 1-RTT space). Initiation happens before the packet is
    // built so it goes out under the new phase; the reservation gate holds
    // emission when the granted blocks are spent rather than reusing a
    // number.
    if matches!(level, EncLevel::OneRtt) {
        // Strict-profile send horizon: a mirrored flow in
        // crash-continuous profile withholds the packet until its
        // DELTA_ACK returns, so a takeover retransmits identical
        // ciphertext rather than emitting bytes the standby never saw.
        if s.conns[idx].cont_emission_held {
            return false;
        }
        let phase_before = s.conns[idx].one_rtt.key_phase;
        maybe_initiate_key_update(&mut s.conns[idx], s.key_update_pkts);
        if s.conns[idx].one_rtt.key_phase != phase_before && s.conns[idx].cont_mirror {
            let cont_out = s.cont_out;
            if mirror_key_phase(sys, cont_out, &mut s.conns[idx]) == 0 {
                mirror_abandon(sys, cont_out, &mut s.conns[idx]);
            }
        }
        if !s.conns[idx].one_rtt_pn_ok() {
            s.reservation_exhausted_stall = s.reservation_exhausted_stall.wrapping_add(1);
            return false;
        }
    }

    // Snapshot necessary fields out of the connection so we can build
    // payloads without holding a borrow on the conn during send.
    let frame_budget = packet_payload_budget(&s.conns[idx], level)
        .min(QUIC_DGRAM_MAX)
        .min(fill.room);
    let (our_cid, our_cid_len, peer_cid, peer_cid_len, peer, is_server) = {
        let conn = &s.conns[idx];
        (
            conn.our_cid,
            conn.our_cid_len,
            conn.peer_cid,
            conn.peer_cid_len,
            // Data/ACK/CRYPTO always go to the validated active path
            // (`peer`). RFC 9000 §9.3.3: non-probing frames are NEVER sent
            // to an unvalidated candidate — the PATH_CHALLENGE probe is the
            // only thing that reaches the candidate, via the dedicated
            // `emit_path_challenge`. So a spoofed/stray packet bearing the
            // connection's DCID can't redirect application traffic; at most
            // it triggers a probe (which only the real peer at the
            // candidate can answer).
            conn.peer,
            conn.is_server,
        )
    };

    // Assemble the cleartext payload: optional ACK frame + optional
    // CRYPTO frame + (Initial-only) PADDING to ≥1200 bytes.
    //
    // Connection-state mutations (clearing pending_handshake_done,
    // zeroing per-stream send_buf_len, advancing offsets, advancing
    // PNs, clearing ack_pending) are deferred to the success path at
    // the bottom of this function so a packet-build failure doesn't
    // leak "sent" state for bytes that never made it onto the wire.
    // Every frame below checks its room against `payload`, so bounding the
    // slice bounds the datagram.
    let mut payload_buf = [0u8; QUIC_DGRAM_MAX];
    let payload = &mut payload_buf[..frame_budget];
    let mut payload_len = 0;

    // ACK frame (if a packet number space has unacknowledged ACK).
    let mut had_ack = false;
    {
        let conn = &s.conns[idx];
        let space = match level {
            EncLevel::Initial => &conn.initial,
            EncLevel::Handshake => &conn.handshake,
            EncLevel::OneRtt => &conn.one_rtt,
        };
        if space.ack_pending && space.ack_tracker.count > 0 {
            // The delay since the largest acknowledged packet arrived —
            // under a strict continuity pairing, the time it was held for
            // the standby included.
            let ack_delay = space.ack_tracker.ack_delay_field(dev_millis(sys));
            let n = build_ack_frame(&space.ack_tracker, ack_delay, &mut payload[payload_len..]);
            if n > 0 {
                payload_len += n;
                had_ack = true;
            }
        }
    }
    if had_ack && matches!(level, EncLevel::OneRtt) {
        // The ACK covers the largest number received, so a packet of the
        // peer's current phase: it may update keys again (RFC 9001 §6.1).
        s.conns[idx].peer_phase_acked = true;
    }

    // CRYPTO frame, from the space's send buffer: a repair of a lost range
    // first, then new bytes. RFC 9000 §7.5 permits — and a certificate
    // chain requires — a flight split across packets at increasing
    // offsets; `stream_room` keeps each packet within one datagram.
    let mut had_crypto = false;
    let mut crypto_off: u64 = 0;
    let mut crypto_len: usize = 0;
    if fill.control {
        let send = &s.conns[idx].crypto_send[space_index(level)];
        if let Some((off, data, _)) = send.next_chunk(stream_room(frame_budget, payload_len)) {
            let mut frame_buf = [0u8; QUIC_DGRAM_MAX];
            let n = build_crypto(off, data, &mut frame_buf);
            if !data.is_empty() && n > 0 && payload_len + n <= payload.len() {
                payload[payload_len..payload_len + n].copy_from_slice(&frame_buf[..n]);
                payload_len += n;
                had_crypto = true;
                crypto_off = off;
                crypto_len = data.len();
            }
        }
    }

    // PING in the Initial / Handshake space: the probe a timeout owes when
    // there is nothing else to send there.
    let mut had_hs_ping = false;
    if !matches!(level, EncLevel::OneRtt)
        && fill.control
        && !had_crypto
        && s.conns[idx].hs_ping_pending[space_index(level)]
        && payload_len < payload.len()
    {
        payload[payload_len] = FRAME_PING;
        payload_len += 1;
        had_hs_ping = true;
    }

    // HANDSHAKE_DONE (1-RTT only, server-only, queued at Complete).
    let mut had_handshake_done = false;
    if matches!(level, EncLevel::OneRtt)
        && fill.control
        && s.conns[idx].pending_handshake_done
        && payload_len < payload.len()
    {
        payload[payload_len] = FRAME_HANDSHAKE_DONE;
        payload_len += 1;
        had_handshake_done = true;
    }

    // PING: the probe a timeout owes when nothing else would elicit an
    // acknowledgement (RFC 9002 §6.2.4).
    let mut had_ping = false;
    if matches!(level, EncLevel::OneRtt)
        && fill.control
        && s.conns[idx].ping_pending
        && payload_len < payload.len()
    {
        payload[payload_len] = FRAME_PING;
        payload_len += 1;
        had_ping = true;
    }

    // STREAM frames. On the transparent (no-ALPN) surface there is one
    // stream, held in the connection's single-stream send buffer; on the
    // framed mux surface every stream is a pool slot and several may be
    // packed into one packet.
    //
    // Slots are visited round-robin from a rotating cursor rather than
    // always from index 0, so one busy stream cannot starve the others:
    // a stream that always fills the packet would otherwise be the only
    // one ever emitted.
    let mut had_main_stream = false;
    let mut main_stream_off: u64 = 0;
    let mut main_stream_buf_len: usize = 0;
    let mut main_stream_fin_emitted = false;
    let mut had_uni_stream = [false; MAX_UNI_STREAMS];
    let mut uni_stream_off = [0u64; MAX_UNI_STREAMS];
    let mut uni_stream_buf_len = [0usize; MAX_UNI_STREAMS];
    let mut uni_stream_fin_emitted = [false; MAX_UNI_STREAMS];
    let mut had_uni_reset = [false; MAX_UNI_STREAMS];
    let mut had_uni_stop = [false; MAX_UNI_STREAMS];
    let mut had_bidi_stream = [false; MAX_BIDI_STREAMS];
    let mut bidi_stream_off = [0u64; MAX_BIDI_STREAMS];
    let mut bidi_stream_buf_len = [0usize; MAX_BIDI_STREAMS];
    let mut bidi_stream_fin_emitted = [false; MAX_BIDI_STREAMS];
    let mut had_bidi_reset = [false; MAX_BIDI_STREAMS];
    let mut had_bidi_stop = [false; MAX_BIDI_STREAMS];
    let mut had_bidi_max_stream_data = [false; MAX_BIDI_STREAMS];
    let mut had_bidi_blocked = [false; MAX_BIDI_STREAMS];
    let mut had_uni_blocked = [false; MAX_UNI_STREAMS];
    let mut had_uni_max_stream_data = [false; MAX_UNI_STREAMS];
    let mut had_max_streams = false;
    let mut had_max_streams_uni = false;
    let mut had_max_data = false;
    let mut had_data_blocked = false;
    let mut had_streams_blocked_bidi = false;
    let mut had_streams_blocked_uni = false;
    let mut datagrams = PackedDatagrams::NONE;
    if matches!(level, EncLevel::OneRtt) && fill.control {
        let conn = &s.conns[idx];
        // Credit frames first: they are small, and a peer blocked on
        // stream count or window cannot make progress until they land.
        if conn.max_streams_tx_pending {
            let mut frame_buf = [0u8; 16];
            let n = build_max_streams_bidi(conn.max_streams_bidi_granted, &mut frame_buf);
            if n > 0 && payload_len + n <= payload.len() {
                payload[payload_len..payload_len + n].copy_from_slice(&frame_buf[..n]);
                payload_len += n;
                had_max_streams = true;
            }
        }
        if conn.max_streams_uni_tx_pending {
            let mut frame_buf = [0u8; 16];
            let n = build_max_streams_uni(conn.max_streams_uni_granted, &mut frame_buf);
            if n > 0 && payload_len + n <= payload.len() {
                payload[payload_len..payload_len + n].copy_from_slice(&frame_buf[..n]);
                payload_len += n;
                had_max_streams_uni = true;
            }
        }
        if conn.max_data_tx_pending {
            let mut frame_buf = [0u8; 16];
            let n = build_max_data(conn.recv_max_data, &mut frame_buf);
            if n > 0 && payload_len + n <= payload.len() {
                payload[payload_len..payload_len + n].copy_from_slice(&frame_buf[..n]);
                payload_len += n;
                had_max_data = true;
            }
        }
        // Blocked signalling: tell the peer we wanted to write or open
        // and could not, so a stall has a cause on both sides.
        if conn.data_blocked_pending {
            let mut frame_buf = [0u8; 16];
            let n = build_data_blocked(conn.send_max_data, &mut frame_buf);
            if n > 0 && payload_len + n <= payload.len() {
                payload[payload_len..payload_len + n].copy_from_slice(&frame_buf[..n]);
                payload_len += n;
                had_data_blocked = true;
            }
        }
        if conn.streams_blocked_bidi_pending {
            let mut frame_buf = [0u8; 16];
            let n = build_streams_blocked(true, conn.peer_max_streams_bidi, &mut frame_buf);
            if n > 0 && payload_len + n <= payload.len() {
                payload[payload_len..payload_len + n].copy_from_slice(&frame_buf[..n]);
                payload_len += n;
                had_streams_blocked_bidi = true;
            }
        }
        if conn.streams_blocked_uni_pending {
            let mut frame_buf = [0u8; 16];
            let n = build_streams_blocked(false, conn.peer_max_streams_uni, &mut frame_buf);
            if n > 0 && payload_len + n <= payload.len() {
                payload[payload_len..payload_len + n].copy_from_slice(&frame_buf[..n]);
                payload_len += n;
                had_streams_blocked_uni = true;
            }
        }
        // DATAGRAM frames before the stream pools: what they carry is of
        // use only while it is fresh. The control frames still to come keep
        // their room, so no run of datagrams holds one of those back.
        if fill.datagrams && !fill.streams_first {
            let end = payload.len().saturating_sub(late_control_room(conn));
            let room = payload.get_mut(payload_len..end).unwrap_or_default();
            datagrams = pack_datagrams(&conn.dgram_tx, room);
            payload_len += datagrams.len;
        }
        if !conn.framed_app_surface && fill.streams {
            if let Some((off, data, fin)) = conn
                .stream_send
                .next_chunk(stream_room(frame_budget, payload_len))
            {
                let mut frame_buf = [0u8; QUIC_DGRAM_MAX];
                let n = build_stream(0, off, fin, data, &mut frame_buf);
                if (!data.is_empty() || fin) && n > 0 && payload_len + n <= payload.len() {
                    payload[payload_len..payload_len + n].copy_from_slice(&frame_buf[..n]);
                    payload_len += n;
                    had_main_stream = true;
                    main_stream_off = off;
                    main_stream_buf_len = data.len();
                    main_stream_fin_emitted = fin;
                }
            }
        }
        // Bidirectional pool slots, round-robin from the cursor.
        let mut step = 0;
        while step < MAX_BIDI_STREAMS {
            let k = (conn.tx_cursor_bidi as usize + step) % MAX_BIDI_STREAMS;
            step += 1;
            let slot = &conn.bidi_streams[k];
            if !slot.allocated {
                continue;
            }
            // An abrupt reset supersedes any queued bytes: those bytes
            // were discarded when the application asked for the reset.
            if slot.abort.reset_pending && !slot.abort.reset_emitted {
                let mut fb = [0u8; 32];
                let n = build_reset_stream(
                    slot.stream_id,
                    slot.abort.reset_error,
                    slot.send.sent,
                    &mut fb,
                );
                if n > 0 && payload_len + n <= payload.len() {
                    payload[payload_len..payload_len + n].copy_from_slice(&fb[..n]);
                    payload_len += n;
                    had_bidi_reset[k] = true;
                }
                continue;
            }
            if slot.abort.stop_pending && !slot.abort.stop_emitted {
                let mut fb = [0u8; 32];
                let n = build_stop_sending(slot.stream_id, slot.abort.stop_error, &mut fb);
                if n > 0 && payload_len + n <= payload.len() {
                    payload[payload_len..payload_len + n].copy_from_slice(&fb[..n]);
                    payload_len += n;
                    had_bidi_stop[k] = true;
                }
            }
            if slot.flow.recv_max_data_tx_pending {
                let mut fb = [0u8; 24];
                let n = build_max_stream_data(slot.stream_id, slot.flow.recv_max_data, &mut fb);
                if n > 0 && payload_len + n <= payload.len() {
                    payload[payload_len..payload_len + n].copy_from_slice(&fb[..n]);
                    payload_len += n;
                    had_bidi_max_stream_data[k] = true;
                }
            }
            if slot.flow.send_blocked_pending {
                let mut fb = [0u8; 24];
                let n = build_stream_data_blocked(slot.stream_id, slot.flow.send_max_data, &mut fb);
                if n > 0 && payload_len + n <= payload.len() {
                    payload[payload_len..payload_len + n].copy_from_slice(&fb[..n]);
                    payload_len += n;
                    had_bidi_blocked[k] = true;
                }
            }
            let chunk = if fill.streams {
                slot.send.next_chunk(stream_room(frame_budget, payload_len))
            } else {
                None
            };
            if let Some((off, data, fin)) = chunk {
                let mut frame_buf = [0u8; QUIC_DGRAM_MAX];
                let n = build_stream(slot.stream_id, off, fin, data, &mut frame_buf);
                if (!data.is_empty() || fin) && n > 0 && payload_len + n <= payload.len() {
                    payload[payload_len..payload_len + n].copy_from_slice(&frame_buf[..n]);
                    payload_len += n;
                    had_bidi_stream[k] = true;
                    bidi_stream_off[k] = off;
                    bidi_stream_buf_len[k] = data.len();
                    bidi_stream_fin_emitted[k] = fin;
                }
            }
        }
        // Unidirectional pool slots, likewise round-robin.
        let mut step = 0;
        while step < MAX_UNI_STREAMS {
            let k = (conn.tx_cursor_uni as usize + step) % MAX_UNI_STREAMS;
            step += 1;
            let slot = &conn.uni_streams[k];
            if !slot.allocated {
                continue;
            }
            if slot.locally_initiated && slot.abort.reset_pending && !slot.abort.reset_emitted {
                let mut fb = [0u8; 32];
                let n = build_reset_stream(
                    slot.stream_id,
                    slot.abort.reset_error,
                    slot.send.sent,
                    &mut fb,
                );
                if n > 0 && payload_len + n <= payload.len() {
                    payload[payload_len..payload_len + n].copy_from_slice(&fb[..n]);
                    payload_len += n;
                    had_uni_reset[k] = true;
                }
                continue;
            }
            if !slot.locally_initiated && slot.abort.stop_pending && !slot.abort.stop_emitted {
                let mut fb = [0u8; 32];
                let n = build_stop_sending(slot.stream_id, slot.abort.stop_error, &mut fb);
                if n > 0 && payload_len + n <= payload.len() {
                    payload[payload_len..payload_len + n].copy_from_slice(&fb[..n]);
                    payload_len += n;
                    had_uni_stop[k] = true;
                }
            }
            if !slot.locally_initiated && slot.flow.recv_max_data_tx_pending {
                let mut fb = [0u8; 24];
                let n = build_max_stream_data(slot.stream_id, slot.flow.recv_max_data, &mut fb);
                if n > 0 && payload_len + n <= payload.len() {
                    payload[payload_len..payload_len + n].copy_from_slice(&fb[..n]);
                    payload_len += n;
                    had_uni_max_stream_data[k] = true;
                }
            }
            if slot.locally_initiated && slot.flow.send_blocked_pending {
                let mut fb = [0u8; 24];
                let n = build_stream_data_blocked(slot.stream_id, slot.flow.send_max_data, &mut fb);
                if n > 0 && payload_len + n <= payload.len() {
                    payload[payload_len..payload_len + n].copy_from_slice(&fb[..n]);
                    payload_len += n;
                    had_uni_blocked[k] = true;
                }
            }
            let chunk = if fill.streams && slot.locally_initiated {
                slot.send.next_chunk(stream_room(frame_budget, payload_len))
            } else {
                None
            };
            if let Some((off, data, fin)) = chunk {
                let mut frame_buf = [0u8; 384];
                let n = build_stream(slot.stream_id, off, fin, data, &mut frame_buf);
                if (!data.is_empty() || fin) && n > 0 && payload_len + n <= payload.len() {
                    payload[payload_len..payload_len + n].copy_from_slice(&frame_buf[..n]);
                    payload_len += n;
                    had_uni_stream[k] = true;
                    uni_stream_off[k] = off;
                    uni_stream_buf_len[k] = data.len();
                    uni_stream_fin_emitted[k] = fin;
                }
            }
        }
    }

    // PATH_RESPONSE is NOT packed here. RFC 9000 §8.2.2 requires it be
    // sent on the path the PATH_CHALLENGE arrived on (which may not be
    // the validated `peer`), so it is emitted as a dedicated,
    // destination-scoped packet by `emit_path_response`. PATH_CHALLENGE
    // is likewise dedicated (`emit_path_challenge`, §9.3.3 anti-hijack).

    // NEW_CONNECTION_ID frame (RFC 9000 §19.15, 1-RTT). Issues the spare
    // local CID + its stateless-reset token. The pending flag is cleared
    // in the deferred post-SEND block (only after the packet is on the
    // wire), so a build/send failure re-emits it next tick rather than
    // losing the spare CID. The peer ACKs it like any ack-eliciting frame.
    let mut had_new_cid = false;
    if matches!(level, EncLevel::OneRtt) && fill.control && s.conns[idx].new_cid_tx_pending {
        let seq = s.conns[idx].alt_cid_seq;
        let clen = s.conns[idx].alt_cid_len as usize;
        let mut cid = [0u8; MAX_CID_LEN];
        cid[..clen].copy_from_slice(&s.conns[idx].alt_cid[..clen]);
        let token = s.conns[idx].alt_cid_reset_token;
        let mut fb = [0u8; 64];
        // retire_prior_to = 0 (don't retire any existing CID).
        let n = build_new_connection_id(seq, 0, &cid[..clen], &token, &mut fb);
        if n > 0 && payload_len + n <= payload.len() {
            payload[payload_len..payload_len + n].copy_from_slice(&fb[..n]);
            payload_len += n;
            had_new_cid = true; // ack-eliciting
        }
    }

    // RETIRE_CONNECTION_ID (RFC 9000 §19.16, 1-RTT): a peer connection ID
    // this endpoint has stopped using, after moving to a fresh one.
    let mut retired = [0u64; RETIRE_QUEUE];
    let mut retired_n = 0usize;
    if matches!(level, EncLevel::OneRtt) && fill.control {
        let conn = &s.conns[idx];
        while retired_n < conn.retire_len as usize {
            let seq = conn.retire_queue[retired_n];
            let mut fb = [0u8; 16];
            let n = build_retire_connection_id(seq, &mut fb);
            if n == 0 || payload_len + n > payload.len() {
                break;
            }
            payload[payload_len..payload_len + n].copy_from_slice(&fb[..n]);
            payload_len += n;
            retired[retired_n] = seq;
            retired_n += 1;
        }
    }
    let had_retire = retired_n > 0;

    if matches!(level, EncLevel::OneRtt) && fill.datagrams && fill.streams_first {
        let room = payload.get_mut(payload_len..).unwrap_or_default();
        datagrams = pack_datagrams(&s.conns[idx].dgram_tx, room);
        payload_len += datagrams.len;
    }

    if payload_len == 0 {
        return false;
    }

    // RFC 9000 §14.1: a client expands every datagram carrying an Initial
    // packet to at least 1200 bytes, and a server every one carrying an
    // ack-eliciting Initial. We pad the payload with 0x00 (PADDING) frames.
    let pad_to_min_initial =
        matches!(level, EncLevel::Initial) && (!is_server || had_crypto || had_hs_ping);

    let pn_len = 4;
    let dcid: &[u8] = match level {
        EncLevel::Initial => {
            // Client's first Initial carries the random "original DCID";
            // later packets use the server's SCID. Both end up in
            // `peer_cid` by the time we serialise.
            &peer_cid[..peer_cid_len as usize]
        }
        _ => &peer_cid[..peer_cid_len as usize],
    };
    let scid: &[u8] = &our_cid[..our_cid_len as usize];

    // Pre-compute total length to decide padding for Initial.
    // Token-length varint + token bytes need to be accounted for if
    // the client carries a Retry token.
    let token_inline_len =
        if matches!(level, EncLevel::Initial) && !is_server && s.conns[idx].retry_token_len > 0 {
            s.conns[idx].retry_token_len
        } else {
            0
        };
    if pad_to_min_initial {
        // RFC 9000 §14.1 cuts both ways: a client MUST expand a datagram
        // carrying an Initial to at least 1200 bytes, and a server MUST DISCARD
        // one that is smaller. So the estimate below must err HIGH on the
        // padding, never high on the header — an over-padded Initial is legal
        // (any size up to the path MTU), an under-padded one is invisible.
        //
        // "Invisible" is the whole difficulty: a short Initial draws no error
        // and no close, just silence, so it presents as packet loss. A peer
        // that retransmits and never gets a reply is the signature to look for.
        // Every size below is therefore the MINIMUM plausible one, so any
        // estimation error can only add padding.
        let token_len_size = 1;
        let est_length_size = 1;
        let hdr = 1
            + 4
            + 1
            + dcid.len()
            + 1
            + scid.len()
            + token_len_size
            + token_inline_len
            + est_length_size;
        let aead = pn_len + payload_len + 16;
        let total = hdr + aead;
        if total < INITIAL_MIN_DATAGRAM_LEN {
            // The payload's bound is exact where this estimate errs low,
            // so filling it is the 1200-byte datagram.
            let pad = (INITIAL_MIN_DATAGRAM_LEN - total).min(payload.len() - payload_len);
            payload_len += pad;
        }
    }

    // Pick keys + hp + key_phase for this level. PN and crypto offset
    // are *read* here but the write-back is deferred until after
    // `build_*_packet` succeeds (see post-build state-mutation block
    // below) so a build failure doesn't burn a PN or skip CRYPTO bytes.
    let keys: QuicKeys;
    let pn: u64;
    let key_phase: u8;
    {
        let conn = &s.conns[idx];
        let space = match level {
            EncLevel::Initial => &conn.initial,
            EncLevel::Handshake => &conn.handshake,
            EncLevel::OneRtt => &conn.one_rtt,
        };
        keys = space.write_keys;
        pn = space.next_send_pn;
        key_phase = if matches!(level, EncLevel::OneRtt) {
            conn.one_rtt.key_phase
        } else {
            0
        };
    }
    let hp = keys.hp_aes;

    let mut pkt = [0u8; QUIC_DGRAM_MAX];
    // Retry token (client-side, post-Retry only) — included in the
    // header of every subsequent Initial packet (RFC 9000 §17.2.5).
    let mut token_buf = [0u8; MAX_RETRY_TOKEN_LEN];
    let token: &[u8] = if matches!(level, EncLevel::Initial)
        && !s.conns[idx].is_server
        && s.conns[idx].retry_token_len > 0
    {
        let t_len = s.conns[idx].retry_token_len;
        token_buf[..t_len].copy_from_slice(&s.conns[idx].retry_token[..t_len]);
        &token_buf[..t_len]
    } else {
        &[]
    };
    let prot = PacketProtection {
        keys: &keys,
        hp: &hp,
        pn,
        pn_len,
    };
    let n = match level {
        EncLevel::Initial => {
            build_initial_packet(&prot, dcid, scid, token, &payload[..payload_len], &mut pkt)
        }
        EncLevel::Handshake => {
            build_handshake_packet(&prot, dcid, scid, &payload[..payload_len], &mut pkt)
        }
        EncLevel::OneRtt => {
            build_one_rtt_packet(&prot, key_phase, dcid, &payload[..payload_len], &mut pkt)
        }
    };
    if n == 0 {
        // Final packet build failed — leave every per-conn field
        // intact (PN, crypto offset, ack_pending, pending_handshake_done,
        // stream send buffers) so the next tick retries from a clean
        // state. Returning (false, 0) also signals drain_outbound to
        // bail this tick instead of looping on the same failure.
        return false;
    }

    // An unproven address limits what may be sent to it: no more than
    // three times what it has sent us (RFC 9000 §8, §9.3.1) — a client
    // before its first Handshake packet, a peer after migrating — and on a
    // new path nothing at all while the peer has left us no connection ID
    // for it (§9.3). The packet is held back like a full channel's, state
    // untouched.
    if s.conns[idx].amp_allowance(&peer) < n as u64
        || (matches!(level, EncLevel::OneRtt) && s.conns[idx].peer_cid_starved)
    {
        return false;
    }

    // Mirror a 1-RTT packet before it can reach the wire. Under the strict
    // profile it then stays off the wire until the standby confirms the
    // delta: the number is consumed and the ciphertext fixed here, and
    // `release_held` sends exactly these bytes later, so a takeover in
    // between retransmits what the peer may hold rather than something it
    // never saw. A mirror the channel cannot carry is abandoned, and the
    // packet goes out unmirrored.
    let mut held = false;
    if matches!(level, EncLevel::OneRtt) && s.conns[idx].cont_mirror {
        let cont_out = s.cont_out;
        let no = mirror_send(sys, cont_out, &mut s.conns[idx], pn, &pkt[..n]);
        if no == 0 {
            mirror_abandon(sys, cont_out, &mut s.conns[idx]);
        } else if mirror_strict(&s.conns[idx]) {
            s.conns[idx].cont_emission_held = true;
            s.conns[idx].cont_held_delta = no;
            held = true;
        }
    }
    if !held
        && !send_datagram(
            sys,
            s.net_out,
            &s.endpoint,
            &s.peer_name[..s.peer_name_len as usize],
            &peer,
            &pkt[..n],
            &mut s.net_scratch,
        )
    {
        // Channel backpressure — the packet did NOT make it onto the
        // wire. Leave every per-conn field intact (PN, crypto offset,
        // ack_pending, pending_handshake_done, stream send buffers,
        // new_cid_tx_pending) so the next tick rebuilds and re-sends the
        // same content. Returning (false, 0) also tells drain_outbound to
        // bail this tick rather than spin on the blocked channel.
        return false;
    }
    if !held {
        s.conns[idx].amp_charge(&peer, n);
    }
    // RFC 9001 §4.9.1: a client discards its Initial keys once it sends
    // its first Handshake packet.
    if matches!(level, EncLevel::Handshake) && !is_server {
        s.conns[idx].discard_space(EncLevel::Initial);
    }

    // ── Apply deferred state mutations ─────────────────────────────
    // Now that the packet is on the wire we can safely advance
    // sender-side state. Anything cleared here must have been
    // recorded into the local `had_*` flags above so a build failure
    // would have left the conn untouched.
    {
        let conn = &mut s.conns[idx];
        if had_handshake_done {
            conn.pending_handshake_done = false;
        }
        if had_max_streams {
            conn.max_streams_tx_pending = false;
        }
        if had_max_streams_uni {
            conn.max_streams_uni_tx_pending = false;
        }
        if had_max_data {
            conn.max_data_tx_pending = false;
        }
        if had_data_blocked {
            conn.data_blocked_pending = false;
            conn.data_blocked_at = conn.send_max_data;
        }
        if had_streams_blocked_bidi {
            conn.streams_blocked_bidi_pending = false;
            conn.streams_blocked_bidi_at = conn.peer_max_streams_bidi;
        }
        if had_streams_blocked_uni {
            conn.streams_blocked_uni_pending = false;
            conn.streams_blocked_uni_at = conn.peer_max_streams_uni;
        }
        let mut k = 0;
        while k < MAX_BIDI_STREAMS {
            if had_bidi_blocked[k] {
                let f = &mut conn.bidi_streams[k].flow;
                f.send_blocked_pending = false;
                f.blocked_at = f.send_max_data;
            }
            k += 1;
        }
        let mut k = 0;
        while k < MAX_UNI_STREAMS {
            if had_uni_blocked[k] {
                let f = &mut conn.uni_streams[k].flow;
                f.send_blocked_pending = false;
                f.blocked_at = f.send_max_data;
            }
            k += 1;
        }
        if had_new_cid {
            conn.new_cid_tx_pending = false;
        }
        if had_retire {
            // The queue drains from the front, which is what was packed.
            let n = conn.retire_len as usize;
            conn.retire_queue.copy_within(retired_n..n, 0);
            conn.retire_len = (n - retired_n) as u8;
        }
        if had_main_stream {
            conn.stream_send.on_sent(
                main_stream_off,
                main_stream_buf_len,
                main_stream_fin_emitted,
            );
        }
        if had_crypto {
            conn.crypto_send[space_index(level)].on_sent(crypto_off, crypto_len, false);
        }
        // A datagram goes once: its packet is not repeated when it is lost
        // (RFC 9221 §5.2), and until that packet has left the application
        // may still replace it.
        for turn in datagrams.turns {
            conn.dgram_tx.sent(turn);
        }
        if had_hs_ping {
            conn.hs_ping_pending[space_index(level)] = false;
        }
        if had_ping {
            conn.ping_pending = false;
        }
        let mut k = 0;
        while k < MAX_UNI_STREAMS {
            if had_uni_reset[k] {
                conn.uni_streams[k].abort.reset_emitted = true;
                conn.uni_streams[k].abort.reset_pending = false;
            }
            if had_uni_stop[k] {
                conn.uni_streams[k].abort.stop_emitted = true;
                conn.uni_streams[k].abort.stop_pending = false;
            }
            if had_uni_max_stream_data[k] {
                conn.uni_streams[k].flow.recv_max_data_tx_pending = false;
            }
            if had_uni_stream[k] {
                conn.uni_streams[k].send.on_sent(
                    uni_stream_off[k],
                    uni_stream_buf_len[k],
                    uni_stream_fin_emitted[k],
                );
            }
            k += 1;
        }
        // Advance the round-robin cursors past whatever was served, so
        // the next packet starts with a different slot.
        conn.tx_cursor_uni = conn.tx_cursor_uni.wrapping_add(1) % MAX_UNI_STREAMS as u8;
        conn.tx_cursor_bidi = conn.tx_cursor_bidi.wrapping_add(1) % MAX_BIDI_STREAMS as u8;
        let mut k = 0;
        while k < MAX_BIDI_STREAMS {
            if had_bidi_reset[k] {
                conn.bidi_streams[k].abort.reset_emitted = true;
                conn.bidi_streams[k].abort.reset_pending = false;
            }
            if had_bidi_stop[k] {
                conn.bidi_streams[k].abort.stop_emitted = true;
                conn.bidi_streams[k].abort.stop_pending = false;
            }
            if had_bidi_max_stream_data[k] {
                conn.bidi_streams[k].flow.recv_max_data_tx_pending = false;
            }
            if had_bidi_stream[k] {
                conn.bidi_streams[k].send.on_sent(
                    bidi_stream_off[k],
                    bidi_stream_buf_len[k],
                    bidi_stream_fin_emitted[k],
                );
            }
            k += 1;
        }
        let space = match level {
            EncLevel::Initial => &mut conn.initial,
            EncLevel::Handshake => &mut conn.handshake,
            EncLevel::OneRtt => &mut conn.one_rtt,
        };
        space.next_send_pn = pn + 1;
        if had_ack {
            space.ack_pending = false;
        }
    }
    // Advance the 1-RTT reservation in lockstep with the emitted packet and
    // count it toward the current key phase (the key-update trigger).
    if matches!(level, EncLevel::OneRtt) {
        let c = &mut s.conns[idx];
        c.one_rtt_pn_commit();
        c.one_rtt_pkts_since_phase = c.one_rtt_pkts_since_phase.saturating_add(1);
    }

    // Retx tracking — stash the emitted bytes so a timer expiry can
    // resend them. If `last_emitted_len` is already nonzero we
    // overwrite with the latest packet (RFC 9002 §6.2 has us replay
    // the most recent ack-eliciting packet on PTO expiry).
    let now_ms = dev_millis(sys);
    // RFC 9002 §A.1 — a packet is "ack-eliciting" if it carries any
    // frame other than ACK / PADDING / CONNECTION_CLOSE. CRYPTO,
    // STREAM, PING, HANDSHAKE_DONE all qualify. We track this from
    // the local `had_*` flags so the post-mutation state (which has
    // already cleared `pending_handshake_done` / zeroed buf_len)
    // doesn't make us under-count bytes-in-flight.
    let mut had_pool_frame = false;
    {
        let mut k = 0;
        while k < MAX_UNI_STREAMS {
            if had_uni_stream[k]
                || had_uni_reset[k]
                || had_uni_stop[k]
                || had_uni_max_stream_data[k]
                || had_uni_blocked[k]
            {
                had_pool_frame = true;
                break;
            }
            k += 1;
        }
        if !had_pool_frame {
            let mut k = 0;
            while k < MAX_BIDI_STREAMS {
                if had_bidi_stream[k]
                    || had_bidi_reset[k]
                    || had_bidi_stop[k]
                    || had_bidi_max_stream_data[k]
                    || had_bidi_blocked[k]
                {
                    had_pool_frame = true;
                    break;
                }
                k += 1;
            }
        }
    }
    let ack_eliciting = had_crypto
        || had_hs_ping
        || had_ping
        || had_handshake_done
        || had_main_stream
        || had_pool_frame
        || had_max_streams
        || had_max_streams_uni
        || had_max_data
        || had_data_blocked
        || had_streams_blocked_bidi
        || had_streams_blocked_uni
        || datagrams.len > 0
        || had_new_cid
        || had_retire;
    // The idle timer restarts on a send only for the first ack-eliciting
    // packet since one was last received (RFC 9000 §10.1), so a PTO probe
    // each interval to a peer that is gone does not keep the connection
    // alive. A held packet is not sent yet: `release_held` applies the
    // rule when it reaches the wire.
    if ack_eliciting && !held && !s.conns[idx].eliciting_since_rx {
        s.conns[idx].last_activity_ms = dev_millis(sys);
        s.conns[idx].eliciting_since_rx = true;
    }
    let conn = &mut s.conns[idx];
    let space = match level {
        EncLevel::Initial => &mut conn.initial,
        EncLevel::Handshake => &mut conn.handshake,
        EncLevel::OneRtt => &mut conn.one_rtt,
    };
    // RFC 9002 §A.1, §6.1, §6.2 — loss detection / RTT / PTO all
    // operate on ack-eliciting packets. Pure-ACK / PADDING-only
    // packets are deliberately not tracked: peers aren't required to
    // ack them, replaying one as a PTO probe wouldn't elicit a peer
    // response (ACK isn't ack-eliciting), and inserting them into
    // the small `sent_packets` ring would evict still-unacked
    // ack-eliciting entries — leaving their bytes_in_flight stranded
    // when the corresponding ACK can no longer find them. A held one
    // is kept only as the bytes `release_held` sends later.
    if ack_eliciting || held {
        if n <= space.last_emitted.len() {
            core::ptr::copy_nonoverlapping(pkt.as_ptr(), space.last_emitted.as_mut_ptr(), n);
            space.last_emitted_len = n;
            space.last_emitted_pn = pn;
            space.last_emitted_ms = now_ms;
        }
        // The ring-full gate in `drain_outbound` ensures a free slot
        // exists by the time we get here for ack-eliciting packets.
        // The bool return is defense-in-depth: if the gate is ever
        // bypassed (e.g. PTO replay with a full ring), drop the
        // tracking entry rather than overwriting a live one. ACK
        // accounting may temporarily skip this packet — the peer's
        // ACK will return as a no-op `find_sent` miss.
        let slot = if ack_eliciting {
            space.record_sent(SentPacket {
                pn,
                bytes: n as u32,
                sent_ms: now_ms,
                ack_eliciting: true,
                in_flight: true,
                live: true,
            })
        } else {
            None
        };
        // Only a packet the ring tracks counts in flight: an ACK or a loss
        // credits bytes back by finding the record, so a packet it would
        // not find must not take them.
        if slot.is_some() {
            conn.bytes_in_flight = conn.bytes_in_flight.saturating_add(n as u64);
        }
        // What a lost 1-RTT packet has to be sent again from.
        if let (Some(slot), EncLevel::OneRtt) = (slot, level) {
            let mut frames = SentFrames::empty();
            let mut c = 0;
            let mut chunk = |stream: u8, stream_id: u64, off: u64, len: usize, fin: bool| {
                frames.chunks[c] = SentChunk {
                    stream,
                    fin,
                    len: len as u16,
                    off,
                    stream_id,
                };
                c += 1;
            };
            if had_main_stream {
                chunk(
                    CHUNK_MAIN,
                    0,
                    main_stream_off,
                    main_stream_buf_len,
                    main_stream_fin_emitted,
                );
            }
            if had_crypto {
                chunk(CHUNK_CRYPTO, 0, crypto_off, crypto_len, false);
            }
            let mut k = 0;
            while k < MAX_BIDI_STREAMS {
                if had_bidi_stream[k] {
                    let id = conn.bidi_streams[k].stream_id;
                    let (off, len, fin) = (
                        bidi_stream_off[k],
                        bidi_stream_buf_len[k],
                        bidi_stream_fin_emitted[k],
                    );
                    chunk(CHUNK_BIDI + k as u8, id, off, len, fin);
                }
                k += 1;
            }
            let mut k = 0;
            while k < MAX_UNI_STREAMS {
                if had_uni_stream[k] {
                    let id = conn.uni_streams[k].stream_id;
                    let (off, len, fin) = (
                        uni_stream_off[k],
                        uni_stream_buf_len[k],
                        uni_stream_fin_emitted[k],
                    );
                    chunk(CHUNK_UNI + k as u8, id, off, len, fin);
                }
                k += 1;
            }
            let mut ctrl = 0u128;
            for (had, bit) in [
                (had_handshake_done, CTRL_HANDSHAKE_DONE),
                (had_max_streams, CTRL_MAX_STREAMS_BIDI),
                (had_max_streams_uni, CTRL_MAX_STREAMS_UNI),
                (had_max_data, CTRL_MAX_DATA),
                (had_data_blocked, CTRL_DATA_BLOCKED),
                (had_streams_blocked_bidi, CTRL_STREAMS_BLOCKED_BIDI),
                (had_streams_blocked_uni, CTRL_STREAMS_BLOCKED_UNI),
                (had_new_cid, CTRL_NEW_CID),
            ] {
                if had {
                    ctrl |= bit;
                }
            }
            let mut k = 0;
            while k < MAX_BIDI_STREAMS {
                for (had, base) in [
                    (had_bidi_reset[k], CTRL_BIDI_RESET),
                    (had_bidi_stop[k], CTRL_BIDI_STOP),
                    (had_bidi_max_stream_data[k], CTRL_BIDI_MSD),
                    (had_bidi_blocked[k], CTRL_BIDI_BLOCKED),
                ] {
                    if had {
                        ctrl |= 1u128 << (base + k as u32);
                    }
                }
                k += 1;
            }
            let mut k = 0;
            while k < MAX_UNI_STREAMS {
                for (had, base) in [
                    (had_uni_reset[k], CTRL_UNI_RESET),
                    (had_uni_stop[k], CTRL_UNI_STOP),
                    (had_uni_max_stream_data[k], CTRL_UNI_MSD),
                    (had_uni_blocked[k], CTRL_UNI_BLOCKED),
                ] {
                    if had {
                        ctrl |= 1u128 << (base + k as u32);
                    }
                }
                k += 1;
            }
            frames.ctrl = ctrl;
            frames.retired[..retired_n].copy_from_slice(&retired[..retired_n]);
            frames.retired_n = retired_n as u8;
            conn.one_rtt_frames[slot] = frames;
            if frames.carries_stream()
                && (fill.streams_first || datagrams.len == 0 || !conn.stream_data_waits())
            {
                // 0 is never.
                conn.stream_turn_ms = now_ms.max(1);
            }
            conn.pto_probes = conn.pto_probes.saturating_sub(1);
        } else if !matches!(level, EncLevel::OneRtt) {
            let i = space_index(level);
            if let Some(slot) = slot {
                conn.hs_crypto_frames[i][slot] = CryptoChunk {
                    off: crypto_off,
                    len: if had_crypto { crypto_len as u16 } else { 0 },
                };
            }
            // A probe pass ends when the space has nothing left to send;
            // the next owed pass sends the same CRYPTO again.
            if conn.hs_probes[i] > 0
                && (had_crypto || had_hs_ping)
                && !conn.crypto_send[i].has_pending()
            {
                conn.hs_probes[i] -= 1;
                if conn.hs_probes[i] > 0 {
                    conn.crypto_send[i].requeue_unacked();
                    if !conn.crypto_send[i].has_pending() {
                        conn.hs_ping_pending[i] = true;
                    }
                }
            }
        }
    }
    true
}

/// The cleartext a packet at `level` to this connection's peer may carry:
/// its largest datagram less the header (short at the peer's connection
/// ID length; long with both IDs, a two-byte length and, on a client's
/// Initial after Retry, the token), a four-byte packet number and the
/// AEAD tag. Exact, so a payload filled to it is a datagram filled to the
/// limit and an Initial padded to it reaches 1200 bytes.
fn packet_payload_budget(conn: &QuicConnection, level: EncLevel) -> usize {
    let header = match level {
        EncLevel::OneRtt => 1 + usize::from(conn.peer_cid_len),
        _ => {
            let token = if matches!(level, EncLevel::Initial)
                && !conn.is_server
                && conn.retry_token_len > 0
            {
                conn.retry_token_len + if conn.retry_token_len < 64 { 1 } else { 2 }
            } else {
                1
            };
            1 + 4
                + 1
                + usize::from(conn.peer_cid_len)
                + 1
                + usize::from(conn.our_cid_len)
                + token
                + 2
        }
    };
    usize::from(conn.send_dgram_max).saturating_sub(header + 4 + 16)
}

/// The cleartext a 1-RTT packet may carry and still be no larger than what
/// is left of the congestion window.
fn window_payload_room(conn: &QuicConnection) -> usize {
    let left = conn.congestion_window.saturating_sub(conn.bytes_in_flight);
    let header = 1 + usize::from(conn.peer_cid_len);
    usize::try_from(left)
        .unwrap_or(usize::MAX)
        .saturating_sub(header + 4 + 16)
}

/// Room for the control frames a 1-RTT packet carries behind its datagrams:
/// those of the stream pools, NEW_CONNECTION_ID and RETIRE_CONNECTION_ID,
/// each at its longest.
fn late_control_room(conn: &QuicConnection) -> usize {
    /// A type and one, two or three integers.
    const ONE: usize = 1 + 8;
    const TWO: usize = 1 + 8 + 8;
    const THREE: usize = 1 + 8 + 8 + 8;
    const NEW_CID: usize = 1 + 8 + 8 + 1 + MAX_CID_LEN + 16;
    let of = |allocated: bool, abort: &StreamAbort, flow: &StreamFlow| {
        if !allocated {
            return 0;
        }
        usize::from(abort.reset_pending && !abort.reset_emitted) * THREE
            + usize::from(abort.stop_pending && !abort.stop_emitted) * TWO
            + usize::from(flow.recv_max_data_tx_pending) * TWO
            + usize::from(flow.send_blocked_pending) * TWO
    };
    let mut room = usize::from(conn.new_cid_tx_pending) * NEW_CID;
    room += usize::from(conn.retire_len) * ONE;
    for st in &conn.bidi_streams {
        room += of(st.allocated, &st.abort, &st.flow);
    }
    for st in &conn.uni_streams {
        room += of(st.allocated, &st.abort, &st.flow);
    }
    room
}

/// The DATAGRAM frames of one packet: their bytes, and the turns of the
/// datagrams in them (0 for none).
#[derive(Clone, Copy)]
struct PackedDatagrams {
    len: usize,
    turns: [u64; MAX_HELD_DATAGRAMS],
}

impl PackedDatagrams {
    const NONE: Self = Self {
        len: 0,
        turns: [0; MAX_HELD_DATAGRAMS],
    };
}

/// Pack DATAGRAM frames (RFC 9221 §4) into `room`, in turn, each that fits
/// in what is left.
fn pack_datagrams(queue: &DatagramQueue, room: &mut [u8]) -> PackedDatagrams {
    let mut packed = PackedDatagrams::NONE;
    let mut turn = 0;
    for slot in &mut packed.turns {
        let Some((next, data)) = queue.next_after(turn) else {
            break;
        };
        turn = next;
        let free = room.get_mut(packed.len..).unwrap_or_default();
        let n = encode_datagram(data, free);
        if n > 0 {
            packed.len += n;
            *slot = next;
        }
    }
    packed
}

/// Most STREAM or CRYPTO data a frame may carry once `payload_len` bytes
/// of a packet with `budget` bytes of room are taken, with room for the
/// frame's own header.
fn stream_room(budget: usize, payload_len: usize) -> usize {
    const STREAM_FRAME_HEADER: usize = 1 + 8 + 8 + 8;
    budget.saturating_sub(payload_len + STREAM_FRAME_HEADER)
}

/// What became of a CONNECTION_CLOSE.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum CloseEmit {
    /// Handed to `net_out`.
    Sent,
    /// `net_out` is full: nothing went, and it may be offered again.
    Full,
    /// This connection has nothing to send one with: no key, or no packet
    /// number its reservation grants.
    Unsendable,
}

/// Emit a CONNECTION_CLOSE frame (RFC 9000 §19.19 + §10.2). Picks
/// the highest-installed encryption level so the peer can decrypt.
/// `error_code`: for a close the application asked for
/// (`QuicConnection::close_app`) its own code, in a frame of type 0x1d;
/// before 1-RTT that frame is not allowed and the peer is told
/// APPLICATION_ERROR instead, without the code (§10.2.3). Otherwise a QUIC
/// transport error code (§20.1).
/// `frame_cause`: frame type that triggered the error (0 if not
/// frame-related).
/// `reason`: optional human-readable text (≤120 bytes recommended).
pub(crate) unsafe fn emit_connection_close(
    s: &mut QuicState,
    idx: usize,
    error_code: u64,
    frame_cause: u64,
    reason: &[u8],
) -> CloseEmit {
    let conn = &s.conns[idx];
    let level = if conn.one_rtt.keys_set {
        EncLevel::OneRtt
    } else if conn.handshake.keys_set {
        EncLevel::Handshake
    } else if conn.initial.keys_set {
        EncLevel::Initial
    } else {
        return CloseEmit::Unsendable;
    };
    // Build the CONNECTION_CLOSE frame.
    let app_frame = conn.close_app && matches!(level, EncLevel::OneRtt);
    let wire_code = if conn.close_app && !app_frame {
        ERR_APPLICATION
    } else {
        error_code
    };
    let mut frame_buf = [0u8; 256];
    let n = build_connection_close(wire_code, frame_cause, reason, app_frame, &mut frame_buf);
    if n == 0 {
        return CloseEmit::Unsendable;
    }
    // Wrap as a single-frame packet at the chosen level.
    let mut payload = [0u8; 256];
    payload[..n].copy_from_slice(&frame_buf[..n]);

    let pn_len = 4;
    let our_cid_len = conn.our_cid_len as usize;
    let peer_cid_len = conn.peer_cid_len as usize;
    let our_cid = conn.our_cid;
    let peer_cid = conn.peer_cid;
    let peer = conn.peer;

    let keys: QuicKeys;
    let pn: u64;
    let key_phase: u8;
    {
        let conn = &s.conns[idx];
        let space = match level {
            EncLevel::Initial => &conn.initial,
            EncLevel::Handshake => &conn.handshake,
            EncLevel::OneRtt => &conn.one_rtt,
        };
        keys = space.write_keys;
        pn = space.next_send_pn;
        key_phase = if matches!(level, EncLevel::OneRtt) {
            conn.one_rtt.key_phase
        } else {
            0
        };
    }
    // A 1-RTT close draws its number from the reservation like every other
    // 1-RTT packet: emitting past the granted block is exactly the number
    // a takeover host may be handed next.
    if matches!(level, EncLevel::OneRtt) && !s.conns[idx].one_rtt_pn_ok() {
        return CloseEmit::Unsendable;
    }
    let hp = keys.hp_aes;
    let mut pkt = [0u8; QUIC_DGRAM_MAX];
    let dcid = &peer_cid[..peer_cid_len];
    let scid = &our_cid[..our_cid_len];
    let prot = PacketProtection {
        keys: &keys,
        hp: &hp,
        pn,
        pn_len,
    };
    let pkt_len = match level {
        EncLevel::Initial => build_initial_packet(&prot, dcid, scid, &[], &payload[..n], &mut pkt),
        EncLevel::Handshake => build_handshake_packet(&prot, dcid, scid, &payload[..n], &mut pkt),
        EncLevel::OneRtt => build_one_rtt_packet(&prot, key_phase, dcid, &payload[..n], &mut pkt),
    };
    if pkt_len == 0 {
        return CloseEmit::Unsendable;
    }
    let sys = &*s.syscalls;
    let sent = send_datagram(
        sys,
        s.net_out,
        &s.endpoint,
        &s.peer_name[..s.peer_name_len as usize],
        &peer,
        &pkt[..pkt_len],
        &mut s.net_scratch,
    );
    if !sent {
        return CloseEmit::Full;
    }
    // Packet on the wire — burn the PN: one that never went leaves the
    // number to the packet that does.
    {
        let conn = &mut s.conns[idx];
        let space = match level {
            EncLevel::Initial => &mut conn.initial,
            EncLevel::Handshake => &mut conn.handshake,
            EncLevel::OneRtt => &mut conn.one_rtt,
        };
        space.next_send_pn = pn + 1;
    }
    if matches!(level, EncLevel::OneRtt) {
        s.conns[idx].one_rtt_pn_commit();
    }
    let conn = &mut s.conns[idx];
    conn.close_sent = true;
    conn.close_code = error_code;
    conn.close_resend_ms = dev_millis(sys);
    let msg = b"[quic] CONNECTION_CLOSE sent";
    dev_log(sys, 3, msg.as_ptr(), msg.len());
    CloseEmit::Sent
}

/// Smallest datagram that proves a path can carry QUIC (RFC 9000 §14.1):
/// what a path probe is expanded to where the allowance permits.
const PATH_PROBE_EXPANDED: usize = 1200;

/// Send `frame` alone in a 1-RTT packet to `dest` under peer connection ID
/// `dcid`, expanded with PADDING to `PATH_PROBE_EXPANDED` bytes when
/// `expand`. Returns the datagram size, or `None` when it did not go —
/// no keys, or a full channel — leaving the caller's pending state for
/// the next step.
unsafe fn send_path_probe(
    s: &mut QuicState,
    idx: usize,
    frame: &[u8],
    dest: PeerAddr,
    dcid: &[u8],
    expand: bool,
) -> Option<usize> {
    let conn = &mut s.conns[idx];
    // A probe's number is drawn from the reservation like every other
    // 1-RTT packet's: the number a takeover host may be handed next is one
    // this connection has never emitted, probes included.
    if !conn.one_rtt.keys_set || !conn.one_rtt_pn_ok() {
        return None;
    }
    let keys = conn.one_rtt.write_keys;
    let hp = conn.one_rtt.write_keys.hp_aes;
    let pn = conn.one_rtt.next_send_pn;
    let key_phase = conn.one_rtt.key_phase;
    const PN_LEN: usize = 4;
    const TAG: usize = 16;
    let mut payload = [0u8; PATH_PROBE_EXPANDED];
    payload[..frame.len()].copy_from_slice(frame);
    let overhead = 1 + dcid.len() + PN_LEN + TAG;
    let payload_len = if expand {
        PATH_PROBE_EXPANDED
            .saturating_sub(overhead)
            .max(frame.len())
    } else {
        frame.len()
    };
    let mut pkt = [0u8; QUIC_DGRAM_MAX];
    let prot = PacketProtection {
        keys: &keys,
        hp: &hp,
        pn,
        pn_len: PN_LEN,
    };
    let n = build_one_rtt_packet(&prot, key_phase, dcid, &payload[..payload_len], &mut pkt);
    if n == 0 {
        return None;
    }
    let sys = &*s.syscalls;
    // Mirrored before it can reach the wire, so the standby's floor
    // covers it; path validation stays outside the strict hold, so the
    // probe goes out at once. A number the mirror has seen is burnt
    // whether or not the datagram goes; otherwise it is burnt only once
    // the channel takes the datagram, and on backpressure the same probe
    // is rebuilt next step.
    let mut mirrored = false;
    if s.conns[idx].cont_mirror {
        let cont_out = s.cont_out;
        if mirror_send(sys, cont_out, &mut s.conns[idx], pn, &pkt[..n]) == 0 {
            mirror_abandon(sys, cont_out, &mut s.conns[idx]);
        } else {
            mirrored = true;
        }
    }
    let sent = send_datagram(
        sys,
        s.net_out,
        &s.endpoint,
        &s.peer_name[..s.peer_name_len as usize],
        &dest,
        &pkt[..n],
        &mut s.net_scratch,
    );
    if !sent && !mirrored {
        return None;
    }
    let conn = &mut s.conns[idx];
    conn.one_rtt.next_send_pn = pn + 1;
    conn.one_rtt_pn_commit();
    if !sent {
        return None;
    }
    conn.amp_charge(&dest, n);
    Some(n)
}

/// Emit a dedicated PATH_CHALLENGE (RFC 9000 §8.2.1) to the path under
/// validation — its own packet, carrying nothing else. Expanded to 1200
/// bytes where the new address's anti-amplification allowance permits;
/// otherwise sent small, and followed by an expanded one once validation
/// succeeds. Retried on PTO (see `quic_pto_check`) until the validation
/// timeout. 1-RTT only — path validation is post-handshake.
pub(crate) unsafe fn emit_path_challenge(s: &mut QuicState, idx: usize) {
    if s.conns[idx].peer_cid_starved {
        return;
    }
    if s.conns[idx].challenge_refresh {
        // A fresh challenge or none: with no entropy the refresh waits for
        // the next attempt rather than resending a value already seen.
        let sys = &*s.syscalls;
        if dev_csprng_fill(sys, s.conns[idx].path_challenge_data.as_mut_ptr(), 8) < 0 {
            return;
        }
        s.conns[idx].challenge_refresh = false;
    }
    let conn = &s.conns[idx];
    let mut frame = [0u8; 9];
    let n = build_path_challenge(&conn.path_challenge_data, &mut frame);
    if n == 0 {
        return;
    }
    let dest = PeerAddr {
        ip: conn.cand_ip,
        port: conn.cand_port,
    };
    let allowance = conn.amp_allowance(&dest);
    let expand = allowance >= PATH_PROBE_EXPANDED as u64;
    if !expand && allowance < 64 {
        // Not even a small probe fits yet; more from the peer raises it.
        return;
    }
    let dcid = conn.peer_cid;
    let dcid_len = conn.peer_cid_len as usize;
    if send_path_probe(s, idx, &frame[..n], dest, &dcid[..dcid_len], expand).is_some() {
        let sys = &*s.syscalls;
        let conn = &mut s.conns[idx];
        conn.path_challenge_tx_pending = false;
        conn.challenge_expanded = expand;
        conn.path_challenge_tx_ms = dev_millis(sys);
    }
}

/// Challenge the previously active path after a migration (RFC 9000
/// §9.3.3), under the connection ID that path used. Its answer changes
/// nothing; the point is to elicit traffic there, so a forwarded copy of
/// the peer's packets cannot quietly move the connection.
pub(crate) unsafe fn emit_old_path_challenge(s: &mut QuicState, idx: usize) {
    let conn = &s.conns[idx];
    let mut frame = [0u8; 9];
    let n = build_path_challenge(&conn.old_path_challenge_data, &mut frame);
    if n == 0 || conn.old_path.is_unset() {
        return;
    }
    let (dcid, dcid_len) = if conn.old_path_cid_retire {
        (conn.old_path_cid, conn.old_path_cid_len as usize)
    } else {
        (conn.peer_cid, conn.peer_cid_len as usize)
    };
    let dest = conn.old_path;
    if send_path_probe(s, idx, &frame[..n], dest, &dcid[..dcid_len], true).is_some() {
        s.conns[idx].old_path_challenge_tx_pending = false;
    }
}

/// Emit a dedicated PATH_RESPONSE (RFC 9000 §8.2.2) echoing a
/// PATH_CHALLENGE the peer sent, on the path the challenge ARRIVED on —
/// `path_response_to_*` — not necessarily `peer`. Expanded to 1200 bytes
/// unless that would exceed three times the datagram that carried the
/// challenge toward an address not yet validated. Its own packet; the
/// pending flag clears only on a successful enqueue.
pub(crate) unsafe fn emit_path_response(s: &mut QuicState, idx: usize) {
    let conn = &s.conns[idx];
    let mut frame = [0u8; 9];
    let n = build_path_response(&conn.path_response_data, &mut frame);
    if n == 0 {
        return;
    }
    let dest = PeerAddr {
        ip: conn.path_response_to_ip,
        port: conn.path_response_to_port,
    };
    let validated = (conn.peer_validated && conn.peer.matches(&dest.ip, dest.port))
        || conn.last_valid_peer.matches(&dest.ip, dest.port);
    let expand = validated || (conn.path_response_rx_len as usize) * 3 >= PATH_PROBE_EXPANDED;
    let dcid = conn.peer_cid;
    let dcid_len = conn.peer_cid_len as usize;
    if send_path_probe(s, idx, &frame[..n], dest, &dcid[..dcid_len], expand).is_some() {
        s.conns[idx].path_response_tx_pending = false;
    }
}

/// The 1-RTT space's timers (RFC 9002 §6.1.2, §6.2).
///
/// Loss: a packet sent before the largest acknowledged one and older than
/// 9/8 of the round trip is lost even when no further acknowledgement
/// arrives to say so, and what it carried is owed again.
///
/// Probe: when the newest packet in flight has gone unanswered for a
/// probe timeout, what the packets in flight carried is owed again and up
/// to two probes go out past the congestion window. A ring with no free
/// slot gives up its oldest packet as lost, or the probe could never be
/// tracked.
unsafe fn one_rtt_timeouts(conn: &mut QuicConnection, now_ms: u64, pto_ms: u64) {
    if !conn.one_rtt.keys_set || conn.cont_emission_held || conn.one_rtt.tracked == 0 {
        return;
    }
    let rtt_max = conn.rtt.smoothed_rtt.max(conn.rtt.latest_rtt) as u64;
    let loss_after = rtt_max + (rtt_max >> 3);
    let mut lost_bytes: u64 = 0;
    let mut latest_lost: u64 = 0;
    let mut newest_sent: u64 = 0;
    let mut oldest: Option<usize> = None;
    let mut ix = 0;
    while ix < SENT_PACKET_RING {
        let p = conn.one_rtt.sent_packets[ix];
        ix += 1;
        if !p.live {
            continue;
        }
        let i = ix - 1;
        let lost = conn.one_rtt.peer_acked_seen
            && p.pn < conn.one_rtt.peer_acked_largest
            && loss_after > 0
            && now_ms.saturating_sub(p.sent_ms) > loss_after;
        if lost {
            conn.one_rtt.clear_sent(i);
            if p.in_flight {
                lost_bytes = lost_bytes.saturating_add(p.bytes as u64);
                latest_lost = latest_lost.max(p.sent_ms);
            }
            conn.on_one_rtt_lost(i);
            continue;
        }
        newest_sent = newest_sent.max(p.sent_ms);
        if oldest.is_none_or(|o| p.pn < conn.one_rtt.sent_packets[o].pn) {
            oldest = Some(i);
        }
    }
    if lost_bytes > 0 {
        conn.cc_on_loss(lost_bytes, latest_lost, now_ms);
    }
    let Some(oldest) = oldest else {
        return;
    };
    let backoff = pto_ms << conn.pto_count.min(PTO_BACKOFF_MAX);
    if now_ms.saturating_sub(newest_sent) < backoff {
        return;
    }
    conn.pto_count = conn.pto_count.saturating_add(1);
    conn.pto_probes = PTO_PROBES;
    conn.ping_pending = true;
    conn.requeue_for_probe();
    if !conn.one_rtt.has_free_sent_slot() {
        let p = conn.one_rtt.sent_packets[oldest];
        conn.one_rtt.clear_sent(oldest);
        if p.in_flight {
            conn.bytes_in_flight = conn.bytes_in_flight.saturating_sub(p.bytes as u64);
        }
        conn.on_one_rtt_lost(oldest);
    }
}

/// The Initial / Handshake space's timers (RFC 9002 §6.1.2, §6.2).
///
/// Loss: a packet sent before the largest acknowledged one and older than
/// 9/8 of the round trip is lost, and its CRYPTO range owed again.
///
/// Probe: when the newest packet in flight has gone unanswered for a probe
/// timeout, the space's unacknowledged CRYPTO is owed again in two passes,
/// a PING standing in for it when there is none. A client keeps this timer armed with nothing in
/// flight until the server has acknowledged one of its Handshake packets
/// (§6.2.2.1): a server held by the anti-amplification limit can only be
/// released by the client sending again.
unsafe fn hs_timeouts(conn: &mut QuicConnection, level: EncLevel, now_ms: u64, pto_ms: u64) {
    if !conn.space_usable(level) {
        return;
    }
    let tracked = match level {
        EncLevel::Initial => conn.initial.tracked,
        _ => conn.handshake.tracked,
    };
    if tracked == 0 {
        return;
    }
    let rtt_max = conn.rtt.smoothed_rtt.max(conn.rtt.latest_rtt) as u64;
    let loss_after = rtt_max + (rtt_max >> 3);
    let mut lost_bytes: u64 = 0;
    let mut latest_lost: u64 = 0;
    let mut newest_sent: u64 = 0;
    let mut oldest: Option<usize> = None;
    let mut lost_slots: u64 = 0;
    {
        let space = match level {
            EncLevel::Initial => &mut conn.initial,
            _ => &mut conn.handshake,
        };
        let mut ix = 0;
        while ix < SENT_PACKET_RING {
            let p = space.sent_packets[ix];
            let i = ix;
            ix += 1;
            if !p.live {
                continue;
            }
            let lost = space.peer_acked_seen
                && p.pn < space.peer_acked_largest
                && loss_after > 0
                && now_ms.saturating_sub(p.sent_ms) > loss_after;
            if lost {
                space.clear_sent(i);
                if p.in_flight {
                    lost_bytes = lost_bytes.saturating_add(p.bytes as u64);
                    latest_lost = latest_lost.max(p.sent_ms);
                }
                lost_slots |= 1 << i;
                continue;
            }
            newest_sent = newest_sent.max(p.sent_ms);
            if oldest.is_none_or(|o| p.pn < space.sent_packets[o].pn) {
                oldest = Some(i);
            }
        }
    }
    let mut ix = 0;
    while ix < SENT_PACKET_RING {
        if lost_slots & (1 << ix) != 0 {
            conn.on_hs_lost(level, ix);
        }
        ix += 1;
    }
    if lost_bytes > 0 {
        conn.cc_on_loss(lost_bytes, latest_lost, now_ms);
    }
    // A client not yet acknowledged at Handshake level times from its
    // last send in this space even with nothing in flight.
    let unanswered_client = !conn.is_server
        && !conn.handshake_confirmed
        && !conn.handshake.peer_acked_seen
        && (matches!(level, EncLevel::Handshake) || !conn.space_usable(EncLevel::Handshake));
    let since = match (oldest, unanswered_client) {
        (Some(_), _) => newest_sent,
        (None, true) => match level {
            EncLevel::Initial => conn.initial.last_emitted_ms,
            _ => conn.handshake.last_emitted_ms,
        },
        (None, false) => return,
    };
    if since == 0 {
        return;
    }
    let backoff = pto_ms << conn.pto_count.min(PTO_BACKOFF_MAX);
    if now_ms.saturating_sub(since) < backoff {
        return;
    }
    let i = space_index(level);
    conn.pto_count = conn.pto_count.saturating_add(1);
    conn.hs_probes[i] = PTO_PROBES;
    conn.crypto_send[i].requeue_unacked();
    if !conn.crypto_send[i].has_pending() {
        conn.hs_ping_pending[i] = true;
    }
    let space = match level {
        EncLevel::Initial => &mut conn.initial,
        _ => &mut conn.handshake,
    };
    space.last_emitted_ms = now_ms;
    if let (Some(oldest), false) = (oldest, space.has_free_sent_slot()) {
        let p = space.sent_packets[oldest];
        space.clear_sent(oldest);
        if p.in_flight {
            conn.bytes_in_flight = conn.bytes_in_flight.saturating_sub(p.bytes as u64);
        }
        conn.on_hs_lost(level, oldest);
    }
}

/// The `max_ack_delay` this endpoint advertises (RFC 9000 §18.2): the
/// longest it holds back an acknowledgement. Without a continuity channel
/// one goes out in the step that received the packet, inside the default
/// 25 ms; with one, a connection may later run under the crash-continuous
/// profile, which withholds acknowledgements for up to
/// [`CONT_MAX_ACK_DELAY_MS`].
pub(crate) fn advertised_max_ack_delay(s: &QuicState) -> u64 {
    if s.cont_out >= 0 {
        CONT_MAX_ACK_DELAY_MS
    } else {
        u64::from(DEFAULT_MAX_ACK_DELAY_MS)
    }
}

/// How far past a packet an acknowledgement reaches when it says that the
/// packet is lost (RFC 9002 §6.1.1).
const PACKET_THRESHOLD: u64 = 3;
/// Probes a timeout sends (RFC 9002 §6.2.4 allows up to two).
const PTO_PROBES: u8 = 2;
/// Doublings of the probe timeout before it stops growing.
const PTO_BACKOFF_MAX: u8 = 6;

/// Probe-Timeout (RFC 9002 §6.2) check for every space whose last
/// ack-eliciting send is older than the connection's computed PTO.
/// PTO is `smoothed_rtt + max(4*rttvar, granularity) + max_ack_delay`
/// (RFC 9002 §6.2.1), the peer's `max_ack_delay` counting only in the
/// application-data space and 0 in Initial and Handshake; before any RTT
/// sample the estimate is `kInitialRtt = 333ms`.
///
/// In the 1-RTT space a timeout owes probes (RFC 9002 §6.2.4): new
/// packets, sent past the congestion window, that carry again what the
/// packets in flight did, and a PING when that is nothing. Each
/// consecutive timeout doubles the next. The Initial and Handshake
/// spaces replay the saved packet and drive the congestion controller:
/// the presumed-lost packet's bytes are deducted from `bytes_in_flight`
/// and `cc_on_loss` reduces cwnd (RFC 9002 §B.6).
pub(crate) unsafe fn quic_pto_check(s: &mut QuicState, idx: usize) {
    let sys = &*s.syscalls;
    let now_ms = dev_millis(sys);
    let pto_threshold = u64::from(s.conns[idx].pto_app());
    let pto_handshake = u64::from(s.conns[idx].rtt.pto(0));
    one_rtt_timeouts(&mut s.conns[idx], now_ms, pto_threshold);
    for level in [EncLevel::Initial, EncLevel::Handshake] {
        hs_timeouts(&mut s.conns[idx], level, now_ms, pto_handshake);
    }
    // PTO retransmission of a path-validation PATH_CHALLENGE (RFC 9000
    // §8.1 / §9.3.3). These probes are dedicated packets to the candidate
    // path, outside the per-level sent-packet ring, so the normal replay
    // above never covers them. Re-arm the pending flag once a PTO interval
    // has elapsed since the last probe so drain_outbound re-emits it; the
    // overall §8.2.4 validation-timeout sweep still bounds total retries.
    if s.conns[idx].path_validating
        && s.conns[idx].path_challenge_tx_ms > 0
        && !s.conns[idx].path_challenge_tx_pending
        && now_ms.wrapping_sub(s.conns[idx].path_challenge_tx_ms) >= pto_threshold
    {
        s.conns[idx].path_challenge_tx_pending = true;
    }
}

/// When a space's loss or probe timer next fires (`dev_millis`), `u64::MAX`
/// when none is armed: the instants [`one_rtt_timeouts`] and
/// [`hs_timeouts`] test against, one millisecond past each since both
/// compare strictly. `quiet_since` is the client's unanswered Handshake
/// send, timed with nothing in flight (0 when it does not apply).
fn space_timer_due(space: &PnSpace, loss_after: u64, backoff: u64, quiet_since: u64) -> u64 {
    let mut due = u64::MAX;
    let mut newest_sent: u64 = 0;
    let mut any = false;
    let mut ix = 0;
    while ix < SENT_PACKET_RING {
        let p = space.sent_packets[ix];
        ix += 1;
        if !p.live {
            continue;
        }
        any = true;
        newest_sent = newest_sent.max(p.sent_ms);
        if space.peer_acked_seen && p.pn < space.peer_acked_largest && loss_after > 0 {
            due = due.min(p.sent_ms.saturating_add(loss_after + 1));
        }
    }
    let since = if any { newest_sent } else { quiet_since };
    if since != 0 {
        due = due.min(since.saturating_add(backoff));
    }
    due
}

/// The earliest instant (`dev_millis`) one of a live connection's timers
/// fires: loss and probe in every space, the path challenge's probe, the
/// path validation's limit, the idle timeout, and a stalled sender's
/// limit. `u64::MAX` when none is armed. Mirrors the conditions
/// [`quic_pto_check`] and the step's idle sweep test.
pub(crate) fn conn_timer_due(conn: &QuicConnection) -> u64 {
    let pto_app = u64::from(conn.pto_app());
    let pto_hs = u64::from(conn.rtt.pto(0));
    let rtt_max = conn.rtt.smoothed_rtt.max(conn.rtt.latest_rtt) as u64;
    let loss_after = rtt_max + (rtt_max >> 3);
    let shift = conn.pto_count.min(PTO_BACKOFF_MAX);
    let mut due = u64::MAX;
    if conn.one_rtt.keys_set && !conn.cont_emission_held && conn.one_rtt.tracked != 0 {
        due = due.min(space_timer_due(
            &conn.one_rtt,
            loss_after,
            pto_app << shift,
            0,
        ));
    }
    for level in [EncLevel::Initial, EncLevel::Handshake] {
        if !conn.space_usable(level) {
            continue;
        }
        let space = match level {
            EncLevel::Initial => &conn.initial,
            _ => &conn.handshake,
        };
        if space.tracked == 0 {
            continue;
        }
        let unanswered_client = !conn.is_server
            && !conn.handshake_confirmed
            && !conn.handshake.peer_acked_seen
            && (matches!(level, EncLevel::Handshake) || !conn.space_usable(EncLevel::Handshake));
        let quiet = if unanswered_client {
            space.last_emitted_ms
        } else {
            0
        };
        due = due.min(space_timer_due(space, loss_after, pto_hs << shift, quiet));
    }
    if conn.path_validating && conn.path_challenge_tx_ms > 0 && !conn.path_challenge_tx_pending {
        due = due.min(conn.path_challenge_tx_ms.saturating_add(pto_app));
    }
    if (conn.path_validating || conn.old_path_validating) && conn.path_validate_ms > 0 {
        due = due.min(
            conn.path_validate_ms
                .saturating_add(PATH_VALIDATE_TIMEOUT_MS + 1),
        );
    }
    let limit = conn.idle_timeout_in_force();
    if conn.idle_first_deadline_ms != 0 {
        due = due.min(conn.idle_first_deadline_ms);
    } else if conn.last_activity_ms > 0 && limit > 0 {
        due = due.min(conn.last_activity_ms.saturating_add(limit + 1));
    }
    if conn.app_held && limit > 0 {
        due = due.min(conn.app_held_since_ms.saturating_add(limit + 1));
    }
    if conn.close_flush_by_ms != 0 {
        due = due.min(conn.close_flush_by_ms);
    }
    due
}
#[inline(never)]
unsafe fn pump_send_client_finished(s: &mut QuicState, idx: usize) -> bool {
    let driver = &mut s.conns[idx].driver;
    let hl = driver.suite.hash_len();
    let transcript_hash = match &driver.transcript {
        Some(t) => t.current_hash(),
        None => {
            driver.hs_state = HandshakeState::Error;
            return true;
        }
    };
    let ks = match &driver.key_schedule {
        Some(k) => k,
        None => {
            driver.hs_state = HandshakeState::Error;
            return true;
        }
    };
    let finished_key = ks.compute_finished(&ks.client_hs_secret);
    let verify_data = ks.finished_verify_data(&finished_key[..hl], &transcript_hash[..hl]);
    let msg_len = build_finished(&verify_data[..hl], hl, &mut driver.scratch);
    if let Some(ref mut t) = driver.transcript {
        t.update(&driver.scratch[..msg_len]);
    }
    if !driver.write_scratch_message(msg_len) {
        return false;
    }
    driver.hs_state = HandshakeState::ClientDeriveAppKeys;
    true
}
