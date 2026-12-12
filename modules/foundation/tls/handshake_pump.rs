// Shared TLS 1.3 handshake state-machine pump steps. Each function
// drives one transition on a `HandshakeDriver`, queueing any outbound
// message via `driver.write_handshake_message()` and reading inbound
// flights via `driver.read_handshake_message()`. Per-transport
// modules (`tls`, `dtls`) wrap these in thin functions that supply
// the per-transport state-shape access (`s.sessions[idx].driver`
// vs `s.sessions[idx].endpoint.driver`) plus any transport-specific
// extras (TLS ALPN, mTLS, ChangeCipherSpec).

/// The Finished key under the secret of the side that sends the Finished
/// (`server_sent`): the one `finished_step` derived and holds in the
/// driver, or derived now.
fn finished_key_of(driver: &HandshakeDriver, ks: &KeySchedule, server_sent: bool) -> [u8; 48] {
    if driver.finished_key_ready {
        return driver.finished_key;
    }
    ks.compute_finished(if server_sent {
        &ks.server_hs_secret
    } else {
        &ks.client_hs_secret
    })
}

/// Build + queue Finished, save the transcript hash for app-key
/// derivation, and transition to RecvClientFinished (server) or
/// ClientDeriveAppKeys (client). Server-side mTLS callers may
/// override the next state to RecvClientCert after this returns.
#[inline(never)]
unsafe fn pump_send_finished_core(driver: &mut HandshakeDriver) -> bool {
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
    let finished_key = finished_key_of(driver, ks, driver.is_server);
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
    if driver.is_server {
        driver.hs_state = HandshakeState::RecvClientFinished;
    } else {
        driver.hs_state = HandshakeState::ClientDeriveAppKeys;
    }
    true
}

/// What one call of `pump_derive_app_keys_core` reached.
#[allow(
    clippy::large_enum_variant,
    reason = "the keys are moved straight into the session; module code cannot box"
)]
enum AppKeys {
    /// Operations of the derivation remain for a later call.
    Pending,
    /// The `(write_keys, read_keys)` pair; the driver is `Complete`.
    Done(TrafficKeys, TrafficKeys),
    /// The driver holds no key schedule; it is `Complete`.
    Missing,
}

/// Derive the application traffic secrets from the saved
/// transcript-hash-at-server-Finished and build TrafficKeys for both
/// directions, one HKDF operation a unit while `meter` holds one, then
/// transition to Complete. The pair is handed back so per-transport
/// callers can install it onto their own session shape.
#[inline(never)]
unsafe fn pump_derive_app_keys_core(driver: &mut HandshakeDriver, meter: &mut Meter) -> AppKeys {
    let hl = driver.suite.hash_len();
    let transcript_hash = driver.server_finished_hash;
    let is_server = driver.is_server;
    let Some(ks) = driver.key_schedule.as_mut() else {
        driver.hs_state = HandshakeState::Complete;
        return AppKeys::Missing;
    };
    match ks.advance_app(&transcript_hash[..hl], is_server, meter) {
        None => AppKeys::Pending,
        Some((write, read)) => {
            driver.hs_state = HandshakeState::Complete;
            AppKeys::Done(write, read)
        }
    }
}

/// Step the key agreement, derive handshake secrets via the key schedule
/// once it completes, and produce the `(write_keys, read_keys)` pair.
/// Returns `None` while the agreement or the derivation is still running,
/// or on error (`driver.hs_state = Error`); on Some, transitions to
/// SendEncryptedExtensions (server) or RecvEncryptedExtensions
/// (client). A P-256 agreement runs its units, and the derivation its
/// HKDF operations, while `meter` allows; the X25519 ladder walks
/// `bits_per_step` bits a call (0 = run to completion in one call).
#[inline(never)]
unsafe fn pump_derive_handshake_keys_core(
    driver: &mut HandshakeDriver,
    bits_per_step: u8,
    meter: &mut Meter,
) -> Option<(TrafficKeys, TrafficKeys)> {
    if driver.key_schedule.is_none() && !pump_agree_and_stage(driver, bits_per_step, meter) {
        return None;
    }
    let is_server = driver.is_server;
    let ks = driver.key_schedule.as_mut()?;
    let pair = ks.advance_handshake(is_server, meter)?;
    driver.hs_state = if is_server {
        HandshakeState::SendEncryptedExtensions
    } else {
        HandshakeState::RecvEncryptedExtensions
    };
    Some(pair)
}

/// Step the key agreement; once it completes, hold its secret and the
/// transcript hash through ServerHello in a fresh key schedule for the
/// staged derivation. False while the agreement runs or on error.
#[inline(never)]
unsafe fn pump_agree_and_stage(
    driver: &mut HandshakeDriver,
    bits_per_step: u8,
    meter: &mut Meter,
) -> bool {
    let mut shared = if driver.group == GROUP_X25519 {
        // The agreement ladder, `bits_per_step` bits per call, like the
        // P-256 ladder below.
        if driver.peer_key_share_len as usize != X25519_SHARE_LEN {
            driver.hs_state = HandshakeState::Error;
            return false;
        }
        if !driver.x25519_state.is_initialised() {
            let mut peer_u = [0u8; X25519_SHARE_LEN];
            core::ptr::copy_nonoverlapping(
                driver.peer_key_share.as_ptr(),
                peer_u.as_mut_ptr(),
                X25519_SHARE_LEN,
            );
            driver.x25519_state = X25519State::new(&driver.x25519_private, &peer_u, bits_per_step);
            return false;
        }
        if !driver.x25519_state.step() {
            return false;
        }
        let shared = driver.x25519_state.shared_secret();
        driver.x25519_state.zeroise();
        match shared {
            Some(v) => v,
            None => {
                // RFC 7748 §6.1 contributory behaviour: an all-zero
                // output means the peer sent a small-order point and the
                // secret carries none of our contribution. Treating it
                // as a key would hand the session to whoever sent it.
                driver.hs_state = HandshakeState::Error;
                return false;
            }
        }
    } else {
        // The P-256 agreement, metered; the job wipes itself as it ends.
        if !driver.ecdh_state.is_active() {
            let peer = &driver.peer_key_share[..driver.peer_key_share_len as usize];
            driver.ecdh_state.begin(&driver.ecdh_private, peer);
        }
        match driver.ecdh_state.advance(meter) {
            EcdhStep::Pending => return false,
            EcdhStep::Done(v) => v,
            EcdhStep::Invalid => {
                driver.hs_state = HandshakeState::Error;
                return false;
            }
        }
    };
    let transcript_hash = match &driver.transcript {
        Some(t) => t.current_hash(),
        None => {
            zeroize(&mut shared);
            driver.hs_state = HandshakeState::Error;
            return false;
        }
    };
    let hl = driver.suite.hash_len();
    let mut ks = KeySchedule::unseeded(driver.suite, driver.dtls);
    ks.stage_handshake_inputs(&shared, &transcript_hash[..hl]);
    zeroize(&mut shared);
    driver.key_schedule = Some(ks);
    true
}

/// Client side: read ServerHello, validate version + cipher suite,
/// stash the peer key share, and transition to
/// ClientDeriveHandshakeKeys.
#[inline(never)]
unsafe fn pump_recv_server_hello_core(driver: &mut HandshakeDriver) -> bool {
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
    if sh.supported_version != Some(selected_version(driver.dtls)) {
        driver.hs_state = HandshakeState::Error;
        return true;
    }
    // RFC 8446 §4.1.3: `legacy_session_id_echo` is the session id sent.
    if sh.session_id != &driver.peer_session_id[..driver.peer_session_id_len as usize] {
        driver.hs_state = HandshakeState::Error;
        return true;
    }
    driver.suite = match CipherSuite::from_id(sh.cipher_suite) {
        Some(cs) if suite_is_offered(sh.cipher_suite) => cs,
        _ => {
            // RFC 8446 §4.1.3: the server selects from the client's
            // offer. A suite outside it is either a downgrade attempt or
            // a broken peer; either way this endpoint declined to speak
            // it, so it must not start now.
            driver.hs_state = HandshakeState::Error;
            return true;
        }
    };
    if sh.random.len() == 32 && sh.random == HRR_RANDOM {
        // A HelloRetryRequest. Every share this client can offer is in
        // its first hello, so over a stream there is nothing a retry
        // could change. Over datagrams the server's first answer is a
        // cookie (RFC 9147 §5.1): one retry, repeating the hello with
        // the cookie, after the transcript is restarted as
        // message_hash(CH1) || HRR (RFC 8446 §4.4.1).
        let cookie = match sh.cookie {
            Some(c) if driver.dtls && !driver.hrr_sent && c.len() <= DTLS_COOKIE_MAX => c,
            _ => {
                driver.hs_state = HandshakeState::Error;
                return true;
            }
        };
        if let Some((group, _)) = sh.key_share {
            if group != GROUP_SECP256R1 && group != GROUP_X25519 {
                driver.hs_state = HandshakeState::Error;
                return true;
            }
        }
        driver.cookie[..cookie.len()].copy_from_slice(cookie);
        driver.cookie_len = cookie.len() as u8;
        if let Some(ref mut t) = driver.transcript {
            t.set_alg(driver.suite.hash_alg());
            let ch1_hash = t.current_hash();
            let hl = driver.suite.hash_len();
            *t = Transcript::new(driver.suite.hash_alg());
            let mut synthetic = [0u8; 4 + 48];
            synthetic[0] = 254;
            synthetic[3] = hl as u8;
            synthetic[4..4 + hl].copy_from_slice(&ch1_hash[..hl]);
            t.update(&synthetic[..4 + hl]);
            t.update(hs_data);
        }
        driver.hrr_sent = true;
        driver.hs_state = HandshakeState::SendClientHello;
        return true;
    }
    if let Some(ref mut t) = driver.transcript {
        t.set_alg(driver.suite.hash_alg());
    }
    // The server selects one group out of what was offered. A P-256
    // share is admitted only if it decodes to a canonical, on-curve,
    // non-identity point; an X25519 share is any 32-byte string, with
    // the contributory-behaviour test applied to the agreement result
    // (RFC 7748 §6.1). A group that was never offered, or a share of
    // the wrong width for the group named, fails the handshake.
    match sh.key_share {
        Some((GROUP_X25519, key_data)) if X25519_OFFERED && key_data.len() == X25519_SHARE_LEN => {
            core::ptr::copy_nonoverlapping(
                key_data.as_ptr(),
                driver.peer_key_share.as_mut_ptr(),
                X25519_SHARE_LEN,
            );
            driver.peer_key_share_len = X25519_SHARE_LEN as u8;
            driver.group = GROUP_X25519;
        }
        Some((GROUP_SECP256R1, key_data)) if public_point_is_valid(key_data) => {
            core::ptr::copy_nonoverlapping(
                key_data.as_ptr(),
                driver.peer_key_share.as_mut_ptr(),
                key_data.len(),
            );
            driver.peer_key_share_len = key_data.len() as u8;
            driver.group = GROUP_SECP256R1;
        }
        _ => {
            driver.hs_state = HandshakeState::Error;
            return true;
        }
    }
    if let Some(ref mut t) = driver.transcript {
        t.update(hs_data);
    }
    driver.hs_state = HandshakeState::ClientDeriveHandshakeKeys;
    true
}

/// Client side: read server Finished, verify the MAC, save the
/// transcript hash for app-key derivation, and transition to
/// SendClientFinished.
#[inline(never)]
unsafe fn pump_recv_server_finished_core(driver: &mut HandshakeDriver) -> bool {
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
    // The body must be exactly the suite's hash length before it is
    // read; the reassembler only guarantees the peer-declared length.
    let fin = match parse_finished(&data[4..len], hl) {
        Some(f) => f,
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
    let finished_key = finished_key_of(driver, ks, true);
    let expected = ks.finished_verify_data(&finished_key[..hl], &transcript_hash[..hl]);
    let mut diff = 0u8;
    let mut i = 0;
    while i < hl {
        diff |= fin[i] ^ expected[i];
        i += 1;
    }
    if diff != 0 {
        driver.hs_state = HandshakeState::Error;
        return true;
    }
    if let Some(ref mut t) = driver.transcript {
        t.update(&data[..len]);
    }
    if let Some(ref t) = driver.transcript {
        driver.server_finished_hash = t.current_hash();
    }
    // mTLS: if the server sent a CertificateRequest, present our Certificate +
    // CertificateVerify before our Finished. `SendCertificate` →
    // `SendCertificateVerify` are shared with the server flow; `is_server`
    // (false here) selects the client CertificateVerify context and routes the
    // finalise transition to SendClientFinished. App keys already latched from
    // `server_finished_hash`, so the client auth messages don't perturb them.
    driver.hs_state = if driver.client_cert_requested {
        HandshakeState::SendCertificate
    } else {
        HandshakeState::SendClientFinished
    };
    true
}

/// Client side: build + queue our Finished and transition to
/// ClientDeriveAppKeys.
#[inline(never)]
unsafe fn pump_send_client_finished_core(driver: &mut HandshakeDriver) -> bool {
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
    let finished_key = finished_key_of(driver, ks, false);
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

/// Read client Finished, verify the MAC against the transcript, and
/// transition to DeriveAppKeys. Returns false when the message
/// hasn't fully arrived yet; sets `driver.hs_state = Error` on bad
/// message type or MAC mismatch.
#[inline(never)]
unsafe fn pump_recv_client_finished_core(driver: &mut HandshakeDriver) -> bool {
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
    let finished_key = finished_key_of(driver, ks, false);
    let expected = ks.finished_verify_data(&finished_key[..hl], &transcript_hash[..hl]);
    // Exact suite hash length or nothing — see `parse_finished`.
    let fin = match parse_finished(&data[4..len], hl) {
        Some(f) => f,
        None => {
            driver.hs_state = HandshakeState::Error;
            return true;
        }
    };
    let mut diff = 0u8;
    let mut i = 0;
    while i < hl {
        diff |= fin[i] ^ expected[i];
        i += 1;
    }
    if diff != 0 {
        driver.hs_state = HandshakeState::Error;
        return true;
    }
    if let Some(ref mut t) = driver.transcript {
        t.update(&data[..len]);
    }
    driver.hs_state = HandshakeState::DeriveAppKeys;
    true
}

/// Build + queue ServerHello, update transcript, and transition to
/// DeriveHandshakeKeys.
#[inline(never)]
unsafe fn pump_send_server_hello_core(driver: &mut HandshakeDriver) -> bool {
    // The share is copied out first: it is echoed in the group the
    // server selected, and the builder needs `scratch` mutably.
    let mut share = [0u8; P256_SHARE_LEN];
    let share_len = if driver.group == GROUP_X25519 {
        core::ptr::copy_nonoverlapping(
            driver.x25519_public.as_ptr(),
            share.as_mut_ptr(),
            X25519_SHARE_LEN,
        );
        X25519_SHARE_LEN
    } else {
        core::ptr::copy_nonoverlapping(
            driver.ecdh_public.as_ptr(),
            share.as_mut_ptr(),
            P256_SHARE_LEN,
        );
        P256_SHARE_LEN
    };
    // A DTLS server never echoes the legacy session id (RFC 9147 §5).
    let sid_len = if driver.dtls {
        0
    } else {
        driver.peer_session_id_len as usize
    };
    let msg_len = build_server_hello(
        &driver.server_random,
        &driver.peer_session_id[..sid_len],
        driver.dtls,
        driver.suite,
        driver.group,
        &share[..share_len],
        &mut driver.scratch,
    );
    if let Some(ref mut t) = driver.transcript {
        t.update(&driver.scratch[..msg_len]);
    }
    if !driver.write_scratch_message(msg_len) {
        return false;
    }
    driver.hs_state = HandshakeState::DeriveHandshakeKeys;
    true
}

/// Build + queue a HelloRetryRequest, replace the transcript with a
/// synthetic `message_hash(CH1)` per RFC 8446 §4.4.1, and transition
/// to RecvSecondClientHello.
#[inline(never)]
unsafe fn pump_send_hello_retry_core(driver: &mut HandshakeDriver) -> bool {
    let msg_len = build_hello_retry_request(
        &driver.peer_session_id[..driver.peer_session_id_len as usize],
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
