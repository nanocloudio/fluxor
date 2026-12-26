// The `use_srtp` extension (RFC 5764 §4.1): which protection profile the
// two ends of a DTLS session agree for the traffic beside it.
//
// An instance with `srtp_profiles` offers or accepts one in its handshake
// and tells its consumer which was agreed (`secure_session`,
// `MSG_SESSION_AGREED`). That is all a profile is here: a number both ends
// named. The keys of that traffic come out of a secret the consumer exports
// (exporter.rs), by rules that are the consumer's.

use abi::contracts::net::secure_session as ss;

/// No profile was agreed.
const NO_SRTP_PROFILE: u16 = 0;

// The profiles this module negotiates and the names `srtp_profiles` takes
// them by (RFC 5764 §4.1.2, RFC 7714 §14.2).
fluxor_rt::name_table!(
    SRTP_PROFILE_NAMES = [
        b"aes128_cm_sha1_80",
        b"aead_aes_128_gcm",
        b"aead_aes_256_gcm",
    ]
);
const SRTP_PROFILES: [u16; 3] = [0x0001, 0x0007, 0x0008];

/// The profiles of a `srtp_profiles` value, comma-separated names in this
/// instance's order of preference. `None` for a name that is none, or one
/// given twice.
fn srtp_profiles_of(list: &[u8]) -> Option<([u16; SRTP_PROFILES.len()], u8)> {
    let mut out = [NO_SRTP_PROFILE; SRTP_PROFILES.len()];
    let mut n = 0usize;
    for name in list.split(|b| *b == b',') {
        let mut found = NO_SRTP_PROFILE;
        let mut i = 0;
        while i < SRTP_PROFILES.len() {
            if SRTP_PROFILE_NAMES.get(i) == name {
                found = SRTP_PROFILES[i];
            }
            i += 1;
        }
        if found == NO_SRTP_PROFILE || out[..n].contains(&found) {
            return None;
        }
        out[n] = found;
        n += 1;
    }
    Some((out, n as u8))
}

/// The profiles this instance offers or accepts, first the one it prefers.
fn srtp_profiles(s: &TlsState) -> &[u16] {
    let n = usize::from(s.srtp_count).min(SRTP_PROFILES.len());
    &s.srtp_list[..n]
}

/// Whether this instance's sessions stand for traffic beside them: they
/// agree a profile for it, and their consumer may export its secret.
const fn keys_other_traffic(s: &TlsState) -> bool {
    s.srtp_count > 0
}

/// The first of `mine` a client's `use_srtp` offers (`offered`: two bytes a
/// profile).
fn srtp_select(mine: &[u16], offered: Option<&[u8]>) -> Option<u16> {
    let offered = offered?;
    mine.iter().copied().find(|p| {
        offered
            .chunks_exact(2)
            .any(|o| u16::from_be_bytes([o[0], o[1]]) == *p)
    })
}

/// A server's side: the profile it answers `offered` with, or the alert it
/// ends the handshake on. An instance without `srtp_profiles` answers
/// nothing.
fn srtp_answer(s: &TlsState, offered: Option<&[u8]>) -> Result<u16, u8> {
    if s.srtp_count == 0 {
        return Ok(NO_SRTP_PROFILE);
    }
    srtp_select(srtp_profiles(s), offered).ok_or(ALERT_HANDSHAKE_FAILURE)
}

/// A client's: the profile the server's EncryptedExtensions (`body`)
/// settled on, or the alert.
fn srtp_answered(s: &TlsState, body: &[u8]) -> Result<u16, u8> {
    match (parse_encrypted_extensions_srtp(body), s.srtp_count) {
        (None, 0) => Ok(NO_SRTP_PROFILE),
        // The traffic this session is for would go unprotected.
        (None, _) => Err(ALERT_HANDSHAKE_FAILURE),
        (Some(Some(p)), _) if srtp_profiles(s).contains(&p) => Ok(p),
        _ => Err(ALERT_ILLEGAL_PARAMETER),
    }
}
