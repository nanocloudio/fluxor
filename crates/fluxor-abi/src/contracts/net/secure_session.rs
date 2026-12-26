// Contract: secure_session — a secured session's sideband.
//
// Layer: contracts/net (public, stable).
//
// `secure_session`: what a secured session and its consumer tell each other
// beside the session's data. The stage that ran the handshake (`tls`) says
// what the two ends agreed for traffic the session does not carry, exports
// secrets of the session by label when it is asked to, and says which
// certificate this side presents. The consumer asks for those secrets, and
// confirms the peer by the certificate it was told to expect.
//
// A secret never rides this channel. It goes into the key vault, and the
// record that answers for it carries what takes it from there
// (`key_vault::TAKE`). What an agreed profile means, how long a secret it
// needs and which keys come out of one are the consumer's.
//
// Its frames share the `net_tlv` header and range of values with
// `net_proto` (registry `net_tlv` msgset) and ride the session's own
// channel, in order with it. No flag asks for them: a graph does, in the
// session stage's parameters.

use super::net_proto::CONN_ID_LEN;
use crate::contracts::key_vault;
use crate::wire::le;

/// What the two ends agreed for the traffic beside a session. Payload:
/// `[conn_id: u16 LE][profile: u16 LE]` ([`AGREED_LEN`]).
///
/// `profile` is the value the handshake settled on, as its extension writes
/// it (RFC 5764 §4.1.2). It directly follows the session's `MSG_ACCEPTED` or
/// `MSG_CONNECTED` and what goes with that, before any data. A session that
/// agreed none, on a stage whose graph asks for none, sends no such record.
pub use super::super::super::registry::msg::secure_session::MSG_SESSION_AGREED;
/// `MSG_SESSION_AGREED` payload length.
pub const AGREED_LEN: usize = CONN_ID_LEN + 2;

/// A `MSG_SESSION_AGREED` payload.
#[inline]
#[must_use]
pub const fn agreed(conn_id: u16, profile: u16) -> [u8; AGREED_LEN] {
    let c = conn_id.to_le_bytes();
    let p = profile.to_le_bytes();
    [c[0], c[1], p[0], p[1]]
}

/// `(conn_id, profile)` of a `MSG_SESSION_AGREED` payload; `None` unless it
/// is exactly one.
#[inline]
#[must_use]
pub fn agreed_parts(p: &[u8]) -> Option<(u16, u16)> {
    (p.len() == AGREED_LEN).then(|| (le::read_u16(p, 0), le::read_u16(p, CONN_ID_LEN)))
}

/// Export a secret of the session under a label: the exporter of TLS 1.3
/// (RFC 8446 §7.5), with no context. Payload: `[conn_id: u16 LE][len: u16
/// LE][label_len: u8][label]`.
///
/// Both ends of a session that ask for one label and one length are given
/// the same bytes. `label` is one to [`EXPORT_LABEL_MAX`] bytes, `len`
/// [`EXPORT_LEN_MIN`] to [`EXPORT_LEN_MAX`].
///
/// Every request is answered by exactly one [`MSG_SESSION_SECRET`], in the
/// order the requests were made, unless the session ends first. One of a
/// session the stage does not have is of a session that ended.
pub use super::super::super::registry::msg::secure_session::CMD_SESSION_EXPORT;
/// Longest label an export is asked for under.
pub const EXPORT_LABEL_MAX: usize = 32;
/// Shortest and longest secret an export makes: what the vault holds as one.
pub const EXPORT_LEN_MIN: usize = key_vault::secret::MIN_LEN;
pub const EXPORT_LEN_MAX: usize = key_vault::secret::MAX_LEN;
/// Bytes before a request's label.
pub const EXPORT_HEAD: usize = CONN_ID_LEN + 2 + 1;
/// Longest `CMD_SESSION_EXPORT` payload.
pub const EXPORT_PAYLOAD_MAX: usize = EXPORT_HEAD + EXPORT_LABEL_MAX;

/// A `CMD_SESSION_EXPORT` payload.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Export<'a> {
    pub conn_id: u16,
    pub len: u16,
    pub label: &'a [u8],
}

/// Read a `CMD_SESSION_EXPORT` payload; `None` unless it is exactly one with
/// a label and a length an export may have.
#[inline]
#[must_use]
pub fn export_parts(p: &[u8]) -> Option<Export<'_>> {
    let label = p.get(EXPORT_HEAD..)?;
    let len = le::read_u16(p, CONN_ID_LEN);
    let fits = label.len() == usize::from(p[EXPORT_HEAD - 1])
        && export_fits(usize::from(len), label.len());
    fits.then(|| Export {
        conn_id: le::read_u16(p, 0),
        len,
        label,
    })
}

/// Whether an export of `len` bytes under a label of `label_len` is one.
#[inline]
const fn export_fits(len: usize, label_len: usize) -> bool {
    label_len != 0
        && label_len <= EXPORT_LABEL_MAX
        && len >= EXPORT_LEN_MIN
        && len <= EXPORT_LEN_MAX
}

/// Write a `CMD_SESSION_EXPORT` payload into `buf`; its length, or `None`
/// when `buf` cannot hold it or no export has that label or length.
#[inline]
pub fn put_export(buf: &mut [u8], e: &Export<'_>) -> Option<usize> {
    if !export_fits(usize::from(e.len), e.label.len()) {
        return None;
    }
    let n = EXPORT_HEAD + e.label.len();
    let out = buf.get_mut(..n)?;
    out[0..2].copy_from_slice(&e.conn_id.to_le_bytes());
    out[2..4].copy_from_slice(&e.len.to_le_bytes());
    out[4] = e.label.len() as u8;
    out[EXPORT_HEAD..].copy_from_slice(e.label);
    Some(n)
}

/// The answer to a [`CMD_SESSION_EXPORT`]. Payload: `[conn_id: u16
/// LE][status: i8][len: u16 LE][token: 16]` ([`SECRET_LEN`]).
///
/// With `status` 0 the vault holds the secret, a `key_vault::suite::SECRET`
/// of `len` bytes that permits `DERIVE`, on offer for [`TAKE_WITHIN_MS`]
/// under `token`: `TAKE` makes it the consumer's, and it outlives the
/// session. Any other `status` is the refusal, with `len` and `token` zero:
///
/// | `status` | |
/// |---|---|
/// | `INVALID` | a label or a length no export has |
/// | `BUSY` | an earlier request is not settled: its answer is owed, or its secret still waits to be taken |
/// | `UNKNOWN_OP` | a session this stage exports nothing of |
///
/// A vault with no room for the secret ends the session.
pub use super::super::super::registry::msg::secure_session::MSG_SESSION_SECRET;
/// `MSG_SESSION_SECRET` payload length.
pub const SECRET_LEN: usize = CONN_ID_LEN + 1 + 2 + key_vault::offer::TOKEN_LEN;
/// How long the secret of a `MSG_SESSION_SECRET` can be taken.
pub const TAKE_WITHIN_MS: u32 = 10_000;

/// A `MSG_SESSION_SECRET` payload.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Secret {
    pub conn_id: u16,
    /// 0, or why there is none.
    pub status: i8,
    pub len: u16,
    pub token: [u8; key_vault::offer::TOKEN_LEN],
}

impl Secret {
    /// The refusal `status`.
    #[must_use]
    pub const fn refused(conn_id: u16, status: i8) -> Self {
        Self {
            conn_id,
            status,
            len: 0,
            token: [0; key_vault::offer::TOKEN_LEN],
        }
    }
}

/// A `MSG_SESSION_SECRET` payload.
#[inline]
#[must_use]
pub fn secret(s: &Secret) -> [u8; SECRET_LEN] {
    let mut o = [0u8; SECRET_LEN];
    o[0..2].copy_from_slice(&s.conn_id.to_le_bytes());
    o[2] = s.status as u8;
    o[3..5].copy_from_slice(&s.len.to_le_bytes());
    o[5..].copy_from_slice(&s.token);
    o
}

/// Read a `MSG_SESSION_SECRET` payload; `None` unless it is exactly one.
#[inline]
#[must_use]
pub fn secret_parts(p: &[u8]) -> Option<Secret> {
    if p.len() != SECRET_LEN {
        return None;
    }
    let mut token = [0u8; key_vault::offer::TOKEN_LEN];
    token.copy_from_slice(&p[5..]);
    Some(Secret {
        conn_id: le::read_u16(p, 0),
        status: p[2] as i8,
        len: le::read_u16(p, 3),
        token,
    })
}

/// Bytes of a certificate's fingerprint: the SHA-256 of its whole DER
/// encoding, what `a=fingerprint:sha-256` (RFC 8122) writes in hex.
pub const FINGERPRINT_LEN: usize = 32;

/// The fingerprint of the certificate the session stage presents, for the
/// consumer to signal to its peers. Payload: `[sha256: 32]`
/// ([`OWN_CERT_LEN`]). Of no session: sent when the stage has its
/// certificate and again whenever it presents another.
pub use super::super::super::registry::msg::secure_session::MSG_OWN_CERT;
/// `MSG_OWN_CERT` payload length.
pub const OWN_CERT_LEN: usize = FINGERPRINT_LEN;

/// The fingerprint of a `MSG_OWN_CERT` payload; `None` unless it is exactly
/// one.
#[inline]
#[must_use]
pub fn own_cert_parts(p: &[u8]) -> Option<[u8; FINGERPRINT_LEN]> {
    if p.len() != OWN_CERT_LEN {
        return None;
    }
    let mut f = [0u8; FINGERPRINT_LEN];
    f.copy_from_slice(p);
    Some(f)
}

/// Confirm a session's peer: the fingerprints it was signalled with.
/// Payload: `[conn_id: u16 LE][count: u8][sha256: 32]…`, one to
/// [`CONFIRM_MAX`] of them.
///
/// Under `peer_auth: signalled` a session is announced once its peer has
/// proven the key of the certificate it presented, and until this names that
/// certificate it carries no data and answers no export. One fingerprint
/// that matches releases it; none ends it, the peer told `bad_certificate`.
/// A session already confirmed, and one whose peer nothing need confirm,
/// takes it without effect.
pub use super::super::super::registry::msg::secure_session::CMD_SESSION_CONFIRM;
/// Most fingerprints one confirmation carries.
pub const CONFIRM_MAX: usize = 4;
/// Bytes before a confirmation's fingerprints.
pub const CONFIRM_HEAD: usize = CONN_ID_LEN + 1;
/// Longest `CMD_SESSION_CONFIRM` payload.
pub const CONFIRM_LEN_MAX: usize = CONFIRM_HEAD + CONFIRM_MAX * FINGERPRINT_LEN;

/// `(conn_id, the fingerprints one after another)` of a
/// `CMD_SESSION_CONFIRM` payload; `None` unless it is exactly one.
#[inline]
#[must_use]
pub fn confirm_parts(p: &[u8]) -> Option<(u16, &[u8])> {
    let n = usize::from(*p.get(CONN_ID_LEN)?);
    if n == 0 || n > CONFIRM_MAX || p.len() != CONFIRM_HEAD + n * FINGERPRINT_LEN {
        return None;
    }
    Some((le::read_u16(p, 0), p.get(CONFIRM_HEAD..)?))
}

/// Write a `CMD_SESSION_CONFIRM` payload into `buf`; its length, or `None`
/// when `buf` cannot hold it or there are not one to [`CONFIRM_MAX`]
/// fingerprints.
#[inline]
pub fn put_confirm(
    buf: &mut [u8],
    conn_id: u16,
    fingerprints: &[[u8; FINGERPRINT_LEN]],
) -> Option<usize> {
    let n = fingerprints.len();
    if n == 0 || n > CONFIRM_MAX {
        return None;
    }
    let out = buf.get_mut(..CONFIRM_HEAD + n * FINGERPRINT_LEN)?;
    out[0..2].copy_from_slice(&conn_id.to_le_bytes());
    out[2] = n as u8;
    for (o, f) in out[CONFIRM_HEAD..]
        .chunks_exact_mut(FINGERPRINT_LEN)
        .zip(fingerprints)
    {
        o.copy_from_slice(f);
    }
    Some(CONFIRM_HEAD + n * FINGERPRINT_LEN)
}
