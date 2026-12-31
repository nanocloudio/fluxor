// Contract: remote_session — the session state of a `remote_channel`.
//
// Layer: contracts/mesh (public, stable).
//
// A `remote_channel` instance carries local channels across its transport
// sessions: one for a dialer, up to its `sessions` param for a listener.
// Its optional `session` output says when the instance has a session open
// (UP, with a new ordinal each time one opens) and when none is left (DOWN),
// so a consumer can stop sending toward a member that cannot hear it —
// refusing a request at once rather than waiting out a deadline for an
// answer that is not coming.
//
// Frames use the `[msg_type:1][len:2 LE][payload]` header the net contracts
// share. Their values, 0xD8..=0xDC, are `net::secure_session`'s too: the two
// surfaces run on channels of their own and share no channel pair, so a
// frame is read by the channel it arrives on.
//
// Every frame carries the session's ordinal: 1 for the first session the
// instance opened, counting up, so two `UP` frames with different ordinals
// say a session ended between them even if its `DOWN` was never read.
// Frames report the CURRENT state: when the output is full the next frame
// written is the latest transition, never a stale one. A consumer treats
// the session as down until it reads an `UP`.
//
// On `DOWN`, a record that `remote_channel` had begun sending is lost (see
// its `lost` counter); a record not yet begun waits in its input for the
// next session. A consumer that must not wait refuses its pending requests
// toward that member on `DOWN`.
//
// PEERS. An instance whose records carry their peer (`peer_tag`) also says,
// on the same output, whose session opened and whose ended (PEER_UP,
// PEER_DOWN), for a consumer that holds state for each peer. These are not
// the current state but the account of it:
//
// - every session that opened and ended has its PEER_DOWN, whatever other
//   sessions did meanwhile;
// - a PEER_DOWN follows the last record of that session on every channel, so
//   a consumer that releases on it what the peer held releases nothing the
//   peer sends later;
// - a session that ended before its PEER_UP could be written has only its
//   PEER_DOWN: a peer the consumer was not told of holds nothing, or what
//   its records said;
// - a peer whose newer session replaces its older one has the older one's
//   PEER_DOWN, then the newer one's PEER_UP, and no record of the newer one
//   before the PEER_DOWN.
//
// Records and frames arrive on different channels, so a consumer takes what
// waits on its record inputs before it acts on a PEER_DOWN.
//
// FORM. An instance whose channel table marks a channel `lossy` says, once
// for each `UP` it writes and right after it, how that session sends the
// records of those channels: as datagrams, which the network may lose, or in
// order on the session's stream, where a lost packet delays what follows it.
// The form is this end's alone and lasts as long as the session. An instance
// with no lossy channel never writes the frame.

use crate::contracts::net::peer_identity;
use crate::wire::le;

/// Frame header bytes.
pub const FRAME_HDR: usize = 3;

/// The session opened: `[session:4 LE]`.
pub const MSG_SESSION_UP: u8 = 0xD8;
/// The session ended: `[session:4 LE]`, the ordinal of the session that
/// ended (0 when none had opened).
pub const MSG_SESSION_DOWN: u8 = 0xD9;

/// A peer's session opened: `[fingerprint:32][session:4 LE]`, the peer's key
/// fingerprint (`peer_identity::fingerprint`) and the session's ordinal.
pub const MSG_PEER_UP: u8 = 0xDA;
/// A peer's session ended, and every record of it has been delivered or
/// counted lost. Payload as [`MSG_PEER_UP`]'s, the ordinal the ended
/// session's.
pub const MSG_PEER_DOWN: u8 = 0xDB;

/// How a session sends its lossy records: `[session:4 LE][form:1]`, the
/// ordinal of the [`MSG_SESSION_UP`] it follows and a [`Form`].
pub const MSG_SESSION_FORM: u8 = 0xDC;

/// Payload bytes of a session frame.
pub const PAYLOAD_LEN: usize = 4;
/// Whole-frame bytes of a session frame.
pub const FRAME_LEN: usize = FRAME_HDR + PAYLOAD_LEN;

/// Payload bytes of a form frame.
pub const FORM_PAYLOAD_LEN: usize = PAYLOAD_LEN + 1;
/// Whole-frame bytes of a form frame.
pub const FORM_FRAME_LEN: usize = FRAME_HDR + FORM_PAYLOAD_LEN;

/// Bytes of the fingerprint that names a peer.
pub const PEER_LEN: usize = peer_identity::MAX_FINGERPRINT;
/// Payload bytes of a peer frame, and its fields' offsets in the payload.
pub const PEER_PAYLOAD_LEN: usize = PEER_LEN + 4;
pub const OFF_PEER: usize = 0;
pub const OFF_PEER_SESSION: usize = OFF_PEER + PEER_LEN;
/// Whole-frame bytes of a peer frame, the longest this contract has.
pub const PEER_FRAME_LEN: usize = FRAME_HDR + PEER_PAYLOAD_LEN;

/// Encode a session frame: `up` for [`MSG_SESSION_UP`].
pub const fn encode(up: bool, session: u32) -> [u8; FRAME_LEN] {
    let s = session.to_le_bytes();
    [
        if up { MSG_SESSION_UP } else { MSG_SESSION_DOWN },
        PAYLOAD_LEN as u8,
        0,
        s[0],
        s[1],
        s[2],
        s[3],
    ]
}

/// Decode a session frame: `Some((up, session))`, or `None` for a frame
/// that is not one, a peer frame among them.
pub fn decode(frame: &[u8]) -> Option<(bool, u32)> {
    if frame.len() < FRAME_LEN || frame[1] != PAYLOAD_LEN as u8 || frame[2] != 0 {
        return None;
    }
    let up = match frame[0] {
        MSG_SESSION_UP => true,
        MSG_SESSION_DOWN => false,
        _ => return None,
    };
    Some((
        up,
        u32::from_le_bytes([frame[3], frame[4], frame[5], frame[6]]),
    ))
}

/// How a session sends the records of its lossy channels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Form {
    /// In order, on the session's reliable stream.
    Ordered = 1,
    /// Each in a datagram of its own.
    Datagrams = 2,
}

/// Encode a form frame.
pub const fn encode_form(session: u32, form: Form) -> [u8; FORM_FRAME_LEN] {
    let s = session.to_le_bytes();
    [
        MSG_SESSION_FORM,
        FORM_PAYLOAD_LEN as u8,
        0,
        s[0],
        s[1],
        s[2],
        s[3],
        form as u8,
    ]
}

/// Decode a form frame: `Some((session, form))`, or `None` for a frame that
/// is not one or names no form.
pub fn decode_form(frame: &[u8]) -> Option<(u32, Form)> {
    let [MSG_SESSION_FORM, lo, hi, s0, s1, s2, s3, form] = *frame else {
        return None;
    };
    if usize::from(u16::from_le_bytes([lo, hi])) != FORM_PAYLOAD_LEN {
        return None;
    }
    let form = match form {
        1 => Form::Ordered,
        2 => Form::Datagrams,
        _ => return None,
    };
    Some((u32::from_le_bytes([s0, s1, s2, s3]), form))
}

/// One peer frame, by field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Peer {
    /// [`MSG_PEER_UP`]; [`MSG_PEER_DOWN`] otherwise.
    pub up: bool,
    /// The peer's key fingerprint, zero past its length.
    pub fingerprint: [u8; PEER_LEN],
    /// The ordinal of the session that opened or ended.
    pub session: u32,
}

/// The frame for `peer`.
pub fn encode_peer(peer: &Peer) -> [u8; PEER_FRAME_LEN] {
    let mut b = [0u8; PEER_FRAME_LEN];
    b[0] = if peer.up { MSG_PEER_UP } else { MSG_PEER_DOWN };
    b[1] = PEER_PAYLOAD_LEN as u8;
    let (_, p) = b.split_at_mut(FRAME_HDR);
    p[OFF_PEER..OFF_PEER_SESSION].copy_from_slice(&peer.fingerprint);
    p[OFF_PEER_SESSION..].copy_from_slice(&peer.session.to_le_bytes());
    b
}

/// Decode a peer frame; `None` for a frame that is not one.
pub fn decode_peer(frame: &[u8]) -> Option<Peer> {
    let up = match *frame.first()? {
        MSG_PEER_UP => true,
        MSG_PEER_DOWN => false,
        _ => return None,
    };
    let len = [*frame.get(1)?, *frame.get(2)?];
    if u16::from_le_bytes(len) as usize != PEER_PAYLOAD_LEN {
        return None;
    }
    let p = frame.get(FRAME_HDR..PEER_FRAME_LEN)?;
    let (fp, session) = p.split_at(OFF_PEER_SESSION);
    let mut fingerprint = [0u8; PEER_LEN];
    fingerprint.copy_from_slice(fp);
    Some(Peer {
        up,
        fingerprint,
        session: le::read_u32(session, 0),
    })
}

const _: () = assert!(FORM_FRAME_LEN <= PEER_FRAME_LEN);
const _: () = assert!(PEER_PAYLOAD_LEN <= u8::MAX as usize);
const _: () = assert!(OFF_PEER_SESSION + 4 == PEER_PAYLOAD_LEN);
