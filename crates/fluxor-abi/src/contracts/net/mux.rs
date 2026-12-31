// Contract: mux — multiplexed session protocol surface.
//
// Layer: contracts/net (public, stable).
//
// See docs/architecture/protocol_surfaces.md §Multiplexed Session
// Surface.
//
// The multiplexed session surface is a channel contract for transports
// that expose many logical streams or message channels over one
// transport association. Intended consumers: QUIC engines (the canonical
// case), future SCTP-data-channel-style transports, and application-
// defined mux layers that don't want to be forced through a TCP-shaped
// `transport.stream` abstraction.
//
// Status: live. The QUIC foundation module is the provider; `mux_echo`
// (fixtures) is the in-tree consumer, and consuming HTTP/3 and MQTT-over-QUIC
// modules live downstream.
//
// This surface is PROTOCOL-NEUTRAL and complete. A provider implements
// the whole lifecycle below for every session it carries, whatever
// application protocol the session negotiated — there is no reduced
// profile, no ALPN-conditional subset, and no application vocabulary in
// any payload. Everything a transport knows about an application is
// carried as opaque bytes: the negotiated ALPN token, stream contents,
// datagram contents, and application error codes.
//
// Frames use the same [msg_type: u8] [len: u16 LE] [payload...] TLV
// header as net_proto, datagram, packet, and session_ctrl so the
// shared SDK helpers (net_read_frame, net_write_frame) work unchanged,
// and the ABI registry's `net_tlv` msgset (`abi/registry.toml`) gives every
// message type of every surface sharing this header a distinct value,
// so a single channel pair may carry multiple contracts unambiguously.
//
// Identity model:
//
//   session_id: u32 LE
//     Transport-association handle. One mux-capable transport (one QUIC
//     connection, one SCTP association) maps to one session_id. Allocated
//     by the provider and announced in MSG_MUX_SESSION_OPENED. Opaque: a
//     consumer compares it and echoes it, and does not index by it. An id
//     names one session, not the slot that held it: a later session in the
//     same slot has another id, so a command still on its way to a session
//     that ended reaches no other. The provider drops such a command.
//
//   stream_id: u32 LE
//     Stream-within-session handle. Per-session namespace — stream_id
//     space is independent across sessions. Allocated by the provider
//     in MSG_MUX_STREAM_OPENED / MSG_MUX_STREAM_ACCEPTED.
//
// Why `stream_id` is u32 LE rather than QUIC's 62-bit varint: it is an
// OPAQUE LOCAL HANDLE for addressing the stream over this channel, not
// the wire id. Every data-plane command (`CMD_MUX_STREAM_SEND`,
// `_CLOSE`, `_ACK`, `_RESET`, `_STOP_SENDING`) addresses a stream by
// this handle, which keeps the hot-path prefix a fixed 8 bytes and lets
// the provider index its slot table directly.
//
// An application that needs the transport's own stream identity — HTTP/3
// needs it for GOAWAY and PRIORITY_UPDATE — reads the `quic_stream_id`
// field carried on MSG_MUX_STREAM_OPENED / MSG_MUX_STREAM_ACCEPTED and
// keeps its own handle→id mapping. The two are NOT derivable from each
// other: a consumer must never do arithmetic on a handle to guess a wire
// id, and a provider must never truncate a wire id into a handle.
//
// Handles are not reused while the application can still observe them: a
// provider reclaims a handle only after the stream's terminal event
// (MSG_MUX_STREAM_CLOSED / _RESET) has actually been delivered.
//
// Continuity integration: a QUIC connection is the natural unit of
// `transport_migratable` continuity. A migrated connection keeps its
// stream_ids; the provider that takes it over announces it with
// MSG_MUX_SESSION_OPENED under a session_id of its own. Session control
// EPOCH_BUMP / RELOCATE coordinate the migration with anchors / workers
// above.

use crate::wire::le;

/// Frame header size (msg_type + len).
pub const FRAME_HDR: usize = 3;

/// Read the leading `session_id` of a session-scoped payload. Callers
/// bounds-check `payload.len() >= SESSION_ID_BYTES` first (frame
/// validation), as with `net_proto::conn_id`.
#[inline]
pub fn session_id(payload: &[u8]) -> u32 {
    u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]])
}

/// Write `session_id` into the leading bytes of a session-scoped payload.
#[inline]
pub fn put_session_id(payload: &mut [u8], session_id: u32) {
    payload[0..SESSION_ID_BYTES].copy_from_slice(&session_id.to_le_bytes());
}

/// Read the `stream_id` of a stream-scoped payload
/// (`[session_id: u32 LE][stream_id: u32 LE]…`). Callers bounds-check
/// `payload.len() >= SESSION_ID_BYTES + STREAM_ID_BYTES` first.
#[inline]
pub fn stream_id(payload: &[u8]) -> u32 {
    u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]])
}

/// Write `stream_id` into a stream-scoped payload, after the session id.
#[inline]
pub fn put_stream_id(payload: &mut [u8], stream_id: u32) {
    payload[SESSION_ID_BYTES..SESSION_ID_BYTES + STREAM_ID_BYTES]
        .copy_from_slice(&stream_id.to_le_bytes());
}

/// Bytes of session_id (u32 LE) carried on session-scoped messages.
pub const SESSION_ID_BYTES: usize = 4;
/// Bytes of stream_id (u32 LE) carried on stream-scoped messages.
pub const STREAM_ID_BYTES: usize = 4;
/// Bytes of the transport's own stream identity (u64 LE) carried as
/// metadata on MSG_MUX_STREAM_OPENED / MSG_MUX_STREAM_ACCEPTED.
pub const QUIC_STREAM_ID_BYTES: usize = 8;
/// Bytes of an application error code (u64 LE) on reset / stop-sending.
pub const APP_ERROR_BYTES: usize = 8;

// ─── Stream flags (open command + opened/accepted events) ──────────

/// Bidirectional stream (both halves usable).
pub const STREAM_FLAG_BIDI: u8 = 1 << 0;
/// Unidirectional stream — send-only from whoever opened it, and
/// receive-only for the peer.
pub const STREAM_FLAG_UNI: u8 = 1 << 1;
/// Mark this stream as urgent / high priority.
pub const STREAM_FLAG_URGENT: u8 = 1 << 2;
/// Set on MSG_MUX_STREAM_OPENED / MSG_MUX_STREAM_ACCEPTED when the LOCAL
/// endpoint initiated the stream; clear when the peer did.
///
/// This is the generic initiator bit. It exists so a consumer never has
/// to recover direction and initiator by masking the low bits of a QUIC
/// stream id — that arithmetic is transport-specific, and a consumer
/// doing it has reached through the contract into the provider.
pub const STREAM_FLAG_LOCAL_INIT: u8 = 1 << 3;

// ─── Session flags (MSG_MUX_SESSION_OPENED) ────────────────────────

/// Set when the LOCAL endpoint initiated the session (client role for a
/// QUIC connection); clear when it was accepted from a peer.
///
/// The provider assigns no application meaning to the role — it reports
/// which side dialled, and the application decides what that implies.
pub const SESSION_FLAG_LOCAL_INIT: u8 = 1 << 0;

// ─── Status codes ──────────────────────────────────────────────────

pub const STATUS_OK: u8 = 0;
pub const STATUS_NO_CAPACITY: u8 = 1;
pub const STATUS_PROTOCOL_ERROR: u8 = 2;
pub const STATUS_CLOSED: u8 = 3;
pub const STATUS_TIMEOUT: u8 = 4;
pub const STATUS_FLOW_BLOCKED: u8 = 5;
/// The stream was terminated by RESET_STREAM (local or peer) rather than
/// finishing cleanly. Carried as the `reason` on MSG_MUX_STREAM_CLOSED
/// where a terminal event is owed but the detail already went out on
/// MSG_MUX_STREAM_RESET.
pub const STATUS_RESET: u8 = 6;

// ─── Upstream: consumer → provider ─────────────────────────────────

/// Close a transport-level session and all streams in it.
/// Payload: [session_id: u32 LE] [reason: u8].
///
/// Optionally followed by [app_error: u64 LE], which the provider places
/// in the transport's application-close frame (QUIC CONNECTION_CLOSE of
/// type 0x1d; 0 when absent). The provider does not interpret the code. A
/// session whose handshake is not complete has no application close to
/// send: the peer is told only that the application closed it (QUIC type
/// 0x1c, APPLICATION_ERROR).
///
/// `reason` says how:
///
/// - `STATUS_OK` closes in order. Everything the consumer sent on the
///   session before this command goes out first, a held write included, and
///   the peer is told of the close once it has acknowledged all of it. A
///   peer that does not is given [`SESSION_CLOSE_FLUSH_MS`], after which
///   the session closes with what is left unsent.
/// - Any other status closes at once: what is held, queued or
///   unacknowledged is dropped.
///
/// The provider drops commands for the session that follow this one, except
/// that a later close at once ends an earlier one still flushing. Either
/// way MSG_MUX_SESSION_CLOSED follows when the session is gone.
pub use super::super::super::registry::msg::mux::CMD_MUX_SESSION_CLOSE;
/// The longest a [`CMD_MUX_SESSION_CLOSE`] with `STATUS_OK` waits for the
/// peer to acknowledge what was sent before it.
pub const SESSION_CLOSE_FLUSH_MS: u32 = 10_000;

/// Open a stream within an existing session.
/// Payload: [session_id: u32 LE] [flags: u8].
/// `flags` carries STREAM_FLAG_BIDI / STREAM_FLAG_UNI /
/// STREAM_FLAG_URGENT. Provider responds with exactly one
/// MSG_MUX_STREAM_OPENED, whose `status` is STATUS_NO_CAPACITY when no slot
/// or no peer MAX_STREAMS credit is available. One session's opens are
/// answered in the order they were sent.
pub use super::super::super::registry::msg::mux::CMD_MUX_STREAM_OPEN;

/// Close the LOCAL SEND HALF of a stream — the clean end-of-stream
/// signal (QUIC STREAM frame with the FIN bit) emitted after every byte
/// already queued on the stream has drained.
/// Payload: [session_id: u32 LE] [stream_id: u32 LE] [flags: u8].
pub use super::super::super::registry::msg::mux::CMD_MUX_STREAM_CLOSE;

/// Send bytes on a stream.
/// Payload: [session_id: u32 LE] [stream_id: u32 LE] [data: ...].
///
/// Reliable and all-or-nothing: a write is never truncated. How far the
/// consumer may send is what MSG_MUX_STREAM_CREDIT and
/// MSG_MUX_SESSION_CREDIT last said: a write within both limits is taken at
/// once, so a consumer that keeps within them never waits on one stream's
/// peer to send on another.
///
/// A write past a limit is held by its session and applied once there is
/// room. Commands for other sessions go on, but a further write or close
/// for the same session waits behind it at the head of the command channel,
/// and every other session's commands wait with it. A session whose peer
/// keeps its writes waiting for the idle timeout in force is closed: that
/// long for one write, or over a run of held writes with none finding room
/// at once, each that is taken counting for a second against it. A write
/// that can never apply — an unknown stream, one whose send half is closed,
/// or one larger than the stream's whole send buffer — is refused with
/// MSG_MUX_STREAM_ERROR.
pub use super::super::super::registry::msg::mux::CMD_MUX_STREAM_SEND;

/// Acknowledge a flow-control credit grant from the consumer (consumer
/// has drained `bytes` from its receive buffer for this stream).
/// Payload: [session_id: u32 LE] [stream_id: u32 LE] [bytes: u32 LE].
///
/// This is what advances the provider's MAX_STREAM_DATA and MAX_DATA
/// windows. A consumer that never sends it will eventually be stalled by
/// the peer running out of credit — the provider must not invent credit
/// on the consumer's behalf. Every byte of MSG_MUX_STREAM_RX is owed one,
/// though its stream has since been closed or reset: the session's window
/// is shared by all its streams. Bytes never delivered, because the peer
/// reset the stream first, are the provider's to give back. An
/// acknowledgement for more than was delivered counts for what was.
pub use super::super::super::registry::msg::mux::CMD_MUX_STREAM_ACK;

/// Send an unreliable datagram on the session (RFC 9221 QUIC DATAGRAM).
/// Session-scoped, not stream-scoped: there is no stream_id and no
/// retransmission. Payload: [session_id: u32 LE] [key: u8] [data: ...].
///
/// The provider holds a datagram until the transport has room to send it,
/// and holds only what is still worth sending: a datagram replaces the
/// unsent one of the same session with the same `key`. `key` is a number
/// the sender chooses — one per flow whose newest datagram is the one that
/// counts — and is not sent to the peer. A session whose datagrams are all
/// under different keys loses its oldest unsent one when the provider holds
/// as many as it can.
///
/// `data` is at most the `max_datagram` of the session's
/// MSG_MUX_SESSION_OPENED: a larger datagram, and any on a session whose
/// `max_datagram` is 0, is dropped. Nothing answers this command. The
/// provider counts every datagram it drops or replaces; a sender that needs
/// to know what arrived numbers its own data. The provider never inspects
/// `data` and never gates this on the negotiated protocol.
pub use super::super::super::registry::msg::mux::CMD_MUX_DATAGRAM_SEND;

/// Abruptly terminate the LOCAL SEND HALF of a stream (QUIC
/// RESET_STREAM, RFC 9000 §19.4). Queued bytes are discarded.
/// Payload: [session_id: u32 LE] [stream_id: u32 LE] [app_error: u64 LE].
///
/// `app_error` is an opaque application error code — the provider copies
/// it into the transport frame and never interprets it. HTTP/3 and QPACK
/// error codes are the application's values.
pub use super::super::super::registry::msg::mux::CMD_MUX_STREAM_RESET;

/// Ask the peer to stop sending on a stream (QUIC STOP_SENDING,
/// RFC 9000 §19.5).
/// Payload: [session_id: u32 LE] [stream_id: u32 LE] [app_error: u64 LE].
///
/// The peer is expected to answer with RESET_STREAM, which surfaces
/// locally as MSG_MUX_STREAM_RESET. `app_error` is opaque.
pub use super::super::super::registry::msg::mux::CMD_MUX_STREAM_STOP_SENDING;

// ─── Downstream: provider → consumer ───────────────────────────────

/// Session established and ready to carry streams.
/// Payload:
/// `[session_id: u32 LE] [status: u8] [flags: u8] [alpn_len: u8]
///  [alpn: alpn_len bytes] [max_datagram: u16 LE]`
///
/// Emitted exactly once per session, before any stream event for that
/// session, and retried under backpressure rather than dropped. This is
/// how a consumer learns a session exists — it must never assume session
/// `0`, infer a session from the first stream that arrives on it, or
/// reach into the provider's connection table.
///
/// `flags` carries SESSION_FLAG_LOCAL_INIT. `alpn` is the negotiated
/// application-layer protocol token as OPAQUE BYTES (RFC 7301), with
/// `alpn_len == 0` meaning no ALPN was negotiated. The provider performs
/// the negotiation but assigns the token no meaning: selecting behaviour
/// from it is the consumer's job.
///
/// `max_datagram` is the most `data` bytes one CMD_MUX_DATAGRAM_SEND may
/// carry on this session, whatever the size of the path's packets, and 0
/// when the peer takes no datagrams. It does not change while the session
/// lasts.
pub use super::super::super::registry::msg::mux::MSG_MUX_SESSION_OPENED;

/// Session closed (peer-initiated, drain timeout, or local close).
/// Payload: [session_id: u32 LE] [reason: u8].
///
/// Optionally followed by [app_error: u64 LE] when the close carried an
/// application error code the contract can convey. Emitted exactly once
/// per session that was announced with MSG_MUX_SESSION_OPENED.
pub use super::super::super::registry::msg::mux::MSG_MUX_SESSION_CLOSED;

/// Stream opened locally (response to CMD_MUX_STREAM_OPEN).
/// Payload:
/// `[session_id: u32 LE] [stream_id: u32 LE] [status: u8] [flags: u8]
///  [quic_stream_id: u64 LE]`
///
/// `flags` carries STREAM_FLAG_BIDI / _UNI and STREAM_FLAG_LOCAL_INIT
/// (always set here). `quic_stream_id` is the transport's own stream
/// identity; it is meaningful only when `status == STATUS_OK`.
pub use super::super::super::registry::msg::mux::MSG_MUX_STREAM_OPENED;

/// Stream opened by the remote peer.
/// Payload:
/// `[session_id: u32 LE] [stream_id: u32 LE] [flags: u8]
///  [quic_stream_id: u64 LE]`
///
/// Emitted for EVERY peer-initiated stream, bidirectional and
/// unidirectional alike, before any bytes from that stream. `flags`
/// carries STREAM_FLAG_BIDI / _UNI with STREAM_FLAG_LOCAL_INIT clear.
///
/// The provider does not read, classify, rewrite, or withhold any byte
/// of the stream — including the leading varint that some application
/// protocols use as a stream type. Every byte the peer sent reaches the
/// consumer in order, on MSG_MUX_STREAM_RX.
pub use super::super::super::registry::msg::mux::MSG_MUX_STREAM_ACCEPTED;

/// Stream closed cleanly (peer FIN, or confirmation of a local close).
/// Payload: [session_id: u32 LE] [stream_id: u32 LE] [reason: u8].
///
/// Emitted exactly once per stream and retried under backpressure — an
/// empty FIN that carries no data still produces it. Delivery of the
/// terminal event is tracked independently of data delivery, so a
/// backpressured close never causes already-delivered bytes to repeat.
pub use super::super::super::registry::msg::mux::MSG_MUX_STREAM_CLOSED;

/// Received bytes on a stream.
/// Payload: [session_id: u32 LE] [stream_id: u32 LE] [data: ...].
pub use super::super::super::registry::msg::mux::MSG_MUX_STREAM_RX;

/// Received an unreliable datagram on the session (RFC 9221 QUIC
/// DATAGRAM). Session-scoped. Payload: [session_id: u32 LE] [data: ...].
///
/// Delivered on every session that negotiated DATAGRAM support. The
/// provider enforces the negotiated size and preserves unreliable
/// semantics: datagrams may be lost, repeated by the network or reordered,
/// against each other and against the session's streams. It never interprets
/// the payload and never gates delivery on the negotiated protocol.
pub use super::super::super::registry::msg::mux::MSG_MUX_DATAGRAM_RX;

/// Peer-identity sideband for the session: a one-shot event a transport
/// emits once the underlying secure handshake binds the peer, so an
/// application consuming the mux surface (e.g. an mqtt codec) learns the
/// authenticated peer identity without reaching into the transport.
/// Session-scoped.
///
/// The payload is a `peer_identity` record (`contracts/net/peer_identity`),
/// which owns the layout and its accessors; `peer_identity::PAYLOAD_FIXED`
/// is its fixed portion. `verification_flags` says which checks actually
/// ran, and the principal is absent unless the chain and the SAN were both
/// verified.
///
/// Emitted for every mux session, whatever protocol it negotiated. A
/// session whose peer presented no credential still gets one, with
/// `verification_result = NO_CREDENTIAL` and no principal: silence
/// would be indistinguishable from an event still in flight.
pub use super::super::super::registry::msg::peer_identity::MSG_PEER_IDENTITY as MSG_MUX_PEER_IDENTITY;

/// Peer reset a stream abruptly (QUIC RESET_STREAM, RFC 9000 §19.4), or
/// confirmation that a locally requested reset was applied.
/// Payload: [session_id: u32 LE] [stream_id: u32 LE] [app_error: u64 LE].
///
/// Terminal for the stream's receive half. `app_error` is the peer's
/// opaque application error code, passed through uninterpreted.
pub use super::super::super::registry::msg::mux::MSG_MUX_STREAM_RESET;

/// Peer asked us to stop sending on a stream (QUIC STOP_SENDING,
/// RFC 9000 §19.5).
/// Payload: [session_id: u32 LE] [stream_id: u32 LE] [app_error: u64 LE].
///
/// The consumer is expected to stop producing on that stream and answer
/// with CMD_MUX_STREAM_RESET carrying an application error code of its
/// choosing. `app_error` is opaque.
pub use super::super::super::registry::msg::mux::MSG_MUX_STREAM_STOPPED;

/// How far the consumer may send on one stream moved.
/// Payload: [session_id: u32 LE] [stream_id: u32 LE] [limit: u32 LE].
///
/// `limit` is an offset into the stream: bytes of its CMD_MUX_STREAM_SEND
/// data counted from the first, modulo 2^32. A consumer that has sent `sent`
/// bytes may send `n` more while `stream_credit::fits(sent, n, limit)`, and
/// while MSG_MUX_SESSION_CREDIT's limit, counted over all the session's
/// streams, allows it too.
///
/// The first report follows the stream's MSG_MUX_STREAM_OPENED, or the
/// MSG_MUX_STREAM_ACCEPTED of a bidirectional one; until then the limit is
/// 0. Later ones come as the peer's acknowledgements and window updates make
/// room, not per packet: once a quarter of the stream's send buffer has come
/// free, when the consumer had used all it was given, and when everything
/// sent has been acknowledged. A limit never moves back. Nothing is reported
/// for a stream whose send half is closed or reset.
pub use super::super::super::registry::msg::mux::MSG_MUX_STREAM_CREDIT;

/// How far the consumer may send on the session, over all its streams.
/// Payload: [session_id: u32 LE] [limit: u32 LE].
///
/// The transport's window on the whole association (QUIC MAX_DATA) as the
/// consumer counts it: every data byte of every CMD_MUX_STREAM_SEND the
/// consumer has sent on the session, those answered with
/// MSG_MUX_STREAM_ERROR included, from its MSG_MUX_SESSION_OPENED on, modulo
/// 2^32. Reported after that event, before any stream's credit, and then
/// each time the peer moves the window. A limit never moves back.
pub use super::super::super::registry::msg::mux::MSG_MUX_SESSION_CREDIT;

/// Generic session-scoped error.
/// Payload: [session_id: u32 LE] [answer: i8].
pub use super::super::super::registry::msg::mux::MSG_MUX_SESSION_ERROR;

/// Generic stream-scoped error.
/// Payload: [session_id: u32 LE] [stream_id: u32 LE] [answer: i8].
///
/// This is how a refused reliable command is reported. A provider that can
/// never take a `CMD_MUX_STREAM_SEND` whole — an unknown stream, one whose
/// send half is closed, more than its send buffer holds — emits this rather
/// than truncating or silently dropping the write, so the consumer knows the
/// bytes did not go out. Retried under backpressure rather than dropped.
pub use super::super::super::registry::msg::mux::MSG_MUX_STREAM_ERROR;

// ─── Payload layout helpers ────────────────────────────────────────

/// Byte offset of the first data byte after the session+stream prefix
/// on stream-scoped data messages (`CMD_MUX_STREAM_SEND` /
/// `MSG_MUX_STREAM_RX`):
/// `[session_id:4][stream_id:4] = 8 bytes`.
pub const STREAM_DATA_PREFIX: usize = SESSION_ID_BYTES + STREAM_ID_BYTES;

/// Payload length of `MSG_MUX_STREAM_CREDIT`.
pub const STREAM_CREDIT_LEN: usize = STREAM_DATA_PREFIX + 4;
/// Payload length of `MSG_MUX_SESSION_CREDIT`.
pub const SESSION_CREDIT_LEN: usize = SESSION_ID_BYTES + 4;

/// `(session_id, stream_id, limit)` of a `MSG_MUX_STREAM_CREDIT` payload,
/// or `None` unless it is exactly one.
#[inline]
pub fn stream_credit_parts(p: &[u8]) -> Option<(u32, u32, u32)> {
    if p.len() != STREAM_CREDIT_LEN {
        return None;
    }
    Some((session_id(p), stream_id(p), le::read_u32(p, 8)))
}

/// `(session_id, limit)` of a `MSG_MUX_SESSION_CREDIT` payload, or `None`
/// unless it is exactly one.
#[inline]
pub fn session_credit_parts(p: &[u8]) -> Option<(u32, u32)> {
    if p.len() != SESSION_CREDIT_LEN {
        return None;
    }
    Some((session_id(p), le::read_u32(p, 4)))
}

/// Byte offset of the first data byte of a `CMD_MUX_DATAGRAM_SEND`:
/// `[session_id:4][key:1] = 5 bytes`.
pub const DATAGRAM_SEND_PREFIX: usize = SESSION_ID_BYTES + 1;

/// `(session_id, key, data)` of a `CMD_MUX_DATAGRAM_SEND` payload, or `None`
/// for one too short to name its session and key.
#[inline]
pub fn datagram_send_parts(p: &[u8]) -> Option<(u32, u8, &[u8])> {
    let key = *p.get(SESSION_ID_BYTES)?;
    Some((session_id(p), key, p.get(DATAGRAM_SEND_PREFIX..)?))
}

/// `(session_id, reason, app_error)` of a `CMD_MUX_SESSION_CLOSE` payload,
/// `app_error` 0 when it carries none, or `None` unless it is exactly one.
#[inline]
pub fn session_close_parts(p: &[u8]) -> Option<(u32, u8, u64)> {
    const BARE: usize = SESSION_ID_BYTES + 1;
    if p.len() != BARE && p.len() != BARE + APP_ERROR_BYTES {
        return None;
    }
    let mut code = 0u64;
    for (i, b) in p.iter().enumerate().skip(BARE) {
        code |= u64::from(*b) << (8 * (i - BARE));
    }
    Some((session_id(p), p[SESSION_ID_BYTES], code))
}

/// Payload length of `MSG_MUX_STREAM_OPENED` after the session+stream
/// prefix: `[status:1][flags:1][quic_stream_id:8]`.
pub const STREAM_OPENED_BODY: usize = 1 + 1 + QUIC_STREAM_ID_BYTES;

/// Payload length of `MSG_MUX_STREAM_ACCEPTED` after the session+stream
/// prefix: `[flags:1][quic_stream_id:8]`.
pub const STREAM_ACCEPTED_BODY: usize = 1 + QUIC_STREAM_ID_BYTES;

/// Parts of a `MSG_MUX_STREAM_ACCEPTED` body: `(flags, quic_stream_id)`.
/// The QUIC stream id is transport identity — consumers read it through
/// this accessor rather than literal offsets. Callers bounds-check
/// `body.len() >= STREAM_ACCEPTED_BODY` first.
#[inline]
pub fn stream_accepted_parts(body: &[u8]) -> (u8, u64) {
    (
        body[0],
        u64::from_le_bytes([
            body[1], body[2], body[3], body[4], body[5], body[6], body[7], body[8],
        ]),
    )
}

/// Payload length of `MSG_MUX_STREAM_RESET` / `_STOPPED` and of
/// `CMD_MUX_STREAM_RESET` / `_STOP_SENDING` after the session+stream
/// prefix: `[app_error:8]`.
pub const STREAM_APP_ERROR_BODY: usize = APP_ERROR_BYTES;

/// Minimum payload length of `MSG_MUX_SESSION_OPENED` after the session
/// id: `[status:1][flags:1][alpn_len:1][max_datagram:2]`, plus `alpn_len`
/// opaque bytes before `max_datagram`.
pub const SESSION_OPENED_BODY_MIN: usize = SESSION_OPENED_ALPN + 2;
/// Byte offset of the ALPN token after the session id.
const SESSION_OPENED_ALPN: usize = 1 + 1 + 1;

/// One `MSG_MUX_SESSION_OPENED`, by field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionOpened<'a> {
    pub session: u32,
    /// `STATUS_OK`, or why no session was opened.
    pub status: u8,
    pub flags: u8,
    /// The negotiated ALPN token, empty when none was.
    pub alpn: &'a [u8],
    /// The most data bytes one datagram may carry; 0 for none.
    pub max_datagram: u16,
}

/// The fields of a `MSG_MUX_SESSION_OPENED` payload, or `None` unless it is
/// exactly one.
#[inline]
pub fn session_opened_parts(p: &[u8]) -> Option<SessionOpened<'_>> {
    let body = p.get(SESSION_ID_BYTES..)?;
    let [status, flags, alpn_len, rest @ ..] = body else {
        return None;
    };
    let alpn = rest.get(..usize::from(*alpn_len))?;
    let [lo, hi] = rest.get(alpn.len()..)? else {
        return None;
    };
    Some(SessionOpened {
        session: session_id(p),
        status: *status,
        flags: *flags,
        alpn,
        max_datagram: u16::from_le_bytes([*lo, *hi]),
    })
}

/// Write the payload of a `MSG_MUX_SESSION_OPENED` into `out`; its length,
/// or `None` when `out` or the token's length byte cannot hold it.
#[inline]
pub fn put_session_opened(out: &mut [u8], o: &SessionOpened<'_>) -> Option<usize> {
    let alpn_len = u8::try_from(o.alpn.len()).ok()?;
    let len = SESSION_ID_BYTES + SESSION_OPENED_BODY_MIN + o.alpn.len();
    let out = out.get_mut(..len)?;
    let (session, body) = out.split_at_mut(SESSION_ID_BYTES);
    session.copy_from_slice(&o.session.to_le_bytes());
    let (fixed, rest) = body.split_at_mut(SESSION_OPENED_ALPN);
    fixed.copy_from_slice(&[o.status, o.flags, alpn_len]);
    let (alpn, max) = rest.split_at_mut(o.alpn.len());
    alpn.copy_from_slice(o.alpn);
    max.copy_from_slice(&o.max_datagram.to_le_bytes());
    Some(len)
}

/// Maximum data bytes the QUIC provider accepts in one
/// `CMD_MUX_STREAM_SEND`: one packet's worth of stream data. A reliable
/// write larger than this is refused, not truncated — the engine reads
/// frames with an alignment-preserving reader, so an oversize frame
/// neither desyncs the FIFO nor silently loses its tail.
///
/// This is a real transport bound, independent of any protocol. A stream
/// holds several such writes: its send buffer keeps each byte until the
/// peer acknowledges it, so a lost packet can be sent again.
pub const MUX_QUIC_STREAM_SEND_MAX: usize = 1200;

/// Maximum data bytes the QUIC provider delivers in one
/// `MSG_MUX_STREAM_RX`, matching its per-stream receive buffer.
///
/// Published for the same reason the send bound is: a consumer has to size
/// the scratch it copies a frame into, and the only safe number is the one
/// the provider will actually emit. Sizing that scratch from a PROTOCOL
/// budget instead — a maximum header block, a slot accumulator — silently
/// couples two unrelated limits, and the failure is a truncated copy of a
/// frame the channel has already consumed: no error, no retry, and a
/// request or response that is simply short.
///
/// This is larger than [`MUX_QUIC_STREAM_SEND_MAX`], and deliberately so.
/// The send bound is what one write may carry; this is what a peer's
/// packets may already have delivered, and the transport
/// does not get to choose how much a peer sends.
///
/// A consumer that cannot accept this much MUST fail the stream explicitly
/// rather than copy a prefix of it.
pub const MUX_QUIC_STREAM_RX_MAX: usize = 1500;

/// Largest whole `MSG_MUX_STREAM_RX` payload: the stream prefix plus the
/// data bound above. This is the number to size a receive scratch from.
pub const MUX_QUIC_STREAM_RX_FRAME_MAX: usize = STREAM_DATA_PREFIX + MUX_QUIC_STREAM_RX_MAX;
