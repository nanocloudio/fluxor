// Contract: stream_credit — a stream sideband.
//
// Layer: contracts/net (public, stable).
//
// `stream_credit`: how far a consumer may send on one connection without
// holding its lane (granted as `net_proto::flag::CREDIT`). A transport
// takes a `CMD_SEND` only as far as the connection's send block has room,
// and leaves the rest on the lane's channel, reading nothing behind it,
// until the peer acknowledges enough to make room. Every other connection
// on the lane waits with it, its `CMD_CLOSE` included. A consumer that
// keeps what it has sent on each connection under the limit it was last
// told never writes a command the block cannot take whole, so one slow
// peer holds only its own stream.
//
// Its frames share the `net_tlv` header and range of values with
// `net_proto` (registry `net_tlv` msgset) and ride the stream's own
// channel, in order with it. A consumer that was not granted the sideband
// never sees its frames; one reading a fanned channel skips frames whose
// `conn_id` it does not hold.

use super::net_proto::CONN_ID_LEN;
use crate::wire::le;

/// The connection's send limit moved. Payload: `[conn_id: u16 LE][limit:
/// u32 LE]` ([`CREDIT_LEN`]). `limit` is a stream offset: bytes of this
/// connection's `CMD_SEND` data counted from its first, modulo 2^32. The
/// transport takes data up to `limit` without holding the lane, so a
/// consumer that has sent `sent` bytes may send `n` more while
/// [`fits`]`(sent, n, limit)`.
///
/// The first report follows the stream's `MSG_ACCEPTED` / `MSG_CONNECTED`
/// (and its `MSG_PEER` and `MSG_TRACE_CTX`) before any data. Until then
/// the limit is 0. Later reports come as the peer's acknowledgements move,
/// not per segment: once a quarter of the send block has been
/// acknowledged, and when everything sent has been. A limit never moves
/// back.
///
/// The limit is room in the connection's own block. A connection that has
/// given its block back takes another from a shared pool when it next
/// sends, and while every block is held by other connections even a send
/// within the limit waits on the lane. A graph that needs every stream
/// isolated sizes the pool (`ip`'s `tcp_send_pool`) for the streams that
/// may send at once.
pub use super::super::super::registry::msg::stream_credit::MSG_SEND_CREDIT;
/// `MSG_SEND_CREDIT` payload length.
pub const CREDIT_LEN: usize = CONN_ID_LEN + 4;

/// `(conn_id, limit)` of a `MSG_SEND_CREDIT` payload, or `None` unless it
/// is exactly one.
#[inline]
pub fn credit_parts(p: &[u8]) -> Option<(u16, u32)> {
    if p.len() != CREDIT_LEN {
        return None;
    }
    Some((le::read_u16(p, 0), le::read_u32(p, 2)))
}

/// A `MSG_SEND_CREDIT` payload.
#[inline]
#[must_use]
pub fn credit(conn_id: u16, limit: u32) -> [u8; CREDIT_LEN] {
    let mut o = [0u8; CREDIT_LEN];
    o[0..2].copy_from_slice(&conn_id.to_le_bytes());
    o[2..6].copy_from_slice(&limit.to_le_bytes());
    o
}

/// Whether `n` more bytes after the `sent` already sent stay within
/// `limit`. Offsets wrap modulo 2^32. A limit more than 2^31 behind `sent`
/// reads as none, and no `n` of 2^31 or more fits.
#[inline]
#[must_use]
pub const fn fits(sent: u32, n: u32, limit: u32) -> bool {
    let room = limit.wrapping_sub(sent);
    room < 0x8000_0000 && n <= room
}
