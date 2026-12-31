/// Longest resumption ticket the client echoes as a PSK identity: a
/// vault-sealed ticket is ~104 bytes (`pump::emit_new_session_ticket`).
pub const MAX_TICKET_LEN: usize = 160;

// QUIC v1 connection state (RFC 9000 + RFC 9001).
//
// Each connection holds three packet number spaces (Initial,
// Handshake, 1-RTT) with per-direction packet protection keys, an
// AckTracker, packet-number counters, and CRYPTO frame offsets
// (per RFC 9001 §4.1 — each EncLevel has its own crypto stream).
//
// The TLS 1.3 handshake bytes flow through `HandshakeDriver`'s queue
// API (`feed_handshake` / `poll_handshake`), so the state machine
// inside the driver is byte-identical with TLS-over-TCP and DTLS.
// QUIC just frames those bytes as CRYPTO frames inside Initial /
// Handshake / 1-RTT packets and applies QUIC-specific packet
// protection.

pub const QUIC_DGRAM_MAX: usize = 1500;
pub const INITIAL_MIN_DATAGRAM_LEN: usize = 1200;
/// The largest datagram sent on a path whose MTU has not been probed: the
/// smallest maximum every QUIC path allows (RFC 9000 §14.1, §14.2). The
/// peer's `max_udp_payload_size` lowers it, never raises it.
pub const SEND_DATAGRAM_MAX: usize = 1200;
/// Packets protected under one AES-GCM key before the key must change
/// (RFC 9001 §6.6).
pub const AEAD_CONFIDENTIALITY_LIMIT: u32 = 1 << 23;
/// Packets that fail authentication over a connection's life before it
/// ends (RFC 9001 §6.6, AES-GCM).
pub const AEAD_INTEGRITY_LIMIT: u64 = 1 << 52;
/// A receive half whose final size the peer has not yet declared (by a
/// FIN or a RESET_STREAM).
pub const FINAL_SIZE_UNKNOWN: u64 = u64::MAX;
/// What one held application write that found room takes off its session's
/// stall: a peer that keeps the sender waiting, but makes room for a write
/// a second or better, is slow and not stalled.
pub const HELD_WRITE_PACE_MS: u64 = 1_000;
/// How many probe timeouts a closed connection's state is kept for
/// (RFC 9000 §10.2): long enough to answer the peer's late packets with
/// the close again, or to let its own close drain.
pub const CLOSE_DRAIN_PTOS: u64 = 3;
/// A stateless reset this endpoint sends (RFC 9000 §10.3): one byte of
/// short-header shape, unpredictable bytes and the 16-byte token, cut to
/// below the datagram that drew it.
pub const STATELESS_RESET_LEN: usize = 43;
/// The shortest datagram that could be a stateless reset: five
/// unpredictable bytes and the token (RFC 9000 §10.3).
pub const STATELESS_RESET_MIN: usize = 21;
pub const QUIC_CRYPTO_BUF: usize = 4096;

/// How long the previous key phase's read keys are retained after the
/// peer's first packet of the current one, so a reordered packet still
/// encrypted under the old phase decrypts (RFC 9001 §6.5). Sized well above
/// a plausible reordering window without holding an old key indefinitely.
pub const KEY_UPDATE_RETENTION_MS: u64 = 3_000;

/// Local self-grant block size for the 1-RTT send packet-number
/// reservation (matches the directory's smoke-path block). Chosen so
/// block exhaustion is off the emit path in local mode.
pub const LOCAL_PN_BLOCK: u64 = 4096;
/// Refill the local self-grant when this few values remain, keeping a
/// value always available in local mode.
pub const LOCAL_PN_REFILL_LOW: u64 = 512;

/// Maximum Retry token length we'll ever emit / accept. Our token
/// format (see `mod.rs::build_retry_token`) packs an 8-byte expiry,
/// 4-byte peer IPv4, 2-byte port, ODCID-len + ODCID (≤20), and a
/// 16-byte HMAC tag — 51 bytes worst case. Round to 64.
pub const MAX_RETRY_TOKEN_LEN: usize = 64;

/// Maximum ALPN protocol-name length we store per connection (and per
/// configured entry). The IANA tokens we care about — `h3`, `mqtt` —
/// are short; 24 leaves headroom for future protocols without bloating
/// the fixed-size connection struct.
pub const MAX_ALPN: usize = 24;

/// Congestion control is the Reno-friendly region of CUBIC (RFC 9438 §4.3,
/// §4.6) without the cubic function, over the slow start, recovery period
/// and persistent congestion of RFC 9002 §7.
/// Congestion window measured in bytes; max_datagram_size = 1500 since
/// our wire layer caps datagrams at QUIC_DGRAM_MAX.
pub const MAX_DATAGRAM_SIZE: u64 = 1500;
/// Initial window: min(10 * MAX_DATAGRAM, max(2*MAX_DATAGRAM, 14720)).
/// = min(15000, max(3000, 14720)) = 14720.
pub const INITIAL_WINDOW: u64 = 14720;
/// Minimum congestion window, after a loss and after persistent congestion
/// (RFC 9002 §B.2, RFC 9438 §4.6). 2 * MAX_DATAGRAM_SIZE.
pub const MINIMUM_WINDOW: u64 = 2 * MAX_DATAGRAM_SIZE;
/// Loss reduction factor: what a loss leaves of cwnd, 7/10 (RFC 9438 §4.6,
/// beta_cubic).
pub const LOSS_REDUCTION_NUMERATOR: u32 = 7;
pub const LOSS_REDUCTION_DENOMINATOR: u32 = 10;
/// Bytes a round trip adds to a window below the one the last loss found:
/// 9/17 of a packet, `3 * (1 - beta) / (1 + beta)` (RFC 9438 §4.3,
/// alpha_cubic). A loss that takes less than half is made up for by slower
/// growth, so the average window is about that of a sender that halves it
/// and adds a packet a round trip.
pub const REGAIN_STEP: u32 =
    MAX_DATAGRAM_SIZE as u32 * 3 * (LOSS_REDUCTION_DENOMINATOR - LOSS_REDUCTION_NUMERATOR)
        / (LOSS_REDUCTION_DENOMINATOR + LOSS_REDUCTION_NUMERATOR);

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ConnPhase {
    Idle,
    Handshaking,
    Established,
    Closed,
    Errored,
}

// ----------------------------------------------------------------------
// CRYPTO frame reassembler (RFC 9000 §19.6).
//
// Each EncLevel has its own crypto stream with offset-addressed bytes.
// Frames may arrive out of order, overlap, or duplicate prior bytes.
// We keep a 4KB hold buffer + a bitmap covering its bytes and feed
// contiguous prefixes into the HandshakeDriver via `feed_handshake`.
// ----------------------------------------------------------------------

pub const CRYPTO_HOLD_LEN: usize = 4096;

pub struct CryptoReassembler {
    /// Bytes received but not yet delivered, indexed relative to the
    /// current `delivered_offset` (which lives in PnSpace as
    /// `crypto_recv_offset`).
    pub buf: [u8; CRYPTO_HOLD_LEN],
    /// `seen[i]` bit i = 1 if byte at relative offset i is in `buf`.
    pub seen: [u8; CRYPTO_HOLD_LEN / 8],
    /// One past the last contiguous-from-zero byte buffered: what may be
    /// delivered. Advanced incrementally as fragments land.
    pub contiguous_high: usize,
    /// One past the highest byte written: bounds every shift to the bytes
    /// the hold actually carries.
    pub filled_high: usize,
}

impl Default for CryptoReassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl CryptoReassembler {
    pub const fn new() -> Self {
        Self {
            buf: [0; CRYPTO_HOLD_LEN],
            seen: [0; CRYPTO_HOLD_LEN / 8],
            contiguous_high: 0,
            filled_high: 0,
        }
    }

    pub fn reset(&mut self) {
        let mut i = 0;
        while i < CRYPTO_HOLD_LEN / 8 {
            self.seen[i] = 0;
            i += 1;
        }
        self.contiguous_high = 0;
        self.filled_high = 0;
    }

    /// Insert a fragment whose first byte is at relative offset
    /// `rel_off` (= absolute_offset - delivered_offset). Returns the
    /// number of bytes contiguous from zero (the caller feeds those bytes
    /// to the driver and shifts the buffer), and whether the whole
    /// fragment fitted: one that runs past the hold is kept only up to
    /// it, and the packet that carried it must not be acknowledged, so
    /// the peer sends the rest again. The cost is the fragment's length
    /// plus the contiguous run it completes, never the hold's size.
    pub fn insert(&mut self, rel_off: usize, data: &[u8]) -> (usize, bool) {
        if data.is_empty() {
            return (self.contiguous_high, true);
        }
        let whole = rel_off + data.len() <= CRYPTO_HOLD_LEN;
        let n = if whole {
            data.len()
        } else {
            CRYPTO_HOLD_LEN.saturating_sub(rel_off)
        };
        self.write_range(rel_off, &data[..n]);
        while self.contiguous_high < self.filled_high {
            let bit = self.contiguous_high;
            if self.seen[bit / 8] & (1u8 << (bit % 8)) == 0 {
                break;
            }
            self.contiguous_high += 1;
        }
        (self.contiguous_high, whole)
    }

    fn write_range(&mut self, rel_off: usize, data: &[u8]) {
        let mut i = 0;
        while i < data.len() && rel_off + i < CRYPTO_HOLD_LEN {
            self.buf[rel_off + i] = data[i];
            let bit = rel_off + i;
            self.seen[bit / 8] |= 1u8 << (bit % 8);
            i += 1;
        }
        let end = (rel_off + i).min(CRYPTO_HOLD_LEN);
        if end > self.filled_high {
            self.filled_high = end;
        }
    }

    /// Drain `n` bytes from the front of the hold, shifting the buffered
    /// bytes and the bitmap down by `n`. Caller has already fed the drained
    /// bytes into the driver. Moves only the bytes the hold carries, and
    /// the bitmap a byte at a time.
    pub fn shift(&mut self, n: usize) {
        if n == 0 {
            return;
        }
        if n >= self.filled_high {
            self.reset();
            return;
        }
        let keep = self.filled_high - n;
        // SAFETY: both ranges lie within `buf` (`n + keep == filled_high
        // <= CRYPTO_HOLD_LEN`); `copy` allows them to overlap.
        unsafe {
            core::ptr::copy(self.buf.as_ptr().add(n), self.buf.as_mut_ptr(), keep);
        }
        let byte_shift = n / 8;
        let bit_shift = (n % 8) as u32;
        let words = CRYPTO_HOLD_LEN / 8;
        let live_words = self.filled_high.div_ceil(8);
        let mut i = 0;
        while i < words {
            let src = i + byte_shift;
            let lo = if src < live_words { self.seen[src] } else { 0 };
            let hi = if src + 1 < live_words {
                self.seen[src + 1]
            } else {
                0
            };
            self.seen[i] = if bit_shift == 0 {
                lo
            } else {
                (lo >> bit_shift) | (hi << (8 - bit_shift))
            };
            i += 1;
        }
        self.contiguous_high = self.contiguous_high.saturating_sub(n);
        self.filled_high = keep;
    }
}

// ---------------------------------------------------------------------
// Per-connection stream pools beyond the main bidirectional stream.
//
// Two fixed-size arrays, split by direction because the two shapes want
// very different buffers: a unidirectional stream is typically a small
// one-way control or metadata channel, a bidirectional one carries a
// request/response-sized flight in each direction. Splitting them keeps
// the uni pool numerous and narrow without paying bidi buffer sizes for
// every slot.
//
// Both are TRANSPORT structures. Nothing here knows what protocol runs
// on a stream: a slot carries opaque bytes, its offsets, its FIN and
// reset state, and the local handle the application addresses it by.
// ---------------------------------------------------------------------

/// Concurrent streams the peer may open, of each kind: the
/// `initial_max_streams_*` transport parameters, and the credit that
/// MAX_STREAMS re-grants as each finishes. Six unidirectional streams
/// hold HTTP/3's three critical streams with room for WebTransport's.
pub const PEER_UNI_CREDIT: usize = 6;
pub const PEER_BIDI_CREDIT: usize = 3;
/// Streams of each kind this endpoint may open itself at once.
pub const LOCAL_UNI_STREAMS: usize = 3;
pub const LOCAL_BIDI_STREAMS: usize = 3;
/// The stream tables: the peer's credit and the local share side by side,
/// so a stream this endpoint opens never takes a slot the peer was
/// promised.
pub const MAX_UNI_STREAMS: usize = PEER_UNI_CREDIT + LOCAL_UNI_STREAMS;
pub const MAX_BIDI_STREAMS: usize = PEER_BIDI_CREDIT + LOCAL_BIDI_STREAMS;

/// Which of the peer's stream indices have finished, so a late frame for
/// one is recognised rather than opening it again. Every index below
/// `base` is finished; `bits` marks finished ones above it. The credit
/// granted to the peer never reaches past `base + 64` (`credit_ceiling`),
/// so every index it can open fits the window: a stream that stays open
/// holds `base`, and the streams after it are counted here until it ends.
#[derive(Clone, Copy)]
pub struct FinishedStreams {
    pub base: u64,
    pub bits: u64,
}

impl FinishedStreams {
    pub const fn empty() -> Self {
        Self { base: 0, bits: 0 }
    }

    pub fn contains(&self, idx: u64) -> bool {
        idx < self.base || (idx - self.base < 64 && self.bits & (1 << (idx - self.base)) != 0)
    }

    pub fn insert(&mut self, idx: u64) {
        if idx < self.base || idx - self.base >= 64 {
            return;
        }
        self.bits |= 1 << (idx - self.base);
        while self.bits & 1 != 0 {
            self.bits >>= 1;
            self.base += 1;
        }
    }

    /// How many of the peer's streams have finished.
    pub fn count(&self) -> u64 {
        self.base + u64::from(self.bits.count_ones())
    }

    /// The most stream credit the peer may hold: every index below it is
    /// one this window can still record as finished.
    pub fn credit_ceiling(&self) -> u64 {
        self.base + 64
    }

    /// The credit to grant the peer for `initial` streams at once: one more
    /// for each that finished, held under the window's ceiling until the
    /// stream holding `base` ends.
    pub fn credit(&self, initial: u64) -> u64 {
        (initial + self.count()).min(self.credit_ceiling())
    }
}

/// Per-stream delivery bookkeeping for the mux app surface, shared by
/// both pool shapes and by the main stream.
///
/// Every field here answers "has this event actually been handed to the
/// application yet", and each latches only on a successful enqueue —
/// that is what makes a backpressured lifecycle event retryable instead
/// of lost, and what stops a retried terminal event from re-delivering
/// bytes that already landed.
#[derive(Clone, Copy)]
pub struct AppStreamView {
    /// The send limit the application was last told on this stream
    /// (`MSG_MUX_STREAM_CREDIT`), once `credit_sent`.
    pub credit_told: u32,
    pub credit_sent: bool,
    /// Opaque local handle the application addresses this stream by.
    /// Allocated from the connection's monotonic counter, never derived
    /// from the QUIC stream id and never recycled while the application
    /// can still observe it.
    pub handle: u32,
    /// MSG_MUX_STREAM_OPENED (locally opened) or MSG_MUX_STREAM_ACCEPTED
    /// (peer opened) has been delivered.
    pub open_sent: bool,
    /// MSG_MUX_STREAM_CLOSED has been delivered.
    pub close_sent: bool,
    /// MSG_MUX_STREAM_RESET has been delivered for a peer RESET_STREAM.
    pub reset_sent: bool,
    /// MSG_MUX_STREAM_STOPPED has been delivered for a peer STOP_SENDING.
    pub stopped_sent: bool,
}

impl AppStreamView {
    pub const fn empty() -> Self {
        Self {
            credit_told: 0,
            credit_sent: false,
            handle: 0,
            open_sent: false,
            close_sent: false,
            reset_sent: false,
            stopped_sent: false,
        }
    }
}

/// Abrupt-termination state for one stream half-pair (RFC 9000 §19.4 /
/// §19.5). Held per slot; entirely opaque application error codes.
#[derive(Clone, Copy)]
pub struct StreamAbort {
    /// The application asked us to RESET_STREAM; not yet on the wire.
    pub reset_pending: bool,
    /// Error code to place in our RESET_STREAM.
    pub reset_error: u64,
    /// Our RESET_STREAM has been emitted.
    pub reset_emitted: bool,
    /// A packet carrying our RESET_STREAM has been acknowledged.
    pub reset_acked: bool,
    /// The application asked us to STOP_SENDING; not yet on the wire.
    pub stop_pending: bool,
    /// Error code to place in our STOP_SENDING.
    pub stop_error: u64,
    /// Our STOP_SENDING has been emitted.
    pub stop_emitted: bool,
    /// The peer RESET_STREAM'd us; receive half is terminal.
    pub recv_reset: bool,
    pub recv_reset_error: u64,
    /// The peer STOP_SENDING'd us; it wants our send half to stop.
    pub recv_stop: bool,
    pub recv_stop_error: u64,
}

impl StreamAbort {
    pub const fn empty() -> Self {
        Self {
            reset_pending: false,
            reset_error: 0,
            reset_emitted: false,
            reset_acked: false,
            stop_pending: false,
            stop_error: 0,
            stop_emitted: false,
            recv_reset: false,
            recv_reset_error: 0,
            recv_stop: false,
            recv_stop_error: 0,
        }
    }
}

/// Per-stream flow control (RFC 9000 §4.1). Both directions.
#[derive(Clone, Copy)]
pub struct StreamFlow {
    /// Highest offset the peer has allowed us to write (its
    /// MAX_STREAM_DATA for this stream).
    pub send_max_data: u64,
    /// We hit `send_max_data` and owe the peer a STREAM_DATA_BLOCKED.
    pub send_blocked_pending: bool,
    /// The limit the last STREAM_DATA_BLOCKED reported.
    pub blocked_at: u64,
    /// Highest offset we have allowed the peer to write.
    pub recv_max_data: u64,
    /// Bytes the application has acknowledged consuming on this stream
    /// (`CMD_MUX_STREAM_ACK`). Drives `recv_max_data` advancement.
    pub recv_consumed: u64,
    /// A MAX_STREAM_DATA frame is owed to the peer for this stream.
    pub recv_max_data_tx_pending: bool,
}

impl StreamFlow {
    pub const fn empty(initial_recv: u64) -> Self {
        Self {
            // Until the peer's transport parameters are parsed we assume
            // nothing: `apply_peer_stream_limits` raises this at
            // handshake completion. Starting at 0 would wedge 0-RTT
            // writes, so seed it with the RFC 9000 minimum every peer we
            // interoperate with advertises at least.
            send_max_data: DEFAULT_PEER_STREAM_WINDOW,
            send_blocked_pending: false,
            blocked_at: 0,
            recv_max_data: initial_recv,
            recv_consumed: 0,
            recv_max_data_tx_pending: false,
        }
    }
}

/// Conservative assumed peer per-stream window before its transport
/// parameters arrive. Matches what we advertise ourselves, so a peer
/// running the same defaults is never under-served.
pub const DEFAULT_PEER_STREAM_WINDOW: u64 = 1 << 18;
/// Our advertised per-stream receive window (mirrors the
/// `initial_max_stream_data_*` transport parameters we emit).
pub const LOCAL_STREAM_WINDOW: u64 = 1 << 18;
/// Our advertised connection-level receive window (`initial_max_data`).
pub const LOCAL_CONN_WINDOW: u64 = 1 << 20;
/// Advance a receive window when the application has consumed at least
/// this fraction of it — one frame per window rather than one per read.
pub const FLOW_UPDATE_DIVISOR: u64 = 2;

/// Send-buffer size of a bidirectional stream, and of the transparent
/// stream: a dozen full packets. The buffer holds every byte from the
/// acknowledged prefix onward, so it bounds how much of one stream can be
/// in flight per round trip while a lost packet's bytes are still here to
/// send again.
pub const BIDI_SEND_BUF: usize = 16384;
/// Receive buffer of a bidirectional stream: bytes taken from STREAM
/// frames until the application channel takes them, once a step, and bytes
/// that wait there for the ones before them. It holds the step's datagram
/// budget for one stream.
pub const BIDI_RECV_BUF: usize = 32768;
/// Receive buffer of a unidirectional stream.
pub const UNI_RECV_BUF: usize = 256;
/// The longest application command a session holds: a stream write of
/// `MUX_QUIC_STREAM_SEND_MAX` bytes with its session and stream prefix.
pub const APP_HELD_MAX: usize = mux::STREAM_DATA_PREFIX + mux::MUX_QUIC_STREAM_SEND_MAX;
/// Send-buffer size of a locally-opened unidirectional stream.
pub const UNI_SEND_BUF: usize = 256;

/// The largest DATAGRAM frame this endpoint takes and sends (RFC 9221 §3):
/// one that fits a `SEND_DATAGRAM_MAX` packet beside its header, tag, an
/// ACK and the credit frames a packet may carry. The limit an endpoint
/// advertises counts the whole frame, not its data.
pub const DATAGRAM_FRAME_MAX: usize = 1024;
/// What a DATAGRAM frame takes besides its data: the type, and the length
/// in two bytes.
pub const DATAGRAM_FRAME_HEADER: usize = 3;
/// The most data one datagram carries.
pub const DATAGRAM_DATA_MAX: usize = DATAGRAM_FRAME_MAX - DATAGRAM_FRAME_HEADER;
/// Datagrams a session holds until the window has room for them.
pub const MAX_HELD_DATAGRAMS: usize = 4;
/// Datagrams handed to the application in one step. A packet holds hundreds
/// of empty ones, and each costs a channel write.
pub const MAX_STEP_DATAGRAMS: usize = 64;
/// How long after its application last sent a datagram a session keeps room
/// for the next. Longer than the period of a flow that reports once a few
/// seconds, so the room is there when its next datagram comes.
pub const DATAGRAM_ROOM_MS: u64 = 10_000;
/// The share of the congestion window stream data may fill while a session
/// keeps room for datagrams, as a divisor. A loss takes the window to 7/10,
/// so stream data that fills no more than half leaves a fifth of it to
/// datagrams right after one.
pub const STREAM_SHARE_DIVISOR: u64 = 2;
/// Smoothed round trips that datagrams may keep stream data out of a full
/// window before a packet is its own. One passes before the last such packet
/// is acknowledged; with a second, a datagram given as that happens leaves
/// at once.
pub const STREAM_TURN_RTTS: u64 = 2;

/// One datagram on its way to the peer.
#[derive(Clone, Copy)]
pub struct HeldDatagram {
    key: u8,
    len: u16,
    /// Its turn to be sent, the lowest first; 0 for an empty place.
    turn: u64,
    /// Its age among the session's datagrams, the lowest the oldest.
    given: u64,
    data: [u8; DATAGRAM_DATA_MAX],
}

/// The datagrams a session has not sent yet (RFC 9221 §5).
///
/// Only the newest datagram under a key is worth sending, so one replaces
/// the unsent one with its key. It takes that one's turn: a key written
/// more often than the window opens is still sent. With every place taken
/// by another key, the oldest datagram makes way.
///
/// What waits here waits for the congestion window. The window is shut only
/// while packets are in flight, so an acknowledgement or a loss timer comes
/// and the step it wakes sends them.
pub struct DatagramQueue {
    held: [HeldDatagram; MAX_HELD_DATAGRAMS],
    /// Datagrams given so far.
    given: u64,
}

impl DatagramQueue {
    pub const fn empty() -> Self {
        Self {
            held: [HeldDatagram {
                key: 0,
                len: 0,
                turn: 0,
                given: 0,
                data: [0; DATAGRAM_DATA_MAX],
            }; MAX_HELD_DATAGRAMS],
            given: 0,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.held.iter().all(|d| d.turn == 0)
    }

    /// Hold `data`, at most `DATAGRAM_DATA_MAX` bytes. Whether that cost an
    /// unsent datagram: the one with the same key, or the oldest.
    pub fn put(&mut self, key: u8, data: &[u8]) -> bool {
        let same = self.held.iter().position(|d| d.turn != 0 && d.key == key);
        let free = self.held.iter().position(|d| d.turn == 0);
        let oldest = || {
            let mut old: Option<(usize, u64)> = None;
            for (i, d) in self.held.iter().enumerate() {
                if old.is_none_or(|(_, given)| d.given < given) {
                    old = Some((i, d.given));
                }
            }
            old.map(|(i, _)| i)
        };
        let Some(at) = same.or(free).or_else(oldest) else {
            return false;
        };
        self.given += 1;
        let given = self.given;
        let Some(place) = self.held.get_mut(at) else {
            return false;
        };
        let cost = place.turn != 0;
        if same.is_none() {
            place.turn = given;
        }
        place.key = key;
        place.given = given;
        place.len = data.len() as u16;
        if let Some(to) = place.data.get_mut(..data.len()) {
            to.copy_from_slice(data);
        }
        cost
    }

    /// The datagram to send after the one whose turn is `turn`, 0 for the
    /// first: its own turn and its data.
    pub fn next_after(&self, turn: u64) -> Option<(u64, &[u8])> {
        let mut next: Option<&HeldDatagram> = None;
        for d in &self.held {
            if d.turn > turn && next.is_none_or(|n| d.turn < n.turn) {
                next = Some(d);
            }
        }
        let d = next?;
        Some((d.turn, d.data.get(..usize::from(d.len))?))
    }

    /// The datagram whose turn is `turn` has left.
    pub fn sent(&mut self, turn: u64) {
        for d in &mut self.held {
            if d.turn == turn {
                d.turn = 0;
            }
        }
    }

    /// The data bytes of the smallest datagram held.
    pub fn smallest(&self) -> Option<usize> {
        let mut least: Option<usize> = None;
        for d in &self.held {
            let len = usize::from(d.len);
            if d.turn != 0 && least.is_none_or(|n| len < n) {
                least = Some(len);
            }
        }
        least
    }
}

/// The send half of a stream (RFC 9000 §3.1).
///
/// Bytes stay in `buf` until the peer acknowledges them, because a packet
/// that carried them may be lost and its STREAM frame must then be sent
/// again (RFC 9000 §13.3). `buf[0]` is the byte at stream offset `base`:
/// everything below `base` is acknowledged. From `base` the buffer holds
/// bytes sent but unacknowledged (up to `sent`) and then bytes not yet
/// sent (up to `end()`).
///
/// `owed` names the sent bytes to send again, before any new ones: those of
/// a lost packet, less any another packet has carried to the peer since.
/// More losses apart than it has places for are joined across the smallest
/// gap, so a few bytes may go out that the peer has; it places STREAM data
/// by offset, so a repeat is harmless.
#[derive(Clone, Copy)]
pub struct SendHalf<const N: usize> {
    /// Stream offset of `buf[0]`; every byte below it is acknowledged.
    pub base: u64,
    pub buf: [u8; N],
    /// Bytes held from `base`: sent-unacknowledged, then unsent.
    pub len: usize,
    /// One past the highest offset sent.
    pub sent: u64,
    /// Bytes to send again, as places in `buf`; none at or past `sent`.
    pub owed: Ranges<MAX_STREAM_RANGES>,
    /// The application closed the send half; the final size is `end()`.
    pub fin: bool,
    /// A FIN is carried by a packet not known to be lost.
    pub fin_sent: bool,
    /// A packet carrying the FIN has been acknowledged.
    pub fin_acked: bool,
}

impl<const N: usize> SendHalf<N> {
    pub const fn empty() -> Self {
        Self {
            base: 0,
            buf: [0; N],
            len: 0,
            sent: 0,
            owed: Ranges::empty(),
            fin: false,
            fin_sent: false,
            fin_acked: false,
        }
    }

    /// One past the last byte the application has written.
    pub fn end(&self) -> u64 {
        self.base + self.len as u64
    }

    /// Room for more application bytes.
    pub fn space(&self) -> usize {
        N - self.len
    }

    /// Append application bytes. All-or-nothing; refused once closed.
    pub fn stage(&mut self, data: &[u8]) -> bool {
        if self.fin || data.len() > self.space() {
            return false;
        }
        self.buf[self.len..self.len + data.len()].copy_from_slice(data);
        self.len += data.len();
        true
    }

    /// Whether anything is owed to the wire: a repair, unsent bytes, or
    /// the FIN.
    pub fn has_pending(&self) -> bool {
        !self.owed.is_empty() || self.sent < self.end() || (self.fin && !self.fin_sent)
    }

    /// Whether every byte and the FIN have been acknowledged.
    pub fn done(&self) -> bool {
        self.fin && self.fin_acked && self.base == self.end()
    }

    /// The lowest offset owed to the wire: a repair's, or the next new
    /// byte's.
    pub fn owed_from(&self) -> u64 {
        self.owed
            .first()
            .map_or(self.sent, |(from, _)| self.base + from as u64)
    }

    /// Where the part of `[off, off + n)` that was sent and is still held
    /// lies in `buf`.
    fn sent_part(&self, off: u64, n: usize) -> (usize, usize) {
        let from = off.max(self.base) - self.base;
        let to = off.saturating_add(n as u64).min(self.sent);
        (from as usize, to.saturating_sub(self.base) as usize)
    }

    /// Whether anything sent is still unacknowledged.
    pub fn unacked(&self) -> bool {
        self.base < self.sent || (self.fin_sent && !self.fin_acked)
    }

    /// The next STREAM frame to send, at most `max` bytes: a repair first,
    /// then new bytes, then a bare FIN. Returns `(offset, bytes, fin)`.
    pub fn next_chunk(&self, max: usize) -> Option<(u64, &[u8], bool)> {
        let (off, limit) = if let Some((from, to)) = self.owed.first() {
            (self.base + from as u64, self.base + to as u64)
        } else if self.sent < self.end() {
            (self.sent, self.end())
        } else if self.fin && !self.fin_sent {
            return Some((self.end(), &[], true));
        } else {
            return None;
        };
        let n = ((limit - off) as usize).min(max);
        let start = (off - self.base) as usize;
        let fin = self.fin && off + n as u64 == self.end();
        Some((off, &self.buf[start..start + n], fin))
    }

    /// A STREAM frame for `[off, off + n)` went out.
    pub fn on_sent(&mut self, off: u64, n: usize, fin: bool) {
        let (from, to) = self.sent_part(off, n);
        self.owed.remove(from, to);
        self.sent = self.sent.max(off + n as u64);
        if fin {
            self.fin_sent = true;
        }
    }

    /// A packet that carried `[off, off + n)` (and the FIN when `fin`) was
    /// declared lost: owe the range again.
    pub fn on_lost(&mut self, off: u64, n: usize, fin: bool) {
        let (from, to) = self.sent_part(off, n);
        self.owed.insert_joining(from, to);
        if fin && !self.fin_acked {
            self.fin_sent = false;
        }
    }

    /// A packet that carried `[off, off + n)` (and the FIN when `fin`) was
    /// acknowledged: whatever became of another packet with the same bytes,
    /// they are not owed.
    pub fn on_acked(&mut self, off: u64, n: usize, fin: bool) {
        let (from, to) = self.sent_part(off, n);
        self.owed.remove(from, to);
        if fin {
            self.fin_sent = true;
            self.fin_acked = true;
        }
    }

    /// Owe everything unacknowledged again: what an Initial or Handshake
    /// probe carries (RFC 9002 §6.2.4), and what a standby that took over a
    /// connection owes the peer.
    pub fn requeue_unacked(&mut self) {
        self.owed.clear();
        self.owed.insert(0, (self.sent - self.base) as usize);
        if !self.fin_acked {
            self.fin_sent = false;
        }
    }

    /// The peer has acknowledged every byte below `acked`: drop them.
    pub fn release_to(&mut self, acked: u64) {
        let acked = acked.min(self.sent);
        if acked <= self.base {
            return;
        }
        let d = (acked - self.base) as usize;
        self.buf.copy_within(d..self.len, 0);
        self.len -= d;
        self.base = acked;
        self.owed.shift(d);
    }

    /// Abandon the send half for a RESET_STREAM (RFC 9000 §19.4): nothing
    /// more is sent, and the final size is what was already sent.
    pub fn abandon(&mut self) {
        self.base = self.sent;
        self.len = 0;
        self.owed.clear();
        self.fin = false;
        self.fin_sent = false;
    }
}

/// The receive half of a stream (RFC 9000 §3.2).
///
/// `buf[0]` is the first byte the application has not taken. The first
/// `len` bytes are in order and are the application's; `off` is the stream
/// offset one past them. Bytes that arrive past a gap are written at their
/// own place further up, and `held` names those places, so the packet that
/// brought them is acknowledged and only the missing one is sent again.
/// They join the bytes in order when the gap before them fills.
///
/// Nothing here waits on a timer: the peer sends again what it was not told
/// arrived, and that packet fills the gap.
#[derive(Clone, Copy)]
pub struct RecvHalf<const N: usize> {
    /// Stream offset of the next byte in order.
    pub off: u64,
    pub buf: [u8; N],
    /// Bytes in order in `buf`, not yet taken by the application.
    pub len: usize,
    /// Bytes in `buf` past a gap; all above `len`.
    pub held: Ranges<MAX_STREAM_RANGES>,
    /// The FIN arrived past a gap and was acknowledged: the peer does not
    /// repeat it, so the end is known from `final_size` alone.
    pub fin_held: bool,
    /// Every byte up to the final size has arrived.
    pub fin: bool,
    /// One past the highest offset the peer has sent on this stream: what
    /// its flow-control window has been spent on (RFC 9000 §4.1).
    pub high: u64,
    /// The stream's final size once declared, else `FINAL_SIZE_UNKNOWN`.
    pub final_size: u64,
}

/// Which of a STREAM frame's new bytes a connection takes. The rest is left
/// for the peer to send again.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Intake {
    /// All the buffer reaches, past a gap too.
    Any,
    /// Bytes in order: the connection is paired for a takeover, and the
    /// record its successor continues from has no place for others.
    InOrder,
    /// Bytes in order, and only those before something the peer was told
    /// arrived: the connection is being quiesced.
    Gaps,
}

/// What a STREAM frame did to its stream: how far the peer's highest
/// offset moved (spent against the connection window), whether every new
/// byte was taken, or the transport error it is.
pub struct Ingest {
    pub grew: u64,
    pub all_taken: bool,
    pub error: u64,
}

impl<const N: usize> RecvHalf<N> {
    pub const fn empty() -> Self {
        Self {
            off: 0,
            buf: [0; N],
            len: 0,
            held: Ranges::empty(),
            fin_held: false,
            fin: false,
            high: 0,
            final_size: FINAL_SIZE_UNKNOWN,
        }
    }

    /// Stream offset one past what the application has taken.
    pub fn taken(&self) -> u64 {
        self.off.saturating_sub(self.len as u64)
    }

    /// Whether the peer has been told that something arrived which is not
    /// yet in order: bytes past a gap, or the end of a stream with bytes
    /// missing before it.
    pub fn ahead(&self) -> bool {
        !self.held.is_empty() || (self.fin_held && !self.fin)
    }

    /// The place in `buf` one past everything the peer was told arrived:
    /// the bytes in order, those held, and all before an end that is held.
    fn told(&self) -> usize {
        let end = self.held.end().max(self.len);
        if !self.fin_held || self.fin {
            return end;
        }
        let whole = self.final_size.saturating_sub(self.taken());
        usize::try_from(whole).unwrap_or(N).min(N).max(end)
    }

    /// Take a STREAM frame, after the rules a receiver holds the sender to:
    /// a frame past the stream's `window` or past the connection's
    /// remaining `room` is FLOW_CONTROL_ERROR (RFC 9000 §4.1); one past a
    /// declared final size, a FIN at another size, or a FIN below what has
    /// arrived is FINAL_SIZE_ERROR (§4.5).
    ///
    /// A frame that starts past a gap is held whole when `intake` is `Any`
    /// and the buffer reaches that far and a place for its range is free.
    /// `all_taken` is false when the frame's new bytes were not all taken —
    /// it could not be held, or runs past the buffer — so the packet must
    /// not be acknowledged. A byte that arrives twice keeps its first value.
    pub fn ingest(
        &mut self,
        sf: &StreamFrame<'_>,
        window: u64,
        room: u64,
        intake: Intake,
    ) -> Ingest {
        let frame_end = sf.offset.saturating_add(sf.data.len() as u64);
        let error = |code: u64| Ingest {
            grew: 0,
            all_taken: true,
            error: code,
        };
        if self.final_size != FINAL_SIZE_UNKNOWN
            && (frame_end > self.final_size || (sf.fin && frame_end != self.final_size))
        {
            return error(ERR_FINAL_SIZE);
        }
        if sf.fin && frame_end < self.high {
            return error(ERR_FINAL_SIZE);
        }
        let grew = frame_end.saturating_sub(self.high);
        if frame_end > window || grew > room {
            return error(ERR_FLOW_CONTROL);
        }
        if sf.fin {
            self.final_size = frame_end;
        }
        self.high = self.high.max(frame_end);
        let all_taken = match sf.offset.checked_sub(self.off) {
            None | Some(0) => self.take_in_order(sf, intake),
            Some(gap) => self.take_ahead(sf, gap, intake),
        };
        if self.off == self.final_size {
            self.fin = true;
        }
        Ingest {
            grew,
            all_taken,
            error: 0,
        }
    }

    /// Take a frame that starts at or below the next byte in order, as far
    /// as the buffer and `intake` go, and then what that joins. Whether it
    /// was all taken.
    fn take_in_order(&mut self, sf: &StreamFrame<'_>, intake: Intake) -> bool {
        let reach = if intake == Intake::Gaps {
            self.told()
        } else {
            N
        };
        let skip = usize::try_from(self.off - sf.offset).unwrap_or(usize::MAX);
        let new = sf.data.get(skip..).unwrap_or(&[]);
        let n = new.len().min(reach.saturating_sub(self.len));
        self.write(self.len, new.get(..n).unwrap_or(&[]));
        self.len += n;
        self.off += n as u64;
        while let Some((from, to)) = self.held.first() {
            if from > self.len {
                break;
            }
            if to > self.len {
                self.off += (to - self.len) as u64;
                self.len = to;
            }
            self.held.pop_first();
        }
        n == new.len()
    }

    /// Hold a frame that starts `gap` bytes past the next one in order.
    /// Whether it was held: all of it or none.
    fn take_ahead(&mut self, sf: &StreamFrame<'_>, gap: u64, intake: Intake) -> bool {
        if sf.data.is_empty() && !sf.fin {
            return true;
        }
        if intake != Intake::Any {
            return false;
        }
        if !sf.data.is_empty() {
            let at = usize::try_from(gap)
                .unwrap_or(usize::MAX)
                .saturating_add(self.len);
            let end = at.saturating_add(sf.data.len());
            let before = self.held;
            if end > N || !self.held.insert(at, end) {
                return false;
            }
            self.write_around(&before, at, sf.data);
        }
        self.fin_held |= sf.fin;
        true
    }

    /// Write `data` at `buf[at..]`, except where bytes past a gap are held.
    fn write(&mut self, at: usize, data: &[u8]) {
        let held = self.held;
        self.write_around(&held, at, data);
    }

    /// Write `data` at `buf[at..]`, except in the places `keep` names.
    fn write_around(&mut self, keep: &Ranges<MAX_STREAM_RANGES>, at: usize, data: &[u8]) {
        let end = at + data.len();
        let mut from = at;
        while let Some((lo, hi)) = keep.first_gap(from, end) {
            if let (Some(to), Some(bytes)) = (self.buf.get_mut(lo..hi), data.get(lo - at..hi - at))
            {
                to.copy_from_slice(bytes);
            }
            from = hi;
        }
    }

    /// The application took the first `n` bytes in order: move the rest,
    /// held bytes included, to the front.
    pub fn consume(&mut self, n: usize) {
        let n = n.min(self.len);
        let end = self.held.end().max(self.len);
        self.buf.copy_within(n..end, 0);
        self.len -= n;
        self.held.shift(n);
    }

    /// The peer reset the stream at `final_size`: what is buffered is
    /// abandoned with the rest (RFC 9000 §3.2).
    pub fn reset(&mut self, final_size: u64) {
        self.high = final_size;
        self.final_size = final_size;
        self.len = 0;
        self.held.clear();
        self.fin_held = false;
    }
}

#[derive(Clone, Copy)]
pub struct UniStream {
    pub stream_id: u64,
    pub allocated: bool,
    /// True when WE locally initiated this stream (we own its send
    /// half). For received unidirectional streams this is false and
    /// the send half is unused.
    pub locally_initiated: bool,

    pub send: SendHalf<UNI_SEND_BUF>,
    pub recv: RecvHalf<UNI_RECV_BUF>,

    pub app: AppStreamView,
    pub abort: StreamAbort,
    pub flow: StreamFlow,
}

impl UniStream {
    pub const fn empty() -> Self {
        Self {
            stream_id: 0,
            allocated: false,
            locally_initiated: false,
            send: SendHalf::empty(),
            recv: RecvHalf::empty(),
            app: AppStreamView::empty(),
            abort: StreamAbort::empty(),
            flow: StreamFlow::empty(LOCAL_STREAM_WINDOW),
        }
    }
}

/// One bidirectional stream beyond the main one. Sized to carry a full
/// application flight in each direction; distinct from [`UniStream`] so
/// the uni pool can stay narrow.
#[derive(Clone, Copy)]
pub struct BidiStream {
    pub stream_id: u64,
    pub allocated: bool,
    /// True when the local endpoint opened the stream. False for slots
    /// holding a peer-initiated stream.
    pub locally_initiated: bool,

    pub send: SendHalf<BIDI_SEND_BUF>,
    pub recv: RecvHalf<BIDI_RECV_BUF>,

    pub app: AppStreamView,
    pub abort: StreamAbort,
    pub flow: StreamFlow,
}

impl BidiStream {
    pub const fn empty() -> Self {
        Self {
            stream_id: 0,
            allocated: false,
            locally_initiated: false,
            send: SendHalf::empty(),
            recv: RecvHalf::empty(),
            app: AppStreamView::empty(),
            abort: StreamAbort::empty(),
            flow: StreamFlow::empty(LOCAL_STREAM_WINDOW),
        }
    }
}

/// In-flight packet record (RFC 9002 §A.1) — stored in a small ring
/// per `PnSpace`. Tracks the bytes the packet contributes to
/// `bytes_in_flight` so they can be backed out on ACK or loss.
#[derive(Clone, Copy)]
pub struct SentPacket {
    pub pn: u64,
    pub bytes: u32,
    pub sent_ms: u64,
    pub ack_eliciting: bool,
    pub in_flight: bool,
    /// True until acked or declared lost.
    pub live: bool,
}

impl SentPacket {
    pub const fn empty() -> Self {
        Self {
            pn: 0,
            bytes: 0,
            sent_ms: 0,
            ack_eliciting: false,
            in_flight: false,
            live: false,
        }
    }
}

/// Ack-eliciting packets tracked in flight per packet-number space: the
/// connection's in-flight ceiling in packets.
pub const SENT_PACKET_RING: usize = 64;
// Acknowledged and lost entries are gathered in one 64-bit mask per pass.
const _: () = assert!(SENT_PACKET_RING <= 64);

/// Which stream a [`SentChunk`] belongs to: none, the transparent stream,
/// a bidirectional slot, or a unidirectional slot.
pub const CHUNK_NONE: u8 = 0;
pub const CHUNK_MAIN: u8 = 1;
/// A 1-RTT CRYPTO frame (a NewSessionTicket, or a key update's handshake
/// message), repaired from the space's `crypto_send` exactly like stream
/// data.
pub const CHUNK_CRYPTO: u8 = 2;
pub const CHUNK_BIDI: u8 = 3;
pub const CHUNK_UNI: u8 = CHUNK_BIDI + MAX_BIDI_STREAMS as u8;
/// At most one frame per stream, and one CRYPTO frame, in a packet.
pub const CHUNKS_PER_PACKET: usize = 2 + MAX_BIDI_STREAMS + MAX_UNI_STREAMS;

/// Index of a packet-number space in the per-space arrays.
pub const fn space_index(level: EncLevel) -> usize {
    match level {
        EncLevel::Initial => 0,
        EncLevel::Handshake => 1,
        EncLevel::OneRtt => 2,
    }
}

/// The CRYPTO range an Initial or Handshake packet carried, by ring slot:
/// what is owed again if the packet is lost. `len == 0` carried none.
#[derive(Clone, Copy)]
pub struct CryptoChunk {
    pub off: u64,
    pub len: u16,
}

impl CryptoChunk {
    pub const fn empty() -> Self {
        Self { off: 0, len: 0 }
    }
}

/// One STREAM or CRYPTO frame a 1-RTT packet carried.
#[derive(Clone, Copy)]
pub struct SentChunk {
    /// `CHUNK_*`, plus the slot index for a pool stream.
    pub stream: u8,
    pub fin: bool,
    pub len: u16,
    pub off: u64,
    /// The stream the slot held when the frame went out; a slot reused
    /// since then is not the stream this frame belongs to.
    pub stream_id: u64,
}

impl SentChunk {
    pub const fn empty() -> Self {
        Self {
            stream: CHUNK_NONE,
            fin: false,
            len: 0,
            off: 0,
            stream_id: 0,
        }
    }
}

/// Control frames a 1-RTT packet carried, as bits: sent again with their
/// current values when the packet is lost (RFC 9000 §13.3).
pub const CTRL_HANDSHAKE_DONE: u128 = 1 << 0;
pub const CTRL_MAX_STREAMS_BIDI: u128 = 1 << 1;
pub const CTRL_MAX_STREAMS_UNI: u128 = 1 << 2;
pub const CTRL_MAX_DATA: u128 = 1 << 3;
pub const CTRL_DATA_BLOCKED: u128 = 1 << 4;
pub const CTRL_STREAMS_BLOCKED_BIDI: u128 = 1 << 5;
pub const CTRL_STREAMS_BLOCKED_UNI: u128 = 1 << 6;
pub const CTRL_NEW_CID: u128 = 1 << 7;
/// Per-slot bits: RESET_STREAM, STOP_SENDING, MAX_STREAM_DATA and
/// STREAM_DATA_BLOCKED for each bidirectional slot, then each
/// unidirectional slot.
pub const CTRL_BIDI_RESET: u32 = 16;
pub const CTRL_BIDI_STOP: u32 = CTRL_BIDI_RESET + MAX_BIDI_STREAMS as u32;
pub const CTRL_BIDI_MSD: u32 = CTRL_BIDI_STOP + MAX_BIDI_STREAMS as u32;
pub const CTRL_BIDI_BLOCKED: u32 = CTRL_BIDI_MSD + MAX_BIDI_STREAMS as u32;
pub const CTRL_UNI_RESET: u32 = CTRL_BIDI_BLOCKED + MAX_BIDI_STREAMS as u32;
pub const CTRL_UNI_STOP: u32 = CTRL_UNI_RESET + MAX_UNI_STREAMS as u32;
pub const CTRL_UNI_MSD: u32 = CTRL_UNI_STOP + MAX_UNI_STREAMS as u32;
pub const CTRL_UNI_BLOCKED: u32 = CTRL_UNI_MSD + MAX_UNI_STREAMS as u32;
const _: () = assert!(CTRL_UNI_BLOCKED + MAX_UNI_STREAMS as u32 <= 128);

/// Peer connection IDs awaiting RETIRE_CONNECTION_ID. We hold at most two
/// of the peer's IDs (`active_connection_id_limit` = 2) plus the one the
/// previous path still uses, so no more than three can be owed at once.
pub const RETIRE_QUEUE: usize = 4;

/// QUIC transport error codes this endpoint closes with (RFC 9000 §20.1).
///
/// `ERR_NONE` ends a connection whose peer stalled its sender;
/// `ERR_APPLICATION` stands in for the application's own code before 1-RTT.
pub const ERR_NONE: u64 = 0x00;
pub const ERR_APPLICATION: u64 = 0x0c;
pub const ERR_FLOW_CONTROL: u64 = 0x03;
pub const ERR_STREAM_LIMIT: u64 = 0x04;
pub const ERR_FINAL_SIZE: u64 = 0x06;
pub const ERR_FRAME_ENCODING: u64 = 0x07;
pub const ERR_TRANSPORT_PARAMETER: u64 = 0x08;
pub const ERR_STREAM_STATE: u64 = 0x05;
pub const ERR_CONNECTION_ID_LIMIT: u64 = 0x09;
pub const ERR_PROTOCOL_VIOLATION: u64 = 0x0a;
pub const ERR_KEY_UPDATE: u64 = 0x0e;
pub const ERR_AEAD_LIMIT: u64 = 0x0f;

/// What a tracked 1-RTT packet carried that has to be sent again if it is
/// lost. Held beside its `SentPacket`, at the same ring index.
#[derive(Clone, Copy)]
pub struct SentFrames {
    pub chunks: [SentChunk; CHUNKS_PER_PACKET],
    pub ctrl: u128,
    /// Peer connection IDs this packet retired.
    pub retired: [u64; RETIRE_QUEUE],
    pub retired_n: u8,
}

impl SentFrames {
    pub const fn empty() -> Self {
        Self {
            chunks: [SentChunk::empty(); CHUNKS_PER_PACKET],
            ctrl: 0,
            retired: [0; RETIRE_QUEUE],
            retired_n: 0,
        }
    }

    /// Whether the packet carried stream data, or a stream's end.
    pub fn carries_stream(&self) -> bool {
        let stream = |c: &SentChunk| !matches!(c.stream, CHUNK_NONE | CHUNK_CRYPTO);
        self.chunks.iter().any(stream)
    }
}

/// Per-EncLevel packet number space + crypto state.
pub struct PnSpace {
    pub read_keys: QuicKeys,
    pub write_keys: QuicKeys,
    pub keys_set: bool,
    pub next_send_pn: u64,
    pub largest_recv_pn: u64,
    pub crypto_recv_offset: u64,
    /// This space's keys are gone (RFC 9001 §4.9): nothing is sent in it,
    /// and a packet for it is dropped unread.
    pub discarded: bool,
    pub ack_tracker: AckTracker,
    pub ack_pending: bool,
    pub reassembler: CryptoReassembler,

    /// Last emitted packet (post-AEAD ciphertext) retained for retx
    /// (RFC 9002 §6). On a retx-timer expiry the bytes are re-sent
    /// to the peer. On receipt of an ACK covering `last_emitted_pn`,
    /// the buffer is cleared. Sized to the largest packet we ever
    /// produce (~1500 bytes including padding).
    pub last_emitted: [u8; 1500],
    pub last_emitted_len: usize,
    pub last_emitted_pn: u64,
    /// Wall-clock millis when the last_emitted packet was sent.
    /// Zero = no outstanding packet.
    pub last_emitted_ms: u64,
    /// Largest packet number the peer has acknowledged in this space
    /// (from inbound ACK frames). Used to drop `last_emitted` once
    /// covered.
    pub peer_acked_largest: u64,
    pub peer_acked_seen: bool,

    /// Ring of recently-sent in-flight packets (RFC 9002 §A.1). On
    /// ACK we look up the matching pn here and credit `bytes_in_flight`
    /// + drive the congestion controller. Older entries roll out as new
    ///   packets are sent.
    pub sent_packets: [SentPacket; SENT_PACKET_RING],
    /// Live entries of `sent_packets`: the timeout scans skip a space with
    /// none.
    pub tracked: u16,
    pub sent_head: usize,

    // ── Key update (RFC 9001 §6) — only meaningful at OneRtt ───────
    /// Current key phase (0 or 1). Set in the KEY_PHASE bit of the
    /// short-header first byte. Both sides start at 0.
    pub key_phase: u8,
    /// Active read/write traffic secrets — used to derive read_keys /
    /// write_keys above + to chain into the next-phase secret.
    pub read_secret: [u8; 48],
    pub write_secret: [u8; 48],
    pub secret_len: u8,
    /// Pre-derived next-phase keys, ready to switch to on a phase
    /// flip. Lazy-initialised after one_rtt secrets are installed.
    pub next_read_keys: QuicKeys,
    pub next_write_keys: QuicKeys,
    pub next_read_secret: [u8; 48],
    pub next_write_secret: [u8; 48],
    pub next_keys_ready: bool,

    /// Previous-phase read keys retained across a key update, for what the
    /// peer sends before it follows and, within the retention window after
    /// that, for a reordered packet (RFC 9001 §6.5).
    pub prev_read_keys: QuicKeys,
    pub prev_read_valid: bool,
    /// Wall-clock millis of the first packet received in the current phase
    /// (`phase_first_recv_pn`); the retention window closes
    /// `KEY_UPDATE_RETENTION_MS` after it.
    pub prev_read_since_ms: u64,
}

impl Default for PnSpace {
    fn default() -> Self {
        Self::new()
    }
}

impl PnSpace {
    pub const fn new() -> Self {
        Self {
            read_keys: QuicKeys::empty(),
            write_keys: QuicKeys::empty(),
            keys_set: false,
            next_send_pn: 0,
            largest_recv_pn: 0,
            crypto_recv_offset: 0,
            discarded: false,
            ack_tracker: AckTracker::new(),
            ack_pending: false,
            reassembler: CryptoReassembler::new(),
            last_emitted: [0; 1500],
            last_emitted_len: 0,
            last_emitted_pn: 0,
            last_emitted_ms: 0,
            peer_acked_largest: 0,
            peer_acked_seen: false,
            sent_packets: [SentPacket::empty(); SENT_PACKET_RING],
            tracked: 0,
            sent_head: 0,
            key_phase: 0,
            read_secret: [0; 48],
            write_secret: [0; 48],
            secret_len: 0,
            next_read_keys: QuicKeys::empty(),
            next_write_keys: QuicKeys::empty(),
            next_read_secret: [0; 48],
            next_write_secret: [0; 48],
            next_keys_ready: false,
            prev_read_keys: QuicKeys::empty(),
            prev_read_valid: false,
            prev_read_since_ms: 0,
        }
    }

    /// Place a freshly-sent packet into a free slot. Returns the slot on
    /// success, or `None` when every slot is still live (meaning
    /// every previously-tracked packet is unacked) — caller must
    /// treat this as a transient back-pressure signal and retry once
    /// ACKs free a slot. Never overwriting a live entry preserves
    /// `bytes_in_flight` accounting: an inbound ACK can always find
    /// the original entry to credit back.
    pub fn record_sent(&mut self, pkt: SentPacket) -> Option<usize> {
        // Prefer the slot at sent_head if it's free, otherwise sweep
        // the whole ring.
        let mut idx = self.sent_head;
        if self.sent_packets[idx].live {
            let mut found = usize::MAX;
            let mut k = 0;
            while k < SENT_PACKET_RING {
                let probe = (self.sent_head + k) % SENT_PACKET_RING;
                if !self.sent_packets[probe].live {
                    found = probe;
                    break;
                }
                k += 1;
            }
            if found == usize::MAX {
                return None;
            }
            idx = found;
        }
        self.sent_packets[idx] = pkt;
        if pkt.live {
            self.tracked += 1;
        }
        self.sent_head = (idx + 1) % SENT_PACKET_RING;
        Some(idx)
    }

    /// Returns true iff the ring has at least one slot that's not
    /// currently holding a live (unacked / unlost) packet. Used as a
    /// pre-emit gate so we never have to overwrite a live entry — see
    /// `record_sent` for why losing the entry breaks bytes_in_flight
    /// accounting.
    pub fn has_free_sent_slot(&self) -> bool {
        let mut k = 0;
        while k < SENT_PACKET_RING {
            if !self.sent_packets[k].live {
                return true;
            }
            k += 1;
        }
        false
    }

    /// Walk the ring and find the entry matching `pn`. Returns its
    /// (bytes, ack_eliciting, in_flight, sent_ms, idx) or None.
    pub fn find_sent(&self, pn: u64) -> Option<(u32, bool, bool, u64, usize)> {
        let mut i = 0;
        while i < SENT_PACKET_RING {
            let p = &self.sent_packets[i];
            if p.live && p.pn == pn {
                return Some((p.bytes, p.ack_eliciting, p.in_flight, p.sent_ms, i));
            }
            i += 1;
        }
        None
    }

    /// Mark the entry at index `idx` as no longer live (acked or lost).
    pub fn clear_sent(&mut self, idx: usize) {
        if self.sent_packets[idx].live {
            self.sent_packets[idx].live = false;
            self.tracked -= 1;
        }
    }
}

/// What a connection's handshake established about its peer, as its
/// `peer_identity` record reports it (`emit_session_events`): the result,
/// the credential kind, the checks that ran, the leaf's key fingerprint
/// (SHA-256 of its subjectPublicKey) and validity window. Fixed when the
/// handshake completes; a client resuming on a ticket carries the facts of
/// the handshake that issued it.
#[derive(Clone, Copy)]
pub struct PeerFacts {
    pub result: u8,
    pub kind: u8,
    pub profile: u16,
    pub flags: u32,
    pub fp_len: u8,
    pub fp: [u8; peer_identity::MAX_FINGERPRINT],
    pub not_before: u64,
    pub not_after: u64,
}

impl PeerFacts {
    /// No credential was presented, and no check ran.
    pub const NONE: PeerFacts = PeerFacts {
        result: peer_identity::result::NO_CREDENTIAL,
        kind: peer_identity::credential::NONE,
        profile: 0,
        flags: 0,
        fp_len: 0,
        fp: [0; peer_identity::MAX_FINGERPRINT],
        not_before: 0,
        not_after: 0,
    };
}

#[derive(Clone, Copy)]
pub struct PeerAddr {
    /// Sixteen bytes: an IPv6 address, or an IPv4 one IPv4-mapped
    /// (`::ffff:a.b.c.d`, RFC 4291 §2.5.5.2) — one form for both families,
    /// the datagram surface's `af` chosen from it at the edge.
    pub ip: [u8; 16],
    pub port: u16,
}

/// An IPv4 address in the IPv4-mapped form `PeerAddr` holds.
pub const fn ip_mapped(a: [u8; 4]) -> [u8; 16] {
    [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, a[0], a[1], a[2], a[3],
    ]
}

/// The IPv4 address an IPv4-mapped one names.
pub fn ip_v4_of(a: &[u8; 16]) -> Option<[u8; 4]> {
    (a[..10] == [0; 10] && a[10] == 0xFF && a[11] == 0xFF).then(|| [a[12], a[13], a[14], a[15]])
}

impl PeerAddr {
    pub const fn unset() -> Self {
        Self {
            ip: [0; 16],
            port: 0,
        }
    }
    pub fn matches(&self, ip: &[u8; 16], port: u16) -> bool {
        self.ip == *ip && self.port == port
    }
    pub fn is_unset(&self) -> bool {
        self.port == 0
    }
    /// Whether the peer's address is known. A peer dialled by name has
    /// none until it answers.
    pub fn has_address(&self) -> bool {
        self.ip != [0; 16] && ip_v4_of(&self.ip) != Some([0; 4])
    }
}

/// RTT estimator state per connection (RFC 9002 §5).
/// Smoothed RTT + variance + min RTT, all in milliseconds. `quic_pto_check`
/// and the idle timeout's floor size their timers from [`RttSample::pto`].
pub struct RttSample {
    /// Most recent RTT sample (ms). 0 = uninitialised.
    pub latest_rtt: u32,
    /// Smoothed RTT (RFC 9002 §5.3). Initialised to first sample.
    pub smoothed_rtt: u32,
    /// RTT variance.
    pub rttvar: u32,
    /// Minimum observed RTT — never increased.
    pub min_rtt: u32,
    /// True once we have at least one sample.
    pub seeded: bool,
    /// When the first sample was taken (ms); 0 before it. Only packets sent
    /// after it tell of persistent congestion (RFC 9002 §7.6.2).
    pub first_ms: u64,
}

impl Default for RttSample {
    fn default() -> Self {
        Self::new()
    }
}

impl RttSample {
    pub const fn new() -> Self {
        Self {
            latest_rtt: 0,
            smoothed_rtt: 333, // RFC 9002 §6.2.2 default kInitialRtt = 333ms
            rttvar: 333 / 2,
            min_rtt: u32::MAX,
            seeded: false,
            first_ms: 0,
        }
    }

    /// Apply a fresh sample (RFC 9002 §5.3): `sample_ms` the wall-clock
    /// latency of the largest newly acknowledged packet, `ack_delay_ms` the
    /// delay the peer reported for it, already clamped by the caller (0 in
    /// Initial and Handshake, at most the peer's `max_ack_delay` once the
    /// handshake is confirmed).
    ///
    /// `min_rtt` takes the raw sample. The first sample sets
    /// `smoothed_rtt` to it and `rttvar` to half of it. Later ones are
    /// adjusted by the ack delay only when that leaves them at or above
    /// `min_rtt`, then folded in: `rttvar = 3/4 rttvar + 1/4 |smoothed -
    /// adjusted|`, `smoothed = 7/8 smoothed + 1/8 adjusted`.
    pub fn update(&mut self, sample_ms: u32, ack_delay_ms: u32) {
        self.latest_rtt = sample_ms;
        if !self.seeded {
            self.min_rtt = sample_ms;
            self.smoothed_rtt = sample_ms;
            self.rttvar = sample_ms / 2;
            self.seeded = true;
            return;
        }
        if sample_ms < self.min_rtt {
            self.min_rtt = sample_ms;
        }
        let adjusted = if sample_ms >= self.min_rtt.saturating_add(ack_delay_ms) {
            sample_ms - ack_delay_ms
        } else {
            sample_ms
        };
        let abs_diff = self.smoothed_rtt.abs_diff(adjusted);
        self.rttvar = ((3 * u64::from(self.rttvar) + u64::from(abs_diff)) / 4) as u32;
        self.smoothed_rtt = ((7 * u64::from(self.smoothed_rtt) + u64::from(adjusted)) / 8) as u32;
    }

    /// Probe Timeout (RFC 9002 §6.2.1) in milliseconds, without backoff:
    /// `smoothed_rtt + max(4 * rttvar, kGranularity) + max_ack_delay`, with
    /// kGranularity 1 ms. `max_ack_delay` is the peer's for the
    /// application-data space and 0 for Initial and Handshake, whose
    /// acknowledgements are not delayed.
    pub fn pto(&self, max_ack_delay: u32) -> u32 {
        const K_GRANULARITY: u32 = 1;
        let var_term = self.rttvar.saturating_mul(4).max(K_GRANULARITY);
        self.smoothed_rtt
            .saturating_add(var_term)
            .saturating_add(max_ack_delay)
    }
}

/// How far a connection has stopped for its move to another host.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Quiesce {
    /// It has not been asked to.
    No,
    /// Asked, and something here is not in order yet. The application's
    /// writes wait, and of the peer's stream bytes only those are taken that
    /// come before others it was told arrived ([`Intake::Gaps`]), so what is
    /// waited for only gets less. Everything else is read and answered as
    /// before.
    Draining,
    /// Stopped: inbound 1-RTT packets are dropped unread (the peer sends
    /// them again to whoever owns the flow next), and nothing is delivered
    /// to the application.
    Stopped,
}

pub struct QuicConnection {
    pub phase: ConnPhase,
    pub is_server: bool,
    pub peer: PeerAddr,
    /// RTT estimator state (RFC 9002 §5.3 + §6.2.1 PTO).
    pub rtt: RttSample,
    /// Connection IDs as picked by us / by the peer. RFC 9000 §5.1.
    /// Server's SCID becomes the client's DCID for subsequent packets;
    /// client's SCID becomes the server's DCID. Initial keys derive
    /// from the *original* DCID the client placed in its very first
    /// Initial packet.
    pub our_cid: [u8; MAX_CID_LEN],
    pub our_cid_len: u8,
    pub peer_cid: [u8; MAX_CID_LEN],
    pub peer_cid_len: u8,
    pub original_dcid: [u8; MAX_CID_LEN],
    pub original_dcid_len: u8,

    pub driver: HandshakeDriver,
    /// The CertificateVerify signature under a P-256 identity, metered
    /// across steps, and the digest it signs (the key is read from the
    /// instance's identity on every call, never kept here).
    pub cv_job: SignJob,
    pub cv_digest: [u8; 32],
    pub initial: PnSpace,
    pub handshake: PnSpace,
    pub one_rtt: PnSpace,

    /// Inbound datagram staging — module_step reads MSG_DG_RX_FROM
    /// bytes here, then a per-connection processor drains records.
    pub inbound: [u8; QUIC_DGRAM_MAX],
    pub inbound_len: usize,
    /// Offset into `inbound` for the next-packet boundary. Coalesced
    /// packets per RFC 9000 §12.2: we process one at a time so the
    /// pump can rotate keys (e.g., install handshake keys after
    /// processing the Initial packet) before the next one is
    /// decrypted. Reset to 0 alongside `inbound_len` once fully drained.
    pub inbound_off: usize,

    /// Server-only: HANDSHAKE_DONE frame queued for emission on the
    /// next 1-RTT packet (RFC 9001 §4.1.2). Cleared on emit.
    pub pending_handshake_done: bool,
    /// Whether the peer has confirmed handshake by sending us
    /// HANDSHAKE_DONE (client-side) or by sending an ack-eliciting
    /// 1-RTT packet (server-side, per RFC 9001 §4.1.2).
    pub handshake_confirmed: bool,

    // ── Bidirectional stream 0 — the only application stream this
    // revision supports. The client opens it with stream_id=0 (per
    // RFC 9000 §2.1: client-initiated bidi); the server replies on
    // the same id. STREAM frames carry app payload byte-for-byte.
    /// Bytes from `clear_in` on their way to the peer, held until it
    /// acknowledges them. `fin` is set when the application closes.
    pub stream_send: SendHalf<BIDI_SEND_BUF>,
    /// CRYPTO bytes of each packet-number space (`space_index`), moved out
    /// of the handshake driver so they are held until acknowledged and a
    /// lost range is sent again in a new packet (RFC 9000 §13.3) — never
    /// by repeating a packet number.
    pub crypto_send: [SendHalf<QUIC_CRYPTO_BUF>; 3],
    /// What each tracked Initial / Handshake packet carried, by ring slot.
    pub hs_crypto_frames: [[CryptoChunk; SENT_PACKET_RING]; 2],
    /// A PING is owed in the Initial / Handshake space, for a probe with
    /// nothing else to carry.
    pub hs_ping_pending: [bool; 2],
    /// Probe passes still owed in the Initial / Handshake space after a
    /// timeout. Each pass sends the space's unacknowledged CRYPTO (or a
    /// PING) again, so one lost datagram does not cost a doubled timeout
    /// (RFC 9002 §6.2.4).
    pub hs_probes: [u8; 2],

    /// Highest contiguous offset received from the peer; bytes up to
    /// this point have either been forwarded to clear_out or are
    /// staged in `stream_recv_buf`.
    pub stream_recv_off: u64,
    /// Whether the peer signalled end-of-stream.
    pub stream_recv_fin: bool,
    /// Newly-arrived inbound stream bytes pending forward to
    /// clear_out. The module's pump_loop drains this each tick.
    pub stream_recv_buf: [u8; 1500],
    pub stream_recv_buf_len: usize,
    /// Set after the client queues its first auto-emitted stream
    /// message so the loop doesn't re-queue every step.
    pub test_sent: bool,

    // ── Retry (RFC 9000 §17.2.5 + §8.1.2) ──────────────────────────
    /// Whether this connection went through a Retry exchange. Used by
    /// (a) the server to decide whether to emit `retry_source_cid` in
    /// its EncryptedExtensions transport_parameters, and (b) the client
    /// to validate the server's `retry_source_cid` matches the SCID it
    /// observed in the Retry packet.
    pub used_retry: bool,
    /// Whether a packet from the peer has been authenticated on this
    /// connection. Until one has, a client acts on a Retry or on a Version
    /// Negotiation packet; after, neither changes anything (RFC 9000
    /// §6.2, §17.2.5.2).
    pub rx_authenticated: bool,
    /// Packets whose number this connection had already received, dropped
    /// before their frames (RFC 9000 §12.3).
    pub rx_duplicates: u32,
    /// The SCID the server placed in the Retry packet. On the server
    /// side this == `our_cid` post-retry; on the client side it's
    /// captured when the Retry is received.
    pub retry_source_cid: [u8; MAX_CID_LEN],
    pub retry_source_cid_len: u8,
    /// Retry token from the server. Client side: persisted across the
    /// re-emitted ClientHello so the second Initial header carries it.
    /// Sized to fit the longest token we'll emit (RFC 9000 places no
    /// formal limit; our token format below fits in 64 bytes).
    pub retry_token: [u8; MAX_RETRY_TOKEN_LEN],
    pub retry_token_len: usize,
    /// Tracks how many congestion-eligible bytes are currently in the
    /// network — incremented on emit, decremented on ACK. RFC 9002 §A.
    pub bytes_in_flight: u64,
    /// Congestion window in bytes (RFC 9002 §A.4 + §A.6).
    pub congestion_window: u64,
    /// Slow-start threshold; transition to congestion avoidance once
    /// `congestion_window >= ssthresh`. What the last loss left of the
    /// window, `u64::MAX` before the first.
    pub ssthresh: u64,
    /// Wall-clock millis when the most recent congestion-recovery
    /// period started (RFC 9002 §A.7). New loss events that fall
    /// inside an existing recovery period don't re-collapse the window.
    pub recovery_start_time: u64,
    /// When the newest packet acknowledged was sent (ms), over every packet
    /// number space.
    pub acked_sent_ms: u64,
    /// Largest acknowledged 1-RTT PN — used to age out the window.
    pub largest_acked_one_rtt: u64,
    pub largest_acked_one_rtt_seen: bool,

    // ── 0-RTT (RFC 8446 §4.2.10 + RFC 9001 §4.1.1) ──────────────────
    /// Negotiated PSK for this connection. When non-empty the
    /// handshake takes the resumption path.
    pub psk: [u8; 48],
    pub psk_len: u8,
    /// Identity bytes the client placed in / server selected from the
    /// PSK extension (used to look up the server's stored RMS for
    /// resumption + recompute the binder).
    pub psk_identity: [u8; MAX_TICKET_LEN],
    pub psk_identity_len: u8,
    /// Whether the server selected our (single) PSK identity.
    pub psk_selected: bool,
    /// Whether NewSessionTicket has been emitted (server) or received
    /// (client). One-shot per connection.
    pub session_ticket_handled: bool,

    // ── Stream pools ───────────────────────────────────────────────
    /// Unidirectional streams, local and peer-initiated alike.
    pub uni_streams: [UniStream; MAX_UNI_STREAMS],
    /// Bidirectional streams beyond the main one (client ids 4, 8, 12, …;
    /// server ids 5, 9, 13, …).
    pub bidi_streams: [BidiStream; MAX_BIDI_STREAMS],
    /// Counter for self-allocated unidirectional stream ids. Server
    /// uni = 3, 7, 11, ...; client uni = 2, 6, 10, ... — both
    /// increment by 4. We track the next index to allocate.
    pub next_uni_idx: u64,
    /// Sequence counter for our own bidi stream allocations. First local
    /// bidi = the main stream; subsequent = 4, 8, ... (client) or
    /// 5, 9, ... (server).
    pub next_bidi_idx: u64,
    /// Monotonic allocator for the opaque per-stream app handles the mux
    /// contract addresses streams by. Starts at 1 — 0 is never a live
    /// handle, so a zeroed field is unambiguously "unassigned".
    ///
    /// Deliberately NOT the QUIC stream id: the wire id is 62 bits and
    /// the handle is 32, and a truncating map would alias two distinct
    /// streams onto one handle on a long-lived connection. The wire id
    /// travels separately as metadata on the opened/accepted event.
    pub next_app_handle: u32,
    /// Round-robin starting points for outbound stream emission, one per
    /// pool. Without them the packer always starts at slot 0, so a slot
    /// that can fill a packet on its own is the only one ever served and
    /// every other stream on the connection starves.
    pub tx_cursor_bidi: u8,
    pub tx_cursor_uni: u8,
    /// Wall-clock millis of the most recent activity on this conn — an
    /// inbound packet authenticated, or the first ack-eliciting packet
    /// sent since then (RFC 9000 §10.1). Drives idle-timeout closure.
    /// Zero until the connection's first packet is received or sent.
    pub last_activity_ms: u64,
    /// An ack-eliciting packet has gone since the last one was received:
    /// a later send does not restart the idle timer (RFC 9000 §10.1).
    pub eliciting_since_rx: bool,
    /// Negotiated idle timeout in ms (the smaller of our + peer
    /// `max_idle_timeout` TPs, a zero one being none; RFC 9000 §10.1).
    /// 0 = disabled. The timeout a check applies is
    /// [`QuicConnection::idle_timeout_in_force`].
    pub idle_timeout_ms: u64,
    /// A taken-over connection's first idle deadline (dev_millis): what was
    /// left of the primary's timer, as one deadline that ends the
    /// connection unless the peer is heard first. 0 = none; while set, the
    /// ordinary timer is not consulted.
    pub idle_first_deadline_ms: u64,
    /// On an imported connection not yet activated, the idle remainder the
    /// checkpoint carried, in ms. Read only at activation.
    pub idle_carried_ms: u64,
    /// The peer's `max_ack_delay` in ms (RFC 9000 §18.2; 25 when absent),
    /// the delay it may add before acknowledging an application-data
    /// packet. Part of that space's PTO (RFC 9002 §6.2.1).
    pub peer_max_ack_delay_ms: u32,
    /// The peer's `ack_delay_exponent` (RFC 9000 §18.2; 3 when absent): its
    /// ACK frames' ack_delay is that many bits short of microseconds.
    pub peer_ack_delay_exponent: u8,

    // ── Observability: `quic.connection` span (server-accepted conns) ──
    /// 16-byte W3C trace id, minted at server-accept when telemetry is wired.
    pub trace_id: [u8; 16],
    /// 8-byte span id for the connection's root span.
    pub span_id: [u8; 8],
    /// W3C trace-flags latched at accept (head-sampling decision). Low bit =
    /// sampled; the span and any future child contexts share it.
    pub sampled_flags: u8,
    /// Span start micros. Non-zero marks a pending span that the close path
    /// must still emit; zeroed once emitted (idempotent) or for client conns.
    pub span_start_us: u64,

    // ── ALPN (RFC 7301) ────────────────────────────────────────────
    /// The negotiated application protocol for this connection, as an
    /// opaque raw token. Server: selected at ClientHello from the
    /// intersection of the module's configured list and the client's
    /// offered list. Client: the protocol we offered and the server
    /// echoed. Empty (`alpn_selected_len == 0`) means no ALPN was
    /// negotiated.
    ///
    /// Reported to the application on `MSG_MUX_SESSION_OPENED` and used
    /// for nothing else here — this module performs the negotiation and
    /// holds no opinion about what any token means.
    pub alpn_selected: [u8; MAX_ALPN],
    pub alpn_selected_len: u8,

    // ── DATAGRAM (RFC 9221) ────────────────────────────────────────
    /// Peer's advertised `max_datagram_frame_size` (RFC 9221 §3),
    /// captured from its transport parameters: the largest whole DATAGRAM
    /// frame it takes, 0 when it takes none.
    /// [`QuicConnection::max_datagram`] is what that leaves for data.
    pub peer_max_datagram_frame_size: u64,
    /// Datagrams the application gave that no packet has carried yet.
    pub dgram_tx: DatagramQueue,
    /// When the application last gave a datagram, 0 for never: what
    /// [`QuicConnection::keeps_datagram_room`] counts from.
    pub dgram_used_ms: u64,
    /// When stream data last had its turn, 0 for never: a packet left that
    /// it filled first, or that left none of it waiting. What
    /// [`QuicConnection::stream_turn_due`] counts from.
    pub stream_turn_ms: u64,
    /// The datagrams of the packet just read, each as its length in two
    /// bytes and its data: handed to the application before the next packet
    /// is read. Each took at least as much of its packet as it takes here,
    /// less a byte for one that ran to the packet's end, so they fit.
    pub dgram_rx: [u8; QUIC_DGRAM_MAX],
    pub dgram_rx_len: usize,
    /// The largest datagram this connection sends: `SEND_DATAGRAM_MAX`,
    /// lowered to the peer's `max_udp_payload_size`.
    pub send_dgram_max: u16,
    /// RFC 9001 §6.1: the peer may update keys again only once we have
    /// acknowledged a packet of its current phase. True until a rotation
    /// arrives, true again once an ACK of this phase goes out.
    pub peer_phase_acked: bool,
    /// The lowest number received in the current read phase, `u64::MAX`
    /// until a packet of it arrives: a packet of the previous phase
    /// numbered above it is a KEY_UPDATE_ERROR (§6.4). Reset at every
    /// local phase flip, whichever side began the update — after this
    /// endpoint initiates one, the peer's packets still in flight under
    /// the old keys are legitimate until it has sent under the new ones.
    pub phase_first_recv_pn: u64,
    /// Packets that failed authentication, against the AEAD integrity
    /// limit (§6.6).
    pub aead_failures: u64,
    /// The sum over the peer's streams of the highest offset it has sent:
    /// what it has spent of the connection window (RFC 9000 §4.1).
    pub recv_high_total: u64,
    /// The stateless reset token the peer's transport parameters gave for
    /// its first connection ID (RFC 9000 §10.3.1); set when it sent one.
    pub peer_reset_token: [u8; 16],
    pub peer_reset_token_set: bool,
    /// This endpoint sent a CONNECTION_CLOSE: the closing state, in which
    /// a late packet from the peer draws the close again (§10.2.1).
    pub close_sent: bool,
    /// The peer ended the connection (its CONNECTION_CLOSE or a stateless
    /// reset): the draining state, in which nothing more is sent (§10.2.2).
    pub close_received: bool,
    /// When the closing or draining state ends and the slot is freed; 0
    /// until the first sweep after the close.
    pub close_at_ms: u64,
    /// When the close was last sent, so a flood of late packets draws it
    /// again no more than once a probe timeout.
    pub close_resend_ms: u64,
    /// The code the CONNECTION_CLOSE carried, for sending it again.
    pub close_code: u64,
    /// The close is the application's (`CMD_MUX_SESSION_CLOSE`): `close_error`
    /// and `close_code` are its code, not a transport error's.
    pub close_app: bool,
    /// The CONNECTION_CLOSE owed found `net_out` full and is offered again
    /// once that drains.
    pub close_blocked: bool,
    /// An orderly session close is waiting for the peer to acknowledge what
    /// was sent before it, until this time at the latest; 0 = none.
    pub close_flush_by_ms: u64,
    /// Which of this slot's sessions the connection is, modulo 256: the part
    /// of its session id that tells it from the slot's previous one. Kept by
    /// [`QuicConnection::reset`], which moves it on once the id was used.
    pub session_gen: u8,
    /// Application bytes of `CMD_MUX_STREAM_SEND` the session has sent,
    /// refused ones included, modulo 2^32: the origin of the session's send
    /// limit (`MSG_MUX_SESSION_CREDIT`).
    pub app_sent: u32,
    /// The session send limit the application was last told, once
    /// `credit_sent`.
    pub credit_told: u32,
    pub credit_sent: bool,
    /// An application write for this session that cannot be staged yet —
    /// its stream's send buffer or flow-control window has no room. Held
    /// here, by the session it belongs to, so other sessions' commands
    /// keep flowing; applied once there is room, in order before anything
    /// else this session is sent.
    pub app_held: bool,
    pub app_held_type: u8,
    pub app_held_len: u16,
    /// When the hold began, less what earlier holds of the same stall left
    /// over (`app_stall_ms`): a peer that keeps the sender waiting for the
    /// idle timeout in force ends the connection, rather than hold the
    /// application's writes for good.
    pub app_held_since_ms: u64,
    /// What a run of held writes has cost so far, less [`HELD_WRITE_PACE_MS`]
    /// for each one applied; 0 once a write finds room at once.
    pub app_stall_ms: u64,
    pub app_held_payload: [u8; APP_HELD_MAX],

    // ── Connection migration (RFC 9000 §9) ────────────────────────
    /// True while we are validating a candidate 4-tuple before
    /// switching the active path to it. Set when a confirmed-handshake
    /// packet arrives from an address other than `peer`; cleared when
    /// the matching PATH_RESPONSE confirms reachability.
    pub path_validating: bool,
    /// The 8 unpredictable bytes we sent in our PATH_CHALLENGE; a
    /// PATH_RESPONSE must echo these to confirm the candidate path.
    pub path_challenge_data: [u8; 8],
    /// Wall-clock millis when path validation began. Used to abandon a
    /// validation that never completes (RFC 9000 §8.2.4) so the flag
    /// doesn't latch forever and block a later genuine migration.
    pub path_validate_ms: u64,
    /// Candidate path under validation (the new 4-tuple). Becomes the
    /// active `peer` once validation succeeds.
    pub cand_ip: [u8; 16],
    pub cand_port: u16,
    /// A PATH_CHALLENGE is queued for emission to the candidate path.
    pub path_challenge_tx_pending: bool,
    /// Wall-clock millis when the last PATH_CHALLENGE probe was enqueued
    /// (0 = none outstanding). Drives PTO-style retransmission of the
    /// probe (RFC 9000 §8.1 / §9.3.3) so a wire-lost challenge is resent
    /// even if the migrating peer goes quiet, bounded by
    /// `path_validate_ms` + the overall validation timeout.
    pub path_challenge_tx_ms: u64,
    /// A PATH_RESPONSE is queued (echoing a PATH_CHALLENGE the peer sent
    /// us). `path_response_data` holds the bytes to echo. RFC 9000 §8.2.2
    /// requires the PATH_RESPONSE be sent on the network path the
    /// PATH_CHALLENGE arrived on, so `path_response_to_*` records that
    /// source 4-tuple (captured at frame-dispatch time) and the response
    /// is emitted as a dedicated destination-scoped packet — NOT folded
    /// into the validated-path data packet.
    pub path_response_tx_pending: bool,
    pub path_response_data: [u8; 8],
    pub path_response_to_ip: [u8; 16],
    pub path_response_to_port: u16,
    /// Source 4-tuple of the datagram currently being dispatched. Set in
    /// `mod.rs` when bytes are staged into `inbound`, before
    /// `process_frames` runs, so path-validation frames can associate
    /// PATH_CHALLENGE / PATH_RESPONSE with the path they arrived on
    /// (RFC 9000 §8.2.2 / §8.2.3). Without this a PATH_RESPONSE could be
    /// matched on token alone and promote a candidate that answered on
    /// the wrong path.
    pub recv_ip: [u8; 16],
    pub recv_port: u16,
    /// Size of the datagram currently being dispatched, counted toward the
    /// anti-amplification allowance of an unvalidated address (RFC 9000
    /// §8), and whether it was addressed to our spare connection ID.
    pub recv_len: u16,
    /// Sequence number of our connection ID the datagram was addressed to.
    pub recv_dcid_seq: u64,
    /// The packet being processed carried STREAM data this endpoint could
    /// not take whole — a piece behind a gap it has no place for, bytes past
    /// a full buffer, or a stream with no slot. It is not acknowledged, so the peer sends it again: a
    /// packet is acknowledged only once everything in it is processed
    /// (RFC 9000 §13.1).
    pub rx_unaccepted: bool,
    /// Whether the packet `process_frames` last read was ack-eliciting: it
    /// held a frame other than PADDING, ACK and CONNECTION_CLOSE (RFC 9000
    /// §13.2.1). Only such a packet makes an acknowledgement owed; an
    /// ACK-only packet is recorded and acknowledged with the next one we
    /// send, never on its own — two endpoints that answered each other's
    /// acknowledgements would do nothing else.
    pub rx_eliciting: bool,
    /// Sequence number of our connection ID the peer used on the active
    /// path. A change with the address marks an intentional migration,
    /// which moves our own sending to a fresh peer ID (RFC 9000 §9.5).
    pub peer_dcid_seq: u64,
    /// `peer` has been validated. False from the moment the peer migrates
    /// until its new address answers a PATH_CHALLENGE; until then sending
    /// to it is bounded by three times what it has sent (RFC 9000 §8,
    /// §9.3.1).
    pub peer_validated: bool,
    /// The last validated peer address: where a failed validation returns
    /// the connection (RFC 9000 §9.3.2).
    pub last_valid_peer: PeerAddr,
    /// Bytes received from and sent to `peer` while it is unvalidated.
    pub amp_rx: u64,
    pub amp_tx: u64,
    /// The peer's address changed IP, not only port: on validation the
    /// RTT estimator restarts too (RFC 9000 §9.4).
    pub path_reset_rtt: bool,
    /// The first 1-RTT packet number sent to the address being validated.
    pub path_first_pn: u64,
    /// The outstanding PATH_CHALLENGE went out in a datagram of at least
    /// 1200 bytes. One that could not be expanded validates the address
    /// but not the path MTU, so a second, expanded one follows (§8.2.1).
    pub challenge_expanded: bool,
    /// The next PATH_CHALLENGE needs fresh unpredictable bytes (§8.2.1).
    pub challenge_refresh: bool,
    /// The previously active path, challenged when the peer migrates so a
    /// forwarded packet cannot move the connection unnoticed (§9.3.3).
    pub old_path_validating: bool,
    pub old_path_challenge_data: [u8; 8],
    pub old_path: PeerAddr,
    pub old_path_challenge_tx_pending: bool,
    /// The peer connection ID last used on the previous path. When the
    /// peer moved onto a new ID of ours, we moved onto a new one of its,
    /// and this one still addresses the previous path until its
    /// validation ends; it is retired then (RFC 9000 §9.5).
    pub old_path_cid: [u8; MAX_CID_LEN],
    pub old_path_cid_len: u8,
    pub old_path_cid_seq: u64,
    pub old_path_cid_retire: bool,
    /// Size of the datagram that carried the PATH_CHALLENGE being answered,
    /// which bounds how far the response may be expanded (§8.2.2).
    pub path_response_rx_len: u16,

    // ── Peer connection IDs (RFC 9000 §5.1) ─────────────────────────
    /// Sequence number of `peer_cid`.
    pub peer_cid_seq: u64,
    /// One unused connection ID the peer issued with NEW_CONNECTION_ID,
    /// for the next path we send on.
    pub spare_peer_cid: [u8; MAX_CID_LEN],
    pub spare_peer_cid_len: u8,
    pub spare_peer_cid_seq: u64,
    pub spare_peer_reset_token: [u8; 16],
    /// Peer IDs we stopped using, each owed a RETIRE_CONNECTION_ID.
    pub retire_queue: [u64; RETIRE_QUEUE],
    pub retire_len: u8,
    /// The peer migrated onto a new connection ID of ours and we hold no
    /// unused ID of its: nothing can be sent on the new path until it
    /// issues one (RFC 9000 §9.3).
    pub peer_cid_starved: bool,

    // ── Stream-count flow control (RFC 9000 §4.6) ──────────────────
    /// Cumulative bidi-stream allowance granted to the peer. Starts at the
    /// `initial_max_streams_bidi` transport parameter and rises as streams
    /// are reclaimed, so a connection is not limited to its initial
    /// allowance for life.
    /// Consecutive 1-RTT probe timeouts without an acknowledgement; each
    /// doubles the next timeout (RFC 9002 §6.2.1).
    pub pto_count: u8,
    /// Probe packets still owed after a timeout. They are sent even when
    /// congestion control would hold them (RFC 9002 §6.2.4).
    pub pto_probes: u8,
    /// A PING is owed so a probe elicits an acknowledgement when there is
    /// nothing else to send.
    pub ping_pending: bool,
    /// The limits the last DATA_BLOCKED / STREAMS_BLOCKED frames reported.
    pub data_blocked_at: u64,
    pub streams_blocked_bidi_at: u64,
    pub streams_blocked_uni_at: u64,
    /// Sequence number of `our_cid`, and the next one this endpoint issues.
    pub our_cid_seq: u64,
    pub next_cid_seq: u64,
    /// Transport error the connection closes with once `Errored`.
    pub close_error: u64,
    /// What each tracked 1-RTT packet carried, by `one_rtt.sent_packets`
    /// index, so loss requeues it and acknowledgement releases it.
    pub one_rtt_frames: [SentFrames; SENT_PACKET_RING],

    pub max_streams_bidi_granted: u64,
    /// The peer's streams, by index, that have finished.
    pub peer_bidi_finished: FinishedStreams,
    pub peer_uni_finished: FinishedStreams,
    /// A MAX_STREAMS (bidi) frame is owed to the peer.
    pub max_streams_tx_pending: bool,
    /// Same, for unidirectional streams. Without this a peer that opens
    /// uni streams — any control/metadata channel an application runs
    /// alongside its data streams — stalls at the initial allowance.
    pub max_streams_uni_granted: u64,
    pub max_streams_uni_tx_pending: bool,
    /// Peer-imposed caps on how many streams WE may open, from its
    /// transport parameters (RFC 9000 §18.2). An open beyond these is
    /// refused with STATUS_NO_CAPACITY and a STREAMS_BLOCKED frame,
    /// never attempted on the wire.
    pub peer_max_streams_bidi: u64,
    pub peer_max_streams_uni: u64,
    /// Peer's `initial_max_stream_data_*` (RFC 9000 §18.2), i.e. how much
    /// WE may write on a stream before its MAX_STREAM_DATA moves.
    ///
    /// Three values because the peer advertises three: which one applies
    /// depends on the stream's direction and who opened it, and getting
    /// that wrong shows up as a stall only under load.
    ///   * `_bidi_remote` — a bidi stream WE opened (remote to the peer);
    ///   * `_bidi_local`  — a bidi stream the PEER opened;
    ///   * `_uni`         — any unidirectional stream we send on.
    pub peer_stream_window_bidi_local: u64,
    pub peer_stream_window_bidi_remote: u64,
    pub peer_stream_window_uni: u64,
    /// Count of streams we have opened in each direction, against the
    /// caps above.
    pub local_bidi_opened: u64,
    pub local_uni_opened: u64,
    /// A STREAMS_BLOCKED frame is owed to the peer (we wanted to open and
    /// had no credit).
    pub streams_blocked_bidi_pending: bool,
    pub streams_blocked_uni_pending: bool,

    // ── Connection-level flow control (RFC 9000 §4.1) ──────────────
    /// Highest aggregate offset the peer allows us to write.
    pub send_max_data: u64,
    /// Aggregate bytes we have written across all streams.
    pub send_data_used: u64,
    /// A DATA_BLOCKED frame is owed to the peer.
    pub data_blocked_pending: bool,
    /// Highest aggregate offset we allow the peer to write.
    pub recv_max_data: u64,
    /// Aggregate bytes the connection window has been given back for:
    /// those the application acknowledged consuming, and those a reset
    /// abandoned.
    pub recv_data_consumed: u64,
    /// Aggregate bytes delivered to the application, or abandoned by a
    /// reset: the most `recv_data_consumed` may reach.
    pub recv_delivered: u64,
    /// A MAX_DATA frame is owed to the peer.
    pub max_data_tx_pending: bool,

    // ── Mux app surface ────────────────────────────────────────────
    /// Which application-channel encoding this connection uses: the
    /// framed `mux` contract (true) or the transparent raw byte stream
    /// (false). Latched at connection allocation from whether the module
    /// has an `alpn` list configured.
    ///
    /// It selects an ENCODING, not a protocol. On the framed surface
    /// EVERY stream — including client bidi stream 0 — is an ordinary
    /// pool slot with an app handle, so there is exactly one code path
    /// for streams. The transparent surface owns `stream_send_buf` /
    /// `stream_recv_buf` and never touches the pools; the two never mix.
    pub framed_app_surface: bool,
    /// Whether MSG_MUX_SESSION_OPENED has been delivered for this
    /// connection. One-shot and retryable: latched only on a successful
    /// enqueue, so a backpressured session-open is retried rather than
    /// leaving the application with streams belonging to a session it
    /// was never told about.
    pub session_opened_sent: bool,
    /// Whether MSG_MUX_SESSION_CLOSED has been delivered.
    pub session_closed_sent: bool,
    /// Whether the post-handshake `MSG_MUX_PEER_IDENTITY` (mux 0xC8) has
    /// been emitted to the app surface.
    pub peer_identity_sent: bool,
    /// What that record says; see `PeerFacts`.
    pub peer_facts: PeerFacts,
    /// Server under `verify_peer: 2`: the client answered the
    /// CertificateRequest with an empty Certificate and is admitted with no
    /// identity.
    pub anonymous_peer: bool,

    // ── Alternate connection IDs (RFC 9000 §5.1.1 / §19.15) ────────
    /// One spare local CID issued to the peer post-handshake via
    /// NEW_CONNECTION_ID (sequence 1), so the peer can switch to a
    /// fresh DCID on a new path (RFC 9000 §9.5 linkability). Matched by
    /// `find_conn_by_dcid` alongside `our_cid`. We advertise
    /// active_connection_id_limit = 2, so one spare is the most the peer
    /// expects.
    pub alt_cid: [u8; MAX_CID_LEN],
    pub alt_cid_len: u8,
    pub alt_cid_seq: u64,
    /// Stateless-reset token paired with `alt_cid` (RFC 9000 §10.3),
    /// carried in the NEW_CONNECTION_ID frame. Random per issuance.
    pub alt_cid_reset_token: [u8; 16],
    /// True once `alt_cid` has been minted (one-shot).
    pub alt_cid_issued: bool,
    /// A NEW_CONNECTION_ID frame for `alt_cid` is queued for emission.
    pub new_cid_tx_pending: bool,

    // ── 1-RTT send packet-number reservation ──────
    /// Windowed reservation the 1-RTT `next_send_pn` is drawn from. With
    /// no durable grant installed the connection self-grants blocks
    /// locally (the honest local, non-durable mode); once a grant arrives
    /// on `cont_in` only granted values emit and exhaustion stalls.
    pub send_pn_res: NonceReservation,
    /// The directory has ever granted this connection's numbers: a grant
    /// installed on `cont_in`, or a takeover that resumed from the
    /// directory's floor. Never cleared. From then on the connection emits
    /// only inside the blocks the directory granted, takes a fresh block
    /// from it when one runs out, and when none comes stops sending rather
    /// than grant itself one: a number it chose could be one the directory
    /// hands the next owner.
    pub pn_res_durable: bool,
    /// End of the identity space self-granted locally so far (local
    /// The module's 16-byte name for this connection on the continuity /
    /// reservation surface (`cont_in` / `cont_out`).
    pub cont_flow_id: [u8; CONT_FLOW_ID_BYTES],
    /// Ownership epoch this connection emits under (reservation +
    /// continuity fencing). Advances only through an ACTIVATE takeover.
    pub cont_epoch: u32,

    // ── Key update initiation (RFC 9001 §6) ────────────────────────
    /// 1-RTT packets emitted in the current key phase.
    pub one_rtt_pkts_since_phase: u32,
    /// The peer has acknowledged no packet sent in the current phase yet,
    /// whichever side began it: no other update may begin here until it
    /// has (RFC 9001 §6.1).
    pub key_update_awaiting_ack: bool,
    /// The first packet number emitted in the current phase; the update
    /// is confirmed once the peer acknowledges a packet at or above it.
    pub key_update_first_pn: u64,

    // ── Continuity mirroring ────────────────────────────────
    /// Continuity profile for a mirrored flow (`sc::PROFILE_*`); 0 = not
    /// mirrored.
    pub cont_profile: u8,
    /// Strict-profile send horizon: in `PROFILE_CRASH_CONTINUOUS` a 1-RTT
    /// packet is withheld from `net_out` until the DELTA_ACK covering it
    /// returns. Set when a delta is outstanding, cleared on its ack.
    pub cont_emission_held: bool,
    /// Ordered delta number last emitted / applied on this flow.
    pub cont_delta_no: u32,
    /// The standby holds a committed checkpoint: every 1-RTT transition
    /// from here is mirrored as a delta. Set when the relayed
    /// CHECKPOINT_COMMITTED arrives, cleared when the mirror is abandoned.
    pub cont_mirror: bool,
    /// Generation of the checkpoint the delta chain hangs off: the one the
    /// standby last committed.
    pub cont_ckpt_gen: u32,
    /// Generation of the last checkpoint this connection exported. Strictly
    /// increasing per flow, so two checkpoints are never told apart by the
    /// deltas between them alone.
    pub cont_export_gen: u32,
    /// Where a QUIESCE_BEGIN stands. Ends with the pairing: a relayed
    /// CHECKPOINT_COMMITTED under the crash-continuous profile, or ABORT.
    pub cont_quiesce: Quiesce,
    /// The CR_ACTIVATED this connection owes the coordinator did not leave
    /// `cont_out`; the per-step service sends it until it goes.
    pub cont_activated_owed: bool,
    /// Digest of the last delta's data: the chain link the next one
    /// carries as `prev_digest`.
    pub cont_last_digest: [u8; 32],
    /// Delta whose DELTA_ACK releases the held 1-RTT packet.
    pub cont_held_delta: u32,
    /// The held packet may go: its delta is confirmed, or the mirror ended
    /// under it. Held bytes are never dropped — a packet number was spent
    /// on them — so this survives a wire that is momentarily full and the
    /// per-step service retries until it takes them.
    pub cont_held_confirmed: bool,
    /// When the strict horizon now outstanding began waiting (`dev_millis`,
    /// 0 while none is). A horizon is a promise the standby will answer;
    /// one that never does would otherwise hold the connection silent for
    /// ever, so past `CONT_HORIZON_MS` the mirror is abandoned and the
    /// connection carries on unmirrored.
    pub cont_horizon_since_ms: u64,
    /// The mirror was abandoned and the abort has not yet left `cont_out`.
    pub cont_abandon_pending: bool,
    /// Inbound 1-RTT packet numbers whose receipt is mirrored but not yet
    /// confirmed, with the delta each rides on and when it arrived
    /// (`dev_millis`, so its acknowledgement reports the hold as its
    /// delay). Under the strict profile a number is not acknowledged to the
    /// peer until the standby has confirmed it, so the acknowledgement shown
    /// to the peer never runs ahead of what a takeover could honour.
    pub cont_recv_hold: [(u64, u32, u64); CONT_RECV_HOLD],
    pub cont_recv_hold_len: u8,
}

/// Inbound packets the strict receive horizon may hold at once. A burst
/// beyond this is not a loss: the mirror is abandoned, which the
/// coordinator learns of, rather than the horizon silently dropping a
/// number.
pub const CONT_RECV_HOLD: usize = 16;

/// How long a strict horizon may stay unconfirmed before the mirror is
/// abandoned, in wall-clock milliseconds — `tls`'s budget. A mirror link
/// between hosts that reconnects (the remote channel resumes a session in
/// well under this) holds the pair; a step count would make the budget a
/// function of how fast the scheduler runs, which a reconnect does not
/// track.
pub const CONT_HORIZON_MS: u64 = 2000;

/// The `max_ack_delay` an endpoint with a continuity channel advertises
/// (RFC 9000 §18.2). A connection it later runs under the crash-continuous
/// profile withholds each acknowledgement until the standby holds the
/// packet's receipt, and past `CONT_HORIZON_MS` abandons the mirror and
/// lets it go; the default 25 ms on top covers the steps between the hold
/// starting, the horizon being checked and the acknowledgement being sent.
pub const CONT_MAX_ACK_DELAY_MS: u64 = CONT_HORIZON_MS + DEFAULT_MAX_ACK_DELAY_MS as u64;

impl Default for QuicConnection {
    fn default() -> Self {
        Self::new()
    }
}

impl QuicConnection {
    /// The idle timeout in force now, in milliseconds; 0 is none. It is the
    /// negotiated one (`idle_timeout_ms`) raised to at least three times
    /// the current Probe Timeout (RFC 9000 §10.1), so a peer advertising a
    /// timeout shorter than the path's round trip cannot end the
    /// connection before a probe has had the time to be answered. Read at
    /// each check: the floor follows the RTT estimate.
    pub fn idle_timeout_in_force(&self) -> u64 {
        if self.idle_timeout_ms == 0 {
            return 0;
        }
        self.idle_timeout_ms.max(3 * u64::from(self.pto_app()))
    }

    /// Whether a stream holds something acknowledged that is not yet in
    /// order (`RecvHalf::ahead`).
    pub fn holds_ahead(&self) -> bool {
        self.bidi_streams
            .iter()
            .any(|st| st.allocated && st.recv.ahead())
            || self
                .uni_streams
                .iter()
                .any(|st| st.allocated && st.recv.ahead())
    }

    /// Whether something here has no place in a checkpoint and only the
    /// peer's next packets settle it: stream bytes past a gap, or a path not
    /// yet proven.
    pub fn unsettled(&self) -> bool {
        self.holds_ahead() || self.path_validating || self.old_path_validating
    }

    /// Stream bytes the application wrote that have not been sent, and
    /// those received that it has not been given, over every stream. Sent
    /// bytes not yet acknowledged are neither: a checkpoint carries them,
    /// and the successor sends them again.
    pub fn stream_bytes_waiting(&self) -> (u32, u32) {
        let unsent = |end: u64, sent: u64| end.saturating_sub(sent) as u32;
        let mut out = unsent(self.stream_send.end(), self.stream_send.sent);
        let mut undelivered = self.stream_recv_buf_len as u32;
        for st in self.bidi_streams.iter().filter(|st| st.allocated) {
            out += unsent(st.send.end(), st.send.sent);
            undelivered += (st.recv.len + st.recv.held.bytes()) as u32;
        }
        for st in self.uni_streams.iter().filter(|st| st.allocated) {
            out += unsent(st.send.end(), st.send.sent);
            undelivered += (st.recv.len + st.recv.held.bytes()) as u32;
        }
        (out, undelivered)
    }

    /// Every stream byte held here, either way: what a checkpoint carries.
    pub fn stream_bytes_held(&self) -> usize {
        let bidi = self.bidi_streams.iter().filter(|st| st.allocated);
        let uni = self.uni_streams.iter().filter(|st| st.allocated);
        self.stream_send.len
            + self.stream_recv_buf_len
            + bidi.map(|st| st.send.len + st.recv.len).sum::<usize>()
            + uni.map(|st| st.send.len + st.recv.len).sum::<usize>()
    }

    /// Which of a STREAM frame's bytes this connection takes.
    pub fn intake(&self) -> Intake {
        if self.cont_quiesce != Quiesce::No {
            Intake::Gaps
        } else if self.cont_profile != 0 || self.cont_mirror {
            Intake::InOrder
        } else {
            Intake::Any
        }
    }

    /// Whether 1-RTT packet `pn` is not to be processed: one the tracker
    /// discards, or one whose acknowledgement waits for the standby.
    pub fn discards_one_rtt(&self, pn: u64) -> bool {
        let held = usize::from(self.cont_recv_hold_len);
        self.one_rtt.ack_tracker.discards(pn)
            || self
                .cont_recv_hold
                .iter()
                .take(held)
                .any(|&(held, _, _)| held == pn)
    }

    /// The ack delay a peer's ACK frame reports, in milliseconds, as an RTT
    /// sample subtracts it (RFC 9002 §5.3): `ack_delay << ack_delay_exponent`
    /// microseconds in the application-data space, clamped to the peer's
    /// `max_ack_delay` once the handshake is confirmed; 0 in Initial and
    /// Handshake.
    pub fn peer_ack_delay_ms(&self, level: EncLevel, encoded: u64) -> u32 {
        if !matches!(level, EncLevel::OneRtt) {
            return 0;
        }
        // An exponent is at most 20, so the shift loses nothing below 2^44
        // and saturates above it.
        let us = if encoded >= 1 << 44 {
            u64::MAX
        } else {
            encoded << self.peer_ack_delay_exponent
        };
        let ms = (us / 1000).min(u64::from(u32::MAX)) as u32;
        if self.handshake_confirmed {
            ms.min(self.peer_max_ack_delay_ms)
        } else {
            ms
        }
    }

    /// The application-data space's Probe Timeout, the peer's
    /// `max_ack_delay` included (RFC 9002 §6.2.1).
    pub fn pto_app(&self) -> u32 {
        self.rtt.pto(self.peer_max_ack_delay_ms)
    }

    /// Owe again every STREAM and CRYPTO range `frames` carried (RFC 9000
    /// §13.3). A range whose slot holds another stream by this time is
    /// dropped with the stream it belonged to.
    fn owe_chunks(&mut self, frames: &SentFrames) {
        for c in &frames.chunks {
            let len = usize::from(c.len);
            match c.stream {
                CHUNK_NONE => {}
                CHUNK_MAIN => self.stream_send.on_lost(c.off, len, c.fin),
                CHUNK_CRYPTO => self.crypto_send[2].on_lost(c.off, len, false),
                k if k < CHUNK_UNI => {
                    let st = &mut self.bidi_streams[(k - CHUNK_BIDI) as usize];
                    if st.allocated && st.stream_id == c.stream_id {
                        st.send.on_lost(c.off, len, c.fin);
                    }
                }
                k => {
                    let st = &mut self.uni_streams[(k - CHUNK_UNI) as usize];
                    if st.allocated && st.stream_id == c.stream_id {
                        st.send.on_lost(c.off, len, c.fin);
                    }
                }
            }
        }
    }

    /// Whether a packet not yet acknowledged carries the control frame
    /// `ctrl`.
    fn ctrl_in_flight(&self, ctrl: u128) -> bool {
        self.one_rtt
            .sent_packets
            .iter()
            .zip(&self.one_rtt_frames)
            .any(|(p, frames)| p.live && frames.ctrl & ctrl != 0)
    }

    /// Whether the client may be without HANDSHAKE_DONE: it waits to be
    /// sent, or a packet not yet acknowledged carries it.
    pub fn owes_handshake_done(&self) -> bool {
        self.pending_handshake_done || self.ctrl_in_flight(CTRL_HANDSHAKE_DONE)
    }

    /// Whether the peer may be without the spare connection ID it was
    /// issued, likewise.
    pub fn owes_new_connection_id(&self) -> bool {
        self.alt_cid_len > 0 && (self.new_cid_tx_pending || self.ctrl_in_flight(CTRL_NEW_CID))
    }

    /// A tracked 1-RTT packet was declared lost: owe again every STREAM
    /// range and control frame it carried (RFC 9000 §13.3).
    pub fn on_one_rtt_lost(&mut self, slot: usize) {
        let frames = self.one_rtt_frames[slot];
        self.one_rtt_frames[slot] = SentFrames::empty();
        self.owe_chunks(&frames);
        self.requeue_ctrl(frames.ctrl);
        let mut r = 0;
        while r < frames.retired_n as usize {
            self.queue_retire(frames.retired[r]);
            r += 1;
        }
    }

    /// A tracked 1-RTT packet was acknowledged. Called after
    /// [`Self::on_one_rtt_lost`] for the packets the same ACK frame shows
    /// lost: a range both carried has arrived, and is not owed.
    pub fn on_one_rtt_acked(&mut self, slot: usize) {
        let frames = self.one_rtt_frames[slot];
        self.one_rtt_frames[slot] = SentFrames::empty();
        let mut i = 0;
        while i < CHUNKS_PER_PACKET {
            let c = frames.chunks[i];
            i += 1;
            let len = usize::from(c.len);
            match c.stream {
                CHUNK_NONE => {}
                CHUNK_CRYPTO => self.crypto_send[2].on_acked(c.off, len, false),
                CHUNK_MAIN => self.stream_send.on_acked(c.off, len, c.fin),
                k if k < CHUNK_UNI => {
                    let st = &mut self.bidi_streams[(k - CHUNK_BIDI) as usize];
                    if st.allocated && st.stream_id == c.stream_id {
                        st.send.on_acked(c.off, len, c.fin);
                    }
                }
                k => {
                    let st = &mut self.uni_streams[(k - CHUNK_UNI) as usize];
                    if st.allocated && st.stream_id == c.stream_id {
                        st.send.on_acked(c.off, len, c.fin);
                    }
                }
            }
        }
        let mut k = 0;
        while k < MAX_BIDI_STREAMS {
            if frames.ctrl & (1u128 << (CTRL_BIDI_RESET + k as u32)) != 0 {
                let a = &mut self.bidi_streams[k].abort;
                a.reset_acked = a.reset_emitted;
            }
            k += 1;
        }
        let mut k = 0;
        while k < MAX_UNI_STREAMS {
            if frames.ctrl & (1u128 << (CTRL_UNI_RESET + k as u32)) != 0 {
                let a = &mut self.uni_streams[k].abort;
                a.reset_acked = a.reset_emitted;
            }
            k += 1;
        }
    }

    /// Queue again every control frame named in `ctrl`, carrying its
    /// current value. A per-stream frame is requeued only while its slot
    /// still holds the stream it was sent for: a reused slot starts with
    /// fresh abort state, so `*_emitted` is the test.
    fn requeue_ctrl(&mut self, ctrl: u128) {
        let bit = |b: u32| ctrl & (1u128 << b) != 0;
        if ctrl & CTRL_HANDSHAKE_DONE != 0 {
            self.pending_handshake_done = true;
        }
        if ctrl & CTRL_MAX_STREAMS_BIDI != 0 {
            self.max_streams_tx_pending = true;
        }
        if ctrl & CTRL_MAX_STREAMS_UNI != 0 {
            self.max_streams_uni_tx_pending = true;
        }
        if ctrl & CTRL_MAX_DATA != 0 {
            self.max_data_tx_pending = true;
        }
        // A BLOCKED frame is sent again only while the limit it reported
        // still stands (RFC 9000 §13.3).
        if ctrl & CTRL_DATA_BLOCKED != 0 && self.send_max_data == self.data_blocked_at {
            self.data_blocked_pending = true;
        }
        if ctrl & CTRL_STREAMS_BLOCKED_BIDI != 0
            && self.peer_max_streams_bidi == self.streams_blocked_bidi_at
        {
            self.streams_blocked_bidi_pending = true;
        }
        if ctrl & CTRL_STREAMS_BLOCKED_UNI != 0
            && self.peer_max_streams_uni == self.streams_blocked_uni_at
        {
            self.streams_blocked_uni_pending = true;
        }
        if ctrl & CTRL_NEW_CID != 0 && self.alt_cid_len > 0 {
            self.new_cid_tx_pending = true;
        }

        let mut k = 0;
        while k < MAX_BIDI_STREAMS {
            let st = &mut self.bidi_streams[k];
            if st.allocated {
                if bit(CTRL_BIDI_RESET + k as u32) && st.abort.reset_emitted {
                    st.abort.reset_emitted = false;
                    st.abort.reset_pending = true;
                }
                if bit(CTRL_BIDI_STOP + k as u32) && st.abort.stop_emitted {
                    st.abort.stop_emitted = false;
                    st.abort.stop_pending = true;
                }
                if bit(CTRL_BIDI_MSD + k as u32) {
                    st.flow.recv_max_data_tx_pending = true;
                }
                if bit(CTRL_BIDI_BLOCKED + k as u32) && st.flow.send_max_data == st.flow.blocked_at
                {
                    st.flow.send_blocked_pending = true;
                }
            }
            k += 1;
        }
        let mut k = 0;
        while k < MAX_UNI_STREAMS {
            let st = &mut self.uni_streams[k];
            if st.allocated {
                if bit(CTRL_UNI_RESET + k as u32) && st.abort.reset_emitted {
                    st.abort.reset_emitted = false;
                    st.abort.reset_pending = true;
                }
                if bit(CTRL_UNI_STOP + k as u32) && st.abort.stop_emitted {
                    st.abort.stop_emitted = false;
                    st.abort.stop_pending = true;
                }
                if bit(CTRL_UNI_MSD + k as u32) {
                    st.flow.recv_max_data_tx_pending = true;
                }
                if bit(CTRL_UNI_BLOCKED + k as u32) && st.flow.send_max_data == st.flow.blocked_at {
                    st.flow.send_blocked_pending = true;
                }
            }
            k += 1;
        }
    }

    /// Drop every byte the peer has acknowledged from each send buffer. A
    /// stream's acknowledged prefix ends at the lowest offset still owed or
    /// carried by a live packet.
    pub fn release_acked_streams(&mut self) {
        let lowest_live = |conn: &QuicConnection, stream: u8, id: u64| -> Option<u64> {
            let mut low: Option<u64> = None;
            let mut p = 0;
            while p < SENT_PACKET_RING {
                if conn.one_rtt.sent_packets[p].live {
                    let mut i = 0;
                    while i < CHUNKS_PER_PACKET {
                        let c = conn.one_rtt_frames[p].chunks[i];
                        if c.stream == stream && c.stream_id == id && c.len > 0 {
                            low = Some(low.map_or(c.off, |l: u64| l.min(c.off)));
                        }
                        i += 1;
                    }
                }
                p += 1;
            }
            low
        };
        let prefix = |owed: u64, live: Option<u64>| live.map_or(owed, |l| l.min(owed));
        let main = prefix(
            self.stream_send.owed_from(),
            lowest_live(self, CHUNK_MAIN, 0),
        );
        self.stream_send.release_to(main);
        let crypto = prefix(
            self.crypto_send[2].owed_from(),
            lowest_live(self, CHUNK_CRYPTO, 0),
        );
        self.crypto_send[2].release_to(crypto);
        let mut k = 0;
        while k < MAX_BIDI_STREAMS {
            if self.bidi_streams[k].allocated {
                let id = self.bidi_streams[k].stream_id;
                let low = lowest_live(self, CHUNK_BIDI + k as u8, id);
                let acked = prefix(self.bidi_streams[k].send.owed_from(), low);
                self.bidi_streams[k].send.release_to(acked);
            }
            k += 1;
        }
        let mut k = 0;
        while k < MAX_UNI_STREAMS {
            if self.uni_streams[k].allocated {
                let id = self.uni_streams[k].stream_id;
                let low = lowest_live(self, CHUNK_UNI + k as u8, id);
                let acked = prefix(self.uni_streams[k].send.owed_from(), low);
                self.uni_streams[k].send.release_to(acked);
            }
            k += 1;
        }
    }

    /// Whether packets can be sent and received in `level`'s space.
    pub fn space_usable(&self, level: EncLevel) -> bool {
        let space = match level {
            EncLevel::Initial => &self.initial,
            EncLevel::Handshake => &self.handshake,
            EncLevel::OneRtt => &self.one_rtt,
        };
        space.keys_set && !space.discarded
    }

    /// An Initial or Handshake packet was declared lost: its CRYPTO range
    /// is owed again.
    pub fn on_hs_lost(&mut self, level: EncLevel, slot: usize) {
        let i = space_index(level);
        let c = self.hs_crypto_frames[i][slot];
        self.hs_crypto_frames[i][slot] = CryptoChunk::empty();
        if c.len > 0 {
            self.crypto_send[i].on_lost(c.off, c.len as usize, false);
        }
    }

    /// An Initial or Handshake packet was acknowledged: its CRYPTO range is
    /// not owed, whatever became of another packet that carried it.
    pub fn on_hs_acked(&mut self, level: EncLevel, slot: usize) {
        let i = space_index(level);
        let c = self.hs_crypto_frames[i][slot];
        self.hs_crypto_frames[i][slot] = CryptoChunk::empty();
        self.crypto_send[i].on_acked(c.off, usize::from(c.len), false);
    }

    /// Drop the CRYPTO bytes of an Initial or Handshake space that the peer
    /// has acknowledged: everything below the lowest range still owed or in
    /// a live packet.
    pub fn release_hs_crypto(&mut self, level: EncLevel) {
        let i = space_index(level);
        let space = match level {
            EncLevel::Initial => &self.initial,
            _ => &self.handshake,
        };
        let mut acked = self.crypto_send[i].owed_from();
        let mut p = 0;
        while p < SENT_PACKET_RING {
            let c = self.hs_crypto_frames[i][p];
            if space.sent_packets[p].live && c.len > 0 {
                acked = acked.min(c.off);
            }
            p += 1;
        }
        self.crypto_send[i].release_to(acked);
    }

    /// Discard a space's keys (RFC 9001 §4.9): its packets in flight no
    /// longer count toward congestion control (RFC 9002 §6.4), nothing more
    /// is sent in it, and what it still held is dropped.
    pub fn discard_space(&mut self, level: EncLevel) {
        let space = match level {
            EncLevel::Initial => &mut self.initial,
            EncLevel::Handshake => &mut self.handshake,
            EncLevel::OneRtt => return,
        };
        if space.discarded {
            return;
        }
        let mut in_flight = 0u64;
        let mut p = 0;
        while p < SENT_PACKET_RING {
            if space.sent_packets[p].live && space.sent_packets[p].in_flight {
                in_flight += space.sent_packets[p].bytes as u64;
            }
            space.clear_sent(p);
            p += 1;
        }
        space.discarded = true;
        space.ack_pending = false;
        space.last_emitted_len = 0;
        space.last_emitted_ms = 0;
        space.reassembler.reset();
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(in_flight);
        let i = space_index(level);
        self.crypto_send[i] = SendHalf::empty();
        self.hs_crypto_frames[i] = [CryptoChunk::empty(); SENT_PACKET_RING];
        self.hs_ping_pending[i] = false;
        self.hs_probes[i] = 0;
    }

    /// Anti-amplification allowance toward `dest` (RFC 9000 §8, §9.3.1):
    /// unbounded for a validated address, and three times what an
    /// unvalidated `peer` has sent, less what has gone to it.
    pub fn amp_allowance(&self, dest: &PeerAddr) -> u64 {
        if self.peer_validated || !self.peer.matches(&dest.ip, dest.port) {
            u64::MAX
        } else {
            self.amp_rx.saturating_mul(3).saturating_sub(self.amp_tx)
        }
    }

    /// Count a datagram sent to `dest` against its allowance.
    pub fn amp_charge(&mut self, dest: &PeerAddr, len: usize) {
        if !self.peer_validated && self.peer.matches(&dest.ip, dest.port) {
            self.amp_tx = self.amp_tx.saturating_add(len as u64);
        }
    }

    /// Owe the peer a RETIRE_CONNECTION_ID for its ID `seq`.
    pub fn queue_retire(&mut self, seq: u64) {
        let n = self.retire_len as usize;
        if self.retire_queue[..n].contains(&seq) {
            return;
        }
        // RETIRE_QUEUE bounds how many can be owed at once; see there.
        if n < RETIRE_QUEUE {
            self.retire_queue[n] = seq;
            self.retire_len += 1;
        }
    }

    /// A retirement is owed.
    pub fn retire_tx_pending(&self) -> bool {
        self.retire_len > 0
    }

    /// End the connection with transport error `code` (RFC 9000 §20.1).
    pub fn fail(&mut self, code: u64) {
        self.close_error = code;
        self.close_app = false;
        self.phase = ConnPhase::Errored;
    }

    /// End the connection as its application asked, with the application's
    /// own `code` (RFC 9000 §10.2).
    pub fn close_for_app(&mut self, code: u64) {
        self.close_error = code;
        self.close_app = true;
        self.close_flush_by_ms = 0;
        self.app_held = false;
        self.phase = ConnPhase::Errored;
    }

    /// Whether `tail`, the last 16 bytes of a datagram that did not
    /// decrypt, is a stateless reset token the peer gave this connection
    /// (RFC 9000 §10.3.1): the one in its transport parameters, or the one
    /// carried by its NEW_CONNECTION_ID.
    pub fn is_peer_reset_token(&self, tail: &[u8]) -> bool {
        if tail.len() != 16 {
            return false;
        }
        let mut tp_eq = self.peer_reset_token_set;
        let mut spare_eq = self.spare_peer_cid_len > 0;
        let mut i = 0;
        while i < 16 {
            tp_eq &= self.peer_reset_token[i] == tail[i];
            spare_eq &= self.spare_peer_reset_token[i] == tail[i];
            i += 1;
        }
        tp_eq || spare_eq
    }

    /// Move our sending onto the peer's spare connection ID, keeping the
    /// current one for the previous path until its validation ends. With
    /// no spare, nothing can be sent on the new path until the peer
    /// issues one (RFC 9000 §9.3, §9.5).
    pub fn rotate_peer_cid(&mut self) {
        if self.spare_peer_cid_len == 0 {
            self.peer_cid_starved = true;
            return;
        }
        self.old_path_cid = self.peer_cid;
        self.old_path_cid_len = self.peer_cid_len;
        self.old_path_cid_seq = self.peer_cid_seq;
        self.old_path_cid_retire = true;
        self.peer_cid = self.spare_peer_cid;
        self.peer_cid_len = self.spare_peer_cid_len;
        self.peer_cid_seq = self.spare_peer_cid_seq;
        self.spare_peer_cid_len = 0;
        self.peer_cid_starved = false;
    }

    /// The previous path's validation is over, answered or not: stop
    /// probing it and retire the connection ID it used, if it has one of
    /// its own.
    pub fn finish_old_path(&mut self) {
        self.old_path_validating = false;
        self.old_path_challenge_tx_pending = false;
        if self.old_path_cid_retire {
            self.old_path_cid_retire = false;
            self.queue_retire(self.old_path_cid_seq);
        }
    }

    /// A 1-RTT probe timeout (RFC 9002 §6.2.4): owe again what every packet
    /// still in flight carried, so the probe brings data the peer may be
    /// missing and none that it has acknowledged.
    pub fn requeue_for_probe(&mut self) {
        let mut p = 0;
        while p < SENT_PACKET_RING {
            if self.one_rtt.sent_packets[p].live {
                let frames = self.one_rtt_frames[p];
                self.owe_chunks(&frames);
                self.requeue_ctrl(frames.ctrl);
            }
            p += 1;
        }
    }

    pub const fn new() -> Self {
        Self {
            phase: ConnPhase::Idle,
            is_server: false,
            peer: PeerAddr::unset(),
            rtt: RttSample::new(),
            our_cid: [0; MAX_CID_LEN],
            our_cid_len: 0,
            peer_cid: [0; MAX_CID_LEN],
            peer_cid_len: 0,
            original_dcid: [0; MAX_CID_LEN],
            original_dcid_len: 0,
            driver: HandshakeDriver::empty(),
            cv_job: SignJob::empty(),
            cv_digest: [0; 32],
            initial: PnSpace::new(),
            handshake: PnSpace::new(),
            one_rtt: PnSpace::new(),
            inbound: [0; QUIC_DGRAM_MAX],
            inbound_len: 0,
            inbound_off: 0,
            pending_handshake_done: false,
            handshake_confirmed: false,
            stream_send: SendHalf::empty(),
            crypto_send: [SendHalf::empty(); 3],
            hs_crypto_frames: [[CryptoChunk::empty(); SENT_PACKET_RING]; 2],
            hs_ping_pending: [false; 2],
            hs_probes: [0; 2],
            stream_recv_off: 0,
            stream_recv_fin: false,
            stream_recv_buf: [0; 1500],
            stream_recv_buf_len: 0,
            test_sent: false,
            used_retry: false,
            rx_authenticated: false,
            rx_duplicates: 0,
            retry_source_cid: [0; MAX_CID_LEN],
            retry_source_cid_len: 0,
            retry_token: [0; MAX_RETRY_TOKEN_LEN],
            retry_token_len: 0,
            bytes_in_flight: 0,
            congestion_window: INITIAL_WINDOW,
            ssthresh: u64::MAX,
            recovery_start_time: 0,
            acked_sent_ms: 0,
            largest_acked_one_rtt: 0,
            largest_acked_one_rtt_seen: false,
            psk: [0; 48],
            psk_len: 0,
            psk_identity: [0; MAX_TICKET_LEN],
            psk_identity_len: 0,
            psk_selected: false,
            session_ticket_handled: false,
            uni_streams: [UniStream::empty(); MAX_UNI_STREAMS],
            bidi_streams: [BidiStream::empty(); MAX_BIDI_STREAMS],
            next_uni_idx: 0,
            next_bidi_idx: 0,
            next_app_handle: 1,
            tx_cursor_bidi: 0,
            tx_cursor_uni: 0,
            last_activity_ms: 0,
            eliciting_since_rx: false,
            // Default to our advertised TP value (30s); refined on
            // EncryptedExtensions parse for the smaller of the two TPs.
            idle_timeout_ms: 30_000,
            idle_first_deadline_ms: 0,
            idle_carried_ms: 0,
            peer_max_ack_delay_ms: DEFAULT_MAX_ACK_DELAY_MS,
            peer_ack_delay_exponent: DEFAULT_ACK_DELAY_EXPONENT,
            trace_id: [0; 16],
            span_id: [0; 8],
            sampled_flags: 0,
            span_start_us: 0,
            alpn_selected: [0; MAX_ALPN],
            alpn_selected_len: 0,
            peer_max_datagram_frame_size: 0,
            dgram_tx: DatagramQueue::empty(),
            dgram_used_ms: 0,
            stream_turn_ms: 0,
            dgram_rx: [0; QUIC_DGRAM_MAX],
            dgram_rx_len: 0,
            send_dgram_max: SEND_DATAGRAM_MAX as u16,
            peer_phase_acked: true,
            phase_first_recv_pn: u64::MAX,
            aead_failures: 0,
            recv_high_total: 0,
            peer_reset_token: [0; 16],
            peer_reset_token_set: false,
            close_sent: false,
            close_received: false,
            close_at_ms: 0,
            close_resend_ms: 0,
            close_code: 0,
            close_app: false,
            close_blocked: false,
            close_flush_by_ms: 0,
            session_gen: 0,
            app_sent: 0,
            credit_told: 0,
            credit_sent: false,
            app_held: false,
            app_held_type: 0,
            app_held_len: 0,
            app_held_since_ms: 0,
            app_stall_ms: 0,
            app_held_payload: [0; APP_HELD_MAX],
            path_validating: false,
            path_challenge_data: [0; 8],
            path_validate_ms: 0,
            cand_ip: [0; 16],
            cand_port: 0,
            path_challenge_tx_pending: false,
            path_challenge_tx_ms: 0,
            path_response_tx_pending: false,
            path_response_data: [0; 8],
            path_response_to_ip: [0; 16],
            path_response_to_port: 0,
            recv_ip: [0; 16],
            recv_port: 0,
            recv_len: 0,
            recv_dcid_seq: 0,
            rx_unaccepted: false,
            rx_eliciting: false,
            peer_dcid_seq: 0,
            peer_validated: true,
            last_valid_peer: PeerAddr::unset(),
            amp_rx: 0,
            amp_tx: 0,
            path_reset_rtt: false,
            path_first_pn: 0,
            challenge_expanded: false,
            challenge_refresh: false,
            old_path_validating: false,
            old_path_challenge_data: [0; 8],
            old_path: PeerAddr::unset(),
            old_path_challenge_tx_pending: false,
            old_path_cid: [0; MAX_CID_LEN],
            old_path_cid_len: 0,
            old_path_cid_seq: 0,
            old_path_cid_retire: false,
            path_response_rx_len: 0,
            peer_cid_seq: 0,
            spare_peer_cid: [0; MAX_CID_LEN],
            spare_peer_cid_len: 0,
            spare_peer_cid_seq: 0,
            spare_peer_reset_token: [0; 16],
            retire_queue: [0; RETIRE_QUEUE],
            retire_len: 0,
            peer_cid_starved: false,
            data_blocked_at: 0,
            streams_blocked_bidi_at: 0,
            streams_blocked_uni_at: 0,
            our_cid_seq: 0,
            next_cid_seq: 1,
            close_error: ERR_PROTOCOL_VIOLATION,
            pto_count: 0,
            pto_probes: 0,
            ping_pending: false,
            one_rtt_frames: [SentFrames::empty(); SENT_PACKET_RING],
            max_streams_bidi_granted: PEER_BIDI_CREDIT as u64,
            peer_bidi_finished: FinishedStreams::empty(),
            peer_uni_finished: FinishedStreams::empty(),
            max_streams_tx_pending: false,
            max_streams_uni_granted: PEER_UNI_CREDIT as u64,
            max_streams_uni_tx_pending: false,
            // Until the peer's transport parameters are parsed, assume it
            // advertises what we do. A peer that advertises less is
            // honoured the moment `apply_peer_stream_limits` runs, which
            // is before any application stream can be opened.
            peer_max_streams_bidi: 4,
            peer_max_streams_uni: 4,
            peer_stream_window_bidi_local: DEFAULT_PEER_STREAM_WINDOW,
            peer_stream_window_bidi_remote: DEFAULT_PEER_STREAM_WINDOW,
            peer_stream_window_uni: DEFAULT_PEER_STREAM_WINDOW,
            local_bidi_opened: 0,
            local_uni_opened: 0,
            streams_blocked_bidi_pending: false,
            streams_blocked_uni_pending: false,
            send_max_data: LOCAL_CONN_WINDOW,
            send_data_used: 0,
            data_blocked_pending: false,
            recv_max_data: LOCAL_CONN_WINDOW,
            recv_data_consumed: 0,
            recv_delivered: 0,
            max_data_tx_pending: false,
            framed_app_surface: false,
            session_opened_sent: false,
            session_closed_sent: false,
            peer_identity_sent: false,
            peer_facts: PeerFacts::NONE,
            anonymous_peer: false,
            alt_cid: [0; MAX_CID_LEN],
            alt_cid_len: 0,
            alt_cid_seq: 0,
            alt_cid_reset_token: [0; 16],
            alt_cid_issued: false,
            new_cid_tx_pending: false,
            send_pn_res: NonceReservation::new(),
            pn_res_durable: false,
            cont_flow_id: [0; CONT_FLOW_ID_BYTES],
            cont_epoch: 0,
            one_rtt_pkts_since_phase: 0,
            key_update_awaiting_ack: false,
            key_update_first_pn: 0,
            cont_profile: 0,
            cont_emission_held: false,
            cont_mirror: false,
            cont_ckpt_gen: 0,
            cont_export_gen: 0,
            cont_quiesce: Quiesce::No,
            cont_activated_owed: false,
            cont_last_digest: [0; 32],
            cont_held_delta: 0,
            cont_held_confirmed: false,
            cont_horizon_since_ms: 0,
            cont_abandon_pending: false,
            cont_recv_hold: [(0, 0, 0); CONT_RECV_HOLD],
            cont_recv_hold_len: 0,
            cont_delta_no: 0,
        }
    }

    /// Empty the slot. The next connection in it is another session: one
    /// whose id the application was told is never named again by that id
    /// until 255 others have used the slot.
    pub fn reset(&mut self) {
        self.cv_job.zeroise();
        let session_gen = self
            .session_gen
            .wrapping_add(u8::from(self.session_opened_sent));
        *self = Self::new();
        self.session_gen = session_gen;
    }

    /// Whether every byte, FIN and RESET_STREAM the application sent on this
    /// session has been acknowledged, a held write included, and every
    /// datagram it still holds has left.
    pub fn app_flushed(&self) -> bool {
        fn settled<const N: usize>(send: &SendHalf<N>, abort: &StreamAbort) -> bool {
            if abort.reset_pending || abort.reset_emitted {
                abort.reset_acked && !abort.reset_pending
            } else {
                !send.has_pending() && !send.unacked()
            }
        }
        let bidi = self
            .bidi_streams
            .iter()
            .all(|st| !st.allocated || settled(&st.send, &st.abort));
        let uni = self
            .uni_streams
            .iter()
            .all(|st| !st.allocated || !st.locally_initiated || settled(&st.send, &st.abort));
        !self.app_held && self.dgram_tx.is_empty() && bidi && uni
    }

    /// Bytes the application may still send before the peer's connection
    /// window stops it.
    pub fn send_window_left(&self) -> u64 {
        self.send_max_data.saturating_sub(self.send_data_used)
    }

    /// Give the connection window back `n` bytes of what was delivered to
    /// the application, or given up undelivered, and not yet credited. The
    /// count is of the whole connection, so an acknowledgement that comes
    /// after its stream has ended is credited like any other, and one for
    /// more than was delivered is not.
    pub fn credit_received(&mut self, n: u64) {
        let owed = self.recv_delivered.saturating_sub(self.recv_data_consumed);
        self.recv_data_consumed = self.recv_data_consumed.saturating_add(n.min(owed));
        // Advance by a whole window once half of one is consumed — one
        // frame per window rather than one per read.
        if self.recv_data_consumed + LOCAL_CONN_WINDOW / FLOW_UPDATE_DIVISOR >= self.recv_max_data {
            let limit = self.recv_data_consumed.saturating_add(LOCAL_CONN_WINDOW);
            if limit > self.recv_max_data {
                self.recv_max_data = limit;
                self.max_data_tx_pending = true;
            }
        }
    }

    /// The peer reset a stream with `n` of its bytes never delivered: they
    /// are the provider's to give back, since the application never had
    /// them to acknowledge.
    pub fn abandon_received(&mut self, n: u64) {
        self.recv_delivered = self.recv_delivered.saturating_add(n);
        self.credit_received(n);
    }

    /// The most data bytes a datagram to this peer carries, 0 when it takes
    /// none: what the smaller of the two frame limits leaves (RFC 9221 §3).
    pub fn max_datagram(&self) -> u16 {
        let frame = self
            .peer_max_datagram_frame_size
            .min(DATAGRAM_FRAME_MAX as u64) as u16;
        frame.saturating_sub(DATAGRAM_FRAME_HEADER as u16)
    }

    /// Whether this session keeps room in the congestion window for
    /// datagrams: its application gave one in the last `DATAGRAM_ROOM_MS`,
    /// or one still waits.
    pub fn keeps_datagram_room(&self, now_ms: u64) -> bool {
        self.dgram_used_ms != 0
            && (!self.dgram_tx.is_empty()
                || now_ms.saturating_sub(self.dgram_used_ms) < DATAGRAM_ROOM_MS)
    }

    /// Bytes of the packets in flight that carry stream data.
    pub fn stream_bytes_in_flight(&self) -> u64 {
        let mut bytes = 0u64;
        for (p, frames) in self.one_rtt.sent_packets.iter().zip(&self.one_rtt_frames) {
            if p.live && p.in_flight && frames.carries_stream() {
                bytes += u64::from(p.bytes);
            }
        }
        bytes
    }

    /// Whether stream data, or a stream's end, waits to be sent.
    pub fn stream_data_waits(&self) -> bool {
        (!self.framed_app_surface && self.stream_send.has_pending())
            || self
                .bidi_streams
                .iter()
                .any(|st| st.allocated && st.send.has_pending())
            || self
                .uni_streams
                .iter()
                .any(|st| st.allocated && st.locally_initiated && st.send.has_pending())
    }

    /// Whether another packet of stream data leaves datagrams their share
    /// of the congestion window, with `in_flight` bytes of such packets out
    /// (`stream_bytes_in_flight`). One packet may always be out, however
    /// small the window: what holds the next back is then a packet in
    /// flight, whose acknowledgement or loss timer wakes the sender.
    pub fn stream_share_left(&self, in_flight: u64) -> bool {
        in_flight == 0
            || in_flight.saturating_add(MAX_DATAGRAM_SIZE)
                <= self.congestion_window / STREAM_SHARE_DIVISOR
    }

    /// Whether stream data is due a packet that it fills first: its last
    /// turn is `STREAM_TURN_RTTS` round trips ago, or it never had one. What
    /// follows a datagram into its packet is no turn while more waits, for
    /// it may be a few bytes. The clock counts whole milliseconds, so the
    /// wait is never less than one.
    pub fn stream_turn_due(&self, now_ms: u64) -> bool {
        let wait = STREAM_TURN_RTTS * u64::from(self.rtt.smoothed_rtt);
        self.stream_turn_ms == 0 || now_ms.saturating_sub(self.stream_turn_ms) >= wait.max(1)
    }

    /// Whether an acknowledgement may grow the window. One that is not used
    /// is not grown (RFC 9002 §7.8): a loss reduces the window and not what
    /// is in flight, so it would not slow a sender whose window had grown
    /// far past its use (RFC 9438 §4.6). It is used when it is full, and
    /// when something waits: the window holds that back, or the datagrams'
    /// share of it does, which like pacing is no sign of a sender with
    /// nothing to say. What is past the packets a connection keeps track of
    /// is never used.
    pub fn window_may_grow(&self) -> bool {
        self.congestion_window < SENT_PACKET_RING as u64 * MAX_DATAGRAM_SIZE
            && (!self.cc_can_send(MAX_DATAGRAM_SIZE)
                || !self.dgram_tx.is_empty()
                || self.stream_data_waits())
    }

    /// Whether a packet sent at `sent_ms` was sent before the current
    /// recovery period began or as it did (RFC 9002 §B.5): its loss belongs
    /// to the loss that began the period, and its acknowledgement does not
    /// grow the window.
    pub fn in_recovery(&self, sent_ms: u64) -> bool {
        self.recovery_start_time != 0 && sent_ms <= self.recovery_start_time
    }

    /// Congestion control on an acknowledgement (RFC 9002 §B.5, RFC 9438
    /// §4.3) — apply on every fresh ACK that covers previously-unacked,
    /// ack-eliciting bytes.
    /// `acked_bytes` is how many leave flight; `growing_bytes`, how many of
    /// them were in packets sent since recovery began, which alone grow the
    /// window (§7.3.2).
    pub fn cc_on_ack(&mut self, acked_bytes: u64, growing_bytes: u64) {
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(acked_bytes);
        if growing_bytes == 0 {
            return;
        }
        if self.congestion_window < self.ssthresh {
            // Slow start (RFC 9002 §B.5): cwnd += acked_bytes.
            self.congestion_window = self.congestion_window.saturating_add(growing_bytes);
        } else {
            // Congestion avoidance: cwnd += step * acked / cwnd, a step for
            // each window's worth acknowledged.
            // `ssthresh` is 7/10 of the window the last loss found, which
            // tells how far the window has to go back. Where the minimum
            // cut the reduction short it grows by whole packets at once.
            // Here `ssthresh` is no more than the window.
            let regaining = self.ssthresh > MINIMUM_WINDOW
                && self.congestion_window * u64::from(LOSS_REDUCTION_NUMERATOR)
                    < self.ssthresh * u64::from(LOSS_REDUCTION_DENOMINATOR);
            let step = if regaining {
                REGAIN_STEP
            } else {
                MAX_DATAGRAM_SIZE as u32
            };
            // u32 division avoids `__aeabi_uldivmod`, which the PIC-only
            // crt on thumbv8m doesn't provide.
            let num = step.saturating_mul(growing_bytes.min(u32::MAX as u64) as u32);
            let denom = self.congestion_window.min(u32::MAX as u64).max(1) as u32;
            let inc = (num / denom).max(1) as u64;
            self.congestion_window = self.congestion_window.saturating_add(inc);
        }
    }

    /// Congestion control on loss (RFC 9002 §B.6, §B.8, RFC 9438 §4.6) —
    /// reduce cwnd to 7/10 and set ssthresh, once for all the losses of one
    /// flight. `latest_lost_ms` is when the newest of the lost packets was
    /// sent: at or before the start of the current recovery period, the
    /// window was reduced for them already. The period that begins here
    /// starts at `now_ms`.
    pub fn cc_on_loss(&mut self, lost_bytes: u64, latest_lost_ms: u64, now_ms: u64) {
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(lost_bytes);
        if self.in_recovery(latest_lost_ms) {
            return;
        }
        // 0 is no recovery yet.
        self.recovery_start_time = now_ms.max(1);
        // In u32, since the thumbv8m PIC-only crt doesn't provide u64
        // division. The product fits for a window of up to 613,566,756
        // bytes, and a larger one counts as that. What a connection has in
        // flight never comes near: `SENT_PACKET_RING` packets.
        let most = u32::MAX / LOSS_REDUCTION_NUMERATOR;
        let window = self.congestion_window.min(u64::from(most)) as u32;
        let left = window * LOSS_REDUCTION_NUMERATOR / LOSS_REDUCTION_DENOMINATOR;
        self.ssthresh = u64::from(left).max(MINIMUM_WINDOW);
        self.congestion_window = self.ssthresh;
    }

    /// Persistent congestion (RFC 9002 §7.6): when an acknowledgement shows
    /// that everything sent over a span of more than three probe timeouts
    /// was lost, the window falls to its minimum. `lost` and `acked` are the
    /// slots of `level`'s ring that acknowledgement settled; a slot keeps
    /// its packet's fields until it is used again.
    ///
    /// Only an acknowledgement asks. What the loss timer declares lost was
    /// sent within a round trip and an eighth of a packet already
    /// acknowledged, and that is no such span.
    pub fn cc_on_persistent_congestion(&mut self, level: EncLevel, lost: u64, acked: u64) {
        let space = match level {
            EncLevel::Initial => &self.initial,
            EncLevel::Handshake => &self.handshake,
            EncLevel::OneRtt => &self.one_rtt,
        };
        if self.rtt.first_ms == 0 {
            return;
        }
        // Sent since the first RTT sample, and since the newest packet of
        // any space acknowledged before (§7.6.2).
        let since = self.rtt.first_ms.max(self.acked_sent_ms);
        // The peer's delay counts whatever the space (§7.6.1).
        let span = 3 * u64::from(self.pto_app());
        // One run of lost packets after another, each ended by a packet
        // this acknowledgement names.
        let mut from = 0u64;
        loop {
            let mut end = u64::MAX;
            let mut first = u64::MAX;
            let mut last = 0u64;
            for (ix, p) in space.sent_packets.iter().enumerate() {
                if acked & (1 << ix) != 0 && p.pn >= from {
                    end = end.min(p.pn);
                }
            }
            for (ix, p) in space.sent_packets.iter().enumerate() {
                if lost & (1 << ix) != 0
                    && p.in_flight
                    && p.sent_ms > since
                    && (from..end).contains(&p.pn)
                {
                    first = first.min(p.sent_ms);
                    last = last.max(p.sent_ms);
                }
            }
            if last.saturating_sub(first) > span {
                self.congestion_window = MINIMUM_WINDOW;
                self.recovery_start_time = 0;
                return;
            }
            if end == u64::MAX {
                return;
            }
            from = end + 1;
        }
    }

    /// The peer has proven the address this connection moved to: congestion
    /// control starts anew there, and the round-trip estimate too for
    /// another host (RFC 9000 §9.4). What went to the old address counts
    /// toward neither from here; it is still repaired when it is lost.
    pub fn restart_path(&mut self) {
        self.congestion_window = INITIAL_WINDOW;
        self.ssthresh = u64::MAX;
        self.recovery_start_time = 0;
        let mut in_flight = 0u64;
        for p in &mut self.one_rtt.sent_packets {
            p.in_flight &= p.pn >= self.path_first_pn;
            if p.live && p.in_flight {
                in_flight += u64::from(p.bytes);
            }
        }
        self.bytes_in_flight = in_flight;
        if self.path_reset_rtt {
            self.rtt = RttSample::new();
        }
    }

    /// RFC 9002 §7 — congestion-controlled send permitted iff
    /// `bytes_in_flight + size <= cwnd`. Always allow at least one
    /// datagram so we don't deadlock if cwnd is zero (handshake
    /// re-tx).
    pub fn cc_can_send(&self, size: u64) -> bool {
        if size == 0 {
            return true;
        }
        // Permit a send when nothing is in flight (PTO probes,
        // handshake retransmits) so an empty cwnd doesn't deadlock.
        if self.bytes_in_flight == 0 {
            return true;
        }
        self.bytes_in_flight.saturating_add(size) <= self.congestion_window
    }

    /// Whether a 1-RTT packet-number value is available to emit next. A
    /// connection the directory has never granted refills its own block
    /// ahead of exhaustion, so the gate never blocks a healthy local
    /// sender; one the directory has ever granted (`pn_res_durable`) is
    /// never refilled here — `false` means its granted blocks are spent and
    /// emission stalls (`reservation_exhausted_stall`) until the directory
    /// grants another, rather than reuse or invent a number. Reservations
    /// are NOT reset on key update.
    pub fn one_rtt_pn_ok(&mut self) -> bool {
        if !self.pn_res_durable && self.send_pn_res.needs_refill(LOCAL_PN_REFILL_LOW) {
            // A self-granted block starts where the last one ended. The
            // reservation refuses anything lower, so this is the one start
            // it can accept; `next_send_pn` covers a counter advanced past
            // the block by a path that did not draw on it.
            let start = self.send_pn_res.high_water().max(self.one_rtt.next_send_pn);
            let _ = self
                .send_pn_res
                .grant(self.cont_epoch, start, LOCAL_PN_BLOCK);
        }
        self.send_pn_res.remaining() > 0 && !self.send_pn_res.is_voided()
    }

    /// Advance the reservation in lockstep with a 1-RTT packet that has
    /// been committed to the wire, so the reserved window always reflects
    /// how many more values may still emit.
    pub fn one_rtt_pn_commit(&mut self) {
        let _ = self.send_pn_res.next_value();
    }

    /// Install a durable reservation grant for the 1-RTT send space: a
    /// lower epoch is refused (stale), a higher epoch fences outstanding
    /// blocks, and the send counter resumes at or above the block start so
    /// no value is ever re-emitted. The first grant ends self-granting for
    /// good: what was left of the block the connection granted itself is
    /// given up first, since the directory's floor for the flow's next
    /// owner is the end of what the directory granted, and nothing else.
    pub fn install_pn_grant(
        &mut self,
        epoch: u32,
        start: u64,
        len: u64,
    ) -> Result<(), ReservationError> {
        if !self.pn_res_durable && !self.send_pn_res.is_voided() {
            let hw = self.send_pn_res.high_water().max(self.one_rtt.next_send_pn);
            let mut fresh = NonceReservation::resume(self.send_pn_res.epoch(), hw);
            fresh.grant(epoch, start, len)?;
            self.send_pn_res = fresh;
        } else {
            self.send_pn_res.grant(epoch, start, len)?;
        }
        self.pn_res_durable = true;
        if epoch > self.cont_epoch {
            self.cont_epoch = epoch;
        }
        if self.one_rtt.next_send_pn < start {
            self.one_rtt.next_send_pn = start;
        }
        Ok(())
    }
}

/// Pull a per-connection scratch buffer used to assemble outbound
/// payloads before AEAD seal. Sized to fit a server's first flight
/// (ServerHello + EE + Cert + CV + Finished) into one or two
/// datagrams.
pub const QUIC_OUT_SCRATCH: usize = 2048;

// ---------------------------------------------------------------------
// Extra stream helpers.
// ---------------------------------------------------------------------

/// Take the next opaque app handle for this connection.
///
/// Wraps back to 1 rather than to 0 — 0 means "unassigned" everywhere
/// else, and a wrapped handle colliding with that sentinel would make an
/// unassigned slot look addressable.
pub fn next_handle(conn: &mut QuicConnection) -> u32 {
    let h = conn.next_app_handle;
    // Wrap to 1, never 0: 0 is the "no handle" sentinel.
    conn.next_app_handle = conn.next_app_handle.checked_add(1).unwrap_or(1);
    h
}

pub fn uni_find(conn: &QuicConnection, stream_id: u64) -> Option<usize> {
    let mut i = 0;
    while i < MAX_UNI_STREAMS {
        if conn.uni_streams[i].allocated && conn.uni_streams[i].stream_id == stream_id {
            return Some(i);
        }
        i += 1;
    }
    None
}

pub fn uni_alloc(
    conn: &mut QuicConnection,
    stream_id: u64,
    locally_initiated: bool,
) -> Option<usize> {
    let mut i = 0;
    while i < MAX_UNI_STREAMS {
        if !conn.uni_streams[i].allocated {
            let handle = next_handle(conn);
            conn.uni_streams[i] = UniStream::empty();
            conn.uni_streams[i].stream_id = stream_id;
            conn.uni_streams[i].allocated = true;
            conn.uni_streams[i].locally_initiated = locally_initiated;
            conn.uni_streams[i].app.handle = handle;
            conn.uni_streams[i].flow.send_max_data = conn.peer_stream_window_uni;
            return Some(i);
        }
        i += 1;
    }
    None
}

pub fn bidi_find(conn: &QuicConnection, stream_id: u64) -> Option<usize> {
    let mut i = 0;
    while i < MAX_BIDI_STREAMS {
        if conn.bidi_streams[i].allocated && conn.bidi_streams[i].stream_id == stream_id {
            return Some(i);
        }
        i += 1;
    }
    None
}

pub fn bidi_alloc(
    conn: &mut QuicConnection,
    stream_id: u64,
    locally_initiated: bool,
) -> Option<usize> {
    let mut i = 0;
    while i < MAX_BIDI_STREAMS {
        if !conn.bidi_streams[i].allocated {
            let handle = next_handle(conn);
            let window = if locally_initiated {
                conn.peer_stream_window_bidi_remote
            } else {
                conn.peer_stream_window_bidi_local
            };
            conn.bidi_streams[i] = BidiStream::empty();
            conn.bidi_streams[i].stream_id = stream_id;
            conn.bidi_streams[i].allocated = true;
            conn.bidi_streams[i].locally_initiated = locally_initiated;
            conn.bidi_streams[i].app.handle = handle;
            conn.bidi_streams[i].flow.send_max_data = window;
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Find a stream by the opaque app handle the mux surface addresses it
/// by. Two pools, split by direction; nothing else.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum StreamLoc {
    Bidi(usize),
    Uni(usize),
}

pub fn locate_handle(conn: &QuicConnection, handle: u32) -> Option<StreamLoc> {
    if handle == 0 {
        return None;
    }
    let mut i = 0;
    while i < MAX_BIDI_STREAMS {
        if conn.bidi_streams[i].allocated && conn.bidi_streams[i].app.handle == handle {
            return Some(StreamLoc::Bidi(i));
        }
        i += 1;
    }
    let mut i = 0;
    while i < MAX_UNI_STREAMS {
        if conn.uni_streams[i].allocated && conn.uni_streams[i].app.handle == handle {
            return Some(StreamLoc::Uni(i));
        }
        i += 1;
    }
    None
}

/// Allocate the next server-initiated unidirectional stream id.
/// Server uni ids = 3, 7, 11, ...  (low 2 bits = 11).
pub fn next_server_uni_id(idx: u64) -> u64 {
    3 + idx * 4
}

/// Allocate the next client-initiated unidirectional stream id.
/// Client uni ids = 2, 6, 10, ... (low 2 bits = 10).
pub fn next_client_uni_id(idx: u64) -> u64 {
    2 + idx * 4
}

/// Allocate the next client-initiated bidirectional stream id.
/// Client bidi ids = 0, 4, 8, ...  (low 2 bits = 00).
pub fn next_client_bidi_id(idx: u64) -> u64 {
    idx * 4
}

/// Allocate the next server-initiated bidirectional stream id.
/// Server bidi ids = 1, 5, 9, ...  (low 2 bits = 01).
pub fn next_server_bidi_id(idx: u64) -> u64 {
    1 + idx * 4
}

/// Set up Initial-level keys for a freshly-allocated connection
/// using the client's DCID. Server-side: dcid = the DCID in the
/// client's first Initial packet (== our_cid from server's perspective
/// since the client populated DCID with what it picked for "us"). The
/// keys derived this way are byte-identical on both sides.
pub fn install_initial_keys(conn: &mut QuicConnection, dcid: &[u8]) {
    let (client_keys, server_keys) = derive_initial_keys(dcid);
    if conn.is_server {
        conn.initial.read_keys = client_keys;
        conn.initial.write_keys = server_keys;
    } else {
        conn.initial.read_keys = server_keys;
        conn.initial.write_keys = client_keys;
    }
    conn.initial.keys_set = true;
}

/// After TLS DeriveHandshakeKeys, install QUIC Handshake-level keys
/// derived from the TLS handshake-traffic secrets.
pub fn install_handshake_keys(conn: &mut QuicConnection) {
    if let Some(read_secret) = conn.driver.read_secret(EncLevel::Handshake, false) {
        conn.handshake.read_keys = secret_to_keys(read_secret);
    }
    if let Some(write_secret) = conn.driver.read_secret(EncLevel::Handshake, true) {
        conn.handshake.write_keys = secret_to_keys(write_secret);
    }
    conn.handshake.keys_set = true;
}

/// After TLS DeriveAppKeys, install QUIC 1-RTT keys derived from
/// the TLS application-traffic secrets. Also captures the secrets
/// for key update (RFC 9001 §6) and pre-derives the next-phase keys.
pub fn install_one_rtt_keys(conn: &mut QuicConnection) {
    let mut hl = 32usize;
    if let Some(read_secret) = conn.driver.read_secret(EncLevel::OneRtt, false) {
        conn.one_rtt.read_keys = secret_to_keys(read_secret);
        hl = read_secret.len();
        conn.one_rtt.read_secret[..hl].copy_from_slice(read_secret);
    }
    if let Some(write_secret) = conn.driver.read_secret(EncLevel::OneRtt, true) {
        conn.one_rtt.write_keys = secret_to_keys(write_secret);
        let n = write_secret.len();
        conn.one_rtt.write_secret[..n].copy_from_slice(write_secret);
    }
    conn.one_rtt.secret_len = hl as u8;
    conn.one_rtt.keys_set = true;
    conn.one_rtt.key_phase = 0;
    // Pre-derive next-phase secrets + keys so a phase flip is a swap.
    let mut nr = [0u8; 48];
    next_traffic_secret(&conn.one_rtt.read_secret[..hl], &mut nr[..hl]);
    let mut nw = [0u8; 48];
    next_traffic_secret(&conn.one_rtt.write_secret[..hl], &mut nw[..hl]);
    conn.one_rtt.next_read_secret[..hl].copy_from_slice(&nr[..hl]);
    conn.one_rtt.next_write_secret[..hl].copy_from_slice(&nw[..hl]);
    let prev_read_hp = conn.one_rtt.read_keys.hp;
    let prev_write_hp = conn.one_rtt.write_keys.hp;
    conn.one_rtt.next_read_keys = next_keys(&nr[..hl], prev_read_hp);
    conn.one_rtt.next_write_keys = next_keys(&nw[..hl], prev_write_hp);
    conn.one_rtt.next_keys_ready = true;
}

// ----------------------------------------------------------------------
// Transport parameters (RFC 9000 §18, RFC 9001 §8.2)
//
// Encoded as a sequence of (id_varint, len_varint, value) tuples.
// The `value` for connection-ID parameters is the raw CID bytes; for
// integer parameters it's a varint; for boolean parameters (e.g.
// `disable_active_migration`) it's empty.
//
// We emit the connection IDs RFC 9000 §18.2 mandates, our idle timeout and
// `max_ack_delay`, and the flow-control and stream limits our fixed pools
// hold. The peer's are validated by `validate_transport_params`, and the
// ones this transport uses latched by `apply_peer_transport_limits`.
// ----------------------------------------------------------------------

pub const TP_ORIGINAL_DESTINATION_CID: u64 = 0x00;
pub const TP_MAX_IDLE_TIMEOUT: u64 = 0x01;
pub const TP_STATELESS_RESET_TOKEN: u64 = 0x02;
pub const TP_MAX_UDP_PAYLOAD_SIZE: u64 = 0x03;
pub const TP_INITIAL_MAX_DATA: u64 = 0x04;
pub const TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL: u64 = 0x05;
pub const TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE: u64 = 0x06;
pub const TP_INITIAL_MAX_STREAM_DATA_UNI: u64 = 0x07;
pub const TP_INITIAL_MAX_STREAMS_BIDI: u64 = 0x08;
pub const TP_INITIAL_MAX_STREAMS_UNI: u64 = 0x09;
pub const TP_ACK_DELAY_EXPONENT: u64 = 0x0a;
pub const TP_MAX_ACK_DELAY: u64 = 0x0b;
pub const TP_DISABLE_ACTIVE_MIGRATION: u64 = 0x0c;
pub const TP_PREFERRED_ADDRESS: u64 = 0x0d;
pub const TP_ACTIVE_CONNECTION_ID_LIMIT: u64 = 0x0e;
pub const TP_INITIAL_SOURCE_CID: u64 = 0x0f;
pub const TP_RETRY_SOURCE_CID: u64 = 0x10;
/// RFC 9221 §3 — `max_datagram_frame_size`. Advertising a non-zero
/// value signals the peer it MAY send DATAGRAM frames up to that size.
/// We advertise `DATAGRAM_FRAME_MAX`.
pub const TP_MAX_DATAGRAM_FRAME_SIZE: u64 = 0x20;

/// `max_ack_delay` when the peer does not send one (RFC 9000 §18.2).
pub const DEFAULT_MAX_ACK_DELAY_MS: u32 = 25;
/// `max_ack_delay` values at or above this are invalid (RFC 9000 §18.2).
pub const MAX_ACK_DELAY_LIMIT: u64 = 1 << 14;
/// `ack_delay_exponent` values above this are invalid (RFC 9000 §18.2).
pub const ACK_DELAY_EXPONENT_MAX: u64 = 20;
/// `ack_delay_exponent` when an endpoint sends none (RFC 9000 §18.2). This
/// endpoint advertises none, so its own ACK frames use it.
pub const DEFAULT_ACK_DELAY_EXPONENT: u8 = 3;

/// Maximum encoded transport parameters length we ever emit.
pub const TP_BUF_LEN: usize = 256;

/// Append a varint-id + varint-len + bytes-value tuple.
unsafe fn tp_put_bytes(out: &mut [u8], pos: &mut usize, id: u64, value: &[u8]) {
    let n = varint_encode(out.as_mut_ptr().add(*pos), out.len() - *pos, id);
    *pos += n;
    let n = varint_encode(
        out.as_mut_ptr().add(*pos),
        out.len() - *pos,
        value.len() as u64,
    );
    *pos += n;
    if !value.is_empty() {
        core::ptr::copy_nonoverlapping(value.as_ptr(), out.as_mut_ptr().add(*pos), value.len());
        *pos += value.len();
    }
}

/// Append a varint-id + varint-encoded integer value.
unsafe fn tp_put_int(out: &mut [u8], pos: &mut usize, id: u64, value: u64) {
    let n = varint_encode(out.as_mut_ptr().add(*pos), out.len() - *pos, id);
    *pos += n;
    let v_size = varint_size(value);
    let n = varint_encode(out.as_mut_ptr().add(*pos), out.len() - *pos, v_size as u64);
    *pos += n;
    let n = varint_encode(out.as_mut_ptr().add(*pos), out.len() - *pos, value);
    *pos += n;
}

/// Build a minimal client-side transport_parameters payload. RFC 9000
/// §18.2 mandates `initial_source_connection_id`. We also advertise
/// flow-control / stream-limit ceilings so the peer can use them
/// before we add explicit MAX_DATA / MAX_STREAMS frames.
///
/// # Safety
/// The encoder writes without bounds checks of its own: `out` must hold
/// the whole encoding. [`TP_BUF_LEN`] bytes suffices for a `scid` of at
/// most 20 bytes (RFC 9000's connection-ID maximum).
pub unsafe fn build_transport_params_client(
    scid: &[u8],
    disable_migration: bool,
    idle_ms: u64,
    max_ack_delay_ms: u64,
    out: &mut [u8],
) -> usize {
    let mut pos = 0;
    tp_put_bytes(out, &mut pos, TP_INITIAL_SOURCE_CID, scid);
    tp_put_int(out, &mut pos, TP_MAX_IDLE_TIMEOUT, idle_ms);
    tp_put_int(out, &mut pos, TP_MAX_ACK_DELAY, max_ack_delay_ms);
    tp_put_int(out, &mut pos, TP_MAX_UDP_PAYLOAD_SIZE, 1500);
    tp_put_int(out, &mut pos, TP_INITIAL_MAX_DATA, LOCAL_CONN_WINDOW);
    tp_put_int(
        out,
        &mut pos,
        TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL,
        LOCAL_STREAM_WINDOW,
    );
    tp_put_int(
        out,
        &mut pos,
        TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE,
        LOCAL_STREAM_WINDOW,
    );
    tp_put_int(
        out,
        &mut pos,
        TP_INITIAL_MAX_STREAM_DATA_UNI,
        LOCAL_STREAM_WINDOW,
    );
    // Advertised from the fixed pools, not a round number. Advertising
    // more than we can hold means a peer opens a stream we then have
    // nowhere to put, and its bytes are dropped with no error on either
    // side — which is indistinguishable from a slow application.
    tp_put_int(
        out,
        &mut pos,
        TP_INITIAL_MAX_STREAMS_BIDI,
        PEER_BIDI_CREDIT as u64,
    );
    tp_put_int(
        out,
        &mut pos,
        TP_INITIAL_MAX_STREAMS_UNI,
        PEER_UNI_CREDIT as u64,
    );
    tp_put_int(out, &mut pos, TP_ACTIVE_CONNECTION_ID_LIMIT, 2);
    // RFC 9221 §3: advertise our inbound DATAGRAM capacity so the peer
    // may send unreliable datagrams in frames up to this size.
    tp_put_int(
        out,
        &mut pos,
        TP_MAX_DATAGRAM_FRAME_SIZE,
        DATAGRAM_FRAME_MAX as u64,
    );
    // RFC 9000 §18.2: advertise disable_active_migration ONLY when the
    // module is configured to refuse migration. By default we support it
    // and so omit the TP, permitting the peer to migrate.
    if disable_migration {
        tp_put_bytes(out, &mut pos, TP_DISABLE_ACTIVE_MIGRATION, &[]);
    }
    pos
}

/// Build a minimal server-side transport_parameters payload. Adds
/// `original_destination_connection_id` (mandatory for server) on
/// top of the same set the client emits. If a Retry was issued for
/// this connection, also emits `retry_source_connection_id` (RFC 9000
/// §7.3 — required when the server has issued a Retry).
///
/// # Safety
/// The encoder writes without bounds checks of its own: `out` must hold
/// the whole encoding. [`TP_BUF_LEN`] bytes suffices for connection IDs
/// of at most 20 bytes each (RFC 9000's maximum).
#[expect(
    clippy::too_many_arguments,
    reason = "the server's transport parameters are seven independent facts of one handshake, each encoded once; a struct would be built for this call alone"
)]
pub unsafe fn build_transport_params_server(
    scid: &[u8],
    original_dcid: &[u8],
    retry_source_cid: Option<&[u8]>,
    disable_migration: bool,
    idle_ms: u64,
    max_ack_delay_ms: u64,
    reset_token: &[u8; 16],
    out: &mut [u8],
) -> usize {
    let mut pos = 0;
    tp_put_bytes(out, &mut pos, TP_ORIGINAL_DESTINATION_CID, original_dcid);
    tp_put_bytes(out, &mut pos, TP_INITIAL_SOURCE_CID, scid);
    tp_put_bytes(out, &mut pos, TP_STATELESS_RESET_TOKEN, reset_token);
    if let Some(rsc) = retry_source_cid {
        tp_put_bytes(out, &mut pos, TP_RETRY_SOURCE_CID, rsc);
    }
    tp_put_int(out, &mut pos, TP_MAX_IDLE_TIMEOUT, idle_ms);
    tp_put_int(out, &mut pos, TP_MAX_ACK_DELAY, max_ack_delay_ms);
    tp_put_int(out, &mut pos, TP_MAX_UDP_PAYLOAD_SIZE, 1500);
    tp_put_int(out, &mut pos, TP_INITIAL_MAX_DATA, LOCAL_CONN_WINDOW);
    tp_put_int(
        out,
        &mut pos,
        TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL,
        LOCAL_STREAM_WINDOW,
    );
    tp_put_int(
        out,
        &mut pos,
        TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE,
        LOCAL_STREAM_WINDOW,
    );
    tp_put_int(
        out,
        &mut pos,
        TP_INITIAL_MAX_STREAM_DATA_UNI,
        LOCAL_STREAM_WINDOW,
    );
    // Advertised from the fixed pools, not a round number. Advertising
    // more than we can hold means a peer opens a stream we then have
    // nowhere to put, and its bytes are dropped with no error on either
    // side — which is indistinguishable from a slow application.
    tp_put_int(
        out,
        &mut pos,
        TP_INITIAL_MAX_STREAMS_BIDI,
        PEER_BIDI_CREDIT as u64,
    );
    tp_put_int(
        out,
        &mut pos,
        TP_INITIAL_MAX_STREAMS_UNI,
        PEER_UNI_CREDIT as u64,
    );
    tp_put_int(out, &mut pos, TP_ACTIVE_CONNECTION_ID_LIMIT, 2);
    // RFC 9221 §3: advertise our inbound DATAGRAM capacity.
    tp_put_int(
        out,
        &mut pos,
        TP_MAX_DATAGRAM_FRAME_SIZE,
        DATAGRAM_FRAME_MAX as u64,
    );
    // RFC 9000 §18.2: advertise disable_active_migration ONLY when
    // configured to refuse migration (default: support it, omit the TP).
    if disable_migration {
        tp_put_bytes(out, &mut pos, TP_DISABLE_ACTIVE_MIGRATION, &[]);
    }
    pos
}

/// The peer's flow-control, stream-count, datagram and idle-timeout
/// parameters, as far as this transport uses them (RFC 9000 §18.2).
///
/// **Fills a fixed struct; takes no callback.** A per-parameter
/// `&mut dyn FnMut(u64, u64)` is a trait object, and a trait object is a
/// vtable: these modules are position-independent with no relocation
/// processing for one, so calling through it jumps to an unrelocated
/// address. That failure is invisible to both the build and a host build —
/// it faults the runtime the first time a handshake completes.
#[derive(Clone, Copy)]
pub struct PeerTransportLimits {
    pub max_data: u64,
    pub max_stream_data_bidi_local: u64,
    pub max_stream_data_bidi_remote: u64,
    pub max_stream_data_uni: u64,
    pub max_streams_bidi: u64,
    pub max_streams_uni: u64,
    pub max_datagram_frame_size: u64,
    /// `max_idle_timeout` in milliseconds; 0 (or absent) is none.
    pub max_idle_timeout: u64,
    /// `max_ack_delay` in milliseconds; 25 when absent.
    pub max_ack_delay: u64,
    /// `ack_delay_exponent`; 3 when absent.
    pub ack_delay_exponent: u64,
    /// `max_udp_payload_size`; 65527 when absent (RFC 9000 §18.2).
    pub max_udp_payload_size: u64,
    /// `stateless_reset_token` for the peer's first connection ID, and
    /// whether one was sent (a server's parameter).
    pub reset_token: [u8; 16],
    pub reset_token_set: bool,
}

impl PeerTransportLimits {
    /// RFC 9000 §18.2 defaults: every one of these parameters is
    /// optional and defaults to zero, which means "no credit". We seed
    /// with zero rather than a guess so an absent parameter is honoured
    /// as the RFC states it, not silently widened.
    pub const fn defaults() -> Self {
        Self {
            max_data: 0,
            max_stream_data_bidi_local: 0,
            max_stream_data_bidi_remote: 0,
            max_stream_data_uni: 0,
            max_streams_bidi: 0,
            max_streams_uni: 0,
            max_datagram_frame_size: 0,
            max_idle_timeout: 0,
            max_ack_delay: DEFAULT_MAX_ACK_DELAY_MS as u64,
            ack_delay_exponent: DEFAULT_ACK_DELAY_EXPONENT as u64,
            max_udp_payload_size: 65527,
            reset_token: [0; 16],
            reset_token_set: false,
        }
    }
}

/// Walk a transport_parameters payload, capturing the limits above.
/// Lenient about unknown parameters (they are skipped, per §7.4.2);
/// returns the defaults on a decode error.
///
/// # Safety
/// No obligation beyond the signature: every varint read is handed a
/// subslice of `payload` and its length.
pub unsafe fn parse_peer_transport_limits(payload: &[u8]) -> PeerTransportLimits {
    let mut out = PeerTransportLimits::defaults();
    let mut pos = 0;
    while pos < payload.len() {
        let after = &payload[pos..];
        let (id, n) = match varint_decode(after.as_ptr(), after.len()) {
            Some(t) => t,
            None => return out,
        };
        pos += n;
        let after = &payload[pos..];
        let (vlen, n) = match varint_decode(after.as_ptr(), after.len()) {
            Some(t) => t,
            None => return out,
        };
        pos += n;
        let vlen = vlen as usize;
        if pos + vlen > payload.len() {
            return out;
        }
        let value = &payload[pos..pos + vlen];
        pos += vlen;
        if id == TP_STATELESS_RESET_TOKEN {
            if value.len() == 16 {
                out.reset_token.copy_from_slice(value);
                out.reset_token_set = true;
            }
            continue;
        }
        let v = match varint_decode(value.as_ptr(), value.len()) {
            Some((v, _)) => v,
            None => continue,
        };
        if id == TP_INITIAL_MAX_DATA {
            out.max_data = v;
        } else if id == TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL {
            out.max_stream_data_bidi_local = v;
        } else if id == TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE {
            out.max_stream_data_bidi_remote = v;
        } else if id == TP_INITIAL_MAX_STREAM_DATA_UNI {
            out.max_stream_data_uni = v;
        } else if id == TP_INITIAL_MAX_STREAMS_BIDI {
            out.max_streams_bidi = v;
        } else if id == TP_INITIAL_MAX_STREAMS_UNI {
            out.max_streams_uni = v;
        } else if id == TP_MAX_DATAGRAM_FRAME_SIZE {
            out.max_datagram_frame_size = v;
        } else if id == TP_MAX_IDLE_TIMEOUT {
            out.max_idle_timeout = v;
        } else if id == TP_MAX_ACK_DELAY {
            out.max_ack_delay = v;
        } else if id == TP_ACK_DELAY_EXPONENT {
            out.ack_delay_exponent = v;
        } else if id == TP_MAX_UDP_PAYLOAD_SIZE {
            out.max_udp_payload_size = v;
        }
    }
    out
}

/// The idle timeout two advertised `max_idle_timeout`s negotiate: the
/// smaller, a zero one being none, so zero only when both are (RFC 9000
/// §10.1).
pub fn negotiated_idle_timeout(ours: u64, peers: u64) -> u64 {
    match (ours, peers) {
        (0, p) => p,
        (o, 0) => o,
        (o, p) => o.min(p),
    }
}

/// Latch the peer's limits onto the connection.
///
/// Applied once the peer's transport parameters are available, which is
/// before any application stream can be opened on the connection —
/// so no stream is ever allocated against a guessed window.
pub fn apply_peer_transport_limits(conn: &mut QuicConnection, lim: &PeerTransportLimits) {
    conn.peer_max_datagram_frame_size = lim.max_datagram_frame_size;
    conn.peer_max_streams_bidi = lim.max_streams_bidi;
    conn.peer_max_streams_uni = lim.max_streams_uni;
    conn.peer_stream_window_bidi_local = lim.max_stream_data_bidi_local;
    conn.peer_stream_window_bidi_remote = lim.max_stream_data_bidi_remote;
    conn.peer_stream_window_uni = lim.max_stream_data_uni;
    conn.send_max_data = lim.max_data;
    // The idle timeout is the smaller of the two advertised, a zero one
    // being none (RFC 9000 §10.1). Ours is already in place.
    conn.idle_timeout_ms = negotiated_idle_timeout(conn.idle_timeout_ms, lim.max_idle_timeout);
    // Validated below 2^14 with the rest of the parameters, so it fits.
    conn.peer_max_ack_delay_ms = lim.max_ack_delay.min(MAX_ACK_DELAY_LIMIT - 1) as u32;
    // Validated at or above 1200 with the rest, so the smaller of the two
    // is what every packet to this peer fits (RFC 9000 §14.1).
    conn.send_dgram_max = lim.max_udp_payload_size.min(SEND_DATAGRAM_MAX as u64) as u16;
    if lim.reset_token_set {
        conn.peer_reset_token = lim.reset_token;
        conn.peer_reset_token_set = true;
    }
    conn.peer_ack_delay_exponent = lim.ack_delay_exponent.min(ACK_DELAY_EXPONENT_MAX) as u8;
    // Streams allocated before the peer's parameters arrived (a 0-RTT
    // write, a stream the peer opened inside its first flight) were
    // seeded with the assumed window. Rewrite them from the real values
    // now, or they keep writing against a number the peer never agreed
    // to. Each stream's window depends on its direction and initiator —
    // the peer names its two bidi windows from ITS OWN point of view, so
    // a stream WE opened is the peer's `_bidi_remote`.
    let mut i = 0;
    while i < MAX_BIDI_STREAMS {
        if conn.bidi_streams[i].allocated {
            conn.bidi_streams[i].flow.send_max_data = if conn.bidi_streams[i].locally_initiated {
                lim.max_stream_data_bidi_remote
            } else {
                lim.max_stream_data_bidi_local
            };
        }
        i += 1;
    }
    let mut i = 0;
    while i < MAX_UNI_STREAMS {
        if conn.uni_streams[i].allocated && conn.uni_streams[i].locally_initiated {
            conn.uni_streams[i].flow.send_max_data = lim.max_stream_data_uni;
        }
        i += 1;
    }
}

/// Take the peer's transport parameters during the handshake: validate
/// them ([`validate_transport_params`], the arguments as there) and latch
/// what this transport uses ([`apply_peer_transport_limits`]). Parameters
/// that fail validation fail the handshake with a TRANSPORT_PARAMETER_ERROR
/// (RFC 9000 §7.4, §18.2) and answer false; the connection is left as it
/// was otherwise.
///
/// # Safety
/// As [`validate_transport_params`].
pub unsafe fn accept_peer_transport_params(
    conn: &mut QuicConnection,
    tp: &[u8],
    expected_isc_cid: &[u8],
    expected_orig_dcid: Option<&[u8]>,
    expected_retry_source_cid: Option<&[u8]>,
) -> bool {
    if !validate_transport_params(
        tp,
        expected_isc_cid,
        expected_orig_dcid,
        expected_retry_source_cid,
    ) {
        conn.close_error = ERR_TRANSPORT_PARAMETER;
        conn.driver.hs_state = HandshakeState::Error;
        return false;
    }
    let lim = parse_peer_transport_limits(tp);
    apply_peer_transport_limits(conn, &lim);
    true
}

/// Walk a transport_parameters payload and validate it (RFC 9000 §7.3,
/// §7.4, §18.2; RFC 9001 §8.2). Returns true iff the encoding is whole and:
///   - `initial_source_connection_id` is present and equals
///     `expected_isc_cid`.
///   - A client checking the server's parameters passes
///     `expected_orig_dcid`: `original_destination_connection_id` is
///     present and equals it. A server checking the client's passes `None`,
///     and the parameters only a server sends
///     (`original_destination_connection_id`, `stateless_reset_token`,
///     `preferred_address`, `retry_source_connection_id`) are refused.
///   - `retry_source_connection_id` is present and equals
///     `expected_retry_source_cid` when that is `Some` (the client used a
///     Retry), and absent when it is `None`.
///   - `max_ack_delay` is below 2^14 and `ack_delay_exponent` at most 20.
///
/// A false return is a TRANSPORT_PARAMETER_ERROR. Other parameters are
/// accepted as-is; unknown ones are ignored (§7.4.2).
///
/// # Safety
/// No obligation beyond the signature: every varint read is handed a
/// subslice of `payload` and its length.
pub unsafe fn validate_transport_params(
    payload: &[u8],
    expected_isc_cid: &[u8],
    expected_orig_dcid: Option<&[u8]>,
    expected_retry_source_cid: Option<&[u8]>,
) -> bool {
    let mut pos = 0;
    let mut saw_isc = false;
    let mut saw_orig = expected_orig_dcid.is_none();
    let mut saw_rsc = expected_retry_source_cid.is_none();
    let from_server = expected_orig_dcid.is_some();
    while pos < payload.len() {
        let after = &payload[pos..];
        let (id, n) = match varint_decode(after.as_ptr(), after.len()) {
            Some(t) => t,
            None => return false,
        };
        pos += n;
        let after = &payload[pos..];
        let (vlen, n) = match varint_decode(after.as_ptr(), after.len()) {
            Some(t) => t,
            None => return false,
        };
        pos += n;
        let vlen = vlen as usize;
        if pos + vlen > payload.len() {
            return false;
        }
        let value = &payload[pos..pos + vlen];
        pos += vlen;

        match id {
            x if x == TP_INITIAL_SOURCE_CID => {
                if value != expected_isc_cid {
                    return false;
                }
                saw_isc = true;
            }
            x if x == TP_ORIGINAL_DESTINATION_CID => match expected_orig_dcid {
                Some(exp) if value == exp => saw_orig = true,
                _ => return false,
            },
            x if x == TP_RETRY_SOURCE_CID => match expected_retry_source_cid {
                Some(exp) if from_server && value == exp => saw_rsc = true,
                _ => return false,
            },
            x if (x == TP_STATELESS_RESET_TOKEN || x == TP_PREFERRED_ADDRESS) && !from_server => {
                return false;
            }
            // Integer parameters with a bounded range (RFC 9000 §18.2): a
            // value that is not exactly one varint, or is out of range, is
            // a TRANSPORT_PARAMETER_ERROR.
            x if x == TP_MAX_ACK_DELAY || x == TP_ACK_DELAY_EXPONENT => {
                let limit = if x == TP_MAX_ACK_DELAY {
                    MAX_ACK_DELAY_LIMIT - 1
                } else {
                    ACK_DELAY_EXPONENT_MAX
                };
                match varint_decode(value.as_ptr(), value.len()) {
                    Some((v, n)) if n == value.len() && v <= limit => {}
                    _ => return false,
                }
            }
            // Below the smallest datagram every path must carry (§18.2).
            x if x == TP_MAX_UDP_PAYLOAD_SIZE => match varint_decode(value.as_ptr(), value.len()) {
                Some((v, n)) if n == value.len() && v >= INITIAL_MIN_DATAGRAM_LEN as u64 => {}
                _ => return false,
            },
            _ => {
                // Unknown / non-mandatory — ignored per RFC 9000 §7.4.
            }
        }
    }
    saw_isc && saw_orig && saw_rsc
}
