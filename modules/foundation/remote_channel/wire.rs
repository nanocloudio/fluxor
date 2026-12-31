//! The remote-channel wire: the channel table, the frames both carriers
//! share, and an incremental parser over one carrier byte stream.
//!
//! Pure: no syscalls, no state beyond what a caller hands in, so the codec is
//! exercised on the host exactly as the module runs it.
//!
//! ## Frames
//!
//! ```text
//! [kind:1][channel:1][len:2 LE][body:len]
//! ```
//!
//! | kind | body | meaning |
//! |---|---|---|
//! | `HELLO` | `"FXRC"[count:1]` then per channel `[ct_len:1][content_type][max_record:4 LE]`, the top bit of `max_record` set for a lossy channel, then `[side:1]` when the table carries an exchange endpoint | the sender's whole channel table |
//! | `REFUSE` | `[reason:1]` | the sender is ending the session, and why |
//! | `CREDIT` | `[bytes:4 LE]` | the receiver can take `bytes` more record bytes on `channel` |
//! | `BEGIN` | `[record_len:4 LE][first bytes]` | a record starts on `channel` |
//! | `MORE` | `[bytes]` | the record in progress on `channel` continues |
//! | `ACK` | `[seq:8 LE]` | (resume) every record on `channel` through `seq` has arrived whole |
//! | `RBEGIN` | `[record_len:4 LE][seq:8 LE][first bytes]` | (resume) record `seq` starts on `channel` |
//! | `PING` | — | the sender is alive and has had nothing else to send for `keepalive_ms` (a resume session sends `ACK` instead) |
//! | `LATEST` | `[number:8 LE][record]` | (lossy) record `number` of `channel`, whole |
//!
//! A record's bytes, and a fixed charge of four bytes per record (the length
//! the receiver files it under), are counted against the credit the receiver
//! granted; frame headers are not. A record ends when `record_len` bytes
//! have arrived, so no end marker exists and none can be forged.
//!
//! On the `net` carrier one byte stream carries every channel and `HELLO` /
//! `REFUSE` name [`CONTROL`]. On the `mux` carrier each channel has a stream
//! of its own, every frame on it names that stream's channel, and `HELLO`
//! opens every stream in both directions — it is how the accepting side
//! learns which channel a stream carries. The accepting side answers each
//! table on its stream and sends on from the last answer. Streams do not wait
//! for each other, so what it sends on one can arrive ahead of its answer on
//! another: a `BEGIN`, `RBEGIN`, `LATEST`, `ACK` or `PING` behind any answer
//! opens the session on the other side too. An answer that comes later is
//! still compared, and nothing on a stream goes ahead of that stream's own.
//!
//! ## Lossy channels
//!
//! A `channels` entry marked `:lossy` carries records of which only the
//! newest counts. Each is one `LATEST` frame, never cut: on `mux` a datagram
//! of its own, when every lossy record of the table fits one on that
//! session, otherwise in order on the channel's stream; on `net` always in
//! the one stream. The receiver reads either form on any session. The
//! records are outside the credit, are never acknowledged, and are not
//! resumed.
//!
//! The sender numbers the records it takes for a session from 1, per channel
//! and direction. The receiver delivers a record only when its number is
//! above the last one it took in this session, so what the network repeats
//! or delivers late is never seen after something newer, and the numbers
//! passed over are the records that did not arrive in time. Numbers belong
//! to the session: a sender that restarts comes back on a new one, and both
//! ends start again.
//!
//! ## Resume
//!
//! A table with `resume` set numbers every record on every channel that is
//! not lossy from 1, per direction, within the sender's incarnation (16
//! random bytes drawn at construction). The sender keeps each record in a
//! retained window until the receiver acknowledges it (`ACK`), so a session
//! that ends takes nothing with it: the `HELLO` trailer
//!
//! ```text
//! ['R'][incarnation:16][held:16][next:8 LE × resumed channels]
//! ```
//!
//! names the sender's incarnation, the peer incarnation whose streams the
//! sender holds (`held`, zero for none) and, per channel, the next record
//! it expects of that stream. A peer whose `held` is this side's
//! incarnation is resumed exactly: every record before `next` is released
//! and the rest are sent again from `next` — unless this side gave the
//! peer's streams up (a listener releasing a peer slot after `retain_ms`,
//! or to make room for another peer) and holds none of them: then it
//! numbers what it sends next from `next`, so the peer takes it as the next
//! record, and names no incarnation as `held`. A peer that names another
//! incarnation never saw this stream (its first session, or it restarted
//! and lost it): the retained records are renumbered from 1 and sent to
//! it. Within a session every `RBEGIN` must carry exactly the next number
//! the receiver expects — a record it already has (a replay) or one past
//! it (a gap) is refused with `SEQUENCE` — and an `ACK` may not name a
//! record that was never sent, nor go behind one already released.
//!
//! An exchange endpoint is two more table entries, `ExchangeRequest` and
//! `ExchangeResponse`, both `mailbox` at the exchange contract's record
//! maximum, after the `channels` entries. Requests cross on the first from
//! the near side to the far side and answers on the second the other way;
//! the `HELLO` trailer names the sender's side, and a peer's table matches
//! only when its side is the other one. Under `resume` the endpoint's two
//! channels are not resumed: their records are `BEGIN`, never
//! `RBEGIN`, nothing on them is acknowledged, and the trailer's `next` list
//! covers no entry for them — an exchange a session leaves open
//! is ended with it and issued again by its requester (the exchange
//! contract's LINK), whatever the channels beside it resume.

use fluxor_contracts::channel_table;
/// The channel table's vocabulary (`fluxor_contracts::channel_table`): one
/// declaration whether the peer is a node or a host process.
pub use fluxor_contracts::channel_table::{framing, Entry, TableError, HDR_MAX};

/// Frame header bytes.
pub const FRAME_HDR: usize = 4;
/// `BEGIN`'s record-length prefix.
pub const BEGIN_PREFIX: usize = 4;
/// `RBEGIN`'s record-length and sequence prefix.
pub const RBEGIN_PREFIX: usize = 12;
/// `LATEST`'s record-number prefix.
pub const LATEST_PREFIX: usize = 8;

pub const KIND_HELLO: u8 = 1;
pub const KIND_REFUSE: u8 = 2;
pub const KIND_CREDIT: u8 = 3;
pub const KIND_BEGIN: u8 = 4;
pub const KIND_MORE: u8 = 5;
/// Resume sessions only: an acknowledgement of whole records.
pub const KIND_ACK: u8 = 6;
/// Resume sessions only: a numbered record starts.
pub const KIND_RBEGIN: u8 = 7;
/// An open session's proof of life, with no body: sent when it has had
/// nothing else to send for `keepalive_ms` (a resume session sends an
/// `ACK` instead, which proves the same and says more).
pub const KIND_PING: u8 = 8;
/// A lossy channel's record, whole behind its number.
pub const KIND_LATEST: u8 = 9;

/// The channel byte of a `net` carrier's `HELLO` and `REFUSE`.
pub const CONTROL: u8 = 0xFF;

/// `HELLO`'s leading magic.
pub const HELLO_MAGIC: [u8; 4] = *b"FXRC";

/// Most `channels` entries one instance carries: one per port pair
/// (`chN`/`chN_rx`), and the manifest declares this many.
pub const PORT_CHANNELS: usize = 8;

/// Most channels one table carries: every `channels` entry, and the
/// exchange endpoint's two after them, which have ports of their own
/// (`request_in` …) and so take no port pair. Each is a reassembly region
/// and a send state, and on `quic` a stream.
pub const MAX_CHANNELS: usize = PORT_CHANNELS + 2;

/// Largest record a lossy channel may declare. A QUIC packet of the size
/// every path carries has room for a datagram of 1,024 bytes; its own frame
/// (3), a WebTransport session's id ahead of it (8) and this frame's header
/// and number (12) come off that, rounded down.
pub const LOSSY_RECORD_MAX: usize = 1000;
/// The mark that makes a `channels` entry lossy, after its `max_record`.
const LOSSY_MARK: &[u8] = b"lossy";
/// The bit of a `HELLO` entry's `max_record` that says its channel is lossy.
/// No record is long enough to reach it.
const LOSSY_BIT: u32 = 1 << 31;

/// Longest content-type name a `HELLO` entry carries: the channel table's.
pub const CT_NAME_MAX: usize = 32;
const _: () = assert!(CT_NAME_MAX == channel_table::CT_NAME_MAX);

/// Largest `HELLO` body: every entry at its longest, the side byte, and a
/// resume trailer.
pub const HELLO_MAX: usize = 4 + 1 + MAX_CHANNELS * HELLO_ENTRY_LEN + 1 + RESUME_TRAILER_MAX;
/// The resume trailer's marker byte.
pub const RESUME_MARK: u8 = b'R';
/// An incarnation: 16 random bytes an instance draws at construction.
pub const INCARNATION_LEN: usize = 16;
/// The longest resume trailer: the marker, two incarnations, a `next` per
/// channel.
pub const RESUME_TRAILER_MAX: usize = 1 + 2 * INCARNATION_LEN + 8 * MAX_CHANNELS;
/// One `HELLO` table entry at its longest.
pub const HELLO_ENTRY_LEN: usize = 1 + CT_NAME_MAX + 4;

/// `REFUSE` reasons.
pub mod refuse {
    /// The two channel tables differ.
    pub const TABLE_MISMATCH: u8 = 1;
    /// A frame the protocol does not allow at that point.
    pub const PROTOCOL: u8 = 2;
    /// More record bytes than the receiver granted.
    pub const CREDIT: u8 = 3;
    /// A record longer than its channel's maximum.
    pub const OVERSIZE: u8 = 4;
    /// Resume: a record out of sequence — one the receiver already has (a
    /// replay) or one past the next it expects (a gap) — or an
    /// acknowledgement or resume point the sender cannot honour.
    pub const SEQUENCE: u8 = 5;
}

/// Which side of an exchange endpoint an instance is.
pub mod side {
    /// The instance carries no exchange endpoint.
    pub const NONE: u8 = 0;
    /// Stands in for the remote provider: a local requester's requests in,
    /// the provider's answers out.
    pub const NEAR: u8 = 1;
    /// Stands in for the remote requester: its requests out to the local
    /// provider, the provider's answers in.
    pub const FAR: u8 = 2;

    /// The side a peer must be for the endpoint to pair.
    pub const fn other(side: u8) -> u8 {
        match side {
            NEAR => FAR,
            FAR => NEAR,
            s => s,
        }
    }
}

/// The content types of an exchange endpoint's two channels.
pub const EXCHANGE_REQUEST: &[u8] = b"ExchangeRequest";
pub const EXCHANGE_RESPONSE: &[u8] = b"ExchangeResponse";

/// The channel table: `channels` entries, index = position.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Table {
    pub channels: u8,
    pub entries: [Entry; MAX_CHANNELS],
    /// This instance's side of the exchange endpoint ([`side`]).
    pub side: u8,
    /// The endpoint's request channel; its response channel is the next.
    pub exchange_at: u8,
    /// Records are numbered and retained until acknowledged, and a session
    /// resumes where the last left off (see the module docs, Resume).
    pub resume: bool,
    /// The `channels` entries marked `:lossy`, bit = index.
    pub lossy: u8,
}
const _: () = assert!(PORT_CHANNELS <= u8::BITS as usize);

impl Table {
    /// Whether channel `i` is lossy. An exchange endpoint's two never are.
    pub const fn is_lossy(&self, i: usize) -> bool {
        i < PORT_CHANNELS && self.lossy & (1 << i) != 0
    }

    /// Whether `resume` numbers, retains and resumes channel `i`: a
    /// `channels` entry that is not lossy, never an exchange endpoint's two,
    /// which its requester issues again when a session ends (they are the
    /// table's last).
    pub const fn resumes(&self, i: usize) -> bool {
        let entries = if self.side == side::NONE {
            self.channels as usize
        } else {
            (self.channels as usize).saturating_sub(2)
        };
        i < entries && !self.is_lossy(i)
    }

    /// How many channels `resume` covers ([`resumes`](Self::resumes)).
    pub fn resumed(&self) -> usize {
        (0..MAX_CHANNELS).filter(|&i| self.resumes(i)).count()
    }

    /// The largest record any lossy channel declares, or `None` when the
    /// table has none.
    pub fn lossy_max(&self) -> Option<usize> {
        self.entries
            .iter()
            .enumerate()
            .filter(|(i, _)| self.is_lossy(*i))
            .map(|(_, e)| e.max_record as usize)
            .max()
    }

    pub const EMPTY: Table = Table {
        channels: 0,
        entries: [Entry::EMPTY; MAX_CHANNELS],
        side: side::NONE,
        exchange_at: 0,
        resume: false,
        lossy: 0,
    };

    /// Append an exchange endpoint's two channels, `max_record` each, as
    /// `side`. Refused when the table has no room for both.
    pub fn add_exchange(&mut self, side: u8, max_record: u32) -> Result<(), TableError> {
        let at = self.channels as usize;
        if at + 2 > MAX_CHANNELS {
            return Err(TableError::TooManyChannels);
        }
        for (k, ct) in [EXCHANGE_REQUEST, EXCHANGE_RESPONSE].iter().enumerate() {
            let e = &mut self.entries[at + k];
            e.content_type = [0; CT_NAME_MAX];
            e.content_type[..ct.len()].copy_from_slice(ct);
            e.ct_len = ct.len() as u8;
            e.framing = framing::MAILBOX;
            e.max_record = max_record;
        }
        self.channels += 2;
        self.side = side;
        self.exchange_at = at as u8;
        Ok(())
    }
}

/// Parse `content_type:framing:max_record[:lossy];…` into a table of at most
/// [`PORT_CHANNELS`] entries: the shared channel-table vocabulary, and the
/// mark, which is this protocol's own. Each ceiling refuses; none is clamped.
/// What a marked entry may be is [`check_lossy`]'s.
pub fn parse_table(text: &[u8], limit: u32) -> Result<Table, TableError> {
    let mut t = Table::EMPTY;
    let mut n = 0usize;
    for item in text.split(|&b| b == b';') {
        let item = item.trim_ascii();
        if item.is_empty() {
            continue;
        }
        if n == PORT_CHANNELS {
            return Err(TableError::TooManyChannels);
        }
        let (plain, lossy) = unmark(item);
        if plain.is_empty() {
            return Err(TableError::Syntax);
        }
        channel_table::parse_into(plain, limit, &mut t.entries[n..n + 1])?;
        if lossy {
            t.lossy |= 1 << n;
        }
        n += 1;
    }
    if n == 0 {
        return Err(TableError::Empty);
    }
    t.channels = n as u8;
    Ok(t)
}

/// A `channels` item without its `:lossy`, and whether it had one.
fn unmark(item: &[u8]) -> (&[u8], bool) {
    if let Some(at) = item.iter().rposition(|&b| b == b':') {
        let (plain, mark) = item.split_at(at);
        if mark[1..].trim_ascii() == LOSSY_MARK {
            return (plain.trim_ascii(), true);
        }
    }
    (item, false)
}

/// Why a channel cannot be lossy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum LossyError {
    /// Its `max_record` is over [`LOSSY_RECORD_MAX`].
    Oversize = 0,
    /// It is `bytes`: a stream has no records to choose the newest of.
    Bytes = 1,
    /// It is named as an exchange endpoint's: a request or an answer counts
    /// whatever follows it.
    Exchange = 2,
}

/// Whether every lossy entry of `t` is one a lossy channel can be.
pub fn check_lossy(t: &Table) -> Result<(), LossyError> {
    for (i, e) in t.entries.iter().enumerate() {
        if !t.is_lossy(i) {
            continue;
        }
        if e.framing == framing::BYTES {
            return Err(LossyError::Bytes);
        }
        if e.content_type() == EXCHANGE_REQUEST || e.content_type() == EXCHANGE_RESPONSE {
            return Err(LossyError::Exchange);
        }
        if e.max_record as usize > LOSSY_RECORD_MAX {
            return Err(LossyError::Oversize);
        }
    }
    Ok(())
}

/// Encode a `HELLO` body. Returns its length.
pub fn encode_hello(t: &Table, out: &mut [u8; HELLO_MAX]) -> usize {
    out[..4].copy_from_slice(&HELLO_MAGIC);
    out[4] = t.channels;
    let mut at = 5;
    for (i, e) in t.entries[..t.channels as usize].iter().enumerate() {
        out[at] = e.ct_len;
        at += 1;
        out[at..at + e.ct_len as usize].copy_from_slice(e.content_type());
        at += e.ct_len as usize;
        let mark = if t.is_lossy(i) { LOSSY_BIT } else { 0 };
        out[at..at + 4].copy_from_slice(&(e.max_record | mark).to_le_bytes());
        at += 4;
    }
    if t.side != side::NONE {
        out[at] = t.side;
        at += 1;
    }
    at
}

/// The resume trailer's length for this table (0 without `resume`).
pub fn resume_trailer_len(t: &Table) -> usize {
    if t.resume {
        1 + 2 * INCARNATION_LEN + 8 * t.resumed()
    } else {
        0
    }
}

/// Append the resume trailer to a `HELLO` body of `at` bytes: this side's
/// incarnation, the peer incarnation whose streams it holds, and the next
/// record it expects on each resumed channel ([`Table::resumes`]). Returns
/// the new length.
pub fn encode_resume(
    t: &Table,
    incarnation: &[u8; INCARNATION_LEN],
    held: &[u8; INCARNATION_LEN],
    next: &[u64; MAX_CHANNELS],
    out: &mut [u8; HELLO_MAX],
    at: usize,
) -> usize {
    if !t.resume {
        return at;
    }
    let mut at = at;
    out[at] = RESUME_MARK;
    at += 1;
    out[at..at + INCARNATION_LEN].copy_from_slice(incarnation);
    at += INCARNATION_LEN;
    out[at..at + INCARNATION_LEN].copy_from_slice(held);
    at += INCARNATION_LEN;
    for (i, n) in next.iter().enumerate() {
        if t.resumes(i) {
            out[at..at + 8].copy_from_slice(&n.to_le_bytes());
            at += 8;
        }
    }
    at
}

/// A peer's resume trailer: its incarnation, the incarnation whose streams
/// it holds, and the next record it expects per resumed channel (a lossy
/// entry and the exchange endpoint's two are not resumed and stay 0 here).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resume {
    pub incarnation: [u8; INCARNATION_LEN],
    pub held: [u8; INCARNATION_LEN],
    pub next: [u64; MAX_CHANNELS],
}

/// Does a peer's `HELLO` body state exactly this table? Same channel count,
/// per index the same content type and maximum record and the channel lossy
/// or not alike, an exchange endpoint on the other side of the one this table
/// carries, and a resume trailer exactly when this table resumes.
pub fn hello_matches(t: &Table, body: &[u8]) -> bool {
    hello_parse(t, body).is_some()
}

/// [`hello_matches`], returning the peer's resume trailer (`None` inside
/// when the table does not resume).
pub fn hello_parse(t: &Table, body: &[u8]) -> Option<Option<Resume>> {
    let mut peer = *t;
    peer.side = side::other(t.side);
    let mut want = [0u8; HELLO_MAX];
    let n = encode_hello(&peer, &mut want);
    let tl = resume_trailer_len(t);
    if body.len() != n + tl || body[..n] != want[..n] {
        return None;
    }
    if !t.resume {
        return Some(None);
    }
    let r = &body[n..];
    if r[0] != RESUME_MARK {
        return None;
    }
    let mut out = Resume {
        incarnation: [0; INCARNATION_LEN],
        held: [0; INCARNATION_LEN],
        next: [0; MAX_CHANNELS],
    };
    out.incarnation.copy_from_slice(&r[1..1 + INCARNATION_LEN]);
    out.held
        .copy_from_slice(&r[1 + INCARNATION_LEN..1 + 2 * INCARNATION_LEN]);
    let mut at = 1 + 2 * INCARNATION_LEN;
    for k in (0..MAX_CHANNELS).filter(|&k| t.resumes(k)) {
        let mut b = [0u8; 8];
        b.copy_from_slice(&r[at..at + 8]);
        out.next[k] = u64::from_le_bytes(b);
        if out.next[k] == 0 {
            return None;
        }
        at += 8;
    }
    if out.incarnation == [0; INCARNATION_LEN] {
        return None;
    }
    Some(Some(out))
}

/// Write a frame header.
pub fn header(kind: u8, channel: u8, len: usize, out: &mut [u8]) {
    out[0] = kind;
    out[1] = channel;
    out[2..4].copy_from_slice(&(len as u16).to_le_bytes());
}

/// The record bytes of a `LATEST` frame of body length `len`, or `None` for
/// a length no such frame has: a lossy record is never empty and never over
/// [`LOSSY_RECORD_MAX`].
fn latest_len(len: usize) -> Option<usize> {
    len.checked_sub(LATEST_PREFIX)
        .filter(|n| (1..=LOSSY_RECORD_MAX).contains(n))
}

/// `(channel, number, record)` of a datagram, or `None` unless it is exactly
/// one `LATEST` frame.
pub fn latest_parts(d: &[u8]) -> Option<(u8, u64, &[u8])> {
    let (h, rest) = d.split_at_checked(FRAME_HDR)?;
    let (number, record) = rest.split_at_checked(LATEST_PREFIX)?;
    let len = latest_len(u16::from_le_bytes([h[2], h[3]]) as usize)?;
    if h[0] != KIND_LATEST || record.len() != len {
        return None;
    }
    Some((h[1], u64::from_le_bytes(number.try_into().ok()?), record))
}

/// What one [`Parser::next`] call found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event<'a> {
    /// The input was consumed with nothing complete yet.
    None,
    /// A whole `HELLO`: the channel byte and the body.
    Hello(u8, &'a [u8]),
    Refuse(u8),
    Credit(u8, u32),
    /// A record of `len` bytes starts on the channel.
    Begin(u8, u32),
    /// Resume: record `seq`, of `len` bytes, starts on the channel.
    RBegin(u8, u32, u64),
    /// Resume: every record through `seq` arrived whole.
    Ack(u8, u64),
    /// The peer is alive and had nothing else to say.
    Ping,
    /// Lossy: record `number`, of `len` bytes, starts on the channel.
    Latest(u8, u32, u64),
    /// Record bytes on the channel.
    Data(u8, &'a [u8]),
    /// Not a frame this protocol has; the stream cannot be resynchronised.
    Error,
}

/// Incremental parser over one carrier stream. A carrier is reliable and
/// ordered and authenticated beneath this protocol, so there is no resync:
/// a frame that does not parse ends the session.
pub struct Parser {
    hdr: [u8; FRAME_HDR + RBEGIN_PREFIX],
    have: u8,
    in_body: bool,
    kind: u8,
    channel: u8,
    /// Body bytes still to come in the current frame.
    remaining: u16,
    ctrl: [u8; HELLO_MAX],
    ctrl_len: u16,
}

impl Parser {
    pub const fn new() -> Self {
        Self {
            hdr: [0; FRAME_HDR + RBEGIN_PREFIX],
            have: 0,
            in_body: false,
            kind: 0,
            channel: 0,
            remaining: 0,
            ctrl: [0; HELLO_MAX],
            ctrl_len: 0,
        }
    }

    pub fn reset(&mut self) {
        self.have = 0;
        self.in_body = false;
        self.remaining = 0;
        self.ctrl_len = 0;
    }

    /// Bytes ahead of the data of the frame whose first bytes are in `hdr`.
    /// A `LATEST` whose length no such frame has is refused at its header.
    fn header_len(&self) -> usize {
        let len = u16::from_le_bytes([self.hdr[2], self.hdr[3]]) as usize;
        match self.hdr[0] {
            KIND_BEGIN => FRAME_HDR + BEGIN_PREFIX,
            KIND_RBEGIN => FRAME_HDR + RBEGIN_PREFIX,
            KIND_LATEST if latest_len(len).is_some() => FRAME_HDR + LATEST_PREFIX,
            _ => FRAME_HDR,
        }
    }

    /// Take bytes from `input`; returns how many were consumed and what
    /// completed. Call again with the rest until it consumes nothing.
    pub fn next<'a>(&'a mut self, input: &'a [u8]) -> (usize, Event<'a>) {
        let mut used = 0;
        if !self.in_body {
            loop {
                let need = if (self.have as usize) < FRAME_HDR {
                    FRAME_HDR
                } else {
                    self.header_len()
                };
                if self.have as usize >= need {
                    break;
                }
                if used == input.len() {
                    return (used, Event::None);
                }
                self.hdr[self.have as usize] = input[used];
                self.have += 1;
                used += 1;
            }
            let len = u16::from_le_bytes([self.hdr[2], self.hdr[3]]) as usize;
            self.kind = self.hdr[0];
            self.channel = self.hdr[1];
            self.have = 0;
            self.ctrl_len = 0;
            match self.kind {
                KIND_HELLO if (1..=HELLO_MAX).contains(&len) => {}
                KIND_REFUSE if len == 1 => {}
                KIND_CREDIT if len == 4 => {}
                KIND_ACK if len == 8 => {}
                KIND_PING if len == 0 => return (used, Event::Ping),
                KIND_MORE if len > 0 => {}
                KIND_RBEGIN if len >= RBEGIN_PREFIX => {
                    let h = &self.hdr;
                    let rl = u32::from_le_bytes([h[4], h[5], h[6], h[7]]);
                    let seq =
                        u64::from_le_bytes([h[8], h[9], h[10], h[11], h[12], h[13], h[14], h[15]]);
                    self.remaining = (len - RBEGIN_PREFIX) as u16;
                    self.in_body = self.remaining > 0;
                    return (used, Event::RBegin(self.channel, rl, seq));
                }
                KIND_BEGIN if len >= BEGIN_PREFIX => {
                    let rl =
                        u32::from_le_bytes([self.hdr[4], self.hdr[5], self.hdr[6], self.hdr[7]]);
                    self.remaining = (len - BEGIN_PREFIX) as u16;
                    self.in_body = self.remaining > 0;
                    return (used, Event::Begin(self.channel, rl));
                }
                KIND_LATEST if latest_len(len).is_some() => {
                    let h = &self.hdr;
                    let number =
                        u64::from_le_bytes([h[4], h[5], h[6], h[7], h[8], h[9], h[10], h[11]]);
                    self.remaining = (len - LATEST_PREFIX) as u16;
                    self.in_body = true;
                    let rl = self.remaining as u32;
                    return (used, Event::Latest(self.channel, rl, number));
                }
                _ => return (used, Event::Error),
            }
            self.remaining = len as u16;
            self.in_body = true;
        }
        let take = (input.len() - used).min(self.remaining as usize);
        let bytes = &input[used..used + take];
        used += take;
        self.remaining -= take as u16;
        if self.remaining == 0 {
            self.in_body = false;
        }
        if matches!(
            self.kind,
            KIND_BEGIN | KIND_RBEGIN | KIND_MORE | KIND_LATEST
        ) {
            return if take == 0 {
                (used, Event::None)
            } else {
                (used, Event::Data(self.channel, bytes))
            };
        }
        let at = self.ctrl_len as usize;
        self.ctrl[at..at + take].copy_from_slice(bytes);
        self.ctrl_len += take as u16;
        if self.in_body {
            return (used, Event::None);
        }
        let body = &self.ctrl[..self.ctrl_len as usize];
        let ev = match self.kind {
            KIND_HELLO => Event::Hello(self.channel, body),
            KIND_REFUSE => Event::Refuse(body[0]),
            KIND_ACK => {
                let mut b = [0u8; 8];
                b.copy_from_slice(&body[..8]);
                Event::Ack(self.channel, u64::from_le_bytes(b))
            }
            _ => Event::Credit(
                self.channel,
                u32::from_le_bytes([body[0], body[1], body[2], body[3]]),
            ),
        };
        (used, ev)
    }
}

impl Default for Parser {
    fn default() -> Self {
        Self::new()
    }
}
