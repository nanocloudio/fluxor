// Contract: encoded — the record stream on the `AudioEncoded` and
// `VideoEncoded` content types.
//
// Layer: contracts (public, stable).
//
// Three records, all little-endian:
//
//   STREAM  [kind=1][codec:u8][packing:u8][channels:u8]
//           [clock_rate:u32][config_len:u32][config: config_len bytes]
//   UNIT    [kind=2][flags:u8][len:u32][pts:i64][pts_minus_dts:i32]
//           [payload: len bytes]
//   END     [kind=3]
//
// THE STREAM DESCRIBES ITSELF. Codec, packing, clock rate, channel count and
// the codec configuration (AudioSpecificConfig, avcC/hvcC, OpusHead) arrive in
// a `STREAM` record before the first unit. A compose-time fact cannot say what
// a demuxer will find in a file or what an RTP peer negotiated, so the runtime
// truth is in-band; the `audio.encoded` / `video.encoded` port facts are the
// build-time check on top of it. The codec and packing bytes are positions in
// `fluxor_contracts::vocabulary::CODECS` / `PACKINGS`, pinned against the
// constants below.
//
// SEQUENCE. A stream opens with `STREAM`. A `STREAM` after units starts a new
// stream — the next playlist entry, a renegotiated call — and a consumer
// resets on it. `END` closes the stream and tells a decoder to flush what it
// holds for reordering; that is distinct from the channel going quiet. A
// `UNIT` before any `STREAM` is a fault. `Sequence` below enforces all of it.
//
// UNITS MAY BE FRAGMENTED. An access unit is one or more contiguous `UNIT`
// records; every fragment but the last sets `CONTINUES`. A 1080p keyframe is
// hundreds of kilobytes — more than a small target's ring, and more than a
// consumer should have to hold to start decoding — and an MPEG-TS video PES
// does not even know its own length up front. Fragments repeat the unit's
// `pts` and `pts_minus_dts`; `KEY` and `DISCONTINUITY` are set on the first
// fragment only. A producer splits at NAL boundaries where it can. `STREAM`
// or `END` between fragments is a fault.
//
// FLAGS.
//   KEY            — the unit decodes without earlier units. Every audio unit
//                    carries it.
//   DISCONTINUITY  — units before this one were lost; a decoder conceals.
//   CONTINUES      — more fragments of this unit follow.
//   TRUNCATED      — on a unit's last fragment only: the unit lost data in
//                    flight and must be discarded, not decoded.
//
// TIME. `pts` is presentation time in ticks at the stream's `clock_rate`,
// signed because edit lists and codec delay (Opus pre-skip) put the first
// presented sample after time zero. `pts - pts_minus_dts` is the decode time;
// zero for streams without reordering, which is every audio codec and every
// RTP source. Units arrive in decode order. Ticks are never normalised to a
// common unit: on a target without a divide unit that is a software 64-bit
// division per unit, sixty-four passes of shift-and-subtract through
// `__aeabi_uldivmod`, and every consumer wants the stream's own clock anyway —
// an RTP timestamp is ticks at the payload clock, and a decoder counts samples.
//
// WRITING AND READING. A producer writes each record whole: in one write, or
// as a header and then its payload back to back with nothing between them
// (`write_unit_header`), and never abandons one partway. Both content types
// are `Streamed`: a write is all-or-nothing, but a read may return any split
// of the byte stream. A consumer may read a record whole: it keeps a carry
// buffer, appends what it reads, and calls `parse` until it answers
// `NeedMore`, then compacts, the shape `gpu_pump` uses for `GpuCommand`. Or
// it may read piecewise, with no record-sized buffer: `parse_header` decodes
// a record's fixed header (at most `UNIT_HEADER` bytes, which is all a
// consumer holds while a header is incomplete) and says how many payload
// bytes follow, which the consumer then takes as they arrive, straight to
// wherever they go. `Sequence::admit_header` applies the record-order rules
// from the header alone, since they read nothing else. A `STREAM` read
// piecewise is checked with `stream_is_valid` once its configuration is in.
// Records are never interleaved from two producers: the composer refuses
// fan-in onto an encoded input port.
//
// RECOVERY. A fault whose record boundary is intact (`BadFlags`, `Oversize`,
// `BadStream`, `Sequence`) need not end the reader: it may skip that record
// by `record_len`, call `Sequence::resync`, and discard every record until
// the next `STREAM`, which the sequence then admits as a new stream. While
// `Sequence::is_discarding`, a reader skips each record by `record_len`
// without reading its payload or counting it. A reader may refuse a skip it
// judges too long (an `Oversize` record declares up to 4 GiB), and then
// treats the boundary as lost. `UnknownKind` loses the boundary: no length
// can be read, and the stream is over for that reader.
//
// RECORD BOUND. A producer whose output declares `record_limit_param` writes
// no record larger than the figure the composer writes there, the smallest
// any consumer of the port accepts (`docs/architecture/pipeline.md`, record
// bounds). It splits a unit into fragments to stay inside it.
//
// Geometry and sample rate are not in the record. They are properties of the
// bitstream (SPS, VP8 keyframe header, AudioSpecificConfig) and a decoder
// reads them there; a second copy here could only disagree with it.

/// Record kinds.
use crate::wire::le;

pub const KIND_STREAM: u8 = 1;
pub const KIND_UNIT: u8 = 2;
pub const KIND_END: u8 = 3;

/// Fixed header bytes of each record.
pub const STREAM_HEADER: usize = 12;
pub const UNIT_HEADER: usize = 18;
pub const END_LEN: usize = 1;

/// Codec wire bytes — positions in `vocabulary::CODECS`.
pub const CODEC_PCMU: u8 = 0;
pub const CODEC_AAC: u8 = 1;
pub const CODEC_MP3: u8 = 2;
pub const CODEC_OPUS: u8 = 3;
pub const CODEC_H264: u8 = 4;
pub const CODEC_H265: u8 = 5;
pub const CODEC_VP8: u8 = 6;
pub const CODEC_PCMA: u8 = 7;
/// Number of allocated codec bytes.
pub const CODEC_COUNT: u8 = 8;

/// Packing wire bytes — positions in `vocabulary::PACKINGS`.
pub const PACKING_RAW: u8 = 0;
pub const PACKING_FRAMED: u8 = 1;
pub const PACKING_ANNEXB: u8 = 2;
pub const PACKING_LENGTH_PREFIXED: u8 = 3;

/// `UNIT` flags.
pub const FLAG_KEY: u8 = 0x01;
pub const FLAG_DISCONTINUITY: u8 = 0x02;
pub const FLAG_CONTINUES: u8 = 0x04;
pub const FLAG_TRUNCATED: u8 = 0x08;
const FLAGS_KNOWN: u8 = FLAG_KEY | FLAG_DISCONTINUITY | FLAG_CONTINUES | FLAG_TRUNCATED;
/// Flags a fragment after the first may carry.
const FLAGS_LATER_FRAGMENT: u8 = FLAG_CONTINUES | FLAG_TRUNCATED;

/// Whether `codec` is an audio codec (`AudioEncoded`).
pub const fn is_audio(codec: u8) -> bool {
    matches!(
        codec,
        CODEC_PCMU | CODEC_AAC | CODEC_MP3 | CODEC_OPUS | CODEC_PCMA
    )
}

/// Whether `codec` is a video codec (`VideoEncoded`).
pub const fn is_video(codec: u8) -> bool {
    matches!(codec, CODEC_H264 | CODEC_H265 | CODEC_VP8)
}

/// Whether a `STREAM` description is one this contract admits: a known codec
/// in a packing it can take, a non-zero clock, a channel count for audio and
/// none for video, and the configuration the packing requires.
///
/// Checked by producers before writing and by consumers on receipt, so a
/// description that no consumer could honour never reaches one.
pub fn stream_is_valid(
    codec: u8,
    packing: u8,
    channels: u8,
    clock_rate: u32,
    config: &[u8],
) -> bool {
    if clock_rate == 0 {
        return false;
    }
    if is_audio(codec) && channels == 0 || is_video(codec) && channels != 0 {
        return false;
    }
    match (codec, packing) {
        (CODEC_PCMU | CODEC_PCMA, PACKING_RAW) => config.is_empty(),
        // Raw AAC is undecodable without its AudioSpecificConfig (two bytes at
        // minimum); ADTS carries the same facts in every frame header.
        (CODEC_AAC, PACKING_RAW) => config.len() >= 2,
        (CODEC_AAC, PACKING_FRAMED) => config.is_empty(),
        (CODEC_MP3, PACKING_FRAMED) => config.is_empty(),
        // RFC 7587 carries no OpusHead: absent means mapping family 0 with the
        // channel count above and no pre-skip. A file's OpusHead is the 19-byte
        // RFC 7845 identification header.
        (CODEC_OPUS, PACKING_RAW) => {
            config.is_empty() || (config.len() >= 19 && &config[..8] == b"OpusHead")
        }
        (CODEC_H264 | CODEC_H265, PACKING_ANNEXB) => config.is_empty(),
        // The length-prefix width and the parameter sets live in the
        // decoder configuration record: avcC is at least 7 bytes, hvcC 23.
        (CODEC_H264, PACKING_LENGTH_PREFIXED) => config.len() >= 7,
        (CODEC_H265, PACKING_LENGTH_PREFIXED) => config.len() >= 23,
        (CODEC_VP8, PACKING_RAW) => config.is_empty(),
        _ => false,
    }
}

/// A stream description, borrowing its configuration from the read buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stream<'a> {
    pub codec: u8,
    pub packing: u8,
    pub channels: u8,
    pub clock_rate: u32,
    pub config: &'a [u8],
}

/// One access-unit fragment, borrowing its payload from the read buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unit<'a> {
    pub flags: u8,
    pub pts: i64,
    pub pts_minus_dts: i32,
    pub payload: &'a [u8],
}

impl Unit<'_> {
    /// Whether this is the unit's last fragment.
    pub const fn is_last(&self) -> bool {
        self.flags & FLAG_CONTINUES == 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Record<'a> {
    Stream(Stream<'a>),
    Unit(Unit<'a>),
    End,
}

/// Why a record cannot be read. `UnknownKind` loses the record boundary and
/// ends the stream for the reader. After any other the boundary is intact:
/// the reader may skip the record by [`record_len`] and discard to the next
/// `STREAM` ([`Sequence::resync`]), or end the stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// A kind byte outside `KIND_*`.
    UnknownKind,
    /// A `STREAM` that `stream_is_valid` refuses.
    BadStream,
    /// Unknown flag bits, or `TRUNCATED` together with `CONTINUES`.
    BadFlags,
    /// A record declaring more bytes than the reader can ever hold.
    Oversize,
    /// A record out of order: a unit before any stream, a stream or end
    /// inside a fragmented unit, or a fragment that disagrees with its unit.
    Sequence,
}

/// The outcome of `parse`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Parse<'a> {
    /// A whole record, and how many bytes of the buffer it occupied.
    Record {
        record: Record<'a>,
        consumed: usize,
    },
    /// The buffer ends inside a record; read more and call again.
    NeedMore,
    Fault(Fault),
}

/// Parse the record at the front of `buf`.
///
/// `capacity` is the size of the caller's carry buffer: a record whose
/// declared length cannot fit it would leave the reader waiting forever, so
/// it is refused as `Oversize` as soon as its header is readable.
pub fn parse(buf: &[u8], capacity: usize) -> Parse<'_> {
    let Some(&kind) = buf.first() else {
        return Parse::NeedMore;
    };
    match kind {
        KIND_STREAM => {
            if buf.len() < STREAM_HEADER {
                return Parse::NeedMore;
            }
            let config_len = le::read_u32(buf, 8) as usize;
            let Some(total) = STREAM_HEADER.checked_add(config_len) else {
                return Parse::Fault(Fault::Oversize);
            };
            if total > capacity {
                return Parse::Fault(Fault::Oversize);
            }
            if buf.len() < total {
                return Parse::NeedMore;
            }
            let stream = Stream {
                codec: buf[1],
                packing: buf[2],
                channels: buf[3],
                clock_rate: le::read_u32(buf, 4),
                config: &buf[STREAM_HEADER..total],
            };
            if !stream_is_valid(
                stream.codec,
                stream.packing,
                stream.channels,
                stream.clock_rate,
                stream.config,
            ) {
                return Parse::Fault(Fault::BadStream);
            }
            Parse::Record {
                record: Record::Stream(stream),
                consumed: total,
            }
        }
        KIND_UNIT => {
            if buf.len() < UNIT_HEADER {
                return Parse::NeedMore;
            }
            let flags = buf[1];
            if !flags_valid(flags) {
                return Parse::Fault(Fault::BadFlags);
            }
            let len = le::read_u32(buf, 2) as usize;
            let Some(total) = UNIT_HEADER.checked_add(len) else {
                return Parse::Fault(Fault::Oversize);
            };
            if total > capacity {
                return Parse::Fault(Fault::Oversize);
            }
            if buf.len() < total {
                return Parse::NeedMore;
            }
            let mut pts = [0u8; 8];
            pts.copy_from_slice(&buf[6..14]);
            let unit = Unit {
                flags,
                pts: i64::from_le_bytes(pts),
                pts_minus_dts: le::read_u32(buf, 14) as i32,
                payload: &buf[UNIT_HEADER..total],
            };
            Parse::Record {
                record: Record::Unit(unit),
                consumed: total,
            }
        }
        KIND_END => Parse::Record {
            record: Record::End,
            consumed: END_LEN,
        },
        _ => Parse::Fault(Fault::UnknownKind),
    }
}

/// A record's fixed header, decoded without its payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Header {
    /// A `STREAM`'s fixed fields; `config_len` configuration bytes follow.
    Stream {
        codec: u8,
        packing: u8,
        channels: u8,
        clock_rate: u32,
        config_len: u32,
    },
    /// A `UNIT`'s fixed fields; `len` payload bytes follow.
    Unit {
        flags: u8,
        len: u32,
        pts: i64,
        pts_minus_dts: i32,
    },
    End,
}

impl Header {
    /// The record's kind byte.
    pub const fn kind(&self) -> u8 {
        match self {
            Header::Stream { .. } => KIND_STREAM,
            Header::Unit { .. } => KIND_UNIT,
            Header::End => KIND_END,
        }
    }

    /// Bytes of the fixed header.
    pub const fn header_len(&self) -> usize {
        match self {
            Header::Stream { .. } => STREAM_HEADER,
            Header::Unit { .. } => UNIT_HEADER,
            Header::End => END_LEN,
        }
    }

    /// Bytes that follow the header: the configuration or the payload.
    pub const fn body_len(&self) -> u32 {
        match self {
            Header::Stream { config_len, .. } => *config_len,
            Header::Unit { len, .. } => *len,
            Header::End => 0,
        }
    }

    /// The header of a record already parsed whole.
    pub const fn of(record: &Record<'_>) -> Self {
        match record {
            Record::Stream(s) => Header::Stream {
                codec: s.codec,
                packing: s.packing,
                channels: s.channels,
                clock_rate: s.clock_rate,
                config_len: s.config.len() as u32,
            },
            Record::Unit(u) => Header::Unit {
                flags: u.flags,
                len: u.payload.len() as u32,
                pts: u.pts,
                pts_minus_dts: u.pts_minus_dts,
            },
            Record::End => Header::End,
        }
    }
}

/// The outcome of `parse_header`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderParse {
    /// A whole header; its payload starts `header.header_len()` bytes in.
    Header(Header),
    /// The buffer ends inside the header; read more and call again.
    NeedMore,
    Fault(Fault),
}

/// Decode the header of the record at the front of `buf`, for a consumer
/// that takes the payload piecewise.
///
/// The faults are `parse`'s, judged on the same bytes: `UnknownKind`,
/// `BadFlags`, and `Oversize` for a record larger than `capacity`, the
/// largest record the consumer accepts. A `STREAM`'s description is not
/// judged here, since `stream_is_valid` reads its configuration: a consumer
/// checks it once the `config_len` bytes are in, and refuses it as
/// `BadStream`.
pub fn parse_header(buf: &[u8], capacity: usize) -> HeaderParse {
    let Some(&kind) = buf.first() else {
        return HeaderParse::NeedMore;
    };
    let (header, body) = match kind {
        KIND_STREAM => {
            if buf.len() < STREAM_HEADER {
                return HeaderParse::NeedMore;
            }
            let config_len = le::read_u32(buf, 8);
            (
                Header::Stream {
                    codec: buf[1],
                    packing: buf[2],
                    channels: buf[3],
                    clock_rate: le::read_u32(buf, 4),
                    config_len,
                },
                config_len,
            )
        }
        KIND_UNIT => {
            if buf.len() < UNIT_HEADER {
                return HeaderParse::NeedMore;
            }
            let flags = buf[1];
            if !flags_valid(flags) {
                return HeaderParse::Fault(Fault::BadFlags);
            }
            let len = le::read_u32(buf, 2);
            let mut pts = [0u8; 8];
            pts.copy_from_slice(&buf[6..14]);
            (
                Header::Unit {
                    flags,
                    len,
                    pts: i64::from_le_bytes(pts),
                    pts_minus_dts: le::read_u32(buf, 14) as i32,
                },
                len,
            )
        }
        KIND_END => return HeaderParse::Header(Header::End),
        _ => return HeaderParse::Fault(Fault::UnknownKind),
    };
    match header.header_len().checked_add(body as usize) {
        Some(total) if total <= capacity => HeaderParse::Header(header),
        _ => HeaderParse::Fault(Fault::Oversize),
    }
}

/// The length of the record at the front of `buf`, header and declared body,
/// read from the header bytes alone, whether or not the record is one a
/// reader admits. `None` for an unknown kind or a header not yet whole. A
/// reader skips a refused record by it (RECOVERY above).
pub fn record_len(buf: &[u8]) -> Option<u64> {
    match *buf.first()? {
        KIND_STREAM if buf.len() >= STREAM_HEADER => {
            Some(STREAM_HEADER as u64 + u64::from(le::read_u32(buf, 8)))
        }
        KIND_UNIT if buf.len() >= UNIT_HEADER => {
            Some(UNIT_HEADER as u64 + u64::from(le::read_u32(buf, 2)))
        }
        KIND_END => Some(END_LEN as u64),
        _ => None,
    }
}

/// Whether `flags` are ones a `UNIT` may carry.
const fn flags_valid(flags: u8) -> bool {
    flags & !FLAGS_KNOWN == 0 && !(flags & FLAG_TRUNCATED != 0 && flags & FLAG_CONTINUES != 0)
}

/// Write a `STREAM` record. `None` when `out` is too small or the description
/// is one `stream_is_valid` refuses — never a partial record.
pub fn write_stream(
    out: &mut [u8],
    codec: u8,
    packing: u8,
    channels: u8,
    clock_rate: u32,
    config: &[u8],
) -> Option<usize> {
    if !stream_is_valid(codec, packing, channels, clock_rate, config) {
        return None;
    }
    let total = STREAM_HEADER.checked_add(config.len())?;
    if out.len() < total {
        return None;
    }
    out[0] = KIND_STREAM;
    out[1] = codec;
    out[2] = packing;
    out[3] = channels;
    out[4..8].copy_from_slice(&clock_rate.to_le_bytes());
    out[8..12].copy_from_slice(&(config.len() as u32).to_le_bytes());
    out[STREAM_HEADER..total].copy_from_slice(config);
    Some(total)
}

/// Write just a `UNIT` header, for a producer that sends the header and the
/// payload as separate writes of one record — a video fragment already sitting
/// in a decoder or DMA buffer is not worth copying to frame. The two writes
/// must go to the channel back to back; `write_unit` is the single-buffer form.
pub fn write_unit_header(
    out: &mut [u8],
    flags: u8,
    len: u32,
    pts: i64,
    pts_minus_dts: i32,
) -> Option<usize> {
    if !flags_valid(flags) || out.len() < UNIT_HEADER {
        return None;
    }
    out[0] = KIND_UNIT;
    out[1] = flags;
    out[2..6].copy_from_slice(&len.to_le_bytes());
    out[6..14].copy_from_slice(&pts.to_le_bytes());
    out[14..18].copy_from_slice(&pts_minus_dts.to_le_bytes());
    Some(UNIT_HEADER)
}

/// Write a whole `UNIT` record. `None` when `out` cannot hold it.
pub fn write_unit(
    out: &mut [u8],
    flags: u8,
    pts: i64,
    pts_minus_dts: i32,
    payload: &[u8],
) -> Option<usize> {
    let total = UNIT_HEADER.checked_add(payload.len())?;
    if out.len() < total || payload.len() > u32::MAX as usize {
        return None;
    }
    write_unit_header(out, flags, payload.len() as u32, pts, pts_minus_dts)?;
    out[UNIT_HEADER..total].copy_from_slice(payload);
    Some(total)
}

/// Write an `END` record.
pub fn write_end(out: &mut [u8]) -> Option<usize> {
    let slot = out.first_mut()?;
    *slot = KIND_END;
    Some(END_LEN)
}

/// Where a reader is in the record sequence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Position {
    /// No stream is open.
    Closed,
    /// A stream is open, between units.
    BetweenUnits,
    /// Inside a fragmented unit with this `pts` and `pts_minus_dts`.
    InUnit { pts: i64, pts_minus_dts: i32 },
    /// After a fault: every record until the next `STREAM` is discarded.
    Discarding,
}

/// The record-order rules, enforced. A consumer admits every parsed record
/// through one of these; after a `Fault` it either ends the stream or
/// [`Sequence::resync`]s to the next `STREAM`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sequence {
    at: Position,
}

impl Default for Sequence {
    fn default() -> Self {
        Self::new()
    }
}

impl Sequence {
    pub const fn new() -> Self {
        Self {
            at: Position::Closed,
        }
    }

    /// Whether a stream is open.
    pub const fn is_open(&self) -> bool {
        !matches!(self.at, Position::Closed | Position::Discarding)
    }

    /// Discard to the next `STREAM`, after a fault whose record boundary is
    /// intact: until one arrives, `admit_header` refuses every other record
    /// as `Fault::Sequence`.
    pub fn resync(&mut self) {
        self.at = Position::Discarding;
    }

    /// Whether the sequence is discarding to the next `STREAM`: a reader
    /// skips each record by [`record_len`] meanwhile.
    pub const fn is_discarding(&self) -> bool {
        matches!(self.at, Position::Discarding)
    }

    /// Admit `record`, or refuse it as out of order.
    pub fn admit(&mut self, record: &Record<'_>) -> Result<(), Fault> {
        self.admit_header(&Header::of(record))
    }

    /// Admit the record `header` begins, or refuse it as out of order. The
    /// rules read only header fields, so a consumer reading piecewise admits
    /// a record as soon as its header is in.
    pub fn admit_header(&mut self, header: &Header) -> Result<(), Fault> {
        self.at = match (self.at, *header) {
            (Position::Discarding, Header::Stream { .. }) => Position::BetweenUnits,
            (Position::Discarding, _) => return Err(Fault::Sequence),
            (Position::InUnit { .. }, Header::Stream { .. } | Header::End) => {
                return Err(Fault::Sequence)
            }
            (_, Header::Stream { .. }) => Position::BetweenUnits,
            (Position::Closed, Header::Unit { .. }) => return Err(Fault::Sequence),
            (_, Header::End) => Position::Closed,
            (
                Position::BetweenUnits,
                Header::Unit {
                    flags,
                    pts,
                    pts_minus_dts,
                    ..
                },
            ) => {
                if flags & FLAG_CONTINUES == 0 {
                    Position::BetweenUnits
                } else {
                    Position::InUnit { pts, pts_minus_dts }
                }
            }
            (
                Position::InUnit {
                    pts: unit_pts,
                    pts_minus_dts: unit_offset,
                },
                Header::Unit {
                    flags,
                    pts,
                    pts_minus_dts,
                    ..
                },
            ) => {
                if flags & !FLAGS_LATER_FRAGMENT != 0
                    || pts != unit_pts
                    || pts_minus_dts != unit_offset
                {
                    return Err(Fault::Sequence);
                }
                if flags & FLAG_CONTINUES == 0 {
                    Position::BetweenUnits
                } else {
                    self.at
                }
            }
        };
        Ok(())
    }
}
