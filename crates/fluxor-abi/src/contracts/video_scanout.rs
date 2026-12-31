// Contract: video_scanout — a device-resident frame handed to a paced sink,
// and the sink's answer.
//
// Layer: contracts (public, stable).
//
// Two records, one per direction of a presentation hand-off:
//
//   - FRAME, on a `VideoScanout` edge: an exporter (a GPU provider) tells a
//     `display.scanout` sink that a frame is ready. The same record is the
//     payload of the GPU contract's `OUT_SURFACE`, so the producer sees
//     exactly what the sink was sent.
//   - OUTCOME, on a `VideoScanoutOutcome` edge: the sink tells the exporter
//     what became of one frame, and the exporter returns that to the
//     producer.
//
// AUTHORITY. Graph wiring selects the sink: an exporter forwards frames on
// its own `VideoScanout` port and takes outcomes on its own
// `VideoScanoutOutcome` port. No record names an owner, so no record can
// claim a different one.
//
// THE LEASE. `lease` is an opaque token minted by the exporter. It is not a
// handle the sink can use on any other channel, and it never carries the
// producer's view or fence handles. The exporter's broker resolves it: it
// keeps the frame's storage retained from the moment the frame is forwarded
// until the outcome naming the lease arrives, and only then lets the
// producer reclaim it. A sink that copies or scans out the frame does so
// through the exporter's device, on the device the lease belongs to; a sink
// on another device needs an explicit copy or readback adapter.
//
// Exporters count their leases alike. `provider_epoch` is the number an
// exporter's host gave it, which tells its frames from those of any other
// that they could be taken for: a provider beside it, or the same one before
// it was started again. It is 0 from an exporter that was given none.
//
// ORDER. A frame is forwarded only once the work that renders it has
// completed, so a sink never waits on, or polls for, a producer dependency
// of its own.
//
// TIME. `time` says when the frame is meant to be on the screen. A producer
// that sends its frames ahead of that is not at the mercy of when each was
// ready. The sink keeps the frame for the refresh of that time and answers it
// then; one that a later frame has overtaken by that refresh is answered
// `DISPOSITION_DROPPED`. The time is on the clock of the presentation group,
// or in the kernel's microseconds (`dev_micros`) for a sink that has no clock
// of its own. A sink keeps only a few frames, and reads no more while it does.
// A frame with no time (0) is shown as it comes, and so is every frame by a
// sink that cannot wait for a refresh.
//
// THE SET. A picture may leave holes for the surfaces it is shown over
// (`video_placement`). Its frame then says where each of them shows:
// `placement` bytes of records follow the frame record, one whole set. The
// sink moves those surfaces as it shows the frame, so a frame it does not show
// moves none. 0 says nothing about them, and they stay where they are; a frame
// that places nothing brings the set that says so. The exporter passes the
// records on as it was given them, and the sink checks them
// ([`placement_set`]).
//
// FRAME
//
//   [0..4]    magic           FRAME_MAGIC
//   [4..8]    placement       u32  bytes of the set that follows this
//                                  record: 0, or whole `video_placement`
//                                  records, PLACEMENT_MAX at most
//   [8..16]   lease           u64  opaque, exporter-minted
//   [16..20]  provider_epoch  u32  the exporter's number (THE LEASE)
//   [20..24]  device_epoch    u32  the exporter's device epoch
//   [24..28]  sink_generation u32  the sink configuration the frame targets
//   [28..32]  width           u32
//   [32..36]  height          u32
//   [36..40]  stride          u32  bytes per row
//   [40..44]  format          u32  the GPU contract's `FORMAT_*` id
//   [44..48]  colour_space    u32
//   [48..52]  damage_x        u32  the changed rectangle, inside the extent
//   [52..56]  damage_y        u32
//   [56..60]  damage_w        u32  at least 1
//   [60..64]  damage_h        u32  at least 1
//   [64..68]  sequence        u32  monotonic per exporter
//   [68..72]  transfer        u32  TRANSFER_* the exporter can serve
//   [72..80]  time            u64  presentation-group time in the sink
//                                  clock's units, or 0 for no timing intent
//
// OUTCOME
//
//   [0..4]    magic           OUTCOME_MAGIC
//   [4..6]    disposition     u16  DISPOSITION_*
//   [6]       completion      u8   COMPLETION_*: what "presented" meant
//   [7]       0               u8
//   [8..16]   lease           u64  echoed from the frame
//   [16..20]  sequence        u32  echoed from the frame
//   [20..24]  sink_generation u32  the sink's CURRENT generation
//   [24..28]  width           u32  the sink's current extent
//   [28..32]  height          u32
//   [32..36]  transfer        u32  the one TRANSFER_* mode actually used,
//                                  0 when nothing was transferred
//   [36..40]  0               u32
//   [40..48]  bytes           u64  bytes copied, read back or encoded
//
// Little-endian.
//
// GENERATIONS. A sink starts at generation 0 and advances it on every
// resize, reconfiguration or loss of its endpoint. A frame whose
// `sink_generation` is not current is answered `DISPOSITION_STALE` with the
// current generation and extent, which is how a producer learns the new
// configuration. An exporter whose device epoch changed drops every lease
// of the old epoch, and an outcome naming one is ignored.
//
// TRANSFER MODES. A demonstrated path fact, never a prediction from an API
// name. An exporter offers the modes it can serve; the sink reports the one
// it used. `TRANSFER_UNPROVEN` (no bit) is the honest value of anything not
// measured, and a frame record is never rewritten after it is sent to claim
// what a sink later observed.

use crate::contracts::video_placement::{Set, LAYERS_MAX, RECORD_SIZE};
use crate::wire::le;

/// `"VSFR"`.
pub const FRAME_MAGIC: u32 = u32::from_le_bytes(*b"VSFR");
/// `"VSOC"`.
pub const OUTCOME_MAGIC: u32 = u32::from_le_bytes(*b"VSOC");

pub const FRAME_LEN: usize = 80;
pub const OUTCOME_LEN: usize = 48;
/// Bytes of the longest set a frame brings.
pub const PLACEMENT_MAX: usize = LAYERS_MAX * RECORD_SIZE;
/// Bytes of the longest frame, its set included.
pub const FRAME_MAX: usize = FRAME_LEN + PLACEMENT_MAX;

/// Byte offsets of a frame record.
pub mod frame {
    pub const MAGIC: usize = 0;
    pub const PLACEMENT: usize = 4;
    pub const LEASE: usize = 8;
    pub const PROVIDER_EPOCH: usize = 16;
    pub const DEVICE_EPOCH: usize = 20;
    pub const SINK_GENERATION: usize = 24;
    pub const WIDTH: usize = 28;
    pub const HEIGHT: usize = 32;
    pub const STRIDE: usize = 36;
    pub const FORMAT: usize = 40;
    pub const COLOUR_SPACE: usize = 44;
    pub const DAMAGE_X: usize = 48;
    pub const DAMAGE_Y: usize = 52;
    pub const DAMAGE_W: usize = 56;
    pub const DAMAGE_H: usize = 60;
    pub const SEQUENCE: usize = 64;
    pub const TRANSFER: usize = 68;
    pub const TIME: usize = 72;
}

/// Byte offsets of an outcome record.
pub mod outcome {
    pub const MAGIC: usize = 0;
    pub const DISPOSITION: usize = 4;
    pub const COMPLETION: usize = 6;
    pub const LEASE: usize = 8;
    pub const SEQUENCE: usize = 16;
    pub const SINK_GENERATION: usize = 20;
    pub const WIDTH: usize = 24;
    pub const HEIGHT: usize = 28;
    pub const TRANSFER: usize = 32;
    pub const BYTES: usize = 40;
}

/// No stronger claim has been measured.
pub const TRANSFER_UNPROVEN: u32 = 0;
/// The sink consumes the same storage.
pub const TRANSFER_ZERO_COPY: u32 = 1 << 0;
/// The pixels crossed into CPU-visible memory before presentation; the copy
/// cost is real and reported.
pub const TRANSFER_READBACK_COPY: u32 = 1 << 1;
/// A device-local copy reached sink-owned storage with no CPU-visible
/// pixels. Not zero-copy, and not a readback.
pub const TRANSFER_DEVICE_COPY: u32 = 1 << 2;
/// Every allocated transfer bit.
pub const TRANSFER_ALL: u32 = TRANSFER_ZERO_COPY | TRANSFER_READBACK_COPY | TRANSFER_DEVICE_COPY;

/// The frame was presented; `completion` says how far.
pub const DISPOSITION_PRESENTED: u16 = 1;
/// The frame targeted a sink generation that is no longer current.
pub const DISPOSITION_STALE: u16 = 2;
/// The sink did not present the frame: it was superseded, or the endpoint
/// was lost before it could be shown.
pub const DISPOSITION_DROPPED: u16 = 3;
/// The sink could not consume the frame: its format, extent or transfer
/// modes are outside what the sink takes.
pub const DISPOSITION_REFUSED: u16 = 4;

/// Nothing was presented.
pub const COMPLETION_NONE: u8 = 0;
/// Queued to the endpoint's presentation path.
pub const COMPLETION_QUEUED: u8 = 1;
/// Accepted by a compositor that will show it.
pub const COMPLETION_COMPOSITED: u8 = 2;
/// Physically displayed.
pub const COMPLETION_DISPLAYED: u8 = 3;

/// A decoded frame record.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Frame {
    /// Bytes of the set behind the record, 0 for none.
    pub placement: u32,
    pub lease: u64,
    pub provider_epoch: u32,
    pub device_epoch: u32,
    pub sink_generation: u32,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub format: u32,
    pub colour_space: u32,
    pub damage: [u32; 4],
    pub sequence: u32,
    pub transfer: u32,
    pub time: u64,
}

impl Frame {
    #[must_use]
    pub fn encode(&self) -> [u8; FRAME_LEN] {
        let mut b = [0u8; FRAME_LEN];
        le::put_u32(&mut b, frame::MAGIC, FRAME_MAGIC);
        le::put_u32(&mut b, frame::PLACEMENT, self.placement);
        le::put_u64(&mut b, frame::LEASE, self.lease);
        le::put_u32(&mut b, frame::PROVIDER_EPOCH, self.provider_epoch);
        le::put_u32(&mut b, frame::DEVICE_EPOCH, self.device_epoch);
        le::put_u32(&mut b, frame::SINK_GENERATION, self.sink_generation);
        le::put_u32(&mut b, frame::WIDTH, self.width);
        le::put_u32(&mut b, frame::HEIGHT, self.height);
        le::put_u32(&mut b, frame::STRIDE, self.stride);
        le::put_u32(&mut b, frame::FORMAT, self.format);
        le::put_u32(&mut b, frame::COLOUR_SPACE, self.colour_space);
        le::put_u32(&mut b, frame::DAMAGE_X, self.damage[0]);
        le::put_u32(&mut b, frame::DAMAGE_Y, self.damage[1]);
        le::put_u32(&mut b, frame::DAMAGE_W, self.damage[2]);
        le::put_u32(&mut b, frame::DAMAGE_H, self.damage[3]);
        le::put_u32(&mut b, frame::SEQUENCE, self.sequence);
        le::put_u32(&mut b, frame::TRANSFER, self.transfer);
        le::put_u64(&mut b, frame::TIME, self.time);
        b
    }

    /// Decode and check a frame record: magic, a set that measures, a
    /// non-empty extent, damage inside it, and transfer bits that are
    /// allocated. The set itself is [`placement_set`]'s.
    #[must_use]
    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < FRAME_LEN {
            return None;
        }
        whole_len(b)?;
        let f = Self {
            placement: le::u32_at(b, frame::PLACEMENT)?,
            lease: le::u64_at(b, frame::LEASE)?,
            provider_epoch: le::u32_at(b, frame::PROVIDER_EPOCH)?,
            device_epoch: le::u32_at(b, frame::DEVICE_EPOCH)?,
            sink_generation: le::u32_at(b, frame::SINK_GENERATION)?,
            width: le::u32_at(b, frame::WIDTH)?,
            height: le::u32_at(b, frame::HEIGHT)?,
            stride: le::u32_at(b, frame::STRIDE)?,
            format: le::u32_at(b, frame::FORMAT)?,
            colour_space: le::u32_at(b, frame::COLOUR_SPACE)?,
            damage: [
                le::u32_at(b, frame::DAMAGE_X)?,
                le::u32_at(b, frame::DAMAGE_Y)?,
                le::u32_at(b, frame::DAMAGE_W)?,
                le::u32_at(b, frame::DAMAGE_H)?,
            ],
            sequence: le::u32_at(b, frame::SEQUENCE)?,
            transfer: le::u32_at(b, frame::TRANSFER)?,
            time: le::u64_at(b, frame::TIME)?,
        };
        if f.width == 0 || f.height == 0 || f.transfer & !TRANSFER_ALL != 0 {
            return None;
        }
        if !damage_fits(f.damage, f.width, f.height) {
            return None;
        }
        Some(f)
    }
}

/// Whether `len` bytes can be a frame's set: none, or whole records and no
/// more of them than a set has.
#[must_use]
pub const fn placement_fits(len: usize) -> bool {
    len <= PLACEMENT_MAX && len.is_multiple_of(RECORD_SIZE)
}

/// The bytes of the frame `b` begins, its set included. Its first eight say
/// so; `None` for fewer, for another record, and for a set that does not
/// measure.
#[must_use]
pub fn whole_len(b: &[u8]) -> Option<usize> {
    if le::u32_at(b, frame::MAGIC)? != FRAME_MAGIC {
        return None;
    }
    let placement = le::u32_at(b, frame::PLACEMENT)? as usize;
    placement_fits(placement).then_some(FRAME_LEN + placement)
}

/// The set in `records`, the `placement` bytes behind a frame record. `None`
/// for one that is to place nothing because it is spoilt: a record is refused
/// (`video_placement`), or the set ends anywhere but at its last one.
#[must_use]
pub fn placement_set(records: &[u8]) -> Option<Set> {
    let mut set = Set::EMPTY;
    let mut ended = false;
    let mut rest = records;
    while let Some((record, behind)) = rest.split_first_chunk::<RECORD_SIZE>() {
        // One behind the end would begin another set.
        if ended {
            return None;
        }
        ended = set.take(record);
        rest = behind;
    }
    (ended && rest.is_empty() && !set.spoilt()).then_some(set)
}

/// Whether a damage rectangle is non-empty and lies inside `width × height`.
#[must_use]
pub const fn damage_fits(d: [u32; 4], width: u32, height: u32) -> bool {
    if d[2] == 0 || d[3] == 0 {
        return false;
    }
    match (d[0].checked_add(d[2]), d[1].checked_add(d[3])) {
        (Some(r), Some(b)) => r <= width && b <= height,
        _ => false,
    }
}

/// A decoded outcome record.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    pub disposition: u16,
    pub completion: u8,
    pub lease: u64,
    pub sequence: u32,
    pub sink_generation: u32,
    pub width: u32,
    pub height: u32,
    pub transfer: u32,
    pub bytes: u64,
}

impl Outcome {
    #[must_use]
    pub fn encode(&self) -> [u8; OUTCOME_LEN] {
        let mut b = [0u8; OUTCOME_LEN];
        le::put_u32(&mut b, outcome::MAGIC, OUTCOME_MAGIC);
        le::put_u16(&mut b, outcome::DISPOSITION, self.disposition);
        b[outcome::COMPLETION] = self.completion;
        le::put_u64(&mut b, outcome::LEASE, self.lease);
        le::put_u32(&mut b, outcome::SEQUENCE, self.sequence);
        le::put_u32(&mut b, outcome::SINK_GENERATION, self.sink_generation);
        le::put_u32(&mut b, outcome::WIDTH, self.width);
        le::put_u32(&mut b, outcome::HEIGHT, self.height);
        le::put_u32(&mut b, outcome::TRANSFER, self.transfer);
        le::put_u64(&mut b, outcome::BYTES, self.bytes);
        b
    }

    /// Decode and check an outcome record. A presented frame names exactly
    /// one transfer mode and a completion; any other disposition names
    /// neither.
    #[must_use]
    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < OUTCOME_LEN || le::u32_at(b, outcome::MAGIC)? != OUTCOME_MAGIC {
            return None;
        }
        if b[7] != 0 || le::u32_at(b, 36)? != 0 {
            return None;
        }
        let o = Self {
            disposition: le::u16_at(b, outcome::DISPOSITION)?,
            completion: b[outcome::COMPLETION],
            lease: le::u64_at(b, outcome::LEASE)?,
            sequence: le::u32_at(b, outcome::SEQUENCE)?,
            sink_generation: le::u32_at(b, outcome::SINK_GENERATION)?,
            width: le::u32_at(b, outcome::WIDTH)?,
            height: le::u32_at(b, outcome::HEIGHT)?,
            transfer: le::u32_at(b, outcome::TRANSFER)?,
            bytes: le::u64_at(b, outcome::BYTES)?,
        };
        let presented = match o.disposition {
            DISPOSITION_PRESENTED => true,
            DISPOSITION_STALE | DISPOSITION_DROPPED | DISPOSITION_REFUSED => false,
            _ => return None,
        };
        let one_mode = o.transfer & !TRANSFER_ALL == 0 && o.transfer.count_ones() <= 1;
        let completed = matches!(
            o.completion,
            COMPLETION_QUEUED | COMPLETION_COMPOSITED | COMPLETION_DISPLAYED
        );
        let ok = if presented {
            one_mode && completed
        } else {
            o.transfer == TRANSFER_UNPROVEN && o.completion == COMPLETION_NONE
        };
        ok.then_some(o)
    }
}

const _: () = assert!(frame::TIME + 8 == FRAME_LEN);
const _: () = assert!(outcome::BYTES + 8 == OUTCOME_LEN);
