//! Public Fluxor contracts and shared vocabulary.
//!
//! Fluxor owns the wire-byte content-type table used by every module
//! manifest, its rate classes and framing, the channel table a carrier
//! declares, the isolation planner, the
//! boot memory map, the boot configuration and owner plan codecs, the
//! channel ring sizing rule, the state arena's carve rule, the params TLV,
//! the provisioning record and the references to it a module's params carry,
//! a host provider's argument words, the host lane a host provider is
//! reached over, the owner-log ring format, the power ladder a target
//! states with the rule that selects a sleep state from it, and the
//! operating states a node's policy names. Downstream
//! implementers — sibling projects authoring module manifests, host
//! tools — depend on this crate and use these names directly instead of
//! duplicating them.
//!
//! This crate is deliberately small and dependency-free so it can be
//! pulled in by anything that needs the vocabulary without dragging in
//! the kernel, platform code, or any chip/host feature.

#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod boot;
pub mod boot_config;
pub mod channel_table;
pub mod checksum;
pub mod core_map;
pub mod graph;
pub mod host_lane;
pub mod host_provider;
pub mod isolation;
mod le;
#[cfg(feature = "alloc")]
pub mod log_ring;
pub mod node_facts;
pub mod observability;
pub mod owner_plan;
pub mod params_tlv;
pub mod policy;
pub mod power;
#[cfg(feature = "alloc")]
pub mod provider_args;
pub mod provision;
pub mod ring_size;
pub mod state_arena;
pub mod vocabulary;

// ── Content type string→u8 mapping (single source of truth) ─────────────────
//
// Position in this table is the on-wire content_type byte used in every
// compiled module manifest and every wired edge. Manifest authors reference
// these names in `[[ports]].content_type`; tooling parses the name and writes
// the byte index. The kernel routes by byte, never by name.
//
// AV surface family:
//   - AudioSample  — decoded PCM audio
//   - AudioEncoded — encoded audio access units (Opus/MP3/AAC/G.711/...)
//   - VideoEncoded — encoded video access units (H.264/H.265/AV1/...)
//   - VideoDraw    — retained/replayable draw lists (UI, browser, dashboards)
//   - VideoRaster  — pixel frames
//   - VideoPlacement — the layers a drawn picture is shown over
//   - VideoScanout — present-ready output to a paced display sink
//   - MediaMuxed   — deliberate combined AV/timing/container streams
//
// Codec identity is deliberately NOT part of this table. Encoded surfaces
// are generic (AudioEncoded / VideoEncoded): a content type names a
// substitution surface, not an implementation enumeration, so per-codec
// forks are rejected at review. Codec identity travels in-band, in the
// stream's `STREAM` record (`crates/fluxor-abi/src/contracts/encoded.rs`), drawn from
// `vocabulary::CODECS`; a port that can carry only some codecs declares
// which in `[ports.facts]`, and the composer checks each edge. Whole encoded
// images ride OctetStream (magic-byte self-describing). See the vocabulary
// admission test in `docs/architecture/abi_layers.md`.

/// Content-type byte → friendly name. Single source of truth re-exported
/// by `fluxor-tools` so manifest parsing and compiled-config decoding
/// share one table. Position in this slice is the on-wire byte.
/// **Appending is safe; reordering or removing entries is a wire-format
/// break** that would silently mis-route every wired edge in every
/// existing config blob.
pub const CONTENT_TYPES: &[&str] = &[
    "OctetStream",
    "Cbor",
    "Json",
    "AudioSample",
    "TextPlain",
    "TextHtml",
    "VideoRaster",
    "MeshEvent",
    "MeshCommand",
    "MeshState",
    "MeshHandle",
    "InputEvent",
    "GestureMatch",
    "FmpMessage",
    "EthernetFrame",
    "HciMessage",
    "AudioEncoded",
    "VideoEncoded",
    "VideoDraw",
    "VideoScanout",
    "MediaMuxed",
    // WebSocket frame surface — header `{conn_id u32, opcode u8, fin u8,
    // payload_len u16}` followed by `payload_len` bytes. Carried on a port
    // when foundation/http (or another transport gateway) is configured to
    // fan out upgraded connections to a downstream module instead of
    // handling frames internally.
    "WsFrame",
    // Input surface primitive (see input_capability_surface.md §6).
    "InputBinaryState",
    // Generic event-timeline surfaces — variable-size packets carrying
    // event records with stream-time / t-state timestamps. Used to
    // bridge a compute core (e.g. an emulator core) to platform-
    // specific renderer modules without leaking the producer's
    // core-specific identity. Receivers parse the inner packet
    // shape; the surface itself only declares "frame-aligned event
    // stream, video flavour" or "frame-aligned event stream, audio
    // flavour".
    "EventTimelineVideo",
    "EventTimelineAudio",
    // Net protocol framing — `[msg_type:u8][len:u16 LE][payload]`
    // delivered atomically on a byte-stream channel. Used between
    // network stacks (IP, TLS, QUIC) and their consumers. Distinct
    // from `OctetStream` because consumers cannot parse it without
    // the per-frame TLV; auto-inserted tee/merge modules need this
    // discriminant to preserve frame boundaries during fan-out.
    "NetProto",
    // Per-class input event surfaces (see
    // docs/architecture/input_capability_surface.md). Each carries a
    // packed C-repr record on the wire — pointer/key/gamepad shapes
    // documented in `crates/fluxor-abi/src/contracts/input/*.rs`. The generic
    // "InputEvent" carries a driver's own record shape for a device
    // whose events fit none of the per-class surfaces; a graph wires
    // one of the per-class names below wherever one applies, so the
    // kernel and shell stay narrow.
    "PointerEvents",
    "KeyEvents",
    "GamepadEvents",
    // Pre-decoded MIDI channel-voice events — fixed 4-byte frame per
    // `crates/fluxor-abi/src/contracts/input/midi.rs`. Carries
    // `[event_kind, channel, data1, data2]`. Producers: browser Web
    // MIDI, a host's sequencer, class-compliant USB-MIDI hosts.
    "MidiEvents",
    // Observability telemetry envelope — fixed-layout `TelemetryRecord`
    // (`crates/fluxor-abi/src/contracts/telemetry.rs`) carrying one metric or span
    // signal. Module-scope telemetry flows on this content type to the
    // `observe` collector; logs ride `log_ring` separately. See
    // `standards/observability.md`.
    "Telemetry",
    // Runtime environment-plane descriptor — fixed 24-byte records per
    // `crates/fluxor-abi/src/contracts/input/surface_traits.rs`. The host
    // platform adapter publishes viewport / orientation / size-class /
    // input-modality / audio-config snapshots (`MSG_TRAITS`), and what it
    // has done to the surface (`MSG_CONDITIONS`), on this content type; a
    // module that wants to adapt to its surface wires an input port to
    // it. A module that ignores the stream keeps its static-config
    // behaviour, so the surface is purely additive.
    "SurfaceTraits",
    // Resolved presentation layout — the `presentation.layout` record per
    // `tools/src/presentation_resolver.rs`: per-control disposition (chrome /
    // content / bound / hidden), plane, flags, and a physical-button legend.
    // The `presentation_resolver` module emits it from a SurfaceTraits stream;
    // chrome/content renderers consume it. One record is written atomically:
    // a consumer applies a whole layout or none of it, never a mixture of
    // two surface states.
    "PresentationLayout",
    // Exchange records, request direction: a request HEAD (method, target,
    // headers, peer, response credit, the first body bytes), further BODY
    // records, CREDIT, ABORT and DATAGRAM — the layout in
    // `crates/fluxor-abi/src/contracts/exchange.rs`. Every record names its exchange by
    // a 14-byte id the requester chooses. Carried on a port where a requester
    // asks a provider anything: an HTTP server handing a route to an
    // application, a pipeline calling an endpoint, a producer publishing to a
    // broker or a table.
    "ExchangeRequest",
    // Exchange records, response direction: a response HEAD (status, content
    // type, headers, the first body bytes), further BODY records, CREDIT,
    // ABORT, DATAGRAM, and LINK for the provider's link to its backend. Each
    // echoes the id of the request it answers.
    "ExchangeResponse",
    // Control-plane store change surface — one record per key mutation,
    // emitted by the `storage.namespace` SUBSCRIBE stream. Payload
    // `{revision u64, kind u8, key_len u16, val_len u32}` followed by
    // `key_len + val_len` bytes, inside a mesh Event envelope. A watcher
    // routes on this byte to tell a store change from every other event
    // sharing its sink.
    "NamespaceChange",
    // Generic GPU work — the request stream of `crates/fluxor-abi/src/contracts/gpu.rs`
    // (query, resource, program, transfer, submission, fence, control and
    // surface records) flowing from a producer to a GPU provider.
    //
    // A distinct type rather than `OctetStream` because what a port speaks is
    // decided at graph construction, never by sniffing bytes: a port carrying
    // this stream is typed for it, and the record header's magic is then a
    // framing check rather than a discriminator.
    "GpuCommand",
    // Generic GPU outcomes — the reply half: acceptance, handles,
    // capabilities, readback bytes, surface leases and exactly one terminal
    // outcome per accepted request.
    "GpuOutcome",
    // A measured physical quantity — one reading per record, fixed layout:
    // `{sensor_id u16, flags u8, scale i8, seq u32, t_micros u64, value i64}`,
    // little-endian, value scaled by `10^scale`. The layout and the reasoning
    // behind it live with the contract, `crates/fluxor-abi/src/contracts/sensor.rs`;
    // fixed point rather than float so a reading evaluates identically on a die
    // with no FPU and in a deterministic expression VM.
    //
    // WHAT the quantity is — temperature, lux, pascals — and its unit are
    // CAPABILITY FACTS on the producing port, not bytes in the record, which is
    // what the tables in this file already say for other families: a content
    // type names a substitution surface, not an implementation enumeration. An
    // enumeration of quantities would also be unbounded — UCUM alone carries
    // some three hundred units — so the first sensor outside it would need the
    // `OctetStream` escape hatch this type exists to close. Facts also put the
    // check where it can act: the composer refuses a Celsius producer wired to
    // a lux consumer at build time, which no per-record byte can do.
    "SensorSample",
    // A BLOCK of samples per frame, rather than one reading: a radar's chirp
    // set, a microphone window, an IMU burst. The distinction from
    // `SensorSample` is not size, it is whether the consumer addresses
    // individual readings. A rule fires on a temperature; nothing useful fires
    // on one 12-bit ADC sample of an FMCW sweep, so the block is carried whole
    // and interpreted by something that knows the transform.
    //
    // The block's SHAPE — sample encoding, channel count, samples per channel —
    // is a capability fact on the producing port (`measurement.stream`), not
    // bytes in each frame. Same reasoning as `SensorSample`'s quantity: the
    // shape is constant for the life of a stream, so repeating it per frame
    // costs bandwidth to restate what the composer could have checked, and the
    // composer refusing a 3-channel producer wired to a 1-channel consumer at
    // build time is the check that can actually act.
    "MeasurementStream",
    // Text and composition records — what a platform's text machinery did
    // for an application that draws its own text fields: committed text, an
    // input method's preedit, deletions and selection moves, per
    // `crates/fluxor-abi/src/contracts/input/text.rs`. Keys stay on
    // `KeyEvents`; a key whose effect arrived here is flagged there.
    "TextEvents",
    // The accessibility tree of an application that draws its own controls —
    // node upserts, removals, focus and announcements in batches a mirror
    // applies atomically, per `crates/fluxor-abi/src/contracts/accessibility.rs`.
    // Flows from the application to a platform mirror.
    "AccessibilityTree",
    // What assistive technology did to a mirrored control — activate, focus,
    // set a value — and a mirror's request for the whole tree: fixed 12-byte
    // records flowing from the mirror back to the application.
    "AccessibilityActions",
    // What a `display.scanout` sink did with one `VideoScanout` frame —
    // presented and how far, stale, dropped or refused, the transfer mode it
    // used and its current configuration: fixed 48-byte records flowing from
    // the sink back to the exporter, per
    // `crates/fluxor-abi/src/contracts/video_scanout.rs`.
    "VideoScanoutOutcome",
    // An application's named controls — a hashed name the application chose,
    // a value, a seat and where the change came from: fixed 16-byte records
    // per `crates/fluxor-abi/src/contracts/input/control.rs`. What a binder
    // makes of device input, and what a remote peer or an agent sends one.
    "ControlEvents",
    // The state of a drawn document's inputs: the `ControlEvents` record
    // with an element id's hash for a name. A type of its own, so a
    // document's inputs reach an application only through a binding map.
    "ScreenEvents",
    // What a binder tells its application — which device paths a control is
    // bound to and what each prints, which device a seat last used, who sits
    // where: fixed 16-byte records per
    // `crates/fluxor-abi/src/contracts/input/binding.rs`.
    "BindingFacts",
    // What a binder acted on, with the host's clock, for a replay: fixed
    // 32-byte records per the same contract.
    "InputJournal",
    // The debounced state of a bank of up to 32 switches, sent whole when a
    // pin changes: fixed 8-byte records per
    // `crates/fluxor-abi/src/contracts/input/switches.rs`.
    "SwitchEvents",
    // Where a drawn picture leaves room for the surfaces it is shown over —
    // each raster input's rectangle, corners and part shown, one set of
    // records ahead of each frame: fixed 48-byte records per
    // `crates/fluxor-abi/src/contracts/video_placement.rs`.
    "VideoPlacement",
    // How much of a body has arrived, and how much there is where its source
    // said — beside the bytes, for what draws the progress: fixed 24-byte
    // records per `crates/fluxor-abi/src/contracts/transfer.rs`.
    "TransferProgress",
];

/// The `LEN`-byte records of `bytes`, in order: an exact-size iterator whose
/// length divides by the constant `LEN`, never by a runtime value, and whose
/// reads are checked — so a module that links it carries no panic.
pub(crate) fn records<const LEN: usize>(
    bytes: &[u8],
) -> impl ExactSizeIterator<Item = &[u8; LEN]> + Clone + '_ {
    (0..bytes.len() / LEN).map(move |i| {
        bytes
            .get(i * LEN..)
            .and_then(<[u8]>::first_chunk::<LEN>)
            .unwrap_or(&[0; LEN])
    })
}

/// The wire byte of content type `name`, for a compile-time constant: a name
/// the table does not hold fails the build.
#[must_use]
pub const fn content_type_byte(name: &str) -> u8 {
    let want = name.as_bytes();
    let mut i = 0;
    while i < CONTENT_TYPES.len() {
        let have = CONTENT_TYPES[i].as_bytes();
        if have.len() == want.len() {
            let mut k = 0;
            while k < have.len() && have[k] == want[k] {
                k += 1;
            }
            if k == have.len() {
                return i as u8;
            }
        }
        i += 1;
    }
    panic!("not a content type")
}

// ── Rate classes ────────────────────────────────────────────────────────────

/// Sustained-throughput class of a stream. Attached to content types
/// (defaults below) and overridable per wiring edge (`rate:`). The
/// config compiler validates each edge's granted ring against its
/// class floor at build time; the kernel derives per-step flow
/// budgets from it (`MODULE_FLOW_BUDGET`).
///
/// Deliberately does **not** derive `PartialOrd`/`Ord`: declaration
/// order here is wire-stable (see the on-wire byte mapping in
/// `kernel/config.rs`) and does not match the "how demanding is this
/// edge" severity order the config validator actually needs — notably
/// `Transaction` is declared last but ranks least-demanding after
/// `Control`. Use [`RateClass::severity`] for any comparison; a derived
/// `Ord` here would silently compare the wrong thing.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum RateClass {
    Control = 0,
    Audio = 1,
    Video = 2,
    Bulk = 3,
    /// Latency-sensitive request/response traffic. Kept distinct from
    /// media classes even though its initial byte-rate floor matches audio:
    /// transaction graphs should not have to claim an audio contract merely
    /// to opt into bounded flow pacing and stall detection.
    Transaction = 4,
}

impl RateClass {
    pub fn from_str_opt(s: &str) -> Option<RateClass> {
        match s {
            "control" => Some(Control),
            "audio" => Some(Audio),
            "video" => Some(Video),
            "bulk" => Some(Bulk),
            "transaction" => Some(Transaction),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Control => "control",
            Audio => "audio",
            Video => "video",
            Bulk => "bulk",
            Transaction => "transaction",
        }
    }
    /// How demanding this class is to provision for, least to most:
    /// `Control < Transaction < Audio < Video < Bulk`. The single
    /// source of truth for "does edge class A exceed cap B" — never
    /// compare `RateClass` values any other way.
    pub fn severity(&self) -> u8 {
        match self {
            Control => 0,
            Transaction => 1,
            Audio => 2,
            Video => 3,
            Bulk => 4,
        }
    }
    /// True if `self` demands more than `cap` allows.
    pub fn exceeds(&self, cap: RateClass) -> bool {
        self.severity() > cap.severity()
    }
}

use RateClass::{Audio, Bulk, Control, Transaction, Video};

/// Default rate class per content type — POSITION-PARALLEL with
/// `CONTENT_TYPES` (compile-time length guard below). These are
/// conservative floors, not aspirations: a class is what every edge
/// of that type must be provisioned for by default, so types with
/// legitimately slow uses default low and fast graphs override at
/// the edge. Notably `VideoRaster` defaults to `audio` (≈1 MB/s):
/// embedded image viewers stream one raster occasionally and must
/// not fail validation on small-profile targets; genuine motion-
/// raster pipelines declare `rate: video` on the edge.
pub const CONTENT_RATE_CLASS: &[RateClass] = &[
    Control, // OctetStream (carrier — class comes from the edge)
    Control, // Cbor
    Control, // Json
    Audio,   // AudioSample
    Control, // TextPlain
    Control, // TextHtml
    Audio,   // VideoRaster (see note above)
    Control, // MeshEvent
    Control, // MeshCommand
    Control, // MeshState
    Control, // MeshHandle
    Control, // InputEvent
    Control, // GestureMatch
    Control, // FmpMessage
    Audio,   // EthernetFrame (embedded NICs are legitimate slow users;
    // gigabit-class graphs override at the edge)
    Control, // HciMessage
    Audio,   // AudioEncoded
    Video,   // VideoEncoded
    Video,   // VideoDraw
    Video,   // VideoScanout
    Video,   // MediaMuxed
    Control, // WsFrame (bursty envelopes; streaming uses override)
    Control, // InputBinaryState
    Video,   // EventTimelineVideo
    Audio,   // EventTimelineAudio
    Audio,   // NetProto (same reasoning as EthernetFrame)
    Control, // PointerEvents
    Control, // KeyEvents
    Control, // GamepadEvents
    Control, // MidiEvents
    Control, // Telemetry
    Control, // SurfaceTraits
    Control, // PresentationLayout
    // Request and response envelopes are bursty control traffic by
    // default, on the same reasoning as WsFrame: one envelope per
    // request/response, not a sustained stream. A route that carries
    // bulk bodies (artefact push/pull, media upload) declares `rate:`
    // on the edge rather than reclassifying the type for everyone.
    Control, // ExchangeRequest
    Control, // ExchangeResponse
    // One record per key mutation — bursty control traffic, not a stream.
    Control, // NamespaceChange
    // Bulk by nature: uploads and readbacks move in runs of 64 KiB chunks, so
    // an edge provisioned for control traffic would throttle the transfer path
    // that the contract's bounded-chunk design exists to keep fast.
    Video, // GpuCommand
    Video, // GpuOutcome
    // One small record per reading, at sensor cadence — a temperature every
    // minute, a PIR on motion. Bursty control traffic, not a sustained stream; a
    // high-rate sampler declares `rate:` on the edge, as `VideoRaster` and
    // `EthernetFrame` do.
    Control, // SensorSample
    // A sustained stream at frame cadence, not bursty control traffic: a radar
    // at 10 Hz with three antennas is hundreds of kilobytes a second, and the
    // buffer sizing that follows from `Control` would stall it. A producer with
    // an unusual cadence still declares `rate:` on the edge.
    Bulk, // MeasurementStream
    // Typing cadence: a record per edit, a paste as a run of 1 KiB records.
    Control, // TextEvents
    // A batch per change to the drawn controls; a full tree only on resync.
    Control, // AccessibilityTree
    Control, // AccessibilityActions
    Control, // VideoScanoutOutcome
    // A record per change of something a person holds, like the device
    // events they come from.
    Control, // ControlEvents
    Control, // ScreenEvents
    Control, // BindingFacts
    Control, // InputJournal
    Control, // SwitchEvents
    // A few records a drawn frame, and none while the picture stands.
    Control, // VideoPlacement
    // A few records a second while a body arrives.
    Control, // TransferProgress
];

const _: () = assert!(CONTENT_RATE_CLASS.len() == CONTENT_TYPES.len());

// ── Framing ─────────────────────────────────────────────────────────────────

/// How a channel must deliver a content type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    /// Bytes. A reader may be handed any split of the stream and
    /// reassemble it — the default channel is a byte FIFO, and that is
    /// the right shape.
    Streamed,
    /// Whole records. One write is one envelope with a header declaring
    /// its own length, so a reader handed half of one cannot recover:
    /// it parses the header of a fragment and reads a length that is not
    /// there. Edges carrying these must be in mailbox mode, which is
    /// what a non-zero `buffer_group:` selects.
    Framed,
}

use Framing::{Framed, Streamed};

/// Framing per content type — POSITION-PARALLEL with `CONTENT_TYPES`
/// (compile-time length guard below).
///
/// `Framed` is the narrow case and is claimed only where fragmenting is
/// a known correctness failure rather than a performance one. It is a
/// property of the TYPE, not of a port: producer and consumer cannot be
/// allowed to disagree about whether a record may arrive in pieces, and
/// a per-manifest field would let them.
pub const CONTENT_FRAMING: &[Framing] = &[
    Streamed, // OctetStream
    Streamed, // Cbor
    Streamed, // Json
    Streamed, // AudioSample
    Streamed, // TextPlain
    Streamed, // TextHtml
    Streamed, // VideoRaster
    Streamed, // MeshEvent
    Streamed, // MeshCommand
    Streamed, // MeshState
    Streamed, // MeshHandle
    Streamed, // InputEvent
    Streamed, // GestureMatch
    Streamed, // FmpMessage
    Streamed, // EthernetFrame
    Streamed, // HciMessage
    // Streamed, deliberately, like `GpuCommand`: every encoded record
    // declares its own length and `encoded::Parser` carries a partial one, so
    // a split is recoverable. A video access unit is far larger than any ring
    // a small target can grant, which is why a unit may also arrive as several
    // `UNIT` fragments rather than demanding one ring-sized write.
    Streamed, // AudioEncoded
    Streamed, // VideoEncoded
    Streamed, // VideoDraw
    Streamed, // VideoScanout
    Streamed, // MediaMuxed
    Framed,   // WsFrame — fan-out envelope, header-framed per frame
    Streamed, // InputBinaryState
    Streamed, // EventTimelineVideo
    Streamed, // EventTimelineAudio
    Streamed, // NetProto
    Streamed, // PointerEvents
    Streamed, // KeyEvents
    Streamed, // GamepadEvents
    Streamed, // MidiEvents
    Streamed, // Telemetry
    Streamed, // SurfaceTraits
    Streamed, // PresentationLayout
    Framed,   // ExchangeRequest
    Framed,   // ExchangeResponse
    // One record per key mutation, inside a mesh Event envelope — a reader
    // that was handed half of one could not tell which key changed.
    Framed, // NamespaceChange
    // Streamed, deliberately. Every record declares its own length in a
    // fixed 16-byte header and the decoder buffers a partial one, so a split
    // is recoverable — which is what lets a 64 KiB upload chunk cross a
    // smaller ring instead of demanding one sized for the largest record.
    Streamed, // GpuCommand
    Streamed, // GpuOutcome
    // Framed: a reading is 24 fixed bytes with no length prefix, so a consumer
    // handed half of one cannot tell it was truncated — it would read a
    // plausible value from the wrong offsets and act on it. A record delivered
    // whole or not at all is the only safe shape for a measurement a rule fires
    // on.
    Framed, // SensorSample
    // Framed, and for a second reason beyond `SensorSample`'s: the header
    // carries the block's length, so a consumer handed a partial frame would
    // read the next frame's header as sample data. The sequence number is also
    // how a consumer detects a dropped frame, which only works if frames arrive
    // whole — a torn frame would present as a sequence gap AND corrupt data,
    // and the two are not distinguishable after the fact.
    Framed, // MeasurementStream
    // Streamed, like `GpuCommand`: every record declares its own length and
    // the decoder carries a partial one. A tree node with a long value is
    // larger than a small ring.
    Streamed, // TextEvents
    Streamed, // AccessibilityTree
    Streamed, // AccessibilityActions
    Streamed, // VideoScanoutOutcome
    Streamed, // ControlEvents
    Streamed, // ScreenEvents
    Streamed, // BindingFacts
    Streamed, // InputJournal
    Streamed, // SwitchEvents
    Streamed, // VideoPlacement
    Streamed, // TransferProgress
];

const _: () = assert!(CONTENT_FRAMING.len() == CONTENT_TYPES.len());

/// Per-class sustained-rate floor in bytes/second, per profile family.
/// `None` = the class is unsatisfiable on that profile (64 KiB buffer
/// arenas cannot host video/bulk rings) — wiring such an edge is a
/// validation error, not a per-edge arithmetic failure.
pub fn rate_class_floor(class: RateClass, embedded: bool) -> Option<u32> {
    match (class, embedded) {
        (Control, false) => Some(64 * 1024),
        (Audio, false) => Some(1024 * 1024),
        (Video, false) => Some(16 * 1024 * 1024),
        (Bulk, false) => Some(64 * 1024 * 1024),
        (Transaction, false) => Some(1024 * 1024),
        (Control, true) => Some(8 * 1024),
        (Audio, true) => Some(256 * 1024),
        (Transaction, true) => Some(256 * 1024),
        (Video, true) | (Bulk, true) => None,
    }
}
