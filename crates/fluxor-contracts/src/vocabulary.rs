//! Canonical build-time vocabulary: the role/surface capabilities accepted in
//! a manifest's `capabilities = [...]` list and the privileged provider-contract
//! names accepted in `requires_contract`.
//!
//! This module is the single source of truth for these naming layers so the
//! kernel, the host tooling, and sibling projects authoring module manifests
//! all share one set of constants instead of duplicating strings. The on-wire
//! `CONTENT_TYPES` byte table (crate root) is a separate, append-only concern.

/// Canonical capability registry accepted in a manifest's top-level
/// `capabilities = [...]` list. Two kinds share one registry: hardware-facing
/// roles (the role a module plays — paced scanout, group clock, protected
/// output, mapper) and service-level surfaces (the substitutable data a
/// producer or consumer carries). Unknown names are rejected at parse time so
/// `display.scaneout` and friends fail the build.
///
/// Grammar is subject-leading lowercase dotted, with the role noun before any
/// refinement (`display.scanout.protected`). Quantities and limits are
/// capability facts, not name segments.
///
/// Documented in `docs/architecture/av_capability_surface.md` (AV/presentation)
/// and `docs/architecture/input_capability_surface.md` (input).
pub const CAPABILITY_NAMES: &[&str] = &[
    // Hardware-facing roles.
    "display.scanout",
    "display.multihead",
    "display.scanout.protected",
    // Produces frames of a display that exists somewhere else — a shared
    // screen, window, or tab — as opposed to *being* a display
    // (`display.scanout`) or being a camera. A viewer that cannot tell a
    // shared screen from a camera cannot tell a person what is being shared,
    // so the distinction is a declared role rather than a convention.
    "display.capture",
    "video.decode",
    "video.encode",
    "video.decode.protected",
    "audio.output.protected",
    "audio.output.rate_trim",
    "gpu.render",
    "gpu.compute",
    "presentation.clock",
    // A fuel gauge: it reports the battery's charge, rate, external power
    // and time to empty (`contracts::battery`) to the node's policy.
    "power.battery",
    // Service-level surfaces (mirror the canonical content-type surface family).
    "audio.sample",
    "audio.encoded",
    "video.encoded",
    "video.draw",
    "video.raster",
    "video.scanout",
    "media.muxed",
    "media.path.protected",
    "presentation.group",
    // Input surfaces (`docs/architecture/input_capability_surface.md`).
    "input.mapper",
    "input.gamepad",
    "input.virtual",
    "input.remote",
    // The surface a `TextEvents` port carries, port-scoped: committed text
    // and composition for an application that draws its own text fields. It
    // carries no facts (the contract fixes the record limit); being
    // port-scoped is what refuses two producers into one input.
    "input.text",
    // The surface an `AccessibilityTree` port carries, port-scoped: its
    // `max_nodes` fact is the largest tree the producer publishes and the
    // largest a mirror holds.
    "accessibility.tree",
    // MIDI surface — paired with the `input::midi` contract and the
    // `MidiEvents` content type. Declared by the per-platform MIDI drivers
    // (Web MIDI on wasm, a host's sequencer on a process host,
    // class-compliant USB-MIDI on rp2350 / bcm2712).
    "midi.input",
    "midi.output",
    // Transport surfaces + continuity roles (protocol_surfaces.md,
    // capability_surface.md §Transport Surface / §Continuity Role;
    // validated as graph structure by the `continuity` config block).
    "transport.stream",
    "transport.stream.tcp",
    "transport.stream.secure",
    "transport.datagram",
    "transport.datagram.udp",
    "transport.datagram.secure",
    "transport.mux",
    "transport.mux.quic",
    "transport.packet",
    "transport.anchor.stream",
    "transport.anchor.stream.secure",
    "transport.anchor.datagram",
    "transport.anchor.mux",
    "session.worker",
    "session.directory",
    "session.resume",
    "session.handoff",
    "session.reservation",
    "security.tls13.stream",
    "security.dtls13.datagram",
    "security.key_wrap",
    "fence.enforceable",
    "durable.rpo_zero",
    // Calendar time — seconds since the Unix epoch — with evidence of
    // synchronisation, as the kernel's `timer::TRUSTED_UNIX` reports it.
    // Provided by the TARGET, not by a module: it is a property of the
    // platform's HAL, answered per target in the composer's target-facts
    // table, and a manifest names it in `[[requires_when]]` to be refused
    // at compose on a target that cannot back it. Distinct from
    // `timer_class = "wall_clock"`, which is about monotonic elapsed time.
    "time.wall",
    // Whether the PLATFORM will verify a certificate chain and answer for
    // it — the `trust` contract (class 0x1D). Like `time.wall` this is a
    // property of the target rather than something a graph declares: a
    // process host's platform registers a provider and `bcm2712`, `rp` and
    // `wasm` do not, and a manifest names it in `[[requires_when]]` so
    // `trust = "system"` is refused at compose where nothing can answer.
    // True of the target, not of the machine: a host whose root
    // bundle is missing still answers, by refusing every chain. It carries
    // no facts: a verifier either answers or it does not.
    "trust.system",
    // A cycle counter a granted module reads through the `counters`
    // contract. Provided by the TARGET; its `clock` fact says what a cycle
    // is: `core`, the calling core's own clock, or `system`, a fixed-rate
    // timer. A module that cannot work from a timer requires the capability
    // with `clock = "core"`.
    "counter.cycles",
    // Instruction-cache hit and access counts read through the same
    // contract. Provided by the TARGET; its `scope` fact says whose fetches
    // the counts cover: the calling `core`'s, or the whole `node`'s.
    "counter.icache",
    "replication.state_machine",
    // The ordered-ack terms of the exchange contract
    // (`crates/fluxor-abi/src/contracts/exchange.rs`): publish requests in order, each
    // answered with outcome OK once durably accepted, and — for a provider that answers
    // with data — a response body on the same exchange.
    //
    // Three names — one parent and two roles — because the roles are not
    // interchangeable in both directions. An exchange does everything a sink
    // does and more, so a consumer that only publishes requires the PARENT
    // and the parent-matches-child rule accepts either role; a consumer that
    // needs an answer requires `.exchange`, which a sink correctly fails to
    // satisfy.
    "stream.ordered_ack",
    "stream.ordered_ack.sink",
    "stream.ordered_ack.exchange",
    // The surface an `ExchangeRequest` port carries, port-scoped: its
    // `binding` fact names the bindings whose verbs cross the port
    // (`crates/fluxor-abi/src/contracts/exchange.rs`).
    "exchange.request",
    // ── Effect surfaces ────────────────────────────────────────────────
    // Substitutable application-effect providers: what a graph binds when a
    // stage publishes, subscribes, or calls out, as opposed to the transport
    // it rides. Named subject-leading like every other entry (`stream.*`,
    // `request.*`) — there is no `effect.` meta-prefix, because every name in
    // this registry already denotes one.
    //
    // `stream.publish` generalises `stream.ordered_ack`. The narrower name
    // is a capability of its own rather than a fact on this one, because it
    // additionally promises the durable-acceptance terms in
    // `crates/fluxor-abi/src/contracts/exchange.rs` — LINK records and re-issue after
    // LINK DOWN, which is NOT a plain call. `stream.publish` is
    // the substitutable fire-and-collect surface a pipeline stage or a
    // program binds. A provider may declare both.
    //
    // Profile differences are CAPABILITY FACTS (`CAPABILITY_FACTS` below),
    // never name forks: `stream.publish` with `broadcast = "fanout"` is
    // Kafka's genuine multi-partition ack, and with `broadcast =
    // "degenerate"` is MQTT's single ordering unit.
    "stream.publish",
    "stream.subscribe",
    // A line-oriented text stream: the shell-pipe surface. One command's
    // output feeds the next command's input, unidirectional, backpressured by
    // the channel, with no correlation and no acks — deliberately NOT the
    // ordered-ack surface, which exists to answer "did this record land
    // durably?", a question a pipe never asks.
    //
    // Declared by a producer, required by a consuming port: the pairing of
    // an output stream to the input it feeds is otherwise a naming
    // convention with nothing verifying the join.
    "stream.line",
    "request.http",
    "request.record",
    // ── Sensing ────────────────────────────────────────────────────────────
    // Produces `SensorSample` records: a measured physical quantity, one
    // reading per record.
    //
    // This is what makes a sensor driver PLUGGABLE. Without it a driver
    // publishes `OctetStream` with a private framing documented in a comment,
    // which a consumer cannot bind without being taught that driver's format —
    // the coupling the graph model exists to prevent, and it scales N x M.
    // With it, a consuming rules engine whose input port requires `sensor.sample`
    // binds a thermometer, a light sensor, a replay module or a simulator alike,
    // and the composer refuses the mismatches.
    //
    // Names are added when a module declares one, which is why there are two and
    // not a family: `measurement.stream` below answers a real
    // block-per-acquisition producer, the BGT60TR13C radar driver, rather than
    // being designed ahead of one. Actuation waits on a driver that drives
    // something — home automation is not read-only, but nothing here holds a
    // relay.
    "sensor.sample",
    // A BLOCK of samples per acquisition, from a producer whose readings are not
    // individually meaningful: an FMCW radar's chirp set, a microphone window,
    // an IMU burst, a spectrum sweep.
    //
    // This is the surface that makes such a driver pluggable WITHOUT the
    // consumer learning the driver. Without it a streamer publishes a private
    // `OctetStream` framing documented in a comment, which is the N x M
    // coupling the graph model exists to prevent — and it bites harder here
    // than for a scalar sensor, because the block's shape (how many channels,
    // how samples are packed) is the part a consumer must get right and the
    // part a comment cannot enforce. As facts, the composer checks it.
    "measurement.stream",
];

/// The values one fact admits: an enumerated set, or [`FACT_NUMERIC`] when
/// the fact takes a `u32`.
pub type FactValues = &'static [&'static str];

/// One fact and what it admits — `("ordering", &["per_key", "single"])`.
pub type Fact = (&'static str, FactValues);

/// One capability and the facts it carries.
pub type CapabilityFacts = (&'static str, &'static [Fact]);

/// Facts a capability carries, and the values each fact admits.
///
/// The capability name says WHAT a provider offers; a fact says on what
/// terms. Keeping terms as facts rather than name forks is what lets one
/// consumer requirement match an MQTT, Kafka or AMQP provider alike while
/// still refusing the one whose terms are too weak — the rule the
/// capability-surface document states for quantitative constraints.
///
/// A fact whose admitted-value list is [`FACT_NUMERIC`] takes a `u32`
/// instead of an enumerated string. `max_payload` is the load-bearing one:
/// a provider's ceiling is whatever THAT provider can accept — a broker
/// build, a frame negotiation, a column width — and in practice it lands
/// far below the suite's 8192-byte record. It cannot be inferred from the
/// protocol name, which is exactly why it is a declared fact; validating it
/// against the requester's own `max_payload` fact is what turns a runtime
/// 413 refusal into a build failure.
///
/// Unknown fact names and unadmitted values are rejected at manifest parse
/// with a did-you-mean, for the same reason the name registries exist: a
/// typo in `ordering` must not read as "unconstrained".
pub const CAPABILITY_FACTS: &[CapabilityFacts] = &[
    (
        // Declared on the PARENT: `.sink` and `.exchange` differ only in
        // whether an answer comes back, which the name already says, so the
        // terms below are the same for both and are stated once. Whether a
        // provider replies is deliberately NOT a fact — a second spelling of
        // the role could contradict the name.
        "stream.ordered_ack",
        &[
            ("ack", &["durable", "transport", "none"]),
            ("ordering", &["per_key", "single", "none"]),
            ("broadcast", &["fanout", "degenerate", "unsupported"]),
            ("max_payload", FACT_NUMERIC),
        ],
    ),
    (
        // The bindings whose verbs an exchange request port carries, declared
        // on the PORT (`[ports.facts]`): a requester's `request_out` names
        // the bindings it sends verbs of, a provider's `request_in` the ones
        // it speaks. Undeclared is none (`UNDECLARED_IS_NONE`), so a
        // requester sending HTTP verbs is refused at build against a
        // provider that speaks no binding.
        //
        // `inline_body`, on a provider's `request_in`: the request body bytes
        // it takes inline in a HEAD, before it has granted credit for any.
        // Undeclared is `exchange::PAYLOAD_MAX`. The composer writes the
        // smallest figure among a requester's providers into the requester's
        // `inline_body_param`, and refuses a requester that has none when a
        // provider takes less; a requester that declares the fact itself
        // inlines no more than it says.
        "exchange.request",
        &[("binding", &["http"]), ("inline_body", FACT_NUMERIC)],
    ),
    (
        "stream.publish",
        &[
            // Whether an ack means the provider durably accepted the record,
            // or merely wrote it to a socket.
            ("ack", &["durable", "transport", "none"]),
            // Ordering the provider guarantees between records sharing a key.
            ("ordering", &["per_key", "single", "none"]),
            // Whether a broadcast is a genuine fan-out the provider acks
            // across every ordering unit (Kafka), or degenerates to a plain
            // publish because there is only one (MQTT, AMQP).
            ("broadcast", &["fanout", "degenerate", "unsupported"]),
            ("max_payload", FACT_NUMERIC),
        ],
    ),
    (
        "stream.line",
        &[
            // Whether the stream is delimited into lines or is an opaque
            // byte run: a byte-oriented producer feeding a line-oriented
            // consumer is a mismatch the port types alone do not catch.
            ("framing", &["line", "byte"]),
            ("max_payload", FACT_NUMERIC),
        ],
    ),
    (
        "stream.subscribe",
        &[
            (
                "delivery",
                &["at_least_once", "at_most_once", "exactly_once"],
            ),
            ("replay", &["yes", "no"]),
            ("max_payload", FACT_NUMERIC),
        ],
    ),
    (
        "request.http",
        &[
            ("tls", &["yes", "no"]),
            ("streaming_body", &["yes", "no"]),
            ("max_payload", FACT_NUMERIC),
        ],
    ),
    (
        "request.record",
        &[("txn", &["yes", "no"]), ("max_payload", FACT_NUMERIC)],
    ),
    (
        // How a resumable session resumes. `scope`: `local` — the ticket
        // names state only the minting host holds; `fleet` — the ticket IS
        // the state, sealed under a vault-held key any admitted host with
        // that key generation can open. `early_data`: `off` — 0-RTT is
        // never accepted, every resumption is a full round trip with a
        // fresh key share; `local_single_use` — 0-RTT only against the
        // minting host's single-use record.
        "session.resume",
        &[
            ("scope", &["local", "fleet"]),
            ("early_data", &["off", "local_single_use"]),
        ],
    ),
    (
        // The terms an anchor's transport is carried on across a takeover.
        // Declared on the parent, so the anchor roles share one schema
        // rather than repeating it.
        //
        // `aead` — what protects the records the peer is shown, and so
        // whether a taken-over sender may skip its counter forward:
        // `on_wire_sequence`, the peer reads each record's sequence from
        // the record itself and a skip is legal (a QUIC packet number);
        // `implicit_counter`, both peers count in lockstep and the counter
        // never appears on the wire, so a skip fails the peer's decrypt (a
        // TLS 1.3 record); `unencrypted`, no counter to protect.
        //
        // `horizon` — what an implicit-counter anchor must state to reach
        // replicated-anchor continuity at all, a reservation being able to
        // make a skip safe but never a lockstep resume. `exact`: while the
        // pair is mirroring, nothing is shown to the peer until the standby
        // has confirmed it holds that transition, so a takeover resumes on
        // the counter the peer is actually at. `cut`: only the checkpoint
        // cut is exact, and the mirror runs behind it.
        "transport.anchor",
        &[
            (
                "aead",
                &["on_wire_sequence", "implicit_counter", "unencrypted"],
            ),
            ("horizon", &["exact", "cut"]),
        ],
    ),
    (
        // What a fence's cutoff boundary is worth. `ring_handoff`: nothing
        // sourced from the fenced address is handed to the driver ring
        // after the fence answers, but frames already in the ring may still
        // leave — what an IP stack alone can prove. `wire`: a driver that
        // drains and reports its completed transmit index proves no later
        // frame left the NIC.
        "fence.enforceable",
        &[("cutoff", &["ring_handoff", "wire"])],
    ),
    (
        // What a GPU provider offers, on terms a composer can check before
        // anything runs. Deliberately NOT the numeric capability record —
        // allocation limits, workgroup shapes and per-type arithmetic are
        // runtime facts a provider answers to `QUERY_CAPS`, and a compose-time
        // copy of them would be a second source of truth that drifts. These
        // three are the ones that decide whether a graph can be built at all.
        //
        // Declared on the parent, so `gpu.compute` and `gpu.render` share one
        // schema through the parent walk rather than repeating it: a device
        // that does both declares both names on the same terms, because it is
        // one device.
        "gpu",
        &[
            (
                // Which implementation answers. Reported so a measurement can
                // name its provider, never requested — a consumer that needs
                // a property asks for the property.
                "backend",
                &["replay", "webgpu", "wgpu_native"],
            ),
            // Whether results can come back to the CPU at all. A headless
            // compute graph that cannot read its own output is a composition
            // error worth catching at build time.
            ("readback", &["yes", "no"]),
            // Whether a device-resident resource can be handed to a sink
            // without a CPU round trip.
            ("shared_surface", &["yes", "no"]),
        ],
    ),
    (
        // What a scanout surface actually costs to hand on. A zero-copy claim
        // is a measurement, so `unproven` is the honest default and the only
        // value a provider may declare before it has one — the alternative is
        // a graph composed on the belief that a copy it is paying for is not
        // happening. `device_copy` is a copy on the device into sink-owned
        // storage: not zero-copy, and not a readback either.
        "video.scanout",
        &[(
            "transfer",
            &["zero_copy", "device_copy", "readback_copy", "unproven"],
        )],
    ),
    (
        // Where a target's calendar time comes from — the strongest source
        // class its HAL can report `TRUSTED`, in `trusted_time::source`
        // terms. A target with none does not carry the capability at all.
        "time.wall",
        &[("source", &["rtc", "network_sync", "signed_authority"])],
    ),
    (
        // The terms a sensor producer states so a consumer can be matched
        // against it at BUILD time rather than discovering the mismatch in the
        // data.
        //
        // `quantity` is the load-bearing one, and it is a fact rather than bytes
        // in the record for the reason this registry states generally: quantities
        // are facts, not name segments, and the enumeration is what lets the
        // composer refuse a Celsius producer wired to a lux consumer. The list is
        // short and grows as drivers declare values, exactly as `input.*` did —
        // it is deliberately NOT a general unit registry.
        //
        // `period_ms` is 0 for an event-driven sensor (a PIR, a contact) and the
        // nominal sampling period otherwise, so a consumer sizing a window or a
        // debounce has a number instead of a guess. `max_payload` is validated
        // against the consuming port's `max_record` at build, which is what turns
        // a runtime OVERSIZE refusal into a build failure.
        "sensor.sample",
        &[
            (
                "quantity",
                &[
                    "temperature",
                    "humidity",
                    "pressure",
                    "illuminance",
                    "occupancy",
                    "contact",
                    "voltage",
                    "current",
                    "power",
                    "energy",
                    "ratio",
                    "count",
                ],
            ),
            ("period_ms", FACT_NUMERIC),
            ("max_payload", FACT_NUMERIC),
        ],
    ),
    (
        // A block producer's terms. `encoding`, `channels` and
        // `samples_per_channel` together say how to read the block; they are
        // constant for the life of a stream, so they are declared once here
        // rather than repeated in every frame header — the same trade
        // `sensor.sample` makes with `quantity`, and for the same two reasons:
        // a per-frame field costs bandwidth to restate what never changes, and
        // a declared fact is checkable by the composer while a per-frame byte
        // is only checkable after the graph is running.
        //
        // `encoding` IS enumerated, unlike `sensor.sample`'s quantity. The
        // difference is that sample packings are a small closed set fixed by
        // what ADCs emit, where physical quantities are unbounded (UCUM alone
        // carries some three hundred units). A packing outside this list needs a
        // decoder written anyway, so adding the name is the smaller half of that
        // work — whereas a unit outside an enumeration needs nothing but the
        // name, which is what would push a producer back to `OctetStream`.
        "measurement.stream",
        &[
            (
                "encoding",
                &[
                    // 12-bit unsigned samples packed two per three bytes — the
                    // BGT60TR13C's FIFO format, and the common one for
                    // 12-bit ADCs that care about wire size.
                    "u12le_packed2x3",
                    "u8",
                    "i8",
                    "u16le",
                    "i16le",
                    "u32le",
                    "i32le",
                    // Float encodings are admitted because a HOST-side producer
                    // (a replay of recorded floats, a simulator) legitimately
                    // has them. A consumer on a die with no FPU refuses the
                    // binding at build time by requiring an integer encoding —
                    // which is the check working, not a gap.
                    "f32le",
                    "f64le",
                ],
            ),
            // Interleaved channels per sample position; 1 for a single-channel
            // stream. A consumer that de-interleaves needs this to be right, and
            // getting it wrong reads as plausible data from the wrong antenna.
            ("channels", FACT_NUMERIC),
            // Sample positions per channel in one block. With `channels` and
            // `encoding` this determines the block length exactly, so a consumer
            // sizes its buffer from the facts rather than from the first frame
            // it happens to see.
            ("samples_per_channel", FACT_NUMERIC),
            // Nominal acquisition period — frame cadence, not sample cadence.
            ("period_ms", FACT_NUMERIC),
            // The largest whole frame (header + block). Validated against the
            // consuming port's `max_record` at build, which is what turns a
            // runtime OVERSIZE refusal into a build failure.
            ("max_payload", FACT_NUMERIC),
        ],
    ),
    (
        // The terms of an encoded audio stream, declared on the PORT that
        // carries it (`[ports.facts]`), never on the module: a transcoder
        // takes AAC on one port and emits Opus on another, and one module-level
        // set would admit wrong wirings on both sides. See
        // `PORT_SCOPED_CAPABILITIES`.
        //
        // What flows is described in-band by the stream's own `STREAM` record
        // (`crates/fluxor-abi/src/contracts/encoded.rs`) — a demuxer's codec is whatever
        // the file holds. These facts are the BUILD-time half: a port that can
        // only carry some codecs says which, and the composer refuses a
        // producer that may send one the consumer cannot take.
        "audio.encoded",
        &[
            ("codec", AUDIO_CODECS),
            ("packing", AUDIO_PACKINGS),
            // Ticks per second of the stream's timestamps.
            ("clock_rate", FACT_NUMERIC),
            ("channels", FACT_NUMERIC),
            // The largest UNIT fragment payload, not the largest access unit:
            // a unit larger than this arrives as several fragments.
            ("max_payload", FACT_NUMERIC),
        ],
    ),
    (
        "video.encoded",
        &[
            ("codec", VIDEO_CODECS),
            ("packing", VIDEO_PACKINGS),
            ("clock_rate", FACT_NUMERIC),
            ("max_payload", FACT_NUMERIC),
        ],
    ),
    (
        // The terms of a draw-list stream, declared on the PORT that carries
        // it (`crates/fluxor-abi/src/contracts/video_draw.rs`). A producer
        // states what it may send and the limits it stays within; a consumer
        // states what it draws and holds.
        "video.draw",
        &[
            ("ops", DRAW_OPS),
            ("pixmap_formats", PIXMAP_FORMATS),
            ("glyph_formats", GLYPH_FORMATS),
            // Deepest SAVE nesting, and the most live rounded clips.
            ("max_depth", FACT_NUMERIC),
            ("max_resources", FACT_NUMERIC),
            // Bytes of defined resources live at once.
            ("resource_bytes", FACT_NUMERIC),
            // The producer's largest frame, FRAME through COMMIT, against
            // what the consumer retains. A consumer declaring 0 retains
            // nothing.
            ("frame_bytes", FACT_NUMERIC),
            // The band height of a banded stream; compared by the banding
            // rule (`BANDING`).
            ("band_rows", FACT_NUMERIC),
            // What a frame's damage may be: the whole surface, or
            // (`partial`) any box of it, the whole one included. A consumer
            // that draws its picture again from the last frame's records can
            // only show what that frame holds, so it declares `full` alone.
            ("damage", &["full", "partial"]),
            // Whether a frame must appear whole. A producer that needs it
            // declares `yes`; a consumer that retains pixels or records
            // declares both, one that retains nothing `no`.
            ("atomic", &["yes", "no"]),
            // Millihertz. A consumer's refresh rate; a producer that streams
            // bands to a consumer retaining nothing states the band rate it
            // sustains.
            ("refresh_mhz", FACT_NUMERIC),
            // Raster inputs a producer's SURFACE records name, against what
            // the consumer has.
            ("surfaces", FACT_NUMERIC),
            // The most commands, and flattened segments (a path's `edges`),
            // of one path: what a producer's paths stay within, against
            // what the consumer draws in its time.
            ("path_commands", FACT_NUMERIC),
            ("path_edges", FACT_NUMERIC),
            // Deepest LAYER_BEGIN nesting (each level costs a `max_depth`
            // level too); a consumer declaring `layer` or `mask` declares at
            // least 1.
            ("layer_depth", FACT_NUMERIC),
            // Mask groups live at once, within `layer_depth`; at least 1 with
            // `mask`.
            ("mask_depth", FACT_NUMERIC),
            // CLIP_PATH slots live at once; at least 1 with `clip_path`.
            ("clip_paths", FACT_NUMERIC),
            // The most stops of one PAINT; a consumer declaring any gradient
            // op declares at least GRADIENT_STOPS_MIN.
            ("gradient_stops", FACT_NUMERIC),
            // How far, in pixels, a FILTER program reads, and the result
            // slots it writes; a consumer declaring `filter` declares at
            // least one slot.
            ("filter_reach", FACT_NUMERIC),
            ("filter_results", FACT_NUMERIC),
        ],
    ),
    (
        // The terms of a raster stream, declared on the PORT. The stream's
        // own region headers (`crates/fluxor-abi/src/contracts/video_raster.rs`)
        // are the runtime truth; these are the build-time half.
        "video.raster",
        &[
            ("formats", RASTER_FORMATS),
            // Whether a frame's regions update a retained surface (`damage`)
            // or tile the whole of it top to bottom (`bands`, which a whole
            // frame in one region is).
            ("regions", &["damage", "bands"]),
            // The producer's largest surface against what the consumer
            // accepts.
            ("width", FACT_NUMERIC),
            ("height", FACT_NUMERIC),
        ],
    ),
    ("accessibility.tree", &[("max_nodes", FACT_NUMERIC)]),
    ("counter.cycles", &[("clock", &["core", "system"])]),
    ("counter.icache", &[("scope", &["core", "node"])]),
];

// ── Encoded media vocabulary ───────────────────────────────────────────────
//
// The codec and packing names of the encoded surfaces. Both tables are
// POSITIONAL: an entry's index is the byte a `STREAM` record carries
// (`crates/fluxor-abi/src/contracts/encoded.rs`, whose constants are pinned against
// these tables). Appending is safe; reordering or removing is a wire break.
//
// A codec is admitted when an implementation in the ecosystem produces or
// consumes it. A name with nothing behind it is a promise the vocabulary
// cannot keep, and adding one later is a single append.

/// Every codec an encoded stream may carry, in wire-byte order.
pub const CODECS: &[&str] = &["pcmu", "aac", "mp3", "opus", "h264", "h265", "vp8", "pcma"];

/// The codecs `AudioEncoded` carries.
pub const AUDIO_CODECS: FactValues = &["pcmu", "aac", "mp3", "opus", "pcma"];

/// The codecs `VideoEncoded` carries.
pub const VIDEO_CODECS: FactValues = &["h264", "h265", "vp8"];

/// How an access unit's bytes are laid out, in wire-byte order.
///
/// - `raw` — one bare access unit, no framing bytes (PCMU, Opus, AAC with an
///   AudioSpecificConfig, VP8).
/// - `framed` — self-delimiting frames (ADTS, MPEG audio headers).
/// - `annexb` — NAL units behind start codes; parameter sets in band.
/// - `length_prefixed` — NAL units behind big-endian length prefixes; the
///   prefix width and parameter sets come from the stream's config (avcC /
///   hvcC).
///
/// Declared, never converted: a consumer that wants a different packing
/// converts, so one that wants the bytes as stored never has to convert back.
pub const PACKINGS: &[&str] = &["raw", "framed", "annexb", "length_prefixed"];

/// The packings `AudioEncoded` admits.
pub const AUDIO_PACKINGS: FactValues = &["raw", "framed"];

/// The packings `VideoEncoded` admits.
pub const VIDEO_PACKINGS: FactValues = &["raw", "annexb", "length_prefixed"];

// The glyph pack formats: how a pack's strikes encode glyph bitmaps
// (`crates/fluxor-abi/src/contracts/glyph_pack.rs`, whose `FORMAT_*` bytes are pinned
// against this table). POSITIONAL, like `CODECS`: a pack carries its format
// byte in band and a consumer refuses a variant it cannot draw. Admitted as
// codecs are: `font_bake` produces them, and a text producer consumes them.
//
// - `a1` — a bit a pixel, for one-bit panels.
// - `a8` — a coverage byte a pixel.
// - `picture` — each glyph a picture of painted paths, drawn at any ppem
//   (colour fonts' COLR).
// - `rgba8` — each glyph a colour bitmap at the strike's ppem (CBDT, sbix).

/// Every glyph pack format, in wire-byte order.
pub const GLYPH_FORMATS: &[&str] = &["a1", "a8", "picture", "rgba8"];

/// The wire byte for a glyph pack format, or `None` for a name outside
/// [`GLYPH_FORMATS`].
pub fn glyph_format_byte(format: &str) -> Option<u8> {
    GLYPH_FORMATS
        .iter()
        .position(|f| *f == format)
        .map(|i| i as u8)
}

// The raster and pixmap formats, and the draw operations. POSITIONAL, like
// `CODECS`: an entry's index is the byte (or, for an operation, the bit) the
// contract carries, and the contract's constants are pinned against these
// tables. Appending is safe; reordering or removing is a wire break. The two
// format tables are separate vocabularies in different orders: a raster
// region's format byte is not a pixmap resource's.

/// Every `VideoRaster` pixel format, in wire-byte order
/// (`crates/fluxor-abi/src/contracts/video_raster.rs`, `FORMAT_*`).
pub const RASTER_FORMATS: &[&str] = &["rgb565", "rgba8"];

/// Every draw-list pixmap format, in wire-byte order
/// (`crates/fluxor-abi/src/contracts/video_draw.rs`, `PIXMAP_*`).
pub const PIXMAP_FORMATS: &[&str] = &["rgba8", "rgb565"];

/// Every draw-list operation a consumer may omit, in bit order
/// (`crates/fluxor-abi/src/contracts/video_draw.rs`, `OP_*`).
pub const DRAW_OPS: &[&str] = &[
    "fill_rect",
    "fill_rrect",
    "border",
    "pixmap",
    "glyphs",
    "clip_rect",
    "clip_rrect",
    "translate",
    "surface",
    "res_ref",
    "fill_path",
    "stroke_path",
    "current_color",
    "picture",
    "transform",
    "layer",
    "alpha",
    "gradient_linear",
    "gradient_radial",
    "gradient_sweep",
    "pattern",
    "clip_path",
    "dash",
    "shadow",
    "mask",
    "palette",
    "filter_area",
    "arc_band",
    "filter",
    "border_sides",
];

/// The ops a consumer's `ops` must hold alongside another: `(op, needs)`.
/// A consumer declaring `op` without `needs` cannot draw what `op` admits
/// (a transformed path has to be filled; a pattern samples a pixmap; a
/// dashed stroke is a stroke; a mask is a group; a picture is paths). A
/// manifest declaring the first without the second is refused. Producers
/// are not held to it: one may send CLIP_PATH without ever filling a path.
pub const DRAW_OP_IMPLICATIONS: &[(&str, &str)] = &[
    ("transform", "fill_path"),
    ("clip_path", "fill_path"),
    ("pattern", "pixmap"),
    ("dash", "stroke_path"),
    ("mask", "layer"),
    ("picture", "fill_path"),
    ("filter_area", "pixmap"),
    ("filter", "layer"),
];

/// The `video.draw` facts a consumer's op needs a floor on: `(op, fact,
/// floor)`. Declaring the op with the fact below the floor, or absent, is
/// refused at manifest parse; without the op the fact is free.
pub const DRAW_OP_FLOORS: &[(&str, &str, u32)] = &[
    ("gradient_linear", "gradient_stops", GRADIENT_STOPS_MIN),
    ("gradient_radial", "gradient_stops", GRADIENT_STOPS_MIN),
    ("gradient_sweep", "gradient_stops", GRADIENT_STOPS_MIN),
    ("layer", "layer_depth", 1),
    ("mask", "layer_depth", 1),
    ("mask", "mask_depth", 1),
    ("clip_path", "clip_paths", 1),
    ("filter", "layer_depth", 1),
    ("filter", "filter_results", 1),
];

/// The fewest gradient stops a consumer with a gradient op holds, so a
/// producer's two-stop gradients always fit.
pub const GRADIENT_STOPS_MIN: u32 = 16;

/// A numeric fact as a port declares it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeclaredNumber {
    /// Not declared.
    Absent,
    /// Bound to a parameter the build fills in; passes every floor here,
    /// the bound value being checked where it is applied.
    Parameter,
    /// A literal.
    Value(u32),
}

/// Why a consumer's `video.draw` facts are refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrawFactsRefusal {
    /// `op` is declared without `needs` ([`DRAW_OP_IMPLICATIONS`]).
    Implication {
        op: &'static str,
        needs: &'static str,
    },
    /// `op` is declared with `fact` absent or below `floor`
    /// ([`DRAW_OP_FLOORS`]).
    Floor {
        op: &'static str,
        fact: &'static str,
        floor: u32,
    },
    /// `mask_depth` exceeds `layer_depth`.
    MaskDepth,
}

/// Whether a consumer's `video.draw` facts pass [`DRAW_OP_IMPLICATIONS`],
/// [`DRAW_OP_FLOORS`] and `mask_depth` ≤ `layer_depth`. `ops` is what the
/// port declares; `numeric` answers how it declares a numeric fact. The
/// first failing rule, or `Ok`.
pub fn draw_consumer_facts_admit(
    ops: &[&str],
    mut numeric: impl FnMut(&str) -> DeclaredNumber,
) -> Result<(), DrawFactsRefusal> {
    let has = |op: &str| ops.contains(&op);
    for (op, needs) in DRAW_OP_IMPLICATIONS {
        if has(op) && !has(needs) {
            return Err(DrawFactsRefusal::Implication { op, needs });
        }
    }
    for (op, fact, floor) in DRAW_OP_FLOORS {
        if !has(op) {
            continue;
        }
        let below = match numeric(fact) {
            DeclaredNumber::Absent => true,
            DeclaredNumber::Parameter => false,
            DeclaredNumber::Value(v) => v < *floor,
        };
        if below {
            return Err(DrawFactsRefusal::Floor {
                op,
                fact,
                floor: *floor,
            });
        }
    }
    if let (DeclaredNumber::Value(m), DeclaredNumber::Value(l)) =
        (numeric("mask_depth"), numeric("layer_depth"))
    {
        if m > l {
            return Err(DrawFactsRefusal::MaskDepth);
        }
    }
    Ok(())
}

/// The wire byte for a raster format, or `None` for a name outside
/// [`RASTER_FORMATS`].
pub fn raster_format_byte(format: &str) -> Option<u8> {
    RASTER_FORMATS
        .iter()
        .position(|f| *f == format)
        .map(|i| i as u8)
}

/// The wire byte for a pixmap format, or `None` for a name outside
/// [`PIXMAP_FORMATS`].
pub fn pixmap_format_byte(format: &str) -> Option<u8> {
    PIXMAP_FORMATS
        .iter()
        .position(|f| *f == format)
        .map(|i| i as u8)
}

/// The bit position of a draw operation, or `None` for a name outside
/// [`DRAW_OPS`].
pub fn draw_op_bit(op: &str) -> Option<u8> {
    DRAW_OPS.iter().position(|o| *o == op).map(|i| i as u8)
}

// The accessibility roles. POSITIONAL: an entry's index is the `role` byte a
// tree node carries (`crates/fluxor-abi/src/contracts/accessibility.rs`,
// whose `ROLE_*` bytes are pinned against this table). Each is the ARIA 1.2
// role of the same name, chosen so composite widgets have their required
// children. Appending is safe; reordering or removing is a wire break.
//
// This table serves tools and a mirror's own copy. A module uses the
// `ROLE_*` bytes, never the names: a table of string slices is a table of
// absolute addresses, which position-independent module code cannot hold.

/// Every accessibility role, in wire-byte order.
pub const ACCESS_ROLES: &[&str] = &[
    "generic",
    "button",
    "checkbox",
    "radio",
    "radiogroup",
    "switch",
    "slider",
    "spinbutton",
    "textbox",
    "searchbox",
    "combobox",
    "listbox",
    "option",
    "link",
    "heading",
    "paragraph",
    "list",
    "listitem",
    "img",
    "group",
    "region",
    "dialog",
    "alertdialog",
    "alert",
    "status",
    "menu",
    "menubar",
    "menuitem",
    "menuitemcheckbox",
    "menuitemradio",
    "tab",
    "tablist",
    "tabpanel",
    "progressbar",
    "meter",
    "toolbar",
    "separator",
    "scrollbar",
    "table",
    "row",
    "cell",
    "columnheader",
    "rowheader",
    "grid",
    "gridcell",
    "tree",
    "treeitem",
];

/// The wire byte for an accessibility role, or `None` for a name outside
/// [`ACCESS_ROLES`].
pub fn access_role_byte(role: &str) -> Option<u8> {
    ACCESS_ROLES
        .iter()
        .position(|r| *r == role)
        .map(|i| i as u8)
}

/// The wire byte for `codec`, or `None` for a name outside [`CODECS`].
pub fn codec_byte(codec: &str) -> Option<u8> {
    CODECS.iter().position(|c| *c == codec).map(|i| i as u8)
}

/// The name for a codec wire byte, or `None` for an unallocated byte.
pub fn codec_name(byte: u8) -> Option<&'static str> {
    CODECS.get(byte as usize).copied()
}

/// The wire byte for `packing`, or `None` for a name outside [`PACKINGS`].
pub fn packing_byte(packing: &str) -> Option<u8> {
    PACKINGS.iter().position(|p| *p == packing).map(|i| i as u8)
}

/// Capabilities whose facts describe the stream on ONE PORT rather than a
/// service the module provides. Their facts are declared in `[ports.facts]`
/// on the port and refused in the module-level `[capability_facts]` table.
pub const PORT_SCOPED_CAPABILITIES: &[&str] = &[
    "audio.encoded",
    "video.encoded",
    "exchange.request",
    "video.draw",
    "video.raster",
    "input.text",
    "accessibility.tree",
];

/// Set-valued port facts a consumer that declares nothing takes NONE of,
/// rather than being unconstrained: what a port does not say it speaks, it
/// does not speak. Compared by the subset rule against the empty set.
pub const UNDECLARED_IS_NONE: &[(&str, &str)] = &[("exchange.request", "binding")];

/// The service-level capability that mirrors a content type — the surface a
/// port of that type carries. `None` for a content type with no surface
/// capability.
pub fn surface_capability(content_type: &str) -> Option<&'static str> {
    const SURFACES: &[(&str, &str)] = &[
        ("AudioSample", "audio.sample"),
        ("AudioEncoded", "audio.encoded"),
        ("VideoEncoded", "video.encoded"),
        ("VideoDraw", "video.draw"),
        ("VideoRaster", "video.raster"),
        ("VideoScanout", "video.scanout"),
        ("MediaMuxed", "media.muxed"),
        ("ExchangeRequest", "exchange.request"),
        ("TextEvents", "input.text"),
        ("AccessibilityTree", "accessibility.tree"),
    ];
    SURFACES
        .iter()
        .find(|(ct, _)| *ct == content_type)
        .map(|(_, cap)| *cap)
}

/// How a fact is compared across an edge when both ends declare it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FactRule {
    /// An enumerated fact a port may declare as a set. Everything the
    /// producer may send must be something the consumer takes: producer ⊆
    /// consumer. Intersection would pass a demuxer declaring `{aac, mp3}`
    /// against an AAC-only decoder and fail at runtime on the first MP3.
    Subset,
    /// A number both ends must agree on exactly (`clock_rate`, `channels`).
    Exact,
    /// A ceiling: the producer's value must not exceed the consumer's
    /// (`max_payload`, `width`).
    Ceiling,
    /// A floor: the consumer's value must not exceed the producer's
    /// (`refresh_mhz`: a consumer's rate against the rate a producer
    /// sustains).
    Floor,
}

/// The rule of every numeric fact, by fact name. A name carries one rule on
/// every capability that has it; the crate's vocabulary test holds that every
/// numeric fact in [`CAPABILITY_FACTS`] has a row here and that every row
/// names one.
pub const NUMERIC_FACT_RULES: &[(&str, FactRule)] = &[
    ("max_payload", FactRule::Ceiling),
    ("clock_rate", FactRule::Exact),
    ("channels", FactRule::Exact),
    ("samples_per_channel", FactRule::Exact),
    ("period_ms", FactRule::Exact),
    ("max_depth", FactRule::Ceiling),
    ("max_resources", FactRule::Ceiling),
    ("resource_bytes", FactRule::Ceiling),
    ("frame_bytes", FactRule::Ceiling),
    // The subject of the banding rule ([`BANDING`]), which decides whether
    // this ceiling is compared at all.
    ("band_rows", FactRule::Ceiling),
    ("refresh_mhz", FactRule::Floor),
    ("surfaces", FactRule::Ceiling),
    ("path_commands", FactRule::Ceiling),
    ("path_edges", FactRule::Ceiling),
    ("layer_depth", FactRule::Ceiling),
    ("mask_depth", FactRule::Ceiling),
    ("clip_paths", FactRule::Ceiling),
    ("gradient_stops", FactRule::Ceiling),
    ("filter_reach", FactRule::Ceiling),
    ("filter_results", FactRule::Ceiling),
    ("width", FactRule::Ceiling),
    ("height", FactRule::Ceiling),
    ("max_nodes", FactRule::Ceiling),
    ("inline_body", FactRule::Ceiling),
];

/// The comparison rule for `fact`, given its admitted values: `Subset` for
/// an enumerated fact, its [`NUMERIC_FACT_RULES`] row for a numeric one.
pub fn fact_rule(fact: &str, admitted: FactValues) -> FactRule {
    if admitted != FACT_NUMERIC {
        return FactRule::Subset;
    }
    NUMERIC_FACT_RULES
        .iter()
        .find(|(name, _)| *name == fact)
        .map_or(FactRule::Exact, |(_, rule)| *rule)
}

/// A rule that reads two facts of one capability: whether `fact` is
/// compared across an edge depends on the consumer's `gate` fact. Checked in
/// place of `fact`'s own row in [`NUMERIC_FACT_RULES`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CrossFactRule {
    pub capability: &'static str,
    pub fact: &'static str,
    pub gate: &'static str,
}

/// The banding rule of `video.draw`: a consumer whose `frame_bytes` is 0
/// retains neither pixels nor records, so the producer's stream must be
/// banded (`band_rows` non-zero) in bands no taller than the consumer's. A
/// consumer that retains bands for itself and takes any stream. Judged by
/// [`banding_admits`].
pub const BANDING: CrossFactRule = CrossFactRule {
    capability: "video.draw",
    fact: "band_rows",
    gate: "frame_bytes",
};

/// Every cross-fact rule.
pub const CROSS_FACT_RULES: &[CrossFactRule] = &[BANDING];

/// The cross-fact rule whose subject is `fact` on `capability`, if any.
pub fn cross_fact_rule(capability: &str, fact: &str) -> Option<&'static CrossFactRule> {
    CROSS_FACT_RULES
        .iter()
        .find(|r| r.capability == capability && r.fact == fact)
}

/// Whether an edge passes [`BANDING`]. `None` is a fact that end does not
/// declare. A consumer that declares no `frame_bytes`, or a non-zero one,
/// takes any stream. One that declares 0 needs a producer that declares a
/// non-zero `band_rows`, within the consumer's own when it declares one.
pub fn banding_admits(
    consumer_frame_bytes: Option<u32>,
    producer_band_rows: Option<u32>,
    consumer_band_rows: Option<u32>,
) -> bool {
    if consumer_frame_bytes != Some(0) {
        return true;
    }
    match producer_band_rows {
        None | Some(0) => false,
        Some(rows) => consumer_band_rows.is_none_or(|ceiling| rows <= ceiling),
    }
}

/// Capabilities a TARGET provides rather than a module: properties of the
/// platform HAL that a manifest can require but nothing in a graph declares.
/// Answered per target by the composer's target-facts table; a
/// `[[requires_when]]` naming any other capability is a manifest error.
pub const TARGET_CAPABILITIES: &[&str] = &[
    "time.wall",
    "trust.system",
    "counter.cycles",
    "counter.icache",
];

/// Marker for a fact whose value is a `u32` rather than one of an
/// enumerated set. Compared by identity of the empty slice's contents, so a
/// fact table entry spells it as this constant rather than `&[]`.
pub const FACT_NUMERIC: FactValues = &["<u32>"];

/// The facts admitted for `capability`, or `None` when the capability
/// carries none.
pub fn facts_for(capability: &str) -> Option<&'static [Fact]> {
    capability_and_parents(capability).find_map(|probe| {
        CAPABILITY_FACTS
            .iter()
            .find(|(name, _)| *name == probe)
            .map(|(_, facts)| *facts)
    })
}

/// `capability` followed by each of its dot-separated parents, most
/// specific first: `a.b.c`, then `a.b`, then `a`.
///
/// Sibling roles under one parent (`stream.ordered_ack.sink` and
/// `.exchange`) share the parent's fact schema rather than repeating it, so
/// resolving a name means walking this sequence. Both the registry lookup
/// above and the build-time manifest checks use the same walk, so a name
/// resolves identically wherever it is read.
pub fn capability_and_parents(capability: &str) -> impl Iterator<Item = &str> {
    let mut next = Some(capability);
    core::iter::from_fn(move || {
        let current = next?;
        next = current.rfind('.').map(|dot| &current[..dot]);
        Some(current)
    })
}

/// Whether `fact` on `capability` takes a numeric value.
pub fn fact_is_numeric(capability: &str, fact: &str) -> bool {
    facts_for(capability)
        .and_then(|facts| facts.iter().find(|(name, _)| *name == fact))
        .is_some_and(|(_, admitted)| *admitted == FACT_NUMERIC)
}

/// Names accepted in a module manifest's `provides = [..]` field beside the
/// contracts the ABI registry lets a manifest name: the storage
/// **surface** family (`docs/architecture/storage_capability_surface.md`): `storage.block`
/// and `file.data` are surfaces a provider advertises but are not
/// class-byte-dispatched contracts, so they live here rather than in the
/// registry. Validated case-insensitively at manifest parse so a
/// typo (`file.dat`, `storage.blocks`) fails the build instead of silently
/// never resolving.
pub const PROVIDER_SURFACES: &[&str] = &["storage.block", "file.data"];

/// The naming layer a rename touches. Part of every `RenameEntry`'s
/// identity: the same legacy spelling may legitimately appear in more
/// than one layer (e.g. `audio.pcm` is both a semantic-surface rename
/// to `audio.sample` and a documentation correction to the wire id
/// `AudioSample`), so `(legacy, layer)` — not `legacy` alone — is the
/// uniqueness key the drift guard enforces.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Layer {
    /// On-wire `content_type` identifier (UpperCamelCase). Only ever
    /// the target of a `doc_only` correction — the positional byte
    /// table itself is append-only and never renamed.
    WireContent,
    /// Substitutable producer/consumer data surface (`audio.sample`).
    Surface,
    /// Hardware-facing or service role capability (`audio.output`).
    Role,
    /// Privileged provider-contract name in `requires_contract`.
    Provider,
    /// A capability fact (quantity/limit), not a name segment.
    Fact,
}

impl Layer {
    /// Stable lowercase token rendered into `vocabulary_map.toml`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Layer::WireContent => "wire_content",
            Layer::Surface => "surface",
            Layer::Role => "role",
            Layer::Provider => "provider",
            Layer::Fact => "fact",
        }
    }
}

/// Whether a rename rewrites executable build-time strings (`rename`)
/// or only corrects prose/examples that used a semantic-surface name
/// where a compiled `content_type` identifier is required (`doc_only`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RenameKind {
    /// Rewrite the spelling at every call site; the parser then
    /// accepts only the canonical form.
    Rename,
    /// Documentation-only correction; no runtime string changes.
    DocOnly,
}

impl RenameKind {
    /// Stable lowercase token rendered into `vocabulary_map.toml`.
    pub const fn as_str(self) -> &'static str {
        match self {
            RenameKind::Rename => "rename",
            RenameKind::DocOnly => "doc_only",
        }
    }
}

/// One old→canonical vocabulary rename, the per-entry schema of the
/// machine-readable migration map. Siblings consume the generated
/// `crates/fluxor-contracts/vocabulary_map.toml` instead of hand-copying constant lists;
/// this slice is its source of truth, and the generated file is held equal
/// to it.
///
/// This is a *rename* map: a name has exactly one canonical spelling and
/// the old one is not also admitted, so there are no alias or
/// grace-window fields. `mechanical = false` flags entries that are not a
/// blind 1:1 rewrite and need per-site judgement.
pub struct RenameEntry {
    /// The old spelling to find and rewrite.
    pub legacy: &'static str,
    /// The new spelling to write. For `mechanical = false` entries
    /// this is the representative/default target; the actual canonical
    /// is chosen per call site (e.g. `socket` → the transport surface
    /// it really is).
    pub canonical: &'static str,
    /// Which naming layer the rename touches.
    pub layer: Layer,
    /// Runtime rename vs. documentation-only correction.
    pub kind: RenameKind,
    /// `true` = safe blind codemod; `false` = needs per-site judgement.
    pub mechanical: bool,
}

/// The canonical vocabulary migration map. Rendered verbatim into
/// `crates/fluxor-contracts/vocabulary_map.toml`; never hand-edit the `.toml`.
///
/// The map covers graph capability names, the surface/role spellings that
/// replaced them, documentation-only wire-name corrections, ABI-expansion
/// naming refinements and provider-contract spelling normalization.
/// The append-only `CONTENT_TYPES` wire table is intentionally absent —
/// its byte positions stay locked by `content_type_byte_positions.rs`.
/// Names that are already correct are absent too: an entry here means a
/// spelling changes, never that one was reviewed and kept.
pub const RENAME_MAP: &[RenameEntry] = &[
    // ── Graph capability renames ────────────────────────────────────
    e(
        "frame",
        "net.frame",
        Layer::Surface,
        RenameKind::Rename,
        true,
    ),
    e(
        "frame.wifi",
        "net.frame.wifi",
        Layer::Surface,
        RenameKind::Rename,
        true,
    ),
    e(
        "frame.ethernet",
        "net.frame.ethernet",
        Layer::Surface,
        RenameKind::Rename,
        true,
    ),
    e(
        "link.wifi",
        "net.link.wifi",
        Layer::Surface,
        RenameKind::Rename,
        true,
    ),
    e(
        "packet.net",
        "transport.packet",
        Layer::Surface,
        RenameKind::Rename,
        true,
    ),
    e(
        "security.dtls13",
        "security.dtls13.datagram",
        Layer::Surface,
        RenameKind::Rename,
        true,
    ),
    e(
        "audio.out",
        "audio.output",
        Layer::Role,
        RenameKind::Rename,
        true,
    ),
    e(
        "audio.in",
        "audio.capture",
        Layer::Role,
        RenameKind::Rename,
        true,
    ),
    e(
        "display.touch",
        "input.touch",
        Layer::Role,
        RenameKind::Rename,
        true,
    ),
    e(
        "display.protected_scanout",
        "display.scanout.protected",
        Layer::Role,
        RenameKind::Rename,
        true,
    ),
    e(
        "video.protected_decode",
        "video.decode.protected",
        Layer::Role,
        RenameKind::Rename,
        true,
    ),
    e(
        "audio.protected_out",
        "audio.output.protected",
        Layer::Role,
        RenameKind::Rename,
        true,
    ),
    e(
        "audio.rate_trim",
        "audio.output.rate_trim",
        Layer::Role,
        RenameKind::Rename,
        true,
    ),
    e(
        "media.protected_path",
        "media.path.protected",
        Layer::Surface,
        RenameKind::Rename,
        true,
    ),
    e(
        "capture.protected_in",
        "capture.input.protected",
        Layer::Role,
        RenameKind::Rename,
        true,
    ),
    e(
        "replicated_state_machine",
        "replication.state_machine",
        Layer::Role,
        RenameKind::Rename,
        true,
    ),
    // ── Imprecise names replaced by the surface they mean ───────────
    // `socket` is the one rename that cannot be a blind codemod: each
    // site reclassifies to the transport it actually is. The canonical
    // here is the representative default; mechanical = false gates it.
    e(
        "socket",
        "transport.stream",
        Layer::Surface,
        RenameKind::Rename,
        false,
    ),
    // `display.still` / `display.video` both collapse to `display.scanout`
    // but each needs a `max_refresh_hz` / minimum-refresh fact added.
    e(
        "display.still",
        "display.scanout",
        Layer::Role,
        RenameKind::Rename,
        false,
    ),
    e(
        "display.video",
        "display.scanout",
        Layer::Role,
        RenameKind::Rename,
        false,
    ),
    e(
        "audio.pcm",
        "audio.sample",
        Layer::Surface,
        RenameKind::Rename,
        true,
    ),
    e(
        "display.draw",
        "video.draw",
        Layer::Surface,
        RenameKind::Rename,
        true,
    ),
    // Maps to the landed input identifier (or a richer appended
    // `InputTouchEvent` envelope once it lands) — per-site judgement.
    e(
        "display.touch_event",
        "input.touch_event",
        Layer::Surface,
        RenameKind::Rename,
        false,
    ),
    // ── Documentation-only wire-name corrections ────────────────────
    e(
        "audio.pcm",
        "AudioSample",
        Layer::WireContent,
        RenameKind::DocOnly,
        true,
    ),
    e(
        "audio.encoded",
        "AudioEncoded",
        Layer::WireContent,
        RenameKind::DocOnly,
        true,
    ),
    e(
        "display.draw",
        "VideoDraw",
        Layer::WireContent,
        RenameKind::DocOnly,
        true,
    ),
    e(
        "frame.ethernet",
        "EthernetFrame",
        Layer::WireContent,
        RenameKind::DocOnly,
        true,
    ),
    e(
        "control.fmp",
        "FmpMessage",
        Layer::WireContent,
        RenameKind::DocOnly,
        true,
    ),
    // ── ABI-expansion naming refinements ────────────────────────────
    e(
        "storage.block.v1",
        "storage.block",
        Layer::Surface,
        RenameKind::Rename,
        true,
    ),
    e(
        "buffer.lease_ring.v1",
        "buffer.lease_ring",
        Layer::Surface,
        RenameKind::Rename,
        true,
    ),
    e(
        "net.stream.scaled.v1",
        "transport.stream",
        Layer::Surface,
        RenameKind::Rename,
        true,
    ),
    e(
        "net.packet.v1",
        "transport.packet",
        Layer::Surface,
        RenameKind::Rename,
        true,
    ),
    e(
        "fpga.region.v1",
        "fpga_region",
        Layer::Provider,
        RenameKind::Rename,
        true,
    ),
    e(
        "accelerator.queue.v1",
        "accelerator.queue",
        Layer::Surface,
        RenameKind::Rename,
        true,
    ),
    // ── Provider-contract spelling normalization ────────────────────
    e(
        "namespace",
        "storage.namespace",
        Layer::Provider,
        RenameKind::Rename,
        true,
    ),
    e(
        "object",
        "storage.object",
        Layer::Provider,
        RenameKind::Rename,
        true,
    ),
];

/// `const`-fn constructor so `RENAME_MAP` reads as a compact table.
const fn e(
    legacy: &'static str,
    canonical: &'static str,
    layer: Layer,
    kind: RenameKind,
    mechanical: bool,
) -> RenameEntry {
    RenameEntry {
        legacy,
        canonical,
        layer,
        kind,
        mechanical,
    }
}
