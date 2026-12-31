# Protocol Surfaces and Session Continuity

This document defines Fluxor's protocol substrate above channels: the
protocol surfaces (stream, datagram, packet, multiplexed session, and
the session-control sideband), the five session continuity classes, and
the architectural roles (transport anchor, session worker, session
directory) that sit above them. It is the reference that modules,
manifests, and graph configs use for protocol-surface vocabulary.

Every surface is a channel contract under
`crates/fluxor-abi/src/contracts/net/`. The kernel does not learn any of them:
protocol state lives entirely in modules.

## The Contract Files

Source: `crates/fluxor-abi/src/contracts/net/`.

| File | Surface | Opcodes | Status |
|------|---------|---------|--------|
| `net_proto.rs` | stream | `0x01..0x19` | live: `ip`, `tls`, `ota_registry`, the host net provider, downstream `http` |
| `datagram.rs` | datagram | `0x20..0x43` | live: `ip`, the host net provider, `dns`, `log_net`, `quic`, `tls` (DTLS mode) |
| `packet.rs` | packet | `0x53..0x54`, `0x64..0x69` | decision seam live: `ip`, `seam_shard`, `fwd_split`, `packet_echo_director` fixture |
| `identity.rs` | address control | `0xA0..0xA3`, `0xA8..0xAD` | live: net identity self-registration; `ADDR_ADD`/`DEL`/`ARM`/`FENCE` in, `MSG_ADDR_ADDED`/`ARMED`/`FENCED`/`REFUSED` out, the VIP authority's check and verdict |
| `session_ctrl.rs` | session control | `0x70..0x9F` | live: `echo_anchor` / `echo_worker` fixtures; downstream `http` as a multi-session anchor with `ws_echo_worker` behind it |
| `mux.rs` | multiplexed session | `0xB1..0xCF` | live: `quic`, `mux_echo` fixture |
| `peer_identity.rs` | peer identity | `0xC8` (also `mux`'s peer-identity record) | live: `tls`, `quic` |

The exchange contract (`crates/fluxor-abi/src/contracts/exchange.rs`, see
`exchange.md`) carries no row and holds no opcodes. It is an
application-effect surface rather than a transport — one request and its
answer between any requester and any provider — and its records are not
TLV-framed: each is one channel record `[kind][flags][id: 14 bytes]` +
payload on a mailbox edge, so it never shares a channel with the surfaces
in the table and needs no disjoint range.

Every row in the table shares the 3-byte TLV header `[msg_type: u8][len: u16 LE]`,
so the `net_read_frame` / `net_write_frame` helpers in
`crates/fluxor-rt/src/net.rs` work unchanged on all of them.

`ws_frame.rs` lives in that directory too and
deliberately carries no row: it defines a connection-addressed envelope
(`[conn: u32][opcode: u8][fin: u8][payload_len: u16]`) rather than a
message-type range, so it holds no opcodes and the TLV helpers do not apply
to it.

Every message type of every surface in the table is declared once, in the
ABI registry's `net_tlv` msgset (`crates/fluxor-abi/registry/registry.toml`), and the
generator refuses two members taking one value: a channel that carries
several surfaces, or a mis-wired one, cannot misparse.

## The Protocol Surfaces

### Stream Surface

Contract: `crates/fluxor-abi/src/contracts/net/net_proto.rs`. Full opcode and
payload reference: `network.md`.

Ordered byte streams: TCP, TLS-over-TCP, HTTP/1.x, MQTT, WebSocket
after upgrade. Operations: bind/listen, connect, accept/connected,
send, receive, close, error. The contract is stream-only: only
`SOCK_TYPE_STREAM` (1) is accepted on `CMD_CONNECT_TO`, and any other
`sock_type` fails with INVALID. Every record has one length. The peer
report (`MSG_PEER` 0x07) names the stream's remote end once, before its
first data.

Binds and dials are answered exactly once each, by name. A bind carries its
module's `requester_tag`, echoed in `MSG_BOUND` or the refusal. A dial
carries the tag and an id of the module's own (`Dial`), echoed in
`MSG_CONNECTED` or `MSG_ERROR` within `CONNECT_GIVE_UP_MS` (15 s) of the
transport reading it, name resolution included. A module that gives a dial
up makes the next under another id, and closes the connection the abandoned
one opens after all.

Five sidebands ride the stream's own channel as surfaces of their own, each
owning a dense range of the `net_tlv` values: `stream_retx` (0xD0–0xD2, the
retransmission hand-off to a consumer that keeps its own copy of what it
sends), `stream_trace` (0xD3, the trace context), `stream_cursor`
(0xD4–0xD6, the continuity cursors), `stream_credit` (0xD7, how far a
consumer may send on a connection without holding its lane) and
`secure_session` (0xD8–0xDC, what a secured session agreed for traffic
beside it, the secrets it exports, and the certificates of its ends). The
graph asks for the last, in the session stage's parameters. A connection
carries one of the others only when its consumer asked (`flags` on
`CMD_BIND` / `CMD_CONNECT_TO`: `TRACE`, `CURSORS`, `CREDIT`) and its
provider granted it (`flags_granted`; `RETX` is granted, never asked, where
every consumer of the channel declares `retains_send`). Every consumer of a
fanned channel skips unknown types and connections it does not hold. Record
sizes are bounded per port (`max_record` / `accepts_record`), not by a
constant. Details: `network.md` §Sidebands, §Send retention, §Record
bounds.

Who resolves: the provider that receives the `CMD_CONNECT_TO` record.
A target is an IPv4 or IPv6 literal, or a DNS name (`AF_NAME`), and a
name is resolved by the network, never by the module that dials —
the host net provider through the host's `getaddrinfo` on a resolver thread with a
60 s positive cache, `ip` through its stub resolver against the DHCP
server's nameserver or the `resolver` param, the wasm host by URL. A
provider that cannot resolve answers an `AF_NAME` target with INVALID,
and one with no IPv6 stack answers an `AF_INET6` literal the same way.
`ip` serves both: a name through its stub resolver, an `AF_INET6` literal
from an IPv6 address of the dialler's own (`UNREACHABLE` with none, or on a
build without IPv6). An IPv4 literal is the only target every provider
dials.

### Datagram Surface

Contract: `crates/fluxor-abi/src/contracts/net/datagram.rs`.

Message-oriented transports: UDP, DTLS, DNS, telemetry. Endpoints are
provider-allocated one-byte handles (`ep_id`), and the source address
rides every RX frame so a consumer can survive peer migration.
Addresses are big-endian, ports little-endian.

| Opcode | Name | Payload |
|--------|------|---------|
| `0x20` | `CMD_DG_BIND` | `[port: u16 LE][flags: u8][requester_tag: u16 LE]` — `BIND_FLAG_RX_ONLY` (0x01) is advisory; `BIND_FLAG_WAIT_SENDABLE` (0x02): a send that cannot leave yet (link busy, next hop resolving) stays on the channel up to one resolution deadline, then is answered `MSG_DG_ERROR` `UNREACHABLE` |
| `0x21` | `CMD_DG_SEND_TO` | `[ep_id: u8][af: u8][addr: 4\|16 BE][port: u16 LE][data…]` |
| `0x22` | `CMD_DG_CLOSE` | `[ep_id: u8]` |
| `0x40` | `MSG_DG_BOUND` | `[ep_id: u8][local_port: u16 LE][requester_tag: u16 LE]` — the bind's tag echoed |
| `0x41` | `MSG_DG_RX_FROM` | `[ep_id: u8][af: u8][src_addr: 4\|16 BE][src_port: u16 LE][data…]` |
| `0x42` | `MSG_DG_CLOSED` | `[ep_id: u8]` |
| `0x43` | `MSG_DG_ERROR` | `[ep_id: u8][answer: i8][requester_tag: u16 LE]` — a refused bind: `NO_ENDPOINT` (0xFF) and the bind's tag; any other error: the endpoint and tag 0 |

`af` is 4 (IPv4) or 6 (IPv6) as literal values (not POSIX constants),
giving address prefixes of 8 (`V4_ADDR_PREFIX`) or 20
(`V6_ADDR_PREFIX`) bytes before the payload. Every `CMD_DG_SEND_TO`
carries an explicit destination; there is no connected-default TX
form.

A bind's outcome is attributed by its requester tag, the stream
surface's (`RequesterTag`, the requesting module's index + 1): two
modules binding on one lane each claim only the `MSG_DG_BOUND` or the
refusal on their own tag, as a stream bind's is in `MSG_BOUND` and its
`MSG_ERROR`. A
refused bind allocated no endpoint, so it names `NO_ENDPOINT` (0xFF,
never 0, which is an endpoint); endpoint ids are 0..=254.

Every command has one shape, and none names an owner. The provider
records against each endpoint the owner the kernel attests for the
channel its bind arrived on (`channel::FACTS`, the owner of the module
writing the channel), and refuses a send or close on it from a channel of
another owner with `DENIED`.

### Packet Surface

Contract: `crates/fluxor-abi/src/contracts/net/packet.rs`.

The pre-transport decision seam: `ip` hands a director each inbound
packet's headers before any transport state exists for it, and holds the
buffer until the director settles it. Decision records carry two flags,
checksum-ok (`RX_FLAG_CSUM_OK`) and has-timestamp
(`RX_FLAG_HAS_TIMESTAMP`).

#### Pre-transport decision seam

The contract's verbs are consumed by the `ip`
module with `packet_decision = pre_transport`: a point between L3
validation and transport demux where a director settles every inbound
IPv4 packet before any connection state exists for it. The stack's own
control traffic never reaches it: ICMP, and the DHCP server-to-client
replies that give the stack its address, are answered locally, so a
director decides flows and never whether the host is on the network.

`ip` parses and validates each packet once — whole (fragments are
refused before the seam and counted), L3 checksum, addressed to one of
its local addresses, L4 header parsed and its checksum verified — then
writes a `MSG_PKT_DECIDE` (0x64) record on `packet_out` and holds the
frame. The record carries `pkt_id`, family, protocol, the canonical
tuple, ingress interface and RX queue, `RX_FLAG_*` (checksum-ok set only
after verification), timestamp, frame length and the L4 offset: enough
to decide on, never the bytes, so a director does not re-parse.

The director answers with one `CMD_PKT_DISPOSE` (0x53) on `packet_in`:

| Disposition | Effect | Arguments |
|---|---|---|
| `LOCAL` | resume the ordinary transport path | — |
| `DROP` | release silently | reason |
| `REJECT` | release and answer the sender: TCP RST, ICMP port-unreachable, or nothing | reason, response |
| `TUNNEL` | hand the whole frame to `packet_fwd` as `MSG_PKT_FORWARD` (0x65) | attach id, flow epoch |
| `DSR` | as TUNNEL | endpoint id, rewrite id |
| `MIRROR` | resume the transport path AND forward one copy as TUNNEL does, within `packet_mirror_budget` copies a second; a copy not made is reported (`MSG_PKT_MIRROR_LOST` 0x68) | mirror id, flow epoch |
| `CHAIN` | as TUNNEL, for a service-chain hop (the hop writes its own encapsulation) | chain id, stage, flags, instance |
| `TUNNEL`/`DSR`/`CHAIN` \| `COPY` (0x80) | forward-and-copy: the frame forwarded as the base disposition says, and one copy as a `MIRROR` record within the same `packet_mirror_budget` (a copy not made is reported as a `MIRROR`'s is) — how a tunnelled, direct-return or chained flow is mirrored | the base's six bytes, then a `MIRROR`'s six (`DISPOSE_COPY_LEN` 17) |

Ownership follows the disposition: a buffer has one owner at a time and
a second disposition for the same `pkt_id` is stale — `pkt_id` is
`[slot:8][generation:24]`, so a released or reused slot cannot be acted
on twice. The split is lopsided deliberately: the slot takes the bits it
needs and the generation takes the rest, because a generation coming all
the way round while one disposition is still in flight is the only way a
stale id could match a live hold. Twenty-four bits is 16.7 million
intakes against a hold the deadline already bounds — a generation narrow
enough for a line-rate burst to wrap would put that match back within
reach. `CMD_PKT_CLONE` (0x54) holds a second copy under a new id
(`MSG_PKT_CLONED` 0x66) for a director that wants the copy held for a
disposition of its own; `MIRROR` is the bounded completion of the common
case — deliver, and copy if the budget allows, never holding the original
for the copy, every lost copy counted and reported with the running total.

IPv6: with `seam_v6` naming up to four addresses, `ip` describes every
TCP or UDP packet to one of them as `MSG_PKT_DECIDE6` (0x69,
`DECIDE6_LEN` 58: the same fields, the addresses sixteen bytes wide) — a
message of its own, so a director that reads only IPv4 records is
unaffected — after verifying its transport checksum over the RFC 8200
pseudo-header (a zero UDP checksum is refused). A packet with extension
headers (a fragment among them) or another protocol never reaches the
seam. The stack answers neighbour solicitation and echo for those
addresses itself, as it answers ICMP for IPv4. `LOCAL` and `MIRROR`
deliver an IPv6 TCP or UDP packet to `ip`'s own IPv6 transport (`v6t.rs`,
built on the aarch64 profile; the seam addresses are local addresses) and
release anything else, or everything on a build without it, counted
(`v6_no_local`);
`REJECT` answers with an IPv6 RST or ICMPv6 port unreachable quoting what
fits the minimum MTU; the forwarding dispositions forward the frame whole.

The hold is bounded twice. `packet_holds` slots — a declared capacity of
`ip`, one frame each in its heap, that a graph turning the seam on states
(the profile's figure is `abi::config::ip::MAX_PACKET_HOLD`, 32 on the host
profile; with the seam off there are none) and at most the 256 a `pkt_id`
slot names — a packet arriving with every slot taken is
refused and counted (`hold_refused`), never displaces one. The director's
ring is not a third bound: a packet arriving while it is full is held with
its record owed, and owed records go out in arrival order as it drains
(`desc_deferred`); an owed hold is not the director's to dispose (an id
naming it is stale), and one still owed at its deadline is released with
no `MSG_PKT_EXPIRED` (`desc_expired`) — the director never heard of it. And
`packet_hold_ms` per packet: a hold past its deadline is released and
reported (`MSG_PKT_EXPIRED` 0x67). A forward that does not fit the
forward ring stays held with its disposition pending and is retried each
step until it goes or expires.

Those two bounds are what a director is sized against. The slots are the
in-flight decision window, so a director answering in `t` sustains an
offered rate of at most `packet_holds / t` decidable packets per
second before arrivals start being refused; `packet_hold_ms` is the hard
ceiling on any single decision, past which the packet is released whether
the director has answered or not. Both are arithmetic over declared
constants and hold regardless of hardware. What is NOT declared here is
the seam's own per-packet cost — the frame copy into the slot and the
round trip to the director — which is a measured quantity per platform
and profile, not a property of the contract. A director design that
depends on it needs that measurement, not this relation.

The seam is wholly present or wholly absent: `packet_decision = off`
(the default) with the ports unwired is byte-identical to a stack without
it, and either half without the other is refused at construct. Tables,
affinity, health and policy are the director's; `ip` supplies the
validated headers, the buffer, and the ownership rules.
`modules/fixtures/packet_echo_director` is the reference director for
this surface.

`MSG_PKT_FORWARD` hands the whole frame to whatever consumes `packet_fwd`,
and that consumer does the wire work a TUNNEL or DSR disposition implies:
encapsulation, address and MAC rewrite, egress, and the return path. That
work is a fluxor capability rather than a director's, by the same test
every contract here answers to — encapsulating a frame means the same
thing on bare metal and on a host stack, it is a primitive rather than a
policy, and it is consumed across owners. The director chooses WHICH
attachment or endpoint; it does not put bytes on the wire. Nothing in the
tree consumes `packet_fwd`, so a composition using TUNNEL or DSR supplies
that consumer itself.

### Multiplexed Session Surface

Contract: `crates/fluxor-abi/src/contracts/net/mux.rs`.

Transports exposing many logical streams over one association. This
keeps QUIC-class transports off a false TCP-shaped abstraction: a
consumer sees streams, not packet protection. Operations: session
open/close, stream open/accept/close, per-stream send/receive,
per-stream and per-session error, readiness signalling.

Every stream-scoped message carries `session_id` (u32 LE, the
transport association) and `stream_id` (u32 LE, per session). Both are
opaque. A `session_id` names one session, not the provider's slot for it:
the next session in that slot has another id, and a command that arrives
for a session already over is dropped. The
`stream_id` is an OPAQUE LOCAL HANDLE, not the transport's own stream
identity: data-plane commands address a stream by the handle, and the
wire id travels as metadata on the opened/accepted event for the
applications that need it (HTTP/3 names streams by it in GOAWAY and
PRIORITY_UPDATE). Neither is derivable from the other.

Stream open takes bidi / unidirectional / urgent flags; opened and
accepted events add a generic initiator bit. Every open is answered
exactly once. Receive credit is
`CMD_MUX_STREAM_ACK` (0xB5): the consumer's acknowledgement is what
advances the provider's receive windows, and it is owed for every byte
delivered, though the stream has ended since; bytes a reset kept from
being delivered are the provider's to give back.

Send credit is `MSG_MUX_STREAM_CREDIT` (0xCC) and
`MSG_MUX_SESSION_CREDIT` (0xCD): how far the consumer may send on one
stream, and over all the session's streams. A write within both limits is
taken at once, so a consumer that keeps within them never makes one
session wait for another's peer. Past them, backpressure is the command
channel: a `CMD_MUX_STREAM_SEND` the provider has no
room for yet is held by its session and applied once there is room, while
other sessions' commands go on; a further write or close for that session
waits at the channel's head, so the consumer's own channel write is what
waits — a write is never dropped, truncated or refused for want of room,
only for a stream that cannot take it at all. A session whose peer keeps
its writes waiting for the idle timeout in force is closed, whether over
one write or a run of them.

`CMD_MUX_SESSION_CLOSE` (0xB1) with `STATUS_OK` closes in order: what the
consumer sent before it is delivered first, for at most
`SESSION_CLOSE_FLUSH_MS`. Any other reason closes at once. Either way the
peer is told, with the application code the command carries. Abrupt
termination of a stream is `CMD_MUX_STREAM_RESET` (0xB7) /
`CMD_MUX_STREAM_STOP_SENDING` (0xB8) outbound and
`MSG_MUX_STREAM_RESET` (0xCA) / `MSG_MUX_STREAM_STOPPED` (0xCB) inbound,
each carrying an opaque application error code the provider never
interprets. Peer identity is `MSG_MUX_PEER_IDENTITY` (0xC8).

A session also carries unreliable datagrams, without a stream and outside
all credit. `CMD_MUX_DATAGRAM_SEND` (0xB6) is `[session:4][key:1][data]`:
at most `max_datagram` bytes of data, which `MSG_MUX_SESSION_OPENED` (0xC0)
gives as its last field and which is 0 when the peer takes none.
A datagram waits in the provider for room to be sent, and replaces the
unsent one of its session with the same key. The key is a number the
sender chooses, one for each flow whose newest datagram is the one that
counts, and is not sent to the peer. When more keys wait than the provider
has places for, the oldest datagram makes way. `MSG_MUX_DATAGRAM_RX` (0xC7)
is `[session:4][data]`, delivered ahead of the session's stream data; one
that finds the consumer's channel full is dropped, never kept to arrive
late. Nothing answers a datagram: the provider counts those it did not send
and those nobody read, and a consumer that has to know what arrived numbers
its data.

The surface is protocol-neutral and complete: the provider implements
the whole lifecycle for every session it carries, whatever ALPN was
negotiated. The negotiated ALPN itself crosses as opaque bytes on
`MSG_MUX_SESSION_OPENED`, so choosing behaviour from it is the
consumer's decision, not the transport's.

The provider is the `quic` module. Its consumers are `remote_channel`, the
`mux_echo` fixture, and downstream HTTP/3 and MQTT-over-QUIC modules. `quic` bounds one reliable write at
`MUX_QUIC_STREAM_SEND_MAX` (1200 bytes) — a transport bound, not a
profile restriction — and refuses an oversize write rather than
truncating it. It keeps every byte it sends until the peer acknowledges
it, and repairs a lost packet's STREAM, CRYPTO and control frames in new
packets (RFC 9000 §13.3, RFC 9002): what it sends again is what was lost
and not acknowledged since, never the bytes behind it that arrived.
Stream bytes that arrive behind a gap are kept, up to `MAX_STREAM_RANGES`
pieces for each stream and only within its receive buffer, and handed over
in order once the gap fills. A packet whose STREAM data it could not take
whole is left unacknowledged, so the peer sends it again. A connection that
is paired for a takeover keeps nothing behind a gap, since the record its
successor continues from carries bytes in order only; such a packet is left
unacknowledged too. So is one of the single byte stream that a `quic` with no
`alpn` carries.

`quic` sends a datagram as an RFC 9221 DATAGRAM frame, once: a lost one is
not repeated. It holds `MAX_HELD_DATAGRAMS` of a session, each until the
packet that carries it has left. Of those that arrive, one step hands over
at most `MAX_STEP_DATAGRAMS`, and no more once they have taken half the room
in the consumer's channel: the rest is for the streams of every session. A
packet left unacknowledged delivers none of its datagrams, for it comes
again. Datagrams count toward the congestion window like everything else, and
share it with the session's streams: from a
session's datagram until `DATAGRAM_ROOM_MS` after it, stream data fills at
most half the window, so that the next datagram still finds room after a
loss has taken it to 7/10. One packet of stream data may always be in flight.
Datagrams go into a packet first, and stream data takes the room they leave.
When stream data waits and its last turn is two round trips ago or more, the
next full packet is filled with it before any datagram leaves, so neither
stalls the other. Its turn is such a packet, or one that left none of it
waiting. A session that sends no datagram has the whole window for its
streams.

The congestion control of `quic` is the Reno-friendly region of CUBIC (RFC
9438 §4.3 and §4.6) without the cubic function. The losses of one flight take
the window to 7/10 once, never under two packets. It then grows by 9/17 of a
packet a round trip until it is where the loss found it, and by a whole packet
from there on. Where the minimum of two packets cut the reduction short it
grows by whole packets at once. A window that is not used does not grow, in any
session. Slow start, the recovery period and persistent congestion are those of
RFC 9002 §7.

### Session Control Sideband

Contract: `crates/fluxor-abi/src/contracts/net/session_ctrl.rs`. See
§SessionCtrl Envelope for the opcode table.

The control plane between transport anchors, session workers, and
session directories: attach/detach, drain, chunked opaque state
export/import with CRC32 integrity, resume, epoch bump, relocation,
and a hello handshake carrying role constants (`ROLE_ANCHOR` 1,
`ROLE_WORKER` 2, `ROLE_DIRECTORY` 3). The same framing carries the
transport-continuity commands (`0x7A..0x8A`, one reply opcode `0x9A`
with a record type) a transport provider answers for the connections
it owns — see `network.md` §Transport Continuity.

## The Five Continuity Classes

Sources: `tools/src/config/validate.rs`,
`tools/src/config/manifest.rs` (`CONTINUITY_CLASSES`),
`crates/fluxor-abi/src/contracts/net/session_ctrl.rs` (`CC_*` wire constants).

Session continuity is a declared, validated graph property. A graph
declares the class its workload requires in a top-level `continuity`
block (`id`, `class`, and per-class member fields), and the config
tool confirms the structural pieces exist at build time. The five
classes, with the structure the validator requires:

### `reroutable`

The service may move freely; existing flows may be dropped or retried,
new flows route elsewhere. Examples: DNS, short HTTP, stateless UDP
request/response. Required structure: none.

### `drain_only`

Existing flows finish gracefully; nothing is resumed or preserved
beyond drain. Examples: HTTP request/response services, short broker
operations, simple relays. Required structure: none checked by the
validator; the operational expectation is that the consuming module is
drain-capable (exports `module_drain` — see `reconfigure.md`).

### `resumable`

The client may reconnect and the application session resumes from a
token, cursor, lease, or session identifier. Examples: MQTT session
resume, watch-stream cursors, delivery cursors. Required structure: at
least one declared member (the anchor or a worker) provides the
`session.resume` capability.

### `edge_anchored`

The client-visible transport stays attached to a stable anchor while
the session worker moves behind it. Examples: broker front doors, push
gateways, long-lived watch streams. Required structure: an `anchor`
member providing a `transport.anchor.*` capability, one or more
`workers` providing `session.worker`, and, when more than one worker
is declared, `session.handoff` on every worker. This class delivers
no-reconnect maintenance for TCP/TLS workloads without live TCP
migration.

### `transport_migratable`

The transport association itself may change path or attachment point
without client reconnect. Required structure: a declared `mechanism`,
one of:

- `native_primitive` — the peer changes address and the connection
  follows it (RFC 9000 §9). The `anchor` must carry the mux itself — a
  `transport.mux.*` transport and `transport.anchor.mux`, as `quic`
  declares — configured as a server that does not advertise
  `disable_active_migration`. The serving host does not move, so there
  is no fence, reservation, directory, AEAD class or failover budget,
  and declaring any of them is refused. This covers client migration
  only; a standby host continuing the connection is
  `platform_replicated_state`, where quic is an admitted mux anchor.
- `platform_replicated_state` — the anchor must provide one of
  `transport.anchor.datagram`, `transport.anchor.stream.secure` or
  `transport.anchor.mux`, and a stream or mux anchor is admitted only on
  a bare-metal target, where Fluxor owns the whole transport (on a
  hosted target TCP belongs to the host kernel and cannot be
  checkpointed); a `directory` member must provide `session.directory`;
  the graph must contain providers for `session.reservation`,
  `security.key_wrap`, `fence.enforceable`, and `durable.rpo_zero`, and
  the fence in two halves — the ip module's, whose `cutoff` reaches
  `wire` on the target, and an out-of-band fence agent declaring
  `cutoff = "wire"` for itself; the declared `aead` class must equal
  the anchor's own `transport.anchor` `aead` fact — the declaration
  names the anchor's AEAD class rather than choosing it, and tls states
  `implicit_counter` where quic states `on_wire_sequence` — and an
  `implicit_counter` anchor is admitted only where it also states
  `horizon = "exact"`, a counter that cannot skip forward on takeover
  reaching the class only where the standby holds each record before the
  peer is shown it, and otherwise topping out honestly at `resumable`;
  and the declared `failover_budget_ms` must be strictly below
  `client_keepalive_ms`.

Declaring `mechanism` or `aead` under any other class is a hard
error. The validator checks structure only (the presence of the
declared providers, the target facts and the budget inequality), not
behaviour under fault.

The transport providers here — `ip` for TCP, `tls` for the record
layer, `quic` for the mux — answer the session-control contract's
transport-continuity commands (`network.md` §Transport Continuity);
`ip` provides `fence.enforceable`. The directory, reservation, key-wrap
and durable providers are usually cluster services rather than modules of
this graph, and are declared as members placed on their own node with
`node: <name>` (§Remote Channels and Placement); a graph that resolves
them locally satisfies the class just as well, and one that lacks them
entirely is refused.

The out-of-band fence is the exception that must be placed. Its
`cutoff = "wire"` counts only from a member on another node, because a
module inside the failure domain cannot be the evidence that the domain
is quiet — a same-node module declaring the wire is refused by name.

A composition of this class takes the shape: on a Pi 5 the `tls` module is
the anchor — it owns the secure attachment the client sees — over the `ip`
module's TCP, with the session directory and the fence agent declared as
members placed on a second node. The fence agent is the reference
out-of-band provider (the `fence_agent` module): it answers the same
address-control verbs as `ip` (`network.md` §Emission Control), and its cut
is a command run on that node — at the reference bench, the smart plug the
board is wired to. A cut host keeps running on what its supply holds, so
the agent reports the fence only once a declared hold-up has elapsed on top
of the command's own success, and a command that cannot be spawned or exits
non-zero is refused rather than reported as a fence.

## Architectural Roles

These are module roles, not kernel features. The role constants are on
the wire in the session-control hello; the capability names live in
the shared vocabulary (`crates/fluxor-contracts/src/vocabulary.rs`) and are
documented in `capability_surface.md`.

### Transport Anchor

Owns the client-visible transport attachment: the listening socket or
inbound endpoint, accepted client transport state, the TLS or QUIC
attachment point, a stable front-door identity. The anchor is
deliberately conservative about movement: it stays put so the client
connection does not have to. Anchors suit server-class and edge-class
targets; constrained devices usually act as clients served by an
anchor elsewhere. Capabilities: `transport.anchor.stream`,
`transport.anchor.stream.secure` (declared by the `tls` module),
`transport.anchor.datagram`, `transport.anchor.mux`.

### Session Worker

Owns movable state: application session state, routing state,
watch/filter state, fan-out planning, durable interaction with
backends. Workers may be local or remote relative to the anchor, and
are moved, drained, resumed, or replaced according to continuity
policy. Capabilities: `session.worker`, plus `session.handoff` and
`session.resume` where supported.

### Session Directory

Provides placement and continuity metadata: `session_id` → current
worker binding, continuity class, `session_epoch`, resumption
metadata. It is a role, not necessarily a dedicated binary. Its own
continuity class is normally `resumable`: replicated and
recoverable, but with no client-facing transport to preserve.

No directory implementation exists in this repository; the following
semantics are the design contract a directory must satisfy. The
minimum write semantic is single-writer authority per
`(session_id, session_epoch)`: one authoritative owner decides the
active worker binding for a session generation, and competing stale
writers are rejected. During short directory outages an anchor may
keep serving already-attached sessions from cached bindings but must
not create conflicting new ownership. New-session admission under
partition is per-protocol policy (reject, queue, or tightly scoped
provisional binding), never competing durable ownership.

## Session Identity Model

Source: `crates/fluxor-abi/src/contracts/net/session_ctrl.rs`,
`crates/fluxor-abi/src/contracts/net/net_proto.rs`.

Four identifiers at three scopes:

| Identifier | Wire shape | Scope |
|------------|-----------|-------|
| `conn_id` | u16 LE | per-provider-instance fast-path handle (stream surface) |
| `session_id` | 16 bytes BE | stable logical session |
| `anchor_id` / `worker_id` | 8 bytes BE | stable front-door / worker identity |
| `session_epoch` | u32 LE | monotonic per `session_id`; orders handoffs |

- `conn_id` stays module-local and cheap; it is not a kernel
  resource, and 0 is a valid handle.
- `session_id` is the continuity-aware identifier used by anchors,
  workers, and directories; it is minted by the protocol owner at the
  continuity boundary (usually the anchor at first attach), scoped to
  a deployment rather than globally, and need not appear on the
  public wire.
- `session_epoch` increases on every authoritative rebind; a peer
  presenting a stale epoch is rejected.
- Identity fields are big-endian so raw byte comparison matches the
  canonical rendered identity; epoch, status, and length fields are
  little-endian like the rest of the net contracts. Note the mux
  surface's `session_id` is a different, unrelated identifier (u32 LE
  transport association).

## Content Contracts

Every surface on this page travels on a port typed `NetProto`: one
`[msg_type u8][len u16 LE][payload]` frame per channel write. The
content type names the framing, not the surface; a frame's surface is
fixed by its message-type range, which is why the ranges are disjoint.
Ports that carry a format of their own rather than these frames, such
as a continuity record stream, are typed `OctetStream`.

## SessionCtrl Envelope

Source: `crates/fluxor-abi/src/contracts/net/session_ctrl.rs`.

The session-scoped layouts are read and written through the contract's
typed accessors (`session_id`, `epoch`, `status`, `export_cursors`,
`put_session_header`, `put_attach`, …), never by literal offset: a
consumer that hand-rolls `from_le_bytes` against an offset is invisible
to review when a field widens.

Commands (anchor/directory → worker):

| Opcode | Name | Payload after `[session_id: 16 BE]` |
|--------|------|-------------------------------------|
| `0x70` | `CMD_SC_HELLO` | (no session id) `[role: u8][self_id: 8 BE][flags: u8]` |
| `0x71` | `CMD_SC_ATTACH` | `[anchor_id: 8 BE][epoch: u32 LE][cc: u8][worker_id: 8 BE or zero]` |
| `0x72` | `CMD_SC_DETACH` | `[epoch: u32 LE][reason: u8]` |
| `0x73` | `CMD_SC_DRAIN` | `[epoch: u32 LE][deadline_ms: u32 LE]` |
| `0x74` | `CMD_SC_EXPORT_BEGIN` | `[epoch: u32 LE][total_len: u32 LE][in_consumed: u64 LE][out_produced: u64 LE]` |
| `0x75` | `CMD_SC_EXPORT_CHUNK` | `[epoch: u32 LE][offset: u32 LE][data…]` |
| `0x76` | `CMD_SC_EXPORT_END` | `[epoch: u32 LE][crc32: u32 LE]` |
| `0x77` | `CMD_SC_RESUME` | `[new_epoch: u32 LE]` |
| `0x78` | `CMD_SC_EPOCH_BUMP` | `[old_epoch: u32 LE][new_epoch: u32 LE]` |
| `0x79` | `CMD_SC_RELOCATE` | `[epoch: u32 LE][new_worker: 8 BE]` |

Events (worker → anchor/directory):

| Opcode | Name | Payload after `[session_id: 16 BE]` |
|--------|------|-------------------------------------|
| `0x90` | `MSG_SC_HELLO_ACK` | (no session id) `[role: u8][peer_id: 8 BE]` |
| `0x91` | `MSG_SC_ATTACHED` | `[epoch: u32 LE][status: u8]` |
| `0x92` | `MSG_SC_DETACHED` | `[epoch: u32 LE]` |
| `0x93` | `MSG_SC_DRAINED` | `[epoch: u32 LE]` |
| `0x94` | `MSG_SC_IMPORT_BEGIN` | `[epoch: u32 LE][status: u8]` |
| `0x95` | `MSG_SC_IMPORT_CHUNK` | `[epoch: u32 LE][offset: u32 LE]` |
| `0x96` | `MSG_SC_IMPORT_END` | `[epoch: u32 LE][status: u8]` — `CORRUPT` on CRC mismatch |
| `0x97` | `MSG_SC_RESUMED` | `[new_epoch: u32 LE]` |
| `0x98` | `MSG_SC_EPOCH_CONFIRMED` | `[new_epoch: u32 LE]` |
| `0x99` | `MSG_SC_RELOCATED` | `[epoch: u32 LE][status: u8]` |
| `0x9F` | `MSG_SC_ERROR` | `[epoch: u32 LE][answer: i8]` |

Detach reasons: normal (0), drain timeout (1), stale epoch (2), error
(3), client gone (4). Status codes: OK (0), stale epoch (1), unknown
session (2), no capacity (3), corrupt (4), not ready (5), unsupported
(6), cursor mismatch (7).

Stale-epoch rejection is the contract's ordering invariant: a receiver
rejects any message whose epoch is below the last authoritative epoch
it holds for that `session_id`. The in-tree worker fixture rejects and
reports the event on the monitor path; replying with `MSG_SC_ERROR` is
the contract's provision for peers that want an in-band signal.

## Observability

Anchors, workers, and directories emit `MON_SESSION` lines at
session-control transitions, on the same telemetry channel used for
other per-module visibility. The line format is specified in
`monitor-protocol.md`: one line per transition, with `session=`
rendered as 32 big-endian hex characters so a single grep follows a
session across all emitters. The fixtures emit via the
`dev_mon_session` SDK helper (`crates/fluxor-rt/src/telemetry.rs`) and
the `SELF_INDEX` syscall.

Event constants for replicated-state failover (`fence_initiated` /
`fence_confirmed`, `vip_moved`, `reservation_granted` /
`reservation_exhausted_stall`, `rpo_loss`,
`unsafe_recovery_epoch_void`, `class_report`) are defined in the
telemetry vocabulary and in `monitor-protocol.md`; no module in this
repository emits them.

## Deployment Patterns

The stacks below are design guidance for composing the surfaces and
roles; apart from the fixture demonstration (§Reference Fixtures),
none of the named front-door modules exist in this repository.

- **Stateless DNS / short HTTP** (`reroutable` / `drain_only`):
  driver → `ip` → consumer. VIPs, anycast, and drain suffice.
- **Broker front door** (`edge_anchored`): an edge anchor owns the
  TCP/TLS client attachment, the protocol parser, keepalive timers,
  and bounded ingress/egress buffers sized to survive a short worker
  rebinding; the worker owns subscriptions, retained state, shard
  routing, and the durable in-flight ledger keyed by packet id and
  `session_epoch`; a directory tracks placement. Worker replacement:
  the anchor enters rebinding mode and pauses new deliveries while
  keeping wire-liveness traffic flowing; the old worker exports its
  state; the directory advances `session_epoch` and rebinds; the new
  worker imports, reclaims the ledger, and resumes from the exported
  cursor; the anchor reopens forwarding once the new worker is ready
  for that epoch. The rebinding buffer's size and overflow policy
  belong in the anchor's declared configuration, not implicit
  defaults.
- **Push gateways and watch streams** (`edge_anchored` or
  `resumable`): the same split, tuned for very large numbers of
  mostly idle long-lived sessions.
- **Internal replication** (`resumable`): both endpoints are under
  platform control and the protocol has its own indices and retry
  logic, so `resumable` is usually enough.
- **QUIC-based services** (`transport_migratable`): the `quic` module
  provides the mux surface over the datagram surface. A client that
  changes address keeps its connection under `native_primitive`; a
  service that must also survive its own host is declared
  `platform_replicated_state` with quic as the mux anchor.

## Delivery Cursors

The exported blob is opaque, but its position in the session is not.
`CMD_SC_EXPORT_BEGIN` carries two session-scoped counters — inbound the
blob accounts for, and outbound it has already emitted toward the
client — and the anchor keeps the same pair for the worker it is
feeding. At export the two must agree exactly.

What they count is the anchor's own transfer unit, fixed by the
binding: bytes of the client stream for an anchor that forwards a
stream, whole envelopes for one that forwards records. The contract
only ever compares the two numbers, so what matters is that an anchor
and its workers count the same thing. A pairing that does not agree
fails at the equality test rather than losing anything.

Equality is what makes a handoff lossless: it says the blob accounts
for everything the anchor delivered and claims nothing it did not, and it
hands the importing worker the offsets to resume from. Disagreement is
a fault, not a race — a short inbound cursor means the worker exported
before its inbound tail ran dry and those bytes are in no blob; an
over-claimed one means a misbound session; an outbound mismatch means
the drain never finished and the client has seen a different prefix
than the blob believes. The anchor refuses such a handoff with
`STATUS_CURSOR_MISMATCH` and leaves the session on the exporting
worker, because a refused handoff costs a maintenance window while an
admitted one costs bytes nobody will ever learn were dropped.

The sequencing that keeps the cursors equal is the two halves of one
obligation: the anchor holds new client bytes from the moment it
issues `DRAIN`, and the worker consumes its inbound tail to dry before
it declares `DRAINED`. The cursors are how that obligation is checked
rather than assumed.

### Refused handoffs

Leaving the session on the exporting worker has a wire shape, because
a worker that declared `DRAINED` consumes nothing until told to. The
anchor detaches the standby, which discards whatever it half-imported,
and sends the exporting worker `CMD_SC_RESUME` at the session's
*current* epoch: no blob was committed anywhere, so nothing advanced,
and the worker still holds the state it exported. It answers
`MSG_SC_RESUMED` at that epoch and resumes consuming from where the
drain left it; only then does the anchor release the ingress it held.
The same return path serves a drain that outlives the deadline `DRAIN`
carried, an import the standby rejected, and a worker error mid-swap.
The client observes a pause bounded by the deadline and nothing else.
`echo_anchor` and `echo_worker` exercise it.

### Many sessions on one control channel

Every session-scoped message names its session, so one anchor–worker
channel pair carries as many sessions as the anchor serves, each
attached, drained, exported and resumed on its own under its own
epoch. What the contract does not carry is the data-plane address:
`CMD_SC_ATTACH` has no field for the connection an envelope will name.
A multi-session anchor therefore mints `session_id` so the correlation
is recoverable from the identity itself — the fixtures use
`[anchor_id:8][counter:8]`; a connection-addressed anchor puts its
connection id and a generation in the low bytes — and a worker keeps
the map from data-plane address to session, rebuilt from the
identities it imports. The fixtures are single-session by choice, not
by contract.

## Handoff and Reconfigure Integration

Drain-first reconfigure is necessary but not sufficient for classes
above `drain_only`. Protocol modules additionally need opaque state
export/import, epoch coordination, preserved anchor behaviour where
applicable, and ready signalling so a replacement is not made live too
early.

Handoff is module-owned and opaque. The kernel preserves channels,
module identity mapping, lifecycle hooks, and opaque exported state
blobs; it never interprets TCP control blocks, QUIC packet spaces, TLS
secrets, subscription state, or cursors.

For `edge_anchored` maintenance the anchor survives, the worker drains
and exports, the new worker imports and attaches, and the client
transport stays alive. The target is planned maintenance and
controlled relocation: if the anchor itself crashes, client-visible
continuity is only as strong as the protocol's resume story or a
separate anchor-HA mechanism.

Machinery that fits anchor-preserved replacement: staged node images
via `graph_slot` with activation by epoch change, and deferred
readiness (`deferred_ready = true` in the manifest) so a module delays live
participation until import and attach complete. `graph_slot`
activation is whole-graph, so anchor-preserved worker swap uses an
equivalent staging mechanism instead: both worker generations resident
and statically wired, with the anchor's forwarding flip as the
activation (§Reference Fixtures). On quorum-durable deployments a
cluster-coordinated epoch transition serves the same role; the
architecture requires staged, fenced handoff with explicit ready and
epoch semantics, not a particular staging primitive.

## Remote Channels and Placement

`modules/foundation/remote_channel/` is the natural fabric between
anchors and movable workers: when the worker moves, the
anchor–worker boundary is a channel boundary, and remote channels let
it cross nodes without rewriting the module model. When an anchor
terminates TLS, DTLS, or QUIC crypto and forwards post-decrypt traffic
to a worker on another node, that hop becomes the trust boundary, and
the transport under the remote channel must provide mutual
authentication, integrity protection and encryption: `remote_channel`
authenticates and encrypts nothing itself. It speaks `net_proto` to the
clear side of a mutual-TLS `tls` instance and, by default, uses a session
only once that instance's `peer_identity` binds the peer, or it speaks
the mux contract to `quic`, one stream per channel. It carries each
channel's records whole and refuses a session whose channel table differs
from its own (see [`mesh.md`](mesh.md#transport)). Continuity expectations
differ per edge: internal cluster streams may be `resumable` while
external client sessions are `edge_anchored`.

A graph is instantiated on one node, but a continuity declaration may
name members that live on others. Such a member is declared in
`modules[]` with a placement:

```yaml
modules:
  - name: directory
    type: directory_stand_in
    node: bench
  - name: fence_agent
    node: bench
```

A placed member carries its name, type, node and `variant` and nothing
else — its parameters and its wiring belong to the graph that instantiates
it. The composer lifts it out of the module list as the graph is
normalised, so every pass that reads that list sees only what this node
runs, and then resolves its manifest against no target: the declaration is
admitted on the capabilities and facts the member really publishes, and
the member is never held to this node's silicon, its scheduling or its
buffer budget. Nothing is emitted for it, and a wire that names it is
refused, there being no local instance for the wire to land on; the graph
reaches it over a remote channel it wires explicitly.

The anchor is the one member never placed elsewhere: it owns this node's
transport, and a claim about a transport somewhere else is a claim about a
graph this one cannot see. Placement is also what makes "out-of-band"
checkable rather than asserted — the fence agent that proves this node
quiet is admitted only when it is declared on another one.

## Shared Continuity Cores

Source: `crates/fluxor-sdk/src/cores/`.

Reusable continuity logic lives in SDK cores (`fluxor_sdk::cores`) that
modules link:

- `session_handoff.rs` — opaque export/import chunking with
  incremental CRC32 (`HandoffExport` / `HandoffImport`), plus the
  delivery cursors that place a blob in the session's byte streams
  (`SessionCursors` / `cursors_admit`, §Delivery Cursors); consumed by
  `echo_worker` for the anchor-preserved swap and by `echo_anchor` to
  admit it.
- `nonce_reservation.rs` — windowed egress-counter reservation with
  epoch fencing (`NonceReservation`): the holder never emits a counter
  value it has not been granted, grants are refused across an epoch
  boundary, `void_outstanding` invalidates the rest of a block after
  unsafe recovery, and `needs_refill` drives refill-ahead
  double-buffering. This is the anchor side; the granting authority (a
  durable single-writer directory) is not implemented in this
  repository.
- `transport_continuity.rs` and `transport_continuity_record.rs` — the
  TCP/TLS continuity provider and its canonical record codec, linked by
  `transport_continuity` and `quic_continuity` ([network.md](network.md)
  §Transport Continuity).

A core is an SDK file only where two consumers share it. Packaging
(monolithic `ip`, `ip` plus `quic`, or individual modules) is a
per-target decision that exposes the same surfaces, continuity classes,
and capabilities either way.

## Reference Fixtures

- `modules/fixtures/echo_anchor/` — a transport anchor
  (`transport.anchor.stream`). Binds a TCP port on the stream
  surface, accepts one client at a time, mints a `session_id`, and
  attaches a worker with `CMD_SC_ATTACH`.
- `modules/fixtures/echo_worker/` — a session worker
  (`session.worker`, `session.handoff`, `session.resume`). Handles
  attach / drain / detach, uppercases the data plane, and replies
  with the corresponding events.

A graph wires the pair against a network provider; the anchor↔worker
feedback edges require `scheduler.accept_cycles`. With a second worker
on the anchor's `ctrl2_*` / `data2_*` ports and a non-zero
`handoff_after_bytes` param, the anchor runs the full session-control
swap every `handoff_after_bytes` client bytes — drain, chunked export
relayed opaquely, import, resume at epoch + 1, forwarding flip, detach
of the old worker — while the client's TCP stream stays open; client
bytes arriving during the rebinding window are held in the anchor's
bounded ingress buffer and flushed when the new worker goes live. This
is the statically wired active/standby form of the staged handoff
described in §Handoff and Reconfigure Integration.

## Target-Class Fit

Transport anchors are primarily for server-class and edge-class
targets. Constrained devices typically act as clients, session
workers, resumable peers, or protocol consumers. The surfaces and
continuity vocabulary are the same everywhere.

## Related Documentation

- `network.md` — the stream contract wire format, driver layering,
  TLS as channel transformer
- `capability_surface.md` — capability vocabulary, content types, the
  `transport.*` and `session.*` capability names
- `reconfigure.md` — drain and migrate phases, `module_drain`, staged
  reconfigure
- `pipeline.md` — channel mechanics, mailbox mode, deferred ready
- `monitor-protocol.md` — `MON_*` telemetry families, including
  `MON_SESSION`
