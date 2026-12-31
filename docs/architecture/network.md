# Network Architecture

Networking in Fluxor is built entirely from PIC modules connected by
channels. The kernel knows how to move bytes between modules; it does not
know what TCP is, what an IP address is, or what a TLS session looks like.
Drivers, the IP stack, TLS, DNS, HTTP, and every other protocol live in
modules and talk to each other through the same channel mechanism that
carries audio samples or display pixels.

This document describes the stream wire format and the module layering.
`protocol_surfaces.md` defines the wider protocol substrate: the stream,
datagram, packet, and multiplexed-session surfaces and the session
continuity classes above them. The `net_proto` TLV format described below
is the stream surface; datagram and packet traffic use the separate
contracts in `crates/fluxor-abi/src/contracts/net/datagram.rs` and
`crates/fluxor-abi/src/contracts/net/packet.rs`, which share the same 3-byte TLV
header and disjoint opcode ranges so one channel pair can carry several
contracts without ambiguity.

## Design Principles

1. **Channels are the only IPC.** Every byte that crosses a module
   boundary travels through a channel ring buffer. There is no separate
   "socket" syscall, no kernel-mediated handle table, no second poll
   system for networking. The same `channel_read` / `channel_write` /
   `channel_poll` primitives that carry audio samples between a decoder
   and I2S carry net_proto frames between consumer modules and the IP
   stack.

2. **Drivers exchange raw frames.** A network driver module receives
   bytes off the wire, packages them as Ethernet frames, and writes them
   to a channel. The IP module reads them. In the other direction, the
   IP module writes outbound frames to a channel and the driver puts
   them on the wire.

3. **Protocol state lives in modules.** TCP retransmission, ARP, ICMP,
   connection tracking: all of it is internal to the IP module. The
   kernel cannot observe a TCP connection because the kernel does not
   have a concept of TCP. This makes the network provider replaceable:
   the in-tree IP module on bare-metal targets, or the host net provider
   bridging to host sockets on a process host, exposes the same channel
   surface.

4. **Consumer modules speak net_proto, not sockets.** HTTP, DNS, MQTT,
   and TLS modules exchange typed framed messages (`CMD_BIND`,
   `CMD_CONNECT_TO`, `CMD_SEND` upstream; `MSG_DATA`, `MSG_ACCEPTED`,
   `MSG_CLOSED` downstream) over a channel pair. There is no shared
   socket handle table.

5. **TLS is a channel transformer.** TLS is not interception middleware
   sitting in front of a kernel socket. It is a normal PIC module with
   two pairs of net_proto channels: cleartext to HTTP, ciphertext to the
   IP module. HTTP and IP do not know TLS exists; the config either
   wires them directly or inserts TLS between them.

6. **No blocking, anywhere.** Every operation is non-blocking. Modules
   poll for readiness via `channel_poll` and step their state machines
   cooperatively. Hardware-facing operations on drivers use start/poll
   sequences. Backpressure propagates through channel fullness, not
   through credit counters or sleep loops.

## Architecture Overview

```
+------------------------------------------------------------------+
|                      Consumer Modules                            |
|                 (HTTP, DNS, MQTT, TLS, OTLP)                     |
|                                                                  |
|  Frames carry the net_proto / datagram / packet contracts.       |
+------------------------------------------------------------------+
                              |
                     net_in / net_out channels
                              |
+------------------------------------------------------------------+
|                     Network Provider                             |
|   IP module (bare metal): TCP / UDP / IPv4 / ARP / ICMP / DHCP   |
|   host net provider (process host): bridge to host sockets       |
|                                                                  |
|  Owns connection state, port table, conn_id allocation.          |
+------------------------------------------------------------------+
                              |
                    frames_rx / frames_tx channels
                              |
+------------------------------------------------------------------+
|                       Network Drivers                            |
|                                                                  |
|  cyw43 (PIO gSPI WiFi)     enc28j60 (SPI Ethernet)               |
|  rp1_gem (Pi 5 Ethernet)   virtio_net (MMIO)   ena (EC2)         |
|  e810 (PCIe, skeleton)     ch9120 (UART TCP offload bridge)      |
+------------------------------------------------------------------+
```

Every box in this diagram is a PIC module connected by `channel_write` /
`channel_read`. The kernel sits below this stack, providing the channels,
the bus primitives the drivers use to touch hardware, and nothing else.

## The net_proto Channel Protocol (Stream Surface)

Source: `crates/fluxor-abi/src/contracts/net/net_proto.rs`.

`net_proto` is the framing convention between the network provider and
its stream consumers. It is stream-only: datagram traffic (DNS, DTLS,
QUIC, RTP, SRTP, log_net) uses the `datagram` contract, and flows whose
packets a stage decides on before their peer sees them (classifiers,
forwarders) use the `packet` contract, on the same channel pair, with
disjoint opcode ranges.

The TLV format is:

```
[msg_type: u8] [len: u16 LE] [payload: len bytes]
```

The header is three bytes. `len` is the payload length, not the total
frame length. A producer writes a frame with one `channel_write`, which
commits it whole or not at all. A consumer reads a frame whole or not at
all: it peeks the header, peeks the frame once every byte of it is
buffered, and consumes it with `channel_discard`. A frame still arriving
stays on the channel until it is complete, so a frame carried over a raw
byte-stream fan is never returned short, and a read never consumes the
next frame's header. A frame larger than the consumer's buffer, or than
the channel's ring, is discarded whole, now and as the rest of it arrives,
which keeps the stream aligned. The SDK helpers
`net_read_frame`, `net_read_frame_sized` and `net_write_frame` in
`crates/fluxor-rt/src/net.rs` implement this; the sized reader reports a
dropped frame's length so a consumer of a reliable stream can treat it
as a lost frame and reconnect, where the plain reader logs it.

Every record has exactly one length. The contract's accessors
(`net_proto.rs`: `accepted_parts`, `connected_parts`, `bound_parts`,
`error_parts`, `bind_parts`, `close_parts`, `read_connect_to`, …) answer
`None` for any other, and a provider drops or refuses such a record rather
than reading a field out of an adjacent byte.

### Upstream messages (consumer → provider)

| Type | Name | Payload |
|------|------|---------|
| `0x10` | `CMD_BIND` | `[port: u16 LE][flags: u8][requester_tag: u16 LE]` — open a listener; `flags` asks for sidebands on every connection it accepts |
| `0x11` | `CMD_SEND` | `[conn_id: u16 LE][data…]` — send bytes on a connection (at least one) |
| `0x12` | `CMD_CLOSE` | `[conn_id: u16 LE][how: u8]` — `how` 0 closes in order (FIN after everything queued), 1 (`CLOSE_ABORT`) resets |
| `0x13` | `CMD_CONNECT_TO` | `[sock_type: u8][flags: u8][af: u8][port: u16 LE][addr…][requester_tag: u16 LE][dial_id: u16 LE]` |

`CMD_CONNECT_TO` carries one of three address families: `AF_INET` (4,
`addr` is 4 bytes in network order), `AF_INET6` (6, 16 bytes), or
`AF_NAME` (1, `[len: u8][name: len bytes]` — a DNS name of 1..=253 ASCII
bytes, resolved by the provider). It accepts only `SOCK_TYPE_STREAM`
(1); any other `sock_type`, a flag bit outside the requestable ones, a
malformed name, or a family the provider does not serve fails with INVALID,
and a name that does not resolve fails with NOT_FOUND. See §Connecting by
name for the parameter that feeds this record.

A dial is named by its `requester_tag`, which says whose it is, and its
`dial_id`, which says which of that consumer's it is. The id is the
consumer's to choose, never 0 (`DIAL_NONE`, which names no dial): a dialler
counts, so the id of a dial it gave up on is not the id of the one it waits
for. The provider echoes both in the dial's one answer; see §Fan-out and
filtering.

### Downstream messages (provider → consumer)

| Type | Name | Payload |
|------|------|---------|
| `0x01` | `MSG_ACCEPTED` | `[conn_id: u16 LE][local_port: u16 LE][flags_granted: u8][generation: u16 LE][alpn_len: u8][alpn…]` — inbound connection established |
| `0x02` | `MSG_DATA` | `[conn_id: u16 LE][data…]` — received bytes |
| `0x03` | `MSG_CLOSED` | `[conn_id: u16 LE][kind: u8]` — `kind` 1 (`CLOSED_PEER_FIN`): the peer finished sending, the connection is still writable and its id held; 2 (`CLOSED_GONE`): the connection is gone (reset, aborted, timed out or released); 3 (`CLOSED_TRUNCATED`): gone, and the secured stream above it ended without its peer's close_notify, so the delivered bytes may be incomplete |
| `0x04` | `MSG_BOUND` | `[conn_id: u16 LE][local_port: u16 LE][flags_granted: u8][requester_tag: u16 LE]` — listener ready |
| `0x05` | `MSG_CONNECTED` | `[conn_id: u16 LE][requester_tag: u16 LE][dial_id: u16 LE][flags_granted: u8][generation: u16 LE][alpn_len: u8][alpn…]` — outbound connection established |
| `0x06` | `MSG_ERROR` | `[conn_id: u16 LE][answer: i8][requester_tag: u16 LE][dial_id: u16 LE]` — one of three, below |
| `0x07` | `MSG_PEER` | `[conn_id: u16 LE][family: u8][addr: 16][port: u16 LE]` — who is at the other end, sent once before the stream's first `MSG_DATA` |

A `MSG_ERROR` names exactly one thing, and `error_parts` reads which: a
connection by its `conn_id`, tag and id 0; a dial that failed by its tag and
id; a bind that was refused by its tag, `dial_id` 0. In the last two there is
no connection, `conn_id` is 0, and it says nothing of the connection whose id
is 0.

An error's `answer` is the Fluxor answer itself, negative (`DENIED` is
`-13`), never its magnitude, on this surface and on the datagram one.
The datagram surface attributes a bind's outcome the way this one does:
`CMD_DG_BIND` carries a `requester_tag`, echoed in
`MSG_DG_BOUND` `[ep_id][local_port][requester_tag]` and in a refusal's
`MSG_DG_ERROR` `[ep_id][answer: i8][requester_tag]`, built with
`datagram::error` and read with `datagram::error_parts`. A refused bind
allocated no endpoint: it names `datagram::NO_ENDPOINT` (`0xFF`, never
0, which is a valid endpoint) and is attributed by its tag alone; every
other datagram error names its endpoint with tag 0. `rt`'s
`DatagramEndpoint` tags its binds and claims only its own outcome.

`generation` and `alpn` are a session stage's facts: a transport writes 0
and an empty name. A stage that numbers sessions (`tls`) writes the
session's number, and a consumer that binds work to a session
(`remote_channel`) reads it back, so it can tell a connection id's current
session from a closed one's. `alpn` is the application protocol the stage
negotiated: an HTTP client reads `h2` there and runs HTTP/2 streams over
the connection, `http/1.1` or nothing and it speaks HTTP/1.1. `tls`
configures what it offers (client) and selects from in its own preference
order (server) with `alpn` — a name or a list, `h2,http/1.1` when unset
(`http/1.1` under `alpn_h1_only`). Over DTLS an unset `alpn` names no
protocol, and the handshake carries no ALPN either way.

`tls` holds a dial's `MSG_CONNECTED` until the handshake completes, so a
dial that never completes one is answered as a failed connect — the dial's
`MSG_ERROR` `REFUSED` — never a `MSG_CLOSED` under an id the
requester was not told. A client whose `identity_label` is not certified
yet (and so, under `trust_issuer`, has no anchor) does not dial: its
`CMD_CONNECT_TO` is answered `RETRY`, and the
requester's backoff dials again. `MSG_PEER`'s
`family` is `AF_INET` (the address in the first four bytes, the rest zero)
or `AF_INET6`; for a dial to a service address it names that address, not
the backend it was translated to, and a stage that relabels connection ids
re-emits it under its own.

### Sidebands

What only particular pairs of stages share does not ride `net_proto`
itself. Each is a surface of its own in the `net_tlv` msgset, with a
dense range of values the registry declares, carried on the stream's own
channel in order with it — the ordering against `MSG_ACCEPTED` and
`MSG_DATA` is load-bearing. A connection carries a sideband only when its
consumer asked for it (`flags` on `CMD_BIND` / `CMD_CONNECT_TO`) and the
provider granted it (`flags_granted` on `MSG_BOUND` / `MSG_ACCEPTED` /
`MSG_CONNECTED`); a listener's grant carries to every connection it
accepts, and a provider grants only what it serves.

| Bit | Surface | Frames |
|-----|---------|--------|
| `TRACE` 0x01 | `stream_trace` | `0xD3` `MSG_TRACE_CTX` `[conn_id][trace_id: 16][parent_span_id: 8][trace_flags: u8]` |
| `CURSORS` 0x02 | `stream_cursor` | `0xD4` `MSG_CURSOR_HORIZON` `[conn_id][bytes_through: u64]`; `0xD5` `MSG_CURSOR_RESUMED` `[conn_id][consumer_cursor: u64][in_bytes: u64][out_bytes: u64]`; `0xD6` `CMD_CURSOR_DELIVERED` `[conn_id][consumer_cursor: u64][in_bytes: u64]` |
| `RETX` 0x04 (granted, never asked) | `stream_retx` | `0xD0` `MSG_RETX_ACK` `[conn_id][acked_seq: u32][isn: u32]`; `0xD1` `MSG_RETX_REQUEST` `[conn_id][from_seq: u32]`; `0xD2` `CMD_RETX_RESEND` `[conn_id][seq: u32][data…]` |
| `CREDIT` 0x08 | `stream_credit` | `0xD7` `MSG_SEND_CREDIT` `[conn_id][limit: u32]` |
| none (the graph asks, below) | `secure_session` | `0xD8` `MSG_SESSION_AGREED` `[conn_id][profile: u16]`; `0xD9` `MSG_OWN_CERT` `[sha256: 32]`; `0xDA` `CMD_SESSION_CONFIRM` `[conn_id][count: u8][sha256: 32]…`; `0xDB` `CMD_SESSION_EXPORT` `[conn_id][len: u16][label_len: u8][label…]`; `0xDC` `MSG_SESSION_SECRET` `[conn_id][status: i8][len: u16][token: 16]` |

An undefined bit in a request is refused INVALID. Every consumer on a
fanned channel skips a message type it does not know and a `conn_id` it
does not hold: another consumer's connection, its data and its sidebands
are not its business.

**Trace.** The transport mints a connection's W3C trace context and hands
it up right after `MSG_ACCEPTED` / `MSG_PEER`, before the first data,
queued like a control frame; each forwarding stage (`tls`) re-emits it with
its own span id so the next stage parents its span correctly. A
connection without `TRACE` never sees one.

**Secure session.** What a secured session and its consumer tell each other
beside its data: the profile the two ends agreed for traffic that runs
beside it, secrets of the session the consumer asks for by label, this
side's certificate, and the peer's, which the consumer confirms. No flag
asks for these frames: the graph does, with the session stage's
`srtp_profiles` and `peer_auth: signalled`. No secret is on the channel; a
16-byte token takes it from the key vault
([datagram_secure_transports.md](datagram_secure_transports.md#traffic-beside-the-session)).

**Cursors.** A record layer (`tls`) reports the output horizon — the
consumer's clear bytes on the wire, under a crash-continuous pair held by
the standby first — and holds a delivery as unconsumed until the consumer
acknowledges it (`CMD_CURSOR_DELIVERED`). After a continuity takeover the
resuming consumer gets `MSG_CURSOR_RESUMED`: its predecessor's last
cursor and byte and the output horizon, after `MSG_PEER` and before any
data (§Transport continuity).

**Retransmission.** The transport retransmits from its own copy of what
each connection sent, except where every consumer of its output keeps its
own copy (§Send retention).

### Send retention

`ip` owns TCP retransmission for every connection. A connection's send
block comes from one byte pool of fixed blocks (`tcp_send_buf` bytes each:
2920 on the RPs, 64 KiB on aarch64; on aarch64 the blocks come from the
elastic region on demand, on the RPs from the module heap). The block holds
two things in sequence order: for a connection whose consumer keeps no
copy, the bytes sent and not yet acknowledged (`[SND.UNA, SND.NXT)`); and
for every connection, behind them, the bytes its consumer handed down that
the window has not yet let out (staged, from `SND.NXT`). A connection takes
its block when a send cannot go whole — a short or closed window, a full
link — or, where it retains, when a burst starts, and returns it once
everything in it is sent and acknowledged. In flight is the least of the
block, the congestion window and the peer's window; duplicate ACKs (three,
or one fewer than outstanding with two or three segments out — early
retransmit, RFC 5827), the RTO and each partial acknowledgement in recovery
(RFC 6582) resend from the kept copy at the bytes' own sequence numbers. A
`CMD_SEND` is looked at before it is taken from the lane and taken only as
far as the window and the block's room reach; the rest stays on the lane's
channel, and the lane reads nothing past it until the connection can take
more — the same back-pressure a full NIC ring applies, bounded by the
connection's give-up. Every other connection on the lane goes on sending
what it staged as acknowledgements open their windows (a push queue tries
each once per step; the sweep catches the rest), but none of their new
commands is read, their closes included, until the held one is taken. A
consumer that serves several connections on one lane asks for `CREDIT`
(below) and never writes a command past it. A connection whose peer's window stays closed probes it
with one byte past the window on the RTO schedule (RFC 9293 §3.8.6.1), and
`tcp_retries` unanswered probes end it. The RTO is RFC 6298's, in
milliseconds of the module's clock: SRTT and RTTVAR from Karn-filtered
samples, RTO = SRTT + max(G, 4·RTTVAR) with G the 50 ms sweep window, one
second before any sample and never below it, doubled on each expiry up to
sixty seconds; `tcp_retries` expiries with no new acknowledgement end the
connection.

A consumer that already keeps what it sends — `tls`, whose retransmission
window holds the encrypted records — declares `retains_send` on its input
port. The composer marks every edge into such a port (the edge record's
`retains_send` flag), marks the edge into a fan only when every edge
out of the fan has it, and `ip` reads it for each lane's events channel
with `channel::FACTS` as the lane attaches. On such a lane `ip` keeps no
copy: it grants `RETX`, reports each
movement of `SND.UNA` (`MSG_RETX_ACK`, whose `isn` places the consumer's
bytes in sequence space however many it sent before the first report),
and on the same triggers asks for the bytes again (`MSG_RETX_REQUEST`,
always after the acknowledgement that places it); the consumer answers
with `CMD_RETX_RESEND`, which `ip` sends at its own sequence numbers — the
part in `[SND.UNA, SND.NXT)`, up to one segment — without allocating it as
new data. A connection without the grant is never sent a `stream_retx`
frame, and its consumer keeps nothing. The host net provider never grants `RETX`:
the host's TCP retains. A workload's lanes are not marked; `ip` retains
for them.

**Send credit.** On a connection granted `CREDIT`, which `ip` grants when
asked wherever it retains (never beside `RETX`, nor on a loopback pair),
`ip` tells the consumer how far it may send (`MSG_SEND_CREDIT`): `limit`,
a stream offset counted from the stream's first byte modulo 2^32, one
block past what the peer has acknowledged, which is as far as the
connection's own block takes data. The first limit (one block) is queued
with the stream's announcement, after `MSG_PEER` and `MSG_TRACE_CTX`; later
ones go when a quarter of the block has been acknowledged since the last,
and when everything sent has been, written straight onto an idle channel
and otherwise retried by the sweep. The host net provider grants it the same
way, its block a connection's write backlog less one command. A consumer that
keeps the bytes it has
sent on each connection within its limit (`stream_credit::fits`) never
holds its lane, so one peer whose window stays shut holds only its own
stream. The limit is room in the connection's block. A connection that
has given its block back takes another from the pool when it next sends,
and while every block is held by other connections even a send within the
limit waits. A graph that must isolate every stream sizes `tcp_send_pool`
for the streams that may send at once.

The pool is `tcp_send_pool` bytes, as many blocks as it holds, and the
composer derives it from the graph (`send_pool_param` on the port): none
where no consumer of `ip.net_out` opens a stream (`datagram_only` on its
input — `dns`, `quic`, `sntp`) and `ip` serves no workload lane; one block
where every stream consumer retains (`retains_send` — `tls`, which still
stages behind a closed window) and no lane is served; else the default
pool's blocks of the instance's `tcp_send_buf` (two on the RPs, whose
table holds four; 128 on aarch64). On the RPs the heap grows
by the pool, so a datagram-only graph pays nothing for it. `tcp_send_buf:
0` or `tcp_send_pool: 0` gives `ip` no blocks. The composer refuses either
when a consumer of `ip.net_out` may open a stream (`send_buffer_param`,
`send_pool_param` on the port), and at run time a stream bind or dial is
refused EOPNOTSUPP. A continuity checkpoint of a connection `ip` retains
for carries its unacknowledged bytes (§Transport continuity).

### Record bounds

No constant bounds a record on these surfaces. Every port that writes
them declares the largest frame it writes, header included
(`max_record`), and every port that reads them the largest it accepts
(`accepts_record`); a `NetProto` port must declare its figure. The module
states the same figure in `module_facts!` (`records:`), which is what its
code sizes its scratch and chunks its data by, and `fluxor modules pack`
refuses a build whose manifest says otherwise. The composer refuses every
wiring edge — each consumer of a fan separately — whose producer may write
more than its consumer accepts, or, for a producer whose bound is adaptive,
whose consumer accepts less than its floor
([record bounds](pipeline.md#record-bounds)). The transports write `net_out` records of
at most 1483 bytes (a `MSG_DATA` of one 1460-byte MSS, an IPv4
`MSG_DG_RX_FROM` of 1472); `ip.net_in` accepts 1603 on the RPs and 8195
on aarch64, the host net provider's 49155.

### Connection identity

`conn_id` is a `u16` LE per-provider-instance handle. The provider
allocates it when a connection is opened and includes it in every
downstream message; the consumer echoes it back on `CMD_SEND` and
`CMD_CLOSE`. The id space (65,535) exceeds any connection table a
supported target can back, so concurrency is bounded by the table, never
by the wire. `conn_id` 0 is a valid handle.

The connection handle is module-local, not a kernel resource. Two
consumers attached to two different provider instances can both hold
`conn_id 7` without conflict.

The table behind the handles has a ceiling (`MAX_TCP_CONNS`, the id
space on the host profile) and a lazily backed body (`modules/foundation/ip/conn_arena.rs`).
The first 512 connections live inline in module state; when they are all
taken, the allocator asks the kernel elastic region for one more
256-connection chunk and hands out its lowest slot. A chunk, once
granted, is backed until the module is torn down, so a slot number once
valid stays valid, and every bound that drives or guards an access into
the table — a consumer's `conn_id`, the timer sweep, the free-slot scan —
is the backed length, never the ceiling. A chunk the region refuses is
counted and the arrival refused, exactly as a full table refuses it; the
periodic report carries the growth as `cgrow=<chunks granted>
cdeny=<chunks refused> cslots=<records backed>`. On the embedded
profiles the inline block is the whole table.

### Lanes, and filtering on a shared one

Every consumer reaches the provider over a lane of its own: the provider
declares lanes (`[lanes]`), and its manifest's `net_in` (commands in) and
`net_out` (messages out) describe each lane's two channels. The composer
gives each edge into `net_in` a lane of its own, keyed in wiring order,
whose events go back to its producer — a node graph's modules under the
node owner, a workload's under its own — and adds the node graph's lanes to
the provider's `lanes`. Edges marked `edge_class: merge` share one lane:
their commands reach it through a `merge` the composer inserts, and its
events reach every `net_out` consumer that produces into no lane of its
own through a `tee`. Wiring that leaves a lane's events no one place to go
is refused at build: a module producing into the provider twice (or both
alone and in the shared lane), a `net_out` consumer with no lane to read,
and a lane whose events nobody reads. Consumers sharing a lane filter:

- **Inbound connections** carry `local_port` in `MSG_ACCEPTED`; each
  consumer claims only connections accepted on the port it bound.
- **A bind** is told apart by its `requester_tag`: the consumer tags its
  `CMD_BIND` with its module index plus one (the `dev_requester_tag`
  encoding — the sentinel `REQUESTER_TAG_NONE` (0) therefore never collides
  with module index 0) and claims the `MSG_BOUND`, or the `MSG_ERROR` that
  names a bind, echoing that tag.
- **Outbound connections** are claimed by the dial: the consumer tags its
  `CMD_CONNECT_TO` the same way, gives each a fresh `dial_id`, and claims
  only the `MSG_CONNECTED`, or the `MSG_ERROR` that names a dial, echoing
  both.

A sole consumer reads them as any other does: it may have given up on one
dial and asked for the next, and the first may still be answered.

**Every dial is answered exactly once**, within `CONNECT_GIVE_UP_MS`
(15 s) of its command, the name's lookup included: `MSG_CONNECTED`, or the
`MSG_ERROR` that names it. The provider keeps an answer until its channel
takes it, and no frame of a connection goes ahead of its `MSG_CONNECTED`.
So a consumer that gives up on a dial sooner still hears of it. A
`MSG_CONNECTED` that echoes the consumer's own tag with an id it no longer
waits for is a connection nobody else will claim: the consumer closes it at
once, with `CLOSE_ABORT`. A session moved to a host whose consumer did not
dial it is announced on that consumer's tag by a `MSG_CONNECTED` whose
`dial_id` is 0 (§Transport continuity); a consumer that cannot carry it on
closes it too. `claim_connected` tells the four cases apart (mine, my stale
one, one moved here, another's).

### When an id may be given again

A connection's id is the consumer's until it can no longer name the old one
by it. After a `MSG_CLOSED` that says the connection is gone, a provider
gives the id to no other connection until it has taken the consumer's
`CMD_CLOSE` of it or, from a consumer that sends none, until

1. the consumer has read the `MSG_CLOSED`;
2. `CLOSED_ID_GRACE_MS` (5 s) has passed since that read; and
3. the provider has read every command the consumer had written by then.

So however far behind a consumer reads, it never takes the end of one
connection for the next one's, and nothing it still had to say to the first
reaches the second. The wait for the read is bounded, by a time the
provider's limit register states (60 s): a consumer that reads nothing for
so long loses the id, so that none is held for good.

### Connecting by name

A connection is opened to an authority, and the authority is one fact
that flows down the stack. The connector states `example.com:443`; the
`CMD_CONNECT_TO` record carries it; `tls`, which sits between the
connector and the network and forwards the record, reads the name off
it for SNI and the certificate check; the network provider resolves it,
because resolution is the network's job and every platform has one way
to do it. Nothing is written twice, so nothing can disagree.

The parameter rule: `authority` is the only address-bearing parameter a
connector takes. It is `host[:port]` — a DNS name, a dotted quad, or a
bracketed IPv6 literal — and the port lives inside it; when omitted, the
connector's protocol default applies. A server-mode instance keeps
`port`, because a bind is not an authority. `tls.verify_hostname` is the
one override: set it when the name to verify is not the one dialled (a
proxy, or a pinned host reached by address), and the build warns when it
differs from the authority wired into that `tls` instance so the
override is a stated decision. The build refuses any other
address-bearing key on a connector, and a `u32` parameter given a string
with a dot that is not a dotted quad — a host name on an address field —
is an error, never a hash.

The wire record is `CMD_CONNECT_TO` (0x13) in the table above:
`[sock_type][flags][af][port][addr…][tag][dial_id]`, with `AF_INET`,
`AF_INET6` and `AF_NAME`. The SDK's `Target::parse` turns an authority into the target
and its port, recognising literals as literals, and `write_connect_to`
composes the record.

Who resolves: the provider that receives the record. The host net provider calls
the host's `getaddrinfo` on a resolver thread and keeps a 60 s positive
cache; `ip` runs a stub resolver over UDP/53 against the `resolver`
parameter when set and otherwise the nameserver DHCP handed it. In the
browser there is no stream provider at all — the wasm host answers HTTP
requests as a provider of the exchange contract (`wasm_browser_http`,
`exchange.md`), and the browser resolves the URL's host. A
provider that cannot resolve answers an `AF_NAME` target with INVALID,
and one with no IPv6 stack answers an `AF_INET6` literal the same way;
`ip` dials an `AF_INET6` literal from an IPv6 address of the dialler's
own — a workload's own, or for the node its first armed one no workload
owns (`UNREACHABLE` with none, or on a build without IPv6). An IPv4 literal is
the only target every provider dials.

A dial is never left unanswered: a name over 253 bytes,
a malformed record, or a family the provider does not serve is INVALID at
the connect; a name that does not resolve is NOT_FOUND; and a target that
does not answer within `CONNECT_GIVE_UP_MS`, its name's lookup included, is
TIMED_OUT, each naming the dial. The `ip` stub resolver
holds names whole up to the contract's 253 bytes. A misconfigured graph
fails its first dial with a reason.

TLS names each session from the record it forwards. A name becomes the
SNI extension and is matched against the certificate's dNSName entries;
a literal sends no SNI and is matched against an iPAddress SAN. A
certificate that carries only a dNSName does not verify a session dialled
by address unless `verify_hostname` says which name to expect.

### Why two channels per consumer

Each consumer has one input channel (downstream messages) and one output
channel (upstream commands), so consumers and the provider backpressure
independently: a slow HTTP module does not block the provider's ability
to receive frames from the driver, and a busy provider does not block
HTTP from preparing the next request. Channel capacity on a wiring edge
is set with `buffer_bytes`.

```yaml
wiring:
  - from: ip.net_out       # provider → consumer (downstream messages)
    to: http.net_in
  - from: http.net_out     # consumer → provider (upstream commands)
    to: ip.net_in
```

## Network Drivers

Every network driver is a PIC module under `modules/drivers/`. "Driver"
means the lowest software component that touches the hardware interface
the platform exposes.

A frame driver has one input channel (outbound frames from IP, port
`frames_tx`) and one output channel (inbound frames to IP, port
`frames_rx`). The frame format is raw Ethernet (DIX or 802.3, with the
14-byte L2 header but without the preamble or FCS, which belong to the
wire/PHY). Drivers are allowed to be ugly: they are platform-specific
and vendor-coupled, and may use bus syscalls in awkward ways. The frame
interface upward is uniform.

| Driver | Bus / Interface | Targets | Notes |
|--------|----------------|---------|-------|
| `cyw43` | PIO gSPI | RP2040, RP2350 (Pico W, Pico 2 W) | Onboard WiFi; paired with the `wifi` control module |
| `rp1_gem` | RP1 GEM | Pi 5 | Onboard Ethernet; link, speed and duplex read from the PHY over MDIO; frames stored without FCS and handed up in place |
| `enc28j60` | SPI | Any | Discrete Ethernet PHY |
| `virtio_net` | MMIO | aarch64 (QEMU virt, QEMU UEFI) | Paravirtualised NIC |
| `ena` | PCIe | aarch64 UEFI (EC2) | Elastic Network Adapter; one polled queue pair |
| `e810` | PCIe | aarch64 server | Intel 800-series; skeleton, RX/TX poll stubbed |
| `ch9120` | UART | Any | Hardware TCP/IP offload; transparent byte bridge, see below |

None of the frame drivers contain TCP, ARP, or any IP-layer code.

On WiFi targets the `cyw43` driver handles the chip; the separate
`wifi` module (`modules/foundation/wifi/`) drives association over the
`wifi_ctrl` / `status` channel pair, with credentials supplied as module
params (`ssid`, `password`, `security`). The driver reports `connected`
once the firmware has both brought the link up (`WLC_E_LINK`, link flag
set) and installed the keys (`WLC_E_PSK_SUP`); the same link event with
the flag clear, a deauth or a failed handshake takes the interface down.
An AP's Association Comeback time is honoured up to a clamp, and a new
command on `wifi_ctrl` pre-empts a comeback wait. On the bus, a frame to
send takes its turn after a bounded number of receive reads, so a flood
of received packets cannot starve transmission (the limits are rows in
the [limit register](limit_register.md); the behaviour is described in
the module's [README](../../modules/drivers/cyw43/README.md)).

### Interface state

Drivers emit interface transitions as `MSG_NETIF_STATE` frames on a
dedicated `netif_state` output port, with a one-byte payload from the
`NETIF_STATE_*` values in `crates/fluxor-rt/src/consts.rs` (`DOWN`,
`NO_LINK`, `NO_ADDRESS`, `READY`, `ERROR`). Consumers that care (the
`wifi` module, for example) wire an input port of the same name. The
kernel tracks no interface state.

### Frame channels and mailbox mode

The kernel has exactly one channel implementation: a ring buffer.
Drivers and the IP module exchange complete frames via `channel_write` /
`channel_read`; the ring provides flow control and the IP module's
parser handles frame boundaries. Channels also have a mailbox mode, a
single message buffer handed from producer to consumer without a copy,
which the audio pipeline uses; see `pipeline.md` for its state machine.
The network drivers and the IP module use the ring.

### ch9120: hardware TCP/IP offload

Source: `modules/drivers/ch9120/mod.rs`.

The CH9120 chip implements TCP/IP in hardware and presents a transparent
serial bridge: UART TX bytes go out on the network, network bytes arrive
on UART RX. The driver configures the chip (mode, addresses, ports) over
the CH9120 serial command protocol, then moves raw payload bytes between
its channel pair and the UART. It does not speak net_proto and carries a
single pre-configured connection; graphs using it wire an application
module directly to the driver's data channels. It emits `netif_state`
like the frame drivers.

## Admission Control: conn_guard

Source: `modules/foundation/conn_guard/mod.rs`.

Between the NIC driver and the IP module the Pi 5 network stack
(`stacks/net.toml`) inserts a stateless admission filter. It parses
Ethernet + IP (v4 or v6) + TCP headers just far enough to identify pure
SYNs and admits them by two budgets: an aggregate one over every source
(`rate_limit_total`, by default the table's worth of per-pair shares), and
one per `(destination, source)` pair in a fixed-size table, so a flood
aimed at one local address cannot exhaust another workload's budget and a
flood of forged sources meets a ceiling. Defaults: 32-entry table
(`rate_table_size`, 0 disables the guard), 16 SYNs
(`rate_limit_per_ip`) per 1000 ms window (`rate_window_ms`). Non-TCP,
non-SYN, and within-budget traffic passes through untouched. Its two frame
rings are the size of `ip`'s `frames_rx` (256 KiB on aarch64): the receive
windows `ip` advertises are sized by that ring, and a narrower one ahead of
it would drop what they let the peers send — `frames_rx` declares that it
forwards to `frames_tx`, and the build refuses such a pass-through. `security.md` covers the threat model.

## The IP Module

Source: `modules/foundation/ip/mod.rs`.

The IP module is a standalone PIC module that owns the TCP/UDP/IPv4
stack on bare-metal targets. Its channels are:

- `frames_rx` (in[0]): raw Ethernet frames from the driver
- `frames_tx` (out[0]): raw Ethernet frames to the driver
- lanes (`net_in` / `net_out`): each consumer's net_proto / datagram
  commands in and messages out, a lane of its own taken from the kernel
  (`LANE_TAKE`), never a port

### Supported profile

The stack implements a deliberately narrow IPv4 profile. These are
interoperability constraints, not gaps awaiting opportunistic patching:

- **IPv4 fragments are not reassembled.** Any packet carrying MF or a
  nonzero fragment offset is dropped before TCP or UDP sees it. A peer
  that must reach the node has to keep its datagrams inside the path
  MTU; the stack does not implement Path MTU Discovery either, so there
  is no ICMP "Fragmentation Needed" signal to observe.
- **One subnet, one default gateway.** An off-subnet destination with no
  configured gateway is unreachable and returns `UNREACHABLE`. There is
  no route table to populate and no on-link exception.
- **One TCP option, the MSS, and only on a SYN.** An active open's SYN
  carries the segment size this stack receives (1460 bytes; 1440 to an
  IPv6 peer), so peers fill the link's frames instead of sending the
  536-byte default; a SYN-ACK carries no more than the SYN it answers did
  (a path that lowered the SYN's option, such as a tunnel ingress, is the
  path the peer's segments take, and the peer learns the lowered value
  even when the reply leaves by another path). The peer's MSS is read
  from its SYN or SYN-ACK and every segment sent to it is no larger than
  it — the 536-byte default (1220 over IPv6) when it sent none. Nothing
  else is negotiated: no window scaling, no selective acknowledgement, no
  timestamps; a peer's other options are parsed past, not acted on.
- **ARP mappings are created only by ARP.** Ordinary IPv4 traffic may
  refresh an existing mapping whose MAC is unchanged; installing a new
  mapping, or moving one to a different MAC, requires a correlated ARP
  reply — an answer to a request the stack sent, from the pending set
  (one slot per neighbour, sized with the table). First contact with a
  new peer therefore costs one ARP round trip even when that peer has
  just sent traffic. An unsolicited claim for a cached address, or a
  permanent pin reaching its revalidation term, probes the MAC in hand
  (unicast, three tries a timeout apart) and keeps it in use until those
  go unanswered; only then is the mapping dropped and resolved afresh.
  Entries age by the clock, not by steps. Another station claiming one
  of this node's addresses is answered with one gratuitous reply per ten
  seconds per address, and the address's owner told once.
- **Inbound sources are validated before policy.** A packet from one of
  this node's own addresses, from loopback, multicast, reserved space, a
  broadcast address or (but for a DHCP reply) the unspecified address is
  dropped as a martian before any lookup, so no wire sender is judged as
  the workload whose address it claims. Before the stack has an address,
  only the DHCP reply that gives it one is taken. No dial, datagram or
  resolver answer goes to such an address either (`INVALID`; a resolver
  answer naming one fails the dial `NOT_FOUND`). Echo to a broadcast
  address is not answered, and echo replies are bounded per second.
- **One transmit frame per datagram.** There is no transmit-side
  fragmentation: a UDP payload whose packet would pass the 1500-byte link
  MTU (1472 bytes over IPv4, 1452 over IPv6) is refused with `MESSAGE_TOO_LONG`
  rather than truncated, split or sent oversize.
- **IPv6: TCP and UDP through the one transport** (`v6t.rs`). An IPv6
  address the stack terminates — `ip6` (up to four), a `seam_v6` address a
  director disposes `LOCAL`, or an `ADDR_ADD` with `install::FAMILY6` — is a
  local-address slot whose IPv4 word is a stand-in from 240.0.0.0/8, and
  each IPv6 peer a peer entry with a stand-in from 241.0.0.0/8; the network
  header is translated statelessly at the edge both ways (RFC 7915's map for
  TCP and UDP, the transport checksum recomputed over the other family's
  pseudo-header, a zero UDP checksum refused over IPv6). So an IPv6
  connection is the same `TcpConn` — sequence space, timers, retransmission,
  emission fence, continuity — and a datagram endpoint sees an IPv6 peer as
  itself (`MSG_DG_RX_FROM` / `CMD_DG_SEND_TO` with `af = 6`); `MSG_PEER`
  reports `AF_INET6`. Stand-ins never leave the module: an IPv4 packet
  naming 240.0.0.0/7 is dropped first. IPv6 segments at no more than 1440
  bytes (a SYN's MSS clamped on the way out). A peer's link-layer address comes only from
  the neighbour advertisement answering the stack's solicitation, never
  from the frame that introduced it: a packet from a new neighbour draws a
  solicitation and waits. An unsolicited override naming another MAC
  probes the one in hand (unicast, three tries a second apart), which
  stays in use until those go unanswered; the router's is treated the same.
  Peers backing no connection age out after a minute idle; a flood of new
  sources evicts resolving entries before valid ones, never a pinned entry
  or the router's; the table is `max_peers` plus the segment's entries.
  `gateway6` names the router every IPv6 peer is reached through (unset:
  on-link). Neighbour
  discovery is validated as RFC 4861 §7.1 asks (hop limit 255, code 0, the
  ICMPv6 checksum, a unicast target, well-formed options, no solicited
  advertisement to a group); a packet from a multicast, loopback or
  IPv4-mapped source, or to loopback, is refused before anything answers
  it. ICMPv6 beyond neighbour discovery and echo, extension headers and
  fragments are not delivered. IPv6 is served whether or not the IPv4 stack
  holds an address. `net.policy` tables name IPv4 addresses: while any
  table judges packets, an IPv6 flow it would judge — a stream, datagram or
  echo to a workload's IPv6 address — is dropped rather than judged under
  its stand-in. The 64-bit targets carry it; the small profiles keep their
  state arena, and refuse `ip6` and `gateway6`.

### A step

Each step the IP module:

1. Reads pending frames from `frames_rx`, parses them, advances TCP/UDP
   state machines, and queues outbound frames.
2. Writes outbound frames to `frames_tx` until the channel fills.
3. Reads pending commands from `net_in` and handles them: `CMD_BIND`
   allocates a listener, `CMD_CONNECT_TO` opens an outbound socket
   (resolving a name first),
   `CMD_SEND` queues bytes for transmission, `CMD_CLOSE` tears down a
   connection.
4. Writes `MSG_DATA` and state-transition notifications to `net_out`.

The step is bounded: the module processes a fixed number of frames and
commands per tick to keep latency predictable. Backpressure on any
output channel causes that producer to skip the write and retry on the
next step; nothing blocks.

### Connection state

All connection state is private to the IP module's state arena: TCP
control blocks, UDP socket bindings, the ARP cache, the routing table
(typically a single default route), and port allocation. Other modules
see only the frames they receive on their channels.

Every TCP state is bounded in time, so no peer and no consumer can hold a
slot for good. Acknowledgements are processed alike in ESTABLISHED,
CLOSE-WAIT and FIN-WAIT-1 (RFC 9293 §3.10.7.4): the RTO, with `tcp_retries`
expiries, bounds bytes in flight; a FIN is retransmitted the same way in
FIN-WAIT-1, CLOSING and LAST-ACK; FIN-WAIT-2 waits `tcp_fin_wait_s` for the
peer's FIN; CLOSE-WAIT gives the consumer the contract's grace interval to
answer the peer's close, counted from its last send, and then closes for
it; TIME-WAIT is two seconds; a zero window is probed and a silent peer,
where `tcp_keepalive_s` is set, is asked after, each `tcp_retries` times.
Our close ends only our sending: data the peer sends after our FIN is
delivered as in ESTABLISHED, and its FIN behind that closes in order. A
connection given up is
reset, its consumer told `TIMED_OUT` (unless it has closed) and `CLOSED`,
and its slot released under the rule of
[When an id may be given again](#when-an-id-may-be-given-again). The module
knows the `MSG_CLOSED` read once it has seen the lane's events channel empty
since writing it, and the commands read once the lane's command channel has
run empty or it has read a ring's worth of it. Freed slots are reused oldest
first.

### Receive windows

Every TCP connection delivers into its lane's events ring, so receive
windows are sized against that ring. After each delivery, and
from the timer sweep for a window that backpressure closed, the module
asks the kernel how many bytes the ring can take (the channel's `WRITABLE`
op) and
computes each connection's share: an equal part of that room among the
connections of the lane that received in the current or previous 50 ms
epoch, less
1/16 for `MSG_DATA` framing, capped at `MAX_RCV_WND` (44 segments, 64,240
bytes, on aarch64, where the lane's 64 KiB consumer ring is what the shares
divide and the 256 KiB `frames_rx` ring holds four lanes' windows at once —
as does every ring ahead of it on the frame path, the NIC's and
`conn_guard`'s, since the build refuses a pass-through whose ring is
narrower than the one it feeds; 8 KiB elsewhere). A share under 536 bytes — one default-MSS
segment — is zero rather than a sliver (receiver-side silly window
avoidance). A channel with no ring to measure (a mailbox) is judged by
writability alone: writable offers the full cap, otherwise zero.

The share decides how far the right edge of the window (`RCV.NXT +
RCV.WND`) moves forward; it never moves the edge back (RFC 9293
§3.8.6.2.2). The window advertised is the larger of the share and what
is left of the previous window once the bytes delivered since are
subtracted, so data the peer sent under an earlier, larger window is
admitted even after other connections have filled the ring. The ring
itself is guarded at delivery: a segment it cannot take is not
acknowledged, `RCV.NXT` stays put, and the window closes to zero — the
one shrink a full ring forces — until the consumer drains. A continuity
quiesce closes the window the same way. The peer resends what was
refused. When the sweep reopens a closed
window it sends a window-update ACK at once, rather than leaving the peer
to discover it through its persist timer. A retransmit that straddles
`RCV.NXT` — some of its bytes already delivered — is trimmed to its new
bytes and processed (RFC 9293 §3.10.7.4) instead of dropped whole.

The periodic report carries these on one line:
`[ip] rx cktcp=<TCP checksum failures> trim=<straddling retransmits
trimmed> wupd=<window updates sent> sharers=<receivers in the last epoch>`.

### Multiple instances

Nothing in the architecture prevents running two IP modules in one
graph, for example one bound to an Ethernet driver and another to a WiFi
driver. Each has its own connection table and its own channel pair, and
consumers wire to whichever instance they belong to.

### Table-sized work

Nothing on the ip module's step is allowed to grow with the connection
table. Lookups go through the hash indexes (`modules/foundation/ip/index.rs`); the timer
sweep walks a slice proportional to the time elapsed in its 50 ms
window and never more than `SWEEP_SLICE_MAX` records in one step, so a
window owed after a stall is repaid over several steps rather than as
one multi-millisecond walk, and the windows a longer stall let go by are
counted on each timer by that one pass; a handshake held back by neighbour
resolution is remembered in a bounded list (`ARP_WAIT_MAX`) that an ARP
reply retries, with the sweep's per-step retry covering a full list;
a slot is allocated by popping a free stack that every release pushes,
and when the stack is empty — the table is full — one bounded slice
(`ALLOC_SCAN_SLICE`) per step rebuilds it and the arrival is refused, so
a SYN flood at the ceiling never walks the table per SYN; loopback pairs
take their slots from the same allocator as accepted connections. The
step guard is what makes this a correctness rule rather than a
preference: a step that walks the whole table on a 65,536-record profile
ends the module.

The same rule reaches the wiring around the module. A lane shared by
several modules (`edge_class: merge`) is joined by fan modules the
composer inserts (`tee` on its events, `merge` on its commands), and what
the fan moves per step is then the ceiling on every accept, delivery and
send on that lane. A fan moves whole frames, up to its `frames_per_step` (64 by
default) per step, and
consumes nothing while any reader's ring is full, so every reader on a
shared lane must drain what it does not want or the lane stalls for all
of them. Nor does
the module log per connection: the `[ip] hb` and `[ip] drop` lines carry
the counts, and a line per handshake at 8,192 handshakes a second is a
log storm through the same NIC the handshakes need.

## The host net provider

On a process host there is ordinarily no IP module in the graph. The host
net provider, a platform module, presents the same lanes over the net_proto
surface and bridges them to host sockets, so the same consumer modules run
unchanged. The host's variant of `stacks/net.toml` instantiates it. A host
provider serves it out of the runtime's process: the build realises the
instance as `fluxor-provider-net`, which also serves
`net_route` and `net_policy` and takes address control on the lane's one
static channel (`addr_ctl` / `addr_evt`). A static channel carries fixed-role
channels alone: socket traffic on one is refused at build. Every lane —
the node graph's, attached first, and each workload's — is one of the
provider's dynamic lanes, drained in attach order; records cross whole on
shared rings, and the runtime tells the provider each lane's owner and what
that owner may claim (see the module's README). A lane attached while the
provider is being started again waits for it; one that no provider will
carry is closed, its events ending in error.

What the lanes had open when the provider ends unasked goes by their
[open sets](host_lane.md#open-sets). A listener and a datagram endpoint keep
their socket, port and id, and their consumer is told nothing: connections
and datagrams that arrive meanwhile wait at the socket for the next provider.
Everything else ends and is answered once: a connection with `MSG_CLOSED`
`CLOSED_GONE`, its id the consumer's as after
[any end](#when-an-id-may-be-given-again), and a dial or a bind the provider had taken with
`MSG_ERROR` or `MSG_DG_ERROR`, answer `IO_FAILED`. A command it had not taken
is the next provider's. An endpoint's replies leave from the address the host
prefers until its peers are heard from again, and names are looked up afresh.

A graph that needs the stack itself — the transport-continuity surfaces
checkpoint connections `ip` owns, which a host socket is not — runs `ip`
over the host's frame driver instead: an Ethernet frame driver on a host
interface, served by the host provider `fluxor-provider-eth`, the one
process that keeps raw frame access for it; frames cross the lane as
`[len:u16 LE][frame]` records. The host docs ([host docs](../hosts/)) name
each host's modules and how its frame driver reaches an interface.

### Lanes for a workload staged at runtime

A subgraph staged by a `workload` CREATE (an fmod-graph source) joins the
network through lanes of its own, as the node graph's modules do. Its
composed graph names the provider as an endpoint, `Lane { key, target }`:
one edge from a module into it (commands) and one edge out of it to a
module (events) per key. Each key becomes one lane of the workload's
owner.

A workload's `wiring:` is written as a graph's: ends are `module.port`
(resolved against the module's manifest; a bare `module` is its first
output in `from:`, its first input in `to:`), and the node's network is
the role `node_net`, which the workload does not declare among its
modules: the composer binds it to the net module the node's target names
(the host net provider on a process host, `ip` on bare metal). `fluxor
build` gives every module wired to it a lane of its own (endpoint kind 3),
keyed in the order the wiring first names the module, and refuses a module
that is not wired to it exactly once each way — `node_net.net_out` into
one of its inputs, one of its outputs into `node_net.net_in`. The
network's other ports are not a workload's to reach. So a graph's
modules and wiring move under `workloads:` unchanged, but for the
platform's own entry:

```yaml
workloads:
  - endpoints:                    # what its lanes may listen on, and all
      - protocol: tcp
        port: 8443
    modules:
      - name: front
        type: tls
      - name: link
        type: remote_channel
    wiring:
      - from: node_net.net_out    # the lane's events (accepts, data) into tls
        to: front.cipher_in
      - from: front.cipher_out    # tls's net commands out to its lane
        to: node_net.net_in
      - from: front.clear_out
        to: link.transport_in
      - from: link.transport_out
        to: front.clear_in
```

| Rule | Effect |
|---|---|
| Owner | Commands run as the workload's owner: a listen (a nonzero port) needs the owner's `net.endpoint` grant for it, and what they open is stamped with it |
| Events | Every message about something the lane opened — accepts, data, closes, connect results — goes to the lane's events channel and nowhere else; a full lane back-pressures only its own sockets |
| Isolation | A lane sends on and closes only what it opened; the node's own lanes cannot touch a workload's connections either |
| Teardown | Freeing the owner detaches its lanes, closes everything they opened and releases every address it held, `ADDR_DEL` or not; an address is its owner's by slot and generation, so a later owner of the slot never inherits it |

A workload owner's grants are what the kernel's `OWNER_GRANTS` answers
for it, and nothing else opens a port: the committed owner plan's (a
package's `contract.exports`), and its admission's — a resident
workload's `endpoints:` (above), carried in its boot record, or the
`net`/`endpoint` options of the `CREATE` that made it, which only a
creator acting with the node's authority may give. An owner granted
nothing listens nowhere. The grant is what lets an owner holding no
address listen on the node's shared addresses; an owner holding one
listens on its own addresses alone. A `CREATE` that gives its workload an
address of its own says so with the `net`/`own_address` option: that
owner is confined to its own addresses, and listens nowhere
(`ADDRESS_UNAVAILABLE`) while it holds none. An endpoint is leased on the
addresses its owner can reach. Among owners that may listen on the
node's shared addresses (every owner not confined, plan owners among
them) it is one live owner's at a time, and an admission naming one such
an owner holds is refused `EXISTS`. A confined owner's endpoints collide
with no other owner's, so the replicas of one workload, each on an
address of its own, may all hold the same port. The node owner's lanes
are not gated: they listen on the node's addresses, any port. The host net
provider and `ip` apply one rule; the host net provider gives a lane's owner
no address of its own, so a confined owner listens nowhere there.

Two providers implement lanes. On a process host, the host net provider is
the provider (the lane target, which carries each lane to the host's network
provider process); it serves both surfaces on a lane, each endpoint the
lane's own. On bare metal, `ip` is: it
claims the provider role from the kernel's workload backend
(`workload::NET_PROVIDE`) and takes each lane change the kernel queues for
it (`NET_LANE_TAKE`) before it touches any lane, so a channel the kernel
freed and handed on is never written by the lane that held it. `ip` serves
both surfaces on a lane:

- A bind lands as the lane's owner: on every address that owner holds,
  IPv4 and IPv6 alike, when it has any, on the node's shared addresses
  otherwise, never as an owner a command names. It is refused while the
  owner drains or is gone, and a listen (a nonzero port) is refused
  `DENIED` unless the owner holds a `net.endpoint` grant for that
  protocol and port. Port 0, an ephemeral source, is no claim.
- A port another lane listens on at an overlapping address is
  `ADDRESS_IN_USE`, stream and datagram alike, so no two lanes are offered the
  same traffic. The node's wildcard never overlaps an owned address.
- A workload that holds addresses sources only from them, per family: its
  IPv4 address for IPv4 (the node's primary for an IPv4 destination
  outside its cluster prefixes), its IPv6 address for IPv6. A family it
  holds no address of is refused `UNREACHABLE`, never sourced from the
  node's or another workload's address.
- Control frames wait in an event queue per lane (`lane_events`, default
  8, at least 4), each drained to its own channel: a lane that stops
  reading holds up only its own frames, so no other lane's events and no
  receive path wait on it. A lane's command intake pauses while its
  queue has fewer than two slots free, and a connection whose accept
  cannot be announced on its lane (its `MSG_ACCEPTED` and peer report) is
  refused, as by a full accept backlog.
- When a lane detaches, `ip` resets what it opened, drops frames still
  queued for its events, and cancels the dials it parked on a lookup, so a
  lane that later takes the same channels or index inherits nothing.

A `net=own` workload's traffic takes the same lanes. Its CREATE installs
its address in the node's net-identity provider (`IP_ADDR_ADD` on `ip`'s
`addr_ctl`, tagged with the workload's owner) and nothing else: its traffic enters
the provider only through its lanes. The workload's graph
names `Net(key)` edges like any other; the splice hands each lane to `ip`
as a lane of that same owner, and `ip` sources the lane's traffic from the
address the owner holds. The net-identity provider and the lane provider
are one module, whichever registers first (`NET_IDENT_PROVIDER` and
`workload::NET_PROVIDE` from different modules: the second is `DENIED`).
DESTROY detaches the owner's lanes and removes its address
(`IP_ADDR_DEL`).

Lanes are a shared, bounded resource: `ip` states its capacity when it
claims the provider role (its `lanes` parameter: 16 by default on aarch64,
0 on the RPs, which have no workload backend) and the host net provider its
own `lanes` parameter (32 by default). A
workload takes as many lanes as its graph has `Net` keys, and a CREATE
whose lanes the provider cannot all take is refused `BUSY` with no owner,
address or lane left behind. Placing workloads so that each finds its
lanes is the node agent's capacity planning; the node offers no read of the
provider's capacity or free lanes, so the agent learns it from the node's
graph (`ip`'s `lanes`) or from that refusal.

A workload acting with its own authority reaches the node's modules only
through `Net`, `Caller` and
`Tap` ends: an edge that names a module of the node's graph as an
existing end of its own is refused `DENIED` at admission, since such an
end would rebuild that module's ports
([scheduler.md](scheduler.md) covers admission).

A connection on a workload-owned address or lane is not migratable:
transport continuity is the node graph's, and `ip` refuses `PAIR_PREPARE`,
the checkpoint import and the cut of such a connection `UNSUPPORTED`,
leaving any shadow as it was.

## TLS as a Channel Transformer

TLS (`modules/foundation/tls/`) is a normal PIC module with two pairs of
net_proto channels:

```
HTTP <--clear_in/clear_out--> TLS <--cipher_in/cipher_out--> IP
```

It reads cleartext net_proto frames from HTTP, performs TLS record
encryption on the payloads, and writes ciphertext net_proto frames to
the IP module; in the other direction it decrypts incoming records and
forwards cleartext frames to HTTP. From HTTP's perspective, TLS is the
network: HTTP sends `CMD_SEND` frames and reads `MSG_DATA` frames
exactly as it would when wired directly to the IP module. The TLS module
owns the per-connection cipher state and maps cleartext `conn_id` values
one-to-one with ciphertext `conn_id` values.

A peer's close ends only the peer's direction (RFC 8446 §6.1): its
close_notify, or the FIN the transport reports as MSG_CLOSED
(`CLOSED_PEER_FIN`). Records after the close_notify are ignored, and the
consumer may go on answering until its own CMD_CLOSE sends our close_notify.
By default the session is ended for it once nothing has been written to the
peer for the contract's grace interval (`CLOSED_ID_GRACE_MS`, five seconds),
counted again from each record written on, so an answer is finished as long as
the peer takes it, and a peer that takes nothing holds a seat no longer than
that. A session ended so sends no close_notify, which would tell the peer that
an answer its consumer never finished was whole. When a new connection finds
every seat taken, one of these with nothing left to send gives up its own, the
one written to longest ago first. With `half_close` (param 22) there is no
such limit, and no seat is given up. The consumer is told of the close_notify
once, after everything the peer sent (`CLOSED_PEER_FIN`), and of the session's
end (`CLOSED_GONE`). A FIN with no close_notify before it cut the stream
short: by default the consumer is told nothing until the session ends, and
then `CLOSED_TRUNCATED`, so it never takes such a stream for a whole one;
under `half_close` it is told `CLOSED_PEER_FIN`. A FIN that comes behind a
client's last handshake flight is taken the same way once the handshake
completes; one that leaves the handshake unfinishable ends the session. A
connection that is gone (`CLOSED_GONE`) ends the session at once, told as
`CLOSED_TRUNCATED` when the peer's close_notify had not arrived and
`CLOSED_GONE` when it had.

A handshake has `handshake_deadline_ms` (param 14, default 10 s) on the
module's wall clock to complete; past it the session ends and the transport
is told to close, so a peer that connects and says nothing holds a slot only
that long. A session that ends in error tells its peer why first, as a fatal
alert sealed under the current keys when it has any (bad_record_mac,
unexpected_message, record_overflow, decode_error, protocol_version,
handshake_failure, illegal_parameter; internal_error for this side's own
limits), then closes.

Every session is paced on its own. A record `cipher_out` cannot take now,
or that the record ceiling of a strict pair holds, is kept by its session
(`tx_stall`) and written on a later step before anything new is sealed for
it; until then every frame of that session stays at the head of `clear_in`
— the rest of the consumer's frame, more data, and its consumer
acknowledgements (`CMD_CURSOR_DELIVERED`), which name bytes the stalled
record may be the answer to and would otherwise be mirrored ahead of it. A
handshake flight that finds no room waits the same way. A session whose continuity pair is holding a transition takes nothing
from either lane until the standby answers; other sessions' frames flow
unless they are queued behind its own. The one head-of-line effect left is
the lane itself: a frame cannot overtake the frame in front of it.

A consumer that asks for `CREDIT` is free of that too. `tls` grants it over a
transport that grants `RETX` or `CREDIT`, and asks its transport for `CREDIT`
on the consumer's behalf. On such a stream what cannot be sealed and written
yet is kept as plaintext, up to `STAGE_RECORDS` records (four on aarch64, two
elsewhere), in place of a sealed record; the limit counts clear bytes and is
always that much past what has been written on, so a command within it is
taken whole whatever its size, and a peer that reads nothing holds only its
own stream. A limit that has moved is told ahead of the data that follows it,
so a consumer that must write before it can read on finds it first. (Limits counted from what
the window or the transport can still hold would not do: each record costs 22
bytes of its own, so enough small commands fill either well inside such a
limit.) Application records leave room in the window and in the transport's
limit for an alert and a KeyUpdate. The consumer's close waits for its
stream's plaintext, not the lane for the close; a stream whose peer still
takes nothing ten seconds later is reset. Not granted on a datagram
instance, nor with continuity wired, where that plaintext would be missing
from a checkpoint. A cleartext passthrough carries its transport's grant and
limits as they come, since its bytes are the transport's one for one.

KeyUpdate (RFC 8446 §4.6.3) is honoured and answered when requested. A
record carrying one ends at that message, a peer rotating again within
`KEY_UPDATE_MIN_RECORDS` (16) records of its last is refused, and this side
rotates its own keys before writing past `KEY_UPDATE_SEQ_LIMIT` (2^24)
records under one set. A NewSessionTicket arriving at a server, or any
protected record before the handshake has keys for it, ends the session.

```yaml
wiring:
  - from: ip.net_out
    to: tls.cipher_in
  - from: tls.cipher_out
    to: ip.net_in
  - from: tls.clear_out
    to: http.net_in
  - from: http.net_out
    to: tls.clear_in
```

To run HTTP without TLS, the same config wires HTTP directly to the IP
module. No code change in HTTP, no "use TLS" flag: the graph topology is
the configuration.

## Consumer Modules

A consumer module is any module that uses the network:

| Module | Provided by | Role |
|--------|-------------|------|
| `http` | an application package | HTTP server / client |
| `dns` | `modules/foundation/dns/` | DNS resolver and authoritative server |
| `mqtt_client` | quantum | MQTT 3.1.1 client |
| `tls` | `modules/foundation/tls/` | Channel-to-channel TLS 1.3 transformer |
| `log_net` | `modules/foundation/log_net/` | Log/netconsole emitter (datagram surface) |

Each opens a channel pair to the network provider (or to TLS) in its
config wiring and exchanges contract frames. None of them call a
"socket" syscall, and none know what hardware provides the network
underneath.

### DNS64 and authoritative update

Source: `modules/foundation/dns/mod.rs`.

Both are off unless their manifest parameter is set.

**DNS64** (`dns64_prefix`, RFC 6147 / RFC 6052) is a *non-validating*
forwarding profile. The prefix is any RFC 6052 §2.2 length — /32, /40, /48,
/56, /64 or /96, no bits past it, the `u` octet zero — and the IPv4 address
is embedded around the `u` octet exactly as the NAT64 translator embeds it
(`crates/fluxor-sdk/src/cores/nat.rs` `nat64_embed`), so the address a client is told and the one
the translator answers for are one. A native AAAA answer is relayed as
received, except that an AAAA in the IPv4-mapped range `::ffff:0:0/96` is
treated as absent (RFC 6147 §5.1.4's mandatory exclusion) and synthesized
over. A forwarded AAAA whose answer is a complete, correlated
NOERROR/NODATA — never NXDOMAIN, an error rcode, a referral, a truncated or
a malformed answer — starts one follow-up A query for the terminal owner in
the same pending slot, in a second phase, against the deadline the query was
accepted with; the slot table never grows for it. CNAME chains are followed
under `MAX_CNAME_HOPS` / `MAX_CHAIN_BYTES` with loop detection, the chain is
preserved and only the terminal owner's A RRset is translated; a DNAME in
the answer is refused SERVFAIL. The synthesized TTL is `min(remaining A TTL,
negative-AAAA SOA minimum)`, or the remaining A TTL capped at 600 s without
a SOA, with the time spent resolving deducted. A locally configured A is
synthesized at the local TTL. Non-global IPv4 is excluded by default and
always under the well-known prefix `64:ff9b::/96`, by the translator's own
test (`nat_v4_is_global`), so a client is never told an address the
translator refuses; a network-specific prefix
with an explicit `dns64_exclude` list translates exactly what the list
leaves. Each prefix/exclusion publication is a generation, and a query keeps
the generation it was accepted under.

The DNSSEC profile is the conservative one: a query with DO or CD set is
forwarded unchanged and never synthesized, so the caller's validation is
preserved; a synthesized answer clears AD and never carries an RRSIG. This
is not a validating DNS64 and does not claim one. There is no TCP surface in
the module, so a TC answer is relayed with TC set and the client retries
over TCP with its own resolver.

**Dynamic update** (`update_zone`, RFC 2136 with RFC 8945 TSIG) makes the
module the authoritative speaker for one zone, held as immutable
generations of at most `MAX_ZONE_RRS` records and served with AA. Every
UPDATE must carry an `hmac-sha256` TSIG under a key named in
`update_allow` (`"keyname=name-suffix,TYPE,..."`); the key is a vault
`HMAC_SHA256` key under the label `dns/tsig/<keyname>`, opened — never
generated — from the first steps (asked again while the vault answers
`RETRY`, nothing served meanwhile; a key the vault refuses fails the step),
and the MAC is checked inside the vault. Unsigned
requests are REFUSED; a bad key, signature or time is NOTAUTH with the TSIG
error (BADKEY / BADSIG / BADTIME), and the time check reads the kernel's
trusted calendar clock under a `MAX_TSIG_FUDGE_S` window, failing closed
when the clock is untrusted (`[[requires_when]] time.wall`). All five RFC
2136 prerequisite forms are evaluated against the current generation; the
update section is prescanned, permission-checked against the key's
name-suffix and types, and applied to a candidate copy, so any refusal —
format, scope, permission, capacity — leaves the current generation as it
was. `update_durability` is mandatory: `volatile` acknowledges at once and
logs that the zone is lost on restart; `durable` commits the candidate
through the `fs` contract (temp → write → fsync → close → rename) before
acknowledging and recovers the last complete committed generation at
construct. A repeated authenticated transaction (same key and MAC) inside
`TXN_RETAIN_MS` — the whole span the signing window admits a message over —
is answered from the retained response, and a message signed before the
latest its key signed is refused BADTIME, so a captured UPDATE cannot be
applied twice. Messages are UDP, at most 512 bytes.

## Network Functions: NAT, Mirrors, Chains, Attachment Tunnels

The primitives a managed traffic fabric's packet paths are built from
(an egress gateway, a service-chain director and a private-service
broker): the NAT packet primitives as an SDK core a module links, and the
decision-seam dispositions `ip` honours. A translator's tuple state, a
chain hop's encapsulation and an attachment tunnel's framing and keys
belong to the module that implements them; `ip` forwards their frames
whole and settles only which side owns each packet. Apart from the seam's
own modules (`seam_shard`, `fwd_split`, `rescue_tunnel`), no module here
is a translator, chain hop or tunnel end — those modules are the
consumer's.

- **NAT44 / NAT64** (`crates/fluxor-sdk/src/cores/nat.rs`). In-place NAT44 rewrite of a source or
  destination with RFC 1624 incremental checksums — the IPv4 header, TCP and
  UDP (a zero UDP checksum stays zero, a computed zero goes as 0xFFFF), the
  ICMP query identifier, and for a returning ICMP error the embedded
  packet's header, port and checksums with the outer ICMP checksum — so a
  packet that arrived with a bad checksum still has one — and NAT64
  translation (RFC 7915) both ways into a caller buffer: headers rebuilt,
  the TCP/UDP checksum carried across by its pseudo-header difference, a
  checksum-less UDP datagram given one (never zero) or refused by policy,
  ICMP/ICMPv6 informational and error types mapped by RFC 7915's tables with
  an error's embedded packet translated too and the whole error kept within
  1280 bytes (IPv6) or 576 (IPv4), Packet Too Big / Fragmentation Needed
  mapped with RFC 1191's plateaus (no lower than 1280) under both next-hop
  MTUs, Parameter Problem pointers mapped, TTL / hop limit decremented. An
  ICMP message whose checksum does not verify is refused (`Checksum`), never
  rewritten into a valid one. RFC 6052 embedding and extraction at every
  defined length, the well-known prefix refusing non-global IPv4 (this-
  network, RFC 1918, shared, loopback, link-local, 192.0.0.0/24,
  198.18.0.0/15, multicast, reserved). Fragments, IPv4 options, IPv6
  extension headers and other protocols are refused by name (`NatWhy`).
- **Mirror copies** (`disposition::MIRROR` 5). The packet is delivered
  locally and one copy goes to the forward port as a forward record naming
  `MIRROR` and its arguments, within `ip`'s `packet_mirror_budget` (copies a
  second, a token bucket that deep; 0, the default, mirrors nothing). A copy
  the budget or the forward port cannot take is lost — never the original,
  and never held for — counted (`mirror_lost`) and reported
  (`MSG_PKT_MIRROR_LOST` 0x68, `[pkt_id][lost_total]`). `CMD_PKT_CLONE`
  remains for a director that wants the copy held for its own disposition.
- **Forward-and-copy** (`disposition::COPY` 0x80, OR'd into `TUNNEL`, `DSR`
  or `CHAIN`). A flow a director does not deliver locally is mirrored by
  one disposition: `[pkt_id][base | COPY][base args: 6][mirror args: 6]`.
  The frame is forwarded as the base disposition says (its record names the
  base, the flag clear) and one copy goes to the forward port as a record
  naming `MIRROR` and the mirror arguments, under the same budget, lost and
  reported as a `MIRROR`'s copy is. `COPY` on any other disposition, or
  without the second block, releases the packet as an unknown disposition.
- **IPv6 at the seam** (`seam_v6`, `MSG_PKT_DECIDE6` 0x69). A director
  deciding a v6 VIP needs its packets: with `seam_v6` naming up to four
  addresses (and the seam on), every TCP or UDP
  packet to one of them is checksummed over the RFC 8200 pseudo-header and
  described as `MSG_PKT_DECIDE6` — a message of its own, so an IPv4-only
  director sees nothing new — and held like an IPv4 one. Extension headers,
  fragments and other protocols are refused before the seam (`v6_refused`).
  The stack answers neighbour solicitation (a solicited, override
  advertisement with its MAC) and echo for those addresses. `TUNNEL`, `DSR`,
  `CHAIN` and forward-and-copy forward the frame whole; `REJECT` answers with
  an IPv6 RST or ICMPv6 port unreachable (quoting within the 1280-byte
  minimum MTU); `LOCAL` and `MIRROR` deliver a TCP or UDP packet to the
  stack's own transport (the seam address is a local IPv6 address,
  `v6t.rs`); anything else they release counted (`v6_no_local`).
- **RSS shards** (`seam_shard`). Up to four director shards behind one
  seam: each decision record goes to the shard a keyed symmetric hash of
  its canonical tuple names — both directions of a flow, every packet of
  it, one shard, the software equivalent of a NIC's symmetric receive-side
  hash; SipHash-2-4 under a key drawn from the CSPRNG at construction, so
  no sender can steer its flows onto one shard — its `rx_queue` byte set
  to the shard; `ip`'s later word on a
  packet (`CLONED`, `EXPIRED`, `MIRROR_LOST`) goes to the shard given it,
  also after that shard disposed of it, and a clone is the same shard's
  packet. The shards' dispositions merge back whole, the shards served in
  turn; one for a packet the shard was not given, or has already disposed
  of, is dropped and counted (`foreign`). A shard with no room holds the
  decision stream behind it, so order is kept and the back pressure
  reaches `ip`'s hold, whose deadline bounds it. A record longer than any
  the seam carries is skipped whole and counted (`oversize`).
- **The forward port shared** (`fwd_split`). The seam's forward records,
  split by disposition (COPY cleared) onto up to four frame-level modules
  (a chain hop, an attachment tunnel end, a rescue tunnel), whole and in
  order, back pressure reaching `ip`; a record no output names, or longer
  than an output's buffer, is dropped and counted.
- **The ingress cell's rescue tunnel** (`rescue_tunnel`,
  `modules/foundation/rescue_tunnel/tunnel.rs`). A director that finds a flow's anchor on
  another host disposes `TUNNEL` `[anchor_id][flow_epoch]`; the ingress end
  seals the IP packet whole with the service, route generation, flow epoch,
  anchor and ingress host under the cell's key and a per-ingress-host
  sequence (HMAC-SHA256, 64-packet window) into UDP 4791 to the anchor's
  host over `ip`'s datagram surface (IPv4 or IPv6 fabric); the anchor end
  opens it only under the key, inside the window, for its service and an
  anchor it serves, and hands the inner packet (IPv4 or IPv6, its own
  length the header's) to its own `ip` as a frame (`frames_out` merged with
  the NIC's where they enter: ahead of `pkt_filter` / `conn_guard` when the
  node has one — the composer refuses a tunnel wired past a filter). The
  header's interface and queue fields are 0: a forward record does not
  carry them. The ingress host's sequence starts at its wall-clock time
  (milliseconds, shifted left 20 bits, the low bits from the random pool),
  so a restarted ingress host carries on above its last run; a host below
  its window (its clock stepped back, or no real-time clock) is refused
  until the anchor's window for it has been idle `RT_WINDOW_IDLE_S`
  (300 s), after which it starts again. The sealed
  datagram is the packet plus 70 bytes and `ip` neither fragments it nor
  sends more than one frame (a datagram `ip` refuses is counted,
  `send_refused`), so the ingress lowers the MSS option of each TCP SYN it
  seals to what fits, its checksum adjusted (1362 for IPv4 inside an IPv4
  fabric, 1342 for IPv6 inside IPv4 or IPv4 inside IPv6, 1322 for IPv6
  inside IPv6; counted `mss_clamped`). The anchor's `ip` answers a SYN
  with no larger an MSS than it carried, so the client learns the clamp
  though the anchor's replies never pass back through the tunnel.
  The cell's key is a param, or (`key_label`) an HMAC-SHA256 key
  provisioned in each host's vault, every tag the vault's and the key never
  in the module; the core takes the MAC as a function (`rt_seal_mac` /
  `rt_open_mac`), byte-identical to the keyed form. The anchor's host
  answers the client itself; the ingress host sends the client nothing for
  a tunnelled flow, only sealed UDP 4791 to the anchor, and a datagram that
  fails its tag or its window is refused and counted by reason.
- **A frame-level module beside `ip` on one NIC.** A chain hop or tunnel
  end that writes whole Ethernet frames wires its output to the NIC's
  `frames_tx` beside `ip.frames_tx`. That fan-in is a `merge` module the
  composer inserts. Every write to a channel is one record, so the merge
  asks the channel each input's head record length (`RECORD_LEN`) and
  moves one whole frame at a time, never one its output cannot hold, and
  reads nothing of what the frame holds: sharing a NIC needs no module
  beyond the fan. A fan runs over mailboxes only where the ports around it
  carry mailbox records (`plan::port_mailbox`), over rings everywhere else,
  and keeps every record whole either way. A frame-level module receives through the seam (its frames are
  forwarded to it), not through a tee of `frames_rx`, which would hand
  `ip` and it every frame.
- **Service chains** (`disposition::CHAIN` 6). The disposition hands the
  whole frame to the forward port for a chain hop, with the chain id, stage,
  flags and instance as its arguments. The encapsulation the hop writes,
  and the checks each hop makes of it, are the hop's.
- **Attachment tunnels** (`disposition::TUNNEL` 3). A director hands a
  flow bound for a private attachment to the forward port, naming the
  attachment and flow epoch; the tunnel end that receives it there
  carries the packet to the producer under the attachment's own framing
  and keys.

## Platform Stack Expansion

Source: `stacks/net.toml`.

A config requests networking with a `platform` entry:

```yaml
platform:
  net: {}
```

The build tool selects a stack variant by board: `virtio_net` + `ip` on
QEMU virt and QEMU UEFI, `ena` + `ip` on EC2, `cyw43` + `wifi` + `ip` on Pico W / Pico 2 W (WiFi
credentials from the `WIFI_SSID` / `WIFI_PASSWORD` / `WIFI_SECURITY`
environment), `rp1_gem` + `conn_guard` + `ip` on Pi 5, and the host net
provider on a process host. The variant supplies the driver↔IP frame
wiring; a node graph wires consumers to the module the variant brings
(`ip.net_out` / `ip.net_in`, or the host net provider's ports), and a
workload's wiring names the role `node_net`, which the composer binds to
it.

## Readiness and Lifecycle

Network drivers and the IP module need initialisation time before the
rest of the stack can work. The scheduler integrates this through the
deferred-ready mechanism:

- A module that needs initialisation time exports
  `deferred_ready = true` in its manifest; the pack tool sets header flag bit 2
  (`deferred_ready`) on the `.fmod`.
- The scheduler gates downstream modules until upstream ready signals
  arrive; when a module returns `StepReturn::Ready` from a step,
  its ready flag is set and downstream modules become eligible.

The cyw43 driver uses this while it uploads firmware to the chip; the IP
module waits for the driver before sending frames; consumers wait for
the IP module before binding ports. From the HTTP module's perspective,
"the network is ready" means everything between it and the wire has
finished initialising, and it never observes a half-initialised state.

## What Stays in the Kernel

The kernel provides only generic primitives:

1. **Scheduling** — cooperative dispatch, deferred-ready chain,
   event-driven wake
2. **Memory** — module state arenas, channel buffer arena, optional
   per-module heap
3. **IPC** — channels (FIFO and mailbox modes), buffers
4. **Timers** — monotonic timers, microsecond-resolution clocks
5. **Events** — signalable flags with IRQ binding, scheduler wake
6. **Bus primitives** — GPIO, SPI, I2C, PIO, UART (transport only)

It does not provide sockets, netif registries, port tables, WiFi
association state, TCP/UDP/ICMP/ARP/DHCP logic, or anything else above
bus transport. A module reading kernel symbols finds nothing
networking-related beyond the `channel_*` syscalls.

## Related Documentation

- `protocol_surfaces.md` — protocol surfaces and continuity classes
- `pipeline.md` — channel mechanics, mailbox mode, scheduler
- `capability_surface.md` — capability names and stack selection
- `events.md` — IRQ binding for interrupt-driven drivers
- `abi_layers.md` — HAL contracts drivers use to touch hardware
- `security.md` — conn_guard, retransmit buffering, KEY_VAULT, trust
  model

## Emission Control

Contract: `crates/fluxor-abi/src/contracts/net/identity.rs` (`ADDR_ARM`,
`ADDR_FENCE`, the `addr_evt` events). Provider: `modules/foundation/ip`.

A secondary local address is installed by the address-control writer
(`ADDR_ADD`) and, from then on, is either **armed** — the stack sources
frames from it and answers ARP for it — or **fenced** — it does neither.
Every install mints an emission token (16 CSPRNG bytes mixed with the
kernel's boot incarnation, `BOOT_INCARNATION`) and returns it on
`addr_evt` (`MSG_ADDR_ADDED`); `ADDR_ARM` and `ADDR_FENCE` present that
token. A token from a previous install of the address, or from a previous
boot of the host, cannot match, which is what keeps a coordinator from a
previous life from re-enabling emission it no longer owns. An install is
armed unless the writer sets `install::DISARMED`, so a standby can hold an
address silently until it is told to speak; arming announces the address
with a gratuitous ARP.

The fence closes one gate, the hand-off to the driver ring in `send_frame`,
so it holds for every path that builds a frame: data, SYN-ACKs, RSTs, ARP
replies and the defence of the address against a competing claim (a fenced
address is not defended — its next owner may claim it). `MSG_ADDR_FENCED`
reports the cutoff index and what the boundary is worth. After closing
the gate the module asks the frame channel's reader — the NIC driver —
to drain, through the `net_tx_drain` edge contract's `DRAINED` op, bound
through the frame port (`net::identity::tx_drain`):
a driver that owns its transmit ring answers `RETRY` while any frame
handed over is unread on the channel or unused by the hardware, then `0`
with its completed transmit count, and the event goes out with
`cutoff::WIRE` and that count. The event is held while the driver drains,
bounded by `FENCE_WIRE_WAIT_MS`; past the wait, or on a channel whose
reader registers no handler, it goes out at once with
`cutoff::RING_HANDOFF` and the module's frame counter — what the ip module
can prove on its own, a frame already in the ring may still leave. The
rp1_gem driver answers the query (bcm2712); the hosted stack's wire is its
host kernel's and does not. The primary address is always armed and
cannot be fenced. Refused frames are counted (`fenced=` on the `[ip] drop`
line) so a fence that is doing its job is visible.

This is the `fence.enforceable` capability. The ip manifest declares
`cutoff = "ring_handoff"`, the floor it can promise everywhere; the
composer raises it to `wire` from the target facts
(`tools/src/target_facts.rs`, `nic_tx_drain`) where the driver drains on
request, which is what a strict continuity profile is admitted against.
An IPv6 address (`ADDR_ADD` with `install::FAMILY6`) is armed, fenced and
removed by the same verbs and token: armed it answers neighbour
solicitation, sources packets and is announced by an unsolicited override
advertisement to all nodes (RFC 4861 §7.2.6, a moving VIP's new owner);
fenced it does none of these — the gate in `send_frame` covers IPv6 frames
by their source, and an advertisement by its target.

**The VIP authority's token** (`identity.rs` §The VIP authority's token). With `arm_authority` set, an install is disarmed
whatever it asks, and `ADDR_ARM` must carry the authority's emission token
after its install token (`[auth_len u16][auth]`). `ip` does not parse it: it
asks the authority it wires (`auth_req` out[7], `MSG_ARM_AUTH_CHECK` 0xAC
with the install generation and this host's boot incarnation) and arms only
on an accepting `ARM_AUTH_VERDICT` (0xAD, matched by address, generation and
the token's digest on `auth_rsp` in[5]). A refusal is `MSG_ADDR_REFUSED` with
`0x80 | code`; no token is `refusal::NO_AUTHORITY`; no verdict within
`ARM_AUTH_WAIT_MS` is `refusal::AUTHORITY`. Unwired, nothing arms. The
token is held nowhere and does not survive a restart. Per flow, the same
holds one level up: a moved connection's `ACTIVATE` emits only on the
authority's verdict on its per-flow token (`transport_continuity`,
`quic_continuity`).

The same surface has a second kind of provider, the **out-of-band fence
agent** (`identity.rs` §Two providers, one surface). The ip module's fence
is what a host can prove about its own emission; an agent's fence is what
another host can prove about it, by cutting the whole failure domain from
outside — power, or the fabric port. It is therefore a member of the graph
placed on another node (`protocol_surfaces.md` §Remote Channels and
Placement), and it answers the same verbs: `ADDR_ADD` takes custody of the
host owning the address and mints a token, `ADDR_FENCE` cuts, and
`ADDR_ARM` restores.

`MSG_ADDR_FENCED` follows a cut only once the actuator has reported
success **and** the fenced host's hold-up has passed — a board goes on
running from what its supply holds after the relay opens, and a
coordinator that activated a standby on the relay's word would be
activating against a host still on the wire. It carries `cutoff::WIRE`,
the agent's own fence count as the cutoff index, and the custody
generation, which is the `fence_gen` a coordinator presents on
`CMD_SC_ACTIVATE`. An actuator that does not confirm is refused
`refusal::ACTUATOR`, leaving the host's state unknown and the standby
unactivated. The reference agent is the `fence_agent` module: its
actuator is a command run on its own node through the node's command
runner (`host_process::PROC_SPAWN`),
by default the rig's power backend (`fluxor rig power off` / `on`), so a
fence at the bench is the plug opening. A `platform_replicated_state`
declaration needs both providers, and the agent's `cutoff = "wire"` counts
only from a placed member.

## Transport Continuity

Contract: `crates/fluxor-abi/src/contracts/net/session_ctrl.rs` §Transport
continuity. Providers: `modules/foundation/ip` (`continuity.rs`, TCP),
`modules/foundation/tls` (`continuity.rs`, the record layer),
`modules/foundation/quic` (`continuity.rs`, the mux). Each answers the
same command set on a `cont_in` / `cont_out` port pair: `PAIR_PREPARE`,
`CHECKPOINT_BEGIN / NEXT / COMMIT`, `DELTA_APPLY / DELTA_ACK`,
`QUIESCE_BEGIN / STATUS`, `CUT_EXPORT / CUT_IMPORT`, `EMISSION_ARM`,
`ACTIVATE`, `RETIRE`, `ABORT` (`CMD_SC_PAIR_PREPARE` 0x7A through
`CMD_SC_ABORT` 0x87), with every reply a `MSG_SC_CONTINUITY` (0x9A) record;
`CMD_SC_CUSTODY` (0x8A, `tls` and `quic`), `CMD_SC_RESERVATION_GRANT`
(0x88, `quic`) and `CMD_SC_TOMBSTONE` (0x89, `ip`) are answered where they
apply. A failover coordinator drives the lifecycle and relays checkpoint
chunks and deltas between the primary's `cont_out` and the standby's
`cont_in`; the provider owns the codec, the buffers and the emission gate.
The coordinator is a role a deployment fills rather than a module Fluxor
ships: what is published here is the surface it drives.

A **checkpoint** is a canonical record, never a memory dump: for TCP the
tuple, sequence variables, windows, congestion and RTT state, timers as
remaining durations, and the reorder buffer (`TCP_RECORD_MAX`); for TLS
the epochs, record counters, partial inbound record, retained outbound
ciphertext and the secret set sealed by the vault under the flow's
sealing key; for QUIC the packet-number spaces, streams, flow control, CIDs
(preserved verbatim) and the sealed secrets. Secrets never cross the
port in the clear. `tls` derives each flow's sealing key in its vault from a
continuity master (`tls-continuity-master`, a KDF key) for that flow and
ownership epoch, and a standby opens the secret set when its vault holds that
key: one derived from the same master (a deployment that distributes the
master), or — with no shared master — one moved to it by custody transfer
(`CMD_SC_CUSTODY`: the standby's vault attests a fresh recipient with
`ATTEST_KEY` over the transfer's challenge, signed by its custody identity
`tls-custody`; the primary's vault checks the evidence and its signature and
wraps the key to that recipient, bound to the composition it attests,
`KEY_WRAP`; the standby's vault unwraps it, `KEY_UNWRAP`). The key is in no
frame: what crosses is evidence and an `FXKW` blob only that recipient, in
that composition, opens. A CT_TLS record carries the epochs its sealed set
is at beside the record's own: a record up to 16 KeyUpdates past its seal
derives the secrets forward at import (RFC 8446 §7.2), as the primary
derived them, so a mirror never needs a newer secret sealed for it. A
record is chunked with CRC32 and bound by a SHA-256 manifest; the standby validates it whole in a shadow
slot (`MAX_TCP_SHADOWS`, `MAX_TLS_SHADOWS`, quic `MAX_SHADOW_SLOTS`) and
refuses gaps, conflicting duplicates, impossible relations and unknown
layouts before anything is mutated. Only synchronised connections and
established TLS 1.3 sessions are admitted. A handshake in progress does not
pair: `PAIR_PREPARE` answers `STATUS_NOT_READY` and is asked again, since the
quiesce that follows closes the receive window the rest of the handshake
needs.

Two **profiles**. `PROFILE_PLANNED`: deltas are asynchronous and the cut
at `CUT_EXPORT`, taken after `QUIESCE_BEGIN` closed the receive window
and drained what was in flight, is what makes the standby exact.
`PROFILE_CRASH_CONTINUOUS`: every externally visible transition waits
for its `DELTA_ACK` — the acknowledgement the TCP peer is shown never
runs ahead of the receive horizon the standby confirmed, a data segment,
FIN, TLS record or QUIC packet is not handed to the wire before its send
delta is confirmed, and a key update is a barrier. The wait is bounded
by the peer's window, never by a queue, and by time: a horizon the standby
has not confirmed within `CONT_HORIZON_MS` (two seconds of wall clock) ends
the pair, and the coordinator is told. What the horizon held does not go to
the peer yet: a `tls` record counter is implicit, so a record the peer saw
is exactly the one a shadow the coordinator still activates would seal
again under the same key and sequence. The holds stand fenced until one of
two things says the shadow cannot be activated — the coordinator's verdict
(its own `ABORT` naming the flow), or the lapse of the standby's lease:
PAIR_PREPARE carries `lease_ms` (required, non-zero, for a strict CT_TLS
pair), the directory refuses to activate a shadow whose lease lapsed
without renewal (the `session.reservation` authority, beside its fence
generation check; the standby's mark renews it, and only after a delta of
the primary's reached it), and the primary releases its holds once
`lease_ms + CONT_LEASE_SKEW_MS` have passed on its own clock since the
standby's last acknowledgement. Meanwhile the session takes no input and
seals no record; one that must end — its consumer closes it, or it fails —
ends with a transport abort (`CLOSE_ABORT`, the consumer told
`CLOSED_TRUNCATED`), never a `close_notify`, which is itself a record at
the contested counter. An idle strict mirror keeps the lease readable:
every half lease without a delta the primary sends `DELTA_LEASE_RENEW`,
which the standby acknowledges like any other, so a standby that has gone
is noticed within the horizon budget of the heartbeat. `quic` needs none of
this: its packet number is on the wire and drawn from a reservation, so it
continues inside the block it holds, takes a fresh block from the directory
when it runs out and never grants itself one, and its ACTIVATE carries the
directory's floor. `tls` counts the horizon budget in milliseconds, not steps — how many steps
a second holds depends on the graph's tick and load, and a budget in steps
would shrink as the scheduler sped up and abandon a healthy cross-host
pair whose mirror link is reconnecting. `quic` counts its strict horizon the
same way (`CONT_HORIZON_MS`, 2000 ms of `dev_millis`). Under it `tls` opens an inbound
record before mirroring it: its RECORD_IN carries the record's inner type
and its plaintext, sealed under the flow's key and bound to the delta and
the record it consumed — a whole record's (2^14) on aarch64, up to 512
bytes on the small targets (`[type][sealed_len u16][sealed]` after the
partial record; type 0xFF when not carried; an alert's two bytes in the
clear, control rather than session plaintext, so the anchor and the shadow
read a close_notify) — and the plaintext is held undelivered until the
delta is acknowledged. Nothing on this surface is plaintext of the
session: the carrier (a kernel channel, or between hosts
the authenticated resumed remote channel) sees ciphertext only, and every
sealed object — the checkpoint's secret set, a key update's, a carried
record — binds its flow, ownership epoch, checkpoint generation and
counter (or delta number) in its AEAD's associated data, so none can be
re-presented under another. What the clear-side consumer
has consumed goes out as `DELTA_TLS_DELIVERED` (0x81, `[consumed u64]
[consumer_cursor u64][cursor_at u64]`): on a connection granted `CURSORS`
the consumer says so with `CMD_CURSOR_DELIVERED` (0xD6, exactly
`[conn_id][consumer_cursor u64][in_bytes u64]`: it has consumed the
stream's first `in_bytes` clear bytes and stands at that cursor of its own
there), otherwise a delivery handed up counts as consumed. `tls` counts as
consumed only the records whose plaintext ends at or before `in_bytes` —
an acknowledgement still in flight while more records are handed up covers
none of them — and keeps the cursor with its byte (`cursor_at`). The cursor
is opaque to the transport: CT_TLS carries the latest with its byte and
the clear bytes of the consumed records (`[consumer_cursor:8][cursor_at:8]
[in_bytes:8]` after `out_bytes`), a strict shadow keeps the latest
mirrored, and the provider core carries them as `TsState::consumer_cursor`
/ `cursor_at` / `in_bytes` (the `DeliveryAck` delta `[cursor][consumer_cursor]
[cursor_at]`). At ACTIVATE the standby's `tls` tells its consumer
`MSG_CURSOR_RESUMED` (0xD5, `[conn_id][consumer_cursor u64][in_bytes u64]
[out_bytes u64]`, `out_bytes` in `MSG_CURSOR_HORIZON`'s numbering) after the
stream's `MSG_PEER` and before any of its data, and redelivers from exactly
byte `in_bytes`: the first delivery it holds is trimmed by what of it was
consumed, so an acknowledgement inside a record resumes inside it. The
consumer continues its predecessor's cursor and byte count exactly, also
after a crash with an acknowledgement in flight. While a strict pair's
consumer acknowledges, the primary opens the next record only while the
unconsumed ones with it stay fewer than the standby's eight and within its
`TCS_REDELIVER_MAX`; otherwise the record waits in the receive buffer and
the back-pressure reaches the TCP window. A consumer that cannot free room
(one message of its own spanning more records) is not waited on for ever:
after `CONT_HORIZON_MS` with no consumption the pair is abandoned and the
connection goes on unmirrored, counted as `redeliver_cap_abandoned`. A strict pair's relayed
`CONTINUITY{CHECKPOINT_COMMITTED}` also ends a quiesce — at `ip` the window
reopens with a window update — since from there the horizons, not a closed
window, keep the standby exact.

**A moved flow is never reset.** A segment for a tuple `ip` holds no
connection for is normally answered with RST. It is dropped silently
instead when the tuple is held as a shadow (the connection is arriving),
when `RETIRE` dropped it within the last five seconds (it has left), when
the connection is latched for our own RST that waits for the standby to
hold the reset (the slot still owns the tuple; the peer's segments meanwhile
are absorbed), or when an anchor has installed a tombstone for it: `CMD_SC_TOMBSTONE` (0x89,
`[flow_id][epoch][ttl_ms u32]`, at most 120 s), for a flow this host never
held but may be sent a stray segment of. A tombstone is answered
`CONTINUITY{RETIRED}`; with every slot holding a live one it is refused
`STATUS_NO_CAPACITY`, never evicted early. The peer's retransmission finds
the connection wherever it now lives.

**Activation** turns a validated, armed shadow into the live connection
under a strictly higher epoch and a non-zero fence generation: timers
are converted from their remaining durations with the transfer age
charged, expired ones fire on the next sweep, congestion restarts
conservatively (window capped at the initial window, recovery cleared),
and the TCP side reports the live conn id the TLS side binds to. The
connection's events go to the node lane whose listener serves its port, as
an accepted connection's do, or to the node's one lane where no listener
does; an import that names neither is refused `STATUS_NOT_READY`, since no
consumer here is the connection's. `ip` keeps
a record of each activation — flow, epoch, connection slot and initial send
sequence — on the shadow slot it freed, until that slot is prepared again:
an `ABORT` naming the flow at the epoch it activated under, while the
connection in the slot is still the one activated, resets it (an RST to the
peer, its neighbour unpinned, the slot freed; `ABORTED` with `STATUS_OK`),
and any other `ABORT` for the flow is answered `STATUS_UNKNOWN_SESSION`
with nothing touched. A TCP record lands only on an address of the owner
it names (0 names none and takes the address's owner); another owner's is
refused `STATUS_CORRUPT`. The primary's
`RETIRE` drops the connection silently — no FIN, no RST, no
consumer event — and zeroizes its secrets. The peer never sees the move.

What the ip and tls modules own here is the codec, the horizons and the
local gate; committed ownership epochs, reservations
(`CMD_SC_RESERVATION_GRANT` carries a grant to the quic packet-number
space) and the out-of-band fence belong to the `session.reservation`,
`durable.rpo_zero` and `fence.enforceable` providers a graph composes,
and admission (`capability_surface.md` §Continuity Validation) refuses a
graph that lacks them.

### The anchor surface: `TRANSPORT_CONTINUITY`

Contract: `crates/fluxor-abi/src/contracts/net/transport_continuity.rs` (frames,
magics, versions); record library:
`crates/fluxor-sdk/src/cores/transport_continuity_record.rs`. Provider:
`crates/fluxor-sdk/src/cores/transport_continuity.rs` (`TcProvider`). This is the
single-flow surface an anchor outside the graph drives — one end of a
primary/standby pair per host, on the `tc_ctl` / `tc_evt` port pair —
rather than a coordinator speaking the per-layer surface above, and it
differs from that one in one deliberate way: a connection's TCP and TLS
halves are ONE canonical record (`TsState`, magic `TCRC`), so every mirror
delta is one atomic transition of both and "the standby holds the primary's
state" is a byte comparison. The bytes — record, chunks (`TCCC`), deltas
(`TCMD`), the provider frames and the cut — are fixed, and the canonical
encoding of a reference state is pinned by its SHA-256
(`tools/src/transport_continuity.rs`), so every implementation of the codec
is held to the same bytes. Every decoder is strict past
its digest: a version byte other than `TS_VERSION` / `MD_VERSION` (1), a
reserved bit or byte set, a length past its bound or a trailing byte is
refused by name (`CkptError`), so a state has exactly one encoding.

**The record** is sized to TLS 1.3's record limit, so a crash-continuous
pair over a stock peer keeps its protection for every record the peer may
send: a delivery holds a record's whole plaintext as the strict RECORD_IN
carries it, sealed (2^14 and the seal, `TS_DELIV_BYTES`, eight at most), the receive buffer a whole protected record (16 704,
`TS_RECV_MAX`), the send buffer 32 KiB (`TS_SEND_MAX`, tiled by at most 32
outbound records), beside four out-of-order segments of up to 512 bytes;
an encoded checkpoint is at most 192 KiB (`TS_CKPT_MAX`). The header's flags
say which end opened the connection (`TS_FLAG_CLIENT`): a client session's
`client_*` is this host and `service_*` the remote server. An IPv4 address
is the first four bytes of its sixteen, the other twelve zero. Secrets
travel only as vault references, and the record holds the answer a peer's
KeyUpdate asked for (`key_update_owed`).

**Timers.** Beside the retransmission interval (`rto_ms`) and the idle
period (`idle_ms`) the record carries what remains of every timer the
connection runs — the retransmission timer in whichever role is running
(retransmission, the zero-window probe, the keepalive probe), the idle
close, the CLOSE-WAIT bound, the closing bound (CLOSING / LAST-ACK's wait of
one RTO for the acknowledgement of our FIN, or FIN-WAIT-2's `tcp_fin_wait_s`
for the peer's) and TIME-WAIT; the count of unanswered retransmissions does
not travel, so a connection taken over starts it afresh — each 0 when
disarmed and at least `TS_TIMER_DUE` (1 ms: due) when armed, never past
`TS_TIMER_MAX_MS` (an hour), and armed only in the states that run it
(`ts_validate`). The transitions keep them as a stack does (`md_apply`):
data out starts the retransmission timer, an acknowledgement of new data
restarts or stops it (RFC 6298 §5), a payload byte restarts the idle close,
a state change stops what the new state does not run, and `ip`'s TIMERS at
each state change (`DELTA_TCP_TIMERS`, with six remainders) is a `Timers`
delta that sets the block — held by the bridge while the record has not yet
reached that state (the peer's FIN deferred behind the bytes before it).
A standby records when each remainder was current — its checkpoint's commit,
or the delta that last set it (`md_timers_set`) — and charges each the time
since before it imports the record (`ts_age_timers`); `ip` charges the rest
up to activation and fires an expired timer once, on its first sweep. So a
takeover resumes an RTO, an idle close, CLOSE-WAIT's FIN, LAST-ACK's give-up
and TIME-WAIT's end at what remained of them, late by at most the mirror's
latency — never restarted, never a whole interval late. A planned cut
compares the connection it re-exports with its checkpoint apart from the
remainders, which run down with the clock.

**The flow's end.** A connection that ends is no loss of its pairing.
`ip` tells the provider before it lets a mirrored connection go:
`DELTA_TCP_RESET` for a reset — the peer's, accepted on RFC 5961's rules in
every synchronised state, or ours, which it holds at the send horizon until
the standby has it, exactly as a FIN (an abortive `CMD_CLOSE`,
`net_proto::CLOSE_ABORT`, and a lane torn down) — and `DELTA_TCP_CLOSED` for
a completed close (LAST-ACK acknowledged, TIME-WAIT over, the closing bound
spent); with no room on `cont_out` the slot stays latched until there is.
`tls` ends a paired session that ends with its connection with
`CONTINUITY{ENDED}` (`CR_ENDED`; `END_RESET` for its consumer's abortive
close), not an abort. A reset is the `Reset` delta, after which the record
is terminal (`TsTcp::Reset`: it applies nothing more and never encodes). The
primary reports `tc_evt::ENDED` `[why][dir]` (`tc_end`) — ours once the
standby acknowledged the delta — and stops its pairing without an `ABORT`
STATUS; the standby that applies the `Reset` lets its `ip` shadow go, keeps
the flow's tombstone there (a straggler is dropped, never answered), reports
`ENDED` and refuses EMISSION_ARM, ACTIVATE and CUT_IMPORT with
`tc_end::REFUSED`; RETIRE or ABORT then lets either slot go. The halves
reach the provider on two ports, `ip`'s read first, so the flow's end can
overtake a `tls` delta sent before it — the record `tls` sealed just before
its consumer's abortive close, held at the horizon and never written. A
`tls` delta read once the record holds the end (our reset awaiting the
standby, the peer's reset, a completed close) is taken in its number and
not applied, and a RECORD_OUT waiting on a full outbound table is taken
then too: the end is reported as it is, never as a lost pairing. (`ip`'s
own stream is ordered, and its FIN cannot pass the records before it: `tls`
closes only after every record, and `ip` gates one transition at a
time.) A layer that
abandons its pairing names why — `ABORT_TXREC_CAP` (the record ceiling),
`ABORT_REDELIVER_CAP` (the redelivery caps), `ABORT_HORIZON_BUDGET` (an
unanswered horizon), `ABORT_MIRROR_LOST` — and the STATUS that ends the
pairing (`tcs_why::MIRROR | tcs_lost::LAYER`) carries the layer in its
value's second byte and the reason in the first.

**Chunks.** CHECKPOINT_BEGIN sends the encoded record as `TCCC` chunks of
16 KiB (`CKPT_CHUNK_PAYLOAD`, at most `CKPT_MAX_CHUNKS`), each naming the
checkpoint (its id, the flow, its epoch and mirror generation, the total
length) and carrying a running SHA-256 chain seeded under the domain
`wh-ckpt` with that identity. The standby verifies order and chain as they
arrive (`CkptVerifier`) and assembles into an inactive buffer, publishing
into its shadow only a whole record that decodes, validates and names the
identity its chunks named (`CkptAssembler`). A retry with the same bytes is
a duplicate; other bytes under an index already used, a broken chain or a
gap discard the assembly; a chunk of an older checkpoint than the last one
assembled is stale and ignored. Chunk arithmetic is shifts and masks
(`CKPT_CHUNK_SHIFT`): no division by a runtime value, so it links in a PIC
module on a core without a divide instruction.

**Deltas.** Each transition is a `TCMD` delta — its kind, the flow, epoch,
mirror generation and base checkpoint, a sequence number (1 after the
checkpoint), the previous delta's digest (the checkpoint's final chain
before the first) and a payload of up to 17 KiB (`MD_PAYLOAD_MAX`: a whole
protected record, or a record's whole plaintext, and their fields) — under a
SHA-256 digest with the domain `wh-delta`. `md_apply` is the deterministic
transition, applied through a scratch copy so a state changes only when the
result validates as a whole connection; `MdOrder` admits the next delta at
the standby, recognises a byte-identical retry within the last 32
(`MD_DUP_WINDOW`) and refuses a gap, a conflicting duplicate or a newer
history, which needs a full checkpoint. An inbound `KeyUpdate` ends
`[requested u8]`: the peer asked for ours, and the record owes the answer
until our own write rotation, through any later update that asks for none
(RFC 8446 §4.6.3).

**Pairing.** `PAIR_PREPARE` carries the null handle and `TcPair`, 47 bytes:
`[flow_id 16][flow_epoch u32][role u8][mode u8][transport u8]
[mirror_generation u64][service_id 16]`, each enum refused outside its
values. A primary pairs a connection it holds; a standby reserves an empty,
non-emitting shadow; the STATUS answer carries the handle it issues.

Operations arrive as `[op][len][payload]` frames carrying a
generation-checked handle the provider issued at `PAIR_PREPARE`:
`CHECKPOINT_BEGIN / NEXT / COMMIT`, `DELTA_APPLY / DELTA_ACK`,
`QUIESCE_BEGIN / STATUS`, `CUT_EXPORT / CUT_IMPORT`, `EMISSION_ARM`,
`ACTIVATE`, `RETIRE`, `ABORT`, `EMISSION_DISABLE` (the local
emission-disable hook; its STATUS value is the custody generation of the
cutoff) and `TOMBSTONE` (migrated-flow reset suppression, null handle),
numbered 2–16 in that order after `PAIR_PREPARE`'s 1; the custody
operations (17–19) and
`RESERVATION_GRANT` (20, QUIC only) follow below. Events go back as
`STATUS`, `CHUNK`, `DELTA`, `APPLIED`, `REJECTED`, `HORIZON`, `CUT` and
`CUSTODY` (0x81–0x88). A handle the provider no longer holds is refused
`STALE_HANDLE` before anything is mutated. A frame is at most
`TC_FRAME_MAX` bytes: a handle and a whole delta or chunk.

The provider is a pure core over two things it is handed. `TcRecords` is
the record layer over the key vault: it seals, opens, derives a KeyUpdate
in-vault and destroys retired epochs, and the record names secrets only by
`TsVaultRef`, so no field of any frame can carry a key. `TcTokenVerifier`
is the takeover authority's check of the per-flow emission token:
ACTIVATE refuses an unarmed shadow, a zero fence generation and an epoch
that is not strictly higher itself, then rebuilds the 48-byte token
(`TcFlowToken`, the ownership directory's token layout) from the command and
its own anchor id and enables emission only if the verifier accepts it.
Fluxor carries no authority's code: a host wires the provider to the
authority it trusts (the ownership directory's token check over its
replicated flow state and group seed). A standby derives a KeyUpdate's
secret in its vault before it applies the delta, and destroys it again if
the transition is refused.

Under `CrashContinuous` the gate (`MdGate`, a bounded journal of
`TC_GATE_J` unacknowledged deltas) holds the exposed ACK at the standby's
acknowledged RCV.NXT, emission at its acknowledged send end, deliveries
at its acknowledged delivery id and sealing at its installed write epoch
(the KeyUpdate barrier); a full journal closes the window and the
producer waits for credits. A delta is encoded before its transition is applied, so a
transition that could not be sent never changes the primary. A flow
`RETIRE` drops leaves a tombstone, so a late segment is dropped silently
instead of reset.

The core owns the state it checkpoints: a host feeds it segments and
records. It does not move keys between vaults or carry QUIC; the
`CUSTODY_ATTEST` / `CUSTODY_WRAP` / `CUSTODY_UNWRAP` operations (17–19, event
`CUSTODY` 0x88, `tc_custody`, `VAULT_TRANSFER`) are the module's below, over
`tls`'s vault. It reports exactly what it enforces
(`TC_PROVIDER_CAPS`: the TCP and TLS 1.3 codecs, the horizon gate,
import/arm/activate, emission disable, reset suppression) and nothing it
does not; `tc_cap::ALL` refuses a report with an unknown bit. The provider
is large — per flow slot a record, an assembler and the early-segment
buffer, plus a scratch state, a shadow and one encoded record — and a host
holds it in static state.

### `TRANSPORT_CONTINUITY` over `ip` and `tls`

Module: `modules/foundation/transport_continuity` (`TcStack`, in
`stack.rs`). The same surface, answered for a connection a graph's own
`ip` and `tls` hold rather than for state of the provider's own: the two
continuity surfaces relate as halves and whole. An anchor's operations
become per-layer commands on each module's `cont_in` / `cont_out` (wired
`ip.cont_out -> tc.ip_cont`, `tc.ip_ctl -> ip.cont_in`, and the same for
`tls`), and the canonical record is **composed** from the FXTC and CT_TLS
records the primary's modules export at the cut and **decomposed** into the
two the standby's import. No half's state is kept twice: the module holds a
flow's record only while it moves.

The map, field by field, is at the head of `stack.rs`. What it rests on:

- **Identity.** A flow is named by `ip`'s tuple identity (`[local_ip]
  [remote_ip][local_port][remote_port][0;4]`) on both hosts — what survives
  a VIP's connection moving — and `tls`'s by the connection id `ip` reports
  in a primary's `CR_PAIR_PREPARED` (`session_ctrl.rs`).
- **Segment size.** FXTC carries the connection's send MSS (`[mss u16]`
  at byte 18: the least of `ip`'s own MSS for the family and the peer's),
  which is the canonical record's `mss`; the standby's `ip` refuses 0 or
  one above its own and segments at no more than it.
- **Send bytes.** `ip` holds none; `tls` retains the ciphertext it handed
  down, so `send[SND.UNA..SND.NXT)` and the outbound records tiling it come
  from `tls`'s retransmit window.
- **Keys.** The secret set stays sealed by `tls`'s vault under the flow's
  sealing key, bound by AAD to the session, the ownership epoch and the two
  epochs it was sealed at, the record sequences at the seal inside it as
  floors (in the CT_TLS record): a record may resume past them — a
  crash-continuous standby's, moved on by deltas, KeyUpdates included — and
  is refused below them. It travels as the *wrapped continuity object* —
  with the epochs and the checkpoint generation it was sealed at (each export
  is a new one, so a checkpoint taken again is imported under its own) and the
  session identity the record names only by digest (ALPN, SNI, exporter
  context, peer-auth profile, and the peer block: the transport peer, a client
  session's requester tag and the peer identity) — on a custody path of its
  own (`key_out` / `key_in`); the record's `wrapped_digest` and vault
  references name it, and a standby holds the keys exactly when it holds
  that object and its vault the flow's sealing key.
- **Custody.** `CUSTODY_ATTEST` (standby, `[challenge]`) has its `tls`
  attest a fresh recipient key and answers `CUSTODY{EVIDENCE}`;
  `CUSTODY_WRAP` (primary, `[challenge][evidence]`) checks the evidence's
  shape and challenge (`TcCustodyEvidence::check`), asks the authority
  (`auth_req` `0xC4` `[flow][epoch][challenge][evidence]`, verdict `0xC5`
  `[flow][sha256(evidence)][verdict]`) and only on its verdict has `tls`'s
  vault verify the signature and wrap the flow's key to the recipient,
  answering `CUSTODY{WRAPPED}`; `CUSTODY_UNWRAP` (standby, once the wrapped
  object names the session) has `tls`'s vault unwrap it, kept for the flow
  until its shadow has imported with it. Whether the signer is the host the
  transfer was decided for is the authority's question — Fluxor carries no
  authority's code, as with the token verifier. Refusals are by name
  (`tc_custody::why`; `UNAUTHORIZED` with the authority's code).
- **Authority.** ACTIVATE's fail-closed checks are the core's; the token
  this module rebuilds for its own anchor goes to whatever authority the
  graph wires (`auth_req` / `auth_rsp`), and only its verdict activates.
  Unwired, nothing activates.
- **Every composition is decomposed again** and must give back what the
  modules exported; a state that would not is refused, by name
  (`tcs_why`), never moved approximately.

In: both roles' PAIR_PREPARE; the planned cut — QUIESCE, a checkpoint taken
once quiescent, CUT_EXPORT re-exporting both halves and holding only if
nothing moved; the standby's whole import (chunks, publish, ordered deltas
into the shadow, CUT_IMPORT, EMISSION_ARM importing both halves into silent
per-layer shadows); ACTIVATE (`ip` first, then `tls` bound to the
connection `ip` names; if `tls` refuses or does not answer after `ip` took
the connection, `ip` resets it with an ABORT at the new epoch and `tls`
lets go of its shadow, so no connection runs on unserved and the flow is no
longer armed); EMISSION_DISABLE, as the per-layer RETIRE of both
halves — `ip` holds nothing it could emit for the flow after it, and the
STATUS value is the custody generation of the cutoff; RETIRE; ABORT; and
`TOMBSTONE`, which is `ip`'s `CMD_SC_TOMBSTONE` (§A moved flow is never
reset, above).

Crash continuity: a `CrashContinuous` primary pairs both halves strict. Its
checkpoint is taken quiesced, then each half is told its checkpoint is held
— which turns its mirror on and ends its quiesce — and from then on each
per-layer delta becomes deltas on the primary's stream: `tls`'s
RECV_BYTES the `RxSegment` of the bytes it appended to the partial record, its
RECORD_IN (its plaintext opened) an `RxRecord`, its consumption a
`DeliveryAck`, its RECORD_OUT a `TxRecord`, its KEY_UPDATE a `KeyUpdate`
naming the next secret by reference into the wrapped object (none is sent;
the standby's `tls` derives it at import, and a write rotation stays `tls`'s
barrier until the standby holds it); `ip`'s ACKED a `PeerAck` and its
TIMERS a `Timers`, while `ip`'s RECV and SEND carry no bytes and wait on the
receive and emission horizons. Each delta is applied to the flow's record
and journaled in the horizon gate (`MdGate`, 32 deep), and a half's delta is
acknowledged to that half only when the gate covers it — so the ACK `ip`
shows, the segment it sends, the delivery `tls` makes and the record it
writes each wait for the standby's `DELTA_ACK` (answered `HORIZON`). The
standby applies the stream into its shadow and, after a crash, arms both
halves from it alone, its `ip` counting the whole send buffer sent so its RTO
resends what the peer never acknowledged. A transition the stream cannot
carry (KeyUpdates past what `tls` derives forward, plaintext `tls` did not
carry, a per-layer delta that contradicts the record, a gap, a half ending
its own pairing) ends the pairing — both halves ABORTed, an unsolicited
STATUS of op `ABORT` with reason `0x80 | tcs_lost` — and the connection runs
on unprotected.

A full table is not such a transition: it holds. Every fixed table or
buffer of the record a delta fills is one the halves keep their own within —
the canonical record's bounds (`TS_TXREC_MAX` 32 outbound records,
`TS_SEND_MAX`, `TS_RECV_MAX`, `TS_OOO_MAX` × `TS_OOO_SEG`, `TS_DELIV_BYTES`,
in `transport_continuity_record`), which `tls` and `ip` assert their own
buffers within:

- `tls` holds its next outbound record while `TS_TXREC_MAX` records
  stand written-or-held and not wholly acknowledged by the peer's transport
  (its retransmit window since SND.UNA, and its horizon hold), the clear side
  waiting behind it; `ip`'s acknowledgement, sliding the window, releases it.
  A producer of many small records — MQTT acknowledgements pipelined faster
  than the peer acknowledges them — waits there instead of losing the pair.
  A peer that acknowledges nothing for `CONT_HORIZON_MS` while the ceiling
  holds has the pair abandoned (`[tls] continuity record ceiling held with
  no acknowledgement; mirror abandoned`, metric `txrec_cap_abandoned`), as
  the redelivery caps are.
- `tls` opens the next inbound record only once the consumption before it is
  mirrored, with `CURSORS` or without it (without it a delivery is
  consumed when handed up), so the standby holds no more deliveries than the
  caps.
- The provider takes a half's next frame only while the gate has credits
  for what one frame becomes (`TCS_FRAME_DELTAS`, 2), the half's queue of
  deltas awaiting their horizon has room (`TCS_PEND`) and the anchor's event
  queue has room for them (`TCS_FRAME_EVT`); a `tls` record out only while
  the record's outbound table and send buffer have room — `ip`'s
  acknowledgement, arriving on the other port, frees it. A frame not taken
  stays on its port (`TcStack::layer_room`, counted `layer_holds`), and the
  half's own horizons and budgets carry the wait to the connection. The full
  journal, half queue and event queue keep their name (`tcs_lost::FULL`)
  only as a defensive invariant.
- `ip` offers a peer acknowledgement or a timer change its `cont_out`
  refused again each step (both cumulative), so the record never stays
  behind what the peer acknowledged.
- `tls` measures its `cont_out` ring at `module_new` and refuses a strict
  PAIR_PREPARE (`STATUS_NO_CAPACITY`, logged) when it holds less than a
  strict mirror may leave on it (`CONT_OUT_NEED`: `CONT_OUT_BUDGET`, one
  `CMD_SEND`'s held records and an owed KeyUpdate answer — within the 64 KiB
  the manifest asks for).

A bound reached anyway is named: `tcs_lost::BOUNDS` (reason `0x86`), its
STATUS value the delta's kind and the record's tables as they stood
(`tcs_bounds_detail`), not a divergence. Proven across two runtimes: 120
tiny records pipelined with the client's acknowledgements dropped hold the
primary at 32, the pair kept; a crash there, and the standby answers every
request byte-exactly.

Deliveries the standby owes its worker: a record's unconsumed deliveries
— handed to the primary's worker, never acknowledged by it (`CURSORS`)
— cross in the CT_TLS record (`[deliv_count:1][deliv_len:4]` after the
sealed length, `deliv_count × [read_epoch:4][read_seq:8][len:2][sealed]`
(each delivery sealed under the flow's key and bound to its record) before
the sealed set,
`delivered_in` the consumed cursor), up to four whole records' plaintext
(`TCS_REDELIVER_MAX`, eight entries at most); the standby's `tls` hands them
to its own worker, in order and before anything it opens itself, each
counted delivered as it goes. A primary's own export carries none (`tls`
keeps no plaintext it handed up), so what moves them is a mirror: a
crash-continuous standby's record, or a `tls` standby's own shadow, which
keeps each strict delivery from its RECORD_IN until DELTA_TLS_DELIVERED says
it was consumed (more than a record holds is refused `STATUS_NO_CAPACITY`,
ending the pair; a primary whose consumer acknowledges never sends more). More than `tls` hands again, or deliveries not following
the consumed cursor, are refused by name.

What a moved session's worker is told: what a session this host opened
would have told it. CT_TLS carries, after the peer-auth profile, the peer
block — the transport peer as `ip`'s MSG_PEER reported it
(`[family][addr:16][port:2]`, all zero when none was), a client session's
requester tag (`[tag:2]`, zero for an accepted one; not the dial's id, which
is the consumer's that dialled) and the peer identity
its `peer_identity` record carries (`[result][credential][flags:4]
[not_before:8][not_after:8][fp_len][fp:32][principal_len][principal:128]`,
zero-padded, held at import to the shapes a handshake produces). An
activated session emits the `peer_identity` record, then its held
MSG_ACCEPTED or MSG_CONNECTED (a client's on the carried requester tag,
`dial_id` 0),
then MSG_PEER, before any data. A standby whose peer-auth profile is not the
record's refuses it at commit (`STATUS_UNSUPPORTED`).

The answer to a KeyUpdate a crashed primary still owed: when the peer asks
for an update (`update_requested`), `tls`'s read rotation is mirrored with a
trailing `[owed:1]`, the inbound `KeyUpdate` delta carries it as
`[requested]`, the record holds `key_update_owed` until our own write
rotation, and CT_TLS carries it
as `key_update` bit 1. A `tls` activated from such a record sends its own
KeyUpdate before anything else (its clear side frozen until it has gone).

A half-closed connection: the peer's close_notify and its FIN (`ip`'s
MSG_CLOSED `CLOSED_PEER_FIN`) end the peer's direction only (§TLS): the
consumer may still write, with `tls`'s `half_close` until it closes. Such a
session moves: `ip` exports CLOSE_WAIT (its
FIN one sequence number past what it delivered), CT_TLS carries the peer's
close_notify and FIN (`close_notify` bits 1 and 2), the record is
`CloseWait` with `fin_rcvd` and `close_notify_rcvd`, and a standby's `tls`
tells its own consumer, after the accept, that the peer is done. Under crash
continuity the peer's close_notify is an `RxRecord` and a `CloseNotify`, and
`ip`'s FIN a `Fin` the bridge defers until the record holds every byte
before it (`ip` reports the FIN before `tls` has those bytes); the ACK `ip`
shows for the FIN waits on the horizon past it. The `conn_sink` fixture
plays each of these services: `linger_ms` / `farewell` keep a half-closed
connection open and write to it before closing, `close_after` closes our
side once it has echoed that much, `echo_after` holds what it receives
unconsumed until that much has come (deliveries a standby owes),
`abort_after` resets the connection once it has echoed that much (an
abortive close), and `dial` makes it the client of a session it opens
(`tls` in client mode).

Our own close moves too. With continuity wired, a consumer's close keeps
the `tls` session `Closing`: its close_notify sealed through the ordinary
path (held under a strict horizon like any record, retained in the window),
mirrored (`DELTA_TLS_CLOSE_SENT` 0x82), and `CMD_CLOSE` to `ip` only after
every record before it, so the FIN follows them. CT_TLS `close_notify` bit 0
is our close_notify, bit 3 the transport close forwarded; FXTC carries
FIN-WAIT-1/2, CLOSING and LAST-ACK; the record is `FinWait1`, `FinWait2`,
`Closing` or `LastAck` with `close_notify_sent` and `fin_queued` while our
FIN is unacknowledged. Under crash continuity `ip`'s FIN-bearing SEND is a
`Fin` out and waits on the horizon past it. A standby activates such a
session closing — its consumer never told, its alert resent from the window
if `ip` asks, the transport close forwarded if the primary had not — and it
ends at `ip`'s MSG_CLOSED; a session that moves with its close_notify and
FIN in flight reaches the client whole, followed by a clean close from the
standby. TIME-WAIT moves too (FXTC state 7, the record's `TimeWait`): a
standby that takes it over answers the peer's retransmitted FIN and ends the
quiet period at what remained of it. A KeyUpdate that does not name the
object the standby holds is refused `DERIVE`. Quiescent means drained — nothing stashed below `ip`'s
send window, nothing held in `tls` — not nothing in flight: `tls`'s
retransmit window, anchored by `ip`'s `MSG_RETX_ACK` (above), holds exactly
`[SND.UNA, SND.NXT)`, so the cut carries the bytes in flight and the standby
resends them from the window it imports. Sessions move in ESTABLISHED,
CLOSE-WAIT, our own closing states and TIME-WAIT, over IPv4 and IPv6,
whichever end opened them.

A record crosses whole: an `RxRecord` delta is one record — it consumes
receive bytes and advances the read sequence by one — and carries its
plaintext as one delivery of up to `TS_DELIV_BYTES`, and a `TxRecord` one
whole record out. `tls`'s strict RECORD_IN carries a record's whole
plaintext where a whole record is received (aarch64; 512 bytes on the small
targets, where a longer record is not carried and the bridge ends the
pair).

Under a strict horizon `tls` holds every record it seals, in order: one
sealed while the retransmit window is full joins the hold behind the
records sealed before it rather than going ahead of them, and each held
record's RECORD_OUT names its own write sequence. A strict mirror stops
reading `cipher_in` while the deltas it has written and the standby has not
acknowledged, plus one more at its largest, could overrun `cont_out` — a
RECORD_IN carries the partial record left behind it and the record's sealed
plaintext, up to a whole protected record of each — since a delta the
channel refuses ends the pair. An inbound segment's RECV_BYTES carries only
the bytes it appended, at their offset in the partial record.

A client session — one this host opened — is the record with
`TS_FLAG_CLIENT` set, composed with `client_*` this host's end and
`service_*` the server's, and decomposed back into `ip`'s
local end and `tls`'s client role, which activates telling its consumer
MSG_CONNECTED (naming no dial: the standby's consumer did not dial it).

IPv6 sessions move: `ip` exports an IPv6 connection as an FXTC record of
its IPv6 layout (the IPv4 record with both IPv4 address fields zero and the
two IPv6 addresses after the reorder slots), the record is `family` 6 with
the connection's own addresses, and the standby's `ip` imports it under its
own stand-ins, the peer's neighbour solicited at first send. The flow is
named `tc_flow_id_v6` (`0xF6` then the first fifteen bytes of a SHA-256 of
the tuple: the tuple does not fit sixteen bytes), which `ip` and the
contract compute alike, so the retired host's `ip` suppresses its reset for
the moved flow by the same name.

A connection `ip` retains for (§Send retention) carries its
unacknowledged bytes in the FXTC record, after the IPv6 addresses:
`[send_len u32][bytes from SND.UNA]`, at most one default send block on the
RPs (1460 B on RP2040, 2920 B on RP2350) and 16 KiB on aarch64 (a cut with
more in flight is `NOT_READY`). Send deltas carry each segment's bytes, and the standby's
`ip` imports them into a block of its own pool, so after a takeover it
retransmits them byte for byte from `SND.UNA`. A tls-paired flow — the
one the anchor surface moves — carries an empty send section, since `tls`
holds those bytes; the provider refuses a non-empty one there. The layout
label (`TCP_CODEC_LAYOUT`, `...:timers:send`) is what PAIR_PREPARE binds,
so a standby built with another layout refuses to pair.

### QUIC under the anchor surface (`quic_continuity`)

Contract: `transport_continuity.rs`, its QUIC section. Module:
`modules/foundation/quic_continuity` (`qcs.rs`), for `TcTransport::Quic`
pairings, wired `quic.cont_out -> quic_cont`, `quic_ctl -> quic.cont_in`.
The canonical record is `TCQ1`: the anchor's view (both connection IDs, the
peer's path and family, the packet-number high-water, the largest received)
followed by `quic`'s own CT_QUIC record (magic `QKRC`) whole; a standby
refuses a header that disagrees with the record it carries.

Each crash-continuous transition is `MdKind::QuicDelta`, `quic`'s own
per-layer delta carried whole and numbered as `quic` numbers it. One that
cannot go out as exactly the next ends the pairing (an unsolicited STATUS of
op `ABORT`, reason `0x80 | qcs_lost`), since the anchor's DELTA_ACK of a
sequence is `quic`'s of that delta — so `quic`'s strict horizons (a packet
withheld until the standby holds it, an acknowledgement not shown before)
wait on the anchor's DELTA_ACK, and a crash standby arms from the stream
alone. ACTIVATE is refused unarmed, with no fence, or at an epoch not
strictly higher, and goes to `quic` only on the authority's verdict on the
per-flow token rebuilt for this provider's anchor. The activated `quic`
validates the client's path before trusting it (RFC 9000 §8.2: a
PATH_CHALLENGE, and at most three times what the path sent until it
answers; a validation that never completes ends the connection). The
checkpoint carries the connection's negotiated idle timeout and what was
left of its timer: the activated connection ends at that remainder unless
the client is heard first, and from then on runs the negotiated timeout —
never the standby's own `idle_timeout_ms`, which the client never saw.

The record carries stream bytes in order only. A connection that is not
paired keeps bytes that arrive past a gap and acknowledges them; from
PAIR_PREPARE on it takes no more of those, and leaves them for the client to
send again. What it held by then has to settle first. So QUIESCE_BEGIN does
not stop `quic` at once: the application's writes wait and no new stream
bytes are taken, but packets are read and answered until every gap below an
acknowledged byte has filled, a path the client moved to is proven, what the
application wrote has been sent and what has arrived is delivered. Then
inbound packets are dropped unread. The reply's `drained` is 0 until that
has happened, and QUIESCE_STATUS is how the coordinator learns that it has.
Bytes sent and not acknowledged are not waited for: the record carries them
and the successor sends them again. A CUT_EXPORT to `quic`, which the
anchor's CHECKPOINT_BEGIN becomes, that meets a gap, an unproven path or more
stream bytes than a record holds (`CHECKPOINT_STREAM_BYTES`) is answered
NOT_READY: nothing is given up by it, and it is asked again. A client that
never fills its gap holds the move back for as long as its connection lasts;
ABORT gives the move up and the connection serves on.

The flow is `tc_flow_id_quic` of the server's connection ID, by which `quic`
binds an established connection at PAIR_PREPARE. The packet-number rule is
`quic`'s: a takeover resumes above every number the primary could have used
(its reservation's high-water, raised by every send delta). `quic` refuses
crash continuity on a connection whose packet numbers only it grants
itself, so the durable grant comes first: `RESERVATION_GRANT` (op 20,
`session_ctrl.rs`'s grant record) under the null handle on `tc_ctl`, or from
the authority on `auth_rsp` (`[0x14][len][grant]`, the grant naming its
flow), its block above everything the connection granted itself; the
connection is bound by its connection ID if no pairing has bound it yet.

With `cid_route_key` / `cid_route` every connection ID `quic` issues is a
19-byte routable ID (`modules/foundation/quic/cid_route.rs`): a six-byte routing token
enciphered under the route key by a synthetic-IV construction over AES-128,
with a 64-bit tag and a fresh four-byte nonce. The keystream derives from
the tag, so a repeated nonce reveals only that two IDs share it, and any
ingress holding the key maps a packet to its anchor without a lookup — a
hint the anchor re-checks, never an authorization. `quic` holds peers
sixteen bytes wide (IPv4-mapped for IPv4) and runs over IPv6 on `ip`'s
datagram surface.

The QUIC continuity key is per flow, as `tls`'s is: `quic` derives it in its
vault from the `quic-continuity-master` KDF master under the label
`quic/continuity` and the flow, and it moves vault to vault by custody
(`CUSTODY_ATTEST` / `CUSTODY_WRAP` / `CUSTODY_UNWRAP`, ops 17–19, the
`quic-custody` signer attesting the destination's composition and the
challenge, the key wrapped to that destination only and opened on the
authority's verdict, `0xC4` / `0xC5` as for `transport_continuity`). No
master need be shared between hosts: each host's vault can make its own,
and the authority enrols each host's custody identity by its public half
(`fluxor vault identity` opens or makes it in the vault's record image and
prints its public half) before it accepts evidence that identity
signed.

The destination-bound key wrap is one pure core in the key vault
(`modules/foundation/key_vault/`): its `KEY_WRAP` and `KEY_UNWRAP` seal and
open the `FXKW`
object with it (an HKDF-SHA256 KEK salted with the destination's
composition digest over the ECDH secret, ChaCha20-Poly1305 under it with
that digest as the associated data), so a peer or a harness holding the
same inputs computes the same bytes rather than a model of them.

### Between hosts: the remote channel

A standby is on another host, so everything a pair exchanges — chunks,
deltas and their acknowledgements, the cut, the wrapped continuity object,
custody evidence and the wrapped key — crosses between runtimes. Fluxor's
carrier for module-to-module frames between runtimes is `remote_channel`
(`modules/foundation/remote_channel`, `mesh.md`): local channels carried
record for record over authenticated transport sessions (a listener serves
up to `sessions` peers at once, one session each, named by the key
fingerprint its transport verified). With `resume`
it is also ordered and reliable across sessions:

- every record on every channel but the lossy ones is numbered from 1 within
  the sender's incarnation (16 random bytes drawn at construction) and kept
  in a bounded retained window (`window`) until the receiver acknowledges it
  (`ACK`); a
  full window stops reading the channel's input, so back pressure reaches
  the producer;
- a session that ends takes nothing with it: the next one's `HELLO` says,
  per channel, the next record each end expects of the other's stream and
  whose stream it holds, and each end releases what the other has and sends
  the rest again from there — each record delivered once and in order across
  any number of reconnects;
- inside a session a numbered record must be exactly the next one expected:
  one the receiver already has is refused as a replay, one past it as a gap,
  and an acknowledgement of a record never sent, or behind one released,
  ends the session (`refuse::SEQUENCE`);
- a peer that names another incarnation than the one held has restarted and
  lost its streams: its streams start afresh, and what is retained for it is
  renumbered and sent again (at least once across a peer's restart);
- an idle session sends an acknowledgement every `keepalive_ms`, and one that
  hears nothing for three of those is ended and resumed by the next, so a
  link that died without a close on this end (a reset that reached only the
  other) cannot hold the one session for ever (a session without `resume`
  sends a `PING` on the same clock and is given up the same way).

The transport authenticates: mutual `tls` (`peer_auth: ca_uri`) whose
identity is a P-256 key born in the host's vault (`identity_label`) and
certified at runtime (`identity_req` / `identity_cert`) under a URI naming
the host, from the enrolment authority the graph trusts; each end verifies
the other names the one peer it expects (`verify_uri`), and `remote_channel`
(`require_peer`) uses no session its transport did not bind. A host with
another authority's certificate (`unknown-ca`), or with this authority's
for another host (`name-mismatch`), gets no session. Where the trust the
transport verifies against admits more hosts than the channel is for,
`remote_channel`'s `peers` names the ones that may hold a session — key
fingerprints or verified URI principals (SPIFFE IDs) — and closes any other
before a byte of its session is used; what it retains for a peer is held
for that peer's fingerprint and never goes to another. On the `mux`
carrier `quic` reports the same record once it has verified a chain — a
server's clients under `verify_peer`, a client's server under `ca_dns` —
so `require_peer` binds there as over `tls`.
`modules/fixtures/frame_split` hands each port of a graph whose frames
arrive multiplexed on one stream (a runtime's stdin) only the frames that
are its own.

An anchor provider on each host runs over a resumed channel between two
runtimes, with `transport_continuity` over this section's `ip` and `tls`
beneath each anchor: the planned move, the crash takeover and the custody
transfer all cross it, and under crash continuity a mirror link severed
while the client writes holds the records at the receive horizon through
the outage and the reconnect and leaves the pair intact.

Resume on the `mux` carrier: each channel is a stream of the QUIC session,
and every stream's `HELLO` carries the same resume trailer, fixed when the
session attached — applied once per stream, it is applied once, before any
record of the session goes — so a QUIC session that ends takes its streams
and what was on them with it and the next resumes each channel exactly as
on `net`. What a stream delivers proves the link to the keepalive as a
`net` segment does. A resumed session needs a new QUIC connection, which
`quic`'s client dials with `redial_ms` once its connection is gone; and the
connection must end when its peer is gone: `quic` restarts the idle timer
on every authenticated packet it receives, 1-RTT or long header, but on a
send only for the first ack-eliciting packet since one was received (RFC
9000 §10.1, so a PTO probe each interval does not keep a dead connection
alive); it advertises `idle_timeout_ms` (default 30 s; 0 none) and keeps
the smaller of it and the peer's (a zero one being none), raised at each
check to at least three times the current PTO (RFC 9000 §10.1, so a peer
advertising 1 ms does not end the connection before a probe could be
answered), and drops a write for a connection that has ended rather than
holding every command behind it. The probe timeout counts the peer's
`max_ack_delay` (25 ms when it sends none; 2^14 or more fails the
handshake) in the application-data space only (RFC 9002 §6.2.1). `quic`
advertises 25 ms, the step that receives a packet sending its
acknowledgement, or `CONT_MAX_ACK_DELAY_MS` (2025 ms) when its continuity
channel is wired, since a crash-continuous pairing withholds an
acknowledgement until the standby holds the packet, for at most
`CONT_HORIZON_MS`. Each acknowledgement reports how long its largest
packet waited, the hold included, at the default `ack_delay_exponent` of
3; the delay a peer reports, scaled by its exponent, comes off the RTT
sample in the application-data space as RFC 9002 §5.3 sets out — clamped
to its `max_ack_delay` once the handshake is confirmed, and only while the
sample stays at or above `min_rtt`. An ACK-only packet owes
no acknowledgement of its own (RFC 9000 §13.2.1), so two `quic`s never
answer each other's acknowledgements back and forth.

Resume covers the reliable channels. Beside an exchange endpoint it leaves
the endpoint's own two alone (a session's end ends its exchanges, and their
requester issues them again), and a channel marked `:lossy` is never resumed:
its records are sent once, in a datagram where the `mux` session's
`max_datagram` allows and in order on the stream otherwise, and are numbered
afresh in each session (`mesh.md`, Transport). A peer that restarted
is not replay-checked (its streams are renumbered, so a record it had
received but not acknowledged is delivered again). A QUIC connection moves
under `TRANSPORT_CONTINUITY` through `quic_continuity` (above).
