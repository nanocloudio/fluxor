# ip Module

The node's IPv4/IPv6 network stack over an Ethernet frame driver: ARP, DHCP,
ICMP, TCP and UDP, served to consumers over `net_proto` and to workloads over
their lanes. Two variants: `full` (the default) and `small_table`, whose
connection table holds four slots (or the profile's, where that is smaller)
for a graph whose traffic is a few datagrams.

## Files

- `manifest.toml`
- `mod.rs`
- `arp.rs`
- `dhcp.rs`
- `eth.rs`
- `icmp.rs`
- `ipv4.rs`
- `ipv6.rs` — IPv6 wire primitives: the fixed header, the RFC 8200
  checksum, address text, the address classes the receive path refuses
- `v6t.rs` — TCP and UDP over IPv6: local IPv6 addresses held as stand-in
  slots, peers and their neighbour state, the stateless header translation
- `tcp.rs`
- `udp.rs`
- `route.rs` — the `net.route` tables read with TAKE (segments, peer routes,
  held addresses), each entry's state reported with REPORT
- `flows.rs` — the datagram flow table (egress liveness, verdicts, service pins)
- `policy.rs` — packet policy enforced from `net.policy` tables
- `service.rs` — service translation (`net.policy` DNAT, `scope = local`)
- `held.rs` — held addresses realized from `net.route` HOLD
- `conn_arena.rs`, `index.rs`, `continuity.rs` — the connection table, the
  hashed indexes, transport continuity
- `send_pool.rs` — the send buffers: one pool of blocks, each what one
  connection has sent and the peer not yet acknowledged

## Interface

| Port | Direction | Content type | |
|---|---|---|---|
| `frames_rx` | input | `EthernetFrame` | required |
| `frames_tx` | output | `EthernetFrame` | required |
| `net_out` | output | `NetProto` | each lane's events |
| `net_in` | input | `NetProto` | each lane's commands |
| `addr_ctl` | input | `NetProto` |  |
| `addr_evt` | output | `NetProto` |  |
| `packet_in` | input | `NetProto` |  |
| `packet_out` | output | `NetProto` |  |
| `packet_fwd` | output | `NetProto` |  |
| `cont_in` | input | `OctetStream` |  |
| `cont_out` | output | `OctetStream` |  |
| `auth_rsp` | input | `OctetStream` |  |
| `auth_req` | output | `OctetStream` |  |

Builds for: `rp2040`, `rp2350`, `bcm2712`, `process`, `uefi`. [manifest.toml](manifest.toml) is the declaration.

Every consumer reaches `ip` over a lane of its own (`[lanes]`), a module of
the node's graph under the node owner and a workload's under its own:
`net_in` / `net_out` describe each lane's commands and events, and the
composer wires every edge to them as a lane, never a port — one per edge
into `net_in`, one shared by the edges marked `edge_class: merge` — adding
the node graph's lanes to `lanes`. The optional ports — `addr_ctl` /
`addr_evt`, the pre-transport decision seam and the continuity pair — and
the contracts it declares (`workload`, `net_route`, `net_policy`) are
described in `manifest.toml`.

## Parameters

- `use_dhcp` — run the DHCP client (default 1). Its timers are the wall
  clock's (`TIMER::MILLIS`), never the step rate: a DISCOVER or REQUEST is
  sent again 4 s after it went, each wait doubled up to 64 s and randomised
  by ±1 s (RFC 2131 §4.1); a DISCOVER is retransmitted until an OFFER
  comes, a REQUEST four times before the client starts over; a lease is
  renewed from half its seconds (T1), the REQUEST sent again by halves of
  the time left to seven eighths (T2) and then to its end, at least a
  minute apart, and given up at its end or on a NAK.
- `expected_dhcp_server` — accept replies only from this server (0 = any).
- `trace_sample_permille` — ingress head-sampling rate (default 1000).
- `tcp_idle_s` — close an established connection silent this many seconds
  (default 0: never). Silence is counted from the last payload byte moved;
  acknowledgements and probes are not activity.
- `tcp_retries` (8) — retransmissions of a segment or a FIN, zero-window
  probes or keepalive probes the peer may leave unanswered before the
  connection is given up: reset, and the consumer told `TIMED_OUT` and then
  `CLOSED`. On the doubling RTO schedule (1, 2, 4 … 60 s) the default is
  about four minutes.
- `tcp_fin_wait_s` (60) — how long FIN-WAIT-2 waits for the peer's FIN once
  ours is acknowledged; at its end the connection is reset and its slot
  freed, so a peer that never closes its half cannot hold the slot.
- `tcp_keepalive_s` (60 / 0) — seconds of silence on an established
  connection before a keepalive probe asks whether the peer is still there;
  probes repeat every RTO, without backoff, and count against `tcp_retries`.
  0 sends none, the MCU-class default: there the idle close and the
  consumer's own lifetime bound the table.
- `tcp_send_buf` (65536 / 2920 bytes) — the send block a connection holds
  (see Retransmission): what this module keeps in flight for a consumer
  that keeps no copy, and behind it what any consumer's closed window will
  not yet take; 0 holds nothing, allowed only when every consumer of
  `net_out` is `datagram_only`.
- `tcp_send_pool` — the bytes of all the send blocks, as many `tcp_send_buf`
  blocks as it holds (at most 128 on aarch64, 2 on an MCU-class target).
  Derived by the composer from the graph when unset: 0 where no consumer of
  `net_out` opens a stream (`datagram_only`) and `lanes` is 0; one block
  where every stream consumer retains its own copy (`retains_send`) and
  `lanes` is 0; else the default pool's blocks of `tcp_send_buf`. On an
  MCU-class target the heap grows by it (`heap_per_param`); a pool below one
  block or past the table refuses the instance.
- `dhcp_compat` — admit BOOTP replies and an ACK with no preceding OFFER
  (default 0 = strict). Both accept an address assignment the client cannot
  correlate to a selection it made.
- `static_ip`, `static_netmask`, `static_gateway` — the address to adopt
  when `use_dhcp=0`.
- `resolver` — the DNS server the node's own named dials are resolved at
  (default 0 = the server the DHCP lease supplied). A static-IP deployment
  that dials names sets it. A workload's dials use the name service its
  CREATE carried (`workload::resolver`), read with `NET_RESOLVER`.

Declared capacities — each sizes a table in the module heap at construction;
a graph declaring more than the default heap holds gives the instance
`heap.arena_bytes`, and construction otherwise refuses, naming the table.
Defaults are aarch64's, with the MCU-class figure after the slash:

- `lanes` (16 / 0) — workload lanes, to which the composer adds the node
  graph's, read by the kernel as the module is instantiated; on an
  MCU-class target each takes `LANE_HEAP_BYTES` (1972 B) of heap;
  `lane_endpoints` (16) — datagram endpoints per lane; `lane_pairs` (16) —
  same-node stream halves per lane; `lane_events` (8) — each lane's own
  event queue.
- `max_peers` (0) — peer nodes (ARP table, its pending set, the IPv6 peer
  table and peer routes); `max_segments`
  (4 / 0), `max_held` (0) — the `net.route` tables realized. Entries the
  node's tables hold past these are reported `refused(table_full)`.
- `max_dg_flows` (1024 / 4), `dg_flow_floor` (16 / 1 per lane),
  `dg_flow_idle_s` (30) — the datagram flow table, and how long a flow
  nobody answered lives idle (an answered one lives at least 120 s);
  construction requires `max_dg_flows >= (lanes + 1) x dg_flow_floor`.
- `dns_cache` (8 / 2), `dns_pending` (4 / 2) — resolver entries per owner.
- `policy_tables` (comma-separated names), `policy_bytes` (8192 / 1024) —
  the `net.policy` tables this instance enforces and translates.

Decision seam ([protocol_surfaces.md, Pre-transport decision
seam](../../../docs/architecture/protocol_surfaces.md#pre-transport-decision-seam)):

- `packet_decision` (`off` / `pre_transport`), `packet_hold_ms` (50) — the
  seam, and how long a packet waits for its disposition.
- `packet_holds` (default 0) — packets the seam holds at once, one whole
  frame each in this module's heap. Required with the seam on and refused
  with it off; the profile's figure (`MAX_PACKET_HOLD`) is 32 on aarch64, 8
  on wasm, 4 on embedded. At most 256 (the slots a `pkt_id` names), refused
  at construction past it. A
  burst past them is refused and counted (`hold_refused`): declare what a
  director's decision time times the offered rate needs. A packet the
  holds have room for is never refused for the director's ring: held with
  its record owed (`deferred`), described in arrival order as the ring
  drains, and released silently at its deadline if it never could be.
- `packet_mirror_budget` (0) — `MIRROR` and forward-and-copy (`COPY`)
  copies a second.
- `seam_v6` (empty) — up to four IPv6 addresses, comma-separated, whose TCP
  and UDP packets are described as `MSG_PKT_DECIDE6`; the stack answers
  neighbour solicitation and echo for them, and on aarch64 holds each as a
  local address, so `LOCAL` and `MIRROR` deliver its TCP and UDP to the
  transports (on the MCU profiles, which carry no IPv6 transport, such a
  packet is released, counted). Needs the seam on; anything but up to four
  unicast addresses refuses construction.

IPv6 (aarch64; `v6t.rs`):

- `ip6` (empty) — up to four IPv6 addresses, comma-separated, this stack
  terminates TCP and UDP for, armed and host-owned; `ADDR_ADD` with
  `install::FAMILY6` adds more (sixteen in all, `V6T_LOCALS`).
- `gateway6` (empty) — the IPv6 router every IPv6 peer is reached through;
  empty, peers are on-link. Its neighbour mapping is set only by the answer
  to the stack's solicitation, never moved by an unsolicited advertisement.
- Anything but unicast addresses in either, or either set on a build without
  IPv6, refuses construction. IPv6 is served whether or not the IPv4 stack
  has an address.
- `arm_authority` (`off` / `required`) — every arm of a secondary address
  waits for the VIP authority's verdict on its emission token (`auth_req` /
  `auth_rsp`, `crates/fluxor-abi/src/contracts/net/identity.rs`); installs are disarmed whatever
  they ask.

## Connecting by name

A consumer opens a stream with `CMD_CONNECT_TO` (`net_proto`, 0x13), whose
target carries an address family: `AF_INET` dials the literal at once,
`AF_INET6` dials from an IPv6 address of the dialler's own — a workload's
own, or for the node its first armed one no workload owns (`UNREACHABLE`
with none, or with the peer table full of live peers) — and `AF_NAME` is
resolved here before the SYN goes out. A dial asking for a sideband the
surface does not define (`flags` outside `TRACE | CURSORS`) is refused
`INVALID`.

Every dial is answered once, `MSG_CONNECTED` or a `MSG_ERROR`, each echoing
the dial's requester tag and id. The answer is kept until the lane's events
channel takes it, ahead of anything else of that connection, and comes within
the contract's `CONNECT_GIVE_UP_MS` (15 s) of the command: a lookup and the
handshake after it share that time, and a dial still unanswered at its end
fails `TIMED_OUT`. A `CMD_CLOSE` cannot end a dial, whose connection has no id
the consumer knows yet.

The stub resolver is this module's: it owns the datagram path and the DHCP
lease's DNS server, so resolution needs no sibling module and no contract of
its own. One A query per name goes from an ephemeral port the resolver
allocates on first use and holds for the module's lifetime (reserved against
every later allocation), to `resolver` when set and otherwise to the lease's
server; replies are demuxed by that port ahead of the datagram endpoints, as
DHCP's are, and only from port 53 of that server. Two dials of one name in
flight share one query. A query unanswered after 3 s is sent once more with a
fresh CSPRNG-drawn id; a second silence, a negative answer (NXDOMAIN, an
error code, NOERROR with no A record), or no resolver to ask fails the dial
`NOT_FOUND`. `RETRY` means every pending slot is taken,
or the CSPRNG had no id to give.

Answers are cached by TTL per owner — the node and each workload lane hold
their own `dns_cache` entries and `dns_pending` queries, so no owner joins
another's query or reads its answer — and a repeated dial pays no round
trip. Other TTLs are held for 1..3600 s; a zero TTL is for the lookup in
progress only — its dials, and at most one more use (the retransmit of the
named datagram that asked) within the 3 s query timeout. Names are held
lowercased, whole up to the protocol's 253 bytes. A workload's queries go to
its own name service (translated when it is a service address, the backend
pinned for the lookup), from its own address when the server is inside its
cluster, under its search list; an answer is claimed only from the server
the query was pinned to, at the address it left from. The
`dns` module is a server; it does not resolve for siblings, and the wire
codec the two share is `crates/fluxor-abi/src/contracts/net/dns_wire.rs`.

`CMD_DG_SEND_TO` takes the same `AF_NAME`: a cached name sends at once; a
name not in hand starts the lookup and the datagram is dropped without a
report, because a datagram sender retransmits and the next send finds the
answer. An address family other than `AF_INET` / `AF_NAME` is refused
`WRONG_MODE`.

## Workload reachability

On bare metal this module is the node's network stack for its workloads,
and realizes what the node agent writes to the kernel:

- **`net.route` tables**, read with `TAKE` whenever their generation moves
  and reported entry by entry with `REPORT` (`route.rs`). A workload's
  address sources its traffic to its segment and the segment's cluster
  prefixes; anything else leaves from the node's address (a datagram from
  the endpoint's egress port, its replies admitted only on a live flow).
  Peer routes are realized when the peer is on the primary's link (direct
  carriage) and the route does not overlap that link: a route whose prefix
  covers the primary's connected prefix, or lies inside it, is never used
  and reads `refused(conflict)` — checked again when the primary's address
  or netmask changes — so the link and its neighbours are always reached
  directly. Held addresses in `deliver` mode become node addresses
  (`held.rs`). `announce`, forwarding between segments and translated
  egress are not offered here, and the kernel's CAPS say so.
- **Address removal.** An address removed (`ADDR_DEL`, a held address
  withdrawn) or given to another owner takes what was latched to it:
  connections close with nothing on the wire, their consumers told
  (`MSG_CLOSED`, or `UNREACHABLE` for a connect still opening); a listener
  or datagram endpoint moves to another address its owner holds, or closes
  when there is none. Nothing made for one address ever sends from whatever
  later takes its slot.
- **IPv6 neighbours** are solicited from the address the frame waiting on
  them leaves from — a workload's own for its flow, the node's own
  otherwise — and never from another owner's; with no such address armed
  there is no solicitation.
- **`net.policy` tables** named by `policy_tables` (`policy.rs`): this
  module ATTACHes as their one enforcer, declaring `policy_bytes` as the
  most of each it holds (the store refuses a larger REPLACE, `TOO_BIG`), and
  judges each flow's first packet with the shared evaluator — streams at
  connect and at an inbound SYN, datagrams when their flow begins (and per
  packet for an inbound datagram on no flow), echo requests to a workload.
  Traffic the node itself sends or terminates is not judged. A flow keeps
  its verdict for its lifetime, by the contract's flow model
  (`net::policy::flow`): a stream for as long as its connection, a datagram
  flow `dg_flow_idle_s` idle while unanswered and at least the model's
  `DATAGRAM_REPLIED_S` once answered. A table this module cannot hold (one
  stored before it bound, past `policy_bytes`) is enforced closed: every
  flow it judges is refused and its services are withdrawn until a read of
  it fits, and it is reported not applied, so its `ENFORCED` stays clear.
- **Service translation** of `scope = local` DNAT records for the node's own
  traffic (`service.rs`): a dial, a datagram or a resolver query to a
  service address goes to one of its backends. A service for any protocol
  (`proto` 0) or on any port (`vport` 0) is matched as the store admits it —
  no two services on the node overlap — and a backend port of 0 is the port
  dialled. A stream keeps its backend; a datagram flow re-picks when its
  backend leaves the set; a service with no backends refuses
  (`REFUSED`, `MSG_DG_ERROR`). Inbound translation for clients off the
  node is not offered (`DNAT_LOCAL` without `DNAT`).

## On a process host

A process host's runtime ordinarily uses the host's own net provider (host
sockets) and no `ip`. A graph that needs a stack owning its connections — the
transport-continuity surfaces checkpoint them — runs `ip` over the host's
native frame driver instead. Each host's pair is in its docs under
[docs/hosts/](../../../docs/hosts/).

## Transport continuity

`continuity.rs` answers the per-layer surface of `crates/fluxor-abi/src/contracts/net/session_ctrl.rs`
§Transport continuity for TCP (`FXTC`). A primary's `CR_PAIR_PREPARED`
carries the live connection's id after the shadow-slot field, the id `tls`
names the same connection by. A segment for a tuple held as a shadow, or one
`RETIRE` dropped within the last five seconds, is dropped silently rather
than answered with RST: the connection is arriving, or has moved. So is one
for a flow this host never held, once an anchor installs its tombstone
(`CMD_SC_TOMBSTONE`, 0x89 on `cont_in`, `[flow_id:16][epoch:4][ttl_ms:4]`,
held at most 120 s). Under the strict profile the relayed
`CHECKPOINT_COMMITTED` that turns the mirror live also ends a quiesce and
reopens the window. The record carries the bytes this module keeps of the
connection (`[send_len u32][bytes]` from `SND.UNA`, at most 1460 / 2920 B on
RP and 16 KiB on aarch64; a cut with more in flight is refused `NOT_READY`
until acknowledgements bring it under), and a send delta carries its
segment's bytes, so a standby retransmits them byte for byte; a standby whose
consumer retains them itself refuses a record that carries any. The
record carries the connection's send MSS (`[mss u16]`, the least of the
exporter's own and the peer's; see Segment size), and a standby refuses 0
or one above its own MSS for the family `STATUS_CORRUPT` and segments at
no more than it. A record lands only on an address the node holds for
itself; one a workload owns is refused `STATUS_UNSUPPORTED`. An `ABORT` at the epoch a flow was activated
under undoes that activation — the connection it made is reset, with an
RST to the peer — while the connection is still the one activated
(`transport_continuity` sends it when the layer above refuses the
session). `transport_continuity` builds `TRANSPORT_CONTINUITY` over this
and `tls`.

## Sidebands

`CMD_BIND` and `CMD_CONNECT_TO` carry `flags`; the grant comes back in
`MSG_BOUND` / `MSG_ACCEPTED` / `MSG_CONNECTED`, and a listener's grant is
every connection it accepts. `TRACE` is granted when asked: the
connection's trace context (`stream_trace` `MSG_TRACE_CTX`) is queued with
its accept and peer report, before any of its data, and is never sent to a
connection that did not ask. `CURSORS` is a record layer's to serve and is
never granted here. `RETX` is granted, never asked for, on the node's own
channel when every consumer of `net_out` declares `retains_send` (the kernel
says so through `channel::FACTS`); a workload lane never has it.

## Retransmission

`ip` retransmits every connection. A connection's send block
(`tcp_send_buf` bytes: 2920 on an MCU-class target, 64 KiB on aarch64)
holds, for one not granted `RETX`, what it sent and the peer has not yet
acknowledged, and behind that, for every connection, what its consumer
handed down and the window has not yet let out. The block comes from one
pool — granted on demand from the elastic region on aarch64, taken from the
module heap at construction on an MCU-class target, as many as
`tcp_send_pool` holds — when a send cannot go whole, or for a connection
this module retains for, when a burst starts, and goes back when everything
in it is acknowledged and sent. What is in flight is the least of the block,
the congestion window and the peer's window. A `CMD_SEND` is read from its
lane only as far as the window and the block take it: the rest stays on the
lane's channel, which reads nothing past it until the connection can take
more, so the consumer's own writes into `net_in` back up — the one time a
connection holds its lane, and bounded by that connection's own give-up
(below). Every other connection on the lane keeps flowing from what it
staged. Three duplicate ACKs (early retransmit with two or three segments
out), the RTO and each partial acknowledgement in recovery send again from
the kept copy, from `SND.UNA`. `tcp_send_buf: 0` or `tcp_send_pool: 0` holds
nothing, and a graph may set either only when every consumer is
`datagram_only` (the composer refuses it otherwise; a stream bind or dial
is refused `EOPNOTSUPP`).

The timers that bound a connection, all on the sweep's 50 ms ticks. They
keep the clock's time whether or not the stack was run. After a stall — two
ticks or more — the ticks that went by are counted on every timer that was
running, and nothing fires until the stack has run for another: what arrived
meanwhile is read, and the consumers are heard, first. A timer started just
before the stall may be late by it, never early. A stack that is late at
every tick is not held back, and fires what is due whenever it runs. The hold
on a freed id (below) counts only the ticks the stack ran: its consumer ran
in no others.

- **Retransmission.** The RTO is RFC 6298's (one-second floor, sixty-second
  ceiling, doubled per expiry); `tcp_retries` expiries in a row with no new
  acknowledgement give the connection up.
- **Zero window.** Staged bytes behind a closed window are probed with one
  byte past the window on the RTO schedule (RFC 9293 §3.8.6.1), so a lost
  window update is found; a window that stays closed through `tcp_retries`
  probes gives the connection up — a peer that will not read is holding a
  block and, past it, a lane.
- **Keepalive.** With `tcp_keepalive_s` set, silence past it with nothing
  in flight sends an empty segment one before `SND.NXT` every RTO; a reply
  clears the count, `tcp_retries` without one give the connection up.
- **Close.** A FIN is retransmitted like data, in FIN-WAIT-1, CLOSING and
  LAST-ACK, and `tcp_retries` of them unanswered give up. FIN-WAIT-2 waits
  `tcp_fin_wait_s` for the peer's FIN. CLOSE-WAIT gives the consumer the
  contract's grace interval (5 s, counted from its last send) to close, and
  then closes for it; acknowledgements, duplicate acknowledgements and the
  RTO are processed there as in ESTABLISHED. Our close ends only our
  sending: data the peer sends after our FIN is delivered as in ESTABLISHED
  (FIN-WAIT-1 and FIN-WAIT-2), and its FIN behind that closes in order.

Giving up resets the connection (RST), tells the consumer `TIMED_OUT` where
it has not closed itself, then `CLOSED`, and frees the slot under the
[id rule](../../../docs/architecture/network.md#when-an-id-may-be-given-again):
the id waits, for 60 s at most, until the lane's events channel has been seen
empty since the `CLOSED` was written, then for the consumer's `CMD_CLOSE` or
the grace interval. A CMD_CLOSE with bytes still staged is honoured in
order: the FIN goes once the last of them has.

A connection granted `RETX` — its consumer (`tls`) keeps the exact bytes it
handed down — gets no buffer here: the consumer is told what the peer
acknowledged (`stream_retx` `MSG_RETX_ACK`, with the stream's first sequence
number, so its window is placed exactly), is asked to resend from a sequence
number on the same triggers (`MSG_RETX_REQUEST`), and answers with
`CMD_RETX_RESEND`, sent again at its own sequence numbers rather than
allocated anew. The RTO is RFC 6298's in milliseconds (one-second floor,
sixty-second ceiling, doubled per expiry). See [network.md, Downstream
messages](../../../docs/architecture/network.md#downstream-messages-provider--consumer).

## Segment size

A SYN or SYN-ACK carries one TCP option, the MSS (kind 2, length 4; RFC
9293 §3.7.1), and the only option read is the peer's MSS on the SYN or
SYN-ACK it sends (one below 64 is taken as 64). This stack's own MSS is
1460 over IPv4 and 1440 over IPv6, the link MTU less the headers. A
connection's segments are no larger than its send MSS: the least of its
own MSS for the family and the peer's — the family's default (536 IPv4,
1220 IPv6) when the peer advertised none.

An active open's SYN advertises its own MSS. A SYN-ACK advertises no more
than the SYN it answers carried (its own when that SYN carried none):
something on the path that lowered the SYN's option — a tunnel ingress
clamping it to what the tunnel carries — sits on the path the peer's
segments take to this end, and reflecting the lowered value is how the
peer learns it even when the SYN-ACK and every later segment leave by
another path. A SYN-ACK sent from a SYN cookie answers a SYN that carried
no option, and advertises its own MSS.

## Supported profile

IPv4 fragments are dropped before L4 (no reassembler), and an IPv6 packet
carrying any extension header (a fragment header among them) is refused;
IPv6 serves TCP, UDP, neighbour discovery and echo only, from no multicast,
loopback or IPv4-mapped source; off-subnet traffic leaves by the longest
matching peer route whose peer is on the link, else by the configured
gateway, and with neither is not sent; ARP mappings are created only by a
correlated ARP reply and IPv6 neighbours only by the advertisement
answering a solicitation (a claim for either probes the address in hand
and keeps it until the probes go unanswered); a packet from one of the
node's own addresses, loopback, multicast, reserved or broadcast space is
dropped before policy, and no dial or datagram goes to one; echo to a
broadcast address is not answered and echo replies are bounded per second;
a DHCP renewal is unicast to the lease's server in the BOUND form; one
transmit frame per datagram, no packet past the 1500-byte link MTU
(`MESSAGE_TOO_LONG` past it). `net.policy` tables name IPv4
addresses: while one judges packets, an IPv6 flow it would judge is dropped.
See the module doc comment and [network.md](../../../docs/architecture/network.md).

Inbound TCP segments pass one admissibility gate before any state branch:
receive-window acceptability over the segment's full sequence extent,
RFC 5961 RST classification, and `SEG.ACK` range validation. Challenge ACKs
are rate-limited by a global and a per-connection bucket so the defence
cannot be used for reflection; the acknowledgement owed to a segment outside
the receive window — an old duplicate, a keepalive, a zero-window probe — is
sent under the connection's own allowance alone, so one connection's flood
silences no other's keepalives; suppressions are counted, not logged. A
segment to a broadcast destination is discarded unanswered. A
reorder slot the receive sequence passes is dropped, or trimmed to what is
still ahead of it.

## Datagram endpoint identity

An `ep_id` is a slot index in the shared connection table, allocated from a
random offset and echoed by the consumer on every `CMD_DG_SEND_TO` /
`CMD_DG_CLOSE`. A command naming a slot that holds no live endpoint is
refused with `BAD_HANDLE` and metered.

The bind identity is `(protocol, local_port, local_slot)` plus the owner
it is made as. A repeated bind of the same identity by the same owner resolves to the
existing endpoint; a bind whose reachability overlaps one already held is
refused with `ADDRESS_IN_USE`. The same port at two workloads' addresses is two
endpoints.

An owner's bind — a TCP listener or a datagram endpoint — serves every
address its owner holds, IPv4 and IPv6 alike, so a dual-stack workload is
reached on both families through one bind; the host wildcard serves only the
addresses no workload owns. What it sends leaves from the owner's own address
of the destination's family, and a family the owner holds no address of is
refused `UNREACHABLE`: a workload's traffic never leaves from the node's or
another workload's address, except IPv4 to a destination outside its cluster
prefixes, which leaves from the node's address and the endpoint's egress port.

`ep_id` is an index, not an authority. Who holds an endpoint is the
kernel's to say: a bind is made as the owner `channel::FACTS` attests for
the channel it arrived on (a workload lane's owner from `NET_LANE_TAKE`), on
that owner's own address, and a send or close is admitted only on an
endpoint its channel's owner holds — `DENIED` otherwise, counted in
`dg_ep_perm`. Liveness is decided first, so a released handle still answers
`BAD_HANDLE`. No datagram or stream record carries an owner; a bind naming
nothing but a port and flags is the only bind there is. Within one channel
the owner is one: the modules sharing the node's `net_in` through a merge
are the graph owner's, and a lane is one workload's.

## SYN resource defence

Passive open spends a connection slot per SYN only while half-open occupancy
is below half the slots the table has backed, and only from the slots backed:
a SYN never grows the table. Below that line behaviour is unchanged, SYN-ACK
retransmission included. At or above it, or when no backed slot is free, the
SYN is answered with a cookie ISS
— SipHash-2-4 under the per-boot ISN secret over the four-tuple and a
~65.5 s epoch, the epoch's low two bits carried in the cookie — and no slot
is allocated; the returning
ACK's cookie is validated against the current or preceding epoch before the
RST path — and only while a cookie minted in one of those epochs could be
returning, so a bare ACK at a listening port is otherwise the segment for no
connection it has always been — and the connection is reconstructed from the
ACK alone. There is no
SYN cache and nothing is swept.

The reconstruction is complete only because nothing negotiated in the
handshake has to be remembered: the one option the stack emits, its own
receive MSS on a SYN (`TCP_SYN_DATA_OFFSET_BYTE`, a 24-byte header; every
other header is the 20-byte `TCP_DATA_OFFSET_BYTE`, both guarded by
compile-time assertions), is a constant for the family, and a SYN that
carries an option area is refused rather than answered from a cookie — so
the peer's MSS is the family's default, which the reconstruction needs no
record of. Counters `tcp_syn_cookie_{sent,ok,bad}`
and the option refusal print on the `[ip] cookie` line.
