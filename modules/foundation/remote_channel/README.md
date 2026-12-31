# `remote_channel` — local channels and exchanges across nodes

`remote_channel` carries up to eight local channels record for record
across authenticated transport sessions, and optionally one exchange
(`crates/fluxor-abi/src/contracts/exchange.rs`,
[docs/architecture/exchange.md](../../../docs/architecture/exchange.md)). Two
instances, one on each node, are the two ends of a session; a listener
serves up to `sessions` of them at once, one per verified peer. The transport
authenticates: `net` speaks `net_proto` to the clear side of mutual `tls`,
`mux` speaks the mux contract to `quic` with one stream per channel. The
module authenticates and encrypts nothing itself.

Sources: `mod.rs` (behaviour), `wire.rs` (the protocol), `manifest.toml`
(ports and parameters).

## Parameters

The manifest's parameter table states each in full.

| Tag | Name | Default | Meaning |
|---|---|---|---|
| 1 | `transport` | `net` | `net`: `net_proto` toward the clear side of `tls`; `mux`: the mux contract toward `quic`, one stream per channel |
| 2 | `role` | `listen` | `net` only: `listen` binds `port`; `dial` connects to `authority` and redials after a close |
| 3 | `port` | 9100 | `listen`: the port bound |
| 4 | `authority` | — | `dial`: `host[:port]` (port 9100 when omitted), at most 128 bytes |
| 5 | `channels` | — | The channel table ([Channels](#channels)); may be empty with `exchange` set |
| 6 | `require_peer` | 1 | A session is used only once the transport's peer identity binds, and belongs to that peer |
| 15 | `peers` | — | Who may hold a session: key fingerprints (64 hex digits) and URI principals (`spiffe://…`), separated by commas, in the 255 bytes a string parameter holds; empty admits every peer the transport verified. Needs `require_peer` |
| 7 | `redial_ms` | 1000 | `dial`: wait after a close or a failed dial |
| 8 | `exchange` | `none` | `near`, `far` or `none` ([Exchange endpoint](#exchange-endpoint)) |
| 9 | `resume` | 0 | 1: number, retain and resume records across sessions ([Resume](#resume)) |
| 10 | `window` | 0 | `resume`: retained bytes per channel; 0 is four records at the channel's maximum |
| 11 | `keepalive_ms` | 1000 | An open session silent this long sends a proof of life (`ACK` under `resume`, `PING` otherwise); one that hears nothing for three of these is ended. A link that carries input sets it near 100, so a peer that vanished is noticed in about 300 ms. 0: never |
| 12 | `sessions` | 1 | `net` `listen`: sessions served at once, 1..=`SESSIONS_MAX` |
| 13 | `peer_tag` | 0 | 1: every local record carries a 32-byte peer fingerprint prefix, and the `session` output names each session's peer |
| 14 | `retain_ms` | derived | `resume` with several sessions: how long a peer with no session keeps its slot |

A session that has not bound its peer and exchanged tables 10 s after the
transport session came up is closed. Each channel's reassembly ring (and,
under `resume`, its retained window) is carved per session from
`REASSEMBLY_BYTES` (1 MiB on aarch64, 256 KiB on wasm, 32 KiB on an MCU); an
instance that does not fit is refused at construction.

## Channels

The `channels` table, `content_type:framing:max_record[:lossy];…`, names each
channel's content type, how its records are delimited on the local ports,
its largest record and whether it is lossy ([Lossy
channels](#lossy-channels)). Channel `N` is the port pair `chN` (in) and
`chN_rx` (out). Both ends exchange tables when a session opens and refuse
the session on any difference.

| Framing | Local record |
|---|---|
| `len16@<off>+<add>`, `len32@<off>+<add>` | a little-endian 16- or 32-bit length field at byte `off` of the record's own header; the whole record is the field's value plus `add`. The header (`off` plus the field) is at most 64 bytes |
| `tlv16` | `len16@1+3`: `[type:1][len:2 LE][payload]`, the header the net contracts share |
| `len32` | `len32@0+4`: `[len:4 LE][payload]` |
| `mailbox` | one buffer of a `buffer_group` edge is one record; an empty buffer is skipped |
| `bytes` | a stream with no records, carried in order; `max_record` bounds one piece |

A length framing is what a FIFO edge needs: a record is taken as one record
however the producer's writes split it or join it to the next, and
delivered whole, one wire record per local record. `mailbox` is for an edge
whose every buffer is one record — a FIFO producer behind it would have its
records joined or split by the edge. A delimited record must carry, in its
own header, the length the wire gave it; a peer whose record does not is
refused. `max_record` is at least the header and `add`, and for a 16-bit
field at most `add + 65535`; a malformed framing is refused at
construction. A record is
reassembled whole before any byte of it is delivered; one over its maximum
is refused and counted, never truncated. Every channel has its own credit,
so a stalled consumer holds up its own channel and no other, and nothing is
dropped under backpressure (a lossy channel is the exception). A record whose
sending had begun when its session ended is lost and counted; one not yet
begun waits for the next session. The `session` output says when a session opens and ends
(`crates/fluxor-abi/src/contracts/mesh/remote_session.rs`).

## Lossy channels

A channel marked `:lossy` carries state of which only the newest record
counts: where a stick is, where a camera points, where everybody is. A record
of it never waits for an older one.

```yaml
channels: "OctetStream:tlv16:256:lossy; OctetStream:tlv16:4096"
```

- **Whole and once.** Each record crosses in one frame (`LATEST`,
  `[number:8][record]`), is sent once, and is never sent again. It takes no
  credit and nothing acknowledges it.
- **Two forms.** On `mux` a record is a datagram of its own when the session's
  datagrams hold the longest lossy record of the table (`max_datagram` in
  `MSG_MUX_SESSION_OPENED`, which must reach that record and 12 bytes more).
  Otherwise, and always on `net`, the records go in order on the channel's
  stream, where a lost packet delays the ones behind it. The form is chosen
  when a session opens and holds for all its lossy channels, each end for what
  it sends. The `session` output says which: `MSG_SESSION_FORM` follows the
  session's `MSG_SESSION_UP`.
- **The newest wins.** A record the carrier has no room for is held, one for
  each session, until there is room or a newer one replaces it. In the datagram
  form the channel's index is the datagram's key, so `quic` replaces a datagram
  it has not sent the same way. On the far side a consumer that is behind
  finds the newest record waiting, and the one before it is dropped. A record
  is written to `chN_rx` in one write, so the edge must hold a whole one,
  prefix included.
- **Never backwards.** Records are numbered from 1 in each session. One whose
  number is not above the last one taken is refused, so nothing late or
  repeated is delivered after something newer.
- **The producer is never held.** `chN` is read whether or not a session is
  open. What is read with no session is dropped, what is held ends with its
  session, and a new session starts with the first record written after it
  opened. A consumer that needs the state at once has its peer send it on
  `MSG_SESSION_UP`.
- **Loss is not reported on the channel.** The [counters](#counters) say how
  much was missed. A record that changes something for good belongs on a
  reliable channel.

A lossy record is at most 1000 bytes (`LOSSY_RECORD_MAX`), its own header
included and the `peer_tag` prefix not. A longer `max_record`, a `bytes`
channel and an exchange's content types are refused at construction. Both ends
mark the same channels lossy or the tables differ and the session is refused.

On a stream, a lossy frame that breaks these rules ends the session: a stream
delivers what was sent in order, so the peer is broken. In a datagram it may
be the network's doing, so it is dropped and counted.

## Sessions

A dialler holds one session. A `net` listener serves up to `sessions` (at
most `SESSIONS_MAX`: 8 on host-class targets, 4 on MCUs), one per peer. With
`require_peer` a session belongs to the peer its transport verified, named
by the key fingerprint of that identity (`peer_identity::fingerprint` — the
bytes an HTTP server stamps as a request's `peer`), and a new session from
a peer that already has one replaces it: the older is closed and the newer
takes its place, its retained streams included, so a half-dead connection
never shuts its own peer out. The listener holds one transport session more
than it serves for exactly that. A peer arriving to find every session in
use is closed (`sessions_refused`). Without `require_peer` the sessions are
anonymous and never replace one another.

`peers` names who may hold a session at all: a verified peer whose key
fingerprint, or whose verified principal (the URI SAN a `ca_uri` handshake
matched — a SPIFFE ID), is an entry. One that is neither is closed before a
byte of its session is used (`peers_refused`). Without `peers`, every peer
the transport's trust admits may hold one.

What a listener holds for a peer — its reassembly rings, and under `resume`
its retained windows — is held for that peer's fingerprint and never
crosses to another: with one session as with several, a different peer
taking the slot finds nothing of the last one's (`peers_evicted`; what was
retained is counted `lost`), and a peer back on its own slot resumes its
own streams.

An open session that hears nothing for three `keepalive_ms` is given up,
and one with nothing else to send for one `keepalive_ms` sends a proof of
life (`ACK` under `resume`, `PING` otherwise), so a link that died without
a close — on either carrier, resumed or not — frees the session it held for
the next peer, or the same one redialling.

Each session has its own reassembly ring per channel and its own credit, so
a slow session holds up only itself. What the local side sees depends on
`peer_tag`:

- `peer_tag: 0` — the sessions are interchangeable. Records arriving on any
  of them are merged onto the channel's output record by record, each
  session's in order. A record written to a channel goes to every session
  open when it is taken; one whose session ended before it had it all is
  counted lost.
- `peer_tag: 1` — every local record carries, ahead of its own bytes, a
  32-byte fingerprint prefix: an inbound record its session's peer, an
  outbound record the peer it goes to. All zero sends to every session; a
  fingerprint with no session is dropped and counted (`unrouted`). Needs
  `require_peer`.

A `bytes` channel has no records to merge, route or prefix, so it needs one
session and no `peer_tag`; a `near` endpoint serves one requester's ids, so
one session.

The `session` output reports open while any session is
(`MSG_SESSION_UP`, `MSG_SESSION_DOWN`): the current state, never a stale one.
With a lossy channel each `MSG_SESSION_UP` is followed by the form that
session sends lossy records in (`MSG_SESSION_FORM`).
Under `peer_tag` it also reports each session by its peer's fingerprint and
its ordinal (`MSG_PEER_UP`, `MSG_PEER_DOWN`), so a consumer that keeps what
each peer holds can let one peer's go while the others carry on:

- Every session that opened and ended has its `MSG_PEER_DOWN`, however full
  the output was meanwhile. It is written once every record of the session
  has been delivered on its channel or counted lost.
- A session that ended before its `MSG_PEER_UP` could be written has only the
  `MSG_PEER_DOWN`.
- A newer session of the same peer, and one that takes the place an ended
  session held, waits in its setup until that end is written. So the order for
  one peer is always the old session's end, then the new one's opening, then
  the new one's records.
- A consumer that never reads `session` therefore holds back the next session;
  leave the output unwired when nothing reads it.

## Resume

With `resume` (on `net` or `mux`) a session ending takes nothing with it. Across several sessions each peer's streams are its own —
numbered, retained and resumed per peer, held by its verified identity (so
`require_peer` is needed). A record written to a channel is retained for
every peer whose streams are held (with `peer_tag`, the one its prefix
names), and is taken off the input only once every one of them has room: a
peer gone holds the channel once its window is full, for at most
`retain_ms`. A peer with no session for `retain_ms` (by default 30 × the
larger of `keepalive_ms` and `redial_ms`, at least 30 s, `RETAIN_FLOOR_MS`;
0 keeps it for ever) gives its slot and retained streams up (`peers_expired`): what was
retained for it, and a record being taken for it, is counted `lost`, and the
channel's input goes on to the peers still held — or, with none held, waits
for the next. A new peer finding every slot held takes the slot of the peer
gone longest whose records have all been delivered, and that peer's
retained streams are given up (`peers_evicted`). A peer whose streams were
given up either way and that comes back is served afresh: a slot of its
own, this side's streams going on from the next record taken for it,
numbered from the point it names (it never sees a record twice; the ones it
missed were counted lost when its slot went), and its own retained records
sent again from 1 (at least once, as across a restart). Every record on every channel is numbered from 1 within
the sender's incarnation (16 random bytes drawn at construction) and kept
in a retained window (`window` bytes per channel, four records at the
channel's maximum by default) until the receiver's `ACK` says it arrived
whole; a full window stops reading the channel's input. The next session's
`HELLO` carries, after the table, `['R'][incarnation][held][next × channels]`:
which peer incarnation's streams this end holds and the next record it
expects on each. A peer holding this end's incarnation is resumed exactly —
records before its `next` released, the rest sent again from it — so each
record is delivered once and in order across reconnects. A peer naming
another incarnation never saw this stream (its first session, or it
restarted): what is retained is renumbered from 1 and sent to it, and its
own streams start afresh here (at least once across a peer's restart).

Inside a session a numbered record (`RBEGIN`, `[record_len:4][seq:8]`) must
carry exactly the next number: one the receiver already has is refused as a
replay, one past it as a gap, an acknowledgement of a record never sent or
behind one released ends the session, and so does a resume point outside
the retained window (`refuse::SEQUENCE`). An idle session acknowledges
every `keepalive_ms`; one that hears nothing for three of those is ended,
and the next resumes it. A resume prints
`[remote_channel] resumed: records going again=<n>`.

Beside an exchange endpoint `resume` numbers, retains and resumes the
`channels` entries — at least one — and never the endpoint's own two. An
exchange is the requester's to issue again (the exchange contract's LINK),
so a session that ends ends the exchanges it carried exactly as without
`resume` ([Session loss](#session-loss)): the far side ABORTs each still
open to the provider, the near side writes LINK DOWN and then UP once the
next session opens, and the reissue is a new exchange to the provider. The
channels beside it resume across the same reconnect, record for record. A
lossy channel is not resumed either: it has no `next` in the trailer, and its
numbers start again with each session. The
endpoint's records are unnumbered `BEGIN`s inside the resume session, are
never acknowledged, and its channels have no `next` in the `HELLO` trailer.
One link therefore carries both a stream that must not lose a record and an
exchange that must not be performed twice unknowingly.

On `mux` each channel is a stream of the QUIC session and every stream's
`HELLO` carries the same trailer, fixed when the session attached. The
trailer arrives on every stream and is applied before any record of the
session goes; on a stream whose table comes after the session has opened it is
only checked. The side that opened the streams takes the first record or proof
of life behind any table as the peer being open, since streams do not wait for
each other.
A QUIC session that ends takes its streams and what was on them; the next
session's streams resume each channel exactly as on `net`.

A typical end runs over mutual `tls` with vault-held host identities
(`net`), or over `quic` (`mux`), one instance on each node; `mux` carries
one session.

## Exchange endpoint

An exchange provider is a placement choice: the requester that reaches a
provider in its own graph over a local edge reaches one on another node
with the same records, wired to a stand-in instead. `exchange` names which
stand-in an instance is.

| Side | Stands in for | Ports | Wired to |
|---|---|---|---|
| `near` | the remote provider | `request_in` (`ExchangeRequest`), `response_out` (`ExchangeResponse`) | the requester's `request_out` and `response_in` |
| `far` | the remote requesters | `request_out` (`ExchangeRequest`), `response_in` (`ExchangeResponse`) | the provider's `request_in` and `response_out` |

The names are the exchange vocabulary's own: the near side's pair is a
provider's, the far side's a requester's, so each edge is content-type
checked like any other exchange edge and the build gives it its mailbox.
The build refuses an instance whose wiring does not match its side: one
side's pair must be wired, both halves to the same module, and the other's
must not, and an instance with `exchange: none` wires none of the four.

```text
node A                                         node B
requester.request_out ─► near.request_in       far.request_out ─► provider.request_in
requester.response_in ◄─ near.response_out     far.response_in ◄─ provider.response_out
                         near ═══ session (tls / quic) ═══ far
```

A placed member (`node:`) is never named by a wire; the graph reaches it
through a remote channel it wires explicitly. For an exchange provider that
is a `near` instance in the requester's graph, wired as the provider would
be, and a `far` instance beside the provider on its node:

```yaml
# node A
modules:
  - name: to_store
    type: remote_channel
    exchange: near
    role: dial
    authority: store.local:9100
wiring:
  - { from: app.request_out, to: to_store.request_in }
  - { from: to_store.response_out, to: app.response_in }
  # to_store's transport_in, transport_out and peer_identity to tls

# node B
modules:
  - name: from_app
    type: remote_channel
    exchange: far
    role: listen
wiring:
  - { from: from_app.request_out, to: objects.request_in }
  - { from: objects.response_out, to: from_app.response_in }
  # from_app's transport as on node A
```

### On the wire

The endpoint is two channels appended after the `channels` entries:
`ExchangeRequest` carries request records near to far, `ExchangeResponse`
carries response records far to near, both `mailbox` at the exchange
contract's `RECORD_MAX` (8192). Each record crosses whole, under its
channel's credit, like any mailbox record. The `HELLO` table carries the
two entries and then the sender's side; a peer's table matches only when it
states the same entries and the other side, so two `near` ends, or an
endpoint against none, are refused as a table mismatch. `channels` may be
empty when `exchange` is set, and holds up to eight entries beside it: the
endpoint's two have ports of their own and take no port pair.

Each side keeps only the half of a mailbox channel's region its direction
uses: the sending side a send stage (8192), the receiving side a ring and a
delivery stage (16388), 24580 bytes a side. That is why an instance carries
one endpoint: on an MCU it is three quarters of `REASSEMBLY_BYTES`, and a
second would not fit. A node that both fronts a remote provider and serves
a remote requester runs two instances.

### Ids and the peer

The near side carries its requester's records verbatim, so **one requester
per near endpoint**; requesters that share a provider remotely share it
through a local relay that owns their ids, exactly as they would locally.

The far side hands the provider every exchange under an id of its own and
maps it back on every answer, per session: any number of near endpoints on
any number of sessions share one provider, each in its own id space, and a
record of an exchange the far side has ended — the provider's late answer to
an exchange whose session was lost — can never reach a newer exchange,
whatever id its requester reissues it under.

The far side also writes each request HEAD's `peer` itself: the session's
verified key fingerprint under `require_peer`, empty without it. What the
requester put there is never passed on, so a provider authorises on the
peer the transport proved. A HEAD that no longer fits one record once its
`peer` is written is answered `TOO_LARGE` (RAISED) and never reaches the
provider; a request HEAD that does not parse, or breaks the exchange's
rules for `op` and `verb`, is answered `REFUSED`. The relay reads no
binding: every verb, outcome, detail and RAISED crosses as written.

### Session loss

The exchange contract's LINK is the requester's whole account of a session.

- **First session.** The near side writes no LINK before the first session:
  LINK reports a change, and the requester's provider is up until it hears
  otherwise. A request written before the session exists waits on
  `request_in`; the near side does not read it, so the requester is held by
  its own edge and nothing is dropped. The near side forwards once the far
  side's opening LINK record arrives — written when a session opens and the
  far side holds nothing of a previous one, and stating the provider's link
  (DOWN, written to the requester, when the provider's backend is down).
- **Near side, on loss.** Answers that arrived whole are delivered first —
  each is the requester's, and the far side does not abort an exchange whose
  terminal answer it has already sent. Then LINK DOWN. Until the requester
  has taken the DOWN, every record it writes — the body of an exchange it
  has not yet learnt is lost, a request it wrote before it knew — is
  discarded: after the DOWN it issues every open exchange again, so each of
  those records belongs to an exchange that will be issued anew. Once the
  DOWN is taken and `request_in` drained, records written while the session
  is down are discarded too: the contract has the requester hold new
  requests while down. A request staged or part-sent when the session ended
  is dropped with it. LINK UP follows when the next session's opening LINK
  record says the provider is up.
- **Far side, on loss.** The far side tracks every exchange it handed the
  provider, from its request HEAD to the provider's terminal record (or the
  requester's ABORT), with the session that issued it. Each one of the lost
  session's still open is ABORTed (`PEER_GONE`) to the provider — no other
  session's — and whatever the provider writes for it is dropped. Requests
  that had crossed whole on that session and not been handed over are
  dropped, as is an answer taken from the provider for it and not yet sent.
  The ABORTs reach the provider before any request after them; the next
  session's answer channel opens with its LINK record, and an exchange
  issued again is a new exchange to the provider, under a new id.
- **Exactly once.** Each exchange the requester issues is answered once: the
  terminal answer it reads is the one to the issue it last made under that
  id. An exchange whose answer was lost with the session was performed once
  by the provider and is issued again, so a provider whose operations are
  not idempotent sees it twice — the contract's "unknowable".
- **The provider's LINK.** The provider's own LINK records cross like any
  answer, to every session. The near side writes the requester the state the session and the
  provider make together, and only when it changes: a provider DOWN while
  the session is up is written as it came, a provider UP is written only
  while the session is up, and a session that comes back while the
  provider is down writes nothing until the provider's UP. A provider DOWN
  ends every exchange the far side tracks, since each requester issues them
  again after the UP.

### Bounds

| Limit | Value | On reaching it |
|---|---|---|
| `OPEN_EXCHANGES_MAX` | 256 on host-class targets, 32 on MCUs, across every session; each peer's share is `OPEN_EXCHANGES_MAX / sessions` | a request HEAD past either is answered `BUSY`, marked RAISED, and never reaches the provider; records that follow for it are dropped |
| `PEERS_MAX` | 2 × `SESSIONS_MAX` entries in `peers` | a longer list is refused at construction |
| `SESSIONS_MAX` | 8 on host-class targets, 4 on MCUs | `sessions` past it is refused at construction |
| record | the exchange contract's `RECORD_MAX` | a larger record is refused by the edge, never cut |
| channels | `PORT_CHANNELS`, 8, beside an endpoint as without one (the table holds `MAX_CHANNELS`, 10) | a longer table is refused at construction |

### Counters

`x_refused` (requests the far side answered itself: `BUSY`, `TOO_LARGE`, `REFUSED`),
`x_aborted` (ABORTs written for exchanges a session left open),
`x_discarded` (records an endpoint dropped as belonging to an ended
exchange). Per lossy channel, reported as metrics under the channel's index:
`sent` (handed to the transport, once per session), `delivered` (written to
`chN_rx`), `missed` (numbers passed over when a newer record arrived: lost on
the way, or replaced before they were sent), `dropped` (read with no session to
go to, replaced here by a newer one, or held when the session ended) and
`refused` (over the maximum, or arrived early, late, repeated or malformed; a
datagram that names no lossy channel is counted under `__other__`). Per
instance: `sessions` (opened, ever), `sessions_replaced`,
`sessions_refused`, `peers_refused`, `peers_evicted`, `peers_expired`; per channel `unrouted` (`peer_tag`
records whose prefix named no session) and `lost`.

## Limitations

- `resume` resumes the reliable `channels` entries, never a lossy one or an
  exchange endpoint's: an exchange a session leaves open ends with it and is
  issued again. Across a
  peer's restart a resumed channel is at least once, not exactly once.
- On `mux`, a lossy record in a datagram that arrives ahead of every table is
  dropped, so the first of a session may be missing on the side that opened it.
- One exchange endpoint per instance, and one requester per near endpoint.
- Several sessions are a `net` listener's; `mux` carries one.
- Under `resume` across several sessions a peer that never returns holds a
  channel's input once its retained window is full, until `retain_ms`
  passes or a new peer takes its slot; a peer back after that has lost what
  it missed (counted), and what it had sent but not seen acknowledged
  arrives again.
- On `mux`, the endpoint's two channels are two streams; `quic` opens three
  at a time, so an endpoint leaves room for one more channel.
- `fluxor build` and `--check` check what one graph shows: a wire naming a
  placed member is refused; every instance's `exchange` mode must match the
  ports its wiring uses (`near`: `request_in` and `response_out`; `far`:
  `request_out` and `response_in`; `none`: none of the four), both halves of
  an endpoint's pair must reach one module, and one only; and a graph that
  places an exchange provider on another node must hold a `near` endpoint
  for each such provider. Which provider a near endpoint dials is its
  `authority`, a network name, and its far side is in the provider node's
  graph, so neither the pairing of a near endpoint with a particular placed
  provider nor the far side's mode is checked from the requester's graph.
