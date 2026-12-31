# Datagram-Secured Transports — DTLS and QUIC

This document describes how Fluxor's TLS 1.3, DTLS 1.3, and QUIC v1
stack is structured: which modules own which protocols, which
primitives live in the SDK, and which channel contracts the transports
expose. Fluxor owns the secure transports; the HTTP request layer
(HTTP/1.x, HTTP/2, and the HTTP/3 request path) lives in a consuming
sibling and reaches these transports over channel contracts.

## Module layout

```
modules/foundation/
├── tls/                      # TLS 1.3 + DTLS 1.3
│   ├── mod.rs                # Module surface, params, server + client roles
│   ├── handshake.rs          # ClientHello / ServerHello / Finished etc.
│   ├── handshake_driver.rs   # Record-agnostic handshake state machine
│   ├── handshake_pump.rs     # Drives the driver per connection
│   ├── record.rs             # TLS record framing (TCP)
│   ├── dtls_record.rs        # DTLS 1.3 record codec (RFC 9147)
│   ├── dtls.rs               # DTLS sessions: datagrams, flights, cookies
│   ├── dtls_hello.rs         # ClientHellos that arrive in fragments
│   ├── use_srtp.rs           # The profile agreed for traffic beside a session
│   ├── exporter.rs           # Secrets of a session, exported by label
│   ├── signalled.rs          # Certificates that signalling vouches for
│   ├── key_schedule.rs
│   ├── x509.rs
│   ├── cred_file.rs          # Credentials read at runtime
│   ├── identity.rs           # Vault-born identity, certificate requests
│   ├── continuity.rs         # Transport continuity (record layer)
│   └── alert.rs
└── quic/                     # QUIC v1 (RFC 9000/9001/9002)
    ├── mod.rs                # Module surface, channel plumbing
    ├── connection.rs         # Per-connection state, RTT, stream state
    ├── pump.rs               # Handshake pump, loss recovery, send path
    ├── packet.rs             # Long/short header parse, PN reconstruction
    ├── wire.rs               # Packet build + protection application
    ├── keys.rs               # Initial keys, AEAD schedule, header protection
    ├── frame.rs              # Frame parsers/builders
    ├── ack.rs                # Sliding ACK range tracker
    ├── cid_route.rs          # Routable connection IDs
    ├── ticket_replay.rs      # Single-use resumption tickets
    ├── custody.rs            # Continuity key custody
    └── continuity.rs         # Transport continuity (the mux)

crates/
├── fluxor-abi/src/wire/varint.rs        # RFC 9000 §16 varints
├── fluxor-rt/src/datagram_endpoint.rs   # Shared bind/send/recv datagram core
└── fluxor-sdk/src/crypto/
    ├── aes_gcm.rs            # AES-GCM (AesGcm::new_128 / new_256) + Aes128Hp
    ├── aes_ct.rs             # AES in constant time without AES instructions
    ├── packet.rs             # One packet sealed under a caller's nonce
    ├── chacha20.rs           # ChaCha20-Poly1305
    ├── hmac.rs               # HMAC + HKDF
    ├── sha256.rs, sha384.rs  # FIPS 180-4 hashes
    ├── p256.rs, p384.rs      # P-256 / P-384 ECDH + ECDSA
    └── ed25519.rs
```

## SDK primitives

Source: `crates/fluxor-sdk/src/crypto/`, `crates/fluxor-abi/src/wire/varint.rs`.

The TLS-1.3-grade primitives:

- `sha256.rs`, `sha384.rs` — FIPS 180-4 hashes.
- `hmac.rs` — HMAC + HKDF (`hkdf_extract`, `hkdf_expand`,
  `hkdf_expand_label`, `derive_secret`).
- `aes_gcm.rs` — AES-GCM via one `AesGcm` type with `new_128` /
  `new_256` constructors, plus `Aes128Hp` for QUIC header protection.
- `aes_ct.rs` — the AES under `aes_gcm.rs` on a target without AES
  instructions, bitsliced so that neither a table index nor a branch
  depends on the key (RP2040 and wasm keep the table form, and offer no AES
  suite that holds a key of the vault's).
- `packet.rs` — one packet sealed or opened under a caller's nonce, for the
  vault's packet keys.
- `chacha20.rs` — ChaCha20-Poly1305
  (`chacha20_poly1305_encrypt` / `chacha20_poly1305_decrypt`).
- `p256.rs` — P-256 ECDH + ECDSA, with a step-split scalar-mul ladder
  (`ScalarMulState`) so a single handshake cannot block a concurrent
  one.

Modules that consume these import them from `fluxor-sdk`:

```rust
use fluxor_sdk::crypto::aes_gcm::*;
use fluxor_sdk::crypto::hmac::*;
```

Every primitive is `no_std` and allocation-free, and the signing,
key-agreement and AEAD primitives zeroise their intermediate secrets
with `write_volatile` before returning; callers follow the same
discipline in code that touches crypto state. Constant tables are plain
`static` data: a module reaches them PC-relative, so they need no
relocation (see [module_architecture.md](module_architecture.md),
"Position-independent data").

`crates/fluxor-abi/src/wire/varint.rs` implements RFC 9000 §16 variable-length
integers (1, 2, 4, or 8 bytes; maximum value 2^62 − 1). The same
encoding is used by the QUIC frame layer and the HTTP/3 preamble
codecs. API: `varint_encode`, `varint_decode`, `varint_size`,
`varint_size_from_first`.

## Channel contracts

QUIC and DTLS bind through the **datagram** surface
(`crates/fluxor-abi/src/contracts/net/datagram.rs`, opcodes `0x20..0x43`).
Endpoints carry their source address on every RX, so a connection can
survive peer migration. The same surface is consumed by DNS, log_net,
and transport_buffer, and is provided by the host net provider (host
datagram sockets) and the bare-metal `ip` module.

QUIC publishes its application surface over the **mux** contract
(`crates/fluxor-abi/src/contracts/net/mux.rs`, opcodes `0xB1..0xCF`), so a
consumer sees QUIC streams as a multiplexed-session channel without
knowing anything about packet protection. Every application stream is
surfaced this way; the transport does not speak the protocols carried
on its streams.

## Handshake driver

Source: `modules/foundation/tls/handshake_driver.rs`.

The TLS 1.3 handshake state machine is record-agnostic: it consumes
plain handshake bytes per encryption level and produces plain handshake
bytes, so all three transports drive it the same way.

```rust
/// Encryption levels TLS exposes (RFC 8446 §7.1, RFC 9001 §4).
pub enum EncLevel { Initial, Handshake, OneRtt }

impl HandshakeDriver {
    pub fn feed_handshake(&mut self, level: EncLevel, bytes: &[u8]) -> usize;
    pub fn poll_handshake(&mut self, level: EncLevel, out: &mut [u8]) -> usize;
    pub fn read_secret(&self, level: EncLevel, send: bool) -> Option<&[u8]>;
    pub fn is_handshake_complete(&self) -> bool;
}
```

- **TLS over TCP** — `record.rs` decrypts inbound records and feeds the
  plaintext into `feed_handshake`; outbound bytes from
  `poll_handshake` are encrypted into records.
- **DTLS over UDP** — `dtls.rs` carries the driver's handshake messages
  as fragments in flights, retransmitted until acknowledged, and opens
  and seals records with `dtls_record.rs`; the driver itself is the
  stream's, told only that it speaks DTLS (version, cookie, labels).
- **QUIC** — `pump.rs` ferries handshake bytes via QUIC CRYPTO frames
  and queries `read_secret` for the keys it derives its packet
  protection from.

## DTLS 1.3

Source: `modules/foundation/tls/dtls_record.rs`,
`modules/foundation/tls/dtls.rs`.

DTLS 1.3 (RFC 9147) is a mode of the `tls` module, not a separate
module. The `transport` param (id 4) selects it: `0` runs TLS records
over a stream channel, `1` runs DTLS records over a datagram channel.
Companion params: `dtls_port` (id 5, default 4433) — the port the
instance binds, server or client — `authority` (id 17), the peer a
client dials by itself, written `host[:port]` with port 4433 when it names
none, and `dtls_idle_ms` (id 29, default 60 000), after which a session
that heard nothing authenticated is released. Under `dtls_idle_ms: 0`
silence ends no session: it stands until its consumer closes it, its
consumer is gone, or the same peer completes a new handshake. The
authority is a v4 literal:
a datagram session is keyed by the address its records arrive from, so
a peer known only by name has nothing to key on until it answers, and
`verify_hostname` is what names a peer reached by address. A stream
instance (`transport: 0`) that names an `authority` is refused at
construction: it takes each session's peer from the `CMD_CONNECT_TO` it
forwards, so the parameter there would be a fact nothing reads. The
`stream_client` variant of `tls` has no datagram path at all: `transport:
1` is refused at construction and dtls.rs is not linked.

One session pool serves both record layers. A `TlsSession` holds one set
of buffers; under `transport: 1` its receive buffer queues inbound
datagrams, its retransmit buffer holds the plaintext of the current
outbound flight, and a small `dgram` block holds the peer address, the
epochs and record numbers, the replay window, the record-number keys
and the flight table. A session is keyed by its peer's address and port
on the wire and by a minted connection id toward the clear side.

In DTLS mode the module keeps its `cipher_in` / `cipher_out` ports but
speaks datagram-contract opcodes on them: it binds `dtls_port` with
`CMD_DG_BIND`, receives `MSG_DG_RX_FROM` frames and sends
`CMD_DG_SEND_TO`. The clear side is the stream's contract:
`MSG_BOUND` once the port is bound, `MSG_ACCEPTED` / `MSG_CONNECTED`
then `MSG_PEER` for each session, `MSG_DATA` both ways (one `CMD_SEND`
is one record, at most `DTLS_APP_PLAINTEXT_MAX` bytes; a larger message
is dropped whole and counted), `MSG_CLOSED` when a session ends.
`CMD_BIND` is answered `WRONG_MODE`: the instance binds its own port.

A peer known only once the graph runs is dialled with `CMD_CONNECT_TO`, to
an IPv4 address and port, from the one socket the instance has bound. A
server takes such dials too, and is the client of the sessions they open.
Each dial has one answer: `MSG_CONNECTED` once the handshake is done, or
`MSG_ERROR` with
- `INVALID` for an address it cannot reach;
- `NO_MEMORY` with every session seat taken;
- `RETRY` before the port is bound or the instance has its certificate;
- `DENIED` where the instance's `peer_auth` cannot judge that peer;
- `BUSY` where a session with that address stands;
- `TIMED_OUT` where the peer did not finish the handshake in time;
- `REFUSED` where the handshake failed.

Two peers that dial each other at once end with one session: the dial with
the lower ClientHello random gives way to the other, and is answered
`BUSY`. An instance that names an `authority` answers a consumer's dial
`WRONG_MODE`, having one peer and dialling it itself.

The wire follows RFC 9147: epoch 0 records are `DTLSPlaintext`
(13-byte header); protected records use the 5-byte unified header with
a 16-bit sequence number and a length, their record numbers encrypted
under the per-epoch `sn` key; the key schedule's labels carry the
`dtls13` prefix. Handshake messages are fragmented to
`DTLS_HS_FRAGMENT_MAX` bytes and coalesced into datagrams; a flight is
retransmitted under fresh record numbers on a timer that starts at one
second (400 ms on an instance that keys media, RFC 9147 §5.8.2) and
doubles to a minute, until every record of it is
acknowledged (an ACK record, or the peer's next flight) or eight
retransmissions have failed. A repeated fragment from the peer is
acknowledged again and answered with the flight it evidently missed.
Each epoch has its own anti-replay window; a record under the previous
read epoch is still opened while a KeyUpdate settles, and nothing under
epoch 0 touches a window.

The server is stateless until a client proves its address: a
ClientHello without a cookie is answered with a HelloRetryRequest
carrying one (an HMAC over the client's address and port, the suite,
the group requested and the hash of the first hello, under a secret
rotated every minute with the previous honoured), and only a hello
whose cookie opens allocates a session. A cookie from another address
is refused with an `illegal_parameter` alert and no state. An answer given
without a session takes its record number from the hello it answers, and
the session's own records count on from there, so no two records of one
handshake share a number.

A hello repeated while its handshake runs is answered with the flight the
peer evidently missed, under the same keys and new record numbers; once
the handshake is done it changes nothing. A hello that proves its address
with a cookie of its own is a peer starting over, and its session replaces
the old one.

A ClientHello may come in any number of fragments, up to 2 KB, in any
order. What an instance lends to hellos not yet whole is fixed
(`HELLO_SLOTS` buffers, each given up after a second, the oldest first
when all are taken), and a hello that arrives in one piece needs none of
it.

A client instance speaks to the peers it dialled and no other, dropping
datagrams from any other address. One with an `authority` dials again after
its session ends, with backoff from one second to a minute. `verify_peer` 1
and 2 run on a DTLS server through the shared CertificateRequest path.

The module is held to this against itself: two instances over a relayed
datagram pair with loss and replay injected, and two runtimes over the
host's UDP stack.

### Traffic beside the session

Source: `modules/foundation/tls/use_srtp.rs`, `exporter.rs`, `signalled.rs`,
`crates/fluxor-abi/src/contracts/net/secure_session.rs`.

A DTLS session may be there to key traffic that never passes through it, as
the media of a call does (DTLS-SRTP, RFC 5764). `tls` does what TLS defines
for that and no more:

| Who | Owns |
|-----|------|
| `tls` | The handshake, the number of the protection profile it agrees (`use_srtp`), and the exporter (RFC 8446 §7.5), whose secrets it puts in the vault. It does not know what a label or a profile means, and makes no key |
| `key_vault` | The secret, the keys made from it, and sealing or opening one packet under a nonce the caller names. It knows neither what the secret's bytes are nor what a packet is |
| the consumer | Every rule of the protocol it keys: which label to export, how long a secret, what lies where in it, which keys come of it, and the packets themselves |

**The profile.** `srtp_profiles` (id 32) turns it on: one name or a list, in
this instance's order of preference, of `aes128_cm_sha1_80`,
`aead_aes_128_gcm` and `aead_aes_256_gcm`. A client offers them, a server
takes the first of its own that the client offers, and a handshake with none
in common fails. With `MSG_ACCEPTED` or `MSG_CONNECTED`, and before any
data, the consumer gets `MSG_SESSION_AGREED` with the number both ends hold.

**Exporting.** The consumer sends `CMD_SESSION_EXPORT` with a label of 1 to
32 bytes and a length of 16 to 88. `tls` derives the secret from the
session's exporter master secret, stores it as one key of the vault's
`SECRET` suite, wipes its own copy, puts the key on offer and answers
`MSG_SESSION_SECRET`. The consumer takes it with `key_vault::TAKE` within
ten seconds. It is the consumer's from then on and outlives the session,
and `tls` itself.

- Each request is answered exactly once, in the order of the requests, or
  the session ends. One out of bounds is `INVALID`. One made before the last
  is settled (its answer owed, or its secret not yet taken) is `BUSY`.
- An instance without `srtp_profiles` keeps no exporter master secret and
  answers `UNKNOWN_OP`.
- A vault with no room for the secret ends the session.

The contract does not say that an export is DTLS's: a stream's session would
answer the same request in the same way. Today only a DTLS instance does.

**A peer known by its fingerprint.** `peer_auth: signalled` is for a peer
known only by its certificate's fingerprint, which the consumer learned some
other way, such as a call's signalling. The peer proves the key of whatever
certificate it presents, the session is announced, and until the consumer
names the certificate with `CMD_SESSION_CONFIRM` no data passes and no
export is answered. A confirmation is one to four SHA-256 fingerprints, any
of which may match. A mismatch ends the session with `bad_certificate`, and
none within `confirm_within_ms` (id 33, default 10 000) with
`certificate_unknown`. It is a DTLS instance's profile, and a server needs
`verify_peer: 1` with it. An instance with either parameter also reports the
fingerprint of its own certificate (`MSG_OWN_CERT`), to be signalled in
turn.

## QUIC v1

Source: `modules/foundation/quic/`.

The `quic` module carries connections and streams; it does not speak
the protocols on them. Scope:

- `connection.rs` — per-connection state: connection ids, packet
  number spaces, encryption-level transitions, RTT estimation and PTO
  (RFC 9002), stream state.
- `pump.rs` — the handshake pump across Initial / Handshake / 1-RTT
  levels, loss detection, retransmission, and the send path.
- `packet.rs` — long/short header parsing and packet-number
  reconstruction; `wire.rs` builds packets and applies protection;
  `keys.rs` derives Initial keys, the AEAD schedule, and header
  protection masks.
- `frame.rs` — parsers and builders for CRYPTO, STREAM, ACK,
  CONNECTION_CLOSE, RESET_STREAM, NEW_CONNECTION_ID, MAX_DATA /
  MAX_STREAM_DATA / DATA_BLOCKED, and RFC 9221 DATAGRAM frames.
- `ack.rs` — the sliding ACK range tracker.

The single cipher suite is `TLS_AES_128_GCM_SHA256` (0x1301); header
protection is the AES-ECB mask. A client rejects any other suite in
the ServerHello.

Features beyond the base transport: Retry with HMAC retry tokens
(`require_retry`), one-round-trip resumption with single-use tickets (a
client dials again with the ticket its authority issued; no early data
is offered or accepted, and `enable_0rtt` is refused at construction),
ALPN configuration (`alpn`), connection migration with
PATH_CHALLENGE / PATH_RESPONSE (enabled unless `disable_migration`),
key update, stateless reset, and RFC 9221 datagrams.

What the module holds itself to on the wire, independent of
configuration:

- A client authenticates the server it dials or its graph says that it
  does not: `peer_auth: ca_dns` verifies the chain to `trust` and the
  name to the authority, `peer_auth: insecure_no_verify` encrypts to the
  peer without authenticating it and is logged at construction, and a
  client with neither profile refuses to construct.
- No datagram exceeds `SEND_DATAGRAM_MAX` (1200 bytes, the floor every
  path carries) or the peer's `max_udp_payload_size`, whichever is
  smaller; a peer advertising less than 1200 is a transport-parameter
  error. A stateless refusal is padded to the datagram that drew it and
  never beyond it.
- Key updates follow RFC 9001 §6: a second update before a packet of the
  current phase has been acknowledged, or a packet of the retired phase
  numbered above the current one's first, ends the connection with
  `KEY_UPDATE_ERROR`. This endpoint too begins no update before a packet of
  the current phase has been acknowledged, whichever side began that phase.
  The sender rotates before `AEAD_CONFIDENTIALITY_LIMIT` packets under one
  key and the receiver ends the connection at the `AEAD_INTEGRITY_LIMIT` of
  failed authentications (`AEAD_LIMIT_REACHED` when neither is possible).
- A connection slot taken again before its ephemeral key was renewed
  draws a fresh one: no key pair serves two connections.
- A receiver holds the sender to its windows (RFC 9000 §4): data past a
  stream's or the connection's window is `FLOW_CONTROL_ERROR`; data past
  a declared final size, a FIN at another size, or a RESET_STREAM below
  what has arrived is `FINAL_SIZE_ERROR`.
- A connection ends the way RFC 9000 §10 describes: after sending
  CONNECTION_CLOSE the endpoint is closing for three probe timeouts and
  answers a late packet with the close again, at most once a probe
  timeout; after receiving one (or a stateless reset) it drains, sending
  nothing. Every connection ID this endpoint issues carries a stateless
  reset token derived from the ID under an instance secret, so a
  datagram for a connection it no longer holds draws a reset shorter
  than the datagram, and a reset from the peer ends the connection.
- CRYPTO data is reassembled incrementally: a packet's frames are placed
  and the contiguous run delivered once per packet, so a packet of many
  small frames costs its bytes, not a pass over the hold per frame.

Channel surface: `net_in` / `net_out` carry datagram-contract frames
to the network provider; `app_in` / `app_out` carry the mux-contract
application surface. Inbound packets are demultiplexed by connection
id, so multiple QUIC connections share one UDP socket. A loopback
graph runs a server and a client instance in one process against
the host net provider.

## The HTTP/3 boundary

No HTTP/3 lives in this transport. It carries QUIC — sessions,
streams, ordered bytes, FIN, reset, stop-sending, flow-control credit,
datagrams — and projects all of it through the protocol-neutral mux
contract on `app_in` / `app_out`.

That includes the HTTP/3 connection preamble. A QUIC unidirectional
stream is transport; the meaning of the first application byte on that
stream is not. The control and QPACK streams are opened by the
application, their stream-type prefixes and SETTINGS are written by the
application, and every byte a peer sends on a unidirectional stream
reaches the application unmodified — the leading type varint included.
The transport does not read it, classify it, or discard it.

The negotiated ALPN crosses as opaque bytes on
`MSG_MUX_SESSION_OPENED`. This module performs the negotiation and
never compares the result against a token; selecting HTTP/3 because of
it is the consumer's decision. A consuming `http` module owns that
choice, along with SETTINGS, GOAWAY, QPACK, priority, push policy,
request and response semantics, and WebSocket-over-HTTP/3 extended
CONNECT (RFC 9220) entirely.

An h3 graph wires `quic` to the node's network and `http` to `quic`. As a
workload, whose wiring names the node's network as the role `node_net`:

```yaml
wiring:
  - from: node_net.net_out
    to: quic.net_in
  - from: quic.net_out
    to: node_net.net_in
  - from: quic.app_out
    to: http.net_in
  - from: http.net_out
    to: quic.app_in
```

## Related Documentation

- `protocol_surfaces.md` — the datagram, packet, and mux contracts in
  the surface taxonomy
- `network.md` — the stream contract, drivers, TLS as channel
  transformer
- `security.md` — key custody, certificate handling, trust model
