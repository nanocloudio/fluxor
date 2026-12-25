//! DNS Server PIC Module
//!
//! Resolves configured hostnames locally, forwards everything else to an
//! upstream DNS server (default 8.8.8.8). Two admitted extensions, each off
//! unless its manifest parameter is set: DNS64 synthesis on the forwarding
//! path (`dns64_prefix`) and an authenticated single-zone dynamic-update
//! authority (`update_zone`).
//!
//! The `resolver` variant serves neither dynamic update nor DNSSEC
//! validation and holds none of their tables (the zone generations, the
//! zone file image, the TSIG keys and transaction cache, the trust
//! anchors): an instance that sets `update_zone`, `update_durability`,
//! `update_allow`, `dnssec` or `dnssec_anchor` on it refuses to construct.
//! It is the variant for a graph that resolves and forwards, on an arena
//! where those tables are most of the module.
//!
//! # DNS64 (RFC 6147, non-validating profile, every RFC 6052 prefix length)
//!
//! A native AAAA answer is always preserved, except that an AAAA in the
//! IPv4-mapped range `::ffff:0:0/96` is treated as absent (RFC 6147
//! §5.1.4, the mandatory exclusion), so the A phase synthesizes in its
//! place. The prefix may be any RFC 6052 §2.2 length (/32, /40, /48, /56,
//! /64, /96); the IPv4 address is embedded around the `u` octet exactly as
//! the NAT64 translator embeds it (`cores/nat.rs`, `nat64_embed`). A locally configured A is
//! synthesized into an AAAA at the configured TTL. A forwarded AAAA whose
//! answer is a complete, correlated NOERROR/NODATA — not NXDOMAIN, not an
//! error, not truncated, not a referral, not malformed — starts ONE follow-up
//! A query for the terminal owner in the SAME pending slot, in a second phase
//! with the same absolute deadline. CNAME chains are followed under
//! `MAX_CNAME_HOPS` / `MAX_CHAIN_BYTES` with loop detection; the chain is
//! preserved and only the terminal owner's A RRset is synthesized. A
//! DNAME-derived answer is refused with SERVFAIL. Queries with DO or CD set
//! are forwarded unchanged and never synthesized; a synthesized answer clears
//! AD. The TTL is `min(remaining A TTL, negative-AAAA SOA minimum)`, or the
//! remaining A TTL capped at `DNS64_TTL_CAP_S` without a SOA, with the time
//! spent resolving deducted. Addresses in `dns64_exclude` (default: every
//! non-global IPv4 range) are never translated, and the well-known prefix
//! `64:ff9b::/96` never translates a non-global address whatever the
//! exclusion list says. Each prefix or exclusion publication carries a
//! generation; a pending query keeps the generation it started under and is
//! answered without synthesis if the generation moved beneath it.
//!
//! # Dynamic update (RFC 2136) with TSIG (RFC 8945)
//!
//! One zone (`update_zone`), held as an immutable generation of at most
//! `MAX_ZONE_RRS` records and served authoritatively. Every UPDATE must carry
//! a valid `hmac-sha256` TSIG under a key named in `update_allow`; the key
//! lives in the kernel vault under the label `dns/tsig/<keyname>` and is
//! opened — never generated — from the first steps, asked again while the
//! vault answers `RETRY` (nothing is served meanwhile); a key the vault
//! refuses fails the step. Unsigned requests are REFUSED;
//! a bad key, signature or time answers NOTAUTH with the RFC 8945 TSIG error
//! (BADKEY / BADSIG / BADTIME). The time check uses the kernel's trusted
//! calendar time and fails closed when the clock is untrusted. Prerequisites
//! (all five RFC 2136 §2.4 forms) are evaluated against the current
//! generation; the update section is applied to a candidate copy, and only a
//! candidate that passed every check is published, so any failure leaves the
//! current generation untouched. `update_durability = durable` commits the
//! candidate through the `fs` contract (temp → write → fsync → rename)
//! before acknowledging and recovers the last complete committed generation
//! at construct. Both run as step machines over the non-blocking `fs`
//! contract: `RETRY` is asked again on a later step, `IN_PROGRESS` is
//! re-asked with the identical request, and a commit resumes at the call
//! it stopped on. The response to a durable update is held until the
//! commit is decided; another update arriving meanwhile is dropped
//! unanswered (its client retries, and a retry of the update in flight is
//! answered from the transaction cache once it lands); `volatile` acknowledges immediately and loses the zone on
//! restart. A repeated authenticated transaction (same key and MAC) inside
//! `TXN_RETAIN_MS` — the whole span the signing window admits a message
//! over — is answered from the cached response, and a message signed before
//! the latest its key signed is refused BADTIME, so a captured UPDATE cannot
//! be applied twice.
//!
//! # DNS over TLS (RFC 7858)
//!
//! `upstream_transport = tls | https` forwards on the stream leg (`tls_in` /
//! `tls_out`),
//! which a graph wires through a client-mode `tls`, instead of over UDP/53.
//! `upstream_authority` — `host[:port]`, port 853 when it names none — is
//! dialled with `CMD_CONNECT_TO` from the step rather than from a query, so
//! the connection is up before the first query needs it and a drop is
//! repaired without one; one dial is outstanding at a time and another
//! follows a failure only after `DOT_REDIAL_MS`. Each message is
//! length-prefixed (RFC 1035 §4.2.2, which RFC 7858 adopts unchanged) and
//! one connection is reused across queries.
//!
//! What this protects is the QUERY, which UDP/53 protects not at all: on
//! that path anyone between here and the resolver sees every name looked up
//! and can forge the answer. It is not DNSSEC — the answer is worth what the
//! resolver that gave it is worth.
//!
//! What it does not cover:
//!
//! - **The dial.** A named authority is resolved by whichever provider
//!   terminates the leg (the host resolver under the host net provider, the stub
//!   resolver in `ip`), not here — in the clear on an ordinary graph. A
//!   literal authority needs no such lookup and carries no SNI; either way
//!   the destination address names the upstream to anyone watching.
//! - **Authentication.** This module requires an authority and a wired leg
//!   and refuses to construct without either, but WHETHER the peer is
//!   verified — and against what — is the `tls` instance's `peer_auth` /
//!   `trust` configuration, which is not visible from here. A leg wired to
//!   an instance that verifies nothing is encrypted and unauthenticated, and
//!   nothing in this module can tell.
//!
//! There is no fallback to UDP/53: with no connection up, a forward is
//! refused and its client answered SERVFAIL. The server side keeps answering
//! UDP/53 throughout, and locally configured names are answered as ever.
//! `DNS_MAX_PACKET` is 512 — the UDP ceiling — and as much as this module
//! relays; a TCP answer longer than that, which RFC 7858 permits, is read as
//! far as its head, correlated like any other, answered to its client as
//! truncated, and the rest of it discarded as it arrives, so one large
//! answer costs its own query and nothing else on the connection. A
//! zero-length message, or a body with no room left in `DOT_RX_BYTES`,
//! is lost framing: the connection is closed (`CMD_CLOSE`, so the leg
//! releases its session) and a fresh one dialled.
//!
//! # Supported profile
//!
//! Exactly one question per query (`QDCOUNT == 1`), opcode 0. A local answer is
//! constructed from the query header plus that question; nothing trailing the
//! question is echoed back.
//!
//! # Forwarding correlation
//!
//! A forwarded query carries a CSPRNG-drawn upstream transaction id, never the
//! client's own — two clients that pick the same id stay distinct
//! conversations, and an off-path guess must also match the rest of the tuple.
//! Over UDP it also leaves from the datagram endpoint of its pending slot,
//! which is closed once the slot is released and bound afresh — on a new
//! ephemeral port the provider draws — before the slot is used again, so the
//! source port is as fresh as the id (`UPSTREAM_PORTS`). The pending slot
//! retains the client id and endpoint, the upstream endpoint, the question
//! (QNAME whole, QTYPE, QCLASS), the opcode, and a deadline; an answer is
//! relayed only after reproducing all of them and arriving on the slot's own
//! endpoint, and the slot is released as it is relayed so a duplicate cannot
//! re-fire. Only free slots with a bound endpoint are taken: with every slot
//! live the NEW query is answered SERVFAIL rather than displacing work
//! already accepted.
//!
//! An answer longer than `DNS_MAX_PACKET` — the client's OPT may have
//! advertised 1232 or 4096 bytes; the forwarded copy's is capped at 512, so a
//! truthful upstream truncates such an answer itself — is correlated by its
//! head, consumes its slot and is answered to the client as TC from the
//! question, so the client retries over TCP with its own resolver.
//!
//! # Who may recurse
//!
//! Locally configured names and the update zone are answered to any source.
//! A query that would be forwarded is accepted from a source inside an
//! `allow` prefix, or, with none configured, from the non-global IPv4
//! ranges the node's own workloads are addressed from (the translator's
//! `nat_v4_is_global` test); any other source is answered REFUSED.
//!
//! # Architecture
//!
//! Uses the datagram surface
//! (see `crates/fluxor-abi/src/contracts/net/datagram.rs` and
//! `docs/architecture/protocol_surfaces.md`) over the shared `net_in`/
//! `net_out` channel pair on the IP module:
//!
//! - **Server endpoint** — `CMD_DG_BIND` on port 53 allocates `server_ep`;
//!   inbound client queries arrive as `MSG_DG_RX_FROM` carrying the client
//!   address; replies go out as `CMD_DG_SEND_TO` to the captured client
//!   address.
//! - **Upstream endpoints** — `CMD_DG_BIND` on port 0 (ephemeral) allocates
//!   each of `upstream_eps`, one per pending slot where the provider has the
//!   endpoints for it; a forwarded query goes out as `CMD_DG_SEND_TO` to the
//!   upstream DNS server from its slot's endpoint, the answer arrives on it
//!   as `MSG_DG_RX_FROM`, and the endpoint is closed (`CMD_DG_CLOSE`) and
//!   bound again between queries.
//!
//! Frames share the 3-byte TLV header with net_proto; the registry's
//! `net_tlv` msgset gives each surface its own range of message types, so a
//! shared `net_out` channel carries both contracts unambiguously, and a
//! frame of a type this module does not read is skipped.
//!
//! # Parameters
//!
//! | Tag | Name     | Type | Default    | Description                    |
//! |-----|----------|------|------------|--------------------------------|
//! | 1   | upstream | u32  | 0x08080808 | Upstream DNS IP (LE)           |
//! | 2   | host     | str  | (none)     | "hostname=ip" (a list)         |
//! | 3   | ttl      | u32  | 300        | TTL for local responses (sec)  |
//! | 4   | port     | u16  | 53         | Listen port                    |
//! | 5   | trace_sample_permille | u16 | per-target | `dns.query` head-sampling rate |
//! | 6   | upstream_port | u16 | 53    | Upstream destination port      |
//! | 7   | dns64_prefix | str | (none) | DNS64 prefix, `"<ipv6>/<len>"` text or 16 prefix bytes + length byte; only RFC 6052 lengths (32, 40, 48, 56, 64, 96) with no bits past the length and a zero `u` octet are admitted, anything else refuses construction |
//! | 8   | dns64_exclude | str | non-global | IPv4 range never translated, `"a.b.c.d/n"` (a list, `MAX_DNS64_EXCLUDES`); when absent every non-global range is excluded |
//! | 9   | update_zone | str | (none)   | Zone apex served authoritatively and open to TSIG-signed UPDATE |
//! | 10  | update_durability | u8 enum | (unset) | `volatile` or `durable`; required with `update_zone` |
//! | 11  | update_allow | str | (none)  | `"keyname=name-suffix,TYPE,TYPE"` (a list, `MAX_UPDATE_KEYS`); `*` admits every type. The key is vault label `dns/tsig/<keyname>` |
//! | 12  | update_path | str | dns_zone.fxz | File the durable generation is committed to through the `fs` contract |
//! | 13  | upstream_transport | u8 | udp | `udp` \| `tls` (RFC 7858) \| `https` (RFC 8484) |
//! | 14  | upstream_authority | str | (none) | Encrypted upstream, `host[:port]` (853 for tls, 443 for https); required for both |
//! | 15  | upstream_path | str | /dns-query | DoH endpoint path (RFC 8484 makes it server-specific) |
//! | 16  | dnssec | u8 enum | off | `off` \| `validate`; under `validate` an answer whose signature fails is refused with SERVFAIL. A signed answer is held while its signature verifies, a step's share of the deadline at a time (`DNSSEC_HELD` answers: 1 on the RP2040, 2 on the RP2350, 8 elsewhere; with all taken the answer is refused SERVFAIL). Takes the held table from the heap (`[capacities]`). The RP2040 does not verify ECDSAP384SHA384: an anchor of that algorithm leaves its zone unsigned, relayed without AD |
//! | 17  | dnssec_anchor | str | (none) | Trust anchor, `"<zone> <flags> <protocol> <algorithm> <base64 key>"` (a list, `MAX_ANCHORS`); the key must be the DNSKEY that signs the zone's answers |
//! | 18  | allow | str | non-global | Source prefix entitled to recursion, `"a.b.c.d/n"` (a list, `MAX_ALLOW_PREFIXES`); when absent the non-global IPv4 ranges, where the node's workloads are addressed |

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;
// Bound-endpoint bind lifecycle + addressed send, shared with log_net /
// transport_buffer / quic / dtls. dns composes two: server (port 53) + upstream
// (ephemeral), demuxed by ep_id on one channel.
pub use fluxor_rt::datagram_endpoint::*;

// RFC 6052 address embedding, shared with the NAT64 translator so the two
// synthesise one address for one IPv4 address under one prefix.
use fluxor_sdk::cores::nat as nat_core;
use fluxor_sdk::crypto::pace::Meter;
// The DNS message codec — header, names, question, resource records —
// shared with the `ip` stub resolver.
use dns_wire::*;
use fluxor_abi::contracts::net::dns_wire;

// The stream surface, for DNS-over-TLS: the same `CMD_CONNECT_TO` every
// other connector dials with, so a DoT upstream is named the way every
// other upstream in the family is.
use abi::contracts::net::net_proto;

// DNSSEC validation. Mounted flat, as the crypto it calls is: the validator
// answers a verdict and this module decides what to do about one.
pub use fluxor_sdk::crypto::b64::*;
pub use fluxor_sdk::crypto::ed25519::*;
pub use fluxor_sdk::crypto::hmac::*;
pub use fluxor_sdk::crypto::p256::*;
pub use fluxor_sdk::crypto::p384::*;
pub use fluxor_sdk::crypto::rsa::*;
pub use fluxor_sdk::crypto::sha1::*;
pub use fluxor_sdk::crypto::sha256::*;
pub use fluxor_sdk::crypto::sha384::*;
pub use fluxor_sdk::dnssec::*;

// ============================================================================
// Constants
// ============================================================================

// datagram opcodes / DG_V4_PREFIX / DG_AF_INET come from
// crates/fluxor-rt/src/lib.rs (shared across consumers).

/// Datagram-side frame buffer: one record `net_in` accepts, which also holds
/// every frame this module writes on `net_out`.
const NET_BUF_SIZE: usize = NET_IN_ACCEPTS_RECORD;
const _: () = assert!(NET_OUT_MAX_RECORD <= NET_BUF_SIZE);

/// Maximum local host entries
const MAX_HOSTS: usize = 16;

/// Maximum pending upstream queries
const MAX_PENDING: usize = 8;

/// Upstream datagram endpoints. A forwarded query leaves from the endpoint
/// of its pending slot; the endpoint is closed once the slot is released and
/// bound afresh before the slot is used again, so a query's source port is
/// as fresh as its transaction id and an off-path forger has both to guess.
/// Where the provider has the endpoints for it, that is one per slot. An
/// MCU's `ip` holds a handful of endpoints in all, so there every slot shares
/// one, rebound whenever no query is in flight.
#[cfg(target_arch = "aarch64")]
pub const UPSTREAM_PORTS: usize = MAX_PENDING;
#[cfg(not(target_arch = "aarch64"))]
pub const UPSTREAM_PORTS: usize = 1;

/// Source prefixes `allow` may name as entitled to recursion.
const MAX_ALLOW_PREFIXES: usize = 8;

/// Longest upstream authority, `host[:port]`.
const UPSTREAM_AUTHORITY_MAX: usize = 64;
/// The port RFC 7858 assigns DNS-over-TLS, used when the authority names
/// none.
const DOT_DEFAULT_PORT: u16 = 853;
/// The port RFC 8484 uses, being ordinary HTTPS.
const DOH_DEFAULT_PORT: u16 = 443;
/// `upstream_transport` values.
const TRANSPORT_UDP: u8 = 0;
const TRANSPORT_TLS: u8 = 1;
const TRANSPORT_HTTPS: u8 = 2;
/// Longest DoH endpoint path.
const UPSTREAM_PATH_MAX: usize = 64;
/// Room for the byte string an RRSIG signs. An MCU holds a smaller form:
/// every member repeats the owner name a compressed answer names once, so
/// the form of a 512-byte answer can outgrow it, and an anchored answer
/// whose form does not fit is refused (`Bogus`), never relayed as Secure.
const DNSSEC_SIGNED_MAX: usize = if cfg!(target_arch = "arm") {
    1536
} else {
    4096
};
/// Armv6-M (the RP2040's Cortex-M0+).
const ARMV6M: bool = cfg!(all(target_arch = "arm", not(target_has_atomic = "ptr")));
/// Answers held while their signatures verify, a step's share at a time:
/// one on the RP2040, two on the RP2350, one per pending query where the
/// core verifies a signature within a step.
const DNSSEC_HELD: usize = if !cfg!(target_arch = "arm") {
    MAX_PENDING
} else if ARMV6M {
    1
} else {
    2
};
/// No held answer is under verification.
const HELD_NONE: u8 = u8::MAX;
/// Whether this is the `resolver` variant, which serves neither dynamic
/// update nor DNSSEC validation and holds none of their tables.
const RESOLVER: bool = cfg!(feature = "resolver");

/// Trust anchors a deployment may configure; none in the `resolver`
/// variant.
const MAX_ANCHORS: usize = if RESOLVER { 0 } else { 4 };
/// Longest DNSKEY RDATA an anchor may carry (flags/proto/alg + key).
const MAX_ANCHOR_RDATA: usize = 1028;

/// One configured trust anchor: the zone it speaks for, and the key.
#[derive(Clone, Copy)]
#[repr(C)]
struct TrustAnchor {
    /// Canonical wire-form zone name.
    zone: [u8; MAX_NAME_LEN + 1],
    zone_len: u8,
    rdata: [u8; MAX_ANCHOR_RDATA],
    rdata_len: u16,
}

impl TrustAnchor {}

/// One upstream answer held while its signature verifies: the answer as it
/// arrived, who asked, the signed form built from it, and where in it the
/// signature lies.
#[repr(C)]
struct HeldAnswer {
    pkt: [u8; DNS_MAX_PACKET],
    signed: [u8; DNSSEC_SIGNED_MAX],
    client_ip: u32,
    /// Arrival order: the oldest held answer verifies first.
    seq: u32,
    pkt_len: u16,
    signed_len: u16,
    sig_off: u16,
    sig_len: u16,
    question_end: u16,
    client_id: u16,
    client_port: u16,
    anchor: u8,
    algorithm: u8,
    used: u8,
}

/// What `dnssec: validate` takes from the heap (`[capacities]
/// heap_per_param`, tag 16): the held answers and the one job that
/// verifies them, oldest first.
#[repr(C)]
struct DnssecWork {
    held: [HeldAnswer; DNSSEC_HELD],
    job: RrsigVerifyJob,
    /// The held answer the job is verifying, or `HELD_NONE`.
    active: u8,
    next_seq: u32,
}

/// What the manifest's `[capacities]` charges for `dnssec: validate`,
/// held to the type: a build whose layout changes fails until the manifest
/// is corrected.
const DNSSEC_HEAP_BYTES: usize = match (cfg!(target_arch = "arm"), ARMV6M) {
    (false, _) => 47608,
    (true, true) => 10736,
    (true, false) => 14584,
};
const _: [(); DNSSEC_HEAP_BYTES] = [(); core::mem::size_of::<DnssecWork>()];
/// The heap beside the table: the block's 8-byte header, its rounding to
/// the allocator's 16-byte granularity and the 4-byte canary under
/// `canary_enabled`. The manifest's `[capacities] heap_per_param` `base`.
const HEAP_BASE_BYTES: u32 = 64;
/// Reassembly room for the stream leg: two whole messages and their length
/// prefixes, so a frame carrying the tail of one and the head of the next
/// never has to be refused.
const DOT_RX_BYTES: usize = 2 * (DNS_MAX_PACKET + 2) + DOH_HEAD_BYTES;
/// Room for one HTTP response head. A DoH answer's head is small, but a
/// server may send more headers than the minimum and the reassembly window
/// has to hold a whole one before the body can be found.
const DOH_HEAD_BYTES: usize = 1024;
/// How long after a failed dial before another is attempted. A resolver
/// that redialled every step would turn a refusing upstream into a flood.
const DOT_REDIAL_MS: u32 = 1000;

/// Pending query timeout (milliseconds)
const PENDING_TIMEOUT_MS: u32 = 5000;

/// Draws taken from the CSPRNG when allocating an upstream transaction id
/// before the forward is refused. Each draw is rejected only on collision with
/// a live pending slot, so the bound is reached with negligible probability.
const UPSTREAM_ID_DRAWS: usize = 8;

// ── DNS64 ────────────────────────────────────────────────────────────────

/// Every RFC 6052 §2.2 prefix length is admitted (32, 40, 48, 56, 64, 96),
/// the IPv4 address embedded around the `u` octet as the translator embeds
/// it (`cores/nat.rs`); the whole 16-byte prefix is kept with its length.
const DNS64_PREFIX_BYTES: usize = 16;

/// Configured address exclusions (`dns64_exclude`).
const MAX_DNS64_EXCLUDES: usize = 16;

/// Cap on the synthesized TTL when the negative AAAA answer carried no SOA
/// (RFC 6147 §5.1.7).
const DNS64_TTL_CAP_S: u32 = 600;

/// CNAME hops followed from the question to the terminal owner.
const MAX_CNAME_HOPS: usize = 4;

/// Bytes of re-encoded alias records retained per pending slot for the
/// synthesized answer; a chain past it is refused with SERVFAIL.
const MAX_CHAIN_BYTES: usize = 384;

/// A records of the terminal owner synthesized into one answer.
const MAX_SYNTH_ADDRS: usize = 8;

/// The well-known prefix (RFC 6052 §2.1), which must never translate a
/// non-global IPv4 address.
const DNS64_WELL_KNOWN_PREFIX: [u8; DNS64_PREFIX_BYTES] = nat_core::NAT64_WKP;

/// Pending-slot phases.
const PHASE_RELAY: u8 = 0;
/// A DNS64-eligible AAAA question awaiting its upstream AAAA answer.
const PHASE_AAAA: u8 = 1;
/// The follow-up A question for the terminal owner, in the same slot.
const PHASE_A: u8 = 2;

// ── Dynamic update ───────────────────────────────────────────────────────

/// Records one zone generation holds. Per profile: the host and pi5-class
/// profile serve allocated address space, an MCU serves a handful of hosts;
/// the `resolver` variant serves no zone.
#[cfg(target_arch = "aarch64")]
const MAX_ZONE_RRS: usize = if RESOLVER { 0 } else { 64 };
#[cfg(not(target_arch = "aarch64"))]
const MAX_ZONE_RRS: usize = if RESOLVER { 0 } else { 16 };

/// Records admitted in the prerequisite section and in the update section
/// of one UPDATE message, each.
const MAX_UPDATE_RRS: usize = 32;

/// Longest owner name a zone record may carry (dotted form) and longest
/// RDATA, uncompressed.
const MAX_ZONE_NAME: usize = 128;
const MAX_ZONE_RDATA: usize = 128;

/// TSIG keys admitted through `update_allow`; none in the `resolver`
/// variant.
const MAX_UPDATE_KEYS: usize = if RESOLVER { 0 } else { 4 };

/// Record types one `update_allow` entry may list.
const MAX_ALLOW_TYPES: usize = 8;

/// Widest signing window honoured, whatever fudge the request asks for
/// (RFC 8945 §5.2.3 recommends 300 s).
const MAX_TSIG_FUDGE_S: u64 = 300;

/// The only TSIG algorithm admitted, and its MAC length.
const TSIG_ALG_HMAC_SHA256: &[u8] = b"hmac-sha256";
const TSIG_MAC_LEN: usize = 32;

/// TSIG error codes (RFC 8945 §5.2).
const TSIG_ERR_BADSIG: u16 = 16;
const TSIG_ERR_BADKEY: u16 = 17;
const TSIG_ERR_BADTIME: u16 = 18;

/// Authenticated transactions whose response is retained (none in the
/// `resolver` variant), and for how long: the whole span a signed message
/// is acceptable over, `MAX_TSIG_FUDGE_S` either side of its `time_signed`,
/// so a retained transaction outlives every replay of it the time check
/// would admit. Beside the cache each key keeps the latest `time_signed` it
/// accepted; a message signed earlier is refused BADTIME, so the cache only
/// has to retain the transactions of that one second.
const MAX_TXN_CACHE: usize = if RESOLVER { 0 } else { 4 };
const TXN_RETAIN_MS: u32 = 600_000;
const _: () = assert!(TXN_RETAIN_MS as u64 == 2 * MAX_TSIG_FUDGE_S * 1000);

/// Longest committed-generation file path.
const MAX_ZONE_PATH: usize = 96;

/// The committed-generation file: magic, generation, count, records, digest.
const ZONE_FILE_MAGIC: [u8; 4] = *b"FXDZ";
const ZONE_RECORD_MAX: usize = 1 + MAX_ZONE_NAME + 2 + 2 + 4 + 2 + MAX_ZONE_RDATA;
const MAX_ZONE_FILE: usize = 4 + 4 + 2 + MAX_ZONE_RRS * ZONE_RECORD_MAX + 4;

/// `fs` calls one step may issue for the commit or the recovery. Each call
/// is decided now or answers `RETRY`/`IN_PROGRESS`, which ends the step's
/// share; the bound keeps a run of short counts from monopolising a step.
const MAX_ZIO_CALLS_PER_STEP: usize = 64;

/// A commit not decided within this long is refused SERVFAIL, unless its
/// `RENAME` was taken (`IN_PROGRESS`): that one is awaited to its decision,
/// since abandoning it would answer SERVFAIL for a generation that lands.
const COMMIT_DEADLINE_MS: u32 = 10_000;

/// The echoed header and zone section of the update whose response waits
/// on the commit: a 12-byte header, a wire name and type + class.
const PEND_Q_MAX: usize = DNS_HEADER_LEN + MAX_NAME_LEN + 1 + 4;

/// Phases of the zone file I/O machine (`zio_phase`). Recovery runs before
/// `durable_ready`, the commit after it, so the two never overlap.
const ZIO_IDLE: u8 = 0;
const ZIO_REC_OPEN: u8 = 1;
const ZIO_REC_READ: u8 = 2;
const ZIO_REC_PROBE: u8 = 3;
const ZIO_COM_UNLINK: u8 = 10;
const ZIO_COM_OPEN: u8 = 11;
const ZIO_COM_WRITE: u8 = 12;
const ZIO_COM_FSYNC: u8 = 13;
const ZIO_COM_CLOSE: u8 = 14;
const ZIO_COM_RENAME: u8 = 15;

/// `evaluate_update`'s answer when the candidate is ready and the durable
/// commit has to run before the rcode is known.
const RCODE_COMMIT_PENDING: u16 = 0xFFFF;

/// Vault label prefix for TSIG keys: `dns/tsig/<keyname>`.
const TSIG_LABEL_PREFIX: &[u8] = b"dns/tsig/";
/// Longest vault label (`key_vault::MAX_LABEL`).
const MAX_VAULT_LABEL: usize = 64;

/// Durability modes (`update_durability`).
const DURABILITY_UNSET: u8 = 0;
const DURABILITY_VOLATILE: u8 = 1;
const DURABILITY_DURABLE: u8 = 2;

/// Scratch for TSIG MAC input: the message plus the TSIG variables.
const MAC_INPUT_MAX: usize = 2 + TSIG_MAC_LEN + DNS_MAX_PACKET + 2 * (MAX_ZONE_NAME + 2) + 32;

// ============================================================================
// Parameter Definitions
// ============================================================================

mod params_def {
    use super::p_u16;
    use super::p_u32;
    use super::p_u8;
    use super::DnsState;

    fluxor_rt::define_params! {
        DnsState;

        1, upstream, u32, 0x08080808
            => |s, d, len| { s.upstream_ip = p_u32(d, len, 0, 0x08080808); };

        2, host, str, 0
            => |s, d, len| {
                for e in super::list_elements(d, len) {
                    super::parse_host_entry(s, e.as_ptr(), e.len());
                }
            };

        3, ttl, u32, 300
            => |s, d, len| { s.ttl = p_u32(d, len, 0, 300); };

        4, port, u16, 53
            => |s, d, len| { s.listen_port = p_u16(d, len, 0, 53); };

        // Head-sampling rate (per-mille, 0..=1000) for `dns.query` spans. The
        // default is the sentinel `0xFFFF` ("unset") so `module_new` can apply
        // the per-target default (aarch64 50‰ / MCU 0‰) only when no explicit
        // value was supplied — set_defaults would otherwise clobber it.
        5, trace_sample_permille, u16, 0xFFFF
            => |s, d, len| { s.sample_permille = p_u16(d, len, 0, 0xFFFF); };

        // Destination port for forwarded (upstream) queries. Lets the
        // upstream be a delegation listener on a non-standard port;
        // default remains standard DNS.
        6, upstream_port, u16, 53
            => |s, d, len| { s.upstream_port = p_u16(d, len, 0, 53); };

        // DNS64 prefix; absent means no synthesis at all.
        7, dns64_prefix, str, 0
            => |s, d, len| { super::parse_dns64_prefix(s, d, len); };

        // IPv4 ranges never translated (a list).
        8, dns64_exclude, str, 0
            => |s, d, len| {
                for e in super::list_elements(d, len) {
                    super::parse_dns64_exclude(s, e.as_ptr(), e.len());
                }
            };

        // The one zone served authoritatively and open to UPDATE.
        9, update_zone, str, 0
            => |s, d, len| { super::parse_update_zone(s, d, len); };

        // Whether a published generation survives a restart. Required with
        // `update_zone`; there is no default because the choice is the
        // operator's to record.
        10, update_durability, u8, 0, enum { volatile=1, durable=2 }
            => |s, d, len| { s.update_durability = p_u8(d, len, 0, 0); };

        // TSIG key admission: "keyname=name-suffix,TYPE,..." (a list).
        11, update_allow, str, 0
            => |s, d, len| {
                for e in super::list_elements(d, len) {
                    super::parse_update_allow(s, e.as_ptr(), e.len());
                }
            };

        // Committed-generation file for durable mode.
        12, update_path, str, 0
            => |s, d, len| { super::parse_update_path(s, d, len); };

        // Forward over DNS-over-TLS (RFC 7858) instead of UDP/53: the
        // upstream is dialled on the module's stream leg, which a graph
        // wires through `tls`, and each message is length-prefixed. There is
        // no fallback to UDP/53 — with no connection the forward is refused
        // and the client answered SERVFAIL.
        //
        // What this buys is confidentiality and integrity of the QUERY,
        // which UDP/53 has neither of: on that path anyone between here and
        // the resolver sees every name looked up and can forge the answer.
        // It is not DNSSEC. Whether the peer is also AUTHENTICATED is the
        // `tls` instance's `peer_auth` / `trust` configuration and not
        // something this module can see; encrypted is not authenticated.
        // `https` (RFC 8484) is the same stream leg carrying one HTTP POST
        // per query instead of a length prefix. One parameter and not a
        // flag per transport: a flag each would let a deployment ask for
        // two at once and mean nothing by it.
        13, upstream_transport, u8, 0,
            enum { udp=0, tls=1, https=2 }
            => |s, d, len| { s.upstream_transport = p_u8(d, len, 0, 0); };

        // The upstream's authority, `host[:port]`, for the dial and
        // therefore for the identity the `tls` leg expects of its peer. A
        // name or an IP literal is accepted (`net_proto::Target::parse`
        // decides which); a name is resolved by the provider at the far end
        // of the leg, not here. Required under either encrypted transport,
        // because a
        // dial needs a destination — the check is that it is present, not
        // that it is a name.
        14, upstream_authority, str, 0, max super::UPSTREAM_AUTHORITY_MAX
            => |s, d, len| { super::parse_upstream_authority(s, d, len); };

        // The DoH endpoint's path. RFC 8484 makes this server-specific:
        // `/dns-query` is what the well-known resolvers answer on and the
        // default here, but it is not a constant anyone may assume.
        15, upstream_path, str, 0, max super::UPSTREAM_PATH_MAX
            => |s, d, len| { super::parse_upstream_path(s, d, len); };

        // Validate the DNSSEC signatures on forwarded answers.
        //
        // `validate` is fail-CLOSED for what it can judge: an answer whose
        // signature fails against an anchored zone's key is SERVFAIL, never
        // passed on. A validator that forwards what it could not verify
        // produces the same logs as one that works, and tells an operator
        // nothing.
        //
        // The other half is worth saying plainly: an answer this cannot
        // judge — an unanchored signer, or one arriving with no signature
        // at all — is relayed, without the AD bit. Nothing here detects an
        // upstream that strips signatures from a zone it has no anchor
        // for, because with no DS chain there is nothing to detect it
        // with.
        //
        // What it can validate is bounded by `dnssec_anchor`: see there.
        16, dnssec, u8, 0,
            enum { off=0, validate=1 }
            => |s, d, len| { s.dnssec = p_u8(d, len, 0, 0); };

        // A zone's key, as an anchor. A list; presentation format, the
        // same text `dig DNSKEY` prints:
        //
        //     "example.com. 257 3 13 <base64 key>"
        //
        // An answer is validated when its signer is a zone anchored here.
        // Signatures for any other zone are NOT validated and NOT claimed
        // as validated — the answer goes through without the AD bit, which
        // is what `Indeterminate` means on the wire.
        //
        // The key must be the one the zone SIGNS ITS ANSWERS with, because
        // no DS or DNSKEY chain is walked: the anchor is used directly as
        // the verifying key. A zone that signs with a separate ZSK is
        // anchored by that ZSK, not by the KSK a DS points at. Anchoring
        // the wrong key of a pair does not fail quietly — every answer for
        // the zone becomes Bogus and is refused.
        //
        // One anchor per zone is consulted: the first that matches the
        // signer. Two entries for one zone do not make a rollover work.
        17, dnssec_anchor, str, 0
            => |s, d, len| {
                for e in super::list_elements(d, len) {
                    super::parse_dnssec_anchor(s, e.as_ptr(), e.len());
                }
            };

        // Who may recurse: a source prefix, `"a.b.c.d/n"` (a list,
        // `MAX_ALLOW_PREFIXES`). A query from any other source is answered
        // locally when a configured host or the update zone answers it, and
        // REFUSED when it would have to be forwarded. With no entry the
        // forwarder serves the node's own workloads: sources in the
        // non-global IPv4 ranges (the translator's `nat_v4_is_global` test —
        // private, loopback, link-local, shared address space), which is
        // where a node's workloads are addressed from. `0.0.0.0/0` makes
        // the resolver open on purpose.
        18, allow, str, 0
            => |s, d, len| {
                for e in super::list_elements(d, len) {
                    super::parse_allow(s, e.as_ptr(), e.len());
                }
            };
    }
}

// ============================================================================
// Data structures
// ============================================================================

#[derive(Clone, Copy)]
#[repr(C)]
struct HostEntry {
    name_hash: u32,
    ip: u32,
    name_len: u8,
    _pad: [u8; 3],
    name: [u8; MAX_NAME_LEN + 1],
}

impl HostEntry {}

/// One forwarded query awaiting its upstream answer.
///
/// The correlation key on the wire is `upstream_id` — drawn from the CSPRNG,
/// never the client's own id — so two clients that pick the same id remain
/// distinct conversations. Everything an answer must reproduce before it is
/// relayed is retained here: the upstream endpoint it must come from, the
/// question it must repeat, and the client endpoint plus original id it is
/// rewritten for.
#[derive(Clone, Copy)]
#[repr(C)]
struct PendingQuery {
    /// Transaction id used towards the upstream resolver.
    upstream_id: u16,
    /// Transaction id the client chose, restored into the relayed answer.
    client_id: u16,
    client_port: u16,
    qtype: u16,
    qclass: u16,
    upstream_port: u16,
    client_ip: u32,
    upstream_ip: u32,
    /// `fnv1a_lower` over the dotted lowercase QNAME of the forwarded question.
    qname_hash: u32,
    /// Wall-clock millisecond deadline; the slot is dead once it passes.
    /// Fixed when the query is accepted: the DNS64 second phase runs against
    /// the same deadline.
    deadline_ms: u32,
    /// When the query was accepted, for the DNS64 TTL accounting.
    start_ms: u32,
    /// DNS64 generation the query was accepted under.
    dns64_gen: u32,
    /// Negative-AAAA SOA minimum from the first phase, when `has_soa`.
    neg_ttl: u32,
    opcode: u8,
    active: u8,
    /// `PHASE_RELAY`, `PHASE_AAAA` or `PHASE_A`.
    phase: u8,
    has_soa: u8,
    /// The client's original flags word (its RD bit is echoed).
    client_flags: u16,
    /// Bytes of `chain` in use and the alias records they encode.
    chain_len: u16,
    chain_rrs: u8,
    qname_len: u8,
    term_len: u8,
    _pad: u8,
    /// The client's QNAME, dotted lowercase.
    qname: [u8; MAX_NAME_LEN + 1],
    /// The terminal owner after alias resolution (equals `qname` without a
    /// chain).
    term: [u8; MAX_NAME_LEN + 1],
    /// Alias records re-encoded uncompressed for the synthesized answer.
    chain: [u8; MAX_CHAIN_BYTES],
}

impl PendingQuery {
    const fn empty() -> Self {
        Self {
            upstream_id: 0,
            client_id: 0,
            client_port: 0,
            qtype: 0,
            qclass: 0,
            upstream_port: 0,
            client_ip: 0,
            upstream_ip: 0,
            qname_hash: 0,
            deadline_ms: 0,
            start_ms: 0,
            dns64_gen: 0,
            neg_ttl: 0,
            opcode: 0,
            active: 0,
            phase: PHASE_RELAY,
            has_soa: 0,
            client_flags: 0,
            chain_len: 0,
            chain_rrs: 0,
            qname_len: 0,
            term_len: 0,
            _pad: 0,
            qname: [0; MAX_NAME_LEN + 1],
            term: [0; MAX_NAME_LEN + 1],
            chain: [0; MAX_CHAIN_BYTES],
        }
    }
}

/// One record of a zone generation. Names are dotted lowercase; RDATA is
/// uncompressed wire format.
#[derive(Clone, Copy)]
#[repr(C)]
struct ZoneRr {
    rtype: u16,
    rclass: u16,
    ttl: u32,
    rdlen: u8,
    name_len: u8,
    _pad: [u8; 2],
    name: [u8; MAX_ZONE_NAME],
    rdata: [u8; MAX_ZONE_RDATA],
}

impl ZoneRr {
    const fn empty() -> Self {
        Self {
            rtype: 0,
            rclass: 0,
            ttl: 0,
            rdlen: 0,
            name_len: 0,
            _pad: [0; 2],
            name: [0; MAX_ZONE_NAME],
            rdata: [0; MAX_ZONE_RDATA],
        }
    }
}

/// An immutable zone generation. A candidate is built as a copy, checked
/// whole, and published by replacing the current one.
#[derive(Clone, Copy)]
#[repr(C)]
struct Zone {
    generation: u32,
    count: u16,
    _pad: [u8; 2],
    rrs: [ZoneRr; MAX_ZONE_RRS],
}

impl Zone {
    const fn empty() -> Self {
        Self {
            generation: 0,
            count: 0,
            _pad: [0; 2],
            rrs: [ZoneRr::empty(); MAX_ZONE_RRS],
        }
    }
}

/// One `update_allow` entry: a TSIG key name, the vault handle it opened
/// to (or -1 when the vault holds no such key), and what it may change.
#[derive(Clone, Copy)]
#[repr(C)]
struct TsigKey {
    handle: i32,
    name_len: u8,
    suffix_len: u8,
    type_count: u8,
    /// `1` when the entry admits every record type (`*`).
    any_type: u8,
    /// The latest `time_signed` accepted under this key. A message signed
    /// earlier is a replay or out of order, and is refused BADTIME either
    /// way; one signed in the same second is admitted only while the
    /// transaction cache can retain it.
    last_time_signed: u64,
    types: [u16; MAX_ALLOW_TYPES],
    /// Key name, dotted lowercase, no trailing dot.
    name: [u8; MAX_ZONE_NAME],
    /// Owner-name suffix the key may change, dotted lowercase.
    suffix: [u8; MAX_ZONE_NAME],
}

impl TsigKey {
    const fn empty() -> Self {
        Self {
            handle: -1,
            name_len: 0,
            suffix_len: 0,
            type_count: 0,
            any_type: 0,
            last_time_signed: 0,
            types: [0; MAX_ALLOW_TYPES],
            name: [0; MAX_ZONE_NAME],
            suffix: [0; MAX_ZONE_NAME],
        }
    }
}

/// A retained authenticated transaction: the request MAC that identifies a
/// retry, and the response it was answered with.
#[derive(Clone, Copy)]
#[repr(C)]
struct TxnEntry {
    /// The request's `time_signed`: an entry signed before its key's
    /// `last_time_signed` is already refused by that mark and may be
    /// displaced; one signed in that very second is what the cache is for.
    time_signed: u64,
    stored_ms: u32,
    reply_len: u16,
    key_idx: u8,
    live: u8,
    mac: [u8; TSIG_MAC_LEN],
    reply: [u8; DNS_MAX_PACKET],
}

impl TxnEntry {
    const fn empty() -> Self {
        Self {
            time_signed: 0,
            stored_ms: 0,
            reply_len: 0,
            key_idx: 0,
            live: 0,
            mac: [0; TSIG_MAC_LEN],
            reply: [0; DNS_MAX_PACKET],
        }
    }
}

/// A verified TSIG record on an UPDATE request.
#[derive(Clone, Copy)]
struct TsigInfo {
    /// Offset where the TSIG RR starts: the signed message ends here.
    tsig_off: usize,
    key_idx: usize,
    time_signed: u64,
    fudge: u16,
    orig_id: u16,
    mac: [u8; TSIG_MAC_LEN],
}

/// Outcome of checking an UPDATE request's TSIG (RFC 8945 §5.2).
#[derive(Clone, Copy, PartialEq)]
enum TsigVerdict {
    /// No TSIG record: the request is unauthenticated.
    Absent,
    /// A TSIG record that does not parse.
    Malformed,
    BadKey,
    BadSig,
    /// Outside the signing window, or no trusted clock to check it with.
    BadTime,
    Ok,
}

/// The question a response must repeat exactly to be accepted.
#[derive(Clone, Copy)]
struct Question {
    qname_hash: u32,
    qtype: u16,
    qclass: u16,
    /// Offset of the first byte after the question section.
    end: usize,
}

/// Who asked: the client's query id and the address the answer goes to.
#[derive(Clone, Copy)]
struct ClientQuery {
    id: u16,
    ip: u32,
    port: u16,
}

/// What an upstream exchange is keyed on besides its question: the id the
/// query carried upstream and its opcode.
#[derive(Clone, Copy)]
struct UpstreamKey {
    id: u16,
    opcode: u8,
}

/// Where an upstream answer arrived from: the sender and, over UDP, the
/// endpoint it came in on (`None` for the stream leg).
#[derive(Clone, Copy)]
struct UpstreamSource {
    ip: u32,
    port: u16,
    ep: Option<u8>,
}

/// An UPDATE's zone section (RFC 2136 §2.3): the zone's name, its type and
/// class, and the offset of the first byte after it.
#[derive(Clone, Copy)]
struct ZoneSection<'a> {
    name: &'a [u8],
    qtype: u16,
    qclass: u16,
    end: usize,
}

/// True once `deadline_ms` has passed, wrap-safe over the 32-bit millisecond
/// clock.
#[inline(always)]
fn deadline_passed(now_ms: u32, deadline_ms: u32) -> bool {
    (now_ms.wrapping_sub(deadline_ms) as i32) >= 0
}

// ============================================================================
// State
// ============================================================================

#[repr(C)]
struct DnsState {
    syscalls: *const SyscallTable,
    net_in_chan: i32,
    net_out_chan: i32,

    upstream_ip: u32,
    /// Destination port for forwarded queries. Default 53; configurable so a
    /// host authority resolver on a non-standard port can be the upstream.
    upstream_port: u16,
    ttl: u32,
    listen_port: u16,
    host_count: u8,

    /// Datagram endpoints (shared `datagram_endpoint` core). `server_ep` binds
    /// `listen_port` for client queries; `upstream_eps[i]` binds an ephemeral
    /// port to forward from and receive on for the pending slots that map to
    /// it (`slot % UPSTREAM_PORTS`). They share one channel and are demuxed
    /// by the provider-assigned ep_id; bound one at a time (server first),
    /// since every bind carries the same tag and asks for port 0.
    server_ep: DatagramEndpoint,
    upstream_eps: [DatagramEndpoint; UPSTREAM_PORTS],
    /// `1` once an endpoint has carried a query: it is closed as soon as no
    /// slot on it is live, and bound again before the next.
    upstream_retire: [u8; UPSTREAM_PORTS],
    /// `1` once the first upstream endpoint bound: the module is serving.
    serving: u8,
    /// Sources entitled to recursion (`allow`), `(network, mask)` in host
    /// order; none means the non-global ranges.
    allow: [(u32, u32); MAX_ALLOW_PREFIXES],
    allow_count: u8,

    // ── DNS over TLS (RFC 7858) ──
    /// How a forwarded query travels: `udp`, `tls` (RFC 7858) or `https`
    /// (RFC 8484). The two encrypted modes share the stream leg.
    upstream_transport: u8,
    /// The upstream's authority, `host[:port]` — a name or an IP literal —
    /// dialled on the stream leg. 853 is the port a value naming none gets.
    upstream_authority: [u8; UPSTREAM_AUTHORITY_MAX],
    upstream_authority_len: u8,
    /// The DoH endpoint's path; empty means `/dns-query`.
    upstream_path: [u8; UPSTREAM_PATH_MAX],
    upstream_path_len: u8,
    /// An `upstream_authority` or `upstream_path` longer than its field: the
    /// instance refuses to construct rather than dial a clipped one.
    upstream_oversize: bool,

    // ── DNSSEC ──
    /// `off` or `validate`.
    dnssec: u8,
    /// Configured trust anchors: a zone name in canonical wire form and the
    /// DNSKEY RDATA it is anchored by.
    anchors: [TrustAnchor; MAX_ANCHORS],
    anchor_count: u8,
    /// Set when an `update_allow` or `dnssec_anchor` entry arrives on the
    /// `resolver` variant, which holds no table for either.
    unserved: u8,
    /// Answers validated, and answers refused for failing validation. The
    /// second is the one to alert on: it is a broken zone or an attack.
    dnssec_secure: u32,
    dnssec_bogus: u32,
    /// Answers refused SERVFAIL because every held slot was taken.
    dnssec_held_full: u32,
    /// The held answers and the job verifying them, from the heap under
    /// `dnssec: validate`; null otherwise.
    dnssec_work: *mut DnssecWork,
    /// This core's clock, which sizes the step's meter.
    sys_hz: u32,
    /// A host test's meter for the verification, in instructions a step
    /// (`u32::MAX`: the step deadline's, as on the target).
    #[cfg(feature = "host-test")]
    dnssec_pace: u32,
    /// Steps in which a verification ran a unit.
    #[cfg(feature = "host-test")]
    dnssec_job_steps: u32,
    /// A copy of an answer being refused, with the client's transaction id
    /// stamped on. Separate from `tx_buf` because that is where the refusal
    /// is BUILT, and a builder must not read from what it is writing to.
    fail_buf: [u8; DNS_MAX_PACKET],
    /// The stream leg: a graph wires these through `tls` to the network.
    tls_in_chan: i32,
    tls_out_chan: i32,
    /// The connection to the upstream, when there is one.
    dot_conn_id: u16,
    dot_present: u8,
    /// 1 while a CMD_CONNECT_TO is outstanding, so only one is issued.
    dot_connecting: u8,
    /// The last dial made, which its answer names.
    dot_asked: net_proto::Dial,
    /// When the last dial was attempted, so a refused upstream is retried at
    /// a distance rather than every step.
    dot_attempt_ms: u32,
    /// Length-prefixed bytes received but not yet a whole message. DoT is a
    /// byte stream, so a message may arrive in pieces and two may arrive in
    /// one frame.
    dot_rx: [u8; DOT_RX_BYTES],
    dot_rx_len: u16,
    /// Bytes of the current stream message still to discard: the tail of an
    /// answer longer than `DNS_MAX_PACKET`, whose head was correlated and
    /// whose client was answered TC. The connection outlives the answer.
    dot_skip: u32,
    /// Queries sent and answers taken over the stream leg, for the heartbeat.
    dot_sent: u32,
    dot_received: u32,

    // ── DNS64 ──
    /// `1` when `dns64_prefix` is configured and valid.
    dns64_enabled: u8,
    /// `1` when the configured prefix failed validation; construction is
    /// refused.
    dns64_bad: u8,
    /// `1` under the well-known prefix, which always excludes non-global IPv4.
    dns64_wkp: u8,
    dns64_exclude_count: u8,
    dns64_prefix: [u8; DNS64_PREFIX_BYTES],
    /// The prefix's length in bits (RFC 6052 §2.2).
    dns64_prefix_len: u8,
    /// Published generation of the prefix/exclusion configuration.
    dns64_generation: u32,
    /// `(network, mask)` in host order.
    dns64_exclude: [(u32, u32); MAX_DNS64_EXCLUDES],

    // ── Dynamic update ──
    update_enabled: u8,
    update_durability: u8,
    /// `1` once the storage provider answered `CAPS` with the write surface and
    /// the committed generation was loaded; durable updates before that are
    /// refused SERVFAIL.
    durable_ready: u8,
    update_zone_len: u8,
    update_path_len: u8,
    key_count: u8,
    _pad_u: [u8; 2],
    update_zone: [u8; MAX_ZONE_NAME],
    update_path: [u8; MAX_ZONE_PATH],
    keys: [TsigKey; MAX_UPDATE_KEYS],
    zone: Zone,
    candidate: Zone,
    txn_cache: [TxnEntry; MAX_TXN_CACHE],
    /// Serialization scratch for the committed-generation file.
    zone_file: [u8; MAX_ZONE_FILE],
    /// The zone file I/O machine: phase, the `fs` handle it holds (-1 for
    /// none), bytes the file holds / has moved, and for the commit when it
    /// began and whether its current call was taken (`IN_PROGRESS`).
    zio_phase: u8,
    zio_taken: u8,
    _pad_z: [u8; 2],
    zio_file: i32,
    zio_len: u32,
    zio_done: u32,
    zio_start_ms: u32,
    /// The update waiting on the commit: client endpoint, its TSIG, and its
    /// header + zone section to echo.
    pend_ip: u32,
    pend_port: u16,
    pend_q_len: u16,
    pend_info: TsigInfo,
    pend_q: [u8; PEND_Q_MAX],
    /// Updates dropped because a commit was in flight.
    updates_deferred: u32,
    /// TSIG MAC-input scratch.
    mac_buf: [u8; MAC_INPUT_MAX],

    // Statistics
    queries_local: u32,
    queries_forwarded: u32,
    /// Upstream datagrams refused by correlation: wrong source endpoint, no
    /// QR bit, unexpected opcode, unparsable or mismatched question, unknown /
    /// expired transaction id, or a duplicate arriving after the first answer
    /// was consumed.
    upstream_drops: u32,
    /// Client queries refused with SERVFAIL because every pending slot was
    /// live, or because no upstream transaction id could be drawn.
    forward_refusals: u32,
    /// Forwards answered REFUSED because the source is not entitled to
    /// recursion (`allow`).
    recursion_refused: u32,
    /// Upstream answers longer than this module relays, answered to their
    /// clients as truncated.
    answers_truncated: u32,

    // Module-scope telemetry: cumulative byte counters + last emit timestamp
    // (cadence gated on the wallclock since dns has no per-step counter).
    tlm: TlmCounters,
    tlm_last_ms: u64,
    /// [`tlm_mark`] when the metrics were last emitted: the next emit is due
    /// only once it moves.
    tlm_emitted_mark: u32,
    /// Head-sampling rate (per-mille) for `dns.query` spans. Per-target
    /// default: 50‰ on aarch64 (pi5-class), 0‰ on MCUs. Decided per query
    /// from its minted trace id.
    sample_permille: u16,

    // Host table
    hosts: [HostEntry; MAX_HOSTS],

    // Pending upstream queries
    pending: [PendingQuery; MAX_PENDING],

    // Net protocol frame buffer (shared for TX)
    net_buf: [u8; NET_BUF_SIZE],

    // DNS packet work buffer
    tx_buf: [u8; DNS_MAX_PACKET],
}

impl DnsState {
    fn init(&mut self, syscalls: *const SyscallTable) {
        self.syscalls = syscalls;
        self.net_in_chan = -1;
        self.net_out_chan = -1;
        self.upstream_ip = 0x08080808; // 8.8.8.8
        self.upstream_port = 53;
        self.ttl = 300;
        self.listen_port = 53;
        self.host_count = 0;
        self.server_ep = DatagramEndpoint::new();
        self.upstream_eps = [DatagramEndpoint::new(); UPSTREAM_PORTS];
        self.upstream_retire = [0; UPSTREAM_PORTS];
        self.serving = 0;
        self.allow = [(0, 0); MAX_ALLOW_PREFIXES];
        self.allow_count = 0;
        self.upstream_transport = TRANSPORT_UDP;
        self.upstream_authority_len = 0;
        self.upstream_path_len = 0;
        self.upstream_oversize = false;
        self.dnssec = 0;
        self.anchor_count = 0;
        self.unserved = 0;
        self.dnssec_secure = 0;
        self.dnssec_bogus = 0;
        self.dnssec_held_full = 0;
        self.dnssec_work = core::ptr::null_mut();
        self.sys_hz = 0;
        #[cfg(feature = "host-test")]
        {
            self.dnssec_pace = u32::MAX;
            self.dnssec_job_steps = 0;
        }
        self.tls_in_chan = -1;
        self.tls_out_chan = -1;
        self.dot_conn_id = 0;
        self.dot_present = 0;
        self.dot_connecting = 0;
        self.dot_asked = net_proto::Dial::none(net_proto::REQUESTER_TAG_NONE);
        self.dot_attempt_ms = 0;
        self.dot_rx_len = 0;
        self.dot_skip = 0;
        self.dot_sent = 0;
        self.dot_received = 0;
        self.queries_local = 0;
        self.queries_forwarded = 0;
        self.upstream_drops = 0;
        self.forward_refusals = 0;
        self.recursion_refused = 0;
        self.answers_truncated = 0;
        let mut i = 0;
        while i < MAX_PENDING {
            self.pending[i] = PendingQuery::empty();
            i += 1;
        }
        self.dns64_enabled = 0;
        self.dns64_bad = 0;
        self.dns64_wkp = 0;
        self.dns64_exclude_count = 0;
        self.dns64_prefix = [0; DNS64_PREFIX_BYTES];
        self.dns64_prefix_len = 0;
        self.dns64_generation = 1;
        self.dns64_exclude = [(0, 0); MAX_DNS64_EXCLUDES];
        self.update_enabled = 0;
        self.update_durability = DURABILITY_UNSET;
        self.durable_ready = 0;
        self.update_zone_len = 0;
        self.update_path_len = 0;
        self.key_count = 0;
        for k in self.keys.iter_mut() {
            *k = TsigKey::empty();
        }
        self.zone = Zone::empty();
        self.candidate = Zone::empty();
        self.zio_phase = ZIO_IDLE;
        self.zio_taken = 0;
        self.zio_file = -1;
        self.zio_len = 0;
        self.zio_done = 0;
        self.zio_start_ms = 0;
        self.pend_ip = 0;
        self.pend_port = 0;
        self.pend_q_len = 0;
        self.pend_info = TsigInfo {
            tsig_off: 0,
            key_idx: 0,
            time_signed: 0,
            fudge: 0,
            orig_id: 0,
            mac: [0; TSIG_MAC_LEN],
        };
        self.updates_deferred = 0;
        for e in self.txn_cache.iter_mut() {
            *e = TxnEntry::empty();
        }
        self.tlm = TlmCounters::new();
        self.tlm_last_ms = 0;
        self.tlm_emitted_mark = 0;
        // `sample_permille` is resolved in `module_new` after param parsing
        // (set_defaults would clobber any value set here), via the
        // `trace_sample_permille` param's `0xFFFF` "unset" sentinel.
    }

    #[inline(always)]
    unsafe fn sys(&self) -> &SyscallTable {
        &*self.syscalls
    }
}

// ============================================================================
// FNV-1a hash (32-bit, lowercase variant)
// ============================================================================

/// FNV-1a hash over raw pointer data, lowercasing ASCII.
unsafe fn fnv1a_lower(data: *const u8, len: usize) -> u32 {
    let mut h: u32 = 0x811c9dc5;
    let mut i = 0;
    while i < len {
        let mut b = *data.add(i);
        if b.is_ascii_uppercase() {
            b += 32;
        }
        h ^= b as u32;
        h = h.wrapping_mul(0x01000193);
        i += 1;
    }
    h
}

// ============================================================================
// Helpers
// ============================================================================

#[inline(always)]
unsafe fn log_info(s: &DnsState, msg: &[u8]) {
    dev_log(s.sys(), 3, msg.as_ptr(), msg.len());
}

/// The elements of a list param's value: a graph's list arrives as one
/// string, its elements parted by `LIST_SEPARATOR`, split here in place.
unsafe fn list_elements<'a>(d: *const u8, len: usize) -> ListItems<'a> {
    if d.is_null() || len == 0 {
        return list_items(&[]);
    }
    list_items(core::slice::from_raw_parts(d, len))
}

/// Parse a "hostname=ip" string and add to host table.
unsafe fn parse_host_entry(s: &mut DnsState, data: *const u8, len: usize) {
    if len == 0 || s.host_count as usize >= MAX_HOSTS {
        return;
    }

    // Find '=' separator
    let mut eq_pos = 0usize;
    let mut found = false;
    while eq_pos < len {
        if *data.add(eq_pos) == b'=' {
            found = true;
            break;
        }
        eq_pos += 1;
    }
    if !found || eq_pos == 0 || eq_pos + 1 >= len {
        return;
    }

    let name_len = eq_pos.min(MAX_NAME_LEN);
    let ip = parse_ipv4(data.add(eq_pos + 1), len - eq_pos - 1);
    if ip == 0 {
        return;
    }

    let idx = s.host_count as usize;
    let entry = &mut *s.hosts.as_mut_ptr().add(idx);

    // Copy name, lowercased
    let mut i = 0;
    while i < name_len {
        let mut b = *data.add(i);
        if b.is_ascii_uppercase() {
            b += 32;
        }
        *entry.name.as_mut_ptr().add(i) = b;
        i += 1;
    }
    entry.name_len = name_len as u8;
    entry.ip = ip;
    entry.name_hash = fnv1a_lower(data, name_len);

    s.host_count += 1;
}

/// Parse "a.b.c.d" IPv4 address from raw bytes. Returns IP in network byte order.
unsafe fn parse_ipv4(data: *const u8, len: usize) -> u32 {
    let mut octets = [0u8; 4];
    let op = octets.as_mut_ptr();
    let mut octet_idx = 0usize;
    let mut val: u16 = 0;
    let mut i = 0;

    while i < len {
        let b = *data.add(i);
        if b == b'.' {
            if octet_idx >= 3 {
                return 0;
            }
            if val > 255 {
                return 0;
            }
            *op.add(octet_idx) = val as u8;
            octet_idx += 1;
            val = 0;
        } else if b.is_ascii_digit() {
            val = val * 10 + (b - b'0') as u16;
        } else {
            break; // stop at non-digit/non-dot
        }
        i += 1;
    }

    if octet_idx != 3 || val > 255 {
        return 0;
    }
    *op.add(3) = val as u8;

    // Return as network byte order u32 (big endian)
    ((*op as u32) << 24)
        | ((*op.add(1) as u32) << 16)
        | ((*op.add(2) as u32) << 8)
        | (*op.add(3) as u32)
}

/// Look up a hostname in the local host table. Insertion and lookup share the
/// one `fnv1a_lower` invariant, so a caller that has not already lowercased its
/// name still matches.
unsafe fn lookup_host(s: &DnsState, name_ptr: *const u8, name_len: usize) -> Option<u32> {
    let hash = fnv1a_lower(name_ptr, name_len);
    let mut i = 0;
    while i < s.host_count as usize {
        let entry = &*s.hosts.as_ptr().add(i);
        if entry.name_hash == hash && entry.name_len as usize == name_len {
            // Byte comparison
            let mut match_ok = true;
            let mut j = 0;
            while j < name_len {
                let mut b = *name_ptr.add(j);
                if b.is_ascii_uppercase() {
                    b += 32;
                }
                if *entry.name.as_ptr().add(j) != b {
                    match_ok = false;
                    break;
                }
                j += 1;
            }
            if match_ok {
                return Some(entry.ip);
            }
        }
        i += 1;
    }
    None
}

/// Check if a name matches a reverse PTR lookup for any local host.
/// PTR queries for 1.2.3.4 come as "4.3.2.1.in-addr.arpa".
unsafe fn lookup_ptr(s: &DnsState, name_ptr: *const u8, name_len: usize) -> Option<(u32, usize)> {
    // Must end with ".in-addr.arpa"
    let suffix = b".in-addr.arpa";
    if name_len <= suffix.len() {
        return None;
    }
    let suffix_start = name_len - suffix.len();
    let mut i = 0;
    while i < suffix.len() {
        if *name_ptr.add(suffix_start + i) != *suffix.as_ptr().add(i) {
            return None;
        }
        i += 1;
    }

    // Parse reversed octets: "4.3.2.1"
    let addr_len = suffix_start;
    let mut octets = [0u8; 4];
    let op = octets.as_mut_ptr();
    let mut octet_idx: usize = 0;
    let mut val: u16 = 0;
    i = 0;
    while i < addr_len {
        let b = *name_ptr.add(i);
        if b == b'.' {
            if octet_idx >= 4 || val > 255 {
                return None;
            }
            *op.add(octet_idx) = val as u8;
            octet_idx += 1;
            val = 0;
        } else if b.is_ascii_digit() {
            val = val * 10 + (b - b'0') as u16;
        } else {
            return None;
        }
        i += 1;
    }
    if octet_idx != 3 || val > 255 {
        return None;
    }
    *op.add(3) = val as u8;

    // Reconstruct IP in network order (reversing the reversed octets)
    let ip = ((*op.add(3) as u32) << 24)
        | ((*op.add(2) as u32) << 16)
        | ((*op.add(1) as u32) << 8)
        | (*op as u32);

    // Find matching host
    let mut h = 0;
    while h < s.host_count as usize {
        if (*s.hosts.as_ptr().add(h)).ip == ip {
            return Some((ip, h));
        }
        h += 1;
    }
    None
}

/// Start a locally generated response: copy the query header and its FIRST
/// question, stamp the response flags, and set the record counts. Bytes after
/// the first question (further questions, additional records) are deliberately
/// not copied — a local answer is constructed, never echoed. Returns the write
/// position (the end of the question section), or 0 if the reply cannot fit.
unsafe fn begin_local_response(
    query_pkt: *const u8,
    question_end: usize,
    extra_flags: u16,
    ancount: u16,
    answer_reserve: usize,
    tx: *mut u8,
) -> usize {
    // Smallest legal question is the root label plus QTYPE/QCLASS.
    if question_end < DNS_HEADER_LEN + 5 || question_end + answer_reserve > DNS_MAX_PACKET {
        return 0;
    }

    let mut i = 0;
    while i < question_end {
        *tx.add(i) = *query_pkt.add(i);
        i += 1;
    }

    // QR=1, AA=1, RA=1, preserving the client's RD bit and opcode.
    let flags = u16::from_be_bytes([*query_pkt.add(2), *query_pkt.add(3)]);
    let new_flags =
        FLAG_QR | FLAG_AA | FLAG_RA | (flags & FLAG_RD) | (flags & FLAG_OPCODE_MASK) | extra_flags;
    let fb = new_flags.to_be_bytes();
    *tx.add(2) = fb[0];
    *tx.add(3) = fb[1];

    // QDCOUNT = 1 (the one question copied above)
    *tx.add(4) = 0;
    *tx.add(5) = 1;
    let ab = ancount.to_be_bytes();
    *tx.add(6) = ab[0];
    *tx.add(7) = ab[1];
    // NSCOUNT = 0, ARCOUNT = 0
    *tx.add(8) = 0;
    *tx.add(9) = 0;
    *tx.add(10) = 0;
    *tx.add(11) = 0;

    question_end
}

/// Bytes an A record occupies: name pointer, type, class, TTL, RDLENGTH, RDATA.
const A_RECORD_LEN: usize = 16;

/// Build a DNS A record response. Returns total packet length.
unsafe fn build_a_response(
    s: &DnsState,
    query_pkt: *const u8,
    question_end: usize,
    ip: u32,
    tx: *mut u8,
) -> usize {
    let mut pos = begin_local_response(query_pkt, question_end, 0, 1, A_RECORD_LEN, tx);
    if pos == 0 {
        return 0;
    }

    // Name pointer to question QNAME (offset 12)
    *tx.add(pos) = 0xC0;
    *tx.add(pos + 1) = 0x0C;
    pos += 2;

    // TYPE A = 1
    *tx.add(pos) = 0;
    *tx.add(pos + 1) = 1;
    pos += 2;

    // CLASS IN = 1
    *tx.add(pos) = 0;
    *tx.add(pos + 1) = 1;
    pos += 2;

    // TTL
    let ttl_bytes = s.ttl.to_be_bytes();
    *tx.add(pos) = ttl_bytes[0];
    *tx.add(pos + 1) = ttl_bytes[1];
    *tx.add(pos + 2) = ttl_bytes[2];
    *tx.add(pos + 3) = ttl_bytes[3];
    pos += 4;

    // RDLENGTH = 4
    *tx.add(pos) = 0;
    *tx.add(pos + 1) = 4;
    pos += 2;

    // RDATA = IPv4 address (network byte order)
    let ip_bytes = ip.to_be_bytes();
    *tx.add(pos) = ip_bytes[0];
    *tx.add(pos + 1) = ip_bytes[1];
    *tx.add(pos + 2) = ip_bytes[2];
    *tx.add(pos + 3) = ip_bytes[3];
    pos += 4;

    pos
}

/// Build a DNS PTR record response. Returns total packet length.
unsafe fn build_ptr_response(
    s: &DnsState,
    query_pkt: *const u8,
    question_end: usize,
    host_idx: usize,
    tx: *mut u8,
) -> usize {
    let entry = &*s.hosts.as_ptr().add(host_idx);

    // Fixed record fields plus the worst-case encoded name (one length byte per
    // label plus the root terminator).
    let reserve = 12 + entry.name_len as usize + 2;
    let mut pos = begin_local_response(query_pkt, question_end, 0, 1, reserve, tx);
    if pos == 0 {
        return 0;
    }

    // Name pointer
    *tx.add(pos) = 0xC0;
    *tx.add(pos + 1) = 0x0C;
    pos += 2;

    // TYPE PTR = 12
    *tx.add(pos) = 0;
    *tx.add(pos + 1) = 12;
    pos += 2;

    // CLASS IN
    *tx.add(pos) = 0;
    *tx.add(pos + 1) = 1;
    pos += 2;

    // TTL
    let ttl_bytes = s.ttl.to_be_bytes();
    *tx.add(pos) = ttl_bytes[0];
    *tx.add(pos + 1) = ttl_bytes[1];
    *tx.add(pos + 2) = ttl_bytes[2];
    *tx.add(pos + 3) = ttl_bytes[3];
    pos += 4;

    // RDLENGTH placeholder
    let rdlen_pos = pos;
    pos += 2;

    // Encode hostname as DNS wire format
    let name_written = encode_name(entry.name.as_ptr(), entry.name_len as usize, tx.add(pos));
    pos += name_written;

    // Fill in RDLENGTH
    let rdlen = name_written as u16;
    let rdb = rdlen.to_be_bytes();
    *tx.add(rdlen_pos) = rdb[0];
    *tx.add(rdlen_pos + 1) = rdb[1];

    pos
}

/// Build an NXDOMAIN response. Returns total packet length.
unsafe fn build_nxdomain(query_pkt: *const u8, question_end: usize, tx: *mut u8) -> usize {
    begin_local_response(query_pkt, question_end, RCODE_NXDOMAIN, 0, 0, tx)
}

/// Send `dns_data[..dns_len]` from `ep` to an IPv4 dst via the shared
/// `datagram_endpoint` core, bumping the module's `bytes_out` counter on a
/// successful (whole-datagram) write. Uses the raw state pointer so `net_buf`
/// (the framing scratch) is reachable independently of any live borrow.
/// Returns true when the whole datagram was accepted; false is backpressure.
unsafe fn dg_send_from(
    state: *mut DnsState,
    ep: &DatagramEndpoint,
    dst_ip: u32,
    dst_port: u16,
    dns_data: *const u8,
    dns_len: usize,
) -> bool {
    let sys = &*(*state).syscalls;
    let net_out = (*state).net_out_chan;
    let buf = (*state).net_buf.as_mut_ptr();
    let to = DgPeer::V4 {
        ip: dst_ip,
        port: dst_port,
    };
    let data = core::slice::from_raw_parts(dns_data, dns_len);
    let n = ep.send_to(sys, net_out, to, data, buf, NET_OUT_MAX_RECORD);
    if n > 0 {
        (*state).tlm.bytes_out = (*state).tlm.bytes_out.wrapping_add(dns_len as u32);
    }
    n > 0
}

/// The counters the metrics carry, folded into one value: it moves whenever
/// one of them does, so an idle resolver has no emit due.
fn tlm_mark(s: &DnsState) -> u32 {
    s.tlm
        .bytes_in
        .wrapping_add(s.tlm.bytes_out)
        .wrapping_add(s.upstream_drops)
        .wrapping_add(s.forward_refusals)
}

/// Module-scope telemetry: emit cumulative `bytes_in` / `bytes_out` counters to
/// the `observe` collector when the telemetry port is wired (no-op otherwise),
/// at a ~5s wallclock cadence while they move. Metric ids follow `[observability].metrics`
/// order: 0 = bytes_in, 1 = bytes_out. Counter semantics are monotonic, so the
/// deltas are NOT reset here. Bytes counted are DNS payload (excluding the
/// datagram framing) on both directions. Metric ids 2/3 carry the correlation
/// refusal counters (`upstream_drops`, `forward_refusals`).
#[inline(never)]
unsafe fn maybe_emit_telemetry(s: &mut DnsState) {
    let sys = &*s.syscalls;
    // Ring-based emission (§5.2): zero-cost when no consumer is subscribed.
    if !dev_telemetry_enabled(sys) {
        return;
    }
    let now = dev_millis(sys);
    if now.wrapping_sub(s.tlm_last_ms) < 5000 {
        return;
    }
    s.tlm_last_ms = now;
    s.tlm_emitted_mark = tlm_mark(s);
    let me = dev_self_index(sys);
    if me < 0 {
        return;
    }
    let midx = me as u16;
    let t = dev_micros(sys);
    let counter = abi::contracts::telemetry::METRIC_COUNTER;
    dev_telemetry_metric(sys, -1, midx, t, counter, 0, s.tlm.bytes_in as u64);
    dev_telemetry_metric(sys, -1, midx, t, counter, 1, s.tlm.bytes_out as u64);
    dev_telemetry_metric(sys, -1, midx, t, counter, 2, s.upstream_drops as u64);
    dev_telemetry_metric(sys, -1, midx, t, counter, 3, s.forward_refusals as u64);
}

/// Head-sampling decision for a new `dns.query` root, drawn deterministically
/// from the (random) minted trace id and compared to `permille`. Returns the
/// W3C trace-flags to stamp (`TRACE_FLAGS_SAMPLED` or 0). Mirrors the ip
/// module's `ingress_sample_decision` so the two stay aligned.
#[inline(always)]
fn ingress_sample_decision(permille: u16, trace_id: &[u8; 16]) -> u8 {
    let draw = u16::from_le_bytes([trace_id[0], trace_id[1]]) % 1000;
    if draw < permille {
        abi::contracts::telemetry::TRACE_FLAGS_SAMPLED
    } else {
        0
    }
}

/// Minted-per-query trace context for a `dns.query` span. Zero-sized cost when
/// the telemetry port is unwired or the query isn't head-sampled.
struct QuerySpan {
    trace_id: [u8; 16],
    span_id: [u8; 8],
    flags: u8,
    start_us: u64,
}

/// Mint a root trace context for an incoming query when telemetry is wired.
/// Returns `None` (no work) when the telemetry port is unwired; otherwise draws
/// random ids, makes the head-sampling decision, and captures the start time
/// only for sampled queries (the clock read is gated behind the sample bit).
#[inline(never)]
unsafe fn begin_query_span(s: &DnsState) -> Option<QuerySpan> {
    let sys = &*s.syscalls;
    // No consumer subscribed → skip the id draw + span mint entirely (§5.2).
    if !dev_telemetry_enabled(sys) {
        return None;
    }
    let mut trace_id = [0u8; 16];
    let mut span_id = [0u8; 8];
    // Ids the pool cannot give: no span for this query.
    if dev_csprng_fill(sys, trace_id.as_mut_ptr(), 16) < 0
        || dev_csprng_fill(sys, span_id.as_mut_ptr(), 8) < 0
    {
        return None;
    }
    let flags = ingress_sample_decision(s.sample_permille, &trace_id);
    let start_us = if flags & abi::contracts::telemetry::TRACE_FLAGS_SAMPLED != 0 {
        dev_micros(sys)
    } else {
        0
    };
    Some(QuerySpan {
        trace_id,
        span_id,
        flags,
        start_us,
    })
}

/// Emit the finished `dns.query` span (name_id 0, SERVER kind) for a locally
/// resolved query. No-op unless the query was head-sampled. Called at each
/// local-reply site; the bit test runs before the clock read so an unsampled
/// query does no work.
#[inline(never)]
unsafe fn emit_query_span(s: &DnsState, span: &QuerySpan) {
    if span.flags & abi::contracts::telemetry::TRACE_FLAGS_SAMPLED == 0 {
        return;
    }
    let sys = &*s.syscalls;
    let me = dev_self_index(sys);
    if me < 0 {
        return;
    }
    let end_raw = dev_micros(sys);
    let end = if end_raw < span.start_us {
        span.start_us
    } else {
        end_raw
    };
    let ctx = abi::contracts::telemetry::SpanContext {
        trace_id: span.trace_id,
        span_id: span.span_id,
        parent_id: [0u8; 8], // dns is the ingress for this query → root span
        flags: span.flags,
    };
    let span = abi::contracts::telemetry::Span {
        name_id: 0, // dns.query
        kind: abi::contracts::telemetry::SPAN_SERVER,
        status: abi::contracts::telemetry::STATUS_OK,
        start_micros: span.start_us,
        end_micros: end,
    };
    dev_telemetry_span(sys, -1, me as u16, &span, &ctx);
}

/// Send a DNS reply from the server endpoint back to the original client.
unsafe fn send_server_reply(
    state: *mut DnsState,
    dst_ip: u32,
    dst_port: u16,
    dns_data: *const u8,
    dns_len: usize,
) -> bool {
    dg_send_from(
        state,
        &(*state).server_ep,
        dst_ip,
        dst_port,
        dns_data,
        dns_len,
    )
}

/// Take what the stream leg has: the connect result, data, and the close.
///
/// Bounded to eight frames per step like every other drain here — a busy
/// upstream must not starve the server side, which is still answering
/// UDP/53 while this runs.
unsafe fn dot_pump(s: &mut DnsState) {
    if s.tls_in_chan < 0 {
        return;
    }
    // The syscall table, borrowed through the raw pointer rather than
    // through `s`: everything below writes to the state while using it.
    let sys = &*s.syscalls;
    let mut taken = 0u32;
    while taken < 8 {
        taken += 1;
        let mut frame = [0u8; TLS_IN_ACCEPTS_RECORD];
        let (msg, len) = net_read_frame(sys, s.tls_in_chan, frame.as_mut_ptr(), frame.len());
        if msg == 0 {
            return;
        }
        let payload = &frame[NET_FRAME_HDR..NET_FRAME_HDR + len];
        match msg {
            net_proto::MSG_CONNECTED => match net_proto::claim_connected(payload, s.dot_asked) {
                net_proto::Claim::Mine(c) if s.dot_connecting != 0 => {
                    s.dot_conn_id = c.conn_id;
                    s.dot_present = 1;
                    s.dot_connecting = 0;
                    s.dot_rx_len = 0;
                    s.dot_skip = 0;
                    let m: &[u8] = b"[dns] upstream connected over TLS";
                    dev_log(sys, 3, m.as_ptr(), m.len());
                }
                net_proto::Claim::Mine(net_proto::Connected { conn_id, .. })
                | net_proto::Claim::Moved(net_proto::Connected { conn_id, .. })
                | net_proto::Claim::Stale(conn_id) => dot_close(s, conn_id),
                // Another consumer's of a shared leg.
                net_proto::Claim::NotMine => {}
            },
            net_proto::MSG_DATA => {
                let Some((cid, body)) = net_proto::data_parts(payload) else {
                    continue;
                };
                if s.dot_present == 0 || cid != s.dot_conn_id {
                    // Another consumer's connection on a shared lane.
                    continue;
                }
                // The tail of an oversize message is discarded as it
                // arrives, never buffered.
                let skip = core::cmp::min(body.len(), s.dot_skip as usize);
                s.dot_skip -= skip as u32;
                let body = &body[skip..];
                if body.is_empty() {
                    continue;
                }
                let room = DOT_RX_BYTES - s.dot_rx_len as usize;
                if body.len() > room {
                    // `DOT_RX_BYTES` is two whole messages; more than that
                    // unparsed means this module is not keeping up with its
                    // own upstream, which it has no way to slow down.
                    // Abandon the connection rather than silently lose the
                    // middle of the stream: the next dial opens a new one.
                    dot_abandon(
                        s,
                        b"[dns] upstream outran the reassembly buffer; reconnecting",
                    );
                    continue;
                }
                core::ptr::copy_nonoverlapping(
                    body.as_ptr(),
                    s.dot_rx.as_mut_ptr().add(s.dot_rx_len as usize),
                    body.len(),
                );
                s.dot_rx_len += body.len() as u16;
                dot_drain_messages(s);
            }
            net_proto::MSG_CLOSED | net_proto::MSG_ERROR if dot_event_is_ours(s, msg, payload) => {
                // The peer finished with us, or the dial failed — a refused
                // connection and a failed handshake both arrive here, and
                // neither is distinguished from the other. A redial follows
                // once `DOT_REDIAL_MS` has passed since the last attempt;
                // until it connects, every forward is refused.
                s.dot_present = 0;
                s.dot_connecting = 0;
                s.dot_conn_id = 0;
                s.dot_rx_len = 0;
                s.dot_skip = 0;
            }
            _ => {}
        }
    }
    // The step's frames are taken with the stream still holding more:
    // they are read at the next step, which no further write would cause.
    dev_wake_self(sys);
}

/// Make sure the query in `buf` carries an OPT record with the DO bit.
///
/// Answers the new length. A query that already has an OPT has its DO bit
/// set in place; one without gets an OPT appended. A query this cannot fit
/// an OPT into is left exactly as it was, which is honest: the answer will
/// then be unsigned and validation will say Indeterminate rather than
/// claiming anything.
///
/// # Safety
/// `buf` is writable for at least `DNS_MAX_PACKET` bytes and holds a query
/// of `pkt_len` bytes whose question ends at `question_end`.
unsafe fn ensure_do_bit(s: &DnsState, buf: *mut u8, pkt_len: usize, question_end: usize) -> usize {
    let header = match read_header(core::slice::from_raw_parts(buf, pkt_len)) {
        Some(h) => h,
        None => return pkt_len,
    };
    if let Some(rdata_off) = find_opt(buf, pkt_len, question_end) {
        // The flags are the low 16 bits of the TTL field, which starts 4
        // bytes before the RDLEN at `rdata_off - 2`.
        let flags_at = rdata_off - 4;
        let flags = u16::from_be_bytes([*buf.add(flags_at), *buf.add(flags_at + 1)]);
        let set = (flags | EDNS_DO).to_be_bytes();
        *buf.add(flags_at) = set[0];
        *buf.add(flags_at + 1) = set[1];
        return pkt_len;
    }
    // No OPT: append one. `[root][type][class=udpsize][ttl][rdlen=0]`.
    const OPT_LEN: usize = 11;
    if pkt_len + OPT_LEN > DNS_MAX_PACKET {
        let m: &[u8] = b"[dns] no room for an OPT record; forwarding without the DO bit";
        dev_log(s.sys(), 1, m.as_ptr(), m.len());
        return pkt_len;
    }
    let mut at = pkt_len;
    *buf.add(at) = 0; // root owner
    at += 1;
    let t = QTYPE_OPT.to_be_bytes();
    *buf.add(at) = t[0];
    *buf.add(at + 1) = t[1];
    at += 2;
    // Class carries the advertised UDP payload size.
    let size = (DNS_MAX_PACKET as u16).to_be_bytes();
    *buf.add(at) = size[0];
    *buf.add(at + 1) = size[1];
    at += 2;
    // TTL: extended rcode, version, then the flags with DO set.
    *buf.add(at) = 0;
    *buf.add(at + 1) = 0;
    let flags = EDNS_DO.to_be_bytes();
    *buf.add(at + 2) = flags[0];
    *buf.add(at + 3) = flags[1];
    at += 4;
    *buf.add(at) = 0;
    *buf.add(at + 1) = 0;
    at += 2;
    // One more record in the additional section.
    let arcount = header.arcount.wrapping_add(1).to_be_bytes();
    *buf.add(10) = arcount[0];
    *buf.add(11) = arcount[1];
    at
}

/// The OPT record of the query in `buf`, as the offset of its first RDATA
/// byte (the fixed fields sit just before: type at -10, the UDP payload
/// size at -8, the extended flags at -4). `None` when the additional
/// section has none, or does not parse.
///
/// # Safety
/// `buf` is valid for `pkt_len` bytes and holds a query whose question
/// ends at `question_end`.
unsafe fn find_opt(buf: *const u8, pkt_len: usize, question_end: usize) -> Option<usize> {
    let header = read_header(core::slice::from_raw_parts(buf, pkt_len))?;
    let skip = usize::from(header.ancount) + usize::from(header.nscount);
    let mut at = skip_rrs(buf, pkt_len, question_end, skip)?;
    let mut i = 0u16;
    let mut name_buf = [0u8; MAX_NAME_LEN + 1];
    while i < header.arcount && i < MAX_SECTION_RRS as u16 {
        let rr = parse_rr(buf, pkt_len, at, name_buf.as_mut_ptr())?;
        if rr.rtype == QTYPE_OPT {
            return Some(rr.rdata_off);
        }
        at = rr.next;
        i += 1;
    }
    None
}

/// Cap the UDP payload size the forwarded query advertises at what this
/// module relays, `DNS_MAX_PACKET`. The client's own OPT may promise 1232 or
/// 4096 bytes, but an answer longer than 512 cannot reach it through here;
/// told the truth, the upstream truncates such an answer itself and the
/// client retries over TCP with its own resolver.
///
/// # Safety
/// `buf` is writable for `pkt_len` bytes and holds a query whose question
/// ends at `question_end`.
unsafe fn clamp_edns_size(buf: *mut u8, pkt_len: usize, question_end: usize) {
    if let Some(rdata_off) = find_opt(buf, pkt_len, question_end) {
        let size_at = rdata_off - 8;
        let size = u16::from_be_bytes([*buf.add(size_at), *buf.add(size_at + 1)]);
        if usize::from(size) > DNS_MAX_PACKET {
            put_u16(buf.add(size_at), DNS_MAX_PACKET as u16);
        }
    }
}

/// Parse one trust anchor in presentation format:
/// `"<zone> <flags> <protocol> <algorithm> <base64 key>"`.
///
/// Anything malformed is DROPPED rather than stored. A half-read anchor is
/// worse than none: it would make every answer for that zone Bogus, and the
/// resolver would look broken rather than misconfigured. A missing field, a
/// key that is not base64 and a zone that is not a name each say so in the
/// log; a numeric field that is not a number, and a key too long for
/// `MAX_ANCHOR_RDATA`, are dropped without one. The algorithm and protocol
/// are read as decimal and kept as the low byte. An empty anchor, which is
/// what an unset `dnssec_anchor` arrives as, is no anchor and says nothing.
unsafe fn parse_dnssec_anchor(s: &mut DnsState, d: *const u8, len: usize) {
    if len == 0
        || core::slice::from_raw_parts(d, len)
            .iter()
            .all(|&b| b == b' ')
    {
        return;
    }
    if RESOLVER {
        s.unserved = 1;
        return;
    }
    if s.anchor_count as usize >= MAX_ANCHORS {
        let m: &[u8] = b"[dns] more dnssec_anchor entries than this build holds; extra ignored";
        dev_log(s.sys(), 1, m.as_ptr(), m.len());
        return;
    }
    let text = core::slice::from_raw_parts(d, len);
    let mut fields = [0usize; 5];
    let mut ends = [0usize; 5];
    let mut count = 0usize;
    let mut i = 0usize;
    while i < text.len() && count < 5 {
        while i < text.len() && text[i] == b' ' {
            i += 1;
        }
        if i >= text.len() {
            break;
        }
        fields[count] = i;
        // The key is the last field and may itself contain spaces when a
        // presentation-format record was wrapped; everything from here on
        // is the key.
        if count == 4 {
            ends[count] = text.len();
            count += 1;
            break;
        }
        while i < text.len() && text[i] != b' ' {
            i += 1;
        }
        ends[count] = i;
        count += 1;
    }
    if count < 5 {
        let m: &[u8] =
            b"[dns] dnssec_anchor needs: <zone> <flags> <protocol> <algorithm> <base64 key>";
        dev_log(s.sys(), 1, m.as_ptr(), m.len());
        return;
    }
    let field = |n: usize| -> &[u8] { &text[fields[n]..ends[n]] };
    let Some(flags) = decimal_u16(field(1)) else {
        return;
    };
    let Some(protocol) = decimal_u16(field(2)) else {
        return;
    };
    let Some(algorithm) = decimal_u16(field(3)) else {
        return;
    };
    // Base64 with any embedded spaces removed, which a wrapped record has.
    let mut packed = [0u8; MAX_ANCHOR_RDATA * 2];
    let mut packed_len = 0usize;
    for &b in field(4) {
        if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
            continue;
        }
        if packed_len >= packed.len() {
            return;
        }
        packed[packed_len] = b;
        packed_len += 1;
    }
    let mut key = [0u8; MAX_ANCHOR_RDATA];
    let Some(key_len) = b64_decode(&packed[..packed_len], &mut key) else {
        let m: &[u8] = b"[dns] dnssec_anchor key is not base64";
        dev_log(s.sys(), 1, m.as_ptr(), m.len());
        return;
    };
    if 4 + key_len > MAX_ANCHOR_RDATA {
        return;
    }
    let idx = s.anchor_count as usize;
    let slot = &mut s.anchors[idx];
    // The zone in canonical wire form, which is what a signer name is
    // compared against.
    let Some(zone_len) = dotted_to_canonical_wire(field(0), &mut slot.zone) else {
        let m: &[u8] = b"[dns] dnssec_anchor zone is not a name";
        dev_log(s.sys(), 1, m.as_ptr(), m.len());
        return;
    };
    slot.zone_len = zone_len as u8;
    slot.rdata[0..2].copy_from_slice(&flags.to_be_bytes());
    slot.rdata[2] = protocol as u8;
    slot.rdata[3] = algorithm as u8;
    slot.rdata[4..4 + key_len].copy_from_slice(&key[..key_len]);
    slot.rdata_len = (4 + key_len) as u16;
    s.anchor_count += 1;
    if algorithm as u8 == ALG_ECDSAP384SHA384 && !rrsig_algorithm_verifiable(ALG_ECDSAP384SHA384) {
        let m: &[u8] = b"[dns] dnssec_anchor: this core does not verify ECDSAP384SHA384 within its step; the zone is treated as unsigned (RFC 4035 5.2) and its answers relayed without AD";
        dev_log(s.sys(), 2, m.as_ptr(), m.len());
    }
}

/// A decimal field, or `None` when it is not one.
fn decimal_u16(text: &[u8]) -> Option<u16> {
    if text.is_empty() || text.len() > 5 {
        return None;
    }
    let mut v = 0u32;
    for &b in text {
        if !b.is_ascii_digit() {
            return None;
        }
        v = v * 10 + u32::from(b - b'0');
        if v > u32::from(u16::MAX) {
            return None;
        }
    }
    Some(v as u16)
}

/// `example.com.` or `example.com` to canonical wire form, lowercased.
fn dotted_to_canonical_wire(text: &[u8], out: &mut [u8]) -> Option<usize> {
    let mut at = 0usize;
    let mut i = 0usize;
    // The root is a single dot.
    if text == b"." {
        if out.is_empty() {
            return None;
        }
        out[0] = 0;
        return Some(1);
    }
    while i < text.len() {
        let start = i;
        while i < text.len() && text[i] != b'.' {
            i += 1;
        }
        let label = &text[start..i];
        if label.is_empty() {
            // A trailing dot ends the name; an empty label anywhere else is
            // malformed.
            if i == text.len() - 1 || i == text.len() {
                break;
            }
            return None;
        }
        if label.len() > 63 || at + 1 + label.len() >= out.len() {
            return None;
        }
        out[at] = label.len() as u8;
        at += 1;
        for (k, &b) in label.iter().enumerate() {
            out[at + k] = b.to_ascii_lowercase();
        }
        at += label.len();
        if i < text.len() {
            i += 1;
        }
    }
    if at >= out.len() {
        return None;
    }
    out[at] = 0;
    Some(at + 1)
}

/// Record the DoH endpoint path from the parameter; one longer than
/// `UPSTREAM_PATH_MAX` is marked, never clipped.
unsafe fn parse_upstream_path(s: &mut DnsState, d: *const u8, len: usize) {
    if len > UPSTREAM_PATH_MAX {
        s.upstream_oversize = true;
        return;
    }
    let n = len;
    let mut i = 0usize;
    while i < n {
        s.upstream_path[i] = *d.add(i);
        i += 1;
    }
    s.upstream_path_len = n as u8;
}

/// Record the upstream's authority from the parameter; one longer than
/// `UPSTREAM_AUTHORITY_MAX` is marked, never clipped. The shape is not
/// judged here: a value `net_proto::Target::parse` cannot read simply never
/// dials.
unsafe fn parse_upstream_authority(s: &mut DnsState, d: *const u8, len: usize) {
    if len > UPSTREAM_AUTHORITY_MAX {
        s.upstream_oversize = true;
        return;
    }
    let n = len;
    let mut i = 0usize;
    while i < n {
        s.upstream_authority[i] = *d.add(i);
        i += 1;
    }
    s.upstream_authority_len = n as u8;
}

/// Dial the upstream on the stream leg, if it is time to.
///
/// Called from the step rather than from a query, so the connection is up
/// before the first query needs it and a drop is repaired without one. Only
/// one dial is outstanding at a time and a failed one waits
/// `DOT_REDIAL_MS`: a resolver that redialled every step would answer a
/// refusing upstream with a flood.
unsafe fn dot_dial(s: &mut DnsState) {
    if s.upstream_transport == TRANSPORT_UDP || s.dot_present != 0 || s.dot_connecting != 0 {
        return;
    }
    if s.tls_out_chan < 0 || s.upstream_authority_len == 0 {
        return;
    }
    let now = dev_millis(s.sys()) as u32;
    if s.dot_attempt_ms != 0 && now.wrapping_sub(s.dot_attempt_ms) < DOT_REDIAL_MS {
        return;
    }
    s.dot_attempt_ms = now;
    let authority = &s.upstream_authority[..s.upstream_authority_len as usize];
    let Some((target, port)) = net_proto::Target::parse(authority) else {
        return;
    };
    let dial = s.dot_asked.next();
    let mut payload = [0u8; net_proto::CONNECT_TO_MAX];
    let length = net_proto::write_connect_to(
        &mut payload,
        &net_proto::ConnectTo {
            sock_type: net_proto::SOCK_TYPE_STREAM,
            flags: 0,
            port: port.unwrap_or(if s.upstream_transport == TRANSPORT_HTTPS {
                DOH_DEFAULT_PORT
            } else {
                DOT_DEFAULT_PORT
            }),
            target,
            dial,
        },
    );
    if length == 0 {
        return;
    }
    let mut scratch = [0u8; TLS_OUT_MAX_RECORD];
    if net_write_frame(
        s.sys(),
        s.tls_out_chan,
        net_proto::CMD_CONNECT_TO,
        payload.as_ptr(),
        length,
        scratch.as_mut_ptr(),
        TLS_OUT_MAX_RECORD,
    ) != 0
    {
        s.dot_connecting = 1;
        s.dot_asked = dial;
    }
}

/// Forward one query as an HTTP POST (RFC 8484).
///
/// The body is the same DNS message the other transports send; what changes
/// is the envelope. `Content-Length` and not chunked, because a request
/// whose length is known has no reason to be chunked and a server has no
/// reason to expect one.
///
/// The head and the message travel as one frame, so their total has to fit
/// `TLS_OUT_MAX_RECORD`; a request that does not is refused rather than sent
/// short.
unsafe fn send_upstream_query_https(s: &mut DnsState, dns_data: *const u8, dns_len: usize) -> bool {
    if s.dot_present == 0 || s.tls_out_chan < 0 || dns_len > DNS_MAX_PACKET {
        return false;
    }
    let authority = &s.upstream_authority[..s.upstream_authority_len as usize];
    // `Host:` is the configured authority verbatim, port and all: an
    // authority written with its port is sent with it.
    let path: &[u8] = if s.upstream_path_len == 0 {
        b"/dns-query"
    } else {
        &s.upstream_path[..s.upstream_path_len as usize]
    };
    let mut head = [0u8; 256];
    let mut at = 0usize;
    let put = |bytes: &[u8], at: &mut usize, head: &mut [u8; 256]| -> bool {
        if *at + bytes.len() > head.len() {
            return false;
        }
        head[*at..*at + bytes.len()].copy_from_slice(bytes);
        *at += bytes.len();
        true
    };
    let mut length_text = [0u8; 8];
    let mut length_len = 0usize;
    {
        let mut n = dns_len;
        let mut digits = [0u8; 8];
        let mut count = 0usize;
        if n == 0 {
            digits[0] = b'0';
            count = 1;
        }
        while n > 0 && count < digits.len() {
            digits[count] = b'0' + (n % 10) as u8;
            n /= 10;
            count += 1;
        }
        while count > 0 {
            count -= 1;
            length_text[length_len] = digits[count];
            length_len += 1;
        }
    }
    let ok = put(b"POST ", &mut at, &mut head)
        && put(path, &mut at, &mut head)
        && put(b" HTTP/1.1\r\nHost: ", &mut at, &mut head)
        && put(authority, &mut at, &mut head)
        && put(
            b"\r\nAccept: application/dns-message\r\nContent-Type: application/dns-message\r\nContent-Length: ",
            &mut at,
            &mut head,
        )
        && put(&length_text[..length_len], &mut at, &mut head)
        && put(b"\r\n\r\n", &mut at, &mut head);
    if !ok {
        return false;
    }
    let mut payload = [0u8; net_proto::CONN_ID_LEN + 256 + DNS_MAX_PACKET];
    net_proto::put_conn_id(&mut payload[..net_proto::CONN_ID_LEN], s.dot_conn_id);
    let mut pos = net_proto::CONN_ID_LEN;
    payload[pos..pos + at].copy_from_slice(&head[..at]);
    pos += at;
    core::ptr::copy_nonoverlapping(dns_data, payload.as_mut_ptr().add(pos), dns_len);
    pos += dns_len;
    let mut scratch = [0u8; TLS_OUT_MAX_RECORD];
    if net_write_frame(
        s.sys(),
        s.tls_out_chan,
        net_proto::CMD_SEND,
        payload.as_ptr(),
        pos,
        scratch.as_mut_ptr(),
        TLS_OUT_MAX_RECORD,
    ) == 0
    {
        return false;
    }
    s.dot_sent = s.dot_sent.wrapping_add(1);
    true
}

/// Forward one query over the stream leg, length-prefixed (RFC 1035 §4.2.2,
/// which RFC 7858 adopts unchanged).
unsafe fn send_upstream_query_tls(s: &mut DnsState, dns_data: *const u8, dns_len: usize) -> bool {
    if s.dot_present == 0 || s.tls_out_chan < 0 || dns_len > DNS_MAX_PACKET {
        return false;
    }
    // `[conn_id][len:u16 BE][message]` — the conn id is net_proto's, the
    // length prefix is DNS's, and they are different things that happen to
    // sit next to each other.
    let mut payload = [0u8; net_proto::CONN_ID_LEN + 2 + DNS_MAX_PACKET];
    net_proto::put_conn_id(&mut payload[..net_proto::CONN_ID_LEN], s.dot_conn_id);
    let at = net_proto::CONN_ID_LEN;
    let be = (dns_len as u16).to_be_bytes();
    payload[at] = be[0];
    payload[at + 1] = be[1];
    core::ptr::copy_nonoverlapping(dns_data, payload.as_mut_ptr().add(at + 2), dns_len);
    let total = at + 2 + dns_len;
    let mut scratch = [0u8; TLS_OUT_MAX_RECORD];
    let wrote = net_write_frame(
        s.sys(),
        s.tls_out_chan,
        net_proto::CMD_SEND,
        payload.as_ptr(),
        total,
        scratch.as_mut_ptr(),
        TLS_OUT_MAX_RECORD,
    );
    if wrote == 0 {
        return false;
    }
    s.dot_sent = s.dot_sent.wrapping_add(1);
    true
}

/// Find `needle` in `hay`, case-insensitively for ASCII.
fn find_ci(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    let last = hay.len() - needle.len();
    let mut i = 0usize;
    while i <= last {
        let mut j = 0usize;
        while j < needle.len() && hay[i + j].eq_ignore_ascii_case(&needle[j]) {
            j += 1;
        }
        if j == needle.len() {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Take whole HTTP responses out of the stream accumulator (RFC 8484).
///
/// Only `Content-Length` is accepted. A DoH answer is a small message whose
/// size the server knows, so a chunked one is a server doing something this
/// path has no reason to expect; it is refused loudly rather than decoded on
/// the chance it is benign.
unsafe fn doh_drain_responses(s: &mut DnsState) {
    loop {
        let have = s.dot_rx_len as usize;
        if have == 0 {
            return;
        }
        let buf = &s.dot_rx[..have];
        let Some(head_end) = find_ci(buf, b"\r\n\r\n") else {
            // The head has not all arrived yet.
            if have >= DOT_RX_BYTES {
                dot_abandon(s, b"[dns] upstream response head too large; reconnecting");
            }
            return;
        };
        let head = &buf[..head_end];
        // The status line: `HTTP/1.1 200 OK`, of which only the code is
        // read. Anything but 200 is the resolver declining, and a declined
        // query has no answer to relay: the body is consumed and dropped,
        // the connection kept, and the client's own deadline is what
        // eventually refuses it.
        let status_ok = head.len() >= 12 && &head[9..12] == b"200";
        let Some(cl_at) = find_ci(head, b"content-length:") else {
            dot_abandon(
                s,
                b"[dns] upstream response has no Content-Length (chunked is not accepted); reconnecting",
            );
            return;
        };
        let mut i = cl_at + b"content-length:".len();
        while i < head.len() && head[i] == b' ' {
            i += 1;
        }
        let mut body_len = 0usize;
        let mut digits = 0usize;
        while i < head.len() && head[i].is_ascii_digit() && digits < 8 {
            body_len = body_len * 10 + usize::from(head[i] - b'0');
            i += 1;
            digits += 1;
        }
        if digits == 0 || digits >= 8 || body_len == 0 {
            dot_abandon(
                s,
                b"[dns] upstream response body is not a DNS message; reconnecting",
            );
            return;
        }
        // A body longer than this module relays is read as far as its
        // head — enough to correlate it and answer its client TC — and the
        // rest is discarded as it arrives. The connection is kept.
        let take = core::cmp::min(body_len, DNS_MAX_PACKET);
        let total = head_end + 4 + take;
        if have < total {
            // The body is still arriving.
            if have >= DOT_RX_BYTES {
                dot_abandon(
                    s,
                    b"[dns] upstream outran the reassembly buffer; reconnecting",
                );
            }
            return;
        }
        let mut message = [0u8; DNS_MAX_PACKET];
        core::ptr::copy_nonoverlapping(
            s.dot_rx.as_ptr().add(head_end + 4),
            message.as_mut_ptr(),
            take,
        );
        // Consume before dispatch, as the length-prefixed path does.
        dot_consume(s, total);
        s.dot_skip = (body_len - take) as u32;
        if !status_ok {
            let m: &[u8] = b"[dns] upstream answered a DoH query with a non-200 status";
            dev_log(s.sys(), 1, m.as_ptr(), m.len());
            s.upstream_drops = s.upstream_drops.wrapping_add(1);
            continue;
        }
        let ip = s.upstream_ip;
        let port = s.upstream_port;
        s.dot_received = s.dot_received.wrapping_add(1);
        handle_upstream_response(s, ip, port, None, message.as_ptr(), take, body_len);
        if s.dot_skip > 0 {
            // Whatever follows in the buffer is the tail being discarded;
            // the pump takes the rest as it arrives.
            let have = s.dot_rx_len as usize;
            let skip = core::cmp::min(have, s.dot_skip as usize);
            dot_consume(s, skip);
            s.dot_skip -= skip as u32;
        }
    }
}

/// Reset connection `conn_id` of the stream leg.
unsafe fn dot_close(s: &DnsState, conn_id: u16) {
    let payload = net_proto::close(conn_id, true);
    let mut scratch = [0u8; NET_FRAME_HDR + net_proto::CLOSE_LEN];
    net_write_frame(
        s.sys(),
        s.tls_out_chan,
        net_proto::CMD_CLOSE,
        payload.as_ptr(),
        payload.len(),
        scratch.as_mut_ptr(),
        scratch.len(),
    );
}

/// Give up the stream connection with a reason: `CMD_CLOSE` to the leg, so
/// the `tls` instance releases its session rather than holding it until the
/// peer times out, then the state cleared. The next step redials.
unsafe fn dot_abandon(s: &mut DnsState, message: &[u8]) {
    if s.dot_present != 0 && s.tls_out_chan >= 0 {
        dot_close(s, s.dot_conn_id);
    }
    s.dot_rx_len = 0;
    s.dot_skip = 0;
    s.dot_present = 0;
    s.dot_conn_id = 0;
    dev_log(s.sys(), 1, message.as_ptr(), message.len());
}

/// Drop the first `n` buffered stream bytes.
unsafe fn dot_consume(s: &mut DnsState, n: usize) {
    let have = s.dot_rx_len as usize;
    let left = have - n;
    if left > 0 {
        core::ptr::copy(s.dot_rx.as_ptr().add(n), s.dot_rx.as_mut_ptr(), left);
    }
    s.dot_rx_len = left as u16;
}

/// Take whole length-prefixed messages out of the stream accumulator and
/// answer each as an upstream response. Under `https` the accumulator holds
/// HTTP responses instead, and `doh_drain_responses` takes them; what
/// follows holds for either envelope.
///
/// A UDP answer is matched against the source address it claims; a stream
/// answer has none, and the connection it arrived on stands in its place —
/// a stronger statement exactly as far as the `tls` leg authenticated that
/// connection, and no further. The configured `upstream_ip` / `upstream_port`
/// are passed through so the pending-slot tuple matches as it always does;
/// in this mode that half of the check compares a value with itself.
unsafe fn dot_drain_messages(s: &mut DnsState) {
    if s.upstream_transport == TRANSPORT_HTTPS {
        doh_drain_responses(s);
        return;
    }
    loop {
        let have = s.dot_rx_len as usize;
        if s.dot_skip > 0 {
            // The tail of an oversize message: discarded, never parsed.
            let skip = core::cmp::min(have, s.dot_skip as usize);
            dot_consume(s, skip);
            s.dot_skip -= skip as u32;
            if s.dot_rx_len == 0 {
                return;
            }
            continue;
        }
        if have < 2 {
            return;
        }
        let want = ((s.dot_rx[0] as usize) << 8) | (s.dot_rx[1] as usize);
        if want == 0 {
            // A zero-length message is no message: the framing can no
            // longer be followed, so the connection is abandoned rather
            // than guessing where the next message starts.
            dot_abandon(s, b"[dns] upstream framing lost; reconnecting");
            return;
        }
        // RFC 7858 lets a TCP answer run past the 512 bytes this module
        // relays. Such an answer is read as far as its head — enough to
        // correlate it and answer its client TC — and the rest is skipped
        // as it arrives, so one large answer costs its own query and
        // nothing else on the connection.
        let take = core::cmp::min(want, DNS_MAX_PACKET);
        if have < 2 + take {
            return;
        }
        let ip = s.upstream_ip;
        let port = s.upstream_port;
        let mut message = [0u8; DNS_MAX_PACKET];
        core::ptr::copy_nonoverlapping(s.dot_rx.as_ptr().add(2), message.as_mut_ptr(), take);
        // Consume before dispatch: the handler may send, and it must never
        // see a buffer that still holds what it is being given.
        dot_consume(s, 2 + take);
        s.dot_skip = (want - take) as u32;
        s.dot_received = s.dot_received.wrapping_add(1);
        handle_upstream_response(s, ip, port, None, message.as_ptr(), take, want);
    }
}

/// Send a DNS query to the configured upstream resolver: over the stream
/// leg under an encrypted transport, otherwise from the datagram endpoint
/// of pending slot `slot` to `upstream_ip:upstream_port`. There is no
/// crossing between the two —
/// a TLS forward that cannot go is refused, never retried in the clear.
unsafe fn send_upstream_query(
    state: *mut DnsState,
    slot: usize,
    dns_data: *const u8,
    dns_len: usize,
) -> bool {
    if (*state).upstream_transport == TRANSPORT_HTTPS {
        return send_upstream_query_https(&mut *state, dns_data, dns_len);
    }
    if (*state).upstream_transport == TRANSPORT_TLS {
        return send_upstream_query_tls(&mut *state, dns_data, dns_len);
    }
    let upstream_ip = (*state).upstream_ip;
    let upstream_port = (*state).upstream_port;
    let ep = (*state).upstream_eps.as_ptr().add(slot % UPSTREAM_PORTS);
    dg_send_from(state, &*ep, upstream_ip, upstream_port, dns_data, dns_len)
}

/// Index of a free slot whose endpoint can carry a query now. A LIVE slot is
/// never recycled: accepted work is only ever displaced by its own timeout,
/// and the sweep at the top of the step is what releases it. Over UDP the
/// slot's endpoint must be bound: one closed after its last query and not
/// yet rebound leaves its slot out of the running for a step or two.
unsafe fn free_pending_slot(s: &DnsState) -> Option<usize> {
    let p = s.pending.as_ptr();
    let mut i = 0;
    while i < MAX_PENDING {
        let slot = &*p.add(i);
        if slot.active == 0
            && (s.upstream_transport != TRANSPORT_UDP
                || s.upstream_eps[i % UPSTREAM_PORTS].is_ready())
        {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Release slot `i`. Its endpoint has carried a query, so it is retired: closed
/// once no slot on it is live, and bound afresh before it carries another.
unsafe fn release_slot(s: &mut DnsState, i: usize) {
    (*s.pending.as_mut_ptr().add(i)).active = 0;
    s.upstream_retire[i % UPSTREAM_PORTS] = 1;
}

/// True while a live slot maps to upstream endpoint `e`.
unsafe fn endpoint_busy(s: &DnsState, e: usize) -> bool {
    let p = s.pending.as_ptr();
    let mut i = e;
    while i < MAX_PENDING {
        if (*p.add(i)).active != 0 {
            return true;
        }
        i += UPSTREAM_PORTS;
    }
    false
}

/// Drive the upstream endpoints one step: close the retired ones no live
/// slot still uses, then bind — one at a time, since every bind of this
/// module carries the same tag and asks for port 0 — the first that is not
/// bound. Only over UDP; the encrypted transports forward on the stream leg
/// and bind nothing here.
unsafe fn upstream_endpoints_step(s: &mut DnsState) {
    if s.upstream_transport != TRANSPORT_UDP || !s.server_ep.is_ready() {
        return;
    }
    let sys = &*s.syscalls;
    let net_out = s.net_out_chan;
    let buf = s.net_buf.as_mut_ptr();
    let mut e = 0;
    while e < UPSTREAM_PORTS {
        if s.upstream_retire[e] != 0
            && !endpoint_busy(s, e)
            && s.upstream_eps[e].close(sys, net_out, buf, NET_BUF_SIZE)
        {
            s.upstream_retire[e] = 0;
        }
        e += 1;
    }
    e = 0;
    while e < UPSTREAM_PORTS {
        if s.upstream_eps[e].phase == BindPhase::WaitBound {
            return;
        }
        e += 1;
    }
    e = 0;
    while e < UPSTREAM_PORTS {
        if !s.upstream_eps[e].is_ready() && s.upstream_retire[e] == 0 {
            s.upstream_eps[e].poll_bind(sys, net_out, 0, buf, NET_BUF_SIZE);
            return;
        }
        e += 1;
    }
}

/// The upstream endpoint that owns `ep_id`, if any.
fn upstream_endpoint_for(s: &DnsState, ep_id: u8) -> Option<usize> {
    let mut e = 0;
    while e < UPSTREAM_PORTS {
        if s.upstream_eps[e].owns(ep_id) {
            return Some(e);
        }
        e += 1;
    }
    None
}

/// True if any live slot already holds `id` as its upstream transaction id.
unsafe fn upstream_id_in_use(s: &DnsState, now_ms: u32, id: u16) -> bool {
    let p = s.pending.as_ptr();
    let mut i = 0;
    while i < MAX_PENDING {
        let slot = &*p.add(i);
        if slot.active != 0 && !deadline_passed(now_ms, slot.deadline_ms) && slot.upstream_id == id
        {
            return true;
        }
        i += 1;
    }
    false
}

/// Draw an unpredictable upstream transaction id that no live slot is using.
/// Returns `None` when the CSPRNG is unavailable (the caller then refuses the
/// query rather than forwarding a guessable id) or when every draw collided.
unsafe fn alloc_upstream_id(s: &DnsState, now_ms: u32) -> Option<u16> {
    let sys = s.sys();
    let mut draw = 0usize;
    while draw < UPSTREAM_ID_DRAWS {
        let mut raw = [0u8; 2];
        // Platform CSPRNGs report success as either 0 or the byte count; any
        // negative value is a failure and must not be treated as entropy.
        if dev_csprng_fill(sys, raw.as_mut_ptr(), 2) < 0 {
            return None;
        }
        let id = u16::from_le_bytes(raw);
        if !upstream_id_in_use(s, now_ms, id) {
            return Some(id);
        }
        draw += 1;
    }
    None
}

/// Record a forwarded query in `slot`; `name` is its dotted lowercase QNAME.
unsafe fn store_pending(
    s: &mut DnsState,
    slot: usize,
    key: UpstreamKey,
    client: ClientQuery,
    q: &Question,
    name: &[u8],
    now_ms: u32,
) {
    let e = &mut *s.pending.as_mut_ptr().add(slot);
    e.upstream_id = key.id;
    e.client_id = client.id;
    e.client_ip = client.ip;
    e.client_port = client.port;
    e.qname_hash = q.qname_hash;
    copy_bytes(e.qname.as_mut_ptr(), name.as_ptr(), name.len());
    e.qname_len = name.len() as u8;
    e.qtype = q.qtype;
    e.qclass = q.qclass;
    e.upstream_ip = s.upstream_ip;
    e.upstream_port = s.upstream_port;
    e.opcode = key.opcode;
    e.deadline_ms = now_ms.wrapping_add(PENDING_TIMEOUT_MS);
    e.start_ms = now_ms;
    e.phase = PHASE_RELAY;
    e.dns64_gen = s.dns64_generation;
    e.chain_len = 0;
    e.chain_rrs = 0;
    e.has_soa = 0;
    e.neg_ttl = 0;
    e.term_len = 0;
    e.active = 1;
}

/// Consume the live pending slot an upstream answer correlates to. Every field
/// the answer must reproduce is checked here — over UDP that includes the
/// endpoint it arrived on, which is the slot's own, and the question name
/// whole, not its hash — and the slot is released before returning, so a
/// duplicate or late copy finds nothing and cannot re-fire.
unsafe fn take_pending(
    s: &mut DnsState,
    now_ms: u32,
    key: UpstreamKey,
    src: UpstreamSource,
    q: &Question,
    name: &[u8],
) -> Option<(u16, u32, u16, usize)> {
    let p = s.pending.as_mut_ptr();
    let mut i = 0;
    while i < MAX_PENDING {
        let slot = &*p.add(i);
        let on_own_endpoint = match src.ep {
            Some(id) => s.upstream_eps[i % UPSTREAM_PORTS].owns(id),
            None => true,
        };
        // The name the upstream was asked: the terminal owner in the
        // DNS64 A phase, the client's question otherwise.
        let (asked, asked_len) = if slot.phase == PHASE_A {
            (slot.term.as_ptr(), slot.term_len as usize)
        } else {
            (slot.qname.as_ptr(), slot.qname_len as usize)
        };
        if slot.active != 0
            && !deadline_passed(now_ms, slot.deadline_ms)
            && slot.upstream_id == key.id
            && slot.upstream_ip == src.ip
            && slot.upstream_port == src.port
            && on_own_endpoint
            && slot.opcode == key.opcode
            && slot.qname_hash == q.qname_hash
            && slot.qtype == q.qtype
            && slot.qclass == q.qclass
            && names_equal(asked, asked_len, name.as_ptr(), name.len())
        {
            let found = (slot.client_id, slot.client_ip, slot.client_port, i);
            release_slot(s, i);
            return Some(found);
        }
        i += 1;
    }
    None
}

/// Release pending slots whose deadline has passed.
unsafe fn expire_pending(s: &mut DnsState) {
    let now = dev_millis(s.sys()) as u32;
    let mut i = 0;
    while i < MAX_PENDING {
        let slot = &*s.pending.as_ptr().add(i);
        if slot.active != 0 && deadline_passed(now, slot.deadline_ms) {
            release_slot(s, i);
        }
        i += 1;
    }
}

/// Parse the single question section of `pkt`, writing the dotted lowercase
/// QNAME into `name_buf` (at least `MAX_NAME_LEN + 1` bytes). Returns the
/// question and the QNAME length.
unsafe fn parse_question(
    pkt: *const u8,
    pkt_len: usize,
    name_buf: *mut u8,
) -> Option<(Question, usize)> {
    let mut offset = DNS_HEADER_LEN;
    let name_len = extract_qname(pkt, pkt_len, &mut offset, name_buf);
    if name_len == 0 || offset + 4 > pkt_len {
        return None;
    }
    let qtype = u16::from_be_bytes([*pkt.add(offset), *pkt.add(offset + 1)]);
    let qclass = u16::from_be_bytes([*pkt.add(offset + 2), *pkt.add(offset + 3)]);
    Some((
        Question {
            qname_hash: fnv1a_lower(name_buf, name_len),
            qtype,
            qclass,
            end: offset + 4,
        },
        name_len,
    ))
}

/// Process a DNS query received on the server socket.
/// `pkt_len` is what `pkt` holds; `wire_len` is the datagram's length as
/// sent. They differ when the datagram was larger than the receive buffer:
/// such a query is dropped, and such an update is refused by the UDP
/// ceiling with the id and question its head carries.
unsafe fn handle_query(
    s: &mut DnsState,
    client_ip: u32,
    client_port: u16,
    pkt: *const u8,
    pkt_len: usize,
    wire_len: usize,
) {
    if pkt_len < DNS_HEADER_LEN {
        return;
    }

    // Parse DNS header
    let id = u16::from_be_bytes([*pkt, *pkt.add(1)]);
    let flags = u16::from_be_bytes([*pkt.add(2), *pkt.add(3)]);
    let qdcount = u16::from_be_bytes([*pkt.add(4), *pkt.add(5)]);

    // Standard queries (QR=0, opcode 0) are served or forwarded; UPDATE
    // (opcode 5) is served by the zone authority. Everything else is
    // dropped.
    let opcode = ((flags & FLAG_OPCODE_MASK) >> FLAG_OPCODE_SHIFT) as u8;
    if (flags & FLAG_QR) != 0 || (opcode != OPCODE_QUERY && opcode != OPCODE_UPDATE) {
        return;
    }
    if opcode == OPCODE_QUERY && wire_len > pkt_len {
        return;
    }
    // The supported profile is exactly one question per query: local answers
    // are constructed from that question, and an upstream answer is correlated
    // against it.
    if qdcount != 1 {
        return;
    }

    let mut name_buf = [0u8; MAX_NAME_LEN + 1];
    let (question, name_len) = match parse_question(pkt, pkt_len, name_buf.as_mut_ptr()) {
        Some(v) => v,
        None => return,
    };
    let qtype = question.qtype;
    let question_end = question.end;

    if opcode == OPCODE_UPDATE {
        let zone = ZoneSection {
            name: &name_buf[..name_len],
            qtype,
            qclass: question.qclass,
            end: question_end,
        };
        handle_update(s, client_ip, client_port, pkt, pkt_len, wire_len, &zone);
        return;
    }
    let client = ClientQuery {
        id,
        ip: client_ip,
        port: client_port,
    };

    // Only handle IN class
    if question.qclass != QCLASS_IN {
        // Forward unknown classes
        forward_to_upstream(s, client, &question, &name_buf[..name_len], pkt, pkt_len);
        return;
    }

    // Use raw pointer to tx_buf to avoid borrow checker issues
    let tx_ptr = s.tx_buf.as_mut_ptr();

    // A name inside the configured zone is answered from the current
    // generation and never forwarded.
    if s.update_enabled != 0
        && name_within(
            name_buf.as_ptr(),
            name_len,
            s.update_zone.as_ptr(),
            s.update_zone_len as usize,
        )
    {
        let resp_len = build_zone_response(
            s,
            pkt,
            question_end,
            name_buf.as_ptr(),
            name_len,
            qtype,
            tx_ptr,
        );
        if resp_len > 0 {
            send_server_reply(
                s as *mut DnsState,
                client_ip,
                client_port,
                tx_ptr as *const u8,
                resp_len,
            );
            s.queries_local += 1;
        }
        return;
    }

    // DNS64 applies to IN AAAA questions without DO or CD; anything else
    // takes the plain path and is never synthesized.
    let dns64_query = s.dns64_enabled != 0
        && qtype == QTYPE_AAAA
        && flags & FLAG_CD == 0
        && !query_has_do(pkt, pkt_len, question_end);

    // Mint a `dns.query` trace context now (past the parse-fail returns, before
    // resolution). Emitted only at the local-reply sites below; forwarded
    // queries leave `qspan` unused. `None` when telemetry is unwired.
    let qspan = begin_query_span(s);

    match qtype {
        QTYPE_A => {
            // Look up in local host table
            match lookup_host(s, name_buf.as_ptr(), name_len) {
                Some(ip) => {
                    // Build and send local A response
                    let resp_len = build_a_response(s, pkt, question_end, ip, tx_ptr);
                    if resp_len > 0 {
                        send_server_reply(
                            s as *mut DnsState,
                            client_ip,
                            client_port,
                            tx_ptr as *const u8,
                            resp_len,
                        );
                        s.queries_local += 1;
                        if let Some(ref sp) = qspan {
                            emit_query_span(s, sp);
                        }
                    }
                }
                None => {
                    // Forward to upstream
                    forward_to_upstream(s, client, &question, &name_buf[..name_len], pkt, pkt_len);
                }
            }
        }
        QTYPE_AAAA => {
            // A local host has no native AAAA: with DNS64 its configured A is
            // synthesized unless excluded; otherwise the answer is NODATA.
            if let Some(ip) = lookup_host(s, name_buf.as_ptr(), name_len) {
                let resp_len = if dns64_query && !dns64_excluded(s, ip) {
                    build_aaaa_local_response(s, pkt, question_end, ip, tx_ptr)
                } else {
                    build_empty_response(pkt, question_end, tx_ptr)
                };
                if resp_len > 0 {
                    send_server_reply(
                        s as *mut DnsState,
                        client_ip,
                        client_port,
                        tx_ptr as *const u8,
                        resp_len,
                    );
                    if let Some(ref sp) = qspan {
                        emit_query_span(s, sp);
                    }
                }
            } else if dns64_query {
                forward_dns64(
                    s,
                    client,
                    flags,
                    &question,
                    &name_buf[..name_len],
                    pkt,
                    pkt_len,
                );
            } else {
                forward_to_upstream(s, client, &question, &name_buf[..name_len], pkt, pkt_len);
            }
        }
        QTYPE_PTR => {
            // Reverse lookup
            match lookup_ptr(s, name_buf.as_ptr(), name_len) {
                Some((_ip, host_idx)) => {
                    let resp_len = build_ptr_response(s, pkt, question_end, host_idx, tx_ptr);
                    if resp_len > 0 {
                        send_server_reply(
                            s as *mut DnsState,
                            client_ip,
                            client_port,
                            tx_ptr as *const u8,
                            resp_len,
                        );
                        s.queries_local += 1;
                        if let Some(ref sp) = qspan {
                            emit_query_span(s, sp);
                        }
                    }
                }
                None => {
                    forward_to_upstream(s, client, &question, &name_buf[..name_len], pkt, pkt_len);
                }
            }
        }
        _ => {
            // Forward all other types to upstream
            forward_to_upstream(s, client, &question, &name_buf[..name_len], pkt, pkt_len);
        }
    }
}

/// Build an empty response (NOERROR, 0 answers) for local hosts with no matching record type.
unsafe fn build_empty_response(query_pkt: *const u8, question_end: usize, tx: *mut u8) -> usize {
    begin_local_response(query_pkt, question_end, 0, 0, 0, tx)
}

/// Answer a query with `rcode` and no records, from its own header and
/// question.
unsafe fn answer_with_rcode(
    s: &mut DnsState,
    client_ip: u32,
    client_port: u16,
    pkt: *const u8,
    question_end: usize,
    rcode: u16,
) {
    let tx_ptr = s.tx_buf.as_mut_ptr();
    let len = begin_local_response(pkt, question_end, rcode, 0, 0, tx_ptr);
    if len > 0 {
        send_server_reply(
            s as *mut DnsState,
            client_ip,
            client_port,
            tx_ptr as *const u8,
            len,
        );
    }
}

/// Answer a query the resolver accepted but cannot forward with SERVFAIL, so
/// the client can retry immediately instead of waiting out its own timeout.
unsafe fn refuse_with_servfail(
    s: &mut DnsState,
    client_ip: u32,
    client_port: u16,
    pkt: *const u8,
    question_end: usize,
) {
    s.forward_refusals = s.forward_refusals.wrapping_add(1);
    answer_with_rcode(s, client_ip, client_port, pkt, question_end, RCODE_SERVFAIL);
}

/// Whether a query from `ip` may be forwarded: a source inside an `allow`
/// prefix, or, with none configured, inside the non-global IPv4 ranges the
/// node's own workloads are addressed from.
fn recursion_allowed(s: &DnsState, ip: u32) -> bool {
    if s.allow_count == 0 {
        return !nat_core::nat_v4_is_global(ip.to_be_bytes());
    }
    let mut i = 0;
    while i < s.allow_count as usize {
        let (net, mask) = s.allow[i];
        if ip & mask == net {
            return true;
        }
        i += 1;
    }
    false
}

/// Forward a query to the upstream DNS server under a fresh, unpredictable
/// transaction id, from the endpoint of a pending slot that is the query's
/// own for its lifetime. The client's own id never reaches the wire: it is
/// retained in the pending slot and restored when the matching answer is
/// relayed back.
///
/// A source not entitled to recursion (`allow`) is answered REFUSED. A pending
/// slot is taken before the send, and only a free slot with a bound endpoint
/// is taken — accepted work is never displaced. With no slot, no id, or no
/// bound endpoint the query is refused with SERVFAIL. Returns the slot the
/// query occupies.
unsafe fn forward_to_upstream(
    s: &mut DnsState,
    client: ClientQuery,
    question: &Question,
    name: &[u8],
    pkt: *const u8,
    pkt_len: usize,
) -> Option<usize> {
    let (client_ip, client_port) = (client.ip, client.port);
    if !recursion_allowed(s, client_ip) {
        s.recursion_refused = s.recursion_refused.wrapping_add(1);
        answer_with_rcode(s, client_ip, client_port, pkt, question.end, RCODE_REFUSED);
        return None;
    }
    if pkt_len > DNS_MAX_PACKET {
        refuse_with_servfail(s, client_ip, client_port, pkt, question.end);
        return None;
    }

    let now = dev_millis(s.sys()) as u32;
    let slot = match free_pending_slot(s) {
        Some(i) => i,
        None => {
            refuse_with_servfail(s, client_ip, client_port, pkt, question.end);
            return None;
        }
    };
    let upstream_id = match alloc_upstream_id(s, now) {
        Some(id) => id,
        None => {
            refuse_with_servfail(s, client_ip, client_port, pkt, question.end);
            return None;
        }
    };

    // Copy the query into the work buffer and stamp the upstream id over the
    // client's. The rest of the query is forwarded as it came, but for the
    // UDP payload size an OPT record advertises, which is capped at what
    // this module can relay.
    let tx_ptr = s.tx_buf.as_mut_ptr();
    let mut i = 0;
    while i < pkt_len {
        *tx_ptr.add(i) = *pkt.add(i);
        i += 1;
    }
    let idb = upstream_id.to_be_bytes();
    *tx_ptr = idb[0];
    *tx_ptr.add(1) = idb[1];
    clamp_edns_size(tx_ptr, pkt_len, question.end);

    let opcode = ((u16::from_be_bytes([*pkt.add(2), *pkt.add(3)]) & FLAG_OPCODE_MASK)
        >> FLAG_OPCODE_SHIFT) as u8;
    let key = UpstreamKey {
        id: upstream_id,
        opcode,
    };
    store_pending(s, slot, key, client, question, name, now);

    // Ask for the signatures when this resolver validates. Without the DO
    // bit an upstream strips every RRSIG and the answer arrives unsigned,
    // which a validator cannot tell from a zone that is genuinely unsigned
    // — so it would validate nothing and say so about everything.
    let pkt_len = if s.dnssec != 0 {
        ensure_do_bit(s, tx_ptr, pkt_len, question.end)
    } else {
        pkt_len
    };

    // Send query to upstream via CMD_DG_SEND_TO on the slot's endpoint. A
    // rejected write means the query was never forwarded, so the slot is
    // released again and the client is refused rather than left to time out.
    if !send_upstream_query(s as *mut DnsState, slot, tx_ptr as *const u8, pkt_len) {
        release_slot(s, slot);
        refuse_with_servfail(s, client_ip, client_port, pkt, question.end);
        return None;
    }
    s.queries_forwarded += 1;
    Some(slot)
}

/// Forward a DNS64-eligible AAAA question: the plain forward, with the slot
/// marked for the AAAA phase and carrying what the second phase needs — the
/// question name, the client's flags and the generation.
unsafe fn forward_dns64(
    s: &mut DnsState,
    client: ClientQuery,
    client_flags: u16,
    question: &Question,
    name: &[u8],
    pkt: *const u8,
    pkt_len: usize,
) {
    let slot = match forward_to_upstream(s, client, question, name, pkt, pkt_len) {
        Some(i) => i,
        None => return,
    };
    let name_len = name.len();
    let e = &mut *s.pending.as_mut_ptr().add(slot);
    e.phase = PHASE_AAAA;
    e.client_flags = client_flags;
    copy_bytes(e.term.as_mut_ptr(), name.as_ptr(), name_len);
    e.term_len = name_len as u8;
}

/// Process a datagram received on the upstream endpoint.
///
/// It is relayed to a client only if it is a response (QR set) from the exact
/// configured upstream endpoint, carries the expected opcode and exactly the
/// question that was forwarded, and matches a live upstream transaction id.
/// Everything else — including a query arriving on the response port, a spoofed
/// source, and a duplicate arriving after the first answer was consumed — is
/// dropped and metered.
/// What `validate_answer` came to.
enum Check {
    /// The verdict, with no signature left to verify.
    Final(Verdict),
    /// A signature to verify under `anchors[anchor]`: `sig_len` bytes at
    /// `sig_off` of the answer, over the `signed_len`-byte signed form.
    Verify {
        anchor: u8,
        algorithm: u8,
        sig_off: u16,
        sig_len: u16,
        signed_len: u16,
    },
    /// A signature to verify and every held slot taken.
    NoRoom,
}

/// Validate the answer RRset in `pkt` against the configured anchors, as
/// far as a step affords: everything but the signature itself. An answer
/// with a signature to verify comes back as `Check::Verify`, its signed
/// form built into `signed` (the held slot that keeps it), and `dnssec_step`
/// verifies it under the step's meter; with no slot to build it in
/// (`signed` is `None`) it is `Check::NoRoom`.
///
/// Answers a verdict and nothing else: what a resolver does about one is
/// the caller's. `Secure` is reached at one place only, a signature
/// verified against an anchored key (`dnssec_step`). `Bogus` is what had
/// an anchor and still did not verify: a bad signature, a key tag or
/// algorithm the anchor does not match, a window the clock sits outside
/// of. `Indeterminate` is everything this build cannot speak about — no
/// anchor for the signer, no signature, an empty answer section, a type
/// whose RDATA would need embedded names lowered, no trusted clock.
///
/// What is checked is narrower than "this answer is authentic", and a
/// caller must not read more into `Secure` than it says:
///
/// - The anchor IS the signing key. No DS or DNSKEY chain is walked, so a
///   zone has to be anchored by the very DNSKEY its answers are signed
///   with; anchoring a KSK that only signs the DNSKEY RRset validates
///   nothing.
/// - Only the first anchor whose zone equals the signer is tried, and only
///   the last RRSIG in the section covering the question's type. A zone
///   publishing two signatures through a key rollover can land on the one
///   the single anchor does not match, and that reads as `Bogus`.
/// - The RRset judged is the one AT THE QUESTION NAME: every member and the
///   RRSIG share that owner, and a record of the right type at another
///   name is not a member. An answer reached through a CNAME therefore has
///   no RRset at the question name and is `Indeterminate`, never `Secure`.
/// - The signer must be the owner's zone or an ancestor of it (RFC 4035
///   §5.3.1): an anchored zone's key found signing a name outside that
///   zone is `Bogus`, however well the signature verifies.
/// - An anchored zone signing with an algorithm that has no verifier here
///   (RSASHA1, RSASHA512) is `Bogus` rather than `Indeterminate`: its
///   answers are refused, not merely left unvalidated.
/// - An anchor whose algorithm this core does not verify within its step,
///   ECDSAP384SHA384 on Armv6-M, is a zone with no supported algorithm:
///   treated as unsigned (RFC 4035 §5.2), `Indeterminate`.
/// - A signed form longer than `DNSSEC_SIGNED_MAX` is `Bogus`: an anchored
///   answer this build cannot check is refused.
/// - Denial of existence and wildcard expansion are not proved at all, so
///   an answer with its signatures stripped is `Indeterminate` and goes on
///   without the AD bit. Stripping is not detected; forgery is.
///
/// # Safety
/// `pkt` is valid for `pkt_len` bytes.
unsafe fn validate_answer(
    s: &mut DnsState,
    pkt: *const u8,
    pkt_len: usize,
    signed: Option<&mut [u8]>,
) -> Check {
    if s.dnssec == 0 || s.anchor_count == 0 {
        return Check::Final(Verdict::Indeterminate);
    }
    let Some(header) = read_header(core::slice::from_raw_parts(pkt, pkt_len)) else {
        return Check::Final(Verdict::Indeterminate);
    };
    if header.ancount == 0 {
        // A negative answer is proved by NSEC/NSEC3, which this validator
        // does not read. Nothing is claimed about it either way.
        return Check::Final(Verdict::Indeterminate);
    }
    let mut scratch = [0u8; MAX_NAME_LEN + 1];
    let Some((question, qname_len)) = parse_question(pkt, pkt_len, scratch.as_mut_ptr()) else {
        return Check::Final(Verdict::Indeterminate);
    };
    // Walk the answer section once: the RRset of the queried type AT THE
    // QUESTION NAME, and the RRSIG at that name covering it. A record of
    // the right type at another owner is not a member and does not join the
    // signed form; a signature at another owner covers some other RRset. A
    // section longer than `MAX_SECTION_RRS`, or an RRset longer than
    // `MAX_RRSET`, is read only as far as those reach; what is missed
    // cannot verify.
    let mut members = [RrsetMember {
        rdata_off: 0,
        rdlen: 0,
    }; MAX_RRSET];
    let mut member_count = 0usize;
    let mut owner_off = 0usize;
    let mut sig: Option<RrsigView> = None;
    let mut sig_rdata_off = 0usize;
    let mut at = question.end;
    let mut i = 0u16;
    let mut name_buf = [0u8; MAX_NAME_LEN + 1];
    while i < header.ancount && i < MAX_SECTION_RRS as u16 {
        let Some(rr) = parse_rr(pkt, pkt_len, at, name_buf.as_mut_ptr()) else {
            return Check::Final(Verdict::Indeterminate);
        };
        let at_question = names_equal(name_buf.as_ptr(), rr.owner_len, scratch.as_ptr(), qname_len);
        if !at_question {
            // Another owner's record: neither a member nor its signature.
        } else if rr.rtype == question.qtype {
            if member_count == 0 {
                owner_off = rr.start;
            }
            if member_count < MAX_RRSET {
                members[member_count] = RrsetMember {
                    rdata_off: rr.rdata_off,
                    rdlen: rr.rdlen,
                };
                member_count += 1;
            }
        } else if rr.rtype == TYPE_RRSIG {
            if let Some(view) = parse_rrsig(pkt, pkt_len, rr.rdata_off, rr.rdlen) {
                if view.type_covered == question.qtype {
                    sig = Some(view);
                    sig_rdata_off = rr.rdata_off;
                }
            }
        }
        at = rr.next;
        i += 1;
    }
    if member_count == 0 {
        return Check::Final(Verdict::Indeterminate);
    }
    let Some(sig) = sig else {
        // No signature. Whether that is an unsigned zone or a stripped
        // signature cannot be told apart without the parent's DS, so it is
        // Indeterminate rather than Insecure — and never Secure.
        return Check::Final(Verdict::Indeterminate);
    };
    // RDATA carrying embedded names would need them lowercased for the
    // signed form, which the canonical builder does not do.
    if rdata_needs_name_lowering(question.qtype) {
        return Check::Final(Verdict::Indeterminate);
    }
    // The anchor for this signer, if there is one.
    let mut signer = [0u8; MAX_NAME_LEN + 1];
    let Some(signer_len) = canonical_name(pkt, pkt_len, sig.signer_off, &mut signer) else {
        return Check::Final(Verdict::Indeterminate);
    };
    let mut anchor: Option<usize> = None;
    let mut a = 0usize;
    while a < s.anchor_count as usize {
        let slot = &s.anchors[a];
        if usize::from(slot.zone_len) == signer_len
            && slot.zone[..signer_len] == signer[..signer_len]
        {
            anchor = Some(a);
            break;
        }
        a += 1;
    }
    let Some(anchor) = anchor else {
        return Check::Final(Verdict::Indeterminate);
    };
    let key_rdata = {
        let slot = &s.anchors[anchor];
        &slot.rdata[..slot.rdata_len as usize]
    };
    // An anchor whose algorithm this core cannot verify within its step
    // (ECDSAP384SHA384 on Armv6-M) leaves its zone with no supported
    // algorithm, which a validator treats as unsigned (RFC 4035 §5.2;
    // RFC 8624 §3.1 lets a validator leave the algorithm out): relayed
    // without AD, never Secure, and not Bogus either.
    if key_rdata.len() >= 4
        && key_rdata[3] == ALG_ECDSAP384SHA384
        && !rrsig_algorithm_verifiable(ALG_ECDSAP384SHA384)
    {
        return Check::Final(Verdict::Indeterminate);
    }
    // From here a failure is BOGUS, not indeterminate: an anchor covers
    // this signer, so a signature that does not verify is one that should
    // have.
    //
    // The signer must be the zone the owner lives in — the owner itself or
    // an ancestor (RFC 4035 §5.3.1). An anchored zone's key signing a name
    // outside the zone is a key used beyond its authority, whatever the
    // signature says.
    let mut signer_dotted = [0u8; MAX_NAME_LEN + 1];
    let Some((signer_dotted_len, _)) =
        read_name(pkt, pkt_len, sig.signer_off, signer_dotted.as_mut_ptr())
    else {
        return Check::Final(Verdict::Bogus);
    };
    let in_zone = signer_dotted_len == 0
        || name_within(
            scratch.as_ptr(),
            qname_len,
            signer_dotted.as_ptr(),
            signer_dotted_len,
        );
    if !in_zone {
        return Check::Final(Verdict::Bogus);
    }
    if key_rdata.len() < 4 || key_rdata[3] != sig.algorithm {
        return Check::Final(Verdict::Bogus);
    }
    if key_tag(key_rdata) != sig.key_tag {
        return Check::Final(Verdict::Bogus);
    }
    // The same trusted clock TSIG uses: a reading the platform does not
    // vouch for is no reading, and a signature window checked against a
    // guess is not checked.
    let now = trusted_now_secs(s.sys()) as u32;
    if now == 0 {
        // No trusted clock: a signature's window cannot be checked, and an
        // expired signature is exactly what a replay looks like.
        return Check::Final(Verdict::Indeterminate);
    }
    if !signature_time_ok(now, sig.sig_inception, sig.sig_expiration) {
        return Check::Final(Verdict::Bogus);
    }
    let rrset = Rrset {
        owner_off,
        rtype: question.qtype,
        rclass: question.qclass,
        members: &members[..member_count],
    };
    // What remains is the signature itself, verified a step's share at a
    // time against the signed form, which is built now into the held
    // slot that keeps it.
    let Some(signed) = signed else {
        return Check::NoRoom;
    };
    let Some(n) = rrsig_signed_data(pkt, pkt_len, sig_rdata_off, &sig, &rrset, signed) else {
        return Check::Final(Verdict::Bogus);
    };
    Check::Verify {
        anchor: anchor as u8,
        algorithm: sig.algorithm,
        sig_off: sig.signature_off as u16,
        sig_len: sig.signature_len as u16,
        signed_len: n as u16,
    }
}

/// Process an upstream answer: `pkt[..pkt_len]` is what arrived — the whole
/// message, or the head of one `wire_len` bytes long that the transport or
/// this module's buffers cut short. `ep` is the datagram endpoint it arrived
/// on, or `None` off the stream leg.
///
/// An answer longer than `DNS_MAX_PACKET`, which is as much as this module
/// relays, is correlated by its head like any other — it consumes its slot —
/// and its client is answered TC from the question, so the client retries
/// over TCP with its own resolver instead of waiting out a slot that would
/// otherwise stay pinned until its deadline.
unsafe fn handle_upstream_response(
    s: &mut DnsState,
    src_ip: u32,
    src_port: u16,
    ep: Option<u8>,
    pkt: *const u8,
    pkt_len: usize,
    wire_len: usize,
) {
    if pkt_len < DNS_HEADER_LEN || wire_len < pkt_len {
        s.upstream_drops = s.upstream_drops.wrapping_add(1);
        return;
    }
    let oversize = wire_len > DNS_MAX_PACKET;
    if !oversize && pkt_len != wire_len {
        // A message cut short by something other than this module's own
        // relay ceiling is no answer.
        s.upstream_drops = s.upstream_drops.wrapping_add(1);
        return;
    }

    let id = u16::from_be_bytes([*pkt, *pkt.add(1)]);
    let flags = u16::from_be_bytes([*pkt.add(2), *pkt.add(3)]);
    let qdcount = u16::from_be_bytes([*pkt.add(4), *pkt.add(5)]);
    let opcode = ((flags & FLAG_OPCODE_MASK) >> FLAG_OPCODE_SHIFT) as u8;

    if (flags & FLAG_QR) == 0 || qdcount != 1 {
        s.upstream_drops = s.upstream_drops.wrapping_add(1);
        return;
    }

    let mut name_buf = [0u8; MAX_NAME_LEN + 1];
    let (question, name_len) = match parse_question(pkt, pkt_len, name_buf.as_mut_ptr()) {
        Some(v) => v,
        None => {
            s.upstream_drops = s.upstream_drops.wrapping_add(1);
            return;
        }
    };

    let now_ms = dev_millis(s.sys()) as u32;
    let key = UpstreamKey { id, opcode };
    let src = UpstreamSource {
        ip: src_ip,
        port: src_port,
        ep,
    };
    let (client_id, client_ip, client_port, slot_idx) =
        match take_pending(s, now_ms, key, src, &question, &name_buf[..name_len]) {
            Some(v) => v,
            None => {
                s.upstream_drops = s.upstream_drops.wrapping_add(1);
                return;
            }
        };

    let phase = (*s.pending.as_ptr().add(slot_idx)).phase;
    if oversize {
        s.answers_truncated = s.answers_truncated.wrapping_add(1);
        if phase != PHASE_RELAY {
            // A DNS64 phase synthesizes from a whole answer or not at all.
            let slot = *s.pending.as_ptr().add(slot_idx);
            servfail_slot(s as *mut DnsState, &slot);
            return;
        }
        let tx_ptr = s.tx_buf.as_mut_ptr();
        let len = begin_local_response(pkt, question.end, FLAG_TC, 0, 0, tx_ptr);
        if len > 0 {
            put_u16(tx_ptr, client_id);
            // Not this module's authority: the upstream's answer, cut.
            let flags = u16::from_be_bytes([*tx_ptr.add(2), *tx_ptr.add(3)]) & !FLAG_AA;
            put_u16(tx_ptr.add(2), flags);
            send_server_reply(
                s as *mut DnsState,
                client_ip,
                client_port,
                tx_ptr as *const u8,
                len,
            );
        }
        return;
    }
    if phase == PHASE_A {
        // The slot is consumed; the answer is built from its copy.
        let slot = *s.pending.as_ptr().add(slot_idx);
        finish_dns64(s as *mut DnsState, slot, pkt, pkt_len, question.end, now_ms);
        return;
    }
    if phase == PHASE_AAAA {
        let e = &mut *s.pending.as_mut_ptr().add(slot_idx);
        match classify_aaaa_answer(e, pkt, pkt_len, question.end) {
            AaaaOutcome::Relay => {}
            AaaaOutcome::ServFail => {
                let slot = *s.pending.as_ptr().add(slot_idx);
                servfail_slot(s as *mut DnsState, &slot);
                return;
            }
            AaaaOutcome::Nodata => {
                // A generation published beneath the query answers the
                // question as it stands: NODATA, without synthesis.
                let gen_moved = e.dns64_gen != s.dns64_generation;
                if gen_moved || !start_a_phase(s as *mut DnsState, slot_idx, now_ms) {
                    let slot = *s.pending.as_ptr().add(slot_idx);
                    if gen_moved {
                        let tx_ptr = s.tx_buf.as_mut_ptr();
                        let addrs = [0u32; MAX_SYNTH_ADDRS];
                        let len = build_dns64_answer(s, &slot, &addrs, 0, 0, tx_ptr);
                        if len > 0 {
                            send_server_reply(
                                s as *mut DnsState,
                                client_ip,
                                client_port,
                                tx_ptr as *const u8,
                                len,
                            );
                        }
                    } else {
                        servfail_slot(s as *mut DnsState, &slot);
                    }
                }
                return;
            }
        }
    }

    // What the signatures say, before anything is relayed.
    //
    // Fail CLOSED: an answer whose signature should have verified and did
    // not is never passed on, whatever it says. The client is answered
    // SERVFAIL, which is what a validating resolver owes it — a forged
    // answer that reaches a program has defeated the entire point of
    // asking.
    //
    // A signature is verified a step's share at a time (`dnssec_step`), so
    // an answer that carries one is held until it has; with every held
    // slot taken it is refused SERVFAIL now, never queued past the table
    // and never relayed unchecked.
    //
    // This is the plain relay path only. The DNS64 phases above answer
    // from their own slot and return before reaching here, so a
    // synthesised answer is neither validated nor claimed as validated.
    let held = free_held(s);
    let signed = match held {
        Some(i) => {
            let h = &mut *(*s.dnssec_work).held.as_mut_ptr().add(i);
            Some(&mut h.signed[..])
        }
        None => None,
    };
    let to = Client {
        id: client_id,
        ip: client_ip,
        port: client_port,
    };
    match validate_answer(s, pkt, pkt_len, signed) {
        Check::Final(Verdict::Bogus) => refuse_bogus(s, to, pkt, pkt_len, question.end),
        Check::Final(verdict) => relay_answer(s, to, pkt, pkt_len, verdict == Verdict::Secure),
        Check::NoRoom => {
            s.dnssec_held_full = s.dnssec_held_full.wrapping_add(1);
            let m: &[u8] =
                b"[dns] every DNSSEC held slot is verifying; answer refused SERVFAIL unchecked";
            dev_log(s.sys(), 2, m.as_ptr(), m.len());
            servfail_answer(s, to, pkt, pkt_len, question.end);
        }
        Check::Verify {
            anchor,
            algorithm,
            sig_off,
            sig_len,
            signed_len,
        } => {
            let Some(i) = held else {
                return;
            };
            let w = &mut *s.dnssec_work;
            let h = &mut *w.held.as_mut_ptr().add(i);
            copy_bytes(h.pkt.as_mut_ptr(), pkt, pkt_len);
            h.pkt_len = pkt_len as u16;
            h.signed_len = signed_len;
            h.sig_off = sig_off;
            h.sig_len = sig_len;
            h.question_end = question.end as u16;
            h.client_id = client_id;
            h.client_ip = client_ip;
            h.client_port = client_port;
            h.anchor = anchor;
            h.algorithm = algorithm;
            h.seq = w.next_seq;
            w.next_seq = w.next_seq.wrapping_add(1);
            h.used = 1;
        }
    }
}

/// Who an upstream answer goes back to: the client's address and its own
/// transaction id.
#[derive(Clone, Copy)]
struct Client {
    id: u16,
    ip: u32,
    port: u16,
}

/// Refuse `pkt`, an answer that failed validation, with SERVFAIL.
unsafe fn refuse_bogus(
    s: &mut DnsState,
    to: Client,
    pkt: *const u8,
    pkt_len: usize,
    question_end: usize,
) {
    s.dnssec_bogus = s.dnssec_bogus.wrapping_add(1);
    let m: &[u8] = b"[dns] answer failed DNSSEC validation; refusing it";
    dev_log(s.sys(), 1, m.as_ptr(), m.len());
    servfail_answer(s, to, pkt, pkt_len, question_end);
}

/// Answer the client of the upstream answer `pkt` SERVFAIL.
unsafe fn servfail_answer(
    s: &mut DnsState,
    to: Client,
    pkt: *const u8,
    pkt_len: usize,
    question_end: usize,
) {
    // The refusal is built from the UPSTREAM's packet, which carries the
    // upstream's transaction id. Stamp the client's back on first or the
    // client discards the SERVFAIL as someone else's answer and waits out
    // its own timeout — a fail-closed that looks exactly like a hang.
    let fail_ptr = s.fail_buf.as_mut_ptr();
    copy_bytes(fail_ptr, pkt, pkt_len.min(s.fail_buf.len()));
    put_u16(fail_ptr, to.id);
    refuse_with_servfail(s, to.ip, to.port, fail_ptr as *const u8, question_end);
}

/// Relay the upstream answer `pkt` to its client, AD set when this
/// resolver validated it (`secure`).
unsafe fn relay_answer(s: &mut DnsState, to: Client, pkt: *const u8, pkt_len: usize, secure: bool) {
    // Restore the client's own transaction id, then relay to the endpoint the
    // query was accepted from.
    let tx_ptr = s.tx_buf.as_mut_ptr();
    copy_bytes(tx_ptr, pkt, pkt_len);
    put_u16(tx_ptr, to.id);

    // AD says THIS resolver validated, so it is set only when this resolver
    // did. An upstream's AD bit is its claim about its own work and is
    // cleared: relaying it would pass off someone else's assurance as ours.
    let flags = u16::from_be_bytes([*tx_ptr.add(2), *tx_ptr.add(3)]);
    let flags = if secure {
        s.dnssec_secure = s.dnssec_secure.wrapping_add(1);
        flags | FLAG_AD
    } else {
        flags & !FLAG_AD
    };
    put_u16(tx_ptr.add(2), flags);

    send_server_reply(
        s as *mut DnsState,
        to.ip,
        to.port,
        tx_ptr as *const u8,
        pkt_len,
    );
}

// ============================================================================
// DNSSEC: held answers, verified a step's share at a time
// ============================================================================

/// A free held slot, or `None`: every slot taken, or no table (`dnssec`
/// off).
unsafe fn free_held(s: &DnsState) -> Option<usize> {
    if s.dnssec_work.is_null() {
        return None;
    }
    let w = &*s.dnssec_work;
    w.held.iter().position(|h| h.used == 0)
}

/// The held answer that arrived first, or `None`.
fn oldest_held(w: &DnssecWork) -> Option<usize> {
    let mut best: Option<(usize, u32)> = None;
    let mut i = 0usize;
    while i < DNSSEC_HELD {
        let h = &w.held[i];
        if h.used != 0 {
            let age = w.next_seq.wrapping_sub(h.seq);
            if best.is_none_or(|(_, oldest)| age > oldest) {
                best = Some((i, age));
            }
        }
        i += 1;
    }
    best.map(|(i, _)| i)
}

/// What the step may spend verifying: the provider's share of the step
/// deadline the kernel enforces, at this core's clock, taken once a step.
/// Where no step profile prices the units (a host) it is unbounded.
unsafe fn dnssec_meter(s: &DnsState) -> Meter {
    #[cfg(feature = "host-test")]
    if s.dnssec_pace != u32::MAX {
        return Meter::instructions(s.dnssec_pace);
    }
    Meter::for_call(0, dev_step_deadline_us(s.sys()), s.sys_hz)
}

/// Verify held answers, oldest first, while the step's meter allows, and
/// answer each as it finishes: relayed with AD when its signature
/// verified, refused SERVFAIL when it did not. Whether a unit ran.
unsafe fn dnssec_step(s: &mut DnsState) -> bool {
    let w = s.dnssec_work;
    if w.is_null() {
        return false;
    }
    let mut meter = dnssec_meter(s);
    loop {
        if (*w).active == HELD_NONE {
            let Some(i) = oldest_held(&*w) else {
                break;
            };
            let h = &*(*w).held.as_ptr().add(i);
            let anchor = &s.anchors[usize::from(h.anchor)];
            let key = &anchor.rdata[..usize::from(anchor.rdata_len)];
            let sig = held_signature(h);
            if !(*w).job.begin(h.algorithm, key, sig) {
                finish_held(s, i, false);
                continue;
            }
            (*w).active = i as u8;
        }
        let i = usize::from((*w).active);
        let h = &*(*w).held.as_ptr().add(i);
        let anchor = &s.anchors[usize::from(h.anchor)];
        let key = &anchor.rdata[..usize::from(anchor.rdata_len)];
        let signed = &h.signed[..usize::from(h.signed_len)];
        let sig = held_signature(h);
        match (*w).job.advance(key, signed, sig, &mut meter) {
            RrsigStep::Pending => break,
            RrsigStep::Done(ok) => {
                (*w).active = HELD_NONE;
                finish_held(s, i, ok);
            }
        }
    }
    #[cfg(feature = "host-test")]
    if meter.started() {
        s.dnssec_job_steps = s.dnssec_job_steps.wrapping_add(1);
    }
    meter.started()
}

/// The signature bytes of a held answer.
fn held_signature(h: &HeldAnswer) -> &[u8] {
    let at = usize::from(h.sig_off);
    h.pkt.get(at..at + usize::from(h.sig_len)).unwrap_or(&[])
}

/// Answer held answer `i`'s client and free its slot.
unsafe fn finish_held(s: &mut DnsState, i: usize, verified: bool) {
    let h = &mut *(*s.dnssec_work).held.as_mut_ptr().add(i);
    h.used = 0;
    let to = Client {
        id: h.client_id,
        ip: h.client_ip,
        port: h.client_port,
    };
    let pkt = h.pkt.as_ptr();
    let pkt_len = usize::from(h.pkt_len);
    if verified {
        relay_answer(s, to, pkt, pkt_len, true);
    } else {
        refuse_bogus(s, to, pkt, pkt_len, usize::from(h.question_end));
    }
}

/// Take the held-answer table from the heap (heap.md rule 5) when
/// `dnssec: validate`. `false` when the heap cannot hold it.
unsafe fn take_dnssec_work(s: &mut DnsState) -> bool {
    if s.dnssec == 0 {
        return true;
    }
    let bytes = core::mem::size_of::<DnssecWork>();
    let block = heap_alloc(s.sys(), bytes as u32) as *mut DnssecWork;
    if block.is_null() {
        return false;
    }
    core::ptr::write_bytes(block as *mut u8, 0, bytes);
    // Zeroed memory is every field but the job's state, which is written
    // in place: the job is kilobytes, never built on the stack.
    RrsigVerifyJob::init_in_place(core::ptr::addr_of_mut!((*block).job));
    (*block).active = HELD_NONE;
    s.dnssec_work = block;
    true
}

// ============================================================================
// Wire helpers shared by DNS64 and UPDATE
// ============================================================================

/// True when `name` equals `zone` or ends with `.zone`.
unsafe fn name_within(name: *const u8, name_len: usize, zone: *const u8, zone_len: usize) -> bool {
    if zone_len == 0 {
        return false;
    }
    if names_equal(name, name_len, zone, zone_len) {
        return true;
    }
    if name_len <= zone_len || *name.add(name_len - zone_len - 1) != b'.' {
        return false;
    }
    names_equal(name.add(name_len - zone_len), zone_len, zone, zone_len)
}

/// Position of `needle` in `data[..len]`, or `len` when absent.
unsafe fn find_byte(data: *const u8, len: usize, needle: u8) -> usize {
    let mut i = 0;
    while i < len {
        if *data.add(i) == needle {
            return i;
        }
        i += 1;
    }
    len
}

// ============================================================================
// DNS64: configuration
// ============================================================================

/// Parse `dns64_prefix`: either `"<ipv6>/<len>"` text or 16 prefix bytes
/// followed by one length byte. A length RFC 6052 does not define, a bit set
/// past it, or a set `u` octet marks the configuration bad and construction
/// is refused.
unsafe fn parse_dns64_prefix(s: &mut DnsState, data: *const u8, len: usize) {
    if len == 0 {
        return;
    }
    let mut prefix = [0u8; 16];
    // Text is hex digits, colons and one slash. Seventeen bytes that are
    // not all of those are the binary form: its prefix bytes past any
    // admitted length are zero, which no text holds, so the two never
    // collide whatever byte the prefix starts with.
    let mut text = true;
    let mut k = 0;
    while k < len {
        text &= matches!(*data.add(k), b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F' | b':' | b'/');
        k += 1;
    }
    let bits = if len == 17 && !text {
        copy_bytes(prefix.as_mut_ptr(), data, 16);
        Some(*data.add(16))
    } else {
        parse_ipv6_prefix_text(data, len, &mut prefix)
    };
    let Some(bits) = bits else {
        s.dns64_bad = 1;
        return;
    };
    if !nat_core::nat64_prefix_valid(&prefix, bits) {
        s.dns64_bad = 1;
        return;
    }
    s.dns64_prefix = prefix;
    s.dns64_prefix_len = bits;
    s.dns64_enabled = 1;
    s.dns64_wkp = u8::from(bits == 96 && s.dns64_prefix == DNS64_WELL_KNOWN_PREFIX);
}

/// The synthesized address for `ip` (host order) under the configured
/// prefix: the translator's own RFC 6052 embedding (`nat64_embed`), so the
/// two name one address for one IPv4 address. `None` for an address the
/// embedding refuses — which `dns64_excluded` has already excluded.
fn dns64_address(s: &DnsState, ip: u32) -> Option<[u8; 16]> {
    nat_core::nat64_embed(&s.dns64_prefix, s.dns64_prefix_len, ip.to_be_bytes()).ok()
}

/// Parse `"<ipv6>/<len>"` into `out`, returning the length. RFC 4291 text
/// form with one optional `::`, no embedded IPv4 form.
unsafe fn parse_ipv6_prefix_text(data: *const u8, len: usize, out: &mut [u8; 16]) -> Option<u8> {
    let slash = find_byte(data, len, b'/');
    if slash == len {
        return None;
    }
    // Length suffix.
    let mut bits: u32 = 0;
    let mut i = slash + 1;
    if i >= len {
        return None;
    }
    while i < len {
        let c = *data.add(i);
        if !c.is_ascii_digit() {
            return None;
        }
        bits = bits * 10 + (c - b'0') as u32;
        if bits > 128 {
            return None;
        }
        i += 1;
    }
    // Address groups, with at most one `::` gap.
    let mut groups = [0u16; 8];
    let mut count = 0usize;
    let mut gap: Option<usize> = None;
    let mut pos = 0usize;
    if slash >= 2 && *data == b':' && *data.add(1) == b':' {
        gap = Some(0);
        pos = 2;
    }
    while pos < slash {
        let mut val: u32 = 0;
        let mut digits = 0usize;
        while pos < slash && *data.add(pos) != b':' {
            let c = *data.add(pos);
            let d = hex::nibble(c)?;
            val = (val << 4) | d as u32;
            digits += 1;
            if digits > 4 {
                return None;
            }
            pos += 1;
        }
        if digits == 0 || count >= 8 {
            return None;
        }
        groups[count] = val as u16;
        count += 1;
        if pos < slash {
            // A separator: `:` or `::`.
            pos += 1;
            if pos < slash && *data.add(pos) == b':' {
                if gap.is_some() {
                    return None;
                }
                gap = Some(count);
                pos += 1;
            } else if pos >= slash {
                return None;
            }
        }
    }
    let mut full = [0u16; 8];
    match gap {
        Some(g) => {
            if count >= 8 {
                return None;
            }
            let mut k = 0;
            while k < g {
                full[k] = groups[k];
                k += 1;
            }
            let tail = count - g;
            let mut t = 0;
            while t < tail {
                full[8 - tail + t] = groups[g + t];
                t += 1;
            }
        }
        None => {
            if count != 8 {
                return None;
            }
            full = groups;
        }
    }
    let mut k = 0;
    while k < 8 {
        let b = full[k].to_be_bytes();
        out[2 * k] = b[0];
        out[2 * k + 1] = b[1];
        k += 1;
    }
    Some(bits as u8)
}

/// Parse one `dns64_exclude` entry `"a.b.c.d/n"` (or `"a.b.c.d"` for /32).
unsafe fn parse_dns64_exclude(s: &mut DnsState, data: *const u8, len: usize) {
    if s.dns64_exclude_count as usize >= MAX_DNS64_EXCLUDES {
        return;
    }
    if let Some(prefix) = parse_v4_prefix(data, len) {
        let idx = s.dns64_exclude_count as usize;
        s.dns64_exclude[idx] = prefix;
        s.dns64_exclude_count += 1;
    }
}

/// `allow`: a source prefix entitled to recursion, `"a.b.c.d/n"`.
unsafe fn parse_allow(s: &mut DnsState, data: *const u8, len: usize) {
    if s.allow_count as usize >= MAX_ALLOW_PREFIXES {
        return;
    }
    if let Some(prefix) = parse_v4_prefix(data, len) {
        let idx = s.allow_count as usize;
        s.allow[idx] = prefix;
        s.allow_count += 1;
    }
}

/// An IPv4 prefix in `"a.b.c.d/n"` text (`/32` when the length is absent),
/// as `(network, mask)` in host order. `None` for an empty value, a length
/// past 32 or not a number, and a bare `0.0.0.0` with no length (an unparsed
/// address reads as zero, and only `/0` means everything on purpose).
unsafe fn parse_v4_prefix(data: *const u8, len: usize) -> Option<(u32, u32)> {
    if len == 0 {
        return None;
    }
    let slash = find_byte(data, len, b'/');
    let ip = parse_ipv4(data, slash);
    let mut bits: u32 = 32;
    if slash < len {
        bits = 0;
        let mut i = slash + 1;
        if i >= len {
            return None;
        }
        while i < len {
            let c = *data.add(i);
            if !c.is_ascii_digit() {
                return None;
            }
            bits = bits * 10 + (c - b'0') as u32;
            if bits > 32 {
                return None;
            }
            i += 1;
        }
    }
    if ip == 0 && bits != 0 && slash == len {
        return None;
    }
    let mask = if bits == 0 {
        0
    } else {
        u32::MAX << (32 - bits)
    };
    Some((ip & mask, mask))
}

/// True when `ip` (host order) must not be translated: it matches a
/// configured exclusion, or a non-global range while the default policy
/// applies — no exclusions configured, or the well-known prefix in use.
fn dns64_excluded(s: &DnsState, ip: u32) -> bool {
    let mut i = 0;
    while i < s.dns64_exclude_count as usize {
        let (net, mask) = s.dns64_exclude[i];
        if ip & mask == net {
            return true;
        }
        i += 1;
    }
    // The non-global ranges, excluded by default and always under the
    // well-known prefix: the translator's own test (`nat_v4_is_global`),
    // so synthesis never names an address it refuses to translate.
    (s.dns64_exclude_count == 0 || s.dns64_wkp != 0)
        && !nat_core::nat_v4_is_global(ip.to_be_bytes())
}

/// Host-test entry that publishes a new prefix generation, so a gate can
/// move the generation beneath a query in flight. Pending work keeps the
/// generation it was accepted under and completes without synthesis.
/// Host-test entry that meters the DNSSEC verification at `instructions`
/// a step, as a target's step deadline would (`u32::MAX`: the deadline's
/// own, unbounded on a host).
#[cfg(feature = "host-test")]
pub fn dnssec_pace(state: *mut u8, instructions: u32) {
    // SAFETY: the caller passes this module's own state.
    let s = unsafe { &mut *(state as *mut DnsState) };
    s.dnssec_pace = instructions;
}

/// Host-test view of the DNSSEC counters: `(secure, bogus, held_full,
/// held, job_steps)` — answers validated, refused as bogus, refused for a
/// full table, held now, and steps in which a verification ran a unit.
#[cfg(feature = "host-test")]
pub fn dnssec_counters(state: *mut u8) -> (u32, u32, u32, usize, u32) {
    // SAFETY: the caller passes this module's own state.
    let s = unsafe { &*(state as *const DnsState) };
    let held = if s.dnssec_work.is_null() {
        0
    } else {
        // SAFETY: the instance's table, live while the instance is.
        unsafe { (*s.dnssec_work).held.iter().filter(|h| h.used != 0).count() }
    };
    (
        s.dnssec_secure,
        s.dnssec_bogus,
        s.dnssec_held_full,
        held,
        s.dnssec_job_steps,
    )
}

/// Answers this build holds while their signatures verify.
pub const DNSSEC_HELD_ANSWERS: usize = DNSSEC_HELD;

#[cfg(feature = "host-test")]
pub fn dns64_publish_prefix(state: *mut u8, prefix: &[u8; DNS64_PREFIX_BYTES], bits: u8) {
    let s = unsafe { &mut *(state as *mut DnsState) };
    if !nat_core::nat64_prefix_valid(prefix, bits) {
        return;
    }
    s.dns64_prefix = *prefix;
    s.dns64_prefix_len = bits;
    s.dns64_wkp = u8::from(bits == 96 && s.dns64_prefix == DNS64_WELL_KNOWN_PREFIX);
    s.dns64_enabled = 1;
    s.dns64_generation = s.dns64_generation.wrapping_add(1);
}

/// True when the query carries an OPT record with DO set. A query whose
/// additional section does not parse is treated as DO: it is forwarded
/// unchanged, which is the safe direction.
unsafe fn query_has_do(pkt: *const u8, pkt_len: usize, question_end: usize) -> bool {
    let ancount = u16::from_be_bytes([*pkt.add(6), *pkt.add(7)]) as usize;
    let nscount = u16::from_be_bytes([*pkt.add(8), *pkt.add(9)]) as usize;
    let arcount = u16::from_be_bytes([*pkt.add(10), *pkt.add(11)]) as usize;
    if arcount == 0 {
        return false;
    }
    let pos = match skip_rrs(pkt, pkt_len, question_end, ancount + nscount) {
        Some(p) => p,
        None => return true,
    };
    if arcount > MAX_SECTION_RRS {
        return true;
    }
    let mut scratch = [0u8; MAX_NAME_LEN + 1];
    let mut p = pos;
    let mut i = 0;
    while i < arcount {
        let rr = match parse_rr(pkt, pkt_len, p, scratch.as_mut_ptr()) {
            Some(r) => r,
            None => return true,
        };
        // The OPT TTL field is extended RCODE, version, then the 16 flag
        // bits; DO is the top flag bit.
        if rr.rtype == QTYPE_OPT && (rr.ttl & 0xFFFF) as u16 & EDNS_DO != 0 {
            return true;
        }
        p = rr.next;
        i += 1;
    }
    false
}

// ============================================================================
// DNS64: answers
// ============================================================================

/// Bytes an AAAA record with a name pointer occupies.
const AAAA_RECORD_LEN: usize = 28;

/// Synthesized AAAA for a locally configured host, at the local TTL.
unsafe fn build_aaaa_local_response(
    s: &DnsState,
    query_pkt: *const u8,
    question_end: usize,
    ip: u32,
    tx: *mut u8,
) -> usize {
    let Some(a) = dns64_address(s, ip) else {
        return 0;
    };
    let mut pos = begin_local_response(query_pkt, question_end, 0, 1, AAAA_RECORD_LEN, tx);
    if pos == 0 {
        return 0;
    }
    *tx.add(pos) = 0xC0;
    *tx.add(pos + 1) = 0x0C;
    pos += 2;
    put_u16(tx.add(pos), QTYPE_AAAA);
    put_u16(tx.add(pos + 2), QCLASS_IN);
    put_u32(tx.add(pos + 4), s.ttl);
    put_u16(tx.add(pos + 8), 16);
    pos += 10;
    copy_bytes(tx.add(pos), a.as_ptr(), 16);
    pos += 16;
    pos
}

/// What the first-phase AAAA answer turned out to be.
enum AaaaOutcome {
    /// Relay the upstream bytes unchanged: a native answer, a referral, an
    /// error, or a truncated one.
    Relay,
    /// Refuse with SERVFAIL: DNAME, an alias loop, a chain past its bound,
    /// or a section that does not parse.
    ServFail,
    /// A complete NODATA at the terminal owner: start the A phase.
    Nodata,
}

/// Classify the first-phase answer for `slot`, recording the terminal owner,
/// the alias chain and the negative TTL into the slot.
unsafe fn classify_aaaa_answer(
    slot: &mut PendingQuery,
    pkt: *const u8,
    pkt_len: usize,
    question_end: usize,
) -> AaaaOutcome {
    let flags = u16::from_be_bytes([*pkt.add(2), *pkt.add(3)]);
    if flags & RCODE_MASK != 0 || flags & FLAG_TC != 0 {
        return AaaaOutcome::Relay;
    }
    let ancount = u16::from_be_bytes([*pkt.add(6), *pkt.add(7)]) as usize;
    let nscount = u16::from_be_bytes([*pkt.add(8), *pkt.add(9)]) as usize;
    if ancount > MAX_SECTION_RRS || nscount > MAX_SECTION_RRS {
        return AaaaOutcome::ServFail;
    }

    let mut owner = [0u8; MAX_NAME_LEN + 1];
    let mut target = [0u8; MAX_NAME_LEN + 1];
    // Every owner visited so far, for loop detection: the question plus one
    // per hop.
    let mut visited = [[0u8; MAX_NAME_LEN + 1]; MAX_CNAME_HOPS + 1];
    let mut visited_len = [0usize; MAX_CNAME_HOPS + 1];
    copy_bytes(
        visited[0].as_mut_ptr(),
        slot.qname.as_ptr(),
        slot.qname_len as usize,
    );
    visited_len[0] = slot.qname_len as usize;
    let mut hops = 0usize;
    slot.chain_len = 0;
    slot.chain_rrs = 0;

    loop {
        let cur = visited[hops].as_ptr();
        let cur_len = visited_len[hops];
        let mut found_aaaa = false;
        let mut cname: Option<(usize, u32)> = None;
        let mut pos = question_end;
        let mut i = 0;
        while i < ancount {
            let rr = match parse_rr(pkt, pkt_len, pos, owner.as_mut_ptr()) {
                Some(r) => r,
                None => return AaaaOutcome::ServFail,
            };
            if rr.rtype == QTYPE_DNAME {
                return AaaaOutcome::ServFail;
            }
            if names_equal(owner.as_ptr(), rr.owner_len, cur, cur_len) {
                if rr.rtype == QTYPE_AAAA {
                    // RFC 6147 §5.1.4: an AAAA in the excluded set — always
                    // the IPv4-mapped `::ffff:0:0/96` — is treated as
                    // absent, so the A phase synthesizes in its place.
                    if !aaaa_excluded(pkt, rr.rdata_off, rr.next) {
                        found_aaaa = true;
                    }
                } else if rr.rtype == QTYPE_CNAME && cname.is_none() {
                    let (t_len, end) =
                        match read_name(pkt, pkt_len, rr.rdata_off, target.as_mut_ptr()) {
                            Some(v) => v,
                            None => return AaaaOutcome::ServFail,
                        };
                    if end != rr.next {
                        return AaaaOutcome::ServFail;
                    }
                    cname = Some((t_len, rr.ttl));
                }
            }
            pos = rr.next;
            i += 1;
        }
        if found_aaaa {
            return AaaaOutcome::Relay;
        }
        let (t_len, ttl) = match cname {
            Some(c) => c,
            None => break,
        };
        hops += 1;
        if hops > MAX_CNAME_HOPS {
            return AaaaOutcome::ServFail;
        }
        let mut v = 0;
        while v < hops {
            if names_equal(visited[v].as_ptr(), visited_len[v], target.as_ptr(), t_len) {
                return AaaaOutcome::ServFail;
            }
            v += 1;
        }
        // Re-encode the alias uncompressed: owner, CNAME, IN, its own TTL,
        // target.
        let need = cur_len + 2 + 10 + t_len + 2;
        let base = slot.chain_len as usize;
        if base + need > MAX_CHAIN_BYTES {
            return AaaaOutcome::ServFail;
        }
        let ch = slot.chain.as_mut_ptr().add(base);
        let owner_wire = encode_name(cur, cur_len, ch);
        if owner_wire == 0 {
            return AaaaOutcome::ServFail;
        }
        let mut p = owner_wire;
        put_u16(ch.add(p), QTYPE_CNAME);
        put_u16(ch.add(p + 2), QCLASS_IN);
        put_u32(ch.add(p + 4), ttl);
        p += 8;
        let rdlen_pos = p;
        p += 2;
        let target_wire = encode_name(target.as_ptr(), t_len, ch.add(p));
        if target_wire == 0 {
            return AaaaOutcome::ServFail;
        }
        put_u16(ch.add(rdlen_pos), target_wire as u16);
        p += target_wire;
        slot.chain_len = (base + p) as u16;
        slot.chain_rrs += 1;
        copy_bytes(visited[hops].as_mut_ptr(), target.as_ptr(), t_len);
        visited_len[hops] = t_len;
    }

    // No AAAA at the terminal owner. Distinguish a referral (NS without SOA
    // and nothing answered) from NODATA, and capture the negative TTL.
    let term_len = visited_len[hops];
    copy_bytes(slot.term.as_mut_ptr(), visited[hops].as_ptr(), term_len);
    slot.term_len = term_len as u8;
    slot.has_soa = 0;
    let auth = match skip_rrs(pkt, pkt_len, question_end, ancount) {
        Some(p) => p,
        None => return AaaaOutcome::ServFail,
    };
    let mut pos = auth;
    let mut saw_ns = false;
    let mut i = 0;
    while i < nscount {
        let rr = match parse_rr(pkt, pkt_len, pos, owner.as_mut_ptr()) {
            Some(r) => r,
            None => return AaaaOutcome::ServFail,
        };
        if rr.rtype == QTYPE_SOA {
            // MNAME, RNAME, then five u32s of which MINIMUM is the last.
            let (_, p1) = match read_name(pkt, pkt_len, rr.rdata_off, target.as_mut_ptr()) {
                Some(v) => v,
                None => return AaaaOutcome::ServFail,
            };
            let (_, p2) = match read_name(pkt, pkt_len, p1, target.as_mut_ptr()) {
                Some(v) => v,
                None => return AaaaOutcome::ServFail,
            };
            if p2 + 20 > rr.next {
                return AaaaOutcome::ServFail;
            }
            let minimum = u32::from_be_bytes([
                *pkt.add(p2 + 16),
                *pkt.add(p2 + 17),
                *pkt.add(p2 + 18),
                *pkt.add(p2 + 19),
            ]);
            slot.neg_ttl = if rr.ttl < minimum { rr.ttl } else { minimum };
            slot.has_soa = 1;
        } else if rr.rtype == QTYPE_NS {
            saw_ns = true;
        }
        pos = rr.next;
        i += 1;
    }
    if saw_ns && slot.has_soa == 0 && ancount == 0 {
        return AaaaOutcome::Relay;
    }
    AaaaOutcome::Nodata
}

/// Whether the AAAA record data at `[at, end)` is in DNS64's excluded set:
/// the IPv4-mapped prefix `::ffff:0:0/96` (RFC 6147 §5.1.4, mandatory).
unsafe fn aaaa_excluded(pkt: *const u8, at: usize, end: usize) -> bool {
    if end - at != 16 {
        return false;
    }
    let mut i = 0;
    while i < 10 {
        if *pkt.add(at + i) != 0 {
            return false;
        }
        i += 1;
    }
    *pkt.add(at + 10) == 0xFF && *pkt.add(at + 11) == 0xFF
}

/// Header and question for an answer to the slot's original AAAA question.
/// Returns the write position, or 0 when it cannot fit.
unsafe fn begin_dns64_answer(slot: &PendingQuery, ancount: u16, tx: *mut u8) -> usize {
    put_u16(tx, slot.client_id);
    // AD is never claimed for a fabricated RRset; AA is never claimed for a
    // forwarded one.
    let flags = FLAG_QR | FLAG_RA | (slot.client_flags & FLAG_RD);
    put_u16(tx.add(2), flags);
    put_u16(tx.add(4), 1);
    put_u16(tx.add(6), ancount);
    put_u16(tx.add(8), 0);
    put_u16(tx.add(10), 0);
    let qlen = slot.qname_len as usize;
    if DNS_HEADER_LEN + qlen + 2 + 4 > DNS_MAX_PACKET {
        return 0;
    }
    let n = encode_name(slot.qname.as_ptr(), qlen, tx.add(DNS_HEADER_LEN));
    if n == 0 {
        return 0;
    }
    let mut pos = DNS_HEADER_LEN + n;
    put_u16(tx.add(pos), QTYPE_AAAA);
    put_u16(tx.add(pos + 2), QCLASS_IN);
    pos += 4;
    // The preserved alias chain, whole or not at all.
    let chain_len = slot.chain_len as usize;
    if pos + chain_len > DNS_MAX_PACKET {
        return 0;
    }
    copy_bytes(tx.add(pos), slot.chain.as_ptr(), chain_len);
    pos + chain_len
}

/// The answer to the original AAAA question with `count` synthesized
/// addresses at `ttl`, or the chain alone when `count` is 0 (NODATA).
/// Records that do not fit are dropped whole and TC is set.
unsafe fn build_dns64_answer(
    s: &DnsState,
    slot: &PendingQuery,
    addrs: &[u32; MAX_SYNTH_ADDRS],
    count: usize,
    ttl: u32,
    tx: *mut u8,
) -> usize {
    let chain_rrs = slot.chain_rrs as u16;
    let mut pos = begin_dns64_answer(slot, chain_rrs, tx);
    if pos == 0 {
        return 0;
    }
    let term_len = slot.term_len as usize;
    let mut written: u16 = 0;
    let mut i = 0;
    while i < count {
        let Some(a) = dns64_address(s, addrs[i]) else {
            i += 1;
            continue;
        };
        // Owner: the terminal name, as a pointer to the question when it is
        // the question.
        let owner_len = if term_len == slot.qname_len as usize {
            2
        } else {
            term_len + 2
        };
        let need = owner_len + 10 + 16;
        if pos + need > DNS_MAX_PACKET {
            let flags = u16::from_be_bytes([*tx.add(2), *tx.add(3)]) | FLAG_TC;
            put_u16(tx.add(2), flags);
            break;
        }
        if owner_len == 2 {
            *tx.add(pos) = 0xC0;
            *tx.add(pos + 1) = 0x0C;
            pos += 2;
        } else {
            let n = encode_name(slot.term.as_ptr(), term_len, tx.add(pos));
            if n == 0 {
                return 0;
            }
            pos += n;
        }
        put_u16(tx.add(pos), QTYPE_AAAA);
        put_u16(tx.add(pos + 2), QCLASS_IN);
        put_u32(tx.add(pos + 4), ttl);
        put_u16(tx.add(pos + 8), 16);
        pos += 10;
        copy_bytes(tx.add(pos), a.as_ptr(), 16);
        pos += 16;
        written += 1;
        i += 1;
    }
    put_u16(tx.add(6), chain_rrs + written);
    pos
}

/// Finish the second phase for `slot` from the upstream A answer: collect
/// the terminal owner's translatable addresses, compute the TTL, and answer
/// the client. Anything but a NOERROR answer with such addresses answers
/// the original question as NODATA with the preserved chain.
unsafe fn finish_dns64(
    state: *mut DnsState,
    slot: PendingQuery,
    pkt: *const u8,
    pkt_len: usize,
    question_end: usize,
    now_ms: u32,
) {
    let s = &mut *state;
    let flags = u16::from_be_bytes([*pkt.add(2), *pkt.add(3)]);
    let mut addrs = [0u32; MAX_SYNTH_ADDRS];
    let mut count = 0usize;
    let mut min_ttl = u32::MAX;
    if flags & RCODE_MASK == 0
        && flags & FLAG_TC == 0
        && slot.dns64_gen == s.dns64_generation
        && s.dns64_enabled != 0
    {
        let ancount = u16::from_be_bytes([*pkt.add(6), *pkt.add(7)]) as usize;
        let mut owner = [0u8; MAX_NAME_LEN + 1];
        let mut pos = question_end;
        let mut i = 0;
        while i < ancount && i < MAX_SECTION_RRS {
            let rr = match parse_rr(pkt, pkt_len, pos, owner.as_mut_ptr()) {
                Some(r) => r,
                None => break,
            };
            if rr.rtype == QTYPE_A
                && rr.rclass == QCLASS_IN
                && rr.rdlen == 4
                && names_equal(
                    owner.as_ptr(),
                    rr.owner_len,
                    slot.term.as_ptr(),
                    slot.term_len as usize,
                )
            {
                let ip = u32::from_be_bytes([
                    *pkt.add(rr.rdata_off),
                    *pkt.add(rr.rdata_off + 1),
                    *pkt.add(rr.rdata_off + 2),
                    *pkt.add(rr.rdata_off + 3),
                ]);
                if !dns64_excluded(s, ip) && count < MAX_SYNTH_ADDRS {
                    addrs[count] = ip;
                    count += 1;
                    if rr.ttl < min_ttl {
                        min_ttl = rr.ttl;
                    }
                }
            }
            pos = rr.next;
            i += 1;
        }
    }
    // RFC 6147 §5.1.7: min(remaining A TTL, negative SOA TTL), or the A TTL
    // capped without a SOA; the time already spent resolving is deducted.
    let elapsed_s = now_ms.wrapping_sub(slot.start_ms) / 1000;
    let remaining = if min_ttl == u32::MAX {
        0
    } else {
        min_ttl.saturating_sub(elapsed_s)
    };
    let bound = if slot.has_soa != 0 {
        slot.neg_ttl
    } else {
        DNS64_TTL_CAP_S
    };
    let ttl = if remaining < bound { remaining } else { bound };
    let tx_ptr = s.tx_buf.as_mut_ptr();
    let len = build_dns64_answer(s, &slot, &addrs, count, ttl, tx_ptr);
    if len > 0 {
        send_server_reply(
            state,
            slot.client_ip,
            slot.client_port,
            tx_ptr as *const u8,
            len,
        );
    }
}

/// Send the follow-up A question for the slot's terminal owner under a
/// fresh upstream id, in the same slot and against the same deadline.
/// Returns false when no id could be drawn or the send was refused; the
/// slot is released and the caller answers SERVFAIL.
unsafe fn start_a_phase(state: *mut DnsState, slot_idx: usize, now_ms: u32) -> bool {
    let s = &mut *state;
    let upstream_id = match alloc_upstream_id(s, now_ms) {
        Some(id) => id,
        None => return false,
    };
    let tx_ptr = s.tx_buf.as_mut_ptr();
    let e = &mut *s.pending.as_mut_ptr().add(slot_idx);
    put_u16(tx_ptr, upstream_id);
    put_u16(tx_ptr.add(2), FLAG_RD);
    put_u16(tx_ptr.add(4), 1);
    put_u16(tx_ptr.add(6), 0);
    put_u16(tx_ptr.add(8), 0);
    put_u16(tx_ptr.add(10), 0);
    let term_len = e.term_len as usize;
    let n = encode_name(e.term.as_ptr(), term_len, tx_ptr.add(DNS_HEADER_LEN));
    if n == 0 {
        return false;
    }
    let mut pos = DNS_HEADER_LEN + n;
    put_u16(tx_ptr.add(pos), QTYPE_A);
    put_u16(tx_ptr.add(pos + 2), QCLASS_IN);
    pos += 4;
    e.upstream_id = upstream_id;
    e.phase = PHASE_A;
    e.qtype = QTYPE_A;
    e.qname_hash = fnv1a_lower(e.term.as_ptr(), term_len);
    e.active = 1;
    if !send_upstream_query(state, slot_idx, tx_ptr as *const u8, pos) {
        e.active = 0;
        return false;
    }
    true
}

/// Answer `slot`'s client with SERVFAIL from the slot's own question.
unsafe fn servfail_slot(state: *mut DnsState, slot: &PendingQuery) {
    let s = &mut *state;
    s.forward_refusals = s.forward_refusals.wrapping_add(1);
    let tx_ptr = s.tx_buf.as_mut_ptr();
    let mut pos = begin_dns64_answer(slot, 0, tx_ptr);
    if pos == 0 {
        return;
    }
    // The chain is not part of a refusal.
    pos -= slot.chain_len as usize;
    let flags = u16::from_be_bytes([*tx_ptr.add(2), *tx_ptr.add(3)]) | RCODE_SERVFAIL;
    put_u16(tx_ptr.add(2), flags);
    send_server_reply(
        state,
        slot.client_ip,
        slot.client_port,
        tx_ptr as *const u8,
        pos,
    );
}

// ============================================================================
// Dynamic update: configuration
// ============================================================================

/// `update_zone`: the apex, dotted lowercase without a trailing dot.
unsafe fn parse_update_zone(s: &mut DnsState, data: *const u8, len: usize) {
    if len == 0 {
        return;
    }
    let n = copy_name_lower(s.update_zone.as_mut_ptr(), MAX_ZONE_NAME, data, len);
    if n == 0 {
        return;
    }
    s.update_zone_len = n as u8;
    s.update_enabled = 1;
}

/// `update_path`: the committed-generation file.
unsafe fn parse_update_path(s: &mut DnsState, data: *const u8, len: usize) {
    if len == 0 || len > MAX_ZONE_PATH {
        return;
    }
    copy_bytes(s.update_path.as_mut_ptr(), data, len);
    s.update_path_len = len as u8;
}

/// Record type by mnemonic, for `update_allow`.
unsafe fn parse_rtype(data: *const u8, len: usize) -> Option<u16> {
    let mut up = [0u8; 8];
    if len == 0 || len > 8 {
        return None;
    }
    let mut i = 0;
    while i < len {
        up[i] = (*data.add(i)).to_ascii_uppercase();
        i += 1;
    }
    let t = &up[..len];
    Some(match t {
        b"A" => QTYPE_A,
        b"NS" => QTYPE_NS,
        b"CNAME" => QTYPE_CNAME,
        b"PTR" => QTYPE_PTR,
        b"MX" => QTYPE_MX,
        b"TXT" => QTYPE_TXT,
        b"AAAA" => QTYPE_AAAA,
        _ => return None,
    })
}

/// One `update_allow` entry: `"keyname=name-suffix,TYPE,TYPE"`, `*` for
/// every type. A malformed entry is ignored, so the key it would have
/// admitted stays unadmitted.
unsafe fn parse_update_allow(s: &mut DnsState, data: *const u8, len: usize) {
    if RESOLVER && len != 0 {
        s.unserved = 1;
        return;
    }
    if len == 0 || s.key_count as usize >= MAX_UPDATE_KEYS {
        return;
    }
    let eq = find_byte(data, len, b'=');
    if eq == 0 || eq >= len {
        return;
    }
    let rest = data.add(eq + 1);
    let rest_len = len - eq - 1;
    let comma = find_byte(rest, rest_len, b',');
    if comma == 0 {
        return;
    }
    let idx = s.key_count as usize;
    let key = &mut *s.keys.as_mut_ptr().add(idx);
    *key = TsigKey::empty();
    let n = copy_name_lower(key.name.as_mut_ptr(), MAX_ZONE_NAME, data, eq);
    if n == 0 {
        return;
    }
    key.name_len = n as u8;
    let n = copy_name_lower(key.suffix.as_mut_ptr(), MAX_ZONE_NAME, rest, comma);
    if n == 0 {
        return;
    }
    key.suffix_len = n as u8;
    let mut pos = comma + 1;
    if pos >= rest_len {
        return;
    }
    while pos < rest_len {
        let seg = rest.add(pos);
        let seg_len = find_byte(seg, rest_len - pos, b',');
        if seg_len == 1 && *seg == b'*' {
            key.any_type = 1;
        } else {
            let t = match parse_rtype(seg, seg_len) {
                Some(t) => t,
                None => return,
            };
            if key.type_count as usize >= MAX_ALLOW_TYPES {
                return;
            }
            key.types[key.type_count as usize] = t;
            key.type_count += 1;
        }
        pos += seg_len + 1;
    }
    if key.any_type == 0 && key.type_count == 0 {
        return;
    }
    s.key_count += 1;
}

/// An admitted key whose vault slot is still to be opened.
const TSIG_PENDING: i32 = -2;

/// Open every admitted key still pending by label (`dns/tsig/<keyname>`) —
/// never generating one — from the step, since the vault may not answer at
/// construction (its store still loading). `Ok(true)` once every key is
/// open; `Ok(false)` while the vault answers `RETRY` for one, which is
/// asked again on the next step. A refusal (the vault holds no such key, or
/// the label does not fit) fails the step and the key stays pending, so no
/// UPDATE is answered as though the key were absent by choice.
unsafe fn tsig_keys_step(s: &mut DnsState) -> Result<bool, i32> {
    use abi::contracts::key_vault as kv;
    let sys = &*s.syscalls;
    let mut i = 0;
    while i < s.key_count as usize {
        let key = &mut *s.keys.as_mut_ptr().add(i);
        if key.handle != TSIG_PENDING {
            i += 1;
            continue;
        }
        let name_len = key.name_len as usize;
        let label_len = TSIG_LABEL_PREFIX.len() + name_len;
        if label_len > MAX_VAULT_LABEL {
            log_info(
                s,
                b"[dns] update key name too long for a vault label: requests under it are refused",
            );
            return Err(abi::answer::INVALID);
        }
        let mut label = [0u8; MAX_VAULT_LABEL];
        label[..TSIG_LABEL_PREFIX.len()].copy_from_slice(TSIG_LABEL_PREFIX);
        copy_bytes(
            label.as_mut_ptr().add(TSIG_LABEL_PREFIX.len()),
            key.name.as_ptr(),
            name_len,
        );
        let mut arg = [0u8; kv::open::MAX_ARG];
        let req = kv::open::Request {
            suite: kv::suite::HMAC_SHA256,
            usage: kv::usage::SIGN | kv::usage::VERIFY,
            flags: 0,
            label: &label[..label_len],
        };
        // An HMAC key has no public half: no `data`.
        let rc = match kv::open::encode(&mut arg, &req) {
            Some(n) => {
                (sys.provider_call)(-1, kv::OPEN, arg.as_mut_ptr(), n, core::ptr::null_mut(), 0)
            }
            None => abi::answer::INVALID,
        };
        if rc == abi::answer::RETRY {
            return Ok(false);
        }
        if rc < 0 {
            log_info(
                s,
                b"[dns] update key absent from vault: requests under it are refused",
            );
            return Err(rc);
        }
        key.handle = rc;
        i += 1;
    }
    Ok(true)
}

/// Index of the admitted key named `name`.
unsafe fn find_key(s: &DnsState, name: *const u8, name_len: usize) -> Option<usize> {
    let mut i = 0;
    while i < s.key_count as usize {
        let k = &*s.keys.as_ptr().add(i);
        if names_equal(k.name.as_ptr(), k.name_len as usize, name, name_len) {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Whether `key` may change records of `rtype` at `name`. A delete-all
/// (`type ANY`) needs an entry admitting every type.
unsafe fn key_permits(key: &TsigKey, name: *const u8, name_len: usize, rtype: u16) -> bool {
    if !name_within(name, name_len, key.suffix.as_ptr(), key.suffix_len as usize) {
        return false;
    }
    if key.any_type != 0 {
        return true;
    }
    if rtype == QTYPE_ANY {
        return false;
    }
    let mut i = 0;
    while i < key.type_count as usize {
        if key.types[i] == rtype {
            return true;
        }
        i += 1;
    }
    false
}

// ============================================================================
// TSIG (RFC 8945)
// ============================================================================

/// Calendar seconds the platform vouches for, or 0 when there is no
/// trusted clock — in which case no signing window can be checked and the
/// request is BADTIME.
unsafe fn trusted_now_secs(sys: &SyscallTable) -> u64 {
    use abi::kernel_abi::trusted_time as tt;
    let rec = dev_trusted_unix(sys);
    if rec[tt::OFF_FLAGS] & tt::flags::TRUSTED == 0 {
        return 0;
    }
    let mut secs = [0u8; 8];
    secs.copy_from_slice(&rec[tt::OFF_UNIX_SECONDS..tt::OFF_UNIX_SECONDS + 8]);
    u64::from_le_bytes(secs)
}

/// Append the TSIG variables (RFC 8945 §4.3.3) for `key` to `buf[pos..]`.
/// Returns the new position, or 0 when they do not fit.
/// The TSIG variables a MAC covers after the key name and algorithm
/// (RFC 8945 §4.3.3): when it was signed, the fudge, the error, and the
/// other data.
#[derive(Clone, Copy)]
struct TsigVars<'a> {
    time_signed: u64,
    fudge: u16,
    error: u16,
    other: &'a [u8],
}

unsafe fn put_tsig_vars(
    buf: *mut u8,
    cap: usize,
    pos: usize,
    key: &TsigKey,
    vars: &TsigVars<'_>,
) -> usize {
    let TsigVars {
        time_signed,
        fudge,
        error,
        other,
    } = *vars;
    let name_len = key.name_len as usize;
    let need = name_len + 2 + 6 + TSIG_ALG_HMAC_SHA256.len() + 2 + 6 + 2 + 2 + 2 + other.len();
    if pos + need > cap {
        return 0;
    }
    let mut p = pos;
    let n = encode_name(key.name.as_ptr(), name_len, buf.add(p));
    if n == 0 {
        return 0;
    }
    p += n;
    put_u16(buf.add(p), QCLASS_ANY);
    put_u32(buf.add(p + 2), 0);
    p += 6;
    let n = encode_name(
        TSIG_ALG_HMAC_SHA256.as_ptr(),
        TSIG_ALG_HMAC_SHA256.len(),
        buf.add(p),
    );
    p += n;
    let t = time_signed.to_be_bytes();
    copy_bytes(buf.add(p), t.as_ptr().add(2), 6);
    p += 6;
    put_u16(buf.add(p), fudge);
    put_u16(buf.add(p + 2), error);
    put_u16(buf.add(p + 4), other.len() as u16);
    p += 6;
    copy_bytes(buf.add(p), other.as_ptr(), other.len());
    p + other.len()
}

/// Locate and parse the TSIG record, which must be the last record of the
/// additional section (RFC 8945 §5.1). `sections` is the offset just past
/// the question.
unsafe fn parse_tsig(
    s: &DnsState,
    pkt: *const u8,
    pkt_len: usize,
    question_end: usize,
    info: &mut TsigInfo,
) -> TsigVerdict {
    let ancount = u16::from_be_bytes([*pkt.add(6), *pkt.add(7)]) as usize;
    let nscount = u16::from_be_bytes([*pkt.add(8), *pkt.add(9)]) as usize;
    let arcount = u16::from_be_bytes([*pkt.add(10), *pkt.add(11)]) as usize;
    if arcount == 0 {
        return TsigVerdict::Absent;
    }
    let pos = match skip_rrs(pkt, pkt_len, question_end, ancount + nscount) {
        Some(p) => p,
        None => return TsigVerdict::Malformed,
    };
    let pos = match skip_rrs(pkt, pkt_len, pos, arcount - 1) {
        Some(p) => p,
        None => return TsigVerdict::Malformed,
    };
    let mut owner = [0u8; MAX_NAME_LEN + 1];
    let rr = match parse_rr(pkt, pkt_len, pos, owner.as_mut_ptr()) {
        Some(r) => r,
        None => return TsigVerdict::Malformed,
    };
    if rr.rtype != QTYPE_TSIG {
        return TsigVerdict::Absent;
    }
    if rr.rclass != QCLASS_ANY || rr.ttl != 0 || rr.next != pkt_len {
        return TsigVerdict::Malformed;
    }
    // RDATA: algorithm, time (48), fudge, mac size, mac, original id,
    // error, other len, other data.
    let mut alg = [0u8; MAX_NAME_LEN + 1];
    let (alg_len, p) = match read_name(pkt, pkt_len, rr.rdata_off, alg.as_mut_ptr()) {
        Some(v) => v,
        None => return TsigVerdict::Malformed,
    };
    if p + 6 + 2 + 2 > rr.next {
        return TsigVerdict::Malformed;
    }
    let mut t = [0u8; 8];
    copy_bytes(t.as_mut_ptr().add(2), pkt.add(p), 6);
    let time_signed = u64::from_be_bytes(t);
    let fudge = u16::from_be_bytes([*pkt.add(p + 6), *pkt.add(p + 7)]);
    let mac_size = u16::from_be_bytes([*pkt.add(p + 8), *pkt.add(p + 9)]) as usize;
    let mac_off = p + 10;
    if mac_off + mac_size + 6 > rr.next {
        return TsigVerdict::Malformed;
    }
    let after_mac = mac_off + mac_size;
    let orig_id = u16::from_be_bytes([*pkt.add(after_mac), *pkt.add(after_mac + 1)]);
    let other_len = u16::from_be_bytes([*pkt.add(after_mac + 4), *pkt.add(after_mac + 5)]) as usize;
    if after_mac + 6 + other_len != rr.next {
        return TsigVerdict::Malformed;
    }
    info.tsig_off = rr.start;
    info.time_signed = time_signed;
    info.fudge = fudge;
    info.orig_id = orig_id;
    let key_idx = match find_key(s, owner.as_ptr(), rr.owner_len) {
        Some(k) => k,
        None => return TsigVerdict::BadKey,
    };
    if (*s.keys.as_ptr().add(key_idx)).handle < 0 {
        return TsigVerdict::BadKey;
    }
    info.key_idx = key_idx;
    if !names_equal(
        alg.as_ptr(),
        alg_len,
        TSIG_ALG_HMAC_SHA256.as_ptr(),
        TSIG_ALG_HMAC_SHA256.len(),
    ) {
        return TsigVerdict::BadKey;
    }
    if mac_size != TSIG_MAC_LEN {
        return TsigVerdict::BadSig;
    }
    copy_bytes(info.mac.as_mut_ptr(), pkt.add(mac_off), TSIG_MAC_LEN);
    TsigVerdict::Ok
}

/// Verify the request MAC in the vault (constant time there) and the
/// signing window against trusted time. Key, then MAC, then time, as RFC
/// 8945 §5.2 orders them.
unsafe fn verify_tsig(
    s: &mut DnsState,
    pkt: *const u8,
    pkt_len: usize,
    question_end: usize,
    info: &mut TsigInfo,
    now_secs: u64,
) -> TsigVerdict {
    use abi::contracts::key_vault as kv;
    let v = parse_tsig(s, pkt, pkt_len, question_end, info);
    if v != TsigVerdict::Ok {
        return v;
    }
    let key = *s.keys.as_ptr().add(info.key_idx);
    // MAC input: the message without the TSIG record, ARCOUNT decremented
    // and the id as originally sent, then the TSIG variables.
    let buf = s.mac_buf.as_mut_ptr();
    let msg_len = info.tsig_off;
    copy_bytes(buf, pkt, msg_len);
    put_u16(buf, info.orig_id);
    let arcount = u16::from_be_bytes([*pkt.add(10), *pkt.add(11)]);
    put_u16(buf.add(10), arcount - 1);
    let vars = TsigVars {
        time_signed: info.time_signed,
        fudge: info.fudge,
        error: 0,
        other: &[],
    };
    let end = put_tsig_vars(buf, MAC_INPUT_MAX, msg_len, &key, &vars);
    if end == 0 {
        return TsigVerdict::Malformed;
    }
    // VERIFY against the slot: `data` = the message ‖ its MAC, no public key.
    let mut data = [0u8; MAC_INPUT_MAX + TSIG_MAC_LEN];
    copy_bytes(data.as_mut_ptr(), buf, end);
    copy_bytes(data.as_mut_ptr().add(end), info.mac.as_ptr(), TSIG_MAC_LEN);
    let mut arg = kv::verify::encode(end as u32, TSIG_MAC_LEN as u16, 0);
    let rc = (s.sys().provider_call)(
        key.handle,
        kv::VERIFY,
        arg.as_mut_ptr(),
        arg.len(),
        data.as_mut_ptr(),
        end + TSIG_MAC_LEN,
    );
    if rc != 1 {
        return TsigVerdict::BadSig;
    }
    if now_secs == 0 {
        return TsigVerdict::BadTime;
    }
    let fudge = if (info.fudge as u64) < MAX_TSIG_FUDGE_S {
        info.fudge as u64
    } else {
        MAX_TSIG_FUDGE_S
    };
    let skew = now_secs.abs_diff(info.time_signed);
    if skew > fudge {
        return TsigVerdict::BadTime;
    }
    TsigVerdict::Ok
}

/// Append a TSIG record to the response in `tx[..len]`. With `signed`
/// the MAC is computed over the request MAC, the response and the TSIG
/// variables; without it (BADKEY / BADSIG) the record carries an empty MAC.
/// Returns the new length, or 0 when the record does not fit or the vault
/// refused.
unsafe fn append_tsig(
    s: &mut DnsState,
    key_idx: usize,
    signed: bool,
    request_mac: &[u8; TSIG_MAC_LEN],
    vars: &TsigVars<'_>,
    tx: *mut u8,
    len: usize,
) -> usize {
    let TsigVars {
        time_signed,
        fudge,
        error,
        other,
    } = *vars;
    use abi::contracts::key_vault as kv;
    let key = *s.keys.as_ptr().add(key_idx);
    let mut mac = [0u8; TSIG_MAC_LEN];
    if signed {
        let buf = s.mac_buf.as_mut_ptr();
        put_u16(buf, TSIG_MAC_LEN as u16);
        copy_bytes(buf.add(2), request_mac.as_ptr(), TSIG_MAC_LEN);
        let mut p = 2 + TSIG_MAC_LEN;
        if p + len > MAC_INPUT_MAX {
            return 0;
        }
        copy_bytes(buf.add(p), tx, len);
        p += len;
        let end = put_tsig_vars(buf, MAC_INPUT_MAX, p, &key, vars);
        if end == 0 {
            return 0;
        }
        // SIGN in place over the MAC input: the tag comes back over its
        // head.
        let mut arg = kv::sign::encode(kv::sign_mode::RAW, end as u32);
        let rc = (s.sys().provider_call)(
            key.handle,
            kv::SIGN,
            arg.as_mut_ptr(),
            arg.len(),
            buf,
            MAC_INPUT_MAX,
        );
        if rc != TSIG_MAC_LEN as i32 {
            return 0;
        }
        copy_bytes(mac.as_mut_ptr(), buf, TSIG_MAC_LEN);
    }
    let mac_len = if signed { TSIG_MAC_LEN } else { 0 };
    let name_len = key.name_len as usize;
    let rdlen = TSIG_ALG_HMAC_SHA256.len() + 2 + 6 + 2 + 2 + mac_len + 2 + 2 + 2 + other.len();
    let need = name_len + 2 + 10 + rdlen;
    if len + need > DNS_MAX_PACKET {
        return 0;
    }
    let mut p = len;
    let n = encode_name(key.name.as_ptr(), name_len, tx.add(p));
    if n == 0 {
        return 0;
    }
    p += n;
    put_u16(tx.add(p), QTYPE_TSIG);
    put_u16(tx.add(p + 2), QCLASS_ANY);
    put_u32(tx.add(p + 4), 0);
    put_u16(tx.add(p + 8), rdlen as u16);
    p += 10;
    let n = encode_name(
        TSIG_ALG_HMAC_SHA256.as_ptr(),
        TSIG_ALG_HMAC_SHA256.len(),
        tx.add(p),
    );
    p += n;
    let t = time_signed.to_be_bytes();
    copy_bytes(tx.add(p), t.as_ptr().add(2), 6);
    p += 6;
    put_u16(tx.add(p), fudge);
    put_u16(tx.add(p + 2), mac_len as u16);
    p += 4;
    copy_bytes(tx.add(p), mac.as_ptr(), mac_len);
    p += mac_len;
    put_u16(tx.add(p), u16::from_be_bytes([*tx, *tx.add(1)]));
    put_u16(tx.add(p + 2), error);
    put_u16(tx.add(p + 4), other.len() as u16);
    p += 6;
    copy_bytes(tx.add(p), other.as_ptr(), other.len());
    p += other.len();
    let arcount = u16::from_be_bytes([*tx.add(10), *tx.add(11)]);
    put_u16(tx.add(10), arcount + 1);
    p
}

// ============================================================================
// Dynamic update: the zone
// ============================================================================

/// Index of the first record at `name` with `rtype` (`QTYPE_ANY` for any
/// type) and, when `rdata` is given, that RDATA.
unsafe fn zone_find(
    z: &Zone,
    name: *const u8,
    name_len: usize,
    rtype: u16,
    rdata: Option<(*const u8, usize)>,
) -> Option<usize> {
    let mut i = 0;
    while i < z.count as usize {
        let rr = &*z.rrs.as_ptr().add(i);
        if names_equal(rr.name.as_ptr(), rr.name_len as usize, name, name_len)
            && (rtype == QTYPE_ANY || rr.rtype == rtype)
        {
            match rdata {
                None => return Some(i),
                Some((d, dl)) => {
                    if rr.rdlen as usize == dl && names_equal(rr.rdata.as_ptr(), dl, d, dl) {
                        return Some(i);
                    }
                }
            }
        }
        i += 1;
    }
    None
}

/// Number of records at `name` with `rtype`.
unsafe fn zone_count(z: &Zone, name: *const u8, name_len: usize, rtype: u16) -> usize {
    let mut n = 0;
    let mut i = 0;
    while i < z.count as usize {
        let rr = &*z.rrs.as_ptr().add(i);
        if names_equal(rr.name.as_ptr(), rr.name_len as usize, name, name_len) && rr.rtype == rtype
        {
            n += 1;
        }
        i += 1;
    }
    n
}

/// Remove record `idx`, keeping order.
unsafe fn zone_remove(z: &mut Zone, idx: usize) {
    let count = z.count as usize;
    let mut i = idx;
    while i + 1 < count {
        *z.rrs.as_mut_ptr().add(i) = *z.rrs.as_ptr().add(i + 1);
        i += 1;
    }
    z.count -= 1;
}

/// Remove every record at `name` matching `rtype` (`QTYPE_ANY` for all).
unsafe fn zone_remove_all(z: &mut Zone, name: *const u8, name_len: usize, rtype: u16) {
    // Each removal shrinks the zone, so this ends when nothing matches.
    while let Some(i) = zone_find(z, name, name_len, rtype, None) {
        zone_remove(z, i);
    }
}

/// Copy an RDATA into uncompressed form: single-name types are re-encoded
/// from the decoded name, everything else is copied as is. Returns the
/// length written, or 0 when it does not fit.
unsafe fn rdata_uncompressed(pkt: *const u8, pkt_len: usize, rr: &RrView, out: *mut u8) -> usize {
    match rr.rtype {
        QTYPE_CNAME | QTYPE_PTR | QTYPE_NS => {
            let mut name = [0u8; MAX_NAME_LEN + 1];
            let (n, end) = match read_name(pkt, pkt_len, rr.rdata_off, name.as_mut_ptr()) {
                Some(v) => v,
                None => return 0,
            };
            if end != rr.next || n + 2 > MAX_ZONE_RDATA {
                return 0;
            }
            if n == 0 {
                *out = 0;
                return 1;
            }
            encode_name(name.as_ptr(), n, out)
        }
        _ => {
            if rr.rdlen > MAX_ZONE_RDATA {
                return 0;
            }
            copy_bytes(out, pkt.add(rr.rdata_off), rr.rdlen);
            rr.rdlen
        }
    }
}

/// Serve a query for a name inside the configured zone from the current
/// generation. Returns the response length.
unsafe fn build_zone_response(
    s: &DnsState,
    query_pkt: *const u8,
    question_end: usize,
    name: *const u8,
    name_len: usize,
    qtype: u16,
    tx: *mut u8,
) -> usize {
    if qtype == QTYPE_ANY {
        return begin_local_response(query_pkt, question_end, RCODE_NOTIMP, 0, 0, tx);
    }
    let z = &s.zone;
    if zone_find(z, name, name_len, QTYPE_ANY, None).is_none() {
        return build_nxdomain(query_pkt, question_end, tx);
    }
    // A CNAME at the name answers every other type.
    let want = if zone_find(z, name, name_len, QTYPE_CNAME, None).is_some() && qtype != QTYPE_CNAME
    {
        QTYPE_CNAME
    } else {
        qtype
    };
    let mut pos = begin_local_response(query_pkt, question_end, 0, 0, 0, tx);
    if pos == 0 {
        return 0;
    }
    let mut written: u16 = 0;
    let mut i = 0;
    while i < z.count as usize {
        let rr = &*z.rrs.as_ptr().add(i);
        if rr.rtype == want && names_equal(rr.name.as_ptr(), rr.name_len as usize, name, name_len) {
            let need = 2 + 10 + rr.rdlen as usize;
            if pos + need > DNS_MAX_PACKET {
                let flags = u16::from_be_bytes([*tx.add(2), *tx.add(3)]) | FLAG_TC;
                put_u16(tx.add(2), flags);
                break;
            }
            *tx.add(pos) = 0xC0;
            *tx.add(pos + 1) = 0x0C;
            put_u16(tx.add(pos + 2), rr.rtype);
            put_u16(tx.add(pos + 4), rr.rclass);
            put_u32(tx.add(pos + 6), rr.ttl);
            put_u16(tx.add(pos + 10), rr.rdlen as u16);
            pos += 12;
            copy_bytes(tx.add(pos), rr.rdata.as_ptr(), rr.rdlen as usize);
            pos += rr.rdlen as usize;
            written += 1;
        }
        i += 1;
    }
    put_u16(tx.add(6), written);
    pos
}

/// Evaluate the prerequisite section (RFC 2136 §3.2) against the current
/// generation. `pos` is the section start. Returns the offset past the
/// section, or the rcode to answer with.
unsafe fn check_prerequisites(
    s: &DnsState,
    pkt: *const u8,
    pkt_len: usize,
    section_start: usize,
    prcount: usize,
) -> Result<usize, u16> {
    let zone_name = s.update_zone.as_ptr();
    let zone_len = s.update_zone_len as usize;
    let z = &s.zone;
    let mut owner = [0u8; MAX_NAME_LEN + 1];
    let mut scratch = [0u8; MAX_NAME_LEN + 1];
    let mut rdata = [0u8; MAX_ZONE_RDATA];
    let mut pos = section_start;
    let mut i = 0;
    while i < prcount {
        let rr = parse_rr(pkt, pkt_len, pos, owner.as_mut_ptr()).ok_or(RCODE_FORMERR)?;
        if rr.ttl != 0 {
            return Err(RCODE_FORMERR);
        }
        if !name_within(owner.as_ptr(), rr.owner_len, zone_name, zone_len) {
            return Err(RCODE_NOTZONE);
        }
        match rr.rclass {
            QCLASS_ANY => {
                if rr.rdlen != 0 {
                    return Err(RCODE_FORMERR);
                }
                if rr.rtype == QTYPE_ANY {
                    if zone_find(z, owner.as_ptr(), rr.owner_len, QTYPE_ANY, None).is_none() {
                        return Err(RCODE_NXDOMAIN);
                    }
                } else if zone_find(z, owner.as_ptr(), rr.owner_len, rr.rtype, None).is_none() {
                    return Err(RCODE_NXRRSET);
                }
            }
            QCLASS_NONE => {
                if rr.rdlen != 0 {
                    return Err(RCODE_FORMERR);
                }
                if rr.rtype == QTYPE_ANY {
                    if zone_find(z, owner.as_ptr(), rr.owner_len, QTYPE_ANY, None).is_some() {
                        return Err(RCODE_YXDOMAIN);
                    }
                } else if zone_find(z, owner.as_ptr(), rr.owner_len, rr.rtype, None).is_some() {
                    return Err(RCODE_YXRRSET);
                }
            }
            QCLASS_IN => {
                // Value-dependent: the zone's RRset must be exactly the set
                // named. Every named record must be present, and the set
                // sizes must agree; the section is bounded, so the count is
                // taken over it whole.
                if rr.rtype == QTYPE_ANY {
                    return Err(RCODE_FORMERR);
                }
                let dl = rdata_uncompressed(pkt, pkt_len, &rr, rdata.as_mut_ptr());
                if dl == 0 && rr.rdlen != 0 {
                    return Err(RCODE_FORMERR);
                }
                if zone_find(
                    z,
                    owner.as_ptr(),
                    rr.owner_len,
                    rr.rtype,
                    Some((rdata.as_ptr(), dl)),
                )
                .is_none()
                {
                    return Err(RCODE_NXRRSET);
                }
                let mut named = 0usize;
                let mut q = section_start;
                let mut k = 0;
                while k < prcount {
                    let other =
                        parse_rr(pkt, pkt_len, q, scratch.as_mut_ptr()).ok_or(RCODE_FORMERR)?;
                    if other.rclass == QCLASS_IN
                        && other.rtype == rr.rtype
                        && names_equal(
                            scratch.as_ptr(),
                            other.owner_len,
                            owner.as_ptr(),
                            rr.owner_len,
                        )
                    {
                        named += 1;
                    }
                    q = other.next;
                    k += 1;
                }
                if zone_count(z, owner.as_ptr(), rr.owner_len, rr.rtype) != named {
                    return Err(RCODE_NXRRSET);
                }
            }
            _ => return Err(RCODE_FORMERR),
        }
        pos = rr.next;
        i += 1;
    }
    Ok(pos)
}

/// Prescan (RFC 2136 §3.4.1) and apply (§3.4.2) the update section into
/// the candidate, which must already be a copy of the current generation.
/// Returns the offset past the section, or the rcode to answer with; the
/// candidate is meaningless after an error.
unsafe fn apply_update_section(
    s: &mut DnsState,
    key_idx: usize,
    pkt: *const u8,
    pkt_len: usize,
    section_start: usize,
    upcount: usize,
) -> Result<usize, u16> {
    let zone_name = s.update_zone.as_ptr();
    let zone_len = s.update_zone_len as usize;
    let key = *s.keys.as_ptr().add(key_idx);
    let mut owner = [0u8; MAX_NAME_LEN + 1];
    let mut rdata = [0u8; MAX_ZONE_RDATA];

    // Prescan: every record is checked before any is applied, so a
    // malformed or unpermitted record late in the section refuses the
    // whole message with the candidate untouched.
    let mut pos = section_start;
    let mut i = 0;
    while i < upcount {
        let rr = parse_rr(pkt, pkt_len, pos, owner.as_mut_ptr()).ok_or(RCODE_FORMERR)?;
        if !name_within(owner.as_ptr(), rr.owner_len, zone_name, zone_len) {
            return Err(RCODE_NOTZONE);
        }
        match rr.rclass {
            QCLASS_IN => {
                if rr.rtype == QTYPE_ANY || rr.rtype == QTYPE_TSIG || rr.rtype == QTYPE_OPT {
                    return Err(RCODE_FORMERR);
                }
            }
            QCLASS_ANY => {
                if rr.ttl != 0 || rr.rdlen != 0 || rr.rtype == QTYPE_TSIG || rr.rtype == QTYPE_OPT {
                    return Err(RCODE_FORMERR);
                }
            }
            QCLASS_NONE => {
                if rr.ttl != 0 || rr.rtype == QTYPE_ANY || rr.rtype == QTYPE_TSIG {
                    return Err(RCODE_FORMERR);
                }
            }
            _ => return Err(RCODE_FORMERR),
        }
        if !key_permits(&key, owner.as_ptr(), rr.owner_len, rr.rtype) {
            return Err(RCODE_REFUSED);
        }
        pos = rr.next;
        i += 1;
    }

    let cand = &mut s.candidate;
    pos = section_start;
    i = 0;
    while i < upcount {
        let rr = parse_rr(pkt, pkt_len, pos, owner.as_mut_ptr()).ok_or(RCODE_FORMERR)?;
        if rr.owner_len > MAX_ZONE_NAME {
            return Err(RCODE_SERVFAIL);
        }
        match rr.rclass {
            QCLASS_IN => {
                let dl = rdata_uncompressed(pkt, pkt_len, &rr, rdata.as_mut_ptr());
                if dl == 0 && rr.rdlen != 0 {
                    return Err(RCODE_SERVFAIL);
                }
                let has_cname =
                    zone_find(cand, owner.as_ptr(), rr.owner_len, QTYPE_CNAME, None).is_some();
                let has_any =
                    zone_find(cand, owner.as_ptr(), rr.owner_len, QTYPE_ANY, None).is_some();
                // §3.4.2.2: a CNAME never coexists with other data at a
                // name; the conflicting addition is ignored.
                if (rr.rtype == QTYPE_CNAME && has_any && !has_cname)
                    || (rr.rtype != QTYPE_CNAME && has_cname)
                {
                    pos = rr.next;
                    i += 1;
                    continue;
                }
                match zone_find(
                    cand,
                    owner.as_ptr(),
                    rr.owner_len,
                    rr.rtype,
                    Some((rdata.as_ptr(), dl)),
                ) {
                    Some(idx) => {
                        (*cand.rrs.as_mut_ptr().add(idx)).ttl = rr.ttl;
                    }
                    None => {
                        // A CNAME replaces an existing CNAME (§3.4.2.2).
                        if rr.rtype == QTYPE_CNAME {
                            zone_remove_all(cand, owner.as_ptr(), rr.owner_len, QTYPE_CNAME);
                        }
                        if cand.count as usize >= MAX_ZONE_RRS {
                            return Err(RCODE_SERVFAIL);
                        }
                        let e = &mut *cand.rrs.as_mut_ptr().add(cand.count as usize);
                        *e = ZoneRr::empty();
                        copy_bytes(e.name.as_mut_ptr(), owner.as_ptr(), rr.owner_len);
                        e.name_len = rr.owner_len as u8;
                        e.rtype = rr.rtype;
                        e.rclass = QCLASS_IN;
                        e.ttl = rr.ttl;
                        copy_bytes(e.rdata.as_mut_ptr(), rdata.as_ptr(), dl);
                        e.rdlen = dl as u8;
                        cand.count += 1;
                    }
                }
            }
            QCLASS_ANY => {
                zone_remove_all(cand, owner.as_ptr(), rr.owner_len, rr.rtype);
            }
            QCLASS_NONE => {
                let dl = rdata_uncompressed(pkt, pkt_len, &rr, rdata.as_mut_ptr());
                if dl == 0 && rr.rdlen != 0 {
                    return Err(RCODE_SERVFAIL);
                }
                if let Some(idx) = zone_find(
                    cand,
                    owner.as_ptr(),
                    rr.owner_len,
                    rr.rtype,
                    Some((rdata.as_ptr(), dl)),
                ) {
                    zone_remove(cand, idx);
                }
            }
            _ => return Err(RCODE_FORMERR),
        }
        pos = rr.next;
        i += 1;
    }
    Ok(pos)
}

// ============================================================================
// Dynamic update: durable commit and recovery (`fs` contract)
// ============================================================================

/// Serialize `z` into the zone-file scratch. Returns the length.
unsafe fn zone_serialize(s: &mut DnsState, from_candidate: bool) -> usize {
    let z: *const Zone = if from_candidate {
        &s.candidate
    } else {
        &s.zone
    };
    let buf = s.zone_file.as_mut_ptr();
    copy_bytes(buf, ZONE_FILE_MAGIC.as_ptr(), 4);
    put_u32(buf.add(4), (*z).generation);
    put_u16(buf.add(8), (*z).count);
    let mut p = 10;
    let mut i = 0;
    while i < (*z).count as usize {
        let rr = &*(*z).rrs.as_ptr().add(i);
        *buf.add(p) = rr.name_len;
        p += 1;
        copy_bytes(buf.add(p), rr.name.as_ptr(), rr.name_len as usize);
        p += rr.name_len as usize;
        put_u16(buf.add(p), rr.rtype);
        put_u16(buf.add(p + 2), rr.rclass);
        put_u32(buf.add(p + 4), rr.ttl);
        put_u16(buf.add(p + 8), rr.rdlen as u16);
        p += 10;
        copy_bytes(buf.add(p), rr.rdata.as_ptr(), rr.rdlen as usize);
        p += rr.rdlen as usize;
        i += 1;
    }
    let digest = fnv1a_lower(buf, p);
    put_u32(buf.add(p), digest);
    p + 4
}

/// Load the zone-file scratch (`len` bytes) into the current generation.
/// A file that is short, undigested or over its bounds is refused whole:
/// a recovered generation is complete or it is nothing.
unsafe fn zone_deserialize(s: &mut DnsState, len: usize) -> bool {
    let buf = s.zone_file.as_ptr();
    if !(14..=MAX_ZONE_FILE).contains(&len) {
        return false;
    }
    let mut magic = [0u8; 4];
    copy_bytes(magic.as_mut_ptr(), buf, 4);
    if magic != ZONE_FILE_MAGIC {
        return false;
    }
    let body = len - 4;
    let stored = u32::from_be_bytes([
        *buf.add(body),
        *buf.add(body + 1),
        *buf.add(body + 2),
        *buf.add(body + 3),
    ]);
    if fnv1a_lower(buf, body) != stored {
        return false;
    }
    let generation = u32::from_be_bytes([*buf.add(4), *buf.add(5), *buf.add(6), *buf.add(7)]);
    let count = u16::from_be_bytes([*buf.add(8), *buf.add(9)]) as usize;
    if count > MAX_ZONE_RRS {
        return false;
    }
    let mut loaded = Zone::empty();
    let mut p = 10;
    let mut i = 0;
    while i < count {
        if p + 1 > body {
            return false;
        }
        let name_len = *buf.add(p) as usize;
        p += 1;
        if name_len == 0 || name_len > MAX_ZONE_NAME || p + name_len + 10 > body {
            return false;
        }
        let e = &mut *loaded.rrs.as_mut_ptr().add(i);
        copy_bytes(e.name.as_mut_ptr(), buf.add(p), name_len);
        e.name_len = name_len as u8;
        p += name_len;
        e.rtype = u16::from_be_bytes([*buf.add(p), *buf.add(p + 1)]);
        e.rclass = u16::from_be_bytes([*buf.add(p + 2), *buf.add(p + 3)]);
        e.ttl = u32::from_be_bytes([
            *buf.add(p + 4),
            *buf.add(p + 5),
            *buf.add(p + 6),
            *buf.add(p + 7),
        ]);
        let rdlen = u16::from_be_bytes([*buf.add(p + 8), *buf.add(p + 9)]) as usize;
        p += 10;
        if rdlen > MAX_ZONE_RDATA || p + rdlen > body {
            return false;
        }
        copy_bytes(e.rdata.as_mut_ptr(), buf.add(p), rdlen);
        e.rdlen = rdlen as u8;
        p += rdlen;
        i += 1;
    }
    if p != body {
        return false;
    }
    loaded.count = count as u16;
    loaded.generation = generation;
    s.zone = loaded;
    true
}

/// The committed-generation path and its temporary sibling (`.tmp`).
unsafe fn zone_paths(s: &DnsState, tmp: *mut u8) -> (usize, usize) {
    let n = s.update_path_len as usize;
    copy_bytes(tmp, s.update_path.as_ptr(), n);
    copy_bytes(tmp.add(n), b".tmp".as_ptr(), 4);
    (n, n + 4)
}

/// Build the `RENAME` argument, temp → final:
/// `[src_len:u16][src][dst_len:u16][dst]`, little-endian lengths. The same
/// paths give the same bytes, so a re-ask after `IN_PROGRESS` is identical.
unsafe fn zone_rename_arg(s: &DnsState, arg: *mut u8) -> usize {
    let mut tmp = [0u8; MAX_ZONE_PATH + 4];
    let (path_len, tmp_len) = zone_paths(s, tmp.as_mut_ptr());
    let mut p = 0;
    copy_bytes(arg, (tmp_len as u16).to_le_bytes().as_ptr(), 2);
    p += 2;
    copy_bytes(arg.add(p), tmp.as_ptr(), tmp_len);
    p += tmp_len;
    copy_bytes(arg.add(p), (path_len as u16).to_le_bytes().as_ptr(), 2);
    p += 2;
    copy_bytes(arg.add(p), s.update_path.as_ptr(), path_len);
    p + path_len
}

/// Whether an `fs` answer means "not decided yet": `RETRY` (nothing was
/// taken, ask again) or `IN_PROGRESS` (taken, re-ask the same request).
#[inline(always)]
fn zio_pending(rc: i32) -> bool {
    rc == abi::answer::RETRY || rc == abi::answer::IN_PROGRESS
}

/// Begin the durable commit of the candidate: temp → write → fsync → close
/// → rename. The update's response waits in `pend_*` for the decision.
unsafe fn zone_commit_begin(s: &mut DnsState) {
    s.zio_len = zone_serialize(s, true) as u32;
    s.zio_done = 0;
    s.zio_file = -1;
    s.zio_taken = 0;
    s.zio_start_ms = dev_millis(s.sys()) as u32;
    s.zio_phase = ZIO_COM_UNLINK;
}

/// Close the commit's handle, if it holds one. `CLOSE` never waits and
/// always releases the handle.
unsafe fn zone_commit_release(s: &mut DnsState) {
    use abi::contracts::storage::fs;
    if s.zio_file >= 0 {
        let _ = (s.sys().provider_call)(
            s.zio_file,
            fs::CLOSE,
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
            0,
        );
        s.zio_file = -1;
    }
}

/// Advance the commit as far as the provider decides this step. Each call
/// either decides (and the machine moves on), or answers `RETRY` /
/// `IN_PROGRESS` and the step ends with the machine parked on that call —
/// it resumes there next step, never from the beginning. Returns true when
/// the commit moved (a phase, a byte, or its decision); a machine parked on
/// an undecided call reports no work.
unsafe fn zone_commit_drive(s: &mut DnsState) -> bool {
    if s.zio_phase < ZIO_COM_UNLINK {
        return false;
    }
    let before = (s.zio_phase, s.zio_done);
    zone_commit_advance(s);
    (s.zio_phase, s.zio_done) != before
}

unsafe fn zone_commit_advance(s: &mut DnsState) {
    use abi::contracts::storage::fs;
    let now = dev_millis(s.sys()) as u32;
    let renaming_taken = s.zio_phase == ZIO_COM_RENAME && s.zio_taken != 0;
    if !renaming_taken && now.wrapping_sub(s.zio_start_ms) > COMMIT_DEADLINE_MS {
        log_info(s, b"[dns] zone: commit stalled past its deadline");
        zone_commit_release(s);
        zone_commit_finish(s, false);
        return;
    }
    let mut tmp = [0u8; MAX_ZONE_PATH + 4];
    let (_, tmp_len) = zone_paths(s, tmp.as_mut_ptr());
    let mut calls = 0usize;
    while calls < MAX_ZIO_CALLS_PER_STEP {
        calls += 1;
        let call = s.sys().provider_call;
        let pc = move |h: i32, op: u32, a: *mut u8, l: usize| {
            call(h, op, a, l, core::ptr::null_mut(), 0)
        };
        // `READ` / `WRITE`: the bytes travel in `data`.
        let bulk = move |h: i32, op: u32, d: *mut u8, l: usize| {
            call(h, op, core::ptr::null_mut(), 0, d, l)
        };
        match s.zio_phase {
            ZIO_COM_UNLINK => {
                // A previous interrupted commit may have left the temporary
                // behind; absent is as good as removed.
                let rc = pc(-1, fs::UNLINK, tmp.as_mut_ptr(), tmp_len);
                if zio_pending(rc) {
                    s.zio_taken = u8::from(rc == abi::answer::IN_PROGRESS);
                    return;
                }
                s.zio_taken = 0;
                if rc < 0 && rc != abi::answer::NOT_FOUND {
                    zone_commit_finish(s, false);
                    return;
                }
                s.zio_phase = ZIO_COM_OPEN;
            }
            ZIO_COM_OPEN => {
                let rc = pc(-1, fs::OPEN_CREATE, tmp.as_mut_ptr(), tmp_len);
                if zio_pending(rc) {
                    s.zio_taken = u8::from(rc == abi::answer::IN_PROGRESS);
                    return;
                }
                s.zio_taken = 0;
                if rc < 0 {
                    zone_commit_finish(s, false);
                    return;
                }
                s.zio_file = rc;
                s.zio_phase = ZIO_COM_WRITE;
            }
            ZIO_COM_WRITE => {
                if s.zio_done >= s.zio_len {
                    s.zio_phase = ZIO_COM_FSYNC;
                    continue;
                }
                let done = s.zio_done as usize;
                let n = bulk(
                    s.zio_file,
                    fs::WRITE,
                    s.zone_file.as_mut_ptr().add(done),
                    s.zio_len as usize - done,
                );
                if n == abi::answer::RETRY {
                    return;
                }
                if n <= 0 || n as usize > s.zio_len as usize - done {
                    zone_commit_release(s);
                    zone_commit_finish(s, false);
                    return;
                }
                // A short count is progress: advance by what moved.
                s.zio_done += n as u32;
            }
            ZIO_COM_FSYNC => {
                let rc = pc(s.zio_file, fs::FSYNC, core::ptr::null_mut(), 0);
                if zio_pending(rc) {
                    s.zio_taken = u8::from(rc == abi::answer::IN_PROGRESS);
                    return;
                }
                s.zio_taken = 0;
                if rc < 0 {
                    zone_commit_release(s);
                    zone_commit_finish(s, false);
                    return;
                }
                s.zio_phase = ZIO_COM_CLOSE;
            }
            ZIO_COM_CLOSE => {
                let rc = pc(s.zio_file, fs::CLOSE, core::ptr::null_mut(), 0);
                s.zio_file = -1;
                if rc < 0 {
                    zone_commit_finish(s, false);
                    return;
                }
                s.zio_phase = ZIO_COM_RENAME;
            }
            ZIO_COM_RENAME => {
                let mut arg = [0u8; 2 * (MAX_ZONE_PATH + 4) + 4];
                let n = zone_rename_arg(s, arg.as_mut_ptr());
                let rc = pc(-1, fs::RENAME, arg.as_mut_ptr(), n);
                if zio_pending(rc) {
                    // Once taken, the rename lands whether or not it is
                    // collected, so it is awaited past the deadline.
                    if rc == abi::answer::IN_PROGRESS {
                        s.zio_taken = 1;
                    }
                    return;
                }
                s.zio_taken = 0;
                zone_commit_finish(s, rc >= 0);
                return;
            }
            _ => {
                s.zio_phase = ZIO_IDLE;
                return;
            }
        }
    }
}

/// The commit is decided: publish the candidate on success, then answer
/// the update that waited on it, retain the answer, and free the machine.
unsafe fn zone_commit_finish(s: &mut DnsState, committed: bool) {
    s.zio_phase = ZIO_IDLE;
    s.zio_taken = 0;
    let rcode = if committed {
        s.zone = s.candidate;
        RCODE_NOERROR
    } else {
        log_info(s, b"[dns] zone: commit refused, generation unchanged");
        RCODE_SERVFAIL
    };
    let state = s as *mut DnsState;
    let tx = s.tx_buf.as_mut_ptr();
    let info = s.pend_info;
    let n = begin_update_response(s.pend_q.as_ptr(), s.pend_q_len as usize, rcode, tx);
    if n == 0 {
        return;
    }
    let vars = TsigVars {
        time_signed: info.time_signed,
        fudge: info.fudge,
        error: 0,
        other: &[],
    };
    let len = append_tsig(s, info.key_idx, true, &info.mac, &vars, tx, n);
    if len == 0 {
        return;
    }
    let now_ms = dev_millis(s.sys()) as u32;
    txn_store(
        s,
        info.key_idx,
        &info.mac,
        info.time_signed,
        tx as *const u8,
        len,
        now_ms,
    );
    send_server_reply(state, s.pend_ip, s.pend_port, tx as *const u8, len);
}

/// Probe the storage provider's write surface. `None` while it has no answer
/// yet (`RETRY`), `Some(false)` when it lacks a capability the commit
/// needs.
unsafe fn zone_storage_ready(s: &DnsState) -> Option<bool> {
    use abi::contracts::storage::fs;
    let mut caps = [0u8; 4];
    let rc = (s.sys().provider_call)(-1, fs::CAPS, caps.as_mut_ptr(), 4, core::ptr::null_mut(), 0);
    if rc == abi::answer::RETRY {
        return None;
    }
    if rc < 0 {
        return Some(false);
    }
    let bits = u32::from_le_bytes(caps);
    let need = fs::caps::OPEN_CREATE | fs::caps::WRITE | fs::caps::FSYNC | fs::caps::RENAME;
    Some(bits & need == need)
}

/// Recover the last committed generation. An absent file is an empty zone;
/// a file that does not verify is refused and logged, and the zone starts
/// empty rather than from a partial read. A step machine like the commit:
/// `RETRY` on the open is "not yet", never "absent", and the file is
/// verified only once a `READ` answers 0 (end of file), so a short or
/// deferred read is never taken for the whole generation. Returns true
/// once recovery is decided.
unsafe fn zone_recover_drive(s: &mut DnsState) -> bool {
    use abi::contracts::storage::fs;
    let mut calls = 0usize;
    while calls < MAX_ZIO_CALLS_PER_STEP {
        calls += 1;
        let call = s.sys().provider_call;
        let pc = move |h: i32, op: u32, a: *mut u8, l: usize| {
            call(h, op, a, l, core::ptr::null_mut(), 0)
        };
        // `READ` / `WRITE`: the bytes travel in `data`.
        let bulk = move |h: i32, op: u32, d: *mut u8, l: usize| {
            call(h, op, core::ptr::null_mut(), 0, d, l)
        };
        match s.zio_phase {
            ZIO_REC_OPEN => {
                let mut path = [0u8; MAX_ZONE_PATH];
                let n = s.update_path_len as usize;
                copy_bytes(path.as_mut_ptr(), s.update_path.as_ptr(), n);
                let file = pc(-1, fs::OPEN, path.as_mut_ptr(), n);
                if zio_pending(file) {
                    return false;
                }
                if file == abi::answer::NOT_FOUND {
                    log_info(s, b"[dns] zone: no committed generation, starting empty");
                    s.zio_phase = ZIO_IDLE;
                    return true;
                }
                if file < 0 {
                    log_info(
                        s,
                        b"[dns] zone: committed generation unreadable, starting empty",
                    );
                    s.zio_phase = ZIO_IDLE;
                    return true;
                }
                s.zio_file = file;
                s.zio_done = 0;
                s.zio_phase = ZIO_REC_READ;
            }
            ZIO_REC_READ => {
                let got = s.zio_done as usize;
                if got >= MAX_ZONE_FILE {
                    // Anything past the ceiling is not a generation this
                    // profile wrote.
                    s.zio_phase = ZIO_REC_PROBE;
                    continue;
                }
                let r = bulk(
                    s.zio_file,
                    fs::READ,
                    s.zone_file.as_mut_ptr().add(got),
                    MAX_ZONE_FILE - got,
                );
                if r == abi::answer::RETRY {
                    return false;
                }
                if r < 0 || r as usize > MAX_ZONE_FILE - got {
                    zone_recover_finish(s, false);
                    return true;
                }
                if r == 0 {
                    let ok = zone_deserialize(s, got);
                    zone_recover_finish(s, ok);
                    return true;
                }
                s.zio_done += r as u32;
            }
            ZIO_REC_PROBE => {
                let mut probe = [0u8; 1];
                let r = bulk(s.zio_file, fs::READ, probe.as_mut_ptr(), 1);
                if r == abi::answer::RETRY {
                    return false;
                }
                let ok = r == 0 && zone_deserialize(s, s.zio_done as usize);
                zone_recover_finish(s, ok);
                return true;
            }
            _ => {
                s.zio_phase = ZIO_IDLE;
                return true;
            }
        }
    }
    // The step's calls are spent with recovery under way: it goes on at
    // the next step.
    dev_wake_self(s.sys());
    false
}

/// Recovery is decided: release the handle and log the outcome.
unsafe fn zone_recover_finish(s: &mut DnsState, recovered: bool) {
    use abi::contracts::storage::fs;
    if s.zio_file >= 0 {
        let _ = (s.sys().provider_call)(
            s.zio_file,
            fs::CLOSE,
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
            0,
        );
        s.zio_file = -1;
    }
    s.zio_phase = ZIO_IDLE;
    if recovered {
        log_info(s, b"[dns] zone: recovered committed generation");
    } else {
        log_info(
            s,
            b"[dns] zone: committed generation rejected, starting empty",
        );
    }
}

// ============================================================================
// Dynamic update: transaction cache and the request handler
// ============================================================================

/// A retained response for the same key and request MAC.
unsafe fn txn_lookup(
    s: &DnsState,
    key_idx: usize,
    mac: &[u8; TSIG_MAC_LEN],
    now_ms: u32,
) -> Option<usize> {
    s.txn_cache.iter().position(|e| {
        e.live != 0
            && e.key_idx as usize == key_idx
            && now_ms.wrapping_sub(e.stored_ms) < TXN_RETAIN_MS
            && e.mac == *mac
    })
}

/// A cache entry that may be displaced: one not live, one past retention,
/// or one its key's `last_time_signed` already refuses a replay of. An
/// entry signed in its key's latest second is pinned — the cache is what
/// refuses a replay of it — so with every entry pinned there is none.
unsafe fn txn_victim(s: &DnsState, now_ms: u32) -> Option<usize> {
    let mut i = 0;
    while i < s.txn_cache.len() {
        let e = &s.txn_cache[i];
        if e.live == 0 || now_ms.wrapping_sub(e.stored_ms) >= TXN_RETAIN_MS {
            return Some(i);
        }
        i += 1;
    }
    i = 0;
    while i < s.txn_cache.len() {
        let e = &s.txn_cache[i];
        if e.time_signed < s.keys[e.key_idx as usize].last_time_signed {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Retain a response in a slot `txn_victim` names.
unsafe fn txn_store(
    s: &mut DnsState,
    key_idx: usize,
    mac: &[u8; TSIG_MAC_LEN],
    time_signed: u64,
    reply: *const u8,
    reply_len: usize,
    now_ms: u32,
) {
    let Some(e) = txn_victim(s, now_ms).and_then(|i| s.txn_cache.get_mut(i)) else {
        return;
    };
    e.live = 1;
    e.key_idx = key_idx as u8;
    e.time_signed = time_signed;
    e.stored_ms = now_ms;
    e.mac = *mac;
    copy_bytes(e.reply.as_mut_ptr(), reply, reply_len);
    e.reply_len = reply_len as u16;
}

/// Header plus the echoed zone section for an UPDATE response.
unsafe fn begin_update_response(
    pkt: *const u8,
    question_end: usize,
    rcode: u16,
    tx: *mut u8,
) -> usize {
    if !(DNS_HEADER_LEN + 5..=DNS_MAX_PACKET).contains(&question_end) {
        return 0;
    }
    copy_bytes(tx, pkt, question_end);
    let flags = u16::from_be_bytes([*pkt.add(2), *pkt.add(3)]);
    put_u16(tx.add(2), FLAG_QR | (flags & FLAG_OPCODE_MASK) | rcode);
    put_u16(tx.add(4), 1);
    put_u16(tx.add(6), 0);
    put_u16(tx.add(8), 0);
    put_u16(tx.add(10), 0);
    question_end
}

/// Signed NOTAUTH with the TSIG error BADTIME, carrying the server's time
/// (RFC 8945 §5.2.3), for a request outside its signing window or behind the
/// latest its key signed.
unsafe fn answer_bad_time(
    s: &mut DnsState,
    client_ip: u32,
    client_port: u16,
    pkt: *const u8,
    question_end: usize,
    info: &TsigInfo,
    now_secs: u64,
) {
    let state = s as *mut DnsState;
    let tx = s.tx_buf.as_mut_ptr();
    let n = begin_update_response(pkt, question_end, RCODE_NOTAUTH, tx);
    if n == 0 {
        return;
    }
    let t = now_secs.to_be_bytes();
    let mut other = [0u8; 6];
    copy_bytes(other.as_mut_ptr(), t.as_ptr().add(2), 6);
    let vars = TsigVars {
        time_signed: info.time_signed,
        fudge: info.fudge,
        error: TSIG_ERR_BADTIME,
        other: &other,
    };
    let len = append_tsig(s, info.key_idx, true, &info.mac, &vars, tx, n);
    if len > 0 {
        send_server_reply(state, client_ip, client_port, tx as *const u8, len);
    }
}

/// Process an UPDATE (opcode 5). The order is RFC 2136 §3 with RFC 8945
/// authentication first: TSIG, zone section, prerequisites, permissions and
/// prescan, apply into the candidate, commit, publish, sign the response.
unsafe fn handle_update(
    s: &mut DnsState,
    client_ip: u32,
    client_port: u16,
    pkt: *const u8,
    pkt_len: usize,
    wire_len: usize,
    zone: &ZoneSection<'_>,
) {
    let question_end = zone.end;
    let state = s as *mut DnsState;
    let tx = s.tx_buf.as_mut_ptr();
    if s.update_enabled == 0 || wire_len > DNS_MAX_PACKET {
        let n = begin_update_response(pkt, question_end, RCODE_REFUSED, tx);
        if n > 0 {
            send_server_reply(state, client_ip, client_port, tx as *const u8, n);
        }
        return;
    }
    let now_ms = dev_millis(s.sys()) as u32;
    let now_secs = trusted_now_secs(s.sys());
    let mut info = TsigInfo {
        tsig_off: 0,
        key_idx: 0,
        time_signed: 0,
        fudge: 0,
        orig_id: 0,
        mac: [0; TSIG_MAC_LEN],
    };
    let verdict = verify_tsig(s, pkt, pkt_len, question_end, &mut info, now_secs);
    match verdict {
        TsigVerdict::Absent | TsigVerdict::Malformed => {
            let rcode = if verdict == TsigVerdict::Absent {
                RCODE_REFUSED
            } else {
                RCODE_FORMERR
            };
            let n = begin_update_response(pkt, question_end, rcode, tx);
            if n > 0 {
                send_server_reply(state, client_ip, client_port, tx as *const u8, n);
            }
            return;
        }
        TsigVerdict::BadKey | TsigVerdict::BadSig => {
            // Unsigned NOTAUTH with the TSIG error (RFC 8945 §5.3.2). The
            // key name comes from the request when the key is unknown, so
            // the record is appended only when an admitted key was named.
            let n = begin_update_response(pkt, question_end, RCODE_NOTAUTH, tx);
            if n == 0 {
                return;
            }
            let err = if verdict == TsigVerdict::BadKey {
                TSIG_ERR_BADKEY
            } else {
                TSIG_ERR_BADSIG
            };
            let mut len = n;
            if find_key_named_in_request(s, pkt, pkt_len, &info).is_some() {
                let vars = TsigVars {
                    time_signed: info.time_signed,
                    fudge: info.fudge,
                    error: err,
                    other: &[],
                };
                let m = append_tsig(s, info.key_idx, false, &info.mac, &vars, tx, n);
                if m > 0 {
                    len = m;
                }
            }
            send_server_reply(state, client_ip, client_port, tx as *const u8, len);
            return;
        }
        TsigVerdict::BadTime => {
            answer_bad_time(
                s,
                client_ip,
                client_port,
                pkt,
                question_end,
                &info,
                now_secs,
            );
            return;
        }
        TsigVerdict::Ok => {}
    }

    // A retried transaction is answered as it was, without re-evaluating
    // anything.
    if let Some(i) = txn_lookup(s, info.key_idx, &info.mac, now_ms) {
        let e = &*s.txn_cache.as_ptr().add(i);
        let len = e.reply_len as usize;
        copy_bytes(tx, e.reply.as_ptr(), len);
        send_server_reply(state, client_ip, client_port, tx as *const u8, len);
        return;
    }

    // Replay. A message signed before the latest this key signed is one
    // already seen or one overtaken, and is refused as out of its window;
    // one signed in that same second is new only while the cache can hold
    // it, since the cache is what would recognise its replay. BADTIME is
    // the answer either way: the client signs again with a later time.
    let last = (*s.keys.as_ptr().add(info.key_idx)).last_time_signed;
    if info.time_signed < last || (info.time_signed == last && txn_victim(s, now_ms).is_none()) {
        answer_bad_time(
            s,
            client_ip,
            client_port,
            pkt,
            question_end,
            &info,
            now_secs,
        );
        return;
    }
    (*s.keys.as_mut_ptr().add(info.key_idx)).last_time_signed = info.time_signed;

    // One commit at a time: the candidate is in use until it is decided.
    // The update is dropped unanswered; the client's retry finds the
    // machine free, or (a retry of this very update) the cached answer.
    if s.zio_phase >= ZIO_COM_UNLINK {
        s.updates_deferred = s.updates_deferred.wrapping_add(1);
        return;
    }

    let rcode = evaluate_update(s, &info, pkt, zone);
    if rcode == RCODE_COMMIT_PENDING {
        // The response waits on the commit; keep what it needs.
        if question_end > PEND_Q_MAX {
            let n = begin_update_response(pkt, question_end, RCODE_SERVFAIL, tx);
            if n > 0 {
                send_server_reply(state, client_ip, client_port, tx as *const u8, n);
            }
            return;
        }
        copy_bytes(s.pend_q.as_mut_ptr(), pkt, question_end);
        s.pend_q_len = question_end as u16;
        s.pend_ip = client_ip;
        s.pend_port = client_port;
        s.pend_info = info;
        zone_commit_begin(s);
        zone_commit_drive(s);
        return;
    }
    let n = begin_update_response(pkt, question_end, rcode, tx);
    if n == 0 {
        return;
    }
    let vars = TsigVars {
        time_signed: info.time_signed,
        fudge: info.fudge,
        error: 0,
        other: &[],
    };
    let len = append_tsig(s, info.key_idx, true, &info.mac, &vars, tx, n);
    if len == 0 {
        return;
    }
    txn_store(
        s,
        info.key_idx,
        &info.mac,
        info.time_signed,
        tx as *const u8,
        len,
        now_ms,
    );
    send_server_reply(state, client_ip, client_port, tx as *const u8, len);
}

/// Whether the request's TSIG names an admitted key (with or without a
/// vault handle), so an error response can be addressed to it.
unsafe fn find_key_named_in_request(
    s: &DnsState,
    pkt: *const u8,
    pkt_len: usize,
    info: &TsigInfo,
) -> Option<usize> {
    if info.tsig_off == 0 {
        return None;
    }
    let mut owner = [0u8; MAX_NAME_LEN + 1];
    let rr = parse_rr(pkt, pkt_len, info.tsig_off, owner.as_mut_ptr())?;
    find_key(s, owner.as_ptr(), rr.owner_len)
}

/// Zone section, prerequisites, update section, commit, publish. Returns
/// the rcode; the current generation changes only on NOERROR. In durable
/// mode a ready candidate answers `RCODE_COMMIT_PENDING`: the commit runs
/// across steps and publishes on its own decision.
unsafe fn evaluate_update(
    s: &mut DnsState,
    info: &TsigInfo,
    pkt: *const u8,
    zone: &ZoneSection<'_>,
) -> u16 {
    let question_end = zone.end;
    let (zone_name, zone_len) = (zone.name.as_ptr(), zone.name.len());
    let (zone_qtype, zone_qclass) = (zone.qtype, zone.qclass);
    // The signed message ends where the TSIG record starts.
    let msg_len = info.tsig_off;
    if zone_qtype != QTYPE_SOA || zone_qclass != QCLASS_IN {
        return RCODE_FORMERR;
    }
    if !names_equal(
        zone_name,
        zone_len,
        s.update_zone.as_ptr(),
        s.update_zone_len as usize,
    ) {
        return RCODE_NOTAUTH;
    }
    let prcount = u16::from_be_bytes([*pkt.add(6), *pkt.add(7)]) as usize;
    let upcount = u16::from_be_bytes([*pkt.add(8), *pkt.add(9)]) as usize;
    if prcount > MAX_UPDATE_RRS || upcount > MAX_UPDATE_RRS {
        return RCODE_REFUSED;
    }
    if s.update_durability == DURABILITY_DURABLE && s.durable_ready != 1 {
        return RCODE_SERVFAIL;
    }
    let after_pr = match check_prerequisites(s, pkt, msg_len, question_end, prcount) {
        Ok(p) => p,
        Err(rc) => return rc,
    };
    s.candidate = s.zone;
    if let Err(rc) = apply_update_section(s, info.key_idx, pkt, msg_len, after_pr, upcount) {
        return rc;
    }
    s.candidate.generation = s.zone.generation.wrapping_add(1);
    if s.update_durability == DURABILITY_DURABLE {
        // Published by `zone_commit_finish` once the commit lands.
        return RCODE_COMMIT_PENDING;
    }
    s.zone = s.candidate;
    RCODE_NOERROR
}

// ============================================================================
// PIC Module Interface
// ============================================================================

fluxor_rt::module_facts! {
    state: DnsState,
    arena: HEAP_BASE_BYTES,
    records: [
        in 0 NET_IN_ACCEPTS_RECORD = abi::contracts::net::datagram::TRANSPORT_RECORD_MAX,
        out 0 NET_OUT_MAX_RECORD = NET_FRAME_HDR + DG_V4_PREFIX + DNS_MAX_PACKET,
        in 1 TLS_IN_ACCEPTS_RECORD = abi::contracts::net::datagram::TRANSPORT_RECORD_MAX,
        out 1 TLS_OUT_MAX_RECORD = 600,
    ],
}

/// Whether a `MSG_CLOSED` / `MSG_ERROR` on the stream leg is this module's:
/// a close or an error on the connection it holds, or the failure of the
/// dial it is waiting on. Anything else is another consumer's on a shared
/// leg, or answers a dial already given up.
fn dot_event_is_ours(s: &DnsState, msg: u8, payload: &[u8]) -> bool {
    if msg == net_proto::MSG_CLOSED {
        return net_proto::closed_parts(payload)
            .is_some_and(|(cid, _)| s.dot_present != 0 && cid == s.dot_conn_id);
    }
    match net_proto::error_parts(payload) {
        Some((net_proto::ErrorOf::Dial(d), _)) => s.dot_connecting != 0 && d == s.dot_asked,
        Some((net_proto::ErrorOf::Conn(cid), _)) => s.dot_present != 0 && cid == s.dot_conn_id,
        _ => false,
    }
}

// Same figure as data, so `pack` records it and a resolver-bearing graph's arena
// demand is summable at compose time. It matters here more than most: `dns` is
// the second-largest term in a Pico W graph after the wireless stack.

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes, `syscalls` the kernel's syscall table, and `params`
/// the config TLV blob of `params_len` bytes (may be null when it is empty).
#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
#[link_section = ".text.module_new"]
pub unsafe extern "C" fn module_new(
    in_chan: i32,
    out_chan: i32,
    _ctrl_chan: i32,
    params: *const u8,
    params_len: usize,
    state: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    unsafe {
        if syscalls.is_null() {
            return abi::answer::INVALID;
        }
        if state.is_null() {
            return abi::answer::INVALID;
        }
        if state_size < core::mem::size_of::<DnsState>() {
            return abi::answer::NO_MEMORY;
        }

        let s = &mut *(state as *mut DnsState);
        s.init(syscalls as *const SyscallTable);

        // Net channels: in[0] = net_in (from IP), out[0] = net_out (to IP)
        s.net_in_chan = in_chan;
        s.net_out_chan = out_chan;
        // in[1] / out[1] = the stream leg both encrypted transports use,
        // `tls` (RFC 7858) and `https` (RFC 8484). Negative when a graph
        // did not wire them, which is what the `upstream_transport` check
        // at construct looks for.
        s.tls_in_chan = dev_channel_port(s.sys(), 0, 1);
        s.tls_out_chan = dev_channel_port(s.sys(), 1, 1);
        s.dot_asked = net_proto::Dial::none(dev_requester_tag(s.sys()));

        // Parse TLV params
        let is_tlv =
            !params.is_null() && params_len >= 4 && *params == 0xFE && *params.add(1) == 0x01;
        if is_tlv {
            params_def::parse_tlv(s, params, params_len);
        } else {
            params_def::set_defaults(s);
        }

        // Resolve the per-target head-sampling default only when the
        // `trace_sample_permille` param was not explicitly supplied (still the
        // `0xFFFF` sentinel): aarch64 (pi5-class) 50‰, MCUs 0‰. An explicit
        // value (including 0) is honoured as-is.
        if s.sample_permille == 0xFFFF {
            #[cfg(target_arch = "aarch64")]
            {
                s.sample_permille = 50;
            }
            #[cfg(not(target_arch = "aarch64"))]
            {
                s.sample_permille = 0;
            }
        }

        if RESOLVER
            && (s.update_enabled != 0
                || s.update_durability != DURABILITY_UNSET
                || s.unserved != 0
                || s.dnssec != 0)
        {
            log_info(
                s,
                b"[dns] refusing to construct: the resolver variant serves no update zone and no DNSSEC (update_* / dnssec*); select the full variant",
            );
            return abi::answer::FAILED;
        }
        // Signatures are verified a step's share at a time on answers held
        // in a table from the heap, which the composer sized from `dnssec`.
        s.sys_hz = dev_sys_clock_hz(s.sys());
        if !take_dnssec_work(s) {
            log_info(
                s,
                b"[dns] refusing to construct: the heap cannot hold the DNSSEC held answers (heap.arena_bytes below what the manifest's [capacities] size for `dnssec`)",
            );
            return abi::answer::NO_MEMORY;
        }
        if s.dns64_bad != 0 {
            log_info(
                s,
                b"[dns] refusing to construct: dns64_prefix is not an RFC 6052 prefix (/32, /40, /48, /56, /64 or /96, no bits past its length, u octet zero)",
            );
            return abi::answer::FAILED;
        }
        if s.dns64_enabled != 0 {
            log_info(s, b"[dns] dns64: RFC 6052 synthesis on, non-validating profile (DO/CD forwarded unchanged)");
        }
        if s.update_enabled != 0 {
            match s.update_durability {
                DURABILITY_VOLATILE => {
                    log_info(
                        s,
                        b"[dns] update zone: volatile, the zone is lost on restart",
                    );
                }
                DURABILITY_DURABLE => {
                    if s.update_path_len == 0 {
                        let path = b"dns_zone.fxz";
                        parse_update_path(s, path.as_ptr(), path.len());
                    }
                    log_info(
                        s,
                        b"[dns] update zone: durable, generations committed through fs",
                    );
                }
                _ => {
                    log_info(s, b"[dns] refusing to construct: update_zone needs update_durability = volatile | durable");
                    return abi::answer::FAILED;
                }
            }
            if s.key_count == 0 {
                log_info(
                    s,
                    b"[dns] update zone: no update_allow key, every UPDATE is refused",
                );
            }
            // Opened from the step: the vault may still be loading.
            let mut k = 0;
            while k < s.key_count as usize {
                (*s.keys.as_mut_ptr().add(k)).handle = TSIG_PENDING;
                k += 1;
            }
        } else if s.update_durability != DURABILITY_UNSET || s.key_count != 0 {
            log_info(
                s,
                b"[dns] refusing to construct: update_durability / update_allow need update_zone",
            );
            return abi::answer::FAILED;
        }

        // DNS over TLS needs somewhere to dial and a leg to dial it on.
        // With either missing the module would never connect and every
        // forward would be refused, while the configuration says the
        // forwards are private — refused here rather than discovered at
        // the first query. What this cannot check is the far end of the
        // leg: an instance that verifies no peer satisfies both tests.
        if s.upstream_oversize {
            log_info(
                s,
                b"[dns] refusing to construct: upstream_authority or upstream_path is longer than its field",
            );
            return abi::answer::FAILED;
        }
        if s.upstream_transport != TRANSPORT_UDP {
            if s.upstream_authority_len == 0 {
                log_info(
                    s,
                    b"[dns] refusing to construct: an encrypted upstream_transport needs upstream_authority (the host[:port] to dial)",
                );
                return abi::answer::FAILED;
            }
            if s.tls_in_chan < 0 || s.tls_out_chan < 0 {
                log_info(
                    s,
                    b"[dns] refusing to construct: an encrypted upstream_transport needs tls_in / tls_out wired to a client-mode tls",
                );
                return abi::answer::FAILED;
            }
        }

        log_info(s, b"[dns] init");

        0
    }
}

#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    unsafe {
        if state.is_null() {
            return StepReturn::error(abi::answer::FAILED);
        }
        let s = &mut *(state as *mut DnsState);
        if s.syscalls.is_null() {
            return StepReturn::error(abi::answer::FAILED);
        }

        // Module-scope metrics: cumulative byte counters, ~5s cadence, no-op
        // when the telemetry port is unwired.
        maybe_emit_telemetry(s);

        // Nothing is served until every update key is open: an UPDATE taken
        // meanwhile would be refused as though its key were absent.
        match tsig_keys_step(s) {
            Ok(true) => {}
            Ok(false) => return StepReturn::Continue,
            Err(rc) => return StepReturn::error(rc),
        }

        // Durable mode serves updates only once the storage provider has
        // answered for its write surface and the committed generation is loaded.
        if s.update_enabled != 0
            && s.update_durability == DURABILITY_DURABLE
            && s.durable_ready == 0
        {
            if s.zio_phase == ZIO_IDLE {
                match zone_storage_ready(s) {
                    Some(true) => s.zio_phase = ZIO_REC_OPEN,
                    Some(false) => {
                        log_info(
                            s,
                            b"[dns] zone: storage lacks the write surface, durable updates refused",
                        );
                        // Asked again each step; the answer is per provider
                        // and does not change, so the log line is the
                        // once-only cost.
                        s.durable_ready = 2;
                    }
                    None => {}
                }
            }
            if s.zio_phase != ZIO_IDLE && zone_recover_drive(s) {
                s.durable_ready = 1;
            }
        }
        // A durable commit in flight resumes where it stopped.
        let commit_moved = zone_commit_drive(s);

        // Drive the two binds sequentially — server on `listen_port`, then the
        // ephemeral upstream once the server is up — so each MSG_DG_BOUND routes
        // to the single endpoint in WaitBound. The shared `datagram_endpoint`
        // core owns the bind handshake (with backoff) and the addressed send;
        // `dg_recv` classifies one inbound frame per step.
        let sys = &*s.syscalls;
        let net_out = s.net_out_chan;
        let net_in = s.net_in_chan;
        let buf = s.net_buf.as_mut_ptr();

        // The stream leg, when this deployment forwards over TLS: dial it,
        // and take whatever has come back. Driven before the datagram side
        // so a connection is up by the time a query needs it.
        if s.upstream_transport != TRANSPORT_UDP {
            dot_dial(s);
            dot_pump(s);
        }

        // Slots past their deadline are released before any query of this
        // step can ask for one, so an expired slot's endpoint is retired —
        // never reused with its port — before the slot is offered again.
        expire_pending(s);

        s.server_ep
            .poll_bind(sys, net_out, s.listen_port, buf, NET_BUF_SIZE);
        upstream_endpoints_step(s);

        let mut did_work = commit_moved;
        let ev = dg_recv(sys, net_in, buf, NET_BUF_SIZE);
        // One frame is read a step: any frame read leaves the next to the
        // next step, which no further write would otherwise cause.
        let frame_read = ev.is_some();
        if let Some(ev) = ev {
            match ev {
                DgEvent::Bound {
                    ep_id,
                    local_port,
                    requester_tag,
                } => {
                    // Sequential binds: exactly one endpoint is in WaitBound;
                    // each claims only its own tag (and asked-for port).
                    let mut claimed = s.server_ep.on_bound(ep_id, local_port, requester_tag);
                    let mut e = 0;
                    while !claimed && e < UPSTREAM_PORTS {
                        claimed = s.upstream_eps[e].on_bound(ep_id, local_port, requester_tag);
                        e += 1;
                    }
                    if s.server_ep.owns(ep_id) {
                        log_info(s, b"[dns] server bound");
                    } else if claimed && s.serving == 0 {
                        s.serving = 1;
                        log_info(s, b"[dns] serving");
                    }
                    did_work = true;
                }
                DgEvent::Rx {
                    ep_id,
                    src_ip,
                    src_port,
                    data,
                    len,
                    full_len,
                } => {
                    if len >= DNS_HEADER_LEN {
                        s.tlm.bytes_in = s.tlm.bytes_in.wrapping_add(len as u32);
                        if s.server_ep.owns(ep_id) {
                            handle_query(s, src_ip, src_port, data, len, full_len);
                        } else if upstream_endpoint_for(s, ep_id).is_some() {
                            handle_upstream_response(
                                s,
                                src_ip,
                                src_port,
                                Some(ep_id),
                                data,
                                len,
                                full_len,
                            );
                        }
                        did_work = true;
                    }
                }
                DgEvent::Err {
                    ep_id,
                    requester_tag,
                    ..
                } => {
                    // A refused bind on our tag — the endpoint in WaitBound
                    // backs off + retries.
                    let mut claimed = s.server_ep.on_error(sys, ep_id, requester_tag);
                    let mut e = 0;
                    while !claimed && e < UPSTREAM_PORTS {
                        claimed = s.upstream_eps[e].on_error(sys, ep_id, requester_tag);
                        e += 1;
                    }
                }
                DgEvent::Closed { ep_id } => {
                    // The provider closed an endpoint of its own accord (its
                    // address left the node): bound again from the step. An
                    // endpoint this module closed is already unbound here and
                    // claims nothing.
                    if s.server_ep.owns(ep_id) {
                        s.server_ep = DatagramEndpoint::new();
                    } else if let Some(e) = upstream_endpoint_for(s, ep_id) {
                        s.upstream_eps[e] = DatagramEndpoint::new();
                    }
                }
            }
        }

        // Held answers' signatures, under the step's meter.
        did_work |= dnssec_step(s);

        if did_work {
            return StepReturn::Burst;
        }
        if frame_read {
            dev_wake_self(sys);
        } else {
            dns_arm(s);
        }
        StepReturn::Continue
    }
}

/// Longest wait armed at once (ms); a later deadline is re-armed on waking.
const DNS_WAIT_MAX_MS: u32 = 60_000;

/// Arm the earliest clock this module tests, before a step answers
/// Continue with nothing of its own left: the telemetry beat (only while
/// the ring has a subscriber and the counters moved since the last emit),
/// the stream leg's redial, every pending
/// query's deadline, a durable commit's deadline, and each endpoint's bind
/// backoff. Input, drain and the vault's and `fs`'s completions wake it
/// besides.
unsafe fn dns_arm(s: &DnsState) {
    let sys = &*s.syscalls;
    let now = dev_millis(sys) as u32;
    let mut wait = u32::MAX;
    let mut until = |at: u32| {
        let d = at.wrapping_sub(now);
        let d = if (d as i32) > 0 { d } else { 0 };
        wait = wait.min(d.max(1));
    };
    if dev_telemetry_enabled(sys) && tlm_mark(s) != s.tlm_emitted_mark {
        until((s.tlm_last_ms as u32).wrapping_add(5000));
    }
    if s.upstream_transport != TRANSPORT_UDP
        && s.dot_present == 0
        && s.dot_connecting == 0
        && s.tls_out_chan >= 0
        && s.upstream_authority_len != 0
    {
        until(s.dot_attempt_ms.wrapping_add(DOT_REDIAL_MS));
    }
    let mut i = 0;
    while i < MAX_PENDING {
        let slot = &*s.pending.as_ptr().add(i);
        if slot.active != 0 {
            until(slot.deadline_ms);
        }
        i += 1;
    }
    let renaming_taken = s.zio_phase == ZIO_COM_RENAME && s.zio_taken != 0;
    if s.zio_phase >= ZIO_COM_UNLINK && !renaming_taken {
        until(s.zio_start_ms.wrapping_add(COMMIT_DEADLINE_MS + 1));
    }
    let now_us = dev_micros(sys);
    let mut backoff = |ep: &DatagramEndpoint| {
        if !ep.is_ready() && ep.phase == BindPhase::Backoff {
            let left_us = ep.backoff_until_micros.saturating_sub(now_us);
            until(now.wrapping_add((left_us / 1000) as u32 + 1));
        }
    };
    backoff(&s.server_ep);
    let mut e = 0;
    while e < UPSTREAM_PORTS {
        backoff(&s.upstream_eps[e]);
        e += 1;
    }
    if wait != u32::MAX {
        dev_wake_in(sys, wait.min(DNS_WAIT_MAX_MS) * 1000);
    }
}

// Wasm entry-point wrappers — no-op on non-wasm targets. See
// `crates/fluxor-rt/src/wasm_entry.rs` for the wasm32 module_init_wasm /
// module_step_wasm definitions.
fluxor_rt::wasm_entry!();
