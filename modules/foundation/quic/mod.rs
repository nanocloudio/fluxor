//! QUIC v1 (RFC 9000 / RFC 9001 / RFC 9002).
//!
//! Submodules:
//!
//! - [`packet`](packet.rs) — long/short header parsing, packet number
//!   reconstruction, and header protection (RFC 9000 §17, RFC 9001 §5.4).
//! - [`frame`](frame.rs) — frame type table, parsers and builders for
//!   CRYPTO, STREAM, ACK, CONNECTION_CLOSE, RESET_STREAM, NEW_CONNECTION_ID,
//!   MAX_DATA / MAX_STREAM_DATA / DATA_BLOCKED.
//! - [`ack`](ack.rs) — sliding ACK range tracker (RFC 9000 §13, §19.3).
//! - [`keys`](keys.rs) — Initial-keys derivation, AEAD key schedule,
//!   key update next-phase derivation (RFC 9001 §5–§6).
//! - [`pump`](pump.rs) — handshake state pump driving the shared
//!   `HandshakeDriver` across Initial / Handshake / 1-RTT levels.
//!
//! # Where this module stops
//!
//! It carries connections and streams. It does not speak the protocols on
//! them, and it does not know which protocol is on them.
//!
//! Every application stream is surfaced over the `mux` contract
//! (`contracts/net/mux.rs`) and answered by whatever is wired to `app_out` /
//! `app_in`: sessions, bidirectional and unidirectional streams, ordered
//! bytes, FIN, reset, stop-sending, flow-control credit, and datagrams. The
//! negotiated ALPN crosses that surface as an opaque byte string; this module
//! performs the negotiation but never compares the result against a token or
//! branches on its value.
//!
//! Nothing here parses application bytes — including the leading varint some
//! protocols place on a unidirectional stream to type it. A stream's contents
//! are the application's, first byte included. HTTP semantics (methods, paths,
//! header compression, HTTP/3 SETTINGS and QPACK, routing, WebSocket tunnels,
//! request spans) live in whichever module consumes this one. See
//! `docs/architecture/protocol_surfaces.md`.

#![cfg_attr(not(feature = "host-test"), no_std)]
#![cfg_attr(not(feature = "host-test"), no_main)]

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;
// Bound-endpoint bind lifecycle + addressed send, shared with dns / dtls /
// log_net / transport_buffer. quic keeps its own connection-id demux on the
// inbound path; the core owns bind + send only.
pub use fluxor_rt::datagram_endpoint::*;
include!("ticket_replay.rs");
// Windowed 1-RTT send packet-number reservation with epoch fencing
//: QUIC is this core's first on-wire-sequence consumer.
pub use fluxor_sdk::cores::nonce_reservation::*;
// CRC32 chunking reused for continuity checkpoint chunks.
use fluxor_abi::wire::crc32;
use fluxor_abi::wire::varint::*;
pub use fluxor_sdk::cores::session_handoff::*;

// Crypto primitives (also used by tls/dtls modules — duplicated PIC
// inclusion is the convention since each module compiles standalone).
pub use fluxor_sdk::crypto::aes_gcm::*;
pub use fluxor_sdk::crypto::hmac::*;
pub use fluxor_sdk::crypto::sha256::*;
pub use fluxor_sdk::crypto::sha384::*;
// Routable connection IDs (`cores/cid_route.rs`).
include!("cid_route.rs");
pub use fluxor_sdk::crypto::chacha20::*;
pub use fluxor_sdk::crypto::p256::*;
pub use fluxor_sdk::crypto::p384::*;
use fluxor_sdk::crypto::pace::Meter;
pub use fluxor_sdk::crypto::sha3::*;
// ml_dsa.rs needs sha3.rs's SHAKE in scope; x509.rs needs ml_dsa.rs for
// post-quantum certificate suites. Order matters for all three.
pub use fluxor_sdk::crypto::ml_dsa::*;
pub use fluxor_sdk::crypto::rsa::*;
// The handshake driver carries the X25519 ladder every transport shares,
// and verifies Ed25519 with its metered job.
pub use fluxor_sdk::crypto::ed25519::*;

// Shared TLS / DTLS source — QUIC drives the same TLS 1.3 handshake
// state machine via CRYPTO frames instead of records. Every signature
// family x509.rs knows is verified here.
const X509_RSA: bool = true;
const X509_ML_DSA: bool = true;
include!("../tls/x509.rs");
// `cert_file` / `key_file` / `trust` named by path and read at runtime.
include!("../tls/cred_file.rs");
include!("../tls/alert.rs");
include!("../tls/record.rs");
include!("../tls/key_schedule.rs");
include!("../tls/handshake.rs");
include!("../tls/handshake_driver.rs");

include!("packet.rs");
include!("frame.rs");
include!("ack.rs");
include!("keys.rs");
include!("ranges.rs");
include!("connection.rs");
include!("wire.rs");
include!("pump.rs");
// Transport continuity (CT_QUIC): checkpoint/delta codec + shadow takeover
// state machine on the cont_in / cont_out ports.
include!("continuity.rs");
// Vault-to-vault custody of a flow's continuity key.
include!("custody.rs");

// Concurrent connections this endpoint will hold. Per-connection state is
// some 424 KiB, two thirds of it the buffers of six bidirectional streams
// (16 KiB to send and 32 KiB received, each), so the table is some 26.5 MiB of
// module state, resident whether or not the connections exist. The module
// builds only for targets that carry that.
//
// It is a deliberate envelope rather than a wedge, and what makes it safe to
// state as one is the behaviour AT the ceiling: a connection past it is
// REFUSED with a stateless CONNECTION_REFUSED Initial
// (`emit_stateless_refusal`), never silently ignored. A client that is
// refused fails in one round trip; a client that is ignored hangs to its own
// handshake deadline, which is indistinguishable from an unreachable server.
// Published in the SDK profile (`abi::config::quic::MAX_CONNS`) so a consumer
// can read the QUIC envelope beside the TCP and TLS ones.
use abi::config::quic::MAX_CONNS;
/// Handshake work one step may do for one connection, in microseconds.
///
/// `drive_handshake` re-drives a handshaking connection until it stops
/// progressing, up to 64 times at a go. That defeats `ecdh_bits_per_step`:
/// the ECDH ladder it splits into eight chunks ran all eight in one step,
/// beside the run-to-completion ECDSA CertificateVerify (501 µs on the Pi 5,
/// `fcs=8 fcu=501` in the heartbeat). Unbounded, the whole first contact
/// lands in a single step and the kernel's 2 ms guard faults the module —
/// which leaves the board deaf to QUIC from its very first client. Half the
/// guard: one signature still fits, the ladder spreads across ticks, and a
/// state that legitimately needs more resumes next step.
const HANDSHAKE_STEP_BUDGET_US: u64 = 1_000;

/// Whether this step's handshake budget for a connection is spent.
#[inline(always)]
unsafe fn handshake_budget_spent(sys: &SyscallTable, t_start: u64) -> bool {
    dev_micros(sys).wrapping_sub(t_start) >= HANDSHAKE_STEP_BUDGET_US
}

/// Take connection `idx` through its handshake as far as what it has
/// received lets it go, in at most `HANDSHAKE_STEPS_MAX` pumps and within
/// the time budget that began at `t_start`. A packet that waited for keys
/// is read as soon as they are there.
///
/// Stopped by either limit with the connection still handshaking, it asks
/// for the next step at once: the work left over is this module's own, and
/// nothing else would step it.
#[inline(never)]
unsafe fn drive_handshake(s: &mut QuicState, idx: usize, t_start: u64) {
    let mut steps = 0;
    while steps < HANDSHAKE_STEPS_MAX
        && s.conns[idx].phase == ConnPhase::Handshaking
        && !handshake_budget_spent(&*s.syscalls, t_start)
    {
        let t0 = dev_micros(&*s.syscalls);
        let drained = drain_inbound_one(s, idx);
        let dt = dev_micros(&*s.syscalls).wrapping_sub(t0) as u32;
        if dt > s.fc_max_drain_us {
            s.fc_max_drain_us = dt;
        }
        let progressed = pump_session(s, idx);
        // What that brought the keys for is read before anything is sent, as
        // it may end the connection, and before a limit stops this.
        if matches!(
            s.conns[idx].phase,
            ConnPhase::Handshaking | ConnPhase::Established
        ) {
            while drain_inbound_one(s, idx) {}
        }
        drain_outbound(s, idx);
        if !drained && !progressed {
            break;
        }
        steps += 1;
    }
    let sys = &*s.syscalls;
    if s.conns[idx].phase == ConnPhase::Handshaking
        && (steps >= HANDSHAKE_STEPS_MAX || handshake_budget_spent(sys, t_start))
    {
        dev_wake_self(sys);
    }
}

/// Session pumps one call of `drive_handshake` runs.
const HANDSHAKE_STEPS_MAX: u32 = 64;
/// Configured ALPN list buffer (comma-separated raw tokens, e.g.
/// `mqtt,h3`). 64 bytes holds several protocol names with separators.
const MAX_ALPN_CFG: usize = 64;
/// Abandon an in-progress path validation after this long without a
/// matching PATH_RESPONSE (RFC 9000 §8.2.4).
const PATH_VALIDATE_TIMEOUT_MS: u64 = 3_000;

// The application surface is the multiplexed-session contract
// (`abi::contracts::net::mux`, opcode range 0xB1..0xCF) — the channel
// surface reserved for QUIC. Every message is the universal
// `[msg_type:u8][len:u16 LE][payload]` TLV (written via `net_write_frame`,
// read via `net_read_frame`), so back-to-back stream writes / datagrams
// never coalesce on the byte-stream FIFO. We map our small `conn_id` to a
// `session_id: u32 LE`, and each stream to an opaque `stream_id: u32 LE`
// handle whose transport identity travels alongside it as metadata.
//
//   quic → app: MSG_MUX_SESSION_OPENED  [session][status][flags][alpn][max_datagram]
//   quic → app: MSG_MUX_SESSION_CLOSED  [session][reason]
//   quic → app: MSG_MUX_PEER_IDENTITY   typed peer-identity record
//   quic → app: MSG_MUX_STREAM_ACCEPTED [session][stream][flags][quic_id]
//   quic → app: MSG_MUX_STREAM_OPENED   [session][stream][status][flags][quic_id]
//   quic → app: MSG_MUX_STREAM_RX       [session][stream][data]
//   quic → app: MSG_MUX_STREAM_CLOSED   [session][stream][reason]  (FIN)
//   quic → app: MSG_MUX_STREAM_RESET    [session][stream][app_error]
//   quic → app: MSG_MUX_STREAM_STOPPED  [session][stream][app_error]
//   quic → app: MSG_MUX_STREAM_ERROR    [session][stream][answer]
//   quic → app: MSG_MUX_DATAGRAM_RX     [session][data]
//   app → quic: CMD_MUX_STREAM_OPEN     [session][flags]
//   app → quic: CMD_MUX_STREAM_SEND     [session][stream][data]
//   app → quic: CMD_MUX_STREAM_CLOSE    [session][stream][flags]
//   app → quic: CMD_MUX_STREAM_RESET    [session][stream][app_error]
//   app → quic: CMD_MUX_STREAM_STOP_SENDING [session][stream][app_error]
//   app → quic: CMD_MUX_STREAM_ACK      [session][stream][bytes]
//   app → quic: CMD_MUX_DATAGRAM_SEND   [session][key][data]
//   app → quic: CMD_MUX_SESSION_CLOSE   [session][reason]
//
// This is the surface for EVERY session, whatever ALPN it negotiated.
// (The transparent-echo path — no `alpn` configured at all — is a
// different channel ENCODING, not a different protocol: it keeps its
// net_proto MSG_DATA 0x02 framing and carries one raw byte stream.)
use abi::contracts::key_vault as kv;
use abi::contracts::net::mux;
use abi::contracts::net::net_proto::Target;
use abi::contracts::net::peer_identity;
const MAX_CERT_LEN: usize = 1024;
/// Matches the tls module's ceiling so a `key_file` a graph shares between
/// them packs identically; quic signs in-module with P-256 only, and any
/// other key fails its CertificateVerify.
const MAX_KEY_LEN: usize = 2400;

/// Where a rotation of credentials read from files decodes before it is
/// installed (cred_file.rs): beside the live buffers on `CRED_ROTATE`
/// targets, absent elsewhere, where the first read decodes in place.
const CRED_STAGE_CERT: usize = if CRED_ROTATE { MAX_CERT_LEN } else { 0 };
const CRED_STAGE_KEY: usize = if CRED_ROTATE { MAX_KEY_LEN } else { 0 };
const CRED_STAGE_TRUST: usize = if CRED_ROTATE {
    MAX_CERT_LEN * MAX_ANCHORS
} else {
    0
};
/// Frame scratch for every datagram command this module writes.
const NET_BUF_SIZE: usize = NET_OUT_MAX_RECORD;
const MAX_TICKETS: usize = 4;

/// Resumption tickets are stateless: the ticket IS the session state,
/// sealed under a vault-held key (`KEY_VAULT::AEAD_SEAL`) that never
/// leaves the vault. Two labelled keys alternate by parity so a rotation
/// leaves the previous generation openable until its tickets age out; a
/// ticket names the parity that sealed it.
///
/// A ticket may not outlive the replay store that enforces its single use,
/// and nothing else here enforces that: the sealing key is persistent
/// across both a restart and a re-instantiation, while the store is RAM
/// that starts empty. `issue_ms` does not cover the gap either — it is an
/// uptime reading a restart moves backwards, which pins `elapsed` at zero
/// and satisfies the lifetime check for good.
///
/// So the AAD carries this instance's replay scope, drawn once from the
/// CSPRNG and living exactly as long as the store beside it. A ticket
/// minted under any other scope — another boot, or another instance in
/// this one — does not fail a check: it does not open. Anything longer
/// lived than the store would not do: a value scoped to the boot, say,
/// survives a re-instantiation and would let the replacement re-open every
/// ticket its predecessor had already spent (RFC 8446 §8, RFC 9001 §9.2).
const TICKET_AAD: &[u8] = b"quic-ticket";
fluxor_rt::name_table!(TICKET_LABEL = [b"quic-resume-0", b"quic-resume-1"]);
// Reason phrases of the CONNECTION_CLOSE frames that end an errored
// connection, by transport error (RFC 9000 §20.1).
fluxor_rt::name_table!(
    CLOSE_REASON = [
        b"stream limit",
        b"flow control",
        b"final size",
        b"frame encoding",
        b"connection id limit",
        b"transport parameter",
        b"key update",
        b"aead limit",
        b"protocol violation",
        b"flow control stalled"
    ]
);
/// `TICKET_AAD` + parity + this instance's replay scope. Derived from the
/// label rather than written out, so changing the label cannot leave a
/// stale length behind that still compiles.
const TICKET_AAD_LEN: usize = TICKET_AAD.len() + 1 + 16;
/// Tickets claimed against replay, held for the claim's whole acceptance
/// window and never reclaimed under pressure — that window is precisely
/// where a replay lands.
///
/// Every resumption takes a slot, not only one carrying early data: a
/// ticket accepted twice also correlates two connections as one client.
/// A full store costs a resumption its round-trip saving, never its
/// safety.
///
/// Depth is sized against `lifetime_s` in `emit_new_session_ticket`, since
/// a claim lives as long as its ticket can still be replayed: the store
/// bounds resumptions per ticket lifetime, and buying more of them means
/// shortening the lifetime rather than widening the replay window.
const TICKET_SEEN: usize = 64;

/// Sealed ticket plaintext: suite(2) rms_len(1) rms(48) age_add(4)
/// issue_ms(8) lifetime_s(4) nonce(8).
const TICKET_PT_LEN: usize = 2 + 1 + 48 + 4 + 8 + 4 + 8;

/// Client-side ticket cache entry. Stored after receiving
/// NewSessionTicket; used to populate `pre_shared_key` extension on
/// the next ClientHello to the same peer.
#[repr(C)]
#[derive(Clone, Copy)]
struct ClientTicketEntry {
    used: bool,
    /// The authority the ticket is bound to (RFC 8446 §4.6.1): a ticket
    /// resumes only to the peer it was issued by, and a client knows that
    /// peer by the authority it dialled, not by whatever address the name
    /// resolved to at the time.
    peer: [u8; MAX_AUTHORITY],
    peer_len: u8,
    /// Opaque ticket bytes received from the server (we echo as PSK
    /// identity).
    ticket: [u8; MAX_TICKET_LEN],
    ticket_len: u8,
    /// Resumption master secret (RFC 8446 §7.1).
    rms: [u8; 48],
    rms_len: u8,
    suite_id: u16,
    issue_ms: u64,
    ticket_age_add: u32,
    lifetime_s: u32,
    /// What the handshake that issued the ticket established about the
    /// server: a resumed session reports it, having verified nothing anew.
    peer_facts: PeerFacts,
}

#[repr(C)]
pub(crate) struct QuicState {
    syscalls: *const SyscallTable,
    /// Connections refused at the table ceiling (stateless CONNECTION_REFUSED).
    refused_conns: u32,
    /// Datagrams for no connection that were not a client's first Initial —
    /// a short header, another version, a long header of another type, or
    /// an Initial in a datagram under `INITIAL_MIN_DATAGRAM_LEN` — dropped
    /// without a slot or a reply.
    stray_dgrams: u32,
    /// Datagrams an application gave that never went: replaced under their
    /// key or pushed out while they waited, or larger than their session
    /// takes. Reported as `dgunsent=` in the heartbeat.
    dgrams_unsent: u32,
    /// Datagrams that arrived and no application read: before its session
    /// was announced, past what a step gives datagrams of `app_out`, in a
    /// packet the peer is to send again, or on a surface that has no
    /// datagrams. Reported as `dgunread=` in the heartbeat.
    dgrams_unread: u32,
    /// Datagrams this step may still hand the application, over every
    /// connection.
    dgrams_left: usize,
    /// Bytes of `app_out` they may still take, measured at the step's first.
    dgrams_room: usize,
    /// Connection IDs or reset tokens the CSPRNG could not fill non-zero
    /// across every retry — a reseed the source did not recover from within
    /// the attempt bound. Reported as `cidfail=` in the heartbeat; non-zero
    /// means a CID was declined rather than emitted zero.
    rng_cid_fail: u32,
    /// Routable connection IDs (`cid_route_key`, `cid_route`,
    /// `cid_route_rot`).
    cid_route_on: bool,
    cid_route_key: [u8; 16],
    cid_route_token: [u8; CID_ROUTE_TOKEN],
    cid_route_rot: u8,
    /// Times a 1-RTT emit stalled because the send packet-number
    /// reservation had no granted value left. Non-zero means
    /// the directory's grants ran dry and emission held rather than
    /// reusing a number. Reported as `rstall=` in the heartbeat.
    reservation_exhausted_stall: u32,
    /// Longest single handshake-pump step since boot, in microseconds, and
    /// the `HandshakeState` it ran (first-contact attribution; see
    /// `pump::pump_session`). Reported as `fcs=`/`fcu=` in the heartbeat.
    fc_max_us: u32,
    fc_max_state: u8,
    /// Longest single inbound-datagram drain (`drain_inbound_one`) since
    /// boot, in microseconds: the packet-level work — Initial key derivation,
    /// AEAD, coalesced-packet parsing — that precedes the handshake pump.
    fc_max_drain_us: u32,
    net_in: i32,
    net_out: i32,
    app_in: i32,
    app_out: i32,
    /// The head of `app_in`: a command read but not yet applied because it
    /// is ordered behind a write its own session holds (`QuicConnection::
    /// app_held`) — a further write or a close for that session. Nothing
    /// more is read until it applies; a command for any other session, or
    /// one that need not wait, never lands here.
    app_cmd_held: bool,
    app_cmd_held_type: u8,
    app_cmd_held_len: usize,
    app_cmd_held_payload: [u8; APP_HELD_MAX],
    /// A write longer than a session ever holds was read off `app_in` and
    /// dropped, and its refusal — session, stream — waits for room on
    /// `app_out`. Nothing more is read until it is told.
    app_refusal: Option<(u32, u32)>,
    /// Datagrams read from `net_in` in one step (`rx_budget`), so one busy
    /// peer takes a bounded share of a step and every connection's packets
    /// are read within a few steps.
    rx_budget: u8,
    /// Datagrams dropped because their connection still held an unread
    /// packet that could not be drained first (heartbeat `ovr=`).
    rx_overrun: u32,
    /// 1-RTT datagrams turned away unread because the connection's strict
    /// receive horizon was full: the standby has not yet confirmed the
    /// packets it holds, so the peer resends rather than the mirror end.
    cont_hold_dropped: u32,
    /// 1-RTT datagrams turned away unread on a quiesced connection: the
    /// flow's traffic belongs to whoever owns it after the cut.
    cont_quiesce_dropped: u32,
    /// Transport-continuity control ports. `cont_in` receives
    /// checkpoint/delta/cut-over commands and durable reservation grants;
    /// `cont_out` emits `MSG_SC_CONTINUITY` replies and mirror deltas.
    /// Both -1 when unwired — the module then runs in local self-grant
    /// mode and never stalls emission on a missing directory.
    cont_in: i32,
    cont_out: i32,
    /// Shadow slots + in-flight checkpoint/delta state for CT_QUIC takeover.
    continuity: ContinuityState,
    /// Vault handle for the labelled `quic-continuity` sealing key; -1
    /// until first use (opened lazily, like the ticket keys).
    cont_vault_key: i32,
    /// Operational key-rotation knob (RFC 9001 §6): initiate a 1-RTT key
    /// update after this many packets sent in the current phase. 0 = only
    /// at the AEAD confidentiality limit (§6.6).
    key_update_pkts: u32,
    /// Single bound UDP endpoint (shared `datagram_endpoint` core) for all QUIC
    /// connections; they are demuxed above it by connection id.
    endpoint: DatagramEndpoint,
    port: u16,
    mode: u8, // 0 = client, 1 = server
    /// Client mode: the `authority` as configured (`host[:port]`), the one
    /// value the peer is dialled, verified and resumed under.
    authority: [u8; MAX_AUTHORITY],
    authority_len: u8,
    /// The authority's host when it is a DNS name; empty for a literal.
    /// The datagram provider resolves it, and the connection's `peer`
    /// carries the address it answers from once one is learned.
    peer_name: [u8; MAX_PEER_NAME],
    peer_name_len: u8,
    /// The authority's host when it is a v4 literal; all-zero for a name.
    peer_v4: [u8; 4],
    /// The authority's port, or the protocol default when it names none.
    peer_port: u16,
    /// Why `authority` could not be taken, or `AUTHORITY_OK`; anything else
    /// refuses construction.
    authority_refused: u8,
    client_started: bool,
    /// Client mode: dial the authority again this long after the client's
    /// connection is gone (0 never) — a mux consumer that resumes, such as
    /// `remote_channel`, is told of the next session by MSG_MUX_SESSION_OPENED.
    redial_ms: u32,
    /// When the redial is due (dev_millis), 0 while none is scheduled.
    redial_at: u64,
    /// The idle timeout this end advertises (`max_idle_timeout`), in
    /// milliseconds; 0 none.
    idle_timeout_ms: u32,
    cert: [u8; MAX_CERT_LEN],
    cert_len: usize,
    key: [u8; MAX_KEY_LEN],
    key_len: usize,
    eph_private: [[u8; 32]; MAX_CONNS],
    eph_public: [[u8; 65]; MAX_CONNS],
    eph_used: [bool; MAX_CONNS],
    /// The slots whose connection is not `Idle`, listed by `index_live` at
    /// the start of a step and again after its datagrams are read, so the
    /// step's sweeps visit live connections only.
    live_slots: [u8; MAX_CONNS],
    live_n: u8,
    conns: [QuicConnection; MAX_CONNS],
    net_scratch: [u8; NET_BUF_SIZE],
    /// Server: required for first Initial w/o token? (1 = yes)
    /// Client: enable use of received Retry packets? (always true)
    require_retry: u8,
    /// 0-RTT enable: 0 = disabled, 1 = enabled (server may issue
    /// NewSessionTicket; client may attempt resumption + early data).
    enable_0rtt: u8,
    /// Server: HMAC key for retry tokens. Generated at boot.
    retry_secret: [u8; 32],
    /// The key every stateless reset token is derived from (RFC 9000
    /// §10.3.2): HMAC over the connection ID, so a reset for a connection
    /// this endpoint no longer knows can still be computed. Fixed for the
    /// instance's life, since the tokens it issued must stay valid.
    reset_secret: [u8; 32],
    /// Stateless resets sent for short-header datagrams naming no
    /// connection (heartbeat `rst=`).
    resets_sent: u32,
    /// Server: the vault handles of the two ticket-sealing key
    /// generations, by parity; -1 when the vault refused (no tickets
    /// are issued then, and every handshake is a full one).
    ticket_key: [i32; 2],
    /// Parity of the generation sealing new tickets.
    ticket_parity: u8,
    ticket_vault_warned: bool,
    /// The ticket keys are still to be asked for: at the first step, and
    /// again while the vault answers `RETRY` (its durable store not
    /// readable yet).
    ticket_keys_pending: bool,
    /// When the pending ticket keys are next asked for.
    ticket_keys_due_ms: u64,
    /// Seconds between key rotations; 0 = never.
    ticket_rotate_s: u32,
    ticket_rotated_ms: u64,
    /// Accepted tickets held against replay for their acceptance window.
    ticket_seen: [TicketClaim; TICKET_SEEN],
    /// The scope the store above defends, mixed into every ticket's AAD.
    /// Drawn on first use rather than at construction, since the entropy
    /// source need not have answered by then; all-zero means undrawn.
    replay_scope: [u8; 16],
    /// Client-side ticket cache (per-peer).
    client_tickets: [ClientTicketEntry; MAX_TICKETS],
    /// Set after the client kicks off a 0-RTT resumption attempt so
    /// the loop doesn't restart it every step.
    /// Client-side cert chain validation toggle (RFC 5280 + RFC 6125).
    /// 0 = parse the peer cert for its public key only; 1 = also
    /// validate against the anchor table and require the leaf to hold the
    /// expected identity: `verify_hostname` when set, else the
    /// `authority`'s name as a dNSName or its address as an iPAddress.
    verify_peer: u8,
    /// The client's peer-authentication profile (`PROFILE_*`): `ca_dns`
    /// verifies the server's chain to `trust` and its name to the
    /// authority; `insecure_no_verify` encrypts to the peer without
    /// authenticating it, and says so at construction. A client with
    /// neither does not construct.
    peer_auth: u8,
    /// Trust anchors, DER, in configured order: the deployment's `trust`
    /// bundle first, then any the operator appended at launch. For a
    /// self-signed deployment an anchor is the leaf; for a CA-issued chain
    /// it is the authority. A handshake selects one when its chain is
    /// walked and reads no other after. The table is read only where a
    /// client validates a server's chain; this module never validates a
    /// peer's client certificate, and confining the operator's anchors to
    /// client-mode instances is done where the config blob is sealed.
    anchors: [[u8; MAX_CERT_LEN]; MAX_ANCHORS],
    anchor_lens: [u16; MAX_ANCHORS],
    anchor_count: u8,
    /// How many of `anchors`, counted from the tail, the operator
    /// appended (`fluxor run --ca`).
    anchor_operator: u8,
    /// A configured anchor was refused — it did not parse, was over-long,
    /// or was the ninth — and the instance declines to construct.
    anchor_refused: bool,
    /// `cert_file`, `key_file` and `trust` named by path: read at runtime,
    /// and until read the instance neither accepts nor dials (cred_file.rs).
    creds: CredSet,
    cred_stage_cert: [u8; CRED_STAGE_CERT],
    cred_stage_key: [u8; CRED_STAGE_KEY],
    cred_stage_trust: [u8; CRED_STAGE_TRUST],
    /// Bumped each time anchors read from `trust` are replaced; a deferred
    /// chain walk records it (`selected_anchor`).
    trust_epoch: u32,
    /// Initials dropped because the credential files were not read yet.
    creds_early: u32,
    /// The override for the peer's expected name: when set it is the SNI
    /// the ClientHello carries and the dNSName the leaf must hold (with
    /// leftmost-wildcard support per RFC 6125 §6.4.3, or Subject CN as
    /// fallback, §6.4.4) regardless of the `authority` — a proxy, or a
    /// pinned host reached by address. Unset, the `authority` supplies
    /// the identity.
    verify_hostname: [u8; MAX_PEER_NAME],
    verify_hostname_len: usize,
    /// A `verify_hostname` longer than the field holds was dropped and the
    /// instance declines to construct: a truncated name authenticates a
    /// different host.
    verify_hostname_refused: bool,
    /// Optional telemetry output (out[2]) to the `observe` collector; -1 when
    /// unwired, so module-scope metrics are zero-cost when disabled.
    /// Cumulative application-stream byte counters + last-emit wallclock
    /// (cadence gated on `dev_millis` — quic has no per-step counter).
    tlm: TlmCounters,
    tlm_last_ms: u64,
    /// [`beat_mark`] when the last state beat was written: the next beat is
    /// due only once it moves.
    beat_mark: u32,
    /// Head-sampling rate (per-mille) for `quic.connection` spans, decided
    /// per accepted connection from its minted trace id.
    sample_permille: u16,
    /// Configured ALPN list (RFC 7301), comma-separated raw bytes as supplied
    /// by the `alpn` config param — e.g. `mqtt,h3`. The server offers the
    /// FIRST configured entry that the client also offered (server-preference
    /// order). Empty = no ALPN configured, which selects the transparent
    /// byte-stream surface instead of the framed mux one.
    ///
    /// The tokens are opaque to this module. It matches them against the
    /// peer's offer as byte strings and reports the winner to the
    /// application; it never tests one for a particular value.
    alpn_cfg: [u8; MAX_ALPN_CFG],
    alpn_cfg_len: usize,
    /// The `alpn` list is unusable (past `MAX_ALPN_CFG`, an empty name, a
    /// name past `ALPN_NAME_MAX` or not printable ASCII): construction
    /// refuses rather than offering a clipped list nobody configured.
    alpn_refused: bool,
    /// Key-agreement ladder chunking, in ladder bits per step.
    ///
    /// The ECDH key agreement is a resumable ladder. This caps how much of
    /// it a single `module_step` performs, so a handshake cannot
    /// monopolise a scheduler tick. A CertificateVerify signature, P-256
    /// or P-384, is metered by the target's step budget instead
    /// (`sign_meter`).
    ///
    /// 256 (the default) means run to completion in one step, which is
    /// right on a host where a millisecond step costs nothing. On a
    /// bare-metal target with a short tick it is NOT: the pi5 graphs run
    /// `tick_us = 50`, a run-to-completion ladder takes ~2 ms, and the
    /// scheduler's step guard terminates the module with `rc=-110` — the
    /// transport simply disappears, which presents as a board that
    /// completes DHCP and then never answers.
    ///
    /// 32 splits each ladder into 8 chunks. Mirrors `tls`'s
    /// `ecdh_bits_per_step`, which exists for exactly this reason and
    /// which this module went without.
    ecdh_bits_per_step: u16,
    /// The core's clock at construction (`dev_sys_clock_hz`; 0 unknown):
    /// what a metered signature's per-step budget is derived at.
    sys_hz: u32,
    /// Rows of an RSA product one step may spend on a deferred signature;
    /// 0 means whole. See the tls module's key of the same name.
    rsa_rows_per_step: u16,
    /// The one RSA verify job this instance owns, shared by every
    /// connection; `rsa_owner` is the connection holding it, or -1.
    rsa_verify: RsaVerifyJob,
    rsa_owner: i32,
    /// What is left of this step's crypto budget (`crypto_meter`), set as
    /// the step begins: every metered computation the step runs (an
    /// agreement, a verification, a CertificateVerify signature) spends
    /// from it in turn, and a vault call that may take the provider's share
    /// is made only while it is untouched (`claim_step_share`).
    step_meter: Meter,
    /// Connection-migration policy (RFC 9000 §9). 0 (default) = migration
    /// enabled: we do NOT advertise `disable_active_migration`, and we
    /// validate + switch to a new client 4-tuple via PATH_CHALLENGE /
    /// PATH_RESPONSE. 1 = advertise `disable_active_migration` and ignore
    /// path changes (the pre-migration behaviour).
    disable_migration: u8,
}

fluxor_rt::define_params! {
    QuicState;

    1, port, u16, 4443
        => |s, d, len| { s.port = p_u16(d, len, 0, 4443); };

    2, mode, u8, 1
        => |s, d, len| { s.mode = p_u8(d, len, 0, 1); };

    5, require_retry, u8, 0
        => |s, d, len| { s.require_retry = p_u8(d, len, 0, 0); };

    6, enable_0rtt, u8, 0
        => |s, d, len| { s.enable_0rtt = p_u8(d, len, 0, 0); };

    // Tags 7, 8, 10 and 13 are RETIRED and must not be reused: a graph still
    // naming a retired param gets a clean "unknown param" from the composer,
    // where a reused tag would silently bind it to an unrelated value.
    9, verify_peer, u8, 0
        => |s, d, len| { s.verify_peer = p_u8(d, len, 0, 0); };
    29, peer_auth, u8, 0, enum { none=0, ca_dns=2, insecure_no_verify=255 }
        => |s, d, len| { s.peer_auth = p_u8(d, len, 0, 0); };

    // Head-sampling rate (per-mille, 0..=1000) for the connection spans.
    11, trace_sample_permille, u16, 50
        => |s, d, len| { s.sample_permille = p_u16(d, len, 0, 50); };

    12, disable_migration, u8, 0
        => |s, d, len| { s.disable_migration = p_u8(d, len, 0, 0); };

    // Seconds between rotations of the ticket-sealing key. Each rotation
    // is a new key generation; the previous stays openable until its
    // tickets age out. 0 = never rotate.
    16, ticket_rotate_s, u32, 3600
        => |s, d, len| { s.ticket_rotate_s = p_u32(d, len, 0, 3600); };

    // Ladder bits per step for the two P-256 scalar multiplications in the
    // handshake. Clamped to [1, 256]: 0 would stall the ladder forever, and
    // above 256 is a whole ladder anyway.
    18, rsa_rows_per_step, u16, 16
        => |s, d, len| { s.rsa_rows_per_step = p_u16(d, len, 0, 16); };

    // Trust anchors: an absolute path to one certificate or a bundle of up
    // to MAX_ANCHORS (concatenated DER, or PEM) read at runtime through
    // the `fs` contract (cred_file.rs), or the build-time `${file:<path>}`,
    // which the builder embeds as extended tag 12 and never packs here.
    // Declared in the schema, where `[[requires_when]]` can bind to it.
    19, trust, str, 0
        => |s, d, len| { s.creds.files[CRED_TRUST].set_path(core::slice::from_raw_parts(d, len)); };

    // The certificate chain this instance presents (leaf first, at most
    // MAX_CERT_LEN bytes) and its P-256 / P-384 private key: absolute
    // paths read at runtime, PEM or DER. Until both are read a server
    // accepts no connection and a client does not dial. The build-time
    // `${file:<path>}` is embedded as extended tags 10 / 11 instead.
    3, cert_file, str, 0
        => |s, d, len| { s.creds.files[CRED_CERT].set_path(core::slice::from_raw_parts(d, len)); };

    4, key_file, str, 0
        => |s, d, len| { s.creds.files[CRED_KEY].set_path(core::slice::from_raw_parts(d, len)); };

    15, ecdh_bits_per_step, u16, 256
        => |s, d, len| {
            let v = p_u16(d, len, 0, 256);
            s.ecdh_bits_per_step = if v == 0 { 1 } else if v > 256 { 256 } else { v };
        };

    // Operational key-rotation knob (RFC 9001 §6) and the key-update test
    // hook. 0 (default) = initiate only at the AEAD confidentiality limit
    // (§6.6); N>0 = after N 1-RTT packets sent in the current phase,
    // initiate a key update — provided the handshake
    // is confirmed and any prior update has been acknowledged. Reservations
    // are not reset on key update.
    17, key_update_pkts, u32, 0
        => |s, d, len| { s.key_update_pkts = p_u32(d, len, 0, 0); };

    // Client mode: the peer as `host[:port]` — a DNS name the datagram
    // provider resolves, or a dotted-quad literal; the port defaults to
    // 4443. The only address-bearing client parameter: it is where the
    // datagrams go, the name the ClientHello carries, the identity the
    // peer's certificate must hold, and the key a session ticket resumes
    // under. Unset means `127.0.0.1:4443`.
    20, authority, str, 0
        => |s, d, len| { parse_authority(s, d, len); };
    // Server mode: routable connection IDs (`cores/cid_route.rs`). With a
    // 32-hex route key every connection ID this server issues is a 19-byte
    // ID sealing `cid_route` (12 hex, the deployment's routing token) under
    // it, rotation `cid_route_rot`, so any ingress holding the key maps a
    // packet to its anchor generation without a lookup. Unset: random
    // 8-byte IDs.
    21, cid_route_key, str, 0
        => |s, d, len| {
            if parse_hex_into(core::slice::from_raw_parts(d, len), &mut s.cid_route_key) {
                s.cid_route_on = true;
            }
        };
    22, cid_route, str, 0
        => |s, d, len| {
            let _ = parse_hex_into(core::slice::from_raw_parts(d, len), &mut s.cid_route_token);
        };
    23, cid_route_rot, u8, 0
        => |s, d, len| { s.cid_route_rot = p_u8(d, len, 0, 0) & 3; };
    // Client mode: once the connection to the authority is gone (closed by
    // either end, lost to silence, or never established), dial it again
    // after this many milliseconds. 0 (the default) dials once.
    24, redial_ms, u32, 0
        => |s, d, len| { s.redial_ms = p_u32(d, len, 0, 0); };
    // The idle timeout advertised (`max_idle_timeout`, RFC 9000 §10.1); a
    // connection keeps the smaller of it and the peer's, raised to at least
    // three times its current PTO, and one that hears nothing that long
    // ends silently. 0 advertises none (the peer's, if any, applies). A link with an application keepalive can ask for a
    // short one, so a connection whose peer is gone ends in seconds and a
    // client with `redial_ms` dials a fresh one.
    25, idle_timeout_ms, u32, 30000
        => |s, d, len| { s.idle_timeout_ms = p_u32(d, len, 0, 30000); };

    // Datagrams read from `net_in` per step. 0 (the default) is
    // `RX_BUDGET_DEFAULT`.
    28, rx_budget, u8, 0
        => |s, d, len| {
            let v = p_u8(d, len, 0, 0);
            s.rx_budget = if v == 0 { RX_BUDGET_DEFAULT } else { v };
        };

    // The override for the peer's expected name: the SNI and the dNSName
    // the leaf must hold, whatever the `authority`. Held whole or refused:
    // a truncated name authenticates a different host. A schema string, so
    // a workload binds it from its environment (`{env: NAME}`).
    26, verify_hostname, str, 0, max MAX_PEER_NAME
        => |s, d, len| {
            if len <= s.verify_hostname.len() {
                core::ptr::copy_nonoverlapping(d, s.verify_hostname.as_mut_ptr(), len);
                s.verify_hostname_len = len;
            } else {
                s.verify_hostname_refused = true;
            }
        };

    // ALPN (RFC 7301): comma-separated tokens, e.g. `mqtt,h3`, in server
    // preference order. Set, the framed mux surface; unset, the transparent
    // byte stream. Kept whole or refused at construction.
    27, alpn, str, 0
        => |s, d, len| {
            let list = core::slice::from_raw_parts(d, len);
            if alpn_cfg_ok(list) {
                core::ptr::copy_nonoverlapping(d, s.alpn_cfg.as_mut_ptr(), len);
                s.alpn_cfg_len = len;
            } else if len > 0 {
                s.alpn_refused = true;
            }
        };
}

/// Longest protocol name one `alpn` entry may hold.
const ALPN_NAME_MAX: usize = 24;

/// Is `list` a usable `alpn` value: comma-separated names of 1..=
/// `ALPN_NAME_MAX` printable ASCII bytes, `MAX_ALPN_CFG` bytes in all? The
/// builder's rule, held here too for a value bound from the environment.
fn alpn_cfg_ok(list: &[u8]) -> bool {
    if list.is_empty() || list.len() > MAX_ALPN_CFG {
        return false;
    }
    list.split(|&b| b == b',').all(|n| {
        !n.is_empty() && n.len() <= ALPN_NAME_MAX && n.iter().all(|&c| (0x21..0x7F).contains(&c))
    })
}

/// Exactly `out.len()` bytes of hex (a NUL ends the text).
fn parse_hex_into(t: &[u8], out: &mut [u8]) -> bool {
    let t = t.split(|&b| b == 0).next().unwrap_or(&[]);
    hex::decode_into(t, out).is_some()
}

/// Read and drop `n` bytes of `ch`.
unsafe fn dg_skip(sys: &SyscallTable, ch: i32, mut n: usize) {
    let mut b = [0u8; 64];
    while n > 0 {
        let r = (sys.channel_read)(ch, b.as_mut_ptr(), n.min(64));
        if r <= 0 {
            return;
        }
        n -= r as usize;
    }
}

/// Mint one of this server's connection IDs into `cid`: a routable one
/// under `cid_route_key`, else random. Its length, or 0 with no entropy.
unsafe fn mint_server_cid(s: &mut QuicState, cid: &mut [u8; MAX_CID_LEN]) -> u8 {
    let sys = &*s.syscalls;
    if s.cid_route_on {
        let mut nonce = [0u8; 4];
        if !csprng_fill_nonzero(sys, nonce.as_mut_ptr(), 4) {
            return 0;
        }
        let id = cid_route_mint(
            &s.cid_route_key,
            s.cid_route_rot,
            &nonce,
            &s.cid_route_token,
        );
        cid[..CID_ROUTE_LEN].copy_from_slice(&id);
        return CID_ROUTE_LEN as u8;
    }
    if !csprng_fill_nonzero(sys, cid.as_mut_ptr(), 8) {
        return 0;
    }
    8
}

/// Longest `authority` accepted: a host of up to [`MAX_PEER_NAME`] bytes
/// plus `:65535`.
const MAX_AUTHORITY: usize = MAX_PEER_NAME + 6;
/// Longest DNS name a peer may be dialled by. The datagram surface carries
/// up to 253 bytes; the module keeps one name per instance and sizes it
/// for the state budget rather than the wire.
const MAX_PEER_NAME: usize = 64;
/// The port `authority` takes when it names none.
const DEFAULT_PEER_PORT: u16 = 4443;

const AUTHORITY_OK: u8 = 0;
const AUTHORITY_UNPARSABLE: u8 = 1;
const AUTHORITY_V6: u8 = 2;
const AUTHORITY_NAME_TOO_LONG: u8 = 3;

/// The target an instance dials when its `authority` names none:
/// `127.0.0.1:4443`.
fn default_authority(s: &mut QuicState) {
    let dflt = b"127.0.0.1:4443";
    s.authority[..dflt.len()].copy_from_slice(dflt);
    s.authority_len = dflt.len() as u8;
    s.peer_name_len = 0;
    s.peer_v4 = [127, 0, 0, 1];
    s.peer_port = DEFAULT_PEER_PORT;
    s.authority_refused = AUTHORITY_OK;
}

/// Take the `authority` parameter: parse `host[:port]`, and keep the
/// target by kind. An empty value, like an absent one, is the default
/// ([`default_authority`]). A value that does not parse, names a v6
/// literal, or carries a name longer than the instance holds is recorded
/// for `module_new` to refuse.
///
/// # Safety
/// `d` is valid for `len` reads.
unsafe fn parse_authority(s: &mut QuicState, d: *const u8, len: usize) {
    if len == 0 || d.is_null() {
        default_authority(s);
        return;
    }
    s.authority_len = 0;
    s.peer_name_len = 0;
    s.peer_v4 = [0; 4];
    s.peer_port = DEFAULT_PEER_PORT;
    s.authority_refused = AUTHORITY_OK;
    if len > MAX_AUTHORITY {
        s.authority_refused = AUTHORITY_NAME_TOO_LONG;
        return;
    }
    let text = core::slice::from_raw_parts(d, len);
    let (target, port) = match Target::parse(text) {
        Some(t) => t,
        None => {
            s.authority_refused = AUTHORITY_UNPARSABLE;
            return;
        }
    };
    match target {
        Target::V4(a) => s.peer_v4 = a,
        Target::V6(_) => {
            s.authority_refused = AUTHORITY_V6;
            return;
        }
        Target::Name(name) => {
            if name.len() > MAX_PEER_NAME {
                s.authority_refused = AUTHORITY_NAME_TOO_LONG;
                return;
            }
            s.peer_name[..name.len()].copy_from_slice(name);
            s.peer_name_len = name.len() as u8;
        }
    }
    s.peer_port = port.unwrap_or(DEFAULT_PEER_PORT);
    s.authority[..len].copy_from_slice(text);
    s.authority_len = len as u8;
}

/// The `authority` as configured, the ticket cache's key.
fn authority_of(s: &QuicState) -> &[u8] {
    &s.authority[..s.authority_len as usize]
}

fluxor_rt::module_facts! {
    state: QuicState,
    arena: 65536,
    records: [
        in 0 NET_IN_ACCEPTS_RECORD = NET_FRAME_HDR + abi::contracts::net::datagram::V6_ADDR_PREFIX + QUIC_DGRAM_MAX,
        out 0 NET_OUT_MAX_RECORD = 1600,
    ],
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes, `syscalls` the kernel's syscall table, and `params`
/// the config TLV blob of `params_len` bytes (may be null when it is empty).
#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
pub unsafe extern "C" fn module_new(
    _in_chan: i32,
    _out_chan: i32,
    _ctrl_chan: i32,
    params: *const u8,
    params_len: usize,
    state: *mut u8,
    _state_size: usize,
    syscalls: *const SyscallTable,
) -> i32 {
    let s = &mut *(state as *mut QuicState);
    s.syscalls = syscalls;
    s.cert_len = 0;
    s.key_len = 0;
    s.endpoint = DatagramEndpoint::new();
    s.port = 4443;
    s.mode = 1;
    s.client_started = false;
    s.redial_ms = 0;
    s.redial_at = 0;
    s.idle_timeout_ms = 30_000;
    s.require_retry = 0;
    s.enable_0rtt = 0;
    s.ecdh_bits_per_step = 256;
    s.rsa_rows_per_step = 16;
    s.rsa_owner = -1;
    s.step_meter = Meter::instructions(0);
    s.key_update_pkts = 0;
    s.verify_peer = 0;
    s.peer_auth = PROFILE_NONE;
    s.anchor_count = 0;
    s.anchor_operator = 0;
    s.anchor_refused = false;
    CredSet::init(&mut s.creds);
    s.trust_epoch = 0;
    s.creds_early = 0;
    s.verify_hostname_len = 0;
    s.verify_hostname_refused = false;
    s.ticket_key = [-1, -1];
    s.ticket_parity = 0;
    s.ticket_vault_warned = false;
    s.ticket_keys_pending = false;
    s.ticket_keys_due_ms = 0;
    s.ticket_rotate_s = 3600;
    s.ticket_rotated_ms = 0;
    s.ticket_seen = [TicketClaim::EMPTY; TICKET_SEEN];
    s.replay_scope = [0u8; 16];
    s.alpn_cfg_len = 0;
    s.alpn_refused = false;
    let mut t = 0;
    while t < MAX_TICKETS {
        s.client_tickets[t] = ClientTicketEntry {
            used: false,
            peer: [0; MAX_AUTHORITY],
            peer_len: 0,
            ticket: [0; MAX_TICKET_LEN],
            ticket_len: 0,
            rms: [0; 48],
            rms_len: 0,
            suite_id: 0,
            issue_ms: 0,
            ticket_age_add: 0,
            lifetime_s: 0,
            peer_facts: PeerFacts::NONE,
        };
        t += 1;
    }

    let sys = &*s.syscalls;
    s.sys_hz = dev_sys_clock_hz(sys);
    s.net_in = dev_channel_port(sys, 0, 0);
    s.app_in = dev_channel_port(sys, 0, 1);
    s.app_cmd_held = false;
    s.app_cmd_held_len = 0;
    s.app_refusal = None;
    s.rx_budget = RX_BUDGET_DEFAULT;
    s.rx_overrun = 0;
    s.resets_sent = 0;
    s.net_out = dev_channel_port(sys, 1, 0);
    s.app_out = dev_channel_port(sys, 1, 1);
    // in[2] / out[2] = continuity control (-1 when unwired). Optional
    // module-scope telemetry is auto-appended after these, at out[3].
    s.cont_in = dev_channel_port(sys, 0, 2);
    s.cont_out = dev_channel_port(sys, 1, 2);
    continuity_init(s);
    s.cont_vault_key = -1;
    s.tlm = TlmCounters::new();
    s.tlm_last_ms = 0;
    s.beat_mark = 0;
    s.refused_conns = 0;
    s.stray_dgrams = 0;
    s.dgrams_unsent = 0;
    s.dgrams_unread = 0;
    s.dgrams_left = MAX_STEP_DATAGRAMS;
    s.dgrams_room = 0;
    s.rng_cid_fail = 0;
    s.reservation_exhausted_stall = 0;
    s.cont_hold_dropped = 0;
    s.cont_quiesce_dropped = 0;

    let mut i = 0;
    while i < MAX_CONNS {
        s.conns[i] = QuicConnection::new();
        i += 1;
    }

    // An instance whose params name no authority dials the default.
    default_authority(s);
    set_defaults(s);
    if params_len >= 4 {
        let p = core::slice::from_raw_parts(params, params_len);
        if p[0] == 0xFE && p[1] == 0x01 {
            parse_tlv(s, params, params_len);
        }
    }
    parse_extended_params(s, params, params_len);
    if let Some(msg) = quic_creds_admit(s) {
        dev_log(sys, 1, msg.as_ptr(), msg.len());
        return abi::answer::FAILED;
    }
    // An anchor the module could not take refuses the instance: it was
    // given a trust set, and it either holds all of it or does not run.
    if s.anchor_refused {
        let msg = b"[quic] refusing to construct: a trust anchor does not parse, exceeds MAX_CERT_LEN, or the bundle exceeds MAX_ANCHORS";
        dev_log(sys, 1, msg.as_ptr(), msg.len());
        return abi::answer::FAILED;
    }
    if !anchors_admissible(s) {
        let msg = b"[quic] refusing to construct: a trust anchor is not a CA (cA, keyCertSign, no critical extension outside the profile, a well-formed lifetime)";
        dev_log(sys, 1, msg.as_ptr(), msg.len());
        return abi::answer::FAILED;
    }
    if s.verify_hostname_refused {
        let msg = b"[quic] refusing to construct: `verify_hostname` exceeds 64 bytes; a truncated name authenticates a different host";
        dev_log(sys, 1, msg.as_ptr(), msg.len());
        return abi::answer::FAILED;
    }
    if s.alpn_refused {
        let msg = b"[quic] refusing to construct: `alpn` must be comma-separated names of 1..=24 printable bytes, 64 bytes in all";
        dev_log(sys, 1, msg.as_ptr(), msg.len());
        return abi::answer::FAILED;
    }
    // An authority the module cannot dial refuses the instance: the
    // graph named a peer, and it either reaches that peer or does not run.
    if s.authority_refused != AUTHORITY_OK {
        // One log call per arm: a `match` yielding the literals would be
        // a table of pointers, which a module's image cannot carry.
        if s.authority_refused == AUTHORITY_V6 {
            let msg = b"[quic] refusing to construct: `authority` is a v6 literal; this module's datagram surface is v4-only, name the peer or give its v4 address";
            dev_log(sys, 1, msg.as_ptr(), msg.len());
        } else if s.authority_refused == AUTHORITY_NAME_TOO_LONG {
            let msg = b"[quic] refusing to construct: `authority` host exceeds 64 bytes";
            dev_log(sys, 1, msg.as_ptr(), msg.len());
        } else {
            let msg = b"[quic] refusing to construct: `authority` is not host[:port] (a DNS name or dotted quad, optional :port)";
            dev_log(sys, 1, msg.as_ptr(), msg.len());
        }
        return abi::answer::FAILED;
    }
    // This transport carries no early data: a resumed handshake completes
    // in one round trip and 0-RTT packets are refused, so a graph asking
    // for 0-RTT is asking for something that would not happen.
    if s.enable_0rtt != 0 {
        let msg = b"[quic] refusing to construct: enable_0rtt names early data this transport does not carry; session tickets resume a dial in one round trip without it";
        dev_log(sys, 1, msg.as_ptr(), msg.len());
        return abi::answer::FAILED;
    }
    // A client authenticates the server it dials, or states in its graph
    // that it does not: `verify_peer` alone is the `ca_dns` profile, and
    // either needs trust to verify against.
    if s.mode == 0 {
        if s.verify_peer != 0 && s.peer_auth == PROFILE_NONE {
            s.peer_auth = PROFILE_CA_DNS;
        }
        match s.peer_auth {
            PROFILE_CA_DNS => {
                s.verify_peer = 1;
                if s.anchor_count == 0 && !s.creds.files[CRED_TRUST].configured() {
                    let msg = b"[quic] refusing to construct: peer_auth ca_dns names no trust anchors (set trust)";
                    dev_log(sys, 1, msg.as_ptr(), msg.len());
                    return abi::answer::FAILED;
                }
            }
            PROFILE_INSECURE_NO_VERIFY => {
                s.verify_peer = 0;
                let msg = b"[quic] peer auth DISABLED - insecure_no_verify profile: the peer is encrypted to, not authenticated";
                dev_log(sys, 1, msg.as_ptr(), msg.len());
            }
            _ => {
                let msg = b"[quic] refusing to construct: no peer-authentication profile (set peer_auth: ca_dns with trust, or peer_auth: insecure_no_verify)";
                dev_log(sys, 1, msg.as_ptr(), msg.len());
                return abi::answer::FAILED;
            }
        }
    }

    // A server authenticates its clients, or does not: `verify_peer` 1
    // asks every client for a certificate and refuses one without, 2 asks
    // and admits a client answering with none (anonymous, reported as
    // such); either verifies a presented chain to `trust`.
    if s.mode != 0 {
        if s.verify_peer > VERIFY_PEER_OPTIONAL {
            let msg = b"[quic] refusing to construct: verify_peer is 0 (no client certificate), 1 (required) or 2 (optional)";
            dev_log(sys, 1, msg.as_ptr(), msg.len());
            return abi::answer::FAILED;
        }
        if s.verify_peer != 0 && s.anchor_count == 0 && !s.creds.files[CRED_TRUST].configured() {
            let msg = b"[quic] refusing to construct: verify_peer names no trust anchors to verify a client chain against (set trust)";
            dev_log(sys, 1, msg.as_ptr(), msg.len());
            return abi::answer::FAILED;
        }
    }

    // Initialise the per-server retry secret and the stateless reset
    // secret from the CSPRNG.
    if dev_csprng_fill(sys, s.retry_secret.as_mut_ptr(), 32) < 0
        || dev_csprng_fill(sys, s.reset_secret.as_mut_ptr(), 32) < 0
    {
        return abi::answer::FAILED;
    }
    // The ticket-sealing keys live in the vault; without them no ticket
    // is issued and every handshake is a full one. They are asked for from
    // the first step: the vault is a provider of the graph, reachable once
    // the graph is instantiated, not while this module is constructed.
    s.ticket_keys_pending = s.mode == 1;

    // Pre-compute ECDH keys for each connection slot.
    let mut i = 0;
    while i < MAX_CONNS {
        let mut random = [0u8; 32];
        if dev_csprng_fill(sys, random.as_mut_ptr(), 32) < 0 {
            return abi::answer::FAILED;
        }
        let (priv_key, pub_key) = ecdh_keygen(&random);
        s.eph_private[i] = priv_key;
        s.eph_public[i] = pub_key;
        s.eph_used[i] = false;
        let mut j = 0;
        while j < 32 {
            core::ptr::write_volatile(&mut random[j], 0);
            j += 1;
        }
        i += 1;
    }

    if rfc9001_a1_self_check() {
        dev_log(
            sys,
            3,
            b"[quic] RFC 9001 A.1 keys OK".as_ptr(),
            b"[quic] RFC 9001 A.1 keys OK".len(),
        );
    } else {
        dev_log(
            sys,
            2,
            b"[quic] RFC 9001 A.1 keys MISMATCH".as_ptr(),
            b"[quic] RFC 9001 A.1 keys MISMATCH".len(),
        );
    }
    0
}

// ---------------------------------------------------------------------
// Retry token (RFC 9000 §8.1) — server-only.
//
// Format:
//   expiry_ms_le[8] || peer_ip[4] || peer_port_le[2] || odcid_len[1]
//                  || odcid[N (0..20)] || hmac_sha256(retry_secret, all_above)[..16]
// Total: 8 + 16 + 2 + 1 + N + 16 ≤ 63 bytes for N ≤ 20 (the address in
// its sixteen-byte form, IPv4-mapped for IPv4).
// ---------------------------------------------------------------------

const RETRY_TOKEN_LIFETIME_MS: u64 = 5_000;

unsafe fn build_retry_token(
    s: &QuicState,
    peer_ip: &[u8; 16],
    peer_port: u16,
    odcid: &[u8],
    out: &mut [u8],
) -> usize {
    if odcid.len() > MAX_CID_LEN || out.len() < 8 + 16 + 2 + 1 + odcid.len() + 16 {
        return 0;
    }
    let now = dev_millis(&*s.syscalls);
    let expiry = now.wrapping_add(RETRY_TOKEN_LIFETIME_MS);
    let mut p = 0;
    let exp_bytes = expiry.to_le_bytes();
    out[p..p + 8].copy_from_slice(&exp_bytes);
    p += 8;
    out[p..p + 16].copy_from_slice(peer_ip);
    p += 16;
    out[p..p + 2].copy_from_slice(&peer_port.to_le_bytes());
    p += 2;
    out[p] = odcid.len() as u8;
    p += 1;
    if !odcid.is_empty() {
        out[p..p + odcid.len()].copy_from_slice(odcid);
        p += odcid.len();
    }
    let mut tag = [0u8; 32];
    hmac(HashAlg::Sha256, &s.retry_secret, &out[..p], &mut tag);
    out[p..p + 16].copy_from_slice(&tag[..16]);
    p + 16
}

/// Validate a retry token. Returns the embedded ODCID slice (length
/// stored in `*odcid_len`) on success, or None on integrity / expiry
/// / source-mismatch failure.
unsafe fn validate_retry_token(
    s: &QuicState,
    token: &[u8],
    peer_ip: &[u8; 16],
    peer_port: u16,
    odcid_out: &mut [u8; MAX_CID_LEN],
) -> Option<usize> {
    if token.len() < 8 + 16 + 2 + 1 + 16 {
        return None;
    }
    let odcid_len_off = 8 + 16 + 2;
    let odcid_len = token[odcid_len_off] as usize;
    if odcid_len > MAX_CID_LEN {
        return None;
    }
    let body_len = 8 + 16 + 2 + 1 + odcid_len;
    if token.len() < body_len + 16 {
        return None;
    }
    // Recompute HMAC.
    let mut tag = [0u8; 32];
    hmac(
        HashAlg::Sha256,
        &s.retry_secret,
        &token[..body_len],
        &mut tag,
    );
    let mut diff = 0u8;
    let mut i = 0;
    while i < 16 {
        diff |= tag[i] ^ token[body_len + i];
        i += 1;
    }
    if diff != 0 {
        return None;
    }
    // Check expiry.
    let mut expiry_bytes = [0u8; 8];
    expiry_bytes.copy_from_slice(&token[..8]);
    let expiry = u64::from_le_bytes(expiry_bytes);
    let now = dev_millis(&*s.syscalls);
    if now > expiry {
        return None;
    }
    // Check peer match.
    if &token[8..24] != peer_ip {
        return None;
    }
    let port_bytes: [u8; 2] = [token[24], token[25]];
    let token_port = u16::from_le_bytes(port_bytes);
    if token_port != peer_port {
        return None;
    }
    // Extract ODCID.
    let odcid_off = odcid_len_off + 1;
    if odcid_len > 0 {
        odcid_out[..odcid_len].copy_from_slice(&token[odcid_off..odcid_off + odcid_len]);
    }
    Some(odcid_len)
}

/// Append every certificate in `bundle` — concatenated DER — to the anchor
/// table. An entry that is not a DER SEQUENCE, does not parse, exceeds
/// `MAX_CERT_LEN`, or would be the ninth marks the table refused, and
/// `module_new` then declines to construct. This module's per-anchor
/// ceiling is the tighter one: a certificate between it and the build
/// tool's is embedded and then refused here, at construction.
fn push_anchor_bundle(s: &mut QuicState, bundle: &[u8], operator: bool) {
    let mut pos = 0;
    while pos < bundle.len() {
        let Some((_, _, total)) = der_tlv(bundle, pos) else {
            s.anchor_refused = true;
            return;
        };
        let i = s.anchor_count as usize;
        let der = &bundle[pos..pos + total];
        if bundle[pos] != 0x30
            || i >= MAX_ANCHORS
            || total > MAX_CERT_LEN
            || parse_certificate(der).is_none()
        {
            s.anchor_refused = true;
            return;
        }
        s.anchors[i][..total].copy_from_slice(der);
        s.anchor_lens[i] = total as u16;
        s.anchor_count += 1;
        if operator {
            s.anchor_operator += 1;
        }
        pos += total;
    }
}

// ── Credentials named by path (../tls/cred_file.rs) ──────────────────────

/// Construction-time admission of credentials named by path. `None` when
/// admitted: each credential has one source, a path read at runtime or a
/// blob the builder embedded.
fn quic_creds_admit(s: &QuicState) -> Option<&'static [u8]> {
    if s.creds.bad_path() {
        return Some(b"[quic] refusing to construct: cert_file / key_file / trust must be an absolute path of at most 255 bytes");
    }
    if s.creds.files[CRED_CERT].configured() && s.cert_len > 0 {
        return Some(b"[quic] refusing to construct: cert_file names a file read at runtime and an embedded certificate");
    }
    if s.creds.files[CRED_KEY].configured() && s.key_len > 0 {
        return Some(b"[quic] refusing to construct: key_file names a file read at runtime and an embedded key");
    }
    if s.creds.files[CRED_TRUST].configured() && s.anchor_count > s.anchor_operator {
        return Some(b"[quic] refusing to construct: trust names a file read at runtime and embedded anchors");
    }
    None
}

/// Count, and say on the 1st, 2nd, 4th, 8th…, an Initial dropped because
/// the credential files were not read yet.
unsafe fn quic_creds_refuse_early(s: &mut QuicState) {
    s.creds_early = s.creds_early.wrapping_add(1);
    if s.creds_early & (s.creds_early - 1) == 0 {
        let sys = &*s.syscalls;
        let msg = b"[quic] credentials not yet read from their files: Initial dropped";
        dev_log(sys, 2, msg.as_ptr(), msg.len());
    }
}

/// Where each credential file decodes: staging on `CRED_ROTATE` targets,
/// else the live buffers, read once before anything uses them.
unsafe fn quic_creds_dests(s: &mut QuicState) -> [(*mut u8, usize); CRED_SLOTS] {
    let op = s.anchor_operator as usize;
    if CRED_ROTATE {
        [
            (s.cred_stage_cert.as_mut_ptr(), CRED_STAGE_CERT),
            (s.cred_stage_key.as_mut_ptr(), CRED_STAGE_KEY),
            (s.cred_stage_trust.as_mut_ptr(), CRED_STAGE_TRUST),
        ]
    } else {
        [
            (s.cert.as_mut_ptr(), MAX_CERT_LEN),
            (s.key.as_mut_ptr(), MAX_KEY_LEN),
            (
                (s.anchors.as_mut_ptr() as *mut u8).add(op * MAX_CERT_LEN),
                (MAX_ANCHORS - op.min(MAX_ANCHORS)) * MAX_CERT_LEN,
            ),
        ]
    }
}

/// One step of the credential files.
unsafe fn quic_creds_step(s: &mut QuicState) {
    if !s.creds.configured() {
        return;
    }
    let sys = &*s.syscalls;
    let dest = quic_creds_dests(s);
    if s.creds.step(sys, b"[quic]", &dest) != CS_CANDIDATE {
        return;
    }
    let in_use = s.conns.iter().any(|c| c.phase == ConnPhase::Handshaking);
    if s.creds.ready && in_use && !s.creds.deferred_long_enough(sys) {
        return;
    }
    match quic_creds_install(s, &dest) {
        Ok(()) => s.creds.adopt(sys, b"[quic]"),
        Err((slot, why)) => s.creds.refuse(sys, b"[quic]", slot, why),
    }
}

/// Validate the files just read and install all of them, or none while
/// the credentials in use stay.
unsafe fn quic_creds_install(
    s: &mut QuicState,
    dest: &[(*mut u8, usize); CRED_SLOTS],
) -> Result<(), (usize, &'static [u8])> {
    let cert_on = s.creds.files[CRED_CERT].configured();
    let key_on = s.creds.files[CRED_KEY].configured();
    let trust_on = s.creds.files[CRED_TRUST].configured();
    let cert_len = s.creds.files[CRED_CERT].len;
    let key_len = s.creds.files[CRED_KEY].len;
    let trust_len = s.creds.files[CRED_TRUST].len;
    let op = s.anchor_operator as usize;
    if cert_on {
        let chain = core::slice::from_raw_parts(dest[CRED_CERT].0, cert_len);
        if cert_len > MAX_CERT_LEN || !chain_parses(chain) {
            return Err((
                CRED_CERT,
                b"does not hold a certificate chain this module presents (leaf first, at most 1024 bytes)",
            ));
        }
    }
    if key_on {
        let key = core::slice::from_raw_parts(dest[CRED_KEY].0, key_len);
        let mut scalar = [0u8; 48];
        let ec = if key_len == 0 || key_len > MAX_KEY_LEN {
            0
        } else {
            identity_ec_scalar(key, &mut scalar)
        };
        zeroize(&mut scalar);
        if ec != 32 && ec != 48 {
            return Err((CRED_KEY, b"is not a P-256 or P-384 private key"));
        }
    }
    let mut n_trust = 0;
    if trust_on {
        match count_certificates(
            dest[CRED_TRUST].0,
            trust_len,
            MAX_CERT_LEN,
            MAX_ANCHORS.saturating_sub(op),
            PROFILE_CA_DNS,
        ) {
            Some(n) => n_trust = n,
            None => {
                return Err((
                    CRED_TRUST,
                    b"does not hold trust anchors this module takes (CA certificates of at most 2048 bytes, at most 8 with the operator's)",
                ))
            }
        }
    }
    if cert_on {
        core::ptr::copy(dest[CRED_CERT].0, s.cert.as_mut_ptr(), cert_len);
        s.cert_len = cert_len;
    }
    if key_on {
        core::ptr::copy(dest[CRED_KEY].0, s.key.as_mut_ptr(), key_len);
        s.key_len = key_len;
        if CRED_ROTATE {
            core::ptr::write_bytes(dest[CRED_KEY].0, 0, key_len);
        }
    }
    if trust_on {
        let base = (s.anchors.as_mut_ptr() as *mut u8).add(op * MAX_CERT_LEN);
        let mut written = [0u16; MAX_ANCHORS];
        let _ = split_certificates(
            dest[CRED_TRUST].0,
            trust_len,
            base,
            MAX_CERT_LEN,
            MAX_ANCHORS - op,
            PROFILE_CA_DNS,
            &mut written,
        );
        let mut k = 0;
        while k < n_trust {
            s.anchor_lens[op + k] = written[k];
            k += 1;
        }
        s.anchor_count = (op + n_trust) as u8;
        s.trust_epoch = s.trust_epoch.wrapping_add(1);
    }
    Ok(())
}

/// The configured anchors as the verifier's set, in configured order.
/// Whether every configured anchor may serve as one
/// ([`anchor_admissible`]): judged once, when the instance constructs.
fn anchors_admissible(s: &QuicState) -> bool {
    let mut i = 0;
    while i < s.anchor_count as usize && i < MAX_ANCHORS {
        let der = &s.anchors[i][..s.anchor_lens[i] as usize];
        if anchor_admissible(der, PROFILE_CA_DNS) != CERT_OK {
            return false;
        }
        i += 1;
    }
    true
}

/// Server `verify_peer` value admitting a client that presents no
/// certificate.
const VERIFY_PEER_OPTIONAL: u8 = 2;

/// Fix what connection `idx`'s completed handshake established about its
/// peer (`QuicConnection::peer_facts`). A chain accepted under the role's
/// policy binds the leaf's key: a server verified the client's chain to
/// `trust` for client authentication; a client under `ca_dns` verified the
/// server's chain and name, under `insecure_no_verify` only its possession
/// of the key. A client resuming on a ticket verified nothing anew and keeps
/// the facts the ticket was issued under. No validity window was enforced
/// (the chain walk reads no clock), and the flags say so.
fn note_peer_facts(s: &mut QuicState, idx: usize) {
    let conn = &mut s.conns[idx];
    let pk_len = conn.driver.peer_cert_pubkey_len as usize;
    if pk_len == 0 {
        let resumed_client = conn.psk_selected && !conn.is_server;
        if !resumed_client {
            conn.peer_facts = PeerFacts::NONE;
        }
        return;
    }
    let mut f = PeerFacts::NONE;
    f.result = peer_identity::result::OK;
    f.kind = peer_identity::credential::X509_MTLS;
    f.flags = peer_identity::check::KEY_POSSESSION;
    if conn.is_server {
        f.profile = u16::from(PROFILE_CA_DNS);
        f.flags |= peer_identity::check::CHAIN | peer_identity::check::EKU;
    } else {
        f.profile = u16::from(s.peer_auth);
        if s.peer_auth == PROFILE_CA_DNS {
            f.flags |= peer_identity::check::CHAIN | peer_identity::check::EKU;
        }
    }
    f.fp = sha256(&conn.driver.peer_cert_pubkey[..pk_len]);
    f.fp_len = peer_identity::MAX_FINGERPRINT as u8;
    f.not_before = conn.driver.peer_cert_not_before;
    f.not_after = conn.driver.peer_cert_not_after;
    conn.peer_facts = f;
}

fn anchor_set(s: &QuicState) -> AnchorSet<'_> {
    let mut set = AnchorSet::empty();
    let mut i = 0;
    while i < s.anchor_count as usize && i < MAX_ANCHORS {
        set.push(&s.anchors[i][..s.anchor_lens[i] as usize]);
        i += 1;
    }
    set
}

/// The anchor a walked chain was accepted under, for the stepped links
/// that read their issuer key from it. Empty for an index the table does
/// not hold, and for one replaced since the walk (a rotation of the anchors
/// read from `trust`), which the step then refuses as a signature failure.
fn selected_anchor<'a>(s: &'a QuicState, links: &DeferredLinks) -> &'a [u8] {
    let i = links.anchor as usize;
    if links.generation == s.trust_epoch && i < s.anchor_count as usize && i < MAX_ANCHORS {
        &s.anchors[i][..s.anchor_lens[i] as usize]
    } else {
        &[]
    }
}

unsafe fn parse_extended_params(s: &mut QuicState, params: *const u8, params_len: usize) {
    if params.is_null() || params_len < 4 {
        return;
    }
    let data = core::slice::from_raw_parts(params, params_len);
    // Start scanning past the basic-TLV section (FE 01 PP_LO PP_HI ...).
    // Its payload_len bytes can otherwise alias an extended-TLV header
    // (e.g. payload_len = 0x000c → bytes `0c 00 ..`).
    let mut pos = 0;
    if params_len >= 4 && data[0] == TLV_MAGIC && data[1] == TLV_VERSION {
        // Walked to the `0xFF` terminator, not taken from the header's u16
        // payload length, which saturates for params past 64 KiB. The scan
        // starts just past the terminator's tag; the `0x00` the composer
        // writes after it matches no extended tag and is stepped over.
        let mut p = 4usize;
        while let (Some(&tag), Some(&n)) = (data.get(p), data.get(p + 1)) {
            if tag == 0xFF {
                pos = p + 1;
                break;
            }
            p += 2 + n as usize;
        }
    }
    while pos + 4 <= params_len {
        let tag = data[pos];
        let ext = tag == 10 || tag == 11 || tag == 12 || tag == 16;
        if ext && pos + 4 <= params_len && data[pos + 1] == 0x00 {
            let len = ((data[pos + 2] as usize) << 8) | (data[pos + 3] as usize);
            let start = pos + 4;
            if start + len > params_len {
                break;
            }
            match tag {
                10 => {
                    let n = if len < MAX_CERT_LEN {
                        len
                    } else {
                        MAX_CERT_LEN
                    };
                    core::ptr::copy_nonoverlapping(
                        data.as_ptr().add(start),
                        s.cert.as_mut_ptr(),
                        n,
                    );
                    s.cert_len = n;
                }
                11 => {
                    let n = if len < MAX_KEY_LEN { len } else { MAX_KEY_LEN };
                    core::ptr::copy_nonoverlapping(data.as_ptr().add(start), s.key.as_mut_ptr(), n);
                    s.key_len = n;
                }
                12 | 16 => {
                    // Trust anchors, one bundle per origin: the deployment's
                    // under 12, the operator's under 16. Both feed the same
                    // table through the same walk.
                    let bundle = core::slice::from_raw_parts(data.as_ptr().add(start), len);
                    push_anchor_bundle(s, bundle, tag == 16);
                }
                _ => {}
            }
            pos = start + len;
        } else {
            pos += 1;
        }
    }
}

// ── Stateless resumption tickets ────────────────────────────────────
//
// The vault holds the sealing key; this module holds two handles and a
// parity. `KEY_VAULT` is a kernel contract class every module may call.

/// `OPEN_OR_GENERATE` an AEAD key under `label`; the handle, or the vault's
/// negative answer (`RETRY` while its durable store is not readable yet).
unsafe fn vault_open_or_generate_aead(sys: &SyscallTable, label: &[u8]) -> i32 {
    let mut arg = [0u8; kv::open::MAX_ARG];
    let req = kv::open::Request {
        suite: kv::suite::AEAD_KEY,
        usage: kv::usage::SEAL | kv::usage::OPEN | kv::usage::PERSIST | kv::usage::WRAP,
        flags: 0,
        label,
    };
    let Some(n) = kv::open::encode(&mut arg, &req) else {
        return answer::INVALID;
    };
    // A sealing key has no public half: no `data`.
    (sys.provider_call)(
        -1,
        kv::OPEN_OR_GENERATE,
        arg.as_mut_ptr(),
        n,
        core::ptr::null_mut(),
        0,
    )
}

unsafe fn vault_destroy_by_label(sys: &SyscallTable, label: &[u8]) {
    let mut arg = [0u8; kv::destroy_by_label::MAX_ARG];
    let Some(n) = kv::destroy_by_label::encode(&mut arg, label) else {
        return;
    };
    let _ = (sys.provider_call)(
        -1,
        kv::DESTROY_BY_LABEL,
        arg.as_mut_ptr(),
        n,
        core::ptr::null_mut(),
        0,
    );
}

/// `AEAD_SEAL` `pt` under `handle` with `aad` into `out` as
/// `[nonce:12][ciphertext][tag:16]`; the bytes written, or 0.
unsafe fn vault_seal(
    sys: &SyscallTable,
    handle: i32,
    aad: &[u8],
    pt: &[u8],
    out: &mut [u8],
) -> usize {
    use kv::aead as a;
    let need = a::NONCE_LEN + pt.len() + a::TAG_LEN;
    if out.len() < need {
        return 0;
    }
    let mut arg = [0u8; a::MAX_ARG];
    let Some(n) = a::encode(&mut arg, &[0; a::NONCE_LEN], pt.len() as u32, aad) else {
        return 0;
    };
    let body = &mut out[a::NONCE_LEN..need];
    body[..pt.len()].copy_from_slice(pt);
    let rc = (sys.provider_call)(
        handle,
        kv::AEAD_SEAL,
        arg.as_mut_ptr(),
        n,
        body.as_mut_ptr(),
        body.len(),
    );
    let Some(nonce) = a::nonce(&arg) else {
        return 0;
    };
    if rc != (pt.len() + a::TAG_LEN) as i32 {
        return 0;
    }
    out[..a::NONCE_LEN].copy_from_slice(&nonce);
    need
}

/// `AEAD_OPEN` a ticket under `handle` with `aad`; the plaintext's bytes
/// written to `out`, or 0.
unsafe fn vault_open(
    sys: &SyscallTable,
    handle: i32,
    aad: &[u8],
    blob: &[u8],
    out: &mut [u8],
) -> usize {
    open_sealed::<MAX_TICKET_LEN>(sys, handle, aad, blob, out)
}

/// `AEAD_OPEN` `blob` (`[nonce:12][ciphertext][tag:16]`, at most `N` bytes)
/// under `handle` with `aad`, opened in place on a copy; the plaintext's
/// bytes written to `out`, or 0.
unsafe fn open_sealed<const N: usize>(
    sys: &SyscallTable,
    handle: i32,
    aad: &[u8],
    blob: &[u8],
    out: &mut [u8],
) -> usize {
    use kv::aead as a;
    if blob.len() < a::NONCE_LEN + a::TAG_LEN || blob.len() > N {
        return 0;
    }
    let mut nonce = [0u8; a::NONCE_LEN];
    nonce.copy_from_slice(&blob[..a::NONCE_LEN]);
    let sealed = &blob[a::NONCE_LEN..];
    let mut buf = [0u8; N];
    buf[..sealed.len()].copy_from_slice(sealed);
    let mut arg = [0u8; a::MAX_ARG];
    let Some(n) = a::encode(&mut arg, &nonce, sealed.len() as u32, aad) else {
        return 0;
    };
    let rc = (sys.provider_call)(
        handle,
        kv::AEAD_OPEN,
        arg.as_mut_ptr(),
        n,
        buf.as_mut_ptr(),
        sealed.len(),
    );
    if rc < 0 || rc as usize > out.len() {
        return 0;
    }
    let pt = rc as usize;
    out[..pt].copy_from_slice(&buf[..pt]);
    buf.fill(0);
    pt
}

/// Open both ticket-key generations. Without a vault no ticket is ever
/// issued: resumption that cannot be sealed is not offered. A vault whose
/// durable store is not readable yet answers `RETRY`, and the keys are
/// asked for again a second later (`ticket_rotate_if_due`) until it
/// answers; any other refusal is final for the life of the instance.
unsafe fn ticket_keys_open(s: &mut QuicState) {
    if s.mode != 1 {
        return;
    }
    let sys = &*s.syscalls;
    let k0 = vault_open_or_generate_aead(sys, TICKET_LABEL.get(0));
    let k1 = vault_open_or_generate_aead(sys, TICKET_LABEL.get(1));
    s.ticket_rotated_ms = dev_millis(sys);
    if k0 >= 0 && k1 >= 0 {
        s.ticket_key = [k0, k1];
        s.ticket_keys_pending = false;
        return;
    }
    // One generation alone seals nothing: release the handle that opened
    // (the persisted key stays in the vault's store).
    for h in [k0, k1] {
        if h >= 0 {
            let _ = (sys.provider_call)(
                h,
                kv::DESTROY,
                core::ptr::null_mut(),
                0,
                core::ptr::null_mut(),
                0,
            );
        }
    }
    s.ticket_key = [-1, -1];
    s.ticket_keys_pending = k0 == answer::RETRY || k1 == answer::RETRY;
    s.ticket_keys_due_ms = s.ticket_rotated_ms.saturating_add(1000);
    if !s.ticket_keys_pending && !s.ticket_vault_warned {
        s.ticket_vault_warned = true;
        let msg = b"[quic] no vault ticket key: resumption not offered";
        dev_log(sys, 2, msg.as_ptr(), msg.len());
    }
}

/// Rotate the sealing key when due: the other parity gets a fresh key
/// and becomes current; tickets under the old current stay openable.
unsafe fn ticket_rotate_if_due(s: &mut QuicState) {
    if s.mode != 1 {
        return;
    }
    // The keys are asked for at the first step, and again once a second
    // while the vault's durable store is not readable, rather than never
    // offering resumption for the life of the server.
    if s.ticket_keys_pending {
        if dev_millis(&*s.syscalls) >= s.ticket_keys_due_ms {
            ticket_keys_open(s);
        }
        return;
    }
    if s.ticket_key[0] < 0 && s.ticket_key[1] < 0 {
        return;
    }
    if s.ticket_rotate_s == 0 {
        return;
    }
    let sys = &*s.syscalls;
    let now = dev_millis(sys);
    if now.saturating_sub(s.ticket_rotated_ms) < u64::from(s.ticket_rotate_s) * 1000 {
        return;
    }
    let next = (s.ticket_parity ^ 1) as usize;
    vault_destroy_by_label(sys, TICKET_LABEL.get(next));
    let h = vault_open_or_generate_aead(sys, TICKET_LABEL.get(next));
    if h < 0 {
        // The old generation is gone with its label; its handle names
        // nothing now. The current one keeps sealing, and the rotation is
        // tried again a period from now.
        s.ticket_key[next] = -1;
        s.ticket_rotated_ms = now;
        return;
    }
    s.ticket_key[next] = h;
    s.ticket_parity = next as u8;
    s.ticket_rotated_ms = now;
    let msg = b"[quic] ticket key rotated";
    dev_log(sys, 3, msg.as_ptr(), msg.len());
}

/// The AAD both seal and open must agree on: label, parity, and the replay
/// scope that ties a ticket to the store enforcing its single use.
fn ticket_aad(parity: u8, scope: &[u8; 16]) -> [u8; TICKET_AAD_LEN] {
    let mut aad = [0u8; TICKET_AAD_LEN];
    aad[..TICKET_AAD.len()].copy_from_slice(TICKET_AAD);
    aad[TICKET_AAD.len()] = parity;
    aad[TICKET_AAD.len() + 1..].copy_from_slice(scope);
    aad
}

/// This instance's replay scope, drawn on first use. `None` while the
/// entropy source has not answered: a scope of zeros is the absence of
/// one, and issuing or accepting under it would let any instance open
/// another's tickets.
///
/// Takes the scope itself rather than the state, so the borrow stays
/// disjoint from a connection being driven — the same shape
/// [`ticket_claim_held`] uses for the store beside it.
unsafe fn replay_scope(scope: &mut [u8; 16], sys: &SyscallTable) -> Option<[u8; 16]> {
    if *scope != [0u8; 16] {
        return Some(*scope);
    }
    let mut v = [0u8; 16];
    if dev_csprng_fill(sys, v.as_mut_ptr(), 16) < 0 || v == [0u8; 16] {
        return None;
    }
    *scope = v;
    Some(v)
}

/// First 16 bytes of SHA-256 over a ticket: what the replay store holds.
fn ticket_digest(identity: &[u8]) -> [u8; 16] {
    let mut h = Sha256::new();
    h.update(identity);
    let d = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    out
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the instance block this module's
/// `module_new` initialised, live and exclusively this module's for the call.
#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
pub unsafe extern "C" fn module_step(state: *mut u8) -> StepReturn {
    let s = &mut *(state as *mut QuicState);
    let sys = &*s.syscalls;
    s.step_meter = crypto_meter(s);
    s.dgrams_left = MAX_STEP_DATAGRAMS;
    index_live(s);

    // Module-scope metrics (~5s cadence): a bounded log beat always, plus the
    // telemetry-port counters when that port is wired.
    maybe_emit_telemetry(s);
    quic_creds_step(s);
    ticket_rotate_if_due(s);
    // Drain any transport-continuity control commands (checkpoint / delta /
    // cut-over / reservation grants) on `cont_in`; no-op when unwired.
    cont_pump(s);

    // Drive the bind handshake (shared core): emits CMD_DG_BIND while unbound,
    // with backoff/retry. MSG_DG_BOUND is consumed in the recv loop below.
    s.endpoint.poll_bind(
        sys,
        s.net_out,
        s.port,
        s.net_scratch.as_mut_ptr(),
        NET_BUF_SIZE,
    );

    // Client mode with `redial_ms`: no connection live any more, so dial
    // the authority again once the interval has passed.
    if s.mode == 0 && s.redial_ms != 0 && s.client_started {
        let live = s
            .conns
            .iter()
            .any(|c| matches!(c.phase, ConnPhase::Handshaking | ConnPhase::Established));
        let now = dev_millis(sys).max(1);
        if live {
            s.redial_at = 0;
        } else if s.redial_at == 0 {
            s.redial_at = now + u64::from(s.redial_ms);
        } else if now >= s.redial_at {
            s.redial_at = 0;
            s.client_started = false;
            let m = b"[quic] redialling the authority";
            dev_log(sys, 3, m.as_ptr(), m.len());
        }
    }

    // Client mode: kick off the handshake by allocating a connection,
    // queueing a ClientHello in driver.out_buf, and emitting the
    // first Initial packet.
    if s.mode == 0 && !s.client_started && s.endpoint.is_ready() && s.creds.ready() {
        let ip = ip_mapped(s.peer_v4);
        if let Some(idx) = alloc_client_connection(s, &ip, s.peer_port) {
            // Drive far enough to get the ClientHello queued.
            drive_handshake(s, idx, dev_micros(sys));
            s.client_started = true;
        }
    }

    // Drive every active connection through the queue path.
    let mut k = 0;
    while k < usize::from(s.live_n) {
        let i = usize::from(s.live_slots[k]);
        if s.conns[i].phase == ConnPhase::Handshaking {
            drive_handshake(s, i, dev_micros(sys));
        }
        k += 1;
    }

    // Read incoming datagrams, up to the step's budget. What handshakes take
    // of the time here comes off what they may take after it.
    let mut handshake_us = 0;
    let mut rx_left = s.rx_budget;
    while rx_left > 0 {
        rx_left -= 1;
        let poll = (sys.channel_poll)(s.net_in, POLL_IN);
        if poll <= 0 || (poll as u32 & POLL_IN) == 0 {
            break;
        }
        let mut hdr = [0u8; 3];
        let n = (sys.channel_read)(s.net_in, hdr.as_mut_ptr(), 3);
        if n == 3 {
            let opcode = hdr[0];
            let payload_len = (hdr[1] as usize) | ((hdr[2] as usize) << 8);
            match opcode {
                x if x == DG_MSG_BOUND || x == DG_MSG_ERROR => {
                    // MSG_DG_BOUND / MSG_DG_ERROR (datagram contract), both
                    // carrying the bind's requester tag: the provider may
                    // fan them out to every consumer on the shared channel,
                    // so the endpoint claims only its own tag (and port).
                    let mut buf = [0u8; 16];
                    let take = if payload_len < 16 { payload_len } else { 16 };
                    if take > 0 {
                        (sys.channel_read)(s.net_in, buf.as_mut_ptr(), take);
                    }
                    if payload_len > take {
                        discard_bytes(sys, s.net_in, payload_len - take);
                    }
                    let frame = &buf[..if payload_len == take { take } else { 0 }];
                    if x == DG_MSG_BOUND {
                        if let Some((ep_id, bound_port, tag)) =
                            abi::contracts::net::datagram::dg_bound_parts(frame)
                        {
                            if s.endpoint.on_bound(ep_id, bound_port, tag) {
                                dev_log(sys, 3, b"[quic] bound".as_ptr(), b"[quic] bound".len());
                            }
                        }
                    } else if let Some((ep_id, _, tag)) =
                        abi::contracts::net::datagram::error_parts(frame)
                    {
                        if s.endpoint.on_error(sys, ep_id, tag) {
                            let m = b"[quic] bind refused, retrying";
                            dev_log(sys, 2, m.as_ptr(), m.len());
                        }
                    }
                }
                x if x == DG_MSG_RX_FROM => {
                    // MSG_DG_RX_FROM payload (datagram contract):
                    //   [ep_id:1][af:1=4][src_addr:4 BE][src_port:2 LE][data]
                    //   [ep_id:1][af:1=6][src_addr:16][src_port:2 LE][data]
                    // The address is held sixteen bytes wide, IPv4 mapped.
                    let mut hb = [0u8; 20];
                    let mut hlen = 0usize;
                    if payload_len >= 2 {
                        (sys.channel_read)(s.net_in, hb.as_mut_ptr(), 2);
                        hlen = if hb[1] == 6 { 20 } else { 8 };
                        if payload_len >= hlen {
                            (sys.channel_read)(s.net_in, hb.as_mut_ptr().add(2), hlen - 2);
                        } else {
                            dg_skip(sys, s.net_in, payload_len - 2);
                            hlen = 0;
                        }
                    } else if payload_len > 0 {
                        dg_skip(sys, s.net_in, payload_len);
                    }
                    if hlen > 0 {
                        let (ip, port) = if hlen == 20 {
                            let mut a = [0u8; 16];
                            a.copy_from_slice(&hb[2..18]);
                            (a, (hb[18] as u16) | ((hb[19] as u16) << 8))
                        } else {
                            (
                                ip_mapped([hb[2], hb[3], hb[4], hb[5]]),
                                (hb[6] as u16) | ((hb[7] as u16) << 8),
                            )
                        };
                        let dlen = payload_len - hlen;
                        if dlen <= QUIC_DGRAM_MAX {
                            // Peek the head — both connection IDs at their
                            // longest — to extract the DCID for connection
                            // demux, and the SCID a stateless answer echoes.
                            let mut peek = [0u8; 48];
                            let peek_len = dlen.min(peek.len());
                            (sys.channel_read)(s.net_in, peek.as_mut_ptr(), peek_len);
                            let mut dcid_buf = [0u8; MAX_CID_LEN];
                            let mut dcid_len = 0usize;
                            if peek_len >= 7 {
                                let first = peek[0];
                                let is_long = first & 0x80 != 0;
                                if is_long {
                                    let dl = peek[5] as usize;
                                    if dl <= MAX_CID_LEN && 6 + dl <= peek_len {
                                        dcid_len = dl;
                                        dcid_buf[..dl].copy_from_slice(&peek[6..6 + dl]);
                                    }
                                } else if 8 < peek_len {
                                    // A short header's ID is as long as the
                                    // one this endpoint issued (8, or a
                                    // routable 19): match on the longest
                                    // prefix that can be.
                                    dcid_len = (peek_len - 1).min(MAX_CID_LEN);
                                    dcid_buf[..dcid_len].copy_from_slice(&peek[1..1 + dcid_len]);
                                }
                            }
                            let mut idx = if dcid_len > 0 {
                                find_conn_by_dcid(s, &dcid_buf[..dcid_len])
                            } else {
                                NO_CONN
                            };
                            if idx < 0 && s.mode == 1 {
                                // Only a server accepts an unmatched datagram as
                                // a NEW connection, and only a client's first
                                // Initial earns one. A client that can't match
                                // an inbound packet to one of its own
                                // connections drops it (RFC 9000 §5.2) — it
                                // must never spin up a server-side connection
                                // for stray traffic, which would otherwise
                                // error out and emit a spurious
                                // CONNECTION_CLOSE.
                                if !opens_connection(&peek[..peek_len], dlen) {
                                    s.stray_dgrams = s.stray_dgrams.wrapping_add(1);
                                    if negotiates_version(&peek[..peek_len], dlen) {
                                        emit_version_negotiation(s, &ip, port, &peek[..peek_len]);
                                    }
                                } else if !s.creds.ready() {
                                    // Credentials named by path and not read
                                    // yet: nothing to present. The Initial is
                                    // dropped unanswered and its retransmit
                                    // finds the instance ready.
                                    quic_creds_refuse_early(s);
                                } else if let Some(new) =
                                    alloc_server_connection(s, &ip, port, &dcid_buf[..dcid_len])
                                {
                                    idx = new as i32;
                                } else {
                                    // Table full: refuse STATELESSLY so the
                                    // client fails in one round trip rather
                                    // than hanging to its own handshake
                                    // deadline. Stateless because allocating
                                    // for a connection being refused is what
                                    // makes a full table an amplifier.
                                    emit_stateless_refusal(s, &ip, port, &peek[..peek_len], dlen);
                                }
                            } else if idx < 0 {
                                s.stray_dgrams = s.stray_dgrams.wrapping_add(1);
                                emit_stateless_reset(s, &ip, port, &peek[..peek_len], dlen);
                            }
                            if idx >= 0
                                && !inbound_free(s, idx as usize, peek[0], &mut handshake_us)
                            {
                                // The connection still holds a packet that
                                // cannot be read yet — parked for keys not
                                // installed — and this one would wait as
                                // long. It is dropped rather than written
                                // over the first; the peer's loss recovery
                                // sends it again.
                                s.rx_overrun = s.rx_overrun.wrapping_add(1);
                                idx = NO_CONN;
                            }
                            if idx >= 0 {
                                let conn = &mut s.conns[idx as usize];
                                // Record the datagram source. Migration is
                                // NOT armed here: a visible DCID is not proof
                                // of authenticity, so a spoofed packet must
                                // never redirect challenge traffic or clobber
                                // validation state. Path validation is armed
                                // only after the packet decrypts, in
                                // `drain_inbound_one` (RFC 9000 §9.3 — an
                                // endpoint initiates validation on a
                                // *non-probing* packet from a new address,
                                // which requires processing it, i.e.
                                // authenticating it, first). The source is
                                // also used to path-associate PATH_CHALLENGE /
                                // PATH_RESPONSE (§8.2.2 / §8.2.3).
                                conn.recv_ip = ip;
                                conn.recv_port = port;
                                conn.recv_len = dlen as u16;
                                // Every datagram an unproven address sends
                                // raises what may be sent back to it.
                                if !conn.peer_validated && conn.peer.matches(&ip, port) {
                                    conn.amp_rx = conn.amp_rx.saturating_add(dlen as u64);
                                }
                                let alt = conn.alt_cid_len as usize;
                                conn.recv_dcid_seq = if alt > 0
                                    && dcid_len == alt
                                    && dcid_buf[..alt] == conn.alt_cid[..alt]
                                {
                                    conn.alt_cid_seq
                                } else {
                                    conn.our_cid_seq
                                };
                                let take_peek = if peek_len <= QUIC_DGRAM_MAX {
                                    peek_len
                                } else {
                                    QUIC_DGRAM_MAX
                                };
                                conn.inbound[..take_peek].copy_from_slice(&peek[..take_peek]);
                                let remain = dlen - peek_len;
                                let want_remain = if remain + take_peek <= QUIC_DGRAM_MAX {
                                    remain
                                } else {
                                    QUIC_DGRAM_MAX - take_peek
                                };
                                if want_remain > 0 {
                                    (sys.channel_read)(
                                        s.net_in,
                                        conn.inbound.as_mut_ptr().add(take_peek),
                                        want_remain,
                                    );
                                }
                                conn.inbound_len = take_peek + want_remain;
                                // The datagram is written from offset 0, so the
                                // parse cursor must restart there. Without this
                                // reset, once the first datagram is consumed
                                // (inbound_off advances to inbound_len) every
                                // subsequent datagram is skipped by
                                // drain_inbound_one's `inbound_off >= inbound_len`
                                // guard, so retransmits and Handshake/1-RTT
                                // packets are silently dropped.
                                conn.inbound_off = 0;
                                let leftover = dlen - take_peek - want_remain;
                                if leftover > 0 {
                                    discard_bytes(sys, s.net_in, leftover);
                                }
                            } else {
                                let remain = dlen - peek_len;
                                if remain > 0 {
                                    discard_bytes(sys, s.net_in, remain);
                                }
                            }
                        } else {
                            discard_bytes(sys, s.net_in, dlen);
                        }
                    } else {
                        discard_bytes(sys, s.net_in, payload_len);
                    }
                }
                _ => {
                    discard_bytes(sys, s.net_in, payload_len);
                }
            }
        }
    }
    // The receive budget is spent: datagrams left in `net_in` are read at
    // the next step, which no further write would otherwise cause.
    if rx_left == 0 {
        let poll = (sys.channel_poll)(s.net_in, POLL_IN);
        if poll > 0 && (poll as u32 & POLL_IN) != 0 {
            dev_wake_self(sys);
        }
    }

    // Drive newly-arrived bytes through the queue path again, the
    // connections the datagrams opened among them.
    index_live(s);
    let mut k = 0;
    while k < usize::from(s.live_n) {
        let i = usize::from(s.live_slots[k]);
        if s.conns[i].phase == ConnPhase::Handshaking && s.conns[i].inbound_len > 0 {
            drive_handshake(s, i, dev_micros(sys).wrapping_sub(handshake_us));
        }
        k += 1;
    }

    // Drain Errored connections by emitting a CONNECTION_CLOSE frame
    // (RFC 9000 §10.2) carrying the transport error that ended them
    // (§20.1), or the application's own code, then transition to Closed. A
    // session its application closed in order gets there once what it sent
    // before the close is acknowledged, or its time is up.
    let now_ms_close = dev_millis(sys);
    let mut k = 0;
    while k < usize::from(s.live_n) {
        let i = usize::from(s.live_slots[k]);
        if close_flush_over(&s.conns[i], now_ms_close) {
            let code = s.conns[i].close_error;
            s.conns[i].close_for_app(code);
        }
        if s.conns[i].phase == ConnPhase::Errored {
            let code = s.conns[i].close_error;
            let which = match code {
                ERR_NONE => 9,
                ERR_STREAM_LIMIT => 0,
                ERR_FLOW_CONTROL => 1,
                ERR_FINAL_SIZE => 2,
                ERR_FRAME_ENCODING => 3,
                ERR_CONNECTION_ID_LIMIT => 4,
                ERR_TRANSPORT_PARAMETER => 5,
                ERR_KEY_UPDATE => 6,
                ERR_AEAD_LIMIT => 7,
                _ => 8,
            };
            let reason: &[u8] = if s.conns[i].close_app {
                &[]
            } else {
                CLOSE_REASON.get(which)
            };
            let emit = emit_connection_close(s, i, code, 0, reason);
            let conn = &mut s.conns[i];
            // A full `net_out` is waited out for as long as the close itself
            // is held (RFC 9000 §10.2), then given up on.
            if emit == CloseEmit::Full {
                if conn.close_at_ms == 0 {
                    conn.close_at_ms = close_hold_until(conn, now_ms_close);
                }
                conn.close_blocked = now_ms_close < conn.close_at_ms;
            } else {
                conn.close_blocked = false;
                conn.close_at_ms = 0;
            }
            if !conn.close_blocked {
                conn.phase = ConnPhase::Closed;
            }
        }
        k += 1;
    }

    // PTO timer + idle-timeout sweep (RFC 9000 §10.1).
    let now_ms_top = dev_millis(sys);
    let mut k = 0;
    while k < usize::from(s.live_n) {
        let i = usize::from(s.live_slots[k]);
        if s.conns[i].phase == ConnPhase::Handshaking || s.conns[i].phase == ConnPhase::Established
        {
            quic_pto_check(s, i);
            // Silently close after the idle timeout in force — the
            // negotiated one, at least three PTOs — with no activity
            // (RFC 9000 §10.1 allows closing without notification). A
            // taken-over connection that has not yet heard its peer ends at
            // the deadline the primary's timer left it instead.
            let last = s.conns[i].last_activity_ms;
            let limit = s.conns[i].idle_timeout_in_force();
            let first = s.conns[i].idle_first_deadline_ms;
            let idle = if first != 0 {
                now_ms_top >= first
            } else {
                last > 0 && limit > 0 && now_ms_top.saturating_sub(last) > limit
            };
            if idle {
                s.conns[i].phase = ConnPhase::Closed;
                let msg = b"[quic] idle timeout";
                dev_log(sys, 3, msg.as_ptr(), msg.len());
            } else if s.conns[i].app_held
                && limit > 0
                && now_ms_top.saturating_sub(s.conns[i].app_held_since_ms) > limit
            {
                // A peer that keeps the connection alive while making no
                // room to send has stalled the sender for as long as it may
                // stay silent: the connection ends, and the held write with
                // it, rather than wait for good.
                s.conns[i].fail(ERR_NONE);
                let msg = b"[quic] flow control stalled";
                dev_log(sys, 2, msg.as_ptr(), msg.len());
            }
            // RFC 9000 §8.2.4: abandon a path validation that hasn't
            // completed within the timeout, and the previous path's with it.
            let conn = &mut s.conns[i];
            let expired = conn.path_validate_ms > 0
                && now_ms_top.saturating_sub(conn.path_validate_ms) > PATH_VALIDATE_TIMEOUT_MS;
            if conn.path_validating && expired {
                conn.path_validating = false;
                conn.path_challenge_tx_pending = false;
                // An address that never proved itself is abandoned for the
                // last one that did (RFC 9000 §9.3.2). With none, the
                // connection has nowhere it may send, and ends silently.
                if !conn.peer_validated {
                    if conn.last_valid_peer.is_unset() {
                        conn.phase = ConnPhase::Closed;
                    } else {
                        conn.peer = conn.last_valid_peer;
                        conn.peer_validated = true;
                    }
                }
            }
            if conn.old_path_validating && expired {
                conn.finish_old_path();
            }
        }
        k += 1;
    }

    // Observability reaper: emit the `quic.connection` span for any
    // server-accepted connection that has reached `Closed` (via received
    // CONNECTION_CLOSE, protocol error, or idle timeout) and still has a
    // pending span. `emit_conn_span` is idempotent — it emits once and clears
    // the marker, so a lingering Closed slot is not re-emitted. No-op when
    // telemetry is unwired or the connection wasn't head-sampled.
    let mut k = 0;
    while k < usize::from(s.live_n) {
        let i = usize::from(s.live_slots[k]);
        if s.conns[i].phase == ConnPhase::Closed {
            emit_conn_span(s, i);
            // Tell the application its session ended. Emitted here rather
            // than in the established-connection sweep because by now the
            // connection is no longer Established and that sweep no
            // longer visits it — an application otherwise learns nothing
            // and holds per-session state for a session that is gone.
            //
            // One-shot and retryable: it latches only on a successful
            // enqueue, so a backpressured close is retried on the next
            // step rather than dropped.
            mux_emit_session_closed(s, i, mux::STATUS_CLOSED);
            // RECYCLE the slot once everything owed has gone out (the span
            // is emitted above; the app notification has latched, or was
            // never owed because the session was never announced).
            // Returning the slot to Idle is what makes it reusable at all:
            // `alloc_server_connection` takes only Idle, so a slot left
            // Closed is consumed for good and the table exhausts after
            // MAX_CONNS dials — which anything redialing repeatedly reaches
            // in seconds. The slot's ECDH keypair is REGENERATED: an
            // "ephemeral" reused across connections is not one.
            let owed_app = s.conns[i].session_opened_sent && !s.conns[i].session_closed_sent;
            // RFC 9000 §10.2: a connection closed by either side's
            // CONNECTION_CLOSE (or the peer's reset) keeps its state for
            // three probe timeouts — closing, so the peer's late packets
            // draw the close again; draining, so its late packets fall on
            // state and not on a fresh connection. One that ended silently
            // (idle timeout, a path that never validated) is freed at once.
            let held = {
                let conn = &mut s.conns[i];
                if conn.close_sent || conn.close_received {
                    if conn.close_at_ms == 0 {
                        conn.close_at_ms = close_hold_until(conn, now_ms_top);
                    }
                    now_ms_top < conn.close_at_ms
                } else {
                    false
                }
            };
            if !held && !owed_app && s.conns[i].span_start_us == 0 && regen_eph_key(s, i) {
                s.conns[i].reset();
            }
        }
        k += 1;
    }

    // Persist any received NewSessionTicket from a post-handshake
    // CRYPTO frame into the client-side ticket cache.
    let mut k = 0;
    while k < usize::from(s.live_n) {
        let i = usize::from(s.live_slots[k]);
        if !s.conns[i].is_server && s.conns[i].session_ticket_handled && s.conns[i].psk_len > 0 {
            let psk_id_len = s.conns[i].psk_identity_len as usize;
            // The newest ticket from an authority is the one kept: it
            // supersedes an earlier one, which the authority accepts once.
            let mut slot = MAX_TICKETS;
            let mut t = 0;
            while t < MAX_TICKETS {
                if s.client_tickets[t].used && ticket_is_for(&s.client_tickets[t], authority_of(s))
                {
                    slot = t;
                    break;
                }
                t += 1;
            }
            if slot == MAX_TICKETS {
                let mut t = 0;
                while t < MAX_TICKETS {
                    if !s.client_tickets[t].used {
                        slot = t;
                        break;
                    }
                    t += 1;
                }
            }
            if slot < MAX_TICKETS {
                let mut entry = ClientTicketEntry {
                    used: true,
                    peer: s.authority,
                    peer_len: s.authority_len,
                    ticket: [0; MAX_TICKET_LEN],
                    ticket_len: psk_id_len as u8,
                    rms: [0; 48],
                    rms_len: s.conns[i].psk_len,
                    suite_id: 0x1303,
                    issue_ms: dev_millis(sys),
                    ticket_age_add: 0,
                    lifetime_s: 7200,
                    peer_facts: s.conns[i].peer_facts,
                };
                let n = psk_id_len.min(entry.ticket.len());
                entry.ticket[..n].copy_from_slice(&s.conns[i].psk_identity[..n]);
                let pl = s.conns[i].psk_len as usize;
                entry.rms[..pl].copy_from_slice(&s.conns[i].psk[..pl]);
                s.client_tickets[slot] = entry;
                dev_log(
                    sys,
                    3,
                    b"[quic] ticket cached".as_ptr(),
                    b"[quic] ticket cached".len(),
                );
            }
            // Mark this conn's ticket as fully drained so we don't
            // re-cache on every step.
            s.conns[i].psk_len = 0;
        }
        k += 1;
    }

    // Post-handshake: drain remaining inbound 1-RTT packets and
    // shuttle stream data between clear_in / clear_out.
    // The app-surface read happens ONCE per step, but it must not be pinned to
    // connection index 0: that block sits inside `phase == Established`, so
    // when connection 0 closes the app surface stops being read at all and
    // every later connection hangs waiting for its response. Latch on the first
    // established connection of the step instead.
    let mut app_in_read_done = false;
    // Which application-channel ENCODING this module was configured for.
    // `alpn` configured => the framed mux contract; otherwise the
    // transparent byte stream. This is a length test, never a comparison
    // against a protocol token: the transport does not recognise any.
    let mux_mode = s.alpn_cfg_len > 0;
    let mut k = 0;
    while k < usize::from(s.live_n) {
        let i = usize::from(s.live_slots[k]);
        if s.conns[i].phase == ConnPhase::Established {
            // NEW_CONNECTION_ID issuance (RFC 9000 §5.1.1 / §19.15): once
            // the handshake is confirmed, mint one spare local CID
            // (sequence 1) and queue a NEW_CONNECTION_ID so a migrating
            // peer can present a fresh DCID on its new path. Gated on
            // migration being enabled (no point issuing CIDs we forbid
            // the peer from using) and our advertised
            // active_connection_id_limit = 2 (one spare).
            // RFC 9001 §4.9.2: a confirmed handshake ends the use of the
            // Handshake keys, and of any Initial keys still held.
            if s.conns[i].handshake_confirmed {
                s.conns[i].discard_space(EncLevel::Handshake);
                s.conns[i].discard_space(EncLevel::Initial);
            }
            if s.disable_migration == 0
                && s.conns[i].handshake_confirmed
                && !s.conns[i].alt_cid_issued
            {
                // The spare CID and its stateless-reset token are minted from
                // the CSPRNG, and BOTH fills must succeed before the frame is
                // queued. An unchecked fill on a platform whose entropy source
                // can fail transiently under load leaves these buffers zero,
                // and a NEW_CONNECTION_ID carrying an all-zero CID and an
                // all-zero reset token is rejected by a conforming peer with a
                // FRAME_ENCODING_ERROR CONNECTION_CLOSE — killing a connection
                // whose handshake has just completed.
                //
                // On failure nothing is queued and `alt_cid_issued` still
                // latches, so the attempt is one-shot per connection rather
                // than repeated every step: at a 50 us tick a single retrying
                // connection burns ~20000 fills a second and starves
                // connection setup (declines are counted in the `cidfail=`
                // beat field). `csprng_fill_nonzero` already retries past a
                // transient reseed-zero inside the one attempt, and the
                // spare CID is an offer the peer's active_connection_id_limit
                // invites but does not require, so declining it for the
                // connection's lifetime is correct.
                let mut cid = [0u8; MAX_CID_LEN];
                let clen = mint_server_cid(s, &mut cid);
                let cid_ok = clen != 0;
                // The token is the ID's own (RFC 9000 §10.3.2), so a reset
                // for it can be sent once this connection is forgotten.
                let token = reset_token_for(s, &cid[..usize::from(clen)]);
                let conn = &mut s.conns[i];
                conn.alt_cid = cid;
                conn.alt_cid_reset_token = token;
                conn.alt_cid_issued = true;
                if cid_ok {
                    conn.alt_cid_len = clen;
                    conn.alt_cid_seq = conn.next_cid_seq;
                    conn.next_cid_seq += 1;
                    conn.new_cid_tx_pending = true;
                } else {
                    // Declined for this connection: nothing queued, no retry.
                    conn.alt_cid_len = 0;
                    s.rng_cid_fail = s.rng_cid_fail.wrapping_add(1);
                }
            }
            // Inbound 1-RTT packets.
            if s.conns[i].inbound_len > 0 {
                let _ = drain_inbound_one(s, i);
            }
            // A quiesced connection delivers nothing more to its
            // application: its bytes are the next owner's to deliver.
            if s.conns[i].cont_quiesce == Quiesce::Stopped {
            } else if mux_mode {
                // Framed mux surface: everything the application can
                // observe about this session goes out here — session
                // lifecycle, peer identity, every stream's accept /
                // bytes / FIN / reset / stop, and credit. Datagrams went
                // out as each packet was read (`mux_deliver_datagrams`).
                //
                // One path for every session. There is no branch on the
                // negotiated protocol, because the transport does not
                // know what the protocol is.
                mux_pump_downstream(s, i);
            } else {
                // Transparent byte-stream surface (no `alpn` configured):
                // one raw stream, net_proto MSG_DATA framing, with the
                // server echoing what it receives. A different channel
                // ENCODING, not a different protocol — the mux contract
                // is simply not in play on this port.
                legacy_stream_forward(s, i);
                // Client-side auto-probe for the transparent path only.
                if !s.conns[i].is_server
                    && !s.conns[i].test_sent
                    && s.conns[i].stream_send.end() == 0
                {
                    let conn = &mut s.conns[i];
                    conn.test_sent = conn.stream_send.stage(b"hello quic stream");
                }
            }
            // Read app→quic commands.
            //
            // Framed mux surface: drain a BOUNDED NUMBER of commands per
            // step rather than exactly one. One-per-step made the
            // connection preamble of any protocol that opens several
            // streams before it can speak cost one scheduler round trip
            // per stream; the bound keeps the step time fixed while
            // letting a burst of small commands clear together.
            //
            // A transparent module (no ALPN) reads app_in as a raw byte
            // stream into the current connection instead.
            if s.app_in >= 0 && mux_mode {
                if !app_in_read_done {
                    app_in_read_done = true;
                    mux_pump_upstream(s);
                }
            } else if s.app_in >= 0 {
                // Transparent (no-ALPN) raw byte stream → conn[i] stream.
                // Only read when the send buffer has room for a whole read
                // (reliable); otherwise app_in backpressures.
                if s.conns[i].stream_send.space() >= TRANSPARENT_READ_MAX {
                    let poll = (sys.channel_poll)(s.app_in, POLL_IN);
                    if poll > 0 && (poll as u32 & POLL_IN) != 0 {
                        let conn = &mut s.conns[i];
                        let mut tmp = [0u8; TRANSPARENT_READ_MAX];
                        let r = (sys.channel_read)(s.app_in, tmp.as_mut_ptr(), tmp.len());
                        if r > 0 {
                            let n = r as usize;
                            let _ = conn.stream_send.stage(&tmp[..n]);
                            s.tlm.bytes_out = s.tlm.bytes_out.wrapping_add(n as u32);
                        }
                    }
                }
            }
            // Emit any pending outbound stream data, datagrams and ACKs.
            drain_outbound(s, i);
        }
        k += 1;
    }

    quic_arm(s);
    StepReturn::Continue
}

/// Longest wait armed at once; a later deadline is re-armed on waking.
const QUIC_WAIT_MAX_MS: u64 = 60_000;
/// A vault call or custody job answered call-again is looked at again at
/// least this often, so its refusal at the limit is not left to the
/// provider's completion alone.
const VAULT_POLL_MS: u64 = 100;
/// A client whose dial could not take a connection slot tries again
/// after this long.
const DIAL_RETRY_MS: u64 = 10;
/// Heartbeat period of [`maybe_emit_telemetry`].
const QUIC_BEAT_MS: u64 = 5_000;

/// Every counter the state beat reports, folded into one value: it moves
/// whenever one of them does, so an idle endpoint has no beat due.
fn beat_mark(s: &QuicState) -> u32 {
    s.tlm
        .bytes_in
        .wrapping_add(s.tlm.bytes_out)
        .wrapping_add(s.refused_conns)
        .wrapping_add(s.stray_dgrams)
        .wrapping_add(s.dgrams_unsent)
        .wrapping_add(s.dgrams_unread)
        .wrapping_add(s.rx_overrun)
        .wrapping_add(s.resets_sent)
        .wrapping_add(s.rng_cid_fail)
        .wrapping_add(s.reservation_exhausted_stall)
        .wrapping_add(u32::from(s.live_n))
}

/// Whether a session closed in order has nothing left to wait for: all its
/// application sent is acknowledged, or the time for that is up.
fn close_flush_over(c: &QuicConnection, now: u64) -> bool {
    c.close_flush_by_ms != 0
        && matches!(c.phase, ConnPhase::Handshaking | ConnPhase::Established)
        && (now >= c.close_flush_by_ms || c.app_flushed())
}

/// When the state of a connection closed at `now` may be let go (RFC 9000
/// §10.2).
fn close_hold_until(c: &QuicConnection, now: u64) -> u64 {
    now.saturating_add(CLOSE_DRAIN_PTOS * u64::from(c.pto_app()))
        .max(1)
}

/// Arm the step's wake before it answers Continue: at once when work this
/// step left is this module's own, otherwise the earliest of every timer
/// the step tests against the clock, and nothing when none runs. Input,
/// drain and provider completion wake it besides.
#[inline(never)]
unsafe fn quic_arm(s: &mut QuicState) {
    let sys = &*s.syscalls;
    let now = dev_millis(sys);
    let handshaking = s.conns.iter().any(|c| c.phase == ConnPhase::Handshaking);
    let inbound_left = s.conns.iter().any(|c| {
        matches!(c.phase, ConnPhase::Handshaking | ConnPhase::Established)
            && c.inbound_len > 0
            && c.inbound_off < c.inbound_len
    });
    let errored = s
        .conns
        .iter()
        .any(|c| (c.phase == ConnPhase::Errored && !c.close_blocked) || close_flush_over(c, now));
    let cred = s.creds.next_wake();
    if inbound_left || errored || (handshaking && s.step_meter.started()) || cred == Some(0) {
        dev_wake_self(sys);
        return;
    }
    let mut due = u64::MAX;
    if let Some(at) = cred {
        due = due.min(at);
    }
    if beat_mark(s) != s.beat_mark {
        due = due.min(s.tlm_last_ms.saturating_add(QUIC_BEAT_MS));
    }
    if s.mode == 1 {
        if s.ticket_keys_pending {
            due = due.min(s.ticket_keys_due_ms);
        } else if (s.ticket_key[0] >= 0 || s.ticket_key[1] >= 0) && s.ticket_rotate_s != 0 {
            let period = u64::from(s.ticket_rotate_s) * 1000;
            due = due.min(s.ticket_rotated_ms.saturating_add(period));
        }
    }
    if !s.endpoint.is_ready() && matches!(s.endpoint.phase, BindPhase::Backoff) {
        let left_us = s
            .endpoint
            .backoff_until_micros
            .saturating_sub(dev_micros(sys));
        due = due.min(now.saturating_add(left_us / 1000 + 1));
    }
    if s.mode == 0 {
        if s.redial_at != 0 {
            due = due.min(s.redial_at);
        } else if s.redial_ms != 0 && s.client_started && !handshaking {
            let live = s.conns.iter().any(|c| c.phase == ConnPhase::Established);
            if !live {
                due = now;
            }
        }
        if !s.client_started && s.endpoint.is_ready() && s.creds.ready() {
            due = due.min(now.saturating_add(DIAL_RETRY_MS));
        }
    }
    let mut k = 0;
    while k < usize::from(s.live_n) {
        let c = &s.conns[usize::from(s.live_slots[k])];
        k += 1;
        match c.phase {
            ConnPhase::Handshaking | ConnPhase::Established => {
                due = due.min(conn_timer_due(c));
                let waiting =
                    (c.cont_emission_held && !c.cont_held_confirmed) || c.cont_recv_hold_len != 0;
                if mirror_strict(c) && waiting {
                    let since = if c.cont_horizon_since_ms == 0 {
                        now
                    } else {
                        c.cont_horizon_since_ms
                    };
                    due = due.min(since.saturating_add(CONT_HORIZON_MS + 1));
                }
            }
            // Its close waits for room on `net_out`, which wakes the module.
            ConnPhase::Errored => due = due.min(c.close_at_ms),
            ConnPhase::Closed => {
                // Closing or draining until `close_at_ms`; one owed only its
                // span, its application's notice or a fresh key is retried.
                if c.close_at_ms != 0 && now < c.close_at_ms {
                    due = due.min(c.close_at_ms);
                } else {
                    due = due.min(now.saturating_add(DIAL_RETRY_MS));
                }
            }
            _ => {}
        }
    }
    if s.continuity.vault_held_len != 0 || custody_attest_pending(s) {
        due = due.min(now.saturating_add(VAULT_POLL_MS));
    }
    if due == u64::MAX {
        return;
    }
    let wait_ms = due.saturating_sub(now).min(QUIC_WAIT_MAX_MS);
    dev_wake_in(sys, (wait_ms as u32).saturating_mul(1000).max(1));
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the instance block this module's
/// `module_new` initialised, live and exclusively this module's for the call.
#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
pub unsafe extern "C" fn module_destroy(_state: *mut u8) {}

/// Largest stream payload carried in one mux frame on the app surface
/// (bounds the per-call stack scratch); a datagram's is smaller.
// The contract publishes this bound so a consumer can size its receive
// scratch from the same number the provider emits; deriving it here is what
// keeps the two from drifting apart.
const MUX_DATA_MAX: usize = mux::MUX_QUIC_STREAM_RX_MAX;
const _: () = assert!(DATAGRAM_FRAME_MAX <= MUX_DATA_MAX);

/// Most bytes one read of the transparent byte stream takes from `app_in`.
const TRANSPARENT_READ_MAX: usize = 1200;

/// True when every live connection's transparent send buffer has room for
/// a whole read, so a freshly-read payload is guaranteed to land in full
/// (reliable backpressure: we don't consume an app frame we can't store).
unsafe fn drained_for_app_in(s: &QuicState) -> bool {
    let mut k = 0;
    while k < usize::from(s.live_n) {
        let i = usize::from(s.live_slots[k]);
        // Only a LIVE connection can hold the surface up. A closed or errored
        // one keeps whatever was in its send buffer — nothing will ever
        // acknowledge it — and gating on that stalls the app surface for every
        // later connection: the first request works and the second never gets
        // its response read.
        let live = matches!(
            s.conns[i].phase,
            ConnPhase::Handshaking | ConnPhase::Established
        );
        if live && s.conns[i].stream_send.space() < TRANSPARENT_READ_MAX {
            return false;
        }
        k += 1;
    }
    true
}

/// Emit one length-prefixed mux frame (`abi::contracts::net::mux`) on
/// `app_out`: the universal `[msg_type:u8][len:u16 LE]` TLV header
/// followed by `[session_id:4 LE]`, an optional `[stream_id:4 LE]`, and
/// `data`. Returns true iff the whole frame was written. Channel writes
/// are all-or-nothing, so `false` means the channel was full and NOTHING
/// was written — the caller may safely retain the source bytes and retry.
unsafe fn mux_emit(
    sys: &SyscallTable,
    app_out: i32,
    msg_type: u8,
    session: u32,
    stream: Option<u32>,
    data: &[u8],
) -> bool {
    if app_out < 0 {
        return false;
    }
    let mut payload = [0u8; mux::STREAM_DATA_PREFIX + MUX_DATA_MAX];
    payload[0..4].copy_from_slice(&session.to_le_bytes());
    let mut p = mux::SESSION_ID_BYTES;
    if let Some(st) = stream {
        payload[p..p + 4].copy_from_slice(&st.to_le_bytes());
        p += mux::STREAM_ID_BYTES;
    }
    let n = data.len().min(payload.len() - p);
    payload[p..p + n].copy_from_slice(&data[..n]);
    let mut scratch = [0u8; NET_FRAME_HDR + mux::STREAM_DATA_PREFIX + MUX_DATA_MAX];
    net_write_frame(
        sys,
        app_out,
        msg_type,
        payload.as_ptr(),
        p + n,
        scratch.as_mut_ptr(),
        scratch.len(),
    ) != 0
}
/// A read-only snapshot of one stream slot, taken so the emission path
/// can decide what to send without holding a borrow on `s` across the
/// channel writes.
///
/// Copying ~60 bytes per stream per step is cheaper than the
/// alternatives: threading a borrow through the emit calls fights the
/// fixed-array layout, and dispatching over the two pool shapes through
/// a trait object is not available here at all — these modules are
/// position-independent with no relocation processing for a vtable, so a
/// trait-object call jumps to an unrelocated address and faults the
/// runtime rather than failing the build.
#[derive(Clone, Copy)]
struct StreamSnap {
    handle: u32,
    quic_id: u64,
    locally_initiated: bool,
    is_bidi: bool,
    recv_buf_len: usize,
    recv_fin: bool,
    /// Every byte and the FIN of the send half are acknowledged.
    send_done: bool,
    open_sent: bool,
    close_sent: bool,
    reset_sent: bool,
    stopped_sent: bool,
    recv_reset: bool,
    recv_reset_error: u64,
    recv_stop: bool,
    recv_stop_error: u64,
    /// Our RESET_STREAM is acknowledged.
    reset_acked: bool,
    reset_pending: bool,
}

/// Snapshot an allocated slot, or `None` when the slot is free.
unsafe fn stream_snap(conn: &QuicConnection, loc: StreamLoc) -> Option<StreamSnap> {
    match loc {
        StreamLoc::Bidi(k) => {
            let st = &conn.bidi_streams[k];
            if !st.allocated {
                return None;
            }
            Some(StreamSnap {
                handle: st.app.handle,
                quic_id: st.stream_id,
                locally_initiated: st.locally_initiated,
                is_bidi: true,
                recv_buf_len: st.recv.len,
                recv_fin: st.recv.fin,
                send_done: st.send.done(),
                open_sent: st.app.open_sent,
                close_sent: st.app.close_sent,
                reset_sent: st.app.reset_sent,
                stopped_sent: st.app.stopped_sent,
                recv_reset: st.abort.recv_reset,
                recv_reset_error: st.abort.recv_reset_error,
                recv_stop: st.abort.recv_stop,
                recv_stop_error: st.abort.recv_stop_error,
                reset_acked: st.abort.reset_acked,
                reset_pending: st.abort.reset_pending,
            })
        }
        StreamLoc::Uni(k) => {
            let st = &conn.uni_streams[k];
            if !st.allocated {
                return None;
            }
            Some(StreamSnap {
                handle: st.app.handle,
                quic_id: st.stream_id,
                locally_initiated: st.locally_initiated,
                is_bidi: false,
                recv_buf_len: st.recv.len,
                recv_fin: st.recv.fin,
                send_done: st.send.done(),
                open_sent: st.app.open_sent,
                close_sent: st.app.close_sent,
                reset_sent: st.app.reset_sent,
                stopped_sent: st.app.stopped_sent,
                recv_reset: st.abort.recv_reset,
                recv_reset_error: st.abort.recv_reset_error,
                recv_stop: st.abort.recv_stop,
                recv_stop_error: st.abort.recv_stop_error,
                reset_acked: st.abort.reset_acked,
                reset_pending: st.abort.reset_pending,
            })
        }
    }
}

/// Mutable access to the per-slot `AppStreamView`, which is the only
/// part of a slot the emission path writes back.
unsafe fn stream_app_mut(conn: &mut QuicConnection, loc: StreamLoc) -> &mut AppStreamView {
    match loc {
        StreamLoc::Bidi(k) => &mut conn.bidi_streams[k].app,
        StreamLoc::Uni(k) => &mut conn.uni_streams[k].app,
    }
}

/// Copy up to `cap` bytes out of a slot's receive buffer.
unsafe fn stream_peek_recv(conn: &QuicConnection, loc: StreamLoc, out: &mut [u8]) -> usize {
    let (src, len) = match loc {
        StreamLoc::Bidi(k) => (
            conn.bidi_streams[k].recv.buf.as_ptr(),
            conn.bidi_streams[k].recv.len,
        ),
        StreamLoc::Uni(k) => (
            conn.uni_streams[k].recv.buf.as_ptr(),
            conn.uni_streams[k].recv.len,
        ),
    };
    let n = len.min(out.len());
    core::ptr::copy_nonoverlapping(src, out.as_mut_ptr(), n);
    n
}

/// Drop `n` delivered bytes off the front of a slot's receive buffer,
/// keeping any tail that did not fit in one mux frame and what is held past
/// a gap.
unsafe fn stream_consume_recv(conn: &mut QuicConnection, loc: StreamLoc, n: usize) {
    match loc {
        StreamLoc::Bidi(k) => conn.bidi_streams[k].recv.consume(n),
        StreamLoc::Uni(k) => conn.uni_streams[k].recv.consume(n),
    }
    // Delivered: the application's to acknowledge.
    conn.recv_delivered = conn.recv_delivered.saturating_add(n as u64);
}

/// The direction/initiator flag byte for an opened or accepted event.
fn stream_flags(snap: &StreamSnap) -> u8 {
    let mut f = if snap.is_bidi {
        mux::STREAM_FLAG_BIDI
    } else {
        mux::STREAM_FLAG_UNI
    };
    if snap.locally_initiated {
        f |= mux::STREAM_FLAG_LOCAL_INIT;
    }
    f
}

/// The session id connection slot `idx` goes by on the mux surface: the
/// slot, and above it which of the slot's sessions this is, so a command for
/// a session that ended names no later one. It fits sixteen bits.
fn session_id(s: &QuicState, idx: usize) -> u32 {
    idx as u32 | u32::from(s.conns[idx].session_gen) << 8
}

/// Free a slot and hand the peer credit for another stream of that kind.
unsafe fn stream_release(conn: &mut QuicConnection, loc: StreamLoc) {
    match loc {
        StreamLoc::Bidi(k) => {
            let peer_opened = !conn.bidi_streams[k].locally_initiated;
            if peer_opened {
                let index = conn.bidi_streams[k].stream_id >> 2;
                conn.peer_bidi_finished.insert(index);
            }
            conn.bidi_streams[k] = BidiStream::empty();
            // Freeing the slot is only half of it. The peer's ability to
            // OPEN another stream is governed by MAX_STREAMS credit (RFC
            // 9000 §4.6), which is cumulative: one more for each of the
            // peer's streams that ends — never past what the
            // finished-stream window can record, so a late frame for any
            // index the peer may use is recognised. Only a slot the PEER
            // used consumed peer credit.
            if peer_opened {
                let credit = conn.peer_bidi_finished.credit(PEER_BIDI_CREDIT as u64);
                if credit > conn.max_streams_bidi_granted {
                    conn.max_streams_bidi_granted = credit;
                    conn.max_streams_tx_pending = true;
                }
            }
        }
        StreamLoc::Uni(k) => {
            let peer_opened = !conn.uni_streams[k].locally_initiated;
            if peer_opened {
                let index = conn.uni_streams[k].stream_id >> 2;
                conn.peer_uni_finished.insert(index);
            }
            conn.uni_streams[k] = UniStream::empty();
            if peer_opened {
                let credit = conn.peer_uni_finished.credit(PEER_UNI_CREDIT as u64);
                if credit > conn.max_streams_uni_granted {
                    conn.max_streams_uni_granted = credit;
                    conn.max_streams_uni_tx_pending = true;
                }
            }
        }
    }
}

/// Deliver everything one stream currently owes the application, in the
/// order the contract requires: existence first, then bytes, then a
/// terminal event.
///
/// Returns false when the app channel refused a write. The caller stops
/// the whole sweep on false — every event here is reliable, so the slot
/// keeps its state and the identical sequence is retried next step. What
/// makes that safe is that each latch is set ONLY after its own
/// successful enqueue, and receive bytes are consumed the moment
/// STREAM_RX lands: a later backpressured terminal event can therefore
/// never cause already-delivered bytes to be emitted twice.
#[must_use]
unsafe fn stream_deliver(s: &mut QuicState, idx: usize, loc: StreamLoc) -> bool {
    let sys = &*s.syscalls;
    let session = session_id(s, idx);
    let snap = match stream_snap(&s.conns[idx], loc) {
        Some(v) => v,
        None => return true,
    };

    // 1. The application must know the stream exists before anything
    //    about it can mean something. A locally-opened stream already
    //    got its MSG_MUX_STREAM_OPENED when the open was answered; a
    //    peer-opened one is announced here.
    if !snap.open_sent {
        if snap.locally_initiated {
            // The open command was answered before the stream was taken.
            stream_app_mut(&mut s.conns[idx], loc).open_sent = true;
        } else {
            let mut body = [0u8; mux::STREAM_ACCEPTED_BODY];
            body[0] = stream_flags(&snap);
            body[1..9].copy_from_slice(&snap.quic_id.to_le_bytes());
            if !mux_emit(
                sys,
                s.app_out,
                mux::MSG_MUX_STREAM_ACCEPTED,
                session,
                Some(snap.handle),
                &body,
            ) {
                return false;
            }
            stream_app_mut(&mut s.conns[idx], loc).open_sent = true;
        }
    }

    // How far the application may send on it, before anything that could
    // make it answer.
    if !stream_credit_report(s, idx, loc) {
        return false;
    }

    // 2. Ordered bytes. Every byte the peer sent, including the first —
    //    this transport does not read, classify, or strip a leading
    //    varint that an application protocol may use as a stream type.
    //    The whole staging goes in one step, a chunk per frame, until the
    //    channel is full.
    let mut left = snap.recv_buf_len;
    while left > 0 {
        let mut data = [0u8; MUX_DATA_MAX];
        let cn = stream_peek_recv(&s.conns[idx], loc, &mut data);
        if cn == 0 {
            break;
        }
        if !mux_emit(
            sys,
            s.app_out,
            mux::MSG_MUX_STREAM_RX,
            session,
            Some(snap.handle),
            &data[..cn],
        ) {
            return false;
        }
        s.tlm.bytes_in = s.tlm.bytes_in.wrapping_add(cn as u32);
        stream_consume_recv(&mut s.conns[idx], loc, cn);
        left -= cn;
    }

    // 3. A peer STOP_SENDING is not terminal for the stream — it asks us
    //    to stop producing — so it is delivered before any close.
    if snap.recv_stop && !snap.stopped_sent {
        let mut body = [0u8; mux::STREAM_APP_ERROR_BODY];
        body.copy_from_slice(&snap.recv_stop_error.to_le_bytes());
        if !mux_emit(
            sys,
            s.app_out,
            mux::MSG_MUX_STREAM_STOPPED,
            session,
            Some(snap.handle),
            &body,
        ) {
            return false;
        }
        stream_app_mut(&mut s.conns[idx], loc).stopped_sent = true;
    }

    // 4. Terminal events. A reset supersedes a clean close: the peer
    //    abandoned the stream rather than finishing it, and telling the
    //    application it ended cleanly would be a lie about whether the
    //    bytes it did not receive were ever coming.
    let refreshed = match stream_snap(&s.conns[idx], loc) {
        Some(v) => v,
        None => return true,
    };
    if refreshed.recv_reset && !refreshed.reset_sent {
        let mut body = [0u8; mux::STREAM_APP_ERROR_BODY];
        body.copy_from_slice(&refreshed.recv_reset_error.to_le_bytes());
        if !mux_emit(
            sys,
            s.app_out,
            mux::MSG_MUX_STREAM_RESET,
            session,
            Some(refreshed.handle),
            &body,
        ) {
            return false;
        }
        stream_app_mut(&mut s.conns[idx], loc).reset_sent = true;
    } else if refreshed.recv_fin && refreshed.recv_buf_len == 0 && !refreshed.close_sent {
        // Emitted for an empty FIN too — a stream the peer opens and
        // closes without payload still owes its close, or the
        // application waits forever for a stream that is already over.
        let reason = [mux::STATUS_OK];
        if !mux_emit(
            sys,
            s.app_out,
            mux::MSG_MUX_STREAM_CLOSED,
            session,
            Some(refreshed.handle),
            &reason,
        ) {
            return false;
        }
        stream_app_mut(&mut s.conns[idx], loc).close_sent = true;
    }

    // 5. Reclaim. Only once BOTH halves are finished AND every
    //    notification about them has actually been delivered — recycling
    //    a slot earlier would hand its handle to a new stream while the
    //    application still believed the old one was live. A send half is
    //    finished when the peer has acknowledged all of it, FIN or
    //    RESET_STREAM included: until then a lost packet must still be
    //    sent again from this slot.
    let done = match stream_snap(&s.conns[idx], loc) {
        Some(v) => v,
        None => return true,
    };
    let recv_done = (done.recv_fin && done.close_sent) || (done.recv_reset && done.reset_sent);
    // A peer-initiated unidirectional stream has no send half, and a
    // locally-initiated one has no recv half.
    let send_half_applies = done.is_bidi || done.locally_initiated;
    let send_done =
        !send_half_applies || done.send_done || (done.reset_acked && !done.reset_pending);
    let recv_half_applies = done.is_bidi || !done.locally_initiated;
    if send_done && (!recv_half_applies || recv_done) {
        stream_release(&mut s.conns[idx], loc);
    }
    true
}

/// What the application hears about session `idx` before anything that
/// arrives on it: that it is open, how much it may send, and who the peer
/// is. False while some of it has no room on `app_out`; the rest is offered
/// again each step, and whenever something of the session's is delivered.
unsafe fn mux_session_events(s: &mut QuicState, idx: usize) -> bool {
    if s.app_out < 0 {
        return false;
    }
    let sys = &*s.syscalls;
    let session = session_id(s, idx);

    // 1. The session itself, before anything that belongs to it. An
    //    application must never have to assume session 0, discover a
    //    session from the first stream that arrives on it, or reach into
    //    the transport's connection table.
    if !s.conns[idx].session_opened_sent {
        let conn = &s.conns[idx];
        let mut payload = [0u8; mux::SESSION_ID_BYTES + mux::SESSION_OPENED_BODY_MIN + MAX_ALPN];
        let opened = mux::SessionOpened {
            session,
            status: mux::STATUS_OK,
            flags: if conn.is_server {
                0
            } else {
                mux::SESSION_FLAG_LOCAL_INIT
            },
            alpn: conn
                .alpn_selected
                .get(..usize::from(conn.alpn_selected_len))
                .unwrap_or(&[]),
            max_datagram: conn.max_datagram(),
        };
        let n = mux::put_session_opened(&mut payload, &opened).unwrap_or(0);
        // `mux_emit` writes the session id itself.
        let body = payload.get(mux::SESSION_ID_BYTES..n).unwrap_or(&[]);
        if !mux_emit(
            sys,
            s.app_out,
            mux::MSG_MUX_SESSION_OPENED,
            session,
            None,
            body,
        ) {
            return false; // retry the whole session next step
        }
        s.conns[idx].session_opened_sent = true;
    }
    if !session_credit_report(s, idx) {
        return false;
    }

    // 2. Peer identity, for every session — the authenticated binding is
    //    a property of the secure transport, not of any one protocol
    //    that runs over it.
    if s.conns[idx].handshake_confirmed && !s.conns[idx].peer_identity_sent {
        // The full `peer_identity` record: what the handshake established
        // (`PeerFacts`), the checks that ran in `verification_flags`, and
        // the peer's key fingerprint when a chain was accepted. A session
        // whose peer presented nothing reports NO_CREDENTIAL with no check
        // run: an application reading it learns "no identity was
        // established here", not "an identity was established and it is
        // anonymous".
        //
        // `mux_emit` writes the session id, so the body starts at the
        // record's second field.
        let f = s.conns[idx].peer_facts;
        let fp_len = (f.fp_len as usize).min(peer_identity::MAX_FINGERPRINT);
        let mut body = [0u8; peer_identity::PAYLOAD_FIXED - 4 + peer_identity::MAX_FINGERPRINT];
        body[0] = f.result;
        body[1] = f.kind;
        body[2..4].copy_from_slice(&f.profile.to_le_bytes());
        body[4..12].copy_from_slice(&f.not_before.to_le_bytes());
        body[12..20].copy_from_slice(&f.not_after.to_le_bytes());
        body[20..24].copy_from_slice(&f.flags.to_le_bytes());
        body[24] = if fp_len > 0 {
            peer_identity::fp_alg::SHA256
        } else {
            peer_identity::fp_alg::NONE
        };
        body[25] = fp_len as u8;
        let fixed = peer_identity::PAYLOAD_FIXED - 4;
        body[fixed..fixed + fp_len].copy_from_slice(&f.fp[..fp_len]);
        if !mux_emit(
            sys,
            s.app_out,
            mux::MSG_MUX_PEER_IDENTITY,
            session,
            None,
            &body[..fixed + fp_len],
        ) {
            return false;
        }
        s.conns[idx].peer_identity_sent = true;
    }
    true
}

/// Everything but datagrams that this connection owes the application this
/// step, on the framed mux surface.
///
/// One path for every session. There is no branch on the negotiated
/// protocol anywhere below, because the transport does not know what the
/// protocol is — it knows there is a session, that the session has
/// streams, and that bytes on those streams belong to somebody else.
unsafe fn mux_pump_downstream(s: &mut QuicState, idx: usize) {
    if !mux_session_events(s, idx) {
        return;
    }
    // Every stream, both pools, bidirectional and unidirectional alike,
    // whoever opened it.
    let mut k = 0;
    while k < MAX_BIDI_STREAMS {
        if !stream_deliver(s, idx, StreamLoc::Bidi(k)) {
            return;
        }
        k += 1;
    }
    let mut k = 0;
    while k < MAX_UNI_STREAMS {
        if !stream_deliver(s, idx, StreamLoc::Uni(k)) {
            return;
        }
        k += 1;
    }
}

/// Hand the application the datagrams of the packet connection `idx` has
/// just read (RFC 9221), before the next packet is read and before the
/// session's streams are served.
///
/// Nothing is kept for later: a datagram the application has no room for,
/// or that no application is there to read, is dropped and counted. A late
/// one is not what §5 promises, and its sender does not repeat it. So are
/// those of a packet that is left unacknowledged: its number is not noted,
/// so a copy of it is read again and would deliver them twice (RFC 9000
/// §12.3), and to its sender it is lost.
///
/// Datagrams are read as their packets are, before any session's streams
/// are served, and share one channel with them: a step hands over no more
/// once they have taken half the room there was, over every connection, and
/// at most `MAX_STEP_DATAGRAMS`.
#[inline(never)]
unsafe fn mux_deliver_datagrams(s: &mut QuicState, idx: usize) {
    let end = s.conns[idx].dgram_rx_len;
    if end == 0 {
        return;
    }
    s.conns[idx].dgram_rx_len = 0;
    let conn = &s.conns[idx];
    let read = conn.phase == ConnPhase::Established
        && conn.framed_app_surface
        && !conn.rx_unaccepted
        && conn.cont_quiesce != Quiesce::Stopped
        && mux_session_events(s, idx);
    let sys = &*s.syscalls;
    let session = session_id(s, idx);
    if read && s.dgrams_left == MAX_STEP_DATAGRAMS {
        // One always may: a ring with little room, or a mailbox, which
        // measures as none, takes it or refuses it.
        let free = dev_channel_writable(sys, s.app_out).max(0) as usize;
        s.dgrams_room = (free / 2).max(1);
    }
    let mut rest = s.conns[idx].dgram_rx.get(..end).unwrap_or(&[]);
    while let [lo, hi, after @ ..] = rest {
        let n = usize::from(u16::from_le_bytes([*lo, *hi])).min(after.len());
        let (data, next) = after.split_at(n);
        rest = next;
        let delivered = read
            && s.dgrams_left > 0
            && s.dgrams_room > 0
            && mux_emit(
                sys,
                s.app_out,
                mux::MSG_MUX_DATAGRAM_RX,
                session,
                None,
                data,
            );
        s.dgrams_left = s.dgrams_left.saturating_sub(1);
        if delivered {
            let taken = NET_FRAME_HDR + mux::SESSION_ID_BYTES + n;
            s.dgrams_room = s.dgrams_room.saturating_sub(taken);
            s.tlm.bytes_in = s.tlm.bytes_in.wrapping_add(n as u32);
        } else {
            s.dgrams_unread = s.dgrams_unread.wrapping_add(1);
        }
    }
}

/// Announce a session's end exactly once, to an application that was
/// told the session began.
///
/// Called from the close paths rather than the established-connection
/// sweep, because by then the connection is no longer Established and
/// the sweep does not run for it.
unsafe fn mux_emit_session_closed(s: &mut QuicState, idx: usize, reason: u8) {
    if s.app_out < 0 || !s.conns[idx].framed_app_surface {
        return;
    }
    if !s.conns[idx].session_opened_sent || s.conns[idx].session_closed_sent {
        return;
    }
    let sys = &*s.syscalls;
    let body = [reason];
    if mux_emit(
        sys,
        s.app_out,
        mux::MSG_MUX_SESSION_CLOSED,
        session_id(s, idx),
        None,
        &body,
    ) {
        s.conns[idx].session_closed_sent = true;
    }
}

/// Tell the application how far it may send on a stream, when that has
/// moved enough to be worth a frame (`mux::MSG_MUX_STREAM_CREDIT`). False
/// when the channel refused it.
///
/// The limit is where `stream_stage_send` stops: the end of the send buffer
/// from the acknowledged prefix, or the peer's window if that is nearer.
/// Both only move forward, so it does too.
unsafe fn stream_credit_report(s: &mut QuicState, idx: usize, loc: StreamLoc) -> bool {
    fn sends<const N: usize>(send: &SendHalf<N>, abort: &StreamAbort) -> bool {
        !send.fin && !abort.reset_pending && !abort.reset_emitted
    }
    let conn = &s.conns[idx];
    let (app, open, room, window, end, settled, step) = match loc {
        StreamLoc::Bidi(k) => {
            let st = &conn.bidi_streams[k];
            (
                st.app,
                sends(&st.send, &st.abort),
                st.send.base.saturating_add(BIDI_SEND_BUF as u64),
                st.flow.send_max_data,
                st.send.end(),
                st.send.len == 0,
                (BIDI_SEND_BUF / 4) as u32,
            )
        }
        StreamLoc::Uni(k) => {
            let st = &conn.uni_streams[k];
            (
                st.app,
                st.locally_initiated && sends(&st.send, &st.abort),
                st.send.base.saturating_add(UNI_SEND_BUF as u64),
                st.flow.send_max_data,
                st.send.end(),
                st.send.len == 0,
                (UNI_SEND_BUF / 4) as u32,
            )
        }
    };
    if !open {
        return true;
    }
    let limit = room.min(window) as u32;
    let moved = limit.wrapping_sub(app.credit_told);
    let used_up = app.credit_told == end as u32;
    if app.credit_sent && (moved == 0 || (moved < step && !settled && !used_up)) {
        return true;
    }
    if !mux_emit(
        &*s.syscalls,
        s.app_out,
        mux::MSG_MUX_STREAM_CREDIT,
        session_id(s, idx),
        Some(app.handle),
        &limit.to_le_bytes(),
    ) {
        return false;
    }
    let app = stream_app_mut(&mut s.conns[idx], loc);
    app.credit_told = limit;
    app.credit_sent = true;
    true
}

/// The most a session's send limit is told ahead of what it has sent: an
/// offset modulo 2^32 reads as behind from 2^31 on (`stream_credit::fits`).
const SESSION_CREDIT_MAX: u64 = 0x7FFF_FFFF;

/// Tell the application how far it may send on the session, when the
/// peer's connection window moved (`mux::MSG_MUX_SESSION_CREDIT`). False
/// when the channel refused it.
unsafe fn session_credit_report(s: &mut QuicState, idx: usize) -> bool {
    let conn = &s.conns[idx];
    let left = conn.send_window_left();
    let limit = conn
        .app_sent
        .wrapping_add(left.min(SESSION_CREDIT_MAX) as u32);
    let moved = limit.wrapping_sub(conn.credit_told);
    // A window past the most that can be told moves with every write, and
    // is told again only as the application nears it.
    let step = if left > SESSION_CREDIT_MAX {
        1 << 29
    } else {
        1
    };
    if conn.credit_sent && moved < step {
        return true;
    }
    if !mux_emit(
        &*s.syscalls,
        s.app_out,
        mux::MSG_MUX_SESSION_CREDIT,
        session_id(s, idx),
        None,
        &limit.to_le_bytes(),
    ) {
        return false;
    }
    let conn = &mut s.conns[idx];
    conn.credit_told = limit;
    conn.credit_sent = true;
    true
}

/// Report a refused reliable command, so the application learns its
/// bytes did not go out instead of watching them vanish. `Full` when the
/// application's channel has no room for the report yet.
unsafe fn mux_refuse(s: &mut QuicState, idx: usize, handle: u32) -> Applied {
    let session = session_id(s, idx);
    if mux_emit_refusal(s, session, handle) {
        Applied::Done
    } else {
        Applied::Full
    }
}

/// Emit `MSG_MUX_STREAM_ERROR` for `handle` of `session`; false when the
/// channel refused it. With no application channel there is no one to tell.
unsafe fn mux_emit_refusal(s: &QuicState, session: u32, handle: u32) -> bool {
    let body = [abi::answer::INVALID as i8 as u8];
    s.app_out < 0
        || mux_emit(
            &*s.syscalls,
            s.app_out,
            mux::MSG_MUX_STREAM_ERROR,
            session,
            Some(handle),
            &body,
        )
}

// ---------------------------------------------------------------------
// Application commands (app → quic)
// ---------------------------------------------------------------------

/// The stream an open in this direction would take: its app handle and its
/// QUIC stream id, or None when there is no slot or no peer MAX_STREAMS
/// credit. Nothing is taken yet ([`stream_open_take`]), so an open whose
/// answer finds no room can be planned again.
///
/// A refused open is reported to the application as STATUS_NO_CAPACITY and,
/// where the peer is the limit, a STREAMS_BLOCKED frame tells the peer we
/// wanted one — so a stalled application has a cause on both sides rather
/// than silence.
unsafe fn stream_open_plan(s: &mut QuicState, cid: usize, flags: u8) -> Option<(u32, u64)> {
    let conn = &mut s.conns[cid];
    let is_server = conn.is_server;
    // The local share of each table; the rest is held for the peer's
    // credit.
    if flags & mux::STREAM_FLAG_UNI != 0 {
        if conn.local_uni_opened >= conn.peer_max_streams_uni {
            conn.streams_blocked_uni_pending = true;
            return None;
        }
        let table = &conn.uni_streams;
        let local = table
            .iter()
            .filter(|st| st.allocated && st.locally_initiated);
        if local.count() >= LOCAL_UNI_STREAMS || table.iter().all(|st| st.allocated) {
            return None;
        }
        let id = if is_server {
            next_server_uni_id(conn.next_uni_idx)
        } else {
            next_client_uni_id(conn.next_uni_idx)
        };
        return Some((conn.next_app_handle, id));
    }
    if conn.local_bidi_opened >= conn.peer_max_streams_bidi {
        conn.streams_blocked_bidi_pending = true;
        return None;
    }
    let table = &conn.bidi_streams;
    let local = table
        .iter()
        .filter(|st| st.allocated && st.locally_initiated);
    if local.count() >= LOCAL_BIDI_STREAMS || table.iter().all(|st| st.allocated) {
        return None;
    }
    let id = if is_server {
        next_server_bidi_id(conn.next_bidi_idx)
    } else {
        next_client_bidi_id(conn.next_bidi_idx)
    };
    Some((conn.next_app_handle, id))
}

/// Take the stream `id` that [`stream_open_plan`] named.
unsafe fn stream_open_take(s: &mut QuicState, cid: usize, flags: u8, id: u64) {
    let conn = &mut s.conns[cid];
    if flags & mux::STREAM_FLAG_UNI != 0 {
        if uni_alloc(conn, id, true).is_some() {
            conn.next_uni_idx += 1;
            conn.local_uni_opened = conn.local_uni_opened.saturating_add(1);
        }
    } else if bidi_alloc(conn, id, true).is_some() {
        conn.next_bidi_idx += 1;
        conn.local_bidi_opened = conn.local_bidi_opened.saturating_add(1);
    }
}

/// What became of an application write.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Staged {
    /// On the stream's send buffer.
    Taken,
    /// No room yet — in the send buffer, which frees as the peer
    /// acknowledges, or in a flow-control window the peer will widen.
    Wait,
    /// Never: no such stream, a stream with no send half, or a write
    /// larger than the stream's whole buffer.
    Refused,
}

/// Stage application bytes onto a stream's send buffer.
///
/// All-or-nothing: a write that does not fit whole is taken later or
/// refused, never truncated and never partially applied. Truncating a
/// reliable write is worse than refusing it — the application has no way
/// to learn which suffix was dropped, and the stream carries a silently
/// corrupted message from then on.
unsafe fn stream_stage_send(s: &mut QuicState, cid: usize, handle: u32, data: &[u8]) -> Staged {
    if cid >= MAX_CONNS {
        return Staged::Refused;
    }
    let loc = match locate_handle(&s.conns[cid], handle) {
        Some(l) => l,
        None => return Staged::Refused,
    };
    // Connection-level flow control (RFC 9000 §4.1) applies across every
    // stream, so a write can be refused by the aggregate window even
    // when its own stream has room.
    let conn = &mut s.conns[cid];
    let need = data.len() as u64;
    if conn.send_data_used.saturating_add(need) > conn.send_max_data {
        conn.data_blocked_pending = true;
        return Staged::Wait;
    }
    let staged = match loc {
        StreamLoc::Bidi(k) => {
            let st = &mut conn.bidi_streams[k];
            let window_left = st.flow.send_max_data.saturating_sub(st.send.end());
            if data.len() > BIDI_SEND_BUF {
                Staged::Refused
            } else if need > window_left {
                st.flow.send_blocked_pending = true;
                Staged::Wait
            } else if st.send.stage(data) {
                Staged::Taken
            } else {
                Staged::Wait
            }
        }
        StreamLoc::Uni(k) => {
            let st = &mut conn.uni_streams[k];
            if !st.locally_initiated {
                // A unidirectional stream the PEER opened is receive-only
                // for us; there is no send half to write to.
                Staged::Refused
            } else if data.len() > UNI_SEND_BUF {
                // Larger than the whole buffer: it can never fit.
                Staged::Refused
            } else {
                let window_left = st.flow.send_max_data.saturating_sub(st.send.end());
                if need > window_left {
                    st.flow.send_blocked_pending = true;
                    Staged::Wait
                } else if st.send.stage(data) {
                    Staged::Taken
                } else {
                    Staged::Wait
                }
            }
        }
    };
    if staged == Staged::Taken {
        conn.send_data_used = conn.send_data_used.saturating_add(need);
        s.tlm.bytes_out = s.tlm.bytes_out.wrapping_add(data.len() as u32);
    }
    staged
}

/// Whether the local send half of a stream is closed — finished with a FIN
/// or abandoned with RESET_STREAM — which fixes the stream's final size.
unsafe fn stream_send_closed(s: &QuicState, cid: usize, handle: u32) -> bool {
    if cid >= MAX_CONNS {
        return false;
    }
    let conn = &s.conns[cid];
    match locate_handle(conn, handle) {
        Some(StreamLoc::Bidi(k)) => {
            let st = &conn.bidi_streams[k];
            st.send.fin || st.abort.reset_pending || st.abort.reset_emitted
        }
        Some(StreamLoc::Uni(k)) => {
            let st = &conn.uni_streams[k];
            st.send.fin || st.abort.reset_pending || st.abort.reset_emitted
        }
        None => false,
    }
}

/// Mark a stream's local send half finished, so a STREAM frame with FIN
/// goes out once its buffer drains.
unsafe fn stream_fin_local(s: &mut QuicState, cid: usize, handle: u32) -> bool {
    if cid >= MAX_CONNS {
        return false;
    }
    match locate_handle(&s.conns[cid], handle) {
        Some(StreamLoc::Bidi(k)) => {
            s.conns[cid].bidi_streams[k].send.fin = true;
            true
        }
        Some(StreamLoc::Uni(k)) => {
            if !s.conns[cid].uni_streams[k].locally_initiated {
                return false;
            }
            s.conns[cid].uni_streams[k].send.fin = true;
            true
        }
        None => false,
    }
}

/// Queue a RESET_STREAM carrying the application's opaque error code,
/// discarding whatever was still buffered for that stream. What was never
/// sent is no part of the stream's final size, and the connection window it
/// had taken is given back.
unsafe fn stream_reset_local(s: &mut QuicState, cid: usize, handle: u32, app_error: u64) -> bool {
    if cid >= MAX_CONNS {
        return false;
    }
    match locate_handle(&s.conns[cid], handle) {
        Some(StreamLoc::Bidi(k)) => {
            let conn = &mut s.conns[cid];
            let st = &mut conn.bidi_streams[k];
            st.abort.reset_pending = true;
            st.abort.reset_error = app_error;
            let unsent = st.send.end().saturating_sub(st.send.sent);
            st.send.abandon();
            conn.send_data_used = conn.send_data_used.saturating_sub(unsent);
            true
        }
        Some(StreamLoc::Uni(k)) => {
            let conn = &mut s.conns[cid];
            let st = &mut conn.uni_streams[k];
            if !st.locally_initiated {
                return false;
            }
            st.abort.reset_pending = true;
            st.abort.reset_error = app_error;
            let unsent = st.send.end().saturating_sub(st.send.sent);
            st.send.abandon();
            conn.send_data_used = conn.send_data_used.saturating_sub(unsent);
            true
        }
        None => false,
    }
}

/// Queue a STOP_SENDING carrying the application's opaque error code.
unsafe fn stream_stop_local(s: &mut QuicState, cid: usize, handle: u32, app_error: u64) -> bool {
    if cid >= MAX_CONNS {
        return false;
    }
    match locate_handle(&s.conns[cid], handle) {
        Some(StreamLoc::Bidi(k)) => {
            let st = &mut s.conns[cid].bidi_streams[k];
            st.abort.stop_pending = true;
            st.abort.stop_error = app_error;
            true
        }
        Some(StreamLoc::Uni(k)) => {
            let st = &mut s.conns[cid].uni_streams[k];
            if st.locally_initiated {
                // Our own unidirectional stream: nothing is arriving on
                // it to ask the peer to stop.
                return false;
            }
            st.abort.stop_pending = true;
            st.abort.stop_error = app_error;
            true
        }
        None => false,
    }
}

/// Record that the application has consumed `bytes` from a stream, and
/// advance the receive windows if that has opened enough room to be
/// worth a frame.
///
/// This and a peer's reset are all that move MAX_STREAM_DATA and MAX_DATA.
/// The transport does not invent credit on the application's behalf: doing
/// so would advertise buffer space that the application has not actually
/// freed, and the peer would fill it. A stream that has ended has no window
/// left to move, but the connection's is still owed its bytes.
unsafe fn stream_ack_credit(s: &mut QuicState, cid: usize, handle: u32, bytes: u32) {
    let conn = &mut s.conns[cid];
    let n = u64::from(bytes);
    let (delivered, reset, flow) = match locate_handle(conn, handle) {
        Some(StreamLoc::Bidi(k)) => {
            let st = &mut conn.bidi_streams[k];
            let got = st.recv.taken();
            (got, st.abort.recv_reset, &mut st.flow)
        }
        Some(StreamLoc::Uni(k)) => {
            let st = &mut conn.uni_streams[k];
            let got = st.recv.taken();
            (got, st.abort.recv_reset, &mut st.flow)
        }
        None => {
            conn.credit_received(n);
            return;
        }
    };
    let owed = delivered.saturating_sub(flow.recv_consumed);
    flow.recv_consumed = flow.recv_consumed.saturating_add(n.min(owed));
    // Advance by a whole window once the application is half way through
    // one — one frame per window rather than one per read.
    if !reset
        && flow.recv_consumed + LOCAL_STREAM_WINDOW / FLOW_UPDATE_DIVISOR >= flow.recv_max_data
    {
        flow.recv_max_data = flow.recv_consumed.saturating_add(LOCAL_STREAM_WINDOW);
        flow.recv_max_data_tx_pending = true;
    }
    conn.credit_received(n);
}

const _: () = assert!(MAX_CONNS <= 255);

/// List the slots whose connection is not `Idle` (`live_slots`, `live_n`).
/// One pass over the table's phases, for the sweeps that follow to walk
/// the live connections only.
unsafe fn index_live(s: &mut QuicState) {
    let mut n = 0;
    let mut i = 0;
    while i < MAX_CONNS {
        if s.conns[i].phase != ConnPhase::Idle {
            s.live_slots[n] = i as u8;
            n += 1;
        }
        i += 1;
    }
    s.live_n = n as u8;
}

/// Datagrams read from `net_in` in one step when `rx_budget` is not
/// given: what the `ip` module hands up in one step (its own frame
/// budget), so a burst for several connections is read in one step.
pub const RX_BUDGET_DEFAULT: u8 = 32;

/// Largest number of application commands consumed in one step.
///
/// Bounded rather than unbounded so one busy application cannot starve
/// the packet path, and more than one so a protocol whose connection
/// preamble opens several streams before it can speak does not pay a
/// scheduler round trip per stream.
const MUX_CMDS_PER_STEP: usize = 8;

/// What became of an application command.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Applied {
    /// Applied, refused with an answer, or for no session: done with.
    Done,
    /// A stream write its peer has made no room for yet.
    NoRoom,
    /// Its answer finds `app_out` full. Nothing was applied.
    Full,
}

/// Drain up to [`MUX_CMDS_PER_STEP`] application commands.
///
/// A write a session has no room for is held by that session
/// (`QuicConnection::app_held`) and offered again each step, so one
/// session whose peer is slow to acknowledge or widen its window never
/// stops another session's commands. Only a command ordered behind such a
/// hold — a further write, or a close, for the same session — waits at the
/// head of `app_in` until the hold applies, and one whose answer finds
/// `app_out` full waits there for the application to read.
unsafe fn mux_pump_upstream(s: &mut QuicState) {
    let sys = &*s.syscalls;
    let mut k = 0;
    while k < usize::from(s.live_n) {
        let cid = usize::from(s.live_slots[k]);
        if s.conns[cid].app_held {
            let held = s.conns[cid].app_held_payload;
            let (mt, n) = (
                s.conns[cid].app_held_type,
                usize::from(s.conns[cid].app_held_len),
            );
            let applied = mux_apply_command(s, cid, mt, &held[..n]);
            let now = dev_millis(sys);
            let conn = &mut s.conns[cid];
            match applied {
                Applied::Done => {
                    conn.app_held = false;
                    conn.app_stall_ms = now
                        .saturating_sub(conn.app_held_since_ms)
                        .saturating_sub(HELD_WRITE_PACE_MS);
                }
                Applied::NoRoom => {}
                // The application's own channel is what it waits for: no
                // stall of the peer's.
                Applied::Full => {
                    conn.app_held_since_ms = now.saturating_sub(conn.app_stall_ms);
                }
            }
        }
        k += 1;
    }
    if let Some((session, handle)) = s.app_refusal {
        if !mux_emit_refusal(s, session, handle) {
            return;
        }
        s.app_refusal = None;
    }
    if s.app_cmd_held {
        let held = s.app_cmd_held_payload;
        let (mt, n) = (s.app_cmd_held_type, s.app_cmd_held_len);
        if !mux_offer_command(s, mt, &held[..n]) {
            return;
        }
        s.app_cmd_held = false;
    }
    let mut budget = 0usize;
    while budget < MUX_CMDS_PER_STEP {
        budget += 1;
        if !drained_for_app_in(s) {
            return;
        }
        let p = (sys.channel_poll)(s.app_in, POLL_IN);
        if p <= 0 || (p as u32 & POLL_IN) == 0 {
            return;
        }
        // Largest frame we accept on this surface. The
        // alignment-preserving reader drains any payload beyond this so
        // an oversize frame can neither desync the FIFO (its tail being
        // mis-parsed as the next header) nor be silently truncated.
        let mut buf = [0u8; NET_FRAME_HDR + APP_HELD_MAX];
        let (mt, plen, full_plen) =
            net_read_frame_sized(sys, s.app_in, buf.as_mut_ptr(), buf.len());
        if plen == 0 && full_plen == 0 {
            return;
        }
        if plen < full_plen {
            // Oversize reliable write: the reader already drained the
            // tail to stay frame-aligned. Refuse the whole frame rather
            // than act on a truncated prefix.
            let m = b"[quic] mux frame over max - rejected";
            dev_log(sys, 2, m.as_ptr(), m.len());
            let payload = &buf[NET_FRAME_HDR..NET_FRAME_HDR + plen];
            if mt == mux::CMD_MUX_STREAM_SEND && plen >= mux::STREAM_DATA_PREFIX {
                if let Some(cid) = payload_session(s, payload) {
                    // Refused, and counted: the application did.
                    let n = (full_plen - mux::STREAM_DATA_PREFIX) as u32;
                    s.conns[cid].app_sent = s.conns[cid].app_sent.wrapping_add(n);
                    let of = (mux::session_id(payload), mux::stream_id(payload));
                    if !mux_emit_refusal(s, of.0, of.1) {
                        s.app_refusal = Some(of);
                        return;
                    }
                }
            }
            continue;
        }
        let payload = &buf[NET_FRAME_HDR..NET_FRAME_HDR + plen];
        if !mux_offer_command(s, mt, payload) {
            s.app_cmd_held_payload[..plen].copy_from_slice(payload);
            s.app_cmd_held_type = mt;
            s.app_cmd_held_len = plen;
            s.app_cmd_held = true;
            return;
        }
    }
    // The step's command budget is spent: what the application wrote
    // beyond it is read at the next step, which nothing else would cause.
    let p = (sys.channel_poll)(s.app_in, POLL_IN);
    if p > 0 && (p as u32 & POLL_IN) != 0 {
        dev_wake_self(sys);
    }
}

/// Offer one command read from `app_in`. False only when it must wait at
/// the head: it is a write or a close for a session that already holds a
/// write, and order within a session is the contract's promise, or its
/// answer has nowhere to go yet. A write with no room for a session holding
/// none is taken into the session's hold, and the command is done with.
///
/// A command for a session that has ended, or that its application has
/// closed, goes nowhere. The one exception is a close at once, which cuts an
/// orderly one short.
unsafe fn mux_offer_command(s: &mut QuicState, mt: u8, payload: &[u8]) -> bool {
    let Some(cid) = payload_session(s, payload) else {
        return true;
    };
    if s.conns[cid].close_flush_by_ms != 0 {
        let at_once = mt == mux::CMD_MUX_SESSION_CLOSE
            && matches!(mux::session_close_parts(payload), Some((_, r, _)) if r != mux::STATUS_OK);
        if !at_once {
            return true;
        }
    }
    let ordered = matches!(mt, mux::CMD_MUX_STREAM_SEND | mux::CMD_MUX_STREAM_CLOSE);
    if ordered && s.conns[cid].app_held {
        return false;
    }
    if mt == mux::CMD_MUX_STREAM_RESET {
        // The reset discards what the stream holds, the held write with
        // it (RFC 9000 §19.4).
        let conn = &mut s.conns[cid];
        if conn.app_held && payload.len() >= mux::STREAM_DATA_PREFIX {
            let held = &conn.app_held_payload[..mux::STREAM_DATA_PREFIX];
            if held[mux::SESSION_ID_BYTES..]
                == payload[mux::SESSION_ID_BYTES..mux::STREAM_DATA_PREFIX]
            {
                let n = usize::from(conn.app_held_len).saturating_sub(mux::STREAM_DATA_PREFIX);
                conn.app_sent = conn.app_sent.wrapping_add(n as u32);
                conn.app_held = false;
            }
        }
    }
    match mux_apply_command(s, cid, mt, payload) {
        Applied::Done => {
            if mt == mux::CMD_MUX_STREAM_SEND {
                // Room at once: no stall is running.
                s.conns[cid].app_stall_ms = 0;
            }
            true
        }
        Applied::Full => false,
        Applied::NoRoom => {
            let now = dev_millis(&*s.syscalls);
            let conn = &mut s.conns[cid];
            conn.app_held_payload[..payload.len()].copy_from_slice(payload);
            conn.app_held_type = mt;
            conn.app_held_len = payload.len() as u16;
            conn.app_held_since_ms = now.saturating_sub(conn.app_stall_ms);
            conn.app_held = true;
            true
        }
    }
}

/// The connection a command's session names, while that session lives. An
/// id whose slot has moved on to another session, or whose connection has
/// ended, names none: the application was told, or is about to be, by
/// `MSG_MUX_SESSION_CLOSED`.
fn payload_session(s: &QuicState, payload: &[u8]) -> Option<usize> {
    if payload.len() < mux::SESSION_ID_BYTES {
        return None;
    }
    let id = mux::session_id(payload);
    let cid = (id & 0xFF) as usize;
    let live = cid < MAX_CONNS
        && session_id(s, cid) == id
        && matches!(
            s.conns[cid].phase,
            ConnPhase::Handshaking | ConnPhase::Established
        );
    live.then_some(cid)
}

/// Apply one decoded application command to connection `cid`, whose session
/// its payload names.
unsafe fn mux_apply_command(s: &mut QuicState, cid: usize, mt: u8, payload: &[u8]) -> Applied {
    let sys = &*s.syscalls;
    // Stream-scoped commands share a prefix; decode it once.
    let handle = if payload.len() >= mux::STREAM_DATA_PREFIX {
        mux::stream_id(payload)
    } else {
        0
    };
    match mt {
        mux::CMD_MUX_STREAM_OPEN => {
            let flags = payload
                .get(mux::SESSION_ID_BYTES)
                .copied()
                .unwrap_or(mux::STREAM_FLAG_BIDI);
            // Answered first and taken second: an answer with nowhere to go
            // leaves the open as if it had not been read.
            let planned = stream_open_plan(s, cid, flags);
            let mut body = [0u8; mux::STREAM_OPENED_BODY];
            body[1] = flags | mux::STREAM_FLAG_LOCAL_INIT;
            let opened = match planned {
                Some((h, quic_id)) => {
                    body[0] = mux::STATUS_OK;
                    body[2..10].copy_from_slice(&quic_id.to_le_bytes());
                    h
                }
                None => {
                    body[0] = mux::STATUS_NO_CAPACITY;
                    0
                }
            };
            let answered = s.app_out < 0
                || mux_emit(
                    sys,
                    s.app_out,
                    mux::MSG_MUX_STREAM_OPENED,
                    session_id(s, cid),
                    Some(opened),
                    &body,
                );
            if !answered {
                return Applied::Full;
            }
            if let Some((_, quic_id)) = planned {
                stream_open_take(s, cid, flags, quic_id);
            }
        }
        mux::CMD_MUX_STREAM_SEND => {
            if payload.len() < mux::STREAM_DATA_PREFIX {
                return Applied::Done;
            }
            // A held write whose connection has ended goes nowhere: the
            // application is told by MSG_MUX_SESSION_CLOSED.
            if !matches!(
                s.conns[cid].phase,
                ConnPhase::Handshaking | ConnPhase::Established
            ) {
                return Applied::Done;
            }
            // A quiesced connection takes no new application bytes: the
            // write waits, as one with no room does, and applies once the
            // quiesce lifts.
            if s.conns[cid].cont_quiesce != Quiesce::No {
                return Applied::NoRoom;
            }
            let data = &payload[mux::STREAM_DATA_PREFIX..];
            // Bytes for a send half that is closed can never be sent: its
            // final size is fixed (RFC 9000 §4.5).
            let staged = if stream_send_closed(s, cid, handle) {
                Staged::Refused
            } else {
                stream_stage_send(s, cid, handle, data)
            };
            match staged {
                Staged::Taken => {}
                // Held by the caller and applied once there is room.
                Staged::Wait => return Applied::NoRoom,
                // Never silently dropped: the application is told.
                Staged::Refused => {
                    if mux_refuse(s, cid, handle) == Applied::Full {
                        return Applied::Full;
                    }
                }
            }
            let conn = &mut s.conns[cid];
            conn.app_sent = conn.app_sent.wrapping_add(data.len() as u32);
        }
        mux::CMD_MUX_STREAM_CLOSE => {
            if payload.len() < mux::STREAM_DATA_PREFIX {
                return Applied::Done;
            }
            if !stream_fin_local(s, cid, handle) {
                return mux_refuse(s, cid, handle);
            }
        }
        mux::CMD_MUX_STREAM_RESET => {
            if payload.len() < mux::STREAM_DATA_PREFIX + mux::STREAM_APP_ERROR_BODY {
                return Applied::Done;
            }
            let app_error = le::u64_at(&payload[mux::STREAM_DATA_PREFIX..], 0).unwrap_or(0);
            if !stream_reset_local(s, cid, handle, app_error) {
                return mux_refuse(s, cid, handle);
            }
        }
        mux::CMD_MUX_STREAM_STOP_SENDING => {
            if payload.len() < mux::STREAM_DATA_PREFIX + mux::STREAM_APP_ERROR_BODY {
                return Applied::Done;
            }
            let app_error = le::u64_at(&payload[mux::STREAM_DATA_PREFIX..], 0).unwrap_or(0);
            if !stream_stop_local(s, cid, handle, app_error) {
                return mux_refuse(s, cid, handle);
            }
        }
        mux::CMD_MUX_STREAM_ACK => {
            if payload.len() < mux::STREAM_DATA_PREFIX + 4 {
                return Applied::Done;
            }
            let n = u32::from_le_bytes([
                payload[mux::STREAM_DATA_PREFIX],
                payload[mux::STREAM_DATA_PREFIX + 1],
                payload[mux::STREAM_DATA_PREFIX + 2],
                payload[mux::STREAM_DATA_PREFIX + 3],
            ]);
            stream_ack_credit(s, cid, handle, n);
        }
        mux::CMD_MUX_DATAGRAM_SEND => {
            let Some((_, key, data)) = mux::datagram_send_parts(payload) else {
                return Applied::Done;
            };
            // Available on every session. The size the application was told
            // is enforced and the payload is never inspected.
            let conn = &mut s.conns[cid];
            let max = usize::from(conn.max_datagram());
            if max == 0 || data.len() > max {
                s.dgrams_unsent = s.dgrams_unsent.wrapping_add(1);
                return Applied::Done;
            }
            // 0 is never.
            conn.dgram_used_ms = dev_millis(sys).max(1);
            if conn.dgram_tx.put(key, data) {
                s.dgrams_unsent = s.dgrams_unsent.wrapping_add(1);
            }
            s.tlm.bytes_out = s.tlm.bytes_out.wrapping_add(data.len() as u32);
        }
        mux::CMD_MUX_SESSION_CLOSE => {
            let Some((_, reason, code)) = mux::session_close_parts(payload) else {
                return Applied::Done;
            };
            // The largest code the frame carries (RFC 9000 §16).
            let code = code.min((1 << 62) - 1);
            let conn = &mut s.conns[cid];
            if reason == mux::STATUS_OK {
                // In order: the close goes once everything sent before it
                // has arrived, or its time is up (`close_flush_over`).
                conn.close_error = code;
                conn.close_flush_by_ms =
                    dev_millis(sys).saturating_add(u64::from(mux::SESSION_CLOSE_FLUSH_MS));
            } else {
                conn.close_for_app(code);
            }
        }
        _ => {}
    }
    Applied::Done
}

/// The transparent (no-ALPN) byte-stream surface: log inbound bytes,
/// echo them back on the server, and forward them to `app_out` with
/// net_proto MSG_DATA framing.
///
/// Kept apart from the mux path on purpose. It is one raw stream with no
/// session or stream identity of its own, so it has nothing to say on a
/// contract built around both.
unsafe fn legacy_stream_forward(s: &mut QuicState, idx: usize) {
    let sys = &*s.syscalls;
    let n = s.conns[idx].stream_recv_buf_len;
    if n == 0 {
        return;
    }
    // The application's bytes go to the application and nowhere else:
    // the log carries their count. A delivery the channel cannot take now
    // leaves them in the receive buffer, where a full buffer withholds
    // the acknowledgement of what would overrun it, so the peer sends
    // that again rather than the bytes being dropped.
    if s.app_out >= 0 {
        let mut frame = [0u8; 1600];
        if 3 + n > frame.len() {
            s.conns[idx].stream_recv_buf_len = 0;
            return;
        }
        frame[0] = 0x02;
        frame[1] = n as u8;
        frame[2] = (n >> 8) as u8;
        core::ptr::copy_nonoverlapping(
            s.conns[idx].stream_recv_buf.as_ptr(),
            frame.as_mut_ptr().add(3),
            n,
        );
        if (sys.channel_write)(s.app_out, frame.as_ptr(), 3 + n) != (3 + n) as i32 {
            return;
        }
        s.tlm.bytes_in = s.tlm.bytes_in.wrapping_add(n as u32);
    }
    let mut log_buf = [0u8; 48];
    let prefix = b"[quic] stream rx bytes=";
    log_buf[..prefix.len()].copy_from_slice(prefix);
    let p = prefix.len() + fmt_u32_raw(log_buf.as_mut_ptr().add(prefix.len()), n as u32);
    dev_log(sys, 4, log_buf.as_ptr(), p);
    if s.conns[idx].is_server {
        let conn = &mut s.conns[idx];
        let to_copy = n.min(conn.stream_send.space());
        let echo = conn.stream_recv_buf;
        let _ = conn.stream_send.stage(&echo[..to_copy]);
    }
    s.conns[idx].stream_recv_buf_len = 0;
}

unsafe fn discard_bytes(sys: &SyscallTable, ch: i32, mut count: usize) {
    let mut buf = [0u8; 64];
    while count > 0 {
        let take = if count < 64 { count } else { 64 };
        (sys.channel_read)(ch, buf.as_mut_ptr(), take);
        count -= take;
    }
}

/// Module-scope telemetry: emit cumulative `bytes_in` / `bytes_out` counters to
/// the `observe` collector when the telemetry port is wired (no-op otherwise),
/// at a ~5s wallclock cadence while its counters move. Metric ids follow `[observability].metrics`
/// order: 0 = bytes_in, 1 = bytes_out, 2 = datagrams_unsent, 3 =
/// datagrams_unread. Counter semantics are monotonic, so the deltas are NOT
/// reset here.
#[inline(never)]
unsafe fn maybe_emit_telemetry(s: &mut QuicState) {
    let sys = &*s.syscalls;
    // Ring-based emission: zero-cost when no consumer is subscribed.
    let now = dev_millis(sys);
    if now.wrapping_sub(s.tlm_last_ms) < 5000 {
        return;
    }
    s.tlm_last_ms = now;
    s.beat_mark = beat_mark(s);
    // Bounded state beat, telemetry-wired or not, written while the
    // endpoint's counters move (`quic_arm` arms it only then). Endpoint id,
    // conn count, refusals, and the ingress counter only.
    {
        let mut active: u32 = 0;
        let mut i = 0;
        while i < MAX_CONNS {
            if s.conns[i].phase != ConnPhase::Idle {
                active += 1;
            }
            i += 1;
        }
        // Its text, and fourteen numbers of ten digits.
        let mut l = [0u8; 256];
        let msg = b"[quic] hb ep=";
        l[..13].copy_from_slice(msg);
        let mut pos = 13;
        pos += fmt_u32_raw(l.as_mut_ptr().add(pos), s.endpoint.ep_id() as u32);
        l[pos..pos + 6].copy_from_slice(b" conns");
        pos += 6;
        l[pos] = b'=';
        pos += 1;
        pos += fmt_u32_raw(l.as_mut_ptr().add(pos), active);
        l[pos..pos + 4].copy_from_slice(b" rx=");
        pos += 4;
        pos += fmt_u32_raw(l.as_mut_ptr().add(pos), s.tlm.bytes_in);
        l[pos..pos + 5].copy_from_slice(b" ref=");
        pos += 5;
        pos += fmt_u32_raw(l.as_mut_ptr().add(pos), s.refused_conns);
        l[pos..pos + 7].copy_from_slice(b" stray=");
        pos += 7;
        pos += fmt_u32_raw(l.as_mut_ptr().add(pos), s.stray_dgrams);
        l[pos..pos + 5].copy_from_slice(b" ovr=");
        pos += 5;
        pos += fmt_u32_raw(l.as_mut_ptr().add(pos), s.rx_overrun);
        l[pos..pos + 5].copy_from_slice(b" rst=");
        pos += 5;
        pos += fmt_u32_raw(l.as_mut_ptr().add(pos), s.resets_sent);
        l[pos..pos + 9].copy_from_slice(b" cidfail=");
        pos += 9;
        pos += fmt_u32_raw(l.as_mut_ptr().add(pos), s.rng_cid_fail);
        l[pos..pos + 5].copy_from_slice(b" fcs=");
        pos += 5;
        pos += fmt_u32_raw(l.as_mut_ptr().add(pos), u32::from(s.fc_max_state));
        l[pos..pos + 5].copy_from_slice(b" fcu=");
        pos += 5;
        pos += fmt_u32_raw(l.as_mut_ptr().add(pos), s.fc_max_us);
        l[pos..pos + 5].copy_from_slice(b" fcd=");
        pos += 5;
        pos += fmt_u32_raw(l.as_mut_ptr().add(pos), s.fc_max_drain_us);
        l[pos..pos + 8].copy_from_slice(b" rstall=");
        pos += 8;
        pos += fmt_u32_raw(l.as_mut_ptr().add(pos), s.reservation_exhausted_stall);
        l[pos..pos + 10].copy_from_slice(b" dgunsent=");
        pos += 10;
        pos += fmt_u32_raw(l.as_mut_ptr().add(pos), s.dgrams_unsent);
        l[pos..pos + 10].copy_from_slice(b" dgunread=");
        pos += 10;
        pos += fmt_u32_raw(l.as_mut_ptr().add(pos), s.dgrams_unread);
        dev_log(sys, 3, l.as_ptr(), pos);
    }
    if !dev_telemetry_enabled(sys) {
        return;
    }
    let me = dev_self_index(sys);
    if me < 0 {
        return;
    }
    let midx = me as u16;
    let t = dev_micros(sys);
    let counter = abi::contracts::telemetry::METRIC_COUNTER;
    dev_telemetry_metric(sys, -1, midx, t, counter, 0, s.tlm.bytes_in as u64);
    dev_telemetry_metric(sys, -1, midx, t, counter, 1, s.tlm.bytes_out as u64);
    dev_telemetry_metric(sys, -1, midx, t, counter, 2, u64::from(s.dgrams_unsent));
    dev_telemetry_metric(sys, -1, midx, t, counter, 3, u64::from(s.dgrams_unread));
}

/// Head-sampling decision for a new `quic.connection` root, drawn
/// deterministically from the (random) minted trace id and compared to
/// `permille`. Returns the W3C trace-flags to stamp. Mirrors ip/dns.
#[inline(always)]
fn ingress_sample_decision(permille: u16, trace_id: &[u8; 16]) -> u8 {
    let draw = u16::from_le_bytes([trace_id[0], trace_id[1]]) % 1000;
    if draw < permille {
        abi::contracts::telemetry::TRACE_FLAGS_SAMPLED
    } else {
        0
    }
}

/// Emit the finished `quic.connection` span (name_id 0, SERVER kind) for a
/// server-accepted connection, then clear its pending marker (idempotent — safe
/// to call at every close path). No-op for client conns, an already-emitted
/// span, an unsampled connection, or an unwired telemetry port. The sample-bit
/// test runs before the clock read so an unsampled conn does no work.
#[inline(never)]
unsafe fn emit_conn_span(s: &mut QuicState, idx: usize) {
    if !s.conns[idx].is_server || s.conns[idx].span_start_us == 0 {
        return;
    }
    let flags = s.conns[idx].sampled_flags;
    let start = s.conns[idx].span_start_us;
    s.conns[idx].span_start_us = 0; // mark emitted before any early return
    if flags & abi::contracts::telemetry::TRACE_FLAGS_SAMPLED == 0
        || !dev_telemetry_enabled(&*s.syscalls)
    {
        return;
    }
    let trace_id = s.conns[idx].trace_id;
    let span_id = s.conns[idx].span_id;
    let sys = &*s.syscalls;
    let me = dev_self_index(sys);
    if me < 0 {
        return;
    }
    let end_raw = dev_micros(sys);
    let end = if end_raw < start { start } else { end_raw };
    let ctx = abi::contracts::telemetry::SpanContext {
        trace_id,
        span_id,
        parent_id: [0u8; 8], // quic is the ingress for this connection → root
        flags,
    };
    let span = abi::contracts::telemetry::Span {
        name_id: 0, // quic.connection
        kind: abi::contracts::telemetry::SPAN_SERVER,
        status: abi::contracts::telemetry::STATUS_OK,
        start_micros: start,
        end_micros: end,
    };
    dev_telemetry_span(sys, -1, me as u16, &span, &ctx);
}

/// Server at capacity: answer a client Initial with a stateless
/// CONNECTION_REFUSED close, sealed under the Initial keys every client can
/// derive from its own DCID (RFC 9001 §5.2), holding no state. The refusal
/// is what makes the connection ceiling a bounded envelope rather than a
/// hang (RFC 9000 §5.2.2 permits a stateless close for an unwanted
/// connection attempt).
/// The stateless reset token of connection ID `cid` (RFC 9000 §10.3.2):
/// the first 16 bytes of HMAC-SHA-256 over it under the instance's reset
/// secret, so the token needs no state beyond the secret.
unsafe fn reset_token_for(s: &QuicState, cid: &[u8]) -> [u8; 16] {
    let mut tag = [0u8; 32];
    hmac(HashAlg::Sha256, &s.reset_secret, cid, &mut tag);
    let mut token = [0u8; 16];
    token.copy_from_slice(&tag[..16]);
    token
}

/// Answer a short-header datagram (`dlen` bytes, first bytes in `head`)
/// that names no connection with a stateless reset (RFC 9000 §10.3): the
/// peer may hold a connection this endpoint has forgotten, and the token
/// of the ID it used tells it so. Shorter than the datagram that drew it,
/// so two endpoints resetting each other converge rather than loop, and
/// never for one too short to be a reset itself.
unsafe fn emit_stateless_reset(
    s: &mut QuicState,
    ip: &[u8; 16],
    port: u16,
    head: &[u8],
    dlen: usize,
) {
    let cid_len = if s.mode == 1 && s.cid_route_on {
        CID_ROUTE_LEN
    } else {
        8
    };
    if head.is_empty() || head[0] & 0x80 != 0 || head.len() < 1 + cid_len {
        return;
    }
    if dlen <= STATELESS_RESET_MIN {
        return;
    }
    let len = STATELESS_RESET_LEN.min(dlen - 1);
    let token = reset_token_for(s, &head[1..1 + cid_len]);
    let sys = &*s.syscalls;
    let mut pkt = [0u8; STATELESS_RESET_LEN];
    if dev_csprng_fill(sys, pkt.as_mut_ptr(), len - 16) < 0 {
        return;
    }
    pkt[0] = 0x40 | (pkt[0] & 0x3F);
    pkt[len - 16..len].copy_from_slice(&token);
    let peer = PeerAddr { ip: *ip, port };
    let _ = send_datagram(
        sys,
        s.net_out,
        &s.endpoint,
        &[],
        &peer,
        &pkt[..len],
        &mut s.net_scratch,
    );
    s.resets_sent = s.resets_sent.wrapping_add(1);
}

/// Refuse the Initial whose first bytes are `dgram` (a datagram of `dlen`
/// bytes in all) without allocating: a CONNECTION_REFUSED Initial under
/// the client's own keys, padded to the datagram that drew it so the
/// refusal path amplifies nothing (RFC 9000 §8.1 allows three times; this
/// one gives back exactly what it was sent).
unsafe fn emit_stateless_refusal(
    s: &mut QuicState,
    ip: &[u8; 16],
    port: u16,
    dgram: &[u8],
    dlen: usize,
) {
    // Only a long-header v1 Initial earns a reply; anything else is stray
    // traffic and stays dropped.
    if dgram.len() < 7 || dgram[0] & 0xF0 != 0xC0 {
        return;
    }
    if dgram[1..5] != [0, 0, 0, 1] {
        return;
    }
    let dcid_len = dgram[5] as usize;
    if dcid_len == 0 || dcid_len > MAX_CID_LEN || 6 + dcid_len + 1 > dgram.len() {
        return;
    }
    let dcid = &dgram[6..6 + dcid_len];
    let scid_off = 6 + dcid_len;
    let scid_len = dgram[scid_off] as usize;
    if scid_len > MAX_CID_LEN || scid_off + 1 + scid_len > dgram.len() {
        return;
    }
    let scid = &dgram[scid_off + 1..scid_off + 1 + scid_len];

    let (_client, server) = derive_initial_keys(dcid);
    let hp = Aes128Hp::new(&server.hp);
    // 0x02 CONNECTION_REFUSED, no offending frame, no reason phrase — the
    // code is the whole message. The rest of the payload is PADDING up to
    // the triggering datagram's length, never beyond one datagram.
    let mut close = [0u8; QUIC_DGRAM_MAX];
    let n = build_connection_close(0x02, 0, &[], false, &mut close);
    if n == 0 {
        return;
    }
    let target = dlen.min(QUIC_DGRAM_MAX);
    let mut pkt = [0u8; QUIC_DGRAM_MAX];
    // Our DCID is the client's SCID; our SCID echoes the client's DCID, as a
    // server's first Initial does before it chooses its own.
    let prot = PacketProtection {
        keys: &server,
        hp: &hp,
        pn: 0,
        pn_len: 1,
    };
    let mut payload_len = n;
    let mut m = build_initial_packet(&prot, scid, dcid, &[], &close[..payload_len], &mut pkt);
    if m == 0 {
        return;
    }
    // Pad by the shortfall; a length field that grew a byte is taken back
    // on the second pass.
    let mut pass = 0;
    while pass < 2 && m < target {
        payload_len = (payload_len + (target - m)).min(QUIC_DGRAM_MAX - 64);
        m = build_initial_packet(&prot, scid, dcid, &[], &close[..payload_len], &mut pkt);
        if m == 0 {
            return;
        }
        pass += 1;
    }
    if m > target && payload_len > n {
        payload_len -= (m - target).min(payload_len - n);
        m = build_initial_packet(&prot, scid, dcid, &[], &close[..payload_len], &mut pkt);
        if m == 0 {
            return;
        }
    }
    let sys = &*s.syscalls;
    let peer = PeerAddr { ip: *ip, port };
    let _ = send_datagram(
        sys,
        s.net_out,
        &s.endpoint,
        &[],
        &peer,
        &pkt[..m],
        &mut s.net_scratch,
    );
    s.refused_conns = s.refused_conns.wrapping_add(1);
    // Bounded evidence: log the 1st, 2nd, 4th, 8th… refusal, so a flood of
    // refused dials cannot flood the log while the count stays observable.
    if s.refused_conns & (s.refused_conns - 1) == 0 {
        dev_log(sys, 2, b"[quic] conn refused (table full)".as_ptr(), 31);
    }
}

/// Emit one datagram (`CMD_DG_SEND_TO`) to `peer` via the shared
/// `datagram_endpoint` core. A peer dialled by name has no address until
/// it answers: until then the datagram goes out under the name and the
/// provider resolves it (dropping the datagram while it does, which the
/// Initial's retransmit covers); once the connection has learned the
/// address its packets arrive from, that address is used. A server always
/// answers an address it has, and passes no name.
///
/// Returns `true` iff the whole frame was accepted (all-or-nothing write),
/// and `false` until the endpoint is bound. Callers holding reliable
/// control state (PATH_CHALLENGE / PATH_RESPONSE / NEW_CONNECTION_ID) MUST
/// keep that state pending until this returns `true`, so a backpressured
/// write is retried, not lost.
#[must_use]
unsafe fn send_datagram(
    sys: &SyscallTable,
    net_out: i32,
    ep: &DatagramEndpoint,
    peer_name: &[u8],
    peer: &PeerAddr,
    bytes: &[u8],
    scratch: &mut [u8; NET_BUF_SIZE],
) -> bool {
    if !peer.has_address() && !peer_name.is_empty() {
        let to = DgPeer::Name {
            name: peer_name,
            port: peer.port,
        };
        return ep.send_to(sys, net_out, to, bytes, scratch.as_mut_ptr(), NET_BUF_SIZE) != 0;
    }
    // An IPv6 peer goes out as `af = 6`; an IPv4 one (held IPv4-mapped) as
    // `af = 4`, its octets wire order.
    let Some(v4) = ip_v4_of(&peer.ip) else {
        let to = DgPeer::V6 {
            addr: &peer.ip,
            port: peer.port,
        };
        return ep.send_to(sys, net_out, to, bytes, scratch.as_mut_ptr(), NET_BUF_SIZE) != 0;
    };
    let dst_ip = u32::from_be_bytes(v4);
    let to = DgPeer::V4 {
        ip: dst_ip,
        port: peer.port,
    };
    ep.send_to(sys, net_out, to, bytes, scratch.as_mut_ptr(), NET_BUF_SIZE) != 0
}

// ---------------------------------------------------------------------
// Connection allocation / lookup
// ---------------------------------------------------------------------

/// A connection lookup that found none.
const NO_CONN: i32 = -1;

/// Whether a datagram for no connection may open one (RFC 9000 §5.2.2,
/// §14.1): a long header of type Initial, version 1, a destination
/// connection ID of at least one byte, in a datagram of at least
/// `INITIAL_MIN_DATAGRAM_LEN` bytes. Anything else — a short header, a
/// version this endpoint does not speak, a Handshake or 0-RTT packet for
/// a connection it does not hold, an Initial a client failed to pad — is
/// stray traffic: dropped, never a slot and never a reply.
/// Whether a datagram for no connection is answered with Version
/// Negotiation (RFC 9000 §6.1): a long header of a version that is neither
/// 1 nor 0 (a Version Negotiation packet itself is never answered), in a
/// datagram of at least `INITIAL_MIN_DATAGRAM_LEN` bytes — the reply is
/// shorter than the datagram, so a spoofed source gains nothing by it.
fn negotiates_version(head: &[u8], dlen: usize) -> bool {
    dlen >= INITIAL_MIN_DATAGRAM_LEN
        && head.len() >= 7
        && head[0] & 0x80 != 0
        && head[1..5] != [0, 0, 0, 1]
        && head[1..5] != [0, 0, 0, 0]
}

fn opens_connection(head: &[u8], dlen: usize) -> bool {
    dlen >= INITIAL_MIN_DATAGRAM_LEN
        && head.len() >= 7
        && head[0] & 0xF0 == 0xC0
        && head[1..5] == [0, 0, 0, 1]
        && head[5] != 0
        && usize::from(head[5]) <= MAX_CID_LEN
}

/// Connection demux by Destination Connection ID. RFC 9000 §5.1: the
/// peer's packets carry the DCID we picked for the connection. We
/// match against `our_cid`, the alternate CID we issued, and — for a
/// server connection still handshaking — the client's original DCID,
/// which every Initial it sends carries until it has seen our SCID (a
/// ClientHello spanning two datagrams, or a retransmitted first
/// Initial, must land on the slot the first one opened). Long-header
/// packets always carry a DCID byte sequence; short headers carry one of
/// fixed length too. This is the right key for disambiguating multiple
/// simultaneous connections from the same (ip, port) — clients commonly
/// multiplex over a single UDP socket.
unsafe fn find_conn_by_dcid(s: &QuicState, dcid: &[u8]) -> i32 {
    let mut i = 0;
    while i < MAX_CONNS {
        if s.conns[i].phase != ConnPhase::Idle {
            let c = &s.conns[i];
            if c.is_server && c.phase == ConnPhase::Handshaking {
                let olen = c.original_dcid_len as usize;
                if olen > 0 && dcid.len() == olen && c.original_dcid[..olen] == dcid[..olen] {
                    return i as i32;
                }
            }
            let our_len = s.conns[i].our_cid_len as usize;
            if our_len > 0 && dcid.len() >= our_len {
                let mut diff = 0u8;
                let mut k = 0;
                while k < our_len {
                    diff |= s.conns[i].our_cid[k] ^ dcid[k];
                    k += 1;
                }
                if diff == 0 {
                    return i as i32;
                }
            }
            // Also match the issued alternate CID (RFC 9000 §5.1.1): a
            // migrating peer may switch its DCID to the spare we gave it.
            let alt_len = s.conns[i].alt_cid_len as usize;
            if alt_len > 0 && dcid.len() >= alt_len {
                let mut diff = 0u8;
                let mut k = 0;
                while k < alt_len {
                    diff |= s.conns[i].alt_cid[k] ^ dcid[k];
                    k += 1;
                }
                if diff == 0 {
                    return i as i32;
                }
            }
        }
        i += 1;
    }
    NO_CONN
}

/// Fill `buf` with CSPRNG bytes that are not all zero.
///
/// A connection ID or reset token of all zeros is not a value this endpoint
/// may put on the wire: a zero server CID, or a NEW_CONNECTION_ID carrying a
/// zero CID, is rejected by a conforming peer (quiche closes with
/// FRAME_ENCODING_ERROR the moment the handshake completes). The kernel CSPRNG
/// seeds its source before the first read, but a hardware source can briefly
/// re-present zero words when it reseeds mid-run, and the fill then SUCCEEDS
/// while writing zeros. Re-fill on an all-zero result — the source recovers
/// within a read or two — and report whether a non-zero fill was obtained.
/// Returns false if a fill failed or stayed zero across every attempt; the
/// caller then declines (refuses a connection, or does not offer a spare CID)
/// rather than emitting zeros.
#[inline]
unsafe fn csprng_fill_nonzero(sys: &SyscallTable, buf: *mut u8, len: usize) -> bool {
    let mut attempt = 0;
    while attempt < 8 {
        if dev_csprng_fill(sys, buf, len) < 0 {
            return false;
        }
        let mut k = 0;
        while k < len {
            if *buf.add(k) != 0 {
                return true;
            }
            k += 1;
        }
        attempt += 1;
    }
    false
}

/// A client connection's opening connection IDs, both random: `our_cid`
/// (the SCID it sends) and `peer_cid` (the DCID it sends until the server
/// picks its own), which is also the original DCID both sides derive the
/// Initial keys from. False when the CSPRNG cannot supply either — a
/// predictable original DCID would make the Initial keys predictable, so
/// the caller makes no connection rather than start a handshake with one.
unsafe fn client_cids(sys: &SyscallTable, conn: &mut QuicConnection) -> bool {
    if !csprng_fill_nonzero(sys, conn.our_cid.as_mut_ptr(), 8)
        || !csprng_fill_nonzero(sys, conn.peer_cid.as_mut_ptr(), 8)
    {
        return false;
    }
    conn.our_cid_len = 8;
    conn.peer_cid_len = 8;
    conn.original_dcid[..8].copy_from_slice(&conn.peer_cid[..8]);
    conn.original_dcid_len = 8;
    true
}

/// The slot a new server connection takes: a free one, else one whose last
/// connection is over and owes nothing but its hold (RFC 9000 §10.2), the
/// one nearest the end of it first. Letting a hold go early is allowed: a
/// late packet for that connection then matches none, and draws a stateless
/// reset instead of the close.
///
/// A slot is not free while its application is still owed the
/// `MSG_MUX_SESSION_CLOSED` of the last session, nor while the peer is still
/// owed its CONNECTION_CLOSE.
fn server_slot(s: &QuicState) -> Option<usize> {
    let mut oldest: Option<(u64, usize)> = None;
    let mut i = 0;
    while i < MAX_CONNS {
        let c = &s.conns[i];
        if c.phase == ConnPhase::Idle {
            return Some(i);
        }
        let owes_app = c.session_opened_sent && !c.session_closed_sent;
        let held_only =
            c.phase == ConnPhase::Closed && c.close_at_ms != 0 && c.span_start_us == 0 && !owes_app;
        if held_only && oldest.is_none_or(|(at, _)| c.close_at_ms < at) {
            oldest = Some((c.close_at_ms, i));
        }
        i += 1;
    }
    oldest.map(|(_, i)| i)
}

/// Take a slot for the client at `ip:port` whose first Initial carried
/// `dcid`: its original destination connection ID, the key every Initial it
/// sends is matched by until it has seen ours.
unsafe fn alloc_server_connection(
    s: &mut QuicState,
    ip: &[u8; 16],
    port: u16,
    dcid: &[u8],
) -> Option<usize> {
    let framed = s.alpn_cfg_len > 0;
    // Snapshot the sampling rate before borrowing a connection slot mutably.
    let permille = s.sample_permille;
    let i = server_slot(s)?;
    let conn = &mut s.conns[i];
    conn.reset();
    conn.peer.ip = *ip;
    conn.peer.port = port;
    // The client's address is unproven until it sends a Handshake
    // packet or a valid Retry token (RFC 9000 §8.1): until then
    // the server sends it at most three times what it has sent.
    conn.peer_validated = false;
    conn.phase = ConnPhase::Handshaking;
    // The slot has a deadline from the moment it is taken: a handshake
    // that never decrypts a packet still ends at the idle timeout.
    conn.last_activity_ms = dev_millis(&*s.syscalls);
    let dl = dcid.len().min(MAX_CID_LEN);
    conn.original_dcid[..dl].copy_from_slice(&dcid[..dl]);
    conn.original_dcid_len = dl as u8;
    conn.is_server = true;
    conn.driver.is_server = true;
    // Which application-channel encoding this connection uses.
    // Latched per connection at allocation rather than read from
    // module state at every use, so the frame path never has to
    // reach back up to `QuicState` to know where a stream's
    // bytes belong.
    conn.framed_app_surface = framed;
    conn.driver.hs_state = HandshakeState::RecvClientHello;
    conn.driver.suite = CipherSuite::ChaCha20Poly1305;

    // Pick our SCID: routable under `cid_route_key`, else random;
    // with no entropy for either, no connection is made.
    let mut cid = [0u8; MAX_CID_LEN];
    let n = mint_server_cid(s, &mut cid);
    let conn = &mut s.conns[i];
    if n == 0 {
        s.rng_cid_fail = s.rng_cid_fail.wrapping_add(1);
        conn.reset();
        return None;
    }
    conn.our_cid = cid;
    conn.our_cid_len = n;
    let sys = &*s.syscalls;

    // Observability: mint the `quic.connection` root trace context and
    // start the span clock when telemetry is wired. Head-sampling is
    // decided once here and latched in `sampled_flags`; the close path
    // emits the span. Zero-cost (no mint) when no consumer is subscribed.
    // Ids the pool cannot give leave the connection unsampled.
    if dev_telemetry_enabled(sys)
        && dev_csprng_fill(sys, conn.trace_id.as_mut_ptr(), 16) >= 0
        && dev_csprng_fill(sys, conn.span_id.as_mut_ptr(), 8) >= 0
    {
        conn.sampled_flags = ingress_sample_decision(permille, &conn.trace_id);
        conn.span_start_us = dev_micros(sys);
    } else {
        conn.trace_id = [0; 16];
        conn.span_id = [0; 8];
    }

    if !take_eph_key(s, i) {
        s.conns[i].reset();
        return None;
    }

    // Initial keys are derived once we see the client's Initial
    // (we need its DCID). Mark not-yet.
    Some(i)
}

/// Whether a cached ticket was issued by `authority`.
fn ticket_is_for(entry: &ClientTicketEntry, authority: &[u8]) -> bool {
    &entry.peer[..entry.peer_len as usize] == authority
}

/// Allocate a fresh client connection seeded for a PSK resumption.
/// Looks up the cached ticket for the configured authority, copies the
/// PSK + identity into the new conn, and stages a 0-RTT payload for
/// emission as soon as the early-traffic keys are installed.
/// Give connection `i` the slot's ECDH key pair. One a previous connection
/// used — a slot taken again before the reaper regenerated it — is
/// replaced first: an "ephemeral" reused across connections is not one.
/// False when no fresh key could be drawn.
unsafe fn take_eph_key(s: &mut QuicState, i: usize) -> bool {
    if s.eph_used[i] && !regen_eph_key(s, i) {
        return false;
    }
    let conn = &mut s.conns[i];
    conn.driver.ecdh_private = s.eph_private[i];
    conn.driver.ecdh_public = s.eph_public[i];
    s.eph_used[i] = true;
    true
}

/// Draw slot `i` a new ECDH key pair from the CSPRNG.
unsafe fn regen_eph_key(s: &mut QuicState, i: usize) -> bool {
    let sys = &*s.syscalls;
    let mut random = [0u8; 32];
    if dev_csprng_fill(sys, random.as_mut_ptr(), 32) < 0 {
        return false;
    }
    let (priv_key, pub_key) = ecdh_keygen(&random);
    s.eph_private[i] = priv_key;
    s.eph_public[i] = pub_key;
    s.eph_used[i] = false;
    let mut j = 0;
    while j < 32 {
        core::ptr::write_volatile(&mut random[j], 0);
        j += 1;
    }
    true
}

unsafe fn alloc_client_connection(s: &mut QuicState, ip: &[u8; 16], port: u16) -> Option<usize> {
    let framed = s.alpn_cfg_len > 0;
    let mut i = 0;
    while i < MAX_CONNS {
        if s.conns[i].phase == ConnPhase::Idle {
            let conn = &mut s.conns[i];
            conn.reset();
            conn.peer.ip = *ip;
            conn.peer.port = port;
            conn.phase = ConnPhase::Handshaking;
            // The slot has a deadline from the moment it is taken: a handshake
            // that never decrypts a packet still ends at the idle timeout.
            conn.last_activity_ms = dev_millis(&*s.syscalls);
            conn.is_server = false;
            conn.driver.is_server = false;
            // Which application-channel encoding this connection uses.
            // Latched per connection at allocation rather than read from
            // module state at every use, so the frame path never has to
            // reach back up to `QuicState` to know where a stream's
            // bytes belong.
            conn.framed_app_surface = framed;
            conn.driver.hs_state = HandshakeState::SendClientHello;
            conn.driver.suite = CipherSuite::ChaCha20Poly1305;

            // Client picks BOTH connection IDs initially:
            //   our_cid (SCID we send) — random
            //   peer_cid placeholder (DCID we send) — also random; this
            //     becomes the server-side "original DCID" used to derive
            //     Initial keys on both sides.
            // Without entropy for both, no connection is made: the slot goes
            // back to idle and the dial is tried again on a later tick.
            let sys = &*s.syscalls;
            if !client_cids(sys, conn) {
                conn.reset();
                s.rng_cid_fail = s.rng_cid_fail.wrapping_add(1);
                return None;
            }

            // Install Initial keys from the original DCID. Snapshot
            // into a stack array so we don't borrow conn while passing
            // a slice to a function that also takes &mut conn.
            let mut dcid_copy = [0u8; MAX_CID_LEN];
            let n = conn.peer_cid_len as usize;
            core::ptr::copy_nonoverlapping(conn.peer_cid.as_ptr(), dcid_copy.as_mut_ptr(), n);
            install_initial_keys(conn, &dcid_copy[..n]);

            // A ticket the authority issued resumes the dial (RFC 8446
            // §4.6.1): the ClientHello carries it as the PSK identity and a
            // server that still holds its claim completes in one round
            // trip. No early data rides on it. A ticket is single-use at
            // the authority, so the dial that offers it consumes it: the
            // next dial resumes on the ticket the resumed handshake
            // issues, or completes in full when none came.
            let mut t = 0;
            while t < MAX_TICKETS {
                let entry = &s.client_tickets[t];
                if entry.used && ticket_is_for(entry, authority_of(s)) {
                    let pl = entry.rms_len as usize;
                    let il = entry.ticket_len as usize;
                    let conn = &mut s.conns[i];
                    conn.psk[..pl].copy_from_slice(&entry.rms[..pl]);
                    conn.psk_len = pl as u8;
                    conn.psk_identity[..il].copy_from_slice(&entry.ticket[..il]);
                    conn.psk_identity_len = il as u8;
                    conn.peer_facts = entry.peer_facts;
                    s.client_tickets[t].used = false;
                    break;
                }
                t += 1;
            }

            if !take_eph_key(s, i) {
                s.conns[i].reset();
                return None;
            }

            return Some(i);
        }
        i += 1;
    }
    None
}

#[cfg(feature = "host-test")]
pub mod test_helpers {
    //! Helpers for host-side test harnesses. Not compiled into PIC firmware
    //! (`cfg(feature = "host-test")`). They let a test observe and drive the
    //! connection lifecycle without standing up a full QUIC crypto handshake.

    /// A packet number that could not be had.
    const NO_PN: i64 = -1;

    use super::{
        drain_inbound_one, emit_connection_close, promote_key_phase, BidiStream, ConnPhase,
        QuicState, MAX_BIDI_STREAMS, MAX_CONNS,
    };

    /// Run the server admission decision for one inbound datagram, exactly
    /// as the RX path does: match by DCID, else allocate, else emit the
    /// stateless CONNECTION_REFUSED and return -1. Lets the ceiling test
    /// fill the table and observe the refusal without nine real handshakes.
    ///
    /// # Safety
    /// `state` must point to a fully-initialised `QuicState`.
    pub unsafe fn admit_from(state: *mut u8, ip4: [u8; 4], port: u16, dgram: &[u8]) -> i32 {
        let ip = super::ip_mapped(ip4);
        let s = &mut *(state as *mut QuicState);
        let mut dcid_buf = [0u8; super::MAX_CID_LEN];
        let mut dcid_len = 0usize;
        if dgram.len() > 6 && dgram[0] & 0x80 != 0 {
            let dl = dgram[5] as usize;
            if dl <= super::MAX_CID_LEN && 6 + dl <= dgram.len() {
                dcid_buf[..dl].copy_from_slice(&dgram[6..6 + dl]);
                dcid_len = dl;
            }
        }
        let mut idx = if dcid_len > 0 {
            super::find_conn_by_dcid(s, &dcid_buf[..dcid_len])
        } else {
            super::NO_CONN
        };
        if idx < 0 {
            if !super::opens_connection(dgram, dgram.len()) {
                s.stray_dgrams = s.stray_dgrams.wrapping_add(1);
                if super::negotiates_version(dgram, dgram.len()) {
                    super::emit_version_negotiation(s, &ip, port, dgram);
                }
            } else if !s.creds.ready() {
                super::quic_creds_refuse_early(s);
                return super::abi::answer::FAILED;
            } else if let Some(new) =
                super::alloc_server_connection(s, &ip, port, &dcid_buf[..dcid_len])
            {
                idx = new as i32;
            } else {
                super::emit_stateless_refusal(s, &ip, port, dgram, dgram.len());
            }
            if dgram[0] & 0x80 == 0 {
                super::emit_stateless_reset(s, &ip, port, dgram, dgram.len());
            }
        }
        idx
    }

    /// Whether the credentials named by path are read and adopted (true
    /// when none are), the presented chain's and key's lengths, and the
    /// anchor count; and how many Initials were dropped waiting for them.
    ///
    /// # Safety
    /// `state` must point to a fully-initialised `QuicState`.
    pub unsafe fn credentials(state: *const u8) -> (bool, usize, usize, usize, u32) {
        let s = &*(state as *const QuicState);
        (
            s.creds.ready(),
            s.cert_len,
            s.key_len,
            s.anchor_count as usize,
            s.creds_early,
        )
    }

    /// A Retry packet (RFC 9000 §17.2.5) for the client that sent
    /// original DCID `odcid`, addressed to `dcid`, carrying this server's
    /// `scid` and `token`, its integrity tag computed; the bytes written.
    ///
    /// # Safety
    /// Pure computation over the slices given.
    pub unsafe fn retry_packet(
        odcid: &[u8],
        dcid: &[u8],
        scid: &[u8],
        token: &[u8],
        out: &mut [u8],
    ) -> usize {
        super::build_retry_packet(odcid, dcid, scid, token, out)
    }

    /// Datagrams for no connection dropped as stray so far.
    ///
    /// # Safety
    /// `state` must point to a fully-initialised `QuicState`.
    pub unsafe fn stray_count(state: *const u8) -> u32 {
        (*(state as *const QuicState)).stray_dgrams
    }

    /// Connections refused at the ceiling so far.
    ///
    /// # Safety
    /// `state` must point to a fully-initialised `QuicState`.
    pub unsafe fn refused_count(state: *const u8) -> u32 {
        (*(state as *const QuicState)).refused_conns
    }

    /// The connection-table ceiling, for tests that fill it.
    pub fn max_conns() -> usize {
        MAX_CONNS
    }

    /// Mark the datagram endpoint bound, as MSG_DG_BOUND would — the refusal
    /// path sends through it, and the ceiling test starts past the bind
    /// handshake.
    ///
    /// # Safety
    /// `state` must point to a fully-initialised `QuicState`.
    pub unsafe fn force_endpoint_bound(state: *mut u8, ep_id: u8) {
        (*(state as *mut QuicState)).endpoint.bind_static(ep_id);
    }

    /// Number of server-accepted connections currently occupying a slot
    /// (anything past `Idle`). After the RX path allocates a server
    /// connection this is ≥ 1 — and its `quic.connection` span has been
    /// minted.
    ///
    /// # Safety
    /// `state` must point to a fully-initialised `QuicState`.
    /// The configured P-256 ladder chunk size, as the module actually
    /// parsed it.
    ///
    /// Exposed because the difference between "the param is declared" and
    /// "the param reaches the state" is invisible from outside: a
    /// mis-tagged or mis-typed param leaves the default in place and the
    /// handshake still works — just in one enormous step, which only a
    /// board with a step guard ever complains about.
    ///
    /// # Safety
    /// `state` must point to a fully-initialised `QuicState`.
    pub unsafe fn configured_ladder_bits(state: *mut u8) -> u16 {
        (*(state as *const QuicState)).ecdh_bits_per_step
    }

    pub unsafe fn server_conn_count(state: *mut u8) -> usize {
        let s = &*(state as *const QuicState);
        let mut n = 0;
        let mut i = 0;
        while i < MAX_CONNS {
            if s.conns[i].is_server && s.conns[i].phase != ConnPhase::Idle {
                n += 1;
            }
            i += 1;
        }
        n
    }

    /// Force every live server connection to `Closed`. The real close paths
    /// (received `CONNECTION_CLOSE`, protocol error, idle timeout) all do
    /// exactly this; the next `module_step`'s close reaper then emits each
    /// connection's `quic.connection` span. Lets a test exercise the span
    /// emit/close path deterministically without driving a real handshake to
    /// completion.
    ///
    /// # Safety
    /// `state` must point to a fully-initialised `QuicState`.
    pub unsafe fn close_server_conns(state: *mut u8) {
        let s = &mut *(state as *mut QuicState);
        let mut i = 0;
        while i < MAX_CONNS {
            if s.conns[i].is_server && s.conns[i].phase != ConnPhase::Idle {
                s.conns[i].phase = ConnPhase::Closed;
            }
            i += 1;
        }
    }

    /// True if any connection has completed the handshake (Established +
    /// `handshake_confirmed`). Lets a loopback interop test wait for the
    /// real QUIC + TLS 1.3 handshake to finish before exercising
    /// application traffic.
    ///
    /// # Safety
    /// `state` must point to a fully-initialised `QuicState`.
    pub unsafe fn handshake_complete(state: *const u8) -> bool {
        let s = &*(state as *const QuicState);
        let mut i = 0;
        while i < MAX_CONNS {
            if s.conns[i].phase == ConnPhase::Established && s.conns[i].handshake_confirmed {
                return true;
            }
            i += 1;
        }
        false
    }

    /// Bind `key` as the subject public key of a chain connection `idx`'s
    /// handshake accepted, and fix what its `peer_identity` record reports
    /// (`note_peer_facts`), as the handshake's completion does.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx` is a slot
    /// `setup_established` prepared; `key` is at most `PEER_KEY_MAX` bytes.
    pub unsafe fn bind_peer_key(state: *mut u8, idx: usize, key: &[u8]) {
        let s = &mut *(state as *mut QuicState);
        let d = &mut s.conns[idx].driver;
        d.peer_cert_pubkey[..key.len()].copy_from_slice(key);
        d.peer_cert_pubkey_len = key.len() as u16;
        super::note_peer_facts(s, idx);
    }

    /// Copy the negotiated ALPN token for connection `idx` into `out`,
    /// returning its length (0 = none negotiated). Lets an interop test
    /// assert the server echoed the client's requested protocol.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `out` is valid for
    /// `cap` bytes.
    pub unsafe fn alpn_of(state: *const u8, idx: usize, out: *mut u8, cap: usize) -> usize {
        let s = &*(state as *const QuicState);
        if idx >= MAX_CONNS {
            return 0;
        }
        let n = (s.conns[idx].alpn_selected_len as usize).min(cap);
        core::ptr::copy_nonoverlapping(s.conns[idx].alpn_selected.as_ptr(), out, n);
        n
    }

    /// The current peer address for connection `idx`; all-zero while a
    /// peer dialled by name has not yet answered.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`.
    pub unsafe fn peer_ip_of(state: *const u8, idx: usize) -> [u8; 4] {
        let s = &*(state as *const QuicState);
        if idx >= MAX_CONNS {
            return [0; 4];
        }
        super::ip_v4_of(&s.conns[idx].peer.ip).unwrap_or([0; 4])
    }

    /// Mark the datagram endpoint bound (endpoint id 0) without a
    /// provider, so a client instance dials on its next step.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`.
    pub unsafe fn bind_static(state: *mut u8) {
        let s = &mut *(state as *mut QuicState);
        s.endpoint.bind_static(0);
    }

    /// Open a client Initial packet as the server would: derive the
    /// Initial keys from its DCID (RFC 9001 §5.2), remove header
    /// protection, decrypt, and copy the frame payload into `out`.
    /// Returns the payload length, or 0 when the packet does not open.
    ///
    /// # Safety
    /// `out` must hold at least `pkt.len()` bytes.
    pub unsafe fn open_client_initial(pkt: &[u8], out: &mut [u8]) -> usize {
        if pkt.len() < 7 || pkt.len() > super::QUIC_DGRAM_MAX {
            return 0;
        }
        let dcid_len = pkt[5] as usize;
        if dcid_len > super::MAX_CID_LEN || 6 + dcid_len > pkt.len() {
            return 0;
        }
        let (client_keys, _server_keys) = super::derive_initial_keys(&pkt[6..6 + dcid_len]);
        let hp = Aes128Hp::new(&client_keys.hp);
        let mut copy = [0u8; super::QUIC_DGRAM_MAX];
        copy[..pkt.len()].copy_from_slice(pkt);
        let parsed = match super::parse_long_packet(&client_keys, &hp, 0, &mut copy[..pkt.len()]) {
            Some(p) => p,
            None => return 0,
        };
        let n = parsed.payload_len.min(out.len());
        out[..n].copy_from_slice(&copy[parsed.payload_off..parsed.payload_off + n]);
        n
    }

    /// Whether connection `idx` is currently validating a migrated path
    /// (a PATH_CHALLENGE is outstanding). Lets a test observe that
    /// migration validation was triggered.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`.
    pub unsafe fn path_validating(state: *const u8, idx: usize) -> bool {
        let s = &*(state as *const QuicState);
        idx < MAX_CONNS && s.conns[idx].path_validating
    }

    /// Whether client mode has dialled (or is due no redial yet), and set it
    /// — a test that stands a connection up by `setup_established` marks
    /// the dial made, as the start path would have.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`.
    pub unsafe fn client_started(state: *mut u8, set: Option<bool>) -> bool {
        let s = &mut *(state as *mut QuicState);
        if let Some(v) = set {
            s.client_started = v;
        }
        s.client_started
    }

    /// Debug snapshot of connection `idx`: `(phase_code, handshake_confirmed)`.
    /// phase_code: 0=Idle 1=Handshaking 2=Established 3=Closed 4=Errored.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`.
    pub unsafe fn conn_debug(state: *const u8, idx: usize) -> (u8, bool) {
        let s = &*(state as *const QuicState);
        if idx >= MAX_CONNS {
            return (255, false);
        }
        let p = match s.conns[idx].phase {
            ConnPhase::Idle => 0,
            ConnPhase::Handshaking => 1,
            ConnPhase::Established => 2,
            ConnPhase::Closed => 3,
            ConnPhase::Errored => 4,
        };
        (p, s.conns[idx].handshake_confirmed)
    }

    use super::{EncLevel, PeerAddr, DATAGRAM_FRAME_MAX, MAX_ALPN};

    /// Run the real ALPN selection (RFC 7301 §3.2) over a configured list
    /// + a client-offered ProtocolNameList, copying the negotiated token
    ///   into `out` and returning its length (0 = none). Wraps the
    ///   module-internal `select_alpn`.
    ///
    /// # Safety
    /// `out` is valid for `cap` bytes.
    pub unsafe fn select_alpn(cfg: &[u8], offered: &[u8], out: *mut u8, cap: usize) -> usize {
        match super::select_alpn(cfg, offered) {
            Some(t) => {
                let n = t.len().min(cap);
                core::ptr::copy_nonoverlapping(t.as_ptr(), out, n);
                n
            }
            None => 0,
        }
    }

    /// Force connection `idx` into a post-handshake Established state with
    /// the given peer 4-tuple + negotiated ALPN, so the application-facing
    /// feature paths (datagram / raw-stream forwarding, peer identity,
    /// migration) run deterministically without standing up a full
    /// handshake. Sets `peer_max_datagram_frame_size` so outbound
    /// datagrams up to the max are admitted.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn setup_established(
        state: *mut u8,
        idx: usize,
        is_server: bool,
        peer_ip: [u8; 4],
        peer_port: u16,
        alpn: &[u8],
    ) {
        let s = &mut *(state as *mut QuicState);
        // Clear the bind gate so module_step reaches the per-connection
        // post-handshake loop (no real datagram provider in this path).
        s.endpoint.bind_static(0);
        // Reflect a real ALPN-configured module: a non-empty ALPN means
        // the module offers ALPN, which switches the app surface to the
        // framed `mux` envelope (see the `mux_mode` gate in module_step).
        let cfg_n = alpn.len().min(super::MAX_ALPN_CFG);
        s.alpn_cfg[..cfg_n].copy_from_slice(&alpn[..cfg_n]);
        s.alpn_cfg_len = cfg_n;
        let conn = &mut s.conns[idx];
        conn.reset();
        conn.phase = ConnPhase::Established;
        conn.is_server = is_server;
        conn.handshake_confirmed = true;
        conn.peer = PeerAddr {
            ip: super::ip_mapped(peer_ip),
            port: peer_port,
        };
        conn.our_cid_len = 8;
        // Slot 0's, and one of its own for each other: a packet off the wire
        // finds its connection by it.
        let last = 0xC8 ^ idx as u8;
        conn.our_cid[..8].copy_from_slice(&[0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, last]);
        conn.peer_cid_len = 8;
        conn.peer_cid[..8].copy_from_slice(&[0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8]);
        let n = alpn.len().min(MAX_ALPN);
        conn.alpn_selected[..n].copy_from_slice(&alpn[..n]);
        conn.alpn_selected_len = n as u8;
        conn.framed_app_surface = cfg_n > 0;
        conn.peer_max_datagram_frame_size = DATAGRAM_FRAME_MAX as u64;
        // 1-RTT keys from two fixed secrets, the server reading the
        // client's: a sealed packet from either side opens on the other.
        // No secrets are kept and no next phase is derived, so the
        // connection never rotates (`cont_setup_keyed` for that).
        let c2s = [0x5Au8; 32];
        let s2c = [0xA5u8; 32];
        let (rd, wr) = if is_server { (c2s, s2c) } else { (s2c, c2s) };
        conn.one_rtt.read_keys = secret_to_keys(&rd);
        conn.one_rtt.write_keys = secret_to_keys(&wr);
        conn.one_rtt.key_phase = 0;
        conn.one_rtt.keys_set = true;
        conn.last_activity_ms = 1;
        conn.idle_timeout_ms = 0; // never idle-close during a test
    }

    /// Feed a 1-RTT frame payload through the real `process_frames`
    /// dispatcher on connection `idx` (as the RX path does after
    /// decrypting a 1-RTT packet). Lets a test inject DATAGRAM / STREAM /
    /// PATH_RESPONSE frames and observe their effects.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn feed_one_rtt_frames(state: *mut u8, idx: usize, payload: &[u8]) {
        let s = &mut *(state as *mut QuicState);
        // Default: the frames arrive on the active (validated) path, just
        // as the RX demux records the source before dispatch.
        s.conns[idx].recv_ip = s.conns[idx].peer.ip;
        s.conns[idx].recv_port = s.conns[idx].peer.port;
        let mut np = false;
        super::process_frames(&mut s.conns[idx], EncLevel::OneRtt, payload, 1, &mut np);
        s.dgrams_left = super::MAX_STEP_DATAGRAMS;
        super::mux_deliver_datagrams(s, idx);
    }

    /// Like [`feed_one_rtt_frames`] but with an explicit datagram source
    /// 4-tuple, so a test can exercise path-associated frame handling
    /// (PATH_CHALLENGE / PATH_RESPONSE, RFC 9000 §8.2.2 / §8.2.3) where
    /// the source is not the currently-validated `peer`.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn feed_one_rtt_frames_from(
        state: *mut u8,
        idx: usize,
        src_ip: [u8; 4],
        src_port: u16,
        payload: &[u8],
    ) {
        let s = &mut *(state as *mut QuicState);
        s.conns[idx].recv_ip = super::ip_mapped(src_ip);
        s.conns[idx].recv_port = src_port;
        let mut np = false;
        super::process_frames(&mut s.conns[idx], EncLevel::OneRtt, payload, 1, &mut np);
        s.dgrams_left = super::MAX_STEP_DATAGRAMS;
        super::mux_deliver_datagrams(s, idx);
    }

    /// Feed 1-RTT frames as an AUTHENTICATED packet from `src`, then run
    /// the same post-auth migration decision the real receive path uses
    /// (`arm_migration_if_new_path`), as the highest-numbered packet so far.
    /// Returns whether a path validation is under way afterward.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn feed_authenticated_1rtt_from(
        state: *mut u8,
        idx: usize,
        src_ip: [u8; 4],
        src_port: u16,
        payload: &[u8],
    ) -> bool {
        feed_authenticated_1rtt_via(state, idx, src_ip, src_port, false, payload)
    }

    /// [`feed_authenticated_1rtt_from`], the packet addressed to our spare
    /// connection ID when `on_alt_cid`.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn feed_authenticated_1rtt_via(
        state: *mut u8,
        idx: usize,
        src_ip: [u8; 4],
        src_port: u16,
        on_alt_cid: bool,
        payload: &[u8],
    ) -> bool {
        let s = &mut *(state as *mut QuicState);
        let migration_enabled = s.disable_migration == 0;
        s.conns[idx].recv_ip = super::ip_mapped(src_ip);
        s.conns[idx].recv_port = src_port;
        // The datagram a short-header packet carrying `payload` makes: first
        // byte, 8-byte connection ID, 4-byte packet number, AEAD tag.
        s.conns[idx].recv_len = (1 + 8 + 4 + payload.len() + 16) as u16;
        let c = &mut s.conns[idx];
        c.recv_dcid_seq = if on_alt_cid {
            c.alt_cid_seq
        } else {
            c.our_cid_seq
        };
        let mut non_probing = false;
        super::process_frames(
            &mut s.conns[idx],
            EncLevel::OneRtt,
            payload,
            1,
            &mut non_probing,
        );
        super::arm_migration_if_new_path(
            &mut s.conns[idx],
            &*s.syscalls,
            migration_enabled,
            non_probing,
            true,
        );
        s.conns[idx].path_validating
    }

    /// Run a 1-RTT packet numbered `pn` through the real receive step —
    /// frames processed, then acknowledged only if everything was taken —
    /// and answer whether it is now acknowledged.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn receive_one_rtt(state: *mut u8, idx: usize, pn: u64, payload: &[u8]) -> bool {
        let s = &mut *(state as *mut QuicState);
        s.conns[idx].recv_ip = s.conns[idx].peer.ip;
        s.conns[idx].recv_port = s.conns[idx].peer.port;
        let mut np = false;
        let sys = &*s.syscalls;
        super::process_one_rtt_payload(sys, s.cont_out, &mut s.conns[idx], pn, payload, 1, &mut np);
        s.dgrams_left = super::MAX_STEP_DATAGRAMS;
        super::mux_deliver_datagrams(s, idx);
        let t = &s.conns[idx].one_rtt.ack_tracker;
        t.ranges[..t.count as usize]
            .iter()
            .any(|r| r.low <= pn && pn <= r.high)
    }

    /// Set connection `idx`'s idle timeout (`setup_established` turns it
    /// off), for a test about one.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn set_idle_timeout(state: *mut u8, idx: usize, ms: u64) {
        let s = &mut *(state as *mut QuicState);
        s.conns[idx].idle_timeout_ms = ms;
    }

    /// Feed connection `idx`'s RTT estimator one sample of `rtt_ms`, as
    /// the first acknowledgement on a path of that round trip does, for a
    /// test whose timing follows the PTO.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn seed_rtt(state: *mut u8, idx: usize, rtt_ms: u32) {
        let s = &mut *(state as *mut QuicState);
        s.conns[idx].rtt.update(rtt_ms, 0);
    }

    /// The 1-RTT floor connection `idx`'s checkpoint carries: its
    /// reservation high-water, or the send counter when that is ahead.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn cont_floor(state: *const u8, idx: usize) -> u64 {
        let c = &(*(state as *const QuicState)).conns[idx];
        c.send_pn_res.high_water().max(c.one_rtt.next_send_pn)
    }

    /// Connection `idx`'s RTT estimate: `(latest_rtt, smoothed_rtt, rttvar,
    /// min_rtt)` in milliseconds.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn rtt_view(state: *const u8, idx: usize) -> (u32, u32, u32, u32) {
        let r = &(*(state as *const QuicState)).conns[idx].rtt;
        (r.latest_rtt, r.smoothed_rtt, r.rttvar, r.min_rtt)
    }

    /// Record an ack-eliciting packet `pn` as sent now in connection
    /// `idx`'s space `level` (0 Initial, 1 Handshake, 2 1-RTT), for a test
    /// that acknowledges it.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`, inside the module's
    /// syscall scope; `idx < MAX_CONNS`.
    pub unsafe fn track_sent(state: *mut u8, idx: usize, level: u8, pn: u64) {
        let s = &mut *(state as *mut QuicState);
        let now = super::dev_millis(&*s.syscalls);
        let c = &mut s.conns[idx];
        let space = match level {
            0 => &mut c.initial,
            1 => &mut c.handshake,
            _ => &mut c.one_rtt,
        };
        let _ = space.record_sent(super::SentPacket {
            pn,
            bytes: 100,
            sent_ms: now,
            ack_eliciting: true,
            in_flight: true,
            live: true,
        });
        if space.next_send_pn <= pn {
            space.next_send_pn = pn + 1;
        }
        c.bytes_in_flight += 100;
    }

    /// Feed `payload`'s frames to connection `idx` at space `level` (0
    /// Initial, 1 Handshake, 2 1-RTT), through the production dispatcher.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`, inside the module's
    /// syscall scope; `idx < MAX_CONNS`.
    pub unsafe fn feed_frames_at(state: *mut u8, idx: usize, level: u8, payload: &[u8]) {
        let s = &mut *(state as *mut QuicState);
        let now = super::dev_millis(&*s.syscalls);
        let level = match level {
            0 => super::EncLevel::Initial,
            1 => super::EncLevel::Handshake,
            _ => super::EncLevel::OneRtt,
        };
        let mut np = false;
        super::process_frames(&mut s.conns[idx], level, payload, now, &mut np);
    }

    /// Set whether connection `idx`'s handshake is confirmed.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn set_handshake_confirmed(state: *mut u8, idx: usize, confirmed: bool) {
        (*(state as *mut QuicState)).conns[idx].handshake_confirmed = confirmed;
    }

    /// Connection `idx`'s handshake (after `await_client_finished`) is
    /// complete and confirmed: 1-RTT keys in, the earlier spaces discarded.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn confirm_handshake(state: *mut u8, idx: usize) {
        let conn = &mut (*(state as *mut QuicState)).conns[idx];
        conn.phase = ConnPhase::Established;
        conn.handshake_confirmed = true;
        conn.one_rtt.keys_set = true;
        conn.discard_space(super::EncLevel::Initial);
        conn.discard_space(super::EncLevel::Handshake);
    }

    /// The slot a new server connection would take now.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`.
    pub unsafe fn next_server_slot(state: *const u8) -> Option<usize> {
        super::server_slot(&*(state as *const QuicState))
    }

    /// The frames of the 1-RTT packet `dgram`, sent to connection `idx`,
    /// into `out`. Returns their length, 0 when the packet does not open.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn open_one_rtt(
        state: *const u8,
        idx: usize,
        dgram: &[u8],
        out: &mut [u8],
    ) -> usize {
        let c = &(*(state as *const QuicState)).conns[idx];
        let hp = Aes128Hp::new(&c.one_rtt.read_keys.hp);
        let mut copy = [0u8; 1500];
        let n = dgram.len().min(copy.len());
        copy[..n].copy_from_slice(&dgram[..n]);
        let opened = parse_one_rtt_packet(
            &c.one_rtt.read_keys,
            &hp,
            c.our_cid_len as usize,
            c.one_rtt.largest_recv_pn,
            &mut copy[..n],
        );
        match opened {
            Some((at, len, _)) if len <= out.len() => {
                out[..len].copy_from_slice(&copy[at..at + len]);
                len
            }
            _ => 0,
        }
    }

    /// The ACK Delay field a 1-RTT ACK frame from connection `idx` would
    /// carry now.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`, inside the module's
    /// syscall scope; `idx < MAX_CONNS`.
    pub unsafe fn one_rtt_ack_delay_field(state: *const u8, idx: usize) -> u64 {
        let s = &*(state as *const QuicState);
        s.conns[idx]
            .one_rtt
            .ack_tracker
            .ack_delay_field(super::dev_millis(&*s.syscalls))
    }

    /// Take `tp` as the peer's transport parameters on connection `idx`,
    /// as a handshake does once they are validated.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn apply_peer_transport_params(state: *mut u8, idx: usize, tp: &[u8]) {
        let s = &mut *(state as *mut QuicState);
        let lim = super::parse_peer_transport_limits(tp);
        super::apply_peer_transport_limits(&mut s.conns[idx], &lim);
    }

    /// Connection `idx`'s current application-data Probe Timeout in
    /// milliseconds (RFC 9002 §6.2.1, without backoff; the peer's
    /// `max_ack_delay` included).
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn pto_ms(state: *const u8, idx: usize) -> u64 {
        let s = &*(state as *const QuicState);
        u64::from(s.conns[idx].pto_app())
    }

    /// Connection `idx`'s idle timeout in force (the negotiated one, at
    /// least three PTOs; 0 none).
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn idle_timeout_in_force(state: *const u8, idx: usize) -> u64 {
        let s = &*(state as *const QuicState);
        s.conns[idx].idle_timeout_in_force()
    }

    /// When connection `idx` last heard its peer (or was allocated).
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn last_activity_ms(state: *const u8, idx: usize) -> u64 {
        (*(state as *const QuicState)).conns[idx].last_activity_ms
    }

    /// Stamp connection `idx`'s last activity now, as an authenticated
    /// packet does, for a test about a bound other than the idle timeout.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`, inside the module's
    /// syscall scope; `idx < MAX_CONNS`.
    pub unsafe fn touch_activity(state: *mut u8, idx: usize) {
        let s = &mut *(state as *mut QuicState);
        let now = super::dev_millis(&*s.syscalls);
        s.conns[idx].last_activity_ms = now;
    }

    /// Whether connection `idx` holds an application write it has no room
    /// for yet.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn holds_app_write(state: *const u8, idx: usize) -> bool {
        (*(state as *const QuicState)).conns[idx].app_held
    }

    /// Put server connection `idx` (after `setup_established`) back where a
    /// handshake waits for the client's Finished: Initial and Handshake keys
    /// installed, 1-RTT keys not.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn await_client_finished(state: *mut u8, idx: usize) {
        let conn = &mut (*(state as *mut QuicState)).conns[idx];
        conn.phase = ConnPhase::Handshaking;
        conn.handshake_confirmed = false;
        conn.one_rtt.keys_set = false;
        let dcid = conn.our_cid;
        super::install_initial_keys(conn, &dcid[..usize::from(conn.our_cid_len)]);
        conn.handshake.read_keys = secret_to_keys(&[0x3Cu8; 32]);
        conn.handshake.write_keys = secret_to_keys(&[0xC3u8; 32]);
        conn.handshake.keys_set = true;
    }

    /// The client's Finished has been read and found right on connection
    /// `idx` (after `await_client_finished`): the next pump installs the
    /// 1-RTT keys, which without a key schedule are those the slot has.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn finished_read(state: *mut u8, idx: usize) {
        (*(state as *mut QuicState)).conns[idx].driver.hs_state =
            super::HandshakeState::DeriveAppKeys;
    }

    /// Make connection `idx` (after `await_client_finished`) wait for the
    /// client's Finished with a transcript and a key schedule of its own, and
    /// seal that Finished as Handshake packet `pn`. The client's 1-RTT
    /// packets that follow are `peer_one_rtt_packet`'s: the slot has the keys
    /// that its handshake is about to install.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn client_finished(state: *mut u8, idx: usize, pn: u64, out: &mut [u8]) -> usize {
        let conn = &mut (*(state as *mut QuicState)).conns[idx];
        let suite = conn.driver.suite;
        let hl = suite.hash_len();
        let transcript = super::Transcript::new(suite.hash_alg());
        let hash = transcript.current_hash();
        let mut ks = super::KeySchedule::new(suite);
        let key = ks.compute_finished(&ks.client_hs_secret);
        let verify = ks.finished_verify_data(&key[..hl], &hash[..hl]);
        ks.derive_app_secrets(&conn.driver.server_finished_hash[..hl]);
        conn.one_rtt.read_keys = secret_to_keys(&ks.client_app_secret[..hl]);
        conn.driver.is_server = true;
        conn.driver.transcript = Some(transcript);
        conn.driver.key_schedule = Some(ks);
        conn.driver.hs_state = super::HandshakeState::RecvClientFinished;
        // CRYPTO at offset 0: the message's header, then the verify data.
        let mut frame = [0u8; 7 + 48];
        frame[..7].copy_from_slice(&[0x06, 0, 4 + hl as u8, 20, 0, 0, hl as u8]);
        frame[7..7 + hl].copy_from_slice(&verify[..hl]);
        seal_from_client(state, idx, 1, pn, &frame[..7 + hl], out)
    }

    /// The client's packet number `pn` at `level` (0 Initial, 1 Handshake)
    /// carrying `payload`, under the keys `await_client_finished` installed.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn seal_from_client(
        state: *const u8,
        idx: usize,
        level: u8,
        pn: u64,
        payload: &[u8],
        out: &mut [u8],
    ) -> usize {
        let conn = &(*(state as *const QuicState)).conns[idx];
        let dcid = &conn.our_cid[..usize::from(conn.our_cid_len)];
        let scid = &conn.peer_cid[..usize::from(conn.peer_cid_len)];
        let keys = if level == 0 {
            &conn.initial.read_keys
        } else {
            &conn.handshake.read_keys
        };
        let prot = super::PacketProtection {
            keys,
            hp: &keys.hp_aes,
            pn,
            pn_len: 1,
        };
        if level == 0 {
            super::build_initial_packet(&prot, dcid, scid, &[], payload, out)
        } else {
            super::build_handshake_packet(&prot, dcid, scid, payload, out)
        }
    }

    /// Whether connection `idx` has read packet `pn` of `level` (0 Initial,
    /// 1 Handshake, 2 1-RTT).
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn has_read(state: *const u8, idx: usize, level: u8, pn: u64) -> bool {
        let conn = &(*(state as *const QuicState)).conns[idx];
        let space = match level {
            0 => &conn.initial,
            1 => &conn.handshake,
            _ => &conn.one_rtt,
        };
        space.ack_tracker.contains(pn)
    }

    /// Datagrams dropped for a connection whose inbound packet could not
    /// be read first.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`.
    pub unsafe fn overrun_count(state: *const u8) -> u32 {
        (*(state as *const QuicState)).rx_overrun
    }

    /// Send a PATH_CHALLENGE probe from connection `idx` to its peer, as
    /// path validation does. Answers the packet number it went out with,
    /// or `None` when none could be drawn or the channel refused it.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`, inside the module's
    /// syscall scope; `idx < MAX_CONNS`.
    pub unsafe fn send_probe(state: *mut u8, idx: usize) -> Option<u64> {
        let s = &mut *(state as *mut QuicState);
        let (dest, dcid, dcid_len, pn) = {
            let c = &s.conns[idx];
            (
                c.peer,
                c.peer_cid,
                c.peer_cid_len as usize,
                c.one_rtt.next_send_pn,
            )
        };
        let mut frame = [0u8; 9];
        let n = super::build_path_challenge(&[0x5A; 8], &mut frame);
        super::send_path_probe(s, idx, &frame[..n], dest, &dcid[..dcid_len], false).map(|_| pn)
    }

    /// Whether connection `idx` owes the peer a 1-RTT acknowledgement now.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn one_rtt_ack_owed(state: *const u8, idx: usize) -> bool {
        let s = &*(state as *const QuicState);
        s.conns[idx].one_rtt.ack_pending
    }

    /// What a test observes of connection `idx`: its paths, connection IDs,
    /// packet-number spaces and whether it has failed.
    #[derive(Debug, Clone, Copy)]
    pub struct ConnView {
        pub peer_port: u16,
        pub peer_validated: bool,
        pub path_validating: bool,
        pub challenge: [u8; 8],
        pub old_path_validating: bool,
        pub old_path_port: u16,
        pub old_challenge: [u8; 8],
        pub amp_rx: u64,
        pub amp_tx: u64,
        pub peer_cid_seq: u64,
        pub peer_cid_starved: bool,
        pub retire_pending: Option<u64>,
        pub our_cid_seq: u64,
        pub alt_cid_seq: Option<u64>,
        pub next_cid_seq: u64,
        pub failed_with: Option<u64>,
        pub bytes_in_flight: u64,
        pub congestion_window: u64,
        pub send_dgram_max: u16,
        pub peer_phase_acked: bool,
        pub ecdh_public: [u8; 65],
        pub initial_discarded: bool,
        pub handshake_discarded: bool,
        pub spare_peer_cid_seq: Option<u64>,
        pub next_bidi_idx: u64,
        pub next_uni_idx: u64,
        pub next_app_handle: u32,
        pub used_retry: bool,
        pub rx_authenticated: bool,
        pub rx_duplicates: u32,
        pub peer_cid: [u8; super::MAX_CID_LEN],
        pub peer_cid_len: u8,
    }

    /// Snapshot connection `idx`'s migration state.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn conn_view(state: *const u8, idx: usize) -> ConnView {
        let c = &(*(state as *const QuicState)).conns[idx];
        ConnView {
            peer_port: c.peer.port,
            peer_validated: c.peer_validated,
            path_validating: c.path_validating,
            challenge: c.path_challenge_data,
            old_path_validating: c.old_path_validating,
            old_path_port: c.old_path.port,
            old_challenge: c.old_path_challenge_data,
            amp_rx: c.amp_rx,
            amp_tx: c.amp_tx,
            peer_cid_seq: c.peer_cid_seq,
            peer_cid_starved: c.peer_cid_starved,
            retire_pending: (c.retire_len > 0).then_some(c.retire_queue[0]),
            our_cid_seq: c.our_cid_seq,
            alt_cid_seq: (c.alt_cid_len > 0).then_some(c.alt_cid_seq),
            next_cid_seq: c.next_cid_seq,
            failed_with: (c.phase == ConnPhase::Errored).then_some(c.close_error),
            bytes_in_flight: c.bytes_in_flight,
            congestion_window: c.congestion_window,
            send_dgram_max: c.send_dgram_max,
            peer_phase_acked: c.peer_phase_acked,
            ecdh_public: c.driver.ecdh_public,
            initial_discarded: c.initial.discarded,
            handshake_discarded: c.handshake.discarded,
            spare_peer_cid_seq: (c.spare_peer_cid_len > 0).then_some(c.spare_peer_cid_seq),
            next_bidi_idx: c.next_bidi_idx,
            next_uni_idx: c.next_uni_idx,
            next_app_handle: c.next_app_handle,
            used_retry: c.used_retry,
            rx_authenticated: c.rx_authenticated,
            rx_duplicates: c.rx_duplicates,
            peer_cid: c.peer_cid,
            peer_cid_len: c.peer_cid_len,
        }
    }

    /// Open a local stream on connection `idx` through the real open path.
    /// Returns its QUIC stream id, or `None` when refused.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn open_local_stream(state: *mut u8, idx: usize, bidi: bool) -> Option<u64> {
        let s = &mut *(state as *mut QuicState);
        let flags = if bidi {
            super::mux::STREAM_FLAG_BIDI
        } else {
            super::mux::STREAM_FLAG_UNI
        };
        let (_, id) = super::stream_open_plan(s, idx, flags)?;
        super::stream_open_take(s, idx, flags, id);
        Some(id)
    }

    /// Override connection `idx`'s peer `max_datagram_frame_size` so a
    /// test can exercise the RFC 9221 oversize-drop with a payload that
    /// still fits the read buffer.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`.
    pub unsafe fn set_peer_max_datagram(state: *mut u8, idx: usize, v: u64) {
        let s = &mut *(state as *mut QuicState);
        if idx < MAX_CONNS {
            s.conns[idx].peer_max_datagram_frame_size = v;
        }
    }

    /// Whether connection `idx` holds a datagram its application gave that
    /// no packet has carried yet.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`.
    pub unsafe fn dgram_tx_pending(state: *const u8, idx: usize) -> bool {
        let s = &*(state as *const QuicState);
        idx < MAX_CONNS && !s.conns[idx].dgram_tx.is_empty()
    }

    /// Datagrams given and never sent, and datagrams received and never
    /// read, on every connection since construction.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`.
    pub unsafe fn datagrams_dropped(state: *const u8) -> (u32, u32) {
        let s = &*(state as *const QuicState);
        (s.dgrams_unsent, s.dgrams_unread)
    }

    /// Set connection `idx`'s congestion window, for a test about what a
    /// small one lets out.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn set_congestion_window(state: *mut u8, idx: usize, bytes: u64) {
        let s = &mut *(state as *mut QuicState);
        s.conns[idx].congestion_window = bytes;
    }

    /// The spare-CID state: `None` before one is issued, `Some(true)` once a
    /// spare CID has been issued whose value is all zeros — the degenerate
    /// NEW_CONNECTION_ID a peer rejects with FRAME_ENCODING_ERROR — and
    /// `Some(false)` once one is issued with a non-zero value. `alt_cid_issued`
    /// latches, so this is stable across steps (unlike the transient
    /// `new_cid_tx_pending`, cleared the moment the frame is sent). The
    /// invariant is that this is NEVER `Some(true)`: a spare CID is issued
    /// only from a successful CSPRNG fill, so a CSPRNG failure declines the
    /// spare CID rather than offering an all-zero one.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`.
    pub unsafe fn new_cid_pending_all_zero(state: *const u8, idx: usize) -> Option<bool> {
        let s = &*(state as *const QuicState);
        // Keyed on what is actually QUEUED (`alt_cid_len`), not the one-shot
        // `alt_cid_issued` latch: a connection that attempted and DECLINED the
        // spare CID latches `alt_cid_issued` but queues nothing
        // (`alt_cid_len == 0`), which reads as `None` — no spare CID offered.
        if idx >= MAX_CONNS || s.conns[idx].alt_cid_len == 0 {
            return None;
        }
        let len = s.conns[idx].alt_cid_len as usize;
        let all_zero = s.conns[idx].alt_cid[..len].iter().all(|&b| b == 0);
        Some(all_zero)
    }

    /// The handshake driver's current `hs_state` discriminant for
    /// connection `idx` (the `HandshakeState` enum order). Lets a test
    /// observe where a handshake stalls or errors.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`.
    pub unsafe fn driver_hs_state(state: *const u8, idx: usize) -> u8 {
        let s = &*(state as *const QuicState);
        if idx >= MAX_CONNS {
            return 255;
        }
        s.conns[idx].driver.hs_state as u8
    }

    /// Make connection `idx` a live handshake in `VerifyChain`
    /// (`VerifyPeerSignature` with `peer_signature`) that holds the instance
    /// verification job.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn verify_job_hold(state: *mut u8, idx: usize, peer_signature: bool) {
        let s = &mut *(state as *mut QuicState);
        s.conns[idx].phase = ConnPhase::Handshaking;
        s.conns[idx].driver.hs_state = if peer_signature {
            super::HandshakeState::VerifyPeerSignature
        } else {
            super::HandshakeState::VerifyChain
        };
        s.rsa_owner = idx as i32;
    }

    /// The job's holder (`rsa_owner`): a connection index, or -1.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`.
    pub unsafe fn verify_job_owner(state: *const u8) -> i32 {
        (*(state as *const QuicState)).rsa_owner
    }

    /// Name `owner` as the job's holder as-is, whatever slot it names.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`.
    pub unsafe fn verify_job_set_owner(state: *mut u8, owner: i32) {
        (*(state as *mut QuicState)).rsa_owner = owner;
    }

    /// Move connection `idx` on: `0` resets it, `1` idle, `2` established,
    /// `3` closed, `4` errored — leaving the driver untouched — and `5`
    /// keeps it handshaking with its driver in `Error`.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn verify_job_leave(state: *mut u8, idx: usize, how: u8) {
        let s = &mut *(state as *mut QuicState);
        let conn = &mut s.conns[idx];
        match how {
            0 => conn.reset(),
            1 => conn.phase = ConnPhase::Idle,
            2 => conn.phase = ConnPhase::Established,
            3 => conn.phase = ConnPhase::Closed,
            4 => conn.phase = ConnPhase::Errored,
            _ => conn.driver.hs_state = super::HandshakeState::Error,
        }
    }

    /// Pump the job for connection `idx` once, through the production pump.
    /// `false`: the job is held by another handshake and nothing ran;
    /// `true`: the connection took the job and its pump ran.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`, inside the module's
    /// syscall scope; `idx < MAX_CONNS`.
    pub unsafe fn verify_job_pump(state: *mut u8, idx: usize) -> bool {
        super::pump_rsa_verify(&mut *(state as *mut QuicState), idx)
    }

    // ── Reservation + continuity helpers ──────────────
    use super::{
        activate_shadow, import_checkpoint, next_keys, next_traffic_secret, parse_one_rtt_packet,
        retire_connection, secret_to_keys, serialize_checkpoint, Aes128Hp, NonceReservation,
        CONT_FLOW_ID_BYTES,
    };

    /// A post-handshake 1-RTT connection as [`cont_setup_keyed`] installs
    /// it: its side, both traffic secrets, its connection ids, its
    /// continuity flow and epoch, and its peer.
    #[derive(Clone, Copy)]
    pub struct KeyedConn<'a> {
        pub is_server: bool,
        /// The client→server traffic secret.
        pub c2s: &'a [u8; 32],
        /// The server→client traffic secret.
        pub s2c: &'a [u8; 32],
        pub our_cid: &'a [u8],
        pub peer_cid: &'a [u8],
        pub odcid: &'a [u8],
        pub flow: &'a [u8; CONT_FLOW_ID_BYTES],
        pub epoch: u32,
        pub peer_ip: [u8; 4],
        pub peer_port: u16,
    }

    /// Configure connection `idx` as a post-handshake 1-RTT peer with real,
    /// deterministic mirrored traffic secrets and preserved CIDs — enough
    /// for a real packet-protection round trip across a takeover without a
    /// live handshake. `c2s` is the client→server secret, `s2c` the
    /// reverse; a server reads `c2s` and writes `s2c`.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn cont_setup_keyed(state: *mut u8, idx: usize, conn: &KeyedConn<'_>) {
        let KeyedConn {
            is_server,
            c2s,
            s2c,
            our_cid,
            peer_cid,
            odcid,
            flow,
            epoch,
            peer_ip,
            peer_port,
        } = *conn;
        let s = &mut *(state as *mut QuicState);
        let c = &mut s.conns[idx];
        c.reset();
        c.phase = ConnPhase::Established;
        c.is_server = is_server;
        c.handshake_confirmed = true;
        c.framed_app_surface = true;
        c.peer = PeerAddr {
            ip: super::ip_mapped(peer_ip),
            port: peer_port,
        };
        c.recv_ip = super::ip_mapped(peer_ip);
        c.recv_port = peer_port;
        let on = our_cid.len().min(super::MAX_CID_LEN);
        c.our_cid[..on].copy_from_slice(&our_cid[..on]);
        c.our_cid_len = on as u8;
        let pnn = peer_cid.len().min(super::MAX_CID_LEN);
        c.peer_cid[..pnn].copy_from_slice(&peer_cid[..pnn]);
        c.peer_cid_len = pnn as u8;
        let od = odcid.len().min(super::MAX_CID_LEN);
        c.original_dcid[..od].copy_from_slice(&odcid[..od]);
        c.original_dcid_len = od as u8;
        let (rd, wr): (&[u8; 32], &[u8; 32]) = if is_server { (c2s, s2c) } else { (s2c, c2s) };
        c.one_rtt.read_secret[..32].copy_from_slice(rd);
        c.one_rtt.write_secret[..32].copy_from_slice(wr);
        c.one_rtt.secret_len = 32;
        c.one_rtt.read_keys = secret_to_keys(&rd[..]);
        c.one_rtt.write_keys = secret_to_keys(&wr[..]);
        c.one_rtt.keys_set = true;
        c.one_rtt.key_phase = 0;
        let mut nr = [0u8; 48];
        next_traffic_secret(&rd[..], &mut nr[..32]);
        let mut nw = [0u8; 48];
        next_traffic_secret(&wr[..], &mut nw[..32]);
        c.one_rtt.next_read_secret[..32].copy_from_slice(&nr[..32]);
        c.one_rtt.next_write_secret[..32].copy_from_slice(&nw[..32]);
        c.one_rtt.next_read_keys = next_keys(&nr[..32], c.one_rtt.read_keys.hp);
        c.one_rtt.next_write_keys = next_keys(&nw[..32], c.one_rtt.write_keys.hp);
        c.one_rtt.next_keys_ready = true;
        c.cont_flow_id = *flow;
        c.cont_epoch = epoch;
        c.idle_timeout_ms = 0;
        c.last_activity_ms = 1;
    }

    /// Attempt to emit one 1-RTT packet through the reservation gate.
    /// Returns the packet number allocated, or -1 when emission stalled
    /// (durable mode with the granted blocks spent).
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn res_try_emit(state: *mut u8, idx: usize) -> i64 {
        let s = &mut *(state as *mut QuicState);
        if !s.conns[idx].one_rtt_pn_ok() {
            s.reservation_exhausted_stall = s.reservation_exhausted_stall.wrapping_add(1);
            return NO_PN;
        }
        let pn = s.conns[idx].one_rtt.next_send_pn;
        s.conns[idx].one_rtt.next_send_pn = pn + 1;
        s.conns[idx].one_rtt_pn_commit();
        pn as i64
    }

    /// Put connection `idx` into durable-grant mode (a `cont_in` port is
    /// wired): self-granting stops and emission needs directory grants.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn res_set_durable(state: *mut u8, idx: usize, durable: bool) {
        let s = &mut *(state as *mut QuicState);
        s.conns[idx].pn_res_durable = durable;
    }

    /// Install a durable reservation grant directly (bypassing the wire),
    /// returning 0 on success or a non-zero `ReservationError` discriminant
    /// (1 = stale epoch, 5 = epoch not bumped after void).
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn res_install_grant(
        state: *mut u8,
        idx: usize,
        epoch: u32,
        start: u64,
        len: u64,
    ) -> i32 {
        let s = &mut *(state as *mut QuicState);
        match s.conns[idx].install_pn_grant(epoch, start, len) {
            Ok(()) => 0,
            Err(super::ReservationError::StaleEpoch) => 1,
            Err(super::ReservationError::Overlap) => 2,
            Err(super::ReservationError::ZeroLen) => 3,
            Err(super::ReservationError::Busy) => 4,
            Err(super::ReservationError::EpochNotBumped) => 5,
            Err(super::ReservationError::SpaceExhausted) => 6,
        }
    }

    /// Invalidate outstanding blocks (unsafe-recovery void, R2).
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn res_void(state: *mut u8, idx: usize) {
        let s = &mut *(state as *mut QuicState);
        s.conns[idx].send_pn_res.void_outstanding();
    }

    /// The cumulative reservation-exhaustion stall count.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`.
    pub unsafe fn res_stall_count(state: *const u8) -> u32 {
        (*(state as *const QuicState)).reservation_exhausted_stall
    }

    /// Cumulative bidirectional-stream credit granted to the peer.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn max_streams_bidi_granted(state: *const u8, idx: usize) -> u64 {
        (*(state as *const QuicState)).conns[idx].max_streams_bidi_granted
    }

    /// The current 1-RTT next-send packet number.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn res_next_pn(state: *const u8, idx: usize) -> u64 {
        (*(state as *const QuicState)).conns[idx]
            .one_rtt
            .next_send_pn
    }

    /// Bind a continuity flow id + epoch onto a live connection.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn cont_bind_flow(
        state: *mut u8,
        idx: usize,
        flow: &[u8; CONT_FLOW_ID_BYTES],
        epoch: u32,
    ) {
        let s = &mut *(state as *mut QuicState);
        s.conns[idx].cont_flow_id = *flow;
        s.conns[idx].cont_epoch = epoch;
    }

    /// Feed one framed continuity command through the real dispatcher
    /// (`cont_apply`), as the `cont_in` pump would.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`.
    pub unsafe fn cont_feed(state: *mut u8, msg_type: u8, payload: &[u8]) {
        let s = &mut *(state as *mut QuicState);
        super::cont_apply(s, msg_type, payload);
    }

    /// Whether a custody op still waits on the vault (answered on a later
    /// step): an ATTEST in flight, or a WRAP or UNWRAP held for its job.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`.
    pub unsafe fn custody_pending(state: *const u8) -> bool {
        super::custody_pending(&*(state as *const QuicState))
    }

    /// Serialize connection `idx`'s checkpoint record into `out`, returning
    /// its length (0 = refused, e.g. a non-established state).
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `out` valid for `cap`.
    pub unsafe fn cont_serialize(
        state: *mut u8,
        idx: usize,
        flow: &[u8; CONT_FLOW_ID_BYTES],
        epoch: u32,
        ckpt_gen: u32,
        out: *mut u8,
        cap: usize,
    ) -> usize {
        let s = &mut *(state as *mut QuicState);
        let n = serialize_checkpoint(s, idx, flow, epoch, ckpt_gen);
        if n > cap {
            return 0;
        }
        core::ptr::copy_nonoverlapping(s.continuity.scratch.as_ptr(), out, n);
        n
    }

    /// Import a checkpoint record into connection slot `idx`, leaving it a
    /// NON-EMITTING shadow (phase Idle) with keys installed. Returns the
    /// `sc::STATUS_*` code.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn cont_import_to_slot(
        state: *mut u8,
        idx: usize,
        flow: &[u8; CONT_FLOW_ID_BYTES],
        epoch: u32,
        ckpt_gen: u32,
        record: &[u8],
    ) -> u8 {
        let s = &mut *(state as *mut QuicState);
        if record.len() > super::CHECKPOINT_RECORD_MAX {
            return super::sc::STATUS_CORRUPT;
        }
        let handle = super::cont_vault_key(s, flow, epoch);
        let sys = &*s.syscalls;
        // Opened in place, as a shadow's record is: the import works on a
        // copy in the scratch.
        s.continuity.scratch[..record.len()].copy_from_slice(record);
        let (scratch, conns) = (&mut s.continuity.scratch, &mut s.conns);
        let st = import_checkpoint(
            sys,
            handle,
            &mut conns[idx],
            flow,
            epoch,
            ckpt_gen,
            &mut scratch[..record.len()],
        );
        if st == 0 {
            s.conns[idx].phase = ConnPhase::Idle; // shadow: never emits
        } else {
            s.conns[idx].reset();
        }
        st
    }

    /// Promote the imported shadow at slot `idx` to live under `new_epoch`
    /// with `fence_gen`, resuming its numbers from the directory's `floor`.
    /// Returns true on success; false if refused (fence 0, non-increasing
    /// epoch, a floor below the shadow's view).
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn cont_activate_slot(
        state: *mut u8,
        idx: usize,
        new_epoch: u32,
        fence_gen: u32,
        prior_epoch: u32,
        floor: u64,
    ) -> bool {
        let s = &mut *(state as *mut QuicState);
        if fence_gen == 0 || new_epoch <= prior_epoch || floor < super::shadow_floor(&s.conns[idx])
        {
            return false;
        }
        let c = &mut s.conns[idx];
        c.phase = ConnPhase::Established;
        c.cont_epoch = new_epoch;
        c.send_pn_res = NonceReservation::resume(new_epoch, floor);
        c.pn_res_durable = true;
        c.one_rtt.next_send_pn = floor;
        c.bytes_in_flight = 0;
        c.last_activity_ms = 1;
        true
    }

    /// The move-a-shadow-into-a-free-slot activate path, driven directly
    /// (the ACTIVATE opcode uses this). Returns the new live index or -1.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`.
    pub unsafe fn cont_activate_move(
        state: *mut u8,
        src_idx: usize,
        new_epoch: u32,
        fence_gen: u32,
        prior_epoch: u32,
        floor: u64,
    ) -> i32 {
        let s = &mut *(state as *mut QuicState);
        // The source slot is Idle while it is copied, so the allocator may
        // pick it; free it only when the copy landed elsewhere.
        s.conns[src_idx].phase = ConnPhase::Closed;
        let from = core::ptr::addr_of_mut!(s.conns[src_idx]);
        let live = activate_shadow(s, from, new_epoch, fence_gen, prior_epoch, floor);
        if live != src_idx as i32 {
            s.conns[src_idx].reset();
        }
        live
    }

    /// Build a 1-RTT PING packet from connection `idx` (advancing its send
    /// pn), returning `(bytes, len, pn)`.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn cont_build_ping(state: *mut u8, idx: usize) -> ([u8; 1500], usize, u64) {
        let s = &mut *(state as *mut QuicState);
        let c = &mut s.conns[idx];
        let keys = c.one_rtt.write_keys;
        let hp = Aes128Hp::new(&c.one_rtt.write_keys.hp);
        let pn = c.one_rtt.next_send_pn;
        let kp = c.one_rtt.key_phase;
        let pcl = c.peer_cid_len as usize;
        let mut dcid = [0u8; super::MAX_CID_LEN];
        dcid[..pcl].copy_from_slice(&c.peer_cid[..pcl]);
        let payload = [0x01u8]; // PING
        let mut pkt = [0u8; 1500];
        let prot = super::PacketProtection {
            keys: &keys,
            hp: &hp,
            pn,
            pn_len: 4,
        };
        let n = super::build_one_rtt_packet(&prot, kp, &dcid[..pcl], &payload, &mut pkt);
        c.one_rtt.next_send_pn = pn + 1;
        c.one_rtt_pn_commit();
        (pkt, n, pn)
    }

    /// Seal `payload` as the peer's 1-RTT packet `pn` to connection `idx`
    /// — under its read keys, to our connection ID — with `reserved`'s low
    /// two bits in the first byte's reserved bits, which header protection
    /// then covers. Returns the packet's length.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn peer_one_rtt_packet(
        state: *const u8,
        idx: usize,
        pn: u64,
        reserved: u8,
        payload: &[u8],
        out: &mut [u8],
    ) -> usize {
        let c = &(*(state as *const QuicState)).conns[idx];
        let keys = c.one_rtt.read_keys;
        let hp = keys.hp_aes;
        let cid_len = c.our_cid_len as usize;
        let pn_len = 4;
        let total = 1 + cid_len + pn_len + payload.len() + 16;
        if out.len() < total {
            return 0;
        }
        out[0] = 0x40 | ((reserved & 0x03) << 3) | ((c.one_rtt.key_phase & 0x01) << 2) | 0x03;
        out[1..1 + cid_len].copy_from_slice(&c.our_cid[..cid_len]);
        let pn_offset = 1 + cid_len;
        super::encode_pn(&mut out[pn_offset..pn_offset + pn_len], pn, pn_len);
        let body_off = pn_offset + pn_len;
        out[body_off..body_off + payload.len()].copy_from_slice(payload);
        let mut aad = [0u8; 32];
        aad[..body_off].copy_from_slice(&out[..body_off]);
        let mut tag = [0u8; 16];
        super::quic_encrypt_payload(
            &keys,
            pn,
            &aad[..body_off],
            &mut out[body_off..body_off + payload.len()],
            &mut tag,
        );
        out[body_off + payload.len()..total].copy_from_slice(&tag);
        super::apply_header_protection(&hp, &mut out[..total], pn_offset, pn_len, false);
        total
    }

    /// Seal `payload` as the peer's 1-RTT packet `pn` under connection
    /// `idx`'s NEXT read phase, with the phase bit flipped: the first
    /// packet of a key update the peer initiates.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn peer_key_update_packet(
        state: *const u8,
        idx: usize,
        pn: u64,
        payload: &[u8],
        out: &mut [u8],
    ) -> usize {
        let c = &(*(state as *const QuicState)).conns[idx];
        let keys = c.one_rtt.next_read_keys;
        let hp = keys.hp_aes;
        let cid_len = c.our_cid_len as usize;
        let pn_len = 4;
        let total = 1 + cid_len + pn_len + payload.len() + 16;
        if out.len() < total {
            return 0;
        }
        let phase = (c.one_rtt.key_phase ^ 1) & 0x01;
        out[0] = 0x40 | (phase << 2) | 0x03;
        out[1..1 + cid_len].copy_from_slice(&c.our_cid[..cid_len]);
        let pn_offset = 1 + cid_len;
        super::encode_pn(&mut out[pn_offset..pn_offset + pn_len], pn, pn_len);
        let body_off = pn_offset + pn_len;
        out[body_off..body_off + payload.len()].copy_from_slice(payload);
        let mut aad = [0u8; 32];
        aad[..body_off].copy_from_slice(&out[..body_off]);
        let mut tag = [0u8; 16];
        super::quic_encrypt_payload(
            &keys,
            pn,
            &aad[..body_off],
            &mut out[body_off..body_off + payload.len()],
            &mut tag,
        );
        out[body_off + payload.len()..total].copy_from_slice(&tag);
        super::apply_header_protection(&hp, &mut out[..total], pn_offset, pn_len, false);
        total
    }

    /// The stateless reset token this instance derives for `cid`.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`.
    pub unsafe fn reset_token_for(state: *const u8, cid: &[u8]) -> [u8; 16] {
        super::reset_token_for(&*(state as *const QuicState), cid)
    }

    /// Connection `idx`'s closing/draining state: whether this endpoint
    /// sent a CONNECTION_CLOSE, and whether the peer ended the connection.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn close_state(state: *const u8, idx: usize) -> (bool, bool) {
        let c = &(*(state as *const QuicState)).conns[idx];
        (c.close_sent, c.close_received)
    }

    /// Set how many 1-RTT packets connection `idx` has sent in its current
    /// key phase, for a test at the AEAD confidentiality limit.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn set_pkts_since_phase(state: *mut u8, idx: usize, n: u32) {
        (*(state as *mut QuicState)).conns[idx].one_rtt_pkts_since_phase = n;
    }

    /// How many 1-RTT packets connection `idx` counts as sent in its
    /// current key phase.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn pkts_since_phase(state: *const u8, idx: usize) -> u32 {
        (*(state as *const QuicState)).conns[idx].one_rtt_pkts_since_phase
    }

    /// Set how many packets have failed authentication at connection
    /// `idx`, for a test at the AEAD integrity limit.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn set_aead_failures(state: *mut u8, idx: usize, n: u64) {
        (*(state as *mut QuicState)).conns[idx].aead_failures = n;
    }

    /// Withdraw connection `idx`'s pre-derived next key phase, as between
    /// a rotation and the derivation that follows it.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn clear_next_keys(state: *mut u8, idx: usize) {
        (*(state as *mut QuicState)).conns[idx]
            .one_rtt
            .next_keys_ready = false;
    }

    /// The ECDH public key slot `i` holds for its next connection.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `i < MAX_CONNS`.
    pub unsafe fn slot_eph_public(state: *const u8, i: usize) -> [u8; 65] {
        (*(state as *const QuicState)).eph_public[i]
    }

    /// Return slot `i` to Idle as a continuity import that fails does,
    /// without the reaper's key renewal.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `i < MAX_CONNS`.
    pub unsafe fn release_slot(state: *mut u8, i: usize) {
        (*(state as *mut QuicState)).conns[i].reset();
    }

    /// Parse/decrypt a 1-RTT packet at connection `idx`. Returns the packet
    /// number on success, or -1 on AEAD failure (keys did not survive the
    /// takeover).
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn cont_parse_1rtt(state: *mut u8, idx: usize, dgram: &[u8]) -> i64 {
        let s = &mut *(state as *mut QuicState);
        let c = &mut s.conns[idx];
        let dcid_len = c.our_cid_len as usize;
        let keys = c.one_rtt.read_keys;
        let hp = Aes128Hp::new(&c.one_rtt.read_keys.hp);
        let mut copy = [0u8; 1500];
        let n = dgram.len().min(copy.len());
        copy[..n].copy_from_slice(&dgram[..n]);
        match parse_one_rtt_packet(
            &keys,
            &hp,
            dcid_len,
            c.one_rtt.largest_recv_pn,
            &mut copy[..n],
        ) {
            Some((_, _, pn)) => pn as i64,
            None => NO_PN,
        }
    }

    /// The connection's key phase.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn cont_key_phase(state: *const u8, idx: usize) -> u8 {
        (*(state as *const QuicState)).conns[idx].one_rtt.key_phase
    }

    /// Copy connection `idx`'s CIDs out for an unchanged-across-takeover
    /// assertion: `(our_cid_bytes, peer_cid_bytes, odcid_bytes)`.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn cont_cids(state: *const u8, idx: usize) -> ([u8; 20], [u8; 20], [u8; 20]) {
        let c = &(*(state as *const QuicState)).conns[idx];
        (c.our_cid, c.peer_cid, c.original_dcid)
    }

    /// Connection `idx`'s path: `(validating, validated, allowance)`, the
    /// allowance the anti-amplification bound gives toward its peer.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn cont_path(state: *const u8, idx: usize) -> (bool, bool, u64) {
        let c = &(*(state as *const QuicState)).conns[idx];
        (
            c.path_validating,
            c.peer_validated,
            c.amp_allowance(&c.peer),
        )
    }

    /// The flow identity the anchor surface names connection `idx` by.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn cont_flow_id_of(state: *const u8, idx: usize) -> [u8; 16] {
        let c = &(*(state as *const QuicState)).conns[idx];
        super::quic_flow_id(&c.our_cid[..c.our_cid_len as usize])
    }

    /// RETIRE connection `idx`, zeroizing its secrets.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn cont_retire(state: *mut u8, idx: usize) {
        let s = &mut *(state as *mut QuicState);
        retire_connection(&mut s.conns[idx]);
    }

    /// True iff every 1-RTT traffic secret at connection `idx` is zero.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn cont_secrets_zeroed(state: *const u8, idx: usize) -> bool {
        let c = &(*(state as *const QuicState)).conns[idx];
        c.one_rtt.read_secret.iter().all(|&b| b == 0)
            && c.one_rtt.write_secret.iter().all(|&b| b == 0)
            && c.one_rtt.next_read_secret.iter().all(|&b| b == 0)
            && c.one_rtt.next_write_secret.iter().all(|&b| b == 0)
            && c.psk.iter().all(|&b| b == 0)
    }

    /// Queue application bytes on connection `idx`'s transparent stream, so
    /// the next step builds and emits a real 1-RTT packet through the
    /// pump — the path the mirror hooks into.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn cont_queue_app_data(state: *mut u8, idx: usize, bytes: &[u8]) -> bool {
        let s = &mut *(state as *mut QuicState);
        let c = &mut s.conns[idx];
        // A framed surface sends from the stream pool, never the transparent
        // stream: queue on a locally-initiated bidirectional stream, or on
        // one already open.
        let mut k = 0;
        while k < MAX_BIDI_STREAMS {
            let st = &mut c.bidi_streams[k];
            if st.allocated && st.locally_initiated && !st.send.fin {
                break;
            }
            if !st.allocated {
                *st = BidiStream::empty();
                st.allocated = true;
                st.locally_initiated = true;
                st.stream_id = (k as u64) * 4 + 1;
                st.app.open_sent = true;
                break;
            }
            k += 1;
        }
        if k == MAX_BIDI_STREAMS {
            return false;
        }
        c.bidi_streams[k].send.stage(bytes)
    }

    /// Hand a datagram to connection `idx` as the pump would after the RX
    /// demux, and consume it through the real 1-RTT receive path — the
    /// path the mirror hooks into. Answers whether a packet was consumed.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn cont_feed_datagram(state: *mut u8, idx: usize, dgram: &[u8]) -> bool {
        let s = &mut *(state as *mut QuicState);
        {
            let c = &mut s.conns[idx];
            if dgram.len() > c.inbound.len() {
                return false;
            }
            c.inbound[..dgram.len()].copy_from_slice(dgram);
            c.inbound_len = dgram.len();
            c.inbound_off = 0;
            c.recv_ip = c.peer.ip;
            c.recv_port = c.peer.port;
        }
        s.dgrams_left = super::MAX_STEP_DATAGRAMS;
        drain_inbound_one(s, idx)
    }

    /// Bytes queued on connection `idx`'s streams and not yet sent.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn cont_app_queued(state: *const u8, idx: usize) -> usize {
        let c = &(*(state as *const QuicState)).conns[idx];
        let mut n = 0;
        let mut k = 0;
        while k < MAX_BIDI_STREAMS {
            if c.bidi_streams[k].allocated {
                let send = &c.bidi_streams[k].send;
                n += (send.end() - send.sent) as usize;
            }
            k += 1;
        }
        n
    }

    /// The receive half of connection `idx`'s bidirectional stream `id`:
    /// the offset of the next byte in order, the bytes in order the
    /// application has not taken, and whether anything is held past a gap.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn stream_recv_view(
        state: *const u8,
        idx: usize,
        id: u64,
    ) -> Option<(u64, usize, bool)> {
        let c = &(*(state as *const QuicState)).conns[idx];
        let recv = &c
            .bidi_streams
            .iter()
            .find(|st| st.allocated && st.stream_id == id)?
            .recv;
        Some((recv.off, recv.len, recv.ahead()))
    }

    /// Largest 1-RTT packet number connection `idx` has received.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn cont_largest_recv_pn(state: *const u8, idx: usize) -> u64 {
        (*(state as *const QuicState)).conns[idx]
            .one_rtt
            .largest_recv_pn
    }

    /// Continuity profile connection `idx` was paired under (0 = none).
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn cont_profile(state: *const u8, idx: usize) -> u8 {
        (*(state as *const QuicState)).conns[idx].cont_profile
    }

    /// Whether connection `idx` has a key update awaiting the peer's
    /// acknowledgement.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn cont_key_update_awaiting(state: *const u8, idx: usize) -> bool {
        (*(state as *const QuicState)).conns[idx].key_update_awaiting_ack
    }

    /// Whether connection `idx` still holds its previous read phase's keys.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn cont_prev_read_valid(state: *const u8, idx: usize) -> bool {
        (*(state as *const QuicState)).conns[idx]
            .one_rtt
            .prev_read_valid
    }

    /// Emit a CONNECTION_CLOSE for connection `idx` through the real emit
    /// path, so a test can see whether the close draws on the reservation.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn cont_emit_close(state: *mut u8, idx: usize) {
        let s = &mut *(state as *mut QuicState);
        let _ = emit_connection_close(s, idx, 0x00, 0, b"closing");
    }

    /// Whether connection `idx` is mirroring to a standby.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn cont_mirroring(state: *const u8, idx: usize) -> bool {
        (*(state as *const QuicState)).conns[idx].cont_mirror
    }

    /// Inbound packet numbers the strict receive horizon is holding back
    /// from acknowledgement on connection `idx`.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn cont_recv_held(state: *const u8, idx: usize) -> usize {
        (*(state as *const QuicState)).conns[idx].cont_recv_hold_len as usize
    }

    /// Whether connection `idx`'s 1-RTT emission is currently held.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn cont_emission_held(state: *const u8, idx: usize) -> bool {
        (*(state as *const QuicState)).conns[idx].cont_emission_held
    }

    /// Whether connection `idx` is quiesced.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn cont_quiesced(state: *const u8, idx: usize) -> bool {
        (*(state as *const QuicState)).conns[idx].cont_quiesce == super::Quiesce::Stopped
    }

    /// Whether the directory has ever granted connection `idx`'s numbers
    /// (it never grants itself one from then on).
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn res_durable(state: *const u8, idx: usize) -> bool {
        (*(state as *const QuicState)).conns[idx].pn_res_durable
    }

    /// 1-RTT datagrams turned away unread because the strict receive
    /// horizon was full, and because the connection was quiesced.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`.
    pub unsafe fn cont_dropped(state: *const u8) -> (u32, u32) {
        let s = &*(state as *const QuicState);
        (s.cont_hold_dropped, s.cont_quiesce_dropped)
    }

    /// Generation of the last checkpoint connection `idx` exported, and of
    /// the one its delta chain hangs off.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn cont_generations(state: *const u8, idx: usize) -> (u32, u32) {
        let c = &(*(state as *const QuicState)).conns[idx];
        (c.cont_export_gen, c.cont_ckpt_gen)
    }

    /// The exact predicate `emit_crypto_packet` uses to decide whether a
    /// 1-RTT packet may go out this tick: not held by a strict-profile
    /// horizon, and a reservation value is available.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn cont_would_emit(state: *mut u8, idx: usize) -> bool {
        let s = &mut *(state as *mut QuicState);
        !s.conns[idx].cont_emission_held && s.conns[idx].one_rtt_pn_ok()
    }

    /// Promote connection `idx` to the next 1-RTT key phase (the local half
    /// of an RFC 9001 §6 key update), so a test can checkpoint a connection
    /// that is already in phase 1.
    ///
    /// # Safety
    /// `state` points to an initialised `QuicState`; `idx < MAX_CONNS`.
    pub unsafe fn cont_promote_key_phase(state: *mut u8, idx: usize) {
        let s = &mut *(state as *mut QuicState);
        promote_key_phase(&mut s.conns[idx]);
    }
}

// Wasm entry-point wrappers — no-op on non-wasm targets. See
// `crates/fluxor-rt/src/wasm_entry.rs` for the wasm32 module_init_wasm /
// module_step_wasm definitions.
fluxor_rt::wasm_entry!();
