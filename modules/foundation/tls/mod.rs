//! TLS 1.3 PIC Module for Fluxor
//!
//! Pure Rust implementation — no C, no GOT, no data relocations.
//! Channel-based graph node sitting between IP and HTTP:
//!   IP <--cipher_in/cipher_out--> TLS <--clear_in/clear_out--> HTTP
//!
//! Cipher suites: TLS_CHACHA20_POLY1305_SHA256 (preferred),
//!                TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384
//!
//! Ports: `cipher_in` in[0], `clear_in` in[1], `cont_in` in[2];
//! `cipher_out` out[0], `clear_out` out[1], `peer_identity` out[2],
//! `cont_out` out[3]. `cont_in` / `cont_out` carry the transport
//! continuity surface (checkpoint, mirror, cut-over of an established
//! session; `continuity.rs`) and are optional — unwired, the record path
//! is unchanged.

// `no_std` / `no_main` are stripped under the host-test feature (the
// "build me as a host rlib" knob). The PIC build does not set it, so the
// firmware blob stays bare-metal.
#![cfg_attr(not(feature = "host-test"), no_std)]
#![cfg_attr(not(feature = "host-test"), no_main)]
// PIC library code must not panic; surface errors through the ABI.
#![deny(clippy::unwrap_used)]

use abi::contracts::net::net_proto;
use abi::SyscallTable;
use fluxor_abi as abi;

// PIC runtime (syscalls, helpers, intrinsics)
use fluxor_rt::*;
// Bound-endpoint bind lifecycle + addressed send, shared across the datagram
// modules. DTLS keeps its own per-peer (4-tuple) demux on the inbound path.
pub use fluxor_rt::datagram_endpoint::*;

// Crypto primitives
pub use fluxor_sdk::crypto::aes_gcm::*;
pub use fluxor_sdk::crypto::chacha20::*;
pub use fluxor_sdk::crypto::ed25519::*;
pub use fluxor_sdk::crypto::hmac::*;
pub use fluxor_sdk::crypto::p256::*;
pub use fluxor_sdk::crypto::p384::*;
pub use fluxor_sdk::crypto::sha256::*;
pub use fluxor_sdk::crypto::sha3::*;
pub use fluxor_sdk::crypto::sha384::*;
// ml_dsa.rs needs sha3.rs's SHAKE in scope; x509.rs needs ml_dsa.rs for
// post-quantum certificate suites. Order matters for all three.
pub use fluxor_sdk::crypto::ml_dsa::*;
pub use fluxor_sdk::crypto::rsa::*;
/// The `stream_client` variant: a TLS 1.3 client over a stream transport
/// and nothing else. No server role, no datagram transport, no continuity
/// surface, no credentials read from files, no platform trust, and chains
/// signed only with ECDSA or Ed25519 — the suites a small part can verify
/// within its handshake budget. Every gate below is a constant, so the
/// build carries none of what the variant refuses.
const STREAM_CLIENT: bool = cfg!(feature = "stream_client");
/// The signature families x509.rs verifies in this build (each includer of
/// x509.rs states its own): an unverifiable suite fails the chain.
const X509_RSA: bool = !STREAM_CLIENT;
/// The instance's RSA verify jobs (`TlsState::rsa_verify`): one where RSA
/// chain verification is built, none where it is not.
const RSA_JOBS: usize = if X509_RSA { 1 } else { 0 };
/// `TlsState::rec_scratch`: a whole inbound datagram where DTLS is built,
/// nothing where it is not.
const DGRAM_SCRATCH: usize = if STREAM_CLIENT { 0 } else { RECV_BUF_SIZE };
/// `TlsSession::dgram`: one datagram discipline a session where DTLS is
/// built, none where it is not.
const DGRAM_PARTS: usize = if STREAM_CLIENT { 0 } else { 1 };

/// A part of a session only some builds carry: `N` is 1 where the variant
/// builds it and 0 where it does not, so a build without it holds none of
/// its bytes. It is reached, through `Deref`, only on the paths that build
/// takes; reaching it in a build without it is a bounds trap, never a value.
struct Part<T, const N: usize>([T; N]);

impl<T, const N: usize> core::ops::Deref for Part<T, N> {
    type Target = T;
    fn deref(&self) -> &T {
        part_first(&self.0)
    }
}

impl<T, const N: usize> core::ops::DerefMut for Part<T, N> {
    fn deref_mut(&mut self) -> &mut T {
        part_first_mut(&mut self.0)
    }
}

/// The part, by a slice index the build checks at run time: `N` may be 0.
fn part_first<T>(parts: &[T]) -> &T {
    &parts[0]
}

/// The part, mutably; as `part_first`.
fn part_first_mut<T>(parts: &mut [T]) -> &mut T {
    &mut parts[0]
}
/// ML-DSA links verify whole in the walk (`verify_ml_dsa`), many times a
/// Cortex-M step deadline: a Cortex-M build verifies none, and refuses an
/// ML-DSA chain as an unsupported suite (`VERIFIABLE_SUITES`).
const X509_ML_DSA: bool = !STREAM_CLIENT && !cfg!(target_arch = "arm");

/// The certificate suites this build verifies: the ML-DSA ones only where
/// `X509_ML_DSA` holds.
const VERIFIABLE_SUITES: u32 = if X509_ML_DSA {
    suite::IMPLEMENTED
} else {
    suite::IMPLEMENTED
        & !(suite::mask(suite::ML_DSA_44)
            | suite::mask(suite::ML_DSA_65)
            | suite::mask(suite::ML_DSA_87))
};
include!("x509.rs");
// `cert_file` / `key_file` / `trust` named by path and read at runtime.
include!("cred_file.rs");

// TLS protocol
include!("alert.rs");
include!("record.rs");
include!("key_schedule.rs");
include!("handshake.rs");
include!("handshake_driver.rs");
include!("handshake_pump.rs");
include!("dtls_record.rs");
include!("dtls_hello.rs");
include!("dtls.rs");
include!("use_srtp.rs");
include!("exporter.rs");
include!("signalled.rs");
// Checkpoint chunking and CRC32, shared with the session-handoff surface.
use fluxor_abi::wire::crc32;
pub use fluxor_sdk::cores::session_handoff::*;
use fluxor_sdk::crypto::aead_job::{cost as aead_cost, AeadStep, ChaChaPolyJob};
use fluxor_sdk::crypto::pace::Meter;
// Transport continuity: CT_TLS codec, shadow lifecycle, emission horizons.
include!("continuity.rs");
include!("identity.rs");

// ============================================================================
// Module constants
// ============================================================================

/// Sessions an instance seats: the graph's `sessions` parameter, at most
/// `MAX_SESSIONS`. Must be ≥ peak in-flight TCP connections upstream;
/// otherwise SYNs are accepted at IP but stall at TLS allocation (surfaces
/// as a probe-side connect timeout). Per-tick work is O(sessions), but a
/// Ready session's step is a few state checks — the work is message-driven
/// — so the cost of a seat is memory: a session is
/// `test_helpers::session_bytes()` of module heap (about 70 KiB on
/// aarch64, where its receive buffer holds a whole protected record and its
/// retransmit window a whole command; about 37 KiB on the small-SRAM
/// targets), which the composer sizes from the count (`[capacities]
/// heap_per_param`). A Ready keep-alive connection holds its slot, so the
/// count is the cap on concurrent TLS connections. A session is a stream or
/// a datagram peer: the transport parameter decides, the pool is one.
///
/// The ceiling is published in the SDK profile (`abi::config::tls`) rather
/// than held here, so a consumer can read the HTTPS envelope it actually
/// has: this table, not http's slot table, bounds concurrent TLS
/// connections, and an accept it cannot seat is closed before http ever
/// sees it.
use abi::config::tls::MAX_SESSIONS;
use abi::contracts::key_vault as kv;

/// One cleartext-passthrough connection. The table holds one entry per session
/// the instance seats: each such dial is made on behalf of a front
/// connection, and every front connection through this instance holds a
/// session, so the session count bounds them. It is exact for every conn id
/// the stream contract allows. A server-mode `CMD_CONNECT_TO` that finds it
/// full is refused downstream with `MSG_ERROR` `NO_MEMORY` on the
/// requester's dial and never dialled, so a completion always finds a free
/// entry.

#[derive(Clone, Copy)]
struct PassthroughConn {
    conn_id: u16,
}

impl PassthroughConn {
    const EMPTY: Self = Self { conn_id: 0 };
}

// ── Heap-held tables ────
//
// What an instance holds per the graph's counts — its sessions, their
// ephemeral keys and passthrough entries, its trust anchors, and the
// continuity surface's buffers when `cont_in` / `cont_out` are wired —
// lives in the module heap, which the composer sizes from the same counts
// (the manifest's `[capacities] heap_per_param` and `heap_when_wired`).
// It is taken as ONE allocation at `module_new` and carved (heap.md rule
// 5); module state holds the fixed part. An instance whose heap cannot hold
// its tables refuses to construct, saying so.

include!("../transport_continuity/heap_table.rs");

/// Sessions an instance seats when the graph does not say (`sessions`).
const SESSIONS_DEFAULT: u16 = if cfg!(any(target_arch = "aarch64", target_arch = "wasm32")) {
    8
} else {
    1
};
/// Trust anchors an instance holds when the graph does not say (`anchors`).
const ANCHORS_DEFAULT: u8 = if cfg!(any(target_arch = "aarch64", target_arch = "wasm32")) {
    MAX_ANCHORS as u8
} else {
    2
};
/// The heap beside the tables: the block's 8-byte header, its rounding to
/// the allocator's 16-byte granularity and the 4-byte canary under
/// `canary_enabled`, and each table's alignment to 8 bytes. The manifest's
/// `[capacities] heap_per_param` `base`.
const HEAP_BASE_BYTES: u32 = 256;

/// One pre-computed ephemeral P-256 key pair of the pool (`eph`): handed
/// to a handshake once (`used`) and regenerated in the background
/// (`pump_ecdh_refill`).
struct EphKey {
    private: [u8; 32],
    public: [u8; 65],
    used: bool,
}

/// What the manifest's `[capacities]` charges per session, per anchor, for
/// the wired continuity surface and per session of it, and for the
/// `identity_cert` inbox, held to the types: a build on which a session's or
/// a shadow's layout changes fails until the manifest is corrected. A
/// `stream_client` session carries no DTLS state, and its manifest restates
/// the session's cost (`[variant.capacities]`).
const SESSION_HEAP_BYTES: usize = match (cfg!(target_arch = "aarch64"), STREAM_CLIENT) {
    (true, false) => 96542,
    (true, true) => 94334,
    (false, false) => 41774,
    (false, true) => 39678,
};
const _: [(); SESSION_HEAP_BYTES] = [(); core::mem::size_of::<TlsSession>()
    + core::mem::size_of::<EphKey>()
    + core::mem::size_of::<PassthroughConn>()
    + core::mem::size_of::<PendingDial>()];
const ANCHOR_HEAP_BYTES: usize = MAX_CERT_LEN + 2 + if CRED_ROTATE { MAX_CERT_LEN } else { 0 };
const _: [(); ANCHOR_HEAP_BYTES] = [(); core::mem::size_of::<[u8; MAX_CERT_LEN]>()
    + core::mem::size_of::<u16>()
    + if CRED_ROTATE { MAX_CERT_LEN } else { 0 }];
/// One `identity_cert` frame (`LabelIdentity::inbox`): its net_proto header
/// and a certificate chain.
const ID_INBOX_BYTES: usize = NET_FRAME_HDR + MAX_CERT_CHAIN_BYTES;
const ID_INBOX_HEAP_BYTES: usize = 3075;
const _: [(); ID_INBOX_HEAP_BYTES] = [(); ID_INBOX_BYTES];
/// `trust_issuer`'s issuer-path check (`LabelIdentity::issuer`), taken
/// where the param is set: the manifest charges it per unit of the param.
const ISSUER_CHECK_HEAP_BYTES: usize = 3496;
const _: [(); ISSUER_CHECK_HEAP_BYTES] = [(); core::mem::size_of::<IssuerCheck>()];
/// The fragmented hellos a DTLS instance may be reassembling: the manifest
/// charges them per unit of `transport`, 1 for DTLS.
const HELLO_HEAP_BYTES: usize = if cfg!(target_arch = "aarch64") {
    9312
} else {
    4656
};
const _: [(); HELLO_HEAP_BYTES] = [(); HELLO_SLOTS * core::mem::size_of::<HelloSlot>()];
const CONT_WIRED_HEAP_BYTES: usize = if cfg!(target_arch = "aarch64") {
    629168
} else {
    26864
};
const _: [(); CONT_WIRED_HEAP_BYTES] = [(); 2 * CONT_SCRATCH_SIZE
    + TLS_CKPT_RECORD_MAX
    + CONT_REDELIVER_MAX
    + MAX_TLS_SHADOWS * core::mem::size_of::<TlsShadow>()];
const TX_HOLD_HEAP_BYTES: usize = if cfg!(target_arch = "aarch64") {
    8236
} else if PACED {
    8896
} else {
    8324
};
const _: [(); TX_HOLD_HEAP_BYTES] = [(); TX_HOLD_SIZE];

/// The one heap block the tables are carved from, as a cursor. Measuring
/// (over no memory) totals what the tables take; carving hands each table
/// its bytes, every one on an 8-byte boundary (`HeapTable`'s alignment).
struct Carve {
    base: *mut u8,
    at: usize,
    len: usize,
}

impl Carve {
    const fn measure() -> Self {
        Self {
            base: core::ptr::null_mut(),
            at: 0,
            len: 0,
        }
    }

    /// # Safety
    /// `base` holds `len` zeroed bytes, this instance's for its lifetime.
    const unsafe fn over(base: *mut u8, len: usize) -> Self {
        Self { base, at: 0, len }
    }

    fn total(&self) -> usize {
        self.at
    }

    /// The next `count` entries of `T`; the empty table for a count of 0,
    /// and when measuring.
    fn take<T>(&mut self, count: usize) -> HeapTable<T> {
        let start = (self.at + 7) & !7;
        self.at = start + count * core::mem::size_of::<T>();
        if count == 0 || self.base.is_null() || self.at > self.len {
            return HeapTable::EMPTY;
        }
        // SAFETY: `[start, at)` lies within the `len` zeroed bytes `over` was
        // given, and zeroed memory is a `T` of every table carved here (the
        // sessions are written whole before any is read).
        unsafe { HeapTable::from_raw(self.base.add(start) as *mut T, count) }
    }
}

/// Carve the tables for the counts the params carry, in one fixed order so
/// a measuring pass and the carving pass agree. The continuity surface's
/// buffers exist only when it is wired. The sessions' send holds come back
/// as one block for `take_tables` to hand out per session.
unsafe fn carve_tables(s: &mut TlsState, c: &mut Carve) -> HeapTable<u8> {
    let n = usize::from(s.sessions_cap);
    let a = usize::from(s.anchors_cap);
    s.sessions = c.take(n);
    s.eph = c.take(n);
    s.passthrough = c.take(n);
    s.dials = c.take(n);
    s.anchors = c.take(a);
    s.anchor_lens = c.take(a);
    s.cred_stage_trust = c.take(if CRED_ROTATE { a * MAX_CERT_LEN } else { 0 });
    s.dgram_hellos = c.take(if dgram(s) { HELLO_SLOTS } else { 0 });
    s.label_id.inbox = c.take(if s.identity_cert_in >= 0 {
        ID_INBOX_BYTES
    } else {
        0
    });
    s.label_id.issuer = c.take(usize::from(
        s.identity_cert_in >= 0 && s.label_id.trust_issuer != 0,
    ));
    if s.cont_in < 0 {
        return HeapTable::EMPTY;
    }
    s.cont_scratch = c.take(CONT_SCRATCH_SIZE);
    s.cont_inbox = c.take(CONT_SCRATCH_SIZE);
    s.cont_record = c.take(TLS_CKPT_RECORD_MAX);
    s.redeliver = c.take(CONT_REDELIVER_MAX);
    s.shadows = c.take(MAX_TLS_SHADOWS);
    c.take(n * TX_HOLD_SIZE)
}

/// Take the instance's tables from its heap as one block (heap.md rule 5)
/// and initialise their slots. `Err` says what did not fit.
unsafe fn take_tables(s: &mut TlsState) -> Result<(), &'static [u8]> {
    let mut measure = Carve::measure();
    carve_tables(s, &mut measure);
    let total = measure.total();
    let refused: &'static [u8] = b"[tls] refusing to construct: the heap cannot hold `sessions` sessions and `anchors` anchors (heap.arena_bytes below what the manifest's [capacities] size)";
    let Ok(bytes) = u32::try_from(total) else {
        return Err(refused);
    };
    let block = heap_alloc(&*s.syscalls, bytes);
    if block.is_null() {
        return Err(refused);
    }
    core::ptr::write_bytes(block, 0, total);
    let mut carve = Carve::over(block, total);
    let mut holds = carve_tables(s, &mut carve);
    let mut i = 0;
    while i < s.shadows.len() {
        shadow_init_in_place(&mut s.shadows[i]);
        i += 1;
    }
    if let Some(c) = s.label_id.issuer.first_mut() {
        // SAFETY: the carved slot, written whole before it is read.
        core::ptr::write(c, IssuerCheck::idle());
    }
    // Slot-initialise the sessions: every field is written — the block is
    // zeroed, but enum/Option layouts are not promised to be zero-is-valid.
    // The writes never drop the old bytes.
    let mut i = 0;
    while i < s.sessions.len() {
        TlsSession::init_in_place(s.sessions.as_mut_ptr().add(i));
        if !holds.is_empty() {
            // SAFETY: `holds` is `sessions × TX_HOLD_SIZE` bytes of the
            // block; this session's are at `i × TX_HOLD_SIZE`.
            s.sessions[i].cont.tx_hold =
                HeapTable::from_raw(holds.as_mut_ptr().add(i * TX_HOLD_SIZE), TX_HOLD_SIZE);
        }
        i += 1;
    }
    Ok(())
}
/// Longest single certificate this module retains — each trust anchor, and
/// the leaf inside a configured chain.
const MAX_CERT_LEN: usize = 2048;
/// Longest certificate chain presented to a peer: the leaf followed by
/// whatever issuers it needs to reach the peer's anchor, as concatenated
/// DER. A bare leaf is the one-element case.
const MAX_CERT_CHAIN_BYTES: usize = 3072;
/// Longest expected DNS identity. A DNS name is at most 253 octets, but the
/// profile's names are service names in a configured deployment, and the
/// buffer is per-instance module state on targets that count kilobytes.
const MAX_EXPECTED_DNS: usize = 64;

/// Longest expected URI SAN. A SPIFFE ID is a trust domain plus a path and
/// runs longer than a hostname, so it gets its own bound rather than
/// borrowing the DNS one and silently truncating.
const MAX_EXPECTED_URI: usize = 256;

/// Longest `alpn` list (the comma-separated parameter), the builder's bound.
const ALPN_CFG_MAX: usize = 64;
/// Longest protocol name one `alpn` entry may hold: the negotiated name is
/// kept per session in `HandshakeDriver::alpn_selected` (and checkpointed at
/// that width), so a longer one could be offered but never recorded.
const ALPN_NAME_MAX: usize = 16;
/// What is offered and selected when no `alpn` is configured.
const ALPN_DEFAULT: &[u8] = b"h2,http/1.1";

/// Certificate validity posture.
const CLOCK_POLICY_REQUIRE: u8 = 0;

/// `mode` values.
const MODE_CLIENT: u8 = 0;

/// `verify_peer` values (server mode): 0 requests no client certificate, 1
/// requires one, 2 requests one and admits a client that presents none.
const VERIFY_PEER_OPTIONAL: u8 = 2;
/// The longest identity key file: a PKCS#1 RSAPrivateKey of 4096 bits with
/// its CRT fields is about 2.4 KB; a PKCS#8 P-256 key is under 200 bytes.
const MAX_KEY_LEN: usize = 2400;

/// Where a rotation of credentials read from files decodes before it is
/// installed (cred_file.rs): beside the live buffers on `CRED_ROTATE`
/// targets, absent elsewhere, where the first read decodes in place.
const CRED_STAGE_CERT: usize = if CRED_ROTATE { MAX_CERT_CHAIN_BYTES } else { 0 };
const CRED_STAGE_KEY: usize = if CRED_ROTATE { MAX_KEY_LEN } else { 0 };

/// `transport` parameter values selecting which I/O path runs.
const TRANSPORT_TCP: u8 = 0; // TLS records over a net_proto stream channel.
const TRANSPORT_UDP: u8 = 1; // DTLS records over a datagram channel (RFC 9147).

/// Whether this instance carries DTLS records. Constant-false in the
/// `stream_client` variant, which refuses the transport at construction, so
/// the datagram path is not linked there.
#[inline(always)]
fn dgram(s: &TlsState) -> bool {
    !STREAM_CLIENT && s.transport == TRANSPORT_UDP
}

/// TARGET-SPECIFIC (same split as the session default): a TLS peer may send
/// application records up to the protocol maximum (2^14 plaintext +
/// header/tag), and a CLIENT-mode session pulling bulk data (e.g.
/// `ota_registry` downloading a node-image blob from a Go registry, which
/// sends 16 KiB records) must be able to buffer one full record or no
/// record ever decrypts. aarch64 (bcm2712 firmware and the process hosts) sizes
/// for the full record; the small-SRAM targets keep the 4 KiB buffer —
/// their deployments are server-side with small inbound records.
#[cfg(target_arch = "aarch64")]
const RECV_BUF_SIZE: usize = 16704;
#[cfg(not(target_arch = "aarch64"))]
const RECV_BUF_SIZE: usize = 4096;
// SCRATCH_SIZE is defined in handshake_driver.rs.
/// The frame scratch every command is assembled in and every short control
/// frame read into: the largest record `cipher_out` writes
/// (`CIPHER_OUT_MAX_RECORD`), within what `ip` accepts on each target — a
/// whole 8 KiB command on aarch64, one segment's worth on the small-SRAM
/// targets.
#[cfg(target_arch = "aarch64")]
const NET_SCRATCH_SIZE: usize = 8195;
#[cfg(not(target_arch = "aarch64"))]
const NET_SCRATCH_SIZE: usize = 1600;
/// Ciphertext retention window for TCP-level retransmission. Holds the
/// encrypted records TLS has written to `cipher_out` on a connection the
/// transport granted `net_proto::flag::RETX` (it keeps no copy itself), so
/// they can be replayed on `MSG_RETX_REQUEST` without re-encryption. Two of
/// the largest records the target writes, so one in flight never stops the
/// next being sealed.
#[cfg(target_arch = "aarch64")]
const RETX_BUF_SIZE: usize = 16384;
#[cfg(not(target_arch = "aarch64"))]
const RETX_BUF_SIZE: usize = 4096;
const _: () = assert!(RETX_BUF_SIZE >= 2 * WIRE_RECORD_MAX);

/// Record bytes one `CMD_SEND` carries: the largest frame `cipher_out`
/// writes, less the frame overhead. TCP is a byte stream, so a longer
/// record is split over several commands rather than being an error — but
/// a record that fits one command needs no splitting anywhere on the path,
/// which is what the record writers below aim for.
const NET_CMD_RECORD_CAPACITY: usize = net_proto::data_capacity(CIPHER_OUT_MAX_RECORD);
const _: () = assert!(CIPHER_OUT_MAX_RECORD <= NET_SCRATCH_SIZE);

/// Largest handshake-message fragment carried by one record. Room is
/// kept for the compatibility ChangeCipherSpec record, which shares the
/// write with the last plaintext handshake record of a flight. Handshake
/// records stay one segment's worth (`HS_RECORD_CAPACITY`) on every target:
/// a flight is cut the same way wherever it is sent, and only application
/// data takes the larger command a target allows.
const HS_FRAGMENT_MAX: usize = record_payload_budget(HS_RECORD_CAPACITY, CCS_COMPAT_RECORD.len());

/// Record bytes one handshake `CMD_SEND` carries: a 1600-byte frame's.
const HS_RECORD_CAPACITY: usize = net_proto::data_capacity(1600);
const _: () = assert!(HS_RECORD_CAPACITY <= NET_CMD_RECORD_CAPACITY);

/// Largest application-data plaintext carried by one record. Nothing is
/// appended to an application record, so the whole command is available.
const CLEAR_CHUNK_MAX: usize = record_payload_budget(NET_CMD_RECORD_CAPACITY, 0);

/// Wire bytes of the largest record either writer emits, plus the
/// appended ChangeCipherSpec. Sizes the record staging buffers.
const WIRE_RECORD_MAX: usize = NET_CMD_RECORD_CAPACITY;

/// Whether this build's steps are paced: a profile prices the units of
/// its cryptography (`fluxor_sdk::crypto::pace`), and a record's AEAD is
/// one of them.
const PACED: bool = fluxor_sdk::crypto::pace::PROFILE.is_some();

/// The content one protected record carries at most on a paced core, both
/// the records this side seals and the records it asks its peer for, so
/// that most records open or seal as one unit of a step's share
/// (`record_cost::of`, about 20,000 instructions on a Cortex-M33 at this
/// size). A record dearer than what a step has left runs over steps
/// (`RecordUnit::Job`).
const PACED_RECORD_CONTENT: usize = 256;

/// The `record_size_limit` this instance offers (RFC 8449): the largest
/// protected record, content type included, its receive buffer takes
/// behind the record header and the tag, within what TLS 1.3 can name,
/// and on a paced core `PACED_RECORD_CONTENT`. A peer honouring it never
/// sends a record this side must refuse.
const RECORD_SIZE_LIMIT_OFFER: u16 = {
    let fits = RECV_BUF_SIZE - RECORD_HEADER_LEN - AEAD_EXPANSION;
    let fits = if PACED && fits > PACED_RECORD_CONTENT + 1 {
        PACED_RECORD_CONTENT + 1
    } else {
        fits
    };
    if fits > RECORD_SIZE_LIMIT_TLS13_MAX as usize {
        RECORD_SIZE_LIMIT_TLS13_MAX
    } else {
        fits as u16
    }
};
const _: () = assert!(RECORD_SIZE_LIMIT_OFFER >= RECORD_SIZE_LIMIT_MIN);

/// The application-data content this side puts in one record, before any
/// limit the peer sets: a command's worth, and on a paced core
/// `PACED_RECORD_CONTENT`; each record is cut further to what the step's
/// meter can seal (`record_content_now`).
const SEND_RECORD_CAP: usize = if PACED && CLEAR_CHUNK_MAX > PACED_RECORD_CONTENT {
    PACED_RECORD_CONTENT
} else {
    CLEAR_CHUNK_MAX
};

/// The handshake content this side puts in one protected record, before
/// any limit the peer sets, on the same terms.
const HS_FRAGMENT_CAP: usize = if PACED && HS_FRAGMENT_MAX > PACED_RECORD_CONTENT {
    PACED_RECORD_CONTENT
} else {
    HS_FRAGMENT_MAX
};
/// The `max_fragment_length` code this instance offers beside the limit
/// (RFC 6066 §4), for a server that implements only that: the largest
/// class whose protected record fits the receive buffer, 2^12 where it
/// holds a whole record, 2^11 on the 4 KiB targets; on a paced core the
/// smallest, 2^9, the nearest `PACED_RECORD_CONTENT`.
const MAX_FRAGMENT_LENGTH_OFFER: u8 = {
    let mut code = if PACED { 1u8 } else { 4u8 };
    while code > 1
        && (1usize << (8 + code as usize)) + RECORD_HEADER_LEN + AEAD_EXPANSION > RECV_BUF_SIZE
    {
        code -= 1;
    }
    code
};

/// Records a peer must send between two of its KeyUpdates. A rotation costs
/// an HKDF expansion and a key schedule per direction; a peer rotating more
/// often than this is spending this node's time, not protecting traffic.
const KEY_UPDATE_MIN_RECORDS: u32 = 16;

/// Write sequence at which this side rotates its own keys (RFC 8446 §5.5:
/// AES-GCM's bound is 2^24.5 records under one key).
const KEY_UPDATE_SEQ_LIMIT: u64 = 1 << 24;

const _: () = assert!(HS_FRAGMENT_MAX > 0 && CLEAR_CHUNK_MAX > 0);
const _: () = assert!(
    4 + 1 + 3 + MAX_CHAIN_LEN * 5 + MAX_CERT_CHAIN_BYTES <= SCRATCH_SIZE,
    "a Certificate message carrying the longest configured chain must fit one handshake message"
);
const _: () = assert!(
    RECORD_HEADER_LEN + CLEAR_CHUNK_MAX + AEAD_EXPANSION <= WIRE_RECORD_MAX,
    "an application record must fit the staging buffer and one command"
);
const _: () = assert!(
    RECORD_HEADER_LEN + HS_FRAGMENT_MAX + AEAD_EXPANSION + CCS_COMPAT_RECORD.len()
        <= WIRE_RECORD_MAX,
    "a handshake record plus its ChangeCipherSpec must fit one command"
);

// Net protocol message types (downstream: IP -> TLS -> HTTP)
/// Wire width of a `conn_id` on the net_proto surface (`contracts/net/net_proto.rs`
/// `CONN_ID_LEN`). Named rather than spelled as a literal offset at each use: a
/// bare `payload[1]` still compiles if the width moves, and reads the tail of
/// the conn id as the head of the next field.
const CONN_ID_LEN: usize = 2;

const NET_MSG_ACCEPTED: u8 = net_proto::MSG_ACCEPTED;
const NET_MSG_DATA: u8 = net_proto::MSG_DATA;
const NET_MSG_CLOSED: u8 = net_proto::MSG_CLOSED;
use abi::contracts::net::{stream_credit, stream_cursor, stream_retx, stream_trace};
use net_proto::{flag, CLOSED_GONE, CLOSED_PEER_FIN, CLOSED_TRUNCATED};
const NET_MSG_BOUND: u8 = net_proto::MSG_BOUND;
const NET_MSG_CONNECTED: u8 = net_proto::MSG_CONNECTED;
const NET_MSG_ERROR: u8 = net_proto::MSG_ERROR;
/// The peer's acknowledgement moved (`stream_retx`), on a RETX connection.
const NET_MSG_RETX_ACK: u8 = stream_retx::MSG_RETX_ACK;
/// Send retained bytes again (`stream_retx`), on a RETX connection.
const NET_MSG_RETX_REQUEST: u8 = stream_retx::MSG_RETX_REQUEST;
const NET_MSG_CREDIT: u8 = stream_credit::MSG_SEND_CREDIT;
/// A connection's trace context (`stream_trace`), received on a cipher
/// connection granted TRACE and re-emitted to a clear connection granted it,
/// with TLS's own span id.
const NET_MSG_TRACE_CTX: u8 = stream_trace::MSG_TRACE_CTX;
/// The stream's peer (`net_proto::MSG_PEER`), re-emitted on the clear side.
const NET_MSG_PEER: u8 = net_proto::MSG_PEER;
/// The connection's output horizon (`stream_cursor`), on a clear
/// connection granted CURSORS.
const NET_MSG_HORIZON: u8 = stream_cursor::MSG_CURSOR_HORIZON;
/// A stream resumed here by a takeover (`stream_cursor`), on a clear
/// connection granted CURSORS.
const NET_MSG_RESUMED: u8 = stream_cursor::MSG_CURSOR_RESUMED;

/// Records one session may have accepted for the wire and not yet written
/// (its strict hold, a stalled record, and slack).
const WH_SLOTS: usize = 40;

/// A session's output horizon in its consumer's clear bytes: every record
/// accepted for the wire, in wire order, tagged with the consumer's clear
/// byte count at its end; each record written pops its tag into `through`.
/// A record that does not carry the consumer's bytes (a KeyUpdate, an
/// alert) carries the count as it stood, so it moves nothing.
#[derive(Clone, Copy)]
struct WriteHorizon {
    /// Clear bytes the consumer handed down on this session (as this host
    /// holds it).
    clear_total: u64,
    /// The horizon: clear bytes in records written.
    through: u64,
    /// What the consumer was last told.
    reported: u64,
    /// A report is owed whatever the horizon (a connection that moved
    /// here: its consumer learns where the old one's output reached, 0
    /// included).
    owed: bool,
    fifo: [u64; WH_SLOTS],
    head: u8,
    count: u8,
    /// The accounting lost a record (the queue full, a hold dropped): the
    /// horizon stops, never claiming bytes it cannot prove.
    lost: bool,
}

impl WriteHorizon {
    const fn empty() -> Self {
        Self {
            clear_total: 0,
            through: 0,
            reported: 0,
            owed: false,
            fifo: [0; WH_SLOTS],
            head: 0,
            count: 0,
            lost: false,
        }
    }

    /// A record entered the wire order, carrying the consumer's bytes as
    /// they stand.
    fn push(&mut self) {
        if usize::from(self.count) == WH_SLOTS {
            self.lost = true;
            return;
        }
        let at = (usize::from(self.head) + usize::from(self.count)) % WH_SLOTS;
        self.fifo[at] = self.clear_total;
        self.count += 1;
    }

    /// The record last pushed did not enter the wire order after all.
    fn unpush(&mut self) {
        if self.count > 0 {
            self.count -= 1;
        }
    }

    /// The tag of the record `after` places from the end of the queue
    /// (1: the newest); the horizon when the queue is shorter.
    fn tag_from_end(&self, after: u64) -> u64 {
        let n = u64::from(self.count);
        if after == 0 || after > n {
            return self.through;
        }
        let k = (u64::from(self.head) + n - after) as usize % WH_SLOTS;
        self.fifo[k]
    }

    /// The oldest record accepted was written.
    fn pop(&mut self) {
        if self.count == 0 {
            // A record nobody accounted for: the order is no longer known.
            self.lost = true;
            return;
        }
        let tag = self.fifo[usize::from(self.head)];
        self.head = ((usize::from(self.head) + 1) % WH_SLOTS) as u8;
        self.count -= 1;
        if !self.lost && tag > self.through {
            self.through = tag;
        }
    }
}
/// The part of a `MSG_PEER` payload after its connection id.
const PEER_TAIL: usize = net_proto::PEER_LEN - net_proto::CONN_ID_LEN;

// Net protocol command types (upstream: HTTP -> TLS -> IP)
const NET_CMD_BIND: u8 = net_proto::CMD_BIND;
const NET_CMD_SEND: u8 = net_proto::CMD_SEND;
/// The answer to `MSG_RETX_REQUEST` (`stream_retx`): `[conn_id][seq: u32
/// LE][bytes]`, retained bytes sent again at their own sequence numbers.
const NET_CMD_RESEND: u8 = stream_retx::CMD_RETX_RESEND;
/// On the clear side, from a consumer granted CURSORS (`stream_cursor`):
/// `[conn_id][consumer_cursor][in_bytes]` — the connection's first
/// `in_bytes` clear bytes are consumed.
const NET_CMD_DELIVERED: u8 = stream_cursor::CMD_CURSOR_DELIVERED;
/// The most one resend carries: one `ip` segment.
const RESEND_MAX: usize = 1460;
const NET_CMD_CLOSE: u8 = net_proto::CMD_CLOSE;
/// `CMD_CLOSE`'s `how` byte for an orderly close, written after the conn id.
static HOW_ORDERLY: [u8; 1] = [net_proto::CLOSE_ORDERLY];

/// Whether this module keeps the session's sent records: the transport
/// granted `flag::RETX` on its connection, leaving the only copy here.
const fn retains(sess: &TlsSession) -> bool {
    sess.cipher_flags & flag::RETX != 0
}

/// What this module grants a clear connection that asked for `asked`, over
/// a cipher connection the transport granted `cipher`: the continuity
/// cursors it serves itself, the trace context when the transport hands it
/// one, and send credit where this instance serves it (`serves_credit`) and
/// knows how far the cipher side takes bytes: from its own retransmit
/// window (RETX) or from the transport's limit (CREDIT).
const fn clear_grant(asked: u8, cipher: u8, serves_credit: bool) -> u8 {
    let credit = if serves_credit && cipher & (flag::RETX | flag::CREDIT) != 0 {
        flag::CREDIT
    } else {
        0
    };
    asked & (flag::CURSORS | (cipher & flag::TRACE) | credit)
}

/// Whether this instance grants send credit on its clear side. Not a
/// datagram one, whose consumer sends messages; nor one with continuity
/// wired, where plaintext taken and not yet sealed would be in neither the
/// checkpoint nor the consumer's hands when the connection moves.
fn serves_credit(s: &TlsState) -> bool {
    s.cont_in < 0 && !dgram(s)
}

/// What to ask the transport for on a bind or dial made for a clear
/// request of `asked`: the trace context when the clear consumer wants it
/// or this module traces its own handshakes, and send credit when it is to
/// be granted on.
unsafe fn cipher_ask(s: &TlsState, asked: u8) -> u8 {
    let own = if dev_telemetry_enabled(&*s.syscalls) {
        flag::TRACE
    } else {
        0
    };
    let credit = if serves_credit(s) { flag::CREDIT } else { 0 };
    (asked & (flag::TRACE | credit)) | own
}

/// Whole records of plaintext a stream granted CREDIT may have here
/// unsealed. A consumer hears how far it may send behind whatever else waits
/// on its lane, so with one record it would stop after each: the rest is
/// what it goes on writing meanwhile. Four of 8 KiB where memory is counted
/// in megabytes; two of 1.6 KiB on the small-SRAM targets.
#[cfg(target_arch = "aarch64")]
const STAGE_RECORDS: usize = 4;
#[cfg(not(target_arch = "aarch64"))]
const STAGE_RECORDS: usize = 2;
/// The most plaintext a stream granted CREDIT keeps here unsealed. Its
/// consumer's limit is always this much past what has been sealed and
/// written on, so a command within the limit is always taken whole, whatever
/// the sizes the consumer sends in and however long the peer reads nothing.
const STAGE_MAX: usize = STAGE_RECORDS * (WIRE_RECORD_MAX - RECORD_HEADER_LEN - AEAD_EXPANSION);
const _: () = assert!(STAGE_MAX >= WIRE_RECORD_MAX && STAGE_MAX <= u16::MAX as usize);
/// Room application records leave in what the cipher side takes: an alert
/// and a KeyUpdate, sealed.
const WIRE_RESERVE: usize =
    (RECORD_HEADER_LEN + AEAD_EXPANSION + 2) + (RECORD_HEADER_LEN + AEAD_EXPANSION + 5);
/// The least of a longer stage worth a record of its own while the cipher
/// side has room for no more.
const STAGE_RECORD_MIN: usize = 1024;
const _: () = assert!(STAGE_RECORD_MIN <= STAGE_MAX / STAGE_RECORDS);
const _: () = assert!(
    STAGE_RECORD_MIN + RECORD_HEADER_LEN + AEAD_EXPANSION + WIRE_RESERVE <= RETX_BUF_SIZE,
    "an empty retransmit window takes the least record"
);
/// How long a stream its consumer closed may go on writing what it was
/// handed before the close, in ms. Past it the connection is reset.
const CLOSE_DRAIN_MS: u64 = 10_000;
/// How long after its last record a stream whose peer has finished sending
/// is kept for its consumer to go on answering, without `half_close`.
const ANSWER_GRACE_MS: u64 = net_proto::CLOSED_ID_GRACE_MS as u64;

/// Whether the clear consumer was granted send credit.
const fn credited(sess: &TlsSession) -> bool {
    sess.clear_flags & flag::CREDIT != 0
}

/// How many wire bytes the cipher side takes now: what the retransmit
/// window has free, what the transport's limit leaves. A window not yet
/// anchored bounds only a stream granted CREDIT, whose records wait for
/// the acknowledgements that free it.
fn wire_room(sess: &TlsSession) -> usize {
    let mut room = usize::MAX;
    if retains(sess) && (sess.retx_seq_anchored || credited(sess)) {
        room = RETX_BUF_SIZE.saturating_sub(usize::from(sess.retx_len));
    }
    if sess.cipher_flags & flag::CREDIT != 0 {
        let left = sess.cipher_limit.wrapping_sub(sess.cipher_sent);
        // A limit behind what was sent reads as none (`stream_credit::fits`).
        room = room.min(if left < 0x8000_0000 { left as usize } else { 0 });
    }
    room
}

/// Whether session `sess` waits for its consumer to confirm the peer's
/// certificate (`peer_auth: signalled`): no data passes either way.
fn session_unconfirmed(sess: &TlsSession) -> bool {
    sess.driver.dtls && sess.peer_cert.unconfirmed
}

/// Whether a stream still owes its consumer something that goes before its
/// data: the completion, the peer, what was agreed for the traffic beside
/// it, the resumption, the first send limit.
fn announce_owed(sess: &TlsSession) -> bool {
    sess.held_msg_type != 0
        || sess.peer_pending
        || sess.agreed_owed
        || sess.cont.resumed_owed
        || (credited(sess) && !sess.credit_told)
}
/// The dial: `[sock_type][flags][af][port][addr…][tag][dial]`. Its target is what this
/// client authenticates the peer as (a name → `dNSName`, sent as SNI under
/// `ca_dns`; an address → `iPAddress`, no SNI), unless `verify_hostname`
/// overrides it.
const NET_CMD_CONNECT_TO: u8 = net_proto::CMD_CONNECT_TO;

/// The port the DTLS client's `authority` takes when it names none.
const DTLS_DEFAULT_PORT: u16 = 4433;

/// Longest `authority` the DTLS client keeps — wider than any v4 literal
/// with a port needs (`255.255.255.255:65535` is 21 bytes). A longer value
/// is refused rather than truncated into a different host.
const DTLS_AUTHORITY_MAX: usize = 64;

/// The DTLS client's peer as configured, `host[:port]`.
///
/// Kept as text and parsed at construction so a value that is not an
/// authority refuses the instance with a reason, rather than becoming a
/// silent default nobody asked for.
#[repr(C)]
#[derive(Clone, Copy)]
struct DtlsAuthority {
    text: [u8; DTLS_AUTHORITY_MAX],
    len: u8,
    /// The text offered was longer than the buffer; `adopt` refuses it.
    overflow: u8,
}

impl DtlsAuthority {
    const fn empty() -> Self {
        DtlsAuthority {
            text: [0; DTLS_AUTHORITY_MAX],
            len: 0,
            overflow: 0,
        }
    }

    fn set(&mut self, text: &[u8]) {
        *self = DtlsAuthority::empty();
        if text.len() > DTLS_AUTHORITY_MAX {
            self.overflow = 1;
            return;
        }
        self.text[..text.len()].copy_from_slice(text);
        self.len = text.len() as u8;
    }

    /// Some text was offered, whether or not it fit.
    fn offered(&self) -> bool {
        self.len > 0 || self.overflow != 0
    }

    /// The peer as `(address, port)`, the address in network order. `None`
    /// when nothing fit, nothing was offered, or the text is not a
    /// v4-literal authority.
    fn adopt(&self, default_port: u16) -> Option<([u8; 4], u16)> {
        if self.overflow != 0 || self.len == 0 {
            return None;
        }
        let text = self.text;
        let (target, port) = net_proto::Target::parse(&text[..self.len as usize])?;
        match target {
            net_proto::Target::V4(a) => Some((a, port.unwrap_or(default_port))),
            _ => None,
        }
    }
}

// ============================================================================
// Session state
// ============================================================================

#[derive(Clone, Copy, PartialEq)]
enum SessionState {
    Idle,
    Allocated,
    Handshaking,
    Ready,
    Closing,
    Closed,
    Error,
}

struct TlsSession {
    state: SessionState,
    conn_id: u16,      // net_proto connection ID
    held_msg_type: u8, // held ACCEPTED/CONNECTED msg type to forward after handshake
    /// The peer's direction: `PEER_CLOSE_NOTIFY` the peer's
    /// close_notify arrived, `PEER_FIN` the transport reported the peer done
    /// (`ip`'s MSG_CLOSED), `PEER_CLOSED_TOLD` the consumer has been sent
    /// MSG_CLOSED, `PEER_CLOSED_OWED` it is still to be (an activated
    /// standby's, after the accept). Without `half_close` the session is
    /// ended a while after the last record it writes (`close_due_ms`).
    peer_closed: u8,
    /// Our own close (with continuity wired): `LOCAL_CLOSE_SENT` the
    /// consumer closed and our close_notify is sealed — the session stays,
    /// `Closing`, holding its retransmit window so the alert can be resent
    /// and the closing connection can move; `LOCAL_CLOSE_FWD` the transport
    /// close has gone to `ip` (after every record held before it).
    /// `LOCAL_CLOSE_DRAIN`: the consumer of a stream granted CREDIT closed
    /// it with bytes still to write; the session is `Closing` until they
    /// have gone, then the close_notify and the close.
    local_close: u8,
    /// This session's generation: carried on the ACCEPTED/CONNECTED it
    /// releases and in its `peer_identity` record's session id, so a
    /// consumer takes only this session's identity for the connection.
    generation: u16,

    /// Record-agnostic handshake state machine. Owns the key schedule,
    /// transcript, ECDH state, peer key share, peer cert pubkey, server
    /// random, ALPN selection, and handshake-message reassembly scratch.
    /// DTLS and QUIC drive the same `HandshakeDriver` with their own
    /// record / packet protection layers.
    driver: HandshakeDriver,

    // Traffic keys (record-coupled — derived from `driver.key_schedule`
    // secrets via TrafficKeys::from_secret; held here because the
    // record layer applies them to inbound/outbound records).
    read_keys: TrafficKeys,
    write_keys: TrafficKeys,

    /// The record-size agreement (RFC 8449, RFC 6066 §4). The peer's
    /// `record_size_limit` as offered (0 for none) and its
    /// `max_fragment_length` code (0 for none), as a server reads them
    /// from the ClientHello; the plaintext this side puts in one
    /// application record and in one protected handshake record, which the
    /// agreement caps below `SEND_RECORD_CAP` / `HS_FRAGMENT_CAP`.
    peer_record_size_limit: u16,
    peer_max_fragment_length: u8,
    send_record_max: u16,
    hs_fragment_max: u16,
    /// Bytes of the handshake message at the head of `driver.out_buf`
    /// already sent as records: a message cut into several fragments goes
    /// on from there when a fragment had to wait.
    hs_out_sent: u16,

    // Record reassembly buffer
    recv_buf: [u8; RECV_BUF_SIZE],
    /// Offset of the first unconsumed byte in `recv_buf`; `recv_len` bytes
    /// follow it. A consumed record moves the head forward, and the bytes
    /// behind it are moved down only when the tail has no room for a read
    /// (`recv_tail`).
    recv_head: usize,
    recv_len: usize,
    recv_expected: usize, // expected record payload size (0 = reading header)

    // Retransmit buffer — retains ciphertext (including the net_proto
    // CMD_SEND framing bytes) so MSG_RETX_REQUEST can replay unacked bytes
    // without re-encrypting, on a connection granted RETX. `retx_base_seq`
    // is the TCP sequence number of `retx_buf[0]`, anchored on the first
    // MSG_RETX_ACK for this connection.
    retx_buf: [u8; RETX_BUF_SIZE],
    retx_len: u16,
    retx_base_seq: u32,
    retx_seq_anchored: bool,
    /// Bytes at the window's front that end a record whose head the peer
    /// has acknowledged (0 when the window starts on a record), so the
    /// records it holds can be told apart (`continuity::retx_records`);
    /// `RETX_HEAD_UNKNOWN` for a window installed from a checkpoint, until
    /// it next empties.
    retx_head: u16,

    /// Traffic epochs: key updates applied per direction since the
    /// application keys were installed.
    read_epoch: u32,
    write_epoch: u32,
    /// Transport-continuity state for this connection (continuity.rs).
    cont: SessionContinuity,

    /// The identity this session expects of its peer: a DNS name,
    /// required as the leaf's `dNSName` SAN and sent as SNI under
    /// `ca_dns`, or (`expected_is_ip`) an address of 4 or 16 bytes,
    /// required as the leaf's `iPAddress` SAN and never sent as SNI. Set
    /// from the target of the `CMD_CONNECT_TO` the session was opened by —
    /// or from `verify_hostname` when that override is configured — and
    /// empty on a server session, which has no name to expect of a client.
    expected: [u8; MAX_EXPECTED_DNS],
    expected_len: u8,
    expected_is_ip: bool,

    /// Compatibility ChangeCipherSpec records consumed from this
    /// peer, capped at `MAX_COMPAT_CCS`.
    ccs_seen: u8,

    /// Middlebox-compat CCS injection (RFC 8446 §5). Set by
    /// `pump_send_server_hello` / `pump_send_hello_retry` to ask the
    /// outbound record bridge to append a 1-byte CCS record after the
    /// next plaintext record so they ship in the same TCP segment.
    pending_ccs: bool,
    /// Mirror of pending_ccs for the client side, set after the client
    /// emits ClientHello so the bridge can inject a CCS record before
    /// the first encrypted client flight.
    pending_ccs_client: bool,

    /// Latched MSG_PEER_IDENTITY envelope for sessions whose
    /// peer_identity output port was full at handshake completion.
    /// `pending_peer_identity_len > 0` means a retry is scheduled;
    /// `module_step` walks active sessions and retries the write
    /// each tick until either the channel accepts the envelope or
    /// the session is released. Sized for the MSG_PEER_IDENTITY
    /// envelope: 3 B header + 5 B fixed (u16 conn_id + replica +
    /// verified + svid_len) + 32 B SVID = PEER_IDENTITY_MAX_TOTAL.
    pending_peer_identity: [u8; PEER_IDENTITY_MAX_TOTAL],
    pending_peer_identity_len: u8,

    /// Observability: monotonic-micros start of this session's `tls.handshake`
    /// span, latched when the handshake begins and the telemetry port is wired
    /// (`0` = no span).
    span_start_us: u64,
    /// Steps this handshake has made no progress; see `hs_stall_note`.
    hs_idle_steps: u16,
    /// The error site that ended this session; chooses the alert it ends with.
    err_site: u16,
    /// Wall-clock millisecond by which this handshake must have completed
    /// (`handshake_deadline_ms` from its start); past it the session fails.
    hs_deadline_ms: u64,
    /// Protected records opened since the peer's last KeyUpdate; starts at
    /// `KEY_UPDATE_MIN_RECORDS` so the first is always admitted.
    ku_records: u32,
    /// A record's AEAD run over steps, one no step's share holds whole
    /// (`record_unit`): the record at the head of the receive buffer
    /// opened (`AEAD_OPEN`), a DTLS record in the datagram queue opened
    /// (`AEAD_DGRAM_OPEN`), or a DTLS application record sealed in
    /// `tx_stall` (`AEAD_DGRAM_SEAL`).
    aead: ChaChaPolyJob,
    aead_on: u8,
    /// The DTLS record the job opens or seals: its number, its epoch, and
    /// whether it is under the retained previous read keys; for a seal its
    /// text's length and its whole record's.
    aead_seq: u64,
    aead_epoch: u16,
    aead_prev: bool,
    aead_text: u16,
    aead_total: u16,
    /// The transport closed the connection while received records still
    /// waited (`inbound_held`): its MSG_CLOSED kind, ended once they are
    /// the consumer's (`release_held_closes`).
    closed_held: bool,
    closed_kind: u8,
    /// A sealed application record `cipher_out` or this session's retransmit
    /// window had no room for: the next record the peer expects, written
    /// before anything else of this session. Only this session waits on it.
    /// A stream granted CREDIT never stalls a sealed record: it holds here
    /// the `tx_open` bytes of plaintext it took and has not sealed
    /// (`flush_staged`), up to `STAGE_MAX`.
    tx_stall: [u8; STAGE_MAX],
    tx_stall_len: u16,
    tx_open: u16,
    /// The send limit the consumer was last told, and whether it has been
    /// told one.
    tx_told: u32,
    credit_told: bool,
    /// On a cipher connection granted CREDIT: wire bytes written, and the
    /// transport's limit on them.
    cipher_sent: u32,
    cipher_limit: u32,
    /// When a stream closed by its consumer with bytes still to write
    /// (`LOCAL_CLOSE_DRAIN`) is reset instead. On an established one whose
    /// peer has finished, without `half_close`: when it is ended, set by
    /// each record written on; 0 not yet set.
    close_due_ms: u64,
    /// Cross-module trace context. `trace_ctx_trace`/`trace_ctx_parent` are the
    /// trace id + IP's span id received via `MSG_TRACE_CTX` (all-zero trace =
    /// none → root). `span_id` is this session's own span id, minted at
    /// handshake start, used for the `tls.handshake` span AND forwarded
    /// downstream so HTTP parents under it.
    trace_ctx_trace: [u8; 16],
    trace_ctx_parent: [u8; 8],
    /// W3C trace-flags byte latched from IP's `MSG_TRACE_CTX` (low bit =
    /// `sampled`), re-emitted downstream so the sampling decision survives.
    trace_ctx_flags: u8,
    /// A `MSG_TRACE_CTX` is queued to forward downstream, to be emitted
    /// ONLY after the held accept write lands (so HTTP's slot exists and
    /// parents under this session's span). Latched at handshake completion
    /// and cleared once the trace frame is actually written — so a
    /// back-pressured `clear_out` that delays the accept doesn't drop the
    /// parent trace context (the Ready loop retries both together).
    trace_ctx_pending: bool,
    /// The stream's peer as the transport reported it (`MSG_PEER`, after its
    /// connection id), and whether one arrived. Re-emitted on the clear side
    /// right after the held accept, before any data: `peer_pending` holds the
    /// session's data until it has been written.
    peer: [u8; PEER_TAIL],
    peer_have: bool,
    peer_pending: bool,
    /// The clear consumer's dial this client session answers
    /// (`PendingDial::downstream`): carried by the `MSG_CONNECTED` or the
    /// `MSG_ERROR` that ends its wait. One that names no dial
    /// (`Dial::is_some`) for an accepted session, for a datagram client,
    /// which dials its own `authority`, and for a session that moved here,
    /// whose dial was answered where it was made: that one keeps the
    /// requester's tag alone.
    downstream: net_proto::Dial,
    span_id: [u8; 8],
    /// The output horizon (reported on a clear connection granted CURSORS).
    wh: WriteHorizon,
    /// What the transport granted the cipher connection
    /// (`net_proto::flag`): RETX keeps the retransmit window, TRACE brings
    /// the trace context, CREDIT the transport's send limit.
    cipher_flags: u8,
    /// What this module granted the clear connection: CURSORS reports the
    /// horizon and waits on the consumer's deliveries, TRACE hands the
    /// trace context up, CREDIT reports how far the consumer may send.
    clear_flags: u8,
    /// The datagram discipline of a DTLS session (dtls.rs): peer address,
    /// epochs, flights, acknowledgements. Inert on a stream session, and
    /// absent from a build without DTLS (`DGRAM_PARTS`).
    dgram: Part<Dgram, DGRAM_PARTS>,
    /// The profile agreed for the traffic beside a DTLS session
    /// (use_srtp.rs), and whether its consumer has yet to be told.
    agreed: u16,
    agreed_owed: bool,
    /// The secrets its consumer asks for (exporter.rs); as `dgram`.
    exporter: Part<Exporter, DGRAM_PARTS>,
    /// The peer's certificate, where the consumer confirms it
    /// (signalled.rs); as `dgram`.
    peer_cert: Part<PeerCert, DGRAM_PARTS>,
}

// A session slot is filled field by field where it lies
// (`TlsSession::init_in_place`, `write_fields_in_place!`): a session is tens
// of kilobytes, and `ptr::write(slot, TlsSession::empty())` is not built in
// place on thumb — the compiler assembles the driver and the session in
// stack temporaries and copies them, a 64 KiB frame under `module_new` that
// the measured stack admission charges to every graph carrying `tls`. Nor is
// it held as a flash-resident prototype, which would put its every zero byte
// in the module image.

impl TlsSession {
    /// Write the empty session into `p` field by field, the driver in place
    /// too.
    ///
    /// # Safety
    /// `p` is valid for writes of a `TlsSession` and holds no value that
    /// needs dropping.
    unsafe fn init_in_place(p: *mut Self) {
        write_fields_in_place!(p: TlsSession {
            state: SessionState::Idle,
            conn_id: 0,
            held_msg_type: 0,
            peer_closed: 0,
            local_close: 0,
            generation: 0,
            read_keys: TrafficKeys::empty(),
            write_keys: TrafficKeys::empty(),
            peer_record_size_limit: 0,
            peer_max_fragment_length: 0,
            send_record_max: SEND_RECORD_CAP as u16,
            hs_fragment_max: HS_FRAGMENT_CAP as u16,
            hs_out_sent: 0,
            recv_buf: [0; RECV_BUF_SIZE],
            recv_head: 0,
            recv_len: 0,
            recv_expected: 0,
            retx_buf: [0; RETX_BUF_SIZE],
            retx_len: 0,
            retx_base_seq: 0,
            retx_seq_anchored: false,
            retx_head: 0,
            read_epoch: 0,
            write_epoch: 0,
            cont: SessionContinuity::empty(),
            expected: [0; MAX_EXPECTED_DNS],
            expected_len: 0,
            expected_is_ip: false,
            ccs_seen: 0,
            pending_ccs: false,
            pending_ccs_client: false,
            pending_peer_identity: [0; PEER_IDENTITY_MAX_TOTAL],
            pending_peer_identity_len: 0,
            span_start_us: 0,
            hs_idle_steps: 0,
            err_site: 0,
            hs_deadline_ms: 0,
            ku_records: KEY_UPDATE_MIN_RECORDS,
            aead: ChaChaPolyJob::empty(),
            aead_on: AEAD_NONE,
            aead_seq: 0,
            aead_epoch: 0,
            aead_prev: false,
            aead_text: 0,
            aead_total: 0,
            closed_held: false,
            closed_kind: 0,
            tx_stall: [0; STAGE_MAX],
            tx_stall_len: 0,
            tx_open: 0,
            tx_told: 0,
            credit_told: false,
            cipher_sent: 0,
            cipher_limit: 0,
            close_due_ms: 0,
            trace_ctx_trace: [0; 16],
            trace_ctx_parent: [0; 8],
            trace_ctx_flags: 0,
            trace_ctx_pending: false,
            peer: [0; PEER_TAIL],
            peer_have: false,
            peer_pending: false,
            downstream: net_proto::Dial::none(net_proto::REQUESTER_TAG_NONE),
            span_id: [0; 8],
            wh: WriteHorizon::empty(),
            cipher_flags: 0,
            clear_flags: 0,
            dgram: Part([const { Dgram::empty() }; DGRAM_PARTS]),
            agreed: NO_SRTP_PROFILE,
            agreed_owed: false,
            exporter: Part([const { Exporter::empty() }; DGRAM_PARTS]),
            peer_cert: Part([const { PeerCert::empty() }; DGRAM_PARTS]),
        } nested {
            driver: HandshakeDriver::init_in_place,
        });
    }

    /// The first unconsumed byte of the receive buffer.
    fn recv_ptr(&self) -> *const u8 {
        // SAFETY: `recv_head + recv_len <= RECV_BUF_SIZE` is kept by every
        // writer, so the offset is within the array.
        unsafe { self.recv_buf.as_ptr().add(self.recv_head) }
    }

    /// `n` bytes at the head of the receive buffer have been consumed.
    fn recv_consume(&mut self, n: usize) {
        self.recv_len -= n;
        self.recv_head = if self.recv_len == 0 {
            0
        } else {
            self.recv_head + n
        };
    }

    /// Where a read appends and how many bytes it may append: the room
    /// behind the held bytes, after moving them to the front of the buffer
    /// when nothing is left behind them.
    fn recv_tail(&mut self) -> (*mut u8, usize) {
        if self.recv_head + self.recv_len == RECV_BUF_SIZE && self.recv_head > 0 {
            // SAFETY: both ranges are within `recv_buf`; `copy` allows them
            // to overlap.
            unsafe {
                core::ptr::copy(
                    self.recv_buf.as_ptr().add(self.recv_head),
                    self.recv_buf.as_mut_ptr(),
                    self.recv_len,
                );
            }
            self.recv_head = 0;
        }
        let end = self.recv_head + self.recv_len;
        // SAFETY: `end <= RECV_BUF_SIZE`.
        (
            unsafe { self.recv_buf.as_mut_ptr().add(end) },
            RECV_BUF_SIZE - end,
        )
    }

    fn reset(&mut self) {
        // Traffic keys and IVs, and the ciphertext still queued for this
        // session; driver.reset() wipes the handshake's own material.
        // SAFETY: each pointer is a live `&mut` to an in-bounds element of
        // the array it indexes.
        unsafe {
            let mut i = 0;
            while i < 32 {
                core::ptr::write_volatile(&mut self.read_keys.key[i], 0);
                core::ptr::write_volatile(&mut self.write_keys.key[i], 0);
                i += 1;
            }
            let mut i = 0;
            while i < 12 {
                core::ptr::write_volatile(&mut self.read_keys.iv[i], 0);
                core::ptr::write_volatile(&mut self.write_keys.iv[i], 0);
                i += 1;
            }
        }
        let end = (self.recv_head + self.recv_len).min(RECV_BUF_SIZE);
        zeroize(&mut self.recv_buf[self.recv_head.min(end)..end]);
        self.recv_head = 0;
        self.driver.reset();
        self.state = SessionState::Idle;
        self.conn_id = 0;
        self.held_msg_type = 0;
        self.peer_closed = 0;
        self.local_close = 0;
        self.recv_len = 0;
        self.recv_expected = 0;
        self.peer_record_size_limit = 0;
        self.peer_max_fragment_length = 0;
        self.send_record_max = SEND_RECORD_CAP as u16;
        self.hs_fragment_max = HS_FRAGMENT_CAP as u16;
        self.hs_out_sent = 0;
        self.retx_len = 0;
        self.retx_base_seq = 0;
        self.retx_seq_anchored = false;
        self.retx_head = 0;
        self.read_epoch = 0;
        self.write_epoch = 0;
        self.cont.reset();
        self.expected = [0; MAX_EXPECTED_DNS];
        self.expected_len = 0;
        self.expected_is_ip = false;
        self.ccs_seen = 0;
        self.pending_ccs = false;
        self.pending_ccs_client = false;
        self.pending_peer_identity_len = 0;
        self.span_start_us = 0;
        self.err_site = 0;
        self.hs_deadline_ms = 0;
        self.ku_records = KEY_UPDATE_MIN_RECORDS;
        self.aead.zeroise();
        self.aead_on = AEAD_NONE;
        self.aead_seq = 0;
        self.aead_epoch = 0;
        self.aead_prev = false;
        self.aead_text = 0;
        self.aead_total = 0;
        self.closed_held = false;
        self.closed_kind = 0;
        self.tx_stall_len = 0;
        if self.tx_open != 0 {
            let end = usize::from(self.tx_open).min(STAGE_MAX);
            zeroize(&mut self.tx_stall[..end]);
            self.tx_open = 0;
        }
        self.tx_told = 0;
        self.credit_told = false;
        self.cipher_sent = 0;
        self.cipher_limit = 0;
        self.close_due_ms = 0;
        self.trace_ctx_trace = [0; 16];
        self.trace_ctx_parent = [0; 8];
        self.trace_ctx_flags = 0;
        self.trace_ctx_pending = false;
        self.peer = [0; PEER_TAIL];
        self.peer_have = false;
        self.peer_pending = false;
        self.downstream = net_proto::Dial::none(net_proto::REQUESTER_TAG_NONE);
        self.span_id = [0; 8];
        self.wh = WriteHorizon::empty();
        self.cipher_flags = 0;
        self.clear_flags = 0;
        self.read_keys = TrafficKeys::empty();
        self.write_keys = TrafficKeys::empty();
        self.agreed = NO_SRTP_PROFILE;
        self.agreed_owed = false;
        if DGRAM_PARTS != 0 {
            self.dgram.reset();
            self.exporter.reset();
            *self.peer_cert = PeerCert::empty();
        }
    }
}

// ============================================================================
// Module state
// ============================================================================

#[repr(C)]
struct TlsState {
    syscalls: *const SyscallTable,
    mode: u8, // 0=client, 1=server
    verify_peer: u8,
    /// Bits of a key-exchange ladder — P-256's, X25519's, and the ECDSA
    /// verification ladders — to process per pump tick. 256 runs a ladder
    /// in one call; smaller values yield between chunks so a step fits the
    /// tick and a second concurrent handshake doesn't wait for the first.
    ecdh_bits_per_step: u16,
    /// The core's clock at construction (`dev_sys_clock_hz`; 0 unknown):
    /// what a metered P-256 verification's per-step budget is derived at.
    sys_hz: u32,
    /// Rows of an RSA Montgomery product (and units of a modulus
    /// preparation) one step may spend on a deferred signature; 0 means
    /// the whole exponentiation in one step.
    rsa_rows_per_step: u16,
    /// The one RSA verify job this instance owns, shared by every session
    /// and by the DTLS peers: it is kilobytes, and a handshake that needs
    /// it waits for the session holding it. `rsa_owner` is that session
    /// (DTLS peers offset by `RSA_OWNER_DTLS`), or -1 when it is free. A
    /// build without RSA chain verification holds none (`RSA_JOBS`).
    rsa_verify: [RsaVerifyJob; RSA_JOBS],
    rsa_owner: i32,
    /// Vault calls the in-flight CertificateVerify signature has taken.
    sign_steps: u16,
    /// The session whose CertificateVerify the vault is signing (-1: none),
    /// the handshake it belongs to (`cv_handshake`: its randoms' leading
    /// halves) and the digest it signs: built once, in a step of its own, so
    /// a step that calls the vault spends nothing of its own beside the call.
    cv_signer: i16,
    cv_handshake: [u8; 32],
    cv_digest: [u8; 32],
    /// The vault was asked to sign `cv_digest`: its job is under way until
    /// an answer other than pending. A slot whose session ended meanwhile
    /// is answered out by the next signer, so the key is not held for the
    /// vault's idle bound.
    cv_asked: bool,
    /// The unread tail of a `MSG_DATA` frame for a handshaking session whose
    /// record buffer was full: its connection and the bytes still in
    /// `cipher_in`. Frames behind it wait until it has been absorbed, so
    /// the stream keeps its order and nothing is dropped while the
    /// handshake makes the room — a whole server flight can be a segment
    /// longer than the buffer while the key exchange still runs.
    hs_pending_conn: u16,
    hs_pending_left: u32,
    /// Emit per-phase `[tls] heavy ...` timing. Adds five
    /// `dev_micros` syscalls per tick (~25 µs at default tick_us);
    /// leave off for perf runs, on only when triaging step costs.
    diag_phase_timing: u8,
    /// Handshake state transitions a session may take per tick.
    /// 1 (the default) takes one leg per tick per session; a larger value
    /// lets a session with several legs queued take them in one tick. See
    /// the use site.
    handshake_pump_budget: u16,
    /// Milliseconds a stream handshake may take from its start.
    handshake_deadline_ms: u32,
    /// ALPN restriction for the server EncryptedExtensions selection.
    /// 0 (default) offers the `h2` > `http/1.1` preference. 1 restricts
    /// the advertised set to `http/1.1` only, so a client that offers
    /// both is steered to HTTP/1.1. An edge whose clear-side consumer is
    /// an h1-only proxy relay sets this: the relay can only route
    /// HTTP/1.1, so h2 must never be the negotiated protocol.
    alpn_h1_only: u8,
    /// The `alpn` parameter (schema tag 26): comma-separated protocol
    /// names, in this instance's preference order. A client offers them; a
    /// server selects the first of them the client offered. Empty: the
    /// default `h2,http/1.1` (`http/1.1` under `alpn_h1_only`).
    alpn_cfg: [u8; ALPN_CFG_MAX],
    alpn_cfg_len: u8,
    /// The `alpn` list is unusable (too long, an empty name, a name longer
    /// than `ALPN_NAME_MAX`); construction refuses.
    alpn_cfg_bad: u8,

    // Channel ports (4-port node: cipher side facing IP, clear side facing HTTP)
    cipher_in: i32,  // from IP: ciphertext net_proto frames
    cipher_out: i32, // to IP: ciphertext net_proto frames
    clear_in: i32,   // from HTTP: cleartext net_proto frames (commands)
    clear_out: i32,  // to HTTP: cleartext net_proto frames (events)
    /// Optional peer-identity output.
    /// Emits `MSG_PEER_IDENTITY` (msg_type 0x5A) per accepted
    /// TLS session after Finished. Wired only when a downstream
    /// consumer needs it; -1 when the port is unwired makes the
    /// emit a no-op. Channel slot: out[2].
    peer_identity: i32,
    /// Transport-continuity control ports, in[2] / out[3]; -1 when
    /// unwired, which makes the whole surface a no-op.
    cont_in: i32,
    cont_out: i32,
    /// Vault handle of the `tls-continuity-master` key each flow's sealing
    /// key is derived from; -1 until opened.
    cont_vault_handle: i32,
    /// Flows' sealing keys and custody recipients (continuity.rs).
    cont_keys: [ContKey; CONT_KEYS],
    cont_key_stamp: u32,
    /// This host's custody identity (`tls-custody`) and its public key.
    custody_signer: i32,
    custody_signer_open: bool,
    custody_signer_pub: [u8; 65],
    /// The ATTEST in flight, and an ATTEST that arrived meanwhile,
    /// held whole (`custody_held_len` bytes, 0 for none) until it is
    /// answered.
    custody_job: CustodyAttest,
    custody_held: [u8; CUSTODY_ATTEST_CMD_LEN],
    custody_held_len: u8,
    /// A command waiting for the vault to make the continuity master
    /// durable, or for a vault job of its own (`hold_for_vault`), held whole (`vault_held_len` bytes, 0
    /// for none, of command `vault_held_type`) since `vault_held_since`
    /// (ms, 0 when none is held).
    vault_held: [u8; VAULT_HELD_MAX],
    vault_held_len: u16,
    vault_held_type: u8,
    vault_held_since: u64,
    // The continuity surface's buffers: heap, taken only when `cont_in` /
    // `cont_out` are wired (`carve_tables`), empty otherwise.
    /// Standby shadows a checkpoint imports into (continuity.rs),
    /// `MAX_TLS_SHADOWS` of them.
    shadows: HeapTable<TlsShadow>,
    /// Frame assembly for everything the continuity surface emits
    /// (`CONT_SCRATCH_SIZE`).
    cont_scratch: HeapTable<u8>,
    /// The command being handled (`CONT_SCRATCH_SIZE`). Separate from the
    /// assembly scratch: a handler reads its command while it emits frames.
    cont_inbox: HeapTable<u8>,
    /// One checkpoint record under construction at CUT_EXPORT
    /// (`TLS_CKPT_RECORD_MAX`).
    cont_record: HeapTable<u8>,
    /// Deliveries an activated standby hands its worker again before
    /// anything newly opened (`[len:2][plaintext]` each,
    /// `CONT_REDELIVER_MAX`), for one session at a time, and how far they
    /// have gone.
    redeliver: HeapTable<u8>,
    redeliver_len: u32,
    redeliver_off: u32,
    /// Bytes of the first redelivery its consumer's predecessor consumed.
    redeliver_trim: u16,
    redeliver_idx: u16,
    redeliver_conn: u16,

    /// Pre-computed ephemeral ECDH key pairs, one per session (heap).
    eph: HeapTable<EphKey>,
    // Lifetime counters surfaced on the `[tls] hb` line. The pool
    // cliff signal is `ecdh_fallback_keygen > 0`: each count is a P-256
    // handshake that found the pool empty and waited for the refill.
    ecdh_pool_hit: u32,
    ecdh_fallback_keygen: u32,
    /// `tls_write_frame` failures across cipher_out / clear_out;
    /// non-zero in steady state means a downstream consumer is
    /// back-pressuring TLS. On the decrypted-record path the write is
    /// resumed on a later step, so a count there is pressure and not lost
    /// bytes. Emitted on the `[tls] hb` line.
    frame_write_dropped: u32,
    /// Strict pairs abandoned because the redelivery caps held with no
    /// consumption for `CONT_HORIZON_MS` (`continuity::redelivery_room`).
    redeliver_cap_abandoned: u32,
    /// Strict pairs abandoned because the record ceiling (`TS_TXREC_MAX`) records stood
    /// unacknowledged by the peer's transport, with no acknowledgement for
    /// `CONT_HORIZON_MS` (`continuity::strict_tx_room`).
    txrec_cap_abandoned: u32,
    /// `cont_out`'s ring, measured at `module_new` (`channel::WRITABLE` on the
    /// empty channel): whether it holds what a strict mirror may leave on it
    /// (`continuity::CONT_OUT_NEED`). A strict pairing is refused when it
    /// does not (`continuity::cont_out_admits_strict`).
    cont_out_strict_ok: bool,
    /// The peer's close_notify and its transport FIN end only the peer's
    /// direction, and the consumer may still write. With `half_close`, until
    /// it closes; without, for as long as the peer goes on taking what it
    /// writes (`answered_out`).
    half_close: u8,
    /// The sidebands the clear consumer's `CMD_BIND` asked for
    /// (`net_proto::flag`), granted to every connection the listener
    /// accepts as far as this module serves them.
    bind_flags: u8,
    /// The tag that `CMD_BIND` carried: its answer goes back on it, since
    /// toward the transport the bind is under this module's own.
    bind_tag: net_proto::RequesterTag,
    /// Binds forwarded and not yet answered.
    binds_open: u8,
    /// The sidebands the last clear-side dial asked for: what a client
    /// session resumed here by a takeover is granted.
    dial_flags: u8,
    /// The lane-wide grants the transport last made (`flag::RETX`,
    /// `flag::TRACE`): what a session resumed here by a takeover carries.
    cipher_grant: u8,
    /// Records held back because the retransmit window had no room for
    /// them (retried on a later step), and segments resent from it.
    retx_full: u32,
    retx_resent: u32,
    /// Inbound handshake records held back because the handshake queue
    /// could not take their plaintext. The record stays at the head of
    /// `recv_buf` and no key state moves, so the next tick retries it
    /// once the driver has drained a message.
    hs_intake_deferred: u32,
    /// Sessions that selected an AES-GCM suite on a build whose AES block
    /// cipher is not data-independent. Zero on bcm2712 (hardware AES) and
    /// on targets where `AES_GCM_SUITES_ENABLED` is false.
    aes_variable_time_selected: u32,

    // ── Background ECDH-pool refill (see `pump_ecdh_refill`) ──────────
    // The pool is one key per session, partly minted at `module_new`;
    // without refill it is permanently empty after as many handshakes, and
    // every later one waits on a key. This regenerates one consumed slot at
    // a time, its units while each step's meter allows, so the slot's heavy
    // work is spread across steps exactly like the handshake's own
    // agreement.
    /// How many pool slots were minted at construction; the rest start
    /// empty and are filled by the background refill.
    ecdh_pool_warm: u16,
    /// True while a slot is mid-regeneration (`refill_state` is in flight).
    refill_active: bool,
    /// Pool index being regenerated; only meaningful when `refill_active`.
    refill_slot: usize,
    /// Private scalar for the in-flight slot, staged until `k·G` completes.
    refill_priv: [u8; 32],
    /// The metered `k·G` for the in-flight slot.
    refill_state: PublicKeyState,
    /// What is left of this step's crypto budget (`crypto_meter`), set as
    /// the step begins: every metered computation the step runs (an
    /// agreement, a verification, a pool key) spends from it in turn, and a
    /// vault call that may take the provider's share is made only while it
    /// is untouched (`claim_step_share`).
    step_meter: Meter,
    /// The share `step_meter` was set with, and the kernel's µs clock as
    /// the step began: work the meter does not price (a hello's random, a
    /// record's cipher) still spends the step, and `meter_on_clock` takes
    /// it out of what is left before another unit starts.
    step_share: u32,
    step_mark_us: u32,
    /// Lifetime count of slots regenerated by the background refill.
    /// Emitted on the `[tls] hb` line to confirm the pool stays warm.
    ecdh_pool_refill: u32,

    /// The clear consumer's dials forwarded and not yet answered, one entry
    /// a session seat, each found by this module's own id for it.
    dials: HeapTable<PendingDial>,
    /// The id the last dial went to the transport under.
    last_dial: net_proto::DialId,
    /// The control frame `clear_out` had no room for (`clear_ctl`), whole,
    /// `clear_owed_len` bytes of it: written before anything else is, so
    /// what follows it on its connection stays behind it. Until then no
    /// frame is read that would be answered there too; every other is
    /// (`cipher_in_head_quiet`, `clear_in_head_quiet`). 0 for none.
    clear_owed: [u8; CLEAR_OWED_MAX],
    clear_owed_len: u8,

    /// Cleartext-passthrough connections, packed: entries `[..passthrough_len]`
    /// are live, in no particular order. When a SERVER-mode TLS instance's
    /// clear-side consumer (an h1 proxy relay) dials a cleartext backend, the
    /// resulting `MSG_CONNECTED` conn_id is recorded here instead of
    /// allocating a TLS session. Passthrough conns relay `MSG_CONNECTED` /
    /// `MSG_DATA` / `MSG_PEER` / `MSG_CLOSED` / `MSG_ERROR` (cipher→clear) and
    /// clear-side `CMD_SEND` / `CMD_CLOSE` (clear→cipher) RAW — no session, no
    /// crypto, no ClientHello. Inbound-terminated TLS sessions never enter
    /// this table, so the real-session data path (`find_session_by_conn_id` →
    /// encrypt/decrypt) is byte-identical. Every conn id the stream contract
    /// allows, 0 included, is an ordinary key; occupancy is the length, never
    /// a sentinel id.
    passthrough: HeapTable<PassthroughConn>,
    passthrough_len: u16,

    // Certificate and key (DER-encoded, loaded from params)
    cert: [u8; MAX_CERT_CHAIN_BYTES],
    cert_len: usize,
    key: [u8; MAX_KEY_LEN],
    key_len: usize,
    /// The vault suite of an RSA identity key, or 0 for a P-256 one: it
    /// decides the CertificateVerify scheme this instance signs with.
    identity_rsa_suite: u16,

    /// Selected peer-authentication profile. `PROFILE_NONE` is the
    /// absence of a profile, not a permissive one: a client instance
    /// carrying it does not construct.
    peer_auth: u8,
    /// `CLOCK_POLICY_REQUIRE` enforces certificate validity dates and
    /// treats a missing wall clock as a failure; `CLOCK_POLICY_UNCHECKED`
    /// is the explicitly recorded posture for a target with no time source.
    clock_policy: u8,
    /// Dials refused because the peer's certificate lifetime would be
    /// checked against a clock nobody has synchronised yet.
    clockless_dials: u32,

    /// Configured trust anchors, DER, in configured order: the
    /// deployment's bundle (`trust`) first, then any the operator appended
    /// at launch (`fluxor run --ca`), then the issuer adopted under
    /// `trust_issuer` once a certified chain has arrived. Under `pinned` each is a certificate
    /// whose subject public key is pinned; under `ca_dns` / `ca_uri` each
    /// is a certificate authority. Retained whole because closing a path
    /// needs an anchor's subject name as well as its key. A handshake
    /// selects one when its chain is walked and reads no other after.
    /// Both origins are one table to the walk: whichever role a session
    /// validates in — a client checking a server, or an mTLS server
    /// checking a client — sees every anchor here. Confining the
    /// operator's anchors to client-mode instances is done where the
    /// config blob is sealed, not in this module.
    anchors: HeapTable<[u8; MAX_CERT_LEN]>,
    anchor_lens: HeapTable<u16>,
    anchor_count: u8,
    /// The counts the tables are carved for: the `sessions` and `anchors`
    /// params.
    sessions_cap: u16,
    anchors_cap: u8,
    /// `trust: "system"`: verification is the platform's to answer, through
    /// the `trust` contract, and this instance holds no anchors of its own.
    trust_system: bool,
    /// Plaintext decrypted but not yet handed to the clear consumer, held in
    /// `record_scratch` until it has all gone. Non-zero `clear_pending_len`
    /// means no other record may be decrypted, in ANY session: the scratch is
    /// one module-wide buffer and overwriting it would lose bytes the peer
    /// believes were delivered. So the hold is at most one record — under
    /// `RECV_BUF_SIZE` bytes — and everything behind it waits as ciphertext,
    /// first in the session's `recv_buf` and then in the `cipher_in` channel.
    /// Nothing is dropped or truncated on this path and nothing is sent
    /// twice: `clear_pending_off` is the byte the consumer stopped at.
    clear_pending_off: usize,
    clear_pending_len: usize,
    clear_pending_conn: u16,
    clear_pending_idx: u16,
    /// How many of the configured `anchors`, counted back from the last
    /// configured one, the operator appended. Reported with every accepted chain so a log reader can
    /// tell a deployment's trust from a launch-time widening.
    anchor_operator: u8,
    /// A configured anchor was refused — it did not parse under the
    /// supported profile, was over-long, or was the ninth. The instance
    /// then declines to construct rather than run with fewer anchors than
    /// it was given.
    anchor_refused: bool,
    /// The `key_file` entry was longer than `MAX_KEY_LEN`. A truncated key
    /// is not a key, so the instance declines to construct.
    key_refused: bool,
    /// `cert_file`, `key_file` and `trust` named by path: read at runtime,
    /// and until read the instance serves no handshake (cred_file.rs).
    creds: CredSet,
    cred_stage_cert: [u8; CRED_STAGE_CERT],
    cred_stage_key: [u8; CRED_STAGE_KEY],
    /// `anchors × MAX_CERT_LEN` of heap on `CRED_ROTATE` targets, empty
    /// elsewhere.
    cred_stage_trust: HeapTable<u8>,
    /// Bumped each time anchors read from `trust` are replaced, so a link
    /// still stepping against a replaced slot fails rather than reading
    /// another anchor's key (`anchor_generation`).
    trust_epoch: u32,

    /// `verify_hostname`: the OVERRIDE of the peer identity a client expects.
    /// A stream session takes its name from the target of the
    /// `CMD_CONNECT_TO` that opened it; when this is set it is the expected
    /// name (SNI and `dNSName`) regardless of the target — a proxy, or a
    /// pinned host reached by address. A DTLS client, which dials the
    /// literal in its `authority`, has no named target and takes this or
    /// the address.
    expected_dns: [u8; MAX_EXPECTED_DNS],
    expected_dns_len: usize,

    /// Expected URI SAN, required of the peer leaf under
    /// `PROFILE_CA_URI`. Unlike `expected_dns` this feeds no SNI: a URI is
    /// not a server name, and a SPIFFE peer is identified by it rather
    /// than reached at it.
    expected_uri: [u8; MAX_EXPECTED_URI],
    expected_uri_len: usize,
    /// A `verify_hostname` or `verify_uri` this instance cannot hold whole,
    /// or a `verify_uri` no peer could satisfy: construction refuses. Either
    /// may arrive bound from the workload's environment, past the builder's
    /// checks.
    peer_name_refused: bool,

    /// Reason code of the most recent peer-certificate refusal
    /// (`x509.rs` `CERT_ERR_*`), retained for diagnostics.
    last_peer_auth_error: u32,

    /// KEY_VAULT slot handle for the identity private key, or -1 if the
    /// vault is unavailable. When >= 0, CertificateVerify signs via the
    /// vault and falls back to the in-module `key` on UNKNOWN_OP.
    key_vault_handle: i32,
    /// The embedded identity key waits for the vault: deposited from the
    /// first step (the vault is a provider of the graph, reachable once the
    /// graph is instantiated), and again each step while the vault answers
    /// `RETRY`. Nothing is served until it is in.
    identity_deposit_pending: bool,

    /// The identity named by `identity_label` (identity.rs): its key in the
    /// vault, its certificate from `identity_cert`. Inert without a label.
    label_id: LabelIdentity,
    /// in[3]: the certificate chain for a label identity.
    identity_cert_in: i32,
    /// out[4]: the label identity's certificate requests.
    identity_req_out: i32,

    // Sessions: the heap table carved for `sessions` (`take_tables`).
    sessions: HeapTable<TlsSession>,
    /// `conn_id` → seat + 1 for the session bound to it, 0 for none; written
    /// at allocation and checked against the seat on lookup, so a seat that
    /// was reset and reused for another conn misses here and falls back to
    /// the scan. On the RPs (one or two seats) the scan is the lookup.
    #[cfg(target_arch = "aarch64")]
    conn_slot: [u16; 1 << 16],

    // ------------------------------------------------------------------
    // DTLS mode (`transport == TRANSPORT_UDP`). The fields below are
    // unused (zero-initialised) when `transport == TRANSPORT_TCP`.
    // ------------------------------------------------------------------
    /// `TRANSPORT_TCP` (TLS records on a stream channel) or
    /// `TRANSPORT_UDP` (DTLS records on a datagram channel).
    transport: u8,
    /// TCP listener port this TLS server claims accepts on (multi-anchor
    /// demux): the `local_port` of the `MSG_BOUND` carrying this module's
    /// tag, not a neighbour's on a shared fan. 0 = unknown → claim every
    /// accept.
    accept_port: u16,
    /// The generation the next session takes (never 0: 0 is "none").
    next_generation: u16,
    /// The datagram endpoint of a UDP instance (shared `datagram_endpoint`
    /// core): one bound socket for every peer, sessions keyed by the
    /// address their datagrams arrive from.
    dgram_ep: DatagramEndpoint,
    /// DTLS listening UDP port (server) or local source port (client).
    dtls_port: u16,
    /// The DTLS client's peer, adopted from `authority` at construction:
    /// IPv4 in network order, and the UDP port.
    dtls_peer: [u8; 4],
    dtls_peer_port: u16,
    /// `authority` as the graph wrote it. Held rather than parsed in the
    /// parameter callback so construction, which knows the transport, is
    /// what decides whether the value belongs here at all.
    dtls_authority: DtlsAuthority,
    /// Milliseconds a Ready DTLS session may hear nothing before it is
    /// released (`dtls_idle_ms`); 0 for never.
    dtls_idle_ms: u32,
    /// The profiles of `srtp_profiles`, first the preferred, and how many;
    /// none on an instance whose sessions stand for no other traffic.
    /// `srtp_refused`: the value names something else.
    srtp_list: [u16; SRTP_PROFILES.len()],
    srtp_count: u8,
    srtp_refused: bool,
    /// Milliseconds an announced session waits for its confirmation under
    /// `peer_auth: signalled` (`confirm_within_ms`).
    confirm_ms: u32,
    /// The fingerprint of this instance's own certificate as its consumer
    /// was last told it (`own_cert_step`), and the hash that makes the next.
    own_cert_due: bool,
    own_cert_told: bool,
    own_cert_hashed: u16,
    own_cert: [u8; ss::FINGERPRINT_LEN],
    own_cert_hash: Sha256,
    /// The DTLS client's next dial: 0 now, `u64::MAX` while a session is
    /// live, else the wall-clock millisecond to dial at; and the backoff.
    dgram_redial_at_ms: u64,
    /// The module this DTLS instance serves has finished: its sessions end
    /// and none is opened.
    dgram_consumer_gone: bool,
    dgram_redial_ms: u32,
    /// The stateless cookie's HMAC keys, current and previous, and when the
    /// current one was minted (RFC 9147 §5.1).
    cookie_keys: [[u8; 32]; 2],
    cookie_rotated_ms: u64,
    cookie_have: bool,
    /// Hellos arriving in fragments from peers without a session
    /// (dtls_hello.rs), empty on a stream instance; and the hellos dropped:
    /// given up incomplete, too long, crowded out or malformed.
    dgram_hellos: HeapTable<HelloSlot>,
    dgram_hello_dropped: u32,
    /// Datagrams from a peer with no session and no hello to start one.
    dgram_unroutable: u32,
    /// Clear-side messages longer than one DTLS record carries, dropped.
    dgram_oversize_dropped: u32,
    /// The `record_size_limit` and `max_fragment_length` this instance
    /// offers (`RECORD_SIZE_LIMIT_OFFER`, `MAX_FRAGMENT_LENGTH_OFFER`); 0
    /// offers nothing. Lowered under `host-test` to stand in for a peer
    /// with a smaller receive buffer.
    record_size_limit_offer: u16,
    max_fragment_length_offer: u8,

    // Scratch buffer for net_proto frame assembly
    net_scratch: [u8; NET_SCRATCH_SIZE],
    /// Unread bytes of the `CMD_SEND` at the head of `clear_in`, left there
    /// when a record sealed from it stalled, and the connection they are for.
    /// Nothing else is read from the lane until they are sealed or, the
    /// connection gone, discarded.
    clear_left: u16,
    /// A staged stream's bytes wait for the next step's crypto meter alone.
    stage_unmetered: bool,
    /// Queued handshake output waits for the next step's crypto meter alone.
    hs_unmetered: bool,
    clear_left_conn: u16,
    /// One inbound datagram, read whole for the DTLS record path. In module
    /// state, not on the stack: a `RECV_BUF_SIZE` local would sit in a PIC
    /// module's frame on every datagram. A stream record is opened in place
    /// in its session's `recv_buf`, so a build without DTLS holds none
    /// (`DGRAM_SCRATCH`).
    rec_scratch: [u8; DGRAM_SCRATCH],
    /// Decrypt scratch for one inbound application record (sized like
    /// `recv_buf`); lives in module state, not on the kernel stack.
    record_scratch: [u8; RECV_BUF_SIZE],
    /// When the last `[tls] hb` line went out (`dev_millis`).
    beat_ms: u32,

    // ── Hot-path telemetry ─────────────────────────────────────────────
    //
    // TLS is the most expensive layer in the stack — the bulk of the cost
    // of a fresh connection — and it sits between two instrumented
    // modules. Without throughput and idleness counters of its own it is
    // the one place you cannot tell a compute-bound step from a
    // back-pressured or an idle one, because `ip` and `http` both emit
    // `[<mod>] tlm` and crypto-pool counters alone answer neither.
    //
    // `tlm` covers the CIPHER side (the `ip` seam) so `[tls] tlm rx/tx`
    // lines up directly against `[ip] tlm tx/rx` and a byte shortfall
    // localises to that edge. The CLEAR side (the `http` seam) is carried
    // on the `[tls] hb` line as `clr_rx` / `clr_tx`, comparable the same
    // way against `[http] tlm rx/tx`. Both emit on the same 5000-step
    // cadence as ip and http so the windows are actually alignable.
    tlm: TlmCounters,
    tlm_scratch: [u8; TLM_LINE_BUF_SIZE],
    /// Session lifecycle totals, CUMULATIVE — never reset per window,
    /// unlike the byte deltas beside them.
    ///
    /// The census on the same line is a SNAPSHOT, and a snapshot of a pool
    /// whose sessions are created and freed between heartbeats reads `sess=0`
    /// whether nothing ever happened or eleven handshakes ran and every one
    /// of them ended. Those are opposite diagnoses and the snapshot cannot
    /// tell them apart, which is exactly the hole that kept a control-plane
    /// transport defect open: `pool_hit=11, sess=0` says work happened and
    /// left no trace of where it went.
    ///
    /// `t_hs`/`t_rdy` are entries into `Handshaking`/`Ready`. The `f_*`
    /// counters are frees, by the site that did it — a session freed because
    /// the peer closed, because a consumer commanded a close, because it
    /// reached `Closed`, or because it errored — because "the handshake
    /// never finished" and "the handshake finished and something then closed
    /// the connection" need different fixes and look identical from outside.
    /// Which `SessionState::Error` assignment last fired, reported as
    /// `err_site=` on the heartbeat.
    ///
    /// There are ~49 places this state machine can refuse a handshake and
    /// from outside every one of them looks the same: a connection that
    /// opens, exchanges bytes, and closes with no alert. Knowing WHICH check
    /// refused is the difference between a bisect and a guess — it is what
    /// turned a defect that had survived a whole programme of work into a
    /// one-line answer.
    ///
    /// **The ids are mechanical, not an API.** They are assigned in source
    /// order and are NOT stable across edits: inserting an error site
    /// renumbers everything after it. An id is only meaningful against the
    /// tree that produced it, which is the right trade for a debugging aid
    /// — a stable enum here would be 49 names to invent and maintain for a
    /// field only ever read next to the source.
    last_err_site: u16,
    sess_handshaking_total: u32,
    sess_ready_total: u32,
    free_closed: u32,
    free_error: u32,
    free_peer_closed: u32,
    /// Accepted connections closed because the session table was full — the
    /// concurrent-TLS envelope being exceeded, counted so a load ladder can
    /// pin the number rather than count log lines. The table overflows before
    /// the arithmetic suggests: 64 simultaneous fresh handshakes exceed a
    /// 64-session table whenever sessions in teardown still hold their slots.
    sess_refused: u32,
    free_cmd_close: u32,
    /// Cleartext bytes read from `clear_in` (HTTP → TLS), delta per
    /// `[tls] hb` window.
    clear_in_bytes: u32,
    /// Cleartext bytes written to `clear_out` (TLS → HTTP), delta per
    /// `[tls] hb` window.
    clear_out_bytes: u32,
    /// `frame_write_dropped` snapshot at the top of `module_step`, so a
    /// step that lost a write can be counted once as a back-pressure step
    /// however many frames it dropped.
    fwd_pre_step: u32,

    // ── Pipeline-advancement instrumentation ──────────────────────────
    //
    // Byte counters and step histograms say how much work the module did.
    // Neither says whether it had more work available and stopped anyway,
    // which is what distinguishes "this stage is the gate" from "this stage
    // is starved waiting on someone else". A pipelined graph can sit well
    // under its CPU budget with every drop counter at zero and still be
    // rate-limited by a per-tick advancement rule; these two name where.
    /// Inbound frames drained this window (both sides summed).
    adv_items: u32,
    /// Steps that ended with `cipher_in` or `clear_in` still readable —
    /// tls had more to do and stopped. Sustained non-zero means tls is the
    /// gate; zero means it is keeping up and the queue is elsewhere.
    pend_steps: u32,
}

/// Period of `[tls] tlm` and `[tls] hb`, in milliseconds. Matches
/// `IP_TLM_PERIOD_MS` and the http consumer's own period, so a window from
/// any of the three modules on the ip→tls→http path covers the same
/// interval and the byte counts either side of an edge can be differenced
/// directly.
const TLS_TLM_PERIOD_MS: u32 = 5000;

/// Inbound net_proto frames drained per side, per `module_step`.
///
/// Without a budget each phase would take one frame per tick however many the
/// producer had queued, which caps a pipelined graph at one frame per side per
/// tick regardless of how much headroom the domain has. Burst does not
/// compensate: `MAX_BURST_STEPS` re-steps the same module rather than
/// advancing a request to the next one.
///
/// 8, deliberately below `ip`'s 32 RX budget. A larger drain lengthens every
/// step, which costs the latency-bound paths — single-connection keepalive
/// throughput is 1/latency and handshakes are round-trip bound — and buys
/// nothing once the queue is already being cleared each tick. This is a
/// throughput/latency trade: measure it under concurrency, because
/// single-connection latency is the metric a larger budget damages first.
const TLS_INBOUND_DRAIN_BUDGET: u32 = 8;

// ============================================================================
// Parameter definitions
// ============================================================================

fluxor_rt::define_params! {
    TlsState;

    1, mode, u8, 0
        => |s, d, len| { s.mode = p_u8(d, len, 0, 0); };

    // Server mode: whether a client certificate is asked for. 0 asks for
    // none; 1 sends CertificateRequest and refuses a client that presents no
    // certificate, or one that does not verify; 2 sends CertificateRequest
    // and admits a client that answers with an empty Certificate — no
    // CertificateVerify is due then, and the session reports no peer
    // identity, so bearer-token clients work beside certificate-holding
    // ones. A certificate that IS presented is verified exactly as under 1.
    // The same over DTLS as over a stream.
    2, verify_peer, u8, 1
        => |s, d, len| { s.verify_peer = p_u8(d, len, 0, 1); };

    3, ecdh_bits_per_step, u16, 256
        => |s, d, len| {
            let v = p_u16(d, len, 0, 256);
            s.ecdh_bits_per_step = if v == 0 { 1 } else if v > 256 { 256 } else { v };
        };

    // How many ephemeral ECDH keys to mint before this module is ready.
    //
    // The pool keeps key generation off the path of a handshake that
    // selects P-256 (an X25519 handshake takes no pool key).
    // Minting all of it at `module_new` would charge every deployment a
    // busy server's warm-up, a full ladder per key before anything else
    // runs, and a client that opens one connection would discard all but
    // one of them. So a few are minted here, making the first handshakes
    // instant, and `pump_ecdh_refill` fills the rest in the background at
    // the step's crypto meter. A deployment that accepts many
    // simultaneous handshakes from cold sets this higher and pays for what
    // it asked for; one that does not is not charged for it. Beyond the
    // warm count a P-256 handshake waits for `pump_ecdh_refill`, counted as
    // `ecdh_fallback_keygen` in the heartbeat.
    18, ecdh_pool_warm, u16, 4
        => |s, d, len| {
            // Clamped to the session count once the tables are carved.
            s.ecdh_pool_warm = p_u16(d, len, 0, 4);
        };

    4, transport, u8, 0
        => |s, d, len| { s.transport = p_u8(d, len, 0, 0); };

    5, dtls_port, u16, 4433
        => |s, d, len| { s.dtls_port = p_u16(d, len, 0, 4433); };

    // The certificate chain this instance presents, leaf first, and its
    // private key: absolute paths read at runtime through the `fs`
    // contract, PEM or DER (cred_file.rs). Until both are read no
    // handshake presents anything. The build-time form `${file:<path>}`
    // is embedded by the builder as extended tags 10 / 11 instead, and a
    // value naming both is refused.
    6, cert_file, str, 0
        => |s, d, len| { s.creds.files[CRED_CERT].set_path(core::slice::from_raw_parts(d, len)); };

    7, key_file, str, 0
        => |s, d, len| { s.creds.files[CRED_KEY].set_path(core::slice::from_raw_parts(d, len)); };

    // The next allocation is 34.
    // The one peer a DTLS client keeps a session with, `host[:port]` with
    // port 4433 when it names none: dialled once bound and again whenever
    // the session ends. Without it a DTLS instance dials what its consumer
    // asks for (`CMD_CONNECT_TO`). A v4 literal: a datagram session is keyed
    // by the address its records arrive from, so there is nothing to key on
    // until a name resolves, and `verify_hostname` is what names a peer
    // reached by address.
    17, authority, str, 0
        => |s, d, len| { s.dtls_authority.set(core::slice::from_raw_parts(d, len)); };

    8, diag_phase_timing, u8, 0
        => |s, d, len| { s.diag_phase_timing = p_u8(d, len, 0, 0); };

    // Handshake messages pumped per session per step. Clamped to >=1: 0
    // would stall every handshake forever rather than meaning "unlimited".
    9, handshake_pump_budget, u16, 1
        => |s, d, len| {
            let v = p_u16(d, len, 0, 1);
            s.handshake_pump_budget = if v == 0 { 1 } else { v };
        };

    // Wall-clock bound on a stream handshake, from the transport's accept or
    // connect to the session becoming ready. A peer that stops talking, or
    // never starts, releases its slot at the deadline instead of holding it
    // for the life of the connection; a dial whose hello random the CSPRNG
    // keeps refusing ends here too.
    14, handshake_deadline_ms, u32, 10000
        => |s, d, len| { s.handshake_deadline_ms = p_u32(d, len, 0, 10000); };

    // Milliseconds a Ready DTLS session may hear nothing from its peer
    // before it is released (a close_notify sent, best effort). Datagrams
    // report no peer close, so silence is the only sign the peer is gone.
    // 0: silence ends nothing. That is for a session that keys traffic
    // carried elsewhere, silent for as long as its call lasts: it ends when
    // its consumer closes it, or when its peer closes or starts over.
    29, dtls_idle_ms, u32, 60000
        => |s, d, len| { s.dtls_idle_ms = p_u32(d, len, 0, 60000); };

    // The protection profiles a DTLS session negotiates for traffic beside
    // it (`use_srtp`, RFC 5764): comma-separated names in this instance's
    // preference order, of `aes128_cm_sha1_80`, `aead_aes_128_gcm` and
    // `aead_aes_256_gcm`. A client offers them; a server takes the first of
    // its own the client offered; with none in common the handshake fails.
    // The consumer is told which was agreed, and may export secrets of the
    // session to key that traffic from (exporter.rs). Unset, a handshake
    // offers and answers none, and nothing is exported.
    32, srtp_profiles, str, 0
        => |s, d, len| {
            if len > 0 {
                match srtp_profiles_of(core::slice::from_raw_parts(d, len)) {
                    Some((list, n)) => {
                        s.srtp_list = list;
                        s.srtp_count = n;
                    }
                    None => s.srtp_refused = true,
                }
            }
        };

    // Under `peer_auth: signalled`: how long a session may stand announced
    // before its consumer has confirmed the peer's certificate. The
    // signalling that names it may arrive after the handshake is done.
    33, confirm_within_ms, u32, 10000, range 1..=600000
        => |s, d, len| { s.confirm_ms = p_u32(d, len, 0, 10000); };

    // The counts the instance's heap tables are carved for. The composer
    // sizes the heap from the same values (`[capacities]` in the manifest),
    // so a graph that seats more sessions or holds more anchors says so
    // here and pays for what it asked. `sessions` is the cap on concurrent
    // connections (a stream or a datagram peer each); `anchors` the trust
    // anchors the instance holds at once — the configured bundle, the
    // operator's, and an adopted issuer.
    30, sessions, u16, SESSIONS_DEFAULT, range 1..=MAX_SESSIONS
        => |s, d, len| { s.sessions_cap = p_u16(d, len, 0, SESSIONS_DEFAULT); };

    31, anchors, u8, ANCHORS_DEFAULT, range 1..=MAX_ANCHORS
        => |s, d, len| { s.anchors_cap = p_u8(d, len, 0, ANCHORS_DEFAULT); };

    // Rows of an RSA product one step may spend verifying a deferred
    // signature. 16 is a step of a few hundred microseconds on a Cortex-M33
    // at 4096 bits, and a few microseconds on an A76; 0 means whole.
    13, rsa_rows_per_step, u16, 16
        => |s, d, len| { s.rsa_rows_per_step = p_u16(d, len, 0, 16); };

    // Restrict the server's ALPN advertisement to `http/1.1` only. 0 keeps the
    // `h2` > `http/1.1` preference; 1 steers dual-offering clients to
    // HTTP/1.1 so an h1-only proxy edge never negotiates h2. The general
    // form is the `alpn` list (tag 26, `alpn_list`), which wins
    // when both are given.
    10, alpn_h1_only, u8, 0
        => |s, d, len| { s.alpn_h1_only = p_u8(d, len, 0, 0); };

    // Peer-authentication profile. `none` is not a permissive default: a
    // client-mode instance that still carries it refuses to construct.
    // `signalled` (DTLS): the peer proves the key of whatever certificate it
    // presents, and its session carries no data and exports nothing until
    // the consumer names that certificate (`CMD_SESSION_CONFIRM`).
    11, peer_auth, u8, 0, enum { none=0, pinned=1, ca_dns=2, ca_uri=3, signalled=4, insecure_no_verify=255 }
        => |s, d, len| { s.peer_auth = p_u8(d, len, 0, 0); };

    // Certificate validity posture. `require` needs a synchronised wall
    // clock and fails closed without one; `unchecked` records the operator's
    // decision to run without lifetime containment.
    12, clock_policy, u8, 0, enum { require=0, unchecked=1 }
        => |s, d, len| { s.clock_policy = p_u8(d, len, 0, 0); };

    // Trust anchors: an absolute path to one certificate or a bundle of up
    // to the instance's `anchors` (concatenated DER, or PEM), read at runtime like
    // `cert_file`; `system`, the platform's verifier (extended tag 17);
    // or the build-time `${file:<path>}`, which the builder embeds as
    // extended tag 12 and never packs here. Declared in the schema so
    // `[[requires_when]]` can bind to it. The id is the one the extended
    // `--ca` bundle also carries: plain and extended entries share the tag
    // space and are told apart by the 0x00 length-high byte.
    16, trust, str, 0
        => |s, d, len| {
            // A path read at runtime. `system` is the composer's to decide
            // (it lifts the literal to extended tag 17 and adds the graph's
            // `trust_store`), so a value bound at CREATE cannot select it:
            // here it is not an absolute path, and the instance refuses to
            // construct.
            s.creds.files[CRED_TRUST].set_path(core::slice::from_raw_parts(d, len));
        };

    // A server identity held in the key vault under this label, certified
    // at runtime (identity.rs): the key is opened or generated there and
    // never leaves it, and the certificate arrives on `identity_cert` in
    // answer to `identity_req`. Refused beside `cert_file` / `key_file`,
    // which would name a second identity.
    19, identity_label, str, 0
        => |s, d, len| { s.label_id.set_label(core::slice::from_raw_parts(d, len)); };

    // With `identity_label`: the issuer of the chain the instance is
    // certified with (its last certificate) is also a trust anchor — the
    // authority its peers chain to, minted at runtime where the graph could
    // not name it. Re-adopted on every renewal. Requires a CA profile.
    20, trust_issuer, u8, 0
        => |s, d, len| { s.label_id.trust_issuer = p_u8(d, len, 0, 0); };

    // Half-close (RFC 8446 §6.1 lets each side close its own direction):
    // the peer's close_notify, and the transport's report that the peer is
    // done (MSG_CLOSED from `ip`), end the peer's direction only. The
    // consumer is told with MSG_CLOSED and may still send until it closes
    // (its CMD_CLOSE sends our close_notify); records after the peer's
    // close_notify are ignored. 0: for as long as the peer goes on taking
    // what it sends, and a FIN with no close_notify is told as truncation
    // when the session ends.
    22, half_close, u8, 0
        => |s, d, len| { s.half_close = p_u8(d, len, 0, 0); };

    // The peer a client expects, overriding each dial's target: the SNI and
    // the `dNSName` the leaf must hold (a proxy, or a pinned host reached by
    // address); a DTLS client's name for the literal in `authority`. Held
    // whole or refused: a truncated name authenticates a different host.
    // A schema string, so a workload binds it from its environment
    // (`{env: NAME}`) and one image serves every cell.
    24, verify_hostname, str, 0
        => |s, d, len| {
            if len <= MAX_EXPECTED_DNS {
                core::ptr::copy_nonoverlapping(d, s.expected_dns.as_mut_ptr(), len);
                s.expected_dns_len = len;
            } else {
                s.peer_name_refused = true;
            }
        };

    // The URI SAN a peer leaf must satisfy under `peer_auth: ca_uri` (the
    // SPIFFE case): the URI itself, or any URI strictly under it when it
    // ends in `/`. Held whole and well formed (`uri_well_formed`) or
    // refused at construction, under every profile — the builder holds a
    // literal to the same rule, and an environment-bound value meets it here.
    25, verify_uri, str, 0
        => |s, d, len| {
            let v = core::slice::from_raw_parts(d, len);
            if len <= MAX_EXPECTED_URI && uri_well_formed(v) {
                core::ptr::copy_nonoverlapping(d, s.expected_uri.as_mut_ptr(), len);
                s.expected_uri_len = len;
            } else if len > 0 {
                s.peer_name_refused = true;
            }
        };

    // ALPN (RFC 7301): comma-separated protocol names in this instance's
    // preference order; a client offers them, a server selects the first
    // the client offered. Kept whole or refused: a clipped list would offer,
    // or select, a protocol nobody configured.
    26, alpn, str, 0
        => |s, d, len| {
            let list = core::slice::from_raw_parts(d, len);
            if alpn_list_ok(list) {
                core::ptr::copy_nonoverlapping(d, s.alpn_cfg.as_mut_ptr(), len);
                s.alpn_cfg_len = len as u8;
            } else if len > 0 {
                s.alpn_cfg_bad = 1;
            }
        };

    // With `identity_label`: what `identity_req` carries. `point`, the key's
    // SEC1 point (0x5B); `csr`, a PKCS#10 for it signed in the vault (0x5D),
    // for an issuer that takes proof of possession (identity.rs).
    27, identity_request, u8, 0, enum { point=0, csr=1 }
        => |s, d, len| { s.label_id.request_form = p_u8(d, len, 0, 255); };

    // With `identity_request: csr`: the request's subject, `CN=<this>`; at
    // most 64 printable ASCII bytes. Unset, the subject is empty.
    28, identity_subject, str, 0
        => |s, d, len| { s.label_id.set_subject(core::slice::from_raw_parts(d, len)); };
}

/// `TlsSession::peer_closed` bits.
const PEER_CLOSE_NOTIFY: u8 = 1;
const PEER_FIN: u8 = 2;
const PEER_CLOSED_TOLD: u8 = 4;
const PEER_CLOSED_OWED: u8 = 8;

/// The longest control frame `clear_ctl` keeps: a peer report and a trace
/// context are the longest it is given.
const CLEAR_OWED_MAX: usize = 48;
const _: () = assert!(
    NET_FRAME_HDR + net_proto::PEER_LEN <= CLEAR_OWED_MAX
        && NET_FRAME_HDR + stream_trace::CTX_LEN <= CLEAR_OWED_MAX
        && NET_FRAME_HDR + net_proto::CONNECTED_FIXED <= CLEAR_OWED_MAX
);
/// `TlsSession::local_close` bits.
const LOCAL_CLOSE_SENT: u8 = 1;
const LOCAL_CLOSE_FWD: u8 = 2;
const LOCAL_CLOSE_DRAIN: u8 = 4;

// ============================================================================
// Module ABI exports
// ============================================================================

fluxor_rt::module_facts! {
    state: TlsState,
    arena: HEAP_BASE_BYTES,
    records: [
        in 0 CIPHER_IN_ACCEPTS_RECORD = 1600,
        in 1 CLEAR_IN_ACCEPTS_RECORD = net_proto::FRAME_HDR + net_proto::DATA_HEAD + 8192,
        out 0 CIPHER_OUT_MAX_RECORD = NET_SCRATCH_SIZE,
        out 1 CLEAR_OUT_MAX_RECORD = abi::contracts::net::datagram::TRANSPORT_RECORD_MAX,
    ],
}

/// PIC module ABI entry: construct module state in `state`.
///
/// # Safety
/// `state` / `params` / `syscalls` are kernel-owned buffers passed
/// across the module ABI. The kernel guarantees `state` is at least
/// `_state_size` bytes and zero-initialised, and `params` covers
/// `params_len` bytes.
#[no_mangle]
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
    let s = &mut *(state as *mut TlsState);
    s.syscalls = syscalls;
    s.sys_hz = dev_sys_clock_hz(&*syscalls);
    s.cert_len = 0;
    s.key_len = 0;
    s.anchor_count = 0;
    s.trust_system = false;
    s.clear_pending_off = 0;
    s.clear_pending_len = 0;
    s.anchor_operator = 0;
    s.anchor_refused = false;
    s.key_refused = false;
    CredSet::init(&mut s.creds);
    s.trust_epoch = 0;
    s.expected_dns_len = 0;
    s.expected_uri_len = 0;
    s.peer_name_refused = false;
    s.alpn_cfg_len = 0;
    s.alpn_cfg_bad = 0;
    s.last_peer_auth_error = 0;
    s.key_vault_handle = -1;
    s.identity_deposit_pending = false;
    s.rsa_owner = -1;
    s.sign_steps = 0;
    s.cv_signer = -1;
    s.cv_asked = false;
    s.hs_pending_conn = 0;
    s.hs_pending_left = 0;
    s.ecdh_pool_hit = 0;
    s.ecdh_fallback_keygen = 0;
    s.frame_write_dropped = 0;
    s.redeliver_cap_abandoned = 0;
    s.txrec_cap_abandoned = 0;
    s.retx_full = 0;
    s.retx_resent = 0;
    s.hs_intake_deferred = 0;
    s.aes_variable_time_selected = 0;
    s.clear_owed_len = 0;
    s.last_dial = net_proto::DIAL_NONE;
    s.bind_flags = 0;
    s.bind_tag = net_proto::REQUESTER_TAG_NONE;
    s.binds_open = 0;
    s.dial_flags = 0;
    s.cipher_grant = 0;
    s.stage_unmetered = false;
    s.hs_unmetered = false;
    s.passthrough_len = 0;
    s.transport = TRANSPORT_TCP;
    s.accept_port = 0;
    s.next_generation = 1;
    s.dgram_ep = DatagramEndpoint::new();
    s.dtls_port = DTLS_DEFAULT_PORT;
    s.dtls_peer = [127, 0, 0, 1];
    s.dtls_peer_port = DTLS_DEFAULT_PORT;
    s.dtls_authority = DtlsAuthority::empty();
    s.dtls_idle_ms = DTLS_IDLE_DEFAULT_MS;
    s.srtp_list = [NO_SRTP_PROFILE; SRTP_PROFILES.len()];
    s.srtp_count = 0;
    s.srtp_refused = false;
    s.own_cert_told = false;
    s.own_cert = [0; ss::FINGERPRINT_LEN];
    own_cert_changed(s);
    s.dgram_redial_at_ms = 0;
    s.dgram_consumer_gone = false;
    s.dgram_redial_ms = 0;
    s.cookie_keys = [[0; 32]; 2];
    s.cookie_rotated_ms = 0;
    s.cookie_have = false;
    s.dgram_unroutable = 0;
    s.dgram_hello_dropped = 0;
    s.dgram_oversize_dropped = 0;
    s.record_size_limit_offer = RECORD_SIZE_LIMIT_OFFER;
    s.max_fragment_length_offer = MAX_FRAGMENT_LENGTH_OFFER;
    s.beat_ms = 0;
    s.tlm = TlmCounters::new();
    s.clear_in_bytes = 0;
    s.clear_out_bytes = 0;
    // Cumulative, so initialised here and NOT in the per-window reset.
    s.last_err_site = 0;
    s.sess_handshaking_total = 0;
    s.sess_ready_total = 0;
    s.free_closed = 0;
    s.free_error = 0;
    s.free_peer_closed = 0;
    s.free_cmd_close = 0;
    s.fwd_pre_step = 0;
    s.adv_items = 0;
    s.pend_steps = 0;

    let sys = &*s.syscalls;

    // Discover 4 channel ports
    // in[0] = cipher_in (from IP), in[1] = clear_in (from HTTP)
    // out[0] = cipher_out (to IP), out[1] = clear_out (to HTTP)
    s.cipher_in = dev_channel_port(sys, 0, 0);
    s.clear_in = dev_channel_port(sys, 0, 1);
    s.cipher_out = dev_channel_port(sys, 1, 0);
    s.clear_out = dev_channel_port(sys, 1, 1);
    s.peer_identity = dev_channel_port(sys, 1, 2);
    s.cont_in = dev_channel_port(sys, 0, 2);
    s.cont_out = dev_channel_port(sys, 1, 3);
    s.cont_out_strict_ok = cont_out_admits_strict(sys, s.cont_out);
    s.identity_cert_in = dev_channel_port(sys, 0, 3);
    s.identity_req_out = dev_channel_port(sys, 1, 4);
    s.cont_vault_handle = -1;
    s.cont_keys = [EMPTY_CONT_KEY; CONT_KEYS];
    s.cont_key_stamp = 0;
    s.custody_signer = -1;
    s.custody_signer_open = false;
    s.custody_job = NO_CUSTODY_ATTEST;
    s.custody_held_len = 0;
    s.vault_held_len = 0;
    s.vault_held_since = 0;
    s.redeliver_len = 0;
    s.redeliver_off = 0;
    s.redeliver_trim = 0;
    s.redeliver_idx = 0;
    s.redeliver_conn = 0;

    // Params first: the tables are carved for the counts they carry.
    set_defaults(s);
    if params_len >= 4 {
        let p = core::slice::from_raw_parts(params, params_len);
        if p[0] == 0xFE && p[1] == 0x01 {
            parse_tlv(s, params, params_len);
        }
    }

    // The continuity surface is the pair: a graph wires both ports or
    // neither. One alone would size the surface's buffers by one port and
    // drive them by the other.
    if (s.cont_in >= 0) != (s.cont_out >= 0) {
        let msg = b"[tls] refusing to construct: `cont_in` and `cont_out` are one surface; wire both or neither";
        dev_log(sys, 1, msg.as_ptr(), msg.len());
        return abi::answer::FAILED;
    }
    if let Err(msg) = take_tables(s) {
        dev_log(sys, 1, msg.as_ptr(), msg.len());
        return abi::answer::NO_MEMORY;
    }
    if usize::from(s.ecdh_pool_warm) > s.eph.len() {
        s.ecdh_pool_warm = s.eph.len() as u16;
    }

    // The extended TLV: the certificate, the key and the anchors, into the
    // tables just taken.
    parse_extended_params(s, params, params_len);
    if STREAM_CLIENT {
        if let Some(msg) = stream_client_admit(s) {
            dev_log(sys, 1, msg.as_ptr(), msg.len());
            return abi::answer::FAILED;
        }
    }
    if let Some(msg) = creds_admit(s) {
        dev_log(sys, 1, msg.as_ptr(), msg.len());
        return abi::answer::FAILED;
    }

    // Peer authentication is admitted here, before any channel is serviced:
    // a client with no trust policy must fail before network readiness, not
    // at its first byte. An anchor the module could not take is refused the
    // same way: the instance was given a trust set, and it either holds all
    // of it or does not run.
    if let Some(msg) = identity_admit(s) {
        dev_log(sys, 1, msg.as_ptr(), msg.len());
        return abi::answer::FAILED;
    }
    if s.anchor_refused {
        let msg = b"[tls] refusing to construct: a trust anchor does not parse, exceeds MAX_CERT_LEN, or the bundle exceeds the instance's `anchors`";
        dev_log(sys, 1, msg.as_ptr(), msg.len());
        return abi::answer::FAILED;
    }
    if !anchors_admissible(s) {
        let msg = b"[tls] refusing to construct: a trust anchor is not a CA (cA, keyCertSign, no critical extension outside the profile, a well-formed lifetime); a leaf to be trusted as itself is a `pinned` peer";
        dev_log(sys, 1, msg.as_ptr(), msg.len());
        return abi::answer::FAILED;
    }
    if s.key_refused {
        let msg = b"[tls] refusing to construct: the identity key exceeds MAX_KEY_LEN (2400 bytes)";
        dev_log(sys, 1, msg.as_ptr(), msg.len());
        return abi::answer::FAILED;
    }
    if s.alpn_cfg_bad != 0 {
        let msg = b"[tls] refusing to construct: `alpn` must be comma-separated names of 1..=16 bytes, 64 bytes in all";
        dev_log(sys, 1, msg.as_ptr(), msg.len());
        return abi::answer::FAILED;
    }
    if s.peer_name_refused {
        let msg = b"[tls] refusing to construct: `verify_hostname` must be at most 64 bytes and `verify_uri` a scheme://authority/path URI of at most 128 bytes (RFC 3986 unreserved, sub-delims, ':', '@', '/'); a truncated or malformed name authenticates a different peer";
        dev_log(sys, 1, msg.as_ptr(), msg.len());
        return abi::answer::FAILED;
    }
    // The DTLS client's peer. A datagram session is keyed by the address
    // its records arrive from, so this one is a literal; a peer known only
    // by name has nothing to key on until it answers. A stream instance
    // has no use for the parameter at all: it takes each session's peer
    // from the `CMD_CONNECT_TO` it forwards.
    if s.dtls_authority.offered() {
        if s.transport != TRANSPORT_UDP {
            let msg = b"[tls] refusing to construct: `authority` is the DTLS client's peer (transport: 1); a stream instance takes its peer from the CMD_CONNECT_TO it forwards";
            dev_log(sys, 1, msg.as_ptr(), msg.len());
            return abi::answer::FAILED;
        }
        match s.dtls_authority.adopt(DTLS_DEFAULT_PORT) {
            Some((ip, port)) => {
                s.dtls_peer = ip;
                s.dtls_peer_port = port;
            }
            None => {
                let msg = b"[tls] refusing to construct: `authority` must be a v4 literal `host[:port]` of at most 64 bytes; a DTLS peer known only by name has no address to key its session by";
                dev_log(sys, 1, msg.as_ptr(), msg.len());
                return abi::answer::FAILED;
            }
        }
    }
    if s.srtp_refused {
        let msg = b"[tls] refusing to construct: `srtp_profiles` is a comma-separated list of aes128_cm_sha1_80, aead_aes_128_gcm and aead_aes_256_gcm, each at most once";
        dev_log(sys, 1, msg.as_ptr(), msg.len());
        return abi::answer::FAILED;
    }
    if s.srtp_count > 0 && !dgram(s) {
        let msg = b"[tls] refusing to construct: `srtp_profiles` is of the traffic beside a DTLS session (transport: 1); a stream has none";
        dev_log(sys, 1, msg.as_ptr(), msg.len());
        return abi::answer::FAILED;
    }
    if s.peer_auth == PROFILE_SIGNALLED && !signalled_admissible(s) {
        let msg = b"[tls] refusing to construct: `peer_auth: signalled` is a DTLS instance's (transport: 1), and a server's needs the certificate it speaks of (verify_peer: 1)";
        dev_log(sys, 1, msg.as_ptr(), msg.len());
        return abi::answer::FAILED;
    }
    if s.verify_peer > VERIFY_PEER_OPTIONAL {
        let msg = b"[tls] refusing to construct: verify_peer is 0 (none), 1 (a client certificate is required) or 2 (optional)";
        dev_log(sys, 1, msg.as_ptr(), msg.len());
        return abi::answer::FAILED;
    }
    // A datagram session has no stream to move: the continuity ports
    // belong to a stream instance.
    if s.transport == TRANSPORT_UDP && (s.cont_in >= 0 || s.cont_out >= 0) {
        let msg = b"[tls] refusing to construct: transport continuity (cont_in / cont_out) is a stream instance's; a DTLS instance has no stream to move";
        dev_log(sys, 1, msg.as_ptr(), msg.len());
        return abi::answer::FAILED;
    }
    if !peer_auth_admissible(s) {
        let msg = b"[tls] refusing to construct: no peer-authentication profile (set peer_auth + trust; verify_uri for ca_uri; a ca_dns client is named by each dial's authority, or by verify_hostname, which must be a name)";
        dev_log(sys, 1, msg.as_ptr(), msg.len());
        return abi::answer::FAILED;
    }
    if s.peer_auth == PROFILE_INSECURE_NO_VERIFY {
        let msg = b"[tls] peer auth DISABLED - insecure_no_verify profile: the peer is encrypted to, not authenticated";
        dev_log(sys, 1, msg.as_ptr(), msg.len());
    } else if s.peer_auth == PROFILE_SIGNALLED {
        let msg = b"[tls] peers are vouched for by signalling: a session stays closed until its consumer confirms its certificate";
        dev_log(sys, 3, msg.as_ptr(), msg.len());
    } else if s.clock_policy != CLOCK_POLICY_REQUIRE {
        let msg = b"[tls] validity unchecked (clock_policy=unchecked): certificate lifetime is not enforced";
        dev_log(sys, 2, msg.as_ptr(), msg.len());
    }

    // Pre-compute ephemeral ECDH key pairs (one per session) during module_new.
    // This runs on the full kernel stack, avoiding PIC stack overflow.
    {
        let warm = usize::from(s.ecdh_pool_warm);
        let mut i = 0;
        while i < s.eph.len() {
            if i >= warm {
                // Not minted: marked consumed so nothing hands it out, and
                // so `pump_ecdh_refill` treats it as a slot to fill. There is
                // no key material here to leak — the slot is zeroed heap.
                s.eph[i].used = true;
                i += 1;
                continue;
            }
            let mut random = [0u8; 32];
            let rc = dev_csprng_fill(sys, random.as_mut_ptr(), 32);
            if rc < 0 {
                return abi::answer::FAILED;
            } // CSPRNG failure is fatal
            let (priv_key, pub_key) = ecdh_keygen(&random);
            s.eph[i].private = priv_key;
            s.eph[i].public = pub_key;
            s.eph[i].used = false;
            let mut j = 0;
            while j < 32 {
                core::ptr::write_volatile(&mut random[j], 0);
                j += 1;
            }
            i += 1;
        }
    }

    // An identity key read from `key_file` at runtime is deposited when it
    // is read (`creds_install`); an embedded one from the first step
    // (`identity_deposit_step`).
    s.identity_deposit_pending = s.key_len > 0;

    0
}

/// Deposit the embedded identity key while it waits for the vault. True
/// once it is in (or this identity is one the module holds itself); false
/// while the vault answers `RETRY`. A refusal leaves no identity to serve:
/// the instance stops with an error.
unsafe fn identity_deposit_step(s: &mut TlsState) -> Result<bool, i32> {
    if !s.identity_deposit_pending {
        return Ok(true);
    }
    match identity_key_deposit(s) {
        Ok(()) => {
            s.identity_deposit_pending = false;
            Ok(true)
        }
        Err(abi::answer::RETRY) => Ok(false),
        Err(rc) => {
            s.identity_deposit_pending = false;
            identity_key_wipe(s);
            let msg = b"[tls] the key vault did not take the identity key: no identity to serve";
            dev_log(&*s.syscalls, 1, msg.as_ptr(), msg.len());
            Err(rc)
        }
    }
}

/// Wipe the module's copy of the identity key.
fn identity_key_wipe(s: &mut TlsState) {
    zeroize(&mut s.key[..s.key_len]);
    s.key_len = 0;
}

/// Deposit the identity key in `s.key` into the key vault and wipe the
/// module's copy: an RSA or P-256 identity signs CertificateVerify only
/// through the vault's resumable `SIGN`. The vault's refusal when it does
/// not take the key (a target whose vault does not hold RSA, a malformed
/// scalar, no vault): such an identity cannot serve, and the module's copy
/// is wiped. `RETRY` (the vault not reachable yet) keeps the copy for the
/// identical repeat. A P-384 or Ed25519 identity stays in the module, which
/// signs it itself.
unsafe fn identity_key_deposit(s: &mut TlsState) -> Result<(), i32> {
    let sys = &*s.syscalls;
    s.identity_rsa_suite = 0;
    if s.key_len == 0 {
        return Ok(());
    }
    let rsa = rsa_identity_suite(&s.key[..s.key_len]);
    if rsa.is_none() && !identity_is_p256(s) {
        return Ok(());
    }
    // STORE: arg [suite][usage], the key in `data`. The mask is SIGN only:
    // this key exists to sign CertificateVerify and nothing else — not to
    // agree keys (the ephemeral ECDH key does that) and not to be exported.
    let mut key = [0u8; MAX_KEY_LEN];
    let (suite, n) = match rsa {
        // The vault takes the PKCS#1 form; a PKCS#8 wrapper is shed here,
        // where the key was already read as one.
        Some(suite) => {
            let pkcs1 = rsa_private_key_pkcs1(&s.key[..s.key_len]).unwrap_or(&[]);
            key[..pkcs1.len()].copy_from_slice(pkcs1);
            (suite, pkcs1.len())
        }
        None => {
            let mut raw = [0u8; 32];
            if s.key_len == 32 {
                raw.copy_from_slice(&s.key[..32]);
            } else {
                extract_ec_private_key(&s.key[..s.key_len], &mut raw);
            }
            key[..32].copy_from_slice(&raw);
            zeroize(&mut raw);
            (kv::suite::P256, 32)
        }
    };
    let mut arg = kv::store::encode(suite, kv::usage::SIGN);
    let handle = if n == 0 {
        abi::answer::INVALID
    } else {
        (sys.provider_call)(
            -1,
            kv::STORE,
            arg.as_mut_ptr(),
            arg.len(),
            key.as_mut_ptr(),
            n,
        )
    };
    zeroize(&mut key);
    if handle == abi::answer::RETRY {
        return Err(handle);
    }
    // The vault holds the authoritative copy, or nothing does: the module's
    // is wiped either way, so CertificateVerify cannot silently sign with a
    // plaintext key.
    identity_key_wipe(s);
    if handle < 0 {
        return Err(handle);
    }
    s.key_vault_handle = handle;
    if let Some(suite) = rsa {
        s.identity_rsa_suite = suite;
    }
    Ok(())
}

/// The vault suite of a `key_file` that is a PKCS#1 RSAPrivateKey, or
/// `None` for anything else (a P-256 key in either of its encodings). Read
/// by parsing the key as the vault will, so what is stored is what was
/// recognised.
fn rsa_identity_suite(der: &[u8]) -> Option<u16> {
    // A PKCS#1 key opens SEQUENCE, INTEGER 0, INTEGER n; a P-256 PKCS#8 or
    // SEC1 key does not have that shape, and neither parses here.
    if der.len() < 16 || der[0] != 0x30 {
        return None;
    }
    let pkcs1 = rsa_private_key_pkcs1(der)?;
    let mut key = RsaPrivateKey::empty();
    if !key.load_pkcs1_der(pkcs1) {
        return None;
    }
    let suite = match key.n.bits() {
        2048 => 10,
        3072 => 11,
        4096 => 12,
        _ => 0,
    };
    key.zeroize();
    if suite == 0 {
        None
    } else {
        Some(suite)
    }
}

/// Is `list` a usable `alpn` parameter: comma-separated names, each 1..=
/// `ALPN_NAME_MAX` printable ASCII bytes, `ALPN_CFG_MAX` bytes in all?
fn alpn_list_ok(list: &[u8]) -> bool {
    if list.is_empty() || list.len() > ALPN_CFG_MAX {
        return false;
    }
    list.split(|&b| b == b',').all(|n| {
        !n.is_empty() && n.len() <= ALPN_NAME_MAX && n.iter().all(|&c| (0x21..0x7F).contains(&c))
    })
}

/// The protocols this instance offers (client) or accepts (server), in its
/// preference order, comma-separated: the `alpn` parameter, else
/// `http/1.1` under `alpn_h1_only`, else `h2,http/1.1` over a stream and
/// none over datagrams, where no HTTP runs and a peer may refuse the names.
/// Copied out so a caller holding a session borrow can use it.
fn alpn_list(s: &TlsState) -> ([u8; ALPN_CFG_MAX], usize) {
    let mut out = [0u8; ALPN_CFG_MAX];
    let src: &[u8] = if s.alpn_cfg_len > 0 {
        &s.alpn_cfg[..s.alpn_cfg_len as usize]
    } else if s.alpn_h1_only != 0 {
        b"http/1.1"
    } else if dgram(s) {
        b""
    } else {
        ALPN_DEFAULT
    };
    out[..src.len()].copy_from_slice(src);
    (out, src.len())
}

/// Parse extended TLV entries: the chain (10) and key (11) the builder
/// embeds for `cert_file` / `key_file: "${file:<path>}"` (a bare path is a
/// schema param, read at runtime by cred_file.rs), the deployment's
/// embedded `trust` bundle (12), the operator's `--ca` bundle (16) and
/// `trust: system` (17). `verify_hostname`, `verify_uri` and `alpn` are
/// schema params (24..=26).
/// Scans the entire params
/// blob; extended entries use `tag + 0x00 + len_hi + len_lo`.
unsafe fn parse_extended_params(s: &mut TlsState, params: *const u8, params_len: usize) {
    if params.is_null() || params_len < 4 {
        return;
    }
    let data = core::slice::from_raw_parts(params, params_len);

    // Start scanning past the basic-TLV section. Its payload_len bytes
    // at offsets 2-3 can otherwise alias an extended-TLV header
    // (e.g. payload_len = 0x000c → bytes `0c 00 ..` matches tag 12).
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
    let end = params_len;

    // Search for extended TLV pattern: tag + 0x00 + len_hi + len_lo
    while pos + 4 <= end {
        let tag = data[pos];
        let ext_tags = tag == 10 || tag == 11 || tag == 12 || tag == 16 || tag == 17;
        if ext_tags && pos + 1 < end && data[pos + 1] == 0x00 && pos + 4 <= end {
            let len = ((data[pos + 2] as usize) << 8) | (data[pos + 3] as usize);
            let data_start = pos + 4;
            if data_start + len > end {
                break;
            }

            match tag {
                10 => {
                    // Certificate chain presented to the peer, leaf first,
                    // as concatenated DER. Retained whole or not at all: a
                    // truncated certificate is not a certificate, and the
                    // admission check refuses a server instance without one.
                    if len > 0 && len <= MAX_CERT_CHAIN_BYTES {
                        core::ptr::copy_nonoverlapping(
                            data.as_ptr().add(data_start),
                            s.cert.as_mut_ptr(),
                            len,
                        );
                        s.cert_len = len;
                    }
                }
                11 => {
                    // The identity key, whole or not at all: a truncated
                    // key is not a key, and construction refuses it.
                    if len <= MAX_KEY_LEN {
                        core::ptr::copy_nonoverlapping(
                            data.as_ptr().add(data_start),
                            s.key.as_mut_ptr(),
                            len,
                        );
                        s.key_len = len;
                    } else {
                        s.key_refused = true;
                    }
                }
                12 | 16 => {
                    // Trust anchors, one bundle per origin: the deployment's
                    // under 12, the operator's under 16. Both feed the same
                    // table through the same walk; only the provenance
                    // count differs.
                    let bundle = core::slice::from_raw_parts(data.as_ptr().add(data_start), len);
                    push_anchor_bundle(s, bundle, tag == 16);
                }
                17 => {
                    // `trust: "system"`. No anchors travel with it: the
                    // platform holds them and answers about them, so this
                    // instance verifies by asking rather than by walking a
                    // table of its own.
                    s.trust_system = len > 0 && *data.as_ptr().add(data_start) == 1;
                }
                _ => {}
            }
            pos = data_start + len;
        } else {
            pos += 1;
        }
    }
}

/// PIC module ABI entry: per-tick cooperative step.
///
/// # Safety
/// `state` must point to an initialised `TlsState`. The scheduler
/// guarantees no concurrent step invocation, so the unique re-borrow
/// is sound.
#[no_mangle]
pub unsafe extern "C" fn module_step(state: *mut u8) -> StepReturn {
    let s = &mut *(state as *mut TlsState);
    s.step_meter = crypto_meter(s);
    s.step_share = s.step_meter.left();
    s.hs_unmetered = false;
    s.step_mark_us = dev_micros(&*s.syscalls) as u32;
    match identity_deposit_step(s) {
        Ok(true) => {}
        Ok(false) => return StepReturn::Continue,
        Err(rc) => return StepReturn::error(rc),
    }
    transport_step(s)
}

/// One step of every session. The transport decides how bytes arrive and
/// leave — stream frames on `cipher_in`/`cipher_out`, or datagrams through
/// the bound endpoint — and the sessions, the handshake and the clear side
/// are the same whichever it is.
#[inline(never)]
unsafe fn transport_step(s: &mut TlsState) -> StepReturn {
    // Retry any peer-identity envelopes that couldn't ship at
    // handshake completion because the consumer was backed up.
    // Runs every tick to bound delivery latency without busy-
    // waiting — the inner `try_drain_pending_peer_identity` polls
    // first so quiet steps cost a single syscall per latched
    // session.
    service_pending_peer_identity(s);
    let cred_work = creds_step(s);
    let id_work = identity_step(s) || cred_work;

    // Hot-path telemetry snapshots, taken before any work so the end-of-step
    // idle/back-pressure classification sees this step alone.
    let rx_pre = s.tlm.bytes_in;
    let tx_pre = s.tlm.bytes_out;
    let bp_pre = s.tlm.bp_steps;
    s.fwd_pre_step = s.frame_write_dropped;

    let sys = &*s.syscalls;
    let mut did_work = id_work;
    if s.clear_owed_len > 0 && flush_clear_owed(s) {
        did_work = true;
    }
    if own_cert_step(s) {
        did_work = true;
    }

    // Transport continuity: acknowledgements are taken first, so a
    // horizon the standby confirms is crossed in this same step.
    if !STREAM_CLIENT && continuity_step(s) {
        did_work = true;
    }
    report_write_horizons(s);

    // `[tls] hb` heartbeat, on the period of `[ip] tlm` / `[http] tlm`:
    // windows that align are what lets a byte shortfall be pinned to a
    // specific edge. Due once per period of a module that is stepped; a
    // window is armed for it while traffic is unreported (`tls_arm`).
    let beat_now = dev_millis(sys) as u32;
    if beat_now.wrapping_sub(s.beat_ms) >= TLS_TLM_PERIOD_MS {
        s.beat_ms = beat_now;
        // Module-scope telemetry: emit cumulative crypto-pool / backpressure
        // counters to the `observe` collector (no-op when unwired). ids follow
        // `[observability].metrics`: 0=ecdh_pool_hit, 1=ecdh_fallback_keygen,
        // 2=frame_write_dropped.
        if dev_telemetry_enabled(&*s.syscalls) {
            let tsys = &*s.syscalls;
            let me = dev_self_index(tsys);
            if me >= 0 {
                let midx = me as u16;
                let t = dev_micros(tsys);
                let c = abi::contracts::telemetry::METRIC_COUNTER;
                dev_telemetry_metric(tsys, -1, midx, t, c, 0, s.ecdh_pool_hit as u64);
                dev_telemetry_metric(tsys, -1, midx, t, c, 1, s.ecdh_fallback_keygen as u64);
                dev_telemetry_metric(tsys, -1, midx, t, c, 2, s.frame_write_dropped as u64);
                // ids 3/4 = bytes_in / bytes_out. Read here, at the TOP of
                // the step, while `tlm` still holds the completed window —
                // `dev_tlm_maybe_emit` zeroes it at the END of this same
                // cadence step. Reading after that reset reports 0 on every
                // scrape — a counter that looks wired and measures nothing.
                dev_telemetry_metric(tsys, -1, midx, t, c, 3, s.tlm.bytes_in as u64);
                dev_telemetry_metric(tsys, -1, midx, t, c, 4, s.tlm.bytes_out as u64);
                dev_telemetry_metric(tsys, -1, midx, t, c, 5, s.redeliver_cap_abandoned as u64);
                dev_telemetry_metric(tsys, -1, midx, t, c, 6, s.txrec_cap_abandoned as u64);
            }
        }
        let buf = s.net_scratch.as_mut_ptr();
        let buf_max = s.net_scratch.len();
        let mut pos = 0usize;
        let emit = |bytes: &[u8], pos: &mut usize| {
            let mut k = 0;
            while k < bytes.len() && *pos < buf_max {
                *buf.add(*pos) = bytes[k];
                *pos += 1;
                k += 1;
            }
        };
        emit(b"[tls] hb pool_hit=", &mut pos);
        pos += fmt_u32_dec(s.ecdh_pool_hit, buf.add(pos));
        emit(b" fallback_keygen=", &mut pos);
        pos += fmt_u32_dec(s.ecdh_fallback_keygen, buf.add(pos));
        emit(b" frame_write_dropped=", &mut pos);
        pos += fmt_u32_dec(s.frame_write_dropped, buf.add(pos));
        emit(b" pool_refill=", &mut pos);
        pos += fmt_u32_dec(s.ecdh_pool_refill, buf.add(pos));
        emit(b" cap_abandoned=", &mut pos);
        pos += fmt_u32_dec(s.redeliver_cap_abandoned, buf.add(pos));
        emit(b" txrec_abandoned=", &mut pos);
        pos += fmt_u32_dec(s.txrec_cap_abandoned, buf.add(pos));
        // Clear-side (HTTP seam) byte deltas for this window. The cipher
        // side rides the `[tls] tlm` line at the end of the step; keeping
        // both on the same period means a window's four byte
        // counts describe one interval and the two seams can be differenced
        // against `[ip] tlm` and `[http] tlm` respectively.
        emit(b" clr_rx=", &mut pos);
        pos += fmt_u32_dec(s.clear_in_bytes, buf.add(pos));
        emit(b" clr_tx=", &mut pos);
        pos += fmt_u32_dec(s.clear_out_bytes, buf.add(pos));
        emit(b" adv=", &mut pos);
        pos += fmt_u32_dec(s.adv_items, buf.add(pos));
        emit(b" pend=", &mut pos);
        pos += fmt_u32_dec(s.pend_steps, buf.add(pos));
        // Session census: how many slots are live, and how many of those
        // are still mid-handshake.
        //
        // The census is what makes a session that neither completes nor
        // errors visible: the byte counters alone show traffic moving
        // without saying whether anything ever got past the handshake, so
        // `clr_rx > 0, clr_tx = 0` would say data arrived and nothing came
        // back while saying nothing about WHERE the sessions producing it
        // got to.
        //
        // Iterating a pool by anything but its occupancy is the bug the
        // `iter()` helper exists to make unavailable, so this uses it.
        let mut live = 0u32;
        let mut handshaking = 0u32;
        let mut ready = 0u32;
        for sess in s.sessions.iter() {
            match sess.state {
                SessionState::Idle => {}
                SessionState::Handshaking => {
                    live += 1;
                    handshaking += 1;
                }
                SessionState::Ready => {
                    live += 1;
                    ready += 1;
                }
                _ => live += 1,
            }
        }
        emit(b" sess=", &mut pos);
        pos += fmt_u32_dec(live, buf.add(pos));
        emit(b" hs=", &mut pos);
        pos += fmt_u32_dec(handshaking, buf.add(pos));
        emit(b" rdy=", &mut pos);
        pos += fmt_u32_dec(ready, buf.add(pos));
        // The seats the instance was carved for (`sessions`): "3 live of 8"
        // and "3 live of 64" describe different situations.
        emit(b" cap=", &mut pos);
        pos += fmt_u32_dec(s.sessions.len() as u32, buf.add(pos));
        // Cumulative lifecycle totals; see the field docs. Read them against
        // the snapshot: `t_hs=11 t_rdy=0` with `sess=0` is eleven handshakes
        // that started and none that finished, which the snapshot alone
        // reports identically to an idle module.
        emit(b" t_hs=", &mut pos);
        pos += fmt_u32_dec(s.sess_handshaking_total, buf.add(pos));
        emit(b" t_rdy=", &mut pos);
        pos += fmt_u32_dec(s.sess_ready_total, buf.add(pos));
        emit(b" f_closed=", &mut pos);
        pos += fmt_u32_dec(s.free_closed, buf.add(pos));
        emit(b" f_err=", &mut pos);
        pos += fmt_u32_dec(s.free_error, buf.add(pos));
        emit(b" f_peer=", &mut pos);
        pos += fmt_u32_dec(s.free_peer_closed, buf.add(pos));
        emit(b" f_cmd=", &mut pos);
        pos += fmt_u32_dec(s.free_cmd_close, buf.add(pos));
        emit(b" err_site=", &mut pos);
        pos += fmt_u32_dec(u32::from(s.last_err_site), buf.add(pos));
        emit(b" refused=", &mut pos);
        pos += fmt_u32_dec(s.sess_refused, buf.add(pos));
        if dgram(s) {
            emit(b" unrouted=", &mut pos);
            pos += fmt_u32_dec(s.dgram_unroutable, buf.add(pos));
            emit(b" hello_drop=", &mut pos);
            pos += fmt_u32_dec(s.dgram_hello_dropped, buf.add(pos));
        }
        dev_log(sys, 3, buf, pos);
        s.clear_in_bytes = 0;
        s.clear_out_bytes = 0;
        s.adv_items = 0;
        s.pend_steps = 0;
    }

    // Per-phase timing for the heavy-step diagnostic; see the field
    // docstring for the perf trade-off.
    let diag_on = s.diag_phase_timing != 0;
    let t0 = if diag_on { dev_micros(sys) } else { 0 };

    // ── Drive active handshake sessions ──
    //
    // For each handshaking session, the queue bridge runs:
    //   record_drain_inbound  — drain records → driver.in_buf
    //   pump_session          — drive the handshake state machine
    //                           (reads from in_buf, writes to out_buf)
    //   record_drain_outbound — drain driver.out_buf → records on cipher_out
    //
    // The queue holds bytes, not the level they are to go at: what is
    // drained goes under the keys installed then. So the outbound drain runs
    // after every pump step, and a stream's new keys are installed only once
    // the queue is empty (`handshake_output_sent`): a ServerHello goes in the
    // clear and a client's Finished under the handshake keys however long
    // `cipher_out` or the transport's credit keeps them waiting.
    let mut i = 0;
    while i < s.sessions.len() {
        // Observability: emit the `tls.handshake` span once the handshake has
        // resolved (Ready = ok, Error = failed). Done before the Closed/Error
        // branches below reset the slot. Zero-cost when the port is unwired.
        if dev_telemetry_enabled(&*s.syscalls) && s.sessions[i].span_start_us != 0 {
            let st = s.sessions[i].state;
            let resolved = st == SessionState::Ready
                || st == SessionState::Closing
                || st == SessionState::Closed
                || st == SessionState::Error;
            if resolved {
                emit_handshake_span(s, i, st != SessionState::Error);
                s.sessions[i].span_start_us = 0;
            }
        }
        if s.sessions[i].state == SessionState::Handshaking
            && dev_millis(sys) >= s.sessions[i].hs_deadline_ms
        {
            let msg: &[u8] = b"[tls] handshake deadline; session->Error";
            dev_log(sys, 2, msg.as_ptr(), msg.len());
            s.sessions[i].state = SessionState::Error;
            s.sessions[i].err_site = SITE_HANDSHAKE_DEADLINE;
            s.last_err_site = SITE_HANDSHAKE_DEADLINE;
        }
        if s.sessions[i].state == SessionState::Handshaking {
            // How many handshake state transitions this session may take per
            // tick (`handshake_pump_budget`).
            //
            // It is not a throughput knob. The loop below breaks as soon as
            // a pass neither drained input nor progressed the state machine,
            // so a handshake is paced by ARRIVING DATA (round trips), not by
            // this budget: there is rarely more than one transition's worth
            // of input queued for the budget to release. A budget of 4
            // instead of 1 measured identically at 32 concurrent connections
            // on the Pi 5 HTTPS rig. It stays a parameter for a latency-bound
            // peer that queues several legs at once.
            //
            // The default is 1: this is shared foundation code, and a graph
            // keeps one transition per tick unless it opts in.
            let mut steps = 0;
            // Floor at 1 here as well as in the param decoder. `set_defaults`
            // covers the no-params case, but a zero reaching this loop
            // means `steps < 0` is false on entry and NO session ever advances
            // a handshake — a total, silent failure to serve. Too severe a
            // failure mode to leave resting on an initialisation order.
            let pump_budget: u32 = if s.handshake_pump_budget == 0 {
                1
            } else {
                s.handshake_pump_budget as u32
            };
            while steps < pump_budget && s.sessions[i].state == SessionState::Handshaking {
                let drained = record_drain_inbound_one(s, i);
                meter_on_clock(s);
                let progressed = pump_session(s, i);
                record_drain_outbound(s, i);
                if !drained && !progressed {
                    if s.sessions[i].peer_closed & PEER_FIN != 0
                        && s.sessions[i].state == SessionState::Handshaking
                        && !handshake_finishable(s, i)
                    {
                        // The rest of its flight is never coming.
                        let cid = s.sessions[i].conn_id;
                        transport_closed(s, cid, CLOSED_GONE);
                        break;
                    }
                    hs_stall_note(s, i);
                    break;
                }
                s.sessions[i].hs_idle_steps = 0;
                did_work = true;
                steps += 1;
            }
        } else if s.sessions[i].state == SessionState::Closed {
            // Its consumer is told before the seat, which holds the tag its
            // dial is answered on, is freed.
            if s.sessions[i].peer_closed & PEER_CLOSED_OWED != 0 && !tell_session_ended(s, i) {
                i += 1;
                continue;
            }
            reap_closed(s, i);
        } else if s.sessions[i].state == SessionState::Error {
            // The peer is told why, once keys exist to say it under
            // (RFC 8446 §6.2), and its transport closed, best effort: a
            // peer not told finds out by timeout. The consumer always is
            // told, its dial answered if it still waits on one: the session
            // keeps its seat until that is written or kept.
            if !tell_session_ended(s, i) {
                i += 1;
                continue;
            }
            // A session whose strict holds still stand (its mirror over,
            // the coordinator's verdict or the lease not yet in) seals
            // nothing more, the alert included: it ends with a transport
            // abort.
            let held = s.sessions[i].cont.abandon_blocks();
            if s.sessions[i].write_keys.key_len != 0 && !held {
                send_alert(s, i, alert_for_site(s.sessions[i].err_site), false);
            }
            let cid = s.sessions[i].conn_id;
            if held {
                transport_close(s, cid, &[net_proto::CLOSE_ABORT]);
            } else {
                transport_close(s, cid, &HOW_ORDERLY);
            }
            s.free_error = s.free_error.wrapping_add(1);
            continuity_session_ending(s, i, abi::contracts::net::session_ctrl::END_TRANSPORT);
            s.sessions[i].reset();
        }
        i += 1;
    }

    // Datagram timers: retransmission, idle release, the client's dial, the
    // acknowledgements owed.
    if dgram(s) {
        dgram_step(s, &mut did_work);
    }

    // A record held back because the clear consumer had no room is retried
    // every step, not only when more ciphertext arrives. The peer may have
    // sent everything it intends to; what unblocks this is the CONSUMER
    // reading, which produces no event here at all. Nothing bounds how long
    // a record may be held: a consumer that never reads holds this one
    // record, and the ciphertext behind it, for as long as its session
    // lives.
    if s.clear_pending_len > 0 {
        // The hold names a slot and the connection it was decrypted for: a
        // slot freed and taken by another connection has nowhere for these
        // bytes to go.
        let idx = s.clear_pending_idx as usize;
        let same_conn = idx < s.sessions.len() && s.sessions[idx].conn_id == s.clear_pending_conn;
        if same_conn && s.sessions[idx].cont.rx_held() {
            // Decrypted under the strict profile, and held until its
            // RECORD_IN is acknowledged.
        } else if same_conn && s.sessions[idx].state == SessionState::Ready {
            let mut off = s.clear_pending_off;
            let pt_len = s.clear_pending_len;
            let conn_id = s.clear_pending_conn;
            if drain_clear_record(s, idx, conn_id, &mut off, pt_len) {
                s.clear_pending_len = 0;
                s.clear_pending_off = 0;
                note_delivered(s, idx, pt_len);
                did_work = true;
            } else {
                s.clear_pending_off = off;
            }
        } else {
            // Not a Ready session any more — closed, failed, or never
            // allocated — so the bytes have nowhere to go and are dropped
            // with the session they belonged to.
            s.clear_pending_len = 0;
            s.clear_pending_off = 0;
        }
    }

    let t1 = if diag_on { dev_micros(sys) } else { 0 };

    // ── Read from cipher_in (downstream: IP → TLS) ──
    //
    // A session whose mirrored transition awaits the standby takes
    // nothing: the frame at the lane head that is its stays where it is
    // and the producer, not a queue, absorbs the wait (continuity.rs).
    // Nothing is read while a strict mirror's next delta might not fit
    // `cont_out` (`continuity_cont_out_full`): asked before every frame.
    // On a UDP instance `cipher_in` carries the datagram contract instead,
    // and the loop below never runs.
    if dgram(s) {
        dgram_cipher_in(s, &mut did_work);
    }
    let mut ci_drained = 0u32;
    while !dgram(s) && ci_drained < TLS_INBOUND_DRAIN_BUDGET && !continuity_cont_out_full(s) {
        let poll_ci = (sys.channel_poll)(s.cipher_in, POLL_IN);
        if poll_ci <= 0 || (poll_ci as u32 & POLL_IN) == 0 {
            break;
        }
        if s.hs_pending_left > 0 {
            let si = find_session_by_conn_id(s, s.hs_pending_conn);
            if si >= 0 && continuity_session_gated_in(&s.sessions[si as usize]) {
                break;
            }
            if !absorb_pending_frame(s) {
                break;
            }
            did_work = true;
        }
        // While `clear_out` is owed a frame, nothing is read that would add
        // another behind it; what needs none goes on, for every session.
        if !cipher_in_head_admitted(s) || (s.clear_owed_len > 0 && !cipher_in_head_quiet(s)) {
            break;
        }
        let (msg_type, payload_len) = tls_read_header(sys, s.cipher_in);
        // A partial header means the producer is mid-write: no progress is
        // possible this tick, and continuing would spin on a ready poll.
        if msg_type == 0 {
            break;
        }
        ci_drained += 1;
        s.adv_items = s.adv_items.wrapping_add(1);
        did_work = true;
        // Wire-side ingress. Counted at the single header-read
        // chokepoint every cipher_in branch funnels through, so a new
        // message type can't silently escape the accounting. Includes
        // the 3-byte net_proto header so this is directly comparable
        // with `[ip] tlm tx` across the edge.
        s.tlm.bytes_in = s.tlm.bytes_in.wrapping_add(3 + payload_len as u32);
        match msg_type {
            t if t == NET_MSG_ACCEPTED || t == NET_MSG_CONNECTED => {
                // `[conn_id][local_port | requester_tag, dial]
                // [flags_granted][generation][alpn_len][alpn]`, exactly.
                // Anything else is not a completion.
                const OPENING_MAX: usize = net_proto::CONNECTED_FIXED + net_proto::ALPN_MAX;
                let mut payload = [0u8; OPENING_MAX];
                let pl = payload_len as usize;
                let rd = pl.min(OPENING_MAX);
                if rd > 0 {
                    (sys.channel_read)(s.cipher_in, payload.as_mut_ptr(), rd);
                }
                if pl > rd {
                    tls_discard(sys, s.cipher_in, pl - rd);
                    continue;
                }
                // Stream-surface routing on a fanned `cipher_in`: an
                // outbound connect is ours ONLY when it answers a dial under
                // our tag — otherwise it belongs to another consumer and
                // starting a handshake on its plaintext socket would corrupt
                // it.
                let (conn_id, granted, answers) = if t == NET_MSG_CONNECTED {
                    let Some(c) = net_proto::connected_parts(&payload[..rd]) else {
                        continue;
                    };
                    let mine = c.dial.tag == dev_requester_tag(sys);
                    (
                        c.conn_id,
                        c.opening.flags_granted,
                        mine.then_some(c.dial.id),
                    )
                } else {
                    let Some(a) = net_proto::accepted_parts(&payload[..rd]) else {
                        continue;
                    };
                    // Client-mode TLS never listens (it only active-opens),
                    // so an inbound accept on the shared net adapter belongs
                    // to another consumer — e.g. an ssh server bound on the
                    // same host net provider. Never claim it, or we'd start a TLS
                    // handshake on that peer's plaintext stream and kill it.
                    // Server-mode, with the bound port known, claims only that
                    // port's accepts (multi-anchor demux).
                    let mine = s.mode != 0 && (s.accept_port == 0 || a.local_port == s.accept_port);
                    let port_only = net_proto::DIAL_NONE;
                    (
                        a.conn_id,
                        a.opening.flags_granted,
                        mine.then_some(port_only),
                    )
                };
                // A new connection under an id means the id's previous
                // holder is gone, whoever claims this one: no passthrough
                // entry may outlive it and capture the new stream.
                let _ = clear_passthrough(s, conn_id);
                let Some(dial_id) = answers else {
                    continue;
                };
                // The dial it completes. One under our tag that completes
                // none is a connection no one is waiting for, and no one else
                // claims it: closed here, before a byte goes either way.
                let dial = take_dial(s, dial_id);
                if t == NET_MSG_CONNECTED && dial.is_none() {
                    transport_close(s, conn_id, &[net_proto::CLOSE_ABORT]);
                    continue;
                }
                // Cleartext passthrough: a SERVER-mode TLS instance's
                // clear-side consumer (an h1 proxy relay) dialed a cleartext
                // backend; there is no client-side active-open there, so any
                // dial of ours is one. It must NOT become a TLS session — the
                // backend speaks plaintext. Record the conn as a passthrough
                // and relay MSG_CONNECTED down RAW; no session alloc, no
                // ClientHello.
                if let Some(dial) = dial.as_ref().filter(|_| s.mode == 1) {
                    // A passthrough relays the backend's bytes and keeps no
                    // copy of them: a transport that leaves the copy to its
                    // consumer cannot carry one.
                    let relayable = granted & flag::RETX == 0;
                    if relayable && set_passthrough(s, conn_id) {
                        // Forward MSG_CONNECTED to the clear side on the
                        // consumer's own dial, so the relay routes it on a
                        // fanned clear_out. The sidebands it can carry are
                        // those relayed raw: the trace context, and the send
                        // credit, since every byte relayed is a byte of the
                        // transport's stream.
                        let mut out = [0u8; net_proto::CONNECTED_FIXED];
                        let n = net_proto::put_connected(
                            &mut out,
                            &net_proto::Connected {
                                conn_id,
                                dial: dial.downstream,
                                opening: net_proto::Opening {
                                    flags_granted: dial.flags
                                        & granted
                                        & (flag::TRACE | flag::CREDIT),
                                    ..net_proto::Opening::PLAIN
                                },
                            },
                        )
                        .unwrap_or(0);
                        let _ = clear_ctl(s, NET_MSG_CONNECTED, &out[..n]);
                    } else {
                        // No entry to relay it under, or a connection whose
                        // bytes only its consumer may hold: the backend is
                        // reset and the requester told on its dial (NO_MEMORY,
                        // EOPNOTSUPP).
                        let how = [net_proto::CLOSE_ABORT];
                        let _ = tls_write_or_count(
                            s,
                            s.cipher_out,
                            NET_CMD_CLOSE,
                            conn_id,
                            how.as_ptr(),
                            1,
                        );
                        let answer = if relayable {
                            abi::answer::NO_MEMORY
                        } else {
                            abi::answer::WRONG_MODE
                        } as i8;
                        refuse_dial(s, dial.downstream, answer);
                    }
                } else {
                    match seat_for_conn(s, conn_id) {
                        Some(idx) => {
                            s.sessions[idx].driver.is_server = t == NET_MSG_ACCEPTED;
                            s.sessions[idx].held_msg_type = t;
                            s.sessions[idx].cipher_flags = granted;
                            s.cipher_grant = granted & (flag::RETX | flag::TRACE);
                            let asked = match &dial {
                                Some(d) => d.flags,
                                None => s.bind_flags,
                            };
                            s.sessions[idx].clear_flags =
                                clear_grant(asked, granted, serves_credit(s));
                            s.sessions[idx].state = SessionState::Handshaking;
                            s.sessions[idx].hs_deadline_ms =
                                dev_millis(sys).saturating_add(u64::from(s.handshake_deadline_ms));
                            s.sess_handshaking_total = s.sess_handshaking_total.wrapping_add(1);
                            // A client connect carries the consumer's dial,
                            // which its answer goes back on, and the identity
                            // that dial's target names, which this session
                            // authenticates its peer as.
                            if let Some(d) = &dial {
                                s.sessions[idx].downstream = d.downstream;
                                s.sessions[idx].expected = d.expected;
                                s.sessions[idx].expected_len = d.expected_len;
                                s.sessions[idx].expected_is_ip = d.expected_is_ip;
                            }
                            // Observability: start the `tls.handshake` span and
                            // mint this session's own span id (used for the span
                            // AND forwarded downstream so HTTP parents under it).
                            // Gated on a wired telemetry port — no clock read,
                            // no span, when tracing is off.
                            if dev_telemetry_enabled(&*s.syscalls) {
                                let sys = &*s.syscalls;
                                let now = dev_micros(sys);
                                // No span id from the pool: no span.
                                s.sessions[idx].span_start_us = if dev_csprng_fill(
                                    sys,
                                    s.sessions[idx].span_id.as_mut_ptr(),
                                    8,
                                ) < 0
                                {
                                    0
                                } else if now == 0 {
                                    1
                                } else {
                                    now
                                };
                            }
                            if s.sessions[idx].driver.is_server {
                                s.sessions[idx].driver.hs_state = HandshakeState::RecvClientHello;
                            } else {
                                s.sessions[idx].driver.hs_state = HandshakeState::SendClientHello;
                            }
                            init_session_crypto(s, idx);
                        }
                        None => {
                            // No session slots — close the socket upstream
                            // (best-effort; a full channel still RSTs/times
                            // out on the peer).
                            //
                            // Said out loud, because the peer cannot tell.
                            // A close with no alert mid-handshake looks
                            // identical to a crash, a firewall, or a
                            // protocol bug, so a silent one is a failure
                            // nobody can attribute. The session pool
                            // grows in chunks from the elastic region, so
                            // hitting this means either the pool is
                            // genuinely full or a grant was refused; either
                            // way the operator needs to know it happened.
                            s.sess_refused = s.sess_refused.wrapping_add(1);
                            dev_log(
                                sys,
                                1,
                                b"[tls] no session slot: closing accepted conn".as_ptr(),
                                44,
                            );
                            let _ = tls_write_or_count(
                                s,
                                s.cipher_out,
                                NET_CMD_CLOSE,
                                conn_id,
                                HOW_ORDERLY.as_ptr(),
                                1,
                            );
                            // For a CLIENT connect the clear-side requester is
                            // waiting on this completion: its dial is refused.
                            // (Accepts aren't visible downstream until the
                            // held handshake completes.)
                            if let Some(d) = &dial {
                                refuse_dial(s, d.downstream, abi::answer::NO_MEMORY as i8);
                            }
                        }
                    }
                }
            }
            t if t == NET_MSG_DATA => {
                // Read conn_id + ciphertext payload
                let pl = payload_len as usize;
                if pl <= CONN_ID_LEN {
                    // Malformed — skip
                    tls_discard(sys, s.cipher_in, pl);
                } else {
                    let mut conn_id_buf = [0u8; 2];
                    (sys.channel_read)(s.cipher_in, conn_id_buf.as_mut_ptr(), 2);
                    let conn_id = u16::from_le_bytes(conn_id_buf);
                    let data_len = pl - 2;
                    if is_passthrough(s, conn_id) {
                        // Cleartext backend → clear side, RAW. No session, no
                        // decryption. What `clear_out` has no room for stays
                        // in the channel as the pending tail.
                        let taken = passthrough_relay(
                            s,
                            s.cipher_in,
                            s.clear_out,
                            NET_MSG_DATA,
                            conn_id,
                            data_len,
                        );
                        if taken < data_len {
                            s.hs_pending_conn = conn_id;
                            s.hs_pending_left = (data_len - taken) as u32;
                            break;
                        }
                        continue;
                    }
                    let si = find_session_by_conn_id(s, conn_id);
                    if si >= 0 {
                        let idx = si as usize;
                        if s.sessions[idx].state == SessionState::Handshaking {
                            // Feed ciphertext into the handshake recv_buf; what
                            // does not fit stays in the channel as the pending
                            // tail, absorbed once the handshake has drained a
                            // record.
                            let taken = hs_append_from_channel(s, idx, data_len);
                            if taken < data_len {
                                s.hs_pending_conn = conn_id;
                                s.hs_pending_left = (data_len - taken) as u32;
                                break;
                            }
                        } else if s.sessions[idx].state == SessionState::Ready {
                            // Feed ciphertext into recv_buf, decrypting and
                            // forwarding records as they complete. The same
                            // path takes the tail of a frame the handshake
                            // left behind, so both reach a Ready session
                            // identically.
                            // What the FIFO could not give yet stays in the
                            // channel as the pending tail, exactly as a
                            // handshake frame's does: consuming part of a
                            // payload and then reading the next three bytes as
                            // a frame header is what desyncs the stream.
                            let taken = ready_feed_from_channel(s, idx, data_len);
                            if taken < data_len {
                                s.hs_pending_conn = conn_id;
                                s.hs_pending_left = (data_len - taken) as u32;
                                break;
                            }
                        } else {
                            tls_discard(sys, s.cipher_in, data_len);
                        }
                    } else {
                        tls_discard(sys, s.cipher_in, data_len);
                    }
                }
            }
            t if t == NET_MSG_CLOSED => {
                // `[conn_id][kind]`: the peer finished sending, or the
                // connection is gone. Any other shape is not a MSG_CLOSED.
                let pl = payload_len as usize;
                let mut payload = [0u8; net_proto::CLOSED_LEN];
                let rd = pl.min(net_proto::CLOSED_LEN);
                if rd > 0 {
                    (sys.channel_read)(s.cipher_in, payload.as_mut_ptr(), rd);
                }
                if pl > rd {
                    tls_discard(sys, s.cipher_in, pl - rd);
                }
                let Some((conn_id, kind)) =
                    net_proto::closed_parts(&payload[..rd]).filter(|_| pl == rd)
                else {
                    continue;
                };
                // Records the peer sent an established session before it
                // closed are still the consumer's: while any waits to be
                // opened or written on, the close waits behind them
                // (`closed_held`).
                let si = find_session_by_conn_id(s, conn_id);
                if si >= 0
                    && s.sessions[si as usize].state == SessionState::Ready
                    && inbound_held(s, si as usize)
                {
                    let sess = &mut s.sessions[si as usize];
                    sess.closed_held = true;
                    sess.closed_kind = kind;
                    continue;
                }
                transport_closed(s, conn_id, kind);
            }
            t if t == NET_MSG_BOUND => {
                // `[conn_id][local_port][flags_granted][requester_tag]`. On a
                // shared `cipher_in` fan the transport emits one MSG_BOUND
                // per anchor's CMD_BIND; claim ONLY the one carrying this
                // module's tag, latch its port to demux accepts, and forward
                // it with this module's own grant, on the tag the consumer's
                // bind carried. Another anchor's bound is neither latched nor
                // forwarded, one of the same port included.
                let pl = payload_len as usize;
                let mut payload = [0u8; net_proto::BOUND_LEN];
                let rd = pl.min(net_proto::BOUND_LEN);
                if rd > 0 {
                    (sys.channel_read)(s.cipher_in, payload.as_mut_ptr(), rd);
                }
                if pl > rd {
                    tls_discard(sys, s.cipher_in, pl - rd);
                    continue;
                }
                let Some(b) = net_proto::bound_parts(&payload[..rd])
                    .filter(|b| b.requester_tag == dev_requester_tag(sys))
                else {
                    continue;
                };
                s.binds_open = s.binds_open.saturating_sub(1);
                s.accept_port = b.local_port;
                s.cipher_grant = b.flags_granted & (flag::RETX | flag::TRACE);
                let out = net_proto::bound(&net_proto::Bound {
                    flags_granted: clear_grant(s.bind_flags, b.flags_granted, serves_credit(s)),
                    requester_tag: s.bind_tag,
                    ..b
                });
                let _ = clear_ctl(s, t, &out);
            }
            t if t == NET_MSG_ERROR => {
                // `[conn_id][answer][tag][dial]`: a dial or a bind of ours the
                // transport refused, told on the one the clear-side request
                // carried, which is all its requester knows it by; or an
                // established connection's error, named by its id on both
                // sides. A session whose completion is still held has not
                // answered its dial: the error ends it, and the end is the
                // answer (`tell_session_ended`). Another consumer's, on the
                // shared fan, is not ours to consume.
                let pl = payload_len as usize;
                let mut payload = [0u8; net_proto::ERROR_LEN];
                let rd = pl.min(net_proto::ERROR_LEN);
                if rd > 0 {
                    (sys.channel_read)(s.cipher_in, payload.as_mut_ptr(), rd);
                }
                if pl > rd {
                    tls_discard(sys, s.cipher_in, pl - rd);
                    continue;
                }
                let Some((of, answer)) = net_proto::error_parts(&payload[..rd]) else {
                    continue;
                };
                let me = dev_requester_tag(sys);
                let tell = match of {
                    net_proto::ErrorOf::Dial(d) if d.tag == me => {
                        take_dial(s, d.id).map(|d| net_proto::ErrorOf::Dial(d.downstream))
                    }
                    net_proto::ErrorOf::Bind(tag) if tag == me => {
                        s.binds_open = s.binds_open.saturating_sub(1);
                        Some(net_proto::ErrorOf::Bind(s.bind_tag))
                    }
                    net_proto::ErrorOf::Conn(conn_id) => {
                        let si = find_session_by_conn_id(s, conn_id);
                        if si < 0 {
                            // An established passthrough failed: its entry
                            // goes. None: another consumer's connection.
                            clear_passthrough(s, conn_id).then_some(of)
                        } else if s.sessions[si as usize].local_close & LOCAL_CLOSE_DRAIN != 0 {
                            // Its consumer closed it: there is no one to tell.
                            None
                        } else if s.sessions[si as usize].held_msg_type != 0 {
                            s.sessions[si as usize].state = SessionState::Error;
                            s.sessions[si as usize].err_site = 67;
                            s.last_err_site = 67;
                            None
                        } else {
                            Some(of)
                        }
                    }
                    _ => None,
                };
                if let Some(of) = tell {
                    let _ = clear_ctl(s, t, &net_proto::error(of, answer));
                }
            }
            t if t == NET_MSG_RETX_ACK || t == NET_MSG_RETX_REQUEST => {
                // `stream_retx`, on a connection the transport granted RETX:
                // `[conn_id][acked_seq][isn]` (its acknowledgement moved —
                // `isn`, the sequence of the stream's first byte, places
                // what the window holds) or `[conn_id][from_seq]` (send
                // again from there). Another consumer's, or one for a
                // connection not granted it, is not ours.
                let pl = payload_len as usize;
                let mut payload = [0u8; stream_retx::ACK_LEN];
                let rd = pl.min(stream_retx::ACK_LEN);
                if rd > 0 {
                    (sys.channel_read)(s.cipher_in, payload.as_mut_ptr(), rd);
                }
                if pl > rd {
                    tls_discard(sys, s.cipher_in, pl - rd);
                    continue;
                }
                let p = &payload[..rd];
                let Some(conn_id) = net_proto::conn_id_of(p) else {
                    continue;
                };
                let si = find_session_by_conn_id(s, conn_id);
                if si < 0 || s.sessions[si as usize].cipher_flags & flag::RETX == 0 {
                    continue;
                }
                if t == NET_MSG_RETX_ACK {
                    if let Some((_, acked_seq, isn)) = stream_retx::ack_parts(p) {
                        retx_ack(&mut s.sessions[si as usize], acked_seq, isn);
                        continuity_after_retx_ack(s, si as usize, acked_seq, isn);
                        stage_room_moved(s, si as usize);
                    }
                } else if let Some((_, from_seq)) = stream_retx::request_parts(p) {
                    retx_replay(s, si as usize, from_seq);
                }
            }
            t if t == NET_MSG_CREDIT => {
                // `stream_credit`, on a connection the transport granted
                // CREDIT: how far this side may send. A session's own
                // limit follows from it; a passthrough's consumer takes it
                // as it is.
                let pl = payload_len as usize;
                let mut payload = [0u8; stream_credit::CREDIT_LEN];
                let rd = pl.min(stream_credit::CREDIT_LEN);
                if rd > 0 {
                    (sys.channel_read)(s.cipher_in, payload.as_mut_ptr(), rd);
                }
                if pl > rd {
                    tls_discard(sys, s.cipher_in, pl - rd);
                    continue;
                }
                let Some((conn_id, limit)) = stream_credit::credit_parts(&payload[..rd]) else {
                    continue;
                };
                if is_passthrough(s, conn_id) {
                    let _ = clear_ctl(s, t, &payload);
                    continue;
                }
                let si = find_session_by_conn_id(s, conn_id);
                if si >= 0 && s.sessions[si as usize].cipher_flags & flag::CREDIT != 0 {
                    let sess = &mut s.sessions[si as usize];
                    // Never back.
                    if limit.wrapping_sub(sess.cipher_limit) < 0x8000_0000 {
                        sess.cipher_limit = limit;
                    }
                    stage_room_moved(s, si as usize);
                }
            }
            t if t == NET_MSG_PEER => {
                // The stream's peer. A session latches it and re-emits it on
                // the clear side right after the completion (accept or
                // connect) it holds until its handshake completes, before
                // any data; a cleartext passthrough relays it raw, like its
                // data. Payload always consumed.
                let pl = payload_len as usize;
                let mut pbuf = [0u8; net_proto::PEER_LEN];
                let rd = pl.min(net_proto::PEER_LEN);
                if rd > 0 {
                    (sys.channel_read)(s.cipher_in, pbuf.as_mut_ptr(), rd);
                }
                if pl > rd {
                    tls_discard(sys, s.cipher_in, pl - rd);
                }
                if pl == net_proto::PEER_LEN {
                    let conn_id = u16::from_le_bytes([pbuf[0], pbuf[1]]);
                    if is_passthrough(s, conn_id) {
                        let _ = clear_ctl(s, NET_MSG_PEER, &pbuf);
                    } else {
                        let si = find_session_by_conn_id(s, conn_id);
                        if si >= 0 {
                            let sess = &mut s.sessions[si as usize];
                            let mut k = 0;
                            while k < PEER_TAIL {
                                sess.peer[k] = pbuf[net_proto::CONN_ID_LEN + k];
                                k += 1;
                            }
                            sess.peer_have = true;
                            // Arriving after the handshake completed: the
                            // Ready loop emits it next, after the held
                            // completion if that has not gone out yet.
                            if sess.state == SessionState::Ready {
                                sess.peer_pending = true;
                            }
                        }
                    }
                }
            }
            t if t == NET_MSG_TRACE_CTX => {
                // `stream_trace`: the transport's trace context for a
                // connection granted TRACE. Parents the `tls.handshake`
                // span, and goes on to a clear connection granted it with
                // TLS's own span id. A cleartext passthrough relays it raw.
                let pl = payload_len as usize;
                let mut pbuf = [0u8; stream_trace::CTX_LEN];
                let rd = pl.min(stream_trace::CTX_LEN);
                if rd > 0 {
                    (sys.channel_read)(s.cipher_in, pbuf.as_mut_ptr(), rd);
                }
                if pl > rd {
                    tls_discard(sys, s.cipher_in, pl - rd);
                    continue;
                }
                let Some((conn_id, trace, parent, tflags)) = stream_trace::ctx_parts(&pbuf[..rd])
                else {
                    continue;
                };
                if is_passthrough(s, conn_id) {
                    let _ = clear_ctl(s, t, &pbuf[..rd]);
                    continue;
                }
                let si = find_session_by_conn_id(s, conn_id);
                if si >= 0 && s.sessions[si as usize].cipher_flags & flag::TRACE != 0 {
                    // Latched, and forwarded only AFTER the held completion
                    // (at handshake completion): a consumer drops context
                    // for a conn_id it has not been handed yet.
                    let sess = &mut s.sessions[si as usize];
                    sess.trace_ctx_trace = trace;
                    sess.trace_ctx_parent = parent;
                    sess.trace_ctx_flags = tflags;
                }
            }
            _ => {
                // Unknown — discard
                tls_discard(sys, s.cipher_in, payload_len as usize);
            }
        }
    }

    let t2 = if diag_on { dev_micros(sys) } else { 0 };

    // ── Read from clear_in (upstream: HTTP → TLS) ──
    let mut cl_drained = 0u32;
    // Each session's stalled record goes first, on that session alone.
    // Then the rest of the frame at the lane head: until it is sealed, or
    // discarded with its connection, nothing new is read from the lane.
    flush_tx_stalls(s);
    if flush_stages(s) {
        did_work = true;
    }
    let mut clear_blocked = false;
    if s.clear_left > 0 {
        let left = s.clear_left as usize;
        let conn_id = s.clear_left_conn;
        let si = find_session_by_conn_id(s, conn_id);
        if is_passthrough(s, conn_id) {
            let (from, to) = (s.clear_in, s.cipher_out);
            let taken = passthrough_relay(s, from, to, NET_CMD_SEND, conn_id, left);
            s.clear_left = (left - taken) as u16;
            did_work |= taken > 0;
            clear_blocked = taken < left;
        } else if si < 0 || !session_movable(&s.sessions[si as usize]) {
            s.clear_left = 0;
            tls_discard(sys, s.clear_in, left);
        } else if s.sessions[si as usize].tx_stall_len > 0 {
            clear_blocked = true;
        } else {
            s.clear_left = 0;
            did_work = true;
            clear_blocked = !take_clear(s, si as usize, left);
        }
    }
    // A session gated by its continuity pair takes nothing but, while it
    // only quiesces, its consumer's acknowledgements: the cut waits for
    // those (`handle_quiesce`). Its frame at the lane head stays.
    while !clear_blocked && cl_drained < TLS_INBOUND_DRAIN_BUDGET {
        let poll_cl = (sys.channel_poll)(s.clear_in, POLL_IN);
        if poll_cl <= 0 || (poll_cl as u32 & POLL_IN) == 0 {
            break;
        }
        // A frame for a session whose stalled record is still unwritten
        // stays at the lane head (`head_session_stalled`).
        if head_session_stalled(s) || !clear_in_head_admitted(s) {
            break;
        }
        // A request may be answered at once: not while an earlier answer
        // waits. The other commands go on, for every session.
        if s.clear_owed_len > 0 && !clear_in_head_quiet(s) {
            break;
        }
        let (msg_type, payload_len) = tls_read_header(sys, s.clear_in);
        if msg_type == 0 {
            break;
        }
        cl_drained += 1;
        s.adv_items = s.adv_items.wrapping_add(1);
        did_work = true;
        // Clear-side ingress (HTTP → TLS), same chokepoint argument as
        // the cipher_in counter above. Comparable with `[http] tlm tx`.
        s.clear_in_bytes = s.clear_in_bytes.wrapping_add(3 + payload_len as u32);
        match msg_type {
            t if t == NET_CMD_DELIVERED => take_delivered(s, payload_len),
            t if t == ss::CMD_SESSION_CONFIRM && dgram(s) => {
                let pl = payload_len as usize;
                let mut payload = [0u8; ss::CONFIRM_LEN_MAX];
                let rd = pl.min(payload.len());
                (sys.channel_read)(s.clear_in, payload.as_mut_ptr(), rd);
                tls_discard(sys, s.clear_in, pl - rd);
                session_confirm(s, if pl == rd { &payload[..rd] } else { &[] });
            }
            t if t == ss::CMD_SESSION_EXPORT => {
                let pl = payload_len as usize;
                // One byte more than a request may have, so that a longer
                // one is not taken for its head.
                let mut payload = [0u8; ss::EXPORT_PAYLOAD_MAX + 1];
                let rd = pl.min(payload.len());
                (sys.channel_read)(s.clear_in, payload.as_mut_ptr(), rd);
                tls_discard(sys, s.clear_in, pl - rd);
                session_export(s, &payload[..rd]);
            }
            t if t == NET_CMD_SEND => {
                // Encrypt and forward as CMD_SEND on cipher_out
                let pl = payload_len as usize;
                if pl < 2 {
                    // Malformed
                    tls_discard(sys, s.clear_in, pl);
                } else {
                    let mut conn_id_buf = [0u8; 2];
                    (sys.channel_read)(s.clear_in, conn_id_buf.as_mut_ptr(), 2);
                    let conn_id = u16::from_le_bytes(conn_id_buf);
                    let data_len = pl - 2;
                    if is_passthrough(s, conn_id) {
                        // Clear side → cleartext backend, RAW. No session, no
                        // encryption. What `cipher_out` has no room for stays
                        // at the head of the lane.
                        let taken = passthrough_relay(
                            s,
                            s.clear_in,
                            s.cipher_out,
                            NET_CMD_SEND,
                            conn_id,
                            data_len,
                        );
                        if taken < data_len {
                            s.clear_left = (data_len - taken) as u16;
                            s.clear_left_conn = conn_id;
                            break;
                        }
                        continue;
                    }
                    let si = find_session_by_conn_id(s, conn_id);
                    if si >= 0 {
                        let idx = si as usize;
                        if s.sessions[idx].state == SessionState::Ready
                            && data_len > 0
                            && !session_unconfirmed(&s.sessions[idx])
                        {
                            if !take_clear(s, idx, data_len) {
                                break;
                            }
                        } else {
                            tls_discard(sys, s.clear_in, data_len);
                        }
                    } else {
                        tls_discard(sys, s.clear_in, data_len);
                    }
                }
            }
            t if t == NET_CMD_CLOSE => {
                let pl = payload_len as usize;
                let mut payload = [0u8; net_proto::CLOSE_LEN];
                let rd = pl.min(net_proto::CLOSE_LEN);
                if rd > 0 {
                    (sys.channel_read)(s.clear_in, payload.as_mut_ptr(), rd);
                }
                if pl > rd {
                    tls_discard(sys, s.clear_in, pl - rd);
                    continue;
                }
                let Some((conn_id, abort)) = net_proto::close_parts(&payload[..rd]) else {
                    continue;
                };
                // Drop any passthrough entry (no session, no close_notify —
                // the backend hop is cleartext). The raw CMD_CLOSE forward
                // below tears the backend TCP conn down.
                let _ = clear_passthrough(s, conn_id);
                let si = find_session_by_conn_id(s, conn_id);
                if abort {
                    // An abortive close: no close_notify, nothing held is
                    // written; the session ends here (a paired one ended by our
                    // reset, which the transport holds until its standby has
                    // it) and the transport resets the connection.
                    if si >= 0 {
                        continuity_session_ending(
                            s,
                            si as usize,
                            abi::contracts::net::session_ctrl::END_RESET,
                        );
                        s.free_cmd_close = s.free_cmd_close.wrapping_add(1);
                        s.sessions[si as usize].reset();
                    }
                    transport_close(s, conn_id, &[net_proto::CLOSE_ABORT]);
                    continue;
                }
                // Send close_notify alert if session is ready
                if si >= 0 {
                    let idx = si as usize;
                    if s.sessions[idx].local_close & LOCAL_CLOSE_DRAIN != 0 {
                        continue;
                    }
                    if s.sessions[idx].state == SessionState::Ready && credited(&s.sessions[idx]) {
                        // What was taken within the limit goes first, and the
                        // lane does not wait for it.
                        let sess = &mut s.sessions[idx];
                        sess.state = SessionState::Closing;
                        sess.local_close = LOCAL_CLOSE_DRAIN;
                        sess.close_due_ms = dev_millis(sys).saturating_add(CLOSE_DRAIN_MS);
                        close_drain_step(s, idx);
                        continue;
                    }
                    if s.sessions[idx].cont.fenced {
                        // Its holds stand until a verdict or the lease: the
                        // close_notify would be a record at the contested
                        // counter, so the session ends with a transport
                        // abort instead, nothing held written.
                        s.free_cmd_close = s.free_cmd_close.wrapping_add(1);
                        s.sessions[idx].reset();
                        transport_close(s, conn_id, &[net_proto::CLOSE_ABORT]);
                        continue;
                    }
                    if s.sessions[idx].state == SessionState::Ready && s.cont_in >= 0 {
                        // With continuity wired our own close moves: the
                        // session stays `Closing` with its retransmit window
                        // (the alert can be resent, the closing connection
                        // exported), its close_notify sealed through the
                        // ordinary path — held under a strict horizon like any
                        // record and mirrored — and the transport close goes
                        // to `ip` only after every record before it
                        // (`continuity::local_close_step`).
                        send_alert(s, idx, ALERT_CLOSE_NOTIFY, true);
                        if s.sessions[idx].state != SessionState::Ready {
                            // The alert failed the session; the step ends it.
                            continue;
                        }
                        mirror_close_sent(s, idx);
                        s.sessions[idx].state = SessionState::Closing;
                        s.sessions[idx].local_close = LOCAL_CLOSE_SENT;
                        let _ = local_close_step(s, idx);
                        continue;
                    }
                    if s.sessions[idx].state == SessionState::Ready {
                        // A closing session ends its pair first: a strict
                        // horizon would otherwise hold the alert, and the
                        // reset below would then wipe it unsent.
                        // A mirrored session reaching close has already
                        // cleared its horizon: the close command only got
                        // here because the inputs were ungated, which for a
                        // held session happens when its mirror is abandoned
                        // and the hold flushed. So the alert is emittable.
                        if s.sessions[idx].cont.mirror {
                            mirror_abandon(s, idx);
                        }
                        send_alert(s, idx, ALERT_CLOSE_NOTIFY, false);
                    }
                    s.free_cmd_close = s.free_cmd_close.wrapping_add(1);
                    s.sessions[idx].reset();
                }
                // Forward CMD_CLOSE to cipher_out — best-effort.
                transport_close(s, conn_id, &HOW_ORDERLY);
            }
            t if t == NET_CMD_BIND || t == NET_CMD_CONNECT_TO => {
                // Forward to cipher_out (toward the transport), asking for
                // the sidebands this module needs for the clear request
                // (`cipher_ask`). Both go under this module's own tag, a dial
                // under an id of this module's too, so the transport's answer
                // comes to TLS — not to a co-wired consumer sharing its
                // output — and goes back on what the consumer sent
                // (`bind_tag`, `PendingDial`). A dial's target is taken as
                // the identity the session will expect of its peer.
                let pl = payload_len as usize;
                let rd = pl.min(NET_SCRATCH_SIZE);
                if rd > 0 {
                    (sys.channel_read)(s.clear_in, s.net_scratch.as_mut_ptr(), rd);
                }
                if pl > rd {
                    tls_discard(sys, s.clear_in, pl - rd);
                }
                let whole = if pl == rd {
                    &s.net_scratch[..rd]
                } else {
                    &s.net_scratch[..0]
                };
                if t == NET_CMD_BIND {
                    let bind = net_proto::bind_parts(whole);
                    let tag = match bind {
                        Some(b) => b.requester_tag,
                        None => net_proto::malformed_bind_tag(&s.net_scratch[..rd]),
                    };
                    let answer = match bind {
                        // A DTLS instance binds its own port, and a
                        // client-only build listens for nothing.
                        _ if dgram(s) || STREAM_CLIENT => abi::answer::WRONG_MODE,
                        Some(b) if b.flags & !flag::REQUESTABLE == 0 => {
                            forward_bind(s, &b);
                            continue;
                        }
                        _ => abi::answer::INVALID,
                    };
                    let refused = net_proto::error(net_proto::ErrorOf::Bind(tag), answer as i8);
                    let _ = clear_ctl(s, NET_MSG_ERROR, &refused);
                    continue;
                }
                let Some(req) = net_proto::read_connect_to(whole) else {
                    // Malformed: INVALID goes to the dial the record's last
                    // bytes spell, as `read_connect_to` states.
                    let dial = net_proto::malformed_connect_to_dial(&s.net_scratch[..rd]);
                    refuse_dial(s, dial, abi::answer::INVALID as i8);
                    continue;
                };
                let (asker, asked) = (req.dial, req.flags);
                // What the session opened by this dial will expect of its
                // peer. The override wins; else the target names it. A
                // server-mode instance relays a backend dial in cleartext
                // and expects nothing.
                let (expected, expected_len, expected_is_ip) = connect_expected(s, &req.target);
                if dgram(s) {
                    // A session from the instance's own port: no transport is
                    // asked for a connection, and the handshake is the
                    // answer.
                    let to = match req.target {
                        net_proto::Target::V4(ip) => Some((ip, req.port)),
                        _ => None,
                    };
                    if let Err(why) = dgram_connect(s, to, asked, asker) {
                        refuse_dial(s, asker, why as i8);
                    }
                } else if asked & !flag::REQUESTABLE != 0 {
                    refuse_dial(s, asker, abi::answer::INVALID as i8);
                } else if !connect_admissible(s, expected_len) {
                    refuse_dial(s, asker, abi::answer::DENIED as i8);
                } else if s.mode == MODE_CLIENT && !identity_dialable(s) {
                    // The label identity is not certified yet (nor, under
                    // `trust_issuer`, its anchor adopted): a handshake now
                    // could only fail. Not dialled; RETRY on the request's
                    // dial, and the requester's backoff dials again.
                    identity_refuse_dial(s);
                    refuse_dial(s, asker, abi::answer::RETRY as i8);
                } else if s.mode == MODE_CLIENT && !clock_dialable(s, sys) {
                    // The peer's certificate lifetime is enforced and no
                    // trusted clock exists yet: the handshake could only
                    // fail `no-clock`. Not dialled; RETRY on the request's
                    // dial, so the requester dials again soon rather than
                    // backing off from a failed handshake.
                    clock_refuse_dial(s);
                    refuse_dial(s, asker, abi::answer::RETRY as i8);
                } else if s.mode == 1 && !passthrough_has_room(s) {
                    // A server-mode dial completes as a passthrough, and none
                    // is free: refused here, before a backend connection
                    // exists, with NO_MEMORY on the request's dial. The
                    // requester may retry once a passthrough closes.
                    refuse_dial(s, asker, abi::answer::NO_MEMORY as i8);
                } else if let Some((slot, mine)) = free_dial(s) {
                    let mut out = [0u8; net_proto::CONNECT_TO_MAX];
                    let n = net_proto::write_connect_to(
                        &mut out,
                        &net_proto::ConnectTo {
                            flags: cipher_ask(s, asked),
                            dial: mine,
                            ..req
                        },
                    );
                    // Pending ONLY once the connect was actually written
                    // upstream; one the transport's channel has no room for
                    // is refused, and the consumer dials again.
                    if n > 0 && tls_write_raw_frame(sys, s.cipher_out, t, out.as_ptr(), n as u16) {
                        s.dials[slot] = PendingDial {
                            id: mine.id,
                            downstream: asker,
                            flags: asked,
                            expected,
                            expected_len,
                            expected_is_ip,
                        };
                        s.last_dial = mine.id;
                        s.dial_flags = asked;
                    } else {
                        refuse_dial(s, asker, abi::answer::RETRY as i8);
                    }
                } else {
                    // As many dials wait on the transport as there are seats
                    // for what they open.
                    refuse_dial(s, asker, abi::answer::RETRY as i8);
                }
            }
            _ => {
                tls_discard(sys, s.clear_in, payload_len as usize);
            }
        }
    }

    let t3 = if diag_on { dev_micros(sys) } else { 0 };

    // ── For Ready sessions, try to decrypt any buffered data ──
    i = 0;
    while i < s.sessions.len() {
        if s.sessions[i].state == SessionState::Ready {
            // Retry any held completion that a back-pressured clear_out dropped
            // at handshake-complete, so the consumer always learns of the accept
            // — and its parent trace context, which is emitted only after the
            // accept lands (so a dropped trace is retried even once the accept
            // itself has gone out).
            if s.sessions[i].trace_ctx_pending || announce_owed(&s.sessions[i]) {
                forward_held_completion(s, i);
            }
            // A datagram message sealed over steps goes on first.
            if s.sessions[i].aead_on == AEAD_DGRAM_SEAL {
                dgram_seal_drive(s, i);
            }
            report_credit(s, i);
            // The confirmation it waits for, and the secrets asked of it.
            if s.sessions[i].driver.dtls {
                let now = dev_millis(sys);
                if confirm_step(s, i, now) || export_step(s, i, now) {
                    did_work = true;
                }
            }
            // No data before what announces the stream.
            if s.sessions[i].recv_len >= 5 && !announce_owed(&s.sessions[i]) {
                if s.sessions[i].driver.dtls {
                    dgram_drain_ready(s, i);
                } else {
                    // Every whole record the step's share holds, while the
                    // consumer takes what they open to.
                    loop {
                        let held = s.sessions[i].recv_len;
                        try_decrypt_forward(s, i);
                        if s.sessions[i].recv_len >= held
                            || s.sessions[i].recv_len < 5
                            || s.clear_pending_len > 0
                            || s.sessions[i].state != SessionState::Ready
                        {
                            break;
                        }
                    }
                }
            }
            // The peer's direction ended: told after everything it sent.
            if s.sessions[i].peer_closed & PEER_CLOSED_OWED != 0 {
                tell_peer_closed(s, i);
            }
            answered_out(s, i);
        }
        i += 1;
    }
    let t4 = if diag_on { dev_micros(sys) } else { 0 };

    // Emit a per-phase breakdown only when the step crossed the
    // heavy threshold and the diagnostic is on. Threshold keeps
    // the fast path silent.
    const TLS_STEP_HEAVY_US: u64 = 200;
    let total = t4.wrapping_sub(t0);
    if diag_on && total >= TLS_STEP_HEAVY_US {
        let p1 = (t1.wrapping_sub(t0)) as u32;
        let p2 = (t2.wrapping_sub(t1)) as u32;
        let p3 = (t3.wrapping_sub(t2)) as u32;
        let p4 = (t4.wrapping_sub(t3)) as u32;
        let buf = s.net_scratch.as_mut_ptr();
        let buf_max = s.net_scratch.len();
        let mut pos = 0usize;
        let emit = |bytes: &[u8], pos: &mut usize| {
            let mut i = 0;
            while i < bytes.len() && *pos < buf_max {
                *buf.add(*pos) = bytes[i];
                *pos += 1;
                i += 1;
            }
        };
        emit(b"[tls] heavy total_us=", &mut pos);
        pos += fmt_u32_dec(total as u32, buf.add(pos));
        emit(b" hs=", &mut pos);
        pos += fmt_u32_dec(p1, buf.add(pos));
        emit(b" cipher_in=", &mut pos);
        pos += fmt_u32_dec(p2, buf.add(pos));
        emit(b" clear_in=", &mut pos);
        pos += fmt_u32_dec(p3, buf.add(pos));
        emit(b" ready=", &mut pos);
        pos += fmt_u32_dec(p4, buf.add(pos));
        dev_log(sys, 3, buf, pos);
    }

    // ── Hot-path telemetry: classify this step, then emit on cadence ──
    //
    // A step that lost a write to a full downstream channel is a
    // back-pressure step, however many frames it dropped — one classifier
    // per step keeps `idle + bp + active == dt`, which is the property that
    // makes the line answer "is TLS starved, blocked, or busy?".

    // Did this step leave work on the table? Either inbound side still
    // readable means we stopped with frames pending — see `pend_steps`.
    {
        let ci = (sys.channel_poll)(s.cipher_in, POLL_IN);
        let cl = (sys.channel_poll)(s.clear_in, POLL_IN);
        let ci_ready = ci > 0 && (ci as u32 & POLL_IN) != 0;
        let cl_ready = cl > 0 && (cl as u32 & POLL_IN) != 0;
        if ci_ready || cl_ready {
            s.pend_steps = s.pend_steps.wrapping_add(1);
        }
    }
    if s.frame_write_dropped != s.fwd_pre_step || s.clear_owed_len > 0 {
        s.tlm.bp_steps = s.tlm.bp_steps.wrapping_add(1);
    }
    tlm_idle_if_unchanged(&mut s.tlm, rx_pre, tx_pre, bp_pre);

    // Keep the ephemeral ECDH pool warm: regenerate one consumed slot in the
    // background so fresh handshakes hit the pool (a memcpy) instead of
    // waiting for a key once the initial pool is drained. It runs last, on
    // what the step's handshakes left of the meter.
    meter_on_clock(s);
    pump_ecdh_refill(s);
    {
        let scratch_ptr = s.tlm_scratch.as_mut_ptr();
        let scratch_len = s.tlm_scratch.len();
        dev_tlm_maybe_emit(
            sys,
            b"[tls]",
            &mut s.tlm,
            TLS_TLM_PERIOD_MS,
            scratch_ptr,
            scratch_len,
        );
    }

    release_held_closes(s);
    if did_work {
        StepReturn::Burst
    } else {
        tls_arm(s);
        StepReturn::Continue
    } // Burst or Continue
}

/// Longest single wait armed, in ms; a longer one is re-armed when it fires.
const TLS_WAIT_MAX_MS: u64 = 60_000;

/// What a waiting instance is stepped for next. Work left for the next
/// step runs the next pass: a step opens one record of a session and seals
/// what its share holds, so records still buffered or clear bytes held at
/// the lane head are owed; a step whose crypto share ran out may owe a
/// handshake its next slice; the ECDH pool refills a slot a step; a
/// credential read spent its slice. Otherwise the earliest clock armed: a
/// handshake deadline, a credential retry or re-read, the label identity's
/// request or renewal, the datagram timers, the continuity budgets, and
/// the heartbeat while traffic is unreported. Frames, drained outputs and
/// providers' answers wake the instance through the kernel.
unsafe fn tls_arm(s: &mut TlsState) {
    let sys = &*s.syscalls;
    let handshaking = s
        .sessions
        .iter()
        .any(|x| x.state == SessionState::Handshaking);
    let refill = s.refill_active || s.eph.iter().any(|e| e.used);
    let cred = if STREAM_CLIENT {
        None
    } else {
        s.creds.next_wake()
    };
    // A passthrough's bytes wait only for a channel's room, which wakes.
    if (s.clear_left > 0 && !is_passthrough(s, s.clear_left_conn))
        || s.stage_unmetered
        || s.hs_unmetered
        || records_held(s)
        || refill
        || (handshaking && !s.step_meter.is_unbounded() && s.step_meter.left() == 0)
        || cred == Some(0)
    {
        dev_wake_self(sys);
        return;
    }
    let now = dev_millis(sys);
    let mut due = u64::MAX;
    for x in s.sessions.iter() {
        if x.state == SessionState::Handshaking && x.hs_deadline_ms != 0 {
            due = due.min(x.hs_deadline_ms);
        }
        if x.close_due_ms != 0 {
            due = due.min(x.close_due_ms);
        }
    }
    for at in [cred, identity_next_wake(s), continuity_next_wake(s, now)]
        .into_iter()
        .flatten()
    {
        due = due.min(at);
    }
    if dgram(s) {
        if let Some(at) = dgram_next_wake(s, now, dev_micros(sys)) {
            due = due.min(at);
        }
    }
    let unreported = s.tlm.bytes_in != 0
        || s.tlm.bytes_out != 0
        || s.clear_in_bytes != 0
        || s.clear_out_bytes != 0;
    if unreported {
        let since = (now as u32).wrapping_sub(s.beat_ms);
        due = due.min(now + u64::from(TLS_TLM_PERIOD_MS.saturating_sub(since)));
    }
    if due == u64::MAX {
        return;
    }
    let wait_ms = due.saturating_sub(now).min(TLS_WAIT_MAX_MS);
    dev_wake_in(sys, (wait_ms as u32).saturating_mul(1000).max(1));
}

/// Whether a live session holds a whole record it has not yet opened.
fn records_held(s: &TlsState) -> bool {
    s.sessions.iter().any(|x| {
        if !matches!(x.state, SessionState::Ready | SessionState::Handshaking) {
            return false;
        }
        if x.aead_on != AEAD_NONE {
            return true;
        }
        if x.driver.dtls {
            // Data of an unconfirmed session waits for its consumer.
            return x.recv_len > 0 && !(x.dgram.held.live && session_unconfirmed(x));
        }
        // One behind the peer's Finished waits for the application keys, and
        // the handshake for whatever its own next step asked for.
        if x.recv_len < 5 || (x.state == SessionState::Handshaking && peer_flight_in(&x.driver)) {
            return false;
        }
        // SAFETY: `recv_len >= 5` bytes are held at the receive head.
        let head = unsafe { core::slice::from_raw_parts(x.recv_ptr(), 5) };
        let rec_len = ((head[3] as usize) << 8) | head[4] as usize;
        x.recv_len >= 5 + rec_len
    })
}

// ============================================================================
// Session management
// ============================================================================

/// Emit a finished `tls.handshake` span. When IP propagated a `MSG_TRACE_CTX`
/// for this connection, the span joins that trace as a child of IP's span
/// (using this session's own minted `span_id`); otherwise it's a root. `ok`
/// maps to OTLP status OK / ERROR. `name_id = 0` is the first
/// `[observability].spans` entry.
#[inline(never)]
unsafe fn emit_handshake_span(s: &mut TlsState, idx: usize, ok: bool) {
    // Head-sampling gate FIRST — before any clock read or RNG. A propagated
    // context carries the ingress decision in its flags; a root (no
    // propagation) is sampled. An unsampled flow emits nothing.
    let propagated = s.sessions[idx].trace_ctx_trace != [0u8; 16];
    let eff_flags = if propagated {
        s.sessions[idx].trace_ctx_flags
    } else {
        abi::contracts::telemetry::TRACE_FLAGS_SAMPLED
    };
    if eff_flags & abi::contracts::telemetry::TRACE_FLAGS_SAMPLED == 0 {
        return;
    }
    let sys = &*s.syscalls;
    let me = dev_self_index(sys);
    if me < 0 {
        return;
    }
    let start = s.sessions[idx].span_start_us;
    let end_raw = dev_micros(sys);
    let end = if end_raw < start { start } else { end_raw };
    let mut ctx = abi::contracts::telemetry::SpanContext {
        trace_id: [0u8; 16],
        span_id: s.sessions[idx].span_id,
        parent_id: [0u8; 8],
        flags: eff_flags,
    };
    // A non-zero received trace id means IP propagated context — join its trace
    // under IP's span; otherwise this handshake is its own root.
    if propagated {
        ctx.trace_id = s.sessions[idx].trace_ctx_trace;
        ctx.parent_id = s.sessions[idx].trace_ctx_parent;
    } else if dev_csprng_fill(sys, ctx.trace_id.as_mut_ptr(), 16) < 0 {
        return; // no trace id from the pool: no span
    }
    // `span_id` was minted at handshake start; if somehow unset (all-zero),
    // fall back to a fresh one so the span always has an id.
    if ctx.span_id == [0u8; 8] && dev_csprng_fill(sys, ctx.span_id.as_mut_ptr(), 8) < 0 {
        return;
    }
    let status = if ok {
        abi::contracts::telemetry::STATUS_OK
    } else {
        abi::contracts::telemetry::STATUS_ERROR
    };
    let span = abi::contracts::telemetry::Span {
        name_id: 0, // tls.handshake
        kind: abi::contracts::telemetry::SPAN_INTERNAL,
        status,
        start_micros: start,
        end_micros: end,
    };
    dev_telemetry_span(sys, -1, me as u16, &span, &ctx);
}

fn alloc_session_for_conn(s: &mut TlsState, conn_id: u16) -> Option<usize> {
    let mut i = 0;
    while i < s.sessions.len() {
        if s.sessions[i].state == SessionState::Idle {
            s.sessions[i].state = SessionState::Allocated;
            s.sessions[i].conn_id = conn_id;
            s.sessions[i].generation = s.next_generation;
            s.next_generation = match s.next_generation.wrapping_add(1) {
                0 => 1,
                g => g,
            };
            s.sessions[i].held_msg_type = 0;
            s.sessions[i].recv_len = 0;
            #[cfg(target_arch = "aarch64")]
            {
                s.conn_slot[conn_id as usize] = (i + 1) as u16;
            }
            s.sessions[i].recv_head = 0;
            return Some(i);
        }
        i += 1;
    }
    // Every seat taken: the pool is the graph's `sessions`, and the caller
    // refuses the conn (never wedges).
    None
}

/// A session lookup that found none.
const NO_SESSION: i32 = -1;

fn find_session_by_conn_id(s: &TlsState, conn_id: u16) -> i32 {
    #[cfg(target_arch = "aarch64")]
    {
        let seat = s.conn_slot[conn_id as usize] as usize;
        if seat != 0
            && seat <= s.sessions.len()
            && s.sessions[seat - 1].state != SessionState::Idle
            && s.sessions[seat - 1].conn_id == conn_id
        {
            return (seat - 1) as i32;
        }
    }
    let mut i = 0;
    while i < s.sessions.len() {
        if s.sessions[i].state != SessionState::Idle && s.sessions[i].conn_id == conn_id {
            return i as i32;
        }
        i += 1;
    }
    NO_SESSION
}

// ── The clear consumer's binds and dials ────────────────
// The transport answers a request on the tag, and for a dial the id, the
// request carried. Toward it every request is this module's, under its own
// tag; what the consumer sent is kept here and its answer goes back on that.

/// One dial of the clear consumer's the transport has not answered yet. A
/// zeroed entry is a free one.
#[derive(Clone, Copy)]
struct PendingDial {
    /// This module's id for it, `DIAL_NONE` where the entry is free.
    id: net_proto::DialId,
    /// The consumer's dial.
    downstream: net_proto::Dial,
    /// The sidebands the consumer asked for.
    flags: u8,
    /// The identity its target names (`TlsSession::expected`).
    expected: [u8; MAX_EXPECTED_DNS],
    expected_len: u8,
    expected_is_ip: bool,
}

impl PendingDial {
    const FREE: Self = Self {
        id: net_proto::DIAL_NONE,
        downstream: net_proto::Dial::none(net_proto::REQUESTER_TAG_NONE),
        flags: 0,
        expected: [0; MAX_EXPECTED_DNS],
        expected_len: 0,
        expected_is_ip: false,
    };
}

/// A free entry for one more dial and the dial it goes to the transport as:
/// this module's tag, and the next id no dial still unanswered holds. `None`
/// while every entry is taken.
unsafe fn free_dial(s: &TlsState) -> Option<(usize, net_proto::Dial)> {
    let slot = s.dials.iter().position(|d| d.id == net_proto::DIAL_NONE)?;
    let last = net_proto::Dial {
        tag: dev_requester_tag(&*s.syscalls),
        id: s.last_dial,
    };
    let mut mine = last.next();
    // Ends: the table holds far fewer entries than there are ids.
    while s.dials.iter().any(|d| d.id == mine.id) {
        mine = mine.next();
    }
    Some((slot, mine))
}

/// Take the pending dial `id` out of the table; `None` when no dial of that
/// id waits.
fn take_dial(s: &mut TlsState, id: net_proto::DialId) -> Option<PendingDial> {
    if id == net_proto::DIAL_NONE {
        return None;
    }
    let slot = s.dials.iter().position(|d| d.id == id)?;
    Some(core::mem::replace(&mut s.dials[slot], PendingDial::FREE))
}

/// Answer the consumer's `dial`: it opened nothing.
unsafe fn refuse_dial(s: &mut TlsState, dial: net_proto::Dial, answer: i8) {
    let refused = net_proto::error(net_proto::ErrorOf::Dial(dial), answer);
    let _ = clear_ctl(s, NET_MSG_ERROR, &refused);
}

/// Forward the consumer's bind toward the transport under this module's tag.
/// Refused `RETRY` on the consumer's when `cipher_out` has no room for it, or
/// while another requester's bind waits for its answer, which carries one tag
/// for both.
unsafe fn forward_bind(s: &mut TlsState, bind: &net_proto::Bind) {
    let sys = &*s.syscalls;
    let out = net_proto::bind(&net_proto::Bind {
        port: bind.port,
        flags: cipher_ask(s, bind.flags),
        requester_tag: dev_requester_tag(sys),
    });
    let clear = s.binds_open == 0 || s.bind_tag == bind.requester_tag;
    if clear
        && tls_write_raw_frame(
            sys,
            s.cipher_out,
            NET_CMD_BIND,
            out.as_ptr(),
            out.len() as u16,
        )
    {
        s.bind_flags = bind.flags;
        s.bind_tag = bind.requester_tag;
        s.binds_open = s.binds_open.saturating_add(1);
        return;
    }
    let refused = net_proto::error(
        net_proto::ErrorOf::Bind(bind.requester_tag),
        abi::answer::RETRY as i8,
    );
    let _ = clear_ctl(s, NET_MSG_ERROR, &refused);
}

// ── Cleartext-passthrough conn tracking ────────────────
// A passthrough conn is NOT a session: no crypto state, no slot. These helpers
// keep a packed table of one entry per session seat keyed by the full u16
// conn id. The relay branches (ahead of every `find_session_by_conn_id` on
// the data path) scan only the live entries, so an instance with no
// passthrough pays nothing, and the existing session lookup for
// inbound-terminated TLS is undisturbed. Every operation is a bounded scan;
// none waits.

/// Index of `conn_id`'s entry, if it is a passthrough.
#[inline]
fn passthrough_find(s: &TlsState, conn_id: u16) -> Option<usize> {
    let n = (s.passthrough_len as usize).min(s.passthrough.len());
    let mut i = 0;
    while i < n {
        if s.passthrough[i].conn_id == conn_id {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[inline]
fn is_passthrough(s: &TlsState, conn_id: u16) -> bool {
    passthrough_find(s, conn_id).is_some()
}

/// Whether one more passthrough fits, every dial already on its way counted
/// as the one it will open.
fn passthrough_has_room(s: &TlsState) -> bool {
    let dialling = s
        .dials
        .iter()
        .filter(|d| d.id != net_proto::DIAL_NONE)
        .count();
    s.passthrough_len as usize + dialling < s.passthrough.len()
}

/// Record `conn_id` as a passthrough. False when the table is full, and
/// nothing is recorded.
#[inline]
fn set_passthrough(s: &mut TlsState, conn_id: u16) -> bool {
    if passthrough_find(s, conn_id).is_some() {
        return true;
    }
    let n = s.passthrough_len as usize;
    if n >= s.passthrough.len() {
        return false;
    }
    s.passthrough[n] = PassthroughConn { conn_id };
    s.passthrough_len += 1;
    true
}

/// Drop `conn_id`'s entry; whether it had one. The last entry moves into the
/// hole, keeping the table packed.
#[inline]
fn clear_passthrough(s: &mut TlsState, conn_id: u16) -> bool {
    let Some(i) = passthrough_find(s, conn_id) else {
        return false;
    };
    let last = s.passthrough_len as usize - 1;
    s.passthrough[i] = s.passthrough[last];
    s.passthrough[last] = PassthroughConn::EMPTY;
    s.passthrough_len -= 1;
    true
}

/// Relay up to `data_len` bytes of a passthrough conn's stream from
/// `from_chan` to `to_chan`, re-framing as `[msg_type][conn_id][chunk]`
/// frames; how many went. No crypto: the bytes pass through unchanged.
/// Chunked so each frame fits the shared `net_scratch` used by
/// `tls_write_or_count` (which the local buffer must not alias, hence the
/// stack buffer here). A chunk is read off `from_chan` only once it has been
/// written: the transport has already acknowledged these bytes to their
/// sender, so one dropped here is gone, and the caller keeps the rest where
/// it lies until `to_chan` has room.
// Its kilobytes of staging stay off the step's frame until it is called.
#[inline(never)]
unsafe fn passthrough_relay(
    s: &mut TlsState,
    from_chan: i32,
    to_chan: i32,
    msg_type: u8,
    conn_id: u16,
    data_len: usize,
) -> usize {
    const RELAY_CHUNK: usize = 1400;
    if to_chan == s.clear_out && s.clear_owed_len > 0 {
        // The kept control frame goes first (`clear_owed`).
        return 0;
    }
    let sys = &*s.syscalls;
    let mut buf = [0u8; RELAY_CHUNK];
    let mut taken = 0;
    while taken < data_len {
        let rd = (data_len - taken).min(RELAY_CHUNK);
        if (sys.channel_peek)(from_chan, buf.as_mut_ptr(), rd) < rd as i32
            || !tls_write_or_count(s, to_chan, msg_type, conn_id, buf.as_ptr(), rd as u16)
        {
            break;
        }
        (sys.channel_read)(from_chan, buf.as_mut_ptr(), rd);
        taken += rd;
    }
    taken
}

/// Append every certificate in `bundle` — concatenated DER — to the anchor
/// table. An entry that is not a DER SEQUENCE, does not parse under the
/// supported profile, exceeds `MAX_CERT_LEN`, or would be the ninth marks
/// the table refused, and `module_new` then declines to construct: an
/// instance never runs with fewer anchors than it was given.
/// What the `stream_client` variant refuses to construct with: anything the
/// build left out. Each is a graph error, told as such, rather than a
/// handshake that would fail later for a reason the graph never named.
fn stream_client_admit(s: &TlsState) -> Option<&'static [u8]> {
    if s.mode != MODE_CLIENT {
        return Some(b"[tls] refusing to construct: the stream_client variant has no server role (mode: 0 only)");
    }
    if s.transport != TRANSPORT_TCP {
        return Some(b"[tls] refusing to construct: the stream_client variant carries TLS over a stream (transport: 0 only); DTLS is the full variant's");
    }
    if s.cont_in >= 0 || s.cont_out >= 0 {
        return Some(b"[tls] refusing to construct: the stream_client variant has no continuity surface (cont_in / cont_out)");
    }
    if s.trust_system {
        return Some(b"[tls] refusing to construct: the stream_client variant verifies with its own anchors (`trust: system` is the full variant's)");
    }
    if s.creds.configured() {
        return Some(b"[tls] refusing to construct: the stream_client variant reads no credential files (cert_file, key_file, trust path); embed the trust bundle and the identity");
    }
    let mut i = 0;
    while i < s.anchor_count as usize && i < s.anchors.len() {
        let der = &s.anchors[i][..s.anchor_lens[i] as usize];
        let ecdsa_or_ed25519 = parse_certificate(der).is_some_and(|c| {
            matches!(
                c.key_suite,
                suite::ECDSA_P256_SHA256 | suite::ECDSA_P384_SHA384 | suite::ED25519
            )
        });
        if !ecdsa_or_ed25519 {
            return Some(b"[tls] refusing to construct: the stream_client variant verifies ECDSA and Ed25519 chains only; an RSA or ML-DSA anchor needs the full variant");
        }
        i += 1;
    }
    None
}

fn push_anchor_bundle(s: &mut TlsState, bundle: &[u8], operator: bool) {
    let mut pos = 0;
    while pos < bundle.len() {
        let Some((_, _, total)) = der_tlv(bundle, pos) else {
            s.anchor_refused = true;
            return;
        };
        let i = s.anchor_count as usize;
        let der = &bundle[pos..pos + total];
        if bundle[pos] != 0x30
            || i >= s.anchors.len()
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

/// Whether every configured anchor may serve as one under the instance's
/// profile ([`anchor_admissible`]): judged once, when the instance
/// constructs; anchors read from a file are judged as they are installed.
fn anchors_admissible(s: &TlsState) -> bool {
    let mut i = 0;
    while i < s.anchor_count as usize && i < s.anchors.len() {
        let der = &s.anchors[i][..s.anchor_lens[i] as usize];
        if anchor_admissible(der, s.peer_auth) != CERT_OK {
            return false;
        }
        i += 1;
    }
    true
}

/// The configured anchors as the verifier's set, in configured order.
fn anchor_set(s: &TlsState) -> AnchorSet<'_> {
    let mut set = AnchorSet::empty();
    let mut i = 0;
    while i < s.anchor_count as usize && i < s.anchors.len() {
        set.push(&s.anchors[i][..s.anchor_lens[i] as usize]);
        i += 1;
    }
    set
}

/// The anchor a walked chain was accepted under, for the stepped links
/// that read their issuer key from it. Empty for an index the table does
/// not hold, and for a slot replaced after the walk chose it (the adopted
/// issuer's by a renewal, any other by a rotation of the anchors read from
/// `trust`, `anchor_generation`); the step then refuses either as a signature
/// failure, so no link verifies against an anchor the walk did not judge.
fn selected_anchor<'a>(s: &'a TlsState, links: &DeferredLinks) -> &'a [u8] {
    let i = links.anchor as usize;
    if i >= s.anchor_count as usize || i >= s.anchors.len() {
        return &[];
    }
    if links.generation != anchor_generation(s, i) {
        return &[];
    }
    &s.anchors[i][..s.anchor_lens[i] as usize]
}

/// Does this instance carry a complete peer-authentication profile for the
/// role it is configured in?
///
/// Server mode with `verify_peer = 0` never authenticates a peer and is
/// unaffected. Every other role — a TLS or DTLS client, and an mTLS server —
/// needs exactly one profile with all of its material present. A profile
/// naming trust material it was not given is not a weaker profile; it is not
/// a profile.
fn peer_auth_admissible(s: &TlsState) -> bool {
    let authenticates = s.mode == MODE_CLIENT || s.verify_peer != 0;
    !authenticates || profile_admissible(s)
}

/// Whether `peer_auth: signalled` is one this instance can hold to: over
/// datagrams, whose sessions wait for a confirmation, and with a
/// certificate to speak of from every peer.
fn signalled_admissible(s: &TlsState) -> bool {
    dgram(s) && (s.mode == MODE_CLIENT || s.verify_peer == 1)
}

/// Whether the configured profile is one, with all of its material: what a
/// role that authenticates its peer needs.
fn profile_admissible(s: &TlsState) -> bool {
    // `trust: "system"` is a complete trust source that happens to hold no
    // anchors HERE: the platform holds them and answers about them. Counting
    // this instance's empty table would refuse the one configuration that
    // most certainly has trust material behind it.
    // An authority adopted from the instance's own certified chain
    // (`trust_issuer`) is trust that arrives at runtime: until it does, a
    // chain the platform cannot place verifies against nothing and the
    // handshake fails closed.
    // Anchors named by path are trust that arrives at runtime too: until
    // they are read the instance serves no handshake (`CredSet::ready`).
    let file_trust = s.creds.files[CRED_TRUST].configured();
    let has_trust = s.anchor_count > 0
        || s.trust_system
        || file_trust
        || (s.label_id.trust_issuer != 0 && s.label_id.configured());
    match s.peer_auth {
        // Pinning is a statement about a specific key, which is this
        // module's to hold and not the platform's to answer.
        PROFILE_PINNED => s.anchor_count > 0 || file_trust,
        // `ca_uri` demands the name on BOTH sides, unlike `ca_dns`: a
        // server under `ca_dns` legitimately has no name to expect of a
        // client, whereas under `ca_uri` the URI is the whole
        // authorisation and a policy that names none authorises everyone
        // the CA ever signed. A name no URI could satisfy under
        // `uri_matches` is no name either.
        PROFILE_CA_URI => has_trust && uri_well_formed(&s.expected_uri[..s.expected_uri_len]),
        PROFILE_CA_DNS => {
            if !has_trust {
                return false;
            }
            // The mTLS server has no name to expect of a client. A client
            // takes the identity it expects from each dial's target; the
            // override, when given, must be a name rather than an address
            // (RFC 6066 §3) — an address is dialled, not overridden to.
            if (s.mode == MODE_CLIENT || dgram(s)) && s.expected_dns_len > 0 {
                !is_ip_literal(&s.expected_dns[..s.expected_dns_len])
            } else {
                true
            }
        }
        PROFILE_SIGNALLED => signalled_admissible(s),
        PROFILE_INSECURE_NO_VERIFY => true,
        _ => false,
    }
}

/// The identity a session opened by a dial to `target` expects of its
/// peer: `(bytes, len, is_ip)`. The `verify_hostname` override wins; else a
/// named target is expected as a `dNSName` and a literal as an `iPAddress`.
/// A server-mode stream instance relays the dial in cleartext and expects
/// nothing; a DTLS instance of either mode secures what it dials.
/// A name the session cannot hold whole is not held at all: `len` is 0 and
/// the CONNECT-time gate refuses the dial.
fn connect_expected(
    s: &TlsState,
    target: &net_proto::Target<'_>,
) -> ([u8; MAX_EXPECTED_DNS], u8, bool) {
    let mut out = [0u8; MAX_EXPECTED_DNS];
    if s.mode != MODE_CLIENT && !dgram(s) {
        return (out, 0, false);
    }
    if s.expected_dns_len > 0 {
        out[..s.expected_dns_len].copy_from_slice(&s.expected_dns[..s.expected_dns_len]);
        return (out, s.expected_dns_len as u8, false);
    }
    match target {
        net_proto::Target::Name(name) => {
            // A trailing dot names the same host; the certificate does not
            // carry it.
            let name = match name.split_last() {
                Some((b'.', rest)) if !rest.is_empty() => rest,
                _ => name,
            };
            if name.is_empty() || name.len() > MAX_EXPECTED_DNS {
                return (out, 0, false);
            }
            out[..name.len()].copy_from_slice(name);
            (out, name.len() as u8, false)
        }
        net_proto::Target::V4(a) => {
            out[..4].copy_from_slice(a);
            (out, 4, true)
        }
        net_proto::Target::V6(a) => {
            out[..16].copy_from_slice(a);
            (out, 16, true)
        }
    }
}

/// Whether a dial whose session would expect `expected_len` bytes of peer
/// identity may be forwarded. The gate `module_new` cannot apply — it has
/// no dial yet — sits here: a `ca_dns` client authenticates a name or an
/// address on every connect, and a dial that names neither (a name too long
/// to hold) is refused `DENIED`, not forwarded unauthenticated.
fn connect_admissible(s: &TlsState, expected_len: u8) -> bool {
    if dgram(s) {
        // A session it opens authenticates its peer, whichever role the
        // instance accepts in.
        if !profile_admissible(s) {
            return false;
        }
    } else if !peer_auth_admissible(s) {
        return false;
    } else if s.mode != MODE_CLIENT {
        return true;
    }
    match s.peer_auth {
        PROFILE_CA_DNS => expected_len > 0,
        _ => true,
    }
}

/// The policy every certificate acceptance in this module is decided under.
/// Built from module state in one place so no call site can assemble a
/// weaker one.
///
/// `expected` is the identity the SESSION expects of its peer — a name, or
/// (`expected_is_ip`) an address — which is empty for a server validating a
/// client certificate: that has no DNS identity to expect, the name rule is
/// the profile's, and mTLS clients are identified by their issuer, not by a
/// hostname they do not serve.
fn chain_policy<'a>(
    s: &'a TlsState,
    expected: &'a [u8],
    expected_is_ip: bool,
    require_eku: u8,
    now_unix_secs: u64,
) -> ChainPolicy<'a> {
    let (expected_dns, expected_ip): (&[u8], &[u8]) = if expected_is_ip {
        (&[], expected)
    } else {
        (expected, &[])
    };
    ChainPolicy {
        profile: s.peer_auth,
        anchors: anchor_set(s),
        expected_dns,
        expected_ip,
        expected_uri: &s.expected_uri[..s.expected_uri_len],
        // Every suite this build can verify, and no other: the graph names
        // no subset, and a suite the code cannot check is never permitted
        // by configuration.
        allowed_suites: VERIFIABLE_SUITES,
        now_unix_secs,
        require_clock: validity_enforced(s),
        require_eku,
    }
}

/// Whether certificate lifetimes are enforced: under `clock_policy =
/// require`, for the two CA profiles, which chain to an anchor whose
/// certificates have real validity windows. Pinning carries its own
/// lifetime policy: the operator rotates the pin.
fn validity_enforced(s: &TlsState) -> bool {
    s.clock_policy == CLOCK_POLICY_REQUIRE
        && (s.peer_auth == PROFILE_CA_DNS || s.peer_auth == PROFILE_CA_URI)
}

/// May a client dial now, as far as the clock goes? Under an enforced
/// lifetime a handshake before the clock is synchronised fails `no-clock`
/// after costing both ends a key exchange, so the dial waits for the clock.
unsafe fn clock_dialable(s: &TlsState, sys: &SyscallTable) -> bool {
    !validity_enforced(s) || trusted_now_secs(sys) != 0
}

/// Count, and say on the first and every 64th, a dial refused for want of
/// a trusted clock.
unsafe fn clock_refuse_dial(s: &mut TlsState) {
    s.clockless_dials = s.clockless_dials.wrapping_add(1);
    if s.clockless_dials & 63 == 1 {
        let msg = b"[tls] no trusted clock yet: dial refused RETRY";
        dev_log(&*s.syscalls, 2, msg.as_ptr(), msg.len());
    }
}

/// Validate a peer's Certificate message.
///
/// The single certificate-acceptance decision for every transport this
/// module drives. Returns [`CERT_OK`] or the reason code. The walk runs a
/// stage at a time while `gate` allows (`verify_chain_stepped`); `None`
/// means it stopped between stages, and the next call with the same
/// `walk` and `deferred` carries on.
#[inline(never)]
#[allow(
    clippy::too_many_arguments,
    reason = "the one certificate-acceptance decision takes the expected name, the message and the resumable walk's state separately, each owned by a different caller"
)]
unsafe fn peer_cert_reason(
    s: &TlsState,
    is_server: bool,
    expected: &[u8],
    expected_is_ip: bool,
    hs_body: &[u8],
    deferred: Option<&mut DeferredLinks>,
    by_platform: &mut bool,
    walk: &mut ChainWalk,
    gate: &mut StageGate,
) -> Option<u32> {
    // A server validates a client certificate and a client validates a
    // server's, so the purpose the leaf must be authorised for is the role
    // of the peer, not of this instance.
    let require_eku = if is_server {
        EKU_CLIENT_AUTH
    } else {
        EKU_SERVER_AUTH
    };
    let now = trusted_now_secs(&*s.syscalls);
    // A walk under way began after the platform's verdict, if any.
    if walk.is_fresh() && s.trust_system {
        *by_platform = false;
        // The platform decides about every chain it can place. Its verdict
        // stands whenever it knew the issuer: a weaker verifier must never
        // overrule a stronger one. What it cannot know about are the
        // anchors this instance holds itself — those the operator added
        // with `--ca`, and the issuer adopted under `trust_issuer` — so a
        // chain the platform refused only for its unknown issuer is walked
        // against them, as it would be with no system trust at all.
        let (rc, unknown_ca) =
            platform_cert_reason(s, is_server, expected, expected_is_ip, hs_body, now);
        if !own_anchors_decide(s, unknown_ca) {
            *by_platform = true;
            // The platform judges a chain and a host name; the URI rule
            // is this profile's alone, and is applied to the leaf it
            // accepted exactly as the walk would apply it.
            if rc == CERT_OK && s.peer_auth == PROFILE_CA_URI {
                return Some(leaf_uri_reason(
                    hs_body,
                    &s.expected_uri[..s.expected_uri_len],
                ));
            }
            return Some(rc);
        }
    } else if walk.is_fresh() {
        *by_platform = false;
    }
    let mut deferred = deferred;
    let rc = verify_chain_stepped(
        hs_body,
        &chain_policy(s, expected, expected_is_ip, require_eku, now),
        deferred.as_deref_mut(),
        walk,
        &mut || gate.next(),
    )?;
    if let Some(d) = deferred {
        d.generation = anchor_generation(s, d.anchor as usize);
    }
    Some(rc)
}

/// Whether a chain the platform refused is walked against this instance's
/// own anchors: refused only for its unknown issuer, with anchors to try.
fn own_anchors_decide(s: &TlsState, unknown_ca: bool) -> bool {
    unknown_ca && s.anchor_count > 0
}

/// Ask the `trust` contract whether this chain is good.
///
/// The request is built flat, answered in place, and translated back into
/// this module's reason vocabulary so every caller and every log line reads
/// the same whichever verifier decided. A transport failure is NOT a
/// refusal: it becomes `CERT_ERR_NO_ANCHOR`, because a consumer that could
/// not ask must not behave as though it asked and was told yes. The flag is
/// set when the platform refused because it knew no issuer for the chain,
/// and for a question it is not asked at all: a client certificate, or a
/// peer dialled by address.
#[inline(never)]
unsafe fn platform_cert_reason(
    s: &TlsState,
    is_server: bool,
    expected: &[u8],
    expected_is_ip: bool,
    hs_body: &[u8],
    now: u64,
) -> (u32, bool) {
    use abi::contracts::trust as tw;
    // An IP literal has no name to give the platform, and the provider
    // judges server certificates only; both are questions for this
    // instance's own anchors, so the platform knows no issuer for them.
    // The `stream_client` variant refuses `trust: system` at construction.
    if STREAM_CLIENT || is_server || expected_is_ip {
        return (CERT_ERR_NO_ANCHOR, true);
    }
    let mut chain: [&[u8]; MAX_CHAIN_LEN] = [&[]; MAX_CHAIN_LEN];
    let count = match parse_cert_chain(hs_body, &mut chain) {
        Ok(n) if n > 0 => n,
        Ok(_) => return (CERT_ERR_NO_ANCHOR, false),
        Err(e) => return (e, false),
    };
    let name = &expected[..expected.len().min(tw::MAX_NAME)];
    let mut request = [0u8; TRUST_REQUEST_BYTES];
    // A chain this instance cannot carry to the provider is one it cannot
    // have an answer about.
    let Some(len) = tw::encode_request(
        &mut request,
        tw::purpose::SERVER,
        name,
        now,
        &chain[..count],
    ) else {
        return (CERT_ERR_NO_ANCHOR, false);
    };
    let mut verdict = [0u8; tw::OUT_LEN];
    let sys = &*s.syscalls;
    let rc = (sys.provider_call)(
        -1,
        tw::VERIFY,
        verdict.as_mut_ptr(),
        verdict.len(),
        request.as_mut_ptr(),
        len,
    );
    if rc == abi::answer::RETRY {
        // The provider is still working on this chain (or reading its
        // store): the same request is asked again on a later step.
        return (CERT_PENDING, false);
    }
    if rc < 0 {
        let msg: &[u8] = b"[tls] the trust provider could not answer; chain refused";
        dev_log(sys, 1, msg.as_ptr(), msg.len());
        return (CERT_ERR_NO_ANCHOR, false);
    }
    let result = verdict[tw::verdict::RESULT];
    let checks = verdict[tw::verdict::CHECKS];
    let reason = verdict[tw::verdict::REASON];
    if result == tw::result::TRUSTED {
        return (CERT_OK, false);
    }
    // Say who refused and what they checked. Without this a platform refusal
    // is indistinguishable from any other handshake failure, and an operator
    // has nowhere to look: the verdict was formed somewhere this module
    // cannot show them. A refusal this instance's own anchors then decide
    // is a step, not the verdict: it is said at debug, and the walk's
    // outcome is the one reported.
    {
        let level = if own_anchors_decide(s, reason == tw::reason::UNKNOWN_CA) {
            4
        } else {
            1
        };
        let mut buf = [0u8; 96];
        let mut pos = put_text(&mut buf, 0, b"[tls] the platform refused the chain: ");
        let text: &[u8] = match reason {
            tw::reason::UNKNOWN_CA => b"unknown-ca",
            tw::reason::NAME_MISMATCH => b"name-mismatch",
            tw::reason::EXPIRED => b"expired",
            tw::reason::REVOKED => b"revoked",
            tw::reason::MALFORMED => b"malformed",
            tw::reason::BAD_PURPOSE => b"bad-purpose",
            tw::reason::NO_TIME => b"no-trusted-time",
            _ => b"unstated",
        };
        pos = put_text(&mut buf, pos, text);
        pos = put_text(&mut buf, pos, b" checks=0x");
        let hi = (checks >> 4) & 0xF;
        let lo = checks & 0xF;
        let hex = |n: u8| hex::digit(n);
        if pos + 2 <= buf.len() {
            buf[pos] = hex(hi);
            buf[pos + 1] = hex(lo);
            pos += 2;
        }
        dev_log(sys, level, buf.as_ptr(), pos);
    }
    let rc = match reason {
        tw::reason::NAME_MISMATCH => CERT_ERR_NAME_MISMATCH,
        tw::reason::EXPIRED => CERT_ERR_EXPIRED,
        tw::reason::MALFORMED => CERT_ERR_MSG_MALFORMED,
        tw::reason::BAD_PURPOSE => CERT_ERR_LEAF_EKU,
        _ => CERT_ERR_NO_ANCHOR,
    };
    (rc, reason == tw::reason::UNKNOWN_CA)
}

/// `peer_cert_reason`'s answer while the platform has not yet answered:
/// not a verdict, and outside the `CERT_ERR_*` codes. The Certificate
/// message is held and the platform asked again on the next step.
const CERT_PENDING: u32 = u32::MAX;

/// Room for one VERIFY request: the header, a full-length name and the
/// longest chain this module will carry.
const TRUST_REQUEST_BYTES: usize = abi::contracts::trust::request_len(
    abi::contracts::trust::MAX_NAME,
    MAX_CHAIN_LEN,
    MAX_CHAIN_LEN * MAX_CERT_LEN,
);

/// The calendar time a certificate lifetime may be checked against, or 0
/// when there is none worth checking against.
///
/// Read from `TRUSTED_UNIX`, not `UNIX_MILLIS`: the bare reading cannot say
/// whether anyone synchronised the clock, and a certificate accepted against
/// a clock nobody vouches for is accepted against a guess. Only a reading
/// the platform marks `TRUSTED` is returned; everything else — no clock, a
/// free-running counter, an RTC never checked against a source — is 0,
/// which `check_validity` treats as `CERT_ERR_NO_CLOCK` under
/// `clock_policy = require`. Under `unchecked` the value is not consulted.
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

/// Bind the accepted leaf's subject public key to `driver`.
///
/// Called only after [`peer_cert_reason`] returned [`CERT_OK`], so
/// downstream code's use of `peer_cert_pubkey_len > 0` as the marker that a
/// real identity was bound stays true. When the walk deferred links the key
/// is bound at that acceptance, while those links are still stepping; the
/// session stays in `VerifyChain` until they verify, so no handshake
/// completes on a key the chain has not yet proved.
unsafe fn bind_peer_cert_key(driver: &mut HandshakeDriver, hs_body: &[u8]) -> u32 {
    let cert_der = match parse_certificate_msg(hs_body) {
        Some(d) => d,
        None => return CERT_ERR_MSG_MALFORMED,
    };
    bind_peer_cert_key_core(driver, cert_der)
}

// A peer's reported principal is bounded by the contract's MAX_PRINCIPAL.
const _: () = assert!(PEER_PRINCIPAL_MAX == abi::contracts::net::peer_identity::MAX_PRINCIPAL);

/// Under `ca_uri`, after the chain was accepted: the leaf's URI SAN that
/// satisfied `verify_uri` (`expected`), as the session's principal. The
/// policy has just matched one; this reads it back from the same
/// certificate. A URI longer than `PEER_PRINCIPAL_MAX` never matches
/// (`uri_well_formed`), so every accepted leaf has a principal to report.
fn verified_principal(expected: &[u8], hs_body: &[u8]) -> ([u8; PEER_PRINCIPAL_MAX], u8) {
    let mut out = [0u8; PEER_PRINCIPAL_MAX];
    let mut len = 0u8;
    if expected.is_empty() {
        return (out, 0);
    }
    let Some(leaf) = parse_certificate_msg(hs_body) else {
        return (out, 0);
    };
    let Some(cert) = parse_certificate(leaf) else {
        return (out, 0);
    };
    cert.san_uris(leaf, &mut |uri| {
        let hit = uri_matches(expected, uri);
        if hit && uri.len() <= PEER_PRINCIPAL_MAX {
            // SAFETY: `uri.len() <= PEER_PRINCIPAL_MAX`, the size of `out`.
            unsafe { core::ptr::copy_nonoverlapping(uri.as_ptr(), out.as_mut_ptr(), uri.len()) };
            len = uri.len() as u8;
        }
        hit
    });
    (out, len)
}

/// The principal an accepted chain names: under `ca_uri` the URI SAN that
/// satisfied `verify_uri`, and under every other profile none. The same for
/// every transport.
fn peer_principal_of(s: &TlsState, hs_body: &[u8]) -> ([u8; PEER_PRINCIPAL_MAX], u8) {
    if s.peer_auth == PROFILE_CA_URI {
        verified_principal(&s.expected_uri[..s.expected_uri_len], hs_body)
    } else {
        ([0u8; PEER_PRINCIPAL_MAX], 0)
    }
}

/// The whole acceptance of a peer's Certificate message in one call, for
/// the test hooks: validate, bind, and report. Returns false when the peer
/// is refused, leaving the session for the caller to fail.
#[cfg(feature = "host-test")]
#[inline(never)]
unsafe fn session_verify_peer_cert(s: &mut TlsState, idx: usize, hs_body: &[u8]) -> bool {
    // Whole: the walk verifies the link into a shared-subject anchor itself.
    s.sessions[idx].driver.chain_walk = ChainWalk::new();
    let mut gate = StageGate::unbounded(s);
    loop {
        match session_cert_stepped(s, idx, hs_body, &mut gate) {
            CertStep::Pending => {}
            CertStep::Accepted => return true,
            CertStep::Refused | CertStep::LinkDue => return false,
        }
    }
}

/// What one call of `session_cert_stepped` reached.
#[derive(Clone, Copy, PartialEq, Eq)]
enum CertStep {
    /// Stages remain for a later call.
    Pending,
    Accepted,
    /// Refused, logged and alerted.
    Refused,
    /// The link the walk just deferred must verify before it goes on
    /// (`CERT_LINK_DUE`).
    LinkDue,
}

/// A peer's Certificate message judged a stage at a time: the walk's stages, then
/// the leaf key's binding, each begun only while `gate` allows after the
/// first. `Pending` while work remains for a later call with the same
/// message.
#[inline(never)]
unsafe fn session_cert_stepped(
    s: &mut TlsState,
    idx: usize,
    hs_body: &[u8],
    gate: &mut StageGate,
) -> CertStep {
    if !s.sessions[idx].driver.intake_walked {
        let is_server = s.sessions[idx].driver.is_server;
        let mut deferred = core::mem::replace(
            &mut s.sessions[idx].driver.deferred_links,
            DeferredLinks::empty(),
        );
        let mut walk = s.sessions[idx].driver.chain_walk;
        let expected = s.sessions[idx].expected;
        let expected_len = s.sessions[idx].expected_len as usize;
        let expected_is_ip = s.sessions[idx].expected_is_ip;
        let mut by_platform = s.sessions[idx].driver.chain_by_platform;
        // A client under `ca_dns` authenticates a name or an address on every
        // session. One that has neither was opened by no dial of ours, and is
        // refused rather than verified against no name at all.
        let rc = if !is_server && s.peer_auth == PROFILE_CA_DNS && expected_len == 0 {
            Some(CERT_ERR_NAME_ABSENT)
        } else {
            peer_cert_reason(
                s,
                is_server,
                &expected[..expected_len],
                expected_is_ip,
                hs_body,
                Some(&mut deferred),
                &mut by_platform,
                &mut walk,
                gate,
            )
        };
        s.sessions[idx].driver.deferred_links = deferred;
        s.sessions[idx].driver.chain_by_platform = by_platform;
        let Some(rc) = rc else {
            s.sessions[idx].driver.chain_walk = walk;
            return CertStep::Pending;
        };
        if rc == CERT_LINK_DUE {
            s.sessions[idx].driver.chain_walk = walk;
            return CertStep::LinkDue;
        }
        s.sessions[idx].driver.chain_walk = ChainWalk::probing();
        if rc == CERT_PENDING {
            s.sessions[idx].driver.platform_pending = true;
            return CertStep::Accepted;
        }
        if rc != CERT_OK {
            refuse_peer_cert(s, idx, rc);
            return CertStep::Refused;
        }
        s.sessions[idx].driver.intake_walked = true;
        if !gate.next() {
            return CertStep::Pending;
        }
    }
    s.sessions[idx].driver.intake_walked = false;
    let rc = bind_peer_cert_key(&mut s.sessions[idx].driver, hs_body);
    if rc == CERT_OK {
        let (p, n) = peer_principal_of(s, hs_body);
        s.sessions[idx].driver.peer_principal = p;
        s.sessions[idx].driver.peer_principal_len = n;
    }
    if rc != CERT_OK {
        refuse_peer_cert(s, idx, rc);
        return CertStep::Refused;
    }
    s.last_peer_auth_error = CERT_OK;
    // A chain with no link left to step was verified whole just now; the
    // stepped case reports when its last link lands.
    if !s.sessions[idx].driver.deferred_links.pending() {
        let suite = parse_certificate_msg(hs_body)
            .and_then(parse_certificate)
            .map_or(suite::UNKNOWN, |c| c.suite);
        log_chain_verified(s, idx, suite);
    }
    CertStep::Accepted
}

/// Refuse session `idx`'s peer for `rc`: logged, and alerted.
unsafe fn refuse_peer_cert(s: &mut TlsState, idx: usize, rc: u32) {
    let conn_id = s.sessions[idx].conn_id;
    log_peer_auth_failure(s, conn_id, rc);
    send_alert(s, idx, cert_error_alert(rc), false);
}

/// What a walk stage may start on: this much of the step's crypto share
/// left (`step_meter`), about 720 µs of an RP2350's at four cycles an
/// instruction. A stage is charged the time it took.
const WALK_STAGE: u32 = 27_000;

/// The bytes of a received Certificate message the transcript absorbs a
/// unit, each unit priced in SHA-256 blocks. The transcript hashes under
/// SHA-256 on every target with a step profile: those targets offer only
/// `TLS_CHACHA20_POLY1305_SHA256`.
const ABSORB_CHUNK: usize = 256;

/// The step's crypto meter, spent by the stages of a certificate's intake
/// as they run: priced transcript units, and walk stages charged their
/// time on the kernel's µs clock.
struct StageGate {
    sys: *const SyscallTable,
    sys_hz: u32,
    mark_us: u32,
    meter: Meter,
}

impl StageGate {
    unsafe fn new(s: &TlsState) -> Self {
        Self {
            sys: s.syscalls,
            sys_hz: s.sys_hz,
            mark_us: dev_micros(&*s.syscalls) as u32,
            meter: s.step_meter,
        }
    }

    /// A gate that never closes: the whole verification in one call.
    #[cfg(feature = "host-test")]
    unsafe fn unbounded(s: &TlsState) -> Self {
        Self {
            sys: s.syscalls,
            sys_hz: s.sys_hz,
            mark_us: 0,
            meter: Meter::unbounded(),
        }
    }

    /// Whether a stage may start: nothing metered has run this step, or
    /// the share left holds a stage.
    fn open(&self) -> bool {
        !self.meter.started() || self.meter.holds(WALK_STAGE)
    }

    /// Charge the stage that just ran its time.
    unsafe fn charge(&mut self) {
        let now = dev_micros(&*self.sys) as u32;
        self.meter
            .spend_us(now.wrapping_sub(self.mark_us), self.sys_hz);
        self.mark_us = now;
    }

    /// Charge the stage that just ran; whether another may start.
    unsafe fn next(&mut self) -> bool {
        self.charge();
        self.meter.holds(WALK_STAGE)
    }
}

/// Absorb the message held in session `idx`'s scratch (`intake_len`
/// bytes: a received Certificate, or our own being sent) into the
/// transcript, `ABSORB_CHUNK` bytes a unit
/// while the step's meter holds one. True once all of it is absorbed.
unsafe fn absorb_intake(s: &mut TlsState, idx: usize) -> bool {
    let d = &mut s.sessions[idx].driver;
    let len = d.intake_len as usize;
    let mut meter = s.step_meter;
    while (d.intake_absorbed as usize) < len {
        let at = d.intake_absorbed as usize;
        let n = (len - at).min(ABSORB_CHUNK);
        let blocks = ((n + 63) >> 6) as u32;
        if !meter.take(blocks * hkdf_cost::SHA256_BLOCK) {
            s.step_meter = meter;
            return false;
        }
        if let Some(ref mut t) = d.transcript {
            t.update(&d.scratch[at..at + n]);
        }
        d.intake_absorbed = (at + n) as u16;
    }
    s.step_meter = meter;
    true
}

/// Take in the Certificate message held in session `idx`'s scratch: its
/// transcript (`absorb_intake`), then its verification a stage at a time
/// (`session_cert_stepped`), under the step's meter. `None` while work
/// remains; then whether the peer was accepted. The intake ends either
/// way.
unsafe fn intake_certificate(s: &mut TlsState, idx: usize) -> Option<bool> {
    if !absorb_intake(s, idx) {
        return None;
    }
    let len = s.sessions[idx].driver.intake_len as usize;
    // SAFETY: the message stays in the scratch for the intake: nothing the
    // hash or the verification writes touches it.
    let body = core::slice::from_raw_parts(s.sessions[idx].driver.scratch.as_ptr().add(4), len - 4);
    if s.peer_auth == PROFILE_SIGNALLED && !hash_peer_cert(s, idx, body) {
        return None;
    }
    let mut gate = StageGate::new(s);
    if !gate.open() {
        return None;
    }
    let r = session_cert_stepped(s, idx, body, &mut gate);
    gate.charge();
    s.step_meter = gate.meter;
    match r {
        CertStep::Pending => None,
        CertStep::LinkDue => {
            probe_link(&mut s.sessions[idx].driver, len);
            None
        }
        CertStep::Accepted | CertStep::Refused => {
            end_intake(&mut s.sessions[idx].driver);
            Some(r == CertStep::Accepted)
        }
    }
}

/// Verify the link the walk just deferred (`CERT_LINK_DUE`) on the
/// stepped job, holding the message (`len` bytes) as `VerifyChain` does,
/// then come back to the intake: `pump_rsa_verify` tells the walk how the
/// link went.
fn probe_link(d: &mut HandshakeDriver, len: usize) {
    d.held_len = len as u16;
    d.rsa_job_active = 0;
    d.after_verify = d.hs_state;
    d.verify_steps = 0;
    d.deferred_links.next = d.deferred_links.len.saturating_sub(1);
    d.hs_state = HandshakeState::VerifyChain;
}

/// Hold a received message of `len` bytes in the scratch for its intake.
fn begin_intake(d: &mut HandshakeDriver, len: usize) {
    d.intake_len = len as u16;
    d.intake_absorbed = 0;
    d.chain_walk = ChainWalk::probing();
    d.intake_walked = false;
}

fn end_intake(d: &mut HandshakeDriver) {
    d.intake_len = 0;
    d.intake_absorbed = 0;
    d.chain_walk = ChainWalk::probing();
    d.intake_walked = false;
}

/// Ask the platform again about the held Certificate message. False while
/// it has still not answered; true once the chain is accepted (on to the
/// held state, or to its own deferred links) or refused.
#[inline(never)]
unsafe fn session_ask_platform_again(s: &mut TlsState, idx: usize) -> bool {
    let held = s.sessions[idx].driver.held_len as usize;
    if !(4..=SCRATCH_SIZE).contains(&held) {
        s.sessions[idx].driver.hs_state = HandshakeState::Error;
        return true;
    }
    // The held message stays where it is for the call: nothing the
    // verification writes touches the scratch buffer.
    let body =
        core::slice::from_raw_parts(s.sessions[idx].driver.scratch.as_ptr().add(4), held - 4);
    s.sessions[idx].driver.platform_pending = false;
    // A walk after the platform's refusal verifies the link into a
    // shared-subject anchor itself: this path holds no intake to come back
    // to.
    if s.sessions[idx].driver.chain_walk.is_fresh() {
        s.sessions[idx].driver.chain_walk = ChainWalk::new();
    }
    let mut gate = StageGate::new(s);
    let r = session_cert_stepped(s, idx, body, &mut gate);
    gate.charge();
    s.step_meter = gate.meter;
    match r {
        CertStep::Pending | CertStep::LinkDue => {
            // The walk the platform's refusal left to this instance's own
            // anchors carries on next step. It does not probe, so no link
            // is handed back.
            s.sessions[idx].driver.platform_pending = true;
            return true;
        }
        CertStep::Refused => {
            s.sessions[idx].driver.hs_state = HandshakeState::Error;
            return true;
        }
        CertStep::Accepted => {}
    }
    let d = &mut s.sessions[idx].driver;
    if d.platform_pending {
        return false;
    }
    if !d.deferred_links.pending() {
        d.hs_state = d.after_verify;
        d.held_len = 0;
    }
    true
}

/// After a chain was accepted: either move to `next`, or — when the walk
/// deferred links — hold the message, which is the `held` bytes already in
/// the driver's scratch, and go verify them first.
unsafe fn after_peer_cert(driver: &mut HandshakeDriver, held: usize, next: HandshakeState) {
    if driver.platform_pending || driver.deferred_links.pending() {
        driver.held_len = held as u16;
        driver.rsa_job_active = 0;
        driver.after_verify = next;
        driver.verify_steps = 0;
        driver.hs_state = HandshakeState::VerifyChain;
    } else {
        driver.hs_state = next;
    }
}

/// Whether `owner` may use the instance job now: it holds it, nobody does,
/// or its holder is no longer verifying. A session that is
/// closed or reset mid-verification never reports `Done` or `Failed`, so
/// its hold lapses with it rather than stalling every other handshake's
/// verification; the next holder begins its own job afresh.
fn rsa_job_available(s: &TlsState, owner: i32) -> bool {
    s.rsa_owner < 0 || s.rsa_owner == owner || !rsa_holder_verifying(s, s.rsa_owner)
}

/// Whether `holder` (an `rsa_owner` value) is a live handshake in
/// `VerifyChain` or `VerifyPeerSignature`.
fn rsa_holder_verifying(s: &TlsState, holder: i32) -> bool {
    if holder == RSA_OWNER_ISSUER {
        return s.label_id.issuer.first().is_some_and(|c| c.phase == IC_RSA);
    }
    if holder < 0 {
        return false;
    }
    let idx = holder as usize;
    if idx >= s.sessions.len() || s.sessions[idx].state != SessionState::Handshaking {
        return false;
    }
    let driver = &s.sessions[idx].driver;
    matches!(
        driver.hs_state,
        HandshakeState::VerifyChain | HandshakeState::VerifyPeerSignature
    )
}

/// The scalar bits one step walks on the X25519 ladder and a P-384
/// signature (0: the whole walk), from `ecdh_bits_per_step`; below 256 it
/// also paces the metered computations on a host (`crypto_meter`).
fn ec_bits_per_step(s: &TlsState) -> u8 {
    if s.ecdh_bits_per_step >= 256 {
        0
    } else {
        s.ecdh_bits_per_step as u8
    }
}

/// What a step may spend on its metered computations (verifications, the
/// P-256 agreement, a pool key), all of them together: the provider's share
/// of the step deadline the kernel enforces, at this core's clock. Taken
/// once a step into `step_meter`. Where no step profile prices
/// the units (a host), `ecdh_bits_per_step` below 256 paces it instead:
/// one unit a step.
fn crypto_meter(s: &TlsState) -> Meter {
    // SAFETY: the kernel's table, live for the instance.
    let deadline = unsafe { dev_step_deadline_us(&*s.syscalls) };
    let meter = Meter::for_call(0, deadline, s.sys_hz);
    if meter.is_unbounded() && ec_bits_per_step(s) != 0 {
        Meter::instructions(0)
    } else {
        meter
    }
}

/// Bound the step's meter by its clock: of the share it began with, the
/// time the step has already run is gone, priced or not, so a unit starts
/// only on what the step truly has left. The handshakes are bounded first,
/// a few tens of µs into the step, so the dearest unit still fits there;
/// background work later in the step (the pool refill) waits for a step
/// with room.
unsafe fn meter_on_clock(s: &mut TlsState) {
    if s.step_meter.is_unbounded() {
        return;
    }
    let elapsed = (dev_micros(&*s.syscalls) as u32).wrapping_sub(s.step_mark_us);
    s.step_meter.bound_by_clock(s.step_share, elapsed, s.sys_hz);
}

/// What session records' AEAD runs on: none, the record at the head of
/// the receive buffer opened, a DTLS record in the datagram queue opened,
/// or a DTLS application record sealed in `tx_stall`.
const AEAD_NONE: u8 = 0;
const AEAD_OPEN: u8 = 1;
const AEAD_DGRAM_OPEN: u8 = 2;
const AEAD_DGRAM_SEAL: u8 = 3;

/// How a record's seal or open of `text` bytes runs.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RecordUnit {
    /// Whole, now: the step's meter held its price, now spent.
    Run,
    /// Over steps, a ChaCha20-Poly1305 job's units on each step's meter
    /// (`ChaChaPolyJob::advance`): a record dearer than what the step has
    /// left.
    Job,
}

/// Price a record's seal or open of `text` bytes (its content type
/// included, its tag not) against the step's meter, bounded by its clock.
/// Cores that are not paced run every record whole.
unsafe fn record_unit(s: &mut TlsState, text: usize) -> RecordUnit {
    if !PACED || s.step_meter.is_unbounded() {
        return RecordUnit::Run;
    }
    let cost = record_cost::of(text);
    meter_on_clock(s);
    if s.step_meter.holds(cost) && s.step_meter.take(cost) {
        RecordUnit::Run
    } else {
        RecordUnit::Job
    }
}

/// The most content one record this side seals may carry now, `extra`
/// text bytes beside its content and content type: a record of that much
/// is a unit the step's meter holds, 0 while not one block fits. Without
/// a limit where steps are not paced.
unsafe fn record_content_now(s: &mut TlsState, extra: usize) -> usize {
    if !PACED || s.step_meter.is_unbounded() {
        return usize::MAX;
    }
    meter_on_clock(s);
    let left = s.step_meter.left();
    let base = record_cost::of(0);
    let block = record_cost::of(64) - base;
    if left < base + block {
        return 0;
    }
    (((left - base) / block) as usize * 64).saturating_sub(1 + extra)
}

/// Run a record's AEAD job, the units of `job` over `text_len` bytes at
/// `text`, while the step's meter, bounded by the step's clock before each
/// unit, holds the next: `Pending` when a later step goes on.
///
/// # Safety
/// `job` and `text` point into one session of `s`, which nothing else
/// touches while the job runs.
unsafe fn aead_job_run(
    s: &mut TlsState,
    job: *mut ChaChaPolyJob,
    aad: &[u8],
    text: *mut u8,
    text_len: usize,
    tag: &[u8; 16],
) -> AeadStep {
    while let Some(unit) = (*job).next_unit() {
        meter_on_clock(s);
        let cost = aead_cost::of(unit);
        if !(s.step_meter.holds(cost) && s.step_meter.take(cost)) {
            return AeadStep::Pending;
        }
        match (*job).step(aad, core::slice::from_raw_parts_mut(text, text_len), tag) {
            AeadStep::Pending => {}
            done => return done,
        }
    }
    AeadStep::Pending
}

/// What opening the record at the head of a session's receive buffer
/// came to.
enum HeadOpen {
    /// Opened in place: `.0` bytes of plaintext of inner type `.1` behind
    /// the record's header, the read sequence advanced.
    Done(usize, u8),
    /// Its AEAD goes on next step; the record stays where it is.
    Wait,
    /// It did not authenticate.
    Failed,
}

/// Open the record at the head of session `idx`'s receive buffer, `rec_len`
/// bytes behind its header, in place: whole when the step's meter holds
/// it, otherwise as a job over steps (`aead`, `AEAD_OPEN`) that this call
/// continues each step until the record is opened.
unsafe fn open_head(s: &mut TlsState, idx: usize, rec_len: usize) -> HeadOpen {
    if s.sessions[idx].aead_on == AEAD_NONE {
        let unit = record_unit(s, rec_len.saturating_sub(TAG_LEN));
        let sess = &mut s.sessions[idx];
        let mut hdr = [0u8; 5];
        core::ptr::copy_nonoverlapping(sess.recv_ptr(), hdr.as_mut_ptr(), 5);
        // SAFETY: the whole record, `5 + rec_len` bytes, is held at
        // `recv_head` (checked by every caller); `recv_buf` is disjoint
        // from `read_keys`.
        let ct = core::slice::from_raw_parts_mut(
            sess.recv_buf.as_mut_ptr().add(sess.recv_head + 5),
            rec_len,
        );
        if unit == RecordUnit::Run || sess.driver.suite != CipherSuite::ChaCha20Poly1305 {
            return match decrypt_record(sess.driver.suite, &mut sess.read_keys, &hdr, ct) {
                Some((pt_len, inner)) => HeadOpen::Done(pt_len, inner),
                None => HeadOpen::Failed,
            };
        }
        if rec_len < 17 {
            return HeadOpen::Failed;
        }
        let nonce = sess.read_keys.nonce();
        let mut key = [0u8; 32];
        key.copy_from_slice(&sess.read_keys.key);
        sess.aead = ChaChaPolyJob::start(&key, &nonce, true);
        zeroize(&mut key);
        sess.aead_on = AEAD_OPEN;
    }
    if s.sessions[idx].aead_on != AEAD_OPEN {
        return HeadOpen::Wait;
    }
    let sess = &mut s.sessions[idx];
    let base = sess.recv_head;
    let mut hdr = [0u8; 5];
    hdr.copy_from_slice(&sess.recv_buf[base..base + 5]);
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&sess.recv_buf[base + 5 + rec_len - TAG_LEN..base + 5 + rec_len]);
    let text = sess.recv_buf.as_mut_ptr().add(base + 5);
    let job: *mut ChaChaPolyJob = &mut sess.aead;
    let step = aead_job_run(s, job, &hdr, text, rec_len - TAG_LEN, &tag);
    let sess = &mut s.sessions[idx];
    match step {
        AeadStep::Pending => HeadOpen::Wait,
        AeadStep::Opened => {
            sess.aead_on = AEAD_NONE;
            let text = &mut sess.recv_buf[base + 5..base + 5 + rec_len - TAG_LEN];
            match opened_record(&mut sess.read_keys, text) {
                Some((pt_len, inner)) => HeadOpen::Done(pt_len, inner),
                None => HeadOpen::Failed,
            }
        }
        AeadStep::Refused | AeadStep::Sealed(_) => {
            sess.aead_on = AEAD_NONE;
            HeadOpen::Failed
        }
    }
}

/// Whether a vault call that may spend the provider's share of this step
/// (a signature, a key's generation) can be made now: only while no
/// metered computation has run in the step and its clock has taken no more
/// than an eighth of the share: the vault's call spends a share of its
/// own, and the step's own bookkeeping around it must still fit beside it.
/// The call then takes the meter's place. The caller that is refused asks
/// again next step.
unsafe fn claim_step_share(s: &mut TlsState) -> bool {
    meter_on_clock(s);
    if s.step_meter.spent() || s.step_meter.left() < s.step_share - s.step_share / 8 {
        return false;
    }
    s.step_meter.exhaust();
    true
}

fn rsa_rows(s: &TlsState) -> usize {
    if s.rsa_rows_per_step == 0 {
        usize::MAX
    } else {
        s.rsa_rows_per_step as usize
    }
}

/// Drive the instance job for a TCP session in `VerifyChain` or
/// `VerifyPeerSignature`.
#[inline(never)]
unsafe fn pump_rsa_verify(s: &mut TlsState, idx: usize) -> bool {
    if s.sessions[idx].driver.platform_pending {
        return session_ask_platform_again(s, idx);
    }
    let owner = idx as i32;
    if !rsa_job_available(s, owner) {
        return false;
    }
    s.rsa_owner = owner;
    let rows = rsa_rows(s);
    // The anchor the walk selected for this session, read from the table
    // by index: the job and the driver are the other two borrows, and raw
    // pointers keep the three apart for the call.
    let selected = selected_anchor(s, &s.sessions[idx].driver.deferred_links);
    let anchor = core::slice::from_raw_parts(selected.as_ptr(), selected.len());
    let job: *mut [RsaVerifyJob] = &mut s.rsa_verify[..];
    let mut meter = s.step_meter;
    let stage_chain = s.sessions[idx].driver.hs_state == HandshakeState::VerifyChain;
    let probe = stage_chain && s.sessions[idx].driver.deferred_links.probe;
    let outcome = rsa_verify_pump_core(
        &mut s.sessions[idx].driver,
        &mut *job,
        anchor,
        rows,
        &mut meter,
    );
    s.step_meter = meter;
    if probe && outcome != RsaPump::Progress {
        // The link into a shared-subject anchor, verified for the walk
        // (`probe_link`): it goes on under that anchor, or at the next.
        s.rsa_owner = -1;
        let d = &mut s.sessions[idx].driver;
        let mut walk = d.chain_walk;
        if outcome == RsaPump::Done {
            walk.probe_verified(&mut d.deferred_links);
        } else {
            walk.probe_failed(&mut d.deferred_links);
            d.rsa_job_active = 0;
            d.link_digest = DigestJob::Idle;
            d.hs_state = d.after_verify;
            d.held_len = 0;
        }
        d.chain_walk = walk;
        return true;
    }
    match outcome {
        RsaPump::Progress => true,
        RsaPump::Done => {
            s.rsa_owner = -1;
            if stage_chain {
                let d = &s.sessions[idx].driver;
                let suite = if d.deferred_links.len > 0 {
                    d.deferred_links.links[0].sig_suite
                } else {
                    suite::UNKNOWN
                };
                log_chain_verified(s, idx, suite);
            }
            true
        }
        RsaPump::Failed => {
            s.rsa_owner = -1;
            let conn_id = s.sessions[idx].conn_id;
            // Which signature it was: a chain link or the peer's
            // CertificateVerify. The reason code is the same; the stage is
            // what an operator needs next.
            let sys = &*s.syscalls;
            let msg: &[u8] = if s.sessions[idx].driver.hs_state == HandshakeState::VerifyChain {
                b"[tls] stepped verify FAIL stage=chain"
            } else {
                b"[tls] stepped verify FAIL stage=certificate_verify"
            };
            dev_log(sys, 1, msg.as_ptr(), msg.len());
            log_peer_auth_failure(s, conn_id, CERT_ERR_SIGNATURE);
            send_alert(s, idx, cert_error_alert(CERT_ERR_SIGNATURE), false);
            s.sessions[idx].driver.hs_state = HandshakeState::Error;
            true
        }
    }
}

/// `[tls] chain verified suite=<signature> links=<n> steps=<n>
/// anchors=<n> source=<origin>`: a peer's chain was accepted and every
/// link it deferred has verified. `suite` is the leaf's signature
/// algorithm for a chain verified whole and the first stepped link's for
/// one that was not, with the stepped links and pump calls it took (both
/// 0 for a chain verified whole), the size of the anchor table it was
/// judged against — every anchor, not only the one it was accepted
/// under — and where
/// that table came from — `deployment` for the graph's `trust` alone,
/// `deployment+operator` when `--ca` widened it, `operator` when `--ca`
/// was the only source. The suite name is written at each arm rather than
/// returned from one: a `match` yielding one of several literals is a
/// table of their addresses, which a flat module image never relocates.
unsafe fn log_chain_verified(s: &mut TlsState, idx: usize, suite: u16) {
    let d = &s.sessions[idx].driver;
    let links = d.deferred_links.len as u32;
    let steps = d.verify_steps as u32;
    let by_platform = d.chain_by_platform;
    s.sessions[idx].driver.verify_steps = 0;
    if by_platform {
        // The platform decided, so this module counted no links and took no
        // steps. Printing those zeros beside an anchor count reads as "nothing verified this", which is the opposite of
        // what happened — one line that says who decided instead.
        let sys = &*s.syscalls;
        let msg: &[u8] = b"[tls] chain verified by the platform (trust=system)";
        dev_log(sys, 3, msg.as_ptr(), msg.len());
        return;
    }
    if suite == suite::RSA_PKCS1_SHA256 || suite == suite::RSA_PKCS1_SHA384 {
        log_chain_verified_line(s, b"[tls] chain verified suite=rsa_pkcs1", links, steps);
    } else if suite == suite::RSA_PSS {
        log_chain_verified_line(s, b"[tls] chain verified suite=rsa_pss", links, steps);
    } else if suite == suite::ECDSA_P256_SHA256 {
        log_chain_verified_line(s, b"[tls] chain verified suite=ecdsa_p256", links, steps);
    } else if suite == suite::ECDSA_P384_SHA384 {
        log_chain_verified_line(s, b"[tls] chain verified suite=ecdsa_p384", links, steps);
    } else if suite == suite::ED25519 {
        log_chain_verified_line(s, b"[tls] chain verified suite=ed25519", links, steps);
    } else if suite == suite::ML_DSA_44 {
        log_chain_verified_line(s, b"[tls] chain verified suite=ml_dsa_44", links, steps);
    } else if suite == suite::ML_DSA_65 {
        log_chain_verified_line(s, b"[tls] chain verified suite=ml_dsa_65", links, steps);
    } else if suite == suite::ML_DSA_87 {
        log_chain_verified_line(s, b"[tls] chain verified suite=ml_dsa_87", links, steps);
    } else {
        log_chain_verified_line(s, b"[tls] chain verified suite=unknown", links, steps);
    }
}

unsafe fn log_chain_verified_line(s: &TlsState, head: &[u8], links: u32, steps: u32) {
    let sys = &*s.syscalls;
    let mut buf = [0u8; 128];
    let mut pos = put_text(&mut buf, 0, head);
    pos = put_text(&mut buf, pos, b" links=");
    pos += fmt_u32_dec(links, buf.as_mut_ptr().add(pos));
    pos = put_text(&mut buf, pos, b" steps=");
    pos += fmt_u32_dec(steps, buf.as_mut_ptr().add(pos));
    pos = put_text(&mut buf, pos, b" anchors=");
    pos += fmt_u32_dec(s.anchor_count as u32, buf.as_mut_ptr().add(pos));
    pos = put_text(&mut buf, pos, b" source=");
    // The configured anchors come first (the deployment's, then the
    // operator's); an issuer adopted under `trust_issuer` sits after them.
    let configured = if s.label_id.trust_issuer != 0 {
        s.label_id.static_anchors.min(s.anchor_count)
    } else {
        s.anchor_count
    };
    // Each name is written at its own call: an array of the literals
    // would be a table of their addresses, which a flat module image never
    // relocates.
    let deployment = configured > s.anchor_operator;
    let operator = s.anchor_operator > 0;
    if deployment {
        pos = put_text(&mut buf, pos, b"deployment");
    }
    if operator {
        if deployment {
            pos = put_text(&mut buf, pos, b"+");
        }
        pos = put_text(&mut buf, pos, b"operator");
    }
    if s.anchor_count > configured {
        if deployment || operator {
            pos = put_text(&mut buf, pos, b"+");
        }
        pos = put_text(&mut buf, pos, b"issuer");
    }
    dev_log(sys, 3, buf.as_ptr(), pos);
}

fn put_text(line: &mut [u8], at: usize, text: &[u8]) -> usize {
    let n = text.len().min(line.len() - at);
    line[at..at + n].copy_from_slice(&text[..n]);
    at + n
}

/// Report a refusal at error level, naming the profile and the reason so an
/// operator can tell wrong-authority from wrong-name from expired.
unsafe fn log_peer_auth_failure(s: &mut TlsState, conn_id: u16, rc: u32) {
    s.last_peer_auth_error = rc;
    let sys = &*s.syscalls;
    let mut buf = [0u8; 96];
    let mut pos = 0usize;
    for part in [
        b"[tls] peer auth FAIL conn=" as &[u8],
        b"",
        b" profile=",
        peer_auth_text(s.peer_auth),
        b" reason=",
        cert_error_text(rc),
    ] {
        if part.is_empty() {
            pos += fmt_u32_dec(conn_id as u32, buf.as_mut_ptr().add(pos));
            continue;
        }
        let mut k = 0;
        while k < part.len() && pos < buf.len() {
            buf[pos] = part[k];
            pos += 1;
            k += 1;
        }
    }
    dev_log(sys, 1, buf.as_ptr(), pos);
}

fluxor_rt::name_table!(
    PEER_AUTH_NAMES = [
        b"none",
        b"pinned",
        b"ca_dns",
        b"ca_uri",
        b"insecure_no_verify",
        b"signalled"
    ]
);

fn peer_auth_text(profile: u8) -> &'static [u8] {
    let i = match profile {
        PROFILE_PINNED => 1,
        PROFILE_CA_DNS => 2,
        PROFILE_CA_URI => 3,
        PROFILE_INSECURE_NO_VERIFY => 4,
        PROFILE_SIGNALLED => 5,
        _ => 0,
    };
    PEER_AUTH_NAMES.get(i)
}

/// The most compatibility ChangeCipherSpec records one session will
/// consume. A TLS 1.3 peer sends at most one (immediately after its
/// first flight); the second is slack for a HelloRetryRequest
/// exchange. Beyond that a CCS stream is just work an unauthenticated
/// peer can ask for.
const MAX_COMPAT_CCS: u8 = 2;

/// Consume compatibility ChangeCipherSpec records at the front of a
/// session's recv_buf.
///
/// RFC 8446 appendix D.4 admits CCS only during the handshake, and
/// only in the single fixed form `CCS_COMPAT_RECORD`. This function is
/// reached only from the handshake record drain, which is that window;
/// any other length or payload is rejected rather than skipped,
/// because a CCS with a body is a TLS 1.2-shaped message and accepting
/// it would let a peer steer the parser.
unsafe fn skip_ccs(sess: &mut TlsSession) {
    while sess.recv_len >= 5 && *sess.recv_ptr() == CT_CHANGE_CIPHER_SPEC {
        if sess.recv_len < CCS_COMPAT_RECORD.len() {
            return; // Incomplete — wait for the remaining bytes.
        }
        let mut i = 0;
        while i < CCS_COMPAT_RECORD.len() {
            if *sess.recv_ptr().add(i) != CCS_COMPAT_RECORD[i] {
                sess.state = SessionState::Error;
                return;
            }
            i += 1;
        }
        if sess.ccs_seen >= MAX_COMPAT_CCS {
            sess.state = SessionState::Error;
            return;
        }
        sess.ccs_seen += 1;
        sess.recv_consume(CCS_COMPAT_RECORD.len());
    }
}

/// Assign a fresh ephemeral ECDH key pair to `driver`. Single
/// source of truth for both TCP-TLS and DTLS — pre-computing
/// keys at `module_new` and reusing them across sessions would
/// weaken forward secrecy (a memory disclosure after session N
/// reveals the private key of every subsequent session that
/// reuses it). Calls CSPRNG; on failure, falls back to the
/// pre-computed pool slot, consuming it at most once. Returns
/// true on success, false if neither a fresh key nor a free pool
/// slot is available — in that case the caller must abort
/// session setup (do NOT carry on with a zero-initialised
/// private key).
/// Background ECDH-pool refill — call once per `module_step`.
///
/// Regenerates one consumed pool slot at a time. A slot is "consumed" when
/// `eph[k].used` is true (handed to a handshake by `assign_fresh_ecdh_key`).
/// Each tick:
///   * if no refill is in flight, pick the first consumed slot, draw a fresh
///     scalar, and start its `k·G` (no slot state is touched yet);
///   * if a refill is in flight, run its units while what is left of the
///     step's meter (`step_meter`) allows; on completion, install the new keypair into
///     the slot and clear `used` so `assign_fresh_ecdh_key` can hand it out
///     again.
///
/// The in-flight slot keeps `used == true` until the keypair is valid, so
/// the assign-side free-slot scan never races a half-built slot. When the
/// pool is fully stocked (no slot `used`) this is a single O(sessions) scan
/// and returns.
#[inline(never)]
unsafe fn pump_ecdh_refill(s: &mut TlsState) {
    if s.refill_active {
        let mut meter = s.step_meter;
        let done = s.refill_state.advance(&mut meter);
        s.step_meter = meter;
        let Some(pub_key) = done else {
            return; // units left for a later step
        };
        let slot = s.refill_slot;
        s.eph[slot].private = s.refill_priv;
        s.eph[slot].public = pub_key;
        s.eph[slot].used = false;
        s.ecdh_pool_refill = s.ecdh_pool_refill.wrapping_add(1);
        // Scrub the staging scalar and the walk's secret.
        let mut j = 0;
        while j < 32 {
            core::ptr::write_volatile(&mut s.refill_priv[j], 0);
            j += 1;
        }
        s.refill_state.zeroise();
        s.refill_active = false;
        return;
    }

    // No refill in flight — find a consumed slot to regenerate.
    let mut slot: Option<usize> = None;
    let mut k = 0;
    while k < s.eph.len() {
        if s.eph[k].used {
            slot = Some(k);
            break;
        }
        k += 1;
    }
    let slot = match slot {
        Some(idx) => idx,
        None => return, // pool fully stocked
    };

    let sys = &*s.syscalls;
    let mut random = [0u8; 32];
    if dev_csprng_fill(sys, random.as_mut_ptr(), 32) < 0 {
        return; // CSPRNG hiccup — retry next tick, slot stays consumed
    }
    // The scalar `ecdh_keygen` takes from these bytes, in `[1, n-1]`, and
    // its `k·G` metered.
    let mut k = mod_n_reduce(&u256_from_be(&random));
    if u256_is_zero(&k) {
        k = ONE;
    }
    let priv_key = u256_to_be(&k);
    zeroize_u256(&mut k);
    let Some(state) = public_key_init(&priv_key, 0) else {
        return;
    };
    s.refill_priv = priv_key;
    s.refill_state = state;
    s.refill_slot = slot;
    s.refill_active = true;
    let mut j = 0;
    while j < 32 {
        core::ptr::write_volatile(random.as_mut_ptr().add(j), 0);
        j += 1;
    }
}

/// Hand `driver` a key pair from the pool: true once it holds one. Each
/// entry was minted from the CSPRNG (at `module_new` or by
/// `pump_ecdh_refill`) and is consumed once, its slot wiped on hand-off so
/// a later memory read cannot recover the scalar. An empty pool leaves the
/// handshake waiting (`ecdh_key_pending`, counted once in
/// `fallback_keygen`) for the refill: a key minted whole would be a
/// keygen inside one step, far past any step deadline on a small core.
unsafe fn assign_fresh_ecdh_key(
    driver: &mut HandshakeDriver,
    eph: &mut [EphKey],
    pool_hit: &mut u32,
    fallback_keygen: &mut u32,
) -> bool {
    let mut key_idx: Option<usize> = None;
    let mut k = 0;
    while k < eph.len() {
        if !eph[k].used {
            key_idx = Some(k);
            break;
        }
        k += 1;
    }
    if let Some(idx) = key_idx {
        driver.ecdh_private = eph[idx].private;
        driver.ecdh_public = eph[idx].public;
        // Wipe the pool slot's private scalar — the public point
        // is fine to leave (it's already on the wire).
        let mut j = 0;
        while j < 32 {
            core::ptr::write_volatile(&mut eph[idx].private[j], 0);
            j += 1;
        }
        eph[idx].used = true;
        *pool_hit = pool_hit.wrapping_add(1);
        driver.ecdh_key_pending = false;
        return true;
    }
    if !driver.ecdh_key_pending {
        *fallback_keygen = fallback_keygen.wrapping_add(1);
        driver.ecdh_key_pending = true;
    }
    false
}

/// Whether this build offers and accepts X25519 key shares: the aarch64
/// builds do; the others negotiate P-256 only.
const X25519_OFFERED: bool = cfg!(target_arch = "aarch64");

/// Advance the X25519 key-pair generation for `driver`, `bits_per_step`
/// ladder bits per call: true once `x25519_public` is ready. The scalar
/// is drawn on the first call and the ladder runs over the following
/// steps, so the hello that carries the share is built when it is. The
/// private value is the raw CSPRNG output: the ladder clamps it (RFC 7748
/// §5), so keeping a pre-clamped copy would give one scalar two encodings.
unsafe fn x25519_keygen_step(
    sys: &SyscallTable,
    driver: &mut HandshakeDriver,
    bits_per_step: u8,
) -> bool {
    if driver.x25519_pub_ready != 0 {
        return true;
    }
    if !driver.x25519_state.is_initialised() {
        let mut random = [0u8; X25519_SHARE_LEN];
        if dev_csprng_fill(sys, random.as_mut_ptr(), X25519_SHARE_LEN) < 0 {
            return false;
        }
        driver.x25519_private = random;
        driver.x25519_state = X25519State::new_base(&random, bits_per_step);
        let mut i = 0;
        while i < X25519_SHARE_LEN {
            core::ptr::write_volatile(random.as_mut_ptr().add(i), 0);
            i += 1;
        }
        return false;
    }
    if !driver.x25519_state.step() {
        return false;
    }
    driver.x25519_public = driver.x25519_state.result();
    driver.x25519_state.zeroise();
    driver.x25519_pub_ready = 1;
    true
}

/// Post-handshake key-material cleanup. Zeroes the private scalars of
/// both agreement groups and the handshake-stage secrets once application keys
/// are derived. Neither piece of material is recoverable from
/// the on-wire transcript (forward secrecy holds against a passive
/// observer regardless of what we wipe), but leaving these
/// resident widens the *compromise* window — any attacker who
/// later reads our memory recovers the handshake secrets and
/// from them the application traffic keys, breaking confidentiality
/// of every record we've sent or will send under this session.
/// Scrubbing them as soon as the next-stage keys exist bounds that
/// window to the lifetime of `application_traffic_secret_N` itself.
///
/// Called by both the TCP-TLS and DTLS app-keys-derivation paths
/// so the rule is uniform across transports.
unsafe fn zeroize_post_app_keys(driver: &mut HandshakeDriver) {
    if let Some(ref mut ks) = driver.key_schedule {
        let mut i = 0;
        while i < 48 {
            core::ptr::write_volatile(&mut ks.client_hs_secret[i], 0);
            core::ptr::write_volatile(&mut ks.server_hs_secret[i], 0);
            core::ptr::write_volatile(&mut ks.master_secret[i], 0);
            i += 1;
        }
    }
    let mut i = 0;
    while i < 32 {
        core::ptr::write_volatile(&mut driver.ecdh_private[i], 0);
        core::ptr::write_volatile(&mut driver.x25519_private[i], 0);
        i += 1;
    }
}

/// A client offers its P-256 share in the ClientHello, so it takes its
/// key here. A server takes one only when it selects P-256 from the
/// ClientHello (`pump_recv_client_hello`): a session that agrees on
/// X25519 never needs it.
unsafe fn init_session_crypto(s: &mut TlsState, idx: usize) {
    // Default suite (will be set during handshake)
    s.sessions[idx].driver.suite = CipherSuite::ChaCha20Poly1305;
    if s.sessions[idx].driver.is_server {
        return;
    }
    // An empty pool leaves the key to `pump_send_client_hello`, which
    // waits for the refill.
    assign_fresh_ecdh_key(
        &mut s.sessions[idx].driver,
        &mut s.eph,
        &mut s.ecdh_pool_hit,
        &mut s.ecdh_fallback_keygen,
    );
}

// ============================================================================
// Record / driver-queue bridge
//
// The handshake state machine inside `HandshakeDriver` consumes plain
// handshake bytes from `driver.in_buf` and produces plain handshake
// bytes into `driver.out_buf`. The bridge below moves those bytes
// across the record boundary:
//
//   cipher_in MSG_DATA → recv_buf → record_drain_inbound  → driver.in_buf
//   driver.out_buf     → record_drain_outbound → cipher_out CMD_SEND
//
// When `read_keys.key_len == 0` the inbound level is Initial (records
// are plaintext CT_HANDSHAKE); otherwise records are
// CT_APPLICATION_DATA and decrypt under `read_keys`. Symmetrically for
// `write_keys` on the outbound side. DTLS and QUIC drive the same
// driver through bridges of their own — the in/out queues are the only
// handshake-driver entry points any transport sees.
// ============================================================================

/// True if the inbound record level is Initial — i.e. read_keys haven't
/// been derived yet, so records arrive as plaintext CT_HANDSHAKE.
fn recv_level_is_initial(sess: &TlsSession) -> bool {
    sess.read_keys.key_len == 0
}

/// True if the outbound record level is Initial — write_keys haven't
/// been derived yet, so handshake messages ship as plaintext records.
fn send_level_is_initial(sess: &TlsSession) -> bool {
    sess.write_keys.key_len == 0
}

/// What to do with an inbound record's handshake plaintext. Decided
/// before any key state moves, because `decrypt_record` advances the
/// AEAD sequence and a record whose plaintext then had nowhere to go
/// could not be retried — the next attempt would authenticate it against
/// the wrong sequence number and fail its MAC.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum HsIntake {
    /// Room now: decrypt and queue the plaintext.
    Accept,
    /// Room later. The record is left at the head of `recv_buf` and no
    /// sequence state moves; the driver drains a message and the next
    /// tick retries.
    Defer,
    /// More than an empty queue holds. No amount of draining makes room,
    /// so deferring would be a hang; the session fails instead.
    Refuse,
}

/// Decide the fate of a record carrying at most `plaintext` handshake
/// bytes when `queued` bytes already wait in the inbound queue.
///
/// `Defer` always resolves: the queue only holds complete messages the
/// driver has yet to consume plus at most one incomplete message, and
/// `HS_IN_BUF_SIZE` is sized to hold an incomplete message alongside a
/// whole further record — so the record that completes a message is
/// never the one turned away.
pub const fn hs_intake_decision(queued: usize, plaintext: usize) -> HsIntake {
    if plaintext > HS_RECORD_PLAINTEXT_MAX {
        return HsIntake::Refuse;
    }
    if queued >= HS_IN_BUF_SIZE || plaintext > HS_IN_BUF_SIZE - queued {
        return HsIntake::Defer;
    }
    HsIntake::Accept
}

/// Whether the peer's last handshake message is in, its Finished: what it
/// sends from here on is under its application keys.
fn peer_flight_in(driver: &HandshakeDriver) -> bool {
    match driver.hs_state {
        HandshakeState::DeriveAppKeys
        | HandshakeState::SendClientFinished
        | HandshakeState::ClientDeriveAppKeys => true,
        HandshakeState::SendCertificate | HandshakeState::SendCertificateVerify => {
            !driver.is_server
        }
        _ => false,
    }
}

/// Drain one inbound record from `recv_buf` into `driver.in_buf`,
/// decrypting if read_keys are set. Returns true if a record was
/// successfully processed. Caller (`module_step`'s inner loop)
/// re-invokes drain after every pump tick so key rotations
/// (`pump_derive_app_keys`) take effect before the next record is
/// decrypted — draining everything up front would use stale keys.
unsafe fn record_drain_inbound_one(s: &mut TlsState, idx: usize) -> bool {
    if s.sessions[idx].driver.dtls {
        return dgram_drain_inbound_one(s, idx);
    }
    let _sys = &*s.syscalls;
    // Taken before the session borrow: the counter and the session are
    // disjoint fields of `TlsState`, but the pool's `Index` impl hides
    // that from the borrow checker.
    let deferred: *mut u32 = &mut s.hs_intake_deferred;
    let sess = &mut s.sessions[idx];
    skip_ccs(sess);
    if sess.state == SessionState::Error {
        return false;
    }
    // Back-pressure: never take another record while the driver still holds
    // a COMPLETE handshake message. Processing that message can install new
    // read keys, and this function's own contract says records must be
    // decrypted after any such rotation — "draining everything up front
    // would use stale keys".
    //
    // The ordering that contract assumes (`drain` then `pump`, alternating)
    // does not by itself achieve it. RFC 8446 §5.1 lets ONE record carry
    // SEVERAL handshake messages, and rustls uses that: the client's
    // Certificate, CertificateVerify and Finished arrive in a single record.
    // The pump reads one message per tick, so after the Certificate the
    // driver still holds ~115 bytes. Without this guard the loop's next
    // `drain` takes the following record — the client's first
    // APPLICATION-key record — while the server still holds handshake keys.
    //
    // That fails to decrypt under a CORRECT key at a CORRECT sequence
    // number, so it survives being checked against the key, the nonce, the
    // sequence and the framing in turn. Deferring here is what makes the
    // alternation actually alternate.
    //
    // `false` means "no record taken", not "no progress": the caller's loop
    // continues while `pump_session` reports progress, so the buffered
    // message is consumed and the next iteration takes the record under
    // whatever keys that left installed.
    if sess.driver.has_complete_message() {
        *deferred = (*deferred).wrapping_add(1);
        return false;
    }
    if sess.recv_len < 5 {
        return false;
    }
    let head = sess.recv_ptr();
    let rec_type = *head;
    let legacy_version = [*head.add(1), *head.add(2)];
    if !is_legal_record_type(rec_type) || !legacy_version_ok(&legacy_version) {
        sess.state = SessionState::Error;
        sess.err_site = 7;
        s.last_err_site = 7;
        return false;
    }
    let rec_len = ((*head.add(3) as usize) << 8) | (*head.add(4) as usize);
    if rec_len > MAX_CIPHERTEXT || 5 + rec_len > RECV_BUF_SIZE {
        log_record_overflow(&*s.syscalls, rec_len);
        sess.state = SessionState::Error;
        sess.err_site = 8;
        s.last_err_site = 8;
        return false;
    }
    if sess.recv_len < 5 + rec_len {
        return false;
    }

    if recv_level_is_initial(sess) {
        // A peer that coalesces its ServerHello and its encrypted flight into
        // one segment (OpenSSL does) leaves the next record, protected under
        // the handshake keys, buffered behind the ServerHello this client has
        // consumed and is still deriving keys from. That one record waits for
        // the pump; once the keys derive the next drain decrypts it. In every
        // other state a protected record before any key exists is a protocol
        // violation, and so is an empty handshake record (RFC 8446 §5.1).
        if rec_type == CT_APPLICATION_DATA {
            if !sess.driver.is_server
                && sess.driver.hs_state == HandshakeState::ClientDeriveHandshakeKeys
            {
                return false;
            }
            sess.state = SessionState::Error;
            sess.err_site = 52;
            s.last_err_site = 52;
            return false;
        }
        if rec_type != CT_HANDSHAKE || rec_len == 0 {
            sess.state = SessionState::Error;
            sess.err_site = 9;
            s.last_err_site = 9;
            return false;
        }
        match hs_intake_decision(sess.driver.in_len, rec_len) {
            HsIntake::Accept => {}
            HsIntake::Defer => {
                // The record stays at the head of `recv_buf`; the next
                // tick retries it once the driver has drained a message.
                *deferred = (*deferred).wrapping_add(1);
                return false;
            }
            HsIntake::Refuse => {
                sess.state = SessionState::Error;
                sess.err_site = 10;
                s.last_err_site = 10;
                return false;
            }
        }
        core::ptr::copy_nonoverlapping(
            sess.recv_ptr().add(5),
            sess.driver.in_buf.as_mut_ptr().add(sess.driver.in_len),
            rec_len,
        );
        sess.driver.in_len += rec_len;
    } else {
        if rec_type != CT_APPLICATION_DATA {
            // Once read keys exist every record from the peer is
            // authenticated. A plaintext record here is either a
            // downgrade attempt or an injection, and silently dropping
            // it invites the sender to keep going.
            sess.state = SessionState::Error;
            sess.err_site = 11;
            s.last_err_site = 11;
            return false;
        }
        // The peer's Finished is verified but the application keys are not
        // installed yet. A record already buffered behind that Finished is
        // sealed under the peer's APPLICATION keys — a client sends its
        // first request straight after its Finished, often in the same
        // segment, and a server may send before it has the client's — so
        // decrypting it now, under the handshake keys still in `read_keys`,
        // would fail its tag and kill the session. Stall, as at the initial
        // level, and let the pump install the keys first.
        if peer_flight_in(&sess.driver) {
            return false;
        }
        // `decrypt_record` advances the AEAD sequence, and this path
        // consumes the record only after the plaintext has been placed.
        // A record decrypted but not consumed would be retried against
        // the next sequence number and fail its MAC, killing the
        // session. So destination capacity is settled first, against the
        // largest plaintext this record can possibly yield — the
        // ciphertext less the inner content type and the tag.
        let max_pt = rec_len.saturating_sub(AEAD_EXPANSION);
        match hs_intake_decision(sess.driver.in_len, max_pt) {
            HsIntake::Accept => {}
            HsIntake::Defer => {
                *deferred = (*deferred).wrapping_add(1);
                return false;
            }
            HsIntake::Refuse => {
                sess.state = SessionState::Error;
                sess.err_site = 12;
                s.last_err_site = 12;
                return false;
            }
        }
        // The record is opened where it lies, in `recv_buf`: it is consumed
        // below once its plaintext is in `driver.in_buf`, and a record that
        // fails to open ends the session, so its ciphertext is never read
        // again.
        let opened = match open_head(s, idx, rec_len) {
            HeadOpen::Done(pt_len, inner) => Some((pt_len, inner)),
            HeadOpen::Wait => return false,
            HeadOpen::Failed => None,
        };
        let sess = &mut s.sessions[idx];
        // SAFETY: the whole record, `5 + rec_len` bytes, is held at
        // `recv_head` (`recv_len >= 5 + rec_len` above, and the receive
        // buffer keeps its held bytes contiguous). `recv_buf` is a field of
        // the session disjoint from `driver` and `read_keys`.
        let ct = core::slice::from_raw_parts_mut(
            sess.recv_buf.as_mut_ptr().add(sess.recv_head + 5),
            rec_len,
        );
        match opened {
            Some((pt_len, inner_type)) => {
                if !is_legal_inner_type(inner_type) {
                    sess.state = SessionState::Error;
                    sess.err_site = 13;
                    s.last_err_site = 13;
                    return false;
                }
                if inner_type != CT_HANDSHAKE || pt_len == 0 {
                    // Under the handshake keys only handshake messages are
                    // legal, and none is empty (RFC 8446 §5.1). An alert here
                    // is fatal whatever it says (§6.2): the session ends
                    // with it, and application data ahead of the peer's
                    // Finished is a protocol violation.
                    sess.state = SessionState::Error;
                    s.last_err_site = if inner_type == CT_ALERT { 14 } else { 53 };
                    return false;
                }
                {
                    if pt_len > HS_IN_BUF_SIZE - sess.driver.in_len {
                        // Capacity was settled before the decrypt, so
                        // reaching here means that guard is wrong. The
                        // sequence has moved and the record cannot be
                        // retried — fail rather than stall.
                        sess.state = SessionState::Error;
                        sess.err_site = 15;
                        s.last_err_site = 15;
                        return false;
                    }
                    core::ptr::copy_nonoverlapping(
                        ct.as_ptr(),
                        sess.driver.in_buf.as_mut_ptr().add(sess.driver.in_len),
                        pt_len,
                    );
                    sess.driver.in_len += pt_len;
                }
            }
            None => {
                sess.state = SessionState::Error;
                sess.err_site = 16;
                s.last_err_site = 16;
                let (st, seq, inl, rv) = (
                    sess.driver.hs_state as u8 as u32,
                    sess.read_keys.seq as u32,
                    sess.driver.in_len as u32,
                    sess.recv_len as u32,
                );
                log_decrypt_fail(&*s.syscalls, st, rec_len as u32, seq, inl, rv);
                return false;
            }
        }
    }

    s.sessions[idx].recv_consume(5 + rec_len);
    true
}

/// Drain complete handshake messages from `driver.out_buf`, wrap each
/// into one or more records (plaintext if write_keys haven't been
/// derived, AEAD-sealed otherwise), and write to `cipher_out`. Honors
/// the pending_ccs flags by appending a CHANGE_CIPHER_SPEC record after
/// the last plaintext record of a message so it ships in the same TCP
/// segment.
///
/// RFC 8446 §5.1: a handshake message may span several records and a
/// record may carry several messages, so a message longer than
/// `HS_FRAGMENT_MAX` goes out as consecutive fragments of the same
/// logical message — its 4-byte header appears once, at the front of the
/// first fragment. Every fragment is a legal record on its own and
/// carries at least one byte; all fragments of a message are emitted
/// under the same keys before the next message starts, so no message
/// spans a key change.
unsafe fn record_drain_outbound(s: &mut TlsState, idx: usize) {
    if s.sessions[idx].driver.dtls {
        return dgram_drain_outbound(s, idx);
    }
    loop {
        let sess = &s.sessions[idx];
        if sess.driver.out_len < 4 {
            return;
        }
        let msg_body_len = ((sess.driver.out_buf[1] as usize) << 16)
            | ((sess.driver.out_buf[2] as usize) << 8)
            | (sess.driver.out_buf[3] as usize);
        let total = 4 + msg_body_len;
        if total > sess.driver.out_len {
            return; // Wait for the rest of the message.
        }

        let frag_max = s.sessions[idx].hs_fragment_max as usize;
        let mut offset = s.sessions[idx].hs_out_sent as usize;
        while offset < total {
            // A protected fragment carries what the step's meter can seal
            // now; the rest of the message goes on a later step.
            let protected = !send_level_is_initial(&s.sessions[idx]);
            let fits = if protected {
                record_content_now(s, 0)
            } else {
                usize::MAX
            };
            s.hs_unmetered |= fits == 0;
            // Nor more than the cipher side takes.
            let fits = fits.min(
                wire_room(&s.sessions[idx])
                    .saturating_sub(RECORD_HEADER_LEN + AEAD_EXPANSION + CCS_COMPAT_RECORD.len()),
            );
            let frag = (total - offset).min(frag_max).min(fits);
            if frag == 0 {
                s.sessions[idx].hs_out_sent = offset as u16;
                return;
            }
            let last = offset + frag == total;
            if protected && record_unit(s, frag + 1) != RecordUnit::Run {
                s.hs_unmetered = true;
                s.sessions[idx].hs_out_sent = offset as u16;
                return;
            }
            if !record_emit_handshake_fragment(s, idx, offset, frag, last) {
                s.sessions[idx].hs_out_sent = offset as u16;
                return;
            }
            offset += frag;
        }

        let sess = &mut s.sessions[idx];
        sess.hs_out_sent = 0;
        let remain = sess.driver.out_len - total;
        if remain > 0 {
            core::ptr::copy(
                sess.driver.out_buf.as_ptr().add(total),
                sess.driver.out_buf.as_mut_ptr(),
                remain,
            );
        }
        sess.driver.out_len = remain;
    }
}

/// Emit `driver.out_buf[offset .. offset + frag]` as one handshake
/// record on `cipher_out`. `last` marks the final fragment of a logical
/// message, the only one a pending compatibility ChangeCipherSpec may
/// follow. Returns false when the fragment did not go — the session failed,
/// or `cipher_out` had no room and the fragment waits — which is the
/// caller's signal to stop draining.
// Its kilobytes of staging stay off the step's frame until it is called.
#[inline(never)]
unsafe fn record_emit_handshake_fragment(
    s: &mut TlsState,
    idx: usize,
    offset: usize,
    frag: usize,
    last: bool,
) -> bool {
    // RFC 8446 §5.1 forbids an empty handshake fragment.
    if frag == 0 || frag > HS_FRAGMENT_MAX {
        s.sessions[idx].state = SessionState::Error;
        s.sessions[idx].err_site = 17;
        s.last_err_site = 17;
        return false;
    }

    let mut rec = [0u8; WIRE_RECORD_MAX];
    let rec_len: usize;

    if send_level_is_initial(&s.sessions[idx]) {
        rec[0] = CT_HANDSHAKE;
        rec[1] = 0x03;
        rec[2] = 0x03;
        rec[3] = (frag >> 8) as u8;
        rec[4] = frag as u8;
        core::ptr::copy_nonoverlapping(
            s.sessions[idx].driver.out_buf.as_ptr().add(offset),
            rec.as_mut_ptr().add(RECORD_HEADER_LEN),
            frag,
        );
        rec_len = RECORD_HEADER_LEN + frag;
    } else {
        let sess = &mut s.sessions[idx];
        let suite = sess.driver.suite;
        // Encrypt straight into the wire-record buffer. `rec` is sized
        // by `HS_FRAGMENT_MAX` for the fragment plus the inner
        // content-type byte, the AEAD tag and the record header;
        // `encrypt_record_in_place` re-checks that before writing.
        core::ptr::copy_nonoverlapping(
            sess.driver.out_buf.as_ptr().add(offset),
            rec.as_mut_ptr().add(RECORD_HEADER_LEN),
            frag,
        );
        let enc_len = match encrypt_record_in_place(
            suite,
            &mut sess.write_keys,
            CT_HANDSHAKE,
            frag,
            &mut rec[RECORD_HEADER_LEN..],
        ) {
            Ok(n) => n,
            Err(_) => {
                // Nothing was emitted and the AEAD seq did not move, so
                // the peer is not desynced — but the handshake cannot
                // make progress either.
                s.sessions[idx].state = SessionState::Error;
                s.sessions[idx].err_site = 18;
                s.last_err_site = 18;
                return false;
            }
        };
        rec[0] = CT_APPLICATION_DATA;
        rec[1] = 0x03;
        rec[2] = 0x03;
        rec[3] = (enc_len >> 8) as u8;
        rec[4] = enc_len as u8;
        rec_len = RECORD_HEADER_LEN + enc_len;
    }

    // Append CCS into the same record buffer if a flag is pending and
    // this was the last plaintext fragment (Initial level). Per RFC 8446
    // §5 the CCS is dropped on the wire; preserving the same TCP segment
    // matters for middlebox compatibility. A CCS between fragments would
    // interleave another record type inside one handshake message, so it
    // waits for the end of the message.
    let mut total_len = rec_len;
    let initial = send_level_is_initial(&s.sessions[idx]);
    if last && initial && (s.sessions[idx].pending_ccs || s.sessions[idx].pending_ccs_client) {
        core::ptr::copy_nonoverlapping(
            CCS_COMPAT_RECORD.as_ptr(),
            rec.as_mut_ptr().add(total_len),
            CCS_COMPAT_RECORD.len(),
        );
        total_len += CCS_COMPAT_RECORD.len();
    }

    let conn_id = s.sessions[idx].conn_id;
    let sys = &*s.syscalls;
    let sent = tls_write_frame(
        sys,
        s.cipher_out,
        NET_CMD_SEND,
        conn_id,
        rec.as_ptr(),
        total_len as u16,
        &mut s.net_scratch,
    );
    if !sent {
        // Nothing left this module: the sequence a protected record took is
        // given back, the fragment stays in `out_buf` and a later step
        // writes it, with its ChangeCipherSpec still pending.
        s.frame_write_dropped = s.frame_write_dropped.wrapping_add(1);
        if !initial {
            unseal_unsent(&mut s.sessions[idx]);
        }
        return false;
    }
    if total_len > rec_len {
        s.sessions[idx].pending_ccs = false;
        s.sessions[idx].pending_ccs_client = false;
    }
    // Handshake records. Separating these from the application
    // records above is what makes the handshake-rate phase legible
    // in the byte counters rather than only in the probe's timings.
    s.tlm.bytes_out = s.tlm.bytes_out.wrapping_add(4 + total_len as u32);
    let sent = &mut s.sessions[idx].cipher_sent;
    *sent = sent.wrapping_add(total_len as u32);
    retx_push(&mut s.sessions[idx], rec.as_ptr(), total_len as u16);
    true
}

/// Thin facade — kept so existing callers compile. The real logic
/// lives on `HandshakeDriver::read_handshake_message`. Mirrors the
/// driver-level error-state convention by translating the driver's
/// `HandshakeState::Error` into `SessionState::Error` if it's set.
unsafe fn driver_read_handshake_message(sess: &mut TlsSession) -> Option<(usize, u8)> {
    let result = sess.driver.read_handshake_message();
    if sess.driver.is_handshake_error() {
        sess.state = SessionState::Error;
    }
    result
}

// ============================================================================
// Handshake state machine pump
// ============================================================================

#[inline(never)]
unsafe fn pump_session(s: &mut TlsState, idx: usize) -> bool {
    let _sys = &*s.syscalls;

    let r = match s.sessions[idx].driver.hs_state {
        // ── Server flow (not linked in the `stream_client` variant, whose
        // sessions are opened by its own dials and never reach these) ──
        HandshakeState::RecvClientHello | HandshakeState::RecvSecondClientHello
            if !STREAM_CLIENT =>
        {
            pump_recv_client_hello(s, idx)
        }
        HandshakeState::SendHelloRetryRequest if !STREAM_CLIENT => pump_send_hello_retry(s, idx),
        HandshakeState::SendServerHello if !STREAM_CLIENT => pump_send_server_hello(s, idx),
        HandshakeState::DeriveHandshakeKeys if !STREAM_CLIENT => pump_derive_handshake_keys(s, idx),
        HandshakeState::SendEncryptedExtensions if !STREAM_CLIENT => {
            pump_send_encrypted_extensions(s, idx)
        }
        HandshakeState::SendCertificateRequest if !STREAM_CLIENT => {
            pump_send_certificate_request(s, idx)
        }
        HandshakeState::SendFinished if !STREAM_CLIENT => pump_send_finished(s, idx),
        HandshakeState::RecvClientCert if !STREAM_CLIENT => pump_recv_client_cert(s, idx),
        HandshakeState::RecvClientCertVerify if !STREAM_CLIENT => {
            pump_recv_client_cert_verify(s, idx)
        }
        HandshakeState::RecvClientFinished if !STREAM_CLIENT => pump_recv_client_finished(s, idx),
        HandshakeState::DeriveAppKeys if !STREAM_CLIENT => pump_derive_app_keys(s, idx),

        // ── Either role: a stepped signature verification, and presenting
        // an identity (a server always; a client when the server's
        // CertificateRequest asked for one, answered empty without one) ──
        HandshakeState::VerifyChain | HandshakeState::VerifyPeerSignature => {
            pump_rsa_verify(s, idx)
        }
        HandshakeState::SendCertificate => pump_send_certificate(s, idx),
        HandshakeState::SendCertificateVerify => pump_send_certificate_verify(s, idx),

        // ── Client flow ──
        HandshakeState::SendClientHello => pump_send_client_hello(s, idx),
        HandshakeState::RecvServerHello => pump_recv_server_hello(s, idx),
        HandshakeState::ClientDeriveHandshakeKeys => pump_derive_handshake_keys(s, idx),
        HandshakeState::RecvEncryptedExtensions => pump_recv_encrypted(
            s,
            idx,
            HT_ENCRYPTED_EXTENSIONS,
            HandshakeState::RecvCertificate,
        ),
        HandshakeState::RecvCertificate => pump_recv_certificate(s, idx),
        HandshakeState::RecvCertificateVerify => pump_recv_certificate_verify(s, idx),
        HandshakeState::RecvFinished => pump_recv_server_finished(s, idx),
        HandshakeState::SendClientFinished => pump_send_client_finished(s, idx),
        HandshakeState::ClientDeriveAppKeys => pump_derive_app_keys(s, idx),

        HandshakeState::Complete => {
            s.sessions[idx].state = SessionState::Ready;
            s.sess_ready_total = s.sess_ready_total.wrapping_add(1);
            true
        }
        _ => false,
    };
    // Centralised error promotion: any pump step that flipped the
    // driver into Error transitions the outer session state too.
    if s.sessions[idx].driver.is_handshake_error() {
        s.sessions[idx].state = SessionState::Error;
        s.sessions[idx].err_site = 21;
        s.last_err_site = 21;
    }
    r
}

// ============================================================================
// Server handshake steps
// ============================================================================

#[inline(never)]
unsafe fn pump_recv_client_hello(s: &mut TlsState, idx: usize) -> bool {
    let sys = &*s.syscalls;
    // Captured before the `sess` borrow so the ALPN selection below can consult
    // it without re-borrowing `s`.
    let (accepted, accepted_len) = alpn_list(s);
    let (srtp_mine, srtp_count) = (s.srtp_list, srtp_profiles(s).len());
    let sess = &mut s.sessions[idx];

    let (total, msg_type) = match driver_read_handshake_message(sess) {
        Some(t) => t,
        None => return false,
    };
    // SAFETY: the hello was placed in the driver's scratch by the read
    // above and is read before anything on this path writes the scratch.
    let msg: &[u8] = core::slice::from_raw_parts(sess.driver.scratch.as_ptr(), total);
    if msg_type != HT_CLIENT_HELLO {
        sess.state = SessionState::Error;
        sess.err_site = 22;
        s.last_err_site = 22;
        return true;
    }
    let hs_data = &msg[..total];
    let ch_body = &msg[4..total];
    let dtls = sess.driver.dtls;
    let ch = match parse_client_hello_for(ch_body, dtls) {
        Some(c) => c,
        None => {
            sess.state = SessionState::Error;
            sess.err_site = 23;
            s.last_err_site = 23;
            return true;
        }
    };

    // Validate TLS 1.3 (DTLS 1.3 over datagrams)
    if ch.supported_versions != Some(selected_version(dtls)) {
        dev_log(
            sys,
            2,
            b"[tls] client not TLS 1.3".as_ptr(),
            b"[tls] client not TLS 1.3".len(),
        );
        sess.state = SessionState::Error;
        sess.err_site = 24;
        s.last_err_site = 24;
        return true;
    }

    // Select cipher suite. After a HelloRetryRequest the second hello must
    // select the same one (RFC 8446 §4.1.4): the transcript hash is already
    // running under it.
    let prior = sess.driver.suite;
    sess.driver.suite = match select_cipher_suite(ch.cipher_suites) {
        Some(cs) if sess.driver.hrr_sent && cs != prior => {
            sess.state = SessionState::Error;
            sess.err_site = 58;
            s.last_err_site = 58;
            return true;
        }
        Some(cs) => cs,
        None => {
            dev_log(
                sys,
                2,
                b"[tls] no common cipher suite".as_ptr(),
                b"[tls] no common cipher suite".len(),
            );
            sess.state = SessionState::Error;
            sess.err_site = 25;
            s.last_err_site = 25;
            return true;
        }
    };

    // Save session_id for echo
    if ch.session_id.len() <= 32 {
        core::ptr::copy_nonoverlapping(
            ch.session_id.as_ptr(),
            sess.driver.peer_session_id.as_mut_ptr(),
            ch.session_id.len(),
        );
        sess.driver.peer_session_id_len = ch.session_id.len() as u8;
    }

    // Initialize or update transcript
    if sess.driver.transcript.is_none() {
        sess.driver.transcript = Some(Transcript::new(sess.driver.suite.hash_alg()));
    }

    // ALPN selection (RFC 7301 + RFC 8446 §4.6.1), in the SERVER's
    // preference order: the first protocol of this instance's list
    // (`alpn_list`: the `alpn` parameter, else `http/1.1` under
    // `alpn_h1_only`, else `h2,http/1.1`) that the client offered is
    // recorded, for the EncryptedExtensions builder to echo and for the
    // held completion to report to the clear side. No overlap, or no
    // offer, selects nothing and the handshake proceeds without ALPN.
    sess.driver.alpn_selected_len = 0;
    if let Some(list) = ch.alpn_protos {
        for mine in accepted[..accepted_len].split(|&b| b == b',') {
            let n = mine.len();
            if n == 0 || n > sess.driver.alpn_selected.len() {
                continue;
            }
            if alpn_iter(list).any(|offered| offered == mine) {
                core::ptr::copy_nonoverlapping(
                    mine.as_ptr(),
                    sess.driver.alpn_selected.as_mut_ptr(),
                    n,
                );
                sess.driver.alpn_selected_len = n as u8;
                break;
            }
        }
    }

    // The SRTP profile, as the ALPN name: this instance's order decides.
    // The hello was refused before it opened the session if it offers none
    // of them.
    if srtp_count > 0 {
        match srtp_select(&srtp_mine[..srtp_count], ch.srtp_profiles) {
            Some(p) => sess.agreed = p,
            None => {
                sess.state = SessionState::Error;
                sess.err_site = SITE_NO_SRTP_PROFILE;
                s.last_err_site = SITE_NO_SRTP_PROFILE;
                return true;
            }
        }
    }

    // The record-size agreement the client offers (RFC 8449, RFC 6066
    // §4), answered in EncryptedExtensions.
    sess.peer_record_size_limit = ch.record_size_limit.unwrap_or(0);
    sess.peer_max_fragment_length = ch.max_fragment_length.unwrap_or(0);

    // X25519 first: its ladder is constant time by construction, so the
    // agreement scalar never touches P-256's variable-time arithmetic.
    // A P-256 share is admitted only if it decodes to a canonical,
    // on-curve, non-identity point; X25519 needs no such check, because
    // every 32-byte string is a legal `u` and the contributory-behaviour
    // test happens on the result (RFC 7748 §6.1).
    match (ch.key_share_x25519, ch.key_share) {
        (Some(key_data), _) if X25519_OFFERED && key_data.len() == X25519_SHARE_LEN => {
            core::ptr::copy_nonoverlapping(
                key_data.as_ptr(),
                sess.driver.peer_key_share.as_mut_ptr(),
                X25519_SHARE_LEN,
            );
            sess.driver.peer_key_share_len = X25519_SHARE_LEN as u8;
            sess.driver.group = GROUP_X25519;
        }
        (_, Some((_, key_data))) if public_point_is_valid(key_data) => {
            core::ptr::copy_nonoverlapping(
                key_data.as_ptr(),
                sess.driver.peer_key_share.as_mut_ptr(),
                key_data.len(),
            );
            sess.driver.peer_key_share_len = key_data.len() as u8;
            sess.driver.group = GROUP_SECP256R1;
            // An empty pool leaves the key to `pump_send_server_hello`,
            // which waits for the refill.
            assign_fresh_ecdh_key(
                &mut sess.driver,
                &mut s.eph,
                &mut s.ecdh_pool_hit,
                &mut s.ecdh_fallback_keygen,
            );
        }
        _ => {
            if sess.driver.hrr_sent {
                // Second ClientHello still carries no usable share → fatal
                sess.state = SessionState::Error;
                sess.err_site = 27;
                s.last_err_site = 27;
                return true;
            }
            if let Some(ref mut t) = sess.driver.transcript {
                t.update(hs_data);
            }
            sess.driver.hs_state = HandshakeState::SendHelloRetryRequest;
            return true;
        }
    }

    // Update transcript with ClientHello (for normal flow or 2nd CH after HRR)
    if let Some(ref mut t) = sess.driver.transcript {
        t.update(hs_data);
    }

    // Generate server random (entropy failure is fatal)
    if dev_csprng_fill(sys, sess.driver.server_random.as_mut_ptr(), 32) < 0 {
        sess.state = SessionState::Error;
        sess.err_site = 28;
        s.last_err_site = 28;
        return true;
    }

    sess.driver.hs_state = HandshakeState::SendServerHello;
    true
}

#[inline(never)]
unsafe fn pump_send_server_hello(s: &mut TlsState, idx: usize) -> bool {
    let sys = &*s.syscalls;
    let bits_per_step = ec_bits_per_step(s);
    let sess = &mut s.sessions[idx];
    // The share the hello echoes is generated first, over as many steps
    // as its ladder takes, or taken from the pool once the refill has
    // minted one.
    if sess.driver.group == GROUP_X25519
        && !x25519_keygen_step(sys, &mut sess.driver, bits_per_step)
    {
        return true;
    }
    if sess.driver.group == GROUP_SECP256R1
        && sess.driver.ecdh_key_pending
        && !assign_fresh_ecdh_key(
            &mut sess.driver,
            &mut s.eph,
            &mut s.ecdh_pool_hit,
            &mut s.ecdh_fallback_keygen,
        )
    {
        return true;
    }
    if !pump_send_server_hello_core(&mut sess.driver) {
        return false;
    }
    // Middlebox-compat CCS rides the same TCP segment as ServerHello
    // when no HRR preceded it (RFC 8446 §5); DTLS sends none.
    if !sess.driver.hrr_sent && !sess.driver.dtls {
        sess.pending_ccs = true;
    }
    true
}

#[inline(never)]
unsafe fn pump_send_hello_retry(s: &mut TlsState, idx: usize) -> bool {
    let sess = &mut s.sessions[idx];
    if !pump_send_hello_retry_core(&mut sess.driver) {
        return false;
    }
    sess.pending_ccs = true; // Always CCS after HRR for compat-mode peers.
    true
}

// Its kilobytes of staging stay off the step's frame until it is called.
#[inline(never)]
unsafe fn pump_send_certificate_request(s: &mut TlsState, idx: usize) -> bool {
    let msg_len;
    {
        let sess = &mut s.sessions[idx];
        msg_len = build_certificate_request(&mut sess.driver.scratch);
        if let Some(ref mut t) = sess.driver.transcript {
            t.update(&sess.driver.scratch[..msg_len]);
        }
    }
    send_scratch_handshake(s, idx, msg_len);
    s.sessions[idx].driver.hs_state = HandshakeState::SendCertificate;
    true
}

#[inline(never)]
unsafe fn pump_recv_client_cert(s: &mut TlsState, idx: usize) -> bool {
    if s.sessions[idx].driver.intake_len == 0 {
        let Some((len, msg_type)) = recv_encrypted_handshake(s, idx) else {
            return false;
        };
        // We only reach this state when verify_peer != 0 (mTLS).
        // RFC 8446 §4.4.2.4: the client MUST send a Certificate
        // message. Anything else — including a client sending
        // Finished directly to skip auth — is a protocol error.
        if msg_type != HT_CERTIFICATE {
            s.sessions[idx].state = SessionState::Error;
            s.sessions[idx].err_site = 29;
            s.last_err_site = 29;
            return true;
        }
        // The message stays in the scratch while it is taken in.
        begin_intake(&mut s.sessions[idx].driver, len);
    }
    let len = s.sessions[idx].driver.intake_len as usize;
    // `verify_peer: 2`: a client with no certificate sends an empty
    // Certificate (§4.4.2.4) and, having nothing to prove, no
    // CertificateVerify; it goes straight to its Finished. The
    // session is admitted and its `peer_identity` record says the
    // peer presented no credential, so a consumer authenticates it
    // some other way (a bearer token) or not at all. Under `verify_peer: 1` the empty message is refused below
    // as any certificate that does not verify.
    if s.verify_peer == VERIFY_PEER_OPTIONAL
        && certificate_msg_is_empty(&s.sessions[idx].driver.scratch[4..len])
    {
        if !absorb_intake(s, idx) {
            return true;
        }
        end_intake(&mut s.sessions[idx].driver);
        s.sessions[idx].driver.hs_state = HandshakeState::RecvClientFinished;
        return true;
    }
    match intake_certificate(s, idx) {
        None => true,
        Some(false) => {
            s.sessions[idx].state = SessionState::Error;
            s.sessions[idx].err_site = 30;
            s.last_err_site = 30;
            true
        }
        Some(true) => {
            after_peer_cert(
                &mut s.sessions[idx].driver,
                len,
                HandshakeState::RecvClientCertVerify,
            );
            true
        }
    }
}

#[inline(never)]
unsafe fn pump_recv_client_cert_verify(s: &mut TlsState, idx: usize) -> bool {
    // The same check the client makes of a server, with the roles read
    // from the driver: the core hashes under the announced scheme, verifies
    // ECDSA in place and hands RSA-PSS to the instance job.
    let r = pump_recv_certificate_verify_core(&mut s.sessions[idx].driver);
    if s.sessions[idx].driver.is_handshake_error() {
        s.sessions[idx].state = SessionState::Error;
        s.sessions[idx].err_site = 32;
        s.last_err_site = 32;
    }
    r
}

/// Whether everything session `idx` has queued for its peer has gone under
/// the keys it was queued for, sending it now where it can: what a stream
/// session waits for before it installs the keys of the next level. False
/// leaves the step asked for again by whatever the queue waits on: room on
/// `cipher_out`, which the refused write arms the wake for; the transport's
/// credit or acknowledgement, which is a frame; or the next step's meter
/// (`hs_unmetered`). The handshake deadline bounds all three. A datagram
/// session's flight carries each message's epoch, so it never waits here.
unsafe fn handshake_output_sent(s: &mut TlsState, idx: usize) -> bool {
    if s.sessions[idx].driver.dtls || s.sessions[idx].driver.out_len == 0 {
        return true;
    }
    record_drain_outbound(s, idx);
    s.sessions[idx].driver.out_len == 0 && s.sessions[idx].state != SessionState::Error
}

#[inline(never)]
unsafe fn pump_derive_handshake_keys(s: &mut TlsState, idx: usize) -> bool {
    if !handshake_output_sent(s, idx) {
        // A send that failed the session is a move on: the next step ends it.
        return s.sessions[idx].state == SessionState::Error;
    }
    let bits_per_step = ec_bits_per_step(s);
    let mut meter = s.step_meter;
    let keys =
        pump_derive_handshake_keys_core(&mut s.sessions[idx].driver, bits_per_step, &mut meter);
    s.step_meter = meter;
    let sess = &mut s.sessions[idx];
    if let Some((wk, rk)) = keys {
        sess.write_keys = wk;
        sess.read_keys = rk;
        if sess.driver.dtls {
            dgram_handshake_keys_installed(sess);
        }
        let suite = sess.driver.suite;
        note_aes_gcm_exposure(s, suite);
        if handshake_left_over(&s.sessions[idx]) {
            fail_left_over(s, idx);
        }
    }
    true
}

/// Whether handshake bytes the peer sent under the outgoing keys are still
/// unread as the next ones come in. A message crosses no key change (RFC
/// 8446 §5.1): read now, they would pass for ones sent under the new keys.
fn handshake_left_over(sess: &TlsSession) -> bool {
    sess.driver.in_len != 0 || (sess.driver.dtls && dgram_part_message(sess))
}

fn fail_left_over(s: &mut TlsState, idx: usize) {
    s.sessions[idx].state = SessionState::Error;
    s.sessions[idx].err_site = SITE_LEFT_OVER;
    s.last_err_site = SITE_LEFT_OVER;
}

/// Telemetry metric ids (`[observability].metrics`). 0-4 are emitted on
/// the periodic heartbeat; 5 is emitted at the moment of selection.
const TLM_METRIC_AES_VARIABLE_TIME: u16 = 5;

/// Record that a session settled on an AES-GCM suite in a build whose
/// AES block cipher indexes its table with key-dependent bytes.
///
/// The suite is still offered there (RFC 8446 §9.1 makes
/// `TLS_AES_128_GCM_SHA256` mandatory, and a node that cannot speak it
/// is not a TLS 1.3 implementation), so the exposure is accepted rather
/// than absent — and an accepted exposure has to be visible. The metric
/// value is the selected suite id, so an operator sees which suite was
/// chosen and not merely that one was.
unsafe fn note_aes_gcm_exposure(s: &mut TlsState, suite: CipherSuite) {
    if AES_IS_CONSTANT_TIME || suite == CipherSuite::ChaCha20Poly1305 {
        return;
    }
    s.aes_variable_time_selected = s.aes_variable_time_selected.wrapping_add(1);
    let sys = &*s.syscalls;
    let me = dev_self_index(sys);
    if me >= 0 {
        dev_telemetry_metric(
            sys,
            -1,
            me as u16,
            dev_micros(sys),
            abi::contracts::telemetry::METRIC_UPDOWN,
            TLM_METRIC_AES_VARIABLE_TIME,
            suite.id() as u64,
        );
    }
}

// Its kilobytes of staging stay off the step's frame until it is called.
#[inline(never)]
unsafe fn pump_send_encrypted_extensions(s: &mut TlsState, idx: usize) -> bool {
    let msg_len;
    let offer = s.record_size_limit_offer;
    {
        let sess = &mut s.sessions[idx];
        let alpn_len = sess.driver.alpn_selected_len as usize;
        let alpn = if alpn_len > 0 {
            core::slice::from_raw_parts(sess.driver.alpn_selected.as_ptr(), alpn_len)
        } else {
            &[][..]
        };
        // The record-size agreement (RFC 8449 §4): a client that offered
        // `record_size_limit` is told this side's and its own caps our
        // records; one that offered only `max_fragment_length` has its
        // code echoed when the fragment fits here, and the fragment caps
        // both directions. Neither, and records stay at the protocol's
        // ceiling within this side's command.
        let dtls = sess.driver.dtls;
        // The profile selected from the client's `use_srtp` (RFC 5764 §4.1).
        let srtp_profile = sess.agreed;
        let mut limit_echo = 0u16;
        let mut mfl_echo = 0u8;
        if sess.peer_record_size_limit != 0 && offer != 0 {
            limit_echo = record_size_limit_offer(offer, dtls);
            apply_peer_record_cap(sess, sess.peer_record_size_limit as usize - 1);
        } else if let Some(frag) = max_fragment_length_bytes(sess.peer_max_fragment_length) {
            if frag + RECORD_HEADER_LEN + AEAD_EXPANSION <= RECV_BUF_SIZE {
                mfl_echo = sess.peer_max_fragment_length;
                apply_peer_record_cap(sess, frag);
            }
        }
        msg_len = build_encrypted_extensions_limits(
            &mut sess.driver.scratch,
            alpn,
            &[],
            limit_echo,
            mfl_echo,
            srtp_profile,
        );
        if let Some(ref mut t) = sess.driver.transcript {
            t.update(&sess.driver.scratch[..msg_len]);
        }
    }
    send_scratch_handshake(s, idx, msg_len);
    // If mTLS (verify_peer), send CertificateRequest before Certificate
    if s.verify_peer != 0 {
        s.sessions[idx].driver.hs_state = HandshakeState::SendCertificateRequest;
    } else {
        s.sessions[idx].driver.hs_state = HandshakeState::SendCertificate;
    }
    true
}

#[inline(never)]
unsafe fn pump_send_certificate(s: &mut TlsState, idx: usize) -> bool {
    if !identity_presentable(s) {
        identity_refuse_early(s);
        s.sessions[idx].driver.hs_state = HandshakeState::Error;
        return false;
    }
    let cert_len = if s.cert_len <= MAX_CERT_CHAIN_BYTES {
        s.cert_len
    } else {
        0
    };
    // A client asked for a certificate it does not have answers with an
    // empty Certificate and no CertificateVerify (RFC 8446 §4.4.2.4): the
    // server decides whether that is enough (`verify_peer: 2`) or not.
    if !s.sessions[idx].driver.is_server && s.cert_len == 0 && !s.label_id.configured() {
        return pump_send_empty_certificate(&mut s.sessions[idx].driver);
    }
    // The message is built once into the scratch, which holds it while the
    // transcript absorbs it a unit at a time (`absorb_intake`).
    if s.sessions[idx].driver.intake_len == 0 {
        let cert = core::slice::from_raw_parts(s.cert.as_ptr(), cert_len);
        let d = &mut s.sessions[idx].driver;
        let msg_len = build_certificate(cert, &mut d.scratch);
        if msg_len == 0 {
            // The chain does not fit a handshake message; there is no
            // shorter one to send in its place.
            d.hs_state = HandshakeState::Error;
            return false;
        }
        d.intake_len = msg_len as u16;
        d.intake_absorbed = 0;
    }
    if !absorb_intake(s, idx) {
        return true;
    }
    let d = &mut s.sessions[idx].driver;
    if !d.write_scratch_message(d.intake_len as usize) {
        return false;
    }
    end_intake(d);
    d.hs_state = HandshakeState::SendCertificateVerify;
    true
}

/// The client's empty Certificate: an empty request context (the handshake's
/// CertificateRequest carries none) and an empty list; then the client's
/// Finished.
#[inline(never)]
unsafe fn pump_send_empty_certificate(driver: &mut HandshakeDriver) -> bool {
    let msg = [HT_CERTIFICATE, 0, 0, 4, 0, 0, 0, 0];
    if let Some(ref mut t) = driver.transcript {
        t.update(&msg);
    }
    if !driver.write_handshake_message(&msg) {
        return false;
    }
    driver.hs_state = HandshakeState::SendClientFinished;
    true
}

#[inline(never)]
unsafe fn pump_send_certificate_verify(s: &mut TlsState, idx: usize) -> bool {
    if identity_is_p384(s) {
        return pump_send_certificate_verify_p384(s, idx);
    }
    pump_send_certificate_verify_vault(s, idx)
}

/// What one `SIGN` call on the vault-held identity answered.
enum VaultSign {
    /// The signature, this many bytes at the head of the buffer.
    Done(usize),
    /// The vault's job is under way, or another signature holds the key:
    /// make the identical call again next step.
    Pending,
    Refused,
}

/// Sign `digest` with the vault-held identity key (`DIGEST`), in place in
/// `sig`, which holds the longest signature the identity's suite makes.
/// Resumable: the caller repeats the identical call while it answers
/// `Pending`.
unsafe fn vault_sign_digest(s: &TlsState, digest: &[u8; 32], sig: &mut [u8]) -> VaultSign {
    let sys = &*s.syscalls;
    if s.key_vault_handle < 0 || sig.len() < 32 {
        return VaultSign::Refused;
    }
    sig[..32].copy_from_slice(digest);
    let mut arg = kv::sign::encode(kv::sign_mode::DIGEST, 32);
    let rc = (sys.provider_call)(
        s.key_vault_handle,
        kv::SIGN,
        arg.as_mut_ptr(),
        arg.len(),
        sig.as_mut_ptr(),
        sig.len(),
    );
    if rc == abi::answer::RETRY || rc == abi::answer::BUSY {
        VaultSign::Pending
    } else if rc > 0 && rc as usize <= sig.len() {
        VaultSign::Done(rc as usize)
    } else {
        VaultSign::Refused
    }
}

/// Which handshake a session's driver is in: the leading halves of its two
/// randoms.
fn cv_handshake_of(d: &HandshakeDriver) -> [u8; 32] {
    let mut k = [0u8; 32];
    k[..16].copy_from_slice(&d.client_random[..16]);
    k[16..].copy_from_slice(&d.server_random[..16]);
    k
}

/// Whether `cv_signer` names a session still sending the CertificateVerify
/// of the handshake the slot was taken for: a session that ended
/// mid-signature, or began another handshake, holds the slot no longer.
fn cv_signer_live(s: &TlsState) -> bool {
    let Ok(i) = usize::try_from(s.cv_signer) else {
        return false;
    };
    i < s.sessions.len()
        && s.sessions[i].state == SessionState::Handshaking
        && s.sessions[i].driver.hs_state == HandshakeState::SendCertificateVerify
        && cv_handshake_of(&s.sessions[i].driver) == s.cv_handshake
}

/// Emit CertificateVerify under an identity the vault holds: ECDSA P-256 or
/// RSASSA-PSS-SHA256 over the verify content's digest, signed by the
/// vault's resumable job. The digest is built from the transcript once, in
/// its own step (`cv_digest`); each later step makes the identical vault
/// call, so the vault continues the job it started, and a pending answer
/// means come back next step. One session signs at a time; another waits.
#[inline(never)]
unsafe fn pump_send_certificate_verify_vault(s: &mut TlsState, idx: usize) -> bool {
    if s.cv_signer != idx as i16 || !cv_signer_live(s) {
        if cv_signer_live(s) {
            return true;
        }
        if s.cv_signer >= 0 && s.cv_asked {
            // A session that ended mid-signature: finish its job, the
            // signature thrown away, so the key is free.
            if !claim_step_share(s) {
                return true;
            }
            let digest = s.cv_digest;
            let mut sig = [0u8; RSA_BYTES_MAX];
            if matches!(vault_sign_digest(s, &digest, &mut sig), VaultSign::Pending) {
                return true;
            }
            zeroize(&mut sig);
            s.cv_signer = -1;
            s.cv_asked = false;
            return true;
        }
        if !build_cv_digest(s, idx) {
            return true;
        }
        s.cv_signer = idx as i16;
        s.cv_handshake = cv_handshake_of(&s.sessions[idx].driver);
        s.sign_steps = s.sign_steps.wrapping_add(1);
        return true;
    }
    if !claim_step_share(s) {
        return true;
    }
    let vc_hash = s.cv_digest;
    let mut sig = [0u8; RSA_BYTES_MAX];
    let answer = vault_sign_digest(s, &vc_hash, &mut sig);
    s.cv_asked = matches!(answer, VaultSign::Pending);
    if !s.cv_asked {
        s.cv_signer = -1;
    }
    let n = match answer {
        VaultSign::Done(n) => n,
        VaultSign::Pending => {
            s.sign_steps = s.sign_steps.wrapping_add(1);
            return true;
        }
        VaultSign::Refused => {
            s.sign_steps = 0;
            s.sessions[idx].driver.hs_state = HandshakeState::Error;
            return true;
        }
    };
    log_sign_steps(s);
    if s.identity_rsa_suite != 0 {
        return finalise_certificate_verify_with(s, idx, SIG_RSA_PSS_RSAE_SHA256, &sig[..n]);
    }
    if n != 64 {
        s.sessions[idx].driver.hs_state = HandshakeState::Error;
        return true;
    }
    let mut raw = [0u8; 64];
    raw.copy_from_slice(&sig[..64]);
    finalise_certificate_verify(s, idx, &raw)
}

/// The digest session `idx`'s CertificateVerify signs, into `cv_digest`:
/// the verify content (RFC 8446 §4.4.3) over the transcript's hash. False
/// when the session has no transcript; it is then in error.
#[inline(never)]
unsafe fn build_cv_digest(s: &mut TlsState, idx: usize) -> bool {
    let sess = &mut s.sessions[idx];
    let hl = sess.driver.suite.hash_len();
    let transcript_hash = match &sess.driver.transcript {
        Some(t) => t.current_hash(),
        None => {
            sess.state = SessionState::Error;
            sess.err_site = 33;
            s.last_err_site = 33;
            return false;
        }
    };
    // Client and server sign under distinct context strings (RFC 8446
    // §4.4.3).
    let context: &[u8; 33] = if sess.driver.is_server {
        b"TLS 1.3, server CertificateVerify"
    } else {
        b"TLS 1.3, client CertificateVerify"
    };
    let mut verify_content = [0u8; 200];
    let vc_len = build_verify_content(context, &transcript_hash[..hl], hl, &mut verify_content);
    s.cv_digest = sha256(&verify_content[..vc_len]);
    true
}

/// Whether the identity key is a P-256 scalar (raw or DER).
///
/// Three identity kinds sign a CertificateVerify: a P-384 key in the
/// module under `SIG_ECDSA_SECP384R1_SHA384`, and an RSA or P-256 key
/// deposited in the vault at construction (this predicate deciding the
/// latter), which signs it. A key of any other shape signs nothing.
unsafe fn identity_is_p256(s: &TlsState) -> bool {
    let mut scalar = [0u8; 48];
    let n = identity_ec_scalar(&s.key[..s.key_len], &mut scalar);
    zeroize(&mut scalar);
    n == 32
}

unsafe fn identity_is_p384(s: &TlsState) -> bool {
    let mut scalar = [0u8; 48];
    let n = identity_ec_scalar(&s.key[..s.key_len], &mut scalar);
    zeroize(&mut scalar);
    n == 48
}

/// Emit CertificateVerify under a P-384 identity: `ecdsa_secp384r1_sha384`
/// over the verify content, signed in the module by the driver's metered
/// signature (`Ecdsa384SignJob`), its units run while the step's meter
/// holds them as every other metered computation's are. The digest is
/// taken when the signature begins.
#[inline(never)]
unsafe fn pump_send_certificate_verify_p384(s: &mut TlsState, idx: usize) -> bool {
    if !s.sessions[idx].driver.ecdsa_sign_job384.is_active() {
        let sess = &mut s.sessions[idx];
        let hl = sess.driver.suite.hash_len();
        let transcript_hash = match &sess.driver.transcript {
            Some(t) => t.current_hash(),
            None => {
                sess.state = SessionState::Error;
                sess.err_site = 33;
                s.last_err_site = 33;
                return true;
            }
        };
        let context: &[u8; 33] = if sess.driver.is_server {
            b"TLS 1.3, server CertificateVerify"
        } else {
            b"TLS 1.3, client CertificateVerify"
        };
        let mut verify_content = [0u8; 200];
        let vc_len = build_verify_content(context, &transcript_hash[..hl], hl, &mut verify_content);
        let vc_hash = sha384(&verify_content[..vc_len]);
        let mut scalar = [0u8; 48];
        let n = identity_ec_scalar(&s.key[..s.key_len], &mut scalar);
        let started = n == 48
            && s.sessions[idx]
                .driver
                .ecdsa_sign_job384
                .begin(&scalar, &vc_hash);
        zeroize(&mut scalar);
        if !started {
            s.sessions[idx].driver.hs_state = HandshakeState::Error;
        }
        return true;
    }
    let mut meter = s.step_meter;
    let step = s.sessions[idx].driver.ecdsa_sign_job384.advance(&mut meter);
    s.step_meter = meter;
    let raw_sig = match step {
        Sign384Step::Pending => return true,
        Sign384Step::Done(sig) => sig,
    };
    let (der_sig, der_len) = encode_der_signature384(&raw_sig);
    finalise_certificate_verify_with(s, idx, SIG_ECDSA_SECP384R1_SHA384, &der_sig[..der_len])
}

/// A handshake that has made no progress for two thousand steps, under
/// `diag_phase_timing`: `[tls] hs stall st=<state> in=<in_len>
/// rv=<recv_len> held=<held_len> job=<active> owner=<rsa_owner>`, the
/// numbers an operator needs to tell a peer that stopped talking from a
/// message the driver holds and cannot consume.
unsafe fn hs_stall_note(s: &mut TlsState, idx: usize) {
    let n = s.sessions[idx].hs_idle_steps.saturating_add(1);
    s.sessions[idx].hs_idle_steps = n;
    if s.diag_phase_timing == 0 || n < 2000 {
        return;
    }
    s.sessions[idx].hs_idle_steps = 0;
    let sess = &s.sessions[idx];
    let fields: [(&[u8], u32); 6] = [
        (b"[tls] hs stall st=", sess.driver.hs_state as u8 as u32),
        (b" in=", sess.driver.in_len as u32),
        (b" rv=", sess.recv_len as u32),
        (b" held=", sess.driver.held_len as u32),
        (b" job=", sess.driver.rsa_job_active as u32),
        (b" owner=", s.rsa_owner as u32),
    ];
    let mut buf = [0u8; 96];
    let mut pos = 0usize;
    for (label, v) in fields {
        pos = put_text(&mut buf, pos, label);
        pos += fmt_u32_dec(v, buf.as_mut_ptr().add(pos));
    }
    let sys = &*s.syscalls;
    dev_log(sys, 2, buf.as_ptr(), pos);
}

/// `[tls] hs decrypt FAIL st=<hs_state> len=<record> seq=<read seq>
/// in=<handshake bytes buffered> rv=<bytes in recv_buf>`: the record the
/// handshake path could not authenticate (error site 16), with what the
/// session held when it arrived. Written field by field: no table of
/// labels (a slice-literal array is not relocated in a PIC module).
unsafe fn log_decrypt_fail(sys: &SyscallTable, st: u32, len: u32, seq: u32, inl: u32, rv: u32) {
    let mut buf = [0u8; 112];
    let mut pos = put_text(&mut buf, 0, b"[tls] hs decrypt FAIL st=");
    pos += fmt_u32_dec(st, buf.as_mut_ptr().add(pos));
    pos = put_text(&mut buf, pos, b" len=");
    pos += fmt_u32_dec(len, buf.as_mut_ptr().add(pos));
    pos = put_text(&mut buf, pos, b" seq=");
    pos += fmt_u32_dec(seq, buf.as_mut_ptr().add(pos));
    pos = put_text(&mut buf, pos, b" in=");
    pos += fmt_u32_dec(inl, buf.as_mut_ptr().add(pos));
    pos = put_text(&mut buf, pos, b" rv=");
    pos += fmt_u32_dec(rv, buf.as_mut_ptr().add(pos));
    dev_log(sys, 2, buf.as_ptr(), pos);
}

/// `[tls] sign steps=<n>`: the vault calls one CertificateVerify took.
unsafe fn log_sign_steps(s: &mut TlsState) {
    let sys = &*s.syscalls;
    let mut buf = [0u8; 40];
    let head = b"[tls] sign steps=";
    buf[..head.len()].copy_from_slice(head);
    let n = head.len() + fmt_u32_dec(s.sign_steps as u32, buf.as_mut_ptr().add(head.len()));
    s.sign_steps = 0;
    dev_log(sys, 3, buf.as_ptr(), n);
}

/// Build the P-256 CertificateVerify message from the vault's raw `r‖s`,
/// update the transcript and send. Returns true to signal handshake
/// progress (transitions state to `SendFinished`).
#[inline]
unsafe fn finalise_certificate_verify(s: &mut TlsState, idx: usize, raw_sig: &[u8; 64]) -> bool {
    let (der_sig, der_len) = encode_der_signature(raw_sig);
    finalise_certificate_verify_with(s, idx, SIG_ECDSA_SECP256R1_SHA256, &der_sig[..der_len])
}

/// The CertificateVerify message for `signature` as it goes on the wire
/// under `scheme`, appended to the transcript and sent.
// Its kilobytes of staging stay off the step's frame until it is called.
#[inline(never)]
unsafe fn finalise_certificate_verify_with(
    s: &mut TlsState,
    idx: usize,
    scheme: u16,
    signature: &[u8],
) -> bool {
    let sess = &mut s.sessions[idx];
    let msg_len =
        build_certificate_verify(scheme, signature, signature.len(), &mut sess.driver.scratch);

    if let Some(ref mut t) = sess.driver.transcript {
        t.update(&sess.driver.scratch[..msg_len]);
    }

    send_scratch_handshake(s, idx, msg_len);

    // Server: CertVerify → its own Finished. Client (mTLS auth): CertVerify →
    // our Finished (SendClientFinished → ClientDeriveAppKeys → Complete).
    s.sessions[idx].driver.hs_state = if s.sessions[idx].driver.is_server {
        HandshakeState::SendFinished
    } else {
        HandshakeState::SendClientFinished
    };
    true
}

#[inline(never)]
unsafe fn pump_send_finished(s: &mut TlsState, idx: usize) -> bool {
    let before = s.sessions[idx].driver.hs_state;
    let is_server = s.sessions[idx].driver.is_server;
    if !finished_step(s, idx, is_server, |d| pump_send_finished_core(d)) {
        return false;
    }
    if s.sessions[idx].driver.hs_state == before {
        return true;
    }
    let sess = &mut s.sessions[idx];
    // mTLS: server expects client Cert + CertVerify before Finished.
    if sess.driver.is_server && s.verify_peer != 0 {
        sess.driver.hs_state = HandshakeState::RecvClientCert;
    }
    true
}

#[inline(never)]
unsafe fn pump_recv_client_finished(s: &mut TlsState, idx: usize) -> bool {
    finished_step(s, idx, false, |d| pump_recv_client_finished_core(d))
}

/// Tell the consumer the peer's direction has ended (half-close): once,
/// after the accept and every delivery owed before it, and not while a
/// record of this session is still going up.
unsafe fn tell_peer_closed(s: &mut TlsState, idx: usize) {
    let sess = &s.sessions[idx];
    if sess.held_msg_type != 0
        || sess.peer_pending
        || sess.cont.resumed_owed
        || sess.cont.rx_held()
        || (s.clear_pending_len > 0 && s.clear_pending_idx as usize == idx)
        || redelivery_pending(s, idx)
    {
        return;
    }
    let conn_id = sess.conn_id;
    if tls_send_closed(s, conn_id, CLOSED_PEER_FIN) {
        let sess = &mut s.sessions[idx];
        sess.peer_closed = (sess.peer_closed & !PEER_CLOSED_OWED) | PEER_CLOSED_TOLD;
    }
}

/// `MSG_CLOSED` `[conn_id][kind]` to the clear side: `CLOSED_PEER_FIN` when
/// the peer's direction ended and the session is still ours to write on,
/// `CLOSED_GONE` when the session ended, `CLOSED_TRUNCATED` when it ended
/// with no close_notify from a peer whose transport had closed. As
/// `clear_ctl`.
unsafe fn tls_send_closed(s: &mut TlsState, conn_id: u16, kind: u8) -> bool {
    let c = conn_id.to_le_bytes();
    clear_ctl(s, NET_MSG_CLOSED, &[c[0], c[1], kind])
}

/// Write one control frame to the clear side, or keep it until `clear_out`
/// has room (`clear_owed`). False, with nothing written or kept, only while
/// an earlier one is still kept: no frame that is answered is read off either
/// lane then, so a frame's own answer is never refused; a session ending in
/// the step's own time waits its turn.
unsafe fn clear_ctl(s: &mut TlsState, msg_type: u8, payload: &[u8]) -> bool {
    if s.clear_out < 0 {
        return true;
    }
    if s.clear_owed_len > 0 {
        return false;
    }
    let n = NET_FRAME_HDR + payload.len();
    if n > CLEAR_OWED_MAX {
        return false;
    }
    s.clear_owed[0] = msg_type;
    s.clear_owed[1] = payload.len() as u8;
    s.clear_owed[2] = 0;
    s.clear_owed[NET_FRAME_HDR..n].copy_from_slice(payload);
    s.clear_owed_len = n as u8;
    let _ = flush_clear_owed(s);
    true
}

/// Write the kept control frame. True when it went.
unsafe fn flush_clear_owed(s: &mut TlsState) -> bool {
    let n = s.clear_owed_len as usize;
    if ((*s.syscalls).channel_write)(s.clear_out, s.clear_owed.as_ptr(), n) != n as i32 {
        return false;
    }
    s.clear_owed_len = 0;
    true
}

/// Tell the clear side that session `idx` has ended without its consumer
/// closing it.
///
/// A client dial whose handshake never completed still holds its
/// `MSG_CONNECTED`: the requester has not been told the connection id and
/// is waiting on the completion of its `CMD_CONNECT_TO`, which only a
/// `MSG_CONNECTED` or a `MSG_ERROR` on that dial ends. A `MSG_CLOSED` under
/// an id it never learned names nothing it holds, so it would sit until its
/// own connect timeout. It is answered instead as the connect failure it is,
/// `REFUSED` on its dial, the shape every other refused dial here takes, or
/// over datagrams, where this module is the transport too, `TIMED_OUT` for a
/// peer that never answered and `BUSY` for one that is dialling this
/// instance itself. A connect no dial of the consumer's waits on
/// (`TlsSession::downstream`) is an error on its connection id.
/// Every other session — established, or an accept its consumer has not
/// seen — is told `MSG_CLOSED`: `CLOSED_GONE`, or `CLOSED_TRUNCATED` where
/// the peer's FIN came with no close_notify and has not been told.
///
/// False when the frame could be neither written nor kept (`clear_ctl`): the
/// caller keeps the session, whose tag it is, and tells it again. The accept
/// its consumer has not seen is never kept waiting: nothing waits on it.
unsafe fn tell_session_ended(s: &mut TlsState, idx: usize) -> bool {
    let cid = s.sessions[idx].conn_id;
    if s.sessions[idx].held_msg_type == NET_MSG_CONNECTED {
        let dial = s.sessions[idx].downstream;
        let of = if dial.is_some() {
            net_proto::ErrorOf::Dial(dial)
        } else {
            net_proto::ErrorOf::Conn(cid)
        };
        let why = match s.sessions[idx].err_site {
            SITE_HANDSHAKE_DEADLINE | SITE_FLIGHT_GIVEN_UP if s.sessions[idx].driver.dtls => {
                abi::answer::TIMED_OUT
            }
            SITE_DIALLED_BACK => abi::answer::BUSY,
            _ => abi::answer::REFUSED,
        };
        let err = net_proto::error(of, why as i8);
        return clear_ctl(s, NET_MSG_ERROR, &err);
    }
    let cut = s.half_close == 0
        && s.sessions[idx].peer_closed & (PEER_CLOSE_NOTIFY | PEER_FIN) == PEER_FIN;
    let kind = if cut { CLOSED_TRUNCATED } else { CLOSED_GONE };
    tls_send_closed(s, cid, kind) || s.sessions[idx].held_msg_type == NET_MSG_ACCEPTED
}

/// Whether session `idx` is an established stream whose peer has finished
/// sending, on an instance that ends it for its consumer.
fn peer_finished(s: &TlsState, idx: usize) -> bool {
    let sess = &s.sessions[idx];
    s.half_close == 0
        && !sess.driver.dtls
        && sess.state == SessionState::Ready
        && sess.peer_closed & (PEER_CLOSE_NOTIFY | PEER_FIN) != 0
}

/// End session `idx` when its peer has finished sending and nothing has
/// been written to it for the contract's grace interval
/// (`CLOSED_ID_GRACE_MS`): the consumer has answered, or the peer takes no
/// more. The consumer is told, and its close is the transport's. No
/// close_notify goes: it says the answer was whole, which only a consumer
/// that closes knows.
unsafe fn answered_out(s: &mut TlsState, idx: usize) {
    if !peer_finished(s, idx) {
        return;
    }
    let now = dev_millis(&*s.syscalls);
    let due = s.sessions[idx].close_due_ms;
    if due == 0 {
        s.sessions[idx].close_due_ms = now.saturating_add(ANSWER_GRACE_MS);
    } else if now >= due {
        close_session(s, idx);
    }
}

/// Whether session `idx` holds bytes its peer has not had: staged, sealed
/// and waiting for room, at the head of the lane, or not yet acknowledged
/// where this side keeps the copy.
fn outbound_held(s: &TlsState, idx: usize) -> bool {
    let sess = &s.sessions[idx];
    sess.tx_open > 0
        || sess.tx_stall_len > 0
        || (s.clear_left > 0 && s.clear_left_conn == sess.conn_id)
        || (retains(sess) && sess.retx_len > 0)
}

/// Free the seat of a `Closed` session whose consumer has been told.
unsafe fn reap_closed(s: &mut TlsState, idx: usize) {
    s.free_closed = s.free_closed.wrapping_add(1);
    continuity_session_ending(s, idx, abi::contracts::net::session_ctrl::END_TRANSPORT);
    s.sessions[idx].reset();
}

/// A seat for a new connection. With every seat taken, a session whose peer
/// has finished sending gives up its own: a peer that leaves without a
/// close_notify would otherwise keep new ones out for the grace interval.
/// The one written to longest ago goes first, and none that still holds
/// bytes either end has not had. `None`: every seat is in use.
unsafe fn seat_for_conn(s: &mut TlsState, conn_id: u16) -> Option<usize> {
    let free = alloc_session_for_conn(s, conn_id);
    if free.is_some() {
        return free;
    }
    let mut oldest = None;
    let mut oldest_due = u64::MAX;
    let mut i = 0;
    while i < s.sessions.len() {
        if peer_finished(s, i) && !inbound_held(s, i) && !outbound_held(s, i) {
            // Unset until the session's first step after the FIN.
            let due = match s.sessions[i].close_due_ms {
                0 => u64::MAX,
                due => due,
            };
            if oldest.is_none() || due < oldest_due {
                oldest = Some(i);
                oldest_due = due;
            }
        }
        i += 1;
    }
    let idx = oldest?;
    close_session(s, idx);
    if s.sessions[idx].peer_closed & PEER_CLOSED_OWED != 0 {
        return None;
    }
    reap_closed(s, idx);
    alloc_session_for_conn(s, conn_id)
}

/// Session `idx` is over and its seat is freed by the next step: tell its
/// consumer now, or leave it owed until then.
unsafe fn close_session(s: &mut TlsState, idx: usize) {
    s.sessions[idx].state = SessionState::Closed;
    if tell_session_ended(s, idx) {
        s.sessions[idx].peer_closed &= !PEER_CLOSED_OWED;
    } else {
        s.sessions[idx].peer_closed |= PEER_CLOSED_OWED;
    }
}

/// Forward a session's held `MSG_ACCEPTED` / `MSG_CONNECTED` to clear_out,
/// clearing the latch ONLY if the write lands. A dropped completion stays
/// latched and is retried per-step (the Ready-session loop) so the clear-side
/// consumer is never stranded waiting for the accept.
unsafe fn forward_held_completion(s: &mut TlsState, idx: usize) {
    if s.clear_owed_len > 0 {
        // The kept control frame goes first (`clear_owed`).
        return;
    }
    let conn_id = s.sessions[idx].conn_id;
    let held = s.sessions[idx].held_msg_type;
    if held != 0 {
        let opening = {
            let sess = &s.sessions[idx];
            // The protocol the handshake negotiated (ALPN); empty for none.
            let alpn_len = (sess.driver.alpn_selected_len as usize).min(ALPN_NAME_MAX);
            (
                sess.clear_flags,
                sess.generation,
                sess.driver.alpn_selected,
                alpn_len,
            )
        };
        let (flags_granted, generation, alpn_buf, alpn_len) = opening;
        let opening = net_proto::Opening {
            flags_granted,
            generation,
            alpn: &alpn_buf[..alpn_len],
        };
        let mut rec = [0u8; net_proto::CONNECTED_FIXED + ALPN_NAME_MAX];
        let n = if held == NET_MSG_CONNECTED {
            net_proto::put_connected(
                &mut rec,
                &net_proto::Connected {
                    conn_id,
                    dial: s.sessions[idx].downstream,
                    opening,
                },
            )
        } else {
            // The listener port the connection was accepted on, so a
            // fanned clear-side consumer demuxes by port as TLS itself
            // does.
            net_proto::put_accepted(
                &mut rec,
                &net_proto::Accepted {
                    conn_id,
                    local_port: s.accept_port,
                    opening,
                },
            )
        };
        let ok = match n {
            Some(n) => tls_write_raw_frame(&*s.syscalls, s.clear_out, held, rec.as_ptr(), n as u16),
            None => true,
        };
        if !ok {
            s.frame_write_dropped = s.frame_write_dropped.wrapping_add(1);
        }
        if ok {
            s.sessions[idx].held_msg_type = 0;
        } else {
            // Accept didn't land — leave both the accept and any pending
            // trace context queued; do NOT emit the trace before the accept.
            return;
        }
    }
    // The completion is out: the peer report next, before any of the
    // session's data (the Ready loop holds data while it is pending).
    // Retried until the write lands.
    if s.sessions[idx].peer_pending {
        let tail = s.sessions[idx].peer;
        if tls_write_or_count(
            s,
            s.clear_out,
            NET_MSG_PEER,
            conn_id,
            tail.as_ptr(),
            PEER_TAIL as u16,
        ) {
            s.sessions[idx].peer_pending = false;
        } else {
            return;
        }
    }
    // What the handshake agreed for the traffic beside the session.
    if s.sessions[idx].agreed_owed {
        let rec = ss::agreed(conn_id, s.sessions[idx].agreed);
        if tls_write_raw_frame(
            &*s.syscalls,
            s.clear_out,
            ss::MSG_SESSION_AGREED,
            rec.as_ptr(),
            rec.len() as u16,
        ) {
            s.sessions[idx].agreed_owed = false;
        } else {
            s.frame_write_dropped = s.frame_write_dropped.wrapping_add(1);
            return;
        }
    }
    // A stream resumed here: where its predecessor's consumer stood, after
    // the peer report and before any data. Retried until the write lands.
    // Only a consumer granted the cursors is told; one that was not keeps
    // no position for a resumption to restore.
    if s.sessions[idx].cont.resumed_owed && s.sessions[idx].clear_flags & flag::CURSORS == 0 {
        s.sessions[idx].cont.resumed_owed = false;
    }
    if s.sessions[idx].cont.resumed_owed && s.sessions[idx].held_msg_type == 0 {
        let rec = {
            let c = &s.sessions[idx].cont;
            stream_cursor::resumed(conn_id, c.resumed_cursor, c.resumed_in, c.resumed_out)
        };
        if tls_write_raw_frame(
            &*s.syscalls,
            s.clear_out,
            NET_MSG_RESUMED,
            rec.as_ptr(),
            rec.len() as u16,
        ) {
            s.sessions[idx].cont.resumed_owed = false;
        } else {
            return;
        }
    }
    // The accept is on the wire (now or on a prior step). Emit the queued
    // parent trace context AFTER it, so HTTP's slot exists and parents
    // under this session's span. Retried until the write lands.
    if s.sessions[idx].trace_ctx_pending {
        let trace = s.sessions[idx].trace_ctx_trace;
        // TLS's own span when it traces its handshakes; else the context
        // passes on as it came.
        let own = if s.sessions[idx].span_id != [0u8; 8] {
            s.sessions[idx].span_id
        } else {
            s.sessions[idx].trace_ctx_parent
        };
        let flags = s.sessions[idx].trace_ctx_flags;
        let sys = &*s.syscalls;
        let mut scratch = [0u8; NET_FRAME_HDR + stream_trace::CTX_LEN];
        let ctx = stream_trace::ctx(conn_id, &trace, &own, flags);
        let wrote =
            dev_net_send_trace_ctx(sys, s.clear_out, &ctx, scratch.as_mut_ptr(), scratch.len());
        if !wrote {
            return;
        }
        s.sessions[idx].trace_ctx_pending = false;
    }
    // A stream granted CREDIT: how far its consumer may send, before any
    // data.
    report_credit(s, idx);
}

#[inline(never)]
unsafe fn pump_derive_app_keys(s: &mut TlsState, idx: usize) -> bool {
    if !handshake_output_sent(s, idx) {
        // As for the handshake keys.
        return s.sessions[idx].state == SessionState::Error;
    }
    let sys = &*s.syscalls;
    let mut meter = s.step_meter;
    let keys = pump_derive_app_keys_core(&mut s.sessions[idx].driver, &mut meter);
    s.step_meter = meter;
    let keys = match keys {
        AppKeys::Pending => return true,
        AppKeys::Done(wk, rk) => Some((wk, rk)),
        AppKeys::Missing => None,
    };
    if handshake_left_over(&s.sessions[idx]) {
        fail_left_over(s, idx);
        return true;
    }
    if s.sessions[idx].driver.dtls && keys.is_some() {
        s.sessions[idx].agreed_owed = s.sessions[idx].agreed != NO_SRTP_PROFILE;
        confirm_session_ready(s, idx);
        export_session_ready(s, idx);
    }
    let sess = &mut s.sessions[idx];
    if let Some((wk, rk)) = keys {
        let hs_write = sess.write_keys.clone();
        let hs_read = sess.read_keys.clone();
        sess.write_keys = wk;
        sess.read_keys = rk;
        if sess.driver.dtls {
            dgram_app_keys_installed(sess, hs_read, hs_write);
            if sess.driver.is_server {
                // The client's final flight is acknowledged explicitly
                // (RFC 9147 §7): nothing of ours follows it.
                sess.dgram.ack_due = true;
            } else {
                s.dgram_redial_ms = DTLS_REDIAL_INITIAL_MS;
            }
        }
    }
    // Drop handshake secrets + ECDH private: one secret-scrubbing rule,
    // applied identically across transports.
    zeroize_post_app_keys(&mut sess.driver);
    sess.state = SessionState::Ready;
    dev_log(
        sys,
        3,
        b"[tls] handshake complete".as_ptr(),
        b"[tls] handshake complete".len(),
    );
    emit_peer_identity(s, idx);
    // A peer report that arrived during the handshake goes out right after
    // the held completion, before any data.
    if s.sessions[idx].peer_have {
        s.sessions[idx].peer_pending = true;
    }
    if s.sessions[idx].held_msg_type != 0 {
        // Observability: queue IP's trace context to forward downstream,
        // to be emitted by forward_held_completion ONLY after the held
        // accept write lands (so HTTP's slot exists, parented under this
        // session's span). Latching it — rather than emitting inline here —
        // means a back-pressured clear_out that defers the accept to a
        // later Ready-loop step still carries the parent trace with it,
        // instead of dropping it. Only when IP propagated a trace.
        if s.sessions[idx].clear_flags & flag::TRACE != 0
            && s.sessions[idx].trace_ctx_trace != [0u8; 16]
        {
            s.sessions[idx].trace_ctx_pending = true;
        }
        // Forward the held NET_MSG_ACCEPTED / NET_MSG_CONNECTED (+ the
        // queued trace) now that the handshake is complete. The latch is
        // cleared only as each write lands; a dropped completion is retried
        // per-step (see the Ready-session loop) so the clear-side consumer
        // is never stranded waiting for the accept or its trace context.
        forward_held_completion(s, idx);
    }
    true
}

/// Fluxor-owned wire constants for `MSG_PEER_IDENTITY`.
///
/// The envelope is a fluxor-graph primitive — `foundation/tls` emits it and
/// any consumer module (peer_router, RBAC, ingress, audit) reads it — so the
/// format is documented here rather than in a downstream repo.
///
/// ## What it carries, and why it is not a boolean
///
/// A boolean would tell an authorization consumer that *something* was
/// checked without saying what: two deployments with different profiles
/// both produce `verified=1`, and the consumer cannot tell them apart.
/// Naming the peer's key hash "SVID" would mislead in the other direction —
/// identity documentation uses that word for a SPIFFE credential or its
/// URI, not for a 32-byte hash of a subject key.
///
/// So the record carries facts:
///
/// ```text
/// [session_id: u32 LE]
/// [verification_result: u8]     — see `peer_result`
/// [credential_kind: u8]         — see `peer_credential`
/// [profile_id: u16 LE]          — which configured profile was applied
/// [not_before: u64 LE][not_after: u64 LE]
/// [verification_flags: u32 LE]  — see `peer_check`; which checks RAN
/// [key_fp_alg: u8][key_fp_len: u8]
/// [principal_len: u16 LE]
/// [key_fingerprint: key_fp_len][principal: principal_len]
/// ```
///
/// **`principal` is non-empty only when `verification_result == OK` and both
/// the SAN and the configured profile were verified.** That is the rule the
/// whole record exists to make expressible: a name is the one field an
/// authorization decision will act on directly, so it must be absent unless
/// it was actually established. Everything a consumer might otherwise infer
/// from a boolean is in `verification_flags` instead, which says which
/// checks ran rather than asking the consumer to assume.
///
/// `key_fingerprint` is the SHA-256 of the peer leaf's raw subjectPublicKey.
///
/// Every constant below is the contract's
/// (`crates/fluxor-abi/src/contracts/net/peer_identity.rs`), re-exported under this
/// module's names rather than restated: the writer and its readers must
/// agree byte for byte, and two declarations of one wire is how they stop
/// agreeing.
pub const MSG_PEER_IDENTITY: u8 = abi::contracts::net::peer_identity::MSG_PEER_IDENTITY;

/// `verification_result` values.
pub use abi::contracts::net::peer_identity::result as peer_result;

/// `credential_kind` values.
pub use abi::contracts::net::peer_identity::credential as peer_credential;

/// `verification_flags` bits — which checks actually ran.
pub use abi::contracts::net::peer_identity::check as peer_check;

/// `key_fp_alg` values.
pub use abi::contracts::net::peer_identity::fp_alg as peer_fp_alg;

pub const PEER_IDENTITY_HEADER_LEN: usize = abi::contracts::net::peer_identity::FRAME_HDR;
/// Fixed part of the payload, before the two variable fields.
pub const PEER_IDENTITY_FIXED_PAYLOAD_LEN: usize =
    abi::contracts::net::peer_identity::PAYLOAD_FIXED;
pub const PEER_IDENTITY_MAX_FINGERPRINT: usize =
    abi::contracts::net::peer_identity::MAX_FINGERPRINT;
pub const PEER_IDENTITY_MAX_PRINCIPAL: usize = abi::contracts::net::peer_identity::MAX_PRINCIPAL;
pub const PEER_IDENTITY_MAX_TOTAL: usize = abi::contracts::net::peer_identity::MAX_TOTAL;

/// The facts a completed (or refused) handshake established.
#[derive(Clone, Copy)]
pub struct PeerIdentity<'a> {
    pub session_id: u32,
    pub verification_result: u8,
    pub credential_kind: u8,
    pub profile_id: u16,
    pub not_before: u64,
    pub not_after: u64,
    pub verification_flags: u32,
    pub key_fp_alg: u8,
    pub key_fingerprint: &'a [u8],
    pub principal: &'a [u8],
}

/// Build the `MSG_PEER_IDENTITY` envelope into `out`. Returns the total byte
/// count. Pure formatter — no I/O. Separated from the emit path so the
/// latch/retry logic can re-send byte-identical envelopes across ticks.
///
/// Enforces the record's one invariant rather than trusting the caller: a
/// principal is dropped unless the result is `OK` and both `SAN` and `CHAIN`
/// were checked. A caller that assembles a name it did not establish gets an
/// empty one, not a trusted one.
pub fn build_peer_identity_envelope(
    id: &PeerIdentity<'_>,
    out: &mut [u8; PEER_IDENTITY_MAX_TOTAL],
) -> usize {
    let fp_len = id.key_fingerprint.len().min(PEER_IDENTITY_MAX_FINGERPRINT);
    let established = id.verification_result == peer_result::OK
        && (id.verification_flags & peer_check::SAN) != 0
        && (id.verification_flags & peer_check::CHAIN) != 0;
    let principal_len = if established && id.principal.len() <= PEER_IDENTITY_MAX_PRINCIPAL {
        id.principal.len()
    } else {
        0
    };

    let payload_len = PEER_IDENTITY_FIXED_PAYLOAD_LEN + fp_len + principal_len;
    out[0] = MSG_PEER_IDENTITY;
    out[1] = (payload_len & 0xFF) as u8;
    out[2] = ((payload_len >> 8) & 0xFF) as u8;
    let mut p = PEER_IDENTITY_HEADER_LEN;
    out[p..p + 4].copy_from_slice(&id.session_id.to_le_bytes());
    p += 4;
    out[p] = id.verification_result;
    out[p + 1] = id.credential_kind;
    p += 2;
    out[p..p + 2].copy_from_slice(&id.profile_id.to_le_bytes());
    p += 2;
    out[p..p + 8].copy_from_slice(&id.not_before.to_le_bytes());
    p += 8;
    out[p..p + 8].copy_from_slice(&id.not_after.to_le_bytes());
    p += 8;
    out[p..p + 4].copy_from_slice(&id.verification_flags.to_le_bytes());
    p += 4;
    out[p] = if fp_len > 0 {
        id.key_fp_alg
    } else {
        peer_fp_alg::NONE
    };
    out[p + 1] = fp_len as u8;
    p += 2;
    out[p..p + 2].copy_from_slice(&(principal_len as u16).to_le_bytes());
    p += 2;
    if fp_len > 0 {
        out[p..p + fp_len].copy_from_slice(&id.key_fingerprint[..fp_len]);
        p += fp_len;
    }
    if principal_len > 0 {
        out[p..p + principal_len].copy_from_slice(&id.principal[..principal_len]);
        p += principal_len;
    }
    p
}

/// Parse a `MSG_PEER_IDENTITY` payload (the bytes AFTER the 3-byte header).
///
/// Returns `None` for anything malformed rather than a partly-filled record:
/// a consumer that acted on a half-parsed identity would be acting on a
/// name or fingerprint nobody wrote.
#[must_use]
pub fn parse_peer_identity(payload: &[u8]) -> Option<PeerIdentity<'_>> {
    if payload.len() < PEER_IDENTITY_FIXED_PAYLOAD_LEN {
        return None;
    }
    let session_id = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
    let verification_result = payload[4];
    let credential_kind = payload[5];
    let profile_id = u16::from_le_bytes([payload[6], payload[7]]);
    let not_before = u64::from_le_bytes([
        payload[8],
        payload[9],
        payload[10],
        payload[11],
        payload[12],
        payload[13],
        payload[14],
        payload[15],
    ]);
    let not_after = u64::from_le_bytes([
        payload[16],
        payload[17],
        payload[18],
        payload[19],
        payload[20],
        payload[21],
        payload[22],
        payload[23],
    ]);
    let verification_flags =
        u32::from_le_bytes([payload[24], payload[25], payload[26], payload[27]]);
    let key_fp_alg = payload[28];
    let fp_len = payload[29] as usize;
    let principal_len = u16::from_le_bytes([payload[30], payload[31]]) as usize;
    let at = PEER_IDENTITY_FIXED_PAYLOAD_LEN;
    if payload.len() < at + fp_len + principal_len {
        return None;
    }
    Some(PeerIdentity {
        session_id,
        verification_result,
        credential_kind,
        profile_id,
        not_before,
        not_after,
        verification_flags,
        key_fp_alg,
        key_fingerprint: &payload[at..at + fp_len],
        principal: &payload[at + fp_len..at + fp_len + principal_len],
    })
}

/// What a session's handshake established about its peer: the facts of
/// its `peer_identity` record, less the session id and profile. A moved
/// session carries them (CT_TLS); one this module opened derives them.
#[derive(Clone, Copy)]
struct PeerIdFacts {
    result: u8,
    kind: u8,
    flags: u32,
    not_before: u64,
    not_after: u64,
    fp_len: u8,
    fp: [u8; PEER_IDENTITY_MAX_FINGERPRINT],
    principal_len: u8,
    principal: [u8; PEER_IDENTITY_MAX_PRINCIPAL],
}

impl PeerIdFacts {
    const fn empty() -> Self {
        Self {
            result: peer_result::NO_CREDENTIAL,
            kind: peer_credential::NONE,
            flags: 0,
            not_before: 0,
            not_after: 0,
            fp_len: 0,
            fp: [0; PEER_IDENTITY_MAX_FINGERPRINT],
            principal_len: 0,
            principal: [0; PEER_IDENTITY_MAX_PRINCIPAL],
        }
    }
}

/// Session `idx`'s peer facts: the ones it moved with, else what its own
/// handshake established.
unsafe fn peer_id_facts(s: &TlsState, idx: usize) -> PeerIdFacts {
    let sess = &s.sessions[idx];
    if sess.cont.peer_moved {
        return sess.cont.moved_id;
    }
    let mut f = PeerIdFacts::empty();
    // The peer's key fingerprint: SHA-256 over its raw subjectPublicKey.
    // A plaintext peer presents no certificate and yields none.
    let pk_len = sess.driver.peer_cert_pubkey_len as usize;
    if pk_len == 0 {
        return f;
    }
    f.fp = sha256(&sess.driver.peer_cert_pubkey[..pk_len]);
    f.fp_len = PEER_IDENTITY_MAX_FINGERPRINT as u8;
    // The flags say which checks RAN under the configured profile.
    // CertificateVerify is enforced by every profile, so key possession
    // is always established; a chain and its EKU are checked only by the
    // CA profiles, and the validity window only when `clock_policy`
    // demands it under one of them (`validity_enforced`, which is what
    // `chain_policy` uses). `pinned` and `insecure_no_verify` therefore
    // report key possession alone.
    f.result = peer_result::OK;
    f.kind = peer_credential::X509_MTLS;
    f.flags = peer_check::KEY_POSSESSION;
    if s.peer_auth == PROFILE_CA_DNS || s.peer_auth == PROFILE_CA_URI {
        f.flags |= peer_check::CHAIN | peer_check::EKU;
        if validity_enforced(s) {
            f.flags |= peer_check::VALIDITY;
        }
    } else if s.peer_auth == PROFILE_PINNED {
        f.flags |= peer_check::PINNED;
    }
    f.not_before = sess.driver.peer_cert_not_before;
    f.not_after = sess.driver.peer_cert_not_after;
    // The principal is a name this handshake matched against the profile:
    // under `ca_uri`, the leaf's URI SAN that satisfied `verify_uri`, with
    // the SAN flag saying that check ran. Every other profile reports none:
    // `ca_dns` matches the dialled host, which the consumer already knows,
    // and a client is identified by its issuer, not by a hostname it does
    // not serve. `build_peer_identity_envelope` drops a principal unless
    // SAN was checked, so this is the honest input rather than a value the
    // formatter would discard.
    let pl = (sess.driver.peer_principal_len as usize).min(PEER_IDENTITY_MAX_PRINCIPAL);
    if pl > 0 {
        f.principal[..pl].copy_from_slice(&sess.driver.peer_principal[..pl]);
        f.principal_len = pl as u8;
        f.flags |= peer_check::SAN;
    }
    f
}

/// Build a `MSG_PEER_IDENTITY` envelope for the session and try to
/// write it on the optional `peer_identity` output port: one for every
/// session, `NO_CREDENTIAL` for a peer that presented none. If the
/// channel is full at handshake completion, latch the envelope in
/// `pending_peer_identity` so `service_pending_peer_identity` can
/// retry from `module_step` on subsequent ticks. The contract is
/// at-least-once delivery: downstream consumers may safely receive
/// the same envelope twice (idempotent identity binding).
unsafe fn emit_peer_identity(s: &mut TlsState, idx: usize) {
    if s.peer_identity < 0 {
        return;
    }
    let f = peer_id_facts(s, idx);
    let identity = PeerIdentity {
        session_id: u32::from(s.sessions[idx].conn_id)
            | u32::from(s.sessions[idx].generation) << 16,
        verification_result: f.result,
        credential_kind: f.kind,
        profile_id: u16::from(s.peer_auth),
        not_before: f.not_before,
        not_after: f.not_after,
        verification_flags: f.flags,
        key_fp_alg: peer_fp_alg::SHA256,
        key_fingerprint: &f.fp[..usize::from(f.fp_len)],
        principal: &f.principal[..usize::from(f.principal_len)],
    };
    let mut envelope = [0u8; PEER_IDENTITY_MAX_TOTAL];
    let total = build_peer_identity_envelope(&identity, &mut envelope);

    // Latch first, then attempt an immediate write. If the write
    // accepts the full envelope we clear the latch in the same
    // pass; otherwise `service_pending_peer_identity` picks it up
    // on the next tick. Latching unconditionally avoids races
    // where another producer fills the channel between our poll
    // and our write.
    {
        let sess = &mut s.sessions[idx];
        sess.pending_peer_identity[..total].copy_from_slice(&envelope[..total]);
        sess.pending_peer_identity_len = total as u8;
    }
    try_drain_pending_peer_identity(s, idx);
}

/// Attempt one write of any pending peer-identity envelope. Used
/// both at handshake completion (via `emit_peer_identity`) and
/// from the module-step sweep after a step on which the channel
/// was full.
unsafe fn try_drain_pending_peer_identity(s: &mut TlsState, idx: usize) {
    if s.peer_identity < 0 {
        return;
    }
    let len = s.sessions[idx].pending_peer_identity_len as usize;
    if len == 0 {
        return;
    }
    let sys = &*s.syscalls;
    let poll = (sys.channel_poll)(s.peer_identity, 0x02);
    if poll <= 0 || (poll as u32 & 0x02) == 0 {
        return;
    }
    let ptr = s.sessions[idx].pending_peer_identity.as_ptr();
    let written = (sys.channel_write)(s.peer_identity, ptr, len);
    if written == len as i32 {
        s.sessions[idx].pending_peer_identity_len = 0;
    }
    // Partial-write isn't allowed by the channel ABI (writes are
    // atomic-FIFO — accepted wholesale or rejected). On rejection
    // the latch is preserved and we retry next tick.
}

/// Sweep every Ready session and retry latched peer-identity
/// envelopes. Called once per `module_step` after the handshake
/// pump runs. One pass over the session table per tick, and each
/// slot with nothing latched costs a length check.
unsafe fn service_pending_peer_identity(s: &mut TlsState) {
    if s.peer_identity < 0 {
        return;
    }
    let mut i = 0;
    while i < s.sessions.len() {
        if s.sessions[i].pending_peer_identity_len > 0 {
            try_drain_pending_peer_identity(s, i);
        }
        i += 1;
    }
}

// ============================================================================
// Client handshake steps
// ============================================================================

// Its kilobytes of staging stay off the step's frame until it is called.
#[inline(never)]
unsafe fn pump_send_client_hello(s: &mut TlsState, idx: usize) -> bool {
    let s_offer = s.record_size_limit_offer;
    let s_mfl = s.max_fragment_length_offer;
    let (srtp_offer, srtp_count) = (s.srtp_list, srtp_profiles(s).len());
    let sys = &*s.syscalls;
    // The offer is `alpn_list`, the list the server side selects from:
    // `alpn`, else `http/1.1` under `alpn_h1_only`, else `h2,http/1.1`.
    // An HTTP/1.1-only consumer (e.g. `ota_registry` against a Go registry
    // whose h2 path expects a preface) must not offer `h2`, or the peer
    // selects it and the plain-text request is read as a bogus HTTP/2
    // preface.
    let (offer, offer_len) = alpn_list(s);
    // SNI is emitted only when a DNS identity is the thing being
    // authenticated. Under `pinned` there is no authenticated name, and
    // disclosing an unauthenticated one would promise nothing; a peer
    // reached by address has no name to send (RFC 6066 §3).
    let sni_len = if s.peer_auth == PROFILE_CA_DNS && !s.sessions[idx].expected_is_ip {
        s.sessions[idx].expected_len as usize
    } else {
        0
    };
    let sni_buf = s.sessions[idx].expected;
    let sni = &sni_buf[..sni_len];
    let bits_per_step = ec_bits_per_step(s);
    let sess = &mut s.sessions[idx];
    if X25519_OFFERED && !x25519_keygen_step(sys, &mut sess.driver, bits_per_step) {
        return true;
    }
    // The P-256 share waits for the pool's refill when the pool was empty.
    if sess.driver.ecdh_key_pending
        && !assign_fresh_ecdh_key(
            &mut sess.driver,
            &mut s.eph,
            &mut s.ecdh_pool_hit,
            &mut s.ecdh_fallback_keygen,
        )
    {
        return true;
    }

    let dtls = sess.driver.dtls;
    // The hello after a HelloRetryRequest repeats the first one's random
    // (RFC 8446 §4.1.2) and carries the cookie the retry asked for.
    if !sess.driver.hrr_sent {
        let mut session_id = [0u8; 32];
        // A ClientHello whose random or session id the pool did not give
        // would go out as zeros: retry on a later step. A DTLS hello has
        // no session id (RFC 9147 §5.3).
        if dev_csprng_fill(sys, sess.driver.client_random.as_mut_ptr(), 32) < 0
            || (!dtls && dev_csprng_fill(sys, session_id.as_mut_ptr(), 32) < 0)
        {
            return true;
        }
        sess.driver.peer_session_id = session_id;
        sess.driver.peer_session_id_len = if dtls { 0 } else { 32 };
    }
    let random = sess.driver.client_random;
    let session_id = sess.driver.peer_session_id;
    let sid_len = sess.driver.peer_session_id_len as usize;
    let cookie = sess.driver.cookie;
    let cookie_len = sess.driver.cookie_len as usize;

    let alpn: &[u8] = &offer[..offer_len];
    let x25519_pub = sess.driver.x25519_public;
    let hello = ClientHelloOffer {
        random: &random,
        session_id: &session_id[..sid_len],
        dtls,
        cookie: &cookie[..cookie_len],
        p256_share: &sess.driver.ecdh_public,
        x25519_share: if X25519_OFFERED {
            Some(&x25519_pub)
        } else {
            None
        },
        suites: TLS13_RECORD_SUITES,
        quic_tp: &[],
        alpn,
        sni,
        record_size_limit: record_size_limit_offer(s_offer, dtls),
        max_fragment_length: s_mfl,
        srtp_profiles: &srtp_offer[..srtp_count],
    };
    let msg_len = build_client_hello(&hello, &mut sess.driver.scratch);

    // Init transcript (will switch if AES-256-GCM selected). After a
    // HelloRetryRequest it already runs over message_hash(CH1) || HRR.
    if !sess.driver.hrr_sent {
        sess.driver.transcript = Some(Transcript::for_offer(TLS13_RECORD_SUITES));
    }
    if let Some(ref mut t) = sess.driver.transcript {
        t.update(&sess.driver.scratch[..msg_len]);
    }

    if !sess.driver.write_scratch_message(msg_len) {
        return false;
    }
    // Middlebox-compat CCS after the first ClientHello; DTLS sends none
    // (RFC 9147 §5).
    sess.pending_ccs_client = !dtls && !sess.driver.hrr_sent;
    sess.driver.hs_state = HandshakeState::RecvServerHello;
    // The transcript's hashing is charged to the step's share, so the work
    // after it in this step starts only on what is left.
    s.step_meter
        .spend(((msg_len as u32 + 63) >> 6) * hkdf_cost::SHA256_BLOCK);
    true
}

#[inline(never)]
unsafe fn pump_recv_server_hello(s: &mut TlsState, idx: usize) -> bool {
    pump_recv_server_hello_core(&mut s.sessions[idx].driver)
}

#[inline(never)]
unsafe fn pump_recv_encrypted(
    s: &mut TlsState,
    idx: usize,
    expected_type: u8,
    next_state: HandshakeState,
) -> bool {
    match recv_encrypted_handshake(s, idx) {
        Some((len, msg_type)) => {
            // SAFETY: the message was placed in the driver's scratch by the
            // read above and is read before anything on this path writes
            // the scratch; a held message stays where it is.
            let data: &[u8] =
                core::slice::from_raw_parts(s.sessions[idx].driver.scratch.as_ptr(), len);
            if msg_type != expected_type {
                s.sessions[idx].state = SessionState::Error;
                s.sessions[idx].err_site = 34;
                s.last_err_site = 34;
                return true;
            }
            // The server's ALPN selection (RFC 7301 §3.2): one of the
            // protocols offered, or none. Anything else is a protocol this
            // client's consumer never agreed to speak.
            if expected_type == HT_ENCRYPTED_EXTENSIONS {
                // The record-size agreement (RFC 8449 §4, RFC 6066 §4): the
                // server's own limit, offered only against ours; or our
                // `max_fragment_length` code echoed exactly. Anything else
                // is a parameter this client never offered.
                let limits = if len >= 4 {
                    parse_encrypted_extensions_record_limits(&data[4..len])
                } else {
                    None
                };
                let dtls = s.sessions[idx].driver.dtls;
                let offered_limit = record_size_limit_offer(s.record_size_limit_offer, dtls);
                let offered_mfl = s.max_fragment_length_offer;
                let agreed = match limits {
                    Some((Some(limit), None)) if offered_limit != 0 => Some(limit as usize - 1),
                    Some((None, Some(code))) if code == offered_mfl && offered_mfl != 0 => {
                        max_fragment_length_bytes(code)
                    }
                    Some((None, None)) => Some(CLEAR_CHUNK_MAX),
                    _ => None,
                };
                match agreed {
                    Some(cap) => apply_peer_record_cap(&mut s.sessions[idx], cap),
                    None => {
                        s.sessions[idx].state = SessionState::Error;
                        s.sessions[idx].err_site = 66;
                        s.last_err_site = 66;
                        return true;
                    }
                }
                if dtls {
                    match srtp_answered(s, &data[4..len]) {
                        Ok(p) => s.sessions[idx].agreed = p,
                        Err(alert) => {
                            let site = if alert == ALERT_HANDSHAKE_FAILURE {
                                SITE_NO_SRTP_PROFILE
                            } else {
                                SITE_SRTP_ANSWER
                            };
                            s.sessions[idx].state = SessionState::Error;
                            s.sessions[idx].err_site = site;
                            s.last_err_site = site;
                            return true;
                        }
                    }
                }
                s.sessions[idx].driver.alpn_selected_len = 0;
                if len >= 4 {
                    if let Some(chosen) = parse_encrypted_extensions_alpn(&data[4..len]) {
                        let (offer, offer_len) = alpn_list(s);
                        let n = chosen.len();
                        let offered = offer[..offer_len]
                            .split(|&b| b == b',')
                            .any(|o| o == chosen);
                        if !offered || n > s.sessions[idx].driver.alpn_selected.len() {
                            s.sessions[idx].state = SessionState::Error;
                            s.sessions[idx].err_site = 50;
                            s.last_err_site = 50;
                            return true;
                        }
                        s.sessions[idx].driver.alpn_selected[..n].copy_from_slice(chosen);
                        s.sessions[idx].driver.alpn_selected_len = n as u8;
                    }
                }
            }
            // Update transcript
            if let Some(ref mut t) = s.sessions[idx].driver.transcript {
                t.update(&data[..len]);
            }
            s.sessions[idx].driver.hs_state = next_state;
            true
        }
        None => false,
    }
}

#[inline(never)]
unsafe fn pump_recv_certificate(s: &mut TlsState, idx: usize) -> bool {
    if s.sessions[idx].driver.intake_len == 0 {
        let Some((len, msg_type)) = recv_encrypted_handshake(s, idx) else {
            return false;
        };
        // mTLS: the server may send a CertificateRequest (13) between
        // EncryptedExtensions and its Certificate. Note it (so we present
        // our own cert after the server's Finished), fold it into the
        // transcript, and stay in RecvCertificate to read the Certificate.
        if msg_type == HT_CERTIFICATE_REQUEST {
            s.sessions[idx].driver.client_cert_requested = true;
        } else if msg_type != HT_CERTIFICATE {
            s.sessions[idx].state = SessionState::Error;
            s.sessions[idx].err_site = 35;
            s.last_err_site = 35;
            return true;
        }
        // The message stays in the scratch while it is taken in.
        begin_intake(&mut s.sessions[idx].driver, len);
    }
    let len = s.sessions[idx].driver.intake_len as usize;
    if s.sessions[idx].driver.scratch[0] == HT_CERTIFICATE_REQUEST {
        if absorb_intake(s, idx) {
            end_intake(&mut s.sessions[idx].driver);
        }
        return true;
    }
    match intake_certificate(s, idx) {
        None => true,
        Some(false) => {
            s.sessions[idx].state = SessionState::Error;
            s.sessions[idx].err_site = 36;
            s.last_err_site = 36;
            true
        }
        Some(true) => {
            after_peer_cert(
                &mut s.sessions[idx].driver,
                len,
                HandshakeState::RecvCertificateVerify,
            );
            true
        }
    }
}

#[inline(never)]
unsafe fn pump_recv_certificate_verify(s: &mut TlsState, idx: usize) -> bool {
    pump_recv_certificate_verify_core(&mut s.sessions[idx].driver)
}

#[inline(never)]
unsafe fn pump_recv_server_finished(s: &mut TlsState, idx: usize) -> bool {
    finished_step(s, idx, true, |d| pump_recv_server_finished_core(d))
}

#[inline(never)]
unsafe fn pump_send_client_finished(s: &mut TlsState, idx: usize) -> bool {
    finished_step(s, idx, false, |d| pump_send_client_finished_core(d))
}

/// What a Finished costs once its key is derived: the HMAC of the
/// transcript hash, and up to two `finalize`s of that hash (a server's
/// Finished also holds the hash through it).
const FINISHED_COST: u32 = hkdf_cost::HKDF_OP + 4 * hkdf_cost::SHA256_BLOCK;

/// Run a Finished state of session `idx` (`step`, a `*_core` pump, a
/// generic rather than a function pointer: the module is position
/// independent) in two units of the step's crypto share: the Finished key
/// under the secret of the side that sends the Finished (`server_sent`),
/// held in the driver, then the Finished itself at [`FINISHED_COST`]. A
/// unit starts on a share that holds its price, or on one nothing metered
/// has run from, and is charged that price; otherwise the state waits for
/// the next step, its message left where the record layer put it.
unsafe fn finished_step(
    s: &mut TlsState,
    idx: usize,
    server_sent: bool,
    step: impl FnOnce(&mut HandshakeDriver) -> bool,
) -> bool {
    let d = &mut s.sessions[idx].driver;
    if !d.finished_key_ready {
        if s.step_meter.started() && !s.step_meter.holds(hkdf_cost::HKDF_OP) {
            return true;
        }
        let Some(ks) = &d.key_schedule else {
            return step(d);
        };
        let base = if server_sent {
            &ks.server_hs_secret
        } else {
            &ks.client_hs_secret
        };
        d.finished_key = ks.compute_finished(base);
        d.finished_key_ready = true;
        s.step_meter.spend(hkdf_cost::HKDF_OP);
    }
    if s.step_meter.started() && !s.step_meter.holds(FINISHED_COST) {
        return true;
    }
    let d = &mut s.sessions[idx].driver;
    let before = d.hs_state;
    let r = step(d);
    if d.hs_state != before {
        d.finished_key_ready = false;
        zeroize(&mut d.finished_key);
        s.step_meter.spend(FINISHED_COST);
    }
    r
}

// ============================================================================
// Encrypted record helpers — thin queue facades.
//
// Encryption and decryption live in `record_drain_inbound` /
// `record_drain_outbound`; these only queue, so the record path has one
// owner and a caller cannot reach the cipher by another route.
// ============================================================================

/// Append a complete handshake message (4-byte header + body) to the
/// driver's outbound plaintext queue. The record bridge encrypts and
/// frames it into a CT_APPLICATION_DATA record on the next outbound
/// drain. Caller drops the message on overflow — the next pump tick
/// will retry.
unsafe fn send_scratch_handshake(s: &mut TlsState, idx: usize, msg_len: usize) {
    if !s.sessions[idx].driver.write_scratch_message(msg_len) {
        // Out queue full — drop. The pump_send_* call will be retried
        // by pump_session next tick (it didn't advance hs_state when
        // the queue overflowed, because pump_send_* always advances
        // after this function — we'd need a Result-returning variant
        // to model overflow cleanly. For TLS sessions the queue is
        // sized to fit a full server flight so overflow is unreachable
        // in practice.)
    }
}

/// Drain one complete handshake message from the driver's inbound
/// plaintext queue into its scratch. Returns (total_len, hs_msg_type) or
/// None if a complete message hasn't arrived yet. The bridge has already
/// decrypted records and stripped record headers; this function is
/// pure queue plumbing.
unsafe fn recv_encrypted_handshake(s: &mut TlsState, idx: usize) -> Option<(usize, u8)> {
    driver_read_handshake_message(&mut s.sessions[idx])
}

/// Re-derive one direction's traffic keys from the next application
/// traffic secret (RFC 8446 §7.2) and restart that direction's record
/// sequence at zero. Returns false when the session has no key
/// schedule to advance, which is a state error rather than a
/// recoverable condition.
unsafe fn rotate_traffic_keys(sess: &mut TlsSession, inbound: bool) -> bool {
    let suite = sess.driver.suite;
    let hl = suite.hash_len();
    let is_server = sess.driver.is_server;
    let ks = match &mut sess.driver.key_schedule {
        Some(k) => k,
        None => return false,
    };
    let alg = ks.alg;
    // A server reads the client's secret and writes the server's; a
    // client is the mirror image.
    let use_server_secret = inbound != is_server;
    let secret = if use_server_secret {
        &mut ks.server_app_secret
    } else {
        &mut ks.client_app_secret
    };
    let dtls = ks.dtls;
    advance_traffic_secret(alg, hl, dtls, secret);
    let fresh = TrafficKeys::from_secret_for(suite, dtls, &secret[..hl]);
    if inbound {
        sess.read_keys = fresh;
        sess.read_epoch = sess.read_epoch.wrapping_add(1);
    } else {
        sess.write_keys = fresh;
        sess.write_epoch = sess.write_epoch.wrapping_add(1);
    }
    true
}

/// Emit a KeyUpdate of our own and rotate the write keys behind it.
/// The message must be sealed under the *current* write keys, so the
/// rotation happens only after the record is accepted. `Sent` or `Held`
/// once it is; `Blocked` when `cipher_out` (or the retransmit window) had
/// no room — the record is unsealed and nothing has moved, so the caller
/// may send it later; `Failed` when the session cannot continue.
unsafe fn send_key_update(s: &mut TlsState, idx: usize, request_update: u8) -> EmitOutcome {
    if s.sessions[idx].driver.dtls {
        return dgram_send_key_update(s, idx, request_update);
    }
    let mut rec = [0u8; 5 + 5 + 17];
    let body_len = build_key_update(request_update, &mut rec[5..]);
    let total = match seal_record_current(&mut s.sessions[idx], CT_HANDSHAKE, body_len, &mut rec) {
        Some(t) => t,
        None => return EmitOutcome::Failed,
    };
    let out = emit_record(s, idx, rec.as_ptr(), total);
    match out {
        EmitOutcome::Sent | EmitOutcome::Held => {}
        EmitOutcome::Blocked => {
            unseal_unsent(&mut s.sessions[idx]);
            return out;
        }
        EmitOutcome::Failed => return out,
    }
    // The retired epoch's keys outlive the rotation until the barrier
    // covering their last record is acknowledged.
    retain_retired_write_keys(&mut s.sessions[idx]);
    if !rotate_traffic_keys(&mut s.sessions[idx], false) {
        return EmitOutcome::Failed;
    }
    // Any rotation of ours answers a request the peer made.
    s.sessions[idx].cont.ku_answer_owed = false;
    continuity_after_key_rotation(s, idx, false);
    out
}

/// Take back the write sequence of a record `emit_record` answered
/// `Blocked`: nothing of it was written, held or mirrored, so the next
/// record is sealed under that sequence instead — the peer expects it
/// there, and a skipped sequence would fail every record after it. The
/// discarded ciphertext never left this module, so the sequence is spent
/// on the wire once.
fn unseal_unsent(sess: &mut TlsSession) {
    sess.write_keys.seq = sess.write_keys.seq.wrapping_sub(1);
}

/// Consume post-handshake handshake messages queued in the driver's
/// inbound buffer by `try_decrypt_forward`.
///
/// Only two message types are legal once the session is Ready:
/// KeyUpdate, which rotates the peer's traffic keys (and ours when the
/// peer asks), and NewSessionTicket, which is structurally validated
/// and discarded because resumption is not implemented. Anything else
/// is an unexpected message and fails the session — the alternative,
/// dropping it, leaves an attacker free to probe.
#[inline(never)]
unsafe fn drive_post_handshake(s: &mut TlsState, idx: usize) {
    loop {
        let (len, msg_type) = match s.sessions[idx].driver.read_handshake_message() {
            Some(t) => t,
            None => {
                // Either an incomplete message (wait for more records)
                // or an oversized one, which the reader has already
                // marked on the driver.
                if s.sessions[idx].driver.hs_state == HandshakeState::Error {
                    s.sessions[idx].state = SessionState::Error;
                    s.sessions[idx].err_site = 37;
                    s.last_err_site = 37;
                }
                return;
            }
        };
        // SAFETY: the message was placed in the driver's scratch by the
        // read above; its body is parsed before anything below (a KeyUpdate
        // of our own) builds into the scratch.
        let data: &[u8] = core::slice::from_raw_parts(s.sessions[idx].driver.scratch.as_ptr(), len);
        let body = &data[4..len];
        match msg_type {
            HT_KEY_UPDATE => {
                let request = match parse_key_update(body) {
                    Some(r) => r,
                    None => {
                        s.sessions[idx].state = SessionState::Error;
                        s.sessions[idx].err_site = 38;
                        s.last_err_site = 38;
                        return;
                    }
                };
                // RFC 8446 §5.1: the record ends with the KeyUpdate, since
                // what follows it is under the next keys; and a peer that
                // rotates faster than `KEY_UPDATE_MIN_RECORDS` is refused.
                if s.sessions[idx].driver.in_len != 0 {
                    s.sessions[idx].state = SessionState::Error;
                    s.sessions[idx].err_site = 55;
                    s.last_err_site = 55;
                    return;
                }
                if s.sessions[idx].ku_records < KEY_UPDATE_MIN_RECORDS {
                    s.sessions[idx].state = SessionState::Error;
                    s.sessions[idx].err_site = 56;
                    s.last_err_site = 56;
                    return;
                }
                s.sessions[idx].ku_records = 0;
                // The peer's next record already uses the new keys, so
                // rotate inbound before anything else is read.
                let retired = s.sessions[idx].read_keys.clone();
                if !rotate_traffic_keys(&mut s.sessions[idx], true) {
                    s.sessions[idx].state = SessionState::Error;
                    s.sessions[idx].err_site = 39;
                    s.last_err_site = 39;
                    return;
                }
                if s.sessions[idx].driver.dtls {
                    dgram_after_read_rotation(&mut s.sessions[idx], retired);
                }
                // Owed from here until our own goes: a mirror carries it
                // with the inbound rotation, so a standby that takes over
                // between the two answers it.
                s.sessions[idx].cont.ku_answer_owed = request == KEY_UPDATE_REQUESTED;
                continuity_after_key_rotation(s, idx, true);
                // An answer `cipher_out` has no room for stays owed; the step
                // sends it (`continuity_step`), and nothing of ours is sealed
                // before it.
                if request == KEY_UPDATE_REQUESTED
                    && send_key_update(s, idx, KEY_UPDATE_NOT_REQUESTED) == EmitOutcome::Failed
                {
                    s.sessions[idx].state = SessionState::Error;
                    s.sessions[idx].err_site = 40;
                    s.last_err_site = 40;
                }
                // One rotation per step: the next record waits for it.
                return;
            }
            HT_NEW_SESSION_TICKET => {
                // Only a server issues tickets (RFC 8446 §4.6.1).
                if s.sessions[idx].driver.is_server
                    || !parse_new_session_ticket_is_well_formed(body)
                {
                    s.sessions[idx].state = SessionState::Error;
                    s.sessions[idx].err_site = 41;
                    s.last_err_site = 41;
                    return;
                }
                // Resumption is unsupported: the ticket is validated
                // and dropped, never stored.
            }
            _ => {
                s.sessions[idx].state = SessionState::Error;
                s.sessions[idx].err_site = 42;
                s.last_err_site = 42;
                return;
            }
        }
    }
}

/// The transport closed connection `conn_id` (`kind`, net_proto's
/// MSG_CLOSED): end its session, or mark the peer done sending on a
/// half-closed one, and tell the consumer.
unsafe fn transport_closed(s: &mut TlsState, conn_id: u16, kind: u8) {
    // Clean up session (or drop a passthrough conn's entry). A
    // passthrough conn has no session, so `find_session` is -1;
    // dropping the entry frees it and lets the id be reused.
    let _ = clear_passthrough(s, conn_id);
    let si = find_session_by_conn_id(s, conn_id);
    if si >= 0
        && kind == CLOSED_PEER_FIN
        && (s.sessions[si as usize].state == SessionState::Ready
            || handshake_finishable(s, si as usize))
        && s.sessions[si as usize].peer_closed & PEER_FIN == 0
    {
        // The peer is done sending; we are not. The consumer is
        // told once (here, or already at the close_notify). A
        // connection that is gone ends the session below,
        // half-closed or not. Without `half_close`, a FIN no
        // close_notify came before cut the stream short: not told as
        // a clean end now, but as truncated when the session ends.
        let clean =
            s.half_close != 0 || s.sessions[si as usize].peer_closed & PEER_CLOSE_NOTIFY != 0;
        let sess = &mut s.sessions[si as usize];
        sess.peer_closed |= PEER_FIN;
        if clean && sess.peer_closed & (PEER_CLOSED_TOLD | PEER_CLOSED_OWED) == 0 {
            sess.peer_closed |= PEER_CLOSED_OWED;
        }
        return;
    }
    // A session closed by its own consumer (or moved closing)
    // ends here; that consumer is not told again.
    let own_close = si >= 0 && s.sessions[si as usize].local_close != 0;
    // The peer finishing does not end what this side still has to write.
    if own_close
        && kind == CLOSED_PEER_FIN
        && s.sessions[si as usize].local_close & LOCAL_CLOSE_DRAIN != 0
    {
        return;
    }
    // An established session the transport ends before the
    // peer's close_notify was truncated: its consumer may have
    // been cut off mid-message, and is told so (RFC 8446 §6.1).
    let truncated = si >= 0
        && s.sessions[si as usize].state == SessionState::Ready
        && s.sessions[si as usize].peer_closed & PEER_CLOSE_NOTIFY == 0;
    // A dial whose handshake had not completed is answered as
    // the connect failure it is (`tell_session_ended`): its
    // consumer never learned the connection id a MSG_CLOSED
    // would name.
    if si >= 0 && !own_close && s.sessions[si as usize].held_msg_type == NET_MSG_CONNECTED {
        close_session(s, si as usize);
        if s.sessions[si as usize].peer_closed & PEER_CLOSED_OWED != 0 {
            // Not told yet: the seat, which holds the dial, stays until the
            // step can tell it.
            return;
        }
        s.free_peer_closed = s.free_peer_closed.wrapping_add(1);
        continuity_session_ending(
            s,
            si as usize,
            abi::contracts::net::session_ctrl::END_TRANSPORT,
        );
        s.sessions[si as usize].reset();
        return;
    }
    // An accepted connection whose handshake had not reached its
    // consumer: the consumer never learned the id, so the close
    // is not forwarded, and this module, the only one that knows
    // the id, answers the transport itself (net_proto's release
    // rule). Unanswered, the transport holds the id for the grace
    // interval, and a peer that closes straight after its
    // handshake would fill the transport's table.
    if si >= 0 && !own_close && s.sessions[si as usize].held_msg_type == NET_MSG_ACCEPTED {
        s.free_peer_closed = s.free_peer_closed.wrapping_add(1);
        continuity_session_ending(
            s,
            si as usize,
            abi::contracts::net::session_ctrl::END_TRANSPORT,
        );
        s.sessions[si as usize].reset();
        let _ = tls_write_or_count(
            s,
            s.cipher_out,
            NET_CMD_CLOSE,
            conn_id,
            HOW_ORDERLY.as_ptr(),
            1,
        );
        return;
    }
    if si >= 0 {
        s.free_peer_closed = s.free_peer_closed.wrapping_add(1);
        continuity_session_ending(
            s,
            si as usize,
            abi::contracts::net::session_ctrl::END_TRANSPORT,
        );
        s.sessions[si as usize].reset();
    }
    if own_close {
        return;
    }
    // Forward to the consumer. A session that
    // ended here is gone whatever the transport said, truncated
    // if the peer never closed the TLS stream; a connection with
    // none (a cleartext passthrough) keeps the transport's kind.
    let fwd = if truncated {
        CLOSED_TRUNCATED
    } else if si >= 0 {
        CLOSED_GONE
    } else {
        kind
    };
    let _ = tls_send_closed(s, conn_id, fwd);
}

/// Whether a stream session's handshake can still complete once its peer has
/// finished sending. A server's: only the peer's last flight is left of it,
/// and what has arrived is still being worked through; a client may send its
/// Finished, its request and its FIN together. A client's: nothing is left
/// but its own Finished to send.
unsafe fn handshake_finishable(s: &TlsState, idx: usize) -> bool {
    let sess = &s.sessions[idx];
    if sess.state != SessionState::Handshaking || sess.driver.dtls {
        return false;
    }
    if !sess.driver.is_server {
        return sess.driver.hs_state == HandshakeState::ClientDeriveAppKeys;
    }
    match sess.driver.hs_state {
        HandshakeState::VerifyChain
        | HandshakeState::VerifyPeerSignature
        | HandshakeState::DeriveAppKeys => true,
        HandshakeState::RecvClientCert
        | HandshakeState::RecvClientCertVerify
        | HandshakeState::RecvClientFinished => {
            sess.driver.has_complete_message() || inbound_held(s, idx)
        }
        _ => false,
    }
}

/// Whether session `idx` holds received bytes its consumer has not had:
/// a whole record waiting to be opened, one being opened, or opened
/// plaintext waiting for room on `clear_out`.
unsafe fn inbound_held(s: &TlsState, idx: usize) -> bool {
    let sess = &s.sessions[idx];
    if sess.aead_on != AEAD_NONE {
        return true;
    }
    if s.clear_pending_len > 0 && s.clear_pending_idx as usize == idx {
        return true;
    }
    if sess.recv_len < 5 {
        return false;
    }
    let head = sess.recv_ptr();
    let rec_len = ((*head.add(3) as usize) << 8) | (*head.add(4) as usize);
    sess.recv_len >= 5 + rec_len
}

/// End the closes held behind received records once those records are
/// the consumer's, or once the session is no longer established, so no
/// longer opening them.
unsafe fn release_held_closes(s: &mut TlsState) {
    let mut i = 0;
    // Each may owe the clear side a frame; the rest wait while one is kept.
    while i < s.sessions.len() && s.clear_owed_len == 0 {
        if s.sessions[i].closed_held
            && (s.sessions[i].state != SessionState::Ready || !inbound_held(s, i))
        {
            let conn_id = s.sessions[i].conn_id;
            let kind = s.sessions[i].closed_kind;
            s.sessions[i].closed_held = false;
            transport_closed(s, conn_id, kind);
        }
        i += 1;
    }
}

/// The fatal alert that describes error site `site` to the peer: what the
/// record layer could not authenticate or carry, what the state machine did
/// not expect, what the hello offered that this side cannot take; anything
/// else is this side's own limit.
/// The `record_size_limit` offered on a session: the instance's, within
/// what one datagram carries under DTLS.
fn record_size_limit_offer(offer: u16, dtls: bool) -> u16 {
    if offer == 0 {
        0
    } else if dtls {
        offer.min((DTLS_APP_PLAINTEXT_MAX + 1) as u16)
    } else {
        offer
    }
}

/// The peer will take at most `plaintext` bytes of content in one
/// protected record: cap this side's application records and handshake
/// fragments to it, within what one command carries.
fn apply_peer_record_cap(sess: &mut TlsSession, plaintext: usize) {
    sess.send_record_max = plaintext.clamp(1, SEND_RECORD_CAP) as u16;
    sess.hs_fragment_max = plaintext.clamp(1, HS_FRAGMENT_CAP) as u16;
}

/// `[tls] record of N bytes exceeds the M-byte receive buffer;
/// session->Error`: a peer sent a record this side cannot hold, against
/// the `record_size_limit` it was offered or for want of honouring one.
unsafe fn log_record_overflow(sys: &SyscallTable, rec_len: usize) {
    let mut buf = [0u8; 96];
    let mut pos = 0usize;
    let emit = |buf: &mut [u8; 96], bytes: &[u8], pos: &mut usize| {
        let n = bytes.len().min(buf.len() - *pos);
        buf[*pos..*pos + n].copy_from_slice(&bytes[..n]);
        *pos += n;
    };
    emit(&mut buf, b"[tls] record of ", &mut pos);
    pos += fmt_u32_dec(
        (RECORD_HEADER_LEN + rec_len) as u32,
        buf.as_mut_ptr().add(pos),
    );
    emit(&mut buf, b" bytes exceeds the ", &mut pos);
    pos += fmt_u32_dec(RECV_BUF_SIZE as u32, buf.as_mut_ptr().add(pos));
    emit(&mut buf, b"-byte receive buffer; session->Error", &mut pos);
    dev_log(sys, 1, buf.as_ptr(), pos);
}

// The error sites (`TlsSession::err_site`) another part of the module asks
// about by name.
/// The handshake's deadline passed.
const SITE_HANDSHAKE_DEADLINE: u16 = 51;
/// A flight went unanswered through its last repeat.
const SITE_FLIGHT_GIVEN_UP: u16 = 65;
/// No SRTP profile in common.
const SITE_NO_SRTP_PROFILE: u16 = 68;
/// The server answered `use_srtp` with a profile that was not offered.
const SITE_SRTP_ANSWER: u16 = 69;
/// A secret the consumer asked for could not be stored or handed over.
const SITE_EXPORT: u16 = 70;
/// The consumer named another certificate than the peer's.
const SITE_WRONG_CERT: u16 = 71;
/// No confirmation came for the peer's certificate.
const SITE_UNCONFIRMED: u16 = 72;
/// The peer dialled this instance while it dialled the peer, and its dial
/// stands (`random_before`).
const SITE_DIALLED_BACK: u16 = 73;
/// Handshake bytes were left unread at a change of keys.
const SITE_LEFT_OVER: u16 = 74;

/// End session `idx` at `site`, saying why.
unsafe fn session_fail(s: &mut TlsState, idx: usize, site: u16, msg: &[u8]) {
    dev_log(&*s.syscalls, 1, msg.as_ptr(), msg.len());
    s.sessions[idx].state = SessionState::Error;
    s.sessions[idx].err_site = site;
    s.last_err_site = site;
}

/// The alert a session that ended at `site` sends its peer.
fn alert_for_site(site: u16) -> u8 {
    match site {
        16 | 49 => ALERT_BAD_RECORD_MAC,
        1 | 8 => ALERT_RECORD_OVERFLOW,
        7 | 9 | 11 | 13 | 14 | 22 | 41 | 42 | 43 | 44 | 46 | 47 | 52 | 53 | 55 | 56
        | SITE_LEFT_OVER => ALERT_UNEXPECTED_MESSAGE,
        23 | 38 => ALERT_DECODE_ERROR,
        24 => ALERT_PROTOCOL_VERSION,
        25 | 27 | SITE_NO_SRTP_PROFILE => ALERT_HANDSHAKE_FAILURE,
        58 | 66 | SITE_SRTP_ANSWER => ALERT_ILLEGAL_PARAMETER,
        SITE_WRONG_CERT => ALERT_BAD_CERTIFICATE,
        SITE_UNCONFIRMED => ALERT_CERTIFICATE_UNKNOWN,
        62 => ALERT_RECORD_OVERFLOW,
        _ => ALERT_INTERNAL_ERROR,
    }
}

/// Send an encrypted alert via cipher_out channel. With `keep`, an alert
/// `cipher_out` has no room for stays the session's next record when the
/// stall slot is free — the close of a session that lives on to finish it.
/// Seal `plaintext_len` bytes at `rec[5..]` as one record of `sess` under
/// its current write keys, header written, as the session's transport
/// frames it: the record's total length, or `None` when the keys refuse
/// (nothing written, the sequence unmoved).
unsafe fn seal_record_current(
    sess: &mut TlsSession,
    inner_ct: u8,
    plaintext_len: usize,
    rec: &mut [u8],
) -> Option<usize> {
    if sess.driver.dtls {
        return dgram_seal_current(sess, inner_ct, plaintext_len, rec);
    }
    let n = encrypt_record_in_place(
        sess.driver.suite,
        &mut sess.write_keys,
        inner_ct,
        plaintext_len,
        &mut rec[RECORD_HEADER_LEN..],
    )
    .ok()?;
    rec[0] = CT_APPLICATION_DATA;
    rec[1] = 0x03;
    rec[2] = 0x03;
    rec[3] = (n >> 8) as u8;
    rec[4] = n as u8;
    Some(RECORD_HEADER_LEN + n)
}

/// Close the transport connection `conn_id` (`how`: orderly or abort),
/// best effort. A datagram session has no connection to close: its peer
/// learns of the end from the alert, or from silence.
unsafe fn transport_close(s: &mut TlsState, conn_id: u16, how: &[u8]) {
    if dgram(s) {
        return;
    }
    let _ = tls_write_or_count(
        s,
        s.cipher_out,
        NET_CMD_CLOSE,
        conn_id,
        how.as_ptr(),
        how.len() as u16,
    );
}

unsafe fn send_alert(s: &mut TlsState, idx: usize, description: u8, keep: bool) {
    let alert_body = build_alert(description);
    let mut rec = [0u8; 69];
    core::ptr::copy_nonoverlapping(
        alert_body.as_ptr(),
        rec.as_mut_ptr().add(5),
        alert_body.len(),
    );
    // A refused seal produces no record. Emitting a zero-length one
    // instead would put a record on the wire that no peer can
    // authenticate.
    let total =
        match seal_record_current(&mut s.sessions[idx], CT_ALERT, alert_body.len(), &mut rec) {
            Some(t) => t,
            None => return,
        };
    match emit_record(s, idx, rec.as_ptr(), total) {
        EmitOutcome::Blocked if keep && s.sessions[idx].tx_stall_len == 0 => {
            // Kept as the session's next record, written before anything
            // else of it (`flush_tx_stall`).
            let sess = &mut s.sessions[idx];
            sess.tx_stall[..total].copy_from_slice(&rec[..total]);
            sess.tx_stall_len = total as u16;
        }
        // Alerts are advisory (RFC 8446 §6): one with no room is dropped,
        // its sequence taken back so the records after it still open.
        EmitOutcome::Blocked => unseal_unsent(&mut s.sessions[idx]),
        EmitOutcome::Sent | EmitOutcome::Held => {}
        // The sequence has moved past a record that will never be written.
        EmitOutcome::Failed => s.sessions[idx].state = SessionState::Error,
    }
}

// ============================================================================
// Net protocol frame helpers
// ============================================================================

/// Read a net_proto frame header from a channel.
/// Frame format: [msg_type: u8] [len: u16 LE]
/// Returns (msg_type, payload_len). (0, 0) if no complete header.
/// Read net_proto frame header only (type + length). Payload is read
/// separately because TLS needs to route it to the correct session buffer.
/// A `CMD_CURSOR_DELIVERED` whose header was read from clear_in:
/// `[conn_id][consumer_cursor u64][in_bytes u64]`, the consumer has
/// consumed the stream's first `in_bytes` clear bytes and stands at its
/// cursor there. Any other length is ignored.
unsafe fn take_delivered(s: &mut TlsState, payload_len: u16) {
    let sys = &*s.syscalls;
    let pl = payload_len as usize;
    let mut cb = [0u8; stream_cursor::DELIVERED_LEN];
    let rd = pl.min(cb.len());
    if rd > 0 {
        (sys.channel_read)(s.clear_in, cb.as_mut_ptr(), rd);
    }
    if pl > rd {
        tls_discard(sys, s.clear_in, pl - rd);
        return;
    }
    if let Some((conn, cursor, in_bytes)) = stream_cursor::delivered_parts(&cb[..rd]) {
        let si = find_session_by_conn_id(s, conn);
        if si >= 0 && s.sessions[si as usize].clear_flags & flag::CURSORS != 0 {
            note_consumed(s, si as usize, cursor, in_bytes);
        }
    }
}

/// Whether the frame at the head of `clear_in` belongs to a session with a
/// stalled record. Peeked, not read: the frame stays. Every clear-side frame
/// names its connection first, and all of them wait behind the stalled
/// record — more data would overtake it, and a consumer acknowledgement
/// (`CMD_CURSOR_DELIVERED`) names bytes whose answer that record may be:
/// mirrored ahead of it, the standby would resume past a request whose
/// answer died unmirrored here.
unsafe fn head_session_stalled(s: &TlsState) -> bool {
    let sys = &*s.syscalls;
    let mut head = [0u8; 5];
    if (sys.channel_peek)(s.clear_in, head.as_mut_ptr(), 5) < 5 {
        return false;
    }
    let si = find_session_by_conn_id(s, u16::from_le_bytes([head[3], head[4]]));
    si >= 0 && s.sessions[si as usize].tx_stall_len > 0
}

/// Whether the frame at the head of `cipher_in` adds nothing to `clear_out`
/// in being read, so that it may be while a control frame is still owed
/// there (`clear_owed`): records for a session, whose plaintext waits its
/// turn, and what the transport says of a connection a session holds. A
/// cleartext passthrough's frames all go on to its consumer; an opening, a
/// close, an error and a bound are each told it.
unsafe fn cipher_in_head_quiet(s: &TlsState) -> bool {
    match head_frame(s, s.cipher_in) {
        Some((
            NET_MSG_DATA | NET_MSG_RETX_ACK | NET_MSG_RETX_REQUEST | NET_MSG_CREDIT | NET_MSG_PEER
            | NET_MSG_TRACE_CTX,
            conn_id,
        )) => !is_passthrough(s, conn_id),
        _ => false,
    }
}

/// The same of `clear_in`: a consumer's bytes, its acknowledgements and its
/// close are not answered on `clear_out`; a bind and a dial may be.
unsafe fn clear_in_head_quiet(s: &TlsState) -> bool {
    matches!(
        head_frame(s, s.clear_in),
        Some((
            NET_CMD_SEND | NET_CMD_DELIVERED | NET_CMD_CLOSE | ss::CMD_SESSION_CONFIRM,
            _
        ))
    )
}

/// The net_proto header at the head of `chan`, consumed; `(0, 0)` when the
/// channel is empty. A channel write is one whole record or nothing
/// (`kernel::ipc::channel`), so a header that is there is whole, and the
/// payload it announces is there behind it.
unsafe fn tls_read_header(sys: &SyscallTable, chan: i32) -> (u8, u16) {
    let mut hdr = [0u8; 3];
    let n = (sys.channel_read)(chan, hdr.as_mut_ptr(), 3);
    if n < 3 {
        return (0, 0);
    }
    let p = hdr.as_ptr();
    let msg_type = *p;
    let payload_len = (*p.add(1) as u16) | ((*p.add(2) as u16) << 8);
    (msg_type, payload_len)
}

/// Seal `remaining` clear bytes of the current `CMD_SEND` on `clear_in`
/// into application records for session `idx` and write them to
/// `cipher_out`, one record per command.
///
/// False when the record could not be written: it is kept in the
/// session's `tx_stall` and the frame's unread bytes stay at the head of
/// `clear_in` (`clear_left`, keyed by the connection), both resumed on a
/// later step before anything else is read, so a writer faster than the
/// network is held back rather than failing the session. True otherwise,
/// including when the session failed and the rest of the frame was
/// discarded.
unsafe fn seal_clear(s: &mut TlsState, idx: usize, mut remaining: usize) -> bool {
    let sys = &*s.syscalls;
    while remaining > 0 {
        // Our own keys retire at the sequence limit: the KeyUpdate goes
        // before the next record, and the frame waits while it cannot.
        if s.sessions[idx].write_keys.seq >= KEY_UPDATE_SEQ_LIMIT {
            match send_key_update(s, idx, KEY_UPDATE_NOT_REQUESTED) {
                EmitOutcome::Sent | EmitOutcome::Held => {}
                EmitOutcome::Blocked => {
                    s.clear_left = remaining as u16;
                    s.clear_left_conn = s.sessions[idx].conn_id;
                    return false;
                }
                EmitOutcome::Failed => {
                    s.sessions[idx].state = SessionState::Error;
                    s.sessions[idx].err_site = 57;
                    s.last_err_site = 57;
                    tls_discard(sys, s.clear_in, remaining);
                    return true;
                }
            }
        }
        let dtls = s.sessions[idx].driver.dtls;
        let record_max = s.sessions[idx].send_record_max as usize;
        if dtls && remaining > record_max.min(DTLS_APP_PLAINTEXT_MAX) {
            // A datagram consumer sends messages, one record each: one
            // past the record the peer takes is dropped whole, and counted.
            s.dgram_oversize_dropped = s.dgram_oversize_dropped.wrapping_add(1);
            tls_discard(sys, s.clear_in, remaining);
            return true;
        }
        if dtls && s.sessions[idx].aead_on == AEAD_DGRAM_SEAL {
            // The message before is still being sealed.
            s.clear_left = remaining as u16;
            s.clear_left_conn = s.sessions[idx].conn_id;
            return false;
        }
        // A stream record carries what the step's meter can seal now; a
        // datagram message is one record whatever it costs, sealed over
        // steps when the meter cannot hold it (a DTLS record's number mask
        // is a further ChaCha20 block).
        let rd = if dtls {
            remaining
        } else {
            remaining.min(record_max).min(record_content_now(s, 0))
        };
        if rd == 0 {
            s.clear_left = remaining as u16;
            s.clear_left_conn = s.sessions[idx].conn_id;
            return false;
        }
        let text = if dtls { rd + 1 + 64 } else { rd + 1 };
        let unit = record_unit(s, text);
        if dtls && unit == RecordUnit::Job {
            return dgram_seal_begin(s, idx, rd);
        }
        if unit != RecordUnit::Run {
            // The step's share is spent: the frame's unread bytes wait at
            // the head of `clear_in`, resumed first on a later step.
            s.clear_left = remaining as u16;
            s.clear_left_conn = s.sessions[idx].conn_id;
            return false;
        }
        // Plaintext is read straight into the wire-record buffer and
        // sealed in place.
        let mut rec = [0u8; WIRE_RECORD_MAX];
        (sys.channel_read)(s.clear_in, rec.as_mut_ptr().add(5), rd);
        let sess = &mut s.sessions[idx];
        sess.wh.clear_total = sess.wh.clear_total.wrapping_add(rd as u64);
        let total = match seal_record_current(sess, CT_APPLICATION_DATA, rd, &mut rec) {
            Some(t) => t,
            None => {
                // No record was produced and the AEAD seq did not move,
                // so nothing is on the wire to desync. The session
                // cannot continue: there is no rekey path.
                let msg: &[u8] = b"[tls] record encrypt refused; session->Error";
                dev_log(sys, 3, msg.as_ptr(), msg.len());
                s.sessions[idx].state = SessionState::Error;
                s.sessions[idx].err_site = 2;
                s.last_err_site = 2;
                tls_discard(sys, s.clear_in, remaining - rd);
                return true;
            }
        };
        match emit_record(s, idx, rec.as_ptr(), total) {
            EmitOutcome::Sent | EmitOutcome::Held => remaining -= rd,
            // A datagram the channel had no room for is lost, as the
            // network might have lost it; the sequence it took stays
            // spent.
            EmitOutcome::Blocked if dtls => remaining -= rd,
            EmitOutcome::Blocked => {
                // The AEAD seq has moved: this record is the next one the
                // peer expects, so it is kept and written first.
                let sess = &mut s.sessions[idx];
                sess.tx_stall[..total].copy_from_slice(&rec[..total]);
                sess.tx_stall_len = total as u16;
                s.clear_left = (remaining - rd) as u16;
                s.clear_left_conn = sess.conn_id;
                return false;
            }
            EmitOutcome::Failed => {
                // The AEAD seq has moved and the record cannot be held:
                // fail the session loudly rather than desync the peer.
                let msg: &[u8] = b"[tls] record not emitted; session->Error";
                dev_log(sys, 3, msg.as_ptr(), msg.len());
                s.sessions[idx].state = SessionState::Error;
                s.sessions[idx].err_site = 3;
                s.last_err_site = 3;
                tls_discard(sys, s.clear_in, remaining - rd);
                return true;
            }
        }
    }
    true
}

/// Take `remaining` clear bytes of the `CMD_SEND` at the head of `clear_in`
/// for session `idx`: staged on a stream granted CREDIT, sealed as they are
/// read on any other. As `seal_clear` answers.
unsafe fn take_clear(s: &mut TlsState, idx: usize, remaining: usize) -> bool {
    if credited(&s.sessions[idx]) {
        stage_clear(s, idx, remaining)
    } else {
        seal_clear(s, idx, remaining)
    }
}

/// Take clear bytes into the stage of a stream granted CREDIT, sealing what
/// can go. A consumer within its limit is always taken whole; one past it
/// waits, and the lane with it, as `seal_clear` holds it.
unsafe fn stage_clear(s: &mut TlsState, idx: usize, mut remaining: usize) -> bool {
    let sys = &*s.syscalls;
    loop {
        let sess = &mut s.sessions[idx];
        let open = usize::from(sess.tx_open);
        let n = remaining.min(STAGE_MAX.saturating_sub(open));
        if n > 0 {
            let at = &mut sess.tx_stall[open..][..n];
            (sys.channel_read)(s.clear_in, at.as_mut_ptr(), n);
            sess.tx_open += n as u16;
            remaining -= n;
        }
        let went = flush_staged(s, idx);
        if remaining == 0 {
            return true;
        }
        if s.sessions[idx].state != SessionState::Ready {
            tls_discard(sys, s.clear_in, remaining);
            return true;
        }
        if !went {
            s.clear_left = remaining as u16;
            s.clear_left_conn = s.sessions[idx].conn_id;
            return false;
        }
    }
}

/// The cipher side takes more of session `idx` than it did: what is staged
/// goes now, so the consumer hears its new limit ahead of the data behind
/// the frame that moved it.
unsafe fn stage_room_moved(s: &mut TlsState, idx: usize) {
    if s.sessions[idx].tx_open > 0 && s.sessions[idx].state == SessionState::Ready {
        flush_staged(s, idx);
    }
}

/// Seal and write every stage that can go, and finish the closes that
/// waited on one. Whether anything moved.
unsafe fn flush_stages(s: &mut TlsState) -> bool {
    s.stage_unmetered = false;
    let mut moved = false;
    let mut idx = 0;
    while idx < s.sessions.len() {
        if s.sessions[idx].local_close & LOCAL_CLOSE_DRAIN != 0 {
            moved |= close_drain_step(s, idx);
        } else if s.sessions[idx].tx_open > 0 && s.sessions[idx].state == SessionState::Ready {
            moved |= flush_staged(s, idx);
        }
        idx += 1;
    }
    moved
}

/// Seal what session `idx` has staged into records, as far as the cipher
/// side takes them; whether any went. The rest stays plaintext, so nothing
/// sealed ever waits: an alert or a KeyUpdate goes out past it, in room the
/// application's records leave (`WIRE_RESERVE`).
unsafe fn flush_staged(s: &mut TlsState, idx: usize) -> bool {
    let went = seal_staged(s, idx);
    if went == 0 {
        return false;
    }
    let sess = &mut s.sessions[idx];
    let open = usize::from(sess.tx_open);
    sess.tx_stall.copy_within(went..open, 0);
    sess.tx_open = (open - went) as u16;
    true
}

/// `flush_staged`'s records, from the head of the stage: how many of its
/// bytes went, which the caller takes out of it.
// Its kilobytes of staging stay off the step's frame until it is called.
#[inline(never)]
unsafe fn seal_staged(s: &mut TlsState, idx: usize) -> usize {
    let sys = &*s.syscalls;
    let mut went = 0usize;
    let mut rec = [0u8; WIRE_RECORD_MAX];
    loop {
        let open = usize::from(s.sessions[idx].tx_open).saturating_sub(went);
        if open == 0 {
            return went;
        }
        // Our own keys retire at the sequence limit: the KeyUpdate goes
        // before the next record.
        if s.sessions[idx].write_keys.seq >= KEY_UPDATE_SEQ_LIMIT {
            match send_key_update(s, idx, KEY_UPDATE_NOT_REQUESTED) {
                EmitOutcome::Sent | EmitOutcome::Held => {}
                EmitOutcome::Blocked => return went,
                EmitOutcome::Failed => {
                    stage_failed(s, idx, 57);
                    return went;
                }
            }
        }
        let sess = &s.sessions[idx];
        let whole = open.min(usize::from(sess.send_record_max));
        let room = wire_room(sess)
            .saturating_sub(RECORD_HEADER_LEN + AEAD_EXPANSION + WIRE_RESERVE)
            .min(whole);
        if room < whole.min(STAGE_RECORD_MIN) {
            return went;
        }
        // Asked before the seal, which a full channel would waste; the
        // question arms the wake for its room.
        let writable = dev_channel_writable(sys, s.cipher_out);
        if writable >= 0
            && (writable as usize)
                < NET_FRAME_HDR + CONN_ID_LEN + RECORD_HEADER_LEN + AEAD_EXPANSION + room
        {
            return went;
        }
        let rd = room.min(record_content_now(s, 0));
        if rd == 0 || record_unit(s, rd + 1) != RecordUnit::Run {
            s.stage_unmetered = true;
            return went;
        }
        let sess = &mut s.sessions[idx];
        rec[RECORD_HEADER_LEN..RECORD_HEADER_LEN + rd]
            .copy_from_slice(&sess.tx_stall[went..went + rd]);
        let Some(total) = seal_record_current(sess, CT_APPLICATION_DATA, rd, &mut rec) else {
            stage_failed(s, idx, 2);
            return went;
        };
        sess.wh.clear_total = sess.wh.clear_total.wrapping_add(rd as u64);
        match emit_record(s, idx, rec.as_ptr(), total) {
            EmitOutcome::Sent | EmitOutcome::Held => went += rd,
            EmitOutcome::Blocked => {
                let sess = &mut s.sessions[idx];
                sess.wh.clear_total = sess.wh.clear_total.wrapping_sub(rd as u64);
                unseal_unsent(sess);
                return went;
            }
            EmitOutcome::Failed => {
                stage_failed(s, idx, 3);
                return went;
            }
        }
    }
}

/// A staged stream that cannot be sealed on: the session fails, and the
/// step tells its peer and its consumer.
unsafe fn stage_failed(s: &mut TlsState, idx: usize, site: u16) {
    let msg: &[u8] = b"[tls] staged record not sealed; session->Error";
    dev_log(&*s.syscalls, 3, msg.as_ptr(), msg.len());
    s.sessions[idx].state = SessionState::Error;
    s.sessions[idx].err_site = site;
    s.last_err_site = site;
}

/// The close of a stream its consumer is done with (`LOCAL_CLOSE_DRAIN`):
/// what it was handed first, then the close_notify and the transport's
/// close, and its seat is free. Reset once `close_due_ms` passes, for a
/// peer that reads nothing. Whether anything moved.
unsafe fn close_drain_step(s: &mut TlsState, idx: usize) -> bool {
    let sys = &*s.syscalls;
    let went = s.sessions[idx].tx_open > 0 && flush_staged(s, idx);
    if s.sessions[idx].state != SessionState::Closing {
        return true;
    }
    let late = dev_millis(sys) >= s.sessions[idx].close_due_ms;
    if s.sessions[idx].tx_open > 0 && !late {
        return went;
    }
    // Both frames, or neither yet: a close the transport never hears of
    // leaves the connection open under an id no one here holds.
    const ALERT_FRAME: usize = NET_FRAME_HDR + CONN_ID_LEN + RECORD_HEADER_LEN + AEAD_EXPANSION + 2;
    const CLOSE_FRAME: usize = NET_FRAME_HDR + net_proto::CLOSE_LEN;
    let writable = dev_channel_writable(sys, s.cipher_out);
    if writable >= 0 && (writable as usize) < ALERT_FRAME + CLOSE_FRAME {
        return went;
    }
    let conn_id = s.sessions[idx].conn_id;
    s.free_cmd_close = s.free_cmd_close.wrapping_add(1);
    if s.sessions[idx].tx_open > 0 {
        s.sessions[idx].reset();
        transport_close(s, conn_id, &[net_proto::CLOSE_ABORT]);
    } else {
        send_alert(s, idx, ALERT_CLOSE_NOTIFY, false);
        s.sessions[idx].reset();
        transport_close(s, conn_id, &HOW_ORDERLY);
    }
    true
}

/// Tell the consumer of a stream granted CREDIT how far it may send:
/// `STAGE_MAX` past what has been sealed and written on. First with the
/// stream's announcement; then once a quarter of that has gone, and when
/// everything taken has. A report `clear_out` has no room for goes later,
/// and ahead of the data that follows it (`drain_clear_record`): a consumer
/// that must write before it can read on finds its limit first.
unsafe fn report_credit(s: &mut TlsState, idx: usize) {
    let sess = &s.sessions[idx];
    if s.clear_owed_len > 0
        || !credited(sess)
        || sess.state != SessionState::Ready
        || sess.held_msg_type != 0
        || sess.peer_pending
        || sess.cont.resumed_owed
        || (sess.trace_ctx_pending && !sess.credit_told)
    {
        return;
    }
    let limit = (sess.wh.clear_total as u32).wrapping_add(STAGE_MAX as u32);
    let moved = limit.wrapping_sub(sess.tx_told) as usize;
    if sess.credit_told && (moved == 0 || (moved < STAGE_MAX / 4 && sess.tx_open > 0)) {
        return;
    }
    let conn_id = sess.conn_id;
    let l = limit.to_le_bytes();
    if tls_write_or_count(s, s.clear_out, NET_MSG_CREDIT, conn_id, l.as_ptr(), 4) {
        let sess = &mut s.sessions[idx];
        sess.tx_told = limit;
        sess.credit_told = true;
    }
}

/// Write a net_proto frame with conn_id prefix, atomically.
/// Frame: `[msg_type: u8][len: u16 LE][conn_id: u16 LE][data...]`
/// len = 2 + data_len (conn_id + payload bytes)
/// Assembled in scratch buffer and written in a single channel_write to
/// prevent split-read issues on byte-stream FIFO channels.
#[must_use = "may fail under backpressure; fail the session or use tls_write_or_count for best-effort sends"]
unsafe fn tls_write_frame(
    sys: &SyscallTable,
    chan: i32,
    msg_type: u8,
    conn_id: u16,
    data: *const u8,
    data_len: u16,
    scratch: &mut [u8; NET_SCRATCH_SIZE],
) -> bool {
    let total_payload = 2u16 + data_len; // conn_id (u16 LE) + data
    let frame_len = 3 + total_payload as usize;
    if frame_len > NET_SCRATCH_SIZE {
        // Frame larger than the per-write scratch; chunk in the
        // caller. False makes the loss visible.
        return false;
    }
    let cb = conn_id.to_le_bytes();
    *scratch.as_mut_ptr() = msg_type;
    *scratch.as_mut_ptr().add(1) = total_payload as u8;
    *scratch.as_mut_ptr().add(2) = (total_payload >> 8) as u8;
    *scratch.as_mut_ptr().add(3) = cb[0];
    *scratch.as_mut_ptr().add(4) = cb[1];
    if data_len > 0 && !data.is_null() {
        core::ptr::copy_nonoverlapping(data, scratch.as_mut_ptr().add(5), data_len as usize);
    }
    // `channel_write` is atomic-or-nothing: returns frame_len on
    // success, 0 on backpressure. A silent loss would advance the
    // peer's expected AEAD seq into a permanent mismatch — surface it.
    let n = (sys.channel_write)(chan, scratch.as_ptr(), frame_len);
    n as usize == frame_len
}

/// Best-effort `tls_write_frame`: on failure, bumps the periodic
/// `frame_write_dropped` counter and returns false. Use for sends
/// where the peer / HTTP consumer can recover by timeout
/// (close notifications, alerts, CMD_BIND pass-through).
unsafe fn tls_write_or_count(
    s: &mut TlsState,
    chan: i32,
    msg_type: u8,
    conn_id: u16,
    data: *const u8,
    data_len: u16,
) -> bool {
    let sys = &*s.syscalls;
    let ok = tls_write_frame(
        sys,
        chan,
        msg_type,
        conn_id,
        data,
        data_len,
        &mut s.net_scratch,
    );
    if !ok {
        s.frame_write_dropped = s.frame_write_dropped.wrapping_add(1);
    }
    ok
}

/// Retain `n` bytes of encrypted record in the session's retransmit buffer,
/// on a connection the transport granted RETX: it holds no copy of the bytes
/// it sends, so this window is the only one, and once it is anchored a
/// record is not written until it fits (`write_record_now`). A connection
/// not granted RETX is retransmitted by its transport, and nothing is kept.
unsafe fn retx_push(sess: &mut TlsSession, rec: *const u8, n: u16) {
    if !retains(sess) {
        return;
    }
    let rec = core::slice::from_raw_parts(rec, usize::from(n));
    retx_push_window(
        &mut sess.retx_buf,
        &mut sess.retx_len,
        &mut sess.retx_base_seq,
        rec,
    );
    // A window holding only this record (or nothing) restarted on it.
    if sess.retx_len == 0 || sess.retx_len == n {
        sess.retx_head = 0;
    }
}

/// Drop bytes up to `acked_seq` from the session's retransmit buffer.
/// The first ACK for this connection anchors `retx_base_seq` in sequence
/// space (`retx_slide`) — IP supplies the absolute TCP sequence number
/// and the stream's first.
unsafe fn retx_ack(sess: &mut TlsSession, acked_seq: u32, isn: u32) {
    let base = if sess.retx_seq_anchored {
        sess.retx_base_seq
    } else {
        isn.wrapping_add(sess.retx_base_seq)
    };
    let d = acked_seq.wrapping_sub(base);
    if d != 0 && d <= u32::from(sess.retx_len) {
        sess.retx_head = retx_head_after(
            &sess.retx_buf[..usize::from(sess.retx_len)],
            sess.retx_head,
            d as usize,
        );
        // The peer's transport moved: what the record ceiling holds back
        // may go (`continuity::strict_tx_room`).
        sess.cont.txrec_since_ms = 0;
    }
    retx_slide(
        &mut sess.retx_buf,
        &mut sess.retx_len,
        &mut sess.retx_base_seq,
        &mut sess.retx_seq_anchored,
        acked_seq,
        isn,
    );
}

/// Resend retained ciphertext from `from_seq` (`MSG_RETX_REQUEST`): up to one
/// segment of it, as `CMD_RETX_RESEND` `[seq][bytes]`, which `ip` sends at
/// those sequence numbers rather than as new data. One segment is what one
/// retransmission request sends; `ip` asks again for the next hole on each
/// partial acknowledgement.
// Its staging stays off the step's frame until it is called.
#[inline(never)]
unsafe fn retx_replay(s: &mut TlsState, idx: usize, from_seq: u32) {
    let (offset, len) = {
        let sess = &s.sessions[idx];
        if !sess.retx_seq_anchored {
            return;
        }
        let off = from_seq.wrapping_sub(sess.retx_base_seq);
        if off >= sess.retx_len as u32 {
            return;
        }
        (off as usize, sess.retx_len as usize)
    };
    let bytes = (len - offset).min(RESEND_MAX);
    let mut local = [0u8; 4 + RESEND_MAX];
    local[..4].copy_from_slice(&from_seq.to_le_bytes());
    core::ptr::copy_nonoverlapping(
        s.sessions[idx].retx_buf.as_ptr().add(offset),
        local.as_mut_ptr().add(4),
        bytes,
    );
    let conn_id = s.sessions[idx].conn_id;
    // Best-effort: replaying already-encrypted ciphertext, no
    // AEAD seq to keep in sync. TCP's RTO will retry on drop.
    if tls_write_or_count(
        s,
        s.cipher_out,
        NET_CMD_RESEND,
        conn_id,
        local.as_ptr(),
        (4 + bytes) as u16,
    ) {
        s.retx_resent = s.retx_resent.wrapping_add(1);
    }
}

/// Write a raw net_proto frame (no conn_id prefix — used for pass-through).
/// Payload must already be in a buffer that can be prepended with a 3-byte
/// header. Uses a stack buffer to assemble atomically.
/// Returns true iff the full frame was written to `chan` (used to gate pending
/// connect state on a successful upstream write).
unsafe fn tls_write_raw_frame(
    sys: &SyscallTable,
    chan: i32,
    msg_type: u8,
    payload: *const u8,
    payload_len: u16,
) -> bool {
    let frame_len = 3 + payload_len as usize;
    let mut frame = [0u8; 256];
    if frame_len > 256 {
        return false;
    }
    frame[0] = msg_type;
    frame[1] = payload_len as u8;
    frame[2] = (payload_len >> 8) as u8;
    if payload_len > 0 && !payload.is_null() {
        core::ptr::copy_nonoverlapping(payload, frame.as_mut_ptr().add(3), payload_len as usize);
    }
    (sys.channel_write)(chan, frame.as_ptr(), frame_len) == frame_len as i32
}

/// Discard bytes from a channel.
/// Append up to `len` bytes of the frame at the head of `cipher_in` to a
/// handshaking session's record buffer. Returns the bytes taken, which is
/// less than `len` only when the buffer is full.
unsafe fn hs_append_from_channel(s: &mut TlsState, idx: usize, len: usize) -> usize {
    let sys = &*s.syscalls;
    let mut taken = 0usize;
    while taken < len {
        let (tail, space) = s.sessions[idx].recv_tail();
        if space == 0 {
            break;
        }
        let want = if len - taken < space {
            len - taken
        } else {
            space
        };
        let got = (sys.channel_read)(s.cipher_in, tail, want);
        // A byte FIFO returns what is available, up to `want`; advance by
        // what it wrote.
        if got <= 0 {
            break;
        }
        #[expect(clippy::cast_sign_loss, reason = "guarded > 0 above")]
        let n = got as usize;
        s.sessions[idx].recv_len += n;
        taken += n;
        continuity_after_recv_append(s, idx, n);
    }
    taken
}

/// Absorb the pending frame tail. Returns true once it is gone — taken,
/// relayed, or discarded because its session is no longer handshaking — and
/// false while the record buffer, or a passthrough's `clear_out`, is still
/// full.
unsafe fn absorb_pending_frame(s: &mut TlsState) -> bool {
    let left = s.hs_pending_left as usize;
    let conn_id = s.hs_pending_conn;
    if is_passthrough(s, conn_id) {
        let (from, to) = (s.cipher_in, s.clear_out);
        let taken = passthrough_relay(s, from, to, NET_MSG_DATA, conn_id, left);
        s.hs_pending_left = (left - taken) as u32;
        return s.hs_pending_left == 0;
    }
    let si = find_session_by_conn_id(s, conn_id);
    if si < 0 {
        tls_discard(&*s.syscalls, s.cipher_in, left);
        s.hs_pending_left = 0;
        return true;
    }
    let idx = si as usize;
    match s.sessions[idx].state {
        SessionState::Handshaking => {
            let taken = hs_append_from_channel(s, idx, left);
            s.hs_pending_left = (left - taken) as u32;
            // A full record buffer behind a handshake that made no progress
            // on its last step will not drain: this session has nothing to
            // take its bytes with, and the lane is not held for it.
            if s.hs_pending_left > 0
                && s.sessions[idx].recv_len == RECV_BUF_SIZE
                && s.sessions[idx].hs_idle_steps > 0
            {
                let sys = &*s.syscalls;
                let msg: &[u8] = b"[tls] handshake buffer full and idle; session->Error";
                dev_log(sys, 2, msg.as_ptr(), msg.len());
                s.sessions[idx].state = SessionState::Error;
                s.sessions[idx].err_site = 54;
                s.last_err_site = 54;
                tls_discard(sys, s.cipher_in, s.hs_pending_left as usize);
                s.hs_pending_left = 0;
                return true;
            }
            s.hs_pending_left == 0
        }
        // The handshake completed while its tail was still in the channel,
        // so what is left is the first APPLICATION record and not handshake
        // leftovers: a peer is free to put its last flight and its first
        // response bytes in one segment, and they then arrive in one frame.
        // Discarding them here drops the head of the response and desyncs
        // every record after it — which surfaces as a decrypt failure on a
        // connection that handshook cleanly, and only for responses large
        // enough to have shared that frame.
        SessionState::Ready => {
            let taken = ready_feed_from_channel(s, idx, left);
            s.hs_pending_left = (left - taken) as u32;
            s.hs_pending_left == 0
        }
        // Closing, Closed, Error, or a slot that never reached the
        // handshake: nothing can consume these bytes.
        _ => {
            tls_discard(&*s.syscalls, s.cipher_in, left);
            s.hs_pending_left = 0;
            true
        }
    }
}

unsafe fn tls_discard(sys: &SyscallTable, chan: i32, mut count: usize) {
    let mut discard = [0u8; 64];
    while count > 0 {
        let chunk = if count < 64 { count } else { 64 };
        (sys.channel_read)(chan, discard.as_mut_ptr(), chunk);
        count -= chunk;
    }
}

/// Feed up to `len` ciphertext bytes waiting on `cipher_in` into a Ready
/// session's `recv_buf`, decrypting and forwarding records as they complete so
/// buffer space frees mid-frame. Answers how many bytes it actually consumed.
///
/// More bytes than the remaining space are NOT silently truncated — that
/// desyncs the record stream and loses bytes. The loop drains them through
/// repeated decrypt passes; a buffer held full by a record waiting on the
/// clear consumer parks the rest in the channel, and only a single record
/// that can never fit (> `RECV_BUF_SIZE`) fails the session, loudly.
///
/// A byte FIFO returns what is available, up to what was asked for, so a
/// producer caught mid-write yields a short read. The caller parks the
/// difference as the pending tail rather than treating the frame as consumed:
/// the bytes after a partial payload are the rest of that payload, and reading
/// them as a frame header desyncs the channel for the life of the connection.
unsafe fn ready_feed_from_channel(s: &mut TlsState, idx: usize, len: usize) -> usize {
    let sys = &*s.syscalls;
    let mut remaining = len;
    loop {
        let (tail, space) = s.sessions[idx].recv_tail();
        let to_read = if remaining < space { remaining } else { space };
        let mut short = false;
        if to_read > 0 {
            let got = (sys.channel_read)(s.cipher_in, tail, to_read);
            let got = if got > 0 { got as usize } else { 0 };
            if got > 0 {
                s.sessions[idx].recv_len += got;
                remaining -= got;
                continuity_after_recv_append(s, idx, got);
            }
            short = got < to_read;
        }
        // Drain every complete record currently buffered (one per call).
        loop {
            let before = s.sessions[idx].recv_len;
            try_decrypt_forward(s, idx);
            if s.sessions[idx].recv_len == before || s.sessions[idx].state != SessionState::Ready {
                break;
            }
        }
        if s.sessions[idx].state != SessionState::Ready {
            if remaining > 0 {
                tls_discard(sys, s.cipher_in, remaining);
                remaining = 0;
            }
            break;
        }
        if remaining == 0 || short {
            break;
        }
        if s.sessions[idx].recv_len == RECV_BUF_SIZE {
            // Full, but WHY it is full decides what this is.
            if s.clear_pending_len > 0
                || announce_owed(&s.sessions[idx])
                || continuity_rx_waiting(&s.sessions[idx])
            {
                // A record is waiting on the clear consumer, so nothing
                // could be drained and the buffer filled behind it. That is
                // back pressure: leave the rest of the frame in the channel
                // as the pending tail and come back when the consumer has
                // read. Failing here would kill a connection for the
                // ordinary reason that a big response outran its reader.
                break;
            }
            // Nothing is holding the buffer and still no space freed: the
            // record at its head exceeds RECV_BUF_SIZE and can never
            // decrypt. Fail the session rather than corrupt the stream.
            let head = s.sessions[idx].recv_ptr();
            let rec_len = ((*head.add(3) as usize) << 8) | (*head.add(4) as usize);
            log_record_overflow(sys, rec_len);
            tls_discard(sys, s.cipher_in, remaining);
            remaining = 0;
            s.sessions[idx].state = SessionState::Error;
            s.sessions[idx].err_site = 1;
            s.last_err_site = 1;
            break;
        }
    }
    len - remaining
}

/// Push what is left of the decrypted record in `record_scratch` to the
/// clear side, from `*off`, in `MSG_DATA` frames no larger than
/// `clear_out`'s record bound (`CLEAR_OUT_MAX_RECORD`), which every consumer
/// wired to it accepts. Answers whether it all went.
///
/// Advances `*off` by what was taken, so a caller that is held can resume at
/// exactly the byte the consumer stopped at. A chunk the channel will not
/// take stops the loop with `*off` on that chunk's first byte: the chunk is
/// neither partially written nor written twice, because `tls_write_frame`
/// writes a frame whole or not at all.
unsafe fn drain_clear_record(
    s: &mut TlsState,
    idx: usize,
    conn_id: u16,
    off: &mut usize,
    pt_len: usize,
) -> bool {
    let sys = &*s.syscalls;
    let ct_ptr = core::ptr::addr_of_mut!(s.record_scratch) as *mut u8;
    const CLEAR_FWD_CHUNK: usize = net_proto::data_capacity(CLEAR_OUT_MAX_RECORD);
    report_credit(s, idx);
    while *off < pt_len {
        let chunk = (pt_len - *off).min(CLEAR_FWD_CHUNK);
        // The kept control frame goes before anything else (`clear_owed`).
        let sent = s.clear_owed_len == 0
            && tls_write_frame(
                sys,
                s.clear_out,
                NET_MSG_DATA,
                conn_id,
                ct_ptr.add(*off),
                chunk as u16,
                &mut s.net_scratch,
            );
        if !sent {
            // The consumer has no room this step. Counted so a heartbeat
            // shows the pressure; the session is untouched.
            s.frame_write_dropped = s.frame_write_dropped.wrapping_add(1);
            return false;
        }
        *off += chunk;
        // Decrypted bytes handed to the clear consumer. Comparable with
        // `[http] tlm rx` across the edge.
        s.clear_out_bytes = s.clear_out_bytes.wrapping_add(4 + chunk as u32);
    }
    true
}

/// Try to decrypt a complete TLS record from a Ready session's recv_buf
/// and forward the plaintext as MSG_DATA to clear_out.
unsafe fn try_decrypt_forward(s: &mut TlsState, idx: usize) {
    // Nothing the peer sent goes up before what announces the stream.
    if announce_owed(&s.sessions[idx]) {
        return;
    }
    // An activated standby's worker gets the deliveries it never consumed
    // first: nothing newer is opened for that session until they are out.
    if redelivery_pending(s, idx) {
        return;
    }
    // A record still going out owns `record_scratch`, which is module-wide.
    // Finish it before anything else is decrypted — and leave another
    // session's buffer alone entirely while it is held, so that session
    // stops decrypting too and its ciphertext accumulates instead.
    if s.clear_pending_len > 0 {
        if s.clear_pending_idx as usize != idx
            || s.sessions[idx].conn_id != s.clear_pending_conn
            || s.sessions[idx].cont.rx_held()
        {
            return;
        }
        let mut off = s.clear_pending_off;
        let pt_len = s.clear_pending_len;
        let conn_id = s.clear_pending_conn;
        if drain_clear_record(s, idx, conn_id, &mut off, pt_len) {
            s.clear_pending_len = 0;
            s.clear_pending_off = 0;
            note_delivered(s, idx, pt_len);
        } else {
            s.clear_pending_off = off;
            return;
        }
    }
    let sys = &*s.syscalls;
    // Raw pointer to the decrypt scratch, taken before the session
    // borrow: `record_scratch` and `sessions` are disjoint fields.
    let ct_ptr = core::ptr::addr_of_mut!(s.record_scratch) as *mut u8;
    let sess = &mut s.sessions[idx];

    if sess.recv_len < 5 {
        return;
    }

    let head = sess.recv_ptr();
    let rec_type = *head;
    let legacy_version = [*head.add(1), *head.add(2)];
    let rec_len = ((*head.add(3) as usize) << 8) | (*head.add(4) as usize);
    // The session is Ready, so the compatibility ChangeCipherSpec
    // window has closed and every record must be authenticated. Any
    // other outer type — CCS included — fails the session, as does a
    // length past what a protected record may carry (RFC 8446 §5.2) or
    // what this buffer can hold. Returning without consuming would leave
    // the record at the head of the buffer and wedge the parser on it for
    // the life of the connection.
    if rec_type != CT_APPLICATION_DATA
        || !legacy_version_ok(&legacy_version)
        || rec_len > MAX_CIPHERTEXT
        || 5 + rec_len > RECV_BUF_SIZE
    {
        if rec_type == CT_APPLICATION_DATA && legacy_version_ok(&legacy_version) {
            log_record_overflow(&*s.syscalls, rec_len);
        }
        sess.state = SessionState::Error;
        sess.err_site = 43;
        s.last_err_site = 43;
        return;
    }
    if sess.recv_len < 5 + rec_len {
        return;
    }
    // Receive horizon: under the planned profile the consumption is
    // mirrored here; under the strict one the record waits here only for
    // the session's previous inbound horizon, and is mirrored once opened.
    // A record whose open is under way has passed it.
    if s.sessions[idx].aead_on == AEAD_NONE && !continuity_rx_gate(s, idx, rec_len) {
        return;
    }
    // Opened in place, then its plaintext moved to the state-resident
    // scratch, where it waits for `clear_out` with the record consumed.
    let opened = match open_head(s, idx, rec_len) {
        HeadOpen::Done(pt_len, inner) => Some((pt_len, inner)),
        HeadOpen::Wait => return,
        HeadOpen::Failed => None,
    };
    let sess = &mut s.sessions[idx];
    if let Some((pt_len, _)) = opened {
        // SAFETY: `record_scratch` and `sessions[idx].recv_buf` are
        // disjoint fields of `TlsState`; pt_len < rec_len <= RECV_BUF_SIZE.
        core::ptr::copy_nonoverlapping(sess.recv_ptr().add(5), ct_ptr, pt_len);
    }
    sess.recv_consume(5 + rec_len);

    match opened {
        Some((pt_len, inner_type)) => {
            sess.ku_records = sess.ku_records.saturating_add(1);
            if !is_legal_inner_type(inner_type) {
                sess.state = SessionState::Error;
                sess.err_site = 44;
                s.last_err_site = 44;
                return;
            }
            // Strict profile: the consumption is mirrored now, with what it
            // opened to, and plaintext waits for its horizon in
            // `record_scratch` exactly as it waits for a full clear_out.
            if continuity_after_decrypt(s, idx, inner_type, pt_len) {
                s.clear_pending_off = 0;
                s.clear_pending_len = pt_len;
                s.clear_pending_conn = s.sessions[idx].conn_id;
                s.clear_pending_idx = idx as u16;
                return;
            }
            let ct = core::slice::from_raw_parts_mut(ct_ptr, RECV_BUF_SIZE);
            let sess = &mut s.sessions[idx];
            if inner_type == CT_HANDSHAKE {
                // Post-handshake messages (KeyUpdate, NewSessionTicket)
                // arrive on the same authenticated stream as
                // application data and may be fragmented across
                // records, so they go through the driver's
                // reassembler. `sess` is released first: the handler
                // needs the whole state to emit a KeyUpdate response.
                let space = HS_IN_BUF_SIZE - sess.driver.in_len;
                if pt_len > space {
                    sess.state = SessionState::Error;
                    sess.err_site = 45;
                    s.last_err_site = 45;
                    return;
                }
                core::ptr::copy_nonoverlapping(
                    ct.as_ptr(),
                    sess.driver.in_buf.as_mut_ptr().add(sess.driver.in_len),
                    pt_len,
                );
                sess.driver.in_len += pt_len;
                drive_post_handshake(s, idx);
                return;
            }
            if inner_type == CT_ALERT {
                // RFC 8446 §6: exactly level(1) || description(1).
                if pt_len != 2 {
                    sess.state = SessionState::Error;
                    sess.err_site = 46;
                    s.last_err_site = 46;
                    return;
                }
                if *ct.as_ptr().add(1) == ALERT_CLOSE_NOTIFY {
                    // The peer's direction ends; ours stays open.
                    sess.peer_closed |= PEER_CLOSE_NOTIFY;
                    if sess.peer_closed & PEER_CLOSED_TOLD == 0 {
                        sess.peer_closed |= PEER_CLOSED_OWED;
                    }
                    return;
                }
                sess.state = SessionState::Error;
                sess.err_site = 47;
                s.last_err_site = 47;
                return;
            }
            // RFC 8446 §6.1: data after the peer's close_notify is ignored.
            if inner_type == CT_APPLICATION_DATA
                && pt_len > 0
                && sess.peer_closed & PEER_CLOSE_NOTIFY == 0
            {
                // Forward decrypted bytes as MSG_DATA, chunked to the
                // per-write scratch (a 16 KiB record spans several frames —
                // MSG_DATA is a byte stream to the consumer).
                //
                // A consumer that is not reading fast enough is BACK
                // PRESSURE, not an error: a response arriving faster than
                // the program reads it is the ordinary case, and failing the
                // session on the first chunk `clear_out` will not take kills
                // the connection over it. The plaintext stays in
                // `record_scratch` and the offset is remembered instead, so
                // the rest goes out on a later step; no bytes are lost and
                // none are sent twice.
                let conn_id = sess.conn_id;
                let mut off = 0usize;
                let done = drain_clear_record(s, idx, conn_id, &mut off, pt_len);
                if done {
                    note_delivered(s, idx, pt_len);
                } else {
                    // Held, not dropped. Nothing else may decrypt until this
                    // record has left, or `record_scratch` would be
                    // overwritten under it.
                    s.clear_pending_off = off;
                    s.clear_pending_len = pt_len;
                    s.clear_pending_conn = conn_id;
                    s.clear_pending_idx = idx as u16;
                }
            }
        }
        None => {
            // Loud failure: a decrypt error here is stream desync or
            // corruption — the session is dead and every subsequent
            // record will be discarded, which otherwise looks like a
            // silent stall from the consumer's side.
            let msg: &[u8] = b"[tls] record decrypt failed; session->Error";
            dev_log(sys, 1, msg.as_ptr(), msg.len());
            sess.state = SessionState::Error;
            sess.err_site = 49;
            s.last_err_site = 49;
        }
    }
}

// Wasm entry-point wrappers — no-op on non-wasm targets. See
// `crates/fluxor-rt/src/wasm_entry.rs` for the wasm32 module_init_wasm /
// module_step_wasm definitions.
fluxor_rt::wasm_entry!();

// ============================================================================
// Test helpers (host-test feature only)
// ============================================================================

#[cfg(feature = "host-test")]
pub mod test_helpers {
    //! Host-side introspection of session state. Not compiled into PIC firmware.

    use super::{find_session_by_conn_id, Dgram, SessionState, TlsState, DGRAM_PARTS};

    /// A protected record the session for `conn_id` will open next: `body`
    /// of `inner_type`, sealed under a copy of its read keys at their current
    /// sequence. The peer's view of the wire, for driving the Ready path.
    ///
    /// # Safety
    /// `state` points to an initialised `TlsState`.
    pub unsafe fn seal_for_session(
        state: *const u8,
        conn_id: u16,
        inner_type: u8,
        body: &[u8],
    ) -> Option<Vec<u8>> {
        let s = &*(state as *const TlsState);
        let si = find_session_by_conn_id(s, conn_id);
        if si < 0 {
            return None;
        }
        let sess = &s.sessions[si as usize];
        let mut keys = super::TrafficKeys::empty();
        keys.key = sess.read_keys.key;
        keys.iv = sess.read_keys.iv;
        keys.key_len = sess.read_keys.key_len;
        keys.seq = sess.read_keys.seq;
        let mut rec = vec![0u8; 5 + body.len() + super::AEAD_EXPANSION];
        rec[5..5 + body.len()].copy_from_slice(body);
        let n = super::encrypt_record_in_place(
            sess.driver.suite,
            &mut keys,
            inner_type,
            body.len(),
            &mut rec[5..],
        )
        .ok()?;
        rec[0] = super::CT_APPLICATION_DATA;
        rec[1] = 0x03;
        rec[2] = 0x03;
        rec[3] = (n >> 8) as u8;
        rec[4] = n as u8;
        rec.truncate(5 + n);
        Some(rec)
    }

    /// Open `record` (header and ciphertext) under a copy of the read keys
    /// of the session for `conn_id`: `(inner_type, plaintext)`. The
    /// session's own sequence is untouched.
    ///
    /// # Safety
    /// `state` points to an initialised `TlsState`.
    pub unsafe fn open_for_session(
        state: *const u8,
        conn_id: u16,
        record: &[u8],
    ) -> Option<(u8, Vec<u8>)> {
        let s = &*(state as *const TlsState);
        let si = find_session_by_conn_id(s, conn_id);
        if si < 0 || record.len() < 5 {
            return None;
        }
        let sess = &s.sessions[si as usize];
        let mut keys = super::TrafficKeys::empty();
        keys.key = sess.read_keys.key;
        keys.iv = sess.read_keys.iv;
        keys.key_len = sess.read_keys.key_len;
        keys.seq = sess.read_keys.seq;
        let mut hdr = [0u8; 5];
        hdr.copy_from_slice(&record[..5]);
        let mut ct = record[5..].to_vec();
        let (pt_len, inner) = super::decrypt_record(sess.driver.suite, &mut keys, &hdr, &mut ct)?;
        ct.truncate(pt_len);
        Some((inner, ct))
    }

    /// Bytes one stream session occupies in the session pool.
    pub fn session_bytes() -> usize {
        core::mem::size_of::<super::TlsSession>()
    }

    /// Seats the instance was carved for (`sessions`).
    ///
    /// # Safety
    /// `state` points to an initialised `TlsState`.
    pub unsafe fn session_capacity(state: *const u8) -> usize {
        let s = &*(state as *const TlsState);
        s.sessions.len()
    }

    /// Anchor slots the instance was carved for (`anchors`).
    ///
    /// # Safety
    /// `state` points to an initialised `TlsState`.
    pub unsafe fn anchor_capacity(state: *const u8) -> usize {
        let s = &*(state as *const TlsState);
        s.anchors.len()
    }

    /// The heap the `identity_cert` inbox takes where that port is wired.
    pub fn identity_inbox_heap_bytes() -> usize {
        super::ID_INBOX_HEAP_BYTES
    }

    /// The bytes the instance took for its `identity_cert` inbox.
    ///
    /// # Safety
    /// `state` points to an initialised `TlsState`.
    pub unsafe fn identity_inbox_len(state: *const u8) -> usize {
        let s = &*(state as *const TlsState);
        s.label_id.inbox.len()
    }

    /// Heap bytes the manifest's `[capacities]` charges, as the module
    /// holds them to its types: per session, per anchor, for the wired
    /// continuity surface, and per session of it; and the `base` beside
    /// the tables.
    pub fn heap_figures() -> (usize, usize, usize, usize, u32) {
        (
            super::SESSION_HEAP_BYTES,
            super::ANCHOR_HEAP_BYTES,
            super::CONT_WIRED_HEAP_BYTES,
            super::TX_HOLD_SIZE,
            super::HEAP_BASE_BYTES,
        )
    }

    /// Heap bytes the manifest charges per unit of `trust_issuer`: the
    /// issuer-path check, as the module holds it to its type.
    pub fn issuer_check_heap_bytes() -> usize {
        super::ISSUER_CHECK_HEAP_BYTES
    }

    /// Heap bytes the manifest charges a DTLS instance for the fragmented
    /// hellos it may be putting together.
    pub fn hello_heap_bytes() -> usize {
        super::HELLO_HEAP_BYTES
    }

    /// The error site that most recently ended a session.
    ///
    /// # Safety
    /// `state` points to an initialised `TlsState`.
    pub unsafe fn last_err_site(state: *const u8) -> u16 {
        (*(state as *const TlsState)).last_err_site
    }

    /// Set the write sequence of the session for `conn_id`, as if that many
    /// records had been sealed under its current keys.
    ///
    /// # Safety
    /// `state` points to an initialised `TlsState`.
    pub unsafe fn set_write_seq(state: *mut u8, conn_id: u16, seq: u64) -> bool {
        let s = &mut *(state as *mut TlsState);
        let si = find_session_by_conn_id(s, conn_id);
        if si < 0 {
            return false;
        }
        s.sessions[si as usize].write_keys.seq = seq;
        true
    }

    /// Set the read sequence of the session for `conn_id`, the peer's view
    /// of how many records it has sealed.
    ///
    /// # Safety
    /// `state` points to an initialised `TlsState`.
    pub unsafe fn set_read_seq(state: *mut u8, conn_id: u16, seq: u64) -> bool {
        let s = &mut *(state as *mut TlsState);
        let si = find_session_by_conn_id(s, conn_id);
        if si < 0 {
            return false;
        }
        s.sessions[si as usize].read_keys.seq = seq;
        true
    }

    /// Open a DTLS client session to the configured `authority` in slot 0,
    /// as the dial does, without a bound endpoint: for tests that judge a
    /// certificate against the identity such a session expects.
    ///
    /// # Safety
    /// `state` points to an initialised `TlsState` of a UDP client instance.
    pub unsafe fn dtls_dial_session(state: *mut u8) -> Option<usize> {
        let s = &mut *(state as *mut TlsState);
        super::dgram_dial(s);
        super::dgram_find_session(s, &s.dtls_peer, s.dtls_peer_port)
    }

    /// Judge `cert_msg_body` as session `idx`'s peer Certificate message —
    /// the acceptance the handshake runs — and, when it is accepted, write
    /// the session's `peer_identity` record. The reason code.
    ///
    /// # Safety
    /// `state` points to an initialised `TlsState`; `idx` names a live
    /// session.
    pub unsafe fn accept_certificate(state: *mut u8, idx: usize, cert_msg_body: &[u8]) -> u32 {
        let s = &mut *(state as *mut TlsState);
        let ok = super::session_verify_peer_cert(s, idx, cert_msg_body);
        if ok && !s.sessions[idx].driver.platform_pending {
            super::emit_peer_identity(s, idx);
            return super::CERT_OK;
        }
        if ok {
            return super::CERT_PENDING;
        }
        s.last_peer_auth_error
    }

    /// The label identity: `(state, chains refused, handshakes refused
    /// early, held chain length)`. State is identity.rs's `ID_*`.
    ///
    /// # Safety
    /// `state` points to an initialised `TlsState`.
    pub unsafe fn label_identity(state: *const u8) -> (u8, u32, u32, usize) {
        let s = &*(state as *const TlsState);
        (
            s.label_id.state,
            s.label_id.refused,
            s.label_id.early,
            s.cert_len,
        )
    }

    /// Whether a custody op still waits on the vault (answered on a later
    /// step): an ATTEST in flight, or a WRAP or UNWRAP held for its job.
    ///
    /// # Safety
    /// `state` points to an initialised `TlsState`.
    pub unsafe fn custody_pending(state: *const u8) -> bool {
        super::custody_pending(&*(state as *const TlsState))
    }

    /// Whether the session's mirror was abandoned and the abort is still
    /// owed on `cont_out`.
    ///
    /// # Safety
    /// `state` points to an initialised `TlsState`.
    pub unsafe fn cont_abandon_pending(state: *const u8, conn_id: u16) -> bool {
        let s = &*(state as *const TlsState);
        let i = find_session_by_conn_id(s, conn_id);
        i >= 0 && s.sessions[i as usize].cont.abandon_pending
    }

    /// Whether the session's holds are fenced: its mirror over and told,
    /// the coordinator's verdict or the lease's lapse awaited.
    ///
    /// # Safety
    /// `state` points to an initialised `TlsState`.
    pub unsafe fn cont_fenced(state: *const u8, conn_id: u16) -> bool {
        let s = &*(state as *const TlsState);
        let i = find_session_by_conn_id(s, conn_id);
        i >= 0 && s.sessions[i as usize].cont.fenced
    }

    /// Whether the session is still mirroring.
    ///
    /// # Safety
    /// `state` points to an initialised `TlsState`.
    pub unsafe fn cont_mirroring(state: *const u8, conn_id: u16) -> bool {
        let s = &*(state as *const TlsState);
        let i = find_session_by_conn_id(s, conn_id);
        i >= 0 && s.sessions[i as usize].cont.mirror
    }

    /// Frames this instance failed to write to a full channel.
    ///
    /// # Safety
    /// `state` points to an initialised `TlsState`.
    pub unsafe fn frame_write_dropped(state: *const u8) -> u32 {
        (*(state as *const TlsState)).frame_write_dropped
    }

    /// Count sessions that are not Idle — i.e. allocated for a connection.
    /// A claimed `MSG_ACCEPTED` / `MSG_CONNECTED` allocates one; an ignored
    /// (foreign-tagged) `MSG_CONNECTED` allocates none.
    ///
    /// # Safety
    /// `state` must point to an initialised `TlsState` (post-`module_new`).
    pub unsafe fn active_session_count(state: *const u8) -> usize {
        let s = &*(state as *const TlsState);
        s.sessions
            .iter()
            .filter(|sess| sess.state != SessionState::Idle)
            .count()
    }

    /// True if some session is bound to `conn_id` (claimed it).
    ///
    /// # Safety
    /// `state` must point to an initialised `TlsState`.
    pub unsafe fn has_session_for_conn(state: *const u8, conn_id: u16) -> bool {
        let s = &*(state as *const TlsState);
        s.sessions
            .iter()
            .any(|sess| sess.state != SessionState::Idle && sess.conn_id == conn_id)
    }

    /// True once the DTLS endpoint has bound (a matching `MSG_DG_BOUND` was
    /// accepted by the shared `datagram_endpoint` core).
    ///
    /// # Safety
    /// `state` must point to an initialised `TlsState`.
    pub unsafe fn dtls_endpoint_bound(state: *const u8) -> bool {
        let s = &*(state as *const TlsState);
        s.dgram_ep.is_ready()
    }

    /// Sessions that are not Idle.
    ///
    /// # Safety
    /// `state` must point to an initialised `TlsState`.
    pub unsafe fn session_count(state: *const u8) -> usize {
        let s = &*(state as *const TlsState);
        s.sessions
            .iter()
            .filter(|sess| sess.state != SessionState::Idle)
            .count()
    }

    /// `(unroutable datagrams, datagrams dropped for queue room, oversize
    /// clear messages dropped)` of a UDP instance.
    ///
    /// # Safety
    /// `state` must point to an initialised `TlsState`.
    pub unsafe fn dtls_drop_counts(state: *const u8) -> (u32, u32, u32) {
        let s = &*(state as *const TlsState);
        let mut queue = 0u32;
        if DGRAM_PARTS != 0 {
            for sess in s.sessions.iter() {
                queue = queue.wrapping_add(sess.dgram.queue_dropped);
            }
        }
        (s.dgram_unroutable, queue, s.dgram_oversize_dropped)
    }

    /// ClientHellos, and fragments of them, a UDP instance dropped.
    ///
    /// # Safety
    /// `state` must point to an initialised `TlsState`.
    pub unsafe fn dtls_hello_drops(state: *const u8) -> u32 {
        (*(state as *const TlsState)).dgram_hello_dropped
    }

    /// The `len` bytes a session whose exporter master secret under `alg` is
    /// `master` exports for `label`, under DTLS's label prefix (`dtls`) or
    /// TLS's.
    pub fn export(
        dtls: bool,
        alg: super::HashAlg,
        master: &[u8],
        label: &[u8],
        len: usize,
    ) -> Vec<u8> {
        let mut e = super::Exporter::empty();
        e.master[..master.len()].copy_from_slice(master);
        e.begin(label, len as u16);
        while e.stage == super::EXPORT_MAKE {
            super::export_next(&mut e, alg, super::label_prefix(dtls));
        }
        e.buf[..len].to_vec()
    }

    /// What a UDP instance offers or accepts from here on: `profiles`, in
    /// place of its `srtp_profiles`.
    ///
    /// # Safety
    /// `state` must point to an initialised `TlsState` nothing else borrows.
    pub unsafe fn set_srtp_profiles(state: *mut u8, profiles: &[u16]) {
        let s = &mut *(state as *mut TlsState);
        s.srtp_list[..profiles.len()].copy_from_slice(profiles);
        s.srtp_count = profiles.len() as u8;
    }

    /// What a UDP instance holds of the secrets of the session bound to
    /// `conn_id`: the exporter master secret, anything made from it, and a
    /// handle of the vault's.
    ///
    /// # Safety
    /// `state` must point to an initialised `TlsState`.
    pub unsafe fn exporter_held(state: *const u8, conn_id: u16) -> Option<(bool, bool, bool)> {
        let s = &*(state as *const TlsState);
        s.sessions
            .iter()
            .find(|sess| sess.state != SessionState::Idle && sess.conn_id == conn_id)
            .map(|sess| {
                let e: &super::Exporter = &sess.exporter;
                (
                    e.master.iter().any(|b| *b != 0),
                    e.own.iter().chain(&e.buf).any(|b| *b != 0),
                    e.handle >= 0,
                )
            })
    }

    /// What each protected record of `datagram` holds, which session `idx`
    /// sealed under the write keys it has.
    ///
    /// # Safety
    /// `state` points to an initialised `TlsState`; `idx` is a session.
    pub unsafe fn dtls_sent_plaintext(
        state: *const u8,
        idx: usize,
        datagram: &[u8],
    ) -> Vec<Vec<u8>> {
        let s = &*(state as *const TlsState);
        let sess = &s.sessions[idx];
        let d: &Dgram = &sess.dgram;
        let suite = sess.driver.suite;
        let mut out = Vec::new();
        let mut rest = datagram;
        while !rest.is_empty() {
            if let Some(h) = super::parse_plaintext_header(rest) {
                rest = &rest[super::DTLS_PLAINTEXT_HDR_LEN + h.len..];
                continue;
            }
            let h = super::parse_unified_header(rest).expect("a record");
            let (rec, tail) = rest.split_at(h.hdr_len + h.body_len);
            let mut rec = rec.to_vec();
            let mut keys = sess.write_keys.clone();
            let sn = &d.sn_write[..suite.key_len()];
            let high = keys.seq;
            let o = super::open_dtls_record(suite, &mut keys, sn, high, &h, &mut rec)
                .expect("a record of the session's");
            out.push(rec[h.hdr_len..h.hdr_len + o.pt_len].to_vec());
            rest = tail;
        }
        out
    }

    /// `body` as one handshake record numbered `seq`, under the write keys
    /// session `idx` has.
    ///
    /// # Safety
    /// `state` points to an initialised `TlsState`; `idx` is a session.
    pub unsafe fn dtls_seal_handshake(
        state: *const u8,
        idx: usize,
        seq: u64,
        body: &[u8],
    ) -> Vec<u8> {
        let s = &*(state as *const TlsState);
        let sess = &s.sessions[idx];
        let d: &Dgram = &sess.dgram;
        let suite = sess.driver.suite;
        let mut keys = sess.write_keys.clone();
        keys.seq = seq;
        let mut rec = vec![0u8; super::DTLS_UNIFIED_HDR_LEN + body.len() + 32];
        rec[super::DTLS_UNIFIED_HDR_LEN..][..body.len()].copy_from_slice(body);
        let n = super::seal_dtls_record(
            suite,
            &mut keys,
            &d.sn_write[..suite.key_len()],
            d.send_epoch,
            super::CT_HANDSHAKE,
            body.len(),
            &mut rec,
        )
        .expect("sealed");
        rec.truncate(n);
        rec
    }

    /// `(send epoch, recv epoch, retransmissions, flight outstanding)` of
    /// the session bound to `conn_id`.
    ///
    /// # Safety
    /// `state` must point to an initialised `TlsState`.
    pub unsafe fn dtls_session_facts(
        state: *const u8,
        conn_id: u16,
    ) -> Option<(u16, u16, u8, bool)> {
        let s = &*(state as *const TlsState);
        s.sessions
            .iter()
            .find(|sess| sess.state != SessionState::Idle && sess.conn_id == conn_id)
            .map(|sess| {
                let d: &Dgram = &sess.dgram;
                (
                    d.send_epoch,
                    d.recv_epoch,
                    d.retx_count,
                    d.flight_outstanding(),
                )
            })
    }

    /// True once the session bound to `conn_id` has completed its handshake.
    ///
    /// # Safety
    /// `state` must point to an initialised `TlsState`.
    pub unsafe fn session_is_ready(state: *const u8, conn_id: u16) -> bool {
        let s = &*(state as *const TlsState);
        s.sessions
            .iter()
            .any(|sess| sess.conn_id == conn_id && sess.state == SessionState::Ready)
    }

    /// True once the session bound to `conn_id` has failed.
    ///
    /// # Safety
    /// `state` must point to an initialised `TlsState`.
    pub unsafe fn session_is_error(state: *const u8, conn_id: u16) -> bool {
        let s = &*(state as *const TlsState);
        s.sessions.iter().any(|sess| {
            sess.conn_id == conn_id
                && matches!(
                    sess.state,
                    SessionState::Error | SessionState::Closed | SessionState::Closing
                )
        })
    }

    /// Reason code of the most recent peer-certificate refusal
    /// (`x509.rs` `CERT_ERR_*`), so a test asserts why a peer was refused
    /// rather than only that it was.
    ///
    /// # Safety
    /// `state` must point to an initialised `TlsState`.
    pub unsafe fn last_peer_auth_error(state: *const u8) -> u32 {
        let s = &*(state as *const TlsState);
        s.last_peer_auth_error
    }

    /// Whether the credentials named by path have been read and adopted
    /// (true when none are), and what the instance holds now: the
    /// certificate chain's length, whether an identity key is held (in
    /// the vault or in module state), and the anchor count.
    ///
    /// # Safety
    /// `state` points to an initialised `TlsState`.
    pub unsafe fn credentials(state: *const u8) -> (bool, usize, bool, usize) {
        let s = &*(state as *const TlsState);
        (
            s.creds.ready(),
            s.cert_len,
            s.key_len > 0 || s.key_vault_handle >= 0,
            s.anchor_count as usize,
        )
    }

    /// The certificate chain the instance presents.
    ///
    /// # Safety
    /// `state` points to an initialised `TlsState`.
    pub unsafe fn presented_chain(state: *const u8) -> Vec<u8> {
        let s = &*(state as *const TlsState);
        s.cert[..s.cert_len].to_vec()
    }

    /// The configured profile, anchor count, and expected DNS identity
    /// length, so a test can assert that configuration reached the module
    /// rather than inferring it from behaviour.
    ///
    /// # Safety
    /// `state` must point to an initialised `TlsState`.
    pub unsafe fn peer_auth_config(state: *const u8) -> (u8, usize, usize) {
        let s = &*(state as *const TlsState);
        (s.peer_auth, s.anchor_count as usize, s.expected_dns_len)
    }

    /// How many anchors the instance holds, and how many of those the
    /// operator appended.
    ///
    /// # Safety
    /// `state` must point to an initialised `TlsState`.
    pub unsafe fn anchor_provenance(state: *const u8) -> (usize, usize) {
        let s = &*(state as *const TlsState);
        (s.anchor_count as usize, s.anchor_operator as usize)
    }

    /// Largest handshake-message fragment one record carries, as the
    /// module derives it. A test asserting on fragment counts reads the
    /// budget from here rather than restating the arithmetic.
    pub fn handshake_fragment_max() -> usize {
        super::HS_FRAGMENT_MAX
    }

    /// The application plaintext one record carries when no agreement caps
    /// it.
    pub fn clear_chunk_max() -> usize {
        super::CLEAR_CHUNK_MAX
    }

    /// Queue `msg` (4-byte handshake header + body) on the session bound
    /// to `conn_id` and run the outbound record writer over it. Returns
    /// false if no such session exists or the message did not fit the
    /// handshake queue.
    ///
    /// Drives the record writer with a message of the test's choosing,
    /// which is otherwise reachable only through a peer that happens to
    /// present a large enough certificate.
    ///
    /// # Safety
    /// `state` must point to an initialised `TlsState`.
    pub unsafe fn emit_handshake_message(state: *mut u8, conn_id: u16, msg: &[u8]) -> bool {
        let s = &mut *(state as *mut TlsState);
        let si = super::find_session_by_conn_id(s, conn_id);
        if si < 0 {
            return false;
        }
        let idx = si as usize;
        if !s.sessions[idx].driver.write_handshake_message(msg) {
            return false;
        }
        super::record_drain_outbound(s, idx);
        true
    }

    /// Number of times an inbound handshake record was deferred because
    /// the handshake queue could not take its plaintext. A deferral is
    /// the point at which sequence state must not have moved.
    ///
    /// # Safety
    /// `state` must point to an initialised `TlsState`.
    pub unsafe fn handshake_intake_deferred(state: *const u8) -> u32 {
        let s = &*(state as *const TlsState);
        s.hs_intake_deferred
    }

    /// Named group the session bound to `conn_id` agreed on, so a test
    /// asserts which key agreement actually ran rather than inferring it
    /// from a completed handshake.
    ///
    /// # Safety
    /// `state` must point to an initialised `TlsState`.
    pub unsafe fn negotiated_group(state: *const u8, conn_id: u16) -> Option<u16> {
        let s = &*(state as *const TlsState);
        s.sessions
            .iter()
            .find(|sess| sess.state != SessionState::Idle && sess.conn_id == conn_id)
            .map(|sess| sess.driver.group)
    }

    /// Sessions that settled on an AES-GCM suite where the AES block
    /// cipher is not data-independent.
    ///
    /// # Safety
    /// `state` must point to an initialised `TlsState`.
    pub unsafe fn aes_variable_time_selected(state: *const u8) -> u32 {
        let s = &*(state as *const TlsState);
        s.aes_variable_time_selected
    }

    // ── The instance verification job ─────────────────────────────

    /// Make session `idx` a live handshake in `VerifyChain`
    /// (`VerifyPeerSignature` with `peer_signature`) that holds the
    /// instance verification job.
    ///
    /// # Safety
    /// `state` must point to an initialised `TlsState`; `idx` names a slot.
    pub unsafe fn verify_job_hold(state: *mut u8, idx: usize, peer_signature: bool) {
        let s = &mut *(state as *mut TlsState);
        let hs = if peer_signature {
            super::HandshakeState::VerifyPeerSignature
        } else {
            super::HandshakeState::VerifyChain
        };
        s.sessions[idx].state = SessionState::Handshaking;
        s.sessions[idx].hs_deadline_ms = u64::MAX;
        s.sessions[idx].driver.hs_state = hs;
        s.rsa_owner = idx as i32;
    }

    /// The job's holder (`rsa_owner`): a session index, or -1.
    ///
    /// # Safety
    /// `state` must point to an initialised `TlsState`.
    pub unsafe fn verify_job_owner(state: *const u8) -> i32 {
        (*(state as *const TlsState)).rsa_owner
    }

    /// Name `owner` as the job's holder as-is, whatever slot it names.
    ///
    /// # Safety
    /// `state` must point to an initialised `TlsState`.
    pub unsafe fn verify_job_set_owner(state: *mut u8, owner: i32) {
        (*(state as *mut TlsState)).rsa_owner = owner;
    }

    /// Session slots granted.
    ///
    /// # Safety
    /// `state` must point to an initialised `TlsState`.
    pub unsafe fn verify_job_slots(state: *const u8) -> usize {
        let s = &*(state as *const TlsState);
        s.sessions.len()
    }

    /// Move a slot on: `0` resets it, `1` puts it in its ready state, `2`
    /// closed, `3` errored — leaving the driver untouched — and `4` keeps it
    /// handshaking with its driver in `Error`.
    ///
    /// # Safety
    /// `state` must point to an initialised `TlsState`; `idx` names a slot.
    pub unsafe fn verify_job_leave(state: *mut u8, idx: usize, how: u8) {
        let s = &mut *(state as *mut TlsState);
        let sess = &mut s.sessions[idx];
        match how {
            0 => sess.reset(),
            1 => sess.state = SessionState::Ready,
            2 => sess.state = SessionState::Closed,
            3 => sess.state = SessionState::Error,
            _ => sess.driver.hs_state = super::HandshakeState::Error,
        }
    }

    /// Pump the job for session `idx` once, through the production pump.
    /// `false`: the job is held by another handshake and nothing ran;
    /// `true`: the slot took the job and its pump ran.
    ///
    /// # Safety
    /// `state` must point to an initialised `TlsState`, inside the module's
    /// syscall scope; `idx` names a slot.
    pub unsafe fn verify_job_pump(state: *mut u8, idx: usize) -> bool {
        let s = &mut *(state as *mut TlsState);
        super::pump_rsa_verify(s, idx)
    }

    // ── Transport continuity ──────────────────────────────────────

    /// The `codec_digest` a PAIR_PREPARE for this transport must carry.
    pub fn codec_digest() -> [u8; 32] {
        super::tls_codec_digest()
    }

    /// Largest CT_TLS record this build accepts.
    pub fn checkpoint_record_max() -> usize {
        super::TLS_CKPT_RECORD_MAX
    }

    /// `(read_seq, write_seq, read_epoch, write_epoch)` of the session
    /// bound to `conn_id`.
    ///
    /// # Safety
    /// `state` must point to an initialised `TlsState`.
    pub unsafe fn session_counters(state: *const u8, conn_id: u16) -> Option<(u64, u64, u32, u32)> {
        let s = &*(state as *const TlsState);
        s.sessions
            .iter()
            .find(|sess| sess.state != SessionState::Idle && sess.conn_id == conn_id)
            .map(|sess| {
                (
                    sess.read_keys.seq,
                    sess.write_keys.seq,
                    sess.read_epoch,
                    sess.write_epoch,
                )
            })
    }

    /// The ciphertext the session bound to `conn_id` retains for
    /// retransmission.
    ///
    /// # Safety
    /// `state` must point to an initialised `TlsState`.
    pub unsafe fn retained_ciphertext(state: *const u8, conn_id: u16) -> Vec<u8> {
        let s = &*(state as *const TlsState);
        s.sessions
            .iter()
            .find(|sess| sess.state != SessionState::Idle && sess.conn_id == conn_id)
            .map(|sess| sess.retx_buf[..sess.retx_len as usize].to_vec())
            .unwrap_or_default()
    }

    /// The retransmit window of the session bound to `conn_id`: `(base
    /// sequence, bytes held, anchored)`.
    ///
    /// # Safety
    /// `state` must point to an initialised `TlsState`.
    pub unsafe fn retx_window(state: *const u8, conn_id: u16) -> Option<(u32, u16, bool)> {
        let s = &*(state as *const TlsState);
        s.sessions
            .iter()
            .find(|sess| sess.state != SessionState::Idle && sess.conn_id == conn_id)
            .map(|sess| (sess.retx_base_seq, sess.retx_len, sess.retx_seq_anchored))
    }

    /// `(records held for want of retransmit-window room, segments resent)`.
    ///
    /// # Safety
    /// `state` must point to an initialised `TlsState`.
    pub unsafe fn retx_counters(state: *const u8) -> (u32, u32) {
        let s = &*(state as *const TlsState);
        (s.retx_full, s.retx_resent)
    }

    /// Ownership epoch of the session bound to `conn_id`, once bound.
    ///
    /// # Safety
    /// `state` must point to an initialised `TlsState`.
    pub unsafe fn session_flow_epoch(state: *const u8, conn_id: u16) -> Option<u32> {
        let s = &*(state as *const TlsState);
        s.sessions
            .iter()
            .find(|sess| sess.state != SessionState::Idle && sess.conn_id == conn_id)
            .filter(|sess| sess.cont.flow_bound)
            .map(|sess| sess.cont.epoch)
    }

    /// Strict pairs abandoned when the redelivery caps held with no
    /// consumption (`redeliver_cap_abandoned`).
    ///
    /// # Safety
    /// `state` must point to an initialised `TlsState`.
    pub unsafe fn redeliver_cap_abandoned(state: *const u8) -> u32 {
        (*(state as *const TlsState)).redeliver_cap_abandoned
    }

    /// Strict pairs abandoned when the record ceiling (`TS_TXREC_MAX`) records stood
    /// unacknowledged with no acknowledgement (`txrec_cap_abandoned`).
    ///
    /// # Safety
    /// `state` must point to an initialised `TlsState`.
    pub unsafe fn txrec_cap_abandoned(state: *const u8) -> u32 {
        (*(state as *const TlsState)).txrec_cap_abandoned
    }

    /// Whether `conn_id`'s session is mirrored to a standby.
    ///
    /// # Safety
    /// `state` must point to an initialised `TlsState`.
    pub unsafe fn session_mirrored(state: *const u8, conn_id: u16) -> bool {
        let s = &*(state as *const TlsState);
        let i = find_session_by_conn_id(s, conn_id);
        i >= 0 && s.sessions[i as usize].cont.mirror
    }

    /// Shadows holding a reservation or an import.
    ///
    /// # Safety
    /// `state` must point to an initialised `TlsState`.
    pub unsafe fn shadow_count(state: *const u8) -> usize {
        let s = &*(state as *const TlsState);
        s.shadows
            .iter()
            .filter(|sh| sh.phase != super::ShadowPhase::Idle)
            .count()
    }

    /// The key-agreement scalars the session for `conn_id` holds: X25519's,
    /// that of its ladder, and P-256's.
    ///
    /// # Safety
    /// `state` must point to an initialised `TlsState`.
    pub unsafe fn agreement_scalars(state: *const u8, conn_id: u16) -> Option<[[u8; 32]; 3]> {
        let s = &*(state as *const TlsState);
        let si = find_session_by_conn_id(s, conn_id);
        let d = &s.sessions.get(usize::try_from(si).ok()?)?.driver;
        Some([d.x25519_private, d.x25519_state.k, d.ecdh_private])
    }

    /// True when no session slot and no shadow holds a secret or a
    /// buffered byte — the post-RETIRE condition.
    ///
    /// # Safety
    /// `state` must point to an initialised `TlsState`.
    pub unsafe fn secrets_zeroized(state: *const u8) -> bool {
        let s = &*(state as *const TlsState);
        let sessions_clean = s.sessions.iter().all(|sess| {
            sess.state == SessionState::Idle
                && sess.read_keys.key.iter().all(|&b| b == 0)
                && sess.write_keys.key.iter().all(|&b| b == 0)
                && sess.driver.key_schedule.is_none()
                && sess.recv_buf.iter().all(|&b| b == 0)
                && sess.retx_buf.iter().all(|&b| b == 0)
                && sess.cont.tx_hold.iter().all(|&b| b == 0)
        });
        let shadows_clean = s.shadows.iter().all(|sh| {
            sh.phase == super::ShadowPhase::Idle
                && sh.ck.secrets.client_app.iter().all(|&b| b == 0)
                && sh.ck.secrets.read_key.iter().all(|&b| b == 0)
                && sh.ck.recv.iter().all(|&b| b == 0)
                && sh.ck.retx.iter().all(|&b| b == 0)
        });
        sessions_clean && shadows_clean
    }

    /// Offer `record_size_limit` `limit` (0 for none) and
    /// `max_fragment_length` code `mfl` (0 for none) on every handshake
    /// this instance starts or answers from now, standing in for a peer
    /// with a smaller receive buffer.
    ///
    /// # Safety
    /// `state` must point to an initialised `TlsState`.
    pub unsafe fn set_record_size_offer(state: *mut u8, limit: u16, mfl: u8) {
        let s = &mut *(state as *mut TlsState);
        s.record_size_limit_offer = limit;
        s.max_fragment_length_offer = mfl;
    }

    /// `(application plaintext per record, handshake fragment per record)`
    /// the session bound to `conn_id` sends under the record-size
    /// agreement.
    ///
    /// # Safety
    /// `state` must point to an initialised `TlsState`.
    pub unsafe fn session_record_caps(state: *const u8, conn_id: u16) -> Option<(u16, u16)> {
        let s = &*(state as *const TlsState);
        s.sessions
            .iter()
            .find(|sess| sess.state != SessionState::Idle && sess.conn_id == conn_id)
            .map(|sess| (sess.send_record_max, sess.hs_fragment_max))
    }

    /// The `record_size_limit` and `max_fragment_length` code this build
    /// offers by default.
    pub fn record_size_offer_defaults() -> (u16, u8) {
        (
            super::RECORD_SIZE_LIMIT_OFFER,
            super::MAX_FRAGMENT_LENGTH_OFFER,
        )
    }

    /// Emit a KeyUpdate on the session bound to `conn_id`, rotating this
    /// side's write keys behind it.
    ///
    /// # Safety
    /// `state` must point to an initialised `TlsState`.
    pub unsafe fn request_key_update(state: *mut u8, conn_id: u16) -> bool {
        let s = &mut *(state as *mut TlsState);
        let si = super::find_session_by_conn_id(s, conn_id);
        if si < 0 || s.sessions[si as usize].state != SessionState::Ready {
            return false;
        }
        matches!(
            super::send_key_update(s, si as usize, super::KEY_UPDATE_REQUESTED),
            super::EmitOutcome::Sent | super::EmitOutcome::Held
        )
    }
}

/// Tell each consumer granted CURSORS its connection's output horizon when
/// it moved. A report `clear_out` has no room for stays owed.
unsafe fn report_write_horizons(s: &mut TlsState) {
    if s.clear_owed_len > 0 {
        // The kept control frame goes first (`clear_owed`).
        return;
    }
    let sys = &*s.syscalls;
    for idx in 0..s.sessions.len() {
        let (conn_id, through, owed) = {
            let sess = &s.sessions[idx];
            // After the stream's accept, peer report and (resumed here)
            // MSG_CURSOR_RESUMED: a horizon names a stream the consumer knows.
            let ready = sess.clear_flags & flag::CURSORS != 0
                && matches!(sess.state, SessionState::Ready | SessionState::Closing)
                && sess.held_msg_type == 0
                && !sess.peer_pending
                && !sess.cont.resumed_owed;
            (
                sess.conn_id,
                sess.wh.through,
                ready && (sess.wh.owed || sess.wh.through > sess.wh.reported),
            )
        };
        if !owed {
            continue;
        }
        let b = through.to_le_bytes();
        if tls_write_frame(
            sys,
            s.clear_out,
            NET_MSG_HORIZON,
            conn_id,
            b.as_ptr(),
            8,
            &mut s.net_scratch,
        ) {
            s.sessions[idx].wh.reported = through;
            s.sessions[idx].wh.owed = false;
        } else {
            break;
        }
    }
}
