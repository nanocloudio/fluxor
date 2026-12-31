// Transport continuity for QUIC (CT_QUIC) — checkpoint / delta codec and
// the shadow-takeover state machine on the `cont_in` / `cont_out` ports.
//
// QUIC is a replicated-anchor continuity class rather than
// `native_primitive`: the wire protocol migrates paths, not hosts, and a
// server host that dies takes the userspace flow with it. Because QUIC
// carries its packet number on the wire it is an on-wire-sequence AEAD, so
// the 1-RTT send space is drawn from `nonce_reservation` and a takeover
// resumes strictly ahead of anything the dead host could have emitted.
//
// ─── What the strict horizon covers ───────────────────────────────────
//
// Under PROFILE_CRASH_CONTINUOUS every 1-RTT packet the send pump builds
// is mirrored and withheld until the standby acknowledges it, and an
// inbound packet is not acknowledged to the peer until the standby holds
// its receipt. The probe timeout leaves a withheld packet alone: it has
// not been shown to the peer, so it cannot have been lost, and replaying
// it would put its packet number on the wire twice.
//
// Path validation and connection close sit outside the horizon, and
// deliberately. A PATH_CHALLENGE or PATH_RESPONSE is about the path this
// host is on, which a standby does not inherit — it validates its own —
// and a CONNECTION_CLOSE ends the flow, after which there is nothing to
// take over. Holding either would stall a liveness check behind a standby
// that may be the reason the path is in doubt.
//
// A standby that stops answering does not hold the connection silent for
// ever: past `CONT_HORIZON_MS` of wall clock the mirror is abandoned, the
// coordinator is told, and the packet the horizon was holding still goes
// to the peer, a packet number having been spent on it. The connection
// then runs on inside the block the directory granted it, and when that
// runs out it waits for the next grant: a primary never grants itself a
// number once the directory has been the one granting them, because the
// directory's floor for the next owner is the end of what it granted.
//
// ─── Ownership ────────────────────────────────────────────────────────
//
// Every command names the flow's epoch, and the connection compares it:
// RETIRE below the connection's epoch is stale and refused; CUT_EXPORT,
// QUIESCE and ABORT must name the epoch exactly (a lower one is
// STATUS_STALE_EPOCH, a higher one STATUS_CORRUPT — epochs advance only
// through ACTIVATE). ACTIVATE carries the directory's floor for the flow's
// 1-RTT numbers — the end of every block it ever granted — and the
// activated connection resumes from it, never from the shadow's mirrored
// view (a floor below that view is refused: the directory cannot be behind
// what the primary emitted). A retired flow leaves a tombstone, flow and
// epoch, and no PAIR_PREPARE or ACTIVATE at or below that epoch is
// accepted for it again.
//
// ─── Canonical checkpoint record (CT_QUIC) ─────────────────────────────
//
// One connection's continuity state, serialized into a bounded buffer and
// chunked over `cont_out` (CHECKPOINT_CHUNK_MAX bytes/chunk, CRC32 over the
// chunk stream, SHA-256 over the whole record). The record is a clear part
// — what the anchor surface reads to route and place the flow
// (`quic_continuity`'s view) — followed by one sealed set holding
// everything only the next owner may see: the traffic secrets and PSK, the
// stateless-reset tokens, the retained last-emitted packet and every
// stream's buffered bytes. The set is sealed with the vault AEAD under the
// flow's `quic-continuity` key, in place in the record, with AAD =
// flow_id ‖ epoch ‖ CT_QUIC ‖ CONT_SEAL_CHECKPOINT ‖ ckpt_gen ‖ floor ‖
// SHA-256(clear part): a sealed set opens only against the clear part it
// was sealed with, under the checkpoint generation and the packet-number
// floor the record was cut at, so neither a lowered floor nor a re-presented
// older record under a later generation opens. CIDs are preserved verbatim
// — a takeover that re-minted them would be unroutable to the peer.
//
//   magic          [4]  = b"QKRC"
//   flow_id        [16]
//   epoch          u32
//   flags          u8   bit0 = is_server
//   our_cid        u8 len + len bytes          preserved verbatim
//   peer_cid       u8 len + len bytes          preserved verbatim
//   original_dcid  u8 len + len bytes          preserved verbatim (Initial keys)
//   peer_ip        [16] peer_port u16  (IPv6, or IPv4 IPv4-mapped)
//   connection IDs: our_cid_seq u64, next_cid_seq u64,
//     alt_cid (u8 len + bytes), alt_cid_seq u64,
//     frame flags u8 (bit0 spare issued, bit1 NEW_CONNECTION_ID owed,
//     bit2 HANDSHAKE_DONE owed, by a server alone),
//     peer_cid_seq u64, spare_peer_cid (u8 len + bytes), spare_seq u64,
//     peer_dcid_seq u64,
//     retire_count u8, then count × seq u64
//   stream numbering: next_bidi_idx u64, next_uni_idx u64,
//     peer_bidi_finished base u64 + bits u64, peer_uni_finished base u64 +
//     bits u64, next_app_handle u32 (non-zero)
//   idle_timeout_ms u64                        negotiated; 0: none
//   idle_remaining_ms u64                      REMAINING, never a timestamp
//   transport parameters / flow limits:
//     send_max_data u64, peer_max_streams_bidi u64, peer_max_streams_uni u64,
//     peer_stream_window_bidi_local u64, _bidi_remote u64, _uni u64,
//     peer_max_datagram_frame_size u64, max_streams_bidi_granted u64,
//     max_streams_uni_granted u64, peer_max_ack_delay_ms u64 (< 2^14),
//     peer_ack_delay_exponent u64 (<= 20)
//   1-RTT PnSpace:
//     next_send_pn u64   (reservation high-water: strictly ahead of last-sent)
//     largest_recv_pn u64
//     key update: awaiting_ack u8, first_pn u64, pkts_since_phase u32
//     1-RTT CRYPTO: base u64, sent u64, len u16 + bytes; crypto_recv_off u64
//     ack_range_count u8, then count × (low u64, high u64)
//   Initial/Handshake counters: init_next_send u64, hs_next_send u64
//   connection flow control:
//     send_data_used u64, recv_max_data u64, recv_data_consumed u64,
//     recv_delivered u64
//   congestion (exported; the importer starts afresh):
//     congestion_window u64, ssthresh u64, bytes_in_flight u64
//   key_phase u8, secret_len u8
//   ── end of the clear part; its SHA-256 is in the seal's AAD ──
//   sealed set: sealed_len u16, then nonce [12] ‖ ciphertext ‖ tag [16],
//     whose plaintext is
//     alt_reset_token [16] ‖ spare_reset_token [16]
//     read_secret[secret_len] ‖ write_secret ‖ next_read_secret ‖
//       next_write_secret ‖ read_hp ‖ write_hp ‖ prev_read_valid u8 ‖
//       prev_read key ‖ iv ‖ hp ‖ psk_len u8 ‖ psk[48] ‖ psk_id_len u16 ‖
//       psk_id
//     retained last_emitted: last_emitted_pn u64, len u16, bytes
//     streams: count u8, then each
//       kind u8 (1=uni,2=bidi), locally_initiated u8, stream_id u64,
//       handle u32, send_base u64, send_sent u64, recv_off u64,
//       send_fin u8, recv_fin u8, flow_send_max u64, flow_recv_max u64,
//       flow_recv_consumed u64, send_buf_len u16 + bytes,
//       recv_buf_len u16 + bytes
//
// Import validates the magic, every length as it decodes (a short read is
// STATUS_CORRUPT), and impossible relations (largest_recv > next_send_pn,
// ack low > high, secret_len ∉ {32,48}, stream count over the pool). A
// handshake-in-progress or closing connection is refused
// ABORT_UNSUPPORTED_STATE — its lifecycle is not exportable. The shadow is
// non-emitting until ACTIVATE with a strictly higher epoch and a non-zero
// fence generation. The peer's address, validated by the primary, is the
// one the standby answers from behind the same service address; what the
// standby does not inherit is the primary's view of the path, so activation
// restarts congestion control and the round-trip estimate. A connection in
// the middle of a path validation is not exported: the peer's address is not
// yet settled. Neither is one that holds stream bytes past a gap: the record
// carries bytes in order only, and the peer, told those arrived, does not
// send them again. Both are answered STATUS_NOT_READY: a paired connection
// takes no more bytes past a gap, and a quiesce lets the peer's packets in
// until the gaps have filled, so the cut asked for again is taken.

use abi::contracts::net::session_ctrl as sc;

/// 16-byte flow identity size (mirrors `sc::FLOW_ID_BYTES`).
pub const CONT_FLOW_ID_BYTES: usize = 16;
/// Shadow slots this endpoint holds — one connection under migration per
/// slot at a time. A small fixed number: continuity is a control-plane
/// event, not steady-state, and each shadow is a full connection's worth
/// of state.
pub const MAX_SHADOW_SLOTS: usize = 2;
/// Largest checkpoint record the codec produces / accepts: the fixed
/// header, the sealed secret set, the 1-RTT CRYPTO send buffer, the retained
/// last-emitted packet, and some 40 KiB of what the stream buffers hold,
/// unacknowledged and undelivered. They can hold more; a cut waits until
/// they do not ([`cut_waits`]).
pub const CHECKPOINT_RECORD_MAX: usize = 49152;
/// Bytes of the stream buffers a record has room for beside everything else
/// it carries.
const CHECKPOINT_STREAM_BYTES: usize = 40 * 1024;
/// Labelled vault key the continuity secrets are sealed under.
pub const CONT_LABEL: &[u8] = b"quic-continuity";
/// Bytes the vault adds to a sealed plaintext: a 12-byte nonce and a
/// 16-byte tag.
const CONT_SEAL_OVERHEAD: usize = kv::aead::NONCE_LEN + kv::aead::TAG_LEN;
/// The kind byte in a seal's AAD naming a checkpoint record's sealed set.
const CONT_SEAL_CHECKPOINT: u8 = 1;
/// Seal AAD: flow ‖ epoch ‖ CT_QUIC ‖ kind ‖ ckpt_gen ‖ floor ‖ SHA-256 of
/// the record's clear part.
const CONT_AAD_LEN: usize = CONT_FLOW_ID_BYTES + 4 + 1 + 1 + 4 + 8 + 32;
/// Retired flows remembered, flow and epoch: a PAIR_PREPARE or ACTIVATE at
/// or below a tombstone's epoch is stale.
const CONT_TOMBSTONES: usize = 8;
/// The sealed set's secret portion: four traffic secrets, both
/// header-protection keys, the previous read phase's keys and whether they
/// are live, the PSK and its identity.
pub const CONT_SECRET_PT_MAX: usize = 4 * 48
    + 2 * QUIC_HP_KEY_LEN
    + (QUIC_KEY_LEN + QUIC_IV_LEN + QUIC_HP_KEY_LEN)
    + 1
    + 1
    + 48
    + 2
    + MAX_TICKET_LEN;
/// Record magic.
const CONT_MAGIC: [u8; 4] = *b"QKRC";

/// Restore a stream's send half from a checkpoint: the bytes held from its
/// acknowledged base, of which those below `sent` went out. Which packets
/// carried them is the primary's, so the standby owes every unacknowledged
/// byte, and the FIN, again.
fn import_send_half<const N: usize>(
    send: &mut SendHalf<N>,
    base: u64,
    sent: u64,
    fin: bool,
    held: &[u8],
) {
    *send = SendHalf::empty();
    send.base = base;
    send.buf[..held.len()].copy_from_slice(held);
    send.len = held.len();
    send.sent = sent;
    send.fin = fin;
    send.requeue_unacked();
}

/// A durable reservation grant carried on `cont_in`: the flow it applies
/// to, then the grant record. Both are laid out in
/// `contracts/net/session_ctrl.rs`.
pub const CONT_RESERVATION_GRANT: u8 = sc::CMD_SC_RESERVATION_GRANT;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum ShadowPhase {
    Free = 0,
    Prepared = 1,
    Receiving = 2,
    Committed = 3,
    Imported = 4,
    Armed = 5,
}

/// One shadow slot: the reassembly buffer, the checkpoint/delta bookkeeping,
/// and the imported (non-emitting) connection it stages.
pub struct ShadowSlot {
    phase: ShadowPhase,
    flow_id: [u8; CONT_FLOW_ID_BYTES],
    epoch: u32,
    ckpt_gen: u32,
    transport: u8,
    profile: u8,
    codec_digest: [u8; 32],
    record_digest: [u8; 32],
    manifest_digest: [u8; 32],
    import: HandoffImport,
    record: [u8; CHECKPOINT_RECORD_MAX],
    last_delta_no: u32,
    prev_delta_digest: [u8; 32],
    expired_timers: u8,
    /// The staged connection. Non-emitting until ACTIVATE promotes it.
    conn: QuicConnection,
}

pub struct ContinuityState {
    shadows: [ShadowSlot; MAX_SHADOW_SLOTS],
    /// The checkpoint record the primary builds and streams out. Held here,
    /// not on the stack: a whole connection's state does not belong in a
    /// step's frame.
    scratch: [u8; CHECKPOINT_RECORD_MAX],
    /// Fence generation the last ACTIVATE observed (zero refused).
    last_fence_gen: u32,
    /// Activations that began validating the client's path.
    pub path_checks: u32,
    /// Flows retired here and the epoch each was retired at, a ring the
    /// oldest entry leaves first. Nothing for a flow is prepared or
    /// activated at or below its tombstone's epoch.
    tombstones: [([u8; CONT_FLOW_ID_BYTES], u32); CONT_TOMBSTONES],
    tombstone_next: u8,
    /// Continuity keys (`custody.rs`): per-flow derived, unwrapped and
    /// recipient keys; the master and the custody identity.
    keys: [ContKey; QCONT_KEYS],
    key_stamp: u32,
    master: i32,
    signer: i32,
    signer_pub: [u8; sc::custody::PUB_LEN],
    signer_open: bool,
    /// The ATTEST in flight, and an ATTEST that arrived meanwhile, held
    /// whole (`attest_held_len` bytes, 0 for none) until it is answered.
    attest: CustodyAttest,
    attest_held: [u8; CUSTODY_ATTEST_CMD_LEN],
    attest_held_len: u8,
    /// A command waiting for the vault to make the continuity master
    /// durable, or for a vault job of its own (`hold_for_vault`), held whole (`vault_held_len` bytes, 0
    /// for none, of command `vault_held_type`) since `vault_held_since`
    /// (ms, 0 when none is held).
    vault_held: [u8; VAULT_HELD_MAX],
    vault_held_len: u16,
    vault_held_type: u8,
    vault_held_since: u64,
}

/// Initialise the continuity state in-place over the module's zeroed
/// arena (the same pattern `module_new` uses for the connection table):
/// clear each shadow and reset its staged connection.
unsafe fn continuity_init(s: &mut QuicState) {
    let mut i = 0;
    while i < MAX_SHADOW_SLOTS {
        let sh = &mut s.continuity.shadows[i];
        sh.phase = ShadowPhase::Free;
        sh.flow_id = [0; CONT_FLOW_ID_BYTES];
        sh.epoch = 0;
        sh.ckpt_gen = 0;
        sh.transport = 0;
        sh.profile = 0;
        sh.codec_digest = [0; 32];
        sh.record_digest = [0; 32];
        sh.manifest_digest = [0; 32];
        sh.import = HandoffImport::new();
        sh.last_delta_no = 0;
        sh.prev_delta_digest = [0; 32];
        sh.expired_timers = 0;
        sh.conn.reset();
        i += 1;
    }
    s.continuity.last_fence_gen = 0;
    s.continuity.path_checks = 0;
    s.continuity.tombstones = [([0; CONT_FLOW_ID_BYTES], 0); CONT_TOMBSTONES];
    s.continuity.tombstone_next = 0;
    s.continuity.keys = [EMPTY_CONT_KEY; QCONT_KEYS];
    s.continuity.key_stamp = 0;
    s.continuity.master = -1;
    s.continuity.signer = -1;
    s.continuity.signer_open = false;
    s.continuity.attest = NO_CUSTODY_ATTEST;
    s.continuity.attest_held_len = 0;
    s.continuity.vault_held_len = 0;
    s.continuity.vault_held_since = 0;
}

// ─── Bounded writer / reader ───────────────────────────────────────────

struct Writer<'a> {
    buf: &'a mut [u8],
    pos: usize,
    ok: bool,
}

impl<'a> Writer<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Writer {
            buf,
            pos: 0,
            ok: true,
        }
    }
    fn u8(&mut self, v: u8) {
        if self.ok && self.pos < self.buf.len() {
            self.buf[self.pos] = v;
            self.pos += 1;
        } else {
            self.ok = false;
        }
    }
    fn u16(&mut self, v: u16) {
        self.bytes(&v.to_le_bytes());
    }
    fn u32(&mut self, v: u32) {
        self.bytes(&v.to_le_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.bytes(&v.to_le_bytes());
    }
    fn bytes(&mut self, b: &[u8]) {
        if self.ok && self.pos + b.len() <= self.buf.len() {
            self.buf[self.pos..self.pos + b.len()].copy_from_slice(b);
            self.pos += b.len();
        } else {
            self.ok = false;
        }
    }
    /// A length-prefixed CID (u8 len + up to MAX_CID_LEN bytes).
    fn cid(&mut self, cid: &[u8; MAX_CID_LEN], len: u8) {
        let n = (len as usize).min(MAX_CID_LEN);
        self.u8(n as u8);
        self.bytes(&cid[..n]);
    }
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }
    fn u8(&mut self) -> Option<u8> {
        if self.pos < self.buf.len() {
            let v = self.buf[self.pos];
            self.pos += 1;
            Some(v)
        } else {
            None
        }
    }
    fn u16(&mut self) -> Option<u16> {
        let b = self.take(2)?;
        Some(u16::from_le_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Option<u32> {
        let b = self.take(4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u64(&mut self) -> Option<u64> {
        let b = self.take(8)?;
        Some(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.pos + n <= self.buf.len() {
            let r = &self.buf[self.pos..self.pos + n];
            self.pos += n;
            Some(r)
        } else {
            None
        }
    }
    fn cid(&mut self, out: &mut [u8; MAX_CID_LEN]) -> Option<u8> {
        let n = self.u8()? as usize;
        if n > MAX_CID_LEN {
            return None;
        }
        let b = self.take(n)?;
        out[..n].copy_from_slice(b);
        Some(n as u8)
    }
}

// ─── Vault sealing (labelled `quic-continuity`) ────────────────────────

/// Open (or lazily generate) the continuity sealing key. Negative if the
/// vault refuses, in which case no checkpoint can be produced or imported:
/// `RETRY` while the master it just made is not yet durable, else -1.
unsafe fn cont_vault_key(s: &mut QuicState, flow: &[u8; CONT_FLOW_ID_BYTES], epoch: u32) -> i32 {
    // The flow's own sealing key (`custody.rs`): unwrapped by a custody
    // transfer, else derived here from the continuity master.
    cont_flow_key(s, flow, epoch)
}

/// AAD binding a sealed set to its flow, ownership epoch, transport, kind,
/// checkpoint generation, packet-number floor and the clear part of the
/// record it rides in.
fn cont_aad(
    flow_id: &[u8; CONT_FLOW_ID_BYTES],
    epoch: u32,
    kind: u8,
    ckpt_gen: u32,
    floor: u64,
    clear: &[u8],
) -> [u8; CONT_AAD_LEN] {
    let mut aad = [0u8; CONT_AAD_LEN];
    let mut p = 0;
    aad[p..p + CONT_FLOW_ID_BYTES].copy_from_slice(flow_id);
    p += CONT_FLOW_ID_BYTES;
    aad[p..p + 4].copy_from_slice(&epoch.to_le_bytes());
    p += 4;
    aad[p] = sc::CT_QUIC;
    p += 1;
    aad[p] = kind;
    p += 1;
    aad[p..p + 4].copy_from_slice(&ckpt_gen.to_le_bytes());
    p += 4;
    aad[p..p + 8].copy_from_slice(&floor.to_le_bytes());
    p += 8;
    aad[p..p + 32].copy_from_slice(&record_sha256(clear));
    aad
}

/// Seal the plaintext at `buf[NONCE_LEN..NONCE_LEN + pt_len]` in place
/// under `handle` with `aad`: `buf` then holds `nonce ‖ ciphertext ‖ tag`,
/// so it must hold at least `pt_len + CONT_SEAL_OVERHEAD` bytes. Answers
/// the sealed length, or 0 — the plaintext zeroized — when the vault
/// refused.
unsafe fn seal_in_place(
    sys: &SyscallTable,
    handle: i32,
    aad: &[u8],
    buf: &mut [u8],
    pt_len: usize,
) -> usize {
    use kv::aead as a;
    let need = pt_len + CONT_SEAL_OVERHEAD;
    if buf.len() < need || pt_len > a::MAX_LEN - a::TAG_LEN {
        let n = buf.len().min(a::NONCE_LEN + pt_len);
        zero_bytes(&mut buf[..n]);
        return 0;
    }
    // The vault seals where the plaintext lies and appends the tag; the
    // nonce it drew goes in front, in the room left for it.
    let mut arg = [0u8; a::MAX_ARG];
    let Some(n) = a::encode(&mut arg, &[0; a::NONCE_LEN], pt_len as u32, aad) else {
        zero_bytes(&mut buf[..need]);
        return 0;
    };
    let body = &mut buf[a::NONCE_LEN..need];
    let rc = (sys.provider_call)(
        handle,
        kv::AEAD_SEAL,
        arg.as_mut_ptr(),
        n,
        body.as_mut_ptr(),
        body.len(),
    );
    let Some(nonce) = a::nonce(&arg) else {
        zero_bytes(&mut buf[..need]);
        return 0;
    };
    if rc != (pt_len + a::TAG_LEN) as i32 {
        zero_bytes(&mut buf[..need]);
        return 0;
    }
    buf[..a::NONCE_LEN].copy_from_slice(&nonce);
    need
}

/// Open `buf` (`nonce ‖ ciphertext ‖ tag`, as [`seal_in_place`] left it)
/// in place under `handle` with `aad`. Answers the plaintext length, the
/// plaintext at `buf[NONCE_LEN..]`, or 0 when the tag does not verify.
unsafe fn open_in_place(sys: &SyscallTable, handle: i32, aad: &[u8], buf: &mut [u8]) -> usize {
    use kv::aead as a;
    if buf.len() < CONT_SEAL_OVERHEAD || buf.len() - a::NONCE_LEN > a::MAX_LEN {
        return 0;
    }
    let mut nonce = [0u8; a::NONCE_LEN];
    nonce.copy_from_slice(&buf[..a::NONCE_LEN]);
    let sealed_len = buf.len() - a::NONCE_LEN;
    let mut arg = [0u8; a::MAX_ARG];
    let Some(n) = a::encode(&mut arg, &nonce, sealed_len as u32, aad) else {
        return 0;
    };
    let body = &mut buf[a::NONCE_LEN..];
    let rc = (sys.provider_call)(
        handle,
        kv::AEAD_OPEN,
        arg.as_mut_ptr(),
        n,
        body.as_mut_ptr(),
        body.len(),
    );
    if rc < 0 || rc as usize != sealed_len - a::TAG_LEN {
        return 0;
    }
    rc as usize
}

/// Zeroize a buffer that held plaintext secrets.
fn zero_bytes(buf: &mut [u8]) {
    let mut z = 0;
    while z < buf.len() {
        // SAFETY: `z` is inside `buf`; the volatile write keeps the
        // zeroing from being elided as a dead store.
        unsafe { core::ptr::write_volatile(&mut buf[z], 0) };
        z += 1;
    }
}

/// Remember that `flow` was retired at `epoch`.
fn tombstone_add(s: &mut QuicState, flow: &[u8; CONT_FLOW_ID_BYTES], epoch: u32) {
    let t = &mut s.continuity;
    let mut i = 0;
    while i < CONT_TOMBSTONES {
        if t.tombstones[i].0 == *flow {
            if epoch > t.tombstones[i].1 {
                t.tombstones[i].1 = epoch;
            }
            return;
        }
        i += 1;
    }
    let at = t.tombstone_next as usize % CONT_TOMBSTONES;
    t.tombstones[at] = (*flow, epoch);
    t.tombstone_next = ((at + 1) % CONT_TOMBSTONES) as u8;
}

/// Whether `flow` was retired here at `epoch` or later.
fn tombstoned(s: &QuicState, flow: &[u8], epoch: u32) -> bool {
    let mut i = 0;
    while i < CONT_TOMBSTONES {
        let (f, e) = &s.continuity.tombstones[i];
        if flow_eq(f, flow) && *f != [0; CONT_FLOW_ID_BYTES] && epoch <= *e {
            return true;
        }
        i += 1;
    }
    false
}

// ─── SHA-256 helper ────────────────────────────────────────────────────

fn record_sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&d[..32]);
    out
}

// ─── Serialize a live connection into a checkpoint record ──────────────

/// Encode connection `idx`'s continuity state into the scratch as the
/// checkpoint of generation `ckpt_gen`, sealing its secret set under the
/// `quic-continuity` key. Returns the record length, or 0 on refusal
/// (handshake-in-progress / closing state, stream bytes held past a gap,
/// vault refusal, or an oversize record).
unsafe fn serialize_checkpoint(
    s: &mut QuicState,
    idx: usize,
    flow_id: &[u8; CONT_FLOW_ID_BYTES],
    epoch: u32,
    ckpt_gen: u32,
) -> usize {
    if idx >= MAX_CONNS {
        return 0;
    }
    // A handshake-in-progress or closing/errored connection has no
    // exportable steady-state lifecycle, one whose peer address is
    // mid-validation has no settled path to hand over, and bytes past a gap
    // have no place in the record.
    {
        let c = &s.conns[idx];
        if !matches!(c.phase, ConnPhase::Established)
            || !c.handshake_confirmed
            || !c.peer_validated
            || c.unsettled()
            || c.peer_cid_starved
            || c.one_rtt.secret_len == 0
            || c.psk_identity_len as usize > MAX_TICKET_LEN
        {
            return 0;
        }
    }
    let handle = cont_vault_key(s, flow_id, epoch);
    if handle < 0 {
        return 0;
    }
    let sys = &*s.syscalls;
    let now_ms = dev_millis(sys);
    let c = &s.conns[idx];
    let mut w = Writer::new(&mut s.continuity.scratch);
    w.bytes(&CONT_MAGIC);
    w.bytes(flow_id);
    w.u32(epoch);
    w.u8(if c.is_server { 1 } else { 0 });
    w.cid(&c.our_cid, c.our_cid_len);
    w.cid(&c.peer_cid, c.peer_cid_len);
    w.cid(&c.original_dcid, c.original_dcid_len);
    w.bytes(&c.peer.ip);
    w.u16(c.peer.port);
    // Connection IDs (RFC 9000 §5.1): ours with its sequence, the spare we
    // issued, the peer's in use and its spare, and retirements still owed.
    // The reset tokens are in the sealed set.
    w.u64(c.our_cid_seq);
    w.u64(c.next_cid_seq);
    w.cid(&c.alt_cid, c.alt_cid_len);
    w.u64(c.alt_cid_seq);
    w.u8(u8::from(c.alt_cid_issued)
        | u8::from(c.owes_new_connection_id()) << 1
        | u8::from(c.owes_handshake_done()) << 2);
    w.u64(c.peer_cid_seq);
    w.cid(&c.spare_peer_cid, c.spare_peer_cid_len);
    w.u64(c.spare_peer_cid_seq);
    w.u64(c.peer_dcid_seq);
    w.u8(c.retire_len);
    let mut q = 0;
    while q < c.retire_len as usize {
        w.u64(c.retire_queue[q]);
        q += 1;
    }
    // Stream numbering: the next of our streams to open, the peer's that
    // have finished, and the application handle counter — so a standby
    // never reopens a stream or reuses a handle.
    w.u64(c.next_bidi_idx);
    w.u64(c.next_uni_idx);
    w.u64(c.peer_bidi_finished.base);
    w.u64(c.peer_bidi_finished.bits);
    w.u64(c.peer_uni_finished.base);
    w.u64(c.peer_uni_finished.bits);
    w.u32(c.next_app_handle);
    // The negotiated idle timeout, and what is left of the timer as a
    // REMAINING duration, never a host timestamp: of the timeout in force
    // here (the three-PTO floor included), or of a first deadline this host
    // took over and has not yet heard its peer within. 0 when there is none.
    let idle_remaining = if c.idle_timeout_ms == 0 {
        0
    } else if c.idle_first_deadline_ms != 0 {
        c.idle_first_deadline_ms.saturating_sub(now_ms)
    } else {
        let elapsed = now_ms.saturating_sub(c.last_activity_ms);
        c.idle_timeout_in_force().saturating_sub(elapsed)
    };
    w.u64(c.idle_timeout_ms);
    w.u64(idle_remaining);
    // Negotiated transport parameters / flow limits.
    w.u64(c.send_max_data);
    w.u64(c.peer_max_streams_bidi);
    w.u64(c.peer_max_streams_uni);
    w.u64(c.peer_stream_window_bidi_local);
    w.u64(c.peer_stream_window_bidi_remote);
    w.u64(c.peer_stream_window_uni);
    w.u64(c.peer_max_datagram_frame_size);
    w.u64(c.max_streams_bidi_granted);
    w.u64(c.max_streams_uni_granted);
    w.u64(u64::from(c.peer_max_ack_delay_ms));
    w.u64(u64::from(c.peer_ack_delay_exponent));
    // 1-RTT packet-number space: the floor a takeover resumes from.
    //
    // This is the reservation's high-water — the end of every block this
    // host was ever granted — and not the next number to send. The holder
    // may still emit anything below its block end, so a standby that
    // resumed from the send counter would start inside numbers this host
    // can still put on the wire: the same nonce under the same key. The
    // send counter is folded in only because two emit paths advance it
    // without drawing on the reservation.
    let hw = c.send_pn_res.high_water().max(c.one_rtt.next_send_pn);
    w.u64(hw);
    w.u64(c.one_rtt.largest_recv_pn);
    // Key-update progress, so a takeover mid-update neither starts a second
    // update before the first is acknowledged nor loses count of the phase.
    w.u8(u8::from(c.key_update_awaiting_ack));
    w.u64(c.key_update_first_pn);
    w.u32(c.one_rtt_pkts_since_phase);
    // 1-RTT CRYPTO still unacknowledged, from its acknowledged base.
    let cs = &c.crypto_send[2];
    w.u64(cs.base);
    w.u64(cs.sent);
    w.u16(cs.len as u16);
    w.bytes(&cs.buf[..cs.len]);
    w.u64(c.one_rtt.crypto_recv_offset);
    let arc = c.one_rtt.ack_tracker.count.min(MAX_ACK_RANGES as u8);
    w.u8(arc);
    let mut ri = 0;
    while ri < arc as usize {
        w.u64(c.one_rtt.ack_tracker.ranges[ri].low);
        w.u64(c.one_rtt.ack_tracker.ranges[ri].high);
        ri += 1;
    }
    w.u64(c.initial.next_send_pn);
    w.u64(c.handshake.next_send_pn);
    // Connection flow control.
    w.u64(c.send_data_used);
    w.u64(c.recv_max_data);
    w.u64(c.recv_data_consumed);
    w.u64(c.recv_delivered);
    // Congestion state.
    w.u64(c.congestion_window);
    w.u64(c.ssthresh);
    w.u64(c.bytes_in_flight);
    w.u8(c.one_rtt.key_phase);
    w.u8(c.one_rtt.secret_len);
    if !w.ok {
        return 0;
    }
    // End of the clear part. The sealed set follows its length field, and
    // is written as plaintext where its ciphertext will lie, past the room
    // for the nonce the vault draws, then sealed there: a connection's
    // buffers never pass through a step's frame.
    let clear_len = w.pos;
    let seal_at = clear_len + 2;
    let pt_at = seal_at + kv::aead::NONCE_LEN;
    w.pos = pt_at;
    let hl = c.one_rtt.secret_len as usize;
    w.bytes(&c.alt_cid_reset_token);
    w.bytes(&c.spare_peer_reset_token);
    w.bytes(&c.one_rtt.read_secret[..hl]);
    w.bytes(&c.one_rtt.write_secret[..hl]);
    w.bytes(&c.one_rtt.next_read_secret[..hl]);
    w.bytes(&c.one_rtt.next_write_secret[..hl]);
    // Header-protection keys are phase-invariant (RFC 9001 §6.1): they are
    // NOT re-derivable from a rotated traffic secret, so they travel
    // alongside the secrets.
    w.bytes(&c.one_rtt.read_keys.hp);
    w.bytes(&c.one_rtt.write_keys.hp);
    // The previous read phase, retained across a key update so a reordered
    // packet still decrypts: a takeover in that window would otherwise fail
    // the peer's straggler and, with it, the connection.
    w.u8(u8::from(c.one_rtt.prev_read_valid));
    w.bytes(&c.one_rtt.prev_read_keys.key);
    w.bytes(&c.one_rtt.prev_read_keys.iv);
    w.bytes(&c.one_rtt.prev_read_keys.hp);
    w.u8(c.psk_len);
    w.bytes(&c.psk);
    let idlen = c.psk_identity_len as usize;
    w.u16(idlen as u16);
    w.bytes(&c.psk_identity[..idlen]);
    // Retained last-emitted ciphertext for retransmission.
    w.u64(c.one_rtt.last_emitted_pn);
    let lel = c.one_rtt.last_emitted_len.min(c.one_rtt.last_emitted.len());
    w.u16(lel as u16);
    w.bytes(&c.one_rtt.last_emitted[..lel]);
    // Streams (open uni + bidi), buffers included.
    let mut count = 0u8;
    let mut k = 0;
    while k < MAX_UNI_STREAMS {
        if c.uni_streams[k].allocated {
            count += 1;
        }
        k += 1;
    }
    k = 0;
    while k < MAX_BIDI_STREAMS {
        if c.bidi_streams[k].allocated {
            count += 1;
        }
        k += 1;
    }
    w.u8(count);
    k = 0;
    while k < MAX_UNI_STREAMS {
        let st = &c.uni_streams[k];
        if st.allocated {
            w.u8(1);
            w.u8(if st.locally_initiated { 1 } else { 0 });
            w.u64(st.stream_id);
            w.u32(st.app.handle);
            w.u64(st.send.base);
            w.u64(st.send.sent);
            w.u64(st.recv.off);
            w.u8(if st.send.fin { 1 } else { 0 });
            w.u8(if st.recv.fin { 1 } else { 0 });
            w.u64(st.flow.send_max_data);
            w.u64(st.flow.recv_max_data);
            w.u64(st.flow.recv_consumed);
            w.u16(st.send.len as u16);
            w.bytes(&st.send.buf[..st.send.len]);
            let rl = st.recv.len.min(st.recv.buf.len());
            w.u16(rl as u16);
            w.bytes(&st.recv.buf[..rl]);
        }
        k += 1;
    }
    k = 0;
    while k < MAX_BIDI_STREAMS {
        let st = &c.bidi_streams[k];
        if st.allocated {
            w.u8(2);
            w.u8(if st.locally_initiated { 1 } else { 0 });
            w.u64(st.stream_id);
            w.u32(st.app.handle);
            w.u64(st.send.base);
            w.u64(st.send.sent);
            w.u64(st.recv.off);
            w.u8(if st.send.fin { 1 } else { 0 });
            w.u8(if st.recv.fin { 1 } else { 0 });
            w.u64(st.flow.send_max_data);
            w.u64(st.flow.recv_max_data);
            w.u64(st.flow.recv_consumed);
            w.u16(st.send.len as u16);
            w.bytes(&st.send.buf[..st.send.len]);
            let rl = st.recv.len.min(st.recv.buf.len());
            w.u16(rl as u16);
            w.bytes(&st.recv.buf[..rl]);
        }
        k += 1;
    }
    let pt_len = w.pos - pt_at;
    let ok = w.ok;
    let scratch = &mut s.continuity.scratch;
    if !ok || pt_at + pt_len + kv::aead::TAG_LEN > scratch.len() {
        let end = scratch.len().min(pt_at + pt_len);
        zero_bytes(&mut scratch[pt_at..end]);
        return 0;
    }
    let Some((clear, rest)) = scratch.split_at_mut_checked(seal_at) else {
        return 0;
    };
    let aad = cont_aad(
        flow_id,
        epoch,
        CONT_SEAL_CHECKPOINT,
        ckpt_gen,
        hw,
        &clear[..clear_len],
    );
    let sealed_len = seal_in_place(sys, handle, &aad, rest, pt_len);
    if sealed_len == 0 {
        return 0;
    }
    clear[clear_len..seal_at].copy_from_slice(&(sealed_len as u16).to_le_bytes());
    seal_at + sealed_len
}

// ─── Import a checkpoint record into a shadow connection ───────────────

/// Validate and deserialize `record` — the checkpoint of generation
/// `ckpt_gen` — into shadow `conn`, opening its sealed set in place under
/// the `quic-continuity` key. Returns a `sc::STATUS_*` code; anything but
/// `STATUS_OK` means the shadow is discarded whole. The sealed region of
/// `record` is zeroized whichever way it ends. The staged connection is
/// left NON-EMITTING (a shadow phase) — it becomes live only at ACTIVATE.
unsafe fn import_checkpoint(
    sys: &SyscallTable,
    handle: i32,
    conn: &mut QuicConnection,
    flow_id: &[u8; CONT_FLOW_ID_BYTES],
    epoch: u32,
    ckpt_gen: u32,
    record: &mut [u8],
) -> u8 {
    if handle < 0 {
        return sc::STATUS_CORRUPT;
    }
    let mut r = Reader::new(record);
    // Magic + flow + epoch.
    let magic = match r.take(4) {
        Some(m) => m,
        None => return sc::STATUS_CORRUPT,
    };
    if magic != CONT_MAGIC {
        return sc::STATUS_CORRUPT;
    }
    let rec_flow = match r.take(16) {
        Some(f) => f,
        None => return sc::STATUS_CORRUPT,
    };
    if rec_flow != &flow_id[..] {
        return sc::STATUS_CORRUPT;
    }
    let rec_epoch = match r.u32() {
        Some(v) => v,
        None => return sc::STATUS_CORRUPT,
    };
    if rec_epoch != epoch {
        return sc::STATUS_CORRUPT;
    }
    conn.reset();
    let flags = match r.u8() {
        Some(v) => v,
        None => return sc::STATUS_CORRUPT,
    };
    conn.is_server = flags & 1 != 0;
    // CIDs preserved verbatim.
    match r.cid(&mut conn.our_cid) {
        Some(n) => conn.our_cid_len = n,
        None => return sc::STATUS_CORRUPT,
    }
    match r.cid(&mut conn.peer_cid) {
        Some(n) => conn.peer_cid_len = n,
        None => return sc::STATUS_CORRUPT,
    }
    match r.cid(&mut conn.original_dcid) {
        Some(n) => conn.original_dcid_len = n,
        None => return sc::STATUS_CORRUPT,
    }
    let ip: [u8; 16] = match r.take(16) {
        Some(b) => {
            let mut a = [0u8; 16];
            a.copy_from_slice(b);
            a
        }
        None => return sc::STATUS_CORRUPT,
    };
    let port = match r.u16() {
        Some(v) => v,
        None => return sc::STATUS_CORRUPT,
    };
    conn.peer = PeerAddr { ip, port };
    conn.recv_ip = ip;
    conn.recv_port = port;
    // Exported only once the address was validated: it is the settled one.
    conn.peer_validated = true;
    conn.last_valid_peer = conn.peer;
    macro_rules! rd_u64 {
        ($field:expr) => {
            match r.u64() {
                Some(v) => $field = v,
                None => return sc::STATUS_CORRUPT,
            }
        };
    }
    // Connection IDs.
    rd_u64!(conn.our_cid_seq);
    rd_u64!(conn.next_cid_seq);
    match r.cid(&mut conn.alt_cid) {
        Some(n) => conn.alt_cid_len = n,
        None => return sc::STATUS_CORRUPT,
    }
    rd_u64!(conn.alt_cid_seq);
    let known = if conn.is_server { 7 } else { 3 };
    let frame_flags = match r.u8() {
        Some(v) if v <= known => v,
        _ => return sc::STATUS_CORRUPT,
    };
    conn.alt_cid_issued = frame_flags & 1 != 0;
    conn.new_cid_tx_pending = frame_flags & 2 != 0;
    // The frame ends the client's use of its Handshake keys, and nothing
    // later stands in for it: sent once more, unless it was acknowledged.
    conn.pending_handshake_done = frame_flags & 4 != 0;
    rd_u64!(conn.peer_cid_seq);
    match r.cid(&mut conn.spare_peer_cid) {
        Some(n) => conn.spare_peer_cid_len = n,
        None => return sc::STATUS_CORRUPT,
    }
    rd_u64!(conn.spare_peer_cid_seq);
    rd_u64!(conn.peer_dcid_seq);
    let retire_len = match r.u8() {
        Some(v) if v as usize <= RETIRE_QUEUE => v,
        _ => return sc::STATUS_CORRUPT,
    };
    let mut q = 0;
    while q < retire_len as usize {
        rd_u64!(conn.retire_queue[q]);
        q += 1;
    }
    conn.retire_len = retire_len;
    // Impossible relations: an ID of ours at or past the next to issue.
    if conn.our_cid_seq >= conn.next_cid_seq
        || (conn.alt_cid_len > 0 && conn.alt_cid_seq >= conn.next_cid_seq)
    {
        return sc::STATUS_CORRUPT;
    }
    // Stream numbering.
    rd_u64!(conn.next_bidi_idx);
    rd_u64!(conn.next_uni_idx);
    rd_u64!(conn.peer_bidi_finished.base);
    rd_u64!(conn.peer_bidi_finished.bits);
    rd_u64!(conn.peer_uni_finished.base);
    rd_u64!(conn.peer_uni_finished.bits);
    match r.u32() {
        Some(v) if v != 0 => conn.next_app_handle = v,
        _ => return sc::STATUS_CORRUPT,
    }
    rd_u64!(conn.idle_timeout_ms);
    rd_u64!(conn.idle_carried_ms);
    rd_u64!(conn.send_max_data);
    rd_u64!(conn.peer_max_streams_bidi);
    rd_u64!(conn.peer_max_streams_uni);
    rd_u64!(conn.peer_stream_window_bidi_local);
    rd_u64!(conn.peer_stream_window_bidi_remote);
    rd_u64!(conn.peer_stream_window_uni);
    rd_u64!(conn.peer_max_datagram_frame_size);
    rd_u64!(conn.max_streams_bidi_granted);
    rd_u64!(conn.max_streams_uni_granted);
    conn.peer_max_ack_delay_ms = match r.u64() {
        Some(v) if v < MAX_ACK_DELAY_LIMIT => v as u32,
        _ => return sc::STATUS_CORRUPT,
    };
    conn.peer_ack_delay_exponent = match r.u64() {
        Some(v) if v <= ACK_DELAY_EXPONENT_MAX => v as u8,
        _ => return sc::STATUS_CORRUPT,
    };
    let next_send_pn = match r.u64() {
        Some(v) => v,
        None => return sc::STATUS_CORRUPT,
    };
    let largest_recv_pn = match r.u64() {
        Some(v) => v,
        None => return sc::STATUS_CORRUPT,
    };
    // Impossible relation: cannot have acked past what we will send next.
    if largest_recv_pn != 0 && largest_recv_pn > next_send_pn.saturating_add(1 << 20) {
        return sc::STATUS_CORRUPT;
    }
    conn.one_rtt.next_send_pn = next_send_pn;
    conn.one_rtt.largest_recv_pn = largest_recv_pn;
    let (Some(ku_wait), Some(ku_first), Some(since)) = (r.u8(), r.u64(), r.u32()) else {
        return sc::STATUS_CORRUPT;
    };
    if ku_wait > 1 {
        return sc::STATUS_CORRUPT;
    }
    conn.key_update_awaiting_ack = ku_wait == 1;
    conn.key_update_first_pn = ku_first;
    conn.one_rtt_pkts_since_phase = since;
    let (Some(cs_base), Some(cs_sent), Some(cs_len)) = (r.u64(), r.u64(), r.u16()) else {
        return sc::STATUS_CORRUPT;
    };
    let cs_len = cs_len as usize;
    if cs_len > QUIC_CRYPTO_BUF || cs_sent < cs_base || cs_sent - cs_base > cs_len as u64 {
        return sc::STATUS_CORRUPT;
    }
    let Some(cs_bytes) = r.take(cs_len) else {
        return sc::STATUS_CORRUPT;
    };
    import_send_half(&mut conn.crypto_send[2], cs_base, cs_sent, false, cs_bytes);
    rd_u64!(conn.one_rtt.crypto_recv_offset);
    let arc = match r.u8() {
        Some(v) => v,
        None => return sc::STATUS_CORRUPT,
    };
    if arc as usize > MAX_ACK_RANGES {
        return sc::STATUS_CORRUPT;
    }
    conn.one_rtt.ack_tracker = AckTracker::new();
    let mut ai = 0;
    while ai < arc as usize {
        let low = match r.u64() {
            Some(v) => v,
            None => return sc::STATUS_CORRUPT,
        };
        let high = match r.u64() {
            Some(v) => v,
            None => return sc::STATUS_CORRUPT,
        };
        if low > high {
            return sc::STATUS_CORRUPT;
        }
        conn.one_rtt.ack_tracker.ranges[ai] = AckRange { low, high };
        // Which numbers the primary had stopped keeping is not in the
        // record; none below the lowest range is taken here.
        conn.one_rtt.ack_tracker.floor = low;
        ai += 1;
    }
    conn.one_rtt.ack_tracker.count = arc;
    rd_u64!(conn.initial.next_send_pn);
    rd_u64!(conn.handshake.next_send_pn);
    rd_u64!(conn.send_data_used);
    rd_u64!(conn.recv_max_data);
    rd_u64!(conn.recv_data_consumed);
    rd_u64!(conn.recv_delivered);
    // Congestion restarts conservatively — cap cwnd, clear recovery.
    let _exported_cwnd = match r.u64() {
        Some(v) => v,
        None => return sc::STATUS_CORRUPT,
    };
    let _exported_ssthresh = match r.u64() {
        Some(v) => v,
        None => return sc::STATUS_CORRUPT,
    };
    let _exported_in_flight = match r.u64() {
        Some(v) => v,
        None => return sc::STATUS_CORRUPT,
    };
    conn.congestion_window = INITIAL_WINDOW;
    conn.ssthresh = u64::MAX;
    conn.bytes_in_flight = 0;
    conn.recovery_start_time = 0;
    let key_phase = match r.u8() {
        Some(v) => v,
        None => return sc::STATUS_CORRUPT,
    };
    if key_phase > 1 {
        return sc::STATUS_CORRUPT;
    }
    conn.one_rtt.key_phase = key_phase;
    let secret_len = match r.u8() {
        Some(v) => v,
        None => return sc::STATUS_CORRUPT,
    };
    if secret_len != 32 && secret_len != 48 {
        return sc::STATUS_CORRUPT;
    }
    conn.one_rtt.secret_len = secret_len;
    // End of the clear part. The sealed set's length comes from the
    // record, and is held to what the record has left before anything is
    // opened; the AAD binds the set to the clear part just read, to the
    // generation this import is of, and to the floor it carries.
    let clear_len = r.pos;
    let sealed_len = match r.u16() {
        Some(v) => v as usize,
        None => return sc::STATUS_CORRUPT,
    };
    let seal_at = r.pos;
    if sealed_len < CONT_SEAL_OVERHEAD || seal_at + sealed_len != record.len() {
        return sc::STATUS_CORRUPT;
    }
    let Some((clear, sealed)) = record.split_at_mut_checked(seal_at) else {
        return sc::STATUS_CORRUPT;
    };
    let aad = cont_aad(
        flow_id,
        epoch,
        CONT_SEAL_CHECKPOINT,
        ckpt_gen,
        next_send_pn,
        &clear[..clear_len],
    );
    let n = open_in_place(sys, handle, &aad, sealed);
    if n == 0 {
        return sc::STATUS_CORRUPT;
    }
    let pt = &mut sealed[kv::aead::NONCE_LEN..kv::aead::NONCE_LEN + n];
    let st = import_sealed_set(conn, secret_len as usize, pt);
    zero_bytes(pt);
    if st != sc::STATUS_OK {
        return st;
    }
    // An exported connection is past its handshake (RFC 9001 §4.9).
    conn.initial.discarded = true;
    conn.handshake.discarded = true;
    // Staged but NON-EMITTING: phase stays Idle until ACTIVATE promotes it.
    // The reservation is seeded with the checkpoint's high-water as its
    // floor and carries no grant, so no value can emit before ACTIVATE
    // installs the post-takeover epoch and the directory's floor.
    conn.handshake_confirmed = true;
    conn.framed_app_surface = true;
    conn.send_pn_res = NonceReservation::resume(epoch, next_send_pn);
    conn.cont_epoch = epoch;
    sc::STATUS_OK
}

/// Decode the opened sealed set `pt` into `conn`: the reset tokens, the
/// secret set (`hl`-byte secrets), the retained last-emitted packet and the
/// streams. The caller zeroizes `pt` afterwards.
fn import_sealed_set(conn: &mut QuicConnection, hl: usize, pt: &[u8]) -> u8 {
    let mut r = Reader::new(pt);
    match r.take(16) {
        Some(t) => conn.alt_cid_reset_token.copy_from_slice(t),
        None => return sc::STATUS_CORRUPT,
    }
    match r.take(16) {
        Some(t) => conn.spare_peer_reset_token.copy_from_slice(t),
        None => return sc::STATUS_CORRUPT,
    }
    macro_rules! rd_bytes {
        ($dst:expr, $n:expr) => {
            match r.take($n) {
                Some(b) => $dst.copy_from_slice(b),
                None => return sc::STATUS_CORRUPT,
            }
        };
    }
    rd_bytes!(conn.one_rtt.read_secret[..hl], hl);
    rd_bytes!(conn.one_rtt.write_secret[..hl], hl);
    rd_bytes!(conn.one_rtt.next_read_secret[..hl], hl);
    rd_bytes!(conn.one_rtt.next_write_secret[..hl], hl);
    let mut read_hp = [0u8; QUIC_HP_KEY_LEN];
    rd_bytes!(read_hp, QUIC_HP_KEY_LEN);
    let mut write_hp = [0u8; QUIC_HP_KEY_LEN];
    rd_bytes!(write_hp, QUIC_HP_KEY_LEN);
    let prev_valid = match r.u8() {
        Some(v) => v & 1 == 1,
        None => return sc::STATUS_CORRUPT,
    };
    let mut prev_key = [0u8; QUIC_KEY_LEN];
    let mut prev_iv = [0u8; QUIC_IV_LEN];
    let mut prev_hp = [0u8; QUIC_HP_KEY_LEN];
    rd_bytes!(prev_key, QUIC_KEY_LEN);
    rd_bytes!(prev_iv, QUIC_IV_LEN);
    rd_bytes!(prev_hp, QUIC_HP_KEY_LEN);
    let prev = QuicKeys::new(prev_key, prev_iv, prev_hp);
    conn.psk_len = match r.u8() {
        Some(v) => v,
        None => return sc::STATUS_CORRUPT,
    };
    rd_bytes!(conn.psk, 48);
    let idlen = match r.u16() {
        Some(v) if v as usize <= MAX_TICKET_LEN => v as usize,
        _ => return sc::STATUS_CORRUPT,
    };
    rd_bytes!(conn.psk_identity[..idlen], idlen);
    conn.psk_identity_len = idlen as u8;
    // Rebuild the packet-protection keys from the opened secrets, then
    // restore the phase-invariant header-protection keys (RFC 9001 §6.1):
    // deriving hp from a rotated traffic secret would not match the peer.
    conn.one_rtt.read_keys = secret_to_keys(&conn.one_rtt.read_secret[..hl]);
    conn.one_rtt.read_keys.set_hp(read_hp);
    conn.one_rtt.write_keys = secret_to_keys(&conn.one_rtt.write_secret[..hl]);
    conn.one_rtt.write_keys.set_hp(write_hp);
    conn.one_rtt.next_read_keys = next_keys(&conn.one_rtt.next_read_secret[..hl], read_hp);
    conn.one_rtt.next_write_keys = next_keys(&conn.one_rtt.next_write_secret[..hl], write_hp);
    conn.one_rtt.next_keys_ready = true;
    conn.one_rtt.prev_read_keys = prev;
    conn.one_rtt.prev_read_valid = prev_valid;
    conn.one_rtt.keys_set = true;
    // The retained last-emitted packet.
    let last_pn = match r.u64() {
        Some(v) => v,
        None => return sc::STATUS_CORRUPT,
    };
    let lel = match r.u16() {
        Some(v) => v as usize,
        None => return sc::STATUS_CORRUPT,
    };
    if lel > conn.one_rtt.last_emitted.len() {
        return sc::STATUS_CORRUPT;
    }
    rd_bytes!(conn.one_rtt.last_emitted[..lel], lel);
    conn.one_rtt.last_emitted_len = lel;
    conn.one_rtt.last_emitted_pn = last_pn;
    // Streams.
    let scount = match r.u8() {
        Some(v) => v,
        None => return sc::STATUS_CORRUPT,
    };
    if scount as usize > MAX_UNI_STREAMS + MAX_BIDI_STREAMS {
        return sc::STATUS_CORRUPT;
    }
    let mut uni_i = 0;
    let mut bidi_i = 0;
    let mut si = 0;
    while si < scount as usize {
        let kind = match r.u8() {
            Some(v) => v,
            None => return sc::STATUS_CORRUPT,
        };
        // Refused here, before anything is sized against it. Every length
        // guard below is written per kind, so an unknown kind satisfies none
        // of them and would carry an unbounded length into a fixed buffer.
        if kind != 1 && kind != 2 {
            return sc::STATUS_CORRUPT;
        }
        let local = match r.u8() {
            Some(v) => v != 0,
            None => return sc::STATUS_CORRUPT,
        };
        let stream_id = match r.u64() {
            Some(v) => v,
            None => return sc::STATUS_CORRUPT,
        };
        let handle = match r.u32() {
            Some(v) => v,
            None => return sc::STATUS_CORRUPT,
        };
        let send_base = match r.u64() {
            Some(v) => v,
            None => return sc::STATUS_CORRUPT,
        };
        let send_sent = match r.u64() {
            Some(v) => v,
            None => return sc::STATUS_CORRUPT,
        };
        let recv_off = match r.u64() {
            Some(v) => v,
            None => return sc::STATUS_CORRUPT,
        };
        let send_fin = match r.u8() {
            Some(v) => v != 0,
            None => return sc::STATUS_CORRUPT,
        };
        let recv_fin = match r.u8() {
            Some(v) => v != 0,
            None => return sc::STATUS_CORRUPT,
        };
        let f_send = match r.u64() {
            Some(v) => v,
            None => return sc::STATUS_CORRUPT,
        };
        let f_recv = match r.u64() {
            Some(v) => v,
            None => return sc::STATUS_CORRUPT,
        };
        let f_cons = match r.u64() {
            Some(v) => v,
            None => return sc::STATUS_CORRUPT,
        };
        let sl = match r.u16() {
            Some(v) => v as usize,
            None => return sc::STATUS_CORRUPT,
        };
        // The held bytes run from the acknowledged base past everything
        // sent; a record claiming otherwise describes no real stream.
        if kind == 1 && sl > UNI_SEND_BUF
            || kind == 2 && sl > BIDI_SEND_BUF
            || send_sent < send_base
            || send_sent - send_base > sl as u64
        {
            return sc::STATUS_CORRUPT;
        }
        let sbytes = match r.take(sl) {
            Some(b) => b,
            None => return sc::STATUS_CORRUPT,
        };
        let rl = match r.u16() {
            Some(v) => v as usize,
            None => return sc::STATUS_CORRUPT,
        };
        if kind == 1 && rl > UNI_RECV_BUF || kind == 2 && rl > BIDI_RECV_BUF {
            return sc::STATUS_CORRUPT;
        }
        let rbytes = match r.take(rl) {
            Some(b) => b,
            None => return sc::STATUS_CORRUPT,
        };
        if kind == 1 {
            if uni_i >= MAX_UNI_STREAMS {
                return sc::STATUS_CORRUPT;
            }
            let st = &mut conn.uni_streams[uni_i];
            *st = UniStream::empty();
            st.allocated = true;
            st.locally_initiated = local;
            st.stream_id = stream_id;
            st.app.handle = handle;
            st.app.open_sent = true;
            st.recv.off = recv_off;
            st.recv.fin = recv_fin;
            st.flow.send_max_data = f_send;
            st.flow.recv_max_data = f_recv;
            st.flow.recv_consumed = f_cons;
            import_send_half(&mut st.send, send_base, send_sent, send_fin, sbytes);
            st.recv.buf[..rl].copy_from_slice(rbytes);
            st.recv.len = rl;
            uni_i += 1;
        } else {
            if bidi_i >= MAX_BIDI_STREAMS {
                return sc::STATUS_CORRUPT;
            }
            let st = &mut conn.bidi_streams[bidi_i];
            *st = BidiStream::empty();
            st.allocated = true;
            st.locally_initiated = local;
            st.stream_id = stream_id;
            st.app.handle = handle;
            st.app.open_sent = true;
            st.recv.off = recv_off;
            st.recv.fin = recv_fin;
            st.flow.send_max_data = f_send;
            st.flow.recv_max_data = f_recv;
            st.flow.recv_consumed = f_cons;
            import_send_half(&mut st.send, send_base, send_sent, send_fin, sbytes);
            st.recv.buf[..rl].copy_from_slice(rbytes);
            st.recv.len = rl;
            bidi_i += 1;
        }
        si += 1;
    }
    if r.pos != pt.len() {
        return sc::STATUS_CORRUPT;
    }
    sc::STATUS_OK
}

/// Promote an imported connection to a live slot under a strictly higher
/// epoch and a non-zero fence generation. `floor` is the directory's: the
/// end of every 1-RTT block it ever granted the flow, which the reservation
/// resumes from so packet numbers never repeat across the takeover; one
/// below the shadow's mirrored view of the old owner's emission is refused,
/// since the directory cannot have granted less than was emitted. The
/// connection is the peer's same connection on the same validated address;
/// what the standby lacks is the primary's view of the path, so congestion
/// control and the round-trip estimate start afresh. Returns the live
/// connection index, or -1 on refusal.
///
/// `from` is copied into the live slot, not moved through the stack: a
/// connection is too large for a step's frame. The caller clears it.
///
/// # Safety
/// `from` points to a connection inside `s` that is not one of `s.conns`'
/// free slots, and nothing else holds a reference to it.
unsafe fn activate_shadow(
    s: &mut QuicState,
    from: *mut QuicConnection,
    new_epoch: u32,
    fence_gen: u32,
    prior_epoch: u32,
    floor: u64,
) -> i32 {
    if fence_gen == 0 || new_epoch <= prior_epoch || floor < shadow_floor(&*from) {
        return abi::answer::FAILED;
    }
    // The new path's challenge, from the CSPRNG or not at all: one an
    // off-path attacker could predict would validate an address it does
    // not hold. Refused like a missing slot, the connection retired.
    let mut challenge = [0u8; 8];
    if dev_csprng_fill(&*s.syscalls, challenge.as_mut_ptr(), 8) < 0 {
        retire_connection(&mut *from);
        return abi::answer::FAILED;
    }
    let idx = match alloc_shadow_live_slot(s) {
        Some(i) => i,
        None => {
            // Refused for want of a slot. The connection handed in holds
            // every opened secret; it is retired here rather than left
            // with them still in it.
            retire_connection(&mut *from);
            return abi::answer::FAILED;
        }
    };
    // The session is announced here under an id of this host's: the slot's
    // next one, whatever the shadow was numbered.
    let session_gen = s.conns[idx].session_gen;
    core::ptr::copy_nonoverlapping(from, core::ptr::addr_of_mut!(s.conns[idx]), 1);
    let c = &mut s.conns[idx];
    c.session_gen = session_gen;
    c.phase = ConnPhase::Established;
    c.cont_epoch = new_epoch;
    // Resume the send reservation at the directory's floor, fenced by the
    // new epoch. Every number below it belonged to the old owner's blocks
    // and is never re-emitted; the first emission waits for the directory's
    // grant under the new epoch — this connection's numbers are the
    // directory's to give, never its own.
    c.send_pn_res = NonceReservation::resume(new_epoch, floor);
    c.pn_res_durable = true;
    c.one_rtt.next_send_pn = floor;
    // A limit the primary raised may not have reached the peer, and a peer
    // at the one it knows of waits for it: each is told again (RFC 9000
    // §13.3). A unidirectional stream of ours has none to tell.
    c.max_data_tx_pending = true;
    c.max_streams_tx_pending = true;
    c.max_streams_uni_tx_pending = true;
    for st in c.bidi_streams.iter_mut().filter(|st| st.allocated) {
        st.flow.recv_max_data_tx_pending = true;
    }
    for st in c.uni_streams.iter_mut().filter(|st| st.allocated) {
        st.flow.recv_max_data_tx_pending = !st.locally_initiated;
    }
    // This host's path to the peer starts from initial congestion and RTT
    // state (RFC 9002 §B.3, §5.3); nothing it sends is in flight yet.
    c.bytes_in_flight = 0;
    c.congestion_window = INITIAL_WINDOW;
    c.ssthresh = u64::MAX;
    c.recovery_start_time = 0;
    c.rtt = RttSample::new();
    c.pto_count = 0;
    // The idle timer. The connection keeps the timeout it negotiated with
    // its peer — this host's own advertisement never reached that peer. What
    // was left of the primary's timer (its three-PTO floor applied there)
    // becomes one first deadline: the connection ends at it unless the peer
    // is heard first, and from the first packet heard the ordinary timer
    // runs at the timeout in force here. A remainder of 0 ends it at the
    // first sweep.
    let now = dev_millis(&*s.syscalls).max(1);
    c.last_activity_ms = now;
    c.idle_first_deadline_ms = if c.idle_timeout_ms == 0 {
        0
    } else {
        now.saturating_add(c.idle_carried_ms)
    };
    c.idle_carried_ms = 0;
    // The path the primary validated is not one this host has (RFC 9000
    // §8.2): until the client answers a PATH_CHALLENGE
    // from here, this host sends it at most three times what it has
    // received from it, and a validation that never completes ends the
    // connection rather than assuming the path.
    c.peer_validated = false;
    c.last_valid_peer = PeerAddr::unset();
    c.amp_rx = 0;
    c.amp_tx = 0;
    c.cand_ip = c.peer.ip;
    c.cand_port = c.peer.port;
    c.path_challenge_data = challenge;
    c.path_validating = true;
    c.path_validate_ms = now;
    c.path_challenge_tx_ms = 0;
    c.path_challenge_tx_pending = true;
    c.old_path_validating = false;
    s.continuity.last_fence_gen = fence_gen;
    s.continuity.path_checks = s.continuity.path_checks.wrapping_add(1);
    idx as i32
}

/// The shadow's view of what the old owner may have emitted: the floor its
/// checkpoint carried, raised by every mirrored send since.
fn shadow_floor(c: &QuicConnection) -> u64 {
    c.send_pn_res.high_water().max(c.one_rtt.next_send_pn)
}

/// The flow identity of a QUIC connection the anchor surface names
/// (`tc_flow_id_quic`, contracts/net/transport_continuity.rs): `0xF7`, then
/// SHA-256 over `"fxqc.flow" ‖ our connection ID`, first fifteen bytes.
pub fn quic_flow_id(cid: &[u8]) -> [u8; CONT_FLOW_ID_BYTES] {
    let mut h = Sha256::new();
    h.update(b"fxqc.flow");
    h.update(cid);
    let d = h.finalize();
    let mut f = [0u8; CONT_FLOW_ID_BYTES];
    f[0] = 0xF7;
    f[1..16].copy_from_slice(&d[..15]);
    f
}

/// An established connection not yet bound to a flow, whose identity is
/// `flow` (`quic_flow_id` of its connection ID): bound to it at `epoch`.
unsafe fn bind_by_cid(
    s: &mut QuicState,
    flow: &[u8; CONT_FLOW_ID_BYTES],
    epoch: u32,
) -> Option<usize> {
    if flow[0] != 0xF7 {
        return None;
    }
    let mut i = 0;
    while i < MAX_CONNS {
        let c = &s.conns[i];
        if c.phase == ConnPhase::Established
            && c.cont_flow_id == [0; CONT_FLOW_ID_BYTES]
            && quic_flow_id(&c.our_cid[..c.our_cid_len as usize]) == *flow
        {
            s.conns[i].cont_flow_id = *flow;
            s.conns[i].cont_epoch = epoch;
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Find a free live slot for an activated shadow.
unsafe fn alloc_shadow_live_slot(s: &QuicState) -> Option<usize> {
    let mut i = 0;
    while i < MAX_CONNS {
        if s.conns[i].phase == ConnPhase::Idle {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// RETIRE the old owner: destroy its keys and replicated buffers.
/// Zeroizes every secret so a test can prove custody ended.
unsafe fn retire_connection(conn: &mut QuicConnection) {
    zero_secret(&mut conn.one_rtt.read_secret);
    zero_secret(&mut conn.one_rtt.write_secret);
    zero_secret(&mut conn.one_rtt.next_read_secret);
    zero_secret(&mut conn.one_rtt.next_write_secret);
    conn.one_rtt.read_keys = QuicKeys::empty();
    conn.one_rtt.write_keys = QuicKeys::empty();
    conn.one_rtt.next_read_keys = QuicKeys::empty();
    conn.one_rtt.next_write_keys = QuicKeys::empty();
    conn.one_rtt.prev_read_keys = QuicKeys::empty();
    conn.one_rtt.prev_read_valid = false;
    conn.one_rtt.keys_set = false;
    conn.one_rtt.next_keys_ready = false;
    let mut z = 0;
    while z < 48 {
        core::ptr::write_volatile(&mut conn.psk[z], 0);
        z += 1;
    }
    conn.psk_len = 0;
    conn.phase = ConnPhase::Closed;
}

fn zero_secret(buf: &mut [u8; 48]) {
    let mut i = 0;
    while i < 48 {
        unsafe { core::ptr::write_volatile(&mut buf[i], 0) };
        i += 1;
    }
}

// ─── Shadow slot management + cont_in dispatch ─────────────────────────

fn flow_eq(a: &[u8; CONT_FLOW_ID_BYTES], b: &[u8]) -> bool {
    b.len() == CONT_FLOW_ID_BYTES && &a[..] == b
}

unsafe fn find_shadow(s: &QuicState, flow: &[u8]) -> Option<usize> {
    let mut i = 0;
    while i < MAX_SHADOW_SLOTS {
        if s.continuity.shadows[i].phase != ShadowPhase::Free
            && flow_eq(&s.continuity.shadows[i].flow_id, flow)
        {
            return Some(i);
        }
        i += 1;
    }
    None
}

unsafe fn free_shadow(s: &QuicState) -> Option<usize> {
    let mut i = 0;
    while i < MAX_SHADOW_SLOTS {
        if s.continuity.shadows[i].phase == ShadowPhase::Free {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Emit an `MSG_SC_CONTINUITY` reply on `cont_out`.
unsafe fn cont_reply(
    s: &mut QuicState,
    flow: &[u8],
    epoch: u32,
    record: u8,
    status: u8,
    body: &[u8],
) -> bool {
    if s.cont_out < 0 {
        return false;
    }
    let sys = &*s.syscalls;
    // Room for the largest body: custody evidence (`[op][reason][evidence]`).
    let mut payload = [0u8; sc::CONTINUITY_HEADER_LEN + 2 + sc::custody::EVIDENCE_MAX];
    let mut p = 0;
    let fl = flow.len().min(CONT_FLOW_ID_BYTES);
    payload[..fl].copy_from_slice(&flow[..fl]);
    p += CONT_FLOW_ID_BYTES;
    payload[p..p + 4].copy_from_slice(&epoch.to_le_bytes());
    p += 4;
    payload[p] = record;
    p += 1;
    payload[p] = status;
    p += 1;
    let n = body.len().min(payload.len() - p);
    payload[p..p + n].copy_from_slice(&body[..n]);
    p += n;
    let mut scratch =
        [0u8; NET_FRAME_HDR + sc::CONTINUITY_HEADER_LEN + 2 + sc::custody::EVIDENCE_MAX];
    net_write_frame(
        sys,
        s.cont_out,
        sc::MSG_SC_CONTINUITY,
        payload.as_ptr(),
        p,
        scratch.as_mut_ptr(),
        scratch.len(),
    ) != 0
}

/// Handle one framed command on `cont_in`. `payload` is the frame body
/// (past the 3-byte TLV header). This is the whole CT_QUIC lifecycle.
unsafe fn cont_apply(s: &mut QuicState, msg_type: u8, payload: &[u8]) {
    match msg_type {
        CONT_RESERVATION_GRANT => cont_apply_grant(s, payload),
        sc::CMD_SC_PAIR_PREPARE => cont_apply_pair_prepare(s, payload),
        sc::CMD_SC_QUIESCE_BEGIN => cont_apply_quiesce(s, payload, true),
        sc::CMD_SC_QUIESCE_STATUS => cont_apply_quiesce(s, payload, false),
        sc::CMD_SC_CUT_EXPORT => cont_apply_cut_export(s, payload),
        sc::CMD_SC_CHECKPOINT_BEGIN => cont_apply_ckpt_begin(s, payload),
        sc::CMD_SC_CHECKPOINT_NEXT => cont_apply_ckpt_next(s, payload),
        sc::CMD_SC_CHECKPOINT_COMMIT => cont_apply_ckpt_commit(s, payload),
        sc::CMD_SC_DELTA_APPLY => cont_apply_delta(s, payload),
        sc::CMD_SC_DELTA_ACK => cont_apply_delta_ack(s, payload),
        sc::CMD_SC_CUT_IMPORT => cont_apply_cut_import(s, payload),
        sc::CMD_SC_EMISSION_ARM => cont_apply_emission_arm(s, payload),
        sc::CMD_SC_ACTIVATE => cont_apply_activate(s, payload),
        sc::CMD_SC_RETIRE => cont_apply_retire(s, payload),
        sc::CMD_SC_ABORT => cont_apply_abort(s, payload),
        sc::MSG_SC_CONTINUITY => cont_apply_relayed(s, payload),
        sc::CMD_SC_CUSTODY => handle_custody(s, payload),
        _ => {}
    }
}

/// Find a live (non-shadow) connection by its bound continuity flow id.
unsafe fn find_live_by_flow(s: &QuicState, flow: &[u8]) -> Option<usize> {
    // A connection that was never bound to a flow keeps the all-zero id it
    // was constructed with, so a zeroed flow would match the first live
    // connection and hand an unrelated session to RETIRE or CUT_EXPORT.
    if flow.iter().all(|b| *b == 0) {
        return None;
    }
    let mut k = 0;
    while k < usize::from(s.live_n) {
        let i = usize::from(s.live_slots[k]);
        if s.conns[i].phase != ConnPhase::Idle && &s.conns[i].cont_flow_id[..] == flow {
            return Some(i);
        }
        k += 1;
    }
    None
}

/// A command's epoch against the live connection's. `Ok` when they agree;
/// `Err(status)` with STATUS_STALE_EPOCH for a lower one and STATUS_CORRUPT
/// for a higher one — epochs advance only through ACTIVATE.
fn epoch_check(conn: &QuicConnection, epoch: u32) -> Result<(), u8> {
    if epoch < conn.cont_epoch {
        Err(sc::STATUS_STALE_EPOCH)
    } else if epoch > conn.cont_epoch {
        Err(sc::STATUS_CORRUPT)
    } else {
        Ok(())
    }
}

/// Whether a cut has to wait for the peer's next packets, or for the
/// application to read: something here has no place in a record
/// ([`QuicConnection::unsettled`]), or the stream buffers hold more than one
/// has room for.
fn cut_waits(c: &QuicConnection) -> bool {
    c.unsettled() || c.stream_bytes_held() > CHECKPOINT_STREAM_BYTES
}

/// Let the quiesce `c` was asked for take effect, unless something here has
/// yet to drain: what a cut waits for, bytes the application has not been
/// given, or bytes it wrote that have not been sent. A stopped connection
/// reads no more packets, so what they would settle has to be settled first.
/// It only gets less ([`Quiesce::Draining`]), so this ends when the peer and
/// the application have done their part, and with the connection if they
/// never do.
fn quiesce_settle(c: &mut QuicConnection) {
    if c.cont_quiesce == Quiesce::Draining && !cut_waits(c) && c.stream_bytes_waiting() == (0, 0) {
        c.cont_quiesce = Quiesce::Stopped;
    }
}

/// QUIESCE_BEGIN / QUIESCE_STATUS on the primary. BEGIN stops the
/// connection's application traffic: its writes wait and no new stream
/// bytes are taken from the peer, and once what is here has drained
/// ([`quiesce_settle`]) inbound 1-RTT packets are dropped unread. Both
/// report whether it has; the pending counters are
/// [`QuicConnection::stream_bytes_waiting`]. The coordinator asks again
/// until it has, and nothing here waits on a timer: a connection that is
/// draining goes on answering its peer.
unsafe fn cont_apply_quiesce(s: &mut QuicState, payload: &[u8], begin: bool) {
    if payload.len() < sc::FLOW_HEADER_LEN {
        return;
    }
    let mut flow = [0u8; CONT_FLOW_ID_BYTES];
    flow.copy_from_slice(&payload[..CONT_FLOW_ID_BYTES]);
    let epoch = u32::from_le_bytes([payload[16], payload[17], payload[18], payload[19]]);
    let idx = match find_live_by_flow(s, &flow) {
        Some(i) => i,
        None => return,
    };
    if let Err(st) = epoch_check(&s.conns[idx], epoch) {
        cont_reply(s, &flow, epoch, sc::CR_QUIESCED, st, &[]);
        return;
    }
    let c = &mut s.conns[idx];
    if begin && c.cont_quiesce == Quiesce::No {
        c.cont_quiesce = Quiesce::Draining;
    }
    quiesce_settle(c);
    let (out_pending, in_pending) = c.stream_bytes_waiting();
    let drained = out_pending == 0 && in_pending == 0 && !cut_waits(c);
    let mut body = [0u8; 9];
    body[0] = u8::from(drained);
    body[1..5].copy_from_slice(&out_pending.to_le_bytes());
    body[5..9].copy_from_slice(&in_pending.to_le_bytes());
    cont_reply(s, &flow, epoch, sc::CR_QUIESCED, sc::STATUS_OK, &body);
}

/// CUT_EXPORT on the primary: produce the full checkpoint now, under the
/// flow's next checkpoint generation, emit CHECKPOINT_BEGIN / NEXT* /
/// COMMIT on `cont_out`, then `CR_CUT` carrying the manifest (the sealed
/// continuity object rides in the record's tail).
unsafe fn cont_apply_cut_export(s: &mut QuicState, payload: &[u8]) {
    if payload.len() < sc::FLOW_HEADER_LEN {
        return;
    }
    let mut flow = [0u8; CONT_FLOW_ID_BYTES];
    flow.copy_from_slice(&payload[..CONT_FLOW_ID_BYTES]);
    let epoch = u32::from_le_bytes([payload[16], payload[17], payload[18], payload[19]]);
    let idx = match find_live_by_flow(s, &flow) {
        Some(i) => i,
        None => return,
    };
    if let Err(st) = epoch_check(&s.conns[idx], epoch) {
        cont_reply(s, &flow, epoch, sc::CR_CUT, st, &[]);
        return;
    }
    if s.conns[idx].cont_profile == 0 {
        // Never paired: there is no profile to say whether this host stops
        // emitting at the cut or mirrors on, and either guess is unsafe.
        cont_reply(
            s,
            &flow,
            epoch,
            sc::CR_ABORTED,
            sc::STATUS_CORRUPT,
            &[sc::ABORT_UNSUPPORTED_STATE],
        );
        return;
    }
    // The sealing key first: a master the vault has just made is not
    // handed out until it is durable, and the cut waits for it.
    if cont_vault_key(s, &flow, epoch) == answer::RETRY
        && hold_for_vault(s, sc::CMD_SC_CUT_EXPORT, payload, CONT_VAULT_MS)
    {
        return;
    }
    if cut_waits(&s.conns[idx]) {
        // Not yet, and the coordinator asks again.
        cont_reply(s, &flow, epoch, sc::CR_CUT, sc::STATUS_NOT_READY, &[]);
        return;
    }
    // Each checkpoint of a flow has its own generation, above every one
    // before it, so a delta or a record is never mistaken for another
    // checkpoint's. Taken before the record is built: the seal binds it.
    let ckpt_gen = s.conns[idx].cont_export_gen.wrapping_add(1).max(1);
    let n = serialize_checkpoint(s, idx, &flow, epoch, ckpt_gen);
    if n == 0 {
        cont_reply(
            s,
            &flow,
            epoch,
            sc::CR_ABORTED,
            sc::STATUS_CORRUPT,
            &[sc::ABORT_UNSUPPORTED_STATE],
        );
        return;
    }
    s.conns[idx].cont_export_gen = ckpt_gen;
    if s.conns[idx].cont_quiesce == Quiesce::Draining {
        // What had yet to drain is in the record, and from here it is the
        // successor's to deliver and to send.
        s.conns[idx].cont_quiesce = Quiesce::Stopped;
    }
    if s.conns[idx].cont_profile == sc::PROFILE_PLANNED {
        // The record above carries this host's high-water as the floor the
        // standby resumes from. That is a promise about this host: it
        // emits nothing at or beyond it from now on. Voiding the
        // reservation keeps the promise here, where the emit gate reads
        // it, rather than trusting the host to stop.
        s.conns[idx].send_pn_res.void_outstanding();
    }
    let digest = record_sha256(&s.continuity.scratch[..n]);
    let crc = crc32(&s.continuity.scratch[..n]);
    emit_checkpoint_stream(s, &flow, epoch, ckpt_gen, n, &digest, crc);
    // The cut manifest names the record and carries the sealed object
    // (the sealed set already lives inside the record's tail).
    let mut body = [0u8; 4 + 4 + 32 + 1 + 2];
    body[..4].copy_from_slice(&ckpt_gen.to_le_bytes());
    body[4..8].copy_from_slice(&(n as u32).to_le_bytes());
    body[8..40].copy_from_slice(&digest);
    body[40] = sc::CT_QUIC;
    body[41..43].copy_from_slice(&0u16.to_le_bytes());
    cont_reply(s, &flow, epoch, sc::CR_CUT, sc::STATUS_OK, &body);
}

/// Chunk the first `len` bytes of the checkpoint record in the scratch
/// onto `cont_out` as CHECKPOINT_BEGIN / CHECKPOINT_NEXT* /
/// CHECKPOINT_COMMIT (CRC32 over the chunk stream).
unsafe fn emit_checkpoint_stream(
    s: &QuicState,
    flow: &[u8; CONT_FLOW_ID_BYTES],
    epoch: u32,
    ckpt_gen: u32,
    len: usize,
    digest: &[u8; 32],
    crc: u32,
) {
    if s.cont_out < 0 {
        return;
    }
    let record = &s.continuity.scratch[..len];
    let sys = &*s.syscalls;
    // BEGIN.
    {
        let mut p = [0u8; sc::CHECKPOINT_BEGIN_PAYLOAD_LEN];
        p[..16].copy_from_slice(flow);
        p[16..20].copy_from_slice(&epoch.to_le_bytes());
        p[20..24].copy_from_slice(&ckpt_gen.to_le_bytes());
        p[24..28].copy_from_slice(&(record.len() as u32).to_le_bytes());
        p[28..60].copy_from_slice(digest);
        let mut scr = [0u8; NET_FRAME_HDR + sc::CHECKPOINT_BEGIN_PAYLOAD_LEN];
        net_write_frame(
            sys,
            s.cont_out,
            sc::CMD_SC_CHECKPOINT_BEGIN,
            p.as_ptr(),
            p.len(),
            scr.as_mut_ptr(),
            scr.len(),
        );
    }
    // NEXT chunks.
    let mut off = 0usize;
    while off < record.len() {
        let take = (record.len() - off).min(sc::CHECKPOINT_CHUNK_MAX);
        let mut p = [0u8; sc::CHECKPOINT_NEXT_HEADER_LEN + sc::CHECKPOINT_CHUNK_MAX];
        p[..16].copy_from_slice(flow);
        p[16..20].copy_from_slice(&epoch.to_le_bytes());
        p[20..24].copy_from_slice(&ckpt_gen.to_le_bytes());
        p[24..28].copy_from_slice(&(off as u32).to_le_bytes());
        p[sc::CHECKPOINT_NEXT_HEADER_LEN..sc::CHECKPOINT_NEXT_HEADER_LEN + take]
            .copy_from_slice(&record[off..off + take]);
        let mut scr =
            [0u8; NET_FRAME_HDR + sc::CHECKPOINT_NEXT_HEADER_LEN + sc::CHECKPOINT_CHUNK_MAX];
        net_write_frame(
            sys,
            s.cont_out,
            sc::CMD_SC_CHECKPOINT_NEXT,
            p.as_ptr(),
            sc::CHECKPOINT_NEXT_HEADER_LEN + take,
            scr.as_mut_ptr(),
            scr.len(),
        );
        off += take;
    }
    // COMMIT.
    {
        let mut p = [0u8; sc::CHECKPOINT_COMMIT_PAYLOAD_LEN];
        p[..16].copy_from_slice(flow);
        p[16..20].copy_from_slice(&epoch.to_le_bytes());
        p[20..24].copy_from_slice(&ckpt_gen.to_le_bytes());
        p[24..28].copy_from_slice(&crc.to_le_bytes());
        let mut scr = [0u8; NET_FRAME_HDR + sc::CHECKPOINT_COMMIT_PAYLOAD_LEN];
        net_write_frame(
            sys,
            s.cont_out,
            sc::CMD_SC_CHECKPOINT_COMMIT,
            p.as_ptr(),
            p.len(),
            scr.as_mut_ptr(),
            scr.len(),
        );
    }
}

// ─── Mirroring: the primary's half ──────────────────────────────────
//
// Once the standby holds a committed checkpoint, every 1-RTT transition
// on the primary is an ordered delta on `cont_out`: a packet's number and
// ciphertext as it goes out, the largest number received as a packet is
// consumed, a key-phase flip as it happens. The standby applies them in
// order against its shadow; the chain is numbered from 1 and each delta
// carries the digest of the previous one's data.
//
// Under `PROFILE_CRASH_CONTINUOUS` the transitions are horizons. A packet
// is not put on the wire until the DELTA_ACK covering it has returned, so
// a takeover retransmits ciphertext the peer may already hold rather than
// emitting bytes the standby never saw. A received number is not
// acknowledged to the peer until its delta is confirmed, so an
// acknowledgement the peer relies on is one a takeover can honour.
//
// A delta the channel cannot take ends the pair: the primary runs on
// unmirrored, and the coordinator is told so a stale shadow is never
// activated.

/// Largest delta this side emits: header, a packet number, and a packet.
const MIRROR_DELTA_MAX: usize = sc::DELTA_APPLY_HEADER_LEN + 8 + 1500;

const fn max_usize(a: usize, b: usize) -> usize {
    if a > b {
        a
    } else {
        b
    }
}

/// The longest payload any `cont_in` command carries: a mirrored send
/// delta, a checkpoint chunk with its header, a custody command with its
/// evidence, or one of the fixed-size control records. `cont_pump` reads
/// into a buffer of this size.
const CONT_IN_PAYLOAD_MAX: usize = max_usize(
    max_usize(
        MIRROR_DELTA_MAX,
        sc::CHECKPOINT_NEXT_HEADER_LEN + sc::CHECKPOINT_CHUNK_MAX,
    ),
    max_usize(
        max_usize(VAULT_HELD_MAX, CONT_FLOW_ID_BYTES + sc::GRANT_LEN),
        max_usize(
            sc::PAIR_PREPARE_PAYLOAD_LEN,
            sc::CHECKPOINT_BEGIN_PAYLOAD_LEN,
        ),
    ),
);

/// Put one delta on `cont_out` and advance the chain. Answers the delta
/// number, or 0 when the channel would not take it — the chain is left
/// untouched so nothing is numbered that never went.
unsafe fn mirror_delta(
    sys: &SyscallTable,
    cont_out: i32,
    conn: &mut QuicConnection,
    kind: u8,
    data: &[u8],
) -> u32 {
    if cont_out < 0
        || !conn.cont_mirror
        || data.len() > MIRROR_DELTA_MAX - sc::DELTA_APPLY_HEADER_LEN
    {
        return 0;
    }
    let no = conn.cont_delta_no.wrapping_add(1);
    let mut payload = [0u8; MIRROR_DELTA_MAX];
    let mut p = 0;
    payload[p..p + CONT_FLOW_ID_BYTES].copy_from_slice(&conn.cont_flow_id);
    p += CONT_FLOW_ID_BYTES;
    payload[p..p + 4].copy_from_slice(&conn.cont_epoch.to_le_bytes());
    p += 4;
    payload[p..p + 4].copy_from_slice(&conn.cont_ckpt_gen.to_le_bytes());
    p += 4;
    payload[p..p + 4].copy_from_slice(&no.to_le_bytes());
    p += 4;
    payload[p..p + 32].copy_from_slice(&conn.cont_last_digest);
    p += 32;
    payload[p] = kind;
    p += 1;
    payload[p..p + data.len()].copy_from_slice(data);
    p += data.len();
    let mut scratch = [0u8; NET_FRAME_HDR + MIRROR_DELTA_MAX];
    if net_write_frame(
        sys,
        cont_out,
        sc::CMD_SC_DELTA_APPLY,
        payload.as_ptr(),
        p,
        scratch.as_mut_ptr(),
        scratch.len(),
    ) == 0
    {
        return 0;
    }
    conn.cont_delta_no = no;
    conn.cont_last_digest = record_sha256(data);
    no
}

/// Mirror a 1-RTT packet about to go out: its number and ciphertext.
///
/// # Safety
/// `sys` is the kernel's syscall table and `cont_out` a channel this
/// module owns (or negative when unwired); the delta is written through it.
pub unsafe fn mirror_send(
    sys: &SyscallTable,
    cont_out: i32,
    conn: &mut QuicConnection,
    pn: u64,
    ct: &[u8],
) -> u32 {
    let mut data = [0u8; 8 + 1500];
    let n = ct.len().min(1500);
    data[..8].copy_from_slice(&pn.to_le_bytes());
    data[8..8 + n].copy_from_slice(&ct[..n]);
    mirror_delta(sys, cont_out, conn, sc::DELTA_QUIC_SEND, &data[..8 + n])
}

/// Mirror the consumption of an inbound 1-RTT packet.
///
/// # Safety
/// `sys` is the kernel's syscall table and `cont_out` a channel this
/// module owns (or negative when unwired); the delta is written through it.
pub unsafe fn mirror_recv(
    sys: &SyscallTable,
    cont_out: i32,
    conn: &mut QuicConnection,
    largest_recv_pn: u64,
) -> u32 {
    mirror_delta(
        sys,
        cont_out,
        conn,
        sc::DELTA_QUIC_RECV,
        &largest_recv_pn.to_le_bytes(),
    )
}

/// Mirror a key-phase flip. The standby derives the new keys itself from
/// the secrets it already holds; the delta carries only the phase the
/// primary is now in, so a shadow that has drifted is caught rather than
/// realigned.
///
/// # Safety
/// `sys` is the kernel's syscall table and `cont_out` a channel this
/// module owns (or negative when unwired); the delta is written through it.
pub unsafe fn mirror_key_phase(
    sys: &SyscallTable,
    cont_out: i32,
    conn: &mut QuicConnection,
) -> u32 {
    let phase = conn.one_rtt.key_phase & 1;
    mirror_delta(sys, cont_out, conn, sc::DELTA_QUIC_KEY_PHASE, &[phase])
}

/// Whether this connection is mirrored under the crash-continuous profile,
/// whose transitions are horizons rather than notifications.
pub fn mirror_strict(conn: &QuicConnection) -> bool {
    conn.cont_mirror && conn.cont_profile == sc::PROFILE_CRASH_CONTINUOUS
}

/// Note an inbound 1-RTT packet under the mirror. Answers whether its
/// acknowledgement to the peer is deferred: under the strict profile the
/// number is held until the standby confirms the delta, and released by
/// [`cont_apply_delta_ack`]. The hold has room, because
/// [`recv_hold_full`] turned the datagram away before it was read when it
/// had none; a hold found full here anyway is a transition the mirror
/// cannot carry, and ends it like one.
///
/// # Safety
/// `sys` is the kernel's syscall table and `cont_out` a channel this
/// module owns (or negative when unwired); deltas are written through it.
pub unsafe fn on_one_rtt_received(
    sys: &SyscallTable,
    cont_out: i32,
    conn: &mut QuicConnection,
    pn: u64,
) -> bool {
    if !conn.cont_mirror {
        return false;
    }
    let no = mirror_recv(sys, cont_out, conn, conn.one_rtt.largest_recv_pn);
    if no == 0 {
        mirror_abandon(sys, cont_out, conn);
        return false;
    }
    if !mirror_strict(conn) {
        return false;
    }
    let n = conn.cont_recv_hold_len as usize;
    if n >= CONT_RECV_HOLD {
        mirror_abandon(sys, cont_out, conn);
        return false;
    }
    conn.cont_recv_hold[n] = (pn, no, dev_millis(sys));
    conn.cont_recv_hold_len = (n + 1) as u8;
    true
}

/// Whether the strict receive horizon on `conn` can take no further
/// inbound packet: the pump turns the datagram away unread (the peer
/// resends it; a loss, not the end of the pairing) rather than take a
/// number the standby could not be told of.
pub fn recv_hold_full(conn: &QuicConnection) -> bool {
    mirror_strict(conn) && conn.cont_recv_hold_len as usize >= CONT_RECV_HOLD
}

/// The mirror could not carry a transition. The primary runs unmirrored
/// from here; every hold is released, because a horizon with no standby
/// behind it protects nothing; and the coordinator is owed an abort so the
/// stale shadow is never activated. The abort rides the channel that just
/// refused a delta, so it is marked and sent from the step until it goes.
///
/// # Safety
/// `sys` is the kernel's syscall table and `cont_out` a channel this
/// module owns (or negative when unwired); the abort is written through it.
pub unsafe fn mirror_abandon(sys: &SyscallTable, cont_out: i32, conn: &mut QuicConnection) {
    mirror_end(conn);
    conn.cont_abandon_pending = true;
    let _ = flush_abandon(sys, cont_out, conn);
}

/// The pairing is over for this primary: the mirror stops, every hold is
/// released and the quiesce lifts. What the coordinator is told, if
/// anything, is the caller's.
fn mirror_end(conn: &mut QuicConnection) {
    conn.cont_mirror = false;
    conn.cont_quiesce = Quiesce::No;
    conn.cont_horizon_since_ms = 0;
    // A held packet spent a packet number, so it is owed to the peer
    // whatever became of the mirror: nothing confirms it now, which is
    // itself the confirmation. The per-step service puts it on the wire.
    conn.cont_held_confirmed = conn.cont_emission_held;
    let n = conn.cont_recv_hold_len as usize;
    let mut i = 0;
    while i < n {
        let (pn, _, rx_ms) = conn.cont_recv_hold[i];
        conn.one_rtt.ack_tracker.record(pn, rx_ms);
        conn.one_rtt.ack_pending = true;
        i += 1;
    }
    conn.cont_recv_hold_len = 0;
}

/// Send the owed abort for an abandoned mirror; answers whether it went.
unsafe fn flush_abandon(sys: &SyscallTable, cont_out: i32, conn: &mut QuicConnection) -> bool {
    if !conn.cont_abandon_pending {
        return true;
    }
    if cont_out < 0 {
        return false;
    }
    let mut payload = [0u8; sc::CONTINUITY_HEADER_LEN + 1];
    payload[..16].copy_from_slice(&conn.cont_flow_id);
    payload[16..20].copy_from_slice(&conn.cont_epoch.to_le_bytes());
    payload[20] = sc::CR_ABORTED;
    payload[21] = sc::STATUS_OK;
    payload[22] = sc::ABORT_MIRROR_LOST;
    let mut scratch = [0u8; NET_FRAME_HDR + sc::CONTINUITY_HEADER_LEN + 1];
    let went = net_write_frame(
        sys,
        cont_out,
        sc::MSG_SC_CONTINUITY,
        payload.as_ptr(),
        payload.len(),
        scratch.as_mut_ptr(),
        scratch.len(),
    ) != 0;
    if went {
        conn.cont_abandon_pending = false;
    }
    went
}

/// Put a held 1-RTT packet on the wire now that its delta is confirmed.
/// Answers whether it went; a refusal leaves it held for the next step.
unsafe fn release_held(s: &mut QuicState, idx: usize) -> bool {
    if !s.conns[idx].cont_emission_held {
        return true;
    }
    if !s.conns[idx].cont_held_confirmed {
        return false;
    }
    let sys = &*s.syscalls;
    let len = s.conns[idx].one_rtt.last_emitted_len;
    let sent = send_datagram(
        sys,
        s.net_out,
        &s.endpoint,
        &s.peer_name[..s.peer_name_len as usize],
        &s.conns[idx].peer,
        &s.conns[idx].one_rtt.last_emitted[..len],
        &mut s.net_scratch,
    );
    if sent {
        let now = dev_millis(sys);
        let conn = &mut s.conns[idx];
        conn.cont_emission_held = false;
        conn.cont_held_confirmed = false;
        conn.cont_horizon_since_ms = 0;
        // The packet reached the wire now, not when it was built: loss and
        // probe timers run from here, and the idle timer restarts if it is
        // the first ack-eliciting packet sent since one was received (RFC
        // 9000 §10.1).
        let pn = conn.one_rtt.last_emitted_pn;
        conn.one_rtt.last_emitted_ms = now;
        if let Some((_, ack_eliciting, _, _, ix)) = conn.one_rtt.find_sent(pn) {
            conn.one_rtt.sent_packets[ix].sent_ms = now;
            if ack_eliciting && !conn.eliciting_since_rx {
                conn.last_activity_ms = now;
                conn.eliciting_since_rx = true;
            }
        }
    }
    sent
}

/// Per-step service for mirrored connections: owed aborts and activation
/// replies, held packets whose release is due, and horizons the standby
/// has stopped answering.
unsafe fn cont_service(s: &mut QuicState) {
    let sys = &*s.syscalls;
    let cont_out = s.cont_out;
    let mut i = 0;
    while i < MAX_CONNS {
        if s.conns[i].phase != ConnPhase::Idle {
            if s.conns[i].cont_abandon_pending {
                let _ = flush_abandon(sys, cont_out, &mut s.conns[i]);
            }
            if s.conns[i].cont_activated_owed && reply_activated(s, i) {
                s.conns[i].cont_activated_owed = false;
            }
            // A confirmed hold is owed to the peer, whether its delta was
            // acknowledged or the mirror ended under it. The release is
            // retried here rather than only on the acknowledgement, since
            // a full wire would otherwise strand the packet: emission is
            // gated behind it, so no further delta — and no further
            // acknowledgement — could come to try again.
            if s.conns[i].cont_emission_held && s.conns[i].cont_held_confirmed {
                let _ = release_held(s, i);
            }
            // A horizon the standby stops answering would hold the
            // connection silent for ever. Past the limit the mirror is
            // abandoned: the coordinator is told, the shadow is dropped,
            // and the connection carries on unmirrored rather than mute.
            let waiting = (s.conns[i].cont_emission_held && !s.conns[i].cont_held_confirmed)
                || s.conns[i].cont_recv_hold_len != 0;
            if mirror_strict(&s.conns[i]) && waiting {
                let now = dev_millis(sys).max(1);
                let since = s.conns[i].cont_horizon_since_ms;
                if since == 0 {
                    s.conns[i].cont_horizon_since_ms = now;
                } else if now.wrapping_sub(since) > CONT_HORIZON_MS {
                    mirror_abandon(sys, cont_out, &mut s.conns[i]);
                    let _ = release_held(s, i);
                }
            } else {
                s.conns[i].cont_horizon_since_ms = 0;
            }
        }
        i += 1;
    }
}

/// Promote a connection to its next 1-RTT key phase: current keys and
/// secrets become the previous phase's, the pre-derived next phase becomes
/// current, and the phase after that is derived. One definition for an
/// update begun here, one the peer began and one the mirror tells of,
/// because the standby and the primary must arrive at identical keys.
pub fn promote_key_phase(c: &mut QuicConnection) {
    let hl = c.one_rtt.secret_len as usize;
    if hl == 0 {
        return;
    }
    // The outgoing read phase is retained: a peer's packet still under it
    // may arrive out of order. Until one of the new phase has arrived, such
    // a packet is one the peer sent before it saw the update (RFC 9001
    // §6.2), not a violation of §6.4.
    c.one_rtt.prev_read_keys = c.one_rtt.read_keys;
    c.one_rtt.prev_read_valid = true;
    c.phase_first_recv_pn = u64::MAX;
    // Whichever side began it, this one begins no other until the peer has
    // acknowledged a packet sent under the new keys (§6.1).
    c.key_update_awaiting_ack = true;
    c.key_update_first_pn = c.one_rtt.next_send_pn;
    c.one_rtt_pkts_since_phase = 0;
    c.one_rtt.read_keys = c.one_rtt.next_read_keys;
    let nr = c.one_rtt.next_read_secret;
    c.one_rtt.read_secret[..hl].copy_from_slice(&nr[..hl]);
    c.one_rtt.write_keys = c.one_rtt.next_write_keys;
    let nw = c.one_rtt.next_write_secret;
    c.one_rtt.write_secret[..hl].copy_from_slice(&nw[..hl]);
    c.one_rtt.key_phase ^= 1;
    let mut r = [0u8; 48];
    next_traffic_secret(&c.one_rtt.read_secret[..hl], &mut r[..hl]);
    let mut w = [0u8; 48];
    next_traffic_secret(&c.one_rtt.write_secret[..hl], &mut w[..hl]);
    c.one_rtt.next_read_secret[..hl].copy_from_slice(&r[..hl]);
    c.one_rtt.next_write_secret[..hl].copy_from_slice(&w[..hl]);
    c.one_rtt.next_read_keys = next_keys(&r[..hl], c.one_rtt.read_keys.hp);
    c.one_rtt.next_write_keys = next_keys(&w[..hl], c.one_rtt.write_keys.hp);
}

/// A reply relayed back from the standby. The one the primary acts on is
/// the committed checkpoint of its latest export: from then on the
/// connection is mirrored, the delta chain starts at 1 against that
/// checkpoint's generation, and under the crash-continuous profile — where
/// the connection goes on here — a quiesce it was taken under ends. A
/// planned cut stays quiesced: the connection has nothing more to deliver
/// here.
unsafe fn cont_apply_relayed(s: &mut QuicState, payload: &[u8]) {
    if payload.len() < sc::CONTINUITY_HEADER_LEN + 4 {
        return;
    }
    let mut flow = [0u8; CONT_FLOW_ID_BYTES];
    flow.copy_from_slice(&payload[..CONT_FLOW_ID_BYTES]);
    let epoch = u32::from_le_bytes([payload[16], payload[17], payload[18], payload[19]]);
    let record = payload[20];
    let status = payload[21];
    if record != sc::CR_CHECKPOINT_COMMITTED || status != sc::STATUS_OK {
        return;
    }
    let gen = u32::from_le_bytes([payload[22], payload[23], payload[24], payload[25]]);
    let Some(idx) = find_live_by_flow(s, &flow) else {
        return;
    };
    let c = &mut s.conns[idx];
    if c.cont_epoch != epoch || c.cont_profile == 0 || gen != c.cont_export_gen {
        return;
    }
    c.cont_mirror = true;
    c.cont_ckpt_gen = gen;
    c.cont_delta_no = 0;
    c.cont_last_digest = [0; 32];
    c.cont_abandon_pending = false;
    if c.cont_profile == sc::PROFILE_CRASH_CONTINUOUS {
        c.cont_quiesce = Quiesce::No;
    }
}

/// DELTA_APPLY on the standby: apply an ordered mirror delta into the
/// shadow. A delta for another epoch or checkpoint generation, a gap, a
/// stale duplicate, a prev-digest mismatch or a kind this transport does
/// not mirror is refused before mutation.
unsafe fn cont_apply_delta(s: &mut QuicState, payload: &[u8]) {
    if payload.len() < sc::DELTA_APPLY_HEADER_LEN {
        return;
    }
    let mut flow = [0u8; CONT_FLOW_ID_BYTES];
    flow.copy_from_slice(&payload[..CONT_FLOW_ID_BYTES]);
    let epoch = u32::from_le_bytes([payload[16], payload[17], payload[18], payload[19]]);
    let ckpt_gen = u32::from_le_bytes([payload[20], payload[21], payload[22], payload[23]]);
    let delta_no = u32::from_le_bytes([payload[24], payload[25], payload[26], payload[27]]);
    let prev_digest = &payload[28..60];
    let kind = payload[60];
    let data = &payload[sc::DELTA_APPLY_HEADER_LEN..];
    let slot = match find_shadow(s, &flow) {
        Some(i) => i,
        None => return,
    };
    let sh = &mut s.continuity.shadows[slot];
    if sh.phase != ShadowPhase::Committed && sh.phase != ShadowPhase::Imported {
        cont_reply(
            s,
            &flow,
            epoch,
            sc::CR_DELTA_APPLIED,
            sc::STATUS_NOT_READY,
            &[],
        );
        return;
    }
    if epoch != sh.epoch {
        let st = if epoch < sh.epoch {
            sc::STATUS_STALE_EPOCH
        } else {
            sc::STATUS_CORRUPT
        };
        cont_reply(s, &flow, epoch, sc::CR_DELTA_APPLIED, st, &[]);
        return;
    }
    // Against the committed checkpoint; ordered, strictly consecutive; prev
    // digest must chain.
    if ckpt_gen != sh.ckpt_gen
        || delta_no != sh.last_delta_no.wrapping_add(1)
        || (delta_no > 1 && prev_digest != sh.prev_delta_digest)
    {
        cont_reply(
            s,
            &flow,
            epoch,
            sc::CR_DELTA_APPLIED,
            sc::STATUS_CORRUPT,
            &[],
        );
        return;
    }
    match kind {
        x if x == sc::DELTA_QUIC_SEND => {
            if data.len() >= 8 {
                let pn = u64::from_le_bytes([
                    data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
                ]);
                if pn.wrapping_add(1) > sh.conn.one_rtt.next_send_pn {
                    sh.conn.one_rtt.next_send_pn = pn.wrapping_add(1);
                }
                // What one key may seal is bounded (RFC 9001 §6.6), whoever
                // seals it: the shadow goes on under the primary's.
                sh.conn.one_rtt_pkts_since_phase =
                    sh.conn.one_rtt_pkts_since_phase.saturating_add(1);
                // Keep the shadow's floor at or above what it has now seen
                // emitted; the delta stream raises it as the primary goes.
                let floor = sh
                    .conn
                    .send_pn_res
                    .high_water()
                    .max(sh.conn.one_rtt.next_send_pn);
                sh.conn.send_pn_res = NonceReservation::resume(sh.conn.cont_epoch, floor);
                let ct = &data[8..];
                let cl = ct.len().min(sh.conn.one_rtt.last_emitted.len());
                sh.conn.one_rtt.last_emitted[..cl].copy_from_slice(&ct[..cl]);
                sh.conn.one_rtt.last_emitted_len = cl;
                sh.conn.one_rtt.last_emitted_pn = pn;
            }
        }
        x if x == sc::DELTA_QUIC_RECV => {
            if data.len() >= 8 {
                let lr = u64::from_le_bytes([
                    data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
                ]);
                if lr > sh.conn.one_rtt.largest_recv_pn {
                    sh.conn.one_rtt.largest_recv_pn = lr;
                }
            }
        }
        x if x == sc::DELTA_QUIC_KEY_PHASE => {
            // The shadow rotates exactly as the primary did, from the
            // secrets it holds; the phase bit it arrives at must be the one
            // the primary reports, or the two have parted and the shadow is
            // worthless.
            promote_key_phase(&mut sh.conn);
            if data.first().map(|b| b & 1) != Some(sh.conn.one_rtt.key_phase) {
                cont_reply(
                    s,
                    &flow,
                    epoch,
                    sc::CR_DELTA_APPLIED,
                    sc::STATUS_CORRUPT,
                    &[],
                );
                return;
            }
        }
        _ => {
            cont_reply(
                s,
                &flow,
                epoch,
                sc::CR_DELTA_APPLIED,
                sc::STATUS_CORRUPT,
                &[],
            );
            return;
        }
    }
    sh.last_delta_no = delta_no;
    sh.prev_delta_digest = record_sha256(data);
    let mut body = [0u8; 8];
    body[..4].copy_from_slice(&sh.ckpt_gen.to_le_bytes());
    body[4..8].copy_from_slice(&delta_no.to_le_bytes());
    cont_reply(s, &flow, epoch, sc::CR_DELTA_APPLIED, sc::STATUS_OK, &body);
}

/// DELTA_ACK on the primary: the standby holds the transition, so the send
/// horizon may advance — release any held 1-RTT emission.
unsafe fn cont_apply_delta_ack(s: &mut QuicState, payload: &[u8]) {
    if payload.len() < sc::DELTA_ACK_PAYLOAD_LEN {
        return;
    }
    let mut flow = [0u8; CONT_FLOW_ID_BYTES];
    flow.copy_from_slice(&payload[..CONT_FLOW_ID_BYTES]);
    let delta_no = u32::from_le_bytes([payload[24], payload[25], payload[26], payload[27]]);
    let Some(idx) = find_live_by_flow(s, &flow) else {
        return;
    };
    if !s.conns[idx].cont_mirror {
        return;
    }
    // Every held acknowledgement whose delta the standby now holds may be
    // shown to the peer.
    {
        let c = &mut s.conns[idx];
        let n = c.cont_recv_hold_len as usize;
        let mut kept = 0;
        let mut i = 0;
        while i < n {
            let (pn, no, rx_ms) = c.cont_recv_hold[i];
            if no <= delta_no {
                // Stamped with when it arrived, so the acknowledgement's
                // delay reports the hold.
                c.one_rtt.ack_tracker.record(pn, rx_ms);
                c.one_rtt.ack_pending = true;
            } else {
                c.cont_recv_hold[kept] = (pn, no, rx_ms);
                kept += 1;
            }
            i += 1;
        }
        c.cont_recv_hold_len = kept as u8;
    }
    if s.conns[idx].cont_emission_held && s.conns[idx].cont_held_delta <= delta_no {
        s.conns[idx].cont_held_confirmed = true;
        let _ = release_held(s, idx);
    }
}

/// RETIRE the old owner after the new anchor's stability horizon. One
/// below the connection's epoch is stale — a flow that came back here
/// under a later epoch is not ended by the retirement of its earlier stay
/// — and refused. The flow is tombstoned at the epoch retired.
unsafe fn cont_apply_retire(s: &mut QuicState, payload: &[u8]) {
    if payload.len() < sc::FLOW_HEADER_LEN {
        return;
    }
    let mut flow = [0u8; CONT_FLOW_ID_BYTES];
    flow.copy_from_slice(&payload[..CONT_FLOW_ID_BYTES]);
    let epoch = u32::from_le_bytes([payload[16], payload[17], payload[18], payload[19]]);
    if let Some(idx) = find_live_by_flow(s, &flow) {
        if epoch < s.conns[idx].cont_epoch {
            cont_reply(s, &flow, epoch, sc::CR_RETIRED, sc::STATUS_STALE_EPOCH, &[]);
            return;
        }
        let at = epoch.max(s.conns[idx].cont_epoch);
        retire_connection(&mut s.conns[idx]);
        tombstone_add(s, &flow, at);
    }
    cont_reply(s, &flow, epoch, sc::CR_RETIRED, sc::STATUS_OK, &[]);
}

/// Install a durable reservation grant from a `session.reservation`
/// provider.
unsafe fn cont_apply_grant(s: &mut QuicState, payload: &[u8]) {
    if payload.len() < CONT_FLOW_ID_BYTES + sc::GRANT_LEN {
        return;
    }
    let flow = &payload[..CONT_FLOW_ID_BYTES];
    let rec = &payload[CONT_FLOW_ID_BYTES..CONT_FLOW_ID_BYTES + sc::GRANT_LEN];
    let op = rec[0];
    let status = rec[1];
    let epoch = u32::from_le_bytes([rec[18], rec[19], rec[20], rec[21]]);
    let start = u64::from_le_bytes([
        rec[22], rec[23], rec[24], rec[25], rec[26], rec[27], rec[28], rec[29],
    ]);
    let len = u64::from_le_bytes([
        rec[30], rec[31], rec[32], rec[33], rec[34], rec[35], rec[36], rec[37],
    ]);
    if op != sc::GRANT_OP_RESERVE || status != sc::GRANT_STATUS_OK {
        return;
    }
    // Apply to the live connection under this flow — bound by its
    // connection ID first when the grant comes before the pairing (a crash
    // pair needs the durable reservation before it can prepare).
    let mut flow_arr = [0u8; CONT_FLOW_ID_BYTES];
    flow_arr.copy_from_slice(flow);
    let mut i = 0;
    while i < MAX_CONNS {
        if s.conns[i].phase != ConnPhase::Idle && &s.conns[i].cont_flow_id[..] == flow {
            let _ = s.conns[i].install_pn_grant(epoch, start, len);
            return;
        }
        i += 1;
    }
    if let Some(idx) = bind_by_cid(s, &flow_arr, epoch) {
        let _ = s.conns[idx].install_pn_grant(epoch, start, len);
    }
}

/// PAIR_PREPARE, either half. The lease the payload ends with is a
/// transport's whose counter is not on the wire; CT_QUIC's is, so any value
/// is taken and none is kept. A flow retired here at this epoch or a later
/// one is not prepared again under it.
unsafe fn cont_apply_pair_prepare(s: &mut QuicState, payload: &[u8]) {
    if payload.len() < sc::PAIR_PREPARE_PAYLOAD_LEN {
        return;
    }
    let flow = &payload[..CONT_FLOW_ID_BYTES];
    let epoch = u32::from_le_bytes([payload[16], payload[17], payload[18], payload[19]]);
    let transport = payload[20];
    let profile = payload[21];
    if tombstoned(s, flow, epoch) {
        cont_reply(
            s,
            flow,
            epoch,
            sc::CR_PAIR_PREPARED,
            sc::STATUS_STALE_EPOCH,
            &[],
        );
        return;
    }
    if transport != sc::CT_QUIC {
        cont_reply(
            s,
            flow,
            epoch,
            sc::CR_ABORTED,
            sc::STATUS_CORRUPT,
            &[sc::ABORT_UNSUPPORTED_STATE],
        );
        return;
    }
    // The primary's half: a live connection under this flow takes the
    // profile the pair will run under and answers as prepared. It is the
    // profile that decides what CUT_EXPORT does to this host's emission, so
    // a cut on a connection never prepared is refused rather than guessed.
    let mut flow_arr = [0u8; CONT_FLOW_ID_BYTES];
    flow_arr.copy_from_slice(flow);
    let live = find_live_by_flow(s, &flow_arr).or_else(|| bind_by_cid(s, &flow_arr, epoch));
    if let Some(idx) = live {
        if profile == sc::PROFILE_CRASH_CONTINUOUS && !s.conns[idx].pn_res_durable {
            // A self-granted block can be refilled at will, so no floor
            // recorded here bounds what this host may still emit. Crash
            // continuity needs a reservation only a directory grants.
            cont_reply(
                s,
                flow,
                epoch,
                sc::CR_PAIR_PREPARED,
                sc::STATUS_UNSUPPORTED,
                &[],
            );
            return;
        }
        s.conns[idx].cont_profile = profile;
        cont_reply(s, flow, epoch, sc::CR_PAIR_PREPARED, sc::STATUS_OK, &[]);
        return;
    }
    if find_shadow(s, flow).is_some() {
        // Idempotent re-prepare.
        return;
    }
    let slot = match free_shadow(s) {
        Some(i) => i,
        None => {
            cont_reply(
                s,
                flow,
                epoch,
                sc::CR_PAIR_PREPARED,
                sc::STATUS_NO_CAPACITY,
                &[],
            );
            return;
        }
    };
    let sh = &mut s.continuity.shadows[slot];
    sh.phase = ShadowPhase::Prepared;
    sh.flow_id[..].copy_from_slice(flow);
    sh.epoch = epoch;
    sh.transport = transport;
    sh.profile = profile;
    sh.codec_digest.copy_from_slice(&payload[22..54]);
    sh.import = HandoffImport::new();
    sh.ckpt_gen = 0;
    sh.last_delta_no = 0;
    sh.prev_delta_digest = [0; 32];
    sh.conn.reset();
    let body = [
        transport,
        profile,
        (slot as u16) as u8,
        ((slot as u16) >> 8) as u8,
    ];
    cont_reply(s, flow, epoch, sc::CR_PAIR_PREPARED, sc::STATUS_OK, &body);
}

unsafe fn cont_apply_ckpt_begin(s: &mut QuicState, payload: &[u8]) {
    if payload.len() < sc::CHECKPOINT_BEGIN_PAYLOAD_LEN {
        return;
    }
    let flow = &payload[..CONT_FLOW_ID_BYTES];
    let epoch = u32::from_le_bytes([payload[16], payload[17], payload[18], payload[19]]);
    let ckpt_gen = u32::from_le_bytes([payload[20], payload[21], payload[22], payload[23]]);
    let total_len =
        u32::from_le_bytes([payload[24], payload[25], payload[26], payload[27]]) as usize;
    let slot = match find_shadow(s, flow) {
        Some(i) => i,
        None => return,
    };
    let sh = &mut s.continuity.shadows[slot];
    // A command below the shadow's epoch is stale; one above is a future
    // epoch, refused too — epochs advance only through ACTIVATE.
    if epoch < sh.epoch {
        cont_reply(
            s,
            flow,
            epoch,
            sc::CR_CHECKPOINT_ACK,
            sc::STATUS_STALE_EPOCH,
            &[],
        );
        return;
    }
    if epoch > sh.epoch {
        cont_reply(
            s,
            flow,
            epoch,
            sc::CR_CHECKPOINT_ACK,
            sc::STATUS_CORRUPT,
            &[],
        );
        return;
    }
    // Generations only rise: a record older than the one the shadow holds
    // is not a checkpoint of this flow any more.
    if ckpt_gen < sh.ckpt_gen {
        cont_reply(
            s,
            flow,
            epoch,
            sc::CR_CHECKPOINT_ACK,
            sc::STATUS_STALE_EPOCH,
            &[],
        );
        return;
    }
    sh.ckpt_gen = ckpt_gen;
    sh.record_digest.copy_from_slice(&payload[28..60]);
    let st = sh
        .import
        .begin(total_len as u32, CHECKPOINT_RECORD_MAX as u32);
    if st != HANDOFF_OK {
        sh.phase = ShadowPhase::Prepared;
        cont_reply(s, flow, epoch, sc::CR_CHECKPOINT_ACK, st, &[]);
        return;
    }
    sh.phase = ShadowPhase::Receiving;
    let mut body = [0u8; 8];
    body[..4].copy_from_slice(&ckpt_gen.to_le_bytes());
    cont_reply(s, flow, epoch, sc::CR_CHECKPOINT_ACK, sc::STATUS_OK, &body);
}

unsafe fn cont_apply_ckpt_next(s: &mut QuicState, payload: &[u8]) {
    if payload.len() < sc::CHECKPOINT_NEXT_HEADER_LEN {
        return;
    }
    let flow = &payload[..CONT_FLOW_ID_BYTES];
    let epoch = u32::from_le_bytes([payload[16], payload[17], payload[18], payload[19]]);
    let offset = u32::from_le_bytes([payload[24], payload[25], payload[26], payload[27]]);
    let data = &payload[sc::CHECKPOINT_NEXT_HEADER_LEN..];
    let slot = match find_shadow(s, flow) {
        Some(i) => i,
        None => return,
    };
    // Split the borrow: copy the record buffer target then feed the importer.
    let st = {
        let sh = &mut s.continuity.shadows[slot];
        if sh.phase != ShadowPhase::Receiving {
            return;
        }
        // The importer writes into `record`; split it out of the struct via
        // a raw pointer so the borrow checker permits the two &mut.
        let rec_ptr = sh.record.as_mut_ptr();
        let rec_len = sh.record.len();
        let dest = core::slice::from_raw_parts_mut(rec_ptr, rec_len);
        sh.import.chunk(offset, data, dest)
    };
    let received = s.continuity.shadows[slot].import.received();
    if st != HANDOFF_OK {
        s.continuity.shadows[slot].phase = ShadowPhase::Prepared;
    }
    let mut body = [0u8; 8];
    body[..4].copy_from_slice(&s.continuity.shadows[slot].ckpt_gen.to_le_bytes());
    body[4..8].copy_from_slice(&received.to_le_bytes());
    cont_reply(s, flow, epoch, sc::CR_CHECKPOINT_ACK, st, &body);
}

unsafe fn cont_apply_ckpt_commit(s: &mut QuicState, payload: &[u8]) {
    if payload.len() < sc::CHECKPOINT_COMMIT_PAYLOAD_LEN {
        return;
    }
    let flow_arr = {
        let mut f = [0u8; CONT_FLOW_ID_BYTES];
        f.copy_from_slice(&payload[..CONT_FLOW_ID_BYTES]);
        f
    };
    let epoch = u32::from_le_bytes([payload[16], payload[17], payload[18], payload[19]]);
    let crc = u32::from_le_bytes([payload[24], payload[25], payload[26], payload[27]]);
    let slot = match find_shadow(s, &flow_arr) {
        Some(i) => i,
        None => return,
    };
    let (total_len, expected_crc_ok, digest_ok, expected_digest) = {
        let sh = &s.continuity.shadows[slot];
        if sh.phase != ShadowPhase::Receiving {
            return;
        }
        let tl = sh.import.total_len() as usize;
        let ecrc = crc32(&sh.record[..tl]);
        let d = record_sha256(&sh.record[..tl]);
        (tl, ecrc == crc, d == sh.record_digest, d)
    };
    if !expected_crc_ok || !digest_ok {
        s.continuity.shadows[slot].phase = ShadowPhase::Prepared;
        cont_reply(
            s,
            &flow_arr,
            epoch,
            sc::CR_CHECKPOINT_COMMITTED,
            sc::STATUS_CORRUPT,
            &[],
        );
        return;
    }
    // Import the record straight into the shadow's connection, which is
    // not live: a refused import leaves nothing a caller could use.
    let (fl, ep, gen) = (
        s.continuity.shadows[slot].flow_id,
        s.continuity.shadows[slot].epoch,
        s.continuity.shadows[slot].ckpt_gen,
    );
    let handle = cont_vault_key(s, &fl, ep);
    let sys = &*s.syscalls;
    let st = {
        let sh = &mut s.continuity.shadows[slot];
        import_checkpoint(
            sys,
            handle,
            &mut sh.conn,
            &flow_arr,
            epoch,
            gen,
            &mut sh.record[..total_len],
        )
    };
    if st != sc::STATUS_OK {
        let sh = &mut s.continuity.shadows[slot];
        retire_connection(&mut sh.conn);
        sh.phase = ShadowPhase::Prepared;
        cont_reply(s, &flow_arr, epoch, sc::CR_CHECKPOINT_COMMITTED, st, &[]);
        return;
    }
    {
        // The delta chain hangs off this checkpoint: it starts over at 1.
        let sh = &mut s.continuity.shadows[slot];
        sh.phase = ShadowPhase::Committed;
        sh.record_digest = expected_digest;
        sh.last_delta_no = 0;
        sh.prev_delta_digest = [0; 32];
    }
    let mut body = [0u8; 4 + 32];
    body[..4].copy_from_slice(&s.continuity.shadows[slot].ckpt_gen.to_le_bytes());
    body[4..].copy_from_slice(&expected_digest);
    cont_reply(
        s,
        &flow_arr,
        epoch,
        sc::CR_CHECKPOINT_COMMITTED,
        sc::STATUS_OK,
        &body,
    );
}

unsafe fn cont_apply_cut_import(s: &mut QuicState, payload: &[u8]) {
    if payload.len() < sc::CUT_IMPORT_PAYLOAD_LEN {
        return;
    }
    let flow_arr = {
        let mut f = [0u8; CONT_FLOW_ID_BYTES];
        f.copy_from_slice(&payload[..CONT_FLOW_ID_BYTES]);
        f
    };
    let epoch = u32::from_le_bytes([payload[16], payload[17], payload[18], payload[19]]);
    let manifest_digest = &payload[24..56];
    let slot = match find_shadow(s, &flow_arr) {
        Some(i) => i,
        None => return,
    };
    let sh = &mut s.continuity.shadows[slot];
    if sh.phase != ShadowPhase::Committed || sh.record_digest != manifest_digest {
        cont_reply(
            s,
            &flow_arr,
            epoch,
            sc::CR_IMPORTED,
            sc::STATUS_CORRUPT,
            &[],
        );
        return;
    }
    sh.manifest_digest.copy_from_slice(manifest_digest);
    sh.phase = ShadowPhase::Imported;
    let mut body = [0u8; 8];
    body[..4].copy_from_slice(&sh.ckpt_gen.to_le_bytes());
    body[4..8].copy_from_slice(&sh.last_delta_no.to_le_bytes());
    cont_reply(s, &flow_arr, epoch, sc::CR_IMPORTED, sc::STATUS_OK, &body);
}

unsafe fn cont_apply_emission_arm(s: &mut QuicState, payload: &[u8]) {
    if payload.len() < sc::FLOW_HEADER_LEN {
        return;
    }
    let flow_arr = {
        let mut f = [0u8; CONT_FLOW_ID_BYTES];
        f.copy_from_slice(&payload[..CONT_FLOW_ID_BYTES]);
        f
    };
    let epoch = u32::from_le_bytes([payload[16], payload[17], payload[18], payload[19]]);
    let slot = match find_shadow(s, &flow_arr) {
        Some(i) => i,
        None => return,
    };
    let sh = &mut s.continuity.shadows[slot];
    if sh.phase != ShadowPhase::Imported {
        cont_reply(s, &flow_arr, epoch, sc::CR_ARMED, sc::STATUS_NOT_READY, &[]);
        return;
    }
    // Convert timers from remaining durations; report any already expired
    // (an idle timer with nothing left closes the connection at the first
    // sweep after activation).
    let expired = u8::from(sh.conn.idle_timeout_ms != 0 && sh.conn.idle_carried_ms == 0);
    sh.expired_timers = expired;
    sh.phase = ShadowPhase::Armed;
    cont_reply(s, &flow_arr, epoch, sc::CR_ARMED, sc::STATUS_OK, &[expired]);
}

unsafe fn cont_apply_activate(s: &mut QuicState, payload: &[u8]) {
    // [flow_id:16][new_epoch:4][fence_gen:4][floor:8]
    if payload.len() < sc::ACTIVATE_PAYLOAD_LEN {
        return;
    }
    let flow_arr = {
        let mut f = [0u8; CONT_FLOW_ID_BYTES];
        f.copy_from_slice(&payload[..CONT_FLOW_ID_BYTES]);
        f
    };
    let new_epoch = u32::from_le_bytes([payload[16], payload[17], payload[18], payload[19]]);
    let fence_gen = u32::from_le_bytes([payload[20], payload[21], payload[22], payload[23]]);
    let floor = u64::from_le_bytes([
        payload[24],
        payload[25],
        payload[26],
        payload[27],
        payload[28],
        payload[29],
        payload[30],
        payload[31],
    ]);
    let slot = match find_shadow(s, &flow_arr) {
        Some(i) => i,
        None => return,
    };
    let prior_epoch = s.continuity.shadows[slot].epoch;
    if s.continuity.shadows[slot].phase != ShadowPhase::Armed {
        cont_reply(
            s,
            &flow_arr,
            new_epoch,
            sc::CR_ACTIVATED,
            sc::STATUS_NOT_READY,
            &[],
        );
        return;
    }
    if tombstoned(s, &flow_arr, new_epoch) {
        cont_reply(
            s,
            &flow_arr,
            new_epoch,
            sc::CR_ACTIVATED,
            sc::STATUS_STALE_EPOCH,
            &[],
        );
        return;
    }
    // The directory's floor is the end of every block it granted the old
    // owner; the shadow saw what the old owner emitted, which lies inside
    // those blocks. A floor below that view is not the directory's.
    if fence_gen == 0
        || new_epoch <= prior_epoch
        || floor < shadow_floor(&s.continuity.shadows[slot].conn)
    {
        cont_reply(
            s,
            &flow_arr,
            new_epoch,
            sc::CR_ACTIVATED,
            sc::STATUS_CORRUPT,
            &[],
        );
        return;
    }
    // Promote the shadow connection into a live slot.
    s.continuity.shadows[slot].conn.cont_flow_id = flow_arr;
    let from = core::ptr::addr_of_mut!(s.continuity.shadows[slot].conn);
    let live = activate_shadow(s, from, new_epoch, fence_gen, prior_epoch, floor);
    {
        let sh = &mut s.continuity.shadows[slot];
        sh.phase = ShadowPhase::Free;
        sh.conn.reset();
    }
    if live < 0 {
        cont_reply(
            s,
            &flow_arr,
            new_epoch,
            sc::CR_ACTIVATED,
            sc::STATUS_NO_CAPACITY,
            &[],
        );
        return;
    }
    // The connection is live whether or not the reply leaves now; one the
    // channel would not take is owed, and the per-step service sends it.
    let live = live as usize;
    s.conns[live].cont_activated_owed = !reply_activated(s, live);
}

/// Tell the coordinator connection `idx` is the live one under its epoch:
/// `CR_ACTIVATED` carrying `[new_epoch:4][conn_id:2]`. Answers whether the
/// reply left `cont_out`.
unsafe fn reply_activated(s: &mut QuicState, idx: usize) -> bool {
    let (flow, epoch) = (s.conns[idx].cont_flow_id, s.conns[idx].cont_epoch);
    let mut body = [0u8; 6];
    body[..4].copy_from_slice(&epoch.to_le_bytes());
    body[4..6].copy_from_slice(&(idx as u16).to_le_bytes());
    cont_reply(s, &flow, epoch, sc::CR_ACTIVATED, sc::STATUS_OK, &body)
}

/// ABORT from the coordinator: a shadow is discarded whole; a live primary
/// ends its pairing — the mirror stops, every hold is released, the
/// quiesce lifts and the profile is forgotten, so a later CUT_EXPORT needs
/// a new PAIR_PREPARE. Either must name the epoch: a stale one is refused.
unsafe fn cont_apply_abort(s: &mut QuicState, payload: &[u8]) {
    if payload.len() < sc::ABORT_PAYLOAD_LEN {
        return;
    }
    let flow_arr = {
        let mut f = [0u8; CONT_FLOW_ID_BYTES];
        f.copy_from_slice(&payload[..CONT_FLOW_ID_BYTES]);
        f
    };
    let epoch = u32::from_le_bytes([payload[16], payload[17], payload[18], payload[19]]);
    let reason = payload[20];
    if let Some(idx) = find_live_by_flow(s, &flow_arr) {
        if let Err(st) = epoch_check(&s.conns[idx], epoch) {
            cont_reply(s, &flow_arr, epoch, sc::CR_ABORTED, st, &[reason]);
            return;
        }
        mirror_end(&mut s.conns[idx]);
        s.conns[idx].cont_abandon_pending = false;
        s.conns[idx].cont_profile = 0;
        let _ = release_held(s, idx);
    }
    if let Some(slot) = find_shadow(s, &flow_arr) {
        if epoch < s.continuity.shadows[slot].epoch {
            cont_reply(
                s,
                &flow_arr,
                epoch,
                sc::CR_ABORTED,
                sc::STATUS_STALE_EPOCH,
                &[reason],
            );
            return;
        }
        let sh = &mut s.continuity.shadows[slot];
        sh.phase = ShadowPhase::Free;
        // Discard the shadow whole: zeroize any staged secrets.
        retire_connection(&mut sh.conn);
        sh.conn.reset();
    }
    cont_reply(
        s,
        &flow_arr,
        epoch,
        sc::CR_ABORTED,
        sc::STATUS_OK,
        &[reason],
    );
}

/// Drain framed commands from `cont_in` once per step. Bounded work.
unsafe fn cont_pump(s: &mut QuicState) {
    cont_keys_sweep(s);
    cont_service(s);
    custody_attest_step(s);
    let held = s.continuity.vault_held_len as usize;
    if held != 0 {
        let cmd = s.continuity.vault_held;
        s.continuity.vault_held_len = 0;
        cont_apply(s, s.continuity.vault_held_type, &cmd[..held]);
        if s.continuity.vault_held_len == 0 {
            s.continuity.vault_held_since = 0;
        }
    }
    if s.cont_in < 0 {
        return;
    }
    let sys = &*s.syscalls;
    let mut budget = 0;
    // An ATTEST held behind the one in flight, or a command waiting on
    // the vault, stops the drain: the commands after it stay unread, in
    // order, until it is handled.
    let mut buf = [0u8; NET_FRAME_HDR + CONT_IN_PAYLOAD_MAX];
    while budget < 8 && s.continuity.attest_held_len == 0 && s.continuity.vault_held_len == 0 {
        let poll = (sys.channel_poll)(s.cont_in, POLL_IN);
        if poll <= 0 || (poll as u32 & POLL_IN) == 0 {
            break;
        }
        let (mt, plen) = net_read_frame(sys, s.cont_in, buf.as_mut_ptr(), buf.len());
        if mt == 0 && plen == 0 {
            break;
        }
        // net_read_frame leaves the payload at buf[3..]. `buf` is a local,
        // disjoint from `s`, so the payload slice can be handed to the
        // dispatcher directly without a copy.
        let payload_end = NET_FRAME_HDR + plen.min(buf.len() - NET_FRAME_HDR);
        let payload = &buf[NET_FRAME_HDR..payload_end];
        cont_apply(s, mt, payload);
        budget += 1;
    }
    // The step's budget is spent with commands still unread: they are
    // read at the next step, which no further write would otherwise cause.
    if budget == 8 && s.continuity.attest_held_len == 0 && s.continuity.vault_held_len == 0 {
        let poll = (sys.channel_poll)(s.cont_in, POLL_IN);
        if poll > 0 && (poll as u32 & POLL_IN) != 0 {
            dev_wake_self(sys);
        }
    }
}
