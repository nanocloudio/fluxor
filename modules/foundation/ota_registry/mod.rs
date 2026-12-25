//! OTA registry puller — pull a node image from an OCI distribution
//! registry and activate it through the kernel OTA staging surface.
//!
//! See manifest.toml for the wiring (net pair through `tls` in client
//! mode). The module is a straight-line state machine over one TCP
//! connection per request (`Connection: close`), with exponential backoff
//! on any failure and an optional re-poll interval for long-running graphs.
//!
//! An image is the layers its manifest lists, each placed at its
//! `io.fluxor.image.offset` annotation (0 when it has none: a manifest of
//! one layer carries the image whole). The manifest is never held: it is
//! read as it streams (`manifest_scan`), so neither its length nor its
//! number of layers is bounded here.
//!
//! 1. GET the manifest by tag: read it whole, hash it, count its layers and
//!    read its `io.fluxor.image.epoch` annotation. An epoch not above the
//!    live one ends the attempt.
//! 2. GET the manifest again by that digest, from where the last pass left
//!    it (`Range`). Each layer it completes is first offered to the kernel
//!    (`OTA_CTRL_COPY`): a layer the running image already holds is staged
//!    from it, and the read goes on. The first layer it does not hold ends
//!    the pass.
//! 3. GET that layer's blob, streamed into `OTA_STAGE_WRITE` at its offset
//!    under an incremental SHA-256 (in `chunk_bytes` ranges when set),
//!    then checked against its digest. Back to 2 until every layer is
//!    staged.
//! 4. `OTA_CTRL_COMMIT`: the kernel admits the staged image as boot admits
//!    one (shape, ABI pin, signature, payload digest) before it runs.
//!
//! The manifest is untrusted while it streams; a layer is trusted only
//! once its bytes match its digest, and the image only once the kernel has
//! checked it. A manifest that lies costs bandwidth, nothing more. A failed
//! attempt keeps what is staged: when the manifest by tag still has the
//! same digest, the next attempt resumes at the layer and byte it stopped.
//!
//! The registry is named once, by `authority` (`host[:port]`, port 5000
//! when omitted): its host is the `CMD_CONNECT_TO` target — a name the
//! network provider resolves, or a literal — its port is the port dialled,
//! and the string as written is the HTTP `Host:` header. Behind a `ca_dns`
//! tls client the name is also what the certificate is checked against.
//!
//! HTTP subset: HTTP/1.1 responses framed by `Content-Length`. A chunked
//! response is treated as an error and logged — not silently mis-read.

#![no_std]

use core::ffi::c_void;

use abi::internal::reconfigure::{
    OTA_CTRL_ABORT, OTA_CTRL_COMMIT, OTA_CTRL_COPY, OTA_CTRL_COPY_LEN, OTA_CTRL_EPOCH,
    OTA_STAGE_CTRL, OTA_STAGE_WRITE,
};
use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;
pub use fluxor_sdk::crypto::ed25519::*;
pub use fluxor_sdk::crypto::hmac::*;
pub use fluxor_sdk::crypto::p256::*;
pub use fluxor_sdk::crypto::sha256::*;
pub use fluxor_sdk::crypto::sha384::*;

use abi::contracts::net::net_proto;
use net_proto::{
    write_connect_to, Target, AF_INET, AF_INET6, CMD_CLOSE as NET_CMD_CLOSE,
    CMD_CONNECT_TO as NET_CMD_CONNECT_TO, CMD_SEND as NET_CMD_SEND, CONNECT_TO_MAX,
    MSG_CLOSED as NET_MSG_CLOSED, MSG_CONNECTED as NET_MSG_CONNECTED, MSG_DATA as NET_MSG_DATA,
    MSG_ERROR as NET_MSG_ERROR,
};

mod manifest_scan;
use manifest_scan::{Layer, Scan, Step};

// ── Sizing ───────────────────────────────────────────────────────────

/// The largest frame read off `net_in`, header included
/// (`NET_IN_ACCEPTS_RECORD`); the scratch frames are written through too.
const NET_BUF_SIZE: usize = 3 + 2 + 8192;
/// Request bytes one `CMD_SEND` carries.
const TX_CHUNK: usize = 1024;
/// HTTP response header accumulator.
const HDR_BUF_SIZE: usize = 2048;
/// Directive record: `[0x44][counter u64 LE][tag_len u8][tag][sig 64]`,
/// Ed25519 over `counter_le ‖ tag`.
const DIRECTIVE_MAGIC: u8 = 0x44;
const PORT_IN_DIRECTIVE: u32 = 1;
/// Request builder.
const TX_BUF_SIZE: usize = 512;

/// `authority` as written: `host[:port]`, sent verbatim as the HTTP
/// `Host:` header.
const MAX_AUTHORITY_LEN: usize = 128;
/// Default registry port when `authority` names none.
const DEFAULT_PORT: u16 = 5000;
const MAX_REPO_LEN: usize = 64;
const MAX_TAG_LEN: usize = 32;
/// Longest directive record a frame carries.
const DIRECTIVE_RECORD_MAX: usize = 256;

/// The longest a dial is waited on. Its transport answers within
/// `CONNECT_GIVE_UP_MS`, and a secured one takes a handshake more.
const CONNECT_TIMEOUT_MS: u64 = net_proto::CONNECT_GIVE_UP_MS as u64 + 10_000;
const RESPONSE_TIMEOUT_MS: u64 = 30_000;
const BACKOFF_INIT_MS: u64 = 2_000;
const BACKOFF_MAX_MS: u64 = 60_000;

#[repr(u8)]
#[derive(Clone, Copy, PartialEq)]
enum Phase {
    /// Waiting out the boot delay (DHCP / TLS bring-up).
    Init = 0,
    /// CMD_CONNECT_TO queued for the current request.
    Connecting = 1,
    /// Waiting for the answer to the dial made (`State::asked`).
    WaitConnect = 2,
    /// Request bytes queued; response header not complete yet.
    RecvHeader = 3,
    /// Response body streaming.
    RecvBody = 4,
    /// Waiting for the next poll interval (or parked when poll_s = 0).
    Idle = 5,
    /// Waiting out a failure backoff, then restart from the manifest.
    Backoff = 6,
}

/// Which request the connection is carrying.
/// The manifest by tag, read whole (step 1).
const FETCH_MANIFEST: u8 = 0;
/// The manifest by digest, from where the last pass left it (step 2).
const FETCH_LAYERS: u8 = 1;
/// One layer's blob (step 3).
const FETCH_BLOB: u8 = 2;

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    net_in: i32,
    net_out: i32,

    // Params.
    poll_s: u16,
    /// The registry's port: the authority's, or `DEFAULT_PORT`.
    peer_port: u16,
    boot_delay_ms: u32,
    /// 0 = fetch the whole blob per connection; N = fetch N-byte Range
    /// chunks, one connection each. Bounds how much a single transport
    /// failure can cost, and keeps each transfer under stream-length
    /// limits of constrained bearers.
    chunk_bytes: u32,
    authority: [u8; MAX_AUTHORITY_LEN],
    authority_len: u8,
    /// The dial target parsed from `authority` once at construction:
    /// `AF_INET` / `AF_INET6` with the address in `peer_addr`, or
    /// `AF_NAME` with the name being `authority[..peer_host_len]`.
    peer_af: u8,
    peer_host_len: u8,
    peer_addr: [u8; 16],
    repo: [u8; MAX_REPO_LEN],
    repo_len: u8,
    tag: [u8; MAX_TAG_LEN],
    tag_len: u8,

    phase: Phase,
    fetching: u8,
    conn_id: u16,
    conn_present: u8,
    /// The last dial made, which its answer names.
    asked: net_proto::Dial,

    state_start_ms: u64,
    backoff_ms: u64,
    next_poll_ms: u64,

    // HTTP response parsing.
    hdr_fill: u32,
    content_length: u32,
    body_received: u32,
    /// Body bytes to drop before the manifest bytes wanted: a registry that
    /// answers a ranged manifest request whole.
    skip: u32,

    // Step 1: the manifest by tag, read whole.
    /// Reads it; its layers are only counted.
    probe: Scan,
    manifest_hasher: Sha256,
    image_epoch: u64,

    // The update in flight (`updating == 1`): the manifest it stages, by
    // digest, length and number of layers, and where it has got to.
    updating: u8,
    manifest_digest: [u8; 32],
    manifest_len: u32,
    layers_total: u32,
    /// The manifest read up to just after the last layer handled.
    scan: Scan,
    /// The layer whose blob is being fetched (`layer_open == 1`), and the
    /// bytes of it staged. The hasher covers exactly those bytes.
    layer_open: u8,
    layer: Layer,
    intra_offset: u32,
    hasher: Sha256,

    // Directive port (index 1, optional): signed tag re-point /
    // check-now commands. `directive_counter` is the anti-replay
    // watermark, held in module state, so a restart accepts a counter it
    // has already seen.
    directive_chan: i32,
    directive_ready: u8,
    directive_counter: u64,
    directive_pubkey: [u8; 32],
    directive_pubkey_len: u8,

    // TX request in flight.
    tx_len: u16,
    tx_sent: u16,

    hdr_buf: [u8; HDR_BUF_SIZE],
    tx_buf: [u8; TX_BUF_SIZE],
    net_buf: [u8; NET_BUF_SIZE],
}

mod params_def {
    use super::p_u16;
    use super::p_u32;
    use super::ptr_copy;
    use super::State;

    use super::{MAX_AUTHORITY_LEN, MAX_REPO_LEN, MAX_TAG_LEN};

    // Tags 1, 2 and 3 are retired; the next allocation is 11.
    fluxor_rt::define_params! {
        State;

        4, repo, str, 0
            => |s, d, len| {
                let n = if len > MAX_REPO_LEN { MAX_REPO_LEN } else { len };
                s.repo_len = n as u8;
                if n > 0 { ptr_copy(s.repo.as_mut_ptr(), d, n); }
            };

        5, tag, str, 0
            => |s, d, len| {
                let n = if len > MAX_TAG_LEN { MAX_TAG_LEN } else { len };
                s.tag_len = n as u8;
                if n > 0 { ptr_copy(s.tag.as_mut_ptr(), d, n); }
            };

        6, poll_s, u16, 0
            => |s, d, len| { s.poll_s = p_u16(d, len, 0, 0); };

        7, boot_delay_ms, u32, 2000
            => |s, d, len| { s.boot_delay_ms = p_u32(d, len, 0, 2000); };

        8, chunk_bytes, u32, 0
            => |s, d, len| { s.chunk_bytes = p_u32(d, len, 0, 0); };

        9, directive_pubkey, str, 0
            => |s, d, len| {
                // 64 hex chars -> 32-byte Ed25519 public key.
                if len == 64 {
                    let mut ok = true;
                    let mut i = 0;
                    while i < 32 {
                        let hi = fluxor_abi::wire::hex::nibble(unsafe { *d.add(i * 2) });
                        let lo = fluxor_abi::wire::hex::nibble(unsafe { *d.add(i * 2 + 1) });
                        match (hi, lo) {
                            (Some(h), Some(l)) => s.directive_pubkey[i] = (h << 4) | l,
                            _ => { ok = false; break; }
                        }
                        i += 1;
                    }
                    s.directive_pubkey_len = if ok { 32 } else { 0 };
                }
            };

        10, authority, str, 0, max MAX_AUTHORITY_LEN
            => |s, d, len| {
                // A value that does not fit is dropped rather than clipped:
                // the first 128 bytes of a longer authority name a different
                // registry, and the admission below refuses the instance.
                if len == 0 || len > MAX_AUTHORITY_LEN {
                    s.authority_len = 0;
                } else {
                    s.authority_len = len as u8;
                    ptr_copy(s.authority.as_mut_ptr(), d, len);
                }
            };
    }
}

/// Parse `authority` into the dial target the module keeps. `false`
/// when it is absent or is not `host[:port]`.
fn adopt_authority(s: &mut State) -> bool {
    let n = s.authority_len as usize;
    if n == 0 {
        return false;
    }
    let mut copy = [0u8; MAX_AUTHORITY_LEN];
    copy[..n].copy_from_slice(&s.authority[..n]);
    let Some((target, port)) = Target::parse(&copy[..n]) else {
        return false;
    };
    s.peer_port = port.unwrap_or(DEFAULT_PORT);
    s.peer_af = target.af();
    match target {
        Target::V4(a) => s.peer_addr[..4].copy_from_slice(&a),
        Target::V6(a) => s.peer_addr.copy_from_slice(&a),
        Target::Name(name) => s.peer_host_len = name.len() as u8,
    }
    true
}

/// The target `adopt_authority` kept, borrowed for one dial.
fn dial_target(s: &State) -> Target<'_> {
    match s.peer_af {
        AF_INET => Target::V4([
            s.peer_addr[0],
            s.peer_addr[1],
            s.peer_addr[2],
            s.peer_addr[3],
        ]),
        AF_INET6 => Target::V6(s.peer_addr),
        _ => Target::Name(&s.authority[..s.peer_host_len as usize]),
    }
}

/// Resolve an extra input port by index via the `channel::PORT` opcode.
/// Returns -1 if unwired.
unsafe fn channel_port_in(sys: &SyscallTable, index: u32) -> i32 {
    let mut arg = [0u8, index as u8]; // 0 = in
    (sys.provider_call)(
        -1,
        abi::kernel_abi::channel::PORT,
        arg.as_mut_ptr(),
        arg.len(),
        core::ptr::null_mut(),
        0,
    )
}

#[inline(always)]
unsafe fn ptr_copy(dst: *mut u8, src: *const u8, n: usize) {
    let mut i = 0;
    while i < n {
        *dst.add(i) = *src.add(i);
        i += 1;
    }
}

#[inline(always)]
unsafe fn log_msg(s: &State, msg: &[u8]) {
    dev_log(&*s.syscalls, 3, msg.as_ptr(), msg.len());
}

#[inline(always)]
unsafe fn log_err(s: &State, msg: &[u8]) {
    dev_log(&*s.syscalls, 1, msg.as_ptr(), msg.len());
}

/// Log a message with one appended decimal number (bounded formatter —
/// no core::fmt in the PIC hot path).
unsafe fn log_msg_num(s: &State, msg: &[u8], num: u64) {
    let mut buf = [0u8; 96];
    let n = msg.len().min(72);
    buf[..n].copy_from_slice(&msg[..n]);
    let mut digits = [0u8; 20];
    let mut v = num;
    let mut d = 0;
    loop {
        digits[d] = b'0' + (v % 10) as u8;
        v /= 10;
        d += 1;
        if v == 0 {
            break;
        }
    }
    let mut o = n;
    while d > 0 {
        d -= 1;
        buf[o] = digits[d];
        o += 1;
    }
    dev_log(&*s.syscalls, 3, buf.as_ptr(), o);
}

// ── Small helpers ────────────────────────────────────────────────────

fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() || from > hay.len() - needle.len() {
        return None;
    }
    let mut i = from;
    while i + needle.len() <= hay.len() {
        if &hay[i..i + needle.len()] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Parse an unsigned decimal starting at `at`; returns (value, digits).
fn parse_dec(b: &[u8], at: usize) -> (u64, usize) {
    let mut v: u64 = 0;
    let mut i = at;
    while i < b.len() && b[i].is_ascii_digit() {
        v = v.saturating_mul(10).saturating_add((b[i] - b'0') as u64);
        i += 1;
    }
    (v, i - at)
}

// ── State machine ────────────────────────────────────────────────────

/// `OTA_STAGE_CTRL` with `arg`.
unsafe fn stage_ctrl(s: &State, arg: &mut [u8]) -> i32 {
    ((*s.syscalls).provider_call)(
        -1,
        OTA_STAGE_CTRL,
        arg.as_mut_ptr(),
        arg.len(),
        core::ptr::null_mut(),
        0,
    )
}

/// Close the current connection, when there is one. Its late frames are
/// not this request's: a frame is taken only from the connection present.
unsafe fn close_conn(s: &mut State) {
    if s.conn_present == 1 {
        send_close(s, s.conn_id, false);
        s.conn_present = 0;
    }
}

/// `CMD_CLOSE` on `conn_id`, resetting it when `reset`.
unsafe fn send_close(s: &State, conn_id: u16, reset: bool) {
    let payload = net_proto::close(conn_id, reset);
    let mut scratch = [0u8; NET_FRAME_HDR + net_proto::CLOSE_LEN];
    let _ = net_write_frame(
        &*s.syscalls,
        s.net_out,
        NET_CMD_CLOSE,
        payload.as_ptr(),
        payload.len(),
        scratch.as_mut_ptr(),
        scratch.len(),
    );
}

unsafe fn enter_backoff(s: &mut State) {
    let sys = &*s.syscalls;
    let progressed = s.fetching == FETCH_BLOB && s.intra_offset > 0;
    close_conn(s);
    if progressed {
        // Keep what is staged; the next attempt resumes the layer with a
        // Range request instead of refetching it. A resumed retry only
        // refetches the remainder, so it stays on the short flat backoff
        // instead of the exponential ramp — the ramp is for failures that
        // make no progress.
        log_msg_num(s, b"[ota_reg] will resume layer at ", s.intra_offset as u64);
        s.backoff_ms = BACKOFF_INIT_MS;
    } else {
        s.backoff_ms = if s.backoff_ms == 0 {
            BACKOFF_INIT_MS
        } else {
            (s.backoff_ms * 2).min(BACKOFF_MAX_MS)
        };
    }
    s.state_start_ms = dev_millis(sys);
    s.phase = Phase::Backoff;
}

/// Reset per-request parse state and queue the dial.
unsafe fn start_request(s: &mut State, fetching: u8) {
    s.fetching = fetching;
    s.hdr_fill = 0;
    s.content_length = 0;
    s.body_received = 0;
    s.skip = 0;
    s.tx_len = 0;
    s.tx_sent = 0;
    s.conn_present = 0;
    if fetching == FETCH_MANIFEST {
        s.probe = Scan::new();
        s.manifest_hasher = Sha256::new();
    }
    s.phase = Phase::Connecting;
}

/// Begin staging the manifest just read: whatever an earlier attempt staged
/// is discarded, and the manifest is read again from its first byte.
unsafe fn begin_update(s: &mut State, digest: [u8; 32]) {
    let mut cmd = [OTA_CTRL_ABORT];
    let _ = stage_ctrl(s, &mut cmd);
    s.updating = 1;
    s.manifest_digest = digest;
    s.manifest_len = s.probe.consumed();
    s.layers_total = s.probe.layers();
    s.scan = Scan::new();
    s.layer_open = 0;
    s.intra_offset = 0;
}

/// Write `v` in decimal through `put`.
fn put_dec(mut v: u32, put: &mut impl FnMut(&[u8])) {
    let mut digits = [0u8; 10];
    let mut d = 0;
    loop {
        if let Some(slot) = digits.get_mut(d) {
            *slot = b'0' + (v % 10) as u8;
        }
        v /= 10;
        d += 1;
        if v == 0 || d >= digits.len() {
            break;
        }
    }
    while d > 0 {
        d -= 1;
        if let Some(c) = digits.get(d) {
            put(&[*c]);
        }
    }
}

/// Build the GET request for the current fetch into tx_buf.
unsafe fn build_request(s: &mut State) -> usize {
    let mut out = [0u8; TX_BUF_SIZE];
    let mut o = 0usize;
    let mut put = |bytes: &[u8]| {
        for &b in bytes {
            if let Some(slot) = out.get_mut(o) {
                *slot = b;
                o += 1;
            }
        }
    };
    put(b"GET /v2/");
    put(s.repo.get(..s.repo_len as usize).unwrap_or(&[]));
    let mut text = [0u8; 64];
    match s.fetching {
        FETCH_MANIFEST => {
            put(b"/manifests/");
            put(s.tag.get(..s.tag_len as usize).unwrap_or(&[]));
        }
        FETCH_LAYERS => {
            put(b"/manifests/sha256:");
            let _ = hex::encode(&s.manifest_digest, &mut text);
            put(&text);
        }
        _ => {
            put(b"/blobs/sha256:");
            let _ = hex::encode(&s.layer.digest, &mut text);
            put(&text);
        }
    }
    put(b" HTTP/1.1\r\nHost: ");
    put(s.authority.get(..s.authority_len as usize).unwrap_or(&[]));
    match s.fetching {
        FETCH_MANIFEST => put(b"\r\nAccept: application/vnd.oci.image.manifest.v1+json"),
        FETCH_LAYERS => {
            put(b"\r\nAccept: application/vnd.oci.image.manifest.v1+json");
            let from = s.scan.consumed();
            if from > 0 {
                put(b"\r\nRange: bytes=");
                put_dec(from, &mut put);
                put(b"-");
            }
        }
        _ => {
            if s.intra_offset > 0 || s.chunk_bytes > 0 {
                // A bounded range within the layer.
                put(b"\r\nRange: bytes=");
                put_dec(s.intra_offset, &mut put);
                put(b"-");
                if s.chunk_bytes > 0 {
                    let end = s
                        .intra_offset
                        .saturating_add(s.chunk_bytes)
                        .min(s.layer.size)
                        .saturating_sub(1);
                    put_dec(end, &mut put);
                }
            }
        }
    }
    put(b"\r\nConnection: close\r\n\r\n");
    s.tx_buf = out;
    o
}

/// Response-header completion: parse status + Content-Length. Returns
/// false on any refusal (caller backs off).
unsafe fn parse_response_header(s: &mut State, header_end: usize) -> bool {
    let h = &s.hdr_buf[..header_end.min(HDR_BUF_SIZE)];
    // Status line: "HTTP/1.1 NNN ..."
    let (status, _) = if h.len() > 9 { parse_dec(h, 9) } else { (0, 0) };
    // Case-insensitive Content-Length scan.
    let mut cl: u64 = 0;
    let mut have_cl = false;
    let mut chunked = false;
    let mut i = 0;
    while i + 16 <= h.len() {
        if h[i] == b'\n' {
            let line = &h[i + 1..];
            if line.len() >= 15 && line[..15].eq_ignore_ascii_case(b"content-length:") {
                let mut j = 15;
                while j < line.len() && line[j] == b' ' {
                    j += 1;
                }
                let (v, n) = parse_dec(line, j);
                if n > 0 {
                    cl = v;
                    have_cl = true;
                }
            }
            if line.len() >= 18 && line[..18].eq_ignore_ascii_case(b"transfer-encoding:") {
                chunked = true;
            }
        }
        i += 1;
    }
    if chunked {
        log_err(s, b"[ota_reg] chunked response unsupported");
        return false;
    }
    if !have_cl {
        log_err(s, b"[ota_reg] response missing content-length");
        return false;
    }
    let Ok(cl) = u32::try_from(cl) else {
        log_msg_num(s, b"[ota_reg] bad content-length ", cl);
        return false;
    };
    if cl == 0 {
        log_err(s, b"[ota_reg] empty response");
        return false;
    }
    // The status and length each request takes.
    let expect = match s.fetching {
        FETCH_MANIFEST => {
            if status != 200 {
                log_msg_num(s, b"[ota_reg] http status ", status);
                return false;
            }
            cl
        }
        FETCH_LAYERS => {
            let from = s.scan.consumed();
            if status == 200 {
                // Whole, though asked for a range: drop what was read.
                s.skip = from;
                s.manifest_len
            } else if status == 206 && from > 0 {
                s.manifest_len.saturating_sub(from)
            } else {
                log_msg_num(s, b"[ota_reg] http status ", status);
                return false;
            }
        }
        _ => {
            let ranged = s.intra_offset > 0 || s.chunk_bytes > 0;
            if status == 200 {
                // Whole, though asked for a range: start the layer again,
                // which only the image's first layer can (a stage restarts
                // at offset 0, and moves only forward from there).
                if s.intra_offset > 0 {
                    if s.layer.offset != 0 {
                        log_err(s, b"[ota_reg] registry ignored a resume range");
                        return false;
                    }
                    s.intra_offset = 0;
                    s.hasher = Sha256::new();
                }
                s.layer.size
            } else if status == 206 && ranged {
                let rest = s.layer.size.saturating_sub(s.intra_offset);
                if s.chunk_bytes > 0 && s.chunk_bytes < rest {
                    s.chunk_bytes
                } else {
                    rest
                }
            } else {
                log_msg_num(s, b"[ota_reg] http status ", status);
                return false;
            }
        }
    };
    if cl != expect {
        log_err(s, b"[ota_reg] response length does not match the manifest");
        return false;
    }
    s.content_length = cl;
    true
}

/// What the kernel did with a layer offered to it.
#[derive(PartialEq)]
enum Offer {
    /// Staged from the running image.
    Copied,
    /// The running image does not hold it: fetch it.
    Fetch,
    Failed,
}

/// Offer a layer to the kernel to stage from the running image.
unsafe fn offer_layer(s: &mut State, l: &Layer) -> Offer {
    if l.size == 0 {
        return Offer::Copied;
    }
    let mut arg = [0u8; OTA_CTRL_COPY_LEN];
    arg[0] = OTA_CTRL_COPY;
    arg[1..5].copy_from_slice(&l.offset.to_le_bytes());
    arg[5..9].copy_from_slice(&l.size.to_le_bytes());
    arg[9..41].copy_from_slice(&l.digest);
    let rc = stage_ctrl(s, &mut arg);
    if rc == 0 {
        Offer::Copied
    } else if rc == answer::NOT_FOUND {
        Offer::Fetch
    } else {
        log_msg_num(
            s,
            b"[ota_reg] stage copy failed rc=-",
            rc.unsigned_abs() as u64,
        );
        Offer::Failed
    }
}

/// Feed `data` into the current body sink. Returns false on a hard
/// failure. May end the current request and start the next one (a layer
/// to fetch): the caller reads `phase` before it goes on.
unsafe fn body_bytes(s: &mut State, data: &[u8]) -> bool {
    if data.is_empty() {
        return true;
    }
    s.body_received = s.body_received.saturating_add(data.len() as u32);
    match s.fetching {
        FETCH_MANIFEST => {
            s.manifest_hasher.update(data);
            let mut rest = data;
            while !rest.is_empty() {
                let (step, n) = s.probe.feed(rest);
                if step == Step::Bad {
                    log_err(s, b"[ota_reg] manifest refused");
                    return false;
                }
                rest = rest.get(n..).unwrap_or(&[]);
            }
            true
        }
        FETCH_LAYERS => {
            let skipped = (s.skip as usize).min(data.len());
            s.skip -= skipped as u32;
            let mut rest = data.get(skipped..).unwrap_or(&[]);
            while !rest.is_empty() {
                let (step, n) = s.scan.feed(rest);
                rest = rest.get(n..).unwrap_or(&[]);
                match step {
                    Step::More => {}
                    Step::Bad => {
                        log_err(s, b"[ota_reg] manifest refused");
                        drop_update(s);
                        return false;
                    }
                    Step::Layer(l) => match offer_layer(s, &l) {
                        Offer::Copied => {}
                        Offer::Failed => {
                            drop_update(s);
                            return false;
                        }
                        Offer::Fetch => {
                            // The rest of this pass is not needed: the next
                            // one resumes after this layer.
                            close_conn(s);
                            s.layer = l;
                            s.layer_open = 1;
                            s.intra_offset = 0;
                            s.hasher = Sha256::new();
                            s.backoff_ms = 0;
                            start_request(s, FETCH_BLOB);
                            return true;
                        }
                    },
                }
            }
            true
        }
        _ => {
            let sys = &*s.syscalls;
            s.hasher.update(data);
            // `arg` = the staging offset; `data` = the bytes staged there.
            let at = s.layer.offset.saturating_add(s.intra_offset);
            let mut arg = at.to_le_bytes();
            let rc = (sys.provider_call)(
                -1,
                OTA_STAGE_WRITE,
                arg.as_mut_ptr(),
                arg.len(),
                data.as_ptr() as *mut u8,
                data.len(),
            );
            if rc < 0 {
                log_msg_num(
                    s,
                    b"[ota_reg] stage write failed rc=-",
                    rc.unsigned_abs() as u64,
                );
                drop_update(s);
                return false;
            }
            s.intra_offset = s.intra_offset.saturating_add(data.len() as u32);
            true
        }
    }
}

/// Give up on the update in flight: what it staged is discarded and the
/// next attempt starts it over.
unsafe fn drop_update(s: &mut State) {
    let mut cmd = [OTA_CTRL_ABORT];
    let _ = stage_ctrl(s, &mut cmd);
    s.updating = 0;
    s.layer_open = 0;
    s.intra_offset = 0;
}

/// Park until the next poll.
unsafe fn idle(s: &mut State) {
    s.backoff_ms = 0;
    s.phase = Phase::Idle;
    s.next_poll_ms = dev_millis(&*s.syscalls) + (s.poll_s as u64) * 1000;
}

/// Every layer is staged: hand the image to the kernel.
unsafe fn commit(s: &mut State) -> bool {
    let mut cmd = [OTA_CTRL_COMMIT];
    let rc = stage_ctrl(s, &mut cmd);
    s.updating = 0;
    s.layer_open = 0;
    if rc == 0 {
        log_msg_num(s, b"[ota_reg] committed image epoch ", s.image_epoch);
        idle(s);
        true
    } else if rc == answer::BUSY {
        log_msg(s, b"[ota_reg] image already live (epoch not newer)");
        idle(s);
        true
    } else {
        log_msg_num(
            s,
            b"[ota_reg] commit refused rc=-",
            rc.unsigned_abs() as u64,
        );
        false
    }
}

/// The layer before is staged: commit once every layer is, else read the
/// manifest on from there.
unsafe fn after_layer(s: &mut State) -> bool {
    if s.scan.layers() >= s.layers_total {
        return commit(s);
    }
    s.backoff_ms = 0;
    start_request(s, FETCH_LAYERS);
    true
}

/// The current request's body is complete — advance the pipeline.
/// Returns false to enter backoff.
unsafe fn body_complete(s: &mut State) -> bool {
    // The request cycle is over (Connection: close): close our side so
    // the ip conn slot is reclaimed rather than parking in CloseWait —
    // a long retry run would otherwise exhaust the conn table.
    close_conn(s);
    match s.fetching {
        FETCH_MANIFEST => {
            if !s.probe.finish() {
                log_err(s, b"[ota_reg] manifest incomplete or without layers");
                return false;
            }
            let digest = s.manifest_hasher.clone().finalize();
            s.image_epoch = s.probe.epoch().unwrap_or(0);
            // Epoch gate: stage the image only when it is newer than live.
            let mut cmd = [OTA_CTRL_EPOCH];
            let live = stage_ctrl(s, &mut cmd);
            if live > 0 && s.image_epoch <= live as u64 {
                log_msg_num(s, b"[ota_reg] up to date at epoch ", live as u64);
                if s.updating == 1 {
                    drop_update(s);
                }
                idle(s);
                return true;
            }
            log_msg_num(s, b"[ota_reg] manifest ok; image epoch ", s.image_epoch);
            log_msg_num(s, b"[ota_reg] layers ", s.probe.layers() as u64);
            if s.updating == 1 && digest == s.manifest_digest {
                // The same image an earlier attempt was staging: resume it.
                if s.layer_open == 1 {
                    start_request(s, FETCH_BLOB);
                    return true;
                }
                return after_layer(s);
            }
            begin_update(s, digest);
            start_request(s, FETCH_LAYERS);
            true
        }
        FETCH_LAYERS => {
            // Read to its end with no layer left to fetch.
            if !s.scan.finish() || s.scan.layers() != s.layers_total {
                log_err(s, b"[ota_reg] manifest differs from the one read by tag");
                drop_update(s);
                return false;
            }
            commit(s)
        }
        _ => {
            // More of the layer remains: chain the next chunk at once
            // (progress, not failure).
            if s.intra_offset < s.layer.size {
                s.backoff_ms = 0;
                log_msg_num(s, b"[ota_reg] layer progress ", s.intra_offset as u64);
                start_request(s, FETCH_BLOB);
                return true;
            }
            let digest = s.hasher.clone().finalize();
            if digest[..] != s.layer.digest[..] {
                log_err(s, b"[ota_reg] layer sha256 mismatch; starting over");
                drop_update(s);
                return false;
            }
            s.layer_open = 0;
            s.intra_offset = 0;
            after_layer(s)
        }
    }
}

/// Drain one inbound net frame. Returns false when nothing was read.
unsafe fn pump_net(s: &mut State) -> bool {
    let sys = &*s.syscalls;
    if s.net_in < 0 {
        return false;
    }
    let poll = (sys.channel_poll)(s.net_in, POLL_IN);
    if poll <= 0 || ((poll as u32) & POLL_IN) == 0 {
        return false;
    }
    let nbuf = s.net_buf.as_mut_ptr();
    let (msg_type, payload_len) = net_read_frame(sys, s.net_in, nbuf, NET_BUF_SIZE);
    if msg_type == 0 {
        return false;
    }
    let payload = core::slice::from_raw_parts(nbuf.add(3), payload_len);
    match msg_type {
        NET_MSG_CONNECTED => match net_proto::claim_connected(payload, s.asked) {
            net_proto::Claim::Mine(c) if s.phase == Phase::WaitConnect => {
                s.conn_id = c.conn_id;
                s.conn_present = 1;
                let len = build_request(s);
                s.tx_len = len as u16;
                s.tx_sent = 0;
                s.state_start_ms = dev_millis(sys);
                s.phase = Phase::RecvHeader;
                let _ = flush_tx(s);
            }
            // The answer to a dial given up on, or a transfer begun on
            // another host: nothing here will use it.
            net_proto::Claim::Mine(net_proto::Connected { conn_id, .. })
            | net_proto::Claim::Moved(net_proto::Connected { conn_id, .. })
            | net_proto::Claim::Stale(conn_id) => send_close(s, conn_id, true),
            net_proto::Claim::NotMine => {}
        },
        NET_MSG_DATA => {
            let Some((cid, mut data)) = net_proto::data_parts(payload) else {
                return true;
            };
            if s.conn_present == 0 || cid != s.conn_id {
                return true;
            }
            if s.phase == Phase::RecvHeader {
                // Accumulate into hdr_buf until CRLFCRLF.
                let fill = s.hdr_fill as usize;
                let n = data.len().min(HDR_BUF_SIZE - fill);
                s.hdr_buf[fill..fill + n].copy_from_slice(&data[..n]);
                s.hdr_fill += n as u32;
                let have = &s.hdr_buf[..s.hdr_fill as usize];
                if let Some(hdr_end) = find(have, b"\r\n\r\n", 0) {
                    if !parse_response_header(s, hdr_end) {
                        enter_backoff(s);
                        return true;
                    }
                    s.phase = Phase::RecvBody;
                    // Bytes past the header in the accumulator are body.
                    let body_in_hdr_start = hdr_end + 4;
                    let body_in_hdr_len = s.hdr_fill as usize - body_in_hdr_start;
                    if body_in_hdr_len > 0 {
                        let mut tmp = [0u8; HDR_BUF_SIZE];
                        tmp[..body_in_hdr_len]
                            .copy_from_slice(&s.hdr_buf[body_in_hdr_start..s.hdr_fill as usize]);
                        if !take_body(s, &tmp[..body_in_hdr_len]) {
                            return true;
                        }
                    }
                    // Any remaining bytes of THIS frame beyond what went
                    // into hdr_buf are also body.
                    if n < data.len() && s.phase == Phase::RecvBody {
                        data = &data[n..];
                        let mut tmp = [0u8; 8192];
                        let m = data.len().min(8192);
                        tmp[..m].copy_from_slice(&data[..m]);
                        if !take_body(s, &tmp[..m]) {
                            return true;
                        }
                    }
                    finish_body(s);
                } else if s.hdr_fill as usize >= HDR_BUF_SIZE {
                    log_err(s, b"[ota_reg] oversized response header");
                    enter_backoff(s);
                }
            } else if s.phase == Phase::RecvBody {
                let remaining = s.content_length.saturating_sub(s.body_received) as usize;
                let take = data.len().min(remaining);
                let mut tmp = [0u8; 8192];
                let m = take.min(8192);
                tmp[..m].copy_from_slice(&data[..m]);
                if !take_body(s, &tmp[..m]) {
                    return true;
                }
                finish_body(s);
            }
        }
        NET_MSG_CLOSED => {
            if let Some((cid, _)) = net_proto::closed_parts(payload) {
                if s.conn_present == 1 && cid == s.conn_id {
                    s.conn_present = 0;
                    // A close mid-transfer is a failure; a close after
                    // completion (Idle / next request already started)
                    // is the server honouring Connection: close.
                    if s.phase == Phase::RecvHeader || s.phase == Phase::RecvBody {
                        log_err(s, b"[ota_reg] connection closed mid-response");
                        enter_backoff(s);
                    }
                }
            }
        }
        NET_MSG_ERROR => {
            // Ours is an error on the connection present, or the failure of
            // the dial being waited on.
            let ours = match net_proto::error_parts(payload) {
                Some((net_proto::ErrorOf::Conn(cid), _)) => s.conn_present == 1 && cid == s.conn_id,
                Some((net_proto::ErrorOf::Dial(d), _)) => {
                    s.phase == Phase::WaitConnect && d == s.asked
                }
                _ => false,
            };
            if ours {
                log_err(s, b"[ota_reg] net error");
                enter_backoff(s);
            }
        }
        _ => {}
    }
    true
}

/// Feed body bytes of the current request; on a failure, back off. False
/// when the bytes failed.
unsafe fn take_body(s: &mut State, data: &[u8]) -> bool {
    if body_bytes(s, data) {
        true
    } else {
        enter_backoff(s);
        false
    }
}

/// The current request's body, if it is still the one being read and is
/// whole, completes.
unsafe fn finish_body(s: &mut State) {
    if s.phase == Phase::RecvBody && s.body_received >= s.content_length && !body_complete(s) {
        enter_backoff(s);
    }
}

/// Flush pending request bytes as CMD_SEND frames. Returns true when
/// everything is sent.
unsafe fn flush_tx(s: &mut State) -> bool {
    let sys = &*s.syscalls;
    while s.tx_sent < s.tx_len {
        let remaining = (s.tx_len - s.tx_sent) as usize;
        let chunk = remaining.min(TX_CHUNK);
        let mut payload = [0u8; 2 + TX_CHUNK];
        payload[..2].copy_from_slice(&s.conn_id.to_le_bytes());
        payload[2..2 + chunk]
            .copy_from_slice(&s.tx_buf[s.tx_sent as usize..s.tx_sent as usize + chunk]);
        let wrote = net_write_frame(
            sys,
            s.net_out,
            NET_CMD_SEND,
            payload.as_ptr(),
            2 + chunk,
            s.net_buf.as_mut_ptr(),
            NET_BUF_SIZE,
        );
        if wrote == 0 {
            return false; // backpressure; retry next step
        }
        s.tx_sent += chunk as u16;
    }
    true
}

/// Drain the optional directive port: signed tag re-point / check-now
/// records. Silently drops anything that fails shape, signature, or
/// the anti-replay counter — a directive channel is untrusted input
/// by definition.
unsafe fn pump_directives(s: &mut State) {
    let sys = &*s.syscalls;
    if s.directive_ready == 0 {
        s.directive_chan = channel_port_in(sys, PORT_IN_DIRECTIVE);
        s.directive_ready = 1;
    }
    if s.directive_chan < 0 || s.directive_pubkey_len != 32 {
        return;
    }
    let mut drained = 0;
    while drained < 4 {
        drained += 1;
        let poll = (sys.channel_poll)(s.directive_chan, POLL_IN);
        if poll <= 0 || ((poll as u32) & POLL_IN) == 0 {
            return;
        }
        // One net_proto frame carries one raw directive record. A frame
        // larger than a record is dropped whole by the reader.
        let mut frame = [0u8; NET_FRAME_HDR + DIRECTIVE_RECORD_MAX];
        let (_, len, full) =
            net_read_frame_sized(sys, s.directive_chan, frame.as_mut_ptr(), frame.len());
        if full == 0 {
            return;
        }
        if len != full {
            continue;
        }
        let rec = &frame[NET_FRAME_HDR..NET_FRAME_HDR + len];
        // Record: [0x44][counter u64 LE][tag_len u8][tag][sig 64].
        if len < 1 + 8 + 1 + 1 + 64 || rec[0] != DIRECTIVE_MAGIC {
            continue;
        }
        let counter = u64::from_le_bytes(rec[1..9].try_into().unwrap());
        let tag_len = rec[9] as usize;
        if tag_len == 0 || tag_len > MAX_TAG_LEN || 10 + tag_len + 64 != len {
            continue;
        }
        let msg_end = 10 + tag_len;
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&rec[msg_end..msg_end + 64]);
        if counter <= s.directive_counter {
            log_msg(s, b"[ota_reg] directive replayed; ignored");
            continue;
        }
        // Signed message is `counter_le ‖ tag` (the framing length byte
        // is transport, not signed content).
        let mut msg = [0u8; 8 + MAX_TAG_LEN];
        msg[..8].copy_from_slice(&rec[1..9]);
        msg[8..8 + tag_len].copy_from_slice(&rec[10..10 + tag_len]);
        if !ed25519_verify(&s.directive_pubkey, &msg[..8 + tag_len], &sig) {
            log_err(s, b"[ota_reg] directive signature invalid");
            continue;
        }
        s.directive_counter = counter;
        s.tag[..tag_len].copy_from_slice(&rec[10..10 + tag_len]);
        s.tag_len = tag_len as u8;
        log_msg(s, b"[ota_reg] directive accepted; checking now");
        // Fresh pull cycle against the (possibly new) tag.
        s.backoff_ms = 0;
        start_request(s, FETCH_MANIFEST);
    }
}

unsafe fn pump(s: &mut State) -> StepReturn {
    let sys = &*s.syscalls;
    pump_directives(s);
    // Drain inbound frames first (bounded per step). The bound covers a
    // whole burst of decrypted-record frames from the TLS module's step
    // (its cipher ring is 16 KiB), so the clear ring never backs up
    // during the blob stream.
    let mut drained = 0;
    while drained < 64 && pump_net(s) {
        drained += 1;
    }
    match s.phase {
        Phase::Init => {
            if dev_millis(sys) >= s.boot_delay_ms as u64 {
                log_msg(s, b"[ota_reg] starting pull");
                start_request(s, FETCH_MANIFEST);
            }
            StepReturn::Continue
        }
        Phase::Connecting => {
            if s.net_out < 0 {
                return StepReturn::Continue;
            }
            let mut payload = [0u8; CONNECT_TO_MAX];
            let dial = s.asked.next();
            let n = write_connect_to(
                &mut payload,
                &net_proto::ConnectTo {
                    sock_type: SOCK_TYPE_STREAM,
                    flags: 0,
                    port: s.peer_port,
                    target: dial_target(s),
                    dial,
                },
            );
            let wrote = net_write_frame(
                sys,
                s.net_out,
                NET_CMD_CONNECT_TO,
                payload.as_ptr(),
                n,
                s.net_buf.as_mut_ptr(),
                NET_BUF_SIZE,
            );
            if wrote > 0 {
                s.asked = dial;
                s.state_start_ms = dev_millis(sys);
                s.phase = Phase::WaitConnect;
            }
            StepReturn::Continue
        }
        Phase::WaitConnect => {
            if dev_millis(sys).wrapping_sub(s.state_start_ms) > CONNECT_TIMEOUT_MS {
                log_err(s, b"[ota_reg] connect timeout");
                enter_backoff(s);
            }
            StepReturn::Continue
        }
        Phase::RecvHeader | Phase::RecvBody => {
            if s.tx_sent < s.tx_len {
                let _ = flush_tx(s);
            }
            if dev_millis(sys).wrapping_sub(s.state_start_ms) > RESPONSE_TIMEOUT_MS {
                log_err(s, b"[ota_reg] response timeout");
                enter_backoff(s);
            }
            StepReturn::Continue
        }
        Phase::Idle => {
            if s.poll_s > 0 && dev_millis(sys) >= s.next_poll_ms {
                start_request(s, FETCH_MANIFEST);
            }
            StepReturn::Continue
        }
        Phase::Backoff => {
            if dev_millis(sys).wrapping_sub(s.state_start_ms) >= s.backoff_ms {
                start_request(s, FETCH_MANIFEST);
            }
            StepReturn::Continue
        }
    }
}

// ── Module ABI entry points ──────────────────────────────────────────

fluxor_rt::module_facts! {
    state: State,
    records: [
        in 0 NET_IN_ACCEPTS_RECORD = NET_BUF_SIZE,
        out 0 NET_OUT_MAX_RECORD = NET_FRAME_HDR + net_proto::DATA_HEAD + TX_CHUNK,
    ],
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes, `syscalls` the kernel's syscall table, and `params`
/// the config TLV blob of `params_len` bytes (may be null when it is empty).
#[no_mangle]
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
    if syscalls.is_null() || state.is_null() {
        return abi::answer::INVALID;
    }
    if state_size < core::mem::size_of::<State>() {
        return abi::answer::NO_MEMORY;
    }
    let s = &mut *(state as *mut State);
    core::ptr::write_bytes(state, 0, core::mem::size_of::<State>());
    s.syscalls = syscalls as *const SyscallTable;
    s.net_in = in_chan;
    s.net_out = out_chan;
    s.phase = Phase::Init;
    s.asked = net_proto::Dial::none(dev_requester_tag(&*s.syscalls));
    s.directive_chan = -1;
    s.hasher = Sha256::new();
    s.manifest_hasher = Sha256::new();
    s.probe = Scan::new();
    s.scan = Scan::new();
    params_def::parse_tlv(s, params, params_len);
    if !adopt_authority(s) {
        log_err(
            s,
            b"[ota_reg] refusing to construct: authority must be host[:port], at most 128 bytes",
        );
        return abi::answer::INVALID;
    }
    0
}

#[no_mangle]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    unsafe {
        if state.is_null() {
            return StepReturn::error(abi::answer::FAILED);
        }
        let s = &mut *(state as *mut State);
        if s.syscalls.is_null() {
            return StepReturn::error(abi::answer::FAILED);
        }
        let entry = s.phase;
        let ret = pump(s);
        arm_window(s, entry);
        ret
    }
}

/// Arm what the next step waits for. A phase entered this step runs on the
/// next pass; a connect, response or backoff clock arms its end; frames and
/// a refused write wake the module through its channels.
unsafe fn arm_window(s: &State, entry: Phase) {
    let sys = &*s.syscalls;
    if s.phase != entry {
        dev_wake_self(sys);
        return;
    }
    let now = dev_millis(sys);
    let due = match s.phase {
        Phase::Init => s.boot_delay_ms as u64,
        Phase::WaitConnect => s.state_start_ms + CONNECT_TIMEOUT_MS + 1,
        Phase::RecvHeader | Phase::RecvBody => s.state_start_ms + RESPONSE_TIMEOUT_MS + 1,
        Phase::Idle if s.poll_s > 0 => s.next_poll_ms,
        Phase::Backoff => s.state_start_ms + s.backoff_ms,
        _ => return,
    };
    let wait_ms = due.saturating_sub(now).min(WAIT_MAX_MS) as u32;
    dev_wake_in(sys, wait_ms.saturating_mul(1000).max(1));
}

/// Longest single wait armed, in ms; a longer one is re-armed when it fires.
const WAIT_MAX_MS: u64 = 60_000;
