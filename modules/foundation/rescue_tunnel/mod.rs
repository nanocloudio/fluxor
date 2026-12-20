//! rescue_tunnel — the ingress cell's authenticated tunnel to a remote
//! anchor, both ends in one module.
//!
//! **Ingress end.** A director that finds a flow's anchor on another host
//! disposes its packet `TUNNEL` with `[anchor_id:u16 LE][flow_epoch:u32 LE]`;
//! `ip` hands the frame to its forward port, and this module (directly, or
//! behind `fwd_split`) seals the IP packet whole (`tunnel.rs`:
//! the service, the route generation, the flow epoch, the anchor and the
//! original ingress host — this one — under the cell's key and this host's
//! next sequence) and sends it over `ip`'s datagram surface to UDP `RT_PORT`
//! on the anchor's host. A forward record does not say which interface or
//! queue the packet arrived on, so the header's `ingress_if` and `rx_queue`
//! are 0. The IP packet is the frame's payload cut to the packet's own
//! length (Ethernet padding is not part of it); a frame that is not
//! untagged IPv4 or IPv6, or whose packet is longer than the frame, is
//! refused (`malformed`).
//!
//! The sequence starts at this host's wall-clock time in milliseconds
//! shifted left by 20 bits, the low 20 bits drawn from the kernel's random
//! pool, and counts up from there, so an ingress host that starts again
//! carries on above the sequence its previous run reached (unless that run
//! averaged over 2^20 packets a millisecond) and the anchor's window for it
//! takes its packets. A host whose clock was stepped back, or a platform
//! with no real-time clock (which starts below 2^20, and says so), is below
//! the anchor's window after a restart: the anchor refuses its packets as
//! replays until that window has been idle `RT_WINDOW_IDLE_S`, then takes
//! them again.
//!
//! The sealed datagram is the IP packet plus `RT_OVERHEAD` bytes, inside
//! UDP and IP on the fabric, and `ip` sends no datagram larger than one
//! frame and fragments none: a packet too large to fit is refused by `ip`
//! (`MSG_DG_ERROR`), which this end counts (`send_refused`). So the ingress
//! clamps the TCP connections it carries: a SYN it seals has its MSS
//! option lowered to what fits (`tunnel_mss`: the largest datagram `ip`
//! sends to the anchor's host, less the overhead and the inner IP and TCP
//! headers), its TCP checksum adjusted (RFC 1624), counted `mss_clamped`.
//! The anchor's `ip` answers the SYN with no larger an MSS than it carried,
//! so both ends' segments fit, though the anchor's replies leave by its own
//! path and never pass back through the tunnel. A SYN with no MSS option
//! leaves the peers their defaults (536 IPv4, 1220 IPv6), which fit.
//!
//! **Anchor end.** A datagram on `RT_PORT` is opened only when its tag
//! verifies under the cell's key and its sequence passes the ingress host's
//! 64-packet window, it is for this host's service (`service_id`) and its
//! anchor is one this host serves (`serve`), and the inner packet's own
//! length is the length the header gives it; then the inner packet is
//! handed to this host's `ip` as an Ethernet frame on `frames_out`, as if
//! it had arrived here: wired where the NIC's frames enter — ahead of
//! `pkt_filter` and `conn_guard` when the graph has them, so a tunnelled
//! packet is judged as an arriving one is (the composer refuses a tunnel
//! wired past a filter). Everything else is refused and counted by reason.
//!
//! Ports: in[0] `fwd_in` (forward records), in[1] `dg_in` (from `ip`'s
//! `net_out`: the datagram surface); out[0] `dg_out` (to `ip.net_in`),
//! out[1] `frames_out` (`[len:u16 LE][frame]`, to the filter's input or
//! `ip.frames_rx`).
//!
//! Params: `key` (64 hex: the cell's rescue key) or `key_label` (the cell's
//! HMAC-SHA256 key provisioned in this host's vault under that label: the
//! vault makes every tag and the key never leaves it), `host_id` (16 hex: this
//! ingress host, unique in the cell and required with `anchors`), `service_id` (32 hex: the service sealed for, and the only
//! one opened for), `route_gen` (u32), `anchors`
//! (`id=a.b.c.d,…`: the host each anchor id is on), `serve` (`id,…`: the
//! anchors this host is), `mac` (12 hex: the destination MAC injected frames
//! carry — `ip` accepts any).

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;

use abi::contracts::key_vault as kv;
use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;
use fluxor_sdk::cores::nat::nat_csum_adjust;
pub use fluxor_sdk::crypto::sha256::*;
include!("tunnel.rs");

const HDR: usize = 3;
pub const FRAME_MAX: usize = 1600;
const ANCHORS: usize = 16;
const PER_STEP: usize = 32;
/// Milliseconds after an unanswered bind before it is sent again.
const BIND_RETRY_MS: u32 = 250;
/// Milliseconds between heartbeat lines, at least.
const LOG_PERIOD_MS: u32 = 4_000;

const MSG_PKT_FORWARD: u8 = 0x65;
const DISP_TUNNEL: u8 = 3;
use abi::contracts::net::datagram as dg;
use dg::{CMD_DG_BIND, CMD_DG_SEND_TO, MSG_DG_BOUND, MSG_DG_ERROR, MSG_DG_RX_FROM};
/// The largest frame `dg_in` takes and `dg_out` writes, header included
/// (`DG_IN_ACCEPTS_RECORD`, `DG_OUT_MAX_RECORD`): a sealed datagram whole.
const DG_RECORD: usize = FRAME_MAX + 64;
const ETH_HDR: usize = 14;

/// Counters, by reason.
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct RtStats {
    pub sealed: u32,
    pub sent: u32,
    pub opened: u32,
    pub injected: u32,
    pub not_tunnel: u32,
    pub no_anchor: u32,
    pub malformed: u32,
    pub tag: u32,
    pub replay: u32,
    pub capacity: u32,
    pub not_served: u32,
    pub unbound: u32,
    /// Sealed datagrams `ip` refused to send (`MSG_DG_ERROR`): too large
    /// for one frame, or no route to the anchor's host.
    pub send_refused: u32,
    /// SYNs whose MSS option was lowered to fit the tunnel (`tunnel_mss`).
    pub mss_clamped: u32,
}

#[repr(C)]
pub struct RtState {
    syscalls: *const SyscallTable,
    fwd_in: i32,
    dg_in: i32,
    dg_out: i32,
    frames_out: i32,
    key: [u8; 32],
    key_set: bool,
    /// `key_label`: the cell's key provisioned in this host's vault (an
    /// HMAC-SHA256 key, by label); empty for the `key` param.
    key_label: [u8; kv::MAX_LABEL],
    key_label_len: u8,
    /// The vault's HMAC-SHA256 slot it names, or -1: its tags are made by
    /// the vault (`SIGN`) and the key never leaves it.
    cell_key: i32,
    /// `key_label`'s key is still to be opened: from the first step (the
    /// vault is a provider of the graph, reachable once the graph is
    /// instantiated), and again each step while the vault answers `RETRY`.
    /// Nothing is sealed or opened until it is.
    cell_key_pending: bool,
    host_id: [u8; 8],
    service_id: [u8; 16],
    route_gen: u32,
    anchor_ids: [u16; ANCHORS],
    /// Each anchor host's address, sixteen bytes: IPv6, or IPv4 in the
    /// last four with `anchor_v6` clear.
    anchor_ips: [[u8; 16]; ANCHORS],
    anchor_v6: [bool; ANCHORS],
    anchors: u8,
    serve: [u16; ANCHORS],
    serves: u8,
    mac: [u8; 6],
    /// The id of the first param that did not parse (0 none).
    bad_param: u8,
    ep_id: u8,
    bound: bool,
    bind_sent: bool,
    /// When the bind went out (`dev_millis`).
    bind_ms: u32,
    seq: u64,
    windows: RtWindows,
    /// When the last heartbeat line went out (`dev_millis`).
    beat_ms: u32,
    logged: [u32; 6],
    pub stats: RtStats,
    rx: [u8; DG_RECORD],
    tx: [u8; DG_RECORD],
}

/// Exactly `out.len()` bytes of hex.
pub fn parse_hex(t: &[u8], out: &mut [u8]) -> bool {
    let t = t.split(|&b| b == 0).next().unwrap_or(&[]);
    if t.len() != out.len() * 2 {
        return false;
    }
    for (i, o) in out.iter_mut().enumerate() {
        match (hex::nibble(t[2 * i]), hex::nibble(t[2 * i + 1])) {
            (Some(a), Some(b)) => *o = (a << 4) | b,
            _ => return false,
        }
    }
    true
}

fn parse_u16(t: &[u8]) -> Option<u16> {
    if t.is_empty() || t.len() > 5 {
        return None;
    }
    let mut v = 0u32;
    for &b in t {
        if !b.is_ascii_digit() {
            return None;
        }
        v = v * 10 + u32::from(b - b'0');
    }
    u16::try_from(v).ok()
}

fn parse_ipv4(t: &[u8]) -> Option<u32> {
    let mut v = 0u32;
    let mut parts = 0;
    for p in t.split(|&b| b == b'.') {
        let n = parse_u16(p)?;
        if n > 255 {
            return None;
        }
        v = (v << 8) | u32::from(n);
        parts += 1;
    }
    (parts == 4).then_some(v)
}

fn trim(mut t: &[u8]) -> &[u8] {
    while let [b' ', r @ ..] = t {
        t = r;
    }
    while let [r @ .., b' '] = t {
        t = r;
    }
    t
}

/// RFC 4291 text (`2001:db8::1`, `::`), sixteen bytes.
pub fn parse_ipv6(t: &[u8]) -> Option<[u8; 16]> {
    let mut head = [0u16; 8];
    let mut tail = [0u16; 8];
    let (mut nh, mut nt) = (0usize, 0usize);
    let (h, tl) = match t.windows(2).position(|w| w == b"::") {
        Some(i) => (&t[..i], Some(&t[i + 2..])),
        None => (t, None),
    };
    let group = |g: &[u8]| -> Option<u16> {
        if g.is_empty() || g.len() > 4 {
            return None;
        }
        let mut v = 0u16;
        for &b in g {
            v = (v << 4) | u16::from(hex::nibble(b)?);
        }
        Some(v)
    };
    if !h.is_empty() {
        for g in h.split(|&b| b == b':') {
            if nh == 8 {
                return None;
            }
            head[nh] = group(g)?;
            nh += 1;
        }
    }
    if let Some(tl) = tl {
        if !tl.is_empty() {
            for g in tl.split(|&b| b == b':') {
                if nt == 8 {
                    return None;
                }
                tail[nt] = group(g)?;
                nt += 1;
            }
        }
        if nh + nt > 7 {
            return None;
        }
    } else if nh != 8 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, g) in head.iter().take(nh).enumerate() {
        out[2 * i..2 * i + 2].copy_from_slice(&g.to_be_bytes());
    }
    for (i, g) in tail.iter().take(nt).enumerate() {
        let at = 16 - 2 * (nt - i);
        out[at..at + 2].copy_from_slice(&g.to_be_bytes());
    }
    Some(out)
}

/// `id=a.b.c.d,…` or `id=[2001:db8::2],…`.
pub fn parse_anchors(
    t: &[u8],
    ids: &mut [u16; ANCHORS],
    ips: &mut [[u8; 16]; ANCHORS],
    v6: &mut [bool; ANCHORS],
) -> Option<u8> {
    let t = t.split(|&b| b == 0).next().unwrap_or(&[]);
    let mut n = 0usize;
    for item in t.split(|&b| b == b',') {
        let item = trim(item);
        if item.is_empty() {
            continue;
        }
        let eq = item.iter().position(|&b| b == b'=')?;
        if n == ANCHORS {
            return None;
        }
        ids[n] = parse_u16(trim(&item[..eq]))?;
        let a = trim(&item[eq + 1..]);
        if let [b'[', inner @ .., b']'] = a {
            ips[n] = parse_ipv6(inner)?;
            v6[n] = true;
        } else {
            ips[n] = [0; 16];
            ips[n][12..].copy_from_slice(&parse_ipv4(a)?.to_be_bytes());
            v6[n] = false;
        }
        n += 1;
    }
    Some(n as u8)
}

/// `id,…`.
pub fn parse_serve(t: &[u8], ids: &mut [u16; ANCHORS]) -> Option<u8> {
    let t = t.split(|&b| b == 0).next().unwrap_or(&[]);
    let mut n = 0usize;
    for item in t.split(|&b| b == b',') {
        let item = trim(item);
        if item.is_empty() {
            continue;
        }
        if n == ANCHORS {
            return None;
        }
        ids[n] = parse_u16(item)?;
        n += 1;
    }
    Some(n as u8)
}

/// A string param's text up to its NUL, or None when it is empty: the
/// defaults pass hands every `str` param its zero default first, which is
/// the param unset, not one that failed to parse.
unsafe fn text<'a>(d: *const u8, len: usize) -> Option<&'a [u8]> {
    let t = core::slice::from_raw_parts(d, len);
    let t = t.split(|&b| b == 0).next().unwrap_or(&[]);
    (!t.is_empty()).then_some(t)
}

/// Open the cell's provisioned HMAC-SHA256 key `label` in this host's
/// vault (imported there, the same key on every host of the cell; never
/// made here): a handle that answers tags (`SIGN`), or the vault's refusal
/// (`RETRY` while it cannot answer yet).
unsafe fn open_cell_key(sys: &SyscallTable, label: &[u8]) -> i32 {
    let mut arg = [0u8; kv::open::MAX_ARG];
    let req = kv::open::Request {
        suite: kv::suite::HMAC_SHA256,
        usage: kv::usage::SIGN | kv::usage::VERIFY | kv::usage::PERSIST,
        flags: 0,
        label,
    };
    let Some(n) = kv::open::encode(&mut arg, &req) else {
        return abi::answer::INVALID;
    };
    // An HMAC key has no public half: nothing comes back in `data`.
    (sys.provider_call)(-1, kv::OPEN, arg.as_mut_ptr(), n, core::ptr::null_mut(), 0)
}

/// Open `key_label`'s key while it waits for the vault. True once it is
/// open (or none is named); false while the vault answers `RETRY`. A
/// refusal leaves the tunnel no key: the step answers an error, and the key
/// stays pending, so nothing is sealed or opened without it.
unsafe fn cell_key_step(s: &mut RtState) -> Result<bool, i32> {
    if !s.cell_key_pending {
        return Ok(true);
    }
    let sys = &*s.syscalls;
    let h = open_cell_key(sys, &s.key_label[..usize::from(s.key_label_len)]);
    if h == abi::answer::RETRY {
        return Ok(false);
    }
    if h < 0 {
        let m = b"[rescue_tunnel] no HMAC-SHA256 key under key_label in this vault: nothing is sealed or opened";
        dev_log(sys, 1, m.as_ptr(), m.len());
        return Err(h);
    }
    s.cell_key_pending = false;
    s.cell_key = h;
    Ok(true)
}

/// HMAC-SHA256 of `data` by the vault's slot `h` (`SIGN`, `RAW`, in place
/// on a copy of `data`).
unsafe fn vault_hmac(sys: &SyscallTable, h: i32, data: &[u8]) -> Option<[u8; 32]> {
    let mut buf = [0u8; FRAME_MAX + 64];
    if data.len() > buf.len() {
        return None;
    }
    buf[..data.len()].copy_from_slice(data);
    let mut arg = kv::sign::encode(kv::sign_mode::RAW, data.len() as u32);
    let n = data.len().max(32);
    let rc = (sys.provider_call)(
        h,
        kv::SIGN,
        arg.as_mut_ptr(),
        arg.len(),
        buf.as_mut_ptr(),
        n,
    );
    if rc != 32 {
        return None;
    }
    let mut tag = [0u8; 32];
    tag.copy_from_slice(&buf[..32]);
    Some(tag)
}

/// The IP packet at the start of `b` (IPv4 or IPv6), cut to its own
/// length: `None` unless it is one, whole.
fn ip_packet(b: &[u8]) -> Option<&[u8]> {
    let len = match b.first()? >> 4 {
        4 if b.len() >= 20 => usize::from(u16::from_be_bytes([b[2], b[3]])),
        6 if b.len() >= 40 => 40 + usize::from(u16::from_be_bytes([b[4], b[5]])),
        _ => return None,
    };
    // IPv4's header (IHL words) lies inside the packet; IPv6's is 40 bytes.
    let min = if b[0] >> 4 == 4 {
        usize::from(b[0] & 0x0F) * 4
    } else {
        40
    };
    if min < 20 || len < min || len > b.len() {
        return None;
    }
    Some(&b[..len])
}

/// IPv4's and IPv6's fixed headers, and TCP's, with no options.
const IPV4_HDR: usize = 20;
const IPV6_HDR: usize = 40;
const TCP_HDR: usize = 20;
const PROTO_TCP: u8 = 6;
const TCP_SYN: u8 = 0x02;
/// The MSS option: kind 2, length 4 (RFC 9293 §3.1).
const OPT_MSS: u8 = 2;
const OPT_MSS_LEN: usize = 4;

/// The largest datagram `ip` sends to an anchor's host over an IPv4
/// fabric and over an IPv6 one: one 1500-byte link MTU less the network
/// and UDP headers, since `ip` fragments nothing. They must agree with
/// `ip`'s own ceilings (`MAX_UDP_TX_PAYLOAD`, `V6T_UDP_MAX`); the IPv4 one
/// is the datagram contract's `PAYLOAD_MAX`, and IPv6's header is twenty
/// bytes longer.
const FABRIC_DG_MAX_V4: usize = dg::PAYLOAD_MAX;
const FABRIC_DG_MAX_V6: usize = dg::PAYLOAD_MAX - (IPV6_HDR - IPV4_HDR);

/// The largest MSS a TCP connection carried to an anchor may use: a full
/// segment, its inner IP and TCP headers and `RT_OVERHEAD` fill the largest
/// datagram `ip` sends to the anchor's host. `fabric_v6`: the anchor is
/// reached over IPv6; `inner_v6`: the carried packet is IPv6.
const fn tunnel_mss(fabric_v6: bool, inner_v6: bool) -> u16 {
    let datagram = if fabric_v6 {
        FABRIC_DG_MAX_V6
    } else {
        FABRIC_DG_MAX_V4
    };
    let ip = if inner_v6 { IPV6_HDR } else { IPV4_HDR };
    (datagram - RT_OVERHEAD - ip - TCP_HDR) as u16
}

// IPv4 over IPv4 1362, IPv6 over IPv4 and IPv4 over IPv6 1342, IPv6 over
// IPv6 1322: each above IPv6's 1220-byte default, so a SYN that carries no
// option needs none added.
const _: () = assert!(tunnel_mss(true, true) >= 1220);

/// Lower the MSS option of a TCP SYN in IP packet `p` to what the tunnel
/// carries to an anchor reached over IPv6 (`fabric_v6`) or IPv4, adjusting
/// the TCP checksum; `true` when it was lowered. Anything else — not TCP,
/// not a SYN, a later fragment, an IPv6 packet with an extension header,
/// no MSS option, or one already small enough — is left as it is.
fn clamp_syn_mss(p: &mut [u8], fabric_v6: bool) -> bool {
    let inner_v6 = p[0] >> 4 == 6;
    let tcp_at = if inner_v6 {
        if p[6] != PROTO_TCP {
            return false;
        }
        IPV6_HDR
    } else {
        // A fragment past the first carries no TCP header.
        if p[9] != PROTO_TCP || u16::from_be_bytes([p[6], p[7]]) & 0x1FFF != 0 {
            return false;
        }
        usize::from(p[0] & 0x0F) * 4
    };
    if p.len() < tcp_at + TCP_HDR {
        return false;
    }
    let seg = &mut p[tcp_at..];
    let doff = usize::from(seg[12] >> 4) * 4;
    if seg[13] & TCP_SYN == 0 || doff <= TCP_HDR || doff > seg.len() {
        return false;
    }
    let Some(at) = mss_option_at(seg, doff) else {
        return false;
    };
    let max = tunnel_mss(fabric_v6, inner_v6);
    if u16::from_be_bytes([seg[at], seg[at + 1]]) <= max {
        return false;
    }
    // The 16-bit checksum words the value bytes lie in: one when it starts
    // on a word, two when it straddles them (a byte past the segment is
    // the checksum's zero pad).
    let w0 = at & !1;
    let words = if at & 1 == 0 { 1 } else { 2 };
    let word = |seg: &[u8], i: usize| -> u16 {
        let o = w0 + 2 * i;
        let byte = |j: usize| if j < seg.len() { seg[j] } else { 0 };
        u16::from_be_bytes([byte(o), byte(o + 1)])
    };
    let old = [word(seg, 0), word(seg, 1)];
    seg[at..at + 2].copy_from_slice(&max.to_be_bytes());
    let new = [word(seg, 0), word(seg, 1)];
    let csum = u16::from_be_bytes([seg[16], seg[17]]);
    let csum = nat_csum_adjust(csum, &old[..words], &new[..words]);
    seg[16..18].copy_from_slice(&csum.to_be_bytes());
    true
}

/// Offset in TCP header `seg` (data offset `doff`) of the MSS option's
/// value; `None` when its option area holds none or is malformed before
/// one is reached. Kind 0 ends the list, kind 1 is one byte, every other
/// kind carries its own length of at least two.
fn mss_option_at(seg: &[u8], doff: usize) -> Option<usize> {
    let mut off = TCP_HDR;
    while off < doff {
        match seg[off] {
            0 => return None,
            1 => {
                off += 1;
                continue;
            }
            _ => {}
        }
        if off + 1 >= doff {
            return None;
        }
        let len = usize::from(seg[off + 1]);
        if len < 2 || off + len > doff {
            return None;
        }
        if seg[off] == OPT_MSS && len == OPT_MSS_LEN {
            return Some(off + 2);
        }
        off += len;
    }
    None
}

/// Note the first param that did not parse.
fn bad(s: &mut RtState, id: u8) {
    if s.bad_param == 0 {
        s.bad_param = id;
    }
}

mod params_def {
    use super::*;
    fluxor_rt::define_params! {
        RtState;
        1, key, str, 0 => |s, d, len| {
            let Some(t) = text(d, len) else { return };
            if parse_hex(t, &mut s.key) { s.key_set = true; } else { bad(s, 1); }
        };
        2, host_id, str, 0 => |s, d, len| {
            let Some(t) = text(d, len) else { return };
            if !parse_hex(t, &mut s.host_id) { bad(s, 2); }
        };
        3, service_id, str, 0 => |s, d, len| {
            let Some(t) = text(d, len) else { return };
            if !parse_hex(t, &mut s.service_id) { bad(s, 3); }
        };
        4, route_gen, u32, 1 => |s, d, len| { s.route_gen = p_u32(d, len, 0, 1); };
        5, anchors, str, 0 => |s, d, len| {
            let Some(t) = text(d, len) else { return };
            match parse_anchors(t, &mut s.anchor_ids, &mut s.anchor_ips, &mut s.anchor_v6) {
                Some(n) => s.anchors = n,
                None => bad(s, 5),
            }
        };
        6, serve, str, 0 => |s, d, len| {
            let Some(t) = text(d, len) else { return };
            match parse_serve(t, &mut s.serve) {
                Some(n) => s.serves = n,
                None => bad(s, 6),
            }
        };
        8, key_label, str, 0 => |s, d, len| {
            let Some(t) = text(d, len) else { return };
            if t.len() > kv::MAX_LABEL { bad(s, 8); return; }
            s.key_label[..t.len()].copy_from_slice(t);
            s.key_label_len = t.len() as u8;
        };
        7, mac, str, 0 => |s, d, len| {
            let Some(t) = text(d, len) else { return };
            if !parse_hex(t, &mut s.mac) { bad(s, 7); }
        };
    }
}

unsafe fn write_frame(
    sys: &SyscallTable,
    ch: i32,
    kind: u8,
    parts: &[&[u8]],
    scratch: &mut [u8],
) -> bool {
    let len: usize = parts.iter().map(|p| p.len()).sum();
    if ch < 0 || HDR + len > scratch.len() {
        return false;
    }
    scratch[0] = kind;
    scratch[1..3].copy_from_slice(&(len as u16).to_le_bytes());
    let mut at = HDR;
    for p in parts {
        scratch[at..at + p.len()].copy_from_slice(p);
        at += p.len();
    }
    (sys.channel_write)(ch, scratch.as_ptr(), at) == at as i32
}

/// Bind the tunnel's port on `ip`'s datagram surface, once.
unsafe fn bind(s: &mut RtState) {
    let now = dev_millis(&*s.syscalls) as u32;
    if s.bind_sent && !s.bound && now.wrapping_sub(s.bind_ms) >= BIND_RETRY_MS {
        // Unanswered: `ip` was not up to take it, or the answer was lost.
        s.bind_sent = false;
    }
    if s.bind_sent || s.dg_out < 0 {
        return;
    }
    let sys = &*s.syscalls;
    let mut f = [0u8; 16];
    let tag = dev_requester_tag(sys);
    if write_frame(
        sys,
        s.dg_out,
        CMD_DG_BIND,
        &[&dg::bind(RT_PORT, 0, tag)],
        &mut f,
    ) {
        s.bind_sent = true;
        s.bind_ms = now;
    }
}

/// Ingress: forward records → sealed datagrams.
unsafe fn ingress(s: &mut RtState) {
    let sys = &*s.syscalls;
    for _ in 0..PER_STEP {
        if s.fwd_in < 0 || (sys.channel_peek)(s.fwd_in, s.rx.as_mut_ptr(), HDR) < HDR as i32 {
            return;
        }
        let kind = s.rx[0];
        let total = HDR + u16::from_le_bytes([s.rx[1], s.rx[2]]) as usize;
        if total > s.rx.len() {
            // Not ours to hold: skip it whole.
            let mut skip = total;
            while skip > 0 {
                let n = (sys.channel_read)(s.fwd_in, s.rx.as_mut_ptr(), skip.min(s.rx.len()));
                if n <= 0 {
                    break;
                }
                skip -= n as usize;
            }
            s.stats.capacity = s.stats.capacity.wrapping_add(1);
            continue;
        }
        if (sys.channel_peek)(s.fwd_in, s.rx.as_mut_ptr(), total) < total as i32 {
            return;
        }
        if !s.bound {
            // Wait for the bind: the record holds the stream until then.
            return;
        }
        let ok = (|| {
            // [pkt_id 4][disposition 1][args 6][frame]
            if kind != MSG_PKT_FORWARD || total < HDR + 11 + ETH_HDR + 20 {
                return Err(&mut s.stats.malformed as *mut u32);
            }
            let p = &s.rx[HDR..total];
            if p[4] & 0x7F != DISP_TUNNEL {
                return Err(&mut s.stats.not_tunnel as *mut u32);
            }
            let anchor = u16::from_le_bytes([p[5], p[6]]);
            let epoch = u32::from_le_bytes([p[7], p[8], p[9], p[10]]);
            let frame = &p[11..];
            let et = u16::from_be_bytes([frame[12], frame[13]]);
            let Some(inner) = ip_packet(&frame[ETH_HDR..]) else {
                return Err(&mut s.stats.malformed as *mut u32);
            };
            if (et == 0x0800) != (inner[0] >> 4 == 4) || !matches!(et, 0x0800 | 0x86DD) {
                return Err(&mut s.stats.malformed as *mut u32);
            }
            let inner_at = HDR + 11 + ETH_HDR;
            let inner_len = inner.len();
            let Some(k) = s.anchor_ids[..s.anchors as usize]
                .iter()
                .position(|&a| a == anchor)
            else {
                return Err(&mut s.stats.no_anchor as *mut u32);
            };
            let packet = &mut s.rx[inner_at..inner_at + inner_len];
            if clamp_syn_mss(packet, s.anchor_v6[k]) {
                s.stats.mss_clamped = s.stats.mss_clamped.wrapping_add(1);
            }
            let inner = &s.rx[inner_at..inner_at + inner_len];
            let ctx = RtContext {
                service_id: s.service_id,
                route_generation: u64::from(s.route_gen),
                flow_epoch: epoch,
                anchor_id: anchor,
                ingress_host: s.host_id,
                ingress_if: 0,
                rx_queue: 0,
            };
            let seq = s.seq + 1;
            let mut sealed = [0u8; FRAME_MAX + RT_OVERHEAD];
            let sealed_n = if s.cell_key >= 0 {
                let h = s.cell_key;
                rt_seal_mac(
                    &mut |d| vault_hmac(sys, h, d),
                    &ctx,
                    seq,
                    inner,
                    &mut sealed,
                )
            } else {
                rt_seal(&s.key, &ctx, seq, inner, &mut sealed)
            };
            let n = match sealed_n {
                Ok(n) => n,
                Err(_) => return Err(&mut s.stats.capacity as *mut u32),
            };
            s.seq = seq;
            s.stats.sealed = s.stats.sealed.wrapping_add(1);
            let port = RT_PORT.to_le_bytes();
            let a = s.anchor_ips[k];
            let sent = if s.anchor_v6[k] {
                write_frame(
                    sys,
                    s.dg_out,
                    CMD_DG_SEND_TO,
                    &[&[s.ep_id, 6], &a, &port, &sealed[..n]],
                    &mut s.tx,
                )
            } else {
                write_frame(
                    sys,
                    s.dg_out,
                    CMD_DG_SEND_TO,
                    &[&[s.ep_id, 4], &a[12..], &port, &sealed[..n]],
                    &mut s.tx,
                )
            };
            if sent {
                s.stats.sent = s.stats.sent.wrapping_add(1);
            } else {
                s.stats.capacity = s.stats.capacity.wrapping_add(1);
            }
            Ok(())
        })();
        if let Err(c) = ok {
            *c = (*c).wrapping_add(1);
        }
        (sys.channel_discard)(s.fwd_in, total);
    }
    // The step's budget is spent with records possibly still queued.
    dev_wake_self(sys);
}

/// Anchor: datagrams → opened → injected frames. Also takes the bind's
/// answer.
unsafe fn anchor(s: &mut RtState) {
    let sys = &*s.syscalls;
    let now_s = (dev_millis(sys) / 1_000) as u32;
    for _ in 0..PER_STEP {
        if s.dg_in < 0 || (sys.channel_peek)(s.dg_in, s.rx.as_mut_ptr(), HDR) < HDR as i32 {
            return;
        }
        let kind = s.rx[0];
        let total = HDR + u16::from_le_bytes([s.rx[1], s.rx[2]]) as usize;
        if total > s.rx.len() {
            let mut skip = total;
            while skip > 0 {
                let n = (sys.channel_read)(s.dg_in, s.rx.as_mut_ptr(), skip.min(s.rx.len()));
                if n <= 0 {
                    break;
                }
                skip -= n as usize;
            }
            s.stats.capacity = s.stats.capacity.wrapping_add(1);
            continue;
        }
        if (sys.channel_peek)(s.dg_in, s.rx.as_mut_ptr(), total) < total as i32 {
            return;
        }
        match kind {
            MSG_DG_BOUND => {
                // Ours: this module's tag, on the tunnel's port.
                if let Some((ep_id, RT_PORT, tag)) = dg::dg_bound_parts(&s.rx[HDR..total]) {
                    if tag == dev_requester_tag(&*s.syscalls) {
                        s.ep_id = ep_id;
                        s.bound = true;
                    }
                }
            }
            // [ep_id][af=4][src 4][src_port 2][data], or af=6 with 16
            MSG_DG_RX_FROM
                if s.bound
                    && s.rx[3] == s.ep_id
                    && ((s.rx[4] == 4 && total >= HDR + 8)
                        || (s.rx[4] == 6 && total >= HDR + 20)) =>
            {
                let data_off = HDR + if s.rx[4] == 6 { 20 } else { 8 };
                let mut frame = [0u8; ETH_HDR + FRAME_MAX];
                let ok = {
                    let data = &s.rx[data_off..total];
                    let opened = if s.cell_key >= 0 {
                        let h = s.cell_key;
                        rt_open_mac(&mut |d| vault_hmac(sys, h, d), data, &mut s.windows, now_s)
                    } else {
                        rt_open(&s.key, data, &mut s.windows, now_s)
                    };
                    match opened {
                        Ok(o) => {
                            if o.ctx.service_id != s.service_id
                                || !s.serve[..s.serves as usize].contains(&o.ctx.anchor_id)
                            {
                                Err(&mut s.stats.not_served as *mut u32)
                            } else if o.inner.len() + ETH_HDR > frame.len()
                                || ip_packet(o.inner).map(<[u8]>::len) != Some(o.inner.len())
                            {
                                Err(&mut s.stats.malformed as *mut u32)
                            } else {
                                frame[0..6].copy_from_slice(&s.mac);
                                frame[6..12].copy_from_slice(&[0x02, 0x52, 0x54, 0, 0, 0x01]);
                                // The inner packet's own family.
                                let et: u16 = if o.inner[0] >> 4 == 6 { 0x86DD } else { 0x0800 };
                                frame[12..14].copy_from_slice(&et.to_be_bytes());
                                frame[ETH_HDR..ETH_HDR + o.inner.len()].copy_from_slice(o.inner);
                                s.stats.opened = s.stats.opened.wrapping_add(1);
                                Ok(ETH_HDR + o.inner.len())
                            }
                        }
                        Err(RtWhy::Tag) => Err(&mut s.stats.tag as *mut u32),
                        Err(RtWhy::Replay) => Err(&mut s.stats.replay as *mut u32),
                        Err(RtWhy::Capacity) => Err(&mut s.stats.capacity as *mut u32),
                        Err(RtWhy::Malformed) => Err(&mut s.stats.malformed as *mut u32),
                    }
                };
                match ok {
                    Ok(n) => {
                        // `[len:u16 LE][frame]`, whole, as a frame driver writes.
                        let mut out = [0u8; 2 + ETH_HDR + FRAME_MAX];
                        out[..2].copy_from_slice(&(n as u16).to_le_bytes());
                        out[2..2 + n].copy_from_slice(&frame[..n]);
                        if s.frames_out >= 0
                            && (sys.channel_write)(s.frames_out, out.as_ptr(), 2 + n)
                                == (2 + n) as i32
                        {
                            s.stats.injected = s.stats.injected.wrapping_add(1);
                        } else {
                            s.stats.capacity = s.stats.capacity.wrapping_add(1);
                        }
                    }
                    Err(c) => *c = (*c).wrapping_add(1),
                }
            }
            MSG_DG_RX_FROM => s.stats.unbound = s.stats.unbound.wrapping_add(1),
            // `[ep_id][answer][tag]`: a sealed datagram `ip` would not send,
            // on our endpoint, or our own bind refused (on our tag), which
            // is sent again on the next step.
            MSG_DG_ERROR => match dg::error_parts(&s.rx[HDR..total]) {
                Some((ep, _, dg::REQUESTER_TAG_NONE)) if s.bound && ep == s.ep_id => {
                    s.stats.send_refused = s.stats.send_refused.wrapping_add(1);
                }
                Some((dg::NO_ENDPOINT, _, tag))
                    if !s.bound && tag == dev_requester_tag(&*s.syscalls) =>
                {
                    s.bind_sent = false;
                }
                _ => {}
            },
            _ => {}
        }
        (sys.channel_discard)(s.dg_in, total);
    }
    // The step's budget is spent with datagrams possibly still queued.
    dev_wake_self(sys);
}

/// A line when the counts moved, at most once per `LOG_PERIOD_MS`; the
/// wait (µs) until one falls due, when the counts moved too soon.
unsafe fn heartbeat(s: &mut RtState) -> Option<u32> {
    let st = s.stats;
    let now = [
        st.sent,
        st.injected,
        st.tag.wrapping_add(st.replay),
        st.malformed,
        st.send_refused,
        st.mss_clamped,
    ];
    if now == s.logged {
        return None;
    }
    let clock = dev_millis(&*s.syscalls) as u32;
    let since = clock.wrapping_sub(s.beat_ms);
    if since < LOG_PERIOD_MS {
        return Some((LOG_PERIOD_MS - since).saturating_mul(1000));
    }
    s.beat_ms = clock;
    s.logged = now;
    let mut line = [0u8; 192];
    let mut at = 0;
    let mut num = [0u8; 10];
    for (label, v) in [
        (&b"[rescue_tunnel] sent="[..], st.sent),
        (&b" injected="[..], st.injected),
        (&b" tag="[..], st.tag),
        (&b" replay="[..], st.replay),
        (&b" not_served="[..], st.not_served),
        (&b" malformed="[..], st.malformed),
        (&b" send_refused="[..], st.send_refused),
        (&b" mss_clamped="[..], st.mss_clamped),
    ] {
        line[at..at + label.len()].copy_from_slice(label);
        at += label.len();
        let k = fmt_u32_raw(num.as_mut_ptr(), v);
        line[at..at + k].copy_from_slice(&num[..k]);
        at += k;
    }
    dev_log(&*s.syscalls, 3, line.as_ptr(), at);
    None
}

fluxor_rt::module_facts! {
    state: RtState,
    arena: 0,
    records: [in 1 DG_IN_ACCEPTS_RECORD = DG_RECORD, out 0 DG_OUT_MAX_RECORD = DG_RECORD],
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes, `syscalls` the kernel's syscall table, `params`
/// the config TLV blob.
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
    if syscalls.is_null() || state.is_null() {
        return abi::answer::INVALID;
    }
    if state_size < core::mem::size_of::<RtState>() {
        return abi::answer::NO_MEMORY;
    }
    core::ptr::write_bytes(state, 0, core::mem::size_of::<RtState>());
    let s = &mut *(state as *mut RtState);
    s.syscalls = syscalls as *const SyscallTable;
    let sys = &*s.syscalls;
    s.fwd_in = in_chan;
    s.dg_out = out_chan;
    s.dg_in = dev_channel_port(sys, 0, 1);
    s.frames_out = dev_channel_port(sys, 1, 1);
    s.route_gen = 1;
    s.windows = RtWindows::new();
    if !params.is_null() && params_len > 0 {
        params_def::parse_tlv(s, params, params_len);
    }
    s.cell_key = -1;
    if s.bad_param == 0 && s.key_label_len != 0 {
        // Opened from the first step (`cell_key_step`).
        s.cell_key_pending = true;
        s.key_set = true;
    }
    if s.bad_param != 0 || !s.key_set {
        // Which param: key 1, host_id 2, service_id 3, anchors 5, serve 6,
        // mac 7, key_label 8 (0: key missing).
        let mut m =
            *b"[rescue_tunnel] refusing to construct: key (64 hex) required; param 0 did not parse";
        let at = m.len() - 15;
        m[at] = b'0' + s.bad_param % 10;
        dev_log(sys, 1, m.as_ptr(), m.len());
        return abi::answer::INVALID;
    }
    if s.anchors != 0 && s.host_id == [0; 8] {
        // The anchor keeps one window per ingress host: two ingress hosts
        // under one identity would refuse each other's packets as replays.
        let m = b"[rescue_tunnel] refusing to construct: an ingress (anchors) needs its host_id";
        dev_log(sys, 1, m.as_ptr(), m.len());
        return abi::answer::INVALID;
    }
    // Above anything an earlier run of this host can have sent (see the
    // module docs): wall-clock milliseconds, 2^20 sequence numbers each,
    // the low bits from the pool so the start is not the clock alone.
    let mut low = [0u8; 4];
    let low = if dev_csprng_fill(sys, low.as_mut_ptr(), 4) == 0 {
        u32::from_le_bytes(low) & 0x000F_FFFF
    } else {
        0
    };
    s.seq = (dev_unix_millis(sys) << 20) | u64::from(low);
    if s.seq >> 20 == 0 && s.anchors != 0 {
        let m = b"[rescue_tunnel] no real-time clock: after a restart the anchor refuses this host's packets until its window has been idle RT_WINDOW_IDLE_S";
        dev_log(sys, 2, m.as_ptr(), m.len());
    }
    0
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the instance block this module's
/// `module_new` initialised.
#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
#[link_section = ".text.module_step"]
pub unsafe extern "C" fn module_step(state: *mut c_void) -> StepReturn {
    let s = &mut *(state as *mut RtState);
    match cell_key_step(s) {
        Ok(true) => {}
        Ok(false) => return StepReturn::Continue,
        Err(rc) => return StepReturn::error(rc),
    }
    bind(s);
    let sent = s.bind_sent;
    anchor(s);
    ingress(s);
    let sys = &*s.syscalls;
    if sent && !s.bind_sent && !s.bound {
        // Our bind was refused: it goes out again on the next step.
        dev_wake_self(sys);
    }
    // The earliest of an unanswered bind's retry and a heartbeat due.
    let mut wait = heartbeat(s).unwrap_or(u32::MAX);
    if s.bind_sent && !s.bound {
        let since = (dev_millis(sys) as u32).wrapping_sub(s.bind_ms);
        wait = wait.min(BIND_RETRY_MS.saturating_sub(since).saturating_mul(1000));
    }
    if wait != u32::MAX {
        dev_wake_in(sys, wait.max(1));
    }
    StepReturn::Continue
}
