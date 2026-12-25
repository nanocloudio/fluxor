//! conn_sink — fixture consumer for the ip connection-table ladders.
//!
//! Binds `port`, accepts every connection offered, holds each open and
//! echoes its bytes back. One bit of state per connection, so the table
//! whose ceiling a ladder climbs is the transport's. Logs
//! `[sink] conns=N peak=P accepted=A bytes=B refused=R bound=0|1` every
//! `LOG_MS` milliseconds; the listen state rides the heartbeat because the
//! one-off `[sink] bound` line is logged before a network debug stack has
//! an address to carry it.
//!
//! An echo the channel refuses is held and written first next step, and
//! nothing more is read until it is: back pressure reaches the transport
//! instead of the bytes being lost. With `ack` set, the sink asks for the
//! continuity cursors (`net_proto::flag::CURSORS`) on its bind or dial, and
//! on a connection granted them each echo is followed by
//! `CMD_CURSOR_DELIVERED` (`[conn_id][consumer_cursor][in_bytes]`), which
//! tells the record layer how many of the stream's clear bytes are consumed
//! — the worker acknowledgement a crash-continuous pair mirrors. The sink's
//! cursor is the bytes it has consumed (0 unless `cursor` is set); a stream
//! resumed here by a takeover (`MSG_CURSOR_RESUMED`) continues from the byte
//! it names. With `cursor` both are logged (`[sink] acked cursor=N in=I`,
//! `[sink] resumed cursor=C in=I out=O`).
//! With `echo_after`, exactly that many bytes are consumed at a time (an
//! acknowledgement may stand inside a record), the rest held for the next.

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

use abi::contracts::net::net_proto as np;
use abi::contracts::net::stream_cursor as cur;

const NET_MSG_ACCEPTED: u8 = np::MSG_ACCEPTED;
const NET_MSG_DATA: u8 = np::MSG_DATA;
const NET_MSG_CLOSED: u8 = np::MSG_CLOSED;
const NET_MSG_BOUND: u8 = np::MSG_BOUND;
const NET_MSG_CONNECTED: u8 = np::MSG_CONNECTED;
const NET_MSG_ERROR: u8 = np::MSG_ERROR;
const NET_CMD_BIND: u8 = np::CMD_BIND;
const NET_CMD_SEND: u8 = np::CMD_SEND;
const NET_CMD_CLOSE: u8 = np::CMD_CLOSE;
const NET_CMD_CONNECT_TO: u8 = np::CMD_CONNECT_TO;
/// What `echo_after` holds before echoing: one whole `CMD_SEND`, whose
/// frame the transport's command input accepts on every target.
#[cfg(target_arch = "aarch64")]
const HOLD_MAX: usize = 4096;
#[cfg(not(target_arch = "aarch64"))]
const HOLD_MAX: usize = 1598;

/// Milliseconds between counter lines.
const LOG_MS: u32 = 5000;
/// Milliseconds between bind (or dial) requests until one is answered.
const BIND_RETRY_MS: u32 = 256;
/// One bit per possible `conn_id`.
const OPEN_WORDS: usize = 65536 / 32;
/// One inbound frame, header included: whatever a transport's `net_out`
/// may carry (`NET_IN_ACCEPTS_RECORD`).
const BUF: usize = abi::contracts::net::datagram::TRANSPORT_RECORD_MAX;
/// Frames read per step.
const FRAMES_PER_STEP: usize = 64;
/// The longest `CMD_SEND` this writes: an `echo_after` hold, whole
/// (`NET_OUT_MAX_RECORD`).
const SEND_MAX: usize = NET_FRAME_HDR + np::DATA_HEAD + HOLD_MAX;
const _: () = assert!(SEND_MAX >= BUF);

#[repr(C)]
pub struct SinkState {
    syscalls: *const SyscallTable,
    net_in: i32,
    net_out: i32,
    port: u16,
    echo: u8,
    ack: u8,
    bound: u8,
    /// The sidebands the transport granted the listener or the dial.
    granted: u8,
    /// An echo the channel refused, written before anything else is read.
    held_len: u16,
    /// A `CMD_DELIVERED` owed for this connection.
    ack_owed: u8,
    ack_conn: u16,
    /// `cursor`: acknowledgements carry the consumer cursor — the bytes
    /// consumed so far (`consumed`), as of the owed one (`ack_cursor`).
    cursor: u8,
    consumed: u64,
    ack_cursor: u64,
    /// When the last bind (or dial) request and counter line went out, ms
    /// on the clock; `started` once the first step has run.
    bind_ms: u32,
    log_ms: u32,
    started: u8,
    pub open: u32,
    pub peak: u32,
    pub accepted: u32,
    pub bytes: u32,
    pub send_refused: u32,
    /// `linger_ms` / `farewell`: a connection whose peer half-closed is kept
    /// open this long, then sent `farewell` bytes, then closed — one at a
    /// time.
    linger_ms: u16,
    farewell: u16,
    lingering: u8,
    linger_id: u16,
    linger_until: u64,
    farewell_sent: u16,
    pub farewells: u32,
    /// `close_after`: our own close once this many bytes were echoed.
    close_after: u16,
    /// `abort_after`: an abortive close (`CMD_CLOSE` with `CLOSE_ABORT`: a
    /// reset) once this many bytes were echoed; owed on `abort_id` until it
    /// is written.
    abort_after: u16,
    abort_owed: u8,
    abort_id: u16,
    echoed: u32,
    /// `echo_after`: received bytes held (unconsumed) until this many.
    echo_after: u16,
    hold_len: u16,
    hold_conn: u16,
    hold: [u8; HOLD_MAX],
    /// `dial`: connect out to `dial_ip:dial_port` instead of listening.
    dial_ip: u32,
    dial_port: u16,
    dialled: u8,
    /// The last dial made: whose answer is ours.
    asked: np::Dial,
    open_bits: [u32; OPEN_WORDS],
    buf: [u8; BUF],
    held: [u8; SEND_MAX],
}

mod params_def {
    use super::*;
    fluxor_rt::define_params! {
        SinkState;
        1, port, u16, 9000 => |s, d, len| { s.port = p_u16(d, len, 0, 9000); };
        2, echo, u8, 1 => |s, d, len| { s.echo = p_u8(d, len, 0, 1); };
        3, ack, u8, 0 => |s, d, len| { s.ack = p_u8(d, len, 0, 0); };
        // A peer that half-closes (MSG_CLOSED) is kept open `linger_ms`, then
        // sent `farewell` bytes — byte i is `(i * 31 + 7) mod 256` — and
        // closed: a service still writing after its client is done. 0: the
        // close is answered at once.
        4, linger_ms, u16, 0 => |s, d, len| { s.linger_ms = p_u16(d, len, 0, 0); };
        5, farewell, u16, 0 => |s, d, len| { s.farewell = p_u16(d, len, 0, 0); };
        // Our own close: once this many bytes were echoed on a connection
        // the service sends `farewell` and closes its side while the client
        // keeps its open. 0: never.
        6, close_after, u16, 0 => |s, d, len| { s.close_after = p_u16(d, len, 0, 0); };
        // Bytes received are held, unconsumed (no `CMD_DELIVERED`), until
        // this many have come; then they are echoed and acknowledged. One
        // hold serves every connection, so this is for one connection at a
        // time. 0: each is echoed as it comes.
        7, echo_after, u16, 0 => |s, d, len| { s.echo_after = p_u16(d, len, 0, 0).min(HOLD_MAX as u16); };
        // Dial out (`a.b.c.d:port`) instead of listening: the sink is the
        // client of the session and echoes what the server sends.
        8, dial, str, 0 => |s, d, len| { parse_dial(s, core::slice::from_raw_parts(d, len)); };
        // With `ack`: every CMD_DELIVERED carries the consumer cursor (the
        // bytes consumed so far), and a resumed stream continues from the
        // cursor its MSG_RESUMED names.
        9, cursor, u8, 0 => |s, d, len| { s.cursor = p_u8(d, len, 0, 0); };
        // An abortive close (the connection reset, `CLOSE_ABORT`) once this
        // many bytes were echoed on a connection. 0: never.
        10, abort_after, u16, 0 => |s, d, len| { s.abort_after = p_u16(d, len, 0, 0); };
    }
}

fn parse_dial(s: &mut SinkState, t: &[u8]) {
    let t = t.split(|&b| b == 0).next().unwrap_or(&[]);
    let Some(colon) = t.iter().rposition(|&b| b == b':') else {
        return;
    };
    let mut ip = 0u32;
    let mut parts = 0;
    for part in t[..colon].split(|&b| b == b'.') {
        let mut v = 0u32;
        for &b in part {
            if !b.is_ascii_digit() {
                return;
            }
            v = v * 10 + u32::from(b - b'0');
        }
        if part.is_empty() || v > 255 {
            return;
        }
        ip = (ip << 8) | v;
        parts += 1;
    }
    let mut port = 0u32;
    for &b in &t[colon + 1..] {
        if !b.is_ascii_digit() {
            return;
        }
        port = port * 10 + u32::from(b - b'0');
    }
    if parts == 4 && port > 0 && port < 65536 {
        s.dial_ip = ip;
        s.dial_port = port as u16;
    }
}

/// The sidebands the sink asks for: the continuity cursors when it
/// acknowledges what it consumes.
fn wanted_flags(s: &SinkState) -> u8 {
    if s.ack != 0 {
        np::flag::CURSORS
    } else {
        0
    }
}

/// `CMD_CONNECT_TO` to `dial_ip:dial_port`, under this module's next dial.
unsafe fn send_dial(s: &mut SinkState) {
    let sys = &*s.syscalls;
    let dial = s.asked.next();
    let mut p = [0u8; np::CONNECT_TO_HEAD + 4 + np::DIAL_LEN];
    let n = np::write_connect_to(
        &mut p,
        &np::ConnectTo {
            sock_type: np::SOCK_TYPE_STREAM,
            flags: wanted_flags(s),
            port: s.dial_port,
            target: np::Target::V4(s.dial_ip.to_be_bytes()),
            dial,
        },
    );
    let mut scratch = [0u8; 3 + np::CONNECT_TO_HEAD + 4 + np::DIAL_LEN];
    if net_write_frame(
        sys,
        s.net_out,
        NET_CMD_CONNECT_TO,
        p.as_ptr(),
        n,
        scratch.as_mut_ptr(),
        scratch.len(),
    ) != 0
    {
        s.dialled = 1;
        s.asked = dial;
    }
}

/// `CMD_CLOSE` on `id`, resetting it when `reset`.
unsafe fn send_close(s: &SinkState, id: u16, reset: bool) -> bool {
    let payload = np::close(id, reset);
    let mut scratch = [0u8; NET_FRAME_HDR + np::CLOSE_LEN];
    net_write_frame(
        &*s.syscalls,
        s.net_out,
        NET_CMD_CLOSE,
        payload.as_ptr(),
        payload.len(),
        scratch.as_mut_ptr(),
        scratch.len(),
    ) != 0
}

/// Write `bytes` for `id` as one CMD_SEND, holding it whole if refused.
unsafe fn send_data(s: &mut SinkState, id: u16, bytes: &[u8]) {
    let sys = &*s.syscalls;
    let total = 5 + bytes.len();
    let mut f = [0u8; SEND_MAX];
    f[0] = NET_CMD_SEND;
    f[1..3].copy_from_slice(&((2 + bytes.len()) as u16).to_le_bytes());
    f[3..5].copy_from_slice(&id.to_le_bytes());
    f[5..total].copy_from_slice(bytes);
    if (sys.channel_write)(s.net_out, f.as_ptr(), total) != total as i32 {
        s.send_refused = s.send_refused.wrapping_add(1);
        s.held[..total].copy_from_slice(&f[..total]);
        s.held_len = total as u16;
    }
}

/// After an echo: our own close once `close_after` bytes have gone.
unsafe fn after_echo(s: &mut SinkState, id: u16, n: usize) {
    s.echoed = s.echoed.wrapping_add(n as u32);
    if s.abort_after != 0 && s.echoed >= u32::from(s.abort_after) {
        s.abort_after = 0;
        s.abort_owed = 1;
        s.abort_id = id;
        abort(s);
    }
    if s.close_after != 0 && s.lingering == 0 && s.echoed >= u32::from(s.close_after) {
        s.close_after = 0;
        s.lingering = 1;
        s.linger_id = id;
        s.linger_until = 0;
        s.farewell_sent = 0;
        let m = b"[sink] closing our side";
        dev_log(&*s.syscalls, 3, m.as_ptr(), m.len());
    }
}

/// The owed abortive close, if the channel takes it.
unsafe fn abort(s: &mut SinkState) {
    if s.abort_owed == 0 {
        return;
    }
    let sys = &*s.syscalls;
    if !send_close(s, s.abort_id, true) {
        return;
    }
    s.abort_owed = 0;
    let open = is_open(s, s.abort_id);
    if open {
        s.open = s.open.saturating_sub(1);
        set_open(s, s.abort_id, false);
    }
    let m = b"[sink] aborted the connection";
    dev_log(sys, 3, m.as_ptr(), m.len());
}

fn is_open(s: &SinkState, id: u16) -> bool {
    s.open_bits[id as usize / 32] & (1 << (id % 32)) != 0
}

fn set_open(s: &mut SinkState, id: u16, open: bool) {
    let w = id as usize / 32;
    let m = 1u32 << (id % 32);
    if open {
        s.open_bits[w] |= m;
    } else {
        s.open_bits[w] &= !m;
    }
}

unsafe fn send_bind(s: &mut SinkState) {
    let sys = &*s.syscalls;
    let payload = np::bind(&np::Bind {
        port: s.port,
        flags: wanted_flags(s),
        requester_tag: dev_requester_tag(sys),
    });
    let mut scratch = [0u8; NET_FRAME_HDR + np::BIND_LEN];
    net_write_frame(
        sys,
        s.net_out,
        NET_CMD_BIND,
        payload.as_ptr(),
        payload.len(),
        scratch.as_mut_ptr(),
        scratch.len(),
    );
}

unsafe fn log_counters(s: &mut SinkState) {
    let sys = &*s.syscalls;
    let mut line = [0u8; 96];
    let mut p = 0usize;
    let mut put = |b: &[u8]| {
        let n = b.len().min(96 - p);
        line[p..p + n].copy_from_slice(&b[..n]);
        p += n;
    };
    put(b"[sink] conns=");
    let mut tmp = [0u8; 12];
    put(fmt_u32(s.open, &mut tmp));
    put(b" peak=");
    put(fmt_u32(s.peak, &mut tmp));
    put(b" accepted=");
    put(fmt_u32(s.accepted, &mut tmp));
    put(b" bytes=");
    put(fmt_u32(s.bytes, &mut tmp));
    put(b" refused=");
    put(fmt_u32(s.send_refused, &mut tmp));
    put(b" bound=");
    put(fmt_u32(u32::from(s.bound), &mut tmp));
    dev_log(sys, 3, line.as_ptr(), p);
}

/// `[sink] <head><a>` and, given one, ` out=<b>`.
unsafe fn log_value(sys: &SyscallTable, head: &[u8], a: u64, more: &[(&[u8], u64)]) {
    let mut line = [0u8; 96];
    let mut at = head.len().min(40);
    line[..at].copy_from_slice(&head[..at]);
    let mut tmp = [0u8; 12];
    let d = fmt_u32(a.min(u64::from(u32::MAX)) as u32, &mut tmp);
    line[at..at + d.len()].copy_from_slice(d);
    at += d.len();
    for &(label, v) in more {
        let l = label.len().min(8);
        line[at..at + l].copy_from_slice(&label[..l]);
        at += l;
        let d = fmt_u32(v.min(u64::from(u32::MAX)) as u32, &mut tmp);
        line[at..at + d.len()].copy_from_slice(d);
        at += d.len();
    }
    dev_log(sys, 3, line.as_ptr(), at);
}

fn fmt_u32(mut v: u32, out: &mut [u8; 12]) -> &[u8] {
    let mut i = 12;
    if v == 0 {
        i -= 1;
        out[i] = b'0';
    }
    while v > 0 {
        i -= 1;
        out[i] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    &out[i..]
}

/// Write what a refused write left owed: the held echo, then its
/// acknowledgement. False while either is still owed.
unsafe fn flush_owed(s: &mut SinkState) -> bool {
    let sys = &*s.syscalls;
    if s.held_len > 0 {
        let n = usize::from(s.held_len);
        if (sys.channel_write)(s.net_out, s.held.as_ptr(), n) != n as i32 {
            return false;
        }
        s.held_len = 0;
    }
    if s.ack_owed != 0 {
        let cursor = if s.cursor != 0 { s.ack_cursor } else { 0 };
        let mut f = [0u8; 3 + cur::DELIVERED_LEN];
        f[0] = cur::CMD_CURSOR_DELIVERED;
        f[1..3].copy_from_slice(&(cur::DELIVERED_LEN as u16).to_le_bytes());
        f[3..].copy_from_slice(&cur::delivered(s.ack_conn, cursor, s.ack_cursor));
        if (sys.channel_write)(s.net_out, f.as_ptr(), f.len()) != f.len() as i32 {
            return false;
        }
        s.ack_owed = 0;
        if s.cursor != 0 {
            log_value(
                sys,
                b"[sink] acked cursor=",
                cursor,
                &[(b" in=", s.ack_cursor)],
            );
        }
    }
    true
}

/// A lingering connection's farewell, then its close, once its time is up.
unsafe fn linger(s: &mut SinkState) {
    if s.lingering == 0 {
        return;
    }
    let sys = &*s.syscalls;
    if dev_millis(sys) < s.linger_until || !flush_owed(s) {
        return;
    }
    let id = s.linger_id;
    while s.farewell_sent < s.farewell {
        let n = usize::from(s.farewell - s.farewell_sent).min(1024);
        let mut f = [0u8; 3 + np::DATA_HEAD + 1024];
        f[0] = NET_CMD_SEND;
        f[1..3].copy_from_slice(&((2 + n) as u16).to_le_bytes());
        f[3..5].copy_from_slice(&id.to_le_bytes());
        let mut k = 0;
        while k < n {
            let i = u32::from(s.farewell_sent) + k as u32;
            f[5 + k] = (i.wrapping_mul(31).wrapping_add(7)) as u8;
            k += 1;
        }
        if (sys.channel_write)(s.net_out, f.as_ptr(), 5 + n) != (5 + n) as i32 {
            return;
        }
        s.farewell_sent += n as u16;
    }
    if !send_close(s, id, false) {
        return;
    }
    s.lingering = 0;
    s.farewells = s.farewells.wrapping_add(1);
    if is_open(s, id) {
        set_open(s, id, false);
        s.open = s.open.saturating_sub(1);
    }
    let m = b"[sink] farewell sent; closed";
    dev_log(sys, 3, m.as_ptr(), m.len());
}

/// With `ack` on a connection granted the cursors: a `CMD_CURSOR_DELIVERED`
/// for `n` more consumed bytes is owed.
fn owe_ack(s: &mut SinkState, id: u16, n: usize) {
    if s.ack != 0 && s.granted & np::flag::CURSORS != 0 {
        s.ack_owed = 1;
        s.ack_conn = id;
        s.consumed = s.consumed.wrapping_add(n as u64);
        s.ack_cursor = s.consumed;
    }
}

unsafe fn service(s: &mut SinkState) {
    let sys = &*s.syscalls;
    let mut n = 0;
    while n < FRAMES_PER_STEP {
        if !flush_owed(s) {
            break;
        }
        let (msg, plen) = net_read_frame(sys, s.net_in, s.buf.as_mut_ptr(), BUF);
        if msg == 0 {
            break;
        }
        let mut payload = [0u8; BUF];
        payload[..plen].copy_from_slice(&s.buf[3..3 + plen]);
        let payload = &payload[..plen];
        match msg {
            NET_MSG_BOUND => {
                if let Some(b) = np::bound_parts(payload) {
                    if b.requester_tag == dev_requester_tag(sys) {
                        s.bound = 1;
                        s.granted = b.flags_granted;
                        let m = b"[sink] bound";
                        dev_log(sys, 3, m.as_ptr(), m.len());
                    }
                }
            }
            NET_MSG_ACCEPTED => {
                // An accept on another listener's port belongs to another
                // reader of the same fanned `ip.net_out`.
                if let Some(a) = np::accepted_parts(payload) {
                    let id = a.conn_id;
                    if a.local_port == s.port && s.dial_port == 0 && !is_open(s, id) {
                        set_open(s, id, true);
                        s.open += 1;
                        s.accepted = s.accepted.wrapping_add(1);
                        if s.open > s.peak {
                            s.peak = s.open;
                        }
                    }
                }
            }
            // Our dial's session, or one that names no dial: a session made
            // elsewhere that moved here, or a datagram client's, neither of
            // which was asked for on this channel. Another reader's dial on a
            // fanned channel is under its own tag.
            NET_MSG_CONNECTED => {
                if let Some(c) = np::connected_parts(payload) {
                    let own = dev_requester_tag(sys);
                    let ours = c.dial.tag == own || c.dial.tag == np::REQUESTER_TAG_NONE;
                    if ours && c.dial.is_some() && c.dial != s.asked {
                        send_close(s, c.conn_id, true);
                    } else if ours && !is_open(s, c.conn_id) {
                        set_open(s, c.conn_id, true);
                        s.granted = c.opening.flags_granted;
                        s.open += 1;
                        s.accepted = s.accepted.wrapping_add(1);
                        s.peak = s.peak.max(s.open);
                        let m = b"[sink] connected";
                        dev_log(sys, 3, m.as_ptr(), m.len());
                    }
                }
            }
            // Our dial failed, or our bind was refused: asked again
            // `BIND_RETRY_MS` after the last time.
            NET_MSG_ERROR => match np::error_parts(payload) {
                Some((np::ErrorOf::Dial(d), _)) if d == s.asked => {
                    s.dialled = 0;
                    let m = b"[sink] dial failed";
                    dev_log(sys, 3, m.as_ptr(), m.len());
                }
                Some((np::ErrorOf::Bind(tag), _)) if tag == dev_requester_tag(sys) => {
                    let m = b"[sink] bind refused";
                    dev_log(sys, 3, m.as_ptr(), m.len());
                }
                _ => {}
            },
            // The output horizon of a connection granted the cursors: logged,
            // so a rig can hold what a takeover kept against what the client
            // received.
            cur::MSG_CURSOR_HORIZON => {
                if let Some((id, through)) = cur::horizon_parts(payload) {
                    if is_open(s, id) {
                        let mut line = [0u8; 48];
                        let head = b"[sink] horizon bytes=";
                        line[..head.len()].copy_from_slice(head);
                        let mut tmp = [0u8; 12];
                        let digits = fmt_u32(through.min(u64::from(u32::MAX)) as u32, &mut tmp);
                        line[head.len()..head.len() + digits.len()].copy_from_slice(digits);
                        dev_log(sys, 3, line.as_ptr(), head.len() + digits.len());
                    }
                }
            }
            // A stream resumed here: its predecessor's cursor, the byte it
            // had consumed through and its output horizon. The count of
            // bytes consumed continues from that byte.
            cur::MSG_CURSOR_RESUMED => {
                if let Some((id, cursor, in_bytes, out)) = cur::resumed_parts(payload) {
                    if is_open(s, id) {
                        s.consumed = in_bytes;
                        log_value(
                            sys,
                            b"[sink] resumed cursor=",
                            cursor,
                            &[(b" in=", in_bytes), (b" out=", out)],
                        );
                    }
                }
            }
            NET_MSG_DATA if s.echo_after != 0 => {
                let Some((id, data)) = np::data_parts(payload) else {
                    n += 1;
                    continue;
                };
                if is_open(s, id) {
                    s.bytes = s.bytes.wrapping_add(data.len() as u32);
                    // Held unconsumed until `echo_after` bytes have come.
                    let at = usize::from(s.hold_len);
                    let k = data.len().min(HOLD_MAX - at);
                    s.hold[at..at + k].copy_from_slice(&data[..k]);
                    s.hold_len += k as u16;
                    s.hold_conn = id;
                    if s.hold_len >= s.echo_after {
                        // Exactly `echo_after` consumed; the rest waits for
                        // the next.
                        let n = usize::from(s.echo_after);
                        let held = s.hold;
                        let rest = usize::from(s.hold_len) - n;
                        s.hold.copy_within(n..n + rest, 0);
                        s.hold_len = rest as u16;
                        send_data(s, id, &held[..n]);
                        owe_ack(s, id, n);
                        let m = b"[sink] held bytes echoed";
                        dev_log(sys, 3, m.as_ptr(), m.len());
                        after_echo(s, id, n);
                    }
                }
            }
            NET_MSG_DATA => {
                let Some((id, data)) = np::data_parts(payload) else {
                    n += 1;
                    continue;
                };
                let data_len = data.len();
                if is_open(s, id) {
                    s.bytes = s.bytes.wrapping_add(data_len as u32);
                }
                if s.echo != 0 && is_open(s, id) {
                    // Echo in place: the payload already has the shape of a
                    // CMD_SEND body, only the type byte differs.
                    *s.buf.as_mut_ptr() = NET_CMD_SEND;
                    let total = 3 + plen;
                    if (sys.channel_write)(s.net_out, s.buf.as_ptr(), total) != total as i32 {
                        s.send_refused = s.send_refused.wrapping_add(1);
                        s.held[..total].copy_from_slice(&s.buf[..total]);
                        s.held_len = total as u16;
                    }
                    owe_ack(s, id, data_len);
                    after_echo(s, id, data_len);
                }
            }
            NET_MSG_CLOSED => {
                // `[conn_id][kind]`: only the peer's FIN half-closes; a
                // connection that is gone is closed at once.
                let Some((id, kind)) = np::closed_parts(payload) else {
                    n += 1;
                    continue;
                };
                let peer_fin = kind == np::CLOSED_PEER_FIN;
                if is_open(s, id) && peer_fin && s.linger_ms != 0 && s.lingering == 0 {
                    // Half-closed: ours stays open for a while yet.
                    s.lingering = 1;
                    s.linger_id = id;
                    s.linger_until = dev_millis(sys) + u64::from(s.linger_ms);
                    s.farewell_sent = 0;
                    let m = b"[sink] peer half-closed; lingering";
                    dev_log(sys, 3, m.as_ptr(), m.len());
                } else if is_open(s, id) {
                    set_open(s, id, false);
                    s.open = s.open.saturating_sub(1);
                    let m = b"[sink] connection closed";
                    dev_log(sys, 3, m.as_ptr(), m.len());
                    // The id is ours until we close it.
                    send_close(s, id, false);
                }
            }
            _ => {}
        }
        n += 1;
    }
    if n >= FRAMES_PER_STEP {
        // The step's share is read; the rest is the next pass's.
        dev_wake_self(sys);
    }
}

fluxor_rt::module_facts! {
    state: SinkState,
    records: [in 0 NET_IN_ACCEPTS_RECORD = BUF, out 0 NET_OUT_MAX_RECORD = SEND_MAX],
}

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
    if syscalls.is_null() || state.is_null() {
        return abi::answer::INVALID;
    }
    if state_size < core::mem::size_of::<SinkState>() {
        return abi::answer::NO_MEMORY;
    }
    core::ptr::write_bytes(state, 0, core::mem::size_of::<SinkState>());
    let s = &mut *(state as *mut SinkState);
    s.syscalls = syscalls as *const SyscallTable;
    s.net_in = in_chan;
    s.net_out = out_chan;
    s.port = 9000;
    s.echo = 1;
    if !params.is_null() && params_len > 0 {
        params_def::parse_tlv(s, params, params_len);
    }
    0
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the instance block this module's
/// `module_new` initialised, live and exclusively this module's for the call.
#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
#[link_section = ".text.module_step"]
pub unsafe extern "C" fn module_step(state: *mut c_void) -> StepReturn {
    let s = &mut *(state as *mut SinkState);
    let sys = &*s.syscalls;
    let now = dev_millis(sys) as u32;
    if s.started == 0 {
        s.started = 1;
        s.log_ms = now;
        s.bind_ms = now.wrapping_sub(BIND_RETRY_MS);
        s.asked = np::Dial::none(dev_requester_tag(sys));
    }
    let owe_bind = if s.dial_port != 0 {
        s.dialled == 0
    } else {
        s.bound == 0
    };
    if owe_bind && now.wrapping_sub(s.bind_ms) >= BIND_RETRY_MS {
        s.bind_ms = now;
        if s.dial_port != 0 {
            send_dial(s);
        } else {
            send_bind(s);
        }
    }
    service(s);
    linger(s);
    abort(s);
    if now.wrapping_sub(s.log_ms) >= LOG_MS {
        s.log_ms = now;
        log_counters(s);
    }
    // The next due time: a counter line, a bind retry while unanswered, the
    // end of a linger.
    let mut wait_ms = LOG_MS - now.wrapping_sub(s.log_ms).min(LOG_MS);
    let owe_bind = if s.dial_port != 0 {
        s.dialled == 0
    } else {
        s.bound == 0
    };
    if owe_bind {
        wait_ms = wait_ms.min(BIND_RETRY_MS - now.wrapping_sub(s.bind_ms).min(BIND_RETRY_MS));
    }
    if s.lingering != 0 {
        // Past its end a linger waits on the held echo's drain, not the clock.
        let left = s.linger_until.saturating_sub(dev_millis(sys));
        if left > 0 {
            wait_ms = wait_ms.min(left.min(u64::from(LOG_MS)) as u32);
        }
    }
    dev_wake_in(sys, wait_ms.max(1) * 1000);
    StepReturn::Continue
}
