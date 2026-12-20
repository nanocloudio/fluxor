//! exchange_poster — framed payloads in, exchange requests out.
//!
//! Sits between the `otel` export engine and any provider of the exchange
//! contract (`crates/fluxor-abi/src/contracts/exchange.rs`), as its requester: each
//! framed body read from `payload` becomes one request, on `request_out` (a
//! CALL under the HTTP binding) or,
//! where the graph wires `publish_out` instead, a PUBLISH with verb 0 for a
//! provider that keeps records; and the terminal response for it on
//! `response_in` maps to one `otel.delivery` status byte. See
//! `manifest.toml` for the ports and the mapping.
//!
//! A HEAD inlines as much of the batch as the provider takes inline
//! (`inline_body`) and fits the record bound (`record_limit`), both written
//! by the composer from the providers `request_out` feeds; the rest follows
//! as BODY records, each within the bound, as the provider grants credit.
//! One exchange is in flight at a time. A new payload arriving while one is
//! in flight replaces it — the producer's resend has already decided the old
//! batch's fate — and the superseded exchange is aborted, so the provider
//! stops working on an answer nobody will read.
//!
//! # Parameters
//!
//! | Tag | Name         | Type | Default       | Description                        |
//! |-----|--------------|------|---------------|------------------------------------|
//! | 1   | path         | str  | `/v1/metrics` | Request target                     |
//! | 2   | method       | u8   | 3 (POST)      | HTTP method (`exchange_http::method`); 0 for a call with no verb |
//! | 3   | content_type | str  | (none)        | `content-type` meta of a request   |
//! | 4   | inline_body  | u32  | 8192          | Request body bytes a HEAD carries inline; the composer writes the smallest its providers take |
//! | 5   | record_limit | u32  | 8192          | Largest request record; the composer writes the smallest its providers accept |

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

use abi::contracts::exchange as ex;
use abi::contracts::exchange_http::{self as http, Http};
use abi::contracts::telemetry as tlm;

// ============================================================================
// Constants
// ============================================================================

/// The longest request target the `path` param holds.
const MAX_PATH: usize = 128;
/// The longest `content-type` value the param holds.
const MAX_CONTENT_TYPE: usize = 96;
/// The meta a content type becomes: one `content-type` field.
const MAX_META: usize = ex::meta_field_len(ex::META_CONTENT_TYPE.len(), MAX_CONTENT_TYPE);

/// Response-body bytes granted with each request. The poster reads only the
/// outcome, but a provider answering a sink-like endpoint usually has a short
/// body to go with it; granting one record's room lets that arrive inside the
/// response HEAD instead of leaving an exchange waiting on credit.
const RESP_CREDIT: u32 = ex::BODY_MAX as u32;

/// The framed payload being sent: read whole from `payload`, and kept until
/// the last of its body has left.
const PAYLOAD_BUF: usize = NET_FRAME_HDR + ex::PAYLOAD_MAX + ex::KEY_MAX;
/// The smallest record bound the poster works with: a HEAD of the longest
/// target and meta it holds, with no body inline (`record_floor`).
const RECORD_FLOOR: usize = ex::HDR + ex::REQ_HEAD_FIXED + MAX_PATH + MAX_META;

// ============================================================================
// State
// ============================================================================

#[repr(C)]
struct PosterState {
    syscalls: *const SyscallTable,
    payload_chan: i32,
    request_chan: i32,
    response_chan: i32,
    delivery_chan: i32,

    /// Request target (param 1).
    path: [u8; MAX_PATH],
    path_len: u16,
    /// HTTP method (param 2; default POST), the request's verb.
    method: u8,
    /// Nonzero when `publish_out` is wired: each request is a PUBLISH.
    publish: u8,
    /// The meta every request carries, `meta_len` bytes (param 3).
    meta: [u8; MAX_META],
    meta_len: u16,
    /// A `path` or `content_type` longer than its field holds: the instance
    /// refuses to construct rather than send a clipped one.
    oversize: bool,
    /// Request body bytes a HEAD carries inline (param 4).
    inline_body: u32,
    /// Largest request record (param 5), at most `RECORD_MAX`.
    record_limit: u32,

    /// Counter the exchange in flight was named from; `0` = idle.
    corr: u64,
    /// Monotonic counter source; skips 0 on wrap.
    next_corr: u64,
    /// Exchanges owed an ABORT, `0` for an empty entry: one superseded by a
    /// newer batch, one whose answer is still streaming after its outcome was
    /// read. Each is sent before any further request.
    aborts: [u64; 2],

    /// The composed request HEAD or BODY, held while the channel has no room.
    req_outbox: ExchangeOutbox,
    req_buf: [u8; ex::RECORD_MAX],
    /// The batch in flight: `payload_buf[body_at..body_end]` is its body,
    /// `body_sent` bytes of it already away.
    payload_buf: [u8; PAYLOAD_BUF],
    body_at: u16,
    body_end: u16,
    body_sent: u16,
    /// Request-body credit the provider has granted and the poster not yet
    /// spent.
    credit: u32,
    /// The composed ABORT, held likewise.
    abort_outbox: ExchangeOutbox,
    abort_buf: [u8; ex::HDR + 1],
    /// Response scratch: a record is consumed within the step that read it.
    in_buf: [u8; ex::RECORD_MAX],
}

impl PosterState {
    fn init(&mut self, syscalls: *const SyscallTable) {
        self.syscalls = syscalls;
        self.payload_chan = -1;
        self.request_chan = -1;
        self.response_chan = -1;
        self.delivery_chan = -1;
        self.path = [0; MAX_PATH];
        let default = b"/v1/metrics";
        self.path[..default.len()].copy_from_slice(default);
        self.path_len = default.len() as u16;
        self.method = http::method::POST;
        self.publish = 0;
        self.meta = [0; MAX_META];
        self.meta_len = 0;
        self.oversize = false;
        self.inline_body = ex::PAYLOAD_MAX as u32;
        self.record_limit = ex::RECORD_MAX as u32;
        self.corr = 0;
        self.next_corr = 1;
        self.aborts = [0; 2];
        self.req_outbox = ExchangeOutbox::new();
        self.abort_outbox = ExchangeOutbox::new();
        self.body_at = 0;
        self.body_end = 0;
        self.body_sent = 0;
        self.credit = 0;
    }

    /// Body bytes of the batch in flight not yet sent.
    fn body_left(&self) -> usize {
        usize::from(self.body_end - self.body_at - self.body_sent)
    }

    /// The largest request record the poster writes.
    fn record_limit(&self) -> usize {
        (self.record_limit as usize).min(ex::RECORD_MAX)
    }

    /// Stop sending the batch in flight: its exchange is answered, aborted or
    /// superseded.
    fn drop_body(&mut self) {
        self.body_at = 0;
        self.body_end = 0;
        self.body_sent = 0;
        self.credit = 0;
    }

    /// Whether the request in flight has left: once it has, the provider
    /// owns an answer for it.
    fn request_sent(&self) -> bool {
        self.corr != 0 && !self.req_outbox.holding()
    }
}

// ============================================================================
// Parameters
// ============================================================================

mod params_def {
    use super::PosterState;

    use super::{ex, p_u32, p_u8, MAX_CONTENT_TYPE, MAX_PATH};

    fluxor_rt::define_params! {
        PosterState;
        1, path, str, 0, max MAX_PATH => |s, d, len| {
            if len > MAX_PATH {
                s.oversize = true;
                return;
            }
            let n = len;
            let mut i = 0usize;
            while i < n {
                s.path[i] = *d.add(i);
                i += 1;
            }
            if n > 0 {
                s.path_len = n as u16;
            }
        };
        2, method, u8, 3 => |s, d, len| { s.method = p_u8(d, len, 0, 3); };
        3, content_type, str, 0, max MAX_CONTENT_TYPE => |s, d, len| {
            if len > MAX_CONTENT_TYPE {
                s.oversize = true;
                return;
            }
            let n = len;
            if n > 0 {
                let mut w = ex::MetaWriter::new(&mut s.meta);
                w.put(ex::META_CONTENT_TYPE, core::slice::from_raw_parts(d, n));
                if let Some(m) = w.finish() {
                    s.meta_len = m as u16;
                }
            }
        };
        4, inline_body, u32, 8192 => |s, d, len| {
            s.inline_body = p_u32(d, len, 0, ex::PAYLOAD_MAX as u32);
        };
        5, record_limit, u32, 8192 => |s, d, len| {
            s.record_limit = p_u32(d, len, 0, ex::RECORD_MAX as u32);
        };
    }
}

// ============================================================================
// Steps
// ============================================================================

/// Send one framed delivery status byte to the engine's backchannel.
unsafe fn send_delivery(s: &mut PosterState, status: u8) {
    let sys = &*s.syscalls;
    let byte = [status];
    let mut scratch = [0u8; NET_FRAME_HDR + 1];
    let _ = net_write_frame(
        sys,
        s.delivery_chan,
        0x01,
        byte.as_ptr(),
        1,
        scratch.as_mut_ptr(),
        scratch.len(),
    );
}

/// The delivery a terminal response's outcome means: OK is delivered; a busy
/// provider, an unreachable or silent peer and a failure retry — the OTLP
/// retryable family, an HTTP collector's 429 and every 5xx; anything else is
/// permanent, because retrying a refusal wedges the pipe.
fn delivery_for_outcome(outcome: u8) -> u8 {
    match outcome {
        ex::outcome::OK => tlm::DELIVERY_DELIVERED,
        ex::outcome::BUSY
        | ex::outcome::UNAVAILABLE
        | ex::outcome::TIMEOUT
        | ex::outcome::FAILED => tlm::DELIVERY_RETRY,
        _ => tlm::DELIVERY_DROP,
    }
}

/// The delivery a provider's ABORT means: a batch the provider could not
/// carry is permanent, an exchange it lost partway is worth repeating.
fn delivery_for_abort(reason: u8) -> u8 {
    match reason {
        ex::abort::TOO_LARGE | ex::abort::MALFORMED | ex::abort::CREDIT_OVERRUN => {
            tlm::DELIVERY_DROP
        }
        _ => tlm::DELIVERY_RETRY,
    }
}

/// Resolve the exchange in flight with `status`.
unsafe fn resolve(s: &mut PosterState, status: u8) {
    s.corr = 0;
    s.drop_body();
    send_delivery(s, status);
}

/// Owe an ABORT for exchange `corr`: the poster has stopped wanting its
/// answer. There is room for every abort the poster can owe at once — one
/// superseded batch and one streaming answer — because a further payload is
/// not adopted while any is owed.
fn owe_abort(s: &mut PosterState, corr: u64) {
    if let Some(slot) = s.aborts.iter_mut().find(|c| **c == 0) {
        *slot = corr;
    }
}

/// Whether an ABORT is owed or still leaving.
fn aborts_owed(s: &PosterState) -> bool {
    s.abort_outbox.holding() || s.aborts.iter().any(|&c| c != 0)
}

/// Drain responses. A terminal record for the exchange in flight resolves it
/// into a delivery status; records for any other id (a superseded batch) are
/// ignored. LINK DOWN makes the exchange in flight unknowable: the batch is
/// handed back for retry, which is how this requester issues it again.
unsafe fn step_responses(s: &mut PosterState) {
    let sys = &*s.syscalls;
    loop {
        let poll = (sys.channel_poll)(s.response_chan, POLL_IN);
        if poll <= 0 || (poll as u32) & POLL_IN == 0 {
            return;
        }
        let n = (sys.channel_read)(s.response_chan, s.in_buf.as_mut_ptr(), ex::RECORD_MAX);
        if n <= 0 {
            return;
        }
        let Ok(record) = ex::parse_response::<Http>(&s.in_buf[..n as usize]) else {
            continue;
        };
        let live = ex::ExchangeId::from_u64(s.corr);
        let open = s.corr != 0;
        // What the record decides, read out before acting on it: the record
        // borrows the scratch the state also owns.
        let (delivery, streaming) = match record {
            ex::Record::Link { state } if state == ex::link::DOWN && s.request_sent() => {
                (Some(tlm::DELIVERY_RETRY), false)
            }
            // The outcome decides; the body is not read.
            ex::Record::Head(head) if open && head.id == live => (
                Some(delivery_for_outcome(head.outcome)),
                head.flags & ex::flag::MORE != 0,
            ),
            ex::Record::Abort { id, reason } if open && id == live => {
                (Some(delivery_for_abort(reason)), false)
            }
            ex::Record::Credit { id, bytes } if open && id == live => {
                s.credit = s.credit.saturating_add(bytes);
                (None, false)
            }
            _ => (None, false),
        };
        if streaming {
            // A response still streaming is ended from this side, so the
            // provider stops sending what nobody will take.
            owe_abort(s, s.corr);
        }
        if let Some(status) = delivery {
            resolve(s, status);
        }
    }
}

/// Place what is owed: every ABORT, then the request, then as much of its
/// body as the provider has granted credit for. `Err` with the answer when a
/// record can never land on the request port.
unsafe fn step_send(s: &mut PosterState) -> Result<(), i32> {
    let sys = &*s.syscalls;
    loop {
        if !s.abort_outbox.flush(sys, s.request_chan, &s.abort_buf)? {
            return Ok(());
        }
        let Some(slot) = s.aborts.iter().position(|&c| c != 0) else {
            break;
        };
        let id = ex::ExchangeId::from_u64(s.aborts[slot]);
        s.aborts[slot] = 0;
        if let Some(n) = ex::write_abort(&id, ex::abort::UNDELIVERABLE, &mut s.abort_buf) {
            s.abort_outbox.send(sys, s.request_chan, &s.abort_buf, n)?;
        }
    }
    if !s.req_outbox.flush(sys, s.request_chan, &s.req_buf)? {
        return Ok(());
    }
    while s.corr != 0 && s.body_left() > 0 && s.credit > 0 {
        let left = s.body_left();
        let n = left.min(s.credit as usize).min(s.record_limit() - ex::HDR);
        let from = usize::from(s.body_at + s.body_sent);
        let flags = if n < left { ex::flag::MORE } else { 0 };
        let id = ex::ExchangeId::from_u64(s.corr);
        let limit = s.record_limit();
        let Some(len) = ex::write_body(
            &id,
            flags,
            &s.payload_buf[from..from + n],
            &mut s.req_buf[..limit],
        ) else {
            return Ok(());
        };
        // Spent once composed: a record the channel has no room for is held
        // and placed by the next flush, never composed twice.
        s.body_sent += n as u16;
        s.credit -= n as u32;
        if !s.req_outbox.send(sys, s.request_chan, &s.req_buf, len)? {
            return Ok(());
        }
    }
    Ok(())
}

/// Adopt the next framed payload as a request, when nothing is waiting to
/// leave. `Err` as [`step_send`]. A batch in flight is superseded: its exchange is aborted, and an
/// answer to it is no longer read.
unsafe fn step_payload(s: &mut PosterState) -> Result<(), i32> {
    let sys = &*s.syscalls;
    // Hold while a composed record is still leaving; the producer's retention
    // machinery paces itself on the delivery backchannel.
    if s.req_outbox.holding() || aborts_owed(s) {
        return Ok(());
    }
    let poll = (sys.channel_poll)(s.payload_chan, POLL_IN);
    if poll <= 0 || (poll as u32) & POLL_IN == 0 {
        return Ok(());
    }
    let (_msg, body_len) =
        net_read_frame(sys, s.payload_chan, s.payload_buf.as_mut_ptr(), PAYLOAD_BUF);
    if body_len == 0 {
        return Ok(());
    }
    // A batch in flight is superseded: no more of its body goes.
    s.drop_body();

    let corr = s.next_corr;
    let plen = s.path_len as usize;
    let mlen = s.meta_len as usize;
    let limit = s.record_limit();
    // A batch is one encoded document, past `PAYLOAD_MAX` or with a HEAD that
    // cannot fit the record bound it is refused, permanently and reported:
    // the producer's encoding choice (compact protobuf, not JSON) is the fix,
    // and a resend would not fit either.
    let room = ex::request_inline_room(plen, mlen, 0, limit, s.inline_body as usize);
    let Some(room) = room.filter(|_| body_len <= ex::PAYLOAD_MAX) else {
        send_delivery(s, tlm::DELIVERY_DROP);
        return Ok(());
    };
    let inline = body_len.min(room);
    let head = ex::RequestHead {
        id: ex::ExchangeId::from_u64(corr),
        flags: if inline < body_len { ex::flag::MORE } else { 0 },
        op: if s.publish != 0 {
            ex::op::PUBLISH
        } else {
            ex::op::CALL
        },
        verb: if s.publish != 0 { 0 } else { s.method },
        target: &s.path[..plen],
        meta: &s.meta[..mlen],
        peer: &[],
        resp_credit: RESP_CREDIT,
        body: &s.payload_buf[NET_FRAME_HDR..NET_FRAME_HDR + inline],
    };
    // A `method` that is not a call's verb is refused the same way: no batch
    // can be sent with it.
    let cap = s.inline_body as usize;
    let written = if s.publish != 0 {
        ex::write_request_head::<ex::Plain>(&head, cap, &mut s.req_buf[..limit])
    } else {
        ex::write_request_head::<Http>(&head, cap, &mut s.req_buf[..limit])
    };
    let Some(n) = written else {
        send_delivery(s, tlm::DELIVERY_DROP);
        return Ok(());
    };
    s.next_corr = if corr == u64::MAX { 1 } else { corr + 1 };

    if s.request_sent() {
        owe_abort(s, s.corr);
    }
    s.corr = corr;
    // The rest of the body waits on the provider's credit.
    s.body_at = (NET_FRAME_HDR + inline) as u16;
    s.body_end = (NET_FRAME_HDR + body_len) as u16;
    s.body_sent = 0;
    // Held rather than sent here: an owed ABORT goes first.
    s.req_outbox.hold(n)?;
    step_send(s)
}

// ============================================================================
// Module entry points
// ============================================================================

fluxor_rt::module_facts! { state: PosterState }

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes, `syscalls` the kernel's syscall table, and `params`
/// the config TLV blob of `params_len` bytes (may be null when it is empty).
#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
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
        if state.is_null() || state_size < core::mem::size_of::<PosterState>() {
            return abi::answer::INVALID;
        }
        let s = &mut *(state as *mut PosterState);
        s.init(syscalls as *const SyscallTable);
        let sys = &*s.syscalls;
        s.payload_chan = in_chan; // in[0]
                                  // out[0] carries a CALL under the HTTP binding, out[2] a PUBLISH:
                                  // the graph wires one of them.
        let publish_chan = dev_channel_port(sys, 1, 2); // out[2]
        if out_chan >= 0 && publish_chan >= 0 {
            return abi::answer::INVALID;
        }
        s.publish = u8::from(publish_chan >= 0);
        s.request_chan = if s.publish != 0 {
            publish_chan
        } else {
            out_chan
        };
        s.response_chan = dev_channel_port(sys, 0, 1); // in[1]
        s.delivery_chan = dev_channel_port(sys, 1, 1); // out[1]

        let is_tlv =
            !params.is_null() && params_len >= 4 && *params == 0xFE && *params.add(1) == 0x01;
        if is_tlv {
            params_def::parse_tlv(s, params, params_len);
        } else {
            params_def::set_defaults(s);
        }
        if s.record_limit() < RECORD_FLOOR {
            let why = b"[exchange_poster] refusing to construct: `record_limit` is below the HEAD of the longest `path` and `content_type`";
            dev_log(sys, 1, why.as_ptr(), why.len());
            return abi::answer::INVALID;
        }
        if s.oversize {
            let why = b"[exchange_poster] refusing to construct: `path` or `content_type` is longer than its field";
            dev_log(sys, 1, why.as_ptr(), why.len());
            return abi::answer::INVALID;
        }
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
        let s = &mut *(state as *mut PosterState);
        // A record the request port can never carry fails the step: holding
        // it would wait for a drain that cannot help.
        let sent = step_send(s).and_then(|()| {
            step_responses(s);
            step_send(s)?;
            step_payload(s)
        });
        match sent {
            Ok(()) => StepReturn::Continue,
            Err(rc) => StepReturn::error(rc),
        }
    }
}

#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
pub extern "C" fn module_destroy(_state: *mut u8) {}
