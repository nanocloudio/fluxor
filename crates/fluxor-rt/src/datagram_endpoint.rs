// Core: datagram_endpoint — reusable bound UDP datagram socket (bind + send + recv).
//
// Layer: cores (reusable SDK implementation over the runtime's datagram
// helpers — `net_write_frame`, `net_read_frame`, `parse_dg_rx_from_v4`,
// `dev_dg_send_to`, `dev_micros`, the `DG_*` opcodes). NOT a wire contract: it drives the EXISTING `datagram`
// contract (CMD_DG_BIND / MSG_DG_BOUND / CMD_DG_SEND_TO / MSG_DG_RX_FROM), it
// does not define a new one.
//
// One struct == one bound endpoint (one `ep_id`). It owns the bind lifecycle
// (bind handshake with backoff) and the addressed send — the parts every "talk
// UDP over the datagram surface" module (`log_net`, `transport_buffer`, `dns`,
// `quic`, `dtls`) would otherwise re-roll.
//
// RECEIVE is deliberately NOT an endpoint method. The datagram contract stamps
// every RX frame with its `ep_id`, so ONE channel fans-in many endpoints. The
// consumer therefore drains `net_in` with the free `dg_recv` helper and routes
// each event itself — by `ep_id` (`dns`), by an upper-layer key (`quic` DCID,
// `dtls` 4-tuple), or ignoring it (send-only). Burying the channel read inside a
// per-endpoint `recv` would drop another endpoint's frames on a shared channel.
//
// ENDPOINT AUTHORITY. An `ep_id` is a provider-side index. The provider
// records against each endpoint the owner the kernel attests for the channel
// its bind arrived on, and refuses (`DENIED`) a send or close on it from a
// channel of another owner. Nothing in the records names an owner.
//
// BIND ATTRIBUTION. Every `CMD_DG_BIND` carries this module's requester tag
// (`dev_requester_tag`), and the provider echoes it in `MSG_DG_BOUND` and in
// a refused bind's `MSG_DG_ERROR` (on `NO_ENDPOINT`). The endpoint matches
// the tag itself ([`on_bound`](DatagramEndpoint::on_bound),
// [`on_error`](DatagramEndpoint::on_error)), so a module on a lane shared
// with other modules claims only its own bind's outcome.
//
// Two usage modes:
//   send-only / single endpoint:
//       let ready = ep.poll(sys, net_out, net_in, bind_port, dst_ip, &mut scratch);
//       if ready { ep.send_to(sys, net_out, DgPeer::V4 { ip, port }, data, scratch, max); }
//   receiving / multiple endpoints on one channel:
//       ep.poll_bind(sys, net_out, bind_port, scratch, max);   // per endpoint, each step
//       while let Some(ev) = dg_recv(sys, net_in, scratch, max) {
//           match ev {
//               DgEvent::Bound { ep_id, local_port, requester_tag } => {
//                   ep.on_bound(ep_id, local_port, requester_tag);
//               }
//               DgEvent::Rx { ep_id, src_ip, src_port, data, len, full_len } => { /* route by ep_id / DCID / 4-tuple */ }
//               DgEvent::Err { ep_id, requester_tag, .. } => {
//                   ep.on_error(sys, ep_id, requester_tag);
//               }
//               DgEvent::Closed { .. } => { /* teardown */ }
//           }
//       }
// One module's endpoints share its tag: with several on one channel, bind
// them SEQUENTIALLY (or with distinct known ports, which `on_bound` also
// matches) so each outcome routes unambiguously to the endpoint in WaitBound.

// Send-only appliances use `poll`/`send_to`; receivers use
// `poll_bind`/`dg_recv`.

use crate::*;

/// Give up binding after this many consecutive failures (stays faultless).
pub const BIND_MAX_ATTEMPTS: u16 = 50;
/// Backoff window between bind retries — wall-clock, tick-rate independent
/// (diagnostic cadence, no correctness impact).
pub const BIND_BACKOFF_MICROS: u64 = 100_000; // 100 ms

#[repr(u8)]
#[derive(Clone, Copy, PartialEq)]
pub enum BindPhase {
    Unbound = 0,
    Binding = 1,
    WaitBound = 2,
    Bound = 3,
    Backoff = 4,
    /// `dst_ip` unset (0) or L2 broadcast — terminal dormant. Only reachable via
    /// the send-only `poll` convenience; the `poll_bind` primitive never disables
    /// (a listener/server binds with no fixed destination).
    Disabled = 5,
}

/// One classified inbound datagram-surface event, produced by [`dg_recv`].
/// `Rx.data` points into the caller's `scratch` buffer (valid until the next
/// `net_in` read).
pub enum DgEvent {
    Bound {
        ep_id: u8,
        local_port: u16,
        /// The bind's tag, echoed.
        requester_tag: abi::contracts::net::datagram::RequesterTag,
    },
    Rx {
        ep_id: u8,
        src_ip: u32,
        src_port: u16,
        data: *const u8,
        len: usize,
        /// The datagram's length as sent. `len < full_len` means the
        /// datagram was larger than the scratch buffer or the channel's
        /// ring: `data` holds its head and the rest was dropped.
        full_len: usize,
    },
    Err {
        ep_id: u8,
        answer: i8,
        /// A refused bind's tag (`ep_id` is `NO_ENDPOINT`), or
        /// `REQUESTER_TAG_NONE` for an established endpoint's error.
        requester_tag: abi::contracts::net::datagram::RequesterTag,
    },
    Closed {
        ep_id: u8,
    },
}

/// A bound UDP datagram endpoint over the ip datagram surface.
///
/// A bind's outcome is claimed by its requester tag (this module's), and by
/// the port it asked for when it asked for one; a lane may be shared with
/// other modules' endpoints. Bound endpoints are told apart by the
/// provider-stamped `ep_id`.
#[derive(Clone, Copy)]
pub struct DatagramEndpoint {
    pub phase: BindPhase,
    /// endpoint id from MSG_DG_BOUND (`NO_ENDPOINT` = unallocated).
    pub ep_id: u8,
    /// The tag of the last `CMD_DG_BIND` sent (this module's).
    pub tag: abi::contracts::net::datagram::RequesterTag,
    /// The port the last `CMD_DG_BIND` asked for (0: ephemeral).
    pub want_port: u16,
    pub bind_attempts: u16,
    pub backoff_until_micros: u64,
    /// `CMD_DG_BIND` flags the bind asks for (`BIND_FLAG_*`).
    pub bind_flags: u8,
}

impl Default for DatagramEndpoint {
    fn default() -> Self {
        Self::new()
    }
}

impl DatagramEndpoint {
    pub const fn new() -> Self {
        DatagramEndpoint {
            phase: BindPhase::Unbound,
            ep_id: abi::contracts::net::datagram::NO_ENDPOINT,
            tag: abi::contracts::net::datagram::REQUESTER_TAG_NONE,
            want_port: 0,
            bind_attempts: 0,
            backoff_until_micros: 0,
            bind_flags: 0,
        }
    }

    /// An endpoint whose bind asks for `flags` (`BIND_FLAG_*`): for one,
    /// `BIND_FLAG_WAIT_SENDABLE`, so its sends wait rather than drop while
    /// they cannot leave yet.
    pub const fn with_flags(flags: u8) -> Self {
        let mut e = Self::new();
        e.bind_flags = flags;
        e
    }

    /// `dst_ip` was unset / broadcast — the endpoint will never bind. Only the
    /// send-only [`poll`](Self::poll) path can reach this.
    pub fn is_disabled(&self) -> bool {
        self.phase == BindPhase::Disabled
    }

    /// The endpoint is bound and ready to `send_to` / receive.
    pub fn is_ready(&self) -> bool {
        self.phase == BindPhase::Bound
    }

    /// The provider-allocated endpoint id (valid once [`is_ready`](Self::is_ready)).
    pub fn ep_id(&self) -> u8 {
        self.ep_id
    }

    /// True iff this bound endpoint owns `ep_id` — the demux key for routing an
    /// [`DgEvent::Rx`] to the right endpoint on a shared channel.
    pub fn owns(&self, ep_id: u8) -> bool {
        self.phase == BindPhase::Bound && self.ep_id == ep_id
    }

    /// Drive the *send* side of the bind lifecycle one step: emit `CMD_DG_BIND`
    /// while unbound, honour the retry backoff, and cap attempts. Never reads
    /// `net_in` and never disables — the consumer feeds completion via
    /// [`on_bound`](Self::on_bound) / [`on_error`](Self::on_error) from
    /// [`dg_recv`]. This is the receiver / multi-endpoint entry point.
    ///
    /// # Safety
    /// `scratch` must be valid for writes of `scratch_max` bytes; `sys` is the
    /// live syscall table.
    pub unsafe fn poll_bind(
        &mut self,
        sys: &SyscallTable,
        net_out: i32,
        bind_port: u16,
        scratch: *mut u8,
        scratch_max: usize,
    ) {
        // Backoff first: once the window elapses, fall through and re-emit this
        // same step.
        if self.phase == BindPhase::Backoff && dev_micros(sys) >= self.backoff_until_micros {
            self.phase = BindPhase::Binding;
        }
        // Unbound and Binding both attempt the emit, so an endpoint reaches
        // WaitBound in the SAME step it sends CMD_DG_BIND (a provider that has
        // pre-queued MSG_DG_BOUND is then consumed correctly, not while still
        // Binding).
        if self.phase == BindPhase::Unbound || self.phase == BindPhase::Binding {
            if net_out < 0 || self.bind_attempts >= BIND_MAX_ATTEMPTS {
                self.phase = BindPhase::Binding;
                return;
            }
            self.tag = dev_requester_tag(sys);
            self.want_port = bind_port;
            let payload = abi::contracts::net::datagram::bind(bind_port, self.bind_flags, self.tag);
            let payload_len = payload.len();
            let wrote = net_write_frame(
                sys,
                net_out,
                DG_CMD_BIND,
                payload.as_ptr(),
                payload_len,
                scratch,
                scratch_max,
            );
            if wrote == 0 {
                self.phase = BindPhase::Binding; // channel full — retry next step.
                return;
            }
            self.bind_attempts += 1;
            self.phase = BindPhase::WaitBound;
        }
    }

    /// Consumer-fed bind completion: a `MSG_DG_BOUND`. Claimed (and its
    /// provider-assigned `ep_id` latched) only while this endpoint waits, on
    /// its own tag, and on the port it asked for when it asked for one;
    /// returns whether it was claimed. Feed every BOUND to every waiting
    /// endpoint: another module's, or another of this module's ports, is
    /// declined.
    pub fn on_bound(
        &mut self,
        ep_id: u8,
        local_port: u16,
        tag: abi::contracts::net::datagram::RequesterTag,
    ) -> bool {
        let ours = self.phase == BindPhase::WaitBound
            && tag == self.tag
            && (self.want_port == 0 || local_port == self.want_port);
        if ours {
            self.ep_id = ep_id;
            self.phase = BindPhase::Bound;
            self.bind_attempts = 0;
        }
        ours
    }

    /// Mark the endpoint bound to a known `ep_id` without the CMD_DG_BIND
    /// handshake — for setups where the id is supplied out of band (a fixed
    /// provider id, or a test that stands the module up without a live provider).
    pub fn bind_static(&mut self, ep_id: u8) {
        self.ep_id = ep_id;
        self.phase = BindPhase::Bound;
    }

    /// Consumer-fed bind failure: a `MSG_DG_ERROR`. Claimed only while this
    /// endpoint waits, when it is a refused bind (`NO_ENDPOINT`) on its own
    /// tag — the endpoint then backs off and retries; returns whether it was
    /// claimed. An established endpoint's error, or another module's
    /// refusal, is declined.
    ///
    /// # Safety
    /// `sys` is the live syscall table (read for the wall clock).
    pub unsafe fn on_error(
        &mut self,
        sys: &SyscallTable,
        ep_id: u8,
        tag: abi::contracts::net::datagram::RequesterTag,
    ) -> bool {
        let ours = self.phase == BindPhase::WaitBound
            && ep_id == abi::contracts::net::datagram::NO_ENDPOINT
            && tag == self.tag;
        if ours {
            self.phase = BindPhase::Backoff;
            self.backoff_until_micros = dev_micros(sys).wrapping_add(BIND_BACKOFF_MICROS);
        }
        ours
    }

    /// Release the endpoint: `CMD_DG_CLOSE` for a bound one, then back to
    /// `Unbound`, so the next [`poll_bind`](Self::poll_bind) opens a fresh
    /// endpoint on a fresh ephemeral port. An endpoint that never bound has
    /// nothing to close and is only reset. Returns false — the endpoint left
    /// as it was, for the caller to ask again — while a bind is outstanding
    /// (there is no id to close yet) or when the channel refused the frame.
    ///
    /// # Safety
    /// `scratch` must be valid for writes of `scratch_max` bytes; `sys` is
    /// the live syscall table.
    pub unsafe fn close(
        &mut self,
        sys: &SyscallTable,
        net_out: i32,
        scratch: *mut u8,
        scratch_max: usize,
    ) -> bool {
        if self.phase == BindPhase::WaitBound {
            return false;
        }
        if self.phase == BindPhase::Bound
            && self.ep_id != abi::contracts::net::datagram::NO_ENDPOINT
        {
            let payload = [self.ep_id];
            let wrote = net_write_frame(
                sys,
                net_out,
                DG_CMD_CLOSE,
                payload.as_ptr(),
                payload.len(),
                scratch,
                scratch_max,
            );
            if wrote == 0 {
                return false;
            }
        }
        *self = Self::new();
        true
    }

    /// Send-only / single-endpoint convenience: drive the whole bind handshake
    /// including the `net_in` read, and go dormant if `dst_ip` is unset /
    /// broadcast (an appliance with nowhere to send never binds). Returns true
    /// once bound. Do NOT use with multiple endpoints on one channel — it reads
    /// `net_in` and would consume another endpoint's frames; use
    /// [`poll_bind`](Self::poll_bind) + [`dg_recv`] there.
    ///
    /// # Safety
    /// `sys` is the live syscall table.
    pub unsafe fn poll(
        &mut self,
        sys: &SyscallTable,
        net_out: i32,
        net_in: i32,
        bind_port: u16,
        dst_ip: u32,
        scratch: &mut [u8],
    ) -> bool {
        let scratch_max = scratch.len();
        let scratch = scratch.as_mut_ptr();
        if self.phase == BindPhase::Unbound && (dst_ip == 0 || dst_ip == 0xFFFF_FFFF) {
            self.phase = BindPhase::Disabled;
        }
        if self.phase == BindPhase::Disabled {
            return false;
        }
        self.poll_bind(sys, net_out, bind_port, scratch, scratch_max);
        if net_in >= 0 && (self.phase == BindPhase::WaitBound || self.phase == BindPhase::Backoff) {
            // `net_in` may be one reader of a fanned port, carrying another
            // consumer's traffic ahead of this endpoint's own reply. Read
            // through it, up to a step's budget, so the bound reply is found
            // behind whatever precedes it and the fan is never held by a
            // reader that has not bound yet.
            let mut budget = BIND_WAIT_DRAIN;
            while budget > 0 && net_in_readable(sys, net_in) {
                budget -= 1;
                match dg_recv(sys, net_in, scratch, scratch_max) {
                    Some(DgEvent::Bound {
                        ep_id,
                        local_port,
                        requester_tag,
                    }) => {
                        if self.on_bound(ep_id, local_port, requester_tag) {
                            break;
                        }
                    }
                    Some(DgEvent::Err {
                        ep_id,
                        requester_tag,
                        ..
                    }) => {
                        if self.on_error(sys, ep_id, requester_tag) {
                            break;
                        }
                    }
                    // Another consumer's frame, or an RX before we're bound:
                    // not ours, discarded.
                    _ => {}
                }
            }
        }
        self.is_ready()
    }

    /// Send `data` as one datagram to `to`. A datagram is atomic: returns
    /// `data.len()` (whole payload accepted) or `0` (backpressure / not
    /// ready, or a name the surface does not carry). The destination is a
    /// per-call argument — one bound endpoint sends to many peers (dns
    /// clients, quic/dtls connections). A named destination is resolved by
    /// the provider; while it does, the datagram is dropped, so a caller
    /// retransmits as it would on loss. Only meaningful once
    /// [`is_ready`](Self::is_ready).
    ///
    /// # Safety
    /// `scratch` valid for `scratch_max` writes.
    pub unsafe fn send_to(
        &self,
        sys: &SyscallTable,
        net_out: i32,
        to: DgPeer<'_>,
        data: &[u8],
        scratch: *mut u8,
        scratch_max: usize,
    ) -> usize {
        if self.phase != BindPhase::Bound
            || net_out < 0
            || self.ep_id == abi::contracts::net::datagram::NO_ENDPOINT
        {
            return 0;
        }
        let n = dev_dg_send_to(sys, net_out, self.ep_id, to, data, scratch, scratch_max);
        if n > 0 {
            data.len()
        } else {
            0
        }
    }
}

/// Read and classify one inbound frame off the datagram surface `net_in`.
/// Returns `None` when the channel is empty or the frame is malformed / of an
/// unknown opcode. `DgEvent::Rx.data` points into `scratch` and is valid until
/// the next `net_in` read. The consumer feeds `Bound`/`Err` to the owning
/// endpoint and routes `Rx` by its own key (ep_id / DCID / 4-tuple). A
/// datagram larger than `scratch` arrives as its head with `full_len` saying
/// how long it was; the consumer decides what a truncated datagram means.
///
/// # Safety
/// `scratch` must be valid for `scratch_max` writes; `sys` is the live syscall
/// table.
/// Frames read through while waiting for the bound reply, per step. Matches
/// a fan's default per-step budget (`FRAMES_PER_STEP_DEFAULT`), so a fanned
/// input never gains on an endpoint that is still binding.
pub const BIND_WAIT_DRAIN: usize = 64;

/// Is there a frame to read on `net_in`?
pub unsafe fn net_in_readable(sys: &SyscallTable, net_in: i32) -> bool {
    if net_in < 0 {
        return false;
    }
    let poll = (sys.channel_poll)(net_in, 0x01 /* POLL_IN */);
    poll > 0 && (poll & 0x01) != 0
}

pub unsafe fn dg_recv(
    sys: &SyscallTable,
    net_in: i32,
    scratch: *mut u8,
    scratch_max: usize,
) -> Option<DgEvent> {
    if !net_in_readable(sys, net_in) {
        return None;
    }
    let (msg_type, payload_len, full_len) = net_read_frame_sized(sys, net_in, scratch, scratch_max);
    let payload = core::slice::from_raw_parts(scratch.add(NET_FRAME_HDR), payload_len);
    if msg_type == DG_MSG_BOUND {
        let (ep_id, local_port, requester_tag) =
            abi::contracts::net::datagram::dg_bound_parts(payload)?;
        Some(DgEvent::Bound {
            ep_id,
            local_port,
            requester_tag,
        })
    } else if msg_type == DG_MSG_RX_FROM {
        parse_dg_rx_from_v4(scratch, payload_len).map(|(ep_id, src_ip, src_port, data, len)| {
            DgEvent::Rx {
                ep_id,
                src_ip,
                src_port,
                data,
                len,
                full_len: full_len - DG_V4_PREFIX,
            }
        })
    } else if msg_type == DG_MSG_ERROR {
        let (ep_id, answer, requester_tag) = abi::contracts::net::datagram::error_parts(payload)?;
        Some(DgEvent::Err {
            ep_id,
            answer,
            requester_tag,
        })
    } else if msg_type == DG_MSG_CLOSED && payload_len == 1 {
        Some(DgEvent::Closed {
            ep_id: *scratch.add(NET_FRAME_HDR),
        })
    } else {
        None
    }
}
