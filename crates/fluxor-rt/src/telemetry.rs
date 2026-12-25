// ============================================================================
// Self-index + MON_SESSION telemetry
// ============================================================================

use crate::*;

/// Query the calling module's own scheduler index.
/// See `kernel_abi::SELF_INDEX` (`kernel::SELF_INDEX`). Returns 0..MAX_MODULES-1 on
/// success, negative answer on failure (e.g. called outside step). Used
/// by anchors / workers / directories to render the `mod=` field of
/// `MON_SESSION` telemetry lines.
#[inline(always)]
pub unsafe fn dev_self_index(sys: &SyscallTable) -> i32 {
    (sys.provider_call)(
        -1,
        abi::registry::kernel::SELF_INDEX,
        core::ptr::null_mut(),
        0,
        core::ptr::null_mut(),
        0,
    )
}

/// This module's requester tag on the stream and datagram surfaces: `module
/// index + 1`, so `REQUESTER_TAG_NONE` (0), which names no one, never
/// collides with a valid zero-based module index. Every bind and dial carries
/// it (a dial as the tag of its `net_proto::Dial`), and the answer echoes it,
/// which is how a consumer of a fanned `net_out` knows its own. Returns 0 only
/// if the index is unavailable.
pub unsafe fn dev_requester_tag(
    sys: &SyscallTable,
) -> abi::contracts::net::net_proto::RequesterTag {
    let idx = dev_self_index(sys);
    if idx < 0 {
        abi::contracts::net::net_proto::REQUESTER_TAG_NONE
    } else {
        (idx as u16).wrapping_add(1)
    }
}

/// Producer-side enabled gate: a plain, trap-free single-word read of the
/// kernel-published flag. `true` when at least one telemetry consumer is
/// subscribed, so a record is built only when something would consume it. A
/// null pointer means "cannot check", not "disabled" — a table without the
/// word (the wasm host, an isolated module whose isolation region does not
/// map kernel memory) emits unconditionally and the ring drops when no
/// consumer is active.
#[inline(always)]
pub unsafe fn dev_telemetry_enabled(sys: &SyscallTable) -> bool {
    sys.telemetry_enabled.is_null() || *sys.telemetry_enabled != 0
}

/// Emit a scalar metric (counter / up-down) to the kernel telemetry ring via
/// `TLM_EMIT`. Gated by [`dev_telemetry_enabled`] so it is zero-cost when nothing
/// is collecting. The kernel stamps the emitter's identity, so `module_idx` here
/// is advisory (overwritten). `t_micros` is a best-effort monotonic stamp (the
/// host collector applies receive time). `_chan` is accepted so instrumented
/// call sites keep one shape across signals; emission is ring-based and reaches
/// every consumer without a wired port.
#[inline]
pub unsafe fn dev_telemetry_metric(
    sys: &SyscallTable,
    _chan: i32,
    module_idx: u16,
    t_micros: u64,
    kind: u8,
    id: u16,
    value: u64,
) {
    if !dev_telemetry_enabled(sys) {
        return;
    }
    let mut buf = [0u8; abi::contracts::telemetry::METRIC_SCALAR_SIZE];
    if let Some(n) = abi::contracts::telemetry::write_metric_scalar(
        &mut buf, module_idx, t_micros, kind, id, value,
    ) {
        let _ = (sys.provider_call)(
            -1,
            abi::contracts::telemetry::TLM_EMIT,
            buf.as_mut_ptr(),
            n,
            core::ptr::null_mut(),
            0,
        );
    }
}

/// One dimensioned scalar reading: the instrument, its composite dimension
/// index, and the value.
#[derive(Clone, Copy)]
pub struct DimSample {
    /// `METRIC_*` scalar kind (counter / up-down).
    pub kind: u8,
    /// Instrument id.
    pub id: u16,
    /// Row-major index over the instrument's declared dimension ranges.
    pub dim: u16,
    pub value: u64,
}

/// Emit a scalar metric carrying a composite dimension index: the
/// row-major index over the instrument's declared dimension ranges.
/// `DIM_OTHER` folds an out-of-range tuple; the undimensioned path is
/// [`dev_telemetry_metric`]. Gated like every other emit helper.
#[inline]
pub unsafe fn dev_telemetry_metric_dim(
    sys: &SyscallTable,
    _chan: i32,
    module_idx: u16,
    t_micros: u64,
    sample: DimSample,
) {
    if !dev_telemetry_enabled(sys) {
        return;
    }
    let mut buf = [0u8; abi::contracts::telemetry::METRIC_SCALAR_SIZE];
    if let Some(n) = abi::contracts::telemetry::write_metric_scalar_dim(
        &mut buf,
        module_idx,
        t_micros,
        sample.kind,
        sample.id,
        sample.dim,
        sample.value,
    ) {
        let _ = (sys.provider_call)(
            -1,
            abi::contracts::telemetry::TLM_EMIT,
            buf.as_mut_ptr(),
            n,
            core::ptr::null_mut(),
            0,
        );
    }
}

/// Emit a histogram metric (`HIST_BUCKETS` log2-spaced counts) to the kernel
/// telemetry ring. Gated by [`dev_telemetry_enabled`], like the scalar path.
#[inline]
pub unsafe fn dev_telemetry_histogram(
    sys: &SyscallTable,
    _chan: i32,
    module_idx: u16,
    t_micros: u64,
    id: u16,
    buckets: &[u64; abi::contracts::telemetry::HIST_BUCKETS],
) {
    if !dev_telemetry_enabled(sys) {
        return;
    }
    let mut buf = [0u8; abi::contracts::telemetry::METRIC_HIST_SIZE];
    if let Some(n) = abi::contracts::telemetry::write_metric_histogram(
        &mut buf, module_idx, t_micros, id, buckets,
    ) {
        let _ = (sys.provider_call)(
            -1,
            abi::contracts::telemetry::TLM_EMIT,
            buf.as_mut_ptr(),
            n,
            core::ptr::null_mut(),
            0,
        );
    }
}

/// Emit a 16-bucket histogram (`METRIC_HISTOGRAM_16`): cumulative counts
/// against the instrument's 15 manifest-declared bounds plus `+Inf`, with a
/// composite dimension index (`DIM_NONE` when undimensioned). Bounds are
/// id-table metadata and never ride the record. Gated like the scalar path.
#[inline]
pub unsafe fn dev_telemetry_histogram16(
    sys: &SyscallTable,
    _chan: i32,
    module_idx: u16,
    t_micros: u64,
    id: u16,
    dim: u16,
    buckets: &[u64; abi::contracts::telemetry::HIST16_BUCKETS],
) {
    if !dev_telemetry_enabled(sys) {
        return;
    }
    let mut buf = [0u8; abi::contracts::telemetry::METRIC_HIST16_SIZE];
    if let Some(n) = abi::contracts::telemetry::write_metric_histogram16(
        &mut buf, module_idx, t_micros, id, dim, buckets,
    ) {
        let _ = (sys.provider_call)(
            -1,
            abi::contracts::telemetry::TLM_EMIT,
            buf.as_mut_ptr(),
            n,
            core::ptr::null_mut(),
            0,
        );
    }
}

/// Emit a span to the kernel telemetry ring. Gated by [`dev_telemetry_enabled`],
/// so a graph nobody is collecting from costs nothing. `ctx` carries the W3C
/// trace context (trace/span/parent ids); the span's `start_micros` /
/// `end_micros` come from [`dev_micros`]. The header stamp is the span end. See
/// `crates/fluxor-abi/src/contracts/telemetry.rs` and `standards/observability.md`.
#[inline]
pub unsafe fn dev_telemetry_span(
    sys: &SyscallTable,
    _chan: i32,
    module_idx: u16,
    span: &abi::contracts::telemetry::Span,
    ctx: &abi::contracts::telemetry::SpanContext,
) {
    if !dev_telemetry_enabled(sys) {
        return;
    }
    let mut buf = [0u8; abi::contracts::telemetry::SPAN_SIZE];
    if let Some(n) =
        abi::contracts::telemetry::write_span(&mut buf, module_idx, span.end_micros, span, ctx)
    {
        let _ = (sys.provider_call)(
            -1,
            abi::contracts::telemetry::TLM_EMIT,
            buf.as_mut_ptr(),
            n,
            core::ptr::null_mut(),
            0,
        );
    }
}

/// Render `bytes` as lowercase hex into `out`. Caller must ensure
/// `out.len() >= bytes.len() * 2`.
#[inline(always)]
pub unsafe fn hex_render(bytes: *const u8, n: usize, out: *mut u8) {
    let src = core::slice::from_raw_parts(bytes, n);
    let dst = core::slice::from_raw_parts_mut(out, n * 2);
    let _ = fluxor_abi::wire::hex::encode(src, dst);
}

/// Render a `mod=<n>` decimal field. `n` is the module's own scheduler
/// index (from `dev_self_index`); we cap at three digits since the
/// scheduler's `MAX_MODULES` is well under 1000. Returns bytes written.
pub unsafe fn fmt_u32_dec(mut n: u32, out: *mut u8) -> usize {
    if n == 0 {
        *out = b'0';
        return 1;
    }
    let mut buf = [0u8; 10];
    let mut len = 0usize;
    while n > 0 && len < buf.len() {
        buf[len] = b'0' + (n % 10) as u8;
        n /= 10;
        len += 1;
    }
    let mut i = 0;
    while i < len {
        *out.add(i) = buf[len - 1 - i];
        i += 1;
    }
    len
}

/// `MON_SESSION` line buffer size — fits the longest attach event with
/// all optional fields populated. See `docs/architecture/monitor-protocol.md`.
pub const MON_SESSION_BUF_SIZE: usize = 192;

/// `MON_SESSION` event tag codes for `dev_mon_session`. Strings live in
/// the helper to keep call sites short. Wire format remains the
/// human-readable name from `monitor-protocol.md`.
pub const MON_EV_ATTACH_REQ: u8 = 1;
pub const MON_EV_ATTACHED: u8 = 2;
pub const MON_EV_ATTACH_FAILED: u8 = 3;
pub const MON_EV_DRAINED: u8 = 4;
pub const MON_EV_EXPORTED: u8 = 5;
pub const MON_EV_IMPORTED: u8 = 6;
pub const MON_EV_RESUMED: u8 = 7;
pub const MON_EV_DETACH_REQ: u8 = 8;
pub const MON_EV_DETACHED: u8 = 9;
pub const MON_EV_RELOCATED: u8 = 10;
pub const MON_EV_REJECTED: u8 = 11;
pub const MON_EV_ERROR: u8 = 12;
pub const MON_EV_EPOCH_BUMP: u8 = 13;
pub const MON_EV_EXPORT_REQ: u8 = 14;
pub const MON_EV_RESUME_REQ: u8 = 15;
// Failover records for platform-replicated-state transport_migratable
// sessions (monitor-protocol.md §MON_SESSION Failover records).
pub const MON_EV_FENCE_INITIATED: u8 = 16;
pub const MON_EV_FENCE_CONFIRMED: u8 = 17;
pub const MON_EV_VIP_MOVED: u8 = 18;
pub const MON_EV_RESERVATION_GRANTED: u8 = 19;
pub const MON_EV_RESERVATION_EXHAUSTED_STALL: u8 = 20;
pub const MON_EV_RPO_LOSS: u8 = 21;
pub const MON_EV_UNSAFE_RECOVERY_EPOCH_VOID: u8 = 22;
pub const MON_EV_CLASS_REPORT: u8 = 23;

name_table!(
    MON_EVENT_NAMES = [
        b"unknown",
        b"attach_req",
        b"attached",
        b"attach_failed",
        b"drained",
        b"exported",
        b"imported",
        b"resumed",
        b"detach_req",
        b"detached",
        b"relocated",
        b"rejected",
        b"error",
        b"epoch_bump",
        b"export_req",
        b"resume_req",
        b"fence_initiated",
        b"fence_confirmed",
        b"vip_moved",
        b"reservation_granted",
        b"reservation_exhausted_stall",
        b"rpo_loss",
        b"unsafe_recovery_epoch_void",
        b"class_report",
    ]
);

/// A `MON_EV_*` code's name, indexed by code (`MON_EV_ATTACH_REQ` is 1).
pub fn mon_event_name(ev: u8) -> &'static [u8] {
    let name = MON_EVENT_NAMES.get(ev as usize);
    if name.is_empty() {
        MON_EVENT_NAMES.get(0)
    } else {
        name
    }
}

name_table!(
    MON_CLASS_NAMES = [
        b"unknown",
        b"reroutable",
        b"drain_only",
        b"resumable",
        b"edge_anchored",
        b"transport_migratable",
    ]
);

/// Map a `CC_*` continuity-class wire constant (see
/// `contracts/net/session_ctrl.rs`) to its `MON_SESSION` class name.
pub fn mon_class_name(cc: u8) -> &'static [u8] {
    let name = MON_CLASS_NAMES.get(cc as usize);
    if name.is_empty() {
        MON_CLASS_NAMES.get(0)
    } else {
        name
    }
}

/// The session a `MON_SESSION` line is about: the reporting module's own
/// scheduler index, the session id, and its epoch.
#[derive(Clone, Copy)]
pub struct MonSession {
    /// The reporting module's scheduler index (from `dev_self_index`).
    pub self_idx: u8,
    /// 16 big-endian bytes.
    pub session_id: *const u8,
    pub epoch: u32,
}

/// What happened to a session, as one `MON_SESSION` line reports it. Every
/// field after `event` is optional: a null id or an empty name is omitted.
#[derive(Clone, Copy)]
pub struct MonSessionEvent<'a> {
    /// `MON_EV_*` code.
    pub event: u8,
    /// 8 big-endian bytes, or null to omit.
    pub anchor_id: *const u8,
    /// 8 big-endian bytes, or null to omit.
    pub worker_id: *const u8,
    /// Named `DETACH_*` reason, or empty to omit.
    pub reason: &'a [u8],
    /// Named `STATUS_*` code, or empty to omit.
    pub status: &'a [u8],
}

/// Emit a `MON_SESSION` line via `dev_log`. Fields: `mod=<idx>
/// event=<name> session=<32hex> epoch=<n>` plus any optional
/// `anchor=<16hex>` / `worker=<16hex>` / `reason=<name>` / `status=<name>`
/// carried by `ev`. The line is written via the kernel log path so it
/// reaches every active debug transport (UART, log_net, etc.).
///
/// Caller-allocated `scratch` buffer must be at least
/// `MON_SESSION_BUF_SIZE` bytes — typical state structs have a small
/// fixed buffer for this. Returns bytes written, or 0 if the buffer
/// was too small.
///
/// See `docs/architecture/monitor-protocol.md` §`MON_SESSION` for the
/// authoritative line-format spec.
pub unsafe fn dev_mon_session(
    sys: &SyscallTable,
    session: &MonSession,
    ev: &MonSessionEvent<'_>,
    scratch: *mut u8,
    scratch_max: usize,
) -> usize {
    if scratch_max < MON_SESSION_BUF_SIZE {
        return 0;
    }
    let mut pos = 0usize;
    let emit = |bytes: &[u8], pos: &mut usize| {
        let mut i = 0;
        while i < bytes.len() && *pos < scratch_max {
            *scratch.add(*pos) = bytes[i];
            *pos += 1;
            i += 1;
        }
    };

    emit(b"MON_SESSION mod=", &mut pos);
    pos += fmt_u32_dec(session.self_idx as u32, scratch.add(pos));

    emit(b" event=", &mut pos);
    emit(mon_event_name(ev.event), &mut pos);

    emit(b" session=", &mut pos);
    if pos + 32 <= scratch_max {
        hex_render(session.session_id, 16, scratch.add(pos));
        pos += 32;
    }

    emit(b" epoch=", &mut pos);
    pos += fmt_u32_dec(session.epoch, scratch.add(pos));

    if !ev.anchor_id.is_null() {
        emit(b" anchor=", &mut pos);
        if pos + 16 <= scratch_max {
            hex_render(ev.anchor_id, 8, scratch.add(pos));
            pos += 16;
        }
    }
    if !ev.worker_id.is_null() {
        emit(b" worker=", &mut pos);
        if pos + 16 <= scratch_max {
            hex_render(ev.worker_id, 8, scratch.add(pos));
            pos += 16;
        }
    }
    if !ev.reason.is_empty() {
        emit(b" reason=", &mut pos);
        emit(ev.reason, &mut pos);
    }
    if !ev.status.is_empty() {
        emit(b" status=", &mut pos);
        emit(ev.status, &mut pos);
    }

    // Severity 3 = info; same as other [echo_anc]/[echo_wkr] lines.
    dev_log(sys, 3, scratch, pos);
    pos
}

/// Emit a `MON_SESSION event=class_report` line: the per-session
/// `declared_class` vs `achieved_class` pair required for
/// platform-replicated-state `transport_migratable` sessions
/// (monitor-protocol.md §Failover records). A session running below
/// its declared class MUST surface the degradation through this line
/// so a silent fall-back (budget miss, missing fence, encrypted
/// implicit-counter AEAD) is visible in production, not inferred.
///
/// `declared_cc` / `achieved_cc` are `CC_*` wire constants from
/// `contracts/net/session_ctrl.rs`.
pub unsafe fn dev_mon_session_class(
    sys: &SyscallTable,
    session: &MonSession,
    declared_cc: u8,
    achieved_cc: u8,
    scratch: *mut u8,
    scratch_max: usize,
) -> usize {
    if scratch_max < MON_SESSION_BUF_SIZE {
        return 0;
    }
    let mut pos = 0usize;
    let emit = |bytes: &[u8], pos: &mut usize| {
        let mut i = 0;
        while i < bytes.len() && *pos < scratch_max {
            *scratch.add(*pos) = bytes[i];
            *pos += 1;
            i += 1;
        }
    };

    emit(b"MON_SESSION mod=", &mut pos);
    pos += fmt_u32_dec(session.self_idx as u32, scratch.add(pos));
    emit(b" event=class_report session=", &mut pos);
    if pos + 32 <= scratch_max {
        hex_render(session.session_id, 16, scratch.add(pos));
        pos += 32;
    }
    emit(b" epoch=", &mut pos);
    pos += fmt_u32_dec(session.epoch, scratch.add(pos));
    emit(b" declared_class=", &mut pos);
    emit(mon_class_name(declared_cc), &mut pos);
    emit(b" achieved_class=", &mut pos);
    emit(mon_class_name(achieved_cc), &mut pos);

    dev_log(sys, 3, scratch, pos);
    pos
}

// ============================================================================
// Per-module telemetry counters (`[<mod>] tlm …`)
// ============================================================================
//
// Modules on a hot path (storage, ip, http, fat32, …) embed `TlmCounters`
// in their state and bump `bytes_in` / `bytes_out` at every data-flow seam
// and `bp_steps` whenever a step was held up by a full downstream channel
// (back-pressure). `idle_steps` is derived at end-of-step using
// `tlm_idle_if_unchanged` — a step counts as idle only when no bytes
// moved AND it wasn't a back-pressure step. The two counters are
// therefore mutually exclusive, so every step lands in exactly one of
// {data-moved, idle, back-pressured} buckets and the three add up to
// the steps taken. Once `period_ms` has passed on the clock since the last
// line, `dev_tlm_maybe_emit` formats a single line and resets the deltas:
//
//     [<mod>] tlm dt=<ms> rx=<bytes> tx=<bytes> idle=<steps> bp=<steps>
//
// A reader converts to bytes/sec by dividing by `dt / 1000`. The helper
// reads the clock when it is called; a caller arms a wake for the time the
// next line is due (`dev_wake_in`, or a cadence), since a module is not
// stepped for the clock alone. Deltas (not cumulative totals) avoid u32
// wraparound at sustained gigabit rates and make rate computation a single
// subtraction-free divide.
//
// Worst-case line length: tag (≤16 chars) + `" tlm "` + 5 fields × `field=4294967295`
// + 4 separators ≈ 90 chars. Callers should pass a 128-byte scratch buffer.

/// One-line emit budget for a `[<mod>] tlm …` line. Caller-allocated
/// scratch must be at least this long.
pub const TLM_LINE_BUF_SIZE: usize = 128;

/// Per-module hot-path counters. Modules embed this in state and bump
/// individual fields at data-flow points. `last_emit_ms` is the clock
/// reading (ms, wrapping) at which the previous line was emitted.
/// Initialise with `TlmCounters::new()`.
pub struct TlmCounters {
    pub bytes_in: u32,
    pub bytes_out: u32,
    pub idle_steps: u32,
    pub bp_steps: u32,
    pub last_emit_ms: u32,
}

impl TlmCounters {
    pub const fn new() -> Self {
        Self {
            bytes_in: 0,
            bytes_out: 0,
            idle_steps: 0,
            bp_steps: 0,
            last_emit_ms: 0,
        }
    }
}

impl Default for TlmCounters {
    fn default() -> Self {
        Self::new()
    }
}

/// Caller-side end-of-step idle accounting. Bumps `idle_steps` iff
/// the step moved no bytes and didn't bump `bp_steps`. Pass the
/// `bytes_in / bytes_out / bp_steps` snapshots taken at the top of
/// `module_step`. Keeps idle and bp mutually exclusive — without
/// this, a step that polled a full downstream channel was
/// double-counted as both back-pressured and idle (idle_steps and
/// bp_steps each → period_steps for a steady-state stalled module).
#[inline(always)]
pub fn tlm_idle_if_unchanged(tlm: &mut TlmCounters, rx_pre: u32, tx_pre: u32, bp_pre: u32) {
    if tlm.bytes_in == rx_pre && tlm.bytes_out == tx_pre && tlm.bp_steps == bp_pre {
        tlm.idle_steps = tlm.idle_steps.wrapping_add(1);
    }
}

/// If at least `period_ms` milliseconds have passed on the clock since the
/// last emit, format and emit a `[<prefix>] tlm dt=… rx=… tx=… idle=… bp=…`
/// line and reset the deltas. Returns the number of bytes written, or 0 if
/// nothing was emitted (not yet due) or the scratch buffer was too small.
///
/// `prefix` is the bracketed module tag without trailing space, e.g.
/// `b"[ip]"` or `b"[nvme]"`. `scratch` must point to at least
/// `TLM_LINE_BUF_SIZE` writable bytes. The caller arms a wake for the next
/// line ([`tlm_due_in_ms`] says when).
pub unsafe fn dev_tlm_maybe_emit(
    sys: &SyscallTable,
    prefix: &[u8],
    tlm: &mut TlmCounters,
    period_ms: u32,
    scratch: *mut u8,
    scratch_max: usize,
) -> usize {
    if scratch_max < TLM_LINE_BUF_SIZE {
        return 0;
    }
    let now_ms = dev_millis(sys) as u32;
    let dt = now_ms.wrapping_sub(tlm.last_emit_ms);
    if dt < period_ms {
        return 0;
    }

    let mut pos = 0usize;
    let emit = |bytes: &[u8], pos: &mut usize| {
        let mut i = 0;
        while i < bytes.len() && *pos < scratch_max {
            *scratch.add(*pos) = bytes[i];
            *pos += 1;
            i += 1;
        }
    };

    emit(prefix, &mut pos);
    emit(b" tlm dt=", &mut pos);
    pos += fmt_u32_dec(dt, scratch.add(pos));
    emit(b" rx=", &mut pos);
    pos += fmt_u32_dec(tlm.bytes_in, scratch.add(pos));
    emit(b" tx=", &mut pos);
    pos += fmt_u32_dec(tlm.bytes_out, scratch.add(pos));
    emit(b" idle=", &mut pos);
    pos += fmt_u32_dec(tlm.idle_steps, scratch.add(pos));
    emit(b" bp=", &mut pos);
    pos += fmt_u32_dec(tlm.bp_steps, scratch.add(pos));

    dev_log(sys, 3, scratch, pos);

    tlm.bytes_in = 0;
    tlm.bytes_out = 0;
    tlm.idle_steps = 0;
    tlm.bp_steps = 0;
    tlm.last_emit_ms = now_ms;
    pos
}

/// Milliseconds until [`dev_tlm_maybe_emit`] with `period_ms` is next due at
/// clock reading `now_ms` (0 when it is due now): what a caller arms its
/// wake with.
#[inline(always)]
pub fn tlm_due_in_ms(tlm: &TlmCounters, now_ms: u32, period_ms: u32) -> u32 {
    period_ms.saturating_sub(now_ms.wrapping_sub(tlm.last_emit_ms))
}
