//! Platform-runtime debug drain.
//!
//! Owns the local-transport debug path: drains `kernel::sys::log_ring` into a
//! board-provided `DebugTx` sink. Does **not** live in kernel — the
//! kernel owns `log_ring` and nothing transport-specific. This module is
//! a platform-runtime sibling, imported by platform entry points.
//!
//! The drain reads from the ring's local tail via `log_ring::drain_local`.
//! The net-side `LOG_RING_DRAIN` syscall uses an independent tail, so
//! both consumers see the same byte stream without contending for it.
//!
//! # Relationship to the emergency crash path
//!
//! This is the **normal-runtime** path. Panic / exception handlers do not
//! use it: they dump a snapshot of `log_ring` via
//! [`kernel::sys::log_ring::read_tail`] over a platform-owned blocking
//! transport (raw UART on bcm2712, RTT / RAM breadcrumbs on rp, etc.)
//! that bypasses the scheduler entirely.
//!
//! # Backpressure policy
//!
//! The drain owns one staging buffer plus `(pending_len, pending_off)`.
//! Each call to [`DebugDrain::poll`] performs at most two writes to the
//! sink:
//!
//! 1. If a pending tail exists, call `write()` once on its remaining
//!    bytes. If the sink short-writes, the offset advances and the poll
//!    returns without draining fresh bytes from the ring.
//! 2. If there is no pending tail (either none existed, or step 1
//!    cleared it), drain at most one fresh chunk from `log_ring` and
//!    call `write()` once on it. Any short-write is staged as the new
//!    pending tail. When this consumer lost lines since the last chunk
//!    (it was lapped, or a record was refused), the chunk opens with a gap
//!    marker (`[log] <n> lines lost`), so a reader sees where its log has a
//!    hole, and carries the ring's next lines after it.
//!
//! There is no inner retry loop, no wall-time spin budget, and the
//! producer is never blocked. If the sink stays stalled, the ring laps this
//! consumer: it loses its own oldest lines, counted, and no other
//! consumer's.
//!
//! # Staging buffer sizing
//!
//! The staging size is supplied as a const generic so each platform can
//! pick a size matched to its transport's natural chunk:
//!
//! - **bcm2712**: `DebugDrain<1024>` — UART FIFO + tight tick cadence.
//! - **rp**: `DebugDrain<320>` — a marker and one whole line; tighter SRAM.
//!
//! The staging buffer sits entirely inside the drain struct; place the
//! static in `.bss` via `static mut` or a suitable lock pattern on the
//! board side.
use crate::kernel::sys::log_ring;
/// Write raw bytes to a local debug transport.
///
/// # Semantics
///
/// - Non-allocating, non-blocking (normal-runtime paths only).
/// - May short-write: returns the number of bytes actually accepted.
///   Blocking sinks simply return `bytes.len()`; async/enqueue sinks
///   return whatever their underlying queue accepted.
/// - Not usable from panic / exception context: emergency crash output
///   goes through a platform-owned blocking path, not through this
///   trait.
pub trait DebugTx {
    fn write(&mut self, bytes: &[u8]) -> usize;
}
/// A sink that discards everything. Use on boards with no local debug
/// transport; paired with a running drain, the local tail still advances
/// and the ring does not fill on the local side.
pub struct NullTx;
impl DebugTx for NullTx {
    #[inline]
    fn write(&mut self, bytes: &[u8]) -> usize {
        bytes.len()
    }
}
/// Drains `kernel::sys::log_ring` into a [`DebugTx`] sink with single-tail
/// staging. See module docs for the backpressure policy.
pub struct DebugDrain<const N: usize> {
    staging: [u8; N],
    pending_len: u16,
    pending_off: u16,
}
impl<const N: usize> DebugDrain<N> {
    pub const fn new() -> Self {
        const {
            assert!(
                N > MARK_MAX + log_ring::LINE_MAX && N <= u16::MAX as usize,
                "staging size out of range: a marker and a whole line must fit"
            );
        }
        Self {
            staging: [0; N],
            pending_len: 0,
            pending_off: 0,
        }
    }
    /// Perform one drain poll. Idempotent when there is nothing to do.
    ///
    /// Caller supplies the sink so the drain state can be static and
    /// distinct from the sink's own state (which often needs a different
    /// lifetime, e.g. a board-held UART handle).
    pub fn poll<T: DebugTx + ?Sized>(&mut self, sink: &mut T) {
        if self.pending_len > 0 {
            let start = self.pending_off as usize;
            let end = self.pending_len as usize;
            let written = sink.write(&self.staging[start..end]);
            let new_off = start + written;
            if new_off < end {
                self.pending_off = new_off as u16;
                return;
            }
            self.pending_len = 0;
            self.pending_off = 0;
        }
        // The gap marker heads the chunk rather than replacing it: a ring
        // that drops on every poll (a writer retrying a refused record)
        // would otherwise get markers and never a byte of its log, and the
        // refusals would never end.
        let (got, lost) = log_ring::drain_local(&mut self.staging[MARK_MAX..]);
        if got == 0 && lost == 0 {
            return;
        }
        let mark = if lost > 0 {
            gap_marker(&mut self.staging[..MARK_MAX], lost)
        } else {
            0
        };
        // The marker goes immediately before the lines it precedes.
        self.staging.copy_within(MARK_MAX..MARK_MAX + got, mark);
        let n = mark + got;
        let written = sink.write(&self.staging[..n]);
        if written < n {
            self.pending_len = n as u16;
            self.pending_off = written as u16;
        }
    }
    /// Bytes currently staged but not yet accepted by the sink. Useful
    /// for telemetry / heartbeat.
    #[inline]
    pub fn pending(&self) -> usize {
        (self.pending_len - self.pending_off) as usize
    }
    /// Discard any bytes staged but not yet accepted by the sink. Called
    /// by the platform runtime when the sink goes offline (e.g. USB CDC
    /// host detaches) so the next attach does not replay pre-detach
    /// bytes as if they were current.
    #[inline]
    pub fn reset(&mut self) {
        self.pending_len = 0;
        self.pending_off = 0;
    }
}
/// Room the gap marker takes at the head of a chunk.
const MARK_MAX: usize = 32;

/// Write `[log] <n> lines lost\r\n` into `out` (truncated to it): the bytes
/// written.
fn gap_marker(out: &mut [u8], dropped: u32) -> usize {
    let mut digits = [0u8; 10];
    let mut k = digits.len();
    let mut v = dropped;
    loop {
        k -= 1;
        digits[k] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    let parts: [&[u8]; 3] = [b"[log] ", &digits[k..], b" lines lost\r\n"];
    let mut n = 0;
    for part in parts {
        for &b in part {
            if n == out.len() {
                return n;
            }
            out[n] = b;
            n += 1;
        }
    }
    n
}

impl<const N: usize> Default for DebugDrain<N> {
    fn default() -> Self {
        Self::new()
    }
}
