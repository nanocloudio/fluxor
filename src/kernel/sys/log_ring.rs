//! Kernel log ring — multi-consumer byte buffer for opt-in log forwarding.
//!
//! The kernel's `log::Log` backend pushes formatted records here. Two
//! consumers drain the ring with independent tails, so neither steals
//! bytes from the other:
//!
//! - **Local drain**: `platform::debug::DebugDrain` calls [`drain_local`]
//!   and writes to a board-owned sink (UART on bcm2712, USB CDC on rp).
//! - **Net drain**: `log_net` consumes via the `LOG_RING_DRAIN` syscall,
//!   which calls [`drain_net`].
//!
//! # Semantics
//!
//! - Any context on any core produces, through [`push_record`] alone, and a
//!   record is published whole or not at all (`super::ring`): a drain never
//!   sees a torn record or two records interleaved. Both consumers observe the
//!   same byte stream in the same order; advancing one tail does not affect
//!   the other.
//! - On overflow the **new** record is dropped whole and each consumer it
//!   would overrun counts its bytes. Each consumer reads its own counter via
//!   `take_dropped_local` / `take_dropped_net` and can surface a gap marker.
//!   Bytes already queued are preserved.
//! - Both consumers are opt-in. The net consumer activates on its first
//!   `drain_net` call; the local consumer activates when the platform
//!   runtime calls [`activate_local`] (typically at boot for a sink
//!   whose FIFO is always drained by hardware, or on connect for a
//!   sink that stalls until a host is attached). An inactive consumer
//!   does not participate in the overflow check — the producer is
//!   never back-pressured by a sink that is not yet ready. With neither
//!   active the ring still records, so a consumer that arrives later, and
//!   `read_tail` in a panic handler, have history to read.
//!
//! # The boot hold
//!
//! The ring keeps the last `CAPACITY` bytes, and a consumer that attaches
//! from the backlog (`log_net` once its endpoint is bound, a console opened
//! after boot) may attach after the ring has wrapped past the lines boot
//! said once: instantiation, the readiness gates, the boot record. So the
//! first [`BOOT_HOLD`] bytes the kernel logs are also kept, whole records
//! only, in a hold of their own. A consumer attaching from the backlog after
//! the ring has wrapped past any of them is given the hold first, then the
//! ring from where the hold ends, or, when the ring has lost bytes beyond
//! the hold too, from its first whole record, those lost bytes counted in
//! the consumer's dropped bytes once the hold is sent, so its gap marker
//! falls where the gap is.
//!
//! # Why drop-new rather than overwrite
//!
//! Overwrite-on-full would require the producer to mutate consumer tail
//! pointers, which a consumer on another core reads without the lock.
//! Drop-new leaves every tail to its consumer.

use super::ring::{DropUnit, Pushed, Ring, WhenIdle};
use crate::arch::atomic::{AtomicBool, AtomicU32, Ordering};

/// Ring capacity, from the kernel's capacity profile
/// (`config::LOG_RING_CAPACITY`): a power of two, sized to cover early boot
/// until a consumer can reach its transport. On RP it is the silicon TOML's
/// `log_ring_kb`, since a host-class ring does not fit beside the state and
/// buffer arenas.
///
/// The ring is also the size of the replay burst a consumer gets when it
/// attaches, since the whole retained span is sent at once. A network
/// collector's socket buffer drops the oldest datagrams of a burst first, and
/// those are the records the replay exists to deliver. So a larger ring
/// delivers fewer early records, not more, until the replay is paced.
pub const CAPACITY: usize = crate::kernel::config::LOG_RING_CAPACITY;

/// Consumer slot of the local (platform-owned) drain.
const LOCAL: usize = 0;

/// Consumer slot of the net drain.
const NET: usize = 1;

/// The boot hold's size (`config::LOG_BOOT_HOLD`): the first bytes logged,
/// kept for a consumer that attaches after the ring has wrapped past them.
pub const BOOT_HOLD: usize = crate::kernel::config::LOG_BOOT_HOLD;

/// A log ring: one byte ring with a local and a net consumer, and the boot
/// hold. The kernel's is [`LOG`], which the functions of this module act on.
pub struct LogRing {
    ring: Ring<CAPACITY, 2>,
    /// The first records logged, `hold_len` bytes of them: ring positions
    /// `0..hold_len`.
    hold: core::cell::UnsafeCell<[u8; BOOT_HOLD]>,
    hold_len: AtomicU32,
    /// Whether the next record may join the hold: cleared for good by the
    /// first that does not fit, so the hold is always a prefix of the log.
    hold_open: AtomicBool,
    /// Per consumer: the hold bytes it is to be given before the ring, and
    /// how many of them it has been.
    replay_end: [AtomicU32; 2],
    replay_sent: [AtomicU32; 2],
    /// Per consumer: ring bytes lost between the hold and where its tail
    /// starts, counted as dropped once the hold is sent.
    gap: [AtomicU32; 2],
}

// SAFETY: hold bytes are written only under the ring's lock, at and past
// `hold_len`, before `hold_len` is published past them (Release); they are
// read only below a `hold_len` read with Acquire. Every other field is
// atomic or the ring's own.
unsafe impl Sync for LogRing {}

/// The kernel's log ring.
pub static LOG: LogRing = LogRing::new();

impl Default for LogRing {
    fn default() -> Self {
        Self::new()
    }
}

impl LogRing {
    /// An empty ring with both consumers inactive.
    pub const fn new() -> Self {
        Self {
            ring: Ring::new(WhenIdle::Retain, DropUnit::Bytes),
            hold: core::cell::UnsafeCell::new([0; BOOT_HOLD]),
            hold_len: AtomicU32::new(0),
            hold_open: AtomicBool::new(true),
            replay_end: [const { AtomicU32::new(0) }; 2],
            replay_sent: [const { AtomicU32::new(0) }; 2],
            gap: [const { AtomicU32::new(0) }; 2],
        }
    }

    /// Activate the local consumer. Called by the platform runtime once the
    /// local-transport sink can accept bytes without stalling — at boot for
    /// transports whose FIFO is always drained by hardware (a UART line
    /// with no listener still clocks bits out), and on host-attach for
    /// transports that stall without a reader (USB CDC).
    ///
    /// On the false→true transition the local tail is seeded to the current
    /// HEAD, so the consumer starts from "now" and any backlog that built
    /// up while it was inactive is skipped (the producer cannot have
    /// back-pressured on it while the flag was false). Idempotent on
    /// subsequent calls.
    pub fn activate_local(&self) {
        if !self.ring.is_active(LOCAL) {
            self.ring.activate(&self.ring.lock(), LOCAL, |head| head);
        }
    }

    /// Activate the local consumer **with** its backlog.
    ///
    /// As [`activate_local`], but the tail is seeded to the oldest byte the ring
    /// still holds rather than to `HEAD`, so whatever accumulated before a
    /// reader arrived is delivered first. For a console that is opened after
    /// the board booted, that is the boot log — which is the part a person
    /// opening the console is usually looking for. Idempotent once active.
    ///
    /// The ring only ever holds the last `CAPACITY` bytes: with no consumer
    /// active the producer overwrites freely, so the backlog is bounded by the
    /// ring and the boot hold, not by how long the board has been up.
    pub fn activate_local_from_backlog(&self) {
        self.activate_from_backlog(LOCAL);
    }

    /// Deactivate the local consumer.
    pub fn disable_local(&self) {
        self.ring.deactivate(&self.ring.lock(), LOCAL);
    }

    /// Publish one record: a whole log line, or the whole of what one caller
    /// writes at once. Non-blocking. A record that would overrun an active
    /// consumer is dropped whole and counted in that consumer's dropped bytes.
    #[inline]
    pub fn push_record(&self, bytes: &[u8]) {
        let _ = self.ring.push_then(
            bytes.len(),
            |i| bytes[i],
            |pos| self.hold_record(pos, bytes),
        );
    }

    /// Publish one record only if every active consumer keeps a quarter of
    /// the ring free after it ([`Ring::try_push_then`]), so a producer that fills
    /// the ring as fast as it drains never crowds out the kernel's own
    /// records. A refusal is counted in the dropped bytes of each consumer it
    /// would have crowded, as a drop is.
    pub fn try_push_record(&self, bytes: &[u8]) -> Pushed {
        self.ring.try_push_then(
            bytes.len(),
            CAPACITY / 4,
            |i| bytes[i],
            |pos| self.hold_record(pos, bytes),
        )
    }

    /// Keep a record just published at ring position `pos` in the boot hold,
    /// if the hold is still the whole log so far and has room for it. Under
    /// the ring's lock.
    fn hold_record(&self, pos: u32, bytes: &[u8]) {
        if !self.hold_open.load(Ordering::Relaxed) {
            return;
        }
        let len = self.hold_len.load(Ordering::Relaxed);
        if pos != len || len as usize + bytes.len() > BOOT_HOLD {
            self.hold_open.store(false, Ordering::Relaxed);
            return;
        }
        let base = self.hold.get().cast::<u8>();
        for (i, &b) in bytes.iter().enumerate() {
            // SAFETY: `len + i < BOOT_HOLD`; past `hold_len`, so no reader
            // looks here until the store below publishes it.
            unsafe { core::ptr::write_volatile(base.add(len as usize + i), b) };
        }
        self.hold_len
            .store(len + bytes.len() as u32, Ordering::Release);
    }

    /// Activate `slot` from the backlog, unless it is active already: its
    /// tail at the oldest whole record the ring holds, or, when the ring has
    /// wrapped past any of the boot hold, the hold first and the ring from
    /// where the hold ends (or from its first whole record, the bytes
    /// between counted as dropped once the hold is sent).
    fn activate_from_backlog(&self, slot: usize) {
        if self.ring.is_active(slot) {
            return;
        }
        let held = self.ring.lock();
        let (mut replay, mut gap) = (0u32, 0u32);
        let activated = self.ring.activate(&held, slot, |head| {
            let hold_len = self.hold_len.load(Ordering::Acquire);
            if head as usize <= CAPACITY || hold_len == 0 {
                return self.backlog_tail(head);
            }
            replay = hold_len;
            // The hold ends on a record boundary: where the ring still holds
            // it, the ring resumes exactly there.
            if head.wrapping_sub(CAPACITY as u32) <= hold_len {
                return hold_len;
            }
            let tail = self.backlog_tail(head);
            gap = tail.wrapping_sub(hold_len);
            tail
        });
        if activated {
            self.replay_end[slot].store(replay, Ordering::Relaxed);
            self.replay_sent[slot].store(0, Ordering::Relaxed);
            self.gap[slot].store(gap, Ordering::Relaxed);
        }
    }

    /// Drain `slot`: the boot hold it is owed first, then its gap counted,
    /// then the ring.
    fn drain_slot(&self, slot: usize, out: &mut [u8]) -> usize {
        let end = self.replay_end[slot].load(Ordering::Relaxed);
        let sent = self.replay_sent[slot].load(Ordering::Relaxed);
        if sent < end {
            let n = core::cmp::min((end - sent) as usize, out.len());
            let base = self.hold.get().cast::<u8>().cast_const();
            for (i, o) in out[..n].iter_mut().enumerate() {
                // SAFETY: below `end`, a `hold_len` read with Acquire.
                *o = unsafe { core::ptr::read_volatile(base.add(sent as usize + i)) };
            }
            self.replay_sent[slot].store(sent + n as u32, Ordering::Relaxed);
            return n;
        }
        let gap = self.gap[slot].swap(0, Ordering::Relaxed);
        if gap > 0 {
            self.ring.count_dropped(slot, gap);
        }
        self.ring.drain_bytes(slot, out)
    }

    /// Drain for the local (platform-owned) debug transport. Advances the
    /// local tail only.
    pub fn drain_local(&self, out: &mut [u8]) -> usize {
        if !self.ring.is_active(LOCAL) {
            return 0;
        }
        self.drain_slot(LOCAL, out)
    }

    /// Drain for the net-side consumer (`LOG_RING_DRAIN` syscall). Advances
    /// the net tail only.
    ///
    /// The first call activates the net consumer and seeds its tail to the
    /// OLDEST byte the ring still holds, not to `HEAD`, so the backlog that
    /// accumulated before the consumer could reach its transport is
    /// delivered first. This is [`activate_local_from_backlog`]'s rule on
    /// the net tail, for the same reason.
    ///
    /// It matters more here than for a console, because the net consumer
    /// cannot start early even in principle: `log_net` forwards nothing
    /// until its endpoint is bound, and binding waits on DHCP. Seeding to
    /// `HEAD` would discard exactly the window nothing else can see —
    /// instantiation, and any refusal during it — on a board whose only
    /// other transport is a serial line that may not be attached.
    ///
    /// The replay is bounded by the ring and the boot hold rather than by
    /// how long the board took to get an address.
    pub fn drain_net(&self, out: &mut [u8]) -> usize {
        self.activate_from_backlog(NET);
        self.drain_slot(NET, out)
    }

    /// The oldest byte a backlog replay should start at, given `head`.
    ///
    /// The ring retains its last `CAPACITY` bytes, and that boundary falls
    /// wherever the producer happened to be — almost always inside a record.
    /// Starting exactly there emits a fragment as if it were a line: the
    /// first thing a reader sees is a truncated record with its tag missing,
    /// which reads as corruption and, worse, can partially match a pattern
    /// someone is grepping for.
    ///
    /// So the tail advances past the first newline in the retained span, and
    /// the replay begins at the first WHOLE record. If the span holds no
    /// newline at all there is no record boundary to find and the raw tail
    /// stands, which is the best available answer rather than dropping the
    /// backlog entirely.
    fn backlog_tail(&self, head: u32) -> u32 {
        let retained = core::cmp::min(head as usize, CAPACITY);
        let start = head.wrapping_sub(retained as u32);
        // Only a WRAPPED ring can open mid-record. Before the first wrap the
        // span starts at the very first byte ever logged, which is a record
        // start by construction — skipping there would throw away a whole
        // valid record, and if the log so far is one line it would throw
        // away all of it.
        if (head as usize) <= CAPACITY {
            return start;
        }
        for i in 0..retained {
            if self.ring.byte_at(start.wrapping_add(i as u32)) == b'\n' {
                return start.wrapping_add(i as u32 + 1);
            }
        }
        start
    }

    /// Atomically read and clear the local-tail dropped-byte counter.
    pub fn take_dropped_local(&self) -> u32 {
        self.ring.take_dropped(LOCAL)
    }

    /// Atomically read and clear the net-tail dropped-byte counter.
    pub fn take_dropped_net(&self) -> u32 {
        self.ring.take_dropped(NET)
    }

    /// Snapshot the most recent `out.len()` bytes of ring history into `out`
    /// without advancing the tail. Returns the number of bytes copied.
    ///
    /// Intended for panic / exception handlers that want to dump the tail of
    /// the log alongside fault state. Unlike `drain`, this does not consume
    /// bytes and does not cooperate with the consumers — it reads the
    /// underlying buffer directly. Safe to call from any context: no locks,
    /// no allocation, no scheduler dependency.
    ///
    /// If the producer has emitted fewer bytes than `out.len()` since boot,
    /// only that many bytes are copied. If more than `CAPACITY` bytes have
    /// been written, at most `CAPACITY` bytes are available (the oldest are
    /// overwritten by normal ring rotation). A concurrent producer racing
    /// with this call may yield slightly truncated or partially-updated
    /// bytes; the call will not corrupt memory.
    pub fn read_tail(&self, out: &mut [u8]) -> usize {
        let head = self.ring.head();
        let history = core::cmp::min(head as usize, CAPACITY);
        let n = core::cmp::min(out.len(), history);
        let start = head.wrapping_sub(n as u32);
        for (i, o) in out[..n].iter_mut().enumerate() {
            *o = self.ring.byte_at(start.wrapping_add(i as u32));
        }
        n
    }
}

/// [`LogRing::activate_local`] on the kernel's ring, [`LOG`].
pub fn activate_local() {
    LOG.activate_local()
}

/// [`LogRing::activate_local_from_backlog`] on the kernel's ring, [`LOG`].
pub fn activate_local_from_backlog() {
    LOG.activate_local_from_backlog()
}

/// [`LogRing::disable_local`] on the kernel's ring, [`LOG`].
pub fn disable_local() {
    LOG.disable_local()
}

/// [`LogRing::push_record`] on the kernel's ring, [`LOG`].
#[inline]
pub fn push_record(bytes: &[u8]) {
    LOG.push_record(bytes)
}

/// [`LogRing::try_push_record`] on the kernel's ring, [`LOG`].
pub fn try_push_record(bytes: &[u8]) -> Pushed {
    LOG.try_push_record(bytes)
}

/// [`LogRing::drain_local`] on the kernel's ring, [`LOG`].
pub fn drain_local(out: &mut [u8]) -> usize {
    LOG.drain_local(out)
}

/// [`LogRing::drain_net`] on the kernel's ring, [`LOG`].
pub fn drain_net(out: &mut [u8]) -> usize {
    LOG.drain_net(out)
}

/// [`LogRing::take_dropped_local`] on the kernel's ring, [`LOG`].
pub fn take_dropped_local() -> u32 {
    LOG.take_dropped_local()
}

/// [`LogRing::take_dropped_net`] on the kernel's ring, [`LOG`].
pub fn take_dropped_net() -> u32 {
    LOG.take_dropped_net()
}

/// [`LogRing::read_tail`] on the kernel's ring, [`LOG`].
pub fn read_tail(out: &mut [u8]) -> usize {
    LOG.read_tail(out)
}
