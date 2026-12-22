//! Kernel log ring: one byte ring of whole lines, two consumers.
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
//!   sees a torn record or two records interleaved. Every record ends in a
//!   newline.
//! - **A drain hands out whole lines.** It copies up to the last newline that
//!   fits its buffer, so a reader that loses one buffer loses whole lines.
//! - **A slow consumer loses its own oldest lines, never another's.** The ring
//!   laps (`WhenBehind::Lap`): a record is written even when it overruns an
//!   active consumer, and that consumer, at its next drain, resumes at the
//!   first whole line the ring still holds. A serial console at 115200 baud
//!   therefore never makes the network consumer lose a line.
//! - **Loss is counted in lines.** The ring counts the lines offered to it;
//!   each consumer counts the lines it was given. When a consumer was lapped,
//!   attached late, or a record was refused, its next drain reports how many
//!   lines it will never see: offered − given − still pending. Each drain
//!   returns the lines lost since the last report, which the consumer prints
//!   as one marker line between lines.
//! - Both consumers are opt-in. An inactive consumer does not hold the
//!   producer back. With neither active the ring still records, so a consumer
//!   that arrives later, and `read_tail` in a panic handler, have history.
//!
//! # The boot hold
//!
//! The ring keeps its last `CAPACITY` bytes, and a consumer that attaches
//! from the backlog (`log_net` once its datagrams can leave, a console opened
//! after boot) may attach after the ring has wrapped past the lines boot said
//! once: instantiation, the readiness gates, the boot record. So the lines the
//! kernel logs from power-on until boot completes ([`close_hold`]) are also
//! kept, whole records only, in a hold of their own: a static part of
//! [`BOOT_HOLD`] bytes, extended by the boot plan by
//! `config::LOG_HOLD_PER_MODULE` per module instance ([`size_hold`]). A
//! consumer attaching from the backlog after the ring has wrapped past any of
//! them is given the hold first, then the ring from where the hold ends or
//! from its first whole line, the lines between counted as lost.

use super::ring::{DropUnit, Pushed, Ring, WhenBehind, WhenIdle};
use crate::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};
use crate::kernel::mem::table::Table;

/// Ring capacity, from the kernel's capacity profile
/// (`config::LOG_RING_CAPACITY`): a power of two, sized to cover early boot
/// until a consumer can reach its transport. On RP it is the silicon TOML's
/// `log_ring_kb`, since a host-class ring does not fit beside the state and
/// buffer arenas.
pub const CAPACITY: usize = crate::kernel::config::LOG_RING_CAPACITY;

/// Consumer slot of the local (platform-owned) drain.
const LOCAL: usize = 0;

/// Consumer slot of the net drain.
const NET: usize = 1;

/// The static part of the boot hold (`config::LOG_BOOT_HOLD`): the lines
/// logged before the boot plan can extend it.
pub const BOOT_HOLD: usize = crate::kernel::config::LOG_BOOT_HOLD;

/// The longest record the kernel's log formats (`log::ring_line`), newline
/// included. Every drain buffer is larger, so a whole line always fits.
pub const LINE_MAX: usize = 256;

/// Slots of the hold's extension where tables are static arrays (wasm): none,
/// since that profile extends nothing (`LOG_HOLD_PER_MODULE` is 0).
const HOLD_EXT_STATIC: usize = 0;

/// A log ring: one byte ring with a local and a net consumer, and the boot
/// hold. The kernel's is [`LOG`], which the functions of this module act on.
pub struct LogRing {
    ring: Ring<CAPACITY, 2>,
    /// The first records logged, `hold_len` bytes of them: ring positions
    /// `0..hold_len`. Bytes below [`BOOT_HOLD`] live here, the rest in
    /// `hold_ext`.
    hold: core::cell::UnsafeCell<[u8; BOOT_HOLD]>,
    hold_ext: Table<AtomicU8, HOLD_EXT_STATIC>,
    hold_len: AtomicU32,
    /// Whether the next record may join the hold: cleared for good by the
    /// first that does not fit, or by [`close_hold`], so the hold is always a
    /// prefix of the log.
    hold_open: AtomicBool,
    /// Lines offered to the ring since it was made: written, or refused.
    offered: AtomicU32,
    /// Bumped after a refused record is counted in `offered`.
    refusals: AtomicU32,
    /// Per consumer: the hold bytes it is to be given before the ring, and
    /// how many of them it has been.
    replay_end: [AtomicU32; 2],
    replay_sent: [AtomicU32; 2],
    /// Per consumer: lines it has been given, or was not owed (a consumer
    /// activated at the head is owed nothing before it).
    given: [AtomicU32; 2],
    /// Per consumer: lines it has been told it lost.
    reported: [AtomicU32; 2],
    /// Per consumer: the `refusals` it last accounted, and whether its next
    /// drain must account its loss (it attached from the backlog, or was
    /// lapped).
    seen_refusals: [AtomicU32; 2],
    recount: [AtomicBool; 2],
}

// SAFETY: hold bytes are written only under the ring's lock, at and past
// `hold_len`, before `hold_len` is published past them (Release); they are
// read only below a `hold_len` read with Acquire. Every other field is
// atomic or the ring's own.
unsafe impl Sync for LogRing {}

/// The kernel's log ring.
pub static LOG: LogRing = LogRing::new();

/// The modules draining the net side (`LOG_RING_DRAIN`), each owed a pass
/// when a line lands; [`NO_DRAINER`] in a free entry. Two: `log_net` and a
/// browser terminal may both drain.
static NET_DRAINERS: [AtomicU32; 2] = [const { AtomicU32::new(NO_DRAINER) }; 2];
const NO_DRAINER: u32 = u32::MAX;

/// How soon after a line lands its drainer is owed a pass: lines written
/// together leave in one drain, and an idle node's log costs no wake per
/// line.
const NET_DRAIN_LATENCY_US: u32 = 50_000;

/// `module_idx` drains the net side: it is owed a pass when a line lands.
/// A third drainer takes no entry; it still drains when stepped.
pub fn set_net_drainer(module_idx: u16) {
    let m = u32::from(module_idx);
    if NET_DRAINERS.iter().any(|d| d.load(Ordering::Relaxed) == m) {
        return;
    }
    for d in NET_DRAINERS.iter() {
        if d.compare_exchange(NO_DRAINER, m, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            return;
        }
    }
}

/// `module_idx` is leaving its slot: it drains nothing now.
pub fn forget_net_drainer(module_idx: u16) {
    for d in NET_DRAINERS.iter() {
        let _ = d.compare_exchange(
            u32::from(module_idx),
            NO_DRAINER,
            Ordering::Relaxed,
            Ordering::Relaxed,
        );
    }
}

/// A line landed: owe the net drainers a pass.
#[inline]
fn wake_net_drainer() {
    for d in NET_DRAINERS.iter() {
        let d = d.load(Ordering::Relaxed);
        if d != NO_DRAINER {
            crate::kernel::ipc::event::owe_pass_within(d as usize, NET_DRAIN_LATENCY_US);
        }
    }
}

impl Default for LogRing {
    fn default() -> Self {
        Self::new()
    }
}

/// Newlines in `bytes`.
#[inline]
fn lines_in(bytes: &[u8]) -> u32 {
    bytes.iter().fold(0, |n, &b| n + u32::from(b == b'\n'))
}

impl LogRing {
    /// An empty ring with both consumers inactive.
    pub const fn new() -> Self {
        Self {
            ring: Ring::new(WhenIdle::Retain, WhenBehind::Lap, DropUnit::Records),
            hold: core::cell::UnsafeCell::new([0; BOOT_HOLD]),
            hold_ext: crate::boot_table!(HOLD_EXT_STATIC, AtomicU8::new(0)),
            hold_len: AtomicU32::new(0),
            hold_open: AtomicBool::new(true),
            offered: AtomicU32::new(0),
            refusals: AtomicU32::new(0),
            replay_end: [const { AtomicU32::new(0) }; 2],
            replay_sent: [const { AtomicU32::new(0) }; 2],
            given: [const { AtomicU32::new(0) }; 2],
            reported: [const { AtomicU32::new(0) }; 2],
            seen_refusals: [const { AtomicU32::new(0) }; 2],
            recount: [const { AtomicBool::new(false) }; 2],
        }
    }

    /// Extend the boot hold by `bytes`, carved from the boot plan's zone.
    /// Only the first plan extends it, and only while it is open: a hold that
    /// already closed has nothing left to keep.
    ///
    /// # Safety
    /// Graph preparation: no drain reads the hold's extension yet beyond
    /// what is published, and no other core extends it.
    pub unsafe fn size_hold(&self, bytes: usize) {
        if bytes == 0 || !self.hold_open.load(Ordering::Acquire) || self.hold_ext.ceiling() > 0 {
            return;
        }
        // SAFETY: the caller's contract.
        if unsafe { self.hold_ext.reserve(bytes) }.is_ok() {
            let _ = self.hold_ext.grow(bytes);
        }
    }

    /// End the boot hold: boot is complete, and what follows is ordinary log.
    pub fn close_hold(&self) {
        self.hold_open.store(false, Ordering::Release);
    }

    /// The hold's capacity: its static part and its extension.
    fn hold_capacity(&self) -> usize {
        BOOT_HOLD + self.hold_ext.len()
    }

    #[inline]
    fn hold_byte(&self, i: usize) -> u8 {
        if i < BOOT_HOLD {
            // SAFETY: `i < BOOT_HOLD`; read below a published `hold_len`.
            unsafe { core::ptr::read_volatile(self.hold.get().cast::<u8>().add(i)) }
        } else {
            self.hold_ext[i - BOOT_HOLD].load(Ordering::Relaxed)
        }
    }

    /// Activate the local consumer at the head: it is owed nothing logged
    /// before. Called by the platform runtime once the local sink can accept
    /// bytes without stalling (at boot for a UART, whose FIFO hardware always
    /// drains). Idempotent.
    pub fn activate_local(&self) {
        if self.ring.is_active(LOCAL) {
            return;
        }
        let held = self.ring.lock();
        if self.ring.activate(&held, LOCAL, |head| head) {
            self.reset_slot(LOCAL, self.offered.load(Ordering::Relaxed));
        }
    }

    /// Activate the local consumer **with** its backlog: the boot log first,
    /// for a console opened after the board booted. Idempotent once active.
    pub fn activate_local_from_backlog(&self) {
        self.activate_from_backlog(LOCAL);
    }

    /// Deactivate the local consumer.
    pub fn disable_local(&self) {
        self.ring.deactivate(&self.ring.lock(), LOCAL);
    }

    /// Whether anything reads the ring: the local console or the net side.
    pub fn has_reader(&self) -> bool {
        self.ring.is_active(LOCAL) || self.ring.is_active(NET)
    }

    /// Publish one record: a whole log line, or the whole of what one caller
    /// writes at once. Non-blocking. A record overrunning an active consumer
    /// laps it.
    #[inline]
    pub fn push_record(&self, bytes: &[u8]) {
        let pushed = self
            .ring
            .push_then(bytes.len(), |i| bytes[i], |pos| self.written(pos, bytes));
        self.after_push(pushed, bytes);
    }

    /// Publish one record only if some active consumer keeps a quarter of
    /// the ring free after it ([`Ring::try_push_then`]), so a producer that
    /// fills the ring as fast as its fastest consumer drains never crowds out
    /// the kernel's own records. A refusal is counted as lost lines.
    pub fn try_push_record(&self, bytes: &[u8]) -> Pushed {
        let pushed = self.ring.try_push_then(
            bytes.len(),
            CAPACITY / 4,
            |i| bytes[i],
            |pos| self.written(pos, bytes),
        );
        self.after_push(pushed, bytes);
        pushed
    }

    /// Under the ring's lock: count a written record's lines and keep it in
    /// the hold.
    fn written(&self, pos: u32, bytes: &[u8]) {
        self.offered.fetch_add(lines_in(bytes), Ordering::Relaxed);
        self.hold_record(pos, bytes);
    }

    /// A refused record's lines are offered and lost: counted, then the
    /// refusal published, so a drain that sees it sees the count.
    fn after_push(&self, pushed: Pushed, bytes: &[u8]) {
        if matches!(pushed, Pushed::Written | Pushed::Unread) {
            wake_net_drainer();
        }
        if matches!(pushed, Pushed::Dropped | Pushed::NoConsumer) {
            self.offered.fetch_add(lines_in(bytes), Ordering::Relaxed);
            self.refusals.fetch_add(1, Ordering::Release);
        }
    }

    /// Keep a record just published at ring position `pos` in the boot hold,
    /// if the hold is still the whole log so far and has room for it. Under
    /// the ring's lock.
    fn hold_record(&self, pos: u32, bytes: &[u8]) {
        if !self.hold_open.load(Ordering::Relaxed) {
            return;
        }
        let len = self.hold_len.load(Ordering::Relaxed) as usize;
        if pos as usize != len || len + bytes.len() > self.hold_capacity() {
            self.hold_open.store(false, Ordering::Relaxed);
            return;
        }
        let base = self.hold.get().cast::<u8>();
        for (i, &b) in bytes.iter().enumerate() {
            let at = len + i;
            if at < BOOT_HOLD {
                // SAFETY: `at < BOOT_HOLD`; past `hold_len`, so no reader
                // looks here until the store below publishes it.
                unsafe { core::ptr::write_volatile(base.add(at), b) };
            } else {
                self.hold_ext[at - BOOT_HOLD].store(b, Ordering::Relaxed);
            }
        }
        self.hold_len
            .store((len + bytes.len()) as u32, Ordering::Release);
    }

    /// Start `slot`'s accounting: `given` lines it is taken to have had.
    fn reset_slot(&self, slot: usize, given: u32) {
        self.given[slot].store(given, Ordering::Relaxed);
        self.reported[slot].store(0, Ordering::Relaxed);
        self.seen_refusals[slot].store(self.refusals.load(Ordering::Acquire), Ordering::Relaxed);
        self.recount[slot].store(false, Ordering::Relaxed);
    }

    /// Activate `slot` from the backlog, unless it is active already: its
    /// tail at the oldest whole line the ring holds, or, when the ring has
    /// wrapped past any of the boot hold, the hold first and the ring from
    /// where the hold ends (or from its first whole line). It is owed every
    /// line logged, so the lines it will not get are counted as lost.
    fn activate_from_backlog(&self, slot: usize) {
        if self.ring.is_active(slot) {
            return;
        }
        let held = self.ring.lock();
        let mut replay = 0u32;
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
            self.backlog_tail(head)
        });
        if activated {
            self.replay_end[slot].store(replay, Ordering::Relaxed);
            self.replay_sent[slot].store(0, Ordering::Relaxed);
            self.reset_slot(slot, 0);
            self.recount[slot].store(true, Ordering::Relaxed);
        }
    }

    /// Drain `slot` into `out`: the boot hold it is owed first, then the
    /// ring, whole lines only. Returns `(bytes, lines lost since the last
    /// report)`.
    fn drain_slot(&self, slot: usize, out: &mut [u8]) -> (usize, u32) {
        let end = self.replay_end[slot].load(Ordering::Relaxed);
        let sent = self.replay_sent[slot].load(Ordering::Relaxed);
        if sent < end {
            let avail = core::cmp::min((end - sent) as usize, out.len());
            let mut n = avail;
            // Whole lines: up to the last newline that fits.
            while n > 0 && self.hold_byte(sent as usize + n - 1) != b'\n' {
                n -= 1;
            }
            if n == 0 {
                n = avail;
            }
            for (i, o) in out[..n].iter_mut().enumerate() {
                *o = self.hold_byte(sent as usize + i);
            }
            self.replay_sent[slot].store(sent + n as u32, Ordering::Relaxed);
            self.given[slot].fetch_add(lines_in(&out[..n]), Ordering::Relaxed);
            return (n, 0);
        }
        let held = self.ring.lock();
        if self.ring.lapped(&held, slot) {
            // Lines this consumer had not read were overwritten: resume at
            // the first whole line the ring still holds.
            let head = self.ring.head();
            self.ring.set_tail(slot, self.backlog_tail(head));
            self.recount[slot].store(true, Ordering::Relaxed);
        }
        let n = self.ring.drain_bytes_held(&held, slot, out, |tail, avail| {
            let mut n = avail;
            while n > 0 && self.ring.byte_at(tail.wrapping_add(n as u32 - 1)) != b'\n' {
                n -= 1;
            }
            if n == 0 {
                avail
            } else {
                n
            }
        });
        self.given[slot].fetch_add(lines_in(&out[..n]), Ordering::Relaxed);
        let refusals = self.refusals.load(Ordering::Acquire);
        let refused = refusals != self.seen_refusals[slot].load(Ordering::Relaxed);
        if !(refused || self.recount[slot].load(Ordering::Relaxed)) {
            return (n, 0);
        }
        self.seen_refusals[slot].store(refusals, Ordering::Relaxed);
        self.recount[slot].store(false, Ordering::Relaxed);
        // Lines it still has coming: the ring from its tail to the head.
        let tail = self.ring.tail(slot);
        let head = self.ring.head();
        let mut pending = 0u32;
        let mut pos = tail;
        while pos != head {
            if self.ring.byte_at(pos) == b'\n' {
                pending += 1;
            }
            pos = pos.wrapping_add(1);
        }
        let lost = self
            .offered
            .load(Ordering::Relaxed)
            .wrapping_sub(self.given[slot].load(Ordering::Relaxed))
            .wrapping_sub(pending);
        drop(held);
        // A count that went backwards is a race with a refusal not yet
        // offered; the next refusal recounts.
        let before = self.reported[slot].load(Ordering::Relaxed);
        if (lost as i32) <= (before as i32) {
            return (n, 0);
        }
        self.reported[slot].store(lost, Ordering::Relaxed);
        (n, lost - before)
    }

    /// Drain for the local (platform-owned) debug transport: `(bytes, lines
    /// lost since the last report)`. Advances the local tail only.
    pub fn drain_local(&self, out: &mut [u8]) -> (usize, u32) {
        if !self.ring.is_active(LOCAL) {
            return (0, 0);
        }
        self.drain_slot(LOCAL, out)
    }

    /// Drain for the net-side consumer (`LOG_RING_DRAIN` syscall): `(bytes,
    /// lines lost since the last report)`. Advances the net tail only.
    ///
    /// The first call activates the net consumer from the backlog, so what
    /// accumulated before the consumer could reach its transport is
    /// delivered first. `log_net` drains only once its datagrams can leave,
    /// so it attaches then; until then it holds nothing back.
    pub fn drain_net(&self, out: &mut [u8]) -> (usize, u32) {
        self.activate_from_backlog(NET);
        self.drain_slot(NET, out)
    }

    /// The oldest whole line a backlog replay or a lapped consumer should
    /// start at, given `head`.
    ///
    /// The ring retains its last `CAPACITY` bytes, and that boundary falls
    /// wherever the producer happened to be, almost always inside a record.
    /// So the tail advances past the first newline in the retained span, and
    /// the replay begins at the first whole line. Before the first wrap the
    /// span starts at the very first byte ever logged, a record start.
    fn backlog_tail(&self, head: u32) -> u32 {
        let retained = core::cmp::min(head as usize, CAPACITY);
        let start = head.wrapping_sub(retained as u32);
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

    /// Snapshot the most recent `out.len()` bytes of ring history into `out`
    /// without advancing any tail. Returns the number of bytes copied.
    ///
    /// For panic and exception handlers that dump the tail of the log beside
    /// fault state. It reads the buffer directly: no locks, no allocation, no
    /// scheduler dependency. A concurrent producer may leave it slightly
    /// torn; it cannot corrupt memory.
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

const _: () = assert!(LINE_MAX < CAPACITY / 4, "a whole line fits the reserve");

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

/// [`LogRing::has_reader`] on the kernel's ring, [`LOG`].
pub fn has_reader() -> bool {
    LOG.has_reader()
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
pub fn drain_local(out: &mut [u8]) -> (usize, u32) {
    LOG.drain_local(out)
}

/// [`LogRing::drain_net`] on the kernel's ring, [`LOG`].
pub fn drain_net(out: &mut [u8]) -> (usize, u32) {
    LOG.drain_net(out)
}

/// [`LogRing::size_hold`] on the kernel's ring, [`LOG`]: the boot plan's
/// extension for `modules` instances.
///
/// # Safety
/// As [`LogRing::size_hold`].
pub unsafe fn size_hold(modules: usize) {
    // SAFETY: the caller's contract.
    unsafe { LOG.size_hold(modules.saturating_mul(crate::kernel::config::LOG_HOLD_PER_MODULE)) }
}

/// [`LogRing::close_hold`] on the kernel's ring, [`LOG`].
pub fn close_hold() {
    LOG.close_hold()
}

/// [`LogRing::read_tail`] on the kernel's ring, [`LOG`].
pub fn read_tail(out: &mut [u8]) -> usize {
    LOG.read_tail(out)
}
