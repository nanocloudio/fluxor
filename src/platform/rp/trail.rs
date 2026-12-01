//! Where each core last was: a record per core that says which core stopped
//! when the liveness watchdog resets the node, and where.
//!
//! Core 0 feeds the watchdog only while both cores pass, so a reset follows
//! both from core 0 being stuck and from core 1 having stopped. Neither
//! leaves a log behind: the log ring does not survive the reset, and the USB
//! console stops with core 0's loop. So each core records, as it goes, the
//! last point of its loop it reached, what the point names (a module, a
//! generation, the lock's holder), and the microsecond clock, in a record in
//! RAM.
//!
//! The records are read in two places:
//!
//! - **Core 0, live.** When core 0 has not been able to feed the watchdog
//!   for [`STALL_REPORT_US`] because core 1 is not passing, it logs both
//!   records while the console still runs ([`report_stalled`]).
//! - **The boot after a wedge.** The boot that finds the watchdog's reset,
//!   just before it goes to BOOTSEL, copies both records into the always-on
//!   power manager's scratch registers ([`preserve`]): RAM survives the
//!   watchdog's reset but not the BOOTSEL round trip and the reflash that
//!   follows. The next boot logs the copy and clears it
//!   ([`report_preserved`]). The core whose last mark is seconds older than
//!   the other's is the one that stopped, and its point says where.
//!
//! A mark is a few stores to RAM and takes no lock, so it is safe on every
//! path it records, the lock between the cores included.

use crate::platform::rp::regs::{read32, write32};

/// The points of a core's loop a mark records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Point {
    /// The top of the core's domain loop; `aux` is its pass count.
    Loop = 1,
    /// A module step begins; `aux` is the module.
    Step = 2,
    /// The module step returned; `aux` is the module.
    Stepped = 3,
    /// The core waits for an event or an interrupt; on core 1 `aux` is 1
    /// when it waits with its interrupts masked (a call to core 0), which
    /// only an event from core 0 ends.
    Wait = 4,
    /// The wait returned.
    Woke = 5,
    /// The core parks in RAM for a quiesce; `aux` is the generation.
    Park = 6,
    /// The park returned.
    Unparked = 7,
    /// The lock between the cores was held by the other core and this core
    /// spins for it; `aux` is the holder's word.
    LockSpin = 8,
    /// The spin ended with the lock taken.
    LockTaken = 9,
    /// Core 1 posted a primary-core call and waits for its answer; `aux` is
    /// the calling module.
    Delegate = 10,
    /// The call was answered; `aux` is the answer.
    Delegated = 11,
    /// Core 0 serves the calls core 1 posted.
    Serve = 12,
    /// Core 0 served them.
    Served = 13,
    /// Core 0 waits for core 1 to park before it takes XIP away.
    XipPark = 14,
    /// Core 0 runs the operation with XIP away; `aux` is 1 for one that
    /// empties the cache.
    XipOp = 15,
    /// XIP is back; `aux` is 1 when core 1 was parked for it.
    XipDone = 16,
    /// Core 0 waits for core 1 to park for a structural change.
    Quiesce = 17,
    /// Core 0 services the USB device stack.
    Usb = 18,
}

impl Point {
    fn name(code: u32) -> &'static str {
        match code {
            1 => "loop",
            2 => "step",
            3 => "stepped",
            4 => "wait",
            5 => "woke",
            6 => "park",
            7 => "unparked",
            8 => "lock_spin",
            9 => "lock_taken",
            10 => "delegate",
            11 => "delegated",
            12 => "serve",
            13 => "served",
            14 => "xip_park",
            15 => "xip_op",
            16 => "xip_done",
            17 => "quiesce",
            18 => "usb",
            _ => "none",
        }
    }
}

/// How long core 0 goes without feeding the watchdog for core 1's sake
/// before it logs the records: a quarter of the watchdog's timeout, so the
/// line leaves over USB well before the reset.
pub const STALL_REPORT_US: u32 = crate::platform::rp::watchdog::TIMEOUT_US / 4;

/// Cores with a record.
const CORES: usize = 2;

/// One core's record, in RAM.
#[repr(C)]
struct Record {
    /// The last [`Point`].
    point: u32,
    /// What the point names.
    aux: u32,
    /// The monotonic clock's low word at the mark, in microseconds.
    at_us: u32,
    /// The clock at the core's last beat: core 1's wake interrupt, core 0's
    /// feed of the watchdog.
    beat_us: u32,
    /// The point and aux ([`pack`]) the core last had to spin for the lock
    /// from.
    spun_from: u32,
}

/// A record as read back, from RAM or from the preserved copy.
#[derive(Clone, Copy)]
struct Seen {
    point: u32,
    aux: u32,
    at_us: u32,
    beat_us: u32,
    spun_from: u32,
}

/// Both records. In `.uninit`, so the watchdog's reset leaves them for the
/// boot that preserves them; [`reset`] gives them their first value.
#[link_section = ".uninit.FLUXOR_TRAIL"]
static mut TRAIL: core::mem::MaybeUninit<[Record; CORES]> = core::mem::MaybeUninit::uninit();

/// [`VALID_WORD`] once [`reset`] has run: the records hold a boot's marks,
/// not what RAM held at power-on.
#[link_section = ".uninit.FLUXOR_TRAIL_VALID"]
static mut VALID: core::mem::MaybeUninit<u32> = core::mem::MaybeUninit::uninit();

/// "FXTR".
const VALID_WORD: u32 = 0x4658_5452;

#[inline(always)]
fn record(core: usize) -> *mut Record {
    // SAFETY: a static of `CORES` records; the index is masked into it.
    unsafe { ((&raw mut TRAIL) as *mut Record).add(core & (CORES - 1)) }
}

#[inline(always)]
fn now_us() -> u32 {
    crate::platform::rp::timer::alarm::now_raw_lo()
}

/// A point and its aux in one word: the point in the low byte.
#[inline(always)]
fn pack(point: u32, aux: u32) -> u32 {
    (point & 0xFF) | aux << 8
}

/// Record that the calling core reached `point`.
#[inline(never)]
pub fn mark(point: Point, aux: u32) {
    mark_on(crate::platform::chip::core_id(), point, aux);
}

/// [`mark`] for a caller that knows its core.
#[inline(always)]
pub fn mark_on(core: usize, point: Point, aux: u32) {
    let r = record(core);
    // SAFETY: each core writes only its own record; the other core and the
    // boot that preserves them only read it.
    unsafe {
        core::ptr::write_volatile(&raw mut (*r).point, point as u32);
        core::ptr::write_volatile(&raw mut (*r).aux, aux);
        core::ptr::write_volatile(&raw mut (*r).at_us, now_us());
    }
}

/// Record the calling core's beat: core 1's wake interrupt, core 0's feed.
#[inline(always)]
pub fn beat(core: usize) {
    // SAFETY: as `mark_on`.
    unsafe { core::ptr::write_volatile(&raw mut (*record(core)).beat_us, now_us()) };
}

/// Core `core` starts to spin for the lock between the cores, which the
/// word `holder` holds: the point it spins from is kept beside the mark.
#[inline(always)]
pub fn lock_spin(core: usize, holder: u32) {
    let r = record(core);
    // SAFETY: as `mark_on`.
    unsafe {
        let from = pack(
            core::ptr::read_volatile(&raw const (*r).point),
            core::ptr::read_volatile(&raw const (*r).aux),
        );
        core::ptr::write_volatile(&raw mut (*r).spun_from, from);
    }
    mark_on(core, Point::LockSpin, holder);
}

/// Core `core`'s spin for the lock between the cores ended with it taken.
#[inline(always)]
pub fn lock_taken(core: usize) {
    mark_on(core, Point::LockTaken, 0);
}

/// Start both records afresh. Core 0 at boot, before core 1 is launched.
pub fn reset() {
    let now = now_us();
    for core in 0..CORES {
        // SAFETY: core 0 alone runs.
        unsafe {
            core::ptr::write_volatile(
                record(core),
                Record {
                    point: 0,
                    aux: 0,
                    at_us: now,
                    beat_us: now,
                    spun_from: 0,
                },
            );
        }
    }
    // SAFETY: as above.
    unsafe { core::ptr::write_volatile((&raw mut VALID) as *mut u32, VALID_WORD) };
}

/// Core `core`'s record, from RAM.
fn read(core: usize) -> Seen {
    let r = record(core);
    // SAFETY: a record of the static; reads only.
    unsafe {
        Seen {
            point: core::ptr::read_volatile(&raw const (*r).point),
            aux: core::ptr::read_volatile(&raw const (*r).aux),
            at_us: core::ptr::read_volatile(&raw const (*r).at_us),
            beat_us: core::ptr::read_volatile(&raw const (*r).beat_us),
            spun_from: core::ptr::read_volatile(&raw const (*r).spun_from),
        }
    }
}

// ── The preserved copy ───────────────────────────────────────────────────
//
// POWMAN `SCRATCH0`-`SCRATCH7` (RP2350 datasheet, power manager registers,
// offsets 0xb0-0xcc): always-on registers that keep their value through
// every reset short of a power-on or brown-out, the BOOTSEL round trip and
// a reflash included, and that the bootrom leaves alone. They take a plain
// 32-bit write. Four words a core: the point and aux packed, the last
// mark's clock, the beat's clock, and the point the last spin for the lock
// came from under a tag in the top byte.

/// POWMAN `SCRATCH0`.
const POWMAN_SCRATCH: usize = 0x4010_00B0;

/// The tag in a preserved copy's fourth word: "T" with the core in bit 0.
const COPY_TAG: u32 = 0x54 << 24;
const COPY_TAG_MASK: u32 = 0xFE << 24;

fn copy_word(core: usize, i: usize) -> usize {
    POWMAN_SCRATCH + (core * 4 + i) * 4
}

/// Copy both records where the BOOTSEL round trip keeps them. The boot that
/// found the watchdog's reset, before it goes to BOOTSEL; a no-op when RAM
/// does not hold a boot's records.
pub fn preserve() {
    // SAFETY: the marker static; a read.
    if unsafe { core::ptr::read_volatile((&raw const VALID) as *const u32) } != VALID_WORD {
        return;
    }
    for core in 0..CORES {
        let s = read(core);
        // SAFETY: POWMAN scratch registers, which nothing else uses.
        unsafe {
            write32(copy_word(core, 0), pack(s.point, s.aux));
            write32(copy_word(core, 1), s.at_us);
            write32(copy_word(core, 2), s.beat_us);
            write32(
                copy_word(core, 3),
                COPY_TAG | (core as u32) << 24 | (s.spun_from & 0x00FF_FFFF),
            );
        }
    }
}

/// The preserved copy of core `core`'s record, if there is one.
fn preserved(core: usize) -> Option<Seen> {
    // SAFETY: POWMAN scratch registers; reads only.
    let w = |i| unsafe { read32(copy_word(core, i)) };
    let tagged = w(3);
    (tagged & COPY_TAG_MASK == COPY_TAG && (tagged >> 24) & 1 == core as u32).then(|| Seen {
        point: w(0) & 0xFF,
        aux: w(0) >> 8,
        at_us: w(1),
        beat_us: w(2),
        spun_from: tagged & 0x00FF_FFFF,
    })
}

/// At boot: log the copy a wedged boot's successor preserved, and clear it.
pub fn report_preserved() {
    let (Some(a), Some(b)) = (preserved(0), preserved(1)) else {
        return;
    };
    // Ages from the later of the two last marks: the clock may have wrapped
    // between them, so the later is the one the other is behind.
    let now = if b.at_us.wrapping_sub(a.at_us) <= i32::MAX as u32 {
        b.at_us
    } else {
        a.at_us
    };
    crate::error!(
        "[trail] the wedged boot: {} {}",
        Shown {
            core: 0,
            seen: a,
            now
        },
        Shown {
            core: 1,
            seen: b,
            now
        }
    );
    for i in 0..CORES * 4 {
        // SAFETY: as `preserve`.
        unsafe { write32(POWMAN_SCRATCH + i * 4, 0) };
    }
}

/// The name of a primary-core call's state, as
/// `domains::primary_call_state` answers it.
fn call_name(state: u32) -> &'static str {
    match state {
        0 => "none",
        1 => "posted",
        2 => "serving",
        3 => "answered",
        _ => "?",
    }
}

/// Core 0, while core 1 is not passing and is not parked for it: log both
/// records and where core 1's call to core 0 is, before the watchdog runs
/// out. A call `answered` beside a core 1 in `wait/1` is a core 1 that was
/// answered and never woke for it.
pub fn report_stalled() {
    let now = now_us();
    crate::error!(
        "[trail] core 1 is not passing: {} {} call={}",
        Shown {
            core: 0,
            seen: read(0),
            now
        },
        Shown {
            core: 1,
            seen: read(1),
            now
        },
        call_name(crate::kernel::exec::domains::primary_call_state(1))
    );
}

/// Core 0, when core 1 has waited [`STALL_REPORT_US`] on a call to core 0
/// that core 0 has not answered: log both records. Core 1 counts as live
/// while it waits, so the watchdog never names this.
pub fn report_unserved() {
    let now = now_us();
    crate::error!(
        "[trail] core 1 waits on a call core 0 has not answered: {} {} call={}",
        Shown {
            core: 0,
            seen: read(0),
            now
        },
        Shown {
            core: 1,
            seen: read(1),
            now
        },
        call_name(crate::kernel::exec::domains::primary_call_state(1))
    );
}

/// One core's record as a log line's fields, its times as microseconds
/// before `now`.
struct Shown {
    core: usize,
    seen: Seen,
    now: u32,
}

impl core::fmt::Display for Shown {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let s = &self.seen;
        let ago = |t: u32| self.now.wrapping_sub(t);
        write!(
            f,
            "core{}={}/{} {}us ago beat={}us ago",
            self.core,
            Point::name(s.point),
            s.aux,
            ago(s.at_us),
            ago(s.beat_us),
        )?;
        if s.spun_from != 0 {
            write!(
                f,
                " spun_from={}/{}",
                Point::name(s.spun_from & 0xFF),
                s.spun_from >> 8
            )?;
        }
        Ok(())
    }
}
