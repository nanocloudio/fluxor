//! Holds and armed wakes: what the hardware a node drives asks of a sleep.
//!
//! A **hold** keeps islands running. It sits on something the kernel
//! already tracks: a hardware handle a module minted (a pin, a bus, a
//! claimed block, a DMA channel), an interrupt line a module bound, or one
//! of the kernel's own services (its console, its clock calibration). The
//! target maps each **block class** (the contract a handle is of, the block
//! a claim or a line names, a service's name) to the islands it needs while
//! held and the islands its events wake from (`[[power.blocks]]`); a class
//! the target maps nothing for needs, and wakes from, every island.
//!
//! - A module's handle holds its class's needs from its open to its close,
//!   unless the module's manifest says `holds = "dynamic"`: then it holds
//!   only around its use ([`hold`], the `POWER_HOLD` op), and, unless it
//!   also says `reinit = true`, the islands of its needs that lose state.
//! - An **armed** source (an edge watched on a pin, a bound line) puts its
//!   class's wakes into the statement, and the domain's tick into its
//!   latency bound: an event is owed a pass within a tick.
//! - Every hold ends with what it sits on: a handle's close, the module's
//!   fault, restart, teardown or finish ([`release_module`]).
//!
//! The table changes rarely (an open, a close, an explicit hold); each
//! change recomputes the per-core masks the quiet statement reads, under a
//! lock that masks interrupts, so a service may hold or release from an
//! interrupt handler. A change rings the cores: a core inside a sleep
//! selects again under the new holds.

use super::Islands;
use crate::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use crate::kernel::exec::scheduler::{ModuleId, NO_MODULE};
use crate::kernel::workload::bitmask::MODULE_MASK_WORDS;

/// The cores holds are kept for.
const CORES: usize = super::MAX_CORES;

/// Holds and armed sources the node keeps at once: handles of hardware,
/// bound lines, watched pins and the kernel's services together.
pub const MAX_ENTRIES: usize = 64;

pub use fluxor_contracts::power::point::ClockNeed;
pub use fluxor_contracts::power::Block;

/// A class the target maps nothing for: it needs every island, and its
/// events may sit on any.
pub const UNMAPPED: Block = Block {
    needs: Islands::ALL,
    wakes: Islands::ALL,
    period_us: 0,
    follows: Islands::ALL,
    min_hz: 0,
};

/// The target's entry for block class `class` (`[[power.blocks]]`); none
/// where it maps none.
pub fn mapped(class: &str) -> Option<Block> {
    use crate::kernel::config::facts::{BLOCKS, BLOCK_CLASSES};
    fluxor_contracts::power::block_of(BLOCK_CLASSES, BLOCKS, class)
}

/// What block class `class` asks of a sleep: the target's entry, or every
/// island the ladder names where it has none.
pub fn block(class: &str) -> Block {
    let all = Islands::first(usize::from(crate::kernel::config::facts::LADDER.islands));
    let b = mapped(class).unwrap_or(UNMAPPED);
    Block {
        needs: Islands(b.needs.0 & all.0),
        wakes: Islands(b.wakes.0 & all.0),
        period_us: b.period_us,
        follows: Islands(b.follows.0 & all.0),
        min_hz: b.min_hz,
    }
}

/// [`Key::Source`] ids of bound interrupt lines: `LINE_SOURCES | line`.
pub const LINE_SOURCES: u32 = 1 << 31;
/// [`Key::Source`] ids of watched pins: `PIN_SOURCES | pin`.
pub const PIN_SOURCES: u32 = 1 << 30;

/// What an entry sits on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    /// A hardware handle, by its handle word.
    Handle(i32),
    /// A source whose events wake a module: a bound interrupt line, a
    /// watched pin; by a number its provider gives it (the line, the watch).
    Source(u32),
    /// A kernel service, by the index its caller gives it.
    Service(u8),
    /// A board wake input an operating state armed, by its index in the
    /// board's inputs.
    Input(u8),
}

/// The kernel's own services that hold, by their index in
/// `fluxor_contracts::power::SERVICES`. The watchdog's feed and the
/// heartbeat hold nothing: each is a deadline its class's islands own
/// (`super::owned_in`).
pub mod service {
    /// The console on the device bus.
    pub const CONSOLE_BUS: u8 = 0;
    /// The console on the serial line.
    pub const CONSOLE_SERIAL: u8 = 1;
    /// The clock calibration's window.
    pub const CLOCK_CALIBRATE: u8 = 2;
    /// A debug probe's standing request that the switched core stay
    /// powered: held while the probe asks it, so no state that powers the
    /// core off is selected under a probe.
    pub const DEBUG_PROBE: u8 = 5;

    /// The block class each service holds through, by index.
    pub const CLASSES: &[&str] = fluxor_contracts::power::SERVICES;
}

/// One hold or source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub key: Key,
    /// The module it is held for; [`NO_MODULE`] for a kernel service.
    pub owner: ModuleId,
    /// The core whose domains step the owner.
    pub core: u8,
    /// Its class's islands.
    pub block: Block,
    /// The islands held whatever the count: from open to close.
    pub base: Islands,
    /// Explicit holds on top of `base`: each holds `block.needs`.
    pub count: u16,
    /// Its events wake the owner: `block.wakes` are in the statement.
    pub armed: bool,
    /// The latency an armed source owes its events, µs.
    pub latency_us: u32,
    /// The owner re-initialises after a state lost what its hardware held.
    pub reinit: bool,
    /// The owner holds only around use (`holds = "dynamic"`): its clock
    /// need counts only while `count` is above 0.
    pub dynamic: bool,
}

impl Entry {
    /// Whether it holds the operating point now: from open to close, or
    /// for a dynamic holder while explicitly held.
    pub const fn in_use(&self) -> bool {
        !self.dynamic || self.count > 0
    }

    /// The islands it holds now.
    pub const fn held(&self) -> Islands {
        if self.count > 0 {
            self.base.union(self.block.needs)
        } else {
            self.base
        }
    }
}

/// What a core's statement reads from the table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Summary {
    /// The islands held for the core's owners.
    pub holds: Islands,
    /// The islands its armed sources wake from.
    pub wakes: Islands,
    /// The least latency its armed sources owe; [`super::UNBOUNDED_US`]
    /// with none armed.
    pub latency_us: u32,
    /// Its armed sources: a wake slot each in a state that counts them.
    pub wake_slots: u8,
}

impl Summary {
    /// Nothing held, nothing armed.
    pub const NONE: Self = Self {
        holds: Islands::NONE,
        wakes: Islands::NONE,
        latency_us: super::UNBOUNDED_US,
        wake_slots: 0,
    };
}

/// The holds and sources of a node, and what each core's statement reads
/// from them. Pure over its own state, so the rules are host-testable; the
/// kernel keeps one ([`TABLE`]).
pub struct Table {
    entries: [Option<Entry>; MAX_ENTRIES],
    /// The owners the operating state released, a bit each: their entries
    /// hold nothing and arm nothing while it lasts.
    released: [u64; MODULE_MASK_WORDS],
}

impl Default for Table {
    fn default() -> Self {
        Self::new()
    }
}

/// Why a table refuses a change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// Every entry is in use.
    Full,
    /// No entry sits on the key, or it is another owner's.
    NotFound,
    /// A release with no explicit hold to release.
    NotHeld,
}

impl Table {
    /// An empty table.
    pub const fn new() -> Self {
        Self {
            entries: [None; MAX_ENTRIES],
            released: [0; MODULE_MASK_WORDS],
        }
    }

    fn find(&self, key: Key) -> Option<usize> {
        self.entries
            .iter()
            .position(|e| e.is_some_and(|e| e.key == key))
    }

    /// Add `entry`, or replace the entry on its key.
    pub fn insert(&mut self, entry: Entry) -> Result<(), Refused> {
        let at = match self.find(entry.key) {
            Some(i) => i,
            None => self
                .entries
                .iter()
                .position(Option::is_none)
                .ok_or(Refused::Full)?,
        };
        self.entries[at] = Some(entry);
        Ok(())
    }

    /// Drop the entry on `key`; what it held ends.
    pub fn remove(&mut self, key: Key) -> Option<Entry> {
        let i = self.find(key)?;
        self.entries[i].take()
    }

    /// The entry on `key`.
    pub fn get(&self, key: Key) -> Option<&Entry> {
        self.find(key).and_then(|i| self.entries[i].as_ref())
    }

    /// One explicit hold more (`on`) or fewer on `key`, for `owner`. The
    /// count after.
    pub fn hold(&mut self, key: Key, owner: ModuleId, on: bool) -> Result<u16, Refused> {
        let i = self.find(key).ok_or(Refused::NotFound)?;
        let Some(e) = self.entries[i].as_mut() else {
            return Err(Refused::NotFound);
        };
        if e.owner != owner {
            return Err(Refused::NotFound);
        }
        if on {
            e.count = e.count.saturating_add(1);
        } else if e.count == 0 {
            return Err(Refused::NotHeld);
        } else {
            e.count -= 1;
        }
        Ok(e.count)
    }

    /// Release `owners` (a bit each), and only them: their entries stay,
    /// holding and arming nothing until they are released no longer.
    pub fn set_released(&mut self, owners: [u64; MODULE_MASK_WORDS]) {
        self.released = owners;
    }

    fn is_released(&self, owner: ModuleId) -> bool {
        let m = usize::from(owner);
        owner != NO_MODULE
            && self
                .released
                .get(m / 64)
                .is_some_and(|w| w & (1 << (m % 64)) != 0)
    }

    /// Drop every entry `owner` holds: its fault, restart, teardown or
    /// finish. How many there were.
    pub fn release_owner(&mut self, owner: ModuleId) -> usize {
        let mut n = 0;
        for e in self.entries.iter_mut() {
            if e.is_some_and(|e| e.owner == owner) {
                *e = None;
                n += 1;
            }
        }
        n
    }

    /// Drop every entry.
    pub fn clear(&mut self) {
        self.entries = [None; MAX_ENTRIES];
        self.released = [0; MODULE_MASK_WORDS];
    }

    /// What core `core`'s statement reads: holds of every core (islands
    /// are shared, and no core's state may stop one another core's driver
    /// holds), and this core's armed wakes and their least latency.
    pub fn summary(&self, core: u8) -> Summary {
        let mut s = Summary::NONE;
        for e in self.entries.iter().flatten() {
            if self.is_released(e.owner) {
                continue;
            }
            s.holds = s.holds.union(e.held());
            if e.armed && e.core == core {
                s.wakes = s.wakes.union(e.block.wakes);
                s.latency_us = s.latency_us.min(e.latency_us);
                s.wake_slots = s.wake_slots.saturating_add(1);
            }
        }
        s
    }

    /// The owners whose hardware lost what it held in a state that stopped
    /// `lost` (islands that lose state): each owner with `reinit` whose
    /// unheld entry needs one of them, once, through `f`.
    pub fn lost(&self, lost: Islands, mut f: impl FnMut(ModuleId)) {
        if lost.is_empty() {
            return;
        }
        let mut seen: [ModuleId; MAX_ENTRIES] = [NO_MODULE; MAX_ENTRIES];
        let mut n = 0;
        for e in self.entries.iter().flatten() {
            if e.owner == NO_MODULE || !e.reinit || !e.block.needs.intersects(lost) {
                continue;
            }
            if e.held().intersects(lost) {
                continue;
            }
            if seen[..n].contains(&e.owner) {
                continue;
            }
            seen[n] = e.owner;
            n += 1;
            f(e.owner);
        }
    }

    /// What the holders of blocks whose timing follows `disturbed` (the
    /// islands a switch of operating point changes) need of the clock: each
    /// owner's need by `need_of` (its `min_clock_hz`) and the block's own
    /// minimum (`Block::min_hz`), folded. An owner's `graph::CLOCK_FIXED` is
    /// fixed, and so is hardware for which neither states a minimum: it
    /// keeps the point it runs at.
    pub fn clock_need(&self, disturbed: Islands, need_of: impl Fn(ModuleId) -> u32) -> ClockNeed {
        let mut need = ClockNeed::NONE;
        for e in self.entries.iter().flatten() {
            if self.is_released(e.owner) || !e.in_use() || !e.block.follows.intersects(disturbed) {
                continue;
            }
            let hz = if e.owner == NO_MODULE {
                0
            } else {
                need_of(e.owner)
            };
            let least = e.block.min_hz;
            need = need.merge(ClockNeed::at_least(least));
            need = need.merge(match hz {
                fluxor_contracts::graph::CLOCK_FIXED => ClockNeed::FIXED,
                0 if least == 0 => ClockNeed::FIXED,
                0 => ClockNeed::NONE,
                hz => ClockNeed::at_least(hz),
            });
        }
        need
    }

    /// Entries in use.
    pub fn len(&self) -> usize {
        self.entries.iter().flatten().count()
    }

    /// Whether no entry is in use.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The islands an owner's handle holds from its open: every need of a
/// module that holds by instance; for one that holds dynamically, the needs
/// that lose state unless it re-initialises after losing them.
pub const fn base_holds(
    block: Block,
    dynamic: bool,
    reinit: bool,
    loses_state: Islands,
) -> Islands {
    if !dynamic {
        block.needs
    } else if reinit {
        Islands::NONE
    } else {
        Islands(block.needs.0 & loses_state.0)
    }
}

// ── The node's table ─────────────────────────────────────────────────────

struct Locked {
    lock: AtomicBool,
    table: core::cell::UnsafeCell<Table>,
}

// SAFETY: `table` is reached only under `lock` with interrupts masked.
unsafe impl Sync for Locked {}

static TABLE: Locked = Locked {
    lock: AtomicBool::new(false),
    table: core::cell::UnsafeCell::new(Table::new()),
};

/// Per core: what its statement reads, recomputed on every change.
static HOLDS: [AtomicU64; CORES] = [const { AtomicU64::new(0) }; CORES];
static WAKES: [AtomicU64; CORES] = [const { AtomicU64::new(0) }; CORES];
static LATENCY: [AtomicU32; CORES] = [const { AtomicU32::new(super::UNBOUNDED_US) }; CORES];
static SLOTS: [AtomicU32; CORES] = [const { AtomicU32::new(0) }; CORES];

/// Run `f` on the node's table under its lock, interrupts masked, then
/// publish each core's summary and ring the cores when `f` changed it.
fn with_table<R>(f: impl FnOnce(&mut Table) -> R) -> R {
    let hal = crate::kernel::sys::hal::is_initialised();
    let masked = hal.then(crate::kernel::sys::hal::disable_interrupts);
    while TABLE
        .lock
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    // SAFETY: the lock is held and this core's interrupts are masked.
    let table = unsafe { &mut *TABLE.table.get() };
    let r = f(table);
    let mut changed = false;
    for core in 0..CORES {
        let s = table.summary(core as u8);
        changed |= HOLDS[core].swap(s.holds.0, Ordering::SeqCst) != s.holds.0;
        changed |= WAKES[core].swap(s.wakes.0, Ordering::SeqCst) != s.wakes.0;
        changed |= LATENCY[core].swap(s.latency_us, Ordering::SeqCst) != s.latency_us;
        let slots = u32::from(s.wake_slots);
        changed |= SLOTS[core].swap(slots, Ordering::SeqCst) != slots;
    }
    TABLE.lock.store(false, Ordering::Release);
    if let Some(state) = masked {
        crate::kernel::sys::hal::restore_interrupts(state);
    }
    if changed {
        super::wake();
    }
    r
}

/// What core `core`'s statement reads now.
pub fn summary(core: usize) -> Summary {
    let c = core.min(CORES - 1);
    let mut holds = 0u64;
    for h in HOLDS.iter() {
        holds |= h.load(Ordering::SeqCst);
    }
    Summary {
        holds: Islands(holds),
        wakes: Islands(WAKES[c].load(Ordering::SeqCst)),
        latency_us: LATENCY[c].load(Ordering::SeqCst),
        wake_slots: SLOTS[c].load(Ordering::SeqCst) as u8,
    }
}

/// A module entry on `key` of class `class`, held from now as its manifest
/// says, armed or not.
fn module_entry(key: Key, owner: ModuleId, class: &str, armed: bool) -> Entry {
    let block = block(class);
    let (dynamic, reinit) = crate::kernel::exec::scheduler::module_power_facts(usize::from(owner));
    let d = crate::kernel::exec::scheduler::module_domain(usize::from(owner));
    Entry {
        key,
        owner,
        core: super::core_of(usize::from(owner)) as u8,
        block,
        base: base_holds(
            block,
            dynamic,
            reinit,
            crate::kernel::config::facts::LADDER.loses_state,
        ),
        count: 0,
        armed,
        latency_us: crate::kernel::exec::scheduler::domain_tick_us(usize::from(d)),
        reinit: dynamic && reinit,
        dynamic,
    }
}

/// A hardware handle `handle` of class `class` was minted for `owner`: it
/// holds from now until [`closed`].
pub fn opened(handle: i32, owner: ModuleId, class: &str) {
    if owner == NO_MODULE {
        return;
    }
    let e = module_entry(Key::Handle(handle), owner, class, false);
    if with_table(|t| t.insert(e)).is_err() {
        crate::warn!("[power] hold table full; handle {handle:#x} holds nothing");
    }
}

/// Hardware handle `handle` closed: what it held ends.
pub fn closed(handle: i32) {
    with_table(|t| {
        t.remove(Key::Handle(handle));
    });
}

/// `POWER_HOLD`: one explicit hold more (`on`) or fewer on `handle`, for
/// the calling module. The count after, or the answer refusing it.
pub fn hold(handle: i32, owner: ModuleId, on: bool) -> i32 {
    use crate::kernel::sys::answer;
    match with_table(|t| t.hold(Key::Handle(handle), owner, on)) {
        Ok(n) => i32::from(n),
        Err(Refused::NotFound) => answer::BAD_HANDLE,
        Err(_) => answer::INVALID,
    }
}

/// Source `id` of class `class` wakes `owner` from now (`armed`), or no
/// longer: a watched pin, a bound line. An armed source holds as a handle
/// of its class does.
pub fn source(id: u32, owner: ModuleId, class: &str, armed: bool) {
    if !armed {
        with_table(|t| {
            t.remove(Key::Source(id));
        });
        return;
    }
    if owner == NO_MODULE {
        return;
    }
    let mut e = module_entry(Key::Source(id), owner, class, true);
    match declared_wake(usize::from(owner), class) {
        Some(latency_us) => e.latency_us = latency_us,
        None => {
            crate::warn!(
                "[power] module {owner} armed {class} undeclared; it holds, and wakes nothing"
            );
            e.armed = false;
        }
    }
    if with_table(|t| t.insert(e)).is_err() {
        crate::warn!("[power] hold table full; source {id:#x} is not counted");
    }
}

/// The wake module `slot` declares for class `class`, with the latency it
/// owes the class's events (0 declared: its domain tick); none when it
/// declares no such wake, so an armed source of it holds without waking.
pub fn declared_wake(slot: usize, class: &str) -> Option<u32> {
    let w = crate::kernel::exec::scheduler::module_wake_source(
        slot,
        fluxor_contracts::graph::name_hash(class.as_bytes()),
    )?;
    if w.latency_us != 0 {
        return Some(w.latency_us);
    }
    let d = crate::kernel::exec::scheduler::module_domain(slot);
    Some(crate::kernel::exec::scheduler::domain_tick_us(usize::from(
        d,
    )))
}

/// Kernel service `which` ([`service`]) holds its class (`on`) or not.
/// Interrupt-safe: the cores are rung when the holds change.
pub fn hold_service(which: u8, on: bool) {
    let Some(class) = service::CLASSES.get(usize::from(which)) else {
        return;
    };
    let key = Key::Service(which);
    if !on {
        with_table(|t| {
            t.remove(key);
        });
        return;
    }
    let b = block(class);
    let e = Entry {
        key,
        owner: NO_MODULE,
        core: 0,
        block: b,
        base: b.needs,
        count: 0,
        armed: false,
        latency_us: super::UNBOUNDED_US,
        reinit: false,
        dynamic: false,
    };
    let _ = with_table(|t| t.insert(e));
}

/// The operating state released `owners` (a bit each; none to end it):
/// what they hold and arm stops counting until it ends.
pub fn release_owners(owners: [u64; MODULE_MASK_WORDS]) {
    with_table(|t| t.set_released(owners));
}

/// Board wake input `index`, of block class `class`, armed (`on`) or not
/// by the operating state: its events wake core 0 within `latency_us`.
pub fn board_input(index: u8, class: &str, on: bool) {
    let key = Key::Input(index);
    if !on {
        with_table(|t| {
            t.remove(key);
        });
        return;
    }
    let e = Entry {
        key,
        owner: NO_MODULE,
        core: 0,
        block: block(class),
        base: Islands::NONE,
        count: 0,
        armed: true,
        latency_us: super::UNBOUNDED_US,
        reinit: false,
        dynamic: false,
    };
    if with_table(|t| t.insert(e)).is_err() {
        crate::warn!("[power] hold table full; board input {index} is not armed");
    }
}

/// What the chip's clock holders need of the operating point: the fold
/// ([`Table::clock_need`]) over the blocks whose timing follows an island
/// the current point's switch disturbs, each owner's need its
/// `min_clock_hz`.
pub fn clock_need() -> ClockNeed {
    let points = crate::kernel::config::facts::POINTS;
    let Some(p) = points.get(super::point::current()) else {
        return ClockNeed::NONE;
    };
    let disturbed = p.disturbs;
    with_table(|t| {
        t.clock_need(disturbed, |m| {
            crate::kernel::exec::scheduler::module_clock_need(usize::from(m))
        })
    })
}

/// Whether kernel service `which` holds now.
pub fn service_held(which: u8) -> bool {
    with_table(|t| t.get(Key::Service(which)).is_some())
}

/// What kernel service `which` needs while it holds.
pub fn service_needs(which: u8) -> Islands {
    service::CLASSES
        .get(usize::from(which))
        .map_or(Islands::ALL, |c| block(c).needs)
}

/// The slowest clock at which kernel service `which` works, in Hz; 0 where
/// its block states none.
pub fn service_min_hz(which: u8) -> u32 {
    service::CLASSES
        .get(usize::from(which))
        .map_or(0, |c| block(c).min_hz)
}

/// Every hold and source of `owner` ends: its fault, restart, teardown or
/// finish.
pub fn release_module(owner: ModuleId) {
    if owner == NO_MODULE {
        return;
    }
    with_table(|t| {
        t.release_owner(owner);
    });
}

/// Every module hold ends: the graph is torn down. The kernel's services
/// keep theirs.
pub fn reset_modules() {
    with_table(|t| {
        let services: [Option<Entry>; service::CLASSES.len()] =
            core::array::from_fn(|i| t.get(Key::Service(i as u8)).copied());
        t.clear();
        for e in services.into_iter().flatten() {
            let _ = t.insert(e);
        }
    });
}

/// A state stopped `lost` (islands that lose state): every owner whose
/// unheld hardware needs one has its lost epoch moved and its wake latched,
/// so its next step re-initialises.
pub fn islands_lost(lost: Islands) {
    let mut owners: [ModuleId; MAX_ENTRIES] = [NO_MODULE; MAX_ENTRIES];
    let mut n = 0;
    with_table(|t| {
        t.lost(lost, |m| {
            owners[n] = m;
            n += 1;
        })
    });
    for &m in &owners[..n] {
        crate::kernel::exec::scheduler::bump_lost_epoch(usize::from(m));
        // An owner may be on a core this one's return wakes for nothing else.
        if crate::kernel::ipc::event::latch_module_wake(usize::from(m)) {
            super::wake_for(usize::from(m));
        }
    }
}
