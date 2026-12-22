//! The kernel's one arena type, and its instances.
//!
//! An [`Arena`] is a range of the platform's zone ([`super::zone`]) that the
//! plan placed at its ceiling, a policy, one spin lock held over its
//! bookkeeping only (never over zeroing), and two plan-sized tables: its free
//! extents ([`super::extents`]) and its grants. Every byte the kernel hands
//! out at run time comes from one:
//!
//! - [`STATE`]: module state buffers, heap segments, isolated modules'
//!   page-aligned memory, and elastic grants (`ELASTIC_ALLOC`). Module heaps
//!   (`kernel::mem::heap`) are the only sub-allocator, inside segments of it.
//! - [`COLD_STATE`]: on a pool laid over two zones (`kernel::mem::zone`),
//!   the cold zone's state arena: the memory of the modules of cold
//!   residency groups, and the channel buffers between them. [`STATE`] is
//!   then the retained zone's, and holds every other channel buffer
//!   ([`Arena::alloc_ring`]); no buffer arena is placed. [`state_for`] picks
//!   the arena an allocation for a module goes in, [`state_holding`] the
//!   one a free returns to.
//! - [`BUFFER`]: channel buffers (`kernel::ipc::buffer_pool`).
//! - [`CODE`]: executable regions, the workload packs and update images
//!   (`kernel::module::code_region`), at a 64 KiB grain.
//!
//! Two policies. **Extents**: a bump mark, below it the free extents a free
//! hands memory back to, coalesced with its neighbours; an allocation takes
//! the smallest extent that holds it before it bumps, and a free that reaches
//! the mark retracts it. **Bump**: a mark only, reset wholesale (the
//! platforms' DMA arenas, which their physical placement fixes).
//!
//! An allocation is `bytes > 0` at a power-of-two `align`, raised to the
//! arena's grain; anything else is refused. Its footprint is `bytes` rounded
//! up to the grain; the alignment places its start, and the pad below goes
//! back to the free extents. Ownership is one of three classes:
//! [`Owner::Kernel`] allocations are freed individually by whoever holds
//! them, [`Owner::Module`] allocations (elastic grants) and [`Owner::Owner`]
//! allocations (workload packs) are released by a walk of the arena's grant
//! table when their module or owner is torn down. A grant row also keeps the
//! footprint of any allocation the arena cannot recompute from `bytes` alone
//! (an isolated module's page-padded memory), so [`Arena::free`] takes the
//! size the caller asked for and nothing else.
//!
//! An arena is shared by every core and locked; a module heap is per-module
//! and unlocked, because a module steps on one core.
//!
//! **Zeroing.** The state arena hands out zeroed memory, and how it knows
//! memory is zero is the platform's: on a process host a freed region is
//! returned to zero when it is freed (`hal::release_to_zero`,
//! which hands its whole pages back to the host) and so is everything below
//! the clean mark at a reset; on aarch64 the DRAM is dirty, so the arena keeps a **zeroed
//! frontier** ahead of the memory it has handed out, advanced in the
//! execution domains' slack ([`zero_in_slack`]), and a freed region waits on
//! an in-zeroing list until a domain has zeroed it; elsewhere the zone starts
//! zero, memory above the arena's clean mark is known zero, and memory a free
//! handed back is zeroed when it is taken again. Every other arena leaves its
//! bytes to the caller, which writes all of them.

use crate::abi::contracts::resource as res;
use crate::atomic::{AtomicBool, AtomicUsize, Ordering};
use crate::kernel::exec::scheduler::ModuleId;
use crate::kernel::mem::extents::{Extent, FreeExtents};
use crate::kernel::mem::table::Table;
use crate::kernel::sys::resource_ledger as ledger;

pub use fluxor_contracts::state_arena::{STATE_ALIGN, STATE_CANARY_BYTES};

/// Page granule of an isolated module's memory: an allocation at this
/// alignment owns its pages exclusively (the EL0 mapping rounds out to whole
/// pages).
pub const PAGE: usize = fluxor_contracts::state_arena::ISO_PAGE;

/// 32-bit guard word written after every guarded allocation
/// ([`Arena::alloc_guarded`]): a module that overruns its state buffer
/// clobbers it, and the free reports it. Distinct from the heap's
/// `0xDEAD_BEEF` block magic so a single 4-byte dump identifies which
/// allocator overflowed.
const GUARD: u32 = 0xDEAD_C0DE;
const _: () = assert!(core::mem::size_of::<u32>() == STATE_CANARY_BYTES);

// ── The lock ──────────────────────────────────────────────────────────────

/// A spin lock: held over bounded bookkeeping, never while bytes are zeroed
/// and never with interrupts masked.
pub struct SpinLock(AtomicBool);

/// [`SpinLock`] held for the guard's lifetime.
pub struct SpinGuard<'a>(&'a AtomicBool);

impl SpinLock {
    pub const fn new() -> Self {
        Self(AtomicBool::new(false))
    }

    /// Take the lock, spinning until it is free.
    pub fn lock(&self) -> SpinGuard<'_> {
        while self
            .0
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        SpinGuard(&self.0)
    }

    /// The lock if it is free now; `None` rather than waiting.
    pub fn try_lock(&self) -> Option<SpinGuard<'_>> {
        self.0
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
            .then_some(SpinGuard(&self.0))
    }
}

impl Default for SpinLock {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for SpinGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

// ── Owners and grants ─────────────────────────────────────────────────────

/// Who an allocation belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    /// Freed individually by whoever holds it: tables, module state, heap
    /// segments, channel buffers, update images.
    Kernel,
    /// A module's elastic grant, released when the module is torn down.
    Module(ModuleId),
    /// A workload owner's pack, released when the owner is torn down.
    Owner(u16),
}

const KIND_KERNEL: u8 = 0;
const KIND_MODULE: u8 = 1;
const KIND_OWNER: u8 = 2;

impl Owner {
    const fn encode(self) -> (u8, u16) {
        match self {
            Owner::Kernel => (KIND_KERNEL, 0),
            Owner::Module(m) => (KIND_MODULE, m),
            Owner::Owner(o) => (KIND_OWNER, o),
        }
    }
}

/// One grant row: an allocation's owner and footprint.
#[derive(Clone, Copy)]
pub struct Grant {
    kind: u8,
    id: u16,
    at: usize,
    len: usize,
}

impl Grant {
    pub const EMPTY: Self = Self {
        kind: KIND_KERNEL,
        id: 0,
        at: 0,
        len: 0,
    };

    fn owner(&self) -> Owner {
        match self.kind {
            KIND_MODULE => Owner::Module(self.id),
            KIND_OWNER => Owner::Owner(self.id),
            _ => Owner::Kernel,
        }
    }
}

// ── The arena ─────────────────────────────────────────────────────────────

/// How an arena reuses memory.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Policy {
    /// A mark only, reset wholesale; no individual free.
    Bump,
    /// A mark and the free extents below it.
    Extents,
}

/// Whether the arena hands out zeroed memory.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Zero {
    /// The state arena's guarantee, by the platform's means (module doc).
    State,
    /// The caller writes every byte it is handed.
    Caller,
}

/// What an arena is: its pools, its grain, its policy and zeroing.
#[derive(Clone, Copy)]
pub struct Spec {
    /// The pool whose ceiling it is placed at and whose denials it counts.
    pub pool: u16,
    /// The pool its free extents are sized from, denied when they are full.
    pub free_pool: u16,
    /// The pool a full grant table is denied against.
    pub grant_pool: u16,
    /// The smallest alignment it hands out.
    pub grain: usize,
    pub policy: Policy,
    pub zero: Zero,
}

struct Inner<const F: usize, const G: usize> {
    /// Bump offset from the base: `[0, mark)` has been handed out at some
    /// point; free extents lie below it.
    mark: usize,
    /// Offset below which memory may be dirty (the zero-initialised zones):
    /// the highest offset ever handed out, raised by a plan that gives the
    /// arena memory something else held.
    clean: usize,
    /// Bytes allocated now: Σ live footprints.
    live: usize,
    free: FreeExtents<Table<Extent, F>>,
    /// aarch64: freed regions waiting to be returned to zero, on neither
    /// list until a domain with slack has zeroed them.
    #[cfg(feature = "boot-zone")]
    zeroing: Table<Extent, F>,
    #[cfg(feature = "boot-zone")]
    zeroing_len: usize,
    grants: Table<Grant, G>,
    grant_len: usize,
}

/// An arena with `F` free-extent slots and `G` grant rows on a static
/// profile (the plan sizes both everywhere else).
pub struct Arena<const F: usize, const G: usize> {
    spec: Spec,
    /// Installed by the zone's split; a capacity of 0 refuses everything.
    base: AtomicUsize,
    cap: AtomicUsize,
    /// The highest offset handed out or claimed: a carve that would take the
    /// arena's top backs off when this is above it (see [`Arena::cede_above`]).
    high: AtomicUsize,
    lock: SpinLock,
    /// Bytes of channel buffers it holds (a state arena on a pool laid over
    /// two zones): footprints the deployment's state-arena entry does not
    /// count.
    rings: AtomicUsize,
    /// `Inner::live`, readable without the lock: what the other zone's state
    /// arena holds the deployment's entry against.
    live_now: AtomicUsize,
    /// What it held was lost (its zone was powered off across a reboot
    /// state) and has not all been handed out again: a guard word found
    /// broken is the loss's, not an overrun's.
    lost: AtomicBool,
    /// aarch64, the state arena: `[mark, frontier)` is zero.
    #[cfg(feature = "boot-zone")]
    frontier: AtomicUsize,
    /// aarch64, the state arena: the one zeroing claim in flight.
    #[cfg(feature = "boot-zone")]
    claim: crate::atomic::AtomicU8,
    inner: core::cell::UnsafeCell<Inner<F, G>>,
}

// SAFETY: `inner` is touched only under `lock`; every other field is atomic.
unsafe impl<const F: usize, const G: usize> Sync for Arena<F, G> {}

/// No claim, a frontier claim, an in-zeroing claim.
#[cfg(feature = "boot-zone")]
const CLAIM_NONE: u8 = 0;
#[cfg(feature = "boot-zone")]
const CLAIM_FRONTIER: u8 = 1;
#[cfg(feature = "boot-zone")]
const CLAIM_ZEROING: u8 = 2;

/// Whether any arena of this kernel keeps grant rows: elastic grants, a code
/// region, or isolated modules' page-padded memory. Where none does (an MCU,
/// whose elastic and code ceilings are 0 in its target TOML), every grant path
/// folds away at compile time.
const GRANTS: bool = crate::kernel::config::ELASTIC_REGION_SIZE != 0
    || crate::kernel::config::CODE_REGION_SIZE != 0
    || cfg!(feature = "kernel-vm");

/// A freed region is returned to zero before it is reused (when it is freed
/// on a process host, in a domain's slack on aarch64), so nothing on the free list is
/// dirty and no allocation from it zeroes.
const ZERO_ON_FREE: bool = cfg!(any(feature = "process-host", feature = "boot-zone"));

/// `bytes` rounded up to `align` (a power of two); `None` when that wraps.
pub const fn footprint(bytes: usize, align: usize) -> Option<usize> {
    match bytes.checked_add(align - 1) {
        Some(n) => Some(n & !(align - 1)),
        None => None,
    }
}

impl<const F: usize, const G: usize> Arena<F, G> {
    /// An arena with no memory: the zone's split installs it.
    pub const fn new(spec: Spec, free: Table<Extent, F>, grants: Table<Grant, G>) -> Self {
        Self {
            spec,
            base: AtomicUsize::new(0),
            cap: AtomicUsize::new(0),
            high: AtomicUsize::new(0),
            lock: SpinLock::new(),
            rings: AtomicUsize::new(0),
            live_now: AtomicUsize::new(0),
            lost: AtomicBool::new(false),
            #[cfg(feature = "boot-zone")]
            frontier: AtomicUsize::new(0),
            #[cfg(feature = "boot-zone")]
            claim: crate::atomic::AtomicU8::new(CLAIM_NONE),
            inner: core::cell::UnsafeCell::new(Inner {
                mark: 0,
                clean: 0,
                live: 0,
                free: FreeExtents::over(free),
                #[cfg(feature = "boot-zone")]
                zeroing: Table::new(|_| Extent::EMPTY),
                #[cfg(feature = "boot-zone")]
                zeroing_len: 0,
                grants,
                grant_len: 0,
            }),
        }
    }

    /// The bookkeeping, with the lock the caller holds: borrowed for as long
    /// as the guard is, so one guard hands out one reference at a time.
    fn inner<'g>(&self, _held: &'g mut SpinGuard<'_>) -> &'g mut Inner<F, G> {
        // SAFETY: `_held` is this arena's lock, borrowed exclusively for the
        // reference's lifetime, so this is the only reference into `inner`.
        unsafe { &mut *self.inner.get() }
    }

    /// The free extents' table, as the plan sized it.
    fn free_list<'a>(&self, inner: &'a mut Inner<F, G>) -> &'a mut FreeExtents<Table<Extent, F>> {
        &mut inner.free
    }

    /// `(base, capacity)` of the memory the split gave the arena.
    pub fn range(&self) -> (usize, usize) {
        (
            self.base.load(Ordering::Acquire),
            self.cap.load(Ordering::Acquire),
        )
    }

    /// Whether `addr` lies in the memory the split gave the arena.
    pub fn holds(&self, addr: usize) -> bool {
        let (base, cap) = self.range();
        base != 0 && addr >= base && addr - base < cap
    }

    /// Bytes of channel buffers it holds ([`Self::alloc_ring`]).
    pub fn ring_bytes(&self) -> usize {
        self.rings.load(Ordering::Relaxed)
    }

    /// Live bytes the deployment's entry for its pool counts: everything but
    /// its channel buffers.
    pub fn counted(&self) -> usize {
        self.live_now
            .load(Ordering::Relaxed)
            .saturating_sub(self.rings.load(Ordering::Relaxed))
    }

    /// What the other state arena of a pool laid over two zones holds against
    /// the deployment's state-arena entry, which bounds both together; 0 for
    /// any other arena.
    fn counted_elsewhere(&self) -> usize {
        let me = (self as *const Self).cast::<u8>();
        if core::ptr::eq(me, core::ptr::addr_of!(STATE).cast::<u8>()) {
            COLD_STATE.counted()
        } else if core::ptr::eq(me, core::ptr::addr_of!(COLD_STATE).cast::<u8>()) {
            STATE.counted()
        } else {
            0
        }
    }

    /// `(live bytes, capacity)`: the ledger's sample.
    pub fn usage(&self) -> (usize, usize) {
        let mut g = self.lock.lock();
        let live = self.inner(&mut g).live;
        (live, self.cap.load(Ordering::Acquire))
    }

    /// The bump mark: the highest offset in use, holes below it included.
    pub fn mark(&self) -> usize {
        let mut g = self.lock.lock();
        self.inner(&mut g).mark
    }

    /// `(extents, bytes they hold, bytes dropped)` of the free list.
    pub fn free_list_usage(&self) -> (usize, usize, usize) {
        let mut g = self.lock.lock();
        let inner = self.inner(&mut g);
        (inner.free.len(), inner.free.bytes(), inner.free.dropped())
    }

    /// Bytes granted to modules now (Σ [`Owner::Module`] rows), and the rows.
    pub fn granted_to_modules(&self) -> (usize, usize) {
        if !GRANTS {
            return (0, 0);
        }
        let mut g = self.lock.lock();
        let inner = self.inner(&mut g);
        inner.grants[..inner.grant_len]
            .iter()
            .filter(|r| r.kind == KIND_MODULE)
            .fold((0, 0), |(b, n), r| (b + r.len, n + 1))
    }

    /// Size the free extents (and on aarch64 the in-zeroing list beside them)
    /// to `free` slots and the grant table to `grants` rows, all live.
    ///
    /// # Safety
    /// Graph-preparation context: the arena is being reset and no allocation
    /// is in flight, and no domain is zeroing in its slack. Not under the
    /// arena's lock: a table that moves carves, and the carve asks the state
    /// arena for its top.
    pub unsafe fn size_lists(
        &self,
        free: usize,
        grants: usize,
    ) -> Result<(), crate::kernel::mem::table::TableError> {
        // SAFETY: the caller's contract: nothing else touches the tables.
        let inner = unsafe { &*self.inner.get() };
        // SAFETY: as above, forwarded.
        unsafe {
            let table = inner.free.slots();
            table.reserve(free)?;
            table.grow(free)?;
            #[cfg(feature = "boot-zone")]
            {
                inner.zeroing.reserve(free)?;
                inner.zeroing.grow(free)?;
            }
            inner.grants.reserve(grants)?;
            inner.grants.grow(grants)
        }
    }

    // ── Placement (the zone's) ──────────────────────────────────────────

    /// Give the arena `[base, base + cap)`, empty. `[dirty_from, cap)` held
    /// something else before, so the state arena raises its clean mark over
    /// it and an allocation there zeroes what it takes.
    pub fn install(&self, base: usize, cap: usize, dirty_from: usize) {
        let mut g = self.lock.lock();
        let inner = self.inner(&mut g);
        inner.mark = 0;
        inner.live = 0;
        inner.free.clear();
        inner.grant_len = 0;
        self.rings.store(0, Ordering::Relaxed);
        self.live_now.store(0, Ordering::Relaxed);
        self.lost.store(false, Ordering::Relaxed);
        #[cfg(feature = "boot-zone")]
        {
            inner.zeroing_len = 0;
            self.frontier.store(0, Ordering::SeqCst);
        }
        if cap > dirty_from {
            inner.clean = inner.clean.max(cap);
        }
        self.high.store(0, Ordering::SeqCst);
        self.base.store(base, Ordering::SeqCst);
        self.cap.store(cap, Ordering::SeqCst);
    }

    /// Its memory was lost (its zone powered off across a reboot state):
    /// nothing above its mark is known zero any more, so every allocation
    /// zeroes what it takes, and a guard word found broken on a free is the
    /// loss's until [`Self::contents_rebuilt`].
    pub fn contents_lost(&self) {
        let mut g = self.lock.lock();
        let cap = self.cap.load(Ordering::Acquire);
        let inner = self.inner(&mut g);
        inner.clean = inner.clean.max(cap);
        self.lost.store(true, Ordering::Release);
    }

    /// What was lost has been freed and handed out again: guard words are
    /// checked again.
    pub fn contents_rebuilt(&self) {
        self.lost.store(false, Ordering::Release);
    }

    /// The plan starts over: nothing in the arena is live, and it refuses
    /// every allocation until the split installs it again.
    pub fn uninstall(&self) {
        let _g = self.lock.lock();
        self.base.store(0, Ordering::SeqCst);
        self.cap.store(0, Ordering::SeqCst);
        self.high.store(0, Ordering::SeqCst);
    }

    /// A carve asks for everything from `addr` up: shrink the arena to end
    /// there. `false` when it has handed out (or a domain is zeroing) memory
    /// at or above it, which the carve must not take. Lock-free: a carve can
    /// be asked for while the lock is held (a table's first use).
    pub fn cede_above(&self, addr: usize) -> bool {
        use Ordering::SeqCst;
        let base = self.base.load(SeqCst);
        if base == 0 {
            return true;
        }
        let Some(new_cap) = addr.checked_sub(base) else {
            return false;
        };
        let old = self.cap.load(SeqCst);
        if new_cap >= old {
            return true;
        }
        self.cap.store(new_cap, SeqCst);
        if self.high.load(SeqCst) > new_cap {
            self.cap.store(old, SeqCst);
            return false;
        }
        true
    }

    /// After a [`Self::hold_to`] a carve refused, lower the reservation back to
    /// what the arena holds: its mark, and on aarch64 its zeroed frontier
    /// unless a frontier claim, which holds memory past it, is in flight.
    /// Under the lock.
    fn settle_high(&self, inner: &Inner<F, G>) {
        #[cfg(feature = "boot-zone")]
        let held = if self.claim.load(Ordering::Acquire) == CLAIM_FRONTIER {
            return;
        } else {
            inner.mark.max(self.frontier.load(Ordering::Acquire))
        };
        #[cfg(not(feature = "boot-zone"))]
        let held = inner.mark;
        self.high.store(held, Ordering::SeqCst);
    }

    /// Reserve `[.., end)` against carves: `false` (and nothing reserved)
    /// when a carve has taken it. Both this and [`Self::cede_above`] are
    /// sequentially consistent, so one of any two racing sees the other.
    fn hold_to(&self, end: usize) -> bool {
        use Ordering::SeqCst;
        if end > self.cap.load(SeqCst) {
            return false;
        }
        self.high.fetch_max(end, SeqCst);
        end <= self.cap.load(SeqCst)
    }

    // ── Allocation ──────────────────────────────────────────────────────

    /// `bytes` at `align` for `owner`, or `None` (counted against the pool
    /// that refused). Its footprint is `bytes` rounded up to the grain; the
    /// alignment places its start. The state arena's memory is zeroed;
    /// another arena's is the caller's to write.
    pub fn alloc(&self, bytes: usize, align: usize, owner: Owner) -> Option<*mut u8> {
        let need = footprint(bytes, self.spec.grain)?;
        self.alloc_with(bytes, need, align, owner)
    }

    /// A channel buffer of `bytes` at `align` from a state arena (a pool laid
    /// over two zones places no buffer arena): owned by the kernel, outside
    /// the deployment's state-arena entry, which the buffer arena's bounds
    /// instead. Freed by [`Self::free_ring`].
    pub fn alloc_ring(&self, bytes: usize, align: usize) -> Option<*mut u8> {
        let need = footprint(bytes, self.spec.grain)?;
        let ptr = self.alloc_counted(bytes, need, align, Owner::Kernel, false)?;
        self.rings.fetch_add(need, Ordering::Relaxed);
        Some(ptr)
    }

    /// Return a channel buffer [`Self::alloc_ring`] handed out for `bytes`.
    ///
    /// # Safety
    /// As [`Self::free`].
    pub unsafe fn free_ring(&self, ptr: *mut u8, bytes: usize) {
        if ptr.is_null() {
            return;
        }
        let ours = self.holds(ptr as usize);
        // SAFETY: the caller's contract.
        unsafe { self.free(ptr, bytes) };
        if let Some(need) = footprint(bytes, self.spec.grain).filter(|_| ours) {
            self.rings.fetch_sub(need, Ordering::Relaxed);
        }
    }

    /// An allocation of footprint `need` that a free names as `bytes`.
    fn alloc_with(&self, bytes: usize, need: usize, align: usize, owner: Owner) -> Option<*mut u8> {
        self.alloc_counted(bytes, need, align, owner, true)
    }

    /// [`Self::alloc_with`], held against the deployment's entry for the
    /// arena's pool when `counted`.
    fn alloc_counted(
        &self,
        bytes: usize,
        need: usize,
        align: usize,
        owner: Owner,
        counted: bool,
    ) -> Option<*mut u8> {
        if bytes == 0 || !align.is_power_of_two() {
            note(self.spec.pool, Note::Malformed, bytes, align, 0);
            return None;
        }
        let align = align.max(self.spec.grain);
        let record =
            GRANTS && (owner != Owner::Kernel || footprint(bytes, self.spec.grain) != Some(need));
        let (ptr, dirty) = self.reserve(need, align, owner, record, counted)?;
        if self.spec.zero == Zero::State {
            // Outside the lock: zero the bytes the arena cannot vouch for —
            // `dirty` is `(offset, len)` from `ptr`.
            let start = dirty.0.min(bytes);
            let len = dirty.1.min(bytes - start);
            if len > 0 {
                // SAFETY: `reserve` reserved `need >= bytes` bytes at `ptr`
                // for this caller alone.
                unsafe { core::ptr::write_bytes(ptr.add(start), 0, len) };
                crate::kernel::mem::heap::note_zeroed(len);
                #[cfg(feature = "boot-zone")]
                SYNC_ZEROED.fetch_add(len as u64, Ordering::Relaxed);
            }
        }
        Some(ptr)
    }

    /// The bookkeeping half of [`Self::alloc`], under the lock: `need` bytes
    /// at `align` from the free extents or the bump mark. Returns the
    /// allocation and the part of it, `(offset, len)`, that may be dirty.
    fn reserve(
        &self,
        need: usize,
        align: usize,
        owner: Owner,
        record: bool,
        counted: bool,
    ) -> Option<(*mut u8, (usize, usize))> {
        let pool = self.spec.pool;
        let mut g = self.lock.lock();
        let base = self.base.load(Ordering::Acquire);
        let cap = self.cap.load(Ordering::Acquire);
        let inner = self.inner(&mut g);
        if cap == 0 {
            note(pool, Note::Unplaced, need, 0, 0);
            return None;
        }
        // The deployment envelope, when it carries an entry, against the
        // bytes the arena would then hold: a packaging fact, reported apart
        // from the platform's capacity because it is raised somewhere else.
        // On a pool laid over two zones the entry bounds both state arenas
        // together, and not the channel buffers they hold.
        if let Some(env) = ledger::enforced(pool).filter(|_| counted) {
            let held = inner
                .live
                .saturating_sub(self.rings.load(Ordering::Relaxed))
                .saturating_add(self.counted_elsewhere());
            if (held as u64).saturating_add(need as u64) > env {
                note(pool, Note::Envelope, need, held, env as usize);
                return None;
            }
        }
        if record && inner.grant_len >= inner.grants.len() {
            note(self.spec.grant_pool, Note::Grants, need, inner.grant_len, 0);
            return None;
        }
        let mut reused = None;
        if self.spec.policy == Policy::Extents {
            reused = self.free_list(inner).take(need, align);
        }
        let (at, dirty) = match reused {
            Some(at) => (at, (0, if ZERO_ON_FREE { 0 } else { need })),
            None => {
                let cur = base + inner.mark;
                let start = cur.next_multiple_of(align) - base;
                let Some(next) = start.checked_add(need).filter(|&n| n <= cap) else {
                    note(pool, Note::Capacity, need, inner.mark, cap);
                    return None;
                };
                if !self.hold_to(next) {
                    self.settle_high(inner);
                    note(pool, Note::Carved, need, inner.mark, cap);
                    return None;
                }
                #[cfg(feature = "boot-zone")]
                if self.spec.zero == Zero::State && next > self.frontier.load(Ordering::Acquire) {
                    self.wait_frontier_claim();
                }
                let pad = start - inner.mark;
                let mark = inner.mark;
                inner.mark = next;
                // `[mark, frontier)` is zero; what lies above it is not.
                #[cfg(feature = "boot-zone")]
                let f = self.frontier.load(Ordering::Acquire);
                #[cfg(feature = "boot-zone")]
                let dirty = {
                    if next > f {
                        self.frontier.store(next, Ordering::Release);
                    }
                    let clean = f.saturating_sub(start).min(need);
                    (clean, need - clean)
                };
                #[cfg(not(feature = "boot-zone"))]
                let dirty = if ZERO_ON_FREE {
                    (0, 0)
                } else {
                    (0, inner.clean.saturating_sub(start))
                };
                inner.clean = inner.clean.max(next);
                if pad > 0 && self.spec.policy == Policy::Extents {
                    // aarch64: a pad reaching past the frontier is dirty, so
                    // it waits on the in-zeroing list like a freed region;
                    // one the full list cannot take stays out of reach until
                    // the arena is reset.
                    #[cfg(feature = "boot-zone")]
                    let clean_pad = self.spec.zero != Zero::State || f >= start;
                    #[cfg(not(feature = "boot-zone"))]
                    let clean_pad = true;
                    if clean_pad {
                        self.give_back(inner, base + mark, pad);
                    } else {
                        #[cfg(feature = "boot-zone")]
                        let _ = self.queue_zeroing(inner, base + mark, pad);
                    }
                }
                (base + start, dirty)
            }
        };
        inner.live += need;
        self.live_now.store(inner.live, Ordering::Relaxed);
        if record {
            let (kind, id) = owner.encode();
            let i = inner.grant_len;
            inner.grants[i] = Grant {
                kind,
                id,
                at,
                len: need,
            };
            inner.grant_len += 1;
        }
        Some((at as *mut u8, dirty))
    }

    /// Put `[at, at + bytes)` on the free extents and retract the mark over
    /// whatever free memory now ends at it. Under the lock.
    fn give_back(&self, inner: &mut Inner<F, G>, at: usize, bytes: usize) {
        let base = self.base.load(Ordering::Acquire);
        let free = self.free_list(inner);
        let dropped = free.dropped();
        free.give(at, bytes);
        if free.dropped() != dropped {
            let n = free.len();
            note(
                self.spec.free_pool,
                Note::FreeListFull,
                free.dropped() - dropped,
                n,
                0,
            );
        }
        while let Some(lo) = inner.free.take_below(base + inner.mark) {
            inner.mark = lo - base;
        }
    }

    /// Return an allocation of `bytes` (what was asked) to the arena.
    ///
    /// # Safety
    /// `ptr` is an allocation this arena returned for `bytes`, not freed
    /// since, and nothing references it any more.
    pub unsafe fn free(&self, ptr: *mut u8, bytes: usize) {
        if ptr.is_null() || bytes == 0 {
            return;
        }
        let at = ptr as usize;
        if !GRANTS {
            let Some(need) = footprint(bytes, self.spec.grain) else {
                return;
            };
            // SAFETY: the caller's contract.
            unsafe { self.free_footprint(at, need) };
            return;
        }
        let need = {
            let mut g = self.lock.lock();
            let inner = self.inner(&mut g);
            match inner.grants[..inner.grant_len]
                .iter()
                .position(|r| r.at == at)
            {
                Some(i) => {
                    let len = inner.grants[i].len;
                    let last = inner.grant_len - 1;
                    inner.grants[i] = inner.grants[last];
                    inner.grant_len = last;
                    len
                }
                None => match footprint(bytes, self.spec.grain) {
                    Some(n) => n,
                    None => return,
                },
            }
        };
        // SAFETY: the caller's contract.
        unsafe { self.free_footprint(at, need) };
    }

    /// Return `[at, at + need)`, an allocation's whole footprint whose grant
    /// row (if any) is already gone.
    ///
    /// # Safety
    /// As [`Self::free`].
    unsafe fn free_footprint(&self, at: usize, need: usize) {
        if self.spec.policy == Policy::Bump {
            note(self.spec.pool, Note::BumpFree, need, at, 0);
            return;
        }
        {
            let mut g = self.lock.lock();
            let inner = self.inner(&mut g);
            let base = self.base.load(Ordering::Acquire);
            if at < base || at.checked_add(need).is_none_or(|e| e > base + inner.mark) {
                note(self.spec.pool, Note::Stray, need, at, 0);
                return;
            }
            inner.live = inner.live.saturating_sub(need);
            self.live_now.store(inner.live, Ordering::Relaxed);
            // aarch64: the region waits on the in-zeroing list for a domain
            // with slack to zero it. Only when that list is full is it zeroed
            // here.
            #[cfg(feature = "boot-zone")]
            if self.spec.zero == Zero::State && self.queue_zeroing(inner, at, need) {
                return;
            }
        }
        if self.spec.zero == Zero::State {
            #[cfg(feature = "process-host")]
            // SAFETY: the caller's region of the zone, referenced by nothing
            // any more.
            unsafe {
                crate::kernel::sys::hal::release_to_zero(at as *mut u8, need)
            };
            #[cfg(feature = "boot-zone")]
            {
                // SAFETY: as above.
                unsafe { core::ptr::write_bytes(at as *mut u8, 0, need) };
                crate::kernel::mem::heap::note_zeroed(need);
                SYNC_ZEROED.fetch_add(need as u64, Ordering::Relaxed);
            }
        }
        let mut g = self.lock.lock();
        let inner = self.inner(&mut g);
        self.give_back(inner, at, need);
    }

    /// `bytes` followed by a guard word, at `align`, owned by the kernel:
    /// a module's state buffer, or its heap. The guard is checked when the
    /// allocation is freed ([`Self::free_guarded`]).
    pub fn alloc_guarded(&self, bytes: usize, align: usize) -> Option<*mut u8> {
        let with_guard = bytes.checked_add(STATE_CANARY_BYTES)?;
        let need = footprint(with_guard, self.spec.grain)?;
        self.guard(
            self.alloc_with(with_guard, need, align, Owner::Kernel)?,
            bytes,
        )
    }

    /// [`Self::alloc_guarded`] on whole pages of its own: an isolated
    /// module's state or heap, which the EL0 mapping rounds out to the pages
    /// it covers, so no other allocation may share one. Returns the
    /// allocation and its page-rounded footprint, the span to map.
    pub fn alloc_guarded_pages(&self, bytes: usize) -> Option<(*mut u8, usize)> {
        let with_guard = bytes.checked_add(STATE_CANARY_BYTES)?;
        let need = fluxor_contracts::state_arena::iso_carve_bytes(bytes)?;
        let ptr = self.alloc_with(with_guard, need, PAGE, Owner::Kernel)?;
        Some((self.guard(ptr, bytes)?, need))
    }

    fn guard(&self, ptr: *mut u8, bytes: usize) -> Option<*mut u8> {
        // SAFETY: the allocation holds `bytes` plus the guard word.
        unsafe { set_guard(ptr, bytes) };
        Some(ptr)
    }

    /// Return a [`Self::alloc_guarded`] allocation of `bytes`, reporting a
    /// clobbered guard.
    ///
    /// # Safety
    /// As [`Self::free`], for an `alloc_guarded(bytes, _)` allocation.
    pub unsafe fn free_guarded(&self, ptr: *mut u8, bytes: usize) {
        if ptr.is_null() {
            return;
        }
        // SAFETY: the caller's contract.
        if !unsafe { guard_intact(ptr, bytes) } && !self.lost.load(Ordering::Acquire) {
            note(self.spec.pool, Note::Clobbered, bytes, ptr as usize, 0);
        }
        // SAFETY: the caller's contract.
        unsafe { self.free(ptr, bytes + STATE_CANARY_BYTES) };
    }

    /// Give a kernel-owned allocation at `ptr` of footprint `len` to `owner`,
    /// so its teardown walk releases it. `false` when the grant table is
    /// full.
    pub fn bind(&self, ptr: *mut u8, len: usize, owner: Owner) -> bool {
        if !GRANTS {
            return false;
        }
        let mut g = self.lock.lock();
        let inner = self.inner(&mut g);
        let (kind, id) = owner.encode();
        let at = ptr as usize;
        if let Some(r) = inner.grants[..inner.grant_len]
            .iter_mut()
            .find(|r| r.at == at)
        {
            r.kind = kind;
            r.id = id;
            return true;
        }
        if inner.grant_len >= inner.grants.len() {
            ledger::deny_said(self.spec.grant_pool, "grant table full");
            return false;
        }
        let i = inner.grant_len;
        inner.grants[i] = Grant { kind, id, at, len };
        inner.grant_len += 1;
        true
    }

    /// Release everything `owner` holds: `before` sees each allocation
    /// `(ptr, footprint)` first, then it goes back to the arena.
    pub fn release_owner(&self, owner: Owner, mut before: impl FnMut(*mut u8, usize)) {
        if !GRANTS {
            return;
        }
        loop {
            let taken = {
                let mut g = self.lock.lock();
                let inner = self.inner(&mut g);
                match inner.grants[..inner.grant_len]
                    .iter()
                    .position(|r| r.owner() == owner)
                {
                    Some(i) => {
                        let r = inner.grants[i];
                        let last = inner.grant_len - 1;
                        inner.grants[i] = inner.grants[last];
                        inner.grant_len = last;
                        Some((r.at, r.len))
                    }
                    None => None,
                }
            };
            let Some((at, len)) = taken else { return };
            before(at as *mut u8, len);
            // SAFETY: the grant was this owner's, released at its teardown,
            // when nothing of it runs.
            unsafe { self.free_footprint(at, len) };
        }
    }

    /// Empty the arena: every allocation goes at once. A rebuild, when no
    /// module is live.
    pub fn reset(&self) {
        // Everything below the clean mark is returned to zero at once
        // (a process host), so the next graph's allocations need none: outside the
        // lock, before the bookkeeping lets any of it go.
        #[cfg(feature = "process-host")]
        if self.spec.zero == Zero::State {
            let clean = {
                let mut g = self.lock.lock();
                self.inner(&mut g).clean
            };
            let base = self.base.load(Ordering::Acquire);
            if base != 0 {
                // SAFETY: the arena's own memory; at a rebuild nothing
                // references any of it, and it stays allocated until the
                // reset below.
                unsafe { crate::kernel::sys::hal::release_to_zero(base as *mut u8, clean) };
            }
        }
        #[cfg(feature = "boot-zone")]
        let mut g = self.lock_with_no_claim();
        #[cfg(not(feature = "boot-zone"))]
        let mut g = self.lock.lock();
        let inner = self.inner(&mut g);
        // Nothing is handed out, so a carve may take the arena's top again.
        self.high.store(0, Ordering::SeqCst);
        inner.mark = 0;
        inner.live = 0;
        self.rings.store(0, Ordering::Relaxed);
        self.live_now.store(0, Ordering::Relaxed);
        self.lost.store(false, Ordering::Relaxed);
        inner.free.clear();
        inner.grant_len = 0;
        // aarch64: everything the old graph held is dirty again; the frontier
        // restarts at the bottom and the in-zeroing list is moot.
        #[cfg(feature = "boot-zone")]
        {
            self.frontier.store(0, Ordering::Release);
            inner.zeroing_len = 0;
        }
    }

    // ── aarch64: the zeroed frontier ────────────────────────────────────
    //
    // Offsets are from the base. Invariants:
    //
    // - `[mark, frontier)` is zero. A bump allocation zeroes only what it
    //   takes above the frontier and raises the frontier past it; a reset
    //   drops it to 0. So `frontier >= mark` always.
    // - Every free extent is zero. A freed region goes to the in-zeroing list
    //   instead, and joins the free extents once a domain with slack has
    //   zeroed it.
    // - One claim at a time: the frontier chunk or one in-zeroing chunk,
    //   owned by the domain zeroing it outside the lock. A frontier claim
    //   completes without the lock, so an allocation that needs memory under
    //   it may wait for it while holding the lock; an in-zeroing claim
    //   completes under the lock, and nothing waits for one with it held.

    /// Put `[at, at + bytes)` on the in-zeroing list, under the lock: `false`
    /// when the list is full.
    #[cfg(feature = "boot-zone")]
    fn queue_zeroing(&self, inner: &mut Inner<F, G>, at: usize, bytes: usize) -> bool {
        if inner.zeroing_len >= inner.zeroing.len() {
            return false;
        }
        let i = inner.zeroing_len;
        inner.zeroing[i] = Extent {
            lo: at,
            hi: at + bytes,
        };
        inner.zeroing_len += 1;
        true
    }

    /// Wait for a frontier claim to complete. Its completion takes no lock,
    /// so this may be called with the lock held.
    #[cfg(feature = "boot-zone")]
    fn wait_frontier_claim(&self) {
        while self.claim.load(Ordering::Acquire) == CLAIM_FRONTIER {
            core::hint::spin_loop();
        }
    }

    /// Wait for any claim to complete, then take the lock with none in
    /// flight. An in-zeroing claim completes under the lock, so the wait is
    /// outside it.
    #[cfg(feature = "boot-zone")]
    fn lock_with_no_claim(&self) -> SpinGuard<'_> {
        loop {
            while self.claim.load(Ordering::Acquire) != CLAIM_NONE {
                core::hint::spin_loop();
            }
            let g = self.lock.lock();
            if self.claim.load(Ordering::Acquire) == CLAIM_NONE {
                return g;
            }
        }
    }

    /// Claim the next chunk to zero: an in-zeroing region's head first (it
    /// holds memory back from reuse), else the frontier while it is less than
    /// `ZERO_AHEAD_BYTES` ahead of the mark. `None` when there is nothing to
    /// do, another domain holds the claim or the lock is busy — a domain
    /// never waits to donate its slack. Returns `(kind, address, len)`.
    #[cfg(feature = "boot-zone")]
    fn claim_chunk(&self) -> Option<(u8, usize, usize)> {
        use Ordering::{AcqRel, Acquire, Release};
        let chunk = crate::kernel::config::ZERO_CHUNK_BYTES;
        let mut g = self.lock.try_lock()?;
        if self.claim.load(Acquire) != CLAIM_NONE {
            return None;
        }
        let inner = self.inner(&mut g);
        if inner.zeroing_len > 0 {
            let i = inner.zeroing_len - 1;
            let r = inner.zeroing[i];
            let take = (r.hi - r.lo).min(chunk);
            if take == r.hi - r.lo {
                inner.zeroing_len = i;
            } else {
                inner.zeroing[i].lo = r.lo + take;
            }
            self.claim.store(CLAIM_ZEROING, Release);
            return Some((CLAIM_ZEROING, r.lo, take));
        }
        let f = self.frontier.load(Acquire);
        let target = inner
            .mark
            .saturating_add(crate::kernel::config::ZERO_AHEAD_BYTES)
            .min(self.cap.load(Acquire));
        if f >= target {
            return None;
        }
        let take = chunk.min(target - f);
        if !self.hold_to(f + take) {
            self.settle_high(inner);
            return None;
        }
        if self
            .claim
            .compare_exchange(CLAIM_NONE, CLAIM_FRONTIER, AcqRel, Acquire)
            .is_err()
        {
            return None;
        }
        Some((CLAIM_FRONTIER, self.base.load(Acquire) + f, take))
    }

    /// Complete a claim [`Self::claim_chunk`] made, once its bytes are zero.
    #[cfg(feature = "boot-zone")]
    fn complete_claim(&self, kind: u8, at: usize, len: usize) {
        if kind == CLAIM_FRONTIER {
            let off = at - self.base.load(Ordering::Acquire);
            self.frontier.store(off + len, Ordering::Release);
        } else {
            let mut g = self.lock.lock();
            let inner = self.inner(&mut g);
            self.give_back(inner, at, len);
        }
        self.claim.store(CLAIM_NONE, Ordering::Release);
    }
}

/// What the memory layer reports: a refusal, a fault a free found, a split.
/// The figures `a`, `b`, `c` are each variant's, as documented.
#[derive(Clone, Copy)]
pub(crate) enum Note {
    /// No split has placed the arena: need `a`.
    Unplaced,
    /// The deployment envelope's entry `c` holds less than live `b` + need `a`.
    Envelope,
    /// The grant table is full at `b` rows.
    Grants,
    /// The arena's capacity `c`: need `a`, mark `b`.
    Capacity,
    /// A kernel table carve took the arena's top: need `a`, mark `b`.
    Carved,
    /// `a` bytes at align `b`: a size of 0 or an alignment that is not a
    /// power of two.
    Malformed,
    /// The free extents, `b` of them, dropped `a` bytes.
    FreeListFull,
    /// A free of `a` bytes at `b` on a bump arena.
    BumpFree,
    /// A free of `a` bytes at `b` outside what the arena handed out.
    Stray,
    /// The guard after `a` bytes at `b` was overwritten.
    Clobbered,
    /// The zone's split: tables `a`, arenas `b`, of a zone of `c` bytes.
    Split,
    /// A pool laid over two zones: tables `a` and a state arena of `b` in
    /// the retained zone, a cold state arena of `c`.
    Zones,
}

/// Report `n` against `pool` with its figures, counting a refusal and saying
/// only the first of a run of them (`ledger::deny`). One out of
/// line reporter for the arenas and the zone, so no allocation path carries a
/// formatting frame and an image carries one copy of the text.
#[cold]
#[inline(never)]
pub(crate) fn note(pool: u16, n: Note, a: usize, b: usize, c: usize) {
    // A refusal is counted, and said once a run (`ledger::deny`).
    let refusal = match n {
        Note::Unplaced => Some("no memory placed for it"),
        Note::Envelope => Some("exhausted (deployment envelope)"),
        Note::Grants => Some("grant table full"),
        Note::Capacity => Some("exhausted (platform capacity)"),
        Note::Carved => Some("exhausted (taken by a table carve)"),
        Note::FreeListFull => Some("free list full"),
        _ => None,
    };
    if refusal.is_some_and(|cause| !ledger::deny(pool, cause)) {
        return;
    }
    let name = ledger::pool_name(pool);
    match n {
        Note::Unplaced => crate::error!("[arena] {name}: no memory placed for it (need={a})"),
        Note::Envelope => crate::error!(
            "[arena] {name} exhausted (deployment envelope): need={a} live={b} envelope={c}"
        ),
        Note::Grants => crate::error!("[arena] {name}: grant table full at {b} rows"),
        Note::Capacity => {
            crate::error!("[arena] {name} exhausted (platform capacity): need={a} used={b} cap={c}")
        }
        Note::Carved => {
            crate::error!("[arena] {name} exhausted (taken by a table carve): need={a} used={b}")
        }
        Note::Malformed => {
            crate::error!("[arena] {name}: refused {a} B at align {b} (zero or not a power of two)")
        }
        Note::FreeListFull => {
            crate::warn!("[arena] {name} full at {b} extents; {a} B leaked until reset")
        }
        Note::BumpFree => crate::error!("[arena] {name}: a bump arena frees only wholesale"),
        Note::Stray => crate::error!("[arena] {name}: free of {b:#x}+{a} outside what it holds"),
        Note::Clobbered => {
            crate::error!(
                "[arena] GUARD CLOBBERED at {b:#x} (size={a}): a module overran its state"
            )
        }
        Note::Split => crate::info!("[zone] {c} B: tables {a} B, arenas {b} B"),
        Note::Zones => {
            crate::info!("[zone] split: retained tables {a} B, state {b} B; cold state {c} B")
        }
    }
}

/// Write the guard word after `bytes` at `ptr`: a state buffer laid out by
/// hand inside a larger allocation (a gated module's private region).
///
/// # Safety
/// `[ptr, ptr + bytes + STATE_CANARY_BYTES)` is writable and the caller's.
pub unsafe fn set_guard(ptr: *mut u8, bytes: usize) {
    // SAFETY: the caller's contract.
    unsafe { core::ptr::write_unaligned(ptr.add(bytes) as *mut u32, GUARD) };
}

/// Whether the guard word after a [`Arena::alloc_guarded`] allocation of
/// `bytes` at `ptr` is intact. `true` for a null `ptr`.
///
/// # Safety
/// `ptr` is null or an `alloc_guarded(bytes, _)` allocation not freed since.
pub unsafe fn guard_intact(ptr: *const u8, bytes: usize) -> bool {
    if ptr.is_null() {
        return true;
    }
    // SAFETY: the allocation holds `bytes` plus the guard word.
    unsafe { core::ptr::read_unaligned(ptr.add(bytes) as *const u32) == GUARD }
}

// ── The instances ─────────────────────────────────────────────────────────

/// A table that holds nothing on any profile.
macro_rules! empty_table {
    ($init:expr) => {{
        #[cfg(fluxor_planned_tables)]
        {
            Table::new(|_| $init)
        }
        #[cfg(not(fluxor_planned_tables))]
        {
            Table::from_array([])
        }
    }};
}

/// Rows of the state arena's grant table: one per elastic grant the plan's
/// ceiling allows, and one each for an isolated module's state and heap,
/// whose page-padded footprints the arena keeps.
pub fn state_grant_rows() -> usize {
    ledger::ceiling(res::POOL_ELASTIC_GRANTS) as usize
        + 2 * ledger::ceiling(res::POOL_ISOLATED_SLOTS) as usize
}

/// Regions the code region holds at once, and so its grant rows and free
/// extents: a pack per owner slot and one being staged, the live update
/// image and one being streamed.
pub fn code_rows() -> usize {
    if crate::kernel::config::CODE_REGION_SIZE == 0 {
        return 0;
    }
    ledger::ceiling(res::POOL_OWNERS) as usize + 3
}

const STATE_F: usize = crate::kernel::config::static_slots(res::POOL_STATE_FREE_LIST);
const STATE_G: usize = crate::kernel::config::static_slots(res::POOL_ELASTIC_GRANTS);
const BUFFER_F: usize = crate::kernel::config::static_slots(res::POOL_BUFFER_FREE_LIST);

/// The module state arena (`POOL_STATE_ARENA`).
pub static STATE: Arena<STATE_F, STATE_G> = Arena::new(
    Spec {
        pool: res::POOL_STATE_ARENA,
        free_pool: res::POOL_STATE_FREE_LIST,
        grant_pool: res::POOL_ELASTIC_GRANTS,
        grain: STATE_ALIGN,
        policy: Policy::Extents,
        zero: Zero::State,
    },
    crate::boot_table!(STATE_F, Extent::EMPTY),
    crate::boot_table!(STATE_G, Grant::EMPTY),
);

/// A module state arena: [`STATE`], or [`COLD_STATE`].
pub type StateArena = Arena<STATE_F, STATE_G>;

/// The cold zone's module state arena (`POOL_STATE_ARENA` too), placed only
/// when the plan lays the pool over two zones (`zone::lay`): the memory of
/// the modules of cold residency groups and the channel buffers between
/// them. [`STATE`] is then the retained zone's.
pub static COLD_STATE: StateArena = Arena::new(
    Spec {
        pool: res::POOL_STATE_ARENA,
        free_pool: res::POOL_STATE_FREE_LIST,
        grant_pool: res::POOL_ELASTIC_GRANTS,
        grain: STATE_ALIGN,
        policy: Policy::Extents,
        zero: Zero::State,
    },
    crate::boot_table!(STATE_F, Extent::EMPTY),
    crate::boot_table!(STATE_G, Grant::EMPTY),
);

/// The state arena memory for a module goes in: the cold zone's when `cold`
/// and the plan lays the pool over two zones, the state arena otherwise.
#[inline]
pub fn state_for(cold: bool) -> &'static StateArena {
    if cold && crate::kernel::mem::zone::is_split() {
        &COLD_STATE
    } else {
        &STATE
    }
}

/// The state arena module slot `idx`'s memory goes in
/// (`zone::cold`).
#[inline]
pub fn state_for_module(idx: usize) -> &'static StateArena {
    state_for(crate::kernel::mem::zone::cold(idx))
}

/// The state arena that handed out `ptr`.
#[inline]
pub fn state_holding(ptr: *const u8) -> &'static StateArena {
    if COLD_STATE.holds(ptr as usize) {
        &COLD_STATE
    } else {
        &STATE
    }
}

/// Release everything `owner` holds in either state arena (`release_owner`).
pub fn release_state_owner(owner: Owner) {
    STATE.release_owner(owner, |_, _| {});
    COLD_STATE.release_owner(owner, |_, _| {});
}

/// Both state arenas: `(live bytes the state-arena entry counts, capacity)`.
pub fn state_usage() -> (usize, usize) {
    (
        STATE.counted() + COLD_STATE.counted(),
        STATE.usage().1 + COLD_STATE.usage().1,
    )
}

/// Both state arenas: bytes granted to modules and their rows
/// (`granted_to_modules`).
pub fn state_granted() -> (usize, usize) {
    let (a, n) = STATE.granted_to_modules();
    let (b, m) = COLD_STATE.granted_to_modules();
    (a + b, n + m)
}

/// Both state arenas' free extents: `(extents, bytes, dropped)`.
pub fn state_free_lists() -> (usize, usize, usize) {
    let (a, b, c) = STATE.free_list_usage();
    let (d, e, f) = COLD_STATE.free_list_usage();
    (a + d, b + e, c + f)
}

/// Bytes of channel buffers both state arenas hold.
pub fn state_ring_bytes() -> usize {
    STATE.ring_bytes() + COLD_STATE.ring_bytes()
}

/// After a reboot state that powered the cold zone off: the cold state
/// arena's memory is lost while `rebuild` starts the cold groups again from
/// nothing ([`Arena::contents_lost`]). What `rebuild` returns.
pub fn rebuild_cold<R>(rebuild: impl FnOnce() -> R) -> R {
    if !crate::kernel::mem::zone::is_split() {
        return rebuild();
    }
    COLD_STATE.contents_lost();
    let r = rebuild();
    COLD_STATE.contents_rebuilt();
    r
}

/// The channel buffer arena (`POOL_BUFFER_ARENA`).
pub static BUFFER: Arena<BUFFER_F, 0> = Arena::new(
    Spec {
        pool: res::POOL_BUFFER_ARENA,
        free_pool: res::POOL_BUFFER_FREE_LIST,
        grant_pool: res::POOL_BUFFER_ARENA,
        grain: crate::kernel::mem::zone::BUFFER_ALIGN,
        policy: Policy::Extents,
        zero: Zero::Caller,
    },
    crate::boot_table!(BUFFER_F, Extent::EMPTY),
    empty_table!(Grant::EMPTY),
);

/// The code region (`POOL_CODE_REGION`).
pub static CODE: Arena<0, 0> = Arena::new(
    Spec {
        pool: res::POOL_CODE_REGION,
        free_pool: res::POOL_CODE_REGION,
        grant_pool: res::POOL_CODE_REGION,
        grain: crate::kernel::mem::zone::CODE_GRAIN,
        policy: Policy::Extents,
        zero: Zero::Caller,
    },
    empty_table!(Extent::EMPTY),
    empty_table!(Grant::EMPTY),
);

/// A platform's DMA arena: a bump over memory its physical placement fixes,
/// installed by the platform at boot.
pub const fn dma_arena(grain: usize) -> Arena<0, 0> {
    Arena::new(
        Spec {
            pool: 0,
            free_pool: 0,
            grant_pool: 0,
            grain,
            policy: Policy::Bump,
            zero: Zero::Caller,
        },
        empty_table!(Extent::EMPTY),
        empty_table!(Grant::EMPTY),
    )
}

// ── The state arena's slack zeroing (aarch64) ─────────────────────────────

/// Bytes the domains' slack has zeroed, and slack passes run.
#[cfg(feature = "boot-zone")]
static SLACK_ZEROED: crate::atomic::AtomicU64 = crate::atomic::AtomicU64::new(0);
#[cfg(feature = "boot-zone")]
static SLACK_PASSES: crate::atomic::AtomicU32 = crate::atomic::AtomicU32::new(0);
/// Bytes zeroed synchronously because nothing zeroed fitted, anywhere (on a
/// step or not): what slack did not keep up with.
#[cfg(feature = "boot-zone")]
static SYNC_ZEROED: crate::atomic::AtomicU64 = crate::atomic::AtomicU64::new(0);

/// Smallest slack worth a pass: below it, checking the clock costs about
/// what zeroing would save.
#[cfg(feature = "boot-zone")]
const MIN_SLACK_US: u64 = 20;

/// Zero the state arena in this domain's slack: `slack_us` is what is left
/// of its tick budget after its modules stepped. Bounded: at most half the
/// slack, one `ZERO_CHUNK_BYTES` claim between clock reads. A domain with no
/// budget (limit 0) passes 0 and donates nothing. A no-op off aarch64, whose
/// arenas start zeroed and are returned to zero on free.
#[inline]
pub fn zero_in_slack(slack_us: u64) {
    #[cfg(feature = "boot-zone")]
    {
        if slack_us < MIN_SLACK_US || STATE.cap.load(Ordering::Acquire) == 0 {
            return;
        }
        let start = crate::kernel::sys::hal::now_micros();
        let budget = slack_us / 2;
        let mut zeroed = 0u64;
        while let Some((kind, at, len)) = STATE.claim_chunk() {
            // SAFETY: the claim makes `[at, at + len)` this domain's alone:
            // above the mark (a frontier claim) or a freed region nothing
            // references (an in-zeroing one).
            unsafe { core::ptr::write_bytes(at as *mut u8, 0, len) };
            zeroed += len as u64;
            STATE.complete_claim(kind, at, len);
            if crate::kernel::sys::hal::now_micros().saturating_sub(start) >= budget {
                break;
            }
        }
        if zeroed > 0 {
            SLACK_ZEROED.fetch_add(zeroed, Ordering::Relaxed);
        }
        let n = SLACK_PASSES.fetch_add(1, Ordering::Relaxed);
        if n.is_multiple_of(8192) {
            let (fr, off, zq) = zero_state();
            crate::info!(
                "[heap] zstep={} zslack={} zsync={} fr={fr} off={off} cap={} zq={zq}",
                crate::kernel::mem::heap::heap_zero_step_bytes_total(),
                SLACK_ZEROED.load(Ordering::Relaxed),
                SYNC_ZEROED.load(Ordering::Relaxed),
                STATE.cap.load(Ordering::Relaxed)
            );
            // The memory map beside it, for an observer that attached after
            // boot.
            crate::kernel::sys::hal::report_memory_map();
        }
    }
    #[cfg(not(feature = "boot-zone"))]
    let _ = slack_us;
}

/// Run the state arena's zeroed frontier its full distance
/// (`ZERO_AHEAD_BYTES`) ahead of the mark, and zero every region waiting on
/// the in-zeroing list, now. Called when a graph has been instantiated and
/// before it first steps — not on a step, and bounded by `ZERO_AHEAD_BYTES`
/// plus what was freed — so the first heap growth finds zeroed memory before
/// any domain has had slack. A no-op off aarch64.
pub fn prime_frontier() {
    #[cfg(feature = "boot-zone")]
    while let Some((kind, at, len)) = STATE.claim_chunk() {
        // SAFETY: as in `zero_in_slack`: the claim makes the range ours.
        unsafe { core::ptr::write_bytes(at as *mut u8, 0, len) };
        STATE.complete_claim(kind, at, len);
    }
}

/// `(frontier, mark, regions waiting to be zeroed)` of the state arena; the
/// frontier is the mark off aarch64, where no frontier is kept.
pub fn zero_state() -> (usize, usize, usize) {
    let mut g = STATE.lock.lock();
    let inner = STATE.inner(&mut g);
    #[cfg(feature = "boot-zone")]
    {
        (
            STATE.frontier.load(Ordering::Relaxed),
            inner.mark,
            inner.zeroing_len,
        )
    }
    #[cfg(not(feature = "boot-zone"))]
    {
        (inner.mark, inner.mark, 0)
    }
}
