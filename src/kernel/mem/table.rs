//! Kernel tables sized at boot.
//!
//! A kernel table — the scheduler's per-module arrays, the channel slots, the
//! event and timer slots, the owner table — is a [`Table`]. Its storage is a
//! platform choice, made here and nowhere else:
//!
//! - **A process host** sizes every table from the graph it boots
//!   (`resource_ledger::plan`). [`Table::reserve`] allocates the table's
//!   ceiling — what the graph derives plus its live-add reserve — as one
//!   block, which the host backs with pages only as slots are written, and
//!   [`Table::grow`] commits it a [`SEGMENT`] of slots at a time: at boot for
//!   the slots the graph needs, at a live add for the slots the added
//!   subgraph needs. A committed slot never moves, and indexing is one bounds
//!   check and an offset. A table reaches past its ceiling by refusing, never
//!   by reallocating under its readers.
//! - **aarch64 bare metal** (bcm2712, uefi) sizes its tables from the same
//!   plan, with no heap: the table's block is a carve (`kernel::mem::zone`)
//!   off the top of the DRAM zone the platform read from the machine at boot,
//!   zeroed when it is carved. `reserve`
//!   carves the ceiling and initialises every slot of it, so the table is
//!   whole from then on and `grow` is a bounds check: an array whose size is
//!   chosen at boot rather than at compile time.
//! - **RP** (rp2040, rp2350) sizes its tables from the same plan, with no
//!   heap and no DRAM to carve: the zone is one static pool in `.bss`
//!   (`kernel::config::KERNEL_POOL_SIZE`), which the graph's plan splits
//!   between the tables and the arenas (`kernel::mem::zone::begin_plan` /
//!   `finish_plan`). A rebuild
//!   plans the pool afresh: it moves the carve's **sized tag**, every table
//!   carved under an older tag reads as unsized, and the plan reserves it
//!   again in the new split. Within a plan a table behaves as aarch64's.
//! - **wasm** keeps a static array of the profile's compiled size `N`: the
//!   table is whole from the start, `reserve` admits any ceiling up to `N` and
//!   refuses one above it, and `grow` is a bounds check.
//!
//! Every backend dereferences the table to a slice of its committed slots, so
//! a walk iterates the live count (`table.len()`), never a compiled constant,
//! and `table[i]` past it is a bounds error exactly as it is for an array.
//!
//! A table no plan has sized holds no slots: every platform plans its tables
//! while it prepares its first graph, before anything reads them.
//!
//! A reservation larger than the table's block moves the table to a new block.
//! What becomes of the old one is the platform's:
//!
//! - **aarch64** hands it back to the carve zone's free extents at once
//!   (`zone::retire`), and the next carve takes from them before it lowers
//!   the floor, so a rebuild to a larger graph reuses what the previous
//!   graph's tables held. That is sound because a reservation runs only
//!   where no other core can still read the table, and the move masks its
//!   own core's interrupts (see [`Table::reserve`]).
//! - **A process host** frees it to the host's allocator at once. The platform
//!   reads its tables from the scheduler thread alone, which runs the
//!   reservation between passes (see [`Table::reserve`]).
//! - **RP** leaves it in the pool until the next plan, which frees the whole
//!   pool.
//!
//! A rebuild that asks no more than the table holds reuses it in place.
//!
//! [`ParseTable`] is the parse-side counterpart for the boot config's module
//! and edge lists: it grows as the parser writes entries, and reads past its
//! end as the table's empty value.
//! On aarch64 its storage is a transient carve block, returned for reuse when
//! the list is dropped, so a rebuild reuses the last parse's memory. RP keeps
//! the format's array: the config blob's graph section is laid out for its
//! compiled slot count there.
//!
//! A table is reserved while a graph is prepared and committed then or when
//! a subgraph is added, never on a step. The one exception is a table its
//! own lock guards (the net-attach lane tables), which a provider's claim
//! reserves on its step, under that lock.

use core::ops::{Deref, DerefMut, Index, IndexMut};

/// Slots committed at once. A segment is the unit a live add grows a table by,
/// so a burst of single-slot adds touches fresh memory once per 64 slots.
pub const SEGMENT: usize = 64;

/// `n` rounded up to a whole number of segments.
#[inline]
pub const fn segments(n: usize) -> usize {
    n.div_ceil(SEGMENT) * SEGMENT
}

/// Why a table refused its size or its growth.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TableError {
    /// The ask is past the table's ceiling (static size, or the ceiling the
    /// boot plan reserved).
    Ceiling,
    /// The host refused the memory.
    NoMemory,
}

/// Build a [`Table`] whose every slot starts as `$init` (a constant
/// expression). `$n` is the compiled size the static backend holds.
#[macro_export]
macro_rules! boot_table {
    ($n:expr, $init:expr) => {{
        #[cfg(fluxor_planned_tables)]
        {
            $crate::kernel::mem::table::Table::new(|_| $init)
        }
        #[cfg(not(fluxor_planned_tables))]
        {
            $crate::kernel::mem::table::Table::from_array([const { $init }; $n])
        }
    }};
}

// ── Process hosts, aarch64 and RP: sized from the plan ────────────────────
//
// The bookkeeping is one non-generic core ([`Raw`]): only the slot writes
// ([`fill_impl`]) and, on a process host, the drop are per element type. A kernel has
// some fifty tables of different types; a generic body per type is what an
// RP2040's flash cannot spare. A read is one comparison of the state word
// against the current sized tag, then the slice.

#[cfg(fluxor_planned_tables)]
mod imp {
    use super::{segments, TableError};
    use crate::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicUsize, Ordering};
    use core::marker::PhantomData;

    /// `Raw::state`: no reservation yet; any value from 2 up is sized, under
    /// the sized tag it holds ([`sized`]).
    const UNSIZED: u32 = 0;

    /// The state word of a table sized now. On RP it moves with the carve
    /// plan (`kernel::mem::zone::sized_tag`): a table sized under an older
    /// plan reads as stale and is forgotten before it is used.
    #[inline(always)]
    fn sized() -> u32 {
        #[cfg(feature = "pool-zone")]
        {
            crate::kernel::mem::zone::sized_tag()
        }
        #[cfg(not(feature = "pool-zone"))]
        {
            2
        }
    }

    /// A block of `bytes` at `align` from the host's allocator on a process
    /// host.
    #[cfg(feature = "process-host")]
    fn alloc_block(bytes: usize, align: usize) -> Result<*mut u8, TableError> {
        let layout =
            std::alloc::Layout::from_size_align(bytes, align).map_err(|_| TableError::NoMemory)?;
        // SAFETY: `layout` is non-zero-sized (the caller asks for `ceiling > 0`
        // slots of a type that is not a ZST).
        let fresh = unsafe { std::alloc::alloc(layout) };
        if fresh.is_null() {
            Err(TableError::NoMemory)
        } else {
            Ok(fresh)
        }
    }

    /// Return a block [`alloc_block`] gave, of `bytes` at `align`, to the
    /// host's allocator. Its values have moved or been dropped.
    ///
    /// # Safety
    /// `ptr` is that block, and nothing can still read or write it.
    #[cfg(feature = "process-host")]
    unsafe fn free_block(ptr: *mut u8, bytes: usize, align: usize) {
        if let Ok(layout) = std::alloc::Layout::from_size_align(bytes, align) {
            // SAFETY: the caller's contract; `ptr` was allocated with this
            // layout.
            unsafe { std::alloc::dealloc(ptr, layout) };
        }
    }

    /// A block of `bytes` at `align`: a zeroed carve — from the DRAM zone on
    /// aarch64, from the static pool on RP.
    #[cfg(any(feature = "boot-zone", feature = "pool-zone"))]
    fn alloc_block(bytes: usize, align: usize) -> Result<*mut u8, TableError> {
        crate::kernel::mem::zone::carve(bytes, align).ok_or(TableError::NoMemory)
    }

    /// Mask this core's interrupts for a table move (aarch64); the state to
    /// restore. A compiler fence on each side keeps the move's accesses
    /// inside the masked window. `None` before the platform has installed
    /// its HAL, when no handler is bound yet.
    #[cfg(feature = "boot-zone")]
    fn mask_interrupts() -> Option<u32> {
        if !crate::kernel::sys::hal::is_initialised() {
            return None;
        }
        let state = crate::kernel::sys::hal::disable_interrupts();
        crate::atomic::compiler_fence(Ordering::SeqCst);
        Some(state)
    }

    /// Restore what [`mask_interrupts`] saved.
    #[cfg(feature = "boot-zone")]
    fn restore_interrupts(state: u32) {
        crate::atomic::compiler_fence(Ordering::SeqCst);
        crate::kernel::sys::hal::restore_interrupts(state);
    }

    /// The type-erased table: its block, bounds and state.
    struct Raw {
        /// The reserved block (`reserved` slots), or `dangling` before the
        /// first `reserve`.
        ptr: AtomicPtr<u8>,
        /// Slots the block has room for.
        reserved: AtomicUsize,
        /// Slots `grow` may commit up to.
        ceiling: AtomicUsize,
        /// Committed slots: `[0, len)` are initialised.
        len: AtomicUsize,
        /// [`UNSIZED`] or a sized tag.
        state: AtomicU32,
        /// Held while slots are being committed, so two growers never
        /// initialise the same slot under a reader one of them already
        /// exposed it to.
        growing: AtomicBool,
        /// Write slots `[from, to)` of the block with the table's initial
        /// values (`fill_impl` for the element type).
        fill: unsafe fn(&Raw, usize, usize),
        /// The element's size and alignment.
        size: usize,
        align: usize,
        /// RP: the aligned non-null pointer a forgotten table's empty slice
        /// reads from.
        #[cfg(feature = "pool-zone")]
        dangling: *mut u8,
    }

    /// A table of `T` sized at boot. `N` is unused here: the plan sizes the
    /// table, and `N` names only the compiled size the static backend would
    /// hold.
    #[repr(C)]
    pub struct Table<T, const N: usize> {
        /// First, so `fill_impl` finds the table from its core.
        raw: Raw,
        init: fn(usize) -> T,
        _slots: PhantomData<T>,
    }

    // SAFETY: the table is a block of `T`s with atomically published bounds;
    // sharing it shares the `T`s, so it is as `Sync`/`Send` as `T` is.
    unsafe impl<T: Sync, const N: usize> Sync for Table<T, N> {}
    // SAFETY: as above — moving the table moves ownership of its `T`s.
    unsafe impl<T: Send, const N: usize> Send for Table<T, N> {}

    /// Write slots `[from, to)` of `raw`'s block with the initial values.
    ///
    /// # Safety
    /// `raw` is the `raw` field of a `Table<T, N>`; the slots are inside its
    /// block, uninitialised, and its `growing` flag (or sole ownership) keeps
    /// every other writer out.
    unsafe fn fill_impl<T, const N: usize>(raw: &Raw, from: usize, to: usize) {
        // SAFETY: `raw` is the first field of a `#[repr(C)]` `Table<T, N>`.
        let table = unsafe { &*(raw as *const Raw as *const Table<T, N>) };
        let ptr = raw.ptr.load(Ordering::Acquire) as *mut T;
        for i in from..to {
            // SAFETY: the caller's contract.
            unsafe { ptr.add(i).write((table.init)(i)) };
        }
    }

    impl Raw {
        /// A table read under an older sized tag (RP: an older plan) is
        /// forgotten: its block belongs to the new plan now, and the table
        /// starts unsized, as at boot. Its values are dropped without being
        /// read: the plan that moved the tag is a rebuild, which resets every
        /// table it re-reserves.
        #[inline]
        fn revalidate(&self) {
            #[cfg(feature = "pool-zone")]
            if self.state.load(Ordering::Acquire) != sized() {
                self.forget_stale();
            }
        }

        /// The slow half of [`Raw::revalidate`]: forget a table sized under
        /// an older tag; an unsized one is left as it is.
        #[cfg(feature = "pool-zone")]
        #[cold]
        #[inline(never)]
        fn forget_stale(&self) {
            if self.state.load(Ordering::Acquire) != UNSIZED {
                self.len.store(0, Ordering::Release);
                self.ceiling.store(0, Ordering::Relaxed);
                self.reserved.store(0, Ordering::Relaxed);
                self.ptr.store(self.dangling, Ordering::Release);
                self.state.store(UNSIZED, Ordering::Release);
            }
        }

        #[inline(never)]
        unsafe fn reserve(&self, ceiling: usize) -> Result<(), TableError> {
            self.revalidate();
            // SAFETY: the caller's contract.
            let r = unsafe { self.reserve_inner(ceiling) };
            self.state.store(sized(), Ordering::Release);
            r
        }

        unsafe fn reserve_inner(&self, ceiling: usize) -> Result<(), TableError> {
            let len = self.len.load(Ordering::Acquire);
            let ceiling = ceiling.max(len);
            let reserved = self.reserved.load(Ordering::Relaxed);
            if self.size == 0 {
                self.reserved.store(usize::MAX, Ordering::Relaxed);
            } else if ceiling > reserved {
                let bytes = ceiling.checked_mul(self.size).ok_or(TableError::NoMemory)?;
                let fresh = alloc_block(bytes, self.align)?;
                // aarch64: the copy, the publish and the retire run with this
                // core's interrupts masked, so a handler on the core the move
                // runs on (an event signal) can neither write a slot of the
                // old block after it is copied, a write the move would lose,
                // nor observe the old block once it is retired.
                #[cfg(feature = "boot-zone")]
                let masked = if reserved > 0 {
                    mask_interrupts()
                } else {
                    None
                };
                let old = self.ptr.load(Ordering::Acquire);
                if len > 0 {
                    // SAFETY: `[0, len)` of `old` is initialised and `fresh`
                    // has room for `ceiling >= len` slots; the blocks are
                    // distinct allocations. The values move (bitwise) and the
                    // old block is abandoned without dropping them.
                    unsafe { core::ptr::copy_nonoverlapping(old, fresh, len * self.size) };
                }
                self.ptr.store(fresh, Ordering::Release);
                self.reserved.store(ceiling, Ordering::Relaxed);
                // The old block is freed: to the carve zone on aarch64, to the
                // host's allocator on a process host. Its values moved to `fresh`
                // bitwise and are not dropped there.
                #[cfg(feature = "boot-zone")]
                if reserved > 0 {
                    // SAFETY: `old` is the block `alloc_block` carved for
                    // `reserved` slots, and `reserve`'s contract holds: no
                    // other core is inside a read of this table and none
                    // starts one before the move returns, and this core's
                    // handlers are masked, so once `fresh` is published
                    // nothing can reach `old` (the argument is set out on
                    // `Table::reserve`).
                    unsafe { crate::kernel::mem::zone::retire(old, reserved * self.size) };
                }
                #[cfg(feature = "boot-zone")]
                if let Some(state) = masked {
                    restore_interrupts(state);
                }
                #[cfg(feature = "process-host")]
                if reserved > 0 {
                    // SAFETY: `old` is the block `alloc_block` allocated for
                    // `reserved` slots, and `reserve`'s contract holds: no
                    // thread is inside a read of this table (the argument is
                    // set out on `Table::reserve`).
                    unsafe { free_block(old, reserved * self.size, self.align) };
                }
            }
            self.ceiling.store(ceiling, Ordering::Relaxed);
            // aarch64 and RP: the whole ceiling is committed now, so `grow` is
            // a bounds check and no slot is initialised on a live add.
            #[cfg(any(feature = "boot-zone", feature = "pool-zone"))]
            self.grow(ceiling)?;
            Ok(())
        }

        #[inline(never)]
        fn grow(&self, n: usize) -> Result<(), TableError> {
            self.revalidate();
            if n <= self.len.load(Ordering::Acquire) {
                return Ok(());
            }
            while self
                .growing
                .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
            {
                core::hint::spin_loop();
            }
            let r = self.grow_locked(n);
            self.growing.store(false, Ordering::Release);
            r
        }

        fn grow_locked(&self, n: usize) -> Result<(), TableError> {
            let len = self.len.load(Ordering::Acquire);
            if n <= len {
                return Ok(());
            }
            let ceiling = self.ceiling.load(Ordering::Relaxed);
            if n > ceiling {
                return Err(TableError::Ceiling);
            }
            let target = segments(n).min(ceiling);
            // SAFETY: `[len, target)` is inside the block (`target <= ceiling
            // <= reserved`) and uninitialised; `growing` keeps any other
            // grower out.
            unsafe { (self.fill)(self, len, target) };
            self.len.store(target, Ordering::Release);
            Ok(())
        }
    }

    impl<T, const N: usize> Table<T, N> {
        /// An empty table whose slot `i` starts as `init(i)`.
        pub const fn new(init: fn(usize) -> T) -> Self {
            let dangling = core::ptr::NonNull::<T>::dangling().as_ptr() as *mut u8;
            Self {
                raw: Raw {
                    ptr: AtomicPtr::new(dangling),
                    reserved: AtomicUsize::new(0),
                    ceiling: AtomicUsize::new(0),
                    len: AtomicUsize::new(0),
                    state: AtomicU32::new(UNSIZED),
                    growing: AtomicBool::new(false),
                    fill: fill_impl::<T, N>,
                    size: core::mem::size_of::<T>(),
                    align: core::mem::align_of::<T>(),
                    #[cfg(feature = "pool-zone")]
                    dangling,
                },
                init,
                _slots: PhantomData,
            }
        }

        /// The most slots `grow` may commit: 0 before a plan sizes the table.
        pub fn ceiling(&self) -> usize {
            self.raw.revalidate();
            self.raw.ceiling.load(Ordering::Relaxed)
        }

        /// Set the table's ceiling to `ceiling` slots, allocating a block for
        /// them when the table's block is smaller. Committed slots keep their
        /// values. A ceiling below the committed count is raised to it.
        ///
        /// # Safety
        /// When `ceiling` exceeds what is reserved the table moves to a new
        /// block, so no reference into the table may be live, and no core
        /// may be inside a read of it, from the call until it returns:
        /// callers reserve while a graph is prepared (or the platform boots),
        /// never while one runs.
        ///
        /// On aarch64 the old block is handed back to the carve zone at once,
        /// so the contract is what keeps a reader off freed memory. Every
        /// reservation there satisfies it. On bcm2712 and uefi, where domains
        /// run on cores of their own:
        ///
        /// - The kernel's tables are reserved on core 0 by
        ///   `size_kernel_tables` in `prepare_graph`, and the cross-domain
        ///   bridge tables by `domains::cross::size_cross` after it. Core 0
        ///   enters `prepare_graph` from its pump loop between steps, holding
        ///   no slice of any table: a slice lives only within the call that
        ///   reads it. At boot no other core has left its wait for
        ///   `domains::release`. For a rebuild `domains::poll_rebuild`
        ///   quiesces the other domains first: each parks at its pass
        ///   boundary, outside any step, and resumes only after the rebuild,
        ///   when its next read loads the new block (its acquire load of the
        ///   quiesce generation pairs with the store that ends the quiesce).
        /// - Core 0's own handlers are masked for the move, from the copy
        ///   to the retire. Those are the handlers that reach a table from
        ///   interrupt context: every event binding and the PCIe MSI
        ///   multiplexer are bound to core 0 (`gic::irq_bind` routes an
        ///   event binding there and refuses one on a core-local line,
        ///   which would be taken on whichever core raised it), and an event
        ///   signal writes its slot. A handler that runs before the copy or
        ///   after the restore finds the table whole.
        /// - A `timer` or `irq` handler, which may run on another core (a
        ///   `irq` IRQ is delivered to its domain's core, which the quiesce
        ///   parks but does not mask), steps no module while a graph is
        ///   prepared: `prepare_graph` closes interrupt-mode dispatch and waits out
        ///   every handler in flight on any core (`interrupt::close_dispatch`)
        ///   before it sizes a table, and dispatch reopens only when the new
        ///   graph registers an interrupt-mode module, after every table is sized.
        ///   The timer tick handler on each core touches atomics only.
        /// - A table a lock guards (the net-attach lane tables) is reserved
        ///   under that lock, which every reader of it holds.
        ///
        /// On a process host the old block is freed to the host's allocator
        /// at once, and the contract holds because the platform reads the
        /// kernel's tables from one thread: the scheduler (every module
        /// step, and every syscall and provider call a module makes) runs on
        /// it, and a rebuild is taken there between passes
        /// (`take_rebuild_request` in the domain loop), when no pass holds a
        /// slice. Every other thread the platform runs exchanges with the
        /// scheduler through state of its own and reads no kernel table; the
        /// platform's entry states each one.
        ///
        /// RP keeps the old block (see the module documentation).
        pub unsafe fn reserve(&self, ceiling: usize) -> Result<(), TableError> {
            // SAFETY: the caller's contract.
            unsafe { self.raw.reserve(ceiling) }
        }

        /// Commit slots until at least `n` are live (a whole number of
        /// segments, capped at the ceiling). `Err(Ceiling)` when `n` is past
        /// the ceiling; nothing is committed then.
        ///
        /// Callable through `&self` on a shared table: new slots are written
        /// before the count that exposes them is published.
        pub fn grow(&self, n: usize) -> Result<(), TableError> {
            self.raw.grow(n)
        }

        /// The committed slots, for a reader in interrupt context: a table no
        /// plan has sized reads as empty, and so does one an older plan sized
        /// (RP), without the revalidation a scheduler-side read makes.
        #[inline]
        pub fn committed(&self) -> &[T] {
            if self.raw.state.load(Ordering::Acquire) != sized() {
                return &[];
            }
            let len = self.raw.len.load(Ordering::Acquire);
            // SAFETY: as `slice`.
            unsafe {
                core::slice::from_raw_parts(self.raw.ptr.load(Ordering::Acquire) as *const T, len)
            }
        }

        /// Return every committed slot to its initial value.
        pub fn reinit(&mut self) {
            let init = self.init;
            for (i, slot) in self.iter_mut().enumerate() {
                *slot = init(i);
            }
        }

        #[inline]
        pub(super) fn slice(&self) -> &[T] {
            self.raw.revalidate();
            let len = self.raw.len.load(Ordering::Acquire);
            // SAFETY: `[0, len)` of the block is initialised, the pointer is
            // aligned and non-null (the dangling one when the table is empty),
            // and the block is not moved while a reference is live
            // (`reserve`'s contract).
            unsafe {
                core::slice::from_raw_parts(self.raw.ptr.load(Ordering::Acquire) as *const T, len)
            }
        }

        #[inline]
        pub(super) fn slice_mut(&mut self) -> &mut [T] {
            self.raw.revalidate();
            let len = *self.raw.len.get_mut();
            // SAFETY: as `slice`, with `&mut self` making the borrow unique.
            unsafe { core::slice::from_raw_parts_mut(*self.raw.ptr.get_mut() as *mut T, len) }
        }
    }

    #[cfg(feature = "process-host")]
    impl<T, const N: usize> Drop for Table<T, N> {
        fn drop(&mut self) {
            let reserved = *self.raw.reserved.get_mut();
            if reserved == 0 || self.raw.size == 0 {
                return;
            }
            let ptr = *self.raw.ptr.get_mut() as *mut T;
            let len = *self.raw.len.get_mut();
            // SAFETY: `[0, len)` is initialised and owned by this table.
            unsafe { core::ptr::drop_in_place(core::ptr::slice_from_raw_parts_mut(ptr, len)) };
            // SAFETY: the table's own block, allocated for `reserved` slots;
            // the table is going away.
            unsafe { free_block(ptr as *mut u8, reserved * self.raw.size, self.raw.align) };
        }
    }
}

// ── wasm: the profile's static array ──────────────────────────────────────

#[cfg(not(fluxor_planned_tables))]
mod imp {
    use super::TableError;

    /// A table of `N` slots, whole from the start.
    pub struct Table<T, const N: usize> {
        items: [T; N],
    }

    impl<T, const N: usize> Table<T, N> {
        /// A table holding `items`.
        pub const fn from_array(items: [T; N]) -> Self {
            Self { items }
        }

        /// The static size.
        pub const fn ceiling(&self) -> usize {
            N
        }

        /// Admit a ceiling of `ceiling` slots: the table already holds `N`.
        ///
        /// # Safety
        /// None on this backend; `unsafe` for parity with the planned one.
        pub unsafe fn reserve(&self, ceiling: usize) -> Result<(), TableError> {
            if ceiling > N {
                Err(TableError::Ceiling)
            } else {
                Ok(())
            }
        }

        /// Every slot: a static table is whole from the start.
        #[inline]
        pub fn committed(&self) -> &[T] {
            &self.items
        }

        /// Every slot is live already; refuse only past `N`.
        pub fn grow(&self, n: usize) -> Result<(), TableError> {
            if n > N {
                Err(TableError::Ceiling)
            } else {
                Ok(())
            }
        }

        #[inline]
        pub(super) fn slice(&self) -> &[T] {
            &self.items
        }

        #[inline]
        pub(super) fn slice_mut(&mut self) -> &mut [T] {
            &mut self.items
        }
    }
}

pub use imp::Table;

impl<T, const N: usize> Deref for Table<T, N> {
    type Target = [T];
    #[inline]
    fn deref(&self) -> &[T] {
        self.slice()
    }
}

impl<T, const N: usize> DerefMut for Table<T, N> {
    #[inline]
    fn deref_mut(&mut self) -> &mut [T] {
        self.slice_mut()
    }
}

impl<T, const N: usize> AsRef<[T]> for Table<T, N> {
    #[inline]
    fn as_ref(&self) -> &[T] {
        self
    }
}

impl<T, const N: usize> AsMut<[T]> for Table<T, N> {
    #[inline]
    fn as_mut(&mut self) -> &mut [T] {
        self
    }
}

// ── Parse tables ──────────────────────────────────────────────────────────

/// A list the boot-config parser fills: the module entries and the graph
/// edges. Writing slot `i` makes the list at least `i + 1` long (up to the
/// format's ceiling `N`); reading past the end reads the empty value. On the
/// static platforms it is an array of `N`.
#[cfg(feature = "process-host")]
pub struct ParseTable<T: Copy, const N: usize> {
    items: std::vec::Vec<T>,
    empty: T,
}

#[cfg(feature = "process-host")]
impl<T: Copy, const N: usize> ParseTable<T, N> {
    /// An empty list whose unwritten slots read as `empty`.
    pub const fn new(empty: T) -> Self {
        Self {
            items: std::vec::Vec::new(),
            empty,
        }
    }

    /// Room for `n` entries, so the parser's writes do not reallocate.
    pub fn reserve_entries(&mut self, n: usize) {
        let n = n.min(N);
        if n > self.items.len() {
            self.items.reserve(n - self.items.len());
        }
    }

    /// Drop every entry.
    pub fn clear(&mut self) {
        self.items.clear();
    }

    /// The format ceiling.
    pub const fn ceiling(&self) -> usize {
        N
    }
}

#[cfg(feature = "process-host")]
impl<T: Copy, const N: usize> Index<usize> for ParseTable<T, N> {
    type Output = T;
    #[inline]
    fn index(&self, i: usize) -> &T {
        self.items.get(i).unwrap_or(&self.empty)
    }
}

#[cfg(feature = "process-host")]
impl<T: Copy, const N: usize> IndexMut<usize> for ParseTable<T, N> {
    fn index_mut(&mut self, i: usize) -> &mut T {
        assert!(i < N, "parse table index {i} past its format ceiling {N}");
        if i >= self.items.len() {
            self.items.resize(i + 1, self.empty);
        }
        &mut self.items[i]
    }
}

/// Range indexing as an array's: over the entries written.
macro_rules! parse_table_ranges {
    ($($r:ty),*) => {$(
        #[cfg(feature = "process-host")]
        impl<T: Copy, const N: usize> Index<$r> for ParseTable<T, N> {
            type Output = [T];
            #[inline]
            fn index(&self, r: $r) -> &[T] {
                &self.items[r]
            }
        }
        #[cfg(feature = "process-host")]
        impl<T: Copy, const N: usize> IndexMut<$r> for ParseTable<T, N> {
            #[inline]
            fn index_mut(&mut self, r: $r) -> &mut [T] {
                &mut self.items[r]
            }
        }
    )*};
}
parse_table_ranges!(
    core::ops::Range<usize>,
    core::ops::RangeTo<usize>,
    core::ops::RangeFrom<usize>,
    core::ops::RangeFull,
    core::ops::RangeInclusive<usize>,
    core::ops::RangeToInclusive<usize>
);

#[cfg(feature = "process-host")]
impl<T: Copy, const N: usize> Deref for ParseTable<T, N> {
    type Target = [T];
    #[inline]
    fn deref(&self) -> &[T] {
        &self.items
    }
}

#[cfg(feature = "process-host")]
impl<T: Copy, const N: usize> DerefMut for ParseTable<T, N> {
    #[inline]
    fn deref_mut(&mut self) -> &mut [T] {
        &mut self.items
    }
}

#[cfg(feature = "process-host")]
impl<T: Copy, const N: usize> Clone for ParseTable<T, N> {
    fn clone(&self) -> Self {
        Self {
            items: self.items.clone(),
            empty: self.empty,
        }
    }
}

// ── aarch64: parse lists and scratch in transient carve blocks ────────────

/// A transient block of `n` slots of `T` from the carve allocator, or a null
/// block when `n` is 0 or the zone is exhausted.
#[cfg(feature = "boot-zone")]
fn take_slots<T>(n: usize) -> (*mut T, usize) {
    let size = core::mem::size_of::<T>();
    if n == 0 || size == 0 {
        return (
            core::ptr::NonNull::dangling().as_ptr(),
            if size == 0 { usize::MAX } else { 0 },
        );
    }
    match n
        .checked_mul(size)
        .and_then(|bytes| crate::kernel::mem::zone::take(bytes, core::mem::align_of::<T>()))
    {
        Some((p, bytes)) => (p as *mut T, bytes / size),
        None => {
            crate::error!(
                "[carve] transient block of {n} slots refused: the DRAM zone is exhausted"
            );
            (core::ptr::NonNull::dangling().as_ptr(), 0)
        }
    }
}

/// Return a block from [`take_slots`].
///
/// # Safety
/// `(ptr, cap)` is what `take_slots` returned and nothing references it.
#[cfg(feature = "boot-zone")]
unsafe fn give_slots<T>(ptr: *mut T, cap: usize) {
    let size = core::mem::size_of::<T>();
    if size == 0 || cap == 0 {
        return;
    }
    // SAFETY: the caller's contract.
    unsafe { crate::kernel::mem::zone::give(ptr as *mut u8, cap * size) };
}

/// The aarch64 parse list: a growable list in a transient carve block,
/// handed back for reuse when the list is dropped (the parser resets its
/// config by assigning an empty one, which drops the old).
#[cfg(feature = "boot-zone")]
pub struct ParseTable<T: Copy, const N: usize> {
    ptr: *mut T,
    len: usize,
    cap: usize,
    empty: T,
    /// Where a write lands when the block could not grow: dropped, counted.
    sink: T,
}

// SAFETY: the list owns its block exclusively; moving it moves that ownership.
#[cfg(feature = "boot-zone")]
unsafe impl<T: Copy + Send, const N: usize> Send for ParseTable<T, N> {}

#[cfg(feature = "boot-zone")]
impl<T: Copy, const N: usize> ParseTable<T, N> {
    /// An empty list whose unwritten slots read as `empty`.
    pub const fn new(empty: T) -> Self {
        Self {
            ptr: core::ptr::null_mut(),
            len: 0,
            cap: 0,
            empty,
            sink: empty,
        }
    }

    /// Move to a block of at least `n` slots, keeping the entries.
    fn regrow(&mut self, n: usize) -> bool {
        let (fresh, cap) = take_slots::<T>(n);
        if cap < n {
            if cap > 0 {
                // SAFETY: the block `take_slots` just returned, unused.
                unsafe { give_slots(fresh, cap) };
            }
            return false;
        }
        if self.len > 0 {
            // SAFETY: `[0, len)` of the old block is initialised; the new one
            // holds `cap >= n > len` slots; distinct blocks.
            unsafe { core::ptr::copy_nonoverlapping(self.ptr, fresh, self.len) };
        }
        let (old, old_cap) = (self.ptr, self.cap);
        self.ptr = fresh;
        self.cap = cap;
        if !old.is_null() {
            // SAFETY: the old block, which nothing references any more.
            unsafe { give_slots(old, old_cap) };
        }
        true
    }

    /// Room for `n` entries, so the parser's writes do not regrow.
    pub fn reserve_entries(&mut self, n: usize) {
        let n = n.min(N);
        if n > self.cap {
            self.regrow(n);
        }
    }

    /// Drop every entry.
    pub fn clear(&mut self) {
        self.len = 0;
    }

    /// The format ceiling.
    pub const fn ceiling(&self) -> usize {
        N
    }
}

#[cfg(feature = "boot-zone")]
impl<T: Copy, const N: usize> Drop for ParseTable<T, N> {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: the list's own block; it is going away.
            unsafe { give_slots(self.ptr, self.cap) };
        }
    }
}

#[cfg(feature = "boot-zone")]
impl<T: Copy, const N: usize> Index<usize> for ParseTable<T, N> {
    type Output = T;
    #[inline]
    fn index(&self, i: usize) -> &T {
        self.get(i).unwrap_or(&self.empty)
    }
}

#[cfg(feature = "boot-zone")]
impl<T: Copy, const N: usize> IndexMut<usize> for ParseTable<T, N> {
    fn index_mut(&mut self, i: usize) -> &mut T {
        if i >= N {
            crate::error!("[config] parse list index {i} past its format ceiling {N}; dropped");
            return &mut self.sink;
        }
        if i >= self.len {
            if i >= self.cap && !self.regrow((i + 1).max(self.cap * 2).max(16).min(N)) {
                crate::error!(
                    "[config] parse list could not grow to {} entries; dropped",
                    i + 1
                );
                return &mut self.sink;
            }
            for k in self.len..=i {
                // SAFETY: `k < cap`, inside the block.
                unsafe { self.ptr.add(k).write(self.empty) };
            }
            self.len = i + 1;
        }
        // SAFETY: `i < len`, initialised.
        unsafe { &mut *self.ptr.add(i) }
    }
}

#[cfg(feature = "boot-zone")]
macro_rules! parse_table_ranges_bcm {
    ($($r:ty),*) => {$(
        impl<T: Copy, const N: usize> Index<$r> for ParseTable<T, N> {
            type Output = [T];
            #[inline]
            fn index(&self, r: $r) -> &[T] {
                &(**self)[r]
            }
        }
        impl<T: Copy, const N: usize> IndexMut<$r> for ParseTable<T, N> {
            #[inline]
            fn index_mut(&mut self, r: $r) -> &mut [T] {
                &mut (**self)[r]
            }
        }
    )*};
}
#[cfg(feature = "boot-zone")]
parse_table_ranges_bcm!(
    core::ops::Range<usize>,
    core::ops::RangeTo<usize>,
    core::ops::RangeFrom<usize>,
    core::ops::RangeFull,
    core::ops::RangeInclusive<usize>,
    core::ops::RangeToInclusive<usize>
);

#[cfg(feature = "boot-zone")]
impl<T: Copy, const N: usize> Deref for ParseTable<T, N> {
    type Target = [T];
    #[inline]
    fn deref(&self) -> &[T] {
        if self.len == 0 {
            return &[];
        }
        // SAFETY: `[0, len)` of the block is initialised and owned by the list.
        unsafe { core::slice::from_raw_parts(self.ptr, self.len) }
    }
}

#[cfg(feature = "boot-zone")]
impl<T: Copy, const N: usize> DerefMut for ParseTable<T, N> {
    #[inline]
    fn deref_mut(&mut self) -> &mut [T] {
        if self.len == 0 {
            return &mut [];
        }
        // SAFETY: as `deref`, with `&mut self` making the borrow unique.
        unsafe { core::slice::from_raw_parts_mut(self.ptr, self.len) }
    }
}

#[cfg(feature = "boot-zone")]
impl<T: Copy, const N: usize> Clone for ParseTable<T, N> {
    fn clone(&self) -> Self {
        let mut out = Self::new(self.empty);
        if self.len > 0 && out.regrow(self.len) {
            // SAFETY: `[0, len)` of `self` is initialised; `out` holds at least
            // `len` slots; distinct blocks.
            unsafe { core::ptr::copy_nonoverlapping(self.ptr, out.ptr, self.len) };
            out.len = self.len;
        }
        out
    }
}

/// Build-time scratch on aarch64 (see [`scratch!`]): `n` slots in a transient
/// carve block, handed back when it is dropped.
#[cfg(feature = "boot-zone")]
pub struct Scratch<T: Clone> {
    ptr: *mut T,
    len: usize,
    cap: usize,
}

#[cfg(feature = "boot-zone")]
impl<T: Clone> Scratch<T> {
    /// `n` slots of `init`. Empty when the zone cannot hold it (logged).
    pub fn new(init: T, n: usize) -> Self {
        let (ptr, cap) = take_slots::<T>(n);
        let len = if cap >= n { n } else { 0 };
        for k in 0..len {
            // SAFETY: `k < n <= cap`, inside the block.
            unsafe { ptr.add(k).write(init.clone()) };
        }
        Self { ptr, len, cap }
    }
}

#[cfg(feature = "boot-zone")]
impl<T: Clone> Drop for Scratch<T> {
    fn drop(&mut self) {
        // SAFETY: `[0, len)` is initialised and owned by the scratch.
        unsafe {
            core::ptr::drop_in_place(core::ptr::slice_from_raw_parts_mut(self.ptr, self.len));
            give_slots(self.ptr, self.cap);
        }
    }
}

#[cfg(feature = "boot-zone")]
impl<T: Clone> Deref for Scratch<T> {
    type Target = [T];
    #[inline]
    fn deref(&self) -> &[T] {
        // SAFETY: `[0, len)` is initialised; the pointer is non-null (a
        // dangling one for an empty scratch).
        unsafe { core::slice::from_raw_parts(self.ptr, self.len) }
    }
}

#[cfg(feature = "boot-zone")]
impl<T: Clone> DerefMut for Scratch<T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut [T] {
        // SAFETY: as `deref`, unique through `&mut self`.
        unsafe { core::slice::from_raw_parts_mut(self.ptr, self.len) }
    }
}

/// The static platforms' parse table: the array of `N`.
#[cfg(not(any(feature = "process-host", feature = "boot-zone")))]
#[derive(Clone, Copy)]
pub struct ParseTable<T: Copy, const N: usize> {
    items: [T; N],
}

#[cfg(not(any(feature = "process-host", feature = "boot-zone")))]
impl<T: Copy, const N: usize> ParseTable<T, N> {
    /// `N` slots of `empty`.
    pub const fn new(empty: T) -> Self {
        Self { items: [empty; N] }
    }

    /// The list already holds `N`.
    pub fn reserve_entries(&mut self, _n: usize) {}

    /// The format ceiling.
    pub const fn ceiling(&self) -> usize {
        N
    }
}

#[cfg(not(any(feature = "process-host", feature = "boot-zone")))]
impl<T: Copy, const N: usize> Index<usize> for ParseTable<T, N> {
    type Output = T;
    #[inline]
    fn index(&self, i: usize) -> &T {
        &self.items[i]
    }
}

#[cfg(not(any(feature = "process-host", feature = "boot-zone")))]
impl<T: Copy, const N: usize> IndexMut<usize> for ParseTable<T, N> {
    #[inline]
    fn index_mut(&mut self, i: usize) -> &mut T {
        &mut self.items[i]
    }
}

#[cfg(not(any(feature = "process-host", feature = "boot-zone")))]
impl<T: Copy, const N: usize> Deref for ParseTable<T, N> {
    type Target = [T];
    #[inline]
    fn deref(&self) -> &[T] {
        &self.items
    }
}

#[cfg(not(any(feature = "process-host", feature = "boot-zone")))]
impl<T: Copy, const N: usize> DerefMut for ParseTable<T, N> {
    #[inline]
    fn deref_mut(&mut self) -> &mut [T] {
        &mut self.items
    }
}

// ── Scratch ───────────────────────────────────────────────────────────────

/// Build-time scratch of `n` slots of `$init`: a `Vec` on a process host (where `n` is
/// the graph's live count), a transient carve block on aarch64, the static
/// size `$cap` on the other platforms. Graph preparation and live adds use
/// it; a step never does.
#[macro_export]
macro_rules! scratch {
    ($init:expr; $cap:expr, $n:expr) => {{
        #[cfg(feature = "process-host")]
        {
            let _ = $cap;
            ::std::vec![$init; $n]
        }
        #[cfg(feature = "boot-zone")]
        {
            let _ = $cap;
            $crate::kernel::mem::table::Scratch::new($init, $n)
        }
        #[cfg(not(any(feature = "process-host", feature = "boot-zone")))]
        {
            let _ = $n;
            [$init; $cap]
        }
    }};
}
