//! Step guard timer — arms a hardware deadline before each module_step().
//!
//! # Architecture
//!
//! Before each `module_step()`, the scheduler arms a one-shot hardware timer
//! with the module's step deadline. On normal return, the timer is disarmed.
//! If the timer fires, the ISR records the overrun and disarms the alarm.
//!
//! An overrun is detected, never prevented: the module is not forced to
//! return, and the scheduler acts on the recorded flag only after the step
//! returns of its own accord. A module that never returns is not bounded by
//! this mechanism on any target.
//!
//! ## Platform backends
//!
//! Platform-specific timer setup (RP2350 TIMER1, RP2040 TIMER alarm3,
//! BCM2712 advisory elapsed-time check) is implemented in the HAL layer.
//! The `platform_init/arm/disarm` entry points are called by the HAL
//! implementations and by the ISR vectors in the platform files.
//!
//! On a process host and on wasm the guard's timer hooks are inert, so an
//! overrun is not observed at all. The forced-return trampoline that rewrites
//! a stacked PC belongs to the memory-protection fault path, not to this
//! timer.
//!
//! ## A module's own trap
//!
//! A module that panics ends its step in a trap carrying the panic's
//! location (`kernel_abi::trap::PANIC`). Every target takes it as a fault of
//! that module under its own policy: the platform's trap path records the
//! location ([`record_panic`]) and returns the kernel to the step boundary
//! (an exception return on a gated RP module, the step seam [`enter`] on a
//! hosted runtime, the host's catch on wasm), the scheduler takes the recorded
//! panic as the step's fault ([`take_panic`]) and pushes a
//! [`fault_type::PANIC`] record with the location into the fault ring.

use crate::atomic::{AtomicBool, AtomicI32, AtomicU16, AtomicU64, Ordering};
use crate::kernel::exec::scheduler::{ModuleId, NO_MODULE};
use crate::kernel::sys::hal;
use core::cell::UnsafeCell;

// ============================================================================
// Fault state machine
// ============================================================================

/// Module fault states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FaultState {
    /// Module is running normally.
    Running = 0,
    /// Module faulted (timeout or error). Excluded from step loop.
    Faulted = 1,
    /// Module is being recovered (state zeroed, channels drained).
    Recovering = 2,
    /// Module permanently terminated (max restarts exceeded or skip policy).
    Terminated = 3,
}

/// Fault recovery policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FaultPolicy {
    /// Terminate module, graph continues without it.
    Skip = 0,
    /// Partial restart: channels are flushed and the fault state machine
    /// moves back to `Running`, but state is *not* zeroed and
    /// `module_new()` is *not* re-called. See
    /// `scheduler::fault::restart` for the exact behaviour. Safe for
    /// stateless / idempotent modules; modules with stateful invariants
    /// should use `Skip` and rely on the graph operator to drain and reload.
    Restart = 1,
    /// Step-deadline overruns are RECORDED (fault counter, [guard]
    /// log, fault ring) but never fault the module. The policy for a
    /// module whose synchronous device ops carry a legitimate heavy
    /// tail: a FAT32/NVMe cache flush stalls every op queued behind
    /// it for 35-150 ms (pi5 rig measurement), so a hard deadline
    /// would terminate a storage module for latency it does not
    /// control. Step ERRORS (non-zero rc) still fault normally — only
    /// the overrun path is tolerated, and the deadline keeps its
    /// meaning as a telemetry threshold.
    Tolerate = 2,
}

impl FaultPolicy {
    /// The policy a composed graph's module record names.
    pub const fn from_graph(p: fluxor_contracts::graph::FaultPolicy) -> Self {
        match p {
            fluxor_contracts::graph::FaultPolicy::Skip => FaultPolicy::Skip,
            fluxor_contracts::graph::FaultPolicy::Restart => FaultPolicy::Restart,
            fluxor_contracts::graph::FaultPolicy::Tolerate => FaultPolicy::Tolerate,
        }
    }

    /// Whether the policy's whole effect stays on the faulting module, so a
    /// workload may choose it. Only `Skip` is: it terminates the module.
    /// `Tolerate` records an overrun and lets the module run on, so the
    /// domain's other modules pay for every late step and the deadline it
    /// was admitted under never binds it. `Restart` releases the module's
    /// provider layers and flushes its channels, which other owners may
    /// hold.
    pub const fn confined_to_module(self) -> bool {
        matches!(self, FaultPolicy::Skip)
    }
}

/// Fault type codes for last_fault_type.
pub mod fault_type {
    use crate::abi::contracts::workload::owners;
    /// No fault.
    pub const NONE: u8 = owners::FAULT_NONE;
    /// Step exceeded deadline (timeout).
    pub const TIMEOUT: u8 = owners::FAULT_TIMEOUT;
    /// Module returned error from step().
    pub const STEP_ERROR: u8 = owners::FAULT_STEP_ERROR;
    /// Module caused an MPU/MMU memory protection fault.
    pub const MPU_FAULT: u8 = owners::FAULT_MPU;
    /// Module panicked: its own trap, with the location in the record.
    pub const PANIC: u8 = owners::FAULT_PANIC;
    /// Module returned `Continue` with nothing that could wake it.
    pub const STRANDED: u8 = owners::FAULT_STRANDED;
}

/// A module's own trap, read from the trap instruction's immediate
/// (`kernel_abi::trap`): a panic carrying its location, or an abort without
/// one. Anything else is a protection fault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModuleTrap {
    Panic,
    Abort,
}

impl ModuleTrap {
    pub fn from_immediate(imm: u16) -> Option<ModuleTrap> {
        use crate::abi::kernel_abi::trap;
        match imm {
            trap::PANIC => Some(ModuleTrap::Panic),
            trap::ABORT => Some(ModuleTrap::Abort),
            _ => None,
        }
    }
}

/// The longest source path a panic location may name.
const PANIC_PATH_MAX: usize = 512;

/// The location a `ModuleTrap::Panic` carries in the first four argument
/// registers: `(file, line, column)`, the file read from the module's image
/// at `code_base..code_base + code_len`. The path is named as the module
/// sees it: an image offset where the image runs in place (an RP module),
/// the mapped address where the code is position-independent and the
/// pointer resolves PC-relative (an aarch64 module). `None` when the
/// registers describe neither inside the image.
///
/// # Safety
/// `code_base..code_base + code_len` must be readable.
pub unsafe fn panic_location(
    regs: [u64; 4],
    code_base: usize,
    code_len: usize,
) -> Option<(&'static str, u32, u32)> {
    let file = usize::try_from(regs[0]).ok()?;
    let len = usize::try_from(regs[1]).ok()?;
    if len == 0 || len > PANIC_PATH_MAX {
        return None;
    }
    let end = code_base.checked_add(code_len)?;
    let addr = if file >= code_base && file.checked_add(len)? <= end {
        file
    } else if file.checked_add(len)? <= code_len {
        code_base + file
    } else {
        return None;
    };
    let bytes = core::slice::from_raw_parts(addr as *const u8, len);
    let file = core::str::from_utf8(bytes).ok()?;
    Some((file, regs[2] as u32, regs[3] as u32))
}

/// The bytes of a panic's path a fault record keeps: the path's tail when
/// it is longer, so the file is always named.
pub const PANIC_PATH_BYTES: usize = 64;

/// Where a module panicked, as the fault ring carries it: the line, the
/// column, the path's whole length and its last [`PANIC_PATH_BYTES`] bytes.
/// A site with `path_len == 0` is a panic whose location the trap did not
/// carry (`kernel_abi::trap::ABORT`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PanicSite {
    pub line: u32,
    pub column: u32,
    /// The path's length as the module named it, which may exceed the
    /// bytes kept.
    pub path_len: u16,
    pub path: [u8; PANIC_PATH_BYTES],
}

impl PanicSite {
    /// A panic that carried no location.
    pub const NONE: PanicSite = PanicSite {
        line: 0,
        column: 0,
        path_len: 0,
        path: [0; PANIC_PATH_BYTES],
    };

    /// The site of a panic at `file:line:column`.
    pub fn new(file: &str, line: u32, column: u32) -> PanicSite {
        let mut site = PanicSite {
            line,
            column,
            path_len: file.len().min(usize::from(u16::MAX)) as u16,
            path: [0; PANIC_PATH_BYTES],
        };
        let b = file.as_bytes();
        let tail = &b[b.len().saturating_sub(PANIC_PATH_BYTES)..];
        site.path[..tail.len()].copy_from_slice(tail);
        site
    }

    /// The site a [`panic_location`] answer names, or [`PanicSite::NONE`].
    pub fn from_location(loc: Option<(&str, u32, u32)>) -> PanicSite {
        match loc {
            Some((file, line, column)) => PanicSite::new(file, line, column),
            None => PanicSite::NONE,
        }
    }

    /// The bytes of the path kept.
    pub fn kept(&self) -> usize {
        usize::from(self.path_len).min(PANIC_PATH_BYTES)
    }

    /// The path as kept: the whole path, or its tail when it was longer
    /// than [`PANIC_PATH_BYTES`]. Empty when the panic carried no location.
    pub fn path(&self) -> &str {
        core::str::from_utf8(&self.path[..self.kept()]).unwrap_or("")
    }

    /// Whether the trap carried a location.
    pub fn is_located(&self) -> bool {
        self.path_len != 0
    }
}

/// Per-module fault statistics (queryable via `provider_query`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct FaultStats {
    /// Total fault count since boot.
    pub fault_count: u16,
    /// Total restart count since boot.
    pub restart_count: u16,
    /// Type of last fault (fault_type::*).
    pub last_fault_type: u8,
    /// Current fault state (FaultState as u8).
    pub current_state: u8,
    /// Reserved for alignment.
    pub _reserved: u16,
    /// Ticks since last fault (0 if no fault yet).
    pub ticks_since_fault: u32,
}

impl FaultStats {
    /// Bytes of the `FAULT_STATS_QUERY` answer.
    pub const SIZE: usize = 12;

    /// The `FAULT_STATS_QUERY` answer: the fields in order, LE.
    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[0..2].copy_from_slice(&self.fault_count.to_le_bytes());
        b[2..4].copy_from_slice(&self.restart_count.to_le_bytes());
        b[4] = self.last_fault_type;
        b[5] = self.current_state;
        b[8..12].copy_from_slice(&self.ticks_since_fault.to_le_bytes());
        b
    }
}

/// What a module's own core has left for the primary to do to it. A core
/// other than the primary does not finalize, restart or terminate a module
/// itself: that work changes tables every domain reads and runs through
/// provider release hooks of any depth, so it is the primary's, taken with
/// the other cores parked. The module is not stepped while one is posted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PostedFault {
    /// Nothing is posted.
    None = 0,
    /// The step ran past its deadline.
    Timeout = 1,
    /// A protection fault.
    Protection = 2,
    /// The step returned the error in `posted_rc`.
    Error = 3,
    /// As `Error`, from a burst re-step.
    ErrorInBurst = 4,
    /// As `Error`, from the pipeline-refill hook.
    ErrorInRefill = 5,
    /// As `Error`, from the post-tick-flush hook.
    ErrorInFlush = 6,
    /// The module finished.
    Done = 7,
    /// As `Done`, from a burst re-step.
    DoneInBurst = 8,
    /// The module is `Faulted`: its policy is due a look (the quarantine,
    /// then the restart or the termination once its backoff has passed).
    Advance = 9,
    /// The step was forced out at its deadline (a gated entry stopped
    /// mid-run).
    ForcedOut = 10,
    /// The module panicked; its site is in the posting core's slot
    /// ([`take_posted_panic`]).
    Panic = 11,
    /// The module returned `Continue` with nothing that could wake it.
    Stranded = 12,
}

/// Per-module fault bookkeeping (stored in SchedulerState).
#[derive(Clone, Copy)]
pub struct ModuleFaultInfo {
    /// Current fault state.
    pub state: FaultState,
    /// Fault recovery policy.
    pub policy: FaultPolicy,
    /// Total fault count.
    pub fault_count: u16,
    /// Total restart count.
    pub restart_count: u16,
    /// Maximum allowed restarts (0 = unlimited for Skip, but Skip doesn't restart).
    pub max_restarts: u16,
    /// Backoff time in ms between restart attempts.
    pub restart_backoff_ms: u16,
    /// Type of last fault.
    pub last_fault_type: u8,
    /// The module's domain's pass count at the last fault: feeds the ABI
    /// `FaultStats.ticks_since_fault` (a diagnostic, counted in passes).
    pub last_fault_tick: u32,
    /// Wall clock (ms, `hal::now_millis()`) at the last fault: the
    /// quarantine and cascade windows measure from it.
    pub last_fault_ms: u64,
    /// Wall clock (ms, `hal::now_millis()`) before which a `Faulted`
    /// module is not restarted.
    pub restart_not_before_ms: u64,
    /// Step deadline in microseconds (0 = use default).
    pub step_deadline_us: u32,
    /// Optional override for the deadline applied during a `Burst`
    /// re-step loop. When set (`> 0`), the burst path uses this value
    /// directly instead of the multiplier-derived `step_deadline_us *
    /// BURST_MULTIPLIER`, so modules with asymmetric typical-vs-burst
    /// step times (TCP retransmit path, codec keyframe decode) can
    /// declare both numbers explicitly rather than sizing the typical
    /// deadline for the worst case. `0` selects the multiplier path.
    pub step_deadline_burst_us: u32,
    /// Index of a paired module. When this module faults and the
    /// partner has also faulted within `QUARANTINE_WINDOW_MS`,
    /// both are terminated regardless of individual `FaultPolicy`.
    /// `NO_MODULE` means no partner declared. Used by tightly-coupled
    /// pairs (TLS handshake + transport, codec pair-stream) where
    /// one half's failure invalidates the other.
    pub quarantine_partner: ModuleId,
    /// What the module's core has left for the primary, and the error code
    /// that goes with it.
    pub posted: PostedFault,
    pub posted_rc: i32,
}

impl Default for ModuleFaultInfo {
    fn default() -> Self {
        Self::new()
    }
}

impl ModuleFaultInfo {
    pub const fn new() -> Self {
        Self {
            state: FaultState::Running,
            policy: FaultPolicy::Skip,
            fault_count: 0,
            restart_count: 0,
            max_restarts: 3,
            restart_backoff_ms: 100,
            last_fault_type: fault_type::NONE,
            last_fault_tick: 0,
            last_fault_ms: 0,
            restart_not_before_ms: 0,
            step_deadline_us: 0,
            step_deadline_burst_us: 0,
            quarantine_partner: NO_MODULE,
            posted: PostedFault::None,
            posted_rc: 0,
        }
    }

    /// Leave `what` for the primary, unless something is already posted:
    /// the first outcome stands until the primary has taken it. Returns
    /// whether it was recorded.
    pub fn post(&mut self, what: PostedFault, rc: i32) -> bool {
        if self.posted != PostedFault::None {
            return false;
        }
        self.posted = what;
        self.posted_rc = rc;
        true
    }

    /// Take what is posted, leaving nothing.
    pub fn take_posted(&mut self) -> (PostedFault, i32) {
        let taken = (self.posted, self.posted_rc);
        self.posted = PostedFault::None;
        self.posted_rc = 0;
        taken
    }

    /// Get the effective step deadline in microseconds.
    #[inline(always)]
    pub fn effective_deadline_us(&self) -> u32 {
        if self.step_deadline_us > 0 {
            self.step_deadline_us
        } else {
            DEFAULT_STEP_DEADLINE_US
        }
    }

    /// Effective burst deadline override in microseconds, or `None`
    /// to use the `step_deadline_us * BURST_MULTIPLIER` fallback.
    #[inline(always)]
    pub fn explicit_burst_deadline_us(&self) -> Option<u32> {
        if self.step_deadline_burst_us > 0 {
            Some(self.step_deadline_burst_us)
        } else {
            None
        }
    }

    /// Record a fault event.
    pub fn record_fault(&mut self, fault_kind: u8, tick: u32) {
        self.fault_count = self.fault_count.saturating_add(1);
        self.last_fault_type = fault_kind;
        self.last_fault_tick = tick;
        self.last_fault_ms = hal::now_millis();
    }

    /// Check if restart is allowed (policy + max_restarts).
    pub fn can_restart(&self) -> bool {
        if self.policy != FaultPolicy::Restart {
            return false;
        }
        if self.max_restarts == 0 {
            return false;
        }
        self.restart_count < self.max_restarts
    }

    /// Geometric backoff before the next restart attempt, in
    /// milliseconds: the configured base scaled by `2^restart_count` (capped
    /// at 2^8), so a module faulting on every restart pays exponentially
    /// longer waits up to its `max_restarts`.
    pub fn effective_backoff_ms(&self) -> u32 {
        let base = self.restart_backoff_ms as u32;
        let shift = (self.restart_count as u32).min(8);
        base.saturating_mul(1u32 << shift)
    }

    /// Build a FaultStats snapshot for `provider_query`.
    pub fn to_stats(&self, current_tick: u32) -> FaultStats {
        let ticks_since = if self.last_fault_tick > 0 && current_tick >= self.last_fault_tick {
            current_tick - self.last_fault_tick
        } else {
            0
        };
        FaultStats {
            fault_count: self.fault_count,
            restart_count: self.restart_count,
            last_fault_type: self.last_fault_type,
            current_state: self.state as u8,
            _reserved: 0,
            ticks_since_fault: ticks_since,
        }
    }
}

// ============================================================================
// Step guard timer
// ============================================================================

/// Default step deadline. A deadline is a fault threshold, not a budget,
/// so it is sized to the machine the code runs on: the chip says
/// (`platform::chip`), 2 ms on silicon.
pub const DEFAULT_STEP_DEADLINE_US: u32 = crate::kernel::config::DEFAULT_STEP_DEADLINE_US;

/// Burst multiplier — burst deadline = step_deadline * this.
pub const BURST_MULTIPLIER: u32 = 8;

/// Maximum cores the step-guard state arrays size for. Matches
/// `scheduler::MAX_DOMAINS` (4); on single-core platforms (RP /
/// a process host / wasm) only index 0 is used. Every step-guard atomic is
/// indexed by `hal::core_id()` so two cores arming their own steps
/// in parallel cannot clobber each other's guarded-module / timeout
/// / MPU-fault state.
pub const MAX_STEP_GUARD_CORES: usize = 4;

/// Per-core flag: set by timer ISR when a step times out.
/// Checked by the scheduler running on that core after each step()
/// call.
static STEP_TIMED_OUT: [AtomicBool; MAX_STEP_GUARD_CORES] = [
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
];

/// Per-core flag: the step that timed out was forced out by the protection
/// backend (a gated entry stopped at its deadline), not merely late. A
/// forced-out step did not finish, so no policy may treat it as late work.
static STEP_FORCED_OUT: [AtomicBool; MAX_STEP_GUARD_CORES] = [
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
];

/// Per-core module index that the guard is armed for (for ISR
/// context). `NO_MODULE` means no module is currently guarded on that core.
static GUARDED_MODULE: [AtomicU16; MAX_STEP_GUARD_CORES] = [
    AtomicU16::new(NO_MODULE),
    AtomicU16::new(NO_MODULE),
    AtomicU16::new(NO_MODULE),
    AtomicU16::new(NO_MODULE),
];

/// Per-core armed flag. The platform `step_guard_arm` sets this
/// before reading `GUARDED_MODULE`; `step_guard_disarm` clears it.
static GUARD_ARMED: [AtomicBool; MAX_STEP_GUARD_CORES] = [
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
];

/// Per-core MPU/MMU fault flag, set by the protection-fault handler
/// on the offending core.
static MPU_FAULT_PENDING: [AtomicBool; MAX_STEP_GUARD_CORES] = [
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
];

/// Per-core panic flag, set by the platform's trap path on the core the
/// module panicked on, with the site in [`PANIC_SITE`].
static PANIC_PENDING: [AtomicBool; MAX_STEP_GUARD_CORES] =
    [const { AtomicBool::new(false) }; MAX_STEP_GUARD_CORES];

/// One site per core.
struct PanicSlots(UnsafeCell<[PanicSite; MAX_STEP_GUARD_CORES]>);

// SAFETY: each core writes its own slot from its trap path and reads it from
// its own pass (`take_panic`); the posted slot is written by its core before
// the post is visible and read by the primary with that core parked.
unsafe impl Sync for PanicSlots {}

/// The site of the panic each core's flag describes.
static PANIC_SITE: PanicSlots =
    PanicSlots(UnsafeCell::new([PanicSite::NONE; MAX_STEP_GUARD_CORES]));

/// The site a core posted for the primary, with the module it belongs to
/// (`NO_MODULE`: none). A core steps other modules between the post and the
/// primary's take, so a second panic on the same core replaces the site and
/// the first is recorded without its location, never lost as a fault.
static POSTED_PANIC: PanicSlots =
    PanicSlots(UnsafeCell::new([PanicSite::NONE; MAX_STEP_GUARD_CORES]));
static POSTED_PANIC_MODULE: [AtomicU16; MAX_STEP_GUARD_CORES] =
    [const { AtomicU16::new(NO_MODULE) }; MAX_STEP_GUARD_CORES];

/// Per-core time, in microseconds, the kernel held the core for inside the
/// step it is running: time that is not the module's (a masked flash
/// operation, a park for another core's). Cleared when a step starts; the
/// scheduler takes it out of the time it records for the step.
static EXCLUDED_US: [crate::atomic::AtomicU32; MAX_STEP_GUARD_CORES] =
    [const { crate::atomic::AtomicU32::new(0) }; MAX_STEP_GUARD_CORES];

/// A step starts on this core: nothing is excluded from it yet.
#[inline]
pub fn begin_step() {
    EXCLUDED_US[cur_core()].store(0, Ordering::Relaxed);
}

/// The kernel held this core for `us` microseconds inside the running step.
/// Kept by [`kernel_time`].
#[inline]
fn exclude(us: u32) {
    let slot = &EXCLUDED_US[cur_core()];
    slot.store(
        slot.load(Ordering::Relaxed).saturating_add(us),
        Ordering::Relaxed,
    );
}

/// The time excluded from the step running on this core, since
/// [`begin_step`].
#[inline]
pub fn excluded_us() -> u32 {
    EXCLUDED_US[cur_core()].load(Ordering::Relaxed)
}

/// `elapsed_us` of wall clock, less the part of `excluded_us` that fell
/// inside it: what a step that took `elapsed_us` is charged when the kernel
/// held its core for `excluded_us` of that.
#[inline]
pub const fn charged(elapsed_us: u64, excluded_us: u32) -> u64 {
    elapsed_us.saturating_sub(excluded_us as u64)
}

/// Per-core time, in microseconds, the platform lets the armed step run past
/// its deadline: on RP, the refill of an execute-in-place cache a flash
/// write emptied. Cleared when a step is armed.
static ALLOWANCE_US: [crate::atomic::AtomicU32; MAX_STEP_GUARD_CORES] =
    [const { crate::atomic::AtomicU32::new(0) }; MAX_STEP_GUARD_CORES];

/// The platform armed this core's step, or moved its deadline, `us` past the
/// deadline it was asked for. Called by the platform's guard.
#[inline]
pub fn note_allowance(us: u32) {
    ALLOWANCE_US[cur_core()].store(us, Ordering::Relaxed);
}

/// What the platform lets the step armed on this core run past its
/// deadline.
#[inline]
pub fn allowance_us() -> u32 {
    ALLOWANCE_US[cur_core()].load(Ordering::Relaxed)
}

/// How deep in [`kernel_time`] each core is, and when its outermost hold
/// began.
static HOLD_DEPTH: [crate::atomic::AtomicU32; MAX_STEP_GUARD_CORES] =
    [const { crate::atomic::AtomicU32::new(0) }; MAX_STEP_GUARD_CORES];
static HOLD_FROM: [AtomicU64; MAX_STEP_GUARD_CORES] =
    [const { AtomicU64::new(0) }; MAX_STEP_GUARD_CORES];

/// The kernel holds this core, inside whatever step it is running, until
/// the returned token drops: a wait for another core or for a quiesce, a
/// call served for another core, a flash operation. The one way kernel time
/// is kept off a step.
///
/// The outermost hold stops the guard as it begins, so a deadline that comes
/// due while the kernel holds the core is never taken as the step's timeout,
/// whether interrupts are masked meanwhile or not; when it ends the deadline
/// moves past the hold and the time is left out of what the step is charged.
/// A hold inside another is part of it. A deadline the step had passed before
/// the hold began is still its timeout.
#[must_use = "the kernel holds the core until the token drops"]
pub fn kernel_time() -> KernelTime {
    let _masked = crate::kernel::sys::guard::KernelGuard::acquire();
    let core = cur_core();
    let depth = HOLD_DEPTH[core].load(Ordering::Relaxed);
    HOLD_DEPTH[core].store(depth + 1, Ordering::Relaxed);
    if depth == 0 {
        HOLD_FROM[core].store(hal::now_micros(), Ordering::Relaxed);
        hal::step_guard_pause();
    }
    KernelTime {
        _core_local: core::marker::PhantomData,
    }
}

/// A hold from [`kernel_time`]. It ends on the core it began on.
pub struct KernelTime {
    _core_local: core::marker::PhantomData<*const ()>,
}

impl Drop for KernelTime {
    fn drop(&mut self) {
        let _masked = crate::kernel::sys::guard::KernelGuard::acquire();
        let core = cur_core();
        let depth = HOLD_DEPTH[core].load(Ordering::Relaxed).saturating_sub(1);
        HOLD_DEPTH[core].store(depth, Ordering::Relaxed);
        if depth != 0 {
            return;
        }
        let held = hal::now_micros().saturating_sub(HOLD_FROM[core].load(Ordering::Relaxed));
        let held = u32::try_from(held).unwrap_or(u32::MAX);
        exclude(held);
        hal::step_guard_resume(held);
    }
}

#[inline(always)]
fn cur_core() -> usize {
    let id = crate::kernel::sys::hal::core_id();
    if id < MAX_STEP_GUARD_CORES {
        id
    } else {
        0
    }
}

/// Check if the last step timed out on the current core (and clear
/// the flag).
#[inline]
pub fn check_and_clear_timeout() -> bool {
    STEP_TIMED_OUT[cur_core()].swap(false, Ordering::AcqRel)
}

/// Record an MPU/MMU fault for the current module on the current core.
/// Called from the MemManage (Cortex-M) or Data Abort (aarch64) handler.
pub fn record_mpu_fault(module_idx: usize) {
    let c = cur_core();
    MPU_FAULT_PENDING[c].store(true, Ordering::Release);
    GUARDED_MODULE[c].store(module_idx as ModuleId, Ordering::Release);
}

/// Record that module `module_idx` panicked at `site`, on the current core.
/// Called from the platform's trap path (the RP exception, a hosted
/// runtime's step seam, the wasm host's catch) before the kernel is back at the step
/// boundary; the scheduler takes it with [`take_panic`].
pub fn record_panic(module_idx: usize, site: PanicSite) {
    let c = cur_core();
    // SAFETY: this core's own slot, written before the flag is released.
    unsafe {
        (*PANIC_SITE.0.get())[c] = site;
    }
    PANIC_PENDING[c].store(true, Ordering::Release);
    GUARDED_MODULE[c].store(module_idx as ModuleId, Ordering::Release);
}

/// Whether a panic was recorded on the current core since the step began,
/// cleared. The site stays in the core's slot for [`panic_site`]: the step
/// path carries one flag, and the fault path, which runs before this core
/// steps again, reads the site.
#[inline]
pub fn take_panic() -> bool {
    PANIC_PENDING[cur_core()].swap(false, Ordering::AcqRel)
}

/// The site of the current core's last panic ([`record_panic`] or
/// [`stage_panic_site`]).
#[inline(never)]
pub fn panic_site() -> PanicSite {
    // SAFETY: this core's own slot, written by this core before the fault
    // that reads it is taken.
    unsafe { (*PANIC_SITE.0.get())[cur_core()] }
}

/// Put `site` in the current core's slot: the primary taking a fault another
/// core posted records it from here, as it does its own.
#[inline(never)]
pub fn stage_panic_site(site: PanicSite) {
    // SAFETY: this core's own slot; the primary is between steps.
    unsafe {
        (*PANIC_SITE.0.get())[cur_core()] = site;
    }
}

/// Leave `module_idx`'s panic site, from the current core's slot, for the
/// primary.
pub fn post_panic(module_idx: usize) {
    let c = cur_core();
    let site = panic_site();
    // SAFETY: this core's own posted slot, written before the module index
    // is released; the primary reads it with this core parked.
    unsafe {
        (*POSTED_PANIC.0.get())[c] = site;
    }
    POSTED_PANIC_MODULE[c].store(module_idx as ModuleId, Ordering::Release);
}

/// The site `core` posted for `module_idx`, taken; [`PanicSite::NONE`] when
/// the slot now describes another module's panic. Called on the primary with
/// `core` parked.
pub fn take_posted_panic(core: usize, module_idx: usize) -> PanicSite {
    let Some(slot) = POSTED_PANIC_MODULE.get(core) else {
        return PanicSite::NONE;
    };
    if slot
        .compare_exchange(
            module_idx as ModuleId,
            NO_MODULE,
            Ordering::AcqRel,
            Ordering::Relaxed,
        )
        .is_err()
    {
        return PanicSite::NONE;
    }
    // SAFETY: `core` is parked; the slot was written before the index.
    unsafe { (*POSTED_PANIC.0.get())[core] }
}

/// Run a module's entry `f` at the step boundary. Where the platform has a
/// step seam ([`hal::step_seam`], a hosted runtime) a trap the module takes
/// inside it (its panic, `kernel_abi::trap`) returns here with `None` after
/// the platform recorded it ([`record_panic`]). Elsewhere the entry returns
/// as it does, a gated module's trap returning through the protection
/// backend's exception return.
#[inline]
pub(crate) fn enter<R>(f: impl FnOnce() -> R) -> Option<R> {
    let Some(seam) = crate::kernel::sys::hal::step_seam() else {
        return Some(f());
    };
    let mut out: Option<R> = None;
    let mut f = Some(f);
    let mut run = || {
        if let Some(f) = f.take() {
            out = Some(f());
        }
    };
    if seam(&mut run) {
        out
    } else {
        None
    }
}

/// The first node-owned module the fault machine terminated since the last
/// take (`NO_MODULE`: none): a plain run on a process host ends with it. A
/// workload's module is never noted here; its owner's status reports it.
static TERMINATED: AtomicU16 = AtomicU16::new(NO_MODULE);

/// The fault policy terminated `module_idx`: a `Skip`, an exhausted
/// `Restart`, a quarantine.
pub fn note_terminated(module_idx: usize) {
    let _ = TERMINATED.compare_exchange(
        NO_MODULE,
        module_idx as ModuleId,
        Ordering::AcqRel,
        Ordering::Relaxed,
    );
}

/// The first module terminated by its fault policy since the last call,
/// cleared.
pub fn take_terminated() -> Option<usize> {
    match TERMINATED.swap(NO_MODULE, Ordering::AcqRel) {
        NO_MODULE => None,
        idx => Some(usize::from(idx)),
    }
}

/// Record that a gated module was forced out of an entry for running past
/// its step deadline. The scheduler handles it exactly as a step the guard
/// alarm caught: the module's timeout policy applies.
pub fn record_forced_timeout(module_idx: usize) {
    let c = cur_core();
    STEP_FORCED_OUT[c].store(true, Ordering::Release);
    STEP_TIMED_OUT[c].store(true, Ordering::Release);
    GUARDED_MODULE[c].store(module_idx as ModuleId, Ordering::Release);
}

/// Whether the current core's last timeout was a forced-out entry (and
/// clear): the timeout policy reads it so `Tolerate` never lets a step that
/// was stopped mid-run count as one that ran late.
#[inline]
pub fn take_forced_out() -> bool {
    STEP_FORCED_OUT[cur_core()].swap(false, Ordering::AcqRel)
}

/// Check if an MPU fault is pending on the current core (and clear).
#[inline]
pub fn check_and_clear_mpu_fault() -> bool {
    MPU_FAULT_PENDING[cur_core()].swap(false, Ordering::AcqRel)
}

/// Check if a timeout is pending on the current core without clearing.
#[inline]
pub fn is_timed_out() -> bool {
    STEP_TIMED_OUT[cur_core()].load(Ordering::Acquire)
}

// ============================================================================
// Platform backend entry points (called by HAL implementations)
// ============================================================================

/// Set the timeout flag for the current core. Called by platform timer ISR.
pub fn set_timed_out() {
    STEP_TIMED_OUT[cur_core()].store(true, Ordering::Release);
}

/// Clear the timeout flag for the current core. Called by platform arm.
pub fn clear_timed_out() {
    STEP_TIMED_OUT[cur_core()].store(false, Ordering::Release);
}

/// Set the armed flag for the current core. Called by platform arm.
pub fn set_armed(armed: bool) {
    GUARD_ARMED[cur_core()].store(armed, Ordering::Release);
}

/// Check if armed on the current core. Called by platform disarm/post-check.
pub fn is_armed() -> bool {
    GUARD_ARMED[cur_core()].load(Ordering::Acquire)
}

/// Per-core step window for a platform that checks the deadline after the
/// step against a free-running counter: where the counter stood when the step
/// was armed, and the deadline in counter ticks. Per core, because each core
/// arms and checks its own steps.
static WINDOW_START: [AtomicU64; MAX_STEP_GUARD_CORES] =
    [const { AtomicU64::new(0) }; MAX_STEP_GUARD_CORES];
static WINDOW_TICKS: [AtomicU64; MAX_STEP_GUARD_CORES] =
    [const { AtomicU64::new(0) }; MAX_STEP_GUARD_CORES];

/// Record this core's step window. Called by platform arm.
pub fn set_window(start: u64, deadline_ticks: u64) {
    let c = cur_core();
    WINDOW_START[c].store(start, Ordering::Relaxed);
    WINDOW_TICKS[c].store(deadline_ticks, Ordering::Relaxed);
}

/// This core's step window, `(start, deadline_ticks)`. Called by platform
/// post-check, on the core that armed it.
pub fn window() -> (u64, u64) {
    let c = cur_core();
    (
        WINDOW_START[c].load(Ordering::Relaxed),
        WINDOW_TICKS[c].load(Ordering::Relaxed),
    )
}

// ============================================================================
// Platform-agnostic API
// ============================================================================

/// Initialize the step guard hardware for the current platform.
pub fn init() {
    hal::step_guard_init();
}

/// Arm the step guard with a deadline in microseconds. Records the
/// guarded module index on the current core's slot so the timer ISR
/// / MPU fault handler can identify which module timed out without
/// stepping on another core's guarded module.
#[cfg_attr(
    all(feature = "xip", feature = "smp"),
    link_section = ".data.ram_func.step_guard_arm"
)]
pub fn arm(deadline_us: u32) {
    STEP_FORCED_OUT[cur_core()].store(false, Ordering::Release);
    GUARDED_MODULE[cur_core()].store(
        crate::kernel::exec::scheduler::current_module_id(),
        Ordering::Release,
    );
    ALLOWANCE_US[cur_core()].store(0, Ordering::Relaxed);
    hal::step_guard_arm(deadline_us);
}

/// Disarm the step guard (normal return path).
#[inline]
pub fn disarm() {
    GUARDED_MODULE[cur_core()].store(NO_MODULE, Ordering::Release);
    hal::step_guard_disarm();
}

/// The module whose step the guard is charging on this core, from
/// [`arm`] to [`disarm`]: the stepped module, whatever provider frame is
/// running inside its step. `None` outside a guarded step.
#[inline(always)]
pub fn guarded_module() -> Option<usize> {
    let id = GUARDED_MODULE[cur_core()].load(Ordering::Acquire);
    (id != NO_MODULE).then_some(id as usize)
}

/// Post-step check for aarch64 (software elapsed check).
/// On Cortex-M this is a no-op (hardware ISR sets the flag).
#[inline]
pub fn post_step_check() {
    hal::step_guard_post_check();
}

// ============================================================================
// Fault monitor: broadcast fault records to a subscribing module
// ============================================================================

/// Externally-visible fault record. Kept compact; serialised LE for monitors.
///
/// Wire layout ([`FaultRecord::SIZE`] bytes), offsets in [`fault_record`]:
///   bytes 0-1:   module_idx (u16 LE)
///   bytes 2-3:   caused_by (u16 LE) — module index of the upstream that
///                faulted within the cascade window, or `NO_MODULE` (0xFFFF)
///                if independent.
///   byte 4:      fault_kind
///   byte 5:      0
///   bytes 6-7:   fault_count (u16 LE)
///   bytes 8-11:  tick (u32 LE)
///   bytes 12-13: restart_count (u16 LE)
///   bytes 14-15: 0
///   bytes 16-19: line (u32 LE) — a `PANIC`'s source line, else 0
///   bytes 20-23: column (u32 LE) — its column, else 0
///   bytes 24-25: path_len (u16 LE) — the length of the path the panic
///                named, 0 when the fault carried no location
///   bytes 26-31: 0
///   bytes 32-95: path — its last `min(path_len, 64)` bytes, zero-padded
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct FaultRecord {
    /// Module index (0..MAX_MODULES).
    pub module_idx: ModuleId,
    /// Cascade origin — upstream module index that faulted within
    /// the cascade window (ms) of this fault, or `NO_MODULE` for independent.
    pub caused_by: ModuleId,
    /// Fault type (fault_type::*).
    pub fault_kind: u8,
    /// Cumulative fault count for this module after this event.
    pub fault_count: u16,
    /// Tick at which the fault was observed.
    pub tick: u32,
    /// Cumulative restart count for this module after this event.
    pub restart_count: u16,
    /// Where a `PANIC` was taken; [`PanicSite::NONE`] for every other kind.
    pub site: PanicSite,
}

impl Default for FaultRecord {
    fn default() -> Self {
        FaultRecord {
            module_idx: 0,
            caused_by: NO_MODULE,
            fault_kind: 0,
            fault_count: 0,
            tick: 0,
            restart_count: 0,
            site: PanicSite::NONE,
        }
    }
}

/// The byte offsets of a [`FaultRecord`] on the wire.
pub mod fault_record {
    pub const MODULE_IDX: usize = 0;
    pub const CAUSED_BY: usize = 2;
    pub const FAULT_KIND: usize = 4;
    pub const FAULT_COUNT: usize = 6;
    pub const TICK: usize = 8;
    pub const RESTART_COUNT: usize = 12;
    pub const LINE: usize = 16;
    pub const COLUMN: usize = 20;
    pub const PATH_LEN: usize = 24;
    pub const PATH: usize = 32;
}

impl FaultRecord {
    pub const SIZE: usize = fault_record::PATH + PANIC_PATH_BYTES;

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        use fault_record as o;
        let mut b = [0u8; Self::SIZE];
        b[o::MODULE_IDX..o::MODULE_IDX + 2].copy_from_slice(&self.module_idx.to_le_bytes());
        b[o::CAUSED_BY..o::CAUSED_BY + 2].copy_from_slice(&self.caused_by.to_le_bytes());
        b[o::FAULT_KIND] = self.fault_kind;
        b[o::FAULT_COUNT..o::FAULT_COUNT + 2].copy_from_slice(&self.fault_count.to_le_bytes());
        b[o::TICK..o::TICK + 4].copy_from_slice(&self.tick.to_le_bytes());
        b[o::RESTART_COUNT..o::RESTART_COUNT + 2]
            .copy_from_slice(&self.restart_count.to_le_bytes());
        b[o::LINE..o::LINE + 4].copy_from_slice(&self.site.line.to_le_bytes());
        b[o::COLUMN..o::COLUMN + 4].copy_from_slice(&self.site.column.to_le_bytes());
        b[o::PATH_LEN..o::PATH_LEN + 2].copy_from_slice(&self.site.path_len.to_le_bytes());
        b[o::PATH..o::PATH + PANIC_PATH_BYTES].copy_from_slice(&self.site.path);
        b
    }

    /// A record read back from its wire bytes; `None` when `b` is short.
    pub fn from_bytes(b: &[u8]) -> Option<FaultRecord> {
        use fault_record as o;
        let b = b.get(..Self::SIZE)?;
        let u16_at = |at: usize| u16::from_le_bytes([b[at], b[at + 1]]);
        let u32_at = |at: usize| u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
        let mut path = [0u8; PANIC_PATH_BYTES];
        path.copy_from_slice(&b[o::PATH..o::PATH + PANIC_PATH_BYTES]);
        Some(FaultRecord {
            module_idx: u16_at(o::MODULE_IDX),
            caused_by: u16_at(o::CAUSED_BY),
            fault_kind: b[o::FAULT_KIND],
            fault_count: u16_at(o::FAULT_COUNT),
            tick: u32_at(o::TICK),
            restart_count: u16_at(o::RESTART_COUNT),
            site: PanicSite {
                line: u32_at(o::LINE),
                column: u32_at(o::COLUMN),
                path_len: u16_at(o::PATH_LEN),
                path,
            },
        })
    }
}

/// Ring of recent fault records. Producer and consumer both run on the
/// kernel thread; atomics guard the indices so an ISR that flags a pending
/// fault and the thread-mode push cannot race.
const FAULT_RING_CAP: usize = 16;

struct FaultRing {
    records: UnsafeCell<[FaultRecord; FAULT_RING_CAP]>,
    head: AtomicU16,
    tail: AtomicU16,
}

// SAFETY: The actual push always happens in thread mode from the scheduler
// (`scheduler::fault::fault`). ISRs only set
// a pending flag; they never touch this ring directly.
unsafe impl Sync for FaultRing {}

static FAULT_RING: FaultRing = FaultRing {
    records: UnsafeCell::new(
        [FaultRecord {
            module_idx: 0,
            caused_by: NO_MODULE,
            fault_kind: 0,
            fault_count: 0,
            tick: 0,
            restart_count: 0,
            site: PanicSite::NONE,
        }; FAULT_RING_CAP],
    ),
    head: AtomicU16::new(0),
    tail: AtomicU16::new(0),
};

/// Event handle to signal on fault (set by FAULT_MONITOR_SUBSCRIBE syscall).
/// -1 means no subscriber.
static FAULT_EVENT_HANDLE: AtomicI32 = AtomicI32::new(-1);

/// Register an event handle to be signaled whenever a fault is recorded.
/// Pass -1 to unsubscribe. Returns 0.
pub fn subscribe(event_handle: i32) -> i32 {
    FAULT_EVENT_HANDLE.store(event_handle, Ordering::Release);
    0
}

/// Push a fault record into the ring and signal the subscribed event.
/// Safe to call from scheduler thread context. Drops oldest if full.
pub fn push_fault(rec: FaultRecord) {
    // Emit on the host-facing log transport so `fluxor rig monitor` can
    // parse faults without a second channel — operators see the cascade
    // origin alongside the regular counters without decoding the binary
    // FaultRecord stream separately.
    if rec.site.is_located() {
        crate::info!(
            "MON_FAULT mod={} kind={} fault_count={} restart_count={} caused_by={} tick={} at={}:{}:{}",
            rec.module_idx,
            rec.fault_kind,
            rec.fault_count,
            rec.restart_count,
            rec.caused_by,
            rec.tick,
            rec.site.path(),
            rec.site.line,
            rec.site.column,
        );
    } else {
        crate::info!(
            "MON_FAULT mod={} kind={} fault_count={} restart_count={} caused_by={} tick={}",
            rec.module_idx,
            rec.fault_kind,
            rec.fault_count,
            rec.restart_count,
            rec.caused_by,
            rec.tick,
        );
    }
    let head = FAULT_RING.head.load(Ordering::Relaxed);
    let tail = FAULT_RING.tail.load(Ordering::Acquire);
    let next = head.wrapping_add(1);
    if (next as usize) % FAULT_RING_CAP == (tail as usize) % FAULT_RING_CAP {
        // Ring full: drop the oldest by advancing the tail.
        FAULT_RING
            .tail
            .store(tail.wrapping_add(1), Ordering::Release);
    }
    // SAFETY: `head % FAULT_RING_CAP` is in-bounds for the records array.
    // The write happens-before the `head.store(Release)` below, which is
    // what readers Acquire-load to observe the entry.
    unsafe {
        let slot = &mut (*FAULT_RING.records.get())[(head as usize) % FAULT_RING_CAP];
        *slot = rec;
    }
    FAULT_RING.head.store(next, Ordering::Release);

    let eh = FAULT_EVENT_HANDLE.load(Ordering::Acquire);
    if eh >= 0 {
        // Bypass event_signal's owner check: the kernel is the producer and
        // has no module identity for the caller.
        crate::kernel::ipc::event::event_signal_from_isr(eh);
    }
}

/// Pop the next fault record into `out`. Returns 1 if a record was copied,
/// 0 if the ring was empty.
pub fn pop_fault(out: &mut FaultRecord) -> i32 {
    let tail = FAULT_RING.tail.load(Ordering::Relaxed);
    let head = FAULT_RING.head.load(Ordering::Acquire);
    if (head as usize) % FAULT_RING_CAP == (tail as usize) % FAULT_RING_CAP {
        return 0;
    }
    // SAFETY: `tail % FAULT_RING_CAP` is in-bounds; the corresponding
    // record was published by the `head.store(Release)` in `record_fault`
    // which this consumer observed via the matching Acquire above.
    unsafe {
        let slot = &(*FAULT_RING.records.get())[(tail as usize) % FAULT_RING_CAP];
        *out = *slot;
    }
    FAULT_RING
        .tail
        .store(tail.wrapping_add(1), Ordering::Release);
    1
}
