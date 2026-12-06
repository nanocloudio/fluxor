//! The hardware the kernel runs on, as one table of function pointers per
//! platform.
//!
//! A platform builds one `static HalOps` and hands it to `kernel::boot`,
//! which installs it with [`init`] on core 0 before any other core is
//! released; every core then reads the same `&'static HalOps`
//! (`docs/architecture/concurrency.md`). The table is grouped by what a port
//! supplies: interrupts, time, the memory model, the seal, the console and
//! the boot hooks every platform has; the step guard, the other cores,
//! module protection and device access only where the machine has them,
//! each `None` otherwise with the kernel's answer for its absence.
//!
//! The HAL carries hardware only. What the kernel can compute from it (the
//! millisecond clock, the wall clock and its synchronisation) is derived in
//! the kernel ([`now_millis`], `sys::clock`).

use super::seal_provenance::SealProvenance;
use crate::arch::atomic::AtomicU32;

/// A hosted runtime's step seam ([`HalOps::step_seam`]): runs a module
/// entry and answers `false` when the module trapped inside it.
pub type StepSeam = fn(&mut dyn FnMut()) -> bool;

/// One platform's hardware.
#[derive(Clone, Copy)]
pub struct HalOps {
    pub irq: Irq,
    pub time: Time,
    pub mem: Mem,
    pub seal: Seal,
    pub console: Console,
    pub boot: Boot,
    /// The step guard and the module timer; `None` where a module step is
    /// not interruptible (a hosted runtime): nothing arms, nothing fires.
    pub guard: Option<&'static Guard>,
    /// The other cores; `None` on a machine that runs every domain on core 0.
    pub smp: Option<&'static Smp>,
    /// Module protection; `None` where no backend is compiled in, and the
    /// loader refuses a gated module there.
    pub protection: Option<&'static Protection>,
    /// Device registers, DMA memory and the scan-before-bind PCI table for
    /// `metal_device`; `None` where the machine serves no such contract.
    pub metal_device: Option<&'static crate::kernel::module::metal_device::MetalDeviceOps>,
    /// How the host realises a host-provider module: the instance it builds
    /// from the module's implementation record (`fluxor_contracts::
    /// host_provider`), which starts the provider and carries the module's
    /// ports and contracts over a lane to it. Its state is
    /// `host_provider::STATE_BYTES`. `None` where the host runs no provider
    /// processes, and a host-provider module is refused there.
    pub host_provider: Option<&'static crate::kernel::exec::scheduler::NativeVtable>,
    /// Where a module's trap returns to the step boundary on a hosted
    /// runtime: runs the entry and answers `false` when the module trapped
    /// inside it (the platform recorded the panic). `None` where a trap
    /// returns through the protection backend's exception return or the
    /// host's catch, and the entry is called directly.
    pub step_seam: Option<StepSeam>,
}

/// The interrupt controller and the scheduler's wake.
#[derive(Clone, Copy)]
pub struct Irq {
    /// Mask interrupts on this core and return the previous state
    /// (PRIMASK / DAIF).
    pub disable: fn() -> u32,
    /// Restore the state a `disable` returned.
    pub restore: fn(u32),
    /// End the scheduler's idle wait (an event, an unpark).
    pub wake_scheduler: fn(),
    /// Bind `event_handle` to line `irq`. `ack` says how the interrupt path
    /// quiets the device behind the line before it signals; `target_core`
    /// is the core of the owning domain, which takes the line. Returns 0 or
    /// a negative answer.
    pub bind: fn(irq: u32, event_handle: i32, line: IrqLine, target_core: u8) -> i32,
    /// Undo `bind`: mask the line and drop its binding. Returns 0 or a
    /// negative answer.
    pub unbind: fn(irq: u32) -> i32,
    /// Mask (`true`) or unmask (`false`) line `irq` at the controller and
    /// nothing else; callable from interrupt context, so the dispatcher can
    /// hold a level-triggered line whose module latched an outcome.
    pub mask: fn(irq: u32, masked: bool),
}

/// The clocks.
#[derive(Clone, Copy)]
pub struct Time {
    /// Microseconds since boot, monotonic, on every core.
    pub now_micros: fn() -> u64,
    /// The core's cycle counter (DWT `CYCCNT`, `CNTPCT_EL0`), for the
    /// interrupt modes' budgets, which read it on either side of a module's
    /// entry (`interrupt::measured`). Where kernel code executes in place,
    /// it runs from RAM, so the read adds no flash fetch to the count.
    pub read_cycle_count: fn() -> u32,
    /// A calendar clock the host keeps: `(unix_ms, sync)`, where `sync` is
    /// `(synchronised, max_error_us)` or `None` when the host cannot tell.
    /// `None` on a machine with none, where the wall clock is the anchored
    /// one (`sys::clock`).
    pub wall: Option<WallClock>,
}

/// The memory model: where module code may live and how it becomes
/// executable, the barrier after a call into it, and entropy.
#[derive(Clone, Copy)]
pub struct Mem {
    /// The execute-in-place flash window (`0..0` where there is none).
    pub flash_base: fn() -> usize,
    pub flash_end: fn() -> usize,
    /// The address a call to code at `addr` takes (the Thumb bit on
    /// Cortex-M, the address itself on AArch64).
    pub apply_code_bit: fn(usize) -> usize,
    /// Whether `addr` may be a function entry at all.
    pub validate_fn_addr: fn(usize) -> bool,
    /// Whether `addr` may be a module's code base.
    pub validate_module_base: fn(usize) -> bool,
    /// Whether function `addr` lies inside the code `[code_base, +code_size)`.
    pub validate_fn_in_code: fn(addr: usize, code_base: usize, code_size: u32) -> bool,
    /// Turn a region of the code region (`kernel::module::code_region`)
    /// writable (being staged) or executable (sealed): cache maintenance on
    /// bare-metal AArch64, page permissions on a host. `false` where there
    /// is no code region (RP updates through flash graph slots). `region` is
    /// the caller's own, held exclusively across the flip.
    pub code_region_protect: fn(region: &mut [u8], executable: bool) -> bool,
    /// The pipeline barrier after a call into module code, with the
    /// interrupt mask it may have left restored.
    pub pic_barrier: fn(),
    /// Fill `buf` with random bytes: on metal from the kernel's random pool,
    /// which the platform's entropy sources seed (`kernel::security::rng`),
    /// on a host from its OS. 0; `RETRY` while a source is still seeding the
    /// pool; another negative answer when the source failed. A refused draw
    /// leaves no usable bytes in `buf`.
    pub csprng_fill: fn(buf: &mut [u8]) -> i32,
}

/// A reading of a host's calendar clock: Unix milliseconds, and
/// `(synchronised, max_error_us)` or `None` when the host cannot tell.
pub type WallReading = (u64, Option<(bool, u64)>);

/// A host's calendar clock.
pub type WallClock = fn() -> WallReading;

/// The step guard and the module timer.
#[derive(Clone, Copy)]
pub struct Guard {
    /// Bring up the step guard's timer.
    pub step_init: fn(),
    /// Arm the guard `deadline_us` from now.
    pub step_arm: fn(u32),
    /// Disarm it (the step returned).
    pub step_disarm: fn(),
    /// Check the step's elapsed time after it returned, where the guard is
    /// advisory (AArch64).
    pub step_post_check: fn(),
    /// Stop charging the armed step: the kernel holds this core from here
    /// (a wait for another core, a call served for one, a flash operation).
    /// No deadline is taken as the step's timeout until `step_resume`.
    /// Called with interrupts masked, by [`step_guard::kernel_time`] alone.
    ///
    /// [`step_guard::kernel_time`]: crate::kernel::exec::step_guard::kernel_time
    pub step_pause: fn(),
    /// Charge the armed step again, its deadline `held_us` later than it was:
    /// the time since `step_pause` was the kernel's. A deadline the step had
    /// already passed before the pause is still a timeout. Called with
    /// interrupts masked, by [`step_guard::kernel_time`] alone.
    ///
    /// [`step_guard::kernel_time`]: crate::kernel::exec::step_guard::kernel_time
    pub step_resume: fn(held_us: u32),
    /// Bring up the module timer (the `timer` mode's cadence).
    pub timer_init: fn(),
    /// Start it at `period_us`.
    pub timer_start: fn(period_us: u32),
    /// Stop it.
    pub timer_stop: fn(),
    /// Fire it from a domain loop where no interrupt does (AArch64).
    pub timer_poll: fn(),
}

/// How a core parks for a quiesce: called with the generation word, the
/// core's parked word and the generation in flight, it stores the
/// generation into the parked word (which tells the primary the core is
/// parked) and returns once the generation word has moved. A platform whose
/// parked core must not fetch from a memory the primary is about to take
/// away waits from RAM.
pub type ParkWait = fn(generation_word: &AtomicU32, parked_word: &AtomicU32, generation: u32);

/// The other cores, as the shared domain loop (`exec::domains`) drives them.
/// Which core runs which domain is the target's `[smp] domain_cores`.
#[derive(Clone, Copy)]
pub struct Smp {
    /// The core this is called on.
    pub core_id: fn() -> usize,
    /// Make this core's earlier stores visible to the other cores and end
    /// every core's wait for an event.
    pub signal: fn(),
    /// Wait for an event: a `signal`, an interrupt taken on this core, or
    /// nothing at all. The caller re-checks what it waits for.
    pub wait_event: fn(),
    /// Wait for an interrupt taken on this core. May return early.
    pub wait_interrupt: fn(),
    /// Park this core for a quiesce.
    pub park: ParkWait,
    /// While core 0 waits for the others to park: notice a core that will
    /// never park (one stopped on a fault).
    pub watch: fn(),
    /// A free-running counter, for durations.
    pub counter: fn() -> u64,
    /// Microseconds as ticks of `counter`.
    pub us_to_ticks: fn(us: u32) -> u32,
    /// Interrupts core `core_id` has taken, read on that core.
    pub interrupts: fn(core_id: usize) -> u32,
    /// Set the period of core `core_id`'s tick, on that core: the interrupt
    /// a `tick` domain's loop waits for.
    pub set_tick: fn(core_id: usize, period_us: u32),
    /// Whether a core runs domain `domain_id`'s loop once the domain has
    /// modules (domains 1 and up; the boot core runs domain 0).
    pub has_core: fn(domain_id: usize) -> bool,
    /// After each pass of a domain's loop, on the domain's core, with the
    /// passes the loop has made: the console drain, periodic reports, the
    /// uptime limit, and on the core that runs domain 0 from the shared loop,
    /// `domains::primary_upkeep`.
    pub after_pass: fn(
        domain_id: usize,
        core_id: usize,
        mode: fluxor_contracts::boot_config::ExecMode,
        passes: u32,
    ),
}

/// The memory a gated module's protection region covers: its code, its
/// state, and its heap.
#[derive(Clone, Copy)]
pub struct ModuleRegions {
    pub code_base: usize,
    pub code_size: usize,
    pub state_ptr: *mut u8,
    pub state_size: usize,
    pub heap_ptr: *mut u8,
    pub heap_size: usize,
}

/// Module protection: the MPU on Cortex-M, EL0 page tables on AArch64.
#[derive(Clone, Copy)]
pub struct Protection {
    /// Drop every module's protection state for a graph rebuild.
    pub reset: fn(),
    /// Build a gated module's region from its code, state and heap before
    /// any of its code runs. `false` fails the load closed: the module never
    /// runs privileged instead.
    pub register_module: fn(module_idx: usize, regions: &ModuleRegions) -> bool,
    /// Release a gated module's region (its slot, tables and stack).
    pub release_module: fn(module_idx: usize),
    /// The `SyscallTable` a gated module is handed: every entry a veneer
    /// that traps into the gateway.
    pub gateway_table: fn() -> *const crate::abi::SyscallTable,
    /// Call entry point `entry` of gated module `module_idx` unprivileged,
    /// with `args` in its argument registers and `params` copied onto its
    /// own stack (their address replacing `args[3]`), forced out past
    /// `deadline_us`.
    pub protected_call: unsafe fn(
        module_idx: usize,
        entry: usize,
        args: &[usize; 8],
        params: &[u8],
        deadline_us: u32,
    ) -> i32,
    /// Arm the stack fence for the module about to be called: `depth` is the
    /// stack the composer admitted it, below the kernel's reserve; 0
    /// disarms.
    pub stack_fence_arm: fn(depth: usize),
    /// Whether the stack stayed inside the armed fence.
    pub stack_fence_intact: fn() -> bool,
}

/// The sealing key and the signing root.
#[derive(Clone, Copy)]
pub struct Seal {
    /// Where the sealing key comes from, and therefore what sealing is worth
    /// here ([`SealProvenance`]). Separate from `key`: a platform with a key
    /// that protects nothing from the host must be able to say so.
    pub provenance: fn() -> SealProvenance,
    /// The sealing key, `None` when there is none. Read only by
    /// `security::seal`, which hands a module a key derived from it.
    pub key: fn() -> Option<[u8; 32]>,
    /// The root modules and node images are verified against: the root
    /// written into the kernel image (`security::root::image_root`).
    pub signing_root: fn() -> Option<[u8; 32]>,
}

/// The console.
#[derive(Clone, Copy)]
pub struct Console {
    /// Write raw bytes to the debug serial sink the log ring drains to
    /// (UART, USB CDC), binary-safe. Returns the bytes accepted; 0 where the
    /// sink is not ready or there is none.
    pub serial_write: fn(bytes: &[u8]) -> usize,
}

/// What the kernel asks of the platform while it builds and tears down a
/// graph.
#[derive(Clone, Copy)]
pub struct Boot {
    /// Register the platform's providers.
    pub init_providers: fn(),
    /// Release the platform handles a module held.
    pub release_module_handles: fn(crate::kernel::exec::scheduler::ModuleId),
    /// The params one module instance is handed ([`RuntimeParams`]).
    pub runtime_params: fn(module_id: u16, compiled: &[u8]) -> RuntimeParams,
}

/// The result of a protected call that could not be made: a fault, so the
/// scheduler applies the module's fault policy. The module never runs.
pub const PROTECTED_CALL_REFUSED: i32 = crate::kernel::sys::answer::BAD_ADDRESS;

/// The installed table. Set once at boot by [`init`].
static mut HAL_OPS: Option<&'static HalOps> = None;

/// Install the platform's table. Called once, by `kernel::boot`, before any
/// other kernel code runs.
pub fn init(ops: &'static HalOps) {
    // SAFETY: called once before any kernel code runs; at that point no
    // other thread observes `HAL_OPS`.
    unsafe {
        HAL_OPS = Some(ops);
    }
}

/// Whether the platform has installed its HAL: before that, nothing but
/// the kernel's own boot code runs.
#[inline]
pub fn is_initialised() -> bool {
    // SAFETY: a read of the once-set pointer; see `ops`.
    unsafe { (*core::ptr::addr_of!(HAL_OPS)).is_some() }
}

/// The installed table. Calling it before [`init`] panics with a
/// diagnostic, so an ordering mistake fails loudly.
#[inline(always)]
fn ops() -> &'static HalOps {
    // SAFETY: `HAL_OPS` is set once at boot by `init`.
    unsafe {
        match HAL_OPS {
            Some(ops) => ops,
            None => panic!("hal::ops() called before hal::init() — boot ordering bug"),
        }
    }
}

// ── Interrupts ────────────────────────────────────────────────────────

#[inline(always)]
pub fn disable_interrupts() -> u32 {
    (ops().irq.disable)()
}

#[inline(always)]
pub fn restore_interrupts(state: u32) {
    (ops().irq.restore)(state)
}

#[inline(always)]
pub fn wake_scheduler() {
    (ops().irq.wake_scheduler)()
}

/// How a bound line behaves (`event::line` on the wire). The kernel never
/// touches the device behind it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IrqLine {
    /// The line fires once per event: signal the event every time.
    Edge,
    /// The line stays asserted until the driver quiets the device: mask it
    /// as the event is signalled; binding the same event again re-arms it.
    Level,
}

/// Bind an event handle to a hardware IRQ.
#[inline(always)]
pub fn irq_bind(irq: u32, event_handle: i32, line: IrqLine, target_core: u8) -> i32 {
    (ops().irq.bind)(irq, event_handle, line, target_core)
}

/// Mask `irq` and drop its binding.
#[inline(always)]
pub fn irq_unbind(irq: u32) -> i32 {
    (ops().irq.unbind)(irq)
}

/// Mask or unmask `irq` at the interrupt controller; interrupt-safe.
#[inline(always)]
pub fn irq_mask(irq: u32, masked: bool) {
    (ops().irq.mask)(irq, masked)
}

// ── Time ──────────────────────────────────────────────────────────────

#[inline(always)]
pub fn now_micros() -> u64 {
    (ops().time.now_micros)()
}

/// Milliseconds since boot, from the same clock as [`now_micros`].
#[inline(always)]
pub fn now_millis() -> u64 {
    millis_of_micros(now_micros())
}

/// `us / 1000`. A 64-bit target divides natively. A Cortex-M0+ has no
/// divide instruction at all, and the library's 64-bit division costs it
/// hundreds of cycles on every `MILLIS`, so there it is [`div_1000_mul`].
#[inline(always)]
pub fn millis_of_micros(us: u64) -> u64 {
    #[cfg(armv6m)]
    {
        div_1000_mul(us)
    }
    #[cfg(not(armv6m))]
    {
        us / 1_000
    }
}

/// `x / 1000` from 32-bit multiplies alone, exact for every `u64`.
///
/// With `x = hi·2³² + lo`, `hi = 1000·qh + rh` and `lo = 1000·ql + rl`, and
/// `2³² = 1000·4294967 + 296`:
/// `x = 1000·(qh·2³² + rh·4294967 + ql) + (rh·296 + rl)`, and the last term
/// is below 297,000, so one more 32-bit quotient finishes it. Each 32-bit
/// quotient is the high word of a multiply by `⌈2³⁸/1000⌉`, shifted.
#[inline(always)]
pub const fn div_1000_mul(x: u64) -> u64 {
    /// `n / 1000` for any `u32`: `(n · 0x10624DD3) >> 38`.
    #[inline(always)]
    const fn div32(n: u32) -> u32 {
        mul_hi(n, 0x1062_4DD3) >> 6
    }
    let (hi, lo) = ((x >> 32) as u32, x as u32);
    let (qh, ql) = (div32(hi), div32(lo));
    let (rh, rl) = (hi - qh * 1000, lo - ql * 1000);
    let w = rh * 296 + rl;
    ((qh as u64) << 32) + (rh * 4_294_967) as u64 + ql as u64 + div32(w) as u64
}

/// The high word of `a · b`, from 16-bit halves: what a core with only a
/// 32-bit `MULS` has for a 32×32→64 multiply.
#[inline(always)]
pub const fn mul_hi(a: u32, b: u32) -> u32 {
    let (a0, a1) = (a & 0xFFFF, a >> 16);
    let (b0, b1) = (b & 0xFFFF, b >> 16);
    let (p00, p01, p10, p11) = (a0 * b0, a0 * b1, a1 * b0, a1 * b1);
    let mid = (p00 >> 16) + (p01 & 0xFFFF) + (p10 & 0xFFFF);
    p11 + (p01 >> 16) + (p10 >> 16) + (mid >> 16)
}

/// The core's cycle counter, as the function that reads it: taken from the
/// table once, before a measured call, so the table read is not counted.
#[inline(always)]
pub fn cycle_counter() -> fn() -> u32 {
    ops().time.read_cycle_count
}

/// The host's calendar clock, where it keeps one (see [`Time::wall`]).
#[inline]
pub fn wall_clock() -> Option<WallClock> {
    ops().time.wall
}

// ── Memory model ──────────────────────────────────────────────────────

#[inline(always)]
pub fn flash_base() -> usize {
    (ops().mem.flash_base)()
}

#[inline(always)]
pub fn flash_end() -> usize {
    (ops().mem.flash_end)()
}

#[inline(always)]
pub fn apply_code_bit(addr: usize) -> usize {
    (ops().mem.apply_code_bit)(addr)
}

#[inline(always)]
pub fn validate_fn_addr(addr: usize) -> bool {
    (ops().mem.validate_fn_addr)(addr)
}

#[inline(always)]
pub fn validate_module_base(addr: usize) -> bool {
    (ops().mem.validate_module_base)(addr)
}

#[inline(always)]
pub fn validate_fn_in_code(addr: usize, code_base: usize, code_size: u32) -> bool {
    (ops().mem.validate_fn_in_code)(addr, code_base, code_size)
}

/// See [`Mem::code_region_protect`].
pub fn code_region_protect(region: &mut [u8], executable: bool) -> bool {
    (ops().mem.code_region_protect)(region, executable)
}

#[inline(always)]
pub fn pic_barrier() {
    (ops().mem.pic_barrier)()
}

#[inline(always)]
pub fn csprng_fill(buf: &mut [u8]) -> i32 {
    (ops().mem.csprng_fill)(buf)
}

// ── Step guard and module timer ───────────────────────────────────────

#[inline(always)]
pub fn step_guard_init() {
    if let Some(g) = ops().guard {
        (g.step_init)()
    }
}

#[inline(always)]
pub fn step_guard_arm(deadline_us: u32) {
    if let Some(g) = ops().guard {
        (g.step_arm)(deadline_us)
    }
}

#[inline(always)]
pub fn step_guard_disarm() {
    if let Some(g) = ops().guard {
        (g.step_disarm)()
    }
}

#[inline(always)]
pub fn step_guard_post_check() {
    if let Some(g) = ops().guard {
        (g.step_post_check)()
    }
}

/// See [`HalOps::step_seam`].
#[inline(always)]
pub fn step_seam() -> Option<StepSeam> {
    ops().step_seam
}

/// See [`Guard::step_pause`].
#[inline(always)]
pub fn step_guard_pause() {
    if let Some(g) = ops().guard {
        (g.step_pause)()
    }
}

/// See [`Guard::step_resume`].
#[inline(always)]
pub fn step_guard_resume(held_us: u32) {
    if let Some(g) = ops().guard {
        (g.step_resume)(held_us)
    }
}

#[inline(always)]
pub fn module_timer_init() {
    if let Some(g) = ops().guard {
        (g.timer_init)()
    }
}

#[inline(always)]
pub fn module_timer_start(period_us: u32) {
    if let Some(g) = ops().guard {
        (g.timer_start)(period_us)
    }
}

#[inline(always)]
pub fn module_timer_stop() {
    if let Some(g) = ops().guard {
        (g.timer_stop)()
    }
}

#[inline(always)]
pub fn module_timer_poll() {
    if let Some(g) = ops().guard {
        (g.timer_poll)()
    }
}

// ── Cores ─────────────────────────────────────────────────────────────

/// The other cores, where the machine runs any.
#[inline(always)]
pub fn smp() -> Option<&'static Smp> {
    if is_initialised() {
        ops().smp
    } else {
        None
    }
}

/// The core this is called on: 0 on a machine with one.
#[inline(always)]
pub fn core_id() -> usize {
    #[cfg(feature = "smp")]
    {
        smp().map_or(0, |s| (s.core_id)())
    }
    #[cfg(not(feature = "smp"))]
    {
        0
    }
}

// ── Module protection ─────────────────────────────────────────────────

#[inline]
pub fn protection_reset() {
    if let Some(p) = ops().protection {
        (p.reset)()
    }
}

/// See [`Protection::register_module`]; `false` where there is no backend.
#[inline]
pub fn protection_register_module(module_idx: usize, regions: &ModuleRegions) -> bool {
    ops()
        .protection
        .is_some_and(|p| (p.register_module)(module_idx, regions))
}

#[inline]
pub fn protection_release_module(module_idx: usize) {
    if let Some(p) = ops().protection {
        (p.release_module)(module_idx)
    }
}

/// The gated modules' syscall table; null where there is no backend.
#[inline]
pub fn protection_gateway_table() -> *const crate::abi::SyscallTable {
    ops()
        .protection
        .map_or(core::ptr::null(), |p| (p.gateway_table)())
}

/// Call a gated module's entry point; refused (a fault) where there is no
/// backend, which the loader refuses gated modules on before this is
/// reached.
///
/// # Safety
/// `entry` is a validated export of gated module `module_idx`, and `args`
/// are what that entry point takes; scheduler-thread.
#[inline]
pub unsafe fn protected_call(
    module_idx: usize,
    entry: usize,
    args: &[usize; 8],
    params: &[u8],
    deadline_us: u32,
) -> i32 {
    match ops().protection {
        // SAFETY: forwarded from this function's contract.
        Some(p) => unsafe { (p.protected_call)(module_idx, entry, args, params, deadline_us) },
        None => PROTECTED_CALL_REFUSED,
    }
}

#[inline]
pub fn stack_fence_arm(depth: usize) {
    if let Some(p) = ops().protection {
        (p.stack_fence_arm)(depth)
    }
}

/// Whether the stack stayed inside the armed fence; `true` where none is
/// armed.
#[inline]
pub fn stack_fence_intact() -> bool {
    ops().protection.is_none_or(|p| (p.stack_fence_intact)())
}

/// How the host realises a host-provider module, where it can.
#[inline]
pub fn host_provider() -> Option<&'static crate::kernel::exec::scheduler::NativeVtable> {
    ops().host_provider
}

/// The platform's `metal_device` table, where it serves one.
#[inline]
pub fn metal_device() -> Option<&'static crate::kernel::module::metal_device::MetalDeviceOps> {
    ops().metal_device
}

// ── Seal ──────────────────────────────────────────────────────────────

/// See [`Seal::provenance`].
#[inline(always)]
pub fn seal_provenance() -> SealProvenance {
    (ops().seal.provenance)()
}

/// See [`Seal::signing_root`].
pub fn signing_root() -> Option<[u8; 32]> {
    (ops().seal.signing_root)()
}

/// See [`Seal::key`].
pub fn seal_key() -> Option<[u8; 32]> {
    (ops().seal.key)()
}

// ── Console ───────────────────────────────────────────────────────────

/// Write raw bytes to the platform debug serial sink (binary-safe). Returns
/// the number of bytes accepted.
#[inline(always)]
pub fn serial_write(bytes: &[u8]) -> usize {
    (ops().console.serial_write)(bytes)
}

// ── Boot ──────────────────────────────────────────────────────────────

#[inline(always)]
pub fn init_providers() {
    (ops().boot.init_providers)()
}

#[inline(always)]
pub fn release_platform_handles(module_idx: crate::kernel::exec::scheduler::ModuleId) {
    (ops().boot.release_module_handles)(module_idx)
}

/// What a platform answers when the kernel asks for one module instance's
/// params ([`Boot::runtime_params`]).
///
/// Compiled params are never copied: the kernel hands a module a pointer into
/// the resident config blob. Only an instance with stored runtime overrides
/// needs a merged copy, and the platform that stores the overrides owns the
/// memory for it, sized to the merge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuntimeParams {
    /// No stored override for this module: it gets its compiled params in
    /// place.
    Compiled,
    /// The compiled params with the overrides merged over them, in
    /// platform-owned storage that stays valid until the next call. The
    /// kernel instantiates one module at a time and completes a pending
    /// `module_new` before it starts the next, so that is long enough.
    Merged(*const u8, usize),
    /// The merge needs this many bytes and the platform cannot hold them.
    /// The instance is refused, never handed a truncated config.
    TooLarge(usize),
    /// A param the graph provisions (`${provision:<key>}`) has no value in
    /// the board's provisioning record, or one the param does not take. The
    /// platform has said which; the instance is left unconstructed and the
    /// rest of the graph runs.
    Unprovisioned,
}

impl RuntimeParams {
    /// Say once why a module's provisioned params could not be resolved,
    /// and answer [`RuntimeParams::Unprovisioned`]: the platform's answer
    /// for a module whose references the provisioning record does not
    /// satisfy (`fluxor_contracts::provision::resolve`).
    pub fn unprovisioned(why: fluxor_contracts::provision::Unresolved<'_>) -> RuntimeParams {
        use fluxor_contracts::provision::Unresolved;
        fn text(b: &[u8]) -> &str {
            core::str::from_utf8(b).unwrap_or("?")
        }
        match why {
            Unresolved::Missing { key, label } => {
                crate::warn!("[provision] missing {} for {}", text(key), text(label));
            }
            Unresolved::Malformed { key, label } => {
                crate::warn!("[provision] malformed {} for {}", text(key), text(label));
            }
            Unresolved::BadReference => {
                crate::warn!("[provision] a reference in the params does not decode");
            }
            Unresolved::TooBig => {
                crate::warn!("[provision] the resolved params do not fit the merge buffer");
            }
        }
        RuntimeParams::Unprovisioned
    }
}

#[inline(always)]
pub fn runtime_params(module_id: u16, compiled: &[u8]) -> RuntimeParams {
    (ops().boot.runtime_params)(module_id, compiled)
}
