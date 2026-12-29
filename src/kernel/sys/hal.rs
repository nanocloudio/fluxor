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
use crate::atomic::AtomicU32;

/// A hosted runtime's step seam ([`HalOps::step_seam`]): runs a module
/// entry and answers `false` when the module trapped inside it.
pub type StepSeam = fn(&mut dyn FnMut()) -> bool;

/// One platform's hardware.
#[derive(Clone, Copy)]
pub struct HalOps {
    pub irq: Irq,
    pub time: Time,
    /// Sleeping and waking: every platform realises both entries.
    pub power: Power,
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
    /// The host's memory, on a kernel that is a process of its host; `None`
    /// on a machine whose memory the kernel holds itself.
    pub host_memory: Option<&'static HostMemory>,
}

/// What a host operating system lends a kernel that is its process.
#[derive(Clone, Copy)]
pub struct HostMemory {
    /// Fresh private memory of `bytes` for the kernel's zone at a multiple
    /// of `align`, read as zero, backed only as it is written; called once,
    /// by the first plan.
    pub map_zone: fn(bytes: usize, align: usize) -> Option<usize>,
    /// Every byte of `[ptr, ptr + len)` reads zero when it returns, whatever
    /// the host does with the pages.
    pub release_to_zero: unsafe fn(ptr: *mut u8, len: usize),
}

/// Run a module's interrupt entry inside the frame that keeps the
/// interrupted context's register state across module code.
pub type IsrFrame = unsafe fn(crate::kernel::exec::irq::ModuleIsrEntryFn, *mut u8) -> i32;

/// How a core sleeps and how it is woken (`kernel::power`).
#[derive(Clone, Copy)]
pub struct Power {
    /// Wait on core `core` (the calling core) in ladder state `entry.state`
    /// until a wake source of `entry.wakes` fires, `rung` turns non-zero, or
    /// the kernel clock reaches `entry.wake_at` (no earlier than
    /// `entry.wake_at - entry.slack_us`, where the platform merges wakeups).
    /// The look at `rung` and the wait are one step: a ring that lands
    /// between them ends the wait at once. A state the platform does not
    /// realise is waited in as state 0.
    ///
    /// It says what ended the wait and the state it actually waited in:
    /// none when a wake pending at entry aborted it, a shallower state
    /// where it could not enter the one asked (a wake too near for it).
    pub enter: fn(
        core: usize,
        entry: &crate::kernel::power::Entry,
        rung: &AtomicU32,
    ) -> crate::kernel::power::Woken,
    /// End core `core`'s `enter` from anywhere: another core, an interrupt,
    /// a host callback. A ring that finds the core outside `enter` is not
    /// lost: the kernel marks the core's rung word first.
    pub ring: fn(core: usize),
    /// The block class of a hardware handle the platform serves, where it
    /// is not the handle's contract (a claimed block names its block):
    /// `(contract, the platform's index)`. `None`, or an answer of none,
    /// takes the contract's own name for a hardware contract.
    pub block_of: Option<fn(contract: u16, inner: i32) -> Option<&'static str>>,
    /// The block class of interrupt line `irq`, for a module that binds it;
    /// `None`, or an answer of none, maps the line to no class (it holds,
    /// and wakes from, every island).
    pub irq_block: Option<fn(irq: u32) -> Option<&'static str>>,
    /// Run the chip at operating point `index` of the target's points
    /// (`point`): with interrupts masked on the calling core, every other
    /// core parked. Whether the chip runs at it now; false leaves the clock
    /// as it was. `None`: the platform does not switch.
    pub set_point: Option<fn(index: usize, point: &fluxor_contracts::power::point::Point) -> bool>,
    /// The board's wake inputs, which an asleep operating state arms: the
    /// board facts the build emits (`[[power.inputs]]`). Empty where the
    /// board names none.
    pub inputs: &'static [fluxor_contracts::policy::BoardInput],
    /// Arm (`on`) or disarm board wake input `index` of [`Power::inputs`],
    /// on its pin or interrupt line `line`, asserting as `active`: once
    /// armed, its assertion calls `power::policy::input_fired(index)`, from
    /// interrupt context where it comes there, and wakes the chip from every
    /// state the platform enters. Whether the input is armed; false where
    /// its line is another's (a module claimed the pin) or the platform has
    /// no such line. `None`: the platform arms no board input.
    pub arm_input: Option<ArmInput>,
}

/// Arms or disarms one board wake input: `(index, line, active, on)`.
pub type ArmInput =
    fn(index: u8, line: u32, active: fluxor_contracts::policy::InputActive, on: bool) -> bool;

/// The interrupt controller.
#[derive(Clone, Copy)]
pub struct Irq {
    /// Mask interrupts on this core and return the previous state
    /// (PRIMASK / DAIF).
    pub disable: fn() -> u32,
    /// Restore the state a `disable` returned.
    pub restore: fn(u32),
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
    /// Run a module's interrupt or timer entry inside the frame that keeps
    /// the interrupted context's register state (FP/SIMD) across module
    /// code; `interrupt::direct` where the interrupt entry already keeps it.
    pub isr_frame: IsrFrame,
    /// Ring doorbell line `line` of core `core` for a module
    /// (`kernel_abi::RING_CORE`); `false` when either is out of range.
    /// `None` where modules ring no core.
    pub ring_line: Option<fn(core: u8, line: u8) -> bool>,
    /// Whether this core is running an exception handler now, where the
    /// machine tells thread code from handler code; `None` where every
    /// kernel call runs in thread context.
    pub in_handler: Option<fn() -> bool>,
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
    /// Log the machine's memory map beside the zeroing report, where the
    /// platform reads one at boot.
    pub report_map: Option<fn()>,
    /// The platform's slow raw noise source, served raw where the target
    /// declares one (`[kernel] raw_noise`): takes samples one a byte into
    /// `out`, paced with the source's other samples, and never credits or
    /// absorbs them into the random pool: `(taken, min_us, max_us)`.
    pub raw_noise: Option<RawNoise>,
    /// A pause in a lock's spin, after many failed tries, that lets a
    /// sibling hardware thread or core run.
    pub spin_backoff: fn(),
    /// A copy of `(to, from, bytes)` that waits for no flash, for the paths
    /// that must not: `None` where the compiler's own does as well. The two
    /// runs are valid for `bytes` and do not overlap.
    pub ram_copy: Option<RamCopy>,
}

/// See [`Mem::ram_copy`].
pub type RamCopy = unsafe extern "C" fn(to: *mut u8, from: *const u8, bytes: usize);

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
/// Which core runs which domain is the target's `[smp] domain_cores`. How a
/// core sleeps and is rung is the power table's ([`Power`]).
#[derive(Clone, Copy)]
pub struct Smp {
    /// The core this is called on.
    pub core_id: fn() -> usize,
    /// Park this core for a quiesce.
    pub park: ParkWait,
    /// While core 0 waits for the others to park: notice a core that will
    /// never park (one stopped on a fault).
    pub watch: fn(),
    /// A free-running counter, for durations.
    pub counter: fn() -> u64,
    /// Microseconds as ticks of `counter`.
    pub us_to_ticks: fn(us: u32) -> u32,
    /// Whether a core runs domain `domain_id`'s loop once the domain has
    /// modules (domains 1 and up; the boot core runs domain 0).
    pub has_core: fn(domain_id: usize) -> bool,
    /// Record where this core's loop is, for a platform that keeps a
    /// record a reset leaves in place (`aux` as [`LoopPoint`] says); a
    /// no-op elsewhere.
    pub mark: fn(point: LoopPoint, aux: u32),
    /// How soon after a pass of domain `domain_id` the platform's after-pass
    /// work is owed again (a log to move to the console, a lockup watch), µs:
    /// a kernel deadline the domain's sleep merges. `None`: nothing is owed.
    pub upkeep_within: fn(domain_id: usize) -> Option<u32>,
    /// Start the core that runs domain `domain_id`'s loop, which no core
    /// runs now (a graph rebuilt after boot gives the domain modules):
    /// whether a core runs it now, or will once it sees the graph. `None`:
    /// the platform starts its cores only at boot.
    pub start_core: Option<fn(domain_id: usize) -> bool>,
    /// Take the calling core, `core_id`, out of the node: it has left its
    /// domain loop because its domain has no modules, and runs again only
    /// once `start_core` starts it. `None`: the core stays in its loop.
    pub stop_core: Option<fn(core_id: usize) -> !>,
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

/// Where a core's loop is, as [`Smp::mark`] records it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoopPoint {
    /// The top of the loop; `aux` its pass count.
    Loop,
    /// A module step begins; `aux` the module.
    Step,
    /// The module step returned; `aux` the module.
    Stepped,
    /// The core sleeps; `aux` the µs to its wake time, `u32::MAX` for none.
    Wait,
    /// The sleep ended.
    Woke,
    /// A primary-core call posted, its answer awaited; `aux` the module.
    Delegate,
    /// The call answered; `aux` the answer.
    Delegated,
    /// The primary serves the posted calls.
    Serve,
    /// The primary served them.
    Served,
    /// The primary waits for the other cores to park.
    Quiesce,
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
    /// How the protection unit draws a gated module's regions, where it
    /// draws regions (an MPU); `None` under page tables.
    pub region_model: Option<fluxor_contracts::isolation::RegionModel>,
    /// Bytes an exception frame takes on a gated module's own stack.
    pub exception_frame_bytes: usize,
    /// `(held, free)` isolation slots, where isolation keeps a slot pool.
    pub slots: Option<fn() -> (usize, usize)>,
    /// Size the isolation slot pool to `n` slots, where isolation keeps one.
    ///
    /// # Safety
    /// Graph preparation: no module runs.
    pub size_slots:
        Option<unsafe fn(n: usize) -> Result<(), crate::kernel::mem::table::TableError>>,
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
    /// Whether the platform may wake a module through something the kernel
    /// does not hold: work a host started for it and will report with a
    /// module wake. The stranded check (`pass::stranded`) asks it last.
    pub module_wakes: fn(crate::kernel::exec::scheduler::ModuleId) -> bool,
    /// The params one module instance is handed ([`RuntimeParams`]).
    pub runtime_params: fn(module_id: u16, compiled: &[u8]) -> RuntimeParams,
    /// Where the firmware image carries the node image after the kernel,
    /// `(at, len)`: `at` the first 256-byte boundary past the kernel's
    /// file-backed end, `len` the bytes from it the node image may occupy.
    /// `None` where the graph is handed over another way.
    pub firmware_image: Option<fn() -> (u32, u32)>,
    /// Of the platform's own graph slots, the admitted one with the higher
    /// epoch; `None` from it when neither is admissible. `None` where the
    /// platform keeps no graph slots.
    pub graph_slot: Option<GraphSlot>,
    /// `(address, bytes)` of the board's provisioning sector, where the
    /// record is kept apart from the image; `None` where it is the trailer
    /// after the image's payload.
    pub record_sector: Option<(u32, usize)>,
    /// Decode and check the config's hardware section, where the platform
    /// declares one; `None` where a blob carrying one is refused.
    pub check_hardware: Option<CheckHardware>,
    /// Frame the kernel's table sizing (`size`) with the platform's own
    /// plan of its memory: it may plan around the kernel's tables and size
    /// the tables it keeps after them.
    ///
    /// # Safety
    /// Graph preparation: no module runs and nothing holds a reference into
    /// any of the tables.
    pub plan_tables: PlanTables,
    /// The graph slots this boot's selector admitted, bit 0 = A, bit 1 = B,
    /// where the platform keeps graph slots.
    pub admitted_slots: Option<fn() -> u8>,
    /// The platform's flash partition as `kernel_abi::FLASH_LAYOUT` answers
    /// it, where it keeps one.
    pub flash_layout: Option<fn() -> [u8; crate::abi::platform::rp::flash_layout::GRAPH_FLASH_LEN]>,
    /// The board's Ethernet MAC, where its firmware states one.
    pub ethernet_mac: Option<fn() -> Option<[u8; 6]>>,
}

/// [`Mem::raw_noise`]: `(taken, min_us, max_us)`.
pub type RawNoise = fn(out: &mut [u8]) -> (usize, u32, u32);
/// The table sizing a platform frames ([`Boot::plan_tables`]).
pub type TableSizing<'a> =
    &'a mut dyn FnMut() -> Result<(), crate::kernel::sys::resource_ledger::Refused>;
/// [`Boot::plan_tables`].
pub type PlanTables =
    unsafe fn(size: TableSizing<'_>) -> Result<(), crate::kernel::sys::resource_ledger::Refused>;

/// [`Boot::graph_slot`].
pub type GraphSlot = fn(own_pin: &[u8; 32]) -> Option<crate::kernel::boot::config::FlashLayout>;
/// [`Boot::check_hardware`].
pub type CheckHardware = fn(hardware: &[u8]) -> Result<(), &'static str>;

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

/// Something a module waits on may have changed: every core passes again
/// before it sleeps (`kernel::power::wake`). Interrupt-safe.
#[inline(always)]
pub fn wake_scheduler() {
    crate::kernel::power::wake()
}

/// See [`Power::enter`].
#[inline]
pub fn power_enter(
    core: usize,
    entry: &crate::kernel::power::Entry,
    rung: &AtomicU32,
) -> crate::kernel::power::Woken {
    (ops().power.enter)(core, entry, rung)
}

/// See [`Power::block_of`].
#[inline]
pub fn power_block_of(contract: u16, inner: i32) -> Option<&'static str> {
    ops().power.block_of.and_then(|f| f(contract, inner))
}

/// See [`Power::irq_block`].
#[inline]
pub fn power_irq_block(irq: u32) -> Option<&'static str> {
    ops().power.irq_block.and_then(|f| f(irq))
}

/// See [`Power::set_point`]; false where the platform does not switch.
#[inline]
pub fn set_point(index: usize, point: &fluxor_contracts::power::point::Point) -> bool {
    ops().power.set_point.is_some_and(|f| f(index, point))
}

/// See [`Power::inputs`].
#[inline]
pub fn power_inputs() -> &'static [fluxor_contracts::policy::BoardInput] {
    ops().power.inputs
}

/// See [`Power::arm_input`]; false where the platform arms no board input.
#[inline]
pub fn arm_input(
    index: u8,
    line: u32,
    active: fluxor_contracts::policy::InputActive,
    on: bool,
) -> bool {
    ops()
        .power
        .arm_input
        .is_some_and(|f| f(index, line, active, on))
}

/// See [`Power::ring`]; nothing before the HAL is installed (the first pass
/// sees what was marked).
#[inline(always)]
pub fn power_ring(core: usize) {
    if is_initialised() {
        (ops().power.ring)(core)
    }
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

/// `us / 1000`, from 32-bit multiplies alone ([`div_1000_mul`]): a core
/// with no divide instruction would otherwise pay the library's 64-bit
/// division, hundreds of cycles, on every `MILLIS`, and a core with one
/// pays a few multiplies.
#[inline(always)]
pub fn millis_of_micros(us: u64) -> u64 {
    div_1000_mul(us)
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

/// See [`Mem::report_map`]; nothing where the platform keeps no map.
pub fn report_memory_map() {
    if let Some(report) = ops().mem.report_map {
        report()
    }
}

/// The zone the first plan maps from the host; `None` where there is no
/// host to map it from, or the host refused.
pub fn map_zone(bytes: usize, align: usize) -> Option<usize> {
    ops().host_memory.and_then(|h| (h.map_zone)(bytes, align))
}

/// Return `[ptr, ptr + len)` to zero, handing its pages back to the host
/// where there is one.
///
/// # Safety
/// The range is the caller's and nothing references it any more.
pub unsafe fn release_to_zero(ptr: *mut u8, len: usize) {
    match ops().host_memory {
        // SAFETY: the caller's contract.
        Some(h) => unsafe { (h.release_to_zero)(ptr, len) },
        // SAFETY: the caller's contract.
        None => unsafe { core::ptr::write_bytes(ptr, 0, len) },
    }
}

/// See [`Irq::isr_frame`].
#[inline(always)]
pub fn isr_frame() -> IsrFrame {
    ops().irq.isr_frame
}

/// See [`Boot::firmware_image`].
pub fn firmware_image() -> Option<(u32, u32)> {
    ops().boot.firmware_image.map(|window| window())
}

/// See [`Boot::graph_slot`].
pub fn graph_slot(own_pin: &[u8; 32]) -> Option<crate::kernel::boot::config::FlashLayout> {
    ops().boot.graph_slot.and_then(|choose| choose(own_pin))
}

/// See [`Boot::record_sector`].
pub fn record_sector() -> Option<(u32, usize)> {
    ops().boot.record_sector
}

/// See [`Irq::ring_line`].
pub fn ring_line() -> Option<fn(u8, u8) -> bool> {
    ops().irq.ring_line
}

/// Ring doorbell line `line` of core `core` for a module: 0; `INVALID` when
/// either is out of range; `UNKNOWN_OP` where modules ring no core.
pub fn ring_core_line(core: u8, line: u8) -> i32 {
    match ops().irq.ring_line {
        Some(ring) if ring(core, line) => 0,
        Some(_) => crate::kernel::sys::answer::INVALID,
        None => crate::kernel::sys::answer::UNKNOWN_OP,
    }
}

/// Whether this core is running an exception handler now; `false` where the
/// machine does not tell.
pub fn in_handler_mode() -> bool {
    ops().irq.in_handler.is_some_and(|f| f())
}

/// See [`Mem::raw_noise`].
pub fn raw_noise() -> Option<RawNoise> {
    ops().mem.raw_noise
}

/// Copy `from` into `to`, as many bytes as the shorter of the two holds,
/// by [`Mem::ram_copy`] where the platform has one.
#[inline]
pub fn copy(to: &mut [u8], from: &[u8]) {
    let n = to.len().min(from.len());
    match ops().mem.ram_copy {
        // SAFETY: `n` bytes of each, which cannot overlap: one is borrowed
        // mutably.
        Some(copy) => unsafe { copy(to.as_mut_ptr(), from.as_ptr(), n) },
        None => to[..n].copy_from_slice(&from[..n]),
    }
}

/// See [`Mem::spin_backoff`].
#[inline]
pub fn spin_backoff() {
    (ops().mem.spin_backoff)()
}

/// See [`Boot::plan_tables`].
///
/// # Safety
/// As [`Boot::plan_tables`].
pub unsafe fn plan_tables(
    size: TableSizing<'_>,
) -> Result<(), crate::kernel::sys::resource_ledger::Refused> {
    // SAFETY: the caller's contract, forwarded.
    unsafe { (ops().boot.plan_tables)(size) }
}

/// See [`Boot::admitted_slots`].
pub fn admitted_slots() -> Option<u8> {
    ops().boot.admitted_slots.map(|slots| slots())
}

/// See [`Boot::flash_layout`].
pub fn flash_layout() -> Option<[u8; crate::abi::platform::rp::flash_layout::GRAPH_FLASH_LEN]> {
    ops().boot.flash_layout.map(|layout| layout())
}

/// See [`Boot::ethernet_mac`].
pub fn ethernet_mac() -> Option<[u8; 6]> {
    ops().boot.ethernet_mac.and_then(|mac| mac())
}

/// See [`Protection::size_slots`].
pub fn isolation_size_slots(
) -> Option<unsafe fn(usize) -> Result<(), crate::kernel::mem::table::TableError>> {
    ops().protection.and_then(|p| p.size_slots)
}

/// See [`Boot::check_hardware`].
pub fn check_hardware() -> Option<CheckHardware> {
    ops().boot.check_hardware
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

/// Record where this core's loop is ([`Smp::mark`]); a no-op without one.
#[inline]
pub fn mark(point: LoopPoint, aux: u32) {
    if let Some(s) = smp() {
        (s.mark)(point, aux)
    }
}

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

/// The protection unit's region model; `None` with no backend or one that
/// draws no regions.
pub fn protection_region_model() -> Option<fluxor_contracts::isolation::RegionModel> {
    ops().protection.and_then(|p| p.region_model)
}

/// Bytes an exception frame takes on a gated module's stack; 0 with no
/// backend.
pub fn protection_exception_frame_bytes() -> usize {
    ops().protection.map_or(0, |p| p.exception_frame_bytes)
}

/// `(held, free)` isolation slots; `None` where isolation keeps no slot pool.
pub fn isolation_slots() -> Option<(usize, usize)> {
    ops().protection.and_then(|p| p.slots).map(|slots| slots())
}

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

/// Whether the platform may wake `module_idx` through a handle the kernel
/// does not hold ([`Boot::module_wakes`]).
#[inline(always)]
pub fn platform_wakes(module_idx: crate::kernel::exec::scheduler::ModuleId) -> bool {
    (ops().boot.module_wakes)(module_idx)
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
    /// A param the graph provisions has no value in the node's
    /// provisioning record, or one the param does not take. The platform has
    /// said which; the instance is refused. Each module of the node's graph
    /// is checked against the record before it is constructed
    /// (`boot::provision::module_answers`), so this answers only what that
    /// check cannot see.
    Unprovisioned,
}

impl RuntimeParams {
    /// Say why a module's provisioned params could not be resolved
    /// (`fluxor_contracts::provision::resolve`), and answer
    /// [`RuntimeParams::Unprovisioned`].
    pub fn unprovisioned(why: fluxor_contracts::provision::Unresolved<'_>) -> RuntimeParams {
        crate::kernel::boot::provision::say(why);
        RuntimeParams::Unprovisioned
    }
}

#[inline(always)]
pub fn runtime_params(module_id: u16, compiled: &[u8]) -> RuntimeParams {
    (ops().boot.runtime_params)(module_id, compiled)
}
