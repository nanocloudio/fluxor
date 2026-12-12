// Platform: RP family (RP2040, RP2350A/B) — Cortex-M.
//
// The reset vector, clock bring-up, USB device stack and step loop are all
// this tree's own. Core 0 steps its domains from one synchronous loop that
// idles in `WFE`; on the RP2350 the second core steps domain 1 from the
// shared domain loop (`platform/rp/core1.rs`).

use crate::platform::rp::io::pio as pio_util;

use crate::kernel::exec::scheduler::{self, setup, StepResult};
use crate::kernel::module::syscalls;
use crate::platform::rp::step_guard as step_guard_backend;

use super::hal::{RP_HAL_OPS, SCHEDULER_WAKE};
use crate::platform::rp::config::Hardware;
use crate::platform::rp::config::{self, PioRole};

/// Hardware bring-up, shared by both runtimes.
///
/// Resolves the resource plan, boots the kernel, and configures the buses and
/// pins the plan names. None of it is runtime-specific, and one copy is what
/// keeps the two runtimes from diverging on the sequence that reaches the
/// hardware.
///
/// Returns the resolved hardware, or `None` when the plan cannot be
/// satisfied. How to park on failure is the runtime's own — it is the only
/// part of this sequence that is.
fn rp_boot_hardware() -> Option<(Hardware, config::ResourcePlan)> {
    crate::info!("[fluxor] starting");

    // HAL ops, syscall table, providers: before the node image is read,
    // since admitting it asks the HAL for the signing root, and before any
    // bus init so module syscalls reach a populated dispatch table.
    crate::kernel::boot(&RP_HAL_OPS);
    // The node's plan state, owned here for the run.
    crate::kernel::workload::owner_plan::install({
        static mut PLANS: crate::kernel::workload::owner_plan::PlanStore =
            crate::kernel::workload::owner_plan::PlanStore::new();
        // SAFETY: boot, once, on the boot core: the one reference to it.
        unsafe { &mut *core::ptr::addr_of_mut!(PLANS) }
    });

    // --- Resolve resource plan (max_gpio from config target) ---
    let hw = Hardware::new();
    let max_gpio = hw.raw_config().max_gpio;
    crate::platform::rp::io::gpio::set_runtime_max_gpio(max_gpio);
    let plan = match config::resolve(hw.raw_config(), max_gpio) {
        Ok(p) => p,
        Err(e) => {
            crate::error!("[boot] resource conflict: {e:?}");
            return None;
        }
    };

    // --- SPI: mark available buses (PIC module does actual peripheral init) ---
    for spi_cfg in plan.spi.iter().flatten() {
        syscalls::mark_spi_initialized(spi_cfg.bus);
    }

    // --- I2C: mark available buses (PIC module does actual peripheral init) ---
    for i2c_cfg in plan.i2c.iter().flatten() {
        syscalls::mark_i2c_initialized(i2c_cfg.bus);
        crate::info!(
            "[boot] i2c{} sda={} scl={}",
            i2c_cfg.bus,
            i2c_cfg.sda,
            i2c_cfg.scl
        );
    }

    // --- GPIO ---
    hw.init_gpio();

    // --- PIO pin setup from plan (PIC pio_stream module handles SM/DMA at runtime) ---
    for entry in plan.pio.iter().flatten() {
        let pull = match entry.role {
            PioRole::Cmd => pio_util::PioPull::None,
            _ => pio_util::PioPull::PullUp,
        };
        pio_util::setup_pio_pin(entry.data_pin, entry.pio_idx, pull);
        if entry.clk_pin != 0xFF {
            pio_util::setup_pio_pin(entry.clk_pin, entry.pio_idx, pull);
        }
        if entry.extra_pin != 0xFF {
            pio_util::setup_pio_pin(entry.extra_pin, entry.pio_idx, pull);
        }
        crate::info!(
            "[boot] pio{} {:?} data={} clk={} extra={}",
            entry.pio_idx,
            entry.role,
            entry.data_pin,
            entry.clk_pin,
            entry.extra_pin
        );
    }

    // PIO blocks are accessed via raw PAC through the PIO register bridge
    // (provider_call opcodes `rp_raw::PIO_SM_EXEC`-`rp_raw::PIO_SM_RESTART`). PIC pio_stream module
    // manages SM/DMA at runtime.

    Some((hw, plan))
}

// ============================================================================
// Graph setup and domain loop
// ============================================================================

/// Graph setup: the node's graph staged, the owner plan applied, every
/// module instantiated (`scheduler::instantiate_graph`), with a bounded spin
/// on the monotonic clock between polls of a load that completes later. The
/// spin is sound only because nothing else runs yet — this is boot, before
/// the step loop. After each module its pending GPIO claims are granted.
fn rp_setup_graph() -> i32 {
    let staged = match scheduler::prepare_graph() {
        Ok(st) => st,
        Err(e) => return e,
    };
    // Every edge between a domain on core 0 and one on core 1 is split into
    // two channels joined by a ring; an edge between two domains of one core
    // stays a plain channel.
    #[cfg(feature = "smp")]
    if let Err(why) = crate::kernel::exec::domains::cross::bridge_edges() {
        crate::error!("[graph] {why}");
        scheduler::splice::abandon(staged);
        return crate::kernel::sys::answer::INVALID;
    }

    // Ownership must be live before any provider handle is opened.
    if let Err(e) = crate::kernel::exec::bare_metal::apply_owner_plan() {
        crate::error!("[owner] staged plan invalid ({e:?}); refusing the graph");
        scheduler::splice::abandon(staged);
        return crate::kernel::sys::answer::INVALID;
    }

    let mut wait = || {
        rp_spin_ms(1);
        crate::platform::rp::watchdog::feed_boot();
    };
    // The breadcrumb names the module instantiating next, so a hang in its
    // construction is attributed to it.
    let crumb = |slot: usize| {
        crate::platform::rp::watchdog::breadcrumb(
            crate::platform::rp::watchdog::stage::GRAPH | (slot as u32 & 0xFF),
        );
    };
    crumb(0);
    let mut each = |slot: usize| {
        crate::platform::rp::io::gpio::grant_pending_pins(slot as scheduler::ModuleId);
        crumb(slot + 1);
        rp_spin_ms(1);
    };
    let loaded = match scheduler::instantiate_graph(staged, &mut wait, &mut each) {
        Ok(n) => n as i32,
        Err(e) => return e,
    };
    #[cfg(feature = "smp")]
    {
        use crate::kernel::exec::domains;
        use crate::platform::rp::core1;
        domains::record_module_counts();
        // The second core is started for the first graph that places a
        // module on it, into its wait for the release: every flash write of
        // this instantiation is done, and nothing detaches XIP again before
        // core 1 has reached RAM.
        if core1::DOMAIN.is_some_and(domains::is_active) && !core1::launched() {
            if core1::launch() {
                crate::info!("[core1] launched, waiting for the graph's release");
            } else {
                crate::error!("[core1] did not answer the launch");
            }
        }
        if let Some(d) = domains::coreless_domain(&core1::SMP) {
            crate::error!(
                "[graph] domain {d} has modules but core {} is not running; refusing the graph",
                domains::domain_core(d)
            );
            return crate::kernel::sys::answer::NO_DEVICE;
        }
    }
    loaded
}

/// Spin for roughly `ms` milliseconds on the monotonic clock.
///
/// Only used during boot, where nothing else is running. Bounded by
/// the clock rather than a cycle count, so it does not change with the
/// system frequency.
fn rp_spin_ms(ms: u64) {
    let deadline = crate::platform::rp::timer::now_us().saturating_add(ms * 1000);
    while crate::platform::rp::timer::now_us() < deadline {
        crate::arch::cortex_m::nop();
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    let crash = (&raw mut CRASH_DATA) as *mut u32;
    // SAFETY: an 8-word .uninit array; magic written last so a recorder that
    // faults part-way leaves an incomplete record reading as invalid.
    unsafe {
        core::ptr::write_volatile(crash.add(1), PANIC_MARKER);
        core::ptr::write_volatile(crash, CRASH_MAGIC);
    }

    // A panic on core 1 ends core 1: the UART is core 0's, and a reset
    // request from here would reset this core alone. Core 0 reports it and
    // resets the node, with the crash record above kept.
    #[cfg(feature = "smp")]
    if crate::platform::chip::core_id() != 0 {
        if let Some(loc) = info.location() {
            crate::error!("[panic] core=1 {}:{}", loc.file(), loc.line());
        }
        crate::platform::rp::core1::stop_for_node_fault(
            crate::platform::rp::core1::NodeFaultKind::Panic,
            0,
            0,
            0,
            0,
        );
    }
    // The reset below is of this core alone: the other core goes back to
    // the bootrom first, so it runs nothing of this image while the bootrom
    // and then the reset handler take the flash and the statics from under
    // it.
    #[cfg(feature = "smp")]
    crate::platform::rp::core1::stop();

    crate::platform::rp::uart::write_str("[fluxor] panic: ");
    if let Some(loc) = info.location() {
        crate::platform::rp::uart::write_str(loc.file());
    }
    crate::platform::rp::uart::write_str("\r\n");
    crate::platform::rp::uart::flush();

    if crate::arch::cortex_m::debugger_attached() {
        loop {
            crate::arch::cortex_m::nop();
        }
    }
    crate::arch::cortex_m::system_reset()
}

/// Written where the fault handler puts the faulting PC, so a crash record
/// from a panic is distinguishable from one from a fault.
const PANIC_MARKER: u32 = 0x5041_4E49; // "PANI"

/// The entry point, called by the reset handler once `.data` and `.bss` are
/// initialised (`platform/rp/boot.rs` declares it `extern "C"`).
///
/// Brings up the console and the clock tree, disables the watchdog, starts
/// the monotonic tick, attaches the USB device stack, plans the hardware,
/// builds the graph and runs it. Every failure parks with the device stack
/// still running, so the reason reaches the console.
///
/// # Safety
/// Called once, by the reset handler, with statics initialised and nothing
/// else running.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fluxor_rp_main() -> ! {
    use crate::platform::chip::{SYS_CLK_HZ, XOSC_HZ};

    // A board the liveness watchdog reset was wedged: go to BOOTSEL rather
    // than boot the same image into the same wedge.
    crate::platform::rp::watchdog::recover_from_wedge();

    // The watchdog before the clocks: each failure below can only spin, with
    // no console that reaches anyone and no USB, and a board left spinning
    // there answers to nothing but its power switch. Armed, it resets, and
    // the boot after that takes the reset for the wedge it was and goes to
    // BOOTSEL. Until the crystal is up the tick divides the ring oscillator,
    // which is the slower of the two, so the timeout is long by their
    // ratio; it is armed again, exactly, once the clock tree is.
    crate::platform::rp::watchdog::arm_for_boot();
    crate::platform::rp::watchdog::breadcrumb(crate::platform::rp::watchdog::stage::CLOCKS);

    // The console before the PLLs, running from the crystal.
    //
    // `clk_peri` is disabled out of reset, so a UART brought up before this
    // has no clock at all: it takes a few bytes into its FIFO, never shifts
    // them out, and drops the rest. The console would then be silent for
    // exactly the window it exists to cover — everything up to and including
    // clock bring-up, which is where a boot is most likely to die.
    //
    // If even the crystal will not start there is nothing left to report
    // with, so that case spins until the watchdog takes the board to
    // BOOTSEL. A board dead this early is dead before any instrument
    // exists, and saying so requires the instrument.
    match crate::platform::rp::clocks::bringup::start_peri_from_xosc(XOSC_HZ) {
        Ok(peri_hz) => {
            crate::platform::rp::uart::init(peri_hz);
            crate::platform::rp::uart::write_str("[fluxor] boot\r\n");
        }
        Err(_) => loop {
            crate::arch::cortex_m::nop();
        },
    }

    // The clock tree. Everything after this depends on it, and nothing
    // before it does.
    let clocks_up = crate::platform::rp::clocks::bringup::init(XOSC_HZ, SYS_CLK_HZ);

    // `init` re-parents `clk_peri` onto `clk_sys` as its last act, so on
    // success the divisors computed against the crystal are now wrong by the
    // PLL's whole multiplier. On failure it returned before that write and
    // the crystal is still the parent. Re-init against whichever actually
    // happened — getting this backwards turns the message describing the
    // failure into garbage on the wire.
    crate::platform::rp::uart::init(if clocks_up.is_ok() {
        SYS_CLK_HZ
    } else {
        XOSC_HZ
    });

    match clocks_up {
        Ok(_) => crate::platform::rp::uart::write_str("[fluxor] clocks up\r\n"),
        Err(_e) => {
            // Continuing on an unconfigured clock tree would run every
            // timer, baud rate and transfer at the wrong speed.
            crate::platform::rp::uart::write_str("[fluxor] clock bring-up FAILED\r\n");
            crate::platform::rp::uart::flush();
            loop {
                crate::arch::cortex_m::nop();
            }
        }
    }

    // Everything else out of reset, now the clock tree that feeds it is up.
    //
    // SPI, PIO, DMA, the GPIO banks and the timers are all held in reset out of
    // power-on; a driver configuring one before this writes into a
    // peripheral that keeps its reset values and reports nothing wrong.
    if !crate::platform::rp::clocks::bringup::release_peripherals() {
        crate::platform::rp::uart::write_str("[fluxor] peripherals stuck in reset\r\n");
        crate::platform::rp::uart::flush();
        loop {
            crate::arch::cortex_m::nop();
        }
    }

    crate::platform::rp::timer::init_scheduler_alarm();
    // From here to the domain loop nothing feeds the liveness watchdog, so it
    // is armed for the whole boot: whatever the bootloader left it doing is
    // replaced, and a boot that hangs still ends in BOOTSEL.
    crate::platform::rp::watchdog::arm_for_boot();
    crate::platform::rp::watchdog::breadcrumb(crate::platform::rp::watchdog::stage::CLOCKS);
    if let Some(s) = crate::platform::rp::watchdog::last_wedge() {
        use crate::platform::rp::watchdog::stage;
        match s {
            stage::CLOCKS => crate::error!("[boot] the previous boot wedged before USB came up"),
            stage::USB => crate::error!("[boot] the previous boot wedged bringing up USB"),
            stage::DOMAIN_LOOP => {
                crate::error!("[boot] the previous boot wedged in the domain loop")
            }
            s if s & stage::GRAPH != 0 => crate::error!(
                "[boot] the previous boot wedged instantiating module {}",
                s & 0xFF
            ),
            s => crate::error!("[boot] the previous boot wedged (stage 0x{s:x})"),
        }
    }
    #[cfg(feature = "smp")]
    {
        crate::platform::rp::trail::report_preserved();
        crate::platform::rp::trail::reset();
    }
    crate::platform::rp::clocks::verify();
    crate::platform::rp::protection::init();

    // The device stack, before the graph: a host that enumerates early gets
    // the boot logs, and a failure here is reported over the UART rather
    // than inferred from silence.
    crate::platform::rp::uart::write_str("[fluxor] usb: bringing up\r\n");
    crate::platform::rp::watchdog::breadcrumb(crate::platform::rp::watchdog::stage::USB);
    // The serial, read before the device stack exists: on RP2040 it is a
    // flash command that takes XIP away, which must not happen under a
    // control transfer or a DMA read. Zero if the part does not say.
    crate::platform::rp::usb::console::set_unique_id(
        crate::platform::rp::bootrom::unique_id().unwrap_or(0),
    );
    if crate::platform::rp::usb::controller::init() {
        crate::platform::rp::usb::controller::attach();
        crate::platform::rp::uart::write_str("[fluxor] usb: attached\r\n");
    } else {
        crate::platform::rp::uart::write_str("[fluxor] usb: controller never left reset\r\n");
    }

    let Some((_hw, _plan)) = rp_boot_hardware() else {
        park_reporting("[fluxor] boot: resource plan unsatisfiable\r\n");
    };

    report_buses();
    if !setup() {
        park_reporting("[fluxor] boot: domain loop setup failed\r\n");
    }
    // The runtime parameter overrides the flash store holds, read once
    // before any module is instantiated.
    crate::platform::rp::flash::store::boot_scan();

    crate::platform::rp::counters::enable_cycle_counter();
    crate::kernel::sys::counters::install(&crate::platform::rp::counters::SOURCE);

    // The random pool, seeded before any module is constructed: a module may
    // draw from `module_new`.
    crate::platform::rp::entropy::seed_at_boot();

    // Build, run, rebuild. The loop returns when the reconfigure module
    // asks for a rebuild; the graph is then set up again from the staged
    // configuration, with core 1 parked while it is.
    #[cfg(feature = "smp")]
    let mut rebuilding = false;
    loop {
        crate::platform::rp::uart::write_str("[fluxor] boot: building graph\r\n");
        crate::platform::rp::watchdog::arm_for_boot();
        #[cfg(feature = "smp")]
        if rebuilding {
            use crate::kernel::exec::domains;
            domains::request_quiesce();
            domains::wait_parked_watching(watch_core1);
            // SAFETY: core 1 is parked: its pump neither walks the edge
            // table nor touches a ring.
            unsafe { domains::cross::reset_cross_state() };
        }
        let module_count = rp_setup_graph();
        if module_count < 0 {
            park_reporting("[fluxor] boot: graph setup failed\r\n");
        }
        crate::info!("[boot] ready modules={module_count}");
        scheduler::log_arena_usage();
        #[cfg(feature = "smp")]
        {
            use crate::kernel::exec::domains;
            if rebuilding {
                domains::release_quiesce();
            } else {
                domains::release();
            }
            if crate::platform::rp::core1::DOMAIN.is_some_and(domains::is_active) {
                crate::platform::rp::core1::go();
            }
            rebuilding = true;
        }
        if rp_run_domain_loop(module_count as usize) {
            crate::info!("[reconfigure] domain loop yielded, rebuilding graph");
            scheduler::set_reconfigure_phase(scheduler::ReconfigurePhase::Running);
        } else {
            park_reporting("[fluxor] graph halted\r\n");
        }
    }
}

/// Log every SPI and I2C bus the board's hardware plan brought up.
fn report_buses() {
    for bus in 0..2u8 {
        if syscalls::is_spi_initialized(bus) {
            crate::info!("[boot] spi{bus} available");
        }
        if syscalls::is_i2c_initialized(bus) {
            crate::info!("[boot] i2c{bus} available");
        }
    }
}

/// The last run's crash record, in `.uninit`: not zeroed at startup, so it
/// survives a software reset. The panic handler writes it; the domain loop
/// reports it once, [`CRASH_CHECK_DELAY_MS`] after boot.
/// Layout: [0]=magic, [1]=PC, [2]=LR, [3]=module, [4]=tick, [5]=R0,
/// [6]=CFSR, [7]=BFAR.
#[link_section = ".uninit.CRASH_DATA"]
#[no_mangle]
static mut CRASH_DATA: core::mem::MaybeUninit<[u32; 8]> = core::mem::MaybeUninit::uninit();

/// The marker of a valid crash record.
const CRASH_MAGIC: u32 = 0xDEAD_BEEF;

/// Wall-clock delay after boot before the crash record is read, by when a
/// USB console is up.
const CRASH_CHECK_DELAY_MS: u64 = 30_000;

/// Whether this boot has read the crash record.
static CRASH_CHECKED: crate::arch::atomic::AtomicBool = crate::arch::atomic::AtomicBool::new(false);

/// Report the last run's crash record, once, [`CRASH_CHECK_DELAY_MS`] after
/// boot.
fn crash_info_once() {
    use crate::arch::atomic::Ordering;
    if CRASH_CHECKED.load(Ordering::Relaxed)
        || crate::kernel::sys::hal::now_millis() < CRASH_CHECK_DELAY_MS
    {
        return;
    }
    CRASH_CHECKED.store(true, Ordering::Relaxed);
    // SAFETY: CRASH_DATA is in `.uninit`; 8 words, the marker re-cleared
    // after the read so it runs once per boot.
    unsafe {
        let crash = (&raw const CRASH_DATA) as *const u32;
        if core::ptr::read_volatile(crash) == CRASH_MAGIC {
            let pc = core::ptr::read_volatile(crash.add(1));
            let lr = core::ptr::read_volatile(crash.add(2));
            let module = core::ptr::read_volatile(crash.add(3));
            let prev_tick = core::ptr::read_volatile(crash.add(4));
            let r0 = core::ptr::read_volatile(crash.add(5));
            let cfsr = core::ptr::read_volatile(crash.add(6));
            let bfar = core::ptr::read_volatile(crash.add(7));
            crate::error!("[crash] pc={pc:08x} lr={lr:08x} r0={r0:08x} mod={module} t={prev_tick}");
            crate::error!("[crash] cfsr={cfsr:08x} bfar={bfar:08x}");
            core::ptr::write_volatile((&raw mut CRASH_DATA) as *mut u32, 0);
        }
    }
}

/// Core 0's count of the time since it last fed the watchdog, which reports
/// a stall once.
#[cfg(feature = "smp")]
struct Stall {
    fed_at: u32,
    reported: bool,
}

#[cfg(feature = "smp")]
impl Stall {
    fn new() -> Self {
        Self {
            fed_at: crate::platform::rp::timer::alarm::now_raw_lo(),
            reported: false,
        }
    }

    fn fed(&mut self) {
        self.fed_at = crate::platform::rp::timer::alarm::now_raw_lo();
        self.reported = false;
    }

    /// Microseconds since the last feed, once per stall: 0 after the stall
    /// has been reported.
    fn unfed_for_us(&mut self) -> u32 {
        if self.reported {
            return 0;
        }
        let unfed = crate::platform::rp::timer::alarm::now_raw_lo().wrapping_sub(self.fed_at);
        if unfed >= crate::platform::rp::trail::STALL_REPORT_US {
            self.reported = true;
        }
        unfed
    }
}

/// Step the graph until either a rebuild is requested (returns `true`) or
/// the graph halts (returns `false`).
///
/// Core 0's loop: its domains are stepped, the USB device stack is
/// pumped, the console is drained, and the core idles in `WFE` until the
/// earlier of the pacer's deadline and the device stack's. Nothing here can
/// wait on anything else, which is what keeps the USB pump serviced under
/// every module's behaviour.
fn rp_run_domain_loop(module_count: usize) -> bool {
    use crate::kernel::exec::bare_metal::wait_for_wake;

    let tick_period_us = scheduler::tick_us() as u64;

    crate::info!("[sched] running modules={module_count} tick_us={tick_period_us}");
    crate::platform::rp::watchdog::arm();
    crate::platform::rp::watchdog::breadcrumb(crate::platform::rp::watchdog::stage::DOMAIN_LOOP);
    #[cfg(feature = "smp")]
    let mut stall = Stall::new();

    loop {
        // A kernel fault or a panic on core 1 is the node's: report it and
        // reset. Otherwise core 1's liveness gates the feed: a core 1 that
        // has stopped passing and is not parked for this core lets the
        // watchdog run out.
        #[cfg(feature = "smp")]
        {
            use crate::platform::rp::trail;
            trail::mark_on(0, trail::Point::Loop, scheduler::pass_count(0));
            watch_core1();
            if crate::platform::rp::core1::alive() {
                crate::platform::rp::watchdog::feed();
                trail::beat(0);
                stall.fed();
            } else if stall.unfed_for_us() >= trail::STALL_REPORT_US {
                trail::report_stalled();
            }
        }
        #[cfg(not(feature = "smp"))]
        crate::platform::rp::watchdog::feed();
        crash_info_once();
        crate::platform::rp::providers::exclusive(crate::platform::rp::io::gpio::poll_gpio_edges);

        let pass = scheduler::pass::tick_all();
        step_guard_backend::pass_ended();
        // This core's halves of the bridges to core 1.
        #[cfg(feature = "smp")]
        crate::kernel::exec::domains::pump_core(0);
        match pass.result {
            StepResult::Continue => {}
            StepResult::Done => {
                crate::warn!("[sched] all modules done");
                return false;
            }
            StepResult::Error(i) => {
                crate::error!("[sched] step error module={i}");
                return false;
            }
        }

        crate::kernel::exec::timer::poll();

        // The pool's reseeding: a ring-oscillator sample on RP2040, taken
        // here so no module's draw waits out the sampling inside its step.
        crate::platform::rp::entropy::poll();

        // The USB device stack, as a bounded step rather than a task. This
        // is what makes idling below safe.
        #[cfg(feature = "smp")]
        crate::platform::rp::trail::mark_on(0, crate::platform::rp::trail::Point::Usb, 0);
        let usb_service_us = crate::platform::rp::usb::console::step();

        // The scheduler's peak step time, once every few seconds. It is the
        // number that decides whether the tick can be shortened: a peak
        // over the tick is a step the guard will abort.
        {
            static mut NEXT_WORST_MS: u32 = 0;
            let now_ms = (crate::platform::rp::timer::now_us() / 1000) as u32;
            // SAFETY: single-threaded runtime; this loop is the only user.
            let due = unsafe { NEXT_WORST_MS } <= now_ms;
            if due {
                // SAFETY: as above.
                unsafe { NEXT_WORST_MS = now_ms.saturating_add(5000) };
                // The window's longest call into a module, the unit a step
                // deadline holds, and its longest step (a burst's calls
                // together), each named with the deadline its guard was
                // armed with, what the platform let it run past that, and
                // the kernel's own time left out of it.
                let peaks = scheduler::take_step_peaks(0);
                crate::info!(
                    "[sched] worst_us={} module={} deadline_us={} allowance_us={} excluded_us={} \
                     step_us={} step_module={} calls={} step_deadline_us={} tick_us={} guard_stray={}",
                    peaks.call.us,
                    PeakModule(&peaks.call),
                    peaks.call.deadline_us,
                    peaks.call.allowance_us,
                    peaks.call.excluded_us,
                    peaks.step.us,
                    PeakModule(&peaks.step),
                    peaks.step.calls,
                    peaks.step.deadline_us,
                    scheduler::tick_us(),
                    crate::platform::rp::step_guard::stray_count()
                );
                // The deepest the one stack every module steps on has been,
                // against the region it has. The composer admitted the graph
                // against a declared figure; this is the measured one.
                let (peak, region) = crate::platform::rp::boot::stack_peak();
                let entry = crate::platform::rp::boot::stack_entry_depth();
                let budget = crate::platform::chip::KERNEL_STACK_BUDGET;
                let reserve = crate::platform::chip::KERNEL_STACK_RESERVE;
                crate::info!(
                    "[stack] peak={peak} entry={entry} region={region} budget={budget} reserve={reserve}"
                );
                if peak > budget {
                    crate::error!("[stack] peak {peak} B is past the admitted {budget} B");
                }
                if entry > reserve {
                    crate::error!("[stack] kernel reached {entry} B under a module; its reserve is {reserve} B");
                }
                #[cfg(feature = "smp")]
                report_core1();
            }
        }

        crate::platform::rp::usb::console::drain_log();

        if scheduler::take_rebuild_request() {
            return true;
        }

        scheduler::pass::wake_all();

        // The tighter of the two deadlines. The pacer speaks for the graph
        // and the device stack for the bus; idling past either one breaks
        // the thing that owns it.
        let sleep_us = u64::from(pass.deadline_us.min(usb_service_us));
        let deadline = crate::platform::rp::timer::now_us().saturating_add(sleep_us);

        // Arm the alarm before parking, and disarm after.
        //
        // `WFE` wakes on an *enabled* interrupt, an `SEV`, or a spurious
        // event. Nothing else runs on this core, and no `SEV` is owed to it
        // — the alarm is the only thing certain to end the sleep. Without it `wait_for_wake` parks on the first
        // iteration and never re-reads the clock, which stops the USB pump
        // below it and takes the board off the bus with every earlier stage
        // of boot having succeeded.
        crate::platform::rp::timer::arm_scheduler_alarm(deadline);

        // Take before sleeping, and the latch is re-checked inside: a wake
        // that lands between the check and the `WFE` leaves the event
        // register set, so the `WFE` returns at once.
        SCHEDULER_WAKE.take();
        #[cfg(feature = "smp")]
        crate::platform::rp::trail::mark_on(
            0,
            crate::platform::rp::trail::Point::Wait,
            sleep_us as u32,
        );
        wait_for_wake(
            &SCHEDULER_WAKE,
            deadline,
            crate::platform::rp::timer::now_us,
            crate::arch::cortex_m::wfe,
        );
        #[cfg(feature = "smp")]
        crate::platform::rp::trail::mark_on(0, crate::platform::rp::trail::Point::Woke, 0);
        crate::platform::rp::timer::disarm_scheduler_alarm();

        scheduler::pass::wake_all();
    }
}

/// Reset the node if core 1 has stopped on a kernel fault or a panic.
/// Called wherever core 0 waits for core 1, and at the top of every pass.
#[cfg(feature = "smp")]
pub(super) fn watch_core1() {
    if let Some(fault) = crate::platform::rp::core1::node_fault() {
        reset_for_core1_fault(fault);
    }
}

/// How long core 0 keeps the console pumped after it has logged a fault of
/// core 1, before it resets the node: long enough for a host with the port
/// open to read the line.
#[cfg(feature = "smp")]
const FAULT_REPORT_US: u64 = 200_000;

/// Core 1 ended in a kernel fault or a panic: log it, keep it as the crash
/// record the next boot reports, and reset the whole node through the
/// bootrom. Never returns.
#[cfg(feature = "smp")]
fn reset_for_core1_fault(fault: crate::platform::rp::core1::NodeFault) -> ! {
    use crate::platform::rp::core1::NodeFaultKind;
    let what = match fault.kind {
        NodeFaultKind::Fault => "fault",
        NodeFaultKind::Panic => "panic",
    };
    crate::error!(
        "[fault] core=1 {what} pc={:08x} lr={:08x} cfsr={:08x} bfar={:08x} mod={}; resetting the node",
        fault.pc,
        fault.lr,
        fault.cfsr,
        fault.bfar,
        fault.module
    );
    let crash = (&raw mut CRASH_DATA) as *mut u32;
    // SAFETY: the 8-word `.uninit` record; the magic is written last.
    unsafe {
        let pc = match fault.kind {
            NodeFaultKind::Fault => fault.pc,
            NodeFaultKind::Panic => PANIC_MARKER,
        };
        core::ptr::write_volatile(crash.add(1), pc);
        core::ptr::write_volatile(crash.add(2), fault.lr);
        core::ptr::write_volatile(crash.add(3), fault.module);
        core::ptr::write_volatile(crash.add(4), scheduler::pass_count(0));
        core::ptr::write_volatile(crash.add(5), 0);
        core::ptr::write_volatile(crash.add(6), fault.cfsr);
        core::ptr::write_volatile(crash.add(7), fault.bfar);
        core::ptr::write_volatile(crash, CRASH_MAGIC);
    }
    crate::platform::rp::core1::stop();
    let until = crate::platform::rp::timer::now_us().saturating_add(FAULT_REPORT_US);
    while crate::platform::rp::timer::now_us() < until {
        crate::platform::rp::usb::console::step();
        crate::platform::rp::usb::console::drain_log();
    }
    // A reset of the whole chip, which the next boot does not take for a
    // wedge. If the bootrom refuses it, this core's own reset is what is
    // left.
    let _ = crate::platform::rp::bootrom::reboot_to_flash();
    crate::arch::cortex_m::system_reset()
}

/// Core 1's liveness and stack, on core 0's periodic report: its domain's
/// passes, its heartbeat, the parks it took between steps for an XIP detach,
/// its step guard's stray fires, and the measured depth of its stack against
/// the region and the kernel's reserve under a module.
#[cfg(feature = "smp")]
fn report_core1() {
    use crate::platform::rp::core1;
    let Some(domain) = core1::DOMAIN else {
        return;
    };
    if !core1::running() {
        return;
    }
    let (peak, region) = core1::stack_peak();
    let entry = crate::platform::rp::boot::stack_entry_depth_on(1);
    let reserve = crate::platform::chip::SECONDARY_STACK_RESERVE;
    // The rate core 1's module-timer handler ran at since the last report,
    // against the monotonic clock: reported once a whole window has passed
    // with the timer running at both ends of it.
    static mut LAST_TIMER: (u32, u64) = (0, 0);
    let runs = crate::platform::rp::step_guard::module_timer_runs(1);
    let now_us = crate::platform::rp::timer::now_us();
    // SAFETY: core 0's loop is the only reader and writer.
    let (last_runs, last_us) = unsafe { LAST_TIMER };
    // SAFETY: as above.
    unsafe { LAST_TIMER = (runs, now_us) };
    struct Rate(Option<u64>);
    impl core::fmt::Display for Rate {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            match self.0 {
                Some(hz) => write!(f, "{hz}"),
                None => f.write_str("none"),
            }
        }
    }
    let timer_hz = Rate(
        (last_runs != 0 && now_us > last_us)
            .then(|| u64::from(runs.wrapping_sub(last_runs)) * 1_000_000 / (now_us - last_us)),
    );
    crate::info!(
        "[core1] passes={} beat={} xip_parks={} worst_us={} guard_stray={} timer_hz={timer_hz} \
         stack peak={peak} entry={entry} region={region} reserve={reserve}",
        scheduler::pass_count(domain),
        core1::heartbeat(),
        core1::xip_parks(),
        scheduler::domain_worst_step_us(domain),
        crate::platform::rp::step_guard::stray_count_on(1),
    );
    if entry > reserve {
        crate::error!(
            "[core1] kernel reached {entry} B under a module; its reserve is {reserve} B"
        );
    }
}

/// A ranked step's module as `<slot>:<type>`, or `none` for a window that
/// stepped nothing.
struct PeakModule<'a>(&'a scheduler::StepPeak);

impl core::fmt::Display for PeakModule<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if !self.0.seen() {
            return f.write_str("none");
        }
        let idx = usize::from(self.0.module);
        write!(f, "{idx}:{}", scheduler::module_type_name(idx))
    }
}

/// Park, but keep the device stack running.
///
/// A bare `loop { wfe() }` would not do: the USB pull-up is enabled before
/// the graph is built, so the host begins enumerating a device that has
/// stopped answering, and gives up. No port appears, which is
/// indistinguishable from a board that never powered on, whichever stage
/// actually failed.
///
/// The UART message these paths write is only readable with an adapter on
/// the header. Servicing the pump here means the same explanation arrives
/// over the console being brought up, which is the one a person actually
/// has.
fn park_reporting(reason: &str) -> ! {
    // Nothing runs beside the report: with the watchdog off, a core 1 that
    // stopped inside a critical section would otherwise hold this loop's
    // every log line and USB step for ever.
    #[cfg(feature = "smp")]
    crate::platform::rp::core1::stop();
    crate::platform::rp::watchdog::disarm();
    crate::platform::rp::uart::write_str(reason);
    crate::platform::rp::uart::flush();
    crate::error!("{}", reason.trim_end());
    // Poll, never sleep. `wfe` returns only for an interrupt or event, and
    // nothing is armed here — the domain loop arms the scheduler alarm before
    // each one, and this is not the domain loop. A park that sleeps on the
    // first pass runs the pump exactly once, and the host never sees a
    // device answer.
    loop {
        crate::platform::rp::usb::console::step();
        crate::platform::rp::usb::console::drain_log();
        crate::arch::cortex_m::nop();
    }
}

/// Where a fault ends up: reported, then parked with the device stack still
/// running.
///
/// Called from the fault trampoline in `boot.rs` with the stacked return
/// address and the fault status registers. The report goes out three ways
/// — UART, log ring, and straight into the CDC pipe — because a fault is
/// the one message that must reach whichever console exists. The pump is
/// polled, so it runs from a fault handler as well as from anywhere else:
/// it needs no interrupt and never waits.
///
/// `panic` names the stepping module whose own trap the fault was, with the
/// panic's location when the trap carried one: a privileged module's panic
/// parks the node with its report, as its memory is the kernel's.
#[unsafe(no_mangle)]
pub extern "C" fn fluxor_fault_park(
    pc: u32,
    lr: u32,
    cfsr: u32,
    hfsr: u32,
    bfar: u32,
    panic: *const crate::platform::rp::boot::ModulePanic,
) -> ! {
    // Core 0's own fault (core 1's goes to `rp_core1::fluxor_rp_core1_fault`
    // from the fault entry). Core 1 goes back to the bootrom first: nothing
    // runs beside the report, and with the watchdog off below, a core 1
    // stopped inside a critical section could otherwise hold the report's
    // every log line for ever.
    #[cfg(feature = "smp")]
    crate::platform::rp::core1::stop();
    crate::platform::rp::watchdog::disarm();
    use core::fmt::Write as _;
    let mut w = crate::platform::rp::usb::console::FixedWriter {
        buf: [0; 192],
        len: 0,
    };
    let _ = write!(
        &mut w,
        "[fault] pc={pc:08x} lr={lr:08x} cfsr={cfsr:08x} hfsr={hfsr:08x} bfar={bfar:08x}\r\n"
    );
    let (buf, len) = (w.buf, w.len);
    for b in &buf[..len] {
        crate::platform::rp::uart::write_byte(*b);
    }
    if let Ok(text) = core::str::from_utf8(&buf[..len]) {
        crate::error!("{}", text.trim_end());
    }
    crate::platform::rp::usb::console::write(&buf[..len]);
    // SAFETY: null, or the caller's decoded trap, live for this call.
    if let Some(p) = unsafe { panic.as_ref() } {
        let mut w = crate::platform::rp::usb::console::FixedWriter {
            buf: [0; 192],
            len: 0,
        };
        let _ = match p.location() {
            Some((file, line, col)) => write!(
                &mut w,
                "[fault] module {} panic at {file}:{line}:{col}\r\n",
                p.module
            ),
            None => write!(&mut w, "[fault] module {} panic\r\n", p.module),
        };
        let (buf, len) = (w.buf, w.len);
        for b in &buf[..len] {
            crate::platform::rp::uart::write_byte(*b);
        }
        if let Ok(text) = core::str::from_utf8(&buf[..len]) {
            crate::error!("{}", text.trim_end());
        }
        crate::platform::rp::usb::console::write(&buf[..len]);
    }
    // As `park_reporting`: poll, never `wfe` with nothing armed.
    loop {
        crate::platform::rp::usb::console::step();
        crate::platform::rp::usb::console::drain_log();
        crate::arch::cortex_m::nop();
    }
}
