//! Fluxor's reset vector and vector table.
//!
//! # This runs before anything else, including anything that could report it
//!
//! Nothing in this file can log. The log ring is in `.bss`, which this code is
//! responsible for zeroing; the clock tree is not up, so the UART cannot be
//! configured; and the fault handlers this table installs are not reachable
//! until the table is installed. A mistake here is a board that does nothing.
//!
//! That is why the arithmetic lives in [`crate::arch::vector`] where it is
//! tested, why the layout is checked in the built image by
//! `tools/img/verify_firmware_image.py`, and why this file contains as little
//! decision-making as possible — it is a sequence, not a policy.

#[cfg(feature = "rp")]
use crate::arch::vector;

#[cfg(feature = "rp")]
unsafe extern "C" {
    /// `.data`'s run address, from the linker script.
    static mut __sdata: u32;
    /// One past `.data`'s end.
    static mut __edata: u32;
    /// `.data`'s load address in flash.
    static __sidata: u32;
    /// `.bss`'s start.
    static mut __sbss: u32;
    /// One past `.bss`'s end.
    static mut __ebss: u32;
    /// The top of the stack, which the linker places at the end of RAM.
    static __stack_top: u32;
    /// One past the last static byte; the stack must not grow below it.
    static __stack_limit: u32;
}

/// RP2040's second-stage bootloader.
///
/// The bootrom copies these 256 bytes to RAM, checksums them, and runs them
/// to configure the QSPI flash for execute-in-place. Without it the chip
/// never reaches the vector table — and the failure is silent, because
/// nothing of ours has run to report it.
///
/// `w25q080` is the part the Pico family fits. The blob carries the
/// bootrom's own checksum, which `tools/img/verify_firmware_image.py` recomputes
/// on every build; a wrong blob or a wrong part is caught there rather than
/// by a board that does nothing.
///
/// RP2350 has no equivalent: its bootrom reads the IMAGE_DEF instead.
#[cfg(all(feature = "rp", feature = "chip-rp2040"))]
#[unsafe(link_section = ".boot2")]
#[used]
#[no_mangle]
pub static BOOT2: [u8; 256] = include!(concat!(env!("OUT_DIR"), "/boot2.rs"));

/// The reset handler.
///
/// # Safety
/// Called by the hardware with an uninitialised world. Must not be called
/// from Rust.
///
/// # What the order buys
///
/// `.data` and `.bss` come first because every static in the kernel is in one
/// of them, and a static read before this point holds whatever the previous
/// boot left — which on a warm reset is plausible data rather than obvious
/// rubbish, so the failure looks like corruption rather than uninitialised
/// memory.
#[cfg(feature = "rp")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Reset() -> ! {
    // A reset of this core alone (a panic's `SYSRESETREQ` resets only the
    // core that asked) leaves the other core running the image whose statics
    // are about to be initialised again. Reset it into the bootrom's wait
    // before anything else.
    #[cfg(feature = "smp")]
    crate::platform::rp::core1::reset();
    // SAFETY: the linker's own region symbols, and this runs once, before
    // anything reads a static.
    let initialised = unsafe {
        vector::init_memory(
            &raw mut __sdata,
            &raw mut __edata,
            &raw const __sidata,
            &raw mut __sbss,
            &raw mut __ebss,
        )
    };
    if !initialised {
        // The linker script placed sections out of order. There is nothing to
        // report it with and nothing safe to continue into: uninitialised
        // statics are not a degraded start, they are arbitrary behaviour.
        loop {
            crate::arch::cortex_m::nop();
        }
    }

    // The stack grows down from the end of RAM towards the statics. Without
    // a limit an overflow overwrites whatever static sits highest and the
    // board goes quiet; with one, the core takes a fault the trampoline
    // reports with its status registers. ARMv8-M only: ARMv6-M has no
    // stack-limit register.
    #[cfg(not(armv6m))]
    // SAFETY: MSPLIM is written once, before any deep call; the limit is the
    // linker's own symbol, 8-byte aligned as the register requires.
    unsafe {
        let limit = &raw const __stack_limit as u32;
        core::arch::asm!("msr MSPLIM, {0}", in(reg) limit, options(nomem, nostack, preserves_flags));
    }

    // SAFETY: nothing lives below the stack pointer yet, and no interrupt is
    // enabled that could push a frame into the range being written.
    unsafe { paint_stack() };

    unsafe extern "C" {
        fn fluxor_rp_main() -> !;
    }
    // SAFETY: statics are live; this is the kernel entry.
    unsafe { fluxor_rp_main() }
}

/// The word every free stack byte holds from reset until a frame reaches it.
#[cfg(feature = "rp")]
const STACK_PAINT: u32 = 0x5EED_57AC;

/// Fill the stack region below the current stack pointer with
/// [`STACK_PAINT`], so [`stack_peak`] can later tell how deep the stack has
/// ever been. The loop keeps its state in registers; nothing it calls uses the
/// stack it is writing.
///
/// # Safety
/// Runs once from `Reset`, before any interrupt is enabled.
#[cfg(feature = "rp")]
#[inline(always)]
unsafe fn paint_stack() {
    let sp: u32;
    // SAFETY: reads the stack pointer; no memory access.
    unsafe {
        core::arch::asm!("mov {}, sp", out(reg) sp, options(nomem, nostack, preserves_flags))
    };
    let mut word = &raw const __stack_limit as *mut u32;
    let end = (sp & !3) as *mut u32;
    while word < end {
        // SAFETY: `[__stack_limit, sp)` is the unused part of the stack
        // region the linker reserved; no static and no live frame is in it.
        unsafe {
            core::ptr::write_volatile(word, STACK_PAINT);
            word = word.add(1);
        }
    }
}

/// The deepest the kernel stack has been since reset, and the size of the
/// region it grows in, both in bytes. The stack is the one every module steps
/// on, so the first figure is what the composer's stack admission is held to
/// on the bench.
///
/// Scans up from the region's floor to the first overwritten word, so the
/// cost is proportional to the unused part of the stack: a few thousand
/// loads, which is why callers take it every few seconds, not every tick.
#[cfg(feature = "rp")]
pub fn stack_peak() -> (usize, usize) {
    let floor = &raw const __stack_limit as usize;
    let top = &raw const __stack_top as usize;
    let mut word = floor as *const u32;
    // SAFETY: every address in `[floor, top)` is RAM the linker assigned to
    // the stack; reading it has no side effect.
    unsafe {
        while (word as usize) < top && core::ptr::read_volatile(word) == STACK_PAINT {
            word = word.add(1);
        }
    }
    (top - word as usize, top - floor)
}

/// Cores with a stack of their own to fence.
#[cfg(feature = "rp")]
const STACKS: usize = 2;

/// The deepest each core's stack has been at the moment the scheduler called
/// into a module, in bytes below its top: the kernel's own share of the stack
/// under a module, which the core's reserve must cover. Each entry is its
/// own core's.
#[cfg(feature = "rp")]
static mut ENTRY_DEPTH: [usize; STACKS] = [0; STACKS];
/// Each core's armed fence: the lowest address its stack may reach while the
/// module being called runs, or 0 when disarmed. Each entry is its own
/// core's.
#[cfg(feature = "rp")]
static mut FENCE: [usize; STACKS] = [0; STACKS];
/// Words the fence spans: 128 bytes. A frame that crosses the fence is seen
/// when it writes into it, and a frame's pushed registers and spilled locals
/// write far more densely than one word in 128; only a frame that reserves
/// more than this and writes none of it steps over unseen.
#[cfg(feature = "rp")]
const FENCE_WORDS: usize = 32;

/// The calling core's stack: `(core, floor, top, kernel reserve)`. Core 0
/// steps on the stack the linker leaves above the statics; a second core
/// that runs a domain steps on its own.
#[cfg(feature = "rp")]
#[inline]
fn this_stack() -> (usize, usize, usize, usize) {
    #[cfg(feature = "smp")]
    if crate::platform::chip::core_id() != 0 {
        let (floor, top) = crate::platform::rp::core1::stack_bounds();
        return (
            1,
            floor,
            top,
            crate::platform::chip::SECONDARY_STACK_RESERVE,
        );
    }
    (
        0,
        &raw const __stack_limit as usize,
        &raw const __stack_top as usize,
        crate::platform::chip::KERNEL_STACK_RESERVE,
    )
}

/// Arm the calling core's stack fence for a module call whose admitted depth
/// is `depth` bytes (0 disarms). The fence sits the core's kernel reserve
/// plus `depth` below the top of its stack — the bound the composer admitted
/// the graph against — and holds [`STACK_PAINT`], so it is invisible to
/// [`stack_peak`].
#[cfg(feature = "rp")]
#[cfg_attr(
    all(feature = "xip", feature = "smp"),
    link_section = ".data.ram_func.stack_fence_arm"
)]
pub fn stack_fence_arm(depth: usize) {
    let (core, floor, top, reserve) = this_stack();
    let sp: usize;
    // SAFETY: reads the stack pointer; no memory access.
    unsafe {
        core::arch::asm!("mov {}, sp", out(reg) sp, options(nomem, nostack, preserves_flags))
    };
    // SAFETY: this core's entries; its scheduler loop is the only caller.
    unsafe {
        if top - sp > ENTRY_DEPTH[core] {
            ENTRY_DEPTH[core] = top - sp;
        }
        FENCE[core] = 0;
    }
    if depth == 0 {
        return;
    }
    let Some(at) = top
        .checked_sub(reserve + depth + FENCE_WORDS * 4)
        .map(|a| a & !3)
    else {
        return;
    };
    // Below the region, the stack would fault or overwrite statics first; at
    // or above the stack pointer, the kernel is already past its reserve,
    // which the periodic report names. Neither leaves a place to fence.
    if at < floor || at + FENCE_WORDS * 4 > sp {
        return;
    }
    for i in 0..FENCE_WORDS {
        // SAFETY: `[at, at + FENCE_WORDS * 4)` lies below the stack pointer
        // and above the region's floor: free stack, no live frame.
        unsafe { core::ptr::write_volatile((at as *mut u32).add(i), STACK_PAINT) };
    }
    // SAFETY: this core's entry.
    unsafe { FENCE[core] = at };
}

/// Whether the calling core's stack stayed above its armed fence since it
/// was armed.
#[cfg(feature = "rp")]
#[cfg_attr(
    all(feature = "xip", feature = "smp"),
    link_section = ".data.ram_func.stack_fence_intact"
)]
pub fn stack_fence_intact() -> bool {
    let (core, ..) = this_stack();
    // SAFETY: this core's entry.
    let at = unsafe { FENCE[core] };
    if at == 0 {
        return true;
    }
    // SAFETY: the words `stack_fence_arm` wrote; stack RAM.
    (0..FENCE_WORDS)
        .all(|i| unsafe { core::ptr::read_volatile((at as *const u32).add(i)) } == STACK_PAINT)
}

/// The deepest core 0's stack has been at a module call, in bytes below the
/// top.
#[cfg(feature = "rp")]
pub fn stack_entry_depth() -> usize {
    stack_entry_depth_on(0)
}

/// The deepest `core`'s stack has been at a module call, in bytes below its
/// top.
#[cfg(feature = "rp")]
pub fn stack_entry_depth_on(core: usize) -> usize {
    // SAFETY: a single-word read of a value only `core` writes.
    unsafe {
        core::ptr::read_volatile(
            (&raw const ENTRY_DEPTH)
                .cast::<usize>()
                .add(core.min(STACKS - 1)),
        )
    }
}
/// A system exception that should never be taken.
///
/// Parks rather than returning. Returning from an unexpected exception
/// resumes the faulting instruction, which faults again — a loop that is
/// indistinguishable from a hang but burns power and hides the cause.
///
/// # Safety
/// Installed in the vector table; never called from Rust.
#[cfg(feature = "rp")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn DefaultExceptionHandler() -> ! {
    loop {
        crate::arch::cortex_m::nop();
    }
}

// The fault entry: capture the exception frame's address before any
// prologue can move the stack, then hand it to Rust. A plain function
// cannot do this — the compiler is free to push registers first, and then
// `msp` no longer points at the frame the core stacked. `ldr`/`bx` rather
// than `b` because a Thumb `b` on ARMv6-M reaches only ±2 KiB.
#[cfg(feature = "rp")]
core::arch::global_asm!(
    ".section .text.FaultTrampoline, \"ax\"",
    ".global FaultTrampoline",
    ".type FaultTrampoline, %function",
    ".thumb_func",
    "FaultTrampoline:",
    "    mrs r0, msp",
    "    ldr r1, =fluxor_fault_report",
    "    bx r1",
    ".ltorg",
);

#[cfg(feature = "rp")]
unsafe extern "C" {
    /// Where a fault goes once decoded. Defined by the runtime, which owns
    /// the console the report has to reach; this file cannot log. `panic`
    /// is the stepping module's own trap when the fault is one, else null.
    fn fluxor_fault_park(
        pc: u32,
        lr: u32,
        cfsr: u32,
        hfsr: u32,
        bfar: u32,
        panic: *const ModulePanic,
    ) -> !;
}

/// A privileged (non-isolated) module's own trap, decoded from the fault:
/// which module, and where it panicked when the trap carried a location
/// (`file` null and `file_len` 0 when it did not).
#[cfg(feature = "rp")]
#[repr(C)]
pub struct ModulePanic {
    pub module: usize,
    pub file: *const u8,
    pub file_len: usize,
    pub line: u32,
    pub column: u32,
}

#[cfg(feature = "rp")]
impl ModulePanic {
    /// The location, when the trap carried one.
    pub fn location(&self) -> Option<(&str, u32, u32)> {
        if self.file.is_null() || self.file_len == 0 {
            return None;
        }
        // SAFETY: `file` names `file_len` bytes of the module's image, read
        // by `panic_location` as UTF-8 when this was built.
        let bytes = unsafe { core::slice::from_raw_parts(self.file, self.file_len) };
        Some((core::str::from_utf8(bytes).ok()?, self.line, self.column))
    }
}

/// Whether the fault at `pc` is the stepping module's own trap (`udf #imm`,
/// `kernel_abi::trap`) inside its code, with the location its registers
/// carry. A privileged module runs on the kernel's privilege, so its trap is
/// a kernel fault: the report names the module and the location, and the
/// node parks, where a gated module's trap returns to its step boundary.
///
/// # Safety
/// `frame` is the exception frame the core pushed (r0-r3 are its first
/// four words).
#[cfg(feature = "rp")]
unsafe fn module_panic(frame: *const u32, pc: u32) -> Option<ModulePanic> {
    use crate::kernel::exec::{scheduler, step_guard};
    let module = scheduler::current_module_index();
    let (base, len) = scheduler::module_code_region(module);
    let len = len as usize;
    let pc = pc as usize;
    if len == 0 || pc < base || pc + 2 > base + len {
        return None;
    }
    // SAFETY: inside the module's code (checked).
    let insn = unsafe { core::ptr::read_volatile(pc as *const u16) };
    if insn & 0xFF00 != 0xDE00 {
        return None;
    }
    let trap = step_guard::ModuleTrap::from_immediate((insn & 0xFF) as u16)?;
    // SAFETY: the frame's first four words, per the function's contract.
    let r = |i: usize| unsafe { core::ptr::read_volatile(frame.add(i)) } as u64;
    let location = match trap {
        // SAFETY: the module's code region is mapped and readable.
        step_guard::ModuleTrap::Panic => unsafe {
            step_guard::panic_location([r(0), r(1), r(2), r(3)], base, len)
        },
        step_guard::ModuleTrap::Abort => None,
    };
    let (file, file_len, line, column) = match location {
        Some((f, l, c)) => (f.as_ptr(), f.len(), l, c),
        None => (core::ptr::null(), 0, 0, 0),
    };
    Some(ModulePanic {
        module,
        file,
        file_len,
        line,
        column,
    })
}

/// Decode a fault from its stacked frame and the fault status registers.
///
/// `frame` is the exception frame the core pushed: r0-r3, r12, lr, pc, xpsr.
///
/// # Safety
///
/// Called only from `FaultTrampoline` (the assembly above), with `frame` equal to the `msp`
/// the core left pointing at the exception frame it stacked. Any other
/// caller passes a pointer that is not a frame, and the eight words read
/// through it are whatever happened to be there.
/// The status registers exist on ARMv7-M and later only; on ARMv6-M every
/// fault is a HardFault with no further detail, and reading the absent
/// registers would itself fault — inside the fault handler, which locks the
/// core up rather than reporting anything.
#[cfg(feature = "rp")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fluxor_fault_report(frame: *const u32) -> ! {
    // SAFETY: the frame pointer is what the core pushed for this exception
    // (see the function's contract); words 5 and 6 are lr and pc.
    let (lr, pc) = unsafe {
        (
            core::ptr::read_volatile(frame.add(5)),
            core::ptr::read_volatile(frame.add(6)),
        )
    };

    let (cfsr, hfsr, bfar) = (
        crate::arch::cortex_m::fault::status(),
        crate::arch::cortex_m::fault::escalation(),
        crate::arch::cortex_m::fault::address(),
    );

    // A fault on the second core is the node's, and core 0 owns the console
    // and the reset: core 1 hands it over from a whole stack.
    #[cfg(feature = "smp")]
    if crate::platform::chip::core_id() != 0 {
        // SAFETY: the assembly entry in `rp_core1`; it does not return.
        unsafe { crate::platform::rp::core1::fluxor_rp_core1_fault(pc, lr, cfsr, bfar) }
    }
    // SAFETY: `frame` is the stacked exception frame (the function's
    // contract).
    let panic = unsafe { module_panic(frame, pc) };
    let panic = panic
        .as_ref()
        .map_or(core::ptr::null(), |p| p as *const ModulePanic);
    // SAFETY: the runtime defines it; the linker enforces that. `panic`
    // points at a local that outlives the call, which never returns.
    unsafe { fluxor_fault_park(pc, lr, cfsr, hfsr, bfar, panic) }
}

/// One entry in the vector table: either a handler or an absent slot.
///
/// A union rather than a raw `u32` so entry 0 (the stack pointer, which is
/// data) and entries 1.. (handlers, which are code) cannot be mixed up by
/// type. They have different meanings and the same representation, which is
/// exactly the situation a newtype exists for.
#[cfg(feature = "rp")]
#[repr(C)]
#[derive(Clone, Copy)]
pub union Vector {
    /// A handler address, with its Thumb bit set by the linker.
    handler: unsafe extern "C" fn() -> !,
    /// A slot this architecture does not implement. Reads as zero, which is
    /// what the architecture requires of a reserved slot.
    reserved: u32,
    /// An interrupt service routine. Same representation as `handler`; the
    /// type differs because an ISR returns and a system-exception handler
    /// here does not, and writing one as the other hides that.
    isr: unsafe extern "C" fn(),
}

#[cfg(feature = "rp")]
impl Vector {
    const fn reserved() -> Self {
        Self { reserved: 0 }
    }
    const fn handler(f: unsafe extern "C" fn() -> !) -> Self {
        Self { handler: f }
    }
    /// An interrupt service routine, which returns — unlike the system
    /// exception handlers above, which park. Same representation; the
    /// distinction is only in what the code behind it is allowed to do.
    const fn isr(f: unsafe extern "C" fn()) -> Self {
        Self { isr: f }
    }
}

/// The system-exception half of the vector table.
///
/// Entry 0 (the initial stack pointer) and entry 1 (reset) are emitted by the
/// linker script rather than here, because the stack top is a linker symbol
/// and the reset handler's address needs its Thumb bit set — both are things
/// the linker knows and Rust does not.
///
/// The reserved slots are reserved on **ARMv6-M**: RP2040 has no MemManage,
/// BusFault, UsageFault, SecureFault or DebugMonitor, and those faults
/// escalate to HardFault instead. Putting a handler there would be a claim in
/// the source that is false on that chip.
#[cfg(feature = "rp")]
#[unsafe(link_section = ".vector_table.exceptions")]
#[used]
#[no_mangle]
pub static EXCEPTIONS: [Vector; 14] = [
    Vector::handler(DefaultExceptionHandler),     // 2 NMI
    Vector::handler(FAULT),                       // 3 HardFault
    exception_slot(vector::index::MEM_MANAGE),    // 4
    exception_slot(vector::index::BUS_FAULT),     // 5
    exception_slot(vector::index::USAGE_FAULT),   // 6
    exception_slot(vector::index::SECURE_FAULT),  // 7
    Vector::reserved(),                           // 8
    Vector::reserved(),                           // 9
    Vector::reserved(),                           // 10
    Vector::handler(SVCALL),                      // 11 SVCall
    exception_slot(vector::index::DEBUG_MONITOR), // 12
    Vector::reserved(),                           // 13
    Vector::handler(PENDSV),                      // 14 PendSV
    Vector::handler(DefaultExceptionHandler),     // 15 SysTick
];

/// Where faults, SVCs and PendSV go: all three enter the module-protection
/// trap, which serves a gated module's trap and hands anything else — the
/// kernel's own fault — to `FaultTrampoline`.
#[cfg(feature = "rp")]
const FAULT: unsafe extern "C" fn() -> ! = fluxor_rp_trap;
#[cfg(feature = "rp")]
const SVCALL: unsafe extern "C" fn() -> ! = fluxor_rp_trap;
#[cfg(feature = "rp")]
const PENDSV: unsafe extern "C" fn() -> ! = fluxor_rp_trap;

#[cfg(feature = "rp")]
unsafe extern "C" {
    /// The module-protection trap (`platform/rp/protection.rs`). Typed as
    /// diverging to fit the table; it returns only by exception return.
    fn fluxor_rp_trap() -> !;
}

/// A handler where the architecture implements the slot, zero where it does
/// not — so one table serves both chips without a `cfg` per entry.
#[cfg(feature = "rp")]
const fn exception_slot(slot: usize) -> Vector {
    if vector::slot_is_implemented(slot) {
        Vector::handler(FAULT)
    } else {
        Vector::reserved()
    }
}

/// Any external interrupt without a handler of its own.
///
/// Routes to the `irq` trampoline by IRQ number, which is what
/// `irq_bind` promises an `irq` module. `irq_trampoline` returns `NOT_FOUND`
/// when no module owns the line; left pending, such an interrupt would
/// re-fire for ever, so the line is masked. A module that owns the IRQ
/// clears its own peripheral source inside `module_isr_entry`.
///
/// The IRQ number is read from `ICSR.VECTACTIVE`, which the core sets to
/// the exception number being serviced: external interrupts start at 16.
///
/// # Safety
///
/// Only the vector table may call this, from exception context: it reads
/// `ICSR` to learn which line it is servicing, which is meaningless anywhere
/// else.
#[cfg(feature = "rp")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn DefaultInterruptHandler() {
    const SCB_ICSR: usize = 0xE000_ED04;
    // SAFETY: an architecturally fixed SCB register; a plain read.
    let active = unsafe { core::ptr::read_volatile(SCB_ICSR as *const u32) } & 0x1ff;
    if active >= 16 {
        let irq = (active - 16) as u16;
        #[cfg(feature = "smp")]
        if crate::platform::chip::core_id() != 0 {
            crate::platform::rp::core1::count_interrupt();
        }
        if crate::kernel::exec::irq::irq_trampoline(irq) < 0 {
            crate::arch::cortex_m::nvic_mask(irq);
        }
    }
}

/// The external-interrupt half of the vector table.
///
/// **A short table is not a small table.** The NVIC indexes this array by
/// IRQ number with no bound of its own, and `.start_block` — the IMAGE_DEF —
/// is linked immediately after it. An IRQ with no entry therefore reads
/// `0xffffded3` as its handler address and branches there, faulting before
/// any handler exists to report it, and the table is reached: the timer
/// alarms below are unmasked by `timer::init_scheduler_alarm` and
/// `step_guard::init`, so the table has to be at least as long as the NVIC
/// is wide. `IRQ_COUNT` is that width, declared per silicon.
///
/// Everything not named is [`DefaultInterruptHandler`], which hands the IRQ
/// to the `irq` dispatcher and masks any line no module owns.
#[cfg(feature = "rp")]
#[unsafe(link_section = ".vector_table.interrupts")]
#[used]
#[no_mangle]
pub static __INTERRUPTS: [Vector; crate::platform::chip::IRQ_COUNT] = interrupt_table();

#[cfg(feature = "rp")]
const fn interrupt_table() -> [Vector; crate::platform::chip::IRQ_COUNT] {
    use crate::platform::chip::{
        TIMER_IRQ_MODULE_TIMER, TIMER_IRQ_SCHEDULER, TIMER_IRQ_STEP_GUARD,
    };

    let mut t = [Vector::isr(DefaultInterruptHandler); crate::platform::chip::IRQ_COUNT];

    // The three timer alarms this kernel owns, each on the line the silicon
    // TOML generates for it.
    t[TIMER_IRQ_STEP_GUARD as usize] = Vector::isr(crate::platform::rp::step_guard::step_guard_irq);
    t[TIMER_IRQ_MODULE_TIMER as usize] =
        Vector::isr(crate::platform::rp::step_guard::module_timer_irq);
    t[TIMER_IRQ_SCHEDULER as usize] = Vector::isr(crate::platform::rp::timer::scheduler_alarm_irq);
    // Core 1's three alarms, on its own instance. The table is shared by
    // both cores; these lines are enabled in core 1's NVIC alone.
    #[cfg(feature = "smp")]
    {
        use crate::platform::chip::{
            SECONDARY_TIMER_IRQ_MODULE_TIMER, SECONDARY_TIMER_IRQ_SCHEDULER,
            SECONDARY_TIMER_IRQ_STEP_GUARD,
        };
        t[SECONDARY_TIMER_IRQ_STEP_GUARD as usize] =
            Vector::isr(crate::platform::rp::step_guard::TIMER0_IRQ_1);
        t[SECONDARY_TIMER_IRQ_SCHEDULER as usize] =
            Vector::isr(crate::platform::rp::core1::TIMER0_IRQ_2);
        t[SECONDARY_TIMER_IRQ_MODULE_TIMER as usize] =
            Vector::isr(crate::platform::rp::step_guard::TIMER0_IRQ_3);
        // Each core's doorbell, which the other core rings.
        t[crate::platform::rp::core1::BELL_IRQ as usize] =
            Vector::isr(crate::platform::rp::core1::SIO_IRQ_BELL);
    }
    // The GPIO edges, on core 0: a watched pin's edge is latched by its
    // interrupt, never polled.
    t[crate::platform::rp::io::gpio::IO_IRQ_BANK0 as usize] =
        Vector::isr(crate::platform::rp::io::gpio::io_bank0_irq);
    // The DMA's two lines: the scan lists' completion interrupt, on core 0
    // and on a second core.
    {
        use crate::platform::rp::dma::IRQ_LINES;
        t[IRQ_LINES[0] as usize] = Vector::isr(crate::platform::rp::providers::DMA_IRQ_0);
        t[IRQ_LINES[1] as usize] = Vector::isr(crate::platform::rp::providers::DMA_IRQ_1);
    }

    t
}
