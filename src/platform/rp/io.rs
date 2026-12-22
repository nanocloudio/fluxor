//! RP runtime IO support.

pub mod gpio {
    //! Runtime GPIO registry with dynamic pin configuration.
    //!
    //! Trades compile-time pin types for runtime handles using AnyPin.
    //! Allows full GPIO configuration from config without hard-coded pin types.

    use crate::arch::atomic::{AtomicBool, AtomicI32, AtomicU16, AtomicU32, AtomicU8, Ordering};

    use crate::kernel::exec::scheduler::{ModuleId, NO_MODULE};

    use crate::kernel::sys::answer;
    use fluxor_contracts::policy::InputActive;

    /// Maximum GPIO pins on RP2350B (superset for array sizing).
    /// Always 48 — runtime detection gates which pins are usable.
    pub const MAX_GPIO: usize = 48;

    /// Runtime GPIO limit set at boot from config target.
    /// RP2350A (QFN-60): 30 pins (0-29), RP2350B (QFN-80): 48 pins (0-47).
    static RUNTIME_MAX_GPIO: AtomicU8 = AtomicU8::new(48);

    /// Set runtime GPIO limit (called once at boot from config target).
    pub fn set_runtime_max_gpio(max: u8) {
        RUNTIME_MAX_GPIO.store(max, Ordering::Release);
    }

    /// Get runtime GPIO limit.
    #[inline(always)]
    pub fn runtime_max_gpio() -> u8 {
        RUNTIME_MAX_GPIO.load(Ordering::Acquire)
    }

    use crate::platform::rp::gpio_regs;

    /// IO_BANK0 `FUNCSEL` for software control of a pin (SIO).
    const FUNCSEL_SIO: u32 = 5;
    /// `FUNCSEL` 31 releases the pin from every peripheral.
    const FUNCSEL_NONE: u32 = 31;

    /// Pin mode/direction
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[repr(u8)]
    pub enum PinMode {
        Unconfigured = 0,
        Input = 1,
        Output = 2,
        // Future: Pio, Spi, I2c, Uart, Pwm for alt functions
    }

    /// Pull configuration
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[repr(u8)]
    pub enum PinPull {
        None = 0,
        Up = 1,
        Down = 2,
    }

    impl PinPull {
        /// Apply this pull to a pad configuration.
        ///
        /// Both bits set is a pad pulled in two directions at once — the
        /// hardware permits it and the result is a weak divider rather than
        /// a defined level, so the two are set from one choice.
        fn apply(self, cfg: gpio_regs::PadConfig) -> gpio_regs::PadConfig {
            cfg.pull_up(matches!(self, PinPull::Up))
                .pull_down(matches!(self, PinPull::Down))
        }
    }

    /// A GPIO slot holding runtime pin state.
    ///
    /// Holds the pin's *configuration*, not a handle to it: ownership is
    /// `CLAIMED`, and nothing else needs to duplicate it.
    struct GpioSlot {
        /// Current mode.
        mode: PinMode,
        /// Current pull setting.
        pull: PinPull,
        /// The level an output drives.
        level: bool,
    }

    impl GpioSlot {
        const fn new() -> Self {
            Self {
                mode: PinMode::Unconfigured,
                pull: PinPull::None,
                level: false,
            }
        }
    }

    /// Claimed status for each pin (atomic for thread safety)
    static CLAIMED: [AtomicBool; MAX_GPIO] = [const { AtomicBool::new(false) }; MAX_GPIO];

    /// Owner module index for each pin (0xFF = kernel/unowned).
    /// Set by syscall entry points when a module claims a pin.
    /// Kernel-claimed pins (via init_from_config) keep the default 0xFF.
    const OWNER_KERNEL: ModuleId = NO_MODULE;
    static OWNER: [AtomicU16; MAX_GPIO] = [const { AtomicU16::new(OWNER_KERNEL) }; MAX_GPIO];

    /// Intended owner for each pin: `init_from_config` stores it and
    /// `grant_pending_pins` transfers the pin when that module is
    /// instantiated. `OWNER_KERNEL` = kernel-owned (no handoff), otherwise
    /// the module index to grant it to.
    static PENDING_OWNER: [AtomicU16; MAX_GPIO] =
        [const { AtomicU16::new(OWNER_KERNEL) }; MAX_GPIO];

    /// GPIO slots — one per pin.
    ///
    /// # Safety
    ///
    /// `static mut` is technically UB for shared access under Rust's memory model.
    /// This is sound here because access is serialised: syscalls run inside
    /// a pass and cannot preempt each other on one core, and where a second
    /// core runs a domain every GPIO provider call and the edge poll run
    /// with the other core kept out (`rp_providers::exclusive`).  Each slot
    /// is further guarded by `CLAIMED`, ensuring only one logical owner
    /// accesses a slot at a time.
    static mut SLOTS: [GpioSlot; MAX_GPIO] = [const { GpioSlot::new() }; MAX_GPIO];

    /// Validate handle and return the index plus a mutable reference to the slot.
    ///
    /// Returns `Err(FAILED)` for invalid handle, `Err(RETRY)` if not claimed.
    #[inline(always)]
    unsafe fn claimed_slot_mut(handle: i32) -> Result<(usize, &'static mut GpioSlot), i32> {
        if handle < 0 || handle as usize >= MAX_GPIO {
            return Err(answer::FAILED);
        }
        let idx = handle as usize;
        if !CLAIMED[idx].load(Ordering::Acquire) {
            return Err(answer::RETRY);
        }
        Ok((idx, &mut SLOTS[idx]))
    }

    /// Claim a GPIO pin by number.
    ///
    /// Returns handle (same as pin number) on success, or:
    /// - `FAILED` if pin number invalid
    /// - `RETRY` if already claimed
    pub fn gpio_claim(pin_num: u8) -> i32 {
        if pin_num >= runtime_max_gpio() {
            crate::error!(
                "[gpio] claim pin {} rejected: max={}",
                pin_num,
                runtime_max_gpio()
            );
            return answer::FAILED;
        }

        // Atomic claim
        if CLAIMED[pin_num as usize]
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            crate::warn!("[gpio] pin {pin_num} already claimed");
            return answer::RETRY;
        }

        pin_num as i32
    }

    /// Release a GPIO pin.
    ///
    /// Returns 0 on success, `FAILED` if invalid handle or not claimed.
    pub fn gpio_release(handle: i32) -> i32 {
        if handle < 0 || handle as usize >= MAX_GPIO {
            return answer::FAILED;
        }

        let idx = handle as usize;
        if !CLAIMED[idx].load(Ordering::Acquire) {
            return answer::FAILED;
        }

        // SAFETY: SLOTS is mutated only by claim/release helpers under the
        // CLAIMED atomic guard; `idx` is range-checked above.
        unsafe {
            SLOTS[idx].mode = PinMode::Unconfigured;
            SLOTS[idx].level = false;
        }

        CLAIMED[idx].store(false, Ordering::Release);
        OWNER[idx].store(OWNER_KERNEL, Ordering::Release);
        0
    }

    /// Check if a pin is claimed.
    pub fn gpio_is_claimed(pin_num: u8) -> bool {
        if pin_num as usize >= MAX_GPIO {
            return false;
        }
        CLAIMED[pin_num as usize].load(Ordering::Acquire)
    }

    /// The module that owns a pin (`OWNER_KERNEL` when no module does).
    pub fn gpio_owner(pin_num: u8) -> ModuleId {
        if pin_num as usize >= MAX_GPIO {
            return OWNER_KERNEL;
        }
        OWNER[pin_num as usize].load(Ordering::Acquire)
    }

    /// Set the owner module for a GPIO pin.
    /// Called from syscall entry points after a successful claim.
    pub fn gpio_set_owner(pin_num: u8, owner: ModuleId) {
        if (pin_num as usize) < MAX_GPIO {
            OWNER[pin_num as usize].store(owner, Ordering::Release);
        }
    }

    /// Check if the current module owns the given GPIO handle.
    ///
    /// Returns true if:
    ///   - the pin is kernel-owned (owner == NO_MODULE) — allows kernel internal use
    ///   - the pin is owned by the currently executing module
    ///
    /// Returns false otherwise (another module owns this pin).
    #[inline(always)]
    pub fn gpio_check_owner(handle: i32) -> bool {
        if handle < 0 || handle as usize >= MAX_GPIO {
            return false;
        }
        let owner = OWNER[handle as usize].load(Ordering::Acquire);
        owner == OWNER_KERNEL || owner == crate::kernel::exec::scheduler::current_module_id()
    }

    /// Release all GPIO pins owned by a specific module.
    /// Called on module termination to prevent resource leaks.
    pub fn release_owned_by(module_idx: ModuleId) {
        for i in 0..MAX_GPIO {
            if OWNER[i].load(Ordering::Acquire) == module_idx && CLAIMED[i].load(Ordering::Acquire)
            {
                set_edge_enables(edge_regs::PROC0_INTE0, i, 0);
                IRQ_EDGE_CONFIG[i].store(0, Ordering::Release);
                IRQ_PENDING[i].store(0, Ordering::Release);
                EDGE_ACTIVE_MASK[edge_word(i)].fetch_and(!edge_bit(i), Ordering::Release);
                GPIO_DOORBELL[i].store(NO_WATCH, Ordering::Release);
                // SAFETY: SLOTS[i] mutated only while CLAIMED guard is true;
                // `i` is bounded by the MAX_GPIO loop.
                unsafe {
                    SLOTS[i].mode = PinMode::Unconfigured;
                    SLOTS[i].mode = PinMode::Unconfigured;
                }
                CLAIMED[i].store(false, Ordering::Release);
                OWNER[i].store(OWNER_KERNEL, Ordering::Release);
            }
        }
    }

    /// Grant all pending GPIO pins to a module. Called during module instantiation.
    ///
    /// For each pin where PENDING_OWNER matches module_idx:
    /// - Transfers ownership from kernel (0xFF) to the module
    /// - Clears the pending owner flag
    ///
    /// After this, the module owns the pin and can use it without calling GPIO::CLAIM.
    /// The pin was already configured (direction, pull, initial level) by init_from_config().
    pub fn grant_pending_pins(module_idx: ModuleId) {
        for pin in 0..MAX_GPIO {
            let pending = PENDING_OWNER[pin].load(Ordering::Acquire);
            if pending == module_idx && CLAIMED[pin].load(Ordering::Acquire) {
                // Transfer ownership from kernel to module
                OWNER[pin].store(module_idx, Ordering::Release);
                // Clear pending (0xFF = no pending handoff)
                PENDING_OWNER[pin].store(OWNER_KERNEL, Ordering::Release);
            }
        }
    }

    /// Set pin mode (input/output).
    ///
    /// For `Input` and `Unconfigured` modes, `initial_level` is ignored.
    ///
    /// Returns 0 on success, or:
    /// - `FAILED` if invalid handle
    /// - `RETRY` if not claimed
    pub fn gpio_set_mode(handle: i32, mode: PinMode, initial_level: bool) -> i32 {
        // SAFETY: `claimed_slot_mut` validates the handle and CLAIMED guard
        // before returning the &mut; serial caller path (kernel scheduler thread).
        let (idx, slot) = match unsafe { claimed_slot_mut(handle) } {
            Ok(v) => v,
            Err(e) => {
                crate::warn!("[gpio] set_mode invalid handle={handle}");
                return e;
            }
        };

        let pin = idx as u8;
        // SAFETY: the pin is claimed (CLAIMED guard) and this is the only
        // path that configures it.
        unsafe {
            match mode {
                PinMode::Output => {
                    // Level before output-enable, so the pin never briefly
                    // drives the wrong value at whatever is attached.
                    gpio_regs::set_function(pin, FUNCSEL_SIO);
                    gpio_regs::set_pad_output(pin, gpio_regs::Drive::Ma4);
                    gpio_regs::set_level(pin, initial_level);
                    gpio_regs::set_output_enable(pin, true);
                }
                PinMode::Input => {
                    gpio_regs::set_function(pin, FUNCSEL_SIO);
                    let cfg = slot
                        .pull
                        .apply(gpio_regs::PadConfig::default().input_enable(true));
                    gpio_regs::write_pad(pin, cfg);
                    gpio_regs::set_output_enable(pin, false);
                }
                PinMode::Unconfigured => {
                    // Stop driving before anything else: a pin left as an
                    // output while its function changes can contend with
                    // whatever the new function drives.
                    gpio_regs::set_output_enable(pin, false);
                    gpio_regs::set_function(pin, FUNCSEL_NONE);
                }
            }
        }

        slot.mode = mode;
        slot.level = mode == PinMode::Output && initial_level;
        0
    }

    /// Set pull configuration.
    ///
    /// Stores the pull setting. If the pin is already an input, the pad is
    /// rewritten immediately; otherwise the setting takes effect on the next
    /// `gpio_set_mode(..., Input, ...)` call.
    ///
    /// Returns 0 on success, `FAILED` if invalid handle, `RETRY` if not claimed.
    pub fn gpio_set_pull(handle: i32, pull: PinPull) -> i32 {
        // SAFETY: handle validated by claimed_slot_mut.
        let (idx, slot) = match unsafe { claimed_slot_mut(handle) } {
            Ok(v) => v,
            Err(e) => return e,
        };

        slot.pull = pull;

        // Already an input: rewrite the pad now. Otherwise the stored
        // setting is applied the next time the pin becomes one.
        if slot.mode == PinMode::Input {
            let cfg = pull.apply(gpio_regs::PadConfig::default().input_enable(true));
            // SAFETY: the pin is claimed and currently an input.
            unsafe { gpio_regs::write_pad(idx as u8, cfg) };
        }

        0
    }

    /// Set output level.
    ///
    /// Returns 0 on success, `FAILED` if invalid, `RETRY` if not claimed,
    /// `WRONG_MODE` if not in output mode.
    #[inline(always)]
    pub fn gpio_set_level(handle: i32, high: bool) -> i32 {
        // SAFETY: handle validated by claimed_slot_mut.
        let (idx, slot) = match unsafe { claimed_slot_mut(handle) } {
            Ok(v) => v,
            Err(e) => return e,
        };

        if slot.mode == PinMode::Output {
            // SAFETY: the pin is claimed and configured as an output.
            unsafe { gpio_regs::set_level(idx as u8, high) };
            slot.level = high;
            0
        } else {
            answer::WRONG_MODE // Not in output mode
        }
    }

    /// Get input level.
    ///
    /// Returns 1 if high, 0 if low, or:
    /// - `FAILED` if invalid handle
    /// - `RETRY` if not claimed
    /// - `WRONG_MODE` if not in input mode
    #[inline(always)]
    pub fn gpio_get_level(handle: i32) -> i32 {
        // SAFETY: handle validated by claimed_slot_mut.
        let (idx, slot) = match unsafe { claimed_slot_mut(handle) } {
            Ok(v) => v,
            Err(e) => return e,
        };

        if slot.mode == PinMode::Input {
            // SAFETY: the pin is claimed and configured as an input.
            if unsafe { gpio_regs::read_level(idx as u8) } {
                1
            } else {
                0
            }
        } else {
            answer::WRONG_MODE // Not in input mode
        }
    }

    /// Get current mode of a claimed pin.
    pub fn gpio_get_mode(handle: i32) -> PinMode {
        // SAFETY: handle validated by claimed_slot_mut.
        match unsafe { claimed_slot_mut(handle) } {
            Ok((_idx, slot)) => slot.mode,
            Err(_) => PinMode::Unconfigured,
        }
    }

    // ============================================================================
    // Syscall wrappers (extern "C" for PIC modules)
    // ============================================================================

    /// Syscall: claim GPIO pin
    ///
    /// # Safety
    /// `extern "C"` syscall ABI shim. Takes no pointers; marked
    /// `unsafe` only to match the syscall-table signature.
    pub unsafe extern "C" fn syscall_gpio_claim(pin_num: u8) -> i32 {
        gpio_claim(pin_num)
    }

    /// Syscall: release GPIO pin
    ///
    /// # Safety
    /// `extern "C"` syscall ABI shim. Takes no pointers; marked
    /// `unsafe` only to match the syscall-table signature. The
    /// underlying `gpio_release` checks ownership before unmapping.
    pub unsafe extern "C" fn syscall_gpio_release(handle: i32) -> i32 {
        gpio_release(handle)
    }

    /// Syscall: set pin mode
    /// mode: 1=input, 2=output
    /// initial_level: for outputs, 0=low, 1=high
    ///
    /// # Safety
    /// `extern "C"` syscall ABI shim. Takes no pointers; marked
    /// `unsafe` only to match the syscall-table signature.
    pub unsafe extern "C" fn syscall_gpio_set_mode(
        handle: i32,
        mode: u8,
        initial_level: u8,
    ) -> i32 {
        let pin_mode = match mode {
            1 => PinMode::Input,
            2 => PinMode::Output,
            _ => return answer::FAILED,
        };
        gpio_set_mode(handle, pin_mode, initial_level != 0)
    }

    /// Syscall: set pull configuration
    /// pull: 0=none, 1=up, 2=down
    ///
    /// # Safety
    /// `extern "C"` syscall ABI shim. Takes no pointers; marked
    /// `unsafe` only to match the syscall-table signature.
    pub unsafe extern "C" fn syscall_gpio_set_pull(handle: i32, pull: u8) -> i32 {
        let pin_pull = match pull {
            0 => PinPull::None,
            1 => PinPull::Up,
            2 => PinPull::Down,
            _ => return answer::FAILED,
        };
        gpio_set_pull(handle, pin_pull)
    }

    /// Syscall: set output level
    ///
    /// # Safety
    /// `extern "C"` syscall ABI shim. Takes no pointers; marked
    /// `unsafe` only to match the syscall-table signature.
    pub unsafe extern "C" fn syscall_gpio_set_level(handle: i32, high: u8) -> i32 {
        gpio_set_level(handle, high != 0)
    }

    /// Syscall: get input level
    ///
    /// # Safety
    /// `extern "C"` syscall ABI shim. Takes no pointers; marked
    /// `unsafe` only to match the syscall-table signature.
    pub unsafe extern "C" fn syscall_gpio_get_level(handle: i32) -> i32 {
        gpio_get_level(handle)
    }

    // ============================================================================
    // GPIO edge detection by interrupt
    // ============================================================================
    //
    // IO_BANK0 latches each pin's edges in its raw interrupt registers. A pin
    // with edge interest has those edges enabled to core 0's IO_IRQ_BANK0,
    // whose handler ([`io_bank0_irq`]) moves them into the pin's pending flags,
    // acknowledges them, rings the pin's doorbell and wakes the scheduler.
    // Nothing polls: a quiet board sleeps until an edge comes. In dormant the
    // same pins are enabled as dormant wakes ([`arm_dormant_wakes`]), and the
    // edge that woke the chip is moved into the pending flags on the way out
    // ([`take_dormant_wakes`]), before its status is cleared.
    //
    // A wake pin needs a pull the pad's own input latch cannot leave stuck
    // (RP2350-E9: with the internal pull-down the pad can latch high): a
    // board states an external pull for each pin it wakes from.
    //
    // A board wake input an asleep operating state arms ([`arm_input`]) is
    // the kernel's own watch: the kernel claims its pin, so no module can,
    // and its doorbell word holds [`WATCH_INPUT`] less the input's index.
    // Its assertion (an edge, or a level) goes to `power::policy`, once:
    // the handler disables it until the policy arms it again. It is a
    // dormant wake and a power-up wake like any watched pin.

    /// Edge interest: 0=disabled, 1=rising, 2=falling, 3=both
    static IRQ_EDGE_CONFIG: [AtomicU8; MAX_GPIO] = [const { AtomicU8::new(0) }; MAX_GPIO];
    /// Pending edge flags: bit 0 = rising detected, bit 1 = falling detected.
    /// Set from the interrupt handler, taken by `gpio_poll_irq`.
    static IRQ_PENDING: [AtomicU8; MAX_GPIO] = [const { AtomicU8::new(0) }; MAX_GPIO];

    /// Bitmask of pins with active edge detection. Bit N set = pin N has
    /// non-zero IRQ_EDGE_CONFIG. Two words cover GPIO 0-31 and 32-47.
    static EDGE_ACTIVE_MASK: [AtomicU32; 2] = [AtomicU32::new(0), AtomicU32::new(0)];

    /// Which word of EDGE_ACTIVE_MASK a pin belongs to.
    #[inline(always)]
    fn edge_word(pin: usize) -> usize {
        pin >> 5
    }

    /// Bit position within a word of EDGE_ACTIVE_MASK.
    #[inline(always)]
    fn edge_bit(pin: usize) -> u32 {
        1u32 << (pin & 31)
    }

    /// IO_BANK0's interrupt registers: eight pins a word, four bits a pin
    /// (`LEVEL_LOW`, `LEVEL_HIGH`, `EDGE_LOW`, `EDGE_HIGH`, low to high).
    /// Raw status is write-one-to-clear for the edge bits.
    pub mod edge_regs {
        /// RP2040: four words of raw status from 0x0f0, then core 0's
        /// enable, force and status, core 1's, and the dormant wake's.
        #[cfg(feature = "chip-rp2040")]
        mod at {
            pub const INTR0: usize = 0x0f0;
            pub const PROC0_INTE0: usize = 0x100;
            pub const PROC0_INTS0: usize = 0x120;
            pub const DORMANT_WAKE_INTE0: usize = 0x160;
            pub const DORMANT_WAKE_INTS0: usize = 0x180;
            pub const WORDS: usize = 4;
        }
        /// RP2350: six words of raw status from 0x230, then core 0's enable,
        /// force and status, core 1's, and the dormant wake's.
        #[cfg(not(feature = "chip-rp2040"))]
        mod at {
            pub const INTR0: usize = 0x230;
            pub const PROC0_INTE0: usize = 0x248;
            pub const PROC0_INTS0: usize = 0x278;
            pub const DORMANT_WAKE_INTE0: usize = 0x2d8;
            pub const DORMANT_WAKE_INTS0: usize = 0x308;
            pub const WORDS: usize = 6;
        }
        pub use at::*;

        /// `LEVEL_LOW`: the line is low, within a pin's nibble.
        pub const LEVEL_LOW: u32 = 1 << 0;
        /// `LEVEL_HIGH`: the line is high, within a pin's nibble.
        pub const LEVEL_HIGH: u32 = 1 << 1;
        /// `EDGE_LOW`: a falling edge, within a pin's nibble.
        pub const EDGE_LOW: u32 = 1 << 2;
        /// `EDGE_HIGH`: a rising edge, within a pin's nibble.
        pub const EDGE_HIGH: u32 = 1 << 3;

        /// The word of register group `first` holding `pin`.
        pub const fn word(first: usize, pin: usize) -> usize {
            first + (pin / 8) * 4
        }

        /// The shift of `pin`'s nibble in its word.
        pub const fn shift(pin: usize) -> u32 {
            ((pin % 8) * 4) as u32
        }

        /// The nibble bits for edge interest `edge` (bit 0 rising, bit 1
        /// falling).
        pub const fn edge_bits(edge: u8) -> u32 {
            (if edge & 1 != 0 { EDGE_HIGH } else { 0 }) | (if edge & 2 != 0 { EDGE_LOW } else { 0 })
        }

        /// The edge flags (bit 0 rising, bit 1 falling) a nibble reports.
        pub const fn edges_of(nibble: u32) -> u8 {
            (if nibble & EDGE_HIGH != 0 { 1 } else { 0 })
                | (if nibble & EDGE_LOW != 0 { 2 } else { 0 })
        }
    }

    /// Enable `pin`'s edges `edge` in the register group `first` (core 0's,
    /// or the dormant wake's), clearing what it had; 0 disables.
    fn set_edge_enables(first: usize, pin: usize, edge: u8) {
        set_enables(first, pin, edge_regs::edge_bits(edge));
    }

    /// Enable `pin`'s interrupt nibble bits `nibble` (levels and edges) in
    /// the register group `first`, clearing what it had; 0 disables.
    fn set_enables(first: usize, pin: usize, nibble: u32) {
        use crate::platform::chip::IO_BANK0_BASE;
        use crate::platform::rp::regs::{clear_bits, set_bits};
        let at = IO_BANK0_BASE as usize + edge_regs::word(first, pin);
        let sh = edge_regs::shift(pin);
        // SAFETY: IO_BANK0's own interrupt registers, through the atomic
        // aliases: the other pins' bits keep their state.
        unsafe {
            clear_bits(at, 0xf << sh);
            let bits = (nibble & 0xf) << sh;
            if bits != 0 {
                set_bits(at, bits);
            }
        }
    }

    /// Drop `pin`'s latched edges.
    fn ack_edges(pin: usize, edges: u32) {
        use crate::platform::chip::IO_BANK0_BASE;
        let at = IO_BANK0_BASE as usize + edge_regs::word(edge_regs::INTR0, pin);
        // SAFETY: raw status, write-one-to-clear: only these bits clear.
        unsafe { crate::platform::rp::regs::write32(at, edges << edge_regs::shift(pin)) };
    }

    /// Latch `edges` (bit 0 rising, bit 1 falling) into `pin`'s pending
    /// flags, as far as its interest goes, and ring its doorbell.
    /// Interrupt-safe.
    fn latch_edges(pin: usize, edges: u8) {
        let edges = edges & IRQ_EDGE_CONFIG[pin].load(Ordering::Relaxed);
        if edges == 0 {
            return;
        }
        IRQ_PENDING[pin].fetch_or(edges, Ordering::AcqRel);
        let doorbell = GPIO_DOORBELL[pin].load(Ordering::Acquire);
        if doorbell >= 0 {
            crate::kernel::ipc::event::doorbell_ring(doorbell);
        }
        crate::kernel::power::wake();
    }

    /// What `pin`'s interrupt nibble `nibble` reports: a board input's
    /// assertion to the policy, a watched pin's edges into its pending
    /// flags. Interrupt-safe.
    fn deliver(pin: usize, nibble: u32) {
        if let Some(index) = input_of(pin) {
            if nibble & u32::from(INPUT_NIBBLE[pin].load(Ordering::Acquire)) != 0 {
                // One assertion: a level would fire again at once.
                set_enables(edge_regs::PROC0_INTE0, pin, 0);
                crate::kernel::power::policy::input_fired(index);
            }
            return;
        }
        let edges = nibble & (edge_regs::EDGE_HIGH | edge_regs::EDGE_LOW);
        latch_edges(pin, edge_regs::edges_of(edges));
    }

    /// Each word of the group at `first`'s status: every pin it reports, as
    /// `(pin, nibble)`.
    fn each_reported(first: usize, mut f: impl FnMut(usize, u32)) {
        use crate::platform::chip::IO_BANK0_BASE;
        for w in 0..edge_regs::WORDS {
            // SAFETY: IO_BANK0's status registers are read-only views.
            let mut v = unsafe {
                crate::platform::rp::regs::read32(IO_BANK0_BASE as usize + first + w * 4)
            };
            while v != 0 {
                let nib = (v.trailing_zeros() / 4) as usize;
                let bits = (v >> (nib * 4)) & 0xf;
                v &= !(0xf << (nib * 4));
                let pin = w * 8 + nib;
                if pin < MAX_GPIO {
                    f(pin, bits);
                }
            }
        }
    }

    /// IO_IRQ_BANK0 on core 0: every enabled edge latched since the last,
    /// into its pin's pending flags.
    ///
    /// # Safety
    /// ISR vector entry — invoked by the NVIC, never directly.
    pub unsafe extern "C" fn io_bank0_irq() {
        each_reported(edge_regs::PROC0_INTS0, |pin, bits| {
            ack_edges(pin, bits & (edge_regs::EDGE_HIGH | edge_regs::EDGE_LOW));
            deliver(pin, bits);
        });
    }

    /// Enable every pin with edge interest as a dormant wake, on its edges,
    /// and every armed board input on its level or edges.
    pub fn arm_dormant_wakes() -> bool {
        let mut any = false;
        each_input(|pin, nibble| {
            any = true;
            set_enables(edge_regs::DORMANT_WAKE_INTE0, pin, nibble);
        });
        for (word, m) in EDGE_ACTIVE_MASK.iter().enumerate() {
            let mut mask = m.load(Ordering::Acquire);
            any |= mask != 0;
            while mask != 0 {
                let pin = word * 32 + mask.trailing_zeros() as usize;
                mask &= mask - 1;
                set_edge_enables(
                    edge_regs::DORMANT_WAKE_INTE0,
                    pin,
                    IRQ_EDGE_CONFIG[pin].load(Ordering::Relaxed),
                );
            }
        }
        any
    }

    /// After dormant: the edges that woke the chip into their pins' pending
    /// flags, before their status is cleared, then every dormant wake off.
    pub fn take_dormant_wakes() {
        each_reported(edge_regs::DORMANT_WAKE_INTS0, |pin, bits| {
            deliver(pin, bits);
            ack_edges(pin, bits & (edge_regs::EDGE_HIGH | edge_regs::EDGE_LOW));
        });
        for pin in 0..MAX_GPIO {
            set_edge_enables(edge_regs::DORMANT_WAKE_INTE0, pin, 0);
        }
    }

    /// Each pin whose edges wake a module, and each armed board input's, with
    /// its edge interest (bit 0 rising, bit 1 falling; a level as the edge
    /// into it), through `f`: the wakes a state that powers the switched core
    /// off arms on the power manager.
    #[cfg(not(feature = "chip-rp2040"))]
    pub fn each_watched(mut f: impl FnMut(u8, u8)) {
        each_input(|pin, nibble| {
            let edges = edge_regs::edges_of(
                nibble
                    | if nibble & edge_regs::LEVEL_HIGH != 0 {
                        edge_regs::EDGE_HIGH
                    } else {
                        0
                    }
                    | if nibble & edge_regs::LEVEL_LOW != 0 {
                        edge_regs::EDGE_LOW
                    } else {
                        0
                    },
            );
            f(pin as u8, edges);
        });
        for (word, m) in EDGE_ACTIVE_MASK.iter().enumerate() {
            let mut mask = m.load(Ordering::Acquire);
            while mask != 0 {
                let pin = word * 32 + mask.trailing_zeros() as usize;
                mask &= mask - 1;
                f(pin as u8, IRQ_EDGE_CONFIG[pin].load(Ordering::Relaxed));
            }
        }
    }

    /// The level `pin` reads now.
    #[cfg(not(feature = "chip-rp2040"))]
    pub fn level(pin: u8) -> bool {
        // SAFETY: SIO's input register; a read.
        unsafe { gpio_regs::read_level(pin) }
    }

    /// `pin` moved to `high` while the edge watch could not see it (a state
    /// that powered the switched core off, or its entry): the edge into its
    /// pending flags, as far as its interest goes, and its doorbell rung; a
    /// board input's assertion to the policy.
    #[cfg(not(feature = "chip-rp2040"))]
    pub fn moved(pin: u8, high: bool) {
        if (pin as usize) < MAX_GPIO {
            deliver(
                pin as usize,
                if high {
                    edge_regs::EDGE_HIGH | edge_regs::LEVEL_HIGH
                } else {
                    edge_regs::EDGE_LOW | edge_regs::LEVEL_LOW
                },
            );
        }
    }

    /// The kernel's GPIO provider after the switched core powered up again
    /// (`providers::KERNEL_PROVIDERS`): every claimed pin configured as its
    /// slot says (function, pad, output level and enable), every watched
    /// pin's edge enables as they were, then each such pad's isolation
    /// released. A pin claimed but unconfigured is its owner's to set up
    /// again, and stays isolated until it does.
    #[cfg(not(feature = "chip-rp2040"))]
    pub fn warm_restore() {
        for idx in 0..MAX_GPIO {
            if !CLAIMED[idx].load(Ordering::Acquire) {
                continue;
            }
            // SAFETY: the warm path, before any module steps: the slots'
            // only user.
            let slot = unsafe { &*core::ptr::addr_of!(SLOTS[idx]) };
            let pin = idx as u8;
            // SAFETY: a claimed pin, configured as its slot records.
            unsafe {
                match slot.mode {
                    PinMode::Output => {
                        gpio_regs::set_function(pin, FUNCSEL_SIO);
                        gpio_regs::set_pad_output(pin, gpio_regs::Drive::Ma4);
                        gpio_regs::set_level(pin, slot.level);
                        gpio_regs::set_output_enable(pin, true);
                    }
                    PinMode::Input => {
                        gpio_regs::set_function(pin, FUNCSEL_SIO);
                        let cfg = slot
                            .pull
                            .apply(gpio_regs::PadConfig::default().input_enable(true));
                        gpio_regs::write_pad(pin, cfg);
                        gpio_regs::set_output_enable(pin, false);
                    }
                    PinMode::Unconfigured => continue,
                }
            }
            let edge = IRQ_EDGE_CONFIG[idx].load(Ordering::Relaxed);
            if edge != 0 {
                set_edge_enables(edge_regs::PROC0_INTE0, idx, edge);
            }
            let input = INPUT_NIBBLE[idx].load(Ordering::Relaxed);
            if input != 0 {
                set_enables(edge_regs::PROC0_INTE0, idx, u32::from(input));
            }
            // SAFETY: as above; the pad is configured.
            unsafe { gpio_regs::release_isolation(pin) };
        }
    }

    /// The doorbell of each pin's edge watch (`gpio::WATCH_EDGE`): rung by
    /// the edge interrupt. [`NO_WATCH`] when the pin is not watched,
    /// [`WATCH_UNBOUND`] between the watch and the doorbell the kernel hands
    /// it.
    static GPIO_DOORBELL: [AtomicI32; MAX_GPIO] = [const { AtomicI32::new(NO_WATCH) }; MAX_GPIO];
    /// [`GPIO_DOORBELL`]: no watch.
    const NO_WATCH: i32 = -1;
    /// [`GPIO_DOORBELL`]: watched, its doorbell not yet bound.
    const WATCH_UNBOUND: i32 = -2;
    /// [`GPIO_DOORBELL`]: board input `index`'s pin, as `WATCH_INPUT - index`.
    const WATCH_INPUT: i32 = -0x100;

    /// Each board input pin's interrupt nibble (`edge_regs::LEVEL_LOW` ..
    /// `EDGE_HIGH`): how its input asserts; 0 for a pin that is none.
    static INPUT_NIBBLE: [AtomicU8; MAX_GPIO] = [const { AtomicU8::new(0) }; MAX_GPIO];
    /// The board input pins, a bit each, words as [`EDGE_ACTIVE_MASK`].
    static INPUT_MASK: [AtomicU32; 2] = [AtomicU32::new(0), AtomicU32::new(0)];

    /// The board input `pin` is armed for, if it is one.
    #[inline(always)]
    fn input_of(pin: usize) -> Option<u8> {
        let d = GPIO_DOORBELL[pin].load(Ordering::Acquire);
        u8::try_from(WATCH_INPUT.checked_sub(d)?).ok()
    }

    /// Each armed board input's pin and interrupt nibble, through `f`.
    fn each_input(mut f: impl FnMut(usize, u32)) {
        for (word, m) in INPUT_MASK.iter().enumerate() {
            let mut mask = m.load(Ordering::Acquire);
            while mask != 0 {
                let pin = word * 32 + mask.trailing_zeros() as usize;
                mask &= mask - 1;
                f(pin, u32::from(INPUT_NIBBLE[pin].load(Ordering::Relaxed)));
            }
        }
    }

    /// The interrupt nibble of an input asserting as `active`.
    const fn nibble_of(active: InputActive) -> u32 {
        match active {
            InputActive::Low => edge_regs::LEVEL_LOW,
            InputActive::High => edge_regs::LEVEL_HIGH,
            InputActive::Falling => edge_regs::EDGE_LOW,
            InputActive::Rising => edge_regs::EDGE_HIGH,
            InputActive::Both => edge_regs::EDGE_LOW | edge_regs::EDGE_HIGH,
        }
    }

    /// The pad pull of an input asserting as `active`: pulled away from its
    /// assertion. A rising or high input on RP2350 takes the board's
    /// external pull (RP2350-E9), as does one asserting on both edges.
    const fn pull_of(active: InputActive) -> PinPull {
        match active {
            InputActive::Low | InputActive::Falling => PinPull::Up,
            #[cfg(feature = "chip-rp2040")]
            InputActive::High | InputActive::Rising => PinPull::Down,
            #[cfg(not(feature = "chip-rp2040"))]
            InputActive::High | InputActive::Rising => PinPull::None,
            InputActive::Both => PinPull::None,
        }
    }

    /// `hal::Power::arm_input`: arm (`on`) board input `index` on pin
    /// `line` as a kernel watch (the pin claimed by the kernel, an input with
    /// its pull, its level or edges enabled to core 0), or disarm it and
    /// release the pin. False when the pin is past the chip's, or already
    /// claimed (a module's, or the boot configuration's). Arming an input
    /// armed already enables it again after its assertion.
    pub fn arm_input(index: u8, line: u32, active: InputActive, on: bool) -> bool {
        crate::platform::rp::providers::exclusive(|| arm_input_now(index, line, active, on))
    }

    fn arm_input_now(index: u8, line: u32, active: InputActive, on: bool) -> bool {
        let Ok(pin) = u8::try_from(line) else {
            return false;
        };
        if pin >= runtime_max_gpio() {
            return false;
        }
        let idx = pin as usize;
        let mine = WATCH_INPUT - i32::from(index);
        let both = edge_regs::EDGE_HIGH | edge_regs::EDGE_LOW;
        if !on {
            if GPIO_DOORBELL[idx]
                .compare_exchange(mine, NO_WATCH, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                return false;
            }
            set_enables(edge_regs::PROC0_INTE0, idx, 0);
            INPUT_MASK[edge_word(idx)].fetch_and(!edge_bit(idx), Ordering::AcqRel);
            INPUT_NIBBLE[idx].store(0, Ordering::Release);
            ack_edges(idx, both);
            let _ = gpio_set_mode(i32::from(pin), PinMode::Unconfigured, false);
            let _ = gpio_release(i32::from(pin));
            return true;
        }
        let nibble = nibble_of(active);
        if GPIO_DOORBELL[idx].load(Ordering::Acquire) == mine {
            ack_edges(idx, both);
            set_enables(edge_regs::PROC0_INTE0, idx, nibble);
            return true;
        }
        if CLAIMED[idx]
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return false;
        }
        let _ = gpio_set_pull(i32::from(pin), pull_of(active));
        let _ = gpio_set_mode(i32::from(pin), PinMode::Input, false);
        set_enables(edge_regs::PROC0_INTE0, idx, 0);
        ack_edges(idx, both);
        INPUT_NIBBLE[idx].store(nibble as u8, Ordering::Release);
        GPIO_DOORBELL[idx].store(mine, Ordering::Release);
        INPUT_MASK[edge_word(idx)].fetch_or(edge_bit(idx), Ordering::AcqRel);
        set_enables(edge_regs::PROC0_INTE0, idx, nibble);
        crate::arch::cortex_m::nvic_unmask(IO_IRQ_BANK0);
        true
    }

    // Edge interest constants — re-exported from abi::gpio_edge.
    pub use crate::abi::contracts::hal::gpio::edge::BOTH as EDGE_BOTH;
    pub use crate::abi::contracts::hal::gpio::edge::FALLING as EDGE_FALLING;
    pub use crate::abi::contracts::hal::gpio::edge::NONE as EDGE_NONE;
    pub use crate::abi::contracts::hal::gpio::edge::RISING as EDGE_RISING;

    /// Set edge detection interest for a claimed pin.
    /// edge: 0=disable, 1=rising, 2=falling, 3=both. A pin with interest is
    /// an armed wake source of the module that set it (`power::holds`).
    pub fn gpio_set_irq(handle: i32, edge: u8) -> i32 {
        if handle < 0 || handle as usize >= MAX_GPIO {
            return answer::FAILED;
        }
        let idx = handle as usize;
        if !CLAIMED[idx].load(Ordering::Acquire) {
            return answer::RETRY;
        }
        if edge > 3 {
            return answer::INVALID;
        }
        // Edges latched before the interest are not the module's.
        set_edge_enables(edge_regs::PROC0_INTE0, idx, 0);
        ack_edges(idx, edge_regs::EDGE_HIGH | edge_regs::EDGE_LOW);
        IRQ_PENDING[idx].store(0, Ordering::Release);
        IRQ_EDGE_CONFIG[idx].store(edge, Ordering::Release);
        if edge != 0 {
            EDGE_ACTIVE_MASK[edge_word(idx)].fetch_or(edge_bit(idx), Ordering::Release);
            set_edge_enables(edge_regs::PROC0_INTE0, idx, edge);
            crate::arch::cortex_m::nvic_unmask(IO_IRQ_BANK0);
        } else {
            EDGE_ACTIVE_MASK[edge_word(idx)].fetch_and(!edge_bit(idx), Ordering::Release);
        }
        crate::kernel::power::holds::source(
            crate::kernel::power::holds::PIN_SOURCES | idx as u32,
            OWNER[idx].load(Ordering::Acquire),
            "gpio",
            edge != 0,
        );
        0
    }

    /// The NVIC line of IO_BANK0's interrupt to core 0.
    #[cfg(feature = "chip-rp2040")]
    pub const IO_IRQ_BANK0: u16 = 13;
    /// The NVIC line of IO_BANK0's interrupt to core 0.
    #[cfg(not(feature = "chip-rp2040"))]
    pub const IO_IRQ_BANK0: u16 = 21;

    /// Poll and clear pending edge flags.
    /// Returns edge flags: bit 0 = rising, bit 1 = falling. 0 = no edge.
    pub fn gpio_poll_irq(handle: i32) -> i32 {
        if handle < 0 || handle as usize >= MAX_GPIO {
            return answer::FAILED;
        }
        let idx = handle as usize;
        if !CLAIMED[idx].load(Ordering::Acquire) {
            return answer::RETRY;
        }
        i32::from(IRQ_PENDING[idx].swap(0, Ordering::AcqRel))
    }

    // ============================================================================
    // Edge-to-event binding (GPIO provider owns the full lifecycle)
    // ============================================================================

    /// Start watching a claimed pin's edges (`gpio::WATCH_EDGE`).
    /// edge: 1=rising 2=falling 3=both. The watch rings nothing until its
    /// doorbell is bound ([`gpio_bind_doorbell`]). Caller (provider dispatch)
    /// must have already verified pin ownership.
    pub fn gpio_watch_edge(pin: u8, edge: u8) -> i32 {
        let idx = pin as usize;
        if idx >= MAX_GPIO {
            return answer::INVALID;
        }
        if edge == 0 || edge > 3 {
            return answer::INVALID;
        }
        if !CLAIMED[idx].load(Ordering::Acquire) {
            return answer::NO_DEVICE;
        }
        if GPIO_DOORBELL[idx].load(Ordering::Acquire) != NO_WATCH {
            return answer::BUSY;
        }
        let rc = gpio_set_irq(pin as i32, edge);
        if rc < 0 {
            return rc;
        }
        GPIO_DOORBELL[idx].store(WATCH_UNBOUND, Ordering::Release);
        0
    }

    /// Hand a pin's watch the doorbell its edges ring: `BAD_HANDLE` when the pin
    /// is not watched or already has one.
    pub fn gpio_bind_doorbell(pin: u8, doorbell: i32) -> i32 {
        let Some(slot) = GPIO_DOORBELL.get(pin as usize) else {
            return answer::BAD_HANDLE;
        };
        match slot.compare_exchange(WATCH_UNBOUND, doorbell, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => 0,
            Err(_) => answer::BAD_HANDLE,
        }
    }

    /// Stop watching a pin's edges and drop its doorbell; a board input's
    /// watch is the kernel's, and refused.
    pub fn gpio_unwatch(pin: u8) -> i32 {
        let Some(slot) = GPIO_DOORBELL.get(pin as usize) else {
            return answer::BAD_HANDLE;
        };
        if input_of(pin as usize).is_some() {
            return answer::BAD_HANDLE;
        }
        if slot.swap(NO_WATCH, Ordering::AcqRel) == NO_WATCH {
            return answer::BAD_HANDLE;
        }
        gpio_set_irq(pin as i32, 0)
    }

    /// Check whether a GPIO pin is currently claimed.
    pub fn is_claimed(pin: u8) -> bool {
        if (pin as usize) < MAX_GPIO {
            CLAIMED[pin as usize].load(Ordering::Acquire)
        } else {
            false
        }
    }

    // ============================================================================
    // Config-driven initialization
    // ============================================================================

    use crate::kernel::boot::config::{GpioConfig, GpioDirection, GpioLevel, GpioPull};

    /// Initialize a GPIO pin from config.
    ///
    /// Claims the pin, sets up mode/pull/level, and records intended owner.
    /// The pin is initially kernel-owned (owner=0xFF). If config specifies
    /// owner_module_id != NO_MODULE, that value is stored in PENDING_OWNER and
    /// grant_pending_pins() will transfer ownership when the module instantiates.
    ///
    /// Returns handle on success, <0 on error.
    pub fn init_from_config(cfg: &GpioConfig) -> i32 {
        let handle = gpio_claim(cfg.pin);
        if handle < 0 {
            crate::warn!("[gpio] pin {} claim failed rc={}", cfg.pin, handle);
            return handle;
        }

        // Set pull first (used when creating input)
        let pull = match cfg.pull {
            GpioPull::None => PinPull::None,
            GpioPull::Up => PinPull::Up,
            GpioPull::Down => PinPull::Down,
        };
        gpio_set_pull(handle, pull);

        // Set mode
        let initial_high = cfg.initial == GpioLevel::High;
        let mode = match cfg.direction {
            GpioDirection::Input => PinMode::Input,
            GpioDirection::Output => PinMode::Output,
        };

        let result = gpio_set_mode(handle, mode, initial_high);
        if result < 0 {
            crate::warn!("[gpio] pin {} set_mode failed rc={}", cfg.pin, result);
            gpio_release(handle);
            return result;
        }

        // Record intended owner (actual handoff happens at module instantiation)
        // Pin stays kernel-owned (OWNER=0xFF) until grant_pending_pins() is called.
        PENDING_OWNER[cfg.pin as usize].store(cfg.owner_module_id, Ordering::Release);

        if cfg.owner_module_id != OWNER_KERNEL {
            crate::info!(
                "[gpio] pin {} {:?} owner=module{}",
                cfg.pin,
                cfg.direction,
                cfg.owner_module_id
            );
        } else {
            crate::info!("[gpio] pin {} {:?}", cfg.pin, cfg.direction);
        }
        handle
    }

    /// Initialize all GPIO pins from hardware config.
    ///
    /// Returns number of pins successfully initialized.
    pub fn init_all_from_config(gpio_configs: &[Option<GpioConfig>]) -> usize {
        let mut count = 0;
        for cfg in gpio_configs.iter().flatten() {
            if init_from_config(cfg) >= 0 {
                count += 1;
            }
        }
        count
    }
}

pub mod pio {
    //! PIO utility functions for register bridges and pin setup.
    //!
    //! These are used by the
    //! PIO register bridges (`rp_raw::PIO_SM_EXEC`-`rp_raw::PIO_SM_RESTART`) in providers.rs and by
    //! boot-time PIO pin configuration.

    use crate::arch::atomic::{AtomicU32, Ordering};

    // ============================================================================
    // Instruction Memory Management
    // ============================================================================

    /// Bitmap of used PIO instruction memory slots per PIO block.
    pub static PIO_INSTRUCTIONS_USED: [AtomicU32; 3] =
        [AtomicU32::new(0), AtomicU32::new(0), AtomicU32::new(0)];

    /// Allocate contiguous instruction slots in a PIO block.
    ///
    /// Uses first-fit with atomic CAS on the shared `PIO_INSTRUCTIONS_USED` bitmap.
    /// Returns `(origin, mask)` where origin is the start address and mask is the
    /// allocated bits to pass to `free_instruction_slots()` later.
    pub fn alloc_instruction_slots(pio_num: u8, count: usize) -> Option<(u8, u32)> {
        if count == 0 || count > 32 {
            return None;
        }

        let instructions_used = &PIO_INSTRUCTIONS_USED[pio_num as usize];
        let mut current = instructions_used.load(Ordering::Acquire);

        for start in 0..=(32 - count) {
            let mask = ((1u32 << count) - 1) << start;
            if current & mask == 0 {
                match instructions_used.compare_exchange(
                    current,
                    current | mask,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => return Some((start as u8, mask)),
                    Err(new_current) => current = new_current,
                }
            }
        }
        None
    }

    /// Free previously allocated instruction slots.
    pub fn free_instruction_slots(pio_num: u8, mask: u32) {
        if mask != 0 {
            PIO_INSTRUCTIONS_USED[pio_num as usize].fetch_and(!mask, Ordering::Release);
        }
    }

    // ============================================================================
    // Config-Driven Pin Setup
    // ============================================================================

    /// Pull resistor configuration for PIO pins.
    #[derive(Clone, Copy)]
    pub enum PioPull {
        /// Pull-down enabled (for CYW43 DIO/DATA2 strap during power-on).
        PullDown,
        /// Pull-up enabled (default for general data/clock pins).
        PullUp,
        /// No pull resistor (gSPI DIO/CLK).
        None,
    }

    /// IO_BANK0 `FUNCSEL` for PIO0; PIO1 and PIO2 follow consecutively.
    const PIO0_FUNCSEL: u32 = 6;

    /// Configure a GPIO pin for PIO use.
    ///
    /// Accepts a runtime pin number, which is why it writes the registers
    /// rather than going through a typed pin.
    pub fn setup_pio_pin(pin: u8, pio_num: u8, pull: PioPull) {
        debug_assert!(
            pin < crate::platform::rp::io::gpio::runtime_max_gpio(),
            "PIO pin out of range"
        );
        use crate::platform::rp::gpio_regs;

        let funcsel = PIO0_FUNCSEL + pio_num as u32;
        let cfg = gpio_regs::PadConfig::default()
            .schmitt(true)
            .slew_fast(true)
            .input_enable(true)
            .pull_up(matches!(pull, PioPull::PullUp))
            .pull_down(matches!(pull, PioPull::PullDown))
            .drive(gpio_regs::Drive::Ma12);
        // SAFETY: `pin` is within the runtime GPIO range (asserted above) and
        // is being claimed for this PIO by the caller.
        unsafe {
            gpio_regs::set_function(pin, funcsel);
            gpio_regs::write_pad(pin, cfg);
        }
    }
}
