//! The RP power table: the ladder's in-place states as this silicon realises
//! them.
//!
//! - **wfe** (state 0): each core waits with its own alarm armed at the
//!   wake time, in `WFI` with PRIMASK set, so the look at the rung word and
//!   the wait are one step, and in deep sleep (`SCR.SLEEPDEEP`): the chip
//!   enters its sleep only while both processors are in deep sleep, so each
//!   core's wait must be one. A ring from the other core is its SIO doorbell,
//!   which ends `WFI` under PRIMASK and in deep sleep; `SEV` still ends a
//!   park. The core leaves its quiet in the chip word
//!   (`kernel::power::chip_leave`) before it lifts the mask, so no interrupt
//!   is taken while it counts as quiet, and an edge it would have taken
//!   stays pending for the chip's wake.
//! - **sleep**: entered by whichever core is the last quiet one and has
//!   claimed the chip (`Entry::chip_word`): `CLOCKS.SLEEP_EN0/1` gating only
//!   the clock generators of the islands the selection gates
//!   (`Entry::gated`), then the core's deep-sleep wait; every clk_sys block
//!   stays enabled, so both cores' alarms and every interrupt still end it,
//!   and each core keeps its own alarm. The claim is dropped once the
//!   enables are written: a core that wakes then runs beside the sleeping
//!   one, and the hardware gates nothing while it does. A core 1 that is
//!   not running a loop and not held is held in reset for the stay: a core
//!   in the bootrom's wait is not asleep.
//! - **dormant** (RP2350): every oscillator but the low-power one stopped,
//!   woken by the always-on timer's alarm or a watched pin's edge. TIMER1
//!   and the watchdog tick from the reference clock and stop with the
//!   crystal; the kernel clock is stitched forward across the stay by the
//!   always-on count ([`super::aon`]). A wake less than [`DORMANT_MIN_MS`]
//!   ahead cannot be armed on the always-on count with room to spare, and
//!   the stay is taken in `sleep` instead.
//!
//! - **power_down**, **power_down_low**, **power_down_cold** (RP2350): the
//!   switched core powered off, the node booting again through its ROM
//!   ([`reboot`]).
//!
//! Chip-state entry is the same code on either core: the clock and
//! oscillator registers are the chip's, and the entering core's NVIC takes
//! the wake. A `chip` state the kernel asks without a claim, and a reboot
//! state while core 1 runs a loop, is waited in as `wfe`, and said so
//! (`Woken::entered`).

use crate::atomic::AtomicU32;
use crate::kernel::exec::bare_metal::check_and_wait;
use crate::kernel::power::{Entry, Islands, Woke, Woken};

#[cfg(not(feature = "chip-rp2040"))]
pub(super) mod reboot;

/// The least a dormant wake may be ahead on the always-on count, ms.
#[cfg(not(feature = "chip-rp2040"))]
pub const DORMANT_MIN_MS: u64 = 2;

/// Arm `core`'s wake alarm at kernel time `at`.
fn arm(core: usize, at: u64) {
    #[cfg(feature = "smp")]
    if core == 1 {
        super::core1::arm_wake(at);
        return;
    }
    let _ = core;
    super::timer::arm_scheduler_alarm(at);
}

/// Disarm `core`'s wake alarm.
fn disarm(core: usize) {
    #[cfg(feature = "smp")]
    if core == 1 {
        super::core1::disarm_wake();
        return;
    }
    let _ = core;
    super::timer::disarm_scheduler_alarm();
}

/// What the platform realises a ladder state as.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Wfe,
    Sleep,
    #[cfg(not(feature = "chip-rp2040"))]
    Dormant,
    /// A state that powers the switched core off: its `STATE.REQ`, and
    /// whether it keeps SRAM.
    #[cfg(not(feature = "chip-rp2040"))]
    Reboot(u32, bool),
}

/// The index of the ladder state named `name`.
#[cfg(not(feature = "chip-rp2040"))]
fn state_named(name: &str) -> Option<u8> {
    crate::kernel::config::facts::SLEEP_STATE_NAMES
        .iter()
        .position(|n| *n == name)
        .map(|i| i as u8)
}

fn kind_of(state: u8) -> Kind {
    match crate::kernel::config::facts::SLEEP_STATE_NAMES.get(usize::from(state)) {
        Some(&"sleep") => Kind::Sleep,
        #[cfg(not(feature = "chip-rp2040"))]
        Some(&"dormant") => Kind::Dormant,
        #[cfg(not(feature = "chip-rp2040"))]
        Some(name) => match reboot::request_of(name) {
            Some((req, warm)) => Kind::Reboot(req, warm),
            None => Kind::Wfe,
        },
        _ => Kind::Wfe,
    }
}

/// Whether core 1 runs no loop: never launched, or taken out of the node.
#[cfg(not(feature = "chip-rp2040"))]
fn core1_off() -> bool {
    #[cfg(feature = "smp")]
    {
        !super::core1::launched()
    }
    #[cfg(not(feature = "smp"))]
    {
        true
    }
}

/// `hal::Power::enter`.
pub(super) fn enter(core: usize, entry: &Entry, rung: &AtomicU32) -> Woken {
    let chip = entry.chip_word.is_some();
    #[cfg(not(feature = "chip-rp2040"))]
    if core == 0 {
        reboot::refresh_probe();
    }
    match kind_of(entry.state) {
        Kind::Sleep if chip => sleep(core, entry, entry.state, rung),
        #[cfg(not(feature = "chip-rp2040"))]
        Kind::Dormant if chip => dormant(core, entry, rung),
        #[cfg(not(feature = "chip-rp2040"))]
        Kind::Reboot(req, warm) if chip && core == 0 && core1_off() => {
            reboot::enter(entry, rung, req, warm)
        }
        _ => {
            crate::kernel::power::chip_release(core);
            wfe(core, entry, rung)
        }
    }
}

/// State 0: the core's deep-sleep wait until the word, an interrupt or
/// the wake time.
fn wfe(core: usize, entry: &Entry, rung: &AtomicU32) -> Woken {
    if let Some(at) = entry.wake_at {
        arm(core, at);
    }
    // SAFETY: this core's own SCB.
    unsafe { set_bits_scb(SCR_SLEEPDEEP) };
    let waited = check_and_wait(
        rung,
        entry.wake_at,
        super::timer::now_us,
        mask,
        |saved| {
            crate::kernel::power::chip_leave(core);
            unmask(saved)
        },
        || {
            crate::arch::cortex_m::dsb();
            crate::arch::cortex_m::wfi();
        },
    );
    // SAFETY: as above.
    unsafe { clear_bits_scb(SCR_SLEEPDEEP) };
    if entry.wake_at.is_some() {
        disarm(core);
    }
    let woke = if waited.rung {
        Woke::Rung
    } else {
        Woke::Deadline
    };
    if waited.waited {
        woke.in_state(0)
    } else {
        woke.not_entered()
    }
}

/// `SCB.SCR`, and its `SLEEPDEEP` bit.
const SCB_SCR: usize = 0xe000_ed10;
const SCR_SLEEPDEEP: u32 = 1 << 2;

/// `CLOCKS.SLEEP_EN0`: `FC0` and the eight words of its block before it
/// (`WAKE_EN0/1` between), on both chips.
const SLEEP_EN0: usize = crate::platform::chip::CLOCKS_BASE as usize
    + crate::platform::chip::CLOCKS_FC0_OFFSET as usize
    + 0x28;
const SLEEP_EN1: usize = SLEEP_EN0 + 4;

/// The `SLEEP_EN0/1` bits of each clock generator a sleep may gate:
/// `(island name, word 0 bits, word 1 bits)`.
#[cfg(not(feature = "chip-rp2040"))]
const GATEABLE: [(&str, u32, u32); 3] = [
    // CLK_PERI_SPI0 0, CLK_PERI_SPI1 2, CLK_PERI_UART0 22, CLK_PERI_UART1 24.
    ("clk_peri", 0, (1 << 0) | (1 << 2) | (1 << 22) | (1 << 24)),
    // CLK_USB 27.
    ("clk_usb", 0, 1 << 27),
    // CLK_ADC 2.
    ("clk_adc", 1 << 2, 0),
];
/// The `SLEEP_EN0/1` bits of each clock generator a sleep may gate:
/// `(island name, word 0 bits, word 1 bits)`.
#[cfg(feature = "chip-rp2040")]
const GATEABLE: [(&str, u32, u32); 3] = [
    // CLK_PERI_SPI0 24, CLK_PERI_SPI1 26; CLK_PERI_UART0 6, CLK_PERI_UART1 8.
    ("clk_peri", (1 << 24) | (1 << 26), (1 << 6) | (1 << 8)),
    // CLK_USB_USBCTRL 11.
    ("clk_usb", 0, 1 << 11),
    // CLK_ADC_ADC 1.
    ("clk_adc", 1 << 1, 0),
];

/// The `SLEEP_EN0/1` words for a stay gating `gated`: every clock enabled
/// but the generators of the gated islands.
fn sleep_enables(gated: Islands) -> (u32, u32) {
    let (mut w0, mut w1) = (u32::MAX, u32::MAX);
    for (name, b0, b1) in GATEABLE {
        if gated.intersects(crate::kernel::power::island_named(name)) {
            w0 &= !b0;
            w1 &= !b1;
        }
    }
    (w0, w1)
}

/// Mask this core's interrupts; whether they were masked.
fn mask() -> u32 {
    crate::kernel::sys::hal::disable_interrupts()
}

fn unmask(saved: u32) {
    crate::kernel::sys::hal::restore_interrupts(saved)
}

/// Whether the claim `entry` was asked under still holds, with interrupts
/// masked: no core has left its quiet since it was taken.
fn claim_holds(entry: &Entry) -> bool {
    entry
        .chip_word
        .is_some_and(crate::kernel::power::chip_holds)
}

/// `sleep` on `core`, answered as state `state` (a dormant refused falls
/// back here).
fn sleep(core: usize, entry: &Entry, state: u8, rung: &AtomicU32) -> Woken {
    use crate::platform::rp::regs::write32;
    let (w0, w1) = sleep_enables(entry.gated);
    let saved = mask();
    if !claim_holds(entry) || rung.load(crate::atomic::Ordering::SeqCst) != 0 {
        crate::kernel::power::chip_release(core);
        unmask(saved);
        return Woke::Rung.not_entered();
    }
    if let Some(at) = entry.wake_at {
        arm(core, at);
    }
    #[cfg(feature = "smp")]
    super::core1::hold_off();
    // SAFETY: the clock block's own sleep enables and this core's SCB.
    unsafe {
        write32(SLEEP_EN0, w0);
        write32(SLEEP_EN1, w1);
        set_bits_scb(SCR_SLEEPDEEP);
    }
    // The enables are written: the other core may leave its quiet now, and
    // the hardware gates nothing while it runs.
    crate::kernel::power::chip_release(core);
    unmask(saved);
    let waited = check_and_wait(
        rung,
        entry.wake_at,
        super::timer::now_us,
        mask,
        |saved| {
            crate::kernel::power::chip_leave(core);
            unmask(saved)
        },
        || {
            crate::arch::cortex_m::dsb();
            crate::arch::cortex_m::wfi();
        },
    );
    // SAFETY: as above: every clock enabled in sleep again, and WFE light.
    unsafe {
        clear_bits_scb(SCR_SLEEPDEEP);
        write32(SLEEP_EN0, u32::MAX);
        write32(SLEEP_EN1, u32::MAX);
    }
    #[cfg(feature = "smp")]
    super::core1::release_hold();
    if entry.wake_at.is_some() {
        disarm(core);
    }
    let woke = if waited.rung {
        Woke::Rung
    } else if waited.deadline {
        Woke::Deadline
    } else {
        Woke::Early
    };
    if waited.waited {
        woke.in_state(state)
    } else {
        woke.not_entered()
    }
}

/// Set `bits` of `SCB.SCR` (the private peripheral bus has no atomic
/// aliases).
///
/// # Safety
/// The calling core's own SCB.
unsafe fn set_bits_scb(bits: u32) {
    use crate::platform::rp::regs::{read32, write32};
    // SAFETY: the caller's contract.
    unsafe { write32(SCB_SCR, read32(SCB_SCR) | bits) };
}

/// Clear `bits` of `SCB.SCR`.
///
/// # Safety
/// As [`set_bits_scb`].
unsafe fn clear_bits_scb(bits: u32) {
    use crate::platform::rp::regs::{read32, write32};
    // SAFETY: the caller's contract.
    unsafe { write32(SCB_SCR, read32(SCB_SCR) & !bits) };
}

#[cfg(not(feature = "chip-rp2040"))]
use dormant_impl::dormant;

/// RP2350 `dormant`, in the datasheet's order, and the stitch on the way out.
#[cfg(not(feature = "chip-rp2040"))]
mod dormant_impl {
    use super::*;
    use crate::platform::rp::aon;
    use crate::platform::rp::regs::{modify32, read32, wait_until, write32};

    const CLOCKS: usize = crate::platform::chip::CLOCKS_BASE as usize;
    const CLK_REF_CTRL: usize = CLOCKS + 0x30;
    const CLK_REF_SELECTED: usize = CLOCKS + 0x38;
    const CLK_SYS_CTRL: usize = CLOCKS + 0x3c;
    const CLK_SYS_SELECTED: usize = CLOCKS + 0x44;
    const CLK_PERI_CTRL: usize = CLOCKS + 0x48;
    const CLK_HSTX_CTRL: usize = CLOCKS + 0x54;
    const CLK_USB_CTRL: usize = CLOCKS + crate::platform::chip::CLOCKS_CLK_USB_CTRL_OFFSET as usize;
    const CLK_ADC_CTRL: usize = CLOCKS + 0x6c;
    /// `CTRL.ENABLE` of the peripheral, HSTX, USB and ADC generators.
    const GEN_ENABLE: u32 = 1 << 11;
    /// `CLK_REF_CTRL.SRC` = XOSC; `CLK_SYS_CTRL.SRC` = clk_ref.
    const REF_SRC_XOSC: u32 = 0x2;
    const SYS_SRC_REF: u32 = 0x0;

    const XOSC: usize = crate::platform::chip::XOSC_BASE as usize;
    const XOSC_STATUS: usize = XOSC + 0x04;
    const XOSC_DORMANT: usize = XOSC + 0x08;
    const XOSC_STABLE: u32 = 1 << 31;
    /// "coma": stop the crystal until a dormant wake.
    const XOSC_VALUE_DORMANT: u32 = 0x636f_6d61;

    const ROSC_CTRL: usize = crate::platform::chip::ROSC_BASE as usize;
    const ROSC_ENABLE_MASK: u32 = 0xfff << 12;
    const ROSC_DISABLE: u32 = 0xd1e << 12;

    const PLLS: [usize; 2] = [
        crate::platform::chip::PLL_SYS_BASE as usize,
        crate::platform::chip::PLL_USB_BASE as usize,
    ];
    const PLL_CS: usize = 0x00;
    const PLL_PWR: usize = 0x04;
    const PLL_LOCK: u32 = 1 << 31;
    /// `PWR.PD`, `PWR.POSTDIVPD`, `PWR.VCOPD`.
    const PLL_PD: u32 = 1 << 0;
    const PLL_POSTDIVPD: u32 = 1 << 3;
    const PLL_VCOPD: u32 = 1 << 5;

    /// TIMER1, the kernel's clock.
    const TIMER: usize = crate::platform::chip::MONOTONIC_BASE as usize;
    const TIMEHW: usize = TIMER;
    const TIMELW: usize = TIMER + 0x04;
    const ARMED: usize = TIMER + 0x20;
    /// How far ahead an overdue alarm is re-armed: past the write itself.
    const FORCE_AHEAD_US: u32 = 2;

    /// Spin bound on a clock step (a mux, a lock, the crystal).
    const LIMIT: u32 = 1_000_000;

    /// The sub-microsecond remainder the last stitch left.
    static CARRY_Q16: AtomicU32 = AtomicU32::new(0);

    /// The clock controls a stay changes, as they were before it.
    struct Saved {
        ref_ctrl: u32,
        sys_ctrl: u32,
        peri_ctrl: u32,
        hstx_ctrl: u32,
        usb_ctrl: u32,
        adc_ctrl: u32,
        rosc_ctrl: u32,
        pll_pwr: [u32; 2],
    }

    /// `dormant` for `entry`: the sleep a near wake falls back to, otherwise
    /// the stay, the clocks back, and the kernel clock stitched across it.
    pub(super) fn dormant(core: usize, entry: &Entry, rung: &AtomicU32) -> Woken {
        aon::regs::start();
        let saved_irq = mask();
        if !claim_holds(entry) || rung.load(crate::atomic::Ordering::SeqCst) != 0 {
            crate::kernel::power::chip_release(core);
            unmask(saved_irq);
            return Woke::Rung.not_entered();
        }
        // The alarm on the always-on count, if the wake has a time; refused
        // where it is too near to arm with room.
        let now = super::super::timer::now_us();
        let target = match entry.wake_at {
            Some(at) => match aon::alarm_ms(aon::regs::now_ms(), now, at, DORMANT_MIN_MS) {
                Some(t) => Some(t),
                None => {
                    unmask(saved_irq);
                    return sleep_instead(core, entry, rung);
                }
            },
            None => None,
        };
        // Both ends of the stay on an edge of the always-on count.
        let aon_before = aon::regs::next_edge();
        let us_before = super::super::timer::now_us();
        #[cfg(feature = "smp")]
        super::super::core1::hold_off();
        // SAFETY: the clock tree, the oscillators and the PLLs of this
        // silicon, with interrupts masked and the other core quiet (it waits
        // with its own masked, and leaves its quiet only once the claim
        // drops after the stay) or held off.
        let saved = unsafe { stop_clocks() };
        // The alarm, read back: one that does not hold leaves the stay
        // unended by time, and is refused.
        if let Some(t) = target {
            let armed = aon::regs::arm(t);
            if armed != t || armed < aon::regs::now_ms() + DORMANT_MIN_MS {
                aon::regs::disarm();
                // SAFETY: as above.
                unsafe { restore_clocks(&saved) };
                #[cfg(feature = "smp")]
                super::super::core1::release_hold();
                unmask(saved_irq);
                return sleep_instead(core, entry, rung);
            }
        }
        // A stay with neither an alarm nor a watched edge would never end.
        if !crate::platform::rp::io::gpio::arm_dormant_wakes() && target.is_none() {
            // SAFETY: as above.
            unsafe { restore_clocks(&saved) };
            #[cfg(feature = "smp")]
            super::super::core1::release_hold();
            unmask(saved_irq);
            return sleep_instead(core, entry, rung);
        }
        // SAFETY: the crystal's dormant word; execution stops here until a
        // dormant wake, then continues once the crystal runs again.
        unsafe { write32(XOSC_DORMANT, XOSC_VALUE_DORMANT) };
        // SAFETY: as `stop_clocks`.
        unsafe {
            let _ = wait_until(LIMIT, || read32(XOSC_STATUS) & XOSC_STABLE != 0);
            restore_clocks(&saved);
        }
        let fired = target.is_some() && aon::regs::disarm();
        stitch(aon_before, us_before);
        crate::platform::rp::io::gpio::take_dormant_wakes();
        #[cfg(feature = "smp")]
        super::super::core1::release_hold();
        // The clocks run again: this core leaves its quiet, its claim with
        // it, and rings the others, whose waits stalled with the clocks.
        crate::kernel::power::chip_leave(core);
        crate::kernel::power::ring_others(core);
        unmask(saved_irq);
        let woke = if fired {
            Woke::Deadline
        } else {
            Woke::Source { module: None }
        };
        woke.in_state(entry.state)
    }

    /// The `sleep` a dormant stay too near to arm falls back to.
    fn sleep_instead(core: usize, entry: &Entry, rung: &AtomicU32) -> Woken {
        match state_named("sleep") {
            Some(s) => super::sleep(core, entry, s, rung),
            None => {
                crate::kernel::power::chip_release(core);
                super::wfe(core, entry, rung)
            }
        }
    }

    /// Steps 2 to 4 of the entry: clk_ref on the crystal and clk_sys on
    /// clk_ref, the USB, ADC and HSTX generators and clk_peri off, both PLLs
    /// powered down, the ring oscillator disabled.
    ///
    /// # Safety
    /// Either core, interrupts masked, the other core quiet or held off,
    /// nothing running from a PLL or the ring oscillator but what this
    /// switches away.
    unsafe fn stop_clocks() -> Saved {
        // SAFETY: the caller's contract; each register is this silicon's.
        unsafe {
            let saved = Saved {
                ref_ctrl: read32(CLK_REF_CTRL),
                sys_ctrl: read32(CLK_SYS_CTRL),
                peri_ctrl: read32(CLK_PERI_CTRL),
                hstx_ctrl: read32(CLK_HSTX_CTRL),
                usb_ctrl: read32(CLK_USB_CTRL),
                adc_ctrl: read32(CLK_ADC_CTRL),
                rosc_ctrl: read32(ROSC_CTRL),
                pll_pwr: [read32(PLLS[0] + PLL_PWR), read32(PLLS[1] + PLL_PWR)],
            };
            modify32(CLK_REF_CTRL, |v| (v & !0x3) | REF_SRC_XOSC);
            let _ = wait_until(LIMIT, || {
                read32(CLK_REF_SELECTED) & (1 << REF_SRC_XOSC) != 0
            });
            modify32(CLK_SYS_CTRL, |v| (v & !0x3) | SYS_SRC_REF);
            let _ = wait_until(LIMIT, || read32(CLK_SYS_SELECTED) & 1 != 0);
            for r in [CLK_USB_CTRL, CLK_ADC_CTRL, CLK_HSTX_CTRL, CLK_PERI_CTRL] {
                modify32(r, |v| v & !GEN_ENABLE);
            }
            for p in PLLS {
                modify32(p + PLL_PWR, |v| v | PLL_PD | PLL_POSTDIVPD | PLL_VCOPD);
            }
            modify32(ROSC_CTRL, |v| (v & !ROSC_ENABLE_MASK) | ROSC_DISABLE);
            saved
        }
    }

    /// The exit: the ring oscillator as it was, the PLLs relocked, clk_sys
    /// back on its PLL, then clk_ref and the generators as they were.
    ///
    /// # Safety
    /// As [`stop_clocks`], with the crystal running again.
    unsafe fn restore_clocks(s: &Saved) {
        // SAFETY: the caller's contract.
        unsafe {
            write32(ROSC_CTRL, s.rosc_ctrl);
            for (p, pwr) in PLLS.into_iter().zip(s.pll_pwr) {
                // The VCO first, the lock, then the post-dividers.
                write32(p + PLL_PWR, pwr | PLL_POSTDIVPD);
                if pwr & (PLL_PD | PLL_VCOPD) == 0 {
                    let _ = wait_until(LIMIT, || read32(p + PLL_CS) & PLL_LOCK != 0);
                }
                write32(p + PLL_PWR, pwr);
            }
            // AUXSRC before SRC: the aux mux holds its input before clk_sys
            // moves onto it.
            write32(CLK_SYS_CTRL, (s.sys_ctrl & !0x3) | SYS_SRC_REF);
            write32(CLK_SYS_CTRL, s.sys_ctrl);
            let sys_src = s.sys_ctrl & 0x3;
            let _ = wait_until(LIMIT, || read32(CLK_SYS_SELECTED) & (1 << sys_src) != 0);
            write32(CLK_REF_CTRL, s.ref_ctrl);
            let ref_src = s.ref_ctrl & 0x3;
            let _ = wait_until(LIMIT, || read32(CLK_REF_SELECTED) & (1 << ref_src) != 0);
            write32(CLK_PERI_CTRL, s.peri_ctrl);
            write32(CLK_HSTX_CTRL, s.hstx_ctrl);
            write32(CLK_USB_CTRL, s.usb_ctrl);
            write32(CLK_ADC_CTRL, s.adc_ctrl);
        }
    }

    /// The kernel clock across the stay: TIMER1 written forward by the
    /// always-on ticks between `aon_before` and the next edge (both ends on
    /// an edge), the remainder carried; then every armed alarm whose target
    /// the count stepped past is forced (re-armed just ahead), since an
    /// alarm fires on equality.
    fn stitch(aon_before: u64, us_before: u64) {
        let aon_after = aon::regs::next_edge();
        // The always-on count is told its oscillator's rate (calibrated or
        // nominal): a tick is a true millisecond to that accuracy.
        let s = aon::stitch(
            us_before,
            aon_after.saturating_sub(aon_before),
            1000 << 16,
            CARRY_Q16.load(crate::atomic::Ordering::Relaxed),
        );
        CARRY_Q16.store(s.carry_q16, crate::atomic::Ordering::Relaxed);
        // Never backwards: the count ran a little on each side of the stay.
        let now = s.now_us.max(super::super::timer::now_us());
        // SAFETY: TIMER1's write registers: the low word is held until the
        // high word's write copies both.
        unsafe {
            write32(TIMELW, now as u32);
            write32(TIMEHW, (now >> 32) as u32);
            let armed = read32(ARMED);
            let now_lo = now as u32;
            for idx in 0..4u8 {
                if armed & (1 << idx) != 0
                    && aon::overdue(now_lo, super::super::timer::alarm::target(idx))
                {
                    // Re-armed just ahead, it fires as itself: its handler
                    // finds its own status, as on any firing.
                    super::super::timer::alarm::set_target(
                        idx,
                        now_lo.wrapping_add(FORCE_AHEAD_US),
                    );
                }
            }
        }
    }
}

/// `hal::Power::ring`: after this core's stores are visible, `SEV` (which
/// ends a park), and for the other core its SIO doorbell (which ends its
/// deep-sleep wait).
pub(super) fn ring(core: usize) {
    crate::arch::cortex_m::dmb();
    crate::arch::cortex_m::sev();
    #[cfg(feature = "smp")]
    if core != crate::platform::chip::core_id() {
        super::core1::doorbell();
    }
    #[cfg(not(feature = "smp"))]
    let _ = core;
}
