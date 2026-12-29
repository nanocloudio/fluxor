//! The RP family (RP2040, RP2350A/B): Cortex-M boards booted by this tree's
//! own reset vector, clock bring-up, USB console and step loop.
//!
//! The register layouts, encodings and arithmetic children are compiled on
//! every build, so a host test drives them; the children that touch the
//! hardware are `rp`-gated.

/// The always-on timer: stitching and calibration arithmetic host-testable,
/// its registers RP2350-gated.
pub mod aon;
/// The reset vector and vector table.
#[cfg(feature = "rp")]
pub mod boot;
/// RP bootrom function lookup: the table-code packing is host-testable, the
/// lookup itself `rp`-gated.
pub mod bootrom;
/// The chip facts generated from the silicon TOML.
#[cfg(feature = "rp")]
pub mod chip;
/// RP clock measurement (FC0 frequency counter) and PLL solving.
pub mod clocks;
/// Boot configuration: the flash-resident config and the resource plan.
#[cfg(feature = "rp")]
pub mod config;
/// RP2350 core 1 as the core of an execution domain: its launch, its RAM
/// park, its own interrupt lines and timer.
#[cfg(all(feature = "rp", feature = "smp"))]
pub mod core1;
/// RP cycle and execute-in-place cache counters.
pub mod counters;
/// RP DMA channel registers.
pub mod dma;
/// The RP DMA scan list: its control-block table, arming rules and position
/// accounting, run by a host test against a model of the channels.
pub mod dma_list;
/// RP entropy sources and their conditioning.
pub mod entropy;
/// The boot sequence, the step loop, the panic and fault paths.
#[cfg(feature = "rp")]
mod entry;
/// RP flash store and the execute-in-place lock.
#[cfg(feature = "rp")]
pub mod flash;
/// RP GPIO registers (IO_BANK0/PADS_BANK0/SIO).
pub mod gpio_regs;
/// The HAL table.
#[cfg(feature = "rp")]
mod hal;
/// The RP2350 IMAGE_DEF block the bootrom requires.
pub mod image_def;
/// RP GPIO and PIO helpers.
#[cfg(feature = "rp")]
pub mod io;
/// RP2350 OTP seal key: the vault's sealing key, held in an OTP page the
/// bootloader cannot read.
pub mod otp_seal;
/// RP PIO registers.
pub mod pio_regs;
/// The operating points: clk_sys moved between the target's points.
#[cfg(feature = "rp")]
pub mod point;
/// The power table: `WFE` with the core's alarm at the wake time, `SEV`
/// to ring.
#[cfg(feature = "rp")]
mod power;
/// RP module protection: unprivileged gated modules behind the gateway.
#[cfg(feature = "rp")]
pub mod protection;
/// RP platform provider registrations.
#[cfg(feature = "rp")]
pub mod providers;
/// RP typed MMIO primitives.
pub mod regs;
/// What a step on an RP core is charged: deadlines moved past time the
/// kernel held the core, and the allowance for a cache refilled after a
/// flash write.
pub mod step_charge;
/// RP step guard (the timer-alarm step budget).
#[cfg(feature = "rp")]
pub mod step_guard;
/// RP 64-bit monotonic time.
pub mod timer;
/// RP timer ownership rules, which the build script applies to the silicon
/// TOML.
pub mod timer_ledger;
/// Where each core last was, in a record a reset leaves in place.
#[cfg(all(feature = "rp", feature = "smp"))]
pub mod trail;
/// RP fallback UART console: the log path that survives a USB stack that
/// will not enumerate.
#[cfg(feature = "rp")]
pub mod uart;
/// The USB console: the device controller and the CDC-ACM function with
/// picotool's reset interface it presents.
pub mod usb;
/// RP liveness watchdog: a wedged board falls back to BOOTSEL.
#[cfg(feature = "rp")]
pub mod watchdog;
/// RP2350 flash read mode for execute-in-place.
#[cfg(not(feature = "chip-rp2040"))]
pub mod xip;
