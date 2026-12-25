//! BCM2712 (Raspberry Pi 5): Cortex-A76 cores booted bare metal at EL1.
//!
//! The VideoCore property-mailbox message format and the header pins' `gpio`
//! contract are compiled on every build, so host tests drive them; everything
//! that touches the machine is `chip-bcm2712`-gated.

/// The boot core's identity map and the translation the secondaries share.
#[cfg(feature = "chip-bcm2712")]
mod boot_mmu;
/// The facts generated from the board and silicon TOML.
#[cfg(feature = "chip-bcm2712")]
pub mod chip;
/// The boot sequence, the domain loops, the HAL table and the panic path.
#[cfg(feature = "chip-bcm2712")]
mod entry;
/// The HAL table.
#[cfg(feature = "chip-bcm2712")]
mod hal;
/// The memory map from the device tree: what the boot tables map as DRAM and
/// the zone the kernel's tables and the state arena share.
#[cfg(feature = "chip-bcm2712")]
pub mod memmap;
/// The RP1 GEM NIC ring and its DMA descriptors.
#[cfg(feature = "chip-bcm2712")]
pub mod nic_ring;
/// PCIe1 root-complex bring-up, enumeration and device access.
#[cfg(feature = "chip-bcm2712")]
pub mod pcie;
/// PCIe BAR/window alias tables.
#[cfg(feature = "chip-bcm2712")]
pub mod pcie_aliases;
/// The RP1 south bridge behind PCIe: its probe, its registers and the active
/// cooler's PWM.
#[cfg(feature = "chip-bcm2712")]
mod rp1;
/// RP1's header pins as the `gpio` contract.
pub mod rp1_gpio;
/// The console UART.
#[cfg(feature = "chip-bcm2712")]
mod uart;
/// The VideoCore property-mailbox message: the firmware's answer to a
/// customer-OTP read.
pub mod vc_mailbox;
