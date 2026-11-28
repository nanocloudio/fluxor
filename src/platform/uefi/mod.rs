//! UEFI-booted bare metal, AArch64: entered from the UEFI loader with the
//! machine described by its ACPI tables.
//!
//! The ACPI table parser is compiled on every build, so a host test drives
//! it; everything that touches the machine is `host-uefi`-gated.

/// The ACPI tables the machine is described by: MADT, GTDT, MCFG, SPCR, IORT.
pub mod acpi;
/// The facts generated from the target TOML.
#[cfg(feature = "host-uefi")]
pub mod chip;
/// The boot sequence, the domain loop and the panic path.
#[cfg(feature = "host-uefi")]
mod entry;
/// The HAL table.
#[cfg(feature = "host-uefi")]
mod hal;
/// The GICv3 interrupt translation service, for MSIs.
#[cfg(feature = "host-uefi")]
mod its;
/// Device registers, DMA memory and the PCI table for `metal_device`.
#[cfg(feature = "host-uefi")]
mod metal_device;
/// PCI enumeration over ECAM.
#[cfg(feature = "host-uefi")]
mod pci;
/// The other cores and the boot core's watch over them.
#[cfg(feature = "host-uefi")]
mod smp;
