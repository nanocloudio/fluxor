//! The platforms: one directory each, holding its entry, its chip facts, its
//! HAL table and its providers, selected by feature.
//!
//! The RP, BCM2712 and UEFI platforms are declared on every build: their
//! register layouts, encodings and table parsers are pure arithmetic a host
//! test drives, and each gates the children that touch the machine.

pub mod debug;

pub mod bcm2712;
#[cfg(feature = "host-linux")]
pub mod linux;
pub mod rp;
pub mod uefi;
#[cfg(feature = "host-wasm")]
pub mod wasm;

/// The selected platform's chip facts, as the kernel names them.
#[cfg(feature = "chip-bcm2712")]
pub use bcm2712::chip;
#[cfg(feature = "host-linux")]
pub use linux::chip;
#[cfg(feature = "rp")]
pub use rp::chip;
#[cfg(feature = "host-uefi")]
pub use uefi::chip;
#[cfg(feature = "host-wasm")]
pub use wasm::chip;
