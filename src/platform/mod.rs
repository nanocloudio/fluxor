//! The platforms: one directory each, holding its entry, its chip facts, its
//! HAL table and its providers, selected by feature.
//!
//! The RP, BCM2712 and UEFI platforms are declared on every build: their
//! register layouts, encodings and table parsers are pure arithmetic a host
//! test drives, and each gates the children that touch the machine.

pub mod debug;
/// `storage.namespace` over an index a host keeps; the wasm platform serves
/// the browser key space through it.
pub mod host_index;

pub mod bcm2712;
pub mod linux;
pub mod rp;
pub mod uefi;
#[cfg(feature = "host-wasm")]
pub mod wasm;

/// The selected platform's chip facts, as the kernel names them, and on a
/// process host (`cfg(fluxor_process)`, the target TOML's `[kernel]
/// process`) what the kernel asks of that host (`process`). Every process
/// host's platform provides the same `process` items:
///
/// - `map_zone(bytes, align) -> Option<usize>`: fresh private memory of
///   `bytes` for the kernel's zone at a multiple of `align`, read as zero,
///   backed only as it is written; called once, by the first plan.
/// - `unsafe fn release_to_zero(ptr, len)`: every byte of `[ptr, ptr + len)`
///   reads zero when it returns, whatever the host does with the pages. A
///   page release alone does not promise that on every host (an advisory
///   release may keep the old contents until the host reclaims the page);
///   where it does not, the binding writes the zeros itself.
/// - `MAX_SANDBOXES`: the sandbox-index range of the host's workload
///   provider, the target TOML's `[kernel] sandbox_range`, which the
///   composer reads too.
#[cfg(feature = "chip-bcm2712")]
pub use bcm2712::chip;
#[cfg(fluxor_process)]
pub use linux::{chip, main, process};
#[cfg(feature = "rp")]
pub use rp::chip;
#[cfg(feature = "host-uefi")]
pub use uefi::chip;
#[cfg(feature = "host-wasm")]
pub use wasm::chip;

/// The platform's slow raw noise source, served raw where the target TOML
/// declares one (`[kernel] raw_noise`, `cfg(fluxor_raw_noise)`):
/// `raw_noise(out) -> (taken, min_us, max_us)` takes samples one a byte into
/// `out`, paced with the source's other samples, and never credits or
/// absorbs them into the random pool. `diag::ENTROPY_RAW` answers `UNKNOWN_OP`
/// on every other target.
#[cfg(all(feature = "rp", fluxor_raw_noise))]
pub use rp::entropy::raw_noise;
