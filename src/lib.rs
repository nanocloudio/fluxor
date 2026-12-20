#![cfg_attr(not(fluxor_process), no_std)]
#![allow(
    unsafe_code,
    reason = "kernel + driver platform: MMIO, raw pointers, FFI, and bare-metal boot paths pervade the crate"
)]

pub use fluxor_abi as abi;

/// Architecture primitives: the Cortex-M ones (barriers, interrupt masks,
/// NVIC) and, for the AArch64 bare-metal platforms, `arch::aarch64` (vectors,
/// GIC, generic timer, PSCI, the boot identity map).
///
/// Unconditional so that `arch::nvic`'s arithmetic is compiled — and its
/// tests run — on host builds too. The asm-bearing half is ARM-gated inside.
pub mod arch;
/// The crate's atomics, the path the kernel names them by: the core
/// library's where the processor has them, a shim for the widths it lacks.
pub use arch::atomic;
pub mod kernel;
pub mod platform;

/// The loader's handoff, for the `uefi` platform.
#[cfg(feature = "host-uefi")]
pub use fluxor_contracts::boot;

// Top-level re-export so kernel call sites can reach the canonical
// FNV-1a hash as `crate::fnv1a32`. Implementation lives in `abi::wire`.
pub use abi::wire::fnv1a32;
