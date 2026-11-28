//! The wasm HAL table: time and entropy from the host, and nothing a
//! single-threaded sandbox lacks (interrupts, a step guard, other cores,
//! protection, flash) beyond what the table's shape requires.

use crate::kernel::sys::hal::{Boot, Console, HalOps, Irq, Mem, Seal, Time};

extern "C" {
    fn host_now_us() -> u64;
    /// Fill `len` bytes at `buf` with cryptographically secure random
    /// data. Returns 0 on success, negative errno on failure.
    /// Browser implementations should call `crypto.getRandomValues`;
    /// non-browser hosts should use the OS RNG (e.g. `getrandom(2)`
    /// in wasmtime, `crypto/rand` in edge runtimes). Hosts that
    /// cannot provide a CSPRNG **must** return a negative errno —
    /// downstream consumers (TLS, key generation) treat
    /// `dev_csprng_fill` as cryptographic entropy and will produce
    /// insecure output if seeded with anything weaker.
    ///
    /// A successful fill returns **0**, not the byte count: this value is
    /// propagated unchanged as the platform's `csprng_fill`, whose callers
    /// test it against 0, so a host returning `len` reads as a failure on
    /// every non-empty fill.
    fn host_csprng_fill(buf: *mut u8, len: usize) -> i32;
}

fn wasm_disable_interrupts() -> u32 {
    0
}
fn wasm_restore_interrupts(_state: u32) {}
fn wasm_wake_scheduler() {}

fn wasm_now_micros() -> u64 {
    // SAFETY: `host_now_us` is a wasm import; the JS shim provides a
    // pure clock read with no operands.
    unsafe { host_now_us() }
}

// No flash on wasm — all addresses are linear-memory pointers, which
// the kernel's PIC checks treat as "always valid" by construction
// (the wasm engine sandboxes accesses).
fn wasm_flash_base() -> usize {
    0
}
fn wasm_flash_end() -> usize {
    usize::MAX
}
fn wasm_apply_code_bit(addr: usize) -> usize {
    addr
}
fn wasm_validate_fn_addr(_addr: usize) -> bool {
    true
}
fn wasm_validate_module_base(_base: usize) -> bool {
    true
}
fn wasm_validate_fn_in_code(_addr: usize, _code_base: usize, _code_size: u32) -> bool {
    true
}
/// wasm has no code region.
fn wasm_code_region_protect(_region: &mut [u8], _executable: bool) -> bool {
    false
}
fn wasm_pic_barrier() {}

/// No cycle counter in the sandbox: milliseconds stand in for it.
fn wasm_read_cycle_count() -> u32 {
    (wasm_now_micros() / 1_000) as u32
}

/// The handles this platform's provider tables can hand modules at once:
/// fetched files, objects, namespace handles and decode jobs.
fn wasm_handle_slots() -> usize {
    super::fs::MAX_OPEN_FILES
        + super::object::MAX_OPEN_OBJECTS
        + super::namespace::MAX_OPEN
        + super::image_decode::JOBS
}

fn wasm_init_providers() {
    crate::kernel::module::provider::register_platform_handle_slots(wasm_handle_slots);
    // Browser-fetch FS provider — wasm analog of `fat32` (bare metal)
    // and `linux_fs_dispatch` (host). Backs FS_CONTRACT for any
    // module that opens assets through `provider_call(-1, FS_OPEN, …)`.
    super::fs::register();
    // Browser-fetch object provider — adds bounded `RANGE_GET` / `HEAD`
    // over `Range:`-capable `fetch()` so modules demand-page immutable
    // assets via `requires_contract = "storage.object"`.
    super::object::register();
    // Image decode: a byte range of an object in that same store, decoded
    // by the browser to pixels at the caller's size (`image_decode`).
    super::image_decode::register();
    // Namespace/index provider — directory enumeration (LIST / STAT /
    // LOOKUP) over the same key space the object provider writes (OPFS
    // `objStore`) plus a fetched manifest of shipped content. Lets
    // `requires_contract = "storage.namespace"` consumers (truffle's
    // scanner) walk a tree the browser has no POSIX `readdir` for.
    super::namespace::register();
    // Audio-clock StreamTime authority — answers `provider_query(-1, STREAM_TIME)`
    // from the browser AudioWorklet's played-frame clock, so an app's producer and
    // presenter pace on ONE audio-master clock (mirrors the Linux/RP2350 audio
    // sinks registering HAL_PIO). See `stream_time.rs`.
    super::stream_time::register();
}

/// Platform-specific per-module cleanup for WASM host..
///
/// **Currently a no-op.** Browser-side resources (Canvas2D contexts,
/// AudioContext nodes, WebSocket handles, HTMLImageElement decoders)
/// are owned by JavaScript on the other side of the WASM boundary —
/// the kernel module index does not address any host-allocated
/// resource directly. Per-handle cleanup happens through
/// `provider_close` / the channel HUP path; this hook would only
/// matter if WASM ever grew kernel-side per-module bookkeeping.
fn wasm_release_module_handles(_id: crate::kernel::exec::scheduler::ModuleId) {
    // See docstring — no kernel-side resources to release on the
    // WASM target. The browser shim owns its own lifetimes.
}
fn wasm_runtime_params(
    _module_id: u16,
    _compiled: &[u8],
) -> crate::kernel::sys::hal::RuntimeParams {
    crate::kernel::sys::hal::RuntimeParams::Compiled
}
fn wasm_csprng_fill(buf: &mut [u8]) -> i32 {
    // Delegate to the host. Browser shim wires this to
    // `crypto.getRandomValues` (a Web Crypto CSPRNG); wasmtime / edge
    // shims use the OS entropy source. The host import returns a
    // negative errno if no CSPRNG is available — we propagate that
    // rather than fall back to a non-cryptographic generator. TLS,
    // key generation, and any other consumer of `dev_csprng_fill`
    // would silently produce insecure output if seeded with
    // anything weaker than what the host calls a CSPRNG.
    if buf.is_empty() {
        return 0;
    }
    // SAFETY: `host_csprng_fill` is a wasm import; the host writes
    // `buf.len()` bytes into `buf`, a live exclusive slice.
    unsafe { host_csprng_fill(buf.as_mut_ptr(), buf.len()) }
}
fn wasm_irq_bind(
    _irq: u32,
    _event_handle: i32,
    _line: crate::kernel::sys::hal::IrqLine,
    _target_core: u8,
) -> i32 {
    -38 // ENOSYS — wasm has no hardware IRQs
}

pub static WASM_HAL_OPS: HalOps = HalOps {
    irq: Irq {
        disable: wasm_disable_interrupts,
        restore: wasm_restore_interrupts,
        wake_scheduler: wasm_wake_scheduler,
        bind: wasm_irq_bind,
        unbind: |_| 0,
        mask: |_, _| {},
    },
    // No calendar clock from the host: the wall clock is the anchored one
    // (`sys::clock`).
    time: Time {
        now_micros: wasm_now_micros,
        read_cycle_count: wasm_read_cycle_count,
        wall: None,
    },
    mem: Mem {
        flash_base: wasm_flash_base,
        flash_end: wasm_flash_end,
        apply_code_bit: wasm_apply_code_bit,
        validate_fn_addr: wasm_validate_fn_addr,
        validate_module_base: wasm_validate_module_base,
        validate_fn_in_code: wasm_validate_fn_in_code,
        code_region_protect: wasm_code_region_protect,
        pic_barrier: wasm_pic_barrier,
        csprng_fill: wasm_csprng_fill,
    },
    // A browser holds no key it could protect: no sealing key, and a
    // provenance that says so.
    seal: Seal {
        provenance: || crate::kernel::sys::seal_provenance::SealProvenance::None,
        key: || None,
        signing_root: crate::kernel::security::root::image_root,
    },
    // No serial sink in the browser host: telemetry export uses a network
    // carrier on wasm. Nothing accepted, so a carrier stays dormant.
    console: Console {
        serial_write: |_| 0,
    },
    boot: Boot {
        init_providers: wasm_init_providers,
        release_module_handles: wasm_release_module_handles,
        runtime_params: wasm_runtime_params,
    },
    guard: None,
    smp: None,
    protection: None,
    metal_device: None,
};
