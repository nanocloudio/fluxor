// ============================================================================
// WASM-target syscall import surface
// ============================================================================
//
// On `wasm32-unknown-unknown` the kernel and each module live in
// separate `WebAssembly.Memory` instances, so the kernel's
// `*const SyscallTable` can't be dereferenced from inside a module.
// Each module declares the syscall surface as `extern "C"` imports
// and a static `WASM_SYSCALLS` populates `SyscallTable` with
// references to them at compile time. The host wires the imports to
// the kernel's exported syscall handlers at instantiation. Modules
// pass `&WASM_SYSCALLS` to their own `module_init` / `module_new` /
// `module_step` instead of the `*const SyscallTable` argument the
// kernel hands in, which is unused on wasm.

#[cfg(target_arch = "wasm32")]
use crate::*;

#[cfg(target_arch = "wasm32")]
mod wasm_syscalls {
    extern "C" {
        pub fn channel_read(handle: i32, buf: *mut u8, len: usize) -> i32;
        pub fn channel_write(handle: i32, data: *const u8, len: usize) -> i32;
        pub fn channel_poll(handle: i32, events: u32) -> i32;
        pub fn channel_peek(handle: i32, buf: *mut u8, len: usize) -> i32;
        pub fn channel_discard(handle: i32, len: usize) -> i32;
        pub fn provider_open(
            contract: u32,
            open_op: u32,
            config: *const u8,
            config_len: usize,
        ) -> i32;
        pub fn provider_call(
            handle: i32,
            op: u32,
            arg: *mut u8,
            arg_len: usize,
            data: *mut u8,
            data_len: usize,
        ) -> i32;
        pub fn provider_query(handle: i32, key: u32, out: *mut u8, out_len: usize) -> i32;
        pub fn provider_close(handle: i32) -> i32;
        /// The module's own panic at `file[..len]:line:col`, told to the
        /// kernel before the trap that ends the step (`format::panic`).
        pub fn module_panic(file: *const u8, len: usize, line: u32, col: u32);
    }
}

/// Tell the kernel where this module panicked, before trapping.
#[cfg(target_arch = "wasm32")]
pub(crate) fn module_panic(file: &str, line: u32, col: u32) {
    // SAFETY: a host import; the path is this module's own static string.
    unsafe { wasm_syscalls::module_panic(file.as_ptr(), file.len(), line, col) }
}

// ── Per-module heap (wasm32) ────────────────────────────────────────
//
// Each wasm module has its own linear memory. The kernel's heap sits
// in the kernel's memory and isn't reachable by module-side pointers,
// so `heap_alloc` / `heap_free` / `heap_realloc` on wasm32 run a
// module-local bump allocator whose backing storage lives in the
// module's own linear memory, grown via `memory.grow`.
//
// The arena is sized from `MODULE_STATE_BYTES + MODULE_ARENA_BYTES +
// slack` (`module_facts!`). `memory.grow` extends linear memory by enough 64 KiB pages
// to cover the budget; the returned page index is the heap base.
// Modules with no arena still get one page so the
// state struct and the init-time params blob fit.
//
// The allocator is bump-only: free is a no-op, realloc copies. Modules
// that need a free-list preallocate at init.

#[cfg(target_arch = "wasm32")]
pub const WASM_PAGE_BYTES: usize = 65536;

/// Slack added on top of `state_size + arena_size` to cover alignment
/// and the one-shot params blob (`MODULE_INSTANCE_PARAMS`) read in
/// `module_init_wasm`. One page covers any realistic manifest.
#[cfg(target_arch = "wasm32")]
pub const WASM_HEAP_INIT_SLACK_BYTES: usize = WASM_PAGE_BYTES;

#[cfg(target_arch = "wasm32")]
static mut WASM_HEAP_BASE: *mut u8 = core::ptr::null_mut();
#[cfg(target_arch = "wasm32")]
static mut WASM_HEAP_SIZE: usize = 0;
#[cfg(target_arch = "wasm32")]
static mut WASM_HEAP_USED: usize = 0;

/// Initialise the per-module heap. Idempotent. The first call grows
/// linear memory by enough pages to fit `state_size + arena_size +
/// slack`; subsequent calls return without touching memory.
///
/// `state_size` and `arena_size` come from the module's own
/// `module_facts!` (`wasm_entry!` passes them), or the kernel's arena
/// figure for the instance when it has one.
///
/// # Safety
/// Mutates the `WASM_HEAP_*` statics — single-threaded wasm rules out
/// concurrent access. Calls `core::arch::wasm32::memory_grow`.
#[cfg(target_arch = "wasm32")]
pub unsafe fn wasm_heap_init(state_size: usize, arena_size: usize) {
    if !WASM_HEAP_BASE.is_null() {
        return;
    }
    let total = state_size + arena_size + WASM_HEAP_INIT_SLACK_BYTES;
    let pages = total.div_ceil(WASM_PAGE_BYTES);
    let prev = core::arch::wasm32::memory_grow(0, pages);
    if prev == usize::MAX {
        return;
    }
    let base = (prev * WASM_PAGE_BYTES) as *mut u8;
    let aligned = ((base as usize + 15) & !15) as *mut u8;
    let pad = aligned as usize - base as usize;
    WASM_HEAP_BASE = aligned;
    WASM_HEAP_SIZE = pages * WASM_PAGE_BYTES - pad;
    WASM_HEAP_USED = 0;
}

#[cfg(target_arch = "wasm32")]
pub unsafe extern "C" fn wasm_heap_alloc(size: u32) -> *mut u8 {
    if WASM_HEAP_BASE.is_null() {
        return core::ptr::null_mut();
    }
    let size = ((size as usize) + 15) & !15;
    let used = WASM_HEAP_USED;
    if used + size > WASM_HEAP_SIZE {
        return core::ptr::null_mut();
    }
    let ptr = WASM_HEAP_BASE.add(used);
    WASM_HEAP_USED = used + size;
    ptr
}

#[cfg(target_arch = "wasm32")]
pub unsafe extern "C" fn wasm_heap_free(_ptr: *mut u8) {
    // Bump allocator. Memory is reclaimed when the host destroys the
    // module instance and its linear memory.
}

#[cfg(target_arch = "wasm32")]
pub unsafe extern "C" fn wasm_heap_realloc(ptr: *mut u8, new_size: u32) -> *mut u8 {
    let fresh = wasm_heap_alloc(new_size);
    if fresh.is_null() || ptr.is_null() {
        return fresh;
    }
    // The old block's size isn't tracked; bound the copy by the
    // distance from `ptr` to the heap end so reads can't escape the
    // heap region.
    let offset = (ptr as usize).saturating_sub(WASM_HEAP_BASE as usize);
    let max_readable = WASM_HEAP_SIZE.saturating_sub(offset);
    let copy_len = (new_size as usize).min(max_readable);
    core::ptr::copy_nonoverlapping(ptr, fresh, copy_len);
    fresh
}

/// `SyscallTable` populated at compile time with references to the
/// wasm-imported syscalls. Modules use `&WASM_SYSCALLS` in place of
/// the `*const SyscallTable` passed to `module_init` / `module_new` /
/// `module_step` — that pointer is meaningless across linear-memory
/// boundaries.
#[cfg(target_arch = "wasm32")]
#[used]
#[no_mangle]
pub static WASM_SYSCALLS: SyscallTable = SyscallTable {
    // Sourced from the ABI constant (wire.rs `ABI_VERSION`, included above) so
    // an ABI bump propagates here automatically instead of drifting at a
    // hardcoded 1. The SyscallTable layout ratchet in kernel_abi.rs forces the
    // bump on any field change; this mirror tracks it in lockstep.
    version: ABI_VERSION as u32,
    channel_read: wasm_syscalls::channel_read,
    channel_write: wasm_syscalls::channel_write,
    channel_poll: wasm_syscalls::channel_poll,
    heap_alloc: wasm_heap_alloc,
    heap_free: wasm_heap_free,
    heap_realloc: wasm_heap_realloc,
    provider_open: wasm_syscalls::provider_open,
    provider_call: wasm_syscalls::provider_call,
    provider_query: wasm_syscalls::provider_query,
    provider_close: wasm_syscalls::provider_close,
    channel_peek: wasm_syscalls::channel_peek,
    // No telemetry ring in the browser host — null gate → the SDK emit helpers
    // treat telemetry as unconditionally allowed (there is no consumer anyway).
    telemetry_enabled: core::ptr::null(),
    channel_discard: wasm_syscalls::channel_discard,
};

// On wasm32 `module_init_wasm` (in `crates/fluxor-rt/src/wasm_entry.rs`)
// passes `&WASM_SYSCALLS` to the module's `module_new`. On native
// targets the kernel passes its own `SyscallTable` pointer. Same
// source on both targets.

/// Move fixed-size records from a host binding's queue to `chan`: pop one
/// with `pop`, check it with `admit`, write it, repeat until the queue is
/// empty or the channel refuses a record. A refused record stays in `held`
/// and is written first on the next call, so a full channel delays input
/// and never loses it (a lost key-up is a stuck key). A record `admit`
/// refuses is dropped: it is not one the contract allows on the edge.
///
/// `held[0]` is the record's message type, which no contract allocates as
/// zero: zero there means nothing is held.
///
/// # Safety
/// `pop` is a host import that writes at most the `len` bytes it is given.
#[cfg(target_arch = "wasm32")]
pub unsafe fn relay_host_records<const N: usize>(
    sys: &SyscallTable,
    chan: i32,
    held: &mut [u8; N],
    pop: unsafe extern "C" fn(*mut u8, usize) -> i32,
    admit: fn(&[u8; N]) -> bool,
) {
    loop {
        if held[0] == 0 {
            let n = pop(held.as_mut_ptr(), N);
            if n <= 0 {
                return;
            }
            if n as usize != N || !admit(held) {
                held[0] = 0;
                continue;
            }
        }
        if (sys.channel_write)(chan, held.as_ptr(), N) <= 0 {
            return;
        }
        held[0] = 0;
    }
}
