//! WASM platform entry — kernel exports + host imports.
//!
//! This file is the wasm32 analog of a process host's platform (its
//! `main()`) and the embedded `src/main.rs` (silicon boot path). The
//! WASM kernel does not have a `main`; instead it exposes a small set
//! of functions the host shim calls, and imports a small set of
//! functions the host provides.
//!
//! See `docs/architecture/wasm_platform.md` for the platform contract
//! and the per-host docs for what the shim looks like.

use crate::arch::atomic::{AtomicBool, Ordering};
use crate::kernel::exec::scheduler;
use crate::kernel::module::loader::MAX_MODULES_BLOB_SIZE;

/// The chip facts generated from the host TOML.
pub mod chip;

mod fs;

mod object;

mod namespace;

mod stream_time;

mod hal;

// The module host: every loader-resolved module is a wasm payload,
// instantiated as its own wasm instance through the host.
mod module_host;

// ── Host imports ─────────────────────────────────────────────────────
//
// The host (browser shim, wasmtime shim, edge runtime) provides these
// functions. They are the kernel-uniform surface from
// `wasm_platform.md` §6 plus the WASM-specific module-instantiation
// imports. A browser surface is a module (`modules/platform/wasm/`) that
// imports its own host binding; the kernel imports none of them.

extern "C" {
    /// Emit a log line at `level` (0=trace, 1=debug, 2=info, 3=warn,
    /// 4=error). `ptr`/`len` is a UTF-8 slice in this module's linear
    /// memory.
    fn host_log(level: u32, ptr: *const u8, len: usize);

    /// Terminal panic. Hosts should surface the message and stop
    /// driving `kernel_step`.
    #[cfg(target_arch = "wasm32")]
    fn host_panic(ptr: *const u8, len: usize) -> !;

    /// Instantiate a WASM module from `bytes_ptr[..bytes_len]`, the module
    /// named `name_ptr[..name_len]` (its image name, UTF-8).
    /// Returns a non-negative module handle on success, negative
    /// answer on failure.
    ///
    /// The host wires the PIC syscall surface by name
    /// (`env.channel_read`, `channel_write`, `channel_poll`,
    /// `provider_open`, `provider_call`, `provider_query`,
    /// `provider_close`) into the import object at instantiation, and
    /// every other `env.host_*` import the module declares from the host
    /// binding registered under the module's name, bound to the module's
    /// own memory; a module importing a function its binding lacks is
    /// refused. Heap functions live module-side and are not imported.
    /// See `wasm_platform.md` §6 for the contract.
    fn host_instantiate_module(
        bytes_ptr: *const u8,
        bytes_len: usize,
        name_ptr: *const u8,
        name_len: usize,
    ) -> i32;

    /// Invoke an export of an instantiated module by name.
    /// `args_ptr[..args_len]` is a packed sequence of i32 LE values
    /// (one per parameter). The host writes the i32 return value as
    /// 4 bytes LE into `ret_ptr[..ret_cap]` and returns the number
    /// of bytes written, or negative answer.
    fn host_invoke_module(
        handle: i32,
        export_name_ptr: *const u8,
        export_name_len: usize,
        args_ptr: *const u8,
        args_len: usize,
        ret_ptr: *mut u8,
        ret_cap: usize,
    ) -> i32;

    /// Free the module instance identified by `handle`. Subsequent
    /// `host_invoke_module` calls with the same handle return an
    /// error.
    fn host_destroy_module(handle: i32) -> i32;

    /// Call the provider dispatch of the module instance `module` on a
    /// consumer's behalf: the host copies `arg[..arg_len]` and
    /// `data[..data_len]` (kernel memory) into the module's dispatch scratch,
    /// invokes its `module_provider_dispatch_wasm(handle, opcode, ...)`, and
    /// copies both spans back whole. Answers the dispatch's result, or a
    /// negative answer when the module has no dispatch or no scratch.
    fn host_dispatch_module(
        module: i32,
        handle: i32,
        opcode: u32,
        arg: *mut u8,
        arg_len: usize,
        data: *mut u8,
        data_len: usize,
    ) -> i32;
}

// ── Log forwarding ───────────────────────────────────────────────────
//
// The kernel's records, module `LOG_WRITE` lines included, go to
// `host_log`, so the browser shim (or any host) sees them alongside the
// kernel's direct `log_str` output.

/// The wasm log sink: the record's text to `host_log`, at the host's level
/// numbering (4 error … 0 trace).
fn wasm_log_sink(
    level: crate::kernel::sys::log::Level,
    _target: &str,
    args: core::fmt::Arguments<'_>,
) {
    use crate::kernel::sys::log::Level;
    let host_level = match level {
        Level::Error => 4u32,
        Level::Warn => 3,
        Level::Info => 2,
        Level::Debug => 1,
        Level::Trace => 0,
    };
    let line = crate::kernel::sys::log::Line::<256>::format(args, 0);
    log_str(host_level, line.as_bytes());
}

// ── Graph bookkeeping ────────────────────────────────────────────────
//
// `MODULE_COUNT` is what `kernel_module_count` reports: the module count of
// the graph `kernel_init` built (0 for a kernel with no bundled graph).
static mut MODULE_COUNT: usize = 0;

// ── Module host ─────────────────────────────────────────────────────

use crate::kernel::exec::scheduler::native;

/// Bytes the bundle tool wrote into the modules and config blobs: zero for
/// an unbundled kernel (bare `firmware.wasm`).
fn embedded_lens() -> (usize, usize) {
    // SAFETY: volatile reads of the 'static placeholders the bundle tool
    // rewrites in place.
    unsafe {
        (
            core::ptr::read_volatile(&EMBEDDED_MODULES_BLOB.used_len) as usize,
            core::ptr::read_volatile(&EMBEDDED_CONFIG_BLOB.used_len) as usize,
        )
    }
}

/// Install the embedded config and modules blobs and build the graph they
/// compose: every module resolves in the loader (a wasm payload, through
/// the module host), or the graph is refused.
///
/// The module count; 0 for an unbundled kernel or a refused graph.
///
/// # Safety
/// Single-threaded wasm boot, once, before the first `kernel_step`.
unsafe fn load_embedded_modules() -> usize {
    let (modules_used, config_used) = embedded_lens();
    if modules_used == 0 || config_used == 0 {
        return 0;
    }

    // Length-aware: `config_used` is the actual content size inside the
    // statically-allocated CONFIG_BLOB_CAPACITY-sized array. Bounded slice
    // construction makes the parser reject any section that overruns it.
    // SAFETY: `config_used` bytes of the 'static config placeholder.
    let cfg_slice =
        unsafe { core::slice::from_raw_parts(EMBEDDED_CONFIG_BLOB.data.as_ptr(), config_used) };
    let mod_ptr = EMBEDDED_MODULES_BLOB.data.as_ptr();
    // SAFETY: both blobs are 'static and outlive the graph built from them.
    let populated =
        unsafe { scheduler::populate_static_state_with_len(cfg_slice, mod_ptr, modules_used) };
    if let Err(msg) = populated {
        log_str(4, b"[wasm-kernel] populate_static_state failed:");
        log_str(4, msg.as_bytes());
        return 0;
    }
    match scheduler::build_graph() {
        Ok(n) => n,
        Err(rc) => {
            log_fmt2(
                4,
                "[wasm-kernel] graph refused rc=",
                rc as i64 as u64,
                "",
                0,
            );
            0
        }
    }
}

/// Host calls this once after instantiation. Returns 0 on success,
/// negative answer on failure.
#[no_mangle]
pub extern "C" fn kernel_init() -> i32 {
    log_str(2, b"[wasm-kernel] init");

    // The kernel's records, module `LOG_WRITE` lines included, reach the
    // browser console through `host_log`.
    crate::kernel::sys::log::set_sink(wasm_log_sink);

    // Register the WASM HAL ops table and bring up the SyscallTable +
    // built-in provider dispatchers (CHANNEL, TIMER, EVENT, BUFFER, …).
    // WASM is single-threaded with no flash / interrupts / step-guard
    // hardware, so most HAL ops are no-ops; time + crypto bridge to
    // host imports.
    crate::kernel::boot(&hal::WASM_HAL_OPS);
    // The node's plan state, owned here for the run.
    crate::kernel::workload::owner_plan::install({
        static mut PLANS: crate::kernel::workload::owner_plan::PlanStore =
            crate::kernel::workload::owner_plan::PlanStore::new();
        // SAFETY: boot, once, on the boot core: the one reference to it.
        unsafe { &mut *core::ptr::addr_of_mut!(PLANS) }
    });

    // The host every loader-resolved module (a wasm payload) instantiates
    // through: every module of a graph is one.
    native::set_loaded_module_host(Some(&module_host::WASM_MODULE_HOST));
    crate::kernel::module::provider::set_hosted_dispatch(Some(module_host::dispatch));

    // Build the graph the embedded blobs (rewritten in-place by the
    // bundle tool when building a `<config>.wasm`) compose. A bare
    // `firmware.wasm` carries none: it says so and idles.
    let (modules_used, config_used) = embedded_lens();
    if modules_used == 0 || config_used == 0 {
        log_str(2, b"[wasm-kernel] no bundled graph; idle");
    } else {
        // SAFETY: single-threaded wasm boot; runs once at init.
        let module_count = unsafe { load_embedded_modules() };
        // SAFETY: MODULE_COUNT mutated once at boot, single-threaded wasm.
        unsafe {
            MODULE_COUNT = module_count;
        }
        if module_count > 0 {
            log_fmt2(
                2,
                "[wasm-kernel] loaded ",
                module_count as u64,
                " bundled modules",
                0,
            );
            scheduler::log_arena_usage();
        }
    }

    0
}

/// The last pass found every module of the graph done.
static ENDED: AtomicBool = AtomicBool::new(false);

/// The step the host's timer counts a wait in, µs: whole milliseconds, a
/// part of one dropped.
const HOST_TIMER_STEP_US: u32 = 1000;

/// Drive one scheduler pass and sleep (`kernel::power`). Returns how long
/// the host may wait before the next call, µs: 0 while work is pending (a
/// module still bursting, a wake latched or rung, a window open),
/// `u32::MAX` when the selected state has no clock (`event_wait`: only a
/// host event ends it), else the time to the state's wake (`timed_wait`),
/// or to the opening of the window it waits for where that is later. It is
/// never 0 with nothing due, which the host would answer by polling. The
/// host ends a wait early when it hands a module something
/// (`kernel_host_event`) and when the kernel rings it
/// (`host_wake_scheduler`).
///
/// Uses the one pass engine (`pass::tick_all`), as RP and the process hosts do, so
/// execution order, every `StepOutcome` (including `Burst`'s cap and
/// `Ready` propagation), fault transitions, windows and diagnostics are
/// identical across platforms.
#[no_mangle]
pub extern "C" fn kernel_step() -> u32 {
    // The wait the last call asked for has ended: the rung word names a
    // ring, otherwise the wake time came (or the host called early).
    crate::kernel::power::resumed(0, crate::kernel::power::Woke::Deferred);
    let pass = scheduler::pass::tick_all();
    ENDED.store(
        pass.result == scheduler::StepResult::Done,
        Ordering::Relaxed,
    );
    crate::kernel::power::stats::flush_records(0);
    if pass.burst || crate::kernel::ipc::event::wake_pending_nonzero() {
        return 0;
    }
    let now = crate::kernel::sys::hal::now_micros();
    let quiet = scheduler::pass::quiet_statement(&pass, now);
    crate::kernel::power::sleep(0, &quiet);
    // Rung before it could sleep: the next pass runs at once.
    crate::kernel::power::deferred(0).map_or(0, |d| d.wait_us(&quiet, now, HOST_TIMER_STEP_US))
}

/// Whether the last `kernel_step` found the graph over: every module of it
/// done, so no step will do anything again. 1 or 0.
#[no_mangle]
pub extern "C" fn kernel_ended() -> u32 {
    u32::from(ENDED.load(Ordering::Relaxed))
}

/// The state the last `kernel_step` slept in, as an index of the target's
/// ladder (`timed_wait` 0, `event_wait` 1); `u32::MAX` when it did not
/// sleep.
#[no_mangle]
pub extern "C" fn kernel_sleep_state() -> u32 {
    crate::kernel::power::deferred(0).map_or(u32::MAX, |d| u32::from(d.state))
}

/// Where the kernel's power counts are: a record of little-endian `u32`s,
/// `[passes, state_count, reason_count, sleeps[state_count],
/// wakes[reason_count]]`, counted since boot and wrapping, filled on each
/// call. Per state, the sleeps entered in it; per wake reason
/// (`deadline, source, doorbell, imposed, early`), the wakes.
#[no_mangle]
pub extern "C" fn kernel_power_counts() -> u32 {
    crate::kernel::power::stats::counts_record() as u32
}

/// The host queued something for module `module_index` (input records,
/// socket or fetch data, a decode or GPU completion, a frame, a change in
/// the audio lead): latch its wake so the next pass steps it, and mark the
/// sleep it ends as its. The host then ends its pump's wait. An index past
/// the graph is ignored.
#[no_mangle]
pub extern "C" fn kernel_host_event(module_index: u32) {
    if crate::kernel::ipc::event::latch_module_wake(module_index as usize) {
        crate::kernel::power::wake_for(module_index as usize);
    }
}

/// The page's surface `surface` became `visibility` (0 focused, 1 visible,
/// 2 hidden): the node's operating state follows its policy's `Seen` and
/// `Hidden`. The host reports each change and once at boot; a value past
/// hidden is ignored.
#[no_mangle]
pub extern "C" fn kernel_surface_visibility(surface: u32, visibility: u32) {
    let Some(v) = u8::try_from(visibility)
        .ok()
        .and_then(fluxor_contracts::policy::Visibility::from_u8)
    else {
        return;
    };
    crate::kernel::power::policy::surface_visibility(surface as usize, v);
}

/// Audio sink `module_index` began (`on` nonzero) or stopped carrying
/// audible sound: the modules of its group with the `audio` background
/// policy run in a background state only while it does.
#[no_mangle]
pub extern "C" fn kernel_audio_audible(module_index: u32, on: u32) {
    crate::kernel::power::policy::audible(module_index as usize, on != 0);
}

/// The node's operating state and how many times it was entered:
/// `state | epoch << 8`.
#[no_mangle]
pub extern "C" fn kernel_operating_state() -> u32 {
    crate::kernel::power::policy::current()
}

/// The module the kernel is stepping, instantiating or serving a provider
/// call for, as the index `kernel_host_event` takes; `u32::MAX` in kernel
/// context. The host reads it when it opens something on a module's behalf,
/// to know whom its completion wakes.
#[no_mangle]
pub extern "C" fn kernel_current_module() -> u32 {
    let idx = scheduler::current_module_index();
    if idx < scheduler::committed_module_slots() {
        idx as u32
    } else {
        u32::MAX
    }
}

/// Number of modules currently registered with the scheduler.
#[no_mangle]
pub extern "C" fn kernel_module_count() -> u32 {
    // SAFETY: MODULE_COUNT single-threaded wasm global.
    unsafe { MODULE_COUNT as u32 }
}

// ── Embedded blobs (modules.bin + config.bin) ────────────────────────
//
// The kernel's wasm binary carries two placeholder regions that the
// bundle tool rewrites in-place: one for `modules.bin`, one for
// `config.bin`. Each placeholder is a `#[no_mangle] pub static`
// struct laid out as:
//
//   [0..16]   magic — 16-byte ASCII sentinel; the bundle tool grep's
//             the wasm binary for this exact pattern to locate the
//             struct in the data section.
//   [16..20]  capacity — u32 LE; the byte capacity of `data`. Set by
//             the kernel build at compile time. The bundle tool
//             verifies its blob fits.
//   [20..24]  used_len — u32 LE; the byte length actually written.
//             Zero in the placeholder; bundle tool overwrites with
//             the real length.
//   [24..32]  reserved — eight bytes for future use; zero today.
//   [32..N]   data — capacity bytes of payload. Initially zero; bundle
//             tool overwrites the first `used_len` bytes with the real
//             blob.
//
// Reads of `used_len` go through `ptr::read_volatile` so the Rust
// optimizer cannot constant-fold them to zero based on the static
// initializer (the language treats `static` as immutable; the bundle
// tool's overwrite is invisible at compile time).
//
// A placeholder's size is the kernel `.wasm`'s too: the bytes are emitted
// into its data section verbatim.

const MODULES_BLOB_MAGIC: [u8; 16] = *b"FLUXOR_MOD_BLOB\0";
const CONFIG_BLOB_MAGIC: [u8; 16] = *b"FLUXOR_CFG_BLOB\0";

/// Total placeholder size for `modules.bin`, including the 32-byte
/// header. What has to fit is a browser application, by its modules' sizes:
/// a browser chrome with a page in it and the document compiler take
/// 2.1 MiB; with a loader, HTTP and image decoding 2.2 MiB; with a script
/// engine and its compiler 3.1 MiB; with accessibility, audio and Markdown
/// 3.5 MiB. The room costs every bundle the same whatever its graph uses:
/// bytes of the kernel `.wasm`'s data section, zeros that compress away in
/// transfer, and memory in every page. The bundle tool refuses a table that
/// does not fit, naming both sizes.
const MODULES_BLOB_TOTAL: usize = 4 * 1024 * 1024;
const MODULES_BLOB_CAPACITY: usize = MODULES_BLOB_TOTAL - 32;

const _: () = assert!(
    MODULES_BLOB_CAPACITY <= MAX_MODULES_BLOB_SIZE,
    "the loader takes every table the placeholder holds"
);

/// Total placeholder size for `config.bin`, including the 32-byte
/// header. Configs are normally a few KiB; 32 KiB is generous.
const CONFIG_BLOB_TOTAL: usize = 32 * 1024;
const CONFIG_BLOB_CAPACITY: usize = CONFIG_BLOB_TOTAL - 32;

#[repr(C)]
pub struct ModulesBlob {
    pub magic: [u8; 16],
    pub capacity: u32,
    pub used_len: u32,
    pub reserved: [u8; 8],
    pub data: [u8; MODULES_BLOB_CAPACITY],
}

#[repr(C)]
pub struct ConfigBlob {
    pub magic: [u8; 16],
    pub capacity: u32,
    pub used_len: u32,
    pub reserved: [u8; 8],
    pub data: [u8; CONFIG_BLOB_CAPACITY],
}

#[no_mangle]
pub static EMBEDDED_MODULES_BLOB: ModulesBlob = ModulesBlob {
    magic: MODULES_BLOB_MAGIC,
    capacity: MODULES_BLOB_CAPACITY as u32,
    used_len: 0,
    reserved: [0u8; 8],
    data: [0u8; MODULES_BLOB_CAPACITY],
};

#[no_mangle]
pub static EMBEDDED_CONFIG_BLOB: ConfigBlob = ConfigBlob {
    magic: CONFIG_BLOB_MAGIC,
    capacity: CONFIG_BLOB_CAPACITY as u32,
    used_len: 0,
    reserved: [0u8; 8],
    data: [0u8; CONFIG_BLOB_CAPACITY],
};

/// Linear-memory address of the first byte of the modules-blob payload
/// (i.e. `data[0]`, after the 32-byte header).
#[no_mangle]
pub extern "C" fn kernel_modules_blob_offset() -> u32 {
    EMBEDDED_MODULES_BLOB.data.as_ptr() as u32
}

/// Number of bytes the bundle tool wrote into the modules blob.
/// Returns 0 for an unbundled kernel (bare `firmware.wasm`).
#[no_mangle]
pub extern "C" fn kernel_modules_blob_len() -> u32 {
    // SAFETY: EMBEDDED_MODULES_BLOB.used_len is a `u32` field in a 'static
    // placeholder rewritten in-place by the bundle tool; volatile read.
    unsafe { core::ptr::read_volatile(&EMBEDDED_MODULES_BLOB.used_len) }
}

/// Maximum bytes the modules blob can hold (excludes header).
#[no_mangle]
pub extern "C" fn kernel_modules_blob_capacity() -> u32 {
    EMBEDDED_MODULES_BLOB.capacity
}

/// Linear-memory address of the first byte of the config-blob payload.
#[no_mangle]
pub extern "C" fn kernel_config_blob_offset() -> u32 {
    EMBEDDED_CONFIG_BLOB.data.as_ptr() as u32
}

/// Number of bytes the bundle tool wrote into the config blob.
#[no_mangle]
pub extern "C" fn kernel_config_blob_len() -> u32 {
    // SAFETY: EMBEDDED_CONFIG_BLOB.used_len is a `u32` field in a 'static
    // placeholder rewritten in-place by the bundle tool; volatile read.
    unsafe { core::ptr::read_volatile(&EMBEDDED_CONFIG_BLOB.used_len) }
}

/// Maximum bytes the config blob can hold (excludes header).
#[no_mangle]
pub extern "C" fn kernel_config_blob_capacity() -> u32 {
    EMBEDDED_CONFIG_BLOB.capacity
}

// ── Panic handler ────────────────────────────────────────────────────

#[cfg(target_arch = "wasm32")]
#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    // The panic's location: file:line finds the site without the fmt
    // machinery the payload would need.
    let mut buf = [0u8; 160];
    let mut pos = 0usize;
    pos = append_str(&mut buf, pos, b"[wasm-kernel] panic at ");
    if let Some(loc) = info.location() {
        let file = loc.file().as_bytes();
        let tail = if file.len() > 80 {
            &file[file.len() - 80..]
        } else {
            file
        };
        pos = append_str(&mut buf, pos, tail);
        pos = append_str(&mut buf, pos, b":");
        pos = append_u64(&mut buf, pos, loc.line() as u64);
    }
    // SAFETY: wasm imports; we pass a stack buffer and its length.
    unsafe {
        host_log(4, buf.as_ptr(), pos);
        host_panic(buf.as_ptr(), pos)
    }
}

// ── Helpers ──────────────────────────────────────────────────────────

fn log_str(level: u32, msg: &[u8]) {
    // SAFETY: wasm import; pass the message pointer + length.
    unsafe {
        host_log(level, msg.as_ptr(), msg.len());
    }
}

pub(crate) fn log_fmt2(level: u32, label_a: &str, value_a: u64, label_b: &str, value_b: u64) {
    let mut buf = [0u8; 128];
    let mut pos = 0usize;
    pos = append_str(&mut buf, pos, label_a.as_bytes());
    pos = append_u64(&mut buf, pos, value_a);
    pos = append_str(&mut buf, pos, label_b.as_bytes());
    pos = append_u64(&mut buf, pos, value_b);
    // SAFETY: wasm import; pass the formatted buffer pointer + populated length.
    unsafe {
        host_log(level, buf.as_ptr(), pos);
    }
}

fn append_str(buf: &mut [u8], mut pos: usize, s: &[u8]) -> usize {
    for &b in s {
        if pos < buf.len() {
            buf[pos] = b;
            pos += 1;
        }
    }
    pos
}

fn append_u64(buf: &mut [u8], mut pos: usize, value: u64) -> usize {
    let mut tmp = [0u8; 20];
    let mut tlen = 0usize;
    let mut v = value;
    if v == 0 {
        tmp[0] = b'0';
        tlen = 1;
    } else {
        while v > 0 && tlen < tmp.len() {
            tmp[tlen] = b'0' + (v % 10) as u8;
            v /= 10;
            tlen += 1;
        }
    }
    while tlen > 0 && pos < buf.len() {
        tlen -= 1;
        buf[pos] = tmp[tlen];
        pos += 1;
    }
    pos
}

// ── Syscall exports for child wasm modules ──────────────────────────
//
// Bundled wasm modules instantiated via `host_instantiate_module`
// import their syscall surface (channel_read, channel_write,
// provider_call, etc.) as `extern "C"` wasm imports. The browser /
// wasmtime / edge host shim wires those imports to JS callbacks that
// in turn invoke these kernel exports via the kernel's own
// `WebAssembly.Instance`.
//
// **Memory translation.** Each child module has its own
// `WebAssembly.Memory`. A pointer like `buf: *const u8` passed from
// the child to a syscall is meaningless in the kernel's memory. The
// host bridge is responsible for copying bytes between the child's
// memory and the kernel's at every cross-boundary call (read on the
// way in, write on the way back for output buffers). These exports
// take pointers into the **kernel's** linear memory; the bridge
// allocates a kernel-side scratch via `kernel_heap_alloc`, copies
// into it, calls the export, then copies any output back to the
// child.
//
// `kernel_heap_alloc` / `kernel_heap_free` are the bridge's
// allocator. Modules' own `heap_alloc` / `heap_free` (wired below)
// allocate from each module's per-module arena via the kernel's
// scheduler. The bridge's scratch buffers are short-lived and use
// the kernel's main heap.
//
// # Safety (applies to every export below)
//
// The wasm module's host bridge calls these. All pointer arguments
// must be in the kernel's linear memory (the host shim is
// responsible for allocating kernel scratch via `kernel_heap_alloc`
// and copying child-memory bytes there before calling). `len` must
// not exceed the allocated scratch. The kernel-internal handlers
// these delegate to validate handles and capability gates and
// return negative answer on bad input — they never trust the caller.

/// Channel read. The bridge supplies a kernel-memory `buf`; if data
/// is read, the bridge copies it back into the child's memory after.
///
/// # Safety
/// `buf` must be valid for writes of `len` bytes in the kernel's linear
/// memory.
#[no_mangle]
pub unsafe extern "C" fn channel_read(handle: i32, buf: *mut u8, len: usize) -> i32 {
    let table = crate::kernel::module::syscalls::get_syscall_table();
    (table.channel_read)(handle, buf, len)
}

/// Channel write. Bridge has copied the child's payload into a kernel
/// scratch at `data` before calling.
///
/// # Safety
/// `data` must be valid for reads of `len` bytes in the kernel's linear
/// memory.
#[no_mangle]
pub unsafe extern "C" fn channel_write(handle: i32, data: *const u8, len: usize) -> i32 {
    let table = crate::kernel::module::syscalls::get_syscall_table();
    (table.channel_write)(handle, data, len)
}

/// The stepping module panicked at `file[..len]:line:col` (its own panic
/// handler, through the host bridge's `module_panic`, before it traps): the
/// site is recorded for the scheduler, which takes the trap the host
/// catches next as the module's `PANIC` fault under its policy. `file` is
/// kernel memory the bridge staged the module's path into; null or empty
/// for a panic without a location.
///
/// # Safety
/// Called by the host bridge only, with the calling module set current by
/// `set_current_module`; `file` is valid for reads of `len` bytes, or null.
#[no_mangle]
pub unsafe extern "C" fn kernel_module_panic(file: *const u8, len: usize, line: u32, col: u32) {
    use crate::kernel::exec::step_guard::{self, PanicSite};
    let path = if file.is_null() || len == 0 {
        ""
    } else {
        // SAFETY: the bridge staged `len` bytes at `file`.
        core::str::from_utf8(unsafe { core::slice::from_raw_parts(file, len) }).unwrap_or("")
    };
    let site = if path.is_empty() {
        PanicSite::NONE
    } else {
        PanicSite::new(path, line, col)
    };
    step_guard::record_panic(scheduler::current_module_index(), site);
}

/// Channel poll: the `events` of `handle` that are ready.
///
/// # Safety
/// Called by the host bridge only, with the calling module set current by
/// `set_current_module`.
#[no_mangle]
pub unsafe extern "C" fn channel_poll(handle: i32, events: u32) -> i32 {
    let table = crate::kernel::module::syscalls::get_syscall_table();
    (table.channel_poll)(handle, events)
}

/// Channel peek. Bridge supplies a kernel-memory `buf`; the bridge
/// copies bytes back into the child's memory if peek succeeded.
///
/// # Safety
/// `buf` must be valid for writes of `len` bytes in the kernel's linear
/// memory.
#[no_mangle]
pub unsafe extern "C" fn channel_peek(handle: i32, buf: *mut u8, len: usize) -> i32 {
    let table = crate::kernel::module::syscalls::get_syscall_table();
    (table.channel_peek)(handle, buf, len)
}

/// Channel discard: consume `len` bytes whole or none; no buffer crosses
/// the bridge.
///
/// # Safety
/// Called by the host bridge only, with the calling module set current by
/// `set_current_module`.
#[no_mangle]
pub unsafe extern "C" fn channel_discard(handle: i32, len: usize) -> i32 {
    let table = crate::kernel::module::syscalls::get_syscall_table();
    (table.channel_discard)(handle, len)
}

/// Heap alloc — child-module-scoped arenas. Each instantiated module
/// has its own arena; the kernel's scheduler tracks which module is
/// the current caller via `set_current_module` (called by the bridge
/// before each syscall) and routes `heap_alloc` to that arena.
///
/// # Safety
/// Called by the host bridge only, with the calling module set current by
/// `set_current_module`: the block comes from that module's arena.
#[no_mangle]
pub unsafe extern "C" fn heap_alloc(size: u32) -> *mut u8 {
    let table = crate::kernel::module::syscalls::get_syscall_table();
    (table.heap_alloc)(size)
}

/// Heap free: return a block of the current module's arena.
///
/// # Safety
/// `ptr` must be null or a block `heap_alloc` returned to the same module and
/// not yet freed.
#[no_mangle]
pub unsafe extern "C" fn heap_free(ptr: *mut u8) {
    let table = crate::kernel::module::syscalls::get_syscall_table();
    (table.heap_free)(ptr)
}

/// Heap realloc: resize a block of the current module's arena.
///
/// # Safety
/// `ptr` must be null or a block `heap_alloc` returned to the same module and
/// not yet freed; on success it is no longer valid.
#[no_mangle]
pub unsafe extern "C" fn heap_realloc(ptr: *mut u8, new_size: u32) -> *mut u8 {
    let table = crate::kernel::module::syscalls::get_syscall_table();
    (table.heap_realloc)(ptr, new_size)
}

/// Provider open: a handle on `contract`, opened by `open_op` with the `config` bytes.
///
/// # Safety
/// `config` must be valid for reads of `config_len` bytes in the kernel's
/// linear memory (or null with a zero length).
#[no_mangle]
pub unsafe extern "C" fn provider_open(
    contract: u32,
    open_op: u32,
    config: *const u8,
    config_len: usize,
) -> i32 {
    let table = crate::kernel::module::syscalls::get_syscall_table();
    (table.provider_open)(contract, open_op, config, config_len)
}

/// Provider call: `op` on `handle`, with an argument and a data buffer.
///
/// # Safety
/// `arg` must be valid for reads and writes of `arg_len` bytes, and `data` of
/// `data_len` bytes, in the kernel's linear memory (either null with a zero
/// length).
#[no_mangle]
pub unsafe extern "C" fn provider_call(
    handle: i32,
    op: u32,
    arg: *mut u8,
    arg_len: usize,
    data: *mut u8,
    data_len: usize,
) -> i32 {
    let table = crate::kernel::module::syscalls::get_syscall_table();
    (table.provider_call)(handle, op, arg, arg_len, data, data_len)
}

/// Provider query: `key` of `handle` into `out`.
///
/// # Safety
/// `out` must be valid for writes of `out_len` bytes in the kernel's linear
/// memory (or null with a zero length).
#[no_mangle]
pub unsafe extern "C" fn provider_query(
    handle: i32,
    key: u32,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    let table = crate::kernel::module::syscalls::get_syscall_table();
    (table.provider_query)(handle, key, out, out_len)
}

/// Provider close: release `handle`.
///
/// # Safety
/// Called by the host bridge only, with the calling module set current by
/// `set_current_module`.
#[no_mangle]
pub unsafe extern "C" fn provider_close(handle: i32) -> i32 {
    let table = crate::kernel::module::syscalls::get_syscall_table();
    (table.provider_close)(handle)
}

/// Bridge-side scratch allocator. The host shim calls this to obtain
/// a buffer in the kernel's linear memory for cross-boundary copies
/// (child memory → kernel memory on syscall entry; kernel → child on
/// output return). Returns a pointer in the kernel's memory.
///
/// # Safety
/// Called by the host shim only; the block is the shim's to release with
/// `kernel_heap_free`.
#[no_mangle]
pub unsafe extern "C" fn kernel_heap_alloc(size: u32) -> *mut u8 {
    let table = crate::kernel::module::syscalls::get_syscall_table();
    (table.heap_alloc)(size)
}

/// Release a bridge scratch buffer.
///
/// # Safety
/// `ptr` must be null or a block `kernel_heap_alloc` returned and not yet
/// freed.
#[no_mangle]
pub unsafe extern "C" fn kernel_heap_free(ptr: *mut u8) {
    let table = crate::kernel::module::syscalls::get_syscall_table();
    (table.heap_free)(ptr)
}
