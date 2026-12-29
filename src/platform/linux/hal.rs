// ============================================================================
// Monotonic clock (CLOCK_MONOTONIC, from an origin set at boot)
// ============================================================================

use crate::kernel::sys::hal::{Boot, Console, HalOps, Irq, Mem, Seal, Time};
use crate::platform::linux::param_store;
use crate::platform::linux::workload::linux_workload_dispatch;
use std::sync::{Mutex, OnceLock};

/// The instant on `CLOCK_MONOTONIC` the runtime's time counts from, in
/// microseconds: set once, first thing at boot. Every host provider is told
/// it (`clock_origin_us`), so the times a provider states are the runtime's.
static CLOCK_ORIGIN_US: OnceLock<u64> = OnceLock::new();

/// Set the runtime's clock origin to now. The first call wins.
pub(super) fn start_clock() {
    let _ = CLOCK_ORIGIN_US.set(fluxor_host_lane::clock::monotonic_us());
}

/// The runtime's clock origin on `CLOCK_MONOTONIC`, in microseconds.
pub(super) fn clock_origin_us() -> u64 {
    *CLOCK_ORIGIN_US.get_or_init(fluxor_host_lane::clock::monotonic_us)
}

fn elapsed_micros() -> u64 {
    fluxor_host_lane::clock::monotonic_us().saturating_sub(clock_origin_us())
}

// ============================================================================
// HAL implementation
// ============================================================================

fn linux_disable_interrupts() -> u32 {
    0
}
fn linux_restore_interrupts(_state: u32) {}

/// The host's calendar clock, with what `adjtimex(2)` says of its
/// synchronisation (`platform::linux::clock`).
fn linux_wall_clock() -> (u64, Option<(bool, u64)>) {
    let unix_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    (unix_ms, crate::platform::linux::clock::sync_status())
}

/// Where the Linux sealing key comes from.
///
/// `HostReadable`, and that is the honest answer rather than a placeholder.
/// Whatever source the host keeps it in (`fluxor_host_root`), anything
/// running as this user can obtain it. Sealing under it protects a stored
/// key from a compromised MODULE and from whoever copies the disk, not from
/// a compromised HOST, and the vault's custody stays `SOFTWARE` because of
/// it. A TPM behind `systemd-creds` does not change that: it binds the key
/// to the machine, and the machine still hands it to this user.
fn linux_seal_provenance() -> crate::kernel::sys::seal_provenance::SealProvenance {
    if linux_seal_key().is_some() {
        crate::kernel::sys::seal_provenance::SealProvenance::HostReadable
    } else {
        crate::kernel::sys::seal_provenance::SealProvenance::None
    }
}

/// What [`take_seal_key`] found at start, for the first ask for the key.
enum SealRoot {
    /// None, and nowhere this runtime may make one: why, and what gives it
    /// one.
    None(&'static str),
    /// None yet: a user's root would lie in this directory.
    Absent(std::path::PathBuf),
    /// A source, not yet opened.
    Found(fluxor_host_root::Found),
}

static SEAL_ROOT: Mutex<SealRoot> = Mutex::new(SealRoot::None("it was never looked for"));

/// The sealing key, opened by the first ask for it ([`linux_seal_key`]).
static SEAL_KEY: OnceLock<Option<[u8; 32]>> = OnceLock::new();

/// The environment variable the sealing key comes in.
pub(super) const SEAL_KEY_ENV: &str = fluxor_host_root::KEY_ENV;

/// Find the host's root key (`fluxor_host_root::find`) before the runtime
/// gives up its privilege and clears its environment
/// (`service::drop_privilege`). A source that is present and cannot be used
/// is the error; none is not.
pub(super) fn take_seal_key(as_root: bool) -> Result<(), String> {
    let env = |name: &str| std::env::var_os(name);
    let root = match fluxor_host_root::find(&env, as_root)? {
        Some(found) => SealRoot::Found(found),
        None if as_root => SealRoot::None(
            "a node started as root uses the one its unit gives it, and this unit gives none: \
             `LoadCredentialEncrypted=fluxor-root:<file>`",
        ),
        None => fluxor_host_root::user_dir(&env).map_or(
            SealRoot::None("neither XDG_DATA_HOME nor HOME names a directory to keep one in"),
            SealRoot::Absent,
        ),
    };
    *SEAL_ROOT.lock().unwrap_or_else(|e| e.into_inner()) = root;
    Ok(())
}

/// The user's root, made in `dir` for an applet someone is running at a
/// terminal: they are there to keep the recovery code, which is shown once.
/// Any other run goes without one, and says so through what it refuses; a
/// node never makes a root nobody has the code of.
fn make_root(dir: &std::path::Path) -> Option<Result<fluxor_host_root::Key, String>> {
    use fluxor_host_root as root;
    if !super::entry::applet_at_terminal() {
        return None;
    }
    let tool = std::ffi::OsStr::new(root::TOOL);
    let made = root::create(dir, None, tool).and_then(|code| {
        if let Some(code) = code {
            super::entry::show_recovery_code(&dir.join(root::ROOT_FILE), &code);
        }
        // Read as any run reads it, whichever process made it.
        let data = dir.parent().map(|d| d.as_os_str().to_os_string());
        root::find(
            &|n| (n == "XDG_DATA_HOME").then(|| data.clone()).flatten(),
            false,
        )?
        .ok_or_else(|| "the root key just made is gone".to_string())?
        .open(tool)
    });
    Some(made)
}

/// The sealing key, or `None` when this host keeps none. Absent rather than
/// defaulted: a built-in constant would make every fluxor install share one
/// sealing key, which is indistinguishable from not sealing while looking
/// like it seals.
///
/// Opened by the first module that asks, as it is constructed, so a graph
/// that seals nothing never opens it. A root that is there and does not
/// open ends the run: without it, what is sealed under it would read as
/// absent, and be made again under nothing.
fn linux_seal_key() -> Option<[u8; 32]> {
    *SEAL_KEY.get_or_init(|| {
        let root = core::mem::replace(
            &mut *SEAL_ROOT.lock().unwrap_or_else(|e| e.into_inner()),
            SealRoot::None("it was taken already"),
        );
        let opened = match root {
            SealRoot::None(why) => {
                crate::error!("[seal] this node has no root key: {why}");
                return None;
            }
            SealRoot::Absent(dir) => {
                let made = make_root(&dir);
                if made.is_none() {
                    crate::error!(
                        "[seal] this account has no root key ({} is not there): `fluxor vault \
                         init` makes one",
                        dir.join(fluxor_host_root::ROOT_FILE).display()
                    );
                }
                made?
            }
            SealRoot::Found(found) => {
                if found.source().lacks_recovery() {
                    crate::warn!("[seal] {}", super::entry::NO_RECOVERY);
                    super::entry::show_no_recovery();
                }
                found.open(std::ffi::OsStr::new(fluxor_host_root::TOOL))
            }
        };
        match opened {
            Ok(key) => Some(*key.bytes()),
            Err(why) => super::entry::refuse(format_args!("the host's root key: {why}")),
        }
    })
}

pub(super) fn linux_now_micros() -> u64 {
    elapsed_micros()
}

fn linux_flash_base() -> usize {
    0
}
fn linux_flash_end() -> usize {
    0
}
fn linux_apply_code_bit(addr: usize) -> usize {
    addr
}
fn linux_validate_fn_addr(addr: usize) -> bool {
    // Non-null + 4-byte aligned. Checking the address against the
    // mmap region would need the platform main to publish that base and
    // length to a static; alignment alone is the cheap catch, and it
    // catches the ABI corruption that matters — a garbage pointer.
    addr != 0 && (addr & 0x3) == 0
}
fn linux_validate_module_base(addr: usize) -> bool {
    // Module headers are 4-byte aligned in `.fmod` images.
    addr != 0 && (addr & 0x3) == 0
}
fn linux_validate_fn_in_code(addr: usize, base: usize, size: u32) -> bool {
    // A function pointer claimed by a module manifest must fall inside
    // the module's `[code_base, code_base + code_size)`. The
    // export-offset bounds check in `get_export_addr` already rejects
    // manifests that claim out-of-range offsets; this is the
    // platform-side belt-and-braces check.
    if base == 0 || size == 0 {
        return false;
    }
    let end = base.saturating_add(size as usize);
    addr >= base && addr < end
}

/// Code-region page-permission flip, for update images and workload packs:
/// RW while bytes land, RX once committed (W^X — a
/// staged region is only ever writable OR executable). `region` must start
/// a host page, and the caller owns its buffer out to the end of the last
/// page `region` reaches: the range is rounded up, never down, so no change
/// reaches a neighbour before it. A region that does not start a page is
/// refused rather than rounded onto a neighbour.
fn linux_code_region_protect(region: &mut [u8], executable: bool) -> bool {
    // SAFETY: sysconf on a valid selector.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if page <= 0 {
        return false;
    }
    let page = page as usize;
    let start = region.as_mut_ptr() as usize;
    if !start.is_multiple_of(page) {
        crate::error!(
            "[ota] stage protect: base {start:#x} is not aligned to the host's {page}-byte page"
        );
        return false;
    }
    let end = (start + region.len() + page - 1) & !(page - 1);
    let prot = if executable {
        libc::PROT_READ | libc::PROT_EXEC
    } else {
        libc::PROT_READ | libc::PROT_WRITE
    };
    // SAFETY: whole-page range over the static staging buffer; mprotect
    // on BSS pages is well-defined.
    unsafe { libc::mprotect(start as *mut libc::c_void, end - start, prot) == 0 }
}
fn linux_pic_barrier() {}

fn linux_read_cycle_count() -> u32 {
    elapsed_micros() as u32
}

/// The handles this platform's provider tables can hand modules at once.
fn linux_handle_slots() -> usize {
    crate::platform::linux::providers::handle_slots()
}

fn linux_init_providers() {
    // `--state-dir` first: this instance's own state directory, locked
    // for the runtime's life. One another live runtime holds stops the
    // runtime here, before it touches anything host-global. (The instance
    // tag and the host registry are the network provider's.)
    if let Err(e) = crate::platform::linux::state_dir::lock_state_dir() {
        crate::error!("{e}");
        std::process::exit(1);
    }
    // The host filesystem, for the node alone: a workload reaches node
    // storage through the node graph's workload `fs` layer (`owner_fs`), which
    // roots it and reaches this provider in its own frame. The dispatcher
    // also answers `contracts::fence::QUERY_OP`, surfacing the per-handle
    // fence through `provider_query(handle, query_key::LAST_FENCE, …)`.
    use crate::kernel::module::provider;
    use crate::kernel::module::provider::contract as dev_class;
    // Beneath the mount root and the volume roots it refuses: those files
    // are the volume provider's (`volume_paths`).
    provider::register_node_only(
        dev_class::FS,
        crate::platform::linux::volume_paths::node_fs_dispatch,
    );
    provider::register_platform_handle_slots(linux_handle_slots);
    // The isolated-workload surface's platform default: the kernel's graph
    // backend, as on every target. Workloads as host processes are the
    // workload provider's (`linux_workload`, a host provider of the graph),
    // bound by the name `host`. Gated by the `workload.create` grant.
    provider::register(dev_class::WORKLOAD, linux_workload_dispatch);
    // What an owner holds of the host through this library's providers
    // (files, node commands) goes with the owner: this provider hears every
    // release.
    provider::observe_owner_release(dev_class::WORKLOAD);
    // The commands the node runs itself, confined (`host_process.exec`).
    provider::register(
        dev_class::HOST_PROCESS,
        crate::platform::linux::workload::host_process_dispatch,
    );
    // Host mounts and the volumes' files are the volume provider's
    // (`linux_volume`, a host provider of the graph), never this process's.
}
/// Platform-specific per-module cleanup for Linux host.
///
/// **Intentional no-op.** The Linux runtime relies on:
///   * The kernel-generic `syscalls::release_module_handles` which
///     already releases events, fd-based timers, and module-registered
///     provider handles (all of which record `owner_module`).
///   * Process-exit cleanup for `mmap`'d module images — the kernel
///     holds module code for the lifetime of the process.
///   * `provider::reset_handle_tracking` from `prepare_graph` on
///     each reconfigure, which strips any provider handles a
///     finalised module might have leaked.
///
/// A module's mapped code stays mapped until the process exits: the runtime
/// keeps no per-module mapping to unmap sooner.
fn linux_release_module_handles(_module_idx: crate::kernel::exec::scheduler::ModuleId) {
    // Generic kernel cleanup in `syscalls::release_module_handles`
    // covers event/timer/provider resources; Linux mmap mappings
    // live for the process.
}

/// The params a module is handed: compiled params in place unless it has
/// provisioned params or the parameter store holds an override for it
/// (`param_store::merged_params`).
fn linux_runtime_params(module_id: u16, compiled: &[u8]) -> crate::kernel::sys::hal::RuntimeParams {
    param_store::merged_params(module_id, compiled)
}

pub(super) static LINUX_HAL_OPS: HalOps = HalOps {
    irq: Irq {
        disable: linux_disable_interrupts,
        restore: linux_restore_interrupts,
        bind: |_, _, _, _| crate::kernel::sys::answer::UNKNOWN_OP,
        unbind: |_| 0,
        mask: |_, _| {},
        isr_frame: crate::kernel::exec::interrupt::direct,
        ring_line: None,
        in_handler: None,
    },
    time: Time {
        now_micros: linux_now_micros,
        read_cycle_count: linux_read_cycle_count,
        wall: Some(linux_wall_clock),
    },
    power: crate::kernel::sys::hal::Power {
        enter: super::power::enter,
        ring: super::power::ring,
        block_of: None,
        irq_block: None,
        set_point: None,
        inputs: crate::kernel::config::facts::POWER_INPUTS,
        arm_input: None,
    },
    mem: Mem {
        flash_base: linux_flash_base,
        flash_end: linux_flash_end,
        apply_code_bit: linux_apply_code_bit,
        validate_fn_addr: linux_validate_fn_addr,
        validate_module_base: linux_validate_module_base,
        validate_fn_in_code: linux_validate_fn_in_code,
        code_region_protect: linux_code_region_protect,
        pic_barrier: linux_pic_barrier,
        csprng_fill: linux_csprng_fill,
        report_map: None,
        raw_noise: None,
        #[cfg(target_arch = "aarch64")]
        spin_backoff: linux_yield,
        #[cfg(not(target_arch = "aarch64"))]
        spin_backoff: || {},
        ram_copy: None,
    },
    seal: Seal {
        provenance: linux_seal_provenance,
        key: linux_seal_key,
        signing_root: crate::kernel::security::root::image_root,
    },
    // Host serial sink = stderr (fd 2), unbuffered so framed telemetry bytes
    // land verbatim for a capture tool. Binary-safe (no UTF-8 filtering).
    console: Console {
        // SAFETY: a write(2) of a live slice to fd 2.
        serial_write: |b| unsafe {
            let n = libc::write(2, b.as_ptr() as *const libc::c_void, b.len());
            if n < 0 {
                0
            } else {
                n as usize
            }
        },
    },
    boot: Boot {
        init_providers: linux_init_providers,
        release_module_handles: linux_release_module_handles,
        module_wakes: super::wait::wakes,
        runtime_params: linux_runtime_params,
        firmware_image: None,
        graph_slot: None,
        record_sector: None,
        check_hardware: None,
        plan_tables: hal_plan_tables,
        admitted_slots: None,
        flash_layout: None,
        ethernet_mac: None,
    },
    // Modules step on a host thread, which nothing interrupts and whose
    // stack the operating system guards.
    guard: None,
    smp: None,
    protection: None,
    metal_device: None,
    host_provider: Some(&super::host_lane::HOST_PROVIDER),
    step_seam: Some(super::trap::guarded),
    host_memory: Some(&crate::kernel::sys::hal::HostMemory {
        map_zone: super::process::map_zone,
        release_to_zero: super::process::release_to_zero,
    }),
};

fn linux_csprng_fill(buf: &mut [u8]) -> i32 {
    if fluxor_host_lane::fill_random(buf) {
        crate::kernel::sys::answer::OK
    } else {
        crate::kernel::sys::answer::IO_FAILED
    }
}

// ============================================================================

/// [`crate::kernel::sys::hal::Boot::plan_tables`]: this platform's plan.
///
/// # Safety
/// As `chip::plan_tables`.
unsafe fn hal_plan_tables(
    size: crate::kernel::sys::hal::TableSizing<'_>,
) -> Result<(), crate::kernel::sys::resource_ledger::Refused> {
    // SAFETY: the caller's contract, forwarded.
    unsafe { super::chip::plan_tables(size) }
}

/// A spin's pause: aarch64 `YIELD`, a hint, side-effect-free at any
/// privilege level.
#[cfg(target_arch = "aarch64")]
fn linux_yield() {
    // SAFETY: as above.
    unsafe { core::arch::asm!("yield", options(nomem, nostack)) };
}
