//! The `fluxor-linux` process: the command line, the boot sequence and the
//! step loop. Loads PIC `.fmod` modules by mmap and runs the same scheduler
//! and graph model as the embedded targets, on one thread, sleeping between
//! ticks.
//!
//! The kernel's tables are read on this process's scheduler thread alone
//! (`kernel::mem::table`'s `Table::reserve` relies on it): every module step,
//! and every syscall and provider call a module makes, runs there, and a
//! rebuild is taken there between passes. Every other thread exchanges with
//! the scheduler through state of its own and never reads a kernel table:
//!
//! - log records reach the owner-attribution tee, which reads the module
//!   owner table only on the scheduler thread (`SCHED_TID`) and returns
//!   before it on any other;
//! - the stop-signal handler (`stop.rs`) stores atomics, or restores the
//!   terminal and re-raises; it reads no kernel table.
//!
//! Before any of that, the process starts its spawner (`spawner.rs`): a
//! sealed copy of this binary, re-executed with the command line, which
//! reads the operator's policy and the node image itself and is the only
//! starter of host providers. The runtime maps the image bytes the spawner
//! hands it, so both see one image, and ends if the spawner does. Then,
//! still one thread, the runtime gives up its host privilege for good
//! (`service.rs`): the service identity, no capability, `no_new_privs`,
//! securebits locked, no secret in its environment.
//!
//! Usage: `fluxor-linux --image node.img`

#![allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "the runtime's command line and its refusals are the process's own stdout/stderr output"
)]

use crate::platform::linux::flags;
use crate::platform::linux::hal::linux_install_wake_thread;
use crate::platform::linux::hal::start_clock;
use crate::platform::linux::hal::LINUX_HAL_OPS;
use crate::platform::linux::owner_log_tee::enable_owner_log_attribution;
use crate::platform::linux::owner_log_tee::flush_owner_rings;
use crate::platform::linux::owner_log_tee::install_owner_log_tee;
use crate::platform::linux::owner_log_tee::register_scheduler_thread;
use crate::platform::linux::state_cell::StateCell;
use crate::platform::linux::stop::finish_stop;
use crate::platform::linux::stop::install_stop_signals;
use crate::platform::linux::stop::stop_requested;
use crate::platform::linux::stop::StopDrain;
use crate::platform::linux::trap::install_module_trap;

/// The status a plain run ends with when a module's fault policy terminated
/// it (`EX_SOFTWARE`): the run's program cannot finish.
const EXIT_MODULE_TERMINATED: i32 = 70;

use std::env;
use std::fs;
use std::os::unix::io::AsRawFd;
use std::process;
use std::thread;
use std::time::{Duration, Instant};

use crate::kernel::exec::scheduler;
use crate::kernel::exec::step_guard;
use crate::kernel::module::loader;

// ============================================================================
// CLI argument parsing
// ============================================================================

/// The command line, held for the run ([`flags::install`]); a malformed one
/// ends the process with the reason.
fn parse_args(raw: &[std::ffi::OsString]) -> &'static flags::RuntimeFlags {
    let args: Vec<String> = raw
        .iter()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    match flags::parse(&args) {
        Ok(Some(f)) => {
            let _ = flags::install(f);
            flags::get()
        }
        Ok(None) => {
            eprint!("{}", flags::USAGE);
            process::exit(0);
        }
        Err(why) => {
            eprintln!("error: {why}");
            eprint!("{}", flags::USAGE);
            process::exit(1);
        }
    }
}

use crate::platform::linux::owner_facts::OwnerFactsWriter;

// ============================================================================
// Graph construction (shared by boot and live rebuild)
// ============================================================================

/// End the process over something it cannot run with, naming why: the
/// terminal's modes put back, the reason on stderr, status 1.
pub(super) fn refuse(why: impl std::fmt::Display) -> ! {
    super::terminal_modes::restore();
    eprintln!("error: {why}");
    process::exit(1);
}

/// End a plain run whose node-owned module its fault policy terminated (a
/// `Skip`, an exhausted `Restart`, a quarantine): the run cannot finish
/// without it, and its status says so, naming the module. A workload's module
/// is never latched ([`step_guard::take_terminated`]): its workload reports
/// the termination through its owner facts, and the node and its other
/// workloads run on.
///
/// Called after every pass that steps modules. The module's end also ends the
/// streams it fed, and the first status to end a run stands: asked later, the
/// terminal's 0 for an output cut short could come first.
fn end_if_terminated() {
    if let Some(idx) = step_guard::take_terminated() {
        let name = scheduler::module_type_name(idx);
        eprintln!(
            "error: module {idx} ({name}) was terminated by its fault policy; the run cannot \
             finish"
        );
        crate::platform::linux::host_lane::end_run(EXIT_MODULE_TERMINATED);
    }
}

/// Whether someone is running an applet at a terminal, there to read what
/// [`show_recovery_code`] shows once.
pub(super) fn applet_at_terminal() -> bool {
    flags::get().exec.is_some() && std::io::IsTerminal::is_terminal(&std::io::stderr())
}

/// Show the recovery code of the root key just made at `root`, which nothing
/// keeps. A provider may hold the terminal in raw mode, so each line returns
/// the carriage itself.
pub(super) fn show_recovery_code(root: &std::path::Path, code: &fluxor_host_root::Code) {
    eprintln!(
        "fluxor made this account's root key, {}\r\n\
         Recovery code, shown this once: {}\r\n\
         Keep it somewhere else. It is the only way back to what is sealed here if this \
         machine's own key is lost.\r",
        root.display(),
        code.text()
    );
}

/// What a run says when the account's root key has no recovery code.
pub(super) const NO_RECOVERY: &str = "this account's root key has no recovery code, and is lost \
     with this machine's own key: `fluxor vault recovery-code` makes one";

/// Say [`NO_RECOVERY`] to whoever is running an applet at a terminal, whose
/// log they do not see.
pub(super) fn show_no_recovery() {
    if applet_at_terminal() {
        eprintln!("warning: {NO_RECOVERY}\r");
    }
}

/// Prepare and instantiate the installed `STATIC_CONFIG`: the splice stages
/// it, the owner plan is applied, every module instantiates (a load that
/// completes later is polled within the shared budget, the thread yielding
/// between polls) and the graph is published. Shared by first boot and the
/// live-rebuild path. The module count; a graph the node refuses ends the
/// process, naming why.
fn build_graph_linux() -> usize {
    let staged = match scheduler::prepare_graph() {
        Ok(st) => st,
        Err(rc) => {
            refuse(format_args!("graph refused at preparation (rc={rc})"));
        }
    };

    // Ownership must be live before any module runs: `module_new` opens
    // provider handles under the module's owner at open time, and the
    // preparation reset every module to the node owner. Also re-applies
    // the retained plan on a rebuild (an ordinary rebuild must not drop
    // isolation). Fail closed: a staged-but-invalid plan refuses the graph
    // rather than running it node-owned.
    if let Err(e) = crate::kernel::workload::owner_plan::apply_staged() {
        refuse(format_args!("staged owner plan invalid ({e:?}); refusing to run the graph with ownership isolation disabled"));
    }

    let count = match scheduler::instantiate_graph(staged, &mut thread::yield_now, &mut |_| {}) {
        Ok(n) => n,
        Err(rc) => {
            refuse(format_args!(
                "graph refused at instantiation (rc={rc}); the log names the module"
            ));
        }
    };
    crate::info!("[inst] {count} modules");
    scheduler::log_arena_usage();
    count
}

// ============================================================================
// Entry point
// ============================================================================

/// Modification time of the published plan file, if it exists.
fn plan_mtime(path: &str) -> Option<std::time::SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

/// The plan buffers the kernel may still read: the staged plan, and the
/// applied plan it retains (a view over the bytes staged for it).
static PLAN_BUFFERS: StateCell<Vec<Box<[u8]>>> = StateCell::new("PLAN_BUFFERS", Vec::new());

/// Read + stage the plan blob at `path`. The staged-plan contract keeps the
/// bytes valid until the plan is applied, and the applied plan is retained
/// over the bytes it was staged from; every other buffer is freed here, so
/// at most two are held.
fn stage_plan_from(path: &str) {
    match std::fs::read(path) {
        Ok(bytes) => {
            crate::info!("[owner] staging plan from {path} ({} bytes)", bytes.len());
            let bytes = bytes.into_boxed_slice();
            // SAFETY: the main thread alone stages plans; the kernel reads
            // the staged bytes on this thread too.
            unsafe {
                crate::kernel::workload::owner_plan::set_staged_plan(bytes.as_ptr(), bytes.len());
                let retained = crate::kernel::workload::owner_plan::retained_plan_bytes();
                let mut buffers = PLAN_BUFFERS.lock();
                buffers.retain(|b| Some(b.as_ptr()) == retained);
                buffers.push(bytes);
            }
        }
        // No plan published yet: the runtime runs the node graph alone and
        // stages the plan when the agent writes it (its mtime appears).
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            crate::info!("[owner] no plan at {path} yet")
        }
        Err(e) => crate::error!("[owner] plan reload from {path} failed: {e}"),
    }
}

/// Refuse to start below the `aarch64` module ABI floor (ARMv8.0-A with
/// AES, SHA2 and NEON): every module this runtime loads is compiled for it,
/// and so is the runtime itself, so a CPU without them would fault later on
/// an instruction it does not have. Named here, once, instead.
#[cfg(target_arch = "aarch64")]
fn check_abi_floor() {
    // SAFETY: getauxval reads the process's auxiliary vector; no memory is
    // passed in.
    let hwcap = unsafe { libc::getauxval(libc::AT_HWCAP) };
    let missing: Vec<&str> = [
        (libc::HWCAP_ASIMD, "NEON"),
        (libc::HWCAP_AES, "AES"),
        (libc::HWCAP_SHA2, "SHA2"),
    ]
    .into_iter()
    .filter(|(bit, _)| hwcap & bit == 0)
    .map(|(_, name)| name)
    .collect();
    if !missing.is_empty() {
        refuse(format_args!(
            "this CPU lacks {} — the aarch64 module ABI needs ARMv8.0-A with AES, SHA2 \
             and NEON",
            missing.join(", ")
        ));
    }
}

/// The spawner is gone: every provider went with it, and the runtime,
/// which starts providers only through it, ends too.
static SPAWNER_LOST: crate::arch::atomic::AtomicBool = crate::arch::atomic::AtomicBool::new(false);

pub fn main() {
    let raw: Vec<std::ffi::OsString> = env::args_os().collect();
    // The spawner's own process: nothing below runs in it.
    if super::spawner::is_spawner(&raw) {
        super::spawner::main(raw);
    }
    // The spawner starts before anything is parsed.
    let session = super::spawner::start(&raw);
    let _ = fluxor_host_lane::spawner::install(session);

    // Then the runtime gives up its privilege, while it is still one
    // thread: the spawner holds what the node's providers need, and the
    // runtime parses nothing untrusted until it holds nothing.
    let args = parse_args(&raw);
    let dropped = super::service::drop_privilege(args);

    if let Some(c) = fluxor_host_lane::spawner::installed() {
        c.watch(|| SPAWNER_LOST.store(true, crate::arch::atomic::Ordering::Release));
    }

    #[cfg(target_arch = "aarch64")]
    check_abi_floor();

    // The runtime's time counts from here.
    start_clock();
    // The terminal's modes as the run found them, put back as it ends.
    super::terminal_modes::record();

    // Logging through the owner-log tee: the `FLUXOR_LOG` filter, stderr,
    // and per-owner ring routing for `fluxor agent logs`, the rings riding
    // the owner table. Registers this (main) thread as the scheduler thread —
    // the only thread whose records reach the rings.
    install_owner_log_tee();
    crate::platform::linux::owner_log::register();
    register_scheduler_thread();

    crate::info!("[fluxor] linux platform boot");
    crate::info!("[service] the runtime {dropped}");

    // The node image is mapped whole, PROT_READ | PROT_EXEC: the module
    // table holds PIC code, which a heap copy could not run. The mapping is
    // never unmapped, so the config the kernel parses borrows its module
    // params from it in place for the life of the process, as on every
    // platform. The file's length bounds the image.
    let image_file = fluxor_host_lane::spawner::installed()
        .ok_or_else(|| "no spawner".to_string())
        .and_then(fluxor_host_lane::spawner::Client::take_image)
        .map(fs::File::from)
        .unwrap_or_else(|e| {
            refuse(format_args!("failed to open image {}: {}", args.image, e));
        });
    let image_len = image_file.metadata().map(|m| m.len()).unwrap_or(0) as usize;
    if image_len == 0 {
        refuse(format_args!("image {} is empty", args.image));
    }
    // SAFETY: `mmap` with a valid fd, a non-zero length and PRIVATE|EXEC
    // flags: the kernel returns a valid mapping or MAP_FAILED (checked below).
    let image_ptr = unsafe {
        libc::mmap(
            core::ptr::null_mut(),
            image_len,
            libc::PROT_READ | libc::PROT_EXEC,
            libc::MAP_PRIVATE,
            image_file.as_raw_fd(),
            0,
        )
    };
    if image_ptr == libc::MAP_FAILED {
        refuse(format_args!("failed to mmap image {}", args.image));
    }
    // SAFETY: the mapping above covers `image_len` bytes and is never
    // unmapped.
    let image: &'static [u8] =
        unsafe { core::slice::from_raw_parts(image_ptr as *const u8, image_len) };

    // HAL ops (the host-provider hook among them), syscall table,
    // providers, then the step guard.
    crate::kernel::boot(&LINUX_HAL_OPS);
    // The node's plan state, owned here for the run.
    crate::kernel::workload::owner_plan::install(Box::leak(Box::new(
        crate::kernel::workload::owner_plan::PlanStore::new(),
    )));
    step_guard::init();

    // Admit the image as every target admits its graph (shape, ABI pin,
    // and, under the runtime's signing root, signature and payload digest), then
    // populate the kernel's static config + loader from its regions and
    // build the graph.
    let own_pin = crate::kernel::boot::node_image::own_abi_pin();
    let header = crate::kernel::boot::node_image::admit(image, &own_pin).unwrap_or_else(|why| {
        refuse(format_args!(
            "node image {} refused: {}",
            args.image,
            why.reason()
        ));
    });
    crate::info!(
        "[image] {} bytes from {} at {:p}: modules {} B, config {} B",
        image_len,
        args.image,
        image_ptr,
        header.modules_size,
        header.config_size
    );
    // The node's provisioning record is the image file's trailer, at most
    // the header's bound. An image that puts it anywhere else was built for
    // a board, and runs here with no record.
    if !header.record_is_trailer() {
        crate::error!(
            "[provision] {} keeps its record at {:#x}, not after its payload; no record is read",
            args.image,
            header.record_addr
        );
    }
    crate::kernel::boot::provision::install(header.record_window(image));
    crate::kernel::boot::record::set_image(header.epoch, &header.digest);
    loader::reset_state_arena();
    let modules = header.modules(image);
    super::assets::install(header.config(image));
    // SAFETY: both regions lie in the image mapping, which stays mapped for
    // the life of the process; `populate_static_state_with_len` bounds the
    // config by its slice and the module table by `modules.len()`.
    if let Err(msg) = unsafe {
        scheduler::populate_static_state_with_len(
            header.config(image),
            modules.as_ptr(),
            modules.len(),
        )
    } {
        refuse(msg);
    }

    // SAFETY: `static_config()` returns a reference into the static config
    // arena populated by `populate_static_state_with_len` above.
    let cfg_header_tick_us = unsafe { scheduler::static_config().header.tick_us as u32 };
    let tick_us = if cfg_header_tick_us > 0 {
        cfg_header_tick_us
    } else {
        1000
    };
    crate::info!("[loader] module table loaded, tick_us={tick_us}");

    // Stage an owner plan from `--plan <file>` (the node agent's delivery
    // path). Re-staged when the file changes: the agent recommits and
    // republishes the plan, which a live rebuild picks up.
    let plan_path: Option<String> = args.plan.as_ref().map(|p| p.to_string_lossy().into_owned());
    let mut last_plan_mtime = None;
    let mut last_plan_check = Instant::now();
    if let Some(path) = plan_path.as_deref() {
        stage_plan_from(path);
        last_plan_mtime = plan_mtime(path);
    }
    // Node-agent mode also writes the kernel's owner facts next to the plan
    // it consumes (`owner_facts::FILE_NAME`, atomic replace) for the node
    // agent to render. No `--plan`, none written.
    let mut owner_facts = plan_path
        .as_deref()
        .map(|p| OwnerFactsWriter::new(std::path::Path::new(p)));
    // Per-owner log rings are flushed into `logs/` beside the plan, on the
    // same tick. `fluxor agent logs` resolves this directory the same way.
    let logs_dir: Option<std::path::PathBuf> = plan_path.as_deref().map(|p| {
        std::path::Path::new(p)
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .join("logs")
    });

    // Compile + instantiate the graph (shared with the live-rebuild path).
    build_graph_linux();

    // Admit resident workloads declared in the config's `WKLD` section
    // (`workloads:` / `combine <two-graph.yaml>`) as workload owners via
    // the splice, then the domain loop multiplexes them with the node
    // graph. Boot-only (not re-run on live rebuild). No-op without workloads.
    scheduler::admit_resident_workloads_from_config();

    // Publish the initial owner facts immediately (before the first 100 ms
    // watch window) so an orchestrator polling right after activation sees
    // the runtime up rather than a stale/absent file.
    if let Some(w) = owner_facts.as_mut() {
        w.tick();
    }
    if let Some(dir) = logs_dir.as_deref() {
        flush_owner_rings(dir);
    }

    // Scheduler + HAL are up: log records may now resolve their owning module.
    enable_owner_log_attribution();

    crate::info!("[sched] starting domain loop, tick_us={tick_us}");
    // The per-iteration deadline is the pass engine's (`pass::tick_all`);
    // with no adaptive flag set it is the nominal tick.
    let mut tick: u64 = 0;
    let mut stop: Option<StopDrain> = None;
    install_stop_signals();
    install_module_trap();
    // Throttle oversleep warnings to once every ~1 s of expected
    // wall-clock so a chronic oversleep doesn't flood the log.
    let mut last_oversleep_log_tick: u64 = 0;
    let oversleep_log_period_ticks: u64 = if tick_us > 0 {
        (1_000_000 / tick_us as u64).max(1)
    } else {
        u64::MAX
    };

    // Capture the runtime thread so `linux_wake_scheduler` (called via
    // `hal::wake_scheduler` from `event_signal` / `event_signal_from_isr`)
    // can `unpark()` us out of `park_timeout` between ticks. Same shape as
    // RP's wake latch: the producer records the wake and then pokes the
    // consumer, and the consumer re-checks rather than trusting the poke.
    linux_install_wake_thread();

    loop {
        let t0 = Instant::now();

        if SPAWNER_LOST.load(crate::arch::atomic::Ordering::Acquire) {
            crate::error!(
                "[spawner] the spawner is gone, and every host provider with it; exiting"
            );
            super::terminal_modes::restore();
            process::exit(1);
        }

        // A stop signal drains the graph, then exits; see `linux/stop.rs`.
        if stop.is_none() && stop_requested() {
            stop = Some(StopDrain::begin());
        }
        if stop.as_ref().is_some_and(StopDrain::over) {
            finish_stop(owner_facts.as_mut(), logs_dir.as_deref());
        }

        // Node-agent generation update: the agent recommits + republishes the
        // plan file; a changed mtime re-stages it and live-rebuilds ownership.
        // Time-gated to one stat() per ~100 ms regardless of tick rate (a
        // busy-loop tick would otherwise stat every spin; an idle 100
        // ms-per-iteration loop would otherwise check too rarely).
        if plan_path.is_some() && last_plan_check.elapsed() >= Duration::from_millis(100) {
            last_plan_check = Instant::now();
            // Settle drains BEFORE consuming a new plan: a drain that already
            // reached quiescence or its deadline frees its owner and records
            // the outcome first, so the plan update never races a finished
            // drain. A still-live drain is protected on the other side: the
            // delta path refuses a plan that drops a retained revocation while
            // its owner is installed. The kernel arbitrates; this clock is the
            // platform's.
            crate::kernel::workload::owner_plan::drain_tick(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0),
            );
            if let Some(path) = plan_path.as_deref() {
                let mtime = plan_mtime(path);
                if mtime.is_some() && mtime != last_plan_mtime {
                    last_plan_mtime = mtime;
                    crate::info!("[owner] plan file changed; reloading from {path}");
                    stage_plan_from(path);
                    // A pure-drain generation (records moved from the
                    // assignment section to the revocation section, nothing
                    // else) applies as a live delta: the departing owner flips
                    // to Draining and `drain_tick` frees it — no rebuild,
                    // co-resident owners untouched. Anything structural falls
                    // through to the rebuild.
                    if crate::kernel::workload::owner_plan::try_apply_drain_delta().is_none() {
                        // Structural plan: not a pure-drain delta, but it may
                        // still revoke owners. They stop admitting before the
                        // rebuild, whose apply records each forfeited.
                        crate::kernel::workload::owner_plan::begin_staged_revocation_drains();
                        scheduler::request_rebuild();
                    }
                }
            }
            // Same cadence as the plan watch: publish the owner facts (no-op
            // write when they are unchanged) and flush the per-owner log
            // rings to their files.
            if let Some(w) = owner_facts.as_mut() {
                w.tick();
            }
            if let Some(dir) = logs_dir.as_deref() {
                flush_owner_rings(dir);
            }
        }

        // Live rebuild. The reconfigure module triggers
        // `TRIGGER_REBUILD` -> `request_rebuild`; consume it here and rebuild
        // the graph from STATIC_CONFIG. Single-threaded, so no quiesce is
        // needed (unlike bcm2712). `prepare_graph` does the destructive reset
        // and is fail-safe on error.
        if scheduler::take_rebuild_request() {
            crate::info!("[reconfigure] rebuild requested; rebuilding graph");
            let count = build_graph_linux();
            scheduler::set_reconfigure_phase(scheduler::ReconfigurePhase::Running);
            crate::info!("[reconfigure] rebuilt graph: {count} modules");
            // Publish the rebuilt owners' facts now, before their modules
            // step: a reader sees the re-activation even when an owner
            // faults again within the 100 ms cadence.
            if let Some(w) = owner_facts.as_mut() {
                w.tick();
            }
            if let Some(dir) = logs_dir.as_deref() {
                flush_owner_rings(dir);
            }
            continue;
        }

        // The one pass engine, every domain in order (`pass::tick_all`): each
        // resident graph stepped independently, idle ones skipped, and the
        // merged sleep deadline returned.
        let pass = scheduler::pass::tick_all();
        let (result, sleep_us) = (pass.result, pass.deadline_us);

        if plan_path.is_none() {
            end_if_terminated();
        }

        // A plain run ends when every module is done, or when the run's
        // terminal has ended it (`host_lane::run_exit`: the output sink
        // retired with every byte on its descriptor). The second is what
        // lets an applet wire a platform provider: a provider serves on
        // request and never declares itself finished, so waiting for one is
        // waiting for ever. Node-agent mode owns its own lifetime and is
        // excluded below.
        let run_exit = crate::platform::linux::host_lane::run_exit();
        let cli_done = run_exit.is_some();
        let all_done = matches!(result, crate::kernel::exec::scheduler::StepResult::Done);
        if stop.is_some() && all_done {
            // Stopping, and nothing is left to drain.
            crate::info!("[stop] drained; exiting");
            finish_stop(owner_facts.as_mut(), logs_dir.as_deref());
        }
        if cli_done || all_done {
            // Node-agent mode (`--plan`): the runtime is the node's
            // persistent substrate — workloads come and go as the plan file
            // changes (watched above every ~100 ms), so an all-done or empty
            // graph idles, still watching it, instead of exiting.
            if plan_path.is_some() {
                thread::sleep(Duration::from_millis(100));
                continue;
            }
            // Plain-run/exec completion: the status the terminal ended the
            // run with (0 when no terminal did). Node-agent mode never
            // reaches here.
            let code = run_exit.unwrap_or(0);
            crate::info!("[sched] all modules complete, exiting (code {code})");
            // The providers first, then the terminal's modes as the run
            // found them.
            crate::platform::linux::host_lane::stop_all();
            super::terminal_modes::restore();
            process::exit(code);
        }

        // Wakes latched during the pass (modules signalling their own
        // events) are stepped now, each domain's from its own mask, rather
        // than waiting out the next tick.
        scheduler::pass::wake_all();
        if plan_path.is_none() {
            end_if_terminated();
        }

        tick += 1;

        scheduler::maybe_emit_alive(tick, None);

        // Tick pacing, against the pacer-chosen `sleep_us` (below).
        // `thread::sleep` for sub-millisecond targets has a ~50-150 µs floor
        // on Linux (timer-tick granularity + scheduler wake latency), so for
        // hot cadences we busy-spin instead and only fall back to sleep at
        // coarse settings:
        //
        //   * sleep_us == 0   → pure busy-loop, no pacing.
        //   * sleep_us <= 200 → spin until `sleep_duration` elapses,
        //                       yielding early if a wake bit fires.
        //   * sleep_us > 200  → `park_timeout` for the remainder; an
        //                       `unpark` from `linux_wake_scheduler`
        //                       returns immediately so the next
        //                       iteration's drain runs the woken module.
        // `sleep_us` was chosen above by the pass engine. With no
        // adaptive flag set it returns the domain's nominal tick, so `sleep_us == tick_us`
        // every iteration and the bands below are byte-identical to the
        // fixed-tick loop. With mechanism (a) enabled and an idle pass it returns
        // `tick_max_us`; `park_timeout` stays interruptible by `unpark` from
        // `linux_wake_scheduler`, so a wake returns immediately.
        let sleep_duration = Duration::from_micros(sleep_us as u64);
        let elapsed = t0.elapsed();
        if sleep_us == 0 {
            // Pure busy-loop — recheck immediately.
        } else if sleep_us <= 200 {
            while t0.elapsed() < sleep_duration {
                // Yield early on wake so woken modules don't wait out
                // the remainder of the spin budget. The bit stays
                // latched in EVENT_WAKE_PENDING for the next iteration.
                if crate::kernel::ipc::event::wake_pending_nonzero() {
                    break;
                }
                core::hint::spin_loop();
            }
        } else if elapsed < sleep_duration {
            // `park_timeout` is interruptible by `unpark()` and may
            // return spuriously; either way the next iteration drains
            // wake bits and steps. The remaining budget is the upper
            // bound, never a hard sleep. Under mechanism (a) idle this is
            // the `tick_max_us` backstop — a wake cuts it short.
            thread::park_timeout(sleep_duration - elapsed);
        }

        // Second drain after the wait: an event signalled during the park
        // (or between the first drain and the spin) is stepped before the
        // next tick.
        scheduler::pass::wake_all();
        if plan_path.is_none() {
            end_if_terminated();
        }

        // Detect chronic host oversleep. `thread::park_timeout`
        // contracts with the OS scheduler; under `CONFIG_HZ=100` or
        // load, the wake-up may overshoot by milliseconds. A 1.5×
        // threshold ignores small-jitter overshoot and only fires on
        // sustained drift, throttled once per ~second of expected
        // wall-clock. Operators reading this in the log can correlate
        // to RT-priority or CFS-bandwidth misconfiguration.
        // Threshold tracks the ACTUAL chosen deadline (`sleep_duration`), not
        // the nominal tick — otherwise mechanism (a)'s idle `tick_max_us`
        // sleeps would trip this every idle pass. A real oversleep is the OS
        // overshooting the deadline it was given.
        if sleep_us > 200 {
            let actual = t0.elapsed();
            let threshold = sleep_duration + sleep_duration / 2;
            if actual > threshold && tick - last_oversleep_log_tick >= oversleep_log_period_ticks {
                crate::warn!(
                    "MON_HOST_OVERSLEEP tick={} requested_us={} actual_us={} threshold_us={}",
                    tick,
                    sleep_us,
                    actual.as_micros() as u64,
                    threshold.as_micros() as u64,
                );
                last_oversleep_log_tick = tick;
            }
        }
    }
}
