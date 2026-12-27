/// Tie a spawned runtime to this process's lifetime: the host binding
/// (`crate::hosts::tie_to_parent`) delivers SIGKILL to the child the moment
/// its parent dies. Without this, a caller that kills (or `timeout`s) the
/// `fluxor` CLI orphans the runtime, which then runs its scheduler loop
/// forever holding its full state arena. Graphs are servers by design and
/// never exit on their own, so the parent's lifetime is the only lifetime they
/// have. Where the tools have no host binding the spawn is refused.
pub fn tie_to_parent(
    cmd: &mut std::process::Command,
) -> std::io::Result<&mut std::process::Command> {
    crate::hosts::tie_to_parent(cmd, libc::SIGKILL)?;
    Ok(cmd)
}

/// The runtime a running [`run_tied`] waits on; 0 when none.
static STOP_FORWARD_PID: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);
/// A stop signal that arrived before the runtime had a pid to forward it to.
static STOP_PENDING: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

extern "C" fn forward_stop_signal(sig: i32) {
    use std::sync::atomic::Ordering;
    let pid = STOP_FORWARD_PID.load(Ordering::Acquire);
    if pid > 0 {
        // SAFETY: kill is async-signal-safe; `pid` is our own child.
        unsafe {
            libc::kill(pid, sig);
        }
    } else {
        STOP_PENDING.store(sig, Ordering::Release);
    }
}

/// Run a tied runtime (see [`tie_to_parent`]) to completion. A
/// SIGTERM or SIGINT this process receives meanwhile is passed on to the
/// runtime rather than ending this process, which would SIGKILL the runtime
/// through its death signal: the runtime drains its graph on a stop signal —
/// a module holding a lease releases it — and this process waits for that.
pub fn run_tied(cmd: &mut std::process::Command) -> std::io::Result<std::process::ExitStatus> {
    run_tied_until(cmd, |_| Ok(()))
}

/// [`run_tied`], with `started` run once the runtime is: it may wait on the
/// runtime ([`std::process::Child::try_wait`]) for it to be of use. An error
/// it returns ends the runtime and the run.
pub fn run_tied_until(
    cmd: &mut std::process::Command,
    started: impl FnOnce(&mut std::process::Child) -> std::io::Result<()>,
) -> std::io::Result<std::process::ExitStatus> {
    use std::sync::atomic::Ordering;
    STOP_PENDING.store(0, Ordering::Release);
    // SAFETY: the handler only reads atomics and calls kill, both
    // async-signal-safe; its pointer is valid for the process lifetime.
    let (prev_int, prev_term) = unsafe {
        (
            libc::signal(libc::SIGINT, forward_stop_signal as libc::sighandler_t),
            libc::signal(libc::SIGTERM, forward_stop_signal as libc::sighandler_t),
        )
    };
    let result = tie_to_parent(cmd)
        .and_then(|c| c.spawn())
        .and_then(|mut child| {
            STOP_FORWARD_PID.store(child.id() as i32, Ordering::Release);
            let pending = STOP_PENDING.swap(0, Ordering::AcqRel);
            if pending != 0 {
                // SAFETY: signalling our own just-spawned child.
                unsafe {
                    libc::kill(child.id() as i32, pending);
                }
            }
            if let Err(e) = started(&mut child) {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e);
            }
            child.wait()
        });
    STOP_FORWARD_PID.store(0, Ordering::Release);
    // SAFETY: reinstating the dispositions saved above.
    unsafe {
        libc::signal(libc::SIGINT, prev_int);
        libc::signal(libc::SIGTERM, prev_term);
    }
    result
}

/// When the runtime was ended by a signal, end this process by the same
/// one, so a caller sees the status it would have seen without a CLI in
/// between. Returns when the runtime exited on its own.
pub fn exit_if_signalled(status: &std::process::ExitStatus) {
    use std::os::unix::process::ExitStatusExt as _;
    if let Some(sig) = status.signal() {
        // SAFETY: plain libc calls with the signal the child died of.
        unsafe {
            libc::signal(sig, libc::SIG_DFL);
            libc::raise(sig);
        }
        std::process::exit(128 + sig);
    }
}

fn cmd_build(
    path: &Path,
    output: Option<&std::path::Path>,
    module_root: Option<&Path>,
    verbose: bool,
) -> Result<()> {
    // A workload source manifest — a `.toml` with a `[workload]` table —
    // emits the committed package + per-target blobs instead of a single
    // image. Any other `.toml` falls through.
    if workload_src::is_source_manifest(path) {
        workload_src::emit_package(path, module_root, workload_src::Emit::Run, verbose)?;
        return Ok(());
    }
    if path.is_dir() {
        // Glob for all YAML files recursively
        let mut yamls: Vec<PathBuf> = Vec::new();
        collect_yaml_files(path, &mut yamls);
        yamls.sort();

        if yamls.is_empty() {
            return Err(Error::Config(format!(
                "No YAML files found in {}",
                path.display()
            )));
        }

        let total = yamls.len();
        let mut built = 0;
        let mut failed = 0;

        for yaml in &yamls {
            match build_one_from(yaml, None, module_root, verbose) {
                Ok(_) => built += 1,
                Err(e) => {
                    eprintln!("\x1b[1;33mWarn:\x1b[0m {} -- {}", yaml.display(), e);
                    failed += 1;
                }
            }
        }

        println!("\nBuilt {built}/{total} configs ({failed} failed)");
        if failed > 0 && built == 0 {
            return Err(Error::Config("All builds failed".into()));
        }
        Ok(())
    } else {
        build_one_from(path, output, module_root, verbose)?;
        Ok(())
    }
}

/// Recursively collect *.yaml files from a directory.
fn collect_yaml_files(dir: &std::path::Path, out: &mut Vec<PathBuf>) {
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                collect_yaml_files(&p, out);
            } else if p
                .extension()
                .is_some_and(|ext| ext == "yaml" || ext == "yml")
            {
                out.push(p);
            }
        }
    }
}

/// Optional flags accepted by `fluxor run` for scenario YAMLs. For
/// graph YAMLs they are all ignored (and we error out if the user
/// passed one alongside a graph — see [`cmd_run_dispatch`]).
struct RunFlags {
    print_synthesised: bool,
    print_merged: Option<String>,
    validate_only: bool,
    graph: bool,
    /// `Some(dir)` if `--list[=DIR]` was set on the command line.
    list: Option<PathBuf>,
    open: bool,
    /// `--ca <PEM>`: operator anchors for client-mode tls/quic instances.
    /// A process host's graph or a package only.
    ca: Option<PathBuf>,
    /// `--provision <FILE>`: the provisioning record a process host's graph
    /// resolves its provisioned params from.
    provision: Option<PathBuf>,
    /// `--module-root <DIR>`: where the graph's `.fmod` modules are read
    /// from. A graph or a source manifest's build; a built package loads
    /// its own pinned modules and a scenario's components load different
    /// silicons' modules.
    module_root: Option<PathBuf>,
    /// `--param` / `--params`: a service workload package's run-time values.
    params: workload_src::RunParams,
    /// `--runtime-flag`: flags for the runtime a graph run starts.
    runtime_flags: Vec<String>,
    /// Program argv after `--`, forwarded to the graph's or package's `cli_in`.
    args: Vec<String>,
}

impl RunFlags {
    /// True when at least one scenario-only flag was set.  `--open`
    /// counts here too — but unlike the dump flags it does NOT
    /// short-circuit the spawn (it triggers after readiness fires).
    fn any_scenario_flag(&self) -> bool {
        self.print_synthesised
            || self.print_merged.is_some()
            || self.validate_only
            || self.graph
            || self.list.is_some()
            || self.open
    }
}

/// Top-level dispatch for `fluxor run`. Sniffs the YAML's `kind:`
/// field; routes graph YAMLs to [`cmd_run`] (unchanged from
/// pre-scenario behaviour) and scenario YAMLs to [`cmd_run_scenario`].
fn cmd_run_dispatch(config_path: Option<&PathBuf>, flags: RunFlags, verbose: bool) -> Result<()> {
    // `--list` short-circuits: enumerate, print, exit.
    if let Some(dir) = &flags.list {
        let scenarios = scenario::list_scenarios(dir)?;
        if scenarios.is_empty() {
            eprintln!("(no scenarios in {})", dir.display());
        } else {
            for (path, name) in scenarios {
                println!("{}\t{}", path.display(), name);
            }
        }
        return Ok(());
    }

    let config_path = config_path.ok_or_else(|| {
        Error::Config("fluxor run: missing <CONFIG> argument (omit only with --list)".into())
    })?;

    // A workload package — source manifest, package root, target subdir, or
    // the name of a package `fluxor.lock` pins: resolve an implementation
    // with the agent's own resolver and run it.
    let pinned = if config_path.exists() {
        None
    } else {
        Some(workload_src::package_by_name(
            &config_path.to_string_lossy(),
        )?)
    };
    if let Some(package) = pinned.or_else(|| workload_src::package_at(config_path)) {
        if flags.any_scenario_flag() {
            return Err(Error::Config(
                "fluxor run <package>: scenario-only flags do not apply to a workload package"
                    .into(),
            ));
        }
        if !flags.runtime_flags.is_empty() || flags.provision.is_some() {
            return Err(Error::Config(
                "fluxor run <package>: --runtime-flag and --provision apply to a process host's \
                 graph, not a package"
                    .into(),
            ));
        }
        return workload_src::run_package(
            &package,
            &flags.args,
            &flags.params,
            flags.ca.as_deref(),
            verbose,
        );
    }
    // A graph renders with the run's values, as a package does: the graph's
    // own `params:` declares what it takes. A graph carrying an inline
    // `scenario:` block is still that graph; a scenario file composes
    // graphs and takes none.
    if !flags.params.is_empty() && scenario::is_scenario_file(config_path) {
        return Err(Error::Config(
            "fluxor run --param/--params apply to a graph or a package, not a scenario file".into(),
        ));
    }
    fluxor_tools::params::set_values(flags.params.values()?);

    if flags.ca.is_some()
        && (scenario::is_scenario_file(config_path)
            || scenario::synthesize_from_graph(config_path)?.is_some())
    {
        return Err(Error::Config(
            "fluxor run --ca applies to a graph or a package, not a scenario".into(),
        ));
    }

    if flags.provision.is_some()
        && (scenario::is_scenario_file(config_path)
            || scenario::synthesize_from_graph(config_path)?.is_some())
    {
        return Err(Error::Config(
            "fluxor run --provision applies to a graph, not a scenario".into(),
        ));
    }

    if flags.module_root.is_some()
        && (scenario::is_scenario_file(config_path)
            || scenario::synthesize_from_graph(config_path)?.is_some())
    {
        return Err(Error::Config(
            "fluxor run --module-root applies to a graph, not a scenario: its components \
             load different silicons' modules"
                .into(),
        ));
    }

    if !flags.runtime_flags.is_empty()
        && (scenario::is_scenario_file(config_path)
            || scenario::synthesize_from_graph(config_path)?.is_some())
    {
        return Err(Error::Config(
            "fluxor run --runtime-flag applies to a process host's graph, not a scenario".into(),
        ));
    }

    if scenario::is_scenario_file(config_path) {
        return cmd_run_scenario(config_path, &flags, verbose);
    }

    // Inline-scenario fast path: the graph YAML may carry a top-level
    // `scenario:` block (orchestration baked into the same file as the
    // graph). When present, synthesise a `Scenario` in memory and
    // dispatch through the regular scenario flow — same code path as
    // a standalone `kind: scenario` file, one less file per example.
    if let Some(synth) = scenario::synthesize_from_graph(config_path)? {
        return cmd_run_inline_scenario(synth, config_path, &flags, verbose);
    }

    // A wasm graph runs in a page, so one that says nothing about where it is
    // served is served on a port of the run's own.
    if let Some(page) = scenario::page_from_graph(config_path)? {
        if flags.ca.is_some()
            || flags.provision.is_some()
            || flags.module_root.is_some()
            || !flags.runtime_flags.is_empty()
            || !flags.args.is_empty()
        {
            return Err(Error::Config(format!(
                "fluxor run {}: a wasm graph runs in a page, which --ca, --provision, \
                 --module-root, --runtime-flag and arguments after `--` do not reach",
                config_path.display()
            )));
        }
        return cmd_run_inline_scenario(page, config_path, &flags, verbose);
    }

    // Bare graph YAML — every scenario-only flag is a user error.
    if flags.any_scenario_flag() {
        return Err(Error::Config(format!(
            "fluxor run {}: the supplied YAML is a graph (no `kind: scenario`); \
             scenario-only flags (--print-synthesised, --print-merged, --validate-only, \
             --graph) require a scenario YAML or an inline `scenario:` block on the graph.",
            config_path.display()
        )));
    }

    let record = flags
        .provision
        .as_deref()
        .map(provision::record_from_file)
        .transpose()?;
    cmd_run(
        config_path,
        flags.ca.as_deref(),
        record.as_deref(),
        flags.module_root.as_deref(),
        &flags.runtime_flags,
        &flags.args,
        verbose,
    )
}

/// Write `bytes` to a new file only this user can read.
fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let _ = std::fs::remove_file(path);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| Error::Config(format!("{}: {e}", path.display())))?;
    f.write_all(bytes)?;
    Ok(())
}

/// `fluxor provision`'s arguments.
struct ProvisionArgs {
    target: Option<String>,
    image: Option<PathBuf>,
    values: Vec<PathBuf>,
    set: Vec<String>,
    set_file: Vec<String>,
    output: Option<PathBuf>,
    flash: bool,
}

/// The image `fluxor provision --image` checks a record against, and writes
/// it with.
enum ProvisionImage {
    /// An RP application UF2: the record goes in the board's provisioning
    /// sector.
    Uf2(Vec<u8>),
    /// A raw image holding a node image at `at` (a process host's graph file,
    /// a RAM-loaded firmware image): the record is its trailer.
    Raw {
        bytes: Vec<u8>,
        at: usize,
        header: fluxor_abi::wire::node_image::Header,
    },
}

/// `fluxor provision`: a node's provisioning record, alone, in one UF2 with
/// an RP application image, or as the trailer of any other node image
/// (`provision`).
fn cmd_provision(a: &ProvisionArgs) -> Result<()> {
    if a.target.is_none() && a.image.is_none() {
        return Err(Error::Config(
            "fluxor provision: name the board (--target) or the image (--image)".into(),
        ));
    }
    if a.output.is_none() && !a.flash {
        return Err(Error::Config(
            "fluxor provision: write it somewhere: -o <FILE> or --flash".into(),
        ));
    }
    let mut values = provision::Values::default();
    for v in &a.values {
        values.add_json(v)?;
    }
    for s in &a.set {
        values.add_assignment(s)?;
    }
    for s in &a.set_file {
        values.add_file(s)?;
    }
    let project_root = crate::project::root_for_config(Path::new("."));

    // The image, the keys it declares, and the record they make.
    let mut blobs = std::collections::BTreeSet::new();
    // Where a UF2 image's header says its record lies.
    let mut named_at = None;
    let image = match &a.image {
        Some(p) => {
            let what = p.display().to_string();
            let bytes = std::fs::read(p).map_err(|e| Error::Config(format!("{what}: {e}")))?;
            let (image, config, bound) = match parse_uf2(&bytes) {
                Ok(memory) => {
                    let config = provision::uf2_config(&memory)
                        .map_err(|e| Error::Config(format!("{what}: {e}")))?;
                    let (_, header) = crate::find_node_image(&memory)?;
                    named_at = Some(header.record_addr);
                    (ProvisionImage::Uf2(bytes), config, header.record_bound)
                }
                Err(_) => {
                    let (at, header) = provision::find_raw_image(&bytes, &what)?;
                    let config = header.config(&bytes[at..]).to_vec();
                    (
                        ProvisionImage::Raw { bytes, at, header },
                        config,
                        header.record_bound,
                    )
                }
            };
            let keys = provision::keys(&config)?;
            let missing = provision::missing(&keys, &values);
            if !missing.is_empty() {
                let list: Vec<String> = missing
                    .iter()
                    .map(|(k, labels)| {
                        let at: Vec<&str> = labels.iter().map(String::as_str).collect();
                        format!("{k} (for {})", at.join(", "))
                    })
                    .collect();
                return Err(Error::Config(format!(
                    "{what} requires {} key(s) not given: {}",
                    missing.len(),
                    list.join("; ")
                )));
            }
            let unused: Vec<&str> = values.keys().filter(|k| !keys.contains_key(*k)).collect();
            if !unused.is_empty() {
                eprintln!(
                    "note: the image names no param with {} (kept in the record)",
                    unused.join(", ")
                );
            }
            blobs = keys
                .iter()
                .filter(|(_, u)| u.blob)
                .map(|(k, _)| k.clone())
                .collect();
            Some((image, config, bound))
        }
        None => None,
    };
    let rec = values.record(&blobs)?;
    if let Some((_, config, bound)) = &image {
        let bad = provision::malformed(config, &rec)?;
        if !bad.is_empty() {
            let keys = provision::keys(config)?;
            let list: Vec<String> = bad
                .iter()
                .map(|(k, l)| match keys.get(k).filter(|u| !u.names.is_empty()) {
                    Some(u) => format!("{k} (for {l}; one of: {})", u.names.join(", ")),
                    None => format!("{k} (for {l})"),
                })
                .collect();
            return Err(Error::Config(format!(
                "the image's params do not take the value of {}",
                list.join("; ")
            )));
        }
        if rec.len() as u64 > u64::from(*bound) {
            return Err(Error::Config(format!(
                "the record is {} bytes, over the {bound}-byte bound the image declares",
                rec.len()
            )));
        }
    }

    // The board an RP record is written for.
    let uf2_image = match &image {
        Some((ProvisionImage::Uf2(bytes), ..)) => Some(bytes),
        _ => None,
    };
    let target = match (&a.target, uf2_image) {
        (Some(t), _) => Some(target::load_target(t, &project_root)?),
        (None, Some(bytes)) => {
            let family = uf2::family_of(bytes).unwrap_or(0);
            let mut found = None;
            for silicon in ["rp2350", "rp2040"] {
                let t = target::load_target(silicon, &project_root)?;
                if t.build.as_ref().map(|b| b.uf2_family_id) == Some(family) {
                    found = Some(t);
                    break;
                }
            }
            Some(found.ok_or_else(|| {
                Error::Config(format!(
                    "the image's UF2 family {family:#010x} is no RP silicon's: name its board with --target"
                ))
            })?)
        }
        (None, None) => None,
    };
    let layout = target.as_ref().and_then(|t| t.graph_flash());
    let family = target
        .as_ref()
        .and_then(|t| t.build.as_ref().map(|b| b.uf2_family_id))
        .unwrap_or(UF2_FAMILY_RP2350);

    let raw_image = matches!(&image, Some((ProvisionImage::Raw { .. }, ..)));
    if raw_image && a.flash {
        return Err(Error::Config(
            "fluxor provision --flash writes an RP board; a node image of another target takes \
             its record as a trailer (-o <FILE>)"
                .into(),
        ));
    }
    let uf2_out = uf2_image.is_some()
        || a.flash
        || (!raw_image
            && a.output
                .as_ref()
                .is_some_and(|o| o.extension().is_some_and(|e| e.eq_ignore_ascii_case("uf2"))));
    let bytes = if let Some((ProvisionImage::Raw { bytes, at, header }, ..)) = &image {
        provision::with_trailer(bytes, *at, header, &rec)?
    } else if uf2_out {
        let layout = layout.ok_or_else(|| {
            Error::Config(format!(
                "board '{}' has no flash partition to write a provisioning record into: \
                 write the record's bytes instead (-o <FILE> not ending in .uf2)",
                a.target.as_deref().unwrap_or("?")
            ))
        })?;
        if let Some(at) = named_at.filter(|&at| at != provision::record_addr(&layout)) {
            return Err(Error::Config(format!(
                "the image keeps its record at {at:#x}, not in the provisioning sector of board                  '{}' ({:#x}): it was built for another board",
                a.target.as_deref().unwrap_or("?"),
                provision::record_addr(&layout)
            )));
        }
        let family = uf2_image.and_then(|b| uf2::family_of(b)).unwrap_or(family);
        let blocks = provision::record_uf2(&rec, &layout, family)?;
        match uf2_image {
            Some(img) => provision::merge_uf2(img, &blocks, &layout)?,
            None => {
                let mut b = blocks;
                fix_uf2_block_numbers(&mut b);
                b
            }
        }
    } else {
        // The record alone, for a board whose sector holds it.
        if layout.is_some() {
            provision::check_record_room(
                u32::try_from(rec.len()).unwrap_or(u32::MAX),
                u64::from(crate::modules::sdk_layout::flash_layout::PROVISION_SIZE),
                "the board's provisioning sector",
            )
            .map_err(|_| {
                Error::Config(format!(
                    "the record is {} bytes, over the {}-byte sector it is written to",
                    rec.len(),
                    crate::modules::sdk_layout::flash_layout::PROVISION_SIZE
                ))
            })?;
        }
        rec.clone()
    };

    let keys: Vec<&str> = values.keys().collect();
    if let Some(out) = &a.output {
        write_private(out, &bytes)?;
        println!(
            "provision {}: {} key(s) ({}){}",
            out.display(),
            keys.len(),
            keys.join(", "),
            if image.is_some() {
                ", with the image"
            } else {
                ""
            }
        );
    }
    if a.flash {
        let file = match &a.output {
            Some(out) if uf2_out => out.clone(),
            _ => {
                let f = std::env::temp_dir()
                    .join(format!("fluxor-provision-{}.uf2", std::process::id()));
                write_private(&f, &bytes)?;
                f
            }
        };
        let status = std::process::Command::new("picotool")
            .arg("load")
            .arg(&file)
            .status()
            .map_err(|e| Error::Config(format!("picotool: {e}")));
        if a.output.as_ref() != Some(&file) {
            let _ = std::fs::remove_file(&file);
        }
        if !status?.success() {
            return Err(Error::Config(
                "picotool load failed: is the board attached and in BOOTSEL?".into(),
            ));
        }
        let _ = std::process::Command::new("picotool")
            .arg("reboot")
            .status();
        println!("provision: written to the board ({} key(s))", keys.len());
    }
    Ok(())
}

/// Scenario flow for an in-memory `Scenario` synthesised from a graph
/// YAML's inline `scenario:` block. Mirrors `cmd_run_scenario` but
/// skips the file parse (the caller has already done it). `host_path`
/// is the graph YAML — used by `revalidate_all` for path resolution
/// (companion graph references resolve relative to it) and by error
/// messages.
fn cmd_run_inline_scenario(
    s: scenario::Scenario,
    host_path: &Path,
    flags: &RunFlags,
    verbose: bool,
) -> Result<()> {
    scenario::validate(&s, host_path)?;

    if flags.validate_only {
        scenario::revalidate_all(&s, host_path)?;
        println!(
            "graph {} (inline scenario): validation passed ({} component(s), {} binding(s); \
             host re-validation green).",
            host_path.display(),
            s.components.len(),
            s.bindings.len()
        );
        return Ok(());
    }
    if flags.print_synthesised {
        match scenario::render_synthesised_host(&s, host_path)? {
            Some(yaml) => print!("{yaml}"),
            None => eprintln!(
                "graph {}: no synthesised host (no `host:` block is declared).",
                host_path.display()
            ),
        }
        return Ok(());
    }
    if let Some(comp) = &flags.print_merged {
        print!(
            "{}",
            scenario::render_merged_component(comp, &s, host_path)?
        );
        return Ok(());
    }
    if flags.graph {
        print!("{}", scenario::render_graphviz(&s));
        return Ok(());
    }

    spawn_scenario(&s, host_path, flags, verbose)
}

/// Scenario dispatcher: the dump-only flags and `--validate` return
/// early; anything else spawns the scenario.
fn cmd_run_scenario(scenario_path: &Path, flags: &RunFlags, _verbose: bool) -> Result<()> {
    let s = scenario::parse(scenario_path)?;
    scenario::validate(&s, scenario_path)?;

    if flags.validate_only {
        scenario::revalidate_all(&s, scenario_path)?;
        println!(
            "scenario {}: validation passed ({} component(s), {} binding(s); \
             host re-validation green).",
            scenario_path.display(),
            s.components.len(),
            s.bindings.len()
        );
        return Ok(());
    }

    if flags.print_synthesised {
        match scenario::render_synthesised_host(&s, scenario_path)? {
            Some(yaml) => print!("{yaml}"),
            None => {
                eprintln!(
                    "scenario {}: no synthesised host (no `host:` block is declared).",
                    scenario_path.display()
                );
            }
        }
        return Ok(());
    }

    if let Some(comp) = &flags.print_merged {
        print!(
            "{}",
            scenario::render_merged_component(comp, &s, scenario_path)?
        );
        return Ok(());
    }

    if flags.graph {
        print!("{}", scenario::render_graphviz(&s));
        return Ok(());
    }

    spawn_scenario(&s, scenario_path, flags, _verbose)
}

/// While held, what this process writes to stdout goes to stderr.
pub(crate) struct StdoutToStderr {
    /// The process's own stdout, kept to put back.
    saved: i32,
}

impl StdoutToStderr {
    pub(crate) fn hold() -> Self {
        use std::io::Write;
        let _ = std::io::stdout().flush();
        // SAFETY: `dup` and `dup2` over the process's standard descriptors;
        // a failed `dup` answers -1, which `drop` leaves alone.
        let saved = unsafe {
            let saved = libc::dup(1);
            if saved >= 0 {
                libc::dup2(2, 1);
            }
            saved
        };
        Self { saved }
    }
}

impl Drop for StdoutToStderr {
    fn drop(&mut self) {
        use std::io::Write;
        let _ = std::io::stdout().flush();
        if self.saved >= 0 {
            // SAFETY: `saved` is the descriptor `hold` duplicated; it is
            // put back as stdout and closed once.
            unsafe {
                libc::dup2(self.saved, 1);
                libc::close(self.saved);
            }
        }
    }
}

/// Spawn a scenario: build every wasm component (passive — its wasm bundle is
/// served from the document root) and every other component (active —
/// one runtime process each), plus the synthesised host if
/// `host:` is declared. Then:
///
///   - `sequential: true` runs active components one at a time in
///     declaration order, propagating the first non-zero exit and
///     enforcing per-component `duration:` (SIGTERM → SIGKILL after
///     2 s). This is the codec-test-harness mode; it has no host.
///   - Otherwise spawn all actives in parallel, wait for any to exit,
///     SIGTERM the rest, and propagate the first exit.
///
/// In both cases Ctrl-C in the terminal sends SIGINT to the
/// foreground process group; each spawned runtime inherits it
/// and dies, and our `.wait()` returns the propagated exit status.
fn spawn_scenario(
    scenario: &scenario::Scenario,
    scenario_path: &Path,
    flags: &RunFlags,
    verbose: bool,
) -> Result<()> {
    scenario::revalidate_all(scenario, scenario_path)?;

    let scenario_dir = scenario_path
        .parent()
        .ok_or_else(|| Error::Config("scenario path has no parent dir".into()))?;

    // --- 1: build every component, classified by effective target. ---
    let images = RunImages::new(
        &crate::project::root_for_config(scenario_path),
        crate::target::build_host()?.name,
    )?;
    let mut actives: Vec<ActiveComponent> = Vec::new();
    for (comp_name, comp) in &scenario.components {
        let target = scenario::effective_target(scenario_path, comp);
        if target == "wasm" {
            // Passive: build the wasm bundle where the document root's
            // `fluxor.wasm` link points.
            let graph_rel = comp
                .graph
                .as_ref()
                .ok_or_else(|| Error::Config(format!("component `{comp_name}` has no `graph:`")))?;
            let graph_abs = scenario_dir.join(graph_rel);
            let bundle_target = scenario::wasm_bundle_target_path(scenario_path, comp_name, comp)?;
            eprintln!(
                "[scenario] {}: building component `{}` (wasm, {}) → {}",
                scenario.name,
                comp_name,
                graph_abs.display(),
                bundle_target.display()
            );
            build_one(&graph_abs, Some(&bundle_target), verbose)?;
            continue;
        }

        // Active: write the component's config as the run builds it
        // (its `runtime_override:` applied), build, and queue for spawn.
        let merged_yaml = scenario::write_component_yaml(comp_name, scenario, scenario_path)?;
        eprintln!(
            "[scenario] {}: building component `{}` ({}) → {}",
            scenario.name,
            comp_name,
            target,
            merged_yaml.display()
        );
        let label = format!("component/{comp_name}");
        let image = crate::target::is_process_target(&target).then(|| images.image(&label));
        let build = build_one(&merged_yaml, image.as_deref(), verbose)?;
        let Some(runtime) = build.runtime.clone() else {
            return Err(Error::Config(format!(
                "scenario {}: component `{}` built for target {target:?}, which is no process \
                 host; only a process host's components are spawned (a `runtime_override:` \
                 naming one runs a silicon graph as a process).",
                scenario_path.display(),
                comp_name,
            )));
        };
        let port = comp.port;
        actives.push(ActiveComponent {
            display: comp_name.clone(),
            runtime: require_runtime(runtime)?,
            facts: images.facts(&label),
            image: build.output_path.clone(),
            port,
            url: port.map(|p| format!("http://localhost:{p}/")),
            duration: comp
                .duration
                .map(|d| std::time::Duration::from_secs(d as u64)),
        });
    }

    // --- 2: synthesised host (acts like another active component). ---
    if let Some(host_yaml) = scenario::write_synthesised_host_yaml(scenario, scenario_path)? {
        eprintln!(
            "[scenario] {}: synthesised host written to {}",
            scenario.name,
            host_yaml.display()
        );
        let host_build = build_one(&host_yaml, Some(&images.image("host")), verbose)?;
        let Some(runtime) = host_build.runtime.clone() else {
            return Err(Error::Config(format!(
                "scenario {}: synthesised host built for family {:?}, which is no process host",
                scenario_path.display(),
                host_build.family
            )));
        };
        actives.push(ActiveComponent {
            display: "host".into(),
            runtime: require_runtime(runtime)?,
            facts: images.facts("host"),
            image: host_build.output_path.clone(),
            port: scenario::synthesised_host_port(scenario),
            url: scenario::synthesised_host_url(scenario),
            duration: None,
        });
    }

    if actives.is_empty() {
        return Err(Error::Config(format!(
            "scenario {}: no active components to spawn (every component is wasm and no \
             `host:` block is declared).",
            scenario_path.display()
        )));
    }

    // --- 3: spawn — sequential or parallel. ---
    if scenario.sequential {
        run_actives_sequential(&scenario.name, actives, flags, scenario_path)
    } else {
        run_actives_parallel(&scenario.name, actives, flags, scenario_path)
    }
}

/// The runtime binary a process host's image runs on, which must have been
/// built.
fn require_runtime(runtime: PathBuf) -> Result<PathBuf> {
    if !runtime.exists() {
        return Err(Error::Config(format!(
            "runtime binary not found at {}. Run `make build` first.",
            runtime.display()
        )));
    }
    Ok(runtime)
}

/// The node images one `fluxor run` builds and runs, in a directory of its
/// own: `target/<host>/runs/<pid>/` under the project. A runtime reads its
/// image for as long as it runs, so a run never shares one: another run of
/// the same graph, or of a graph of the same name (every scenario's
/// synthesised `host.yaml`), builds into its own directory and cannot
/// rewrite an image under a running process. The directory goes when the
/// run ends.
struct RunImages {
    dir: PathBuf,
}

impl RunImages {
    /// The run directory of a process host `host` (its target id).
    fn new(project_root: &Path, host: &str) -> Result<Self> {
        let dir = project_root
            .join("target")
            .join(host)
            .join("runs")
            .join(std::process::id().to_string());
        // A directory a run that died left under this process id holds
        // nothing this run reads.
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        Ok(Self { dir })
    }

    /// Where the image `label` names is built: `<label>/node.img`.
    fn image(&self, label: &str) -> PathBuf {
        self.dir.join(label).join("node.img")
    }

    /// The node facts directory of the runtime that runs `label`'s image:
    /// `<label>/facts/`, where its net provider reports its bound endpoints.
    fn facts(&self, label: &str) -> PathBuf {
        self.dir.join(label).join("facts")
    }
}

impl Drop for RunImages {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// One active (= spawned-as-a-kernel-process) component in a
/// scenario. Built ahead of the spawn loop; the spawn loop just
/// invokes the component's runtime with the node image.
struct ActiveComponent {
    /// Display name — the scenario component name, or `"host"` for
    /// the synthesised host.
    display: String,
    /// The process host runtime binary the image runs on.
    runtime: PathBuf,
    /// The node facts directory the runtime is told (`facts_dir`), where
    /// readiness is read ([`scenario_readiness_probe`]).
    facts: PathBuf,
    /// The node image the component's build wrote.
    image: PathBuf,
    /// The port the component listens on: its scenario `port:`, or the
    /// host's. `None` for a headless component — the readiness probe
    /// degrades to "child still alive after a startup grace period".
    port: Option<u16>,
    url: Option<String>,
    duration: Option<std::time::Duration>,
}

/// Sequential mode: run actives one at a time. First non-zero exit
/// aborts the scenario.
fn run_actives_sequential(
    name: &str,
    actives: Vec<ActiveComponent>,
    flags: &RunFlags,
    scenario_path: &Path,
) -> Result<()> {
    for (i, a) in actives.into_iter().enumerate() {
        eprintln!(
            "[scenario] {}: [sequential {}/N] starting `{}`",
            name,
            i + 1,
            a.display
        );
        let status = spawn_and_wait_one(name, &a, flags, scenario_path)?;
        eprintln!(
            "[scenario] {}: [sequential {}/N] `{}` exit {}",
            name,
            i + 1,
            a.display,
            status
        );
        if !status.success() {
            return Err(Error::Config(format!(
                "scenario {}: sequential mode aborted — `{}` exited with status {}",
                scenario_path.display(),
                a.display,
                status
            )));
        }
    }
    Ok(())
}

/// Parallel mode: spawn every active, race them for exit. First to
/// exit propagates its status; the rest get SIGTERMed (then SIGKILL
/// after 2 s if they linger).
fn run_actives_parallel(
    name: &str,
    actives: Vec<ActiveComponent>,
    flags: &RunFlags,
    scenario_path: &Path,
) -> Result<()> {
    let mut spawned: Vec<SpawnedActive> = Vec::new();
    for a in actives {
        eprintln!(
            "[scenario] {}: spawning `{}` (image={})",
            name,
            a.display,
            a.image.display()
        );
        let s = spawn_one(&a, scenario_path)?;
        spawned.push(s);
    }

    // Run readiness probes for each spawned child in parallel.
    let deadline_per_child = std::time::Duration::from_secs(5);
    let mut probe_error: Option<(String, ReadyOutcome)> = None;
    for s in spawned.iter_mut() {
        let outcome = race_probe(&mut s.child, &s.probe, s.port, deadline_per_child);
        match outcome {
            ReadyOutcome::Ready => {
                if let Some(u) = &s.url {
                    eprintln!("[scenario] {}: ready — `{}` at {}", name, s.display, u);
                }
            }
            other => {
                let disp = s.display.clone();
                probe_error = Some((disp, other));
                break;
            }
        }
    }
    if let Some((disp, outcome)) = probe_error {
        match outcome {
            ReadyOutcome::ChildExited(status) => {
                eprintln!("[scenario] {name}: `{disp}` exited during startup ({status})");
                teardown_remaining(&mut spawned);
                return Err(Error::Config(format!(
                    "scenario {}: component `{}` exited before its http listener bound \
                     (status {}). The kernel's diagnostic appears above.",
                    scenario_path.display(),
                    disp,
                    status
                )));
            }
            ReadyOutcome::Timeout => {
                eprintln!("[scenario] {name}: `{disp}` did not bind within 5 s");
                teardown_remaining(&mut spawned);
                return Err(Error::Config(format!(
                    "scenario {}: component `{}` did not bind its http listener within 5 s.",
                    scenario_path.display(),
                    disp
                )));
            }
            ReadyOutcome::Ready => unreachable!(),
        }
    }

    // Optional --open: launch the browser on the first non-host URL,
    // falling back to the synth host URL.
    if flags.open {
        if let Some(s) = spawned
            .iter()
            .find(|s| s.url.is_some() && s.display != "host")
            .or_else(|| spawned.iter().find(|s| s.url.is_some()))
        {
            launch_browser(s.url.as_ref().unwrap());
        }
    }

    // Wait for any spawned child to exit; tear down the rest.
    let first_exit = wait_first_exit(&mut spawned);
    teardown_remaining(&mut spawned);
    if !first_exit.success() {
        return Err(Error::Config(format!(
            "scenario {}: one component exited with status {}",
            scenario_path.display(),
            first_exit
        )));
    }
    eprintln!("[scenario] {name}: terminated cleanly");
    Ok(())
}

/// Spawn one active and wait for it, honouring `duration:` if set.
fn spawn_and_wait_one(
    name: &str,
    active: &ActiveComponent,
    flags: &RunFlags,
    scenario_path: &Path,
) -> Result<std::process::ExitStatus> {
    let mut s = spawn_one(active, scenario_path)?;
    let outcome = race_probe(
        &mut s.child,
        &s.probe,
        s.port,
        std::time::Duration::from_secs(5),
    );
    match outcome {
        ReadyOutcome::Ready => {
            if let Some(u) = &s.url {
                eprintln!("[scenario] {}: ready — `{}` at {}", name, s.display, u);
            }
            if flags.open {
                if let Some(u) = &s.url {
                    launch_browser(u);
                }
            }
        }
        ReadyOutcome::ChildExited(status) => {
            if let Some(p) = s.probe.take() {
                p.join();
            }
            return Err(Error::Config(format!(
                "scenario {}: component `{}` exited before its http listener bound \
                 (status {}). The kernel's diagnostic appears above.",
                scenario_path.display(),
                s.display,
                status
            )));
        }
        ReadyOutcome::Timeout => {
            let _ = s.child.kill();
            let _ = s.child.wait();
            if let Some(p) = s.probe.take() {
                p.join();
            }
            return Err(Error::Config(format!(
                "scenario {}: component `{}` did not bind its http listener within 5 s.",
                scenario_path.display(),
                s.display
            )));
        }
    }

    let outcome = if let Some(d) = active.duration {
        wait_with_duration(&mut s.child, d)
    } else {
        let status = s
            .child
            .wait()
            .map_err(|e| Error::Config(format!("waiting for {}: {}", s.display, e)))?;
        DurationOutcome::NaturalExit(status)
    };
    if let Some(p) = s.probe.take() {
        p.join();
    }
    Ok(match outcome {
        // Natural exit on its own → caller decides based on status.
        DurationOutcome::NaturalExit(s) => s,
        // Duration expired → component ran for as long as the
        // scenario asked. Treat as success regardless of the signal
        // that wound it down.
        DurationOutcome::DurationExpired => synthetic_success_exit_status(),
    })
}

/// Outcome of [`wait_with_duration`]. Distinguishes "child exited on
/// its own" (caller decides based on the status) from "we killed it
/// because its `duration:` expired" (sequential mode treats that as
/// success — the scenario specified that wall-clock budget).
enum DurationOutcome {
    NaturalExit(std::process::ExitStatus),
    DurationExpired,
}

fn synthetic_success_exit_status() -> std::process::ExitStatus {
    // Build a "exit 0" ExitStatus.  Unix-only; the spawn paths are
    // unix only by construction.
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        std::process::ExitStatus::from_raw(0)
    }
    #[cfg(not(unix))]
    {
        unimplemented!("scenario runner is unix-only");
    }
}

struct SpawnedActive {
    display: String,
    child: std::process::Child,
    probe: Option<scenario_readiness_probe::Probe>,
    port: Option<u16>,
    url: Option<String>,
}

fn spawn_one(active: &ActiveComponent, _scenario_path: &Path) -> Result<SpawnedActive> {
    std::fs::create_dir_all(&active.facts)?;
    let mut cmd = std::process::Command::new(&active.runtime);
    // The runtime names its node facts directory beside its `--plan`; no
    // plan file is there, so none is staged.
    cmd.arg("--image")
        .arg(&active.image)
        .arg("--plan")
        .arg(active.facts.join("plan"))
        .stderr(std::process::Stdio::piped());
    let mut child = tie_to_parent(&mut cmd)
        .and_then(|c| c.spawn())
        .map_err(|e| {
            Error::Config(format!(
                "spawning {} for `{}`: {}",
                active.runtime.display(),
                active.display,
                e
            ))
        })?;
    let stderr_pipe = child.stderr.take().ok_or_else(|| {
        Error::Config(format!(
            "`{}`: the runtime has no stderr pipe",
            active.display
        ))
    })?;
    let probe = scenario_readiness_probe::Probe::start(
        stderr_pipe,
        active.facts.clone(),
        active.port.unwrap_or(0),
    );
    Ok(SpawnedActive {
        display: active.display.clone(),
        child,
        probe: Some(probe),
        port: active.port,
        url: active.url.clone(),
    })
}

fn race_probe(
    child: &mut std::process::Child,
    probe: &Option<scenario_readiness_probe::Probe>,
    port: Option<u16>,
    deadline: std::time::Duration,
) -> ReadyOutcome {
    let probe = probe.as_ref().expect("probe must exist while spawned");
    let start = std::time::Instant::now();
    // For headless components (no port) the probe never fires; we
    // grant a short startup grace period then declare "ready" if the
    // child is still alive.
    let headless_grace = std::time::Duration::from_millis(500);
    loop {
        if probe.ready() {
            return ReadyOutcome::Ready;
        }
        if let Some(status) = child.try_wait().ok().flatten() {
            return ReadyOutcome::ChildExited(status);
        }
        let elapsed = start.elapsed();
        if port.is_none() && elapsed >= headless_grace {
            return ReadyOutcome::Ready;
        }
        if elapsed >= deadline {
            return ReadyOutcome::Timeout;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// Wait up to `duration` for the child to exit on its own. After
/// the deadline, SIGTERM; after another 2 s, SIGKILL. Returns
/// [`DurationOutcome::NaturalExit`] iff the child died on its own,
/// otherwise [`DurationOutcome::DurationExpired`].
fn wait_with_duration(
    child: &mut std::process::Child,
    duration: std::time::Duration,
) -> DurationOutcome {
    let deadline = std::time::Instant::now() + duration;
    while std::time::Instant::now() < deadline {
        if let Some(s) = child.try_wait().ok().flatten() {
            return DurationOutcome::NaturalExit(s);
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    // Duration expired — wind the child down. SIGTERM, 2 s grace,
    // SIGKILL. We treat all of these as "duration expired", not
    // failure — the scenario asked for this wall-clock budget.
    let _ = child.kill();
    let grace = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while std::time::Instant::now() < grace {
        if child.try_wait().ok().flatten().is_some() {
            return DurationOutcome::DurationExpired;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let _ = child.wait();
    DurationOutcome::DurationExpired
}

fn wait_first_exit(spawned: &mut [SpawnedActive]) -> std::process::ExitStatus {
    loop {
        for s in spawned.iter_mut() {
            if let Some(status) = s.child.try_wait().ok().flatten() {
                return status;
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

fn teardown_remaining(spawned: &mut [SpawnedActive]) {
    for s in spawned.iter_mut() {
        if s.child.try_wait().ok().flatten().is_none() {
            let _ = s.child.kill();
        }
    }
    // Grace period.
    std::thread::sleep(std::time::Duration::from_millis(500));
    for s in spawned.iter_mut() {
        let _ = s.child.wait();
    }
    for s in spawned.iter_mut() {
        if let Some(probe) = s.probe.take() {
            probe.join();
        }
    }
}

fn launch_browser(url: &str) {
    let cmd = if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    match std::process::Command::new(cmd).arg(url).spawn() {
        Ok(_) => eprintln!("[scenario]   --open: launched `{cmd}` on {url}"),
        Err(e) => eprintln!(
            "[scenario]   --open: WARNING failed to launch `{cmd}` ({e}); open {url} manually"
        ),
    }
}

/// Outcome of racing the readiness probe against the spawned
/// runtime's exit status.  Used by
/// [`spawn_single_component_scenario`].
enum ReadyOutcome {
    Ready,
    ChildExited(std::process::ExitStatus),
    Timeout,
}

/// Readiness-probe machinery for the scenario runner.
///
///   - **stderr tee**: a thread reads the runtime's stderr line-by-line and
///     forwards each line to our own stderr, so the user still sees kernel
///     logs in real time;
///   - **readiness**: the component is ready once its node's net provider
///     reports a bound endpoint on the component's port, in the node fact
///     `bound_endpoints` (`fluxor_contracts::node_facts`) it writes in the
///     facts directory the runtime names, from a writer that is still the
///     process that wrote it.
///
/// Readiness is taken from that fact alone, never from polling the port: a
/// TCP connect succeeds against any other process already holding it (a
/// stale `python3 -m http.server`, say), which reads as ready when the
/// scenario has not even bound.
mod scenario_readiness_probe {
    use std::io::{BufRead, BufReader, Read};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    pub struct Probe {
        facts: std::path::PathBuf,
        port: u16,
        tee_handle: Option<std::thread::JoinHandle<()>>,
        stop: Arc<AtomicBool>,
    }

    impl Probe {
        pub fn start<R: Read + Send + 'static>(
            stderr: R,
            facts: std::path::PathBuf,
            port: u16,
        ) -> Self {
            let stop = Arc::new(AtomicBool::new(false));
            let tee_handle = std::thread::spawn(move || {
                let reader = BufReader::new(stderr);
                for line in reader.lines() {
                    let Ok(line) = line else { break };
                    // Tee: forward to our own stderr so users see logs.
                    eprintln!("{line}");
                }
            });

            Self {
                facts,
                port,
                tee_handle: Some(tee_handle),
                stop,
            }
        }

        /// Non-blocking: does the node's `bound_endpoints` fact list a
        /// listener on the component's port?
        pub fn ready(&self) -> bool {
            fluxor_tools::node_agent::read_bound_endpoints_at(&self.facts)
                .is_some_and(|records| records.iter().any(|r| r.port == self.port))
        }

        /// Tear down the probe.  The stderr tee thread terminates on
        /// EOF, which happens when the runtime's stderr closes (i.e.
        /// when the child exits).
        pub fn join(mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(h) = self.tee_handle.take() {
                let _ = h.join();
            }
        }
    }
}

fn cmd_run(
    config_path: &Path,
    ca: Option<&Path>,
    record: Option<&[u8]>,
    module_root: Option<&Path>,
    runtime_flags: &[String],
    app_args: &[String],
    verbose: bool,
) -> Result<()> {
    // Synced fmods and the runtime binary live under `target/`, which
    // `cargo clean` wipes; refill lockfile-recorded holes before running.
    let project_root = crate::project::root_for_config(config_path);
    fluxor_tools::store_sync::ensure_synced(&project_root)
        .map_err(|e| Error::Config(e.to_string()))?;

    // A process host's run builds its node image into a directory of its
    // own.
    let target = resolve_target(
        &stack_expand::load_graph(config_path, &project_root)?,
        None,
        &project_root,
    )?;
    let process = target.is_process();
    let images = if process {
        Some(RunImages::new(&project_root, &target.id)?)
    } else {
        None
    };
    let stem = config_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("graph");
    let image_path = images.as_ref().map(|i| i.image(stem));
    // A process host run's stdout is the graph's own (a `cli` graph writes
    // its output there), so the build's report goes to stderr.
    let result = {
        let _report = process.then(StdoutToStderr::hold);
        build_one_from(config_path, image_path.as_deref(), module_root, verbose)?
    };

    if ca.is_some() && result.runtime.is_none() {
        return Err(Error::Config(
            "fluxor run --ca: operator anchors apply to a process host's runs only".into(),
        ));
    }
    if !runtime_flags.is_empty() && result.runtime.is_none() {
        return Err(Error::Config(
            "fluxor run --runtime-flag: runtime flags apply to a process host's runs only".into(),
        ));
    }
    if record.is_some() && result.runtime.is_none() {
        return Err(Error::Config(
            "fluxor run --provision: a record applies to a process host's runs only; \
             `fluxor provision` writes one for a board"
                .into(),
        ));
    }

    match result.family.as_str() {
        _ if result.runtime.is_some() => {
            let out_dir = result.output_path.parent().unwrap();
            let mut image = result.output_path.clone();
            // Operator anchors go into a copy of the built image, named for
            // what it is, so the build product itself carries exactly what
            // the graph said.
            if let Some(pem) = ca {
                let widened = out_dir.join("graph.operator.img");
                let seed =
                    crate::signing::seed(None, &crate::project::root_for_config(config_path))?;
                workload_src::write_widened_image(&image, &widened, pem, seed.as_ref())?;
                image = widened;
            }
            // The node's record rides after the image as its trailer, in a
            // copy readable by this user alone (it holds secrets).
            if let Some(rec) = record {
                let bytes = std::fs::read(&image)?;
                let what = image.display().to_string();
                let header = crate::node_image::read(&bytes, &what)?;
                let provisioned = out_dir.join("graph.provisioned.img");
                write_private(
                    &provisioned,
                    &provision::with_trailer(&bytes, 0, &header, rec)?,
                )?;
                image = provisioned;
            }
            // The runtime is the target's, under the resolved project root, so
            // `fluxor run <config>` finds it regardless of the caller's cwd.
            let runtime = require_runtime(result.runtime.clone().unwrap_or_default())?;

            eprintln!("Running: {} --image {}", runtime.display(), image.display());

            let mut cmd = std::process::Command::new(&runtime);
            cmd.arg("--image").arg(&image).args(runtime_flags);
            // Everything after `--` is the program's, passed on exactly as
            // `fluxor exec` passes an applet's. Without this a graph that
            // takes arguments could only be run once installed, which made
            // the source tree the awkward way to try one.
            if !app_args.is_empty() {
                cmd.arg("--");
                for a in app_args {
                    cmd.arg(a);
                }
            }
            let status = run_tied(&mut cmd)?;
            // The run is over: its images go before a signal ends this
            // process, which would skip the drop.
            drop(images);
            exit_if_signalled(&status);

            // The run's status is the program's: the runtime has said why it
            // ended (a module its fault policy terminated exits 70,
            // `EX_SOFTWARE`), and a caller tells the reasons apart by code.
            match status.code() {
                Some(0) => {}
                Some(code) => std::process::exit(code),
                None => {
                    return Err(Error::Config(format!(
                        "{} exited with status {status}",
                        runtime.display()
                    )))
                }
            }
        }
        "bcm" => {
            eprintln!("Use 'fluxor flash' for hardware targets");
            return Err(Error::Config(
                "Cannot run BCM hardware targets directly. Use 'fluxor flash' instead.".into(),
            ));
        }
        "rp2" => {
            eprintln!("Use 'fluxor flash' for hardware targets");
            return Err(Error::Config(
                "Cannot run RP targets directly. Use 'fluxor flash' instead.".into(),
            ));
        }
        _ => {
            return Err(Error::Config(format!(
                "Unsupported target family '{}' for run",
                result.family
            )));
        }
    }

    Ok(())
}

fn cmd_flash(config_path: &Path, module_root: Option<&Path>, verbose: bool) -> Result<()> {
    let result = build_one_from(config_path, None, module_root, verbose)?;

    match result.family.as_str() {
        "rp2" => {
            // Look for mounted Pico in BOOTSEL mode
            let mut mount_point = None;
            if let Ok(entries) = std::fs::read_dir("/media") {
                for entry in entries.flatten() {
                    let user_dir = entry.path();
                    if user_dir.is_dir() {
                        if let Ok(sub_entries) = std::fs::read_dir(&user_dir) {
                            for sub in sub_entries.flatten() {
                                let p = sub.path();
                                if p.file_name().is_some_and(|n| n == "RPI-RP2") {
                                    mount_point = Some(p);
                                    break;
                                }
                            }
                        }
                    }
                    if mount_point.is_some() {
                        break;
                    }
                }
            }

            // Also check /run/media/ (some distros)
            if mount_point.is_none() {
                if let Ok(entries) = std::fs::read_dir("/run/media") {
                    for entry in entries.flatten() {
                        let user_dir = entry.path();
                        if user_dir.is_dir() {
                            if let Ok(sub_entries) = std::fs::read_dir(&user_dir) {
                                for sub in sub_entries.flatten() {
                                    let p = sub.path();
                                    if p.file_name().is_some_and(|n| n == "RPI-RP2") {
                                        mount_point = Some(p);
                                        break;
                                    }
                                }
                            }
                        }
                        if mount_point.is_some() {
                            break;
                        }
                    }
                }
            }

            if let Some(ref mp) = mount_point {
                let dest = mp.join(result.output_path.file_name().unwrap_or_default());
                eprintln!(
                    "Copying {} -> {}",
                    result.output_path.display(),
                    dest.display()
                );
                std::fs::copy(&result.output_path, &dest)?;
                println!(
                    "\x1b[1;32mFlashed\x1b[0m {}",
                    result
                        .output_path
                        .file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                );
            } else {
                // Try picotool as fallback
                let picotool = std::process::Command::new("picotool")
                    .args(["load", "-f"])
                    .arg(&result.output_path)
                    .status();

                match picotool {
                    Ok(status) if status.success() => {
                        println!(
                            "\x1b[1;32mFlashed\x1b[0m {} via picotool",
                            result
                                .output_path
                                .file_name()
                                .unwrap_or_default()
                                .to_string_lossy()
                        );
                    }
                    _ => {
                        return Err(Error::Config(
                            "No Pico found in BOOTSEL mode (checked /media/*/RPI-RP2/) and picotool not available. \
                             Hold BOOTSEL and plug in the Pico, then retry."
                                .into(),
                        ));
                    }
                }
            }
        }
        "bcm" => {
            let is_pi5 = result
                .board_id
                .as_deref()
                .map(|b| b == "pi5")
                .unwrap_or(false);

            if is_pi5 {
                let dest = PathBuf::from("/boot/firmware/kernel8.img");
                eprintln!(
                    "\x1b[1;33mWarning:\x1b[0m This will replace {}",
                    dest.display()
                );
                eprintln!(
                    "Copying {} -> {}",
                    result.output_path.display(),
                    dest.display()
                );
                std::fs::copy(&result.output_path, &dest)?;
                println!("\x1b[1;32mFlashed\x1b[0m kernel8.img — reboot to apply");
            } else {
                return Err(Error::Config("Only pi5 targets support flash.".into()));
            }
        }
        _ if result.runtime.is_some() => {
            return Err(Error::Config(
                "A process host's targets run directly. Use 'fluxor run' instead.".into(),
            ));
        }
        _ => {
            return Err(Error::Config(format!(
                "Unsupported target family '{}' for flash",
                result.family
            )));
        }
    }

    Ok(())
}

/// Generate / inspect an Ed25519 signing keypair. Ensures a 32-byte private
/// seed exists at `key_path` (generated 0600 from the OS RNG if absent, or
/// `--force`d), then prints the matching 64-hex-char PUBLIC key to stdout —
/// the value a kernel image carries as its signing root (`fluxor build
/// --root`), which verifies module and node-image signatures. Human
/// notes go to stderr so stdout is exactly the pubkey (capturable in
/// `$(...)`).
fn cmd_keygen(key_path: &PathBuf, force: bool) -> Result<()> {
    use std::fs;
    use std::io::Write as _;

    let exists = key_path.exists();
    if !exists || force {
        // Exactly 32 bytes from the OS RNG (the build host). MUST use
        // read_exact, not fs::read — /dev/urandom is an endless stream and
        // reading it to EOF never returns (OOMs).
        use std::io::Read as _;
        let mut seed = [0u8; 32];
        fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut seed))
            .map_err(|e| Error::Module(format!("read /dev/urandom: {e}")))?;
        if let Some(dir) = key_path.parent() {
            if !dir.as_os_str().is_empty() {
                fs::create_dir_all(dir)
                    .map_err(|e| Error::Module(format!("mkdir {}: {e}", dir.display())))?;
            }
        }
        let mut f = fs::File::create(key_path)
            .map_err(|e| Error::Module(format!("create {}: {e}", key_path.display())))?;
        // 0600 — a signing seed must not be world/group readable.
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mut perm = f
                .metadata()
                .map_err(|e| Error::Module(format!("stat key: {e}")))?
                .permissions();
            perm.set_mode(0o600);
            f.set_permissions(perm)
                .map_err(|e| Error::Module(format!("chmod key: {e}")))?;
        }
        f.write_all(&seed)
            .map_err(|e| Error::Module(format!("write key: {e}")))?;
        eprintln!(
            "\x1b[1;32mGenerated\x1b[0m signing seed {} (0600){}",
            key_path.display(),
            if force && exists { " [rotated]" } else { "" }
        );
    } else {
        eprintln!("Using existing signing seed {}", key_path.display());
    }

    let seed_bytes = fs::read(key_path).map_err(|e| Error::Module(format!("read key: {e}")))?;
    if seed_bytes.len() != 32 {
        return Err(Error::Module(format!(
            "key must be exactly 32 bytes, got {}",
            seed_bytes.len()
        )));
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&seed_bytes);
    let pk = crypto::derive_public_key(&seed);
    // stdout = JUST the pubkey hex, so `--root $(fluxor modules keygen …)` works.
    let mut s = String::with_capacity(64);
    for &b in pk.iter() {
        s.push_str(&format!("{b:02x}"));
    }
    println!("{s}");
    Ok(())
}

/// Sign a packed .fmod module with an Ed25519 seed, appending a v2 manifest
/// carrying the signature + signer fingerprint. Writes either in place or to
/// `output`.
/// `fmod` signed by `seed`: the signed module, the signer's public key and
/// its fingerprint. The integrity hash is stamped and the signature taken
/// over the signing envelope (`fmod::signing_envelope`), the bytes the
/// kernel loader verifies.
pub(crate) fn sign_fmod(fmod: &[u8], seed: &[u8; 32]) -> Result<(Vec<u8>, [u8; 32], [u8; 32])> {
    use modules::MODULE_HEADER_SIZE;
    if fmod.len() < MODULE_HEADER_SIZE {
        return Err(Error::Module("fmod file too small".into()));
    }

    // Locate the manifest section from the module header.
    let h = fluxor_abi::wire::fmod::header::Header::read(fmod)
        .ok_or_else(|| Error::Module("fmod file too small".into()))?;
    let code_size = h.code_size as usize;
    let data_size = h.data_size as usize;
    let export_table_size = h.export_count as usize * 8;
    let schema_size = h.schema_size as usize;
    let manifest_size = h.manifest_size as usize;

    let manifest_offset =
        MODULE_HEADER_SIZE + code_size + data_size + export_table_size + schema_size;
    if manifest_offset + manifest_size > fmod.len() {
        return Err(Error::Module("fmod truncated before manifest".into()));
    }

    let mut manifest =
        manifest::Manifest::from_bytes(&fmod[manifest_offset..manifest_offset + manifest_size])?;

    use sha2::Digest as _;
    // (1) Integrity hash = SHA256(code || data) — a corruption check, stored in
    // the manifest. Identical to what the module-pack step stamps, so unsigned
    // dev modules stay loadable; the kernel re-checks this on load.
    let code_data = &fmod[MODULE_HEADER_SIZE..MODULE_HEADER_SIZE + code_size + data_size];
    let mut ih = sha2::Sha256::new();
    ih.update(code_data);
    let mut integrity_hash = [0u8; 32];
    integrity_hash.copy_from_slice(&ih.finalize());

    // (2) The signature covers the signing envelope (`fmod::signing_envelope`,
    // the definition the kernel loader verifies against), not the integrity
    // hash, so a tampered header, export table, schema or manifest block
    // breaks it even though code||data is untouched. The envelope holds no
    // hash or signature bytes, so serializing with placeholders gives the
    // final layout; the real values are filled in afterwards.
    manifest.integrity_hash = Some(integrity_hash);
    manifest.signature = Some([0u8; 64]);
    manifest.signer_fp = Some([0u8; 32]);
    let layout = manifest.to_bytes();
    let mut h = sha2::Sha256::new();
    crate::fmod::signing_envelope(&fmod[..manifest_offset], &layout, |b| h.update(b))
        .map_err(|e| Error::Module(format!("manifest has no signing envelope: {e:?}")))?;
    let mut envelope_hash = [0u8; 32];
    envelope_hash.copy_from_slice(&h.finalize());

    let (pk, sig) = crypto::sign(seed, &envelope_hash);
    let signer_fp = crypto::sha256(&pk);
    if !crypto::verify(&pk, &envelope_hash, &sig) {
        return Err(Error::Module("internal: round-trip verify failed".into()));
    }

    // integrity_hash already set above (code||data); attach the signature.
    manifest.signature = Some(sig);
    manifest.signer_fp = Some(signer_fp);
    let new_manifest_bytes = manifest.to_bytes();
    let new_manifest_size = new_manifest_bytes.len();

    let mut out_bytes = Vec::with_capacity(manifest_offset + new_manifest_size);
    out_bytes.extend_from_slice(&fmod[..manifest_offset]);
    out_bytes.extend_from_slice(&new_manifest_bytes);

    let manifest_size_le = (new_manifest_size as u16).to_le_bytes();
    let at = fluxor_abi::wire::fmod::HEADER_MANIFEST_SIZE_AT;
    out_bytes[at..at + 2].copy_from_slice(&manifest_size_le);
    Ok((out_bytes, pk, signer_fp))
}

fn cmd_sign(
    input: &PathBuf,
    key_path: &Path,
    output: Option<&std::path::Path>,
    verbose: bool,
) -> Result<()> {
    use std::fs;

    let seed = crate::signing::read_seed(key_path)?;
    let fmod =
        fs::read(input).map_err(|e| Error::Module(format!("read {}: {}", input.display(), e)))?;
    let (out_bytes, pk, signer_fp) = sign_fmod(&fmod, &seed)?;

    let out_path = output.unwrap_or(input.as_path());
    fs::write(out_path, &out_bytes)
        .map_err(|e| Error::Module(format!("write {}: {}", out_path.display(), e)))?;

    use fluxor_tools::hash::hex;

    if verbose {
        println!("Signed {} ({} bytes)", out_path.display(), out_bytes.len());
        println!("  pubkey:    {}", hex(&pk));
        println!("  signer_fp: {}", hex(&signer_fp));
    } else {
        let full = hex(&pk);
        println!(
            "\x1b[1;32mSigned\x1b[0m {} pubkey={}...{}",
            out_path.display(),
            &full[..8],
            &full[full.len() - 8..]
        );
    }

    Ok(())
}

/// `fluxor lint hygiene` — drive the AST scanner over a project root,
/// honour `fluxor.toml::[ci.hygiene]`, and surface every violation in
/// a single pass. Exit code is non-zero on any violation or stale
/// exemption row.
fn cmd_lint_hygiene(project_root_override: Option<&Path>, json: bool) -> Result<()> {
    let root = match project_root_override {
        Some(p) => p.to_path_buf(),
        None => crate::project::root(),
    };

    let config = hygiene::Config::load(&root)
        .map_err(|e| Error::Config(format!("loading fluxor.toml: {e}")))?;
    let report =
        hygiene::scan(&root, &config).map_err(|e| Error::Config(format!("scanning: {e}")))?;

    if json {
        let payload = serde_json::json!({
            "files_scanned": report.files_scanned,
            "mode": match config.mode {
                hygiene::Mode::Strict => "strict",
                hygiene::Mode::Permissive => "permissive",
            },
            "violations": report.violations.iter().map(|v| serde_json::json!({
                "path": v.path.to_string_lossy(),
                "line": v.line,
                "rule": v.rule.as_str(),
                "message": v.message,
            })).collect::<Vec<_>>(),
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_default()
        );
        if !report.ok() {
            std::process::exit(1);
        }
        return Ok(());
    }

    for v in &report.violations {
        eprintln!(
            "\x1b[1;31m{rule}\x1b[0m {path}:{line}: {message}",
            rule = v.rule.as_str(),
            path = v.path.display(),
            line = v.line,
            message = v.message,
        );
    }
    // Guidance once per distinct rule, after the list. A rule with more than
    // one legitimate remedy has to say which applies when, and repeating that
    // on every line makes the advice the noise it exists to prevent.
    let mut explained = std::collections::BTreeSet::new();
    for v in &report.violations {
        if explained.insert(v.rule.as_str()) {
            if let Some(g) = v.rule.guidance() {
                eprintln!("\n  {g}\n");
            }
        }
    }

    let n_v = report.violations.len();
    if n_v == 0 {
        eprintln!(
            "\x1b[1;32mhygiene clean\x1b[0m ({} files scanned)",
            report.files_scanned,
        );
        return Ok(());
    }
    eprintln!(
        "\x1b[1;31mhygiene\x1b[0m {n_v} violation(s) across {} files",
        report.files_scanned,
    );
    std::process::exit(1);
}

fn resolve_project_root(override_arg: Option<&Path>) -> PathBuf {
    override_arg
        .map(Path::to_path_buf)
        .unwrap_or_else(crate::project::root)
}

/// `fluxor lint observability` — check the instrumentation contract across
/// every module manifest. Reports the gap list (data-moving modules with no
/// `[observability]`); fails only on malformed instrument names.
fn cmd_lint_observability(
    project_root_override: Option<&Path>,
    json: bool,
    strict: bool,
) -> Result<()> {
    let root = resolve_project_root(project_root_override);
    let toml_exempt = fluxor_tools::observability::load_toml_exemptions(&root);
    let report =
        fluxor_tools::observability::lint_with_exemptions(&root.join("modules"), &toml_exempt);
    // In `--strict` (CI) mode an uninstrumented data-moving module is a hard
    // error; otherwise it is a warning and only malformed names fail.
    let fail = report.has_errors() || (strict && !report.uninstrumented.is_empty());

    if json {
        let payload = serde_json::json!({
            "scanned": report.scanned,
            "instrumented": report.instrumented,
            "uninstrumented": report.uninstrumented,
            "exempt": report.exempt.iter()
                .map(|(m, r)| serde_json::json!({ "module": m, "reason": r }))
                .collect::<Vec<_>>(),
            "invalid_names": report.invalid_names.iter()
                .map(|(m, n)| serde_json::json!({ "module": m, "name": n }))
                .collect::<Vec<_>>(),
            "invalid_attr_keys": report.invalid_attr_keys.iter()
                .map(|(m, k)| serde_json::json!({ "module": m, "key": k }))
                .collect::<Vec<_>>(),
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_default()
        );
        if fail {
            std::process::exit(1);
        }
        return Ok(());
    }

    for (m, n) in &report.invalid_names {
        eprintln!(
            "\x1b[1;31mobservability\x1b[0m {m}: invalid instrument name {n:?} \
             (instrument names are dotted lowercase)"
        );
    }
    for (m, k) in &report.invalid_attr_keys {
        eprintln!(
            "\x1b[1;31mobservability\x1b[0m {m}: dimension key {k:?} is neither an \
             OTel semantic-convention key nor `fluxor.*`"
        );
    }
    for m in &report.uninstrumented {
        let (colour, level) = if strict {
            ("1;31", "error")
        } else {
            ("1;33", "warn")
        };
        eprintln!(
            "\x1b[{colour}mobservability\x1b[0m {m}: data-moving module declares no \
             `[observability]` metrics/spans and no `exempt` reason ({level})"
        );
    }
    eprintln!(
        "\x1b[1;32mobservability\x1b[0m {} scanned, {} instrumented, {} exempt, \
         {} uninstrumented, {} invalid",
        report.scanned,
        report.instrumented,
        report.exempt.len(),
        report.uninstrumented.len(),
        report.invalid_names.len() + report.invalid_attr_keys.len(),
    );
    if fail {
        std::process::exit(1);
    }
    Ok(())
}

/// `fluxor lint presentation` — run the placement resolver over every config's
/// `presentation.shell` and fail on any unplaceable `essential` control.
fn cmd_lint_presentation(project_root_override: Option<&Path>) -> Result<()> {
    let root = resolve_project_root(project_root_override);
    let mut scanned = 0usize;
    let mut with_shell = 0usize;
    let mut violations: Vec<(String, String)> = Vec::new();

    for entry in walkdir::WalkDir::new(&root)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        // Generated artefacts under target/ aren't source configs.
        if path.components().any(|c| c.as_os_str() == "target") {
            continue;
        }
        match path.extension().and_then(|e| e.to_str()) {
            Some("yaml") | Some("yml") => {}
            _ => continue,
        }
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(_) => continue,
        };
        // Not every .yaml is a Fluxor config; skip anything that doesn't parse.
        let cfg: serde_json::Value = match serde_yaml::from_str(&text) {
            Ok(v) => v,
            Err(_) => continue,
        };
        scanned += 1;
        if cfg.pointer("/presentation/shell").is_some() {
            with_shell += 1;
        }
        let rel = path
            .strip_prefix(&root)
            .unwrap_or(path)
            .display()
            .to_string();
        for msg in fluxor_tools::presentation_resolver::lint_config(&cfg) {
            violations.push((rel.clone(), msg));
        }
    }

    for (file, msg) in &violations {
        eprintln!("\x1b[1;31mpresentation\x1b[0m {file}: {msg}");
    }
    if violations.is_empty() {
        println!(
            "\x1b[1;32mpresentation clean\x1b[0m ({scanned} configs scanned, \
             {with_shell} with a presentation.shell)"
        );
        Ok(())
    } else {
        eprintln!(
            "\npresentation: {} unplaceable essential control(s)",
            violations.len()
        );
        std::process::exit(1);
    }
}

/// The targets `fluxor modules build` builds for: `--target T` or `--all`.
fn modules_build_targets(
    target: Option<String>,
    all: bool,
) -> Result<modules_build::TargetSelector> {
    match (target, all) {
        (Some(t), false) => Ok(modules_build::TargetSelector::One(t)),
        (None, true) => Ok(modules_build::TargetSelector::All),
        (None, false) => Err(Error::Module(
            "`fluxor modules build` requires `--target T` or `--all`".to_string(),
        )),
        (Some(_), true) => {
            // clap's `conflicts_with` should catch this, but guard
            // anyway so the error surfaces as a Module error rather
            // than a clap panic.
            Err(Error::Module(
                "`--target` and `--all` are mutually exclusive".to_string(),
            ))
        }
    }
}

/// `fluxor modules build` — drive the PIC / wasm module pipeline.
fn cmd_modules_build(
    selector: modules_build::TargetSelector,
    modules: Vec<String>,
    out: &Path,
    strict: bool,
    sign_key: Option<&Path>,
    project_root: Option<&Path>,
    verbose: bool,
) -> Result<()> {
    let project_root = resolve_project_root(project_root);
    // Read before anything is built: a named key that is unreadable stops
    // the build rather than leaving it unsigned.
    let seed = crate::signing::seed(sign_key, &project_root)?;
    let out_root = if out.is_absolute() {
        out.to_path_buf()
    } else {
        project_root.join(out)
    };

    let opts = modules_build::BuildOpts {
        project_root,
        selector,
        out_root,
        strict,
        verbose,
        modules,
    };
    let report = modules_build::run(&opts)?;
    let mut had_failure = false;
    if let Some(seed) = seed {
        for tr in &report.per_target {
            let dir = opts.out_root.join(&tr.abi).join("modules");
            let n = sign_built_modules(&dir, tr.built.iter().chain(&tr.up_to_date), &seed)?;
            if n > 0 {
                println!("Modules ({}/{}): signed {n}", tr.target, tr.abi);
            }
        }
    }
    for tr in &report.per_target {
        println!(
            "Modules ({target}/{abi}): built {} of {}, up-to-date {}, skipped {}, failed {}",
            tr.built.len(),
            tr.built.len() + tr.up_to_date.len() + tr.skipped.len() + tr.failed.len(),
            tr.up_to_date.len(),
            tr.skipped.len(),
            tr.failed.len(),
            target = tr.target,
            abi = tr.abi,
        );
        for (name, reason) in &tr.skipped {
            println!("  skipped: {name} — {reason}");
        }
        for (name, reason) in &tr.failed {
            eprintln!("  FAILED:  {name} — {reason}");
            had_failure = true;
        }
    }
    if had_failure {
        std::process::exit(1);
    }
    Ok(())
}

/// `fluxor image root show|set`.
fn cmd_image_root(action: ImageRootAction) -> Result<()> {
    let (path, set) = match &action {
        ImageRootAction::Show { image } => (image, None),
        ImageRootAction::Set { image, root } => (image, Some(root.as_str())),
    };
    let mut bytes =
        std::fs::read(path).map_err(|e| Error::Config(format!("read {}: {e}", path.display())))?;
    if let Some(root) = set {
        let root = match root {
            "none" => None,
            hex => Some(crate::signing::parse_root(hex)?),
        };
        crate::signing::write_root(&mut bytes, root, &path.display().to_string())?;
        std::fs::write(path, &bytes)
            .map_err(|e| Error::Config(format!("write {}: {e}", path.display())))?;
    }
    let root = fluxor_abi::wire::image_root::read(&bytes).map_err(|e| {
        Error::Config(format!(
            "{}: no single signing-root item ({e:?})",
            path.display()
        ))
    })?;
    match root {
        Some(r) => println!("{}", fluxor_tools::hash::hex(&r)),
        None => println!("none"),
    }
    Ok(())
}

/// Sign each named module in `dir` with `seed`, leaving one it already
/// signed alone (Ed25519 is deterministic, so re-signing would write the
/// same bytes). How many it signed.
fn sign_built_modules<'a>(
    dir: &Path,
    names: impl Iterator<Item = &'a String>,
    seed: &[u8; 32],
) -> Result<usize> {
    let fp = crate::signing::fingerprint(seed);
    let mut signed = 0;
    for name in names {
        let path = dir.join(format!("{name}.fmod"));
        let info = modules::ModuleInfo::from_file(&path)?;
        if info.manifest.signature.is_some() && info.manifest.signer_fp == Some(fp) {
            continue;
        }
        let bytes = std::fs::read(&path)
            .map_err(|e| Error::Module(format!("read {}: {e}", path.display())))?;
        let (out, _, _) = sign_fmod(&bytes, seed)?;
        std::fs::write(&path, out)
            .map_err(|e| Error::Module(format!("write {}: {e}", path.display())))?;
        signed += 1;
    }
    Ok(signed)
}

fn cmd_modules_clean(out: &Path) -> Result<()> {
    let project_root = crate::project::root();
    let out_root = if out.is_absolute() {
        out.to_path_buf()
    } else {
        project_root.join(out)
    };
    let opts = modules_build::BuildOpts {
        project_root,
        selector: modules_build::TargetSelector::All,
        out_root,
        strict: false,
        verbose: false,
        modules: Vec::new(),
    };
    let removed = modules_build::clean(&opts)?;
    println!("modules clean: removed {removed} artefact file(s)");
    Ok(())
}

fn cmd_modules_list(project_root: Option<&Path>, json: bool) -> Result<()> {
    let project_root = resolve_project_root(project_root);
    let summaries = modules_build::list(&project_root)?;
    if json {
        let payload = serde_json::json!({
            "project_root": project_root.to_string_lossy(),
            "modules": summaries.iter().map(|s| serde_json::json!({
                "name": s.name,
                "entry": s.entry.to_string_lossy(),
                "manifest": s.manifest.to_string_lossy(),
                "hardware_targets": s.hardware_targets,
                "type_id": s.type_id,
                "host_provider": s.host_provider,
            })).collect::<Vec<_>>(),
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_default()
        );
        return Ok(());
    }
    println!("Modules under {}:", project_root.display());
    for s in &summaries {
        let targets = if s.hardware_targets.is_empty() {
            "<all>".to_string()
        } else {
            s.hardware_targets.join(",")
        };
        // A host provider realises a `[host_provider]` module, which has
        // no entry file to name.
        let entry = if s.host_provider {
            "<host provider>".to_string()
        } else {
            s.entry.display().to_string()
        };
        println!(
            "  {name:24} type={type_id} targets={targets} entry={entry}",
            name = s.name,
            type_id = s.type_id
        );
    }
    println!("({} modules)", summaries.len());
    Ok(())
}

fn cmd_modules_resolve(target: &str, out: &Path, module_root: Option<&Path>) -> Result<()> {
    let project_root = crate::project::root();
    let out_root = if out.is_absolute() {
        out.to_path_buf()
    } else {
        project_root.join(out)
    };
    let path = modules_build::module_root(module_root, &project_root, &out_root, target)?;
    println!("{}", path.display());
    Ok(())
}

/// `fluxor ci` — orchestrate the full CI gate.
fn cmd_ci(skip: &[String], project_root: Option<&Path>, verbose: bool) -> Result<()> {
    let project_root = resolve_project_root(project_root);
    let skip_set = ci::SkipSet::from_strs(skip).map_err(Error::Config)?;
    let results = ci::run(&project_root, &skip_set, verbose)?;
    println!("{}", ci::format_summary(&results));
    if !ci::all_ok(&results) {
        std::process::exit(1);
    }
    // Green FULL run: stamp the input digests it covered so `publish`
    // can record the ci digest in the provenance table for matching artifacts —
    // information for `inspect`/promotion, never a gate. A run with
    // any `--skip` flag proved less than the full gate, so it must
    // not stamp (the ci-digest would claim coverage it doesn't have).
    if skip.is_empty() {
        match fluxor_tools::store_publish::write_ci_green_stamp(&project_root) {
            Ok(_) => {}
            Err(e) => eprintln!("warning: could not write ci green stamp: {e}"),
        }
    }
    Ok(())
}

/// `fluxor help` — CLI help, or (`--make`) the canonical `make help`
/// block for this checkout, which a Makefile's `help:` target emits
/// verbatim.
fn cmd_help(make: bool, project_root: Option<&Path>, command: Option<&str>) -> Result<()> {
    if make {
        print!(
            "{}",
            fluxor_tools::lifecycle::make_help(&resolve_project_root(project_root))
        );
        return Ok(());
    }
    let mut cli = <Cli as clap::CommandFactory>::command();
    match command {
        None => cli.print_help(),
        Some(name) => match cli.find_subcommand_mut(name) {
            Some(sub) => sub.print_help(),
            None => {
                return Err(Error::Config(format!(
                    "`{name}` is not a fluxor command (see `fluxor --help`)"
                )))
            }
        },
    }
    .map_err(|e| Error::Config(e.to_string()))?;
    println!();
    Ok(())
}

// ── Polymorphic `fluxor build` ───────────────────────────────────────

/// Flag set for `fluxor build` — the absorbed
/// generate/combine/node-image/mktable-config/validate forms route to
/// their original implementations unchanged (byte-identity by
/// construction).
struct BuildFlags {
    output: Option<PathBuf>,
    emit: Option<String>,
    check: bool,
    firmware: Option<PathBuf>,
    module_root: Option<PathBuf>,
    target: Option<String>,
    epoch: u64,
    sign_key: Option<PathBuf>,
    params: workload_src::RunParams,
}

/// `fluxor build` — the whole project (no argument), or one named
/// config (a path). Same stage, two scopes; the argument's presence is
/// the discriminator, and every flag belongs to the config form.
fn cmd_build_dispatch(path: Option<&PathBuf>, flags: BuildFlags, verbose: bool) -> Result<()> {
    let Some(path) = path else {
        if flags.check
            || flags.emit.is_some()
            || flags.output.is_some()
            || flags.firmware.is_some()
            || flags.module_root.is_some()
            || flags.target.is_some()
            || flags.sign_key.is_some()
            || !flags.params.is_empty()
        {
            return Err(Error::Config(
                "`fluxor build`'s flags belong to the config form — name a config file or \
                 directory, or drop the flags for the lifecycle build"
                    .into(),
            ));
        }
        return lifted(fluxor_tools::lifecycle::build(
            &crate::project::root(),
            verbose,
        ));
    };
    // Only a node image carries a signature: asking to sign anything else
    // is refused rather than answered with an unsigned artifact.
    if flags.sign_key.is_some() && flags.emit.as_deref() != Some("node") {
        return Err(Error::Config(
            "--sign-key signs a node image; use it with --emit=node".into(),
        ));
    }
    if flags.check {
        if flags.emit.is_some() {
            return Err(Error::Config(
                "--check validates without building; drop --emit".into(),
            ));
        }
        if !flags.params.is_empty() {
            return Err(Error::Config(
                "--check renders each param's default, else its example; drop --param/--params"
                    .into(),
            ));
        }
        // A check renders a graph with each param's default, else its
        // example.
        fluxor_tools::params::set_values(fluxor_tools::params::Values::Check);
        return cmd_validate(path, flags.target.as_deref(), flags.module_root.as_deref());
    }
    // A build renders with the values it was given, as a run does; with
    // none, each param's default, and a missing required one is refused.
    fluxor_tools::params::set_values(flags.params.values()?);
    let require_output = |what: &str| {
        flags
            .output
            .clone()
            .ok_or_else(|| Error::Config(format!("--emit={what} requires --output <FILE>")))
    };
    match flags.emit.as_deref() {
        None => cmd_build(
            path,
            flags.output.as_deref(),
            flags.module_root.as_deref(),
            verbose,
        ),
        Some("uf2") => cmd_generate(
            path,
            flags.output.as_deref(),
            flags.module_root.as_deref(),
            false,
            verbose,
        ),
        Some("bin") => cmd_generate(
            path,
            flags.output.as_deref(),
            flags.module_root.as_deref(),
            true,
            verbose,
        ),
        Some("firmware") => {
            let firmware = flags
                .firmware
                .as_ref()
                .ok_or_else(|| Error::Config("--emit=firmware requires --firmware <UF2>".into()))?;
            let output = require_output("firmware")?;
            cmd_combine(
                firmware,
                path,
                &output,
                flags.module_root.as_deref(),
                verbose,
            )
        }
        Some("node") => {
            let output = require_output("node")?;
            cmd_node_image(
                path,
                &output,
                flags.target.as_deref(),
                flags.epoch,
                flags.sign_key.as_deref(),
                flags.module_root.as_deref(),
                verbose,
            )
        }
        Some("table") => {
            let output = require_output("table")?;
            cmd_mktable_config(path, flags.module_root.as_deref(), &output, verbose)
        }
        Some("workload") => {
            let output = require_output("workload")?;
            cmd_workload_image(path, &output, flags.module_root.as_deref(), verbose)
        }
        Some("graph") => {
            let output = require_output("graph")?;
            cmd_emit_graph(
                path,
                &output,
                flags.target.as_deref(),
                flags.module_root.as_deref(),
                verbose,
            )
        }
        Some(other) => Err(Error::Config(format!(
            "unknown --emit form '{other}' (expected uf2|bin|firmware|node|table|workload|graph)"
        ))),
    }
}

/// `fluxor build <graph> --emit=graph -o <file>`: the graph resolved
/// ([`crate::workload_src::resolve_graph`]): its includes expanded and each
/// build step's bytes written out, so what carries it needs no source,
/// stack or toolchain of its steps. It builds to the image its source
/// builds to.
fn cmd_emit_graph(
    graph: &Path,
    output: &Path,
    target_override: Option<&str>,
    module_root: Option<&Path>,
    verbose: bool,
) -> Result<()> {
    let written = std::fs::read_to_string(graph)
        .map_err(|e| Error::Config(format!("read graph {}: {e}", graph.display())))?;
    let project_root = fluxor_tools::project::root_for_config(graph);
    let config: serde_json::Value = serde_yaml::from_str(&written)
        .map_err(|e| Error::Config(format!("{}: parse graph: {e}", graph.display())))?;
    let target = resolve_target(&config, target_override, &project_root)?;
    let resolved = crate::workload_src::resolve_graph(
        graph,
        written,
        &project_root,
        &target,
        None,
        module_root,
        verbose,
    )?;
    crate::store_sync::write_file_atomic(output, resolved.text.as_bytes(), false)
        .map_err(|e| Error::Config(format!("{}: {e}", output.display())))?;
    println!("  graph {} → {}", graph.display(), output.display());
    Ok(())
}

/// `fluxor id-table` — export a graph's observability id-table:
/// instance-ordered instrument names plus per-instrument kind / bounds /
/// dimension metadata and the FNV-1a32 table digest. Runs the same stack
/// expansion the image build runs, so the exported indices are the indices
/// the kernel stamps into records.
///
/// Module rows come from the artefacts the graph's resolver resolves, as
/// the build's injected digest does, so the two tables are one.
fn cmd_id_table(yaml_path: &Path, out: Option<&Path>) -> Result<()> {
    let project_root = fluxor_tools::project::root_for_config(yaml_path);
    let mut config = stack_expand::load_graph(yaml_path, &project_root)?;
    let target_desc = resolve_target(&config, None, &project_root)?;
    let r = crate::module_resolver::ModuleResolver::for_graph(
        &config,
        yaml_path,
        Some(&target_desc),
        None,
    )?;
    stack_expand::expand_platform_stacks(&mut config, &target_desc, &r)?;
    let table = fluxor_tools::observability::id_table_for_expanded_config(
        &config,
        &stack_expand::id_table_rows(&r)?,
    );
    let json = serde_json::to_string_pretty(&table.to_json()).unwrap_or_default();
    match out {
        Some(p) => {
            std::fs::write(p, &json)?;
            eprintln!(
                "id-table: {} instruments, digest {:#010x} -> {}",
                table.len(),
                table.digest(),
                p.display()
            );
        }
        None => println!("{json}"),
    }
    Ok(())
}

/// `fluxor vault init|status|recover|recovery-code`: the host's root key.
/// The other verbs are handed back.
fn cmd_vault_root(action: VaultAction) -> Result<Option<VaultAction>> {
    use fluxor_tools::hosts::root;
    let keep = |code: &str| {
        println!("Recovery code, shown this once: {code}");
        println!(
            "Keep it somewhere else. It is the only way back to what is sealed here if this \
             machine's own key is lost."
        );
    };
    const NO_CODE: &str = "none: this root is lost with this machine's own key; \
                           `fluxor vault recovery-code` makes a code";
    match action {
        VaultAction::Init { from_env } => {
            let given = if from_env {
                let text = std::env::var("FLUXOR_SEAL_KEY")
                    .map_err(|_| Error::Config("--from-env: FLUXOR_SEAL_KEY is not set".into()))?;
                Some(
                    fluxor_tools::vault::parse_key_hex(text.trim()).ok_or_else(|| {
                        Error::Config("FLUXOR_SEAL_KEY must be 64 hex digits".into())
                    })?,
                )
            } else {
                None
            };
            match root::make(given).map_err(Error::Config)? {
                Some(code) => keep(&code),
                None if from_env => {
                    return Err(Error::Config(
                        "this account has a root key already, and it is left as it is".into(),
                    ))
                }
                None => {
                    println!("This account has a root key already.");
                    if root::recovery_file().map_err(Error::Config)?.is_none() {
                        println!("recovery: {NO_CODE}");
                    }
                }
            }
        }
        VaultAction::Status => {
            match root::open().map_err(Error::Config)? {
                Some((_, source)) => println!("root key: {source} (opens)"),
                None => println!("root key: none ({})", root::absent()),
            }
            if root::is_accounts_own() {
                match root::recovery_file().map_err(Error::Config)? {
                    Some(p) => println!("recovery: {}", p.display()),
                    None => println!("recovery: {NO_CODE}"),
                }
            }
        }
        VaultAction::Recover => {
            if std::io::IsTerminal::is_terminal(&std::io::stdin()) {
                eprint!("Recovery code: ");
            }
            let mut code = String::new();
            std::io::stdin().read_line(&mut code)?;
            root::recover(code.trim()).map_err(Error::Config)?;
            println!("The root key opens on this machine.");
        }
        VaultAction::RecoveryCode => keep(&root::renew_code().map_err(Error::Config)?),
        other => return Ok(Some(other)),
    }
    Ok(None)
}

/// `fluxor vault`.
fn cmd_vault(action: VaultAction) -> Result<()> {
    use fluxor_tools::vault;
    let Some(action) = cmd_vault_root(action)? else {
        return Ok(());
    };
    let geometry = |at: &VaultImageArgs| vault::Geometry {
        image_size: at.image_size,
        start_sector: at.start_sector,
    };
    let lib_err = |e: fluxor_tools::error::Error| Error::Config(e.to_string());
    let seal = vault::seal_key().map_err(lib_err)?;
    match action {
        VaultAction::Import {
            at,
            module,
            label,
            suite,
            key_hex,
            wrap,
        } => {
            let wrap = match wrap.as_str() {
                "yes" => true,
                "no" => false,
                _ => return Err(Error::Config("--wrap takes yes or no".into())),
            };
            let key = vault::ImportKey {
                suite: &suite,
                key_hex: &key_hex,
                wrap,
            };
            vault::import(&at.image, &geometry(&at), &seal, &module, &label, &key)
                .map_err(lib_err)?;
            println!("vault import: {label} ({suite}) sealed");
        }
        VaultAction::Identity { at, module, label } => {
            let public = vault::identity(&at.image, &geometry(&at), &seal, &module, &label)
                .map_err(lib_err)?;
            let hex: String = public.iter().map(|b| format!("{b:02x}")).collect();
            println!("vault identity: {label} {hex}");
        }
        VaultAction::Init { .. }
        | VaultAction::Status
        | VaultAction::Recover
        | VaultAction::RecoveryCode => {}
    }
    Ok(())
}

#[cfg(test)]
mod run_tied_tests {
    use super::run_tied_until;

    /// A runtime that never comes to be of use does not outlive the run that
    /// gave up on it.
    #[test]
    fn a_run_that_gives_up_ends_its_runtime() {
        let mut pid = 0;
        let e = run_tied_until(
            std::process::Command::new("sleep").arg("60"),
            |runtime| {
                pid = runtime.id() as i32;
                assert!(runtime.try_wait()?.is_none());
                Err(std::io::Error::other("it never answered"))
            },
        )
        .unwrap_err();
        assert_eq!(e.to_string(), "it never answered");
        // SAFETY: signal 0 sends nothing; it asks whether the process is there.
        assert_ne!(unsafe { libc::kill(pid, 0) }, 0);
    }
}
