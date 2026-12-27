fn cmd_validate(
    config_path: &Path,
    target_override: Option<&str>,
    module_root: Option<&Path>,
) -> Result<()> {
    // A stack is not a graph; checked on its own it must parse and
    // render with its defaults and examples. Its edges to the outside are
    // checked by the graphs that include it.
    if let Some(stack) = read_stack_document(config_path)? {
        let dir = config_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let modules = stack
            .check_render(dir)
            .map_err(|e| Error::Config(format!("{}: {e}", config_path.display())))?;
        crate::graph_assets::check_stack_steps(&modules, config_path)?;
        println!(
            "Stack '{}' is well-formed: {} module(s), {} param(s), {} export(s).",
            stack.name,
            stack.module_names().len(),
            stack.params.len(),
            stack.exports.len()
        );
        return Ok(());
    }
    let project_root = crate::project::root_for_config(config_path);
    let mut config = stack_expand::load_graph(config_path, &project_root)?;
    // The `assets:` declarations are held to their rules here as at a build,
    // without building any.
    crate::graph_assets::parse(&config, config_path)?;
    let target_desc = resolve_target(&config, target_override, &project_root)?;
    let r = crate::module_resolver::ModuleResolver::for_graph(
        &config,
        config_path,
        Some(&target_desc),
        module_root,
    )?;
    crate::graph_assets::build_graph(
        &mut config,
        config_path,
        &r,
        crate::graph_assets::Steps::StandIn,
    )?;
    stack_expand::expand_platform_stacks(&mut config, &target_desc, &r)?;

    println!(
        "Validating {} against target '{}'...",
        config_path.display(),
        target_desc.display_name()
    );

    let mut result = board::validate_config(&config, &target_desc)?;

    // Validate the `presentation_groups` block here as well as in the
    // build path so `fluxor build --check` catches authority / multihead /
    // protected-path errors without compiling, against the modules the
    // build resolves.
    let graph = config
        .get("modules")
        .and_then(|m| m.as_array())
        .map(|list| r.graph_modules(list));
    if let Some(Err(e)) = &graph {
        result.add_error(e.to_string());
    }
    if let Some(Ok(graph)) = &graph {
        let modules = &config["modules"];
        let module_names: Vec<String> = modules
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|m| m.get("name").and_then(|n| n.as_str()).map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        let manifests = graph.manifests();
        if let Err(e) =
            crate::config::validate_presentation_groups(&config, &module_names, &manifests)
        {
            result.add_error(e.to_string());
        }
        // Session continuity classes — same
        // dual-path treatment as presentation groups so `fluxor
        // validate` catches missing anchors / roles / R1–R5 capability
        // providers without compiling. Members placed on another node
        // are part of the declaration and are resolved against no target.
        let remote_manifests = match r
            .unplaced()
            .graph_modules(&crate::config::remote_members(&config))
        {
            Ok(g) => g.manifests(),
            Err(e) => {
                result.add_error(e.to_string());
                Default::default()
            }
        };
        let mut continuity_names = module_names.clone();
        continuity_names.extend(crate::config::remote_member_names(&config));
        let mut continuity_manifests = manifests.clone();
        continuity_manifests.extend(remote_manifests);
        if let Err(e) = crate::config::validate_continuity_on(
            &config,
            &continuity_names,
            &continuity_manifests,
            Some(&target_desc.id),
        ) {
            result.add_error(e.to_string());
        }
        // Execution-envelope claim: a graph that
        // names a profile is admitted against every member's facts.
        if let Err(e) = crate::config::validate_execution_profile(
            &config,
            &module_names,
            &manifests,
            Some(&target_desc.id),
        ) {
            result.add_error(e.to_string());
        }
        // Resume-style fault recovery needs a manifest attestation; report
        // it here so the diagnostic names the module rather than arriving
        // as a generic dry-run failure below.
        if let Err(e) = crate::config::validate_fault_policy(&config, &module_names, &manifests) {
            result.add_error(e.to_string());
        }
        // Connector addressing: `authority` alone names a peer. The
        // dry-run below prints the override warnings once.
        if let Err(e) = crate::config::check_connector_addressing(&config) {
            result.add_error(e.to_string());
        }
    }

    // Dry-run the full config-generation pipeline so missing
    // manifests, malformed wiring, unknown content types, and exec-mode
    // admission errors all surface as `fluxor build --check` failures
    // instead of waiting for `fluxor build` (which needs firmware
    // + .fmod files on disk). The result blob is discarded —
    // validate is read-only.
    //
    // The module directory and pin/pio bounds use the target's
    // declared geometry so a host-target validate doesn't try to
    // load .fmod files from an embedded target tree.
    let dry_run_builder = ConfigBuilder::new();
    match config::generate_config_ext(
        &config,
        &dry_run_builder,
        &[],
        &r,
        target_desc.max_pin + 1,
        target_desc.pio_count,
        Some(&target_desc.id),
    ) {
        // A refusal the module resolution above already reported is said once.
        Err(e) if result.errors.contains(&e.to_string()) => {}
        Err(e) => result.add_error(format!("{e}")),
        Ok(blob) => {
            // The hosted builds compile the config with no module
            // capabilities (`cmd_generate`), the packed images with them.
            let packed_image = !(target_desc.is_process() || target_desc.family == "wasm");
            if let Err(e) = check_arenas_unbuilt(&config, &blob, &r, &target_desc, packed_image) {
                result.add_error(format!("{e}"));
            }
        }
    }

    // Print warnings (yellow)
    for warning in &result.warnings {
        println!("  \x1b[1;33mWARNING:\x1b[0m {warning}");
    }

    // Print errors (red)
    for error in &result.errors {
        println!("  \x1b[1;31mERROR:\x1b[0m {error}");
    }

    // Summary
    println!();
    if result.is_ok() {
        if result.warnings.is_empty() {
            println!("\x1b[1;32mValidation passed.\x1b[0m");
        } else {
            println!(
                "\x1b[1;32mValidation passed\x1b[0m with {} warning(s).",
                result.warnings.len()
            );
        }
        Ok(())
    } else {
        println!(
            "\x1b[1;31mValidation FAILED:\x1b[0m {} error(s), {} warning(s)",
            result.errors.len(),
            result.warnings.len()
        );
        Err(error::Error::Config("Validation failed".into()))
    }
}

/// The arena checks of `fluxor build` ([`check_arenas`]), for a graph whose
/// `.fmod`s may not be at hand. With them (and the fans its composed graphs
/// run) it is the build's own check: what the kernel would carve for each, and
/// what the loader would hold for each over `blob` — or, for a packed image
/// (`packed_image`), the config compiled again with their capabilities, as the
/// image build compiles it (in-place chains grouped). Without them there is no
/// state figure to charge, so only the rings are checked, the source
/// manifests standing in, every module counted as not mailbox-safe, so no ring
/// is aliased: the sum is then an upper bound.
fn check_arenas_unbuilt(
    config: &serde_json::Value,
    blob: &[u8],
    r: &crate::module_resolver::ModuleResolver,
    target: &crate::target::TargetDescriptor,
    packed_image: bool,
) -> Result<()> {
    let built = crate::module_resolver::image_entries(config)
        .and_then(|entries| r.graph_modules(&entries))
        .and_then(|mut graph| {
            graph.add_types(r, &config::fan_types(blob)?)?;
            graph.table()
        });
    if let Ok(packed) = built {
        if !packed_image {
            return check_arenas(config, blob, &packed, target, r).map(|_| ());
        }
        let caps: Vec<ModuleCaps> = packed
            .iter()
            .map(|m| ModuleCaps {
                name: m.name.clone(),
                mailbox_safe: m.mailbox_safe,
                in_place_writer: m.in_place_writer,
                manifest: m.manifest.clone(),
            })
            .collect();
        let recompiled = config::generate_config_ext(
            config,
            &ConfigBuilder::new(),
            &caps,
            r,
            target.max_pin + 1,
            target.pio_count,
            Some(&target.id),
        )?;
        return check_arenas(config, &recompiled, &packed, target, r).map(|_| ());
    }
    let list = config["modules"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let manifests = r.graph_modules(list)?.manifests();
    let mut facts = std::collections::HashMap::new();
    for m in list {
        let Some(name) = m.get("name").and_then(|n| n.as_str()) else {
            continue;
        };
        let ty = m.get("type").and_then(|t| t.as_str()).unwrap_or(name);
        if let Some(manifest) = manifests.get(name).filter(|mf| mf.host_provider.is_none()) {
            facts.insert(
                crate::hash::fnv1a_hash(ty.as_bytes()),
                crate::ring_demand::ModuleFacts {
                    manifest,
                    mailbox_safe: false,
                },
            );
        }
    }
    crate::ring_demand::check(config, blob, &facts, &manifests, target).map(|_| ())
}

/// The stack `path` holds, when it holds one (a YAML document with a
/// `stack:` key); `None` for a graph.
fn read_stack_document(path: &Path) -> Result<Option<fluxor_tools::stack::Stack>> {
    if !path
        .extension()
        .is_some_and(|ext| ext == "yaml" || ext == "yml")
    {
        return Ok(None);
    }
    let text = std::fs::read_to_string(path)?;
    let Ok(doc) = serde_yaml::from_str::<serde_yaml::Value>(&text) else {
        return Ok(None);
    };
    if !fluxor_tools::stack::is_stack_document(&doc) {
        return Ok(None);
    }
    fluxor_tools::stack::Stack::from_document(&doc)
        .map(Some)
        .map_err(|e| Error::Config(format!("{}:\n{e}", path.display())))
}

/// `fluxor abi-regen [--check]` — the single writer of the ABI-surface pin.
/// Recomputes the SDK source hash + surface digest and rewrites all checked-in
/// sites together (so they cannot drift). The shared computation lives in
/// `crate::abi_pin`, so `fluxor ci`'s read-only gate uses the exact same logic.
fn cmd_abi_regen(check: bool) -> Result<()> {
    let repo = crate::abi_pin::repo_root_from(&std::env::current_dir()?)?;
    let plan = crate::abi_pin::compute(&repo)?;
    if check {
        let stale = plan.stale_sites()?;
        if stale.is_empty() {
            println!("ABI-surface pin current (digest {}).", plan.digest_hex);
            Ok(())
        } else {
            let names: Vec<String> = stale.iter().map(|p| p.display().to_string()).collect();
            Err(Error::Config(format!(
                "ABI-surface pin STALE — run `fluxor abi-regen`. Out-of-date: {}",
                names.join(", ")
            )))
        }
    } else {
        plan.write()?;
        println!("ABI-surface pin regenerated ({} sites):", plan.edits.len());
        println!("  digest   {}", plan.digest_hex);
        println!("Rebuild the tools so callers pick up the new const.");
        Ok(())
    }
}

/// `fluxor inspect [config] [--json]` — diagnostic surface for
/// "what does fluxor resolve to from here?" Prints:
///
/// 1. The resolved project root + how it was discovered (env var,
///    `.fluxor` marker, source-tree heuristic, CWD fallback) plus
///    the `$FLUXOR_PROJECT_ROOT` setting if any.
/// 2. The available targets (`targets/boards/*.toml` +
///    `targets/silicon/*.toml`) — same listing as `fluxor inspect`.
/// 3. The available stacks (`stacks/*.toml`) — file listing only;
///    expansion happens against a specific platform during build.
/// 4. **If a config is given**: the YAML's declared target, the
///    resolved target descriptor, the platform stacks the build
///    would expand, where the graph's modules resolve from, and each
///    module the resolver refuses or finds nowhere.
///
/// With `--json`, emits the same data as a stable JSON object
/// (top-level keys: `project_root`, `install_root`, `targets`,
/// `stacks`, `rig`, `scenarios`, optionally `config`).
///
/// This subcommand is read-only — it never touches `target/` or
/// produces build artefacts. Safe to run from anywhere.
fn cmd_inspect(config_path: Option<&Path>, json: bool) -> Result<()> {
    if json {
        return cmd_inspect_json(config_path);
    }
    let pr = crate::project::discover();

    println!("Project root");
    println!("  path:                 {}", pr.path.display());
    println!(
        "  source:               {}",
        format_discovery_source(&pr.source)
    );
    if pr.starting_cwd != pr.path {
        println!("  cwd:                  {}", pr.starting_cwd.display());
    }
    match &pr.env_var_value {
        Some(v) if pr.source == crate::project::DiscoverySource::EnvVar => {
            println!("  $FLUXOR_PROJECT_ROOT: {v} (active)");
        }
        Some(v) => {
            println!("  $FLUXOR_PROJECT_ROOT: {v} (set but unusable; ignored)");
        }
        None => {
            println!("  $FLUXOR_PROJECT_ROOT: <unset>");
        }
    }

    // Install root — separate from project root so an external
    // user project can ship its own targets/stacks while still
    // falling back to bundled defaults. `target::load_target` and
    // `stack_expand::load_stack` consult this layered lookup
    // automatically; `inspect` surfaces it so the user knows what
    // fluxor would fall back to.
    match crate::project::install_root(&pr.path) {
        Some(install) => {
            println!("  install root:         {}", install.path.display());
            println!(
                "    via:                {}",
                format_install_source(&install.source)
            );
            if install.path == pr.path {
                println!("    (same as project root — no fallback in effect)");
            }
        }
        None => {
            println!("  install root:         <none discovered>");
        }
    }
    println!();

    // Targets — merged view across project root + install root.
    // `target::load_target` falls back from project to install at
    // runtime; inspect must mirror that, otherwise an external
    // `.fluxor` project with no local `targets/` would report
    // "no targets" while the build pipeline would happily resolve
    // bundled ones. Source annotation per entry shows which root
    // each target lives under (and which one "wins" when both
    // carry the same name).
    let install_root = crate::project::install_root(&pr.path);
    let install_path_ref = install_root.as_ref().map(|i| i.path.as_path());
    let install_distinct = install_path_ref.filter(|p| **p != *pr.path);
    print_inspect_targets_block(&pr.path, install_distinct);

    // Stacks — same dual-root pattern. Stacks are file-listings
    // (expansion is per-target) so the annotation is just "which
    // root carries this file and is it shadowed by a project-side
    // override."
    print_inspect_stacks_block(&pr.path, install_distinct);

    // Rig configuration. Tangential to the build path but the same
    // discoverability question — "what rigs does fluxor see from
    // here?" — so the unified `inspect` surface answers it
    // alongside targets/stacks rather than forcing the user to
    // remember a separate `fluxor rig list` verb.
    inspect_rig_config();

    // Scenarios. Same discoverability principle: `fluxor run
    // --list <dir>` is the focused enumerator, but a one-screen
    // `inspect` should surface what's available without forcing
    // the user to know where scenarios live.
    inspect_scenarios(&pr.path);

    // Per-config resolution.
    if let Some(cfg_path) = config_path {
        inspect_config(cfg_path, &pr.path)?;
    } else {
        println!("Tip: pass a config (`fluxor inspect path/to/graph.yaml`) to see the");
        println!("     resolved target, expanded stacks, and module search paths for it.");
    }

    Ok(())
}

/// Machine-readable shape of `fluxor inspect`. The JSON form is the
/// stable v1 surface for CI / IDE / dashboard integrations. Field
/// names map 1:1 to the text rendering so a user can grep either
/// output and find the same data:
///
/// ```text
/// {
///   "project_root": { "path", "source", "starting_cwd", "env_var": {…} },
///   "install_root": null | { "path", "source" },
///   "targets":      [ { "name", "kind", "description" } ],
///   "stacks":       [ "audio", "debug", … ],
///   "rig":          { "active_lab", "lab_env_set", "available_labs", "rigs" },
///   "scenarios":    { "scanned_dirs", "found", "errors" },
///   "config":       null | { "path", "declared_target", … }
/// }
/// ```
///
/// Order of keys is stable but unspecified by JSON; downstream
/// consumers should pick by name, not position.
fn cmd_inspect_json(config_path: Option<&Path>) -> Result<()> {
    let pr = crate::project::discover();
    let mut out = serde_json::json!({});

    // Project root.
    out["project_root"] = serde_json::json!({
        "path": pr.path.display().to_string(),
        "source": match pr.source {
            crate::project::DiscoverySource::EnvVar => "env_var",
            crate::project::DiscoverySource::FluxorToml => "fluxor_toml",
            crate::project::DiscoverySource::DotFluxorMarker => "dot_fluxor_marker",
            crate::project::DiscoverySource::SourceTreeMarker => "source_tree_marker",
            crate::project::DiscoverySource::CwdFallback => "cwd_fallback",
        },
        "starting_cwd": pr.starting_cwd.display().to_string(),
        "env_var": match &pr.env_var_value {
            Some(v) => serde_json::json!({
                "value": v,
                "active": pr.source == crate::project::DiscoverySource::EnvVar,
            }),
            None => serde_json::Value::Null,
        },
    });

    // Install root.
    out["install_root"] = match crate::project::install_root(&pr.path) {
        Some(install) => {
            let (source_tag, project_name) = match &install.source {
                crate::project::InstallDiscoverySource::EnvVar => ("env_var", None),
                crate::project::InstallDiscoverySource::LiveTree { project_name } => {
                    ("live_tree", Some(project_name.clone()))
                }
                crate::project::InstallDiscoverySource::SyncedCatalog => ("synced_catalog", None),
                crate::project::InstallDiscoverySource::ExePrefixShare => {
                    ("exe_prefix_share", None)
                }
                crate::project::InstallDiscoverySource::ExePrefixFlat => ("exe_prefix_flat", None),
            };
            let mut entry = serde_json::json!({
                "path": install.path.display().to_string(),
                "source": source_tag,
                "same_as_project": install.path == pr.path,
            });
            if let Some(name) = project_name {
                entry["workspace_project"] = serde_json::Value::String(name);
            }
            entry
        }
        None => serde_json::Value::Null,
    };

    // Targets — merged project + install view with per-entry
    // source annotation. Mirrors the text output's dual-root
    // semantics. Each entry carries `source` ∈ {"project",
    // "install", "project+install"} (last value = present in
    // both, project wins). Stable v1 shape.
    let install_root_for_json = crate::project::install_root(&pr.path);
    let install_path_for_json = install_root_for_json
        .as_ref()
        .map(|i| i.path.clone())
        .filter(|p| *p != pr.path);
    let project_target_names = target::list_targets_under(&pr.path);
    let install_target_names: Vec<String> = install_path_for_json
        .as_deref()
        .map(target::list_targets_under)
        .unwrap_or_default();
    let mut targets_arr = Vec::new();
    use std::collections::BTreeMap;
    let mut tgt_by_name: BTreeMap<String, (bool, bool)> = BTreeMap::new();
    for n in &project_target_names {
        tgt_by_name.entry(n.clone()).or_default().0 = true;
    }
    for n in &install_target_names {
        tgt_by_name.entry(n.clone()).or_default().1 = true;
    }
    for (name, (in_project, in_install)) in &tgt_by_name {
        let source = match (in_project, in_install) {
            (true, true) => "project+install",
            (true, false) => "project",
            (false, true) => "install",
            (false, false) => "unknown",
        };
        let entry = match target::load_target(name, &pr.path) {
            Ok(desc) => {
                let kind = if desc.board_id.is_some() {
                    "board"
                } else if desc.is_host() {
                    "host"
                } else if desc.build.is_some() {
                    "silicon"
                } else {
                    "validation"
                };
                serde_json::json!({
                    "name": name,
                    "kind": kind,
                    "description": desc.description,
                    "source": source,
                })
            }
            Err(e) => serde_json::json!({
                "name": name,
                "kind": "error",
                "description": e.to_string(),
                "source": source,
            }),
        };
        targets_arr.push(entry);
    }
    out["targets"] = serde_json::Value::Array(targets_arr);

    // Stacks — same dual-root pattern: an array of objects
    // `{"name", "source"}`.
    let project_stack_names = stack_expand::list_available_stack_names(&pr.path);
    let install_stack_names: Vec<String> = install_path_for_json
        .as_deref()
        .map(stack_expand::list_available_stack_names)
        .unwrap_or_default();
    let mut stk_by_name: BTreeMap<String, (bool, bool)> = BTreeMap::new();
    for n in &project_stack_names {
        stk_by_name.entry(n.clone()).or_default().0 = true;
    }
    for n in &install_stack_names {
        stk_by_name.entry(n.clone()).or_default().1 = true;
    }
    let stacks: Vec<serde_json::Value> = stk_by_name
        .iter()
        .map(|(name, (in_project, in_install))| {
            let source = match (in_project, in_install) {
                (true, true) => "project+install",
                (true, false) => "project",
                (false, true) => "install",
                (false, false) => "unknown",
            };
            serde_json::json!({ "name": name, "source": source })
        })
        .collect();
    out["stacks"] = serde_json::json!(stacks);

    // Rig.
    let lab_env = std::env::var("FLUXOR_LAB").ok();
    let active_lab = lab_env.clone().unwrap_or_else(|| "default".to_string());
    let labs = crate::rig::enumerate_labs().unwrap_or_default();
    let rigs = crate::rig::enumerate_rigs(&active_lab).unwrap_or_default();
    let rigs_json: Vec<serde_json::Value> = rigs
        .iter()
        .map(|r| {
            let path =
                crate::rig::default_profile_path(&active_lab, r).map(|p| p.display().to_string());
            serde_json::json!({ "name": r, "profile_path": path })
        })
        .collect();
    out["rig"] = serde_json::json!({
        "active_lab": active_lab,
        "lab_env_set": lab_env.is_some(),
        "available_labs": labs,
        "rigs": rigs_json,
    });

    // Scenarios.
    let scenario_dirs = [
        pr.path.join("examples"),
        pr.path.join("examples/test_harness"),
        pr.path.join("tests/hardware"),
    ];
    let mut scanned: Vec<String> = Vec::new();
    let mut found_pairs: Vec<(PathBuf, String)> = Vec::new();
    let mut errors: Vec<serde_json::Value> = Vec::new();
    for dir in &scenario_dirs {
        if !dir.is_dir() {
            continue;
        }
        scanned.push(dir.display().to_string());
        match scenario::list_scenarios(dir) {
            Ok(rows) => found_pairs.extend(rows),
            Err(e) => errors.push(serde_json::json!({
                "dir": dir.display().to_string(),
                "message": e.to_string(),
            })),
        }
    }
    // Dedupe by canonical path.
    let mut seen: std::collections::BTreeSet<PathBuf> = std::collections::BTreeSet::new();
    found_pairs.retain(|(p, _)| {
        let key = p.canonicalize().unwrap_or_else(|_| p.clone());
        seen.insert(key)
    });
    found_pairs.sort_by(|a, b| a.0.cmp(&b.0));
    let found_arr: Vec<serde_json::Value> = found_pairs
        .iter()
        .map(|(path, name)| {
            let rel = path
                .strip_prefix(&pr.path)
                .map(|p| p.display().to_string())
                .unwrap_or_else(|_| path.display().to_string());
            serde_json::json!({
                "path": path.display().to_string(),
                "relative_path": rel,
                "name": name,
            })
        })
        .collect();
    out["scenarios"] = serde_json::json!({
        "scanned_dirs": scanned,
        "found": found_arr,
        "errors": errors,
    });

    // Optional per-config block.
    if let Some(cfg_path) = config_path {
        out["config"] = config_inspection_json(cfg_path, &pr.path);
    }

    println!(
        "{}",
        serde_json::to_string_pretty(&out)
            .map_err(|e| error::Error::Config(format!("inspect json: {e}")))?
    );
    Ok(())
}

/// Build the JSON sub-object for the `config` block — mirrors the
/// human-text `Config:` rendering. Read-only; never mutates state.
fn config_inspection_json(config_path: &Path, project_root: &Path) -> serde_json::Value {
    let raw = match std::fs::read_to_string(config_path) {
        Ok(s) => s,
        Err(e) => {
            return serde_json::json!({
                "path": config_path.display().to_string(),
                "error": format!("read: {e}"),
            })
        }
    };
    let parse_result: std::result::Result<serde_json::Value, String> = if config_path
        .extension()
        .is_some_and(|ext| ext == "yaml" || ext == "yml")
    {
        serde_yaml::from_str(&raw).map_err(|e| e.to_string())
    } else {
        serde_json::from_str(&raw).map_err(|e| e.to_string())
    };
    let parsed = match parse_result {
        Ok(v) => v,
        Err(e) => {
            return serde_json::json!({
                "path": config_path.display().to_string(),
                "error": format!("parse: {e}"),
            })
        }
    };

    let declared = parsed
        .get("target")
        .and_then(|v| v.as_str())
        .map(String::from);
    let resolved = match resolve_target(&parsed, None, project_root) {
        Ok(desc) => Some(serde_json::json!({
            "id": desc.id,
            "kind": if desc.board_id.is_some() {
                "board"
            } else if desc.is_host() {
                "host"
            } else if desc.build.is_some() {
                "silicon"
            } else {
                "validation"
            },
            "board_id": desc.board_id.as_ref(),
            // How an RP board's flash is partitioned, as the kernel built for
            // it partitions it: offsets from the XIP base. What a bench needs
            // to erase or write a slot without hard-coding where it is.
            "flash": desc.graph_flash().map(|g| serde_json::json!({
                "xip_base": crate::modules::sdk_layout::flash_layout::XIP_BASE,
                "size": g.flash_size,
                "slot_a": g.slot_a,
                "slot_b": g.slot_b,
                "slot_size": g.slot_size,
                "param_store": g.param_store,
                "data_store": g.data_store,
                "provision": g.provision,
            })),
        })),
        Err(_) => None,
    };

    let mut probe = parsed.clone();
    let probe_yaml_dir = config_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    if let Ok(loaded) = stack_expand::load_graph(config_path, project_root) {
        probe = loaded;
    }
    let _ = inline_route_body_files(&mut probe, &probe_yaml_dir);
    let target = resolve_target(&parsed, None, project_root).ok();
    let resolver = crate::module_resolver::ModuleResolver::for_graph(
        &probe,
        config_path,
        target.as_ref(),
        None,
    );
    let expanded_stack_modules: Vec<String> = match (&target, &resolver) {
        (Some(desc), Ok(r)) => {
            stack_expand::expand_platform_stacks(&mut probe, desc, r).unwrap_or_default()
        }
        _ => Vec::new(),
    };
    let (search_paths, rejected) = module_resolution(&probe, &resolver);

    let connectors: Vec<serde_json::Value> = connector_views(&probe)
        .into_iter()
        .map(|c| {
            serde_json::json!({
                "name": c.name,
                "type": c.ty,
                "authority": c.authority,
                "wiring": c.wiring
                    .iter()
                    .map(|(port, to)| format!("{port} -> {to}"))
                    .collect::<Vec<_>>(),
            })
        })
        .collect();

    serde_json::json!({
        "path": config_path.display().to_string(),
        "declared_target": declared,
        "resolved_target": resolved,
        "expanded_stack_modules": expanded_stack_modules,
        "module_resolution": search_paths,
        "rejected_modules": rejected,
        "connectors": connectors,
    })
}

/// Aggregate scenario discovery across the conventional roots
/// (`examples/`, `examples/test_harness/`, `tests/hardware/`). Calls
/// `scenario::list_scenarios` per directory — it already filters for
/// `kind: scenario` files and graphs with inline `scenario:` blocks,
/// so this function just unions the results.
///
/// Output mirrors `fluxor run --list <dir>` but unified across the
/// well-known locations so the user sees the whole catalogue at a
/// glance. Paths are rendered relative to the project root so the
/// output stays terse on long absolute paths.
fn inspect_scenarios(project_root: &Path) {
    let candidate_dirs = [
        project_root.join("examples"),
        project_root.join("examples/test_harness"),
        project_root.join("tests/hardware"),
    ];

    println!("Scenarios");

    let mut findings: Vec<(PathBuf, String)> = Vec::new();
    let mut errors: Vec<(PathBuf, String)> = Vec::new();
    let mut scanned_dirs: Vec<PathBuf> = Vec::new();
    for dir in &candidate_dirs {
        if !dir.is_dir() {
            continue;
        }
        scanned_dirs.push(dir.clone());
        match scenario::list_scenarios(dir) {
            Ok(rows) => findings.extend(rows),
            Err(e) => errors.push((dir.clone(), e.to_string())),
        }
    }

    if scanned_dirs.is_empty() {
        println!(
            "  <no conventional scenario directories under {}>",
            project_root.display()
        );
        println!();
        return;
    }

    println!("  scanned:");
    for dir in &scanned_dirs {
        println!("    {}", dir.display());
    }

    // Dedupe by canonical path. `list_scenarios` already dedupes
    // within a directory; the cross-directory case fires when the
    // same scenario is symlinked, which is rare but worth handling
    // so the count is accurate.
    let mut seen: std::collections::BTreeSet<PathBuf> = std::collections::BTreeSet::new();
    findings.retain(|(p, _)| {
        let key = p.canonicalize().unwrap_or_else(|_| p.clone());
        seen.insert(key)
    });
    findings.sort_by(|a, b| a.0.cmp(&b.0));

    if findings.is_empty() {
        println!("  <no scenarios found>");
    } else {
        println!("  found:");
        for (path, name) in &findings {
            // Render path relative to project_root for terseness.
            let rel = path
                .strip_prefix(project_root)
                .map(|p| p.to_path_buf())
                .unwrap_or_else(|_| path.clone());
            println!("    {:40} {}", rel.display(), name);
        }
    }
    for (dir, msg) in errors {
        println!("  warning: enumerating {}: {}", dir.display(), msg);
    }
    println!();
}

/// Render the `Targets` block with project + install merge and
/// per-entry source annotation. Mirrors the build path's
/// `target::load_target` fallback behaviour so an external
/// project with no local `targets/` still sees bundled targets
/// listed (with `[install]` annotation), and a project-side
/// override of a bundled name surfaces both copies — the project
/// one marked `[project, shadows install]` and the install one
/// marked `[install, shadowed]`.
///
/// `install_distinct` is `Some` only when an install root is
/// discovered AND distinct from the project root (running from
/// the fluxor source tree puts them at the same path, in which
/// case no source annotation adds signal).
fn print_inspect_targets_block(project_root: &Path, install_distinct: Option<&Path>) {
    let project_names = target::list_targets_under(project_root);
    let install_names: Vec<String> = install_distinct
        .map(target::list_targets_under)
        .unwrap_or_default();

    if project_names.is_empty() && install_names.is_empty() {
        println!("Targets");
        println!(
            "  <none — neither {} nor any install root has a targets/ dir>",
            project_root.display()
        );
        println!();
        return;
    }

    println!("Targets");
    println!(
        "  project root:         {}",
        project_root.join("targets").display()
    );
    if let Some(install) = install_distinct {
        println!(
            "  install root:         {}",
            install.join("targets").display()
        );
    }

    // Build a deduped name list with per-name source info.
    use std::collections::BTreeMap;
    let mut by_name: BTreeMap<String, (bool, bool)> = BTreeMap::new();
    for n in &project_names {
        by_name.entry(n.clone()).or_default().0 = true;
    }
    for n in &install_names {
        by_name.entry(n.clone()).or_default().1 = true;
    }

    if by_name.is_empty() {
        println!("  <no targets found in either root>");
    } else {
        for (name, (in_project, in_install)) in &by_name {
            // Resolve from project_root so the layered lookup
            // matches the build path. `load_target` consults the
            // install root on miss, so the description always
            // reflects the resolved descriptor.
            let desc_line = match target::load_target(name, project_root) {
                Ok(desc) => {
                    let kind = if desc.board_id.is_some() {
                        "board"
                    } else if desc.is_host() {
                        "host"
                    } else if desc.build.is_some() {
                        "silicon"
                    } else {
                        "validation"
                    };
                    format!("{kind:9}  {}", desc.description)
                }
                Err(_) => "<error loading>".to_string(),
            };
            let source_tag = match (install_distinct.is_some(), in_project, in_install) {
                // No install root → no annotation needed.
                (false, _, _) => String::new(),
                // Both → project shadows install.
                (true, true, true) => "  [project, shadows install]".to_string(),
                (true, true, false) => "  [project]".to_string(),
                (true, false, true) => "  [install]".to_string(),
                // BTreeMap entries always have at least one source.
                (true, false, false) => String::new(),
            };
            println!("  {name:20} {desc_line}{source_tag}");
        }
    }
    println!();
}

/// Render the `Stacks` block with the same dual-root merge as the
/// targets block. `load_stack` walks project then install; this
/// view reflects that.
fn print_inspect_stacks_block(project_root: &Path, install_distinct: Option<&Path>) {
    let project_names = stack_expand::list_available_stack_names(project_root);
    let install_names: Vec<String> = install_distinct
        .map(stack_expand::list_available_stack_names)
        .unwrap_or_default();

    if project_names.is_empty() && install_names.is_empty() {
        println!("Stacks");
        println!(
            "  <none — neither {} nor any install root has a stacks/ dir>",
            project_root.display()
        );
        println!();
        return;
    }

    println!("Stacks");
    println!(
        "  project root:         {}",
        project_root.join("stacks").display()
    );
    if let Some(install) = install_distinct {
        println!(
            "  install root:         {}",
            install.join("stacks").display()
        );
    }

    use std::collections::BTreeMap;
    let mut by_name: BTreeMap<String, (bool, bool)> = BTreeMap::new();
    for n in &project_names {
        by_name.entry(n.clone()).or_default().0 = true;
    }
    for n in &install_names {
        by_name.entry(n.clone()).or_default().1 = true;
    }
    if by_name.is_empty() {
        println!("  <no stacks found in either root>");
    } else {
        for (name, (in_project, in_install)) in &by_name {
            let source_tag = match (install_distinct.is_some(), in_project, in_install) {
                (false, _, _) => String::new(),
                (true, true, true) => "  [project, shadows install]".to_string(),
                (true, true, false) => "  [project]".to_string(),
                (true, false, true) => "  [install]".to_string(),
                (true, false, false) => String::new(),
            };
            println!("  {name}{source_tag}");
        }
    }
    println!();
}

fn inspect_rig_config() {
    println!("Rig configuration");

    // Active lab: $FLUXOR_LAB → "default". Same precedence
    // `rig::cli` uses to pick the lab namespace.
    let lab_env = std::env::var("FLUXOR_LAB").ok();
    let active_lab = lab_env.clone().unwrap_or_else(|| "default".to_string());
    println!("  active lab:           {active_lab}");
    match lab_env {
        Some(_) => println!("  $FLUXOR_LAB:          set"),
        None => println!("  $FLUXOR_LAB:          <unset> (defaulting to 'default')"),
    }

    // Available labs.
    let labs_root = std::env::var_os("HOME")
        .map(std::path::PathBuf::from)
        .map(|h| h.join(".config/fluxor/labs"));
    if let Some(ref dir) = labs_root {
        match crate::rig::enumerate_labs() {
            Ok(labs) if labs.is_empty() => {
                println!(
                    "  available labs:       <none configured under {}>",
                    dir.display()
                );
            }
            Ok(labs) => {
                println!("  available labs:");
                for lab in &labs {
                    let marker = if *lab == active_lab { " (active)" } else { "" };
                    println!("    {lab}{marker}");
                }
            }
            Err(e) => {
                println!("  available labs:       <error: {e}>");
            }
        }
    } else {
        println!("  available labs:       <$HOME unset; cannot enumerate>");
    }

    // Rigs in the active lab.
    match crate::rig::enumerate_rigs(&active_lab) {
        Ok(rigs) if rigs.is_empty() => {
            println!("  rigs in active lab:   <none>");
            if let Some(ref dir) = labs_root {
                println!(
                    "  (rig profiles live under {}/{}/rigs/<rig>.toml)",
                    dir.display(),
                    active_lab
                );
            }
        }
        Ok(rigs) => {
            println!("  rigs in active lab:");
            for r in &rigs {
                // Resolve each rig's profile path so the user knows
                // where the descriptor lives without grepping for
                // `default_profile_path`.
                let path = crate::rig::default_profile_path(&active_lab, r)
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "<$HOME unset>".into());
                println!("    {r:24} {path}");
            }
        }
        Err(e) => {
            println!("  rigs in active lab:   <error: {e}>");
        }
    }

    println!();
}

fn format_discovery_source(source: &crate::project::DiscoverySource) -> &'static str {
    match source {
        crate::project::DiscoverySource::EnvVar => "$FLUXOR_PROJECT_ROOT override",
        crate::project::DiscoverySource::FluxorToml => "fluxor.toml marker",
        crate::project::DiscoverySource::DotFluxorMarker => ".fluxor marker file",
        crate::project::DiscoverySource::SourceTreeMarker => {
            "source-tree heuristic (targets/ + stacks/)"
        }
        crate::project::DiscoverySource::CwdFallback => "CWD fallback (no marker found)",
    }
}

fn format_install_source(source: &crate::project::InstallDiscoverySource) -> String {
    match source {
        crate::project::InstallDiscoverySource::EnvVar => "$FLUXOR_INSTALL_ROOT override".into(),
        crate::project::InstallDiscoverySource::LiveTree { project_name } => {
            format!("live tree `{project_name}` (workspace `live_trees`)")
        }
        crate::project::InstallDiscoverySource::SyncedCatalog => {
            format!("synced catalog `{}`", crate::project::SYNCED_CATALOG)
        }
        crate::project::InstallDiscoverySource::ExePrefixShare => {
            "exe-prefix `<prefix>/share/fluxor/`".into()
        }
        crate::project::InstallDiscoverySource::ExePrefixFlat => "exe-prefix `<prefix>/`".into(),
    }
}

/// One line per connector: every module in the (stack-expanded) graph
/// that carries an `authority`, with the wiring that leaves it. What the
/// text `connectors:` block prints and the JSON `connectors` array carries.
struct ConnectorView {
    name: String,
    ty: String,
    authority: String,
    wiring: Vec<(String, String)>,
}

fn connector_views(probe: &serde_json::Value) -> Vec<ConnectorView> {
    let mut out = Vec::new();
    let Some(modules) = probe.get("modules").and_then(|m| m.as_array()) else {
        return out;
    };
    let wiring = probe
        .get("wiring")
        .and_then(|w| w.as_array())
        .cloned()
        .unwrap_or_default();
    for module in modules {
        let Some(name) = module.get("name").and_then(|n| n.as_str()) else {
            continue;
        };
        let Some(authority) = module
            .get("authority")
            .or_else(|| module.get("params").and_then(|p| p.get("authority")))
        else {
            continue;
        };
        let authority = match authority {
            serde_json::Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        let ty = module
            .get("type")
            .and_then(|t| t.as_str())
            .unwrap_or(name)
            .to_string();
        let prefix = format!("{name}.");
        let edges = wiring
            .iter()
            .filter_map(|edge| {
                let from = edge.get("from").and_then(|f| f.as_str())?;
                let to = edge.get("to").and_then(|t| t.as_str())?;
                let port = from.strip_prefix(&prefix)?;
                Some((port.to_string(), to.to_string()))
            })
            .collect();
        out.push(ConnectorView {
            name: name.to_string(),
            ty,
            authority,
            wiring: edges,
        });
    }
    out
}

fn inspect_config(config_path: &Path, project_root: &Path) -> Result<()> {
    // Wrap the read with explicit path context so a missing file
    // (the common typo case for `fluxor inspect`) surfaces as
    // "Cannot read config /path/foo.yaml: No such file…" rather
    // than the bare "No such file or directory" the IO error's
    // Display gives.
    let content = std::fs::read_to_string(config_path).map_err(|e| {
        error::Error::Config(format!("Cannot read config {}: {e}", config_path.display()))
    })?;
    let raw: serde_json::Value = if config_path
        .extension()
        .is_some_and(|ext| ext == "yaml" || ext == "yml")
    {
        serde_yaml::from_str(&content).map_err(|e| {
            error::Error::Config(format!(
                "Cannot parse {} as YAML: {e}",
                config_path.display()
            ))
        })?
    } else {
        serde_json::from_str(&content).map_err(|e| {
            error::Error::Config(format!(
                "Cannot parse {} as JSON: {e}",
                config_path.display()
            ))
        })?
    };

    println!("Config: {}", config_path.display());

    let declared = raw
        .get("target")
        .and_then(|v| v.as_str())
        .unwrap_or("<not set>");
    println!("  declared target:      {declared}");

    // Resolve target. When `declared` names a board, the loader
    // walks the board → silicon link and returns the silicon
    // descriptor with `desc.id` = silicon id and `desc.board_id`
    // = the original board name. Display both so the user sees
    // exactly what the build resolved to.
    match resolve_target(&raw, None, project_root) {
        Ok(desc) => {
            if let Some(board_id) = &desc.board_id {
                println!("  resolved target:      {board_id} (board)");
                println!("  via board → silicon:  {}", desc.id);
                if let Some(g) = desc.graph_flash() {
                    println!(
                        "  flash:                {} KiB; firmware below {:#x}, slots A {:#x} and B {:#x} of {} KiB, provisioning record {:#x}, data store {:#x}, parameter store {:#x}",
                        g.flash_size / 1024,
                        g.slot_a,
                        g.slot_a,
                        g.slot_b,
                        g.slot_size / 1024,
                        g.provision,
                        g.data_store,
                        g.param_store
                    );
                }
            } else {
                let kind = if desc.build.is_some() {
                    "silicon"
                } else {
                    "validation"
                };
                println!("  resolved target:      {} ({})", desc.id, kind);
            }
        }
        Err(e) => {
            println!("  resolved target:      <error: {e}>");
        }
    }

    // Stack expansion preview. Cloning here so the inspection
    // doesn't mutate the original (in case future expansion does
    // more in place).
    let mut probe = raw.clone();
    let target = resolve_target(&raw, None, project_root).ok();
    let resolver =
        crate::module_resolver::ModuleResolver::for_graph(&raw, config_path, target.as_ref(), None);
    if let (Some(desc), Ok(r)) = (&target, &resolver) {
        let mut probe_yaml_dir = config_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_default();
        if probe_yaml_dir.as_os_str().is_empty() {
            probe_yaml_dir = std::path::PathBuf::from(".");
        }
        if let Ok(loaded) = stack_expand::load_graph(config_path, project_root) {
            probe = loaded;
        }
        let _ = inline_route_body_files(&mut probe, &probe_yaml_dir);
        match stack_expand::expand_platform_stacks(&mut probe, desc, r) {
            Ok(added) if added.is_empty() => {
                println!("  expanded stacks:      <none added>");
            }
            Ok(added) => {
                println!("  expanded stacks:      {} module(s) added", added.len());
                for m in &added {
                    println!("    + {m}");
                }
            }
            Err(e) => {
                println!("  expanded stacks:      <error: {e}>");
            }
        }
    }

    // Connectors: where the graph dials, beside the wiring that carries it.
    let connectors = connector_views(&probe);
    if !connectors.is_empty() {
        println!("  connectors:");
        for c in &connectors {
            println!("    {} ({}) → {}", c.name, c.ty, c.authority);
            for (port, to) in &c.wiring {
                println!("      {port} -> {to}");
            }
        }
    }

    // Where the graph's modules resolve from, and the modules it cannot use.
    let (searched, refusals) = module_resolution(&probe, &resolver);
    println!("  module resolution:");
    for line in &searched {
        println!("    {line}");
    }
    if !refusals.is_empty() {
        println!("  rejected modules:");
        for r in &refusals {
            println!("    {r}");
        }
    }

    Ok(())
}

/// What `fluxor inspect` says of a graph's modules: the places its resolver
/// searches, and each module it refuses or finds nowhere.
fn module_resolution(
    probe: &serde_json::Value,
    resolver: &Result<crate::module_resolver::ModuleResolver>,
) -> (Vec<String>, Vec<String>) {
    let r = match resolver {
        Ok(r) => r,
        Err(e) => return (Vec::new(), vec![e.to_string()]),
    };
    let mut refusals = Vec::new();
    for entry in probe["modules"].as_array().into_iter().flatten() {
        let Some((name, ty, variant)) = crate::module_resolver::entry_identity(entry) else {
            continue;
        };
        if let Err(e) = r.require(name, ty, variant) {
            refusals.push(e.to_string());
        }
    }
    (r.searched(), refusals)
}

fn cmd_mktable_config(
    config_path: &Path,
    module_root: Option<&Path>,
    output: &Path,
    verbose: bool,
) -> Result<()> {
    let config_data = generate_config_bytes(config_path, module_root, verbose)?;
    let (table, graph) = module_table_bytes(config_path, module_root, &config_data)?;
    let modules = graph.table()?;
    std::fs::write(output, &table)?;
    println!(
        "{} modules from {} → {}",
        modules.len(),
        config_path.display(),
        output.display()
    );
    for m in &modules {
        println!("  {} ({} bytes)", m.name, m.data.len());
    }
    Ok(())
}

/// A packed module table, with the modules it was packed from.
type ModuleTable = (Vec<u8>, crate::module_resolver::GraphModules);

/// The module table a hosted build packs for the graph at `config_path`,
/// compiled to `config_data`, with the modules: those the graph names, those
/// its `platform:` brings, and the fans its composed graphs run. It encodes no param
/// and runs no build step: [`generate_config_bytes`], which compiled
/// `config_data`, built the files the programs it packs are read from.
fn module_table_bytes(
    config_path: &Path,
    module_root: Option<&Path>,
    config_data: &[u8],
) -> Result<ModuleTable> {
    let project_root = crate::project::root_for_config(config_path);
    let mut config = stack_expand::load_graph(config_path, &project_root)?;
    let yaml_dir = config_path
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."));
    inline_route_body_files(&mut config, yaml_dir)?;

    // Apply platform-stack injection so configs using e.g.
    // `platform: storage: { media: nvme }` report the full injected
    // module set — matches the behaviour of `combine` / `validate`.
    let target_desc = resolve_target(&config, None, &project_root)?;
    let r = crate::module_resolver::ModuleResolver::for_graph(
        &config,
        config_path,
        Some(&target_desc),
        module_root,
    )?;
    stack_expand::expand_platform_stacks(&mut config, &target_desc, &r)?;
    let mut graph = r.graph_modules(&crate::module_resolver::image_entries(&config)?)?;
    graph.add_types(&r, &config::fan_types(config_data)?)?;
    let modules = graph.table()?;
    // A config of host-provider modules only leaves `modules` empty; emit a
    // valid 16-byte header-only table so the host loader sees
    // module_count=0 and loads no code.
    let programs = crate::modules::collect_programs(&config)?;
    let table = crate::modules::build_module_table_with_programs(&modules, &programs)?;
    Ok((table, graph))
}

/// `fluxor inspect <new> --against <old>`: compose both graphs, their build
/// steps run, and print what each module of one is to the other.
fn cmd_diff(
    old_path: &Path,
    new_path: &Path,
    target_override: Option<&str>,
    verbose: bool,
) -> Result<()> {
    let compose = |path: &Path| {
        crate::report::held(verbose, || {
            compose_config(path, None, target_override, verbose)
        })
    };
    let (old, new) = (compose(old_path)?, compose(new_path)?);
    let plan = reconfigure::compute_transition_plan((&old, old_path), (&new, new_path))?;
    print!("{}", reconfigure::format_plan(&plan));
    Ok(())
}

// ── Build / Run / Flash ────────────────────────────────────────────────────

/// Result of a successful single-config build.
struct BuildResult {
    output_path: PathBuf,
    family: String,
    board_id: Option<String>,
    /// The runtime binary the image runs on, for a process host's build
    /// (`[kernel] process`, `[build] runtime_bin`); `None` elsewhere.
    runtime: Option<PathBuf>,
    /// The modules a process host's image or a browser's bundle was packed
    /// from: those the graph names and those composing it added. None for a
    /// board, whose image is packed with its firmware.
    modules: crate::module_resolver::GraphModules,
}

/// Derive the output subdirectory from a YAML path relative to `examples/`.
/// e.g. `examples/led_patterns/pico2w.yaml` -> "pico2w", otherwise empty string.
fn subdir_from_path(yaml_path: &std::path::Path) -> String {
    // Walk components looking for "examples" then take the next component
    let components: Vec<_> = yaml_path.components().collect();
    for (i, c) in components.iter().enumerate() {
        if let std::path::Component::Normal(s) = c {
            if *s == "examples" {
                if let Some(std::path::Component::Normal(next)) = components.get(i + 1) {
                    // Only use as subdir if the YAML is deeper (not directly in examples/)
                    if i + 2 < components.len() {
                        return next.to_string_lossy().to_string();
                    }
                }
            }
        }
    }
    String::new()
}

/// Build a single YAML config into its output artifact.
fn build_one(
    yaml_path: &std::path::Path,
    output_override: Option<&std::path::Path>,
    verbose: bool,
) -> Result<BuildResult> {
    build_one_from(yaml_path, output_override, None, verbose)
}

/// The browser kernel every `target: wasm` bundle is made from: Fluxor's
/// `[project].runtimes` entry `wasm32-unknown-unknown/fluxor.wasm`, at the
/// path `make firmware TARGET=wasm` builds it to and `fluxor sync` installs
/// the pinned copy at.
const WASM_KERNEL: &str = "target/wasm32-unknown-unknown/release/fluxor.wasm";

/// A bare-metal image is the firmware plus the modules: both must have been
/// built, by the commands named here, before it can be packed.
fn require_firmware_and_modules(
    firmware_path: &std::path::Path,
    modules_dir: &std::path::Path,
    build_id: &str,
    module_build_target: &str,
) -> Result<()> {
    if !firmware_path.exists() {
        let abs = firmware_path.canonicalize().unwrap_or_else(|_| {
            std::env::current_dir()
                .unwrap_or_default()
                .join(firmware_path)
        });
        return Err(Error::Config(format!(
            "Firmware not found at {} (resolved to {}). Run 'make firmware TARGET={}' from the \
             project root (`fluxor inspect` shows where that is) to produce it.",
            firmware_path.display(),
            abs.display(),
            build_id
        )));
    }
    if !modules_dir.exists() {
        return Err(Error::Config(format!(
            "Modules not found at {}. Run 'fluxor modules build --target {}' from the \
             project root (`fluxor inspect` shows where that is) to produce them.",
            modules_dir.display(),
            module_build_target
        )));
    }
    Ok(())
}

/// [`build_one`] with an explicit `--module-root`: the directory every
/// `.fmod` the graph names is loaded from, instead of the project's built
/// modules (`$FLUXOR_MODULE_ROOT` applies when it is `None`). A workload
/// package builds from its own pinned modules this way.
fn build_one_from(
    yaml_path: &std::path::Path,
    output_override: Option<&std::path::Path>,
    module_root: Option<&std::path::Path>,
    verbose: bool,
) -> Result<BuildResult> {
    // Anchor to the config file's own location so a build/run works from any
    // cwd (a subdirectory, or outside the tree with an absolute config path),
    // while still honoring FLUXOR_PROJECT_ROOT.
    let project_root = crate::project::root_for_config(yaml_path);
    let mut config = stack_expand::load_graph(yaml_path, &project_root)?;
    let target_desc = resolve_target(&config, None, &project_root)?;
    let r = crate::module_resolver::ModuleResolver::for_graph(
        &config,
        yaml_path,
        Some(&target_desc),
        module_root,
    )?;
    // What the graph builds through bound stacks is built first, for every
    // target: a process host's graph reads an asset's file, a wasm bundle
    // bakes it, and a blob param takes its bytes.
    crate::graph_assets::build_graph(
        &mut config,
        yaml_path,
        &r,
        crate::graph_assets::Steps::Run { verbose },
    )?;
    stack_expand::expand_platform_stacks(&mut config, &target_desc, &r)?;
    let family = target_desc.family.clone();
    // A process host's image runs on the runtime binary its target names.
    let process = target_desc.is_process();
    let runtime = if process {
        Some(crate::project::process_runtime(
            &project_root,
            &target_desc,
        )?)
    } else {
        None
    };
    // The target `fluxor modules build --target` takes to fill this shelf:
    // the silicon or host id (a board builds its silicon's modules).
    let module_build_target = target_desc.id.clone();
    let build_id = target_desc.build_id().to_string();
    let board_id = target_desc.board_id.clone();

    // Artifact layout:
    //   firmware  target/{build_id}/firmware.bin   (board-specific when cargo
    //                                               features differ per board)
    //   modules   target/fluxor/{silicon}/modules/    (byte-identical per
    //                                               silicon + module target;
    //                                               `module_root` overrides)
    //   output    target/{build_id}/{images|uf2}/<subdir>/<name>.{img|uf2}
    let firmware_path = PathBuf::from(format!("target/{build_id}/firmware.bin"));
    let modules_dir = target_module_root(module_root, &project_root, &target_desc)?;

    let name = yaml_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("output");
    let subdir = subdir_from_path(yaml_path);

    let output_path = if let Some(o) = output_override {
        o.to_path_buf()
    } else {
        match family.as_str() {
            _ if process => {
                let mut p = PathBuf::from(format!("target/{}/{name}", target_desc.id));
                p.push("node.img");
                p
            }
            "rp2" => {
                let mut p = PathBuf::from(format!("target/{build_id}/uf2"));
                if !subdir.is_empty() {
                    p.push(&subdir);
                }
                p.push(format!("{name}.uf2"));
                p
            }
            "bcm" | "uefi" => {
                let mut p = PathBuf::from(format!("target/{build_id}/images"));
                if !subdir.is_empty() {
                    p.push(&subdir);
                }
                p.push(format!("{name}.img"));
                p
            }
            "wasm" => {
                let mut p = PathBuf::from(format!("target/{build_id}/wasm"));
                if !subdir.is_empty() {
                    p.push(&subdir);
                }
                p.push(format!("{name}.wasm"));
                p
            }
            _ => {
                return Err(Error::Config(format!(
                    "Unsupported target family '{family}' for build"
                )));
            }
        }
    };

    if let Some(parent) = output_path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let mut packed = crate::module_resolver::GraphModules::default();
    match family.as_str() {
        "rp2" | "bcm" => {
            require_firmware_and_modules(
                &firmware_path,
                &modules_dir,
                &build_id,
                &module_build_target,
            )?;
            cmd_combine(
                &firmware_path,
                yaml_path,
                &output_path,
                module_root,
                verbose,
            )?;
        }
        "uefi" => {
            // The packed image, as for bcm2712, then the disk a UEFI machine
            // boots: the loader where the firmware looks, the image beside it.
            require_firmware_and_modules(
                &firmware_path,
                &modules_dir,
                &build_id,
                &module_build_target,
            )?;
            cmd_combine(
                &firmware_path,
                yaml_path,
                &output_path,
                module_root,
                verbose,
            )?;
            let loader_path = target_desc
                .build
                .as_ref()
                .and_then(|b| b.loader_path.clone())
                .ok_or_else(|| {
                    Error::Config(format!(
                        "target '{build_id}' has no [build] loader_path: the firmware needs to \
                         know where the loader is"
                    ))
                })?;
            let loader = PathBuf::from(format!("target/{build_id}/loader.efi"));
            if !loader.exists() {
                return Err(Error::Config(format!(
                    "Loader not found at {}. Run 'make firmware TARGET={build_id}' from the \
                     project root to build it with the kernel.",
                    loader.display()
                )));
            }
            let mut disk = PathBuf::from(format!("target/{build_id}/disks"));
            if !subdir.is_empty() {
                disk.push(&subdir);
            }
            disk.push(format!("{name}.disk"));
            if let Some(parent) = disk.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let report = crate::uefi_disk::build(
                &disk,
                crate::uefi_disk::DISK_BYTES,
                &[
                    crate::uefi_disk::EspFile {
                        esp_path: loader_path,
                        source: loader,
                    },
                    crate::uefi_disk::EspFile {
                        esp_path: "fluxor/fluxor.img".into(),
                        source: output_path.clone(),
                    },
                ],
            )?;
            crate::report::out(format_args!(
                "  disk: {} ({} MiB, sparse, guid {})",
                disk.display(),
                crate::uefi_disk::DISK_BYTES >> 20,
                report.disk_guid
            ));
            for f in &report.files {
                crate::report::out(format_args!(
                    "    {} {} bytes sha256 {}",
                    f.esp_path, f.bytes, f.sha256
                ));
            }
        }
        _ if process => {
            // The host loads its module ABI's shelf. The default root is
            // anchored to the resolved project root (not the
            // caller's cwd) so `fluxor run <path>` finds the same modules from
            // any directory.
            if r.spec().package.is_none() && !crate::modules_build::holds_fmod(&modules_dir) {
                return Err(Error::Config(format!(
                    "Modules not found at {}. Run 'fluxor modules build --target {}' from the \
                     project root (`fluxor inspect` shows where that is) first.",
                    modules_dir.display(),
                    module_build_target
                )));
            }
            // One node image: the config first, so a graph the builder
            // refuses (an anchor file that does not load, say) leaves nothing
            // behind. Signed with the workspace key when there is one, which
            // a runtime whose image carries that key's root requires.
            let config_data =
                generate_config_bytes(yaml_path, Some(modules_dir.as_path()), verbose)?;
            let (table, modules) = module_table_bytes(yaml_path, Some(&modules_dir), &config_data)?;
            packed = modules;
            let seed = crate::signing::seed(None, &project_root)?;
            let image = crate::node_image::compose(&table, &config_data, 0, 0, seed.as_ref())?;
            // Renamed into place: a runtime still reading the image this
            // replaces keeps the bytes it opened.
            crate::store_sync::write_file_atomic(&output_path, &image, false)
                .map_err(|e| Error::Config(e.to_string()))?;
            crate::report::out(format_args!(
                "node image {}: modules {} B, config {} B, {}",
                output_path.display(),
                table.len(),
                config_data.len(),
                if seed.is_some() { "signed" } else { "unsigned" }
            ));
        }
        "wasm" => {
            // wasm produces one self-contained `.wasm` file: the
            // kernel with its embedded modules-blob and config-blob
            // placeholders rewritten in-place. See
            // `docs/architecture/wasm_platform.md` and the
            // `wasm_bundle` module for the rewrite mechanics.
            //
            // The kernel is Fluxor's `fluxor.wasm` runtime, read where cargo
            // builds it in Fluxor and where `fluxor sync` writes the pinned
            // copy in any other project, so it moves with the lock and the
            // ABI surface the modules were built against.
            let kernel_wasm_path = project_root.join(WASM_KERNEL);
            if !kernel_wasm_path.exists() {
                return Err(Error::Config(format!(
                    "Kernel wasm not found at {}. Run `fluxor sync` to install the \
                     pinned `fluxor.wasm` runtime (in Fluxor itself, `make firmware TARGET=wasm`).",
                    kernel_wasm_path.display()
                )));
            }
            if !crate::modules_build::holds_fmod(&modules_dir) {
                return Err(Error::Config(format!(
                    "Modules not found at {}. Run 'fluxor modules build --target wasm' first.",
                    modules_dir.display()
                )));
            }

            // Build modules.bin and config.bin in a workspace dir so
            // intermediate artifacts are inspectable but don't
            // pollute the final output path.
            let work_dir = output_path
                .parent()
                .map(|p| p.to_path_buf())
                .unwrap_or_else(|| PathBuf::from(format!("target/{build_id}/wasm")));
            std::fs::create_dir_all(&work_dir)?;
            let modules_bin_path = work_dir.join(format!("{name}.modules.bin"));
            let config_bin_path = work_dir.join(format!("{name}.config.bin"));

            let config_bin =
                generate_config_bytes(yaml_path, Some(modules_dir.as_path()), verbose)?;
            // A wasm kernel embeds its graph and takes no provisioning
            // record.
            provision::check_record_room(
                provision::record_bound(&config_bin)?,
                0,
                "a wasm runtime",
            )?;
            std::fs::write(&config_bin_path, &config_bin)?;
            let (modules_bin, modules) =
                module_table_bytes(yaml_path, Some(&modules_dir), &config_bin)?;
            packed = modules;
            std::fs::write(&modules_bin_path, &modules_bin)?;

            let kernel_bytes = std::fs::read(&kernel_wasm_path)?;
            let mut bundled = wasm_bundle::bundle(&kernel_bytes, &modules_bin, &config_bin)?;

            // Asset bank: bake graph-declared assets into the wasm via
            // a `fluxor.assets` custom section. Off when no `assets:`
            // block is present. Paths resolve relative to the graph
            // YAML's directory so demos can use `../../assets/foo.png`;
            // a built asset is the file its build step wrote above.
            let assets = crate::graph_assets::files(&config, yaml_path, &project_root)?;
            let asset_count = assets.len();
            let entries = asset_bank::load_assets(&assets)?;
            let asset_bytes: usize = entries.iter().map(|e| e.bytes.len()).sum();
            asset_bank::append_asset_bank(&mut bundled, &entries)?;

            std::fs::write(&output_path, &bundled)?;
            // Beside it, the same bundle gzipped: a page loads either
            // (`runtime.html` inflates a bundle that starts with gzip's
            // magic), so a server that compresses nothing still sends the
            // bundle compressed.
            let gzipped = fluxor_tools::deflate::gzip(&bundled);
            let gz_path = PathBuf::from(format!("{}.gz", output_path.display()));
            std::fs::write(&gz_path, &gzipped)?;

            if verbose {
                eprintln!(
                    "wasm bundle: {} bytes, {} gzipped (modules={} config={} assets={}/{} bytes)",
                    bundled.len(),
                    gzipped.len(),
                    modules_bin.len(),
                    config_bin.len(),
                    asset_count,
                    asset_bytes,
                );
            }
        }
        _ => {
            return Err(Error::Config(format!(
                "Unsupported target family '{family}' for build"
            )));
        }
    }

    Ok(BuildResult {
        output_path,
        family,
        board_id,
        runtime,
        modules: packed,
    })
}

// ── Polymorphic `fluxor inspect` ─────────────────────────────────────

/// Flag set for the polymorphic `fluxor inspect`: one read-only verb
/// over project / config / UF2 / store subjects.
struct InspectFlags {
    json: bool,
    emit_config: bool,
    format: String,
    against: Option<PathBuf>,
    target: Option<String>,
    store: bool,
    verbose: bool,
}

/// Route an `inspect` subject: no subject → project info; an existing
/// file wins ambiguity (UF2/fmod → info/decode, config → project+config
/// view or `--against` diff); anything else (or `--store`) resolves as
/// a store reference.
fn cmd_inspect_dispatch(subject: Option<&str>, flags: InspectFlags) -> Result<()> {
    let Some(subject) = subject else {
        if flags.emit_config || flags.against.is_some() || flags.store {
            return Err(Error::Config(
                "--emit-config/--against/--store need a subject argument".into(),
            ));
        }
        return cmd_inspect(None, flags.json);
    };
    if flags.store {
        return cmd_inspect_store_ref(subject, flags.json);
    }
    let path = Path::new(subject);
    if path.is_file() {
        // A real file wins ambiguity over a store reference.
        let pb = path.to_path_buf();
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if flags.emit_config {
            return cmd_decode(&pb, &flags.format);
        }
        if ext == "uf2" || ext == "fmod" {
            return cmd_info(&pb);
        }
        // A node image a process host runs (`node.img`) or a RAM-loaded
        // firmware image: the keys its provisioned params declare, and the
        // keys of the record it carries as its trailer.
        if ext == "img" {
            let image = std::fs::read(&pb)?;
            if let Ok((at, header)) = provision::find_raw_image(&image, subject) {
                println!("Node image: {subject}");
                print_required_keys(header.config(&image[at..]))?;
                if let Some(rec) = provision::trailer_record(&image) {
                    print_record_keys(&rec);
                }
                return Ok(());
            }
        }
        if let Some(old) = flags.against.as_ref() {
            return cmd_diff(old, &pb, flags.target.as_deref(), flags.verbose);
        }
        return cmd_inspect(Some(path), flags.json);
    }
    cmd_inspect_store_ref(subject, flags.json)
}

/// `fluxor inspect <store-ref>` — the read side of the identity model:
/// kind, tags, epoch vs the current ABI surface, input digest, ci
/// digest, provenance, source rev, and layers.
fn cmd_inspect_store_ref(reference: &str, json: bool) -> Result<()> {
    use fluxor_tools::oci_store::{
        OciStore, ANN_ABI_SURFACE, ANN_INPUT_DIGEST, ANN_KIND, ANN_REF_NAME, MT_OCI_INDEX,
    };
    let store = OciStore::open(
        fluxor_tools::oci_store::store_root().map_err(|e| Error::Config(e.to_string()))?,
    )
    .map_err(|e| Error::Config(e.to_string()))?;
    let desc = store.resolve(reference).map_err(|e| {
        Error::Config(format!(
            "'{reference}' is neither a file on disk nor a resolvable store reference ({e})"
        ))
    })?;
    let index = store
        .read_index()
        .map_err(|e| Error::Config(e.to_string()))?;
    let tags: Vec<String> = index
        .manifests
        .iter()
        .filter(|d| d.digest == desc.digest)
        .filter_map(|d| d.annotations.get(ANN_REF_NAME).cloned())
        .collect();
    let short = |h: &str| h[..h.len().min(12)].to_string();
    let tags_line = if tags.is_empty() {
        "(none)".to_string()
    } else {
        tags.join(", ")
    };

    // Indexes (project index, snapshot) have no manifest annotations —
    // show kind + children instead.
    if desc.media_type == MT_OCI_INDEX {
        let bytes = store
            .read_blob(&desc.digest)
            .map_err(|e| Error::Config(e.to_string()))?;
        let idx: fluxor_tools::oci_store::ImageIndex = serde_json::from_slice(&bytes)
            .map_err(|e| Error::Config(format!("corrupt index {}: {e}", desc.digest)))?;
        if json {
            let doc = serde_json::json!({ "descriptor": desc, "tags": tags, "index": idx });
            println!("{}", serde_json::to_string_pretty(&doc)?);
            return Ok(());
        }
        println!(
            "kind:          {}",
            desc.annotations
                .get(ANN_KIND)
                .map(String::as_str)
                .unwrap_or("index")
        );
        println!("digest:        {}", desc.digest);
        println!("tags:          {tags_line}");
        println!("children:      {}", idx.manifests.len());
        for c in &idx.manifests {
            println!(
                "  {}  {}",
                short(c.digest.strip_prefix("sha256:").unwrap_or(&c.digest)),
                c.annotations
                    .get(ANN_REF_NAME)
                    .map(String::as_str)
                    .unwrap_or("?")
            );
        }
        return Ok(());
    }

    let manifest = store
        .read_manifest(&desc)
        .map_err(|e| Error::Config(e.to_string()))?;
    // Current epoch: a live fluxor workspace member's TREE wins over
    // the compiled-in const — the same rule as sync's currency check.
    let current_epoch = current_epoch_for_inspect();
    let ann = |k: &str| manifest.annotations.get(k).map(String::as_str);
    let epoch = ann(ANN_ABI_SURFACE);
    let epoch_current = matches!(
        (epoch, current_epoch.as_deref()),
        (Some(e), Some(c)) if e == c
    );
    // A workload image's config: the env names a workload must give it.
    let workload = fluxor_tools::oci_store::workload_image_config(&store, &manifest)
        .map_err(|e| Error::Config(e.to_string()))?;
    if json {
        let mut doc = serde_json::json!({
            "descriptor": desc,
            "manifest": manifest,
            "tags": tags,
            "current_abi_surface": current_epoch,
            "epoch_current": epoch_current,
        });
        if let Some(w) = &workload {
            doc["workload"] = serde_json::json!({
                "env": w.env,
                "required_env": w.required_env(),
            });
        }
        println!("{}", serde_json::to_string_pretty(&doc)?);
        return Ok(());
    }
    let epoch_line = match (epoch, current_epoch.as_deref()) {
        (Some(e), Some(c)) if e == c => format!("{} ✓ current surface", short(e)),
        (Some(e), Some(c)) => format!("{} ✗ current surface is {}", short(e), short(c)),
        (Some(e), None) => format!("{} (current surface unknown)", short(e)),
        (None, _) => "(none — run `fluxor publish` in its producer)".into(),
    };
    println!("kind:          {}", ann(ANN_KIND).unwrap_or("?"));
    println!("digest:        {}", desc.digest);
    println!("tags:          {tags_line}");
    println!("epoch:         {epoch_line}");
    println!(
        "input-digest:  {}",
        ann(ANN_INPUT_DIGEST).unwrap_or("(none)")
    );
    println!(
        "content:       {}",
        crate::store_resolve::content_digest(&manifest)
    );
    // Provenance is a fact about the publishing RUN, so it lives beside
    // the manifest rather than inside it: an artifact re-published from
    // a later commit is the SAME manifest with one more row filed
    // against it, and the digest downstream lockfiles pin does not move.
    // Several rows is the normal, healthy case.
    let rows = store.provenance_of(&desc.digest);
    if rows.is_empty() {
        println!("provenance:    (none recorded)");
    } else {
        for (i, row) in rows.iter().enumerate() {
            let label = if i == 0 { "provenance:" } else { "" };
            println!(
                "{label:<14} {:<12} rev {:<14} ci {}",
                row.provenance,
                row.source_rev.clone().unwrap_or_else(|| "-".into()),
                row.ci_digest.clone().unwrap_or_else(|| "-".into())
            );
        }
    }
    println!("layers:");
    for l in &manifest.layers {
        println!("  {:>9}  {}  {}", l.size, l.digest, l.media_type);
    }
    if let Some(w) = &workload {
        if w.env.is_empty() {
            println!("env:           (none bound)");
        }
        for (i, b) in w.env.iter().enumerate() {
            let label = if i == 0 { "env:" } else { "" };
            println!(
                "{label:<14} {:<20} {}.{}{}",
                b.name,
                b.module,
                b.param,
                if b.required { "  required" } else { "" }
            );
        }
    }
    Ok(())
}

/// The current ABI-surface hex for `inspect`'s epoch display. When
/// fluxor is a workspace member its tree is authoritative (tree and
/// compiled-in const diverge exactly during an epoch move); else the
/// compiled-in const. `None` only if the tree computation fails.
fn current_epoch_for_inspect() -> Option<String> {
    let mut members = std::collections::BTreeMap::new();
    if let Ok(Some(ws)) = crate::workspace::load_workspace() {
        for m in &ws.workspace.members {
            if let Ok(Some(id)) = crate::project::project_identity(m) {
                members.insert(id.name, m.clone());
            }
        }
    }
    crate::store_resolve::current_epoch_hex(&members).ok()
}
