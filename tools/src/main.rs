//! Fluxor Config Tool
//!
//! Host-side tools for building and extracting Fluxor firmware configuration.
//!
//! Usage:
//!     fluxor build config.yaml --emit=uf2 -o config.uf2   # config UF2
//!     fluxor inspect firmware.uf2                         # UF2 info
//!     fluxor inspect firmware.uf2 --emit-config           # embedded config

#![allow(
    unsafe_code,
    reason = "the binary's own commands call libc where std stops: `up` signals its children, the agent sets its umask, the rig probes a lock holder's pid and reads the host name"
)]
#![allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "the subcommand dispatch prints usage, results and refusals: the binary's output is its interface"
)]
//!     fluxor build config.yaml --emit=firmware --firmware fw.uf2 -o out.uf2
//!     fluxor modules pack module.o -o module.fmod  # Pack ELF into .fmod

pub(crate) use fluxor_tools::abi_pin;
pub(crate) use fluxor_tools::add_subgraph;
mod agent_cli;
pub(crate) use fluxor_tools::asset_bank;
pub(crate) use fluxor_tools::b64;
mod board;
pub(crate) use fluxor_tools::build_step;
pub(crate) use fluxor_tools::data;
mod capability;
pub(crate) use fluxor_tools::capacity;
pub(crate) use fluxor_tools::ci;
mod config;
mod crypto;
pub(crate) use fluxor_tools::error;
pub(crate) use fluxor_tools::gpu_pack;
mod graph_assets;
pub(crate) use fluxor_tools::hash;
pub(crate) use fluxor_tools::hosts;
pub(crate) use fluxor_tools::hygiene;
pub(crate) use fluxor_tools::identity_key;
pub(crate) use fluxor_tools::manifest;
pub(crate) use fluxor_tools::module_resolver;
pub(crate) use fluxor_tools::modules;
pub(crate) use fluxor_tools::modules_build;
pub(crate) use fluxor_tools::monitor;
mod node_image;
// `ci.rs` is shared between the lib and this bin; it refers to the
// observability lint as `crate::observability`. Re-export the lib's single
// copy here so the bin doesn't recompile the (mostly bin-dead) id-table
// generator that lives alongside the lint.
pub(crate) use fluxor_tools::observability;
// `config.rs` calls `crate::presentation_shell::validate`; re-export the
// lib's single copy (dependency-light, no bin-only refs) rather than
// `mod` it twice.
pub(crate) use fluxor_tools::power_report;
pub(crate) use fluxor_tools::presentation_shell;
pub(crate) use fluxor_tools::static_page;
// `ci.rs` runs the placement lint as `crate::presentation_resolver`; re-export
// the lib's copy for the bin (same pattern as observability/presentation_shell).
pub(crate) use fluxor_tools::presentation_resolver;
// Dual-context files (`ci.rs`, `modules_build.rs`) reach the lib-only
// store flow as `crate::store_resolve` / `crate::store_sync`; re-export
// the lib's single copies here so both compile contexts resolve them
// (same pattern as observability above).
// `ci.rs` runs the limit-register gate as `crate::limit_register`; it is
// lib-only (pure text analysis over the register and its sources), so the
// bin reaches the lib's single copy rather than mounting it twice.
// The `irq-neon-free` phase `ci.rs` runs.
pub(crate) use fluxor_tools::oci_store;
pub(crate) use fluxor_tools::protection;
pub(crate) use fluxor_tools::store_resolve;
pub(crate) use fluxor_tools::store_sync;
// `ci.rs` runs the `fluxor.toml` schema and Makefile-conformance
// phases as `crate::ci_schema` / `crate::makefile_lint`; both are
// lib-only (the schema phase reads the project shape through
// `lifecycle`), so re-export the lib's single copies.
// `ci.rs` checks stacks and packages through `crate::packaging` and
// `crate::stack`, which are lib-only; the bin reaches the lib's single
// copies.
pub(crate) use fluxor_tools::packaging;
pub(crate) use fluxor_tools::project;
pub(crate) use fluxor_tools::provider_chain;
mod provision;
pub(crate) use fluxor_tools::stack;
pub mod reconfigure;
mod report;
pub(crate) use fluxor_tools::render_template;
pub mod rig;
mod ring_demand;
pub(crate) use fluxor_tools::runtime_abi;
mod scenario;
pub(crate) use fluxor_tools::schema;
pub(crate) use fluxor_tools::signing;
mod stack_expand;
mod store_cli;
pub(crate) use fluxor_tools::target;
pub(crate) use fluxor_tools::target_facts;
#[cfg(test)]
pub(crate) use fluxor_tools::test_host;
pub(crate) use fluxor_tools::text_distance;
pub(crate) use fluxor_tools::tree_cli;
pub(crate) use fluxor_tools::trust_anchors;
mod uefi_disk;
mod uf2;
mod up;
mod wasm_bundle;
mod workload_src;
pub(crate) use fluxor_tools::workspace;

/// The `.fmod` container's signed region, the definition the kernel loader
/// verifies against, so the signer hashes exactly the bytes the loader does.
use fluxor_abi::wire::fmod;

use clap::{Parser, Subcommand};
use std::path::{Path, PathBuf};

use crate::config::{decode_config, generate_config_ext, ConfigBuilder, ModuleCaps};
use crate::error::{Error, Result};
use crate::modules::pack_fmod;
use crate::uf2::{create_uf2_blocks, fix_uf2_block_numbers, parse_uf2, UF2_FAMILY_RP2350};

/// Flash layout constants
const XIP_BASE: u32 = fluxor_abi::platform::rp::flash_layout::XIP_BASE;

fn main() {
    // Busybox multi-call dispatch: invoked through a symlink whose basename
    // isn't `fluxor`, dispatch as `fluxor exec <basename> -- <args…>`
    // BEFORE clap sees argv (clap would try to parse argv[1] as a
    // subcommand). argv[0] and argv[1] are on different axes, so applet
    // names never shadow real subcommands.
    let argv0_stem = std::env::args_os()
        .next()
        .map(std::path::PathBuf::from)
        .and_then(|p| p.file_stem().map(|s| s.to_string_lossy().into_owned()));
    if let Some(stem) = argv0_stem {
        if stem != "fluxor" {
            let args: Vec<String> = std::env::args().skip(1).collect();
            workload_src::exec_applet(&stem, &args, None, None, false);
        }
    }

    // Inside a fluxor checkout the checkout's own CLI runs, built first
    // (`tree_cli`): a store CLI reached here hands off rather than meeting a
    // tree whose ABI pin or link facts it predates.
    if let Err(e) = tree_cli::handoff() {
        eprintln!("fluxor: {}", bare(e));
        std::process::exit(1);
    }

    let cli = Cli::parse();
    let verbose = cli.verbose;

    let result = match cli.command {
        Commands::Build {
            path,
            output,
            emit,
            check,
            firmware,
            module_root,
            target,
            epoch,
            sign_key,
            root,
            params,
            params_file,
        } => {
            if let Some(hex) = root {
                signing::set_root_flag(hex);
            }
            cmd_build_dispatch(
                path.as_ref(),
                BuildFlags {
                    output,
                    emit,
                    check,
                    firmware,
                    module_root,
                    target,
                    epoch,
                    sign_key,
                    params: workload_src::RunParams {
                        flags: params,
                        file: params_file,
                        module_root: None,
                    },
                },
                verbose,
            )
        }
        Commands::Run {
            config,
            print_synthesised,
            print_merged,
            validate_only,
            graph,
            list,
            open,
            replicas,
            base_port,
            http_offset,
            vars,
            params,
            params_file,
            ca,
            provision,
            module_root,
            runtime_flags,
            args,
        } => (|| {
            // `-` reads the config from stdin into a scratch file, so a
            // heredoc can feed `fluxor run` (and `--replicas` templates)
            // without a checked-in config.
            let config = match config {
                Some(p) if p.as_os_str() == "-" => Some(stdin_config()?),
                other => other,
            };
            if ca.is_some() && replicas.is_some() {
                return Err(Error::Config(
                    "run --ca does not apply to --replicas templates".into(),
                ));
            }
            let params = workload_src::RunParams {
                flags: params,
                file: params_file,
                module_root: module_root.clone(),
            };
            if !params.is_empty() && replicas.is_some() {
                return Err(Error::Config(
                    "run --param/--params apply to a service workload package, not --replicas templates"
                        .into(),
                ));
            }
            match replicas {
                // `--replicas` renders the template once per replica and
                // spawns them side-by-side.
                Some(n) => match config.as_ref() {
                    Some(template) => up::cmd_up(
                        template,
                        n,
                        base_port,
                        http_offset,
                        &vars,
                        module_root.as_deref(),
                    ),
                    None => Err(Error::Config(
                        "run --replicas needs a template config argument".into(),
                    )),
                },
                None => cmd_run_dispatch(
                    config.as_ref(),
                    RunFlags {
                        print_synthesised,
                        print_merged,
                        validate_only,
                        graph,
                        list,
                        open,
                        ca,
                        provision,
                        module_root,
                        params,
                        runtime_flags,
                        args,
                    },
                    verbose,
                ),
            }
        })(),
        Commands::Exec {
            name,
            ca,
            identity,
            args,
        } => workload_src::exec_applet(&name, &args, ca.as_deref(), identity.as_deref(), verbose),
        Commands::ComposeLaunch {
            graph,
            output,
            package_modules,
            package_stacks,
            runtime,
            applet,
            assets_dir,
        } => workload_src::compose_launch_image(
            &graph,
            &output,
            &package_modules,
            &package_stacks,
            &runtime,
            applet.as_deref(),
            assets_dir.as_deref(),
            verbose,
        ),
        Commands::Applet { action } => match action {
            AppletAction::Logs { name, tail, all } => workload_src::applet_logs(&name, tail, all),
        },
        Commands::Install {
            package,
            name,
            link,
        } => workload_src::install_applet(&package, name.as_deref(), link.as_deref(), verbose),
        Commands::Flash {
            config,
            module_root,
        } => cmd_flash(&config, module_root.as_deref(), verbose),
        Commands::Provision {
            target,
            image,
            values,
            set,
            set_file,
            output,
            flash,
        } => cmd_provision(&ProvisionArgs {
            target,
            image,
            values,
            set,
            set_file,
            output,
            flash,
        }),
        Commands::RenderTemplate {
            template,
            vars,
            output,
        } => render_template::cmd_render_template(&template, &vars, output.as_deref()),
        Commands::AbiRegen { check } => cmd_abi_regen(check),
        Commands::Agent(args) => agent_cli::dispatch(args),
        Commands::Rig(args) => rig::cli::dispatch(args),
        Commands::Inspect {
            subject,
            json,
            emit_config,
            format,
            against,
            target,
            store,
        } => cmd_inspect_dispatch(
            subject.as_deref(),
            InspectFlags {
                json,
                emit_config,
                format,
                against,
                target,
                store,
                verbose,
            },
        ),
        Commands::Lint {
            action,
            project_root,
        } => match action {
            None => lifted(fluxor_tools::lifecycle::lint(&resolve_project_root(
                project_root.as_deref(),
            ))),
            Some(LintAction::Hygiene { project_root, json }) => {
                cmd_lint_hygiene(project_root.as_deref(), json)
            }
            Some(LintAction::Observability {
                project_root,
                json,
                strict,
            }) => cmd_lint_observability(project_root.as_deref(), json, strict),
            Some(LintAction::Presentation { project_root }) => {
                cmd_lint_presentation(project_root.as_deref())
            }
        },
        Commands::Test { project_root } => lifted(fluxor_tools::lifecycle::test(
            &resolve_project_root(project_root.as_deref()),
            verbose,
        )),
        Commands::Clean { project_root } => lifted(fluxor_tools::lifecycle::clean(
            &resolve_project_root(project_root.as_deref()),
        )),
        Commands::Help {
            make,
            project_root,
            command,
        } => cmd_help(make, project_root.as_deref(), command.as_deref()),
        Commands::Ci { skip, project_root } => cmd_ci(&skip, project_root.as_deref(), verbose),
        Commands::Image {
            action: ImageAction::Root { action },
        } => cmd_image_root(action),
        Commands::Vault { action } => cmd_vault(action),
        Commands::Modules { action } => match action {
            ModulesAction::Build {
                target,
                all,
                modules,
                out,
                strict,
                lenient,
                sign_key,
                project_root,
            } => modules_build_targets(target, all).and_then(|selector| {
                cmd_modules_build(
                    selector,
                    modules,
                    &out,
                    // `--lenient` is the implicit default when neither is set.
                    strict && !lenient,
                    sign_key.as_deref(),
                    project_root.as_deref(),
                    verbose,
                )
            }),
            ModulesAction::Clean { out } => cmd_modules_clean(&out),
            ModulesAction::List { project_root, json } => {
                cmd_modules_list(project_root.as_deref(), json)
            }
            ModulesAction::Resolve {
                target,
                out,
                module_root,
            } => cmd_modules_resolve(&target, &out, module_root.as_deref()),
            ModulesAction::Pack {
                input,
                output,
                name,
                module_type,
                manifest,
            } => cmd_pack(&input, &output, name, module_type, manifest, verbose),
            ModulesAction::Sign { input, key, output } => {
                cmd_sign(&input, &key, output.as_deref(), verbose)
            }
            ModulesAction::Keygen { key, force } => cmd_keygen(&key, force),
            ModulesAction::Cap { action } => match action {
                CapAction::Mint {
                    key,
                    object,
                    scope,
                    perms,
                    not_before,
                    not_after,
                    chain,
                } => capability::cmd_mint(
                    &key,
                    object.as_deref(),
                    scope.as_deref(),
                    &perms,
                    &not_before,
                    &not_after,
                    chain.as_deref(),
                ),
                CapAction::Delegate {
                    key,
                    to,
                    perms,
                    not_before,
                    not_after,
                    chain,
                } => capability::cmd_delegate(
                    &key,
                    &to,
                    &perms,
                    &not_before,
                    &not_after,
                    chain.as_deref(),
                ),
                CapAction::Verify {
                    root,
                    object,
                    perms,
                    chain,
                } => capability::cmd_verify(&root, &object, &perms, &chain),
                CapAction::Inspect { chain } => capability::cmd_inspect(&chain),
            },
        },
        Commands::Gpu { action } => match action {
            GpuAction::Pack {
                artifact,
                output,
                entry,
                target,
                target_rev,
                toolchain,
                workgroup,
                min_align,
                bindings,
                budget_resident,
                budget_scratch,
            } => gpu_pack::cmd_pack(
                &artifact,
                &output,
                &gpu_pack::PackManifest {
                    entry: &entry,
                    target: &target,
                    target_rev,
                    toolchain: toolchain.as_deref(),
                    workgroup: &workgroup,
                    min_align,
                    bindings: &bindings,
                    budget_resident,
                    budget_scratch,
                },
            ),
            GpuAction::Caps { provider, output } => gpu_pack::cmd_caps(&provider, &output),
            GpuAction::Inspect { pack, json } => gpu_pack::cmd_inspect(&pack, json),
            GpuAction::Validate { pack, caps } => gpu_pack::cmd_validate(&pack, &caps),
        },
        Commands::Publish {
            action,
            only,
            store,
            project_root,
            dry_run,
            strict_pins,
        } => cmd_publish(
            action,
            &only,
            store.as_deref(),
            project_root.as_deref(),
            verbose,
            fluxor_tools::store_publish::PublishMode {
                dry_run,
                strict_pins,
            },
        ),
        Commands::Update { project_root, from } => {
            let pr = project_root.unwrap_or_else(crate::project::root);
            store_resolve::cmd_update(&pr, from.as_deref())
                .map_err(|e| Error::Config(e.to_string()))
        }
        Commands::Sync {
            project_root,
            dry_run,
        } => cmd_sync(project_root.as_deref(), dry_run),
        Commands::Workspace { action } => match action {
            WorkspaceAction::Status { json } => workspace::cmd_workspace_status(json),
            WorkspaceAction::Publish { dry_run } => cmd_workspace_publish(dry_run),
            WorkspaceAction::Add { path } => workspace::cmd_workspace_add(&path),
            WorkspaceAction::Rm { path } => workspace::cmd_workspace_rm(&path),
        },
        Commands::Store(args) => store_cli::dispatch_store(args),
        Commands::IdTable { config, out } => cmd_id_table(&config, out.as_deref()),
    };

    if let Err(e) = result {
        eprintln!("\x1b[1;31mError:\x1b[0m {e}");
        std::process::exit(1);
    }
}

/// The lib and the bin each carry their own `error::Error` (the bin
/// compiles `error.rs` a second time), so a lib-side lifecycle result
/// crosses into the bin's `Result` here rather than at six call sites.
/// Persist a config piped on stdin (`fluxor run -`) to a scratch
/// file and return its path. Pid-suffixed so parallel invocations
/// stay apart.
fn stdin_config() -> Result<PathBuf> {
    use std::io::Read as _;
    let mut yaml = String::new();
    std::io::stdin()
        .read_to_string(&mut yaml)
        .map_err(|e| Error::Config(format!("reading config from stdin: {e}")))?;
    if yaml.trim().is_empty() {
        return Err(Error::Config("stdin config is empty".into()));
    }
    let path = std::env::temp_dir().join(format!("fluxor-stdin-{}.yaml", std::process::id()));
    std::fs::write(&path, yaml)
        .map_err(|e| Error::Config(format!("writing stdin config {}: {e}", path.display())))?;
    Ok(path)
}

fn lifted(r: std::result::Result<(), fluxor_tools::error::Error>) -> Result<()> {
    r.map_err(|e| Error::Config(e.to_string()))
}

/// `fluxor publish` — the single store-write verb. The optional
/// subcommand (`abi|sdk|common|fmod|runtime`) and the `--only` flag
/// both narrow the artifact kinds; `publish package <dir>` publishes one
/// workload package, `publish stack <file>` one stack. Bare `publish`
/// sweeps everything the project ships, in dependency order: sources;
/// built fmods and `[project].runtimes` binaries (and, in the fluxor repo,
/// the CLI itself); stacks, which record the module digests they compose;
/// packages, which may include those stacks.
fn cmd_publish(
    action: Option<PublishAction>,
    only: &[String],
    store: Option<&Path>,
    project_root: Option<&Path>,
    verbose: bool,
    mode: fluxor_tools::store_publish::PublishMode,
) -> Result<()> {
    // clap can't express subcommand-vs-flag conflicts (`conflicts_with`
    // only names sibling args), so enforce it here.
    if action.is_some() && !only.is_empty() {
        return Err(Error::Config(
            "`--only` conflicts with a publish subcommand (the subcommand already names the kinds)"
                .into(),
        ));
    }
    if action.is_some() && store.is_some() {
        return Err(Error::Config(
            "`fluxor publish --store` sets the sweep's store; a publish subcommand takes its own \
             `--store`"
                .into(),
        ));
    }
    // A publish ships a committed tree; a dry run publishes nothing.
    if !mode.dry_run {
        let publishing = match &action {
            Some(
                PublishAction::Abi { project_root: r }
                | PublishAction::Sdk { project_root: r }
                | PublishAction::Common { project_root: r }
                | PublishAction::Fmod { project_root: r }
                | PublishAction::Runtime { project_root: r },
            ) => r.clone(),
            _ => None,
        }
        .or_else(|| project_root.map(Path::to_path_buf))
        .unwrap_or_else(crate::project::root);
        fluxor_tools::store_publish::require_clean_tree(&publishing)?;
    }
    if let Some(PublishAction::Package {
        package,
        store,
        tag,
        published,
    }) = action
    {
        return store_cli::cmd_package_publish(
            &package,
            store.as_deref(),
            tag.as_deref(),
            published,
            verbose,
        );
    }
    if let Some(PublishAction::Stack {
        ref stack,
        ref store,
        ref tag,
        published,
    }) = action
    {
        return store_cli::cmd_stack_publish(stack, store.as_deref(), tag.as_deref(), published);
    }
    if let Some(PublishAction::Node {
        ref file,
        ref packed,
        ref name,
        ref target,
        ref tag,
        ref store,
    }) = action
    {
        return store_cli::cmd_device_artifact_publish(
            if *packed { "image-packed" } else { "image" },
            file,
            name.as_deref(),
            target,
            tag.as_deref(),
            store.as_deref(),
        );
    }
    if let Some(PublishAction::Workload {
        ref dir,
        ref tag,
        ref store,
    }) = action
    {
        return store_cli::cmd_workload_image_publish(dir, tag.as_deref(), store.as_deref());
    }
    if let Some(PublishAction::Firmware {
        ref file,
        ref name,
        ref target,
        ref tag,
        ref store,
    }) = action
    {
        return store_cli::cmd_device_artifact_publish(
            "firmware",
            file,
            name.as_deref(),
            target,
            tag.as_deref(),
            store.as_deref(),
        );
    }
    let (kinds, sub_root): (Vec<&str>, Option<PathBuf>) = match action {
        // abi/sdk/common all name the source kind — the store publisher
        // sweeps every source artifact the project owns.
        Some(
            PublishAction::Abi { project_root: r }
            | PublishAction::Sdk { project_root: r }
            | PublishAction::Common { project_root: r },
        ) => (vec!["source"], r),
        Some(PublishAction::Fmod { project_root: r }) => (vec!["fmod"], r),
        Some(PublishAction::Runtime { project_root: r }) => (vec!["runtime"], r),
        // Handled by the early returns above.
        Some(
            PublishAction::Package { .. }
            | PublishAction::Stack { .. }
            | PublishAction::Node { .. }
            | PublishAction::Workload { .. }
            | PublishAction::Firmware { .. },
        ) => {
            unreachable!("publish package/stack/node/workload/firmware handled above")
        }
        None => {
            let mut kinds = Vec::new();
            for o in only {
                kinds.push(match o.as_str() {
                    "abi" | "sdk" | "common" | "source" => "source",
                    "fmod" => "fmod",
                    "runtime" => "runtime",
                    "stack" => "stack",
                    "package" => "package",
                    "data" => "data",
                    other => {
                        return Err(Error::Config(format!(
                            "unknown --only kind '{other}' (expected \
                             source|fmod|runtime|stack|package|data)"
                        )))
                    }
                });
            }
            kinds.sort_unstable();
            kinds.dedup();
            (kinds, None)
        }
    };
    let pr = sub_root
        .or_else(|| project_root.map(Path::to_path_buf))
        .unwrap_or_else(crate::project::root);
    publish_sweep(&pr, &kinds, store, verbose, mode)
}

/// The publish sweep over `kinds` (empty = everything): sources, fmods and
/// runtimes, each stack under `packaging/stack/` (its own-module references
/// taken from the modules the same sweep stages), each package under
/// `packaging/service/` and `packaging/applet/` (its graph built, its module
/// artefacts resolved) and each output under `packaging/data/` (its step
/// run), all staged into one plan before anything is written
/// and committed together. What it publishes is
/// [`fluxor_tools::packaging::discover`]'s, the list `fluxor ci` checks. A
/// dry run stages the same plan and stops before the commit, so every check
/// the publish runs, it runs.
fn publish_sweep(
    pr: &Path,
    kinds: &[&str],
    store: Option<&Path>,
    verbose: bool,
    mode: fluxor_tools::store_publish::PublishMode,
) -> Result<()> {
    let want = |k: &str| kinds.is_empty() || kinds.contains(&k);
    let rel = |p: &Path| p.strip_prefix(pr).unwrap_or(p).display().to_string();
    let shippables = fluxor_tools::packaging::discover(pr);
    let staged_refs = std::cell::RefCell::new(Vec::new());
    let stage = |store: &fluxor_tools::oci_store::OciStore,
                 own: &fluxor_tools::stack::OwnModules|
     -> fluxor_tools::error::Result<Vec<fluxor_tools::oci_store::Prepared>> {
        let mut prepared = Vec::new();
        let mut errors = Vec::new();
        if want("stack") {
            for path in &shippables.stacks {
                match store_cli::stage_stack(path, &own.artifacts, None, false, store) {
                    Ok(s) => {
                        staged_refs.borrow_mut().push(format!(
                            "stack {} ({})",
                            s.reference,
                            rel(path)
                        ));
                        prepared.push(s.prepared);
                    }
                    Err(e) => errors.push(format!("stack {}: {}", rel(path), bare(e))),
                }
            }
        }
        if want("package") {
            for (_, manifest) in &shippables.packages {
                match store_cli::stage_package(manifest, own, store, None, false, verbose) {
                    Ok(s) => {
                        staged_refs.borrow_mut().push(format!(
                            "package {} ({})",
                            s.reference,
                            rel(manifest)
                        ));
                        prepared.push(s.prepared);
                    }
                    Err(e) => errors.push(format!("package {}: {}", rel(manifest), bare(e))),
                }
            }
        }
        if want("data") {
            for path in &shippables.data {
                match store_cli::stage_data(path, store, verbose) {
                    Ok(s) => {
                        staged_refs.borrow_mut().push(format!(
                            "output {} ({})",
                            s.reference,
                            rel(path)
                        ));
                        prepared.push(s.prepared);
                    }
                    Err(e) => errors.push(format!("output {}: {}", rel(path), bare(e))),
                }
            }
        }
        if !errors.is_empty() {
            return Err(fluxor_tools::error::Error::Config(format!(
                "publish refused: {} stack(s), package(s) or output(s) cannot be published, \
                 and nothing was written:\n  {}",
                errors.len(),
                errors.join("\n  ")
            )));
        }
        Ok(prepared)
    };
    let tags =
        fluxor_tools::store_publish::publish_project_into(pr, kinds, verbose, mode, store, &stage)
            .map_err(|e| Error::Config(lib_message(e)))?;
    if mode.dry_run {
        for r in staged_refs.borrow().iter() {
            println!("would publish {r}");
        }
        println!("\ndry run: nothing was written.");
    } else {
        for tag in &tags {
            println!("{tag}");
        }
        println!("published {} tag(s)", tags.len());
    }
    Ok(())
}

/// A lib error's message, without its variant's prefix.
fn lib_message(e: fluxor_tools::error::Error) -> String {
    match e {
        fluxor_tools::error::Error::Config(m) => m,
        other => other.to_string(),
    }
}

/// A bin error's message, without its variant's prefix, for re-wrapping.
fn bare(e: Error) -> String {
    match e {
        Error::Config(m) => m,
        other => other.to_string(),
    }
}

/// `fluxor sync` — store → tree via the uniform lockfile.
fn cmd_sync(project_root: Option<&Path>, dry_run: bool) -> Result<()> {
    let pr = project_root
        .map(Path::to_path_buf)
        .unwrap_or_else(crate::project::root);
    let report =
        store_sync::sync_project(&pr, dry_run).map_err(|e| Error::Config(e.to_string()))?;
    for line in &report.materialized {
        println!("{line}");
    }
    if report.lockfile_written {
        println!(
            "wrote fluxor.lock ({} artifact(s) pinned)",
            report.entries.len()
        );
    } else {
        println!(
            "dry-run: {} artifact(s) resolved, lockfile untouched",
            report.entries.len()
        );
    }
    Ok(())
}

/// `fluxor workspace publish` — build + publish every workspace member
/// whose input digests differ from its published artifacts, in
/// dependency order.
fn cmd_workspace_publish(dry_run: bool) -> Result<()> {
    let outcomes =
        store_sync::workspace_publish(dry_run).map_err(|e| Error::Config(e.to_string()))?;
    for (name, outcome) in &outcomes {
        match outcome {
            fluxor_tools::store_sync::MemberOutcome::UpToDate => {
                println!("{name}: up to date");
            }
            fluxor_tools::store_sync::MemberOutcome::WouldPublish(dirty) => {
                println!("{name}: would publish ({})", dirty.join(", "));
            }
            fluxor_tools::store_sync::MemberOutcome::Published(tags) => {
                println!("{name}: published {} tag(s)", tags.len());
                for t in tags {
                    println!("  {t}");
                }
            }
        }
    }
    Ok(())
}

// ── CLI definitions + command impls, split for navigability ─────────────────
// Flat `include!` scope (repo SDK-file convention) — `mod` decls above and
// `fn main()` stay in the binary root; these files compile as if inlined here.
include!("cli/args.rs"); // Cli / Commands / *Action clap definitions
include!("cli/commands_a.rs"); // decode/info/generate/combine/image/pack
include!("cli/commands_b.rs"); // validate/target/inspect/diff/mktable
include!("cli/commands_c.rs"); // build/run/flash/sign/lint/modules/ci
