fn cmd_decode(file: &PathBuf, format: &str) -> Result<()> {
    let content = std::fs::read(file)?;
    let memory = parse_uf2(&content)?;

    // The config the node image after the kernel names.
    let (at, header) = find_node_image(&memory)?;
    let config_data = uf2::extract_region(
        &memory,
        at + header.config_offset,
        header.config_size as usize,
    )
    .ok_or_else(|| error::Error::Config("the node image's config is not in the file".into()))?;

    let config = decode_config(&config_data)?;

    match format {
        "json" => println!("{}", serde_json::to_string_pretty(&config)?),
        _ => println!("{}", serde_yaml::to_string(&config)?),
    }

    Ok(())
}

/// The node image a firmware image carries after the kernel: the first
/// 256-byte aligned address holding a header the codec reads whose regions
/// the file holds. Answers its address and header.
fn find_node_image(
    memory: &std::collections::BTreeMap<u32, u8>,
) -> Result<(u32, fluxor_abi::wire::node_image::Header)> {
    use fluxor_abi::wire::node_image::{Header, HEADER_SIZE, MAGIC};
    let min_addr = *memory
        .keys()
        .min()
        .ok_or_else(|| error::Error::Config("Empty memory".into()))?;
    let max_addr = *memory.keys().max().unwrap();
    let mut addr = min_addr.div_ceil(256) * 256;
    while addr <= max_addr {
        if let Some(bytes) = uf2::extract_region(memory, addr, HEADER_SIZE) {
            let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            if magic == MAGIC {
                if let Ok(h) = Header::decode(&bytes, u64::from(max_addr - addr) + 1) {
                    let held = |off: u32, len: u32| {
                        uf2::extract_region(memory, addr + off, len as usize).is_some()
                    };
                    if held(h.modules_offset, h.modules_size)
                        && held(h.config_offset, h.config_size)
                    {
                        return Ok((addr, h));
                    }
                }
            }
        }
        addr += 256;
    }
    Err(error::Error::Config("No node image found".into()))
}

fn cmd_info_fmod(file: &Path) -> Result<()> {
    let m = modules::ModuleInfo::from_file(file)?;
    let type_str = match m.module_type {
        1 => "Source",
        2 => "Transformer",
        3 => "Sink",
        4 => "EventHandler",
        _ => "Unknown",
    };
    println!("Module: {} ({})", file.display(), m.name);
    println!(
        "  type: {} ({}), size: {} bytes",
        type_str,
        m.module_type,
        m.data.len()
    );
    println!(
        "  mailbox_safe: {}, in_place_writer: {}",
        m.mailbox_safe, m.in_place_writer
    );
    if let Some(schema) = &m.schema {
        println!("  param_schema: {} bytes", schema.len());
    }
    println!("  manifest:");
    println!("{}", m.manifest.display());
    Ok(())
}

fn cmd_info(file: &PathBuf) -> Result<()> {
    // Handle .fmod files directly
    if file.extension().is_some_and(|ext| ext == "fmod") {
        return cmd_info_fmod(file);
    }

    let content = std::fs::read(file)?;
    let memory = parse_uf2(&content)?;

    if memory.is_empty() {
        println!("Empty UF2 file");
        return Ok(());
    }

    let addresses: Vec<u32> = memory.keys().copied().collect();
    let min_addr = *addresses.iter().min().unwrap();
    let max_addr = *addresses.iter().max().unwrap();

    // Find segments (gaps > 256 bytes)
    let mut segments = Vec::new();
    let mut sorted_addrs: Vec<u32> = addresses.clone();
    sorted_addrs.sort();

    let mut seg_start = sorted_addrs[0];
    let mut prev_addr = sorted_addrs[0];

    for &addr in &sorted_addrs[1..] {
        if addr - prev_addr > 256 {
            segments.push((seg_start, prev_addr));
            seg_start = addr;
        }
        prev_addr = addr;
    }
    segments.push((seg_start, prev_addr));

    println!("UF2 File: {}", file.display());
    println!("Total bytes: {}", memory.len());
    println!("Address range: 0x{min_addr:08x} - 0x{max_addr:08x}");
    println!("Segments: {}", segments.len());

    for (i, (start, end)) in segments.iter().enumerate() {
        let size = end - start + 1;
        println!("  [{i}] 0x{start:08x} - 0x{end:08x} ({size} bytes)");
    }

    // The node image after the kernel.
    println!();
    if let Ok((image_addr, header)) = find_node_image(&memory) {
        let modules_addr = image_addr + header.modules_offset;
        let config_addr = image_addr + header.config_offset;
        println!(
            "Node image: header at 0x{image_addr:08x}, epoch {}, {}",
            header.epoch,
            if fluxor_abi::wire::node_image::signature(
                &uf2::extract_region(
                    &memory,
                    image_addr,
                    fluxor_abi::wire::node_image::HEADER_SIZE
                )
                .unwrap_or_default()
            )
            .is_some()
            {
                "signed"
            } else {
                "unsigned"
            }
        );
        println!(
            "  Modules: 0x{modules_addr:08x} ({} bytes)",
            header.modules_size
        );
        println!(
            "  Config:  0x{config_addr:08x} ({} bytes)",
            header.config_size
        );

        // Check config magic
        if let Some(header_data) = uf2::extract_region(&memory, config_addr, 4) {
            let magic = u32::from_le_bytes([
                header_data[0],
                header_data[1],
                header_data[2],
                header_data[3],
            ]);
            // The boot config's magic, the codec's own constant.
            match magic {
                fluxor_contracts::boot_config::MAGIC => {
                    println!("  Config magic: Valid (0x{magic:08x}, FXCF)");
                }
                _ => println!("  Config magic: Invalid (0x{magic:08x})"),
            }
        }

        // Parse and display module table
        if let Some(table_header) =
            uf2::extract_region(&memory, modules_addr, modules::TABLE_HEADER_SIZE)
        {
            let table_magic = u32::from_le_bytes([
                table_header[0],
                table_header[1],
                table_header[2],
                table_header[3],
            ]);
            if table_magic == modules::MODULE_TABLE_MAGIC {
                let module_count = u16::from_le_bytes([table_header[6], table_header[7]]) as usize;
                println!("\nModules: {module_count} embedded");

                // Read entries
                let entries_start = modules_addr + modules::TABLE_HEADER_SIZE as u32;
                for i in 0..module_count {
                    let entry_addr = entries_start + (i as u32 * modules::ENTRY_SIZE as u32);
                    if let Some(entry) =
                        uf2::extract_region(&memory, entry_addr, modules::ENTRY_SIZE)
                    {
                        let name_hash =
                            u32::from_le_bytes([entry[0], entry[1], entry[2], entry[3]]);
                        let fmod_offset =
                            u32::from_le_bytes([entry[4], entry[5], entry[6], entry[7]]);
                        let fmod_size =
                            u32::from_le_bytes([entry[8], entry[9], entry[10], entry[11]]) as usize;

                        let fmod_addr = modules_addr + fmod_offset;
                        if let Some(fmod_header) =
                            uf2::extract_region(&memory, fmod_addr, modules::MODULE_HEADER_SIZE)
                        {
                            let Some(h) =
                                fluxor_abi::wire::fmod::header::Header::read(&fmod_header)
                            else {
                                continue;
                            };
                            let name = String::from_utf8_lossy(h.name_bytes());
                            let mod_type = h.module_type;
                            let abi = h.abi_version;

                            let type_str = match mod_type {
                                1 => "Source",
                                2 => "Transformer",
                                3 => "Sink",
                                4 => "EventHandler",
                                _ => "Unknown",
                            };

                            println!("\n  [{i}] {name} (hash=0x{name_hash:08x})");
                            println!(
                                "      type: {type_str} ({mod_type}), abi: v{abi}, size: {fmod_size} bytes"
                            );

                            // Read the manifest the fmod carries (a header abi of 2 or more)
                            if abi >= 2 {
                                let code_size = h.code_size as usize;
                                let data_size = h.data_size as usize;
                                let export_count = h.export_count as usize;
                                let schema_size = h.schema_size as usize;
                                let manifest_size = h.manifest_size as usize;

                                let manifest_offset = modules::MODULE_HEADER_SIZE
                                    + code_size
                                    + data_size
                                    + export_count * 8
                                    + schema_size;
                                let manifest_addr = fmod_addr + manifest_offset as u32;

                                if manifest_size > 0 {
                                    if let Some(manifest_data) =
                                        uf2::extract_region(&memory, manifest_addr, manifest_size)
                                    {
                                        match manifest::Manifest::from_bytes(&manifest_data) {
                                            Ok(m) => println!("{}", m.display()),
                                            Err(e) => println!("      manifest: error: {e}"),
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        if let Ok(config) = provision::uf2_config(&memory) {
            print_required_keys(&config)?;
        }
    } else {
        println!("Node image: Not present");
    }
    if let Some(rec) = provision::uf2_record(&memory) {
        print_record_keys(&rec);
    }

    Ok(())
}

/// The provisioning keys an image's config declares, each with the params
/// that name it and whether it is required or has a default, and the bound
/// of the record they make.
fn print_required_keys(config: &[u8]) -> Result<()> {
    let keys = provision::keys(config)?;
    if keys.is_empty() {
        println!("\nProvisioned params: none");
        return Ok(());
    }
    let required = keys.values().filter(|u| u.required).count();
    println!(
        "\nProvisioned params: {} key(s), {required} required; a record of at most {} bytes",
        keys.len(),
        provision::record_bound(config)?
    );
    for (key, u) in &keys {
        let at: Vec<&str> = u.labels.iter().map(String::as_str).collect();
        let default = if u.required { "" } else { "  default" };
        let names = if u.names.is_empty() {
            String::new()
        } else {
            format!("  one of: {}", u.names.join(", "))
        };
        println!("  {key}  ({}){default}{names}", at.join(", "));
    }
    Ok(())
}

/// The keys a provisioning record holds. Never the values: a record holds
/// secrets.
fn print_record_keys(rec: &[u8]) {
    let Some(r) = provision::record::Record::decode(rec) else {
        return;
    };
    let keys: Vec<String> = r
        .entries()
        .map(|(k, _)| String::from_utf8_lossy(k).into_owned())
        .collect();
    println!(
        "\nProvisioning record: {} key(s): {}",
        keys.len(),
        keys.join(", ")
    );
}

/// Tiny base64 encoder for binary `body_file` payloads. Avoids
/// pulling in a base64 crate just for this single call site.
fn base64_encode(bytes: &[u8], out: &mut String) {
    const CHARS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut i = 0;
    while i + 3 <= bytes.len() {
        let v = ((bytes[i] as u32) << 16) | ((bytes[i + 1] as u32) << 8) | (bytes[i + 2] as u32);
        out.push(CHARS[((v >> 18) & 0x3F) as usize] as char);
        out.push(CHARS[((v >> 12) & 0x3F) as usize] as char);
        out.push(CHARS[((v >> 6) & 0x3F) as usize] as char);
        out.push(CHARS[(v & 0x3F) as usize] as char);
        i += 3;
    }
    let rem = bytes.len() - i;
    if rem == 1 {
        let v = (bytes[i] as u32) << 16;
        out.push(CHARS[((v >> 18) & 0x3F) as usize] as char);
        out.push(CHARS[((v >> 12) & 0x3F) as usize] as char);
        out.push('=');
        out.push('=');
    } else if rem == 2 {
        let v = ((bytes[i] as u32) << 16) | ((bytes[i + 1] as u32) << 8);
        out.push(CHARS[((v >> 18) & 0x3F) as usize] as char);
        out.push(CHARS[((v >> 12) & 0x3F) as usize] as char);
        out.push(CHARS[((v >> 6) & 0x3F) as usize] as char);
        out.push('=');
    }
}

/// Walk every module's `routes:` array and rewrite `body_file: <path>`
/// into `body: <contents>`. Paths are resolved relative to the YAML's
/// directory, so a config can reference a runtime asset by path without
/// the human-edited YAML containing a copy of that asset's bytes. This
/// is the inclusion primitive that lets one runtime file feed many
/// configs.
fn inline_route_body_files(
    config: &mut serde_json::Value,
    yaml_dir: &std::path::Path,
) -> Result<()> {
    let modules = match config.get_mut("modules").and_then(|v| v.as_array_mut()) {
        Some(m) => m,
        None => return Ok(()),
    };
    for module in modules.iter_mut() {
        let routes = match module.get_mut("routes").and_then(|v| v.as_array_mut()) {
            Some(r) => r,
            None => continue,
        };
        for route in routes.iter_mut() {
            let route_obj = match route.as_object_mut() {
                Some(o) => o,
                None => continue,
            };
            let body_file = match route_obj.remove("body_file") {
                Some(serde_json::Value::String(s)) => s,
                Some(other) => {
                    return Err(Error::Config(format!(
                        "route body_file must be a string path, got {other}"
                    )));
                }
                None => continue,
            };
            let resolved = yaml_dir.join(&body_file);
            let bytes = std::fs::read(&resolved).map_err(|e| {
                Error::Config(format!("route body_file {}: {}", resolved.display(), e))
            })?;
            // JSON strings only carry valid UTF-8. For binary bodies
            // (e.g. `.wasm`) we encode as base64 with a "base64:"
            // sentinel; the schema-side body decoder strips it and
            // restores the bytes.
            let body_value = match core::str::from_utf8(&bytes) {
                Ok(text) => text.to_string(),
                Err(_) => {
                    let mut encoded = String::from("base64:");
                    base64_encode(&bytes, &mut encoded);
                    encoded
                }
            };
            route_obj.insert("body".to_string(), serde_json::Value::String(body_value));
        }
    }
    Ok(())
}

/// The module root a build for `desc` reads `.fmod` artefacts from: the
/// explicit `--module-root`, else `$FLUXOR_MODULE_ROOT`, else the project's
/// `target/fluxor/<abi>/modules` (see `modules_build::select_module_root`).
fn target_module_root(
    explicit: Option<&std::path::Path>,
    project_root: &std::path::Path,
    desc: &crate::target::TargetDescriptor,
) -> Result<PathBuf> {
    // A package's launch reads the modules the package carries, and no
    // other root.
    if let Some(package) = crate::module_resolver::package_scope() {
        return Ok(package);
    }
    crate::modules_build::select_module_root(
        explicit,
        project_root.join(crate::modules_build::modules_dir_for(desc)),
    )
}

fn cmd_generate(
    config_path: &Path,
    output: Option<&std::path::Path>,
    module_root: Option<&std::path::Path>,
    binary: bool,
    verbose: bool,
) -> Result<()> {
    let binary_data = generate_config_bytes(config_path, module_root, verbose)?;
    eprintln!("Config size: {} bytes", binary_data.len());
    eprintln!("Note: Use 'combine' command to create a complete UF2 with the node image");

    if let Some(output_path) = output {
        if binary {
            std::fs::write(output_path, &binary_data)?;
            println!("Wrote binary config to {}", output_path.display());
        } else {
            return Err(error::Error::Config(
                "A config UF2 is only produced combined with a firmware image: \
                 use `--emit=firmware --firmware <UF2>`, or `--emit=bin` for the \
                 raw config binary."
                    .into(),
            ));
        }
    } else {
        // Hex dump to stdout (relative offsets)
        for i in (0..binary_data.len()).step_by(16) {
            let end = (i + 16).min(binary_data.len());
            let hex: String = binary_data[i..end]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(" ");
            println!("{i:04x}: {hex}");
        }
    }

    Ok(())
}

/// The boot config a hosted build (a process host, wasm) compiles from the graph at
/// `config_path`, admitted against the target's arenas.
fn generate_config_bytes(
    config_path: &Path,
    module_root: Option<&std::path::Path>,
    verbose: bool,
) -> Result<Vec<u8>> {
    compose_config(config_path, module_root, None, verbose).map(|c| c.data)
}

/// [`generate_config_bytes`] for `target_override` when given, with the graph
/// it composed and what it resolved by.
fn compose_config(
    config_path: &Path,
    module_root: Option<&std::path::Path>,
    target_override: Option<&str>,
    verbose: bool,
) -> Result<reconfigure::ComposedConfig> {
    let project_root = crate::project::root_for_config(config_path);
    let mut config = stack_expand::load_graph(config_path, &project_root)?;
    let yaml_dir = config_path
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."));
    inline_route_body_files(&mut config, yaml_dir)?;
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
        crate::graph_assets::Steps::Run { verbose },
    )?;
    stack_expand::expand_platform_stacks(&mut config, &target_desc, &r)?;

    let builder = ConfigBuilder::new();
    if let Some(ref defaults) = target_desc.hardware_defaults {
        let hw = config
            .get("hardware")
            .cloned()
            .unwrap_or(serde_json::Value::Object(Default::default()));
        let hw_obj = hw.as_object().cloned().unwrap_or_default();
        let def_obj = defaults.as_object().unwrap();
        let mut merged = hw_obj;
        for (key, val) in def_obj {
            if !merged.contains_key(key) {
                merged.insert(key.clone(), val.clone());
            }
        }
        config["hardware"] = serde_json::Value::Object(merged);
    }
    let binary_data = config::generate_config_ext(
        &config,
        &builder,
        &[],
        &r,
        target_desc.max_pin + 1,
        target_desc.pio_count,
        Some(&target_desc.id),
    )?;

    // The hosted builds (a process host, wasm) compile their config here: admit it
    // against the target's arenas, as an image build does.
    check_arenas_unbuilt(&config, &binary_data, &r, &target_desc, false)?;

    Ok(reconfigure::ComposedConfig {
        config,
        resolver: r,
        data: binary_data,
    })
}

/// Refuse a module whose code is over the loader's ceiling for the target.
///
/// The loader refuses it at boot ("code too large"), which on a board is a
/// graph that never starts, found after a flash. The ceiling is the kernel's
/// `MAX_MODULE_CODE_SIZE` for the target
/// (`TargetDescriptor::module_code_kb`); a target with no kernel has none.
fn check_code_ceiling(
    modules: &[modules::ModuleInfo],
    target: &crate::target::TargetDescriptor,
) -> Result<()> {
    let Some(ceiling_kb) = target.module_code_kb else {
        return Ok(());
    };
    let ceiling = ceiling_kb as usize * 1024;
    let over: Vec<String> = modules
        .iter()
        .filter(|m| m.code_size() > ceiling)
        .map(|m| format!("{} ({} B)", m.name, m.code_size()))
        .collect();
    if over.is_empty() {
        return Ok(());
    }
    Err(error::Error::Config(format!(
        "{} over {}'s module code ceiling of {} B (the loader's `MAX_MODULE_CODE_SIZE`): the \
         loader would refuse it at boot",
        over.join(", "),
        target.id,
        ceiling,
    )))
}

/// Charge a graph's modules against the target's state arena and REFUSE an
/// over-budget image.
///
/// Each `.fmod` carries the resident-state figure `pack` read from the SDK's
/// `module_facts!` static, so this is a sum of measurements rather
/// than of estimates. The kernel refuses arena exhaustion at module load; that
/// is correct but late — it presents as a board that boots with modules missing,
/// on a die with no console guarantee. Doing the arithmetic here turns it into a
/// build error with the numbers shown.
///
/// Every instance is charged what the kernel carves for it
/// ([`instance_state_charge`]): a host-provider module the state the host's
/// hook takes (`host_provider::STATE_BYTES`), a module its state (and, where the kernel commits it at load, its heap), each
/// allocation by the arena's carve rule.
///
/// Modules that publish no figure are counted and named. On a target without
/// an MMU — a microcontroller, where the arena is the die's RAM and nothing
/// traps an overrun — an unknown figure is refused: a sum with a hole in it
/// admits nothing. Elsewhere a partial sum is reported as partial and the
/// budget is not enforced.
fn check_state_budget(
    modules: &[modules::ModuleInfo],
    config: &serde_json::Value,
    config_data: &[u8],
    target: &crate::target::TargetDescriptor,
) -> Result<StateCharges> {
    let mut charges = StateCharges::default();
    if modules.is_empty() {
        return Ok(charges);
    }
    let Some(state_arena_kb) = target.state_arena_kb else {
        return Err(Error::Config(format!(
            "{} has no kernel, so it has no state arena to admit a graph against",
            target.id
        )));
    };
    let by_hash: std::collections::HashMap<u32, &modules::ModuleInfo> =
        modules.iter().map(|m| (m.name_hash, m)).collect();
    let instances = crate::config::module_entries(config_data)?;
    // Where the kernel carves a heap whole at instantiation, the instance's cap
    // (params tag 0xEF, else the type's declared arena) comes out of the state
    // arena beside its state.
    let commits_heaps = crate::capacity::kernel_commits_heaps(target.runtime());
    // The arena the kernel will give this graph: the target's planning figure,
    // or what the graph's envelope places (`capacity::planned_state_arena`).
    let (arena, envelope) = crate::capacity::planned_state_arena(
        target.runtime(),
        state_arena_kb as u64 * 1024,
        target.buffer_arena_kb.map(|kb| kb as u64 * 1024),
        config.get("capacity"),
    );
    // An edge between cores takes its bridge ring out of the pool the RP
    // arenas share, before they are placed.
    let crossings = crate::config::core_crossings(config_data, &target.smp)?;
    let bridged = crate::capacity::crossing_arena_charge(target.runtime(), crossings);
    let arena = arena.saturating_sub(bridged);
    let mut total = 0u64;
    let mut unknown: Vec<&str> = Vec::new();
    // (row, bytes charged, the heap cap above the charge where the heap
    // grows into room the budget does not hold).
    let mut rows: Vec<(String, u64, Option<u64>)> = Vec::new();
    // A gated module on an MPU target takes its whole private region — its
    // stack, state and heap as one allocation the planner shapes — from the
    // state arena, so that is what it is charged.
    let mpu = target
        .isolation
        .planner_model()
        .filter(|m| !matches!(m, fluxor_contracts::isolation::RegionModel::Pages));
    let levels = module_levels(config, target);
    let default = graph_default_level(config, target);
    let kernel = KernelCarves {
        commits_heaps,
        elastic: crate::capacity::kernel_elastic_heaps(target.runtime()),
        module_host: crate::capacity::kernel_module_host(target.runtime()),
    };
    // A gated module on a page-table target is isolated: its state, heap and
    // EL0 stack take whole pages of their own of the state arena.
    let pages = matches!(
        target.isolation.planner_model(),
        Some(fluxor_contracts::isolation::RegionModel::Pages)
    );
    let instance_names = instance_names(config);
    let name_of = |hash: u32| {
        instance_names
            .get(&hash)
            .cloned()
            .unwrap_or_else(|| format!("{hash:#010x}"))
    };
    for (hash, host_provider, params) in instances {
        if host_provider {
            // A host provider realises it: charged the state the host's hook
            // takes, by kind.
            let bytes = crate::capacity::state_carve(u64::from(
                fluxor_contracts::host_provider::STATE_BYTES,
            ));
            total += bytes;
            charges.instances.push(bytes);
            rows.push((name_of(hash), bytes, None));
            continue;
        }
        let Some(m) = by_hash.get(&hash) else {
            return Err(Error::Config(format!(
                "`{}` is neither a module the image carries nor one a host provider realises, \
                 so the kernel would refuse it at load",
                name_of(hash)
            )));
        };
        let state = m.manifest.state_bytes_64 as u64 * 64;
        let heap = crate::config::heap_cap_offset(params)
            .map(|at| {
                u32::from_le_bytes([params[at], params[at + 1], params[at + 2], params[at + 3]])
            })
            .unwrap_or(m.manifest.arena_bytes) as u64;
        let gated = levels.get(&m.name).copied().unwrap_or(default).is_gated();
        if gated && state != 0 && pages {
            use crate::capacity::iso_carve;
            // State and heap, and its EL0 stack slab (a guard page and the
            // stack), held while it holds an isolation slot.
            let stack_slab = 4096 + u64::from(target.isolated_stack_kb.unwrap_or(0)) * 1024;
            let bytes = iso_carve(state) + if heap > 0 { iso_carve(heap) } else { 0 } + stack_slab;
            total += bytes;
            charges.instances.push(bytes);
            rows.push((format!("{} (isolated)", m.name), bytes, None));
            continue;
        }
        let bytes = match mpu {
            Some(model) if gated && state != 0 => crate::protection::private_region_bytes(
                m.manifest.stack_bytes_64 as u64 * 64,
                state,
                heap,
                target.isolation.exception_frame_bytes as u64,
                model,
            ),
            _ if state == 0 && kernel.module_host.is_none() => 0,
            // The kernel commits a gated module's heap whole (only an
            // ungated one grows), as it does a raw one.
            _ => kernel.module(
                state,
                heap,
                m.manifest.arena_bytes as u64,
                raw_arena(params) || gated,
            ),
        };
        if bytes == 0 {
            unknown.push(m.name.as_str());
        } else {
            total += bytes;
        }
        charges.instances.push(bytes);
        // A gated heap is committed whole, wherever it sits.
        let grows =
            !gated && kernel.grows_past(heap, m.manifest.arena_bytes as u64, raw_arena(params));
        rows.push((m.name.clone(), bytes, grows.then_some(heap)));
    }
    // Elastic grants come from the state arena too, up to the plan's
    // `elastic_region` ceiling: the graph's own entry, else the kernel's
    // default.
    let elastic = config
        .get("capacity")
        .and_then(|c| c.get("elastic_region"))
        .and_then(serde_json::Value::as_u64)
        .or_else(|| crate::capacity::kernel_pool_size(target.runtime(), "elastic_region"))
        .unwrap_or(0);
    if elastic > 0 {
        total += elastic;
        charges.elastic = elastic;
        rows.push(("elastic grants".to_owned(), elastic, None));
    }
    rows.sort_by(|a, b| b.1.cmp(&a.1));

    crate::report::out(format_args!(
        "State arena ({}{}): {} B",
        target.id,
        if envelope { ", capacity envelope" } else { "" },
        arena
    ));
    for (name, bytes, cap) in &rows {
        match cap {
            _ if *bytes == 0 => crate::report::out(format_args!("  {name:<20} unknown")),
            Some(cap) => crate::report::out(format_args!("  {name:<20} {bytes:>9} (cap {cap})")),
            None => crate::report::out(format_args!("  {name:<20} {bytes:>9}")),
        }
    }
    let pct = if arena > 0 { total * 100 / arena } else { 0 };
    if total > arena {
        crate::report::out(format_args!(
            "  {:<20} {total:>9}  OVER by {}",
            "total",
            total - arena
        ));
    } else {
        crate::report::out(format_args!(
            "  {:<20} {total:>9}  {pct}% of {arena}, slack {}",
            "total",
            arena - total
        ));
    }

    if !unknown.is_empty() {
        if !target.has_mmu {
            return Err(Error::Config(format!(
                "{} publish(es) no state size, and {} admits a graph only on a complete \
                 sum. Rebuild them: every module states its facts \
                 (`fluxor_rt::module_facts!`).",
                unknown.join(", "),
                target.id,
            )));
        }
        crate::report::out(format_args!(
            "  note: {} module(s) publish no state size ({}), so this is a PARTIAL sum \
             and the budget is not enforced",
            unknown.len(),
            unknown.join(", ")
        ));
        return Ok(charges);
    }
    if total > arena {
        let by = if envelope {
            " (as its capacity envelope places it)"
        } else {
            ""
        };
        let by = if bridged > 0 {
            format!("{by} (less {bridged} B for its {crossings} edge(s) between cores)")
        } else {
            by.to_string()
        };
        let remedy = if crate::capacity::kernel_shares_pool(target.runtime()) {
            format!(
                "give the state arena more: `capacity: {{ state_arena }}`, or state_arena_kb \
                 in targets/silicon/{}.toml (either is taken from the kernel's static pool, \
                 which costs the buffer arena and the stack)",
                target.id
            )
        } else {
            "give the state arena more: `capacity: { state_arena }` (the kernel places it \
             from the zone at boot, and refuses one the zone cannot hold)"
                .to_owned()
        };
        return Err(Error::Config(format!(
            "graph needs {total} B of module state but {}'s arena is {arena} B{by} — over by \
             {} B. Drop a module or select a smaller variant; {remedy}.",
            target.id,
            total - arena,
        )));
    }
    Ok(charges)
}

/// Place a graph's data in its target's kernel pool zones and write the
/// memory islands its retained data occupies into the boot config's
/// `retain` (`boot_config::set_retain`), which the kernel lays its plan by
/// and its sleep selection holds every reboot state to. The kernel's tables
/// are counted at the target's bound (`[kernel] tables_max_kb`), each
/// instance at the state charge [`check_state_budget`] made, its group's
/// retention as its record carries it. A target whose pool has no zones
/// retains every island: no reboot state is in reach.
fn grant_retain(
    mut config_data: Vec<u8>,
    arenas: &ArenaUse,
    target: &crate::target::TargetDescriptor,
) -> Result<(Vec<u8>, crate::power_report::Grant)> {
    use crate::power_report::{grant, Grant, Resident};
    let cfg = fluxor_contracts::boot_config::decode(&config_data)
        .map_err(|e| Error::Config(format!("boot config refused: {e}")))?;
    let g = match target.power.as_ref() {
        Some(facts) if facts.pool_zones.is_some() => {
            let tables = u64::from(target.tables_max_kb.ok_or_else(|| {
                Error::Config(format!(
                    "{}: [[power.pool_zones]] splits the kernel pool, and [kernel] \
                     tables_max_kb states no bound on the kernel's tables",
                    target.id
                ))
            })?) * 1024;
            let residents: Vec<Resident> = cfg
                .graph()
                .composed()
                .modules()
                .zip(
                    arenas
                        .state
                        .instances
                        .iter()
                        .copied()
                        .chain(core::iter::repeat(0)),
                )
                .map(|(m, bytes)| Resident {
                    bytes,
                    cold: m.cold,
                })
                .collect();
            grant(
                facts,
                tables,
                arenas.rings,
                arenas.state.elastic,
                &residents,
            )
            .map_err(|e| Error::Config(format!("{}: {e}", target.id)))?
        }
        _ => Grant::default(),
    };
    fluxor_contracts::boot_config::set_retain(&mut config_data, g.retain)
        .map_err(|e| Error::Config(format!("boot config refused: {e}")))?;
    Ok((config_data, g))
}

/// What a graph's instances take of the state arena: each instance's charge
/// in record order (0 where its module publishes no figure), and the elastic
/// grants beside them.
#[derive(Debug, Default)]
struct StateCharges {
    instances: Vec<u64>,
    elastic: u64,
}

/// What a graph takes of the kernel's arenas, as [`check_arenas`] charged it.
#[derive(Debug, Default)]
struct ArenaUse {
    state: StateCharges,
    /// Every ring's bytes in the buffer arena.
    rings: u64,
}

/// What a target's kernel carves from the state arena when it instantiates a
/// graph, by the arena's carve rule (`capacity::state_carve`).
struct KernelCarves {
    /// The kernel commits a module's heap whole at instantiation.
    commits_heaps: bool,
    /// The kernel grows heaps in segments, `(segments, quantum)`, past the
    /// declared heap it commits at instantiation.
    elastic: Option<(usize, usize)>,
    /// Every module runs through a module host taking `(state, scratch)`
    /// from the arena in place of the module's own (wasm).
    module_host: Option<(u64, u64)>,
}

impl KernelCarves {
    /// A module instance of `state` bytes with a heap cap of `heap` bytes and
    /// a declared heap of `declared` bytes (its type's arena, or the size its
    /// params give), `raw` when it declares raw arena use (params tag 0xEE).
    /// `state` is not zero. On an elastic profile the kernel commits the
    /// declared heap whole at instantiation (all of the cap for a raw one),
    /// by `first_heap_segment` with one segment, and that is what is charged;
    /// room the graph grants above the declaration grows on demand and is not
    /// budgeted.
    fn module(&self, state: u64, heap: u64, declared: u64, raw: bool) -> u64 {
        use crate::capacity::state_carve;
        use fluxor_contracts::state_arena::first_heap_segment;
        if let Some((host_state, scratch)) = self.module_host {
            return state_carve(host_state) + state_carve(scratch);
        }
        let heap_carve = match self.elastic {
            _ if heap == 0 => 0,
            Some((_, quantum)) => {
                let commit = if raw { heap } else { declared.min(heap) };
                let commit = usize::try_from(commit).unwrap_or(usize::MAX);
                match first_heap_segment(commit, 1, quantum) {
                    0 => 0,
                    seg => state_carve(seg as u64),
                }
            }
            None if self.commits_heaps => state_carve(heap),
            None => 0,
        };
        state_carve(state) + heap_carve
    }

    /// Whether a heap of cap `heap` over a declared heap of `declared` bytes
    /// grows past what [`Self::module`] charges: an elastic, not raw, heap
    /// whose cap is above its declaration.
    fn grows_past(&self, heap: u64, declared: u64, raw: bool) -> bool {
        self.module_host.is_none() && self.elastic.is_some() && !raw && heap > declared
    }
}

/// Whether an instance's params declare raw arena use (tag 0xEE nonzero),
/// as the kernel reads them (`scheduler::params_raw_arena`).
fn raw_arena(params: &[u8]) -> bool {
    if params.len() < 4 {
        return false;
    }
    let mut off = if params.first() == Some(&0xFE) { 4 } else { 0 };
    while off + 2 <= params.len() {
        let (tag, len) = (params[off], params[off + 1] as usize);
        off += 2;
        if tag == 0xFF {
            break;
        }
        let Some(value) = params.get(off..off + len) else {
            return false;
        };
        if tag == 0xEE {
            return value.first().is_some_and(|&b| b != 0);
        }
        off += len;
    }
    false
}

/// The graph's instance types by name hash, for the state table's rows:
/// every `modules:` entry's `type` (else its `name`).
fn instance_names(config: &serde_json::Value) -> std::collections::HashMap<u32, String> {
    config
        .get("modules")
        .and_then(|m| m.as_array())
        .into_iter()
        .flatten()
        .filter_map(|m| {
            let ty = m
                .get("type")
                .or_else(|| m.get("name"))
                .and_then(|v| v.as_str())?;
            Some((crate::hash::fnv1a_hash(ty.as_bytes()), ty.to_string()))
        })
        .collect()
}

/// Charge a compiled graph against the target's two arenas and REFUSE an
/// image that does not fit either: its modules' state against the state arena
/// ([`check_state_budget`]), then its channel rings against the buffer arena
/// (`ring_demand`). Every build and `--check` that has the `.fmod`s admits its
/// graph here, so the loader's refusals are the build's.
///
/// `modules` are the `.fmod`s the image carries: the loader holds exactly
/// their manifests, so a module the kernel runs built in sizes none of its
/// ports. The source manifests only name the ports in the table.
fn check_arenas(
    config: &serde_json::Value,
    config_data: &[u8],
    modules: &[modules::ModuleInfo],
    target: &crate::target::TargetDescriptor,
    r: &crate::module_resolver::ModuleResolver,
) -> Result<ArenaUse> {
    let state = check_state_budget(modules, config, config_data, target)?;
    let facts: std::collections::HashMap<u32, crate::ring_demand::ModuleFacts<'_>> = modules
        .iter()
        .map(|m| {
            (
                m.name_hash,
                crate::ring_demand::ModuleFacts {
                    manifest: &m.manifest,
                    mailbox_safe: m.mailbox_safe,
                },
            )
        })
        .collect();
    let list = config["modules"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let manifests = r.graph_modules(list)?.manifests();
    let rings = crate::ring_demand::check(config, config_data, &facts, &manifests, target)?;
    Ok(ArenaUse { state, rings })
}

/// The 16 MiB alignment `.bss` starts on in a RAM-loaded aarch64 image
/// (`linker/memory-bcm2712.x`, `linker/memory-uefi.x`): the node image's
/// header, module table and config sit between the end of its file-backed
/// sections and that boundary, which `_start` zeroes from.
const AARCH64_BSS_ALIGN: u32 = 0x0100_0000;

/// Where the payload window of a RAM-loaded aarch64 image ends: `__bss_start`,
/// the first 16 MiB boundary at or past the image's file-backed end. The
/// kernel bounds the node image by the same address
/// (`kernel::boot::config::firmware_image_window`), so an image that reaches
/// it is refused here, by name, rather than erased in part by the boot's
/// `.bss` clear and refused before the logger runs.
fn aarch64_payload_window_end(firmware_end: u32) -> u64 {
    (firmware_end as u64).div_ceil(AARCH64_BSS_ALIGN as u64) * AARCH64_BSS_ALIGN as u64
}

/// Refuse a node image whose config, the last of its regions, is placed at
/// `config_addr` in a RAM-loaded aarch64 image whose file-backed sections end
/// at `firmware_end`, unless the whole blob, `total_len` bytes as its header
/// states, ends below `__bss_start`: the header, module table and config then
/// all lie in the window. A blob that ends at the boundary or past it is
/// refused: `.bss` starts there.
fn check_aarch64_payload_window(config_addr: u32, config: &[u8], firmware_end: u32) -> Result<()> {
    let cfg = fluxor_contracts::boot_config::decode(config)
        .map_err(|e| error::Error::Config(format!("boot config refused: {e}")))?;
    let window_end = aarch64_payload_window_end(firmware_end);
    let config_end = u64::from(config_addr) + cfg.total_len() as u64;
    if config_end >= window_end {
        return Err(error::Error::Config(format!(
            "Firmware image payload ends at {config_end:#x}, reaching the payload window's end \
             at {window_end:#x} where the kernel's .bss begins (the node image's header, module \
             table and config must all end below it). Shrink the module set or config."
        )));
    }
    Ok(())
}

/// Admit each module's stack depth against the stack it will run on.
///
/// Every `.fmod` carries the worst-case depth its build measured from the call
/// graph (or its author declared where the graph has no bound). A module steps
/// on the kernel stack unless it is isolated on an MMU target, which gives it
/// its own; the kernel stack is shared one module at a time, so the DEEPEST
/// module on it — a maximum, not a sum — must fit what the kernel leaves
/// (`TargetDescriptor::module_stack_limit`). A module with no figure is
/// refused on a target without an MMU, where nothing traps an overrun. A
/// module in a domain a core other than 0 runs, and not gated, steps on that
/// core's stack and must also fit what it leaves
/// (`TargetDescriptor::secondary_stack_limit`). The module providers it calls
/// run in its frame, so it is admitted with its deepest provider chain
/// (`provider_chain`); a gated module's providers run on its core's stack
/// above the gateway and are admitted there.
fn check_stack_budget(
    modules: &[modules::ModuleInfo],
    config: &serde_json::Value,
    target: &crate::target::TargetDescriptor,
    manifests: &std::collections::HashMap<String, crate::manifest::Manifest>,
) -> Result<()> {
    use crate::protection::Level;
    let levels = module_levels(config, target);
    let stack_of_type = |ty: &str| -> u64 {
        modules
            .iter()
            .find(|m| m.name == ty)
            .map_or(0, |m| m.manifest.stack_bytes_64 as u64 * 64)
    };
    let instance_type = |instance: &str| -> String {
        crate::protection::module_entries(config)
            .into_iter()
            .find(|(_, e)| e.get("name").and_then(|n| n.as_str()) == Some(instance))
            .map_or_else(|| instance.to_string(), |(ty, _)| ty)
    };
    let stack_of = |instance: &str| stack_of_type(&instance_type(instance));
    // (what is admitted, its depth, the stack's limit, the stack's name)
    let mut rows: Vec<(String, u64, u64, &'static str)> = Vec::new();
    let mut push = |row: (String, u64, u64, &'static str)| {
        if !rows.contains(&row) {
            rows.push(row);
        }
    };
    for (ty, entry) in crate::protection::module_entries(config) {
        if !modules.iter().any(|m| m.name == ty) {
            continue;
        }
        let instance = entry
            .get("name")
            .and_then(|n| n.as_str())
            .or_else(|| entry.as_str())
            .unwrap_or(ty.as_str())
            .to_string();
        let level = levels
            .get(&ty)
            .copied()
            .unwrap_or_else(|| graph_default_level(config, target));
        let domain = crate::config::resolve_domain_id(entry, config)?;
        // The stack a privileged frame on this module's core runs on: core
        // 0's kernel stack, or a secondary core's own.
        let core_stack = if target.smp.domain_core(domain) == 0 {
            target.kernel_stack_limit()
        } else {
            target
                .secondary_stack_limit()
                .or_else(|| target.kernel_stack_limit())
        };
        let own = stack_of_type(&ty);
        // The providers it calls run in its frame: a module stepped
        // privileged carries them on its own stack; a gated one enters the
        // kernel through the gateway, and its providers run on the core's
        // stack above it while its own frames stay on its region's.
        let chain = crate::provider_chain::deepest_chain(config, manifests, &instance, &stack_of);
        let label = chain.describe(&instance);
        if level == Level::Privileged {
            if let Some((limit, what)) = core_stack {
                push((label, own + chain.bytes, limit, what));
            }
        } else {
            if let Some((limit, what)) = target.module_stack_limit(level) {
                push((instance.clone(), own, limit, what));
            }
            if !chain.hops.is_empty() {
                if let Some((limit, what)) = core_stack {
                    push((
                        format!("{label}, called from a gated module"),
                        chain.bytes,
                        limit,
                        what,
                    ));
                }
            }
        }
    }
    if rows.is_empty() {
        return Ok(());
    }
    rows.sort_by(|a, b| b.1.cmp(&a.1));

    let mut stacks: Vec<(u64, &'static str)> = rows.iter().map(|r| (r.2, r.3)).collect();
    stacks.sort();
    stacks.dedup();
    for (limit, what) in &stacks {
        crate::report::out(format_args!(
            "Module stack ({}): {limit} B, {what}",
            target.id
        ));
        for (name, bytes, _, _) in rows.iter().filter(|r| r.2 == *limit) {
            if *bytes == 0 {
                crate::report::out(format_args!("  {name:<20} unknown"));
            } else {
                crate::report::out(format_args!("  {name:<20} {bytes:>9}"));
            }
        }
    }

    let mut unknown: Vec<&str> = rows
        .iter()
        .filter(|r| r.1 == 0)
        .map(|r| r.0.as_str())
        .collect();
    unknown.dedup();
    if !unknown.is_empty() && !target.has_mmu {
        return Err(Error::Config(format!(
            "{} carr(ies) no stack depth, and {} steps every module on one unguarded \
             stack. Rebuild with `fluxor modules build`, which measures it, or declare \
             it with `module_facts!`'s `stack:` where the build cannot.",
            unknown.join(", "),
            target.id,
        )));
    }
    let over: Vec<String> = rows
        .iter()
        .filter(|r| r.1 > r.2)
        .map(|(name, bytes, limit, what)| format!("{name} ({bytes} B > {what}, {limit} B)"))
        .collect();
    if !over.is_empty() {
        return Err(Error::Config(format!(
            "{} go(es) deeper than the stack it runs on on {}. A provider runs in its \
             caller's frame, so a chain counts the caller, each provider and {} B of kernel \
             per hop. Shorten the path (`fluxor modules build -v` names it) or run the \
             module where the stack is larger.",
            over.join(", "),
            target.id,
            crate::provider_chain::PROVIDER_HOP_BYTES,
        )));
    }
    Ok(())
}

/// Every address the program section of the module table `modules_data` may
/// sit at on a flash target: in the image at `image_addr` where the build
/// places one (a firmware image carries its node image after the kernel),
/// and in each of the board's two graph slots, where an update writes it.
/// Empty for a table with no programs and for a target with no XIP flash.
fn program_section_placements(
    target: &crate::target::TargetDescriptor,
    modules_data: &[u8],
    config_data: &[u8],
    image_addr: Option<u64>,
) -> Result<Vec<(&'static str, u64)>> {
    let at = crate::modules::TABLE_PROGRAMS_AT;
    let section_at = modules_data
        .get(at..at + 4)
        .map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    let Some(layout) = target.graph_flash().filter(|_| section_at != 0) else {
        return Ok(Vec::new());
    };
    let mut bases = Vec::new();
    if let Some(addr) = image_addr {
        bases.push(("after the kernel image", addr));
    }
    if layout.slot_size != 0 {
        bases.push(("graph slot A", u64::from(XIP_BASE + layout.slot_a)));
        bases.push(("graph slot B", u64::from(XIP_BASE + layout.slot_b)));
    }
    bases
        .into_iter()
        .map(|(place, base)| {
            let header = crate::node_image::header(
                base,
                modules_data,
                config_data,
                0,
                provision::record_addr(&layout),
            )?;
            Ok((
                place,
                base + u64::from(header.modules_offset) + u64::from(section_at),
            ))
        })
        .collect()
}

/// The refusal of a node image of `len` bytes that does not fit `limit`: a
/// graph slot of `board`, or the staging ceiling of a target with no flash
/// slots. It names the image's three largest programs, which is where an
/// asset too large for the board shows.
fn image_overflow_refusal(
    len: usize,
    limit: usize,
    board: Option<&str>,
    programs: &[crate::modules::ProgramBlob],
) -> String {
    let held = if programs.is_empty() {
        String::new()
    } else {
        format!(" Its largest programs: {}.", largest_programs(programs))
    };
    match board {
        Some(board) => format!(
            "Node image ({len} bytes) does not fit a graph slot of {board} ({limit} bytes).{held} \
             Reduce its modules, config or programs."
        ),
        None => format!(
            "Node image ({len} bytes) exceeds the size ceiling ({limit} bytes).{held} Reduce \
             its modules, config or programs."
        ),
    }
}

/// The three largest programs of `programs`, as a refusal names them.
fn largest_programs(programs: &[crate::modules::ProgramBlob]) -> String {
    let mut by_size: Vec<&crate::modules::ProgramBlob> = programs.iter().collect();
    by_size.sort_by_key(|p| std::cmp::Reverse(p.bytes.len()));
    by_size
        .iter()
        .take(3)
        .map(|p| {
            format!(
                "'{}' of module '{}' ({} B)",
                p.label,
                p.owner,
                p.bytes.len()
            )
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Refuse an isolated instance whose programs the target's MPU cannot grant.
///
/// An isolated module reads its programs in place through one read-only MPU
/// region over its owner region of the program section. PMSAv8 draws any
/// 32-byte-granular span; PMSAv7 needs a power-of-two region aligned to its
/// size, and a region it cannot draw exactly fails the instance's load at
/// boot. `sections` names every address the program section may sit at (a
/// placement and the section's first byte there); each isolated owner's
/// region is planned at each.
fn check_program_regions(
    programs: &[crate::modules::ProgramBlob],
    config: &serde_json::Value,
    target: &crate::target::TargetDescriptor,
    sections: &[(&str, u64)],
) -> Result<()> {
    use fluxor_contracts::isolation::RegionModel;
    let Some(model @ RegionModel::Pmsav7 { .. }) = target.isolation.planner_model() else {
        return Ok(());
    };
    let empty = Vec::new();
    let entries = config
        .get("modules")
        .and_then(|m| m.as_array())
        .unwrap_or(&empty);
    for region in crate::modules::program_regions(programs)? {
        let Some(entry) = entries
            .iter()
            .find(|m| m.get("name").and_then(|n| n.as_str()) == Some(region.owner.as_str()))
        else {
            continue;
        };
        let level = crate::protection::resolve(entry, config, &target.isolation.levels)
            .map_or(crate::protection::Level::Privileged, |r| r.provided);
        if level != crate::protection::Level::Isolated {
            continue;
        }
        let bases: Vec<(&str, u64)> = sections
            .iter()
            .map(|&(place, at)| (place, at + region.offset as u64))
            .collect();
        if let Some(why) =
            crate::protection::program_region_refusal(region.len as u64, &bases, model)
        {
            let held: Vec<&str> = programs
                .iter()
                .filter(|p| p.owner == region.owner)
                .map(|p| p.label.as_str())
                .collect();
            return Err(Error::Config(format!(
                "module '{}' is isolated and owns {} B of programs ({}), which {} grants as \
                 one MPU region: {why}. Run it `protection: contained` (it then reads all of \
                 flash), give it a smaller asset, or build for a target whose MPU draws any \
                 span (rp2350).",
                region.owner,
                region.len,
                held.join(", "),
                target.id,
            )));
        }
    }
    Ok(())
}

/// Print every module's grants, then admit the graph's gated modules
/// (`contained`, `isolated`) against what the target and the gateway can give
/// them, and print the level every gated module gets.
///
/// Refused: more isolated modules than the target has slots for; a gated
/// module holding any grant that reaches past the gateway (the registry's
/// `reach = "kernel"`: raw peripherals, DMA, flash, graph reconfiguration,
/// the fault monitor, cross-domain dispatch, PCIe, USB host); a gated module
/// that provides a contract, whose other modules' calls would run its code
/// privileged.
fn check_gated_admission(
    modules: &[modules::ModuleInfo],
    config: &serde_json::Value,
    target: &crate::target::TargetDescriptor,
) -> Result<()> {
    // What each module may call, as the kernel will check it.
    let granted: Vec<&modules::ModuleInfo> = modules
        .iter()
        .filter(|m| m.manifest.grants != [0, 0])
        .collect();
    if !granted.is_empty() {
        crate::report::out(format_args!("Grants:"));
        for m in granted {
            crate::report::out(format_args!(
                "  {:<20} {}",
                m.name,
                crate::manifest::grant_names(m.manifest.grants).join(", ")
            ));
        }
    }
    let levels = module_levels(config, target);
    let default = graph_default_level(config, target);
    let gated: Vec<(&modules::ModuleInfo, crate::protection::Level)> = modules
        .iter()
        .map(|m| (m, levels.get(&m.name).copied().unwrap_or(default)))
        .filter(|(_, l)| l.is_gated())
        .collect();
    if gated.is_empty() {
        return Ok(());
    }
    crate::report::out(format_args!("Protection ({}):", target.id));
    let mpu = target
        .isolation
        .planner_model()
        .filter(|m| !matches!(m, fluxor_contracts::isolation::RegionModel::Pages));
    for (m, l) in &gated {
        match mpu {
            Some(model) => crate::report::out(format_args!(
                "  {:<20} {:<9} private region {} B",
                m.name,
                l.name(),
                crate::protection::private_region_bytes(
                    m.manifest.stack_bytes_64 as u64 * 64,
                    m.manifest.state_bytes_64 as u64 * 64,
                    m.manifest.arena_bytes as u64,
                    target.isolation.exception_frame_bytes as u64,
                    model,
                ),
            )),
            None => crate::report::out(format_args!("  {:<20} {}", m.name, l.name())),
        }
    }

    let entries: Vec<crate::protection::Gated<'_>> = gated
        .iter()
        .map(|(m, l)| crate::protection::Gated {
            name: m.name.as_str(),
            level: *l,
            grants: m.manifest.grants,
            provides: &m.manifest.provides,
            code: m.code_size() as u64,
        })
        .collect();
    let model = target.isolation.planner_model();
    let refusals = crate::protection::gated_refusals(
        &entries,
        target.isolation.isolated_slots,
        &target.id,
        model,
    );
    if refusals.is_empty() {
        Ok(())
    } else {
        Err(Error::Config(format!(
            "gated admission on {}: {}",
            target.id,
            refusals.join("; ")
        )))
    }
}

/// The power report of a composed graph on `target`, and, for a board that
/// runs from a battery, the battery gate (docs/architecture/power.md §10).
///
/// Each domain's account is read from the composed config (`config_data`:
/// each module record's domain, resolved cadence and every-pass flag, each
/// domain's tick and exec mode) and the modules' manifests (their grants,
/// `holds` and `wakes`), against the target's ladder and block map. A
/// module's hardware is each grant the block map names (the class itself, or
/// the claim classes under it), unless a module of the graph serves that
/// contract: a consumer of a module-served contract holds nothing.
fn check_power(
    modules: &[modules::ModuleInfo],
    manifests: &std::collections::HashMap<String, crate::manifest::Manifest>,
    config: &serde_json::Value,
    config_data: &[u8],
    target: &crate::target::TargetDescriptor,
    grant: &crate::power_report::Grant,
) -> Result<()> {
    use crate::power_report::{self as pr, Domain, Hold, HoldKind, WakeSource};
    use fluxor_contracts::boot_config::{self, ExecMode};
    let Some(facts) = target.power.as_ref() else {
        return Ok(());
    };
    let cfg = boot_config::decode(config_data)
        .map_err(|e| Error::Config(format!("boot config refused: {e}")))?;
    let section = cfg.graph();
    let graph_tick = if section.tick_us == 0 {
        1000
    } else {
        u32::from(section.tick_us)
    };
    let names: std::collections::HashMap<u32, &str> = modules
        .iter()
        .map(|m| (m.name_hash, m.name.as_str()))
        .collect();
    // The contracts a module of the graph serves: their consumers hold none
    // of the hardware behind them.
    let mut served: Vec<String> = Vec::new();
    for m in manifests.values() {
        served.extend(m.provides.iter().cloned());
        served.extend(
            m.provider_contracts
                .iter()
                .filter_map(|&id| fluxor_abi::registry::contract_name(id))
                .map(str::to_string),
        );
    }
    let domain_names: Vec<Option<String>> = config
        .get("execution")
        .and_then(|e| e.get("domains"))
        .and_then(|d| d.as_array())
        .map(|a| {
            a.iter()
                .map(|d| d.get("name").and_then(|n| n.as_str()).map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let mut domains: Vec<Domain> = section
        .domains()
        .enumerate()
        .map(|(i, r)| {
            let tick = if r.tick_us == 0 {
                graph_tick
            } else {
                u32::from(r.tick_us)
            };
            Domain {
                index: i as u8,
                name: domain_names.get(i).cloned().flatten(),
                tick_us: tick,
                polls: r.exec_mode == ExecMode::Poll,
                period_us: (r.exec_mode == ExecMode::Timer).then_some(tick),
                grant: grant.clone(),
                ..Domain::default()
            }
        })
        .collect();
    if domains.is_empty() {
        domains.push(Domain {
            tick_us: graph_tick,
            grant: grant.clone(),
            ..Domain::default()
        });
    }
    let mut used = vec![false; domains.len()];
    // The islands an operating point switch disturbs: a holder of a block
    // following one of them has a clock need.
    let disturbed = facts
        .points
        .iter()
        .fold(fluxor_contracts::power::Islands::NONE, |m, p| {
            m.union(p.disturbs)
        });
    let mut clock_holders: Vec<pr::ClockHolder> = Vec::new();
    for rec in section.composed().modules() {
        let d = usize::from(rec.domain).min(domains.len() - 1);
        used[d] = true;
        let Some(ty) = names.get(&rec.name_hash).copied() else {
            continue;
        };
        let dom = &mut domains[d];
        if rec.every_pass {
            dom.every_pass.push(ty.to_string());
        }
        if rec.cadence_latest_ms != 0 {
            dom.cadences.push(pr::Cadence {
                who: ty.to_string(),
                earliest_us: u64::from(rec.cadence_earliest_ms) * 1000,
                latest_us: u64::from(rec.cadence_latest_ms) * 1000,
            });
        }
        let Some(m) = manifests.get(ty) else {
            continue;
        };
        let kind = if m.power.holds == crate::manifest::Holds::Dynamic {
            HoldKind::Dynamic
        } else {
            HoldKind::Instance
        };
        for g in crate::manifest::grant_names(m.grants) {
            if served.iter().any(|s| s == g) {
                continue;
            }
            if pr::grant_follows(facts, g).intersects(disturbed) {
                clock_holders.push(pr::ClockHolder {
                    who: ty.to_string(),
                    class: g.to_string(),
                    need: m
                        .power
                        .clock
                        .unwrap_or(fluxor_contracts::power::point::ClockNeed::FIXED),
                    defaulted: m.power.clock.is_none(),
                });
            }
            if let Some((needs, _)) = pr::grant_block(facts, g) {
                if !needs.is_empty() {
                    dom.holds.push(Hold {
                        who: ty.to_string(),
                        class: g.to_string(),
                        needs,
                        kind,
                    });
                }
            }
        }
        for w in &m.power.wakes {
            let (wakes, mapped) = match pr::grant_block(facts, &w.class) {
                Some((_, wakes)) => (wakes, true),
                None => (fluxor_contracts::power::Islands::ALL, false),
            };
            dom.wakes.push(WakeSource {
                who: ty.to_string(),
                class: w.class.clone(),
                wakes,
                mapped,
                latency_us: w.latency_us.unwrap_or(dom.tick_us),
            });
        }
    }
    // The kernel's services hold for the core; their deadlines are the
    // core's, counted once, in its first domain.
    let (service_holds, periodic) = pr::services(facts);
    for (i, d) in domains.iter_mut().enumerate() {
        d.holds.extend(service_holds.iter().cloned());
        if i == 0 {
            d.periodic = periodic.clone();
        }
    }
    // A chip state is reached only with every core quiet: each domain is
    // analysed against the used domains on the node's other cores.
    let core_of = |i: usize| target.smp.domain_cores.get(i).copied().unwrap_or(0);
    let reports: Vec<pr::DomainReport> = domains
        .iter()
        .enumerate()
        .filter(|&(i, _)| used[i] || i == 0)
        .map(|(i, d)| {
            let peers: Vec<&Domain> = domains
                .iter()
                .enumerate()
                .filter(|&(j, _)| j != i && used[j] && core_of(j) != core_of(i))
                .map(|(_, p)| p)
                .collect();
            pr::analyse(facts, d, &peers)
        })
        .collect();
    crate::report::out(format_args!("Power ({}):", target.display_name()));
    for line in pr::lines(facts, &reports, target.battery.as_ref()) {
        crate::report::out(format_args!("{line}"));
    }
    for line in pr::grant_lines(facts, grant) {
        crate::report::out(format_args!("{line}"));
    }
    for line in pr::mask_lines(facts) {
        crate::report::out(format_args!("{line}"));
    }
    for line in pr::point_lines(facts, &clock_holders) {
        crate::report::out(format_args!("{line}"));
    }
    let Some(battery) = target.battery.as_ref() else {
        return Ok(());
    };
    let refusals = pr::gate(facts, &domains, &reports, battery);
    if refusals.is_empty() {
        crate::report::out(format_args!(
            "  power: battery gate passed ({} mAh, at most {} timed wakes an hour)",
            battery.battery_mah, battery.max_wakes_per_hour
        ));
        return Ok(());
    }
    Err(Error::Config(format!(
        "battery gate on {}: the graph cannot run from its battery: {}",
        target.display_name(),
        refusals.join("; ")
    )))
}

/// The protection level each module type in the graph is given on `target`
/// (the strongest over its instances). A module the resolver refuses is left
/// out; the validator reports it.
fn module_levels(
    config: &serde_json::Value,
    target: &crate::target::TargetDescriptor,
) -> std::collections::BTreeMap<String, crate::protection::Level> {
    let mut out = std::collections::BTreeMap::new();
    for (ty, m) in crate::protection::module_entries(config) {
        if let Ok(r) = crate::protection::resolve(m, config, &target.isolation.levels) {
            let e = out.entry(ty).or_insert(r.provided);
            if r.provided > *e {
                *e = r.provided;
            }
        }
    }
    out
}

/// The level a module the graph does not list (one a stack inserts) is given:
/// the graph's own defaults.
fn graph_default_level(
    config: &serde_json::Value,
    target: &crate::target::TargetDescriptor,
) -> crate::protection::Level {
    crate::protection::resolve(&serde_json::json!({}), config, &target.isolation.levels)
        .map(|r| r.provided)
        .unwrap_or(crate::protection::Level::Privileged)
}

fn cmd_combine(
    firmware_path: &PathBuf,
    config_path: &Path,
    output_path: &PathBuf,
    module_root: Option<&Path>,
    verbose: bool,
) -> Result<()> {
    // Read the graph as every build reads it: includes expanded, params
    // rendered.
    let project_root = crate::project::root_for_config(config_path);
    let mut config = stack_expand::load_graph(config_path, &project_root)?;
    let yaml_dir = config_path
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."));
    inline_route_body_files(&mut config, yaml_dir)?;
    let target_desc = resolve_target(&config, None, &project_root)?;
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
        crate::graph_assets::Steps::Run { verbose },
    )?;
    let stack_added = stack_expand::expand_platform_stacks(&mut config, &target_desc, &r)?;
    if verbose && !stack_added.is_empty() {
        eprintln!("Auto-added from platform: {}", stack_added.join(", "));
    }
    if verbose {
        eprintln!("Target: {}", target_desc.display_name());
    }

    // Detect aarch64 targets — they use raw binary output (no UF2).
    // Pi 5 VPU loads kernel as a raw binary to 0x80000. A `uefi` image runs
    // where its target says (`[memory] ram_base`): the loader places it there.
    let is_aarch64 = target_desc
        .build
        .as_ref()
        .map(|b| b.rust_target.starts_with("aarch64"))
        .unwrap_or(false);
    let aarch64_load_base: u32 = match (target_desc.runtime(), target_desc.memory.as_ref()) {
        ("uefi", Some(m)) => m.ram_base,
        _ => 0x0008_0000,
    };

    // Read firmware - keep as UF2 blocks to preserve non-contiguous sections like .end_block
    // Use the target's UF2 family ID so the correct chip accepts the image (e.g. RP2040 vs RP2350).
    let (mut firmware_data, firmware_max_addr) =
        if firmware_path.extension().is_some_and(|ext| ext == "bin") {
            let data = std::fs::read(firmware_path)?;
            if is_aarch64 {
                let end = aarch64_load_base + data.len() as u32;
                (data, end) // raw binary, not UF2
            } else {
                let end = XIP_BASE + data.len() as u32;
                let family_id = target_desc
                    .build
                    .as_ref()
                    .map(|b| b.uf2_family_id)
                    .unwrap_or(UF2_FAMILY_RP2350);
                (create_uf2_blocks(&data, XIP_BASE, family_id), end)
            }
        } else {
            // Keep original UF2 blocks intact - they may contain non-contiguous sections
            // like .end_block that the RP2350 boot ROM requires
            let uf2_content = std::fs::read(firmware_path)?;
            let memory = parse_uf2(&uf2_content)?;

            // Find the maximum address used (not just contiguous from XIP_BASE)
            let max_addr = memory.keys().max().copied().unwrap_or(XIP_BASE) + 1;

            (uf2_content, max_addr)
        };

    if verbose {
        let fmt = if is_aarch64 { "raw" } else { "UF2" };
        eprintln!("Firmware: {fmt} ends at 0x{firmware_max_addr:08x}");
    }

    // The signing root: written into the kernel image here, after link, so
    // the build never bakes one in and the image admits exactly the modules
    // signed by its key.
    let root = crate::signing::root(&project_root)?;
    crate::signing::write_root(
        &mut firmware_data,
        root,
        &firmware_path.display().to_string(),
    )?;
    match root {
        Some(r) => crate::report::err(format_args!(
            "Signing root: {}",
            crate::signing::root_id(&r)
        )),
        None => crate::report::err(format_args!(
            "Signing root: none (the image verifies no signature)"
        )),
    }

    // Merge board hardware defaults for sections the YAML doesn't specify
    if let Some(ref defaults) = target_desc.hardware_defaults {
        let hw = config
            .get("hardware")
            .cloned()
            .unwrap_or(serde_json::Value::Object(Default::default()));
        let hw_obj = hw.as_object().cloned().unwrap_or_default();
        let def_obj = defaults.as_object().unwrap();
        let mut merged = hw_obj;
        for (key, val) in def_obj {
            if !merged.contains_key(key) {
                merged.insert(key.clone(), val.clone());
            }
        }
        config["hardware"] = serde_json::Value::Object(merged);
    }

    let validation = board::validate_config(&config, &target_desc)?;
    for warning in &validation.warnings {
        eprintln!("  \x1b[1;33mWARNING:\x1b[0m {warning}");
    }
    if !validation.is_ok() {
        for err in &validation.errors {
            eprintln!("  \x1b[1;31mERROR:\x1b[0m {err}");
        }
        return Err(error::Error::Config(
            "Config validation failed for target".into(),
        ));
    }

    // The image's modules first: their capabilities feed config generation.
    let mut graph = r.graph_modules(&crate::module_resolver::image_entries(&config)?)?;
    let mut modules = graph.table()?;

    // Build module caps for buffer aliasing and manifest validation
    let caps: Vec<ModuleCaps> = modules
        .iter()
        .map(|m| ModuleCaps {
            name: m.name.clone(),
            mailbox_safe: m.mailbox_safe,
            in_place_writer: m.in_place_writer,
            manifest: m.manifest.clone(),
        })
        .collect();

    // Generate config binary (with module capabilities for chain detection)
    let builder = ConfigBuilder::new();
    let config_data = generate_config_ext(
        &config,
        &builder,
        &caps,
        &r,
        target_desc.max_pin + 1,
        target_desc.pio_count,
        Some(&target_desc.id),
    )?;
    graph.add_types(&r, &config::fan_types(&config_data)?)?;
    modules = graph.table()?;

    check_code_ceiling(&modules, &target_desc)?;
    let arenas = check_arenas(&config, &config_data, &modules, &target_desc, &r)?;
    let (config_data, grant) = grant_retain(config_data, &arenas, &target_desc)?;
    check_stack_budget(&modules, &config, &target_desc, &graph.manifests())?;
    check_gated_admission(&modules, &config, &target_desc)?;
    check_power(
        &modules,
        &graph.manifests(),
        &config,
        &config_data,
        &target_desc,
        &grant,
    )?;
    let programs = crate::modules::collect_programs(&config)?;

    if verbose {
        eprintln!("Embedding {} module(s):", modules.len());
        for module in &modules {
            eprintln!(
                "  - {} ({} bytes, type={})",
                module.name,
                module.data.len(),
                module.module_type
            );
        }
    }
    let modules_data = crate::modules::build_module_table_with_programs(&modules, &programs)?;

    // The node image goes right after the firmware: its header on the next
    // 256-byte boundary (a UF2 block's payload), where the kernel looks for
    // it, and the module table and config where `node_image::place` puts
    // them from there.
    let image_addr = firmware_max_addr.div_ceil(256) * 256;
    // An RP board keeps the record in its provisioning sector, which the
    // header names; any other image takes it as the payload's trailer.
    let record_addr = target_desc
        .graph_flash()
        .as_ref()
        .map_or(0, provision::record_addr);
    let header = crate::node_image::header(
        u64::from(image_addr),
        &modules_data,
        &config_data,
        0,
        record_addr,
    )?;
    let modules_addr = image_addr + header.modules_offset;
    let config_addr = image_addr + header.config_offset;
    let image_end = u64::from(image_addr) + header.end();
    check_program_regions(
        &programs,
        &config,
        &target_desc,
        &program_section_placements(
            &target_desc,
            &modules_data,
            &config_data,
            Some(u64::from(image_addr)),
        )?,
    )?;

    // A RAM-loaded aarch64 image carries its node image below `.bss`: past
    // that boundary `_start` zeroes it before the kernel reads it.
    if is_aarch64 {
        check_aarch64_payload_window(config_addr, &config_data, firmware_max_addr)?;
        // The node's provisioning record follows the payload as its
        // trailer, in the same window.
        provision::check_record_room(
            header.record_bound,
            aarch64_payload_window_end(firmware_max_addr).saturating_sub(image_end),
            "the payload window below the kernel's .bss",
        )?;
    }
    // An RP board keeps the record in its provisioning sector.
    if target_desc.graph_flash().is_some() {
        provision::check_record_room(
            header.record_bound,
            u64::from(crate::modules::sdk_layout::flash_layout::PROVISION_SIZE),
            "the board's provisioning sector",
        )?;
    }

    // Ensure the firmware image ends below the regions the board's flash is
    // partitioned into above it: the two graph slots, the data store and the
    // parameter store, which start at slot A (`flash_layout::graph_flash`,
    // from the board's flash size). Only applies to flash-based targets.
    if let Some(layout) = target_desc.graph_flash() {
        let slot_a_addr = u64::from(XIP_BASE + layout.slot_a);
        if image_end > slot_a_addr {
            return Err(error::Error::Config(format!(
                "Firmware image end ({image_end:#010x}) overlaps the graph slots and parameter store from {slot_a_addr:#010x} (a {} KiB flash). Reduce firmware/config size.",
                layout.flash_size / 1024
            )));
        }
    }

    // A kernel image with a signing root admits only a node image signed by
    // it, so the header is signed with the key whose public key the root is.
    // A root this workspace holds no key for would leave the image unable to
    // boot its own graph: refused here.
    let seed = crate::signing::seed(None, &project_root)?;
    if let Some(r) = root {
        if seed.map(|s| crate::signing::public_key(&s)) != Some(r) {
            return Err(error::Error::Config(format!(
                "the image's signing root {} is not the public key of this workspace's signing \
                 key, which signs the graph it carries: the kernel would refuse its own graph",
                crate::signing::root_id(&r)
            )));
        }
    }
    let header_bytes = crate::node_image::header_bytes(&header, seed.as_ref());

    if verbose {
        let base_str = if is_aarch64 {
            aarch64_load_base
        } else {
            XIP_BASE
        };
        eprintln!("Layout:");
        eprintln!("  Firmware:  0x{base_str:08x} - 0x{firmware_max_addr:08x}");
        eprintln!("  Header:    0x{image_addr:08x} (256 bytes)");
        eprintln!(
            "  Modules:   0x{:08x} ({} bytes)",
            modules_addr,
            modules_data.len()
        );
        eprintln!(
            "  Config:    0x{:08x} ({} bytes)",
            config_addr,
            config_data.len()
        );
    }

    // Build the firmware image.
    // aarch64: raw binary (firmware + padding + header + modules + config)
    // RP:      UF2 container with blocks for each section
    let (combined, firmware_size) = if is_aarch64 {
        let base = aarch64_load_base;
        let mut raw = firmware_data; // already raw bytes for aarch64
        let fw_size = raw.len();
        for (addr, bytes) in [
            (image_addr, &header_bytes[..]),
            (modules_addr, &modules_data[..]),
            (config_addr, &config_data[..]),
        ] {
            let off = (addr - base) as usize;
            if off > raw.len() {
                raw.resize(off, 0);
            }
            raw.extend_from_slice(bytes);
        }
        (raw, fw_size)
    } else {
        // UF2 path for RP targets
        let firmware_family_id = {
            if firmware_data.len() >= 32 {
                u32::from_le_bytes([
                    firmware_data[28],
                    firmware_data[29],
                    firmware_data[30],
                    firmware_data[31],
                ])
            } else {
                UF2_FAMILY_RP2350
            }
        };

        let firmware_size = firmware_data.len();
        let mut combined = firmware_data;
        combined.extend_from_slice(&create_uf2_blocks(
            &header_bytes,
            image_addr,
            firmware_family_id,
        ));
        combined.extend_from_slice(&create_uf2_blocks(
            &modules_data,
            modules_addr,
            firmware_family_id,
        ));
        combined.extend_from_slice(&create_uf2_blocks(
            &config_data,
            config_addr,
            firmware_family_id,
        ));
        fix_uf2_block_numbers(&mut combined);
        // Whatever the parts were, the file written writes nothing past the
        // firmware region: reflashing an application keeps the board's
        // graph slots, provisioning record, data store and parameter store.
        if let Some(layout) = target_desc.graph_flash() {
            uf2::check_application(&combined, &layout)?;
        }
        (combined, firmware_size)
    };

    std::fs::write(output_path, &combined)?;

    if verbose {
        crate::report::out(format_args!(
            "\x1b[1;32mSuccess:\x1b[0m Wrote {} ({} bytes)",
            output_path.display(),
            combined.len()
        ));
    } else {
        // Concise output: filename modules config total
        let modules_size = modules_data.len();
        crate::report::out(format_args!(
            "\x1b[1;32mSuccess\x1b[0m {} fw={}K mod={}K cfg={}K total={}K",
            output_path
                .file_name()
                .unwrap_or_default()
                .to_string_lossy(),
            firmware_size / 1024,
            modules_size / 1024,
            config_data.len() / 1024,
            combined.len() / 1024
        ));
    }

    Ok(())
}

fn build_packaged_blobs(
    config: &serde_json::Value,
    r: &crate::module_resolver::ModuleResolver,
    target_desc: &crate::target::TargetDescriptor,
    verbose: bool,
) -> Result<(Option<Vec<u8>>, Vec<u8>)> {
    let mut graph = r.graph_modules(&crate::module_resolver::image_entries(config)?)?;
    let mut modules = graph.table()?;

    let caps: Vec<ModuleCaps> = modules
        .iter()
        .map(|m| ModuleCaps {
            name: m.name.clone(),
            mailbox_safe: m.mailbox_safe,
            in_place_writer: m.in_place_writer,
            manifest: m.manifest.clone(),
        })
        .collect();

    let builder = ConfigBuilder::new();
    let config_data = generate_config_ext(
        config,
        &builder,
        &caps,
        r,
        target_desc.max_pin + 1,
        target_desc.pio_count,
        Some(&target_desc.id),
    )?;
    graph.add_types(r, &config::fan_types(&config_data)?)?;
    modules = graph.table()?;

    check_code_ceiling(&modules, target_desc)?;
    let arenas = check_arenas(config, &config_data, &modules, target_desc, r)?;
    let (config_data, _) = grant_retain(config_data, &arenas, target_desc)?;
    check_stack_budget(&modules, config, target_desc, &graph.manifests())?;
    check_gated_admission(&modules, config, target_desc)?;
    let programs = crate::modules::collect_programs(config)?;

    let modules_data = if !modules.is_empty() || !programs.is_empty() {
        if verbose {
            eprintln!("Embedding {} module(s):", modules.len());
            for module in &modules {
                eprintln!(
                    "  - {} ({} bytes, type={})",
                    module.name,
                    module.data.len(),
                    module.module_type
                );
            }
        }
        Some(crate::modules::build_module_table_with_programs(
            &modules, &programs,
        )?)
    } else {
        None
    };

    Ok((modules_data, config_data))
}

/// `fluxor build <graph> --emit=workload -o <dir>` — a workload image: the
/// graph's one `workloads:` entry as the artefacts a node needs to run it as
/// a workload that brings its own modules (`SOURCE_FMOD_PACK`):
///
/// ```text
/// <dir>/graph.flxa            the workload's composed graph, as the kernel
///                             admits it
/// <dir>/modules/<name>.fmod   every module it runs, its fans' tee and merge
///                             included, byte for byte
/// <dir>/workload-image.json   name, target, module ABI, ABI-surface pin,
///                             each module's name_hash and sha256, the
///                             environment its params are bound to, and the
///                             endpoints it listens on
/// ```
///
/// The workload's modules and `wiring:` are written as a node graph's:
/// `module.port` ends resolved against the manifests, and the platform's
/// `node_net` (undeclared) for the node's network, each module wired to it
/// a lane of its own (`config::workload_edges`). A graph's modules and
/// wiring move under `workloads:` as they are, but for the platform's entry.
///
/// A module param written `{env: NAME}` (with an optional `default:` or
/// `required: false`) is packed as an env bind record (`schema::env_bind`):
/// the node fills it from the CREATE's `env`/`var` entries. `env` in the
/// json lists each binding — `name`, `module`, `param`, `required` — so the
/// orchestrator can refuse a workload that does not give a required name before
/// it asks the node.
///
/// `endpoints` lists the workload's `endpoints:` (`protocol` `tcp`/`udp`,
/// `port`): what it asks to listen on. The image grants nothing: its
/// creator grants them, each as a `CREATE` `net`/`endpoint` option, and a
/// workload created without one for a port it listens on is refused that
/// listen.
///
/// A module's sha256 is the pin the kernel admits it by, and the digest the
/// module's layer has once published (`fluxor publish workload <dir>`).
pub fn cmd_workload_image(
    config_path: &Path,
    output_dir: &Path,
    module_root: Option<&Path>,
    verbose: bool,
) -> error::Result<()> {
    let project_root = crate::project::root_for_config(config_path);
    let mut config = stack_expand::load_graph(config_path, &project_root)?;
    let target_desc = resolve_target(&config, None, &project_root)?;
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
        crate::graph_assets::Steps::Run { verbose },
    )?;
    stack_expand::expand_platform_stacks(&mut config, &target_desc, &r)?;
    let abi = target_desc.module_abi();

    let workloads_yaml = config
        .get("workloads")
        .and_then(|w| w.as_array())
        .cloned()
        .unwrap_or_default();
    if workloads_yaml.len() != 1 {
        return Err(error::Error::Config(format!(
            "a workload image is one workload: {} declares {} under `workloads:`",
            config_path.display(),
            workloads_yaml.len()
        )));
    }
    // Only the workload: the node graph's modules are the node's, not this
    // workload's.
    let mut only = config.clone();
    only["modules"] = serde_json::Value::Array(Vec::new());
    let (workloads, env_binds) = crate::schema::with_env_binds(|| {
        crate::config::build_workloads(&only, &r, &target_desc.id)
    });
    let workloads = workloads?;
    let graph =
        crate::add_subgraph::encode_workload(&workloads[0]).map_err(error::Error::Config)?;
    let mut resolved = r.graph_modules(&crate::module_resolver::image_entries(&only)?)?;
    resolved.add_types(&r, &workloads[0].graph.fan_types())?;
    let modules = resolved.table()?;
    if modules.is_empty() {
        return Err(error::Error::Config(
            "a workload image needs at least one module".into(),
        ));
    }

    let mods_dir = output_dir.join("modules");
    std::fs::create_dir_all(&mods_dir)?;
    std::fs::write(output_dir.join("graph.flxa"), &graph)?;
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let sha = |b: &[u8]| {
        use sha2::Digest;
        hex(&sha2::Sha256::digest(b))
    };
    let mut entries = Vec::new();
    for m in &modules {
        std::fs::write(mods_dir.join(format!("{}.fmod", m.name)), &m.data)?;
        entries.push(serde_json::json!({
            "name": m.name,
            "name_hash": m.name_hash,
            "sha256": sha(&m.data),
            "size": m.data.len(),
        }));
    }
    let name = workloads_yaml[0]
        .get("name")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .or_else(|| {
            config_path
                .file_stem()
                .and_then(|s| s.to_str())
                .map(str::to_string)
        })
        .unwrap_or_else(|| "workload".into());
    let doc = serde_json::json!({
        "name": name,
        "target": target_desc.id,
        "module_abi": abi,
        "abi_surface": hex(&hash::abi_surface_digest()),
        "flxa_sha256": sha(&graph),
        "modules": entries,
        "endpoints": workloads[0]
            .endpoints
            .iter()
            .map(|e| serde_json::json!({
                "protocol": if e[0] == fluxor_abi::contracts::net::net_proto::grant::PROTO_TCP {
                    "tcp"
                } else {
                    "udp"
                },
                "port": u16::from_le_bytes([e[1], e[2]]),
            }))
            .collect::<Vec<_>>(),
        "env": env_binds
            .iter()
            .map(|b| serde_json::json!({
                "name": b.name,
                "module": b.module,
                "param": b.param,
                "required": b.required,
            }))
            .collect::<Vec<_>>(),
    });
    std::fs::write(
        output_dir.join("workload-image.json"),
        serde_json::to_string_pretty(&doc)?,
    )?;
    if verbose {
        println!(
            "workload image {name}: {} module(s), graph {} bytes",
            modules.len(),
            graph.len()
        );
    }
    println!("{}", output_dir.display());
    Ok(())
}

/// Emit a node image: a 256-byte header, the module table (with the
/// graph's program section after it) from the first 4 KiB boundary, and the
/// static config from the next 256-byte boundary. An RP image ends on a
/// whole flash page; any other is as long as its payload. The header is
/// `wire::node_image`'s, written by `node_image::compose`.
///
/// The header records the epoch, the in-image offsets and sizes of the
/// modules and config regions, a SHA-256 over their concatenation, and the
/// ABI-surface pin; with `sign_key`, an Ed25519 signature over those bytes.
/// `graph_slot`'s ACTIVATE and the OTA staging commit recompute the digest
/// before they accept the image, and the RP boot selector does too on a
/// kernel image with a signing root.
fn cmd_node_image(
    config_path: &Path,
    output_path: &PathBuf,
    target_override: Option<&str>,
    epoch: u64,
    sign_key: Option<&std::path::Path>,
    module_root: Option<&std::path::Path>,
    verbose: bool,
) -> Result<()> {
    /// RAM-staged image ceiling for targets without a flash aperture
    /// (Pi 5 OTA staging region; mirrors the kernel's `STAGE_CAPACITY`).
    const RAM_IMAGE_SIZE: usize = 8 * 1024 * 1024;

    // Parse config (reusing the same path as cmd_combine).
    let project_root = crate::project::root_for_config(config_path);
    let mut config = stack_expand::load_graph(config_path, &project_root)?;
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
        crate::graph_assets::Steps::Run { verbose },
    )?;
    stack_expand::expand_platform_stacks(&mut config, &target_desc, &r)?;

    if let Some(ref defaults) = target_desc.hardware_defaults {
        let hw = config
            .get("hardware")
            .cloned()
            .unwrap_or(serde_json::Value::Object(Default::default()));
        let hw_obj = hw.as_object().cloned().unwrap_or_default();
        let def_obj = defaults.as_object().unwrap();
        let mut merged = hw_obj;
        for (key, val) in def_obj {
            if !merged.contains_key(key) {
                merged.insert(key.clone(), val.clone());
            }
        }
        config["hardware"] = serde_json::Value::Object(merged);
    }

    let validation = board::validate_config(&config, &target_desc)?;
    if !validation.is_ok() {
        for err in &validation.errors {
            eprintln!("  \x1b[1;31mERROR:\x1b[0m {err}");
        }
        return Err(error::Error::Config(
            "Config validation failed for target".into(),
        ));
    }

    let (modules_data, config_data) = build_packaged_blobs(&config, &r, &target_desc, verbose)?;
    let modules_data = modules_data
        .ok_or_else(|| error::Error::Config("A node image requires at least one module".into()))?;

    // Image geometry is per-target: an RP image is bounded by the board's
    // graph slot (`flash_layout::graph_flash`, from its flash size), and
    // everything else by the RAM staging ceiling. Either way it is emitted
    // only as long as its payload: the header says where the payload ends,
    // which is where `ota_ingest` stops reading, so no padding crosses the
    // wire.
    let flash_slot = target_desc.graph_flash();
    let image_size = match flash_slot {
        Some(layout) if layout.slot_size == 0 => {
            return Err(error::Error::Config(format!(
            "{} has no graph slots: its {} KiB of flash leave no room for two beside the kernel",
            target_desc.board_id.as_deref().unwrap_or(&target_desc.id),
            layout.flash_size / 1024
        )))
        }
        Some(layout) => layout.slot_size as usize,
        None => RAM_IMAGE_SIZE,
    };

    // Header, module table, config, laid out and hashed by the one writer;
    // with a key, signed over the header's signed bytes. Without one the
    // image is unsigned, which only a device with a rootless kernel image
    // accepts.
    let seed = sign_key.map(read_signing_seed).transpose()?;
    let record_addr = flash_slot.as_ref().map_or(0, provision::record_addr);
    let mut out = crate::node_image::compose(
        &modules_data,
        &config_data,
        epoch,
        record_addr,
        seed.as_ref(),
    )?;
    let header = crate::node_image::read(&out, "the node image")?;
    if flash_slot.is_some() {
        provision::check_record_room(
            header.record_bound,
            u64::from(crate::modules::sdk_layout::flash_layout::PROVISION_SIZE),
            "the board's provisioning sector",
        )?;
    }
    let (modules_offset, config_offset) = (header.modules_offset, header.config_offset);
    let programs = crate::modules::collect_programs(&config)?;
    if out.len() > image_size {
        return Err(error::Error::Config(image_overflow_refusal(
            out.len(),
            image_size,
            flash_slot
                .is_some()
                .then(|| target_desc.board_id.as_deref().unwrap_or(&target_desc.id)),
            &programs,
        )));
    }
    check_program_regions(
        &programs,
        &config,
        &target_desc,
        &program_section_placements(&target_desc, &modules_data, &config_data, None)?,
    )?;
    // A flash image ends on a whole page, which is what `graph_slot`
    // programs.
    if flash_slot.is_some() {
        out.resize(out.len().div_ceil(256) * 256, 0xFF);
    }
    let emit_len = out.len();
    let signed = seed.map(|s| crate::signing::public_key(&s));

    std::fs::write(output_path, &out)?;
    if verbose {
        eprintln!(
            "node image: modules_off=0x{:x} ({} bytes), config_off=0x{:x} ({} bytes), epoch={}",
            modules_offset,
            modules_data.len(),
            config_offset,
            config_data.len(),
            epoch,
        );
    }
    println!(
        "\x1b[1;32mSuccess\x1b[0m {} modules={}K config={}K size={}K epoch={} {}",
        output_path.display(),
        modules_data.len() / 1024,
        config_data.len() / 1024,
        emit_len / 1024,
        epoch,
        match signed {
            Some(pk) => format!("signed by {}", hash::hex(&pk)),
            None => "unsigned".to_string(),
        },
    );
    Ok(())
}

#[cfg(test)]
mod state_budget_tests {
    use super::{
        check_program_regions, check_stack_budget, check_state_budget, image_overflow_refusal,
        program_section_placements, KernelCarves,
    };
    use crate::manifest::Manifest;
    use crate::modules::ModuleInfo;
    use serde_json::json;

    fn module(name: &str, state: u64) -> ModuleInfo {
        module_with_heap(name, state, 0)
    }

    fn module_with_heap(name: &str, state: u64, arena: u32) -> ModuleInfo {
        let manifest = Manifest {
            state_bytes_64: (state / 64) as _,
            arena_bytes: arena,
            ..Default::default()
        };
        ModuleInfo {
            name: name.into(),
            name_hash: crate::hash::fnv1a_hash(name.as_bytes()),
            module_type: 0,
            mailbox_safe: false,
            in_place_writer: false,
            drain_capable: false,
            schema: None,
            manifest,
            data: Vec::new(),
        }
    }

    /// A built config holding one module record per instance:
    /// `(type, params TLV)`.
    fn image(instances: &[(&str, &[u8])]) -> Vec<u8> {
        let flagged: Vec<(&str, bool, &[u8])> =
            instances.iter().map(|&(ty, p)| (ty, false, p)).collect();
        image_of(&flagged)
    }

    /// A built config holding one module record per instance:
    /// `(type, a host provider realises it, params TLV)`.
    fn image_of(instances: &[(&str, bool, &[u8])]) -> Vec<u8> {
        use fluxor_contracts::boot_config::{encode, BootConfigSpec, DomainRecord};
        use fluxor_contracts::graph::{GraphSpec, ModuleRecord};
        let modules: Vec<ModuleRecord<'_>> = instances
            .iter()
            .map(|&(ty, host_provider, params)| ModuleRecord {
                name_hash: crate::hash::fnv1a_hash(ty.as_bytes()),
                host_provider,
                params,
                ..ModuleRecord::default()
            })
            .collect();
        let order: Vec<u16> = (0..modules.len() as u16).collect();
        encode(&BootConfigSpec {
            graph: GraphSpec {
                order: &order,
                modules: &modules,
                ..GraphSpec::default()
            },
            domains: &[DomainRecord::default()],
            ..BootConfigSpec::default()
        })
        .expect("encodes")
    }

    fn pico2w() -> crate::target::TargetDescriptor {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        crate::target::load_target("pico2w", &root).expect("pico2w target")
    }

    /// On RP the envelope places the arenas: a larger `buffer_arena` takes
    /// its growth from the state arena, and a `state_arena` entry is the
    /// arena's size. The verdict follows the arena the kernel will give.
    #[test]
    fn an_rp_envelope_moves_the_state_arena() {
        let target = pico2w();
        let default = target.state_arena_kb.expect("an RP arena") as u64 * 1024;
        let buffer = target.buffer_arena_kb.expect("rp buffer arena") as u64 * 1024;
        // Fits the default split with 16 KiB to spare.
        let mods = [module("a", default - 16 * 1024)];
        let one = image(&[("a", &[])]);
        check_state_budget(&mods, &json!({}), &one, &target).expect("fits the default arena");
        // A buffer arena 32 KiB larger leaves the state arena 32 KiB smaller.
        let cfg = json!({"capacity": {"buffer_arena": buffer + 32 * 1024}});
        let e = check_state_budget(&mods, &cfg, &one, &target)
            .unwrap_err()
            .to_string();
        // Over by the 16 KiB, and the 8 bytes the carve adds to the state
        // (its canary, rounded to the arena's alignment).
        assert!(
            e.contains(&format!("arena is {} B", default - 32 * 1024))
                && e.contains("capacity envelope")
                && e.contains("over by 16392 B"),
            "{e}"
        );
        // A state-arena entry is the size the kernel guarantees.
        let cfg = json!({"capacity": {"state_arena": default - 32 * 1024}});
        check_state_budget(&mods, &cfg, &one, &target).expect_err("a smaller state arena");
        // Past the default, and within the larger entry with its carve.
        let big = [module("a", default + 8 * 1024 - 64)];
        check_state_budget(&big, &json!({}), &one, &target).expect_err("past the default");
        let cfg = json!({"capacity": {"state_arena": default + 8 * 1024}});
        check_state_budget(&big, &cfg, &one, &target).expect("the entry places a larger arena");
    }

    /// Every instance takes its own state, so two instances of one type are
    /// charged twice.
    #[test]
    fn each_instance_is_charged() {
        let target = pico2w();
        let default = target.state_arena_kb.expect("an RP arena") as u64 * 1024;
        let mods = [module("a", default / 2 + 1024)];
        check_state_budget(&mods, &json!({}), &image(&[("a", &[])]), &target)
            .expect("one instance fits");
        check_state_budget(
            &mods,
            &json!({}),
            &image(&[("a", &[]), ("a", &[])]),
            &target,
        )
        .expect_err("two instances do not");
    }

    fn host_target() -> crate::target::TargetDescriptor {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        crate::target::load_target(crate::test_host::host(), &root)
            .expect("the process host target")
    }

    fn program(owner: &str, label: &str, len: usize) -> crate::modules::ProgramBlob {
        crate::modules::ProgramBlob {
            type_hash: crate::hash::fnv1a_hash(owner.as_bytes()),
            ordinal: 0,
            slot: 0,
            kind: crate::hash::fnv1a_hash(label.as_bytes()),
            format: [0; 32],
            bytes: vec![0x5A; len],
            owner: owner.to_string(),
            label: label.to_string(),
        }
    }

    /// Where the program section of a table holding `programs` sits in each
    /// graph slot of `target`.
    fn slot_placements(
        target: &crate::target::TargetDescriptor,
        programs: &[crate::modules::ProgramBlob],
    ) -> Vec<(&'static str, u64)> {
        let table = crate::modules::build_module_table_with_programs(&[], programs).unwrap();
        let config = image(&[("probe", &[])]);
        let places = program_section_placements(target, &table, &config, None).unwrap();
        assert_eq!(
            places.iter().map(|p| p.0).collect::<Vec<_>>(),
            ["graph slot A", "graph slot B"]
        );
        places
    }

    /// An isolated instance reads its programs through one MPU region,
    /// which PMSAv7 draws only as a power of two aligned to its size: a
    /// 100 KiB asset is refused on RP2040 at build, where the load would
    /// fail at boot. Contained, the module reads all of flash.
    #[test]
    fn an_isolated_rp2040_instance_with_an_asset_the_mpu_cannot_draw_is_refused() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let pico = crate::target::load_target("pico", &root).expect("pico target");
        let programs = [program("probe", "probe.gpk", 100 * 1024)];
        let graph =
            |protection: &str| json!({"modules": [{"name": "probe", "protection": protection}]});
        let places = slot_placements(&pico, &programs);
        let e = check_program_regions(&programs, &graph("isolated"), &pico, &places)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("module 'probe' is isolated")
                && e.contains("102400 B of programs (probe.gpk)")
                && e.contains("graph slot")
                && e.contains("protection: contained")
                && e.contains("smaller asset")
                && e.contains("rp2350"),
            "{e}"
        );
        check_program_regions(&programs, &graph("contained"), &pico, &places)
            .expect("a contained module reads all of flash");
        // A region the MPU draws exactly is granted: 4 KiB on a page.
        let small = [program("probe", "probe.gpk", 4096)];
        check_program_regions(
            &small,
            &graph("isolated"),
            &pico,
            &slot_placements(&pico, &small),
        )
        .expect("a 4 KiB region on a 4 KiB boundary");
        // PMSAv8 draws any 32-byte-granular span.
        let pico2w = pico2w();
        check_program_regions(
            &programs,
            &graph("isolated"),
            &pico2w,
            &slot_placements(&pico2w, &programs),
        )
        .expect("rp2350 draws the span");
    }

    /// A node image past its graph slot names the slot, the image and its
    /// three largest programs.
    #[test]
    fn a_slot_overflow_names_the_largest_programs() {
        let programs = [
            program("menu", "icons.gpk", 40_000),
            program("emu", "game.rom", 900_000),
            program("view", "fonts.gpk", 120_000),
            program("view2", "page.doc", 9_000),
        ];
        let e = image_overflow_refusal(1_300_000, 1_171_456, Some("pico2w"), &programs);
        assert!(
            e.contains("1300000 bytes")
                && e.contains("graph slot of pico2w (1171456 bytes)")
                && e.contains(
                    "'game.rom' of module 'emu' (900000 B), 'fonts.gpk' of module 'view' \
                     (120000 B), 'icons.gpk' of module 'menu' (40000 B)"
                )
                && !e.contains("page.doc"),
            "{e}"
        );
        let e = image_overflow_refusal(10, 5, None, &[]);
        assert!(
            e.contains("size ceiling (5 bytes)") && !e.contains("largest"),
            "{e}"
        );
    }

    /// A built config of two modules, `a` in domain 0 and `b` in `domain`,
    /// joined by one edge.
    fn bridged_image(domain: u8) -> Vec<u8> {
        use fluxor_contracts::boot_config::{encode, BootConfigSpec, DomainRecord};
        use fluxor_contracts::graph::{EdgeRecord, Endpoint, GraphSpec, ModuleRecord};
        let modules = [
            ModuleRecord {
                name_hash: crate::hash::fnv1a_hash(b"a"),
                ..ModuleRecord::default()
            },
            ModuleRecord {
                name_hash: crate::hash::fnv1a_hash(b"b"),
                domain,
                ..ModuleRecord::default()
            },
        ];
        let edges = [EdgeRecord {
            from: Endpoint::New(0),
            to: Endpoint::New(1),
            ..EdgeRecord::default()
        }];
        let domains = vec![DomainRecord::default(); usize::from(domain) + 1];
        encode(&BootConfigSpec {
            graph: GraphSpec {
                order: &[0, 1],
                modules: &modules,
                edges: &edges,
                ..GraphSpec::default()
            },
            domains: &domains,
            ..BootConfigSpec::default()
        })
        .expect("encodes")
    }

    /// An edge between core 0 and core 1 takes its bridge ring from the pool
    /// the RP arenas share, so the state arena a graph is admitted against
    /// is that much smaller. An edge between two domains of core 0, and any
    /// edge on RP2040, takes nothing.
    #[test]
    fn an_edge_between_rp2350_cores_shrinks_the_state_arena() {
        let target = pico2w();
        let default = target.state_arena_kb.expect("an RP arena") as u64 * 1024;
        let ring = crate::capacity::RP_CORE_CROSSING_BYTES;
        assert_eq!(
            crate::config::core_crossings(&bridged_image(1), &target.smp).unwrap(),
            1
        );
        assert_eq!(
            crate::config::core_crossings(&bridged_image(2), &target.smp).unwrap(),
            0
        );
        // State that fits the whole arena with 8 KiB to spare, but not the
        // arena less one ring.
        let mods = [module("a", default - 8 * 1024), module("b", 64)];
        check_state_budget(&mods, &json!({}), &bridged_image(2), &target)
            .expect("domains 0 and 2 share core 0");
        let e = check_state_budget(&mods, &json!({}), &bridged_image(1), &target)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains(&format!("arena is {} B", default - ring))
                && e.contains(&format!("less {ring} B for its 1 edge(s) between cores")),
            "{e}"
        );
        let small = [module("a", default - ring - 8 * 1024), module("b", 64)];
        check_state_budget(&small, &json!({}), &bridged_image(1), &target)
            .expect("fits beside the ring");

        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let pico = crate::target::load_target("pico", &root).expect("pico target");
        assert_eq!(
            crate::config::core_crossings(&bridged_image(1), &pico.smp).unwrap(),
            0
        );
        // The Pi 5 bridges the edge, from tables its kernel sizes apart.
        let pi5 = crate::target::load_target("pi5", &root).expect("pi5 target");
        assert_eq!(
            crate::config::core_crossings(&bridged_image(1), &pi5.smp).unwrap(),
            1
        );
        assert_eq!(crate::capacity::crossing_arena_charge(pi5.runtime(), 1), 0);
    }

    fn module_with_stack(name: &str, stack: u64) -> ModuleInfo {
        let mut m = module(name, 64);
        m.manifest.stack_bytes_64 = (stack / 64) as _;
        m
    }

    /// A module core 1 steps ungated runs on core 1's stack, which leaves
    /// it the stack less the kernel's reserve on RP2350; gated, it steps on
    /// the stack in its own region. A domain core 0 runs, and a target with
    /// one core, hold it to the kernel stack only.
    #[test]
    fn a_module_on_a_secondary_core_fits_that_cores_stack() {
        let target = pico2w();
        let (size_kb, reserve_kb) = target.smp.secondary_stack_kb.expect("core 1's stack");
        let limit = u64::from(size_kb - reserve_kb) * 1024;
        assert_eq!(
            target.secondary_stack_limit().map(|(bytes, _)| bytes),
            Some(limit)
        );
        let over = limit + 1024;
        let deep = [module_with_stack("deep", over)];
        let shallow = [module_with_stack("deep", limit - 1024)];
        let graph = |domain: &str, protection: Option<&str>| {
            let mut m = json!({"name": "deep", "domain": domain});
            if let Some(p) = protection {
                m["protection"] = json!(p);
            }
            json!({
                "execution": {"domains": [{"name": "main"}, {"name": "second"}, {"name": "third"}]},
                "modules": [m],
            })
        };
        let no_manifests = std::collections::HashMap::new();
        let e = check_stack_budget(&deep, &graph("second", None), &target, &no_manifests)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("deep")
                && e.contains(&format!("{over} B"))
                && e.contains("secondary core")
                && e.contains(&format!("{limit} B")),
            "{e}"
        );
        check_stack_budget(&shallow, &graph("second", None), &target, &no_manifests)
            .expect("fits core 1's stack");
        check_stack_budget(
            &deep,
            &graph("second", Some("contained")),
            &target,
            &no_manifests,
        )
        .expect("a gated module steps on its own region's stack");
        check_stack_budget(&deep, &graph("main", None), &target, &no_manifests)
            .expect("core 0's stack");
        check_stack_budget(&deep, &graph("third", None), &target, &no_manifests)
            .expect("domain 2 shares core 0's loop");

        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let pico = crate::target::load_target("pico", &root).expect("pico target");
        assert_eq!(pico.secondary_stack_limit(), None);
        check_stack_budget(&deep, &graph("second", None), &pico, &no_manifests)
            .expect("RP2040 steps every domain on core 0");
    }

    /// A provider runs in its caller's frame, so a pico2w graph placing tls
    /// and the key vault it signs with in core 1's domain is admitted
    /// against core 1's stack with the chain's sum, and refused naming it;
    /// the same graph on core 0 fits the kernel stack.
    #[test]
    fn a_vault_chain_on_core_1_is_admitted_with_its_sum() {
        let target = pico2w();
        let (size_kb, reserve_kb) = target.smp.secondary_stack_kb.expect("core 1's stack");
        let limit = u64::from(size_kb - reserve_kb) * 1024;
        let hop = crate::provider_chain::PROVIDER_HOP_BYTES;
        // Each fits core 1's stack alone; the chain does not.
        let tls_stack = limit - 2048;
        let vault_stack = 2048;
        let modules = [
            module_with_stack("tls", tls_stack),
            module_with_stack("key_vault", vault_stack),
        ];
        let manifest = |toml: &str| {
            crate::manifest::Manifest::from_toml_str_for_target(
                &format!("version = \"1.0.0\"\n{toml}"),
                None,
            )
            .expect("manifest parses")
        };
        let mut manifests = std::collections::HashMap::new();
        manifests.insert(
            "tls".to_string(),
            manifest(
                "[[resources]]\nrequires_contract = \"key_vault\"\naccess = \"write\"\n\
                 active_when_params = [\"key_file\"]\n",
            ),
        );
        manifests.insert(
            "vault".to_string(),
            manifest("provides = [\"key_vault\"]\nprovider_contracts = [\"key_vault\"]\n"),
        );
        let graph = |domain: &str| {
            json!({
                "execution": {"domains": [{"name": "main"}, {"name": "second"}]},
                "modules": [
                    {"name": "tls", "domain": domain, "key_file": "/id.der"},
                    {"name": "vault", "type": "key_vault", "domain": domain},
                ],
            })
        };
        let sum = tls_stack + hop + vault_stack;
        let e = check_stack_budget(&modules, &graph("second"), &target, &manifests)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("tls → vault (key_vault)")
                && e.contains(&format!("{sum} B"))
                && e.contains("secondary core")
                && e.contains(&format!("{limit} B")),
            "{e}"
        );
        check_stack_budget(&modules, &graph("main"), &target, &manifests)
            .expect("core 0's stack holds the chain");
        // Without an identity tls never calls the vault.
        let mut idle = graph("second");
        idle["modules"][0]
            .as_object_mut()
            .expect("entry")
            .remove("key_file");
        check_stack_budget(&modules, &idle, &target, &manifests).expect("no call, no chain");
    }

    fn wasm() -> crate::target::TargetDescriptor {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        crate::target::load_target("wasm", &root).expect("wasm target")
    }

    /// The elastic-region ceiling `target` charges to its state arena beside
    /// the modules' carves.
    fn elastic(target: &str) -> u64 {
        crate::capacity::kernel_pool_size(target, "elastic_region").unwrap_or(0)
    }

    /// What the kernel carves for an allocation of `n` bytes.
    fn carve(n: u32) -> u64 {
        fluxor_contracts::state_arena::carve_bytes(n as usize).expect("carves") as u64
    }

    /// A graph of a host-provider module and a module is charged exactly
    /// what the kernel carves for it: the host-provider instance the state
    /// its kind takes (`host_provider::STATE_BYTES`), the module its state,
    /// each by the carve rule, beside the elastic ceiling. An envelope of
    /// exactly that admits the graph; a byte less is refused.
    #[test]
    fn host_providers_and_modules_are_charged_what_the_kernel_carves() {
        use fluxor_contracts::host_provider::STATE_BYTES;
        let target = host_target();
        let mods = [module("sensor", 320)];
        let graph = image_of(&[("pointer_provider", true, &[]), ("sensor", false, &[])]);
        let carves = carve(STATE_BYTES) + carve(320);
        assert_eq!(carves, 72 + 328);
        let need = carves + elastic(crate::test_host::host());
        let cfg = json!({
            "modules": [{"name": "pointer", "type": "pointer_provider"}, {"name": "sensor"}],
            "capacity": {"state_arena": need},
        });
        check_state_budget(&mods, &cfg, &graph, &target).expect("exactly the carves fits");
        let cfg = json!({"capacity": {"state_arena": need - 1}});
        let e = check_state_budget(&mods, &cfg, &graph, &target)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains(&format!("needs {need} B")) && e.contains("over by 1 B"),
            "{e}"
        );
        // Charged by its flag, not by its name: the same type unflagged is
        // no module the image carries.
        let unflagged = image_of(&[("pointer_provider", false, &[]), ("sensor", false, &[])]);
        let cfg = json!({"modules": [{"name": "pointer", "type": "pointer_provider"}]});
        let e = check_state_budget(&mods, &cfg, &unflagged, &target)
            .unwrap_err()
            .to_string();
        assert!(e.contains("`pointer_provider`"), "{e}");
    }

    /// `elastic_region: 0` declares that the graph takes no elastic grants:
    /// the state arena is charged the carves alone, so an envelope of exactly
    /// them admits the graph and a byte less is refused.
    #[test]
    fn a_zero_elastic_ceiling_is_charged_nothing() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let target = crate::target::load_target("bcm2712", &root).expect("bcm2712 target");
        let mods = [module("sensor", 320)];
        let graph = image(&[("sensor", &[])]);
        let need = carve(320);
        let cfg = json!({"capacity": {"state_arena": need, "elastic_region": 0}});
        check_state_budget(&mods, &cfg, &graph, &target).expect("the carves alone fit");
        let cfg = json!({"capacity": {"state_arena": need - 1, "elastic_region": 0}});
        let e = check_state_budget(&mods, &cfg, &graph, &target)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains(&format!("needs {need} B")) && e.contains("over by 1 B"),
            "{e}"
        );
    }

    /// A type that is neither a module of the image nor one a host provider
    /// realises is refused by name: the kernel would refuse it at load.
    #[test]
    fn an_unknown_instance_is_refused() {
        let target = host_target();
        let cfg = json!({"modules": [{"name": "no_such_module"}]});
        let e = check_state_budget(
            &[module("a", 64)],
            &cfg,
            &image(&[("a", &[]), ("no_such_module", &[])]),
            &target,
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("`no_such_module`"), "{e}");
    }

    /// On an elastic profile the kernel commits a module's declared heap whole
    /// at instantiation, and that is what is charged beside the state: a
    /// fixed arena its whole declaration, however large. A graph cap above the
    /// declaration (params tag 0xEF) is room that grows on demand and adds
    /// nothing to the charge; a module that declares raw arena use (params tag
    /// 0xEE) is committed, and charged, its whole cap.
    #[test]
    fn an_elastic_heap_is_charged_its_declared_arena() {
        let target = host_target();
        let declared: u32 = 147_488;
        let cap: u32 = 1024 * 1024;
        let mods = [module_with_heap("a", 128, declared)];
        let fixed = image(&[("a", &[])]);
        let mut granted = vec![0xFE, 0x01, 6, 0, 0xEF, 4];
        granted.extend_from_slice(&cap.to_le_bytes());
        granted.extend_from_slice(&[0xFF, 0x00]);
        let granted = image(&[("a", &granted)]);
        let mut raw = vec![0xFE, 0x01, 9, 0, 0xEF, 4];
        raw.extend_from_slice(&cap.to_le_bytes());
        raw.extend_from_slice(&[0xEE, 1, 1, 0xFF, 0x00]);
        let raw = image(&[("a", &raw)]);
        for (graph, need) in [
            (&fixed, carve(128) + carve(declared)),
            (&granted, carve(128) + carve(declared)),
            (&raw, carve(128) + carve(cap)),
        ] {
            let need = need + elastic(crate::test_host::host());
            let fits = json!({"capacity": {"state_arena": need}});
            check_state_budget(&mods, &fits, graph, &target).expect("fits its carves");
            let short = json!({"capacity": {"state_arena": need - 1}});
            check_state_budget(&mods, &short, graph, &target).expect_err("a byte short");
        }
    }

    /// A type's `heap_cap` reaches the budget as the instance's cap (tag
    /// 0xEF): an elastic profile charges the declared arena and grows into
    /// the cap unbudgeted; a profile that commits heaps whole (RP) charges
    /// the cap; a gated heap is committed whole wherever it sits.
    #[test]
    fn a_heap_cap_is_charged_where_the_kernel_commits_it() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let carves = |t: &crate::target::TargetDescriptor| KernelCarves {
            commits_heaps: crate::capacity::kernel_commits_heaps(t.runtime()),
            elastic: crate::capacity::kernel_elastic_heaps(t.runtime()),
            module_host: crate::capacity::kernel_module_host(t.runtime()),
        };
        let (declared, cap) = (65536u64, 16u64 * 1024 * 1024);
        let host = carves(&host_target());
        assert_eq!(
            host.module(128, cap, declared, false),
            carve(128) + carve(declared as u32)
        );
        assert!(host.grows_past(cap, declared, false));
        assert_eq!(
            host.module(128, cap, declared, true),
            carve(128) + carve(cap as u32)
        );
        assert!(!host.grows_past(cap, declared, true));
        assert!(!host.grows_past(declared, declared, false));
        let pico = carves(&crate::target::load_target("pico2w", &root).expect("pico2w target"));
        let (declared, cap) = (4096u64, 65536u64);
        assert_eq!(
            pico.module(128, cap, declared, false),
            carve(128) + carve(cap as u32)
        );
        assert!(!pico.grows_past(cap, declared, false));
    }

    /// A type stating both per-unit rules (a store: counted tables and a
    /// pool's subscriptions) is capped at their sum on the one `base`.
    #[test]
    fn heap_per_demand_and_heap_per_param_add_to_one_cap() {
        use crate::manifest::{HeapParamTerm, HeapPerDemand, HeapPerParam};
        let manifest = Manifest {
            arena_bytes: 256,
            heap_per_param: Some(HeapPerParam {
                params: vec![HeapParamTerm {
                    tag: 3,
                    default: 4,
                    bytes_each: 100,
                }],
                base: Some(256),
            }),
            heap_per_demand: Some(HeapPerDemand {
                pool: "store_subs".into(),
                bytes_each: 96,
                base: None,
            }),
            ..Default::default()
        };
        let mut plan = crate::config::HeapPlan::default();
        plan.ceilings.insert("store_subs".into(), 10);
        let params =
            crate::config::insert_heap_tags(Vec::new(), &json!({}), "st", Some(&manifest), &plan)
                .expect("heap tags");
        let cap: u32 = 256 + 4 * 100 + 10 * 96;
        assert!(
            params
                .windows(6)
                .any(|w| w[..2] == [0xEF, 4] && w[2..] == cap.to_le_bytes()),
            "cap {cap}: {params:x?}"
        );
    }

    /// A type that sizes its heap from its params (`heap_per_param`) takes
    /// its tables at construction as one block near the cap, so the composer
    /// marks every instance for a whole-cap commit (tag 0xEE) and the build
    /// charges the whole cap, not a first segment.
    #[test]
    fn a_heap_per_param_module_is_charged_its_whole_cap() {
        use crate::manifest::{HeapParamTerm, HeapPerParam};
        let target = host_target();
        let manifest = Manifest {
            state_bytes_64: 2,
            arena_bytes: 64,
            heap_per_param: Some(HeapPerParam {
                params: vec![HeapParamTerm {
                    tag: 2,
                    default: 2,
                    bytes_each: 387_224,
                }],
                base: Some(64),
            }),
            ..Default::default()
        };
        let params = crate::config::insert_heap_tags(
            Vec::new(),
            &json!({}),
            "tc",
            Some(&manifest),
            &crate::config::HeapPlan::default(),
        )
        .expect("heap tags");
        assert!(
            params.windows(3).any(|w| w == [0xEE, 1, 1]),
            "marked 0xEE: {params:x?}"
        );
        let cap: u32 = 64 + 2 * 387_224;
        assert!(params
            .windows(6)
            .any(|w| w[..2] == [0xEF, 4] && w[2..] == cap.to_le_bytes()));
        let mods = [ModuleInfo {
            name: "tc".into(),
            name_hash: crate::hash::fnv1a_hash(b"tc"),
            module_type: 0,
            mailbox_safe: false,
            in_place_writer: false,
            drain_capable: false,
            schema: None,
            manifest,
            data: Vec::new(),
        }];
        let graph = image(&[("tc", &params)]);
        let need = carve(128) + carve(cap & !7) + elastic(crate::test_host::host());
        let fits = json!({"capacity": {"state_arena": need}});
        check_state_budget(&mods, &fits, &graph, &target).expect("the whole cap fits");
        let short = json!({"capacity": {"state_arena": need - 1}});
        check_state_budget(&mods, &short, &graph, &target).expect_err("a byte short");
    }

    /// On wasm every module runs through the module host, which carves its
    /// own state and a scratch heap per module; the module's state and heap
    /// live in its own linear memory, so the host's carves are all a module
    /// takes from the arena.
    #[test]
    fn wasm_charges_the_module_host_for_every_module() {
        let target = wasm();
        let (host, scratch) =
            crate::capacity::kernel_module_host("wasm").expect("wasm hosts its modules");
        let mods = [module_with_heap("a", 4096, 8192), module("z", 0)];
        let graph = image(&[("a", &[]), ("z", &[])]);
        let need = 2 * (carve(host as u32) + carve(scratch as u32)) + elastic("wasm");
        let cfg = json!({"capacity": {"state_arena": need}});
        check_state_budget(&mods, &cfg, &graph, &target).expect("exactly the carves fits");
        let cfg = json!({"capacity": {"state_arena": need - 1}});
        check_state_budget(&mods, &cfg, &graph, &target).expect_err("a byte short");
    }

    /// On a page-table target an isolated module's state, heap and EL0 stack
    /// take whole pages of their own of the state arena, charged beside every
    /// other module and the elastic grants; past the arena the graph is
    /// refused.
    #[test]
    fn isolated_modules_take_whole_pages_of_the_state_arena() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let target = crate::target::load_target("bcm2712", &root).expect("bcm2712 target");
        let mods = [module_with_heap("a", 4096, 8192), module("b", 320)];
        let graph = image(&[("a", &[]), ("b", &[])]);
        let stack_slab = 4096 + u64::from(target.isolated_stack_kb.unwrap_or(0)) * 1024;
        let elastic = crate::capacity::kernel_pool_size("bcm2712", "elastic_region").unwrap_or(0);
        let need = crate::capacity::iso_carve(4096)
            + crate::capacity::iso_carve(8192)
            + stack_slab
            + carve(320)
            + elastic;
        let cfg = |n: u64| {
            json!({
                "modules": [{"name": "a", "protection": "contained"}, {"name": "b"}],
                "capacity": {"state_arena": n},
            })
        };
        check_state_budget(&mods, &cfg(need), &graph, &target)
            .expect("the isolated module's pages fit beside the others");
        check_state_budget(&mods, &cfg(need - 1), &graph, &target).expect_err("a byte short");
        assert_eq!(
            crate::capacity::iso_carve(4096) + crate::capacity::iso_carve(8192),
            8192 + 12288
        );
    }

    /// RP commits a heap whole at instantiation, so the cap is charged beside
    /// the state: the type's declared arena, or the instance's own cap (params
    /// tag 0xEF) where the graph set one.
    #[test]
    fn a_committed_heap_is_charged_at_its_cap() {
        let target = pico2w();
        let default = target.state_arena_kb.expect("an RP arena") as u64 * 1024;
        let state = default - 16 * 1024;
        let mods = [module_with_heap("a", state, 32 * 1024)];
        check_state_budget(&mods, &json!({}), &image(&[("a", &[])]), &target)
            .expect_err("the declared heap does not fit beside the state");
        let small_cap: &[u8] = &[
            0xFE, 0x01, 8, 0, 0xEF, 4, 0x00, 0x20, 0x00, 0x00, 0xFF, 0x00,
        ];
        check_state_budget(&mods, &json!({}), &image(&[("a", small_cap)]), &target)
            .expect("an 8 KiB instance cap fits");
    }
}

#[cfg(test)]
mod payload_window_tests {
    use super::{aarch64_payload_window_end, check_aarch64_payload_window};
    use fluxor_contracts::boot_config::{encode, BootConfigSpec, DomainRecord};

    /// The window is bounded by the blob's own `total_len`: a config ending
    /// exactly at `__bss_start` is refused, one ending 8 bytes below it is
    /// accepted.
    #[test]
    fn a_config_must_end_below_bss_start() {
        let blob = encode(&BootConfigSpec {
            domains: &[DomainRecord::default()],
            ..BootConfigSpec::default()
        })
        .expect("encodes");
        let firmware_end = 0x0023_0000u32;
        let bss = aarch64_payload_window_end(firmware_end);
        assert_eq!(bss, 0x0100_0000);
        let len = blob.len() as u64;

        let at_boundary = u32::try_from(bss - len).unwrap();
        let err = check_aarch64_payload_window(at_boundary, &blob, firmware_end)
            .expect_err("ends at __bss_start");
        assert!(err.to_string().contains(".bss"), "{err}");

        let below = u32::try_from(bss - len - 8).unwrap();
        check_aarch64_payload_window(below, &blob, firmware_end).expect("ends 8 bytes below");

        // Bytes past `total_len` are not the blob's: a trailing pad does
        // not move where it ends.
        let mut padded = blob.clone();
        padded.extend_from_slice(&[0u8; 64]);
        check_aarch64_payload_window(below, &padded, firmware_end).expect("same blob");
    }
}

/// The 32-byte Ed25519 seed at `path` (`fluxor modules keygen` writes one).
/// Errors name the file, never its bytes.
fn read_signing_seed(path: &std::path::Path) -> Result<[u8; 32]> {
    let bytes = std::fs::read(path)
        .map_err(|e| Error::Config(format!("--sign-key {}: {e}", path.display())))?;
    bytes.as_slice().try_into().map_err(|_| {
        Error::Config(format!(
            "--sign-key {}: {} bytes, not a 32-byte Ed25519 seed",
            path.display(),
            bytes.len()
        ))
    })
}

fn cmd_pack(
    input: &Path,
    output: &Path,
    name: Option<String>,
    module_type: u8,
    manifest: Option<PathBuf>,
    verbose: bool,
) -> Result<()> {
    // Derive module name from filename if not provided
    let module_name = name.unwrap_or_else(|| {
        input
            .file_stem()
            .and_then(|s| s.to_str())
            .map(|s| s.strip_prefix("lib").unwrap_or(s).to_string())
            .unwrap_or_else(|| "module".to_string())
    });

    let manifest_path = manifest.as_deref();
    // Detect a wasm payload by the wasm magic at the file start. Wasm
    // modules go through `pack_fmod_wasm`, which skips ELF parsing and
    // wraps the wasm bytes verbatim as the .fmod code payload.
    let is_wasm = std::fs::read(input)
        .map(|bytes| bytes.len() >= 4 && &bytes[..4] == b"\0asm")
        .unwrap_or(false);
    let result = if is_wasm {
        // Standalone CLI pack has no build-target context: per-target
        // capacity tables resolve via their `default` key.
        modules::pack_fmod_wasm(
            input,
            output,
            &module_name,
            module_type,
            manifest_path,
            None,
            None,
        )?
    } else {
        pack_fmod(
            input,
            output,
            &module_name,
            module_type,
            manifest_path,
            modules::PackContext::default(),
        )?
    };

    if verbose {
        println!("\x1b[1;32mPacked module:\x1b[0m {}", output.display());
        println!("  Name: {}", result.name);
        println!("  Code size: {} bytes", result.code_size);
        println!("  Data size: {} bytes", result.data_size);
        println!("  Exports: {}", result.exports.len());
        for (name, offset, hash) in &result.exports {
            println!("    {name}: 0x{offset:x} (hash: 0x{hash:08x})");
        }
        println!("  Total size: {} bytes", result.total_size);
    } else {
        // Concise single-line output: name code+data=total
        println!(
            "\x1b[1;32mSuccess\x1b[0m {} {}+{}={} bytes",
            result.name, result.code_size, result.data_size, result.total_size
        );
    }

    Ok(())
}

/// Resolve target from CLI override or config YAML `target:` field.
///
/// Target lookup walks `crate::project::root()/targets/` — not raw
/// CWD — so `fluxor build` invoked from a subdirectory of the project
/// (or from an external project directory with a `.fluxor` marker)
/// still finds the same targets the build would see when run from
/// the source-tree root.
/// The target a graph builds for, from the project the graph belongs to.
fn resolve_target(
    config: &serde_json::Value,
    cli_override: Option<&str>,
    project_root: &Path,
) -> Result<target::TargetDescriptor> {
    let declared = cli_override.or_else(|| config.get("target").and_then(|t| t.as_str()));
    let name = crate::project::graph_target(declared, project_root)?;
    target::load_target(&name, project_root)
}
