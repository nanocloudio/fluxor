//! Per-target kernel capacity facts shared by the boot-blob builder and the
//! composer, read as **profile data** from the kernel's own capacity seam,
//! `src/kernel/config.rs`, which this crate embeds at build time. Nothing here
//! restates a kernel figure: a profile's static pool sizes are its
//! `STATIC_POOLS` table, its default reserves its `DEFAULT_RESERVES`, and the
//! module range the constants those tables name; the arena sizes those
//! constants take from `platform::chip` are the target TOML's `[kernel]`
//! section, which build.rs generates them from and this crate embeds too; the
//! owner-slot range is read the same way from `src/kernel/workload/owner.rs`.
//! A kernel change is therefore a tools rebuild, never an edit here.
//!
//! With those figures the composer runs the kernel's boot plan
//! ([`check_boot_plan`]): each pool's ceiling is what the config derives for
//! it plus its reserve, exactly as `resource_ledger::plan` computes it, and a
//! ceiling past what the target's kernel can hold is refused at build, naming
//! the pool, rather than at boot.
//!
//! Kernel capacity is not ABI: changing a value in the kernel rebuilds the CLI
//! and the kernel, and moves no ABI epoch.

/// The kernel's capacity seam, embedded so the CLI carries the profiles of the
/// kernels it builds for.
const KERNEL_CONFIG: &str = include_str!("../../src/kernel/config.rs");

use fluxor_contracts::boot_config::WorkloadRecord;

/// The kernel's owner table, embedded for its owner-slot range
/// (`MAX_OWNERS`), which it states per platform.
const KERNEL_OWNER: &str = include_str!("../../src/kernel/workload/owner.rs");

/// The targets the CLI builds kernels for: every `targets/{host,silicon,
/// boards}/*.toml` of the tree it was built from, by name, with the TOML of
/// the silicon or host a board stands on (`tools/build.rs`).
mod catalog {
    include!(concat!(env!("OUT_DIR"), "/target_catalog.rs"));
}

/// A kernel profile and the target TOML its `platform::chip` sizes are
/// generated from (build.rs `emit_capacity`), where it has one: every
/// profile but RP's, whose sizes are per die and which the target descriptor
/// carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Profile {
    /// `profile_<kind>` in `src/kernel/config.rs`.
    pub name: &'static str,
    toml: Option<&'static str>,
}

impl Profile {
    /// No profile: an expression of literals alone.
    const NONE: Profile = Profile {
        name: "",
        toml: None,
    };

    /// The body of `mod <profile> { … }` in the kernel's capacity seam.
    fn body(self) -> &'static str {
        let Some(start) = KERNEL_CONFIG.find(&format!("mod {} {{", self.name)) else {
            return "";
        };
        let rest = &KERNEL_CONFIG[start..];
        let end = rest.find("\n}\n").unwrap_or(rest.len());
        &rest[..end]
    }

    /// The `[kernel]` table of the profile's TOML.
    fn kernel(self) -> Option<toml::Table> {
        let doc: toml::Table = toml::from_str(self.toml?).ok()?;
        doc.get("kernel")?.as_table().cloned()
    }
}

/// The kernel profile a target's TOML selects: a target whose `[kernel]`
/// says `process = true` (its own, or that of the host a board stands on)
/// compiles the process profile, sized by that host's own TOML; otherwise
/// the kernel platform its `[target] runtime` names. `own` is the target's
/// TOML text, `base` the silicon's or host's a board stands on. A runtime
/// with no kernel platform is refused.
pub fn select_profile(own: &'static str, base: Option<&'static str>) -> Result<Profile, String> {
    let parse = |t: &str| toml::from_str::<toml::Table>(t).map_err(|e| e.to_string());
    let own_doc = parse(own)?;
    let base_doc = base.map(parse).transpose()?;
    let defining = if base_doc.is_some() { base } else { Some(own) };
    let doc = base_doc.as_ref().unwrap_or(&own_doc);
    let process = doc
        .get("kernel")
        .and_then(|k| k.get("process"))
        .and_then(toml::Value::as_bool)
        .unwrap_or(false);
    if process {
        return Ok(Profile {
            name: "profile_process",
            toml: defining,
        });
    }
    let runtime = doc
        .get("target")
        .and_then(|t| t.get("runtime"))
        .and_then(toml::Value::as_str)
        .ok_or("names no [target] runtime")?;
    Ok(match runtime {
        "bcm2712" => Profile {
            name: "profile_bcm2712",
            toml: defining,
        },
        "uefi" => Profile {
            name: "profile_uefi",
            toml: defining,
        },
        "wasm" => Profile {
            name: "profile_wasm",
            toml: defining,
        },
        "rp2040" | "rp2350" => Profile {
            name: "profile_rp",
            toml: None,
        },
        other => return Err(format!("runtime '{other}' has no kernel the CLI builds")),
    })
}

/// The catalog's TOMLs of `target`: its own, and the silicon's or host's a
/// board stands on.
fn catalog_entry(target: &str) -> Option<(&'static str, Option<&'static str>)> {
    catalog::TARGET_CATALOG
        .iter()
        .find(|(name, _, _)| *name == target)
        .map(|&(_, own, base)| (own, base))
}

/// The kernel profile `target` (a target or runtime name of the catalog)
/// compiles. An unknown target, or one whose runtime has no kernel the CLI
/// builds, is an error.
pub fn resolve(target: &str) -> Result<Profile, String> {
    let (own, base) = catalog_entry(target).ok_or_else(|| {
        format!("no kernel profile for target '{target}': not a target of the catalog")
    })?;
    select_profile(own, base).map_err(|e| format!("target '{target}': {e}"))
}

/// [`resolve`] for a target its descriptor already admitted: one of the
/// catalog. A target whose runtime has no kernel (a silicon the CLI builds
/// no kernel for) has no profile, and so no kernel figure.
fn profile(target: &str) -> Profile {
    match resolve(target) {
        Ok(p) => p,
        Err(_) if catalog_entry(target).is_some() => Profile::NONE,
        Err(e) => panic!("{e}"),
    }
}

/// The kernel profile a target compiles (`profile_<kind>`); empty for a
/// target with no kernel.
pub fn kernel_profile(target: &str) -> &'static str {
    profile(target).name
}

/// `crate::platform::chip::<NAME>_SIZE` of `p`: its TOML's `[kernel]
/// <name>_kb`, in bytes, as build.rs generates it.
fn chip_size(p: Profile, konst: &str) -> Option<u64> {
    let key = format!("{}_kb", konst.strip_suffix("_SIZE")?.to_ascii_lowercase());
    let kb = p.kernel()?.get(&key)?.as_integer()?;
    u64::try_from(kb).ok().map(|kb| kb * 1024)
}

/// Evaluate a profile's integer expression: a literal product (`16 * 1024`),
/// the name of another constant of the same profile, or a size the profile
/// takes from `platform::chip` ([`chip_size`]). `None` for anything else
/// (profile_rp's per-silicon `crate::platform::chip::…` sizes, which the
/// silicon TOML carries and the target descriptor reads).
fn eval(p: Profile, expr: &str) -> Option<u64> {
    let expr = expr.trim();
    if let Some(konst) = expr.strip_prefix("crate::platform::chip::") {
        return chip_size(p, konst);
    }
    if let Some(v) = expr
        .split('*')
        .map(|f| f.trim().replace('_', "").parse::<u64>().ok())
        .try_fold(1u64, |acc, f| f.map(|f| acc * f))
    {
        return Some(v);
    }
    if expr
        .chars()
        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
    {
        let decl = format!("pub const {expr}: usize = ");
        // An unconditional declaration only: a cfg-guarded one names a
        // per-die figure the profile alone does not fix.
        let mut guarded = false;
        for line in p.body().lines() {
            let t = line.trim();
            if t.starts_with("#[cfg(") {
                guarded = true;
                continue;
            }
            if let Some(rest) = t.strip_prefix(&decl) {
                if !guarded {
                    return eval(p, rest.trim_end_matches(';'));
                }
            }
            if !t.is_empty() && !t.starts_with("//") {
                guarded = false;
            }
        }
    }
    None
}

/// `(pool name, value)` rows of a profile table (`STATIC_POOLS` or
/// `DEFAULT_RESERVES`); a value the profile does not fix is `None`.
fn profile_table(target: &str, table: &str) -> Vec<(String, Option<u64>)> {
    let p = profile(target);
    let body = p.body();
    let Some(start) = body.find(&format!("pub const {table}: &[(u16, usize)] = &[")) else {
        return Vec::new();
    };
    let rest = &body[start..];
    let end = rest.find("];").unwrap_or(rest.len());
    let mut rows = Vec::new();
    for line in rest[..end].lines() {
        let Some(row) = line.trim().strip_prefix("(res::POOL_") else {
            continue;
        };
        let Some((konst, value)) = row.trim_end_matches("),").split_once(',') else {
            continue;
        };
        rows.push((konst.to_ascii_lowercase(), eval(p, value)));
    }
    rows
}

/// `target`'s static size for `pool`, from its profile's `STATIC_POOLS`, in
/// the pool's own units (bytes for arenas, slots for tables). `None` where the
/// profile sizes the pool at boot (every pool on Linux, bcm2712, uefi and RP).
pub fn kernel_pool_static_size(target: &str, pool: &str) -> Option<u64> {
    profile_table(target, "STATIC_POOLS")
        .into_iter()
        .find(|(name, _)| name == pool)
        .and_then(|(_, v)| v)
}

/// `target`'s default reserve for `pool` (`DEFAULT_RESERVES`): what its kernel
/// adds to the pool's derived size when the config carries no envelope entry,
/// or, for a pool the config cannot derive, the pool's default size. `None` on
/// a profile with static tables, for a pool the profile has no table for, and
/// for a per-silicon figure (the RP arenas, which the silicon TOML carries).
pub fn kernel_pool_default_reserve(target: &str, pool: &str) -> Option<u64> {
    profile_table(target, "DEFAULT_RESERVES")
        .into_iter()
        .find(|(name, _)| name == pool)
        .and_then(|(_, v)| v)
}

/// Whether `target`'s kernel has a table for `pool` at all: a row in its
/// profile's `STATIC_POOLS` or `DEFAULT_RESERVES`. Host-process sandboxes
/// and TTY sessions exist only where their platform does, and an envelope
/// entry for a pool the kernel has no table for would bound nothing.
pub fn kernel_has_pool(target: &str, pool: &str) -> bool {
    ["STATIC_POOLS", "DEFAULT_RESERVES"].iter().any(|t| {
        profile_table(target, t)
            .iter()
            .any(|(name, _)| name == pool)
    })
}

/// Whether `target`'s kernel sizes its edge and channel tables at boot from
/// the graph (Linux, bcm2712, uefi) rather than compiling them at the
/// profile's `GRAPH_EDGES` (RP and wasm), which is then also its channel-id
/// range.
pub fn edge_tables_sized_at_boot(target: &str) -> bool {
    matches!(
        kernel_profile(target),
        "profile_process" | "profile_bcm2712" | "profile_uefi"
    )
}

/// Kernel `MAX_MODULES` for the profile a target compiles: the module-index
/// range, within which Linux, bcm2712, uefi and RP size their module tables
/// from the graph; wasm's static module table.
pub fn kernel_max_modules(target: &str) -> usize {
    eval(profile(target), "MAX_MODULES").unwrap_or(32) as usize
}

/// Graph edges a target's kernel admits, and so its channel-id range
/// (`MAX_GRAPH_EDGES`, `MAX_CHANNELS`): the static profile's compiled
/// `GRAPH_EDGES`, or on Linux, bcm2712 and uefi, whose tables are sized at
/// boot, [`BOOT_SIZED_MAX_EDGES`].
pub fn kernel_max_edges(target: &str) -> usize {
    if edge_tables_sized_at_boot(target) {
        BOOT_SIZED_MAX_EDGES
    } else {
        eval(profile(target), "GRAPH_EDGES").unwrap_or(128) as usize
    }
}

/// What one edge between cores takes of the RP kernel's static pool before
/// the arenas are placed (`platform/rp/chip.rs::plan_tables`): its ring, two
/// slots of one channel buffer each with the ring's indices
/// (`domains::cross::CrossDomainChannel`, 16,704 bytes with `RING_SLOTS` 2
/// and an 8 KiB `CHANNEL_BUFFER_SIZE`), and its edge record
/// (`CrossDomainEdge`, 20 bytes). The state arena a graph is admitted
/// against is smaller by this much for each such edge.
pub const RP_CORE_CROSSING_BYTES: u64 = fluxor_contracts::core_map::RP_CROSSING_BYTES as u64;

/// What `crossings` edges between cores take from the state arena of
/// `runtime`'s kernel: the RP kernels plan their bridge rings out of the one
/// pool the arenas share; every other kernel sizes them apart.
pub fn crossing_arena_charge(runtime: &str, crossings: u64) -> u64 {
    match kernel_profile(runtime) {
        "profile_rp" => crossings * RP_CORE_CROSSING_BYTES,
        _ => 0,
    }
}

/// The loader's ceiling on one module's code (`MAX_MODULE_CODE_SIZE`), in
/// bytes, where `target`'s kernel profile fixes one. The RP profile's is per
/// die, which the silicon TOML carries (`[kernel] module_code_kb`).
pub fn kernel_module_code_ceiling(target: &str) -> Option<u64> {
    eval(profile(target), "MAX_MODULE_CODE_SIZE")
}

/// `MAX_GRAPH_EDGES` of a kernel that sizes its edge tables at boot
/// (`src/kernel/boot/config.rs`).
pub const BOOT_SIZED_MAX_EDGES: usize = 255 * 128;

/// A kernel pool's size where `target`'s profile fixes one: the static size,
/// else the default (for an arena, its size).
pub fn kernel_pool_size(target: &str, pool: &str) -> Option<u64> {
    kernel_pool_static_size(target, pool).or_else(|| kernel_pool_default_reserve(target, pool))
}

/// The channel buffer arena (`BUFFER_ARENA_SIZE`) of the kernel profile
/// `runtime` compiles. The RP kernels take theirs from the silicon TOML
/// (`[kernel] buffer_arena_kb`), which the target descriptor carries.
pub fn kernel_buffer_arena(runtime: &str) -> Option<u64> {
    match kernel_profile(runtime) {
        "profile_rp" => None,
        _ => kernel_pool_size(runtime, "buffer_arena"),
    }
}

/// Whether `runtime`'s kernel places its arenas at the sizes the plan gives
/// them, so an arena envelope entry is the arena's size, larger or smaller
/// than the default (a zone that cannot hold it is refused at boot). Every
/// kernel splits its one zone per plan (`kernel::mem::zone`).
pub fn kernel_places_arenas(_runtime: &str) -> bool {
    true
}

/// Whether `runtime`'s arenas share one fixed pool, so an arena's entry moves
/// bytes from its neighbours (RP's static pool). Elsewhere the zone is the
/// machine's memory, or the plan's sum on a hosted kernel.
pub fn kernel_shares_pool(runtime: &str) -> bool {
    kernel_profile(runtime) == "profile_rp"
}

/// Bytes of state arena the kernel carves for an allocation of `n` bytes: the kernel's carve
/// (`fluxor_contracts::state_arena::carve_bytes`).
pub fn state_carve(n: u64) -> u64 {
    usize::try_from(n)
        .ok()
        .and_then(fluxor_contracts::state_arena::carve_bytes)
        .map_or(u64::MAX, |c| c as u64)
}

/// Where `runtime`'s kernel runs every loaded module through a module host
/// (wasm): the two allocations the host takes from the state arena per
/// module, `(state, scratch heap)` (`MODULE_HOST_STATE_BYTES`,
/// `MODULE_HOST_SCRATCH_BYTES`). The module's own state and heap are then not
/// the kernel's. `None` where modules run in place.
pub fn kernel_module_host(runtime: &str) -> Option<(u64, u64)> {
    let body = profile(runtime);
    Some((
        eval(body, "MODULE_HOST_STATE_BYTES")?,
        eval(body, "MODULE_HOST_SCRATCH_BYTES")?,
    ))
}

/// Bytes of the state arena the kernel takes for an isolated module's
/// allocation of `n` bytes: whole pages of its own, the guard word included.
pub fn iso_carve(n: u64) -> u64 {
    usize::try_from(n)
        .ok()
        .and_then(fluxor_contracts::state_arena::iso_carve_bytes)
        .map_or(u64::MAX, |c| c as u64)
}

/// Where `runtime`'s kernel grows module heaps in segments (`HEAP_SEGMENTS`
/// above 1) past the declared heap it commits at instantiation:
/// `(segments, quantum)`.
pub fn kernel_elastic_heaps(runtime: &str) -> Option<(usize, usize)> {
    let body = profile(runtime);
    let segments = eval(body, "HEAP_SEGMENTS")?;
    (segments > 1).then_some((segments as usize, eval(body, "ELASTIC_QUANTUM")? as usize))
}

/// Whether `target`'s kernel commits a module heap whole at instantiation
/// (`HEAP_SEGMENTS` == 1), carving the instance's whole cap from the state
/// arena before the module runs. Elsewhere a heap grows on demand, so its cap
/// is a ceiling, not a load-time charge.
pub fn kernel_commits_heaps(target: &str) -> bool {
    eval(profile(target), "HEAP_SEGMENTS") == Some(1)
}

/// The module state arena a graph on `runtime` is admitted against, in bytes,
/// and whether the graph's `capacity:` envelope set it. `default_state` and
/// `default_buffer` are the target's planning figures (`state_arena_kb`,
/// `buffer_arena_kb`).
///
/// A `state_arena` entry is a size the kernel guarantees (a zone that cannot
/// seat it is refused at boot), so it is the figure, larger or smaller than
/// the default. Without one, where the arenas share one fixed pool (RP) the
/// default split holds `default_state` beside `default_buffer`, and a
/// `buffer_arena` entry moves the difference between the two arenas: a larger
/// buffer arena takes it from the state arena, a smaller one gives it back.
pub fn planned_state_arena(
    runtime: &str,
    default_state: u64,
    default_buffer: Option<u64>,
    envelope: Option<&serde_json::Value>,
) -> (u64, bool) {
    let entry = |pool: &str| {
        envelope
            .and_then(|c| c.get(pool))
            .and_then(serde_json::Value::as_u64)
    };
    if let Some(n) = entry("state_arena") {
        return (n, true);
    }
    if !kernel_shares_pool(runtime) {
        return (default_state, false);
    }
    match (entry("buffer_arena"), default_buffer) {
        (Some(b), Some(d)) => ((default_state + d).saturating_sub(b), true),
        _ => (default_state, false),
    }
}

/// The value of `pub const <name>: usize` in `src`, taken from the
/// declaration whose `#[cfg(..)]` guard is exactly `cfg` (`None`: an
/// unguarded declaration). `None` when there is no such declaration or its
/// value is not a literal product.
fn cfg_const(src: &str, cfg: Option<&str>, name: &str) -> Option<u64> {
    let decl = format!("const {name}: usize = ");
    let mut guard: Option<&str> = None;
    for line in src.lines() {
        let t = line.trim();
        if let Some(pred) = t.strip_prefix("#[cfg(").and_then(|p| p.strip_suffix(")]")) {
            guard = Some(pred);
            continue;
        }
        if let Some(rest) = t.strip_prefix("pub ").unwrap_or(t).strip_prefix(&decl) {
            if guard == cfg {
                return eval(Profile::NONE, rest.trim_end_matches(';'));
            }
        }
        if !t.is_empty() && !t.starts_with("//") {
            guard = None;
        }
    }
    None
}

/// The owner-slot range (`MAX_OWNERS`, `src/kernel/workload/owner.rs`), the
/// node owner's slot included: one constant on every kernel. What a node holds is
/// its plan's `owners` ceiling within it.
pub fn kernel_max_owners(_target: &str) -> u64 {
    cfg_const(KERNEL_OWNER, None, "MAX_OWNERS").unwrap_or(1)
}

/// The kernel's lane tables, embedded for their bounds.
const KERNEL_LANES: &str = include_str!("../../src/kernel/workload/lanes.rs");

/// The most lanes one target serves (`LANE_CEILING`): a lane key is a byte.
pub fn kernel_lane_ceiling() -> u64 {
    cfg_const(KERNEL_LANES, None, "LANE_CEILING").unwrap_or(255)
}

/// Lane targets one graph holds (`MAX_TARGETS`), on every kernel.
pub fn kernel_lane_targets() -> u64 {
    cfg_const(KERNEL_LANES, None, "MAX_TARGETS").unwrap_or(4)
}

/// The lanes `target`'s kernel holds across every target where its lane
/// table is compiled in (`STATIC_LANES`: wasm); `None` where the table is
/// sized at boot from what the targets declare — allocated on a process host, carved
/// on aarch64, carved from the per-graph static pool on RP
/// (`kernel::mem::table`), where the compiled figure goes unused.
pub fn kernel_static_lanes(target: &str) -> Option<u64> {
    match kernel_profile(target) {
        "profile_wasm" => cfg_const(
            KERNEL_LANES,
            Some("not(any(fluxor_process, feature = \"aarch64-metal\"))"),
            "STATIC_LANES",
        ),
        _ => None,
    }
}

/// The index range the kernel holds `pool`'s table within on `target`, with
/// what the range is: a boot plan whose ceiling passes it is refused at boot
/// naming the pool. `None` for a pool with no such range (its table is bound
/// only by the memory the platform gives it).
pub fn kernel_pool_range(target: &str, pool: &str) -> Option<(u64, &'static str)> {
    // A process host's host-process backend states its index ranges in its
    // target TOML (`[kernel] sandbox_range`, `terminal_session_range`), the
    // facts its kernel build generates them from.
    let host_range = |key: &str| {
        profile(target)
            .kernel()?
            .get(key)?
            .as_integer()
            .and_then(|n| u64::try_from(n).ok())
    };
    match pool {
        "module_slots" => Some((
            kernel_max_modules(target) as u64,
            "module-index range (MAX_MODULES)",
        )),
        "channels" => Some((
            kernel_max_edges(target) as u64,
            "channel-id range (MAX_CHANNELS)",
        )),
        "owners" => Some((kernel_max_owners(target), "owner-slot range (MAX_OWNERS)")),
        "events" | "timers" | "handles" => Some((
            handle_index_range(),
            "handle index range (handle::INDEX_LIMIT)",
        )),
        "sandboxes" => {
            host_range("sandbox_range").map(|n| (n, "sandbox-index range (MAX_SANDBOXES)"))
        }
        "tty_sessions" => {
            host_range("terminal_session_range").map(|n| (n, "session-id range (MAX_TTY_SESSIONS)"))
        }
        _ => None,
    }
}

/// Slots a handle's index field can name (`handle::INDEX_LIMIT`): the range
/// of every table a handle names a slot of (events, timers, routed handles).
fn handle_index_range() -> u64 {
    fluxor_abi::registry::handle::INDEX_LIMIT as u64
}

/// What a config gives the kernel's boot plan to derive pool sizes from
/// (`resource_ledger::plan`): its node graph and its resident workloads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GraphShape {
    /// Node-graph modules.
    pub modules: u64,
    /// Node-graph edges.
    pub edges: u64,
    /// Ports carrying two or more edges ([`fan_count`]).
    pub fans: u64,
    /// Resident workloads (the `WKLD` section).
    pub workloads: u64,
    /// Their modules, summed.
    pub workload_modules: u64,
    /// Their edges, summed.
    pub workload_edges: u64,
    /// Node-graph edges the kernel bridges between cores
    /// ([`crossing_count`]): each takes a second channel, its consumer side.
    pub crossings: u64,
}

/// Node-graph edges the kernel bridges between cores, as its plan counts
/// them (`resource_ledger::cross_domain_edges`): none where `smp` steps
/// every domain on core 0; elsewhere an edge whose two modules step on
/// different cores, or whose edge class is cross-core. Each edge is
/// `(from domain, to domain, cross_core)`; a tee or merge takes the domain of
/// the module it fans on, so fanning adds none.
pub fn crossing_count(
    smp: &crate::target::SmpFacts,
    edges: impl IntoIterator<Item = (Option<u8>, Option<u8>, bool)>,
) -> u64 {
    if !smp.bridges_cores() {
        return 0;
    }
    edges
        .into_iter()
        .filter(|&(from, to, cross_core)| {
            cross_core
                || match (from, to) {
                    (Some(from), Some(to)) => smp.crosses_cores(from, to),
                    (from, to) => from != to,
                }
        })
        .count() as u64
}

/// Ports of `edges` carrying two or more edges in the same direction, as the
/// kernel's plan counts them (`resource_ledger::fan_count`), an upper bound:
/// on a composed graph, whose fans are modules already, the ports the
/// composer left unfanned (a multi-channel module's). Each edge is
/// `(from_id, to_id, to_port, from_port_index, to_port_index)`, from the
/// graph's edge records.
pub fn fan_count(edges: &[(u16, u16, u8, u8, u8)]) -> u64 {
    let mut keys: Vec<u32> = Vec::with_capacity(2 * edges.len());
    for &(from_id, to_id, to_port, from_port_index, to_port_index) in edges {
        let to_key = (u32::from(to_port) << 4) | u32::from(to_port_index);
        keys.push((u32::from(from_id) << 5) | u32::from(from_port_index));
        keys.push((1 << 31) | (u32::from(to_id) << 5) | to_key);
    }
    keys.sort_unstable();
    let mut fans = 0;
    let mut i = 0;
    while i < keys.len() {
        let j = i + keys[i..].iter().take_while(|&&k| k == keys[i]).count();
        if j - i >= 2 {
            fans += 1;
        }
        i = j;
    }
    fans
}

/// `(workloads, modules, edges)` of a config's resident workloads, read as
/// the kernel's plan reads them (`resource_ledger::resident_demand`): each
/// workload's composed graph holds its module count, fans included, at byte
/// 6 and its edge count at 8, each a u16 LE.
pub fn resident_demand(workloads: &[WorkloadRecord<'_>]) -> (u64, u64, u64) {
    let (mut modules, mut edges) = (0u64, 0u64);
    for w in workloads {
        if let Some(h) = w.blob.get(..10) {
            modules += u64::from(u16::from_le_bytes([h[6], h[7]]));
            edges += u64::from(u16::from_le_bytes([h[8], h[9]]));
        }
    }
    (workloads.len() as u64, modules, edges)
}

/// One pool of a boot plan: what the config derives for it (and its modules
/// declare), the reserve on top, and where the reserve came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolPlan {
    pub derived: u64,
    pub reserve: u64,
    /// The reserve is the config's envelope entry, not the profile's default.
    pub from_envelope: bool,
}

impl PoolPlan {
    /// The pool's ceiling: what its table is sized to.
    pub fn ceiling(&self) -> u64 {
        self.derived.saturating_add(self.reserve)
    }
}

/// `(pool, n)` lists: an envelope's entries, or the graph's declared demand.
pub type PoolFigures = [(String, u64)];

fn figure(list: &PoolFigures, pool: &str) -> Option<u64> {
    list.iter().find(|(n, _)| n == pool).map(|&(_, v)| v)
}

/// `pool`'s boot plan on `target`, computed as `resource_ledger::plan`,
/// `plan_parts_wide` and `size_kernel_tables` compute it: the structural part
/// from `shape` (module slots, channels and owners from the graph and its
/// resident workloads, and where the kernel bridges domains a channel per
/// cross-domain edge; on Linux the sandboxes from the owner table's workload
/// slots; the state-arena free list from the module slots), plus `declared`
/// (`DMND`), plus the reserve — the envelope's entry in `entries`, never
/// clamped (one past the pool's range is refused), else what a static table
/// leaves, else the profile's default clamped to what the pool's index range
/// leaves beside the derived part.
pub fn plan_pool(
    target: &str,
    pool: &str,
    shape: &GraphShape,
    declared: &PoolFigures,
    entries: &PoolFigures,
) -> PoolPlan {
    let p = profile(target);
    let static_size = kernel_pool_static_size(target, pool);
    let structural = match pool {
        "module_slots" => {
            shape.modules + shape.fans + shape.workload_modules + shape.workload_edges
        }
        "channels" => shape.edges + shape.fans + 2 * shape.workload_edges + shape.crossings,
        "owners" => 1 + shape.workloads,
        "sandboxes" if p.name == "profile_process" => {
            plan_pool(target, "owners", shape, declared, entries)
                .ceiling()
                .saturating_sub(1)
        }
        // Whole quanta under the elastic ceiling.
        "elastic_grants" => {
            let quantum = eval(p, "ELASTIC_QUANTUM").unwrap_or(1).max(1);
            plan_pool(target, "elastic_region", shape, declared, entries).ceiling() / quantum
        }
        // One more than the live allocations between the holes: a module's
        // state, heap arena and segments, the elastic grants, an isolated
        // module's stack.
        "state_free_list" if static_size.is_none() => {
            let segments = eval(p, "HEAP_SEGMENTS").unwrap_or(1);
            plan_pool(target, "module_slots", shape, declared, entries).ceiling() * (2 + segments)
                + plan_pool(target, "elastic_grants", shape, declared, entries).ceiling()
                + plan_pool(target, "isolated_slots", shape, declared, entries).ceiling()
                + 1
        }
        // One more than the channels whose buffers lie between the holes.
        "buffer_free_list" if static_size.is_none() => {
            plan_pool(target, "channels", shape, declared, entries).ceiling() + 1
        }
        _ => 0,
    };
    let derived = structural.saturating_add(figure(declared, pool).unwrap_or(0));
    let entry = figure(entries, pool);
    let reserve = match (entry, static_size) {
        (Some(n), _) => n,
        (None, Some(table)) => table.saturating_sub(derived),
        // The profile's default is headroom, not an ask: it takes what the
        // pool's index range leaves beside the derived part.
        (None, None) => {
            let default = kernel_pool_default_reserve(target, pool).unwrap_or(0);
            match kernel_pool_range(target, pool) {
                Some((range, _)) => default.min(range.saturating_sub(derived)),
                None => default,
            }
        }
    };
    PoolPlan {
        derived,
        reserve,
        from_envelope: entry.is_some(),
    }
}

/// The kernel's boot-plan checks for a config of `shape` on `target`, with
/// envelope `entries` and declared demand `declared`, run as
/// `size_kernel_tables` runs them: a static table must hold what an envelope
/// asks of it, and every pool with an index range must keep its ceiling
/// within it. `Err` names the first pool the kernel would refuse, by how much
/// and why; `Ok` is a one-line summary of the structural pools. What a
/// platform's memory cannot hold (a host refusing an allocation, a carve
/// zone running out) only the kernel can know.
pub fn check_boot_plan(
    target: &str,
    shape: &GraphShape,
    entries: &PoolFigures,
    declared: &PoolFigures,
) -> Result<String, String> {
    let mut summary = Vec::new();
    for (pool, _) in pool_ids() {
        if !kernel_has_pool(target, pool) || is_arena_name(pool) {
            continue;
        }
        let plan = plan_pool(target, pool, shape, declared, entries);
        // A static table binds what the plan asks of it: the envelope's
        // ceiling when there is one, otherwise the derived part alone, the
        // reserve being whatever the table leaves
        // (`resource_ledger::check_static`).
        let static_size = kernel_pool_static_size(target, pool);
        let static_bound = static_size.map(|t| (t, "static table"));
        let bound = [static_bound, kernel_pool_range(target, pool)]
            .into_iter()
            .flatten()
            .min_by_key(|&(n, _)| n);
        let Some((bound, what)) = bound else {
            continue;
        };
        let ceiling = if static_size.is_some() && !plan.from_envelope {
            plan.derived
        } else {
            plan.ceiling()
        };
        if ceiling > bound {
            let reserve = if plan.from_envelope {
                format!("reserve {} from `capacity:`", plan.reserve)
            } else if static_size.is_some() {
                "reserve 0: a static table keeps only what is left".to_string()
            } else {
                format!("default reserve {}", plan.reserve)
            };
            let fix = if plan.derived < bound {
                format!(
                    "set `capacity: {{ {pool}: {} }}` or less, or shrink the graph",
                    bound - plan.derived
                )
            } else {
                "shrink the graph: what it derives alone is past the bound".to_string()
            };
            return Err(format!(
                "the {target} kernel's boot plan sizes pool '{pool}' to {ceiling} (derived \
                 {} + {reserve}), past its {what} of {bound} — over by {}; the kernel would \
                 refuse this config at boot. To fit, {fix}.",
                plan.derived,
                ceiling - bound
            ));
        }
        if matches!(pool, "module_slots" | "channels" | "owners") {
            summary.push(format!(
                "{pool} {} + {} of {bound}",
                plan.derived, plan.reserve
            ));
        }
    }
    Ok(format!("Boot plan ({target}): {}", summary.join(", ")))
}

/// Every pool, `(name, id)`: the kernel pools then the module-served ones,
/// as the ABI registry declares them (`registry::pool`).
pub fn pool_ids() -> impl Iterator<Item = (&'static str, u16)> {
    use fluxor_abi::registry::pool;
    pool::ALL
        .into_iter()
        .filter_map(|id| pool::name(id).map(|n| (n, id)))
}

/// The id of the pool `name` spells.
pub fn pool_id(name: &str) -> Option<u16> {
    fluxor_abi::registry::pool::of_name(name)
}

/// The arena-entry KiB bit (`resource::ENTRY_KIB`).
pub const ENTRY_KIB: u32 = fluxor_abi::contracts::resource::ENTRY_KIB;

/// Whether pool `id` is an arena (`registry::pool::is_arena`).
pub fn is_arena(id: u16) -> bool {
    fluxor_abi::registry::pool::is_arena(id)
}

/// Whether the pool named `name` is an arena (its envelope entry a size in
/// bytes, never derived).
pub fn is_arena_name(name: &str) -> bool {
    pool_id(name).is_some_and(is_arena)
}

/// The contract whose module providers serve the pool named `name` from
/// their own heap, `None` for a kernel pool: the graph's providers of the
/// contract carry the pool's declared demand in their `heap_per_demand`
/// figure. The kernel pulls the pool's in-use figure from those providers
/// (`resource::POOL_SAMPLE`), and they count their refusals there
/// (`resource::LEDGER_DENY`).
pub fn module_pool_contract(name: &str) -> Option<&'static str> {
    pool_id(name)
        .and_then(fluxor_abi::registry::pool::served_by)
        .and_then(fluxor_abi::registry::contract_name)
}

/// Encode figure `n` (bytes for an arena, slots otherwise) as an envelope
/// entry: exact bytes for an arena below 2 GiB, KiB rounded up with
/// [`ENTRY_KIB`] past it. `None` when it does not fit.
pub fn encode_entry(id: u16, n: u64) -> Option<u32> {
    if is_arena(id) {
        if n < u64::from(ENTRY_KIB) {
            return Some(n as u32);
        }
        let kib = n.div_ceil(1024);
        (kib < u64::from(ENTRY_KIB)).then_some(kib as u32 | ENTRY_KIB)
    } else {
        u32::try_from(n).ok()
    }
}

/// What a module's manifest may declare it will ask of a kernel pool at run
/// time, `([capacities] key, pool name)`. The composer sums the graph's
/// declarations per pool into the `DMND` section, and the kernel adds them to
/// the pool's derived size. A key is a per-type constant; a type's
/// `[capacities] demand_from_params` rule counts its pool per instance
/// instead, and a graph's `demand: { <pool>: n }` on a module entry wins over
/// both.
///
/// - `store_subscriptions` — store subscriptions (one per watched prefix);
/// - `store_subscribers` — kernel events: a subscriber is woken through an
///   event it creates (`storage.namespace` SUBSCRIBE takes one), so each
///   subscribing instance declares the events it holds for that.
pub const DECLARED_DEMAND: &[(&str, &str)] = &[
    ("store_subscriptions", "store_subs"),
    ("store_subscribers", "events"),
];
