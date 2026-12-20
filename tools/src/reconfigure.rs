//! The transition plan between two graphs: what each module instance of
//! the running graph and of the new one is to the other. `fluxor inspect
//! <new> --against <old>` prints it.
//!
//! The plan compares composed graphs ([`ComposedConfig`]), the records a
//! kernel loads: instances by name, each held to the module it runs, the
//! params and budget of its record, the contents of the files it is given
//! and the edges at its ports. Two spellings of one graph are one graph, and
//! whatever composition adds (a platform stack's modules, a fan) is compared
//! as the graph's own modules are.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

use fluxor_contracts::graph::{self, EdgeRecord, Endpoint, ModuleRecord};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};
use crate::module_resolver::{entry_identity, ModuleResolver};

// ============================================================================
// Transition Plan Types
// ============================================================================

/// Classification of a module during live reconfigure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModuleAction {
    /// Module unchanged — same module, config, and wiring, so it carries into
    /// the new graph without a drain. Its state is re-instantiated like every
    /// other module's: the migration resets the arenas and re-creates the
    /// whole graph, so nothing survives but membership.
    Survive,
    /// Module changed but exports module_drain, in a graph that drains —
    /// graceful drain then replace.
    Drain,
    /// Module changed, with no drain — immediate termination in MIGRATING.
    Terminate,
    /// Module is new in the new config — instantiate during MIGRATING.
    Add,
    /// Module is removed in the new config — terminate.
    Remove,
}

impl ModuleAction {
    pub fn label(&self) -> &'static str {
        match self {
            ModuleAction::Survive => "survive",
            ModuleAction::Drain => "drain",
            ModuleAction::Terminate => "terminate",
            ModuleAction::Add => "add",
            ModuleAction::Remove => "remove",
        }
    }
}

/// Per-module transition plan entry.
#[derive(Debug, Clone)]
pub struct ModulePlanEntry {
    /// The instance: its name, after its workload's and a `/` in one.
    pub name: String,
    /// Its index in the old graph, or workload (None if new).
    pub old_id: Option<u16>,
    /// Its index in the new graph, or workload (None if removed).
    pub new_id: Option<u16>,
    /// Transition action.
    pub action: ModuleAction,
    /// Whether the module the old graph runs exports module_drain.
    pub drain_capable: bool,
}

/// Complete transition plan for a live reconfigure.
#[derive(Debug, Clone)]
pub struct TransitionPlan {
    pub entries: Vec<ModulePlanEntry>,
    /// How the old graph gives way.
    pub mode: ReconfigureMode,
}

/// How a running graph gives way to another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReconfigureMode {
    /// Rebuilt at once: the graph runs no `reconfigure` module.
    Atomic,
    /// Drained by its `reconfigure` module first, for at most this long.
    Live { drain_timeout_ms: u32 },
}

impl TransitionPlan {
    pub fn survive_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| e.action == ModuleAction::Survive)
            .count()
    }

    pub fn drain_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| e.action == ModuleAction::Drain)
            .count()
    }

    pub fn terminate_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| e.action == ModuleAction::Terminate)
            .count()
    }

    pub fn add_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| e.action == ModuleAction::Add)
            .count()
    }

    pub fn remove_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| e.action == ModuleAction::Remove)
            .count()
    }
}

// ============================================================================
// Instances
// ============================================================================

/// A graph composed as a build composes it.
pub struct ComposedConfig {
    /// The graph, its includes and platform stacks expanded.
    pub config: Value,
    /// What its modules resolved by.
    pub resolver: ModuleResolver,
    /// The boot config a kernel loads.
    pub data: Vec<u8>,
}

/// Params tag of `quarantine_partner`: the partner's index in its graph.
const QUARANTINE_PARTNER_TAG: u8 = 0xF7;

/// One module instance, with nothing in it that depends on where in its
/// graph the instance stands.
struct Instance {
    id: u16,
    drain_capable: bool,
    identity: Identity,
}

/// What makes an instance of one graph the same as one of another.
#[derive(PartialEq, Eq)]
struct Identity {
    /// The module it runs: its artefact, and the packed module's digest
    /// where it has one (a host provider's module is the host's).
    module: (String, Option<[u8; 32]>),
    /// Its record but for its params: domain, budget and fault policy.
    record: ModuleRecord<'static>,
    /// Its params, a reference to another module by name.
    params: Vec<u8>,
    partner: Option<String>,
    /// The content of each asset and program it is given, by name.
    files: BTreeMap<String, [u8; 32]>,
    /// The edges at its ports.
    wiring: BTreeSet<String>,
}

/// Every instance of `c`, the graph read from `path`: the node graph's, then
/// each resident workload's under `<workload>/`.
fn instances(c: &ComposedConfig, path: &Path) -> Result<Vec<(String, Instance)>> {
    let bad = |e: String| Error::Config(format!("{}: {e}", path.display()));
    let boot = fluxor_contracts::boot_config::decode(&c.data).map_err(|e| bad(e.to_string()))?;
    let assets = crate::graph_assets::files(&c.config, path, c.resolver.project_root())?;
    let mut programs: HashMap<String, BTreeMap<String, [u8; 32]>> = HashMap::new();
    for p in crate::modules::collect_programs(&c.config)? {
        let mut h = Sha256::new();
        h.update(p.kind.to_le_bytes());
        h.update(p.format);
        h.update(&p.bytes);
        programs
            .entry(p.owner)
            .or_default()
            .insert(format!("program {}", p.slot), h.finalize().into());
    }
    let list = |v: Option<&Value>| v.and_then(Value::as_array).cloned().unwrap_or_default();
    let graph = Composed {
        resolver: &c.resolver,
        assets: &assets,
        programs: &programs,
    };
    let mut out = graph
        .instances(&list(c.config.get("modules")), &boot.graph().composed())
        .map_err(bad)?;
    let workloads = list(c.config.get(fluxor_tools::stack::WORKLOADS_KEY));
    let records = boot.workloads();
    for (i, record) in records.iter().flat_map(|w| w.iter()).enumerate() {
        let entry = workloads.get(i).unwrap_or(&Value::Null);
        let name = match entry.get("name").and_then(Value::as_str) {
            Some(n) => n.to_string(),
            None => format!("workload{i}"),
        };
        let composed = graph::decode(record.blob).map_err(|e| bad(format!("{name}: {e}")))?;
        let inner = Composed {
            programs: &HashMap::new(),
            ..graph
        }
        .instances(&list(entry.get("modules")), &composed)
        .map_err(|e| bad(format!("{name}: {e}")))?;
        out.extend(inner.into_iter().map(|(n, m)| (format!("{name}/{n}"), m)));
    }
    Ok(out)
}

/// What the instances of one composed graph are read with.
#[derive(Clone, Copy)]
struct Composed<'a> {
    resolver: &'a ModuleResolver,
    /// The graph's assets and their files.
    assets: &'a [(String, std::path::PathBuf)],
    /// Each instance's programs by slot, their digests.
    programs: &'a HashMap<String, BTreeMap<String, [u8; 32]>>,
}

impl Composed<'_> {
    /// The instances of `g`, whose first records are `entries`' in order and
    /// whose others are its fans.
    fn instances(
        &self,
        entries: &[Value],
        g: &graph::ComposedGraph<'_>,
    ) -> std::result::Result<Vec<(String, Instance)>, String> {
        let records: Vec<ModuleRecord<'_>> = g.modules().collect();
        let edges: Vec<EdgeRecord> = g.edges().collect();
        let mut names = Vec::with_capacity(records.len());
        let mut types = Vec::with_capacity(records.len());
        for (i, record) in records.iter().enumerate() {
            let (name, ty, variant) = match entries.get(i) {
                Some(entry) => {
                    let (name, ty, variant) =
                        entry_identity(entry).ok_or("a module with no name or type")?;
                    (name.to_string(), ty, variant)
                }
                None => {
                    let (name, ty) = fan(i, record, &edges, entries)?;
                    (name, ty, None)
                }
            };
            if crate::hash::fnv1a_hash(ty.as_bytes()) != record.name_hash {
                return Err(format!("module '{name}' is not record {i} of its config"));
            }
            names.push(name);
            types.push((ty, variant));
        }
        let mut wiring = vec![BTreeSet::new(); records.len()];
        for e in &edges {
            // A mailbox's group number is the composer's to give; that the
            // edge is one is the edge's own.
            let edge = format!(
                "{}.out{} -> {}.{}{} {:?} rate={} mailbox={} wake={}/{}us retains={} bytes={}",
                end(e.from, &names),
                e.from_port,
                end(e.to, &names),
                if e.to_ctrl { "ctrl" } else { "in" },
                e.to_port,
                e.class,
                e.rate_class,
                e.buffer_group != 0,
                e.wake_bytes,
                e.latency_us,
                e.retains_send,
                e.buffer_bytes,
            );
            for i in [e.from, e.to].into_iter().filter_map(Endpoint::new_index) {
                if let Some(w) = wiring.get_mut(i) {
                    w.insert(edge.clone());
                }
            }
        }
        let mut out = Vec::with_capacity(records.len());
        for (i, (record, wiring)) in records.iter().zip(wiring).enumerate() {
            let (ty, variant) = types[i];
            let module = self
                .resolver
                .require(&names[i], ty, variant)
                .map_err(|e| e.to_string())?;
            let info = module.module_info().map_err(|e| e.to_string())?;
            let (params, partner) = settled_params(record.params, &names);
            let mut files = self.programs.get(&names[i]).cloned().unwrap_or_default();
            let entry = entries.get(i).map(Value::to_string).unwrap_or_default();
            for (name, file) in self.assets {
                if names_asset(entry.as_bytes(), name, self.assets)
                    || names_asset(record.params, name, self.assets)
                {
                    files.insert(
                        format!("asset {name}"),
                        crate::graph_assets::content_digest(file)?,
                    );
                }
            }
            out.push((
                names[i].clone(),
                Instance {
                    id: i as u16,
                    drain_capable: info.is_some_and(|m| m.drain_capable),
                    identity: Identity {
                        module: (
                            module.artifact.clone(),
                            info.map(|m| Sha256::digest(&m.data).into()),
                        ),
                        record: ModuleRecord {
                            params: &[],
                            ..*record
                        },
                        params,
                        partner,
                        files,
                        wiring,
                    },
                },
            ));
        }
        Ok(out)
    }
}

/// The name and type of the fan at index `i`: the port it serves, which is
/// a declared module's, so a fan is the same one wherever it stands.
fn fan(
    i: usize,
    record: &ModuleRecord<'_>,
    edges: &[EdgeRecord],
    entries: &[Value],
) -> std::result::Result<(String, &'static str), String> {
    let of = |e: Endpoint| match e.new_index().and_then(|m| entries.get(m)) {
        Some(entry) => entry_identity(entry).map_or("?", |(n, _, _)| n).to_string(),
        None => format!("{e:?}"),
    };
    let at = |e: Endpoint| e.new_index() == Some(i);
    let named = if record.name_hash == graph::TEE_NAME_HASH {
        edges.iter().find(|e| at(e.to)).map(|e| {
            let name = format!("tee({}.out{})", of(e.from), e.from_port);
            (name, "tee")
        })
    } else if record.name_hash == graph::MERGE_NAME_HASH {
        edges.iter().find(|e| at(e.from)).map(|e| {
            let dir = if e.to_ctrl { "ctrl" } else { "in" };
            (format!("merge({}.{dir}{})", of(e.to), e.to_port), "merge")
        })
    } else {
        None
    };
    named.ok_or_else(|| format!("record {i} is neither a declared module nor a wired fan"))
}

/// An edge's end by name.
fn end(e: Endpoint, names: &[String]) -> String {
    match e.new_index().and_then(|i| names.get(i)) {
        Some(n) => n.clone(),
        None => format!("{e:?}"),
    }
}

/// A record's params with the partner index of a quarantine pair taken out,
/// and that partner's name.
fn settled_params(params: &[u8], names: &[String]) -> (Vec<u8>, Option<String>) {
    let mut out = params.to_vec();
    let mut partner = None;
    let mut entries = fluxor_contracts::params_tlv::entries(params);
    loop {
        let at = entries.offset();
        let Some((tag, value)) = entries.next() else {
            return (out, partner);
        };
        if let (QUARANTINE_PARTNER_TAG, &[lo, hi]) = (tag, value) {
            partner = names
                .get(usize::from(u16::from_le_bytes([lo, hi])))
                .cloned();
            out[at + 2..at + 4].fill(0);
        }
    }
}

/// Whether `text` names asset `name` (`asset://<name>`, or a file under it),
/// and not one of `assets` whose name merely begins with it.
fn names_asset(text: &[u8], name: &str, assets: &[(String, std::path::PathBuf)]) -> bool {
    const URL: &[u8] = b"asset://";
    text.windows(URL.len())
        .enumerate()
        .filter(|(_, w)| *w == URL)
        .any(|(at, _)| {
            let rest = &text[at + URL.len()..];
            assets
                .iter()
                .map(|(n, _)| n.as_str())
                .filter(|n| rest.starts_with(n.as_bytes()))
                .max_by_key(|n| n.len())
                == Some(name)
        })
}

// ============================================================================
// Plan Computation
// ============================================================================

/// The type of the module that drains a graph before it is rebuilt.
const RECONFIGURE_TYPE: &str = "reconfigure";
const DRAIN_TIMEOUT_PARAM: &str = "drain_timeout_ms";

/// How the running graph `c` gives way: by the drain its `reconfigure`
/// module runs, or at once where it runs none.
fn reconfigure_mode(c: &ComposedConfig) -> Result<ReconfigureMode> {
    let modules = c.config.get("modules").and_then(Value::as_array);
    let Some(entry) = modules
        .into_iter()
        .flatten()
        .find(|m| entry_identity(m).is_some_and(|(_, ty, _)| ty == RECONFIGURE_TYPE))
    else {
        return Ok(ReconfigureMode::Atomic);
    };
    let drain_timeout_ms = crate::schema::entry_schema(entry, &c.resolver)?
        .and_then(|s| crate::schema::effective_param_value(entry, &s, DRAIN_TIMEOUT_PARAM))
        .ok_or_else(|| {
            Error::Config(format!(
                "the `{RECONFIGURE_TYPE}` module declares no `{DRAIN_TIMEOUT_PARAM}` param"
            ))
        })?;
    Ok(ReconfigureMode::Live { drain_timeout_ms })
}

/// The transition from the graph `old` to the graph `new`, each with the
/// file it was read from: the new graph's instances in its order, then the
/// old one's that are gone in theirs.
pub fn compute_transition_plan(
    (old, old_path): (&ComposedConfig, &Path),
    (new, new_path): (&ComposedConfig, &Path),
) -> Result<TransitionPlan> {
    let mode = reconfigure_mode(old)?;
    let drains = mode != ReconfigureMode::Atomic;
    let before = instances(old, old_path)?;
    let after = instances(new, new_path)?;
    let running: HashMap<&str, &Instance> = before.iter().map(|(n, m)| (n.as_str(), m)).collect();
    let mut entries = Vec::new();
    for (name, m) in &after {
        let was = running.get(name.as_str());
        let drain_capable = was.is_some_and(|w| w.drain_capable);
        entries.push(ModulePlanEntry {
            name: name.clone(),
            old_id: was.map(|w| w.id),
            new_id: Some(m.id),
            action: match was {
                None => ModuleAction::Add,
                Some(w) if w.identity == m.identity => ModuleAction::Survive,
                Some(_) if drains && drain_capable => ModuleAction::Drain,
                Some(_) => ModuleAction::Terminate,
            },
            drain_capable,
        });
    }
    let kept: BTreeSet<&str> = after.iter().map(|(n, _)| n.as_str()).collect();
    for (name, m) in before.iter().filter(|(n, _)| !kept.contains(n.as_str())) {
        entries.push(ModulePlanEntry {
            name: name.clone(),
            old_id: Some(m.id),
            new_id: None,
            action: if drains && m.drain_capable {
                ModuleAction::Drain
            } else {
                ModuleAction::Remove
            },
            drain_capable: m.drain_capable,
        });
    }
    Ok(TransitionPlan { entries, mode })
}

/// Format transition plan for display.
pub fn format_plan(plan: &TransitionPlan) -> String {
    let mut out = String::new();

    // Header
    out.push_str(&match plan.mode {
        ReconfigureMode::Live { drain_timeout_ms } => {
            format!("Reconfigure mode: live\nDrain timeout: {drain_timeout_ms}ms\n\n")
        }
        ReconfigureMode::Atomic => "Reconfigure mode: atomic\n\n".to_string(),
    });

    // Table header
    let width = plan
        .entries
        .iter()
        .map(|e| e.name.len())
        .fold(16, usize::max);
    out.push_str(&format!(
        "{:<4}  {:<width$}  {:<12}  {:<8}\n",
        "ID", "Module", "Action", "Drain"
    ));
    out.push_str(&format!(
        "{:<4}  {:<width$}  {:<12}  {:<8}\n",
        "----",
        "-".repeat(width),
        "------------",
        "--------"
    ));

    // Entries
    for entry in &plan.entries {
        let id_str = entry
            .new_id
            .or(entry.old_id)
            .map(|id| format!("{id}"))
            .unwrap_or_else(|| "-".to_string());

        let drain_str = match entry.action {
            ModuleAction::Drain => "graceful".to_string(),
            ModuleAction::Survive => "n/a".to_string(),
            _ => if entry.drain_capable {
                "capable"
            } else {
                "none"
            }
            .to_string(),
        };

        out.push_str(&format!(
            "{:<4}  {:<width$}  {:<12}  {:<8}\n",
            id_str,
            entry.name,
            entry.action.label(),
            drain_str
        ));
    }

    // Summary
    out.push_str(&format!(
        "\nSummary: {} survive, {} drain, {} terminate, {} add, {} remove\n",
        plan.survive_count(),
        plan.drain_count(),
        plan.terminate_count(),
        plan.add_count(),
        plan.remove_count(),
    ));

    out
}
