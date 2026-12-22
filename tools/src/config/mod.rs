//! Graph config: building the boot config blob (`FXCF`,
//! `fluxor_contracts::boot_config`) from a graph YAML, and decoding a built
//! blob for inspection.

use std::collections::HashMap;
use std::path::Path;

use serde_json::{json, Map, Value};

use fluxor_contracts::boot_config;
use fluxor_contracts::vocabulary::capability_and_parents;

use crate::error::{Error, Result};
use fluxor_contracts::graph::{self, plan};

use crate::add_subgraph::FaultPolicy;
use crate::hash::fnv1a_hash;
use crate::manifest::{self, Manifest, TimerClass};
use crate::module_resolver::ModuleResolver;
use crate::schema;

const MAX_HW_SPI: usize = 2;
const MAX_HW_I2C: usize = 2;
const MAX_HW_UART: usize = 2;
const MAX_HW_GPIO: usize = 8;
const MAX_HW_PIO: usize = 3;

/// A config blob decoded by the one codec the kernel links, or an error
/// naming what the codec refused.
fn decode_blob(data: &[u8]) -> Result<boot_config::BootConfig<'_>> {
    boot_config::decode(data).map_err(|e| Error::Config(format!("boot config refused: {e}")))
}

/// An edge end as `fluxor decode` shows it: a module of the graph by
/// index, or an end outside it by kind.
fn end_json(end: graph::Endpoint) -> Value {
    match end {
        graph::Endpoint::New(i) => json!(i),
        graph::Endpoint::Existing(i) => json!({ "existing": i }),
        graph::Endpoint::Tap(i) => json!({ "tap": i }),
        graph::Endpoint::Lane { key, target } => json!({ "lane": key, "target": target }),
        graph::Endpoint::Caller(k) => json!({ "caller": k }),
    }
}

/// An edge record as `fluxor decode` shows it.
fn edge_json(e: &graph::EdgeRecord) -> Value {
    let mut edge = Map::new();
    edge.insert("from".into(), end_json(e.from));
    edge.insert("to".into(), end_json(e.to));
    edge.insert(
        "to_port".into(),
        json!(if e.to_ctrl { "ctrl" } else { "in" }),
    );
    if e.buffer_group > 0 {
        edge.insert("buffer_group".into(), json!(e.buffer_group));
    }
    if e.from_port != 0 || e.to_port != 0 {
        edge.insert("from_port_index".into(), json!(e.from_port));
        edge.insert("to_port_index".into(), json!(e.to_port));
    }
    let class = match e.class {
        graph::EdgeClass::Local => None,
        graph::EdgeClass::DmaOwned => Some("dma_owned"),
        graph::EdgeClass::CrossCore => Some("cross_core"),
        graph::EdgeClass::NicRing => Some("nic_ring"),
    };
    if let Some(class) = class {
        edge.insert("edge_class".into(), json!(class));
    }
    if e.buffer_bytes != 0 {
        edge.insert("buffer_bytes".into(), json!(e.buffer_bytes));
    }
    let rate = match e.rate_class {
        0 => None,
        1 => Some("audio".to_string()),
        2 => Some("video".to_string()),
        3 => Some("bulk".to_string()),
        4 => Some("transaction".to_string()),
        n => Some(format!("unknown({n})")),
    };
    if let Some(rate) = rate {
        edge.insert("rate".into(), json!(rate));
    }
    edge.insert("wake_bytes".into(), json!(e.wake_bytes));
    if e.latency_us != 0 {
        edge.insert("latency_us".into(), json!(e.latency_us));
    }
    if e.retains_send {
        edge.insert("retains_send".into(), json!(true));
    }
    Value::Object(edge)
}

/// A composed graph's module records, edges and stepping order as
/// `fluxor decode` shows them: each module by index, a fan named as one.
pub fn composed_json(g: &graph::ComposedGraph<'_>) -> Map<String, Value> {
    let mut out = Map::new();
    let modules: Vec<Value> = g
        .modules()
        .enumerate()
        .map(|(i, m)| {
            let mut v = Map::new();
            v.insert("id".into(), json!(i));
            v.insert("name_hash".into(), json!(format!("0x{:08x}", m.name_hash)));
            if m.name_hash == graph::TEE_NAME_HASH {
                v.insert("fan".into(), json!("tee"));
            } else if m.name_hash == graph::MERGE_NAME_HASH {
                v.insert("fan".into(), json!("merge"));
            }
            v.insert("domain_id".into(), json!(m.domain));
            if m.pre_pass {
                v.insert("pre_pass".into(), json!(true));
            }
            if m.host_provider {
                v.insert("host_provider".into(), json!(true));
            }
            if m.step_deadline_us != 0 {
                v.insert("step_deadline_us".into(), json!(m.step_deadline_us));
            }
            if m.burst_us != 0 {
                v.insert("step_deadline_burst_us".into(), json!(m.burst_us));
            }
            if m.every_pass {
                v.insert("steps".into(), json!("every_pass"));
            }
            if m.cadence_latest_ms != 0 {
                v.insert(
                    "cadence_ms".into(),
                    json!({ "earliest": m.cadence_earliest_ms, "latest": m.cadence_latest_ms }),
                );
            }
            let policy = match m.fault_policy {
                FaultPolicy::Skip => None,
                FaultPolicy::Restart => Some("restart"),
                FaultPolicy::Tolerate => Some("tolerate"),
            };
            if let Some(policy) = policy {
                v.insert("fault_policy".into(), json!(policy));
            }
            v.insert("param_bytes".into(), json!(m.params.len()));
            Value::Object(v)
        })
        .collect();
    out.insert("modules".into(), json!(modules));
    let edges: Vec<Value> = g.edges().map(|e| edge_json(&e)).collect();
    out.insert("graph".into(), json!(edges));
    out.insert("order".into(), json!(g.order().collect::<Vec<_>>()));
    out
}

/// The module records of a config blob, in slot order, fans included: each
/// one's `name_hash` (FNV-1a of its type) and its params TLV.
/// The node-graph edges of a built config that `smp`'s kernel bridges
/// between cores (`capacity::crossing_count`): each as its two modules'
/// domains and whether its class is cross-core.
pub fn core_crossings(data: &[u8], smp: &crate::target::SmpFacts) -> Result<u64> {
    let cfg = decode_blob(data)?;
    let composed = cfg.graph().composed();
    let domains: Vec<u8> = composed.modules().map(|m| m.domain).collect();
    let domain = |end: graph::Endpoint| end.new_index().and_then(|i| domains.get(i).copied());
    Ok(crate::capacity::crossing_count(
        smp,
        composed.edges().filter(|e| !is_lane_edge(e)).map(|e| {
            (
                domain(e.from),
                domain(e.to),
                e.class == graph::EdgeClass::CrossCore,
            )
        }),
    ))
}

/// Whether an edge has a lane end: its channels are the lane target's to
/// take whole, never split across cores.
fn is_lane_edge(e: &graph::EdgeRecord) -> bool {
    e.from.lane_target().is_some() || e.to.lane_target().is_some()
}

/// The node graph's module records of a built config: `(name hash, a host
/// provider realises it, params)`.
pub fn module_entries(data: &[u8]) -> Result<Vec<(u32, bool, &[u8])>> {
    let cfg = decode_blob(data)?;
    Ok(cfg
        .graph()
        .composed()
        .modules()
        .map(|m| (m.name_hash, m.host_provider, m.params))
        .collect())
}

/// The fan module types a config's graphs run (`tee`, `merge`) — its node
/// graph's and its resident workloads' — which its image's module table must
/// carry.
pub fn fan_types(data: &[u8]) -> Result<Vec<&'static str>> {
    let cfg = decode_blob(data)?;
    let mut hashes: Vec<u32> = cfg
        .graph()
        .composed()
        .modules()
        .map(|m| m.name_hash)
        .collect();
    for w in cfg.workloads().into_iter().flat_map(|w| w.iter()) {
        let g = graph::decode(w.blob)
            .map_err(|e| Error::Config(format!("resident workload refused: {e}")))?;
        hashes.extend(g.modules().map(|m| m.name_hash));
    }
    Ok(crate::add_subgraph::fan_types(
        hashes.into_iter().filter_map(|h| match h {
            graph::TEE_NAME_HASH => Some(plan::FanDir::Out),
            graph::MERGE_NAME_HASH => Some(plan::FanDir::In),
            _ => None,
        }),
    ))
}

/// Decode a config blob: the graph's header, each module record (identity,
/// step budget and parameter size), its edges, stepping order and domains,
/// and the counts of the other sections it carries. The blob is read by the
/// codec the kernel boots with, so a blob it decodes is one the kernel
/// accepts as well-formed.
pub fn decode_config(data: &[u8]) -> Result<Value> {
    let cfg = decode_blob(data)?;
    let graph = cfg.graph();
    let mut out = Map::new();
    out.insert("total_len".into(), json!(cfg.total_len()));
    out.insert(
        "checksum".into(),
        json!(format!("0x{:08x}", cfg.checksum())),
    );
    out.insert("tick_us".into(), json!(graph.tick_us));
    out.insert("graph_sample_rate".into(), json!(graph.graph_sample_rate));
    out.extend(composed_json(&graph.composed()));
    let domains: Vec<Value> = graph
        .domains()
        .map(|d| {
            json!({
                "tick_us": d.tick_us,
                "tick_min_us": d.tick_min_us,
                "tick_max_us": d.tick_max_us,
                "exec": d.exec_mode.name(),
                "adaptive_flags": d.adaptive_flags,
            })
        })
        .collect();
    out.insert("domains".into(), json!(domains));
    // The RP hardware payload opens with its counts: spi, i2c, gpio, pio,
    // reserved, uart.
    if let Some(hw) = cfg.hardware() {
        let count = |i: usize| hw.get(i).copied().unwrap_or(0);
        out.insert(
            "hardware".into(),
            json!({
                "bytes": hw.len(),
                "spi": count(0),
                "i2c": count(1),
                "gpio": count(2),
                "pio": count(3),
                "uart": count(5),
            }),
        );
    }
    if let Some(w) = cfg.workloads() {
        let list: Vec<Value> = w
            .iter()
            .map(|r| {
                json!({
                    "endpoints": r
                        .endpoints
                        .chunks_exact(boot_config::WORKLOAD_ENDPOINT_LEN)
                        .map(|e| json!({
                            "protocol": e[0],
                            "port": u16::from_le_bytes([e[1], e[2]]),
                        }))
                        .collect::<Vec<_>>(),
                    "blob_bytes": r.blob.len(),
                })
            })
            .collect();
        out.insert("workloads".into(), json!(list));
    }
    let pools = |p: boot_config::PoolEntries<'_>| -> Value {
        json!(p
            .iter()
            .map(|e| json!({ "pool": e.pool, "n": e.n }))
            .collect::<Vec<_>>())
    };
    if let Some(e) = cfg.envelope() {
        out.insert("envelope".into(), pools(e));
    }
    if let Some(d) = cfg.demand() {
        out.insert("demand".into(), pools(d));
    }
    if let Some(p) = cfg.policy() {
        let states: Vec<Value> = (0..p.state_count())
            .filter_map(|s| p.state(s))
            .map(|s| {
                json!({
                    "name_hash": s.name_hash,
                    "arms": s.arms.0,
                    "traits": s.traits,
                    "bound_ms": s.bound_ms,
                })
            })
            .collect();
        let modules: Vec<Value> = (0..usize::from(p.module_count()))
            .map(|i| {
                let m = p.module(i);
                json!({
                    "runs_in": m.runs_in,
                    "group": m.group,
                    "reason": m.reason.name(),
                    "flags": m.flags,
                })
            })
            .collect();
        out.insert(
            "policy".into(),
            json!({
                "initial": p.initial,
                "surfaces": p.surface_count,
                "background_floor_ms": p.background_floor_ms,
                "low_charge_permille": p.low_charge_permille,
                "states": states,
                "modules": modules,
            }),
        );
    }
    Ok(Value::Object(out))
}

// =============================================================================
// Config Generation
// =============================================================================

/// Config builder for generating binary configs
#[derive(Default)]
pub struct ConfigBuilder;

impl ConfigBuilder {
    pub fn new() -> Self {
        Self
    }
}

// ── One flat scope over sibling files ───────────────────────────────────────
// The module's areas live in sibling files pulled in via `include!` (the repo's
// SDK-file convention), so every cross-reference, const and private item
// resolves in a single scope. Each file is one cohesive area.
/// The node's operating states, from the graph: the `PLCY` section.
pub mod policy;

include!("builder.rs"); // ConfigBuilder + graph-config generation
include!("manifest.rs"); // module search paths + manifest loading
include!("validate.rs"); // presentation-group + continuity validators
include!("placement.rs"); // members composed from another node
include!("topology.rs"); // what a service is reached through; where a tunnel's frames enter
include!("system_trust.rs"); // `trust = "system"` answered by a trust_store module
include!("generate.rs"); // boot config encode, ModuleCaps, generate_config_ext
include!("residency.rs"); // residency groups: what survives a reboot state, and in what order
include!("lanes.rs"); // the node graph's lanes to its lane targets
include!("host_provider.rs"); // modules a host provider realises: implementation records
include!("module_pack.rs"); // module packs and pins a param names by module
include!("tests.rs"); // #[cfg(test)] suites
