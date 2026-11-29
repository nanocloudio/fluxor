//! The ABI number registry: `crates/fluxor-abi/registry/registry.toml` parsed,
//! validated and emitted as `crates/fluxor-abi/src/registry.rs`.
//!
//! The TOML is the one place an ABI number is written: contract ids,
//! opcode classes and opcodes, grants, errno values, poll bits and
//! the handle word's bit split. The generated file holds only scalar constants and `match`-based
//! lookups, so it mounts into the kernel, the tools, the SDK runtime and
//! every PIC module without putting an absolute address in anyone's
//! `.rodata`. `fluxor abi-regen` writes it; `fluxor abi-regen --check`
//! fails when it is stale.

use crate::error::{Error, Result};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

/// Where the registry lives, relative to the repo root.
pub const REGISTRY_TOML: &str = "crates/fluxor-abi/registry/registry.toml";
/// Where the generated file is written, relative to the repo root.
pub const REGISTRY_GEN: &str = "crates/fluxor-abi/src/registry.rs";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registry {
    pub registry: Header,
    #[serde(default)]
    pub grant: Vec<Grant>,
    #[serde(default)]
    pub errno: Vec<Errno>,
    #[serde(default)]
    pub poll: Vec<Poll>,
    #[serde(default)]
    pub contract: Vec<Contract>,
    #[serde(default)]
    pub msgset: Vec<Msgset>,
    #[serde(default)]
    pub entry_point: Vec<EntryPoint>,
    /// Kernel pools; a module-served pool is declared under its contract.
    #[serde(default)]
    pub pool: Vec<Pool>,
}

/// An accounted capacity the resource ledger reports.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pool {
    /// Its name as a capacity envelope (`capacity:`) spells it.
    pub name: String,
    pub id: u16,
    /// Its figures are bytes, and an envelope entry may be in KiB.
    #[serde(default)]
    pub arena: bool,
    pub doc: Option<String>,
}

/// A function the kernel calls in a module, found by the FNV-1a hash of its
/// name in the `.fmod` export table. These are a module's only exports: every
/// static fact about a module is in its manifest.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntryPoint {
    pub name: String,
    /// Every module defines it.
    #[serde(default)]
    pub required: bool,
    pub doc: Option<String>,
}

/// Channel message types that share one TLV header: every value is unique
/// across the set's members, so a fan-in or a mis-wire cannot misparse.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Msgset {
    pub name: String,
    pub members: Vec<String>,
    #[serde(default)]
    pub msg: Vec<Msg>,
    /// The value ranges a member owns. A member that declares any holds
    /// every one of its values inside them and fills each one densely, and
    /// no other member's value falls inside them.
    #[serde(default)]
    pub range: Vec<MsgRange>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MsgRange {
    pub surface: String,
    pub first: u8,
    pub last: u8,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Msg {
    pub surface: String,
    pub name: String,
    pub value: u8,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Header {
    pub semantic_epoch: u32,
    pub max_contracts: u16,
    /// First id of the module-served pools; kernel pools are below it.
    pub module_pool_base: u16,
    /// The handle word's fields, high to low below the clear sign bit:
    /// contract, generation, index. They fill the 31 bits.
    pub handle_contract_bits: u32,
    pub handle_generation_bits: u32,
    pub handle_index_bits: u32,
}

/// An op-level grant: a privileged family of ops inside a contract, held by
/// naming it in a manifest's `grants`. Its bit is in the second grant word.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub name: String,
    pub bit: u8,
    /// `"kernel"`: a gated module may not hold it. Absent: it may.
    pub reach: Option<String>,
    /// What holding the grant lets a module do.
    pub doc: Option<String>,
}

/// Most op-level grants: the width of the second grant word.
pub const MAX_GRANTS: u8 = 64;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Errno {
    pub name: String,
    pub value: i32,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Poll {
    pub name: String,
    pub bit: u32,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Contract {
    /// Registry module name; also the manifest spelling when `manifest`.
    pub name: String,
    /// Contract id: the opcode class byte, the vtable index, the bit in
    /// the first grant word and the contract field of its handles.
    pub id: u8,
    /// A module manifest may name it (`requires_contract`, `provides`).
    #[serde(default)]
    pub manifest: bool,
    /// A module may serve it as a provider (`provider_contracts`): the
    /// kernel registers a module for no other contract.
    #[serde(default)]
    pub module_provided: bool,
    /// A node-owned module may serve it to every workload through a
    /// workload-scoped layer (`provider_scope = "workloads"`): the kernel
    /// registers a workload layer of no other contract.
    #[serde(default)]
    pub workload_served: bool,
    /// The grant the contract's ops need unless an op says otherwise:
    /// `"none"`, or a `[[grant]]` name. Absent: the contract's own bit.
    pub grant: Option<String>,
    /// `"kernel"`: a gated module may not hold the contract's own bit.
    pub reach: Option<String>,
    /// Contracts whose handles this contract's ops take in the handle slot
    /// (an op whose gate handle is `"accepted"` or `"accepted_mints"`): the
    /// kernel resolves such a handle as its own contract's, for its owner,
    /// and hands the provider serving both what it calls the handle.
    #[serde(default)]
    pub accepts: Vec<String>,
    /// `"class"`: routed to the kernel by its opcode class ahead of any
    /// handle. `"edge"`: served by the module at the other end of a graph
    /// edge, reached only through a handle bound to that edge
    /// (`kernel::BIND` with a port). Absent: routed by the handle's
    /// contract.
    pub route: Option<String>,
    #[serde(default)]
    pub op: Vec<Op>,
    /// Pools this contract's module providers serve from their own heap.
    #[serde(default)]
    pub pool: Vec<Pool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Op {
    pub name: String,
    /// Low byte of the opcode.
    pub op: u8,
    /// Overrides the contract's grant: `"none"`, or a `[[grant]]` name.
    pub grant: Option<String>,
    /// Creates work or a held resource: subject to the owner admission gate.
    #[serde(default)]
    pub admission: bool,
    /// Served to gated modules through the gateway, under this rule.
    pub gate: Option<Gate>,
    /// The op answers an address the kernel granted the caller (an arena,
    /// a resolved lend): never served to a gated module, whose mapping the
    /// answer need not lie in.
    #[serde(default)]
    pub addr_answer: bool,
    /// The op releases the handle it names.
    #[serde(default)]
    pub closes: bool,
    /// The handle the op mints signals its minter: the kernel claims a
    /// doorbell for it and hands the provider the doorbell to ring.
    #[serde(default)]
    pub signals: bool,
    /// Served to gated modules as a `provider_query` key writing at most
    /// this many bytes.
    pub query: Option<usize>,
    /// `"handle"`: on a class-routed contract, this op goes to the handle's
    /// own provider instead (an op every provider answers for its handles).
    pub route: Option<String>,
}

/// The shape of one call: what the handle slot may name, the flat `arg`
/// record (copied in and out for a gated caller, so always bounded) and the
/// one bulk `data` span (checked in place, never copied).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Gate {
    pub handle: String,
    /// Which way `arg` moves.
    pub arg: String,
    /// Most bytes `arg` may hold: at most [`ARG_MAX`].
    pub max: usize,
    /// Which way `data` moves; absent: no `data` span.
    pub data: Option<String>,
    /// Most bytes `data` may hold: a count, or `"any"` (the caller's own
    /// region bounds it). Required with `data`.
    pub data_max: Option<GateMax>,
}

/// Longest `arg` record any op takes: the gateway's copy for a gated caller.
pub const ARG_MAX: usize = 1024;

/// Contract ids and op-level grant bits an `op_word` can name: its grant
/// field holds six bits.
pub const OP_WORD_IDS: u8 = 64;

#[derive(Debug, Deserialize, Clone)]
#[serde(untagged)]
pub enum GateMax {
    Bytes(usize),
    Word(String),
}

const HANDLES: &[(&str, &str)] = &[
    ("global", "Global"),
    ("value", "Value"),
    ("channel", "Channel"),
    ("minted", "Minted"),
    ("mints", "Mints"),
    ("scoped", "Scoped"),
    ("scoped_mints", "ScopedMints"),
    ("minted_mints", "MintedMints"),
    ("accepted", "Accepted"),
    ("accepted_mints", "AcceptedMints"),
];
const ARGS: &[(&str, &str)] = &[
    ("none", "None"),
    ("in", "In"),
    ("out", "Out"),
    ("inout", "InOut"),
];

impl Contract {
    fn module(&self) -> String {
        self.name.replace(['.', '-'], "_")
    }
    fn opcode(&self, op: &Op) -> u32 {
        (u32::from(self.id) << 8) | u32::from(op.op)
    }
    /// The grant `op` needs: `None` for the contract's own bit,
    /// `Some("none")` for nothing, else a `[[grant]]` name.
    fn op_grant<'a>(&'a self, op: &'a Op) -> Option<&'a str> {
        op.grant.as_deref().or(self.grant.as_deref())
    }
}

fn shout(s: &str) -> String {
    s.to_ascii_uppercase().replace(['.', '-'], "_")
}

/// Parse `registry.toml`.
pub fn parse(text: &str) -> Result<Registry> {
    toml::from_str(text).map_err(|e| Error::Config(format!("{REGISTRY_TOML}: {e}")))
}

/// Every rule the registry must satisfy; all violations, not the first.
pub fn validate(r: &Registry) -> Result<()> {
    let mut bad: Vec<String> = Vec::new();
    let mut seen = BTreeSet::new();
    let mut hashes = BTreeSet::new();
    for e in &r.entry_point {
        if !seen.insert(e.name.as_str()) {
            bad.push(format!("entry point `{}` declared twice", e.name));
        }
        if !e.name.starts_with("module_") {
            bad.push(format!("entry point `{}`: names start `module_`", e.name));
        }
        if !hashes.insert(fluxor_abi::wire::fnv1a32(e.name.as_bytes())) {
            bad.push(format!(
                "entry point `{}`: its hash collides with another's",
                e.name
            ));
        }
    }
    let grants: BTreeSet<&str> = r.grant.iter().map(|g| g.name.as_str()).collect();
    let mut seen = BTreeSet::new();
    let mut bits = BTreeSet::new();
    for g in &r.grant {
        if !seen.insert(g.name.as_str()) {
            bad.push(format!("grant `{}` declared twice", g.name));
        }
        if g.bit >= MAX_GRANTS || !bits.insert(g.bit) {
            bad.push(format!(
                "grant `{}`: bit {} is taken or past {}",
                g.name,
                g.bit,
                MAX_GRANTS - 1
            ));
        }
        if g.reach.as_deref().is_some_and(|r| r != "kernel") {
            bad.push(format!("grant `{}`: reach is \"kernel\" or absent", g.name));
        }
        if r.contract.iter().any(|c| c.name == g.name) {
            bad.push(format!("grant `{}` is also a contract's name", g.name));
        }
    }
    let mut granted = BTreeSet::new();
    let mut seen = BTreeSet::new();
    for e in &r.errno {
        if !seen.insert(e.name.as_str()) {
            bad.push(format!("errno `{}` declared twice", e.name));
        }
    }
    validate_pools(r, &mut bad);
    let mut seen = BTreeSet::new();
    let mut pbits = BTreeSet::new();
    for p in &r.poll {
        if !seen.insert(p.name.as_str()) || !pbits.insert(p.bit) {
            bad.push(format!(
                "poll `{}`: name or bit {:#x} declared twice",
                p.name, p.bit
            ));
        }
        if p.bit.count_ones() != 1 {
            bad.push(format!("poll `{}`: {:#x} is not one bit", p.name, p.bit));
        }
    }
    let mc = r.registry.max_contracts;
    if !mc.is_power_of_two() || !(2..=128).contains(&mc) {
        bad.push(format!(
            "max_contracts {mc} is not a power of two in 2..=128"
        ));
    }
    let h = &r.registry;
    if h.handle_contract_bits + h.handle_generation_bits + h.handle_index_bits != 31
        || h.handle_generation_bits == 0
        || h.handle_index_bits == 0
    {
        bad.push("the handle word's contract, generation and index bits fill 31".to_string());
    }
    if u32::from(mc) > 1u32 << h.handle_contract_bits.min(16) {
        bad.push(format!(
            "max_contracts {mc} does not fit the handle's {} contract bits",
            h.handle_contract_bits
        ));
    }
    let mut names = BTreeSet::new();
    let mut ids = BTreeMap::new();
    let mut opcodes: BTreeMap<u32, String> = BTreeMap::new();
    for c in &r.contract {
        if !names.insert(c.module()) {
            bad.push(format!("contract `{}` declared twice", c.name));
        }
        if u16::from(c.id) >= mc {
            bad.push(format!(
                "contract `{}`: id {:#x} is not below max_contracts {mc}",
                c.name, c.id
            ));
        }
        if c.id >= OP_WORD_IDS {
            bad.push(format!(
                "contract `{}`: id {:#x} does not fit an op word's 6-bit grant field",
                c.name, c.id
            ));
        }
        if let Some(o) = ids.insert(c.id, c.name.as_str()) {
            bad.push(format!("contract `{}`: id {:#x} is `{o}`'s", c.name, c.id));
        }
        if let Some(g) = c.grant.as_deref() {
            if g != "none" && !grants.contains(g) {
                bad.push(format!("contract `{}`: unknown grant `{g}`", c.name));
            }
        }
        if c.reach.as_deref().is_some_and(|r| r != "kernel") {
            bad.push(format!(
                "contract `{}`: reach is \"kernel\" or absent",
                c.name
            ));
        }
        if c.workload_served && (!c.module_provided || c.route.as_deref() == Some("edge")) {
            bad.push(format!(
                "contract `{}`: a workload-served contract is module-provided and not an edge",
                c.name
            ));
        }
        match c.route.as_deref() {
            None | Some("class") => {}
            Some("edge") => {
                if !c.module_provided || !c.manifest {
                    bad.push(format!(
                        "contract `{}`: an edge contract is module-provided and named in manifests",
                        c.name
                    ));
                }
            }
            Some(_) => bad.push(format!(
                "contract `{}`: route is \"class\", \"edge\" or absent",
                c.name
            )),
        }
        for a in &c.accepts {
            match r.contract.iter().find(|o| o.name == *a) {
                None => bad.push(format!(
                    "contract `{}`: accepts unknown contract `{a}`",
                    c.name
                )),
                Some(o) if o.name == c.name || o.route.is_some() => bad.push(format!(
                    "contract `{}`: accepts `{a}`, which is itself or not routed by its handle",
                    c.name
                )),
                Some(_) => {}
            }
        }
        let takes_accepted = c.op.iter().any(|o| {
            o.gate
                .as_ref()
                .is_some_and(|g| g.handle.starts_with("accepted"))
        });
        if takes_accepted == c.accepts.is_empty() {
            bad.push(format!(
                "contract `{}`: an op takes an accepted handle exactly when the contract accepts one",
                c.name
            ));
        }
        let mut op_names = BTreeSet::new();
        for op in &c.op {
            if !op_names.insert(op.name.as_str()) {
                bad.push(format!("{}::{} declared twice", c.name, op.name));
            }
            if let Some(r) = op.route.as_deref() {
                if r != "handle" || c.route.as_deref() != Some("class") {
                    bad.push(format!(
                        "{}::{}: an op's route is \"handle\", on a class-routed contract",
                        c.name, op.name
                    ));
                }
            }
            let code = c.opcode(op);
            if let Some(o) = opcodes.insert(code, format!("{}::{}", c.name, op.name)) {
                bad.push(format!(
                    "{}::{}: opcode {code:#06x} is {o}'s",
                    c.name, op.name
                ));
            }
            if let Some(g) = op.grant.as_deref() {
                if g != "none" && !grants.contains(g) {
                    bad.push(format!("{}::{}: unknown grant `{g}`", c.name, op.name));
                }
            }
            if let Some(g) = c.op_grant(op) {
                granted.insert(g);
            }
            if let Some(g) = &op.gate {
                if !HANDLES.iter().any(|(k, _)| *k == g.handle) {
                    bad.push(format!(
                        "{}::{}: unknown gate handle `{}`",
                        c.name, op.name, g.handle
                    ));
                }
                if !ARGS.iter().any(|(k, _)| *k == g.arg) {
                    bad.push(format!(
                        "{}::{}: unknown gate arg `{}`",
                        c.name, op.name, g.arg
                    ));
                }
                if g.max > ARG_MAX {
                    bad.push(format!(
                        "{}::{}: arg max {} is past ARG_MAX {ARG_MAX}; bulk bytes go in `data`",
                        c.name, op.name, g.max
                    ));
                }
                if (g.arg == "none") != (g.max == 0) {
                    bad.push(format!(
                        "{}::{}: an op with no arg has max 0, and only it",
                        c.name, op.name
                    ));
                }
                match (g.data.as_deref(), &g.data_max) {
                    (None | Some("none"), None) => {}
                    (Some(d), Some(m)) if d != "none" && ARGS.iter().any(|(k, _)| *k == d) => {
                        if matches!(m, GateMax::Word(w) if w != "any")
                            || matches!(m, GateMax::Bytes(0))
                        {
                            bad.push(format!(
                                "{}::{}: data max is a non-zero count or \"any\"",
                                c.name, op.name
                            ));
                        }
                    }
                    _ => bad.push(format!(
                        "{}::{}: data is in/out/inout with a data_max, or absent without one",
                        c.name, op.name
                    )),
                }
            } else if op.closes {
                bad.push(format!("{}::{}: closes without a gate", c.name, op.name));
            }
            if op.addr_answer && op.gate.is_none() {
                bad.push(format!(
                    "{}::{}: an address answer still declares its shape",
                    c.name, op.name
                ));
            }
            if op.signals
                && !op
                    .gate
                    .as_ref()
                    .is_some_and(|g| g.handle.ends_with("mints"))
            {
                bad.push(format!(
                    "{}::{}: a signalling op mints the handle it signals",
                    c.name, op.name
                ));
            }
            if op.closes && op.gate.as_ref().is_some_and(|g| g.handle != "minted") {
                bad.push(format!(
                    "{}::{}: a closing op names a minted handle",
                    c.name, op.name
                ));
            }
        }
    }
    for g in &r.grant {
        if !granted.contains(g.name.as_str()) {
            bad.push(format!("grant `{}` is needed by no op", g.name));
        }
    }
    for (i, id) in ids.keys().enumerate() {
        if usize::from(*id) != i {
            bad.push(format!(
                "contract ids are not dense: {i:#x} is unassigned below {id:#x}"
            ));
            break;
        }
    }
    let mut sets = BTreeSet::new();
    for m in &r.msgset {
        if !sets.insert(m.name.as_str()) {
            bad.push(format!("msgset `{}` declared twice", m.name));
        }
        let members: BTreeSet<&str> = m.members.iter().map(String::as_str).collect();
        let mut values: BTreeMap<u8, String> = BTreeMap::new();
        let mut msg_names = BTreeSet::new();
        for msg in &m.msg {
            if !members.contains(msg.surface.as_str()) {
                bad.push(format!(
                    "msgset `{}`: `{}` is not a member",
                    m.name, msg.surface
                ));
            }
            if !msg_names.insert((msg.surface.as_str(), msg.name.as_str())) {
                bad.push(format!("{}::{} declared twice", msg.surface, msg.name));
            }
            if let Some(o) = values.insert(msg.value, format!("{}::{}", msg.surface, msg.name)) {
                bad.push(format!(
                    "msgset `{}`: {}::{} takes {:#04x}, which is {o}'s",
                    m.name, msg.surface, msg.name, msg.value
                ));
            }
        }
        for rg in &m.range {
            if !members.contains(rg.surface.as_str()) {
                bad.push(format!(
                    "msgset `{}`: range for `{}`, which is not a member",
                    m.name, rg.surface
                ));
            }
            if rg.first > rg.last {
                bad.push(format!(
                    "msgset `{}`: `{}` range {:#04x}..={:#04x} is empty",
                    m.name, rg.surface, rg.first, rg.last
                ));
                continue;
            }
            for v in rg.first..=rg.last {
                match m.msg.iter().find(|x| x.value == v) {
                    None => bad.push(format!(
                        "msgset `{}`: `{}` range {:#04x}..={:#04x} is not dense: {v:#04x} is unassigned",
                        m.name, rg.surface, rg.first, rg.last
                    )),
                    Some(x) if x.surface != rg.surface => bad.push(format!(
                        "msgset `{}`: {}::{} takes {v:#04x}, inside `{}`'s range",
                        m.name, x.surface, x.name, rg.surface
                    )),
                    Some(_) => {}
                }
            }
        }
        for msg in &m.msg {
            let owned: Vec<&MsgRange> = m
                .range
                .iter()
                .filter(|rg| rg.surface == msg.surface)
                .collect();
            if !owned.is_empty()
                && !owned
                    .iter()
                    .any(|rg| (rg.first..=rg.last).contains(&msg.value))
            {
                bad.push(format!(
                    "msgset `{}`: {}::{} takes {:#04x}, outside every range `{}` declares",
                    m.name, msg.surface, msg.name, msg.value, msg.surface
                ));
            }
        }
    }
    if bad.is_empty() {
        Ok(())
    } else {
        Err(Error::Config(format!(
            "{REGISTRY_TOML} is invalid:\n  {}",
            bad.join("\n  ")
        )))
    }
}

/// Pool ids are dense in two ranges: kernel pools `1..`, below
/// `module_pool_base`, and module-served pools from it, each under a contract
/// a module may provide. Names are unique across both.
fn validate_pools(r: &Registry, bad: &mut Vec<String>) {
    let base = r.registry.module_pool_base;
    let mut names = BTreeSet::new();
    let mut kernel: Vec<u16> = Vec::new();
    for p in &r.pool {
        if !names.insert(p.name.as_str()) {
            bad.push(format!("pool `{}` declared twice", p.name));
        }
        if p.id == 0 || p.id >= base {
            bad.push(format!(
                "pool `{}`: a kernel pool's id is in 1..{base:#06x}",
                p.name
            ));
        }
        kernel.push(p.id);
    }
    let mut module: Vec<u16> = Vec::new();
    for c in &r.contract {
        for p in &c.pool {
            if !names.insert(p.name.as_str()) {
                bad.push(format!("pool `{}` declared twice", p.name));
            }
            if !c.module_provided {
                bad.push(format!(
                    "pool `{}`: contract `{}` is not module-provided",
                    p.name, c.name
                ));
            }
            if p.id < base {
                bad.push(format!(
                    "pool `{}`: a module-served pool's id is {base:#06x} or above",
                    p.name
                ));
            }
            module.push(p.id);
        }
    }
    kernel.sort_unstable();
    module.sort_unstable();
    let dense = |ids: &[u16], first: u16| {
        ids.iter()
            .enumerate()
            .all(|(i, &id)| usize::from(id) == usize::from(first) + i)
    };
    if !dense(&kernel, 1) {
        bad.push("kernel pool ids are not dense from 1".to_string());
    }
    if !dense(&module, base) {
        bad.push(format!("module pool ids are not dense from {base:#06x}"));
    }
}

/// The `pool` module: every pool id, the two ranges, and the lookups the
/// ledger and the composer share.
fn emit_pools(w: &mut String, r: &Registry) {
    let mut all: Vec<(&Pool, Option<&Contract>)> = r.pool.iter().map(|p| (p, None)).collect();
    for c in &r.contract {
        all.extend(c.pool.iter().map(|p| (p, Some(c))));
    }
    all.sort_by_key(|(p, _)| p.id);
    let module_count = all.iter().filter(|(_, c)| c.is_some()).count();
    let _ = writeln!(
        w,
        "/// Accounted pools: kernel pools `1..=KERNEL_COUNT`, module-served pools\n\
         /// `MODULE_BASE..MODULE_BASE + MODULE_COUNT`, each dense.\n\
         pub mod pool {{"
    );
    for (p, c) in &all {
        if let Some(d) = &p.doc {
            let _ = writeln!(w, "    /// {d}");
        }
        if let Some(c) = c {
            let _ = writeln!(w, "    ///\n    /// Served by `{}` providers.", c.name);
        }
        let _ = writeln!(w, "    pub const {}: u16 = {:#06x};", shout(&p.name), p.id);
    }
    let _ = writeln!(
        w,
        "\n    /// Kernel pools: ids `1..=KERNEL_COUNT`.\n\
         \x20   pub const KERNEL_COUNT: usize = {};\n\
         \x20   /// First module-served pool id.\n\
         \x20   pub const MODULE_BASE: u16 = {:#06x};\n\
         \x20   /// Module-served pools: ids `MODULE_BASE..MODULE_BASE + MODULE_COUNT`.\n\
         \x20   pub const MODULE_COUNT: usize = {module_count};\n",
        r.pool.len(),
        r.registry.module_pool_base
    );
    let _ = writeln!(
        w,
        "    /// Whether a pool's figures are bytes (an envelope entry may be in KiB).\n\
         \x20   pub const fn is_arena(id: u16) -> bool {{\n        matches!(id, {})\n    }}\n",
        {
            let a: Vec<String> = all
                .iter()
                .filter(|(p, _)| p.arena)
                .map(|(p, _)| shout(&p.name))
                .collect();
            if a.is_empty() {
                "0".to_string()
            } else {
                a.join(" | ")
            }
        }
    );
    let _ = writeln!(
        w,
        "    /// The contract whose module providers serve `id`; `None` for a kernel\n\
         \x20   /// pool or an unknown id.\n\
         \x20   pub const fn served_by(id: u16) -> Option<u16> {{\n        match id {{"
    );
    for (p, c) in &all {
        if let Some(c) = c {
            let _ = writeln!(
                w,
                "            {} => Some(super::{}::ID),",
                shout(&p.name),
                c.module()
            );
        }
    }
    let _ = writeln!(w, "            _ => None,\n        }}\n    }}\n");
    let _ = writeln!(
        w,
        "    /// A pool's name as a capacity envelope spells it.\n\
         \x20   pub const fn name(id: u16) -> Option<&'static str> {{\n        match id {{"
    );
    for (p, _) in &all {
        let _ = writeln!(w, "            {} => Some(\"{}\"),", shout(&p.name), p.name);
    }
    let _ = writeln!(w, "            _ => None,\n        }}\n    }}\n");
    let _ = writeln!(
        w,
        "    /// The pool a capacity envelope's name spells.\n\
         \x20   pub fn of_name(name: &str) -> Option<u16> {{\n        match name {{"
    );
    for (p, _) in &all {
        let _ = writeln!(w, "            \"{}\" => Some({}),", p.name, shout(&p.name));
    }
    let _ = writeln!(w, "            _ => None,\n        }}\n    }}\n");
    let _ = writeln!(
        w,
        "    /// Every pool id, kernel pools first, ascending.\n\
         \x20   pub const ALL: [u16; {}] = [{}];\n}}\n",
        all.len(),
        all.iter()
            .map(|(p, _)| shout(&p.name))
            .collect::<Vec<_>>()
            .join(", ")
    );
}

/// The generated file for a valid registry.
pub fn emit(r: &Registry) -> String {
    let mut o = String::new();
    let w = &mut o;
    let _ = writeln!(
        w,
        "// @generated\n\
         // By `fluxor abi-regen` from `registry.toml`. Edit that file and\n\
         // regenerate; never edit this one.\n\
         //\n\
         // Scalars, scalar tables and `match` lookups only: nothing here places\n\
         // an address in a module's `.rodata`.\n"
    );
    let _ = writeln!(
        w,
        "/// Bumped by hand when a meaning changes without a number changing.\n\
         pub const SEMANTIC_EPOCH: u32 = {};",
        r.registry.semantic_epoch
    );
    let _ = writeln!(
        w,
        "/// Contract ids are below this: the width of the first grant word.\n\
         pub const MAX_CONTRACTS: usize = {};",
        r.registry.max_contracts
    );
    let assigned = r.contract.len();
    let _ = writeln!(
        w,
        "/// Contract ids the registry assigns.\npub const CONTRACTS_ASSIGNED: usize = {assigned};\n"
    );

    emit_pools(w, r);

    // Grants.
    let _ = writeln!(
        w,
        "/// Op-level grants (`grants = [..]` in a manifest): the bits of the\n\
         /// second grant word. A contract's own grant is its id's bit in the first.\n\
         pub mod grant {{"
    );
    let mut by_bit: Vec<&Grant> = r.grant.iter().collect();
    by_bit.sort_by_key(|g| g.bit);
    for g in &by_bit {
        if let Some(d) = &g.doc {
            let _ = writeln!(w, "    /// {d}");
        }
        let _ = writeln!(w, "    pub const {}: u8 = {};", shout(&g.name), g.bit);
    }
    let reach: u64 = r
        .grant
        .iter()
        .filter(|g| g.reach.as_deref() == Some("kernel"))
        .fold(0, |m, g| m | (1u64 << g.bit));
    let _ = writeln!(
        w,
        "\n    /// The op-level grants a gated module may not hold.\n\
         \x20   pub const REACH_KERNEL: u64 = {reach:#x};\n"
    );
    let _ = writeln!(
        w,
        "    /// The bit an op-level grant's name stands for.\n\
         \x20   pub fn of_name(name: &str) -> Option<u8> {{\n        match name {{"
    );
    for g in &by_bit {
        let _ = writeln!(w, "            \"{}\" => Some({}),", g.name, shout(&g.name));
    }
    let _ = writeln!(w, "            _ => None,\n        }}\n    }}\n");
    let _ = writeln!(
        w,
        "    /// The name of an op-level grant's bit.\n\
         \x20   pub fn name(bit: u8) -> Option<&'static str> {{\n        match bit {{"
    );
    for g in &by_bit {
        let _ = writeln!(w, "            {} => Some(\"{}\"),", shout(&g.name), g.name);
    }
    let _ = writeln!(w, "            _ => None,\n        }}\n    }}\n}}\n");
    let creach: u64 = r
        .contract
        .iter()
        .filter(|c| c.reach.as_deref() == Some("kernel"))
        .fold(0, |m, c| m | (1u64 << c.id));
    let _ = writeln!(
        w,
        "/// The contracts whose own grant a gated module may not hold.\n\
         pub const CONTRACT_REACH_KERNEL: u64 = {creach:#x};\n"
    );

    // Entry points.
    let _ = writeln!(
        w,
        "/// The functions the kernel calls in a module, by the FNV-1a hash of\n\
         /// their names: a module exports these and nothing else.\npub mod entry_point {{"
    );
    for e in &r.entry_point {
        if let Some(d) = &e.doc {
            let _ = writeln!(w, "    /// {d}");
        }
        let _ = writeln!(
            w,
            "    pub const {}: u32 = {:#010x};",
            shout(&e.name),
            fluxor_abi::wire::fnv1a32(e.name.as_bytes())
        );
    }
    let _ = writeln!(w, "\n    /// Every entry point, by name.");
    let _ = writeln!(
        w,
        "    pub const NAMES: [&str; {}] = [",
        r.entry_point.len()
    );
    for e in &r.entry_point {
        let _ = writeln!(w, "        \"{}\",", e.name);
    }
    let _ = writeln!(w, "    ];");
    let _ = writeln!(w, "    /// The entry points every module defines.");
    let req: Vec<&EntryPoint> = r.entry_point.iter().filter(|e| e.required).collect();
    let _ = writeln!(w, "    pub const REQUIRED: [&str; {}] = [", req.len());
    for e in req {
        let _ = writeln!(w, "        \"{}\",", e.name);
    }
    let _ = writeln!(w, "    ];\n}}\n");

    // Errno and poll.
    let _ = writeln!(w, "/// Negative return values.\npub mod errno {{");
    for e in &r.errno {
        let _ = writeln!(w, "    pub const {}: i32 = {};", e.name, e.value);
    }
    let _ = writeln!(
        w,
        "}}\n\n/// Readiness bits `HANDLE_POLL` answers.\npub mod poll {{"
    );
    for p in &r.poll {
        let _ = writeln!(w, "    pub const {}: u32 = {:#04x};", p.name, p.bit);
    }
    let _ = writeln!(w, "}}\n");

    // One module per contract.
    for c in &r.contract {
        let _ = writeln!(w, "pub mod {} {{", c.module());
        let _ = writeln!(w, "    pub const ID: u16 = {:#06x};", c.id);
        for op in &c.op {
            let _ = writeln!(w, "    pub const {}: u32 = {:#06x};", op.name, c.opcode(op));
        }
        let _ = writeln!(w, "}}\n");
    }

    // Contract lookups.
    let _ = writeln!(
        w,
        "/// The contract a manifest names (`requires_contract`, `provides`).\n\
         pub fn contract_of_name(name: &str) -> Option<u16> {{\n    match name {{"
    );
    for c in r.contract.iter().filter(|c| c.manifest) {
        let _ = writeln!(w, "        \"{}\" => Some({:#06x}),", c.name, c.id);
    }
    let _ = writeln!(w, "        _ => None,\n    }}\n}}\n");
    let _ = writeln!(
        w,
        "/// The contract a registry name stands for, whether or not a manifest\n\
         /// may claim it: a manifest's `grants` may name any contract.\n\
         pub fn contract_id(name: &str) -> Option<u16> {{\n    match name {{"
    );
    for c in &r.contract {
        let _ = writeln!(w, "        \"{}\" => Some({:#06x}),", c.name, c.id);
    }
    let _ = writeln!(w, "        _ => None,\n    }}\n}}\n");
    let _ = writeln!(
        w,
        "/// The registry name of a contract id.\n\
         pub fn contract_name(id: u16) -> Option<&'static str> {{\n    match id {{"
    );
    let mut by_id: Vec<&Contract> = r.contract.iter().collect();
    by_id.sort_by_key(|c| c.id);
    for c in &by_id {
        let _ = writeln!(w, "        {:#06x} => Some(\"{}\"),", c.id, c.name);
    }
    let _ = writeln!(w, "        _ => None,\n    }}\n}}\n");
    let _ = writeln!(
        w,
        "/// Whether a module may serve the contract as a provider\n\
         /// (`provider_contracts`); the kernel registers a module for no other.\n\
         pub fn module_providable(id: u16) -> bool {{\n    matches!(\n        id,"
    );
    let providable: Vec<String> = by_id
        .iter()
        .filter(|c| c.module_provided)
        .map(|c| format!("{:#06x}", c.id))
        .collect();
    let _ = writeln!(
        w,
        "        {}\n    )\n}}\n",
        if providable.is_empty() {
            "_ if false".to_string()
        } else {
            providable.join(" | ")
        }
    );
    let _ = writeln!(
        w,
        "/// Whether a node-owned module may serve the contract to every workload\n\
         /// through a workload-scoped layer; the kernel registers one of no other.\n\
         pub fn workload_servable(id: u16) -> bool {{\n    matches!(\n        id,"
    );
    let served: Vec<String> = by_id
        .iter()
        .filter(|c| c.workload_served)
        .map(|c| format!("{:#06x}", c.id))
        .collect();
    let _ = writeln!(
        w,
        "        {}\n    )\n}}\n",
        if served.is_empty() {
            "_ if false".to_string()
        } else {
            served.join(" | ")
        }
    );
    let manifest: Vec<&Contract> = r.contract.iter().filter(|c| c.manifest).collect();
    let _ = writeln!(
        w,
        "/// How many contracts a manifest may name.\npub const MANIFEST_CONTRACTS: usize = {};\n",
        manifest.len()
    );
    let _ = writeln!(
        w,
        "/// The `i`th contract a manifest may name, in registry order.\n\
         pub fn manifest_contract(i: usize) -> Option<&'static str> {{\n    match i {{"
    );
    for (i, c) in manifest.iter().enumerate() {
        let _ = writeln!(w, "        {i} => Some(\"{}\"),", c.name);
    }
    let _ = writeln!(w, "        _ => None,\n    }}\n}}\n");

    let classes: Vec<String> = r
        .contract
        .iter()
        .filter(|c| c.route.as_deref() == Some("class"))
        .map(|c| format!("{:#04x}", c.id))
        .collect();
    let by_handle: Vec<String> = r
        .contract
        .iter()
        .flat_map(|c| c.op.iter().map(move |o| (c, o)))
        .filter(|(_, o)| o.route.as_deref() == Some("handle"))
        .map(|(c, o)| format!("{:#06x}", c.opcode(o)))
        .collect();
    let _ = writeln!(
        w,
        "/// Whether an opcode goes to the kernel by its class ahead of any\n\
         /// handle: every op of a class-routed contract except those the\n\
         /// registry routes to the handle's own provider.\n\
         pub fn op_routes_to_kernel(op: u32) -> bool {{\n    \
         matches!((op >> 8) & 0xff, {}){}\n}}\n",
        classes.join(" | "),
        if by_handle.is_empty() {
            String::new()
        } else {
            format!(" && !matches!(op, {})", by_handle.join(" | "))
        }
    );

    let _ = writeln!(
        w,
        "/// Whether an opcode class byte belongs to the registry: ids are dense.\n\
         pub fn class_registered(class: u32) -> bool {{\n    (class as usize) < CONTRACTS_ASSIGNED\n}}\n"
    );
    let edge: Vec<String> = r
        .contract
        .iter()
        .filter(|c| c.route.as_deref() == Some("edge"))
        .map(|c| format!("{:#06x}", c.id))
        .collect();
    let _ = writeln!(
        w,
        "/// Whether a contract is served across a graph edge: by the module at\n\
         /// the other end of the caller's port, through a handle bound to it.\n\
         pub fn contract_is_edge(id: u16) -> bool {{\n    matches!(id, {})\n}}\n",
        if edge.is_empty() {
            "_ if false".to_string()
        } else {
            edge.join(" | ")
        }
    );

    let accepted: Vec<String> = r
        .contract
        .iter()
        .flat_map(|c| {
            c.accepts.iter().filter_map(move |a| {
                r.contract
                    .iter()
                    .find(|o| o.name == *a)
                    .map(|o| format!("({:#06x}, {:#06x})", c.id, o.id))
            })
        })
        .collect();
    let _ = writeln!(
        w,
        "/// Whether an op of contract `class` takes a handle of contract `of`\n\
         /// in its handle slot (`accepts`): the kernel resolves it as a handle\n\
         /// of `of`, for its owner, and hands the provider what it calls it.\n\
         pub fn handle_accepted(class: u16, of: u16) -> bool {{\n    matches!((class, of), {})\n}}\n",
        if accepted.is_empty() {
            "_ if false".to_string()
        } else {
            accepted.join(" | ")
        }
    );

    // The handle word.
    let (cb, gb, ib) = (
        r.registry.handle_contract_bits,
        r.registry.handle_generation_bits,
        r.registry.handle_index_bits,
    );
    let _ = writeln!(
        w,
        "/// The handle word: bit 31 clear (a negative value is an errno), then\n\
         /// the contract, the generation and the index. The kernel mints every\n\
         /// handle a module holds; a provider sees only its own index.\n\
         pub mod handle {{\n\
         \x20   pub const CONTRACT_BITS: u32 = {cb};\n\
         \x20   pub const GEN_BITS: u32 = {gb};\n\
         \x20   pub const INDEX_BITS: u32 = {ib};\n\
         \x20   pub const GEN_SHIFT: u32 = INDEX_BITS;\n\
         \x20   pub const CONTRACT_SHIFT: u32 = INDEX_BITS + GEN_BITS;\n\
         \x20   pub const CONTRACT_MASK: u16 = (1 << CONTRACT_BITS) - 1;\n\
         \x20   pub const GEN_MASK: u16 = (1 << GEN_BITS) - 1;\n\
         \x20   pub const INDEX_MASK: u32 = (1 << INDEX_BITS) - 1;\n\
         \x20   /// Slots a table whose index a handle names may hold.\n\
         \x20   pub const INDEX_LIMIT: usize = 1 << INDEX_BITS;\n\n\
         \x20   /// The handle naming slot `index` of `contract`'s table at `generation`;\n\
         \x20   /// fields wider than theirs are truncated.\n\
         \x20   pub const fn encode(contract: u16, generation: u16, index: u32) -> i32 {{\n\
         \x20       ((((contract & CONTRACT_MASK) as u32) << CONTRACT_SHIFT)\n\
         \x20           | (((generation & GEN_MASK) as u32) << GEN_SHIFT)\n\
         \x20           | (index & INDEX_MASK)) as i32\n    }}\n\n\
         \x20   /// `(contract, generation, index)` of a handle; `None` for a negative\n\
         \x20   /// value, which is an errno.\n\
         \x20   pub const fn decode(h: i32) -> Option<(u16, u16, u32)> {{\n\
         \x20       if h < 0 {{\n            return None;\n        }}\n\
         \x20       let h = h as u32;\n\
         \x20       Some((\n\
         \x20           ((h >> CONTRACT_SHIFT) as u16) & CONTRACT_MASK,\n\
         \x20           ((h >> GEN_SHIFT) as u16) & GEN_MASK,\n\
         \x20           h & INDEX_MASK,\n\
         \x20       ))\n    }}\n\n\
         \x20   /// The contract a handle names, if it is one.\n\
         \x20   pub const fn contract_of(h: i32) -> Option<u16> {{\n\
         \x20       match decode(h) {{\n            Some((c, _, _)) => Some(c),\n            None => None,\n        }}\n    }}\n}}\n"
    );

    // Channel message types.
    if !r.msgset.is_empty() {
        let _ = writeln!(
            w,
            "/// Channel message types, one module per surface.\npub mod msg {{"
        );
        let mut surfaces: BTreeMap<&str, Vec<&Msg>> = BTreeMap::new();
        for m in &r.msgset {
            for s in &m.members {
                surfaces.entry(s.as_str()).or_default();
            }
            for msg in &m.msg {
                surfaces.entry(msg.surface.as_str()).or_default().push(msg);
            }
        }
        for (surface, msgs) in &surfaces {
            let _ = writeln!(w, "    pub mod {surface} {{");
            for m in msgs {
                let _ = writeln!(w, "        pub const {}: u8 = {:#04x};", m.name, m.value);
            }
            let ranges: Vec<(u8, u8)> = r
                .msgset
                .iter()
                .flat_map(|m| m.range.iter())
                .filter(|rg| rg.surface == *surface)
                .map(|rg| (rg.first, rg.last))
                .collect();
            if !ranges.is_empty() {
                // Lookups, never a slice: a table of tuples is data a PIC
                // module's `.rodata` would have to hold by address.
                let _ = writeln!(
                    w,
                    "        /// Value ranges this surface owns, each filled densely.\n        pub const RANGE_COUNT: usize = {};",
                    ranges.len()
                );
                let _ = writeln!(
                    w,
                    "        /// The `i`th range this surface owns, `(first, last)`.\n        pub const fn range(i: usize) -> Option<(u8, u8)> {{\n            match i {{"
                );
                for (i, (a, b)) in ranges.iter().enumerate() {
                    let _ = writeln!(w, "                {i} => Some(({a:#04x}, {b:#04x})),");
                }
                let _ = writeln!(w, "                _ => None,\n            }}\n        }}");
                let arms: Vec<String> = ranges
                    .iter()
                    .map(|(a, b)| format!("{a:#04x}..={b:#04x}"))
                    .collect();
                let _ = writeln!(
                    w,
                    "        /// Whether this surface owns message type `v`.\n        pub const fn owns(v: u8) -> bool {{\n            matches!(v, {})\n        }}",
                    arms.join(" | ")
                );
            }
            let _ = writeln!(w, "    }}");
        }
        let _ = writeln!(w, "}}\n");
    }

    // Grant and admission per opcode.
    let mut ops: Vec<(u32, &Contract, &Op)> = Vec::new();
    for c in &r.contract {
        for op in &c.op {
            ops.push((c.opcode(op), c, op));
        }
    }
    ops.sort_by_key(|(code, _, _)| *code);
    let _ = writeln!(
        w,
        "/// What calling an op needs.\n\
         #[derive(Clone, Copy, PartialEq, Eq, Debug)]\n\
         pub enum OpGrant {{\n\
         \x20   /// Nothing: every module may call it.\n    Free,\n\
         \x20   /// The contract's own grant: its id's bit in the first word.\n    Contract(u16),\n\
         \x20   /// An op-level grant: its bit in the second word.\n    Grant(u8),\n}}\n"
    );
    // The per-op tables: each class's registered low bytes ascending in
    // `OP_LOW`, an op's position there its index in `OP_WORD`.
    // The grant field of an `op_word`: 0x00 nothing, 0x40 | id the
    // contract's bit, 0x80 | bit an op-level grant (see the emitted
    // `op_word` module).
    let grant_wire = |g: Option<&str>, id: u8| -> u16 {
        match g {
            None => 0x40 | u16::from(id),
            Some("none") => 0x00,
            Some(g) => {
                let bit = r.grant.iter().find(|x| x.name == g).map_or(0, |x| x.bit);
                0x80 | u16::from(bit)
            }
        }
    };
    let mut class_rows = Vec::new();
    let mut lows = Vec::new();
    let mut words = Vec::new();
    for c in &by_id {
        let mut mine: Vec<&Op> = c.op.iter().collect();
        mine.sort_by_key(|o| o.op);
        class_rows.push(format!("({}, {})", lows.len(), mine.len()));
        for op in mine {
            lows.push(format!("{:#04x}", op.op));
            let handle = match &op.gate {
                Some(g) => HANDLES
                    .iter()
                    .position(|(k, _)| *k == g.handle)
                    .unwrap_or(0),
                None => 0xF,
            };
            let mut word = grant_wire(c.op_grant(op), c.id) | ((handle as u16) << 8);
            if op.admission {
                word |= 1 << 12;
            }
            if op.gate.is_some() && op.closes {
                word |= 1 << 13;
            }
            if op.gate.is_some() && op.signals {
                word |= 1 << 14;
            }
            words.push(format!("{word:#06x}"));
        }
    }
    let _ = writeln!(
        w,
        "/// Each class's registered ops: `OP_CLASS[class] = (first, count)` names\n\
         /// `OP_LOW[first..first + count]`, their low bytes ascending. An op's\n\
         /// position in `OP_LOW` is its index in [`OP_WORD`].\n\
         pub const OP_CLASS: OpClassTable = [{}];\n\n\
         /// Ops the registry lists.\n\
         pub const OP_COUNT: usize = {};\n\n\
         /// Every op's low byte, by class (see [`OP_CLASS`]).\n\
         pub const OP_LOW: OpLowTable = [{}];\n\n\
         /// The shape of [`OP_CLASS`], for a copy of it.\n\
         pub type OpClassTable = [(u16, u8); CONTRACTS_ASSIGNED];\n\n\
         /// The shape of [`OP_LOW`], for a copy of it.\n\
         pub type OpLowTable = [u8; OP_COUNT];\n\n\
         /// Every op's grant, handle use and flags in one word (see [`op_word`]).\n\
         pub const OP_WORD: [u16; OP_COUNT] = [{}];\n",
        class_rows.join(", "),
        lows.len(),
        lows.join(", "),
        words.join(", ")
    );
    let contract_words: Vec<String> = by_id
        .iter()
        .map(|c| format!("{:#06x}", grant_wire(c.grant.as_deref(), c.id)))
        .collect();
    let _ = writeln!(
        w,
        "/// What each contract's ops need unless an op says otherwise, as an\n\
         /// [`op_word`] grant.\n\
         pub const CONTRACT_GRANT: [u16; CONTRACTS_ASSIGNED] = [{}];\n",
        contract_words.join(", ")
    );
    let handle_arms: Vec<String> = HANDLES
        .iter()
        .enumerate()
        .map(|(i, (_, v))| format!("            {i} => Some(HandleUse::{v}),"))
        .collect();
    let _ = writeln!(
        w,
        "/// The fields of an [`OP_WORD`] entry.\n\
         pub mod op_word {{\n\
         \x20   use super::{{gate::HandleUse, OpGrant}};\n\n\
         \x20   /// Bits 6..8: whose grant. Nothing.\n    pub const FREE: u16 = 0x00;\n\
         \x20   /// The contract's own bit; bits 0..6 hold the id.\n    pub const CONTRACT: u16 = 0x40;\n\
         \x20   /// An op-level grant; bits 0..6 hold its bit.\n    pub const GRANT: u16 = 0x80;\n\
         \x20   /// Bits 8..12: the gate rule's handle use, [`NO_RULE`] without one.\n\
         \x20   pub const NO_RULE: u16 = 0xF;\n\
         \x20   /// The op waits on the owner admission gate.\n    pub const ADMITS: u16 = 1 << 12;\n\
         \x20   /// The op's gate rule releases the handle it names.\n    pub const CLOSES: u16 = 1 << 13;\n\
         \x20   /// The handle the op's gate rule mints signals its minter.\n    pub const SIGNALS: u16 = 1 << 14;\n\n\
         \x20   // Ids are dense, so this bounds every id below the grant field's 64.\n\
         \x20   const _: () = assert!(super::CONTRACTS_ASSIGNED <= 64);\n\n\
         \x20   /// The grant a word names.\n\
         \x20   #[inline(always)]\n\
         \x20   pub const fn grant(w: u16) -> OpGrant {{\n\
         \x20       match w & 0xC0 {{\n\
         \x20           FREE => OpGrant::Free,\n\
         \x20           CONTRACT => OpGrant::Contract(w & 0x3F),\n\
         \x20           _ => OpGrant::Grant((w & 0x3F) as u8),\n\
         \x20       }}\n\
         \x20   }}\n\n\
         \x20   /// The handle use of the op's gate rule, `None` without one.\n\
         \x20   #[inline(always)]\n\
         \x20   pub const fn handle(w: u16) -> Option<HandleUse> {{\n\
         \x20       match (w >> 8) & 0xF {{\n{}\n            _ => None,\n        }}\n\
         \x20   }}\n}}\n",
        handle_arms.join("\n")
    );
    let _ = writeln!(
        w,
        "/// `op`'s index in [`OP_WORD`] under the tables `classes` and `lows`,\n\
         /// laid out as [`OP_CLASS`] and [`OP_LOW`] (a caller may hold copies of\n\
         /// its own), or `None` when the registry does not list it. A class\n\
         /// holds at most a few dozen ops, so the search is a handful of steps.\n\
         #[inline(always)]\n\
         pub fn op_index_in(classes: &OpClassTable, lows: &OpLowTable, op: u32) -> Option<usize> {{\n\
         \x20   if op > 0xFFFF {{\n        return None;\n    }}\n\
         \x20   let &(first, count) = classes.get((op >> 8) as usize)?;\n\
         \x20   let low = op as u8;\n\
         \x20   let (mut lo, mut hi) = (first as usize, first as usize + count as usize);\n\
         \x20   while lo < hi {{\n\
         \x20       let mid = lo + (hi - lo) / 2;\n\
         \x20       let v = *lows.get(mid)?;\n\
         \x20       if v == low {{\n            return Some(mid);\n        }}\n\
         \x20       if v < low {{\n            lo = mid + 1;\n        }} else {{\n            hi = mid;\n        }}\n\
         \x20   }}\n\
         \x20   None\n}}\n\n\
         /// `op`'s index in [`OP_WORD`], or `None` when the registry does not\n\
         /// list it: an op the registry does not list does not exist.\n\
         #[inline]\n\
         pub fn op_index(op: u32) -> Option<usize> {{\n    op_index_in(&OP_CLASS, &OP_LOW, op)\n}}\n\n\
         /// `op`'s [`OP_WORD`] entry.\n\
         #[inline]\n\
         pub fn op_word_of(op: u32) -> Option<u16> {{\n    op_index(op).map(|i| OP_WORD[i])\n}}\n\n\
         /// The grant `op` needs, or `None` when the registry does not list it.\n\
         pub fn op_grant(op: u32) -> Option<OpGrant> {{\n    op_word_of(op).map(op_word::grant)\n}}\n\n\
         /// What a contract's ops need unless an op says otherwise, or `None`\n\
         /// for an id the registry does not assign.\n\
         pub fn contract_grant(id: u16) -> Option<OpGrant> {{\n\
         \x20   CONTRACT_GRANT.get(id as usize).map(|&w| op_word::grant(w))\n}}\n\n\
         /// Whether an opcode creates work or a held resource, and so waits on\n\
         /// the owner admission gate.\n\
         pub fn op_admits(op: u32) -> bool {{\n\
         \x20   op_word_of(op).is_some_and(|w| w & op_word::ADMITS != 0)\n}}\n"
    );

    // Gateway rules.
    let _ = writeln!(
        w,
        "/// The shape of every call a module may make, and what the gateway serves\n\
         /// a gated module.\npub mod gate {{\n\
         \x20   /// Longest `arg` record any op takes.\n\
         \x20   pub const ARG_MAX: usize = {ARG_MAX};\n\n\
         \x20   /// What a rule lets the caller name as the handle.\n\
         \x20   #[derive(Clone, Copy, PartialEq, Eq, Debug)]\n    pub enum HandleUse {{"
    );
    for (_, v) in HANDLES {
        let _ = writeln!(w, "        {v},");
    }
    let _ = writeln!(
        w,
        "    }}\n\n    /// Which way a buffer moves.\n\
         \x20   #[derive(Clone, Copy, PartialEq, Eq, Debug)]\n    pub enum Dir {{"
    );
    for (_, v) in ARGS {
        let _ = writeln!(w, "        {v},");
    }
    let _ = writeln!(
        w,
        "    }}\n\n    /// How long the `data` span may be.\n\
         \x20   #[derive(Clone, Copy, PartialEq, Eq, Debug)]\n    pub enum Bound {{\n\
         \x20       /// At most this many bytes.\n        Bytes(usize),\n\
         \x20       /// Bounded by the caller's own region alone.\n        Any,\n    }}\n"
    );
    let _ = writeln!(
        w,
        "    /// One opcode's shape.\n\
         \x20   #[derive(Clone, Copy, PartialEq, Eq, Debug)]\n    pub struct OpRule {{\n\
         \x20       pub handle: HandleUse,\n\
         \x20       /// Which way the flat `arg` record moves.\n        pub arg: Dir,\n\
         \x20       /// Most bytes `arg` holds (at most `ARG_MAX`).\n        pub arg_max: usize,\n\
         \x20       /// Which way the bulk `data` span moves.\n        pub data: Dir,\n\
         \x20       pub data_max: Bound,\n\
         \x20       /// The op releases the handle it names.\n        pub closes: bool,\n\
         \x20       /// The op answers a kernel-granted address: never served gated.\n\
         \x20       pub addr_answer: bool,\n\
         \x20       /// The handle the op mints signals its minter through a doorbell.\n\
         \x20       pub signals: bool,\n    }}\n"
    );
    let _ = writeln!(
        w,
        "    /// The shape of `op`, if the registry declares one.\n\
         \x20   pub fn op_rule(op: u32) -> Option<OpRule> {{\n        match op {{"
    );
    let dir_of = |k: &str| {
        ARGS.iter()
            .find(|(n, _)| *n == k)
            .map(|(_, v)| *v)
            .unwrap_or("None")
    };
    for (code, _, op) in &ops {
        let Some(g) = &op.gate else { continue };
        let h = HANDLES
            .iter()
            .find(|(k, _)| *k == g.handle)
            .map(|(_, v)| *v)
            .unwrap_or("Global");
        let d = dir_of(&g.arg);
        let dd = dir_of(g.data.as_deref().unwrap_or("none"));
        let b = match &g.data_max {
            Some(GateMax::Bytes(n)) => format!("Bound::Bytes({n})"),
            Some(GateMax::Word(_)) => "Bound::Any".to_string(),
            None => "Bound::Bytes(0)".to_string(),
        };
        let _ = writeln!(
            w,
            "            {code:#06x} => Some(OpRule {{ handle: HandleUse::{h}, arg: Dir::{d}, arg_max: {}, data: Dir::{dd}, data_max: {b}, closes: {}, addr_answer: {}, signals: {} }}),",
            g.max, op.closes, op.addr_answer, op.signals
        );
    }
    let _ = writeln!(w, "            _ => None,\n        }}\n    }}\n");
    let _ = writeln!(
        w,
        "    /// The bytes a `provider_query` key served to gated modules writes.\n\
         \x20   pub fn query_max(key: u32) -> Option<usize> {{\n        match key {{"
    );
    for (code, _, op) in &ops {
        if let Some(q) = op.query {
            let _ = writeln!(w, "            {code:#06x} => Some({q}),");
        }
    }
    let _ = writeln!(w, "            _ => None,\n        }}\n    }}\n}}");
    o
}

/// Load, validate and emit the registry under `repo`.
pub fn generate(repo: &Path) -> Result<String> {
    let path = repo.join(REGISTRY_TOML);
    let text = std::fs::read_to_string(&path)
        .map_err(|e| Error::Config(format!("{}: {e}", path.display())))?;
    let r = parse(&text)?;
    validate(&r)?;
    rustfmt(&emit(&r))
}

/// Generated source as `rustfmt` lays it out, so the file passes the module
/// fmt-check unchanged.
pub fn rustfmt(src: &str) -> Result<String> {
    use std::io::Write as _;
    use std::process::{Command, Stdio};
    let mut child = Command::new("rustfmt")
        .args(["--edition", "2021", "--emit", "stdout"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| Error::Config(format!("rustfmt: {e}")))?;
    child
        .stdin
        .take()
        .ok_or_else(|| Error::Config("rustfmt: no stdin".into()))?
        .write_all(src.as_bytes())
        .map_err(|e| Error::Config(format!("rustfmt: {e}")))?;
    let out = child
        .wait_with_output()
        .map_err(|e| Error::Config(format!("rustfmt: {e}")))?;
    if !out.status.success() {
        return Err(Error::Config(format!(
            "rustfmt refused the generated source: {}",
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    String::from_utf8(out.stdout).map_err(|e| Error::Config(format!("rustfmt: {e}")))
}

/// The generated file's path under `repo`.
pub fn gen_path(repo: &Path) -> PathBuf {
    repo.join(REGISTRY_GEN)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registry() -> String {
        std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("..")
                .join(REGISTRY_TOML),
        )
        .unwrap()
    }

    #[test]
    fn the_registry_is_valid() {
        validate(&parse(&registry()).unwrap()).unwrap();
    }

    /// The generated per-op tables answer every opcode as the TOML declares
    /// it: each listed op's grant, admission, gate handle use and rule flags,
    /// and `None` for every other value of the 16-bit opcode space and past it.
    #[test]
    fn the_op_tables_answer_every_opcode_as_the_toml_declares() {
        use fluxor_abi::registry::{self as gen, gate, op_word, OpGrant};
        let r = parse(&registry()).unwrap();
        let grant_of = |g: Option<&str>, id: u8| match g {
            None => OpGrant::Contract(u16::from(id)),
            Some("none") => OpGrant::Free,
            Some(name) => OpGrant::Grant(r.grant.iter().find(|x| x.name == name).unwrap().bit),
        };
        let mut listed = std::collections::BTreeMap::new();
        for c in &r.contract {
            assert_eq!(
                gen::contract_grant(u16::from(c.id)),
                Some(grant_of(c.grant.as_deref(), c.id)),
                "contract {}",
                c.name
            );
            for op in &c.op {
                listed.insert(c.opcode(op), (c, op));
            }
        }
        for code in 0..=0x1_0000u32 {
            let word = gen::op_word_of(code);
            let Some((c, op)) = listed.get(&code) else {
                assert_eq!(word, None, "{code:#06x} is not listed");
                assert_eq!(gen::op_grant(code), None);
                assert!(!gen::op_admits(code));
                continue;
            };
            let w = word.unwrap_or_else(|| panic!("{code:#06x} is listed"));
            assert_eq!(gen::op_grant(code), Some(grant_of(c.op_grant(op), c.id)));
            assert_eq!(gen::op_admits(code), op.admission, "{code:#06x}");
            let rule = gate::op_rule(code);
            assert_eq!(op_word::handle(w), rule.map(|r| r.handle), "{code:#06x}");
            assert_eq!(w & op_word::CLOSES != 0, rule.is_some_and(|r| r.closes));
            assert_eq!(w & op_word::SIGNALS != 0, rule.is_some_and(|r| r.signals));
        }
        assert_eq!(gen::op_word_of(u32::MAX), None);
        assert_eq!(gen::OP_COUNT, listed.len());
    }

    /// A contract takes another's handle in its handle slot only through a
    /// declared `accepts`, of a contract routed by its handles, and declares
    /// one only with an op that takes it; the relation reaches the kernel.
    #[test]
    fn an_accepted_handle_is_declared_on_both_sides() {
        let text = registry();
        let r = parse(&text).unwrap();
        let hp = r
            .contract
            .iter()
            .find(|c| c.name == "host_process")
            .unwrap();
        let wl = r.contract.iter().find(|c| c.name == "workload").unwrap();
        let out = emit(&r);
        assert!(
            out.contains(&format!(
                "matches!((class, of), ({:#06x}, {:#06x}))",
                hp.id, wl.id
            )),
            "host_process accepts workload handles"
        );
        for (from, to, why) in [
            (
                "accepts = [\"workload\"]\n",
                "",
                "an accepted op with no accepts",
            ),
            (
                "accepts = [\"workload\"]\n",
                "accepts = [\"nope\"]\n",
                "an unknown contract",
            ),
            (
                "accepts = [\"workload\"]\n",
                "accepts = [\"host_process\"]\n",
                "itself",
            ),
            (
                "accepts = [\"workload\"]\n",
                "accepts = [\"counters\"]\n",
                "a class-routed contract",
            ),
        ] {
            let bad = text.replacen(from, to, 1);
            assert_ne!(bad, text);
            assert!(validate(&parse(&bad).unwrap()).is_err(), "{why} is refused");
        }
        let unused = text
            .replace("handle = \"accepted_mints\"", "handle = \"mints\"")
            .replace("handle = \"accepted\"", "handle = \"global\"");
        assert!(
            validate(&parse(&unused).unwrap()).is_err(),
            "an accepts no op takes is refused"
        );
    }

    /// A surface that declares ranges holds every value inside them, fills
    /// each one, and no other surface's value falls inside them.
    #[test]
    fn a_msgset_range_is_owned_and_dense() {
        let text = registry();
        let hole = text.replacen(
            "  [[msgset.msg]]\n  surface = \"stream_retx\"\n  name = \"MSG_RETX_REQUEST\"\n  value = 0xD1\n",
            "",
            1,
        );
        assert_ne!(hole, text);
        let e = validate(&parse(&hole).unwrap()).unwrap_err().to_string();
        assert!(e.contains("not dense") && e.contains("0xd1"), "{e}");

        let outside = text.replacen(
            "name = \"MSG_RETX_REQUEST\"\n  value = 0xD1",
            "name = \"MSG_RETX_REQUEST\"\n  value = 0xD7",
            1,
        );
        let e = validate(&parse(&outside).unwrap()).unwrap_err().to_string();
        assert!(e.contains("outside every range"), "{e}");

        let foreign = text.replacen(
            "  [[msgset.msg]]\n  surface = \"stream_trace\"",
            "  [[msgset.msg]]\n  surface = \"mux\"\n  name = \"MSG_INTRUDER\"\n  value = 0xD5\n\n  [[msgset.msg]]\n  surface = \"stream_trace\"",
            1,
        );
        let e = validate(&parse(&foreign).unwrap()).unwrap_err().to_string();
        assert!(e.contains("MSG_INTRUDER"), "{e}");
    }
}
