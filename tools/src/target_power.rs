//! A target's `[power]` section: its islands, clocks and sleep states read
//! into the ladder types of `fluxor_contracts::power` and held to that
//! module's `validate`.
//!
//! The kernel's build script mounts this file (`#[path]`) to emit the ladder
//! it compiles in, and the tools check every target of the catalog with it,
//! so the two read one schema by one reader. It depends on `toml` and
//! `fluxor_contracts` alone, and reports a refusal as text naming the file,
//! the table and the field.
//!
//! A silicon or host description states the whole ladder:
//!
//! ```toml
//! [power]
//! islands = ["timer", "gpio", ...]
//! wake_kinds = ["interrupt"]
//! wait_set_max = 62                 # where the wait set's size is fixed
//! run_ua = 15500                    # supply current while running, where known
//!
//! [[power.clocks]]
//! name = "timer0"
//! island = "timer"
//! resolution_us = 1
//! drift_ppm = 100
//! alarm_step_us = 1
//! alarm_max_us = 4294967295
//! provenance = "datasheet"
//!
//! [[power.states]]                  # shallowest first
//! name = "..."
//! scope = "core"                    # or "chip"
//! stops = []
//! wakes_from = ["timer", "gpio"]
//! resume = "in_place"               # or "reentry", "reboot" (+ retains)
//! clock = "timer0"                  # absent: no clock keeps counting
//! entry_us = 0
//! exit_us = 1
//! abortable_entry = true
//! current_ua = 0                    # optional
//! wake_slots = 4                    # optional: event wakes it arms at once
//! break_even_us = 0                 # not on state 0; see below
//! provenance = "estimate"           # "measured" names its `scenario`
//! ```
//!
//! A state's break-even is derived from energy where its current, the
//! previous state's and `run_ua` are stated: entering and leaving it takes
//! `entry_us + exit_us` at the running current, and each microsecond in it
//! saves the difference to the previous state's current, so it pays back
//! after `(entry + exit) × (run − current) / (previous − current)`, never
//! sooner than entry + exit and never sooner than the previous state. Where
//! a current is not known, `break_even_us` may be stated, and defaults to
//! entry + exit.
//!
//! A target whose reboot states keep memory states where that memory is,
//! and, where its kernel pool spans two of those islands, the pool's two
//! zones (`graph::plan::PoolZone`): the retained zone, then the cold zone
//! directly above it.
//!
//! ```toml
//! [[power.memory]]
//! island = "sram0"
//! base = 0x20000000
//! len = 0x40000
//! provenance = "datasheet"
//!
//! [[power.pool_zones]]
//! retention = "retained"            # then one "cold"
//! island = "sram0"
//! base = 0x2002A000
//! len = 0x16000
//! ```
//!
//! A silicon or host also maps each class of hardware handle the kernel
//! tracks, and each kernel service, to the islands it needs while held and
//! the islands its armed events sit on (`[[power.blocks]]`):
//!
//! ```toml
//! [[power.blocks]]
//! class = "gpio"                    # a contract, `<contract>.<family>`, a grant, or a service
//! needs = []
//! wakes = ["gpio"]
//! provenance = "datasheet"
//!
//! [[power.blocks]]
//! class = "console.usb"             # a kernel service (`power::SERVICES`)
//! needs = ["clk_usb", "pll_usb", "xosc"]
//! wakes = ["clk_usb"]
//! held = "attached"                 # always | never | attached | sending | subscribed | window
//! period_us = 8000                  # a service's deadline while held
//! follows = ["clk_sys"]
//! min_hz = 52800000                 # optional: the slowest clock of those it works at
//! provenance = "estimate"
//!
//! [[power.blocks]]
//! class = "rp_raw.pio"
//! needs = ["clk_sys", "switched_core"]
//! follows = ["clk_sys"]             # its timing follows these islands' clock
//! provenance = "datasheet"
//! ```
//!
//! A silicon whose core clock can change lists its operating points,
//! fastest first (`power::point`); the first is the clock it boots at:
//!
//! ```toml
//! [[power.points]]
//! name = "150mhz"
//! clock_hz = 150000000
//! supply_mv = 1100                  # optional: where the point sets the supply
//! switch_us = 200
//! disturbs = ["clk_sys"]            # the islands whose clock the switch changes
//! run_ua = 11000                    # optional: the current while running here
//! provenance = "datasheet"
//! ```
//!
//! The map is required of a target with a state that stops or gates an island
//! other than a clock's: what runs on such an island has to say so. A class
//! the map does not name needs every island.
//!
//! A board states only what it attaches: the islands (`[power] islands_add`)
//! and the blocks on them (`[[power.blocks_add]]`); its ladder and the rest of
//! its map are the silicon's or host's.

use fluxor_contracts::graph::plan::PoolZone;
use fluxor_contracts::policy::InputActive;
use fluxor_contracts::power::point::{self, Point};
use fluxor_contracts::power::{
    self, wake_kind, At, Block, Clock, Islands, Ladder, LadderError, Memory, Provenance, Resume,
    Scope, SleepState, MAX_ISLANDS, SERVICES,
};

/// When the kernel holds a service's block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Held {
    /// For as long as the node runs.
    Always,
    /// Never: the service holds nothing, and the deadline it owes lapses
    /// in a state that stops its islands (a watchdog stopped with its clock).
    Never,
    /// While its bus is attached: a host has configured it and not
    /// suspended it.
    Attached,
    /// While it has bytes queued to send.
    Sending,
    /// While a sink subscribes to what it sends.
    Subscribed,
    /// For a window of this many microseconds at boot, and again whenever
    /// a wake finds its clock's error past the bound it was calibrated to.
    Window(u32),
}

impl Held {
    /// The condition as the power report words it.
    #[allow(
        dead_code,
        reason = "the power report words a block's hold condition; the kernel build reads only the hold"
    )]
    pub fn condition(self) -> String {
        match self {
            Held::Always => "always".to_string(),
            Held::Never => "never (its deadline lapses with its islands)".to_string(),
            Held::Attached => "while its bus is attached".to_string(),
            Held::Sending => "while it has bytes to send".to_string(),
            Held::Subscribed => "while a sink subscribes".to_string(),
            Held::Window(us) => format!("for {} s at boot", us / 1_000_000),
        }
    }
}

/// One class of a target's block map.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockFacts {
    /// The class: a contract the kernel serves, a claim class
    /// (`<contract>.<family>`), an op grant, or a kernel service.
    pub class: String,
    /// Its islands, and for a kernel service the period of the deadline it
    /// owes while its islands run (`period_us`, 0 for none).
    pub block: Block,
    /// When the kernel holds it: stated for a kernel service, none for a
    /// hardware class (a driver holds those).
    pub held: Option<Held>,
    pub provenance: Provenance,
}

/// A target's ladder with the names its description gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PowerFacts {
    /// Island names, by index: the silicon's or host's, then its board's.
    pub islands: Vec<String>,
    /// Clock names, by index.
    pub clock_names: Vec<String>,
    pub clocks: Vec<Clock>,
    /// State names, by index, shallowest first.
    pub state_names: Vec<String>,
    pub states: Vec<SleepState>,
    /// `wake_kind` bits.
    pub wake_kinds: u8,
    pub wait_set_max: Option<u32>,
    /// The islands whose stopping loses what sits on them.
    pub loses_state: Islands,
    /// The block map: the silicon's or host's classes, then its board's.
    pub blocks: Vec<BlockFacts>,
    /// The supply current while running, where known.
    pub run_ua: Option<u32>,
    /// Where the memory its reboot states keep lies.
    pub memory: Vec<Memory>,
    /// The kernel pool's retained and cold zones, where it has two.
    pub pool_zones: Option<(PoolZone, PoolZone)>,
    /// Operating point names, by index, fastest first.
    pub point_names: Vec<String>,
    /// The operating points (`power::point`), fastest first; none for a
    /// target that runs at one clock.
    pub points: Vec<Point>,
    /// The platform suspends the node on its own (`suspension = "imposed"`:
    /// a browser hiding its tab, a phone backgrounding its app).
    pub suspension_imposed: bool,
    /// The longest a suspended node's background timers may be held off, in
    /// ms, where the platform states it (`background_floor_ms`).
    pub background_floor_ms: Option<u32>,
    /// The board's wake inputs (`[[power.inputs]]`).
    pub inputs: Vec<InputFacts>,
    /// The states the board masks out of its base's ladder
    /// (`[[power.masks]]`), with the reason: gone from `states`.
    pub masked: Vec<MaskFacts>,
    /// The board's device power controls (`[[power.devices]]`).
    pub devices: Vec<DeviceFacts>,
}

/// One of a board's wake inputs: a lid, a power button, a keyboard. An
/// operating state that sleeps arms it as a wake source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputFacts {
    pub name: String,
    /// The block class it wakes through (`gpio`, a platform interrupt).
    pub block: String,
    /// Its pin (a `gpio` input) or interrupt line.
    pub line: u32,
    pub active: InputActive,
    pub provenance: Provenance,
}

/// A state of the base's ladder the board cannot use, and why (a state
/// that hangs the board, a rail it cannot cut).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaskFacts {
    pub state: String,
    pub reason: String,
    pub provenance: Provenance,
}

/// A device's power control on the board: the pin that powers it and the
/// levels that turn it on and off, driven by the device's driver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceFacts {
    pub name: String,
    pub gpio: u32,
    /// The pin's level that powers the device: `true` high.
    pub on_high: bool,
    /// The pin's level that powers it off: `true` high.
    pub off_high: bool,
    pub provenance: Provenance,
}

impl PowerFacts {
    /// The ladder these facts state.
    pub fn ladder(&self) -> Ladder<'_> {
        Ladder {
            islands: u8::try_from(self.islands.len()).unwrap_or(u8::MAX),
            loses_state: self.loses_state,
            clocks: &self.clocks,
            states: &self.states,
            wake_kinds: self.wake_kinds,
            wait_set_max: self.wait_set_max,
        }
    }

    /// The block map's classes, by index, as the kernel's `BLOCK_CLASSES`.
    #[allow(
        dead_code,
        reason = "the power report lists the block classes by index; build.rs emits them from the blocks directly"
    )]
    pub fn block_classes(&self) -> Vec<&str> {
        self.blocks.iter().map(|b| b.class.as_str()).collect()
    }

    /// The names of the islands of `m`, in index order.
    pub fn names_of(&self, m: Islands) -> Vec<&str> {
        self.islands
            .iter()
            .enumerate()
            .filter(|(i, _)| m.intersects(Islands::one(*i)))
            .map(|(_, n)| n.as_str())
            .collect()
    }

    /// The mask of the islands named `names`, or the first name the target
    /// does not know.
    #[allow(
        dead_code,
        reason = "the tools name islands in their checks and tests; build.rs works from the islands' indices"
    )]
    pub fn mask<'n>(&self, names: impl IntoIterator<Item = &'n str>) -> Result<Islands, &'n str> {
        let mut m = Islands::NONE;
        for n in names {
            let i = self.islands.iter().position(|x| x == n).ok_or(n)?;
            m = m.union(Islands::one(i));
        }
        Ok(m)
    }
}

/// The `[power]` facts of the target whose description is `doc` (read from
/// `path`). A board passes the silicon or host it stands on as `base`: its
/// ladder is the base's, with the board's `islands_add` after the base's
/// islands. A target with no `[power]` and no base is refused.
pub fn parse(
    path: &str,
    doc: &toml::Table,
    base: Option<(&str, &toml::Table)>,
) -> Result<PowerFacts, String> {
    let own = match doc.get("power") {
        None => None,
        Some(v) => Some(
            v.as_table()
                .ok_or_else(|| format!("{path}: [power] is a table"))?,
        ),
    };
    let Some((base_path, base_doc)) = base else {
        let own = own.ok_or_else(|| {
            format!(
                "{path}: [power] is required: the islands, clocks and sleep states of the target \
                 (docs/architecture/power.md)"
            )
        })?;
        for key in ["islands_add", "blocks_add"] {
            if own.contains_key(key) {
                return Err(format!(
                    "{path}: [power] {key} is a board's; a silicon or host states its own \
                     `islands` and `[[power.blocks]]`"
                ));
            }
        }
        return parse_ladder(path, own);
    };
    let mut facts = parse(base_path, base_doc, None)?;
    let Some(own) = own else {
        return Ok(facts);
    };
    for key in own.keys() {
        if !BOARD_KEYS.contains(&key.as_str()) {
            return Err(format!(
                "{path}: [power] {key}: a board states only the islands it attaches \
                 (`islands_add`), the blocks on them (`[[power.blocks_add]]`), its wake \
                 inputs (`[[power.inputs]]`), the states it masks (`[[power.masks]]`) and its \
                 device power controls (`[[power.devices]]`); its ladder is {base_path}'s"
            ));
        }
    }
    if let Some(v) = own.get("islands_add") {
        for name in names(path, "[power]", "islands_add", v)? {
            if facts.islands.contains(&name) {
                return Err(format!(
                    "{path}: [power] islands_add: `{name}` is already an island of {base_path}"
                ));
            }
            facts.islands.push(name);
        }
    }
    if facts.islands.len() > MAX_ISLANDS {
        return Err(format!(
            "{path}: [power] islands_add brings the target to {} islands; a mask holds {MAX_ISLANDS}",
            facts.islands.len()
        ));
    }
    let added = blocks(
        path,
        "power.blocks_add",
        own.get("blocks_add"),
        &facts.islands,
    )?;
    for b in added {
        if facts.blocks.iter().any(|x| x.class == b.class) {
            return Err(format!(
                "{path}: [[power.blocks_add]] `{}`: {base_path} already maps this class; a \
                 board adds the blocks it attaches",
                b.class
            ));
        }
        facts.blocks.push(b);
    }
    board_facts(path, own, &mut facts)?;
    Ok(facts)
}

const POWER_KEYS: &[&str] = &[
    "islands",
    "loses_state",
    "wake_kinds",
    "wait_set_max",
    "run_ua",
    "clocks",
    "states",
    "blocks",
    "memory",
    "pool_zones",
    "points",
    "suspension",
    "background_floor_ms",
];
/// What a board's `[power]` states: the islands and blocks it attaches,
/// its wake inputs, the states it masks, and its device power controls.
const BOARD_KEYS: &[&str] = &["islands_add", "blocks_add", "inputs", "masks", "devices"];
const INPUT_KEYS: &[&str] = &[
    "name",
    "block",
    "pin",
    "irq",
    "active",
    "provenance",
    "scenario",
];
const MASK_KEYS: &[&str] = &["state", "reason", "provenance", "scenario"];
const DEVICE_KEYS: &[&str] = &["name", "gpio", "on", "off", "provenance", "scenario"];
const POINT_KEYS: &[&str] = &[
    "name",
    "clock_hz",
    "supply_mv",
    "switch_us",
    "disturbs",
    "run_ua",
    "provenance",
    "scenario",
];
const MEMORY_KEYS: &[&str] = &["island", "base", "len", "provenance", "scenario"];
const ZONE_KEYS: &[&str] = &["retention", "island", "base", "len"];
const CLOCK_KEYS: &[&str] = &[
    "name",
    "island",
    "resolution_us",
    "drift_ppm",
    "calibrated_ppm",
    "alarm_step_us",
    "alarm_max_us",
    "provenance",
    "scenario",
];
const BLOCK_KEYS: &[&str] = &[
    "class",
    "needs",
    "wakes",
    "held",
    "period_us",
    "window_us",
    "follows",
    "min_hz",
    "provenance",
    "scenario",
];
const STATE_KEYS: &[&str] = &[
    "name",
    "scope",
    "stops",
    "gates",
    "wakes_from",
    "resume",
    "retains",
    "clock",
    "entry_us",
    "exit_us",
    "abortable_entry",
    "break_even_us",
    "current_ua",
    "wake_slots",
    "provenance",
    "scenario",
];

fn parse_ladder(path: &str, t: &toml::Table) -> Result<PowerFacts, String> {
    known_keys(path, "[power]", t, POWER_KEYS)?;
    let islands = names(
        path,
        "[power]",
        "islands",
        t.get("islands")
            .ok_or_else(|| format!("{path}: [power] islands is required"))?,
    )?;
    if islands.is_empty() || islands.len() > MAX_ISLANDS {
        return Err(format!(
            "{path}: [power] islands names {}; a target names 1 to {MAX_ISLANDS}",
            islands.len()
        ));
    }
    let island = |where_: &str, key: &str, name: &str| -> Result<usize, String> {
        islands.iter().position(|i| i == name).ok_or_else(|| {
            format!("{path}: {where_} {key}: `{name}` is not one of [power] islands")
        })
    };
    let mask = |where_: &str, key: &str, v: Option<&toml::Value>| -> Result<Islands, String> {
        let mut m = Islands::NONE;
        if let Some(v) = v {
            for n in names(path, where_, key, v)? {
                m = m.union(Islands::one(island(where_, key, &n)?));
            }
        }
        Ok(m)
    };

    let mut wake_kinds = 0u8;
    let kinds = t
        .get("wake_kinds")
        .ok_or_else(|| format!("{path}: [power] wake_kinds is required"))?;
    for k in names(path, "[power]", "wake_kinds", kinds)? {
        let bit = wake_kind::of(&k).ok_or_else(|| {
            format!("{path}: [power] wake_kinds: `{k}` is not a source kind (interrupt|handle)")
        })?;
        wake_kinds |= bit;
    }
    let wait_set_max = match t.get("wait_set_max") {
        None => None,
        Some(v) => Some(int(path, "[power]", "wait_set_max", v)?),
    };
    let run_ua = t
        .get("run_ua")
        .map(|v| int(path, "[power]", "run_ua", v))
        .transpose()?;

    let mut clock_names = Vec::new();
    let mut clocks = Vec::new();
    for (i, c) in tables(path, "power.clocks", t.get("clocks"))?
        .into_iter()
        .enumerate()
    {
        let name = str_key(path, &format!("[[power.clocks]] #{i}"), c, "name")?;
        let w = format!("[[power.clocks]] `{name}`");
        known_keys(path, &w, c, CLOCK_KEYS)?;
        if clock_names.contains(&name) {
            return Err(format!("{path}: {w} name: a second clock of this name"));
        }
        let at = island(&w, "island", &str_key(path, &w, c, "island")?)?;
        clocks.push(Clock {
            island: at as u8,
            resolution_us: req_int(path, &w, c, "resolution_us")?,
            drift_ppm: req_int(path, &w, c, "drift_ppm")?,
            calibrated_ppm: match c.get("calibrated_ppm") {
                None => None,
                Some(v) => Some(int(path, &w, "calibrated_ppm", v)?),
            },
            alarm_step_us: req_int(path, &w, c, "alarm_step_us")?,
            alarm_max_us: req_int(path, &w, c, "alarm_max_us")?,
            provenance: provenance(path, &w, c)?,
        });
        clock_names.push(name);
    }

    let mut state_names = Vec::new();
    let mut states = Vec::new();
    let raw_states = tables(path, "power.states", t.get("states"))?;
    if raw_states.is_empty() {
        return Err(format!(
            "{path}: [[power.states]] is required: at least the state a quiet core waits in"
        ));
    }
    for (i, s) in raw_states.into_iter().enumerate() {
        let name = str_key(path, &format!("[[power.states]] #{i}"), s, "name")?;
        let w = format!("[[power.states]] `{name}`");
        known_keys(path, &w, s, STATE_KEYS)?;
        if state_names.contains(&name) {
            return Err(format!("{path}: {w} name: a second state of this name"));
        }
        let scope = match str_key(path, &w, s, "scope")?.as_str() {
            "core" => Scope::Core,
            "chip" => Scope::Chip,
            other => return Err(format!("{path}: {w} scope: `{other}` is not core|chip")),
        };
        let resume = match str_key(path, &w, s, "resume")?.as_str() {
            "in_place" => Resume::InPlace,
            "reentry" => Resume::Reentry,
            "reboot" => Resume::Reboot,
            other => {
                return Err(format!(
                    "{path}: {w} resume: `{other}` is not in_place|reentry|reboot"
                ))
            }
        };
        let retains = match (resume, s.get("retains")) {
            (Resume::Reboot, None) => {
                return Err(format!(
                    "{path}: {w} retains is required of a reboot state: the banks that survive \
                     (`[]` for none)"
                ))
            }
            (Resume::Reboot, v) => mask(&w, "retains", v)?,
            (_, Some(_)) => {
                return Err(format!(
                    "{path}: {w} retains is stated only for resume = \"reboot\""
                ))
            }
            (_, None) => Islands::NONE,
        };
        let clock = match s.get("clock") {
            None => None,
            Some(v) => {
                let c = v
                    .as_str()
                    .ok_or_else(|| format!("{path}: {w} clock is a clock name"))?;
                let idx = clock_names.iter().position(|n| n == c).ok_or_else(|| {
                    format!("{path}: {w} clock: `{c}` is not one of [[power.clocks]]")
                })?;
                Some(idx as u8)
            }
        };
        let entry_us = req_int(path, &w, s, "entry_us")?;
        let exit_us = req_int(path, &w, s, "exit_us")?;
        let current_ua = match s.get("current_ua") {
            None => None,
            Some(v) => Some(int(path, &w, "current_ua", v)?),
        };
        let wake_slots =
            match s.get("wake_slots") {
                None => None,
                Some(v) => Some(u8::try_from(int(path, &w, "wake_slots", v)?).map_err(|_| {
                    format!("{path}: {w} wake_slots is a whole number from 0 to 255")
                })?),
            };
        let prev: Option<&SleepState> = states.last();
        let energy = match (prev.and_then(|p| p.current_ua), current_ua, run_ua) {
            (Some(p), Some(c), Some(run)) => Some((p, c, run)),
            _ => None,
        };
        let break_even_us = match (i, s.get("break_even_us"), energy) {
            (0, Some(_), _) => {
                return Err(format!(
                    "{path}: {w} break_even_us: state 0's is zero by definition and is not stated"
                ))
            }
            (0, None, _) => 0,
            (_, Some(_), Some(_)) => {
                return Err(format!(
                    "{path}: {w} break_even_us is derived from current_ua, the previous \
                     state's and [power] run_ua; it is stated only where a current is not known"
                ))
            }
            (_, Some(v), None) => int(path, &w, "break_even_us", v)?,
            (_, None, Some((p, c, run))) => break_even(
                entry_us,
                exit_us,
                p,
                c,
                run,
                prev.map_or(0, |p| p.break_even_us),
            )
            .map_err(|why| format!("{path}: {w} current_ua {why}"))?,
            (_, None, None) => entry_us.saturating_add(exit_us),
        };
        let abortable_entry = s
            .get("abortable_entry")
            .ok_or_else(|| format!("{path}: {w} abortable_entry is required"))?
            .as_bool()
            .ok_or_else(|| format!("{path}: {w} abortable_entry is true or false"))?;
        states.push(SleepState {
            scope,
            stops: mask(&w, "stops", s.get("stops"))?,
            gates: mask(&w, "gates", s.get("gates"))?,
            wakes_from: mask(&w, "wakes_from", s.get("wakes_from"))?,
            resume,
            retains,
            clock,
            entry_us,
            exit_us,
            abortable_entry,
            break_even_us,
            current_ua,
            wake_slots,
            provenance: provenance(path, &w, s)?,
        });
        state_names.push(name);
    }

    let loses_state = mask("[power]", "loses_state", t.get("loses_state"))?;
    let blocks = blocks(path, "power.blocks", t.get("blocks"), &islands)?;
    let mut memory = Vec::new();
    for (i, m) in tables(path, "power.memory", t.get("memory"))?
        .into_iter()
        .enumerate()
    {
        let w = format!("[[power.memory]] #{i}");
        known_keys(path, &w, m, MEMORY_KEYS)?;
        provenance(path, &w, m)?;
        memory.push(Memory {
            island: island(&w, "island", &str_key(path, &w, m, "island")?)? as u8,
            base: addr(path, &w, m, "base")?,
            len: addr(path, &w, m, "len")?,
        });
    }
    let mut zones = Vec::new();
    for (i, z) in tables(path, "power.pool_zones", t.get("pool_zones"))?
        .into_iter()
        .enumerate()
    {
        let w = format!("[[power.pool_zones]] #{i}");
        known_keys(path, &w, z, ZONE_KEYS)?;
        let want = if i == 0 { "retained" } else { "cold" };
        let retention = str_key(path, &w, z, "retention")?;
        if retention != want || i > 1 {
            return Err(format!(
                "{path}: [[power.pool_zones]] states two zones, the retained zone and then the \
                 cold zone: #{i} is `{retention}`"
            ));
        }
        zones.push(PoolZone {
            island: island(&w, "island", &str_key(path, &w, z, "island")?)? as u8,
            base: addr(path, &w, z, "base")?,
            len: addr(path, &w, z, "len")?,
        });
    }
    let pool_zones = match zones.as_slice() {
        [] => None,
        [r, c] => Some((*r, *c)),
        _ => {
            return Err(format!(
                "{path}: [[power.pool_zones]] states two zones, the retained zone and then the \
                 cold zone"
            ))
        }
    };
    let suspension_imposed = match t.get("suspension") {
        None => false,
        Some(v) => match v.as_str() {
            Some("imposed") => true,
            Some("none") => false,
            _ => {
                return Err(format!(
                    "{path}: [power] suspension is \"imposed\" (the platform suspends the node on \
                     its own) or \"none\""
                ))
            }
        },
    };
    let background_floor_ms = t
        .get("background_floor_ms")
        .map(|v| int(path, "[power]", "background_floor_ms", v))
        .transpose()?;
    if background_floor_ms.is_some() && !suspension_imposed {
        return Err(format!(
            "{path}: [power] background_floor_ms is stated only beside suspension = \"imposed\""
        ));
    }
    let mut point_names: Vec<String> = Vec::new();
    let mut points = Vec::new();
    for (i, p) in tables(path, "power.points", t.get("points"))?
        .into_iter()
        .enumerate()
    {
        let name = str_key(path, &format!("[[power.points]] #{i}"), p, "name")?;
        let w = format!("[[power.points]] `{name}`");
        known_keys(path, &w, p, POINT_KEYS)?;
        if point_names.contains(&name) {
            return Err(format!("{path}: {w} name: a second point of this name"));
        }
        let req = |k: &str| -> Result<u32, String> {
            int(
                path,
                &w,
                k,
                p.get(k)
                    .ok_or_else(|| format!("{path}: {w} {k} is required"))?,
            )
        };
        let opt = |k: &str| -> Result<Option<u32>, String> {
            p.get(k).map(|v| int(path, &w, k, v)).transpose()
        };
        let supply_mv = opt("supply_mv")?
            .map(|mv| {
                u16::try_from(mv).map_err(|_| format!("{path}: {w} supply_mv: {mv} is past a u16"))
            })
            .transpose()?;
        points.push(Point {
            clock_hz: req("clock_hz")?,
            supply_mv,
            switch_us: req("switch_us")?,
            disturbs: mask(&w, "disturbs", p.get("disturbs"))?,
            run_ua: opt("run_ua")?,
            provenance: provenance(path, &w, p)?,
        });
        point_names.push(name);
    }
    point::validate(&points).map_err(|e| match e {
        point::PointError::TooMany => format!(
            "{path}: [[power.points]] states {} points; a target lists at most {}",
            points.len(),
            point::MAX_POINTS
        ),
        point::PointError::NoClock { index } => {
            format!(
                "{path}: [[power.points]] `{}` clock_hz must be at least 1",
                point_names[index]
            )
        }
        point::PointError::NotDescending { index } => format!(
            "{path}: [[power.points]] `{}` is no slower than the point before it: points are \
             listed fastest first",
            point_names[index]
        ),
    })?;
    let facts = PowerFacts {
        islands,
        clock_names,
        clocks,
        state_names,
        states,
        wake_kinds,
        wait_set_max,
        loses_state,
        blocks,
        run_ua,
        memory,
        pool_zones,
        point_names,
        points,
        suspension_imposed,
        background_floor_ms,
        inputs: Vec::new(),
        masked: Vec::new(),
        devices: Vec::new(),
    };
    power::validate(&facts.ladder()).map_err(|e| describe(path, &facts, e))?;
    power::validate_memory(&facts.ladder(), &facts.memory)
        .map_err(|e| format!("{path}: [[power.memory]] {e}"))?;
    if let Some((r, c)) = &facts.pool_zones {
        fluxor_contracts::graph::plan::check_zones(&facts.memory, r, c)
            .map_err(|e| format!("{path}: [[power.pool_zones]] {e}"))?;
    }
    if facts.blocks.is_empty() {
        if let Some((state, island)) = unmapped_stop(&facts) {
            return Err(format!(
                "{path}: [[power.blocks]] is required: state `{state}` stops or gates `{island}`, \
                 which is no clock's island, so what runs on it must say so (a class's `needs` \
                 and `wakes`; docs/architecture/power.md)"
            ));
        }
    }
    Ok(facts)
}

/// The first state and island where a state stops or gates an island that
/// no clock runs on.
fn unmapped_stop(facts: &PowerFacts) -> Option<(&str, &str)> {
    let clocks = facts.clocks.iter().fold(Islands::NONE, |m, c| {
        m.union(Islands::one(usize::from(c.island)))
    });
    for (i, s) in facts.states.iter().enumerate() {
        let off = Islands(s.stops.union(s.gates).0 & !clocks.0);
        if let Some(n) = facts.names_of(off).first() {
            return Some((facts.state_names[i].as_str(), n));
        }
    }
    None
}

/// A board's wake inputs, masks and device controls (`[[power.inputs]]`,
/// `[[power.masks]]`, `[[power.devices]]`), into `facts`, its base's: a
/// masked state leaves the ladder.
fn board_facts(path: &str, own: &toml::Table, facts: &mut PowerFacts) -> Result<(), String> {
    for (i, t) in tables(path, "power.inputs", own.get("inputs"))?
        .into_iter()
        .enumerate()
    {
        let name = str_key(path, &format!("[[power.inputs]] #{i}"), t, "name")?;
        let w = format!("[[power.inputs]] `{name}`");
        known_keys(path, &w, t, INPUT_KEYS)?;
        if facts.inputs.iter().any(|x| x.name == name) {
            return Err(format!("{path}: {w} name: a second input of this name"));
        }
        let block = str_key(path, &w, t, "block")?;
        if !is_class(&block) {
            return Err(format!(
                "{path}: {w} block: not a class name (lowercase names joined by `.`)"
            ));
        }
        let line = match (t.get("pin"), t.get("irq")) {
            (Some(v), None) => int(path, &w, "pin", v)?,
            (None, Some(v)) => int(path, &w, "irq", v)?,
            _ => {
                return Err(format!(
                    "{path}: {w} states its line as one of `pin` (a gpio input) or `irq` (an \
                     interrupt line)"
                ))
            }
        };
        let active = str_key(path, &w, t, "active")?;
        let active = InputActive::from_name(&active).ok_or_else(|| {
            format!("{path}: {w} active is one of low, high, falling, rising, both")
        })?;
        facts.inputs.push(InputFacts {
            name,
            block,
            line,
            active,
            provenance: provenance(path, &w, t)?,
        });
    }
    for (i, t) in tables(path, "power.masks", own.get("masks"))?
        .into_iter()
        .enumerate()
    {
        let state = str_key(path, &format!("[[power.masks]] #{i}"), t, "state")?;
        let w = format!("[[power.masks]] `{state}`");
        known_keys(path, &w, t, MASK_KEYS)?;
        let reason = str_key(path, &w, t, "reason")?;
        if reason.trim().is_empty() {
            return Err(format!(
                "{path}: {w} reason: say why the board cannot use it"
            ));
        }
        let at = facts
            .state_names
            .iter()
            .position(|n| *n == state)
            .ok_or_else(|| format!("{path}: {w} state: not a state of the ladder"))?;
        if at == 0 {
            return Err(format!(
                "{path}: {w} state: state 0 is what a core does when nothing deeper qualifies; \
                 it cannot be masked"
            ));
        }
        facts.states.remove(at);
        facts.state_names.remove(at);
        facts.masked.push(MaskFacts {
            state,
            reason,
            provenance: provenance(path, &w, t)?,
        });
    }
    let level = |w: &str, t: &toml::Table, k: &str| -> Result<bool, String> {
        match str_key(path, w, t, k)?.as_str() {
            "high" => Ok(true),
            "low" => Ok(false),
            _ => Err(format!("{path}: {w} {k} is \"high\" or \"low\"")),
        }
    };
    for (i, t) in tables(path, "power.devices", own.get("devices"))?
        .into_iter()
        .enumerate()
    {
        let name = str_key(path, &format!("[[power.devices]] #{i}"), t, "name")?;
        let w = format!("[[power.devices]] `{name}`");
        known_keys(path, &w, t, DEVICE_KEYS)?;
        if facts.devices.iter().any(|x| x.name == name) {
            return Err(format!("{path}: {w} name: a second device of this name"));
        }
        let gpio = int(
            path,
            &w,
            "gpio",
            t.get("gpio")
                .ok_or_else(|| format!("{path}: {w} gpio is required: the pin that powers it"))?,
        )?;
        let on_high = level(&w, t, "on")?;
        let off_high = level(&w, t, "off")?;
        if on_high == off_high {
            return Err(format!("{path}: {w} on and off are different levels"));
        }
        facts.devices.push(DeviceFacts {
            name,
            gpio,
            on_high,
            off_high,
            provenance: provenance(path, &w, t)?,
        });
    }
    Ok(())
}

/// The `[[<key>]]` block map over the target's `islands`.
fn blocks(
    path: &str,
    key: &str,
    v: Option<&toml::Value>,
    islands: &[String],
) -> Result<Vec<BlockFacts>, String> {
    let mut out: Vec<BlockFacts> = Vec::new();
    for (i, b) in tables(path, key, v)?.into_iter().enumerate() {
        let class = str_key(path, &format!("[[{key}]] #{i}"), b, "class")?;
        let w = format!("[[{key}]] `{class}`");
        known_keys(path, &w, b, BLOCK_KEYS)?;
        if !is_class(&class) {
            return Err(format!(
                "{path}: {w} class: not a class name (lowercase names joined by `.`)"
            ));
        }
        if out.iter().any(|x| x.class == class) {
            return Err(format!("{path}: {w} class: a second block of this class"));
        }
        let mask = |k: &str| -> Result<Islands, String> {
            let mut m = Islands::NONE;
            if let Some(v) = b.get(k) {
                for n in names(path, &w, k, v)? {
                    let at = islands.iter().position(|x| *x == n).ok_or_else(|| {
                        format!("{path}: {w} {k}: `{n}` is not one of the target's islands")
                    })?;
                    m = m.union(Islands::one(at));
                }
            }
            Ok(m)
        };
        let service = SERVICES.contains(&class.as_str());
        let opt = |k: &str| -> Result<Option<u32>, String> {
            match b.get(k) {
                None => Ok(None),
                Some(v) => match int(path, &w, k, v)? {
                    0 => Err(format!("{path}: {w} {k} must be at least 1")),
                    n => Ok(Some(n)),
                },
            }
        };
        let period_us = opt("period_us")?;
        let window_us = opt("window_us")?;
        let held = match (service, b.get("held")) {
            (false, None) => None,
            (false, Some(_)) => {
                return Err(format!(
                    "{path}: {w} held is stated only for a kernel service ({}): a driver holds \
                     a hardware class",
                    SERVICES.join(", ")
                ))
            }
            (true, None) => {
                return Err(format!(
                    "{path}: {w} held is required of a kernel service: always, never, \
                     attached, sending, subscribed or window"
                ))
            }
            (true, Some(v)) => Some(match v.as_str() {
                Some("always") => Held::Always,
                Some("never") => Held::Never,
                Some("attached") => Held::Attached,
                Some("sending") => Held::Sending,
                Some("subscribed") => Held::Subscribed,
                Some("window") => Held::Window(window_us.ok_or_else(|| {
                    format!("{path}: {w} window_us is required of held = \"window\"")
                })?),
                _ => {
                    return Err(format!(
                        "{path}: {w} held is one of always, never, attached, sending, subscribed, window"
                    ))
                }
            }),
        };
        if window_us.is_some() && !matches!(held, Some(Held::Window(_))) {
            return Err(format!(
                "{path}: {w} window_us is stated only for held = \"window\""
            ));
        }
        if period_us.is_some() && !service {
            return Err(format!(
                "{path}: {w} period_us is stated only for a kernel service: a hardware class \
                 owes no deadline of its own"
            ));
        }
        let follows = mask("follows")?;
        let min_hz = opt("min_hz")?;
        if min_hz.is_some() && follows == Islands::NONE {
            return Err(format!(
                "{path}: {w} min_hz is stated only beside follows: the clock it is a minimum of"
            ));
        }
        out.push(BlockFacts {
            block: Block {
                needs: mask("needs")?,
                wakes: mask("wakes")?,
                period_us: period_us.unwrap_or(0),
                follows,
                min_hz: min_hz.unwrap_or(0),
            },
            held,
            provenance: provenance(path, &w, b)?,
            class,
        });
    }
    Ok(out)
}

/// Lowercase names (letters, digits, `_`) joined by `.`.
fn is_class(s: &str) -> bool {
    !s.is_empty()
        && s.split('.').all(|p| {
            !p.is_empty()
                && p.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        })
}

/// A validation refusal as text naming the file, the table and the field.
fn describe(path: &str, facts: &PowerFacts, e: LadderError) -> String {
    let field = e.field.key();
    match e.at {
        At::Ladder => format!("{path}: [power] {field} {e}"),
        At::Clock(i) => format!(
            "{path}: [[power.clocks]] `{}` {field} {e}",
            facts.clock_names.get(i).map_or("?", String::as_str)
        ),
        At::State(i) => format!(
            "{path}: [[power.states]] `{}` (state {i}) {field} {e}",
            facts.state_names.get(i).map_or("?", String::as_str)
        ),
    }
}

fn known_keys(path: &str, w: &str, t: &toml::Table, keys: &[&str]) -> Result<(), String> {
    for k in t.keys() {
        if !keys.contains(&k.as_str()) {
            return Err(format!(
                "{path}: {w} {k} is not a key of this table (one of {})",
                keys.join(", ")
            ));
        }
    }
    Ok(())
}

/// A list of distinct, non-empty lowercase names.
fn names(path: &str, w: &str, key: &str, v: &toml::Value) -> Result<Vec<String>, String> {
    let arr = v
        .as_array()
        .ok_or_else(|| format!("{path}: {w} {key} is a list of names"))?;
    let mut out: Vec<String> = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .ok_or_else(|| format!("{path}: {w} {key} is a list of names"))?;
        if s.is_empty()
            || !s
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            return Err(format!(
                "{path}: {w} {key}: `{s}` is not a name (lowercase letters, digits, `_`)"
            ));
        }
        if out.iter().any(|o| o == s) {
            return Err(format!("{path}: {w} {key}: `{s}` is named twice"));
        }
        out.push(s.to_string());
    }
    Ok(out)
}

fn tables<'a>(
    path: &str,
    key: &str,
    v: Option<&'a toml::Value>,
) -> Result<Vec<&'a toml::Table>, String> {
    let Some(v) = v else {
        return Ok(Vec::new());
    };
    let arr = v
        .as_array()
        .ok_or_else(|| format!("{path}: [[{key}]] is an array of tables"))?;
    arr.iter()
        .map(|x| {
            x.as_table()
                .ok_or_else(|| format!("{path}: [[{key}]] is an array of tables"))
        })
        .collect()
}

fn str_key(path: &str, w: &str, t: &toml::Table, key: &str) -> Result<String, String> {
    t.get(key)
        .ok_or_else(|| format!("{path}: {w} {key} is required"))?
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| format!("{path}: {w} {key} is a string"))
}

fn int(path: &str, w: &str, key: &str, v: &toml::Value) -> Result<u32, String> {
    v.as_integer()
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| format!("{path}: {w} {key} is a whole number from 0 to 4294967295"))
}

/// An address or a length: a whole number of at most 64 bits.
fn addr(path: &str, w: &str, t: &toml::Table, key: &str) -> Result<u64, String> {
    t.get(key)
        .ok_or_else(|| format!("{path}: {w} {key} is required"))?
        .as_integer()
        .and_then(|n| u64::try_from(n).ok())
        .ok_or_else(|| format!("{path}: {w} {key} is a whole number of bytes"))
}

/// The break-even of a state of `current` µA entered and left in
/// `entry_us + exit_us` at `run` µA, after a state of `prev` µA whose own
/// break-even is `prev_break_even`: the residency whose saving pays for the
/// transitions, at least the transitions and the previous state's.
pub fn break_even(
    entry_us: u32,
    exit_us: u32,
    prev: u32,
    current: u32,
    run: u32,
    prev_break_even: u32,
) -> Result<u32, String> {
    if current >= prev {
        return Err(format!(
            "{current} is not below the previous state's {prev}: a deeper state that draws no \
             less never pays back"
        ));
    }
    if run < prev {
        return Err(format!(
            "of the previous state, {prev}, is above [power] run_ua {run}"
        ));
    }
    let transit = u64::from(entry_us) + u64::from(exit_us);
    let paid = (transit * u64::from(run - current)).div_ceil(u64::from(prev - current));
    let t = paid.max(transit).max(u64::from(prev_break_even));
    u32::try_from(t).map_err(|_| format!("puts the break-even past {} us", u32::MAX))
}

fn req_int(path: &str, w: &str, t: &toml::Table, key: &str) -> Result<u32, String> {
    int(
        path,
        w,
        key,
        t.get(key)
            .ok_or_else(|| format!("{path}: {w} {key} is required"))?,
    )
}

/// `provenance`, and the rig scenario a measured number names.
fn provenance(path: &str, w: &str, t: &toml::Table) -> Result<Provenance, String> {
    let p = match str_key(path, w, t, "provenance")?.as_str() {
        "datasheet" => Provenance::Datasheet,
        "measured" => Provenance::Measured,
        "estimate" => Provenance::Estimate,
        other => {
            return Err(format!(
                "{path}: {w} provenance: `{other}` is not datasheet|measured|estimate"
            ))
        }
    };
    match (p, t.get("scenario")) {
        (Provenance::Measured, None) => Err(format!(
            "{path}: {w} scenario is required of a measured number: the rig scenario that \
             measured it"
        )),
        (Provenance::Measured, Some(v)) if v.as_str().is_none_or(str::is_empty) => {
            Err(format!("{path}: {w} scenario names a rig scenario"))
        }
        (Provenance::Measured, Some(_)) => Ok(p),
        (_, Some(_)) => Err(format!(
            "{path}: {w} scenario is stated only for provenance = \"measured\""
        )),
        (_, None) => Ok(p),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SILICON: &str = r#"
[power]
islands = ["timer", "gpio", "peri", "osc"]
wake_kinds = ["interrupt"]

[[power.clocks]]
name = "t0"
island = "timer"
resolution_us = 1
drift_ppm = 100
alarm_step_us = 1
alarm_max_us = 4294967295
provenance = "datasheet"

[[power.states]]
name = "idle"
scope = "core"
wakes_from = ["timer", "gpio", "peri"]
resume = "in_place"
clock = "t0"
entry_us = 0
exit_us = 1
abortable_entry = true
provenance = "estimate"

[[power.states]]
name = "deep"
scope = "chip"
stops = ["peri", "osc"]
wakes_from = ["timer", "gpio"]
resume = "in_place"
clock = "t0"
entry_us = 10
exit_us = 100
abortable_entry = false
provenance = "estimate"

[[power.blocks]]
class = "gpio"
wakes = ["gpio"]
provenance = "datasheet"

[[power.blocks]]
class = "uart"
needs = ["peri", "osc"]
wakes = ["peri"]
provenance = "datasheet"

[[power.blocks]]
class = "console.usb"
needs = ["osc"]
held = "attached"
period_us = 8000
provenance = "estimate"
"#;

    fn doc(s: &str) -> toml::Table {
        toml::from_str(s).unwrap()
    }

    fn refusal(text: &str) -> String {
        parse("x.toml", &doc(text), None).unwrap_err()
    }

    #[test]
    fn a_ladder_reads_into_the_contract_types() {
        let f = parse("x.toml", &doc(SILICON), None).unwrap();
        assert_eq!(f.islands, ["timer", "gpio", "peri", "osc"]);
        assert_eq!(f.state_names, ["idle", "deep"]);
        assert_eq!(f.states[1].stops, f.mask(["peri", "osc"]).unwrap());
        assert_eq!(f.states[1].break_even_us, 110, "entry + exit by default");
        assert_eq!(f.states[0].break_even_us, 0);
        assert_eq!(f.wake_kinds, wake_kind::INTERRUPT);
        assert_eq!(f.wait_set_max, None);
    }

    #[test]
    fn a_target_without_power_is_refused() {
        let e = refusal("[target]\nid = \"x\"\n");
        assert!(e.contains("x.toml: [power] is required"), "{e}");
    }

    #[test]
    fn an_unknown_key_is_refused_naming_it() {
        let e = refusal(&SILICON.replace("exit_us = 100", "exit_us = 100\nexit_ms = 1"));
        assert!(
            e.contains("[[power.states]] `deep` exit_ms is not a key"),
            "{e}"
        );
    }

    #[test]
    fn an_island_the_target_does_not_name_is_refused() {
        let e = refusal(&SILICON.replace("stops = [\"peri\", \"osc\"]", "stops = [\"pll\"]"));
        assert!(
            e.contains("`deep` stops: `pll` is not one of [power] islands"),
            "{e}"
        );
    }

    #[test]
    fn a_name_given_twice_is_refused() {
        let e = refusal(&SILICON.replace("\"osc\"]\nwake_kinds", "\"peri\"]\nwake_kinds"));
        assert!(e.contains("islands: `peri` is named twice"), "{e}");
    }

    #[test]
    fn state_0_states_no_break_even() {
        let e = refusal(&SILICON.replace("exit_us = 1\n", "exit_us = 1\nbreak_even_us = 5\n"));
        assert!(e.contains("`idle` break_even_us"), "{e}");
    }

    #[test]
    fn a_reboot_state_names_what_it_retains() {
        let e = refusal(&SILICON.replace(
            "resume = \"in_place\"\nclock = \"t0\"\nentry_us = 10",
            "resume = \"reboot\"\nclock = \"t0\"\nentry_us = 10",
        ));
        assert!(
            e.contains("`deep` retains is required of a reboot state"),
            "{e}"
        );
        let e = refusal(&SILICON.replace("entry_us = 10", "entry_us = 10\nretains = []"));
        assert!(
            e.contains("`deep` retains is stated only for resume"),
            "{e}"
        );
    }

    #[test]
    fn every_number_has_a_provenance() {
        let e = refusal(&SILICON.replace("provenance = \"datasheet\"\n", ""));
        assert!(
            e.contains("[[power.clocks]] `t0` provenance is required"),
            "{e}"
        );
        let e =
            refusal(&SILICON.replace("provenance = \"datasheet\"", "provenance = \"measured\""));
        assert!(e.contains("`t0` scenario is required"), "{e}");
        let ok = SILICON.replace(
            "provenance = \"datasheet\"",
            "provenance = \"measured\"\nscenario = \"pico2w_sleep\"",
        );
        assert!(parse("x.toml", &doc(&ok), None).is_ok());
        let e = refusal(&SILICON.replace(
            "provenance = \"datasheet\"",
            "provenance = \"datasheet\"\nscenario = \"x\"",
        ));
        assert!(e.contains("scenario is stated only for provenance"), "{e}");
    }

    #[test]
    fn an_unknown_wake_kind_is_refused() {
        let e = refusal(&SILICON.replace("[\"interrupt\"]", "[\"signal\"]"));
        assert!(
            e.contains("wake_kinds: `signal` is not a source kind"),
            "{e}"
        );
    }

    #[test]
    fn a_ladder_rule_is_reported_against_its_state_and_field() {
        // The deep state stops what it is to be woken from.
        let e = refusal(&SILICON.replace(
            "wakes_from = [\"timer\", \"gpio\"]",
            "wakes_from = [\"timer\", \"gpio\", \"peri\"]",
        ));
        assert!(
            e.contains("x.toml: [[power.states]] `deep` (state 1) wakes_from"),
            "{e}"
        );
        // A deeper state that stops less than the one before it.
        let reorder = SILICON.to_string()
            + "\n[[power.states]]\nname = \"shallow\"\nscope = \"chip\"\nstops = [\"peri\"]\n\
             wakes_from = [\"timer\", \"gpio\"]\nresume = \"in_place\"\nclock = \"t0\"\n\
             entry_us = 10\nexit_us = 100\nabortable_entry = false\nprovenance = \"estimate\"\n";
        let e = refusal(&reorder);
        assert!(
            e.contains("`shallow` (state 2) stops makes the state shallower"),
            "{e}"
        );
    }

    #[test]
    fn a_wait_set_of_no_sources_is_refused() {
        let e = refusal(&SILICON.replace(
            "wake_kinds = [\"interrupt\"]",
            "wake_kinds = [\"interrupt\"]\nwait_set_max = 0",
        ));
        assert!(e.contains("[power] wait_set_max must be at least 1"), "{e}");
    }

    #[test]
    fn a_board_adds_islands_and_nothing_else() {
        let base = doc(SILICON);
        let board = doc("[power]\nislands_add = [\"radio\"]\n");
        let f = parse("b.toml", &board, Some(("s.toml", &base))).unwrap();
        assert_eq!(f.islands.last().map(String::as_str), Some("radio"));
        assert_eq!(f.states.len(), 2);
        let none = doc("[board]\n");
        assert_eq!(
            parse("b.toml", &none, Some(("s.toml", &base)))
                .unwrap()
                .islands
                .len(),
            4
        );
        let e = parse(
            "b.toml",
            &doc("[power]\nislands_add = [\"gpio\"]\n"),
            Some(("s.toml", &base)),
        )
        .unwrap_err();
        assert!(e.contains("`gpio` is already an island of s.toml"), "{e}");
        let e = parse(
            "b.toml",
            &doc("[power]\nwake_kinds = [\"handle\"]\n"),
            Some(("s.toml", &base)),
        )
        .unwrap_err();
        assert!(
            e.contains("b.toml: [power] wake_kinds: a board states only"),
            "{e}"
        );
        let e = parse("s.toml", &doc("[power]\nislands_add = [\"x\"]\n"), None).unwrap_err();
        assert!(e.contains("islands_add is a board's"), "{e}");
    }

    #[test]
    fn a_board_past_the_mask_is_refused() {
        let base = doc(SILICON);
        let many: Vec<String> = (0..61).map(|i| format!("\"a{i}\"")).collect();
        let board = doc(&format!("[power]\nislands_add = [{}]\n", many.join(", ")));
        let e = parse("b.toml", &board, Some(("s.toml", &base))).unwrap_err();
        assert!(e.contains("to 65 islands"), "{e}");
    }

    #[test]
    fn gates_loses_state_and_calibrated_drift_read_in() {
        let text = SILICON
            .replace(
                "wake_kinds = [\"interrupt\"]",
                "loses_state = [\"osc\"]\nwake_kinds = [\"interrupt\"]",
            )
            .replace(
                "drift_ppm = 100\n",
                "drift_ppm = 100\ncalibrated_ppm = 20\n",
            )
            .replace(
                "stops = [\"peri\", \"osc\"]",
                "stops = [\"osc\"]\ngates = [\"peri\"]",
            );
        let f = parse("x.toml", &doc(&text), None).unwrap();
        assert_eq!(f.loses_state, f.mask(["osc"]).unwrap());
        assert_eq!(f.clocks[0].calibrated_ppm, Some(20));
        assert_eq!(f.states[1].gates, f.mask(["peri"]).unwrap());
        assert_eq!(f.states[1].stops, f.mask(["osc"]).unwrap());
        // A gate the state also stops, and a calibration that gains nothing.
        let e = refusal(&text.replace("gates = [\"peri\"]", "gates = [\"osc\"]"));
        assert!(e.contains("`deep` (state 1) gates"), "{e}");
        let e = refusal(&text.replace("calibrated_ppm = 20", "calibrated_ppm = 100"));
        assert!(e.contains("`t0` calibrated_ppm must be less"), "{e}");
        let e = refusal(&text.replace("loses_state = [\"osc\"]", "loses_state = [\"pll\"]"));
        assert!(e.contains("loses_state: `pll` is not one of"), "{e}");
    }

    #[test]
    fn a_block_map_reads_in() {
        let f = parse("x.toml", &doc(SILICON), None).unwrap();
        assert_eq!(f.block_classes(), ["gpio", "uart", "console.usb"]);
        assert_eq!(f.blocks[0].block.needs, Islands::NONE);
        assert_eq!(f.blocks[0].block.wakes, f.mask(["gpio"]).unwrap());
        assert_eq!(f.blocks[1].block.needs, f.mask(["peri", "osc"]).unwrap());
        assert_eq!(f.blocks[1].held, None);
        assert_eq!(f.blocks[2].held, Some(Held::Attached));
        assert_eq!(f.blocks[2].block.period_us, 8000);
        assert_eq!(f.blocks[1].block.period_us, 0);
    }

    #[test]
    fn a_block_map_is_held_to_its_rules() {
        let e = refusal(&SILICON.replace("needs = [\"peri\", \"osc\"]", "needs = [\"pll\"]"));
        assert!(
            e.contains("[[power.blocks]] `uart` needs: `pll` is not one of"),
            "{e}"
        );
        let e = refusal(&SILICON.replace("class = \"uart\"", "class = \"gpio\""));
        assert!(e.contains("a second block of this class"), "{e}");
        let e = refusal(&SILICON.replace("class = \"uart\"", "class = \"Uart\""));
        assert!(e.contains("not a class name"), "{e}");
        let e = refusal(&SILICON.replace("held = \"attached\"\n", ""));
        assert!(e.contains("`console.usb` held is required"), "{e}");
        let e = refusal(&SILICON.replace(
            "wakes = [\"peri\"]",
            "wakes = [\"peri\"]\nheld = \"always\"",
        ));
        assert!(
            e.contains("`uart` held is stated only for a kernel service"),
            "{e}"
        );
        let e =
            refusal(&SILICON.replace("wakes = [\"peri\"]", "wakes = [\"peri\"]\nperiod_us = 5"));
        assert!(e.contains("`uart` period_us is stated only"), "{e}");
        let e = refusal(&SILICON.replace("held = \"attached\"", "held = \"window\""));
        assert!(e.contains("window_us is required"), "{e}");
        let ok = SILICON.replace(
            "held = \"attached\"",
            "held = \"window\"\nwindow_us = 10000000",
        );
        let f = parse("x.toml", &doc(&ok), None).unwrap();
        assert_eq!(f.blocks[2].held, Some(Held::Window(10_000_000)));
        let e = refusal(&SILICON.replace("period_us = 8000", "period_us = 8000\nwindow_us = 1"));
        assert!(e.contains("window_us is stated only"), "{e}");
    }

    #[test]
    fn a_map_is_required_where_a_state_stops_more_than_a_clock() {
        let cut = SILICON.find("[[power.blocks]]").unwrap();
        let e = refusal(&SILICON[..cut]);
        assert!(
            e.contains("[[power.blocks]] is required: state `deep` stops or gates `peri`"),
            "{e}"
        );
        // A ladder whose only deeper state stops its clock's island needs none.
        let clock_only = SILICON[..cut].replace(
            "stops = [\"peri\", \"osc\"]\nwakes_from = [\"timer\", \"gpio\"]\nresume = \"in_place\"\nclock = \"t0\"",
            "stops = [\"timer\"]\nwakes_from = [\"gpio\"]\nresume = \"in_place\"",
        );
        assert!(parse("x.toml", &doc(&clock_only), None).is_ok());
    }

    #[test]
    fn a_board_adds_blocks_on_its_islands() {
        let base = doc(SILICON);
        let board = doc(
            "[power]\nislands_add = [\"radio\"]\n\n[[power.blocks_add]]\nclass = \"spi.radio\"\n\
             needs = [\"radio\", \"peri\"]\nwakes = [\"peri\"]\nprovenance = \"estimate\"\n",
        );
        let f = parse("b.toml", &board, Some(("s.toml", &base))).unwrap();
        assert_eq!(
            f.block_classes(),
            ["gpio", "uart", "console.usb", "spi.radio"]
        );
        assert_eq!(f.blocks[3].block.needs, f.mask(["radio", "peri"]).unwrap());
        let again =
            doc("[[power.blocks_add]]\nclass = \"uart\"\nneeds = []\nprovenance = \"estimate\"\n");
        let e = parse("b.toml", &again, Some(("s.toml", &base))).unwrap_err();
        assert!(e.contains("s.toml already maps this class"), "{e}");
        let e = parse("s.toml", &doc("[power]\nblocks_add = []\n"), None).unwrap_err();
        assert!(e.contains("blocks_add is a board's"), "{e}");
    }

    #[test]
    fn a_board_states_its_inputs_masks_and_devices() {
        let base = doc(SILICON);
        let text = r#"[power]
[[power.inputs]]
name = "lid"
block = "gpio"
pin = 9
active = "falling"
provenance = "datasheet"

[[power.inputs]]
name = "keyboard"
block = "platform.irq"
irq = 41
active = "high"
provenance = "estimate"

[[power.masks]]
state = "deep"
reason = "the board hangs on its way out"
provenance = "measured"
scenario = "deep_soak"

[[power.devices]]
name = "backlight"
gpio = 12
on = "high"
off = "low"
provenance = "datasheet"
"#;
        let f = parse("b.toml", &doc(text), Some(("s.toml", &base))).unwrap();
        assert_eq!(f.inputs.len(), 2);
        assert_eq!(
            (f.inputs[0].line, f.inputs[0].active),
            (9, InputActive::Falling)
        );
        assert_eq!(
            (f.inputs[1].block.as_str(), f.inputs[1].line),
            ("platform.irq", 41)
        );
        assert!(
            !f.state_names.iter().any(|n| n == "deep"),
            "{:?}",
            f.state_names
        );
        assert_eq!(f.states.len(), f.state_names.len());
        assert_eq!(f.masked[0].reason, "the board hangs on its way out");
        assert_eq!(
            (
                f.devices[0].gpio,
                f.devices[0].on_high,
                f.devices[0].off_high
            ),
            (12, true, false)
        );
        let refused = |t: &str| parse("b.toml", &doc(t), Some(("s.toml", &base))).unwrap_err();
        let e = refused(&text.replace("pin = 9\n", "pin = 9\nirq = 3\n"));
        assert!(e.contains("one of `pin`"), "{e}");
        let e = refused(&text.replace("active = \"falling\"", "active = \"sideways\""));
        assert!(e.contains("active is one of"), "{e}");
        let e = refused(&text.replace("state = \"deep\"", "state = \"idle\""));
        assert!(e.contains("cannot be masked"), "{e}");
        let e = refused(&text.replace("state = \"deep\"", "state = \"nope\""));
        assert!(e.contains("not a state of the ladder"), "{e}");
        let e = refused(&text.replace("off = \"low\"", "off = \"high\""));
        assert!(e.contains("different levels"), "{e}");
    }

    #[test]
    fn a_host_states_whether_it_suspends_the_node() {
        let f = parse("x.toml", &doc(SILICON), None).unwrap();
        assert!(!f.suspension_imposed && f.background_floor_ms.is_none());
        let t = SILICON.replace(
            "wake_kinds = [\"interrupt\"]\n",
            "wake_kinds = [\"interrupt\"]\nsuspension = \"imposed\"\nbackground_floor_ms = 60000\n",
        );
        let f = parse("x.toml", &doc(&t), None).unwrap();
        assert!(f.suspension_imposed);
        assert_eq!(f.background_floor_ms, Some(60000));
        let e = refusal(&t.replace("suspension = \"imposed\"\n", ""));
        assert!(e.contains("only beside suspension"), "{e}");
        let wasm = include_str!("../../targets/host/wasm.toml");
        let f = parse("wasm.toml", &toml::from_str(wasm).unwrap(), None).unwrap();
        assert!(f.suspension_imposed);
    }

    /// Every target of the catalog states a ladder its kernel can be built
    /// with: every silicon and host its own, every board its base's.
    #[test]
    fn a_break_even_is_derived_from_energy_where_currents_are_known() {
        let text = SILICON
            .replace(
                "wake_kinds = [\"interrupt\"]\n",
                "wake_kinds = [\"interrupt\"]\nrun_ua = 10000\n",
            )
            .replace("exit_us = 1\n", "exit_us = 1\ncurrent_ua = 5000\n")
            .replace(
                "exit_us = 100\n",
                "exit_us = 100\ncurrent_ua = 1000\nwake_slots = 2\n",
            );
        let f = parse("x.toml", &doc(&text), None).unwrap();
        // (10 + 100) us at 10 mA against 4 mA saved each us: 110 × 9000 / 4000.
        assert_eq!(f.states[1].break_even_us, 248);
        assert_eq!(f.states[1].wake_slots, Some(2));
        assert_eq!(f.states[0].wake_slots, None);
        assert_eq!(break_even(10, 100, 5000, 4999, 10000, 0).unwrap(), 550_110);
        assert_eq!(break_even(0, 10, 5000, 1, 5001, 77).unwrap(), 77);
        let e = refusal(&text.replace("current_ua = 1000", "current_ua = 6000"));
        assert!(e.contains("`deep` current_ua 6000 is not below"), "{e}");
        let e = refusal(&text.replace("wake_slots = 2\n", "wake_slots = 2\nbreak_even_us = 9\n"));
        assert!(e.contains("`deep` break_even_us is derived"), "{e}");
    }

    #[test]
    fn memory_and_pool_zones_read_in_and_are_held_to_their_rules() {
        let reboot = SILICON
            .replace(
                "islands = [\"timer\", \"gpio\", \"peri\", \"osc\"]",
                "islands = [\"timer\", \"gpio\", \"peri\", \"osc\", \"lo\", \"hi\"]",
            )
            .replace(
                "\n[[power.blocks]]\nclass = \"gpio\"",
                r#"
[[power.states]]
name = "off"
scope = "chip"
stops = ["peri", "osc"]
wakes_from = ["timer", "gpio"]
resume = "reboot"
retains = ["lo", "hi"]
clock = "t0"
entry_us = 10
exit_us = 1000
abortable_entry = false
provenance = "estimate"

[[power.memory]]
island = "lo"
base = 0x20000000
len = 0x40000
provenance = "datasheet"

[[power.memory]]
island = "hi"
base = 0x20040000
len = 0x42000
provenance = "datasheet"

[[power.pool_zones]]
retention = "retained"
island = "lo"
base = 0x2002A000
len = 0x16000

[[power.pool_zones]]
retention = "cold"
island = "hi"
base = 0x20040000
len = 0x42000

[[power.blocks]]
class = "gpio""#,
            );
        let f = parse("x.toml", &doc(&reboot), None).unwrap();
        assert_eq!(f.memory.len(), 2);
        assert_eq!(f.memory[1].base, 0x2004_0000);
        let (r, c) = f.pool_zones.unwrap();
        assert_eq!((r.island, r.len, c.island, c.len), (4, 0x16000, 5, 0x42000));
        let e = refusal(&reboot.replace(
            "base = 0x20040000\nlen = 0x42000\nprovenance",
            "base = 0x2003F000\nlen = 0x42000\nprovenance",
        ));
        assert!(e.contains("[[power.memory]] ranges 0 and 1 overlap"), "{e}");
        let e = refusal(&reboot.replace("retains = [\"lo\", \"hi\"]", "retains = [\"lo\"]"));
        assert!(e.contains("no reboot state retains"), "{e}");
        let e = refusal(&reboot.replace("base = 0x2002A000", "base = 0x20029000"));
        assert!(
            e.contains("[[power.pool_zones]] the cold zone must start"),
            "{e}"
        );
        let e = refusal(&reboot.replace("retention = \"cold\"", "retention = \"retained\""));
        assert!(e.contains("#1 is `retained`"), "{e}");
    }

    #[test]
    fn operating_points_read_in_fastest_first() {
        let pts = SILICON.replace(
            "\n[[power.blocks]]\nclass = \"gpio\"",
            r#"
[[power.points]]
name = "fast"
clock_hz = 150000000
switch_us = 200
disturbs = ["peri"]
run_ua = 11000
provenance = "datasheet"

[[power.points]]
name = "slow"
clock_hz = 24000000
supply_mv = 1000
switch_us = 200
disturbs = ["peri"]
provenance = "estimate"

[[power.blocks]]
class = "gpio""#,
        );
        let f = parse("x.toml", &doc(&pts), None).unwrap();
        assert_eq!(f.point_names, ["fast", "slow"]);
        assert_eq!(f.points[0].clock_hz, 150_000_000);
        assert_eq!(f.points[0].run_ua, Some(11000));
        assert_eq!(
            (f.points[1].supply_mv, f.points[1].run_ua),
            (Some(1000), None)
        );
        assert_eq!(f.points[1].disturbs, Islands::one(2));
        let e = refusal(&pts.replace("clock_hz = 24000000", "clock_hz = 150000000"));
        assert!(
            e.contains("`slow` is no slower than the point before it"),
            "{e}"
        );
        let e = refusal(&pts.replace(
            "switch_us = 200\ndisturbs = [\"peri\"]\nrun_ua",
            "disturbs = [\"peri\"]\nrun_ua",
        ));
        assert!(e.contains("`fast` switch_us is required"), "{e}");
        let e = refusal(&pts.replace(
            "disturbs = [\"peri\"]\nrun_ua",
            "disturbs = [\"nope\"]\nrun_ua",
        ));
        assert!(e.contains("`nope` is not one of [power] islands"), "{e}");
    }

    #[test]
    fn the_rp2350_lists_four_points_and_its_clk_sys_blocks_follow_it() {
        let text = include_str!("../../targets/silicon/rp2350.toml");
        let f = parse("rp2350.toml", &toml::from_str(text).unwrap(), None).unwrap();
        let hz: Vec<u32> = f.points.iter().map(|p| p.clock_hz).collect();
        assert_eq!(hz, [150_000_000, 75_000_000, 48_000_000, 24_000_000]);
        assert!(f.points.iter().all(|p| p.supply_mv.is_none()));
        let clk_sys = Islands::one(f.islands.iter().position(|i| i == "clk_sys").unwrap());
        for b in &f.blocks {
            let follows = matches!(
                b.class.as_str(),
                "rp_raw.pio" | "rp_raw.pwm" | "rp_raw.i2c" | "console.usb"
            );
            assert_eq!(
                b.block.follows,
                if follows { clk_sys } else { Islands::NONE },
                "{}",
                b.class
            );
        }
        // RP2350-E12: at least a tenth faster than the 48 MHz clk_usb.
        let usb = f.blocks.iter().find(|b| b.class == "console.usb").unwrap();
        assert_eq!(usb.block.min_hz, 48_000_000 / 10 * 11);
    }

    #[test]
    fn a_block_states_a_minimum_clock_only_beside_the_clock_it_follows() {
        let text = include_str!("../../targets/silicon/rp2350.toml");
        let min = "follows = [\"clk_sys\"]\nmin_hz = 52800000\n";
        assert_eq!(text.matches(min).count(), 1);
        let parsed = |t: &str| parse("t.toml", &toml::from_str(t).unwrap(), None);
        let e = parsed(&text.replace(min, "min_hz = 52800000\n")).unwrap_err();
        assert!(e.contains("min_hz is stated only beside follows"), "{e}");
        let e = parsed(&text.replace(min, "follows = [\"clk_sys\"]\nmin_hz = 0\n")).unwrap_err();
        assert!(e.contains("min_hz must be at least 1"), "{e}");
    }

    #[test]
    fn every_catalog_target_states_a_valid_ladder() {
        crate::target::check_power_catalog().unwrap();
    }
}
