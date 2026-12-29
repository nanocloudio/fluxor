//! The power report and the battery gate (docs/architecture/power.md §9 to
//! §11): what a composed graph's domains ask of their target's ladder, the
//! deepest state each can reach, what keeps it from the next one down, and
//! how often its timers wake it in an hour.
//!
//! Everything here is a pure function of the target's power facts
//! ([`PowerFacts`]: its ladder and block map) and a static account of the
//! graph ([`Domain`]): the holds its drivers and the kernel's services take,
//! the wake sources its modules declare, its cadences and the modules stepped
//! every pass. `fluxor build` gathers that account from the composed graph
//! and prints [`lines`]; a board that declares a battery is held to
//! [`gate`]. The kernel never needs any of it.
//!
//! Two floors are computed per domain, by [`power::select`] with the quiet
//! lasting for ever and the graph's shortest deadline:
//!
//! - **the floor its demand allows** (`F_req`): the graph's wakes, their
//!   latency and the memory its retained data occupies ([`Grant`]), holding
//!   nothing: a reboot state that keeps that memory is in reach;
//! - **the floor it reaches** (`F_act`): the same with every hold that lasts
//!   whatever happens: each `holds = "instance"` driver's hardware for as
//!   long as its handles are open, and the kernel services held always.
//!
//! A hold that lasts only while something outside the graph holds (a bus
//! attached, a sink subscribed, bytes queued) or that a driver takes around
//! its own use (`holds = "dynamic"`) is reported and not counted. A battery
//! board passes rule 2 when the two floors are the same state.

use crate::target_power::{Held, PowerFacts};
use fluxor_contracts::graph::plan::{self, ZoneDemand};
use fluxor_contracts::power::chip::{self, Quiet};
use fluxor_contracts::power::point::ClockNeed;
use fluxor_contracts::power::{
    self, Clock, Islands, Ladder, QuietStatement, Resume, Scope, Selection, Window, UNBOUNDED_US,
};

/// The microseconds in the hour wakes are counted over.
pub const HOUR_US: u64 = 3_600_000_000;

/// The most wakes the hour's count simulates before it reports the count as
/// past it: a graph that wakes more often than every 360 µs has no hour worth
/// counting to the wake.
pub const MAX_SIMULATED_WAKES: u64 = 10_000_000;

/// A board's battery facts (`[battery]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Battery {
    /// The cell's capacity.
    pub battery_mah: u32,
    /// The most timed wakes an hour its graphs may take.
    pub max_wakes_per_hour: u32,
    /// The average current the board is meant to draw, where stated: shown
    /// beside the estimate, never a verdict.
    pub budget_ua: Option<u32>,
}

/// How a hold lasts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HoldKind {
    /// A driver holding for as long as its handles are open.
    Instance,
    /// A driver holding only around its own use.
    Dynamic,
    /// A kernel service, held as its block says.
    Service(Held),
}

impl HoldKind {
    /// Whether the floor the graph reaches counts it: it lasts whatever
    /// happens outside the graph.
    pub fn counted(self) -> bool {
        matches!(self, HoldKind::Instance | HoldKind::Service(Held::Always))
    }

    /// Whether a periodic deadline of a service held so is owed whatever
    /// happens outside the graph.
    fn unconditional(held: Held) -> bool {
        matches!(held, Held::Always | Held::Never)
    }

    fn words(self) -> String {
        match self {
            HoldKind::Instance => "for as long as its handle is open (holds = \"instance\")".into(),
            HoldKind::Dynamic => "only around its own use (holds = \"dynamic\")".into(),
            HoldKind::Service(h) => format!("{} (a kernel service)", h.condition()),
        }
    }
}

/// A hold some module or kernel service takes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hold {
    /// The module instance, or the kernel service, that holds.
    pub who: String,
    /// The block class it holds through.
    pub class: String,
    pub needs: Islands,
    pub kind: HoldKind,
}

/// A wake source a module declares (`wakes`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WakeSource {
    pub who: String,
    pub class: String,
    /// The islands its events sit on; every island where the target maps no
    /// block for the class.
    pub wakes: Islands,
    /// Whether the target maps the class.
    pub mapped: bool,
    /// The longest one of its events may wait to be served.
    pub latency_us: u32,
}

/// A static window a module is stepped in, relative to its last due time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cadence {
    pub who: String,
    pub earliest_us: u64,
    pub latest_us: u64,
}

/// A kernel deadline owed every `period_us` while its islands run and its
/// service is held (the watchdog's feed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Periodic {
    pub who: String,
    pub needs: Islands,
    pub period_us: u64,
    pub held: Held,
}

/// Where a graph's retained data lies: the memory a reboot state must keep
/// for it, as the build placed it in the kernel pool's zones
/// (`graph::plan::carve_zones`) and wrote into the boot config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    /// The memory islands the retained data occupies.
    pub retain: Islands,
    /// The kernel's tables (at their bound), the retained groups' state and
    /// the rings, in bytes.
    pub retained_bytes: u64,
    /// The cold groups' state, in bytes.
    pub cold_bytes: u64,
    /// Every module is in a cold group.
    pub every_group_cold: bool,
    /// The pool's retained zone: its island and bytes. None on a target
    /// whose pool has no zones, where every island is retained.
    pub zone: Option<(u8, u64)>,
}

impl Default for Grant {
    /// No zones: the graph keeps every island, and no reboot state is in
    /// reach.
    fn default() -> Self {
        Self {
            retain: Islands::ALL,
            retained_bytes: 0,
            cold_bytes: 0,
            every_group_cold: false,
            zone: None,
        }
    }
}

/// One instance's share of the pool, for [`grant`]: its state charge and
/// whether its group is cold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Resident {
    pub bytes: u64,
    pub cold: bool,
}

/// The grant of a graph of `instances` on `facts`' target: its retained data
/// (`tables` bytes of kernel tables, `rings` bytes of rings, `elastic` bytes
/// of elastic grants and the retained instances' state) and its cold data
/// placed in the target's pool zones. Every ring is counted retained, an
/// upper bound on the kernel's placement, which puts a ring with both ends
/// cold in the cold zone. The default grant where the target's pool has no
/// zones; an error naming the bytes where the pool cannot hold the graph.
pub fn grant(
    facts: &PowerFacts,
    tables: u64,
    rings: u64,
    elastic: u64,
    instances: &[Resident],
) -> Result<Grant, String> {
    let Some((retained, cold)) = facts.pool_zones else {
        return Ok(Grant::default());
    };
    let mut demand = ZoneDemand {
        retained: tables + rings + elastic,
        cold: 0,
        every_group_cold: !instances.is_empty() && instances.iter().all(|i| i.cold),
    };
    for i in instances {
        if i.cold {
            demand.cold += i.bytes;
        } else {
            demand.retained += i.bytes;
        }
    }
    let carve = plan::carve_zones(&retained, &cold, &demand).map_err(|o| {
        format!(
            "the graph's data is {} and the kernel pool holds {}",
            kib(o.need),
            kib(o.room)
        )
    })?;
    Ok(Grant {
        retain: carve.retain,
        retained_bytes: demand.retained,
        cold_bytes: demand.cold,
        every_group_cold: demand.every_group_cold,
        zone: Some((retained.island, retained.len)),
    })
}

/// `bytes` in whole KiB, rounded up.
fn kib(bytes: u64) -> String {
    format!("{} KiB", bytes.div_ceil(1024))
}

/// Why reboot state `n` of `facts` keeps less than `g` asks; none when it
/// keeps everything the graph's retained data occupies.
pub fn reboot_reason(facts: &PowerFacts, n: usize, g: &Grant) -> Option<String> {
    let s = &facts.states[n];
    if s.resume != Resume::Reboot || s.retains.contains(g.retain) {
        return None;
    }
    let name = &facts.state_names[n];
    let Some((island, zone)) = g.zone else {
        return Some(format!(
            "{name} boots the node again keeping only {}, and the target's kernel pool has no \
             retained zone to place the graph's retained data in",
            list(facts, s.retains)
        ));
    };
    let zone_island = list(facts, Islands::one(island.into()));
    if s.retains.is_empty() {
        return Some(format!(
            "{name} keeps no memory, and the graph's retained groups keep {} in {}: only a \
             graph whose every group is cold reaches it",
            kib(g.retained_bytes),
            list(facts, g.retain)
        ));
    }
    if g.retained_bytes > zone {
        return Some(format!(
            "{name} keeps only {}, and the graph's retained data is {}, past the {} of the \
             kernel pool's retained zone in {zone_island}",
            list(facts, s.retains),
            kib(g.retained_bytes),
            kib(zone)
        ));
    }
    Some(format!(
        "{name} keeps only {}, and the graph's data occupies {}",
        list(facts, s.retains),
        list(facts, g.retain)
    ))
}

/// The report's line for each reboot state of `facts`: granted, with where
/// the graph's retained data lies, or why not.
pub fn grant_lines(facts: &PowerFacts, g: &Grant) -> Vec<String> {
    let mut out = Vec::new();
    for (n, s) in facts.states.iter().enumerate() {
        if s.resume != Resume::Reboot {
            continue;
        }
        let name = &facts.state_names[n];
        match reboot_reason(facts, n, g) {
            None => {
                let at = match g.zone {
                    _ if g.every_group_cold => "every group is cold: nothing is kept".to_string(),
                    Some((island, zone)) if g.retained_bytes <= zone => format!(
                        "retained data {} of the {} retained zone in {}",
                        kib(g.retained_bytes),
                        kib(zone),
                        list(facts, Islands::one(island.into()))
                    ),
                    _ => format!(
                        "retained data {} in {}",
                        kib(g.retained_bytes),
                        list(facts, g.retain)
                    ),
                };
                out.push(format!("  power:   {name} granted: {at}"));
            }
            Some(why) => out.push(format!("  power:   {name} not granted: {why}")),
        }
    }
    out
}

/// One domain of the graph as the report sees it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Domain {
    pub index: u8,
    /// Its name in the graph, where it has one.
    pub name: Option<String>,
    /// Its tick: an every-pass module's period, and a wake source's default
    /// latency.
    pub tick_us: u32,
    /// Its passes run back to back (a `poll` domain): it never waits.
    pub polls: bool,
    /// Its passes run on a fixed period (a `timer` domain).
    pub period_us: Option<u32>,
    /// The modules stepped every pass.
    pub every_pass: Vec<String>,
    pub cadences: Vec<Cadence>,
    /// Every hold of its modules and of the kernel's services.
    pub holds: Vec<Hold>,
    pub wakes: Vec<WakeSource>,
    /// The kernel's periodic deadlines.
    pub periodic: Vec<Periodic>,
    /// Where the node's retained data lies.
    pub grant: Grant,
}

/// The kernel services' holds and periodic deadlines a target's block map
/// states, for every domain of a graph on it.
pub fn services(facts: &PowerFacts) -> (Vec<Hold>, Vec<Periodic>) {
    let mut holds = Vec::new();
    let mut periodic = Vec::new();
    for b in &facts.blocks {
        let Some(held) = b.held else { continue };
        if !b.block.needs.is_empty() && held != Held::Never {
            holds.push(Hold {
                who: b.class.clone(),
                class: b.class.clone(),
                needs: b.block.needs,
                kind: HoldKind::Service(held),
            });
        }
        if b.block.period_us != 0 {
            periodic.push(Periodic {
                who: b.class.clone(),
                needs: b.block.needs,
                period_us: u64::from(b.block.period_us),
                held,
            });
        }
    }
    (holds, periodic)
}

/// The block-map entries a grant reaches: the class it names, and every
/// claim class under it (`<grant>.<family>`), as the needs and wakes of
/// their union. None where the map names neither.
pub fn grant_block(facts: &PowerFacts, grant: &str) -> Option<(Islands, Islands)> {
    let mut found = None;
    for b in &facts.blocks {
        let under = b
            .class
            .strip_prefix(grant)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'));
        if under {
            let (n, w) = found.unwrap_or((Islands::NONE, Islands::NONE));
            found = Some((n.union(b.block.needs), w.union(b.block.wakes)));
        }
    }
    found
}

/// The islands whose clock the blocks a grant reaches follow: the
/// `follows` of the class it names and of every claim class under it.
pub fn grant_follows(facts: &PowerFacts, grant: &str) -> Islands {
    facts
        .blocks
        .iter()
        .filter(|b| {
            b.class
                .strip_prefix(grant)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
        })
        .fold(Islands::NONE, |m, b| m.union(b.block.follows))
}

/// A module that holds a block whose timing follows a clock an operating
/// point changes, and what it needs of the clock: its manifest's `clock`,
/// or fixed where it states none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClockHolder {
    pub who: String,
    pub class: String,
    pub need: ClockNeed,
    /// The need is the default for a module that states no `clock`.
    pub defaulted: bool,
}

/// The report's line for each state the board masks out of its base's
/// ladder, with the board's reason.
pub fn mask_lines(facts: &PowerFacts) -> Vec<String> {
    facts
        .masked
        .iter()
        .map(|m| format!("  power:   {} masked by the board: {}", m.state, m.reason))
        .collect()
}

/// The report's line for each operating point of `facts`: eligible, or why
/// not. The first point is the one the chip boots at, so it is always
/// eligible. A slower point is out of reach where a holder in the graph
/// keeps the clock fixed, where it is below a holder's minimum, or where it
/// or the first point states no current, so racing to idle cannot be
/// weighed against it. No lines for a target with fewer than two points.
pub fn point_lines(facts: &PowerFacts, holders: &[ClockHolder]) -> Vec<String> {
    let mut out = Vec::new();
    if facts.points.len() < 2 {
        return out;
    }
    let fixed: Vec<&ClockHolder> = holders.iter().filter(|h| h.need.fixed).collect();
    let need = holders.iter().fold(ClockNeed::NONE, |n, h| n.merge(h.need));
    let first = facts.points[0];
    for (i, p) in facts.points.iter().enumerate() {
        let name = &facts.point_names[i];
        let mhz = format!("{} MHz", p.clock_hz / 1_000_000);
        if i == 0 {
            out.push(format!(
                "  power:   point {name} ({mhz}) eligible: the clock it boots at"
            ));
            continue;
        }
        let why = if let Some(h) = fixed.first() {
            Some(format!(
                "`{}` holds {} and keeps the clock fixed{}",
                h.who,
                h.class,
                if h.defaulted {
                    " (its manifest states no `clock`)"
                } else {
                    ""
                }
            ))
        } else if p.clock_hz < need.min_hz {
            let h = holders
                .iter()
                .find(|h| h.need.min_hz == need.min_hz)
                .map_or(String::new(), |h| format!("`{}` ", h.who));
            Some(format!("{h}needs at least {} MHz", need.min_hz / 1_000_000))
        } else if p.run_ua.is_none() || first.run_ua.is_none() {
            Some(format!(
                "{} states no run_ua, so its energy cannot be weighed against racing to idle",
                if p.run_ua.is_none() {
                    "it"
                } else {
                    "the first point"
                }
            ))
        } else {
            None
        };
        out.push(match why {
            None => format!(
                "  power:   point {name} ({mhz}) eligible{}",
                kept_out_by(facts, p)
            ),
            Some(w) => format!("  power:   point {name} ({mhz}) not eligible: {w}"),
        });
    }
    out
}

/// The kernel services that keep `point` out while they hold, being below
/// their block's minimum, as the end of its line; empty where none does.
fn kept_out_by(facts: &PowerFacts, point: &fluxor_contracts::power::point::Point) -> String {
    facts
        .blocks
        .iter()
        .filter(|b| b.block.follows.intersects(point.disturbs) && point.clock_hz < b.block.min_hz)
        .filter_map(|b| {
            b.held
                .map(|h| format!(", not {} ({})", h.condition(), b.class))
        })
        .collect()
}

/// Where the hour's wakes come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Wakes {
    /// A module stepped every pass, or a domain that polls: as many as
    /// passes.
    Unbounded(String),
    /// More than [`MAX_SIMULATED_WAKES`].
    Past(u64),
    /// The count, and what each came from, largest first.
    Counted { total: u64, by: Vec<(String, u64)> },
}

/// What the report says of one domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainReport {
    pub index: u8,
    pub name: Option<String>,
    /// The deepest state its demand allows, holding nothing.
    pub floor_req: u8,
    /// The deepest state it reaches with the holds that always last.
    pub floor_act: u8,
    /// Why the state after `floor_act` is out of reach, one reason each.
    pub chain: Vec<String>,
    /// The holds counted in `floor_act` that stop a state down to
    /// `floor_req`, named.
    pub blocking_holds: Vec<String>,
    /// Holds not counted, and what they would cost while they last.
    pub uncounted: Vec<String>,
    pub wakes: Wakes,
    /// The average supply current over the hour, where every state it
    /// waits in states one: residency times `current_ua`, the kernel's
    /// running time aside.
    pub current_ua: Option<u64>,
}

/// The ladder `facts` states with each clock at its calibrated drift: what
/// the kernel selects by once it has calibrated.
fn calibrated(facts: &PowerFacts) -> Vec<Clock> {
    facts
        .clocks
        .iter()
        .map(|c| Clock {
            drift_ppm: c.calibrated_ppm.unwrap_or(c.drift_ppm),
            ..*c
        })
        .collect()
}

/// A domain's statement, with `holds`, at `now`, its deadlines starting
/// from `now`.
fn statement(d: &Domain, holds: Islands, now: u64) -> QuietStatement {
    let mut q = QuietStatement::IDLE;
    q.retain = d.grant.retain;
    q.holds = holds;
    for w in &d.wakes {
        q.wakes = q.wakes.union(w.wakes);
        q.latency_us = q.latency_us.min(w.latency_us);
        q.wake_slots = q.wake_slots.saturating_add(1);
    }
    let deadline = shortest_deadline(d).map(|(_, e, l)| Window {
        earliest: now + e,
        latest: now + l,
    });
    q.deadline = deadline;
    for p in d
        .periodic
        .iter()
        .filter(|p| HoldKind::unconditional(p.held))
    {
        let at = now + p.period_us;
        q = q.merge(QuietStatement::owned_by(
            p.needs,
            Window {
                earliest: at,
                latest: at,
            },
        ));
    }
    q
}

/// The domain's shortest unconditional deadline: one tick for a module
/// stepped every pass, a timer domain's period, or its shortest cadence by
/// its latest end; who it is, its earliest and latest.
fn shortest_deadline(d: &Domain) -> Option<(String, u64, u64)> {
    if let Some(who) = d.every_pass.first() {
        let t = u64::from(d.tick_us);
        return Some((format!("`{who}` steps every pass"), t, t));
    }
    let mut best: Option<(String, u64, u64)> = d.period_us.map(|p| {
        (
            "the domain's timer period".to_string(),
            u64::from(p),
            u64::from(p),
        )
    });
    for c in &d.cadences {
        if best.as_ref().is_none_or(|b| c.latest_us < b.2) {
            best = Some((format!("`{}`'s cadence", c.who), c.earliest_us, c.latest_us));
        }
    }
    best
}

/// The quiet a floor assumes: long enough to have stepped past every
/// break-even.
const FOREVER: u64 = 1 << 50;

fn floor(ladder: &Ladder<'_>, d: &Domain, holds: Islands, peers: &[&Domain]) -> Selection {
    at(ladder, statement(d, holds, FOREVER), peers, FOREVER, 0)
}

/// The state a domain under `q` at `now`, quiet since `since`, reaches while
/// the domains on the node's other cores (`peers`) are quiet too, as the
/// kernel's last quiet core selects it (`fluxor_contracts::power::chip`):
/// with no peers, the chip's own; with peers, a `chip` state only where
/// their statements at `now`, with the holds they always count, allow it.
fn at(
    ladder: &Ladder<'_>,
    q: QuietStatement,
    peers: &[&Domain],
    now: u64,
    since: u64,
) -> Selection {
    let own = Quiet {
        statement: q,
        since,
    };
    let mut cores = vec![own];
    cores.extend(peers.iter().map(|p| Quiet {
        statement: statement(p, counted(p), now),
        since,
    }));
    chip::reached(ladder, &own, &cores, now)
}

/// The holds counted in the floor a domain reaches.
fn counted(d: &Domain) -> Islands {
    d.holds
        .iter()
        .filter(|h| h.kind.counted())
        .fold(Islands::NONE, |m, h| m.union(h.needs))
}

fn list(facts: &PowerFacts, m: Islands) -> String {
    let n = facts.names_of(m);
    if n.is_empty() {
        "nothing".into()
    } else {
        n.join(", ")
    }
}

fn us(t: u64) -> String {
    if t >= 1_000_000 && t.is_multiple_of(1_000_000) {
        format!("{} s", t / 1_000_000)
    } else if t >= 1_000 && t.is_multiple_of(1_000) {
        format!("{} ms", t / 1_000)
    } else {
        format!("{t} us")
    }
}

/// Why state `n` is out of reach for `d` with `holds`: each reason, worded
/// for the report.
fn chain(
    facts: &PowerFacts,
    ladder: &Ladder<'_>,
    d: &Domain,
    holds: Islands,
    peers: &[&Domain],
    n: usize,
) -> Vec<String> {
    let s = &ladder.states[n];
    let name = &facts.state_names[n];
    let mut out = Vec::new();
    for who in &d.every_pass {
        out.push(format!(
            "`{who}` steps every pass (steps = \"every_pass\"): its domain is due every {}",
            us(u64::from(d.tick_us))
        ));
    }
    if d.polls {
        out.push("the domain polls (exec: poll): its passes never wait".into());
    }
    for h in d.holds.iter().filter(|h| h.kind.counted()) {
        let stopped = Islands(h.needs.0 & s.stops.0);
        if !stopped.is_empty() {
            out.push(format!(
                "`{}` holds {} through `{}` {}, and {name} stops {}",
                h.who,
                list(facts, h.needs),
                h.class,
                h.kind.words(),
                list(facts, stopped)
            ));
        }
    }
    let ends = Islands(s.wakes_from.0 & !(s.gates.0 & !holds.0));
    for w in &d.wakes {
        let missing = Islands(w.wakes.0 & !ends.0);
        if missing.is_empty() {
            continue;
        }
        if !w.mapped {
            out.push(format!(
                "`{}` arms a wake on `{}`, which the target maps to no block, so it may sit on \
                 any island and only a state woken from every island serves it",
                w.who, w.class
            ));
        } else {
            out.push(format!(
                "`{}` arms a wake on `{}` ({}), and {name} {} {}",
                w.who,
                w.class,
                list(facts, w.wakes),
                if s.gates.intersects(missing) {
                    "gates, so cannot be woken from,"
                } else {
                    "cannot be woken from"
                },
                list(facts, missing)
            ));
        }
    }
    let leave = u64::from(s.exit_us)
        + if s.abortable_entry {
            0
        } else {
            u64::from(s.entry_us)
        };
    for w in &d.wakes {
        if u64::from(w.latency_us) < leave && w.latency_us != UNBOUNDED_US {
            out.push(format!(
                "`{}`'s wake on `{}` is to be served within {}, and leaving {name} takes {}",
                w.who,
                w.class,
                us(u64::from(w.latency_us)),
                us(leave)
            ));
        }
    }
    if s.scope == Scope::Chip
        && !peers.is_empty()
        && usize::from(floor(ladder, d, holds, &[]).state) >= n
    {
        let named: Vec<String> = peers
            .iter()
            .map(|p| format!("domain {}", p.index))
            .collect();
        out.push(format!(
            "{name} stops every core, and {} on another core keeps it out",
            named.join(", ")
        ));
    }
    if let Some(n_slots) = s.wake_slots.filter(|&n| d.wakes.len() > usize::from(n)) {
        out.push(format!(
            "the graph arms {} event wakes, and {name} has {n_slots} wake slots",
            d.wakes.len()
        ));
    }
    if let Some(why) = reboot_reason(facts, n, &d.grant) {
        out.push(why);
    }
    if out.is_empty() {
        out.push(window_reason(facts, ladder, d, holds, n));
    }
    out
}

/// Why a state every other rule admits is not entered for the domain's
/// deadline.
fn window_reason(
    facts: &PowerFacts,
    ladder: &Ladder<'_>,
    d: &Domain,
    holds: Islands,
    n: usize,
) -> String {
    let s = &ladder.states[n];
    let name = &facts.state_names[n];
    let running = power::running_in(ladder.islands, s, holds);
    // The deadline owed in it: the shortest of the unconditional one and
    // the periodic deadlines whose islands it leaves running.
    let mut owed: Option<(String, u64)> = shortest_deadline(d).map(|(w, _, l)| (w, l));
    for p in d
        .periodic
        .iter()
        .filter(|p| HoldKind::unconditional(p.held))
    {
        if running.contains(p.needs) && owed.as_ref().is_none_or(|o| p.period_us < o.1) {
            owed = Some((format!("the {} deadline", p.who), p.period_us));
        }
    }
    let Some((who, span)) = owed else {
        return format!("{name} is not reached: nothing else holds it back");
    };
    let Some(clock) = s.clock.and_then(|c| ladder.clocks.get(usize::from(c))) else {
        return format!(
            "{name} keeps no clock, and {who} is owed every {}",
            us(span)
        );
    };
    let margin = power::margin_us(clock, span);
    let need = u64::from(s.entry_us) + u64::from(s.exit_us) + margin;
    if span < u64::from(s.break_even_us) {
        format!(
            "{who} comes every {}, short of {name}'s break-even of {}",
            us(span),
            us(u64::from(s.break_even_us))
        )
    } else {
        format!(
            "{who} comes every {}, and entering and leaving {name} with its clock's margin \
             takes {}",
            us(span),
            us(need)
        )
    }
}

/// The report of one domain of a graph on `facts`' target.
///
/// `peers` are the graph's domains on the node's other cores: a `chip` state
/// is reached only where every one of them allows it too.
pub fn analyse(facts: &PowerFacts, d: &Domain, peers: &[&Domain]) -> DomainReport {
    let clocks = calibrated(facts);
    let ladder = Ladder {
        clocks: &clocks,
        ..facts.ladder()
    };
    let holds = counted(d);
    let req = floor(&ladder, d, Islands::NONE, peers);
    let act = floor(&ladder, d, holds, peers);
    let next = usize::from(act.state) + 1;
    let chain = if next < ladder.states.len() {
        chain(facts, &ladder, d, holds, peers, next)
    } else {
        Vec::new()
    };
    let mut blocking_holds = Vec::new();
    for h in d.holds.iter().filter(|h| h.kind.counted()) {
        let stops = (next..=usize::from(req.state))
            .filter_map(|i| ladder.states.get(i))
            .any(|s| s.stops.intersects(h.needs));
        if stops {
            blocking_holds.push(format!(
                "`{}` holds {} through `{}` {}",
                h.who,
                list(facts, h.needs),
                h.class,
                h.kind.words()
            ));
        }
    }
    let mut uncounted = Vec::new();
    for h in d.holds.iter().filter(|h| !h.kind.counted()) {
        let with = floor(&ladder, d, holds.union(h.needs), peers);
        let cost = if with.state < act.state {
            format!(
                "; while it lasts the floor is {}",
                facts.state_names[usize::from(with.state)]
            )
        } else {
            String::new()
        };
        uncounted.push(format!(
            "`{}` holds {} through `{}` {}{cost}",
            h.who,
            list(facts, h.needs),
            h.class,
            h.kind.words()
        ));
    }
    let (wakes, current_ua) = hour(&ladder, d, holds, peers);
    DomainReport {
        index: d.index,
        name: d.name.clone(),
        floor_req: req.state,
        floor_act: act.state,
        chain,
        blocking_holds,
        uncounted,
        wakes,
        current_ua,
    }
}

/// One timer of the hour's count.
struct Timer {
    who: String,
    earliest: u64,
    latest: u64,
    /// For a cadence, its window after its last due time; a periodic
    /// deadline is fed at every wake instead.
    every: Option<(u64, u64)>,
    needs: Islands,
}

/// The hour's timed wakes, by simulating the kernel's selection over the
/// domain's static timers (§5.4 coalescing: a wake is due for every timer
/// whose earliest end it has passed), and the average current where every
/// state it waits in states one.
fn hour(
    ladder: &Ladder<'_>,
    d: &Domain,
    holds: Islands,
    peers: &[&Domain],
) -> (Wakes, Option<u64>) {
    if let Some(who) = d.every_pass.first() {
        return (Wakes::Unbounded(format!("`{who}` steps every pass")), None);
    }
    if d.polls {
        return (Wakes::Unbounded("the domain polls".into()), None);
    }
    let mut timers: Vec<Timer> = Vec::new();
    for c in &d.cadences {
        timers.push(Timer {
            who: format!("`{}` cadence", c.who),
            earliest: c.earliest_us,
            latest: c.latest_us,
            every: Some((c.earliest_us, c.latest_us)),
            needs: Islands::NONE,
        });
    }
    if let Some(p) = d.period_us {
        let p = u64::from(p);
        timers.push(Timer {
            who: "timer period".into(),
            earliest: p,
            latest: p,
            every: Some((p, p)),
            needs: Islands::NONE,
        });
    }
    let fed: Vec<&Periodic> = d
        .periodic
        .iter()
        .filter(|p| HoldKind::unconditional(p.held))
        .collect();
    for p in &fed {
        timers.push(Timer {
            who: p.who.clone(),
            earliest: p.period_us,
            latest: p.period_us,
            every: None,
            needs: p.needs,
        });
    }
    // A service held for a window at boot holds its islands for its first
    // stretch of the hour.
    let windows: Vec<(u64, Islands)> = d
        .holds
        .iter()
        .filter_map(|h| match h.kind {
            HoldKind::Service(Held::Window(w)) => Some((u64::from(w), h.needs)),
            _ => None,
        })
        .collect();
    let s0 = &ladder.states[0];
    let spin = u64::from(s0.exit_us)
        + s0.clock
            .and_then(|c| ladder.clocks.get(usize::from(c)))
            .map_or(1, |c| u64::from(c.resolution_us));
    let mut now = 0u64;
    let mut quiet_since = 0u64;
    let mut total = 0u64;
    let mut by: Vec<(String, u64)> = Vec::new();
    let mut charge = |who: &str| match by.iter_mut().find(|(w, _)| w == who) {
        Some(e) => e.1 += 1,
        None => by.push((who.to_string(), 1)),
    };
    let mut residency = vec![0u64; ladder.states.len()];
    while now < HOUR_US {
        if total >= MAX_SIMULATED_WAKES {
            return (Wakes::Past(MAX_SIMULATED_WAKES), None);
        }
        let held = windows
            .iter()
            .filter(|(w, _)| now < *w)
            .fold(holds, |m, (_, n)| m.union(*n));
        let mut q = QuietStatement::IDLE;
        q.retain = d.grant.retain;
        q.holds = held;
        for w in &d.wakes {
            q.wakes = q.wakes.union(w.wakes);
            q.latency_us = q.latency_us.min(w.latency_us);
            q.wake_slots = q.wake_slots.saturating_add(1);
        }
        for t in &timers {
            let w = Window {
                earliest: t.earliest,
                latest: t.latest,
            };
            q = if t.every.is_some() {
                q.merge(QuietStatement {
                    deadline: Some(w),
                    ..QuietStatement::IDLE
                })
            } else {
                q.merge(QuietStatement::owned_by(t.needs, w))
            };
        }
        let sel = at(ladder, q, peers, now, quiet_since);
        let Some(wake_at) = sel.wake_at else {
            residency[usize::from(sel.state)] += HOUR_US - now;
            break;
        };
        let state = &ladder.states[usize::from(sel.state)];
        let at = wake_at.max(now);
        residency[usize::from(sel.state)] += at.min(HOUR_US) - now;
        if at >= HOUR_US {
            break;
        }
        let mut t = (at + u64::from(state.exit_us)).max(now + 1);
        let next_due = timers.iter().map(|x| x.earliest).min();
        if let Some(e) = next_due {
            // A wake this close to the work is the work's: the core waits the
            // rest out in state 0.
            if e > t && e - t <= spin {
                t = e;
            }
        }
        total += 1;
        let due: Vec<usize> = (0..timers.len())
            .filter(|&i| timers[i].earliest <= t && timers[i].every.is_some())
            .collect();
        // The timer the wake was armed for: the owed one in the state with the
        // least latest end.
        let running = power::running_in(ladder.islands, state, held);
        let owed = timers
            .iter()
            .filter(|x| x.every.is_some() || running.contains(x.needs))
            .min_by_key(|x| x.latest);
        if let Some(&first) = due.first() {
            charge(&timers[first].who);
            for i in due {
                let (e, l) = timers[i].every.unwrap_or_default();
                timers[i].earliest = t + e;
                timers[i].latest = t + l;
            }
            quiet_since = t;
        } else if let Some(x) = owed.filter(|x| x.every.is_none() && !sel.chained) {
            // A kernel deadline every wake meets: this one was for it.
            let who = x.who.clone();
            charge(&who);
            quiet_since = t;
        } else if sel.chained {
            charge("chained alarm");
        } else if q
            .window_in(power::running_in(ladder.islands, state, held))
            .is_some()
        {
            charge("margin (woke early for the clock's drift)");
        } else {
            charge("step down the ladder");
        }
        // Every wake feeds the kernel's periodic deadlines.
        for (x, p) in timers
            .iter_mut()
            .filter(|x| x.every.is_none())
            .zip(fed.iter())
        {
            x.earliest = t + p.period_us;
            x.latest = t + p.period_us;
        }
        now = t;
    }
    by.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let current = ladder
        .states
        .iter()
        .zip(&residency)
        .filter(|(_, r)| **r > 0)
        .map(|(s, r)| s.current_ua.map(|c| u128::from(c) * u128::from(*r)))
        .sum::<Option<u128>>()
        .map(|charge| (charge / u128::from(HOUR_US)) as u64);
    (Wakes::Counted { total, by }, current)
}

/// The report's lines for `reports` of a graph on `facts`' target.
pub fn lines(
    facts: &PowerFacts,
    reports: &[DomainReport],
    battery: Option<&Battery>,
) -> Vec<String> {
    let mut out = Vec::new();
    for r in reports {
        let label = match &r.name {
            Some(n) => format!("domain {} `{n}`", r.index),
            None => format!("domain {}", r.index),
        };
        let act = &facts.state_names[usize::from(r.floor_act)];
        let wakes = match &r.wakes {
            Wakes::Unbounded(why) => format!("timed wakes unbounded ({why})"),
            Wakes::Past(n) => format!("more than {n} timed wakes an hour"),
            Wakes::Counted { total, by } => {
                let parts: Vec<String> = by.iter().map(|(w, n)| format!("{w} {n}")).collect();
                if parts.is_empty() {
                    format!("{total} timed wakes an hour")
                } else {
                    format!("{total} timed wakes an hour ({})", parts.join(", "))
                }
            }
        };
        let req = if r.floor_req == r.floor_act {
            String::new()
        } else {
            format!(
                "; its wakes, latency and banks allow {}",
                facts.state_names[usize::from(r.floor_req)]
            )
        };
        out.push(format!("  power: {label} floor {act}{req}; {wakes}"));
        if let Some(next) = facts.state_names.get(usize::from(r.floor_act) + 1) {
            out.push(format!("  power:   {next} is out of reach:"));
            for c in &r.chain {
                out.push(format!("  power:     {c}"));
            }
        }
        for u in &r.uncounted {
            out.push(format!("  power:   not counted: {u}"));
        }
        let budget = battery
            .and_then(|b| b.budget_ua)
            .map_or(String::new(), |b| format!(" against a budget of {b} uA"));
        match r.current_ua {
            Some(c) => out.push(format!(
                "  power:   estimate {c} uA asleep{budget} (residency times each state's current_ua; never a verdict)"
            )),
            None => out.push(format!(
                "  power:   no current estimate: a state it waits in states no current_ua{budget}"
            )),
        }
    }
    out
}

/// The battery gate over `reports`: every refusal, each naming its rule and
/// reason. Empty when the graph passes.
///
/// 1. No module is stepped every pass, and no domain polls.
/// 2. Each domain reaches the floor its demand allows: the holds that
///    always last keep it from no state its wakes, latency and banks allow.
/// 3. The timed wakes an hour, summed over the domains, are within
///    `max_wakes_per_hour`.
pub fn gate(
    facts: &PowerFacts,
    domains: &[Domain],
    reports: &[DomainReport],
    b: &Battery,
) -> Vec<String> {
    let mut out = Vec::new();
    for d in domains {
        for who in &d.every_pass {
            out.push(format!(
                "rule 1: `{who}` steps every pass (steps = \"every_pass\"), which wakes the core \
                 every tick of domain {}",
                d.index
            ));
        }
        if d.polls {
            out.push(format!(
                "rule 1: domain {} polls (exec: poll): its passes never wait",
                d.index
            ));
        }
    }
    for r in reports {
        if r.floor_act != r.floor_req {
            out.push(format!(
                "rule 2: domain {} reaches {}, and its wakes, latency and banks allow {}; held \
                 by: {}",
                r.index,
                facts.state_names[usize::from(r.floor_act)],
                facts.state_names[usize::from(r.floor_req)],
                if r.blocking_holds.is_empty() {
                    r.chain.join("; ")
                } else {
                    r.blocking_holds.join("; ")
                }
            ));
        }
    }
    let mut total = 0u64;
    let mut bounded = true;
    for r in reports {
        match &r.wakes {
            Wakes::Counted { total: t, .. } => total += t,
            Wakes::Past(n) => total += n,
            Wakes::Unbounded(_) => bounded = false,
        }
    }
    if bounded && total > u64::from(b.max_wakes_per_hour) {
        out.push(format!(
            "rule 3: {total} timed wakes an hour, past the board's max_wakes_per_hour of {}",
            b.max_wakes_per_hour
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A two-core MCU-like ladder: a core wait, a chip sleep gating the
    /// peripheral and USB clocks, a dormant state on a slow always-on clock,
    /// and a reboot state.
    const MCU: &str = r#"
[power]
islands = ["us_timer", "clk_sys", "clk_peri", "clk_usb", "pll_usb", "xosc", "gpio", "aon", "core_domain", "sram"]
loses_state = ["core_domain"]
wake_kinds = ["interrupt"]

[[power.clocks]]
name = "us_timer"
island = "us_timer"
resolution_us = 1
drift_ppm = 100
alarm_step_us = 1
alarm_max_us = 4294967295
provenance = "datasheet"

[[power.clocks]]
name = "aon"
island = "aon"
resolution_us = 1000
drift_ppm = 50000
calibrated_ppm = 100
alarm_step_us = 1000
alarm_max_us = 4294967295
provenance = "estimate"

[[power.states]]
name = "idle"
scope = "core"
wakes_from = ["us_timer", "clk_sys", "clk_peri", "clk_usb", "gpio", "aon"]
resume = "in_place"
clock = "us_timer"
entry_us = 0
exit_us = 1
abortable_entry = true
provenance = "estimate"

[[power.states]]
name = "sleep"
scope = "chip"
gates = ["clk_peri", "clk_usb"]
wakes_from = ["us_timer", "clk_sys", "clk_peri", "clk_usb", "gpio", "aon"]
resume = "in_place"
clock = "us_timer"
entry_us = 5
exit_us = 10
abortable_entry = true
current_ua = 1000
provenance = "estimate"

[[power.states]]
name = "dormant"
scope = "chip"
stops = ["us_timer", "clk_sys", "clk_peri", "clk_usb", "pll_usb", "xosc"]
wakes_from = ["gpio", "aon"]
resume = "in_place"
clock = "aon"
entry_us = 50
exit_us = 1500
abortable_entry = false
current_ua = 100
provenance = "estimate"

[[power.states]]
name = "power_down"
scope = "chip"
stops = ["us_timer", "clk_sys", "clk_peri", "clk_usb", "pll_usb", "xosc", "core_domain"]
wakes_from = ["gpio", "aon"]
resume = "reboot"
retains = ["sram"]
clock = "aon"
entry_us = 100
exit_us = 5000
abortable_entry = false
provenance = "estimate"

[[power.blocks]]
class = "gpio"
wakes = ["gpio"]
provenance = "datasheet"

[[power.blocks]]
class = "raw.adc"
needs = ["pll_usb", "xosc"]
wakes = ["clk_sys"]
provenance = "datasheet"

[[power.blocks]]
class = "raw.uart"
needs = ["clk_peri", "xosc"]
wakes = ["clk_peri"]
provenance = "datasheet"

[[power.blocks]]
class = "console.usb"
needs = ["clk_usb", "pll_usb", "xosc"]
wakes = ["clk_usb"]
held = "attached"
period_us = 8000
provenance = "estimate"

[[power.blocks]]
class = "watchdog"
needs = ["xosc"]
held = "never"
period_us = 2000000
provenance = "datasheet"

[[power.blocks]]
class = "clock.calibrate"
needs = ["xosc", "us_timer"]
held = "window"
window_us = 10000000
provenance = "estimate"
"#;

    fn facts() -> PowerFacts {
        crate::target_power::parse("mcu.toml", &toml::from_str(MCU).unwrap(), None).unwrap()
    }

    /// One domain with the target's services and a `sensor` on a cadence of
    /// `period_ms`, due at the period and stepped by the period and an
    /// eighth.
    fn sensor(f: &PowerFacts, period_ms: u64) -> Domain {
        let (holds, periodic) = services(f);
        let p = period_ms * 1000;
        Domain {
            index: 0,
            name: Some("main".into()),
            tick_us: 1000,
            cadences: vec![Cadence {
                who: "sensor".into(),
                earliest_us: p,
                latest_us: p + p / 8,
            }],
            holds,
            periodic,
            ..Domain::default()
        }
    }

    fn state(f: &PowerFacts, name: &str) -> u8 {
        f.state_names.iter().position(|n| n == name).unwrap() as u8
    }

    fn total(w: &Wakes) -> u64 {
        match w {
            Wakes::Counted { total, .. } => *total,
            other => panic!("{other:?}"),
        }
    }

    fn battery(max: u32) -> Battery {
        Battery {
            battery_mah: 2000,
            max_wakes_per_hour: max,
            budget_ua: Some(50),
        }
    }

    #[test]
    fn a_minute_sensor_reaches_dormant_and_wakes_once_a_minute() {
        let f = facts();
        let d = sensor(&f, 60_000);
        let r = analyse(&f, &d, &[]);
        assert_eq!(r.floor_act, state(&f, "dormant"), "{r:?}");
        assert_eq!(r.floor_req, r.floor_act);
        // The cadence is served at its latest end (67.5 s less the wake's
        // margin), so about 53 an hour, plus the watchdog's feeds during the
        // boot calibration window, while the crystal is held.
        let Wakes::Counted { total, by } = &r.wakes else {
            panic!("{r:?}")
        };
        assert_eq!(*total, 59, "{by:?}");
        assert_eq!(by[1], ("watchdog".to_string(), 6), "{by:?}");
        assert!(gate(&f, &[d], std::slice::from_ref(&r), &battery(120)).is_empty());
        // power_down keeps only the retained memory, and this target's pool
        // has no retained zone: the chain says so.
        assert!(
            r.chain.iter().any(
                |c| c.contains("power_down boots the node again keeping only sram")
                    && c.contains("has no retained zone")
            ),
            "{:?}",
            r.chain
        );
        // The USB console's hold is named, and what it would cost.
        assert!(
            r.uncounted
                .iter()
                .any(|u| u.contains("`console.usb` holds clk_usb, pll_usb, xosc")
                    && u.contains("while its bus is attached")
                    && u.contains("the floor is sleep")),
            "{:?}",
            r.uncounted
        );
    }

    #[test]
    fn an_instance_hold_keeps_the_domain_from_dormant_and_fails_rule_2() {
        let f = facts();
        let mut d = sensor(&f, 60_000);
        d.holds.push(Hold {
            who: "adc_driver".into(),
            class: "raw.adc".into(),
            needs: f.mask(["pll_usb", "xosc"]).unwrap(),
            kind: HoldKind::Instance,
        });
        let r = analyse(&f, &d, &[]);
        assert_eq!(r.floor_act, state(&f, "sleep"));
        assert_eq!(r.floor_req, state(&f, "dormant"));
        assert!(
            r.chain.iter().any(|c| c.contains(
                "`adc_driver` holds pll_usb, xosc through `raw.adc` for as long as its handle \
                 is open (holds = \"instance\"), and dormant stops pll_usb, xosc"
            )),
            "{:?}",
            r.chain
        );
        // In sleep the watchdog is owed every 2 s: 1800 an hour on top.
        assert_eq!(total(&r.wakes), 1800, "{r:?}");
        let refusals = gate(&f, &[d], &[r], &battery(120));
        assert!(
            refusals
                .iter()
                .any(|e| e.starts_with("rule 2: domain 0 reaches sleep")
                    && e.contains("`adc_driver`")),
            "{refusals:?}"
        );
        assert!(
            refusals.iter().any(|e| e.starts_with("rule 3:")),
            "{refusals:?}"
        );
    }

    #[test]
    fn a_dynamic_hold_is_reported_and_not_counted() {
        let f = facts();
        let mut d = sensor(&f, 60_000);
        d.holds.push(Hold {
            who: "adc_driver".into(),
            class: "raw.adc".into(),
            needs: f.mask(["pll_usb", "xosc"]).unwrap(),
            kind: HoldKind::Dynamic,
        });
        let r = analyse(&f, &d, &[]);
        assert_eq!(r.floor_act, state(&f, "dormant"));
        assert!(r
            .uncounted
            .iter()
            .any(|u| u.contains("`adc_driver`") && u.contains("holds = \"dynamic\"")));
    }

    #[test]
    fn every_pass_is_unbounded_and_fails_rule_1() {
        let f = facts();
        let mut d = sensor(&f, 60_000);
        d.every_pass.push("radio".into());
        let r = analyse(&f, &d, &[]);
        assert_eq!(r.wakes, Wakes::Unbounded("`radio` steps every pass".into()));
        assert!(r.chain[0].contains("`radio` steps every pass"));
        let refusals = gate(&f, &[d], &[r], &battery(120));
        assert!(
            refusals
                .iter()
                .any(|e| e.starts_with("rule 1: `radio` steps every pass")),
            "{refusals:?}"
        );
    }

    #[test]
    fn a_wake_source_bounds_the_floor_by_its_islands_and_latency() {
        let f = facts();
        // A uart receive wakes from clk_peri, which dormant stops and sleep
        // gates unless held: the floor is idle.
        let mut d = sensor(&f, 60_000);
        d.wakes.push(WakeSource {
            who: "serial".into(),
            class: "raw.uart".into(),
            wakes: f.mask(["clk_peri"]).unwrap(),
            mapped: true,
            latency_us: 1000,
        });
        let r = analyse(&f, &d, &[]);
        assert_eq!(r.floor_act, state(&f, "idle"));
        assert_eq!(r.floor_req, r.floor_act, "a wake is demand, not a hold");
        assert!(
            r.chain
                .iter()
                .any(|c| c
                    .contains("`serial` arms a wake on `raw.uart` (clk_peri), and sleep gates")),
            "{:?}",
            r.chain
        );
        // A gpio edge needing service within 1 ms: dormant's 1550 us exit is
        // too slow.
        let mut d = sensor(&f, 60_000);
        d.wakes.push(WakeSource {
            who: "button".into(),
            class: "gpio".into(),
            wakes: f.mask(["gpio"]).unwrap(),
            mapped: true,
            latency_us: 1000,
        });
        let r = analyse(&f, &d, &[]);
        assert_eq!(r.floor_act, state(&f, "sleep"));
        assert!(
            r.chain.iter().any(|c| c
                .contains("`button`'s wake on `gpio` is to be served within 1 ms, and leaving dormant takes 1550 us")),
            "{:?}",
            r.chain
        );
        // An unmapped class may sit anywhere.
        let mut d = sensor(&f, 60_000);
        d.wakes.push(WakeSource {
            who: "x".into(),
            class: "mystery".into(),
            wakes: Islands::ALL,
            mapped: false,
            latency_us: UNBOUNDED_US,
        });
        let r = analyse(&f, &d, &[]);
        assert_eq!(r.floor_act, 0);
        assert!(r.chain.iter().any(|c| c.contains("maps to no block")));
    }

    #[test]
    fn a_domain_on_another_core_keeps_chip_states_out_of_reach() {
        let f = facts();
        let d = sensor(&f, 60_000);
        // A peer on another core stepped every pass keeps dormant out: both
        // cores are quiet only between passes; alone, the domain reaches
        // dormant.
        let mut busy = sensor(&f, 60_000);
        busy.index = 1;
        busy.every_pass = vec!["ticker".into()];
        let r = analyse(&f, &d, &[&busy]);
        assert!(r.floor_act < state(&f, "dormant"), "{r:?}");
        assert!(
            r.chain
                .iter()
                .any(|c| c.contains("dormant stops every core, and domain 1 on another core")),
            "{r:?}"
        );
        // A quiet peer leaves the chip states in reach.
        let mut idle = sensor(&f, 60_000);
        idle.index = 1;
        let r = analyse(&f, &d, &[&idle]);
        assert_eq!(r.floor_act, state(&f, "dormant"), "{r:?}");
    }

    #[test]
    fn a_short_cadence_is_named_against_the_break_even() {
        let f = facts();
        let mut d = sensor(&f, 1);
        d.periodic.clear();
        let r = analyse(&f, &d, &[]);
        assert_eq!(r.floor_act, state(&f, "sleep"));
        assert!(
            r.chain
                .iter()
                .any(|c| c.contains("`sensor`'s cadence comes every 1125 us")),
            "{:?}",
            r.chain
        );
    }

    #[test]
    fn wakes_an_hour_count_chained_alarms() {
        let mut f = facts();
        // An always-on alarm of at most 10 s: a minute's sleep is six links.
        f.clocks[1].alarm_max_us = 10_000_000;
        let mut d = sensor(&f, 60_000);
        d.holds
            .retain(|h| !matches!(h.kind, HoldKind::Service(Held::Window(_))));
        let r = analyse(&f, &d, &[]);
        let Wakes::Counted { total, by } = &r.wakes else {
            panic!("{r:?}")
        };
        let chained = by
            .iter()
            .find(|(w, _)| w == "chained alarm")
            .map_or(0, |e| e.1);
        assert!(chained >= 5 * 59, "{by:?}");
        assert_eq!(*total, chained + 59, "{by:?}");
    }

    #[test]
    fn wakes_an_hour_count_margin_chains() {
        let f = facts();
        // A window with no slack: the always-on clock wakes early by its
        // margin, a shorter dormant stay eats most of the rest, and the last
        // of it is slept on the microsecond timer: two margin links a
        // minute.
        let (holds, periodic) = services(&f);
        let d = Domain {
            index: 0,
            tick_us: 1000,
            cadences: vec![Cadence {
                who: "sensor".into(),
                earliest_us: 60_000_000,
                latest_us: 60_000_000,
            }],
            holds: holds
                .into_iter()
                .filter(|h| !matches!(h.kind, HoldKind::Service(Held::Window(_))))
                .collect(),
            periodic,
            ..Domain::default()
        };
        let r = analyse(&f, &d, &[]);
        let Wakes::Counted { total, by } = &r.wakes else {
            panic!("{r:?}")
        };
        let margin = by
            .iter()
            .find(|(w, _)| w.starts_with("margin"))
            .map_or(0, |e| e.1);
        assert_eq!(margin, 120, "{by:?}");
        assert_eq!(*total, 180, "{by:?}");
    }

    #[test]
    fn a_timer_free_graph_steps_down_and_stops_waking() {
        let f = facts();
        let mut d = Domain {
            index: 0,
            tick_us: 1000,
            ..Domain::default()
        };
        d.periodic.clear();
        let r = analyse(&f, &d, &[]);
        // No deadline at all: it steps down to dormant and waits for an event.
        assert_eq!(r.floor_act, state(&f, "dormant"));
        assert!(total(&r.wakes) <= 3, "{r:?}");
    }

    #[test]
    fn the_report_reads_as_lines() {
        let f = facts();
        let d = sensor(&f, 60_000);
        let r = analyse(&f, &d, &[]);
        let l = lines(&f, &[r], Some(&battery(120)));
        assert!(
            l[0].starts_with("  power: domain 0 `main` floor dormant; "),
            "{l:?}"
        );
        assert!(
            l[0].contains("timed wakes an hour (`sensor` cadence"),
            "{l:?}"
        );
        assert!(l[1] == "  power:   power_down is out of reach:", "{l:?}");
        assert!(
            l.iter().any(|x| x.contains("not counted: `console.usb`")),
            "{l:?}"
        );
        assert!(
            l.iter().any(|x| x.contains("against a budget of 50 uA")),
            "{l:?}"
        );
    }

    /// The battery board's own facts: the example's account passes, and the
    /// same graph with the ADC driver holding for its handle's lifetime, or
    /// with the radio stepped every pass, is refused naming the rule.
    #[test]
    fn the_battery_board_passes_the_sensor_and_refuses_its_variants() {
        let board = crate::target::catalog_target("pico2w-battery").expect("board");
        let f = board.power().expect("ladder");
        let (holds, periodic) = services(&f);
        let (adc, _) = grant_block(&f, "rp_raw").expect("claim classes");
        let sensor = Domain {
            index: 0,
            tick_us: 1000,
            cadences: vec![Cadence {
                who: "temp_sensor".into(),
                earliest_us: 60_000_000,
                latest_us: 67_500_000,
            }],
            holds: holds
                .into_iter()
                .chain([Hold {
                    who: "adc_rp".into(),
                    class: "rp_raw".into(),
                    needs: adc,
                    kind: HoldKind::Dynamic,
                }])
                .collect(),
            periodic,
            ..Domain::default()
        };
        let b = Battery {
            battery_mah: 2000,
            max_wakes_per_hour: 120,
            budget_ua: Some(50),
        };
        let r = analyse(&f, &sensor, &[]);
        assert_eq!(f.state_names[usize::from(r.floor_act)], "dormant", "{r:?}");
        assert!(total(&r.wakes) <= 120, "{r:?}");
        assert_eq!(
            gate(&f, std::slice::from_ref(&sensor), &[r], &b),
            Vec::<String>::new()
        );

        let mut held = sensor.clone();
        for h in &mut held.holds {
            if h.who == "adc_rp" {
                h.kind = HoldKind::Instance;
            }
        }
        let r = analyse(&f, &held, &[]);
        let e = gate(&f, &[held], &[r], &b);
        assert!(
            e.iter()
                .any(|x| x.starts_with("rule 2: domain 0 reaches sleep")
                    && x.contains("`adc_rp` holds")
                    && x.contains("through `rp_raw`")),
            "{e:?}"
        );

        let mut radio = sensor;
        radio.every_pass.push("cyw43".into());
        let r = analyse(&f, &radio, &[]);
        let e = gate(&f, &[radio], &[r], &b);
        assert!(
            e.iter()
                .any(|x| x.starts_with("rule 1: `cyw43` steps every pass")),
            "{e:?}"
        );
    }

    #[test]
    fn a_grant_reaches_its_class_and_the_claims_under_it() {
        let f = facts();
        let (n, w) = grant_block(&f, "raw").unwrap();
        assert_eq!(n, f.mask(["pll_usb", "xosc", "clk_peri"]).unwrap());
        assert_eq!(w, f.mask(["clk_sys", "clk_peri"]).unwrap());
        assert_eq!(
            grant_block(&f, "gpio").unwrap().1,
            f.mask(["gpio"]).unwrap()
        );
        assert_eq!(grant_block(&f, "ra"), None);
        assert_eq!(grant_block(&f, "net"), None);
    }

    /// The RP2350 silicon description's facts: its two pool zones (sram0's
    /// 76 KiB retained zone, sram1's 264 KiB cold zone) and its three reboot
    /// states.
    fn rp2350() -> PowerFacts {
        let text = include_str!("../../targets/silicon/rp2350.toml");
        crate::target_power::parse("rp2350.toml", &toml::from_str(text).unwrap(), None).unwrap()
    }

    fn line_of<'a>(lines: &'a [String], state: &str) -> &'a str {
        let at = format!("power:   {state} ");
        lines
            .iter()
            .find(|l| l.contains(&at))
            .unwrap_or_else(|| panic!("{state}: {lines:?}"))
    }

    #[test]
    fn a_small_graph_is_granted_power_down_low() {
        let f = rp2350();
        let tables = 34 * 1024;
        let instances = [
            Resident {
                bytes: 2048,
                cold: false,
            },
            Resident {
                bytes: 4096,
                cold: false,
            },
        ];
        let g = grant(&f, tables, 1024, 0, &instances).unwrap();
        let sram0 = Islands::one(f.islands.iter().position(|n| n == "sram0").unwrap());
        assert_eq!(g.retain, sram0);
        assert_eq!(g.retained_bytes, tables + 1024 + 6144);
        let lines = grant_lines(&f, &g);
        assert!(
            line_of(&lines, "power_down").contains("power_down granted"),
            "{lines:?}"
        );
        assert!(
            line_of(&lines, "power_down_low")
                .contains("power_down_low granted: retained data 41 KiB"),
            "{lines:?}"
        );
        let cold = line_of(&lines, "power_down_cold");
        assert!(
            cold.contains("not granted") && cold.contains("keeps no memory"),
            "{cold}"
        );
        // The grant is what selection asks of a reboot state.
        let low = f
            .state_names
            .iter()
            .position(|n| n == "power_down_low")
            .unwrap();
        assert!(reboot_reason(&f, low, &g).is_none());
    }

    #[test]
    fn a_graph_too_big_for_sram0_keeps_both_banks_and_misses_power_down_low() {
        let f = rp2350();
        let tables = 34 * 1024;
        // 60 KiB of retained state: with the tables, past sram0's 76 KiB
        // retained zone, though the pool holds it.
        let instances = [Resident {
            bytes: 60 * 1024,
            cold: false,
        }];
        let g = grant(&f, tables, 0, 0, &instances).unwrap();
        let both = ["sram0", "sram1"]
            .iter()
            .map(|n| f.islands.iter().position(|i| i == n).unwrap())
            .fold(Islands::NONE, |a, i| a.union(Islands::one(i)));
        assert_eq!(g.retain, both);
        let lines = grant_lines(&f, &g);
        assert!(
            line_of(&lines, "power_down").contains("power_down granted"),
            "{lines:?}"
        );
        let low = line_of(&lines, "power_down_low");
        assert!(
            low.contains("not granted")
                && low.contains("the graph's retained data is 94 KiB, past the 76 KiB")
                && low.contains("retained zone in sram0"),
            "{low}"
        );
        // Cold groups move state out of the retained zone, and it fits again.
        let cold = [Resident {
            bytes: 60 * 1024,
            cold: true,
        }];
        let g = grant(&f, tables, 0, 0, &cold).unwrap();
        assert!(line_of(&grant_lines(&f, &g), "power_down_low").contains("granted: "));
        // A graph past the whole pool is refused, in KiB.
        let huge = [Resident {
            bytes: 400 * 1024,
            cold: false,
        }];
        let e = grant(&f, tables, 0, 0, &huge).unwrap_err();
        assert!(e.contains("434 KiB") && e.contains("340 KiB"), "{e}");
    }

    #[test]
    fn a_graph_whose_every_group_is_cold_reaches_power_down_cold() {
        let f = rp2350();
        let g = grant(
            &f,
            34 * 1024,
            0,
            0,
            &[Resident {
                bytes: 1024,
                cold: true,
            }],
        )
        .unwrap();
        assert!(g.retain.is_empty());
        let lines = grant_lines(&f, &g);
        assert!(
            line_of(&lines, "power_down_cold").contains("every group is cold"),
            "{lines:?}"
        );
    }

    #[test]
    fn each_operating_point_is_eligible_or_says_why_not() {
        let f = rp2350();
        let lines = point_lines(&f, &[]);
        assert_eq!(lines.len(), 4, "{lines:?}");
        assert!(lines[0].contains("150mhz (150 MHz) eligible: the clock it boots at"));
        assert!(lines[1].ends_with("75mhz (75 MHz) eligible"), "{lines:?}");
        let usb = "eligible, not while its bus is attached (console.usb)";
        assert!(lines[2].ends_with(usb), "{lines:?}");
        assert!(lines[3].ends_with(usb), "{lines:?}");
        // A PIO driver stating no clock keeps the clock fixed.
        let pio = ClockHolder {
            who: "ws2812".into(),
            class: "rp_raw".into(),
            need: ClockNeed::FIXED,
            defaulted: true,
        };
        let lines = point_lines(&f, &[pio]);
        assert!(
            lines[1].contains(
                "not eligible: `ws2812` holds rp_raw and keeps the clock fixed (its manifest \
                 states no `clock`)"
            ),
            "{lines:?}"
        );
        // A minimum keeps the slower points out.
        let i2c = ClockHolder {
            who: "bme280".into(),
            class: "rp_raw".into(),
            need: ClockNeed::at_least(48_000_000),
            defaulted: false,
        };
        let lines = point_lines(&f, &[i2c]);
        assert!(lines[2].contains("48mhz (48 MHz) eligible"), "{lines:?}");
        assert!(
            lines[3].contains("`bme280` needs at least 48 MHz"),
            "{lines:?}"
        );
        // A point without a current is never weighed.
        let mut g = f.clone();
        g.points[2].run_ua = None;
        let lines = point_lines(&g, &[]);
        assert!(lines[2].contains("it states no run_ua"), "{lines:?}");
        // A target with one clock prints nothing.
        g.points.truncate(1);
        assert!(point_lines(&g, &[]).is_empty());
    }
}
