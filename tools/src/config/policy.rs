//! The node's operating states, from a graph: the boot configuration's
//! `PLCY` section (`fluxor_contracts::policy`).
//!
//! A graph whose modules include a user surface (a display sink, a source
//! of the user's input) and that declares no `operating_states:` gets the
//! built-in policy: `foreground` while any surface is seen, `background`
//! while every surface is hidden, in which only the groups that state a
//! `background_policy` run. A graph that declares `operating_states:` gets
//! those. Any other graph has one operating state and writes no section.
//!
//! ```yaml
//! groups:
//!   - name: playback
//!     members: [player, speaker]
//!     background_policy: audio       # audio | call | transfer | sync
//!     operating_states: [active]     # only with `operating_states:`; default every state
//!
//! operating_states:
//!   initial: sleeping
//!   states:
//!     - { name: sleeping, arms: [timer, gpio] }
//!     - { name: sampling, background: true, bound_ms: 2000 }
//!     - { name: asleep, background: true, asleep: true }   # chip idle: board inputs armed
//!   transitions:
//!     - { from: sleeping, on: deadline, to: sampling }
//!     - { from: sampling, on: done, to: sleeping }
//! ```
//!
//! What a module is comes from its manifest, never its name: a user surface
//! declares `display.scanout` or an `input.*` capability, emits a user-input
//! content type, or takes an `AccessibilityTree`; an audio sink declares
//! `audio.sample` and emits nothing.

use std::collections::HashMap;
use std::path::Path;

use serde_json::Value;

use fluxor_contracts::graph::{name_hash, Endpoint};
use fluxor_contracts::policy::{
    self, builtin, builtin_runs_in, module_flags, traits, ModulePolicy, OperatingState, PolicySpec,
    Presence, Reason, Refusal, Transition, Trigger, MAX_OPERATING_STATES, MAX_POLICY_GROUPS,
    MAX_TRANSITIONS, NO_GROUP,
};
use fluxor_contracts::power::Islands;

use crate::add_subgraph::Composition;
use crate::error::{Error, Result};
use crate::manifest::Manifest;

/// The content types a source of the user's input emits.
const INPUT_TYPES: &[&str] = &[
    "PointerEvents",
    "KeyEvents",
    "GamepadEvents",
    "MidiEvents",
    "InputBinaryState",
    "InputEvent",
    "TextEvents",
    "AccessibilityActions",
    "SurfaceTraits",
    "SwitchEvents",
];

/// Port directions, as the manifest states them.
const DIR_INPUT: u8 = 0;
const DIR_OUTPUT: u8 = 1;

fn content_type(name: &str) -> Option<u8> {
    fluxor_contracts::CONTENT_TYPES
        .iter()
        .position(|n| *n == name)
        .and_then(|i| u8::try_from(i).ok())
}

/// What a module's manifest says it is ([`module_flags`]).
pub fn flags_of(m: &Manifest) -> u8 {
    let has_cap = |c: &str| m.capabilities.iter().any(|x| x == c);
    let input_types: Vec<u8> = INPUT_TYPES.iter().filter_map(|n| content_type(n)).collect();
    let tree = content_type("AccessibilityTree");
    let outputs = m.ports.iter().filter(|p| p.direction == DIR_OUTPUT);
    let surface = has_cap("display.scanout")
        || m.capabilities.iter().any(|c| c.starts_with("input."))
        || outputs
            .clone()
            .any(|p| input_types.contains(&p.content_type))
        || m.ports
            .iter()
            .any(|p| p.direction == DIR_INPUT && Some(p.content_type) == tree);
    let sink = has_cap("audio.sample") && outputs.count() == 0;
    let gauge = if has_cap("power.battery") {
        module_flags::GAUGE
    } else {
        0
    };
    gauge
        | if sink {
            module_flags::AUDIO_SINK
        } else if surface {
            module_flags::SURFACE
        } else {
            0
        }
}

/// The `[power]` facts the policy reads from the target's description:
/// whether its platform suspends its nodes (`suspension = "imposed"`), and
/// its background floor (`background_floor_ms`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TargetPolicy {
    pub suspends: bool,
    pub background_floor_ms: Option<u32>,
}

/// Read [`TargetPolicy`] from the power facts of `target` under
/// `project_root` (`target_power`: a board's are its base's). A target that
/// does not load, or states no ladder, suspends nothing.
pub fn target_policy(target: &str, project_root: &Path) -> TargetPolicy {
    crate::target::load_target(target, project_root)
        .ok()
        .and_then(|t| t.power)
        .map(|f| TargetPolicy {
            suspends: f.suspension_imposed,
            background_floor_ms: f.background_floor_ms,
        })
        .unwrap_or_default()
}

/// One `groups:` entry, as the policy reads it.
struct Group {
    name: String,
    members: Vec<usize>,
    reason: Reason,
    states: Option<Vec<String>>,
}

fn groups(config: &Value, module_names: &[String]) -> Result<Vec<Group>> {
    let Some(list) = config.get("groups") else {
        return Ok(Vec::new());
    };
    let list = list
        .as_array()
        .ok_or_else(|| Error::Config("`groups:` is a list".into()))?;
    let mut out: Vec<Group> = Vec::new();
    for (gi, g) in list.iter().enumerate() {
        let name = g
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::Config(format!("groups[{gi}]: `name` is required")))?
            .to_string();
        let mut members = Vec::new();
        for m in g
            .get("members")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(m) = m.as_str() else {
                return Err(Error::Config(format!(
                    "group `{name}`: a member is a module name"
                )));
            };
            let i = module_names.iter().position(|n| n == m).ok_or_else(|| {
                Error::Config(format!("group `{name}`: no module `{m}` in the graph"))
            })?;
            if let Some(other) = out.iter().find(|o| o.members.contains(&i)) {
                return Err(Error::Config(format!(
                    "module `{m}` is in groups `{}` and `{name}`: a module is in one group",
                    other.name
                )));
            }
            members.push(i);
        }
        let reason = match g.get("background_policy") {
            None => Reason::None,
            Some(v) => v.as_str().and_then(Reason::from_name).ok_or_else(|| {
                Error::Config(format!(
                    "group `{name}`: background_policy is one of {}: the reason it may \
                         run while every surface is hidden",
                    Reason::NAMES.join(", ")
                ))
            })?,
        };
        let states = match g.get("operating_states") {
            None => None,
            Some(v) => Some(
                v.as_array()
                    .ok_or_else(|| {
                        Error::Config(format!(
                            "group `{name}`: operating_states is a list of state names"
                        ))
                    })?
                    .iter()
                    .map(|s| {
                        s.as_str().map(str::to_string).ok_or_else(|| {
                            Error::Config(format!(
                                "group `{name}`: operating_states is a list of state names"
                            ))
                        })
                    })
                    .collect::<Result<Vec<_>>>()?,
            ),
        };
        out.push(Group {
            name,
            members,
            reason,
            states,
        });
    }
    if out.len() > MAX_POLICY_GROUPS {
        return Err(Error::Config(format!(
            "{} groups: a graph states at most {MAX_POLICY_GROUPS}",
            out.len()
        )));
    }
    Ok(out)
}

/// A graph's declared operating states: their names, the states, the
/// transitions and the initial state's index.
type Declared = (Vec<String>, Vec<OperatingState>, Vec<Transition>, u8);

/// The declared `operating_states:`: names, states, transitions, initial.
fn declared_states(
    config: &Value,
    islands: &dyn Fn(&[String]) -> std::result::Result<Islands, String>,
) -> Result<Option<Declared>> {
    let Some(os) = config.get("operating_states") else {
        return Ok(None);
    };
    let bad = |what: String| Error::Config(format!("operating_states: {what}"));
    let list = os
        .get("states")
        .and_then(Value::as_array)
        .ok_or_else(|| bad("`states` is a list".into()))?;
    if list.is_empty() || list.len() > MAX_OPERATING_STATES {
        return Err(bad(format!(
            "1 to {MAX_OPERATING_STATES} states, not {}",
            list.len()
        )));
    }
    let mut names = Vec::new();
    let mut states = Vec::new();
    for s in list {
        let name = s
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| bad("each state has a `name`".into()))?
            .to_string();
        if names.contains(&name) {
            return Err(bad(format!("state `{name}` is named twice")));
        }
        let arms = match s.get("arms") {
            None => Islands::ALL,
            Some(v) => {
                let list: Vec<String> = v
                    .as_array()
                    .ok_or_else(|| bad(format!("state `{name}`: `arms` is a list of islands")))?
                    .iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect();
                islands(&list).map_err(|e| bad(format!("state `{name}`: {e}")))?
            }
        };
        let flag = |key: &str| s.get(key).and_then(Value::as_bool).unwrap_or(false);
        let mut t = 0u8;
        if flag("background") {
            t |= traits::BACKGROUND;
        } else if s
            .get("surfaces_shown")
            .and_then(Value::as_bool)
            .unwrap_or(true)
        {
            t |= traits::SURFACES_SHOWN;
        }
        if flag("reconfigure") {
            t |= traits::RECONFIGURE;
        }
        if flag("asleep") {
            if t & traits::BACKGROUND == 0 {
                return Err(bad(format!(
                    "state `{name}`: asleep is chip idle, a background state: say \
                     `background: true` too"
                )));
            }
            t |= traits::ASLEEP;
        }
        let bound_ms = s
            .get("bound_ms")
            .and_then(Value::as_u64)
            .map_or(0, |n| u32::try_from(n).unwrap_or(u32::MAX));
        if bound_ms != 0 && t & traits::BACKGROUND == 0 {
            return Err(bad(format!(
                "state `{name}`: bound_ms bounds a background state's wake"
            )));
        }
        states.push(OperatingState {
            name_hash: name_hash(name.as_bytes()),
            arms,
            traits: t,
            bound_ms,
        });
        names.push(name);
    }
    let index = |n: &str| {
        names
            .iter()
            .position(|x| x == n)
            .map(|i| i as u8)
            .ok_or_else(|| bad(format!("no state `{n}`")))
    };
    let initial = match os.get("initial").and_then(Value::as_str) {
        Some(n) => index(n)?,
        None => 0,
    };
    let mut transitions = Vec::new();
    for t in os
        .get("transitions")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let field = |k: &str| {
            t.get(k)
                .and_then(Value::as_str)
                .ok_or_else(|| bad(format!("each transition has `from`, `on` and `to`: {t}")))
        };
        let on = field("on")?;
        let on = Trigger::from_name(on).ok_or_else(|| {
            bad(format!(
                "`on: {on}` is none of {}",
                Trigger::NAMES.join(", ")
            ))
        })?;
        transitions.push(Transition {
            from: index(field("from")?)?,
            on,
            to: index(field("to")?)?,
        });
    }
    if transitions.len() > MAX_TRANSITIONS {
        return Err(bad(format!("at most {MAX_TRANSITIONS} transitions")));
    }
    for t in &transitions {
        if matches!(t.on, Trigger::Done | Trigger::Bound)
            && !states[usize::from(t.from)].background()
        {
            return Err(bad(format!(
                "`on: {}` leaves only a background state, and `{}` is none",
                t.on.name(),
                names[usize::from(t.from)]
            )));
        }
        if t.on == Trigger::Input && states[usize::from(t.from)].traits & traits::ASLEEP == 0 {
            return Err(bad(format!(
                "`on: input` leaves only an asleep state (the one that arms the board's \
                 inputs), and `{}` is none",
                names[usize::from(t.from)]
            )));
        }
    }
    Ok(Some((names, states, transitions, initial)))
}

/// What the policy pass is given.
pub struct Inputs<'a> {
    pub config: &'a Value,
    /// The declared modules' instance names, by module index.
    pub module_names: &'a [String],
    /// Their manifests, by instance name.
    pub manifests: &'a HashMap<String, Manifest>,
    /// The composed graph: the declared modules, then its fans.
    pub composition: &'a Composition,
    pub target: &'a str,
    pub project_root: &'a Path,
}

/// The `PLCY` section for a graph, or none when it has one operating state.
///
/// # Errors
/// A malformed `groups:` or `operating_states:` entry, or a rule the policy
/// breaks, naming the modules and groups.
pub fn section(i: &Inputs<'_>) -> Result<Option<Vec<u8>>> {
    let Some(spec) = spec(i)? else {
        return Ok(None);
    };
    policy::encode(&spec)
        .map(Some)
        .map_err(|e| Error::Config(format!("operating states: {e}")))
}

/// The policy for a graph, or none when it has one operating state.
///
/// # Errors
/// See [`section`].
pub fn spec(i: &Inputs<'_>) -> Result<Option<PolicySpec>> {
    let names = i.module_names;
    let groups = groups(i.config, names)?;
    let declared_flags: Vec<u8> = names
        .iter()
        .map(|n| i.manifests.get(n).map_or(0, flags_of))
        .collect();
    let has_surface = declared_flags
        .iter()
        .any(|f| f & module_flags::SURFACE != 0);
    let power = || {
        crate::target::load_target(i.target, i.project_root)
            .ok()
            .and_then(|t| t.power)
    };
    let islands = |list: &[String]| -> std::result::Result<Islands, String> {
        let facts = power().ok_or_else(|| format!("target `{}` states no islands", i.target))?;
        facts
            .mask(list.iter().map(String::as_str))
            .map_err(|n| format!("target `{}` has no island `{n}`", i.target))
    };
    let declared = declared_states(i.config, &islands)?;
    if declared.is_none() && !has_surface {
        if let Some(g) = groups.iter().find(|g| g.reason != Reason::None) {
            return Err(Error::Config(format!(
                "group `{}`: background_policy says what runs while every surface is \
                 hidden, and this graph has no user surface (no display sink, no source of \
                 the user's input)",
                g.name
            )));
        }
        if let Some(g) = groups.iter().find(|g| g.states.is_some()) {
            return Err(Error::Config(format!(
                "group `{}`: operating_states names states of `operating_states:`, which \
                 this graph does not declare",
                g.name
            )));
        }
        presence_check(i, None)?;
        return Ok(None);
    }
    let (state_names, states, transitions, initial) = match declared {
        Some(d) => d,
        None => {
            let (s, t) = builtin();
            (
                vec!["foreground".to_string(), "background".to_string()],
                s.to_vec(),
                t.to_vec(),
                policy::FOREGROUND,
            )
        }
    };
    let builtin_policy = i.config.get("operating_states").is_none();
    let all_states: u8 = ((1u16 << states.len()) - 1) as u8;
    // Each declared module's record.
    let mut modules: Vec<ModulePolicy> = declared_flags
        .iter()
        .map(|&flags| ModulePolicy {
            runs_in: if builtin_policy {
                builtin_runs_in(Reason::None)
            } else {
                all_states
            },
            group: NO_GROUP,
            reason: Reason::None,
            flags,
        })
        .collect();
    for (gi, g) in groups.iter().enumerate() {
        let runs_in = match (&g.states, builtin_policy) {
            (Some(_), true) => {
                return Err(Error::Config(format!(
                    "group `{}`: operating_states names states of `operating_states:`, \
                     which this graph does not declare (its states are the built-in \
                     foreground and background: say `background_policy` instead)",
                    g.name
                )))
            }
            (Some(list), false) => {
                let mut m = 0u8;
                for s in list {
                    let k = state_names.iter().position(|n| n == s).ok_or_else(|| {
                        Error::Config(format!("group `{}`: no operating state `{s}`", g.name))
                    })?;
                    m |= 1 << k;
                }
                m
            }
            (None, true) => builtin_runs_in(g.reason),
            (None, false) => all_states,
        };
        for &m in &g.members {
            modules[m].runs_in = runs_in;
            modules[m].group = gi as u8;
            modules[m].reason = g.reason;
        }
    }
    // A fan runs when the module it fans does.
    for fan in &i.composition.fans {
        let of = fan.of.new_index().and_then(|k| modules.get(k).copied());
        modules.push(ModulePolicy {
            flags: 0,
            ..of.unwrap_or(ModulePolicy {
                runs_in: all_states,
                group: NO_GROUP,
                reason: Reason::None,
                flags: 0,
            })
        });
    }
    let edges: Vec<(u16, u16)> = i
        .composition
        .edges
        .iter()
        .filter_map(|e| match (e.from, e.to) {
            (Endpoint::New(a), Endpoint::New(b)) => Some((a, b)),
            _ => None,
        })
        .collect();
    let timed: Vec<bool> = i
        .composition
        .modules
        .iter()
        .map(|m| m.wake.cadence_earliest_ms > 0 || m.wake.every_pass)
        .collect();
    let target_policy = target_policy(i.target, i.project_root);
    let spec = PolicySpec {
        initial,
        surface_count: u8::from(has_surface),
        background_floor_ms: target_policy
            .background_floor_ms
            .unwrap_or(policy::DEFAULT_BACKGROUND_FLOOR_MS),
        low_charge_permille: low_charge_permille(i.config)?,
        states,
        transitions,
        modules,
    };
    let node = |k: u16| -> String {
        let k = usize::from(k);
        names.get(k).cloned().unwrap_or_else(|| {
            let fan = &i.composition.fans[k - names.len()];
            let of = fan
                .of
                .new_index()
                .and_then(|j| names.get(j))
                .map_or("a lane", String::as_str);
            format!("the fan of `{of}`")
        })
    };
    let group_of = |k: u16| -> String {
        spec.modules
            .get(usize::from(k))
            .and_then(|m| groups.get(usize::from(m.group)))
            .map_or("no group".to_string(), |g| format!("group `{}`", g.name))
    };
    let state = |s: u8| state_names[usize::from(s)].clone();
    policy::check(&spec, &edges, &timed).map_err(|r| {
        Error::Config(match r {
            Refusal::SurfaceInBackground { module, state: s } => format!(
                "`{}` ({}) is a user surface and runs in background state `{}`: a user \
                 surface runs only while it is seen",
                node(module),
                group_of(module),
                state(s)
            ),
            Refusal::WiredToSurface {
                module,
                surface,
                state: s,
            } => format!(
                "`{}` ({}) runs in background state `{}` and is wired to the user surface \
                 `{}`: a group wired to a user surface runs only while it is seen. Move \
                 what must run unseen into a module of its own and give its group the \
                 background_policy",
                node(module),
                group_of(module),
                state(s),
                node(surface)
            ),
            Refusal::DependsOnWithheld { from, to, state: s } => format!(
                "`{}` feeds `{}` ({}), which runs in background state `{}`, and `{}` ({}) \
                 does not run there: put `{}` in `{}`'s group or another group that runs \
                 in `{}`",
                node(from),
                node(to),
                group_of(to),
                state(s),
                node(from),
                group_of(from),
                node(from),
                node(to),
                state(s)
            ),
            Refusal::AudioWithoutSink { group } => format!(
                "group `{}`: background_policy audio runs it while its audio sink is \
                 audible, and it holds no audio sink",
                groups
                    .get(usize::from(group))
                    .map_or("?", |g| g.name.as_str())
            ),
            Refusal::DeadlineNeverFires { state: s } => format!(
                "operating_states: `on: deadline` leaves `{}`, and no module it withholds \
                 has a cadence that could fire it",
                state(s)
            ),
            Refusal::ChargeWithoutGauge { state: s } => format!(
                "operating_states: `on: low_charge` or `on: charged` leaves `{}`, and the \
                 graph has no fuel gauge (a module declaring `power.battery`) or no \
                 `low_charge_permille`",
                state(s)
            ),
        })
    })?;
    presence_check(i, Some((&spec, target_policy)))?;
    Ok(Some(spec))
}

/// `operating_states: low_charge_permille`: the charge, per mille, below
/// which the gauge's report fires `low_charge`; 0 when the graph names none.
fn low_charge_permille(config: &Value) -> Result<u16> {
    let Some(v) = config
        .get("operating_states")
        .and_then(|o| o.get("low_charge_permille"))
    else {
        return Ok(0);
    };
    v.as_u64()
        .filter(|&n| (1..=1000).contains(&n))
        .map(|n| n as u16)
        .ok_or_else(|| {
            Error::Config(
                "operating_states: low_charge_permille is a charge per mille, 1..=1000".into(),
            )
        })
}

/// Refuse a module whose manifest says `presence = "continuous"` on a
/// node that is intermittent for it: its platform suspends nodes, or its
/// operating states withhold it.
fn presence_check(i: &Inputs<'_>, policy: Option<(&PolicySpec, TargetPolicy)>) -> Result<()> {
    let target = policy.map_or_else(|| target_policy(i.target, i.project_root), |(_, t)| t);
    for (k, n) in i.module_names.iter().enumerate() {
        let Some(m) = i.manifests.get(n) else {
            continue;
        };
        if m.presence != Presence::Continuous {
            continue;
        }
        if target.suspends {
            return Err(Error::Config(format!(
                "`{n}` needs its node reachable all the time (presence = \"continuous\"), \
                 and target `{}` suspends its nodes: run it on a node that is always \
                 reachable, and let this one take part as a client",
                i.target
            )));
        }
        if let Some((spec, _)) = policy {
            if policy::withholds(spec, k) {
                return Err(Error::Config(format!(
                    "`{n}` needs its node reachable all the time (presence = \"continuous\"), \
                     and the node's operating states withhold it: put it in a group that \
                     runs in every state"
                )));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::PortSpec;

    fn manifest(caps: &[&str], ports: &[(u8, &str)]) -> Manifest {
        Manifest {
            capabilities: caps.iter().map(|c| (*c).to_string()).collect(),
            ports: ports
                .iter()
                .map(|&(direction, ct)| PortSpec {
                    direction,
                    content_type: content_type(ct).expect(ct),
                    flags: 0,
                    name: None,
                    index: 0,
                    buffer_size: 0,
                    max_record: 0,
                    rate_class_max: None,
                    rate_class_default: None,
                    requires_capability: None,
                    contract: None,
                    serves: None,
                    contract_optional: false,
                    facts: Default::default(),
                    fact_params: Default::default(),
                    gates_readiness: true,
                    accepts_record: 0,
                    retains_send: false,
                    datagram_only: false,
                    send_buffer_param: None,
                    send_pool_param: None,
                    send_pool_lanes_param: None,
                    record_limit_param: None,
                    record_floor: 0,
                    inline_body_param: None,
                    forwards: None,
                    one_producer: false,
                    wake_bytes: None,
                    latency_us: None,
                })
                .collect(),
            ..Manifest::default()
        }
    }

    #[test]
    fn modules_are_classified_by_their_facts() {
        let canvas = manifest(&["video.raster", "display.scanout"], &[(0, "VideoRaster")]);
        let pointer = manifest(&[], &[(1, "PointerEvents")]);
        let speaker = manifest(&["audio.sample"], &[(0, "AudioSample")]);
        let mixer = manifest(&["audio.sample"], &[(0, "AudioSample"), (1, "AudioSample")]);
        let fetch = manifest(&[], &[(1, "OctetStream")]);
        let mirror = manifest(&[], &[(0, "AccessibilityTree")]);
        assert_eq!(flags_of(&canvas), module_flags::SURFACE);
        assert_eq!(flags_of(&pointer), module_flags::SURFACE);
        assert_eq!(flags_of(&mirror), module_flags::SURFACE);
        assert_eq!(flags_of(&speaker), module_flags::AUDIO_SINK);
        assert_eq!(flags_of(&mixer), 0);
        assert_eq!(flags_of(&fetch), 0);
    }

    fn inputs<'a>(
        config: &'a Value,
        names: &'a [String],
        manifests: &'a HashMap<String, Manifest>,
        composition: &'a Composition,
    ) -> Inputs<'a> {
        Inputs {
            config,
            module_names: names,
            manifests,
            composition,
            target: "no-such-target",
            project_root: Path::new("/nonexistent"),
        }
    }

    fn edge(from: u16, to: u16) -> fluxor_contracts::graph::EdgeRecord {
        fluxor_contracts::graph::EdgeRecord {
            from: Endpoint::New(from),
            from_port: 0,
            to: Endpoint::New(to),
            to_port: 0,
            ..Default::default()
        }
    }

    fn page() -> (Vec<String>, HashMap<String, Manifest>) {
        let names: Vec<String> = ["display", "raster", "synth", "speaker", "sync"]
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let mut m = HashMap::new();
        m.insert(
            "display".into(),
            manifest(&["display.scanout"], &[(0, "VideoRaster")]),
        );
        m.insert(
            "raster".into(),
            manifest(&[], &[(0, "VideoDraw"), (1, "VideoRaster")]),
        );
        m.insert("synth".into(), manifest(&[], &[(1, "AudioSample")]));
        m.insert(
            "speaker".into(),
            manifest(&["audio.sample"], &[(0, "AudioSample")]),
        );
        m.insert("sync".into(), manifest(&[], &[(1, "OctetStream")]));
        (names, m)
    }

    fn composition(edges: &[(u16, u16)]) -> Composition {
        Composition {
            modules: (0..5)
                .map(|_| crate::add_subgraph::ComposedModule::default())
                .collect(),
            edges: edges.iter().map(|&(a, b)| edge(a, b)).collect(),
            ..Composition::default()
        }
    }

    #[test]
    fn a_page_gets_the_builtin_policy() {
        let (names, manifests) = page();
        let config = serde_json::json!({
            "groups": [
                { "name": "playback", "members": ["synth", "speaker"], "background_policy": "audio" },
                { "name": "fetch", "members": ["sync"], "background_policy": "sync" },
            ]
        });
        let c = composition(&[(1, 0), (2, 3)]);
        let spec = spec(&inputs(&config, &names, &manifests, &c))
            .expect("accepted")
            .expect("a policy");
        assert_eq!(spec.states.len(), 2);
        assert_eq!(spec.surface_count, 1);
        assert_eq!(
            spec.background_floor_ms,
            policy::DEFAULT_BACKGROUND_FLOOR_MS
        );
        let runs: Vec<u8> = spec.modules.iter().map(|m| m.runs_in).collect();
        assert_eq!(runs, vec![0b01, 0b01, 0b11, 0b11, 0b11]);
        assert_eq!(spec.modules[2].reason, Reason::Audio);
        assert_eq!(spec.modules[4].reason, Reason::Sync);
        assert!(section(&inputs(&config, &names, &manifests, &c))
            .expect("encodes")
            .is_some());
    }

    #[test]
    fn a_graph_without_a_surface_has_one_state() {
        let (names, mut manifests) = page();
        manifests.insert("display".into(), manifest(&[], &[(0, "VideoRaster")]));
        let c = composition(&[]);
        let config = serde_json::json!({});
        assert!(spec(&inputs(&config, &names, &manifests, &c))
            .expect("accepted")
            .is_none());
        let config = serde_json::json!({
            "groups": [{ "name": "fetch", "members": ["sync"], "background_policy": "sync" }]
        });
        let e = spec(&inputs(&config, &names, &manifests, &c)).expect_err("refused");
        assert!(e.to_string().contains("no user surface"), "{e}");
    }

    #[test]
    fn the_rules_name_what_breaks_them() {
        let (names, manifests) = page();
        let config = serde_json::json!({
            "groups": [{ "name": "fetch", "members": ["sync"], "background_policy": "sync" }]
        });
        // The renderer feeds the sync job.
        let c = composition(&[(1, 4)]);
        let e = spec(&inputs(&config, &names, &manifests, &c))
            .expect_err("refused")
            .to_string();
        assert!(
            e.contains("`raster` feeds `sync`") && e.contains("group `fetch`"),
            "{e}"
        );
        // The sync job draws on the display.
        let c = composition(&[(4, 0)]);
        let e = spec(&inputs(&config, &names, &manifests, &c))
            .expect_err("refused")
            .to_string();
        assert!(e.contains("wired to the user surface `display`"), "{e}");
        // An audio group without its sink.
        let config = serde_json::json!({
            "groups": [{ "name": "tone", "members": ["synth"], "background_policy": "audio" }]
        });
        let c = composition(&[]);
        let e = spec(&inputs(&config, &names, &manifests, &c))
            .expect_err("refused")
            .to_string();
        assert!(e.contains("holds no audio sink"), "{e}");
        // A reason no policy has.
        let config = serde_json::json!({
            "groups": [{ "name": "x", "members": ["sync"], "background_policy": "always" }]
        });
        let e = spec(&inputs(&config, &names, &manifests, &c))
            .expect_err("refused")
            .to_string();
        assert!(e.contains("audio, call, transfer, sync"), "{e}");
    }

    #[test]
    fn declared_states_and_presence() {
        let (names, mut manifests) = page();
        let config = serde_json::json!({
            "groups": [{ "name": "work", "members": ["sync"], "operating_states": ["sampling"] }],
            "operating_states": {
                "initial": "sleeping",
                "states": [
                    { "name": "sleeping" },
                    { "name": "sampling", "background": true, "bound_ms": 2000 },
                ],
                "transitions": [
                    { "from": "sleeping", "on": "deadline", "to": "sampling" },
                    { "from": "sampling", "on": "done", "to": "sleeping" },
                ],
            },
        });
        let mut c = composition(&[]);
        c.modules[4].wake.cadence_earliest_ms = 60_000;
        c.modules[4].wake.cadence_latest_ms = 61_000;
        // The display and input sit in no group, so they run in every
        // state, the background one too: refused.
        let e = spec(&inputs(&config, &names, &manifests, &c))
            .expect_err("refused")
            .to_string();
        assert!(e.contains("is a user surface"), "{e}");
        manifests.insert("display".into(), manifest(&[], &[(0, "VideoRaster")]));
        let s = spec(&inputs(&config, &names, &manifests, &c))
            .expect("accepted")
            .expect("a policy");
        assert_eq!(s.initial, 0);
        assert_eq!(s.modules[4].runs_in, 0b10);
        assert_eq!(s.states[1].bound_ms, 2000);
        // A continuous module the states withhold.
        manifests.get_mut("sync").expect("sync").presence = Presence::Continuous;
        let e = spec(&inputs(&config, &names, &manifests, &c))
            .expect_err("refused")
            .to_string();
        assert!(e.contains("presence = \"continuous\""), "{e}");
    }

    #[test]
    fn a_laptop_sleeps_and_saves_on_its_gauge() {
        let (names, mut manifests) = page();
        let config = |threshold: Value| {
            serde_json::json!({
                "groups": [{ "name": "screen", "members": ["display"],
                             "operating_states": ["active", "saver"] }],
                "operating_states": {
                    "initial": "active",
                    "low_charge_permille": threshold,
                    "states": [
                        { "name": "active" },
                        { "name": "saver" },
                        { "name": "asleep", "background": true, "asleep": true },
                    ],
                    "transitions": [
                        { "from": "active", "on": "low_charge", "to": "saver" },
                        { "from": "saver", "on": "charged", "to": "active" },
                        { "from": "active", "on": "hidden", "to": "asleep" },
                        { "from": "asleep", "on": "seen", "to": "active" },
                        { "from": "asleep", "on": "input", "to": "active" },
                    ],
                },
            })
        };
        let c = composition(&[]);
        let cfg = config(Value::from(150));
        // No gauge: the charge transitions are refused.
        let e = spec(&inputs(&cfg, &names, &manifests, &c))
            .expect_err("refused")
            .to_string();
        assert!(e.contains("no fuel gauge"), "{e}");
        manifests.insert("sync".into(), manifest(&["power.battery"], &[]));
        let s = spec(&inputs(&cfg, &names, &manifests, &c))
            .expect("accepted")
            .expect("a policy");
        assert_eq!(s.low_charge_permille, 150);
        assert_eq!(
            s.modules[4].flags & module_flags::GAUGE,
            module_flags::GAUGE
        );
        assert_eq!(
            s.states[2].traits,
            traits::BACKGROUND | traits::ASLEEP,
            "asleep is a background state"
        );
        let e = spec(&inputs(&config(Value::from(0)), &names, &manifests, &c))
            .expect_err("refused")
            .to_string();
        assert!(e.contains("low_charge_permille"), "{e}");
        assert!(s
            .transitions
            .iter()
            .any(|t| t.on == Trigger::Input && t.from == 2));
        // An input out of a state that arms none.
        let mut awake = config(Value::from(150));
        awake["operating_states"]["transitions"][4]["from"] = Value::from("saver");
        let e = spec(&inputs(&awake, &names, &manifests, &c))
            .expect_err("refused")
            .to_string();
        assert!(e.contains("`on: input` leaves only an asleep state"), "{e}");
    }
}
